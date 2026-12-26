//! Linear-layer products with the weights packed once, at load time, into
//! panels of `NR` output columns, so a product streams every panel from
//! memory exactly once and reuses it, from cache, for all token rows.
//!
//! Weights are kept as f32, f16 (half the memory traffic; widened to f32,
//! so arithmetic stays f32), bf16 or int8. Kernels for x86-64-v4,
//! x86-64-v3 and NEON, with a portable fallback, for the level `cpu`
//! chooses, multiply f32 and f16 weights; f16 ones widened as they are
//! read, or a block at a time for all row tiles, as `cpu` measured faster.
//! Where the CPU has bf16 instructions (AMX, Arm's BF16), f16 products
//! may instead run as bf16x3: three bf16 products of the activations and
//! the weights each split into two bf16 halves (16 significant bits; the
//! f16 weights exactly), within 2⁻¹⁶ of the f32 products.
//!
//! bf16 weights (half the traffic) are multiplied with activations rounded
//! to bf16, int8 weights (a quarter; scaled per output column) with
//! activations quantised per token, both with f32 or exact integer sums, by
//! the instructions for those types ([`Dot`]): AMX tiles, AVX-512 BF16 or
//! VNNI dot products, Arm's BF16 or I8MM matrix multiply-accumulates. The
//! rounding of the activations moves probabilities by up to a few hundredths
//! (verdicts near the threshold can change), so these are opt-in. Without
//! the instructions, bf16 and int8 weights are kept as f16.

use rayon::prelude::*;

use crate::cpu::Dot;
use crate::ops::{Isa, isa};

/// Output columns per panel.
const NR: usize = 32;

/// bf16 and int8 panels and activations hold the inputs padded with zeros
/// to a multiple of this: AMX's step, 64 bytes of a row.
const K_STEP: usize = 64;

/// How weights are stored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Precision {
    #[default]
    F32,
    F16,
    /// Needs bf16 instructions ([`crate::cpu::dots`]); elsewhere f16 is
    /// used.
    Bf16,
    /// Needs 8-bit integer instructions; elsewhere f16 is used. The model
    /// keeps its feed-forward output layers in f16 (see `Model::load`).
    Int8,
}

impl std::str::FromStr for Precision {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s {
            "f32" => Ok(Self::F32),
            "f16" => Ok(Self::F16),
            "bf16" => Ok(Self::Bf16),
            "int8" => Ok(Self::Int8),
            _ => anyhow::bail!("precision must be f32, f16, bf16 or int8"),
        }
    }
}

impl Precision {
    pub fn name(self) -> &'static str {
        match self {
            Self::F32 => "f32",
            Self::F16 => "f16",
            Self::Bf16 => "bf16",
            Self::Int8 => "int8",
        }
    }
}

/// The inputs of a column the instructions take together (adjacent in a
/// panel, and of a row in the packed activations): a pair of bf16 values
/// or four bytes on x86-64 (a 32-bit lane), four bf16 or eight bytes for
/// Arm's 2 × 2 blocks (a 64-bit half register).
fn group(precision: Precision, dot: Dot) -> usize {
    match (precision, dot) {
        (Precision::Bf16, Dot::Amx | Dot::Avx512) => 2,
        (Precision::Bf16, Dot::Mmla) | (Precision::Int8, Dot::Amx | Dot::Avx512 | Dot::Sdot) => 4,
        (Precision::Int8, Dot::Mmla) => 8,
        (Precision::Bf16, Dot::Sdot) => unreachable!("sdot multiplies bytes only"),
        (Precision::F32 | Precision::F16, _) => unreachable!("not a reduced precision"),
    }
}

/// bf16 bits of a finite `x`, rounded to nearest, ties to even (as
/// `vcvtneps2bf16` and `bfcvt`; written so loops over it vectorise).
#[inline(always)]
pub fn bf16_bits(x: f32) -> u16 {
    let b = x.to_bits();
    (b.wrapping_add(0x7fff + ((b >> 16) & 1)) >> 16) as u16
}

/// The value of bf16 bits.
#[inline(always)]
pub fn bf16_value(h: u16) -> f32 {
    f32::from_bits(u32::from(h) << 16)
}

/// Writes `weight` (rows of `k`) into panels of NR rows, each `k × NR`
/// (element `(kk, column)` at `kk·NR + column`), as `value` encodes them.
/// A block of 16 inputs of a panel's rows at a time: each row's cache line
/// is read whole and the block's writes stay in L1 (row by row, a panel's
/// writes are NR·SIZE bytes apart over all of k).
fn transpose_panels<T: Copy, const SIZE: usize>(
    bytes: &mut [u8],
    weight: &[T],
    k: usize,
    panel_bytes: usize,
    value: impl Fn(T) -> [u8; SIZE],
) {
    const KB: usize = 16;
    for (rows, panel) in weight.chunks(k * NR).zip(bytes.chunks_mut(panel_bytes)) {
        for k0 in (0..k).step_by(KB) {
            let kn = KB.min(k - k0);
            for (column, row) in rows.chunks_exact(k).enumerate() {
                for (i, w) in row[k0..k0 + kn].iter().enumerate() {
                    let at = ((k0 + i) * NR + column) * SIZE;
                    panel[at..at + SIZE].copy_from_slice(&value(*w));
                }
            }
        }
    }
}

/// [`f16_bits`] of each value: with the CPU's conversion where it has one
/// (F16C's `vcvtps2ph`, AArch64's `fcvtn`; the same bits), 8 or 4 at a
/// time, as converting one at a time is most of a model's loading.
fn halves(values: &[f32]) -> Vec<u16> {
    let mut out = vec![0u16; values.len()];
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("f16c") {
        // SAFETY: the CPU has F16C (and AVX, which std requires for it);
        // out holds as many values.
        unsafe { x86::halves(&mut out, values) };
        return out;
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: out holds as many values.
    unsafe {
        neon::halves(&mut out, values)
    };
    #[cfg(not(target_arch = "aarch64"))]
    for (h, v) in out.iter_mut().zip(values) {
        *h = f16_bits(*v);
    }
    out
}

/// IEEE 754 binary16 bits of `x`, rounded to nearest, ties to even (as
/// F16C's `vcvtps2ph` with round-to-nearest).
pub fn f16_bits(x: f32) -> u16 {
    let b = x.to_bits();
    let sign = ((b >> 16) & 0x8000) as u16;
    let exp = ((b >> 23) & 0xff) as i32;
    let man = b & 0x7f_ffff;
    if exp == 0xff {
        // Infinity, or a quiet NaN keeping the payload's top bits.
        return sign
            | 0x7c00
            | if man != 0 {
                0x200 | (man >> 13) as u16
            } else {
                0
            };
    }
    let e = exp - 127 + 15;
    if e >= 0x1f {
        return sign | 0x7c00;
    }
    let round = |value: u32, rem: u32, half: u32| {
        if rem > half || (rem == half && value & 1 == 1) {
            value + 1
        } else {
            value
        }
    };
    if e <= 0 {
        // A subnormal half (or zero): units of 2^-24.
        if e < -10 {
            return sign;
        }
        let m = man | 0x80_0000;
        let shift = (14 - e) as u32;
        let value = round(m >> shift, m & ((1 << shift) - 1), 1 << (shift - 1));
        return sign | value as u16;
    }
    // A carry out of the mantissa raises the exponent, as it should.
    let value = round(((e as u32) << 10) | (man >> 13), man & 0x1fff, 0x1000);
    sign | value as u16
}

/// The value of binary16 bits.
pub fn f16_value(h: u16) -> f32 {
    let sign = u32::from(h & 0x8000) << 16;
    let exp = u32::from((h >> 10) & 0x1f);
    let man = u32::from(h & 0x3ff);
    match exp {
        // Subnormal: man · 2^-24, exactly.
        0 => {
            f32::from_bits(sign)
                + (man as f32 * f32::from_bits(0x3380_0000))
                    .copysign(f32::from_bits(sign | 0x3f80_0000))
        }
        0x1f => f32::from_bits(sign | 0x7f80_0000 | (man << 13)),
        _ => f32::from_bits(sign | ((exp + 112) << 23) | (man << 13)),
    }
}

/// A cache line: panels start on line boundaries, so vector loads never
/// straddle two lines.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
struct Line([u8; 64]);

enum Format {
    /// Panel: `k × NR` f32.
    F32,
    /// Panel: `k × NR` f16 bits.
    F16,
    /// Panel: `k_pad/g × NR × g` bf16 bits, the `g` inputs of a step of
    /// each column together ([`group`]).
    Bf16 { group: usize },
    /// Panel: `k_pad/g × NR × g` signed bytes, as bf16; per column, the
    /// scale and `scale · Σ q` (its weights' sum, for the activations'
    /// offset).
    Int8 {
        group: usize,
        scales: Vec<f32>,
        sums: Vec<f32>,
        /// Per column, `Σ q` (for the `sdot` kernel's offset).
        qsums: Vec<i32>,
    },
}

pub struct Packed {
    lines: Vec<Line>,
    format: Format,
    /// The level the products run on, if fixed ([`Packed::for_isa`]);
    /// else the one [`cpu::isa_for`](crate::cpu::isa_for) gives for the
    /// product's rows (the layout is the same on every level).
    isa: Option<Isa>,
    /// For f16 weights, whether the products run as bf16x3, if fixed; else
    /// as [`cpu::bf16x3_for`](crate::cpu::bf16x3_for) says for the
    /// product's rows.
    bf16x3: Option<bool>,
    /// For f16 weights, whether the products widen them a block at a time
    /// (see `panel_product`), if fixed; else as
    /// [`cpu::widen_for`](crate::cpu::widen_for) says for their rows.
    widen: Option<bool>,
    /// For bf16 and int8 weights, the instructions, if fixed
    /// ([`Packed::for_dot`]); else the ones
    /// [`cpu::dot_for`](crate::cpu::dot_for) gives for the product's rows
    /// (those of a CPU take the same layout).
    dot: Option<Dot>,
    /// Inputs (`k`).
    pub inputs: usize,
    /// Outputs (`n`).
    pub outputs: usize,
}

#[derive(Clone, Copy)]
struct SendPtr(*mut f32);
// SAFETY: threads write disjoint column ranges (one panel each).
unsafe impl Send for SendPtr {}
unsafe impl Sync for SendPtr {}

impl SendPtr {
    // A method, so closures capture the wrapper rather than the raw field.
    fn get(self) -> *mut f32 {
        self.0
    }
}

impl Packed {
    /// From an `outputs × inputs` row-major f32 matrix (PyTorch's layout).
    pub fn new(weight: &[f32], outputs: usize, inputs: usize) -> Self {
        Self::with_precision(weight, outputs, inputs, Precision::F32)
    }

    pub fn with_precision(
        weight: &[f32],
        outputs: usize,
        inputs: usize,
        precision: Precision,
    ) -> Self {
        let mut packed = Self::for_isa(weight, outputs, inputs, precision, isa());
        packed.isa = None;
        packed.bf16x3 = None;
        packed.dot = None;
        packed
    }

    /// For the products to run on `isa` (a level the CPU has).
    pub fn for_isa(
        weight: &[f32],
        outputs: usize,
        inputs: usize,
        precision: Precision,
        isa: Isa,
    ) -> Self {
        let dot = crate::cpu::dots(precision).first().copied();
        Self::build(weight, outputs, inputs, precision, isa, dot)
    }

    /// f16 weights for the products to run as bf16x3 (where
    /// [`cpu::bf16x3_available`](crate::cpu::bf16x3_available)).
    pub fn for_bf16x3(weight: &[f32], outputs: usize, inputs: usize) -> Self {
        assert!(crate::cpu::bf16x3_available() && outputs.is_multiple_of(NR));
        // (The level is not used; not `isa()`, as the choice of levels
        // samples these.)
        let level = crate::cpu::supported()[0];
        let mut packed = Self::for_isa(weight, outputs, inputs, Precision::F16, level);
        packed.bf16x3 = Some(true);
        packed
    }

    /// With f16 weights, the products widen them a block at a time (`on`)
    /// or as they are read, whatever the CPU's choice.
    pub fn widening(mut self, on: bool) -> Self {
        self.widen = Some(on);
        self
    }

    /// bf16 or int8 weights for the products to run with `dot` (one
    /// [`cpu::dots`](crate::cpu::dots) gives for the precision).
    pub fn for_dot(
        weight: &[f32],
        outputs: usize,
        inputs: usize,
        precision: Precision,
        dot: Dot,
    ) -> Self {
        assert!(crate::cpu::dots(precision).contains(&dot));
        Self::build(weight, outputs, inputs, precision, isa(), Some(dot))
    }

    fn build(
        weight: &[f32],
        outputs: usize,
        inputs: usize,
        precision: Precision,
        isa: Isa,
        dot: Option<Dot>,
    ) -> Self {
        assert_eq!(weight.len(), outputs * inputs);
        // bf16 and int8 kernels take whole panels.
        let precision = match (precision, dot) {
            (Precision::Bf16 | Precision::Int8, Some(_)) if outputs.is_multiple_of(NR) => precision,
            (Precision::Bf16 | Precision::Int8, _) => Precision::F16,
            (p, _) => p,
        };
        let panels = outputs.div_ceil(NR);
        let (k, n) = (inputs, outputs);
        let k_pad = k.next_multiple_of(K_STEP);
        let panel_bytes = match precision {
            Precision::F32 => k * NR * 4,
            Precision::F16 => k * NR * 2,
            Precision::Bf16 => k_pad * NR * 2,
            Precision::Int8 => k_pad * NR,
        };
        let mut lines = vec![Line([0; 64]); (panels * panel_bytes).div_ceil(64)];
        // SAFETY: Line is 64 bytes without padding.
        let bytes: &mut [u8] =
            unsafe { std::slice::from_raw_parts_mut(lines.as_mut_ptr().cast(), lines.len() * 64) };
        let format = match precision {
            Precision::F32 => {
                transpose_panels(bytes, weight, k, panel_bytes, |w| w.to_le_bytes());
                Format::F32
            }
            Precision::F16 => {
                let halves = halves(weight);
                transpose_panels(bytes, &halves, k, panel_bytes, |h: u16| h.to_le_bytes());
                Format::F16
            }
            Precision::Bf16 => {
                let group = group(precision, dot.expect("bf16 instructions"));
                for (c, row) in weight.chunks_exact(k).enumerate() {
                    let panel = (c / NR) * panel_bytes;
                    for (kk, w) in row.iter().enumerate() {
                        let at = panel + (((kk / group) * NR + c % NR) * group + kk % group) * 2;
                        bytes[at..at + 2].copy_from_slice(&bf16_bits(*w).to_le_bytes());
                    }
                }
                Format::Bf16 { group }
            }
            Precision::Int8 => {
                let group = group(precision, dot.expect("int8 instructions"));
                let mut scales = vec![0.0f32; n];
                let mut sums = vec![0.0f32; n];
                let mut qsums = vec![0i32; n];
                for (c, row) in weight.chunks_exact(k).enumerate() {
                    let max = row.iter().fold(0.0f32, |m, w| m.max(w.abs()));
                    let scale = if max > 0.0 { max / 127.0 } else { 1.0 };
                    scales[c] = scale;
                    let panel = (c / NR) * panel_bytes;
                    let mut sum = 0i32;
                    for (kk, w) in row.iter().enumerate() {
                        let q = (w / scale).round().clamp(-127.0, 127.0) as i8;
                        sum += q as i32;
                        bytes[panel + ((kk / group) * NR + c % NR) * group + kk % group] = q as u8;
                    }
                    sums[c] = scale * sum as f32;
                    qsums[c] = sum;
                }
                Format::Int8 {
                    group,
                    scales,
                    sums,
                    qsums,
                }
            }
        };
        Self {
            lines,
            format,
            isa: Some(isa),
            bf16x3: Some(false),
            widen: None,
            dot,
            inputs,
            outputs,
        }
    }

    /// How the weights are held (bf16 and int8 fall back to f16 without
    /// their instructions).
    pub fn precision(&self) -> Precision {
        match self.format {
            Format::F32 => Precision::F32,
            Format::F16 => Precision::F16,
            Format::Bf16 { .. } => Precision::Bf16,
            Format::Int8 { .. } => Precision::Int8,
        }
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: Line is 64 bytes without padding.
        unsafe { std::slice::from_raw_parts(self.lines.as_ptr().cast(), self.lines.len() * 64) }
    }

    /// Evict the weights from every cache level (x86-64; elsewhere a
    /// no-op), so a product that follows reads them from memory, as the
    /// model's products of a few rows do (its weights do not fit in cache).
    pub(crate) fn evict(&self) {
        #[cfg(target_arch = "x86_64")]
        for line in &self.lines {
            // SAFETY: clflush (SSE2, in every x86-64 CPU) of a line we own.
            unsafe { std::arch::x86_64::_mm_clflush(line.0.as_ptr()) };
        }
        #[cfg(target_arch = "x86_64")]
        // SAFETY: a fence, ordering the flushes before what follows.
        unsafe {
            std::arch::x86_64::_mm_mfence()
        };
    }

    fn panel_bytes(&self) -> usize {
        let k = self.inputs;
        match self.format {
            Format::F32 => k * NR * 4,
            Format::F16 => k * NR * 2,
            Format::Bf16 { .. } => k.next_multiple_of(K_STEP) * NR * 2,
            Format::Int8 { .. } => k.next_multiple_of(K_STEP) * NR,
        }
    }

    /// `dst (m × outputs, dense) += x (m × inputs)`, `x` with row stride
    /// `x_rs`.
    pub fn matmul_add(&self, dst: &mut [f32], x: &[f32], x_rs: usize, m: usize, threads: usize) {
        let (k, n) = (self.inputs, self.outputs);
        assert!(dst.len() >= m * n);
        assert!(m == 0 || x.len() >= (m - 1) * x_rs + k);
        let panels = n.div_ceil(NR);
        let parallel = threads > 1 && panels > 1 && m * n * k >= 1 << 18;
        let panel_bytes = self.panel_bytes();
        let out = SendPtr(dst.as_mut_ptr());
        let each = |run: &(dyn Fn(usize) + Sync)| {
            if parallel {
                let per = panels.div_ceil(threads);
                (0..panels.div_ceil(per)).into_par_iter().for_each(|g| {
                    for panel in g * per..((g + 1) * per).min(panels) {
                        run(panel);
                    }
                });
            } else {
                (0..panels).for_each(run);
            }
        };
        let panel = |p: usize| &self.bytes()[p * panel_bytes..(p + 1) * panel_bytes];
        match &self.format {
            Format::Bf16 { group } => {
                let dot = self
                    .dot
                    .or_else(|| crate::cpu::dot_for(Precision::Bf16, m))
                    .expect("bf16 weights exist only with bf16 instructions");
                assert_eq!(*group, self::group(Precision::Bf16, dot));
                let rows = Low::bf16(dot, x, x_rs, m, k, parallel);
                each(&|p| {
                    // SAFETY: the CPU has `dot` (cpu::dots); bf16 weights
                    // are whole panels of k_pad inputs in its layout, the
                    // rows packed for it; rows 0..m of the panel's columns
                    // are inside dst and only this call writes them.
                    unsafe { rows.panel_bf16(out.get().add(p * NR), n, panel(p).as_ptr()) }
                });
            }
            Format::Int8 {
                group,
                scales,
                sums,
                qsums,
            } => {
                let dot = self
                    .dot
                    .or_else(|| crate::cpu::dot_for(Precision::Int8, m))
                    .expect("int8 weights exist only with 8-bit instructions");
                assert_eq!(*group, self::group(Precision::Int8, dot));
                let rows = Low::int8(dot, x, x_rs, m, k, parallel);
                each(&|p| {
                    let columns = p * NR..(p + 1) * NR;
                    // SAFETY: as for bf16; scales and sums hold n columns.
                    unsafe {
                        rows.panel_int8(
                            out.get().add(p * NR),
                            n,
                            panel(p).as_ptr(),
                            &scales[columns.clone()],
                            &sums[columns.clone()],
                            &qsums[columns],
                        )
                    }
                });
            }
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            Format::F16
                if n.is_multiple_of(NR)
                    && self.bf16x3.unwrap_or_else(|| crate::cpu::bf16x3_for(m)) =>
            {
                let (hi, lo) = Low::split(x, x_rs, m, k, parallel);
                let k_pad = hi.k_pad;
                each(&|p| {
                    SPLIT_PANEL.with_borrow_mut(|b| {
                        // Two bf16 panels of k_pad inputs.
                        let need = (2 * k_pad * NR * 2).div_ceil(64);
                        if b.len() < need {
                            b.resize(need, Line([0; 64]));
                        }
                        let (a_hi, a_lo) = (hi.packed.as_ptr(), lo.packed.as_ptr());
                        let (dst, b) = (out.get().wrapping_add(p * NR), b.as_mut_ptr().cast());
                        // SAFETY: bf16x3 runs only where the CPU has the
                        // instructions (cpu::bf16x3_available: AMX-BF16 and
                        // AVX-512 BF16, with the tile data granted; Arm
                        // BF16); the panel holds k inputs, b room for both
                        // halves, hi and lo m rows (padded) of k_pad in the
                        // instructions' layout; rows 0..m of the panel's NR
                        // columns are inside dst and only this call writes
                        // them.
                        unsafe {
                            #[cfg(target_arch = "x86_64")]
                            amx::panel_bf16x3(
                                dst,
                                n,
                                a_hi,
                                a_lo,
                                m,
                                panel(p).as_ptr(),
                                k,
                                k_pad,
                                b,
                            );
                            #[cfg(target_arch = "aarch64")]
                            neon::panel_bf16x3(
                                dst,
                                n,
                                a_hi,
                                a_lo,
                                m,
                                panel(p).as_ptr(),
                                k,
                                k_pad,
                                b,
                            );
                        }
                    })
                });
            }
            format => {
                let half = matches!(format, Format::F16);
                let isa = self.isa.unwrap_or_else(|| crate::cpu::isa_for(m));
                let widen = half && self.widen.unwrap_or_else(|| crate::cpu::widen_for(m));
                let rows = Rows::new(isa, x, x_rs, m, k, parallel);
                each(&|p| {
                    let cols = (n - p * NR).min(NR);
                    // SAFETY: rows 0..m of columns p*NR..+cols are inside
                    // dst (asserted above) and only this call writes them.
                    unsafe {
                        panel_product(&rows, out.get().add(p * NR), n, cols, panel(p), half, widen)
                    }
                });
            }
        }
    }
}

thread_local! {
    /// A block of an f16 panel widened to f32.
    static WIDE: std::cell::RefCell<Vec<Line>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Run `f` with this thread's buffer of KC·NR f32, 64-byte aligned.
#[cfg_attr(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    allow(dead_code)
)]
fn with_wide<R>(f: impl FnOnce(*mut f32) -> R) -> R {
    WIDE.with_borrow_mut(|wide| {
        if wide.is_empty() {
            *wide = vec![Line([0; 64]); KC * NR * 4 / 64];
        }
        f(wide.as_mut_ptr().cast())
    })
}

/// Rows per tile of the vector kernels: x86-64-v4 keeps 12 rows × 2
/// vectors = 24 of its 32 registers as accumulators; x86-64-v3 6 × 2 of 16
/// and NEON 6 × 4 of 32, both over half a panel at a time.
const MR512: usize = 12;
const MR256: usize = 6;
const MR128: usize = 6;
/// Rows per tile of the portable kernel: 4 rows × 8 columns (two 4-lane
/// vectors of the baseline, SSE2 on x86-64) = 8 accumulator registers.
const MR_PORTABLE: usize = 4;

/// Panel rows (`k`) per block: a block of an f32 weight panel (32 KB) stays
/// in L1 while every row tile is multiplied with it.
const KC: usize = 256;

/// The activations, as the f32/f16 kernel for `isa` reads them: for the
/// vector kernels, packed in tiles of `mr` rows, each tile `k × mr`
/// (element `(r, kk)` at `kk·mr + r`), so broadcasts read memory
/// sequentially.
struct Rows<'a> {
    isa: Isa,
    x: &'a [f32],
    x_rs: usize,
    m: usize,
    k: usize,
    packed: Vec<f32>,
}

impl<'a> Rows<'a> {
    fn new(isa: Isa, x: &'a [f32], x_rs: usize, m: usize, k: usize, parallel: bool) -> Self {
        let mr = match isa {
            Isa::X86V4 => MR512,
            Isa::X86V3 => MR256,
            Isa::Neon => MR128,
            Isa::Portable => MR_PORTABLE,
        };
        let mut packed = Vec::new();
        if mr > 0 {
            packed = vec![0.0; m.div_ceil(mr) * k * mr];
            let pack = |(t, tile): (usize, &mut [f32])| {
                let rows: Vec<&[f32]> = (t * mr..m.min((t + 1) * mr))
                    .map(|r| &x[r * x_rs..][..k])
                    .collect();
                // Written in order; the tile's rows are read as parallel streams.
                for (kk, step) in tile.chunks_exact_mut(mr).enumerate() {
                    for (v, row) in step.iter_mut().zip(&rows) {
                        *v = row[kk];
                    }
                }
            };
            if parallel {
                packed.par_chunks_mut(k * mr).enumerate().for_each(pack);
            } else {
                packed.chunks_mut(k * mr).enumerate().for_each(pack);
            }
        }
        Self {
            isa,
            x,
            x_rs,
            m,
            k,
            packed,
        }
    }
}

/// Activations for the bf16 and int8 kernels, in tiles of `mr` rows, each
/// tile `k_pad/g × mr × g` values: the `g` inputs of a step of each row
/// together ([`group`]), as the kernels read them; for AMX, whose tiles
/// read whole rows, `g` is `k_pad` (16 rows a tile, row after row). Rows
/// past `m` and inputs past `k` are zero, which adds nothing.
///
/// bf16 values are rounded to nearest. 8-bit values are each row's range
/// `[min, max]` onto the bytes 0–255 (`x ≈ min + scale·q`; asymmetric, as
/// the instructions multiply unsigned by signed bytes, and GELU outputs are
/// mostly positive); the `min` term is added back with the weights' column
/// sums.
struct Low<T> {
    dot: Dot,
    m: usize,
    k_pad: usize,
    packed: Vec<T>,
    scales: Vec<f32>,
    mins: Vec<f32>,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
thread_local! {
    /// A panel of f16 weights split into bf16 `hi` and `lo` panels.
    static SPLIT_PANEL: std::cell::RefCell<Vec<Line>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Rows per tile of the bf16 and int8 kernels: x86-64's 12 rows × 2
/// registers of accumulators, as for f32; AMX's 16-row tiles; Arm's 3 row
/// pairs × 8 column pairs (half a panel).
fn low_rows(dot: Dot) -> usize {
    match dot {
        Dot::Amx => 16,
        Dot::Avx512 => MR_DOT,
        Dot::Mmla => MR_MMLA,
        Dot::Sdot => MR_SDOT,
    }
}

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
const MR_DOT: usize = 12;
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
const MR_MMLA: usize = 6;
/// Rows per tile of the `sdot` kernel: three registers of 4 rows' steps.
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
const MR_SDOT: usize = 12;

/// A tile of rows with its scales and minima.
type TileOf<'a, T> = (&'a mut [T], (&'a mut [f32], &'a mut [f32]));

impl<T: Copy + Default + Send + Sync> Low<T> {
    /// `row(r, out)` writes row r's values as T into `out` (k_pad long,
    /// zeros past k) and returns, for int8, its scale and minimum.
    fn new(
        dot: Dot,
        precision: Precision,
        m: usize,
        k: usize,
        parallel: bool,
        row: impl Fn(usize, &mut [T]) -> (f32, f32) + Sync,
    ) -> Self {
        let (mr, k_pad) = (low_rows(dot), k.next_multiple_of(K_STEP));
        let g = if dot == Dot::Amx {
            k_pad
        } else {
            group(precision, dot)
        };
        let tiles = m.div_ceil(mr);
        let mut packed = vec![T::default(); tiles * mr * k_pad];
        let mut scales = vec![0.0f32; tiles * mr];
        let mut mins = vec![0.0f32; tiles * mr];
        let pack = |(t, (tile, (scales, mins))): (usize, TileOf<T>)| {
            let mut values = vec![T::default(); k_pad];
            for r in 0..mr.min(m - t * mr) {
                (scales[r], mins[r]) = row(t * mr + r, &mut values);
                match g {
                    2 => scatter::<T, 2>(tile, &values, r, mr),
                    4 => scatter::<T, 4>(tile, &values, r, mr),
                    8 => scatter::<T, 8>(tile, &values, r, mr),
                    _ => tile[r * k_pad..(r + 1) * k_pad].copy_from_slice(&values),
                }
            }
        };
        if parallel {
            packed
                .par_chunks_mut(mr * k_pad)
                .zip(scales.par_chunks_mut(mr).zip(mins.par_chunks_mut(mr)))
                .enumerate()
                .for_each(pack);
        } else {
            packed
                .chunks_mut(mr * k_pad)
                .zip(scales.chunks_mut(mr).zip(mins.chunks_mut(mr)))
                .enumerate()
                .for_each(pack);
        }
        Self {
            dot,
            m,
            k_pad,
            packed,
            scales,
            mins,
        }
    }
}

/// Row `r`'s groups of `G` values into a tile of `mr` rows.
#[inline]
fn scatter<T: Copy, const G: usize>(tile: &mut [T], values: &[T], r: usize, mr: usize) {
    let (tile, _) = tile.as_chunks_mut::<G>();
    for (q, group) in values.as_chunks::<G>().0.iter().enumerate() {
        tile[q * mr + r] = *group;
    }
}

impl Low<u16> {
    fn bf16(dot: Dot, x: &[f32], x_rs: usize, m: usize, k: usize, parallel: bool) -> Self {
        Self::new(dot, Precision::Bf16, m, k, parallel, |r, out| {
            for (o, v) in out.iter_mut().zip(&x[r * x_rs..][..k]) {
                *o = bf16_bits(*v);
            }
            (0.0, 0.0)
        })
    }

    /// The activations as `hi + lo`, each value the sum of two bf16 values
    /// (16 significant bits), for bf16x3: in the layout of AMX or of Arm's
    /// BF16 instructions.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn split(x: &[f32], x_rs: usize, m: usize, k: usize, parallel: bool) -> (Self, Self) {
        let dot = if cfg!(target_arch = "x86_64") {
            Dot::Amx
        } else {
            Dot::Mmla
        };
        let hi = Self::bf16(dot, x, x_rs, m, k, parallel);
        let lo = Self::new(dot, Precision::Bf16, m, k, parallel, |r, out| {
            for (o, v) in out.iter_mut().zip(&x[r * x_rs..][..k]) {
                *o = bf16_bits(v - bf16_value(bf16_bits(*v)));
            }
            (0.0, 0.0)
        });
        (hi, lo)
    }

    /// One panel for all rows: `dst[r][0..NR] += Σ_kk x[r][kk] · b[kk][..]`.
    ///
    /// # Safety
    /// The CPU has `self.dot`; `b` is a bf16 panel of `k_pad` inputs in its
    /// layout; `dst` is valid for `m` rows (stride `dst_rs`) of NR columns.
    unsafe fn panel_bf16(&self, dst: *mut f32, dst_rs: usize, b: *const u8) {
        let a = self.packed.as_ptr();
        // SAFETY: as documented; the tiles cover m rows of k_pad.
        unsafe {
            match self.dot {
                #[cfg(target_arch = "x86_64")]
                Dot::Amx => amx::panel::<false>(dst, dst_rs, a.cast(), self.m, b, self.k_pad, None),
                #[cfg(target_arch = "x86_64")]
                Dot::Avx512 => x86::panel_bf16(dst, dst_rs, a, self.m, b, self.k_pad),
                #[cfg(target_arch = "aarch64")]
                Dot::Mmla => neon::panel_bf16(dst, dst_rs, a.cast(), self.m, b, self.k_pad),
                #[allow(unreachable_patterns)]
                _ => unreachable!("{:?} on this architecture", self.dot),
            }
        }
    }
}

impl Low<u8> {
    fn int8(dot: Dot, x: &[f32], x_rs: usize, m: usize, k: usize, parallel: bool) -> Self {
        Self::new(dot, Precision::Int8, m, k, parallel, |r, out| {
            let row = &x[r * x_rs..][..k];
            let (lo, hi) = row
                .iter()
                .fold((f32::INFINITY, f32::NEG_INFINITY), |(lo, hi), v| {
                    (lo.min(*v), hi.max(*v))
                });
            let scale = if hi > lo { (hi - lo) / 255.0 } else { 1.0 };
            let inv = 1.0 / scale;
            for (o, v) in out.iter_mut().zip(row) {
                *o = ((v - lo) * inv).round().clamp(0.0, 255.0) as u8;
            }
            (scale, lo)
        })
    }

    /// One panel for all rows: `dst[r][c] += sx[r]·sw[c]·Σ q·w + min[r]·sw[c]·Σ w`
    /// (`sums` holds `sw[c]·Σ w`).
    ///
    /// # Safety
    /// As [`Low::panel_bf16`], for an int8 panel; `scales`, `sums` and
    /// `qsums` (each column's `Σ w`) hold NR columns.
    unsafe fn panel_int8(
        &self,
        dst: *mut f32,
        dst_rs: usize,
        b: *const u8,
        scales: &[f32],
        sums: &[f32],
        qsums: &[i32],
    ) {
        assert!(scales.len() >= NR && sums.len() >= NR && qsums.len() >= NR);
        let a = self.packed.as_ptr();
        #[cfg(not(target_arch = "aarch64"))]
        let _ = qsums;
        let columns: Scales = Some((&self.scales, &self.mins, scales, sums));
        // SAFETY: as documented; the tiles cover m rows of k_pad.
        unsafe {
            match self.dot {
                #[cfg(target_arch = "x86_64")]
                Dot::Amx => amx::panel::<true>(dst, dst_rs, a, self.m, b, self.k_pad, columns),
                #[cfg(target_arch = "x86_64")]
                Dot::Avx512 => x86::panel_vnni(dst, dst_rs, self, b, scales, sums),
                #[cfg(target_arch = "aarch64")]
                Dot::Mmla => neon::panel_i8mm(dst, dst_rs, a, self.m, b, self.k_pad, columns),
                #[cfg(target_arch = "aarch64")]
                Dot::Sdot => {
                    neon::panel_sdot(dst, dst_rs, a, self.m, b, self.k_pad, columns, qsums)
                }
                #[allow(unreachable_patterns)]
                _ => unreachable!("{:?} on this architecture", self.dot),
            }
        }
    }
}

/// For int8 products, each row's scale and minimum and each column's scale
/// and `scale · Σ w`.
#[cfg_attr(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    allow(dead_code)
)]
type Scales<'a> = Option<(&'a [f32], &'a [f32], &'a [f32], &'a [f32])>;

/// One panel: `dst[r][0..cols] += Σ_kk x[r][kk] · b[kk][0..cols]` for
/// every row `r`; `b` holds f32 or (with `half`) f16 weights.
///
/// # Safety
/// `dst` must be valid for `rows.m` rows (stride `dst_rs`) of `cols`
/// columns; `b` must hold `rows.k` panel rows.
unsafe fn panel_product(
    rows: &Rows,
    dst: *mut f32,
    dst_rs: usize,
    cols: usize,
    b: &[u8],
    half: bool,
    widen: bool,
) {
    let (m, k) = (rows.m, rows.k);
    let size = if half { 2 } else { 4 };
    assert!(b.len() >= k * NR * size);
    // With `widen`, f16 weights are widened a block at a time into a
    // buffer, then multiplied as f32 by every row tile, rather than widened
    // again for every tile (on some CPUs the conversions cost as much as
    // the multiply-adds; on others they are nearly free).
    #[cfg(target_arch = "x86_64")]
    if cols == NR {
        let a = rows.packed.as_ptr();
        let b = b.as_ptr();
        // SAFETY: the CPU has the features (isa()); the packed tiles cover
        // m rows of k; bounds of dst as documented; `wide` holds KC·NR f32.
        let run = |wide: Option<*mut f32>| unsafe {
            match (rows.isa, half, wide) {
                (Isa::X86V4, false, _) => x86::panel_avx512::<false>(dst, dst_rs, a, m, b, k),
                (Isa::X86V4, true, None) => x86::panel_avx512::<true>(dst, dst_rs, a, m, b, k),
                (Isa::X86V4, true, Some(w)) => x86::panel_avx512_wide(dst, dst_rs, a, m, b, k, w),
                (Isa::X86V3, false, _) => x86::panel_avx2::<false>(dst, dst_rs, a, m, b, k),
                (Isa::X86V3, true, None) => x86::panel_avx2::<true>(dst, dst_rs, a, m, b, k),
                (Isa::X86V3, true, Some(w)) => x86::panel_avx2_wide(dst, dst_rs, a, m, b, k, w),
                _ => unreachable!(),
            }
        };
        let tile_rows = match rows.isa {
            Isa::X86V4 => MR512,
            Isa::X86V3 => MR256,
            _ => 0,
        };
        if tile_rows > 0 {
            if half && widen && m > tile_rows {
                with_wide(|wide| run(Some(wide)));
            } else {
                run(None);
            }
            return;
        }
    }
    #[cfg(target_arch = "aarch64")]
    if cols == NR && rows.isa == Isa::Neon {
        let (a, b) = (rows.packed.as_ptr(), b.as_ptr());
        // SAFETY: as above (NEON is in every AArch64 CPU).
        let run = |wide: Option<*mut f32>| unsafe {
            match (half, wide) {
                (true, Some(w)) => neon::panel_wide(dst, dst_rs, a, m, b, k, w),
                (true, None) => neon::panel::<true>(dst, dst_rs, a, m, b, k),
                (false, _) => neon::panel::<false>(dst, dst_rs, a, m, b, k),
            }
        };
        if half && widen && m > MR128 {
            with_wide(|wide| run(Some(wide)));
        } else {
            run(None);
        }
        return;
    }
    if cols == NR && rows.isa == Isa::Portable {
        let run = |wide| {
            // SAFETY: as documented; `wide` holds KC·NR f32.
            unsafe { portable::panel(dst, dst_rs, rows.packed.as_ptr(), m, b, k, half, wide) }
        };
        if half && widen && m > MR_PORTABLE {
            with_wide(|wide| run(Some(wide)));
        } else {
            run(None);
        }
        return;
    }
    let weight = |kk: usize, c: usize| {
        let at = (kk * NR + c) * size;
        if half {
            f16_value(u16::from_le_bytes([b[at], b[at + 1]]))
        } else {
            f32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
        }
    };
    for r in 0..m {
        // SAFETY: as documented.
        let row = unsafe { std::slice::from_raw_parts_mut(dst.add(r * dst_rs), cols) };
        let a = &rows.x[r * rows.x_rs..r * rows.x_rs + k];
        for (kk, a) in a.iter().enumerate() {
            for (c, d) in row.iter_mut().enumerate() {
                *d += a * weight(kk, c);
            }
        }
    }
}

/// The portable kernel: plain code the compiler vectorises for the
/// target's baseline. A panel is taken 8 columns at a time (two 4-lane
/// vectors), 4 rows a tile.
mod portable {
    use super::{KC, MR_PORTABLE, NR};

    /// An f16 weight as f32, without branches (so loops over it vectorise):
    /// the magnitude bits moved into an f32 and scaled by 2^112 re-bias the
    /// exponent, subnormals included. Weights are finite.
    #[inline(always)]
    fn widen(h: u16) -> f32 {
        let h = u32::from(h);
        let value = f32::from_bits((h & 0x7fff) << 13) * f32::from_bits(0x7780_0000);
        f32::from_bits(value.to_bits() | ((h & 0x8000) << 16))
    }

    /// `a` is the packed activations (tiles of MR_PORTABLE rows); `b` a
    /// panel of f32 or (`half`) f16 weights. With `wide` (KC·NR f32), f16
    /// weights are widened there a block at a time, for all row tiles.
    ///
    /// # Safety
    /// As `panel_product` documents, for a whole panel.
    #[allow(clippy::too_many_arguments)]
    pub(super) unsafe fn panel(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        m: usize,
        b: &[u8],
        k: usize,
        half: bool,
        wide: Option<*mut f32>,
    ) {
        for kb in (0..k).step_by(KC) {
            let kc = KC.min(k - kb);
            let block = &b[kb * NR * if half { 2 } else { 4 }..];
            let widened;
            let weights = match (half, wide) {
                (false, _) => {
                    // SAFETY: panels start on cache lines (f32 alignment)
                    // and hold f32 values as bytes.
                    let (head, f32s, _) = unsafe { block[..kc * NR * 4].align_to::<f32>() };
                    assert!(head.is_empty());
                    Weights::F32(f32s)
                }
                (true, None) => Weights::F16(block[..kc * NR * 2].as_chunks::<2>().0),
                (true, Some(wide)) => {
                    // SAFETY: the buffer holds KC·NR f32, only this call's.
                    widened = unsafe { std::slice::from_raw_parts_mut(wide, kc * NR) };
                    for (w, h) in widened.iter_mut().zip(block.as_chunks::<2>().0) {
                        *w = widen(u16::from_le_bytes(*h));
                    }
                    Weights::Wide(widened)
                }
            };
            for r0 in (0..m).step_by(MR_PORTABLE) {
                // SAFETY: tile r0 / MR_PORTABLE of a starts at r0·k (tiles
                // of MR_PORTABLE rows of k), step kb·MR_PORTABLE.
                let a = unsafe {
                    std::slice::from_raw_parts(a.add(r0 * k + kb * MR_PORTABLE), kc * MR_PORTABLE)
                };
                let rows = (m - r0).min(MR_PORTABLE);
                for c0 in (0..NR).step_by(8) {
                    let d = dst.wrapping_add(r0 * dst_rs + c0);
                    // SAFETY: rows r0..r0+rows of dst, columns c0..c0+8.
                    unsafe {
                        match weights {
                            Weights::F32(w) | Weights::Wide(w) => {
                                tile(d, dst_rs, a, |at| w[at], c0, rows)
                            }
                            Weights::F16(w) => tile(
                                d,
                                dst_rs,
                                a,
                                |at| widen(u16::from_le_bytes(w[at])),
                                c0,
                                rows,
                            ),
                        }
                    }
                }
            }
        }
    }

    /// A block of a panel's weights, as stored or widened.
    enum Weights<'a> {
        F32(&'a [f32]),
        F16(&'a [[u8; 2]]),
        Wide(&'a [f32]),
    }

    /// MR_PORTABLE rows (`rows` real) of 8 columns from `c0`; `w(i)` is the
    /// block's weight i (step i / NR, column i % NR).
    ///
    /// # Safety
    /// `dst` valid for `rows` rows (stride `dst_rs`) of 8 columns.
    #[inline(always)]
    unsafe fn tile(
        dst: *mut f32,
        dst_rs: usize,
        a: &[f32],
        w: impl Fn(usize) -> f32,
        c0: usize,
        rows: usize,
    ) {
        let mut acc = [[0.0f32; 8]; MR_PORTABLE];
        for (r, acc) in acc.iter_mut().enumerate().take(rows) {
            // SAFETY: as documented.
            *acc = unsafe { dst.add(r * dst_rs).cast::<[f32; 8]>().read_unaligned() };
        }
        let steps = a.len() / MR_PORTABLE;
        for (kk, x) in a
            .as_chunks::<MR_PORTABLE>()
            .0
            .iter()
            .enumerate()
            .take(steps)
        {
            let at = kk * NR + c0;
            let bv: [f32; 8] = std::array::from_fn(|j| w(at + j));
            for (acc, x) in acc.iter_mut().zip(x) {
                for (o, b) in acc.iter_mut().zip(bv) {
                    *o += x * b;
                }
            }
        }
        for (r, acc) in acc.iter().enumerate().take(rows) {
            // SAFETY: as documented.
            unsafe { dst.add(r * dst_rs).cast::<[f32; 8]>().write_unaligned(*acc) };
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use std::arch::x86_64::*;

    use super::{KC, Low, MR_DOT, MR256, MR512, NR};

    /// The remainder tile of `m - r` rows (fewer than a full tile); `H`
    /// is the enclosing function's weight format.
    macro_rules! remainder {
        ($rows:expr, $tile:ident, H, $args:tt, $($n:literal)*) => {
            match $rows {
                0 => {}
                $($n => $tile::<$n, H> $args,)*
                _ => unreachable!(),
            }
        };
        ($rows:expr, $tile:ident, false, $args:tt, $($n:literal)*) => {
            match $rows {
                0 => {}
                $($n => $tile::<$n, false> $args,)*
                _ => unreachable!(),
            }
        };
        ($rows:expr, $tile:ident, $args:tt, $($n:literal)*) => {
            match $rows {
                0 => {}
                $($n => $tile::<$n> $args,)*
                _ => unreachable!(),
            }
        };
    }

    /// [`f16_bits`](super::f16_bits) of each value, 8 at a time
    /// (`vcvtps2ph`, rounding to nearest even).
    ///
    /// # Safety
    /// The CPU has F16C; `out` holds as many values as `values`.
    #[target_feature(enable = "avx,f16c")]
    pub(super) unsafe fn halves(out: &mut [u16], values: &[f32]) {
        let ((v, v_rest), (h, h_rest)) = (values.as_chunks::<8>(), out.as_chunks_mut::<8>());
        for (v, h) in v.iter().zip(h) {
            // SAFETY: 8 values each.
            unsafe {
                let x = _mm256_loadu_ps(v.as_ptr());
                let bits = _mm256_cvtps_ph::<_MM_FROUND_TO_NEAREST_INT>(x);
                _mm_storeu_si128(h.as_mut_ptr().cast(), bits);
            }
        }
        for (h, v) in h_rest.iter_mut().zip(v_rest) {
            *h = super::f16_bits(*v);
        }
    }

    /// 16 weights of a panel row as f32.
    #[target_feature(enable = "avx512f")]
    #[inline]
    unsafe fn load16<const H: bool>(p: *const u8) -> __m512 {
        // SAFETY: the caller keeps 16 elements in bounds.
        unsafe {
            if H {
                _mm512_cvtph_ps(_mm256_loadu_si256(p.cast()))
            } else {
                _mm512_loadu_ps(p.cast())
            }
        }
    }

    /// `a` is the packed activations (tiles of MR512 rows); `b` a panel of
    /// f32 or (H) f16 weights.
    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn panel_avx512<const H: bool>(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        m: usize,
        b: *const u8,
        k: usize,
    ) {
        const MR: usize = MR512;
        let size = if H { 2 } else { 4 };
        // SAFETY (all tiles): rows r..r+R are below m, panel rows
        // kb..kb+kc below k; tile t of a starts at t·MR·k = r·k.
        unsafe {
            for kb in (0..k).step_by(KC) {
                let kc = KC.min(k - kb);
                let bk = b.add(kb * NR * size);
                let mut r = 0;
                while r + MR <= m {
                    tile512::<MR, H>(dst.add(r * dst_rs), dst_rs, a.add(r * k + kb * MR), bk, kc);
                    r += MR;
                }
                let (d, ar) = (dst.add(r * dst_rs), a.add(r * k + kb * MR));
                remainder!(m - r, tile512, H, (d, dst_rs, ar, bk, kc), 1 2 3 4 5 6 7 8 9 10 11);
            }
        }
    }

    /// As [`panel_avx512`] for f16 weights, widened a block at a time into
    /// `wide` (KC·NR f32) for all row tiles. (A function of its own, so the
    /// f32 kernels compile as before.)
    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn panel_avx512_wide(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        m: usize,
        b: *const u8,
        k: usize,
        wide: *mut f32,
    ) {
        const MR: usize = MR512;
        // SAFETY: as panel_avx512; `wide` holds KC·NR f32, 64-byte aligned.
        unsafe {
            for kb in (0..k).step_by(KC) {
                let kc = KC.min(k - kb);
                let bk = b.add(kb * NR * 2);
                for i in (0..kc * NR).step_by(16) {
                    _mm512_store_ps(wide.add(i), load16::<true>(bk.add(i * 2)));
                }
                let mut r = 0;
                while r + MR <= m {
                    let ar = a.add(r * k + kb * MR);
                    tile512::<MR, false>(dst.add(r * dst_rs), dst_rs, ar, wide.cast(), kc);
                    r += MR;
                }
                let (d, ar, w) = (dst.add(r * dst_rs), a.add(r * k + kb * MR), wide.cast());
                remainder!(m - r, tile512, false, (d, dst_rs, ar, w, kc), 1 2 3 4 5 6 7 8 9 10 11);
            }
        }
    }

    #[target_feature(enable = "avx512f")]
    #[inline]
    unsafe fn tile512<const R: usize, const H: bool>(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        b: *const u8,
        kc: usize,
    ) {
        let size = if H { 2 } else { 4 };
        // SAFETY: the caller keeps R rows of dst (NR columns), kc packed
        // steps of a and kc panel rows of b in bounds.
        unsafe {
            let mut acc = [[_mm512_setzero_ps(); 2]; R];
            for (r, acc) in acc.iter_mut().enumerate() {
                acc[0] = _mm512_loadu_ps(dst.add(r * dst_rs));
                acc[1] = _mm512_loadu_ps(dst.add(r * dst_rs + 16));
            }
            for kk in 0..kc {
                let b0 = load16::<H>(b.add(kk * NR * size));
                let b1 = load16::<H>(b.add((kk * NR + 16) * size));
                for (r, acc) in acc.iter_mut().enumerate() {
                    let x = _mm512_set1_ps(*a.add(kk * MR512 + r));
                    acc[0] = _mm512_fmadd_ps(x, b0, acc[0]);
                    acc[1] = _mm512_fmadd_ps(x, b1, acc[1]);
                }
            }
            for (r, acc) in acc.iter().enumerate() {
                _mm512_storeu_ps(dst.add(r * dst_rs), acc[0]);
                _mm512_storeu_ps(dst.add(r * dst_rs + 16), acc[1]);
            }
        }
    }

    /// 8 weights of a panel row as f32.
    #[target_feature(enable = "avx2,fma,f16c")]
    #[inline]
    unsafe fn load8<const H: bool>(p: *const u8) -> __m256 {
        // SAFETY: the caller keeps 8 elements in bounds.
        unsafe {
            if H {
                _mm256_cvtph_ps(_mm_loadu_si128(p.cast()))
            } else {
                _mm256_loadu_ps(p.cast())
            }
        }
    }

    /// `a` is the packed activations (tiles of MR256 rows).
    #[target_feature(enable = "avx2,fma,f16c")]
    pub(super) unsafe fn panel_avx2<const H: bool>(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        m: usize,
        b: *const u8,
        k: usize,
    ) {
        const MR: usize = MR256;
        let size = if H { 2 } else { 4 };
        // SAFETY: as panel_avx512; half is 0 or 16 of the NR columns.
        unsafe {
            for kb in (0..k).step_by(KC) {
                let kc = KC.min(k - kb);
                for half in [0, 16] {
                    let bk = b.add((kb * NR + half) * size);
                    let mut r = 0;
                    while r + MR <= m {
                        tile256::<MR, H>(
                            dst.add(r * dst_rs + half),
                            dst_rs,
                            a.add(r * k + kb * MR),
                            bk,
                            kc,
                        );
                        r += MR;
                    }
                    let (d, ar) = (dst.add(r * dst_rs + half), a.add(r * k + kb * MR));
                    remainder!(m - r, tile256, H, (d, dst_rs, ar, bk, kc), 1 2 3 4 5);
                }
            }
        }
    }

    /// As [`panel_avx2`] for f16 weights widened a block at a time (see
    /// [`panel_avx512_wide`]).
    #[target_feature(enable = "avx2,fma,f16c")]
    pub(super) unsafe fn panel_avx2_wide(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        m: usize,
        b: *const u8,
        k: usize,
        wide: *mut f32,
    ) {
        const MR: usize = MR256;
        // SAFETY: as panel_avx512_wide.
        unsafe {
            for kb in (0..k).step_by(KC) {
                let kc = KC.min(k - kb);
                let bk = b.add(kb * NR * 2);
                for i in (0..kc * NR).step_by(8) {
                    _mm256_store_ps(wide.add(i), load8::<true>(bk.add(i * 2)));
                }
                for half in [0, 16] {
                    let bk = wide.add(half).cast::<u8>();
                    let mut r = 0;
                    while r + MR <= m {
                        let ar = a.add(r * k + kb * MR);
                        tile256::<MR, false>(dst.add(r * dst_rs + half), dst_rs, ar, bk, kc);
                        r += MR;
                    }
                    let (d, ar) = (dst.add(r * dst_rs + half), a.add(r * k + kb * MR));
                    remainder!(m - r, tile256, false, (d, dst_rs, ar, bk, kc), 1 2 3 4 5);
                }
            }
        }
    }

    #[target_feature(enable = "avx2,fma,f16c")]
    #[inline]
    unsafe fn tile256<const R: usize, const H: bool>(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        b: *const u8,
        kc: usize,
    ) {
        let size = if H { 2 } else { 4 };
        // SAFETY: as tile512, for 16 columns.
        unsafe {
            let mut acc = [[_mm256_setzero_ps(); 2]; R];
            for (r, acc) in acc.iter_mut().enumerate() {
                acc[0] = _mm256_loadu_ps(dst.add(r * dst_rs));
                acc[1] = _mm256_loadu_ps(dst.add(r * dst_rs + 8));
            }
            for kk in 0..kc {
                let b0 = load8::<H>(b.add(kk * NR * size));
                let b1 = load8::<H>(b.add((kk * NR + 8) * size));
                for (r, acc) in acc.iter_mut().enumerate() {
                    let x = _mm256_set1_ps(*a.add(kk * MR256 + r));
                    acc[0] = _mm256_fmadd_ps(x, b0, acc[0]);
                    acc[1] = _mm256_fmadd_ps(x, b1, acc[1]);
                }
            }
            for (r, acc) in acc.iter().enumerate() {
                _mm256_storeu_ps(dst.add(r * dst_rs), acc[0]);
                _mm256_storeu_ps(dst.add(r * dst_rs + 8), acc[1]);
            }
        }
    }

    /// One int8 panel for all rows: `dst += sx[r]·sw[c]·Σ q·w + min[r]·sw[c]·Σ w`.
    #[target_feature(enable = "avx512f,avx512vnni")]
    pub(super) unsafe fn panel_vnni(
        dst: *mut f32,
        dst_rs: usize,
        rows: &Low<u8>,
        b: *const u8,
        scales: &[f32],
        sums: &[f32],
    ) {
        let (m, k4) = (rows.m, rows.k_pad / 4);
        let a = rows.packed.as_ptr();
        // SAFETY: rows r..r+R are below m; tile t of a starts at
        // t·MR_DOT·k4·4 bytes; scales and sums hold NR columns.
        unsafe {
            let sw = [
                _mm512_loadu_ps(scales.as_ptr()),
                _mm512_loadu_ps(scales.as_ptr().add(16)),
            ];
            let offset = [
                _mm512_loadu_ps(sums.as_ptr()),
                _mm512_loadu_ps(sums.as_ptr().add(16)),
            ];
            let mut r = 0;
            while r + MR_DOT <= m {
                tile_vnni::<MR_DOT>(
                    dst.add(r * dst_rs),
                    dst_rs,
                    a.add(r * k4 * 4),
                    &rows.scales[r..],
                    &rows.mins[r..],
                    b,
                    k4,
                    sw,
                    offset,
                );
                r += MR_DOT;
            }
            let (d, ar, sx, mins) = (
                dst.add(r * dst_rs),
                a.add(r * k4 * 4),
                &rows.scales[r..],
                &rows.mins[r..],
            );
            remainder!(m - r, tile_vnni, (d, dst_rs, ar, sx, mins, b, k4, sw, offset), 1 2 3 4 5 6 7 8 9 10 11);
        }
    }

    #[target_feature(enable = "avx512f,avx512vnni")]
    #[inline]
    #[allow(clippy::too_many_arguments)]
    unsafe fn tile_vnni<const R: usize>(
        dst: *mut f32,
        dst_rs: usize,
        a: *const u8,
        sx: &[f32],
        mins: &[f32],
        b: *const u8,
        k4: usize,
        sw: [__m512; 2],
        offset: [__m512; 2],
    ) {
        // SAFETY: the caller keeps R rows of dst, k4 packed steps of a and
        // b in bounds.
        unsafe {
            let mut acc = [[_mm512_setzero_si512(); 2]; R];
            for step in 0..k4 {
                let b0 = _mm512_loadu_si512(b.add(step * NR * 4).cast());
                let b1 = _mm512_loadu_si512(b.add(step * NR * 4 + 64).cast());
                for (r, acc) in acc.iter_mut().enumerate() {
                    let x = _mm512_set1_epi32(
                        a.add((step * MR_DOT + r) * 4)
                            .cast::<i32>()
                            .read_unaligned(),
                    );
                    acc[0] = _mm512_dpbusd_epi32(acc[0], x, b0);
                    acc[1] = _mm512_dpbusd_epi32(acc[1], x, b1);
                }
            }
            for (r, acc) in acc.iter().enumerate() {
                let (s, lo) = (_mm512_set1_ps(sx[r]), _mm512_set1_ps(mins[r]));
                for h in 0..2 {
                    let v = _mm512_cvtepi32_ps(acc[h]);
                    let p = dst.add(r * dst_rs + h * 16);
                    let with_offset = _mm512_fmadd_ps(lo, offset[h], _mm512_loadu_ps(p));
                    _mm512_storeu_ps(p, _mm512_fmadd_ps(v, _mm512_mul_ps(s, sw[h]), with_offset));
                }
            }
        }
    }

    /// One bf16 panel for all rows with AVX-512 BF16: `a` is the packed
    /// activations (tiles of MR_DOT rows, inputs in pairs), `b` the panel
    /// (inputs in pairs), both `k_pad` inputs.
    #[target_feature(enable = "avx512f,avx512bf16")]
    pub(super) unsafe fn panel_bf16(
        dst: *mut f32,
        dst_rs: usize,
        a: *const u16,
        m: usize,
        b: *const u8,
        k_pad: usize,
    ) {
        let steps = k_pad / 2;
        // SAFETY: rows r..r+R are below m; tile t of a starts at
        // t·MR_DOT·k_pad values.
        unsafe {
            let mut r = 0;
            while r + MR_DOT <= m {
                tile_bf16::<MR_DOT>(dst.add(r * dst_rs), dst_rs, a.add(r * k_pad), b, steps);
                r += MR_DOT;
            }
            let (d, ar) = (dst.add(r * dst_rs), a.add(r * k_pad));
            remainder!(m - r, tile_bf16, (d, dst_rs, ar, b, steps), 1 2 3 4 5 6 7 8 9 10 11);
        }
    }

    #[target_feature(enable = "avx512f,avx512bf16")]
    #[inline]
    unsafe fn tile_bf16<const R: usize>(
        dst: *mut f32,
        dst_rs: usize,
        a: *const u16,
        b: *const u8,
        steps: usize,
    ) {
        // SAFETY: the caller keeps R rows of dst (NR columns), `steps`
        // pairs of a's tile and of the panel in bounds.
        unsafe {
            let mut acc = [[_mm512_setzero_ps(); 2]; R];
            for (r, acc) in acc.iter_mut().enumerate() {
                acc[0] = _mm512_loadu_ps(dst.add(r * dst_rs));
                acc[1] = _mm512_loadu_ps(dst.add(r * dst_rs + 16));
            }
            for step in 0..steps {
                // NR columns' pairs: 128 bytes a step.
                let b0: __m512bh =
                    std::mem::transmute(_mm512_loadu_si512(b.add(step * NR * 4).cast()));
                let b1: __m512bh =
                    std::mem::transmute(_mm512_loadu_si512(b.add(step * NR * 4 + 64).cast()));
                for (r, acc) in acc.iter_mut().enumerate() {
                    let pair = a
                        .add((step * MR_DOT + r) * 2)
                        .cast::<i32>()
                        .read_unaligned();
                    let x: __m512bh = std::mem::transmute(_mm512_set1_epi32(pair));
                    acc[0] = _mm512_dpbf16_ps(acc[0], x, b0);
                    acc[1] = _mm512_dpbf16_ps(acc[1], x, b1);
                }
            }
            for (r, acc) in acc.iter().enumerate() {
                _mm512_storeu_ps(dst.add(r * dst_rs), acc[0]);
                _mm512_storeu_ps(dst.add(r * dst_rs + 16), acc[1]);
            }
        }
    }
}

/// Intel AMX, with inline assembly (the standard library's AMX intrinsics
/// are not stable yet). A panel is two 16-column tiles of results; rows go
/// 32 at a time (2 × 2 result tiles, of the 8 tile registers), the inputs
/// a tile step at a time (64 bytes of a row: 32 bf16 or 64 bytes).
#[cfg(target_arch = "x86_64")]
mod amx {
    use std::arch::asm;
    use std::arch::x86_64::*;

    use super::{NR, Scales};

    /// Tile palette 1, every tile 16 rows of 64 bytes: tmm0–3 results,
    /// tmm4–5 activations, tmm6–7 weights.
    #[repr(C, align(64))]
    struct Config([u8; 64]);

    const CONFIG: Config = {
        let mut c = [0u8; 64];
        c[0] = 1;
        let mut t = 0;
        while t < 8 {
            c[16 + 2 * t] = 64;
            c[48 + t] = 16;
            t += 1;
        }
        Config(c)
    };

    /// The products of a step for one or two row tiles (`a`, `a` + 16 rows)
    /// with the panel's two column tiles (`b`, `b` + 64 bytes), rows of the
    /// panel 128 bytes apart: bf16 pairs or (INT8) unsigned × signed bytes.
    macro_rules! step {
        ($op:literal, $two:expr, $a:expr, $a_rs:expr, $b:expr) => {
            if $two {
                asm!(
                    "tileloadd tmm4, [{a} + {a_rs}*1]",
                    "tileloadd tmm5, [{a1} + {a_rs}*1]",
                    "tileloadd tmm6, [{b} + {b_rs}*1]",
                    "tileloadd tmm7, [{b} + {b_rs}*1 + 64]",
                    concat!($op, " tmm0, tmm4, tmm6"),
                    concat!($op, " tmm1, tmm4, tmm7"),
                    concat!($op, " tmm2, tmm5, tmm6"),
                    concat!($op, " tmm3, tmm5, tmm7"),
                    a = in(reg) $a,
                    a1 = in(reg) $a.cast::<u8>().add(16 * $a_rs),
                    a_rs = in(reg) $a_rs,
                    b = in(reg) $b,
                    b_rs = in(reg) NR * 4,
                    options(nostack, readonly),
                )
            } else {
                asm!(
                    "tileloadd tmm4, [{a} + {a_rs}*1]",
                    "tileloadd tmm6, [{b} + {b_rs}*1]",
                    "tileloadd tmm7, [{b} + {b_rs}*1 + 64]",
                    concat!($op, " tmm0, tmm4, tmm6"),
                    concat!($op, " tmm1, tmm4, tmm7"),
                    a = in(reg) $a,
                    a_rs = in(reg) $a_rs,
                    b = in(reg) $b,
                    b_rs = in(reg) NR * 4,
                    options(nostack, readonly),
                )
            }
        };
    }

    /// One panel for all rows: bf16 (`dst += a·b`) or, with INT8, bytes
    /// (`dst += sx·sw·(a·b) + min·sums`, `scales` holding each row's scale
    /// and minimum and each column's scale and sum). `a` holds the rows
    /// whole (`k_pad` inputs; rows up to a multiple of 16, past m zero).
    ///
    /// # Safety
    /// The CPU has AMX-BF16 (AMX-INT8 with INT8) and this process its tile
    /// data (`cpu::dots`); `b` a panel of `k_pad` inputs; `dst` valid for m
    /// rows (stride `dst_rs`) of NR columns; with INT8, `scales` given.
    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn panel<const INT8: bool>(
        dst: *mut f32,
        dst_rs: usize,
        a: *const u8,
        m: usize,
        b: *const u8,
        k_pad: usize,
        scales: Scales,
    ) {
        let size = if INT8 { 1 } else { 2 };
        let a_rs = k_pad * size;
        let steps = a_rs / 64;
        // SAFETY: as documented: the tile loads read rows r0..r0+32 (or 16)
        // of a, all inside its padded rows, and 16 rows of 128 bytes of the
        // panel per step; results are written to dst's rows below m only.
        unsafe {
            asm!("ldtilecfg [{}]", in(reg) &CONFIG, options(nostack, readonly));
            for r0 in (0..m).step_by(32) {
                let two = r0 + 16 < m;
                zero();
                let a = a.add(r0 * a_rs);
                for s in 0..steps {
                    let (a, b) = (a.add(s * 64), b.add(s * 16 * NR * 4));
                    if INT8 {
                        step!("tdpbusd", two, a, a_rs, b);
                    } else {
                        step!("tdpbf16ps", two, a, a_rs, b);
                    }
                }
                results::<INT8>(dst, dst_rs, r0, m, scales);
            }
            // Back to the initial state, so the thread's tile data need not
            // be saved and restored (nor keep the core from deeper sleep).
            asm!("tilerelease", options(nostack, nomem));
        }
    }

    /// Zero the result tiles.
    ///
    /// # Safety
    /// Tiles configured.
    #[inline(always)]
    unsafe fn zero() {
        // SAFETY: as documented.
        unsafe {
            asm!(
                "tilezero tmm0",
                "tilezero tmm1",
                "tilezero tmm2",
                "tilezero tmm3",
                options(nostack, nomem)
            )
        };
    }

    /// Add the result tiles of rows `r0..r0 + 32` (those below m) to dst:
    /// as they are, or (INT8) scaled as [`panel`] describes, the way the
    /// VNNI kernel does, for the same results.
    ///
    /// # Safety
    /// Tiles configured; `dst` valid for m rows (stride `dst_rs`) of NR
    /// columns; with INT8, `scales` given.
    #[target_feature(enable = "avx512f")]
    unsafe fn results<const INT8: bool>(
        dst: *mut f32,
        dst_rs: usize,
        r0: usize,
        m: usize,
        scales: Scales,
    ) {
        // The 4 tiles of 16 × 16, stored.
        let mut c = [[0.0f32; 256]; 4];
        // SAFETY: as documented; each tile stores 16 rows of 64 bytes into
        // its 1 KiB of c.
        unsafe {
            asm!(
                "tilestored [{c0} + {rs}*1], tmm0",
                "tilestored [{c1} + {rs}*1], tmm1",
                "tilestored [{c2} + {rs}*1], tmm2",
                "tilestored [{c3} + {rs}*1], tmm3",
                c0 = in(reg) c[0].as_mut_ptr(),
                c1 = in(reg) c[1].as_mut_ptr(),
                c2 = in(reg) c[2].as_mut_ptr(),
                c3 = in(reg) c[3].as_mut_ptr(),
                rs = in(reg) 64usize,
                options(nostack),
            );
            for r in r0..m.min(r0 + 32) {
                let tile = if r - r0 < 16 { 0 } else { 2 };
                for h in 0..2 {
                    let v = c[tile + h].as_ptr().add((r - r0) % 16 * 16);
                    let p = dst.add(r * dst_rs + 16 * h);
                    let value = match scales {
                        Some((sx, mins, sw, sums)) if INT8 => {
                            let v = _mm512_cvtepi32_ps(_mm512_loadu_si512(v.cast()));
                            let s = _mm512_set1_ps(sx[r]);
                            let lo = _mm512_set1_ps(mins[r]);
                            let sw = _mm512_loadu_ps(sw.as_ptr().add(16 * h));
                            let offset = _mm512_loadu_ps(sums.as_ptr().add(16 * h));
                            let with_offset = _mm512_fmadd_ps(lo, offset, _mm512_loadu_ps(p));
                            _mm512_fmadd_ps(v, _mm512_mul_ps(s, sw), with_offset)
                        }
                        _ => _mm512_add_ps(_mm512_loadu_ps(p), _mm512_loadu_ps(v)),
                    };
                    _mm512_storeu_ps(p, value);
                }
            }
        }
    }

    /// One f16 panel for all rows in three bf16 products: the activations
    /// as a sum `hi + lo` of two bf16 values (16 significant bits) and the
    /// weights too (exactly: an f16 value's 11 bits fit in two bf16), so
    /// `x·w ≈ hi·hi + hi·lo + lo·hi`, short of f32 only by `lo·lo`, under
    /// 2⁻¹⁶ of the product. `a_hi` and `a_lo` hold the rows whole, as for
    /// [`panel`]; the panel's weights are split into `b` (two panels of
    /// `k_pad` inputs in pairs, `hi` then `lo`) first.
    ///
    /// # Safety
    /// The CPU has AMX-BF16 and AVX-512 BF16, and this process its tile
    /// data; `panel` holds an f16 panel of `k` inputs; `b` 2 · k_pad · NR
    /// values; `dst` valid for m rows (stride `dst_rs`) of NR columns.
    #[target_feature(enable = "avx512f,avx512bw,avx512bf16,f16c")]
    #[allow(clippy::too_many_arguments)]
    pub(super) unsafe fn panel_bf16x3(
        dst: *mut f32,
        dst_rs: usize,
        a_hi: *const u16,
        a_lo: *const u16,
        m: usize,
        panel: *const u8,
        k: usize,
        k_pad: usize,
        b: *mut u16,
    ) {
        let a_rs = k_pad * 2;
        let (b_hi, b_lo) = (b, b.wrapping_add(k_pad * NR));
        // SAFETY: as documented, and as for [`panel`].
        unsafe {
            split_f16(panel, k, k_pad, b_hi, b_lo);
            asm!("ldtilecfg [{}]", in(reg) &CONFIG, options(nostack, readonly));
            for r0 in (0..m).step_by(32) {
                let two = r0 + 16 < m;
                zero();
                let (a_hi, a_lo) = (a_hi.add(r0 * k_pad), a_lo.add(r0 * k_pad));
                for s in 0..k_pad / 32 {
                    let (ah, al) = (a_hi.add(s * 32), a_lo.add(s * 32));
                    let (bh, bl) = (b_hi.add(s * 16 * NR * 2), b_lo.add(s * 16 * NR * 2));
                    // hi·hi, hi·lo, lo·hi: the activations' and the weights'
                    // hi tiles each serve two of them.
                    step!("tdpbf16ps", two, ah, a_rs, bh);
                    step!("tdpbf16ps", two, ah, a_rs, bl);
                    step!("tdpbf16ps", two, al, a_rs, bh);
                }
                results::<false>(dst, dst_rs, r0, m, None);
            }
            asm!("tilerelease", options(nostack, nomem));
        }
    }

    /// An f16 panel (`k` rows of NR) as `hi + lo`, two bf16 panels of
    /// `k_pad` inputs in pairs (rows past k zero).
    ///
    /// # Safety
    /// The features; `panel` holds k rows of NR f16 values, `hi` and `lo`
    /// k_pad · NR values each.
    #[target_feature(enable = "avx512f,avx512bw,avx512bf16,f16c")]
    unsafe fn split_f16(panel: *const u8, k: usize, k_pad: usize, hi: *mut u16, lo: *mut u16) {
        // Interleave 16 values of one row with 16 of the next: (r0 c, r1 c).
        let pairs = _mm512_set_epi16(
            31, 15, 30, 14, 29, 13, 28, 12, 27, 11, 26, 10, 25, 9, 24, 8, 23, 7, 22, 6, 21, 5, 20,
            4, 19, 3, 18, 2, 17, 1, 16, 0,
        );
        // SAFETY: as documented: rows below k of the panel, steps below
        // k_pad / 2 of hi and lo.
        unsafe {
            let row = |kk: usize, h: usize| {
                if kk < k {
                    _mm512_cvtph_ps(_mm256_loadu_si256(panel.add((kk * NR + 16 * h) * 2).cast()))
                } else {
                    _mm512_setzero_ps()
                }
            };
            let widen = |b: __m256bh| {
                _mm512_castsi512_ps(_mm512_slli_epi32::<16>(_mm512_cvtepu16_epi32(
                    std::mem::transmute::<__m256bh, __m256i>(b),
                )))
            };
            let join = |a: __m256bh, b: __m256bh| {
                let a = std::mem::transmute::<__m256bh, __m256i>(a);
                let b = std::mem::transmute::<__m256bh, __m256i>(b);
                _mm512_permutexvar_epi16(
                    pairs,
                    _mm512_inserti64x4::<1>(_mm512_castsi256_si512(a), b),
                )
            };
            for s in 0..k_pad / 2 {
                for h in 0..2 {
                    let (r0, r1) = (row(2 * s, h), row(2 * s + 1, h));
                    let (h0, h1) = (_mm512_cvtneps_pbh(r0), _mm512_cvtneps_pbh(r1));
                    let l0 = _mm512_cvtneps_pbh(_mm512_sub_ps(r0, widen(h0)));
                    let l1 = _mm512_cvtneps_pbh(_mm512_sub_ps(r1, widen(h1)));
                    let at = (s * NR + 16 * h) * 2;
                    _mm512_storeu_si512(hi.add(at).cast(), join(h0, h1));
                    _mm512_storeu_si512(lo.add(at).cast(), join(l0, l1));
                }
            }
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod neon {
    use std::arch::aarch64::*;
    use std::arch::asm;

    use super::{KC, MR_MMLA, MR_SDOT, MR128, NR, Scales};

    /// A tile of `min(rows, MR128)` rows (the last may have fewer).
    macro_rules! rows {
        ($rows:expr, $tile:ident, $h:tt, $args:tt) => {
            match $rows {
                1 => $tile::<$h, 1> $args,
                2 => $tile::<$h, 2> $args,
                3 => $tile::<$h, 3> $args,
                4 => $tile::<$h, 4> $args,
                5 => $tile::<$h, 5> $args,
                _ => $tile::<$h, MR128> $args,
            }
        };
    }

    /// [`f16_bits`](super::f16_bits) of each value, 4 at a time (`fcvtn`,
    /// in every AArch64 CPU, rounding as FPCR says: to nearest even unless
    /// a program changed it; assembly as for `load4`).
    ///
    /// # Safety
    /// `out` holds as many values as `values`.
    pub(super) unsafe fn halves(out: &mut [u16], values: &[f32]) {
        let ((v, v_rest), (h, h_rest)) = (values.as_chunks::<4>(), out.as_chunks_mut::<4>());
        for (v, h) in v.iter().zip(h) {
            // SAFETY: 4 values each.
            unsafe {
                let x = vld1q_f32(v.as_ptr());
                let bits: uint16x4_t;
                asm!(
                    "fcvtn {0:v}.4h, {1:v}.4s",
                    out(vreg) bits,
                    in(vreg) x,
                    options(pure, nomem, nostack),
                );
                vst1_u16(h.as_mut_ptr(), bits);
            }
        }
        for (h, v) in h_rest.iter_mut().zip(v_rest) {
            *h = super::f16_bits(*v);
        }
    }

    /// Four f16 weights as f32 (`fcvtl`, in every AArch64 CPU; inline
    /// assembly, as Rust's intrinsic for it asks for the FP16 extension,
    /// which half-precision arithmetic needs and conversions do not).
    #[inline(always)]
    unsafe fn load4<const H: bool>(p: *const u8) -> float32x4_t {
        // SAFETY: the caller keeps 4 elements in bounds.
        unsafe {
            if H {
                let half = vld1_u16(p.cast());
                let value: float32x4_t;
                asm!(
                    "fcvtl {0:v}.4s, {1:v}.4h",
                    out(vreg) value,
                    in(vreg) half,
                    options(pure, nomem, nostack),
                );
                value
            } else {
                vld1q_f32(p.cast())
            }
        }
    }

    /// `a` is the packed activations (tiles of MR128 rows); a panel is
    /// taken 16 columns at a time.
    ///
    /// # Safety
    /// As `panel_product` documents.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn panel<const H: bool>(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        m: usize,
        b: *const u8,
        k: usize,
    ) {
        let size = if H { 2 } else { 4 };
        // SAFETY: rows r..r+R are below m; panel rows kb..kb+kc below k;
        // tile t of a starts at t·MR128·k.
        unsafe {
            for kb in (0..k).step_by(KC) {
                let kc = KC.min(k - kb);
                for half in [0, 16] {
                    let bk = b.add((kb * NR + half) * size);
                    let mut r = 0;
                    while r < m {
                        let (d, ar) = (dst.add(r * dst_rs + half), a.add(r * k + kb * MR128));
                        rows!(m - r, tile, H, (d, dst_rs, ar, bk, kc));
                        r += MR128;
                    }
                }
            }
        }
    }

    /// As [`panel`] for f16 weights, widened a block at a time into `wide`
    /// (KC·NR f32) for all row tiles.
    ///
    /// # Safety
    /// As `panel_product` documents; `wide` holds KC·NR f32.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn panel_wide(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        m: usize,
        b: *const u8,
        k: usize,
        wide: *mut f32,
    ) {
        // SAFETY: as panel.
        unsafe {
            for kb in (0..k).step_by(KC) {
                let kc = KC.min(k - kb);
                let bk = b.add(kb * NR * 2);
                for i in (0..kc * NR).step_by(4) {
                    vst1q_f32(wide.add(i), load4::<true>(bk.add(i * 2)));
                }
                for half in [0, 16] {
                    let bk = wide.add(half).cast::<u8>();
                    let mut r = 0;
                    while r < m {
                        let (d, ar) = (dst.add(r * dst_rs + half), a.add(r * k + kb * MR128));
                        rows!(m - r, tile, false, (d, dst_rs, ar, bk, kc));
                        r += MR128;
                    }
                }
            }
        }
    }

    /// R ≤ MR128 rows of 16 columns: up to 24 accumulators, four rows'
    /// inputs in one register and two in another, multiplied by lane (a
    /// last tile of fewer rows, as one text's [CLS] row, multiplies only
    /// those).
    #[target_feature(enable = "neon")]
    #[inline]
    unsafe fn tile<const H: bool, const R: usize>(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        b: *const u8,
        kc: usize,
    ) {
        let rows = R;
        let size = if H { 2 } else { 4 };
        // SAFETY: the caller keeps `rows` rows of dst (16 columns), kc
        // packed steps of a (MR128 values each; padding rows are zero) and
        // kc panel rows of b in bounds.
        unsafe {
            let mut acc = [[vdupq_n_f32(0.0); 4]; MR128];
            for (r, acc) in acc.iter_mut().enumerate().take(rows) {
                for (v, acc) in acc.iter_mut().enumerate() {
                    *acc = vld1q_f32(dst.add(r * dst_rs + 4 * v));
                }
            }
            for kk in 0..kc {
                let row = b.add(kk * NR * size);
                let bv: [float32x4_t; 4] =
                    std::array::from_fn(|v| load4::<H>(row.add(4 * v * size)));
                let x = vld1q_f32(a.add(kk * MR128));
                let y = vld1_f32(a.add(kk * MR128 + 4));
                for v in 0..4 {
                    acc[0][v] = vfmaq_laneq_f32::<0>(acc[0][v], bv[v], x);
                    if R > 1 {
                        acc[1][v] = vfmaq_laneq_f32::<1>(acc[1][v], bv[v], x);
                    }
                    if R > 2 {
                        acc[2][v] = vfmaq_laneq_f32::<2>(acc[2][v], bv[v], x);
                    }
                    if R > 3 {
                        acc[3][v] = vfmaq_laneq_f32::<3>(acc[3][v], bv[v], x);
                    }
                    if R > 4 {
                        acc[4][v] = vfmaq_lane_f32::<0>(acc[4][v], bv[v], y);
                    }
                    if R > 5 {
                        acc[5][v] = vfmaq_lane_f32::<1>(acc[5][v], bv[v], y);
                    }
                }
            }
            for (r, acc) in acc.iter().enumerate().take(rows) {
                for (v, acc) in acc.iter().enumerate() {
                    vst1q_f32(dst.add(r * dst_rs + 4 * v), *acc);
                }
            }
        }
    }

    /// One bf16 panel for all rows (`bfmmla`); see [`panel_mmla`].
    ///
    /// # Safety
    /// As [`panel_mmla`]; the CPU has BF16.
    #[target_feature(enable = "neon,bf16")]
    pub(super) unsafe fn panel_bf16(
        dst: *mut f32,
        dst_rs: usize,
        a: *const u8,
        m: usize,
        b: *const u8,
        k_pad: usize,
    ) {
        // SAFETY: as documented.
        unsafe { panel_mmla::<false>(dst, dst_rs, a, m, b, k_pad, None) }
    }

    /// One int8 panel for all rows (`usmmla`); see [`panel_mmla`].
    ///
    /// # Safety
    /// As [`panel_mmla`]; the CPU has I8MM.
    #[target_feature(enable = "neon,i8mm")]
    pub(super) unsafe fn panel_i8mm(
        dst: *mut f32,
        dst_rs: usize,
        a: *const u8,
        m: usize,
        b: *const u8,
        k_pad: usize,
        scales: Scales,
    ) {
        // SAFETY: as documented.
        unsafe { panel_mmla::<true>(dst, dst_rs, a, m, b, k_pad, scales) }
    }

    /// One int8 panel for all rows with `sdot` (signed bytes only, so the
    /// activations' bytes q are taken as q - 128 and the 128·Σw it leaves
    /// out added back to the exact integer sums, which are then those of the
    /// other int8 kernels): tiles of MR_SDOT rows × 8 columns, a weight
    /// register holding 4 columns' 4 inputs, an activation register 4 rows'
    /// (by lane).
    ///
    /// # Safety
    /// The CPU has DotProd; `a` holds tiles of MR_SDOT rows (groups of 4
    /// bytes, rows past m zero), the panel `k_pad` inputs in groups of 4;
    /// `dst` valid for m rows (stride `dst_rs`) of NR columns; `scales`
    /// given; `qsums` holds NR columns' `Σ w`.
    #[target_feature(enable = "neon,dotprod")]
    #[allow(clippy::too_many_arguments)]
    pub(super) unsafe fn panel_sdot(
        dst: *mut f32,
        dst_rs: usize,
        a: *const u8,
        m: usize,
        b: *const u8,
        k_pad: usize,
        scales: Scales,
        qsums: &[i32],
    ) {
        let (sx, mins, sw, sums) = scales.expect("int8 scales");
        let steps = k_pad / 4;
        // SAFETY: as documented; tile t of a starts at t·MR_SDOT·k_pad.
        unsafe {
            let mut r = 0;
            while r < m {
                let rows = (m - r).min(MR_SDOT);
                for c0 in (0..NR).step_by(8) {
                    let mut acc = [[vdupq_n_s32(0); 2]; MR_SDOT];
                    let at = a.add(r * k_pad);
                    for step in 0..steps {
                        let flip = vdupq_n_u8(0x80);
                        let av: [int8x16_t; 3] = std::array::from_fn(|i| {
                            vreinterpretq_s8_u8(veorq_u8(
                                vld1q_u8(at.add((step * MR_SDOT + 4 * i) * 4)),
                                flip,
                            ))
                        });
                        let bs = b.add((step * NR + c0) * 4);
                        let bv = [vld1q_s8(bs.cast()), vld1q_s8(bs.add(16).cast())];
                        macro_rules! sdot {
                            ($lane:literal) => {
                                for (i, a) in av.iter().enumerate() {
                                    for (h, b) in bv.iter().enumerate() {
                                        asm!(
                                            concat!("sdot {acc:v}.4s, {b:v}.16b, {a:v}.4b[", $lane, "]"),
                                            acc = inout(vreg) acc[4 * i + $lane][h],
                                            b = in(vreg) *b,
                                            a = in(vreg) *a,
                                            options(pure, nomem, nostack),
                                        );
                                    }
                                }
                            };
                        }
                        sdot!(0);
                        sdot!(1);
                        sdot!(2);
                        sdot!(3);
                    }
                    let back = [
                        vmulq_n_s32(vld1q_s32(qsums.as_ptr().add(c0)), 128),
                        vmulq_n_s32(vld1q_s32(qsums.as_ptr().add(c0 + 4)), 128),
                    ];
                    for (rr, acc) in acc.iter().enumerate().take(rows) {
                        let row = r + rr;
                        let min = mins[row];
                        for (h, v) in acc.iter().enumerate() {
                            let c = c0 + 4 * h;
                            let d = dst.add(row * dst_rs + c);
                            let v = vcvtq_f32_s32(vaddq_s32(*v, back[h]));
                            let w = vld1q_f32(sw.as_ptr().add(c));
                            let offset = vld1q_f32(sums.as_ptr().add(c));
                            let with_offset = vfmaq_n_f32(vld1q_f32(d), offset, min);
                            vst1q_f32(d, vfmaq_f32(with_offset, v, vmulq_n_f32(w, sx[row])));
                        }
                    }
                }
                r += MR_SDOT;
            }
        }
    }

    /// One f16 panel for all rows in three bf16 products, as AMX's
    /// [`super::amx::panel_bf16x3`] describes: `a_hi` and `a_lo` hold the
    /// activations' halves as [`panel_mmla`] reads them; the panel's weights
    /// are split into `b` (two panels of `k_pad` inputs, `hi` then `lo`)
    /// first. Each row tile takes the three products in turn, its rows in
    /// L1 meanwhile.
    ///
    /// # Safety
    /// The CPU has BF16; `panel` holds an f16 panel of `k` inputs; `b`
    /// 2 · k_pad · NR values; `dst` valid for m rows (stride `dst_rs`) of
    /// NR columns.
    #[target_feature(enable = "neon,bf16")]
    #[allow(clippy::too_many_arguments)]
    pub(super) unsafe fn panel_bf16x3(
        dst: *mut f32,
        dst_rs: usize,
        a_hi: *const u16,
        a_lo: *const u16,
        m: usize,
        panel: *const u8,
        k: usize,
        k_pad: usize,
        b: *mut u16,
    ) {
        let steps = k_pad / 4;
        // SAFETY: as documented, and as for [`panel_mmla`].
        unsafe {
            let (b_hi, b_lo) = (b, b.add(k_pad * NR));
            split_f16(panel, k, k_pad, b_hi, b_lo);
            let (b_hi, b_lo) = (
                b_hi.cast_const().cast::<u8>(),
                b_lo.cast_const().cast::<u8>(),
            );
            for half in [0, 16] {
                let mut r = 0;
                while r < m {
                    let d = dst.add(r * dst_rs + half);
                    let (ah, al) = (
                        a_hi.add(r * k_pad).cast::<u8>(),
                        a_lo.add(r * k_pad).cast::<u8>(),
                    );
                    let rows = (m - r).min(MR_MMLA);
                    for (a, b) in [(ah, b_hi), (ah, b_lo), (al, b_hi)] {
                        tile_mmla::<false>(d, dst_rs, a, b.add(half * 8), steps, rows, None);
                    }
                    r += MR_MMLA;
                }
            }
        }
    }

    /// An f16 panel (`k` rows of NR) as `hi + lo`, two bf16 panels of
    /// `k_pad` inputs in groups of 4 (rows past k zero): 4 × 4 blocks
    /// widened (`fcvtl`), transposed, rounded (`bfcvtn`), and the
    /// remainders rounded.
    ///
    /// # Safety
    /// The CPU has BF16; `panel` holds k rows of NR f16 values, `hi` and
    /// `lo` k_pad · NR values each.
    #[target_feature(enable = "neon,bf16")]
    unsafe fn split_f16(panel: *const u8, k: usize, k_pad: usize, hi: *mut u16, lo: *mut u16) {
        // SAFETY: as documented: rows below k, groups below k_pad / 4.
        unsafe {
            for q in 0..k_pad / 4 {
                for c in (0..NR).step_by(4) {
                    let r: [float32x4_t; 4] = std::array::from_fn(|i| {
                        let kk = 4 * q + i;
                        if kk < k {
                            load4::<true>(panel.add((kk * NR + c) * 2))
                        } else {
                            vdupq_n_f32(0.0)
                        }
                    });
                    let (t0, t1) = (vtrn1q_f32(r[0], r[1]), vtrn2q_f32(r[0], r[1]));
                    let (t2, t3) = (vtrn1q_f32(r[2], r[3]), vtrn2q_f32(r[2], r[3]));
                    let f = |x: float32x4_t| vreinterpretq_f64_f32(x);
                    let g = |x: float64x2_t| vreinterpretq_f32_f64(x);
                    // Columns c..c + 4, each its 4 inputs.
                    let cols = [
                        g(vzip1q_f64(f(t0), f(t2))),
                        g(vzip1q_f64(f(t1), f(t3))),
                        g(vzip2q_f64(f(t0), f(t2))),
                        g(vzip2q_f64(f(t1), f(t3))),
                    ];
                    let at = (q * NR + c) * 4;
                    for (j, pair) in cols.as_chunks::<2>().0.iter().enumerate() {
                        let h = bf16_pair(pair[0], pair[1]);
                        let back = [
                            vreinterpretq_f32_u32(vshll_n_u16::<16>(vget_low_u16(h))),
                            vreinterpretq_f32_u32(vshll_high_n_u16::<16>(h)),
                        ];
                        let l = bf16_pair(vsubq_f32(pair[0], back[0]), vsubq_f32(pair[1], back[1]));
                        vst1q_u16(hi.add(at + 8 * j), h);
                        vst1q_u16(lo.add(at + 8 * j), l);
                    }
                }
            }
        }
    }

    /// Eight f32 as bf16 (`bfcvtn`, `bfcvtn2`: to nearest, ties to even).
    #[inline(always)]
    unsafe fn bf16_pair(a: float32x4_t, b: float32x4_t) -> uint16x8_t {
        let out: uint16x8_t;
        // SAFETY: the caller enables BF16.
        unsafe {
            asm!(
                "bfcvtn {o:v}.4h, {a:v}.4s",
                "bfcvtn2 {o:v}.8h, {b:v}.4s",
                o = out(vreg) out,
                a = in(vreg) a,
                b = in(vreg) b,
                options(pure, nomem, nostack),
            );
        }
        out
    }

    /// One panel for all rows with 2 × 2 matrix multiply-accumulates: bf16
    /// (`dst += a·b`) or, with INT8, unsigned × signed bytes (`dst +=
    /// sx·sw·(a·b) + min·sums`, `scales` holding each row's scale and
    /// minimum and each column's scale and sum). A step is 8 bytes of each
    /// row and column (4 bf16 or 8 bytes): a register holds two rows' (or
    /// columns') step, a product a 2 × 2 block of results. `a` holds tiles
    /// of MR_MMLA rows (rows past m zero), the panel `k_pad` inputs, both
    /// as [`super::Low`] describes; the panel is taken 16 columns at a time.
    ///
    /// # Safety
    /// The calling function enables the instruction (the wrappers above);
    /// `dst` valid for m rows (stride `dst_rs`) of NR columns; with INT8,
    /// `scales` given.
    #[inline(always)]
    unsafe fn panel_mmla<const INT8: bool>(
        dst: *mut f32,
        dst_rs: usize,
        a: *const u8,
        m: usize,
        b: *const u8,
        k_pad: usize,
        scales: Scales,
    ) {
        let size = if INT8 { 1 } else { 2 };
        let steps = k_pad * size / 8;
        // SAFETY: tile t of a starts at t·MR_MMLA·k_pad values; rows r..r+6
        // (padded) of a, columns half..half+16 of the panel.
        unsafe {
            for half in [0, 16] {
                let mut r = 0;
                while r < m {
                    tile_mmla::<INT8>(
                        dst.add(r * dst_rs + half),
                        dst_rs,
                        a.add(r * k_pad * size),
                        b.add(half * 8),
                        steps,
                        (m - r).min(MR_MMLA),
                        scales.map(|(sx, mins, sw, sums)| {
                            (&sx[r..], &mins[r..], &sw[half..], &sums[half..])
                        }),
                    );
                    r += MR_MMLA;
                }
            }
        }
    }

    /// MR_MMLA rows (`rows` of them real) of 16 columns: 3 row pairs × 8
    /// column pairs of accumulators.
    #[inline(always)]
    #[allow(clippy::needless_range_loop)] // acc[p][j], a[p] and the columns together
    unsafe fn tile_mmla<const INT8: bool>(
        dst: *mut f32,
        dst_rs: usize,
        a: *const u8,
        b: *const u8,
        steps: usize,
        rows: usize,
        scales: Scales,
    ) {
        const PAIRS: usize = MR_MMLA / 2;
        // SAFETY: the caller keeps `steps` steps of the tile (MR_MMLA rows
        // of 8 bytes each) and of the panel (NR columns of 8 bytes) in
        // bounds, and `rows` rows of dst (16 columns).
        unsafe {
            let mut acc = [[vdupq_n_u32(0); 8]; PAIRS];
            for step in 0..steps {
                let at: [uint8x16_t; PAIRS] =
                    std::array::from_fn(|p| vld1q_u8(a.add((step * MR_MMLA + 2 * p) * 8)));
                let bs = b.add(step * NR * 8);
                for j in 0..8 {
                    let bj = vld1q_u8(bs.add(16 * j));
                    for p in 0..PAIRS {
                        if INT8 {
                            asm!(
                                "usmmla {0:v}.4s, {1:v}.16b, {2:v}.16b",
                                inout(vreg) acc[p][j],
                                in(vreg) at[p],
                                in(vreg) bj,
                                options(pure, nomem, nostack),
                            );
                        } else {
                            asm!(
                                "bfmmla {0:v}.4s, {1:v}.8h, {2:v}.8h",
                                inout(vreg) acc[p][j],
                                in(vreg) at[p],
                                in(vreg) bj,
                                options(pure, nomem, nostack),
                            );
                        }
                    }
                }
            }
            // A block holds rows 2p and 2p + 1 of columns 2j and 2j + 1;
            // two blocks side by side make 4 columns of each row.
            for p in 0..PAIRS {
                for j in (0..8).step_by(2) {
                    let (x, y) = (
                        vreinterpretq_u64_u32(acc[p][j]),
                        vreinterpretq_u64_u32(acc[p][j + 1]),
                    );
                    for (i, v) in [vzip1q_u64(x, y), vzip2q_u64(x, y)].into_iter().enumerate() {
                        let r = 2 * p + i;
                        if r >= rows {
                            continue;
                        }
                        let d = dst.add(r * dst_rs + 2 * j);
                        let value = match scales {
                            Some((sx, mins, sw, sums)) if INT8 => {
                                // As the x86-64 kernels: dst + min·Σw, then
                                // plus sx·sw·Σqw.
                                let v = vcvtq_f32_s32(vreinterpretq_s32_u64(v));
                                let sw = vld1q_f32(sw.as_ptr().add(2 * j));
                                let offset = vld1q_f32(sums.as_ptr().add(2 * j));
                                let with_offset = vfmaq_n_f32(vld1q_f32(d), offset, mins[r]);
                                vfmaq_f32(with_offset, v, vmulq_n_f32(sw, sx[r]))
                            }
                            _ => vaddq_f32(vld1q_f32(d), vreinterpretq_f32_u64(v)),
                        };
                        vst1q_f32(d, value);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn naive(w: &[f32], x: &[f32], x_rs: usize, m: usize, n: usize, k: usize) -> Vec<f32> {
        let mut out = vec![1.0; m * n];
        for r in 0..m {
            for c in 0..n {
                out[r * n + c] += (0..k).map(|i| x[r * x_rs + i] * w[c * k + i]).sum::<f32>();
            }
        }
        out
    }

    fn check(isa_override: Option<Isa>, precision: Precision, tolerance: f32) {
        let level = isa_override.unwrap_or_else(isa);
        for (m, n, k) in [
            (1, 2, 5),
            (5, 32, 7),
            (13, 70, 33),
            (30, 96, 64),
            (7, 64, 768),
            (25, 64, 600),
            (26, 64, 3072),
        ] {
            let w: Vec<f32> = (0..n * k).map(|i| (i as f32 * 0.37).sin()).collect();
            let x: Vec<f32> = (0..m * (k + 3)).map(|i| (i as f32 * 0.11).cos()).collect();
            let packed = Packed::for_isa(&w, n, k, precision, level);
            let mut out = vec![1.0; m * n];
            match isa_override {
                None => packed.matmul_add(&mut out, &x, k + 3, m, 4),
                Some(isa) => {
                    let rows = Rows::new(isa, &x, k + 3, m, k, false);
                    let half = matches!(packed.format, Format::F16);
                    let pb = packed.panel_bytes();
                    // f16 weights widened a block at a time for odd sizes.
                    let widen = m % 2 == 1;
                    for panel in 0..n.div_ceil(NR) {
                        let cols = (n - panel * NR).min(NR);
                        let b = &packed.bytes()[panel * pb..(panel + 1) * pb];
                        // SAFETY: out holds m rows of n columns; the panel
                        // k inputs; the level is one the CPU has.
                        unsafe {
                            panel_product(
                                &rows,
                                out.as_mut_ptr().add(panel * NR),
                                n,
                                cols,
                                b,
                                half,
                                widen,
                            )
                        };
                    }
                }
            }
            let want = naive(&w, &x, k + 3, m, n, k);
            // Relative to the size of the terms summed.
            let bound = tolerance * (k as f32).sqrt();
            for (i, (got, want)) in out.iter().zip(&want).enumerate() {
                assert!(
                    (got - want).abs() < bound.max(1e-3),
                    "{precision:?} {m}×{n}×{k} at {i}: {got} vs {want}"
                );
            }
        }
    }

    #[test]
    fn packed_products_match_naive() {
        // Every level this CPU has, through matmul_add and directly.
        for &level in crate::cpu::supported() {
            for (precision, tolerance) in [(Precision::F32, 1e-4), (Precision::F16, 2e-3)] {
                check(Some(level), precision, tolerance);
            }
        }
        check(None, Precision::F32, 1e-4);
        // bf16 and int8 (f16 without their instructions or for partial
        // panels).
        check(None, Precision::Bf16, 1e-2);
        check(None, Precision::Int8, 2e-2);
    }

    /// bf16 and int8 weights with each of the instructions this CPU has for
    /// them: bf16 products as the definition with inputs and weights
    /// rounded to bf16 (so exactly the products, summed in f32), int8 near
    /// the f32 ones and the same with every instruction (the sums are exact
    /// integers).
    #[test]
    fn reduced_precision_products_match() {
        let round = |v: &[f32]| {
            v.iter()
                .map(|v| bf16_value(bf16_bits(*v)))
                .collect::<Vec<_>>()
        };
        for precision in [Precision::Bf16, Precision::Int8] {
            for (m, n, k) in [
                (1, 32, 5),
                (5, 64, 7),
                (13, 32, 100),
                (17, 96, 64),
                (33, 64, 768),
                (40, 32, 3072),
            ] {
                let w: Vec<f32> = (0..n * k).map(|i| (i as f32 * 0.37).sin()).collect();
                let x: Vec<f32> = (0..m * (k + 3)).map(|i| (i as f32 * 0.11).cos()).collect();
                let mut results: Vec<(Dot, Vec<f32>)> = Vec::new();
                for &dot in crate::cpu::dots(precision) {
                    let packed = Packed::for_dot(&w, n, k, precision, dot);
                    assert_eq!(packed.precision(), precision);
                    for threads in [1, 4] {
                        let mut out = vec![1.0; m * n];
                        packed.matmul_add(&mut out, &x, k + 3, m, threads);
                        let (want, bound) = if precision == Precision::Bf16 {
                            (
                                naive(&round(&w), &round(&x), k + 3, m, n, k),
                                1e-5 * k as f32,
                            )
                        } else {
                            (naive(&w, &x, k + 3, m, n, k), 2e-2 * (k as f32).sqrt())
                        };
                        for (i, (got, want)) in out.iter().zip(&want).enumerate() {
                            assert!(
                                (got - want).abs() <= bound.max(1e-4),
                                "{precision:?} {} {m}×{n}×{k} at {i}: {got} vs {want}",
                                dot.name()
                            );
                        }
                        results.push((dot, out));
                    }
                }
                for (dot, out) in results.iter().skip(1) {
                    let (first, want) = &results[0];
                    for (got, want) in out.iter().zip(want) {
                        if precision == Precision::Int8 {
                            assert_eq!(
                                got.to_bits(),
                                want.to_bits(),
                                "{} vs {}",
                                dot.name(),
                                first.name()
                            );
                        } else {
                            assert!((got - want).abs() <= 1e-5 * k as f32);
                        }
                    }
                }
            }
            // Without the instructions, or for a partial panel: f16.
            let partial = Packed::with_precision(&[0.5; 40 * 8], 40, 8, precision);
            assert_eq!(partial.precision(), Precision::F16);
            let whole = Packed::with_precision(&[0.5; 64 * 8], 64, 8, precision);
            let expected = if crate::cpu::dots(precision).is_empty() {
                Precision::F16
            } else {
                precision
            };
            assert_eq!(whole.precision(), expected);
        }
    }

    /// f16 weights as bf16x3 (where the CPU has it): as
    /// the f32 kernels' products with the same weights, to 2⁻¹⁶ or so of
    /// the terms.
    #[test]
    fn bf16x3_products_match_f16_ones() {
        if !crate::cpu::bf16x3_available() {
            return;
        }
        for (m, n, k) in [
            (1, 32, 5),
            (13, 64, 100),
            (17, 96, 64),
            (40, 64, 768),
            (33, 32, 3072),
        ] {
            let w: Vec<f32> = (0..n * k).map(|i| (i as f32 * 0.37).sin()).collect();
            let x: Vec<f32> = (0..m * (k + 3)).map(|i| (i as f32 * 0.11).cos()).collect();
            let f16 = Packed::for_isa(&w, n, k, Precision::F16, isa());
            let mut want = vec![1.0; m * n];
            f16.matmul_add(&mut want, &x, k + 3, m, 1);
            let packed = Packed::for_bf16x3(&w, n, k);
            for threads in [1, 4] {
                let mut got = vec![1.0; m * n];
                packed.matmul_add(&mut got, &x, k + 3, m, threads);
                for (i, (got, want)) in got.iter().zip(&want).enumerate() {
                    assert!(
                        (got - want).abs() <= 1e-4 * (k as f32).sqrt(),
                        "{m}×{n}×{k} at {i}: {got} vs {want}"
                    );
                }
            }
        }
    }

    #[test]
    fn bf16_rounds_to_nearest_even() {
        for (x, bits) in [
            (1.0f32, 0x3f80u16),
            (f32::from_bits(0x3f80_8000), 0x3f80), // tie, to even
            (f32::from_bits(0x3f81_8000), 0x3f82), // tie, to even
            (f32::from_bits(0x3f80_8001), 0x3f81),
            (f32::from_bits(0x3f80_7fff), 0x3f80),
            (-2.5, 0xc020),
            (f32::MAX, 0x7f80),
            (0.0, 0),
        ] {
            assert_eq!(bf16_bits(x), bits, "{x:e}");
        }
        for i in 0..100_000u32 {
            let x = f32::from_bits(i.wrapping_mul(0x9e37_79b9) & 0x7eff_ffff);
            let back = bf16_value(bf16_bits(x));
            // (Subnormals keep fewer bits.)
            let bound = (x.abs() / 256.0).max(f32::from_bits(1 << 16));
            assert!((back - x).abs() <= bound, "{x:e}");
        }
    }

    #[test]
    fn f16_conversions_are_exact() {
        // Every binary16 value decodes and encodes back to itself.
        for h in 0..=u16::MAX {
            let v = f16_value(h);
            if v.is_nan() {
                assert!(f16_value(f16_bits(v)).is_nan());
            } else {
                assert_eq!(f16_bits(v), h, "{h:#06x}");
            }
        }
        // Many at a time (the CPU's conversions, where it has them) as one
        // at a time: a sweep of f32 values, ties and every binary16 value.
        let mut values: Vec<f32> = [1.0 + 1.0 / 2048.0, 1.0 + 3.0 / 2048.0, 65520.0, 65519.0]
            .into_iter()
            .chain([f32::INFINITY, f32::NEG_INFINITY, 2f32.powi(-25) * 1.5])
            .chain((0..=u16::MAX).map(f16_value).filter(|v| !v.is_nan()))
            .chain(
                (0..0x7f80_0000u32)
                    .step_by(0x1_2345)
                    .flat_map(|x| [f32::from_bits(x), -f32::from_bits(x)]),
            )
            .collect();
        // A remainder past whole vectors too (of 8 and of 4).
        values.truncate(values.len() / 8 * 8 - 3);
        let many = halves(&values);
        for (v, h) in values.iter().zip(many) {
            assert_eq!(h, f16_bits(*v), "{v:e}");
        }
        // Rounding: ties to even, overflow, underflow, subnormals.
        assert_eq!(f16_bits(1.0 + 1.0 / 2048.0), 0x3c00);
        assert_eq!(f16_bits(1.0 + 3.0 / 2048.0), 0x3c02);
        assert_eq!(f16_bits(65520.0), 0x7c00);
        assert_eq!(f16_bits(65519.0), 0x7bff);
        assert_eq!(f16_bits(2f32.powi(-25)), 0);
        assert_eq!(f16_bits(2f32.powi(-25) * 1.5), 1);
        assert_eq!(f16_bits(-2f32.powi(-24)), 0x8001);
        assert_eq!(f16_bits(f32::INFINITY), 0x7c00);
        // Against the CPU's own conversions, where it has them (F16C).
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("f16c") {
            #[target_feature(enable = "f16c")]
            unsafe fn hardware(x: f32) -> (u16, f32) {
                use std::arch::x86_64::*;
                let h = _mm_cvtps_ph::<_MM_FROUND_TO_NEAREST_INT>(_mm_set1_ps(x));
                (
                    _mm_extract_epi16::<0>(h) as u16,
                    _mm_cvtss_f32(_mm_cvtph_ps(h)),
                )
            }
            let mut x = 0x0000_0001u32;
            while x < 0x7f80_0000 {
                for v in [f32::from_bits(x), -f32::from_bits(x)] {
                    // SAFETY: the CPU has F16C.
                    let (bits, back) = unsafe { hardware(v) };
                    assert_eq!(f16_bits(v), bits, "{v:e}");
                    assert_eq!(f16_value(bits).to_bits(), back.to_bits(), "{v:e}");
                }
                x = x.wrapping_add(0x1_2345);
            }
        }
    }
}
