//! Linear-layer products with the weights packed once, at load time, into
//! panels of `NR` output columns, so a product streams every panel from
//! memory exactly once and reuses it, from cache, for all token rows.
//!
//! Weights are kept as f32, f16 (half the memory traffic; widened to f32
//! as they are loaded, so arithmetic stays f32) or int8 (a quarter; scaled
//! per output column, multiplied with activations quantised per token by
//! AVX-512 VNNI integer dot products). Kernels for AVX-512 and AVX2+FMA are
//! chosen at run time, with a portable fallback.

use rayon::prelude::*;

use crate::ops::{Isa, isa};

/// Output columns per panel.
const NR: usize = 32;

/// How weights are stored.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Precision {
    #[default]
    F32,
    F16,
    /// Needs AVX-512 VNNI; elsewhere f16 is used. The model keeps its
    /// feed-forward output layers in f16 (see `Model::load`).
    Int8,
}

impl std::str::FromStr for Precision {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s {
            "f32" => Ok(Self::F32),
            "f16" => Ok(Self::F16),
            "int8" => Ok(Self::Int8),
            _ => anyhow::bail!("precision must be f32, f16 or int8"),
        }
    }
}

/// Whether int8 products can run (AVX-512 VNNI).
pub fn int8_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        isa() == Isa::Avx512 && std::arch::is_x86_feature_detected!("avx512vnni")
    }
    #[cfg(not(target_arch = "x86_64"))]
    false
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
    /// Panel: `⌈k/4⌉ × NR × 4` signed bytes (the 4 inputs of one step of
    /// each column together, as VNNI multiplies them); per column, the
    /// scale and `scale · Σ q` (its weights' sum, for the activations'
    /// offset).
    Int8 { scales: Vec<f32>, sums: Vec<f32> },
}

pub struct Packed {
    lines: Vec<Line>,
    format: Format,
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
        assert_eq!(weight.len(), outputs * inputs);
        let precision = match precision {
            Precision::Int8 if !int8_supported() || !outputs.is_multiple_of(NR) => Precision::F16,
            p => p,
        };
        let panels = outputs.div_ceil(NR);
        let (k, n) = (inputs, outputs);
        let panel_bytes = match precision {
            Precision::F32 => k * NR * 4,
            Precision::F16 => k * NR * 2,
            Precision::Int8 => k.div_ceil(4) * NR * 4,
        };
        let mut lines = vec![Line([0; 64]); (panels * panel_bytes).div_ceil(64)];
        // SAFETY: Line is 64 bytes without padding.
        let bytes: &mut [u8] =
            unsafe { std::slice::from_raw_parts_mut(lines.as_mut_ptr().cast(), lines.len() * 64) };
        let format = match precision {
            Precision::F32 | Precision::F16 => {
                let half = precision == Precision::F16;
                for (c, row) in weight.chunks_exact(k).enumerate() {
                    let panel = (c / NR) * panel_bytes;
                    for (kk, w) in row.iter().enumerate() {
                        let at = kk * NR + c % NR;
                        if half {
                            let at = panel + at * 2;
                            bytes[at..at + 2]
                                .copy_from_slice(&half::f16::from_f32(*w).to_le_bytes());
                        } else {
                            let at = panel + at * 4;
                            bytes[at..at + 4].copy_from_slice(&w.to_le_bytes());
                        }
                    }
                }
                if half { Format::F16 } else { Format::F32 }
            }
            Precision::Int8 => {
                let mut scales = vec![0.0f32; n];
                let mut sums = vec![0.0f32; n];
                for (c, row) in weight.chunks_exact(k).enumerate() {
                    let max = row.iter().fold(0.0f32, |m, w| m.max(w.abs()));
                    let scale = if max > 0.0 { max / 127.0 } else { 1.0 };
                    scales[c] = scale;
                    let panel = (c / NR) * panel_bytes;
                    let mut sum = 0i32;
                    for (kk, w) in row.iter().enumerate() {
                        let q = (w / scale).round().clamp(-127.0, 127.0) as i8;
                        sum += q as i32;
                        bytes[panel + ((kk / 4) * NR + c % NR) * 4 + kk % 4] = q as u8;
                    }
                    sums[c] = scale * sum as f32;
                }
                Format::Int8 { scales, sums }
            }
        };
        Self {
            lines,
            format,
            inputs,
            outputs,
        }
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: Line is 64 bytes without padding.
        unsafe { std::slice::from_raw_parts(self.lines.as_ptr().cast(), self.lines.len() * 64) }
    }

    fn panel_bytes(&self) -> usize {
        let k = self.inputs;
        match self.format {
            Format::F32 => k * NR * 4,
            Format::F16 => k * NR * 2,
            Format::Int8 { .. } => k.div_ceil(4) * NR * 4,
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
        match &self.format {
            Format::Int8 { scales, sums } => {
                let rows = Rows8::new(x, x_rs, m, k, parallel);
                each(&|panel| {
                    let b = &self.bytes()[panel * panel_bytes..(panel + 1) * panel_bytes];
                    let columns = panel * NR..(panel + 1) * NR;
                    // SAFETY: int8 weights exist only with AVX-512 VNNI and
                    // whole panels; rows 0..m of the panel's columns are
                    // inside dst and only this call writes them.
                    #[cfg(target_arch = "x86_64")]
                    unsafe {
                        x86::panel_vnni(
                            out.get().add(panel * NR),
                            n,
                            &rows,
                            b.as_ptr(),
                            &scales[columns.clone()],
                            &sums[columns],
                        )
                    }
                });
            }
            format => {
                let half = matches!(format, Format::F16);
                let rows = Rows::new(isa(), x, x_rs, m, k, parallel);
                each(&|panel| {
                    let cols = (n - panel * NR).min(NR);
                    let b = &self.bytes()[panel * panel_bytes..(panel + 1) * panel_bytes];
                    // SAFETY: rows 0..m of columns panel*NR..+cols are
                    // inside dst (asserted above) and only this call writes
                    // them.
                    unsafe { panel_product(&rows, out.get().add(panel * NR), n, cols, b, half) }
                });
            }
        }
    }
}

/// Rows per tile of the vector kernels: AVX-512 keeps 12 rows × 2 vectors
/// = 24 of its 32 registers as accumulators; AVX2 6 × 2 of 16 (over half a
/// panel at a time).
const MR512: usize = 12;
const MR256: usize = 6;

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
            Isa::Avx512 => MR512,
            Isa::Avx2 => MR256,
            Isa::Portable => 0,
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

/// Rows per int8 tile (24 accumulators, as for f32).
const MR8: usize = 12;

/// The activations quantised for the int8 kernel: each row's range
/// `[min, max]` onto the bytes 0–255 (`x ≈ min + scale·q`; asymmetric, as
/// VNNI multiplies unsigned by signed bytes, and GELU outputs are mostly
/// positive), packed in tiles of `MR8` rows, each tile `⌈k/4⌉ × MR8 × 4`
/// bytes. The `min` term is added back with the weights' column sums.
struct Rows8 {
    m: usize,
    k4: usize,
    packed: Vec<u8>,
    scales: Vec<f32>,
    mins: Vec<f32>,
}

/// A tile of quantised rows with its scales and minima, numbered.
type TileOf8<'a> = (usize, (&'a mut [u8], (&'a mut [f32], &'a mut [f32])));

impl Rows8 {
    fn new(x: &[f32], x_rs: usize, m: usize, k: usize, parallel: bool) -> Self {
        let k4 = k.div_ceil(4);
        let tiles = m.div_ceil(MR8);
        // Padding (inputs beyond k) is 0, which adds nothing: the padded
        // weights are 0 too.
        let mut packed = vec![0u8; tiles * k4 * MR8 * 4];
        let mut scales = vec![0.0f32; tiles * MR8];
        let mut mins = vec![0.0f32; tiles * MR8];
        let pack = |(t, (tile, (scales, mins))): TileOf8| {
            for r in 0..MR8.min(m - t * MR8) {
                let row = &x[(t * MR8 + r) * x_rs..][..k];
                let (lo, hi) = row
                    .iter()
                    .fold((f32::INFINITY, f32::NEG_INFINITY), |(lo, hi), v| {
                        (lo.min(*v), hi.max(*v))
                    });
                let scale = if hi > lo { (hi - lo) / 255.0 } else { 1.0 };
                scales[r] = scale;
                mins[r] = lo;
                let inv = 1.0 / scale;
                for (kk, v) in row.iter().enumerate() {
                    tile[((kk / 4) * MR8 + r) * 4 + kk % 4] =
                        ((v - lo) * inv).round().clamp(0.0, 255.0) as u8;
                }
            }
        };
        if parallel {
            packed
                .par_chunks_mut(k4 * MR8 * 4)
                .zip(scales.par_chunks_mut(MR8).zip(mins.par_chunks_mut(MR8)))
                .enumerate()
                .for_each(pack);
        } else {
            packed
                .chunks_mut(k4 * MR8 * 4)
                .zip(scales.chunks_mut(MR8).zip(mins.chunks_mut(MR8)))
                .enumerate()
                .for_each(pack);
        }
        Self {
            m,
            k4,
            packed,
            scales,
            mins,
        }
    }
}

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
) {
    let (m, k) = (rows.m, rows.k);
    let size = if half { 2 } else { 4 };
    assert!(b.len() >= k * NR * size);
    #[cfg(target_arch = "x86_64")]
    if cols == NR {
        let a = rows.packed.as_ptr();
        let b = b.as_ptr();
        // SAFETY: the CPU has the features (isa()); the packed tiles cover
        // m rows of k; bounds of dst as documented.
        unsafe {
            match (rows.isa, half) {
                (Isa::Avx512, false) => return x86::panel_avx512::<false>(dst, dst_rs, a, m, b, k),
                (Isa::Avx512, true) => return x86::panel_avx512::<true>(dst, dst_rs, a, m, b, k),
                (Isa::Avx2, false) => return x86::panel_avx2::<false>(dst, dst_rs, a, m, b, k),
                (Isa::Avx2, true) => return x86::panel_avx2::<true>(dst, dst_rs, a, m, b, k),
                (Isa::Portable, _) => {}
            }
        }
    }
    let weight = |kk: usize, c: usize| {
        let at = (kk * NR + c) * size;
        if half {
            half::f16::from_le_bytes([b[at], b[at + 1]]).to_f32()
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

#[cfg(target_arch = "x86_64")]
mod x86 {
    use std::arch::x86_64::*;

    use super::{KC, MR8, MR256, MR512, NR, Rows8};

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
        ($rows:expr, $tile:ident, $args:tt, $($n:literal)*) => {
            match $rows {
                0 => {}
                $($n => $tile::<$n> $args,)*
                _ => unreachable!(),
            }
        };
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
        rows: &Rows8,
        b: *const u8,
        scales: &[f32],
        sums: &[f32],
    ) {
        let (m, k4) = (rows.m, rows.k4);
        let a = rows.packed.as_ptr();
        // SAFETY: rows r..r+R are below m; tile t of a starts at
        // t·MR8·k4·4 bytes; scales and sums hold NR columns.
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
            while r + MR8 <= m {
                tile_vnni::<MR8>(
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
                r += MR8;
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
                        a.add((step * MR8 + r) * 4).cast::<i32>().read_unaligned(),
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
            let packed = Packed::with_precision(&w, n, k, precision);
            let mut out = vec![1.0; m * n];
            match isa_override {
                None => packed.matmul_add(&mut out, &x, k + 3, m, 4),
                Some(isa) => {
                    let rows = Rows::new(isa, &x, k + 3, m, k, false);
                    let half = matches!(packed.format, Format::F16);
                    let pb = packed.panel_bytes();
                    for panel in 0..n.div_ceil(NR) {
                        let cols = (n - panel * NR).min(NR);
                        let b = &packed.bytes()[panel * pb..(panel + 1) * pb];
                        unsafe {
                            panel_product(&rows, out.as_mut_ptr().add(panel * NR), n, cols, b, half)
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
        check(None, Precision::F32, 1e-4);
        check(Some(Isa::Portable), Precision::F32, 1e-4);
        check(None, Precision::F16, 2e-3);
        check(Some(Isa::Portable), Precision::F16, 2e-3);
        if isa() == Isa::Avx512 {
            check(Some(Isa::Avx2), Precision::F32, 1e-4);
            check(Some(Isa::Avx2), Precision::F16, 2e-3);
        }
        // int8 (falls back to f16 without VNNI or for partial panels).
        check(None, Precision::Int8, 2e-2);
    }
}
