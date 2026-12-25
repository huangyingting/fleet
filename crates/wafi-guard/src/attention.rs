//! Attention's matrix products, `dst = scale·A·B (+ dst)` on row-major
//! `f32` buffers, with register-tile kernels: a tile of `rows × width`
//! results stays in registers while k runs, each step loading a row of `B`
//! as whole vectors and broadcasting one value of each of the tile's rows
//! of `A` (or, for NEON's `tile_lane` shapes, loading four of each row and
//! multiplying by lane). `B` is first copied into panels `width` wide
//! (from the rows of its transpose, for `q·kᵀ`), so those loads are
//! sequential and need no masks; NEON kernels read a short `B`'s rows in
//! place instead. `A` is read in place: a tile's rows are streams the prefetchers
//! follow, in L1 for every panel after the first (a last partial tile is
//! moved up to end at A's last row, and stores only the rows the tile
//! before did not). The last panel is only as wide as its columns need, in
//! whole registers, with a kernel of that width.
//!
//! Each instruction-set level has a few tile shapes, chosen to use its
//! registers as its standard defines them (32 of 512 bits for x86-64-v4,
//! 16 of 256 for x86-64-v3, 32 of 128 for NEON). Which is fastest still
//! depends on the CPU, so the first use on a level times them on sample
//! products and keeps the fastest.

use std::cell::RefCell;
use std::sync::OnceLock;
use std::time::Instant;

use crate::cpu::Isa;

/// Inputs (k) per block. A tile of A meets every panel of B in turn, so
/// the tile (`rows × k`) should stay in L1 and the panels (`columns × k`,
/// padded) in L2, each in half of it; and blocks should be few, as each
/// one stores and reloads the results. At least 64, so `q·kᵀ` (k = 64)
/// takes one block.
fn k_block(rows: usize, columns: usize) -> usize {
    let in_l1 = crate::cpu::l1_data_bytes() / 2 / (rows * 4);
    let in_l2 = crate::cpu::l2_bytes() / 2 / (columns * 4);
    in_l1.min(in_l2).max(64) / 4 * 4
}

/// Results (m·n) up to which `q·kᵀ`-like products are blocks of dot
/// products (measured: beyond, the tiles' copying of B pays).
const DOTS: usize = 16 * 16;

/// Inputs (k) up to which NEON kernels read B's rows in place (see `run`;
/// measured on Neoverse N1 and N2).
const IN_PLACE_K: usize = 48;

/// One tile's work: its operands and where its results go.
struct Block {
    /// The tile's A: rows `a_rs` apart.
    a: *const f32,
    a_rs: usize,
    /// `k` steps of `width` values, `b_rs` apart (the packed panel's
    /// width; NEON kernels also read B's rows in place, see [`run`]).
    b: *const f32,
    b_rs: usize,
    k: usize,
    dst: *mut f32,
    dst_rs: usize,
    /// Rows and columns of results that are real (the rest is padding);
    /// rows before `first` are not stored (another tile's).
    first: usize,
    rows: usize,
    cols: usize,
    scale: f32,
    accumulate: bool,
}

type Kernel = unsafe fn(&Block);

/// A tile shape and its kernels.
pub struct Tile {
    pub name: &'static str,
    rows: usize,
    /// Columns a register holds.
    lane: usize,
    /// The kernels for rows of 1, 2, ... registers, the last the shape's
    /// own width (a last panel is only as wide as its columns need, in
    /// whole registers).
    kernels: &'static [Kernel],
}

impl Tile {
    fn width(&self) -> usize {
        self.lane * self.kernels.len()
    }
}

/// The tile shapes of a level, the first the default.
fn tiles(isa: Isa) -> &'static [Tile] {
    match isa {
        #[cfg(target_arch = "x86_64")]
        Isa::X86V4 => &x86::V4,
        #[cfg(target_arch = "x86_64")]
        Isa::X86V3 => &x86::V3,
        #[cfg(target_arch = "aarch64")]
        Isa::Neon => &neon::TILES,
        _ => &PORTABLE,
    }
}

/// The two kinds of product attention has, whose best tiles differ: B given
/// transposed with short k and many columns (`q·kᵀ` and the positional
/// products), and B given as rows with long k and few columns (`p·v`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Transposed,
    Rows,
}

/// Sizes products are grouped by for choosing a tile (the columns of
/// `q·kᵀ`-like products, the inputs of `p·v`-like ones: the sequence length
/// either way), each with the size its samples have.
const BANDS: [(usize, usize); 4] = [(48, 32), (128, 96), (256, 192), (usize::MAX, 384)];

/// The tile used on a level for a kind of product of a size: the fastest
/// of the level's shapes on samples of that kind and size, timed once; for
/// products at most 16 columns wide, the level's narrowest shape (padding
/// a narrow B to a wide tile costs more than it computes).
fn tile(isa: Isa, kind: Kind, n: usize, length: usize) -> &'static Tile {
    let shapes = tiles(isa);
    if n <= 16 || shapes.len() == 1 {
        return shapes
            .iter()
            .min_by_key(|t| (t.width(), usize::MAX - t.rows))
            .expect("a shape");
    }
    static CHOSEN: [[[OnceLock<usize>; BANDS.len()]; 2]; 4] =
        [const { [const { [const { OnceLock::new() }; BANDS.len()] }; 2] }; 4];
    let slot = match isa {
        Isa::X86V4 => 0,
        Isa::X86V3 => 1,
        Isa::Neon => 2,
        Isa::Portable => 3,
    };
    let band = BANDS
        .iter()
        .position(|(upto, _)| length <= *upto)
        .unwrap_or(BANDS.len() - 1);
    let chosen = *CHOSEN[slot][kind as usize][band].get_or_init(|| {
        // WAFI_GUARD_TILE names a shape instead (to compare them).
        if let Ok(name) = std::env::var("WAFI_GUARD_TILE")
            && let Some(i) = shapes.iter().position(|t| t.name == name)
        {
            return i;
        }
        // Rounds over all shapes in turn (so a slow moment of the machine
        // falls on all of them), each shape's median kept.
        let mut sample = Sample::new(kind, BANDS[band].1);
        let mut times: Vec<Vec<f64>> = vec![Vec::new(); shapes.len()];
        for _ in 0..7 {
            for (i, shape) in shapes.iter().enumerate() {
                times[i].push(sample.time(isa, shape));
            }
        }
        times
            .iter_mut()
            .map(|t| {
                t.sort_by(f64::total_cmp);
                t[t.len() / 2]
            })
            .enumerate()
            .min_by(|a, b| a.1.total_cmp(&b.1))
            .map_or(0, |t| t.0)
    });
    &shapes[chosen]
}

/// The tile shapes in use on a level (for reports): for `q·kᵀ`-like and
/// for `p·v`-like products.
pub fn tile_name(isa: Isa) -> String {
    let names = |kind| {
        BANDS
            .iter()
            .map(|(_, sample)| {
                tile(
                    isa,
                    kind,
                    if kind == Kind::Rows { 64 } else { *sample },
                    *sample,
                )
                .name
            })
            .collect::<Vec<_>>()
            .join("/")
    };
    format!(
        "q·kᵀ {}; p·v {}",
        names(Kind::Transposed),
        names(Kind::Rows)
    )
}

/// Operands of a sample product of a kind and sequence length (rows
/// strided as in the model), for timing tile shapes.
struct Sample {
    kind: Kind,
    s: usize,
    qkv: Vec<f32>,
    probabilities: Vec<f32>,
    out: Vec<f32>,
}

impl Sample {
    const D: usize = 64;
    const STRIDE: usize = 3 * 768;

    fn new(kind: Kind, s: usize) -> Self {
        Self {
            kind,
            s,
            qkv: (0..s * Self::STRIDE)
                .map(|i| ((i % 83) as f32 - 41.0) * 1e-2)
                .collect(),
            probabilities: (0..s * s).map(|i| ((i % 89) as f32) * 1e-3).collect(),
            out: vec![0.0; s * s.max(Self::D)],
        }
    }

    fn product(&mut self, isa: Isa, shape: &Tile) {
        let (s, d, stride) = (self.s, Self::D, Self::STRIDE);
        match self.kind {
            Kind::Transposed => {
                let keys = Operand::Transposed(&self.qkv[768..], stride);
                run(
                    isa,
                    shape,
                    &mut self.out,
                    s,
                    &self.qkv,
                    stride,
                    keys,
                    s,
                    s,
                    d,
                    0.125,
                    false,
                );
            }
            Kind::Rows => {
                let values = Operand::Rows(&self.qkv[2 * 768..], stride);
                run(
                    isa,
                    shape,
                    &mut self.out,
                    d,
                    &self.probabilities,
                    s,
                    values,
                    s,
                    d,
                    s,
                    1.0,
                    false,
                );
            }
        }
    }

    /// The product with `shape`, in seconds: after one run untimed (so no
    /// page faults or cold caches are), over enough runs that it is not
    /// timer resolution.
    fn time(&mut self, isa: Isa, shape: &Tile) -> f64 {
        self.product(isa, shape);
        let runs = (2_000_000 / (self.s * self.s * Self::D)).max(1);
        let t = Instant::now();
        for _ in 0..runs {
            self.product(isa, shape);
        }
        std::hint::black_box(&self.out);
        t.elapsed().as_secs_f64() / runs as f64
    }
}

/// The right-hand operand: `B` itself (k rows of n, stride), or the rows of
/// a matrix whose transpose is `B` (n rows of k, stride).
#[derive(Clone, Copy)]
enum Operand<'a> {
    Rows(&'a [f32], usize),
    Transposed(&'a [f32], usize),
}

/// `dst (m×n, stride dst_rs) = scale·lhs·b`, plus `dst` with
/// `accumulate`; `lhs` is m×k (stride `lhs_rs`), `b` k×n (stride `b_rs`).
#[allow(clippy::too_many_arguments)]
pub fn product(
    isa: Isa,
    dst: &mut [f32],
    dst_rs: usize,
    lhs: &[f32],
    lhs_rs: usize,
    b: &[f32],
    b_rs: usize,
    m: usize,
    n: usize,
    k: usize,
    scale: f32,
    accumulate: bool,
) {
    assert!(k == 0 || n == 0 || b.len() >= (k - 1) * b_rs + n);
    let shape = tile(isa, Kind::Rows, n, k);
    run(
        isa,
        shape,
        dst,
        dst_rs,
        lhs,
        lhs_rs,
        Operand::Rows(b, b_rs),
        m,
        n,
        k,
        scale,
        accumulate,
    );
}

/// `dst (m×n, dense) = scale·lhs·rhsᵀ`, plus `dst` with `accumulate`;
/// `rhs` is n×k (stride `rhs_rs`): keys in `q·kᵀ`.
#[allow(clippy::too_many_arguments)]
pub fn product_t(
    isa: Isa,
    dst: &mut [f32],
    lhs: &[f32],
    lhs_rs: usize,
    rhs: &[f32],
    rhs_rs: usize,
    m: usize,
    n: usize,
    k: usize,
    scale: f32,
    accumulate: bool,
) {
    assert!(k == 0 || n == 0 || rhs.len() >= (n - 1) * rhs_rs + k);
    // Tiny products: dot products of rows, nothing copied.
    if m * n <= DOTS && k >= 16 {
        dots(
            isa, dst, lhs, lhs_rs, rhs, rhs_rs, m, n, k, scale, accumulate,
        );
        return;
    }
    let shape = tile(isa, Kind::Transposed, n, n);
    run(
        isa,
        shape,
        dst,
        n,
        lhs,
        lhs_rs,
        Operand::Transposed(rhs, rhs_rs),
        m,
        n,
        k,
        scale,
        accumulate,
    );
}

/// A reusable buffer whose contents start on a cache line, so the kernels'
/// vector loads never straddle two lines.
#[derive(Default)]
struct Aligned(Vec<f32>);

impl Aligned {
    /// At least `len` values, 64-byte aligned (contents unspecified).
    fn get(&mut self, len: usize) -> &mut [f32] {
        if self.0.len() < len + 16 {
            self.0.resize(len + 16, 0.0);
        }
        let skip = self.0.as_ptr().align_offset(64);
        &mut self.0[skip..skip + len]
    }
}

/// `dst (m×n, dense) = scale·lhs·rhsᵀ (+ dst)` as m·n dot products of
/// rows (both contiguous along k): for tiny products, where copying either
/// operand would cost more than the arithmetic.
#[allow(clippy::too_many_arguments)]
fn dots(
    isa: Isa,
    dst: &mut [f32],
    lhs: &[f32],
    lhs_rs: usize,
    rhs: &[f32],
    rhs_rs: usize,
    m: usize,
    n: usize,
    k: usize,
    scale: f32,
    accumulate: bool,
) {
    assert!(dst.len() >= m * n);
    assert!(m == 0 || lhs.len() >= (m - 1) * lhs_rs + k);
    assert!(n == 0 || rhs.len() >= (n - 1) * rhs_rs + k);
    match isa {
        #[cfg(target_arch = "x86_64")]
        // SAFETY: the level is one the CPU has; the slices as asserted.
        // (x86-64-v4 includes x86-64-v3.)
        Isa::X86V4 | Isa::X86V3 => unsafe {
            x86::dots256(dst, lhs, lhs_rs, rhs, rhs_rs, m, n, k, scale, accumulate)
        },
        #[cfg(target_arch = "aarch64")]
        // SAFETY: as above.
        Isa::Neon => unsafe {
            neon::dots(dst, lhs, lhs_rs, rhs, rhs_rs, m, n, k, scale, accumulate)
        },
        _ => portable_dots(dst, lhs, lhs_rs, rhs, rhs_rs, m, n, k, scale, accumulate),
    }
}

/// The loop of [`dots`] around a level's block of dot products (a macro,
/// so it is expanded inside the level's function: a call per block costs
/// as much as the block): 2 rows of lhs by 4 of rhs at once, each loaded
/// vector serving several products, the four sums of a row reduced
/// together. A block past the last row or column repeats it, its results
/// dropped.
macro_rules! dots_with {
    ($block:ident, $dst:ident, $lhs:ident, $lhs_rs:ident, $rhs:ident, $rhs_rs:ident, $m:ident, $n:ident, $k:ident, $scale:ident, $accumulate:ident) => {
        // Raw row pointers, so they stay in registers through the blocks
        // (`dots` asserts every row holds k values).
        let (lhs, rhs) = ($lhs.as_ptr(), $rhs.as_ptr());
        for i0 in (0..$m).step_by(2) {
            // SAFETY: rows below m (asserted by `dots`).
            let a = unsafe {
                [
                    lhs.add(i0 * $lhs_rs),
                    lhs.add((i0 + 1).min($m - 1) * $lhs_rs),
                ]
            };
            for j0 in (0..$n).step_by(4) {
                // SAFETY: rows below n (asserted by `dots`).
                let b: [*const f32; 4] =
                    std::array::from_fn(|j| unsafe { rhs.add((j0 + j).min($n - 1) * $rhs_rs) });
                let sums = $block!(a, b, $k);
                for (i, sums) in sums.iter().enumerate().take($m - i0) {
                    for (j, s) in sums.iter().enumerate().take($n - j0) {
                        let o = &mut $dst[(i0 + i) * $n + j0 + j];
                        *o = if $accumulate {
                            *o + $scale * s
                        } else {
                            $scale * s
                        };
                    }
                }
            }
        }
    };
}

/// The products of a block's inputs `from..k`, past its last whole
/// register (out of line: k is a multiple of the registers in the model).
///
/// # Safety
/// Each row holds k values.
#[cold]
#[inline(never)]
unsafe fn dots_tail(
    out: &mut [[f32; 4]; 2],
    a: [*const f32; 2],
    b: [*const f32; 4],
    from: usize,
    k: usize,
) {
    for (i, a) in a.iter().enumerate() {
        for (j, b) in b.iter().enumerate() {
            for kk in from..k {
                // SAFETY: kk < k.
                out[i][j] += unsafe { *a.add(kk) * *b.add(kk) };
            }
        }
    }
}

/// [`dots`] in plain code: 8 partial sums per product, so the compiler
/// vectorises along k (a single running sum is sequential in floating
/// point).
#[allow(clippy::too_many_arguments)]
fn portable_dots(
    dst: &mut [f32],
    lhs: &[f32],
    lhs_rs: usize,
    rhs: &[f32],
    rhs_rs: usize,
    m: usize,
    n: usize,
    k: usize,
    scale: f32,
    accumulate: bool,
) {
    // The 2 × 4 dot products of rows of the same length, 8 values a step.
    macro_rules! block {
        ($a:expr, $b:expr, $k:expr) => {{
            let (a, b, k): ([*const f32; 2], [*const f32; 4], usize) = ($a, $b, $k);
            let mut acc = [[[0.0f32; 8]; 4]; 2];
            let mut kk = 0;
            while kk + 8 <= k {
                // SAFETY: rows of k values, 8 from kk, kk + 8 <= k.
                let av: [[f32; 8]; 2] = std::array::from_fn(|i| unsafe {
                    a[i].add(kk).cast::<[f32; 8]>().read_unaligned()
                });
                for j in 0..4 {
                    // SAFETY: as above.
                    let bv = unsafe { b[j].add(kk).cast::<[f32; 8]>().read_unaligned() };
                    for i in 0..2 {
                        for l in 0..8 {
                            acc[i][j][l] += av[i][l] * bv[l];
                        }
                    }
                }
                kk += 8;
            }
            let mut out = [[0.0f32; 4]; 2];
            for i in 0..2 {
                for j in 0..4 {
                    out[i][j] = acc[i][j].iter().sum();
                }
            }
            if kk < k {
                // SAFETY: each row holds k values.
                unsafe { dots_tail(&mut out, a, b, kk, k) };
            }
            out
        }};
    }
    dots_with!(
        block, dst, lhs, lhs_rs, rhs, rhs_rs, m, n, k, scale, accumulate
    );
}

thread_local! {
    static PARTIAL_A: RefCell<Aligned> = RefCell::new(Aligned::default());
    static PACKED_B: RefCell<Aligned> = RefCell::new(Aligned::default());
}

#[allow(clippy::too_many_arguments)]
fn run(
    isa: Isa,
    shape: &Tile,
    dst: &mut [f32],
    dst_rs: usize,
    lhs: &[f32],
    lhs_rs: usize,
    b: Operand,
    m: usize,
    n: usize,
    k: usize,
    scale: f32,
    accumulate: bool,
) {
    if m == 0 || n == 0 {
        return;
    }
    assert!(dst.len() >= (m - 1) * dst_rs + n);
    if k == 0 {
        if !accumulate {
            for r in 0..m {
                dst[r * dst_rs..r * dst_rs + n].fill(0.0);
            }
        }
        return;
    }
    assert!(lhs.len() >= (m - 1) * lhs_rs + k);
    // The kernels of a level other than portable exist only when the CPU
    // has the level (tiles(isa) is portable otherwise); callers pass a
    // level from cpu::supported().
    debug_assert!(crate::cpu::supported().contains(&isa));
    let (rows, width) = (shape.rows, shape.width());
    let tiles = m.div_ceil(rows);
    let panels = n.div_ceil(width);
    // The last panel's registers a row (it may need fewer than the rest).
    let last = (n - (panels - 1) * width).div_ceil(shape.lane);
    let padded = (panels - 1) * width + last * shape.lane;
    let kernel = |p: usize| {
        shape.kernels[if p + 1 == panels {
            last
        } else {
            shape.kernels.len()
        } - 1]
    };
    let kc_max = k_block(rows, padded);
    // NEON kernels read B's rows in place for short k, where every panel
    // is whole registers wide (p·v's 64 columns, for short texts): copying
    // them costs more than the strided loads there. (Not for long k: rows
    // far apart, each on its own page, are slow to reread on some cores.)
    let in_place = match b {
        Operand::Rows(b, b_rs)
            if isa == Isa::Neon && k <= IN_PLACE_K && n.is_multiple_of(shape.lane) =>
        {
            Some((b, b_rs))
        }
        _ => None,
    };
    PARTIAL_A.with_borrow_mut(|a_buffer| {
        PACKED_B.with_borrow_mut(|b_buffer| {
            for k0 in (0..k).step_by(kc_max) {
                let kc = kc_max.min(k - k0);
                let pb = b_buffer.get(if in_place.is_some() { 0 } else { padded * kc });
                if in_place.is_none() {
                    pack_b(isa, pb, b, k0, kc, n, width, shape.lane);
                }
                let pa = a_buffer.get(rows * kc);
                let mut one = |t: usize, p: usize, pa: &mut [f32]| {
                    let (i0, j0) = (t * rows, p * width);
                    let real = rows.min(m - i0);
                    // (A, its stride, the tile's first row, rows stored
                    // from, rows real.)
                    let (a, a_rs, top, first, real) = if real == rows {
                        (lhs[i0 * lhs_rs + k0..].as_ptr(), lhs_rs, i0, 0, real)
                    } else if m >= rows {
                        // A last partial tile, moved up to end at A's last
                        // row; the rows above i0 are the previous tile's.
                        let top = m - rows;
                        (
                            lhs[top * lhs_rs + k0..].as_ptr(),
                            lhs_rs,
                            top,
                            i0 - top,
                            rows,
                        )
                    } else {
                        // Fewer rows than a tile: copied, then zero rows,
                        // so the kernel reads nothing past the matrix.
                        for r in 0..rows {
                            let row = &mut pa[r * kc..(r + 1) * kc];
                            if r < real {
                                row.copy_from_slice(&lhs[(i0 + r) * lhs_rs + k0..][..kc]);
                            } else {
                                row.fill(0.0);
                            }
                        }
                        (pa.as_ptr(), kc, i0, 0, real)
                    };
                    let (b, b_rs) = match in_place {
                        Some((b, b_rs)) => (b[k0 * b_rs + p * width..].as_ptr(), b_rs),
                        None => (
                            pb[p * kc * width..].as_ptr(),
                            (n - p * width).min(width).div_ceil(shape.lane) * shape.lane,
                        ),
                    };
                    let block = Block {
                        a,
                        a_rs,
                        b,
                        b_rs,
                        k: kc,
                        // SAFETY: (top, j0) is inside dst (asserted).
                        dst: unsafe { dst.as_mut_ptr().add(top * dst_rs + j0) },
                        dst_rs,
                        first,
                        rows: real,
                        cols: width.min(n - j0),
                        scale,
                        accumulate: accumulate || k0 > 0,
                    };
                    // SAFETY: the kernel's level is one the CPU has; A holds
                    // the tile (`rows` rows of kc, a_rs apart), the panel kc
                    // steps of as many values as the kernel's registers
                    // hold; the block's real rows and columns are inside dst.
                    unsafe { kernel(p)(&block) };
                };
                // A tile of A stays in L1 while it meets every panel; the
                // panels are contiguous, so its pass over them is one
                // sequential stream (from L2) the prefetchers follow.
                for t in 0..tiles {
                    for p in 0..panels {
                        one(t, p, pa);
                    }
                }
            }
        })
    });
}

/// B's inputs `k0..k0+kc` in panels `width` wide, the last only as wide
/// as its columns need in whole registers of `lane` values; padding
/// columns are zero. Every element is written once. B given transposed is
/// transposed 8 × 8 values at a time in registers where the level allows.
#[allow(clippy::too_many_arguments)]
fn pack_b(
    isa: Isa,
    out: &mut [f32],
    b: Operand,
    k0: usize,
    kc: usize,
    n: usize,
    width: usize,
    lane: usize,
) {
    let panels = n.div_ceil(width);
    for p in 0..panels {
        let j0 = p * width;
        let cols = width.min(n - j0);
        let start = j0 * kc;
        // This panel's width (the last one's may be less).
        let width = cols.div_ceil(lane) * lane;
        let panel = &mut out[start..][..kc * width];
        if cols < width {
            for step in panel.chunks_exact_mut(width) {
                step[cols..].fill(0.0);
            }
        }
        match b {
            Operand::Rows(b, b_rs) => {
                for kk in 0..kc {
                    panel[kk * width..kk * width + cols]
                        .copy_from_slice(&b[(k0 + kk) * b_rs + j0..][..cols]);
                }
            }
            Operand::Transposed(rhs, rhs_rs) => {
                #[cfg_attr(
                    not(any(target_arch = "x86_64", target_arch = "aarch64")),
                    allow(unused_mut)
                )]
                let mut c = 0;
                #[cfg(target_arch = "aarch64")]
                while c + 4 <= cols {
                    let mut kk = 0;
                    while kk + 4 <= kc {
                        let first = (j0 + c) * rhs_rs + k0 + kk;
                        assert!(rhs.len() >= first + 3 * rhs_rs + 4);
                        // SAFETY: 4 rows of 4 values from `first` are in rhs
                        // (asserted), 4 rows of 4 from (kk, c) in the panel
                        // (kk + 4 <= kc, c + 4 <= width).
                        unsafe {
                            neon::transpose4(
                                rhs.as_ptr().add(first),
                                rhs_rs,
                                panel.as_mut_ptr().add(kk * width + c),
                                width,
                            )
                        };
                        kk += 4;
                    }
                    for kk in kk..kc {
                        for cc in c..c + 4 {
                            panel[kk * width + cc] = rhs[(j0 + cc) * rhs_rs + k0 + kk];
                        }
                    }
                    c += 4;
                }
                #[cfg(target_arch = "x86_64")]
                if matches!(isa, Isa::X86V4 | Isa::X86V3) {
                    while c + 8 <= cols {
                        let mut kk = 0;
                        while kk + 8 <= kc {
                            let first = (j0 + c) * rhs_rs + k0 + kk;
                            assert!(rhs.len() >= first + 7 * rhs_rs + 8);
                            // SAFETY: the level has AVX; 8 rows of 8 values
                            // from `first` are in rhs (asserted), 8 rows of 8
                            // from (kk, c) in the panel (kk + 8 <= kc,
                            // c + 8 <= width).
                            unsafe {
                                x86::transpose8(
                                    rhs.as_ptr().add(first),
                                    rhs_rs,
                                    panel.as_mut_ptr().add(kk * width + c),
                                    width,
                                )
                            };
                            kk += 8;
                        }
                        for kk in kk..kc {
                            for cc in c..c + 8 {
                                panel[kk * width + cc] = rhs[(j0 + cc) * rhs_rs + k0 + kk];
                            }
                        }
                        c += 8;
                    }
                }
                let _ = isa;
                for c in c..cols {
                    let row = &rhs[(j0 + c) * rhs_rs + k0..][..kc];
                    for (kk, v) in row.iter().enumerate() {
                        panel[kk * width + c] = *v;
                    }
                }
            }
        }
    }
}

/// Store one row of a tile's results: `scale·acc`, plus what is there with
/// `accumulate`, for its real columns.
///
/// # Safety
/// `block.dst` valid for row `r` of `block.cols` columns.
#[inline(always)]
unsafe fn store_row(block: &Block, r: usize, acc: &[f32]) {
    // SAFETY: as documented.
    let row =
        unsafe { std::slice::from_raw_parts_mut(block.dst.add(r * block.dst_rs), block.cols) };
    for (d, v) in row.iter_mut().zip(acc) {
        *d = if block.accumulate {
            *d + block.scale * v
        } else {
            block.scale * v
        };
    }
}

/// Plain code, `R` rows of `V` groups of 4 values: the compiler makes each
/// group one vector of the target's baseline (SSE2 on x86-64), so the
/// shapes keep accumulators within its 16 registers or close.
///
/// # Safety
/// The block's A holds the tile (R rows of k), its panel k steps of 4·V
/// values, `b_rs` apart; its real rows and columns are inside dst.
unsafe fn portable_tile<const R: usize, const V: usize>(block: &Block) {
    let mut acc = [[[0.0f32; 4]; V]; R];
    for kk in 0..block.k {
        // SAFETY: as documented: step kk of the panel, column kk of A's rows.
        let bv: &[[f32; 4]; V] = unsafe { &*block.b.add(kk * block.b_rs).cast() };
        for (r, acc) in acc.iter_mut().enumerate() {
            // SAFETY: as documented.
            let x = unsafe { *block.a.add(r * block.a_rs + kk) };
            for (acc, b) in acc.iter_mut().zip(bv) {
                for (o, b) in acc.iter_mut().zip(b) {
                    *o += x * b;
                }
            }
        }
    }
    for (r, acc) in acc.iter().enumerate().take(block.rows) {
        if r < block.first {
            continue;
        }
        // SAFETY: r is a real row.
        unsafe { store_row(block, r, acc.as_flattened()) };
    }
}

/// A tile shape of `R` rows of a level's registers (`lane` values each),
/// with its kernels for 1..=V registers a row.
macro_rules! shape {
    ($kernel:ident, $name:literal, $lane:literal, $r:literal, $($v:literal),+) => {
        Tile {
            name: $name,
            rows: $r,
            lane: $lane,
            kernels: &[$($kernel::<$r, $v> as Kernel),+],
        }
    };
}

/// Plain code: `R` rows of `V` groups of 4 values.
static PORTABLE: [Tile; 3] = [
    shape!(portable_tile, "4x8", 4, 4, 1, 2),
    shape!(portable_tile, "6x8", 4, 6, 1, 2),
    shape!(portable_tile, "4x16", 4, 4, 1, 2, 3, 4),
];

#[cfg(target_arch = "x86_64")]
mod x86 {
    use std::arch::x86_64::*;

    use super::{Block, Kernel, Tile, store_row};

    /// x86-64-v4: `R` rows of `V` 16-lane registers (R·V accumulators,
    /// V for B: at most 32 registers).
    /// (Shapes of more rows, as 12x32, lose: their rows' addresses cost
    /// more than their fewer loads of B save.)
    pub(super) static V4: [Tile; 2] = [
        shape!(tile512, "8x48", 16, 8, 1, 2, 3),
        shape!(tile512, "6x64", 16, 6, 1, 2, 3, 4),
    ];

    /// x86-64-v3: `R` rows of `V` 8-lane registers (at most 16).
    pub(super) static V3: [Tile; 2] = [
        shape!(tile256, "6x16", 8, 6, 1, 2),
        shape!(tile256, "4x24", 8, 4, 1, 2, 3),
    ];

    /// [`super::dots`] on x86-64-v4 and x86-64-v3: 256-bit registers, which
    /// do better than 512-bit ones on products this small (k is a few
    /// registers either way, and the reduction is shorter).
    ///
    /// # Safety
    /// x86-64-v3; the slices as `dots` asserts them.
    #[target_feature(enable = "avx,avx2,fma")]
    #[allow(clippy::too_many_arguments)]
    pub(super) unsafe fn dots256(
        dst: &mut [f32],
        lhs: &[f32],
        lhs_rs: usize,
        rhs: &[f32],
        rhs_rs: usize,
        m: usize,
        n: usize,
        k: usize,
        scale: f32,
        accumulate: bool,
    ) {
        // The 2 × 4 dot products of rows of the same length, 8 values a step.
        macro_rules! block256 {
            ($a:expr, $b:expr, $k:expr) => {{
                let (a, b, k): ([*const f32; 2], [*const f32; 4], usize) = ($a, $b, $k);
                // SAFETY: the level; rows of k values, loads of 8 from kk,
                // kk + 8 <= k.
                unsafe {
                    let mut acc = [[_mm256_setzero_ps(); 4]; 2];
                    let mut kk = 0;
                    while kk + 8 <= k {
                        let av = [_mm256_loadu_ps(a[0].add(kk)), _mm256_loadu_ps(a[1].add(kk))];
                        for j in 0..4 {
                            let bv = _mm256_loadu_ps(b[j].add(kk));
                            for i in 0..2 {
                                acc[i][j] = _mm256_fmadd_ps(av[i], bv, acc[i][j]);
                            }
                        }
                        kk += 8;
                    }
                    let mut out = [[0.0f32; 4]; 2];
                    for i in 0..2 {
                        // [Σ acc0, Σ acc1, Σ acc2, Σ acc3]: pairs, then quads,
                        // per 128-bit half, then the halves.
                        let y = acc[i];
                        let h =
                            _mm256_hadd_ps(_mm256_hadd_ps(y[0], y[1]), _mm256_hadd_ps(y[2], y[3]));
                        let sums =
                            _mm_add_ps(_mm256_castps256_ps128(h), _mm256_extractf128_ps::<1>(h));
                        _mm_storeu_ps(out[i].as_mut_ptr(), sums);
                    }
                    if kk < k {
                        super::dots_tail(&mut out, a, b, kk, k);
                    }
                    out
                }
            }};
        }
        dots_with!(
            block256, dst, lhs, lhs_rs, rhs, rhs_rs, m, n, k, scale, accumulate
        );
    }

    /// Transpose 8 × 8 values: rows of `src` (`src_rs` apart) become
    /// columns of `dst` (rows `dst_rs` apart).
    ///
    /// # Safety
    /// AVX; 8 rows of 8 values readable at `src`, writable at `dst`.
    #[target_feature(enable = "avx")]
    pub(super) unsafe fn transpose8(src: *const f32, src_rs: usize, dst: *mut f32, dst_rs: usize) {
        // SAFETY: as documented.
        unsafe {
            let r: [__m256; 8] = std::array::from_fn(|i| _mm256_loadu_ps(src.add(i * src_rs)));
            let t0 = _mm256_unpacklo_ps(r[0], r[1]);
            let t1 = _mm256_unpackhi_ps(r[0], r[1]);
            let t2 = _mm256_unpacklo_ps(r[2], r[3]);
            let t3 = _mm256_unpackhi_ps(r[2], r[3]);
            let t4 = _mm256_unpacklo_ps(r[4], r[5]);
            let t5 = _mm256_unpackhi_ps(r[4], r[5]);
            let t6 = _mm256_unpacklo_ps(r[6], r[7]);
            let t7 = _mm256_unpackhi_ps(r[6], r[7]);
            let u0 = _mm256_shuffle_ps::<0x44>(t0, t2);
            let u1 = _mm256_shuffle_ps::<0xEE>(t0, t2);
            let u2 = _mm256_shuffle_ps::<0x44>(t1, t3);
            let u3 = _mm256_shuffle_ps::<0xEE>(t1, t3);
            let u4 = _mm256_shuffle_ps::<0x44>(t4, t6);
            let u5 = _mm256_shuffle_ps::<0xEE>(t4, t6);
            let u6 = _mm256_shuffle_ps::<0x44>(t5, t7);
            let u7 = _mm256_shuffle_ps::<0xEE>(t5, t7);
            let out = [
                _mm256_permute2f128_ps::<0x20>(u0, u4),
                _mm256_permute2f128_ps::<0x20>(u1, u5),
                _mm256_permute2f128_ps::<0x20>(u2, u6),
                _mm256_permute2f128_ps::<0x20>(u3, u7),
                _mm256_permute2f128_ps::<0x31>(u0, u4),
                _mm256_permute2f128_ps::<0x31>(u1, u5),
                _mm256_permute2f128_ps::<0x31>(u2, u6),
                _mm256_permute2f128_ps::<0x31>(u3, u7),
            ];
            for (i, v) in out.iter().enumerate() {
                _mm256_storeu_ps(dst.add(i * dst_rs), *v);
            }
        }
    }

    /// # Safety
    /// x86-64-v4; the block as [`super::run`] makes it.
    #[target_feature(enable = "avx512f,avx512bw,avx512cd,avx512dq,avx512vl,avx2,fma")]
    #[allow(clippy::needless_range_loop)] // acc[v] and bv[v] together
    unsafe fn tile512<const R: usize, const V: usize>(block: &Block) {
        // SAFETY: A holds the tile (R rows of k, a_rs apart), the panel k
        // steps of 16·V values; results go to the block's real rows and
        // columns.
        unsafe {
            let mut acc = [[_mm512_setzero_ps(); V]; R];
            macro_rules! step {
                ($kk:expr) => {{
                    let kk = $kk;
                    let b = block.b.add(kk * 16 * V);
                    let bv: [__m512; V] = std::array::from_fn(|v| _mm512_loadu_ps(b.add(16 * v)));
                    for (r, acc) in acc.iter_mut().enumerate() {
                        let x = _mm512_set1_ps(*block.a.add(r * block.a_rs + kk));
                        for v in 0..V {
                            acc[v] = _mm512_fmadd_ps(x, bv[v], acc[v]);
                        }
                    }
                }};
            }
            // Four steps per iteration: their loads issue ahead of their
            // multiply-adds, and the loop's own work is paid once.
            let mut kk = 0;
            while kk + 4 <= block.k {
                step!(kk);
                step!(kk + 1);
                step!(kk + 2);
                step!(kk + 3);
                kk += 4;
            }
            while kk < block.k {
                step!(kk);
                kk += 1;
            }
            let scale = _mm512_set1_ps(block.scale);
            for (r, acc) in acc.iter().enumerate().take(block.rows) {
                if r < block.first {
                    continue;
                }
                if block.cols == 16 * V {
                    let p = block.dst.add(r * block.dst_rs);
                    for v in 0..V {
                        let value = if block.accumulate {
                            _mm512_fmadd_ps(acc[v], scale, _mm512_loadu_ps(p.add(16 * v)))
                        } else {
                            _mm512_mul_ps(acc[v], scale)
                        };
                        _mm512_storeu_ps(p.add(16 * v), value);
                    }
                } else {
                    // The real columns only, with masked loads and stores.
                    let p = block.dst.add(r * block.dst_rs);
                    for v in 0..V {
                        let c = block.cols.saturating_sub(16 * v).min(16);
                        let mask: __mmask16 = ((1u32 << c) - 1) as u16;
                        let value = if block.accumulate {
                            _mm512_fmadd_ps(
                                acc[v],
                                scale,
                                _mm512_maskz_loadu_ps(mask, p.add(16 * v)),
                            )
                        } else {
                            _mm512_mul_ps(acc[v], scale)
                        };
                        _mm512_mask_storeu_ps(p.add(16 * v), mask, value);
                    }
                }
            }
        }
    }

    /// # Safety
    /// x86-64-v3; the block as [`super::run`] makes it.
    #[target_feature(enable = "avx,avx2,fma")]
    #[allow(clippy::needless_range_loop)] // acc[v] and bv[v] together
    unsafe fn tile256<const R: usize, const V: usize>(block: &Block) {
        // SAFETY: as tile512, 8·V columns.
        unsafe {
            let mut acc = [[_mm256_setzero_ps(); V]; R];
            macro_rules! step {
                ($kk:expr) => {{
                    let kk = $kk;
                    let b = block.b.add(kk * 8 * V);
                    let bv: [__m256; V] = std::array::from_fn(|v| _mm256_loadu_ps(b.add(8 * v)));
                    for (r, acc) in acc.iter_mut().enumerate() {
                        let x = _mm256_broadcast_ss(&*block.a.add(r * block.a_rs + kk));
                        for v in 0..V {
                            acc[v] = _mm256_fmadd_ps(x, bv[v], acc[v]);
                        }
                    }
                }};
            }
            let mut kk = 0;
            while kk + 4 <= block.k {
                step!(kk);
                step!(kk + 1);
                step!(kk + 2);
                step!(kk + 3);
                kk += 4;
            }
            while kk < block.k {
                step!(kk);
                kk += 1;
            }
            let scale = _mm256_set1_ps(block.scale);
            for (r, acc) in acc.iter().enumerate().take(block.rows) {
                if r < block.first {
                    continue;
                }
                if block.cols == 8 * V {
                    let p = block.dst.add(r * block.dst_rs);
                    for v in 0..V {
                        let value = if block.accumulate {
                            _mm256_fmadd_ps(acc[v], scale, _mm256_loadu_ps(p.add(8 * v)))
                        } else {
                            _mm256_mul_ps(acc[v], scale)
                        };
                        _mm256_storeu_ps(p.add(8 * v), value);
                    }
                } else {
                    let mut row = [0.0f32; 32];
                    for v in 0..V {
                        _mm256_storeu_ps(row.as_mut_ptr().add(8 * v), acc[v]);
                    }
                    store_row(block, r, &row);
                }
            }
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod neon {
    use std::arch::aarch64::*;

    use super::{Block, Kernel, Tile, store_row};

    /// NEON: `R` rows of `V` 4-lane registers. The `tile_lane` shapes load
    /// 4 inputs of each row of A at once and multiply by lane (R·V
    /// accumulators, R for A, V for B: at most 32 registers); the `tile`
    /// shapes (`b` for broadcast) load one input of a row at a time, a
    /// load per multiply-add row, but leave more registers to accumulators.
    pub(super) static TILES: [Tile; 5] = [
        shape!(tile_lane, "8x8", 4, 8, 1, 2),
        shape!(tile_lane, "6x12", 4, 6, 1, 2, 3),
        shape!(tile_lane, "4x16", 4, 4, 1, 2, 3, 4),
        shape!(tile, "8x12b", 4, 8, 1, 2, 3),
        shape!(tile, "4x16b", 4, 4, 1, 2, 3, 4),
    ];

    /// [`super::dots`] with NEON.
    ///
    /// # Safety
    /// The slices as `dots` asserts them.
    #[target_feature(enable = "neon")]
    #[allow(clippy::too_many_arguments)]
    pub(super) unsafe fn dots(
        dst: &mut [f32],
        lhs: &[f32],
        lhs_rs: usize,
        rhs: &[f32],
        rhs_rs: usize,
        m: usize,
        n: usize,
        k: usize,
        scale: f32,
        accumulate: bool,
    ) {
        // The 2 × 4 dot products of rows of the same length, 4 values a
        // step, the four sums of a row reduced together by pairwise adds.
        macro_rules! block {
            ($a:expr, $b:expr, $k:expr) => {{
                let (a, b, k): ([*const f32; 2], [*const f32; 4], usize) = ($a, $b, $k);
                // SAFETY: rows of k values, loads of 4 from kk, kk + 4 <= k.
                unsafe {
                    let mut acc = [[vdupq_n_f32(0.0); 4]; 2];
                    let mut kk = 0;
                    while kk + 4 <= k {
                        let av = [vld1q_f32(a[0].add(kk)), vld1q_f32(a[1].add(kk))];
                        for j in 0..4 {
                            let bv = vld1q_f32(b[j].add(kk));
                            for i in 0..2 {
                                acc[i][j] = vfmaq_f32(acc[i][j], av[i], bv);
                            }
                        }
                        kk += 4;
                    }
                    let mut out = [[0.0f32; 4]; 2];
                    for i in 0..2 {
                        let [y0, y1, y2, y3] = acc[i];
                        vst1q_f32(
                            out[i].as_mut_ptr(),
                            vpaddq_f32(vpaddq_f32(y0, y1), vpaddq_f32(y2, y3)),
                        );
                    }
                    if kk < k {
                        super::dots_tail(&mut out, a, b, kk, k);
                    }
                    out
                }
            }};
        }
        dots_with!(
            block, dst, lhs, lhs_rs, rhs, rhs_rs, m, n, k, scale, accumulate
        );
    }

    /// Transpose 4 × 4 values: rows of `src` (`src_rs` apart) become
    /// columns of `dst` (rows `dst_rs` apart).
    ///
    /// # Safety
    /// 4 rows of 4 values readable at `src`, writable at `dst`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn transpose4(src: *const f32, src_rs: usize, dst: *mut f32, dst_rs: usize) {
        // SAFETY: as documented.
        unsafe {
            let r: [float32x4_t; 4] = std::array::from_fn(|i| vld1q_f32(src.add(i * src_rs)));
            let (t0, t1) = (vtrn1q_f32(r[0], r[1]), vtrn2q_f32(r[0], r[1]));
            let (t2, t3) = (vtrn1q_f32(r[2], r[3]), vtrn2q_f32(r[2], r[3]));
            let pairs = |x: float32x4_t| vreinterpretq_f64_f32(x);
            let out = [
                vzip1q_f64(pairs(t0), pairs(t2)),
                vzip1q_f64(pairs(t1), pairs(t3)),
                vzip2q_f64(pairs(t0), pairs(t2)),
                vzip2q_f64(pairs(t1), pairs(t3)),
            ];
            for (i, v) in out.iter().enumerate() {
                vst1q_f32(dst.add(i * dst_rs), vreinterpretq_f32_f64(*v));
            }
        }
    }

    /// # Safety
    /// The block as [`super::run`] makes it (NEON is in every AArch64 CPU).
    #[target_feature(enable = "neon")]
    #[allow(clippy::needless_range_loop)] // acc[v] and bv[v] together
    unsafe fn tile<const R: usize, const V: usize>(block: &Block) {
        // SAFETY: A holds the tile (R rows of k, a_rs apart), the panel k
        // steps of 4·V values; results go to the block's real rows and
        // columns.
        unsafe {
            let mut acc = [[vdupq_n_f32(0.0); V]; R];
            macro_rules! step {
                ($kk:expr) => {{
                    let kk = $kk;
                    let b = block.b.add(kk * block.b_rs);
                    let bv: [float32x4_t; V] = std::array::from_fn(|v| vld1q_f32(b.add(4 * v)));
                    for (r, acc) in acc.iter_mut().enumerate() {
                        let x = vld1q_dup_f32(block.a.add(r * block.a_rs + kk));
                        for v in 0..V {
                            acc[v] = vfmaq_f32(acc[v], bv[v], x);
                        }
                    }
                }};
            }
            let mut kk = 0;
            while kk + 4 <= block.k {
                step!(kk);
                step!(kk + 1);
                step!(kk + 2);
                step!(kk + 3);
                kk += 4;
            }
            while kk < block.k {
                step!(kk);
                kk += 1;
            }
            store::<R, V>(block, &acc);
        }
    }

    /// As [`tile`], four inputs of each row of A loaded at once (A's rows
    /// are contiguous along k) and multiplied by lane: R loads of A per four
    /// steps instead of 4·R.
    ///
    /// # Safety
    /// The block as [`super::run`] makes it (NEON is in every AArch64 CPU).
    #[target_feature(enable = "neon")]
    #[allow(clippy::needless_range_loop)] // acc[r][v], a[r] and bv[v] together
    unsafe fn tile_lane<const R: usize, const V: usize>(block: &Block) {
        // SAFETY: as tile.
        unsafe {
            let mut acc = [[vdupq_n_f32(0.0); V]; R];
            let row = |r: usize| block.a.add(r * block.a_rs);
            macro_rules! step {
                ($kk:expr, $a:expr, $lane:literal) => {{
                    let b = block.b.add(($kk + $lane) * block.b_rs);
                    let bv: [float32x4_t; V] = std::array::from_fn(|v| vld1q_f32(b.add(4 * v)));
                    for r in 0..R {
                        for v in 0..V {
                            acc[r][v] = vfmaq_laneq_f32::<$lane>(acc[r][v], bv[v], $a[r]);
                        }
                    }
                }};
            }
            let mut kk = 0;
            while kk + 4 <= block.k {
                let a: [float32x4_t; R] = std::array::from_fn(|r| vld1q_f32(row(r).add(kk)));
                step!(kk, a, 0);
                step!(kk, a, 1);
                step!(kk, a, 2);
                step!(kk, a, 3);
                kk += 4;
            }
            while kk < block.k {
                let b = block.b.add(kk * block.b_rs);
                let bv: [float32x4_t; V] = std::array::from_fn(|v| vld1q_f32(b.add(4 * v)));
                for r in 0..R {
                    let x = vld1q_dup_f32(row(r).add(kk));
                    for v in 0..V {
                        acc[r][v] = vfmaq_f32(acc[r][v], bv[v], x);
                    }
                }
                kk += 1;
            }
            store::<R, V>(block, &acc);
        }
    }

    /// Store a tile's results (`scale·acc`, plus dst with `accumulate`) to
    /// the block's real rows and columns.
    ///
    /// # Safety
    /// The block as [`super::run`] makes it.
    #[target_feature(enable = "neon")]
    #[inline]
    #[allow(clippy::needless_range_loop)] // acc[v] and the columns together
    unsafe fn store<const R: usize, const V: usize>(block: &Block, acc: &[[float32x4_t; V]; R]) {
        // SAFETY: rows below block.rows and columns below block.cols are
        // inside dst.
        unsafe {
            for (r, acc) in acc.iter().enumerate().take(block.rows) {
                if r < block.first {
                    continue;
                }
                if block.cols == 4 * V {
                    let p = block.dst.add(r * block.dst_rs);
                    for v in 0..V {
                        let scaled = vmulq_n_f32(acc[v], block.scale);
                        let value = if block.accumulate {
                            vaddq_f32(vld1q_f32(p.add(4 * v)), scaled)
                        } else {
                            scaled
                        };
                        vst1q_f32(p.add(4 * v), value);
                    }
                } else {
                    let mut row = [0.0f32; 16];
                    for v in 0..V {
                        vst1q_f32(row.as_mut_ptr().add(4 * v), acc[v]);
                    }
                    store_row(block, r, &row);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every tile shape of every level this CPU has against a plain triple
    /// loop, over shapes that leave edge rows, columns and k blocks (and
    /// fewer rows than a tile), with B given as rows or transposed.
    #[test]
    fn kernels_match_the_definition() {
        for &isa in crate::cpu::supported() {
            for shape in tiles(isa) {
                for &(m, n, k) in &[
                    (1, 1, 1),
                    (5, 7, 3),
                    (13, 33, 64),
                    (12, 32, 64),
                    (25, 100, 17),
                    (64, 70, 300),
                    (7, 64, 513),
                    (29, 150, 64),
                    (13, 130, 70),
                    (17, 129, 5),
                ] {
                    let (lhs_rs, b_rs, dst_rs) = (k + 3, n + 5, n + 2);
                    let lhs: Vec<f32> = (0..m * lhs_rs)
                        .map(|i| ((i * 7) % 13) as f32 * 0.25 - 1.0)
                        .collect();
                    let b: Vec<f32> = (0..k * b_rs)
                        .map(|i| ((i * 5) % 11) as f32 * 0.5 - 2.0)
                        .collect();
                    // The same B, transposed (n rows of k).
                    let bt: Vec<f32> = (0..n * k).map(|i| b[(i % k) * b_rs + i / k]).collect();
                    let init: Vec<f32> = (0..m * dst_rs).map(|i| (i % 3) as f32).collect();
                    for accumulate in [false, true] {
                        let mut want = init.clone();
                        for i in 0..m {
                            for j in 0..n {
                                let dot: f32 = (0..k)
                                    .map(|kk| lhs[i * lhs_rs + kk] * b[kk * b_rs + j])
                                    .sum();
                                let v = 0.5 * dot;
                                want[i * dst_rs + j] = if accumulate {
                                    want[i * dst_rs + j] + v
                                } else {
                                    v
                                };
                            }
                        }
                        for transposed in [false, true] {
                            let mut got = init.clone();
                            let operand = if transposed {
                                Operand::Transposed(&bt, k)
                            } else {
                                Operand::Rows(&b, b_rs)
                            };
                            run(
                                isa, shape, &mut got, dst_rs, &lhs, lhs_rs, operand, m, n, k, 0.5,
                                accumulate,
                            );
                            for (i, (g, w)) in got.iter().zip(&want).enumerate() {
                                assert!(
                                    (g - w).abs() <= 1e-3 * w.abs().max(1.0),
                                    "{} {} {m}x{n}x{k} at {i}: {g} vs {w}",
                                    isa.name(),
                                    shape.name
                                );
                            }
                            // Padding between rows is never written.
                            for i in 0..m {
                                for j in n..dst_rs {
                                    assert_eq!(got[i * dst_rs + j], init[i * dst_rs + j]);
                                }
                            }
                        }
                    }
                }
            }
            // The shapes in use are the level's.
            for kind in [Kind::Transposed, Kind::Rows] {
                for n in [8, 64, 300] {
                    let name = tile(isa, kind, n, n).name;
                    assert!(tiles(isa).iter().any(|t| t.name == name));
                }
            }
            // Dot products (tiny q·kᵀ) against the definition.
            for &(m, n, k) in &[
                (3, 5, 64),
                (11, 21, 64),
                (2, 2, 17),
                (4, 3, 100),
                (1, 1, 16),
                (5, 4, 7),
            ] {
                let lhs: Vec<f32> = (0..m * (k + 2))
                    .map(|i| ((i * 7) % 13) as f32 * 0.25 - 1.0)
                    .collect();
                let rhs: Vec<f32> = (0..n * (k + 1))
                    .map(|i| ((i * 5) % 11) as f32 * 0.5 - 2.0)
                    .collect();
                let mut got = vec![1.0f32; m * n];
                dots(isa, &mut got, &lhs, k + 2, &rhs, k + 1, m, n, k, 0.5, true);
                for i in 0..m {
                    for j in 0..n {
                        let dot: f32 = (0..k)
                            .map(|kk| lhs[i * (k + 2) + kk] * rhs[j * (k + 1) + kk])
                            .sum();
                        let want = 1.0 + 0.5 * dot;
                        assert!(
                            (got[i * n + j] - want).abs() <= 1e-3 * want.abs().max(1.0),
                            "{} dots",
                            isa.name()
                        );
                    }
                }
            }
        }
    }
}
