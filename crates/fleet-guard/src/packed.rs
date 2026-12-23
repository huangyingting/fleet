//! Linear-layer products with the weights packed once, at load time, into
//! panels of `NR` output columns (`k × NR` each, contiguous), so a product
//! streams every panel from memory exactly once and reuses it, from cache,
//! for all token rows. Activations are packed per product into tiles of
//! rows, each element broadcast against a panel row. Kernels for AVX-512
//! and AVX2+FMA are chosen at run time, with a portable fallback.

use rayon::prelude::*;

use crate::ops::{Isa, isa};

/// Output columns per panel.
const NR: usize = 32;

/// A cache line of floats: panels start on line boundaries, so vector
/// loads never straddle two lines.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
struct Line([f32; 16]);

pub struct Packed {
    lines: Vec<Line>,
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
    /// From an `outputs × inputs` row-major matrix (PyTorch's layout).
    pub fn new(weight: &[f32], outputs: usize, inputs: usize) -> Self {
        assert_eq!(weight.len(), outputs * inputs);
        let panels = outputs.div_ceil(NR);
        let mut lines = vec![Line([0.0; 16]); panels * inputs * NR / 16];
        // SAFETY: as in data().
        let data: &mut [f32] =
            unsafe { std::slice::from_raw_parts_mut(lines.as_mut_ptr().cast(), lines.len() * 16) };
        for (c, row) in weight.chunks_exact(inputs).enumerate() {
            let panel = &mut data[(c / NR) * inputs * NR..];
            for (kk, w) in row.iter().enumerate() {
                panel[kk * NR + c % NR] = *w;
            }
        }
        Self {
            lines,
            inputs,
            outputs,
        }
    }

    fn data(&self) -> &[f32] {
        // SAFETY: Line is 16 f32s with no padding (repr(C), 64 bytes).
        unsafe { std::slice::from_raw_parts(self.lines.as_ptr().cast(), self.lines.len() * 16) }
    }

    /// `dst (m × outputs, dense) += x (m × inputs)`, `x` with row stride
    /// `x_rs`.
    pub fn matmul_add(&self, dst: &mut [f32], x: &[f32], x_rs: usize, m: usize, threads: usize) {
        let (k, n) = (self.inputs, self.outputs);
        assert!(dst.len() >= m * n);
        assert!(m == 0 || x.len() >= (m - 1) * x_rs + k);
        let panels = n.div_ceil(NR);
        let parallel = threads > 1 && panels > 1 && m * n * k >= 1 << 18;
        let isa = isa();
        let rows = Rows::new(isa, x, x_rs, m, k, parallel);
        let out = SendPtr(dst.as_mut_ptr());
        let run = |panel: usize| {
            let cols = (n - panel * NR).min(NR);
            let b = &self.data()[panel * k * NR..(panel + 1) * k * NR];
            // SAFETY: rows 0..m of columns panel*NR..+cols are inside dst
            // (asserted above) and only this call writes them.
            unsafe { panel_product(&rows, out.get().add(panel * NR), n, cols, b) }
        };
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
    }
}

/// Rows per tile of the vector kernels: AVX-512 keeps 12 rows × 2 vectors
/// = 24 of its 32 registers as accumulators; AVX2 6 × 2 of 16 (over half a
/// panel at a time).
const MR512: usize = 12;
const MR256: usize = 6;

/// Panel rows (`k`) per block: a block of the weight panel (32 KB) stays
/// in L1 while every row tile is multiplied with it.
const KC: usize = 256;

/// The activations, as the kernel for `isa` reads them: for the vector
/// kernels, packed in tiles of `mr` rows, each tile `k × mr` (element
/// `(r, kk)` at `kk·mr + r`), so broadcasts read memory sequentially.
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

/// One panel: `dst[r][0..cols] += Σ_kk x[r][kk] · b[kk][0..cols]` for
/// every row `r`.
///
/// # Safety
/// `dst` must be valid for `rows.m` rows (stride `dst_rs`) of `cols`
/// columns; `b` must hold `rows.k` panel rows.
unsafe fn panel_product(rows: &Rows, dst: *mut f32, dst_rs: usize, cols: usize, b: &[f32]) {
    let (m, k) = (rows.m, rows.k);
    assert!(b.len() >= k * NR);
    #[cfg(target_arch = "x86_64")]
    if cols == NR {
        let a = rows.packed.as_ptr();
        match rows.isa {
            // SAFETY: the CPU has the features (isa()); the packed tiles
            // cover m rows of k; bounds of dst as documented.
            Isa::Avx512 => return unsafe { x86::panel_avx512(dst, dst_rs, a, m, b.as_ptr(), k) },
            Isa::Avx2 => return unsafe { x86::panel_avx2(dst, dst_rs, a, m, b.as_ptr(), k) },
            Isa::Portable => {}
        }
    }
    for r in 0..m {
        // SAFETY: as documented.
        let row = unsafe { std::slice::from_raw_parts_mut(dst.add(r * dst_rs), cols) };
        let a = &rows.x[r * rows.x_rs..r * rows.x_rs + k];
        for (kk, a) in a.iter().enumerate() {
            for (d, w) in row.iter_mut().zip(&b[kk * NR..kk * NR + cols]) {
                *d += a * w;
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use std::arch::x86_64::*;

    use super::{KC, MR256, MR512, NR};

    /// `a` is the packed activations (tiles of MR512 rows).
    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn panel_avx512(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        m: usize,
        b: *const f32,
        k: usize,
    ) {
        const MR: usize = MR512;
        // SAFETY (all tiles): rows r..r+R are below m, panel rows
        // kb..kb+kc below k; tile t of a starts at t·MR·k = r·k.
        unsafe {
            for kb in (0..k).step_by(KC) {
                let kc = KC.min(k - kb);
                let bk = b.add(kb * NR);
                let mut r = 0;
                while r + MR <= m {
                    tile512::<MR>(dst.add(r * dst_rs), dst_rs, a.add(r * k + kb * MR), bk, kc);
                    r += MR;
                }
                let (d, ar) = (dst.add(r * dst_rs), a.add(r * k + kb * MR));
                match m - r {
                    0 => {}
                    1 => tile512::<1>(d, dst_rs, ar, bk, kc),
                    2 => tile512::<2>(d, dst_rs, ar, bk, kc),
                    3 => tile512::<3>(d, dst_rs, ar, bk, kc),
                    4 => tile512::<4>(d, dst_rs, ar, bk, kc),
                    5 => tile512::<5>(d, dst_rs, ar, bk, kc),
                    6 => tile512::<6>(d, dst_rs, ar, bk, kc),
                    7 => tile512::<7>(d, dst_rs, ar, bk, kc),
                    8 => tile512::<8>(d, dst_rs, ar, bk, kc),
                    9 => tile512::<9>(d, dst_rs, ar, bk, kc),
                    10 => tile512::<10>(d, dst_rs, ar, bk, kc),
                    _ => tile512::<11>(d, dst_rs, ar, bk, kc),
                }
            }
        }
    }

    #[target_feature(enable = "avx512f")]
    #[inline]
    unsafe fn tile512<const R: usize>(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        b: *const f32,
        kc: usize,
    ) {
        // SAFETY: the caller keeps R rows of dst (NR columns), kc packed
        // steps of a and kc panel rows of b in bounds.
        unsafe {
            let mut acc = [[_mm512_setzero_ps(); 2]; R];
            for (r, acc) in acc.iter_mut().enumerate() {
                acc[0] = _mm512_loadu_ps(dst.add(r * dst_rs));
                acc[1] = _mm512_loadu_ps(dst.add(r * dst_rs + 16));
            }
            for kk in 0..kc {
                let b0 = _mm512_loadu_ps(b.add(kk * NR));
                let b1 = _mm512_loadu_ps(b.add(kk * NR + 16));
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

    /// `a` is the packed activations (tiles of MR256 rows).
    #[target_feature(enable = "avx2,fma")]
    pub(super) unsafe fn panel_avx2(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        m: usize,
        b: *const f32,
        k: usize,
    ) {
        const MR: usize = MR256;
        // SAFETY: as panel_avx512; half is 0 or 16 of the NR columns.
        unsafe {
            for kb in (0..k).step_by(KC) {
                let kc = KC.min(k - kb);
                for half in [0, 16] {
                    let bk = b.add(kb * NR + half);
                    let mut r = 0;
                    while r + MR <= m {
                        tile256::<MR>(
                            dst.add(r * dst_rs + half),
                            dst_rs,
                            a.add(r * k + kb * MR),
                            bk,
                            kc,
                        );
                        r += MR;
                    }
                    let (d, ar) = (dst.add(r * dst_rs + half), a.add(r * k + kb * MR));
                    match m - r {
                        0 => {}
                        1 => tile256::<1>(d, dst_rs, ar, bk, kc),
                        2 => tile256::<2>(d, dst_rs, ar, bk, kc),
                        3 => tile256::<3>(d, dst_rs, ar, bk, kc),
                        4 => tile256::<4>(d, dst_rs, ar, bk, kc),
                        _ => tile256::<5>(d, dst_rs, ar, bk, kc),
                    }
                }
            }
        }
    }

    #[target_feature(enable = "avx2,fma")]
    #[inline]
    unsafe fn tile256<const R: usize>(
        dst: *mut f32,
        dst_rs: usize,
        a: *const f32,
        b: *const f32,
        kc: usize,
    ) {
        // SAFETY: as tile512, for 16 columns.
        unsafe {
            let mut acc = [[_mm256_setzero_ps(); 2]; R];
            for (r, acc) in acc.iter_mut().enumerate() {
                acc[0] = _mm256_loadu_ps(dst.add(r * dst_rs));
                acc[1] = _mm256_loadu_ps(dst.add(r * dst_rs + 8));
            }
            for kk in 0..kc {
                let b0 = _mm256_loadu_ps(b.add(kk * NR));
                let b1 = _mm256_loadu_ps(b.add(kk * NR + 8));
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(isa_override: Option<Isa>) {
        for (m, n, k) in [
            (1, 2, 5),
            (5, 32, 7),
            (13, 70, 33),
            (30, 96, 64),
            (7, 64, 768),
            (25, 64, 600),
        ] {
            let w: Vec<f32> = (0..n * k).map(|i| (i as f32 * 0.37).sin()).collect();
            let x: Vec<f32> = (0..m * (k + 3)).map(|i| (i as f32 * 0.11).cos()).collect();
            let packed = Packed::new(&w, n, k);
            let mut out = vec![1.0; m * n];
            match isa_override {
                None => packed.matmul_add(&mut out, &x, k + 3, m, 4),
                Some(isa) => {
                    let rows = Rows::new(isa, &x, k + 3, m, k, false);
                    for panel in 0..n.div_ceil(NR) {
                        let cols = (n - panel * NR).min(NR);
                        let b = &packed.data()[panel * k * NR..(panel + 1) * k * NR];
                        unsafe {
                            panel_product(&rows, out.as_mut_ptr().add(panel * NR), n, cols, b)
                        };
                    }
                }
            }
            for r in 0..m {
                for c in 0..n {
                    let dot: f32 = (0..k).map(|i| x[r * (k + 3) + i] * w[c * k + i]).sum();
                    assert!(
                        (out[r * n + c] - 1.0 - dot).abs() < 1e-3,
                        "{m}×{n}×{k} at ({r},{c})"
                    );
                }
            }
        }
    }

    #[test]
    fn packed_products_match_naive() {
        check(None);
        check(Some(Isa::Portable));
        if isa() == Isa::Avx512 {
            check(Some(Isa::Avx2));
        }
    }
}
