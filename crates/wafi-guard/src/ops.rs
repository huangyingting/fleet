//! Numeric kernels: attention's matrix products (their tiles are in
//! `attention`), layer norm, GELU and softmax, on row-major `f32` buffers.

use rayon::prelude::*;

pub use crate::cpu::{Isa, isa};

/// `dst (m×n) = lhs (m×k) · rhsᵀ`, where `rhs` is `n×k` row-major with row
/// stride `rhs_rs` (keys in `q·kᵀ`). `lhs` has row stride `lhs_rs`; `dst`
/// is dense with row stride `n`. With `accumulate`,
/// `dst = dst + scale · lhs · rhsᵀ`; otherwise `dst = scale · lhs · rhsᵀ`.
/// With `threads` > 1, large products are split by rows.
#[allow(clippy::too_many_arguments)]
pub fn matmul_t(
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
    threads: usize,
) {
    assert!(dst.len() >= m * n);
    assert!(m == 0 || lhs.len() >= (m - 1) * lhs_rs + k);
    assert!(n == 0 || rhs.len() >= (n - 1) * rhs_rs + k);
    if m == 0 || n == 0 {
        return;
    }
    let isa = isa();
    let rows_per_task = if threads > 1 && m * n * k >= 1 << 18 {
        m.div_ceil(threads)
    } else {
        m
    };
    let part = |(task, dst): (usize, &mut [f32])| {
        let first = task * rows_per_task;
        let rows = dst.len() / n;
        let lhs = &lhs[first * lhs_rs..];
        crate::attention::product_t(
            isa, dst, lhs, lhs_rs, rhs, rhs_rs, rows, n, k, scale, accumulate,
        );
    };
    let dst = &mut dst[..m * n];
    if rows_per_task < m
        && let Ok(pool) = rayon::ThreadPoolBuilder::new().num_threads(threads).build()
    {
        pool.install(|| {
            dst.par_chunks_mut(rows_per_task * n)
                .enumerate()
                .for_each(part)
        });
    } else {
        part((0, dst));
    }
}

/// `dst (m×n) = lhs (m×k) · rhs (k×n)`, rhs row-major with row stride
/// `rhs_rs` (attention probabilities times values).
#[allow(clippy::too_many_arguments)]
pub fn matmul(
    dst: &mut [f32],
    dst_rs: usize,
    lhs: &[f32],
    lhs_rs: usize,
    rhs: &[f32],
    rhs_rs: usize,
    m: usize,
    n: usize,
    k: usize,
) {
    assert!(m == 0 || dst.len() >= (m - 1) * dst_rs + n);
    assert!(m == 0 || lhs.len() >= (m - 1) * lhs_rs + k);
    assert!(k == 0 || rhs.len() >= (k - 1) * rhs_rs + n);
    crate::attention::product(
        isa(),
        dst,
        dst_rs,
        lhs,
        lhs_rs,
        rhs,
        rhs_rs,
        m,
        n,
        k,
        1.0,
        false,
    );
}

/// Define `pub fn $name` running `$body` compiled for the level from
/// [`isa`], so one portable binary still gets vector code (NEON is every
/// AArch64 target's baseline, so plain code is vector code there).
macro_rules! dispatch {
    // With `[F]`: the body is generic over `const F: bool`, true where the
    // level has fused multiply-add (x86-64-v3 and v4; AArch64, whose
    // baseline has it), for [`madd`].
    ($(#[$doc:meta])* $name:ident [$fma:ident] ($($arg:ident: $ty:ty),*) $body:block) => {
        $(#[$doc])*
        pub fn $name($($arg: $ty),*) {
            #[inline(always)]
            fn generic<const $fma: bool>($($arg: $ty),*) $body
            #[cfg(target_arch = "x86_64")]
            {
                #[target_feature(enable = "avx512f,avx512bw,avx512cd,avx512dq,avx512vl,avx2,fma")]
                unsafe fn v4($($arg: $ty),*) {
                    generic::<true>($($arg),*)
                }
                #[target_feature(enable = "avx,avx2,fma,f16c,sse4.1")]
                unsafe fn v3($($arg: $ty),*) {
                    generic::<true>($($arg),*)
                }
                match isa() {
                    // SAFETY: isa() only reports levels the CPU has.
                    Isa::X86V4 => return unsafe { v4($($arg),*) },
                    // SAFETY: as above.
                    Isa::X86V3 => return unsafe { v3($($arg),*) },
                    _ => {}
                }
            }
            generic::<{ cfg!(target_arch = "aarch64") }>($($arg),*)
        }
    };
    ($(#[$doc:meta])* $name:ident($($arg:ident: $ty:ty),*) $body:block) => {
        $(#[$doc])*
        pub fn $name($($arg: $ty),*) {
            #[inline(always)]
            fn generic($($arg: $ty),*) $body
            #[cfg(target_arch = "x86_64")]
            {
                #[target_feature(enable = "avx512f,avx512bw,avx512cd,avx512dq,avx512vl,avx2,fma")]
                unsafe fn v4($($arg: $ty),*) {
                    generic($($arg),*)
                }
                #[target_feature(enable = "avx,avx2,fma,f16c")]
                unsafe fn v3($($arg: $ty),*) {
                    generic($($arg),*)
                }
                match isa() {
                    // SAFETY: isa() only reports levels the CPU has.
                    Isa::X86V4 => return unsafe { v4($($arg),*) },
                    // SAFETY: as above.
                    Isa::X86V3 => return unsafe { v3($($arg),*) },
                    _ => {}
                }
            }
            generic($($arg),*)
        }
    };
}

/// Partial results per lane let the compiler vectorise reductions (a
/// single running sum or max is sequential in floating point).
const LANES: usize = 16;

#[inline(always)]
fn sum(x: &[f32]) -> f32 {
    let mut lanes = [0.0f32; LANES];
    let (chunks, rest) = x.as_chunks::<LANES>();
    for chunk in chunks {
        for (l, v) in lanes.iter_mut().zip(chunk) {
            *l += v;
        }
    }
    lanes.iter().sum::<f32>() + rest.iter().sum::<f32>()
}

#[inline(always)]
fn max(x: &[f32]) -> f32 {
    let mut lanes = [f32::NEG_INFINITY; LANES];
    let (chunks, rest) = x.as_chunks::<LANES>();
    for chunk in chunks {
        for (l, v) in lanes.iter_mut().zip(chunk) {
            *l = if *v > *l { *v } else { *l };
        }
    }
    lanes
        .iter()
        .chain(rest)
        .fold(f32::NEG_INFINITY, |a, b| a.max(*b))
}

dispatch! {
    /// In-place layer norm over each row of width `gamma.len()`.
    layer_norm(x: &mut [f32], gamma: &[f32], beta: &[f32], eps: f32) {
        let width = gamma.len();
        for row in x.chunks_exact_mut(width) {
            let mean = sum(row) / width as f32;
            let mut lanes = [0.0f32; LANES];
            let (chunks, rest) = row.as_chunks::<LANES>();
            for chunk in chunks {
                for (l, v) in lanes.iter_mut().zip(chunk) {
                    *l += (v - mean) * (v - mean);
                }
            }
            let var = lanes.iter().sum::<f32>() + rest.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>();
            let inv = 1.0 / (var / width as f32 + eps).sqrt();
            for ((v, g), b) in row.iter_mut().zip(gamma).zip(beta) {
                *v = (*v - mean) * inv * g + b;
            }
        }
    }
}

/// `e^x` for f32: Cephes' range reduction and polynomial (about 1 ulp),
/// inlined so loops over it vectorise.
#[inline(always)]
pub fn exp(x: f32) -> f32 {
    exp_with::<false>(x)
}

/// `a·x + acc`: one fused instruction where the level has FMA (`F`), else
/// a multiply and an add (a fused one would be a slow library call).
#[inline(always)]
pub fn madd<const F: bool>(a: f32, x: f32, acc: f32) -> f32 {
    if F { a.mul_add(x, acc) } else { a * x + acc }
}

/// [`exp`] with fused multiply-adds (`F`). n = round(x·log2 e) comes from
/// adding 1.5·2²³ (the sum's low mantissa bits are then n), and 2ⁿ from
/// those bits with integer operations: no float-to-integer conversion,
/// whose saturating form does not vectorise.
#[inline(always)]
pub fn exp_with<const F: bool>(x: f32) -> f32 {
    const LOG2E: f32 = std::f32::consts::LOG2_E;
    const C1: f32 = 0.693_359_4;
    const C2: f32 = -2.121_944_4e-4;
    const SHIFTER: f32 = 12_582_912.0;
    let x = x.clamp(-87.336_55, 88.722_83);
    let k = madd::<F>(x, LOG2E, SHIFTER);
    let nf = k - SHIFTER;
    let r = madd::<F>(nf, -C2, madd::<F>(nf, -C1, x));
    let z = r * r;
    let mut p = madd::<F>(1.987_569_1e-4, r, 1.398_199_9e-3);
    p = madd::<F>(p, r, 8.333_452e-3);
    p = madd::<F>(p, r, 4.166_579_6e-2);
    p = madd::<F>(p, r, 1.666_666_5e-1);
    p = madd::<F>(p, r, 0.5);
    let y = madd::<F>(p, z, r) + 1.0;
    let n = k.to_bits().wrapping_sub(SHIFTER.to_bits());
    y * f32::from_bits(n.wrapping_add(127) << 23)
}

/// erf by Abramowitz–Stegun 7.1.26 (1.5e-7 in exact arithmetic, below 5e-7
/// in f32), the approximation PyTorch's vectorised CPU kernels use.
#[inline(always)]
pub fn erf(x: f32) -> f32 {
    erf_with::<false>(x)
}

/// [`erf`] with fused multiply-adds (`F`).
#[inline(always)]
pub fn erf_with<const F: bool>(x: f32) -> f32 {
    let a = x.abs();
    let t = 1.0 / madd::<F>(0.327_591_1, a, 1.0);
    let mut p = madd::<F>(1.061_405_4, t, -1.453_152);
    p = madd::<F>(p, t, 1.421_413_8);
    p = madd::<F>(p, t, -0.284_496_74);
    p = madd::<F>(p, t, 0.254_829_6);
    let value = madd::<F>(-p * t, exp_with::<F>(-a * a), 1.0);
    value.copysign(x)
}

dispatch! {
    /// GELU with erf, as `torch.nn.functional.gelu`.
    gelu[F](x: &mut [f32]) {
        const FRAC_1_SQRT_2: f32 = std::f32::consts::FRAC_1_SQRT_2;
        for v in x {
            *v = 0.5 * *v * (1.0 + erf_with::<F>(*v * FRAC_1_SQRT_2));
        }
    }
}

dispatch! {
    /// In-place softmax over each row of width `width`.
    softmax_rows[F](x: &mut [f32], width: usize) {
        for row in x.chunks_exact_mut(width) {
            let max = max(row);
            // The exponentials and their sum in one pass (per-lane partial
            // sums, so it vectorises).
            let mut lanes = [0.0f32; LANES];
            let (chunks, rest) = row.as_chunks_mut::<LANES>();
            for chunk in chunks {
                for (l, v) in lanes.iter_mut().zip(chunk.iter_mut()) {
                    *v = exp_with::<F>(*v - max);
                    *l += *v;
                }
            }
            let mut total = lanes.iter().sum::<f32>();
            for v in rest {
                *v = exp_with::<F>(*v - max);
                total += *v;
            }
            let inv = 1.0 / total;
            for v in row.iter_mut() {
                *v *= inv;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matmul_transposed_matches_naive() {
        let (m, n, k) = (5, 7, 33);
        let a: Vec<f32> = (0..m * k).map(|i| (i as f32 * 0.37).sin()).collect();
        let w: Vec<f32> = (0..n * k).map(|i| (i as f32 * 0.11).cos()).collect();
        let mut out = vec![1.0; m * n];
        matmul_t(&mut out, &a, k, &w, k, m, n, k, 0.5, true, 4);
        for r in 0..m {
            for c in 0..n {
                let dot: f32 = (0..k).map(|i| a[r * k + i] * w[c * k + i]).sum();
                assert!((out[r * n + c] - (1.0 + 0.5 * dot)).abs() < 1e-4);
            }
        }
        let mut out2 = vec![0.0; m * k];
        let b: Vec<f32> = (0..n * k).map(|i| i as f32 * 0.01).collect();
        // (m×n)·(n×k)
        let lhs: Vec<f32> = (0..m * n).map(|i| i as f32 * 0.1).collect();
        matmul(&mut out2, k, &lhs, n, &b, k, m, k, n);
        for r in 0..m {
            for c in 0..k {
                let dot: f32 = (0..n).map(|i| lhs[r * n + i] * b[i * k + c]).sum();
                assert!((out2[r * k + c] - dot).abs() < 1e-3);
            }
        }
    }

    /// erf in f64, as a reference: its Maclaurin series near 0 (terms
    /// alternate but stay small there), the continued fraction for erfc
    /// further out.
    fn erf_reference(x: f64) -> f64 {
        let a = x.abs();
        let value = if a < 2.5 {
            let (mut term, mut sum) = (a, a);
            for n in 1..200 {
                term *= -a * a / n as f64;
                let next = term / (2 * n + 1) as f64;
                sum += next;
                if next.abs() < 1e-18 {
                    break;
                }
            }
            sum * 2.0 / std::f64::consts::PI.sqrt()
        } else {
            // erfc(a) = e^{-a²}/√π · 1/(a + (1/2)/(a + 1/(a + (3/2)/(a + ...))))
            let mut f = a;
            for n in (1..200).rev() {
                f = a + (n as f64 / 2.0) / f;
            }
            1.0 - (-a * a).exp() / std::f64::consts::PI.sqrt() / f
        };
        value.copysign(x)
    }

    #[test]
    fn exp_and_erf_are_accurate() {
        // The reference itself, at known values.
        for (x, want) in [
            (0.5, 0.520_499_877_813_046_5),
            (1.0, 0.842_700_792_949_714_9),
            (2.0, 0.995_322_265_018_952_7),
            (3.0, 0.999_977_909_503_001_4),
        ] {
            assert!((erf_reference(x) - want).abs() < 1e-15, "{x}");
        }
        let mut worst_exp = 0.0f32;
        let mut worst_erf = 0.0f32;
        for i in -80_000..80_000 {
            let x = i as f32 * 1e-3;
            let want = x.exp();
            worst_exp = worst_exp.max(((exp(x) - want) / want).abs());
            worst_erf = worst_erf.max((erf(x) as f64 - erf_reference(x as f64)).abs() as f32);
            // The fused forms: the same accuracy.
            worst_exp = worst_exp.max(((exp_with::<true>(x) - want) / want).abs());
            worst_erf =
                worst_erf.max((erf_with::<true>(x) as f64 - erf_reference(x as f64)).abs() as f32);
        }
        assert!(worst_exp < 3e-7, "exp relative error {worst_exp}");
        assert!(worst_erf < 5e-7, "erf absolute error {worst_erf}");
        assert_eq!(exp(-200.0), (-87.336_55f32).exp());
    }

    #[test]
    fn elementwise_kernels() {
        let mut x = vec![1.0, 2.0, 3.0, 4.0];
        softmax_rows(&mut x, 4);
        assert!((x.iter().sum::<f32>() - 1.0).abs() < 1e-6 && x[3] > x[2]);
        let mut g = vec![0.0, 1.0, -1.0];
        gelu(&mut g);
        assert!(
            g[0] == 0.0 && (g[1] - 0.841_344_7).abs() < 1e-6 && (g[2] + 0.158_655_26).abs() < 1e-6
        );
        let mut l = vec![1.0, 2.0, 3.0];
        layer_norm(&mut l, &[1.0; 3], &[0.0; 3], 1e-7);
        assert!((l[0] + 1.224_744_8).abs() < 1e-5 && l[1].abs() < 1e-6);
    }
}
