//! Numeric kernels: attention's matrix products (the pure-Rust `gemm`
//! crate), layer norm, GELU and softmax, on row-major `f32` buffers.

use gemm::Parallelism;

/// `dst (m×n) = lhs (m×k) · rhsᵀ`, where `rhs` is `n×k` row-major with row
/// stride `rhs_rs` (a weight matrix `W` in `x·Wᵀ`, or keys in `q·kᵀ`).
/// `lhs` has row stride `lhs_rs`; `dst` is dense with row stride `n`.
/// With `accumulate`, `dst = dst + scale · lhs · rhsᵀ`; otherwise
/// `dst = scale · lhs · rhsᵀ`.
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
    let parallelism = if threads > 1 && m * n * k >= 1 << 18 {
        Parallelism::Rayon(threads)
    } else {
        Parallelism::None
    };
    // SAFETY: the asserts above keep every access inside the slices; the
    // element (r, c) of lhs is lhs[r*lhs_rs + c], of rhsᵀ is rhs[c*rhs_rs + r].
    unsafe {
        gemm::gemm(
            m,
            n,
            k,
            dst.as_mut_ptr(),
            1,
            n as isize,
            accumulate,
            lhs.as_ptr(),
            1,
            lhs_rs as isize,
            rhs.as_ptr(),
            rhs_rs as isize,
            1,
            1.0,
            scale,
            false,
            false,
            false,
            parallelism,
        );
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
    // SAFETY: bounds asserted above; element (r, c) of rhs is rhs[r*rhs_rs + c].
    unsafe {
        gemm::gemm(
            m,
            n,
            k,
            dst.as_mut_ptr(),
            1,
            dst_rs as isize,
            false,
            lhs.as_ptr(),
            1,
            lhs_rs as isize,
            rhs.as_ptr(),
            1,
            rhs_rs as isize,
            1.0,
            1.0,
            false,
            false,
            false,
            Parallelism::None,
        );
    }
}

/// Instruction sets the kernels are compiled for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Isa {
    Avx512,
    Avx2,
    Portable,
}

/// The instruction set the kernels use: the best this CPU has (AVX-512,
/// AVX2 with FMA and F16C, or baseline), or a lesser one named by `FLEET_GUARD_ISA`
/// (`avx512`, `avx2`, `portable`) to compare kernels.
pub fn isa() -> Isa {
    static ISA: std::sync::OnceLock<Isa> = std::sync::OnceLock::new();
    *ISA.get_or_init(|| {
        let mut best = Isa::Portable;
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx512f") {
                best = Isa::Avx512;
            } else if std::arch::is_x86_feature_detected!("avx2")
                && std::arch::is_x86_feature_detected!("fma")
                && std::arch::is_x86_feature_detected!("f16c")
            {
                best = Isa::Avx2;
            }
        }
        let rank = |isa| {
            [Isa::Portable, Isa::Avx2, Isa::Avx512]
                .iter()
                .position(|i| *i == isa)
        };
        let wanted = match std::env::var("FLEET_GUARD_ISA").as_deref() {
            Ok("avx512") => Isa::Avx512,
            Ok("avx2") => Isa::Avx2,
            Ok("portable") => Isa::Portable,
            _ => best,
        };
        if rank(wanted) <= rank(best) {
            wanted
        } else {
            best
        }
    })
}

/// Define `pub fn $name` running `$body` compiled for the instruction set
/// from [`isa`], so one portable binary still gets vector code.
macro_rules! dispatch {
    ($(#[$doc:meta])* $name:ident($($arg:ident: $ty:ty),*) $body:block) => {
        $(#[$doc])*
        pub fn $name($($arg: $ty),*) {
            #[inline(always)]
            fn generic($($arg: $ty),*) $body
            #[cfg(target_arch = "x86_64")]
            {
                #[target_feature(enable = "avx512f")]
                unsafe fn avx512($($arg: $ty),*) {
                    generic($($arg),*)
                }
                #[target_feature(enable = "avx2,fma")]
                unsafe fn avx2($($arg: $ty),*) {
                    generic($($arg),*)
                }
                match isa() {
                    // SAFETY: isa() only reports features the CPU has.
                    Isa::Avx512 => return unsafe { avx512($($arg),*) },
                    // SAFETY: as above.
                    Isa::Avx2 => return unsafe { avx2($($arg),*) },
                    Isa::Portable => {}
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
    const LOG2E: f32 = std::f32::consts::LOG2_E;
    const C1: f32 = 0.693_359_4;
    const C2: f32 = -2.121_944_4e-4;
    let x = x.clamp(-87.336_55, 88.722_83);
    // floor(x·log2e + 0.5) without a libm call.
    let t = x * LOG2E + 0.5;
    let mut n = t as i32;
    if (n as f32) > t {
        n -= 1;
    }
    let nf = n as f32;
    let r = x - nf * C1 - nf * C2;
    let z = r * r;
    let y = (((((1.987_569_1e-4 * r + 1.398_199_9e-3) * r + 8.333_452e-3) * r + 4.166_579_6e-2)
        * r
        + 1.666_666_5e-1)
        * r
        + 0.5)
        * z
        + r
        + 1.0;
    y * f32::from_bits(((n + 127) as u32) << 23)
}

/// erf by Abramowitz–Stegun 7.1.26 (1.5e-7 in exact arithmetic, below 5e-7
/// in f32), the approximation PyTorch's vectorised CPU kernels use.
#[inline(always)]
pub fn erf(x: f32) -> f32 {
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let a = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * a);
    let poly = ((((1.061_405_4 * t - 1.453_152) * t + 1.421_413_8) * t - 0.284_496_74) * t
        + 0.254_829_6)
        * t;
    sign * (1.0 - poly * exp(-a * a))
}

dispatch! {
    /// GELU with erf, as `torch.nn.functional.gelu`.
    gelu(x: &mut [f32]) {
        const FRAC_1_SQRT_2: f32 = std::f32::consts::FRAC_1_SQRT_2;
        for v in x {
            *v = 0.5 * *v * (1.0 + erf(*v * FRAC_1_SQRT_2));
        }
    }
}

dispatch! {
    /// In-place softmax over each row of width `width`.
    softmax_rows(x: &mut [f32], width: usize) {
        for row in x.chunks_exact_mut(width) {
            let max = max(row);
            for v in row.iter_mut() {
                *v = exp(*v - max);
            }
            let inv = 1.0 / sum(row);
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

    #[test]
    fn exp_and_erf_are_accurate() {
        let mut worst_exp = 0.0f32;
        let mut worst_erf = 0.0f32;
        for i in -80_000..80_000 {
            let x = i as f32 * 1e-3;
            let want = x.exp();
            worst_exp = worst_exp.max(((exp(x) - want) / want).abs());
            worst_erf = worst_erf.max((erf(x) - libm::erff(x)).abs());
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
