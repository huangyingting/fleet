//! The guard model's vector kernels (weight products on packed weights,
//! attention's products) at every instruction-set level this CPU has
//! give what the portable code gives, within floating-point rounding (the
//! levels add in different orders and fuse multiply-adds), over random
//! shapes around the kernels' tile sizes and inputs that start anywhere
//! in their buffers (not just aligned).

use wafi_guard::attention;
use wafi_guard::cpu::{Isa, supported};
use wafi_guard::packed::{Packed, Precision};

/// xorshift64*: values in [-1, 1).
struct Values(u64);

impl Values {
    fn next(&mut self) -> f32 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let x = self.0.wrapping_mul(0x2545_f491_4f6c_dd1d);
        (x >> 40) as f32 / (1u64 << 23) as f32 - 1.0
    }

    fn vec(&mut self, n: usize) -> Vec<f32> {
        (0..n).map(|_| self.next()).collect()
    }

    fn below(&mut self, n: usize) -> usize {
        ((self.next() + 1.0) / 2.0 * n as f32) as usize % n.max(1)
    }
}

/// Whether `got` is `want` within rounding of sums of `k` products of
/// values below 1.
fn close(got: &[f32], want: &[f32], k: usize) -> Result<(), String> {
    let tolerance = 1e-5 * (k as f32).max(1.0);
    for (i, (g, w)) in got.iter().zip(want).enumerate() {
        if (g - w).abs() > tolerance * w.abs().max(1.0) {
            return Err(format!(
                "element {i}: {g} against {w} (tolerance {tolerance})"
            ));
        }
    }
    Ok(())
}

/// Shapes around the tiles: small, odd, and a few past 64.
fn shapes(v: &mut Values) -> Vec<(usize, usize, usize)> {
    let mut out = vec![
        (1, 1, 1),
        (1, 16, 16),
        (3, 17, 33),
        (8, 64, 64),
        (13, 96, 130),
        (32, 768, 64),
    ];
    for _ in 0..60 {
        out.push((1 + v.below(40), 1 + v.below(140), 1 + v.below(140)));
    }
    out
}

#[test]
fn weight_products_agree_at_every_level() {
    let mut v = Values(0x1234_5678_9abc_def1);
    for (m, outputs, inputs) in shapes(&mut v) {
        let weight = v.vec(outputs * inputs);
        // The input starts anywhere (an offset), rows a stride apart.
        let (offset, stride) = (v.below(16), inputs + v.below(8));
        let x = v.vec(offset + m * stride);
        let x = &x[offset..];
        let start = v.vec(m * outputs);
        let product = |isa: Isa, precision: Precision| {
            let packed = Packed::for_isa(&weight, outputs, inputs, precision, isa);
            let mut dst = start.clone();
            packed.matmul_add(&mut dst, x, stride, m, 1);
            dst
        };
        for precision in [Precision::F32, Precision::F16] {
            let want = product(Isa::Portable, precision);
            for &isa in supported() {
                let got = product(isa, precision);
                if let Err(e) = close(&got, &want, inputs) {
                    panic!("{} {precision:?} {m}x{outputs}x{inputs}: {e}", isa.name());
                }
            }
        }
    }
}

#[test]
fn attention_products_agree_at_every_level() {
    let mut v = Values(0x0bad_c0de_dead_beef);
    for (m, n, k) in shapes(&mut v) {
        let scale = 0.125;
        // lhs (m×k) and b (k×n), rows a stride apart, from an offset.
        let (offset, lhs_rs, b_rs) = (v.below(16), k + v.below(8), n + v.below(8));
        let lhs = v.vec(offset + m * lhs_rs);
        let b = v.vec(offset + k * b_rs);
        let rhs = v.vec(offset + n * lhs_rs);
        let (lhs, b, rhs) = (&lhs[offset..], &b[offset..], &rhs[offset..]);
        let start = v.vec(m * n);
        for accumulate in [false, true] {
            let product = |isa: Isa| {
                let mut dst = start.clone();
                attention::product(
                    isa, &mut dst, n, lhs, lhs_rs, b, b_rs, m, n, k, scale, accumulate,
                );
                dst
            };
            let transposed = |isa: Isa| {
                let mut dst = start.clone();
                attention::product_t(
                    isa, &mut dst, lhs, lhs_rs, rhs, lhs_rs, m, n, k, scale, accumulate,
                );
                dst
            };
            let (want, want_t) = (product(Isa::Portable), transposed(Isa::Portable));
            for &isa in supported() {
                if let Err(e) = close(&product(isa), &want, k) {
                    panic!("product {} {m}x{n}x{k}: {e}", isa.name());
                }
                if let Err(e) = close(&transposed(isa), &want_t, k) {
                    panic!("product_t {} {m}x{n}x{k}: {e}", isa.name());
                }
            }
        }
    }
}
