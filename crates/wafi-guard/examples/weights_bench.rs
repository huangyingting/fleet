//! One encoder layer's weight products (768→2304, 768→768, 768→3072,
//! 3072→768) for 16, 96 and 512 rows, with each way this CPU has of
//! multiplying weights: `weights_bench [threads]`. Medians of runs taken in
//! turn, ms per layer.
use std::time::Instant;

use wafi_guard::Precision;
use wafi_guard::cpu::{self, Isa};
use wafi_guard::packed::Packed;

const SHAPES: [(usize, usize); 4] = [(768, 2304), (768, 768), (768, 3072), (3072, 768)];

/// Packs `n × k` weights one way.
type Make = Box<dyn Fn(&[f32], usize, usize) -> Packed>;
/// A product's weights, its activations, n and k.
type Product = (Packed, Vec<f32>, usize, usize);

fn main() {
    let threads: usize = std::env::args().nth(1).map_or(1, |t| t.parse().unwrap());
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    let mut variants: Vec<(String, Make)> = Vec::new();
    for &isa in cpu::supported().iter().filter(|l| **l != Isa::Portable) {
        for precision in [Precision::F32, Precision::F16] {
            variants.push((
                format!("{} {}", isa.name(), precision.name()),
                Box::new(move |w, n, k| Packed::for_isa(w, n, k, precision, isa)),
            ));
        }
    }
    if cpu::bf16x3_available() {
        variants.push(("amx bf16x3 (f16)".into(), Box::new(Packed::for_bf16x3)));
    }
    for precision in [Precision::Bf16, Precision::Int8] {
        for &dot in cpu::dots(precision) {
            variants.push((
                format!("{} {}", dot.name(), precision.name()),
                Box::new(move |w, n, k| Packed::for_dot(w, n, k, precision, dot)),
            ));
        }
    }
    for m in [16usize, 96, 512] {
        // Each variant's weights for the four products.
        let layers: Vec<Vec<Product>> = variants
            .iter()
            .map(|(_, make)| {
                SHAPES
                    .iter()
                    .map(|&(k, n)| {
                        let w: Vec<f32> = (0..n * k)
                            .map(|i| ((i % 97) as f32 - 48.0) * 1e-3)
                            .collect();
                        let x: Vec<f32> = (0..m * k)
                            .map(|i| ((i % 89) as f32 - 44.0) * 1e-2)
                            .collect();
                        (make(&w, n, k), x, n, k)
                    })
                    .collect()
            })
            .collect();
        let mut times: Vec<Vec<f64>> = vec![Vec::new(); variants.len()];
        let mut out = vec![0.0f32; m * 3072];
        for _ in 0..9 {
            for (v, layer) in layers.iter().enumerate() {
                let t = Instant::now();
                pool.install(|| {
                    for (packed, x, n, k) in layer {
                        packed.matmul_add(&mut out[..m * n], x, *k, m, threads);
                    }
                });
                times[v].push(t.elapsed().as_secs_f64() * 1e3);
            }
        }
        let flops = 2.0 * m as f64 * SHAPES.iter().map(|(k, n)| (k * n) as f64).sum::<f64>();
        for ((name, _), t) in variants.iter().zip(&mut times) {
            t.sort_by(f64::total_cmp);
            let median = t[t.len() / 2];
            println!(
                "rows {m:4} threads {threads}  {name:22} {median:8.3} ms  {:6.0} GFLOP/s",
                flops / median / 1e6
            );
        }
    }
}
