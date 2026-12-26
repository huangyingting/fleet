//! One linear layer (`y += x·wᵀ`) per weight precision, k×n in 768×768,
//! 768×3072, 3072×768 and m in 1, 8, 16, 128, 512 rows, the same shapes and
//! timing as `ggml-bench` (`~/wafi-work/perf-guard/ggml-bench`) for a
//! comparison with ggml: `WAFI_GUARD_CALIBRATE=wait linear_bench [threads]`,
//! median ms.
use std::time::Instant;

use wafi_guard::Precision;
use wafi_guard::packed::Packed;

fn main() {
    let threads: usize = std::env::args().nth(1).map_or(1, |t| t.parse().unwrap());
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    // The kernels a model would use (f16 widening and bf16x3, bf16/int8
    // instructions), measured now (with WAFI_GUARD_CALIBRATE=wait).
    for precision in [Precision::F16, Precision::Bf16, Precision::Int8] {
        wafi_guard::cpu::prepare(precision);
    }
    for (k, n) in [(768usize, 768usize), (768, 3072), (3072, 768)] {
        let w: Vec<f32> = (0..n * k)
            .map(|i| ((i % 97) as f32 - 48.0) * 1e-3)
            .collect();
        let packed: Vec<(Precision, Packed)> = [
            Precision::F32,
            Precision::F16,
            Precision::Bf16,
            Precision::Int8,
        ]
        .into_iter()
        .map(|p| (p, Packed::with_precision(&w, n, k, p)))
        .collect();
        for m in [1usize, 8, 16, 128, 512] {
            let x: Vec<f32> = (0..m * k)
                .map(|i| ((i % 89) as f32 - 44.0) * 1e-2)
                .collect();
            let mut out = vec![0.0f32; m * n];
            for (asked, p) in &packed {
                let mut run = || pool.install(|| p.matmul_add(&mut out, &x, k, m, threads));
                run();
                let runs = if m >= 128 { 9 } else { 31 };
                let mut times: Vec<f64> = (0..runs)
                    .map(|_| {
                        let t = Instant::now();
                        run();
                        t.elapsed().as_secs_f64() * 1e3
                    })
                    .collect();
                times.sort_by(f64::total_cmp);
                println!(
                    "ours m={m} k={k} n={n} {} (asked {}) threads={threads}: {:.3} ms",
                    p.precision().name(),
                    asked.name(),
                    times[runs / 2]
                );
            }
        }
    }
}
