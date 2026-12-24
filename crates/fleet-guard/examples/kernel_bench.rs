//! Linear-layer kernel throughput: `kernel_bench [threads]`.
use std::time::Instant;

use fleet_guard::packed::Packed;

fn main() {
    let threads: usize = std::env::args().nth(1).map_or(4, |t| t.parse().unwrap());
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    for (n, k) in [(2304, 768), (3072, 768), (768, 3072)] {
        // 12 copies, as many as the model has layers: weights come from DRAM.
        let weights: Vec<Packed> = (0..12)
            .map(|l| {
                Packed::new(
                    &(0..n * k)
                        .map(|i| ((i + l) as f32 * 0.37).sin())
                        .collect::<Vec<_>>(),
                    n,
                    k,
                )
            })
            .collect();
        for m in [8, 32, 135, 512] {
            let x: Vec<f32> = (0..m * k).map(|i| (i as f32 * 0.11).cos()).collect();
            let mut out = vec![0.0; m * n];
            for (label, cold) in [("same", false), ("12 layers", true)] {
                let reps = 24;
                pool.install(|| weights[0].matmul_add(&mut out, &x, k, m, threads));
                let t = Instant::now();
                for r in 0..reps {
                    let w = if cold { &weights[r % 12] } else { &weights[0] };
                    pool.install(|| w.matmul_add(&mut out, &x, k, m, threads));
                }
                let secs = t.elapsed().as_secs_f64() / reps as f64;
                println!(
                    "{m:>4}×{k}→{n} {label:>9}: {:7.3} ms  {:6.1} GFLOP/s  {:5.1} GB/s weights",
                    secs * 1e3,
                    2.0 * (m * n * k) as f64 / secs / 1e9,
                    (n * k * 4) as f64 / secs / 1e9
                );
            }
        }
    }
}
