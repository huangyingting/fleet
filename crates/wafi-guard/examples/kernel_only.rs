use std::time::Instant;
fn main() {
    let isa = wafi_guard::cpu::Isa::X86V4;
    println!("tile {}", wafi_guard::attention::tile_name(isa));
    for &(m, n, k) in &[
        (2048usize, 2048usize, 64usize),
        (2048, 2048, 256),
        (480, 480, 64),
    ] {
        let a: Vec<f32> = (0..m * k).map(|i| (i as f32 * 0.37).sin()).collect();
        let bt: Vec<f32> = (0..n * k).map(|i| (i as f32 * 0.11).cos()).collect();
        let mut c = vec![0f32; m * n];
        let mut t1 = f64::INFINITY;
        let mut t2 = f64::INFINITY;
        for _ in 0..15 {
            let t = Instant::now();
            wafi_guard::attention::product_t(isa, &mut c, &a, k, &bt, k, m, n, k, 1.0, false);
            t1 = t1.min(t.elapsed().as_secs_f64());
            let t = Instant::now();
            unsafe {
                gemm::gemm(
                    m,
                    n,
                    k,
                    c.as_mut_ptr(),
                    1,
                    n as isize,
                    false,
                    a.as_ptr(),
                    1,
                    k as isize,
                    bt.as_ptr(),
                    k as isize,
                    1,
                    1.0,
                    1.0,
                    false,
                    false,
                    false,
                    gemm::Parallelism::None,
                )
            };
            t2 = t2.min(t.elapsed().as_secs_f64());
        }
        let f = 2.0 * (m * n * k) as f64 / 1e9;
        println!(
            "{m}x{n}x{k}: ours {:.0} GFLOP/s  gemm {:.0} GFLOP/s",
            f / t1,
            f / t2
        );
    }
}
