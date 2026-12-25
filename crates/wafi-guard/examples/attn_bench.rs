//! Attention products against gemm on the model's shapes, one by one (temporary).
use std::time::Instant;
use wafi_guard::cpu::Isa;

#[allow(clippy::too_many_arguments)]
fn gemm_t(
    dst: &mut [f32],
    lhs: &[f32],
    lrs: usize,
    rhs: &[f32],
    rrs: usize,
    m: usize,
    n: usize,
    k: usize,
) {
    unsafe {
        gemm::gemm(
            m,
            n,
            k,
            dst.as_mut_ptr(),
            1,
            n as isize,
            false,
            lhs.as_ptr(),
            1,
            lrs as isize,
            rhs.as_ptr(),
            rrs as isize,
            1,
            1.0,
            0.125,
            false,
            false,
            false,
            gemm::Parallelism::None,
        )
    }
}
#[allow(clippy::too_many_arguments)]
fn gemm_n(
    dst: &mut [f32],
    drs: usize,
    lhs: &[f32],
    lrs: usize,
    rhs: &[f32],
    rrs: usize,
    m: usize,
    n: usize,
    k: usize,
) {
    unsafe {
        gemm::gemm(
            m,
            n,
            k,
            dst.as_mut_ptr(),
            1,
            drs as isize,
            false,
            lhs.as_ptr(),
            1,
            lrs as isize,
            rhs.as_ptr(),
            1,
            rrs as isize,
            1.0,
            1.0,
            false,
            false,
            false,
            gemm::Parallelism::None,
        )
    }
}
fn sample(f: &mut dyn FnMut()) -> f64 {
    let t = Instant::now();
    for _ in 0..5 {
        f();
    }
    t.elapsed().as_secs_f64() / 5.0
}
/// Medians (µs) of samples taken in turn, so a slow spell falls on all.
fn times(fs: &mut [&mut dyn FnMut()]) -> Vec<f64> {
    let mut v: Vec<Vec<f64>> = vec![Vec::new(); fs.len()];
    let skip_gemm = std::env::var("NOGEMM").is_ok();
    for _ in 0..61 {
        for (i, f) in fs.iter_mut().enumerate() {
            if skip_gemm && i == 0 {
                v[i].push(1.0);
                continue;
            }
            v[i].push(sample(*f));
        }
    }
    v.iter_mut()
        .map(|x| {
            x.sort_by(f64::total_cmp);
            x[x.len() / 2] * 1e6
        })
        .collect()
}
fn main() {
    let h = 768;
    let d = 64;
    let levels: Vec<Isa> = std::env::args()
        .nth(1)
        .map(|n| vec![Isa::from_name(&n).unwrap()])
        .unwrap_or_else(|| {
            wafi_guard::cpu::supported()
                .iter()
                .copied()
                .filter(|l| *l != Isa::Portable)
                .collect()
        });
    for &isa in &levels {
        println!(
            "{}: tile {}",
            isa.name(),
            wafi_guard::attention::tile_name(isa)
        );
    }
    for &(s, u) in &[
        (414usize, 350usize),
        (92, 120),
        (48, 70),
        (32, 63),
        (20, 40),
        (11, 21),
    ] {
        let qkv: Vec<f32> = (0..s * 3 * h).map(|i| (i as f32 * 0.37).sin()).collect();
        let pos: Vec<f32> = (0..u * h).map(|i| (i as f32 * 0.11).cos()).collect();
        let mut sc = vec![0f32; s * s];
        let mut c2p = vec![0f32; s * u];
        let mut ctx = vec![0f32; s * d];
        let isa0 = levels[0];
        let _ = isa0;
        let (sc_ptr, c2p_ptr, ctx_ptr) = (
            &mut sc as *mut Vec<f32>,
            &mut c2p as *mut Vec<f32>,
            &mut ctx as *mut Vec<f32>,
        );
        let mut rows: Vec<String> = Vec::new();
        let mut gemm_line = String::new();
        for (what, idx) in [("q·kᵀ", 0), ("c2p", 1), ("p·v", 2)] {
            let mut fs: Vec<Box<dyn FnMut()>> = Vec::new();
            // SAFETY (bench): each closure runs alone.
            unsafe {
                let (sc, c2p, ctx) = (&mut *sc_ptr, &mut *c2p_ptr, &mut *ctx_ptr);
                let (qkv, pos) = (&qkv, &pos);
                match idx {
                    0 => fs.push(Box::new(move || {
                        gemm_t(&mut *sc_ptr, qkv, 3 * h, &qkv[h..], 3 * h, s, s, d)
                    })),
                    1 => fs.push(Box::new(move || {
                        gemm_t(&mut *c2p_ptr, qkv, 3 * h, pos, h, s, u, d)
                    })),
                    _ => fs.push(Box::new(move || {
                        gemm_n(&mut *ctx_ptr, d, &*sc_ptr, s, &qkv[2 * h..], 3 * h, s, d, s)
                    })),
                }
                let _ = (sc, c2p, ctx);
                for &isa in &levels {
                    match idx {
                        0 => fs.push(Box::new(move || {
                            wafi_guard::attention::product_t(
                                isa,
                                &mut *sc_ptr,
                                qkv,
                                3 * h,
                                &qkv[h..],
                                3 * h,
                                s,
                                s,
                                d,
                                0.125,
                                false,
                            )
                        })),
                        1 => fs.push(Box::new(move || {
                            wafi_guard::attention::product_t(
                                isa,
                                &mut *c2p_ptr,
                                qkv,
                                3 * h,
                                pos,
                                h,
                                s,
                                u,
                                d,
                                0.125,
                                false,
                            )
                        })),
                        _ => fs.push(Box::new(move || {
                            wafi_guard::attention::product(
                                isa,
                                &mut *ctx_ptr,
                                d,
                                &*sc_ptr,
                                s,
                                &qkv[2 * h..],
                                3 * h,
                                s,
                                d,
                                s,
                                1.0,
                                false,
                            )
                        })),
                    }
                }
            }
            let mut refs: Vec<&mut dyn FnMut()> = fs
                .iter_mut()
                .map(|f| f.as_mut() as &mut dyn FnMut())
                .collect();
            let t = times(&mut refs);
            gemm_line.push_str(&format!("  {what} {:.1}", t[0]));
            for (i, isa) in levels.iter().enumerate() {
                if rows.len() <= i {
                    rows.push(format!("   {:9}", isa.name()));
                }
                rows[i].push_str(&format!(
                    " {what} {:.1} ({:+.0}%)",
                    t[i + 1],
                    (t[i + 1] / t[0] - 1.0) * 100.0
                ));
            }
        }
        println!("s={s} u={u}  gemm:{gemm_line} µs");
        for r in rows {
            println!("{r}");
        }
    }
}
