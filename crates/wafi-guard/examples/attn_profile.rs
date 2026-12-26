// The 11-token attention products repeated, for perf (temporary).
fn main() {
    let (h, d, s, u) = (768, 64, 11, 21);
    let isa = wafi_guard::cpu::Isa::X86V4;
    let qkv: Vec<f32> = (0..s * 3 * h).map(|i| (i as f32 * 0.37).sin()).collect();
    let pos: Vec<f32> = (0..u * h).map(|i| (i as f32 * 0.11).cos()).collect();
    let (mut sc, mut c2p, mut ctx) = (vec![0f32; s * s], vec![0f32; s * u], vec![0f32; s * d]);
    for _ in 0..1_000_000 {
        wafi_guard::attention::product_t(
            isa,
            &mut sc,
            &qkv,
            3 * h,
            &qkv[h..],
            3 * h,
            s,
            s,
            d,
            0.125,
            false,
        );
        wafi_guard::attention::product_t(
            isa,
            &mut c2p,
            &qkv,
            3 * h,
            &pos,
            h,
            s,
            u,
            d,
            0.125,
            false,
        );
        wafi_guard::attention::product(
            isa,
            &mut ctx,
            d,
            &sc,
            s,
            &qkv[2 * h..],
            3 * h,
            s,
            d,
            s,
            1.0,
            false,
        );
    }
    std::hint::black_box((&sc, &c2p, &ctx));
}
