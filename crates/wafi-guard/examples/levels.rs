//! The instruction-set levels this CPU has, best first (`cpu::supported`).
fn main() {
    let names: Vec<&str> = wafi_guard::cpu::supported()
        .iter()
        .map(|l| l.name())
        .collect();
    println!("{}", names.join(" "));
}
