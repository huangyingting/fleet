//! Score texts: `score <model dir> [threads] [windows] [f32|f16|bf16|int8]` reads one JSON string
//! per stdin line and prints probability, tokens and milliseconds.
//! `windows` = 1 scores the first 510 tokens, as `transformers` truncates.
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let dir = std::path::PathBuf::from(args.next().expect("model directory"));
    let threads = args.next().map_or(4, |t| t.parse().unwrap());
    let max_windows = args.next().map_or(8, |t| t.parse().unwrap());
    let precision = args
        .next()
        .map_or(Ok(wafi_guard::Precision::F32), |p| p.parse())?;
    let options = wafi_guard::Options {
        threads,
        max_windows,
        precision,
        ..Default::default()
    };
    let t = Instant::now();
    let classifier = wafi_guard::Classifier::load(&dir, "INJECTION", options)?;
    let precision = wafi_guard::cpu::precision(precision);
    let mut dots = wafi_guard::cpu::dot_choice(precision)
        .map(|d| format!("; {} products: {d}", precision.name()))
        .unwrap_or_default();
    if let Some(f16) = wafi_guard::cpu::f16_chosen() {
        dots.push_str(&format!("; f16 weights {f16}"));
    }
    eprintln!(
        "loaded in {:?}; kernels: {}{dots}",
        t.elapsed(),
        wafi_guard::cpu::choice()
    );
    for line in std::io::stdin().lines() {
        let text: String = serde_json::from_str(&line?)?;
        let t = Instant::now();
        let score = classifier.score(&text)?;
        println!(
            "{:.6}\t{}\t{}\t{:.1}",
            score.probability,
            score.tokens,
            score.windows,
            t.elapsed().as_secs_f64() * 1000.0
        );
    }
    Ok(())
}
