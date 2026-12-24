//! Scoring short texts one by one versus in batches:
//! `batch_bench <model dir> [threads] [f32|f16|int8] < texts.jsonl`.
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let dir = std::path::PathBuf::from(args.next().expect("model directory"));
    let threads = args.next().map_or(4, |t| t.parse().unwrap());
    let precision = args
        .next()
        .map_or(Ok(fleet_guard::Precision::F32), |p| p.parse())?;
    let options = fleet_guard::Options {
        threads,
        precision,
        ..Default::default()
    };
    let classifier = fleet_guard::Classifier::load(&dir, "INJECTION", options)?;
    let texts: Vec<String> = std::io::stdin()
        .lines()
        .map(|l| serde_json::from_str(&l.unwrap()).unwrap())
        .collect();
    let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
    classifier.score_batch(&texts[..4])?;
    let t = Instant::now();
    for text in &texts {
        classifier.score(text)?;
    }
    let single = t.elapsed().as_secs_f64() * 1000.0 / texts.len() as f64;
    println!("one by one: {single:.1} ms per text");
    for size in [2, 4, 8, 16, 32] {
        let t = Instant::now();
        let mut batches = 0;
        for chunk in texts.chunks(size) {
            classifier.score_batch(chunk)?;
            batches += 1;
        }
        let per_text = t.elapsed().as_secs_f64() * 1000.0 / texts.len() as f64;
        let per_batch = t.elapsed().as_secs_f64() * 1000.0 / batches as f64;
        println!(
            "batches of {size:>2}: {per_text:5.1} ms per text, {per_batch:6.1} ms per batch ({:.1}x throughput)",
            single / per_text
        );
    }
    Ok(())
}
