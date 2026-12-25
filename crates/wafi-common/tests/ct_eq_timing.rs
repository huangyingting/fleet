//! `util::ct_eq`'s time does not depend on where (or whether) its inputs
//! differ: a statistical test in the manner of dudect (Reparaz, Balasch,
//! Verbauwhede, "Dude, is my code constant time?", 2017). Two classes of
//! input are timed, interleaved at random: equal secrets, and secrets
//! differing in their first byte (where an early-exit comparison stops
//! at once). Welch's t on the times, upper tail cropped, must stay below
//! the threshold; a comparison that exits early (`==` on slices), timed
//! the same way, must exceed it, so the test can see a leak at all.
//!
//! Timing is noisy on a shared machine, so this is `#[ignore]`d: the
//! nightly workflow runs it (`cargo test --release -p wafi-common --test
//! ct_eq_timing -- --ignored`), on an otherwise idle runner.

use std::hint::black_box;
use std::time::Instant;

/// Calls timed together (one sample), to rise above the clock's grain.
const CALLS: usize = 32;
/// |t| above this says the classes' times differ (dudect uses 4.5; more
/// margin for a shared runner, while a leak shows t in the hundreds).
const THRESHOLD: f64 = 10.0;

/// Welch's t of the two classes' samples, each cropped at its 90th
/// percentile (dudect crops the tail of interruptions and migrations).
fn welch_t(mut a: Vec<f64>, mut b: Vec<f64>) -> f64 {
    let crop = |v: &mut Vec<f64>| {
        v.sort_by(f64::total_cmp);
        v.truncate(v.len() * 9 / 10);
    };
    crop(&mut a);
    crop(&mut b);
    let stats = |v: &[f64]| {
        let n = v.len() as f64;
        let mean = v.iter().sum::<f64>() / n;
        let var = v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
        (n, mean, var)
    };
    let ((na, ma, va), (nb, mb, vb)) = (stats(&a), stats(&b));
    (ma - mb) / (va / na + vb / nb).sqrt()
}

/// Times `compare(secret, guess)` for guesses of the two classes, chosen
/// at random per sample: equal, and differing in the first byte.
fn classes(len: usize, samples: usize, compare: fn(&[u8], &[u8]) -> bool) -> (Vec<f64>, Vec<f64>) {
    let secret: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
    // One guess buffer for both classes (its first byte set per sample),
    // so they differ in content only, not in where they lie in memory.
    let mut guess = secret.clone();
    let first = [secret[0], secret[0] ^ 0x55];
    let (mut a, mut b) = (Vec::with_capacity(samples), Vec::with_capacity(samples));
    let mut state = 0x2545_f491_4f6c_dd1du64;
    // Warm caches and branch predictors.
    for f in first {
        guess[0] = f;
        for _ in 0..10_000 {
            black_box(compare(black_box(&secret), black_box(&guess)));
        }
    }
    for _ in 0..2 * samples {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let class = (state & 1) as usize;
        guess[0] = first[class];
        let started = Instant::now();
        for _ in 0..CALLS {
            black_box(compare(black_box(&secret), black_box(&guess)));
        }
        let t = started.elapsed().as_nanos() as f64;
        if class == 0 { &mut a } else { &mut b }.push(t);
    }
    (a, b)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    wafi_common::util::ct_eq(a, b)
}

fn early_exit(a: &[u8], b: &[u8]) -> bool {
    a == b
}

#[test]
#[ignore = "timing: run alone, by the nightly workflow"]
fn ct_eq_time_does_not_depend_on_the_input() {
    for len in [32usize, 1024] {
        let (a, b) = classes(len, 200_000, ct_eq);
        let t = welch_t(a, b);
        eprintln!("ct_eq, {len} bytes: t = {t:.2}");
        assert!(t.abs() < THRESHOLD, "ct_eq on {len} bytes: t = {t:.2}");
    }
    // The test sees a leak where there is one.
    let (a, b) = classes(1024, 200_000, early_exit);
    let t = welch_t(a, b);
    eprintln!("early exit, 1024 bytes: t = {t:.2}");
    assert!(t.abs() > THRESHOLD, "an early-exit comparison: t = {t:.2}");
}
