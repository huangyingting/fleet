//! Shared by the differential tests (`tests/`) and the benchmarks
//! (`benches/`): seeded random inputs, how many to try, and where the
//! optional test data is.
//!
//! Every differential test draws from a [`Rng`] seeded by `COMPARE_SEED`
//! (a fixed seed by default, so a run is repeatable; a failure prints the
//! seed and the input). `COMPARE_SCALE` multiplies the number of inputs
//! each test tries: 1 (the default) takes seconds per test, for CI; 100
//! gives the millions of inputs of a release check.

pub use fastrand::Rng;

pub mod diff;

/// The seed of this run's inputs.
pub fn seed() -> u64 {
    std::env::var("COMPARE_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x5afe_c0de)
}

/// A generator for the test `name`: the run's seed, mixed with the name,
/// so tests draw different inputs and each can be rerun alone.
pub fn rng(name: &str) -> Rng {
    let mixed = name.bytes().fold(seed(), |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
    });
    Rng::with_seed(mixed)
}

/// `base` inputs, times `COMPARE_SCALE`.
pub fn iterations(base: usize) -> usize {
    let scale: f64 = std::env::var("COMPARE_SCALE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1.0);
    ((base as f64) * scale).max(1.0) as usize
}

/// For tests of code with vector kernels: unless `WAFI_SIMD` is set
/// already, runs the test `name` again in a child process at every level
/// this CPU has (`WAFI_SIMD=x86-64-v4`, ..., `portable`) and returns true
/// (the caller then returns: the children did the work). With `WAFI_SIMD`
/// set, returns false: run the test here.
pub fn at_every_level(name: &str) -> bool {
    if std::env::var_os("WAFI_SIMD").is_some() {
        return false;
    }
    let exe = std::env::current_exe().expect("the test binary");
    for level in wafi_common::simd::supported() {
        let output = std::process::Command::new(&exe)
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env("WAFI_SIMD", level.name())
            .output()
            .expect("running the test again");
        let all = String::from_utf8_lossy(&output.stdout).into_owned()
            + &String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && all.contains("1 passed"),
            "{name} at WAFI_SIMD={}:\n{all}",
            level.name()
        );
    }
    true
}

/// A directory of optional test data named by `var`, if set and present
/// (the tests that need it say so and pass without).
pub fn data_dir(var: &str) -> Option<std::path::PathBuf> {
    let dir = std::path::PathBuf::from(std::env::var_os(var)?);
    if dir.exists() {
        Some(dir)
    } else {
        eprintln!("{var}={} does not exist; skipping", dir.display());
        None
    }
}

/// The repository's root (for corpora kept in it).
pub fn repo() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Random bytes, `len` of them.
pub fn bytes(rng: &mut Rng, len: usize) -> Vec<u8> {
    (0..len).map(|_| rng.u8(..)).collect()
}

/// `len` bytes drawn from `alphabet`.
pub fn from_alphabet(rng: &mut Rng, alphabet: &[u8], len: usize) -> Vec<u8> {
    (0..len)
        .map(|_| alphabet[rng.usize(..alphabet.len())])
        .collect()
}

/// Ranges of code points text is drawn from: ASCII most often, then
/// Latin, combining marks, Greek and Cyrillic, Hebrew and Arabic (right to
/// left), Indic scripts, Hangul (jamo and syllables), CJK, joiners and
/// other format characters, fullwidth forms, emoji, and the rest of the
/// code space (unassigned code points included).
const RANGES: &[(u32, u32, u32)] = &[
    // (first, last, weight)
    (0x20, 0x7e, 30),
    (0x00, 0x1f, 2),
    (0xa0, 0x24f, 8),
    (0x300, 0x36f, 6),
    (0x370, 0x4ff, 4),
    (0x590, 0x6ff, 5),
    (0x900, 0xdff, 5),
    (0x1100, 0x11ff, 3),
    (0xac00, 0xd7a3, 3),
    (0x3000, 0x30ff, 2),
    (0x4e00, 0x9fff, 2),
    (0x200b, 0x206f, 4),
    (0xfe00, 0xfe0f, 1),
    (0xff00, 0xffef, 2),
    (0x1f300, 0x1faff, 3),
    (0x10000, 0x10ffff, 2),
    (0x80, 0xffff, 3),
];

/// A random character, mostly from scripts real text has.
pub fn char(rng: &mut Rng) -> char {
    let total: u32 = RANGES.iter().map(|r| r.2).sum();
    loop {
        let mut pick = rng.u32(..total);
        for &(first, last, weight) in RANGES {
            if pick < weight {
                if let Some(c) = char::from_u32(rng.u32(first..=last)) {
                    return c;
                }
                break;
            }
            pick -= weight;
        }
    }
}

/// A random string of `len` characters ([`char`]).
pub fn text(rng: &mut Rng, len: usize) -> String {
    (0..len).map(|_| char(rng)).collect()
}

/// `input` with a few random edits (bytes changed, inserted, removed,
/// a span repeated), for inputs near valid ones.
pub fn mutate(rng: &mut Rng, input: &[u8], interesting: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    for _ in 0..rng.usize(1..=3) {
        let pick = |rng: &mut Rng| match interesting.is_empty() || rng.bool() {
            true => rng.u8(..),
            false => interesting[rng.usize(..interesting.len())],
        };
        match rng.u8(..5) {
            0 if !out.is_empty() => {
                let i = rng.usize(..out.len());
                out[i] = pick(rng);
            }
            1 => {
                let i = rng.usize(..=out.len());
                let b = pick(rng);
                out.insert(i, b);
            }
            2 if !out.is_empty() => {
                let i = rng.usize(..out.len());
                out.remove(i);
            }
            3 if !out.is_empty() => {
                let i = rng.usize(..out.len());
                let j = rng.usize(i..=out.len().min(i + 16));
                let span = out[i..j].to_vec();
                out.splice(j..j, span);
            }
            _ if !out.is_empty() => {
                out.truncate(rng.usize(..out.len()));
            }
            _ => out.push(pick(rng)),
        }
    }
    out
}

/// Runs `check` on `count` inputs from `make`, then fails with the first
/// failures (up to `COMPARE_SHOW`, 5 by default), each with its input
/// and the seed to repeat the run.
pub fn each<T: std::fmt::Debug>(
    name: &str,
    count: usize,
    mut make: impl FnMut(&mut Rng, usize) -> T,
    mut check: impl FnMut(&T) -> Result<(), String>,
) {
    let show: usize = std::env::var("COMPARE_SHOW")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let mut rng = rng(name);
    let mut failures = Vec::new();
    let total = iterations(count);
    for i in 0..total {
        let input = make(&mut rng, i);
        if let Err(why) = check(&input) {
            let mut shown = format!("{input:?}");
            if shown.len() > 3000 {
                let mut end = 3000;
                while !shown.is_char_boundary(end) {
                    end -= 1;
                }
                shown.truncate(end);
                shown.push_str(" ...");
            }
            dump(
                &format!("{name}-{i}.txt"),
                format!("{input:?}\n").as_bytes(),
            );
            failures.push(format!("input #{i}: {why}\n  input: {shown}"));
            if failures.len() >= show {
                break;
            }
        }
    }
    if !failures.is_empty() {
        panic!(
            "{name} (COMPARE_SEED={}, of {total} inputs):\n{}",
            seed(),
            failures.join("\n")
        );
    }
}

/// `Err` naming both values when they differ.
pub fn same<T: PartialEq + std::fmt::Debug>(what: &str, ours: T, theirs: T) -> Result<(), String> {
    if ours == theirs {
        Ok(())
    } else {
        Err(format!("{what}: ours {ours:?}, theirs {theirs:?}"))
    }
}

/// Writes `bytes` to `<COMPARE_DUMP>/<name>` when `COMPARE_DUMP` names a
/// directory, for looking at a failing input with other tools.
pub fn dump(name: &str, bytes: &[u8]) {
    if let Some(dir) = std::env::var_os("COMPARE_DUMP") {
        let dir = std::path::PathBuf::from(dir);
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join(name), bytes);
    }
}
