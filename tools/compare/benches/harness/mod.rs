//! A small benchmark harness (in place of criterion, and its 21 crates):
//! named groups of benchmarks, each warmed up, then timed over `samples`
//! samples of as many iterations as fill the measurement time; reported as
//! the median time per iteration, the spread of the middle half of the
//! samples, the throughput, and the change from the previous run (kept in
//! `target/wafi-bench.tsv`).
//!
//! `cargo bench -- <filter>` runs the benchmarks whose names contain the
//! filter.
//!
//! Copied from crates/wafi-modsec/benches/harness, with two modes added
//! for tools/compare:
//! - `WAFI_BENCH_QUICK=1`: 10 samples over 0.3 s after 0.1 s of warm-up,
//!   for CI to see that every benchmark runs (the numbers mean little);
//! - `WAFI_SIMD=<level>`: the level joins each benchmark's name, so runs
//!   at each level keep their own history;
//! - `WAFI_BENCH_ITERS=n`: each benchmark runs exactly `n` iterations,
//!   untimed, nothing printed but its name: for counting instructions
//!   (`valgrind --tool=callgrind`, scripts/bench/callgrind-check.sh),
//!   which do not depend on a shared runner's load as times do.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fmt::Display;
use std::time::{Duration, Instant};

pub use std::hint::black_box;

/// What one iteration processes.
#[derive(Clone, Copy)]
pub enum Throughput {
    Bytes(u64),
    Elements(u64),
}

/// A benchmark's name within a group: a function and a parameter.
pub struct BenchmarkId(String);

impl BenchmarkId {
    pub fn new(function: impl Display, parameter: impl Display) -> Self {
        Self(format!("{function}/{parameter}"))
    }
}

pub struct Criterion {
    filter: Option<String>,
    /// `WAFI_BENCH_ITERS`: iterations to run each benchmark, untimed.
    fixed: Option<u64>,
    quick: bool,
    previous: BTreeMap<String, f64>,
    results: BTreeMap<String, f64>,
}

impl Default for Criterion {
    fn default() -> Self {
        // Cargo passes `--bench`; anything else not an option is a filter.
        let filter = std::env::args().skip(1).find(|a| !a.starts_with('-'));
        let previous = std::fs::read_to_string(history())
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                let (name, ns) = l.split_once('\t')?;
                Some((name.to_string(), ns.parse().ok()?))
            })
            .collect();
        let fixed = std::env::var("WAFI_BENCH_ITERS")
            .ok()
            .and_then(|n| n.parse().ok());
        let quick = std::env::var_os("WAFI_BENCH_QUICK").is_some();
        Self {
            filter,
            fixed,
            quick,
            previous,
            results: BTreeMap::new(),
        }
    }
}

fn history() -> std::path::PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| {
        // The bench binary runs from the package directory.
        format!("{}/../../target", env!("CARGO_MANIFEST_DIR"))
    });
    std::path::Path::new(&target).join("wafi-bench.tsv")
}

impl Criterion {
    pub fn benchmark_group(&mut self, name: impl Into<String>) -> BenchmarkGroup<'_> {
        BenchmarkGroup {
            name: name.into(),
            criterion: self,
            samples: 100,
            measurement: Duration::from_secs(5),
            warm_up: Duration::from_secs(3),
            throughput: None,
        }
    }

    pub fn bench_function(&mut self, name: &str, f: impl FnMut(&mut Bencher)) -> &mut Self {
        let mut group = self.benchmark_group(name);
        group.run(String::new(), f);
        self
    }

    /// Write this run's results for the next one to compare with.
    pub fn save(&self) {
        if self.fixed.is_some() {
            return;
        }
        let mut all = self.previous.clone();
        all.extend(self.results.clone());
        let text: String = all.iter().map(|(n, ns)| format!("{n}\t{ns}\n")).collect();
        let _ = std::fs::write(history(), text);
    }
}

pub struct BenchmarkGroup<'a> {
    name: String,
    criterion: &'a mut Criterion,
    samples: usize,
    measurement: Duration,
    warm_up: Duration,
    throughput: Option<Throughput>,
}

impl BenchmarkGroup<'_> {
    pub fn sample_size(&mut self, n: usize) -> &mut Self {
        self.samples = n.max(10);
        self
    }

    pub fn measurement_time(&mut self, time: Duration) -> &mut Self {
        self.measurement = time;
        self
    }

    pub fn warm_up_time(&mut self, time: Duration) -> &mut Self {
        self.warm_up = time;
        self
    }

    pub fn throughput(&mut self, throughput: Throughput) -> &mut Self {
        self.throughput = Some(throughput);
        self
    }

    pub fn bench_function(&mut self, name: impl Display, f: impl FnMut(&mut Bencher)) -> &mut Self {
        self.run(name.to_string(), f);
        self
    }

    pub fn bench_with_input<I: ?Sized>(
        &mut self,
        id: BenchmarkId,
        input: &I,
        mut f: impl FnMut(&mut Bencher, &I),
    ) -> &mut Self {
        self.run(id.0, |b| f(b, input));
        self
    }

    pub fn finish(self) {}

    fn run(&mut self, name: String, mut f: impl FnMut(&mut Bencher)) {
        let mut full = if name.is_empty() {
            self.name.clone()
        } else {
            format!("{}/{name}", self.name)
        };
        if let Ok(level) = std::env::var("WAFI_SIMD") {
            full = format!("{full} [{level}]");
        }
        if self
            .criterion
            .filter
            .as_deref()
            .is_some_and(|filter| !full.contains(filter))
        {
            return;
        }
        if let Some(n) = self.criterion.fixed {
            let mut b = Bencher {
                iterations: n,
                elapsed: Duration::ZERO,
            };
            f(&mut b);
            println!("{full}");
            return;
        }
        if self.criterion.quick {
            (self.samples, self.measurement, self.warm_up) =
                (10, Duration::from_millis(300), Duration::from_millis(100));
        }
        // Warm up, doubling the iterations, to estimate an iteration's time.
        let mut b = Bencher {
            iterations: 1,
            elapsed: Duration::ZERO,
        };
        let start = Instant::now();
        let mut done = 0u64;
        let mut spent = Duration::ZERO;
        while start.elapsed() < self.warm_up {
            f(&mut b);
            done += b.iterations;
            spent += b.elapsed;
            b.iterations = (b.iterations * 2).min(1 << 40);
        }
        let per_iteration = spent.as_secs_f64() / done.max(1) as f64;
        let per_sample = self.measurement.as_secs_f64() / self.samples as f64;
        b.iterations = ((per_sample / per_iteration.max(1e-12)) as u64).max(1);
        let mut times: Vec<f64> = (0..self.samples)
            .map(|_| {
                f(&mut b);
                b.elapsed.as_secs_f64() * 1e9 / b.iterations as f64
            })
            .collect();
        times.sort_by(f64::total_cmp);
        let at = |q: f64| times[((times.len() - 1) as f64 * q).round() as usize];
        let (low, median, high) = (at(0.25), at(0.5), at(0.75));
        let mut line = format!(
            "{full:<48} {:>12} [{} .. {}]",
            ns(median),
            ns(low),
            ns(high)
        );
        if let Some(t) = self.throughput {
            let per_second = 1e9 / median;
            line += &match t {
                Throughput::Bytes(n) => {
                    format!("  {:.1} MiB/s", n as f64 * per_second / (1 << 20) as f64)
                }
                Throughput::Elements(n) => format!("  {:.0} /s", n as f64 * per_second),
            };
        }
        if let Some(before) = self.criterion.previous.get(&full) {
            line += &format!("  ({:+.1}%)", (median / before - 1.0) * 100.0);
        }
        println!("{line}");
        self.criterion.results.insert(full, median);
    }
}

fn ns(v: f64) -> String {
    match v {
        v if v < 1e3 => format!("{v:.1} ns"),
        v if v < 1e6 => format!("{:.2} µs", v / 1e3),
        v if v < 1e9 => format!("{:.2} ms", v / 1e6),
        v => format!("{:.2} s", v / 1e9),
    }
}

/// Times a routine over the sample's iterations.
pub struct Bencher {
    iterations: u64,
    elapsed: Duration,
}

impl Bencher {
    pub fn iter<R>(&mut self, mut routine: impl FnMut() -> R) {
        let start = Instant::now();
        for _ in 0..self.iterations {
            black_box(routine());
        }
        self.elapsed = start.elapsed();
    }
}

/// `bench_group!(name, f, g, ...)`: a function running each benchmark
/// function with one [`Criterion`].
macro_rules! bench_group {
    ($name:ident, $($function:path),+ $(,)?) => {
        fn $name(c: &mut $crate::harness::Criterion) {
            $($function(c);)+
        }
    };
}

/// `bench_main!(group, ...)`: the bench binary's `main`.
macro_rules! bench_main {
    ($($group:path),+ $(,)?) => {
        fn main() {
            let mut c = $crate::harness::Criterion::default();
            $($group(&mut c);)+
            c.save();
        }
    };
}
