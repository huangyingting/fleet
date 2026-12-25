//! What the full-CRS transaction bench shares between engines: the counting
//! allocator and the driver, which interleaves rounds of every engine it is
//! given (one engine for the bench; the baseline and the working tree for an
//! A/B comparison) so that a change of machine load hits them alike.
//!
//! Environment: `CRS_TX_ROUNDS` (default 15), `CRS_TX_ROUND_MS` (time per
//! scenario, engine and round; default 100).

use std::alloc::{GlobalAlloc, Layout};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
static ALLOCATED_BYTES: AtomicU64 = AtomicU64::new(0);

/// An allocator counting the allocations (and reallocations) of `A`.
pub struct Counting<A>(pub A);

unsafe impl<A: GlobalAlloc> GlobalAlloc for Counting<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Relaxed);
        ALLOCATED_BYTES.fetch_add(layout.size() as u64, Relaxed);
        unsafe { self.0.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { self.0.dealloc(ptr, layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Relaxed);
        ALLOCATED_BYTES.fetch_add(layout.size() as u64, Relaxed);
        unsafe { self.0.alloc_zeroed(layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Relaxed);
        ALLOCATED_BYTES.fetch_add(new_size as u64, Relaxed);
        unsafe { self.0.realloc(ptr, layout, new_size) }
    }
}

/// The allocations (count, bytes) `f` makes.
pub fn allocations(f: impl FnOnce()) -> (u64, u64) {
    let before = (ALLOCATIONS.load(Relaxed), ALLOCATED_BYTES.load(Relaxed));
    f();
    (
        ALLOCATIONS.load(Relaxed) - before.0,
        ALLOCATED_BYTES.load(Relaxed) - before.1,
    )
}

/// One engine's scenarios.
pub trait Engine {
    fn names(&self) -> Vec<&'static str>;
    /// Run scenario `i` `n` times; the nanoseconds per run.
    fn run(&self, i: usize, n: u64) -> f64;
    /// The allocations of one run of scenario `i`.
    fn allocations(&self, i: usize) -> (u64, u64);
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

/// Interleaved rounds of every engine; per scenario the median ns per
/// transaction of each, its allocations, and against the first engine the
/// median of the per-round ratios.
pub fn drive(engines: &[(&str, &dyn Engine)]) {
    let rounds = env("CRS_TX_ROUNDS", 15) as usize;
    let round_ns = env("CRS_TX_ROUND_MS", 100) as f64 * 1e6;
    let names = engines[0].1.names();
    // Warm up, and size a round by the first engine.
    let iterations: Vec<u64> = (0..names.len())
        .map(|i| {
            for (_, e) in engines {
                e.run(i, 20);
            }
            (round_ns / engines[0].1.run(i, 50)).max(1.0) as u64
        })
        .collect();
    let mut times = vec![vec![Vec::with_capacity(rounds); names.len()]; engines.len()];
    for round in 0..rounds {
        for (i, &n) in iterations.iter().enumerate() {
            // Alternate which engine goes first.
            for k in 0..engines.len() {
                let e = (k + round) % engines.len();
                times[e][i].push(engines[e].1.run(i, n));
            }
        }
    }
    for (i, name) in names.iter().enumerate() {
        for (e, (label, engine)) in engines.iter().enumerate() {
            let (count, bytes) = engine.allocations(i);
            let mut t = times[e][i].clone();
            let mut line = format!(
                "{label:<4} {name:<10} {:>10.0} ns/tx  {count:>6} allocs/tx  {bytes:>8} bytes/tx",
                median(&mut t)
            );
            if e > 0 {
                let mut ratios: Vec<f64> = (0..rounds)
                    .map(|r| times[e][i][r] / times[0][i][r])
                    .collect();
                line += &format!(
                    "  {:+6.1}% vs {}",
                    (median(&mut ratios) - 1.0) * 100.0,
                    engines[0].0
                );
            }
            println!("{line}");
        }
    }
}
