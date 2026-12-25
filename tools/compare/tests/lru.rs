//! `wafi_common::lru::Lru` against `moka` 0.12.16 (`sync::Cache` with a
//! weigher and per-entry expiry, as the response cache used it), and
//! against an exact model of what ours promises.
//!
//! The two crates evict differently by design (README.md): ours the least
//! recently used entry, `moka` by TinyLFU (admission by frequency,
//! approximate). So:
//! - where neither evicts (the capacity holds everything), random
//!   operations give the same answers in both;
//! - with evictions, ours answers exactly as an LRU model of weights does
//!   (one thread; uses are ordered as they happen);
//! - expiry: both drop entries past their lifetime;
//! - from many threads: never a value of another key, never over the
//!   capacity, and the model's answers again once quiet;
//! - keys whose hashes all collide (chained in ours) change nothing.

use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::time::Duration;

use wafi_common::lru::Lru;
use wafi_compare::{self as compare, Rng, each, same};

#[derive(Clone, Debug)]
enum Op {
    Get(u16),
    Insert(u16, u32, u64),
    Retain(u16),
    Clear,
}

fn ops(rng: &mut Rng, keys: u16, max_weight: u64) -> Vec<Op> {
    (0..rng.usize(1..300))
        .map(|_| match rng.u8(..20) {
            0 => Op::Retain(rng.u16(1..5)),
            1 if rng.u8(..10) == 0 => Op::Clear,
            2..=9 => Op::Insert(rng.u16(..keys), rng.u32(..), rng.u64(0..=max_weight)),
            _ => Op::Get(rng.u16(..keys)),
        })
        .collect()
}

/// An exact LRU of weights, most recent last.
struct Model {
    capacity: u64,
    entries: VecDeque<(u16, u32, u64)>,
}

impl Model {
    fn weight(&self) -> u64 {
        self.entries.iter().map(|e| e.2).sum()
    }

    fn get(&mut self, k: u16) -> Option<u32> {
        let i = self.entries.iter().position(|e| e.0 == k)?;
        let e = self.entries.remove(i).unwrap();
        self.entries.push_back(e);
        Some(e.1)
    }

    fn insert(&mut self, k: u16, v: u32, w: u64) {
        self.entries.retain(|e| e.0 != k);
        if w > self.capacity {
            return;
        }
        while self.weight() + w > self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back((k, v, w));
    }
}

/// Keep entries whose key is not a multiple of `m`.
fn kept(k: u16, m: u16) -> bool {
    !k.is_multiple_of(m)
}

#[test]
fn exact_lru_on_one_thread() {
    each(
        "lru model",
        3_000,
        |rng, _| (rng.u64(1..100), ops(rng, 40, 30)),
        |(capacity, ops)| {
            let lru: Lru<u16, u32> = Lru::new(*capacity);
            let mut model = Model {
                capacity: *capacity,
                entries: VecDeque::new(),
            };
            for (i, op) in ops.iter().enumerate() {
                match op {
                    Op::Get(k) => same(&format!("get #{i} {k}"), lru.get(k), model.get(*k))?,
                    Op::Insert(k, v, w) => {
                        lru.insert(*k, *v, *w, None);
                        model.insert(*k, *v, *w);
                    }
                    Op::Retain(m) => {
                        lru.retain(|k, _| kept(*k, *m));
                        model.entries.retain(|e| kept(e.0, *m));
                    }
                    Op::Clear => {
                        lru.clear();
                        model.entries.clear();
                    }
                }
                same("weight", lru.weight(), model.weight())?;
                same("len", lru.len(), model.entries.len())?;
            }
            Ok(())
        },
    );
}

/// Where the capacity holds everything, ours and moka answer the same.
#[test]
fn same_as_moka_without_evictions() {
    each(
        "lru moka",
        2_000,
        |rng, _| ops(rng, 50, 10),
        |ops| {
            let lru: Lru<u16, u32> = Lru::new(1 << 20);
            let moka: moka::sync::Cache<u16, u32> = moka::sync::Cache::builder()
                .max_capacity(1 << 20)
                .weigher(|_, _| 1)
                .support_invalidation_closures()
                .build();
            for (i, op) in ops.iter().enumerate() {
                match op {
                    Op::Get(k) => same(&format!("get #{i} {k}"), lru.get(k), moka.get(k))?,
                    Op::Insert(k, v, w) => {
                        lru.insert(*k, *v, *w, None);
                        moka.insert(*k, *v);
                    }
                    Op::Retain(m) => {
                        let m = *m;
                        lru.retain(|k, _| kept(*k, m));
                        moka.invalidate_entries_if(move |k, _| !kept(*k, m))
                            .unwrap();
                        moka.run_pending_tasks();
                    }
                    Op::Clear => {
                        lru.clear();
                        moka.invalidate_all();
                        moka.run_pending_tasks();
                    }
                }
            }
            Ok(())
        },
    );
}

/// Entries past their lifetime are gone from both.
#[test]
fn expiry_agrees_with_moka() {
    struct Expiry;
    impl moka::Expiry<u16, (u32, Duration)> for Expiry {
        fn expire_after_create(
            &self,
            _: &u16,
            v: &(u32, Duration),
            _: std::time::Instant,
        ) -> Option<Duration> {
            Some(v.1)
        }
    }
    let lru: Lru<u16, u32> = Lru::new(1000);
    let moka: moka::sync::Cache<u16, (u32, Duration)> =
        moka::sync::Cache::builder().expire_after(Expiry).build();
    let (short, long) = (Duration::from_millis(50), Duration::from_secs(60));
    for k in 0..20u16 {
        let ttl = if k % 2 == 0 { short } else { long };
        lru.insert(k, u32::from(k), 1, Some(ttl));
        moka.insert(k, (u32::from(k), ttl));
    }
    for k in 0..20u16 {
        assert_eq!(lru.get(&k), Some(u32::from(k)));
        assert_eq!(moka.get(&k).map(|v| v.0), Some(u32::from(k)));
    }
    std::thread::sleep(Duration::from_millis(150));
    for k in 0..20u16 {
        let want = (k % 2 == 1).then_some(u32::from(k));
        assert_eq!(lru.get(&k), want, "{k}");
        assert_eq!(moka.get(&k).map(|v| v.0), want, "{k}");
    }
}

/// Many threads at once: values always their key's, the weight within
/// the capacity; then, quiet, exact again.
#[test]
fn many_threads() {
    let lru: Lru<u32, u64> = Lru::new(500);
    std::thread::scope(|s| {
        for t in 0..8u64 {
            let lru = &lru;
            s.spawn(move || {
                let mut rng = compare::rng(&format!("lru thread {t}"));
                for _ in 0..compare::iterations(200_000) {
                    let k = rng.u32(..2000);
                    if rng.u8(..4) == 0 {
                        lru.insert(k, u64::from(k) << 32 | t, rng.u64(1..5), None);
                    } else if let Some(v) = lru.get(&k) {
                        assert_eq!(v >> 32, u64::from(k), "a value of another key");
                    }
                    assert!(lru.weight() <= 500);
                }
            });
        }
    });
    assert!(lru.weight() <= 500);
    let mut model = Model {
        capacity: 500,
        entries: VecDeque::new(),
    };
    lru.clear();
    for k in 0..1000u16 {
        lru.insert(u32::from(k), u64::from(k), 3, None);
        model.insert(k, u32::from(k), 3);
    }
    for k in 0..1000u16 {
        assert_eq!(
            lru.get(&u32::from(k)).map(|v| v as u32),
            model.get(k),
            "{k}"
        );
    }
}

/// A key whose hashes all collide: chained entries behave as any others.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Colliding(u16);

impl Hash for Colliding {
    fn hash<H: Hasher>(&self, state: &mut H) {
        0u8.hash(state);
    }
}

#[test]
fn colliding_keys() {
    each(
        "lru collisions",
        1_000,
        |rng, _| (rng.u64(1..60), ops(rng, 30, 20)),
        |(capacity, ops)| {
            let lru: Lru<Colliding, u32> = Lru::new(*capacity);
            let mut model = Model {
                capacity: *capacity,
                entries: VecDeque::new(),
            };
            for (i, op) in ops.iter().enumerate() {
                match op {
                    Op::Get(k) => same(
                        &format!("get #{i} {k}"),
                        lru.get(&Colliding(*k)),
                        model.get(*k),
                    )?,
                    Op::Insert(k, v, w) => {
                        lru.insert(Colliding(*k), *v, *w, None);
                        model.insert(*k, *v, *w);
                    }
                    Op::Retain(m) => {
                        lru.retain(|k, _| kept(k.0, *m));
                        model.entries.retain(|e| kept(e.0, *m));
                    }
                    Op::Clear => {
                        lru.clear();
                        model.entries.clear();
                    }
                }
                same("len", lru.len(), model.entries.len())?;
            }
            Ok(())
        },
    );
}
