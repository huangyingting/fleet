//! A map bounded by the total weight of its values (bytes, say), dropping
//! the least recently used first, with a lifetime per entry, shared by
//! threads.
//!
//! Entries live in shards picked by their key's hash (keyed SipHash, so
//! requests cannot choose colliding keys), each a slab behind its own
//! read-write lock with a map of hashes to slots (entries sharing a hash
//! are chained). A lookup takes its shard's read lock only: it stamps the
//! entry with a tick of the monotonic clock (`tick`) and records the use
//! (tick and slot) in a buffer of the thread's group. The eviction policy,
//! under its own lock, keeps a heap of uses, oldest first. Buffers join it
//! when full if the policy is free (else later, waiting only when far
//! over), and an insertion first adds its own thread's: insertions do not
//! wait on other threads' buffers (as moka's do not on its maintenance).
//! The least recently used entry is the first use in the heap whose entry
//! still bears its tick; older, stale uses are skipped, told under the
//! shard's read lock, and the heap is rebuilt from the entries once stale
//! uses outnumber them three to one. Keys are hashed and dropped values
//! freed outside the locks.
//!
//! Limits: one thread's uses are ordered exactly; other threads' count
//! once their buffers join, so under concurrency eviction is nearly least
//! recently used (an entry whose last use is still in a buffer is not
//! evicted until it joins, or until the heap runs dry and is rebuilt).
//! Locks nest only as the policy's, then a shard's or a buffer's.

use std::borrow::Borrow;
use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher, RandomState};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

/// No slot.
const NONE: usize = usize::MAX;

/// Uses a buffer holds before they join the heap.
const BUFFERED: usize = 64;

pub struct Lru<K, V> {
    capacity: u64,
    hasher: RandomState,
    shards: Box<[Shard<K, V>]>,
    /// Uses not yet in the heap, by group of threads.
    buffers: Box<[Buffer]>,
    policy: Mutex<Policy>,
}

/// A slab alone on its cache lines.
#[repr(align(128))]
struct Shard<K, V>(RwLock<Slab<K, V>>);

/// Recent uses alone on their cache lines.
#[repr(align(128))]
struct Buffer(Mutex<Vec<Use>>);

struct Slab<K, V> {
    /// The first slot of each hash.
    by_hash: HashMap<u64, usize, BuildHasherDefault<Hashed>>,
    slots: Vec<Option<Slot<K, V>>>,
    /// Empty slots.
    free: Vec<usize>,
}

struct Slot<K, V> {
    key: K,
    value: V,
    hash: u64,
    /// The next slot with the same hash.
    same: usize,
    weight: u64,
    expires: Option<Instant>,
    /// Of the last use.
    tick: AtomicU64,
}

/// An entry's use: its tick first, so uses sort oldest first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Use {
    tick: u64,
    shard: usize,
    slot: usize,
}

struct Policy {
    /// Uses, oldest first (stale ones included).
    order: BinaryHeap<Reverse<Use>>,
    /// The latest tick in `order`.
    newest: u64,
    weight: u64,
    len: usize,
}

/// The hasher of keys that are hashes already.
#[derive(Default)]
struct Hashed(u64);

impl Hasher for Hashed {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, _: &[u8]) {
        unreachable!("only u64 keys")
    }

    fn write_u64(&mut self, n: u64) {
        self.0 = n;
    }
}

/// Enough buffers for threads on every core to have their own (a power
/// of two).
fn buffers() -> usize {
    static BUFFERS: OnceLock<usize> = OnceLock::new();
    *BUFFERS.get_or_init(|| {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        cores.min(16).next_power_of_two()
    })
}

/// The calling thread's buffer among `n` (a power of two): threads take
/// numbers in turn.
fn buffer_of_thread(n: usize) -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static NUMBER: usize = NEXT.fetch_add(1, Relaxed);
    }
    NUMBER.with(|n| *n) & (n - 1)
}

/// The tick of a use at `now`: nanoseconds since the first map was made,
/// after every earlier use on this thread, and at least `floor`. Uses on
/// different threads at the same moment are ordered by the clock alone.
fn tick(now: Instant, floor: u64) -> u64 {
    thread_local! {
        static LAST: Cell<u64> = const { Cell::new(0) };
    }
    let since = now.saturating_duration_since(*EPOCH.get_or_init(Instant::now));
    let nanos = u64::try_from(since.as_nanos()).unwrap_or(u64::MAX);
    LAST.with(|last| {
        let tick = nanos.max(last.get() + 1).max(floor);
        last.set(tick);
        tick
    })
}

static EPOCH: OnceLock<Instant> = OnceLock::new();

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while a lock was held leaves consistent data (every update
    // completes before anything can panic), so a poisoned lock is used as
    // is.
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl<K: Hash + Eq + Clone, V: Clone> Lru<K, V> {
    /// A map holding values of at most `capacity` total weight.
    pub fn new(capacity: u64) -> Self {
        let slab = || Slab {
            by_hash: HashMap::default(),
            slots: Vec::new(),
            free: Vec::new(),
        };
        EPOCH.get_or_init(Instant::now);
        Self {
            capacity,
            hasher: RandomState::new(),
            shards: (0..4 * buffers())
                .map(|_| Shard(RwLock::new(slab())))
                .collect(),
            buffers: (0..buffers()).map(|_| Buffer(Mutex::default())).collect(),
            policy: Mutex::new(Policy {
                order: BinaryHeap::new(),
                newest: 0,
                weight: 0,
                len: 0,
            }),
        }
    }

    fn shard_of(&self, hash: u64) -> usize {
        // Not the bits the shard's map indexes by (the low ones) or tags
        // slots with (the top ones).
        (hash >> 32) as usize & (self.shards.len() - 1)
    }

    fn read(&self, shard: usize) -> RwLockReadGuard<'_, Slab<K, V>> {
        self.shards[shard]
            .0
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self, shard: usize) -> RwLockWriteGuard<'_, Slab<K, V>> {
        self.shards[shard]
            .0
            .write()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// The value of `key`, unless absent or expired; it becomes the most
    /// recently used.
    pub fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = self.hasher.hash_one(key);
        let shard = self.shard_of(hash);
        let slab = self.read(shard);
        let i = slab.find(hash, key)?;
        let slot = slab.slots[i].as_ref().expect("occupied");
        // Under a read lock, which writers alone wait for.
        let now = Instant::now();
        if slot.expires.is_some_and(|at| at <= now) {
            drop(slab);
            self.expire(shard, hash, key, now);
            return None;
        }
        let value = slot.value.clone();
        let tick = tick(now, 0);
        // Of uses at once, any may win (a plain store is cheaper than a
        // read-modify-write); the others' uses are stale.
        if slot.tick.load(Relaxed) < tick {
            slot.tick.store(tick, Relaxed);
        }
        drop(slab);
        let buffer = &self.buffers[buffer_of_thread(self.buffers.len())];
        let mut uses = lock(&buffer.0);
        uses.push(Use {
            tick,
            shard,
            slot: i,
        });
        if uses.len() >= BUFFERED {
            // Into the heap if the policy is free; else later (blocking
            // only once the buffer is far over).
            let policy = match uses.len() >= 8 * BUFFERED {
                true => Some(lock(&self.policy)),
                false => self.policy.try_lock().ok(),
            };
            let Some(mut policy) = policy else {
                return Some(value);
            };
            let full = std::mem::replace(&mut *uses, Vec::with_capacity(BUFFERED));
            drop(uses);
            policy.extend(full);
            self.compact(&mut policy, false);
        }
        Some(value)
    }

    /// Drop `key`'s entry if expired.
    #[cold]
    fn expire<Q>(&self, shard: usize, hash: u64, key: &Q, now: Instant)
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let mut policy = lock(&self.policy);
        let mut slab = self.write(shard);
        let expired = slab.find(hash, key).filter(|&i| {
            let slot = slab.slots[i].as_ref().expect("occupied");
            slot.expires.is_some_and(|at| at <= now)
        });
        let expired = expired.map(|i| policy.remove(&mut slab, i));
        drop((slab, policy));
        drop(expired);
    }

    /// Set `key` to `value` of `weight`, kept for `ttl` (or until evicted);
    /// the least recently used entries go until the weight fits. A value
    /// heavier than the whole capacity is not kept (nor the old one).
    pub fn insert(&self, key: K, value: V, weight: u64, ttl: Option<Duration>) {
        let hash = self.hasher.hash_one(&key);
        let expires = ttl.and_then(|ttl| Instant::now().checked_add(ttl));
        let shard = self.shard_of(hash);
        // Freed once unlocked.
        let mut dropped = Vec::new();
        let mut policy = self.policy();
        let mut slab = self.write(shard);
        if let Some(i) = slab.find(hash, &key) {
            dropped.push(policy.remove(&mut slab, i));
        }
        drop(slab);
        if weight > self.capacity {
            return;
        }
        let mut rebuilt = false;
        while policy.weight + weight > self.capacity {
            let Some(Reverse(oldest)) = policy.order.pop() else {
                // Uses still on their way to a buffer leave entries out of
                // the heap: rebuild it from them all, once.
                if std::mem::replace(&mut rebuilt, true) {
                    break;
                }
                self.compact(&mut policy, true);
                continue;
            };
            // Stale uses (most) are told under the shard's read lock,
            // which does not wait for its readers.
            if !self.read(oldest.shard).bears(oldest) {
                continue;
            }
            let mut slab = self.write(oldest.shard);
            if slab.bears(oldest) {
                dropped.push(policy.remove(&mut slab, oldest.slot));
            }
        }
        let tick = tick(Instant::now(), policy.newest + 1);
        let mut slab = self.write(shard);
        let i = slab.add(Slot {
            key,
            value,
            hash,
            same: NONE,
            weight,
            expires,
            tick: AtomicU64::new(tick),
        });
        drop(slab);
        policy.weight += weight;
        policy.len += 1;
        policy.extend([Use {
            tick,
            shard,
            slot: i,
        }]);
        self.compact(&mut policy, false);
    }

    /// The policy, with the calling thread's buffered uses in its heap
    /// (other threads' join as their buffers fill: entries they used
    /// since are left out of the heap, so not evicted, until then).
    fn policy(&self) -> MutexGuard<'_, Policy> {
        let mut policy = lock(&self.policy);
        let buffer = &self.buffers[buffer_of_thread(self.buffers.len())];
        policy.extend(lock(&buffer.0).drain(..));
        policy
    }

    /// The policy, with every buffered use in its heap.
    fn policy_all(&self) -> MutexGuard<'_, Policy> {
        let mut policy = lock(&self.policy);
        for buffer in &self.buffers {
            policy.extend(lock(&buffer.0).drain(..));
        }
        policy
    }

    /// The heap rebuilt from the entries' last uses once stale uses
    /// outnumber them three to one (or `now`).
    fn compact(&self, policy: &mut Policy, now: bool) {
        if !now && policy.order.len() <= 4 * policy.len + BUFFERED * self.buffers.len() {
            return;
        }
        let mut uses = Vec::with_capacity(policy.len);
        for shard in 0..self.shards.len() {
            let slab = self.read(shard);
            for (i, slot) in slab.slots.iter().enumerate() {
                if let Some(slot) = slot {
                    let tick = slot.tick.load(Relaxed);
                    uses.push(Reverse(Use {
                        tick,
                        shard,
                        slot: i,
                    }));
                }
            }
        }
        policy.order = BinaryHeap::from(uses);
    }

    /// Keep only the entries `keep` accepts.
    pub fn retain(&self, mut keep: impl FnMut(&K, &V) -> bool) {
        let mut dropped = Vec::new();
        let mut policy = lock(&self.policy);
        for shard in 0..self.shards.len() {
            let mut slab = self.write(shard);
            for i in 0..slab.slots.len() {
                if slab.slots[i]
                    .as_ref()
                    .is_some_and(|s| !keep(&s.key, &s.value))
                {
                    dropped.push(policy.remove(&mut slab, i));
                }
            }
        }
        drop(policy);
        drop(dropped);
    }

    pub fn clear(&self) {
        let mut dropped = Vec::new();
        let mut policy = self.policy_all();
        for shard in 0..self.shards.len() {
            let mut slab = self.write(shard);
            dropped.push(std::mem::take(&mut slab.slots));
            slab.by_hash.clear();
            slab.free.clear();
        }
        policy.order.clear();
        policy.weight = 0;
        policy.len = 0;
        drop(policy);
        drop(dropped);
    }

    /// The total weight of the entries (expired ones not yet dropped too).
    pub fn weight(&self) -> u64 {
        lock(&self.policy).weight
    }

    pub fn len(&self) -> usize {
        lock(&self.policy).len
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Policy {
    fn extend(&mut self, uses: impl IntoIterator<Item = Use>) {
        for u in uses {
            self.newest = self.newest.max(u.tick);
            self.order.push(Reverse(u));
        }
    }

    /// Empty slot `i` of `slab`, returning what it held.
    fn remove<K, V>(&mut self, slab: &mut Slab<K, V>, i: usize) -> Slot<K, V> {
        let slot = slab.remove(i);
        self.weight -= slot.weight;
        self.len -= 1;
        slot
    }
}

impl<K, V> Slab<K, V> {
    fn find<Q>(&self, hash: u64, key: &Q) -> Option<usize>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let mut i = *self.by_hash.get(&hash)?;
        while i != NONE {
            let slot = self.slots[i].as_ref().expect("occupied");
            if slot.key.borrow() == key {
                return Some(i);
            }
            i = slot.same;
        }
        None
    }

    /// Whether `used` is the last use of an entry.
    fn bears(&self, used: Use) -> bool {
        self.slots[used.slot]
            .as_ref()
            .is_some_and(|s| s.tick.load(Relaxed) == used.tick)
    }

    fn add(&mut self, mut slot: Slot<K, V>) -> usize {
        let i = match self.free.pop() {
            Some(i) => i,
            None => {
                self.slots.push(None);
                self.slots.len() - 1
            }
        };
        slot.same = self.by_hash.insert(slot.hash, i).unwrap_or(NONE);
        self.slots[i] = Some(slot);
        i
    }

    fn remove(&mut self, i: usize) -> Slot<K, V> {
        let slot = self.slots[i].take().expect("occupied");
        self.free.push(i);
        // Unchain it.
        let first = self.by_hash.get_mut(&slot.hash).expect("chained");
        if *first == i {
            if slot.same == NONE {
                self.by_hash.remove(&slot.hash);
            } else {
                *first = slot.same;
            }
        } else {
            let mut j = *first;
            loop {
                let s = self.slots[j].as_mut().expect("occupied");
                if s.same == i {
                    s.same = slot.same;
                    break;
                }
                j = s.same;
            }
        }
        slot
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_least_recently_used_by_weight() {
        let lru: Lru<String, u32> = Lru::new(10);
        lru.insert("a".into(), 1, 4, None);
        lru.insert("b".into(), 2, 4, None);
        assert_eq!(lru.get("a"), Some(1)); // a is now newer than b
        lru.insert("c".into(), 3, 4, None); // 12 > 10: b goes
        assert_eq!(lru.get("b"), None);
        assert_eq!((lru.get("a"), lru.get("c")), (Some(1), Some(3)));
        assert_eq!(lru.weight(), 8);
        // Replacing an entry replaces its weight.
        lru.insert("a".into(), 9, 1, None);
        assert_eq!((lru.get("a"), lru.weight()), (Some(9), 5));
        // Too heavy for the whole map: not kept, and the old value goes.
        lru.insert("c".into(), 4, 11, None);
        assert_eq!((lru.get("c"), lru.weight(), lru.len()), (None, 1, 1));
        // One heavy entry evicts as many as it takes.
        lru.insert("d".into(), 5, 3, None);
        lru.insert("e".into(), 6, 10, None);
        assert_eq!((lru.len(), lru.get("e")), (1, Some(6)));
    }

    #[test]
    fn expires_and_retains() {
        let lru: Lru<String, u32> = Lru::new(100);
        lru.insert("short".into(), 1, 1, Some(Duration::ZERO));
        lru.insert("long".into(), 2, 1, Some(Duration::from_secs(3600)));
        lru.insert("site/x".into(), 3, 1, None);
        assert_eq!(lru.get("short"), None);
        assert_eq!(lru.weight(), 2);
        assert_eq!(lru.get("long"), Some(2));
        lru.retain(|k, _| !k.starts_with("site/"));
        assert_eq!((lru.get("site/x"), lru.len()), (None, 1));
        lru.clear();
        assert!(lru.is_empty());
        assert_eq!(lru.weight(), 0);
    }

    /// Random uses agree with a plain list ordered by use.
    #[test]
    fn evicts_as_a_list_by_use_would() {
        let lru: Lru<u32, u32> = Lru::new(100);
        // (key, value, weight), least recently used first.
        let mut list: Vec<(u32, u32, u64)> = Vec::new();
        for n in 0..50_000 {
            let key = crate::rand::u32(..40);
            if crate::rand::u8(..3) == 0 {
                let weight = crate::rand::u64(..=30);
                lru.insert(key, n, weight, None);
                list.retain(|e| e.0 != key);
                if weight <= 100 {
                    while list.iter().map(|e| e.2).sum::<u64>() + weight > 100 {
                        list.remove(0);
                    }
                    list.push((key, n, weight));
                }
            } else {
                let at = list.iter().position(|e| e.0 == key);
                let used = at.map(|i| list.remove(i));
                list.extend(used);
                assert_eq!(lru.get(&key), used.map(|e| e.1));
            }
            assert_eq!(lru.len(), list.len());
            assert_eq!(lru.weight(), list.iter().map(|e| e.2).sum::<u64>());
        }
    }

    #[test]
    fn chains_entries_sharing_a_hash() {
        let mut slab = Slab {
            by_hash: HashMap::default(),
            slots: Vec::new(),
            free: Vec::new(),
        };
        let slot = |key: &str| Slot {
            key: key.to_string(),
            value: (),
            hash: 7,
            same: NONE,
            weight: 1,
            expires: None,
            tick: AtomicU64::new(0),
        };
        let a = slab.add(slot("a"));
        let b = slab.add(slot("b"));
        let c = slab.add(slot("c"));
        let find = |slab: &Slab<String, ()>, key| slab.find(7, key);
        assert_eq!((find(&slab, "a"), find(&slab, "b")), (Some(a), Some(b)));
        assert_eq!((find(&slab, "c"), find(&slab, "d")), (Some(c), None));
        slab.remove(b);
        assert_eq!((find(&slab, "a"), find(&slab, "b")), (Some(a), None));
        slab.remove(c);
        assert_eq!((find(&slab, "a"), find(&slab, "c")), (Some(a), None));
        slab.remove(a);
        assert!(slab.by_hash.is_empty());
    }

    /// Threads using one map at once leave it within its capacity, its
    /// weight that of its entries.
    #[test]
    fn stays_consistent_under_threads() {
        let lru: Lru<u32, u64> = Lru::new(1000);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for _ in 0..20_000 {
                        let key = crate::rand::u32(..500);
                        if crate::rand::u8(..4) == 0 {
                            let weight = crate::rand::u64(1..=20);
                            lru.insert(key, weight, weight, None);
                        } else if let Some(weight) = lru.get(&key) {
                            assert!((1..=20).contains(&weight));
                        }
                    }
                });
            }
        });
        let (mut weight, mut len) = (0, 0);
        lru.retain(|_, w| {
            weight += w;
            len += 1;
            true
        });
        assert!(weight <= 1000);
        assert_eq!((lru.weight(), lru.len()), (weight, len));
    }
}
