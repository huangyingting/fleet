//! A map bounded by the total weight of its values (bytes, say), with a
//! lifetime per entry, shared by threads. When full it drops the entries
//! least likely to be used again, chosen as S3-FIFO does (Yang et al.,
//! SOSP 2023): an approximation of dropping the least recently used, as
//! quick_cache's CLOCK-Pro and moka's TinyLFU are, that keeps entries used
//! again over entries used once.
//!
//! Entries live in shards picked by their key's hash, a fast keyed hash
//! (folded multiplications, as foldhash's and ahash's) seeded at random
//! for each map, so requests cannot choose colliding keys. Each shard is a
//! slab behind its own read-write lock, with a map of hashes to slots
//! (entries sharing a hash's low half are chained) and two queues of its
//! slots:
//!
//! * A lookup takes its shard's read lock only. It counts the use on the
//!   entry (up to 3, one atomic store, none once at 3) and checks the
//!   entry's lifetime against a coarse clock (`now`, one load: a thread
//!   of its own, started with the first map, advances it every 2 ms).
//! * New entries join the small queue (the main one if their hash was
//!   evicted from the small queue lately, a "ghost"). Eviction takes the
//!   small queue's oldest while it holds over a tenth of the shard's
//!   weight: used since it joined, it moves to the main queue, else it
//!   goes (its hash kept as a ghost). Otherwise it takes the main queue's
//!   oldest: used, it goes round again with a use less, else it goes.
//!   Expired entries go when met, used or not.
//! * Setting a key already there replaces its value in place (keeping its
//!   queue and uses) when the new weight fits.
//! * An insertion evicts from its own shard until the whole map's weight
//!   (one atomic, updated once an insertion) fits, then (if that shard
//!   runs dry, or other insertions came between) from the others in turn,
//!   one lock at a time.
//!
//! Semantics, as callers see them:
//!
//! * The map's weight is at most its capacity once insertions return.
//!   While insertions run on other threads it may be over by what they
//!   are adding; a value heavier than the whole capacity is not kept.
//!   Memory is bounded by the weight, by the queues (rebuilt once dead
//!   slots outnumber live ones) and by the ghosts (a hash each for at most
//!   twice as many entries as a shard has held).
//! * Eviction is approximate and per shard: not the least recently used
//!   entry of the whole map, but one of the least used of a shard; an
//!   entry used again soon after joining outlives entries used once.
//! * Lifetimes are checked against that coarse clock: an entry may be
//!   served up to a tick (2 ms, more if the clock's thread is held up)
//!   after its lifetime ends, never before.
//! * `len` counts the shards' entries one shard at a time (it is for
//!   tests and statistics); `weight` is one load.
//!
//! Keys are hashed and dropped values freed outside the locks.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher, RandomState};
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

/// No slot.
const NONE: u32 = u32::MAX;

/// No end to an entry's lifetime.
const NEVER: u64 = u64::MAX;

/// Uses an entry counts, at most.
const USES: u8 = 3;

pub struct Lru<K, V> {
    capacity: u64,
    keys: Keys,
    shards: Box<[Shard<K, V>]>,
    /// Of all the entries (updated once an insertion).
    weight: AtomicU64,
    /// The next shard to evict from when an insertion's own runs dry.
    next: AtomicUsize,
}

/// Entries to drop once unlocked: one or two, mostly, kept without
/// allocating.
struct Dropped<T> {
    few: [Option<T>; 2],
    more: Vec<T>,
}

impl<T> Dropped<T> {
    fn new() -> Self {
        Dropped {
            few: [None, None],
            more: Vec::new(),
        }
    }

    fn push(&mut self, t: T) {
        match self.few.iter_mut().find(|s| s.is_none()) {
            Some(s) => *s = Some(t),
            None => self.more.push(t),
        }
    }
}

/// A slab alone on its cache lines.
#[repr(align(128))]
struct Shard<K, V>(RwLock<Slab<K, V>>);

struct Slab<K, V> {
    /// The first slot of each hash's low half (`tag`): half the size of a
    /// map by whole hashes, so fewer cache misses (measured).
    by_hash: HashMap<u32, u32, BuildHasherDefault<Hashed>>,
    slots: Vec<Option<Slot<K, V>>>,
    /// Empty slots.
    free: Vec<u32>,
    /// Slots and their stamps, oldest first, in the order they joined the
    /// small queue and the main one: an entry whose slot no longer bears
    /// its stamp is gone (dead).
    small: VecDeque<(u32, u32)>,
    main: VecDeque<(u32, u32)>,
    /// The live entries' weight in each queue.
    small_weight: u64,
    main_weight: u64,
    /// Dead entries in the queues.
    dead: usize,
    /// The stamp of the next entry.
    stamp: u32,
    /// Hashes evicted from the small queue lately, each at its low bits
    /// (a power of two of them, at least twice the live entries).
    ghosts: Vec<u64>,
}

struct Slot<K, V> {
    key: K,
    value: V,
    hash: u64,
    /// The next slot with the same hash.
    same: u32,
    stamp: u32,
    /// In the main queue (else the small one).
    main: bool,
    weight: u64,
    /// On the coarse clock (`now`), or `NEVER`.
    expires: u64,
    /// Since joining its queue (or going round the main one), at most
    /// `USES`.
    uses: AtomicU8,
}

/// The hasher of keys that are halves of hashes already: one
/// multiplication spreads them to the top bits the map tags slots with.
#[derive(Default)]
struct Hashed(u64);

impl Hasher for Hashed {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, _: &[u8]) {
        unreachable!("only u32 keys")
    }

    fn write_u32(&mut self, n: u32) {
        self.0 = u64::from(n).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
}

/// The key of `hash` in a shard's map: its low half (the shard is picked
/// by the high one).
fn tag(hash: u64) -> u32 {
    hash as u32
}

/// A map's secret keys for `Keyed`.
#[derive(Clone, Copy)]
struct Keys([u64; 4]);

impl Keys {
    /// Random (from the standard library's random hashing keys).
    fn random() -> Keys {
        let state = RandomState::new();
        Keys([1u64, 2, 3, 4].map(|n| state.hash_one(n) | 1))
    }
}

/// The product of `a` and `b`, its halves xor-ed: the mixing step of
/// foldhash and ahash.
#[inline(always)]
fn fold(a: u64, b: u64) -> u64 {
    let p = u128::from(a) * u128::from(b);
    (p as u64) ^ (p >> 64) as u64
}

/// All but the last 16 bytes of `bytes` folded into `state`, sixteen at a
/// time; and the last (up to) 16, as two words.
#[inline]
fn absorb(bytes: &[u8], mut state: u64, k0: u64, k1: u64) -> (u64, u64, u64) {
    let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
    let half = |at: usize| {
        u64::from(u32::from_le_bytes(
            bytes[at..at + 4].try_into().expect("4 bytes"),
        ))
    };
    let n = bytes.len();
    let (a, b) = match n {
        0 => (0, 0),
        1..=3 => {
            let small = u64::from(bytes[0]) << 16 | u64::from(bytes[n / 2]) << 8;
            (small | u64::from(bytes[n - 1]), 0)
        }
        4..=7 => (half(0), half(n - 4)),
        8..=16 => (word(0), word(n - 8)),
        _ => {
            // Sixteen bytes at a time, the last sixteen overlapping.
            let mut at = 0;
            while at + 16 < n {
                state = fold(state ^ word(at) ^ k0, word(at + 8) ^ k1);
                at += 16;
            }
            (word(n - 16), word(n - 8))
        }
    };
    (state, a, b)
}

/// A fast keyed hash: each 16 bytes (or integer) xor-ed with the keys and
/// folded into the state, which the keys fold once more at the end.
struct Keyed {
    keys: Keys,
    state: u64,
}

impl Hasher for Keyed {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let [k0, k1, k2, k3] = self.keys.0;
        // The length folded in first: xor-ed with data, it could cancel
        // with it whatever the keys.
        let state = fold(self.state ^ bytes.len() as u64 ^ k2, k3);
        let (state, a, b) = absorb(bytes, state, k0, k1);
        self.state = fold(state ^ a ^ k0, b ^ k1);
    }

    #[inline]
    fn write_u8(&mut self, n: u8) {
        self.write_u64(u64::from(n));
    }

    #[inline]
    fn write_u32(&mut self, n: u32) {
        self.write_u64(u64::from(n));
    }

    #[inline]
    fn write_u64(&mut self, n: u64) {
        let [k0, k1, ..] = self.keys.0;
        self.state = fold(self.state ^ n ^ k0, k1).rotate_left(23);
    }

    #[inline]
    fn write_usize(&mut self, n: usize) {
        self.write_u64(n as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        let [.., k2, k3] = self.keys.0;
        fold(self.state ^ k2, k3)
    }
}

/// A `BuildHasher` of the keyed hash above, for maps outside the cache
/// (the WAF's collections, replacing foldhash's fast `RandomState`):
/// quick for short keys, and keyed, so keys cannot be chosen to collide.
/// The keys are drawn once per thread from the standard library's random
/// hashing keys; each map varies them by a counter, so making one costs a
/// few instructions.
#[derive(Clone, Copy)]
pub struct FastState(Keys);

impl Default for FastState {
    fn default() -> Self {
        thread_local! {
            static BASE: Keys = Keys::random();
            static COUNT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        }
        let n = COUNT.with(|c| {
            let n = c.get().wrapping_add(1);
            c.set(n);
            n
        });
        let [k0, k1, k2, k3] = BASE.with(|b| b.0);
        // (The keys stay odd: `| 1`, as `Keys::random` makes them.)
        let k0 = (k0 ^ fold(n, 0x9e37_79b9_7f4a_7c15)) | 1;
        Self(Keys([k0, k1, k2, k3]))
    }
}

impl FastState {
    /// The hash of `bytes` by themselves ([`Hash`](std::hash::Hash) for a
    /// string adds a terminator, another fold). As foldhash does: the
    /// length rotates a key (so data cannot cancel it, whatever the keys),
    /// then one fold up to 16 bytes.
    #[inline]
    pub fn hash_bytes(&self, bytes: &[u8]) -> u64 {
        let [k0, k1, k2, _] = self.0.0;
        let (state, a, b) = absorb(bytes, k2.rotate_right(bytes.len() as u32), k0, k1);
        fold(state ^ a, b ^ k1)
    }
}

impl BuildHasher for FastState {
    type Hasher = FastHasher;

    #[inline]
    fn build_hasher(&self) -> FastHasher {
        FastHasher(Keyed {
            keys: self.0,
            state: 0,
        })
    }
}

/// [`FastState`]'s hasher.
pub struct FastHasher(Keyed);

impl Hasher for FastHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.0.write(bytes);
    }

    #[inline]
    fn write_u8(&mut self, n: u8) {
        self.0.write_u8(n);
    }

    #[inline]
    fn write_u32(&mut self, n: u32) {
        self.0.write_u32(n);
    }

    #[inline]
    fn write_u64(&mut self, n: u64) {
        self.0.write_u64(n);
    }

    #[inline]
    fn write_usize(&mut self, n: usize) {
        self.0.write_usize(n);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0.finish()
    }
}

/// The clock lifetimes are checked against.
struct Clock {
    epoch: Instant,
    /// Whether a thread advances `NOW` (else lookups read `epoch`).
    ticking: bool,
}

/// Nanoseconds since `Clock::epoch`, as of the clock thread's last tick.
static NOW: AtomicU64 = AtomicU64::new(0);

/// How often the clock thread ticks.
const TICK: Duration = Duration::from_millis(2);

/// Nanoseconds since the first map was made, on a clock a thread of its
/// own advances every `TICK`: reading it is one load, where reading the
/// system's costs 8 to 55 ns a lookup (most on Arm VMs, measured). It lags
/// by at most a tick (more if the thread is held up), so entries outlive
/// their lifetime by as much, never less.
#[inline]
fn now() -> u64 {
    static CLOCK: OnceLock<Clock> = OnceLock::new();
    let clock = CLOCK.get_or_init(|| {
        let epoch = Instant::now();
        let since = move || u64::try_from(epoch.elapsed().as_nanos()).unwrap_or(NEVER - 1);
        let ticking = std::thread::Builder::new()
            .name("wafi-lru-clock".into())
            .spawn(move || {
                loop {
                    NOW.store(since(), Relaxed);
                    std::thread::sleep(TICK);
                }
            })
            .is_ok();
        Clock { epoch, ticking }
    });
    match clock.ticking {
        true => NOW.load(Relaxed),
        false => u64::try_from(clock.epoch.elapsed().as_nanos()).unwrap_or(NEVER - 1),
    }
}

/// Eight shards a core, a power of two: with four, threads inserting
/// and looking up at once waited on each other's locks (8 threads, 10%
/// insertions: 4% slower on a quiet zen4 VM, 15% on Ice Lake).
fn shards() -> usize {
    static SHARDS: OnceLock<usize> = OnceLock::new();
    *SHARDS.get_or_init(|| {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        (8 * cores).clamp(8, 1024).next_power_of_two()
    })
}

impl<K: Hash + Eq + Clone, V: Clone> Lru<K, V> {
    /// A map holding values of at most `capacity` total weight.
    pub fn new(capacity: u64) -> Self {
        Self::with_shards(capacity, shards())
    }

    /// With `shards` shards (a power of two).
    fn with_shards(capacity: u64, shards: usize) -> Self {
        debug_assert!(shards.is_power_of_two());
        Self {
            capacity,
            keys: Keys::random(),
            shards: (0..shards)
                .map(|_| Shard(RwLock::new(Slab::new())))
                .collect(),
            weight: AtomicU64::new(0),
            next: AtomicUsize::new(0),
        }
    }

    fn hash<Q: Hash + ?Sized>(&self, key: &Q) -> u64 {
        let mut hasher = Keyed {
            keys: self.keys,
            state: 0,
        };
        key.hash(&mut hasher);
        hasher.finish()
    }

    fn shard_of(&self, hash: u64) -> usize {
        // Not the bits the shard's map indexes by (the low ones) or tags
        // slots with (the top ones).
        (hash >> 32) as usize & (self.shards.len() - 1)
    }

    fn read(&self, shard: usize) -> RwLockReadGuard<'_, Slab<K, V>> {
        // A panic while a lock was held leaves consistent data (every
        // update completes before anything can panic), so a poisoned lock
        // is used as is.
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

    /// The value of `key`, unless absent or expired; the use is counted.
    pub fn get<Q>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let hash = self.hash(key);
        let shard = self.shard_of(hash);
        let slab = self.read(shard);
        let i = slab.find(hash, key)?;
        let slot = slab.slot(i);
        if slot.expires != NEVER && slot.expires <= now() {
            drop(slab);
            self.expire(shard, hash, key);
            return None;
        }
        // Of uses at once, any may win (a plain store is cheaper than a
        // read-modify-write, and none is needed once at the most).
        let uses = slot.uses.load(Relaxed);
        if uses < USES {
            slot.uses.store(uses + 1, Relaxed);
        }
        Some(slot.value.clone())
    }

    /// Drop `key`'s entry if expired.
    #[cold]
    fn expire<Q>(&self, shard: usize, hash: u64, key: &Q)
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let mut slab = self.write(shard);
        let expired = slab
            .find(hash, key)
            .filter(|&i| slab.slot(i).expires <= now())
            .map(|i| self.take(&mut slab, i));
        drop(slab);
        drop(expired);
    }

    /// Set `key` to `value` of `weight`, kept for `ttl` (or until evicted);
    /// entries go (see the module's description) until the weight fits. A
    /// value heavier than the whole capacity is not kept (nor the old one).
    pub fn insert(&self, key: K, value: V, weight: u64, ttl: Option<Duration>) {
        let hash = self.hash(&key);
        let expires = ttl.map_or(NEVER, |ttl| {
            let nanos = u64::try_from(ttl.as_nanos()).unwrap_or(NEVER);
            now().saturating_add(nanos).min(NEVER - 1)
        });
        let shard = self.shard_of(hash);
        // Freed once unlocked (declared first, so dropped last).
        let mut dropped = Dropped::new();
        // Read (and below, written) outside the shard's lock: threads
        // inserting at once contend for it.
        let seen = self.weight.load(Relaxed);
        let mut slab = self.write(shard);
        // The weight leaving, applied with the weight arriving at once.
        let mut freed = 0;
        if let Some(i) = slab.find(hash, &key) {
            let old = slab.slot(i).weight;
            if weight <= old || seen + weight <= self.capacity + old {
                // In place, if it fits as it is: its queue and uses stay.
                let value = slab.replace(i, value, weight, expires);
                drop(slab);
                self.add_weight(weight, old);
                // The old value (and the key, not needed) freed unlocked.
                drop((key, value));
                return;
            }
            let old = slab.take(i);
            freed += old.weight;
            dropped.push(old);
        }
        if weight > self.capacity {
            drop(slab);
            self.weight.fetch_sub(freed, Relaxed);
            return;
        }
        // From this shard first, while the weight (as seen) is over.
        while seen + weight > self.capacity + freed {
            let Some(slot) = slab.evict() else { break };
            freed += slot.weight;
            dropped.push(slot);
        }
        slab.add(Slot {
            key,
            value,
            hash,
            same: NONE,
            stamp: 0,
            main: false,
            weight,
            expires,
            uses: AtomicU8::new(0),
        });
        drop(slab);
        if self.add_weight(weight, freed) > self.capacity {
            // This shard ran dry, or other insertions came between: the
            // other shards in turn, one lock at a time.
            self.evict_elsewhere(&mut dropped);
        }
    }

    /// The map's weight with `arrived` added and `left` taken away (in
    /// one update, none if they are equal).
    fn add_weight(&self, arrived: u64, left: u64) -> u64 {
        match arrived.cmp(&left) {
            Ordering::Equal => self.weight.load(Relaxed),
            Ordering::Greater => self.weight.fetch_add(arrived - left, Relaxed) + (arrived - left),
            Ordering::Less => self.weight.fetch_sub(left - arrived, Relaxed) - (left - arrived),
        }
    }

    /// Evict from shards in turn until the weight fits, or every shard has
    /// run dry.
    #[cold]
    fn evict_elsewhere(&self, dropped: &mut Dropped<Slot<K, V>>) {
        let mut dry = 0;
        while self.weight.load(Relaxed) > self.capacity && dry < self.shards.len() {
            let shard = self.next.fetch_add(1, Relaxed) & (self.shards.len() - 1);
            let mut slab = self.write(shard);
            match slab.evict() {
                Some(slot) => {
                    self.weight.fetch_sub(slot.weight, Relaxed);
                    dropped.push(slot);
                    dry = 0;
                }
                None => dry += 1,
            }
        }
    }

    /// Slot `i` of `slab`, taken out of the map.
    fn take(&self, slab: &mut Slab<K, V>, i: u32) -> Slot<K, V> {
        let slot = slab.take(i);
        self.weight.fetch_sub(slot.weight, Relaxed);
        slot
    }

    /// Keep only the entries `keep` accepts.
    pub fn retain(&self, mut keep: impl FnMut(&K, &V) -> bool) {
        let mut dropped = Vec::new();
        for shard in 0..self.shards.len() {
            let mut slab = self.write(shard);
            for i in 0..slab.slots.len() as u32 {
                if slab.slots[i as usize]
                    .as_ref()
                    .is_some_and(|s| !keep(&s.key, &s.value))
                {
                    dropped.push(self.take(&mut slab, i));
                }
            }
        }
        drop(dropped);
    }

    pub fn clear(&self) {
        let mut dropped = Vec::new();
        for shard in 0..self.shards.len() {
            let mut slab = self.write(shard);
            let slab = std::mem::replace(&mut *slab, Slab::new());
            let weight = slab.small_weight + slab.main_weight;
            self.weight.fetch_sub(weight, Relaxed);
            dropped.push(slab);
        }
        drop(dropped);
    }

    /// The total weight of the entries (expired ones not yet dropped too).
    pub fn weight(&self) -> u64 {
        self.weight.load(Relaxed)
    }

    pub fn len(&self) -> usize {
        (0..self.shards.len()).map(|s| self.read(s).len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<K, V> Slab<K, V> {
    fn new() -> Self {
        Slab {
            by_hash: HashMap::default(),
            slots: Vec::new(),
            free: Vec::new(),
            small: VecDeque::new(),
            main: VecDeque::new(),
            small_weight: 0,
            main_weight: 0,
            dead: 0,
            stamp: 0,
            ghosts: vec![0; 16],
        }
    }

    fn slot(&self, i: u32) -> &Slot<K, V> {
        self.slots[i as usize].as_ref().expect("occupied")
    }

    fn find<Q>(&self, hash: u64, key: &Q) -> Option<u32>
    where
        K: Borrow<Q>,
        Q: Eq + ?Sized,
    {
        let mut i = *self.by_hash.get(&tag(hash))?;
        while i != NONE {
            let slot = self.slot(i);
            if slot.hash == hash && slot.key.borrow() == key {
                return Some(i);
            }
            i = slot.same;
        }
        None
    }

    /// The live entries.
    fn len(&self) -> usize {
        self.slots.len() - self.free.len()
    }

    /// Slot `i` given `value`, `weight` and `expires`: its old value.
    fn replace(&mut self, i: u32, value: V, weight: u64, expires: u64) -> V {
        let slot = self.slots[i as usize].as_mut().expect("occupied");
        let queue = match slot.main {
            true => &mut self.main_weight,
            false => &mut self.small_weight,
        };
        *queue = *queue - slot.weight + weight;
        (slot.weight, slot.expires) = (weight, expires);
        std::mem::replace(&mut slot.value, value)
    }

    /// Whether `queued` (from a queue) is still its slot's entry.
    fn alive(&self, (i, stamp): (u32, u32)) -> bool {
        self.slots[i as usize]
            .as_ref()
            .is_some_and(|s| s.stamp == stamp)
    }

    /// Add `slot` to its queue (the main one if its hash is a ghost).
    fn add(&mut self, mut slot: Slot<K, V>) -> u32 {
        let i = match self.free.pop() {
            Some(i) => i,
            None => {
                self.slots.push(None);
                u32::try_from(self.slots.len() - 1).expect("fewer than 2^32 slots")
            }
        };
        let ghost = self.ghost(slot.hash);
        slot.main = *ghost == slot.hash;
        if slot.main {
            *ghost = 0;
        }
        slot.stamp = self.stamp;
        self.stamp = self.stamp.wrapping_add(1);
        slot.same = self.by_hash.insert(tag(slot.hash), i).unwrap_or(NONE);
        let queued = (i, slot.stamp);
        if slot.main {
            self.main.push_back(queued);
            self.main_weight += slot.weight;
        } else {
            self.small.push_back(queued);
            self.small_weight += slot.weight;
        }
        self.slots[i as usize] = Some(slot);
        // Room for ghosts of twice as many entries as live.
        if self.ghosts.len() < 2 * self.len() {
            self.ghosts = vec![0; (2 * self.len()).next_power_of_two()];
        }
        i
    }

    /// Where `hash` is kept as a ghost.
    fn ghost(&mut self, hash: u64) -> &mut u64 {
        let mask = self.ghosts.len() - 1;
        &mut self.ghosts[hash as usize & mask]
    }

    /// The entry to drop next (see the module's description), taken out.
    fn evict(&mut self) -> Option<Slot<K, V>> {
        let now = now();
        loop {
            let small = self.small_weight > (self.small_weight + self.main_weight) / 10
                || self.main_weight == 0;
            let queue = if small {
                &mut self.small
            } else {
                &mut self.main
            };
            let queued = queue.pop_front()?;
            if !self.alive(queued) {
                self.dead -= 1;
                continue;
            }
            let i = queued.0;
            let slot = self.slots[i as usize].as_mut().expect("occupied");
            let uses = *slot.uses.get_mut();
            let expired = slot.expires <= now;
            if uses > 0 && !expired {
                if small {
                    self.small_weight -= slot.weight;
                    self.main_weight += slot.weight;
                    slot.main = true;
                }
                *slot.uses.get_mut() = if small { 0 } else { uses - 1 };
                self.main.push_back(queued);
                continue;
            }
            if small {
                let hash = slot.hash;
                *self.ghost(hash) = hash;
            }
            // Popped already: no dead entry left in a queue.
            return Some(self.remove(i));
        }
    }

    /// Slot `i`, taken out of the slab (its queue entry now dead).
    fn take(&mut self, i: u32) -> Slot<K, V> {
        let slot = self.remove(i);
        self.dead += 1;
        // Queues rebuilt once the dead outnumber the live.
        if self.dead > self.len() + 64 {
            self.dead = 0;
            let alive = |q: &(u32, u32)| {
                self.slots[q.0 as usize]
                    .as_ref()
                    .is_some_and(|s| s.stamp == q.1)
            };
            let small = self.small.iter().copied().filter(alive).collect();
            let main = self.main.iter().copied().filter(alive).collect();
            (self.small, self.main) = (small, main);
        }
        slot
    }

    /// Slot `i`, removed from the slab (not from its queue).
    fn remove(&mut self, i: u32) -> Slot<K, V> {
        let slot = self.slots[i as usize].take().expect("occupied");
        self.free.push(i);
        match slot.main {
            true => self.main_weight -= slot.weight,
            false => self.small_weight -= slot.weight,
        }
        // Unchain it.
        let first = self.by_hash.get_mut(&tag(slot.hash)).expect("chained");
        if *first == i {
            if slot.same == NONE {
                self.by_hash.remove(&tag(slot.hash));
            } else {
                *first = slot.same;
            }
        } else {
            let mut j = *first;
            loop {
                let s = self.slots[j as usize].as_mut().expect("occupied");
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
    fn evicts_by_weight_used_entries_last() {
        let lru: Lru<String, u32> = Lru::with_shards(10, 1);
        lru.insert("a".into(), 1, 4, None);
        lru.insert("b".into(), 2, 4, None);
        assert_eq!(lru.get("a"), Some(1)); // a is used, b not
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

    /// Entries used again outlive a scan of entries used once (which
    /// would flush a list by use), and the map never holds more than its
    /// capacity.
    #[test]
    fn keeps_entries_used_again_through_a_scan() {
        for shards in [1, 4] {
            let lru: Lru<u32, u32> = Lru::with_shards(1000, shards);
            for key in 0..100 {
                lru.insert(key, key, 1, None);
                lru.get(&key);
            }
            for round in 0..3 {
                for key in 0..100 {
                    assert_eq!(lru.get(&key), Some(key), "round {round}");
                }
                for key in 10_000 * (round + 1)..10_000 * (round + 1) + 2000 {
                    lru.insert(key, key, 1, None);
                    assert!(lru.weight() <= 1000);
                }
            }
            assert_eq!((lru.len() as u64, lru.weight()), (1000, 1000));
        }
    }

    /// Random insertions and lookups agree with a plain map of what
    /// should be there: present values are the last inserted, and the
    /// weight and length are those of the entries present.
    #[test]
    fn agrees_with_a_map() {
        let lru: Lru<u32, u32> = Lru::with_shards(100, 2);
        let mut map = std::collections::HashMap::new();
        for n in 0..50_000 {
            let key = crate::rand::u32(..40);
            if crate::rand::u8(..3) == 0 {
                let weight = crate::rand::u64(..=30);
                lru.insert(key, n, weight, None);
                map.insert(key, (n, weight));
            } else if let Some(value) = lru.get(&key) {
                assert_eq!(map.get(&key).map(|e| e.0), Some(value));
            }
            if n % 100 == 0 {
                let (mut weight, mut len) = (0, 0);
                lru.retain(|k, v| {
                    assert_eq!(map[k].0, *v);
                    (weight, len) = (weight + map[k].1, len + 1);
                    true
                });
                assert!(weight <= 100);
                assert_eq!((lru.weight(), lru.len()), (weight, len));
            }
        }
    }

    #[test]
    fn chains_entries_sharing_a_hash() {
        let mut slab = Slab::new();
        let slot = |key: &str| Slot {
            key: key.to_string(),
            value: (),
            hash: 7,
            same: NONE,
            stamp: 0,
            main: false,
            weight: 1,
            expires: NEVER,
            uses: AtomicU8::new(0),
        };
        let a = slab.add(slot("a"));
        let b = slab.add(slot("b"));
        let c = slab.add(slot("c"));
        let find = |slab: &Slab<String, ()>, key| slab.find(7, key);
        assert_eq!((find(&slab, "a"), find(&slab, "b")), (Some(a), Some(b)));
        assert_eq!((find(&slab, "c"), find(&slab, "d")), (Some(c), None));
        slab.take(b);
        assert_eq!((find(&slab, "a"), find(&slab, "b")), (Some(a), None));
        slab.take(c);
        assert_eq!((find(&slab, "a"), find(&slab, "c")), (Some(a), None));
        slab.take(a);
        assert!(slab.by_hash.is_empty());
    }

    /// The keyed hash spreads keys differing in one byte (or length), and
    /// two maps hash alike keys differently.
    #[test]
    fn hashes_by_secret_keys() {
        let a: Lru<String, ()> = Lru::new(1);
        let b: Lru<String, ()> = Lru::new(1);
        let mut seen = std::collections::HashMap::new();
        for n in 0..40 {
            let key = "x".repeat(n);
            assert_eq!(seen.insert(a.hash(&key), key.clone()), None, "{n}");
            for at in 0..n {
                let mut other = key.clone().into_bytes();
                other[at] = b'y';
                let other = String::from_utf8(other).expect("ASCII");
                assert_eq!(seen.insert(a.hash(&other), other.clone()), None, "{other}");
            }
            assert_ne!(a.hash(&key), b.hash(&key));
        }
    }

    /// Threads using one map at once leave it within its capacity, its
    /// weight that of its entries.
    #[test]
    fn stays_consistent_under_threads() {
        let lru: Lru<u32, u64> = Lru::with_shards(1000, 8);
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
