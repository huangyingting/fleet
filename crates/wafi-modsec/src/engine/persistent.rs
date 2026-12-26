//! Persistent collections: IP, SESSION, USER, GLOBAL and RESOURCE, which
//! keep variables across transactions (rate counters, a session's state).
//!
//! As in ModSecurity v3, the store belongs to the engine instance, not to a
//! rule set (a host that reloads rules can hand it on), and a transaction
//! reaches one record per collection: the one `initcol`, `setsid`, `setuid`
//! or `setrsc` named, under the rule set's `SecWebAppId`. Variables can
//! expire on their own (`expirevar`).
//!
//! Unlike v3's in-memory store, this one is bounded, because a request
//! chooses the keys (an address, a cookie): at most `capacity` records,
//! least recently used first out; a record expires `timeout` after it was
//! last written (`SecCollectionTimeout`, as ModSecurity v2 kept it); a
//! record holds at most [`MAX_VARIABLES`] variables of at most
//! [`MAX_VALUE`] bytes each. Writes are applied under the record's lock,
//! so two requests adding to a counter both count.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use wafi_common::lru::Lru;

/// The most variables a record holds; writes of new ones beyond it are
/// dropped.
pub const MAX_VARIABLES: usize = 256;
/// The longest value stored, in bytes; longer ones are cut there.
pub const MAX_VALUE: usize = 64 * 1024;
/// The longest record key (the address, session id, ... a rule named).
pub const MAX_KEY: usize = 1024;

/// The persistent collections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Persistent {
    /// `IP`, named by `initcol:ip=...`.
    Ip,
    /// `SESSION`, named by `setsid`.
    Session,
    /// `USER`, named by `setuid`.
    User,
    /// `GLOBAL`, named by `initcol:global=...`.
    Global,
    /// `RESOURCE`, named by `initcol:resource=...` or `setrsc`.
    Resource,
}

impl Persistent {
    /// Every collection, in the order transactions keep them.
    pub const ALL: [Persistent; 5] = [
        Persistent::Ip,
        Persistent::Session,
        Persistent::User,
        Persistent::Global,
        Persistent::Resource,
    ];

    /// The collection a (case-insensitive) name stands for.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|c| c.name().eq_ignore_ascii_case(name))
    }

    /// Its name in rules, upper case.
    pub fn name(self) -> &'static str {
        match self {
            Persistent::Ip => "IP",
            Persistent::Session => "SESSION",
            Persistent::User => "USER",
            Persistent::Global => "GLOBAL",
            Persistent::Resource => "RESOURCE",
        }
    }

    /// Its position in [`Persistent::ALL`].
    pub fn index(self) -> usize {
        self as usize
    }
}

/// A change to one variable of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Set it.
    Set(String),
    /// Add to it (a missing or non-numeric value counts as 0), or subtract.
    Add(i64),
    /// Remove it.
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RecordKey {
    collection: Persistent,
    web_app: Arc<str>,
    key: String,
}

#[derive(Debug, Default)]
struct Variable {
    /// `None` while only an expiry was set (`expirevar` before `setvar`).
    value: Option<String>,
    expires: Option<Instant>,
}

impl Variable {
    fn live(&self, now: Instant) -> bool {
        self.expires.is_none_or(|at| at > now)
    }
}

#[derive(Debug)]
struct Record {
    variables: HashMap<String, Variable>,
    /// When it was last written: past `timeout` it is gone.
    written: Instant,
    /// When the record's LRU slot TTL was last refreshed.
    ttl_refreshed_at: Instant,
}

/// The records of an engine's persistent collections.
pub struct CollectionStore {
    records: Lru<RecordKey, Arc<Mutex<Record>>>,
    timeout: Duration,
    /// Held while a missing record is made, so two transactions making the
    /// same one share it (neither one's first write lost).
    making: Mutex<()>,
}

impl std::fmt::Debug for CollectionStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CollectionStore")
            .field("records", &self.records.len())
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Default for CollectionStore {
    /// 100,000 records, written within the last hour.
    fn default() -> Self {
        Self::new(100_000, Duration::from_secs(3600))
    }
}

impl CollectionStore {
    /// A store of at most `capacity` records, each gone `timeout` after it
    /// was last written.
    pub fn new(capacity: u64, timeout: Duration) -> Self {
        Self {
            records: Lru::new(capacity.max(1)),
            timeout,
            making: Mutex::new(()),
        }
    }

    /// How many records it holds.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    fn key(collection: Persistent, web_app: &Arc<str>, key: &str) -> RecordKey {
        let mut end = key.len().min(MAX_KEY);
        while !key.is_char_boundary(end) {
            end -= 1;
        }
        RecordKey {
            collection,
            web_app: Arc::clone(web_app),
            key: key[..end].to_string(),
        }
    }

    /// LRU slot TTL with headroom (`1.5 * timeout`) so records written up to
    /// `timeout / 2` after the last LRU refresh still live a full `timeout`
    /// after their last write while `existing()` enforces the exact `timeout`.
    fn lru_ttl(&self) -> Duration {
        self.timeout.saturating_add(self.timeout / 2)
    }

    /// The record, if there is a live one.
    fn existing(&self, key: &RecordKey, now: Instant) -> Option<Arc<Mutex<Record>>> {
        let record = self.records.get(key)?;
        let written = record.lock().ok()?.written;
        (now.duration_since(written) < self.timeout).then_some(record)
    }

    /// The record, made empty if there is no live one.
    fn record(&self, key: &RecordKey, now: Instant) -> Arc<Mutex<Record>> {
        if let Some(record) = self.existing(key, now) {
            return record;
        }
        let _making = self.making.lock();
        if let Some(record) = self.existing(key, now) {
            return record;
        }
        let record = Arc::new(Mutex::new(Record {
            variables: HashMap::new(),
            written: now,
            ttl_refreshed_at: now,
        }));
        self.records
            .insert(key.clone(), Arc::clone(&record), 1, Some(self.lru_ttl()));
        record
    }

    /// The live variables of a record, by name.
    pub fn load(
        &self,
        collection: Persistent,
        web_app: &Arc<str>,
        key: &str,
    ) -> Vec<(String, String)> {
        let now = Instant::now();
        let Some(record) = self.existing(&Self::key(collection, web_app, key), now) else {
            return Vec::new();
        };
        let Ok(mut record) = record.lock() else {
            return Vec::new();
        };
        record.variables.retain(|_, v| v.live(now));
        let mut live: Vec<(String, String)> = record
            .variables
            .iter()
            .filter_map(|(name, v)| v.value.clone().map(|value| (name.clone(), value)))
            .collect();
        live.sort();
        live
    }

    /// Apply `change` to `name` in a record; its value after, if it has one.
    pub fn apply(
        &self,
        collection: Persistent,
        web_app: &Arc<str>,
        key: &str,
        name: &str,
        change: Change,
    ) -> Option<String> {
        let now = Instant::now();
        let record_key = Self::key(collection, web_app, key);
        let record = self.record(&record_key, now);
        let mut guard = record.lock().ok()?;
        let fresh = now.duration_since(guard.ttl_refreshed_at) >= self.timeout / 2;
        guard.written = now;
        if fresh {
            guard.ttl_refreshed_at = now;
        }
        let result = match change {
            Change::Delete => {
                guard.variables.remove(name);
                None
            }
            change => {
                if guard.variables.len() >= MAX_VARIABLES && !guard.variables.contains_key(name) {
                    guard.variables.retain(|_, v| v.live(now));
                }
                if guard.variables.len() >= MAX_VARIABLES && !guard.variables.contains_key(name) {
                    None
                } else {
                    let variable = guard.variables.entry(name.to_string()).or_default();
                    if !variable.live(now) {
                        *variable = Variable::default();
                    }
                    let mut value = match change {
                        Change::Set(value) => value,
                        Change::Add(delta) => {
                            let current = variable
                                .value
                                .as_deref()
                                .map_or(0, crate::engine::transaction::leading_int);
                            current.saturating_add(delta).to_string()
                        }
                        Change::Delete => unreachable!(),
                    };
                    if value.len() > MAX_VALUE {
                        let mut end = MAX_VALUE;
                        while !value.is_char_boundary(end) {
                            end -= 1;
                        }
                        value.truncate(end);
                    }
                    variable.value = Some(value.clone());
                    Some(value)
                }
            }
        };
        drop(guard);
        // Written: refresh the LRU slot TTL periodically based on the last
        // refresh timestamp so frequent writes never starve TTL renewal.
        if fresh {
            self.records
                .insert(record_key, record, 1, Some(self.lru_ttl()));
        }
        result
    }

    /// `expirevar`: `name` in a record goes `seconds` from now.
    pub fn expire(
        &self,
        collection: Persistent,
        web_app: &Arc<str>,
        key: &str,
        name: &str,
        seconds: u64,
    ) {
        let now = Instant::now();
        let record_key = Self::key(collection, web_app, key);
        let record = self.record(&record_key, now);
        let Ok(mut guard) = record.lock() else {
            return;
        };
        let fresh = now.duration_since(guard.ttl_refreshed_at) >= self.timeout / 2;
        guard.written = now;
        if fresh {
            guard.ttl_refreshed_at = now;
        }
        if guard.variables.len() >= MAX_VARIABLES && !guard.variables.contains_key(name) {
            guard.variables.retain(|_, v| v.live(now));
        }
        if guard.variables.len() < MAX_VARIABLES || guard.variables.contains_key(name) {
            guard.variables.entry(name.to_string()).or_default().expires =
                now.checked_add(Duration::from_secs(seconds));
        }
        drop(guard);
        if fresh {
            self.records
                .insert(record_key, record, 1, Some(self.lru_ttl()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> Arc<str> {
        Arc::from("")
    }

    #[test]
    fn records_keep_variables_per_collection_and_key() {
        let store = CollectionStore::default();
        let ip = |k: &str, n: &str, c| store.apply(Persistent::Ip, &app(), k, n, c);
        assert_eq!(ip("10.0.0.1", "hits", Change::Add(1)).as_deref(), Some("1"));
        assert_eq!(ip("10.0.0.1", "hits", Change::Add(2)).as_deref(), Some("3"));
        assert_eq!(ip("10.0.0.2", "hits", Change::Add(1)).as_deref(), Some("1"));
        assert_eq!(
            store.load(Persistent::Ip, &app(), "10.0.0.1"),
            [("hits".to_string(), "3".to_string())]
        );
        assert!(store
            .load(Persistent::Session, &app(), "10.0.0.1")
            .is_empty());
        assert!(store
            .load(Persistent::Ip, &Arc::from("other"), "10.0.0.1")
            .is_empty());
        ip("10.0.0.1", "hits", Change::Delete);
        assert!(store.load(Persistent::Ip, &app(), "10.0.0.1").is_empty());
    }

    #[test]
    fn a_variable_expires_and_a_record_times_out() {
        let store = CollectionStore::new(10, Duration::from_millis(50));
        store.apply(
            Persistent::Global,
            &app(),
            "g",
            "a",
            Change::Set("1".into()),
        );
        store.apply(
            Persistent::Global,
            &app(),
            "g",
            "b",
            Change::Set("2".into()),
        );
        store.expire(Persistent::Global, &app(), "g", "a", 0);
        assert_eq!(
            store.load(Persistent::Global, &app(), "g"),
            [("b".to_string(), "2".to_string())]
        );
        std::thread::sleep(Duration::from_millis(60));
        assert!(store.load(Persistent::Global, &app(), "g").is_empty());
    }

    #[test]
    fn records_variables_and_values_are_bounded() {
        let store = CollectionStore::new(3, Duration::from_secs(60));
        for i in 0..10 {
            store.apply(
                Persistent::Ip,
                &app(),
                &format!("k{i}"),
                "n",
                Change::Add(1),
            );
        }
        assert!(store.len() <= 3);
        // The bounds of one record, in a store with room for it: one at its
        // capacity may evict a record just made, whose reads it has not
        // counted yet.
        let store = CollectionStore::default();
        for i in 0..MAX_VARIABLES + 10 {
            store.apply(
                Persistent::User,
                &app(),
                "u",
                &format!("v{i}"),
                Change::Set("x".into()),
            );
        }
        assert_eq!(
            store.load(Persistent::User, &app(), "u").len(),
            MAX_VARIABLES
        );
        let long = "y".repeat(MAX_VALUE + 10);
        let kept = store.apply(Persistent::User, &app(), "u", "v0", Change::Set(long));
        assert_eq!(kept.map(|v| v.len()), Some(MAX_VALUE));
    }

    #[test]
    fn concurrent_adds_all_count() {
        let store = Arc::new(CollectionStore::default());
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let store = Arc::clone(&store);
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        store.apply(Persistent::Ip, &app(), "a", "n", Change::Add(1));
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(
            store.load(Persistent::Ip, &app(), "a"),
            [("n".to_string(), "8000".to_string())]
        );
    }

    #[test]
    fn frequent_writes_keep_record_alive_past_timeout() {
        let store = CollectionStore::new(10, Duration::from_millis(80));
        for i in 1..=8 {
            let v = store.apply(Persistent::Ip, &app(), "10.0.0.1", "hits", Change::Add(1));
            assert_eq!(v.as_deref(), Some(i.to_string().as_str()));
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            store.load(Persistent::Ip, &app(), "10.0.0.1"),
            [("hits".to_string(), "8".to_string())]
        );
    }

    #[test]
    fn expired_variables_do_not_starve_max_variables_cap() {
        let store = CollectionStore::new(10, Duration::from_secs(60));
        for i in 0..MAX_VARIABLES {
            let name = format!("v{i}");
            store.apply(
                Persistent::Ip,
                &app(),
                "10.0.0.2",
                &name,
                Change::Set("1".into()),
            );
            store.expire(Persistent::Ip, &app(), "10.0.0.2", &name, 0);
        }
        let fresh = store.apply(
            Persistent::Ip,
            &app(),
            "10.0.0.2",
            "new_var",
            Change::Set("ok".into()),
        );
        assert_eq!(fresh.as_deref(), Some("ok"));
        assert_eq!(
            store.load(Persistent::Ip, &app(), "10.0.0.2"),
            [("new_var".to_string(), "ok".to_string())]
        );
    }

    #[test]
    fn huge_expire_seconds_does_not_panic_or_poison_record() {
        let store = CollectionStore::new(10, Duration::from_secs(60));
        store.apply(
            Persistent::Ip,
            &app(),
            "10.0.0.3",
            "hits",
            Change::Set("1".into()),
        );
        store.expire(Persistent::Ip, &app(), "10.0.0.3", "hits", i64::MAX as u64);
        store.expire(Persistent::Ip, &app(), "10.0.0.3", "hits", u64::MAX);
        assert_eq!(
            store
                .apply(Persistent::Ip, &app(), "10.0.0.3", "hits", Change::Add(1))
                .as_deref(),
            Some("2")
        );
    }
}
