//! Per-key quotas, a global concurrency cap, and authentication lockout.

use crate::security::ipset::client_key;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::config::AuthLockout;
use crate::keys::KeyEntry;

/// Token bucket refilled continuously at `capacity` units per minute. The
/// balance may go negative so post-paid usage (actual tokens) is enforced on
/// later requests.
#[derive(Debug)]
struct Bucket {
    capacity: f64,
    balance: f64,
    updated: Instant,
}

impl Bucket {
    fn new(capacity: f64, now: Instant) -> Self {
        Self {
            capacity,
            balance: capacity,
            updated: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.updated).as_secs_f64();
        self.balance = (self.balance + elapsed * self.capacity / 60.0).min(self.capacity);
        self.updated = now;
    }

    /// Seconds until the balance becomes positive again.
    fn wait_secs(&self) -> u64 {
        if self.balance > 0.0 || self.capacity <= 0.0 {
            return 0;
        }
        ((1.0 - self.balance) * 60.0 / self.capacity)
            .ceil()
            .max(1.0) as u64
    }
}

struct KeyRuntime {
    rpm: u32,
    tpm: u64,
    max_concurrency: u32,
    requests: Mutex<Bucket>,
    tokens: Mutex<Bucket>,
    concurrency: Arc<Semaphore>,
}

impl KeyRuntime {
    fn new(key: &KeyEntry) -> Self {
        let now = Instant::now();
        Self {
            rpm: key.rpm,
            tpm: key.tpm,
            max_concurrency: key.max_concurrency,
            requests: Mutex::new(Bucket::new(key.rpm as f64, now)),
            tokens: Mutex::new(Bucket::new(key.tpm as f64, now)),
            concurrency: Arc::new(Semaphore::new(key.max_concurrency as usize)),
        }
    }

    fn matches(&self, key: &KeyEntry) -> bool {
        self.rpm == key.rpm && self.tpm == key.tpm && self.max_concurrency == key.max_concurrency
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Rejection {
    RequestRate { retry_after: u64 },
    TokenRate { retry_after: u64 },
    KeyConcurrency,
    Overloaded,
}

/// Held for the lifetime of an admitted request.
pub struct Admission {
    _key: OwnedSemaphorePermit,
    _global: OwnedSemaphorePermit,
    runtime: Arc<KeyRuntime>,
}

impl Admission {
    /// Charge actual token usage once known.
    pub fn charge_tokens(&self, tokens: u64) {
        let mut bucket = self.runtime.tokens.lock().unwrap();
        bucket.refill(Instant::now());
        bucket.balance -= tokens as f64;
    }
}

pub struct Limiter {
    keys: DashMap<String, Arc<KeyRuntime>>,
    global: Arc<Semaphore>,
}

impl Limiter {
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            keys: DashMap::new(),
            global: Arc::new(Semaphore::new(max_concurrent)),
        }
    }

    fn runtime(&self, key: &KeyEntry) -> Arc<KeyRuntime> {
        if let Some(existing) = self.keys.get(&key.id)
            && existing.matches(key)
        {
            return existing.clone();
        }
        // Limits changed (or first use): start a fresh runtime.
        let fresh = Arc::new(KeyRuntime::new(key));
        self.keys.insert(key.id.clone(), fresh.clone());
        fresh
    }

    pub fn admit(&self, key: &KeyEntry) -> Result<Admission, Rejection> {
        let runtime = self.runtime(key);
        let rt = &runtime;
        let now = Instant::now();
        {
            let mut tokens = rt.tokens.lock().unwrap();
            tokens.refill(now);
            if tokens.balance <= 0.0 {
                return Err(Rejection::TokenRate {
                    retry_after: tokens.wait_secs(),
                });
            }
        }
        let key_permit = rt
            .concurrency
            .clone()
            .try_acquire_owned()
            .map_err(|_| Rejection::KeyConcurrency)?;
        let global_permit = self
            .global
            .clone()
            .try_acquire_owned()
            .map_err(|_| Rejection::Overloaded)?;
        {
            let mut requests = rt.requests.lock().unwrap();
            requests.refill(now);
            if requests.balance < 1.0 {
                let missing = 1.0 - requests.balance;
                let retry_after = (missing * 60.0 / requests.capacity.max(1.0))
                    .ceil()
                    .max(1.0) as u64;
                return Err(Rejection::RequestRate { retry_after });
            }
            requests.balance -= 1.0;
        }
        Ok(Admission {
            _key: key_permit,
            _global: global_permit,
            runtime,
        })
    }
}

/// Pre-authentication request budget per client IP.
pub struct IpRateLimiter {
    per_minute: f64,
    buckets: DashMap<IpAddr, Bucket>,
}

impl IpRateLimiter {
    pub fn new(per_minute: u32) -> Self {
        Self {
            per_minute: per_minute as f64,
            buckets: DashMap::new(),
        }
    }

    /// Take one request; on refusal returns seconds until one is available.
    pub fn check(&self, ip: IpAddr) -> Result<(), u64> {
        let now = Instant::now();
        let mut bucket = self
            .buckets
            .entry(client_key(ip))
            .or_insert_with(|| Bucket::new(self.per_minute, now));
        bucket.refill(now);
        if bucket.balance >= 1.0 {
            bucket.balance -= 1.0;
            Ok(())
        } else {
            Err(((1.0 - bucket.balance) * 60.0 / self.per_minute.max(1.0))
                .ceil()
                .max(1.0) as u64)
        }
    }

    /// Forget addresses whose budget is full again.
    pub fn sweep(&self) {
        let now = Instant::now();
        self.buckets.retain(|_, b| {
            b.refill(now);
            b.balance < b.capacity
        });
    }
}

/// Counts failed authentications per client IP and blocks noisy sources.
pub struct AuthLockoutTracker {
    config: AuthLockout,
    entries: DashMap<IpAddr, LockoutEntry>,
}

#[derive(Clone, Copy)]
struct LockoutEntry {
    window_start: Instant,
    failures: u32,
    blocked_until: Option<Instant>,
}

impl AuthLockoutTracker {
    pub fn new(config: AuthLockout) -> Self {
        Self {
            config,
            entries: DashMap::new(),
        }
    }

    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        self.entries
            .get(&client_key(ip))
            .and_then(|e| e.blocked_until)
            .is_some_and(|until| Instant::now() < until)
    }

    /// Record a failure; returns true when this failure triggered a block.
    pub fn record_failure(&self, ip: IpAddr) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(self.config.window_secs);
        let mut entry = self.entries.entry(client_key(ip)).or_insert(LockoutEntry {
            window_start: now,
            failures: 0,
            blocked_until: None,
        });
        if now.duration_since(entry.window_start) > window {
            entry.window_start = now;
            entry.failures = 0;
        }
        entry.failures += 1;
        if entry.failures >= self.config.max_failures
            && entry.blocked_until.is_none_or(|u| u <= now)
        {
            entry.blocked_until = Some(now + Duration::from_secs(self.config.block_secs));
            return true;
        }
        false
    }

    /// Drop expired entries so the map cannot grow without bound.
    pub fn sweep(&self) {
        let now = Instant::now();
        let window = Duration::from_secs(self.config.window_secs);
        self.entries.retain(|_, e| {
            e.blocked_until.is_some_and(|u| u > now) || now.duration_since(e.window_start) <= window
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::new_key;

    #[test]
    fn enforces_request_rate() {
        let (key, _) = new_key("a", 2, 1_000_000, 10, None);
        let limiter = Limiter::new(100);
        let a = limiter.admit(&key).unwrap();
        let b = limiter.admit(&key).unwrap();
        assert!(matches!(
            limiter.admit(&key),
            Err(Rejection::RequestRate { .. })
        ));
        drop((a, b));
    }

    #[test]
    fn enforces_concurrency_and_releases() {
        let (key, _) = new_key("a", 1000, 1_000_000, 1, None);
        let limiter = Limiter::new(100);
        let first = limiter.admit(&key).unwrap();
        assert_eq!(limiter.admit(&key).err(), Some(Rejection::KeyConcurrency));
        drop(first);
        assert!(limiter.admit(&key).is_ok());
    }

    #[test]
    fn global_cap_rejects_as_overloaded() {
        let (key, _) = new_key("a", 1000, 1_000_000, 10, None);
        let limiter = Limiter::new(1);
        let _first = limiter.admit(&key).unwrap();
        assert_eq!(limiter.admit(&key).err(), Some(Rejection::Overloaded));
    }

    #[test]
    fn token_debt_blocks_until_refilled() {
        let (key, _) = new_key("a", 1000, 100, 10, None);
        let limiter = Limiter::new(100);
        let admission = limiter.admit(&key).unwrap();
        admission.charge_tokens(500);
        drop(admission);
        match limiter.admit(&key) {
            Err(Rejection::TokenRate { retry_after }) => assert!(retry_after >= 200),
            other => panic!("unexpected {:?}", other.err()),
        }
    }

    #[test]
    fn per_ip_budget() {
        let limiter = IpRateLimiter::new(2);
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(limiter.check(a).is_ok());
        assert!(limiter.check(a).is_ok());
        assert!(limiter.check(a).unwrap_err() >= 1);
        assert!(limiter.check("198.51.100.2".parse().unwrap()).is_ok());
    }

    #[test]
    fn lockout_after_repeated_failures() {
        let tracker = AuthLockoutTracker::new(AuthLockout {
            max_failures: 3,
            window_secs: 60,
            block_secs: 60,
        });
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(!tracker.record_failure(ip));
        assert!(!tracker.record_failure(ip));
        assert!(tracker.record_failure(ip));
        assert!(tracker.is_blocked(ip));
        assert!(!tracker.is_blocked("203.0.113.10".parse().unwrap()));
    }

    #[test]
    fn ipv6_clients_are_limited_by_their_64() {
        let limiter = IpRateLimiter::new(2);
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert!(limiter.check(a).is_ok() && limiter.check(b).is_ok());
        assert!(limiter.check(a).is_err(), "the /64 shares one budget");
        assert!(limiter.check(other).is_ok());
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(crate::security::ipset::client_key(v4), v4);
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(crate::security::ipset::client_key(mapped), v4);
    }
}
