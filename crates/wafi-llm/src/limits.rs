//! Per-key quotas (requests and tokens per minute, concurrency) and a global
//! concurrency cap.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use dashmap::DashMap;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use wafi_auth::keys::KeyEntry;
use wafi_core::ratelimit::Bucket;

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
    /// Tokens reserved at admission time and reconciled once final usage is known.
    precharged: AtomicU64,
}

impl Admission {
    /// Reconcile final token usage against any admission-time precharge.
    pub fn charge_tokens(&self, tokens: u64) {
        let precharged = self.precharged.swap(0, Ordering::AcqRel);
        let delta = tokens as f64 - precharged as f64;
        if delta == 0.0 {
            return;
        }
        let mut bucket = self.runtime.tokens.lock().unwrap();
        bucket.refill(Instant::now());
        bucket.balance = (bucket.balance - delta).min(bucket.capacity);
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
        self.admit_with_estimate(key, 0)
    }

    /// Admit a request while pre-charging `estimated_tokens` from the key's
    /// TPM bucket so concurrent bursts and prefill/mid-stream disconnects
    /// cannot bypass token quotas.
    pub fn admit_with_estimate(
        &self,
        key: &KeyEntry,
        estimated_tokens: u64,
    ) -> Result<Admission, Rejection> {
        let runtime = self.runtime(key);
        let rt = &runtime;
        let now = Instant::now();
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
        // Check and deduct both TPM and RPM atomically (always locking tokens
        // before requests) so concurrent bursts cannot overdraw either bucket
        // and a rejected request never consumes quota from the other bucket.
        {
            let mut tokens = rt.tokens.lock().unwrap();
            tokens.refill(now);
            let needed = (estimated_tokens as f64).min(tokens.capacity);
            if tokens.balance <= 0.0 || (estimated_tokens > 0 && tokens.balance < needed) {
                let retry_after = if needed > 0.0 {
                    let missing = needed - tokens.balance;
                    (missing * 60.0 / tokens.capacity.max(1.0)).ceil().max(1.0) as u64
                } else {
                    tokens.wait_secs()
                };
                return Err(Rejection::TokenRate { retry_after });
            }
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
            if estimated_tokens > 0 {
                tokens.balance -= estimated_tokens as f64;
            }
        }
        Ok(Admission {
            _key: key_permit,
            _global: global_permit,
            runtime,
            precharged: AtomicU64::new(estimated_tokens),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wafi_auth::keys::new_key;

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
    fn admit_with_estimate_prevents_concurrent_burst_and_reconciles() {
        // Capacity = 100 tokens. Precharging 80 on admission #1 leaves 20, so
        // concurrent admission #2 requesting 80 is rejected immediately.
        let (key, _) = new_key("a", 1000, 100, 10, None);
        let limiter = Limiter::new(100);
        let a1 = limiter.admit_with_estimate(&key, 80).unwrap();
        assert!(matches!(
            limiter.admit_with_estimate(&key, 80),
            Err(Rejection::TokenRate { .. })
        ));
        // Reconciling down to 10 refunds 70 so a subsequent 60-token request fits.
        a1.charge_tokens(10);
        drop(a1);
        assert!(limiter.admit_with_estimate(&key, 60).is_ok());
    }
}
