//! Concurrency bulkheads, adaptive concurrency limiting (Gradient2 / Little's
//! Law), and bounded in-flight body memory budgets.
//!
//! Designed so unconfigured routes pay zero atomic/allocation cost while
//! configured routes isolate slow or overloaded upstreams from healthy sibling
//! sites on the same gateway.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use wafi_common::metrics::IntGauge;

/// Per-route or per-upstream concurrency bulkhead.
pub struct Bulkhead {
    max_in_flight: usize,
    queue_timeout: Duration,
    retry_after_secs: u64,
    in_flight: AtomicUsize,
    semaphore: Option<Arc<Semaphore>>,
    adaptive: Option<AdaptiveState>,
}

struct AdaptiveState {
    min_limit: usize,
    max_limit: usize,
    limit: AtomicUsize,
    /// Minimum observed RTT in microseconds (slowly decayed upward so baseline
    /// adapts to real infrastructure shifts).
    min_rtt_us: AtomicU64,
    /// Exponentially weighted moving average RTT in microseconds.
    ewma_rtt_us: AtomicU64,
    epoch: Instant,
    last_decay_ms: AtomicU64,
}

impl AdaptiveState {
    fn new(min_limit: usize, max_limit: usize) -> Self {
        let min_limit = min_limit.max(1).min(max_limit.max(1));
        let initial = (max_limit / 2).max(min_limit);
        Self {
            min_limit,
            max_limit: max_limit.max(min_limit),
            limit: AtomicUsize::new(initial),
            min_rtt_us: AtomicU64::new(0),
            ewma_rtt_us: AtomicU64::new(0),
            epoch: Instant::now(),
            last_decay_ms: AtomicU64::new(0),
        }
    }

    #[inline]
    fn current_limit(&self) -> usize {
        self.limit.load(Ordering::Relaxed)
    }

    /// Update Gradient2 concurrency limit from an observed upstream latency.
    fn on_sample(&self, rtt: Duration, current_in_flight: usize) {
        let sample_us = (rtt.as_micros() as u64).max(1);
        let now_ms = self.epoch.elapsed().as_millis() as u64;

        // Slowly decay min_rtt upward by 2% every 10 s so stale troughs don't
        // permanently depress concurrency after an infrastructure shift.
        let prev_decay = self.last_decay_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(prev_decay) >= 10_000
            && self
                .last_decay_ms
                .compare_exchange(prev_decay, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let cur_min = self.min_rtt_us.load(Ordering::Relaxed);
            if cur_min > 0 {
                let decayed = cur_min.saturating_add((cur_min / 50).max(1));
                self.min_rtt_us.store(decayed, Ordering::Relaxed);
            }
        }

        // Track min RTT (lock-free CAS min).
        let mut min_us = self.min_rtt_us.load(Ordering::Relaxed);
        loop {
            if min_us != 0 && sample_us >= min_us {
                break;
            }
            match self.min_rtt_us.compare_exchange_weak(
                min_us,
                sample_us,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    min_us = sample_us;
                    break;
                }
                Err(actual) => min_us = actual,
            }
        }

        // Update fast EWMA RTT (alpha = 1/3) so both queueing spikes and
        // subsequent recovery are detected promptly.
        let prev_ewma = self.ewma_rtt_us.load(Ordering::Relaxed);
        let ewma_us = if prev_ewma == 0 {
            sample_us
        } else {
            (prev_ewma * 2 + sample_us) / 3
        };
        self.ewma_rtt_us.store(ewma_us, Ordering::Relaxed);

        let cur_limit = self.limit.load(Ordering::Relaxed);
        // Netflix Gradient2 tolerance (1.2x) avoids false throttling from
        // normal RTT jitter while reacting promptly to real queueing spikes.
        let gradient = ((min_us as f64) * 1.2 / (ewma_us.max(1) as f64)).clamp(0.5, 1.0);
        // Only grow concurrency when actually utilizing >= 50% of current limit
        // (avoids runaway growth during idle traffic).
        let next = if gradient >= 0.9 {
            if current_in_flight * 2 >= cur_limit {
                let allowance = (cur_limit as f64).sqrt().max(1.0);
                ((cur_limit as f64) * gradient + allowance).round() as usize
            } else {
                cur_limit
            }
        } else {
            // Queueing detected: shrink limit immediately by gradient.
            ((cur_limit as f64) * gradient).floor() as usize
        };
        let clamped = next.clamp(self.min_limit, self.max_limit);
        self.limit.store(clamped, Ordering::Relaxed);
    }
}

/// RAII permit held for the full lifetime of an in-flight proxied request
/// (including response body streaming). Dropping the permit releases the slot.
pub struct BulkheadPermit {
    bulkhead: Arc<Bulkhead>,
    _sem_permit: Option<OwnedSemaphorePermit>,
    started: Option<Instant>,
}

impl BulkheadPermit {
    /// Record request latency for adaptive concurrency limiting. No-op when
    /// adaptive limiting is not enabled on this bulkhead.
    #[inline]
    pub fn record_completion(&mut self) {
        if let (Some(adaptive), Some(started)) = (&self.bulkhead.adaptive, self.started.take()) {
            let in_flight = self.bulkhead.in_flight.load(Ordering::Relaxed);
            adaptive.on_sample(started.elapsed(), in_flight);
        }
    }
}

impl Drop for BulkheadPermit {
    fn drop(&mut self) {
        self.bulkhead.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Why a bulkhead rejected a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectReason {
    /// Static concurrency cap reached (or bounded queue wait expired).
    Saturated,
    /// Dynamic adaptive concurrency limit reached due to rising upstream RTT.
    Adaptive,
}

impl Bulkhead {
    pub fn new(
        max_in_flight: usize,
        queue_timeout: Duration,
        retry_after_secs: u64,
        adaptive: bool,
        adaptive_min_limit: usize,
    ) -> Arc<Self> {
        let max_in_flight = max_in_flight.max(1);
        let semaphore = (!queue_timeout.is_zero()).then(|| Arc::new(Semaphore::new(max_in_flight)));
        let adaptive_state = adaptive.then(|| AdaptiveState::new(adaptive_min_limit, max_in_flight));
        Arc::new(Self {
            max_in_flight,
            queue_timeout,
            retry_after_secs: retry_after_secs.max(1),
            in_flight: AtomicUsize::new(0),
            semaphore,
            adaptive: adaptive_state,
        })
    }

    #[inline]
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn limit(&self) -> usize {
        match &self.adaptive {
            Some(a) => a.current_limit(),
            None => self.max_in_flight,
        }
    }

    #[inline]
    pub fn retry_after_secs(&self) -> u64 {
        self.retry_after_secs
    }

    /// True when the bulkhead currently has at least one free slot (hint used
    /// by the load balancer to prefer upstreams with spare capacity).
    #[inline]
    pub fn has_capacity(&self) -> bool {
        self.in_flight.load(Ordering::Relaxed) < self.limit()
    }

    /// Non-blocking acquire attempt (zero async overhead).
    pub fn try_acquire(self: &Arc<Self>) -> Result<BulkheadPermit, RejectReason> {
        if let Some(adaptive) = &self.adaptive {
            let cap = adaptive.current_limit();
            let acquired = self
                .in_flight
                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                    (cur < cap).then_some(cur + 1)
                })
                .is_ok();
            if !acquired {
                return Err(if cap < self.max_in_flight {
                    RejectReason::Adaptive
                } else {
                    RejectReason::Saturated
                });
            }
            let sem_permit = match &self.semaphore {
                Some(sem) => match sem.clone().try_acquire_owned() {
                    Ok(p) => Some(p),
                    Err(_) => {
                        self.in_flight.fetch_sub(1, Ordering::AcqRel);
                        return Err(RejectReason::Saturated);
                    }
                },
                None => None,
            };
            return Ok(BulkheadPermit {
                bulkhead: self.clone(),
                _sem_permit: sem_permit,
                started: Some(Instant::now()),
            });
        }

        if let Some(sem) = &self.semaphore {
            let permit = sem
                .clone()
                .try_acquire_owned()
                .map_err(|_| RejectReason::Saturated)?;
            self.in_flight.fetch_add(1, Ordering::AcqRel);
            return Ok(BulkheadPermit {
                bulkhead: self.clone(),
                _sem_permit: Some(permit),
                started: None,
            });
        }

        let max = self.max_in_flight;
        self.in_flight
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                (cur < max).then_some(cur + 1)
            })
            .map_err(|_| RejectReason::Saturated)?;
        Ok(BulkheadPermit {
            bulkhead: self.clone(),
            _sem_permit: None,
            started: None,
        })
    }

    /// Acquire a permit, waiting up to `queue_timeout` when configured.
    pub async fn acquire(self: &Arc<Self>) -> Result<BulkheadPermit, RejectReason> {
        match self.try_acquire() {
            Ok(permit) => Ok(permit),
            Err(reason) => {
                // Adaptive rejections fail fast to drain upstream queues
                // rather than piling extra latency onto a queued wait.
                if reason == RejectReason::Adaptive || self.queue_timeout.is_zero() {
                    return Err(reason);
                }
                let Some(sem) = &self.semaphore else {
                    return Err(reason);
                };
                match tokio::time::timeout(self.queue_timeout, sem.clone().acquire_owned()).await {
                    Ok(Ok(sem_permit)) => {
                        if let Some(adaptive) = &self.adaptive {
                            let cur_limit = adaptive.current_limit();
                            if self
                                .in_flight
                                .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                                    (cur < cur_limit).then_some(cur + 1)
                                })
                                .is_err()
                            {
                                return Err(RejectReason::Adaptive);
                            }
                        } else {
                            self.in_flight.fetch_add(1, Ordering::AcqRel);
                        }
                        Ok(BulkheadPermit {
                            bulkhead: self.clone(),
                            _sem_permit: Some(sem_permit),
                            started: self.adaptive.as_ref().map(|_| Instant::now()),
                        })
                    }
                    _ => Err(RejectReason::Saturated),
                }
            }
        }
    }
}

/// Process-wide memory budget bounding total concurrently buffered HTTP bodies
/// so many slow uploads/downloads cannot exhaust gateway RAM.
pub struct MemoryBudget {
    max_bytes: usize,
    used: AtomicUsize,
    gauge: Option<IntGauge>,
}

/// RAII reservation against a [`MemoryBudget`].
pub struct MemoryPermit {
    budget: Arc<MemoryBudget>,
    reserved: usize,
}

impl MemoryPermit {
    /// Adjust reservation down to the exact observed body size (releases any
    /// over-reserved bytes immediately).
    pub fn shrink_to(&mut self, actual: usize) {
        if actual < self.reserved {
            let diff = self.reserved - actual;
            self.reserved = actual;
            let remaining = self.budget.used.fetch_sub(diff, Ordering::AcqRel) - diff;
            if let Some(g) = &self.budget.gauge {
                g.set(remaining as i64);
            }
        }
    }

    pub fn reserved(&self) -> usize {
        self.reserved
    }

    /// Incrementally reserve `extra` additional bytes against the same budget.
    /// Returns `false` (leaving `self.reserved` unchanged) if the budget would
    /// be exceeded.
    pub fn try_grow(&mut self, extra: usize) -> bool {
        if extra == 0 || self.budget.max_bytes == 0 {
            return true;
        }
        let max = self.budget.max_bytes;
        let Ok(prev) = self
            .budget
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_add(extra).filter(|&next| next <= max)
            })
        else {
            return false;
        };
        self.reserved += extra;
        if let Some(g) = &self.budget.gauge {
            g.set((prev + extra) as i64);
        }
        true
    }
}

impl Drop for MemoryPermit {
    fn drop(&mut self) {
        if self.reserved > 0 {
            let remaining = self
                .budget
                .used
                .fetch_sub(self.reserved, Ordering::AcqRel)
                - self.reserved;
            if let Some(g) = &self.budget.gauge {
                g.set(remaining as i64);
            }
        }
    }
}

impl MemoryBudget {
    pub fn new(max_bytes: usize, gauge: Option<IntGauge>) -> Arc<Self> {
        Arc::new(Self {
            max_bytes,
            used: AtomicUsize::new(0),
            gauge,
        })
    }

    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[inline]
    pub fn used_bytes(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// Reserve `bytes` against the global budget. Always succeeds when
    /// `max_bytes == 0` (unlimited) or `bytes == 0`.
    pub fn try_reserve(self: &Arc<Self>, bytes: usize) -> Option<MemoryPermit> {
        if self.max_bytes == 0 || bytes == 0 {
            return Some(MemoryPermit {
                budget: self.clone(),
                reserved: 0,
            });
        }
        let max = self.max_bytes;
        let updated = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_add(bytes).filter(|&next| next <= max)
            })
            .ok()?;
        if let Some(g) = &self.gauge {
            g.set((updated + bytes) as i64);
        }
        Some(MemoryPermit {
            budget: self.clone(),
            reserved: bytes,
        })
    }
}

/// Process-wide file descriptor admission guard across L7 (HTTP) and L4 (TCP)
/// listeners so connection floods shed gracefully *before* hitting `EMFILE`
/// accept-loop storms.
pub struct FdBudget {
    max_fds: usize,
    used: AtomicUsize,
    used_gauge: Option<IntGauge>,
}

/// RAII permit holding `cost` file descriptor slots (e.g. 1 for an accepted
/// HTTP client socket, 2 for a proxied TCP session holding client + upstream).
pub struct FdPermit {
    budget: Arc<FdBudget>,
    cost: usize,
}

impl Drop for FdPermit {
    fn drop(&mut self) {
        if self.cost > 0 {
            let prev = self.budget.used.fetch_sub(self.cost, Ordering::AcqRel);
            if let Some(g) = &self.budget.used_gauge {
                g.set(prev.saturating_sub(self.cost) as i64);
            }
        }
    }
}

/// Detect the effective soft `RLIMIT_NOFILE` minus headroom for logs, admin,
/// DNS, and accept sockets. Returns `0` when the limit is unbounded or cannot
/// be queried.
fn detect_nofile_budget() -> usize {
    #[cfg(unix)]
    {
        let mut rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `rlim` is a valid mutable pointer to `libc::rlimit`.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0 {
            if rlim.rlim_cur == libc::RLIM_INFINITY {
                return 0;
            }
            let soft = usize::try_from(rlim.rlim_cur).unwrap_or(usize::MAX);
            // Reserve 10% (capped at 256 FDs) for listeners, files, admin, DNS.
            let reserve = (soft / 10).clamp(32, 256);
            return soft.saturating_sub(reserve).max(16);
        }
    }
    0
}

impl FdBudget {
    /// Create a process-wide FD budget. When `configured_max == 0`, auto-detect
    /// from `RLIMIT_NOFILE` (minus headroom).
    pub fn new(
        configured_max: usize,
        used_gauge: Option<IntGauge>,
        limit_gauge: Option<IntGauge>,
    ) -> Arc<Self> {
        let max_fds = if configured_max > 0 {
            configured_max
        } else {
            detect_nofile_budget()
        };
        if let Some(g) = &limit_gauge {
            g.set(max_fds as i64);
        }
        Arc::new(Self {
            max_fds,
            used: AtomicUsize::new(0),
            used_gauge,
        })
    }

    #[inline]
    pub fn max_fds(&self) -> usize {
        self.max_fds
    }

    #[inline]
    pub fn used_fds(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    /// Try to reserve `cost` FDs without blocking. Always succeeds if the
    /// budget is unbounded (`max_fds == 0`) or `cost == 0`.
    pub fn try_acquire(self: &Arc<Self>, cost: usize) -> Option<FdPermit> {
        if self.max_fds == 0 || cost == 0 {
            return Some(FdPermit {
                budget: self.clone(),
                cost: 0,
            });
        }
        let max = self.max_fds;
        let prev = self
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_add(cost).filter(|&next| next <= max)
            })
            .ok()?;
        if let Some(g) = &self.used_gauge {
            g.set((prev + cost) as i64);
        }
        Some(FdPermit {
            budget: self.clone(),
            cost,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn immediate_bulkhead_enforces_cap_and_releases_on_drop() {
        let bh = Bulkhead::new(2, Duration::ZERO, 2, false, 1);
        let p1 = bh.try_acquire().unwrap();
        let p2 = bh.try_acquire().unwrap();
        assert_eq!(bh.in_flight(), 2);
        assert_eq!(bh.try_acquire().err(), Some(RejectReason::Saturated));
        drop(p1);
        assert_eq!(bh.in_flight(), 1);
        let p3 = bh.try_acquire().unwrap();
        assert_eq!(bh.in_flight(), 2);
        drop((p2, p3));
        assert_eq!(bh.in_flight(), 0);
    }

    #[tokio::test]
    async fn queued_bulkhead_waits_then_succeeds_or_times_out() {
        let bh = Bulkhead::new(1, Duration::from_millis(80), 1, false, 1);
        let p1 = bh.acquire().await.unwrap();

        // Waiting caller times out when permit stays held.
        let err = bh.acquire().await.err();
        assert_eq!(err, Some(RejectReason::Saturated));

        // Release in background after 25 ms: waiting caller succeeds.
        let bh2 = bh.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            drop(p1);
        });
        let p2 = bh2.acquire().await.expect("must acquire once freed");
        assert_eq!(bh2.in_flight(), 1);
        drop(p2);
        assert_eq!(bh2.in_flight(), 0);
    }

    #[test]
    fn adaptive_limiter_shrinks_on_latency_spike_and_recovers() {
        let bh = Bulkhead::new(20, Duration::ZERO, 1, true, 4);
        let adaptive = bh.adaptive.as_ref().unwrap();
        let initial = adaptive.current_limit();
        // Establish 2 ms baseline RTT.
        for _ in 0..5 {
            adaptive.on_sample(Duration::from_millis(2), initial);
        }
        let steady = adaptive.current_limit();
        assert!(steady >= initial);

        // Inject 40 ms queueing spike -> limit must drop sharply toward floor.
        for _ in 0..6 {
            adaptive.on_sample(Duration::from_millis(40), steady);
        }
        let throttled = adaptive.current_limit();
        assert!(
            throttled < steady,
            "expected adaptive limit to shrink on latency spike: steady={steady}, throttled={throttled}"
        );
        assert!(throttled >= 4);

        // Latency returns to 2 ms -> limit recovers upward.
        for _ in 0..10 {
            adaptive.on_sample(Duration::from_millis(2), throttled);
        }
        assert!(adaptive.current_limit() > throttled);
    }

    #[test]
    fn memory_budget_enforces_cap_and_shrinks() {
        let budget = MemoryBudget::new(1024, None);
        let mut p1 = budget.try_reserve(800).unwrap();
        assert!(budget.try_reserve(300).is_none());
        p1.shrink_to(200);
        assert_eq!(budget.used_bytes(), 200);
        let p2 = budget.try_reserve(800).unwrap();
        assert_eq!(budget.used_bytes(), 1000);
        drop((p1, p2));
        assert_eq!(budget.used_bytes(), 0);
    }

    #[test]
    fn fd_budget_enforces_cap_and_releases_on_drop() {
        let fds = FdBudget::new(5, None, None);
        assert_eq!(fds.max_fds(), 5);
        let p1 = fds.try_acquire(2).unwrap();
        let p2 = fds.try_acquire(2).unwrap();
        assert_eq!(fds.used_fds(), 4);
        assert!(fds.try_acquire(2).is_none());
        let p3 = fds.try_acquire(1).unwrap();
        assert_eq!(fds.used_fds(), 5);
        drop(p1);
        assert_eq!(fds.used_fds(), 3);
        let p4 = fds.try_acquire(2).unwrap();
        drop((p2, p3, p4));
        assert_eq!(fds.used_fds(), 0);
    }
}
