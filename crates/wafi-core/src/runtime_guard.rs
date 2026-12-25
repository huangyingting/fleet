//! Process memory (RSS) watermark guard.
//!
//! Reads `/proc/self/statm` on a background ticker (zero hot-path syscall cost)
//! and maintains an atomic pressure level (`Normal` / `Soft` / `Hard`):
//! - **Soft watermark (`edge.rss_soft_limit_bytes`)**: triggers response-cache
//!   eviction across sites to reclaim memory before hitting the hard limit.
//! - **Hard watermark (`edge.rss_hard_limit_bytes`)**: sheds non-exempt
//!   incoming HTTP requests (`503` + `Retry-After: 5`) and new L4 TCP
//!   connections before the kernel OOM killer terminates the gateway.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Instant;

use serde::Serialize;
use wafi_common::metrics::{IntCounter, IntGauge};

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RssPressure {
    Normal = 0,
    Soft = 1,
    Hard = 2,
}

impl RssPressure {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Soft,
            2 => Self::Hard,
            _ => Self::Normal,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RssSnapshot {
    pub rss_bytes: u64,
    pub soft_limit_bytes: u64,
    pub hard_limit_bytes: u64,
    pub pressure: RssPressure,
    pub evictions: u64,
    pub shed: u64,
}

pub struct RssGuard {
    soft_limit_bytes: u64,
    hard_limit_bytes: u64,
    rss_bytes: AtomicU64,
    pressure: AtomicU8,
    evictions: AtomicU64,
    shed: AtomicU64,
    /// Optional override for deterministic tests (`0` = read `/proc/self/statm`).
    override_rss_bytes: AtomicU64,
    epoch: Instant,
    last_eviction_ms: AtomicU64,
    rss_gauge: Option<IntGauge>,
    pressure_gauge: Option<IntGauge>,
    evictions_counter: Option<IntCounter>,
    shed_counter: Option<IntCounter>,
}

impl RssGuard {
    pub fn new(
        soft_limit_bytes: u64,
        hard_limit_bytes: u64,
        rss_gauge: Option<IntGauge>,
        pressure_gauge: Option<IntGauge>,
        evictions_counter: Option<IntCounter>,
        shed_counter: Option<IntCounter>,
    ) -> Arc<Self> {
        let guard = Arc::new(Self {
            soft_limit_bytes,
            hard_limit_bytes,
            rss_bytes: AtomicU64::new(0),
            pressure: AtomicU8::new(RssPressure::Normal as u8),
            evictions: AtomicU64::new(0),
            shed: AtomicU64::new(0),
            override_rss_bytes: AtomicU64::new(0),
            epoch: Instant::now(),
            last_eviction_ms: AtomicU64::new(0),
            rss_gauge,
            pressure_gauge,
            evictions_counter,
            shed_counter,
        });
        let _ = guard.sample();
        guard
    }

    /// Hot-path check (single relaxed atomic load). Returns `true` when the
    /// process RSS has reached or exceeded `rss_hard_limit_bytes`.
    #[inline]
    pub fn is_overloaded(&self) -> bool {
        self.hard_limit_bytes > 0
            && self.pressure.load(Ordering::Relaxed) >= RssPressure::Hard as u8
    }

    #[inline]
    pub fn pressure(&self) -> RssPressure {
        RssPressure::from_u8(self.pressure.load(Ordering::Relaxed))
    }

    #[inline]
    pub fn rss_bytes(&self) -> u64 {
        self.rss_bytes.load(Ordering::Relaxed)
    }

    /// Sample current RSS, compute pressure level with 10% downward hysteresis,
    /// and update gauges. On transient `/proc` read failure (e.g. `EMFILE`),
    /// retains the last observed RSS and pressure level instead of clearing
    /// overload protection.
    pub fn sample(&self) -> (u64, RssPressure) {
        let override_val = self.override_rss_bytes.load(Ordering::Relaxed);
        let rss = if override_val > 0 {
            override_val
        } else {
            match read_process_rss_bytes() {
                Some(bytes) => bytes,
                None => {
                    return (
                        self.rss_bytes.load(Ordering::Relaxed),
                        self.pressure(),
                    );
                }
            }
        };
        let prev = self.pressure();
        let hard_recover = self.hard_limit_bytes.saturating_mul(9) / 10;
        let soft_recover = self.soft_limit_bytes.saturating_mul(9) / 10;
        let level = if self.hard_limit_bytes > 0
            && (rss >= self.hard_limit_bytes
                || (prev == RssPressure::Hard && rss >= hard_recover))
        {
            RssPressure::Hard
        } else if self.soft_limit_bytes > 0
            && (rss >= self.soft_limit_bytes
                || (prev >= RssPressure::Soft && rss >= soft_recover))
        {
            RssPressure::Soft
        } else {
            RssPressure::Normal
        };
        self.rss_bytes.store(rss, Ordering::Relaxed);
        self.pressure.store(level as u8, Ordering::Relaxed);
        if let Some(g) = &self.rss_gauge {
            g.set(rss as i64);
        }
        if let Some(g) = &self.pressure_gauge {
            g.set(level as i64);
        }
        (rss, level)
    }

    /// Returns `true` if a soft-watermark cache eviction pass should run now
    /// (rate-limited to at most once every `min_interval_ms` so steady pressure
    /// does not spin-purge empty caches).
    pub fn should_evict(&self, min_interval_ms: u64) -> bool {
        if self.pressure() < RssPressure::Soft {
            return false;
        }
        let now = self.epoch.elapsed().as_millis() as u64;
        let prev = self.last_eviction_ms.load(Ordering::Relaxed);
        if prev != 0 && now.saturating_sub(prev) < min_interval_ms {
            return false;
        }
        self.last_eviction_ms
            .compare_exchange(prev, now.max(1), Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    }

    pub fn record_eviction(&self) {
        self.evictions.fetch_add(1, Ordering::Relaxed);
        if let Some(c) = &self.evictions_counter {
            c.inc();
        }
    }

    pub fn record_shed(&self) {
        self.shed.fetch_add(1, Ordering::Relaxed);
        if let Some(c) = &self.shed_counter {
            c.inc();
        }
    }

    /// Override observed RSS bytes (`0` restores `/proc/self/statm` reading)
    /// and immediately re-evaluate watermarks. Intended for testing and chaos
    /// drills.
    pub fn set_test_override_rss_bytes(&self, bytes: u64) -> RssPressure {
        self.override_rss_bytes.store(bytes, Ordering::Relaxed);
        self.sample().1
    }

    pub fn snapshot(&self) -> RssSnapshot {
        RssSnapshot {
            rss_bytes: self.rss_bytes(),
            soft_limit_bytes: self.soft_limit_bytes,
            hard_limit_bytes: self.hard_limit_bytes,
            pressure: self.pressure(),
            evictions: self.evictions.load(Ordering::Relaxed),
            shed: self.shed.load(Ordering::Relaxed),
        }
    }
}

/// Read resident set size in bytes from Linux `/proc/self/statm`.
#[cfg(target_os = "linux")]
pub fn read_process_rss_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/statm").ok()?;
    let resident_pages: u64 = text.split_whitespace().nth(1)?.parse().ok()?;
    // SAFETY: sysconf(_SC_PAGESIZE) is a standard POSIX query with no preconditions.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return None;
    }
    Some(resident_pages.saturating_mul(page_size as u64))
}

#[cfg(not(target_os = "linux"))]
pub fn read_process_rss_bytes() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watermarks_transition_normal_soft_hard_and_recover() {
        let guard = RssGuard::new(100, 200, None, None, None, None);
        assert_eq!(guard.set_test_override_rss_bytes(50), RssPressure::Normal);
        assert!(!guard.is_overloaded());
        assert!(!guard.should_evict(5_000));

        assert_eq!(guard.set_test_override_rss_bytes(120), RssPressure::Soft);
        assert!(!guard.is_overloaded());
        assert!(guard.should_evict(5_000));
        // Second call within cooldown is suppressed.
        assert!(!guard.should_evict(5_000));

        assert_eq!(guard.set_test_override_rss_bytes(250), RssPressure::Hard);
        assert!(guard.is_overloaded());
        guard.record_shed();
        assert_eq!(guard.snapshot().shed, 1);

        // Recovery clears overload immediately once below hysteresis band.
        assert_eq!(guard.set_test_override_rss_bytes(40), RssPressure::Normal);
        assert!(!guard.is_overloaded());
    }

    #[test]
    fn rss_pressure_hysteresis_prevents_oscillation() {
        let guard = RssGuard::new(1000, 2000, None, None, None, None);
        assert_eq!(guard.set_test_override_rss_bytes(2000), RssPressure::Hard);
        // 1900 is within the 10% downward hysteresis band (1800..2000) -> stays Hard.
        assert_eq!(guard.set_test_override_rss_bytes(1900), RssPressure::Hard);
        // Dropping below 90% of hard (1800) steps down to Soft.
        assert_eq!(guard.set_test_override_rss_bytes(1750), RssPressure::Soft);
        // 950 is within the 10% downward hysteresis band of soft (900..1000) -> stays Soft.
        assert_eq!(guard.set_test_override_rss_bytes(950), RssPressure::Soft);
        // Dropping below 90% of soft (900) recovers to Normal.
        assert_eq!(guard.set_test_override_rss_bytes(850), RssPressure::Normal);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reads_nonzero_linux_proc_statm_rss() {
        let rss = read_process_rss_bytes().expect("/proc/self/statm readable on Linux");
        assert!(rss > 0);
    }
}
