//! Temporarily blocks client addresses that keep failing authentication.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use fleet_core::security::ipset::client_key;

use crate::config::AuthLockout;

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
}
