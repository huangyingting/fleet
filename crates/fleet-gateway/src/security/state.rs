//! Security state: rate-limit counters (fixed windows) and address bans.
//! Bans survive restarts through a JSON file.

use super::ipset::client_key;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use dashmap::DashMap;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ban {
    pub ip: IpAddr,
    /// Unix seconds.
    pub until: u64,
    pub created: u64,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    /// Requests counted in the current window, including this one.
    pub count: u64,
    /// Seconds until the window resets.
    pub retry_after: u64,
}

struct Window {
    end: u64,
    count: u64,
}

pub struct State {
    counters: DashMap<String, Window>,
    bans: DashMap<IpAddr, Ban>,
    bans_file: Option<PathBuf>,
    dirty: AtomicBool,
    /// Handed over to a successor process: it owns the state file now.
    retired: AtomicBool,
    /// Redis, when several instances share counters and bans.
    pub shared: Option<std::sync::Arc<super::shared::Shared>>,
}

pub fn now() -> u64 {
    fleet_common::util::unix_now() as u64
}

impl State {
    pub fn new(bans_file: Option<PathBuf>) -> Self {
        Self::with_shared(bans_file, None)
    }

    pub fn with_shared(
        bans_file: Option<PathBuf>,
        shared: Option<std::sync::Arc<super::shared::Shared>>,
    ) -> Self {
        let bans = DashMap::new();
        if let Some(path) = &bans_file {
            match std::fs::read(path) {
                Ok(raw) => match serde_json::from_slice::<Vec<Ban>>(&raw) {
                    Ok(list) => {
                        let now = now();
                        for ban in list.into_iter().filter(|b| b.until > now) {
                            bans.insert(ban.ip, ban);
                        }
                        tracing::info!(bans = bans.len(), "restored address bans");
                    }
                    Err(e) => tracing::warn!(error = %e, "ignoring a corrupt bans file"),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!(error = %e, "could not read the bans file"),
            }
        }
        Self {
            counters: DashMap::new(),
            bans,
            bans_file,
            dirty: AtomicBool::new(false),
            retired: AtomicBool::new(false),
            shared,
        }
    }

    /// Count one event for `key` in a fixed window of `window_secs`.
    pub async fn hit(&self, key: &str, window_secs: u64) -> Hit {
        let now = now();
        if let Some(shared) = &self.shared {
            let window_secs = window_secs.max(1);
            let window = now / window_secs;
            if let Some(count) =
                super::shared::attempt(shared, "count", shared.hit(key, window, window_secs)).await
            {
                return Hit {
                    count,
                    retry_after: ((window + 1) * window_secs).saturating_sub(now).max(1),
                };
            }
        }
        self.hit_at(key, window_secs, now)
    }

    fn hit_at(&self, key: &str, window_secs: u64, now: u64) -> Hit {
        let window_secs = window_secs.max(1);
        let mut entry = self
            .counters
            .entry(key.to_string())
            .or_insert(Window { end: 0, count: 0 });
        if now >= entry.end {
            entry.end = (now / window_secs + 1) * window_secs;
            entry.count = 0;
        }
        entry.count += 1;
        Hit {
            count: entry.count,
            retry_after: entry.end.saturating_sub(now).max(1),
        }
    }

    pub fn banned(&self, ip: IpAddr) -> Option<Ban> {
        let ip = client_key(ip);
        let ban = self.bans.get(&ip)?;
        (ban.until > now()).then(|| ban.clone())
    }

    /// Ban a client: the ban records the address, and covers its /64 for
    /// IPv6.
    pub async fn ban(&self, ip: IpAddr, secs: u64, reason: &str) -> Ban {
        let ip = ip.to_canonical();
        let now = now();
        let ban = Ban {
            ip,
            until: now + secs,
            created: now,
            reason: reason.chars().take(200).collect(),
        };
        self.bans.insert(client_key(ip), ban.clone());
        self.dirty.store(true, Ordering::Relaxed);
        if let Some(shared) = &self.shared {
            super::shared::attempt(shared, "ban", shared.ban(&ban)).await;
        }
        ban
    }

    pub async fn unban(&self, ip: IpAddr) -> bool {
        let ip = client_key(ip);
        let mut removed = self.bans.remove(&ip).is_some();
        if let Some(shared) = &self.shared {
            // Another instance may hold the ban even if this one does not.
            removed |= super::shared::attempt(shared, "unban", shared.unban(ip))
                .await
                .is_some();
        }
        if removed {
            self.dirty.store(true, Ordering::Relaxed);
        }
        removed
    }

    /// Apply a ban change announced by another instance.
    pub fn apply(&self, message: super::shared::BanMessage) {
        match message {
            super::shared::BanMessage::Ban { ban } => {
                self.bans.insert(client_key(ban.ip), ban);
            }
            super::shared::BanMessage::Unban { ip } => {
                self.bans.remove(&client_key(ip));
            }
        }
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// Adopt the shared ban list.
    pub fn replace(&self, bans: Vec<Ban>) {
        let keep: std::collections::HashSet<IpAddr> =
            bans.iter().map(|b| client_key(b.ip)).collect();
        self.bans.retain(|ip, _| keep.contains(ip));
        for ban in bans {
            self.bans.insert(client_key(ban.ip), ban);
        }
        self.dirty.store(true, Ordering::Relaxed);
    }

    pub fn bans(&self) -> Vec<Ban> {
        let now = now();
        let mut list: Vec<Ban> = self
            .bans
            .iter()
            .map(|b| b.clone())
            .filter(|b| b.until > now)
            .collect();
        list.sort_by_key(|b| b.created);
        list
    }

    /// Drop expired windows and bans.
    pub fn sweep(&self) {
        let now = now();
        self.counters.retain(|_, w| w.end > now);
        let before = self.bans.len();
        self.bans.retain(|_, b| b.until > now);
        if self.bans.len() != before {
            self.dirty.store(true, Ordering::Relaxed);
        }
    }

    /// Write the bans file if bans changed.
    /// Stop writing the state file (a successor process has taken over).
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Relaxed);
    }

    pub async fn persist(&self) {
        let Some(path) = self.bans_file.clone() else {
            return;
        };
        if self.retired.load(Ordering::Relaxed) {
            return;
        }
        if !self.dirty.swap(false, Ordering::Relaxed) {
            return;
        }
        let Ok(bytes) = serde_json::to_vec_pretty(&self.bans()) else {
            return;
        };
        let written = tokio::task::spawn_blocking(move || {
            fleet_common::util::atomic_write(&path, &bytes, 0o640)
        })
        .await;
        if !matches!(written, Ok(Ok(()))) {
            self.dirty.store(true, Ordering::Relaxed);
            tracing::warn!("could not persist address bans");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_windows() {
        let state = State::new(None);
        assert_eq!(
            state.hit_at("k", 60, 120),
            Hit {
                count: 1,
                retry_after: 60
            }
        );
        assert_eq!(
            state.hit_at("k", 60, 150),
            Hit {
                count: 2,
                retry_after: 30
            }
        );
        assert_eq!(state.hit_at("other", 60, 150).count, 1);
        assert_eq!(
            state.hit_at("k", 60, 180),
            Hit {
                count: 1,
                retry_after: 60
            }
        );
    }

    #[tokio::test]
    async fn bans_expire_and_persist() {
        let dir = std::env::temp_dir().join(format!("fleet-state-{}", fastrand::u64(..)));
        let file = dir.join("bans.json");
        let state = State::new(Some(file.clone()));
        let ip: IpAddr = "198.51.100.4".parse().unwrap();
        state.ban(ip, 600, "manual").await;
        state.ban("2001:db8::1".parse().unwrap(), 600, "x").await;
        assert_eq!(
            state
                .banned("::ffff:198.51.100.4".parse().unwrap())
                .unwrap()
                .reason,
            "manual"
        );
        state.persist().await;

        let restored = State::new(Some(file.clone()));
        assert_eq!(restored.bans().len(), 2);
        assert!(restored.unban(ip).await);
        assert!(restored.banned(ip).is_none());
        restored.persist().await;
        assert_eq!(State::new(Some(file)).bans().len(), 1);

        state.ban(ip, 0, "expired").await;
        assert!(state.banned(ip).is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
