//! API keys. Only SHA-256 hashes of keys are stored; the plaintext is shown
//! once at creation. The gateway reloads the file when it changes.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::Context;
use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const KEY_PREFIX: &str = "sk-wafi-";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KeyEntry {
    /// Public identifier used in logs and metrics.
    pub id: String,
    pub name: String,
    /// Hex SHA-256 of the full secret.
    pub hash: String,
    pub enabled: bool,
    /// Allowed models; `None` permits every model.
    #[serde(default)]
    pub models: Option<Vec<String>>,
    /// Requests per minute.
    pub rpm: u32,
    /// Tokens (prompt + completion) per minute.
    pub tpm: u64,
    pub max_concurrency: u32,
    pub created_at: f64,
}

impl KeyEntry {
    pub fn allows_model(&self, model: &str) -> bool {
        self.models
            .as_ref()
            .is_none_or(|m| m.iter().any(|x| x == model))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KeyFile {
    pub keys: Vec<KeyEntry>,
}

impl KeyFile {
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read(path) {
            Ok(raw) => {
                serde_json::from_slice(&raw).with_context(|| format!("parsing {}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn write(&self, path: &Path) -> anyhow::Result<()> {
        let body = serde_json::to_vec_pretty(self)?;
        wafi_common::util::atomic_write(path, &body, 0o640)
    }
}

pub fn hash_secret(secret: &str) -> String {
    wafi_common::hex::encode(Sha256::digest(secret.as_bytes()))
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("OS randomness unavailable");
    wafi_common::hex::encode(buf)
}

/// Create a key entry and return it with its plaintext secret.
pub fn new_key(
    name: &str,
    rpm: u32,
    tpm: u64,
    max_concurrency: u32,
    models: Option<Vec<String>>,
) -> (KeyEntry, String) {
    let secret = format!("{KEY_PREFIX}{}", random_hex(24));
    let entry = KeyEntry {
        id: format!("k_{}", random_hex(4)),
        name: name.to_string(),
        hash: hash_secret(&secret),
        enabled: true,
        models,
        rpm,
        tpm,
        max_concurrency,
        created_at: wafi_common::util::unix_now(),
    };
    (entry, secret)
}

/// Lock-free lookup of enabled keys by hash, reloaded from disk.
pub struct KeyStore {
    path: PathBuf,
    by_hash: ArcSwap<HashMap<String, Arc<KeyEntry>>>,
    loaded_mtime: std::sync::Mutex<Option<SystemTime>>,
}

impl KeyStore {
    pub fn open(path: PathBuf) -> anyhow::Result<Arc<Self>> {
        let store = Arc::new(Self {
            path,
            by_hash: ArcSwap::from_pointee(HashMap::new()),
            loaded_mtime: std::sync::Mutex::new(None),
        });
        store.reload()?;
        Ok(store)
    }

    pub fn from_entries(entries: Vec<KeyEntry>) -> Arc<Self> {
        let store = Arc::new(Self {
            path: PathBuf::new(),
            by_hash: ArcSwap::from_pointee(HashMap::new()),
            loaded_mtime: std::sync::Mutex::new(None),
        });
        store.install(entries);
        store
    }

    fn install(&self, entries: Vec<KeyEntry>) -> usize {
        let map: HashMap<_, _> = entries
            .into_iter()
            .filter(|k| k.enabled)
            .map(|k| (k.hash.clone(), Arc::new(k)))
            .collect();
        let count = map.len();
        self.by_hash.store(Arc::new(map));
        count
    }

    pub fn reload(&self) -> anyhow::Result<()> {
        let mtime = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        let file = KeyFile::read(&self.path)?;
        let count = self.install(file.keys);
        *self.loaded_mtime.lock().unwrap() = mtime;
        tracing::info!(path = %self.path.display(), enabled = count, "API keys loaded");
        Ok(())
    }

    /// Reload when the file's modification time changed. A malformed file
    /// keeps the previous keys in service.
    pub fn reload_if_changed(&self) {
        let mtime = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        if mtime != *self.loaded_mtime.lock().unwrap()
            && let Err(e) = self.reload()
        {
            tracing::error!(error = %e, "keeping previous API keys");
        }
    }

    /// Look up a presented secret. Hash-map lookup on the digest does not
    /// reveal anything useful about stored secrets through timing.
    pub fn authenticate(&self, secret: &str) -> Option<Arc<KeyEntry>> {
        if !secret.starts_with(KEY_PREFIX) {
            return None;
        }
        self.by_hash.load().get(&hash_secret(secret)).cloned()
    }

    pub fn spawn_watcher(self: &Arc<Self>) {
        let store = self.clone();
        tokio::spawn(async move {
            // A stat call; new and revoked keys apply within half a second.
            let mut tick = tokio::time::interval(std::time::Duration::from_millis(500));
            loop {
                tick.tick().await;
                store.reload_if_changed();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticates_only_enabled_keys() {
        let (mut a, secret_a) = new_key("a", 60, 1000, 4, None);
        let (b, secret_b) = new_key("b", 60, 1000, 4, Some(vec!["m1".into()]));
        a.enabled = false;
        let store = KeyStore::from_entries(vec![a, b]);
        assert!(store.authenticate(&secret_a).is_none());
        let found = store.authenticate(&secret_b).unwrap();
        assert!(found.allows_model("m1"));
        assert!(!found.allows_model("m2"));
        assert!(store.authenticate("sk-wafi-wrong").is_none());
        assert!(store.authenticate("other").is_none());
    }

    #[test]
    fn reloads_changed_file() {
        let dir = std::env::temp_dir().join(format!("wafi-keys-{}", std::process::id()));
        let path = dir.join("keys.json");
        let (entry, secret) = new_key("a", 60, 1000, 4, None);
        KeyFile {
            keys: vec![entry.clone()],
        }
        .write(&path)
        .unwrap();
        let store = KeyStore::open(path.clone()).unwrap();
        assert!(store.authenticate(&secret).is_some());
        let mut revoked = entry;
        revoked.enabled = false;
        std::thread::sleep(std::time::Duration::from_millis(20));
        KeyFile {
            keys: vec![revoked],
        }
        .write(&path)
        .unwrap();
        store.reload_if_changed();
        assert!(store.authenticate(&secret).is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
