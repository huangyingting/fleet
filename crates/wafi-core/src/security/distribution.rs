//! Policy distribution: versions of the security policy, published to every
//! instance — or to `canary` instances first, then promoted — and rolled
//! back. With `[security.redis]` versions live in Redis and instances
//! apply them as they are announced (and check every 30 seconds); without,
//! this instance keeps its own history in the state directory.
//!
//! Applying a version validates it, writes it over the policy file
//! atomically and reloads; an instance that cannot apply one keeps its
//! policy and reports the error (`GET /admin/v1/security/policy/status`).

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};

use super::shared::{Message, Shared};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Every instance.
    #[default]
    All,
    /// Instances with `security.policy_channel = "canary"` only.
    Canary,
}

/// A published version.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Version {
    pub version: u64,
    /// Unix seconds.
    pub at: u64,
    pub author: String,
    #[serde(default)]
    pub comment: String,
    pub stage: Stage,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// Which version each stage points at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pointers {
    pub all: Option<u64>,
    pub canary: Option<u64>,
}

/// What an instance last did with versions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeStatus {
    pub node: String,
    pub channel: Stage,
    pub version: Option<u64>,
    pub at: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

enum Store {
    Local(PathBuf),
    Redis(Arc<Shared>),
}

pub struct Distribution {
    store: Store,
    /// Versions this instance applies: all, or canary first.
    pub channel: Stage,
    pub node: String,
    /// The policy file versions are written to.
    pub policy_file: PathBuf,
    /// The last version applied here (or tried).
    pub applied: std::sync::Mutex<Option<NodeStatus>>,
}

fn sha256(text: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(text.as_bytes()))
}

fn now() -> u64 {
    super::state::now()
}

/// This instance's name: the host, and a random part (several instances
/// may share a host).
pub fn node_name() -> String {
    let host = std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "wafi".into());
    format!("{host}-{:06x}", fastrand::u32(..0x1000000))
}

impl Distribution {
    pub fn new(
        policy_file: PathBuf,
        state_dir: Option<&std::path::Path>,
        shared: Option<Arc<Shared>>,
        channel: Stage,
    ) -> Option<Self> {
        let store = match (shared, state_dir) {
            (Some(shared), _) => Store::Redis(shared),
            (None, Some(dir)) => Store::Local(dir.join("policy-versions")),
            (None, None) => return None,
        };
        Some(Self {
            store,
            channel,
            node: node_name(),
            policy_file,
            applied: std::sync::Mutex::new(None),
        })
    }

    /// Whether this instance applies versions published to `stage`.
    pub fn takes(&self, stage: Stage) -> bool {
        stage == Stage::All || self.channel == Stage::Canary
    }

    /// The version this instance should run, by its channel.
    pub fn wanted(&self, pointers: &Pointers) -> Option<u64> {
        match self.channel {
            Stage::Canary => pointers.canary.or(pointers.all),
            Stage::All => pointers.all,
        }
    }

    async fn redis(&self, shared: &Shared) -> anyhow::Result<redis::aio::ConnectionManager> {
        shared.conn().await
    }

    pub async fn pointers(&self) -> anyhow::Result<Pointers> {
        match &self.store {
            Store::Local(dir) => Ok(std::fs::read(dir.join("pointers.json"))
                .ok()
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .unwrap_or_default()),
            Store::Redis(shared) => {
                let mut conn = self.redis(shared).await?;
                let raw: Option<String> = conn.get(shared.key_for("policy:pointers")).await?;
                Ok(raw
                    .and_then(|r| serde_json::from_str(&r).ok())
                    .unwrap_or_default())
            }
        }
    }

    async fn set_pointers(&self, pointers: &Pointers) -> anyhow::Result<()> {
        let raw = serde_json::to_string(pointers)?;
        match &self.store {
            Store::Local(dir) => {
                std::fs::create_dir_all(dir)?;
                wafi_common::util::atomic_write(&dir.join("pointers.json"), raw.as_bytes(), 0o640)
            }
            Store::Redis(shared) => {
                let mut conn = self.redis(shared).await?;
                let _: () = conn.set(shared.key_for("policy:pointers"), raw).await?;
                Ok(())
            }
        }
    }

    /// A version, with its text.
    pub async fn get(&self, version: u64) -> anyhow::Result<Option<Version>> {
        match &self.store {
            Store::Local(dir) => Ok(std::fs::read(dir.join(format!("{version}.json")))
                .ok()
                .and_then(|raw| serde_json::from_slice(&raw).ok())),
            Store::Redis(shared) => {
                let mut conn = self.redis(shared).await?;
                let raw: Option<String> = conn
                    .hget(shared.key_for("policy:versions"), version)
                    .await?;
                Ok(raw.and_then(|r| serde_json::from_str(&r).ok()))
            }
        }
    }

    /// Every version, newest first, without their texts.
    pub async fn versions(&self) -> anyhow::Result<Vec<Version>> {
        let mut all: Vec<Version> = match &self.store {
            Store::Local(dir) => std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|n| n.ends_with(".json") && n != "pointers.json")
                })
                .filter_map(|e| std::fs::read(e.path()).ok())
                .filter_map(|raw| serde_json::from_slice(&raw).ok())
                .collect(),
            Store::Redis(shared) => {
                let mut conn = self.redis(shared).await?;
                let raw: std::collections::HashMap<String, String> =
                    conn.hgetall(shared.key_for("policy:versions")).await?;
                raw.values()
                    .filter_map(|r| serde_json::from_str(r).ok())
                    .collect()
            }
        };
        for v in &mut all {
            v.text = None;
        }
        all.sort_by_key(|v| std::cmp::Reverse(v.version));
        Ok(all)
    }

    async fn next_version(&self) -> anyhow::Result<u64> {
        match &self.store {
            Store::Local(_) => Ok(self.versions().await?.first().map_or(1, |v| v.version + 1)),
            Store::Redis(shared) => {
                let mut conn = self.redis(shared).await?;
                Ok(conn.incr(shared.key_for("policy:seq"), 1).await?)
            }
        }
    }

    async fn store(&self, version: &Version) -> anyhow::Result<()> {
        let raw = serde_json::to_string(version)?;
        match &self.store {
            Store::Local(dir) => {
                std::fs::create_dir_all(dir)?;
                wafi_common::util::atomic_write(
                    &dir.join(format!("{}.json", version.version)),
                    raw.as_bytes(),
                    0o640,
                )
            }
            Store::Redis(shared) => {
                let mut conn = self.redis(shared).await?;
                let _: () = conn
                    .hset(shared.key_for("policy:versions"), version.version, raw)
                    .await?;
                Ok(())
            }
        }
    }

    async fn announce(&self, version: u64, stage: Stage) -> anyhow::Result<()> {
        if let Store::Redis(shared) = &self.store {
            shared.announce(&Message::Policy { version, stage }).await?;
        }
        Ok(())
    }

    /// Store a new version (already validated) for a stage, and point the
    /// stage at it. Publishing to all ends any canary.
    pub async fn publish(
        &self,
        text: &str,
        author: &str,
        comment: &str,
        stage: Stage,
    ) -> anyhow::Result<Version> {
        let version = Version {
            version: self.next_version().await?,
            at: now(),
            author: author.to_string(),
            comment: comment.chars().take(500).collect(),
            stage,
            sha256: sha256(text),
            text: Some(text.to_string()),
        };
        self.store(&version).await?;
        let mut pointers = self.pointers().await?;
        match stage {
            Stage::All => {
                pointers.all = Some(version.version);
                pointers.canary = None;
            }
            Stage::Canary => pointers.canary = Some(version.version),
        }
        self.set_pointers(&pointers).await?;
        self.announce(version.version, stage).await?;
        Ok(version)
    }

    /// The canary version, to every instance.
    pub async fn promote(&self) -> anyhow::Result<Option<u64>> {
        let mut pointers = self.pointers().await?;
        let Some(canary) = pointers.canary.take() else {
            return Ok(None);
        };
        pointers.all = Some(canary);
        self.set_pointers(&pointers).await?;
        self.announce(canary, Stage::All).await?;
        Ok(Some(canary))
    }

    /// Write a version's text over the policy file (the caller reloads).
    pub fn write(&self, text: &str) -> anyhow::Result<()> {
        wafi_common::util::atomic_write(&self.policy_file, text.as_bytes(), 0o640)
            .with_context(|| format!("writing {}", self.policy_file.display()))
    }

    /// Record (and with Redis, report) what happened to a version here.
    pub async fn report(&self, version: Option<u64>, result: Result<(), String>) {
        let status = NodeStatus {
            node: self.node.clone(),
            channel: self.channel,
            version,
            at: now(),
            ok: result.is_ok(),
            error: result.err(),
        };
        *self.applied.lock().unwrap() = Some(status.clone());
        self.heartbeat().await;
    }

    /// Report this instance's status (with Redis), and forget instances
    /// silent for a day.
    pub async fn heartbeat(&self) {
        let Store::Redis(shared) = &self.store else {
            return;
        };
        let Some(mut status) = self.applied.lock().unwrap().clone() else {
            return;
        };
        status.at = now();
        let report = async {
            let mut conn = self.redis(shared).await?;
            let key = shared.key_for("policy:nodes");
            let _: () = conn
                .hset(&key, &self.node, serde_json::to_string(&status)?)
                .await?;
            let all: std::collections::HashMap<String, String> = conn.hgetall(&key).await?;
            let stale: Vec<String> = all
                .into_iter()
                .filter(|(_, v)| {
                    serde_json::from_str::<NodeStatus>(v).is_ok_and(|s| s.at + 86_400 < now())
                })
                .map(|(k, _)| k)
                .collect();
            if !stale.is_empty() {
                let _: () = conn.hdel(&key, stale).await?;
            }
            Ok::<_, anyhow::Error>(())
        };
        super::shared::attempt(shared, "policy status", report).await;
    }

    /// Every instance's status (this one's alone without Redis).
    pub async fn statuses(&self) -> anyhow::Result<Vec<NodeStatus>> {
        let mut all = match &self.store {
            Store::Local(_) => self.applied.lock().unwrap().clone().into_iter().collect(),
            Store::Redis(shared) => {
                let mut conn = self.redis(shared).await?;
                let raw: std::collections::HashMap<String, String> =
                    conn.hgetall(shared.key_for("policy:nodes")).await?;
                raw.values()
                    .filter_map(|v| serde_json::from_str(v).ok())
                    .collect::<Vec<NodeStatus>>()
            }
        };
        all.sort_by(|a, b| a.node.cmp(&b.node));
        Ok(all)
    }
}

/// A policy with one rule's `dry_run` turned off, the rest of the text
/// (comments, layout) untouched. `Ok(None)` when the rule has no `dry_run`
/// to turn off.
pub fn promote_rule(text: &str, rule: &str) -> anyhow::Result<Option<String>> {
    let root = toml::de::DeTable::parse(text).map_err(|e| anyhow::anyhow!("{e}"))?;
    let Some(rules) = root.get_ref().get("rules") else {
        anyhow::bail!("no rules");
    };
    let toml::de::DeValue::Array(rules) = rules.get_ref() else {
        anyhow::bail!("rules is not a list");
    };
    for entry in rules {
        let toml::de::DeValue::Table(table) = entry.get_ref() else {
            continue;
        };
        let named = table.get("name").is_some_and(
            |n| matches!(n.get_ref(), toml::de::DeValue::String(s) if s.as_ref() == rule),
        );
        if !named {
            continue;
        }
        let Some(flag) = table.get("dry_run") else {
            return Ok(None);
        };
        if !matches!(flag.get_ref(), toml::de::DeValue::Boolean(true)) {
            return Ok(None);
        }
        let span = flag.span();
        let mut out = String::with_capacity(text.len());
        out.push_str(&text[..span.start]);
        out.push_str("false");
        out.push_str(&text[span.end..]);
        return Ok(Some(out));
    }
    anyhow::bail!("no rule named {rule}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_promoted_in_place() {
        let text = "# keep me\n[[rules]]\nname = \"a\"\naction = \"block\"\ndry_run = true   # trial\n\n[[rules]]\nname = \"b\"\naction = \"log\"\n";
        let promoted = promote_rule(text, "a").unwrap().unwrap();
        assert_eq!(
            promoted,
            "# keep me\n[[rules]]\nname = \"a\"\naction = \"block\"\ndry_run = false   # trial\n\n[[rules]]\nname = \"b\"\naction = \"log\"\n"
        );
        assert_eq!(promote_rule(text, "b").unwrap(), None);
        assert!(promote_rule(text, "c").is_err());
        let inline = "rules = [{ name = \"x\", action = \"block\", dry_run = true }]\n";
        assert_eq!(
            promote_rule(inline, "x").unwrap().unwrap(),
            "rules = [{ name = \"x\", action = \"block\", dry_run = false }]\n"
        );
    }

    #[tokio::test]
    async fn local_versions_publish_promote_and_list() {
        let dir = std::env::temp_dir().join(format!("wafi-dist-{}", fastrand::u64(..)));
        let d = Distribution::new(dir.join("policy.toml"), Some(&dir), None, Stage::All).unwrap();
        let v1 = d
            .publish("a = 1\n", "ann", "first", Stage::All)
            .await
            .unwrap();
        assert_eq!(v1.version, 1);
        let v2 = d
            .publish("a = 2\n", "bob", "trial", Stage::Canary)
            .await
            .unwrap();
        assert_eq!(
            d.pointers().await.unwrap(),
            Pointers {
                all: Some(1),
                canary: Some(2)
            }
        );
        // A stable instance stays on 1; a canary would run 2.
        assert_eq!(d.wanted(&d.pointers().await.unwrap()), Some(1));
        assert!(!d.takes(Stage::Canary));
        assert_eq!(d.promote().await.unwrap(), Some(2));
        assert_eq!(
            d.pointers().await.unwrap(),
            Pointers {
                all: Some(2),
                canary: None
            }
        );
        assert_eq!(d.promote().await.unwrap(), None);
        let list = d.versions().await.unwrap();
        assert_eq!(list.iter().map(|v| v.version).collect::<Vec<_>>(), [2, 1]);
        assert!(list[0].text.is_none());
        assert_eq!(
            d.get(v2.version).await.unwrap().unwrap().text.as_deref(),
            Some("a = 2\n")
        );
        assert_eq!(d.get(9).await.unwrap().map(|v| v.version), None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
