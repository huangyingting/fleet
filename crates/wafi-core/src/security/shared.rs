//! State shared by several gateway instances through Redis (Azure Managed
//! Redis with the Enterprise clustering policy, or any Redis 6+): rate-limit
//! and auto-ban counters, and the ban list.
//!
//! Counters are one round trip (a Lua INCR + EXPIRE) with a short timeout;
//! when Redis is unavailable each instance counts locally. Bans live in a
//! hash and are announced over pub/sub; every instance keeps a local copy,
//! refreshed periodically in case a message was missed, so ban checks never
//! wait for the network.

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Context;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};

use super::state::{AsnFlag, Ban, Expiring, Ja4Ban, Throttle, UnderAttack};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisConfig {
    /// `redis://host:6379`, or `rediss://` for TLS (Azure Managed Redis:
    /// `rediss://<name>.<region>.redis.azure.net:10000`).
    pub url: String,
    /// Password or access key.
    pub password_file: Option<PathBuf>,
    /// Microsoft Entra authentication with the VM's managed identity: the
    /// identity's object (principal) ID, which Azure uses as the user name
    /// (it needs a data access policy assignment on the database).
    pub managed_identity_object_id: Option<String>,
    /// User-assigned identity to use (client ID).
    pub managed_identity_client_id: Option<String>,
    #[serde(default = "default_prefix")]
    pub key_prefix: String,
    /// Per-operation timeout before falling back to local state.
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
}

fn default_prefix() -> String {
    "wafi:".into()
}
fn default_timeout() -> u64 {
    250
}

impl RedisConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.url.starts_with("redis://") || self.url.starts_with("rediss://"),
            "security.redis.url must be redis:// or rediss://"
        );
        anyhow::ensure!(
            !(self.password_file.is_some() && self.managed_identity_object_id.is_some()),
            "security.redis: use password_file or managed identity, not both"
        );
        Ok(())
    }
}

/// Entra tokens last at least an hour; reconnect well before.
const TOKEN_CONNECTION_TTL: Duration = Duration::from_secs(45 * 60);
const RESOURCE: &str = "https://redis.azure.com";

/// A change announced to the other instances.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Message {
    Ban {
        ban: Ban,
    },
    Unban {
        ip: IpAddr,
        /// A network ban's prefix length.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix_len: Option<u8>,
    },
    Throttle {
        throttle: Throttle,
    },
    Unthrottle {
        ip: IpAddr,
    },
    Ja4Ban {
        ban: Ja4Ban,
    },
    Ja4Unban {
        ja4: String,
    },
    Asn {
        flag: AsnFlag,
    },
    AsnClear {
        asn: u32,
    },
    UnderAttack {
        mode: Option<UnderAttack>,
    },
    /// A client's reputation crossed a step of the ladder.
    Score {
        ip: IpAddr,
        value: f64,
        /// Unix milliseconds.
        at: u64,
    },
    /// Virtual patches changed: read them again.
    Patches,
    /// A policy version was published (or promoted) to a stage.
    Policy {
        version: u64,
        stage: super::distribution::Stage,
    },
}

/// Everything the instances enforce together.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub bans: Vec<Ban>,
    pub throttles: Vec<Throttle>,
    pub ja4_bans: Vec<Ja4Ban>,
    pub asn_flags: Vec<AsnFlag>,
    pub under_attack: Option<UnderAttack>,
}

/// The Redis hash field of a ban: the client key, or the network.
fn ban_field(ban: &Ban) -> String {
    match ban.prefix_len {
        Some(_) => ban.network().to_string(),
        None => super::ipset::client_key(ban.ip).to_string(),
    }
}

pub struct Shared {
    config: RedisConfig,
    password: Option<String>,
    imds: reqwest::Client,
    token: tokio::sync::Mutex<Option<(String, Instant)>>,
    conn: tokio::sync::Mutex<Option<(redis::aio::ConnectionManager, Instant)>>,
    counter: redis::Script,
    score: redis::Script,
    pub errors: prometheus::IntCounter,
    /// Unix time of the last warning, so an outage does not flood the log.
    last_warning: std::sync::atomic::AtomicU64,
}

impl Shared {
    pub fn new(config: RedisConfig, errors: prometheus::IntCounter) -> anyhow::Result<Self> {
        config.validate()?;
        let password = config
            .password_file
            .as_deref()
            .map(wafi_common::util::read_secret)
            .transpose()?;
        Ok(Self {
            config,
            password,
            imds: reqwest::Client::builder().no_proxy().build()?,
            token: tokio::sync::Mutex::new(None),
            conn: tokio::sync::Mutex::new(None),
            counter: redis::Script::new(
                "local c = redis.call('INCR', KEYS[1]) \
                 if c == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end \
                 return c",
            ),
            // Decay, add and return the score atomically; a string, as
            // Redis truncates Lua numbers to integers.
            score: redis::Script::new(
                "local v = tonumber(redis.call('HGET', KEYS[1], 'v') or '0') \
                 local now = tonumber(ARGV[1]) \
                 local t = tonumber(redis.call('HGET', KEYS[1], 't') or ARGV[1]) \
                 if now > t then v = v * math.pow(0.5, (now - t) / tonumber(ARGV[2])) end \
                 v = v + tonumber(ARGV[3]) \
                 redis.call('HSET', KEYS[1], 'v', tostring(v), 't', tostring(now)) \
                 redis.call('EXPIRE', KEYS[1], ARGV[4]) \
                 return tostring(v)",
            ),
            errors,
            last_warning: std::sync::atomic::AtomicU64::new(0),
        })
    }

    fn warn(&self, what: &str, error: &str) {
        use std::sync::atomic::Ordering;
        self.errors.inc();
        let now = super::state::now();
        let last = self.last_warning.load(Ordering::Relaxed);
        if now >= last + 10
            && self
                .last_warning
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                operation = what,
                error,
                "Redis unavailable; using local state"
            );
        }
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeout_ms)
    }

    fn key(&self, suffix: &str) -> String {
        format!("{}{suffix}", self.config.key_prefix)
    }

    /// A key under this deployment's prefix.
    pub fn key_for(&self, suffix: &str) -> String {
        self.key(suffix)
    }

    /// A connection (for modules that keep their own keys).
    pub async fn conn(&self) -> anyhow::Result<redis::aio::ConnectionManager> {
        self.connection().await
    }

    /// Announce a change to the other instances.
    pub async fn announce(&self, message: &Message) -> anyhow::Result<()> {
        let mut conn = self.connection().await?;
        self.publish(&mut conn, message).await
    }

    pub fn channel(&self) -> String {
        self.key("bans:events")
    }

    /// A client with current credentials.
    async fn client(&self) -> anyhow::Result<redis::Client> {
        use redis::IntoConnectionInfo;
        let mut info = self.config.url.as_str().into_connection_info()?;
        let mut settings = info.redis_settings().clone();
        if let Some(password) = &self.password {
            settings = settings.set_password(password);
        }
        if let Some(object_id) = &self.config.managed_identity_object_id {
            let token = crate::azure::managed_identity_token(
                &self.imds,
                RESOURCE,
                self.config.managed_identity_client_id.as_deref(),
                &self.token,
            )
            .await
            .context("managed identity token for Redis")?;
            settings = settings.set_username(object_id).set_password(token);
        }
        info = info.set_redis_settings(settings);
        Ok(redis::Client::open(info)?)
    }

    /// Whether connections must be renewed (token-based authentication).
    pub fn renews(&self) -> bool {
        self.config.managed_identity_object_id.is_some()
    }

    async fn connection(&self) -> anyhow::Result<redis::aio::ConnectionManager> {
        let mut guard = self.conn.lock().await;
        if let Some((conn, created)) = guard.as_ref()
            && (!self.renews() || created.elapsed() < TOKEN_CONNECTION_TTL)
        {
            return Ok(conn.clone());
        }
        let config = redis::aio::ConnectionManagerConfig::new()
            .set_connection_timeout(Some(Duration::from_secs(5)))
            .set_response_timeout(Some(self.timeout()))
            .set_number_of_retries(1);
        let conn = self
            .client()
            .await?
            .get_connection_manager_with_config(config)
            .await
            .context("connecting to Redis")?;
        *guard = Some((conn.clone(), Instant::now()));
        Ok(conn)
    }

    /// Count one event in the window; the window index is part of the key.
    pub async fn hit(&self, key: &str, window: u64, window_secs: u64) -> anyhow::Result<u64> {
        let mut conn = self.connection().await?;
        let count: u64 = self
            .counter
            .key(self.key(&format!("rl:{key}:{window}")))
            .arg(window_secs * 2)
            .invoke_async(&mut conn)
            .await?;
        Ok(count)
    }

    async fn publish(
        &self,
        conn: &mut redis::aio::ConnectionManager,
        message: &Message,
    ) -> anyhow::Result<()> {
        let _: () = conn
            .publish(self.channel(), serde_json::to_string(message)?)
            .await?;
        Ok(())
    }

    /// Store an entry in a shared table and announce it.
    async fn put<T: Serialize>(
        &self,
        table: &str,
        field: &str,
        value: &T,
        message: &Message,
    ) -> anyhow::Result<()> {
        let mut conn = self.connection().await?;
        let _: () = conn
            .hset(self.key(table), field, serde_json::to_string(value)?)
            .await?;
        self.publish(&mut conn, message).await
    }

    /// Remove an entry from a shared table and announce it.
    async fn remove(&self, table: &str, field: &str, message: &Message) -> anyhow::Result<()> {
        let mut conn = self.connection().await?;
        let _: () = conn.hdel(self.key(table), field).await?;
        self.publish(&mut conn, message).await
    }

    /// A shared table's live entries; expired ones are removed from Redis.
    async fn live<T: serde::de::DeserializeOwned + Expiring>(
        &self,
        conn: &mut redis::aio::ConnectionManager,
        table: &str,
        now: u64,
    ) -> anyhow::Result<Vec<T>> {
        let all: std::collections::HashMap<String, String> = conn.hgetall(self.key(table)).await?;
        let mut live = Vec::new();
        let mut expired = Vec::new();
        for (field, value) in all {
            match serde_json::from_str::<T>(&value) {
                Ok(entry) if entry.until() > now => live.push(entry),
                _ => expired.push(field),
            }
        }
        if !expired.is_empty() {
            let _: () = conn.hdel(self.key(table), expired).await?;
        }
        Ok(live)
    }

    pub async fn ban(&self, ban: &Ban) -> anyhow::Result<()> {
        self.put(
            "bans",
            &ban_field(ban),
            ban,
            &Message::Ban { ban: ban.clone() },
        )
        .await
    }

    /// Lift a client ban (`net` its client network) or a network ban.
    pub async fn unban(&self, net: ipnet::IpNet, prefix_len: Option<u8>) -> anyhow::Result<()> {
        let field = match prefix_len {
            Some(_) => net.to_string(),
            None => net.addr().to_string(),
        };
        self.remove(
            "bans",
            &field,
            &Message::Unban {
                ip: net.addr(),
                prefix_len,
            },
        )
        .await
    }

    pub async fn throttle(&self, throttle: &Throttle) -> anyhow::Result<()> {
        self.put(
            "throttles",
            &super::ipset::client_key(throttle.ip).to_string(),
            throttle,
            &Message::Throttle {
                throttle: throttle.clone(),
            },
        )
        .await
    }

    pub async fn unthrottle(&self, ip: IpAddr) -> anyhow::Result<()> {
        self.remove(
            "throttles",
            &super::ipset::client_key(ip).to_string(),
            &Message::Unthrottle { ip },
        )
        .await
    }

    pub async fn ban_ja4(&self, ban: &Ja4Ban) -> anyhow::Result<()> {
        self.put(
            "ja4_bans",
            &ban.ja4,
            ban,
            &Message::Ja4Ban { ban: ban.clone() },
        )
        .await
    }

    pub async fn unban_ja4(&self, ja4: &str) -> anyhow::Result<()> {
        self.remove(
            "ja4_bans",
            ja4,
            &Message::Ja4Unban {
                ja4: ja4.to_string(),
            },
        )
        .await
    }

    pub async fn flag_asn(&self, flag: &AsnFlag) -> anyhow::Result<()> {
        self.put(
            "asn_flags",
            &flag.asn.to_string(),
            flag,
            &Message::Asn { flag: flag.clone() },
        )
        .await
    }

    pub async fn clear_asn(&self, asn: u32) -> anyhow::Result<()> {
        self.remove("asn_flags", &asn.to_string(), &Message::AsnClear { asn })
            .await
    }

    pub async fn set_under_attack(&self, mode: Option<&UnderAttack>) -> anyhow::Result<()> {
        let mut conn = self.connection().await?;
        match mode {
            Some(mode) => {
                let ttl = mode.until.saturating_sub(super::state::now()).max(1);
                let _: () = conn
                    .set_ex(self.key("under_attack"), serde_json::to_string(mode)?, ttl)
                    .await?;
            }
            None => {
                let _: () = conn.del(self.key("under_attack")).await?;
            }
        }
        self.publish(
            &mut conn,
            &Message::UnderAttack {
                mode: mode.cloned(),
            },
        )
        .await
    }

    /// The shared ban list; expired entries are removed from Redis.
    pub async fn bans(&self, now: u64) -> anyhow::Result<Vec<Ban>> {
        let mut conn = self.connection().await?;
        self.live(&mut conn, "bans", now).await
    }

    /// Everything shared; expired entries are removed from Redis.
    pub async fn snapshot(&self, now: u64) -> anyhow::Result<Snapshot> {
        let mut conn = self.connection().await?;
        let under_attack: Option<String> = conn.get(self.key("under_attack")).await?;
        Ok(Snapshot {
            bans: self.live(&mut conn, "bans", now).await?,
            throttles: self.live(&mut conn, "throttles", now).await?,
            ja4_bans: self.live(&mut conn, "ja4_bans", now).await?,
            asn_flags: self.live(&mut conn, "asn_flags", now).await?,
            under_attack: under_attack
                .and_then(|m| serde_json::from_str::<UnderAttack>(&m).ok())
                .filter(|m| m.until > now),
        })
    }

    /// Upload what only this instance knows (e.g. from its state files).
    pub async fn seed(&self, local: &Snapshot) -> anyhow::Result<()> {
        let mut conn = self.connection().await?;
        for ban in &local.bans {
            let _: bool = conn
                .hset_nx(
                    self.key("bans"),
                    ban_field(ban),
                    serde_json::to_string(ban)?,
                )
                .await?;
        }
        for throttle in &local.throttles {
            let _: bool = conn
                .hset_nx(
                    self.key("throttles"),
                    super::ipset::client_key(throttle.ip).to_string(),
                    serde_json::to_string(throttle)?,
                )
                .await?;
        }
        for ban in &local.ja4_bans {
            let _: bool = conn
                .hset_nx(self.key("ja4_bans"), &ban.ja4, serde_json::to_string(ban)?)
                .await?;
        }
        for flag in &local.asn_flags {
            let _: bool = conn
                .hset_nx(
                    self.key("asn_flags"),
                    flag.asn.to_string(),
                    serde_json::to_string(flag)?,
                )
                .await?;
        }
        Ok(())
    }

    /// Add to a client's shared reputation; its new value. `now_ms` and
    /// `half_life_ms` in milliseconds.
    pub async fn add_score(
        &self,
        client: IpAddr,
        points: f64,
        now_ms: u64,
        half_life_ms: u64,
    ) -> anyhow::Result<f64> {
        let mut conn = self.connection().await?;
        let value: String = self
            .score
            .key(self.key(&format!("rep:{client}")))
            .arg(now_ms)
            .arg(half_life_ms.max(1))
            .arg(points)
            // Kept for ten half-lives (a thousandth of what it was).
            .arg((half_life_ms / 1000 * 10).max(60))
            .invoke_async(&mut conn)
            .await?;
        Ok(value.parse()?)
    }

    pub async fn announce_score(&self, ip: IpAddr, value: f64, at: u64) -> anyhow::Result<()> {
        let mut conn = self.connection().await?;
        self.publish(&mut conn, &Message::Score { ip, value, at })
            .await
    }

    /// A pub/sub subscription to changes.
    pub async fn subscribe(&self) -> anyhow::Result<redis::aio::PubSub> {
        let mut pubsub = self.client().await?.get_async_pubsub().await?;
        pubsub.subscribe(self.channel()).await?;
        Ok(pubsub)
    }
}

/// Run a Redis operation with the configured timeout, counting failures.
pub async fn attempt<T>(
    shared: &Shared,
    what: &str,
    op: impl Future<Output = anyhow::Result<T>>,
) -> Option<T> {
    match tokio::time::timeout(shared.timeout(), op).await {
        Ok(Ok(value)) => Some(value),
        Ok(Err(e)) => {
            shared.warn(what, &format!("{e:#}"));
            None
        }
        Err(_) => {
            shared.warn(what, "timed out");
            None
        }
    }
}
