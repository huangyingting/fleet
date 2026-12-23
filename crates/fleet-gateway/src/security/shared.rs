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

use super::state::Ban;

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
    "fleet:".into()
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

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BanMessage {
    Ban { ban: Ban },
    Unban { ip: IpAddr },
}

pub struct Shared {
    config: RedisConfig,
    password: Option<String>,
    imds: reqwest::Client,
    token: tokio::sync::Mutex<Option<(String, Instant)>>,
    conn: tokio::sync::Mutex<Option<(redis::aio::ConnectionManager, Instant)>>,
    counter: redis::Script,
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
            .map(fleet_common::util::read_secret)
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
            let token = crate::routing::managed_identity_token(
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

    pub async fn ban(&self, ban: &Ban) -> anyhow::Result<()> {
        let mut conn = self.connection().await?;
        let _: () = conn
            .hset(
                self.key("bans"),
                // By client (an IPv6 /64), as bans are matched.
                super::ipset::client_key(ban.ip).to_string(),
                serde_json::to_string(ban)?,
            )
            .await?;
        let message = serde_json::to_string(&BanMessage::Ban { ban: ban.clone() })?;
        let _: () = conn.publish(self.channel(), message).await?;
        Ok(())
    }

    pub async fn unban(&self, ip: IpAddr) -> anyhow::Result<()> {
        let mut conn = self.connection().await?;
        let _: () = conn
            .hdel(self.key("bans"), super::ipset::client_key(ip).to_string())
            .await?;
        let message = serde_json::to_string(&BanMessage::Unban { ip })?;
        let _: () = conn.publish(self.channel(), message).await?;
        Ok(())
    }

    /// The shared ban list; expired entries are removed from Redis.
    pub async fn bans(&self, now: u64) -> anyhow::Result<Vec<Ban>> {
        let mut conn = self.connection().await?;
        let all: std::collections::HashMap<String, String> = conn.hgetall(self.key("bans")).await?;
        let mut live = Vec::new();
        let mut expired = Vec::new();
        for (field, value) in all {
            match serde_json::from_str::<Ban>(&value) {
                Ok(ban) if ban.until > now => live.push(ban),
                _ => expired.push(field),
            }
        }
        if !expired.is_empty() {
            let _: () = conn.hdel(self.key("bans"), expired).await?;
        }
        Ok(live)
    }

    /// Upload bans only this instance knows (e.g. from its bans file).
    pub async fn seed(&self, bans: &[Ban]) -> anyhow::Result<()> {
        let mut conn = self.connection().await?;
        for ban in bans {
            let _: bool = conn
                .hset_nx(
                    self.key("bans"),
                    ban.ip.to_string(),
                    serde_json::to_string(ban)?,
                )
                .await?;
        }
        Ok(())
    }

    /// A pub/sub subscription to ban changes.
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
