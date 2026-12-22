//! Gateway configuration (`/etc/fleet/gateway.toml`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Public listener. In production Caddy (TLS + WAF) is the only client.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Admin API and Prometheus metrics; keep on loopback.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: SocketAddr,
    pub admin_token_file: PathBuf,
    pub keys_file: PathBuf,
    /// Shared secret presented to backends (vLLM `--api-key`).
    pub backend_api_key_file: Option<PathBuf>,
    /// JSON-lines request log; disabled when absent.
    pub request_log: Option<PathBuf>,
    /// Trust `X-Forwarded-For` only from loopback peers (the local Caddy).
    #[serde(default = "default_true")]
    pub trust_loopback_forwarded_for: bool,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Upper bound on concurrent proxied requests across all keys.
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent_requests: usize,
    /// Backends tried per request (only before any byte reaches the client).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: usize,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub auth_lockout: AuthLockout,
    #[serde(default)]
    pub circuit: Circuit,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Timeouts {
    pub connect_ms: u64,
    /// Until response headers and, for streams, the first chunk arrive.
    pub first_byte_ms: u64,
    /// Longest silence between stream chunks.
    pub idle_ms: u64,
    pub total_ms: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect_ms: 3_000,
            first_byte_ms: 60_000,
            idle_ms: 60_000,
            total_ms: 1_800_000,
        }
    }
}

impl Timeouts {
    pub fn connect(&self) -> Duration {
        Duration::from_millis(self.connect_ms)
    }
    pub fn first_byte(&self) -> Duration {
        Duration::from_millis(self.first_byte_ms)
    }
    pub fn idle(&self) -> Duration {
        Duration::from_millis(self.idle_ms)
    }
    pub fn total(&self) -> Duration {
        Duration::from_millis(self.total_ms)
    }
}

/// Temporarily block client IPs that repeatedly fail authentication.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthLockout {
    pub max_failures: u32,
    pub window_secs: u64,
    pub block_secs: u64,
}

impl Default for AuthLockout {
    fn default() -> Self {
        Self {
            max_failures: 20,
            window_secs: 60,
            block_secs: 600,
        }
    }
}

/// Passive circuit breaking on connection failures and 502/503/504.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Circuit {
    pub open_ms: u64,
}

impl Default for Circuit {
    fn default() -> Self {
        Self { open_ms: 10_000 }
    }
}

fn default_listen() -> SocketAddr {
    "127.0.0.1:8080".parse().unwrap()
}
fn default_admin_listen() -> SocketAddr {
    "127.0.0.1:9101".parse().unwrap()
}
fn default_true() -> bool {
    true
}
fn default_max_body_bytes() -> usize {
    1024 * 1024
}
fn default_max_concurrent() -> usize {
    2048
}
fn default_max_attempts() -> usize {
    2
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let config: Config =
            toml::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
        anyhow::ensure!(config.max_attempts >= 1, "max_attempts must be at least 1");
        anyhow::ensure!(
            config.max_body_bytes >= 1024,
            "max_body_bytes is unreasonably small"
        );
        Ok(config)
    }
}
