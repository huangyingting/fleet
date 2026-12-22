//! Gateway configuration (`/etc/fleet/gateway.toml`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Public listener (HTTPS when `[tls]` is configured).
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// TLS termination; plain HTTP when absent (local development only).
    pub tls: Option<Tls>,
    /// Admin API and Prometheus metrics; keep on loopback.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: SocketAddr,
    pub admin_token_file: PathBuf,
    pub keys_file: PathBuf,
    /// Shared secret presented to backends (vLLM `--api-key`).
    pub backend_api_key_file: Option<PathBuf>,
    /// JSON-lines request log; disabled when absent.
    pub request_log: Option<PathBuf>,
    /// Trust `X-Forwarded-For` from loopback peers (a local proxy). Off
    /// when the gateway terminates client connections itself.
    #[serde(default)]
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
    #[serde(default)]
    pub edge: Edge,
    #[serde(default)]
    pub request_limits: RequestLimits,
    /// Embedded OWASP CRS evaluation; disabled when absent.
    pub waf: Option<crate::waf::WafConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, tag = "mode", rename_all = "snake_case")]
pub enum Tls {
    /// Let's Encrypt via TLS-ALPN-01 on the HTTPS port itself.
    Acme {
        domains: Vec<String>,
        contact: Option<String>,
        cache_dir: PathBuf,
        /// false uses the Let's Encrypt staging directory.
        #[serde(default = "default_true")]
        production: bool,
    },
    /// Certificate and key from PEM files.
    Files {
        cert_file: PathBuf,
        key_file: PathBuf,
    },
}

/// Connection-level protections applied before any request is parsed.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Edge {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    /// Pre-authentication request budget per client IP.
    pub requests_per_minute_per_ip: u32,
    pub tls_handshake_timeout_ms: u64,
    /// Slow-header (slowloris) protection.
    pub header_read_timeout_ms: u64,
    /// Slow-body protection.
    pub body_read_timeout_ms: u64,
    /// Limits request line plus headers for HTTP/1.
    pub max_header_bytes: usize,
    pub http2_max_concurrent_streams: u32,
}

impl Default for Edge {
    fn default() -> Self {
        Self {
            max_connections: 20_000,
            max_connections_per_ip: 256,
            requests_per_minute_per_ip: 1_200,
            tls_handshake_timeout_ms: 10_000,
            header_read_timeout_ms: 10_000,
            body_read_timeout_ms: 30_000,
            max_header_bytes: 32 * 1024,
            http2_max_concurrent_streams: 128,
        }
    }
}

/// Positive validation of request parameters that drive backend cost.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RequestLimits {
    pub max_output_tokens: u64,
    pub max_n: u64,
    pub max_messages: usize,
    pub max_logprobs: u64,
    pub max_stop_sequences: usize,
}

impl Default for RequestLimits {
    fn default() -> Self {
        Self {
            max_output_tokens: 16_384,
            max_n: 4,
            max_messages: 2_048,
            max_logprobs: 20,
            max_stop_sequences: 8,
        }
    }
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
