//! Controller configuration (`/etc/wafi/controller.toml`).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{Context, ensure};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Heartbeats and artifacts; bind to the WireGuard hub address.
    pub agent_listen: SocketAddr,
    /// Status and metrics; keep on loopback.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: SocketAddr,
    pub state_file: PathBuf,
    /// Files served to nodes at `/v1/artifacts/<name>`.
    pub artifacts_dir: Option<PathBuf>,
    pub gateway_admin_url: String,
    pub gateway_admin_token_file: PathBuf,
    /// Allow node-reported `"Simulated"` eviction notices (for staging drills
    /// only; disabled by default in production).
    #[serde(default)]
    pub allow_simulated_evictions: bool,
    #[serde(default)]
    pub timing: Timing,
    pub actuators: Vec<ActuatorConfig>,
    pub models: Vec<ModelConfig>,
    pub nodes: Vec<NodeConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Timing {
    pub tick_ms: u64,
    /// How often each actuator is asked for power states.
    pub states_poll_secs: u64,
    pub heartbeat_timeout_secs: u64,
    /// Selected node must become ready within this time after selection.
    pub boot_timeout_secs: u64,
    /// A previously ready node may be unready this long before replacement.
    pub unhealthy_timeout_secs: u64,
    /// Re-send unchanged desired state this often.
    pub desired_repush_secs: u64,
    pub region_backoff_initial_secs: u64,
    pub region_backoff_max_secs: u64,
    /// Quiet time after which region backoff escalation resets.
    pub region_backoff_reset_secs: u64,
    /// Exclusion for a node that failed to boot or start.
    pub node_backoff_secs: u64,
    /// Time a deselected ready node keeps draining before deallocation.
    pub retire_grace_secs: u64,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            tick_ms: 1_000,
            states_poll_secs: 60,
            heartbeat_timeout_secs: 10,
            boot_timeout_secs: 900,
            unhealthy_timeout_secs: 300,
            desired_repush_secs: 300,
            region_backoff_initial_secs: 120,
            region_backoff_max_secs: 1_800,
            region_backoff_reset_secs: 3_600,
            node_backoff_secs: 900,
            retire_grace_secs: 60,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActuatorConfig {
    pub name: String,
    /// Function base URL ending in `/api`.
    pub url: String,
    pub key_file: PathBuf,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelConfig {
    pub name: String,
    pub replicas: usize,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    pub id: String,
    pub actuator: String,
    /// Name in the actuator inventory; defaults to `id`.
    pub vm: Option<String>,
    pub region: String,
    pub model: String,
    pub tunnel_ip: IpAddr,
    #[serde(default = "default_backend_port")]
    pub backend_port: u16,
    /// Higher is preferred when adding capacity.
    #[serde(default)]
    pub priority: i32,
}

impl NodeConfig {
    pub fn vm_name(&self) -> &str {
        self.vm.as_deref().unwrap_or(&self.id)
    }

    pub fn base_url(&self) -> String {
        match self.tunnel_ip {
            IpAddr::V4(ip) => format!("http://{ip}:{}", self.backend_port),
            IpAddr::V6(ip) => format!("http://[{ip}]:{}", self.backend_port),
        }
    }
}

fn default_admin_listen() -> SocketAddr {
    "127.0.0.1:9102".parse().unwrap()
}
fn default_backend_port() -> u16 {
    8000
}

/// Allowed Azure Scheduled Events eviction notice types. `"Simulated"` is
/// permitted only when explicitly enabled in controller configuration.
pub fn is_allowed_eviction_type(event_type: &str, allow_simulated: bool) -> bool {
    matches!(
        event_type,
        "Preempt" | "Terminate" | "Reboot" | "Redeploy" | "Freeze"
    ) || (allow_simulated && event_type == "Simulated")
}

/// Bounded ASCII identifier check for node `boot_id` values.
pub fn is_valid_boot_id(boot_id: &str) -> bool {
    !boot_id.is_empty()
        && boot_id.len() <= 64
        && boot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Validate an outbound actuator or gateway admin base URL.
/// Rejects embedded credentials and requires `https://` for any non-loopback
/// host. Returns `Ok(is_loopback)` so callers can enforce `.https_only(!is_loopback)`.
pub fn validate_service_url(label: &str, raw: &str) -> anyhow::Result<bool> {
    let url: http::Uri = raw
        .parse()
        .with_context(|| format!("invalid {label} url"))?;
    ensure!(
        !url.authority().is_some_and(|a| a.as_str().contains('@')),
        "{label} url must not embed credentials"
    );
    let host = url
        .host()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| anyhow::anyhow!("{label} url must include a host"))?;
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match url.scheme_str().unwrap_or_default() {
        "https" => Ok(is_loopback),
        "http" if is_loopback => Ok(true),
        "http" => anyhow::bail!("{label} url must use https for non-loopback host {host}"),
        other => anyhow::bail!("{label} url has unsupported scheme {other}"),
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let config: Config =
            toml::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        validate_service_url("gateway_admin_url", &self.gateway_admin_url)?;
        for actuator in &self.actuators {
            validate_service_url(&format!("actuator {}", actuator.name), &actuator.url)?;
        }
        let actuators: HashSet<&str> = self.actuators.iter().map(|a| a.name.as_str()).collect();
        ensure!(
            actuators.len() == self.actuators.len(),
            "duplicate actuator names"
        );
        let models: HashSet<&str> = self.models.iter().map(|m| m.name.as_str()).collect();
        ensure!(models.len() == self.models.len(), "duplicate model names");
        let mut ids = HashSet::new();
        let mut ips = HashSet::new();
        let mut vms = HashSet::new();
        for node in &self.nodes {
            ensure!(
                ids.insert(node.id.as_str()),
                "duplicate node id {}",
                node.id
            );
            ensure!(
                ips.insert(node.tunnel_ip),
                "duplicate tunnel IP {}",
                node.tunnel_ip
            );
            ensure!(
                vms.insert((node.actuator.as_str(), node.vm_name())),
                "duplicate VM {}",
                node.vm_name()
            );
            ensure!(
                actuators.contains(node.actuator.as_str()),
                "node {} uses unknown actuator {}",
                node.id,
                node.actuator
            );
            ensure!(
                models.contains(node.model.as_str()),
                "node {} serves unknown model {}",
                node.id,
                node.model
            );
        }
        Ok(())
    }

    pub fn node_by_ip(&self) -> HashMap<IpAddr, &NodeConfig> {
        self.nodes.iter().map(|n| (n.tunnel_ip, n)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pass7_wave7d1_service_url_validation() {
        assert!(!validate_service_url("act", "https://fn.example.com/api").unwrap());
        assert!(validate_service_url("gw", "http://127.0.0.1:9001").unwrap());
        assert!(validate_service_url("gw", "http://[::1]:9001").unwrap());
        assert!(validate_service_url("gw", "http://localhost:9001").unwrap());

        assert!(validate_service_url("act", "http://fn.example.com/api").is_err());
        assert!(validate_service_url("act", "https://user:pass@fn.example.com/api").is_err());
        assert!(validate_service_url("act", "ftp://fn.example.com/api").is_err());
        assert!(validate_service_url("act", "not a url").is_err());
    }

    #[test]
    fn pass7_wave7d2_boot_id_and_eviction_allowlist() {
        assert!(is_valid_boot_id("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!is_valid_boot_id(""));
        assert!(!is_valid_boot_id(&"a".repeat(65)));
        assert!(!is_valid_boot_id("bad boot\nid"));

        assert!(is_allowed_eviction_type("Preempt", false));
        assert!(is_allowed_eviction_type("Reboot", false));
        assert!(!is_allowed_eviction_type("Simulated", false));
        assert!(is_allowed_eviction_type("Simulated", true));
        assert!(!is_allowed_eviction_type("ArbitraryMetricLabel", true));
    }
}
