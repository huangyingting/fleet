//! WaFi node agent: watches Azure Scheduled Events for eviction notices,
//! probes the local model backend, and reports both to the controller over
//! the WireGuard tunnel.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use http::StatusCode;
use serde::Deserialize;
use tokio::sync::Notify;
use wafi_common::agent::{EvictionNotice, Heartbeat, HeartbeatAck};
use wafi_common::cli::{Arg, Command};
use wafi_http::router::{IntoResponse, Json, Response, Router, State, get};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    node_id: String,
    /// Controller agent endpoint, reached through the tunnel.
    controller_url: String,
    /// `/ready` and `/status` listener (tunnel address).
    listen: std::net::SocketAddr,
    backend_health_url: String,
    #[serde(default = "default_imds")]
    imds_url: String,
    #[serde(default = "default_heartbeat_ms")]
    heartbeat_interval_ms: u64,
    #[serde(default = "default_event_poll_ms")]
    event_poll_interval_ms: u64,
    /// Creating this file simulates an eviction notice (tests, drills).
    #[serde(default = "default_simulate_file")]
    simulate_file: PathBuf,
    /// Source address for controller traffic; the controller identifies
    /// nodes by it. Defaults to the kernel's choice (the tunnel address).
    source_ip: Option<std::net::IpAddr>,
}

fn default_imds() -> String {
    "http://169.254.169.254".into()
}
fn default_heartbeat_ms() -> u64 {
    2_000
}
fn default_event_poll_ms() -> u64 {
    1_000
}
fn default_simulate_file() -> PathBuf {
    "/run/wafi/simulate-eviction".into()
}

/// Scheduled event types after which the node stops serving.
const DISRUPTIVE_EVENTS: &[&str] = &["Preempt", "Terminate", "Reboot", "Redeploy"];

#[derive(Default)]
struct AgentState {
    backend_healthy: bool,
    eviction: Option<EvictionNotice>,
}

struct Agent {
    config: Config,
    boot_id: String,
    state: Mutex<AgentState>,
    changed: Notify,
    /// Controller and backend traffic.
    http: wafi_http::client::Client,
    /// Instance metadata; never bound to the tunnel address.
    imds: wafi_http::client::Client,
}

impl Agent {
    fn heartbeat(&self) -> Heartbeat {
        let state = self.state.lock().unwrap();
        Heartbeat {
            node_id: self.config.node_id.clone(),
            boot_id: self.boot_id.clone(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            backend_healthy: state.backend_healthy,
            ready: state.backend_healthy && state.eviction.is_none(),
            eviction: state.eviction.clone(),
        }
    }

    fn set_backend_healthy(&self, healthy: bool) {
        let mut state = self.state.lock().unwrap();
        if state.backend_healthy != healthy {
            tracing::info!(healthy, "backend health changed");
            state.backend_healthy = healthy;
            self.changed.notify_one();
        }
    }

    fn set_eviction(&self, notice: EvictionNotice) {
        let mut state = self.state.lock().unwrap();
        if state.eviction.is_none() {
            tracing::warn!(event = %notice.event_type, id = %notice.event_id, not_before = %notice.not_before,
                "eviction notice received; draining");
            state.eviction = Some(notice);
            self.changed.notify_one();
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    wafi_common::util::init_logging();
    let path: PathBuf = Command::new("wafi-node-agent")
        .about("WaFi node agent")
        .arg(Arg::option("config").default("/etc/wafi/node-agent.toml"))
        .parse()
        .required("config");
    let raw =
        std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
    let config: Config = toml::from_str(&raw)?;
    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    let http = wafi_http::client::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .local_address(config.source_ip)
        .build()?;
    let agent = Arc::new(Agent {
        config: config.clone(),
        boot_id,
        state: Mutex::new(AgentState::default()),
        changed: Notify::new(),
        http,
        imds: wafi_http::client::Client::builder().no_proxy().build()?,
    });

    tokio::spawn(probe_backend(agent.clone()));
    tokio::spawn(watch_simulate_file(agent.clone()));
    tokio::spawn(watch_scheduled_events(agent.clone()));
    tokio::spawn(send_heartbeats(agent.clone()));

    let router = Router::new()
        .route("/ready", get(ready))
        .route("/status", get(status))
        .with_state(agent);
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    tracing::info!(listen = %config.listen, node = %config.node_id, "node agent started");
    wafi_http::router::serve(listener, router).await?;
    Ok(())
}

async fn ready(State(agent): State<Arc<Agent>>) -> Response {
    if agent.heartbeat().ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
    .into_response()
}

async fn status(State(agent): State<Arc<Agent>>) -> Json<Heartbeat> {
    Json(agent.heartbeat())
}

async fn probe_backend(agent: Arc<Agent>) {
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tick.tick().await;
        let healthy = match agent
            .http
            .get(&agent.config.backend_health_url)
            .timeout(Duration::from_secs(2))
            .send()
            .await
        {
            Ok(resp) => resp.status().is_success(),
            Err(_) => false,
        };
        agent.set_backend_healthy(healthy);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ScheduledEvents {
    #[serde(default)]
    events: Vec<ScheduledEvent>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ScheduledEvent {
    event_id: String,
    event_type: String,
    #[serde(default)]
    resources: Vec<String>,
    #[serde(default)]
    not_before: String,
}

/// Pick the first disruptive event that targets this VM.
fn disruptive_event(events: &ScheduledEvents, vm_name: &str) -> Option<EvictionNotice> {
    events
        .events
        .iter()
        .find(|e| {
            DISRUPTIVE_EVENTS.contains(&e.event_type.as_str())
                && e.resources.iter().any(|r| r.eq_ignore_ascii_case(vm_name))
        })
        .map(|e| EvictionNotice {
            event_id: e.event_id.clone(),
            event_type: e.event_type.clone(),
            not_before: e.not_before.clone(),
        })
}

async fn imds_get(
    agent: &Agent,
    path: &str,
    timeout: Duration,
) -> anyhow::Result<wafi_http::client::Response> {
    let resp = agent
        .imds
        .get(format!("{}{}", agent.config.imds_url, path))
        .header("Metadata", "true")
        .timeout(timeout)
        .send()
        .await?
        .error_for_status()?;
    Ok(resp)
}

/// Local eviction drill: creating the simulate file drains the node.
async fn watch_simulate_file(agent: Arc<Agent>) {
    let poll = Duration::from_millis(agent.config.event_poll_interval_ms);
    loop {
        if agent.config.simulate_file.exists() {
            agent.set_eviction(EvictionNotice {
                event_id: "simulated".into(),
                event_type: "Simulated".into(),
                not_before: String::new(),
            });
        }
        tokio::time::sleep(poll).await;
    }
}

async fn watch_scheduled_events(agent: Arc<Agent>) {
    let poll = Duration::from_millis(agent.config.event_poll_interval_ms);
    let mut vm_name: Option<String> = None;
    let mut available = None::<bool>;
    loop {
        if vm_name.is_none() {
            vm_name = match imds_get(
                &agent,
                "/metadata/instance/compute/name?api-version=2021-02-01&format=text",
                Duration::from_secs(3),
            )
            .await
            {
                Ok(resp) => resp.text().await.ok(),
                Err(_) => None,
            };
        }
        // The first Scheduled Events call enables the service on this VM and
        // can take up to two minutes; later calls return immediately.
        let result = imds_get(
            &agent,
            "/metadata/scheduledevents?api-version=2020-07-01",
            Duration::from_secs(150),
        )
        .await;
        let ok = match (result, &vm_name) {
            (Ok(resp), Some(name)) => {
                if let Ok(events) = resp.json::<ScheduledEvents>().await
                    && let Some(notice) = disruptive_event(&events, name)
                {
                    agent.set_eviction(notice);
                }
                true
            }
            (Err(e), _) => {
                if available != Some(false) {
                    tracing::warn!(error = %e, "scheduled events unavailable; eviction notices will not be seen");
                }
                false
            }
            (Ok(_), None) => false,
        };
        if ok && available != Some(true) {
            tracing::info!("watching Azure Scheduled Events");
        }
        available = Some(ok);
        tokio::time::sleep(if ok { poll } else { Duration::from_secs(5) }).await;
    }
}

async fn send_heartbeats(agent: Arc<Agent>) {
    let url = format!(
        "{}/v1/agent/heartbeat",
        agent.config.controller_url.trim_end_matches('/')
    );
    let mut interval = Duration::from_millis(agent.config.heartbeat_interval_ms);
    let mut failures = 0u32;
    loop {
        let heartbeat = agent.heartbeat();
        match agent
            .http
            .post(&url)
            .json(&heartbeat)
            .send()
            .await
            .and_then(|r| r.error_for_status())
        {
            Ok(resp) => {
                if failures > 0 {
                    tracing::info!("controller reachable again");
                }
                failures = 0;
                if let Ok(ack) = resp.json::<HeartbeatAck>().await
                    && ack.interval_ms >= 500
                {
                    interval = Duration::from_millis(ack.interval_ms);
                }
            }
            Err(e) => {
                failures += 1;
                if failures == 1 || failures.is_multiple_of(30) {
                    tracing::warn!(error = %e, failures, "heartbeat failed");
                }
            }
        }
        // Send immediately on state changes, otherwise on the interval.
        let _ = tokio::time::timeout(interval, agent.changed.notified()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_preempt_for_this_vm_only() {
        let raw = r#"{"DocumentIncarnation": 2, "Events": [
            {"EventId": "1", "EventType": "Freeze", "ResourceType": "VirtualMachine", "Resources": ["vm1"], "EventStatus": "Scheduled", "NotBefore": ""},
            {"EventId": "2", "EventType": "Preempt", "ResourceType": "VirtualMachine", "Resources": ["other"], "EventStatus": "Scheduled", "NotBefore": ""},
            {"EventId": "3", "EventType": "Preempt", "ResourceType": "VirtualMachine", "Resources": ["VM1"], "EventStatus": "Scheduled", "NotBefore": "Mon, 21 Dec 2026 10:00:00 GMT"}
        ]}"#;
        let events: ScheduledEvents = serde_json::from_str(raw).unwrap();
        let notice = disruptive_event(&events, "vm1").unwrap();
        assert_eq!(notice.event_id, "3");
        assert_eq!(notice.event_type, "Preempt");
        assert!(disruptive_event(&events, "vm9").is_none());
    }

    #[test]
    fn empty_document_has_no_event() {
        let events: ScheduledEvents =
            serde_json::from_str(r#"{"DocumentIncarnation": 0, "Events": []}"#).unwrap();
        assert!(disruptive_event(&events, "vm1").is_none());
    }
}
