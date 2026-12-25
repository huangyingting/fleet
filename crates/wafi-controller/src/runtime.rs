//! The control loop: observe, plan, push desired state and the node table.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use wafi_common::actuator::{DesiredPower, DesiredRequest};
use wafi_common::gateway::{GatewayNode, NodeTable, table_version};
use wafi_common::util::unix_now;

use crate::Shared;
use crate::actuator::{ActuatorClient, PushError};
use crate::persist::Persisted;
use crate::planner::{self, Event, NodeStatus, Observation, Plan};

type DesiredMap = BTreeMap<String, DesiredPower>;

/// Poll one actuator's power states; faster while nodes are in transition.
pub fn spawn_poller(shared: Arc<Shared>, client: Arc<ActuatorClient>, fast: Arc<AtomicBool>) {
    tokio::spawn(async move {
        loop {
            match client.states().await {
                Ok(states) => {
                    shared
                        .actuator_states
                        .lock()
                        .unwrap()
                        .insert(client.name.clone(), (states, unix_now()));
                    shared.wake.notify_one();
                }
                Err(e) => {
                    shared
                        .metrics
                        .actuator_errors
                        .with_label_values(&[client.name.as_str(), "states"])
                        .inc();
                    tracing::warn!(actuator = %client.name, error = %format!("{e:#}"), "state poll failed");
                }
            }
            let secs = if fast.load(Ordering::Relaxed) {
                15
            } else {
                shared.config.timing.states_poll_secs
            };
            tokio::time::sleep(Duration::from_secs(secs)).await;
        }
    });
}

fn observations(shared: &Shared) -> HashMap<String, Observation> {
    let states = shared.actuator_states.lock().unwrap();
    let heartbeats = shared.heartbeats.lock().unwrap();
    shared
        .config
        .nodes
        .iter()
        .map(|node| {
            let mut obs = Observation {
                heartbeat: heartbeats.get(&node.id).cloned(),
                ..Default::default()
            };
            if let Some((resp, received)) = states.get(&node.actuator)
                && let Some(vm) = resp.vms.iter().find(|v| v.name == node.vm_name())
            {
                obs.power = Some(vm.power_state);
                obs.power_observed_at = *received;
                obs.last_action = vm.last_action.clone();
            }
            (node.id.clone(), obs)
        })
        .collect()
}

#[derive(Default)]
struct PushTrack {
    acked_generation: u64,
    acked_at: f64,
    failed_at: f64,
    in_flight: bool,
}

pub struct ControlLoop {
    shared: Arc<Shared>,
    actuators: HashMap<String, Arc<ActuatorClient>>,
    fast_poll: HashMap<String, Arc<AtomicBool>>,
    gateway: wafi_http::client::Client,
    gateway_token: String,
    state_path: PathBuf,
    persisted: Persisted,
    saved: Persisted,
    started: f64,
}

impl ControlLoop {
    pub fn new(
        shared: Arc<Shared>,
        actuators: Vec<Arc<ActuatorClient>>,
        gateway_token: String,
        state_path: PathBuf,
        persisted: Persisted,
    ) -> anyhow::Result<Self> {
        let is_loopback = crate::config::validate_service_url(
            "gateway_admin_url",
            &shared.config.gateway_admin_url,
        )?;
        let fast_poll = actuators
            .iter()
            .map(|a| (a.name.clone(), Arc::new(AtomicBool::new(true))))
            .collect();
        Ok(Self {
            actuators: actuators.into_iter().map(|a| (a.name.clone(), a)).collect(),
            fast_poll,
            gateway: wafi_http::client::Client::builder()
                .https_only(!is_loopback)
                .redirect(wafi_http::client::Redirect::none())
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()?,
            gateway_token,
            state_path,
            saved: persisted.clone(),
            persisted,
            shared,
            started: unix_now(),
        })
    }

    pub fn spawn_pollers(&self) {
        for (name, client) in &self.actuators {
            spawn_poller(
                self.shared.clone(),
                client.clone(),
                self.fast_poll[name].clone(),
            );
        }
    }

    /// Act only after heartbeats had time to arrive and every actuator
    /// reported once, so running nodes are adopted rather than replaced.
    fn ready_to_act(&self, now: f64) -> bool {
        let timing = &self.shared.config.timing;
        if now - self.started < (timing.heartbeat_timeout_secs + 2) as f64 {
            return false;
        }
        let states = self.shared.actuator_states.lock().unwrap();
        self.actuators.keys().all(|a| states.contains_key(a)) || now - self.started > 180.0
    }

    pub async fn run(mut self) {
        let epoch = self.persisted.epoch;
        self.shared.metrics.epoch.set(epoch as i64);
        let tracks: Arc<Mutex<HashMap<String, PushTrack>>> = Arc::new(Mutex::new(HashMap::new()));
        let mut generated: HashMap<String, (u64, DesiredMap)> = HashMap::new();
        let mut table_counter = 0u64;
        let mut last_table: Option<Vec<GatewayNode>> = None;
        let mut last_table_push = 0f64;
        let gateway_in_flight = Arc::new(AtomicBool::new(false));
        let mut degraded_since: HashMap<String, f64> = HashMap::new();
        let mut tick =
            tokio::time::interval(Duration::from_millis(self.shared.config.timing.tick_ms));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = self.shared.wake.notified() => {}
            }
            let now = unix_now();
            if !self.ready_to_act(now) {
                continue;
            }
            let obs = observations(&self.shared);
            let plan = planner::plan(
                &self.shared.config,
                &obs,
                &mut self.persisted.planner,
                now,
                &mut || wafi_common::rand::f64(),
            );
            self.record_events(&plan);

            // Desired state: new generation whenever an actuator's map changes.
            for (name, desired) in &plan.desired {
                if generated.get(name).is_none_or(|(_, map)| map != desired) {
                    self.persisted.generation += 1;
                    generated.insert(name.clone(), (self.persisted.generation, desired.clone()));
                }
            }
            // The generation must be durable before anyone sees it.
            self.save_if_changed();
            for (name, (generation, desired)) in &generated {
                let due = {
                    let mut tracks = tracks.lock().unwrap();
                    let track = tracks.entry(name.clone()).or_default();
                    let stale = track.acked_generation != *generation
                        || now - track.acked_at
                            > self.shared.config.timing.desired_repush_secs as f64;
                    let due = !track.in_flight && stale && now - track.failed_at > 10.0;
                    if due {
                        track.in_flight = true;
                    }
                    due
                };
                if due {
                    self.push_desired(name, epoch, *generation, desired.clone(), tracks.clone());
                }
            }

            // Routing table.
            if last_table.as_ref() != Some(&plan.table) {
                table_counter += 1;
                last_table = Some(plan.table.clone());
                last_table_push = 0.0;
            }
            if now - last_table_push > 10.0 && !gateway_in_flight.swap(true, Ordering::SeqCst) {
                last_table_push = now;
                let table = NodeTable {
                    version: table_version(epoch, table_counter),
                    nodes: plan.table.clone(),
                };
                self.push_table(table, gateway_in_flight.clone());
            }

            self.update_metrics(&plan, now, &mut degraded_since);
            self.update_status(&plan, &obs, now);
            for (actuator, fast) in &self.fast_poll {
                let transitioning = self.shared.config.nodes.iter().any(|n| {
                    &n.actuator == actuator
                        && matches!(
                            plan.statuses.get(&n.id),
                            Some(NodeStatus::Booting | NodeStatus::Draining | NodeStatus::Retiring)
                        )
                });
                fast.store(transitioning, Ordering::Relaxed);
            }
            self.save_if_changed();
        }
    }

    fn save_if_changed(&mut self) {
        if self.persisted != self.saved {
            match self.persisted.save(&self.state_path) {
                Ok(()) => self.saved = self.persisted.clone(),
                Err(e) => {
                    tracing::error!(error = %format!("{e:#}"), "failed to persist controller state")
                }
            }
        }
    }

    fn push_desired(
        &self,
        name: &str,
        epoch: u64,
        generation: u64,
        vms: DesiredMap,
        tracks: Arc<Mutex<HashMap<String, PushTrack>>>,
    ) {
        let client = self.actuators[name].clone();
        let shared = self.shared.clone();
        let name = name.to_string();
        tokio::spawn(async move {
            let request = DesiredRequest {
                epoch,
                generation,
                vms,
            };
            let result = client.put_desired(&request).await;
            let mut tracks = tracks.lock().unwrap();
            let track = tracks.entry(name.clone()).or_default();
            track.in_flight = false;
            match result {
                Ok(states) => {
                    track.acked_generation = generation;
                    track.acked_at = unix_now();
                    shared
                        .actuator_states
                        .lock()
                        .unwrap()
                        .insert(name.clone(), (states, unix_now()));
                    tracing::info!(actuator = %name, generation, "desired state accepted");
                }
                Err(e) => {
                    track.failed_at = unix_now();
                    shared
                        .metrics
                        .actuator_errors
                        .with_label_values(&[name.as_str(), "desired"])
                        .inc();
                    if matches!(e, PushError::Fenced(_)) {
                        tracing::error!(actuator = %name, error = %e, "actuator rejected this controller epoch; another controller is newer");
                    } else {
                        tracing::warn!(actuator = %name, error = %e, "desired push failed");
                    }
                }
            }
        });
    }

    fn push_table(&self, table: NodeTable, in_flight: Arc<AtomicBool>) {
        let url = format!(
            "{}/admin/v1/nodes",
            self.shared.config.gateway_admin_url.trim_end_matches('/')
        );
        let client = self.gateway.clone();
        let token = self.gateway_token.clone();
        tokio::spawn(async move {
            let result = client
                .put(&url)
                .bearer_auth(&token)
                .json(&table)
                .send()
                .await;
            match result {
                Ok(resp) if resp.status().is_success() => {}
                Ok(resp) => {
                    tracing::warn!(status = %resp.status(), version = table.version, "gateway rejected node table")
                }
                Err(e) => tracing::warn!(error = %e, "gateway unreachable"),
            }
            in_flight.store(false, Ordering::SeqCst);
        });
    }

    fn record_events(&self, plan: &Plan) {
        let m = &self.shared.metrics;
        for event in &plan.events {
            match event {
                Event::Eviction {
                    node,
                    region,
                    event_type,
                } => {
                    m.evictions
                        .with_label_values(&[region.as_str(), event_type.as_str()])
                        .inc();
                    tracing::warn!(
                        node,
                        region,
                        event_type,
                        "node draining after eviction notice"
                    );
                }
                Event::StartFailure {
                    node,
                    region,
                    class,
                    code,
                } => {
                    let class = class
                        .map(|c| format!("{c:?}").to_lowercase())
                        .unwrap_or_else(|| "unknown".into());
                    m.start_failures
                        .with_label_values(&[region.as_str(), class.as_str()])
                        .inc();
                    tracing::warn!(
                        node,
                        region,
                        class,
                        code = code.as_deref().unwrap_or(""),
                        "VM start failed"
                    );
                }
                Event::BootTimeout { node, region } => {
                    m.node_failures
                        .with_label_values(&[region.as_str(), "boot_timeout"])
                        .inc();
                    tracing::warn!(node, region, "node did not become ready in time; replacing");
                }
                Event::Unhealthy { node, region } => {
                    m.node_failures
                        .with_label_values(&[region.as_str(), "unhealthy"])
                        .inc();
                    tracing::warn!(node, region, "node stopped serving; replacing");
                }
                Event::Selected {
                    node,
                    region,
                    model,
                } => tracing::info!(node, region, model, "node selected"),
                Event::Retired { node } => tracing::info!(node, "node retiring"),
            }
        }
    }

    fn update_metrics(&self, plan: &Plan, now: f64, degraded_since: &mut HashMap<String, f64>) {
        let m = &self.shared.metrics;
        m.node_status.reset();
        for node in &self.shared.config.nodes {
            if let Some(status) = plan.statuses.get(&node.id) {
                m.node_status
                    .with_label_values(&[node.id.as_str(), node.region.as_str(), status.as_str()])
                    .set(1);
            }
        }
        for (model, summary) in &plan.models {
            m.model_target
                .with_label_values(&[model.as_str()])
                .set(summary.target as i64);
            m.model_ready
                .with_label_values(&[model.as_str()])
                .set(summary.ready as i64);
            m.model_selected
                .with_label_values(&[model.as_str()])
                .set(summary.selected as i64);
            if summary.ready < summary.target {
                degraded_since.entry(model.clone()).or_insert(now);
            } else if let Some(since) = degraded_since.remove(model) {
                m.recovery_seconds.observe(now - since);
                tracing::info!(model, seconds = now - since, "model back at replica target");
            }
        }
        m.backoff_active.reset();
        for (scope, backoff) in &self.persisted.planner.backoffs {
            m.backoff_active
                .with_label_values(&[scope.as_str()])
                .set(i64::from(backoff.until > now));
        }
    }

    fn update_status(&self, plan: &Plan, obs: &HashMap<String, Observation>, now: f64) {
        let nodes: Vec<_> = self
            .shared
            .config
            .nodes
            .iter()
            .map(|n| {
                let o = obs.get(&n.id);
                json!({
                    "id": n.id, "region": n.region, "model": n.model, "actuator": n.actuator,
                    "status": plan.statuses.get(&n.id).map(|s| s.as_str()),
                    "power": o.and_then(|o| o.power),
                    "desired": plan.desired.get(&n.actuator).and_then(|d| d.get(n.vm_name())),
                    "heartbeat_age_secs": o.and_then(|o| o.heartbeat.as_ref()).map(|h| (now - h.at).round()),
                    "last_action": o.and_then(|o| o.last_action.clone()),
                })
            })
            .collect();
        let backoffs: BTreeMap<_, _> = self
            .persisted
            .planner
            .backoffs
            .iter()
            .filter(|(_, b)| b.until > now)
            .map(|(k, b)| (k.clone(), (b.until - now).round()))
            .collect();
        let models: BTreeMap<_, _> = plan
            .models
            .iter()
            .map(|(k, s)| {
                (
                    k.clone(),
                    json!({"target": s.target, "selected": s.selected, "ready": s.ready}),
                )
            })
            .collect();
        *self.shared.status.lock().unwrap() = json!({
            "epoch": self.persisted.epoch,
            "generation": self.persisted.generation,
            "models": models,
            "nodes": nodes,
            "backoff_remaining_secs": backoffs,
        });
    }
}
