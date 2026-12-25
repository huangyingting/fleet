//! Capacity planning: a pure function from observations and remembered state
//! to desired VM power states and the gateway's node table.
//!
//! Rules:
//! * Each model keeps `replicas` nodes selected. Selected nodes stay selected
//!   (stickiness) until they fail; capacity is never moved back eagerly.
//! * New capacity is spread across regions and skips regions/quota scopes in
//!   backoff. Evictions and capacity failures put a region in backoff.
//! * A node with an eviction notice drains: it leaves the routing table for
//!   new requests and is omitted from desired state so nobody deallocates it
//!   while it finishes in-flight work.
//! * A deselected node that is still serving retires: it drains for a grace
//!   period before it is deallocated.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use wafi_common::actuator::{
    ActionKind, ActionRecord, ActionStatus, DesiredPower, ErrorClass, PowerState,
};
use wafi_common::agent::Heartbeat;
use wafi_common::gateway::{GatewayNode, RouteState};

use crate::config::{Config, NodeConfig, Timing};

/// Everything the controller currently knows about one node.
#[derive(Clone, Debug, Default)]
pub struct Observation {
    pub power: Option<PowerState>,
    pub power_observed_at: f64,
    pub last_action: Option<ActionRecord>,
    pub heartbeat: Option<ReceivedHeartbeat>,
}

#[derive(Clone, Debug)]
pub struct ReceivedHeartbeat {
    pub heartbeat: Heartbeat,
    pub at: f64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Draining {
    pub since: f64,
    pub boot_id: String,
    pub event_type: String,
}

/// Per-node planner memory, persisted across controller restarts.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct NodeMemory {
    pub selected_since: Option<f64>,
    /// Since when a selected node has been continuously unready.
    pub unready_since: Option<f64>,
    /// Became ready at least once during the current selection.
    pub was_ready: bool,
    pub draining: Option<Draining>,
    pub retiring_since: Option<f64>,
    pub backoff_until: f64,
    /// Timestamp of the last failed action already acted upon.
    pub seen_failure_at: f64,
    /// Timestamp when the last eviction notice was accepted for this node.
    #[serde(default)]
    pub last_eviction_at: f64,
    /// Guards against a compromised node fabricating repeated eviction notices
    /// (or rotating `boot_id`) to stay out of deallocation or repeatedly
    /// escalate regional backoff: cleared only when the actuator confirms the
    /// VM actually powered down after `last_eviction_at`.
    #[serde(default)]
    pub eviction_requires_power_cycle: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Backoff {
    pub until: f64,
    pub level: u32,
    pub last_event: f64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PlannerState {
    pub nodes: BTreeMap<String, NodeMemory>,
    /// Keys: `region:<region>` and `quota:<actuator>:<region>`.
    pub backoffs: BTreeMap<String, Backoff>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    Ready,
    Booting,
    Draining,
    Retiring,
    Down,
    BackedOff,
    Unknown,
}

impl NodeStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            NodeStatus::Ready => "ready",
            NodeStatus::Booting => "booting",
            NodeStatus::Draining => "draining",
            NodeStatus::Retiring => "retiring",
            NodeStatus::Down => "down",
            NodeStatus::BackedOff => "backed_off",
            NodeStatus::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Eviction {
        node: String,
        region: String,
        event_type: String,
    },
    StartFailure {
        node: String,
        region: String,
        class: Option<ErrorClass>,
        code: Option<String>,
    },
    BootTimeout {
        node: String,
        region: String,
    },
    Unhealthy {
        node: String,
        region: String,
    },
    Selected {
        node: String,
        region: String,
        model: String,
    },
    Retired {
        node: String,
    },
}

#[derive(Clone, Debug, Default)]
pub struct ModelSummary {
    pub target: usize,
    pub selected: usize,
    pub ready: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Plan {
    /// actuator → VM name → desired power. VMs absent are left alone.
    pub desired: BTreeMap<String, BTreeMap<String, DesiredPower>>,
    pub table: Vec<GatewayNode>,
    pub statuses: BTreeMap<String, NodeStatus>,
    pub models: BTreeMap<String, ModelSummary>,
    pub events: Vec<Event>,
}

fn region_key(region: &str) -> String {
    format!("region:{region}")
}

fn quota_key(actuator: &str, region: &str) -> String {
    format!("quota:{actuator}:{region}")
}

fn in_backoff(state: &PlannerState, key: &str, now: f64) -> bool {
    state.backoffs.get(key).is_some_and(|b| b.until > now)
}

/// Escalating, jittered backoff. `jitter` returns values in [0, 1).
fn bump(
    state: &mut PlannerState,
    key: String,
    now: f64,
    timing: &Timing,
    jitter: &mut dyn FnMut() -> f64,
) {
    let entry = state.backoffs.entry(key).or_default();
    let level = if entry.last_event > 0.0
        && now - entry.last_event < timing.region_backoff_reset_secs as f64
    {
        entry.level + 1
    } else {
        0
    };
    let base = (timing.region_backoff_initial_secs as f64 * 2f64.powi(level.min(16) as i32))
        .min(timing.region_backoff_max_secs as f64);
    let duration = base * (0.8 + 0.4 * jitter());
    entry.until = entry.until.max(now + duration);
    entry.level = level;
    entry.last_event = now;
}

fn deselect(mem: &mut NodeMemory) {
    mem.selected_since = None;
    mem.unready_since = None;
    mem.was_ready = false;
}

pub fn plan(
    config: &Config,
    observations: &HashMap<String, Observation>,
    state: &mut PlannerState,
    now: f64,
    jitter: &mut dyn FnMut() -> f64,
) -> Plan {
    let timing = &config.timing;
    let mut events = Vec::new();
    let empty = Observation::default();
    let mut ready: HashMap<&str, bool> = HashMap::new();
    let mut fresh_heartbeat: HashMap<&str, bool> = HashMap::new();

    // Drop memory for nodes removed from configuration.
    state
        .nodes
        .retain(|id, _| config.nodes.iter().any(|n| &n.id == id));

    // Phase 1: fold observations into node memory.
    for node in &config.nodes {
        let obs = observations.get(&node.id).unwrap_or(&empty);
        let hb = obs
            .heartbeat
            .as_ref()
            .filter(|h| now - h.at <= timing.heartbeat_timeout_secs as f64)
            .map(|h| &h.heartbeat);
        fresh_heartbeat.insert(&node.id, hb.is_some());
        let mut region_events: Vec<String> = Vec::new();
        let mem = state.nodes.entry(node.id.clone()).or_default();

        if mem.eviction_requires_power_cycle
            && obs.power.is_some_and(PowerState::is_down)
            && obs.power_observed_at > mem.last_eviction_at
        {
            mem.eviction_requires_power_cycle = false;
        }

        if let Some(hb) = hb
            && let Some(notice) = &hb.eviction
            && mem.draining.is_none()
            && !mem.eviction_requires_power_cycle
            && crate::config::is_allowed_eviction_type(
                &notice.event_type,
                config.allow_simulated_evictions,
            )
        {
            mem.draining = Some(Draining {
                since: now,
                boot_id: hb.boot_id.clone(),
                event_type: notice.event_type.clone(),
            });
            mem.last_eviction_at = now;
            mem.eviction_requires_power_cycle = true;
            mem.retiring_since = None;
            deselect(mem);
            events.push(Event::Eviction {
                node: node.id.clone(),
                region: node.region.clone(),
                event_type: notice.event_type.clone(),
            });
            // Spot reclaim signals a capacity shortage in the region.
            if notice.event_type == "Preempt"
                || (config.allow_simulated_evictions && notice.event_type == "Simulated")
            {
                region_events.push(region_key(&node.region));
            }
        }

        if let Some(draining) = &mem.draining {
            let powered_down = obs.power.is_some_and(PowerState::is_down)
                && obs.power_observed_at > draining.since;
            let rebooted =
                hb.is_some_and(|h| h.boot_id != draining.boot_id && h.eviction.is_none());
            let stale = now - draining.since > timing.boot_timeout_secs as f64;
            if powered_down || rebooted || stale {
                mem.draining = None;
                if stale && !powered_down && !rebooted {
                    mem.backoff_until =
                        mem.backoff_until.max(now + timing.node_backoff_secs as f64);
                }
            }
        }

        if let Some(action) = &obs.last_action
            && action.kind == ActionKind::Start
            && action.status == ActionStatus::Failed
            && action.at > mem.seen_failure_at
        {
            mem.seen_failure_at = action.at;
            match action.error_class {
                Some(ErrorClass::Capacity) => region_events.push(region_key(&node.region)),
                Some(ErrorClass::Quota) => {
                    region_events.push(quota_key(&node.actuator, &node.region))
                }
                _ => mem.backoff_until = now + timing.node_backoff_secs as f64,
            }
            if mem.selected_since.is_some() {
                deselect(mem);
            }
            events.push(Event::StartFailure {
                node: node.id.clone(),
                region: node.region.clone(),
                class: action.error_class,
                code: action.error_code.clone(),
            });
        }

        let is_ready =
            mem.draining.is_none() && hb.is_some_and(|h| h.ready && h.eviction.is_none());
        ready.insert(&node.id, is_ready);

        if mem.selected_since.is_some() {
            if is_ready {
                mem.unready_since = None;
                mem.was_ready = true;
            } else {
                let since = *mem.unready_since.get_or_insert(now);
                let limit = if mem.was_ready {
                    timing.unhealthy_timeout_secs
                } else {
                    timing.boot_timeout_secs
                };
                if now - since > limit as f64 {
                    events.push(if mem.was_ready {
                        Event::Unhealthy {
                            node: node.id.clone(),
                            region: node.region.clone(),
                        }
                    } else {
                        Event::BootTimeout {
                            node: node.id.clone(),
                            region: node.region.clone(),
                        }
                    });
                    mem.backoff_until = now + timing.node_backoff_secs as f64;
                    deselect(mem);
                }
            }
        }

        for key in region_events {
            bump(state, key, now, timing, jitter);
        }
    }

    // Phase 2: choose which nodes each model runs on.
    let mut models = BTreeMap::new();
    for model in &config.models {
        let nodes: Vec<&NodeConfig> = config
            .nodes
            .iter()
            .filter(|n| n.model == model.name)
            .collect();
        let healthy_member = |state: &PlannerState, n: &NodeConfig| {
            let mem = &state.nodes[&n.id];
            mem.draining.is_none() && mem.backoff_until <= now
        };
        // Adopt nodes that serve but are not selected (e.g. after state loss).
        for n in &nodes {
            let adopt = ready[n.id.as_str()] && healthy_member(state, n);
            let mem = state.nodes.get_mut(&n.id).unwrap();
            if adopt && mem.selected_since.is_none() && mem.retiring_since.is_none() {
                mem.selected_since = Some(now);
                mem.was_ready = true;
            }
        }
        let mut active: Vec<&NodeConfig> = nodes
            .iter()
            .copied()
            .filter(|n| healthy_member(state, n) && state.nodes[&n.id].selected_since.is_some())
            .collect();
        active.sort_by(|a, b| {
            let (ma, mb) = (&state.nodes[&a.id], &state.nodes[&b.id]);
            ready[b.id.as_str()]
                .cmp(&ready[a.id.as_str()])
                .then(b.priority.cmp(&a.priority))
                .then(
                    ma.selected_since
                        .partial_cmp(&mb.selected_since)
                        .unwrap_or(std::cmp::Ordering::Equal),
                )
                .then(a.id.cmp(&b.id))
        });

        if active.len() > model.replicas {
            for extra in active.split_off(model.replicas) {
                let is_ready = ready[extra.id.as_str()];
                let mem = state.nodes.get_mut(&extra.id).unwrap();
                deselect(mem);
                if is_ready {
                    mem.retiring_since = Some(now);
                }
                events.push(Event::Retired {
                    node: extra.id.clone(),
                });
            }
        }

        while active.len() < model.replicas {
            let candidate = nodes
                .iter()
                .copied()
                .filter(|n| !active.iter().any(|a| a.id == n.id) && healthy_member(state, n))
                .filter(|n| {
                    let retiring =
                        state.nodes[&n.id].retiring_since.is_some() && ready[n.id.as_str()];
                    retiring
                        || (!in_backoff(state, &region_key(&n.region), now)
                            && !in_backoff(state, &quota_key(&n.actuator, &n.region), now))
                })
                .min_by(|a, b| {
                    let retiring = |n: &NodeConfig| {
                        state.nodes[&n.id].retiring_since.is_some() && ready[n.id.as_str()]
                    };
                    let used =
                        |n: &NodeConfig| active.iter().filter(|x| x.region == n.region).count();
                    retiring(b)
                        .cmp(&retiring(a))
                        .then(used(a).cmp(&used(b)))
                        .then(b.priority.cmp(&a.priority))
                        .then(a.id.cmp(&b.id))
                });
            let Some(candidate) = candidate else { break };
            let mem = state.nodes.get_mut(&candidate.id).unwrap();
            let was_retiring = mem.retiring_since.take().is_some();
            mem.selected_since = Some(now);
            // The boot clock starts at selection.
            mem.unready_since = (!was_retiring).then_some(now);
            mem.was_ready = was_retiring;
            events.push(Event::Selected {
                node: candidate.id.clone(),
                region: candidate.region.clone(),
                model: model.name.clone(),
            });
            active.push(candidate);
        }

        models.insert(
            model.name.clone(),
            ModelSummary {
                target: model.replicas,
                selected: active.len(),
                ready: active.iter().filter(|n| ready[n.id.as_str()]).count(),
            },
        );
    }

    // Phase 3: desired power, routing table, statuses.
    let mut plan = Plan {
        models,
        ..Default::default()
    };
    for node in &config.nodes {
        let obs = observations.get(&node.id).unwrap_or(&empty);
        let is_ready = ready[node.id.as_str()];
        let mem = state.nodes.get_mut(&node.id).unwrap();
        let desired = if mem.draining.is_some() {
            None
        } else if mem.selected_since.is_some() {
            Some(DesiredPower::Running)
        } else if let Some(since) = mem.retiring_since {
            if is_ready && now - since < timing.retire_grace_secs as f64 {
                None
            } else {
                mem.retiring_since = None;
                Some(DesiredPower::Deallocated)
            }
        } else {
            Some(DesiredPower::Deallocated)
        };
        if let Some(desired) = desired {
            plan.desired
                .entry(node.actuator.clone())
                .or_default()
                .insert(node.vm_name().to_string(), desired);
        } else {
            plan.desired.entry(node.actuator.clone()).or_default();
        }

        let serving =
            fresh_heartbeat[node.id.as_str()] && obs.power != Some(PowerState::Deallocated);
        let route = if mem.selected_since.is_some() && is_ready {
            Some(RouteState::Ready)
        } else if serving && (mem.draining.is_some() || mem.retiring_since.is_some()) {
            Some(RouteState::Draining)
        } else {
            None
        };
        if let Some(state) = route {
            plan.table.push(GatewayNode {
                id: node.id.clone(),
                region: node.region.clone(),
                model: node.model.clone(),
                base_url: node.base_url(),
                state,
            });
        }

        let status = if mem.draining.is_some() {
            NodeStatus::Draining
        } else if mem.retiring_since.is_some() {
            NodeStatus::Retiring
        } else if mem.selected_since.is_some() && is_ready {
            NodeStatus::Ready
        } else if mem.selected_since.is_some() {
            NodeStatus::Booting
        } else if mem.backoff_until > now {
            NodeStatus::BackedOff
        } else if obs.power.is_some_and(PowerState::is_down) {
            NodeStatus::Down
        } else {
            NodeStatus::Unknown
        };
        plan.statuses.insert(node.id.clone(), status);
    }
    plan.events = events;
    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ActuatorConfig, ModelConfig};
    use wafi_common::agent::EvictionNotice;

    fn node(id: &str, region: &str, priority: i32, ip: u8) -> NodeConfig {
        NodeConfig {
            id: id.into(),
            actuator: format!("act-{region}"),
            vm: None,
            region: region.into(),
            model: "m".into(),
            tunnel_ip: format!("10.77.1.{ip}").parse().unwrap(),
            backend_port: 8000,
            priority,
        }
    }

    fn config(nodes: Vec<NodeConfig>, replicas: usize) -> Config {
        let mut actuators: Vec<String> = nodes.iter().map(|n| n.actuator.clone()).collect();
        actuators.sort();
        actuators.dedup();
        Config {
            agent_listen: "127.0.0.1:0".parse().unwrap(),
            admin_listen: "127.0.0.1:0".parse().unwrap(),
            state_file: "unused".into(),
            artifacts_dir: None,
            gateway_admin_url: String::new(),
            gateway_admin_token_file: "unused".into(),
            allow_simulated_evictions: false,
            timing: Timing::default(),
            actuators: actuators
                .into_iter()
                .map(|name| ActuatorConfig {
                    name,
                    url: String::new(),
                    key_file: "unused".into(),
                })
                .collect(),
            models: vec![ModelConfig {
                name: "m".into(),
                replicas,
            }],
            nodes,
        }
    }

    fn heartbeat(
        id: &str,
        ready: bool,
        boot: &str,
        eviction: Option<&str>,
        at: f64,
    ) -> ReceivedHeartbeat {
        ReceivedHeartbeat {
            heartbeat: Heartbeat {
                node_id: id.into(),
                boot_id: boot.into(),
                agent_version: "test".into(),
                backend_healthy: ready,
                ready: ready && eviction.is_none(),
                eviction: eviction.map(|t| EvictionNotice {
                    event_id: "e".into(),
                    event_type: t.into(),
                    not_before: String::new(),
                }),
            },
            at,
        }
    }

    fn ready_obs(id: &str, now: f64) -> Observation {
        Observation {
            power: Some(PowerState::Running),
            power_observed_at: now,
            heartbeat: Some(heartbeat(id, true, "boot1", None, now)),
            ..Default::default()
        }
    }

    fn no_jitter() -> impl FnMut() -> f64 {
        || 0.5
    }

    fn running(plan: &Plan, node: &NodeConfig) -> Option<DesiredPower> {
        plan.desired
            .get(&node.actuator)
            .and_then(|m| m.get(&node.id))
            .copied()
    }

    #[test]
    fn initial_selection_spreads_across_regions() {
        let nodes = vec![
            node("a1", "jpe", 10, 1),
            node("a2", "jpe", 10, 2),
            node("b1", "sea", 0, 3),
        ];
        let cfg = config(nodes.clone(), 2);
        let mut state = PlannerState::default();
        let plan = plan(&cfg, &HashMap::new(), &mut state, 1000.0, &mut no_jitter());
        assert_eq!(running(&plan, &nodes[0]), Some(DesiredPower::Running));
        assert_eq!(running(&plan, &nodes[1]), Some(DesiredPower::Deallocated));
        assert_eq!(running(&plan, &nodes[2]), Some(DesiredPower::Running));
        assert!(plan.table.is_empty(), "nothing is ready yet");
        assert_eq!(plan.models["m"].selected, 2);
    }

    #[test]
    fn ready_nodes_are_routed() {
        let nodes = vec![node("a1", "jpe", 0, 1), node("b1", "sea", 0, 2)];
        let cfg = config(nodes, 2);
        let mut state = PlannerState::default();
        plan(&cfg, &HashMap::new(), &mut state, 1000.0, &mut no_jitter());
        let obs: HashMap<_, _> = [
            ("a1".to_string(), ready_obs("a1", 1010.0)),
            ("b1".to_string(), ready_obs("b1", 1010.0)),
        ]
        .into();
        let plan = plan(&cfg, &obs, &mut state, 1010.0, &mut no_jitter());
        assert_eq!(plan.table.len(), 2);
        assert!(plan.table.iter().all(|n| n.state == RouteState::Ready));
        assert_eq!(plan.table[0].base_url, "http://10.77.1.1:8000");
        assert_eq!(plan.models["m"].ready, 2);
    }

    #[test]
    fn eviction_drains_and_replaces_in_another_region() {
        let nodes = vec![
            node("a1", "jpe", 10, 1),
            node("a2", "jpe", 10, 2),
            node("b1", "sea", 0, 3),
        ];
        let cfg = config(nodes.clone(), 1);
        let mut state = PlannerState::default();
        let mut obs: HashMap<String, Observation> = HashMap::new();
        plan(&cfg, &obs, &mut state, 1000.0, &mut no_jitter());
        obs.insert("a1".into(), ready_obs("a1", 1010.0));
        let p = plan(&cfg, &obs, &mut state, 1010.0, &mut no_jitter());
        assert_eq!(p.table.len(), 1);

        // Eviction notice arrives.
        obs.get_mut("a1").unwrap().heartbeat =
            Some(heartbeat("a1", true, "boot1", Some("Preempt"), 1020.0));
        let p = plan(&cfg, &obs, &mut state, 1020.0, &mut no_jitter());
        assert!(p.events.iter().any(|e| matches!(e, Event::Eviction { .. })));
        assert_eq!(
            p.table,
            vec![GatewayNode {
                id: "a1".into(),
                region: "jpe".into(),
                model: "m".into(),
                base_url: "http://10.77.1.1:8000".into(),
                state: RouteState::Draining,
            }]
        );
        assert_eq!(
            running(&p, &nodes[0]),
            None,
            "draining node must be left alone"
        );
        // a2 shares the evicted region, so the replacement goes to sea.
        assert_eq!(running(&p, &nodes[1]), Some(DesiredPower::Deallocated));
        assert_eq!(running(&p, &nodes[2]), Some(DesiredPower::Running));
        assert!(in_backoff(&state, "region:jpe", 1021.0));

        // The VM is gone: draining ends and it is desired deallocated.
        obs.insert(
            "a1".into(),
            Observation {
                power: Some(PowerState::Deallocated),
                power_observed_at: 1060.0,
                ..Default::default()
            },
        );
        let p = plan(&cfg, &obs, &mut state, 1060.0, &mut no_jitter());
        assert!(p.table.is_empty());
        assert_eq!(running(&p, &nodes[0]), Some(DesiredPower::Deallocated));
        assert_eq!(p.statuses["a1"], NodeStatus::Down);
    }

    #[test]
    fn capacity_failure_moves_to_other_region() {
        let nodes = vec![node("a1", "jpe", 10, 1), node("b1", "sea", 0, 2)];
        let cfg = config(nodes.clone(), 1);
        let mut state = PlannerState::default();
        let mut obs: HashMap<String, Observation> = HashMap::new();
        let p = plan(&cfg, &obs, &mut state, 1000.0, &mut no_jitter());
        assert_eq!(running(&p, &nodes[0]), Some(DesiredPower::Running));
        obs.insert(
            "a1".into(),
            Observation {
                power: Some(PowerState::Deallocated),
                power_observed_at: 1030.0,
                last_action: Some(ActionRecord {
                    kind: ActionKind::Start,
                    at: 1005.0,
                    status: ActionStatus::Failed,
                    error_code: Some("OverconstrainedAllocationRequest".into()),
                    error_class: Some(ErrorClass::Capacity),
                    error_message: None,
                }),
                heartbeat: None,
            },
        );
        let p = plan(&cfg, &obs, &mut state, 1030.0, &mut no_jitter());
        assert_eq!(running(&p, &nodes[0]), Some(DesiredPower::Deallocated));
        assert_eq!(running(&p, &nodes[1]), Some(DesiredPower::Running));
        // The same failure is not counted twice.
        let level = state.backoffs["region:jpe"].level;
        plan(&cfg, &obs, &mut state, 1040.0, &mut no_jitter());
        assert_eq!(state.backoffs["region:jpe"].level, level);
    }

    #[test]
    fn quota_failure_backs_off_only_that_scope() {
        let nodes = vec![node("a1", "jpe", 10, 1)];
        let cfg = config(nodes, 1);
        let mut state = PlannerState::default();
        plan(&cfg, &HashMap::new(), &mut state, 1000.0, &mut no_jitter());
        let obs: HashMap<_, _> = [(
            "a1".to_string(),
            Observation {
                last_action: Some(ActionRecord {
                    kind: ActionKind::Start,
                    at: 1001.0,
                    status: ActionStatus::Failed,
                    error_code: Some("OperationNotAllowed".into()),
                    error_class: Some(ErrorClass::Quota),
                    error_message: None,
                }),
                ..Default::default()
            },
        )]
        .into();
        let p = plan(&cfg, &obs, &mut state, 1002.0, &mut no_jitter());
        assert!(in_backoff(&state, "quota:act-jpe:jpe", 1003.0));
        assert!(!in_backoff(&state, "region:jpe", 1003.0));
        assert_eq!(p.models["m"].selected, 0, "no other capacity available");
    }

    #[test]
    fn boot_timeout_backs_off_node() {
        let nodes = vec![node("a1", "jpe", 10, 1), node("b1", "sea", 0, 2)];
        let mut cfg = config(nodes.clone(), 1);
        cfg.timing.boot_timeout_secs = 100;
        let mut state = PlannerState::default();
        plan(&cfg, &HashMap::new(), &mut state, 1000.0, &mut no_jitter());
        plan(&cfg, &HashMap::new(), &mut state, 1050.0, &mut no_jitter());
        let p = plan(&cfg, &HashMap::new(), &mut state, 1101.0, &mut no_jitter());
        assert!(
            p.events
                .iter()
                .any(|e| matches!(e, Event::BootTimeout { .. }))
        );
        assert_eq!(running(&p, &nodes[0]), Some(DesiredPower::Deallocated));
        assert_eq!(running(&p, &nodes[1]), Some(DesiredPower::Running));
        assert_eq!(p.statuses["a1"], NodeStatus::BackedOff);
    }

    #[test]
    fn surplus_ready_node_retires_after_grace() {
        let nodes = vec![node("a1", "jpe", 10, 1), node("b1", "sea", 0, 2)];
        let mut cfg = config(nodes.clone(), 2);
        let mut state = PlannerState::default();
        plan(&cfg, &HashMap::new(), &mut state, 1000.0, &mut no_jitter());
        let obs: HashMap<_, _> = [
            ("a1".to_string(), ready_obs("a1", 1010.0)),
            ("b1".to_string(), ready_obs("b1", 1010.0)),
        ]
        .into();
        plan(&cfg, &obs, &mut state, 1010.0, &mut no_jitter());

        cfg.models[0].replicas = 1;
        let p = plan(&cfg, &obs, &mut state, 1011.0, &mut no_jitter());
        assert_eq!(
            running(&p, &nodes[1]),
            None,
            "retiring node keeps running during grace"
        );
        assert!(
            p.table
                .iter()
                .any(|n| n.id == "b1" && n.state == RouteState::Draining)
        );
        let obs: HashMap<_, _> = [
            ("a1".to_string(), ready_obs("a1", 1080.0)),
            ("b1".to_string(), ready_obs("b1", 1080.0)),
        ]
        .into();
        let p = plan(&cfg, &obs, &mut state, 1080.0, &mut no_jitter());
        assert_eq!(running(&p, &nodes[1]), Some(DesiredPower::Deallocated));
        assert!(p.table.iter().all(|n| n.id == "a1"));
    }

    #[test]
    fn adopts_ready_nodes_after_state_loss() {
        let nodes = vec![node("a1", "jpe", 0, 1), node("b1", "sea", 10, 2)];
        let cfg = config(nodes.clone(), 1);
        let mut state = PlannerState::default();
        let obs: HashMap<_, _> = [("a1".to_string(), ready_obs("a1", 1000.0))].into();
        let p = plan(&cfg, &obs, &mut state, 1000.0, &mut no_jitter());
        // a1 is serving; do not start the higher-priority b1 instead.
        assert_eq!(running(&p, &nodes[0]), Some(DesiredPower::Running));
        assert_eq!(running(&p, &nodes[1]), Some(DesiredPower::Deallocated));
        assert_eq!(p.table.len(), 1);
    }

    #[test]
    fn backoff_escalates_and_resets() {
        let timing = Timing::default();
        let mut state = PlannerState::default();
        bump(
            &mut state,
            "region:x".into(),
            1000.0,
            &timing,
            &mut no_jitter(),
        );
        let first = state.backoffs["region:x"].until - 1000.0;
        bump(
            &mut state,
            "region:x".into(),
            1100.0,
            &timing,
            &mut no_jitter(),
        );
        let second = state.backoffs["region:x"].until - 1100.0;
        assert_eq!(first, 120.0);
        assert_eq!(second, 240.0);
        bump(
            &mut state,
            "region:x".into(),
            1100.0 + 3601.0,
            &timing,
            &mut no_jitter(),
        );
        assert_eq!(state.backoffs["region:x"].level, 0);
    }

    #[test]
    fn rebooted_node_stops_draining() {
        let nodes = vec![node("a1", "jpe", 0, 1)];
        let cfg = config(nodes, 1);
        let mut state = PlannerState::default();
        let mut obs: HashMap<String, Observation> = HashMap::new();
        obs.insert(
            "a1".into(),
            Observation {
                heartbeat: Some(heartbeat("a1", true, "b1", Some("Reboot"), 1000.0)),
                ..Default::default()
            },
        );
        plan(&cfg, &obs, &mut state, 1000.0, &mut no_jitter());
        assert!(state.nodes["a1"].draining.is_some());
        assert!(
            !in_backoff(&state, "region:jpe", 1001.0),
            "maintenance reboots are not capacity events"
        );
        obs.insert(
            "a1".into(),
            Observation {
                heartbeat: Some(heartbeat("a1", true, "b2", None, 1100.0)),
                ..Default::default()
            },
        );
        let p = plan(&cfg, &obs, &mut state, 1100.0, &mut no_jitter());
        assert!(state.nodes["a1"].draining.is_none());
        assert_eq!(p.models["m"].ready, 1);
    }

    #[test]
    fn pass7_wave7d2_compromised_node_cannot_loop_evictions_or_escalate_backoff() {
        let nodes = vec![node("a1", "jpe", 0, 1), node("b1", "sea", 0, 2)];
        let cfg = config(nodes.clone(), 1);
        let mut state = PlannerState::default();

        // Initial genuine Preempt notice enters draining and bumps region:jpe once.
        let mut obs: HashMap<String, Observation> = HashMap::new();
        obs.insert(
            "a1".into(),
            Observation {
                power: Some(PowerState::Running),
                power_observed_at: 999.0,
                heartbeat: Some(heartbeat("a1", false, "boot-1", Some("Preempt"), 1000.0)),
                ..Default::default()
            },
        );
        let p1 = plan(&cfg, &obs, &mut state, 1000.0, &mut no_jitter());
        assert!(
            p1.events
                .iter()
                .any(|e| matches!(e, Event::Eviction { .. }))
        );
        assert_eq!(state.backoffs["region:jpe"].level, 0);
        let initial_since = state.nodes["a1"].draining.as_ref().unwrap().since;

        // Rotating boot_id while draining must NOT reset draining.since, emit another
        // eviction event, or escalate region:jpe backoff.
        for i in 2..=5 {
            let t = 1000.0 + (i as f64) * 10.0;
            obs.insert(
                "a1".into(),
                Observation {
                    power: Some(PowerState::Running),
                    power_observed_at: t,
                    heartbeat: Some(heartbeat(
                        "a1",
                        false,
                        &format!("boot-{i}"),
                        Some("Preempt"),
                        t,
                    )),
                    ..Default::default()
                },
            );
            let p = plan(&cfg, &obs, &mut state, t, &mut no_jitter());
            assert!(
                !p.events.iter().any(|e| matches!(e, Event::Eviction { .. })),
                "rotated boot_id must not re-trigger eviction"
            );
            assert_eq!(
                state.nodes["a1"].draining.as_ref().unwrap().since,
                initial_since
            );
            assert_eq!(state.backoffs["region:jpe"].level, 0);
        }

        // Once boot_timeout_secs elapses without actuator observing PowerState::is_down,
        // draining clears, a1 is forced to Deallocated, and a new Preempt notice is ignored.
        let after_stale = 1000.0 + cfg.timing.boot_timeout_secs as f64 + 5.0;
        obs.insert(
            "a1".into(),
            Observation {
                power: Some(PowerState::Running),
                power_observed_at: after_stale,
                heartbeat: Some(heartbeat(
                    "a1",
                    false,
                    "boot-99",
                    Some("Preempt"),
                    after_stale,
                )),
                ..Default::default()
            },
        );
        let p_stale = plan(&cfg, &obs, &mut state, after_stale, &mut no_jitter());
        assert!(state.nodes["a1"].draining.is_none());
        assert_eq!(
            running(&p_stale, &nodes[0]),
            Some(DesiredPower::Deallocated)
        );

        // Next tick with another rotated boot_id STILL cannot re-enter draining.
        obs.insert(
            "a1".into(),
            Observation {
                power: Some(PowerState::Running),
                power_observed_at: after_stale + 2.0,
                heartbeat: Some(heartbeat(
                    "a1",
                    false,
                    "boot-100",
                    Some("Preempt"),
                    after_stale + 2.0,
                )),
                ..Default::default()
            },
        );
        let p_next = plan(&cfg, &obs, &mut state, after_stale + 2.0, &mut no_jitter());
        assert!(state.nodes["a1"].draining.is_none());
        assert_eq!(running(&p_next, &nodes[0]), Some(DesiredPower::Deallocated));
        assert_eq!(state.backoffs["region:jpe"].level, 0);

        // Simulated eviction notices are ignored when allow_simulated_evictions = false.
        let mut sim_state = PlannerState::default();
        let mut sim_obs: HashMap<String, Observation> = HashMap::new();
        sim_obs.insert(
            "a1".into(),
            Observation {
                heartbeat: Some(heartbeat("a1", false, "b1", Some("Simulated"), 1000.0)),
                ..Default::default()
            },
        );
        let p_sim = plan(&cfg, &sim_obs, &mut sim_state, 1000.0, &mut no_jitter());
        assert!(sim_state.nodes["a1"].draining.is_none());
        assert!(
            !p_sim
                .events
                .iter()
                .any(|e| matches!(e, Event::Eviction { .. }))
        );
    }
}
