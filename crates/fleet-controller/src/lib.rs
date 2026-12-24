//! Fleet controller: keeps each model at its replica target across Spot
//! regions and tenants by steering per-tenant actuators and the gateway.

pub mod actuator;
pub mod config;
pub mod metrics;
pub mod persist;
pub mod planner;
pub mod runtime;
pub mod server;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use fleet_common::actuator::StatesResponse;
use tokio::sync::Notify;

use crate::config::Config;
use crate::metrics::Metrics;
use crate::planner::ReceivedHeartbeat;

/// State shared between the HTTP servers, pollers, and the control loop.
pub struct Shared {
    pub config: Config,
    pub node_by_ip: HashMap<IpAddr, String>,
    pub heartbeats: Mutex<HashMap<String, ReceivedHeartbeat>>,
    /// Latest states per actuator, with the local time they were received.
    pub actuator_states: Mutex<HashMap<String, (StatesResponse, f64)>>,
    /// Wakes the control loop early (eviction notices, readiness changes).
    pub wake: Notify,
    pub status: Mutex<serde_json::Value>,
    pub metrics: Metrics,
}

impl Shared {
    pub fn new(config: Config) -> Self {
        let node_by_ip = config
            .nodes
            .iter()
            .map(|n| (n.tunnel_ip, n.id.clone()))
            .collect();
        Self {
            config,
            node_by_ip,
            heartbeats: Mutex::new(HashMap::new()),
            actuator_states: Mutex::new(HashMap::new()),
            wake: Notify::new(),
            status: Mutex::new(serde_json::Value::Null),
            metrics: Metrics::new(),
        }
    }
}
