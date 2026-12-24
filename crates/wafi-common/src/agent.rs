//! Node agent → controller heartbeats.

use serde::{Deserialize, Serialize};

/// A platform maintenance event that will take the node away.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvictionNotice {
    pub event_id: String,
    /// Azure Scheduled Events type: `Preempt`, `Terminate`, `Reboot`, ... or
    /// `Simulated` for the local test trigger.
    pub event_type: String,
    /// RFC 1123 time after which the platform may act; empty when unknown.
    pub not_before: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub node_id: String,
    /// Kernel boot ID; changes on every boot so the controller can tell a
    /// restarted node from a continuously running one.
    pub boot_id: String,
    pub agent_version: String,
    pub backend_healthy: bool,
    /// True when the node can take new requests: backend healthy and no
    /// pending eviction.
    pub ready: bool,
    pub eviction: Option<EvictionNotice>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatAck {
    /// Interval the controller wants between heartbeats.
    pub interval_ms: u64,
}
