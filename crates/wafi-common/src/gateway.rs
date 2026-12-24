//! Controller → gateway: the routable node table.

use serde::{Deserialize, Serialize};

/// How the gateway may use a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteState {
    /// Accepts new requests.
    Ready,
    /// Finishing in-flight requests only (eviction notice received).
    Draining,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayNode {
    pub id: String,
    pub region: String,
    pub model: String,
    /// Base URL of the OpenAI-compatible backend, without the `/v1` suffix.
    pub base_url: String,
    pub state: RouteState,
}

/// The complete set of routable nodes. The controller always sends the whole
/// table; the gateway rejects versions older than the one it holds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeTable {
    pub version: u64,
    pub nodes: Vec<GatewayNode>,
}

/// Version numbers embed the controller epoch in the high 32 bits so a
/// restarted controller (new epoch) always supersedes tables from older runs.
pub fn table_version(epoch: u64, counter: u64) -> u64 {
    (epoch << 32) | (counter & 0xffff_ffff)
}
