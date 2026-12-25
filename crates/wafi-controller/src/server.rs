//! Node-facing (tunnel) and loopback admin HTTP endpoints.

use std::net::SocketAddr;
use std::sync::Arc;

use http::{StatusCode, header};
use wafi_common::agent::{Heartbeat, HeartbeatAck};
use wafi_http::Body;
use wafi_http::router::{
    ConnectInfo, IntoResponse, Json, Path, Response, Router, State, get, post,
};

use crate::Shared;
use crate::planner::ReceivedHeartbeat;

pub fn agent_router(shared: Arc<Shared>) -> Router {
    Router::new()
        .route("/v1/agent/heartbeat", post(heartbeat))
        .route("/v1/artifacts/{name}", get(artifact))
        .with_state(shared)
}

pub fn admin_router(shared: Arc<Shared>) -> Router {
    Router::new()
        .route("/metrics", get(metrics))
        .route("/v1/status", get(status))
        .with_state(shared)
}

/// The tunnel authenticates peers cryptographically, so the source address
/// identifies the node.
fn peer_node(shared: &Shared, peer: SocketAddr) -> Option<&str> {
    shared
        .node_by_ip
        .get(&peer.ip().to_canonical())
        .map(String::as_str)
}

async fn heartbeat(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(hb): Json<Heartbeat>,
) -> Response {
    let Some(node_id) = peer_node(&shared, peer) else {
        tracing::warn!(%peer, "heartbeat from unknown address");
        return StatusCode::FORBIDDEN.into_response();
    };
    if node_id != hb.node_id {
        tracing::warn!(%peer, claimed = %hb.node_id, expected = node_id, "heartbeat node mismatch");
        return StatusCode::FORBIDDEN.into_response();
    }
    if !crate::config::is_valid_boot_id(&hb.boot_id) {
        tracing::warn!(%peer, node = node_id, "heartbeat has invalid boot_id");
        return StatusCode::BAD_REQUEST.into_response();
    }
    if let Some(eviction) = &hb.eviction
        && (!crate::config::is_allowed_eviction_type(
            &eviction.event_type,
            shared.config.allow_simulated_evictions,
        ) || eviction.event_id.len() > 128
            || eviction.not_before.len() > 64)
    {
        tracing::warn!(%peer, node = node_id, "heartbeat has invalid eviction notice");
        return StatusCode::BAD_REQUEST.into_response();
    }
    let wake = {
        let mut heartbeats = shared.heartbeats.lock().unwrap();
        let previous = heartbeats
            .get(node_id)
            .map(|r| (r.heartbeat.ready, r.heartbeat.eviction.is_some()));
        let wake = previous != Some((hb.ready, hb.eviction.is_some()));
        heartbeats.insert(
            node_id.to_string(),
            ReceivedHeartbeat {
                heartbeat: hb,
                at: wafi_common::util::unix_now(),
            },
        );
        wake
    };
    if wake {
        shared.wake.notify_one();
    }
    Json(HeartbeatAck { interval_ms: 2_000 }).into_response()
}

fn valid_artifact_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

async fn artifact(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(name): Path<String>,
) -> Response {
    if peer_node(&shared, peer).is_none() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(dir) = &shared.config.artifacts_dir else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !valid_artifact_name(&name) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match tokio::fs::read(dir.join(&name)).await {
        Ok(bytes) => (
            [(header::CONTENT_TYPE, "application/octet-stream")],
            Body::from(bytes),
        )
            .into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn metrics(State(shared): State<Arc<Shared>>) -> Response {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        shared.metrics.render(),
    )
        .into_response()
}

async fn status(State(shared): State<Arc<Shared>>) -> Json<serde_json::Value> {
    Json(shared.status.lock().unwrap().clone())
}

#[cfg(test)]
mod tests {
    use super::valid_artifact_name;

    #[test]
    fn artifact_names_cannot_escape() {
        assert!(valid_artifact_name("wafi-node-agent"));
        assert!(valid_artifact_name("manifest.json"));
        assert!(!valid_artifact_name("../etc/passwd"));
        assert!(!valid_artifact_name(".hidden"));
        assert!(!valid_artifact_name("a/b"));
        assert!(!valid_artifact_name(""));
    }
}
