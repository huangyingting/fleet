//! Loopback-only admin API: node table, key reload, metrics.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use fleet_common::gateway::NodeTable;
use serde_json::json;

use crate::App;
use crate::nodes::UpdateError;

pub async fn require_token(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if !fleet_common::util::bearer_matches(presented, &app.admin_token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(req).await
}

pub async fn put_nodes(State(app): State<Arc<App>>, Json(table): Json<NodeTable>) -> Response {
    let version = table.version;
    let count = table.nodes.len();
    let snapshot = app
        .config
        .node_table_file
        .as_ref()
        .map(|path| (path.clone(), serde_json::to_vec(&table)));
    match app.nodes.update(table) {
        Ok(()) => {
            tracing::debug!(version, nodes = count, "node table updated");
            if let Some((path, Ok(bytes))) = snapshot {
                // Best effort: a failed write only costs warm restarts.
                let written = tokio::task::spawn_blocking(move || {
                    fleet_common::util::atomic_write(&path, &bytes, 0o640)
                })
                .await;
                if !matches!(written, Ok(Ok(()))) {
                    tracing::warn!("could not persist the node table");
                }
            }
            Json(json!({"version": version})).into_response()
        }
        Err(UpdateError::Stale { current }) => (
            StatusCode::CONFLICT,
            Json(json!({"error": "stale_version", "current": current})),
        )
            .into_response(),
    }
}

pub async fn get_nodes(State(app): State<Arc<App>>) -> Response {
    let nodes: Vec<_> = app
        .nodes
        .nodes()
        .iter()
        .map(|n| {
            json!({
                "id": n.id, "region": n.region, "model": n.model, "base_url": n.base_url,
                "ready": n.is_ready(), "inflight": n.inflight(), "circuit_open": n.circuit_open(),
            })
        })
        .collect();
    Json(json!({"version": app.nodes.version(), "nodes": nodes})).into_response()
}

pub async fn reload_keys(State(app): State<Arc<App>>) -> Response {
    match app.keys.reload() {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub async fn metrics(State(app): State<Arc<App>>) -> Response {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        app.metrics.render(&app.nodes),
    )
        .into_response()
}
