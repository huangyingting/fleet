//! Loopback-only admin API: node table, key reload, metrics.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Request, State};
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

pub async fn reload_security(State(app): State<Arc<App>>) -> Response {
    match app.security.reload(true).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (StatusCode::UNPROCESSABLE_ENTITY, format!("{e:#}")).into_response(),
    }
}

pub async fn list_bans(State(app): State<Arc<App>>) -> Response {
    Json(json!({"bans": app.security.state.bans()})).into_response()
}

/// An `[ip_sets]` entry's current contents as CIDR blocks (for the XDP
/// filter).
pub async fn ip_set(
    State(app): State<Arc<App>>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    let policy = app.security.policy.load();
    match policy.ip_sets.get(&name) {
        Some(set) => {
            let cidrs: Vec<String> = set
                .snapshot()
                .to_cidrs()
                .iter()
                .map(ToString::to_string)
                .collect();
            Json(json!({"name": name, "cidrs": cidrs})).into_response()
        }
        None => (StatusCode::NOT_FOUND, "no such ip_set").into_response(),
    }
}

#[derive(serde::Deserialize)]
pub struct BanRequest {
    #[serde(default = "default_ban_secs")]
    pub secs: u64,
    #[serde(default)]
    pub reason: Option<String>,
}

fn default_ban_secs() -> u64 {
    3_600
}

fn parse_ip(raw: &str) -> Result<std::net::IpAddr, Response> {
    raw.parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "not an IP address").into_response())
}

pub async fn put_ban(
    State(app): State<Arc<App>>,
    Path(ip): Path<String>,
    body: Option<Json<BanRequest>>,
) -> Response {
    let ip = match parse_ip(&ip) {
        Ok(ip) => ip,
        Err(response) => return response,
    };
    let request = body.map(|Json(b)| b).unwrap_or(BanRequest {
        secs: default_ban_secs(),
        reason: None,
    });
    let reason = format!("admin:{}", request.reason.as_deref().unwrap_or("manual"));
    let ban = app.security.state.ban(ip, request.secs, &reason).await;
    tracing::warn!(%ip, secs = request.secs, reason = %reason, "address banned by an operator");
    app.security
        .audit
        .record(crate::security::audit::SecurityEvent {
            ts: fleet_common::util::unix_now(),
            action: "ban".into(),
            source: "admin".into(),
            client_ip: ip.to_string(),
            detail: Some(reason),
            ..Default::default()
        });
    Json(json!(ban)).into_response()
}

pub async fn delete_ban(State(app): State<Arc<App>>, Path(ip): Path<String>) -> Response {
    let ip = match parse_ip(&ip) {
        Ok(ip) => ip,
        Err(response) => return response,
    };
    if app.security.state.unban(ip).await {
        tracing::info!(%ip, "ban lifted by an operator");
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

pub async fn metrics(State(app): State<Arc<App>>) -> Response {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        app.metrics.render(&app.nodes),
    )
        .into_response()
}
