//! Loopback-only admin API of the core: security policy and bans, metrics.
//! Extensions add their routes (node table, key reload) behind the same
//! token.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::App;
use crate::ext::Gateway;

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

pub async fn reload_security(State(gw): State<Arc<Gateway>>) -> Response {
    let app = &gw.app;
    match app.security.reload(true).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => (StatusCode::UNPROCESSABLE_ENTITY, format!("{e:#}")).into_response(),
    }
}

#[derive(serde::Deserialize)]
pub struct GeoQuery {
    /// Comma-separated ISO country codes.
    #[serde(default)]
    countries: String,
    /// Comma-separated AS numbers.
    #[serde(default)]
    asns: String,
}

/// The networks of countries and ASNs, from the security policy's geo
/// databases (for the XDP guard's deny list).
pub async fn geo_networks(
    State(gw): State<Arc<Gateway>>,
    axum::extract::Query(query): axum::extract::Query<GeoQuery>,
) -> Response {
    let countries: Vec<String> = query
        .countries
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .collect();
    let asns: Vec<u32> = match query
        .asns
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(str::parse)
        .collect()
    {
        Ok(asns) => asns,
        Err(_) => return (StatusCode::BAD_REQUEST, "asns: numbers").into_response(),
    };
    let policy = gw.app.security.policy.load_full();
    // A whole database is walked: off the async threads.
    let networks =
        tokio::task::spawn_blocking(move || policy.geo.networks(&countries, &asns)).await;
    match networks {
        Ok(Ok(networks)) => {
            let cidrs: Vec<String> = networks.iter().map(|n| n.to_string()).collect();
            Json(json!({"cidrs": cidrs})).into_response()
        }
        Ok(Err(e)) => (StatusCode::CONFLICT, format!("{e:#}")).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(serde::Deserialize)]
pub struct Purge {
    /// A site's name (its first host); every site with a cache when absent.
    site: Option<String>,
    /// Entries whose path starts with this; all when absent.
    prefix: Option<String>,
}

/// Drop response cache entries.
pub async fn purge_cache(
    State(gw): State<Arc<Gateway>>,
    axum::extract::Query(purge): axum::extract::Query<Purge>,
) -> Response {
    let mut purged = Vec::new();
    for site in gw.app.sites.all() {
        if let Some(cache) = &site.cache
            && purge.site.as_ref().is_none_or(|s| *s == site.name)
        {
            cache.purge(purge.prefix.as_deref());
            purged.push(site.name.clone());
        }
    }
    if purged.is_empty() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "no such site with a cache"})),
        )
            .into_response();
    }
    Json(json!({"purged": purged})).into_response()
}

pub async fn list_bans(State(gw): State<Arc<Gateway>>) -> Response {
    let app = &gw.app;
    Json(json!({"bans": app.security.state.bans()})).into_response()
}

/// An `[ip_sets]` entry's current contents as CIDR blocks (for the XDP
/// filter).
pub async fn ip_set(
    State(gw): State<Arc<Gateway>>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Response {
    let app = &gw.app;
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
    State(gw): State<Arc<Gateway>>,
    Path(ip): Path<String>,
    body: Option<Json<BanRequest>>,
) -> Response {
    let app = &gw.app;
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

pub async fn delete_ban(State(gw): State<Arc<Gateway>>, Path(ip): Path<String>) -> Response {
    let app = &gw.app;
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

pub async fn metrics(State(gw): State<Arc<Gateway>>) -> Response {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        gw.render_metrics(),
    )
        .into_response()
}
