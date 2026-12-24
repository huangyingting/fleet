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
    if !wafi_common::util::bearer_matches(presented, &app.admin_token) {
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
    /// Ban the network of this prefix length around the address.
    #[serde(default)]
    pub prefix_len: Option<u8>,
}

#[derive(serde::Deserialize)]
pub struct Prefix {
    prefix_len: Option<u8>,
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
        prefix_len: None,
    });
    let reason = format!("admin:{}", request.reason.as_deref().unwrap_or("manual"));
    let ban = match request.prefix_len {
        Some(len) => match ipnet::IpNet::new(ip.to_canonical(), len) {
            Ok(net) => app.security.state.ban_net(net, request.secs, &reason).await,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad prefix_len").into_response(),
        },
        None => app.security.state.ban(ip, request.secs, &reason).await,
    };
    tracing::warn!(%ip, secs = request.secs, reason = %reason, "address banned by an operator");
    app.security
        .audit
        .record(crate::security::audit::SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: "ban".into(),
            source: "admin".into(),
            client_ip: ip.to_string(),
            detail: Some(reason),
            ..Default::default()
        });
    Json(json!(ban)).into_response()
}

pub async fn delete_ban(
    State(gw): State<Arc<Gateway>>,
    Path(ip): Path<String>,
    axum::extract::Query(prefix): axum::extract::Query<Prefix>,
) -> Response {
    let app = &gw.app;
    let ip = match parse_ip(&ip) {
        Ok(ip) => ip,
        Err(response) => return response,
    };
    if app.security.state.unban_net(ip, prefix.prefix_len).await {
        tracing::info!(%ip, prefix_len = ?prefix.prefix_len, "ban lifted by an operator");
        record(app, "unban", "admin", ip.to_string(), None);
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

fn record(app: &crate::App, action: &str, source: &str, subject: String, detail: Option<String>) {
    app.security
        .audit
        .record(crate::security::audit::SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: action.into(),
            source: source.into(),
            client_ip: subject,
            detail,
            ..Default::default()
        });
}

#[derive(serde::Deserialize)]
pub struct Top {
    #[serde(default = "default_top")]
    top: usize,
}

fn default_top() -> usize {
    50
}

fn half_life_ms(gw: &Gateway) -> u64 {
    gw.app
        .security
        .policy
        .load()
        .reputation
        .as_ref()
        .map_or(600_000, |r| r.half_life_ms())
}

/// The highest reputation scores.
pub async fn reputation_top(
    State(gw): State<Arc<Gateway>>,
    axum::extract::Query(q): axum::extract::Query<Top>,
) -> Response {
    let half = half_life_ms(&gw);
    Json(json!({
        "clients": gw.app.security.reputation.top(q.top.min(1000), half),
        "tracked": gw.app.security.reputation.len(),
    }))
    .into_response()
}

/// One client's score and recent signals.
pub async fn reputation_get(State(gw): State<Arc<Gateway>>, Path(ip): Path<String>) -> Response {
    let ip = match parse_ip(&ip) {
        Ok(ip) => ip,
        Err(response) => return response,
    };
    let half = half_life_ms(&gw);
    match gw.app.security.reputation.get(ip, half) {
        Some(score) => Json(json!(score)).into_response(),
        None => Json(json!({
            "client": crate::security::ipset::client_key(ip),
            "score": 0.0,
            "recent": [],
        }))
        .into_response(),
    }
}

/// Forget a client's score (a false positive).
pub async fn reputation_reset(State(gw): State<Arc<Gateway>>, Path(ip): Path<String>) -> Response {
    let ip = match parse_ip(&ip) {
        Ok(ip) => ip,
        Err(response) => return response,
    };
    let app = &gw.app;
    app.security.reputation.reset(ip);
    if let Some(shared) = &app.security.state.shared {
        crate::security::shared::attempt(
            shared,
            "reputation reset",
            shared.announce_score(
                crate::security::ipset::client_key(ip),
                0.0,
                crate::security::reputation::now_ms(),
            ),
        )
        .await;
    }
    record(
        app,
        "reset",
        "admin",
        ip.to_string(),
        Some("reputation".into()),
    );
    StatusCode::NO_CONTENT.into_response()
}

pub async fn list_throttles(State(gw): State<Arc<Gateway>>) -> Response {
    Json(json!({"throttles": gw.app.security.state.throttles()})).into_response()
}

#[derive(serde::Deserialize)]
pub struct ThrottleRequest {
    #[serde(default = "default_throttle_secs")]
    secs: u64,
    #[serde(default = "default_two")]
    connections_per_second: u32,
    #[serde(default = "default_two")]
    requests_per_second: u32,
    reason: Option<String>,
}

fn default_throttle_secs() -> u64 {
    600
}
fn default_two() -> u32 {
    2
}

pub async fn put_throttle(
    State(gw): State<Arc<Gateway>>,
    Path(ip): Path<String>,
    body: Option<Json<ThrottleRequest>>,
) -> Response {
    let ip = match parse_ip(&ip) {
        Ok(ip) => ip,
        Err(response) => return response,
    };
    let request = body.map(|Json(b)| b).unwrap_or(ThrottleRequest {
        secs: default_throttle_secs(),
        connections_per_second: 2,
        requests_per_second: 2,
        reason: None,
    });
    let reason = format!("admin:{}", request.reason.as_deref().unwrap_or("manual"));
    let throttle = gw
        .app
        .security
        .state
        .throttle(
            ip,
            request.secs,
            request.connections_per_second,
            request.requests_per_second,
            &reason,
        )
        .await;
    record(&gw.app, "throttle", "admin", ip.to_string(), Some(reason));
    Json(json!(throttle)).into_response()
}

pub async fn delete_throttle(State(gw): State<Arc<Gateway>>, Path(ip): Path<String>) -> Response {
    let ip = match parse_ip(&ip) {
        Ok(ip) => ip,
        Err(response) => return response,
    };
    if gw.app.security.state.unthrottle(ip).await {
        record(&gw.app, "unthrottle", "admin", ip.to_string(), None);
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

pub async fn list_ja4_bans(State(gw): State<Arc<Gateway>>) -> Response {
    let policy = gw.app.security.policy.load();
    let mut fixed: Vec<&String> = policy.ja4_deny.iter().collect();
    fixed.sort();
    Json(json!({"bans": gw.app.security.state.ja4_bans(), "policy": fixed})).into_response()
}

fn is_ja4(raw: &str) -> bool {
    raw.len() == 36
        && raw.as_bytes()[10] == b'_'
        && raw.as_bytes()[23] == b'_'
        && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub async fn put_ja4_ban(
    State(gw): State<Arc<Gateway>>,
    Path(ja4): Path<String>,
    body: Option<Json<BanRequest>>,
) -> Response {
    if !is_ja4(&ja4) {
        return (StatusCode::BAD_REQUEST, "not a JA4 fingerprint").into_response();
    }
    let request = body.map(|Json(b)| b).unwrap_or(BanRequest {
        secs: default_ban_secs(),
        reason: None,
        prefix_len: None,
    });
    let reason = format!("admin:{}", request.reason.as_deref().unwrap_or("manual"));
    let ban = gw
        .app
        .security
        .state
        .ban_ja4(&ja4, request.secs, &reason)
        .await;
    record(
        &gw.app,
        "ban",
        "admin",
        String::new(),
        Some(format!("ja4 {ja4}: {reason}")),
    );
    Json(json!(ban)).into_response()
}

pub async fn delete_ja4_ban(State(gw): State<Arc<Gateway>>, Path(ja4): Path<String>) -> Response {
    if gw.app.security.state.unban_ja4(&ja4).await {
        record(
            &gw.app,
            "unban",
            "admin",
            String::new(),
            Some(format!("ja4 {ja4}")),
        );
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

pub async fn list_asn_flags(State(gw): State<Arc<Gateway>>) -> Response {
    Json(json!({"flags": gw.app.security.state.asn_flags()})).into_response()
}

#[derive(serde::Deserialize)]
pub struct FlagRequest {
    #[serde(default = "default_throttle_secs")]
    secs: u64,
    #[serde(default = "default_flag_action")]
    action: crate::security::state::FlagAction,
    #[serde(default = "default_flag_rpm")]
    requests_per_minute: u32,
    reason: Option<String>,
}

fn default_flag_action() -> crate::security::state::FlagAction {
    crate::security::state::FlagAction::Challenge
}
fn default_flag_rpm() -> u32 {
    60
}

pub async fn put_asn_flag(
    State(gw): State<Arc<Gateway>>,
    Path(asn): Path<u32>,
    body: Option<Json<FlagRequest>>,
) -> Response {
    let request = body.map(|Json(b)| b).unwrap_or(FlagRequest {
        secs: default_throttle_secs(),
        action: default_flag_action(),
        requests_per_minute: default_flag_rpm(),
        reason: None,
    });
    let now = crate::security::state::now();
    let reason = format!("admin:{}", request.reason.as_deref().unwrap_or("manual"));
    let flag = gw
        .app
        .security
        .state
        .flag_asn(crate::security::state::AsnFlag {
            asn,
            until: now + request.secs,
            created: now,
            reason: reason.clone(),
            action: request.action,
            requests_per_minute: request.requests_per_minute,
        })
        .await;
    record(
        &gw.app,
        "flag",
        "admin",
        String::new(),
        Some(format!("AS{asn}: {reason}")),
    );
    Json(json!(flag)).into_response()
}

pub async fn delete_asn_flag(State(gw): State<Arc<Gateway>>, Path(asn): Path<u32>) -> Response {
    if gw.app.security.state.clear_asn(asn).await {
        record(
            &gw.app,
            "clear",
            "admin",
            String::new(),
            Some(format!("AS{asn}")),
        );
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

pub async fn get_under_attack(State(gw): State<Arc<Gateway>>) -> Response {
    let security = &gw.app.security;
    Json(json!({
        "on": security.state.under_attack().is_some(),
        "mode": security.state.under_attack().map(|m| (*m).clone()),
        "syn_factor": security.state.current_syn_factor(),
    }))
    .into_response()
}

#[derive(serde::Deserialize, Default)]
pub struct UnderAttackRequest {
    secs: Option<u64>,
    reason: Option<String>,
}

pub async fn put_under_attack(
    State(gw): State<Arc<Gateway>>,
    body: Option<Json<UnderAttackRequest>>,
) -> Response {
    let request = body.map(|Json(b)| b).unwrap_or_default();
    let security = &gw.app.security;
    let secs = request
        .secs
        .unwrap_or_else(|| security.policy.load().under_attack.default_secs);
    let reason = format!("admin:{}", request.reason.as_deref().unwrap_or("manual"));
    tracing::warn!(secs, %reason, "under-attack mode turned on by an operator");
    security.set_under_attack(Some((secs, reason)), false).await;
    get_under_attack(State(gw)).await
}

pub async fn delete_under_attack(State(gw): State<Arc<Gateway>>) -> Response {
    tracing::info!("under-attack mode turned off by an operator");
    gw.app.security.set_under_attack(None, false).await;
    StatusCode::NO_CONTENT.into_response()
}

/// What the driver must enforce now (bans as networks, throttles, the
/// SYN factor), for the XDP guard.
pub fn enforcement_snapshot(security: &crate::security::Security) -> serde_json::Value {
    let bans: Vec<String> = security
        .state
        .bans()
        .iter()
        .map(|b| b.network().to_string())
        .collect();
    let throttles: Vec<serde_json::Value> = security
        .state
        .throttles()
        .iter()
        .map(|t| {
            json!({
                "cidr": crate::security::state::client_net(t.ip).to_string(),
                "connections_per_second": t.connections_per_second,
            })
        })
        .collect();
    json!({
        "bans": bans,
        "throttles": throttles,
        "syn_factor": security.state.current_syn_factor(),
    })
}

pub async fn enforcement(State(gw): State<Arc<Gateway>>) -> Response {
    Json(enforcement_snapshot(&gw.app.security)).into_response()
}

/// Server-sent events: a `snapshot` of what the driver enforces, then each
/// `change` as it happens (a fresh snapshot after a resync, or when this
/// reader fell behind). The XDP guard follows this.
pub async fn enforcement_stream(
    State(gw): State<Arc<Gateway>>,
) -> axum::response::sse::Sse<
    impl futures_util::Stream<Item = Result<axum::response::sse::Event, std::convert::Infallible>>,
> {
    use crate::security::state::Change;
    use axum::response::sse::{Event, KeepAlive, Sse};
    use tokio::sync::broadcast::error::RecvError;
    let security = gw.app.security.clone();
    let changes = security.state.subscribe();
    let snapshot = |security: &crate::security::Security| {
        Event::default()
            .event("snapshot")
            .data(enforcement_snapshot(security).to_string())
    };
    let first = snapshot(&security);
    let stream = futures_util::stream::unfold(
        (security, changes, Some(first)),
        move |(security, mut changes, pending)| async move {
            if let Some(event) = pending {
                return Some((Ok(event), (security, changes, None)));
            }
            let event = match changes.recv().await {
                Ok(Change::Resync) | Err(RecvError::Lagged(_)) => snapshot(&security),
                Ok(change) => Event::default()
                    .event("change")
                    .data(serde_json::to_string(&change).unwrap_or_default()),
                Err(RecvError::Closed) => return None,
            };
            Some((Ok(event), (security, changes, None)))
        },
    );
    Sse::new(stream).keep_alive(KeepAlive::new().interval(std::time::Duration::from_secs(15)))
}

#[derive(serde::Deserialize)]
pub struct IntelQuery {
    #[serde(default = "default_intel_score")]
    min_score: f64,
    #[serde(default = "default_true")]
    bans: bool,
    #[serde(default)]
    format: Option<String>,
}

fn default_intel_score() -> f64 {
    20.0
}
fn default_true() -> bool {
    true
}

/// Threat intelligence: banned networks and high-score clients, as text
/// (one CIDR a line, what `[ip_sets]` feeds read) or JSON.
pub async fn intel(
    State(gw): State<Arc<Gateway>>,
    axum::extract::Query(q): axum::extract::Query<IntelQuery>,
) -> Response {
    let list = gw.app.security.intel(q.min_score, q.bans);
    if q.format.as_deref() == Some("json") {
        return Json(json!({"networks": list})).into_response();
    }
    (
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        format!("{}\n", list.join("\n")),
    )
        .into_response()
}

#[derive(serde::Deserialize)]
pub struct SiteQuery {
    site: String,
}

fn site_api(gw: &Gateway, name: &str) -> Result<Arc<crate::api::SiteApi>, Response> {
    gw.app
        .sites
        .all()
        .into_iter()
        .find(|s| s.name == name)
        .and_then(|s| s.api.clone())
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "no such site with [sites.api]"})),
            )
                .into_response()
        })
}

/// The endpoints a site's clients called (`[sites.api] discover`).
pub async fn api_inventory(
    State(gw): State<Arc<Gateway>>,
    axum::extract::Query(q): axum::extract::Query<SiteQuery>,
) -> Response {
    match site_api(&gw, &q.site) {
        Ok(api) => Json(api.inventory.list()).into_response(),
        Err(response) => response,
    }
}

/// The same as an OpenAPI 3 draft.
pub async fn api_openapi(
    State(gw): State<Arc<Gateway>>,
    axum::extract::Query(q): axum::extract::Query<SiteQuery>,
) -> Response {
    match site_api(&gw, &q.site) {
        Ok(api) => Json(api.inventory.openapi(&q.site)).into_response(),
        Err(response) => response,
    }
}
