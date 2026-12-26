//! Loopback-only admin API of the core: security policy and bans, metrics.
//! Extensions add their routes (node table, key reload) behind the same
//! token.

use std::sync::Arc;

use http::{StatusCode, header};
use serde_json::json;
use wafi_http::router::Json;
use wafi_http::router::middleware::Next;
use wafi_http::router::{IntoResponse, Response};
use wafi_http::router::{Path, Request, State};

use crate::App;
use crate::ext::Gateway;

/// The admin token alone (routes that predate operators; kept for
/// extensions that layer it themselves).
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

/// Who is calling: the admin token, a bearer token an extension vouches
/// for, or a console session (whose writes must carry `X-WaFi-CSRF`). The
/// route's role is checked, the operator goes with the request, and writes
/// are audited.
pub async fn require_admin(
    State(gw): State<Arc<Gateway>>,
    mut req: Request,
    next: Next,
) -> Response {
    use crate::admin_auth::{COOKIE, CSRF_HEADER, Operator, required_role};
    let app = &gw.app;
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut by_cookie = false;
    let operator = if wafi_common::util::bearer_matches(presented.as_deref(), &app.admin_token) {
        Some(Operator::token())
    } else if let Some(token) = presented
        .as_deref()
        .and_then(wafi_common::util::bearer_token)
    {
        let mut found = None;
        for ext in &gw.extensions {
            if let Some(auth) = ext.admin_authenticator()
                && let Some(op) = auth.bearer(token.trim()).await
            {
                found = Some(op);
                break;
            }
        }
        found
    } else {
        by_cookie = true;
        crate::admin_auth::cookie(req.headers(), COOKIE).and_then(|c| app.admin_sessions.verify(c))
    };
    let Some(operator) = operator else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let required = required_role(&method, &path);
    if operator.role < required {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "forbidden", "role": operator.role.as_str(), "required": required.as_str()})),
        )
            .into_response();
    }
    let writes = method != http::Method::GET && method != http::Method::HEAD;
    if writes && by_cookie && !req.headers().contains_key(CSRF_HEADER) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error": "missing X-WaFi-CSRF"})),
        )
            .into_response();
    }
    req.extensions_mut().insert(operator.clone());
    let response = next.run(req).await;
    if writes {
        app.security
            .audit
            .record(crate::security::audit::SecurityEvent {
                ts: wafi_common::util::unix_now(),
                action: "admin".into(),
                source: "admin".into(),
                method: method.to_string(),
                path,
                status: response.status().as_u16(),
                operator: Some(format!("{} ({})", operator.name, operator.id)),
                detail: Some(operator.role.as_str().into()),
                ..Default::default()
            });
    }
    response
}

/// Who the caller is (the console shows it).
pub async fn whoami(
    wafi_http::router::Extension(operator): wafi_http::router::Extension<
        crate::admin_auth::Operator,
    >,
) -> Response {
    Json(json!(operator)).into_response()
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
    wafi_http::router::Query(query): wafi_http::router::Query<GeoQuery>,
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
    wafi_http::router::Query(purge): wafi_http::router::Query<Purge>,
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
    wafi_http::router::Path(name): wafi_http::router::Path<String>,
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
    wafi_http::router::Query(prefix): wafi_http::router::Query<Prefix>,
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
    wafi_http::router::Query(q): wafi_http::router::Query<Top>,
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
) -> wafi_http::sse::Sse<
    impl futures_util::Stream<Item = Result<wafi_http::sse::Event, std::convert::Infallible>>,
> {
    use crate::security::state::Change;
    use tokio::sync::broadcast::error::RecvError;
    use wafi_http::sse::{Event, KeepAlive, Sse};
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
    wafi_http::router::Query(q): wafi_http::router::Query<IntelQuery>,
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
    wafi_http::router::Query(q): wafi_http::router::Query<SiteQuery>,
) -> Response {
    match site_api(&gw, &q.site) {
        Ok(api) => Json(api.inventory.list()).into_response(),
        Err(response) => response,
    }
}

/// The same as an OpenAPI 3 draft.
pub async fn api_openapi(
    State(gw): State<Arc<Gateway>>,
    wafi_http::router::Query(q): wafi_http::router::Query<SiteQuery>,
) -> Response {
    match site_api(&gw, &q.site) {
        Ok(api) => Json(api.inventory.openapi(&q.site)).into_response(),
        Err(response) => response,
    }
}

fn distribution(gw: &Gateway) -> Result<&crate::security::distribution::Distribution, Response> {
    gw.app.security.distribution.as_ref().ok_or_else(|| {
        (
            StatusCode::CONFLICT,
            Json(
                json!({"error": "no security.policy_file (and state_dir or redis) to distribute"}),
            ),
        )
            .into_response()
    })
}

fn failed(e: anyhow::Error) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({"error": format!("{e:#}")})),
    )
        .into_response()
}

/// The policy in force here: its text, version, the stages' versions.
pub async fn get_policy(State(gw): State<Arc<Gateway>>) -> Response {
    let d = match distribution(&gw) {
        Ok(d) => d,
        Err(response) => return response,
    };
    let text = std::fs::read_to_string(&d.policy_file).unwrap_or_default();
    let pointers = d.pointers().await.unwrap_or_default();
    let applied = d.applied.lock().unwrap().clone();
    Json(json!({
        "text": text,
        "node": d.node,
        "channel": d.channel,
        "applied": applied,
        "pointers": pointers,
    }))
    .into_response()
}

/// Check a policy without publishing it.
pub async fn validate_policy(State(gw): State<Arc<Gateway>>, body: String) -> Response {
    match gw.app.security.validate_policy(&body).await {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(e) => failed(e),
    }
}

#[derive(serde::Deserialize, Default)]
pub struct PublishQuery {
    #[serde(default)]
    stage: crate::security::distribution::Stage,
    #[serde(default)]
    comment: String,
}

/// Validate, store and publish a version (to every instance, or the canary
/// ones); this instance applies it when its channel takes it.
pub async fn publish_policy(
    State(gw): State<Arc<Gateway>>,
    wafi_http::router::Extension(operator): wafi_http::router::Extension<
        crate::admin_auth::Operator,
    >,
    wafi_http::router::Query(q): wafi_http::router::Query<PublishQuery>,
    body: String,
) -> Response {
    publish(&gw, &operator, &body, q.stage, &q.comment).await
}

async fn publish(
    gw: &Gateway,
    operator: &crate::admin_auth::Operator,
    text: &str,
    stage: crate::security::distribution::Stage,
    comment: &str,
) -> Response {
    let d = match distribution(gw) {
        Ok(d) => d,
        Err(response) => return response,
    };
    let security = &gw.app.security;
    if let Err(e) = security.validate_policy(text).await {
        return failed(e);
    }
    let author = format!("{} ({})", operator.name, operator.id);
    let version = match d.publish(text, &author, comment, stage).await {
        Ok(v) => v,
        Err(e) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error": format!("{e:#}")})),
            )
                .into_response();
        }
    };
    tracing::info!(version = version.version, stage = ?stage, %author, "policy version published");
    let applied_here = if d.takes(stage) {
        security.apply_version(version.version).await.is_ok()
    } else {
        false
    };
    let mut version = version;
    version.text = None;
    Json(json!({"version": version, "applied_here": applied_here})).into_response()
}

pub async fn policy_versions(State(gw): State<Arc<Gateway>>) -> Response {
    let d = match distribution(&gw) {
        Ok(d) => d,
        Err(response) => return response,
    };
    match d.versions().await {
        Ok(list) => {
            Json(json!({"versions": list, "pointers": d.pointers().await.unwrap_or_default()}))
                .into_response()
        }
        Err(e) => failed(e),
    }
}

pub async fn policy_version(State(gw): State<Arc<Gateway>>, Path(version): Path<u64>) -> Response {
    let d = match distribution(&gw) {
        Ok(d) => d,
        Err(response) => return response,
    };
    match d.get(version).await {
        Ok(Some(v)) => Json(json!(v)).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => failed(e),
    }
}

/// Publish an earlier version's text again, to every instance.
pub async fn rollback_policy(
    State(gw): State<Arc<Gateway>>,
    wafi_http::router::Extension(operator): wafi_http::router::Extension<
        crate::admin_auth::Operator,
    >,
    Path(version): Path<u64>,
) -> Response {
    let d = match distribution(&gw) {
        Ok(d) => d,
        Err(response) => return response,
    };
    let text = match d.get(version).await {
        Ok(Some(v)) => v.text.unwrap_or_default(),
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return failed(e),
    };
    publish(
        &gw,
        &operator,
        &text,
        crate::security::distribution::Stage::All,
        &format!("rollback to version {version}"),
    )
    .await
}

/// The canary version, to every instance.
pub async fn promote_policy(State(gw): State<Arc<Gateway>>) -> Response {
    let d = match distribution(&gw) {
        Ok(d) => d,
        Err(response) => return response,
    };
    match d.promote().await {
        Ok(Some(version)) => {
            let security = gw.app.security.clone();
            let applied_here = security.apply_version(version).await.is_ok();
            Json(json!({"version": version, "applied_here": applied_here})).into_response()
        }
        Ok(None) => (
            StatusCode::CONFLICT,
            Json(json!({"error": "no canary version"})),
        )
            .into_response(),
        Err(e) => failed(e),
    }
}

/// Which version each instance runs.
pub async fn policy_status(State(gw): State<Arc<Gateway>>) -> Response {
    let d = match distribution(&gw) {
        Ok(d) => d,
        Err(response) => return response,
    };
    match d.statuses().await {
        Ok(nodes) => {
            Json(json!({"nodes": nodes, "pointers": d.pointers().await.unwrap_or_default()}))
                .into_response()
        }
        Err(e) => failed(e),
    }
}

/// Live operational snapshot of HTTP upstream pools, circuit breakers,
/// EWMA latencies, slow-start windows, and concurrency bulkheads.
pub async fn debug_upstreams(State(gw): State<Arc<Gateway>>) -> Response {
    let app = &gw.app;
    let slow_start_ms = app.config.circuit.slow_start_ms;
    let sites: Vec<serde_json::Value> = app
        .sites
        .all()
        .into_iter()
        .map(|site| {
            let routes: Vec<serde_json::Value> = site
                .routes
                .iter()
                .map(|route| {
                    let upstreams: Vec<serde_json::Value> = route
                        .upstreams
                        .iter()
                        .map(|u| {
                            json!({
                                "base": u.base,
                                "id": u.id,
                                "healthy": u.healthy(),
                                "down": u.is_down(),
                                "circuit_open": u.is_circuit_open(),
                                "in_flight": u.in_flight(),
                                "ewma_latency_us": u.ewma_latency_us(),
                                "consecutive_failures": u.consecutive_failures(),
                                "consecutive_5xx": u.consecutive_5xx(),
                                "slow_start_factor_pct": u.slow_start_factor(slow_start_ms),
                                "bulkhead": u.bulkhead.as_ref().map(|b| json!({
                                    "in_flight": b.in_flight(),
                                    "limit": b.limit(),
                                })),
                            })
                        })
                        .collect();
                    json!({
                        "prefix": route.prefix,
                        "bulkhead": route.bulkhead.as_ref().map(|b| json!({
                            "in_flight": b.in_flight(),
                            "limit": b.limit(),
                        })),
                        "upstreams": upstreams,
                    })
                })
                .collect();
            json!({
                "site": site.name,
                "kind": site.kind.as_str(),
                "routes": routes,
            })
        })
        .collect();
    Json(json!({ "sites": sites })).into_response()
}

/// Live operational snapshot of process resource guards (FD budget, HTTP body
/// memory budget, Linux RSS watermarks) and the caching DNS resolver.
pub async fn debug_runtime(State(gw): State<Arc<Gateway>>) -> Response {
    let app = &gw.app;
    Json(json!({
        "fd_budget": {
            "used": app.fd_budget.used_fds(),
            "limit": app.fd_budget.max_fds(),
        },
        "body_memory_budget": {
            "used_bytes": app.body_budget.used_bytes(),
            "max_bytes": app.body_budget.max_bytes(),
        },
        "rss_guard": app.rss_guard.snapshot(),
        "dns_cache": app.dns_cache.snapshot(),
    }))
    .into_response()
}

/// Live operational snapshot of active L4 TCP listeners and their upstream pools.
pub async fn debug_tcp(State(gw): State<Arc<Gateway>>) -> Response {
    Json(json!({ "listeners": gw.app.tcp_registry.snapshot() })).into_response()
}

/// Turn a dry-run rule on for real: the current policy with the rule's
/// `dry_run` off, published as a new version.
pub async fn promote_rule(
    State(gw): State<Arc<Gateway>>,
    wafi_http::router::Extension(operator): wafi_http::router::Extension<
        crate::admin_auth::Operator,
    >,
    Path(rule): Path<String>,
) -> Response {
    let d = match distribution(&gw) {
        Ok(d) => d,
        Err(response) => return response,
    };
    let text = std::fs::read_to_string(&d.policy_file).unwrap_or_default();
    match crate::security::distribution::promote_rule(&text, &rule) {
        Ok(Some(promoted)) => {
            publish(
                &gw,
                &operator,
                &promoted,
                crate::security::distribution::Stage::All,
                &format!("rule {rule}: dry_run off"),
            )
            .await
        }
        Ok(None) => (
            StatusCode::CONFLICT,
            Json(json!({"error": format!("rule {rule} is not a dry run")})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("{e:#}")})),
        )
            .into_response(),
    }
}

/// Hits of WAF and policy rules (blocked and detected), most first.
pub async fn rule_stats(State(gw): State<Arc<Gateway>>) -> Response {
    Json(gw.app.security.rule_stats.list()).into_response()
}

#[derive(serde::Deserialize)]
pub struct SuggestQuery {
    site: Option<String>,
}

/// Exclusions that would silence WAF hits, if they are false positives.
pub async fn waf_suggestions(
    State(gw): State<Arc<Gateway>>,
    wafi_http::router::Query(q): wafi_http::router::Query<SuggestQuery>,
) -> Response {
    Json(json!({"suggestions": gw.app.security.rule_stats.suggestions(q.site.as_deref())}))
        .into_response()
}

pub async fn list_patches(State(gw): State<Arc<Gateway>>) -> Response {
    Json(json!({"patches": gw.app.security.patches.load().patches})).into_response()
}

#[derive(serde::Deserialize)]
pub struct PatchRequest {
    id: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    mode: crate::security::patches::PatchMode,
    #[serde(default = "default_patch_status")]
    status: u16,
    when: Option<crate::security::policy::Conditions>,
    seclang: Option<String>,
    /// Lapses after this long (none: until removed).
    expires_secs: Option<u64>,
}

fn default_patch_status() -> u16 {
    403
}

/// Put a virtual patch in force on every instance (validated first).
pub async fn put_patch(
    State(gw): State<Arc<Gateway>>,
    wafi_http::router::Extension(operator): wafi_http::router::Extension<
        crate::admin_auth::Operator,
    >,
    Json(request): Json<PatchRequest>,
) -> Response {
    let security = gw.app.security.clone();
    let now = crate::security::state::now();
    let patch = crate::security::patches::Patch {
        id: request.id,
        description: request.description,
        mode: request.mode,
        status: request.status,
        when: request.when,
        seclang: request.seclang,
        created: now,
        until: request.expires_secs.map(|s| now + s),
        author: format!("{} ({})", operator.name, operator.id),
    };
    if let Err(e) = security.validate_patch(&patch).await {
        return failed(e);
    }
    if let Err(e) = security.patch_store.put(&patch).await {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": format!("{e:#}")})),
        )
            .into_response();
    }
    security.refresh_patches().await;
    tracing::warn!(patch = %patch.id, mode = ?patch.mode, author = %patch.author, "virtual patch in force");
    Json(json!(patch)).into_response()
}

/// From detect to block.
pub async fn promote_patch(State(gw): State<Arc<Gateway>>, Path(id): Path<String>) -> Response {
    let security = gw.app.security.clone();
    let Some(mut patch) = security
        .patches
        .load()
        .patches
        .iter()
        .find(|p| p.id == id)
        .cloned()
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    patch.mode = crate::security::patches::PatchMode::Block;
    if let Err(e) = security.validate_patch(&patch).await {
        return failed(e);
    }
    if let Err(e) = security.patch_store.put(&patch).await {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": format!("{e:#}")})),
        )
            .into_response();
    }
    security.refresh_patches().await;
    Json(json!(patch)).into_response()
}

pub async fn delete_patch(State(gw): State<Arc<Gateway>>, Path(id): Path<String>) -> Response {
    let security = gw.app.security.clone();
    match security.patch_store.remove(&id).await {
        Ok(true) => {
            security.refresh_patches().await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": format!("{e:#}")})),
        )
            .into_response(),
    }
}

/// The console's front page: what is enforced, traffic totals (the console
/// turns them into rates), the mode, the XDP guard.
pub async fn overview(State(gw): State<Arc<Gateway>>) -> Response {
    let app = &gw.app;
    let security = &app.security;
    let bans = security.state.bans();
    let nets = bans.iter().filter(|b| b.prefix_len.is_some()).count();
    let xdp = app
        .config
        .xdp
        .as_ref()
        .and_then(|x| std::fs::read(&x.stats_file).ok())
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok());
    let policy = security.distribution.as_ref().map(|d| {
        json!({
            "node": d.node,
            "channel": d.channel,
            "applied": d.applied.lock().unwrap().clone(),
        })
    });
    let sites: Vec<String> = app.sites.all().iter().map(|s| s.name.clone()).collect();
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "now": wafi_common::util::unix_now(),
        "requests_total": security.requests.total(),
        "refusals_total": security.refusals.total(),
        "under_attack": security.state.under_attack().map(|m| (*m).clone()),
        "enforcement": {
            "bans": bans.len() - nets,
            "net_bans": nets,
            "throttles": security.state.throttles().len(),
            "ja4_bans": security.state.ja4_bans().len(),
            "asn_flags": security.state.asn_flags().len(),
        },
        "reputation_clients": security.reputation.len(),
        "patches": security.patches.load().patches.len(),
        "policy": policy,
        "xdp": xdp,
        "sites": sites,
    }))
    .into_response()
}

#[derive(serde::Deserialize)]
pub struct EventsQuery {
    #[serde(default = "default_events")]
    limit: usize,
    ip: Option<String>,
    source: Option<String>,
    action: Option<String>,
    /// Unix seconds: only later events.
    since: Option<f64>,
}

fn default_events() -> usize {
    100
}

/// The latest security events (this instance), newest first.
pub async fn events(
    State(gw): State<Arc<Gateway>>,
    wafi_http::router::Query(q): wafi_http::router::Query<EventsQuery>,
) -> Response {
    let list = gw.app.security.audit.recent(q.limit.min(1000), |e| {
        q.ip.as_deref().is_none_or(|ip| e.client_ip == ip)
            && q.source.as_deref().is_none_or(|s| e.source == s)
            && q.action.as_deref().is_none_or(|a| e.action == a)
            && q.since.is_none_or(|t| e.ts > t)
    });
    Json(json!({"events": list})).into_response()
}

/// The console's files (compiled in), with a strict policy: its own script
/// and styles only, no framing.
fn ui_file(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
            ),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}

pub async fn ui_index() -> Response {
    ui_file("text/html; charset=utf-8", include_str!("../ui/index.html"))
}

pub async fn ui_script() -> Response {
    ui_file(
        "text/javascript; charset=utf-8",
        include_str!("../ui/app.js"),
    )
}

pub async fn ui_style() -> Response {
    ui_file("text/css; charset=utf-8", include_str!("../ui/app.css"))
}

pub async fn ui_root() -> Response {
    (StatusCode::FOUND, [(header::LOCATION, "/admin/ui/")]).into_response()
}
