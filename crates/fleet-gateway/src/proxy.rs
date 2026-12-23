//! The request path: authentication, admission, backend selection, and
//! streaming pass-through.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, Version, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::App;
use crate::auth::AuthError;
use crate::error::{openai_error, with_retry_after};
use crate::keys::KeyEntry;
use crate::limits::{Admission, Rejection};
use crate::nodes::InflightGuard;
use crate::reqlog::RequestRecord;
use crate::routing::{ProviderRuntime, TargetKind};
use crate::security::audit::SecurityEvent;
use crate::security::llm::LlmGuard;
use crate::security::policy::{Facts, normalize_path};
use crate::security::{Decision, Denial, Notes, RequestContext, challenge};
use crate::sse::{SseProcessor, Usage};
use crate::validate::{Endpoint, Invalid, validate};
use crate::waf::{RequestHead, Verdict, WafMode};

const MAX_NON_STREAM_RESPONSE: usize = 16 * 1024 * 1024;
const MAX_ERROR_BODY: usize = 64 * 1024;

/// The client's address: the peer, or behind trusted proxies the address
/// they report.
pub fn client_ip(app: &App, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    app.security.client_ip.resolve(peer, headers)
}

pub(crate) fn request_id() -> String {
    format!("req_{:016x}", fastrand::u64(..))
}

/// Everything recorded about a request, emitted exactly once on drop —
/// whether the request completed, failed, or the client went away.
struct Finalizer {
    app: Arc<App>,
    record: RequestRecord,
    started: Instant,
    model_label: String,
    admission: Option<Admission>,
    usage: Option<Usage>,
    ttfb: Option<std::time::Duration>,
}

impl Finalizer {
    fn new(app: Arc<App>, record: RequestRecord, started: Instant) -> Self {
        app.metrics.inflight.inc();
        Self {
            app,
            record,
            started,
            model_label: "unknown".into(),
            admission: None,
            usage: None,
            ttfb: None,
        }
    }
}

impl Drop for Finalizer {
    fn drop(&mut self) {
        let metrics = &self.app.metrics;
        metrics.inflight.dec();
        let elapsed = self.started.elapsed();
        let model = self.model_label.as_str();
        let status = self.record.status.to_string();
        metrics
            .requests
            .with_label_values(&[model, status.as_str(), outcome_label(&self.record.outcome)])
            .inc();
        if self.admission.is_some() {
            metrics
                .duration
                .with_label_values(&[model])
                .observe(elapsed.as_secs_f64());
        }
        if let Some(ttfb) = self.ttfb {
            metrics
                .ttft
                .with_label_values(&[model])
                .observe(ttfb.as_secs_f64());
            self.record.ttfb_ms = Some(ttfb.as_millis() as u64);
        }
        if let Some(usage) = self.usage {
            metrics
                .tokens
                .with_label_values(&[model, "prompt"])
                .inc_by(usage.prompt_tokens);
            metrics
                .tokens
                .with_label_values(&[model, "completion"])
                .inc_by(usage.completion_tokens);
            if let Some(admission) = &self.admission {
                admission.charge_tokens(usage.prompt_tokens + usage.completion_tokens);
            }
            self.record.prompt_tokens = Some(usage.prompt_tokens);
            self.record.completion_tokens = Some(usage.completion_tokens);
        }
        self.record.duration_ms = elapsed.as_millis() as u64;
        self.app.reqlog.record(std::mem::take(&mut self.record));
    }
}

fn outcome_label(outcome: &str) -> &str {
    outcome.split(':').next().unwrap_or("unknown")
}

fn reject(
    mut fin: Finalizer,
    status: StatusCode,
    reason: &str,
    kind: &str,
    message: &str,
) -> Response {
    fin.app.metrics.rejected.with_label_values(&[reason]).inc();
    fin.record.status = status.as_u16();
    fin.record.outcome = format!("rejected:{reason}");
    openai_error(status, kind, reason, message)
}

/// Shared prologue: lockout check and authentication.
async fn authorize(
    app: &Arc<App>,
    ip: IpAddr,
    headers: &HeaderMap,
    fin: Finalizer,
) -> Result<(Arc<KeyEntry>, Finalizer), Response> {
    if app.lockout.is_blocked(ip) {
        let response = reject(
            fin,
            StatusCode::TOO_MANY_REQUESTS,
            "auth_lockout",
            "rate_limit_error",
            "too many failed authentication attempts; try again later",
        );
        return Err(with_retry_after(
            response,
            app.config.auth_lockout.block_secs,
        ));
    }
    match crate::auth::authenticate(app, headers).await {
        Ok(key) => Ok((key, fin)),
        // Not the caller's failure: no lockout.
        Err(AuthError::Unavailable) => Err(reject(
            fin,
            StatusCode::SERVICE_UNAVAILABLE,
            "auth_unavailable",
            "service_unavailable",
            "the access token could not be checked; try again later",
        )),
        Err(error) => {
            if app.lockout.record_failure(ip) {
                tracing::warn!(%ip, "client blocked after repeated authentication failures");
            }
            let (code, message) = match &error {
                AuthError::InvalidToken(reason) => {
                    tracing::info!(%ip, ?reason, "access token rejected");
                    ("invalid_token", "invalid or unauthorized access token")
                }
                _ => ("invalid_api_key", "invalid API key"),
            };
            Err(reject(
                fin,
                StatusCode::UNAUTHORIZED,
                code,
                "invalid_request_error",
                message,
            ))
        }
    }
}

pub async fn list_models(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let started = Instant::now();
    let ctx = context(&app, peer, &req);
    let headers = req.headers();
    let ip = ctx.ip;
    let record = RequestRecord {
        ts: fleet_common::util::unix_now(),
        request_id: ctx.request_id.clone(),
        endpoint: "/v1/models".into(),
        client_ip: ip.to_string(),
        ja4: ctx.ja4.as_deref().map(str::to_string),
        ..Default::default()
    };
    let fin = Finalizer::new(app.clone(), record, started);
    let (key, mut fin) = match authorize(&app, ip, headers, fin).await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    fin.record.key_id = Some(key.id.clone());
    fin.record.status = 200;
    fin.record.outcome = "completed".into();
    let data: Vec<Value> = app
        .router
        .models(&app.nodes)
        .into_iter()
        .filter(|m| key.allows_model(m))
        .map(|m| json!({"id": m, "object": "model", "owned_by": "fleet"}))
        .collect();
    axum::Json(json!({"object": "list", "data": data})).into_response()
}

pub async fn completions(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let started = Instant::now();
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();
    let ctx = context(&app, peer, &req);
    let ip = ctx.ip;
    let request_uri = req.uri().clone();
    let record = RequestRecord {
        ts: fleet_common::util::unix_now(),
        request_id: ctx.request_id.clone(),
        endpoint: path.clone(),
        client_ip: ip.to_string(),
        ja4: ctx.ja4.as_deref().map(str::to_string),
        user_agent: headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.chars().take(200).collect()),
        ..Default::default()
    };
    let mut fin = Finalizer::new(app.clone(), record, started);
    fin.record.waf = req.extensions().get::<WafDetected>().map(|d| d.0.clone());
    let site = req.extensions().get::<Arc<crate::sites::Site>>().cloned();
    let (key, mut fin) = match authorize(&app, ip, &headers, fin).await {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    fin.record.key_id = Some(key.id.clone());

    // Azure OpenAI style: /openai/deployments/{name}/... with ?api-version=.
    let azure = path.starts_with("/openai/");
    let deployment = path
        .strip_prefix("/openai/deployments/")
        .and_then(|rest| rest.split('/').next())
        .map(str::to_owned);
    let query_ok = match req.uri().query() {
        None => true,
        Some(q) => azure && q.split('&').all(|kv| kv.starts_with("api-version=")),
    };
    if !query_ok {
        return reject(
            fin,
            StatusCode::BAD_REQUEST,
            "unexpected_query",
            "invalid_request_error",
            "this endpoint takes no query parameters (except api-version on /openai/ paths)",
        );
    }
    let json_body = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
        });
    if !json_body {
        return reject(
            fin,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "invalid_request_error",
            "Content-Type must be application/json",
        );
    }
    let uri = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_else(|| path.clone());
    let method = req.method().as_str().to_owned();
    let version = http_version(req.version());
    let authority = req.uri().authority().map(|a| a.as_str().to_owned());
    let body_timeout = std::time::Duration::from_millis(app.config.edge.body_read_timeout_ms);
    let body = match timeout(
        body_timeout,
        axum::body::to_bytes(req.into_body(), app.config.max_body_bytes),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => {
            return reject(
                fin,
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "invalid_request_error",
                "request body too large",
            );
        }
        Err(_) => {
            return reject(
                fin,
                StatusCode::REQUEST_TIMEOUT,
                "body_timeout",
                "invalid_request_error",
                "request body was not received in time",
            );
        }
    };
    let waf = app.waf();
    let mode = site
        .as_ref()
        .map_or(WafMode::Off, |s| s.waf_mode(waf.as_ref().map(|w| w.mode)));
    if let (Some(waf), true) = (waf, mode != WafMode::Off && !ctx.skip_waf) {
        let head = RequestHead {
            method: &method,
            uri: &uri,
            version,
            headers: &headers,
            authority: authority.as_deref(),
            peer: SocketAddr::new(ip, peer.port()),
        };
        if let Some(verdict) = waf.check_body(&head, &body) {
            let (tag, denial) = waf_verdict(
                &app,
                &ctx,
                mode,
                &verdict,
                (&method, &request_uri, &headers),
                "waf",
            )
            .await;
            fin.record.waf = Some(tag);
            if let Some(denial) = denial {
                let response = denial_response(&denial, false);
                return finish_denial(fin, &denial, response);
            }
        }
    }
    let mut json: Value = match serde_json::from_slice(&body) {
        Ok(v @ Value::Object(_)) => v,
        _ => {
            return reject(
                fin,
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "invalid_request_error",
                "body must be a JSON object",
            );
        }
    };
    if let Some(name) = &deployment {
        // The deployment in the URL selects the model, as in Azure OpenAI.
        json["model"] = Value::String(name.clone());
    }
    let endpoint = if path.ends_with("/chat/completions") {
        Endpoint::Chat
    } else {
        Endpoint::Completion
    };
    if let Err(Invalid(message)) = validate(
        endpoint,
        json.as_object().unwrap(),
        &app.config.request_limits,
    ) {
        return reject(
            fin,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "invalid_request_error",
            &message,
        );
    }
    let model = json
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    // Unknown and forbidden models look identical to avoid leaking the catalogue.
    if !app.router.has_model(&model, &app.nodes) || !key.allows_model(&model) {
        return reject(
            fin,
            StatusCode::NOT_FOUND,
            "model_not_found",
            "invalid_request_error",
            &format!(
                "the model '{}' does not exist or you do not have access to it",
                truncate(&model, 100)
            ),
        );
    }
    fin.model_label = model.clone();
    fin.record.model = Some(model.clone());
    let stream = json.get("stream").and_then(Value::as_bool).unwrap_or(false);
    fin.record.stream = stream;

    match app.limiter.admit(&key) {
        Ok(admission) => fin.admission = Some(admission),
        Err(rejection) => {
            let (status, reason, message, retry) = match rejection {
                Rejection::RequestRate { retry_after } => (
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limit_requests",
                    "request rate limit exceeded",
                    Some(retry_after),
                ),
                Rejection::TokenRate { retry_after } => (
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate_limit_tokens",
                    "token rate limit exceeded",
                    Some(retry_after),
                ),
                Rejection::KeyConcurrency => (
                    StatusCode::TOO_MANY_REQUESTS,
                    "concurrency_limit",
                    "too many concurrent requests for this key",
                    Some(1),
                ),
                Rejection::Overloaded => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "overloaded",
                    "the service is overloaded; retry shortly",
                    Some(1),
                ),
            };
            let response = reject(fin, status, reason, "rate_limit_error", message);
            return match retry {
                Some(seconds) => with_retry_after(response, seconds),
                None => response,
            };
        }
    }

    // Prompt protection (sensitive data, injection, Content Safety).
    let guard = app.security.policy.load().llm.clone();
    if let Some(guard) = &guard {
        match guard.inspect_request(&mut json, &app.imds).await {
            Ok(report) if !report.is_empty() => {
                audit_llm(
                    &app,
                    &fin.record,
                    "llm_input",
                    report.action(),
                    &report.summary(),
                );
                note_security(&mut fin.record, format!("input:{}", report.summary()));
            }
            Ok(_) => {}
            Err(blocked) => {
                let detail = format!("{}; {}", blocked.reason, blocked.report.summary());
                audit_llm(&app, &fin.record, "llm_input", "block", &detail);
                note_security(
                    &mut fin.record,
                    format!("input:{}", blocked.report.summary()),
                );
                let status =
                    StatusCode::from_u16(blocked.status).unwrap_or(StatusCode::BAD_REQUEST);
                return reject(
                    fin,
                    status,
                    "content_filter",
                    "invalid_request_error",
                    &format!(
                        "the request was blocked by content policy: {}",
                        blocked.reason
                    ),
                );
            }
        }
    }

    // Always ask streams for usage so tokens are accounted; remember whether
    // the client wanted to see that chunk.
    let mut client_wants_usage = true;
    if stream {
        client_wants_usage = json
            .pointer("/stream_options/include_usage")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !client_wants_usage {
            let options = json
                .as_object_mut()
                .unwrap()
                .entry("stream_options")
                .or_insert_with(|| json!({}));
            if !options.is_object() {
                *options = json!({});
            }
            options["include_usage"] = Value::Bool(true);
        }
    }
    drop(body);

    forward(
        app,
        fin,
        endpoint,
        &model,
        json,
        (stream, client_wants_usage),
        guard,
    )
    .await
}

/// Record an LLM protection finding (kinds only, never the content).
fn audit_llm(
    app: &App,
    record: &RequestRecord,
    source: &'static str,
    action: &'static str,
    detail: &str,
) {
    app.metrics
        .security_decisions
        .with_label_values(&[source, action])
        .inc();
    app.security.audit.record(SecurityEvent {
        ts: fleet_common::util::unix_now(),
        request_id: record.request_id.clone(),
        action: action.into(),
        source: source.into(),
        client_ip: record.client_ip.clone(),
        method: "POST".into(),
        path: record.endpoint.clone(),
        user_agent: record.user_agent.clone(),
        ja4: record.ja4.clone(),
        rule: record.key_id.clone().map(|k| format!("key:{k}")),
        detail: Some(detail.to_string()),
        ..Default::default()
    });
}

fn note_security(record: &mut RequestRecord, note: String) {
    record.security = Some(match record.security.take() {
        Some(existing) => format!("{existing};{note}"),
        None => note,
    });
}

pub fn http_version(version: Version) -> &'static str {
    match version {
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    }
}

/// Marks a request the WAF matched in detect mode.
#[derive(Clone, Debug)]
pub struct WafDetected(pub String);

/// The response for a refused request: OpenAI-style JSON on the LLM API,
/// plain text on proxied sites.
pub(crate) fn denial_response(denial: &Denial, proxy_site: bool) -> Response {
    let status = StatusCode::from_u16(denial.status).unwrap_or(StatusCode::FORBIDDEN);
    let (kind, code, message) = match (denial.source, denial.action) {
        ("ip_rate", _) => (
            "rate_limit_error",
            "ip_rate_limit",
            "too many requests from this address",
        ),
        (_, "rate_limit") => (
            "rate_limit_error",
            "rate_limited",
            "too many requests; retry later",
        ),
        _ => (
            "invalid_request_error",
            "blocked",
            "request blocked by security policy",
        ),
    };
    let response = if proxy_site {
        (
            status,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            message,
        )
            .into_response()
    } else {
        openai_error(status, kind, code, message)
    };
    match denial.retry_after {
        Some(seconds) if denial.action == "rate_limit" || denial.source == "ban" => {
            with_retry_after(response, seconds)
        }
        _ => response,
    }
}

/// Count, log and audit a WAF verdict. Returns the request log tag and, in
/// block mode, the denial (already audited and counted toward auto-ban).
pub(crate) async fn waf_verdict(
    app: &App,
    ctx: &RequestContext,
    mode: WafMode,
    verdict: &Verdict,
    request: (&str, &Uri, &HeaderMap),
    source: &'static str,
) -> (String, Option<Denial>) {
    let (method, uri, headers) = request;
    let rules = verdict.rules.join(",");
    app.metrics.waf.with_label_values(&[mode.as_str()]).inc();
    for rule in &verdict.rules {
        app.metrics
            .waf_rules
            .with_label_values(&[rule.as_str()])
            .inc();
    }
    let ip = ctx.ip;
    tracing::warn!(%ip, site = ?ctx.site, mode = mode.as_str(), rules = %rules, path = %truncate(uri.path(), 200), request_id = %ctx.request_id, "WAF match");
    let block = mode == WafMode::Block;
    let mut event = SecurityEvent::new(
        ctx,
        method,
        uri,
        headers,
        if block { "block" } else { "detect" },
        source,
        if block { verdict.status } else { 0 },
    );
    event.waf_rules = verdict.rules.clone();
    app.security.refused(event, ip, block).await;
    let denial = block.then_some(Denial {
        status: verdict.status,
        source: "waf",
        rule: None,
        action: "block",
        retry_after: None,
    });
    (format!("{}:{rules}", mode.as_str()), denial)
}

fn finish_denial(mut fin: Finalizer, denial: &Denial, response: Response) -> Response {
    let reason = match (denial.source, denial.action) {
        ("waf", _) => "waf",
        ("ip_rate", _) => "ip_rate_limit",
        ("ban", _) => "banned",
        ("origin", _) => "origin",
        (_, "rate_limit") => "rule_rate_limit",
        _ => "rule",
    };
    fin.app.metrics.rejected.with_label_values(&[reason]).inc();
    fin.record.status = response.status().as_u16();
    fin.record.outcome = format!("rejected:{reason}");
    fin.record.security = denial.rule.clone();
    response
}

/// A challenge rule matched and the client holds no clearance: browsers get
/// the proof-of-work page, other clients a plain refusal.
fn challenge_response(
    app: &App,
    ctx: &RequestContext,
    req: &Request,
    rule: &str,
    proxy_site: bool,
) -> Response {
    let event = SecurityEvent::new(
        ctx,
        req.method().as_str(),
        req.uri(),
        req.headers(),
        "challenge",
        "rule",
        403,
    );
    app.security.audit.record(event.rule(rule));
    app.metrics.rejected.with_label_values(&["challenge"]).inc();
    let browser = req
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"));
    if !browser {
        let denial = Denial {
            status: 403,
            source: "rule",
            rule: Some(rule.to_string()),
            action: "challenge",
            retry_after: None,
        };
        let mut response = denial_response(&denial, proxy_site);
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    }
    let policy = app.security.policy.load();
    let difficulty = policy.challenge.difficulty;
    let user_agent = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = app.security.challenger.issue(
        ctx.ip,
        user_agent,
        difficulty,
        crate::security::state::now(),
    );
    let script_nonce = format!("{:016x}", fastrand::u64(..));
    let target = req.uri().path_and_query().map_or("/", |p| p.as_str());
    let html = challenge::page(
        &token,
        difficulty,
        challenge::safe_return(target),
        &script_nonce,
    );
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{script_nonce}'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    );
    let mut response = (
        StatusCode::FORBIDDEN,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        html,
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&csp) {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, v);
    }
    response
}

#[derive(serde::Deserialize)]
struct Solution {
    token: String,
    nonce: String,
    #[serde(rename = "return", default)]
    return_to: String,
}

/// `POST /.fleet/challenge`: check the proof of work and issue a clearance.
async fn solve_challenge(app: &App, ctx: &RequestContext, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let user_agent = parts
        .headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = if parts.method == axum::http::Method::POST {
        timeout(
            std::time::Duration::from_secs(10),
            axum::body::to_bytes(body, 4096),
        )
        .await
        .ok()
        .and_then(Result::ok)
    } else {
        None
    };
    let solution = body.and_then(|b| serde_urlencoded::from_bytes::<Solution>(&b).ok());
    let now = crate::security::state::now();
    let solved = solution.as_ref().is_some_and(|s| {
        app.security
            .challenger
            .verify_solution(&s.token, &s.nonce, ctx.ip, &user_agent, now)
    });
    if !solved {
        let event = SecurityEvent::new(
            ctx,
            parts.method.as_str(),
            &parts.uri,
            &parts.headers,
            "block",
            "challenge",
            403,
        );
        app.security
            .refused(event.detail("invalid challenge solution"), ctx.ip, true)
            .await;
        return (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "challenge failed; reload the page to try again",
        )
            .into_response();
    }
    let ttl = app.security.policy.load().challenge.ttl_secs;
    let cookie = app
        .security
        .challenger
        .clearance(ctx.ip, &user_agent, ttl, now);
    let secure = if app.config.tls.is_some() {
        "; Secure"
    } else {
        ""
    };
    let target = solution
        .as_ref()
        .map_or("/", |s| challenge::safe_return(&s.return_to));
    let mut response = (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, target.to_string())],
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{}={cookie}; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Lax{secure}",
        challenge::COOKIE
    )) {
        response.headers_mut().insert(header::SET_COOKIE, v);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The request context set by [`edge_guard`] (or a minimal one).
pub(crate) fn context(app: &App, peer: SocketAddr, req: &Request) -> RequestContext {
    req.extensions()
        .get::<RequestContext>()
        .cloned()
        .unwrap_or_else(|| RequestContext {
            request_id: request_id(),
            ip: client_ip(app, peer, req.headers()),
            ..Default::default()
        })
}

/// Runs before routing for every public request: origin check, bans and
/// policy rules, per-IP request budget, then WAF evaluation of the request
/// line and headers. Refusals are audited; blocks count toward auto-ban.
pub async fn edge_guard(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: Request,
    next: Next,
) -> Response {
    // Routing, the WAF, the policy and the upstream must all see the same
    // host: one Host header (RFC 9112 §3.2), and for absolute-form targets
    // and HTTP/2 the target's authority, which takes precedence over Host
    // (RFC 9112 §3.2.2).
    if req.headers().get_all(header::HOST).iter().nth(1).is_some() {
        return (StatusCode::BAD_REQUEST, "more than one Host header").into_response();
    }
    if let Some(host) = req.uri().host() {
        // Without any userinfo the authority may carry.
        let authority = match req.uri().port_u16() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        if let Ok(value) = HeaderValue::from_str(&authority) {
            req.headers_mut().insert(header::HOST, value);
        }
    }
    let ip = client_ip(&app, peer, req.headers());
    let host = crate::sites::request_host(&req);
    let site = app.sites.find(host.as_deref());
    // Web sites (proxied or files) get pages, the LLM API JSON.
    let proxy_site = site
        .as_ref()
        .is_some_and(|s| s.kind != crate::config::SiteKind::Llm);
    let policy = app.security.policy.load_full();
    let mut ctx = RequestContext {
        request_id: request_id(),
        ip,
        geo: if policy.uses_geo() {
            policy.geo.lookup(ip)
        } else {
            Default::default()
        },
        host: host.unwrap_or_default(),
        site: site.as_ref().map(|s| s.name.clone()),
        skip_waf: false,
        ja4: app.security.ja4.get(&peer),
    };

    let origin_ok = app.security.client_ip.origin_ok(req.headers());
    if req.uri().path() == challenge::PATH && origin_ok && app.security.state.banned(ip).is_none() {
        return solve_challenge(&app, &ctx, req).await;
    }

    let mut notes = Notes::new();
    let mut decision = if origin_ok {
        let path = normalize_path(req.uri().path());
        let lookups = app.security.lookups();
        let facts = Facts {
            ip,
            geo: &ctx.geo,
            host: &ctx.host,
            method: req.method().as_str(),
            path: &path,
            query: req.uri().query().unwrap_or(""),
            headers: req.headers(),
            ja4: ctx.ja4.as_deref(),
            lookups: &lookups,
        };
        app.security.evaluate(&policy, &facts, &mut notes).await
    } else {
        Decision::Deny(Denial {
            status: 403,
            source: "origin",
            rule: None,
            action: "block",
            retry_after: None,
        })
    };
    drop(policy);
    for (rule, action) in notes {
        let event = SecurityEvent::new(
            &ctx,
            req.method().as_str(),
            req.uri(),
            req.headers(),
            action,
            "rule",
            0,
        );
        app.security.audit.record(event.rule(rule));
    }

    if let Decision::Pass { skip_waf } = decision {
        ctx.skip_waf = skip_waf;
        // Allow-listed sources are exempt from the per-IP budget too.
        if !skip_waf && let Err(retry_after) = app.ip_limiter.check(ip) {
            decision = Decision::Deny(Denial {
                status: 429,
                source: "ip_rate",
                rule: None,
                action: "rate_limit",
                retry_after: Some(retry_after),
            });
        }
    }

    let mut waf_denial = None;
    let mode = site.as_ref().map_or(WafMode::Off, |s| {
        s.waf_mode(app.waf().as_ref().map(|w| w.mode))
    });
    if let (Decision::Pass { skip_waf: false }, Some(waf), true) =
        (&decision, app.waf(), mode != WafMode::Off)
    {
        let uri = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        let head = RequestHead {
            method: req.method().as_str(),
            uri,
            version: http_version(req.version()),
            headers: req.headers(),
            authority: req.uri().authority().map(|a| a.as_str()),
            peer: SocketAddr::new(ip, peer.port()),
        };
        // Requests without a body are evaluated completely here (CRS checks
        // query arguments in phase 2); bodies are inspected after
        // authentication by the handler.
        let has_body = declares_body(req.headers(), req.body());
        let verdict = if has_body {
            waf.check_head(&head)
        } else {
            waf.check_body(&head, b"")
        };
        if let Some(verdict) = verdict {
            let (tag, denial) = waf_verdict(
                &app,
                &ctx,
                mode,
                &verdict,
                (req.method().as_str(), req.uri(), req.headers()),
                "waf",
            )
            .await;
            match denial {
                Some(denial) => waf_denial = Some((tag, denial)),
                None => {
                    req.extensions_mut().insert(WafDetected(tag));
                }
            }
        }
        if has_body {
            // Only the head was inspected: the handler owes the body phase.
            req.extensions_mut().insert(WafBodyPending);
        }
    }

    let (denial, waf_tag) = match (decision, waf_denial) {
        (Decision::Challenge { rule }, _) => {
            return challenge_response(&app, &ctx, &req, &rule, proxy_site);
        }
        (Decision::Deny(denial), _) => {
            let event = SecurityEvent::new(
                &ctx,
                req.method().as_str(),
                req.uri(),
                req.headers(),
                denial.action,
                denial.source,
                denial.status,
            );
            let event = match &denial.rule {
                Some(rule) => event.rule(rule.clone()),
                None => event,
            };
            let strike = denial.source == "rule" && denial.action == "block";
            app.security.refused(event, ip, strike).await;
            (denial, None)
        }
        (Decision::Pass { .. }, Some((tag, denial))) => (denial, Some(tag)),
        (Decision::Pass { .. }, None) => {
            if let Some(site) = site {
                req.extensions_mut().insert(site);
            }
            req.extensions_mut().insert(ctx);
            return next.run(req).await;
        }
    };
    let record = RequestRecord {
        ts: fleet_common::util::unix_now(),
        request_id: ctx.request_id.clone(),
        endpoint: truncate(req.uri().path(), 200),
        client_ip: ip.to_string(),
        user_agent: req
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.chars().take(200).collect()),
        waf: waf_tag,
        ja4: ctx.ja4.as_deref().map(str::to_string),
        ..Default::default()
    };
    let fin = Finalizer::new(app.clone(), record, Instant::now());
    let response = denial_response(&denial, proxy_site);
    finish_denial(fin, &denial, response)
}

/// Whether a request carries a body: a Content-Length above zero, however
/// written (`00` is zero; an unparsable one counts as a body), or without
/// one, a body stream not ended with the headers (chunked, HTTP/2, HTTP/3).
/// The edge guard and the handlers must agree on this, or a request could
/// fall between their WAF phases.
pub(crate) fn declares_body(headers: &HeaderMap, body: &axum::body::Body) -> bool {
    match headers.get(header::CONTENT_LENGTH) {
        Some(len) => len
            .to_str()
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .is_none_or(|n| n > 0),
        None => !axum::body::HttpBody::is_end_stream(body),
    }
}

/// Set by the edge guard when it inspected only the head of a request: the
/// body phase (where CRS checks arguments) is the handler's to run.
#[derive(Clone, Copy)]
pub(crate) struct WafBodyPending;

fn truncate(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Where one attempt goes.
enum Upstream {
    Node(InflightGuard),
    Provider(Arc<ProviderRuntime>),
}

impl Upstream {
    fn label(&self) -> String {
        match self {
            Upstream::Node(g) => g.node().id.clone(),
            Upstream::Provider(p) => format!("provider:{}", p.name),
        }
    }

    fn url(&self, endpoint: Endpoint) -> String {
        let suffix = match endpoint {
            Endpoint::Chat => "chat/completions",
            Endpoint::Completion => "completions",
        };
        match self {
            Upstream::Node(g) => format!("{}/v1/{suffix}", g.node().base_url),
            Upstream::Provider(p) => format!("{}/{suffix}", p.base_url),
        }
    }

    fn trip(&self, open: std::time::Duration) {
        match self {
            Upstream::Node(g) => g.node().trip(open),
            Upstream::Provider(p) => p.trip(open),
        }
    }

    fn reset(&self) {
        match self {
            Upstream::Node(g) => g.node().reset_circuit(),
            Upstream::Provider(p) => p.reset_circuit(),
        }
    }
}

/// Try the route's targets in order until one answers. Only failures before
/// any byte reaches the client move on to the next node or target.
async fn forward(
    app: Arc<App>,
    mut fin: Finalizer,
    endpoint: Endpoint,
    model: &str,
    mut json: Value,
    (stream, client_wants_usage): (bool, bool),
    guard: Option<Arc<LlmGuard>>,
) -> Response {
    let mut payloads: std::collections::HashMap<String, Bytes> = Default::default();
    let mut payload_for = |upstream_model: &str| -> Bytes {
        payloads
            .entry(upstream_model.to_string())
            .or_insert_with(|| {
                json["model"] = Value::String(upstream_model.to_string());
                Bytes::from(serde_json::to_vec(&json).unwrap())
            })
            .clone()
    };
    let max_attempts = app.config.max_attempts as u32;
    let open = std::time::Duration::from_millis(app.config.circuit.open_ms);
    let mut tried: Vec<String> = Vec::new();
    let mut attempts = 0u32;
    let mut last_reason = None;
    'targets: for target in app.router.plan(model) {
        let payload = payload_for(&target.upstream_model);
        loop {
            if attempts >= max_attempts {
                break 'targets;
            }
            let upstream = match &target.kind {
                TargetKind::Pool(pool) => match app.nodes.select(pool, &tried) {
                    Some(node) => Upstream::Node(node.acquire()),
                    None => break,
                },
                TargetKind::Provider(p) => Upstream::Provider(p.clone()),
            };
            let label = upstream.label();
            attempts += 1;
            tried.push(label.clone());
            fin.record.attempts = attempts;
            fin.record.node = Some(label.clone());
            fin.record.region = Some(match &upstream {
                Upstream::Node(g) => g.node().region.clone(),
                Upstream::Provider(_) => "provider".into(),
            });
            let provider = matches!(upstream, Upstream::Provider(_));
            match attempt(
                &app,
                fin,
                upstream,
                endpoint,
                payload.clone(),
                (stream, client_wants_usage),
                guard.as_ref(),
            )
            .await
            {
                Ok(response) => return response,
                Err((reason, returned, upstream)) => {
                    fin = returned;
                    app.metrics
                        .upstream_attempts
                        .with_label_values(&[label.as_str(), reason])
                        .inc();
                    upstream.trip(open);
                    last_reason = Some(reason);
                    tracing::warn!(upstream = %label, reason, request_id = %fin.record.request_id, "upstream attempt failed");
                }
            }
            if provider {
                break; // one attempt per provider target
            }
        }
    }
    let (status, code, message) = match (attempts, last_reason) {
        (0, _) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "no_capacity",
            "no backend is currently available for this model; retry shortly",
        ),
        (_, Some("rate_limited")) => (
            StatusCode::TOO_MANY_REQUESTS,
            "upstream_rate_limited",
            "the model backends are rate limited; retry shortly",
        ),
        _ => (
            StatusCode::BAD_GATEWAY,
            "upstream_unavailable",
            "the model backend failed to respond; retry shortly",
        ),
    };
    fin.record.status = status.as_u16();
    fin.record.outcome = if attempts == 0 {
        "rejected:no_capacity".into()
    } else {
        "upstream_error".into()
    };
    if attempts == 0 {
        app.metrics
            .rejected
            .with_label_values(&["no_capacity"])
            .inc();
    }
    with_retry_after(openai_error(status, "server_error", code, message), 2)
}

type AttemptError = (&'static str, Finalizer, Upstream);

/// One upstream attempt. On failure the finalizer is handed back so the
/// caller can try elsewhere; once any byte is committed the attempt is final.
// The finalizer is moved back and forth once per attempt; boxing it would
// only add an allocation.
#[allow(clippy::result_large_err)]
async fn attempt(
    app: &Arc<App>,
    mut fin: Finalizer,
    upstream: Upstream,
    endpoint: Endpoint,
    payload: Bytes,
    (stream, client_wants_usage): (bool, bool),
    guard: Option<&Arc<LlmGuard>>,
) -> Result<Response, AttemptError> {
    let label = upstream.label();
    let timeouts = &app.config.timeouts;
    let mut builder = app
        .client
        .post(upstream.url(endpoint))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-request-id", fin.record.request_id.as_str())
        .body(payload);
    match &upstream {
        Upstream::Node(_) => {
            if let Some(key) = &app.backend_key {
                builder = builder.bearer_auth(key);
            }
        }
        Upstream::Provider(p) => match p.authorize(builder, &app.imds).await {
            Ok(b) => builder = b,
            Err(e) => {
                tracing::error!(provider = %p.name, error = %format!("{e:#}"), "provider credentials unavailable");
                return Err(("provider_auth", fin, upstream));
            }
        },
    }
    let response = match timeout(timeouts.first_byte(), builder.send()).await {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => {
            let reason = if e.is_connect() {
                "connect_error"
            } else {
                "request_error"
            };
            return Err((reason, fin, upstream));
        }
        Err(_) => return Err(("timeout", fin, upstream)),
    };
    let status = response.status();
    if matches!(status.as_u16(), 500..=504) {
        return Err(("bad_status", fin, upstream));
    }
    if status.as_u16() == 429 {
        return Err(("rate_limited", fin, upstream));
    }
    // A backend rejecting our credentials is a deployment fault, not the
    // client's: never surface it as the client's 401.
    if matches!(status.as_u16(), 401 | 403) {
        return Err(("backend_auth", fin, upstream));
    }
    let request_id = HeaderValue::from_str(&fin.record.request_id).ok();

    if !status.is_success() {
        // Client-caused errors (e.g. context too long) are not retried.
        let body = match timeout(
            timeouts.first_byte(),
            read_limited(response, MAX_ERROR_BODY),
        )
        .await
        {
            Ok(Ok(body)) => body,
            _ => return Err(("error_body", fin, upstream)),
        };
        app.metrics
            .upstream_attempts
            .with_label_values(&[label.as_str(), "client_error"])
            .inc();
        fin.record.status = status.as_u16();
        fin.record.outcome = "completed".into();
        fin.ttfb = Some(fin.started.elapsed());
        let mut out = Response::builder()
            .status(status.as_u16())
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(id) = request_id {
            out = out.header("x-request-id", id);
        }
        return Ok(out.body(Body::from(body)).unwrap());
    }

    if !stream {
        let remaining = timeouts.total().saturating_sub(fin.started.elapsed());
        let body = match timeout(remaining, read_limited(response, MAX_NON_STREAM_RESPONSE)).await {
            Ok(Ok(body)) => body,
            Ok(Err(_)) => return Err(("body_error", fin, upstream)),
            Err(_) => return Err(("timeout", fin, upstream)),
        };
        upstream.reset();
        app.metrics
            .upstream_attempts
            .with_label_values(&[label.as_str(), "ok"])
            .inc();
        fin.ttfb = Some(fin.started.elapsed());
        fin.usage = serde_json::from_slice::<Value>(&body)
            .ok()
            .as_ref()
            .and_then(Usage::from_value);
        let body = match guard.filter(|g| g.inspects_output()) {
            Some(guard) => match serde_json::from_slice::<Value>(&body) {
                Ok(mut value) => {
                    let report = guard.inspect_completion(&mut value, &app.imds).await;
                    if !report.is_empty() {
                        let action = if report.findings.iter().any(|f| f.starts_with("block:")) {
                            "block"
                        } else {
                            report.action()
                        };
                        audit_llm(app, &fin.record, "llm_output", action, &report.summary());
                        note_security(&mut fin.record, format!("output:{}", report.summary()));
                    }
                    Bytes::from(serde_json::to_vec(&value).unwrap_or_default())
                }
                Err(_) => body,
            },
            None => body,
        };
        fin.record.status = 200;
        fin.record.outcome = "completed".into();
        let mut out = Response::builder()
            .status(200)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(id) = request_id {
            out = out.header("x-request-id", id);
        }
        drop(upstream);
        return Ok(out.body(Body::from(body)).unwrap());
    }

    // Streaming: wait for the first chunk before committing, so a backend
    // that dies before producing anything can still be retried.
    let mut chunks = response.bytes_stream();
    let first = match timeout(timeouts.first_byte(), chunks.next()).await {
        Ok(Some(Ok(bytes))) => bytes,
        Ok(Some(Err(_))) | Ok(None) => return Err(("stream_error", fin, upstream)),
        Err(_) => return Err(("timeout", fin, upstream)),
    };
    upstream.reset();
    app.metrics
        .upstream_attempts
        .with_label_values(&[label.as_str(), "ok"])
        .inc();
    fin.ttfb = Some(fin.started.elapsed());
    fin.record.status = 200;
    // Until the stream finishes cleanly, assume the client went away.
    fin.record.outcome = "client_disconnected".into();

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let idle = timeouts.idle();
    let deadline = tokio::time::Instant::from_std(fin.started + timeouts.total());
    let filter = guard.and_then(|g| g.stream_filter(matches!(endpoint, Endpoint::Chat)));
    let task_app = app.clone();
    tokio::spawn(async move {
        // Holds the node's in-flight slot until the stream ends.
        let _upstream = upstream;
        let mut fin = fin;
        let mut sse = SseProcessor::new(client_wants_usage);
        sse.filter = filter;
        let mut client_gone = false;
        if let Some(out) = sse.push(&first) {
            client_gone = tx.send(Ok(out)).await.is_err();
        }
        let deadline = tokio::time::sleep_until(deadline);
        tokio::pin!(deadline);
        while !client_gone {
            if sse.stopped() {
                // Output protection withheld the rest; end the stream (and
                // the generation, by dropping the backend connection).
                let _ = tx.send(Ok(Bytes::from_static(b"data: [DONE]\n\n"))).await;
                fin.record.outcome = "content_filter".into();
                break;
            }
            tokio::select! {
                _ = tx.closed() => { client_gone = true; }
                _ = &mut deadline => { fin.record.outcome = "timeout".into(); break; }
                next = timeout(idle, chunks.next()) => match next {
                    Err(_) => { fin.record.outcome = "timeout".into(); break; }
                    Ok(None) => {
                        if let Some(rest) = sse.finish() {
                            let _ = tx.send(Ok(rest)).await;
                        }
                        fin.record.outcome = "completed".into();
                        break;
                    }
                    Ok(Some(Err(_))) => { fin.record.outcome = "upstream_error".into(); break; }
                    Ok(Some(Ok(bytes))) => {
                        if let Some(out) = sse.push(&bytes) {
                            client_gone = tx.send(Ok(out)).await.is_err();
                        }
                    }
                },
            }
        }
        if let Some(report) = sse
            .filter
            .as_ref()
            .map(|f| &f.report)
            .filter(|r| !r.is_empty())
        {
            let action = if sse.stopped() {
                "block"
            } else {
                report.action()
            };
            audit_llm(
                &task_app,
                &fin.record,
                "llm_output",
                action,
                &report.summary(),
            );
            note_security(&mut fin.record, format!("output:{}", report.summary()));
        }
        if matches!(fin.record.outcome.as_str(), "timeout" | "upstream_error") {
            // Tell the client why the stream ended early.
            let event = format!(
                "data: {}\n\n",
                json!({"error": {"message": "the model backend stopped responding", "type": "server_error", "code": fin.record.outcome}})
            );
            let _ = tx.send(Ok(Bytes::from(event))).await;
        }
        fin.usage = sse.usage;
        // Dropping `chunks` here closes the backend connection, which makes
        // vLLM abort the generation when the client disconnected.
    });

    let mut out = Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-accel-buffering", "no");
    if let Some(id) = request_id {
        out = out.header("x-request-id", id);
    }
    let body = Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx));
    Ok(out.body(body).unwrap())
}

async fn read_limited(response: reqwest::Response, limit: usize) -> anyhow::Result<Bytes> {
    let mut stream = response.bytes_stream();
    let mut out = bytes::BytesMut::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        anyhow::ensure!(
            out.len() + chunk.len() <= limit,
            "response exceeds {limit} bytes"
        );
        out.extend_from_slice(&chunk);
    }
    Ok(out.freeze())
}
