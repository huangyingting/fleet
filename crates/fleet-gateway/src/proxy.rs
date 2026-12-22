//! The request path: authentication, admission, backend selection, and
//! streaming pass-through.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Version, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::time::timeout;

use crate::App;
use crate::error::{openai_error, with_retry_after};
use crate::keys::KeyEntry;
use crate::limits::{Admission, Rejection};
use crate::nodes::InflightGuard;
use crate::reqlog::RequestRecord;
use crate::sse::{SseProcessor, Usage};
use crate::validate::{Endpoint, Invalid, validate};
use crate::waf::{RequestHead, Verdict, WafMode};

const MAX_NON_STREAM_RESPONSE: usize = 16 * 1024 * 1024;
const MAX_ERROR_BODY: usize = 64 * 1024;

pub fn client_ip(app: &App, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    if app.config.trust_loopback_forwarded_for && peer.ip().is_loopback() {
        // Caddy replaces untrusted X-Forwarded-For values with the real peer,
        // so the right-most entry is the client it saw.
        if let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse().ok())
        {
            return ip;
        }
    }
    peer.ip()
}

fn request_id() -> String {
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

fn authenticate(app: &App, headers: &HeaderMap) -> Option<Arc<KeyEntry>> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let secret = value.strip_prefix("Bearer ")?.trim();
    app.keys.authenticate(secret)
}

/// Shared prologue: lockout check and authentication.
fn authorize(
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
    match authenticate(app, headers) {
        Some(key) => Ok((key, fin)),
        None => {
            if app.lockout.record_failure(ip) {
                tracing::warn!(%ip, "client blocked after repeated authentication failures");
            }
            Err(reject(
                fin,
                StatusCode::UNAUTHORIZED,
                "invalid_api_key",
                "invalid_request_error",
                "invalid API key",
            ))
        }
    }
}

pub async fn list_models(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let ip = client_ip(&app, peer, &headers);
    let record = RequestRecord {
        ts: fleet_common::util::unix_now(),
        request_id: request_id(),
        endpoint: "/v1/models".into(),
        client_ip: ip.to_string(),
        ..Default::default()
    };
    let fin = Finalizer::new(app.clone(), record, started);
    let (key, mut fin) = match authorize(&app, ip, &headers, fin) {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    fin.record.key_id = Some(key.id.clone());
    fin.record.status = 200;
    fin.record.outcome = "completed".into();
    let data: Vec<Value> = app
        .nodes
        .models()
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
    let ip = client_ip(&app, peer, &headers);
    let record = RequestRecord {
        ts: fleet_common::util::unix_now(),
        request_id: request_id(),
        endpoint: path.clone(),
        client_ip: ip.to_string(),
        user_agent: headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.chars().take(200).collect()),
        ..Default::default()
    };
    let mut fin = Finalizer::new(app.clone(), record, started);
    fin.record.waf = req.extensions().get::<WafDetected>().map(|d| d.0.clone());
    let (key, mut fin) = match authorize(&app, ip, &headers, fin) {
        Ok(ok) => ok,
        Err(response) => return response,
    };
    fin.record.key_id = Some(key.id.clone());

    if req.uri().query().is_some() {
        return reject(
            fin,
            StatusCode::BAD_REQUEST,
            "unexpected_query",
            "invalid_request_error",
            "this endpoint takes no query parameters",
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
    if let Some(waf) = &app.waf {
        let head = RequestHead {
            method: &method,
            uri: &uri,
            version,
            headers: &headers,
            peer: SocketAddr::new(ip, peer.port()),
        };
        if let Some(verdict) = waf.check_body(&head, &body) {
            let (tag, response) = judge(&app, waf.mode, &verdict, ip, &path);
            match response {
                Some(response) => return finish_waf(fin, tag, response),
                None => fin.record.waf = Some(tag),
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
    let endpoint = if path == "/v1/chat/completions" {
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
    if !app.nodes.has_model(&model) || !key.allows_model(&model) {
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

    // Always ask streams for usage so tokens are accounted; remember whether
    // the client wanted to see that chunk.
    let mut client_wants_usage = true;
    let payload = if stream {
        client_wants_usage = json
            .pointer("/stream_options/include_usage")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if client_wants_usage {
            body
        } else {
            let options = json
                .as_object_mut()
                .unwrap()
                .entry("stream_options")
                .or_insert_with(|| json!({}));
            if !options.is_object() {
                *options = json!({});
            }
            options["include_usage"] = Value::Bool(true);
            Bytes::from(serde_json::to_vec(&json).unwrap())
        }
    } else {
        body
    };

    forward(app, fin, &path, &model, payload, stream, client_wants_usage).await
}

fn http_version(version: Version) -> &'static str {
    match version {
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    }
}

/// Marks a request the WAF matched in detect mode.
#[derive(Clone, Debug)]
pub struct WafDetected(pub String);

/// Count and log a WAF verdict; returns its log tag and, in block mode, the
/// rejection to send.
fn judge(
    app: &App,
    mode: WafMode,
    verdict: &Verdict,
    ip: IpAddr,
    path: &str,
) -> (String, Option<Response>) {
    let rules = verdict.rules.join(",");
    app.metrics.waf.with_label_values(&[mode.as_str()]).inc();
    for rule in &verdict.rules {
        app.metrics
            .waf_rules
            .with_label_values(&[rule.as_str()])
            .inc();
    }
    tracing::warn!(%ip, mode = mode.as_str(), rules = %rules, path = %path.chars().take(200).collect::<String>(), "WAF match");
    let response = (mode == WafMode::Block).then(|| {
        let status = StatusCode::from_u16(verdict.status).unwrap_or(StatusCode::FORBIDDEN);
        openai_error(
            status,
            "invalid_request_error",
            "blocked",
            "request blocked by security policy",
        )
    });
    (format!("{}:{rules}", mode.as_str()), response)
}

fn finish_waf(mut fin: Finalizer, tag: String, response: Response) -> Response {
    fin.app.metrics.rejected.with_label_values(&["waf"]).inc();
    fin.record.status = response.status().as_u16();
    fin.record.outcome = "rejected:waf".into();
    fin.record.waf = Some(tag);
    response
}

/// Runs before routing for every public request: per-IP request budget,
/// then WAF evaluation of the request line and headers.
pub async fn edge_guard(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: Request,
    next: Next,
) -> Response {
    let ip = client_ip(&app, peer, req.headers());
    let ip_limited = app.ip_limiter.check(ip);
    let mut blocked = None;
    if let (Some(waf), Ok(())) = (&app.waf, &ip_limited) {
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
            peer: SocketAddr::new(ip, peer.port()),
        };
        // Requests without a body are evaluated completely here (CRS checks
        // query arguments in phase 2); bodies are inspected after
        // authentication by the handler.
        let has_body = req.headers().contains_key(header::TRANSFER_ENCODING)
            || req
                .headers()
                .get(header::CONTENT_LENGTH)
                .is_some_and(|v| v.as_bytes() != b"0");
        let verdict = if has_body {
            waf.check_head(&head)
        } else {
            waf.check_body(&head, b"")
        };
        if let Some(verdict) = verdict {
            let (tag, response) = judge(&app, waf.mode, &verdict, ip, req.uri().path());
            match response {
                Some(response) => blocked = Some((tag, response)),
                None => {
                    req.extensions_mut().insert(WafDetected(tag));
                }
            }
        }
    }
    if ip_limited.is_ok() && blocked.is_none() {
        return next.run(req).await;
    }
    let record = RequestRecord {
        ts: fleet_common::util::unix_now(),
        request_id: request_id(),
        endpoint: req.uri().path().chars().take(200).collect(),
        client_ip: ip.to_string(),
        user_agent: req
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.chars().take(200).collect()),
        ..Default::default()
    };
    let fin = Finalizer::new(app.clone(), record, Instant::now());
    match (ip_limited, blocked) {
        (Err(retry_after), _) => with_retry_after(
            reject(
                fin,
                StatusCode::TOO_MANY_REQUESTS,
                "ip_rate_limit",
                "rate_limit_error",
                "too many requests from this address",
            ),
            retry_after,
        ),
        (Ok(()), Some((tag, response))) => finish_waf(fin, tag, response),
        (Ok(()), None) => unreachable!("handled above"),
    }
}

fn truncate(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

async fn forward(
    app: Arc<App>,
    mut fin: Finalizer,
    path: &str,
    model: &str,
    payload: Bytes,
    stream: bool,
    client_wants_usage: bool,
) -> Response {
    let mut tried: Vec<String> = Vec::new();
    let mut attempts = 0u32;
    while (attempts as usize) < app.config.max_attempts {
        let Some(node) = app.nodes.select(model, &tried) else {
            break;
        };
        attempts += 1;
        tried.push(node.id.clone());
        fin.record.attempts = attempts;
        fin.record.node = Some(node.id.clone());
        fin.record.region = Some(node.region.clone());
        let guard = node.acquire();
        match attempt(
            &app,
            fin,
            guard,
            path,
            payload.clone(),
            stream,
            client_wants_usage,
        )
        .await
        {
            Ok(response) => return response,
            Err((reason, returned)) => {
                fin = returned;
                app.metrics
                    .upstream_attempts
                    .with_label_values(&[node.id.as_str(), reason])
                    .inc();
                node.trip(std::time::Duration::from_millis(app.config.circuit.open_ms));
                tracing::warn!(node = %node.id, reason, request_id = %fin.record.request_id, "backend attempt failed");
            }
        }
    }
    let (status, code, message) = if attempts == 0 {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "no_capacity",
            "no backend is currently available for this model; retry shortly",
        )
    } else {
        (
            StatusCode::BAD_GATEWAY,
            "upstream_unavailable",
            "the model backend failed to respond; retry shortly",
        )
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

/// One backend attempt. On failure the finalizer is handed back so the caller
/// can retry; once any byte is committed to the client the attempt is final.
// The finalizer is moved back and forth once per attempt; boxing it would
// only add an allocation.
#[allow(clippy::result_large_err)]
async fn attempt(
    app: &Arc<App>,
    mut fin: Finalizer,
    guard: InflightGuard,
    path: &str,
    payload: Bytes,
    stream: bool,
    client_wants_usage: bool,
) -> Result<Response, (&'static str, Finalizer)> {
    let node = guard.node().clone();
    let timeouts = &app.config.timeouts;
    let mut builder = app
        .client
        .post(format!("{}{}", node.base_url, path))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-request-id", fin.record.request_id.as_str())
        .body(payload);
    if let Some(key) = &app.backend_key {
        builder = builder.bearer_auth(key);
    }
    let response = match timeout(timeouts.first_byte(), builder.send()).await {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => {
            return Err((
                if e.is_connect() {
                    "connect_error"
                } else {
                    "request_error"
                },
                fin,
            ));
        }
        Err(_) => return Err(("timeout", fin)),
    };
    let status = response.status();
    if matches!(status.as_u16(), 502..=504) {
        return Err(("bad_status", fin));
    }
    // A backend rejecting our credentials is a deployment fault, not the
    // client's: never surface it as the client's 401.
    if matches!(status.as_u16(), 401 | 403) {
        return Err(("backend_auth", fin));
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
            _ => return Err(("error_body", fin)),
        };
        app.metrics
            .upstream_attempts
            .with_label_values(&[node.id.as_str(), "client_error"])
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
            Ok(Err(_)) => return Err(("body_error", fin)),
            Err(_) => return Err(("timeout", fin)),
        };
        node.reset_circuit();
        app.metrics
            .upstream_attempts
            .with_label_values(&[node.id.as_str(), "ok"])
            .inc();
        fin.ttfb = Some(fin.started.elapsed());
        fin.usage = serde_json::from_slice::<Value>(&body)
            .ok()
            .as_ref()
            .and_then(Usage::from_value);
        fin.record.status = 200;
        fin.record.outcome = "completed".into();
        let mut out = Response::builder()
            .status(200)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(id) = request_id {
            out = out.header("x-request-id", id);
        }
        drop(guard);
        return Ok(out.body(Body::from(body)).unwrap());
    }

    // Streaming: wait for the first chunk before committing, so a backend
    // that dies before producing anything can still be retried.
    let mut upstream = response.bytes_stream();
    let first = match timeout(timeouts.first_byte(), upstream.next()).await {
        Ok(Some(Ok(bytes))) => bytes,
        Ok(Some(Err(_))) | Ok(None) => return Err(("stream_error", fin)),
        Err(_) => return Err(("timeout", fin)),
    };
    node.reset_circuit();
    app.metrics
        .upstream_attempts
        .with_label_values(&[node.id.as_str(), "ok"])
        .inc();
    fin.ttfb = Some(fin.started.elapsed());
    fin.record.status = 200;
    // Until the stream finishes cleanly, assume the client went away.
    fin.record.outcome = "client_disconnected".into();

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let idle = timeouts.idle();
    let deadline = tokio::time::Instant::from_std(fin.started + timeouts.total());
    tokio::spawn(async move {
        let _guard = guard;
        let mut fin = fin;
        let mut sse = SseProcessor::new(client_wants_usage);
        let mut client_gone = false;
        if let Some(out) = sse.push(&first) {
            client_gone = tx.send(Ok(out)).await.is_err();
        }
        let deadline = tokio::time::sleep_until(deadline);
        tokio::pin!(deadline);
        while !client_gone {
            tokio::select! {
                _ = tx.closed() => { client_gone = true; }
                _ = &mut deadline => { fin.record.outcome = "timeout".into(); break; }
                next = timeout(idle, upstream.next()) => match next {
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
        if matches!(fin.record.outcome.as_str(), "timeout" | "upstream_error") {
            // Tell the client why the stream ended early.
            let event = format!(
                "data: {}\n\n",
                json!({"error": {"message": "the model backend stopped responding", "type": "server_error", "code": fin.record.outcome}})
            );
            let _ = tx.send(Ok(Bytes::from(event))).await;
        }
        fin.usage = sse.usage;
        // Dropping `upstream` here closes the backend connection, which makes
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
