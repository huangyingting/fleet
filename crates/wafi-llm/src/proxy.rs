//! The LLM API's request path: admission (quotas), validation, prompt
//! protection, backend selection and streaming pass-through. Callers are
//! authenticated by the auth extension before the request gets here.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use futures_util::StreamExt;
use http::{HeaderValue, StatusCode, header};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::time::timeout;
use wafi_auth::keys::KeyEntry;
use wafi_core::App;
use wafi_core::ext::Principal;
use wafi_core::guard::{WafDetected, context, denial_error, http_version, waf_verdict};
use wafi_core::reqlog::RequestRecord;
use wafi_core::security::Denial;
use wafi_core::security::audit::SecurityEvent;
use wafi_core::waf::{PendingHead, RequestHead, WafMode};
use wafi_http::Body;
use wafi_http::router::{ConnectInfo, IntoResponse, Json, Request, Response, State};

use crate::Llm;
use crate::error::{openai_error, with_retry_after};
use crate::guard::LlmGuard;
use crate::limits::{Admission, Rejection};
use crate::nodes::InflightGuard;
use crate::routing::{ProviderRuntime, TargetKind};
use crate::sse::{SseProcessor, Usage};
use crate::validate::{Endpoint, Invalid, validate};

const MAX_NON_STREAM_RESPONSE: usize = 16 * 1024 * 1024;
const MAX_ERROR_BODY: usize = 64 * 1024;

/// The request log fields of the LLM API.
#[derive(Default)]
struct LlmFields {
    model: Option<String>,
    region: Option<String>,
    stream: bool,
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
}

impl LlmFields {
    fn write(&mut self, record: &mut RequestRecord) {
        let ext = &mut record.ext;
        ext.insert("model".into(), json!(self.model.take()));
        ext.insert("region".into(), json!(self.region.take()));
        ext.insert("stream".into(), json!(self.stream));
        ext.insert("prompt_tokens".into(), json!(self.prompt_tokens));
        ext.insert("completion_tokens".into(), json!(self.completion_tokens));
    }

    /// Every record of the gateway carries these keys (null when unset).
    pub(crate) fn defaults() -> serde_json::Map<String, Value> {
        let mut map = serde_json::Map::new();
        for key in ["model", "region", "prompt_tokens", "completion_tokens"] {
            map.insert(key.into(), Value::Null);
        }
        map.insert("stream".into(), Value::Bool(false));
        map
    }
}

/// The caller's quotas, as authenticated before the request got here.
fn principal_key(req: &Request) -> Option<Arc<KeyEntry>> {
    req.extensions()
        .get::<Principal>()
        .and_then(wafi_auth::key_entry)
}

/// No principal: the site's authentication did not run (it always does for
/// the LLM API); refuse rather than serve anonymously.
fn unauthenticated(fin: Finalizer) -> Response {
    reject(
        fin,
        StatusCode::UNAUTHORIZED,
        "invalid_api_key",
        "invalid_request_error",
        "invalid API key",
    )
}

pub(crate) fn llm_defaults() -> serde_json::Map<String, Value> {
    LlmFields::defaults()
}

/// Everything recorded about a request, emitted exactly once on drop —
/// whether the request completed, failed, or the client went away.
struct Finalizer {
    llm: Arc<Llm>,
    record: RequestRecord,
    fields: LlmFields,
    started: Instant,
    model_label: String,
    admission: Option<Admission>,
    est_prompt_tokens: u64,
    refund_precharge: bool,
    usage: Option<Usage>,
    ttfb: Option<std::time::Duration>,
    /// The request's trace, continued by upstream requests.
    trace: Option<wafi_core::trace::TraceContext>,
}

impl Finalizer {
    fn new(llm: Arc<Llm>, record: RequestRecord, started: Instant) -> Self {
        llm.metrics.inflight.inc();
        Self {
            llm,
            record,
            fields: LlmFields::default(),
            started,
            model_label: "unknown".into(),
            admission: None,
            est_prompt_tokens: 0,
            refund_precharge: false,
            usage: None,
            ttfb: None,
            trace: None,
        }
    }
}

fn sum_json_string_bytes(value: &Value) -> usize {
    match value {
        Value::String(s) => s.len(),
        Value::Array(items) => items.iter().map(sum_json_string_bytes).sum(),
        Value::Object(map) => map.values().map(sum_json_string_bytes).sum(),
        _ => 0,
    }
}

fn count_token_id_elements(value: &Value) -> u64 {
    match value {
        Value::Number(_) => 1,
        Value::Array(items) => items
            .iter()
            .map(count_token_id_elements)
            .fold(0u64, u64::saturating_add),
        _ => 0,
    }
}

fn estimate_prompt_tokens(json: &Value) -> u64 {
    let Some(map) = json.as_object() else {
        return 1;
    };
    let mut bytes = 0usize;
    for key in [
        "messages",
        "prompt",
        "suffix",
        "tools",
        "functions",
        "prediction",
    ] {
        if let Some(v) = map.get(key) {
            bytes = bytes.saturating_add(sum_json_string_bytes(v));
        }
    }
    let mut token_ids = 0u64;
    for key in ["prompt", "prompt_token_ids"] {
        if let Some(v) = map.get(key) {
            token_ids = token_ids.saturating_add(count_token_id_elements(v));
        }
    }
    (bytes as u64).div_ceil(4).saturating_add(token_ids).max(1)
}

impl Drop for Finalizer {
    fn drop(&mut self) {
        let metrics = &self.llm.metrics;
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
            self.fields.prompt_tokens = Some(usage.prompt_tokens);
            self.fields.completion_tokens = Some(usage.completion_tokens);
        } else if self.refund_precharge
            && let Some(admission) = &self.admission
        {
            admission.charge_tokens(0);
        }
        self.record.duration_ms = elapsed.as_millis() as u64;
        self.fields.write(&mut self.record);
        self.llm.app.reqlog.record(std::mem::take(&mut self.record));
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
    fin.llm
        .app
        .metrics
        .rejected
        .with_label_values(&[reason])
        .inc();
    fin.record.status = status.as_u16();
    fin.record.outcome = format!("rejected:{reason}");
    openai_error(status, kind, reason, message)
}

pub async fn list_models(
    State(llm): State<Arc<Llm>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let started = Instant::now();
    let ctx = context(&llm.app, peer, &req);
    let ip = ctx.ip;
    let record = RequestRecord {
        ts: wafi_common::util::unix_now(),
        request_id: ctx.request_id.clone(),
        endpoint: "/v1/models".into(),
        client_ip: ip.to_string(),
        ja4: ctx.ja4.as_deref().map(str::to_string),
        trace_id: ctx.trace_id.clone(),
        ..Default::default()
    };
    let mut fin = Finalizer::new(llm.clone(), record, started);
    fin.trace = req
        .extensions()
        .get::<wafi_core::trace::TraceContext>()
        .cloned();
    let Some(key) = principal_key(&req) else {
        return unauthenticated(fin);
    };
    fin.record.key_id = Some(key.id.clone());
    fin.record.status = 200;
    fin.record.outcome = "completed".into();
    let data: Vec<Value> = llm
        .router
        .models(&llm.nodes)
        .into_iter()
        .filter(|m| key.allows_model(m))
        .map(|m| json!({"id": m, "object": "model", "owned_by": "wafi"}))
        .collect();
    Json(json!({"object": "list", "data": data})).into_response()
}

pub async fn completions(
    State(llm): State<Arc<Llm>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    let app = llm.app.clone();
    let started = Instant::now();
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();
    let ctx = context(&app, peer, &req);
    let ip = ctx.ip;
    let request_uri = req.uri().clone();
    let record = RequestRecord {
        ts: wafi_common::util::unix_now(),
        request_id: ctx.request_id.clone(),
        endpoint: path.clone(),
        client_ip: ip.to_string(),
        ja4: ctx.ja4.as_deref().map(str::to_string),
        trace_id: ctx.trace_id.clone(),
        user_agent: headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.chars().take(200).collect()),
        ..Default::default()
    };
    let mut fin = Finalizer::new(llm.clone(), record, started);
    fin.record.waf = req.extensions().get::<WafDetected>().map(|d| d.0.clone());
    fin.trace = req
        .extensions()
        .get::<wafi_core::trace::TraceContext>()
        .cloned();
    let site = req
        .extensions()
        .get::<Arc<wafi_core::sites::Site>>()
        .cloned();
    let Some(key) = principal_key(&req) else {
        return unauthenticated(fin);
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
    let pending_head = req.extensions().get::<PendingHead>().cloned();
    let body_timeout = std::time::Duration::from_millis(app.config.edge.body_read_timeout_ms);
    let body = match timeout(
        body_timeout,
        wafi_http::body::to_bytes(req.into_body(), app.config.max_body_bytes),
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
        if let Some(verdict) = waf.check_body_after(&head, &body, pending_head.as_ref()) {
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
                let response = crate::error::api_error(&denial_error(&denial));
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
        &llm.config.request_limits,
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
    if !llm.router.has_model(&model, &llm.nodes) || !key.allows_model(&model) {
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
    fin.fields.model = Some(model.clone());
    let stream = json.get("stream").and_then(Value::as_bool).unwrap_or(false);
    fin.fields.stream = stream;
    let est_prompt_tokens = estimate_prompt_tokens(&json);
    fin.est_prompt_tokens = est_prompt_tokens;

    match llm.limiter.admit_with_estimate(&key, est_prompt_tokens) {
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
    let guard = app.security.policy.load().part::<LlmGuard>("llm");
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
                fin.refund_precharge = true;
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

    // Log probabilities would repeat what output protection takes out.
    if let Some(guard) = &guard
        && guard.strip_logprob_params(&mut json)
    {
        note_security(&mut fin.record, "output:logprobs_removed".into());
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
        llm,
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
        ts: wafi_common::util::unix_now(),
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

fn finish_denial(mut fin: Finalizer, denial: &Denial, response: Response) -> Response {
    let reason = match (denial.source, denial.action) {
        ("waf", _) => "waf",
        ("ip_rate", _) => "ip_rate_limit",
        ("ban", _) => "banned",
        ("origin", _) => "origin",
        (_, "rate_limit") => "rule_rate_limit",
        _ => "rule",
    };
    fin.llm
        .app
        .metrics
        .rejected
        .with_label_values(&[reason])
        .inc();
    fin.record.status = response.status().as_u16();
    fin.record.outcome = format!("rejected:{reason}");
    fin.record.security = denial.rule.clone();
    response
}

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
    llm: Arc<Llm>,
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
    let app = &llm.app;
    let max_attempts = llm.config.max_attempts as u32;
    let open = std::time::Duration::from_millis(app.config.circuit.open_ms);
    let mut tried: Vec<String> = Vec::new();
    let mut attempts = 0u32;
    let mut last_reason = None;
    'targets: for target in llm.router.plan(model) {
        let payload = payload_for(&target.upstream_model);
        loop {
            if attempts >= max_attempts {
                break 'targets;
            }
            let upstream = match &target.kind {
                TargetKind::Pool(pool) => match llm.nodes.select(pool, &tried) {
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
            fin.fields.region = Some(match &upstream {
                Upstream::Node(g) => g.node().region.clone(),
                Upstream::Provider(_) => "provider".into(),
            });
            let provider = matches!(upstream, Upstream::Provider(_));
            match attempt(
                &llm,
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
                    llm.metrics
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
        fin.refund_precharge = true;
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
    llm: &Arc<Llm>,
    mut fin: Finalizer,
    upstream: Upstream,
    endpoint: Endpoint,
    payload: Bytes,
    (stream, client_wants_usage): (bool, bool),
    guard: Option<&Arc<LlmGuard>>,
) -> Result<Response, AttemptError> {
    let app = &llm.app;
    let label = upstream.label();
    let timeouts = &app.config.timeouts;
    let mut builder = app
        .client
        .post(upstream.url(endpoint))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-request-id", fin.record.request_id.as_str())
        .body(payload);
    if let Some(trace) = &fin.trace {
        let mut headers = http::HeaderMap::new();
        trace.propagate(&mut headers, None);
        builder = builder.headers(headers);
    }
    match &upstream {
        Upstream::Node(_) => {
            if let Some(key) = &llm.backend_key {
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
        llm.metrics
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

    // When output guardrails are active on a streaming request, verify the
    // upstream actually responded with `text/event-stream`. If the backend
    // returned a non-streaming JSON completion (`application/json`), route it
    // through the buffered `inspect_completion` path; otherwise fail closed so
    // non-SSE or duplicate-Content-Type payloads cannot bypass `SseProcessor`.
    let output_guarded = guard.is_some_and(|g| g.inspects_output());
    let upstream_kind = classify_upstream_stream_content_type(response.headers());
    if stream && output_guarded && upstream_kind == UpstreamStreamContentType::Other {
        audit_llm(
            app,
            &fin.record,
            "llm_output",
            "block",
            "block:uninspectable_output",
        );
        note_security(&mut fin.record, "output:block:uninspectable_output".into());
        fin.record.status = StatusCode::BAD_GATEWAY.as_u16();
        fin.record.outcome = "content_filter".into();
        drop(upstream);
        return Ok(openai_error(
            StatusCode::BAD_GATEWAY,
            "server_error",
            "uninspectable_output",
            "the model backend returned an uninspectable response",
        ));
    }
    let effective_stream =
        stream && (!output_guarded || upstream_kind == UpstreamStreamContentType::Sse);

    if !effective_stream {
        let remaining = timeouts.total().saturating_sub(fin.started.elapsed());
        let body = match timeout(remaining, read_limited(response, MAX_NON_STREAM_RESPONSE)).await {
            Ok(Ok(body)) => body,
            Ok(Err(_)) => return Err(("body_error", fin, upstream)),
            Err(_) => return Err(("timeout", fin, upstream)),
        };
        upstream.reset();
        llm.metrics
            .upstream_attempts
            .with_label_values(&[label.as_str(), "ok"])
            .inc();
        fin.ttfb = Some(fin.started.elapsed());
        let parsed_body = serde_json::from_slice::<Value>(&body);
        fin.usage = parsed_body
            .as_ref()
            .ok()
            .and_then(Usage::from_value)
            .or_else(|| {
                Some(Usage {
                    prompt_tokens: fin.est_prompt_tokens,
                    completion_tokens: (body.len() as u64).div_ceil(4).max(1),
                })
            });
        let body = match guard.filter(|g| g.inspects_output()) {
            Some(guard) => match parsed_body {
                Ok(mut value @ Value::Object(_)) => {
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
                _ => {
                    // Fail closed when output guardrails are active and the
                    // backend returned non-JSON or a non-object JSON payload.
                    audit_llm(
                        app,
                        &fin.record,
                        "llm_output",
                        "block",
                        "block:unparseable_output",
                    );
                    note_security(&mut fin.record, "output:block:unparseable_output".into());
                    fin.record.status = StatusCode::BAD_GATEWAY.as_u16();
                    fin.record.outcome = "content_filter".into();
                    drop(upstream);
                    return Ok(openai_error(
                        StatusCode::BAD_GATEWAY,
                        "server_error",
                        "uninspectable_output",
                        "the model backend returned an uninspectable response",
                    ));
                }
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
    llm.metrics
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
    let task_llm = llm.clone();
    tokio::spawn(async move {
        // Holds the node's in-flight slot until the stream ends.
        let _upstream = upstream;
        let mut fin = fin;
        let mut sse = SseProcessor::new(client_wants_usage);
        sse.filter = filter;
        let imds = &task_llm.app.imds;
        // Output waiting for Content Safety (when it checks streams).
        let mut held = bytes::BytesMut::new();
        let out = sse.push(&first);
        let mut client_gone = !deliver(&mut sse, &mut held, out, false, &tx, imds).await;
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
                        let rest = sse.finish();
                        deliver(&mut sse, &mut held, rest, true, &tx, imds).await;
                        fin.record.outcome = if sse.stopped() {
                            let _ = tx.send(Ok(Bytes::from_static(b"data: [DONE]\n\n"))).await;
                            "content_filter"
                        } else {
                            "completed"
                        }
                        .into();
                        break;
                    }
                    Ok(Some(Err(_))) => { fin.record.outcome = "upstream_error".into(); break; }
                    Ok(Some(Ok(bytes))) => {
                        let out = sse.push(&bytes);
                        client_gone = !deliver(&mut sse, &mut held, out, false, &tx, imds).await;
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
                &task_llm.app,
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
        fin.usage = sse.usage.or_else(|| {
            Some(Usage {
                prompt_tokens: fin.est_prompt_tokens,
                completion_tokens: sse.estimated_completion_tokens(),
            })
        });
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
    let body = Body::from_channel(rx);
    Ok(out.body(body).unwrap())
}

/// Pass filtered stream output to the client: at once, or, when Content
/// Safety checks the stream, once the text in it has been analyzed (a
/// window at a time, and whatever is left at the end). Output that fails
/// the check is never sent: the client gets a `content_filter` chunk
/// instead. False when the client is gone.
async fn deliver(
    sse: &mut SseProcessor,
    held: &mut bytes::BytesMut,
    out: Option<Bytes>,
    last: bool,
    tx: &mpsc::Sender<Result<Bytes, std::io::Error>>,
    imds: &wafi_http::client::Client,
) -> bool {
    if let Some(out) = out {
        held.extend_from_slice(&out);
    }
    if let Some(filter) = sse.filter.as_mut().filter(|f| f.checks_harm()) {
        let last = last || filter.stopped || held.windows(12).any(|w| w == b"data: [DONE]");
        match filter.harm_window(last) {
            Some(text) => {
                if let Err(stop) = filter.check_harm(imds, &text).await {
                    held.clear();
                    let end = format!("data: {stop}\n\n");
                    return tx.send(Ok(Bytes::from(end))).await.is_ok();
                }
            }
            // Not a window's worth yet: hold on.
            None if !last => return true,
            None => {}
        }
    }
    if held.is_empty() {
        return true;
    }
    tx.send(Ok(held.split().freeze())).await.is_ok()
}

async fn read_limited(
    response: wafi_http::client::Response,
    limit: usize,
) -> anyhow::Result<Bytes> {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpstreamStreamContentType {
    Sse,
    Json,
    Other,
}

fn classify_upstream_stream_content_type(headers: &http::HeaderMap) -> UpstreamStreamContentType {
    let mut iter = headers.get_all(header::CONTENT_TYPE).iter();
    let Some(first) = iter.next() else {
        return UpstreamStreamContentType::Other;
    };
    // Duplicate Content-Type headers are ambiguous (response-splitting / parser
    // differential); fail closed.
    if iter.next().is_some() {
        return UpstreamStreamContentType::Other;
    }
    let Ok(raw) = first.to_str() else {
        return UpstreamStreamContentType::Other;
    };
    // Comma-folded Content-Type headers (RFC 9110 §5.3, e.g.
    // `text/event-stream, text/html`) are ambiguous; fail closed.
    if has_unquoted_comma(raw) {
        return UpstreamStreamContentType::Other;
    }
    let media = raw.split(';').next().map(str::trim).unwrap_or("");
    if media.eq_ignore_ascii_case("text/event-stream") {
        UpstreamStreamContentType::Sse
    } else if media.eq_ignore_ascii_case("application/json")
        || (media.len() > 5
            && media[..media.len() - 5].contains('/')
            && media[media.len() - 5..].eq_ignore_ascii_case("+json"))
    {
        UpstreamStreamContentType::Json
    } else {
        UpstreamStreamContentType::Other
    }
}

fn has_unquoted_comma(value: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    for b in value.bytes() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => return true,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use serde_json::json;

    #[test]
    fn estimate_prompt_tokens_counts_token_id_arrays() {
        let single_ids = json!({ "prompt": [101, 202, 303, 404, 505] });
        assert_eq!(estimate_prompt_tokens(&single_ids), 5);

        let batch_ids = json!({ "prompt": [[1, 2, 3], [4, 5, 6, 7]] });
        assert_eq!(estimate_prompt_tokens(&batch_ids), 7);

        let vllm_ids = json!({ "prompt_token_ids": [10, 20, 30, 40] });
        assert_eq!(estimate_prompt_tokens(&vllm_ids), 4);
    }

    #[test]
    fn upstream_stream_content_type_rejects_ambiguous_or_non_sse_headers() {
        let mut h = http::HeaderMap::new();
        assert_eq!(
            classify_upstream_stream_content_type(&h),
            UpstreamStreamContentType::Other
        );

        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; charset=utf-8"),
        );
        assert_eq!(
            classify_upstream_stream_content_type(&h),
            UpstreamStreamContentType::Sse
        );

        // Duplicate Content-Type (even if first is text/event-stream) must fail closed.
        h.append(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert_eq!(
            classify_upstream_stream_content_type(&h),
            UpstreamStreamContentType::Other
        );

        // Comma-folded Content-Type (RFC 9110 §5.3) must also fail closed.
        h.clear();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream, text/html"),
        );
        assert_eq!(
            classify_upstream_stream_content_type(&h),
            UpstreamStreamContentType::Other
        );

        // Quoted comma inside parameter is still a single Content-Type.
        h.clear();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream; note=\"a,b\""),
        );
        assert_eq!(
            classify_upstream_stream_content_type(&h),
            UpstreamStreamContentType::Sse
        );

        h.clear();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        assert_eq!(
            classify_upstream_stream_content_type(&h),
            UpstreamStreamContentType::Json
        );

        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        assert_eq!(
            classify_upstream_stream_content_type(&h),
            UpstreamStreamContentType::Json
        );

        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert_eq!(
            classify_upstream_stream_content_type(&h),
            UpstreamStreamContentType::Other
        );

        // Non-UTF-8 Content-Type fails closed.
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_bytes(b"text/event-stream\xff").unwrap(),
        );
        assert_eq!(
            classify_upstream_stream_content_type(&h),
            UpstreamStreamContentType::Other
        );
    }
}
