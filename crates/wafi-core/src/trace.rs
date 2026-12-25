//! Distributed tracing (OpenTelemetry): W3C trace context in and out, a
//! server span per request and a client span per upstream attempt,
//! exported in batches over OTLP/HTTP (JSON).
//!
//! * `traceparent` from clients is continued (with its sampling decision)
//!   when `accept_incoming`; otherwise each request starts a trace, kept
//!   at `sample_ratio`.
//! * Upstreams get the gateway's `traceparent` (and the client's
//!   `tracestate`), sampled or not, so their spans join the trace.
//! * Spans wait in a bounded queue: when the collector is slow or down
//!   they are dropped and counted, never holding up requests.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use wafi_http::router::Response;
use wafi_http::router::middleware::Next;
use wafi_http::router::{ConnectInfo, Request, State};

use crate::App;
use crate::config::Tracing;

const QUEUE: usize = 8192;
const BATCH: usize = 512;
const FLUSH_EVERY: Duration = Duration::from_secs(2);
const EXPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// SpanKind (OTLP).
const SERVER: u8 = 2;
const CLIENT: u8 = 3;

/// The trace a request belongs to, and its server span.
#[derive(Clone, Debug)]
pub struct TraceContext {
    pub trace: [u8; 16],
    /// The gateway's server span.
    pub span: [u8; 8],
    pub sampled: bool,
    pub tracestate: Option<HeaderValue>,
}

impl TraceContext {
    pub fn trace_id(&self) -> String {
        wafi_common::hex::encode(self.trace)
    }

    /// `traceparent` for a request the gateway makes under span `span`.
    pub fn traceparent(&self, span: [u8; 8]) -> HeaderValue {
        let value = format!(
            "00-{}-{}-{:02x}",
            wafi_common::hex::encode(self.trace),
            wafi_common::hex::encode(span),
            u8::from(self.sampled)
        );
        HeaderValue::from_str(&value).expect("hex")
    }

    /// Replace the trace headers of an outgoing request: a child of the
    /// server span (`span`, from [`Tracer::client_span`], when the attempt
    /// is recorded).
    pub fn propagate(&self, headers: &mut HeaderMap, span: Option<[u8; 8]>) {
        headers.insert("traceparent", self.traceparent(span.unwrap_or(self.span)));
        match &self.tracestate {
            Some(state) => {
                headers.insert("tracestate", state.clone());
            }
            None => {
                headers.remove("tracestate");
            }
        }
    }
}

/// `traceparent` (W3C Trace Context level 1): version 00, a non-zero trace
/// and parent, flags.
fn parse_traceparent(value: &str) -> Option<([u8; 16], [u8; 8], bool)> {
    let mut parts = value.trim().split('-');
    let version = parts.next()?;
    let (trace, parent, flags) = (parts.next()?, parts.next()?, parts.next()?);
    if version.len() != 2
        || version == "ff"
        || trace.len() != 32
        || parent.len() != 16
        || flags.len() != 2
    {
        return None;
    }
    if version == "00" && parts.next().is_some() {
        return None;
    }
    // Lowercase hex only across all four fields (rejects uppercase and signs like "+f").
    if version
        .bytes()
        .chain(trace.bytes())
        .chain(parent.bytes())
        .chain(flags.bytes())
        .any(|b| !matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut t = [0u8; 16];
    let mut p = [0u8; 8];
    let mut f = [0u8; 1];
    wafi_common::hex::decode_to_slice(trace, &mut t).ok()?;
    wafi_common::hex::decode_to_slice(parent, &mut p).ok()?;
    wafi_common::hex::decode_to_slice(flags, &mut f).ok()?;
    if t == [0; 16] || p == [0; 8] {
        return None;
    }
    Some((t, p, f[0] & 1 == 1))
}

fn random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    while out == [0u8; N] {
        for b in &mut out {
            *b = wafi_common::rand::u8(..);
        }
    }
    out
}

fn now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or_default()
}

/// A finished span.
struct Span {
    trace: [u8; 16],
    span: [u8; 8],
    parent: Option<[u8; 8]>,
    name: String,
    kind: u8,
    start: u64,
    end: u64,
    attributes: Vec<(&'static str, Value)>,
    error: bool,
}

impl Span {
    fn to_otlp(&self) -> Value {
        let attributes: Vec<Value> = self
            .attributes
            .iter()
            .map(|(k, v)| {
                let value = match v {
                    Value::Number(n) if n.is_i64() || n.is_u64() => json!({"intValue": n.to_string()}),
                    Value::Bool(b) => json!({"boolValue": b}),
                    other => json!({"stringValue": other.as_str().map_or_else(|| other.to_string(), str::to_string)}),
                };
                json!({"key": k, "value": value})
            })
            .collect();
        let mut span = json!({
            "traceId": wafi_common::hex::encode(self.trace),
            "spanId": wafi_common::hex::encode(self.span),
            "name": self.name,
            "kind": self.kind,
            "startTimeUnixNano": self.start.to_string(),
            "endTimeUnixNano": self.end.to_string(),
            "attributes": attributes,
            "status": {"code": if self.error { 2 } else { 0 }},
        });
        if let Some(parent) = self.parent {
            span["parentSpanId"] = Value::from(wafi_common::hex::encode(parent));
        }
        span
    }
}

pub struct Tracer {
    config: Tracing,
    queue: tokio::sync::mpsc::Sender<Span>,
    receiver: std::sync::Mutex<Option<tokio::sync::mpsc::Receiver<Span>>>,
    dropped: wafi_common::metrics::IntCounterVec,
}

impl Tracer {
    pub fn new(config: &Tracing, dropped: wafi_common::metrics::IntCounterVec) -> Self {
        let (queue, receiver) = tokio::sync::mpsc::channel(QUEUE);
        Self {
            config: config.clone(),
            queue,
            receiver: std::sync::Mutex::new(Some(receiver)),
            dropped,
        }
    }

    fn record(&self, span: Span) {
        if self.queue.try_send(span).is_err() {
            self.dropped.with_label_values(&["queue_full"]).inc();
        }
    }

    /// The context of a request: the client's trace (when accepted) or a
    /// new one.
    pub fn start(&self, headers: &HeaderMap) -> (TraceContext, Option<[u8; 8]>) {
        let incoming = self
            .config
            .accept_incoming
            .then(|| {
                headers
                    .get("traceparent")?
                    .to_str()
                    .ok()
                    .and_then(parse_traceparent)
            })
            .flatten();
        match incoming {
            Some((trace, parent, sampled)) => (
                TraceContext {
                    trace,
                    span: random(),
                    sampled,
                    tracestate: headers.get("tracestate").cloned(),
                },
                Some(parent),
            ),
            None => (
                TraceContext {
                    trace: random(),
                    span: random(),
                    sampled: wafi_common::rand::f64() < self.config.sample_ratio,
                    tracestate: None,
                },
                None,
            ),
        }
    }

    /// A client span for one upstream attempt; `finish` it with the
    /// outcome.
    pub fn client_span(&self, ctx: &TraceContext, method: &str, url: &str) -> ClientSpan {
        ClientSpan {
            ctx: ctx.clone(),
            span: random(),
            start: now_nanos(),
            method: method.to_string(),
            url: url.split(['?', '#']).next().unwrap_or(url).to_string(),
        }
    }

    pub fn finish_client(&self, span: ClientSpan, status: Option<u16>, attempt: u32) {
        if !span.ctx.sampled {
            return;
        }
        let mut attributes = vec![
            ("http.request.method", Value::from(span.method.as_str())),
            ("url.full", Value::from(span.url.as_str())),
        ];
        if let Ok(url) = span.url.parse::<http::Uri>() {
            if let Some(host) = url.host() {
                let host = host.trim_start_matches('[').trim_end_matches(']');
                attributes.push(("server.address", Value::from(host)));
            }
            let default = match url.scheme_str() {
                Some("https") => Some(443),
                Some("http") => Some(80),
                _ => None,
            };
            if let Some(port) = url.port_u16().or(default) {
                attributes.push(("server.port", Value::from(port)));
            }
        }
        if attempt > 0 {
            attributes.push(("http.request.resend_count", Value::from(attempt)));
        }
        let error = match status {
            Some(code) => {
                attributes.push(("http.response.status_code", Value::from(code)));
                code >= 400
            }
            None => {
                attributes.push(("error.type", Value::from("connection")));
                true
            }
        };
        self.record(Span {
            trace: span.ctx.trace,
            span: span.span,
            parent: Some(span.ctx.span),
            name: span.method,
            kind: CLIENT,
            start: span.start,
            end: now_nanos(),
            attributes,
            error,
        });
    }

    /// Export batches until the process ends.
    pub fn spawn(self: &Arc<Self>, client: wafi_http::client::Client) {
        let Some(mut receiver) = self
            .receiver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            return;
        };
        let tracer = self.clone();
        tokio::spawn(async move {
            let mut batch = Vec::with_capacity(BATCH);
            let mut tick = tokio::time::interval(FLUSH_EVERY);
            loop {
                tokio::select! {
                    span = receiver.recv() => match span {
                        Some(span) => {
                            batch.push(span);
                            if batch.len() < BATCH {
                                continue;
                            }
                        }
                        None => return,
                    },
                    _ = tick.tick() => {}
                }
                if !batch.is_empty() {
                    tracer.export(&client, std::mem::take(&mut batch)).await;
                }
            }
        });
    }

    async fn export(&self, client: &wafi_http::client::Client, spans: Vec<Span>) {
        let count = spans.len();
        let body = json!({"resourceSpans": [{
            "resource": {"attributes": [
                {"key": "service.name", "value": {"stringValue": self.config.service_name}},
                {"key": "host.name", "value": {"stringValue": hostname()}},
            ]},
            "scopeSpans": [{
                "scope": {"name": "wafi-gateway", "version": env!("CARGO_PKG_VERSION")},
                "spans": spans.iter().map(Span::to_otlp).collect::<Vec<_>>(),
            }],
        }]});
        let mut request = client
            .post(&self.config.endpoint)
            .json(&body)
            .timeout(EXPORT_TIMEOUT);
        for (k, v) in &self.config.headers {
            request = request.header(k, v);
        }
        match request.send().await {
            Ok(r) if r.status().is_success() => {}
            Ok(r) => {
                tracing::warn!(status = %r.status(), spans = count, "trace export refused");
                self.dropped
                    .with_label_values(&["export_failed"])
                    .inc_by(count as u64);
            }
            Err(e) => {
                tracing::warn!(error = %e, spans = count, "trace export failed");
                self.dropped
                    .with_label_values(&["export_failed"])
                    .inc_by(count as u64);
            }
        }
    }
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_string())
        .unwrap_or_default()
}

/// An upstream attempt being timed.
pub struct ClientSpan {
    ctx: TraceContext,
    pub span: [u8; 8],
    start: u64,
    method: String,
    url: String,
}

/// The outermost stage: the request's trace context, and its server span
/// (until the response body ends).
pub async fn trace_requests(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(tracer) = app.tracer.clone() else {
        return next.run(req).await;
    };
    let (ctx, parent) = tracer.start(req.headers());
    req.extensions_mut().insert(ctx.clone());
    if !ctx.sampled {
        return next.run(req).await;
    }
    let start = now_nanos();
    let method = req.method().to_string();
    let mut attributes = vec![
        ("http.request.method", Value::from(method.as_str())),
        ("url.path", Value::from(req.uri().path())),
        (
            "url.scheme",
            Value::from(if app.config.tls.is_some() {
                "https"
            } else {
                "http"
            }),
        ),
        (
            "client.address",
            Value::from(crate::guard::client_ip(&app, peer, req.headers()).to_string()),
        ),
        (
            "network.protocol.version",
            Value::from(match req.version() {
                http::Version::HTTP_2 => "2",
                http::Version::HTTP_3 => "3",
                http::Version::HTTP_10 => "1.0",
                _ => "1.1",
            }),
        ),
    ];
    if let Some(host) = crate::sites::request_host(&req) {
        if let Some(site) = app.sites.find(Some(&host)) {
            attributes.push(("wafi.site", Value::from(site.name.as_str())));
        }
        attributes.push(("server.address", Value::from(host)));
    }
    if let Some(agent) = req
        .headers()
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
    {
        attributes.push((
            "user_agent.original",
            Value::from(crate::guard::truncate_str(agent, 256)),
        ));
    }
    let response = next.run(req).await;
    let status = response.status().as_u16();
    attributes.push(("http.response.status_code", Value::from(status)));
    let span = Span {
        trace: ctx.trace,
        span: ctx.span,
        parent,
        name: method,
        kind: SERVER,
        start,
        end: 0,
        attributes,
        // Server spans: 5xx only (OpenTelemetry semantic conventions).
        error: status >= 500,
    };
    // Ends with the body (streams included), or when it is dropped.
    let (parts, body) = response.into_parts();
    let ending = SpanEnd(Some((tracer, span)));
    let body = wafi_http::Body::new(EndWith {
        inner: body,
        end: ending,
    });
    Response::from_parts(parts, body)
}

struct SpanEnd(Option<(Arc<Tracer>, Span)>);

impl Drop for SpanEnd {
    fn drop(&mut self) {
        if let Some((tracer, mut span)) = self.0.take() {
            span.end = now_nanos();
            tracer.record(span);
        }
    }
}

/// A body that ends its span when it ends (or is dropped).
struct EndWith {
    inner: wafi_http::Body,
    end: SpanEnd,
}

impl http_body::Body for EndWith {
    type Data = bytes::Bytes;
    type Error = wafi_http::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        if let std::task::Poll::Ready(None) = &polled {
            drop(self.end.0.take().map(|e| SpanEnd(Some(e))));
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_traceparent() {
        let (t, p, sampled) =
            parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").unwrap();
        assert_eq!(
            wafi_common::hex::encode(t),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
        assert_eq!(wafi_common::hex::encode(p), "00f067aa0ba902b7");
        assert!(sampled);
        for bad in [
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-+f",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0F",
            "zz-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "0A-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "garbage",
        ] {
            assert!(parse_traceparent(bad).is_none(), "{bad}");
        }
        // A later version may carry more fields.
        assert!(
            parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00-x")
                .is_some()
        );
    }

    #[test]
    fn otlp_json() {
        let span = Span {
            trace: [1; 16],
            span: [2; 8],
            parent: Some([3; 8]),
            name: "GET".into(),
            kind: SERVER,
            start: 1,
            end: 2,
            attributes: vec![
                ("http.response.status_code", Value::from(200)),
                ("url.path", Value::from("/x")),
            ],
            error: false,
        };
        let v = span.to_otlp();
        assert_eq!(v["traceId"], "01010101010101010101010101010101");
        assert_eq!(v["parentSpanId"], "0303030303030303");
        assert_eq!(v["attributes"][0]["value"]["intValue"], "200");
        assert_eq!(v["attributes"][1]["value"]["stringValue"], "/x");
        assert_eq!(v["startTimeUnixNano"], "1");
    }
}
