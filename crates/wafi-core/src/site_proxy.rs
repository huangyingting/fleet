//! Reverse proxy for `kind = "proxy"` sites (the Caddy `reverse_proxy`
//! replacement): per-site WAF and body limit, `X-Forwarded-*`, round-robin
//! with passive health, streaming in both directions, WebSocket upgrades.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use http_body_util::BodyExt;
use tokio::time::timeout;
use wafi_http::Body;
use wafi_http::router::Request;
use wafi_http::router::{IntoResponse, Response};

use crate::App;
use crate::reqlog::RequestRecord;
use crate::security::RequestContext;
use crate::security::audit::SecurityEvent;
use crate::sites::{ProxyRoute, Site};
use crate::waf::{RequestHead, WafMode};

/// Connection-scoped headers that must not be forwarded (RFC 9110 §7.6.1).
pub(crate) const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
/// Client-supplied forwarding headers are replaced, never trusted.
#[cfg(test)]
const FORWARDING: &[&str] = &[
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
    "x-forwarded-prefix",
    "x-real-ip",
    // Frameworks that trust the gateway as a proxy build URLs from these
    // (Symfony, Laravel, Spring, ASP.NET): from a client, they would poison
    // cached pages and redirects.
    "x-forwarded-port",
    "x-forwarded-scheme",
    "x-forwarded-ssl",
    "x-forwarded-server",
    "x-url-scheme",
    "front-end-https",
    // Rewrite the path the application routes on (IIS, Symfony, Zend), past
    // the path the gateway's rules saw.
    "x-original-url",
    "x-rewrite-url",
    // The client certificate comes from the gateway (RFC 9440), if at all,
    // never from the client, under any of the names servers read it from.
    "client-cert",
    "client-cert-chain",
    "x-forwarded-client-cert",
    "x-ssl-client-cert",
    "x-client-cert",
    "ssl-client-cert",
];

/// Tell the upstream which prefix a route took off the path.
fn forwarded_prefix(headers: &mut HeaderMap, stripped: Option<&str>) {
    if let Some(v) = stripped.and_then(|p| HeaderValue::from_str(p).ok()) {
        headers.insert(HeaderName::from_static("x-forwarded-prefix"), v);
    }
}

fn status(code: StatusCode, text: &'static str) -> Response {
    (
        code,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        text,
    )
        .into_response()
}

fn shed_503(retry_after_secs: u64, text: &'static str) -> Response {
    let mut resp = status(StatusCode::SERVICE_UNAVAILABLE, text);
    if let Ok(v) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

#[inline]
fn is_rss_shed_exempt(method: &http::Method, site: &Site, path: &str) -> bool {
    if !matches!(*method, http::Method::GET | http::Method::HEAD) {
        return false;
    }
    matches!(
        path,
        "/health" | "/healthz" | "/livez" | "/ready" | "/readyz"
    ) || site
        .health_check
        .as_ref()
        .is_some_and(|hc| hc.path != "/" && hc.path == path)
}

/// Centralized RSS hard-pressure admission guard invoked before `forward_auth`,
/// custom handlers, caching, filters, or upstream proxying.
#[inline]
pub(crate) fn check_rss_shed(app: &App, site: &Site, req: &Request) -> Option<Response> {
    if !app.rss_guard.is_overloaded() {
        return None;
    }
    if is_rss_shed_exempt(req.method(), site, req.uri().path()) {
        return None;
    }
    app.rss_guard.record_shed();
    app.metrics
        .bulkhead_rejected
        .with_label_values(&[site.name.as_str(), "rss_hard"])
        .inc();
    if crate::grpc::is_grpc(req.headers()) {
        return Some(crate::grpc::error(
            crate::grpc::code::RESOURCE_EXHAUSTED,
            "gateway under memory pressure",
        ));
    }
    Some(shed_503(5, "gateway under memory pressure"))
}

/// Whether `name` (lowercase ASCII from `HeaderName::as_str()`) is nominated
/// in any `Connection` header of `headers`.
fn connection_lists(headers: &HeaderMap, name: &str) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case(name))
}

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

#[inline]
fn is_hop_by_hop(n: &str) -> bool {
    match n.as_bytes().first().copied() {
        Some(b'c') => n == "connection",
        Some(b'k') => n == "keep-alive",
        Some(b'p') => matches!(
            n,
            "proxy-authenticate" | "proxy-authorization" | "proxy-connection"
        ),
        Some(b't') => matches!(n, "te" | "trailer" | "transfer-encoding"),
        Some(b'u') => n == "upgrade",
        _ => false,
    }
}

#[inline]
fn is_forwarding(n: &str) -> bool {
    match n.as_bytes().first().copied() {
        Some(b'x') => matches!(
            n,
            "x-forwarded-for"
                | "x-forwarded-proto"
                | "x-forwarded-host"
                | "x-forwarded-prefix"
                | "x-real-ip"
                | "x-forwarded-port"
                | "x-forwarded-scheme"
                | "x-forwarded-ssl"
                | "x-forwarded-server"
                | "x-url-scheme"
                | "x-original-url"
                | "x-rewrite-url"
                | "x-forwarded-client-cert"
                | "x-ssl-client-cert"
                | "x-client-cert"
        ),
        Some(b'c') => matches!(n, "client-cert" | "client-cert-chain"),
        Some(b'f') => matches!(n, "forwarded" | "front-end-https"),
        Some(b's') => n == "ssl-client-cert",
        _ => false,
    }
}

#[inline]
fn is_protected_from_connection_list(n: &str) -> bool {
    matches!(
        n,
        "host"
            | "content-length"
            | "content-type"
            | "content-encoding"
            | "content-range"
            | "x-wafi-principal"
            | "x-wafi-principal-name"
    )
}

#[inline]
fn has_connection_extras(headers: &HeaderMap) -> bool {
    headers.contains_key(header::CONNECTION)
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|t| {
                let t = t.trim();
                !t.is_empty() && !HOP_BY_HOP.iter().any(|h| t.eq_ignore_ascii_case(h))
            })
}

/// Strip client-nominated hop-by-hop headers listed in `Connection` at ingress,
/// *before* `forward_auth` or WASM request filters inject trusted headers. This
/// prevents a client from sending `Connection: X-Auth-User` to make the
/// outbound proxy strip gateway-injected identity headers or `Content-Type`.
/// Preserves `Connection: upgrade` when the client requested an upgrade.
pub(crate) fn strip_client_connection_headers(headers: &mut HeaderMap) {
    if !has_connection_extras(headers) {
        return;
    }
    let mut keep_upgrade = false;
    let mut to_remove: Vec<HeaderName> = Vec::new();
    for val in headers.get_all(header::CONNECTION) {
        let Ok(s) = val.to_str() else { continue };
        for token in s.split(',') {
            let t = token.trim();
            if t.is_empty() {
                continue;
            }
            if t.eq_ignore_ascii_case("upgrade") {
                keep_upgrade = true;
                continue;
            }
            if t.eq_ignore_ascii_case("connection") {
                continue;
            }
            let lower = t.to_ascii_lowercase();
            if is_protected_from_connection_list(&lower) {
                continue;
            }
            if let Ok(name) = HeaderName::from_bytes(lower.as_bytes()) {
                to_remove.push(name);
            }
        }
    }
    for name in to_remove {
        headers.remove(&name);
    }
    headers.remove(header::CONNECTION);
    if keep_upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    }
}

/// Request headers for the upstream: hop-by-hop and spoofable forwarding
/// headers removed, `X-Forwarded-*` set from what the gateway observed.
pub(crate) fn upstream_headers(
    app: &App,
    incoming: &HeaderMap,
    client: IpAddr,
    host: &str,
    keep_upgrade: bool,
) -> HeaderMap {
    upstream_headers_with(
        app.config.tls.is_some(),
        incoming,
        client,
        host,
        keep_upgrade,
    )
}

fn upstream_headers_with(
    tls: bool,
    incoming: &HeaderMap,
    client: IpAddr,
    host: &str,
    keep_upgrade: bool,
) -> HeaderMap {
    let extras = has_connection_extras(incoming);
    let mut out = HeaderMap::with_capacity(incoming.len() + 4);
    for (name, value) in incoming {
        let n = name.as_str();
        let upgrade_header = keep_upgrade && (n == "upgrade" || n == "connection");
        if (!upgrade_header
            && (is_hop_by_hop(n)
                || (extras
                    && !is_protected_from_connection_list(n)
                    && connection_lists(incoming, n))))
            || is_forwarding(n)
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    // HTTP/2 clients send :authority instead of Host; upstreams always receive
    // the canonical validated site hostname without attacker-supplied `:port`
    // suffixes, keeping `Host`, `X-Forwarded-Host`, and response cache keys
    // identical to prevent Host-port cache poisoning.
    let host_value = HeaderValue::from_str(host).ok();
    let host_exact = out
        .get(header::HOST)
        .is_some_and(|v| v.as_bytes() == host.as_bytes());
    if !host_exact && let Some(v) = &host_value {
        out.insert(header::HOST, v.clone());
    }
    // Formatted on the stack; refcounted `Bytes` shared across both headers.
    let mut ip = [0u8; 64];
    let len = {
        use std::io::Write;
        let mut cursor = std::io::Cursor::new(&mut ip[..]);
        let _ = write!(cursor, "{client}");
        cursor.position() as usize
    };
    if let Ok(v) = HeaderValue::from_bytes(&ip[..len]) {
        out.insert(X_FORWARDED_FOR, v.clone());
        out.insert(X_REAL_IP, v);
    }
    let proto = if tls { "https" } else { "http" };
    out.insert(X_FORWARDED_PROTO, HeaderValue::from_static(proto));
    if let Some(v) = host_value {
        out.insert(X_FORWARDED_HOST, v);
    }
    out
}

/// Mutate the client's `HeaderMap` in place for upstream forwarding when the
/// original client headers are no longer needed (the common non-cookie,
/// non-response-inspection proxy path). Produces the exact same headers as
/// [`upstream_headers`] with zero second-`HeaderMap` allocation, zero header
/// cloning, and zero IP/Host formatting on cached values.
#[allow(clippy::too_many_arguments)]
fn prepare_upstream_headers_in_place(
    app: &App,
    site: &Site,
    headers: &mut HeaderMap,
    client: IpAddr,
    peer: SocketAddr,
    peer_ip: Option<&HeaderValue>,
    host: &str,
) {
    prepare_upstream_headers_in_place_with(
        app.config.tls.is_some(),
        site.host_header.as_ref(),
        headers,
        client,
        peer,
        peer_ip,
        host,
    );
}

#[allow(clippy::too_many_arguments)]
fn prepare_upstream_headers_in_place_with(
    tls: bool,
    site_host: Option<&HeaderValue>,
    headers: &mut HeaderMap,
    client: IpAddr,
    peer: SocketAddr,
    peer_ip: Option<&HeaderValue>,
    host: &str,
) {
    if has_connection_extras(headers) {
        *headers = upstream_headers_with(tls, headers, client, host, false);
        return;
    }
    // Collect hop-by-hop and spoofable forwarding keys onto the stack; on an
    // ordinary request this finds 0 or 1 key (`connection`) and never allocates.
    let mut to_remove: [Option<HeaderName>; 16] = [const { None }; 16];
    let mut remove_len = 0usize;
    let mut overflow: Vec<HeaderName> = Vec::new();
    for name in headers.keys() {
        let n = name.as_str();
        if is_hop_by_hop(n) || is_forwarding(n) {
            if remove_len < to_remove.len() {
                to_remove[remove_len] = Some(name.clone());
                remove_len += 1;
            } else {
                overflow.push(name.clone());
            }
        }
    }
    for name in to_remove[..remove_len].iter().flatten() {
        headers.remove(name);
    }
    for name in &overflow {
        headers.remove(name);
    }

    let existing_exact_host = headers
        .get(header::HOST)
        .filter(|v| v.as_bytes() == host.as_bytes())
        .cloned();
    let host_exact = existing_exact_host.is_some();
    let host_value = if let Some(h) = site_host
        && h.as_bytes() == host.as_bytes()
    {
        Some(h.clone())
    } else if let Some(exact) = existing_exact_host {
        Some(exact)
    } else if let Some(pip) = peer_ip
        && pip.as_bytes() == host.as_bytes()
    {
        Some(pip.clone())
    } else {
        HeaderValue::from_str(host).ok()
    };
    if !host_exact && let Some(v) = &host_value {
        headers.insert(header::HOST, v.clone());
    }

    if let Some(pip) = peer_ip
        && client == peer.ip().to_canonical()
    {
        headers.insert(X_FORWARDED_FOR, pip.clone());
        headers.insert(X_REAL_IP, pip.clone());
    } else {
        let mut ip = [0u8; 64];
        let len = {
            use std::io::Write;
            let mut cursor = std::io::Cursor::new(&mut ip[..]);
            let _ = write!(cursor, "{client}");
            cursor.position() as usize
        };
        if let Ok(v) = HeaderValue::from_bytes(&ip[..len]) {
            headers.insert(X_FORWARDED_FOR, v.clone());
            headers.insert(X_REAL_IP, v);
        }
    }
    let proto = if tls { "https" } else { "http" };
    headers.insert(X_FORWARDED_PROTO, HeaderValue::from_static(proto));
    if let Some(v) = host_value {
        headers.insert(X_FORWARDED_HOST, v);
    }
}

/// The upstream's response headers without hop-by-hop ones (including headers
/// nominated by `Connection`), in place.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    crate::upstream_pool::strip_hop_by_hop(headers);
}

fn has_connection_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
}

/// True only when `Upgrade` contains at least one token and *every* token is
/// `websocket` (rejects multi-protocol smuggling like `Upgrade: websocket, h2c`).
fn is_strict_websocket_upgrade(headers: &HeaderMap) -> bool {
    let mut saw_ws = false;
    for val in headers.get_all(header::UPGRADE) {
        let Ok(s) = val.to_str() else {
            return false;
        };
        for token in s.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if !token.eq_ignore_ascii_case("websocket") {
                return false;
            }
            saw_ws = true;
        }
    }
    saw_ws
}

/// RFC 6455 §4.1: `Sec-WebSocket-Key` must be a single base64-encoded 16-byte
/// nonce (24 ASCII bytes ending in `==`).
fn extract_websocket_key(headers: &HeaderMap) -> Option<&str> {
    let mut iter = headers.get_all(header::SEC_WEBSOCKET_KEY).iter();
    let val = iter.next()?.to_str().ok()?.trim();
    if iter.next().is_some() {
        return None;
    }
    let bytes = val.as_bytes();
    let valid = bytes.len() == 24
        && bytes[22] == b'='
        && bytes[23] == b'='
        && bytes[..22]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    valid.then_some(val)
}

fn is_websocket(req: &Request) -> bool {
    req.method() == http::Method::GET
        && has_connection_upgrade(req.headers())
        && is_strict_websocket_upgrade(req.headers())
        && extract_websocket_key(req.headers()).is_some()
}

/// The route's `upstream_auth` in the headers of a request (`method` to
/// `url`), in place of the client's. False: the credentials could not be
/// had.
async fn add_credentials(
    app: &App,
    site: &Site,
    route: &ProxyRoute,
    (method, url): (&str, &str),
    headers: &mut HeaderMap,
) -> bool {
    let Some(credentials) = &route.auth else {
        return true;
    };
    match credentials.headers(app, method, url).await {
        Ok(credentials) => {
            for (name, value) in credentials {
                headers.insert(name, value);
            }
            true
        }
        Err(e) => {
            tracing::error!(site = %site.name, error = %format!("{e:#}"), "upstream credentials unavailable");
            false
        }
    }
}

/// Compute the canonical headers that the proxy would send upstream for
/// `req` (sanitized hop-by-hop/forwarding headers, authoritative `Host`,
/// `X-Forwarded-*`/`X-Real-IP`/`X-Forwarded-Prefix`, verified `Client-Cert*`,
/// and site/route request header rules) without mutating `req`, so shared
/// cache `Vary` lookups and variant storage key off the exact headers the
/// origin observes.
pub(crate) fn canonical_cache_headers(
    app: &App,
    site: &Site,
    peer: SocketAddr,
    host: &str,
    req: &Request,
) -> HeaderMap {
    let ctx = req
        .extensions()
        .get::<RequestContext>()
        .cloned()
        .unwrap_or_else(|| crate::guard::context(app, peer, req));
    let mut headers = upstream_headers(app, req.headers(), ctx.ip, host, false);
    if site.forward_client_cert
        && let Some(cert) = req
            .extensions()
            .get::<Arc<crate::edge::TlsInfo>>()
            .and_then(|t| t.client_cert.as_ref())
    {
        let (leaf, chain) = cert.rfc9440();
        headers.insert(HeaderName::from_static("client-cert"), leaf);
        if let Some(chain) = chain {
            headers.insert(HeaderName::from_static("client-cert-chain"), chain);
        }
    }
    let trace_id = req
        .extensions()
        .get::<crate::trace::TraceContext>()
        .map(|t| t.trace_id())
        .unwrap_or_default();
    let vars = crate::rules::Vars {
        client_ip: ctx.ip.to_string(),
        host,
        method: req.method().as_str(),
        path: req.uri().path(),
        query: req.uri().query().unwrap_or(""),
        scheme: if app.config.tls.is_some() {
            "https"
        } else {
            "http"
        },
        request_id: &ctx.request_id,
        trace_id: &trace_id,
        principal: req
            .extensions()
            .get::<crate::ext::Principal>()
            .map_or("", |p| p.id.as_str()),
    };
    if let Some(route) = site.route(req.uri().path()) {
        let path_and_query = req.uri().path_and_query().map_or("/", |p| p.as_str());
        let (_, stripped) = route.upstream_target(path_and_query);
        forwarded_prefix(&mut headers, stripped);
        if !site.rules.headers.request.is_empty() || !route.headers.request.is_empty() {
            crate::rules::apply_request(site, route, &mut headers, &vars);
        }
    } else if !site.rules.headers.request.is_empty() {
        site.rules.headers.request.apply(&mut headers, &vars);
    }
    headers
}

/// The rest of what a request to an upstream carries: the client
/// certificate (RFC 9440, `forward_client_cert`), the trace context, and
/// the site's and route's header rules.
fn prepare(
    app: &App,
    site: &Site,
    route: &ProxyRoute,
    ctx: &RequestContext,
    host: &str,
    parts: &http::request::Parts,
    headers: &mut HeaderMap,
) {
    if site.forward_client_cert
        && let Some(cert) = parts
            .extensions
            .get::<Arc<crate::edge::TlsInfo>>()
            .and_then(|t| t.client_cert.as_ref())
    {
        let (leaf, chain) = cert.rfc9440();
        headers.insert(HeaderName::from_static("client-cert"), leaf);
        if let Some(chain) = chain {
            headers.insert(HeaderName::from_static("client-cert-chain"), chain);
        }
    }
    let trace = parts.extensions.get::<crate::trace::TraceContext>();
    if let Some(trace) = trace {
        trace.propagate(headers, None);
    }
    if site.rules.headers.request.is_empty() && route.headers.request.is_empty() {
        return;
    }
    let trace_id = trace.map(|t| t.trace_id()).unwrap_or_default();
    let vars = crate::rules::Vars {
        client_ip: ctx.ip.to_string(),
        host,
        method: parts.method.as_str(),
        path: parts.uri.path(),
        query: parts.uri.query().unwrap_or(""),
        scheme: if app.config.tls.is_some() {
            "https"
        } else {
            "http"
        },
        request_id: &ctx.request_id,
        trace_id: &trace_id,
        principal: parts
            .extensions
            .get::<crate::ext::Principal>()
            .map_or("", |p| p.id.as_str()),
    };
    crate::rules::apply_request(site, route, headers, &vars);
}

/// A client span for an upstream attempt (sampled traces), its
/// `traceparent` in `headers`.
fn client_span(
    app: &App,
    trace: Option<&crate::trace::TraceContext>,
    method: &str,
    url: &str,
    headers: &mut HeaderMap,
) -> Option<(Arc<crate::trace::Tracer>, crate::trace::ClientSpan)> {
    let (tracer, trace) = (app.tracer.as_ref()?, trace?);
    if !trace.sampled {
        return None;
    }
    let span = tracer.client_span(trace, method, url);
    trace.propagate(headers, Some(span.span));
    Some((tracer.clone(), span))
}

/// The site's proof of origin (`origin_auth`) for a request as the
/// upstream receives it (`target`: a URL, or a path and query); replaces
/// any value the client sent.
fn sign_origin(site: &Site, headers: &mut HeaderMap, method: &str, target: &str) {
    let Some(origin) = &site.origin_auth else {
        return;
    };
    let path = match target.find("://") {
        Some(i) => target[i + 3..]
            .find('/')
            .map_or("/", |j| &target[i + 3 + j..]),
        None => target,
    };
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let value = origin.value(method, &host, path, crate::security::state::now());
    headers.insert(origin.header.clone(), value);
}

/// The request target for an upstream from its pool: the base URL's path,
/// then the (possibly stripped) path and query. The client's own target is
/// reused when it is all of it.
fn origin_form(
    origin: &crate::upstream_pool::Origin,
    target: &str,
    client: &http::Uri,
) -> Option<http::Uri> {
    if !origin.path.is_empty() {
        return format!("{}{}", origin.path, target).parse().ok();
    }
    match client.path_and_query() {
        Some(own) if own.as_str() == target => Some(own.clone().into()),
        _ => target.parse().ok(),
    }
}

/// A body that holds something (a request in flight) until it ends.
struct Held<B, T> {
    inner: B,
    _held: T,
}

impl<B, T> http_body::Body for Held<B, T>
where
    B: http_body::Body<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    T: Unpin,
{
    type Data = Bytes;
    type Error = wafi_http::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, wafi_http::Error>>> {
        std::pin::Pin::new(&mut self.inner)
            .poll_frame(cx)
            .map_err(wafi_http::Error::new)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

struct Logged {
    record: Option<Box<(RequestRecord, Instant)>>,
}

impl Logged {
    #[inline]
    fn disabled() -> Self {
        Self { record: None }
    }

    #[inline]
    fn enabled(record: RequestRecord) -> Self {
        Self {
            record: Some(Box::new((record, Instant::now()))),
        }
    }

    #[inline]
    fn set_waf(&mut self, tag: String) {
        if let Some(inner) = &mut self.record {
            inner.0.waf = Some(tag);
        }
    }

    #[inline]
    fn set_attempts(&mut self, attempts: u32) {
        if let Some(inner) = &mut self.record {
            inner.0.attempts = attempts;
        }
    }

    #[inline]
    fn finish(self, app: &App, site: &Site, status: u16, upstream: Option<&str>, outcome: &str) {
        site.inc_request_status(status, &app.metrics.site_requests);
        if let Some(inner) = self.record {
            let (mut record, started) = *inner;
            record.status = status;
            record.node = upstream.map(str::to_string);
            record.outcome = outcome.to_string();
            record.duration_ms = started.elapsed().as_millis() as u64;
            app.reqlog.record(record);
        }
    }
}

/// A gRPC call: to the route's next upstream over HTTP/2, both ways
/// streamed. A call is not retried elsewhere (its messages may be under
/// way); an upstream that cannot be reached is avoided for a while.
#[allow(clippy::too_many_arguments)]
async fn grpc(
    app: &Arc<App>,
    site: &Site,
    route: &ProxyRoute,
    ip: IpAddr,
    host: &str,
    ctx: &RequestContext,
    req: Request,
    log: Logged,
) -> Response {
    use crate::grpc::{code, error, forward};
    let mut route_permit = match &route.bulkhead {
        Some(bh) => match bh.acquire().await {
            Ok(permit) => Some(permit),
            Err(reason) => {
                let scope = match reason {
                    crate::bulkhead::RejectReason::Saturated => "route",
                    crate::bulkhead::RejectReason::Adaptive => "adaptive",
                };
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), scope])
                    .inc();
                log.finish(app, site, 200, None, "rejected:bulkhead");
                return error(
                    code::RESOURCE_EXHAUSTED,
                    "upstream concurrency limit reached",
                );
            }
        },
        None => None,
    };
    let pick = crate::balance::Pick {
        ip,
        headers: req.headers(),
    };
    let Some(upstream) = route.first_for(&pick) else {
        log.finish(app, site, 200, None, "rejected:no_upstream");
        return error(code::UNAVAILABLE, "no upstream");
    };
    let (observed_gen, _half_open) = match upstream.try_begin_attempt() {
        Some(pair) => pair,
        None => {
            log.finish(app, site, 200, Some(&upstream.base), "rejected:half_open");
            return error(code::UNAVAILABLE, "upstream circuit half-open");
        }
    };
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let (target, stripped) = route.upstream_target(&path_and_query);
    let mut headers = upstream_headers(app, req.headers(), ip, host, false);
    forwarded_prefix(&mut headers, stripped);
    let (parts, body) = req.into_parts();
    prepare(app, site, route, ctx, host, &parts, &mut headers);
    let req = Request::from_parts(parts, body);
    let url = format!("{}{}", upstream.base, target);
    if !add_credentials(app, site, route, ("POST", &url), &mut headers).await {
        log.finish(app, site, 200, None, "upstream_auth_unavailable");
        return error(code::UNAVAILABLE, "upstream credentials unavailable");
    }
    sign_origin(site, &mut headers, "POST", &url);
    let tls = route.tls.as_ref().map(|t| t.current());
    let client = match &tls {
        Some(tls) => &tls.grpc,
        None => match crate::grpc::shared_client() {
            Ok(client) => client,
            Err(e) => {
                log.finish(app, site, 200, None, "upstream_error");
                return error(code::INTERNAL, &format!("{e:#}"));
            }
        },
    };
    let span = client_span(
        app,
        req.extensions().get::<crate::trace::TraceContext>(),
        "POST",
        &url,
        &mut headers,
    );
    let in_flight = crate::balance::InFlight::new(&upstream);
    let sent = forward(
        client,
        &url,
        req,
        headers,
        site.max_body_bytes,
        route.first_byte.unwrap_or(app.config.timeouts.first_byte()),
    )
    .await;
    if let Some((tracer, span)) = span {
        tracer.finish_client(span, sent.as_ref().ok().map(|r| r.status().as_u16()), 0);
    }
    match sent {
        Ok(response) => {
            upstream.record_success(observed_gen, None, app.config.circuit.slow_start_ms);
            if let Some(p) = route_permit.as_mut() {
                p.record_completion();
            }
            if let Some(credentials) = &route.auth {
                // A refusal in gRPC's form counts as a 401. A call cannot
                // be sent again (its messages stream); a nonce asked for
                // is used from the next call on.
                let refused = response
                    .headers()
                    .get("grpc-status")
                    .is_some_and(|s| s.as_bytes() == b"16");
                let status = if refused {
                    StatusCode::UNAUTHORIZED
                } else {
                    response.status()
                };
                credentials.answered(&url, status, response.headers());
            }
            log.finish(
                app,
                site,
                response.status().as_u16(),
                Some(&upstream.base),
                "completed",
            );
            let (parts, body) = response.into_parts();
            Response::from_parts(
                parts,
                Body::new(Held {
                    inner: body,
                    _held: (in_flight, route_permit),
                }),
            )
        }
        Err((status, message)) => {
            if status == code::UNAVAILABLE {
                upstream.record_failure(&app.config.circuit, &route.upstreams, false);
            }
            tracing::warn!(site = %site.name, upstream = %upstream.base, %message, "gRPC call failed");
            log.finish(app, site, 200, Some(&upstream.base), "upstream_error");
            error(status, &message)
        }
    }
}

/// `forward_auth`: the site's authentication service decides. None lets
/// the request go on (with the identity headers the service returned).
pub async fn forward_auth(
    app: &Arc<App>,
    site: &Arc<Site>,
    peer: SocketAddr,
    host: &str,
    req: &mut Request,
) -> Option<Response> {
    use crate::forward_auth::{Decision, check, excluded, strip_identity};
    let auth = site.forward_auth.as_ref()?;
    strip_client_connection_headers(req.headers_mut());
    strip_identity(auth, req.headers_mut());
    let path = req.uri().path().to_string();
    if excluded(auth, &path) {
        return None;
    }
    let ctx = crate::guard::context(app, peer, req);
    let log = if app.reqlog.enabled() {
        Logged::enabled(RequestRecord {
            ts: wafi_common::util::unix_now(),
            request_id: ctx.request_id.clone(),
            ja4: ctx.ja4.as_deref().map(str::to_string),
            trace_id: ctx.trace_id.clone(),
            endpoint: format!("{host}{}", crate::guard::truncate_str(&path, 200)),
            client_ip: ctx.ip.to_string(),
            ..Default::default()
        })
    } else {
        Logged::disabled()
    };
    let grpc = crate::grpc::is_grpc(req.headers());
    let request = (req.method(), req.uri(), req.headers());
    match check(app, auth, request, host, ctx.ip).await {
        Ok(Decision::Allow(identity)) => {
            req.headers_mut().extend(identity);
            None
        }
        Ok(Decision::Deny(response)) => {
            log.finish(
                app,
                site,
                response.status().as_u16(),
                None,
                "forward_auth_denied",
            );
            if grpc {
                // A login redirect means the same to a gRPC client as a 401.
                let code = match response.status() {
                    s if s.is_redirection() => crate::grpc::code::UNAUTHENTICATED,
                    s => crate::grpc::status_for(s),
                };
                return Some(crate::grpc::error(
                    code,
                    "denied by the authentication service",
                ));
            }
            Some(response)
        }
        Err(e) => {
            tracing::warn!(site = %site.name, error = %format!("{e:#}"), "forward_auth failed");
            log.finish(app, site, 503, None, "forward_auth_unavailable");
            if grpc {
                return Some(crate::grpc::error(
                    crate::grpc::code::UNAVAILABLE,
                    "authentication unavailable",
                ));
            }
            Some(status(
                StatusCode::SERVICE_UNAVAILABLE,
                "authentication unavailable",
            ))
        }
    }
}

pub async fn handle(
    app: Arc<App>,
    site: Arc<Site>,
    peer: SocketAddr,
    host: String,
    mut req: Request,
) -> Response {
    let mut ctx = crate::guard::take_context(&app, peer, &mut req);
    ctx.host = host;
    handle_inner(app, site, peer, None, ctx, None, req).await
}

pub(crate) async fn handle_direct(
    app: Arc<App>,
    site: Arc<Site>,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    ctx: RequestContext,
    policy: Arc<crate::security::policy::Policy>,
    req: Request,
) -> Response {
    handle_inner(app, site, peer, peer_ip, ctx, Some(policy), req).await
}

/// Lean reverse-proxy fast path for the common bodyless, single-attempt,
/// non-WAF HTTP forward case. Keeps the async future and stack frame tiny by
/// boxing `handle_inner` for cold features (bodies, retries, files, gRPC,
/// WebSockets, origin auth, custom request header rules, upstream TLS/auth,
/// tracing, cookie LB).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_fast(
    app: Arc<App>,
    site: Arc<Site>,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    ip: IpAddr,
    policy: Arc<crate::security::policy::Policy>,
    req: Request,
) -> Response {
    enum Prepared {
        Ready {
            upstream: Arc<crate::sites::Upstream>,
            in_flight: crate::balance::InFlight,
            first_byte: Duration,
            idle_timeout: Option<Duration>,
            total_timeout: Option<Duration>,
            request: http::Request<Body>,
        },
        Immediate(Response),
        Slow(Request),
    }

    let prepared = {
        let path = req.uri().path();
        if app.rss_guard.is_overloaded() && !is_rss_shed_exempt(req.method(), &site, path) {
            app.rss_guard.record_shed();
            app.metrics
                .bulkhead_rejected
                .with_label_values(&[site.name.as_str(), "rss_hard"])
                .inc();
            return shed_503(5, "gateway under memory pressure");
        }
        let can_fast = policy.sites.is_empty()
            && app.config.circuit.is_simple()
            && !site.forward_client_cert
            && site.origin_auth.is_none()
            && site.rules.headers.request.is_empty()
            && app.tracer.is_none()
            && req
                .extensions()
                .get::<crate::trace::TraceContext>()
                .is_none()
            && !is_websocket(&req)
            && !crate::guard::declares_body(req.headers(), req.body());
        if !can_fast {
            Prepared::Slow(req)
        } else {
            let Some(route) = site.route(req.uri().path()) else {
                site.inc_request_status(404, &app.metrics.site_requests);
                return status(StatusCode::NOT_FOUND, "not found");
            };
            let single_attempt = route.retries.on.is_empty()
                || route.retries.tries.unwrap_or(route.upstreams.len()).max(1) <= 1;
            if route.files.is_some()
                || route.auth.is_some()
                || route.tls.is_some()
                || route.bulkhead.is_some()
                || route.has_upstream_bulkhead
                || !route.headers.request.is_empty()
                || route.balancer.is_cookie()
                || !single_attempt
            {
                Prepared::Slow(req)
            } else {
                let pick = crate::balance::Pick {
                    ip,
                    headers: req.headers(),
                };
                match route.first_for(&pick) {
                    None => {
                        site.inc_request_status(502, &app.metrics.site_requests);
                        Prepared::Immediate(status(StatusCode::BAD_GATEWAY, "upstream unavailable"))
                    }
                    Some(upstream) => match upstream.origin.as_ref() {
                        None => {
                            site.inc_request_status(502, &app.metrics.site_requests);
                            Prepared::Immediate(status(StatusCode::BAD_GATEWAY, "bad upstream URL"))
                        }
                        Some(origin) => {
                            // Copy host onto a small stack buffer (DNS names <= 253 B)
                            // so `req.into_parts()` can mutate `parts.headers` in place
                            // without heap-allocating `ctx.host`.
                            let mut host_buf = [0u8; 256];
                            let mut host_owned: Option<String> = None;
                            let host_len = match crate::sites::request_host_cow(&req) {
                                Some(cow) if cow.len() <= host_buf.len() => {
                                    let len = cow.len();
                                    host_buf[..len].copy_from_slice(cow.as_bytes());
                                    len
                                }
                                Some(cow) => {
                                    host_owned = Some(cow.into_owned());
                                    0
                                }
                                None => 0,
                            };
                            let host = match host_owned.as_deref() {
                                Some(s) => s,
                                None => std::str::from_utf8(&host_buf[..host_len]).unwrap_or(""),
                            };
                            let (mut parts, _body) = req.into_parts();
                            prepare_upstream_headers_in_place(
                                &app,
                                &site,
                                &mut parts.headers,
                                ip,
                                peer,
                                peer_ip.as_ref(),
                                host,
                            );
                            let path_and_query =
                                parts.uri.path_and_query().map_or("/", |p| p.as_str());
                            let (target, stripped) = route.upstream_target(path_and_query);
                            forwarded_prefix(&mut parts.headers, stripped);
                            match origin_form(origin, &target, &parts.uri) {
                                None => {
                                    site.inc_request_status(502, &app.metrics.site_requests);
                                    Prepared::Immediate(status(
                                        StatusCode::BAD_GATEWAY,
                                        "bad upstream URL",
                                    ))
                                }
                                Some(uri) => {
                                    let mut request = http::Request::new(Body::empty());
                                    *request.method_mut() = parts.method;
                                    *request.uri_mut() = uri;
                                    *request.headers_mut() = parts.headers;
                                    let track_in_flight =
                                        route.balancer.tracks_in_flight(route.upstreams.len());
                                    let in_flight =
                                        crate::balance::InFlight::maybe(&upstream, track_in_flight);
                                    let first_byte = route
                                        .first_byte
                                        .unwrap_or(app.config.timeouts.first_byte());
                                    let first_byte = match route.total_timeout {
                                        Some(tot) => first_byte.min(tot),
                                        None => first_byte,
                                    };
                                    Prepared::Ready {
                                        upstream,
                                        in_flight,
                                        first_byte,
                                        idle_timeout: route.idle_timeout,
                                        total_timeout: route.total_timeout,
                                        request,
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    };

    let (upstream, in_flight, first_byte, idle_timeout, total_timeout, request) = match prepared {
        Prepared::Ready {
            upstream,
            in_flight,
            first_byte,
            idle_timeout,
            total_timeout,
            request,
        } => (
            upstream,
            in_flight,
            first_byte,
            idle_timeout,
            total_timeout,
            request,
        ),
        Prepared::Immediate(response) => return response,
        Prepared::Slow(req) => {
            return Box::pin(handle_slow_from_fast(
                app, site, peer, peer_ip, ip, policy, req,
            ))
            .await;
        }
    };

    let Some(origin) = upstream.origin.as_ref() else {
        site.inc_request_status(502, &app.metrics.site_requests);
        return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
    };
    let observed_gen = upstream.circuit_generation();
    let req_start = total_timeout.map(|_| tokio::time::Instant::now());
    match timeout(
        first_byte,
        crate::upstream_pool::send_raw_proxied(&app.upstream, origin, request),
    )
    .await
    {
        Ok(Ok(resp)) => {
            upstream.record_success(observed_gen, None, 0);
            let code = resp.status();
            let (response_parts, response_body) = resp.into_parts();
            let out_body = match response_body {
                crate::upstream_pool::ResponseBody::Complete(Some(bytes)) if !bytes.is_empty() => {
                    drop(in_flight);
                    Body::from(bytes)
                }
                crate::upstream_pool::ResponseBody::Complete(_) => {
                    drop(in_flight);
                    Body::empty()
                }
                crate::upstream_pool::ResponseBody::Streaming(mut stream) => {
                    let deadline = match (req_start, total_timeout) {
                        (Some(start), Some(tot)) => Some(start + tot),
                        _ => None,
                    };
                    stream.set_timeouts(idle_timeout, deadline);
                    Body::new(Held {
                        inner: *stream,
                        _held: in_flight,
                    })
                }
            };
            site.inc_request_status(code.as_u16(), &app.metrics.site_requests);
            let mut out = Response::new(out_body);
            *out.status_mut() = code;
            *out.headers_mut() = response_parts.headers;
            out
        }
        Ok(Err(e)) => {
            upstream.trip(Duration::from_millis(app.config.circuit.open_ms));
            let reason = if e.is_connect() { "connect" } else { "error" };
            app.metrics
                .upstream_circuit_trips
                .with_label_values(&[site.name.as_str(), upstream.base.as_str(), reason])
                .inc();
            tracing::warn!(site = %site.name, upstream = %upstream.base, error = %e, "upstream request failed");
            site.inc_request_status(502, &app.metrics.site_requests);
            status(StatusCode::BAD_GATEWAY, "upstream unavailable")
        }
        Err(_) => {
            upstream.trip(Duration::from_millis(app.config.circuit.open_ms));
            app.metrics
                .upstream_circuit_trips
                .with_label_values(&[site.name.as_str(), upstream.base.as_str(), "timeout"])
                .inc();
            site.inc_request_status(504, &app.metrics.site_requests);
            status(StatusCode::GATEWAY_TIMEOUT, "upstream timed out")
        }
    }
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn handle_slow_from_fast(
    app: Arc<App>,
    site: Arc<Site>,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    ip: IpAddr,
    policy: Arc<crate::security::policy::Policy>,
    req: Request,
) -> Response {
    let ctx = crate::guard::context_for_fast(&app, peer, ip, &site, &req);
    handle_inner(app, site, peer, peer_ip, ctx, Some(policy), req).await
}

async fn handle_inner(
    app: Arc<App>,
    site: Arc<Site>,
    peer: SocketAddr,
    peer_ip: Option<HeaderValue>,
    mut ctx: RequestContext,
    policy: Option<Arc<crate::security::policy::Policy>>,
    mut req: Request,
) -> Response {
    let ip = ctx.ip;
    // The path and query borrowed, not copied (a `Uri` clone shares its
    // bytes).
    let uri = req.uri().clone();
    let path = uri.path();
    // The record is built only when a request log is kept.
    let mut log = if app.reqlog.enabled() {
        crate::guard::ensure_request_id(&mut ctx);
        Logged::enabled(RequestRecord {
            ts: wafi_common::util::unix_now(),
            request_id: ctx.request_id.clone(),
            ja4: ctx.ja4.as_deref().map(str::to_string),
            trace_id: ctx.trace_id.clone(),
            endpoint: format!("{}{}", ctx.host, crate::guard::truncate_str(path, 200)),
            client_ip: ip.to_string(),
            key_id: req
                .extensions()
                .get::<crate::ext::Principal>()
                .map(|p| p.id.clone()),
            user_agent: req
                .headers()
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(|s| crate::guard::truncate(s, 200)),
            ..Default::default()
        })
    } else {
        Logged::disabled()
    };
    let Some(route) = site.route(path) else {
        log.finish(&app, &site, 404, None, "no_route");
        return status(StatusCode::NOT_FOUND, "not found");
    };
    if app.rss_guard.is_overloaded() && !is_rss_shed_exempt(req.method(), &site, path) {
        app.rss_guard.record_shed();
        app.metrics
            .bulkhead_rejected
            .with_label_values(&[site.name.as_str(), "rss_hard"])
            .inc();
        log.finish(&app, &site, 503, None, "rss_shed");
        return shed_503(5, "gateway under memory pressure");
    }
    let waf = app.waf();
    let mode = if ctx.skip_waf {
        WafMode::Off
    } else {
        site.waf_mode(waf.as_ref().map(|w| w.mode))
    };
    if let Some(files) = &route.files {
        if req
            .extensions_mut()
            .remove::<crate::guard::WafBodyPending>()
            .is_some()
            && let (Some(waf), true) = (&waf, mode != WafMode::Off)
        {
            crate::guard::ensure_request_id(&mut ctx);
            let (parts, body) = req.into_parts();
            if let Some((tag, denial)) =
                Box::pin(body_phase(&app, &ctx, waf, mode, &parts, peer, b"")).await
            {
                log.set_waf(tag);
                log.finish(&app, &site, denial.status, None, "rejected:waf");
                return crate::guard::denial_response(&denial, None);
            }
            req = Request::from_parts(parts, body);
        }
        return Box::pin(serve_files(&app, &site, files, &route.prefix, req, log)).await;
    }
    if crate::grpc::is_grpc(req.headers()) {
        if !site.grpc {
            log.finish(&app, &site, 200, None, "rejected:grpc_not_enabled");
            return crate::grpc::error(
                crate::grpc::code::UNIMPLEMENTED,
                "gRPC is not enabled for this site",
            );
        }
        if req.method() != http::Method::POST || req.version() != http::Version::HTTP_2 {
            log.finish(&app, &site, 200, None, "rejected:grpc_protocol");
            return crate::grpc::error(
                crate::grpc::code::INVALID_ARGUMENT,
                "gRPC requires HTTP/2 POST",
            );
        }
        crate::guard::ensure_request_id(&mut ctx);
        if req
            .extensions_mut()
            .remove::<crate::guard::WafBodyPending>()
            .is_some()
            && let (Some(waf), true) = (&waf, mode != WafMode::Off)
        {
            let (parts, body) = req.into_parts();
            if let Some((tag, denial)) =
                Box::pin(body_phase(&app, &ctx, waf, mode, &parts, peer, b"")).await
            {
                log.set_waf(tag);
                log.finish(&app, &site, denial.status, None, "rejected:waf");
                return crate::grpc::error(
                    crate::grpc::code::PERMISSION_DENIED,
                    "request blocked by security policy",
                );
            }
            req = Request::from_parts(parts, body);
        }
        let host = ctx.host.clone();
        return Box::pin(grpc(&app, &site, route, ip, &host, &ctx, req, log)).await;
    }
    let policy = policy.unwrap_or_else(|| app.security.policy.load_full());
    let inspection = if policy.sites.is_empty() {
        None
    } else {
        policy.sites.get(&site.name).cloned()
    };
    if is_websocket(&req) {
        crate::guard::ensure_request_id(&mut ctx);
        // RFC 6455 / RFC 9110 §7.8: WebSocket GET upgrades must not carry a
        // request body. Rejecting non-empty bodies prevents smuggling and
        // closes the deferred WAF Phase 2 (`WafBodyPending`) bypass.
        if crate::guard::declares_body(req.headers(), req.body())
            || req.headers().contains_key(header::TRANSFER_ENCODING)
        {
            log.finish(&app, &site, 400, None, "rejected:upgrade_with_body");
            return status(
                StatusCode::BAD_REQUEST,
                "websocket upgrade request must not carry a body",
            );
        }
        if req
            .extensions_mut()
            .remove::<crate::guard::WafBodyPending>()
            .is_some()
            && let (Some(waf), true) = (&waf, mode != WafMode::Off)
        {
            let (parts, body) = req.into_parts();
            if let Some((tag, denial)) =
                Box::pin(body_phase(&app, &ctx, waf, mode, &parts, peer, b"")).await
            {
                log.set_waf(tag);
                log.finish(&app, &site, denial.status, None, "rejected:waf");
                return crate::guard::denial_response(&denial, None);
            }
            req = Request::from_parts(parts, body);
        }
        let inspect = inspection.as_ref().and_then(|i| i.websocket).map(|rules| {
            let waf = app.waf().filter(|w| {
                rules.waf && !ctx.skip_waf && site.waf_mode(Some(w.mode)) != WafMode::Off
            });
            let mode = site.waf_mode(waf.as_ref().map(|w| w.mode));
            MessageInspection { rules, waf, mode }
        });
        let host = ctx.host.clone();
        return Box::pin(websocket(
            app,
            site.clone(),
            route,
            &ctx,
            peer,
            inspect,
            inspection,
            waf,
            mode,
            host,
            req,
            log,
        ))
        .await;
    }

    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|len| len > site.max_body_bytes) {
        log.finish(&app, &site, 413, None, "rejected:body_too_large");
        return status(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    }

    // Start the total request deadline before route bulkhead queuing so queue
    // wait time counts against `total_ms` too.
    let req_start = tokio::time::Instant::now();
    // Acquire route/site concurrency bulkhead BEFORE buffering bodies so floods
    // against a slow site never consume memory or upstream connections.
    let mut route_permit = match &route.bulkhead {
        Some(bh) => match bh.acquire().await {
            Ok(permit) => Some(permit),
            Err(reason) => {
                let scope = match reason {
                    crate::bulkhead::RejectReason::Saturated => "route",
                    crate::bulkhead::RejectReason::Adaptive => "adaptive",
                };
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), scope])
                    .inc();
                log.finish(&app, &site, 503, None, "rejected:bulkhead");
                return shed_503(bh.retry_after_secs(), "upstream concurrency limit reached");
            }
        },
        None => None,
    };
    // HTTP/2 bodies need neither Content-Length nor Transfer-Encoding; the
    // body stream itself knows whether anything follows the headers.
    let has_body = crate::guard::declares_body(req.headers(), req.body());
    // Resolve API operation, standalone JSON schema, and Content-Type even when
    // `!has_body` so required request bodies (`requestBody.required = true` or
    // `[sites.schemas]`) cannot be bypassed by omitting Content-Length or
    // sending Content-Length: 0.
    let api_operation = req
        .extensions()
        .get::<crate::api::ApiOperation>()
        .filter(|o| o.0.body.is_some())
        .cloned();
    let content_type = if inspection.is_some() || api_operation.is_some() {
        req.headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    } else {
        None
    };
    let schema = inspection
        .as_ref()
        .and_then(|i| i.schema_for(req.method().as_str(), path));
    let multiple_content_types = req.headers().get_all(header::CONTENT_TYPE).iter().count() > 1;
    let antivirus = if has_body {
        inspection
            .as_ref()
            .filter(|i| {
                i.scan_uploads && crate::security::antivirus::scannable_headers(req.headers())
            })
            .and(policy.antivirus.as_ref())
    } else {
        None
    };
    let (mut parts, body) = req.into_parts();
    let mut body = Some(body);

    // Bodies are buffered when something must inspect them (and so can be
    // retried); otherwise they stream straight through, size-limited.
    let mut buffered: Option<Bytes> = (!has_body).then(Bytes::new);
    let mut waf_request_body: Option<Bytes> = None;
    let mut _mem_permit: Option<crate::bulkhead::MemoryPermit> = None;
    let mut _waf_decoded_permit: Option<crate::bulkhead::MemoryPermit> = None;
    let keep_waf_decoded = waf.is_some()
        && mode != WafMode::Off
        && inspection.as_ref().is_some_and(|i| i.inspect_responses);
    let mut api_violation = None;
    if has_body
        && (mode != WafMode::Off
            || schema.is_some()
            || antivirus.is_some()
            || api_operation.is_some())
    {
        use futures_util::StreamExt;
        crate::guard::ensure_request_id(&mut ctx);
        let initial_reserve = declared.unwrap_or(0);
        let Some(mut mem_permit) = app.body_budget.try_reserve(initial_reserve) else {
            app.metrics
                .bulkhead_rejected
                .with_label_values(&[site.name.as_str(), "memory"])
                .inc();
            log.finish(&app, &site, 503, None, "rejected:memory_budget");
            return shed_503(1, "gateway body buffer capacity reached");
        };
        let body_timeout = {
            let base = Duration::from_millis(app.config.edge.body_read_timeout_ms);
            match route.total_timeout {
                Some(tot) => {
                    let rem = tot.saturating_sub(req_start.elapsed());
                    if rem.is_zero() {
                        log.finish(&app, &site, 504, None, "upstream_timeout");
                        return status(StatusCode::GATEWAY_TIMEOUT, "request timed out");
                    }
                    base.min(rem)
                }
                None => base,
            }
        };
        let mut data_stream = body.take().expect("unread").into_data_stream();
        let mut buf = bytes::BytesMut::with_capacity(declared.unwrap_or(0).min(64 * 1024));
        enum ReadErr {
            TooLarge,
            MemoryBudget,
            Io,
        }
        let read_res = timeout(body_timeout, async {
            while let Some(item) = data_stream.next().await {
                let chunk = item.map_err(|_| ReadErr::Io)?;
                let next_len = buf.len().saturating_add(chunk.len());
                if next_len > site.max_body_bytes {
                    return Err(ReadErr::TooLarge);
                }
                if next_len > mem_permit.reserved()
                    && !mem_permit.try_grow(next_len - mem_permit.reserved())
                {
                    return Err(ReadErr::MemoryBudget);
                }
                buf.extend_from_slice(&chunk);
            }
            Ok::<_, ReadErr>(())
        })
        .await;
        match read_res {
            Ok(Ok(())) => {}
            Ok(Err(ReadErr::TooLarge)) => {
                log.finish(&app, &site, 413, None, "rejected:body_too_large");
                return status(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            }
            Ok(Err(ReadErr::MemoryBudget)) => {
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), "memory"])
                    .inc();
                log.finish(&app, &site, 503, None, "rejected:memory_budget");
                return shed_503(1, "gateway body buffer capacity reached");
            }
            Ok(Err(ReadErr::Io)) => {
                log.finish(&app, &site, 400, None, "rejected:body_read_error");
                return status(StatusCode::BAD_REQUEST, "failed to read request body");
            }
            Err(_) => {
                log.finish(&app, &site, 408, None, "rejected:body_timeout");
                return status(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body was not received in time",
                );
            }
        }
        let bytes = buf.freeze();
        mem_permit.shrink_to(bytes.len());
        _mem_permit = Some(mem_permit);
        // Everything below inspects the body as the upstream will read it.
        // Decoded bytes are reserved incrementally from `app.body_budget`
        // during decompression so compressed bodies cannot burst past the
        // gateway memory cap before the permit check runs.
        let mut _decoded_permit: Option<crate::bulkhead::MemoryPermit> = None;
        let inspected = match crate::coding::decoded_with_budget(
            &parts.headers,
            &bytes,
            site.max_body_bytes,
            Some(&app.body_budget),
        ) {
            Ok((std::borrow::Cow::Borrowed(_), _)) => bytes.clone(),
            Ok((std::borrow::Cow::Owned(decoded), dp)) => {
                _decoded_permit = dp;
                Bytes::from(decoded)
            }
            Err(crate::coding::CodingError::BudgetExceeded) => {
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), "memory"])
                    .inc();
                log.finish(&app, &site, 503, None, "rejected:memory_budget");
                return shed_503(1, "gateway body buffer capacity reached");
            }
            Err(e) => {
                let event = SecurityEvent::new(
                    &ctx,
                    parts.method.as_str(),
                    &parts.uri,
                    &parts.headers,
                    "block",
                    "content_coding",
                    e.status().as_u16(),
                );
                app.security
                    .refused(event.detail(e.message()), ip, false)
                    .await;
                log.finish(
                    &app,
                    &site,
                    e.status().as_u16(),
                    None,
                    "rejected:content_coding",
                );
                return (
                    e.status(),
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    e.message(),
                )
                    .into_response();
            }
        };
        if let (Some(waf), true) = (&waf, mode != WafMode::Off)
            && let Some((tag, denial)) =
                Box::pin(body_phase(&app, &ctx, waf, mode, &parts, peer, &inspected)).await
        {
            log.set_waf(tag);
            log.finish(&app, &site, denial.status, None, "rejected:waf");
            return crate::guard::denial_response(&denial, None);
        }
        if let Some(schema) = schema
            && let Err(errors) = check_schema(schema, content_type.as_deref(), &inspected)
        {
            let event = SecurityEvent::new(
                &ctx,
                parts.method.as_str(),
                &parts.uri,
                &parts.headers,
                "block",
                "schema",
                400,
            );
            app.security.audit.record(event.detail(format!(
                "{}: {}",
                schema.file.display(),
                errors.join("; ")
            )));
            log.finish(&app, &site, 400, None, "rejected:schema");
            return (
                StatusCode::BAD_REQUEST,
                wafi_http::router::Json(serde_json::json!({
                    "error": "request body does not match the schema",
                    "details": errors,
                })),
            )
                .into_response();
        }
        if let Some(av) = antivirus {
            // If multiple Content-Type headers were supplied, pass `None` so
            // `scan_body` scans the full raw body instead of trusting only the
            // first header's boundary parameter.
            let av_ct = (!multiple_content_types)
                .then_some(content_type.as_deref())
                .flatten();
            match Box::pin(crate::security::antivirus::scan_body(av, av_ct, &inspected)).await {
                Ok(crate::security::antivirus::Scan::Clean) => {}
                Ok(crate::security::antivirus::Scan::Infected { signature, part }) => {
                    tracing::warn!(%ip, site = %site.name, %signature, %part, "malware upload blocked");
                    let event = SecurityEvent::new(
                        &ctx,
                        parts.method.as_str(),
                        &parts.uri,
                        &parts.headers,
                        "block",
                        "antivirus",
                        403,
                    );
                    app.security
                        .refused(event.detail(format!("{signature} in {part}")), ip, true)
                        .await;
                    log.finish(&app, &site, 403, None, "rejected:malware");
                    return status(StatusCode::FORBIDDEN, "upload rejected: malware detected");
                }
                Err(e) if av.fail_open => {
                    tracing::warn!(error = %format!("{e:#}"), "upload not scanned (antivirus unavailable; failing open)");
                }
                Err(e) => {
                    tracing::error!(error = %format!("{e:#}"), "upload refused: antivirus unavailable");
                    log.finish(&app, &site, 503, None, "rejected:antivirus_unavailable");
                    return status(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "uploads cannot be scanned right now; try again later",
                    );
                }
            }
        }
        if let Some(operation) = &api_operation
            && let Err(violation) = operation.0.check_body(content_type.as_deref(), &inspected)
        {
            api_violation = Some(violation);
        }
        if keep_waf_decoded {
            waf_request_body = Some(inspected);
            _waf_decoded_permit = _decoded_permit;
        } else {
            drop(inspected);
            drop(_decoded_permit);
        }
        buffered = Some(bytes);
    } else {
        if let (Some(waf), true) = (&waf, mode != WafMode::Off)
            && parts
                .extensions
                .get::<crate::guard::WafBodyPending>()
                .is_some()
        {
            crate::guard::ensure_request_id(&mut ctx);
            if let Some((tag, denial)) =
                Box::pin(body_phase(&app, &ctx, waf, mode, &parts, peer, b"")).await
            {
                // The edge guard inspected only the head, and no body was read
                // here: the body phase (where CRS checks arguments) still runs.
                log.set_waf(tag);
                log.finish(&app, &site, denial.status, None, "rejected:waf");
                return crate::guard::denial_response(&denial, None);
            }
        }
        if let Some(schema) = schema
            && let Err(errors) = check_schema(schema, content_type.as_deref(), b"")
        {
            crate::guard::ensure_request_id(&mut ctx);
            let event = SecurityEvent::new(
                &ctx,
                parts.method.as_str(),
                &parts.uri,
                &parts.headers,
                "block",
                "schema",
                400,
            );
            app.security.audit.record(event.detail(format!(
                "{}: {}",
                schema.file.display(),
                errors.join("; ")
            )));
            log.finish(&app, &site, 400, None, "rejected:schema");
            return (
                StatusCode::BAD_REQUEST,
                wafi_http::router::Json(serde_json::json!({
                    "error": "request body does not match the schema",
                    "details": errors,
                })),
            )
                .into_response();
        }
        if let Some(operation) = &api_operation
            && let Err(violation) = operation.0.check_body(content_type.as_deref(), b"")
        {
            api_violation = Some(violation);
        }
    }
    if let Some(violation) = api_violation {
        crate::guard::ensure_request_id(&mut ctx);
        let block = site
            .api
            .as_ref()
            .is_some_and(|a| a.config.enforce == crate::api::ApiEnforce::Block);
        let event = SecurityEvent::new(
            &ctx,
            parts.method.as_str(),
            &parts.uri,
            &parts.headers,
            if block { "block" } else { "detect" },
            "api",
            if block { violation.status } else { 0 },
        );
        app.security
            .refused(event.detail(violation.reason.clone()), ip, false)
            .await;
        if block {
            log.finish(&app, &site, violation.status, None, "rejected:api");
            return (
                StatusCode::from_u16(violation.status).unwrap_or(StatusCode::BAD_REQUEST),
                wafi_http::router::Json(serde_json::json!({
                    "error": "request body not in the API description",
                    "detail": violation.reason,
                })),
            )
                .into_response();
        }
    }
    let mut streaming = match (&buffered, body.take()) {
        (None, Some(body)) => Some(Body::new(
            http_body_util::Limited::new(body, site.max_body_bytes).map_err(wafi_http::Error::new),
        )),
        _ => None,
    };

    // Pick upstream(s) BEFORE mutating `parts.headers` in place so LB policies
    // (cookie, header, ip_hash) always see the client's original headers.
    let tls = route.tls.as_ref().map(|t| t.current());
    let retries = &route.retries;
    let tries = retries.tries.unwrap_or(route.upstreams.len()).max(1);
    // Sent again after reaching an upstream: idempotent requests only,
    // unless allowed (nginx's proxy_next_upstream non_idempotent).
    let resend_allowed = retries.non_idempotent
        || matches!(
            parts.method,
            http::Method::GET
                | http::Method::HEAD
                | http::Method::OPTIONS
                | http::Method::PUT
                | http::Method::DELETE
                | http::Method::TRACE
        );
    let retry_on = |on: crate::config::RetryOn| retries.on.contains(&on);
    let may_retry = buffered.is_some()
        && tries > 1
        && !retries.on.is_empty()
        && (resend_allowed || retry_on(crate::config::RetryOn::ConnectFailure));
    let tries = if may_retry { tries } else { 1 };
    enum Upstreams {
        One(Arc<crate::sites::Upstream>),
        Many(Vec<Arc<crate::sites::Upstream>>),
    }
    let upstreams = {
        let pick = crate::balance::Pick {
            ip,
            headers: &parts.headers,
        };
        if (!may_retry && !route.has_upstream_bulkhead) || route.upstreams.len() <= 1 {
            let Some(upstream) = route.first_for(&pick) else {
                log.finish(&app, &site, 502, None, "upstream_error");
                return status(StatusCode::BAD_GATEWAY, "upstream unavailable");
            };
            Upstreams::One(upstream)
        } else {
            let list = route.order_for(&pick);
            if list.is_empty() {
                log.finish(&app, &site, 502, None, "upstream_error");
                return status(StatusCode::BAD_GATEWAY, "upstream unavailable");
            }
            Upstreams::Many(list)
        }
    };

    let inspect_responses = waf.is_some()
        && mode != WafMode::Off
        && inspection.as_ref().is_some_and(|i| i.inspect_responses);
    let keep_original_headers = inspect_responses || route.balancer.is_cookie();
    let mut headers = if keep_original_headers {
        upstream_headers(&app, &parts.headers, ip, &ctx.host, false)
    } else {
        prepare_upstream_headers_in_place(
            &app,
            &site,
            &mut parts.headers,
            ip,
            peer,
            peer_ip.as_ref(),
            &ctx.host,
        );
        std::mem::take(&mut parts.headers)
    };
    let path_and_query = uri.path_and_query().map_or("/", |p| p.as_str());
    let (target, stripped) = route.upstream_target(path_and_query);
    forwarded_prefix(&mut headers, stripped);
    if !site.rules.headers.request.is_empty() || !route.headers.request.is_empty() {
        crate::guard::ensure_request_id(&mut ctx);
    }
    prepare(&app, &site, route, &ctx, &ctx.host, &parts, &mut headers);
    if inspect_responses {
        // Enforce after request header rules so site/route header rules cannot
        // re-enable upstream compression when response inspection is active.
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }

    let track_in_flight = route.balancer.tracks_in_flight(route.upstreams.len());
    let first_byte = route.first_byte.unwrap_or(app.config.timeouts.first_byte());
    let first_byte = match route.total_timeout {
        Some(tot) => first_byte.min(tot),
        None => first_byte,
    };
    let trace = parts
        .extensions
        .get::<crate::trace::TraceContext>()
        .cloned();
    let retried = |reason: &str| {
        app.metrics
            .upstream_retries
            .with_label_values(&[site.name.as_str(), reason])
            .inc();
    };
    let mut attempt = 0;
    let mut upstream_cursor = 0usize;
    'attempts: while attempt < tries {
        // Select an upstream (acquiring its per-upstream bulkhead if configured;
        // spilling over only to healthy peers with spare capacity BEFORE sending
        // anything, and limiting half-open recovery probes to one concurrent request).
        let (upstream, upstream_permit, observed_gen, _half_open_permit) = match &upstreams {
            Upstreams::One(u) => {
                let (observed_gen, half_open) = match u.try_begin_attempt() {
                    Some(pair) => pair,
                    None => {
                        log.finish(&app, &site, 503, Some(&u.base), "rejected:half_open");
                        return shed_503(1, "upstream circuit recovering");
                    }
                };
                let perm = match &u.bulkhead {
                    Some(ubh) => match ubh.acquire().await {
                        Ok(p) => Some(p),
                        Err(_) => {
                            app.metrics
                                .bulkhead_rejected
                                .with_label_values(&[site.name.as_str(), "upstream"])
                                .inc();
                            log.finish(
                                &app,
                                &site,
                                503,
                                Some(&u.base),
                                "rejected:upstream_bulkhead",
                            );
                            return shed_503(
                                ubh.retry_after_secs(),
                                "upstream concurrency limit reached",
                            );
                        }
                    },
                    None => None,
                };
                (u, perm, observed_gen, half_open)
            }
            Upstreams::Many(list) => {
                let any_healthy = list.iter().any(|u| u.healthy());
                let mut chosen = None;
                for offset in 0..list.len() {
                    let idx = (upstream_cursor + offset) % list.len();
                    let cand = &list[idx];
                    if any_healthy && !cand.healthy() {
                        continue;
                    }
                    let Some((observed_gen, half_open)) = cand.try_begin_attempt() else {
                        continue;
                    };
                    match &cand.bulkhead {
                        Some(ubh) => {
                            if let Ok(p) = ubh.try_acquire() {
                                upstream_cursor = idx + 1;
                                chosen = Some((cand, Some(p), observed_gen, half_open));
                                break;
                            }
                        }
                        None => {
                            upstream_cursor = idx + 1;
                            chosen = Some((cand, None, observed_gen, half_open));
                            break;
                        }
                    }
                }
                match chosen {
                    Some(tuple) => tuple,
                    None => {
                        // Every eligible peer's bulkhead is immediately full (or
                        // all peers are currently running their half-open probe):
                        // wait on the primary eligible peer or shed 503.
                        let cand_idx = (0..list.len())
                            .map(|off| (upstream_cursor + off) % list.len())
                            .find(|&idx| !any_healthy || list[idx].healthy())
                            .unwrap_or(upstream_cursor % list.len());
                        let cand = &list[cand_idx];
                        upstream_cursor = cand_idx + 1;
                        let Some((observed_gen, half_open)) = cand.try_begin_attempt() else {
                            log.finish(&app, &site, 503, Some(&cand.base), "rejected:half_open");
                            return shed_503(1, "upstream circuit recovering");
                        };
                        match &cand.bulkhead {
                            Some(ubh) => match ubh.acquire().await {
                                Ok(p) => (cand, Some(p), observed_gen, half_open),
                                Err(_) => {
                                    app.metrics
                                        .bulkhead_rejected
                                        .with_label_values(&[site.name.as_str(), "upstream"])
                                        .inc();
                                    log.finish(
                                        &app,
                                        &site,
                                        503,
                                        Some(&cand.base),
                                        "rejected:upstream_bulkhead",
                                    );
                                    return shed_503(
                                        ubh.retry_after_secs(),
                                        "upstream concurrency limit reached",
                                    );
                                }
                            },
                            None => (cand, None, observed_gen, half_open),
                        }
                    }
                }
            }
        };
        attempt += 1;
        let attempt_start = Instant::now();
        // The full URL only where it is used.
        let url = if route.auth.is_some() || trace.is_some() || upstream.origin.is_none() {
            format!("{}{}", upstream.base, target)
        } else {
            String::new()
        };
        // Sent once more to the same upstream when it asks for a DPoP
        // nonce (buffered bodies only).
        let mut nonce_retry = buffered.is_some() && route.auth.is_some();
        let (sent, in_flight) = loop {
            let body = match (&buffered, streaming.take()) {
                // Empty: no allocation (an empty body boxes nothing).
                (Some(bytes), _) if bytes.is_empty() => Body::empty(),
                (Some(bytes), _) => Body::from(bytes.clone()),
                (None, Some(stream)) => stream,
                (None, None) => break 'attempts, // a streamed body cannot be replayed
            };
            // The last attempt takes the headers; earlier ones copy them.
            let mut headers = if attempt >= tries && !nonce_retry {
                std::mem::take(&mut headers)
            } else {
                headers.clone()
            };
            // Boxed and skipped without credentials: a token fetch is a
            // large future, kept out of every request's state.
            if route.auth.is_some()
                && !Box::pin(add_credentials(
                    &app,
                    &site,
                    route,
                    (parts.method.as_str(), &url),
                    &mut headers,
                ))
                .await
            {
                log.finish(&app, &site, 503, None, "upstream_auth_unavailable");
                return status(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "upstream credentials unavailable",
                );
            }
            let span = client_span(
                &app,
                trace.as_ref(),
                parts.method.as_str(),
                &url,
                &mut headers,
            );
            let in_flight = crate::balance::InFlight::maybe(upstream, track_in_flight);
            let Some(origin) = upstream.origin.as_ref() else {
                log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
                return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
            };
            let Some(uri) = origin_form(origin, &target, &parts.uri) else {
                log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
                return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
            };
            sign_origin(
                &site,
                &mut headers,
                parts.method.as_str(),
                uri.path_and_query().map_or("/", |p| p.as_str()),
            );
            let mut request = http::Request::new(body);
            *request.method_mut() = parts.method.clone();
            *request.uri_mut() = uri;
            *request.headers_mut() = headers;
            let connector = match &tls {
                Some(tls) => &tls.upstream,
                None => &app.upstream,
            };
            let wait = match route.total_timeout {
                Some(tot) => {
                    let rem = tot.saturating_sub(req_start.elapsed());
                    if rem.is_zero() {
                        log.finish(&app, &site, 504, Some(&upstream.base), "upstream_timeout");
                        return status(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
                    }
                    first_byte.min(rem)
                }
                None => first_byte,
            };
            let sent = timeout(
                wait,
                crate::upstream_pool::send_raw_proxied(connector, origin, request),
            )
            .await;
            if let Some((tracer, span)) = span {
                let status = match &sent {
                    Ok(Ok(r)) => Some(r.status().as_u16()),
                    _ => None,
                };
                tracer.finish_client(span, status, attempt as u32 - 1);
            }
            if let (Ok(Ok(resp)), Some(credentials)) = (&sent, &route.auth)
                && credentials.answered(&url, resp.status(), resp.headers())
                && std::mem::take(&mut nonce_retry)
            {
                continue;
            }
            break (sent, in_flight);
        };
        let can_retry = buffered.is_some() && attempt < tries;
        match sent {
            Ok(Ok(resp)) => {
                let code = resp.status().as_u16();
                let listed = retry_on(crate::config::RetryOn::Status5xx) && code >= 500
                    || code == 502 && retry_on(crate::config::RetryOn::Status502)
                    || code == 503 && retry_on(crate::config::RetryOn::Status503)
                    || code == 504 && retry_on(crate::config::RetryOn::Status504);
                if can_retry && resend_allowed && listed {
                    if matches!(code, 502..=504) {
                        let tripped = if app.config.circuit.consecutive_5xx > 0 {
                            upstream.record_failure(&app.config.circuit, &route.upstreams, true)
                        } else {
                            upstream.trip_within_ejection_cap(&app.config.circuit, &route.upstreams)
                        };
                        if tripped {
                            app.metrics
                                .upstream_circuit_trips
                                .with_label_values(&[
                                    site.name.as_str(),
                                    upstream.base.as_str(),
                                    "5xx",
                                ])
                                .inc();
                        }
                    }
                    retried(&code.to_string());
                    continue;
                }
                if matches!(code, 502..=504) && app.config.circuit.consecutive_5xx > 0 {
                    if upstream.record_failure(&app.config.circuit, &route.upstreams, true) {
                        app.metrics
                            .upstream_circuit_trips
                            .with_label_values(&[site.name.as_str(), upstream.base.as_str(), "5xx"])
                            .inc();
                    }
                } else {
                    let elapsed_us = attempt_start.elapsed().as_micros() as u64;
                    upstream.record_success(
                        observed_gen,
                        Some(elapsed_us),
                        app.config.circuit.slow_start_ms,
                    );
                    if let Some(p) = route_permit.as_mut() {
                        p.record_completion();
                    }
                }
                let code = resp.status();
                let (response_parts, mut response_body) = resp.into_parts();
                let total_deadline = route.total_timeout.map(|tot| req_start + tot);
                response_body.apply_stream_timeouts(route.idle_timeout, total_deadline);
                // Hop-by-hop and Connection-nominated response headers were
                // already omitted during `send_raw_proxied` parsing.
                let headers = response_parts.headers;
                let out_body = match (&waf, &inspection) {
                    (Some(waf), Some(insp))
                        if inspect_responses && insp.inspects_headers(&headers) =>
                    {
                        crate::guard::ensure_request_id(&mut ctx);
                        let head = RequestHead {
                            method: parts.method.as_str(),
                            uri: path_and_query,
                            version: crate::guard::http_version(parts.version),
                            headers: &parts.headers,
                            authority: parts.uri.authority().map(|a| a.as_str()),
                            peer: SocketAddr::new(ip, peer.port()),
                        };
                        let request_body = waf_request_body
                            .as_ref()
                            .or(buffered.as_ref())
                            .cloned()
                            .unwrap_or_default();
                        let inspected = Box::pin(inspect_response(
                            &app,
                            waf,
                            mode,
                            (&ctx, &head, &request_body, &parts.uri),
                            code.as_u16(),
                            &headers,
                            crate::upstream_pool::into_axum_body(response_body),
                            insp.response_limit_bytes,
                        ))
                        .await;
                        match inspected {
                            Ok(body) => Body::new(Held {
                                inner: body,
                                _held: (in_flight, route_permit.take(), upstream_permit),
                            }),
                            Err(denial) => {
                                log.finish(
                                    &app,
                                    &site,
                                    denial.status,
                                    Some(&upstream.base),
                                    "rejected:waf_response",
                                );
                                return status(
                                    StatusCode::from_u16(denial.status)
                                        .unwrap_or(StatusCode::FORBIDDEN),
                                    "response blocked by security policy",
                                );
                            }
                        }
                    }
                    _ => match response_body {
                        // Complete fast path: upstream already finished and
                        // returned its connection to the pool; skip both
                        // `StreamingBody` and `Held` boxing!
                        crate::upstream_pool::ResponseBody::Complete(Some(bytes))
                            if !bytes.is_empty() =>
                        {
                            drop((in_flight, route_permit.take(), upstream_permit));
                            Body::from(bytes)
                        }
                        crate::upstream_pool::ResponseBody::Complete(_) => {
                            drop((in_flight, route_permit.take(), upstream_permit));
                            Body::empty()
                        }
                        crate::upstream_pool::ResponseBody::Streaming(stream) => Body::new(Held {
                            inner: *stream,
                            _held: (in_flight, route_permit.take(), upstream_permit),
                        }),
                    },
                };
                log.set_attempts(attempt as u32);
                log.finish(
                    &app,
                    &site,
                    code.as_u16(),
                    Some(&upstream.base),
                    "completed",
                );
                let mut out = Response::new(out_body);
                *out.status_mut() = code;
                *out.headers_mut() = headers;
                if route.balancer.is_cookie()
                    && let Some(cookie) = route.balancer.set_cookie(
                        upstream,
                        &parts.headers,
                        app.config.tls.is_some(),
                    )
                {
                    out.headers_mut().append(header::SET_COOKIE, cookie);
                }
                return out;
            }
            Ok(Err(e)) => {
                if upstream.record_failure(&app.config.circuit, &route.upstreams, false) {
                    let reason = if e.is_connect() { "connect" } else { "error" };
                    app.metrics
                        .upstream_circuit_trips
                        .with_label_values(&[site.name.as_str(), upstream.base.as_str(), reason])
                        .inc();
                }
                tracing::warn!(site = %site.name, upstream = %upstream.base, error = %e, "upstream request failed");
                // Not connected: nothing was sent, any method may go on.
                // Dropped after connecting: idempotent ones only.
                let again = can_retry
                    && retry_on(crate::config::RetryOn::ConnectFailure)
                    && (e.is_connect() || resend_allowed);
                if again {
                    retried("connect_failure");
                    continue;
                }
                break;
            }
            Err(_) => {
                if upstream.record_failure(&app.config.circuit, &route.upstreams, false) {
                    app.metrics
                        .upstream_circuit_trips
                        .with_label_values(&[site.name.as_str(), upstream.base.as_str(), "timeout"])
                        .inc();
                }
                if can_retry && resend_allowed && retry_on(crate::config::RetryOn::Timeout) {
                    retried("timeout");
                    continue;
                }
                log.finish(&app, &site, 504, Some(&upstream.base), "upstream_timeout");
                return status(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
            }
        }
    }
    log.finish(&app, &site, 502, None, "upstream_error");
    status(StatusCode::BAD_GATEWAY, "upstream unavailable")
}

/// Validate a JSON body against a schema; up to five readable errors.
/// A request for files: GET and HEAD only; the route's prefix is taken
/// off the path (a route for /static/ with root /srv/static serves
/// /static/app.js from /srv/static/app.js).
async fn serve_files(
    app: &App,
    site: &Site,
    files: &crate::sites::Files,
    prefix: &str,
    req: Request,
    log: Logged,
) -> Response {
    if !matches!(*req.method(), http::Method::GET | http::Method::HEAD) {
        log.finish(app, site, 405, None, "rejected:method");
        let mut response = status(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        response
            .headers_mut()
            .insert(header::ALLOW, http::HeaderValue::from_static("GET, HEAD"));
        return response;
    }
    let (mut parts, body) = req.into_parts();
    if prefix != "/" {
        let normalized = crate::sites::encode_uri_path_bytes(
            &crate::security::policy::normalize_path(parts.uri.path()),
        );
        let p = prefix.trim_end_matches('/');
        let rest = normalized.strip_prefix(p).unwrap_or("/");
        let rest = if rest.starts_with('/') {
            rest.to_string()
        } else {
            format!("/{rest}")
        };
        let target = match parts.uri.query() {
            Some(q) => format!("{rest}?{q}"),
            None => rest,
        };
        match target.parse() {
            Ok(uri) => parts.uri = uri,
            Err(_) => {
                log.finish(app, site, 400, None, "rejected:path");
                return status(StatusCode::BAD_REQUEST, "bad path");
            }
        }
    }
    drop(body);
    let response = files
        .serve(
            &parts.method,
            parts.uri.path(),
            parts.uri.query(),
            &parts.headers,
        )
        .await;
    log.finish(app, site, response.status().as_u16(), None, "file");
    response
}

/// The WAF's body phase (with every earlier phase) for a request: the
/// denial, when it is refused.
async fn body_phase(
    app: &Arc<App>,
    ctx: &crate::security::RequestContext,
    waf: &crate::waf::Waf,
    mode: WafMode,
    parts: &http::request::Parts,
    peer: SocketAddr,
    bytes: &[u8],
) -> Option<(String, crate::security::Denial)> {
    let uri = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let head = RequestHead {
        method: parts.method.as_str(),
        uri,
        version: crate::guard::http_version(parts.version),
        headers: &parts.headers,
        authority: parts.uri.authority().map(|a| a.as_str()),
        peer: SocketAddr::new(ctx.ip, peer.port()),
    };
    let pending = parts.extensions.get::<crate::waf::PendingHead>();
    let verdict = waf.check_body_after(&head, bytes, pending)?;
    let (tag, denial) = crate::guard::waf_verdict(
        app,
        ctx,
        mode,
        &verdict,
        (parts.method.as_str(), &parts.uri, &parts.headers),
        "waf",
    )
    .await;
    denial.map(|d| (tag, d))
}

fn check_schema(
    schema: &crate::security::policy::SchemaCheck,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<(), Vec<String>> {
    let json = content_type
        .and_then(|c| c.split(';').next())
        .is_some_and(|t| {
            let t = t.trim().to_ascii_lowercase();
            t == "application/json" || t.ends_with("+json")
        });
    if !json {
        return Err(vec!["Content-Type must be application/json".into()]);
    }
    // Numbers read exactly (the validator's own JSON reader).
    let errors: Vec<String> = schema
        .validator
        .errors_json(body, 5)
        .map_err(|e| vec![format!("body is not valid JSON: {e}")])?
        .iter()
        .map(|e| {
            if e.path.is_empty() {
                e.to_string()
            } else {
                format!("{}: {e}", e.path)
            }
        })
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Buffer up to `limit` bytes of a response and run the CRS response rules
/// over them. Returns the body to send (the inspected prefix followed by the
/// rest, unbuffered) or the denial.
#[allow(clippy::too_many_arguments)]
async fn inspect_response(
    app: &App,
    waf: &crate::waf::Waf,
    mode: WafMode,
    request: (&RequestContext, &RequestHead<'_>, &Bytes, &http::Uri),
    status_code: u16,
    headers: &HeaderMap,
    response: Body,
    limit: usize,
) -> Result<Body, crate::security::Denial> {
    use futures_util::StreamExt;
    let (ctx, head, request_body, uri) = request;
    let mut stream = response.into_data_stream();
    let mut prefix = bytes::BytesMut::new();
    let mut complete = false;
    let mut stream_err: Option<wafi_http::Error> = None;
    while prefix.len() < limit {
        match timeout(app.config.timeouts.idle(), stream.next()).await {
            Ok(Some(Ok(chunk))) => prefix.extend_from_slice(&chunk),
            Ok(None) => {
                complete = true;
                break;
            }
            Ok(Some(Err(err))) => {
                stream_err = Some(err);
                break;
            }
            Err(_) => {
                stream_err = Some(wafi_http::Error::new(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream response body idle timeout during inspection",
                )));
                break;
            }
        }
    }
    let prefix = prefix.freeze();
    // Even though `Accept-Encoding: identity` is sent upstream, some origins
    // still return compressed responses; decode up to `limit` output bytes
    // (honoring `ProcessPartial` and `app.body_budget`) before Phase 4
    // scanning, and strip `Content-Encoding` from the header copy passed to
    // the WAF so OWASP CRS rule 950020 does not skip Phase 4 rules on the
    // already-decompressed body.
    let mut waf_headers_owned: Option<HeaderMap> = None;
    let (_resp_decoded_permit, inspected_resp_body): (
        Option<crate::bulkhead::MemoryPermit>,
        std::borrow::Cow<'_, [u8]>,
    ) = if !prefix.is_empty() && !crate::coding::codings(headers).is_empty() {
        match crate::coding::decoded_prefix_with_budget(
            headers,
            &prefix,
            limit,
            complete,
            Some(&app.body_budget),
        ) {
            Ok((cow, permit)) => {
                let mut cloned = headers.clone();
                cloned.remove(header::CONTENT_ENCODING);
                waf_headers_owned = Some(cloned);
                (permit, cow)
            }
            Err(err) => {
                tracing::warn!(
                    ip = %ctx.ip,
                    site = ?ctx.site,
                    mode = mode.as_str(),
                    error = ?err,
                    request_id = %ctx.request_id,
                    "upstream compressed response could not be decoded for WAF inspection"
                );
                if mode == WafMode::Block {
                    let status = if matches!(err, crate::coding::CodingError::BudgetExceeded) {
                        StatusCode::SERVICE_UNAVAILABLE.as_u16()
                    } else {
                        StatusCode::BAD_GATEWAY.as_u16()
                    };
                    return Err(crate::security::Denial {
                        status,
                        source: "waf_response",
                        rule: Some("uninspectable_response_encoding".into()),
                        action: "block",
                        retry_after: None,
                    });
                }
                (None, std::borrow::Cow::Borrowed(&[]))
            }
        }
    } else {
        (None, std::borrow::Cow::Borrowed(&prefix))
    };
    let waf_headers = waf_headers_owned.as_ref().unwrap_or(headers);
    if let Some(verdict) = waf.check_response(
        head,
        request_body,
        status_code,
        waf_headers,
        &inspected_resp_body,
    ) {
        let (_, denial) = crate::guard::waf_verdict(
            app,
            ctx,
            mode,
            &verdict,
            (head.method, uri, head.headers),
            "waf_response",
        )
        .await;
        if let Some(denial) = denial {
            return Err(denial);
        }
    }
    if complete {
        return Ok(Body::from(prefix));
    }
    if let Some(err) = stream_err {
        let mut items: Vec<Result<Bytes, wafi_http::Error>> = Vec::with_capacity(2);
        if !prefix.is_empty() {
            items.push(Ok(prefix));
        }
        items.push(Err(err));
        return Ok(Body::from_stream(futures_util::stream::iter(items)));
    }
    let first = futures_util::stream::once(async move { Ok::<_, wafi_http::Error>(prefix) });
    Ok(Body::from_stream(first.chain(stream)))
}

/// WebSocket: forward the upgrade handshake, then splice the two sockets.
#[allow(clippy::too_many_arguments)]
async fn websocket(
    app: Arc<App>,
    site: Arc<Site>,
    route: &ProxyRoute,
    ctx: &RequestContext,
    peer: SocketAddr,
    inspect: Option<MessageInspection>,
    site_inspection: Option<Arc<crate::security::policy::SitePolicy>>,
    waf: Option<Arc<crate::waf::Waf>>,
    mode: WafMode,
    host: String,
    mut req: Request,
    log: Logged,
) -> Response {
    let ip = ctx.ip;
    let route_permit = match &route.bulkhead {
        Some(bh) => match bh.acquire().await {
            Ok(permit) => Some(permit),
            Err(reason) => {
                let scope = match reason {
                    crate::bulkhead::RejectReason::Saturated => "route",
                    crate::bulkhead::RejectReason::Adaptive => "adaptive",
                };
                app.metrics
                    .bulkhead_rejected
                    .with_label_values(&[site.name.as_str(), scope])
                    .inc();
                log.finish(&app, &site, 503, None, "rejected:bulkhead");
                return shed_503(bh.retry_after_secs(), "upstream concurrency limit reached");
            }
        },
        None => None,
    };
    let pick = crate::balance::Pick {
        ip,
        headers: req.headers(),
    };
    let Some(upstream) = route.first_for(&pick) else {
        log.finish(&app, &site, 502, None, "upstream_error");
        return status(StatusCode::BAD_GATEWAY, "no upstream");
    };
    let (observed_gen, _half_open) = match upstream.try_begin_attempt() {
        Some(pair) => pair,
        None => {
            log.finish(&app, &site, 503, Some(&upstream.base), "rejected:half_open");
            return shed_503(1, "upstream circuit recovering");
        }
    };
    let Some(origin) = upstream.origin.as_ref() else {
        log.finish(
            &app,
            &site,
            502,
            Some(&upstream.base),
            "websocket_unsupported_upstream",
        );
        return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
    };
    let tls = route.tls.as_ref().map(|t| t.current());
    let connector = match &tls {
        Some(tls) => &tls.upstream,
        None => &app.upstream,
    };
    let Some(client_upgrade) = req
        .extensions_mut()
        .remove::<wafi_http::h1::server::OnUpgrade>()
    else {
        log.finish(
            &app,
            &site,
            426,
            Some(&upstream.base),
            "websocket_upgrade_unavailable",
        );
        return status(
            StatusCode::UPGRADE_REQUIRED,
            "upgrade not supported on this transport",
        );
    };
    let Some(ws_key) = extract_websocket_key(req.headers()).map(str::to_owned) else {
        log.finish(
            &app,
            &site,
            400,
            Some(&upstream.base),
            "invalid_websocket_key",
        );
        return status(StatusCode::BAD_REQUEST, "invalid WebSocket upgrade key");
    };
    let expected_accept =
        wafi_http::ws::accept_key(ws_key.as_bytes(), wafi_modsec::transformations::sha1);
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let (target, stripped) = route.upstream_target(&path_and_query);
    let Some(uri) = origin_form(origin, &target, req.uri()) else {
        log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
        return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
    };
    // Strip all client hop-by-hop and Connection-nominated headers, then emit
    // normalized WebSocket upgrade headers so neither multi-protocol upgrades
    // nor Connection-header smuggling can reach the upstream.
    let mut headers = upstream_headers(&app, req.headers(), ip, &host, false);
    headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    let inspect_responses = waf.is_some()
        && mode != WafMode::Off
        && site_inspection
            .as_ref()
            .is_some_and(|i| i.inspect_responses);
    forwarded_prefix(&mut headers, stripped);
    let (parts, body) = req.into_parts();
    prepare(&app, &site, route, ctx, &host, &parts, &mut headers);
    if inspect_responses {
        // Enforce after request header rules so a non-101 rejection response is
        // uncompressed for WAF inspection.
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }
    if inspect.is_some() {
        // Enforce after request header rules so permessage-deflate cannot be
        // re-enabled when WebSocket message inspection is active.
        headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
    }
    let req = Request::from_parts(parts, body);
    let url = format!("{}{}", upstream.base, target);
    if !add_credentials(&app, &site, route, ("GET", &url), &mut headers).await {
        log.finish(
            &app,
            &site,
            503,
            Some(&upstream.base),
            "upstream_auth_unavailable",
        );
        return status(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream credentials unavailable",
        );
    }
    let target_str = uri.path_and_query().map_or("/", |p| p.as_str());
    sign_origin(&site, &mut headers, "GET", target_str);

    let upgrade_result = match timeout(
        app.config.timeouts.first_byte(),
        crate::upstream_pool::upgrade(connector, origin, target_str, &headers),
    )
    .await
    {
        Ok(Ok(res)) => {
            upstream.record_success(observed_gen, None, app.config.circuit.slow_start_ms);
            res
        }
        Ok(Err(e)) => {
            if e.is_connect() {
                upstream.record_failure(&app.config.circuit, &route.upstreams, false);
            }
            log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
            return status(
                StatusCode::BAD_GATEWAY,
                "upstream did not answer the upgrade",
            );
        }
        Err(_) => {
            upstream.record_failure(&app.config.circuit, &route.upstreams, false);
            log.finish(&app, &site, 502, Some(&upstream.base), "upstream_error");
            return status(
                StatusCode::BAD_GATEWAY,
                "upstream did not answer the upgrade",
            );
        }
    };
    let (upstream_headers, mut upstream_io) = match upgrade_result {
        crate::upstream_pool::UpgradeOutcome::Upgraded { headers, stream } => (headers, stream),
        crate::upstream_pool::UpgradeOutcome::Rejected(rejected) => {
            // The upstream refused the upgrade; relay its answer through the
            // same hop-by-hop stripping, bounded WAF response inspection, and
            // streaming body path as regular HTTP proxying (never unbounded
            // `.collect().await`).
            let code = rejected.status();
            let (rejected_parts, rejected_body) = rejected.into_parts();
            let mut resp_headers = rejected_parts.headers;
            strip_hop_by_hop(&mut resp_headers);
            let stream_body = crate::upstream_pool::into_axum_body(rejected_body);
            let out_body = match (&waf, &site_inspection) {
                (Some(waf), Some(insp))
                    if inspect_responses && insp.inspects_headers(&resp_headers) =>
                {
                    let head = RequestHead {
                        method: req.method().as_str(),
                        uri: &path_and_query,
                        version: crate::guard::http_version(req.version()),
                        headers: req.headers(),
                        authority: req.uri().authority().map(|a| a.as_str()),
                        peer: SocketAddr::new(ip, peer.port()),
                    };
                    let empty_body = Bytes::new();
                    match Box::pin(inspect_response(
                        &app,
                        waf,
                        mode,
                        (ctx, &head, &empty_body, req.uri()),
                        code.as_u16(),
                        &resp_headers,
                        stream_body,
                        insp.response_limit_bytes,
                    ))
                    .await
                    {
                        Ok(body) => body,
                        Err(denial) => {
                            log.finish(
                                &app,
                                &site,
                                denial.status,
                                Some(&upstream.base),
                                "rejected:waf_response",
                            );
                            return status(
                                StatusCode::from_u16(denial.status)
                                    .unwrap_or(StatusCode::FORBIDDEN),
                                "response blocked by security policy",
                            );
                        }
                    }
                }
                _ => stream_body,
            };
            log.finish(
                &app,
                &site,
                code.as_u16(),
                Some(&upstream.base),
                "completed",
            );
            let mut out = Response::new(out_body);
            *out.status_mut() = code;
            *out.headers_mut() = resp_headers;
            return out;
        }
    };
    let mut valid_accept = false;
    {
        let mut iter = upstream_headers
            .get_all(header::SEC_WEBSOCKET_ACCEPT)
            .iter();
        if let Some(first) = iter.next()
            && iter.next().is_none()
            && first.as_bytes() == expected_accept.as_bytes()
        {
            valid_accept = true;
        }
    }
    if !has_connection_upgrade(&upstream_headers)
        || !is_strict_websocket_upgrade(&upstream_headers)
        || !valid_accept
        || upstream_headers.contains_key(header::CONTENT_LENGTH)
        || upstream_headers.contains_key(header::TRANSFER_ENCODING)
    {
        drop(upstream_io);
        log.finish(
            &app,
            &site,
            502,
            Some(&upstream.base),
            "invalid_upgrade_response",
        );
        return status(
            StatusCode::BAD_GATEWAY,
            "upstream returned invalid WebSocket upgrade response",
        );
    }
    let mut resp_headers = upstream_headers;
    strip_hop_by_hop(&mut resp_headers);
    resp_headers.remove(header::CONTENT_LENGTH);
    resp_headers.remove(header::TRANSFER_ENCODING);
    if inspect.is_some() {
        resp_headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
    }
    resp_headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    resp_headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    if let Ok(accept_val) = HeaderValue::from_str(&expected_accept) {
        resp_headers.insert(header::SEC_WEBSOCKET_ACCEPT, accept_val);
    }
    let mut out = Response::new(Body::empty());
    *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    *out.headers_mut() = resp_headers;
    let base = upstream.base.clone();
    let ctx = ctx.clone();
    let (uri, headers) = (req.uri().clone(), req.headers().clone());
    tokio::spawn(async move {
        let _route_permit = route_permit;
        match client_upgrade.upgraded().await {
            Ok(mut client) => {
                let outcome = match inspect {
                    Some(inspect) => {
                        relay_messages(&app, &ctx, (&uri, &headers), inspect, client, upstream_io)
                            .await
                    }
                    None => {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream_io).await;
                        "completed"
                    }
                };
                log.finish(&app, &site, 101, Some(&base), outcome);
            }
            Err(e) => {
                tracing::warn!(error = %e, "WebSocket upgrade failed");
                log.finish(&app, &site, 502, Some(&base), "upgrade_failed");
            }
        }
    });
    out
}

/// How a site's WebSocket messages are checked.
struct MessageInspection {
    rules: crate::security::policy::WebSocketInspection,
    /// The WAF, when messages are to be run through it.
    waf: Option<Arc<crate::waf::Waf>>,
    mode: WafMode,
}

/// A client message the site's rules refuse: close code and reason.
fn message_violation(
    inspect: &MessageInspection,
    head: &RequestHead<'_>,
    message: &wafi_http::ws::Message,
) -> Option<(u16, String, Option<crate::waf::Verdict>)> {
    use wafi_http::ws::Message;
    let text = match message {
        Message::Text(text) => text.as_str(),
        Message::Binary(_) if !inspect.rules.allow_binary => {
            return Some((1003, "binary messages are not accepted".into(), None));
        }
        _ => return None,
    };
    let waf = inspect.waf.as_ref()?;
    // JSON messages are inspected as JSON; other text as one JSON string.
    let body = match serde_json::from_str::<serde_json::Value>(text) {
        Ok(serde_json::Value::Object(_) | serde_json::Value::Array(_)) => text.to_string(),
        _ => serde_json::json!({ "message": text }).to_string(),
    };
    let mut headers = head.headers.clone();
    headers.insert(header::CONTENT_LENGTH, body.len().into());
    let head = RequestHead {
        headers: &headers,
        ..*head
    };
    let verdict = waf.check_body(&head, body.as_bytes())?;
    Some((
        1008,
        format!("WAF rules {}", verdict.rules.join(",")),
        Some(verdict),
    ))
}

/// Relay WebSocket messages, inspecting what the client sends. Returns the
/// request log outcome.
async fn relay_messages<C, U>(
    app: &App,
    ctx: &RequestContext,
    request: (&http::Uri, &HeaderMap),
    inspect: MessageInspection,
    client: C,
    upstream: U,
) -> &'static str
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use wafi_http::ws::{Error as WsError, Limits, Message, Role, WebSocket};

    let (uri, upgrade_headers) = request;
    let limited = Limits {
        max_message: inspect.rules.max_message_bytes,
        max_frame: inspect.rules.max_message_bytes,
    };
    let mut client = WebSocket::new(client, Role::Server, limited);
    let mut upstream = WebSocket::new(upstream, Role::Client, Limits::default());

    // Messages are judged as JSON request bodies to the upgrade URL.
    let mut headers = HeaderMap::new();
    for (name, value) in upgrade_headers {
        let n = name.as_str();
        if !HOP_BY_HOP.contains(&n) && !n.starts_with("sec-websocket-") {
            headers.append(name.clone(), value.clone());
        }
    }
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    let path_and_query = uri.path_and_query().map_or("/", |p| p.as_str()).to_string();
    let head = RequestHead {
        method: "POST",
        uri: &path_and_query,
        version: "HTTP/1.1",
        headers: &headers,
        authority: uri.authority().map(|a| a.as_str()),
        peer: SocketAddr::new(ctx.ip, 0),
    };

    let per_minute = inspect.rules.max_messages_per_minute;
    let mut window = Instant::now();
    let mut count = 0u32;
    let close = |code: u16, reason: &str| {
        Message::Close(Some((code, reason.chars().take(100).collect::<String>())))
    };
    loop {
        tokio::select! {
            incoming = client.recv() => {
                let message = match incoming {
                    Some(Ok(message)) => message,
                    Some(Err(WsError::Capacity)) => {
                        let _ = client.send(close(1009, "message too big")).await;
                        let _ = upstream.close(None).await;
                        audit_message(app, ctx, uri, upgrade_headers, "message exceeds max_message_bytes", false).await;
                        return "closed:message_too_big";
                    }
                    _ => {
                        let _ = upstream.close(None).await;
                        return "completed";
                    }
                };
                if per_minute > 0 && matches!(message, Message::Text(_) | Message::Binary(_)) {
                    if window.elapsed() >= Duration::from_secs(60) {
                        window = Instant::now();
                        count = 0;
                    }
                    count += 1;
                    if count > per_minute {
                        let _ = client.send(close(1008, "too many messages")).await;
                        let _ = upstream.close(None).await;
                        audit_message(app, ctx, uri, upgrade_headers, "message rate exceeded", false).await;
                        return "closed:message_rate";
                    }
                }
                if let Some((code, reason, verdict)) = message_violation(&inspect, &head, &message) {
                    let blocking = verdict.is_none() || inspect.mode == WafMode::Block;
                    if let Some(verdict) = &verdict {
                        app.metrics.waf.with_label_values(&[inspect.mode.as_str()]).inc();
                        for rule in &verdict.rules {
                            app.metrics.waf_rules.with_label_values(&[rule.as_str()]).inc();
                        }
                    }
                    tracing::warn!(ip = %ctx.ip, site = ?ctx.site, %reason, blocking, "WebSocket message refused");
                    audit_message(app, ctx, uri, upgrade_headers, &reason, verdict.is_some() && blocking).await;
                    if blocking {
                        let _ = client.send(close(code, "policy violation")).await;
                        let _ = upstream.close(None).await;
                        return "closed:policy_violation";
                    }
                }
                if upstream.send(message).await.is_err() {
                    let _ = client.close(None).await;
                    return "completed";
                }
            }
            outgoing = upstream.recv() => match outgoing {
                Some(Ok(message)) => {
                    if client.send(message).await.is_err() {
                        let _ = upstream.close(None).await;
                        return "completed";
                    }
                }
                _ => {
                    let _ = client.close(None).await;
                    return "completed";
                }
            },
        }
    }
}

async fn audit_message(
    app: &App,
    ctx: &RequestContext,
    uri: &http::Uri,
    headers: &HeaderMap,
    reason: &str,
    strike: bool,
) {
    let event = SecurityEvent::new(ctx, "GET", uri, headers, "block", "websocket", 0);
    app.security
        .refused(event.detail(reason), ctx.ip, strike)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_lists_matches_case_insensitively() {
        let mut h = HeaderMap::new();
        assert!(!connection_lists(&h, "x-foo"));
        h.append(header::CONNECTION, "keep-alive, X-Foo".parse().unwrap());
        h.append(header::CONNECTION, " , X-Bar ".parse().unwrap());
        assert!(connection_lists(&h, "keep-alive"));
        assert!(connection_lists(&h, "x-foo"));
        assert!(connection_lists(&h, "x-bar"));
        assert!(!connection_lists(&h, "x-baz"));
    }

    #[test]
    fn fast_header_classifiers_match_canonical_lists() {
        for &h in HOP_BY_HOP {
            assert!(is_hop_by_hop(h), "missing hop-by-hop: {h}");
        }
        for &h in FORWARDING {
            assert!(is_forwarding(h), "missing forwarding: {h}");
        }
        for normal in [
            "host",
            "user-agent",
            "accept",
            "content-type",
            "content-length",
            "cookie",
            "authorization",
            "x-request-id",
            "cache-control",
        ] {
            assert!(
                !is_hop_by_hop(normal),
                "false positive hop-by-hop: {normal}"
            );
            assert!(
                !is_forwarding(normal),
                "false positive forwarding: {normal}"
            );
        }
    }

    #[test]
    fn in_place_upstream_headers_matches_builder() {
        fn canonical_entries(h: &HeaderMap) -> Vec<(String, Vec<Vec<u8>>)> {
            let mut out: Vec<(String, Vec<Vec<u8>>)> = h
                .keys()
                .map(|k| {
                    let vals = h.get_all(k).iter().map(|v| v.as_bytes().to_vec()).collect();
                    (k.as_str().to_string(), vals)
                })
                .collect();
            out.sort_by(|a, b| a.0.cmp(&b.0));
            out
        }

        let peer: SocketAddr = "127.0.0.1:43210".parse().unwrap();
        let peer_ip = HeaderValue::from_static("127.0.0.1");
        let site_host = HeaderValue::from_static("example.com");

        struct Case<'a> {
            name: &'a str,
            tls: bool,
            client: IpAddr,
            host: &'a str,
            pairs: &'a [(&'a str, &'a str)],
        }
        let cases = [
            Case {
                name: "normal_get",
                tls: false,
                client: peer.ip(),
                host: "example.com",
                pairs: &[
                    ("host", "example.com:8080"),
                    ("user-agent", "wrk"),
                    ("connection", "keep-alive"),
                    ("accept", "*/*"),
                ],
            },
            Case {
                name: "host_mismatch_and_spoofed_forwarding",
                tls: true,
                client: peer.ip(),
                host: "example.com",
                pairs: &[
                    ("host", "evil.example"),
                    ("x-forwarded-for", "1.2.3.4"),
                    ("x-real-ip", "5.6.7.8"),
                    ("forwarded", "for=9.9.9.9"),
                    ("client-cert", "fake"),
                    ("x-original-url", "/admin"),
                    ("x-custom", "keep-me"),
                ],
            },
            Case {
                name: "connection_nominated_extras",
                tls: false,
                client: peer.ip(),
                host: "example.com",
                pairs: &[
                    ("host", "example.com"),
                    ("connection", "keep-alive, x-secret-hop"),
                    ("x-secret-hop", "must-strip"),
                    ("x-keep", "ok"),
                ],
            },
            Case {
                name: "trusted_proxy_overridden_client_ip",
                tls: true,
                client: "203.0.113.9".parse().unwrap(),
                host: "other.example",
                pairs: &[("accept", "application/json")],
            },
        ];

        for case in &cases {
            let mut incoming = HeaderMap::new();
            for &(k, v) in case.pairs {
                incoming.append(
                    HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    HeaderValue::from_str(v).unwrap(),
                );
            }
            let expected =
                upstream_headers_with(case.tls, &incoming, case.client, case.host, false);
            let mut actual = incoming.clone();
            prepare_upstream_headers_in_place_with(
                case.tls,
                Some(&site_host),
                &mut actual,
                case.client,
                peer,
                Some(&peer_ip),
                case.host,
            );
            assert_eq!(
                canonical_entries(&actual),
                canonical_entries(&expected),
                "mismatch in case {}",
                case.name
            );
        }
    }

    #[test]
    fn pass2_alert6_connection_header_cannot_strip_injected_or_protected_headers() {
        let peer: SocketAddr = "198.51.100.7:54321".parse().unwrap();
        let peer_ip = HeaderValue::from_str(&peer.ip().to_string()).unwrap();
        let site_host = HeaderValue::from_static("example.com");

        // 1. Client sends Connection naming identity header + Content-Type + hop header.
        let mut req_headers = HeaderMap::new();
        req_headers.insert(header::HOST, HeaderValue::from_static("example.com"));
        req_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        req_headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("X-Auth-User, Content-Type, X-Client-Hop"),
        );
        req_headers.insert(
            HeaderName::from_static("x-client-hop"),
            HeaderValue::from_static("drop-me"),
        );
        req_headers.insert(
            HeaderName::from_static("x-auth-user"),
            HeaderValue::from_static("spoofed"),
        );

        // Ingress strips client-nominated hop headers BEFORE forward_auth / WASM runs.
        strip_client_connection_headers(&mut req_headers);
        assert!(req_headers.get("x-client-hop").is_none());
        assert!(req_headers.get("x-auth-user").is_none());
        assert!(req_headers.get(header::CONNECTION).is_none());
        assert_eq!(
            req_headers.get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );

        // Trusted forward_auth injects X-Auth-User after ingress stripping.
        req_headers.insert(
            HeaderName::from_static("x-auth-user"),
            HeaderValue::from_static("alice"),
        );
        let out = upstream_headers_with(true, &req_headers, peer.ip(), "example.com", false);
        assert_eq!(out.get("x-auth-user").unwrap(), "alice");
        assert_eq!(out.get(header::CONTENT_TYPE).unwrap(), "application/json");

        let mut in_place = req_headers.clone();
        prepare_upstream_headers_in_place_with(
            true,
            Some(&site_host),
            &mut in_place,
            peer.ip(),
            peer,
            Some(&peer_ip),
            "example.com",
        );
        assert_eq!(in_place.get("x-auth-user").unwrap(), "alice");
        assert_eq!(
            in_place.get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );

        // 2. Direct upstream_headers_with also refuses to strip protected headers via Connection.
        let mut direct = HeaderMap::new();
        direct.insert(header::HOST, HeaderValue::from_static("example.com"));
        direct.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        direct.insert(header::CONTENT_LENGTH, HeaderValue::from_static("42"));
        direct.insert(
            header::CONNECTION,
            HeaderValue::from_static("Content-Type, Content-Length, Host"),
        );
        let direct_out = upstream_headers_with(true, &direct, peer.ip(), "example.com", false);
        assert_eq!(
            direct_out.get(header::CONTENT_TYPE).unwrap(),
            "application/json"
        );
        assert_eq!(direct_out.get(header::CONTENT_LENGTH).unwrap(), "42");
        assert_eq!(direct_out.get(header::HOST).unwrap(), "example.com");

        // 3. WebSocket Upgrade token is preserved when client combines Upgrade with extra Connection tokens.
        let mut ws_headers = HeaderMap::new();
        ws_headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        ws_headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("Upgrade, X-Auth-User"),
        );
        strip_client_connection_headers(&mut ws_headers);
        assert!(has_connection_upgrade(&ws_headers));
        assert_eq!(ws_headers.get(header::UPGRADE).unwrap(), "websocket");
        assert!(!has_connection_extras(&ws_headers));

        // 4. Pass 3 Alert 4: `Connection: X-WaFi-Principal, X-WaFi-Principal-Name`
        // cannot strip authenticated identity headers even if called directly.
        let mut principal_headers = HeaderMap::new();
        principal_headers.insert(header::HOST, HeaderValue::from_static("example.com"));
        principal_headers.insert(
            header::CONNECTION,
            HeaderValue::from_static("X-WaFi-Principal, X-WaFi-Principal-Name"),
        );
        principal_headers.insert(
            HeaderName::from_static("x-wafi-principal"),
            HeaderValue::from_static("user-123"),
        );
        principal_headers.insert(
            HeaderName::from_static("x-wafi-principal-name"),
            HeaderValue::from_static("Alice"),
        );
        let principal_out =
            upstream_headers_with(true, &principal_headers, peer.ip(), "example.com", false);
        assert_eq!(principal_out.get("x-wafi-principal").unwrap(), "user-123");
        assert_eq!(principal_out.get("x-wafi-principal-name").unwrap(), "Alice");

        let mut principal_in_place = principal_headers.clone();
        prepare_upstream_headers_in_place_with(
            true,
            Some(&site_host),
            &mut principal_in_place,
            peer.ip(),
            peer,
            Some(&peer_ip),
            "example.com",
        );
        assert_eq!(
            principal_in_place.get("x-wafi-principal").unwrap(),
            "user-123"
        );
        assert_eq!(
            principal_in_place.get("x-wafi-principal-name").unwrap(),
            "Alice"
        );

        // 5. Pass 4 Alert 7: client-supplied `:port` suffix in Host is stripped
        // so upstream `Host`, `X-Forwarded-Host`, and response cache keys match.
        let mut port_headers = HeaderMap::new();
        port_headers.insert(header::HOST, HeaderValue::from_static("example.com:1337"));
        let port_out = upstream_headers_with(true, &port_headers, peer.ip(), "example.com", false);
        assert_eq!(port_out.get(header::HOST).unwrap(), "example.com");
        assert_eq!(port_out.get("x-forwarded-host").unwrap(), "example.com");

        let mut port_in_place = port_headers;
        prepare_upstream_headers_in_place_with(
            true,
            Some(&site_host),
            &mut port_in_place,
            peer.ip(),
            peer,
            Some(&peer_ip),
            "example.com",
        );
        assert_eq!(port_in_place.get(header::HOST).unwrap(), "example.com");
        assert_eq!(
            port_in_place.get("x-forwarded-host").unwrap(),
            "example.com"
        );
    }
}
