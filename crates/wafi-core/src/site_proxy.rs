//! Reverse proxy for `kind = "proxy"` sites (the Caddy `reverse_proxy`
//! replacement): per-site WAF and body limit, `X-Forwarded-*`, round-robin
//! with passive health, streaming in both directions, WebSocket upgrades.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use wafi_http::Body;
use wafi_http::router::Request;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use wafi_http::router::{IntoResponse, Response};
use http_body_util::BodyExt;
use tokio::time::timeout;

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

/// Request headers for the upstream: hop-by-hop and spoofable forwarding
/// headers removed, `X-Forwarded-*` set from what the gateway observed.
pub(crate) fn upstream_headers(
    app: &App,
    incoming: &HeaderMap,
    client: IpAddr,
    host: &str,
    keep_upgrade: bool,
) -> HeaderMap {
    // Only scan `Connection` per header when it names something beyond the
    // fixed hop-by-hop set (e.g. not plain `Connection: keep-alive`).
    let has_connection_extras = incoming.contains_key(header::CONNECTION)
        && incoming
            .get_all(header::CONNECTION)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|t| {
                let t = t.trim();
                !t.is_empty() && !HOP_BY_HOP.iter().any(|h| t.eq_ignore_ascii_case(h))
            });
    let mut out = HeaderMap::with_capacity(incoming.len() + 4);
    for (name, value) in incoming {
        let n = name.as_str();
        let upgrade_header = keep_upgrade && (n == "upgrade" || n == "connection");
        if (!upgrade_header
            && (HOP_BY_HOP.contains(&n)
                || (has_connection_extras && connection_lists(incoming, n))))
            || FORWARDING.contains(&n)
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    // HTTP/2 clients send :authority instead of Host; upstreams still get
    // the site's name, as HTTP/1.1 clients would send it. Never forward an
    // incoming Host header whose hostname disagrees with the validated host.
    let host_value = HeaderValue::from_str(host).ok();
    let host_matches = out
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| strip_host_port(raw).eq_ignore_ascii_case(host));
    if !host_matches
        && let Some(v) = &host_value
    {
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
        out.insert(HeaderName::from_static("x-forwarded-for"), v.clone());
        out.insert(HeaderName::from_static("x-real-ip"), v);
    }
    let proto = if app.config.tls.is_some() {
        "https"
    } else {
        "http"
    };
    out.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(proto),
    );
    if let Some(v) = host_value {
        out.insert(HeaderName::from_static("x-forwarded-host"), v);
    }
    out
}

/// The upstream's response headers without hop-by-hop ones (including headers
/// nominated by `Connection`), in place.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    crate::upstream_pool::strip_hop_by_hop(headers);
}

fn strip_host_port(raw: &str) -> &str {
    if raw.starts_with('[') {
        return match raw.find(']') {
            Some(end) => &raw[..=end],
            None => raw,
        };
    }
    raw.rsplit_once(':').map_or(raw, |(h, _)| h)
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
    app: Arc<App>,
    record: RequestRecord,
    site: Arc<Site>,
    started: Instant,
}

impl Logged {
    fn finish(mut self, status: u16, upstream: Option<&str>, outcome: &str) {
        let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        self.app
            .metrics
            .site_requests
            .with_label_values(&[self.site.name.as_str(), code.as_str()])
            .inc();
        if self.app.reqlog.enabled() {
            self.record.status = status;
            self.record.node = upstream.map(str::to_string);
            self.record.outcome = outcome.to_string();
            self.record.duration_ms = self.started.elapsed().as_millis() as u64;
            self.app.reqlog.record(self.record);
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
    let pick = crate::balance::Pick {
        ip,
        headers: req.headers(),
    };
    let Some(upstream) = route.first_for(&pick) else {
        log.finish(200, None, "rejected:no_upstream");
        return error(code::UNAVAILABLE, "no upstream");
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
        log.finish(200, None, "upstream_auth_unavailable");
        return error(code::UNAVAILABLE, "upstream credentials unavailable");
    }
    sign_origin(site, &mut headers, "POST", &url);
    let tls = route.tls.as_ref().map(|t| t.current());
    let client = match &tls {
        Some(tls) => &tls.grpc,
        None => match crate::grpc::shared_client() {
            Ok(client) => client,
            Err(e) => {
                log.finish(200, None, "upstream_error");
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
            upstream.reset();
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
                response.status().as_u16(),
                Some(&upstream.base),
                "completed",
            );
            let (parts, body) = response.into_parts();
            Response::from_parts(
                parts,
                Body::new(Held {
                    inner: body,
                    _held: in_flight,
                }),
            )
        }
        Err((status, message)) => {
            if status == code::UNAVAILABLE {
                upstream.trip(Duration::from_millis(app.config.circuit.open_ms));
            }
            tracing::warn!(site = %site.name, upstream = %upstream.base, %message, "gRPC call failed");
            log.finish(200, Some(&upstream.base), "upstream_error");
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
    strip_identity(auth, req.headers_mut());
    let path = req.uri().path().to_string();
    if excluded(auth, &path) {
        return None;
    }
    let ctx = crate::guard::context(app, peer, req);
    let log = Logged {
        app: app.clone(),
        record: RequestRecord {
            ts: wafi_common::util::unix_now(),
            request_id: ctx.request_id.clone(),
            ja4: ctx.ja4.as_deref().map(str::to_string),
            trace_id: ctx.trace_id.clone(),
            endpoint: format!("{host}{}", crate::guard::truncate_str(&path, 200)),
            client_ip: ctx.ip.to_string(),
            ..Default::default()
        },
        site: site.clone(),
        started: Instant::now(),
    };
    let grpc = crate::grpc::is_grpc(req.headers());
    let request = (req.method(), req.uri(), req.headers());
    match check(app, auth, request, host, ctx.ip).await {
        Ok(Decision::Allow(identity)) => {
            req.headers_mut().extend(identity);
            None
        }
        Ok(Decision::Deny(response)) => {
            log.finish(response.status().as_u16(), None, "forward_auth_denied");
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
            log.finish(503, None, "forward_auth_unavailable");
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
    let ctx = crate::guard::take_context(&app, peer, &mut req);
    let ip = ctx.ip;
    // The path and query borrowed, not copied (a `Uri` clone shares its
    // bytes).
    let uri = req.uri().clone();
    let path = uri.path();
    // The record is built only when a request log is kept.
    let record = if app.reqlog.enabled() {
        RequestRecord {
            ts: wafi_common::util::unix_now(),
            request_id: ctx.request_id.clone(),
            ja4: ctx.ja4.as_deref().map(str::to_string),
            trace_id: ctx.trace_id.clone(),
            endpoint: format!("{host}{}", crate::guard::truncate_str(path, 200)),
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
        }
    } else {
        RequestRecord::default()
    };
    let log = Logged {
        app: app.clone(),
        record,
        site: site.clone(),
        started: Instant::now(),
    };
    let Some(route) = site.route(path) else {
        log.finish(404, None, "no_route");
        return status(StatusCode::NOT_FOUND, "not found");
    };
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
            let (parts, body) = req.into_parts();
            if let Some((tag, denial)) =
                Box::pin(body_phase(&app, &ctx, waf, mode, &parts, peer, b"")).await
            {
                let mut log = log;
                log.record.waf = Some(tag);
                log.finish(denial.status, None, "rejected:waf");
                return crate::guard::denial_response(&denial, None);
            }
            req = Request::from_parts(parts, body);
        }
        return Box::pin(serve_files(files, &route.prefix, req, log)).await;
    }
    if crate::grpc::is_grpc(req.headers()) {
        if !site.grpc {
            log.finish(200, None, "rejected:grpc_not_enabled");
            return crate::grpc::error(
                crate::grpc::code::UNIMPLEMENTED,
                "gRPC is not enabled for this site",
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
                let mut log = log;
                log.record.waf = Some(tag);
                log.finish(denial.status, None, "rejected:waf");
                return crate::grpc::error(
                    crate::grpc::code::PERMISSION_DENIED,
                    "request blocked by security policy",
                );
            }
            req = Request::from_parts(parts, body);
        }
        return Box::pin(grpc(&app, &site, route, ip, &host, &ctx, req, log)).await;
    }
    let policy = app.security.policy.load_full();
    let inspection = policy.sites.get(&site.name).cloned();
    if is_websocket(&req) {
        // RFC 6455 / RFC 9110 §7.8: WebSocket GET upgrades must not carry a
        // request body. Rejecting non-empty bodies prevents smuggling and
        // closes the deferred WAF Phase 2 (`WafBodyPending`) bypass.
        if crate::guard::declares_body(req.headers(), req.body())
            || req.headers().contains_key(header::TRANSFER_ENCODING)
        {
            log.finish(400, None, "rejected:upgrade_with_body");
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
                let mut log = log;
                log.record.waf = Some(tag);
                log.finish(denial.status, None, "rejected:waf");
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
        return Box::pin(websocket(
            app,
            &site,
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
        log.finish(413, None, "rejected:body_too_large");
        return status(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    }
    // HTTP/2 bodies need neither Content-Length nor Transfer-Encoding; the
    // body stream itself knows whether anything follows the headers.
    let has_body = crate::guard::declares_body(req.headers(), req.body());
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let schema = inspection
        .as_ref()
        .and_then(|i| i.schema_for(req.method().as_str(), path));
    let antivirus = inspection
        .as_ref()
        .filter(|i| {
            i.scan_uploads && crate::security::antivirus::scannable(content_type.as_deref())
        })
        .and(policy.antivirus.as_ref());
    // The operation of the site's API description, when it has a body
    // schema.
    let api_operation = req
        .extensions()
        .get::<crate::api::ApiOperation>()
        .filter(|o| o.0.body.is_some())
        .cloned();
    let (parts, body) = req.into_parts();
    let mut body = Some(body);

    // Bodies are buffered when something must inspect them (and so can be
    // retried); otherwise they stream straight through, size-limited.
    let mut buffered: Option<Bytes> = (!has_body).then(Bytes::new);
    let mut api_violation = None;
    if has_body
        && (mode != WafMode::Off
            || schema.is_some()
            || antivirus.is_some()
            || api_operation.is_some())
    {
        let limited =
            http_body_util::Limited::new(body.take().expect("unread"), site.max_body_bytes);
        let read = timeout(
            Duration::from_millis(app.config.edge.body_read_timeout_ms),
            limited.collect(),
        )
        .await;
        let bytes = match read {
            Ok(Ok(collected)) => collected.to_bytes(),
            Ok(Err(_)) => {
                log.finish(413, None, "rejected:body_too_large");
                return status(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
            }
            Err(_) => {
                log.finish(408, None, "rejected:body_timeout");
                return status(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body was not received in time",
                );
            }
        };
        // Everything below inspects the body as the upstream will read it.
        let inspected = match crate::coding::decoded(&parts.headers, &bytes, site.max_body_bytes) {
            Ok(std::borrow::Cow::Borrowed(_)) => bytes.clone(),
            Ok(std::borrow::Cow::Owned(decoded)) => Bytes::from(decoded),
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
                log.finish(e.status().as_u16(), None, "rejected:content_coding");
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
            let mut log = log;
            log.record.waf = Some(tag);
            log.finish(denial.status, None, "rejected:waf");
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
            log.finish(400, None, "rejected:schema");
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
            match Box::pin(crate::security::antivirus::scan_body(
                av,
                content_type.as_deref(),
                &inspected,
            ))
            .await
            {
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
                    log.finish(403, None, "rejected:malware");
                    return status(StatusCode::FORBIDDEN, "upload rejected: malware detected");
                }
                Err(e) if av.fail_open => {
                    tracing::warn!(error = %format!("{e:#}"), "upload not scanned (antivirus unavailable; failing open)");
                }
                Err(e) => {
                    tracing::error!(error = %format!("{e:#}"), "upload refused: antivirus unavailable");
                    log.finish(503, None, "rejected:antivirus_unavailable");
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
        drop(inspected);
        buffered = Some(bytes);
    } else if let (Some(waf), true) = (&waf, mode != WafMode::Off)
        && parts
            .extensions
            .get::<crate::guard::WafBodyPending>()
            .is_some()
        && let Some((tag, denial)) =
            Box::pin(body_phase(&app, &ctx, waf, mode, &parts, peer, b"")).await
    {
        // The edge guard inspected only the head, and no body was read
        // here: the body phase (where CRS checks arguments) still runs.
        let mut log = log;
        log.record.waf = Some(tag);
        log.finish(denial.status, None, "rejected:waf");
        return crate::guard::denial_response(&denial, None);
    }
    if let Some(violation) = api_violation {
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
            log.finish(violation.status, None, "rejected:api");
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

    let mut headers = upstream_headers(&app, &parts.headers, ip, &host, false);
    let inspect_responses = waf.is_some()
        && mode != WafMode::Off
        && inspection.as_ref().is_some_and(|i| i.inspect_responses);
    if inspect_responses {
        // Compressed responses cannot be inspected.
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }
    let path_and_query = uri.path_and_query().map_or("/", |p| p.as_str());
    let (target, stripped) = route.upstream_target(path_and_query);
    forwarded_prefix(&mut headers, stripped);
    prepare(&app, &site, route, &ctx, &host, &parts, &mut headers);
    // Upstreams with `upstream_tls` go through their own client; the rest
    // through this thread's connections (`upstream_pool`).
    let tls = route.tls.as_ref().map(|t| t.current());
    let open = Duration::from_millis(app.config.circuit.open_ms);
    let pick = crate::balance::Pick {
        ip,
        headers: &parts.headers,
    };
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
    let upstreams = if !may_retry || route.upstreams.len() <= 1 {
        let Some(upstream) = route.first_for(&pick) else {
            log.finish(502, None, "upstream_error");
            return status(StatusCode::BAD_GATEWAY, "upstream unavailable");
        };
        Upstreams::One(upstream)
    } else {
        let list = route.order_for(&pick);
        if list.is_empty() {
            log.finish(502, None, "upstream_error");
            return status(StatusCode::BAD_GATEWAY, "upstream unavailable");
        }
        Upstreams::Many(list)
    };
    let first_byte = route.first_byte.unwrap_or(app.config.timeouts.first_byte());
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
    'attempts: while attempt < tries {
        let upstream = match &upstreams {
            Upstreams::One(u) => u,
            Upstreams::Many(list) => &list[attempt % list.len()],
        };
        attempt += 1;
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
                log.finish(503, None, "upstream_auth_unavailable");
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
            let in_flight = crate::balance::InFlight::new(upstream);
            let Some(origin) = upstream.origin.as_ref() else {
                log.finish(502, Some(&upstream.base), "upstream_error");
                return status(StatusCode::BAD_GATEWAY, "bad upstream URL");
            };
            let Some(uri) = origin_form(origin, &target, &parts.uri) else {
                log.finish(502, Some(&upstream.base), "upstream_error");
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
            let sent = timeout(
                first_byte,
                crate::upstream_pool::send_raw(connector, origin, request),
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
                        upstream.trip(open);
                    }
                    retried(&code.to_string());
                    continue;
                }
                upstream.reset();
                let code = resp.status();
                let (response_parts, response_body) = resp.into_parts();
                let mut headers = response_parts.headers;
                strip_hop_by_hop(&mut headers);
                let response_type = headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok());
                let out_body = match (&waf, &inspection) {
                    (Some(waf), Some(insp))
                        if inspect_responses && insp.inspects(response_type) =>
                    {
                        let head = RequestHead {
                            method: parts.method.as_str(),
                            uri: path_and_query,
                            version: crate::guard::http_version(parts.version),
                            headers: &parts.headers,
                            authority: parts.uri.authority().map(|a| a.as_str()),
                            peer: SocketAddr::new(ip, peer.port()),
                        };
                        let request_body = buffered.clone().unwrap_or_default();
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
                                _held: in_flight,
                            }),
                            Err(denial) => {
                                log.finish(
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
                            drop(in_flight);
                            Body::from(bytes)
                        }
                        crate::upstream_pool::ResponseBody::Complete(_) => {
                            drop(in_flight);
                            Body::empty()
                        }
                        crate::upstream_pool::ResponseBody::Streaming(stream) => Body::new(Held {
                            inner: *stream,
                            _held: in_flight,
                        }),
                    },
                };
                let mut record = log;
                record.record.attempts = attempt as u32;
                record.finish(code.as_u16(), Some(&upstream.base), "completed");
                let mut out = Response::new(out_body);
                *out.status_mut() = code;
                *out.headers_mut() = headers;
                if let Some(cookie) =
                    route
                        .balancer
                        .set_cookie(upstream, &parts.headers, app.config.tls.is_some())
                {
                    out.headers_mut().append(header::SET_COOKIE, cookie);
                }
                return out;
            }
            Ok(Err(e)) => {
                upstream.trip(open);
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
                upstream.trip(open);
                if can_retry && resend_allowed && retry_on(crate::config::RetryOn::Timeout) {
                    retried("timeout");
                    continue;
                }
                log.finish(504, Some(&upstream.base), "upstream_timeout");
                return status(StatusCode::GATEWAY_TIMEOUT, "upstream timed out");
            }
        }
    }
    log.finish(502, None, "upstream_error");
    status(StatusCode::BAD_GATEWAY, "upstream unavailable")
}

/// Validate a JSON body against a schema; up to five readable errors.
/// A request for files: GET and HEAD only; the route's prefix is taken
/// off the path (a route for /static/ with root /srv/static serves
/// /static/app.js from /srv/static/app.js).
async fn serve_files(
    files: &crate::sites::Files,
    prefix: &str,
    req: Request,
    log: Logged,
) -> Response {
    use tower::ServiceExt;
    if !matches!(
        *req.method(),
        http::Method::GET | http::Method::HEAD
    ) {
        log.finish(405, None, "rejected:method");
        let mut response = status(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        response.headers_mut().insert(
            header::ALLOW,
            http::HeaderValue::from_static("GET, HEAD"),
        );
        return response;
    }
    let (mut parts, body) = req.into_parts();
    if prefix != "/" {
        let rest = parts
            .uri
            .path()
            .strip_prefix(prefix.trim_end_matches('/'))
            .unwrap_or("/");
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
                log.finish(400, None, "rejected:path");
                return status(StatusCode::BAD_REQUEST, "bad path");
            }
        }
    }
    let response = match files
        .clone()
        .oneshot(Request::from_parts(parts, body))
        .await
    {
        Ok(response) => response,
        Err(never) => match never {},
    };
    log.finish(response.status().as_u16(), None, "file");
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
    let verdict = waf.check_body(&head, bytes)?;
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
    while prefix.len() < limit {
        match timeout(app.config.timeouts.idle(), stream.next()).await {
            Ok(Some(Ok(chunk))) => prefix.extend_from_slice(&chunk),
            Ok(None) => {
                complete = true;
                break;
            }
            // Let the client see the upstream's failure as it happens.
            Ok(Some(Err(_))) | Err(_) => break,
        }
    }
    let prefix = prefix.freeze();
    if let Some(verdict) = waf.check_response(head, request_body, status_code, headers, &prefix) {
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
    let first = futures_util::stream::once(async move { Ok::<_, wafi_http::Error>(prefix) });
    Ok(Body::from_stream(first.chain(stream)))
}

/// WebSocket: forward the upgrade handshake, then splice the two sockets.
#[allow(clippy::too_many_arguments)]
async fn websocket(
    app: Arc<App>,
    site: &Site,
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
    let pick = crate::balance::Pick {
        ip,
        headers: req.headers(),
    };
    let Some(upstream) = route.first_for(&pick) else {
        log.finish(502, None, "upstream_error");
        return status(StatusCode::BAD_GATEWAY, "no upstream");
    };
    let Some(origin) = upstream.origin.as_ref() else {
        log.finish(502, Some(&upstream.base), "websocket_unsupported_upstream");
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
        log.finish(426, Some(&upstream.base), "websocket_upgrade_unavailable");
        return status(
            StatusCode::UPGRADE_REQUIRED,
            "upgrade not supported on this transport",
        );
    };
    let Some(ws_key) = extract_websocket_key(req.headers()).map(str::to_owned) else {
        log.finish(400, Some(&upstream.base), "invalid_websocket_key");
        return status(StatusCode::BAD_REQUEST, "invalid WebSocket upgrade key");
    };
    let expected_accept =
        tokio_tungstenite::tungstenite::handshake::derive_accept_key(ws_key.as_bytes());
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let (target, stripped) = route.upstream_target(&path_and_query);
    let Some(uri) = origin_form(origin, &target, req.uri()) else {
        log.finish(502, Some(&upstream.base), "upstream_error");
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
    if inspect_responses {
        // Ensure a non-101 rejection response is uncompressed for WAF inspection.
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
    }
    if inspect.is_some() {
        // Messages are read as they cross: no compression (permessage-
        // deflate) may be negotiated, or they would cross unreadable.
        headers.remove(header::SEC_WEBSOCKET_EXTENSIONS);
    }
    forwarded_prefix(&mut headers, stripped);
    let (parts, body) = req.into_parts();
    prepare(&app, site, route, ctx, &host, &parts, &mut headers);
    let req = Request::from_parts(parts, body);
    let url = format!("{}{}", upstream.base, target);
    if !add_credentials(&app, site, route, ("GET", &url), &mut headers).await {
        log.finish(503, Some(&upstream.base), "upstream_auth_unavailable");
        return status(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream credentials unavailable",
        );
    }
    let target_str = uri.path_and_query().map_or("/", |p| p.as_str());
    sign_origin(site, &mut headers, "GET", target_str);

    let upgrade_result = match timeout(
        app.config.timeouts.first_byte(),
        crate::upstream_pool::upgrade(connector, origin, target_str, &headers),
    )
    .await
    {
        Ok(Ok(res)) => res,
        Ok(Err(e)) => {
            if e.is_connect() {
                upstream.trip(Duration::from_millis(app.config.circuit.open_ms));
            }
            log.finish(502, Some(&upstream.base), "upstream_error");
            return status(
                StatusCode::BAD_GATEWAY,
                "upstream did not answer the upgrade",
            );
        }
        Err(_) => {
            upstream.trip(Duration::from_millis(app.config.circuit.open_ms));
            log.finish(502, Some(&upstream.base), "upstream_error");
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
            let response_type = resp_headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok());
            let stream_body = crate::upstream_pool::into_axum_body(rejected_body);
            let out_body = match (&waf, &site_inspection) {
                (Some(waf), Some(insp))
                    if inspect_responses && insp.inspects(response_type) =>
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
            log.finish(code.as_u16(), Some(&upstream.base), "completed");
            let mut out = Response::new(out_body);
            *out.status_mut() = code;
            *out.headers_mut() = resp_headers;
            return out;
        }
    };
    let mut valid_accept = false;
    {
        let mut iter = upstream_headers.get_all(header::SEC_WEBSOCKET_ACCEPT).iter();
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
        log.finish(502, Some(&upstream.base), "invalid_upgrade_response");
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
        match client_upgrade.upgraded().await {
            Ok(mut client) => {
                let outcome = match inspect {
                    Some(inspect) => {
                        relay_messages(&app, &ctx, (&uri, &headers), inspect, client, upstream_io)
                            .await
                    }
                    None => {
                        let _ =
                            tokio::io::copy_bidirectional(&mut client, &mut upstream_io).await;
                        "completed"
                    }
                };
                log.finish(101, Some(&base), outcome);
            }
            Err(e) => {
                tracing::warn!(error = %e, "WebSocket upgrade failed");
                log.finish(502, Some(&base), "upgrade_failed");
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
    message: &tokio_tungstenite::tungstenite::Message,
) -> Option<(u16, String, Option<crate::waf::Verdict>)> {
    use tokio_tungstenite::tungstenite::Message;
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
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::protocol::frame::CloseFrame;
    use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
    use tokio_tungstenite::tungstenite::{Error as WsError, Message};

    let (uri, upgrade_headers) = request;
    let limited = WebSocketConfig::default()
        .max_message_size(Some(inspect.rules.max_message_bytes))
        .max_frame_size(Some(inspect.rules.max_message_bytes));
    let mut client = WebSocketStream::from_raw_socket(client, Role::Server, Some(limited)).await;
    let mut upstream = WebSocketStream::from_raw_socket(upstream, Role::Client, None).await;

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
        Message::Close(Some(CloseFrame {
            code: code.into(),
            reason: reason.chars().take(100).collect::<String>().into(),
        }))
    };
    loop {
        tokio::select! {
            incoming = client.next() => {
                let message = match incoming {
                    Some(Ok(message)) => message,
                    Some(Err(WsError::Capacity(_))) => {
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
            outgoing = upstream.next() => match outgoing {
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
}
