//! Reverse proxy for `kind = "proxy"` sites (the Caddy `reverse_proxy`
//! replacement): per-site WAF and body limit, `X-Forwarded-*`, round-robin
//! with passive health, streaming in both directions, WebSocket upgrades.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use tokio::time::timeout;

use crate::App;
use crate::reqlog::RequestRecord;
use crate::sites::{ProxyRoute, Site};
use crate::waf::{RequestHead, WafMode};

/// Connection-scoped headers that must not be forwarded (RFC 9110 §7.6.1).
const HOP_BY_HOP: &[&str] = &[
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
    "x-real-ip",
];

fn status(code: StatusCode, text: &'static str) -> Response {
    (
        code,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        text,
    )
        .into_response()
}

/// Request headers for the upstream: hop-by-hop and spoofable forwarding
/// headers removed, `X-Forwarded-*` set from what the gateway observed.
fn upstream_headers(
    app: &App,
    incoming: &HeaderMap,
    client: IpAddr,
    host: &str,
    keep_upgrade: bool,
) -> HeaderMap {
    let connection_listed: Vec<String> = incoming
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .collect();
    let mut out = HeaderMap::with_capacity(incoming.len() + 4);
    for (name, value) in incoming {
        let n = name.as_str();
        let upgrade_header = keep_upgrade && (n == "upgrade" || n == "connection");
        if (!upgrade_header
            && (HOP_BY_HOP.contains(&n) || connection_listed.iter().any(|c| c == n)))
            || FORWARDING.contains(&n)
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    // HTTP/2 clients send :authority instead of Host; upstreams still get
    // the site's name, as HTTP/1.1 clients would send it.
    if !out.contains_key(header::HOST)
        && let Ok(v) = HeaderValue::from_str(host)
    {
        out.insert(header::HOST, v);
    }
    let ip = client.to_string();
    if let Ok(v) = HeaderValue::from_str(&ip) {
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
    if let Ok(v) = HeaderValue::from_str(host) {
        out.insert(HeaderName::from_static("x-forwarded-host"), v);
    }
    out
}

fn response_headers(incoming: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::with_capacity(incoming.len());
    for (name, value) in incoming {
        if !HOP_BY_HOP.contains(&name.as_str()) {
            out.append(name.clone(), value.clone());
        }
    }
    out
}

fn is_websocket(req: &Request) -> bool {
    let has_token = |name: HeaderName, token: &str| {
        req.headers()
            .get_all(name)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|t| t.trim().eq_ignore_ascii_case(token))
    };
    req.method() == axum::http::Method::GET
        && has_token(header::CONNECTION, "upgrade")
        && has_token(header::UPGRADE, "websocket")
}

struct Logged {
    app: Arc<App>,
    record: RequestRecord,
    site: String,
    started: Instant,
}

impl Logged {
    fn finish(mut self, status: u16, upstream: Option<&str>, outcome: &str) {
        self.record.status = status;
        self.record.node = upstream.map(str::to_string);
        self.record.outcome = outcome.to_string();
        self.record.duration_ms = self.started.elapsed().as_millis() as u64;
        self.app
            .metrics
            .site_requests
            .with_label_values(&[self.site.as_str(), &status.to_string()])
            .inc();
        self.app.reqlog.record(self.record);
    }
}

pub async fn handle(
    app: Arc<App>,
    site: Arc<Site>,
    peer: SocketAddr,
    host: String,
    req: Request,
) -> Response {
    let ctx = crate::proxy::context(&app, peer, &req);
    let ip = ctx.ip;
    let path = req.uri().path().to_string();
    let log = Logged {
        app: app.clone(),
        record: RequestRecord {
            ts: fleet_common::util::unix_now(),
            request_id: ctx.request_id.clone(),
            ja4: ctx.ja4.as_deref().map(str::to_string),
            endpoint: format!("{host}{}", path.chars().take(200).collect::<String>()),
            client_ip: ip.to_string(),
            user_agent: req
                .headers()
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.chars().take(200).collect()),
            ..Default::default()
        },
        site: site.name.clone(),
        started: Instant::now(),
    };
    let Some(route) = site.route(&path) else {
        log.finish(404, None, "no_route");
        return status(StatusCode::NOT_FOUND, "not found");
    };
    if is_websocket(&req) {
        return websocket(app, route, ip, host, req, log).await;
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
    let has_body = declared.map_or_else(
        || !axum::body::HttpBody::is_end_stream(req.body()),
        |len| len > 0,
    );
    let waf = app.waf();
    let mode = if ctx.skip_waf {
        WafMode::Off
    } else {
        site.waf_mode(waf.as_ref().map(|w| w.mode))
    };
    let (parts, body) = req.into_parts();
    let mut body = Some(body);

    // Bodies are buffered when the WAF must inspect them (and so can be
    // retried); otherwise they stream straight through, size-limited.
    let mut buffered: Option<Bytes> = (!has_body).then(Bytes::new);
    if has_body && mode != WafMode::Off {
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
        if let Some(waf) = &waf {
            let uri = parts.uri.path_and_query().map_or("/", |p| p.as_str());
            let head = RequestHead {
                method: parts.method.as_str(),
                uri,
                version: crate::proxy::http_version(parts.version),
                headers: &parts.headers,
                authority: parts.uri.authority().map(|a| a.as_str()),
                peer: SocketAddr::new(ip, peer.port()),
            };
            if let Some(verdict) = waf.check_body(&head, &bytes) {
                let (tag, denial) = crate::proxy::waf_verdict(
                    &app,
                    &ctx,
                    mode,
                    &verdict,
                    (parts.method.as_str(), &parts.uri, &parts.headers),
                )
                .await;
                if let Some(denial) = denial {
                    let mut log = log;
                    log.record.waf = Some(tag);
                    log.finish(denial.status, None, "rejected:waf");
                    return crate::proxy::denial_response(&denial, true);
                }
            }
        }
        buffered = Some(bytes);
    }
    let mut streaming = match (&buffered, body.take()) {
        (None, Some(body)) => {
            Some(http_body_util::Limited::new(body, site.max_body_bytes).into_data_stream())
        }
        _ => None,
    };

    let headers = upstream_headers(&app, &parts.headers, ip, &host, false);
    let path_and_query = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let open = Duration::from_millis(app.config.circuit.open_ms);
    let upstreams = route.order();
    let last = upstreams.len() - 1;
    for (i, upstream) in upstreams.iter().enumerate() {
        let body = match (&buffered, streaming.take()) {
            (Some(bytes), _) => reqwest::Body::from(bytes.clone()),
            (None, Some(stream)) => reqwest::Body::wrap_stream(stream),
            (None, None) => break, // a streamed body cannot be replayed
        };
        let request = app
            .proxy_client
            .request(
                parts.method.clone(),
                format!("{}{}", upstream.base, path_and_query),
            )
            .headers(headers.clone())
            .body(body);
        let retryable = buffered.is_some() && i < last;
        match timeout(app.config.timeouts.first_byte(), request.send()).await {
            Ok(Ok(resp)) if matches!(resp.status().as_u16(), 502..=504) && retryable => {
                upstream.trip(open);
                continue;
            }
            Ok(Ok(resp)) => {
                upstream.reset();
                let code = resp.status();
                let headers = response_headers(resp.headers());
                log.finish(code.as_u16(), Some(&upstream.base), "completed");
                let body = Body::from_stream(resp.bytes_stream());
                let mut out = Response::new(body);
                *out.status_mut() = code;
                *out.headers_mut() = headers;
                return out;
            }
            Ok(Err(e)) => {
                upstream.trip(open);
                tracing::warn!(site = %site.name, upstream = %upstream.base, error = %e, "upstream request failed");
                if retryable {
                    continue;
                }
                break;
            }
            Err(_) => {
                upstream.trip(open);
                if retryable {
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

/// WebSocket: forward the upgrade handshake, then splice the two sockets.
async fn websocket(
    app: Arc<App>,
    route: &ProxyRoute,
    ip: IpAddr,
    host: String,
    mut req: Request,
    log: Logged,
) -> Response {
    let Some(upstream) = route.order().into_iter().next() else {
        log.finish(502, None, "upstream_error");
        return status(StatusCode::BAD_GATEWAY, "no upstream");
    };
    let Some(authority) = upstream
        .base
        .strip_prefix("http://")
        .map(|a| a.split('/').next().unwrap_or(a).to_string())
    else {
        log.finish(502, Some(&upstream.base), "websocket_unsupported_upstream");
        return status(
            StatusCode::BAD_GATEWAY,
            "WebSocket upstreams must be http://",
        );
    };
    let connect = timeout(
        app.config.timeouts.connect(),
        tokio::net::TcpStream::connect(&authority),
    )
    .await;
    let stream = match connect {
        Ok(Ok(stream)) => stream,
        _ => {
            upstream.trip(Duration::from_millis(app.config.circuit.open_ms));
            log.finish(502, Some(&upstream.base), "upstream_error");
            return status(StatusCode::BAD_GATEWAY, "upstream unavailable");
        }
    };
    let _ = stream.set_nodelay(true);
    let client_upgrade = hyper::upgrade::on(&mut req);
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    let mut builder = hyper::Request::builder()
        .method(axum::http::Method::GET)
        .uri(path_and_query);
    *builder.headers_mut().unwrap() = upstream_headers(&app, req.headers(), ip, &host, true);
    let upstream_req = builder.body(http_body_util::Empty::<Bytes>::new()).unwrap();

    let Ok((mut sender, connection)) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await
    else {
        log.finish(502, Some(&upstream.base), "upstream_error");
        return status(StatusCode::BAD_GATEWAY, "upstream handshake failed");
    };
    tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    let mut upstream_resp = match timeout(
        app.config.timeouts.first_byte(),
        sender.send_request(upstream_req),
    )
    .await
    {
        Ok(Ok(resp)) => resp,
        _ => {
            log.finish(502, Some(&upstream.base), "upstream_error");
            return status(
                StatusCode::BAD_GATEWAY,
                "upstream did not answer the upgrade",
            );
        }
    };
    let code = upstream_resp.status();
    if code != StatusCode::SWITCHING_PROTOCOLS {
        // The upstream refused the upgrade; relay its answer.
        let headers = response_headers(upstream_resp.headers());
        let body = upstream_resp
            .into_body()
            .collect()
            .await
            .map(|b| b.to_bytes())
            .unwrap_or_default();
        log.finish(code.as_u16(), Some(&upstream.base), "completed");
        let mut out = Response::new(Body::from(body));
        *out.status_mut() = code;
        *out.headers_mut() = headers;
        return out;
    }
    let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
    let mut out = Response::new(Body::empty());
    *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    for (name, value) in upstream_resp.headers() {
        out.headers_mut().append(name.clone(), value.clone());
    }
    let base = upstream.base.clone();
    tokio::spawn(async move {
        match tokio::try_join!(client_upgrade, upstream_upgrade) {
            Ok((client, upstream)) => {
                let mut client = hyper_util::rt::TokioIo::new(client);
                let mut upstream = hyper_util::rt::TokioIo::new(upstream);
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                log.finish(101, Some(&base), "completed");
            }
            Err(e) => {
                tracing::warn!(error = %e, "WebSocket upgrade failed");
                log.finish(502, Some(&base), "upgrade_failed");
            }
        }
    });
    out
}
