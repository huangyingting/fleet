//! HTTP/3 over QUIC (UDP), next to HTTP/1 and HTTP/2 on TCP. Requests go
//! through the same router, so the edge guard, WAF, security policy, sites
//! and LLM API apply unchanged. At the connection level:
//!
//! * banned sources are refused before any handshake;
//! * connections are capped globally and per client (IPv6 per /64);
//! * under load, new clients must prove their address first (a stateless
//!   Retry), so spoofed sources cannot use the server to amplify traffic;
//! * no 0-RTT (replayable requests), idle and header timeouts, stream and
//!   header-size limits as in `[edge]`.
//!
//! QUIC connections live in one process: on a reload the old process closes
//! its HTTP/3 connections and clients reconnect to the new one (TCP
//! connections, by contrast, drain without interruption).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use bytes::{Buf, Bytes};
use http_body_util::BodyExt;
use wafi_http::router::Router;

use crate::App;
use crate::edge::ConnectionLimiter;

/// Serve HTTP/3 on `socket` until `stop` turns true.
pub async fn serve(
    app: Arc<App>,
    router: Router,
    socket: std::net::UdpSocket,
    tls: Arc<rustls::ServerConfig>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let edge = app.config.edge.clone();
    let mut crypto = (*tls).clone();
    crypto.alpn_protocols = vec![b"h3".to_vec()];
    crypto.max_early_data_size = 0;
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(crypto).context("TLS for QUIC")?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(quic));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(edge.http2_max_concurrent_streams.into())
        // HTTP/3 needs three (control, QPACK encoder and decoder).
        .max_concurrent_uni_streams(3u32.into())
        .max_idle_timeout(Some(
            Duration::from_millis(edge.idle_timeout_ms).try_into()?,
        ));
    server.transport_config(Arc::new(transport));
    server.max_incoming(edge.max_connections);
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let limiter = ConnectionLimiter::new(
        edge.max_connections,
        edge.max_connections_per_ip,
        crate::security::ipset::IpSet::parse(edge.trusted_proxies.iter().map(String::as_str))?,
        app.metrics.connections_rejected.clone(),
    );
    let banned = app
        .metrics
        .connections_closed
        .with_label_values(&["banned"]);
    tracing::info!(listen = %endpoint.local_addr()?, "serving HTTP/3");
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let mut connections = tokio::task::JoinSet::new();
    let stopped = crate::edge::until_set(stop);
    tokio::pin!(stopped);
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let remote = incoming.remote_address();
                let ip = remote.ip().to_canonical();
                let trusted = app.security.client_ip.is_trusted(ip);
                if !trusted && app.security.state.banned(ip).is_some() {
                    banned.inc();
                    incoming.refuse();
                    continue;
                }
                // Under load, make new clients prove their address.
                if !incoming.remote_address_validated() && limiter.load() >= 0.5 {
                    let _ = incoming.retry();
                    continue;
                }
                let Some(guard) = limiter.try_acquire(crate::security::ipset::client_key(ip)) else {
                    incoming.refuse();
                    continue;
                };
                let (app, router, drain, limiter) = (app.clone(), router.clone(), drain_rx.clone(), limiter.clone());
                connections.spawn(async move {
                    let _guard = guard;
                    if let Err(e) = connection(app, router, incoming, remote, drain, limiter).await {
                        tracing::debug!(%remote, error = %format!("{e:#}"), "HTTP/3 connection ended");
                    }
                });
            }
        }
    }
    // Ask clients to go away (GOAWAY), give requests time, then close.
    let _ = drain_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    endpoint.close(0u32.into(), b"server going away");
    connections.abort_all();
    Ok(())
}

async fn connection(
    app: Arc<App>,
    router: Router,
    incoming: quinn::Incoming,
    remote: SocketAddr,
    drain: tokio::sync::watch::Receiver<bool>,
    limiter: Arc<ConnectionLimiter>,
) -> anyhow::Result<()> {
    let edge = &app.config.edge;
    let conn = tokio::time::timeout(
        Duration::from_millis(edge.tls_handshake_timeout_ms),
        incoming.accept()?,
    )
    .await
    .context("QUIC handshake timed out")??;
    let quic = conn.clone();
    let mut h3 = h3::server::builder()
        .max_field_section_size(edge.max_header_bytes as u64)
        .build::<_, Bytes>(h3_quinn::Connection::new(conn))
        .await?;
    let header_timeout = Duration::from_millis(edge.header_read_timeout_ms);
    let draining = crate::edge::until_set(drain);
    tokio::pin!(draining);
    let mut goaway = false;
    // Requests in flight, and when the last one ended: QUIC's own idle
    // timer is reset by any packet (PINGs too), so a client could hold an
    // idle connection forever, as with HTTP/2.
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut idle_since = tokio::time::Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let idle_ms = edge.idle_timeout_ms;
    let body_read_ms = edge.body_read_timeout_ms;
    let send_ms = edge.send_timeout_ms;
    loop {
        tokio::select! {
            accepted = h3.accept() => match accepted? {
                Some(resolver) => {
                    let (router, active) = (router.clone(), active.clone());
                    let read_idle = Duration::from_millis(if limiter.load() >= 0.8 {
                        idle_ms.clamp(1_000, 5_000)
                    } else {
                        idle_ms.max(1_000)
                    });
                    let timeouts = H3StreamTimeouts {
                        read_idle,
                        body_total: Duration::from_millis(body_read_ms.max(1_000)),
                        send: Duration::from_millis(send_ms.max(1_000)),
                    };
                    active.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    tokio::spawn(async move {
                        let in_flight = InFlight(active);
                        let Ok(Ok((req, stream))) = tokio::time::timeout(header_timeout, resolver.resolve_request()).await else {
                            return;
                        };
                        if let Err(e) = request(router, req, stream, remote, timeouts).await {
                            tracing::debug!(%remote, error = %format!("{e:#}"), "HTTP/3 request failed");
                        }
                        drop(in_flight);
                    });
                }
                None => return Ok(()),
            },
            _ = &mut draining, if !goaway => {
                goaway = true;
                h3.shutdown(0).await?;
            }
            _ = tick.tick() => {
                if active.load(std::sync::atomic::Ordering::Acquire) > 0 {
                    idle_since = tokio::time::Instant::now();
                    continue;
                }
                // As on TCP: 5 s when the listener is nearly full.
                let limit = if limiter.load() >= 0.8 { idle_ms.min(5_000) } else { idle_ms };
                if idle_since.elapsed() > Duration::from_millis(limit) {
                    quic.close(0u32.into(), b"idle");
                    return Ok(());
                }
            }
        }
    }
}

/// Counts a request as in flight until dropped.
struct InFlight(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Headers HTTP/3 forbids (connection-specific).
const CONNECTION_HEADERS: [&str; 5] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// Validate incoming HTTP/3 request headers per RFC 9114 §4.2 and §4.3.1:
/// rejects forbidden connection headers, non-`trailers` `TE`, `:authority` vs
/// `Host` mismatches, and malformed or conflicting `Content-Length` headers.
/// Returns the validated `Content-Length` if present.
fn validate_h3_request_headers(req: &http::Request<()>) -> Result<Option<u64>, &'static str> {
    let headers = req.headers();
    // Field values follow RFC 9110 §5.5 in HTTP/3 too: no spaces or tabs
    // around them (HTTP/2 refuses those, and HTTP/1.1 trims them). Refused
    // here, a value like "\tapplication/json" reaches no check that reads
    // it untrimmed.
    if headers
        .values()
        .any(|v| !wafi_http::h2::is_valid_header_value(v.as_bytes()))
    {
        return Err("invalid HTTP/3 header value");
    }
    for name in CONNECTION_HEADERS {
        if headers.contains_key(name) {
            return Err("forbidden HTTP/3 connection header");
        }
    }
    for te in headers.get_all(http::header::TE) {
        if !te
            .to_str()
            .is_ok_and(|v| v.trim().eq_ignore_ascii_case("trailers"))
        {
            return Err("invalid HTTP/3 TE header");
        }
    }
    if let Some(auth) = req.uri().authority() {
        for host in headers.get_all(http::header::HOST) {
            if !host
                .as_bytes()
                .eq_ignore_ascii_case(auth.as_str().as_bytes())
            {
                return Err("conflicting authority and Host header");
            }
        }
    }
    let mut content_length: Option<u64> = None;
    for cl in headers.get_all(http::header::CONTENT_LENGTH) {
        let bytes = cl.as_bytes();
        if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
            return Err("invalid Content-Length");
        }
        let parsed = std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or("invalid Content-Length")?;
        if let Some(prev) = content_length
            && prev != parsed
        {
            return Err("conflicting Content-Length headers");
        }
        content_length = Some(parsed);
    }
    Ok(content_length)
}

#[derive(Clone, Copy)]
struct H3StreamTimeouts {
    read_idle: Duration,
    body_total: Duration,
    send: Duration,
}

async fn send_h3_error<S>(
    send: &mut h3::server::RequestStream<S, Bytes>,
    status: http::StatusCode,
    msg: &'static str,
    send_timeout: Duration,
) -> anyhow::Result<()>
where
    S: h3::quic::SendStream<Bytes>,
{
    let resp = http::Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(http::header::CONTENT_LENGTH, msg.len().to_string())
        .body(())?;
    tokio::time::timeout(send_timeout, send.send_response(resp))
        .await
        .map_err(|_| anyhow::anyhow!("HTTP/3 error response write timed out"))??;
    tokio::time::timeout(
        send_timeout,
        send.send_data(Bytes::from_static(msg.as_bytes())),
    )
    .await
    .map_err(|_| anyhow::anyhow!("HTTP/3 error body write timed out"))??;
    tokio::time::timeout(send_timeout, send.finish())
        .await
        .map_err(|_| anyhow::anyhow!("HTTP/3 error finish timed out"))??;
    Ok(())
}

async fn request<S>(
    router: Router,
    req: http::Request<()>,
    stream: h3::server::RequestStream<S, Bytes>,
    remote: SocketAddr,
    timeouts: H3StreamTimeouts,
) -> anyhow::Result<()>
where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
    S::RecvStream: Send + 'static,
    S::SendStream: Send + 'static,
{
    let (mut send, mut recv) = stream.split();
    let declared_cl = match validate_h3_request_headers(&req) {
        Ok(cl) => cl,
        Err(msg) => {
            return send_h3_error(&mut send, http::StatusCode::BAD_REQUEST, msg, timeouts.send)
                .await;
        }
    };
    let body_deadline = tokio::time::Instant::now() + timeouts.body_total;
    let first_wait = timeouts.read_idle.min(timeouts.body_total);
    // A request whose stream ends right after its headers has no body: it
    // must look empty (as over TCP), so the edge guard runs every WAF phase
    // on it rather than leaving the body phase to the handler.
    let first_frame = match tokio::time::timeout(first_wait, recv.recv_data()).await {
        Ok(res) => res?,
        Err(_) => {
            let _ = send_h3_error(
                &mut send,
                http::StatusCode::REQUEST_TIMEOUT,
                "request body timed out",
                timeouts.send,
            )
            .await;
            return Err(anyhow::anyhow!("HTTP/3 request body read timed out"));
        }
    };
    let body = match first_frame {
        None => {
            if let Some(expected) = declared_cl
                && expected > 0
            {
                return send_h3_error(
                    &mut send,
                    http::StatusCode::BAD_REQUEST,
                    "request body shorter than Content-Length",
                    timeouts.send,
                )
                .await;
            }
            wafi_http::Body::empty()
        }
        Some(mut first) => {
            let first = first.copy_to_bytes(first.remaining());
            let mut received = first.len() as u64;
            if let Some(expected) = declared_cl
                && received > expected
            {
                return send_h3_error(
                    &mut send,
                    http::StatusCode::BAD_REQUEST,
                    "request body exceeds Content-Length",
                    timeouts.send,
                )
                .await;
            }
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            let read_idle = timeouts.read_idle;
            tokio::spawn(async move {
                if !first.is_empty() && tx.send(Ok(first)).await.is_err() {
                    return;
                }
                loop {
                    let rem = body_deadline.saturating_duration_since(tokio::time::Instant::now());
                    if rem.is_zero() {
                        let _ = tx
                            .send(Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "request body timed out",
                            )))
                            .await;
                        return;
                    }
                    let wait = read_idle.min(rem);
                    match tokio::time::timeout(wait, recv.recv_data()).await {
                        Ok(Ok(Some(mut chunk))) => {
                            let bytes = chunk.copy_to_bytes(chunk.remaining());
                            received = received.saturating_add(bytes.len() as u64);
                            if let Some(expected) = declared_cl
                                && received > expected
                            {
                                let _ = tx
                                    .send(Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        "request body exceeds Content-Length",
                                    )))
                                    .await;
                                return;
                            }
                            if !bytes.is_empty() && tx.send(Ok(bytes)).await.is_err() {
                                return;
                            }
                        }
                        Ok(Ok(None)) => {
                            if let Some(expected) = declared_cl
                                && received != expected
                            {
                                let _ = tx
                                    .send(Err(std::io::Error::new(
                                        std::io::ErrorKind::UnexpectedEof,
                                        "request body shorter than Content-Length",
                                    )))
                                    .await;
                            }
                            return;
                        }
                        Ok(Err(e)) => {
                            let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                            return;
                        }
                        Err(_) => {
                            let _ = tx
                                .send(Err(std::io::Error::new(
                                    std::io::ErrorKind::TimedOut,
                                    "request body read idle timeout",
                                )))
                                .await;
                            return;
                        }
                    }
                }
            });
            wafi_http::Body::from_channel(rx)
        }
    };
    let is_head = req.method() == http::Method::HEAD;
    let (parts, ()) = req.into_parts();
    let mut req = http::Request::from_parts(parts, body);
    req.extensions_mut()
        .insert(wafi_http::router::ConnectInfo(remote));
    let response = router.oneshot(req).await;
    let (mut parts, mut body) = response.into_parts();
    for name in CONNECTION_HEADERS {
        parts.headers.remove(name);
    }
    tokio::time::timeout(
        timeouts.send,
        send.send_response(http::Response::from_parts(parts, ())),
    )
    .await
    .map_err(|_| anyhow::anyhow!("HTTP/3 response headers write timed out"))??;
    if !is_head {
        while let Some(frame) = body.frame().await {
            let frame = frame?;
            match frame.into_data() {
                Ok(data) => {
                    tokio::time::timeout(timeouts.send, send.send_data(data))
                        .await
                        .map_err(|_| anyhow::anyhow!("HTTP/3 response body write timed out"))??;
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        let mut filtered = http::HeaderMap::with_capacity(trailers.len());
                        for (name, val) in trailers {
                            let Some(name) = name else { continue };
                            let nb = name.as_str().as_bytes();
                            if CONNECTION_HEADERS.contains(&name.as_str())
                                || wafi_http::headers::is_forbidden_trailer(nb)
                            {
                                continue;
                            }
                            filtered.append(name, val);
                        }
                        if !filtered.is_empty() {
                            tokio::time::timeout(timeouts.send, send.send_trailers(filtered))
                                .await
                                .map_err(|_| {
                                    anyhow::anyhow!("HTTP/3 response trailers write timed out")
                                })??;
                        }
                    }
                }
            }
        }
    }
    tokio::time::timeout(timeouts.send, send.finish())
        .await
        .map_err(|_| anyhow::anyhow!("HTTP/3 response finish timed out"))??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_h3_request_headers;

    fn request(name: &str, value: &str) -> http::Request<()> {
        http::Request::builder()
            .uri("https://example.com/")
            .header(name, value)
            .body(())
            .unwrap()
    }

    #[test]
    fn header_values_with_surrounding_blanks_are_refused() {
        for value in [
            "\tapplication/json",
            " application/json",
            "application/json ",
            "a\t",
        ] {
            assert_eq!(
                validate_h3_request_headers(&request("content-type", value)),
                Err("invalid HTTP/3 header value"),
                "{value:?}"
            );
        }
        assert_eq!(
            validate_h3_request_headers(&request("content-type", "application/json")),
            Ok(None)
        );
        assert_eq!(
            validate_h3_request_headers(&request("x-test", "a \t b")),
            Ok(None)
        );
    }
}
