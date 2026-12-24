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
use axum::Router;
use bytes::{Buf, Bytes};
use http_body_util::BodyExt;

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
    loop {
        tokio::select! {
            accepted = h3.accept() => match accepted? {
                Some(resolver) => {
                    let (router, active) = (router.clone(), active.clone());
                    active.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    tokio::spawn(async move {
                        let in_flight = InFlight(active);
                        let Ok(Ok((req, stream))) = tokio::time::timeout(header_timeout, resolver.resolve_request()).await else {
                            return;
                        };
                        if let Err(e) = request(router, req, stream, remote).await {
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

async fn request<S>(
    router: Router,
    req: axum::http::Request<()>,
    stream: h3::server::RequestStream<S, Bytes>,
    remote: SocketAddr,
) -> anyhow::Result<()>
where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
    S::RecvStream: Send + 'static,
    S::SendStream: Send + 'static,
{
    use tower::ServiceExt;
    let (mut send, mut recv) = stream.split();
    // A request whose stream ends right after its headers has no body: it
    // must look empty (as over TCP), so the edge guard runs every WAF phase
    // on it rather than leaving the body phase to the handler.
    let body = match recv.recv_data().await? {
        None => axum::body::Body::empty(),
        Some(mut first) => {
            let first = first.copy_to_bytes(first.remaining());
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
            tokio::spawn(async move {
                if tx.send(Ok(first)).await.is_err() {
                    return;
                }
                loop {
                    match recv.recv_data().await {
                        Ok(Some(mut chunk)) => {
                            let bytes = chunk.copy_to_bytes(chunk.remaining());
                            if tx.send(Ok(bytes)).await.is_err() {
                                return;
                            }
                        }
                        Ok(None) => return,
                        Err(e) => {
                            let _ = tx.send(Err(std::io::Error::other(e.to_string()))).await;
                            return;
                        }
                    }
                }
            });
            axum::body::Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
        }
    };
    let (parts, ()) = req.into_parts();
    let mut req = axum::http::Request::from_parts(parts, body);
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(remote));
    let response = match router.oneshot(req).await {
        Ok(response) => response,
        Err(never) => match never {},
    };
    let (mut parts, mut body) = response.into_parts();
    for name in CONNECTION_HEADERS {
        parts.headers.remove(name);
    }
    send.send_response(axum::http::Response::from_parts(parts, ()))
        .await?;
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        match frame.into_data() {
            Ok(data) => send.send_data(data).await?,
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    send.send_trailers(trailers).await?;
                }
            }
        }
    }
    send.finish().await?;
    Ok(())
}
