//! Layer-4 proxies (`[[tcp]]`): TCP listeners that forward connections to
//! upstreams, for databases, message brokers or any TLS service by name.
//!
//! * TLS: bytes as they come, terminated by the gateway (its certificates),
//!   or passed through untouched and routed by the ClientHello's name.
//! * Protection: bans (as for HTTP; the XDP filter covers every port),
//!   an allow list, connection caps (per client, IPv6 per /64), idle
//!   connections closed.
//! * Upstreams in turn, the next when one refuses; a PROXY protocol v2
//!   header tells them the client; TLS to them if asked.
//! * Stream filters (proxy-wasm plugins) see and may change the data both
//!   ways, hold it back, or close the connection.
//! * Reloads hand the listener over; open connections go on for
//!   `drain_secs`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::config::{TcpProxy, TcpTls, host_port};
use crate::edge::ConnectionLimiter;
use crate::ext::{Gateway, StreamContext, StreamSession};
use crate::security::ipset::{IpSet, client_key};

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

struct Listener {
    gw: Arc<Gateway>,
    proxy: TcpProxy,
    allow: IpSet,
    limiter: Arc<ConnectionLimiter>,
    /// TLS termination (ALPN cleared: no HTTP here).
    tls: Option<tokio_rustls::TlsAcceptor>,
    /// TLS to upstreams with settings (client certificate, private CA).
    upstream_tls: Option<crate::upstream_tls::TlsClients>,
    next: AtomicUsize,
}

/// Serve one `[[tcp]]` listener until `stop` turns true, then let open
/// connections go on for `drain_secs`.
pub async fn serve(
    gw: Arc<Gateway>,
    proxy: TcpProxy,
    listener: std::net::TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let tls = match (proxy.tls, tls) {
        (TcpTls::Terminate, Some(config)) => {
            let mut config = (*config).clone();
            config.alpn_protocols.clear();
            Some(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
        }
        (TcpTls::Terminate, None) => bail!("tcp {}: TLS termination without [tls]", proxy.name),
        _ => None,
    };
    let app = &gw.app;
    let trusted = IpSet::parse(app.config.edge.trusted_proxies.iter().map(String::as_str))?;
    let refused = app
        .metrics
        .tcp_connections
        .with_label_values(&[proxy.name.as_str(), "limit"]);
    let upstream_tls = proxy
        .upstream_tls
        .settings()
        .map(|t| {
            crate::upstream_tls::TlsClients::new(t, Duration::from_millis(proxy.connect_timeout_ms))
        })
        .transpose()
        .with_context(|| format!("tcp {}", proxy.name))?;
    let state = Arc::new(Listener {
        upstream_tls,
        allow: IpSet::parse(proxy.allow.iter().map(String::as_str))?,
        limiter: ConnectionLimiter::new(
            proxy.max_connections,
            proxy.max_connections_per_ip,
            trusted,
            refused,
        ),
        gw: gw.clone(),
        tls,
        next: AtomicUsize::new(0),
        proxy,
    });
    let listener = tokio::net::TcpListener::from_std(listener)?;
    let name = state.proxy.name.clone();
    tracing::info!(tcp = %name, listen = %listener.local_addr()?, "serving TCP");
    let mut connections = tokio::task::JoinSet::new();
    let stopped = crate::edge::until_set(stop);
    tokio::pin!(stopped);
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        tracing::warn!(tcp = %name, error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let state = state.clone();
                connections.spawn(async move {
                    let outcome = connection(&state, tcp, peer).await;
                    let label = match &outcome {
                        Ok(label) => *label,
                        Err(e) => {
                            tracing::debug!(tcp = %state.proxy.name, %peer, error = %format!("{e:#}"), "TCP connection ended");
                            "error"
                        }
                    };
                    state
                        .gw
                        .app
                        .metrics
                        .tcp_connections
                        .with_label_values(&[state.proxy.name.as_str(), label])
                        .inc();
                });
            }
        }
    }
    drop(listener);
    let drain = Duration::from_secs(state.proxy.drain_secs);
    tracing::info!(tcp = %name, open = connections.len(), "TCP listener stopped; draining");
    if tokio::time::timeout(drain, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tracing::warn!(tcp = %name, left = connections.len(), "TCP drain time over; closing connections");
        connections.abort_all();
    }
    Ok(())
}

/// One connection, to its end; returns the outcome for metrics.
async fn connection(
    state: &Arc<Listener>,
    tcp: TcpStream,
    peer: SocketAddr,
) -> anyhow::Result<&'static str> {
    let app = &state.gw.app;
    let proxy = &state.proxy;
    let ip = peer.ip().to_canonical();
    if !app.security.client_ip.is_trusted(ip) && app.security.state.banned(ip).is_some() {
        return Ok("banned");
    }
    if !proxy.allow.is_empty() && !state.allow.contains(ip) {
        return Ok("not_allowed");
    }
    let Some(_guard) = state.limiter.try_acquire(client_key(ip)) else {
        return Ok("limit");
    };
    tcp.set_nodelay(true)?;
    let local = tcp.local_addr()?;
    let handshake = Duration::from_millis(app.config.edge.tls_handshake_timeout_ms);

    // Where it goes: passthrough routes by the name in the ClientHello,
    // read without consuming it.
    let mut server_name = None;
    let upstreams: &[String] = match proxy.tls {
        TcpTls::Passthrough => {
            let hello = tokio::time::timeout(handshake, crate::security::ja4::peek_hello(&tcp))
                .await
                .ok()
                .flatten();
            server_name = hello.as_deref().and_then(crate::security::ja4::server_name);
            match route(proxy, server_name.as_deref()) {
                Some(list) => list,
                None => return Ok("no_route"),
            }
        }
        _ => &proxy.upstreams,
    };
    let client: Box<dyn Io> = match &state.tls {
        Some(acceptor) => {
            let stream = tokio::time::timeout(handshake, acceptor.accept(tcp))
                .await
                .context("TLS handshake timed out")??;
            if proxy.require_client_cert && stream.get_ref().1.peer_certificates().is_none() {
                return Ok("no_client_cert");
            }
            server_name = stream.get_ref().1.server_name().map(str::to_string);
            Box::new(stream)
        }
        None => Box::new(tcp),
    };

    let ctx = StreamContext {
        listener: proxy.name.clone(),
        client: SocketAddr::new(ip, peer.port()),
        local,
        server_name,
    };
    let mut sessions: Vec<Box<dyn StreamSession>> = Vec::new();
    for filter in state.gw.stream_filters(&proxy.name) {
        let mut session = filter
            .begin(&ctx)
            .with_context(|| format!("stream filter {}", filter.name()))?;
        if !session.connect().await? {
            return Ok("refused_by_filter");
        }
        sessions.push(session);
    }

    let Some(upstream) = connect(state, upstreams, ctx.client, local).await else {
        return Ok("upstream_unavailable");
    };
    let active = app
        .metrics
        .tcp_active
        .with_label_values(&[proxy.name.as_str()]);
    active.inc();
    let result = relay(state, client, upstream, &mut sessions).await;
    active.dec();
    result.map(|()| "completed")
}

/// The upstreams for a passthrough connection's name: an exact route, a
/// wildcard one, or the default list.
fn route<'a>(proxy: &'a TcpProxy, name: Option<&str>) -> Option<&'a [String]> {
    if let Some(name) = name {
        if let Some(list) = proxy.routes.get(name) {
            return Some(list);
        }
        if let Some((_, rest)) = name.split_once('.')
            && let Some(list) = proxy.routes.get(&format!("*.{rest}"))
        {
            return Some(list);
        }
    }
    (!proxy.upstreams.is_empty()).then_some(proxy.upstreams.as_slice())
}

/// Connect to the upstreams in turn from the next in rotation.
async fn connect(
    state: &Listener,
    upstreams: &[String],
    client: SocketAddr,
    local: SocketAddr,
) -> Option<Box<dyn Io>> {
    let proxy = &state.proxy;
    let start = state.next.fetch_add(1, Ordering::Relaxed);
    for i in 0..upstreams.len() {
        let spec = &upstreams[(start + i) % upstreams.len()];
        match connect_one(state, spec, client, local).await {
            Ok(stream) => return Some(stream),
            Err(e) => {
                tracing::warn!(tcp = %proxy.name, upstream = %spec, error = %format!("{e:#}"), "upstream unavailable");
            }
        }
    }
    None
}

async fn connect_one(
    state: &Listener,
    spec: &str,
    client: SocketAddr,
    local: SocketAddr,
) -> anyhow::Result<Box<dyn Io>> {
    let proxy = &state.proxy;
    let (host, port) = host_port(spec).ok_or_else(|| anyhow!("not host:port"))?;
    let mut tcp = tokio::time::timeout(
        Duration::from_millis(proxy.connect_timeout_ms),
        TcpStream::connect((host, port)),
    )
    .await
    .context("connecting timed out")??;
    tcp.set_nodelay(true)?;
    if proxy.proxy_protocol {
        tcp.write_all(&proxy_v2(client, local)).await?;
    }
    if !proxy.upstream_tls.enabled() {
        return Ok(Box::new(tcp));
    }
    let name =
        rustls::pki_types::ServerName::try_from(host.to_string()).context("upstream name")?;
    let config = match &state.upstream_tls {
        Some(clients) => clients.current().tcp.clone(),
        None => upstream_tls()?,
    };
    let stream = tokio_rustls::TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .context("TLS to the upstream")?;
    Ok(Box::new(stream))
}

fn upstream_tls() -> anyhow::Result<Arc<rustls::ClientConfig>> {
    static CONFIG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    if let Some(config) = CONFIG.get() {
        return Ok(config.clone());
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())?;
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(CONFIG.get_or_init(|| Arc::new(config)).clone())
}

/// A PROXY protocol v2 header (TCP over IPv4 or IPv6).
pub fn proxy_v2(client: SocketAddr, local: SocketAddr) -> Vec<u8> {
    let mut out = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    out.push(0x21); // version 2, PROXY
    let (client, local) = match (client.ip().to_canonical(), local.ip().to_canonical()) {
        (IpAddr::V4(c), IpAddr::V4(l)) => {
            out.push(0x11);
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&c.octets());
            out.extend_from_slice(&l.octets());
            (client.port(), local.port())
        }
        (c, l) => {
            let v6 = |ip: IpAddr| match ip {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            out.push(0x21);
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&v6(c).octets());
            out.extend_from_slice(&v6(l).octets());
            (client.port(), local.port())
        }
    };
    out.extend_from_slice(&client.to_be_bytes());
    out.extend_from_slice(&local.to_be_bytes());
    out
}

/// Copy both ways through the stream filters until both sides are done, a
/// filter closes the connection, or it is idle too long.
async fn relay(
    state: &Listener,
    client: Box<dyn Io>,
    upstream: Box<dyn Io>,
    sessions: &mut [Box<dyn StreamSession>],
) -> anyhow::Result<()> {
    let metrics = &state.gw.app.metrics;
    let name = state.proxy.name.as_str();
    let (sent_up, sent_down) = (
        metrics.tcp_bytes.with_label_values(&[name, "upstream"]),
        metrics.tcp_bytes.with_label_values(&[name, "downstream"]),
    );
    let idle = Duration::from_secs(state.proxy.idle_timeout_secs);
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let mut from_client = vec![0u8; 16 * 1024];
    let mut from_upstream = vec![0u8; 16 * 1024];
    let (mut client_open, mut upstream_open) = (true, true);
    while client_open || upstream_open {
        tokio::select! {
            read = client_read.read(&mut from_client), if client_open => {
                let n = read?;
                let end = n == 0;
                client_open = !end;
                let mut data = Bytes::copy_from_slice(&from_client[..n]);
                for session in sessions.iter_mut() {
                    let out = session.downstream(data, end).await?;
                    if out.close {
                        return Ok(());
                    }
                    data = out.data;
                }
                if !data.is_empty() {
                    upstream_write.write_all(&data).await?;
                    sent_up.inc_by(data.len() as u64);
                }
                                if end {
                    tracing::debug!(tcp = %name, "client closed its side");
                    let _ = upstream_write.shutdown().await;
                }
            }
            read = upstream_read.read(&mut from_upstream), if upstream_open => {
                let n = read?;
                let end = n == 0;
                upstream_open = !end;
                let mut data = Bytes::copy_from_slice(&from_upstream[..n]);
                for session in sessions.iter_mut().rev() {
                    let out = session.upstream(data, end).await?;
                    if out.close {
                        return Ok(());
                    }
                    data = out.data;
                }
                if !data.is_empty() {
                    client_write.write_all(&data).await?;
                    sent_down.inc_by(data.len() as u64);
                }
                                if end {
                    tracing::debug!(tcp = %name, "upstream closed its side");
                    let _ = client_write.shutdown().await;
                }
            }
            _ = tokio::time::sleep(idle) => {
                tracing::debug!(tcp = %name, "idle connection closed");
                return Ok(());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_protocol_headers() {
        let v4 = proxy_v2(
            "192.0.2.1:5000".parse().unwrap(),
            "198.51.100.2:5432".parse().unwrap(),
        );
        assert_eq!(&v4[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(v4[12..16], [0x21, 0x11, 0, 12]);
        assert_eq!(v4[16..20], [192, 0, 2, 1]);
        assert_eq!(v4[24..26], 5000u16.to_be_bytes());
        assert_eq!(v4.len(), 28);
        let v6 = proxy_v2(
            "[2001:db8::1]:1".parse().unwrap(),
            "[2001:db8::2]:2".parse().unwrap(),
        );
        assert_eq!(v6[13], 0x21);
        assert_eq!(v6.len(), 16 + 36);
    }

    #[test]
    fn passthrough_routes() {
        let proxy: TcpProxy = toml::from_str(
            "name = \"t\"\nlisten = \"127.0.0.1:1\"\ntls = \"passthrough\"\nupstreams = [\"d:1\"]\n[routes]\n\"a.example.com\" = [\"a:1\"]\n\"*.b.example.com\" = [\"b:1\"]\n",
        )
        .unwrap();
        assert_eq!(route(&proxy, Some("a.example.com")).unwrap(), ["a:1"]);
        assert_eq!(route(&proxy, Some("x.b.example.com")).unwrap(), ["b:1"]);
        assert_eq!(route(&proxy, Some("x.y.b.example.com")).unwrap(), ["d:1"]);
        assert_eq!(route(&proxy, None).unwrap(), ["d:1"]);
    }
}
