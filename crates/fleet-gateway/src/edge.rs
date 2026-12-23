//! Public listener: TLS termination (ACME or PEM files) and connection-level
//! protections — global and per-IP connection caps, TLS handshake and header
//! read timeouts, HTTP/2 stream limits, and closing connections that only
//! hold a slot: idle ones (no request in flight; sooner when the listener is
//! nearly full), ones whose client stopped taking a response, and silent
//! WebSockets.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Context as _;
use axum::Router;
use axum::response::IntoResponse;
use axum_server::accept::{Accept, DefaultAcceptor};
use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use dashmap::DashMap;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::App;
use crate::config::{Edge, Tls};

pub struct ConnectionLimiter {
    max_total: usize,
    max_per_ip: usize,
    total: AtomicUsize,
    per_ip: DashMap<IpAddr, usize>,
    /// Trusted proxies carry many clients' connections: no per-IP cap.
    exempt: crate::security::ipset::IpSet,
    rejected: prometheus::IntCounter,
}

impl ConnectionLimiter {
    pub fn new(
        max_total: usize,
        max_per_ip: usize,
        exempt: crate::security::ipset::IpSet,
        rejected: prometheus::IntCounter,
    ) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_ip,
            total: AtomicUsize::new(0),
            per_ip: DashMap::new(),
            exempt,
            rejected,
        })
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnectionGuard> {
        if self.total.fetch_add(1, Ordering::AcqRel) >= self.max_total {
            self.total.fetch_sub(1, Ordering::AcqRel);
            self.rejected.inc();
            return None;
        }
        if self.exempt.contains(ip) {
            return Some(ConnectionGuard {
                limiter: self.clone(),
                ip: None,
            });
        }
        let mut count = self.per_ip.entry(ip).or_insert(0);
        if *count >= self.max_per_ip {
            drop(count);
            self.total.fetch_sub(1, Ordering::AcqRel);
            self.rejected.inc();
            return None;
        }
        *count += 1;
        Some(ConnectionGuard {
            limiter: self.clone(),
            ip: Some(ip),
        })
    }
}

pub struct ConnectionGuard {
    limiter: Arc<ConnectionLimiter>,
    /// None for exempt (trusted proxy) connections.
    ip: Option<IpAddr>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.limiter.total.fetch_sub(1, Ordering::AcqRel);
        if let Some(ip) = &self.ip {
            self.limiter.per_ip.remove_if_mut(ip, |_, count| {
                *count -= 1;
                *count == 0
            });
        }
    }
}

/// A connection stream that releases its limiter slot (and forgets its
/// TLS fingerprint) when closed.
pub struct GuardedStream<S> {
    inner: S,
    _guard: ConnectionGuard,
    _ja4: Option<crate::security::ja4::Ja4Guard>,
    activity: Registration,
}

impl<S: AsyncRead + Unpin> AsyncRead for GuardedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let activity = self.activity.activity.clone();
        // A connection closed by the watcher reads as ended: HTTP/1 and
        // HTTP/2 shut down, a spliced WebSocket stops.
        if activity.closed.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        activity.waker.register(cx.waker());
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            activity.last_io.store(now_ms(), Ordering::Relaxed);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GuardedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let activity = self.activity.activity.clone();
        if activity.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        activity.waker.register(cx.waker());
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            activity.last_io.store(now_ms(), Ordering::Relaxed);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let activity = self.activity.activity.clone();
        if activity.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        activity.waker.register(cx.waker());
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            activity.last_io.store(now_ms(), Ordering::Relaxed);
        }
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Milliseconds on a monotonic clock.
fn now_ms() -> u64 {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
        + 1
}

/// What one connection is doing, for the watcher.
pub struct Activity {
    /// Requests whose responses have not finished.
    active: AtomicUsize,
    /// When the last request finished (or the connection opened).
    idle_since: AtomicU64,
    /// Last byte read or written.
    last_io: AtomicU64,
    /// Upgraded to a WebSocket: judged by traffic, not by requests.
    upgraded: AtomicBool,
    /// Per response: when it last handed data over without being asked for
    /// more (0: not waiting on the client).
    streams: Mutex<Vec<Weak<AtomicU64>>>,
    closed: AtomicBool,
    waker: futures_util::task::AtomicWaker,
}

impl Activity {
    fn new() -> Self {
        let now = now_ms();
        Self {
            active: AtomicUsize::new(0),
            idle_since: AtomicU64::new(now),
            last_io: AtomicU64::new(now),
            upgraded: AtomicBool::new(false),
            streams: Mutex::new(Vec::new()),
            closed: AtomicBool::new(false),
            waker: futures_util::task::AtomicWaker::new(),
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.waker.wake();
    }
}

/// Every open connection's activity, by peer address (set at accept time,
/// read by the request middleware).
#[derive(Clone, Default)]
pub struct Connections(Arc<DashMap<SocketAddr, Arc<Activity>>>);

impl Connections {
    fn register(&self, peer: SocketAddr) -> Registration {
        let activity = Arc::new(Activity::new());
        self.0.insert(peer, activity.clone());
        Registration {
            connections: self.clone(),
            peer,
            activity,
        }
    }

    pub fn get(&self, peer: &SocketAddr) -> Option<Arc<Activity>> {
        self.0.get(peer).map(|a| a.clone())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Close the connections that only hold a slot; returns how many, by
    /// reason.
    fn sweep(&self, limits: &Sweep, load: f64) -> [usize; 3] {
        let now = now_ms();
        // Nearly full: idle connections go first, so new clients get in.
        let idle_limit = if load >= 0.8 {
            limits.idle_ms.min(PRESSURE_IDLE_MS)
        } else {
            limits.idle_ms
        };
        let mut closed = [0; 3];
        for entry in self.0.iter() {
            let a = entry.value();
            if a.closed.load(Ordering::Acquire) {
                continue;
            }
            let reason = if a.upgraded.load(Ordering::Acquire) {
                (now.saturating_sub(a.last_io.load(Ordering::Relaxed)) > limits.websocket_idle_ms)
                    .then_some(2)
            } else if a.active.load(Ordering::Acquire) == 0 {
                (now.saturating_sub(a.idle_since.load(Ordering::Relaxed)) > idle_limit).then_some(0)
            } else {
                let mut streams = a.streams.lock().unwrap();
                streams.retain(|s| s.strong_count() > 0);
                streams
                    .iter()
                    .filter_map(Weak::upgrade)
                    .map(|s| s.load(Ordering::Relaxed))
                    .any(|since| since != 0 && now.saturating_sub(since) > limits.send_ms)
                    .then_some(1)
            };
            if let Some(reason) = reason {
                a.close();
                closed[reason] += 1;
            }
        }
        closed
    }
}

/// Idle limit while the listener is at 80% of its connection cap or more.
const PRESSURE_IDLE_MS: u64 = 5_000;

struct Sweep {
    idle_ms: u64,
    send_ms: u64,
    websocket_idle_ms: u64,
}

/// Removes a connection from [`Connections`] when it closes.
struct Registration {
    connections: Connections,
    peer: SocketAddr,
    activity: Arc<Activity>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.connections
            .0
            .remove_if(&self.peer, |_, a| Arc::ptr_eq(a, &self.activity));
    }
}

/// Request middleware: counts the connection's requests in flight until
/// their responses finish, and notes responses waiting on the client.
pub async fn track_requests(
    axum::extract::State(app): axum::extract::State<Arc<App>>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<SocketAddr>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let Some(activity) = app.connections.get(&peer) else {
        return next.run(req).await;
    };
    activity.active.fetch_add(1, Ordering::AcqRel);
    let mut tracked = Tracked {
        inner: axum::body::Body::empty(),
        activity: activity.clone(),
        handed: Arc::new(AtomicU64::new(0)),
    };
    let response = next.run(req).await;
    if response.status() == axum::http::StatusCode::SWITCHING_PROTOCOLS {
        activity.upgraded.store(true, Ordering::Release);
    }
    activity
        .streams
        .lock()
        .unwrap()
        .push(Arc::downgrade(&tracked.handed));
    let (parts, body) = response.into_parts();
    tracked.inner = body;
    axum::response::Response::from_parts(parts, axum::body::Body::new(tracked))
}

/// A response body that reports to its connection's [`Activity`].
struct Tracked {
    inner: axum::body::Body,
    activity: Arc<Activity>,
    /// When data was last handed over without the next frame being asked
    /// for (0: not waiting on the client).
    handed: Arc<AtomicU64>,
}

impl hyper::body::Body for Tracked {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let result = Pin::new(&mut self.inner).poll_frame(cx);
        let waiting = matches!(&result, Poll::Ready(Some(Ok(_))));
        self.handed
            .store(if waiting { now_ms() } else { 0 }, Ordering::Relaxed);
        result
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        if self.activity.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.activity.idle_since.store(now_ms(), Ordering::Relaxed);
        }
    }
}

/// Admission control and handshake timeout around an inner (TLS) acceptor.
#[derive(Clone)]
pub struct EdgeAcceptor<A> {
    inner: A,
    limiter: Arc<ConnectionLimiter>,
    handshake_timeout: Duration,
    /// TLS listeners record each connection's JA4 fingerprint here.
    ja4: Option<crate::security::ja4::Ja4Registry>,
    connections: Connections,
    /// Peers refused before the TLS handshake (banned addresses).
    refuse: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>,
}

impl<A, S> Accept<TcpStream, S> for EdgeAcceptor<A>
where
    A: Accept<TcpStream, S> + Clone + Send + Sync + 'static,
    A::Future: Send + 'static,
    A::Stream: AsyncRead + AsyncWrite + Unpin,
    S: Send + 'static,
{
    type Stream = GuardedStream<A::Stream>;
    type Service = A::Service;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let limiter = self.limiter.clone();
        let inner = self.inner.clone();
        let handshake_timeout = self.handshake_timeout;
        let ja4 = self.ja4.clone();
        let connections = self.connections.clone();
        let refuse = self.refuse.clone();
        Box::pin(async move {
            let peer = stream.peer_addr()?;
            // A banned client gets nothing, not even a TLS handshake (an
            // ECDSA signature per connection is what a handshake flood
            // costs the gateway).
            if refuse(peer.ip().to_canonical()) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "banned"));
            }
            let guard = limiter
                .try_acquire(crate::security::ipset::client_key(peer.ip()))
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::ConnectionRefused, "connection limit reached")
                })?;
            stream.set_nodelay(true)?;
            let handshake = async {
                // Fingerprint the ClientHello before the TLS library reads it.
                let fingerprint = match &ja4 {
                    Some(registry) => crate::security::ja4::peek(&stream)
                        .await
                        .map(|fp| registry.insert(peer, fp)),
                    None => None,
                };
                let (stream, service) = inner.accept(stream, service).await?;
                Ok::<_, io::Error>((stream, service, fingerprint))
            };
            let (stream, service, fingerprint) = tokio::time::timeout(handshake_timeout, handshake)
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out")
                })??;
            Ok((
                GuardedStream {
                    inner: stream,
                    _guard: guard,
                    _ja4: fingerprint,
                    activity: connections.register(peer),
                },
                service,
            ))
        })
    }
}

fn harden(builder: &mut Builder<TokioExecutor>, edge: &Edge) {
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_millis(edge.header_read_timeout_ms))
        .max_buf_size(edge.max_header_bytes.max(8192));
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(edge.http2_max_concurrent_streams)
        .max_header_list_size(edge.max_header_bytes as u32)
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(20));
}

fn rustls_config(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    // Safe defaults: TLS 1.2 and 1.3 with AEAD suites only.
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    // `acme-tls/1` is only ever negotiated by ACME validation servers
    // (TLS-ALPN-01); ordinary clients offer h2/http1.1.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"acme-tls/1".to_vec()];
    Ok(Arc::new(config))
}

/// Picks the certificate resolver by SNI, like Caddy: one certificate per
/// site. Unknown or missing SNI falls back to the first site.
struct SniResolver {
    by_name: std::collections::HashMap<String, Arc<dyn rustls::server::ResolvesServerCert>>,
    default: Arc<dyn rustls::server::ResolvesServerCert>,
}

impl std::fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniResolver")
            .field("names", &self.by_name.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl rustls::server::ResolvesServerCert for SniResolver {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let resolver = hello
            .server_name()
            .and_then(|name| self.by_name.get(&name.to_ascii_lowercase()))
            .unwrap_or(&self.default)
            .clone();
        resolver.resolve(hello)
    }
}

/// Certificate groups: one per site with hostnames, plus `[tls] domains`.
pub fn acme_domain_groups(config: &crate::config::Config, extra: &[String]) -> Vec<Vec<String>> {
    let mut groups: Vec<Vec<String>> = config
        .sites
        .iter()
        .filter(|s| !s.hosts.is_empty())
        .map(|s| s.hosts.clone())
        .collect();
    let extra: Vec<String> = extra
        .iter()
        .map(|d| d.to_ascii_lowercase())
        .filter(|d| !groups.iter().flatten().any(|g| g == d))
        .collect();
    if !extra.is_empty() {
        groups.push(extra);
    }
    groups
}

fn acme_client_config(ca_file: &std::path::Path) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca_file)
        .with_context(|| format!("reading {}", ca_file.display()))?
    {
        roots.add(cert?)?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

/// Start ACME for every certificate group; returns the SNI resolver.
fn start_acme(app: &App, tls: &Tls) -> anyhow::Result<Arc<dyn rustls::server::ResolvesServerCert>> {
    use futures_util::StreamExt;
    let Tls::Acme {
        domains,
        contact,
        cache_dir,
        production,
        directory_url,
        directory_ca_file,
    } = tls
    else {
        unreachable!("called for ACME only");
    };
    let groups = acme_domain_groups(&app.config, domains);
    anyhow::ensure!(
        !groups.is_empty(),
        "ACME needs [tls] domains or sites with hosts"
    );
    let client_config = directory_ca_file
        .as_deref()
        .map(acme_client_config)
        .transpose()?;
    let mut by_name = std::collections::HashMap::new();
    let mut default = None;
    for group in groups {
        let mut acme = rustls_acme::AcmeConfig::new(group.clone())
            .contact(contact.iter().map(|c| format!("mailto:{c}")))
            .cache(rustls_acme::caches::DirCache::new(cache_dir.clone()));
        acme = match directory_url {
            Some(url) => acme.directory(url),
            None => acme.directory_lets_encrypt(*production),
        };
        if let Some(client) = &client_config {
            acme = acme.client_tls_config(client.clone());
        }
        let mut state = acme.state();
        let resolver: Arc<dyn rustls::server::ResolvesServerCert> = state.resolver();
        for name in &group {
            by_name.insert(name.clone(), resolver.clone());
        }
        default.get_or_insert_with(|| resolver.clone());
        let label = group.join(",");
        tokio::spawn(async move {
            // Drives issuance and renewal for the life of the process.
            while let Some(event) = state.next().await {
                match event {
                    Ok(ok) => tracing::info!(domains = %label, event = ?ok, "ACME"),
                    Err(err) => {
                        tracing::error!(domains = %label, error = ?err, "ACME certificate error")
                    }
                }
            }
        });
        tracing::info!(domains = %group.join(","), "certificate automation enabled");
    }
    Ok(Arc::new(SniResolver {
        by_name,
        default: default.expect("at least one group"),
    }))
}

/// Plain-HTTP listener that redirects every request to HTTPS.
pub async fn serve_redirect(listen: SocketAddr, https_port: u16) -> anyhow::Result<()> {
    use axum::http::{StatusCode, header};
    let redirect = move |req: axum::extract::Request| async move {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(|h| h.rsplit_once(':').map_or(h, |(name, _)| name).to_string());
        let Some(host) = host.filter(|h| {
            !h.is_empty()
                && h.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        }) else {
            return (StatusCode::BAD_REQUEST, "missing or invalid Host").into_response();
        };
        let port = if https_port == 443 {
            String::new()
        } else {
            format!(":{https_port}")
        };
        let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
        (
            StatusCode::PERMANENT_REDIRECT,
            [(header::LOCATION, format!("https://{host}{port}{path}"))],
        )
            .into_response()
    };
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(%listen, "redirecting HTTP to HTTPS");
    axum::serve(listener, axum::Router::new().fallback(redirect)).await?;
    Ok(())
}

/// Serves one certificate for every connection.
#[derive(Debug)]
struct FixedCert(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for FixedCert {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn file_resolver(
    cert_file: &std::path::Path,
    key_file: &std::path::Path,
) -> anyhow::Result<Arc<dyn rustls::server::ResolvesServerCert>> {
    let certs = CertificateDer::pem_file_iter(cert_file)
        .with_context(|| format!("reading {}", cert_file.display()))?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key_file)
        .with_context(|| format!("reading {}", key_file.display()))?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let certified = rustls::sign::CertifiedKey::from_der(certs, key, &provider)?;
    Ok(Arc::new(FixedCert(Arc::new(certified))))
}

/// Validate a certificate/key pair (used by `fleet-gateway check`).
pub fn check_certificate_files(
    cert_file: &std::path::Path,
    key_file: &std::path::Path,
) -> anyhow::Result<()> {
    file_resolver(cert_file, key_file).map(|_| ())
}

/// Serve the public router until `handle` shuts it down.
pub async fn serve_public(
    app: Arc<App>,
    router: Router,
    handle: axum_server::Handle<SocketAddr>,
) -> anyhow::Result<()> {
    let edge = app.config.edge.clone();
    let limiter = ConnectionLimiter::new(
        edge.max_connections,
        edge.max_connections_per_ip,
        crate::security::ipset::IpSet::parse(edge.trusted_proxies.iter().map(String::as_str))?,
        app.metrics.connections_rejected.clone(),
    );
    let handshake_timeout = Duration::from_millis(edge.tls_handshake_timeout_ms);
    let refuse: Arc<dyn Fn(IpAddr) -> bool + Send + Sync> = {
        let app = app.clone();
        let banned = app
            .metrics
            .connections_closed
            .with_label_values(&["banned"]);
        Arc::new(move |ip| {
            // Behind a trusted proxy the client is only known from headers.
            let refused =
                !app.security.client_ip.is_trusted(ip) && app.security.state.banned(ip).is_some();
            if refused {
                banned.inc();
            }
            refused
        })
    };
    {
        let (connections, limiter) = (app.connections.clone(), limiter.clone());
        let closed_metric = app.metrics.connections_closed.clone();
        let limits = Sweep {
            idle_ms: edge.idle_timeout_ms,
            send_ms: edge.send_timeout_ms,
            websocket_idle_ms: edge.websocket_idle_timeout_ms,
        };
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                let load =
                    limiter.total.load(Ordering::Relaxed) as f64 / limiter.max_total.max(1) as f64;
                let closed = connections.sweep(&limits, load);
                for (reason, n) in ["idle", "send_stall", "websocket_idle"].iter().zip(closed) {
                    if n > 0 {
                        closed_metric.with_label_values(&[reason]).inc_by(n as u64);
                    }
                }
            }
        });
    }
    let make_service = router.into_make_service_with_connect_info::<SocketAddr>();
    let listen = app.config.listen;
    macro_rules! serve_with {
        ($inner:expr, $ja4:expr) => {{
            let mut server = axum_server::bind(listen)
                .acceptor(EdgeAcceptor {
                    inner: $inner,
                    limiter,
                    handshake_timeout,
                    ja4: $ja4,
                    connections: app.connections.clone(),
                    refuse: refuse.clone(),
                })
                .handle(handle);
            harden(server.http_builder(), &edge);
            server.serve(make_service).await?;
        }};
    }
    match app.config.tls.clone() {
        None => {
            tracing::warn!(%listen, "serving plain HTTP; configure [tls] for production");
            serve_with!(DefaultAcceptor, None);
        }
        Some(Tls::Files {
            cert_file,
            key_file,
        }) => {
            let config = rustls_config(file_resolver(&cert_file, &key_file)?)?;
            tracing::info!(%listen, cert = %cert_file.display(), "serving HTTPS with certificate files");
            serve_with!(
                RustlsAcceptor::new(RustlsConfig::from_config(config)),
                Some(app.security.ja4.clone())
            );
        }
        Some(tls @ Tls::Acme { .. }) => {
            let config = rustls_config(start_acme(&app, &tls)?)?;
            tracing::info!(%listen, "serving HTTPS with automatic certificates");
            serve_with!(
                RustlsAcceptor::new(RustlsConfig::from_config(config)),
                Some(app.security.ja4.clone())
            );
        }
    }
    Ok(())
}
