//! Public listener: TLS termination (ACME or PEM files) and connection-level
//! protections — global and per-IP connection caps, TLS handshake and header
//! read timeouts, HTTP/2 stream limits.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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
}

impl<S: AsyncRead + Unpin> AsyncRead for GuardedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GuardedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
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
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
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
        Box::pin(async move {
            let peer = stream.peer_addr()?;
            let guard = limiter
                .try_acquire(peer.ip().to_canonical())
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
