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
    rejected: prometheus::IntCounter,
}

impl ConnectionLimiter {
    pub fn new(max_total: usize, max_per_ip: usize, rejected: prometheus::IntCounter) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_ip,
            total: AtomicUsize::new(0),
            per_ip: DashMap::new(),
            rejected,
        })
    }

    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnectionGuard> {
        if self.total.fetch_add(1, Ordering::AcqRel) >= self.max_total {
            self.total.fetch_sub(1, Ordering::AcqRel);
            self.rejected.inc();
            return None;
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
            ip,
        })
    }
}

pub struct ConnectionGuard {
    limiter: Arc<ConnectionLimiter>,
    ip: IpAddr,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.limiter.total.fetch_sub(1, Ordering::AcqRel);
        self.limiter.per_ip.remove_if_mut(&self.ip, |_, count| {
            *count -= 1;
            *count == 0
        });
    }
}

/// A connection stream that releases its limiter slot when closed.
pub struct GuardedStream<S> {
    inner: S,
    _guard: ConnectionGuard,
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
        Box::pin(async move {
            let ip = stream.peer_addr()?.ip().to_canonical();
            let guard = limiter.try_acquire(ip).ok_or_else(|| {
                io::Error::new(io::ErrorKind::ConnectionRefused, "connection limit reached")
            })?;
            stream.set_nodelay(true)?;
            let (stream, service) =
                tokio::time::timeout(handshake_timeout, inner.accept(stream, service))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out")
                    })??;
            Ok((
                GuardedStream {
                    inner: stream,
                    _guard: guard,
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
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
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
        app.metrics.connections_rejected.clone(),
    );
    let handshake_timeout = Duration::from_millis(edge.tls_handshake_timeout_ms);
    let make_service = router.into_make_service_with_connect_info::<SocketAddr>();
    let listen = app.config.listen;
    macro_rules! serve_with {
        ($inner:expr) => {{
            let mut server = axum_server::bind(listen)
                .acceptor(EdgeAcceptor {
                    inner: $inner,
                    limiter,
                    handshake_timeout,
                })
                .handle(handle);
            harden(server.http_builder(), &edge);
            server.serve(make_service).await?;
        }};
    }
    match app.config.tls.clone() {
        None => {
            tracing::warn!(%listen, "serving plain HTTP; configure [tls] for production");
            serve_with!(DefaultAcceptor);
        }
        Some(Tls::Files {
            cert_file,
            key_file,
        }) => {
            let config = rustls_config(file_resolver(&cert_file, &key_file)?)?;
            tracing::info!(%listen, cert = %cert_file.display(), "serving HTTPS with certificate files");
            serve_with!(RustlsAcceptor::new(RustlsConfig::from_config(config)));
        }
        Some(Tls::Acme {
            domains,
            contact,
            cache_dir,
            production,
        }) => {
            use futures_util::StreamExt;
            let mut state = rustls_acme::AcmeConfig::new(domains.clone())
                .contact(contact.iter().map(|c| format!("mailto:{c}")))
                .cache(rustls_acme::caches::DirCache::new(cache_dir))
                .directory_lets_encrypt(production)
                .state();
            let config = rustls_config(state.resolver())?;
            let acceptor = state.axum_acceptor(config);
            tokio::spawn(async move {
                while let Some(event) = state.next().await {
                    match event {
                        Ok(ok) => tracing::info!(event = ?ok, "ACME"),
                        Err(err) => tracing::error!(error = ?err, "ACME certificate error"),
                    }
                }
            });
            tracing::info!(%listen, ?domains, production, "serving HTTPS with ACME certificates");
            serve_with!(acceptor);
        }
    }
    Ok(())
}
