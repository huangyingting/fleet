//! TLS to upstreams with `upstream_tls`: a client certificate (mutual
//! TLS) and private CAs instead of the system's roots. For each setting:
//! an HTTP/1.1 client and an HTTP/2 (gRPC) client for proxy sites, a TLS
//! configuration for TCP proxies.
//!
//! The files are looked at every 2 seconds while in use; when they change
//! (certificates renewed, a CA rotated) the clients are built anew. New
//! connections use the new certificates; open ones go on. Files that do not
//! load (half written, say) leave the previous clients in use.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, ensure};
use arc_swap::ArcSwap;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::config::UpstreamTls;

/// How often the files are looked at.
const CHECK_EVERY: Duration = Duration::from_secs(2);

/// The client proxied requests go through: `wafi-http` inline HTTP/1.1 with
/// per-thread pooled keep-alive connections, plain or TLS by the URL's scheme.
/// No redirects followed, no overall timeout (the proxy times the first
/// byte). Each `ClientConfig` gets a unique pool key so reloaded certificates
/// never reuse connections opened with old credentials.
pub type HttpClient = crate::upstream_pool::Connector;

pub fn http_client(tls: rustls::ClientConfig, connect_timeout: Duration) -> HttpClient {
    connector(tls, connect_timeout)
}

/// Dials upstreams: plain or TLS by the URL's scheme, HTTP/1.1.
pub fn connector(
    tls: rustls::ClientConfig,
    connect_timeout: Duration,
) -> crate::upstream_pool::Connector {
    crate::upstream_pool::Connector::new(tls, connect_timeout)
}

/// The connector for upstreams without `upstream_tls` (the system's roots;
/// connections kept per thread, `upstream_pool`).
pub fn default_connector(
    connect_timeout: Duration,
) -> anyhow::Result<crate::upstream_pool::Connector> {
    default_connector_with_policy(
        connect_timeout,
        crate::upstream_pool::PoolPolicy::default(),
        None,
    )
}

/// Like [`default_connector`], applying the configured pool lifecycle policy
/// and optional upstream request write timeout.
pub fn default_connector_with_policy(
    connect_timeout: Duration,
    pool: crate::upstream_pool::PoolPolicy,
    write_timeout: Option<Duration>,
) -> anyhow::Result<crate::upstream_pool::Connector> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())?;
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(connector(tls, connect_timeout)
        .with_pool_policy(pool)
        .with_write_timeout(write_timeout))
}

pub struct Clients {
    /// Health checks.
    pub http: reqwest::Client,
    /// Proxied requests.
    pub upstream: HttpClient,
    pub grpc: crate::grpc::GrpcClient,
    /// For TCP proxies (no ALPN).
    pub tcp: Arc<rustls::ClientConfig>,
}

/// The clients of one `upstream_tls`, rebuilt when its files change.
pub struct TlsClients {
    settings: UpstreamTls,
    connect_timeout: Duration,
    pool_policy: crate::upstream_pool::PoolPolicy,
    write_timeout: Option<Duration>,
    current: ArcSwap<Clients>,
    /// When the files were last looked at, and what they held.
    seen: Mutex<(Instant, Vec<Vec<u8>>)>,
}

impl TlsClients {
    pub fn new(settings: &UpstreamTls, connect_timeout: Duration) -> anyhow::Result<Self> {
        Self::new_with_policy(
            settings,
            connect_timeout,
            crate::upstream_pool::PoolPolicy::default(),
            None,
        )
    }

    pub fn new_with_policy(
        settings: &UpstreamTls,
        connect_timeout: Duration,
        pool_policy: crate::upstream_pool::PoolPolicy,
        write_timeout: Option<Duration>,
    ) -> anyhow::Result<Self> {
        let contents = read_all(settings)?;
        let clients = build(
            settings,
            connect_timeout,
            pool_policy,
            write_timeout,
            &contents,
        )?;
        Ok(Self {
            settings: settings.clone(),
            connect_timeout,
            pool_policy,
            write_timeout,
            current: ArcSwap::from_pointee(clients),
            seen: Mutex::new((Instant::now(), contents)),
        })
    }

    /// The clients to use now.
    pub fn current(&self) -> Arc<Clients> {
        self.refresh();
        self.current.load_full()
    }

    fn refresh(&self) {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if seen.0.elapsed() < CHECK_EVERY {
            return;
        }
        seen.0 = Instant::now();
        let Ok(contents) = read_all(&self.settings) else {
            tracing::warn!("upstream_tls: files unreadable; keeping the current certificates");
            return;
        };
        if contents == seen.1 {
            return;
        }
        match build(
            &self.settings,
            self.connect_timeout,
            self.pool_policy,
            self.write_timeout,
            &contents,
        ) {
            Ok(clients) => {
                self.current.store(Arc::new(clients));
                seen.1 = contents;
                tracing::info!("upstream_tls: certificates reloaded");
            }
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "upstream_tls: new files do not load; keeping the current certificates");
            }
        }
    }
}

/// The certificate, key and CA files, in that order (empty when unset).
fn read_all(tls: &UpstreamTls) -> anyhow::Result<Vec<Vec<u8>>> {
    [&tls.cert_file, &tls.key_file, &tls.ca_file]
        .into_iter()
        .map(|file| {
            file.as_deref()
                .map(read)
                .transpose()
                .map(Option::unwrap_or_default)
        })
        .collect()
}

fn read(path: &Path) -> anyhow::Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("upstream_tls: reading {}", path.display()))
}

fn build(
    settings: &UpstreamTls,
    connect_timeout: Duration,
    pool_policy: crate::upstream_pool::PoolPolicy,
    write_timeout: Option<Duration>,
    contents: &[Vec<u8>],
) -> anyhow::Result<Clients> {
    let (cert_pem, key_pem, ca_pem) = (&contents[0], &contents[1], &contents[2]);
    let name = |file: &Option<std::path::PathBuf>| {
        file.as_deref()
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    };
    // As the shared proxy client: no redirects followed, no overall timeout.
    let mut http = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .pool_idle_timeout(Duration::from_secs(90))
        .tcp_nodelay(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = if settings.ca_file.is_some() {
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem) {
            roots
                .add(cert.with_context(|| name(&settings.ca_file))?)
                .with_context(|| name(&settings.ca_file))?;
        }
        ensure!(
            !roots.is_empty(),
            "upstream_tls: no certificate in {}",
            name(&settings.ca_file)
        );
        http = http.tls_certs_only(reqwest::Certificate::from_pem_bundle(ca_pem)?);
        builder.with_root_certificates(roots)
    } else {
        let verifier = rustls_platform_verifier::Verifier::new(provider)?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
    };
    let tls = if settings.cert_file.is_some() {
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<_, _>>()
            .with_context(|| name(&settings.cert_file))?;
        ensure!(
            !chain.is_empty(),
            "upstream_tls: no certificate in {}",
            name(&settings.cert_file)
        );
        let key = PrivateKeyDer::from_pem_slice(key_pem).with_context(|| {
            format!(
                "upstream_tls: no private key in {}",
                name(&settings.key_file)
            )
        })?;
        let mut identity = cert_pem.clone();
        identity.push(b'\n');
        identity.extend_from_slice(key_pem);
        http = http.identity(
            reqwest::Identity::from_pem(&identity).context("upstream_tls: client certificate")?,
        );
        builder
            .with_client_auth_cert(chain, key)
            .context("upstream_tls: the key does not match the certificate")?
    } else {
        builder.with_no_client_auth()
    };
    Ok(Clients {
        http: http.build()?,
        upstream: http_client(tls.clone(), connect_timeout)
            .with_pool_policy(pool_policy)
            .with_write_timeout(write_timeout),
        grpc: crate::grpc::client_with(tls.clone()),
        tcp: Arc::new(tls),
    })
}
