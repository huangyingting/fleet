//! TLS to a proxy route's `https://` upstreams with `upstream_tls`: a
//! client certificate (mutual TLS) and private CAs instead of the system's
//! roots. One HTTP/1.1 client and one HTTP/2 (gRPC) client per setting,
//! built at start and on reload.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, ensure};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::config::{Config, UpstreamTls};

pub struct Clients {
    pub http: reqwest::Client,
    pub grpc: crate::grpc::GrpcClient,
}

fn read(path: &Path) -> anyhow::Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("upstream_tls: reading {}", path.display()))
}

pub fn clients(config: &Config, tls: &UpstreamTls) -> anyhow::Result<Clients> {
    // As the shared proxy client: no redirects followed, no overall timeout.
    let mut http = reqwest::Client::builder()
        .connect_timeout(config.timeouts.connect())
        .pool_idle_timeout(Duration::from_secs(90))
        .tcp_nodelay(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = match &tls.ca_file {
        Some(file) => {
            let pem = read(file)?;
            let mut roots = rustls::RootCertStore::empty();
            for cert in CertificateDer::pem_slice_iter(&pem) {
                roots
                    .add(cert.with_context(|| format!("{}", file.display()))?)
                    .with_context(|| format!("{}", file.display()))?;
            }
            ensure!(
                !roots.is_empty(),
                "upstream_tls: no certificate in {}",
                file.display()
            );
            http = http.tls_certs_only(reqwest::Certificate::from_pem_bundle(&pem)?);
            builder.with_root_certificates(roots)
        }
        None => {
            let verifier = rustls_platform_verifier::Verifier::new(provider)?;
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(verifier))
        }
    };
    let tls = match (&tls.cert_file, &tls.key_file) {
        (Some(cert_file), Some(key_file)) => {
            let (cert_pem, key_pem) = (read(cert_file)?, read(key_file)?);
            let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
                .collect::<Result<_, _>>()
                .with_context(|| format!("{}", cert_file.display()))?;
            ensure!(
                !chain.is_empty(),
                "upstream_tls: no certificate in {}",
                cert_file.display()
            );
            let key = PrivateKeyDer::from_pem_slice(&key_pem).with_context(|| {
                format!("upstream_tls: no private key in {}", key_file.display())
            })?;
            let mut identity = cert_pem.clone();
            identity.push(b'\n');
            identity.extend_from_slice(&key_pem);
            http = http.identity(
                reqwest::Identity::from_pem(&identity)
                    .context("upstream_tls: client certificate")?,
            );
            builder
                .with_client_auth_cert(chain, key)
                .context("upstream_tls: the key does not match the certificate")?
        }
        _ => builder.with_no_client_auth(),
    };
    Ok(Clients {
        http: http.build()?,
        grpc: crate::grpc::client_with(tls),
    })
}
