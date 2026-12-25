//! TCP proxies (`[[tcp]]`) through real sockets: relaying with half-close,
//! failover, PROXY protocol, bans, the allow list, connection caps, idle
//! connections, TLS passed through by name and TLS terminated.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_core::App;
use wafi_core::config::{Config, TcpProxy, Tls};
use wafi_core::ext::Gateway;

/// Reads until the client closes its side, then answers `echo:<data>`.
async fn echo_upstream(connections: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut data = Vec::new();
                let _ = socket.read_to_end(&mut data).await;
                let mut out = b"echo:".to_vec();
                out.extend_from_slice(&data);
                let _ = socket.write_all(&out).await;
            });
        }
    });
    addr
}

fn dead_address() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// A gateway serving one TCP proxy on a free port.
async fn proxy(tcp: &str, customize: impl FnOnce(&mut Config)) -> (SocketAddr, Arc<Gateway>) {
    let tcp: TcpProxy =
        toml::from_str(&format!("name = \"t\"\nlisten = \"127.0.0.1:0\"\n{tcp}")).unwrap();
    let mut config = Config {
        tcp: vec![tcp.clone()],
        ..Config::default()
    };
    customize(&mut config);
    config.validate().unwrap();
    let app = App::new(config, "admin".into()).unwrap();
    let gw = Gateway::new(app.clone(), vec![]).unwrap();
    let tls = wafi_core::edge::tls_config(&app).unwrap().map(|t| t.config);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(wafi_core::tcp::serve(
        gw.clone(),
        tcp,
        listener,
        tls,
        stopped,
    ));
    (addr, gw)
}

async fn exchange(addr: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(data).await.unwrap();
    socket.shutdown().await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut out)).await;
    out
}

#[tokio::test]
async fn relays_with_half_close_and_fails_over() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections.clone()).await;
    let (addr, gw) = proxy(
        &format!("upstreams = [\"{}\", \"{up}\"]", dead_address()),
        |_| {},
    )
    .await;
    for _ in 0..3 {
        assert_eq!(exchange(addr, b"hello").await, b"echo:hello");
    }
    assert_eq!(connections.load(Ordering::SeqCst), 3);
    let metrics = gw.render_metrics();
    assert!(
        metrics
            .contains("wafi_gateway_tcp_connections_total{listener=\"t\",outcome=\"completed\"} 3"),
        "{metrics}"
    );
    assert!(
        metrics.contains("wafi_gateway_tcp_bytes_total{direction=\"upstream\",listener=\"t\"} 15")
    );
}

#[tokio::test]
async fn tells_upstreams_the_client_with_proxy_protocol() {
    // Answers the client address of the PROXY v2 header it gets.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut header = [0u8; 28];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..12], b"\r\n\r\n\0\r\nQUIT\n");
        let ip = std::net::Ipv4Addr::new(header[16], header[17], header[18], header[19]);
        let port = u16::from_be_bytes([header[24], header[25]]);
        socket
            .write_all(format!("{ip}:{port}").as_bytes())
            .await
            .unwrap();
    });
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nproxy_protocol = true"),
        |_| {},
    )
    .await;
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let client = socket.local_addr().unwrap();
    let mut out = String::new();
    socket.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, client.to_string());
}

#[tokio::test]
async fn refuses_banned_unlisted_and_excess_clients() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections.clone()).await;

    // Not on the allow list.
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nallow = [\"10.0.0.0/8\"]"),
        |_| {},
    )
    .await;
    assert_eq!(exchange(addr, b"x").await, b"");

    // Banned (as for HTTP).
    let (addr, gw) = proxy(&format!("upstreams = [\"{up}\"]"), |_| {}).await;
    gw.app
        .security
        .state
        .ban("127.0.0.1".parse().unwrap(), 60, "test")
        .await;
    assert_eq!(exchange(addr, b"x").await, b"");
    assert_eq!(
        connections.load(Ordering::SeqCst),
        0,
        "no upstream connection"
    );

    // One connection per client.
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nmax_connections_per_ip = 1"),
        |_| {},
    )
    .await;
    let first = TcpStream::connect(addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(exchange(addr, b"x").await, b"", "second connection refused");
    drop(first);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(exchange(addr, b"x").await, b"echo:x");
}

#[tokio::test]
async fn closes_idle_connections() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections).await;
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nidle_timeout_secs = 1"),
        |_| {},
    )
    .await;
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let started = std::time::Instant::now();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), socket.read(&mut buf))
        .await
        .expect("closed before the test's own timeout")
        .unwrap_or(0);
    assert_eq!(n, 0);
    assert!(started.elapsed() >= Duration::from_millis(900));
}

fn cert(names: &[&str]) -> (String, String) {
    let cert =
        rcgen::generate_simple_self_signed(names.iter().map(|n| n.to_string()).collect::<Vec<_>>())
            .unwrap();
    (cert.cert.pem(), cert.signing_key.serialize_pem())
}

/// A TLS server (certificate for `names`) answering `name` to anyone.
async fn tls_upstream(name: &'static str, names: &[&str]) -> (SocketAddr, String) {
    let (cert_pem, key_pem) = cert(names);
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::pem::PemObject::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let key: rustls::pki_types::PrivateKeyDer<'static> =
        rustls::pki_types::pem::PemObject::from_pem_slice(key_pem.as_bytes()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(socket).await {
                    let _ = tls.write_all(name.as_bytes()).await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    (addr, cert_pem)
}

async fn tls_read(addr: SocketAddr, name: &str, roots: &[&str], send: &[u8]) -> Option<String> {
    let mut store = rustls::RootCertStore::empty();
    for pem in roots {
        for cert in rustls::pki_types::pem::PemObject::pem_slice_iter(pem.as_bytes()) {
            store.add(cert.unwrap()).unwrap();
        }
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(store)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let socket = TcpStream::connect(addr).await.ok()?;
    let mut tls = connector
        .connect(name.to_string().try_into().unwrap(), socket)
        .await
        .ok()?;
    if !send.is_empty() {
        tls.write_all(send).await.ok()?;
        tls.shutdown().await.ok()?;
    }
    let mut out = String::new();
    tls.read_to_string(&mut out).await.ok()?;
    Some(out)
}

#[tokio::test]
async fn passes_tls_through_by_name() {
    let (a, a_cert) = tls_upstream("a.example.com", &["a.example.com"]).await;
    let (b, b_cert) = tls_upstream("b", &["b.example.com", "x.example.org"]).await;
    let (addr, _gw) = proxy(
        &format!(
            "tls = \"passthrough\"\n[routes]\n\"a.example.com\" = [\"{a}\"]\n\"*.example.org\" = [\"{b}\"]\n"
        ),
        |_| {},
    )
    .await;
    // End to end with each upstream's own certificate: the gateway never
    // decrypts.
    let roots = [a_cert.as_str(), b_cert.as_str()];
    assert_eq!(
        tls_read(addr, "a.example.com", &roots, b"")
            .await
            .as_deref(),
        Some("a.example.com")
    );
    // A wildcard route.
    assert_eq!(
        tls_read(addr, "x.example.org", &roots, b"")
            .await
            .as_deref(),
        Some("b")
    );
    // No route, no default: refused.
    assert_eq!(tls_read(addr, "c.example.net", &roots, b"").await, None);
}

#[tokio::test]
async fn terminates_tls() {
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections).await;
    let dir = std::env::temp_dir().join(format!("wafi-tcp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert_pem, key_pem) = cert(&["tls.example.com"]);
    let (cert_file, key_file): (PathBuf, PathBuf) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_file, &cert_pem).unwrap();
    std::fs::write(&key_file, &key_pem).unwrap();
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\ntls = \"terminate\""),
        |c| {
            c.tls = Some(Tls::Files {
                cert_file: cert_file.clone(),
                key_file: key_file.clone(),
            });
        },
    )
    .await;
    assert_eq!(
        tls_read(addr, "tls.example.com", &[&cert_pem], b"plain inside")
            .await
            .as_deref(),
        Some("echo:plain inside")
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn presents_client_certificates_to_upstreams() {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    // A private CA; the upstream's certificate (for 127.0.0.1) and the
    // gateway's client certificate signed by it.
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf = |name: &str, usage| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.extended_key_usages = vec![usage];
        (
            params.signed_by(&key, &issuer).unwrap().pem(),
            key.serialize_pem(),
        )
    };
    let (server_cert, server_key) = leaf("127.0.0.1", ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = leaf("gateway", ExtendedKeyUsagePurpose::ClientAuth);
    let dir = std::env::temp_dir().join(format!("wafi-tcp-mtls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, content: &str| {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.display().to_string()
    };
    let (ca_file, cert_file, key_file) = (
        file("ca.pem", &ca.pem()),
        file("client.pem", &client_cert),
        file("client.key", &client_key),
    );

    // The upstream answers "mtls" to clients with a certificate of the CA.
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(ca.pem().as_bytes()).unwrap())
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            CertificateDer::pem_slice_iter(server_cert.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            PrivateKeyDer::from_pem_slice(server_key.as_bytes()).unwrap(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(socket).await {
                    let _ = tls.write_all(b"mtls").await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    let (addr, _gw) = proxy(
        &format!(
            "upstreams = [\"{up}\"]\nupstream_tls = {{ cert_file = \"{cert_file}\", key_file = \"{key_file}\", ca_file = \"{ca_file}\" }}"
        ),
        |_| {},
    )
    .await;
    assert_eq!(exchange(addr, b"x").await, b"mtls");
    // Without the client certificate the upstream refuses the handshake.
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nupstream_tls = {{ ca_file = \"{ca_file}\" }}"),
        |_| {},
    )
    .await;
    assert_eq!(exchange(addr, b"x").await, b"");
    // Plain `upstream_tls = true` checks against the system's roots: the
    // private CA is not among them.
    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nupstream_tls = true"),
        |_| {},
    )
    .await;
    assert_eq!(exchange(addr, b"x").await, b"");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn requires_client_certificates_when_terminating() {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections.clone()).await;
    let dir = std::env::temp_dir().join(format!("wafi-tcp-client-certs-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf = |name: &str, usage| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params.extended_key_usages = vec![usage];
        (
            params.signed_by(&key, &issuer).unwrap().pem(),
            key.serialize_pem(),
        )
    };
    let (server_cert, server_key) = leaf("db.example.com", ExtendedKeyUsagePurpose::ServerAuth);
    let (client_cert, client_key) = leaf("app", ExtendedKeyUsagePurpose::ClientAuth);
    let file = |name: &str, content: &str| {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path
    };
    let (cert_file, key_file, ca_file) = (
        file("server.pem", &server_cert),
        file("server.key", &server_key),
        file("ca.pem", &ca.pem()),
    );

    let tcp: TcpProxy = toml::from_str(&format!(
        "name = \"t\"\nlisten = \"127.0.0.1:0\"\nupstreams = [\"{up}\"]\ntls = \"terminate\"\nrequire_client_cert = true"
    ))
    .unwrap();
    let config = Config {
        tcp: vec![tcp.clone()],
        tls: Some(Tls::Files {
            cert_file,
            key_file,
        }),
        client_certs: Some(wafi_core::config::ClientCerts {
            ca_file: ca_file.clone(),
            crl_files: vec![],
        }),
        ..Config::default()
    };
    config.validate().unwrap();
    let app = App::new(config, "admin".into()).unwrap();
    let gw = Gateway::new(app.clone(), vec![]).unwrap();
    // As the gateway does: the configuration that asks for certificates.
    let tls = wafi_core::edge::tls_config(&app)
        .unwrap()
        .and_then(|t| t.client_auth)
        .map(|a| a.config);
    assert!(tls.is_some());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(wafi_core::tcp::serve(gw, tcp, listener, tls, stopped));

    let connect = |identity: bool| {
        let (ca, cert, key) = (ca.pem(), client_cert.clone(), client_key.clone());
        async move {
            let mut roots = rustls::RootCertStore::empty();
            for c in rustls::pki_types::pem::PemObject::pem_slice_iter(ca.as_bytes()) {
                roots.add(c.unwrap()).unwrap();
            }
            let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
            let config = if identity {
                let chain = rustls::pki_types::pem::PemObject::pem_slice_iter(cert.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .unwrap();
                let key =
                    rustls::pki_types::pem::PemObject::from_pem_slice(key.as_bytes()).unwrap();
                builder.with_client_auth_cert(chain, key).unwrap()
            } else {
                builder.with_no_client_auth()
            };
            let tcp = TcpStream::connect(addr).await.ok()?;
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect("db.example.com".try_into().unwrap(), tcp)
                .await
                .ok()?;
            tls.write_all(b"hi").await.ok()?;
            tls.shutdown().await.ok()?;
            let mut out = String::new();
            tokio::time::timeout(Duration::from_secs(5), tls.read_to_string(&mut out))
                .await
                .ok()?
                .ok()?;
            Some(out)
        }
    };
    assert_eq!(connect(true).await.as_deref(), Some("echo:hi"));
    assert_eq!(
        connect(false).await.unwrap_or_default(),
        "",
        "no certificate, no relay"
    );
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn accepts_inbound_proxy_protocol_v1_v2_and_blocks_untrusted_peers() {
    // 1. Trusted proxy sending PROXY v1 -> real client IP passes allowlist AND
    //    is forwarded to upstream in outbound PROXY v2.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut header = [0u8; 28];
        socket.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..12], b"\r\n\r\n\0\r\nQUIT\n");
        let ip = std::net::Ipv4Addr::new(header[16], header[17], header[18], header[19]);
        let port = u16::from_be_bytes([header[24], header[25]]);
        let mut payload = Vec::new();
        let _ = socket.read_to_end(&mut payload).await;
        let reply = format!("{ip}:{port}:{}", String::from_utf8_lossy(&payload));
        let _ = socket.write_all(reply.as_bytes()).await;
    });

    let (addr, gw) = proxy(
        &format!(
            "upstreams = [\"{up}\"]\naccept_proxy_protocol = true\nproxy_protocol = true\nallow = [\"203.0.113.0/24\"]"
        ),
        |c| {
            c.edge.trusted_proxies = vec!["127.0.0.0/8".into()];
        },
    )
    .await;

    let mut sock = TcpStream::connect(addr).await.unwrap();
    // Write PROXY v1 header + payload in one single TCP write to prove zero over-read.
    sock.write_all(b"PROXY TCP4 203.0.113.7 10.0.0.1 54321 443\r\nhello")
        .await
        .unwrap();
    sock.shutdown().await.unwrap();
    let mut out = String::new();
    sock.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, "203.0.113.7:54321:hello");

    // 2. Trusted proxy sending PROXY v2 before TLS passthrough SNI routing.
    let (tls_up, tls_cert) = tls_upstream("proxied-sni", &["sni.example.com"]).await;
    let (passthru_addr, _gw2) = proxy(
        &format!(
            "accept_proxy_protocol = true\ntls = \"passthrough\"\nallow = [\"198.51.100.0/24\"]\n[routes]\n\"sni.example.com\" = [\"{tls_up}\"]"
        ),
        |c| {
            c.edge.trusted_proxies = vec!["127.0.0.0/8".into()];
        },
    )
    .await;

    let mut store = rustls::RootCertStore::empty();
    for c in rustls::pki_types::pem::PemObject::pem_slice_iter(tls_cert.as_bytes()) {
        store.add(c.unwrap()).unwrap();
    }
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(store)
    .with_no_client_auth();
    let mut raw = TcpStream::connect(passthru_addr).await.unwrap();
    let mut v2 = Vec::with_capacity(28);
    v2.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    v2.push(0x21);
    v2.push(0x11);
    v2.extend_from_slice(&12u16.to_be_bytes());
    v2.extend_from_slice(&[198, 51, 100, 9]);
    v2.extend_from_slice(&[10, 0, 0, 1]);
    v2.extend_from_slice(&40000u16.to_be_bytes());
    v2.extend_from_slice(&443u16.to_be_bytes());
    raw.write_all(&v2).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
        .connect("sni.example.com".try_into().unwrap(), raw)
        .await
        .expect("TLS handshake after PROXY v2 header must succeed without over-read");
    let mut reply = String::new();
    tls.read_to_string(&mut reply).await.unwrap();
    assert_eq!(reply, "proxied-sni");

    // 3. Untrusted peer attempting PROXY protocol must be rejected.
    let (untrusted_addr, gw3) = proxy(
        &format!("upstreams = [\"{up}\"]\naccept_proxy_protocol = true"),
        |c| {
            c.edge.trusted_proxies = vec!["10.0.0.0/8".into()];
        },
    )
    .await;
    assert_eq!(
        exchange(
            untrusted_addr,
            b"PROXY TCP4 203.0.113.7 10.0.0.1 54321 443\r\nhi"
        )
        .await,
        b""
    );
    let m = gw3.render_metrics();
    assert!(
        m.contains("wafi_gateway_tcp_connections_total{listener=\"t\",outcome=\"untrusted_proxy_protocol\"} 1"),
        "{m}"
    );
    let _ = gw;
}

#[tokio::test]
async fn least_conn_and_upstream_bulkhead_spillover_and_saturation() {
    async fn tagged_hold_upstream(tag: &'static [u8]) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let _ = s.write_all(tag).await;
                    let mut buf = [0u8; 64];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    let up_a = tagged_hold_upstream(b"A").await;
    let up_b = tagged_hold_upstream(b"B").await;
    let (addr, gw) = proxy(
        &format!(
            "upstreams = [\"{up_a}\", \"{up_b}\"]\nlb = \"least_conn\"\nmax_upstream_connections = 1"
        ),
        |_| {},
    )
    .await;

    let mut c1 = TcpStream::connect(addr).await.unwrap();
    let mut b1 = [0u8; 1];
    c1.read_exact(&mut b1).await.unwrap();

    let mut c2 = TcpStream::connect(addr).await.unwrap();
    let mut b2 = [0u8; 1];
    c2.read_exact(&mut b2).await.unwrap();
    assert_ne!(b1, b2, "least_conn + bulkhead=1 must spread across A and B");

    // 3rd concurrent connection: both upstreams are at max_upstream_connections = 1.
    let mut c3 = TcpStream::connect(addr).await.unwrap();
    let mut b3 = [0u8; 1];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), c3.read(&mut b3))
            .await
            .unwrap()
            .unwrap_or(0),
        0,
        "3rd connection must be rejected as upstream_saturated"
    );
    let m = gw.render_metrics();
    assert!(
        m.contains(
            "wafi_gateway_tcp_connections_total{listener=\"t\",outcome=\"upstream_saturated\"} 1"
        ),
        "{m}"
    );

    // Release c1 -> permit freed, next connection succeeds immediately.
    drop(c1);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let mut c4 = TcpStream::connect(addr).await.unwrap();
    let mut b4 = [0u8; 1];
    c4.read_exact(&mut b4).await.unwrap();
    assert_eq!(b4, b1);
    drop(c2);
    drop(c4);
}

#[tokio::test]
async fn passive_circuit_breaker_ejects_dead_upstream_and_fails_over() {
    let connections = Arc::new(AtomicUsize::new(0));
    let live = echo_upstream(connections.clone()).await;
    let dead = dead_address();
    let (addr, gw) = proxy(
        &format!(
            "upstreams = [\"{dead}\", \"{live}\"]\nlb = \"round_robin\"\ncircuit_consecutive_failures = 2\ncircuit_open_ms = 60000"
        ),
        |_| {},
    )
    .await;

    for i in 0..6 {
        assert_eq!(
            exchange(addr, format!("msg-{i}").as_bytes()).await,
            format!("echo:msg-{i}").as_bytes()
        );
    }
    assert_eq!(connections.load(Ordering::SeqCst), 6);
    let m = gw.render_metrics();
    assert!(
        m.contains(&format!(
            "wafi_gateway_tcp_upstream_trips_total{{listener=\"t\",upstream=\"{dead}\"}} 1"
        )),
        "expected dead upstream circuit to trip exactly once:\n{m}"
    );
}

#[tokio::test]
async fn full_duplex_concurrent_blast_does_not_deadlock() {
    const TOTAL: usize = 1024 * 1024; // 1 MiB simultaneously in both directions
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    let up_recv_ok = Arc::new(AtomicUsize::new(0));
    let up_recv_ok_clone = up_recv_ok.clone();
    tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let (mut r, mut w) = socket.into_split();
        let writer = tokio::spawn(async move {
            let chunk = vec![0xABu8; 32 * 1024];
            let mut left = TOTAL;
            while left > 0 {
                let n = left.min(chunk.len());
                w.write_all(&chunk[..n]).await.unwrap();
                left -= n;
            }
            w.shutdown().await.unwrap();
        });
        let mut received = 0usize;
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = r.read(&mut buf).await {
            if n == 0 {
                break;
            }
            assert!(buf[..n].iter().all(|&b| b == 0x55));
            received += n;
        }
        writer.await.unwrap();
        up_recv_ok_clone.store(received, Ordering::SeqCst);
    });

    let (addr, _gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nwrite_timeout_ms = 5000\nidle_timeout_secs = 10"),
        |_| {},
    )
    .await;

    let socket = TcpStream::connect(addr).await.unwrap();
    let (mut r, mut w) = socket.into_split();
    let client_writer = tokio::spawn(async move {
        let chunk = vec![0x55u8; 32 * 1024];
        let mut left = TOTAL;
        while left > 0 {
            let n = left.min(chunk.len());
            w.write_all(&chunk[..n]).await.unwrap();
            left -= n;
        }
        w.shutdown().await.unwrap();
    });

    let client_received = tokio::time::timeout(Duration::from_secs(10), async {
        let mut total = 0usize;
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = r.read(&mut buf).await {
            if n == 0 {
                break;
            }
            assert!(buf[..n].iter().all(|&b| b == 0xAB));
            total += n;
        }
        total
    })
    .await
    .expect("concurrent 1 MiB full-duplex blast must not deadlock");
    client_writer.await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(client_received, TOTAL);
    assert_eq!(up_recv_ok.load(Ordering::SeqCst), TOTAL);
}

#[tokio::test]
async fn enforces_max_session_l4_rate_limit_and_fd_budget() {
    // 1. max_session_secs cuts off an actively trickling session.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trickle_up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                while s.write_all(b".").await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            });
        }
    });
    let (addr, gw) = proxy(
        &format!("upstreams = [\"{trickle_up}\"]\nidle_timeout_secs = 30\nmax_session_secs = 1"),
        |_| {},
    )
    .await;
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 64];
    let started = std::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(4), async {
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
    })
    .await
    .expect("max_session_secs must abort trickling session");
    assert!(started.elapsed() >= Duration::from_millis(900));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let m = gw.render_metrics();
    assert!(
        m.contains("wafi_gateway_tcp_connections_total{listener=\"t\",outcome=\"max_session\"} 1"),
        "{m}"
    );
    assert!(
        m.contains("wafi_gateway_tcp_session_duration_seconds_count{listener=\"t\"} 1"),
        "{m}"
    );

    // 2. connections_per_minute_per_ip enforces L4 connection rate limit.
    let connections = Arc::new(AtomicUsize::new(0));
    let up = echo_upstream(connections.clone()).await;
    let (rl_addr, rl_gw) = proxy(
        &format!("upstreams = [\"{up}\"]\nconnections_per_minute_per_ip = 2"),
        |_| {},
    )
    .await;
    assert_eq!(exchange(rl_addr, b"1").await, b"echo:1");
    assert_eq!(exchange(rl_addr, b"2").await, b"echo:2");
    assert_eq!(exchange(rl_addr, b"3").await, b"");
    let rl_m = rl_gw.render_metrics();
    assert!(
        rl_m.contains(
            "wafi_gateway_tcp_connections_total{listener=\"t\",outcome=\"rate_limited\"} 1"
        ),
        "{rl_m}"
    );

    // 3. Global edge.max_open_fds = 2 admits 1 TCP session (cost=2 FDs),
    //    rejects a concurrent 2nd session with fd_limit, then admits once freed.
    let hold_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_up = hold_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = hold_listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = s.write_all(b"R").await;
                let mut buf = [0u8; 64];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                }
            });
        }
    });
    let (fd_addr, fd_gw) = proxy(&format!("upstreams = [\"{hold_up}\"]"), |c| {
        c.edge.max_open_fds = 2;
    })
    .await;
    let mut held = TcpStream::connect(fd_addr).await.unwrap();
    let mut b = [0u8; 1];
    held.read_exact(&mut b).await.unwrap();
    assert_eq!(exchange(fd_addr, b"x").await, b"");
    let fd_m = fd_gw.render_metrics();
    assert!(
        fd_m.contains("wafi_gateway_tcp_connections_total{listener=\"t\",outcome=\"fd_limit\"} 1"),
        "{fd_m}"
    );
    assert!(
        fd_m.contains("wafi_gateway_fd_rejected_total{listener=\"t\"} 1"),
        "{fd_m}"
    );
    drop(held);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let mut recovered = TcpStream::connect(fd_addr).await.unwrap();
    recovered.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"R");
}
