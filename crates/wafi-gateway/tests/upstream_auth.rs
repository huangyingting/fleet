//! What the gateway presents to upstreams: keys from files (and their
//! rotation), OAuth client-credentials tokens (cache, renewal, a 401,
//! failures), managed identity tokens, mutual TLS with a private CA; and
//! what becomes of the client's own credentials.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{HeaderMap, StatusCode, Uri};
use wafi_http::router::{any, post};
use wafi_http::router::{Json, Router};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use wafi_auth::keys::{KeyStore, new_key};
use wafi_core::config::Config;
use wafi_core::public_router;
use wafi_gateway::{Settings, build};

async fn serve(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        wafi_http::router::serve(
            listener,
            router,
        )
        .await
        .unwrap()
    });
    addr
}

/// Tells what credentials it got; `/reject` answers 401.
fn echo() -> Router {
    Router::new()
        .route("/reject", any(|| async { StatusCode::UNAUTHORIZED }))
        .fallback(|uri: Uri, headers: HeaderMap| async move {
            let all = |name: &str| -> Vec<String> {
                headers
                    .get_all(name)
                    .iter()
                    .map(|v| v.to_str().unwrap_or("").to_string())
                    .collect()
            };
            Json(json!({
                "uri": uri.to_string(),
                "authorization": all("authorization"),
                "x-api-key": all("x-api-key"),
                "api-key": all("api-key"),
                "principal": all("x-wafi-principal"),
            }))
        })
}

struct Gw {
    addr: SocketAddr,
    secret: String,
}

/// A gateway with `sites` (TOML).
async fn gateway(sites: &str) -> Gw {
    wafi_gateway::install();
    let text = format!("admin_token_file = \"/unused\"\nkeys_file = \"/unused\"\n{sites}");
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    let (entry, secret) = new_key("caller", 1_000, 1_000_000, 8, None);
    let gw =
        build(Settings::from_config(config, KeyStore::from_entries(vec![entry])).unwrap()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(gw);
    tokio::spawn(async move {
        wafi_http::router::serve(
            listener,
            router,
        )
        .await
        .unwrap()
    });
    Gw { addr, secret }
}

async fn get(gw: &Gw, host: &str, path: &str, headers: &[(&str, &str)]) -> (u16, Value) {
    let mut request = reqwest::Client::new()
        .get(format!("http://{}{path}", gw.addr))
        .header("host", host);
    for (k, v) in headers {
        request = request.header(*k, *v);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

fn temp_dir() -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("wafi-upstream-auth-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(dir: &Path, name: &str, content: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap();
    path.display().to_string()
}

#[tokio::test]
async fn sends_keys_in_place_of_the_clients() {
    let up = serve(echo()).await;
    let dir = temp_dir();
    let (one, two) = (write(&dir, "one", "one\n"), write(&dir, "two", "two"));
    let gw = gateway(&format!(
        r#"
[[sites]]
hosts = ["keyed.test"]
kind = "proxy"
upstreams = ["http://{up}"]
upstream_auth = {{ kind = "api_key", key_file = "{one}" }}

  [[sites.routes]]
  path = "/other/"
  upstreams = ["http://{up}"]
  upstream_auth = {{ kind = "api_key", key_file = "{two}", header = "x-api-key" }}
"#
    ))
    .await;
    let client = [("authorization", "Bearer client"), ("x-api-key", "client")];

    // Authorization: Bearer, the client's replaced.
    let (status, seen) = get(&gw, "keyed.test", "/", &client).await;
    assert_eq!(status, 200);
    assert_eq!(seen["authorization"], json!(["Bearer one"]));
    // Another header, bare; the route's own; other headers left alone.
    let (_, seen) = get(&gw, "keyed.test", "/other/x", &client).await;
    assert_eq!(seen["x-api-key"], json!(["two"]));
    assert_eq!(seen["authorization"], json!(["Bearer client"]));

    // A rotated key is picked up without a reload.
    std::fs::write(dir.join("one"), "three").unwrap();
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let (_, seen) = get(&gw, "keyed.test", "/", &[]).await;
    assert_eq!(seen["authorization"], json!(["Bearer three"]));
    // An unreadable file mid-rotation: the last key goes on.
    std::fs::write(dir.join("one"), "").unwrap();
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let (_, seen) = get(&gw, "keyed.test", "/", &[]).await;
    assert_eq!(seen["authorization"], json!(["Bearer three"]));
    std::fs::remove_dir_all(dir).unwrap();
}

/// What a token endpoint was asked.
#[derive(Clone, Debug)]
struct TokenRequest {
    authorization: Option<String>,
    content_type: Option<String>,
    form: Vec<(String, String)>,
}

/// An OAuth token endpoint: `<client>-<n>` tokens, for an hour (client
/// "short": 2 seconds, as a string); client "bad" is refused.
async fn token_endpoint(seen: Arc<Mutex<Vec<TokenRequest>>>) -> SocketAddr {
    let issued = Arc::new(AtomicUsize::new(0));
    serve(Router::new().route(
        "/token",
        post(move |headers: HeaderMap, body: String| {
            let (seen, issued) = (seen.clone(), issued.clone());
            async move {
                let header = |n: &str| headers.get(n).map(|v| v.to_str().unwrap().to_string());
                let form: Vec<(String, String)> = serde_urlencoded::from_str(&body).unwrap();
                seen.lock().unwrap().push(TokenRequest {
                    authorization: header("authorization"),
                    content_type: header("content-type"),
                    form: form.clone(),
                });
                let client = match header("authorization") {
                    Some(basic) => {
                        let raw = wafi_common::base64::decode(basic.trim_start_matches("Basic "))
                            .unwrap();
                                                let raw = String::from_utf8(raw).unwrap();
                        // Form-encoded inside (RFC 6749 §2.3.1).
                        let id = raw.split(':').next().unwrap();
                        let decoded: Vec<(String, String)> =
                            serde_urlencoded::from_str(&format!("id={id}")).unwrap();
                        decoded[0].1.clone()
                    }
                    None => form
                        .iter()
                        .find(|(k, _)| k == "client_id")
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default(),
                };
                if client == "bad" {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"error": "invalid_client", "error_description": "unknown client"})),
                    );
                }
                let n = issued.fetch_add(1, Ordering::SeqCst) + 1;
                let lifetime = if client == "short" { json!("2") } else { json!(3600) };
                (
                    StatusCode::OK,
                    Json(json!({"access_token": format!("{client}-{n}"), "token_type": "bearer", "expires_in": lifetime})),
                )
            }
        }),
    ))
    .await
}

#[tokio::test]
async fn fetches_caches_and_renews_oauth_tokens() {
    let up = serve(echo()).await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let idp = token_endpoint(seen.clone()).await;
    let dead = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let dir = temp_dir();
    let secret = write(&dir, "secret", "s:e&cret");
    let site = |host: &str, auth: &str| {
        format!(
            "[[sites]]\nhosts = [\"{host}\"]\nkind = \"proxy\"\nupstreams = [\"http://{up}\"]\nupstream_auth = {{ kind = \"oauth\", client_secret_file = \"{secret}\", {auth} }}\n"
        )
    };
    let gw = gateway(
        &[
            site(
                "oauth.test",
                &format!("token_url = \"http://{idp}/token\", client_id = \"gw client\", scope = \"orders.read\", params = {{ audience = \"https://orders\" }}"),
            ),
            site(
                "short.test",
                &format!("token_url = \"http://{idp}/token\", client_id = \"short\", client_auth = \"client_secret_post\""),
            ),
            site(
                "bad.test",
                &format!("token_url = \"http://{idp}/token\", client_id = \"bad\", client_auth = \"client_secret_post\""),
            ),
                        site("down.test", &format!("token_url = \"http://{dead}/token\", client_id = \"x\"")),
            site(
                "burst.test",
                &format!("token_url = \"http://{idp}/token\", client_id = \"burst\", client_auth = \"client_secret_post\""),
            ),
        ]
        .concat(),
    )
    .await;
    let token = |seen: &Value| seen["authorization"][0].as_str().unwrap_or("").to_string();

    // One token for many requests.
    for _ in 0..3 {
        let (status, body) = get(
            &gw,
            "oauth.test",
            "/",
            &[("authorization", "Bearer client")],
        )
        .await;
        assert_eq!(status, 200);
        assert!(token(&body).starts_with("Bearer gw client-"), "{body}");
    }
    let first = token(&get(&gw, "oauth.test", "/", &[]).await.1);
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "cached");
        let request = &seen[0];
        // RFC 6749 §2.3.1: id and secret form-encoded inside HTTP Basic.
        let basic = wafi_common::base64::encode("gw+client:s%3Ae%26cret");
        assert_eq!(
            request.authorization.as_deref(),
            Some(format!("Basic {basic}").as_str())
        );
        assert_eq!(
            request.content_type.as_deref(),
            Some("application/x-www-form-urlencoded")
        );
        let form: Vec<(&str, &str)> = request
            .form
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            form,
            [
                ("grant_type", "client_credentials"),
                ("scope", "orders.read"),
                ("audience", "https://orders")
            ]
        );
    }

    // The upstream refuses the token: the next request gets a new one;
    // another refusal right after does not churn tokens.
    let (status, _) = get(&gw, "oauth.test", "/reject", &[]).await;
    assert_eq!(status, 401, "the upstream's answer goes to the client");
    let second = token(&get(&gw, "oauth.test", "/", &[]).await.1);
    assert_ne!(first, second);
    get(&gw, "oauth.test", "/reject", &[]).await;
    assert_eq!(token(&get(&gw, "oauth.test", "/", &[]).await.1), second);

    // client_secret_post; renewed before it expires.
    let short = token(&get(&gw, "short.test", "/", &[]).await.1);
    assert!(short.starts_with("Bearer short-"));
    let request = seen.lock().unwrap().last().unwrap().clone();
    assert_eq!(request.authorization, None);
    assert!(
        request
            .form
            .contains(&("client_secret".into(), "s:e&cret".into()))
    );
    // In the last half of its life it is renewed in the background: the
    // request that notices still goes with the current one.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(token(&get(&gw, "short.test", "/", &[]).await.1), short);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_ne!(token(&get(&gw, "short.test", "/", &[]).await.1), short);

    // A burst of requests before any token: one token request.
    let burst = (0..20).map(|_| get(&gw, "burst.test", "/", &[]));
    for (status, _) in futures_util::future::join_all(burst).await {
        assert_eq!(status, 200);
    }
    let asked = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.form.contains(&("client_id".into(), "burst".into())))
        .count();
    assert_eq!(asked, 1);

    // No token, no request upstream.
    assert_eq!(get(&gw, "bad.test", "/", &[]).await.0, 503);
    assert_eq!(get(&gw, "down.test", "/", &[]).await.0, 503);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn sends_managed_identity_tokens() {
    let up = serve(echo()).await;
    // Tokens for 2 seconds: renewed after one.
    let issued = Arc::new(AtomicUsize::new(0));
    let imds = serve(Router::new().route(
        "/token",
        wafi_http::router::get(move |headers: HeaderMap, uri: Uri| {
            let n = issued.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                assert_eq!(headers["metadata"], "true");
                assert!(
                    uri.query().unwrap().contains("resource=api%3A%2F%2Forders"),
                    "{uri}"
                );
                Json(json!({"access_token": format!("mi-{n}"), "expires_in": "2"}))
            }
        }),
    ))
    .await;
    // SAFETY: only this test (in this binary) reads it.
    unsafe { std::env::set_var("WAFI_IMDS_ENDPOINT", format!("http://{imds}/token")) };
    let gw = gateway(&format!(
        "[[sites]]\nhosts = [\"mi.test\"]\nkind = \"proxy\"\nupstreams = [\"http://{up}\"]\nupstream_auth = {{ kind = \"managed_identity\", resource = \"api://orders\" }}\n"
    ))
    .await;
    let (status, seen) = get(&gw, "mi.test", "/", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(seen["authorization"], json!(["Bearer mi-1"]));
    // Renewed in the background: the request that notices goes on with the
    // current token, the next has the new one.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        get(&gw, "mi.test", "/", &[]).await.1["authorization"],
        json!(["Bearer mi-1"])
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        get(&gw, "mi.test", "/", &[]).await.1["authorization"],
        json!(["Bearer mi-2"])
    );
}

/// A private CA, a server certificate for 127.0.0.1 and a client
/// certificate it signed (PEM, files in `dir`).
struct Pki {
    ca: String,
    server: (String, String),
    client: (String, String),
}

fn pki(dir: &Path) -> Pki {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf = |names: Vec<String>, usage: ExtendedKeyUsagePurpose| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(names).unwrap();
        params.extended_key_usages = vec![usage];
        (
            params.signed_by(&key, &issuer).unwrap().pem(),
            key.serialize_pem(),
        )
    };
    let server = leaf(
        vec!["127.0.0.1".into()],
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let client = leaf(vec!["gateway".into()], ExtendedKeyUsagePurpose::ClientAuth);
    Pki {
        ca: write(dir, "ca.pem", &ca.pem()),
        client: (
            write(dir, "client.pem", &client.0),
            write(dir, "client.key", &client.1),
        ),
        server: (server.0, server.1),
    }
}

/// `router` over TLS, client certificates from `ca_file` required.
async fn mtls_upstream(pki: &Pki, router: Router) -> SocketAddr {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(&pki.ca).unwrap())
        .unwrap();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let chain = CertificateDer::pem_slice_iter(pki.server.0.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(pki.server.1.as_bytes()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, router) = (acceptor.clone(), router.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let (_drain_tx, drain) = tokio::sync::watch::channel(false);
                if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                    let _ = wafi_http::h2::server::serve(
                        tls,
                        &[],
                        wafi_http::h2::server::H2ServerConfig::default(),
                        drain,
                        wafi_http::h2::server::NoopH2Hooks,
                        move |req| {
                            let router = router.clone();
                            async move {
                                let (parts, body) = req.into_parts();
                                let req =
                                    http::Request::from_parts(parts, wafi_http::Body::new(body));
                                router.call(req).await
                            }
                        },
                    )
                    .await;
                } else {
                    let _ = wafi_http::h1::server::serve(
                        tls,
                        wafi_http::buf::ConnBuf::new(),
                        wafi_http::h1::server::ServerConfig::default(),
                        drain,
                        wafi_http::h1::server::NoopHooks,
                        move |req| {
                            let router = router.clone();
                            async move {
                                let (parts, body) = req.into_parts();
                                let req =
                                    http::Request::from_parts(parts, wafi_http::Body::from(body));
                                router.call(req).await
                            }
                        },
                    )
                    .await;
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn speaks_mutual_tls_to_upstreams() {
    let dir = temp_dir();
    let pki = pki(&dir);
    let up = mtls_upstream(&pki, echo()).await;
    let (cert, key, ca) = (&pki.client.0, &pki.client.1, &pki.ca);
    let api_key = write(&dir, "api-key", "over-mtls");
    // A certificate the upstream does not trust, until it is renewed.
    let stranger = rcgen::generate_simple_self_signed(vec!["gateway".to_string()]).unwrap();
    let rotate_cert = write(&dir, "rotate.pem", &stranger.cert.pem());
    let rotate_key = write(&dir, "rotate.key", &stranger.signing_key.serialize_pem());
    let gw = gateway(&format!(
        r#"
[[sites]]
hosts = ["mtls.test"]
kind = "proxy"
upstreams = ["https://{up}"]
upstream_tls = {{ cert_file = "{cert}", key_file = "{key}", ca_file = "{ca}" }}
upstream_auth = {{ kind = "api_key", key_file = "{api_key}" }}


[[sites]]
hosts = ["nocert.test"]
kind = "proxy"
upstreams = ["https://{up}"]
upstream_tls = {{ ca_file = "{ca}" }}

[[sites]]
hosts = ["noca.test"]
kind = "proxy"
upstreams = ["https://{up}"]

[[sites]]
hosts = ["rotate.test"]
kind = "proxy"
upstreams = ["https://{up}"]
upstream_tls = {{ cert_file = "{rotate_cert}", key_file = "{rotate_key}", ca_file = "{ca}" }}
"#
    ))
    .await;
    let (status, seen) = get(&gw, "mtls.test", "/hello", &[]).await;
    assert_eq!(status, 200, "{seen}");
    assert_eq!(seen["uri"], "/hello");
    assert_eq!(seen["authorization"], json!(["Bearer over-mtls"]));
    // Without a client certificate the upstream refuses the handshake;
    // without the private CA the gateway refuses the upstream.
    assert_eq!(get(&gw, "nocert.test", "/", &[]).await.0, 502);
    assert_eq!(get(&gw, "noca.test", "/", &[]).await.0, 502);

    // Renewed certificate files are picked up without a reload.
    assert_eq!(get(&gw, "rotate.test", "/", &[]).await.0, 502);
    std::fs::copy(cert, dir.join("rotate.pem")).unwrap();
    std::fs::copy(key, dir.join("rotate.key")).unwrap();
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(get(&gw, "rotate.test", "/", &[]).await.0, 200);
    // Files that do not load leave the working certificate in use.
    std::fs::write(dir.join("rotate.pem"), "half written").unwrap();
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(get(&gw, "rotate.test", "/", &[]).await.0, 200);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn keeps_the_gateways_own_credentials_from_upstreams() {
    let up = serve(echo()).await;
    let gw = gateway(&format!(
        "[[sites]]\nhosts = [\"app.test\"]\nkind = \"proxy\"\nupstreams = [\"http://{up}\"]\n\n  [sites.auth]\n"
    ))
    .await;
    let bearer = format!("Bearer {}", gw.secret);
    let (status, seen) = get(&gw, "app.test", "/", &[("authorization", &bearer)]).await;
    assert_eq!(status, 200);
    assert_eq!(
        seen["authorization"],
        json!([]),
        "the key stays at the gateway"
    );
    assert_eq!(
        seen["principal"].as_array().unwrap().len(),
        1,
        "the caller is named"
    );
    let (status, seen) = get(&gw, "app.test", "/", &[("api-key", &gw.secret)]).await;
    assert_eq!(status, 200);
    assert_eq!(seen["api-key"], json!([]));
}

fn b64(bytes: impl AsRef<[u8]>) -> String {
    wafi_common::base64::encode_url(bytes)
}

/// A JWT's header and claims.
fn jwt(token: &str) -> (Value, Value) {
    let mut parts = token.split('.');
    let mut part = || -> Value {
        let raw = wafi_common::base64::decode_url(parts.next().unwrap()).unwrap();
        serde_json::from_slice(&raw).unwrap()
    };
    (part(), part())
}

/// Whether an ES256 JWT is signed by the key at `point` (uncompressed).
fn signed_by(token: &str, point: &[u8]) -> bool {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
    let (input, sig) = token.rsplit_once('.').unwrap();
    let sig = wafi_common::base64::decode_url(sig).unwrap();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(input.as_bytes(), &sig)
        .is_ok()
}

/// The point of an EC JWK.
fn jwk_point(jwk: &Value) -> Vec<u8> {
    let coordinate = |k: &str| wafi_common::base64::decode_url(jwk[k].as_str().unwrap()).unwrap();
    [vec![4u8], coordinate("x"), coordinate("y")].concat()
}

#[tokio::test]
async fn authenticates_to_token_endpoints_with_signed_assertions() {
    let up = serve(echo()).await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let idp = token_endpoint(seen.clone()).await;
    let dir = temp_dir();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["gateway".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let key_file = write(&dir, "client.key", &key.serialize_pem());
    let cert_file = write(&dir, "client.pem", &cert.pem());
    let gw = gateway(&format!(
        r#"
[[sites]]
hosts = ["jwt.test"]
kind = "proxy"
upstreams = ["http://{up}"]
upstream_auth = {{ kind = "oauth", token_url = "http://{idp}/token", client_id = "signer", client_auth = "private_key_jwt", private_key_file = "{key_file}", certificate_file = "{cert_file}", key_id = "k1" }}
"#
    ))
    .await;
    let (status, body) = get(&gw, "jwt.test", "/", &[]).await;
    assert_eq!(status, 200);
    assert!(
        body["authorization"][0]
            .as_str()
            .unwrap()
            .starts_with("Bearer signer-")
    );

    let request = seen.lock().unwrap()[0].clone();
    assert_eq!(request.authorization, None, "no secret anywhere");
    let form: HashMap<String, String> = request.form.into_iter().collect();
    assert_eq!(form["client_id"], "signer");
    assert_eq!(
        form["client_assertion_type"],
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    );
    assert!(!form.contains_key("client_secret"));
    let assertion = &form["client_assertion"];
    assert!(signed_by(assertion, key.public_key_raw()));
    let (header, claims) = jwt(assertion);
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["kid"], "k1");
    use aws_lc_rs::digest;
    let der = cert.der();
    assert_eq!(
        header["x5t"],
        b64(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, der))
    );
    assert_eq!(
        header["x5t#S256"],
        b64(digest::digest(&digest::SHA256, der))
    );
    assert_eq!(claims["iss"], "signer");
    assert_eq!(claims["sub"], "signer");
    assert_eq!(claims["aud"], format!("http://{idp}/token"));
    assert_eq!(
        claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(),
        300
    );
    assert!(claims["jti"].as_str().is_some_and(|j| j.len() >= 16));
    std::fs::remove_dir_all(dir).unwrap();
}

/// A DPoP proof's header and claims, checked against its own key.
fn proof(headers: &HeaderMap) -> (Value, Value) {
    let proof = headers["dpop"].to_str().unwrap();
    let (header, claims) = jwt(proof);
    assert_eq!(header["typ"], "dpop+jwt");
    assert_eq!(header["alg"], "ES256");
    assert!(
        signed_by(proof, &jwk_point(&header["jwk"])),
        "signed by its key"
    );
    (header, claims)
}

#[tokio::test]
async fn binds_tokens_with_dpop() {
    // The token endpoint asks for a nonce first; then binds the token to
    // the proof's key.
    let bound_to: Arc<Mutex<Option<Value>>> = Arc::default();
    let idp = {
        let bound_to = bound_to.clone();
        serve(Router::new().route(
            "/token",
            post(move |uri: Uri, headers: HeaderMap| {
                let bound_to = bound_to.clone();
                async move {
                    let (header, claims) = proof(&headers);
                    assert_eq!(claims["htm"], "POST");
                    assert!(claims["htu"].as_str().unwrap().ends_with(uri.path()));
                    assert!(claims.get("ath").is_none());
                    if claims["nonce"] != "as-1" {
                        return (
                            StatusCode::BAD_REQUEST,
                            [("dpop-nonce", "as-1")],
                            Json(json!({"error": "use_dpop_nonce"})),
                        );
                    }
                    *bound_to.lock().unwrap() = Some(header["jwk"].clone());
                    (
                        StatusCode::OK,
                        [("cache-control", "no-store")],
                        Json(json!({"access_token": "bound-1", "token_type": "DPoP", "expires_in": 3600})),
                    )
                }
            }),
        ))
        .await
    };
    // The upstream checks the proof (method, URL, token hash, key) and asks
    // for a nonce of its own.
    let attempts = Arc::new(AtomicUsize::new(0));
    let up = {
        let (bound_to, attempts) = (bound_to.clone(), attempts.clone());
        serve(Router::new().fallback(
            move |method: http::Method, uri: Uri, headers: HeaderMap| {
                let (bound_to, attempts) = (bound_to.clone(), attempts.clone());
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(headers["authorization"], "DPoP bound-1");
                    let (header, claims) = proof(&headers);
                    assert_eq!(
                        Some(&header["jwk"]),
                        bound_to.lock().unwrap().as_ref(),
                        "the key the token is bound to"
                    );
                    assert_eq!(claims["htm"], method.as_str());
                    let htu = claims["htu"].as_str().unwrap();
                    assert!(htu.ends_with(uri.path()) && !htu.contains('?'), "{htu}");
                    use aws_lc_rs::digest;
                    assert_eq!(
                        claims["ath"],
                        b64(digest::digest(&digest::SHA256, b"bound-1"))
                    );
                    if claims["nonce"] != "rs-1" {
                        return (
                            StatusCode::UNAUTHORIZED,
                            [
                                ("www-authenticate", "DPoP error=\"use_dpop_nonce\""),
                                ("dpop-nonce", "rs-1"),
                            ],
                            "nonce please",
                        );
                    }
                    (StatusCode::OK, [("x-ok", "1"), ("x-ok2", "1")], "ok")
                }
            },
        ))
        .await
    };
    let dir = temp_dir();
    let secret = write(&dir, "secret", "s");
    let gw = gateway(&format!(
        r#"
[[sites]]
hosts = ["dpop.test"]
kind = "proxy"
upstreams = ["http://{up}"]
upstream_auth = {{ kind = "oauth", token_url = "http://{idp}/token", client_id = "c", client_secret_file = "{secret}", dpop = true }}
"#
    ))
    .await;
    let response = reqwest::Client::new()
        .get(format!("http://{}/data?x=1", gw.addr))
        .header("host", "dpop.test")
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        200,
        "sent again with the upstream's nonce"
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    // The nonce is kept for the next requests.
    let (status, _) = get(&gw, "dpop.test", "/more", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    std::fs::remove_dir_all(dir).unwrap();
}
