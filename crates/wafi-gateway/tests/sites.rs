//! Host-based sites: reverse proxy behaviour (headers, redirects, failover,
//! limits, WAF, streaming, WebSocket) and HTTP->HTTPS redirect.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, StatusCode};
use serde_json::{Value, json};
use wafi_auth::keys::KeyStore;
use wafi_core::config::{Config, Site, SiteKind, SiteRoute};
use wafi_core::public_router;
use wafi_core::waf::{WafConfig, WafMode};
use wafi_gateway::{Settings, build};
use wafi_http::router::IntoResponse;

async fn serve(router: wafi_http::router::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

/// Upstream app: echoes what it received; also redirects, streams, and
/// speaks WebSocket.
async fn upstream(name: &'static str) -> SocketAddr {
    let echo = move |method: http::Method,
                     uri: http::Uri,
                     headers: HeaderMap,
                     body: bytes::Bytes| async move {
        let h: serde_json::Map<String, Value> = headers
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    Value::String(v.to_str().unwrap_or("").into()),
                )
            })
            .collect();
        wafi_http::router::Json(
            json!({"upstream": name, "method": method.as_str(), "uri": uri.to_string(), "headers": h,
            "body": String::from_utf8_lossy(&body)}),
        )
    };
    let redirect = || async { (StatusCode::FOUND, [("location", "/elsewhere")]) };
    let stream = || async {
        let s = futures_util::stream::unfold(0, |i| async move {
            if i == 3 {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
            Some((
                Ok::<_, std::io::Error>(bytes::Bytes::from(format!("data: {i}\n\n"))),
                i + 1,
            ))
        });
        (
            [("content-type", "text/event-stream")],
            wafi_http::Body::from_stream(s),
        )
    };
    let ws = |mut req: wafi_http::router::Request| async move {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{
            Message, handshake::derive_accept_key, protocol::Role,
        };
        let key = req
            .headers()
            .get("sec-websocket-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let accept = derive_accept_key(key.as_bytes());
        let on_upgrade = req
            .extensions_mut()
            .remove::<wafi_http::h1::server::OnUpgrade>();
        tokio::spawn(async move {
            let Some(u) = on_upgrade else { return };
            let Ok(io) = u.upgraded().await else { return };
            let mut socket =
                tokio_tungstenite::WebSocketStream::from_raw_socket(io, Role::Server, None).await;
            while let Some(Ok(msg)) = socket.next().await {
                if let Message::Text(t) = msg {
                    let _ = socket.send(Message::Text(format!("echo:{t}").into())).await;
                }
            }
        });
        http::Response::builder()
            .status(http::StatusCode::SWITCHING_PROTOCOLS)
            .header(http::header::CONNECTION, "upgrade")
            .header(http::header::UPGRADE, "websocket")
            .header("sec-websocket-accept", accept)
            .body(wafi_http::Body::empty())
            .unwrap()
    };
    serve(
        wafi_http::router::Router::new()
            .route("/redirect", wafi_http::router::get(redirect))
            .route("/stream", wafi_http::router::get(stream))
            .route("/ws", wafi_http::router::get(ws))
            .fallback(echo),
    )
    .await
}

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

fn waf() -> WafConfig {
    WafConfig {
        mode: WafMode::Block,
        rules: vec![
            repo("deploy/gateway/waf/wafi-engine.conf"),
            repo("third_party/coreruleset/crs-setup.conf.example"),
            repo("deploy/gateway/waf/wafi-before-crs.conf"),
            repo("third_party/coreruleset/rules/*.conf"),
        ],
    }
}

fn proxy_site(
    host: &str,
    upstreams: Vec<String>,
    routes: Vec<SiteRoute>,
    waf: Option<WafMode>,
) -> Site {
    Site {
        hosts: vec![host.into()],
        kind: SiteKind::proxy(),
        upstreams,
        routes,
        waf,
        max_body_bytes: Some(4096),
        ..Default::default()
    }
}

async fn gateway(config: Config) -> SocketAddr {
    let app = build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
    serve(public_router(app)).await
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

#[tokio::test]
async fn dispatches_by_host() {
    let up = upstream("app").await;
    let gw = gateway(Config {
        sites: vec![
            Site {
                hosts: vec!["llm.test".into()],
                kind: SiteKind::new("llm"),
                upstreams: vec![],
                routes: vec![],
                waf: None,
                max_body_bytes: None,
                ..Default::default()
            },
            proxy_site("app.test", vec![format!("http://{up}")], vec![], None),
        ],
        ..Config::default()
    })
    .await;
    let c = client();
    let llm = c
        .get(format!("http://{gw}/healthz"))
        .header("host", "llm.test")
        .send()
        .await
        .unwrap();
    assert_eq!(llm.text().await.unwrap(), "ok");
    let app: Value = c
        .get(format!("http://{gw}/healthz"))
        .header("host", "app.test")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(app["upstream"], "app", "same path goes to the proxy site");
    let unknown = c
        .get(format!("http://{gw}/"))
        .header("host", "evil.test")
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status(), 421);
}

#[tokio::test]
async fn proxies_requests_faithfully() {
    let up = upstream("app").await;
    let gw = gateway(Config {
        sites: vec![proxy_site(
            "app.test",
            vec![format!("http://{up}")],
            vec![],
            None,
        )],
        ..Config::default()
    })
    .await;
    let resp = client()
        .post(format!("http://{gw}/api/items?page=2&q=a%20b"))
        .header("host", "app.test")
        .header("x-forwarded-for", "6.6.6.6")
        .header("x-custom", "kept")
        .header("connection", "x-drop-me")
        .header("x-drop-me", "secret")
        .header("x-forwarded-port", "6666")
        .header("x-original-url", "/admin")
        .header("x-forwarded-client-cert", "Hash=forged")
        .body("payload")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().contains_key("strict-transport-security"));
    assert!(
        !resp.headers().contains_key("content-security-policy"),
        "proxied apps keep their own CSP"
    );
    let echo: Value = resp.json().await.unwrap();
    assert_eq!(echo["method"], "POST");
    assert_eq!(echo["uri"], "/api/items?page=2&q=a%20b");
    assert_eq!(echo["body"], "payload");
    let h = &echo["headers"];
    assert_eq!(h["host"], "app.test", "original Host is preserved");
    assert_eq!(
        h["x-forwarded-for"], "127.0.0.1",
        "client-supplied X-Forwarded-For is replaced"
    );
    assert_eq!(h["x-forwarded-host"], "app.test");
    assert_eq!(h["x-forwarded-proto"], "http");
    assert_eq!(h["x-custom"], "kept");
    assert!(
        h.get("x-drop-me").is_none(),
        "headers listed in Connection are hop-by-hop"
    );
    for forged in [
        "x-forwarded-port",
        "x-original-url",
        "x-forwarded-client-cert",
    ] {
        assert!(
            h.get(forged).is_none(),
            "{forged} from the client reached the upstream"
        );
    }

    let redirect = client()
        .get(format!("http://{gw}/redirect"))
        .header("host", "app.test")
        .send()
        .await
        .unwrap();
    assert_eq!(
        redirect.status(),
        302,
        "upstream redirects are passed to the client, not followed"
    );
    assert_eq!(redirect.headers()["location"], "/elsewhere");
}

#[tokio::test]
async fn routes_by_path_and_fails_over() {
    let api = upstream("api").await;
    let web = upstream("web").await;
    let dead = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let gw = gateway(Config {
        sites: vec![proxy_site(
            "app.test",
            vec![format!("http://{web}")],
            vec![SiteRoute {
                path: "/api/".into(),
                upstreams: vec![format!("http://{dead}"), format!("http://{api}")],
                ..Default::default()
            }],
            None,
        )],
        ..Config::default()
    })
    .await;
    let c = client();
    for _ in 0..6 {
        let v: Value = c
            .get(format!("http://{gw}/api/x"))
            .header("host", "app.test")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(v["upstream"], "api");
    }
    let v: Value = c
        .get(format!("http://{gw}/index"))
        .header("host", "app.test")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["upstream"], "web");
}

#[tokio::test]
async fn strips_route_prefixes_when_asked() {
    let api = upstream("api").await;
    let web = upstream("web").await;
    let gw = gateway(Config {
        sites: vec![proxy_site(
            "app.test",
            vec![format!("http://{web}")],
            vec![
                SiteRoute {
                    path: "/api/".into(),
                    upstreams: vec![format!("http://{api}")],
                    strip_prefix: true,
                    ..Default::default()
                },
                // A path on the upstream: /v2/x -> /internal/v2/x.
                SiteRoute {
                    path: "/v2".into(),
                    upstreams: vec![format!("http://{api}/internal")],
                    ..Default::default()
                },
                SiteRoute {
                    path: "/sock/".into(),
                    upstreams: vec![format!("http://{api}")],
                    strip_prefix: true,
                    ..Default::default()
                },
            ],
            None,
        )],
        ..Config::default()
    })
    .await;
    let c = client();
    let get = |path: &str| {
        let c = c.clone();
        let url = format!("http://{gw}{path}");
        async move {
            c.get(url)
                .header("host", "app.test")
                .header("x-forwarded-prefix", "/evil")
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };
    let v = get("/api/users/7?q=1").await;
    assert_eq!(v["upstream"], "api");
    assert_eq!(v["uri"], "/users/7?q=1");
    assert_eq!(v["headers"]["x-forwarded-prefix"], "/api");
    assert_eq!(get("/api/").await["uri"], "/");
    let v = get("/v2/x").await;
    assert_eq!(
        v["uri"], "/internal/v2/x",
        "the path is kept without strip_prefix"
    );
    assert!(
        v["headers"].get("x-forwarded-prefix").is_none(),
        "client-supplied X-Forwarded-Prefix is dropped"
    );
    assert_eq!(get("/apix").await["upstream"], "web");

    // WebSocket upgrades go to the stripped path too (/sock/ws -> /ws).
    let mut request =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!(
            "ws://{gw}/sock/ws"
        ))
        .unwrap();
    request
        .headers_mut()
        .insert("host", "app.test".parse().unwrap());
    let (mut ws, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.status(), 101);
    ws.send(tokio_tungstenite::tungstenite::Message::Text("hi".into()))
        .await
        .unwrap();
    let reply = ws.next().await.unwrap().unwrap();
    assert_eq!(reply.into_text().unwrap().as_str(), "echo:hi");
}

#[tokio::test]
async fn enforces_body_limit_and_site_waf() {
    let up = upstream("app").await;
    let gw = gateway(Config {
        waf: Some(waf()),
        sites: vec![
            proxy_site(
                "block.test",
                vec![format!("http://{up}")],
                vec![],
                Some(WafMode::Block),
            ),
            proxy_site(
                "detect.test",
                vec![format!("http://{up}")],
                vec![],
                Some(WafMode::Detect),
            ),
            proxy_site(
                "off.test",
                vec![format!("http://{up}")],
                vec![],
                Some(WafMode::Off),
            ),
        ],
        ..Config::default()
    })
    .await;
    let c = client();
    let attack = json!({"q": "1' UNION SELECT password FROM users--"});
    let post = |host: &'static str| {
        c.post(format!("http://{gw}/search"))
            .header("host", host)
            .json(&attack)
            .send()
    };
    assert_eq!(post("block.test").await.unwrap().status(), 403);
    assert_eq!(post("detect.test").await.unwrap().status(), 200);
    assert_eq!(post("off.test").await.unwrap().status(), 200);
    let scanner = c
        .get(format!("http://{gw}/"))
        .header("host", "block.test")
        .header("user-agent", "sqlmap/1.7")
        .send()
        .await
        .unwrap();
    assert_eq!(scanner.status(), 403);
    let big = c
        .post(format!("http://{gw}/upload"))
        .header("host", "off.test")
        .body(vec![b'x'; 10_000])
        .send()
        .await
        .unwrap();
    assert_eq!(big.status(), 413);
}

#[tokio::test]
async fn compressed_bodies_are_inspected_decoded() {
    use std::io::Write;
    let up = upstream("app").await;
    // CRS refuses Content-Encoding on requests (920450); sites that accept
    // compressed uploads lift that, and then the body must still be read.
    let dir = std::env::temp_dir().join(format!("wafi-coding-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let lift = dir.join("allow-compressed.conf");
    std::fs::write(&lift, "SecRuleRemoveById 920450\n").unwrap();
    let mut waf = waf();
    waf.rules.push(lift);
    let gw = gateway(Config {
        waf: Some(waf),
        sites: vec![
            proxy_site(
                "block.test",
                vec![format!("http://{up}")],
                vec![],
                Some(WafMode::Block),
            ),
            proxy_site(
                "off.test",
                vec![format!("http://{up}")],
                vec![],
                Some(WafMode::Off),
            ),
        ],
        ..Config::default()
    })
    .await;
    let gzip = |data: &[u8]| {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    };
    let c = client();
    let post = |host: &'static str, coding: &'static str, body: Vec<u8>| {
        c.post(format!("http://{gw}/search"))
            .header("host", host)
            .header("content-type", "application/json")
            .header("content-encoding", coding)
            .body(body)
            .send()
    };
    let attack = br#"{"q": "1' UNION SELECT password FROM users--"}"#;
    // Compressing an attack does not hide it from the WAF.
    let r = post("block.test", "gzip", gzip(attack)).await.unwrap();
    assert_eq!(r.status(), 403);
    // Harmless compressed bodies reach the upstream as they were sent.
    let harmless = gzip(br#"{"q": "shoes"}"#);
    let r = post("block.test", "gzip", harmless.clone()).await.unwrap();
    assert_eq!(r.status(), 200);
    let seen: Value = r.json().await.unwrap();
    assert_eq!(seen["headers"]["content-encoding"], "gzip");
    assert_eq!(
        seen["headers"]["content-length"],
        harmless.len().to_string()
    );
    // What cannot be decoded cannot be inspected: refused where the WAF is on.
    let r = post("block.test", "compress", attack.to_vec())
        .await
        .unwrap();
    assert_eq!(r.status(), 415);
    let r = post("block.test", "gzip", attack.to_vec()).await.unwrap();
    assert_eq!(r.status(), 400);
    // A body that expands past the site's limit (4 KiB) is too large.
    let r = post("block.test", "gzip", gzip(&[b'a'; 100_000]))
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
    // Sites without inspection pass bodies through untouched.
    let r = post("off.test", "compress", attack.to_vec()).await.unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn streams_responses_incrementally() {
    let up = upstream("app").await;
    let gw = gateway(Config {
        sites: vec![proxy_site(
            "app.test",
            vec![format!("http://{up}")],
            vec![],
            None,
        )],
        ..Config::default()
    })
    .await;
    let resp = client()
        .get(format!("http://{gw}/stream"))
        .header("host", "app.test")
        .send()
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let mut chunks = resp.bytes_stream();
    let first = chunks.next().await.unwrap().unwrap();
    assert_eq!(&first[..], b"data: 0\n\n");
    assert!(
        started.elapsed() < Duration::from_millis(600),
        "first event must not wait for the whole stream"
    );
    let mut rest = Vec::new();
    while let Some(c) = chunks.next().await {
        rest.extend_from_slice(&c.unwrap());
    }
    assert_eq!(String::from_utf8(rest).unwrap(), "data: 1\n\ndata: 2\n\n");
}

#[tokio::test]
async fn proxies_websockets() {
    let up = upstream("app").await;
    let gw = gateway(Config {
        sites: vec![proxy_site(
            "app.test",
            vec![format!("http://{up}")],
            vec![],
            None,
        )],
        ..Config::default()
    })
    .await;
    let mut request =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(format!(
            "ws://{gw}/ws"
        ))
        .unwrap();
    request
        .headers_mut()
        .insert("host", "app.test".parse().unwrap());
    let (mut ws, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.status(), 101);
    for i in 0..3 {
        ws.send(tokio_tungstenite::tungstenite::Message::Text(
            format!("m{i}").into(),
        ))
        .await
        .unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        assert_eq!(reply.into_text().unwrap().as_str(), format!("echo:m{i}"));
    }
    ws.close(None).await.unwrap();
}

#[tokio::test]
async fn redirects_http_to_https() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(wafi_core::edge::serve_redirect(
        listener,
        443,
        None,
        std::future::pending(),
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let resp = client()
        .get(format!("http://{addr}/a/b?c=d"))
        .header("host", "app.test:80")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 308);
    assert_eq!(resp.headers()["location"], "https://app.test/a/b?c=d");
    let bad = client()
        .get(format!("http://{addr}/"))
        .header("host", "evil\"host")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
}

#[tokio::test]
async fn http2_clients_keep_body_and_host_on_proxy_sites() {
    // HTTP/2 needs neither Content-Length nor Host; the body must still be
    // forwarded and upstreams must still see the site's name.
    let up = upstream("app").await;
    let gw = gateway(Config {
        sites: vec![proxy_site(
            "app.test",
            vec![format!("http://{up}")],
            vec![],
            None,
        )],
        ..Config::default()
    })
    .await;
    let stream = tokio::net::TcpStream::connect(gw).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .unwrap();
    tokio::spawn(connection);
    let body = http_body_util::StreamBody::new(futures_util::stream::iter(vec![
        Ok::<_, std::io::Error>(hyper::body::Frame::data(bytes::Bytes::from_static(
            b"streamed ",
        ))),
        Ok(hyper::body::Frame::data(bytes::Bytes::from_static(b"body"))),
    ]));
    let request = hyper::Request::builder()
        .method("POST")
        .uri("http://app.test/echo")
        .body(body)
        .unwrap();
    assert!(request.headers().get("content-length").is_none());
    let response = sender.send_request(request).await.unwrap();
    assert_eq!(response.status(), 200);
    let bytes = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    let echo: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(echo["body"], "streamed body");
    assert_eq!(echo["headers"]["host"], "app.test");
}

#[tokio::test]
async fn serves_static_files() {
    let dir = std::env::temp_dir().join(format!("wafi-static-{}", std::process::id()));
    let root = dir.join("www");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("index.html"), "<h1>home</h1>").unwrap();
    std::fs::write(root.join("app.js"), "console.log('wafi');").unwrap();
    std::fs::write(root.join("sub/page.html"), "<p>sub</p>").unwrap();
    std::fs::write(dir.join("secret.txt"), "TOP-SECRET").unwrap();
    let up = upstream("app").await;
    let gw = gateway(Config {
        sites: vec![
            Site {
                hosts: vec!["spa.test".into()],
                kind: SiteKind::static_files(),
                root: Some(root.clone()),
                spa: true,
                ..Default::default()
            },
            Site {
                hosts: vec!["mix.test".into()],
                kind: SiteKind::proxy(),
                upstreams: vec![format!("http://{up}")],
                routes: vec![SiteRoute {
                    path: "/static/".into(),
                    root: Some(root.clone()),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Config::default()
    })
    .await;
    let get = |host: &'static str, path: &str| {
        client()
            .get(format!("http://{gw}{path}"))
            .header("host", host)
            .send()
    };
    let r = get("spa.test", "/").await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "<h1>home</h1>");
    let r = get("spa.test", "/app.js").await.unwrap();
    assert!(
        r.headers()["content-type"]
            .to_str()
            .unwrap()
            .contains("javascript")
    );
    assert_eq!(
        get("spa.test", "/sub/page.html")
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "<p>sub</p>"
    );
    // Single-page app: unknown paths get the index.
    assert_eq!(
        get("spa.test", "/orders/42")
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "<h1>home</h1>"
    );
    // Nothing outside the root, however the path is spelled.
    for path in [
        "/../secret.txt",
        "/%2e%2e/secret.txt",
        "/sub/..%2f..%2fsecret.txt",
        "/%2e%2e%5csecret.txt",
    ] {
        let body = get("spa.test", path).await.unwrap().text().await.unwrap();
        assert!(!body.contains("TOP-SECRET"), "{path} escaped the root");
    }
    let post = client()
        .post(format!("http://{gw}/"))
        .header("host", "spa.test")
        .send()
        .await
        .unwrap();
    assert_eq!(post.status(), 405);
    let range = client()
        .get(format!("http://{gw}/app.js"))
        .header("host", "spa.test")
        .header("range", "bytes=0-6")
        .send()
        .await
        .unwrap();
    assert_eq!(range.status(), 206);
    assert_eq!(range.text().await.unwrap(), "console");
    // A route of files next to proxied paths, prefix taken off.
    assert_eq!(
        get("mix.test", "/static/app.js")
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "console.log('wafi');"
    );
    let proxied: Value = get("mix.test", "/api/x")
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(proxied["upstream"], "app");
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn compresses_responses_when_asked() {
    use std::io::Read;
    let up = upstream("app").await;
    let mut compressed = proxy_site("zip.test", vec![format!("http://{up}")], vec![], None);
    compressed.compress = true;
    let plain = proxy_site("plain.test", vec![format!("http://{up}")], vec![], None);
    let gw = gateway(Config {
        sites: vec![compressed, plain],
        ..Config::default()
    })
    .await;
    let get = |host: &'static str, path: &'static str, encoding: Option<&'static str>| {
        let mut request = client()
            .get(format!("http://{gw}{path}"))
            .header("host", host);
        if let Some(e) = encoding {
            request = request.header("accept-encoding", e);
        }
        request.send()
    };
    let r = get("zip.test", "/echo", Some("gzip")).await.unwrap();
    assert_eq!(r.headers()["content-encoding"], "gzip");
    let mut json = String::new();
    flate2::read::GzDecoder::new(&r.bytes().await.unwrap()[..])
        .read_to_string(&mut json)
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&json).unwrap()["upstream"],
        "app"
    );
    let r = get("zip.test", "/echo", Some("br, zstd")).await.unwrap();
    assert!(matches!(
        r.headers()["content-encoding"].to_str().unwrap(),
        "br" | "zstd"
    ));
    // Not without asking, not on other sites, not event streams.
    assert!(
        !get("zip.test", "/echo", None)
            .await
            .unwrap()
            .headers()
            .contains_key("content-encoding")
    );
    assert!(
        !get("plain.test", "/echo", Some("gzip"))
            .await
            .unwrap()
            .headers()
            .contains_key("content-encoding")
    );
    let stream = get("zip.test", "/stream", Some("gzip")).await.unwrap();
    assert!(!stream.headers().contains_key("content-encoding"));
    assert!(stream.text().await.unwrap().contains("data: 2"));
}

#[tokio::test]
async fn health_checks_take_failing_upstreams_out() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let good = upstream("good").await;
    let healthy = Arc::new(AtomicBool::new(false));
    let flag = healthy.clone();
    let flaky = serve(
        wafi_http::router::Router::new()
            .route(
                "/health",
                wafi_http::router::get(move || {
                    let ok = flag.load(Ordering::SeqCst);
                    async move {
                        if ok {
                            StatusCode::OK
                        } else {
                            StatusCode::SERVICE_UNAVAILABLE
                        }
                    }
                }),
            )
            .fallback(|| async { wafi_http::router::Json(json!({"upstream": "flaky"})) }),
    )
    .await;
    let mut site = proxy_site(
        "hc.test",
        vec![format!("http://{good}"), format!("http://{flaky}")],
        vec![],
        None,
    );
    site.health_check = Some(
        toml::from_str("path = \"/health\"\ninterval_secs = 1\nfails = 1\npasses = 1\n").unwrap(),
    );
    let gw = build(Settings::new(
        Config {
            sites: vec![site],
            ..Config::default()
        },
        KeyStore::from_entries(vec![]),
    ))
    .unwrap();
    let app = gw.app.clone();
    for site in app.sites.all() {
        tokio::spawn(wafi_core::sites::health_checks(
            wafi_http::client::Client::new(),
            site,
            app.metrics.upstream_healthy.clone(),
        ));
    }
    let gw = serve(public_router(gw)).await;
    let who = || async {
        let r: Value = client()
            .get(format!("http://{gw}/x"))
            .header("host", "hc.test")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        r["upstream"].as_str().unwrap().to_string()
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    for _ in 0..6 {
        assert_eq!(who().await, "good", "a failing upstream got traffic");
    }
    healthy.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut seen = std::collections::HashSet::new();
    for _ in 0..6 {
        seen.insert(who().await);
    }
    assert!(
        seen.contains("flaky"),
        "a recovered upstream got no traffic: {seen:?}"
    );
}

#[tokio::test]
async fn forward_auth_guards_sites() {
    use std::sync::{Arc, Mutex};
    let up = upstream("app").await;
    // Auth service: the "session=good" cookie is alice; anything else goes
    // to the login page. Records what it was asked.
    let seen: Arc<Mutex<Vec<HeaderMap>>> = Arc::default();
    let auth = {
        let seen = seen.clone();
        serve(wafi_http::router::Router::new().route(
            "/verify",
            wafi_http::router::get(move |headers: HeaderMap| {
                let seen = seen.clone();
                async move {
                    seen.lock().unwrap().push(headers.clone());
                    let good = headers
                        .get("cookie")
                        .is_some_and(|c| c.to_str().unwrap().contains("session=good"));
                    if good {
                        (StatusCode::OK, [("remote-user", "alice")], "").into_response()
                    } else {
                        let back = headers["x-forwarded-uri"].to_str().unwrap().to_string();
                        (
                            StatusCode::FOUND,
                            [("location", format!("https://auth.test/login?rd={back}"))],
                            "please sign in",
                        )
                            .into_response()
                    }
                }
            }),
        ))
        .await
    };
    let site = |auth_url: String| Site {
        forward_auth: Some(wafi_core::config::ForwardAuth {
            url: auth_url,
            copy_headers: vec!["Remote-User".into()],
            exclude_paths: vec!["/public/".into()],
            timeout_ms: 2000,
        }),
        ..proxy_site("app.test", vec![format!("http://{up}")], vec![], None)
    };
    let gw = gateway(Config {
        sites: vec![site(format!("http://{auth}/verify"))],
        ..Config::default()
    })
    .await;
    let c = client();
    let send = |method: reqwest::Method, path: &str, cookie: Option<&str>| {
        let mut r = c
            .request(method, format!("http://{gw}{path}"))
            .header("host", "app.test")
            .header("remote-user", "admin");
        if let Some(cookie) = cookie {
            r = r.header("cookie", cookie);
        }
        r.send()
    };

    // No session: the auth service's answer, and the upstream is not asked.
    let resp = send(reqwest::Method::POST, "/private/x?y=1", None)
        .await
        .unwrap();
    assert_eq!(resp.status(), 302);
    assert_eq!(
        resp.headers()["location"],
        "https://auth.test/login?rd=/private/x?y=1"
    );
    assert_eq!(resp.text().await.unwrap(), "please sign in");
    {
        let asked = seen.lock().unwrap();
        let h = asked.last().unwrap();
        assert_eq!(h["x-forwarded-method"], "POST");
        assert_eq!(h["x-forwarded-host"], "app.test");
        assert_eq!(h["x-forwarded-for"], "127.0.0.1");
        assert!(
            h.get("remote-user").is_none(),
            "spoofed identity is not shown to the service"
        );
    }

    // Signed in: the upstream gets the identity from the service only.
    let v: Value = send(reqwest::Method::GET, "/private/x", Some("session=good"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["uri"], "/private/x");
    assert_eq!(v["headers"]["remote-user"], "alice");

    // Excluded paths need no session, and carry no client-made identity.
    let v: Value = send(reqwest::Method::GET, "/public/logo.png", None)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["uri"], "/public/logo.png");
    assert!(v["headers"].get("remote-user").is_none());
    for sneaky in [
        "/public/../private",
        "/public/..;/private",
        "/public/%2e%2e/private",
    ] {
        let resp = send(reqwest::Method::GET, sneaky, None).await.unwrap();
        assert_eq!(resp.status(), 302, "{sneaky}");
    }

    // The service down: closed, not open.
    let dead = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let gw = gateway(Config {
        sites: vec![site(format!("http://{dead}/verify"))],
        ..Config::default()
    })
    .await;
    let resp = client()
        .get(format!("http://{gw}/private"))
        .header("host", "app.test")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 503);
}

#[tokio::test]
async fn rejects_forged_websocket_101_accept_and_framing() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn raw_upstream(raw_response: &'static [u8]) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(raw_response).await;
                    let _ = s.shutdown().await;
                });
            }
        });
        addr
    }

    // 1. Upstream returns 101 with wrong Sec-WebSocket-Accept -> 502 (no raw tunnel!)
    let bad_accept = raw_upstream(
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n",
    )
    .await;
    // 2. Upstream returns 101 with Content-Length (RFC 9112 smuggling) -> 502!
    let framed_101 = raw_upstream(
        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nContent-Length: 5\r\n\r\n",
    )
    .await;

    let gw = gateway(Config {
        sites: vec![
            proxy_site(
                "bad-accept.test",
                vec![format!("http://{bad_accept}")],
                vec![],
                None,
            ),
            proxy_site(
                "framed.test",
                vec![format!("http://{framed_101}")],
                vec![],
                None,
            ),
        ],
        ..Config::default()
    })
    .await;

    for host in ["bad-accept.test", "framed.test"] {
        let mut s = tokio::net::TcpStream::connect(gw).await.unwrap();
        s.write_all(
            format!(
                "GET /ws HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = Vec::new();
        let mut buf = [0u8; 512];
        let n = s.read(&mut buf).await.unwrap();
        resp.extend_from_slice(&buf[..n]);
        let head = String::from_utf8_lossy(&resp);
        assert!(
            head.starts_with("HTTP/1.1 502"),
            "host={host}: expected 502 on forged/framed 101, got: {head:?}"
        );
    }
}
