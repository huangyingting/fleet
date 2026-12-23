//! Host-based sites: reverse proxy behaviour (headers, redirects, failover,
//! limits, WAF, streaming, WebSocket) and HTTP->HTTPS redirect.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use fleet_gateway::config::{Config, Site, SiteKind, SiteRoute};
use fleet_gateway::keys::KeyStore;
use fleet_gateway::waf::{WafConfig, WafMode};
use fleet_gateway::{App, public_router};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};

async fn serve(router: axum::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    addr
}

/// Upstream app: echoes what it received; also redirects, streams, and
/// speaks WebSocket.
async fn upstream(name: &'static str) -> SocketAddr {
    let echo = move |method: axum::http::Method,
                     uri: axum::http::Uri,
                     headers: HeaderMap,
                     body: axum::body::Bytes| async move {
        let h: serde_json::Map<String, Value> = headers
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    Value::String(v.to_str().unwrap_or("").into()),
                )
            })
            .collect();
        axum::Json(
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
                Ok::<_, std::io::Error>(axum::body::Bytes::from(format!("data: {i}\n\n"))),
                i + 1,
            ))
        });
        (
            [("content-type", "text/event-stream")],
            axum::body::Body::from_stream(s),
        )
    };
    let ws = |upgrade: WebSocketUpgrade| async move {
        upgrade.on_upgrade(|mut socket| async move {
            while let Some(Ok(msg)) = socket.recv().await {
                if let Message::Text(t) = msg {
                    let _ = socket.send(Message::Text(format!("echo:{t}").into())).await;
                }
            }
        })
    };
    serve(
        axum::Router::new()
            .route("/redirect", axum::routing::get(redirect))
            .route("/stream", axum::routing::get(stream))
            .route("/ws", axum::routing::get(ws))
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
            repo("deploy/gateway/waf/fleet-engine.conf"),
            repo("third_party/coreruleset/crs-setup.conf.example"),
            repo("deploy/gateway/waf/fleet-before-crs.conf"),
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
        kind: SiteKind::Proxy,
        upstreams,
        routes,
        waf,
        max_body_bytes: Some(4096),
    }
}

async fn gateway(config: Config) -> SocketAddr {
    let app = App::new(config, KeyStore::from_entries(vec![]), None, "admin".into()).unwrap();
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
                kind: SiteKind::Llm,
                upstreams: vec![],
                routes: vec![],
                waf: None,
                max_body_bytes: None,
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    tokio::spawn(fleet_gateway::edge::serve_redirect(addr, 443));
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
