//! proxy-wasm plugins in a running gateway: a plugin built with the official
//! Rust SDK (tests/plugin), and hand-written ones that misbehave.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};

use http::HeaderMap;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use wafi_core::config::{Config, SiteKind};
use wafi_core::ext::{Gateway, Product};
use wafi_core::{App, public_router};

/// The SDK plugin, built once (needs the wasm32-wasip1 target).
fn sdk_plugin() -> PathBuf {
    static BUILD: Once = Once::new();
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/plugin");
    BUILD.call_once(|| {
        let status = std::process::Command::new(env!("CARGO"))
            .args([
                "build",
                "--release",
                "--target",
                "wasm32-wasip1",
                "--manifest-path",
            ])
            .arg(dir.join("Cargo.toml"))
            .status()
            .expect("cargo");
        assert!(
            status.success(),
            "building the test plugin failed (rustup target add wasm32-wasip1)"
        );
    });
    dir.join("target/wasm32-wasip1/release/wafi_test_plugin.wasm")
}

fn install() {
    static LOGS: Once = Once::new();
    LOGS.call_once(wafi_common::util::init_logging);
    wafi_core::ext::install(Product {
        name: "wasm-test",
        about: "",
        modules: vec![&wafi_wasm::MODULE],
        default_kind: SiteKind::PROXY,
        implicit_site: false,
    });
}

async fn serve(router: wafi_http::router::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

/// Echoes what it got: path, headers, body.
async fn upstream(seen: Arc<Mutex<Vec<Value>>>) -> SocketAddr {
    let echo = move |uri: http::Uri, headers: HeaderMap, body: String| {
        let seen = seen.clone();
        async move {
            let h: serde_json::Map<String, Value> = headers
                .iter()
                .map(|(k, v)| (k.to_string(), json!(v.to_str().unwrap_or(""))))
                .collect();
            let record = json!({"uri": uri.to_string(), "headers": h, "body": body});
            seen.lock().unwrap().push(record);
            "hello from the upstream"
        }
    };
    serve(wafi_http::router::Router::new().fallback(echo)).await
}

/// Answers ticket checks: `good` is alice.
async fn ticket_service() -> SocketAddr {
    let check = |wafi_http::router::Query(q): wafi_http::router::Query<
        std::collections::HashMap<String, String>,
    >| async move {
        if q.get("ticket").map(String::as_str) == Some("good") {
            (http::StatusCode::OK, "alice")
        } else {
            (http::StatusCode::FORBIDDEN, "no")
        }
    };
    serve(wafi_http::router::Router::new().route("/check", wafi_http::router::get(check))).await
}

struct Gw {
    url: String,
    gw: Arc<Gateway>,
    http: reqwest::Client,
}

async fn gateway(plugins: &str, site_plugins: &str, upstream: SocketAddr) -> Gw {
    install();
    let text = format!(
        "admin_token_file = \"/unused\"\n{plugins}\n[[sites]]\nhosts = [\"app.test\"]\nupstreams = [\"http://{upstream}\"]\nplugins = {site_plugins}\n"
    );
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    let app = App::new(config, "admin".into()).unwrap();
    let gw = Gateway::start(app).unwrap();
    gw.spawn_tasks();
    let addr = serve(public_router(gw.clone())).await;
    Gw {
        url: format!("http://{addr}"),
        gw,
        http: reqwest::Client::new(),
    }
}

impl Gw {
    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.http
            .get(format!("{}{path}", self.url))
            .header("host", "app.test")
    }
}

fn sdk_section(extra: &str) -> String {
    format!(
        "[[plugins]]\nname = \"test\"\nfile = \"{}\"\nrequest_body = true\nresponse_body = true\nconfiguration = \"deny=/blocked\\nauth=tickets\"\n{extra}\n",
        sdk_plugin().display()
    )
}

#[tokio::test]
async fn sdk_plugin_filters_requests_and_responses() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(seen.clone()).await;
    let tickets = ticket_service().await;
    let gw = gateway(
        &sdk_section(&format!("upstreams = {{ tickets = \"http://{tickets}\" }}")),
        "[\"test\"]",
        up,
    )
    .await;

    // Answered by the plugin; the upstream never sees it.
    let resp = gw.get("/blocked/x").send().await.unwrap();
    assert_eq!(resp.status(), 403);
    assert_eq!(resp.headers()["x-denied-by"], "plugin");
    assert_eq!(resp.text().await.unwrap(), "denied by plugin");
    assert!(seen.lock().unwrap().is_empty());

    // Headers both ways, properties, response body rewritten.
    let resp = gw.get("/hello?x=1").send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-plugin-response"], "yes");
    assert_eq!(resp.headers()["x-plugin-count"], "2");
    assert_eq!(resp.text().await.unwrap(), "hello from the UPSTREAM");
    let got = seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(got["uri"], "/hello?x=1");
    assert_eq!(got["headers"]["x-plugin-request"], "yes");
    assert!(
        got["headers"]["x-plugin-client"]
            .as_str()
            .unwrap()
            .starts_with("127.0.0.1:"),
        "{got}"
    );

    // Request body rewritten.
    let resp = gw
        .http
        .post(format!("{}/form", gw.url))
        .header("host", "app.test")
        .body("my secret value")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        seen.lock().unwrap().last().unwrap()["body"],
        "my [redacted] value"
    );

    // An HTTP call from the plugin decides (the request waits for it).
    let resp = gw
        .get("/private")
        .header("x-ticket", "good")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        seen.lock().unwrap().last().unwrap()["headers"]["x-ticket-user"],
        "alice"
    );
    let resp = gw
        .get("/private")
        .header("x-ticket", "bad")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.headers()["x-denied-by"], "plugin-auth");

    // Its metric is exported.
    let metrics = gw.gw.render_metrics();
    assert!(
        metrics.contains(
            "wafi_gateway_plugin_counter_total{name=\"plugin_requests\",plugin=\"test\"} 5"
        ),
        "{metrics}"
    );
}

/// Sends `data: n` three times, 300 ms apart.
async fn streaming_upstream() -> SocketAddr {
    let events = || async {
        let s = futures_util::stream::unfold(0, |i| async move {
            if i == 3 {
                return None;
            }
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            Some((
                Ok::<_, std::io::Error>(bytes::Bytes::from(format!("data: event {i}\n\n"))),
                i + 1,
            ))
        });
        (
            [("content-type", "text/event-stream")],
            wafi_http::Body::from_stream(s),
        )
    };
    serve(wafi_http::router::Router::new().fallback(events)).await
}

#[tokio::test]
async fn response_bodies_stream_through_plugins() {
    use futures_util::StreamExt;
    let section = |mode: &str| {
        format!(
            "[[plugins]]\nname = \"test\"\nfile = \"{}\"\nresponse_body = true\nconfiguration = \"{mode}\"\n",
            sdk_plugin().display()
        )
    };
    let up = streaming_upstream().await;

    // Changed chunk by chunk: the first event arrives long before the last
    // is sent.
    let gw = gateway(&section("stream=upper"), "[\"test\"]", up).await;
    let started = std::time::Instant::now();
    let resp = gw.get("/events").send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.bytes_stream();
    let first = body.next().await.unwrap().unwrap();
    let first_at = started.elapsed();
    assert_eq!(&first[..], b"DATA: EVENT 0\n\n");
    let mut rest = Vec::new();
    while let Some(chunk) = body.next().await {
        rest.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(rest, b"DATA: EVENT 1\n\nDATA: EVENT 2\n\n");
    assert!(
        first_at < std::time::Duration::from_millis(600),
        "first event after {first_at:?}: the stream was held"
    );

    // A plugin that needs the whole body holds it (it pauses until the
    // end), as in Envoy.
    let gw = gateway(&section(""), "[\"test\"]", up).await;
    let started = std::time::Instant::now();
    let resp = gw.get("/events").send().await.unwrap();
    let mut body = resp.bytes_stream();
    let first = body.next().await.unwrap().unwrap();
    assert!(started.elapsed() >= std::time::Duration::from_millis(850));
    assert_eq!(
        &first[..],
        b"data: event 0\n\ndata: event 1\n\ndata: event 2\n\n"
    );
}

#[tokio::test]
async fn plugins_reach_only_declared_upstreams() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(seen.clone()).await;
    // `auth=tickets` names an upstream the configuration does not declare.
    let gw = gateway(&sdk_section(""), "[\"test\"]", up).await;
    let resp = gw
        .get("/private")
        .header("x-ticket", "good")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 500);
    assert_eq!(resp.text().await.unwrap(), "auth call failed");
    assert!(seen.lock().unwrap().is_empty());
}

fn write_wat(dir: &Path, name: &str, wat: &str) -> PathBuf {
    let path = dir.join(format!("{name}.wasm"));
    std::fs::write(&path, wat::parse_str(wat).unwrap()).unwrap();
    path
}

/// A minimal plugin: `on_request_headers` is the given body.
fn wat_plugin(on_request_headers: &str) -> String {
    format!(
        r#"(module
  (memory (export "memory") 1)
  (global $next (mut i32) (i32.const 1024))
  (func (export "proxy_on_memory_allocate") (param $n i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $next))
    (global.set $next (i32.add (global.get $next) (local.get $n)))
    (local.get $p))
  (func (export "proxy_on_context_create") (param i32 i32))
  (func (export "proxy_on_vm_start") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_configure") (param i32 i32) (result i32) (i32.const 1))
  (func (export "proxy_on_request_headers") (param i32 i32 i32) (result i32)
    {on_request_headers})
)"#
    )
}

#[tokio::test]
async fn runaway_plugins_are_stopped_and_replaced() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(seen.clone()).await;
    let dir = std::env::temp_dir().join(format!("wafi-wasm-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let spin = write_wat(&dir, "spin", &wat_plugin("(loop (br 0)) (i32.const 0)"));
    let grow = write_wat(
        &dir,
        "grow",
        &wat_plugin("(drop (memory.grow (i32.const 4096))) (unreachable)"),
    );
    let section = format!(
        "[[plugins]]\nname = \"spin\"\nfile = \"{}\"\ntimeout_ms = 20\ninstances = 1\n\n[[plugins]]\nname = \"open\"\nfile = \"{}\"\ntimeout_ms = 20\nfail_open = true\n\n[[plugins]]\nname = \"grow\"\nfile = \"{}\"\nmax_memory_mb = 1\n",
        spin.display(),
        spin.display(),
        grow.display()
    );
    let gw = gateway(&section, "[\"spin\"]", up).await;
    // Stopped after its time; refused (a plugin may be a security
    // control); and the instance replaced, so the next request is served
    // the same way, not stuck.
    for _ in 0..2 {
        let started = std::time::Instant::now();
        let resp = gw.get("/").send().await.unwrap();
        assert_eq!(resp.status(), 500);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }
    assert!(seen.lock().unwrap().is_empty());

    let gw = gateway(&section, "[\"open\"]", up).await;
    let resp = gw.get("/").send().await.unwrap();
    assert_eq!(resp.status(), 200, "fail_open lets it through");

    let gw = gateway(&section, "[\"grow\"]", up).await;
    let resp = gw.get("/").send().await.unwrap();
    assert_eq!(resp.status(), 500, "memory limit");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn plugins_are_checked_before_serving() {
    install();
    let dir = std::env::temp_dir().join(format!("wafi-wasm-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let ok = write_wat(&dir, "ok", &wat_plugin("(i32.const 0)"));
    let plugin = |extra: &str| -> wafi_wasm::PluginConfig {
        toml::from_str(&format!(
            "name = \"p\"\nfile = \"{}\"\n{extra}",
            ok.display()
        ))
        .unwrap()
    };
    wafi_wasm::load_for_check(&plugin("")).unwrap();
    let err = wafi_wasm::load_for_check(&plugin("sha256 = \"00\"")).unwrap_err();
    assert!(format!("{err:#}").contains("SHA-256"), "{err:#}");
    let refuses = write_wat(
        &dir,
        "refuses",
        &wat_plugin("(i32.const 0)").replace(
            "(func (export \"proxy_on_configure\") (param i32 i32) (result i32) (i32.const 1))",
            "(func (export \"proxy_on_configure\") (param i32 i32) (result i32) (i32.const 0))",
        ),
    );
    let config: wafi_wasm::PluginConfig =
        toml::from_str(&format!("name = \"p\"\nfile = \"{}\"\n", refuses.display())).unwrap();
    let err = wafi_wasm::load_for_check(&config).unwrap_err();
    assert!(
        format!("{err:#}").contains("refused its configuration"),
        "{err:#}"
    );
    // Sites must name plugins that exist.
    let text = format!(
        "admin_token_file = \"/t\"\n[[plugins]]\nname = \"p\"\nfile = \"{}\"\n[[sites]]\nhosts = [\"a.test\"]\nupstreams = [\"http://x\"]\nplugins = [\"q\"]\n",
        ok.display()
    );
    let err = Config::parse(&text).unwrap().validate().unwrap_err();
    assert!(format!("{err:#}").contains("no plugin named q"), "{err:#}");
    std::fs::remove_dir_all(dir).unwrap();
}

/// gRPC frames: a flag byte and a big-endian length before each message.
fn grpc_frame(message: &[u8]) -> bytes::Bytes {
    let mut out = Vec::with_capacity(5 + message.len());
    out.push(0);
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(message);
    out.into()
}

/// A gRPC server (h2c) for `test.Echo`:
/// * `Unary`: answers `echo:<message>:<x-meta>`, or for `fail` a
///   trailers-only `INVALID_ARGUMENT`;
/// * `Hang`: never answers;
/// * `Stream`: sends `x-server: test`, then each message upper-cased.
async fn grpc_server() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (_drain_tx, drain_rx) = tokio::sync::watch::channel(false);
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let drain = drain_rx.clone();
            tokio::spawn(async move {
                let _ = wafi_http::h2::server::serve(
                    socket,
                    &[],
                    wafi_http::h2::server::H2ServerConfig::default(),
                    drain,
                    wafi_http::h2::server::NoopH2Hooks,
                    grpc_handle,
                )
                .await;
            });
        }
    });
    addr
}

async fn grpc_handle(
    request: http::Request<wafi_http::h2::server::H2RecvBody>,
) -> http::Response<wafi_http::Body> {
    let path = request.uri().path().to_string();
    let meta = request
        .headers()
        .get("x-meta")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    let mut body = request.into_body();
    let status_trailers = |code: &str, message: &str| {
        let mut t = http::HeaderMap::new();
        t.insert("grpc-status", code.parse().unwrap());
        if !message.is_empty() {
            t.insert("grpc-message", message.parse().unwrap());
        }
        t
    };
    let next_message = |buffer: &mut Vec<u8>| -> Option<Vec<u8>> {
        if buffer.len() < 5 {
            return None;
        }
        let len = u32::from_be_bytes(buffer[1..5].try_into().unwrap()) as usize;
        if buffer.len() < 5 + len {
            return None;
        }
        let message = buffer[5..5 + len].to_vec();
        buffer.drain(..5 + len);
        Some(message)
    };
    let make_resp = |extra: Option<(&str, &str)>, resp_body: wafi_http::Body| {
        let mut r = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc");
        if let Some((k, v)) = extra {
            r = r.header(k, v);
        }
        r.body(resp_body).unwrap()
    };
    match path.as_str() {
        "/test.Echo/Unary" => {
            let mut buffer = Vec::new();
            while let Some(Ok(frame)) = body.frame().await {
                if let Ok(data) = frame.into_data() {
                    buffer.extend_from_slice(&data);
                }
            }
            let message = next_message(&mut buffer).unwrap_or_default();
            if message == b"fail" {
                let mut r = make_resp(None, wafi_http::Body::empty());
                r.headers_mut().insert("grpc-status", "3".parse().unwrap());
                r.headers_mut()
                    .insert("grpc-message", "bad input".parse().unwrap());
                return r;
            }
            let reply = format!("echo:{}:{meta}", String::from_utf8_lossy(&message));
            let frames = vec![
                Ok::<_, std::io::Error>(http_body::Frame::data(grpc_frame(reply.as_bytes()))),
                Ok(http_body::Frame::trailers(status_trailers("0", ""))),
            ];
            let stream = http_body_util::StreamBody::new(futures_util::stream::iter(frames));
            make_resp(None, wafi_http::Body::new(stream))
        }
        "/test.Echo/Hang" => {
            let stream = http_body_util::StreamBody::new(futures_util::stream::once(async {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                Ok::<_, std::io::Error>(http_body::Frame::data(bytes::Bytes::new()))
            }));
            make_resp(None, wafi_http::Body::new(stream))
        }
        "/test.Echo/Stream" => {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<
                Result<http_body::Frame<bytes::Bytes>, std::io::Error>,
            >(16);
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                while let Some(Ok(frame)) = body.frame().await {
                    if let Ok(data) = frame.into_data() {
                        buffer.extend_from_slice(&data);
                        while let Some(message) = next_message(&mut buffer) {
                            let upper = String::from_utf8_lossy(&message).to_uppercase();
                            if tx
                                .send(Ok(http_body::Frame::data(grpc_frame(upper.as_bytes()))))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                }
                let _ = tx
                    .send(Ok(http_body::Frame::trailers(status_trailers("0", ""))))
                    .await;
            });
            let stream =
                http_body_util::StreamBody::new(futures_util::stream::poll_fn(move |cx| {
                    rx.poll_recv(cx)
                }));
            make_resp(Some(("x-server", "test")), wafi_http::Body::new(stream))
        }
        _ => {
            let mut r = make_resp(None, wafi_http::Body::empty());
            r.headers_mut().insert("grpc-status", "12".parse().unwrap());
            r
        }
    }
}

#[tokio::test]
async fn plugins_make_grpc_calls_and_streams() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(seen.clone()).await;
    let grpc = grpc_server().await;
    let section = format!(
        "[[plugins]]\nname = \"test\"\nfile = \"{}\"\nconfiguration = \"grpc=echo\"\nupstreams = {{ echo = \"http://{grpc}\" }}\n",
        sdk_plugin().display()
    );
    let gw = gateway(&section, "[\"test\"]", up).await;

    // A unary call decides the request (its metadata reaches the server).
    let resp = gw
        .get("/u")
        .header("x-grpc-unary", "hello")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(
        seen.lock().unwrap().last().unwrap()["headers"]["x-grpc-reply"],
        "echo:hello:m"
    );

    // A failed call: the plugin gets the status and message.
    let resp = gw
        .get("/u")
        .header("x-grpc-unary", "fail")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
    assert_eq!(resp.text().await.unwrap(), "grpc 3: bad input");

    // A call that outlives its deadline.
    let started = std::time::Instant::now();
    let resp = gw
        .get("/u")
        .header("x-grpc-unary", "x")
        .header("x-grpc-method", "Hang")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
    assert_eq!(resp.text().await.unwrap(), "grpc 4: deadline exceeded");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));

    // A stream: messages both ways, initial metadata, the closing status.
    let resp = gw
        .get("/s")
        .header("x-grpc-stream", "a,b,c")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let got = seen.lock().unwrap().last().cloned().unwrap();
    assert_eq!(got["headers"]["x-grpc-stream-reply"], "A,B,C");
    assert_eq!(got["headers"]["x-grpc-server"], "test");
    assert_eq!(got["headers"]["x-grpc-stream-status"], "0");
}

#[tokio::test]
async fn root_contexts_make_calls_on_their_own() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = upstream(seen.clone()).await;
    let config = serve(
        wafi_http::router::Router::new()
            .route("/config", wafi_http::router::get(|| async { "version-7" })),
    )
    .await;
    let section = format!(
        "[[plugins]]\nname = \"test\"\nfile = \"{}\"\ninstances = 1\nconfiguration = \"fetch=cfg\"\nupstreams = {{ cfg = \"http://{config}\" }}\n",
        sdk_plugin().display()
    );
    let gw = gateway(&section, "[\"test\"]", up).await;
    // The root context fetches on its timer; requests then see the result.
    let mut fetched = None;
    for _ in 0..40 {
        let resp = gw.get("/").send().await.unwrap();
        if let Some(v) = resp.headers().get("x-fetched") {
            fetched = Some(v.to_str().unwrap().to_string());
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(fetched.as_deref(), Some("version-7"));
}

/// Echoes each line as it arrives; records what it received.
async fn line_upstream(received: Arc<Mutex<Vec<u8>>>) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let received = received.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    received.lock().unwrap().extend_from_slice(&buf[..n]);
                    if socket.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// A gateway with one TCP listener through the SDK plugin in TCP mode.
async fn tcp_gateway(mode: &str, upstream: SocketAddr) -> (SocketAddr, Arc<Gateway>) {
    install();
    let text = format!(
        "admin_token_file = \"/unused\"\n[[plugins]]\nname = \"conn\"\nfile = \"{}\"\ninstances = 1\nconfiguration = \"tcp={mode}\"\n\n[[tcp]]\nname = \"lines\"\nlisten = \"127.0.0.1:0\"\nupstreams = [\"{upstream}\"]\nplugins = [\"conn\"]\n",
        sdk_plugin().display()
    );
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    let tcp = config.tcp[0].clone();
    let app = App::new(config, "admin".into()).unwrap();
    let gw = Gateway::start(app).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(wafi_core::tcp::serve(
        gw.clone(),
        tcp,
        listener,
        None,
        stopped,
    ));
    (addr, gw)
}

#[tokio::test]
async fn plugins_filter_tcp_connections() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let received = Arc::new(Mutex::new(Vec::new()));
    let up = line_upstream(received.clone()).await;
    let (addr, gw) = tcp_gateway("yes", up).await;

    let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    // Half a line: held back by the plugin until the rest comes.
    socket.write_all(b"hel").await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(received.lock().unwrap().is_empty(), "partial line held");
    socket.write_all(b"lo\n").await.unwrap();
    let mut buf = vec![0u8; 64];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), socket.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    // Changed both ways: upper-cased to the upstream, prefixed back.
    assert_eq!(&buf[..n], b"up:HELLO\n");
    assert_eq!(&received.lock().unwrap()[..], b"HELLO\n");

    // The plugin closes the connection.
    socket.write_all(b"QUIT\n").await.unwrap();
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), socket.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "closed by the plugin");
    assert_eq!(
        &received.lock().unwrap()[..],
        b"HELLO\n",
        "QUIT never sent on"
    );
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let metrics = gw.render_metrics();
    assert!(
        metrics
            .contains("wafi_gateway_plugin_counter_total{name=\"tcp_closed\",plugin=\"conn\"} 1"),
        "{metrics}"
    );

    // A plugin refusing connections.
    let (addr, _gw) = tcp_gateway("refuse", up).await;
    let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _ = socket.write_all(b"x\n").await;
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), socket.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "refused");
}
