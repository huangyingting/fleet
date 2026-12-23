//! proxy-wasm plugins in a running gateway: a plugin built with the official
//! Rust SDK (tests/plugin), and hand-written ones that misbehave.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};

use axum::http::HeaderMap;
use fleet_core::config::{Config, SiteKind};
use fleet_core::ext::{Gateway, Product};
use fleet_core::{App, public_router};
use serde_json::{Value, json};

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
    dir.join("target/wasm32-wasip1/release/fleet_test_plugin.wasm")
}

fn install() {
    static LOGS: Once = Once::new();
    LOGS.call_once(fleet_common::util::init_logging);
    fleet_core::ext::install(Product {
        name: "wasm-test",
        about: "",
        modules: vec![&fleet_wasm::MODULE],
        default_kind: SiteKind::PROXY,
        implicit_site: false,
    });
}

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

/// Echoes what it got: path, headers, body.
async fn upstream(seen: Arc<Mutex<Vec<Value>>>) -> SocketAddr {
    let echo = move |uri: axum::http::Uri, headers: HeaderMap, body: String| {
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
    serve(axum::Router::new().fallback(echo)).await
}

/// Answers ticket checks: `good` is alice.
async fn ticket_service() -> SocketAddr {
    let check = |axum::extract::Query(q): axum::extract::Query<
        std::collections::HashMap<String, String>,
    >| async move {
        if q.get("ticket").map(String::as_str) == Some("good") {
            (axum::http::StatusCode::OK, "alice")
        } else {
            (axum::http::StatusCode::FORBIDDEN, "no")
        }
    };
    serve(axum::Router::new().route("/check", axum::routing::get(check))).await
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
            "fleet_gateway_plugin_counter_total{name=\"plugin_requests\",plugin=\"test\"} 5"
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
            axum::body::Body::from_stream(s),
        )
    };
    serve(axum::Router::new().fallback(events)).await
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
    let dir = std::env::temp_dir().join(format!("fleet-wasm-{}", fastrand::u64(..)));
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
    let dir = std::env::temp_dir().join(format!("fleet-wasm-{}", fastrand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let ok = write_wat(&dir, "ok", &wat_plugin("(i32.const 0)"));
    let plugin = |extra: &str| -> fleet_wasm::PluginConfig {
        toml::from_str(&format!(
            "name = \"p\"\nfile = \"{}\"\n{extra}",
            ok.display()
        ))
        .unwrap()
    };
    fleet_wasm::load_for_check(&plugin("")).unwrap();
    let err = fleet_wasm::load_for_check(&plugin("sha256 = \"00\"")).unwrap_err();
    assert!(format!("{err:#}").contains("SHA-256"), "{err:#}");
    let refuses = write_wat(
        &dir,
        "refuses",
        &wat_plugin("(i32.const 0)").replace(
            "(func (export \"proxy_on_configure\") (param i32 i32) (result i32) (i32.const 1))",
            "(func (export \"proxy_on_configure\") (param i32 i32) (result i32) (i32.const 0))",
        ),
    );
    let config: fleet_wasm::PluginConfig =
        toml::from_str(&format!("name = \"p\"\nfile = \"{}\"\n", refuses.display())).unwrap();
    let err = fleet_wasm::load_for_check(&config).unwrap_err();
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
