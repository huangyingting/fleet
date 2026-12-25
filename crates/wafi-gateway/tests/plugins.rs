//! Plugins on the LLM API: a proxy-wasm filter on a streamed completion
//! leaves it streaming, token by token.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Once;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde_json::json;
use wafi_auth::keys::{KeyStore, new_key};
use wafi_core::config::Config;
use wafi_core::public_router;
use wafi_gateway::{Settings, build};
use wafi_mock_llm::{AppState as MockState, Args as MockArgs};

/// wafi-wasm's test plugin (official Rust SDK), built once.
fn sdk_plugin() -> PathBuf {
    static BUILD: Once = Once::new();
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../wafi-wasm/tests/plugin");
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
            // Where the plugin is read from below, whatever CARGO_TARGET_DIR says.
            .arg("--target-dir")
            .arg(dir.join("target"))
            .status()
            .expect("cargo");
        assert!(status.success(), "building the test plugin failed");
    });
    dir.join("target/wasm32-wasip1/release/wafi_test_plugin.wasm")
}

async fn serve(router: wafi_http::router::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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

#[tokio::test]
async fn completions_stream_through_plugins() {
    wafi_gateway::install();
    // 10 tokens a second: a stream of about half a second.
    let backend = {
        let args = MockArgs {
            listen: "127.0.0.1:0".parse().unwrap(),
            model: "m".into(),
            api_key_file: None,
            ttft_ms: 20,
            tokens_per_second: 10,
            default_max_tokens: 5,
            max_running: 8,
            node_id: "n".into(),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = wafi_mock_llm::router(MockState::new(args, None));
        tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
        addr
    };
    let text = format!(
        r#"
admin_token_file = "/unused"
keys_file = "/unused"

[[pools]]
name = "m"
backends = ["http://{backend}"]

[[plugins]]
name = "upper"
file = "{plugin}"
response_body = true
configuration = "stream=upper"

[[sites]]
hosts = ["llm.test"]
kind = "llm"
plugins = ["upper"]
"#,
        plugin = sdk_plugin().display()
    );
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    let (entry, secret) = new_key("t", 1_000, 1_000_000, 8, None);
    let gw =
        build(Settings::from_config(config, KeyStore::from_entries(vec![entry])).unwrap()).unwrap();
    let addr = serve(public_router(gw)).await;

    let started = Instant::now();
    let resp = reqwest::Client::new()
        .post(format!("http://{addr}/v1/chat/completions"))
        .header("host", "llm.test")
        .bearer_auth(&secret)
        .json(
            &json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["x-plugin-response"], "yes");
    let mut stream = resp.bytes_stream();
    let first = stream.next().await.unwrap().unwrap();
    let first_at = started.elapsed();
    let mut all = first.to_vec();
    while let Some(chunk) = stream.next().await {
        all.extend_from_slice(&chunk.unwrap());
    }
    let total = started.elapsed();
    let text = String::from_utf8(all).unwrap();
    // The plugin saw (and changed) every event...
    assert!(text.starts_with("DATA: "), "{text}");
    assert!(text.trim_end().ends_with("DATA: [DONE]"), "{text}");
    // ...without holding the stream back.
    assert!(
        first_at < Duration::from_millis(300) && total > Duration::from_millis(400),
        "first chunk after {first_at:?}, all after {total:?}"
    );
}
