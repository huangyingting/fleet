//! End-to-end tests: real gateway and mock backends on loopback sockets.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use serde_json::{Value, json};
use wafi_auth::config::{AuthConfig, AuthLockout};
use wafi_auth::keys::{KeyStore, new_key};
use wafi_common::gateway::{GatewayNode, NodeTable, RouteState};
use wafi_core::config::{Circuit, Config, Edge, Timeouts};
use wafi_core::{admin_router, public_router};
use wafi_gateway::{Settings, build_parts};
use wafi_llm::config::{LlmConfig, RequestLimits};
use wafi_mock_llm::{AppState as MockState, Args as MockArgs};

const BACKEND_KEY: &str = "backend-secret";
const ADMIN_TOKEN: &str = "admin-secret";

async fn spawn_mock(
    node_id: &str,
    model: &str,
    tokens_per_second: u64,
) -> (SocketAddr, Arc<MockState>) {
    let args = MockArgs {
        listen: "127.0.0.1:0".parse().unwrap(),
        model: model.into(),
        api_key_file: None,
        ttft_ms: 20,
        tokens_per_second,
        default_max_tokens: 4,
        max_running: 64,
        node_id: node_id.into(),
    };
    let state = MockState::new(args, Some(BACKEND_KEY.into()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = wafi_mock_llm::router(state.clone());
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    (addr, state)
}

/// An address nothing listens on.
async fn dead_addr() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

struct Gateway {
    url: String,
    admin_url: String,
    secret: String,
    llm: Arc<wafi_llm::Llm>,
    settings: Settings,
    http: reqwest::Client,
}

async fn spawn_gateway(lockout_failures: u32) -> Gateway {
    let (entry, secret) = new_key("test", 10_000, 10_000_000, 64, None);
    let keys = KeyStore::from_entries(vec![entry]);
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        admin_listen: "127.0.0.1:0".parse().unwrap(),
        admin_token_file: "unused".into(),
        request_log: None,
        trust_loopback_forwarded_for: true,
        max_body_bytes: 64 * 1024,
        timeouts: Timeouts {
            connect_ms: 500,
            first_byte_ms: 2_000,
            idle_ms: 2_000,
            total_ms: 20_000,
            ..Timeouts::default()
        },
        circuit: Circuit {
            open_ms: 5_000,
            ..Circuit::default()
        },
        tls: None,
        edge: Edge::default(),
        waf: None,
        ..Config::default()
    };
    let settings = Settings {
        auth: AuthConfig {
            auth_lockout: AuthLockout {
                max_failures: lockout_failures,
                window_secs: 60,
                block_secs: 60,
            },
            ..Default::default()
        },
        llm: LlmConfig {
            max_concurrent_requests: 128,
            max_attempts: 2,
            request_limits: RequestLimits::default(),
            ..Default::default()
        },
        backend_key: Some(BACKEND_KEY.into()),
        admin_token: ADMIN_TOKEN.into(),
        ..Settings::new(config, keys)
    };
    let running = build_parts(settings.clone()).unwrap();
    let app = running.gateway;
    let public = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", public.local_addr().unwrap());
    let admin_url = format!("http://{}", admin.local_addr().unwrap());
    let public_app = public_router(app.clone());
    tokio::spawn(async move {
        wafi_http::router::serve(
            public,
            public_app,
        )
        .await
        .unwrap()
    });
    let admin_app = admin_router(app.clone());
    tokio::spawn(async move { wafi_http::router::serve(admin, admin_app).await.unwrap() });
    Gateway {
        url,
        admin_url,
        secret,
        llm: running.llm,
        settings,
        http: reqwest::Client::new(),
    }
}

fn node(id: &str, addr: SocketAddr, model: &str, state: RouteState) -> GatewayNode {
    GatewayNode {
        id: id.into(),
        region: "test".into(),
        model: model.into(),
        base_url: format!("http://{addr}"),
        state,
    }
}

impl Gateway {
    async fn put_nodes(&self, version: u64, nodes: Vec<GatewayNode>) -> reqwest::StatusCode {
        self.http
            .put(format!("{}/admin/v1/nodes", self.admin_url))
            .bearer_auth(ADMIN_TOKEN)
            .json(&NodeTable { version, nodes })
            .send()
            .await
            .unwrap()
            .status()
    }

    fn chat(&self, body: Value) -> reqwest::RequestBuilder {
        self.http
            .post(format!("{}/v1/chat/completions", self.url))
            .bearer_auth(&self.secret)
            .json(&body)
    }

    async fn metrics(&self) -> String {
        self.http
            .get(format!("{}/metrics", self.admin_url))
            .bearer_auth(ADMIN_TOKEN)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn non_streaming_request_is_proxied_with_usage() {
    let (addr, _) = spawn_mock("n1", "m", 1000).await;
    let gw = spawn_gateway(20).await;
    assert_eq!(
        gw.put_nodes(1, vec![node("n1", addr, "m", RouteState::Ready)])
            .await,
        200
    );
    let resp = gw.chat(json!({"model": "m", "messages": [{"role": "user", "content": "a b c"}], "max_tokens": 3})).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().contains_key("x-request-id"));
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["usage"]["prompt_tokens"], 3);
    assert_eq!(body["usage"]["completion_tokens"], 3);
    let metrics = gw.metrics().await;
    assert!(
        metrics.contains(r#"wafi_gateway_tokens_total{kind="completion",model="m"} 3"#),
        "{metrics}"
    );
}

async fn collect_stream(resp: reqwest::Response) -> String {
    let mut out = String::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        out.push_str(std::str::from_utf8(&chunk.unwrap()).unwrap());
    }
    out
}

#[tokio::test]
async fn streaming_hides_injected_usage_but_counts_tokens() {
    let (addr, _) = spawn_mock("n1", "m", 1000).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(1, vec![node("n1", addr, "m", RouteState::Ready)])
        .await;
    let resp = gw
        .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true, "max_tokens": 5}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "text/event-stream");
    let text = collect_stream(resp).await;
    assert!(text.ends_with("data: [DONE]\n\n"));
    assert!(!text.contains("\"usage\":{"), "usage chunk leaked: {text}");
    assert_eq!(text.matches("n1-t").count(), 5);
    let metrics = gw.metrics().await;
    assert!(
        metrics.contains(r#"wafi_gateway_tokens_total{kind="completion",model="m"} 5"#),
        "{metrics}"
    );
}

#[tokio::test]
async fn streaming_forwards_usage_when_requested() {
    let (addr, _) = spawn_mock("n1", "m", 1000).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(1, vec![node("n1", addr, "m", RouteState::Ready)])
        .await;
    let resp = gw
        .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true, "max_tokens": 2, "stream_options": {"include_usage": true}}))
        .send()
        .await
        .unwrap();
    let text = collect_stream(resp).await;
    assert!(text.contains("\"completion_tokens\":2"), "{text}");
}

#[tokio::test]
async fn rejects_bad_keys_and_locks_out_ip() {
    let (addr, _) = spawn_mock("n1", "m", 1000).await;
    let gw = spawn_gateway(3).await;
    gw.put_nodes(1, vec![node("n1", addr, "m", RouteState::Ready)])
        .await;
    let bad = || {
        gw.http
            .post(format!("{}/v1/chat/completions", gw.url))
            .bearer_auth("sk-wafi-nope")
            .json(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}))
    };
    for _ in 0..3 {
        assert_eq!(bad().send().await.unwrap().status(), 401);
    }
    // Blocked now, even with a valid key from the same IP.
    let resp = gw
        .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 429);
    assert!(resp.headers().contains_key("retry-after"));
}

#[tokio::test]
async fn unknown_model_and_bad_body() {
    let (addr, _) = spawn_mock("n1", "m", 1000).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(1, vec![node("n1", addr, "m", RouteState::Ready)])
        .await;
    assert_eq!(
        gw.chat(json!({"model": "other", "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let resp = gw
        .http
        .post(format!("{}/v1/chat/completions", gw.url))
        .bearer_auth(&gw.secret)
        .header("content-type", "application/json")
        .body("not json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let huge = "x".repeat(100 * 1024);
    let resp = gw
        .chat(json!({"model": "m", "messages": [{"role": "user", "content": huge}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 413);
}

#[tokio::test]
async fn retries_dead_backend_before_first_byte() {
    let (live, _) = spawn_mock("live", "m", 1000).await;
    let dead = dead_addr().await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(
        1,
        vec![
            node("dead", dead, "m", RouteState::Ready),
            node("live", live, "m", RouteState::Ready),
        ],
    )
    .await;
    for _ in 0..10 {
        let resp = gw
            .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(collect_stream(resp).await.contains("live-t0"));
    }
    let metrics = gw.metrics().await;
    assert!(
        metrics.contains(
            r#"wafi_gateway_upstream_attempts_total{node="dead",outcome="connect_error"}"#
        ),
        "{metrics}"
    );
}

#[tokio::test]
async fn draining_nodes_get_no_new_requests() {
    let (a, _) = spawn_mock("a", "m", 1000).await;
    let (b, _) = spawn_mock("b", "m", 1000).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(
        1,
        vec![
            node("a", a, "m", RouteState::Draining),
            node("b", b, "m", RouteState::Ready),
        ],
    )
    .await;
    for _ in 0..10 {
        let body: Value = gw
            .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            body["choices"][0]["message"]["content"]
                .as_str()
                .unwrap()
                .starts_with("b-t0")
        );
    }
}

#[tokio::test]
async fn in_flight_stream_survives_drain() {
    let (a, _) = spawn_mock("a", "m", 20).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(1, vec![node("a", a, "m", RouteState::Ready)])
        .await;
    let resp = gw
        .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true, "max_tokens": 10}))
        .send()
        .await
        .unwrap();
    // Drain while the stream is running; it must still complete.
    assert_eq!(
        gw.put_nodes(2, vec![node("a", a, "m", RouteState::Draining)])
            .await,
        200
    );
    let text = collect_stream(resp).await;
    assert!(text.ends_with("data: [DONE]\n\n"));
    assert_eq!(
        gw.chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
}

#[tokio::test]
async fn client_disconnect_aborts_backend_generation() {
    let (a, mock) = spawn_mock("a", "m", 10).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(1, vec![node("a", a, "m", RouteState::Ready)])
        .await;
    let resp = gw
        .chat(json!({"model": "m", "messages": [{"role": "user", "content": "hi"}], "stream": true, "max_tokens": 500}))
        .send()
        .await
        .unwrap();
    let mut stream = resp.bytes_stream();
    stream.next().await.unwrap().unwrap();
    drop(stream);
    for _ in 0..50 {
        if mock.aborted() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        mock.aborted(),
        1,
        "backend kept generating after the client left"
    );
    assert_eq!(gw.llm.nodes.nodes()[0].inflight(), 0);
}

#[tokio::test]
async fn restarted_gateway_restores_the_last_node_table() {
    let (addr, _) = spawn_mock("n1", "m", 1000).await;
    let file = std::env::temp_dir().join(format!("wafi-table-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&file);
    let settings = Settings {
        llm: LlmConfig {
            node_table_file: Some(file.clone()),
            ..Default::default()
        },
        admin_token: ADMIN_TOKEN.into(),
        ..Settings::new(Config::default(), KeyStore::from_entries(vec![]))
    };
    let first = build_parts(settings.clone()).unwrap().gateway;
    let admin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_url = format!("http://{}", admin.local_addr().unwrap());
    let router = admin_router(first);
    tokio::spawn(async move { wafi_http::router::serve(admin, router).await.unwrap() });
    let status = reqwest::Client::new()
        .put(format!("{admin_url}/admin/v1/nodes"))
        .bearer_auth(ADMIN_TOKEN)
        .json(&NodeTable {
            version: 7,
            nodes: vec![node("n1", addr, "m", RouteState::Ready)],
        })
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, 200);
    for _ in 0..50 {
        if file.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // A new process with the same config routes immediately.
    let second = build_parts(settings).unwrap().llm;
    assert_eq!(second.nodes.version(), 7);
    assert_eq!(second.nodes.select("m", &[]).unwrap().id, "n1");
    std::fs::remove_file(file).unwrap();
}

#[tokio::test]
async fn admin_api_requires_token_and_rejects_stale_tables() {
    let gw = spawn_gateway(20).await;
    let unauth = gw
        .http
        .get(format!("{}/admin/v1/nodes", gw.admin_url))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);
    assert_eq!(gw.put_nodes(10, vec![]).await, 200);
    assert_eq!(gw.put_nodes(9, vec![]).await, 409);
}

#[tokio::test]
async fn backend_auth_failure_is_not_reported_as_client_401() {
    let (a, _) = spawn_mock("a", "m", 1000).await;
    let (entry, secret) = new_key("test", 1000, 1_000_000, 8, None);
    let gw = spawn_gateway(20).await;
    // Same gateway, but a separate App whose backend key is wrong.
    let running = build_parts(Settings {
        keys: KeyStore::from_entries(vec![entry]),
        backend_key: Some("wrong".into()),
        ..gw.settings.clone()
    })
    .unwrap();
    let app = running.gateway;
    running
        .llm
        .nodes
        .update(NodeTable {
            version: 1,
            nodes: vec![node("a", a, "m", RouteState::Ready)],
        })
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let router = public_router(app);
    tokio::spawn(async move {
        wafi_http::router::serve(
            listener,
            router,
        )
        .await
        .unwrap()
    });
    let resp = gw
        .http
        .post(format!("{url}/v1/chat/completions"))
        .bearer_auth(secret)
        .json(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
}

#[tokio::test]
async fn models_endpoint_lists_routable_models() {
    let (a, _) = spawn_mock("a", "m", 1000).await;
    let gw = spawn_gateway(20).await;
    gw.put_nodes(1, vec![node("a", a, "m", RouteState::Ready)])
        .await;
    let body: Value = gw
        .http
        .get(format!("{}/v1/models", gw.url))
        .bearer_auth(&gw.secret)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["data"][0]["id"], "m");
}
