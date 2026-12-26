//! Phase 3 end-to-end operational hardening tests:
//! - RSS soft watermark response-cache eviction and hard watermark load
//!   shedding across HTTP (with `/healthz` exemption) and L4 TCP listeners.
//! - Live `/admin/v1/debug/{upstreams,runtime,tcp}` introspection endpoints.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_core::App;
use wafi_core::config::{Config, TcpProxy};
use wafi_core::ext::Gateway;
use wafi_core::runtime_guard::RssPressure;

async fn http_upstream(hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let hits = hits.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let count = hits.fetch_add(1, Ordering::SeqCst) + 1;
                let body = format!("hit-{count}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

async fn http_request(
    addr: SocketAddr,
    host: &str,
    path: &str,
    bearer: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let auth = bearer
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{auth}Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut raw)).await;
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

#[tokio::test]
async fn rss_watermarks_evict_cache_and_shed_http_and_tcp_while_exempting_health() {
    let hits = Arc::new(AtomicUsize::new(0));
    let up = http_upstream(hits.clone()).await;

    let tcp_up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_up = tcp_up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = tcp_up_listener.accept().await.unwrap();
            tokio::spawn(async move {
                let _ = s.write_all(b"pong").await;
            });
        }
    });

    let config_toml = format!(
        r#"
admin_token_file = "unused"

[edge]
requests_per_minute_per_ip = 100000
rss_soft_limit_bytes = 1000
rss_hard_limit_bytes = 2000

[[sites]]
hosts = ["app.test"]
kind = "proxy"
upstreams = ["http://{up}"]
cache = {{ max_bytes = 1048576, max_entry_bytes = 65536 }}

[[tcp]]
name = "db"
listen = "127.0.0.1:0"
upstreams = ["{tcp_up}"]
"#
    );
    let config: Config = toml::from_str(&config_toml).unwrap();
    config.validate().unwrap();
    let tcp_cfg: TcpProxy = config.tcp[0].clone();
    let app = App::new(config, "secret-admin-token".into()).unwrap();
    // Ensure baseline pressure starts normal regardless of host process RSS.
    assert_eq!(
        app.rss_guard.set_test_override_rss_bytes(500),
        RssPressure::Normal
    );

    let gw = Gateway::new(app.clone(), vec![]).unwrap();
    let public_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    public_listener.set_nonblocking(true).unwrap();
    let public_addr = public_listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    std::mem::forget(stop_tx);
    let svc = wafi_core::public_service(gw.clone());
    let pub_app = app.clone();
    let pub_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ = wafi_core::edge::serve_public(pub_app, svc, public_listener, None, pub_stop).await;
    });

    let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    tcp_listener.set_nonblocking(true).unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_gw = gw.clone();
    let tcp_stop = stop_rx.clone();
    tokio::spawn(async move {
        let _ = wafi_core::tcp::serve(tcp_gw, tcp_cfg, tcp_listener, None, tcp_stop).await;
    });

    let admin_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let admin_app = wafi_core::admin_router(gw.clone());
    tokio::spawn(async move {
        let _ = wafi_http::router::serve_with_graceful_shutdown(
            admin_listener,
            admin_app,
            std::future::pending::<()>(),
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 1. Prime response cache: 1st request misses, 2nd hits cache without calling upstream.
    let (st1, b1) = http_request(public_addr, "app.test", "/data", None).await;
    assert_eq!(st1, 200);
    assert_eq!(b1, "hit-1");
    let (st2, b2) = http_request(public_addr, "app.test", "/data", None).await;
    assert_eq!(st2, 200);
    assert_eq!(b2, "hit-1");
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 2. Soft RSS watermark triggers cache eviction -> next request re-hits upstream!
    app.rss_guard.set_test_override_rss_bytes(1500);
    assert_eq!(app.check_rss_pressure(), RssPressure::Soft);
    let (st3, b3) = http_request(public_addr, "app.test", "/data", None).await;
    assert_eq!(st3, 200);
    assert_eq!(b3, "hit-2");
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    // 3. Hard RSS watermark sheds regular HTTP (including cached paths AND
    // POST /healthz!) + TCP requests, but still exempts GET /healthz!
    app.rss_guard.set_test_override_rss_bytes(2500);
    assert_eq!(app.check_rss_pressure(), RssPressure::Hard);
    let (st_shed, _) = http_request(public_addr, "app.test", "/api", None).await;
    assert_eq!(st_shed, 503);
    let (st_cached_shed, _) = http_request(public_addr, "app.test", "/data", None).await;
    assert_eq!(
        st_cached_shed, 503,
        "cached routes must also shed under hard RSS pressure"
    );
    let (st_health, _) = http_request(public_addr, "app.test", "/healthz", None).await;
    assert_eq!(
        st_health, 200,
        "GET /healthz must remain exempt under RSS pressure"
    );

    let mut tcp_shed = TcpStream::connect(tcp_addr).await.unwrap();
    let mut tcp_buf = Vec::new();
    let _ = tcp_shed.read_to_end(&mut tcp_buf).await;
    assert!(tcp_buf.is_empty(), "L4 TCP must shed under hard RSS limit");

    // 4. Inspect live /admin/v1/debug/{upstreams,runtime,tcp} endpoints.
    let (unauth, _) = http_request(admin_addr, "localhost", "/admin/v1/debug/runtime", None).await;
    assert_eq!(unauth, 401);

    let (st_rt, body_rt) = http_request(
        admin_addr,
        "localhost",
        "/admin/v1/debug/runtime",
        Some("secret-admin-token"),
    )
    .await;
    assert_eq!(st_rt, 200);
    let rt: serde_json::Value = serde_json::from_str(&body_rt).unwrap();
    assert_eq!(rt["rss_guard"]["pressure"], "hard");
    assert_eq!(rt["rss_guard"]["evictions"], 1);
    assert!(rt["rss_guard"]["shed"].as_u64().unwrap() >= 2);

    let (st_up, body_up) = http_request(
        admin_addr,
        "localhost",
        "/admin/v1/debug/upstreams",
        Some("secret-admin-token"),
    )
    .await;
    assert_eq!(st_up, 200);
    let up_json: serde_json::Value = serde_json::from_str(&body_up).unwrap();
    assert_eq!(up_json["sites"][0]["site"], "app.test");
    assert_eq!(
        up_json["sites"][0]["routes"][0]["upstreams"][0]["healthy"],
        true
    );

    let (st_tcp, body_tcp) = http_request(
        admin_addr,
        "localhost",
        "/admin/v1/debug/tcp",
        Some("secret-admin-token"),
    )
    .await;
    assert_eq!(st_tcp, 200);
    let tcp_json: serde_json::Value = serde_json::from_str(&body_tcp).unwrap();
    assert_eq!(tcp_json["listeners"][0]["name"], "db");
    assert_eq!(
        tcp_json["listeners"][0]["pools"][0]["upstreams"][0]["healthy"],
        true
    );

    // 5. Recovery restores both HTTP and TCP traffic immediately.
    app.rss_guard.set_test_override_rss_bytes(500);
    let (st_ok, _) = http_request(public_addr, "app.test", "/api", None).await;
    assert_eq!(st_ok, 200);
    let mut tcp_ok = TcpStream::connect(tcp_addr).await.unwrap();
    let mut pong = Vec::new();
    tcp_ok.read_to_end(&mut pong).await.unwrap();
    assert_eq!(pong, b"pong");
}
