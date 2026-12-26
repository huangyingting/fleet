//! The edge's enforcement: client reputation and its ladder, escalation to
//! networks and autonomous systems, the under-attack mode, the enforcement
//! stream the XDP guard follows, and JA4 refusals before the handshake.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde_json::{Value, json};
use wafi_auth::keys::KeyStore;
use wafi_core::config::{Config, Edge, SecurityConfig, Site, SiteKind, Tls};
use wafi_core::{App, admin_router, public_router};
use wafi_gateway::{Settings, build};

async fn serve(router: wafi_http::router::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

/// An upstream: a login that always fails, missing pages, and `ok`.
async fn upstream() -> SocketAddr {
    use http::StatusCode;
    serve(
        wafi_http::router::Router::new()
            .route(
                "/login",
                wafi_http::router::post(|| async { StatusCode::UNAUTHORIZED }),
            )
            .route(
                "/missing/{page}",
                wafi_http::router::get(|| async { StatusCode::NOT_FOUND }),
            )
            .route(
                "/echo-origin",
                wafi_http::router::get(|uri: http::Uri, headers: http::HeaderMap| async move {
                    let h = |n: &str| {
                        headers
                            .get(n)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string()
                    };
                    wafi_http::router::Json(json!({
                        "origin": h("x-wafi-origin"),
                        "host": h("host"),
                        "path": uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"),
                    }))
                }),
            )
            .fallback(|| async { "ok" }),
    )
    .await
}

struct Edge2 {
    url: String,
    admin: String,
    dir: PathBuf,
    app: Arc<App>,
    http: reqwest::Client,
}

const TOKEN: &str = "admin-token";

impl Edge2 {
    async fn start(policy: &str) -> Self {
        Self::start_with(policy, |_| {}).await
    }

    async fn start_with(policy: &str, customize: impl FnOnce(&mut Config)) -> Self {
        let dir = std::env::temp_dir().join(format!("wafi-enforce-{}", wafi_common::rand::u64(..)));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("policy.toml"), policy).unwrap();
        let up = upstream().await;
        let mut config = Config {
            sites: vec![Site {
                hosts: vec!["app.test".into()],
                kind: SiteKind::proxy(),
                upstreams: vec![format!("http://{up}")],
                ..Default::default()
            }],
            edge: Edge {
                trusted_proxies: vec!["127.0.0.1".into()],
                ..Edge::default()
            },
            security: SecurityConfig {
                policy_file: Some(dir.join("policy.toml")),
                audit_log: Some(dir.join("audit.jsonl")),
                state_dir: Some(dir.join("state")),
                redis: None,
                exporters: vec![],
                policy_channel: Default::default(),
            },
            ..Config::default()
        };
        customize(&mut config);
        let mut settings = Settings::new(config, KeyStore::from_entries(vec![]));
        settings.admin_token = TOKEN.into();
        let gw = build(settings).unwrap();
        gw.spawn_tasks();
        Self {
            url: format!("http://{}", serve(public_router(gw.clone())).await),
            admin: format!("http://{}", serve(admin_router(gw.clone())).await),
            dir,
            app: gw.app.clone(),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        }
    }

    /// A request from `ip` (behind the trusted proxy); `browser` asks for a
    /// page.
    async fn get(&self, ip: &str, path: &str, browser: bool) -> reqwest::Response {
        let mut req = self
            .http
            .get(format!("{}{path}", self.url))
            .header("host", "app.test")
            .header("x-forwarded-for", ip)
            .header("user-agent", "Mozilla/5.0");
        if browser {
            req = req
                .header("accept", "text/html")
                .header("sec-fetch-mode", "navigate");
        }
        req.send().await.unwrap()
    }

    async fn admin(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut req = self
            .http
            .request(method, format!("{}{path}", self.admin))
            .bearer_auth(TOKEN);
        if let Some(body) = body {
            req = req.json(&body);
        }
        let response = req.send().await.unwrap();
        let status = response.status().as_u16();
        let text = response.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::Null))
    }

    /// Audit events, once `pred` holds for one of them (the log is written
    /// in the background).
    async fn audit_until(&self, pred: impl Fn(&Value) -> bool) -> Vec<Value> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let events: Vec<Value> = std::fs::read_to_string(self.dir.join("audit.jsonl"))
                .unwrap_or_default()
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect();
            if events.iter().any(&pred) || Instant::now() > deadline {
                return events;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

const LADDER: &str = r#"
[[rules]]
name = "attack"
action = "block"
when = { path = ["/attack"] }

[reputation]
half_life_secs = 3600
[reputation.signals]
rule_block = 10
[[reputation.ladder]]
score = 10
action = "challenge"
requests_per_minute = 100
[[reputation.ladder]]
score = 20
action = "rate_limit"
requests_per_minute = 2
[[reputation.ladder]]
score = 40
action = "throttle"
requests_per_second = 1
connections_per_second = 3
secs = 600
[[reputation.ladder]]
score = 80
action = "ban"
secs = 600
"#;

#[tokio::test]
async fn the_reputation_ladder_escalates_step_by_step() {
    let edge = Edge2::start(LADDER).await;
    let ip = "198.51.100.7";
    assert_eq!(edge.get(ip, "/", false).await.status(), 200);

    // 10 points: browsers are challenged, other clients only limited.
    assert_eq!(edge.get(ip, "/attack", false).await.status(), 403);
    let page = edge.get(ip, "/", true).await;
    assert_eq!(page.status(), 403);
    assert!(page.text().await.unwrap().contains("challenge"));
    assert_eq!(edge.get(ip, "/", false).await.status(), 200);
    // Another client is untouched.
    assert_eq!(edge.get("198.51.100.8", "/", true).await.status(), 200);

    // 20: two requests a minute.
    assert_eq!(edge.get(ip, "/attack", false).await.status(), 403);
    let statuses: Vec<u16> = futures_util::future::join_all(
        (0..4).map(|_| async { edge.get(ip, "/", false).await.status().as_u16() }),
    )
    .await;
    assert!(statuses.contains(&429), "{statuses:?}");

    // 40: throttled, here and in the driver.
    edge.get(ip, "/attack", false).await;
    edge.get(ip, "/attack", false).await;
    let (_, throttles) = edge
        .admin(reqwest::Method::GET, "/admin/v1/security/throttles", None)
        .await;
    let throttle = &throttles["throttles"][0];
    assert_eq!(throttle["ip"], ip);
    assert_eq!(throttle["connections_per_second"], 3);
    let (_, enforcement) = edge
        .admin(reqwest::Method::GET, "/admin/v1/security/enforcement", None)
        .await;
    assert_eq!(enforcement["throttles"][0]["cidr"], format!("{ip}/32"));

    // 80: banned.
    for _ in 0..4 {
        edge.get(ip, "/attack", false).await;
    }
    assert_eq!(edge.get(ip, "/", false).await.status(), 403);
    let (_, bans) = edge
        .admin(reqwest::Method::GET, "/admin/v1/security/bans", None)
        .await;
    assert!(
        bans["bans"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["ip"] == ip && b["reason"].as_str().unwrap().starts_with("reputation:")),
        "{bans}"
    );

    // The score and what made it, then a reset.
    let (_, score) = edge
        .admin(
            reqwest::Method::GET,
            &format!("/admin/v1/security/reputation/{ip}"),
            None,
        )
        .await;
    assert!(score["score"].as_f64().unwrap() > 79.9, "{score}");
    assert_eq!(score["recent"][0]["signal"], "rule_block");
    let (_, top) = edge
        .admin(
            reqwest::Method::GET,
            "/admin/v1/security/reputation?top=1",
            None,
        )
        .await;
    assert_eq!(top["clients"][0]["client"], ip);
    let (status, _) = edge
        .admin(
            reqwest::Method::DELETE,
            &format!("/admin/v1/security/reputation/{ip}"),
            None,
        )
        .await;
    assert_eq!(status, 204);
    let (_, score) = edge
        .admin(
            reqwest::Method::GET,
            &format!("/admin/v1/security/reputation/{ip}"),
            None,
        )
        .await;
    assert_eq!(score["score"], 0.0);

    let events = edge
        .audit_until(|e| e["source"] == "reputation" && e["action"] == "ban")
        .await;
    for action in ["challenge", "rate_limit", "throttle", "ban"] {
        assert!(
            events
                .iter()
                .any(|e| e["source"] == "reputation" && e["action"] == action),
            "no reputation {action} event"
        );
    }
    let metrics = edge.app.metrics.render();
    assert!(
        metrics.contains(r#"wafi_gateway_reputation_signals_total{signal="rule_block"} 8"#),
        "{metrics}"
    );
    assert!(
        metrics
            .contains(r#"wafi_gateway_enforcement_total{action="throttle",source="reputation"} 1"#)
    );
}

#[tokio::test]
async fn bans_spread_to_networks_and_autonomous_systems() {
    let dir = std::env::temp_dir().join(format!("wafi-esc-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("geo.mmdb");
    std::fs::write(
        &db,
        wafi_core::security::geo::testdb::build(&[
            ("203.0.113.0/24", "JP", 64999),
            ("192.0.2.0/24", "JP", 64999),
        ]),
    )
    .unwrap();
    let edge = Edge2::start(&format!(
        r#"
        [geo]
        country_database = "{db}"
        asn_database = "{db}"

        [[rules]]
        name = "trap"
        action = "ban"
        ban_secs = 600
        when = {{ path = ["/trap"] }}

        [reputation.escalation]
        bans_per_prefix = 3
        prefix_ban_secs = 900
        bans_per_asn = 4
        asn_action = "rate_limit"
        asn_requests_per_minute = 1
        "#,
        db = db.display()
    ))
    .await;
    for host in 1..=3 {
        assert_eq!(
            edge.get(&format!("203.0.113.{host}"), "/trap", false)
                .await
                .status(),
            403
        );
    }
    // The whole /24 is banned, including an address never seen.
    assert_eq!(edge.get("203.0.113.200", "/", false).await.status(), 403);
    let (_, bans) = edge
        .admin(reqwest::Method::GET, "/admin/v1/security/bans", None)
        .await;
    let net = bans["bans"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["prefix_len"] == 24)
        .expect("a network ban");
    assert_eq!(net["ip"], "203.0.113.0");
    let (_, enforcement) = edge
        .admin(reqwest::Method::GET, "/admin/v1/security/enforcement", None)
        .await;
    assert!(
        enforcement["bans"]
            .as_array()
            .unwrap()
            .contains(&json!("203.0.113.0/24"))
    );

    // A fourth ban in AS64999 (another network) flags the AS: one request a
    // minute for its clients.
    assert_eq!(edge.get("192.0.2.1", "/trap", false).await.status(), 403);
    let (_, flags) = edge
        .admin(reqwest::Method::GET, "/admin/v1/security/asn_flags", None)
        .await;
    assert_eq!(flags["flags"][0]["asn"], 64999, "{flags}");
    assert_eq!(edge.get("192.0.2.50", "/", false).await.status(), 200);
    assert_eq!(edge.get("192.0.2.50", "/", false).await.status(), 429);

    // Operators lift both.
    let (status, _) = edge
        .admin(
            reqwest::Method::DELETE,
            "/admin/v1/security/bans/203.0.113.0?prefix_len=24",
            None,
        )
        .await;
    assert_eq!(status, 204);
    assert_eq!(edge.get("203.0.113.200", "/", false).await.status(), 200);
    let (status, _) = edge
        .admin(
            reqwest::Method::DELETE,
            "/admin/v1/security/asn_flags/64999",
            None,
        )
        .await;
    assert_eq!(status, 204);
    assert_eq!(edge.get("192.0.2.51", "/", false).await.status(), 200);
    assert_eq!(edge.get("192.0.2.51", "/", false).await.status(), 200);
    edge.audit_until(|e| e["source"] == "escalation").await;
}

#[tokio::test]
async fn trusted_networks_are_never_banned_whole() {
    let edge = Edge2::start(
        r#"
        [[rules]]
        name = "trap"
        action = "ban"
        when = { path = ["/trap"] }
        [reputation.escalation]
        bans_per_prefix = 2
        "#,
    )
    .await;
    // 127.0.0.0/24 holds the trusted proxy (127.0.0.1).
    for host in [2, 3, 4] {
        edge.get(&format!("127.0.0.{host}"), "/trap", false).await;
    }
    let (_, bans) = edge
        .admin(reqwest::Method::GET, "/admin/v1/security/bans", None)
        .await;
    assert!(
        bans["bans"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["prefix_len"].is_null()),
        "{bans}"
    );
}

#[tokio::test]
async fn the_under_attack_mode_by_hand_and_by_itself() {
    let edge = Edge2::start(
        r#"
        [under_attack]
        api_requests_per_minute = 2
        budget_factor = 0.5
        [under_attack.auto]
        requests_per_second = 40
        for_secs = 1
        calm_secs = 2
        "#,
    )
    .await;
    let ip = "198.51.100.20";
    assert_eq!(edge.get(ip, "/", true).await.status(), 200);

    let (status, mode) = edge
        .admin(
            reqwest::Method::PUT,
            "/admin/v1/security/under_attack",
            Some(json!({"secs": 600, "reason": "drill"})),
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(mode["on"], true);
    assert_eq!(mode["mode"]["auto"], false);
    // Browsers get the challenge; API clients a tight budget.
    let page = edge.get(ip, "/", true).await;
    assert_eq!(page.status(), 403);
    assert!(page.text().await.unwrap().contains("challenge"));
    let api: Vec<u16> = futures_util::future::join_all((0..3).map(|_| async {
        edge.get("198.51.100.21", "/", false)
            .await
            .status()
            .as_u16()
    }))
    .await;
    assert_eq!(api.iter().filter(|s| **s == 429).count(), 1, "{api:?}");
    // The driver is told to tighten (syn_factor 0.5 by default).
    let (_, enforcement) = edge
        .admin(reqwest::Method::GET, "/admin/v1/security/enforcement", None)
        .await;
    assert_eq!(enforcement["syn_factor"], 0.5);
    // An operator's mode is not ended by calm.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (_, mode) = edge
        .admin(
            reqwest::Method::GET,
            "/admin/v1/security/under_attack",
            None,
        )
        .await;
    assert_eq!(mode["on"], true);
    let (status, _) = edge
        .admin(
            reqwest::Method::DELETE,
            "/admin/v1/security/under_attack",
            None,
        )
        .await;
    assert_eq!(status, 204);
    assert_eq!(edge.get(ip, "/", true).await.status(), 200);

    // A burst over 40 requests a second turns it on by itself...
    let deadline = Instant::now() + Duration::from_secs(6);
    let edge_ref = &edge;
    loop {
        futures_util::future::join_all((0..60).map(|i| async move {
            edge_ref
                .get(&format!("10.9.0.{}", i % 250), "/", false)
                .await
        }))
        .await;
        let (_, mode) = edge
            .admin(
                reqwest::Method::GET,
                "/admin/v1/security/under_attack",
                None,
            )
            .await;
        if mode["on"] == true {
            assert_eq!(mode["mode"]["auto"], true);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the automatic trigger never fired"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // ...and calm turns it off.
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (_, mode) = edge
            .admin(
                reqwest::Method::GET,
                "/admin/v1/security/under_attack",
                None,
            )
            .await;
        if mode["on"] == false {
            break;
        }
        assert!(Instant::now() < deadline, "the mode never ended");
    }
    let events = edge
        .audit_until(|e| e["source"] == "under_attack" && e["action"] == "off")
        .await;
    assert!(
        events
            .iter()
            .any(|e| e["source"] == "under_attack" && e["action"] == "on")
    );
}

/// Server-sent events from the admin API, as (event, data) pairs.
async fn sse(response: reqwest::Response) -> tokio::sync::mpsc::Receiver<(String, Value)> {
    let (tx, rx) = tokio::sync::mpsc::channel(64);
    tokio::spawn(async move {
        let mut body = response.bytes_stream();
        let mut buffer = String::new();
        let (mut event, mut data) = (String::new(), String::new());
        while let Some(Ok(chunk)) = body.next().await {
            buffer.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(end) = buffer.find('\n') {
                let line: String = buffer.drain(..=end).collect();
                let line = line.trim_end();
                if line.is_empty() {
                    if !event.is_empty() {
                        let value = serde_json::from_str(&data).unwrap_or(Value::Null);
                        if tx.send((event.clone(), value)).await.is_err() {
                            return;
                        }
                    }
                    event.clear();
                    data.clear();
                } else if let Some(v) = line.strip_prefix("event:") {
                    event = v.trim().into();
                } else if let Some(v) = line.strip_prefix("data:") {
                    data.push_str(v.trim_start());
                }
            }
        }
    });
    rx
}

#[tokio::test]
async fn the_enforcement_stream_carries_each_change_at_once() {
    let edge = Edge2::start("").await;
    edge.admin(
        reqwest::Method::PUT,
        "/admin/v1/security/bans/198.51.100.1",
        Some(json!({"secs": 600})),
    )
    .await;
    let response = edge
        .http
        .get(format!(
            "{}/admin/v1/security/enforcement/stream",
            edge.admin
        ))
        .bearer_auth(TOKEN)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let mut events = sse(response).await;
    let (kind, snapshot) = events.recv().await.unwrap();
    assert_eq!(kind, "snapshot");
    assert_eq!(snapshot["bans"], json!(["198.51.100.1/32"]));

    let started = Instant::now();
    edge.admin(
        reqwest::Method::PUT,
        "/admin/v1/security/bans/2001:db8::5",
        Some(json!({"secs": 600})),
    )
    .await;
    let (kind, change) = next_event(&mut events).await;
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(kind, "change");
    assert_eq!(change, json!({"type": "ban", "cidr": "2001:db8::/64"}));

    edge.admin(
        reqwest::Method::PUT,
        "/admin/v1/security/bans/198.51.100.99",
        Some(json!({"secs": 600, "prefix_len": 24})),
    )
    .await;
    assert_eq!(
        next_event(&mut events).await.1,
        json!({"type": "ban", "cidr": "198.51.100.0/24"})
    );
    edge.admin(
        reqwest::Method::PUT,
        "/admin/v1/security/throttles/198.51.100.2",
        Some(json!({"connections_per_second": 4})),
    )
    .await;
    assert_eq!(
        next_event(&mut events).await.1,
        json!({"type": "throttle", "cidr": "198.51.100.2/32", "connections_per_second": 4})
    );
    edge.admin(
        reqwest::Method::DELETE,
        "/admin/v1/security/bans/198.51.100.1",
        None,
    )
    .await;
    assert_eq!(
        next_event(&mut events).await.1,
        json!({"type": "unban", "cidr": "198.51.100.1/32"})
    );
    edge.admin(
        reqwest::Method::DELETE,
        "/admin/v1/security/throttles/198.51.100.2",
        None,
    )
    .await;
    assert_eq!(
        next_event(&mut events).await.1,
        json!({"type": "unthrottle", "cidr": "198.51.100.2/32"})
    );
    edge.admin(
        reqwest::Method::PUT,
        "/admin/v1/security/under_attack",
        None,
    )
    .await;
    assert_eq!(
        next_event(&mut events).await.1,
        json!({"type": "mode", "syn_factor": 0.5})
    );
}

async fn next_event(events: &mut tokio::sync::mpsc::Receiver<(String, Value)>) -> (String, Value) {
    tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("a change within two seconds")
        .unwrap()
}

/// The JA4 fingerprint of the test's TLS client, as the gateway saw it.
async fn our_ja4(edge: &Edge2, client: &reqwest::Client, url: &str) -> String {
    let response = client.get(format!("{url}/attack")).send().await.unwrap();
    assert_eq!(response.status(), 403);
    let events = edge.audit_until(|e| e["ja4"].is_string()).await;
    events
        .iter()
        .find_map(|e| e["ja4"].as_str())
        .expect("the fingerprint in the audit log")
        .to_string()
}

/// The gateway with its real TLS listener (`serve_public`), clients
/// connecting directly (no trusted proxy).
async fn start_tls(policy: &str) -> (Edge2, String, SocketAddr) {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let dir = std::env::temp_dir().join(format!("wafi-tls-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("cert.pem"), generated.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), generated.signing_key.serialize_pem()).unwrap();
    let edge = Edge2::start_with(policy, |config| {
        config.listen = "127.0.0.1:0".parse().unwrap();
        config.edge.trusted_proxies = vec![];
        config.sites[0].hosts = vec!["localhost".into()];
        config.tls = Some(Tls::Files {
            cert_file: dir.join("cert.pem"),
            key_file: dir.join("key.pem"),
        });
    })
    .await;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    let app = edge.app.clone();
    let gw = wafi_core::ext::Gateway::new(app.clone(), vec![]).unwrap();
    tokio::spawn(async move {
        wafi_core::edge::serve_public(
            app.clone(),
            wafi_core::public_service(gw),
            listener,
            wafi_core::edge::tls_config(&app).unwrap(),
            stopped,
        )
        .await
        .unwrap()
    });
    (edge, format!("https://localhost:{}", addr.port()), addr)
}

#[tokio::test]
async fn fingerprints_are_refused_before_the_handshake() {
    let (edge, url, addr) = start_tls(
        r#"
        [[rules]]
        name = "attack"
        action = "block"
        when = { path = ["/attack"] }
        [reputation.signals]
        ja4_refused = 7
        "#,
    )
    .await;
    let client = || {
        reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .resolve("localhost", addr)
            .build()
            .unwrap()
    };
    let ja4 = our_ja4(&edge, &client(), &url).await;

    let (status, _) = edge
        .admin(
            reqwest::Method::PUT,
            &format!("/admin/v1/security/ja4_bans/{ja4}"),
            Some(json!({"secs": 600, "reason": "tool"})),
        )
        .await;
    assert_eq!(status, 200);
    // No ServerHello for this fingerprint: the connection fails.
    let refused = client().get(format!("{url}/")).send().await;
    assert!(refused.is_err(), "{refused:?}");
    let (_, list) = edge
        .admin(reqwest::Method::GET, "/admin/v1/security/ja4_bans", None)
        .await;
    assert_eq!(list["bans"][0]["ja4"], ja4.as_str());
    let events = edge
        .audit_until(|e| e["source"] == "ja4" && e["action"] == "block")
        .await;
    assert!(
        events
            .iter()
            .any(|e| e["source"] == "ja4" && e["ja4"] == ja4.as_str())
    );
    // The client's reputation took the signal.
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (_, score) = edge
            .admin(
                reqwest::Method::GET,
                "/admin/v1/security/reputation/127.0.0.1",
                None,
            )
            .await;
        if score["score"].as_f64().unwrap() >= 7.0 {
            break;
        }
        assert!(Instant::now() < deadline, "{score}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (status, _) = edge
        .admin(
            reqwest::Method::DELETE,
            &format!("/admin/v1/security/ja4_bans/{ja4}"),
            None,
        )
        .await;
    assert_eq!(status, 204);
    // Served again.
    assert_eq!(
        client()
            .get(format!("{url}/"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // The policy's static list does the same.
    std::fs::write(
        edge.dir.join("policy.toml"),
        format!("ja4_deny = [\"{ja4}\"]\n"),
    )
    .unwrap();
    let (status, _) = edge
        .admin(reqwest::Method::POST, "/admin/v1/security/reload", None)
        .await;
    assert_eq!(status, 204);
    assert!(client().get(format!("{url}/")).send().await.is_err());
    assert!(
        edge.app
            .metrics
            .render()
            .contains(r#"wafi_gateway_enforcement_total{action="ja4_refused",source="ja4"} 2"#)
    );
}

#[tokio::test]
async fn bad_reputation_policies_are_refused() {
    let edge = Edge2::start("").await;
    for policy in [
        "[reputation]\nhalf_life_secs = 0",
        "[[reputation.ladder]]\nscore = 5\naction = \"rate_limit\"",
        "ja4_deny = [\"nope\"]",
        "[under_attack]\nsyn_factor = 2.0",
    ] {
        std::fs::write(edge.dir.join("policy.toml"), policy).unwrap();
        let (status, _) = edge
            .admin(reqwest::Method::POST, "/admin/v1/security/reload", None)
            .await;
        assert_eq!(status, 422, "{policy}");
    }
}

async fn score(edge: &Edge2, ip: &str) -> Value {
    edge.admin(
        reqwest::Method::GET,
        &format!("/admin/v1/security/reputation/{ip}"),
        None,
    )
    .await
    .1
}

/// The client's score once it reaches `at_least` (signals are recorded in
/// the background).
async fn wait_score(edge: &Edge2, ip: &str, at_least: f64) -> Value {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let s = score(edge, ip).await;
        if s["score"].as_f64().unwrap() >= at_least - 0.01 {
            return s;
        }
        assert!(Instant::now() < deadline, "{ip}: {s}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn behaviour_detectors_judge_responses() {
    let edge = Edge2::start(
        r#"
        [reputation]
        half_life_secs = 3600

        [[behavior]]
        name = "credential_stuffing"
        path = ["/login"]
        method = ["POST"]
        status = [401, 403]
        threshold = 3
        points = 15

        [[behavior]]
        name = "enumeration"
        status = [404]
        threshold = 5
        points = 10

        [[behavior]]
        name = "scraping"
        distinct_paths = 8
        points = 5
        "#,
    )
    .await;
    let post = |ip: &'static str| {
        edge.http
            .post(format!("{}/login", edge.url))
            .header("host", "app.test")
            .header("x-forwarded-for", ip)
            .send()
    };
    // Two failed logins: nothing; the third fires.
    for _ in 0..2 {
        assert_eq!(post("198.51.100.30").await.unwrap().status(), 401);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(score(&edge, "198.51.100.30").await["score"], 0.0);
    post("198.51.100.30").await.unwrap();
    let s = wait_score(&edge, "198.51.100.30", 15.0).await;
    assert_eq!(s["recent"][0]["signal"], "behavior:credential_stuffing");

    // Five 404s.
    for i in 0..5 {
        edge.get("198.51.100.31", &format!("/missing/{i}"), false)
            .await;
    }
    wait_score(&edge, "198.51.100.31", 10.0).await;

    // Eight distinct paths (and the 404s above counted for paths too: a
    // fresh client here).
    for i in 0..8 {
        assert_eq!(
            edge.get("198.51.100.32", &format!("/page/{i}"), false)
                .await
                .status(),
            200
        );
    }
    wait_score(&edge, "198.51.100.32", 5.0).await;

    // Ordinary traffic fires nothing.
    for _ in 0..20 {
        edge.get("198.51.100.33", "/", false).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(score(&edge, "198.51.100.33").await["score"], 0.0);

    let events = edge
        .audit_until(|e| e["source"] == "behavior" && e["rule"] == "scraping")
        .await;
    for name in ["credential_stuffing", "enumeration", "scraping"] {
        assert!(
            events
                .iter()
                .any(|e| e["source"] == "behavior" && e["rule"] == name),
            "{name}"
        );
    }
}

const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[tokio::test]
async fn clients_that_are_not_the_browser_they_claim() {
    let edge = Edge2::start(
        r#"
        [client_checks]
        signal = true

        [[rules]]
        name = "fake-browsers"
        action = "block"
        when = { client_mismatch = true, path = ["/strict"] }

        [reputation.signals]
        client_mismatch = 4
        "#,
    )
    .await;
    let get = |ip: &'static str, path: &'static str, browser_headers: bool| {
        let mut req = edge
            .http
            .get(format!("{}{path}", edge.url))
            .header("host", "app.test")
            .header("x-forwarded-for", ip)
            .header("x-forwarded-proto", "https")
            .header("user-agent", CHROME);
        if browser_headers {
            req = req
                .header("sec-ch-ua", "\"Chromium\";v=\"131\"")
                .header("sec-fetch-mode", "navigate");
        }
        req.send()
    };
    // A real Chrome's headers pass; a tool with Chrome's User-Agent does not.
    assert_eq!(
        get("198.51.100.40", "/strict", true)
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        get("198.51.100.41", "/strict", false)
            .await
            .unwrap()
            .status(),
        403
    );
    // Elsewhere it passes, but is signalled (once per ten minutes).
    assert_eq!(
        get("198.51.100.41", "/", false).await.unwrap().status(),
        200
    );
    assert_eq!(
        get("198.51.100.41", "/", false).await.unwrap().status(),
        200
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (_, s) = edge
            .admin(
                reqwest::Method::GET,
                "/admin/v1/security/reputation/198.51.100.41",
                None,
            )
            .await;
        let mismatches = s["recent"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["signal"] == "client_mismatch")
            .count();
        if mismatches > 0 {
            // Once (the block on /strict gave its own points).
            assert_eq!(mismatches, 1, "{s}");
            break;
        }
        assert!(Instant::now() < deadline, "{s}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let events = edge.audit_until(|e| e["source"] == "consistency").await;
    let event = events
        .iter()
        .find(|e| e["source"] == "consistency")
        .unwrap();
    assert_eq!(event["detail"], "headers: no sec-fetch-mode");
    assert_eq!(event["client_ip"], "198.51.100.41");
}

#[tokio::test]
async fn http2_fingerprints_in_rules_and_the_audit_log() {
    let (edge, url, addr) = start_tls(
        r#"
        [[rules]]
        name = "attack"
        action = "block"
        when = { path = ["/attack"] }
        [[rules]]
        name = "never"
        action = "block"
        when = { h2_fingerprint = ["0:0|0"] }
        "#,
    )
    .await;
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("localhost", addr)
        .http2_prior_knowledge()
        .build()
        .unwrap();
    // The blocked request's audit event carries the connection's HTTP/2
    // fingerprint.
    assert_eq!(
        client
            .get(format!("{url}/attack"))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let events = edge.audit_until(|e| e["h2"].is_string()).await;
    let h2 = events
        .iter()
        .find_map(|e| e["h2"].as_str())
        .expect("an HTTP/2 fingerprint")
        .to_string();
    assert!(h2.contains('|'), "{h2}");
    assert_eq!(
        client.get(format!("{url}/")).send().await.unwrap().status(),
        200
    );
    // A rule on it.
    std::fs::write(
        edge.dir.join("policy.toml"),
        format!("[[rules]]\nname = \"this-client\"\naction = \"block\"\nwhen = {{ h2_fingerprint = [\"{h2}\"] }}\n"),
    )
    .unwrap();
    edge.admin(reqwest::Method::POST, "/admin/v1/security/reload", None)
        .await;
    assert_eq!(
        client.get(format!("{url}/")).send().await.unwrap().status(),
        403
    );
    // HTTP/1.1 clients have none.
    let h1 = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve("localhost", addr)
        .http1_only()
        .build()
        .unwrap();
    assert_eq!(
        h1.get(format!("{url}/")).send().await.unwrap().status(),
        200
    );
}

#[tokio::test]
async fn deployments_share_threat_intelligence() {
    let a = Edge2::start("").await;
    std::fs::write(a.dir.join("intel.token"), "intel-token-0123456789").unwrap();
    std::fs::write(
        a.dir.join("policy.toml"),
        format!(
            r#"
            [[rules]]
            name = "attack"
            action = "block"
            when = {{ path = ["/attack"] }}
            [reputation.signals]
            rule_block = 10
            [intel]
            export_token_file = "{}"
            min_score = 20
            "#,
            a.dir.join("intel.token").display()
        ),
    )
    .unwrap();
    assert_eq!(
        a.admin(reqwest::Method::POST, "/admin/v1/security/reload", None)
            .await
            .0,
        204
    );
    // A bans one client and dislikes another (score 20).
    a.admin(
        reqwest::Method::PUT,
        "/admin/v1/security/bans/203.0.113.10",
        Some(json!({"secs": 600})),
    )
    .await;
    for _ in 0..2 {
        a.get("203.0.113.20", "/attack", false).await;
    }
    a.get("203.0.113.30", "/attack", false).await; // only 10: not listed
    let intel = format!("{}/.wafi/intel", a.url);
    let denied = a.http.get(&intel).send().await.unwrap();
    assert_eq!(denied.status(), 401);
    // Guessing is audited, and counts toward a ban.
    let (_, events) = a
        .admin(reqwest::Method::GET, "/admin/v1/security/events", None)
        .await;
    assert!(
        events["events"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|e| e["source"] == "intel"),
        "{events}"
    );
    let listed = a
        .http
        .get(&intel)
        .bearer_auth("intel-token-0123456789")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(listed.contains("203.0.113.10/32"), "{listed}");
    assert!(listed.contains("203.0.113.20/32"), "{listed}");
    assert!(!listed.contains("203.0.113.30"), "{listed}");
    let (_, json) = a
        .admin(
            reqwest::Method::GET,
            "/admin/v1/security/intel?format=json",
            None,
        )
        .await;
    assert_eq!(json["networks"].as_array().unwrap().len(), 2);

    // B subscribes to A's list: blocks those clients and seeds their
    // reputation.
    let dir = std::env::temp_dir().join(format!("wafi-intel-b-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("partner.token"), "intel-token-0123456789").unwrap();
    let b = Edge2::start(&format!(
        r#"
        [ip_sets.partner]
        url = "{intel}"
        bearer_token_file = "{}"
        [[rules]]
        name = "partner-listed"
        action = "block"
        when = {{ ip_set = ["partner"], path = ["/admin"] }}
        [reputation]
        seed_ip_sets = {{ partner = 30 }}
        [[reputation.ladder]]
        score = 25
        action = "rate_limit"
        requests_per_minute = 1
        "#,
        dir.join("partner.token").display()
    ))
    .await;
    let deadline = Instant::now() + Duration::from_secs(5);
    while b.get("203.0.113.10", "/admin", false).await.status() != 403 {
        assert!(Instant::now() < deadline, "B never loaded A's list");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(b.get("198.51.100.99", "/admin", false).await.status(), 200);
    // Seeded: 30 points from the start, past the rate-limit step.
    assert_eq!(b.get("203.0.113.20", "/", false).await.status(), 200);
    // One a minute (windows turn on the minute, so a second request may
    // land in the next one; a third cannot).
    let mut limited = 0;
    for _ in 0..2 {
        if b.get("203.0.113.20", "/", false).await.status() == 429 {
            limited += 1;
        }
    }
    assert!(limited >= 1);
    let (_, s) = b
        .admin(
            reqwest::Method::GET,
            "/admin/v1/security/reputation/203.0.113.20",
            None,
        )
        .await;
    assert_eq!(s["recent"][0]["signal"], "seed:partner");
}

const SHOP_API: &str = r##"
openapi: 3.0.3
info: {title: shop, version: "1"}
paths:
  /v1/orders:
    get:
      parameters: [{name: page, in: query}]
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema: {$ref: "#/components/schemas/Order"}
  /v1/orders/{id}:
    get: {}
components:
  schemas:
    Order:
      type: object
      required: [item, qty]
      additionalProperties: false
      properties:
        item: {type: string}
        qty: {type: integer, minimum: 1}
"##;

async fn start_api(enforce: &str) -> Edge2 {
    let dir = std::env::temp_dir().join(format!("wafi-api-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("shop.yaml"), SHOP_API).unwrap();
    let enforce = match enforce {
        "block" => wafi_core::api::ApiEnforce::Block,
        _ => wafi_core::api::ApiEnforce::Detect,
    };
    Edge2::start_with("[reputation.signals]\napi_violation = 3\n", |config| {
        config.sites[0].api = Some(wafi_core::api::ApiConfig {
            discover: true,
            schema: Some(dir.join("shop.yaml")),
            enforce,
            max_endpoints: 100,
        });
    })
    .await
}

#[tokio::test]
async fn api_requests_are_held_to_the_description() {
    let edge = start_api("block").await;
    let ip = "198.51.100.60";
    let post = |body: &'static str| {
        edge.http
            .post(format!("{}/v1/orders", edge.url))
            .header("host", "app.test")
            .header("x-forwarded-for", ip)
            .header("content-type", "application/json")
            .body(body)
            .send()
    };
    assert_eq!(edge.get(ip, "/v1/orders?page=2", false).await.status(), 200);
    assert_eq!(edge.get(ip, "/v1/orders/17", false).await.status(), 200);
    assert_eq!(
        post(r#"{"item":"book","qty":2}"#).await.unwrap().status(),
        200
    );
    // Empty POST (no body / Content-Length: 0) must still enforce
    // `requestBody.required: true`!
    assert_eq!(
        edge.http
            .post(format!("{}/v1/orders", edge.url))
            .header("host", "app.test")
            .header("x-forwarded-for", ip)
            .send()
            .await
            .unwrap()
            .status(),
        400,
        "empty POST must not bypass OpenAPI requestBody.required"
    );
    let unknown = edge.get(ip, "/v1/users", false).await;
    assert_eq!(unknown.status(), 404);
    assert_eq!(
        unknown.json::<Value>().await.unwrap()["error"],
        "request not in the API description"
    );
    assert_eq!(
        edge.http
            .delete(format!("{}/v1/orders/17", edge.url))
            .header("host", "app.test")
            .header("x-forwarded-for", ip)
            .send()
            .await
            .unwrap()
            .status(),
        405
    );
    assert_eq!(
        edge.get(ip, "/v1/orders?debug=1", false).await.status(),
        400
    );
    let bad = post(r#"{"item":"book","qty":0,"admin":true}"#)
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
    assert!(bad.text().await.unwrap().contains("qty"));
    // Each violation counted against the client (3 points, four times).
    let s = wait_score(&edge, ip, 12.0).await;
    assert_eq!(s["recent"][0]["signal"], "api_violation");

    // Discovery saw what passed.
    let (_, inventory) = edge
        .admin(
            reqwest::Method::GET,
            "/admin/v1/api/inventory?site=app.test",
            None,
        )
        .await;
    let paths: Vec<String> = inventory["endpoints"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            format!(
                "{} {}",
                e["method"].as_str().unwrap(),
                e["path"].as_str().unwrap()
            )
        })
        .collect();
    assert!(paths.contains(&"GET /v1/orders".to_string()), "{paths:?}");
    assert!(
        paths.contains(&"GET /v1/orders/{id}".to_string()),
        "{paths:?}"
    );
    assert!(paths.contains(&"POST /v1/orders".to_string()), "{paths:?}");
    let (_, draft) = edge
        .admin(
            reqwest::Method::GET,
            "/admin/v1/api/openapi?site=app.test",
            None,
        )
        .await;
    let spec = wafi_core::api::Spec::compile(&draft).unwrap();
    assert!(spec.check("GET", "/v1/orders/5", "").is_ok());
    assert!(spec.check("GET", "/v1/orders", "page=3").is_ok());
    let (status, _) = edge
        .admin(
            reqwest::Method::GET,
            "/admin/v1/api/inventory?site=nope",
            None,
        )
        .await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn api_violations_are_only_recorded_in_detect_mode() {
    let edge = start_api("detect").await;
    assert_eq!(
        edge.get("198.51.100.61", "/v1/users", false).await.status(),
        200
    );
    let events = edge
        .audit_until(|e| e["source"] == "api" && e["action"] == "detect")
        .await;
    let event = events.iter().find(|e| e["source"] == "api").unwrap();
    assert!(
        event["detail"]
            .as_str()
            .unwrap()
            .contains("not in the API description")
    );
}

async fn publish(edge: &Edge2, query: &str, text: &str) -> (u16, Value) {
    let response = edge
        .http
        .post(format!("{}/admin/v1/security/policy{query}", edge.admin))
        .bearer_auth(TOKEN)
        .body(text.to_string())
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn policies_are_versioned_published_and_rolled_back() {
    let edge = Edge2::start("").await;
    let block = |path: &str| {
        format!(
            "[[rules]]\nname = \"no-{p}\"\naction = \"block\"\nwhen = {{ path = [\"/{p}\"] }}\n",
            p = path
        )
    };
    // A broken policy is refused, and nothing is published.
    let (status, error) = publish(&edge, "", "[[rules]]\nname = \"x\"\naction = \"nope\"\n").await;
    assert_eq!(status, 422, "{error}");
    let (status, _) = edge
        .admin(
            reqwest::Method::POST,
            "/admin/v1/security/policy/validate",
            None,
        )
        .await;
    assert_eq!(status, 200, "an empty policy is valid");

    let (status, v1) = publish(&edge, "?comment=first", &block("one")).await;
    assert_eq!(status, 200, "{v1}");
    assert_eq!(v1["version"]["version"], 1);
    assert_eq!(v1["applied_here"], true);
    assert_eq!(edge.get("198.51.100.70", "/one", false).await.status(), 403);
    let (_, v2) = publish(&edge, "", &block("two")).await;
    assert_eq!(v2["version"]["version"], 2);
    assert_eq!(edge.get("198.51.100.70", "/one", false).await.status(), 200);
    assert_eq!(edge.get("198.51.100.70", "/two", false).await.status(), 403);
    // The file holds the version; the history both.
    assert_eq!(
        std::fs::read_to_string(edge.dir.join("policy.toml")).unwrap(),
        block("two")
    );
    let (_, versions) = edge
        .admin(
            reqwest::Method::GET,
            "/admin/v1/security/policy/versions",
            None,
        )
        .await;
    let list = versions["versions"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[1]["comment"], "first");
    assert_eq!(list[1]["author"], "admin token (token)");
    let (_, one) = edge
        .admin(
            reqwest::Method::GET,
            "/admin/v1/security/policy/versions/1",
            None,
        )
        .await;
    assert_eq!(one["text"], block("one"));

    // Rolled back: version 1's text as version 3.
    let (status, v3) = edge
        .admin(
            reqwest::Method::POST,
            "/admin/v1/security/policy/rollback/1",
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(v3["version"]["version"], 3);
    assert_eq!(v3["version"]["comment"], "rollback to version 1");
    assert_eq!(edge.get("198.51.100.70", "/one", false).await.status(), 403);
    let (_, current) = edge
        .admin(reqwest::Method::GET, "/admin/v1/security/policy", None)
        .await;
    assert_eq!(current["applied"]["version"], 3);
    assert_eq!(current["applied"]["ok"], true);

    // A dry-run rule turned on: published as version 4, comments kept.
    let trial = "# trial rule\n[[rules]]\nname = \"maybe\"\naction = \"block\"\ndry_run = true  # watch first\nwhen = { path = [\"/maybe\"] }\n";
    publish(&edge, "", trial).await;
    assert_eq!(
        edge.get("198.51.100.70", "/maybe", false).await.status(),
        200
    );
    let (status, promoted) = edge
        .admin(
            reqwest::Method::POST,
            "/admin/v1/security/rules/maybe/promote",
            None,
        )
        .await;
    assert_eq!(status, 200, "{promoted}");
    assert_eq!(
        edge.get("198.51.100.70", "/maybe", false).await.status(),
        403
    );
    let text = std::fs::read_to_string(edge.dir.join("policy.toml")).unwrap();
    assert!(text.contains("dry_run = false  # watch first"), "{text}");
    let (status, _) = edge
        .admin(
            reqwest::Method::POST,
            "/admin/v1/security/rules/maybe/promote",
            None,
        )
        .await;
    assert_eq!(status, 409, "no longer a dry run");
    let (status, _) = edge
        .admin(
            reqwest::Method::POST,
            "/admin/v1/security/rules/nope/promote",
            None,
        )
        .await;
    assert_eq!(status, 404);
}

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

#[tokio::test]
async fn false_positives_become_exclusions() {
    let edge = Edge2::start_with("", |config| {
        config.waf = Some(wafi_core::waf::WafConfig {
            mode: wafi_core::waf::WafMode::Detect,
            rules: vec![
                repo("deploy/gateway/waf/wafi-engine.conf"),
                repo("third_party/coreruleset/crs-setup.conf.example"),
                repo("deploy/gateway/waf/wafi-before-crs.conf"),
                repo("third_party/coreruleset/rules/*.conf"),
            ],
        });
    })
    .await;
    let suspicious = "/search?q=1%27%20OR%20%271%27%3D%271";
    for _ in 0..3 {
        assert_eq!(
            edge.get("198.51.100.90", suspicious, true).await.status(),
            200
        );
    }
    let (_, stats) = edge
        .admin(reqwest::Method::GET, "/admin/v1/security/rules/stats", None)
        .await;
    let waf: Vec<&Value> = stats["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["kind"] == "waf")
        .collect();
    assert!(!waf.is_empty(), "{stats}");
    let sqli = waf
        .iter()
        .find(|r| r["rule"].as_str().unwrap().starts_with("942"))
        .expect("a SQL injection rule");
    assert_eq!(sqli["hits"], 3);
    assert_eq!(sqli["detected"], 3);
    assert_eq!(sqli["variables"][0]["value"], "ARGS:q");
    assert_eq!(sqli["paths"][0]["value"], "/search");

    let (_, suggestions) = edge
        .admin(
            reqwest::Method::GET,
            "/admin/v1/security/waf/suggestions?site=app.test",
            None,
        )
        .await;
    let suggestion = suggestions["suggestions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["variable"] == "ARGS:q")
        .expect("an exclusion for ARGS:q")
        .clone();
    let toml = suggestion["toml"].as_str().unwrap();
    assert!(
        toml.starts_with("[[waf.sites.\"app.test\".exclusions]]"),
        "{toml}"
    );

    // Published, the hits stop.
    let (status, published) = publish(&edge, "?comment=false%20positive", toml).await;
    assert_eq!(status, 200, "{published}");
    let before = sqli["hits"].as_u64().unwrap();
    assert_eq!(
        edge.get("198.51.100.90", suspicious, true).await.status(),
        200
    );
    let (_, stats) = edge
        .admin(reqwest::Method::GET, "/admin/v1/security/rules/stats", None)
        .await;
    let after = stats["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["rule"] == sqli["rule"])
        .unwrap()["hits"]
        .as_u64()
        .unwrap();
    assert_eq!(after, before, "the excluded variable still matches");
}

async fn put_patch(edge: &Edge2, patch: Value) -> (u16, Value) {
    edge.admin(
        reqwest::Method::POST,
        "/admin/v1/security/patches",
        Some(patch),
    )
    .await
}

#[tokio::test]
async fn virtual_patches_detect_then_block() {
    let edge = Edge2::start_with("", |config| {
        config.waf = Some(wafi_core::waf::WafConfig {
            mode: wafi_core::waf::WafMode::Block,
            rules: vec![
                repo("deploy/gateway/waf/wafi-engine.conf"),
                repo("third_party/coreruleset/crs-setup.conf.example"),
                repo("deploy/gateway/waf/wafi-before-crs.conf"),
                repo("third_party/coreruleset/rules/*.conf"),
            ],
        });
    })
    .await;
    let ip = "198.51.100.95";
    assert_eq!(edge.get(ip, "/upload/x", false).await.status(), 200);

    // A request-condition patch, watched first.
    let (status, patch) = put_patch(
        &edge,
        json!({"id": "cve-2026-0001", "description": "upload RCE", "when": {"path": ["/upload"], "method": ["GET"]}}),
    )
    .await;
    assert_eq!(status, 200, "{patch}");
    assert_eq!(patch["mode"], "detect");
    assert_eq!(patch["author"], "admin token (token)");
    assert_eq!(edge.get(ip, "/upload/x", false).await.status(), 200);
    edge.audit_until(|e| {
        e["source"] == "patch" && e["action"] == "detect" && e["rule"] == "cve-2026-0001"
    })
    .await;
    // Promoted: blocked.
    let (status, _) = edge
        .admin(
            reqwest::Method::POST,
            "/admin/v1/security/patches/cve-2026-0001/promote",
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(edge.get(ip, "/upload/x", false).await.status(), 403);
    assert_eq!(edge.get(ip, "/other", false).await.status(), 200);
    // Kept across restarts (this instance's state directory).
    let kept = std::fs::read_to_string(edge.dir.join("state/patches.json")).unwrap();
    assert!(kept.contains("cve-2026-0001"));
    let (status, _) = edge
        .admin(
            reqwest::Method::DELETE,
            "/admin/v1/security/patches/cve-2026-0001",
            None,
        )
        .await;
    assert_eq!(status, 204);
    assert_eq!(edge.get(ip, "/upload/x", false).await.status(), 200);

    // A SecLang patch: the WAF reloads with it.
    let rule = "SecRule ARGS:cmd \"@streq rm\" \"id:9100001,phase:2,deny,status:403,log,msg:'virtual patch: cmd'\"";
    let (status, error) = put_patch(&edge, json!({"id": "broken", "seclang": "SecRule ARGS \"@nosuchop x\" \"id:9100002,phase:2,deny\""})).await;
    assert_eq!(status, 422, "{error}");
    let (status, _) = put_patch(&edge, json!({"id": "cmd", "seclang": rule})).await;
    assert_eq!(status, 200);
    assert_eq!(
        edge.get(ip, "/run?cmd=rm", false).await.status(),
        200,
        "detect: passes"
    );
    let (status, _) = edge
        .admin(
            reqwest::Method::POST,
            "/admin/v1/security/patches/cmd/promote",
            None,
        )
        .await;
    assert_eq!(status, 200);
    assert_eq!(edge.get(ip, "/run?cmd=rm", false).await.status(), 403);
    assert_eq!(edge.get(ip, "/run?cmd=ls", false).await.status(), 200);

    // One that lapses.
    put_patch(
        &edge,
        json!({"id": "short", "mode": "block", "expires_secs": 1, "when": {"path": ["/short"]}}),
    )
    .await;
    assert_eq!(edge.get(ip, "/short", false).await.status(), 403);
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(edge.get(ip, "/short", false).await.status(), 200);
    let (_, list) = edge
        .admin(reqwest::Method::GET, "/admin/v1/security/patches", None)
        .await;
    assert!(
        list["patches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "cmd")
    );
}

#[tokio::test]
async fn upstreams_can_tell_requests_came_through_wafi() {
    let dir = std::env::temp_dir().join(format!("wafi-origin-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let secret = "0123456789abcdef0123456789abcdef-site";
    std::fs::write(dir.join("origin.secret"), secret).unwrap();
    let edge = Edge2::start_with("", |config| {
        config.sites[0].origin_auth = Some(wafi_core::origin::OriginAuthConfig {
            mode: wafi_core::origin::OriginMode::Hmac,
            secret_file: dir.join("origin.secret"),
            header: "x-wafi-origin".into(),
        });
    })
    .await;
    // A client's own value is replaced.
    let seen: Value = edge
        .http
        .get(format!("{}/echo-origin?q=1", edge.url))
        .header("host", "app.test")
        .header("x-forwarded-for", "198.51.100.99")
        .header("x-wafi-origin", "t=1,sig=forged")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let value = seen["origin"].as_str().unwrap();
    assert!(
        value.starts_with("t=") && !value.contains("forged"),
        "{seen}"
    );
    let now = wafi_common::util::unix_now() as u64;
    assert!(wafi_core::origin::verify(
        &[secret],
        value,
        "GET",
        seen["host"].as_str().unwrap(),
        seen["path"].as_str().unwrap(),
        now,
        300
    ));
    // Not valid for another path, or with another secret.
    assert!(!wafi_core::origin::verify(
        &[secret],
        value,
        "GET",
        "app.test",
        "/other",
        now,
        300
    ));
    assert!(!wafi_core::origin::verify(
        &["x".repeat(32).as_str()],
        value,
        "GET",
        "app.test",
        "/echo-origin?q=1",
        now,
        300
    ));
}

#[tokio::test]
async fn a_full_link_is_reported_and_turns_the_mode_on() {
    let dir = std::env::temp_dir().join(format!("wafi-link-{}", wafi_common::rand::u64(..)));
    let stats = dir.join("eth9/statistics");
    std::fs::create_dir_all(&stats).unwrap();
    let write = |bytes: u64, packets: u64| {
        std::fs::write(stats.join("rx_bytes"), bytes.to_string()).unwrap();
        std::fs::write(stats.join("rx_packets"), packets.to_string()).unwrap();
        std::fs::write(stats.join("rx_dropped"), "0").unwrap();
    };
    write(0, 0);
    let edge = Edge2::start_with("", |config| {
        config.volumetric = Some(wafi_core::security::volumetric::VolumetricConfig {
            interface: "eth9".into(),
            capacity_mbps: 1000,
            threshold: 0.8,
            for_secs: 2,
            under_attack: true,
            statistics_dir: dir.clone(),
        });
    })
    .await;
    // About 950 Mbit/s for six seconds: the counters as a flood moves them.
    let started = Instant::now();
    let deadline = started + Duration::from_secs(8);
    let mut on = false;
    while Instant::now() < deadline {
        let secs = started.elapsed().as_secs_f64();
        write((secs * 118_750_000.0) as u64, (secs * 1_500_000.0) as u64);
        let (_, mode) = edge
            .admin(
                reqwest::Method::GET,
                "/admin/v1/security/under_attack",
                None,
            )
            .await;
        if mode["on"] == true {
            assert!(
                mode["mode"]["reason"]
                    .as_str()
                    .unwrap()
                    .starts_with("volumetric:")
            );
            on = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(on, "the full link did not turn the mode on");
    let metrics = edge.app.metrics.render();
    let utilization: i64 = metrics
        .lines()
        .find(|l| l.starts_with("wafi_gateway_nic_utilization_percent "))
        .and_then(|l| l.rsplit(' ').next()?.parse().ok())
        .unwrap();
    assert!((80..=110).contains(&utilization), "{utilization}%");
    edge.audit_until(|e| e["source"] == "volumetric_suspected")
        .await;
}
