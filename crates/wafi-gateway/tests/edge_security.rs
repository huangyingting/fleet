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

async fn upstream() -> SocketAddr {
    serve(axum::Router::new().fallback(|| async { "ok" })).await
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
        let dir = std::env::temp_dir().join(format!("wafi-enforce-{}", fastrand::u64(..)));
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
    let dir = std::env::temp_dir().join(format!("wafi-esc-{}", fastrand::u64(..)));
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

#[tokio::test]
async fn fingerprints_are_refused_before_the_handshake() {
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let dir = std::env::temp_dir().join(format!("wafi-ja4-{}", fastrand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("cert.pem"), generated.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), generated.signing_key.serialize_pem()).unwrap();
    let edge = Edge2::start_with(
        r#"
        [[rules]]
        name = "attack"
        action = "block"
        when = { path = ["/attack"] }
        [reputation.signals]
        ja4_refused = 7
        "#,
        |config| {
            config.listen = "127.0.0.1:0".parse().unwrap();
            config.edge.trusted_proxies = vec![];
            config.tls = Some(Tls::Files {
                cert_file: dir.join("cert.pem"),
                key_file: dir.join("key.pem"),
            });
        },
    )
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
    let url = format!("https://localhost:{}", addr.port());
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
    // Served again (421: the test's name is no site of the gateway).
    assert_eq!(
        client()
            .get(format!("{url}/"))
            .send()
            .await
            .unwrap()
            .status(),
        421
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
