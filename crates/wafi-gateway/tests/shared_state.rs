//! Two gateway instances sharing rate limits and bans through Redis.
//! Needs a Redis server: WAFI_TEST_REDIS_URL (and WAFI_TEST_REDIS_PASSWORD
//! if it requires one); skipped otherwise.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use wafi_auth::keys::KeyStore;
use wafi_core::config::{Config, Edge, SecurityConfig, Site, SiteKind};
use wafi_core::security::shared::RedisConfig;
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

struct Instance {
    url: String,
    admin: String,
    app: Arc<App>,
}

async fn instance(
    dir: &std::path::Path,
    name: &str,
    redis: &RedisConfig,
    upstream: SocketAddr,
) -> Instance {
    let state = dir.join(name);
    let config = Config {
        sites: vec![Site {
            hosts: vec![],
            kind: SiteKind::proxy(),
            upstreams: vec![format!("http://{upstream}")],
            routes: vec![],
            waf: None,
            max_body_bytes: None,
            ..Default::default()
        }],
        edge: Edge {
            trusted_proxies: vec!["127.0.0.1".into()],
            ..Edge::default()
        },
        security: SecurityConfig {
            policy_file: Some(dir.join("policy.toml")),
            audit_log: None,
            state_dir: Some(state),
            redis: Some(redis.clone()),
            exporters: vec![],
        },
        ..Config::default()
    };
    let gw = build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
    gw.spawn_tasks();
    Instance {
        url: format!("http://{}", serve(public_router(gw.clone())).await),
        admin: format!("http://{}", serve(admin_router(gw.clone())).await),
        app: gw.app.clone(),
    }
}

#[tokio::test]
async fn instances_share_rate_limits_and_bans() {
    let Ok(url) = std::env::var("WAFI_TEST_REDIS_URL") else {
        eprintln!("WAFI_TEST_REDIS_URL not set; skipping");
        return;
    };
    let dir = std::env::temp_dir().join(format!("wafi-shared-{}", fastrand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let password_file = std::env::var("WAFI_TEST_REDIS_PASSWORD").ok().map(|p| {
        std::fs::write(dir.join("redis.pass"), p).unwrap();
        dir.join("redis.pass")
    });
    std::fs::write(
        dir.join("policy.toml"),
        "[[rules]]\nname = \"login\"\naction = \"rate_limit\"\nlimit = { requests = 4, window_secs = 60 }\nwhen = { path = [\"/login\"] }\n",
    )
    .unwrap();
    let redis = RedisConfig {
        url,
        password_file,
        managed_identity_object_id: None,
        managed_identity_client_id: None,
        key_prefix: format!("wafi-test-{}:", fastrand::u64(..)),
        timeout_ms: 1000,
    };
    let upstream = serve(axum::Router::new().fallback(|| async { "ok" })).await;
    let a = instance(&dir, "a", &redis, upstream).await;
    let b = instance(&dir, "b", &redis, upstream).await;
    let http = reqwest::Client::new();
    let get = |base: &str, path: &str, ip: &str| {
        http.get(format!("{base}{path}"))
            .header("x-forwarded-for", ip)
            .send()
    };

    // Four logins per minute in total, wherever they land.
    for base in [&a.url, &b.url, &a.url, &b.url] {
        assert_eq!(
            get(base, "/login", "198.51.100.5").await.unwrap().status(),
            200
        );
    }
    assert_eq!(
        get(&a.url, "/login", "198.51.100.5")
            .await
            .unwrap()
            .status(),
        429
    );
    assert_eq!(
        get(&b.url, "/login", "198.51.100.5")
            .await
            .unwrap()
            .status(),
        429
    );

    // A ban on one instance applies on the other within moments.
    let banned = http
        .put(format!("{}/admin/v1/security/bans/203.0.113.66", a.admin))
        .bearer_auth("admin")
        .json(&serde_json::json!({"secs": 300, "reason": "shared"}))
        .send()
        .await
        .unwrap();
    assert_eq!(banned.status(), 200);
    let mut seen = false;
    for _ in 0..50 {
        if get(&b.url, "/", "203.0.113.66").await.unwrap().status() == 403 {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(seen, "ban did not propagate");

    // Lifting it on the other instance lifts it everywhere.
    let lifted = http
        .delete(format!("{}/admin/v1/security/bans/203.0.113.66", b.admin))
        .bearer_auth("admin")
        .send()
        .await
        .unwrap();
    assert_eq!(lifted.status(), 204);
    let mut cleared = false;
    for _ in 0..50 {
        if get(&a.url, "/", "203.0.113.66").await.unwrap().status() == 200 {
            cleared = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(cleared, "unban did not propagate");
    assert!(b.app.security.state.bans().is_empty());

    // A third instance starting later picks up existing bans.
    a.app
        .security
        .state
        .ban("203.0.113.77".parse().unwrap(), 300, "before c")
        .await;
    let c = instance(&dir, "c", &redis, upstream).await;
    let mut synced = false;
    for _ in 0..50 {
        if get(&c.url, "/", "203.0.113.77").await.unwrap().status() == 403 {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(synced, "new instance did not load the shared bans");
    std::fs::remove_dir_all(dir).unwrap();
}

/// Polls `check` for up to five seconds.
async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..50 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{what} did not propagate");
}

#[tokio::test]
async fn instances_share_reputation_and_enforcement() {
    let Ok(url) = std::env::var("WAFI_TEST_REDIS_URL") else {
        eprintln!("WAFI_TEST_REDIS_URL not set; skipping");
        return;
    };
    let dir = std::env::temp_dir().join(format!("wafi-shared-rep-{}", fastrand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let password_file = std::env::var("WAFI_TEST_REDIS_PASSWORD").ok().map(|p| {
        std::fs::write(dir.join("redis.pass"), p).unwrap();
        dir.join("redis.pass")
    });
    std::fs::write(
        dir.join("policy.toml"),
        r#"
[[rules]]
name = "attack"
action = "block"
when = { path = ["/attack"] }
[reputation]
half_life_secs = 3600
[reputation.signals]
rule_block = 10
[[reputation.ladder]]
score = 20
action = "rate_limit"
requests_per_minute = 1
[[reputation.ladder]]
score = 30
action = "throttle"
connections_per_second = 5
"#,
    )
    .unwrap();
    let redis = RedisConfig {
        url,
        password_file,
        managed_identity_object_id: None,
        managed_identity_client_id: None,
        key_prefix: format!("wafi-test-{}:", fastrand::u64(..)),
        timeout_ms: 1000,
    };
    let upstream = serve(axum::Router::new().fallback(|| async { "ok" })).await;
    let a = instance(&dir, "a", &redis, upstream).await;
    let b = instance(&dir, "b", &redis, upstream).await;
    // Let both subscribe before anything happens.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let http = reqwest::Client::new();
    let get = |base: &str, path: &str, ip: &str| {
        http.get(format!("{base}{path}"))
            .header("x-forwarded-for", ip)
            .send()
    };
    let admin =
        |method: reqwest::Method, base: &str, path: &str, body: Option<serde_json::Value>| {
            let mut req = http
                .request(method, format!("{base}{path}"))
                .bearer_auth("admin");
            if let Some(body) = body {
                req = req.json(&body);
            }
            req.send()
        };
    let ip = "198.51.100.40";
    // Ten points on each instance: one score of 20 in Redis.
    assert_eq!(get(&a.url, "/attack", ip).await.unwrap().status(), 403);
    assert_eq!(get(&b.url, "/attack", ip).await.unwrap().status(), 403);
    let score = |inst: &Instance| {
        inst.app
            .security
            .reputation
            .current(ip.parse().unwrap(), 3_600_000)
    };
    eventually("the shared score", || async {
        score(&a) > 19.9 && score(&b) > 19.9
    })
    .await;
    // The rate-limit step applies on both.
    for inst in [&a, &b] {
        let first = get(&inst.url, "/", ip).await.unwrap().status();
        let second = get(&inst.url, "/", ip).await.unwrap().status();
        assert!(first == 429 || second == 429, "{first} {second}");
    }
    // 30 (a third block, anywhere): throttled everywhere.
    get(&a.url, "/attack", ip).await.unwrap();
    eventually("the throttle", || async {
        b.app
            .security
            .state
            .throttled(ip.parse().unwrap())
            .is_some()
    })
    .await;

    // Network bans, JA4 bans, flagged networks, the under-attack mode.
    admin(
        reqwest::Method::PUT,
        &a.admin,
        "/admin/v1/security/bans/203.0.113.9",
        Some(serde_json::json!({"secs": 300, "prefix_len": 24})),
    )
    .await
    .unwrap();
    eventually("the network ban", || async {
        get(&b.url, "/", "203.0.113.200").await.unwrap().status() == 403
    })
    .await;
    let ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1";
    admin(
        reqwest::Method::PUT,
        &b.admin,
        &format!("/admin/v1/security/ja4_bans/{ja4}"),
        None,
    )
    .await
    .unwrap();
    eventually("the JA4 ban", || async {
        a.app.security.state.ja4_banned(ja4).is_some()
    })
    .await;
    admin(
        reqwest::Method::PUT,
        &a.admin,
        "/admin/v1/security/asn_flags/64777",
        None,
    )
    .await
    .unwrap();
    eventually("the AS flag", || async {
        b.app.security.state.asn_flag(64777).is_some()
    })
    .await;
    admin(
        reqwest::Method::PUT,
        &b.admin,
        "/admin/v1/security/under_attack",
        Some(serde_json::json!({"secs": 300})),
    )
    .await
    .unwrap();
    eventually("the under-attack mode", || async {
        a.app.security.state.under_attack().is_some()
    })
    .await;
    admin(
        reqwest::Method::DELETE,
        &a.admin,
        "/admin/v1/security/under_attack",
        None,
    )
    .await
    .unwrap();
    eventually("the end of the mode", || async {
        b.app.security.state.under_attack().is_none()
    })
    .await;

    // A later instance loads it all from Redis.
    let c = instance(&dir, "c", &redis, upstream).await;
    eventually("the snapshot", || async {
        c.app.security.state.ja4_banned(ja4).is_some()
            && c.app.security.state.asn_flag(64777).is_some()
            && c.app
                .security
                .state
                .throttled(ip.parse().unwrap())
                .is_some()
            && c.app
                .security
                .state
                .banned("203.0.113.1".parse().unwrap())
                .is_some()
    })
    .await;
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn redis_outage_falls_back_to_local_state() {
    let dir = std::env::temp_dir().join(format!("wafi-shared-down-{}", fastrand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        "[[rules]]\nname = \"login\"\naction = \"rate_limit\"\nlimit = { requests = 2, window_secs = 60 }\n",
    )
    .unwrap();
    let redis = RedisConfig {
        url: "redis://127.0.0.1:1".into(),
        password_file: None,
        managed_identity_object_id: None,
        managed_identity_client_id: None,
        key_prefix: "wafi:".into(),
        timeout_ms: 200,
    };
    let upstream = serve(axum::Router::new().fallback(|| async { "ok" })).await;
    let a = instance(&dir, "a", &redis, upstream).await;
    let http = reqwest::Client::new();
    let mut statuses = Vec::new();
    for _ in 0..3 {
        let r = http
            .get(format!("{}/x", a.url))
            .header("x-forwarded-for", "198.51.100.9")
            .send()
            .await
            .unwrap();
        statuses.push(r.status().as_u16());
    }
    assert_eq!(statuses, [200, 200, 429], "limits still apply per instance");
    assert!(a.app.metrics.redis_errors.get() >= 3);
    a.app
        .security
        .state
        .ban("198.51.100.10".parse().unwrap(), 60, "local")
        .await;
    let r = http
        .get(format!("{}/x", a.url))
        .header("x-forwarded-for", "198.51.100.10")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403, "bans still apply locally");
    std::fs::remove_dir_all(dir).unwrap();
}
