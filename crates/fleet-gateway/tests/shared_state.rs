//! Two gateway instances sharing rate limits and bans through Redis.
//! Needs a Redis server: FLEET_TEST_REDIS_URL (and FLEET_TEST_REDIS_PASSWORD
//! if it requires one); skipped otherwise.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use fleet_auth::keys::KeyStore;
use fleet_core::config::{Config, Edge, SecurityConfig, Site, SiteKind};
use fleet_core::security::shared::RedisConfig;
use fleet_core::{App, admin_router, public_router};
use fleet_gateway::{Settings, build};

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
    let Ok(url) = std::env::var("FLEET_TEST_REDIS_URL") else {
        eprintln!("FLEET_TEST_REDIS_URL not set; skipping");
        return;
    };
    let dir = std::env::temp_dir().join(format!("fleet-shared-{}", fastrand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let password_file = std::env::var("FLEET_TEST_REDIS_PASSWORD").ok().map(|p| {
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
        key_prefix: format!("fleet-test-{}:", fastrand::u64(..)),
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

#[tokio::test]
async fn redis_outage_falls_back_to_local_state() {
    let dir = std::env::temp_dir().join(format!("fleet-shared-down-{}", fastrand::u64(..)));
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
        key_prefix: "fleet:".into(),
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
