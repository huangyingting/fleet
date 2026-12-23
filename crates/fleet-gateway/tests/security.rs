//! Security policy end to end: rules, allow-listing, rate limits, geography,
//! automatic and manual bans, hot reload, origin protection, per-site CRS
//! tuning and the audit log.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::http::HeaderMap;
use fleet_gateway::config::{Config, Edge, RequiredHeader, SecurityConfig, Site, SiteKind};
use fleet_gateway::keys::KeyStore;
use fleet_gateway::waf::{WafConfig, WafMode};
use fleet_gateway::{App, admin_router, public_router};
use serde_json::Value;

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
    let echo = |uri: axum::http::Uri, _headers: HeaderMap, body: axum::body::Bytes| async move {
        format!("{uri} {}", String::from_utf8_lossy(&body))
    };
    serve(axum::Router::new().fallback(echo)).await
}

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

struct Gateway {
    url: String,
    admin: String,
    dir: PathBuf,
    app: Arc<App>,
    http: reqwest::Client,
}

impl Gateway {
    async fn start(policy: &str, customize: impl FnOnce(&mut Config)) -> Self {
        let dir = std::env::temp_dir().join(format!("fleet-security-{}", fastrand::u64(..)));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("policy.toml"), policy).unwrap();
        let up = upstream().await;
        let mut config = Config {
            sites: vec![
                Site {
                    hosts: vec!["app.test".into()],
                    kind: SiteKind::Proxy,
                    upstreams: vec![format!("http://{up}")],
                    routes: vec![],
                    waf: None,
                    max_body_bytes: None,
                },
                Site {
                    hosts: vec!["llm.test".into()],
                    kind: SiteKind::Llm,
                    upstreams: vec![],
                    routes: vec![],
                    waf: None,
                    max_body_bytes: None,
                },
            ],
            waf: Some(WafConfig {
                mode: WafMode::Block,
                rules: vec![
                    repo("deploy/gateway/waf/fleet-engine.conf"),
                    repo("third_party/coreruleset/crs-setup.conf.example"),
                    repo("deploy/gateway/waf/fleet-before-crs.conf"),
                    repo("third_party/coreruleset/rules/*.conf"),
                ],
            }),
            edge: Edge {
                // Tests reach the gateway from loopback and present the
                // client address in X-Forwarded-For, like a CDN would.
                trusted_proxies: vec!["127.0.0.1".into()],
                ..Edge::default()
            },
            security: SecurityConfig {
                policy_file: Some(dir.join("policy.toml")),
                audit_log: Some(dir.join("audit.jsonl")),
                state_dir: Some(dir.join("state")),
            },
            ..Config::default()
        };
        customize(&mut config);
        let app = App::new(config, KeyStore::from_entries(vec![]), None, "admin".into()).unwrap();
        app.spawn_maintenance();
        let url = format!("http://{}", serve(public_router(app.clone())).await);
        let admin = format!("http://{}", serve(admin_router(app.clone())).await);
        Self {
            url,
            admin,
            dir,
            app,
            http: reqwest::Client::new(),
        }
    }

    async fn get(&self, host: &str, path: &str, client: &str) -> reqwest::Response {
        self.http
            .get(format!("{}{path}", self.url))
            .header("host", host)
            .header("x-forwarded-for", client)
            .header("user-agent", "Mozilla/5.0")
            .header("accept", "*/*")
            .header("authorization", "Bearer super-secret")
            .send()
            .await
            .unwrap()
    }

    async fn status(&self, host: &str, path: &str, client: &str) -> u16 {
        self.get(host, path, client).await.status().as_u16()
    }

    /// Audit events so far (the writer is asynchronous).
    async fn audit(&self) -> Vec<Value> {
        tokio::time::sleep(Duration::from_millis(200)).await;
        std::fs::read_to_string(self.dir.join("audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const SQLI: &str = "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--";

#[tokio::test]
async fn rules_allow_block_rate_limit_and_log() {
    let gw = Gateway::start(
        r#"
        [ip_sets.office]
        addresses = ["203.0.113.0/24"]

        [[rules]]
        name = "office"
        action = "allow"
        when = { ip_set = ["office"] }

        [[rules]]
        name = "no-admin"
        action = "block"
        when = { path = ["/admin"] }

        [[rules]]
        name = "login"
        action = "rate_limit"
        limit = { requests = 2, window_secs = 60 }
        when = { path = ["/login"] }

        [[rules]]
        name = "watch"
        action = "log"
        when = { headers = { "x-watch" = "." } }

        [[rules]]
        name = "trial"
        action = "block"
        dry_run = true
        when = { path = ["/trial"] }
        "#,
        |_| {},
    )
    .await;
    // Allow-listed sources skip the rules and the WAF.
    assert_eq!(gw.status("app.test", "/admin", "203.0.113.5").await, 200);
    assert_eq!(gw.status("app.test", SQLI, "203.0.113.5").await, 200);
    assert_eq!(gw.status("app.test", SQLI, "198.51.100.1").await, 403);
    // Blocks, including encoded variants of the path.
    assert_eq!(
        gw.status("app.test", "/admin/users", "198.51.100.1").await,
        403
    );
    assert_eq!(gw.status("app.test", "/%61dmin", "198.51.100.1").await, 403);
    assert_eq!(
        gw.status("app.test", "//x/../admin", "198.51.100.1").await,
        403
    );
    let llm = gw.get("llm.test", "/admin", "198.51.100.1").await;
    assert_eq!(llm.status(), 403);
    let body: Value = llm.json().await.unwrap();
    assert_eq!(body["error"]["code"], "blocked");

    // Rate limit per client address.
    for _ in 0..2 {
        assert_eq!(gw.status("app.test", "/login", "198.51.100.2").await, 200);
    }
    let limited = gw.get("app.test", "/login", "198.51.100.2").await;
    assert_eq!(limited.status(), 429);
    let retry: u64 = limited.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry));
    assert_eq!(gw.status("app.test", "/login", "198.51.100.3").await, 200);

    // Log and dry-run rules record without blocking.
    let watched = gw
        .http
        .get(format!("{}/x", gw.url))
        .header("host", "app.test")
        .header("x-forwarded-for", "198.51.100.4")
        .header("x-watch", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(watched.status(), 200);
    assert_eq!(gw.status("app.test", "/trial", "198.51.100.4").await, 200);

    let audit = gw.audit().await;
    let find = |action: &str, rule: &str| {
        audit
            .iter()
            .find(|e| e["action"] == action && e["rule"] == rule)
            .unwrap_or_else(|| panic!("no {action} event for {rule}: {audit:?}"))
    };
    let blocked = find("block", "no-admin");
    assert_eq!(blocked["client_ip"], "198.51.100.1");
    assert_eq!(blocked["host"], "app.test");
    assert_eq!(blocked["status"], 403);
    assert_eq!(blocked["headers"]["authorization"], "[redacted]");
    assert!(
        !serde_json::to_string(&audit)
            .unwrap()
            .contains("super-secret")
    );
    assert_eq!(find("rate_limit", "login")["status"], 429);
    find("log", "watch");
    find("dry_run", "trial");
    let waf = audit
        .iter()
        .find(|e| e["source"] == "waf")
        .expect("WAF block audited");
    assert!(
        waf["waf_rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str().unwrap().starts_with("942"))
    );

    let metrics = gw.app.metrics.render(&gw.app.nodes);
    assert!(
        metrics.contains(
            r#"fleet_gateway_security_rule_matches_total{action="block",rule="no-admin"} 4"#
        ),
        "{metrics}"
    );
}

#[tokio::test]
async fn geography_and_networks() {
    let dir = std::env::temp_dir().join(format!("fleet-geo-{}", fastrand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("geo.mmdb");
    std::fs::write(
        &db,
        fleet_gateway::security::geo::testdb::build(&[
            ("198.51.100.0/24", "KP", 64500),
            ("192.0.2.0/24", "JP", 64501),
            ("203.0.113.0/24", "JP", 64666),
        ]),
    )
    .unwrap();
    let gw = Gateway::start(
        &format!(
            r#"
            [geo]
            country_database = "{}"

            [[rules]]
            name = "embargo"
            action = "block"
            when = {{ country = ["KP"] }}

            [[rules]]
            name = "bad-network"
            action = "block"
            status = 451
            when = {{ asn = [64666] }}
            "#,
            db.display()
        ),
        |_| {},
    )
    .await;
    assert_eq!(gw.status("app.test", "/", "198.51.100.7").await, 403);
    assert_eq!(gw.status("app.test", "/", "192.0.2.7").await, 200);
    assert_eq!(gw.status("app.test", "/", "203.0.113.7").await, 451);
    let audit = gw.audit().await;
    let event = audit.iter().find(|e| e["rule"] == "embargo").unwrap();
    assert_eq!(event["country"], "KP");
    assert_eq!(event["asn"], 64500);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn repeated_blocks_ban_the_source_until_lifted() {
    let gw = Gateway::start(
        r#"
        [auto_ban]
        threshold = 3
        window_secs = 60
        ban_secs = 600
        "#,
        |_| {},
    )
    .await;
    let attacker = "198.51.100.9";
    for _ in 0..3 {
        assert_eq!(gw.status("app.test", SQLI, attacker).await, 403);
    }
    // Now even clean requests are refused, everywhere.
    let banned = gw.get("app.test", "/", attacker).await;
    assert_eq!(banned.status(), 403);
    assert!(banned.headers().contains_key("retry-after"));
    assert_eq!(gw.status("llm.test", "/healthz", attacker).await, 403);
    assert_eq!(gw.status("app.test", "/", "198.51.100.10").await, 200);

    let admin = reqwest::Client::new();
    let list: Value = admin
        .get(format!("{}/admin/v1/security/bans", gw.admin))
        .bearer_auth("admin")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ban = &list["bans"][0];
    assert_eq!(ban["ip"], attacker);
    assert!(ban["reason"].as_str().unwrap().starts_with("auto_ban"));
    assert!(gw.audit().await.iter().any(|e| e["source"] == "auto_ban"));

    // Lift it; ban another address by hand.
    let deleted = admin
        .delete(format!("{}/admin/v1/security/bans/{attacker}", gw.admin))
        .bearer_auth("admin")
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), 204);
    assert_eq!(gw.status("app.test", "/", attacker).await, 200);
    let put = admin
        .put(format!("{}/admin/v1/security/bans/2001:db8::7", gw.admin))
        .bearer_auth("admin")
        .json(&serde_json::json!({"secs": 60, "reason": "abuse report"}))
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 200);
    assert_eq!(gw.status("app.test", "/", "2001:db8::7").await, 403);
    let unauthenticated = admin
        .put(format!("{}/admin/v1/security/bans/192.0.2.1", gw.admin))
        .send()
        .await
        .unwrap();
    assert_eq!(unauthenticated.status(), 401);

    // Bans survive a restart.
    gw.app.security.state.persist().await;
    let saved = std::fs::read_to_string(gw.dir.join("state/bans.json")).unwrap();
    assert!(saved.contains("2001:db8::7") && saved.contains("abuse report"));
}

#[tokio::test]
async fn policy_reloads_while_running() {
    let gw = Gateway::start("", |_| {}).await;
    assert_eq!(gw.status("app.test", "/beta", "198.51.100.1").await, 200);
    let policy = gw.dir.join("policy.toml");
    std::fs::write(
        &policy,
        "[[rules]]\nname = \"beta\"\naction = \"block\"\nwhen = { path = [\"/beta\"] }\n",
    )
    .unwrap();
    let mut blocked = false;
    for _ in 0..50 {
        if gw.status("app.test", "/beta", "198.51.100.1").await == 403 {
            blocked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(blocked, "policy change was not picked up");

    // A broken policy is refused and the previous one stays in force.
    std::fs::write(
        &policy,
        "[[rules]]\nname = \"beta\"\naction = \"explode\"\n",
    )
    .unwrap();
    let reload = reqwest::Client::new()
        .post(format!("{}/admin/v1/security/reload", gw.admin))
        .bearer_auth("admin")
        .send()
        .await
        .unwrap();
    assert_eq!(reload.status(), 422);
    assert!(reload.text().await.unwrap().contains("explode"));
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(gw.status("app.test", "/beta", "198.51.100.1").await, 403);

    // WAF tuning changes rebuild the rule set.
    std::fs::write(
        &policy,
        "[waf.sites.\"app.test\"]\ndisable_rules = [\"942100-942999\"]\n",
    )
    .unwrap();
    let reload = reqwest::Client::new()
        .post(format!("{}/admin/v1/security/reload", gw.admin))
        .bearer_auth("admin")
        .send()
        .await
        .unwrap();
    assert_eq!(reload.status(), 204);
    assert_eq!(gw.status("app.test", "/beta", "198.51.100.1").await, 200);
    assert_eq!(gw.status("app.test", SQLI, "198.51.100.1").await, 200);
    assert_eq!(
        gw.status(
            "llm.test",
            &format!("/v1/models{}", &SQLI[7..]),
            "198.51.100.1"
        )
        .await,
        403
    );
}

#[tokio::test]
async fn proxy_sites_accept_forms_and_tuning_is_per_site() {
    let gw = Gateway::start(
        r#"
        [waf.sites."app.test"]
        exclusions = [{ tags = ["attack-xss"], target = "ARGS:html", path = "/cms" }]
        "#,
        |_| {},
    )
    .await;
    let post = |path: &'static str, body: &'static str| {
        gw.http
            .post(format!("{}{path}", gw.url))
            .header("host", "app.test")
            .header("x-forwarded-for", "198.51.100.1")
            .header("user-agent", "Mozilla/5.0")
            .header("accept", "*/*")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
    };
    // Web forms work on proxy sites (the LLM API only takes JSON).
    let form = post("/signup", "name=alice&plan=pro").await.unwrap();
    assert_eq!(form.status(), 200);
    assert!(form.text().await.unwrap().contains("name=alice"));
    // The XSS exclusion applies to /cms only.
    assert_eq!(
        post("/cms/save", "html=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        post("/comments", "html=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
            .await
            .unwrap()
            .status(),
        403
    );
}

#[tokio::test]
async fn origin_requires_the_front_door_header() {
    let gw = Gateway::start("", |config| {
        config.edge.require_header = Some(RequiredHeader {
            name: "X-Azure-FDID".into(),
            values: vec!["0f8c-front-door".into()],
        });
    })
    .await;
    assert_eq!(gw.status("app.test", "/", "198.51.100.1").await, 403);
    let through_front_door = gw
        .http
        .get(format!("{}/", gw.url))
        .header("host", "app.test")
        .header("x-forwarded-for", "198.51.100.1")
        .header("x-azure-fdid", "0f8c-front-door")
        .send()
        .await
        .unwrap();
    assert_eq!(through_front_door.status(), 200);
    assert!(gw.audit().await.iter().any(|e| e["source"] == "origin"));
}
