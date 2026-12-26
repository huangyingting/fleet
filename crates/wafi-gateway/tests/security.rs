//! Security policy end to end: rules, allow-listing, rate limits, geography,
//! automatic and manual bans, hot reload, origin protection, per-site CRS
//! tuning and the audit log.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use http::HeaderMap;
use serde_json::Value;
use wafi_auth::keys::{KeyStore, new_key};
use wafi_core::config::{Config, Edge, RequiredHeader, SecurityConfig, Site, SiteKind};
use wafi_core::waf::{WafConfig, WafMode};
use wafi_core::{App, admin_router, public_router};
use wafi_gateway::{Settings, build};

async fn serve(router: wafi_http::router::Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { wafi_http::router::serve(listener, router).await.unwrap() });
    addr
}

async fn upstream() -> SocketAddr {
    let echo = |uri: http::Uri, headers: HeaderMap, body: bytes::Bytes| async move {
        let encoding = headers
            .get("accept-encoding")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("-")
            .to_string();
        format!(
            "{uri} {} encoding={encoding}",
            String::from_utf8_lossy(&body)
        )
    };
    const SQL_ERROR: &str = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '' at line 1";
    let leak = || async {
        (
            [("content-type", "text/html")],
            format!("<html><body>Error: {SQL_ERROR}</body></html>"),
        )
    };
    let image = || async { ([("content-type", "image/png")], SQL_ERROR) };
    let ws = |mut req: wafi_http::router::Request| async move {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::{
            Message, handshake::derive_accept_key, protocol::Role,
        };
        let key = req
            .headers()
            .get("sec-websocket-key")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let accept = derive_accept_key(key.as_bytes());
        let on_upgrade = req
            .extensions_mut()
            .remove::<wafi_http::h1::server::OnUpgrade>();
        tokio::spawn(async move {
            let Some(u) = on_upgrade else { return };
            let Ok(io) = u.upgraded().await else { return };
            let mut socket =
                tokio_tungstenite::WebSocketStream::from_raw_socket(io, Role::Server, None).await;
            while let Some(Ok(msg)) = socket.next().await {
                if let Message::Text(t) = msg {
                    let _ = socket.send(Message::Text(format!("echo:{t}").into())).await;
                }
            }
        });
        http::Response::builder()
            .status(http::StatusCode::SWITCHING_PROTOCOLS)
            .header(http::header::CONNECTION, "upgrade")
            .header(http::header::UPGRADE, "websocket")
            .header("sec-websocket-accept", accept)
            .body(wafi_http::Body::empty())
            .unwrap()
    };
    serve(
        wafi_http::router::Router::new()
            .route("/leak", wafi_http::router::get(leak))
            .route("/image", wafi_http::router::get(image))
            .route("/ws", wafi_http::router::get(ws))
            .fallback(echo),
    )
    .await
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
    /// A valid API key (the LLM site authenticates before its WAF).
    secret: String,
    http: reqwest::Client,
}

impl Gateway {
    async fn start(policy: &str, customize: impl FnOnce(&mut Config)) -> Self {
        let dir =
            std::env::temp_dir().join(format!("wafi-security-{}", wafi_common::rand::u64(..)));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("policy.toml"), policy).unwrap();
        let up = upstream().await;
        let mut config = Config {
            sites: vec![
                Site {
                    hosts: vec!["app.test".into()],
                    kind: SiteKind::proxy(),
                    upstreams: vec![format!("http://{up}")],
                    routes: vec![],
                    waf: None,
                    max_body_bytes: None,
                    ..Default::default()
                },
                Site {
                    hosts: vec!["llm.test".into()],
                    kind: SiteKind::new("llm"),
                    upstreams: vec![],
                    routes: vec![],
                    waf: None,
                    max_body_bytes: None,
                    ..Default::default()
                },
            ],
            waf: Some(WafConfig {
                mode: WafMode::Block,
                rules: vec![
                    repo("deploy/gateway/waf/wafi-engine.conf"),
                    repo("third_party/coreruleset/crs-setup.conf.example"),
                    repo("deploy/gateway/waf/wafi-before-crs.conf"),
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
                redis: None,
                exporters: vec![],
                policy_channel: Default::default(),
            },
            ..Config::default()
        };
        customize(&mut config);
        let (entry, secret) = new_key("security", 1_000_000, 1_000_000_000, 64, None);
        let mut settings = Settings::new(config, KeyStore::from_entries(vec![entry]));
        settings.admin_token = "admin".into();
        let gw = build(settings).unwrap();
        gw.spawn_tasks();
        let app = gw.app.clone();
        let url = format!("http://{}", serve(public_router(gw.clone())).await);
        let admin = format!("http://{}", serve(admin_router(gw)).await);
        Self {
            url,
            admin,
            dir,
            app,
            secret,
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
            .header("authorization", format!("Bearer {}", self.secret))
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
    assert!(!serde_json::to_string(&audit).unwrap().contains(&gw.secret));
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

    let metrics = gw.app.metrics.render();
    assert!(
        metrics.contains(
            r#"wafi_gateway_security_rule_matches_total{action="block",rule="no-admin"} 4"#
        ),
        "{metrics}"
    );
}

#[tokio::test]
async fn geography_and_networks() {
    let dir = std::env::temp_dir().join(format!("wafi-geo-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("geo.mmdb");
    std::fs::write(
        &db,
        wafi_core::security::geo::testdb::build(&[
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
    // An IPv6 ban covers the /64: the next address is no way around it.
    assert_eq!(gw.status("app.test", "/", "2001:db8::8").await, 403);
    assert_eq!(gw.status("app.test", "/", "2001:db8:0:1::8").await, 200);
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

fn solve(token: &str) -> String {
    let bits: u32 = token.split('.').nth(2).unwrap().parse().unwrap();
    (0u64..)
        .find(|n| wafi_core::security::challenge::work(&format!("{token}{n}")) >= bits)
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn browsers_solve_the_challenge_and_get_a_clearance() {
    let gw = Gateway::start(
        r#"
        [challenge]
        difficulty = 8
        ttl_secs = 600

        [[rules]]
        name = "shop"
        action = "challenge"
        when = { path = ["/shop"] }
        "#,
        |_| {},
    )
    .await;
    let browser = |extra: Option<&str>| {
        let mut r = gw
            .http
            .get(format!("{}/shop/cart?item=7", gw.url))
            .header("host", "app.test")
            .header("x-forwarded-for", "198.51.100.20")
            .header("user-agent", "Mozilla/5.0 Firefox/130")
            .header("accept", "text/html,application/xhtml+xml");
        if let Some(cookie) = extra {
            r = r.header("cookie", cookie);
        }
        r.send()
    };
    let page = browser(None).await.unwrap();
    assert_eq!(page.status(), 403);
    assert_eq!(page.headers()["cache-control"], "no-store");
    let csp = page.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_string();
    let html = page.text().await.unwrap();
    let token = html
        .split("name=\"token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_string();
    let nonce = csp
        .split("'nonce-")
        .nth(1)
        .unwrap()
        .split('\'')
        .next()
        .unwrap();
    assert!(html.contains(&format!("<script nonce=\"{nonce}\">")));
    assert!(html.contains("value=\"/shop/cart?item=7\""));

    // API clients get a plain refusal instead of a page.
    assert_eq!(gw.status("app.test", "/shop", "198.51.100.20").await, 403);

    let no_redirects = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let post = |token: String, nonce: String, ua: &'static str| {
        no_redirects
            .post(format!("{}/.wafi/challenge", gw.url))
            .header("host", "app.test")
            .header("x-forwarded-for", "198.51.100.20")
            .header("user-agent", ua)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(
                wafi_common::form::to_string([
                    ("token", token),
                    ("nonce", nonce),
                    ("return", "/shop/cart?item=7".into()),
                ])
                .unwrap(),
            )
            .send()
    };
    let wrong = post(token.clone(), "0".repeat(3), "Mozilla/5.0 Firefox/130")
        .await
        .unwrap();
    assert_eq!(wrong.status(), 403);
    let solved = post(token.clone(), solve(&token), "Mozilla/5.0 Firefox/130")
        .await
        .unwrap();
    assert_eq!(solved.status(), 303);
    assert_eq!(solved.headers()["location"], "/shop/cart?item=7");
    let set_cookie = solved.headers()["set-cookie"].to_str().unwrap().to_string();
    assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("Max-Age=600"));
    let cookie = set_cookie.split(';').next().unwrap().to_string();

    let through = browser(Some(&cookie)).await.unwrap();
    assert_eq!(through.status(), 200);
    assert!(
        through
            .text()
            .await
            .unwrap()
            .starts_with("/shop/cart?item=7")
    );
    // A clearance does not transfer to another browser.
    let stolen = gw
        .http
        .get(format!("{}/shop", gw.url))
        .header("host", "app.test")
        .header("x-forwarded-for", "198.51.100.20")
        .header("user-agent", "python-requests/2.32")
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(stolen.status(), 403);

    let audit = gw.audit().await;
    assert!(
        audit
            .iter()
            .any(|e| e["action"] == "challenge" && e["rule"] == "shop")
    );
    assert!(
        audit
            .iter()
            .any(|e| e["source"] == "challenge" && e["detail"] == "invalid challenge solution")
    );
}

#[tokio::test]
async fn crawlers_are_verified_through_dns_and_blocklists_apply() {
    use wafi_core::security::bots::{Dns, StaticDns};
    let gw = Gateway::start(
        r#"
        [[rules]]
        name = "fake-crawlers"
        action = "block"
        when = { claimed_bot = true }
        unless = { verified_bot = true }

        [[rules]]
        name = "crawlers-skip-limits"
        action = "allow"
        when = { bot = ["googlebot", "bingbot"] }

        [[rules]]
        name = "listed"
        action = "block"
        when = { dnsbl = ["zen.example"] }
        "#,
        |_| {},
    )
    .await;
    let mut dns = StaticDns::default();
    let google: std::net::IpAddr = "66.249.66.1".parse().unwrap();
    dns.ptr
        .insert(google, vec!["crawl-66-249-66-1.googlebot.com.".into()]);
    dns.ip
        .insert("crawl-66-249-66-1.googlebot.com".into(), vec![google]);
    dns.ip.insert(
        "77.100.51.198.zen.example".into(),
        vec!["127.0.0.2".parse().unwrap()],
    );
    gw.app.security.set_dns(Dns::Static(dns));

    let crawl = |ip: &'static str| {
        gw.http
            .get(format!("{}{SQLI}", gw.url))
            .header("host", "app.test")
            .header("x-forwarded-for", ip)
            .header(
                "user-agent",
                "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            )
            .send()
    };
    // The real Googlebot is allow-listed (even past the WAF); impostors are blocked.
    assert_eq!(crawl("66.249.66.1").await.unwrap().status(), 200);
    assert_eq!(crawl("198.51.100.66").await.unwrap().status(), 403);
    assert_eq!(gw.status("app.test", "/", "198.51.100.77").await, 403);
    assert_eq!(gw.status("app.test", "/", "198.51.100.78").await, 200);
    let audit = gw.audit().await;
    assert!(
        audit
            .iter()
            .any(|e| e["rule"] == "fake-crawlers" && e["client_ip"] == "198.51.100.66")
    );
    assert!(
        audit
            .iter()
            .any(|e| e["rule"] == "listed" && e["client_ip"] == "198.51.100.77")
    );
}

#[tokio::test]
async fn ja4_fingerprints_are_recorded_and_matchable() {
    let dir = std::env::temp_dir().join(format!("wafi-ja4-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_pem = generated.cert.pem();
    std::fs::write(dir.join("cert.pem"), &cert_pem).unwrap();
    std::fs::write(dir.join("key.pem"), generated.signing_key.serialize_pem()).unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        "[[rules]]\nname = \"all\"\naction = \"log\"\n",
    )
    .unwrap();
    let up = upstream().await;
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        tls: Some(wafi_core::config::Tls::Files {
            cert_file: dir.join("cert.pem"),
            key_file: dir.join("key.pem"),
        }),
        sites: vec![Site {
            hosts: vec![],
            kind: SiteKind::proxy(),
            upstreams: vec![format!("http://{up}")],
            routes: vec![],
            waf: None,
            max_body_bytes: None,
            ..Default::default()
        }],
        security: SecurityConfig {
            policy_file: Some(dir.join("policy.toml")),
            audit_log: Some(dir.join("audit.jsonl")),
            state_dir: None,
            redis: None,
            exporters: vec![],
            policy_channel: Default::default(),
        },
        ..Config::default()
    };
    let gw = build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
    let app = gw.app.clone();
    let listener = std::net::TcpListener::bind(app.config.listen).unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    let serve = app.clone();
    tokio::spawn(async move {
        wafi_core::edge::serve_public(
            serve.clone(),
            public_router(gw),
            listener,
            wafi_core::edge::tls_config(&serve).unwrap(),
            stopped,
        )
        .await
        .unwrap()
    });
    let client = || {
        reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(cert_pem.as_bytes()).unwrap())
            .resolve("localhost", addr)
            .build()
            .unwrap()
    };
    let url = format!("https://localhost:{}/", addr.port());
    assert_eq!(client().get(&url).send().await.unwrap().status(), 200);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let audit = std::fs::read_to_string(dir.join("audit.jsonl")).unwrap();
    let event: Value = serde_json::from_str(audit.lines().next().unwrap()).unwrap();
    let ja4 = event["ja4"]
        .as_str()
        .expect("fingerprint recorded")
        .to_string();
    assert!(ja4.starts_with("t13d") && ja4.len() == 36, "{ja4}");

    // Block that client fingerprint; a fresh connection is refused.
    std::fs::write(
        dir.join("policy.toml"),
        format!("[[rules]]\nname = \"tool\"\naction = \"block\"\nwhen = {{ ja4 = [\"{ja4}\"] }}\n"),
    )
    .unwrap();
    app.security.reload(false).await.unwrap();
    assert_eq!(client().get(&url).send().await.unwrap().status(), 403);
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn responses_are_inspected_on_opted_in_sites() {
    let gw = Gateway::start(
        r#"
        [sites."app.test"]
        inspect_responses = true
        "#,
        |_| {},
    )
    .await;
    let leak = gw.get("app.test", "/leak", "198.51.100.1").await;
    assert_eq!(leak.status(), 403);
    let text = leak.text().await.unwrap();
    assert!(!text.contains("SQL syntax"), "{text}");
    // Other content types pass; upstreams are asked for uncompressed bodies.
    assert_eq!(gw.status("app.test", "/image", "198.51.100.1").await, 200);
    let echo = gw
        .get("app.test", "/hello", "198.51.100.1")
        .await
        .text()
        .await
        .unwrap();
    assert!(echo.contains("encoding=identity"), "{echo}");
    let audit = gw.audit().await;
    let event = audit
        .iter()
        .find(|e| e["source"] == "waf_response")
        .expect("audited");
    assert!(
        event["waf_rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r.as_str().unwrap().starts_with("951"))
    );
}

#[tokio::test]
async fn request_bodies_are_validated_against_schemas() {
    let gw = Gateway::start("", |_| {}).await;
    std::fs::write(
        gw.dir.join("order.json"),
        r#"{"type":"object","required":["item","qty"],"additionalProperties":false,
            "properties":{"item":{"type":"string","maxLength":40},"qty":{"$ref":"common.json#/$defs/positive"}}}"#,
    )
    .unwrap();
    std::fs::write(
        gw.dir.join("common.json"),
        r#"{"$defs":{"positive":{"type":"integer","minimum":1}}}"#,
    )
    .unwrap();
    std::fs::write(
        gw.dir.join("policy.toml"),
        format!(
            "[sites.\"app.test\"]\nschemas = [{{ path = \"/api/orders\", schema_file = \"{}\" }}]\n",
            gw.dir.join("order.json").display()
        ),
    )
    .unwrap();
    gw.app.security.reload(false).await.unwrap();
    let post = |path: &'static str, body: &'static str| {
        gw.http
            .post(format!("{}{path}", gw.url))
            .header("host", "app.test")
            .header("x-forwarded-for", "198.51.100.1")
            .header("user-agent", "Mozilla/5.0")
            .header("accept", "*/*")
            .header("content-type", "application/json")
            .body(body)
            .send()
    };
    assert_eq!(
        post("/api/orders", r#"{"item":"book","qty":2}"#)
            .await
            .unwrap()
            .status(),
        200
    );
    let bad = post("/api/orders", r#"{"item":"book","qty":0,"admin":true}"#)
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
    let details: Value = bad.json().await.unwrap();
    let text = details["details"].to_string();
    assert!(text.contains("/qty") && text.contains("admin"), "{text}");
    assert_eq!(post("/api/orders", "not json").await.unwrap().status(), 400);
    // Empty POST (no Content-Length / Content-Length: 0, no Content-Type)
    // must still enforce `[sites.schemas]`.
    assert_eq!(
        gw.http
            .post(format!("{}/api/orders", gw.url))
            .header("host", "app.test")
            .header("x-forwarded-for", "198.51.100.1")
            .header("user-agent", "Mozilla/5.0")
            .header("accept", "*/*")
            .send()
            .await
            .unwrap()
            .status(),
        400,
        "empty POST must not bypass [sites.schemas]"
    );
    // Spellings an application may route to the same handler do not get
    // around the schema.
    for path in [
        "/api/orders/",
        "/API/Orders",
        "/api/%6frders",
        "//api/./orders",
    ] {
        let resp = post(path, r#"{"item":"book","qty":0,"admin":true}"#)
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "{path} skipped the schema");
    }
    // Other routes are not validated.
    assert_eq!(
        post("/api/other", r#"{"anything":1}"#)
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(gw.audit().await.iter().any(|e| e["source"] == "schema"));
}

#[tokio::test]
async fn uploads_are_scanned_for_malware() {
    use wafi_core::security::antivirus::{EICAR, fake_clamd};
    let clamd = fake_clamd().await;
    let gw = Gateway::start(
        &format!(
            "[antivirus]\nclamd = \"tcp:{clamd}\"\n\n[sites.\"app.test\"]\nscan_uploads = true\n"
        ),
        |_| {},
    )
    .await;
    let upload = |content: &str| {
        let body = format!(
            "--B0undary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"report.pdf\"\r\nContent-Type: application/pdf\r\n\r\n{content}\r\n--B0undary--\r\n"
        );
        gw.http
            .post(format!("{}/upload", gw.url))
            .header("host", "app.test")
            .header("x-forwarded-for", "198.51.100.1")
            .header("user-agent", "Mozilla/5.0")
            .header("accept", "*/*")
            .header("content-type", "multipart/form-data; boundary=B0undary")
            .body(body)
            .send()
    };
    assert_eq!(
        upload("%PDF-1.7 quarterly numbers").await.unwrap().status(),
        200
    );
    assert_eq!(upload(EICAR).await.unwrap().status(), 403);
    let audit = gw.audit().await;
    let event = audit.iter().find(|e| e["source"] == "antivirus").unwrap();
    assert_eq!(event["detail"], "Eicar-Test-Signature in report.pdf");

    // Without a scanner, uploads are refused (fail closed).
    std::fs::write(
        gw.dir.join("policy.toml"),
        "[antivirus]\nclamd = \"tcp:127.0.0.1:1\"\ntimeout_ms = 500\n\n[sites.\"app.test\"]\nscan_uploads = true\n",
    )
    .unwrap();
    gw.app.security.reload(false).await.unwrap();
    assert_eq!(upload("%PDF-1.7").await.unwrap().status(), 503);
}

async fn closed_with<S>(socket: &mut tokio_tungstenite::WebSocketStream<S>) -> Option<u16>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use futures_util::StreamExt;
    while let Some(Ok(message)) = socket.next().await {
        if let tokio_tungstenite::tungstenite::Message::Close(frame) = message {
            return frame.map(|f| f.code.into());
        }
    }
    None
}

#[tokio::test]
async fn websocket_messages_are_inspected() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;
    let gw = Gateway::start(
        r#"
        [sites."app.test"]
        websocket = { max_message_bytes = 1024, max_messages_per_minute = 5, allow_binary = false }
        "#,
        |_| {},
    )
    .await;
    let connect = || async {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let mut request = (gw.url.replace("http://", "ws://") + "/ws")
            .into_client_request()
            .unwrap();
        let headers = request.headers_mut();
        headers.insert("host", "app.test".parse().unwrap());
        headers.insert("x-forwarded-for", "198.51.100.1".parse().unwrap());
        headers.insert("user-agent", "Mozilla/5.0".parse().unwrap());
        let (socket, response) = tokio_tungstenite::connect_async(request).await.unwrap();
        assert_eq!(response.status(), 101);
        socket
    };

    let mut ws = connect().await;
    ws.send(Message::Text(r#"{"q":"hello"}"#.into()))
        .await
        .unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap(),
        Message::Text(r#"echo:{"q":"hello"}"#.into())
    );
    ws.send(Message::Text(
        "1' UNION SELECT password FROM users--".into(),
    ))
    .await
    .unwrap();
    assert_eq!(closed_with(&mut ws).await, Some(1008));

    let mut ws = connect().await;
    ws.send(Message::Binary(vec![1, 2, 3].into()))
        .await
        .unwrap();
    assert_eq!(closed_with(&mut ws).await, Some(1003));

    let mut ws = connect().await;
    ws.send(Message::Text("x".repeat(4096).into()))
        .await
        .unwrap();
    assert_eq!(closed_with(&mut ws).await, Some(1009));

    let mut ws = connect().await;
    for i in 0..5 {
        ws.send(Message::Text(format!("m{i}").into()))
            .await
            .unwrap();
        assert!(matches!(
            ws.next().await.unwrap().unwrap(),
            Message::Text(_)
        ));
    }
    ws.send(Message::Text("one too many".into())).await.unwrap();
    assert_eq!(closed_with(&mut ws).await, Some(1008));

    let audit = gw.audit().await;
    let reasons: Vec<&str> = audit
        .iter()
        .filter(|e| e["source"] == "websocket")
        .filter_map(|e| e["detail"].as_str())
        .collect();
    assert_eq!(reasons.len(), 4, "{reasons:?}");
    assert!(reasons[0].starts_with("WAF rules 942"), "{reasons:?}");
}

#[tokio::test]
async fn odd_content_lengths_do_not_skip_the_waf() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // A length of zero written as "00" (or "0, 0") once made the edge guard
    // expect a body (inspecting only the head) while the proxy saw none
    // (skipping the body phase, where CRS checks arguments).
    let gw = Gateway::start("", |_| {}).await;
    let addr = gw.url.trim_start_matches("http://").to_string();
    for length in ["00", "000", "0, 0"] {
        let mut conn = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let request = format!(
            "POST {SQLI} HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 198.51.100.77\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nContent-Type: application/json\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n"
        );
        conn.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut response)).await;
        let status = String::from_utf8_lossy(&response)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        assert!(
            status.contains(" 403 ") || status.contains(" 400 "),
            "Content-Length {length:?} reached the upstream: {status}"
        );
    }
}

#[tokio::test]
async fn websocket_upgrade_with_body_cannot_bypass_waf_phase2() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Alert 1 (CRITICAL): sending `Connection: upgrade` + `Upgrade: websocket`
    // with a 1-byte body previously deferred CRS Phase 2 via `WafBodyPending`
    // and then skipped `body_phase` inside `site_proxy::handle`, letting SQLi
    // in the query string reach the upstream.
    let gw = Gateway::start("", |_| {}).await;
    let addr = gw.url.trim_start_matches("http://").to_string();

    for (label, framing) in [
        ("content-length-1", "Content-Length: 1\r\n\r\nx"),
        (
            "chunked-body",
            "Transfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n",
        ),
    ] {
        let mut conn = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let request = format!(
            "GET {SQLI} HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 198.51.100.78\r\nUser-Agent: Mozilla/5.0\r\nConnection: upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{framing}"
        );
        conn.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut response)).await;
        let status = String::from_utf8_lossy(&response)
            .lines()
            .next()
            .unwrap_or("")
            .to_string();
        assert!(
            status.contains(" 400 ") || status.contains(" 403 "),
            "{label}: WebSocket upgrade with body reached upstream: {status}"
        );
    }
}
