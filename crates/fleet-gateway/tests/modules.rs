//! The module system end to end: authentication on proxy sites
//! (`[sites.auth]`), its place before the WAF, identity headers, lockout and
//! automatic bans, and configuration that belongs to modules.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use axum::http::HeaderMap;
use fleet_auth::keys::{KeyStore, new_key};
use fleet_core::config::Config;
use fleet_core::public_router;
use fleet_gateway::{Settings, build_parts};
use serde_json::{Value, json};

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

/// Echoes the request it got.
async fn upstream() -> SocketAddr {
    let echo = |uri: axum::http::Uri, headers: HeaderMap| async move {
        let h: serde_json::Map<String, Value> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), json!(v.to_str().unwrap_or(""))))
            .collect();
        axum::Json(json!({"uri": uri.to_string(), "headers": h}))
    };
    serve(axum::Router::new().fallback(echo)).await
}

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

struct Gw {
    url: String,
    secret: String,
    dir: PathBuf,
    http: reqwest::Client,
}

impl Gw {
    async fn start(sites: &str) -> Self {
        Self::with(sites, 100, 3).await
    }

    /// `ban_after`: refusals that ban an address; `lockout_after`: failed
    /// authentications that lock it out.
    async fn with(sites: &str, ban_after: u32, lockout_after: u32) -> Self {
        fleet_gateway::install();
        let dir = std::env::temp_dir().join(format!("fleet-modules-{}", fastrand::u64(..)));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("policy.toml"),
            format!("[auto_ban]\nthreshold = {ban_after}\nwindow_secs = 60\nban_secs = 60\n"),
        )
        .unwrap();
        let up = upstream().await;
        let text = format!(
            r#"
admin_token_file = "/unused"
keys_file = "/unused"
trust_loopback_forwarded_for = true
auth_lockout = {{ max_failures = {lockout_after}, window_secs = 60, block_secs = 60 }}

[waf]
mode = "block"
rules = ["{engine}", "{setup}", "{before}", "{rules}"]

[security]
policy_file = "{dir}/policy.toml"
audit_log = "{dir}/audit.jsonl"

{sites}
"#,
            engine = repo("deploy/gateway/waf/fleet-engine.conf").display(),
            setup = repo("third_party/coreruleset/crs-setup.conf.example").display(),
            before = repo("deploy/gateway/waf/fleet-before-crs.conf").display(),
            rules = repo("third_party/coreruleset/rules/*.conf").display(),
            dir = dir.display(),
            sites = sites.replace("{up}", &up.to_string()),
            lockout_after = lockout_after,
        );
        let config = Config::parse(&text).unwrap();
        config.validate().unwrap();
        let (entry, secret) = new_key("alice-app", 1_000, 1_000_000, 8, None);
        let running = build_parts(
            Settings::from_config(config, KeyStore::from_entries(vec![entry])).unwrap(),
        )
        .unwrap();
        let addr = serve(public_router(running.gateway)).await;
        Self {
            url: format!("http://{addr}"),
            secret,
            dir,
            http: reqwest::Client::new(),
        }
    }

    async fn get(
        &self,
        host: &str,
        path: &str,
        client: &str,
        auth: Option<&str>,
    ) -> reqwest::Response {
        let mut req = self
            .http
            .get(format!("{}{path}", self.url))
            .header("host", host)
            .header("x-forwarded-for", client)
            .header("x-fleet-principal", "admin")
            .header("x-fleet-principal-name", "root");
        if let Some(token) = auth {
            req = req.bearer_auth(token);
        }
        req.send().await.unwrap()
    }

    async fn audit(&self) -> Vec<Value> {
        tokio::time::sleep(Duration::from_millis(200)).await;
        std::fs::read_to_string(self.dir.join("audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

impl Drop for Gw {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const SITES: &str = r#"
[[sites]]
hosts = ["app.test"]
kind = "proxy"
upstreams = ["http://{up}"]
auth = { exclude_paths = ["/public/"] }

[[sites]]
hosts = ["open.test"]
kind = "proxy"
upstreams = ["http://{up}"]
"#;

#[tokio::test]
async fn proxy_sites_authenticate_and_name_the_caller() {
    let gw = Gw::start(SITES).await;
    let client = "198.51.100.10";

    // No credentials: refused, in the site's (text) format.
    let resp = gw.get("app.test", "/private", client, None).await;
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.text().await.unwrap(), "invalid API key");

    // A key: through, with the caller named by the gateway only.
    let resp = gw
        .get("app.test", "/private", client, Some(&gw.secret))
        .await;
    assert_eq!(resp.status(), 200);
    let echo: Value = resp.json().await.unwrap();
    let id = echo["headers"]["x-fleet-principal"].as_str().unwrap();
    assert!(id.starts_with("key_") || id.len() > 8, "{id}");
    assert_ne!(id, "admin", "the client's header is replaced");
    assert_eq!(echo["headers"]["x-fleet-principal-name"], "alice-app");

    // Excluded paths need nothing, and carry no client-made identity; dot
    // segments do not reach a protected path through them.
    let echo: Value = gw
        .get("app.test", "/public/logo.png", client, None)
        .await
        .json()
        .await
        .unwrap();
    assert!(echo["headers"].get("x-fleet-principal").is_none());
    // (Each from its own address: three failures lock an address out.)
    for (i, sneaky) in [
        "/public/../private",
        "/public/%2e%2e/private",
        "/public/..;/private",
    ]
    .iter()
    .enumerate()
    {
        let from = format!("198.51.100.{}", 40 + i);
        assert_eq!(
            gw.get("app.test", sneaky, &from, None).await.status(),
            401,
            "{sneaky}"
        );
    }

    // A site without auth: anyone, and still no client-made identity.
    let echo: Value = gw
        .get("open.test", "/", client, None)
        .await
        .json()
        .await
        .unwrap();
    assert!(echo["headers"].get("x-fleet-principal").is_none());
    assert!(echo["headers"].get("x-fleet-principal-name").is_none());
}

#[tokio::test]
async fn authentication_comes_before_the_waf() {
    let gw = Gw::start(SITES).await;
    let attack =
        "/search?q=1%27%20OR%20%271%27%3D%271%20UNION%20SELECT%20password%20FROM%20users--";
    // Unauthenticated: refused for its credentials; the WAF never ran.
    let resp = gw.get("app.test", attack, "198.51.100.20", None).await;
    assert_eq!(resp.status(), 401);
    // Authenticated callers still meet the WAF.
    let resp = gw
        .get("app.test", attack, "198.51.100.21", Some(&gw.secret))
        .await;
    assert_eq!(resp.status(), 403);
    let audit = gw.audit().await;
    assert!(
        audit
            .iter()
            .any(|e| e["source"] == "auth" && e["detail"] == "invalid_api_key"),
        "failed authentication audited: {audit:?}"
    );
}

#[tokio::test]
async fn failing_clients_are_locked_out_then_banned() {
    let gw = Gw::start(SITES).await;
    let client = "198.51.100.30";
    for _ in 0..3 {
        let resp = gw
            .get("app.test", "/x", client, Some("fleet_wrong_key"))
            .await;
        assert_eq!(resp.status(), 401);
    }
    // Locked out: not even a valid key gets through now.
    let resp = gw.get("app.test", "/x", client, Some(&gw.secret)).await;
    assert_eq!(resp.status(), 429);
    assert!(resp.headers().contains_key("retry-after"));
    // Another address is unaffected.
    let resp = gw
        .get("app.test", "/x", "198.51.100.31", Some(&gw.secret))
        .await;
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn failed_authentications_count_toward_automatic_bans() {
    let gw = Gw::with(SITES, 3, 100).await;
    let client = "198.51.100.32";
    for _ in 0..3 {
        let resp = gw
            .get("app.test", "/x", client, Some("fleet_wrong_key"))
            .await;
        assert_eq!(resp.status(), 401);
    }
    // Banned: refused before authentication, on every site.
    for host in ["app.test", "open.test"] {
        let resp = gw.get(host, "/x", client, Some(&gw.secret)).await;
        assert_eq!(resp.status(), 403, "{host}");
    }
    let audit = gw.audit().await;
    assert!(
        audit
            .iter()
            .any(|e| e["source"] == "auto_ban" && e["client_ip"] == client),
        "{audit:?}"
    );
}

#[test]
fn module_settings_are_checked_where_they_belong() {
    fleet_gateway::install();
    let parse = |text: &str| -> Result<(), String> {
        let config = Config::parse(text).map_err(|e| format!("{e:#}"))?;
        config.validate().map_err(|e| format!("{e:#}"))
    };
    let base = "admin_token_file = \"/t\"\nkeys_file = \"/k\"\n";
    assert_eq!(parse(base), Ok(()));
    // Unknown keys are errors, with their position.
    let err = parse(&format!("{base}bogus = 1\n")).unwrap_err();
    assert!(
        err.contains("unknown field") && err.contains("line 3"),
        "{err}"
    );
    // A module's own section is checked by it.
    let err = parse(&format!(
        "{base}[[sites]]\nhosts = [\"a.test\"]\nkind = \"proxy\"\nupstreams = [\"http://x\"]\nauth = {{ bogus = 1 }}\n"
    ))
    .unwrap_err();
    assert!(err.contains("bogus"), "{err}");
    // Authentication settings on an LLM site make no sense: it always
    // authenticates.
    let err = parse(&format!(
        "{base}[[sites]]\nhosts = [\"a.test\"]\nkind = \"llm\"\nauth = {{}}\n"
    ))
    .unwrap_err();
    assert!(err.contains("always authenticate"), "{err}");
    // Kinds no module serves.
    let err = parse(&format!(
        "{base}[[sites]]\nhosts = [\"a.test\"]\nkind = \"ftp\"\n"
    ))
    .unwrap_err();
    assert!(err.contains("kind ftp") && err.contains("llm"), "{err}");
    // Sites without a kind are the product's default (the LLM API).
    let config = Config::parse(&format!("{base}[[sites]]\nhosts = [\"a.test\"]\n")).unwrap();
    assert_eq!(config.sites[0].kind.as_str(), "llm");
}
