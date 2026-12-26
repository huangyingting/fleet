//! The edge product: the core and authentication, without the LLM API. Its
//! binary checks configurations and serves proxy sites.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_wafi-edge");

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wafi-edge-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("admin.token"), "admin-token").unwrap();
    std::fs::write(dir.join("keys.json"), "{\"keys\":[]}").unwrap();
    dir
}

fn check(dir: &Path, body: &str) -> (bool, String) {
    let config = dir.join("edge.toml");
    std::fs::write(
        &config,
        format!(
            "admin_token_file = \"{}/admin.token\"\n{body}",
            dir.display()
        ),
    )
    .unwrap();
    let out = Command::new(BIN)
        .args(["check", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn checks_what_the_edge_serves() {
    let dir = temp_dir();
    let proxy = "[[sites]]\nhosts = [\"app.test\"]\nupstreams = [\"http://127.0.0.1:9\"]\n";
    // Sites are proxies by default here.
    let (ok, out) = check(&dir, proxy);
    assert!(ok, "{out}");
    assert!(out.contains("site: app.test -> reverse proxy"), "{out}");
    // Authentication is part of the edge.
    let (ok, out) = check(
        &dir,
        &format!(
            "keys_file = \"{}/keys.json\"\n{proxy}auth = {{ exclude_paths = [\"/health\"] }}\n",
            dir.display()
        ),
    );
    assert!(ok, "{out}");
    assert!(
        out.contains("authentication") && out.contains("api keys: 0 enabled"),
        "{out}"
    );
    // The LLM API is not.
    let (ok, out) = check(&dir, &format!("{proxy}[[models]]\nname = \"m\"\n"));
    assert!(!ok && out.contains("unknown field `models`"), "{out}");
    let (ok, out) = check(&dir, "[[sites]]\nhosts = [\"llm.test\"]\nkind = \"llm\"\n");
    assert!(
        !ok && out.contains("kind llm is not served by wafi-edge"),
        "{out}"
    );

    let version = Command::new(BIN).arg("version").output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        format!("wafi-edge {} (core, auth, wasm)", env!("CARGO_PKG_VERSION"))
    );
    std::fs::remove_dir_all(dir).unwrap();
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn serves_proxy_sites() {
    let upstream = {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let app = wafi_http::router::Router::new()
            .fallback(|uri: http::Uri| async move { format!("upstream saw {uri}") });
        tokio::spawn(async move { wafi_http::router::serve(listener, app).await.unwrap() });
        addr
    };
    let dir = temp_dir();
    let (port, admin) = (free_port(), free_port());
    let config = dir.join("edge.toml");
    std::fs::write(
        &config,
        format!(
            "listen = \"127.0.0.1:{port}\"\nadmin_listen = \"127.0.0.1:{admin}\"\nadmin_token_file = \"{d}/admin.token\"\nkeys_file = \"{d}/keys.json\"\n\n[security]\nstate_dir = \"{d}/state\"\n\n[[sites]]\nhosts = [\"app.test\"]\nupstreams = [\"http://{upstream}\"]\n\n[[sites]]\nhosts = [\"private.test\"]\nupstreams = [\"http://{upstream}\"]\nauth = {{}}\n",
            d = dir.display()
        ),
    )
    .unwrap();
    let _gateway = Running(
        Command::new(BIN)
            .args(["serve", "--config"])
            .arg(&config)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let client = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{port}/hello?x=1");
    let mut response = None;
    // A debug binary under a loaded test run may take a while to listen.
    for _ in 0..300 {
        if let Ok(r) = client.get(&url).header("host", "app.test").send().await {
            response = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let response = response.expect("wafi-edge did not start");
    assert_eq!(response.status(), 200);
    assert_eq!(response.text().await.unwrap(), "upstream saw /hello?x=1");
    let private = client
        .get(&url)
        .header("host", "private.test")
        .send()
        .await
        .unwrap();
    assert_eq!(private.status(), 401);
    // The LLM API's paths are nothing special here.
    let models = client
        .get(format!("http://127.0.0.1:{port}/v1/models"))
        .header("host", "unknown.test")
        .send()
        .await
        .unwrap();
    assert_eq!(models.status(), 421, "no site for that host");
    let metrics = client
        .get(format!("http://127.0.0.1:{admin}/metrics"))
        .bearer_auth("admin-token")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("wafi_gateway_site_requests_total"));
    assert!(
        !metrics.contains("wafi_gateway_tokens_total"),
        "no LLM metrics"
    );
    drop(_gateway);
    std::fs::remove_dir_all(dir).unwrap();
}
