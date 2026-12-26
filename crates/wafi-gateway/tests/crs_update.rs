//! CRS updates: download from a release API, digest check, smoke test,
//! atomic switch, live reload of a running gateway, refusal of broken
//! releases, rollback.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::json;
use sha2::Digest;
use wafi_auth::keys::KeyStore;
use wafi_core::admin_router;
use wafi_core::crs::{UpdateOptions, installed_version, rollback, update};
use wafi_gateway::{Settings, build};

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A release tarball of the vendored CRS relabelled as `version`;
/// `break_rules` adds a rule file the engine cannot parse.
fn release(version: &str, break_rules: bool) -> Vec<u8> {
    let staging = std::env::temp_dir().join(format!("wafi-crs-src-{}", wafi_common::rand::u64(..)));
    let root = staging.join(format!("coreruleset-{version}"));
    copy_dir(&repo("third_party/coreruleset"), &root);
    let init = root.join("rules/REQUEST-901-INITIALIZATION.conf");
    let current = installed_version(&root).unwrap();
    let text = std::fs::read_to_string(&init).unwrap();
    std::fs::write(
        &init,
        text.replace(
            &format!("OWASP_CRS/{current}"),
            &format!("OWASP_CRS/{version}"),
        ),
    )
    .unwrap();
    if break_rules {
        std::fs::write(
            root.join("rules/REQUEST-999-BROKEN.conf"),
            "SecRule ARGS \"@nonsense\" \"id:1\n",
        )
        .unwrap();
    }
    let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
        Vec::new(),
        flate2::Compression::fast(),
    ));
    builder
        .append_dir_all(format!("coreruleset-{version}"), &root)
        .unwrap();
    let bytes = builder.into_inner().unwrap().finish().unwrap();
    std::fs::remove_dir_all(staging).unwrap();
    bytes
}

/// A stand-in for the GitHub releases API and downloads.
async fn releases(assets: Vec<(String, Vec<u8>)>) -> String {
    use wafi_http::router::IntoResponse;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let assets = Arc::new(assets);
    let b = base.clone();
    let app = wafi_http::router::Router::new().fallback(move |uri: http::Uri| {
        let assets = assets.clone();
        let base = b.clone();
        async move {
            let path = uri.path().to_string();
            if let Some(name) = path.strip_prefix("/download/") {
                let (_, bytes) = assets
                    .iter()
                    .find(|(v, _)| format!("coreruleset-{v}-minimal.tar.gz") == name)
                    .unwrap();
                return bytes.clone().into_response();
            }
            let version = match path.as_str() {
                "/releases/latest" => assets.last().unwrap().0.clone(),
                p => p.trim_start_matches("/releases/tags/v").to_string(),
            };
            let Some((_, bytes)) = assets.iter().find(|(v, _)| *v == version) else {
                return http::StatusCode::NOT_FOUND.into_response();
            };
            let name = format!("coreruleset-{version}-minimal.tar.gz");
            wafi_http::router::Json(json!({
                "tag_name": format!("v{version}"),
                "assets": [{
                    "name": name,
                    "browser_download_url": format!("{base}/download/{name}"),
                    "digest": format!("sha256:{}", wafi_common::hex::encode(sha2::Sha256::digest(bytes))),
                }],
            }))
            .into_response()
        }
    });
    tokio::spawn(async move { wafi_http::router::serve(listener, app).await.unwrap() });
    format!("{base}/releases")
}

struct Install {
    root: PathBuf,
    dir: PathBuf,
    config: PathBuf,
    reloads: Arc<Mutex<u32>>,
}

/// An installation like install.sh makes, with a running gateway.
async fn install() -> Install {
    let root = std::env::temp_dir().join(format!("wafi-crs-{}", wafi_common::rand::u64(..)));
    let dir = root.join("share/coreruleset");
    copy_dir(&repo("third_party/coreruleset"), &dir);
    std::fs::create_dir_all(root.join("waf")).unwrap();
    for f in ["wafi-engine.conf", "wafi-before-crs.conf"] {
        std::fs::copy(
            repo(&format!("deploy/gateway/waf/{f}")),
            root.join("waf").join(f),
        )
        .unwrap();
    }
    std::fs::write(root.join("admin.token"), "admin").unwrap();
    std::fs::write(root.join("keys.json"), "{\"keys\":[]}").unwrap();
    let admin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr: SocketAddr = admin.local_addr().unwrap();
    let config = root.join("gateway.toml");
    std::fs::write(
        &config,
        format!(
            "admin_listen = \"{admin_addr}\"\nadmin_token_file = \"{r}/admin.token\"\nkeys_file = \"{r}/keys.json\"\n\n[waf]\nmode = \"block\"\nrules = [\"{r}/waf/wafi-engine.conf\", \"{d}/crs-setup.conf.example\", \"{r}/waf/wafi-before-crs.conf\", \"{d}/rules/*.conf\"]\n",
            r = root.display(),
            d = dir.display()
        ),
    )
    .unwrap();
    wafi_gateway::install();
    let parsed = wafi_core::config::Config::load(&config).unwrap();
    let app =
        build(Settings::from_config(parsed, KeyStore::from_entries(vec![])).unwrap()).unwrap();
    let reloads = Arc::new(Mutex::new(0));
    let counter = reloads.clone();
    let router = admin_router(app).layer(wafi_http::router::middleware::from_fn(
        move |req: wafi_http::router::Request, next: wafi_http::router::middleware::Next| {
            let counter = counter.clone();
            async move {
                let reload = req.uri().path().ends_with("/security/reload");
                let response = next.run(req).await;
                if reload && response.status().is_success() {
                    *counter.lock().unwrap() += 1;
                }
                response
            }
        },
    ));
    tokio::spawn(async move { wafi_http::router::serve(admin, router).await.unwrap() });
    Install {
        root,
        dir,
        config,
        reloads,
    }
}

fn options(install: &Install, api: &str, version: &str) -> UpdateOptions {
    UpdateOptions {
        version: version.into(),
        dir: install.dir.clone(),
        config: install.config.clone(),
        sha256: None,
        file: None,
        api: Some(api.into()),
        reload: true,
    }
}

#[tokio::test]
async fn updates_switch_atomically_reload_and_roll_back() {
    let install = install().await;
    let before = installed_version(&install.dir).unwrap();
    let api = releases(vec![
        ("4.98.0".into(), release("4.98.0", true)),
        ("4.99.0".into(), release("4.99.0", false)),
    ])
    .await;

    // A release the engine cannot load is refused; nothing changes.
    let err = update(&options(&install, &api, "4.98.0"))
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("rejected; nothing changed"),
        "{err:#}"
    );
    assert_eq!(installed_version(&install.dir).unwrap(), before);
    assert!(!install.dir.is_symlink());
    assert!(!install.root.join("share/coreruleset-4.98.0").exists());

    // A digest mismatch is refused before anything is unpacked.
    let mut pinned = options(&install, &api, "latest");
    pinned.sha256 = Some("00".repeat(32));
    assert!(format!("{:#}", update(&pinned).await.unwrap_err()).contains("SHA-256 mismatch"));

    let summary = update(&options(&install, &api, "latest")).await.unwrap();
    assert_eq!(
        summary,
        format!("CRS {before} -> 4.99.0 (gateway reloaded)")
    );
    assert!(install.dir.is_symlink());
    assert_eq!(
        std::fs::read_link(&install.dir).unwrap(),
        PathBuf::from("coreruleset-4.99.0")
    );
    assert_eq!(installed_version(&install.dir).unwrap(), "4.99.0");
    assert_eq!(*install.reloads.lock().unwrap(), 1);
    assert_eq!(
        update(&options(&install, &api, "latest")).await.unwrap(),
        "CRS 4.99.0 is already installed"
    );

    let back = rollback(&install.dir, &install.config, true).await.unwrap();
    assert_eq!(back, format!("CRS rolled back to {before}"));
    assert_eq!(*install.reloads.lock().unwrap(), 2);
    // Rolling back again returns to the newer release.
    rollback(&install.dir, &install.config, true).await.unwrap();
    assert_eq!(installed_version(&install.dir).unwrap(), "4.99.0");
    std::fs::remove_dir_all(&install.root).unwrap();
}

#[tokio::test]
async fn offline_install_from_a_file() {
    let install = install().await;
    let tarball = install.root.join("crs.tar.gz");
    std::fs::write(&tarball, release("4.97.0", false)).unwrap();
    let mut opts = options(&install, "http://127.0.0.1:1", "latest");
    opts.file = Some(tarball);
    opts.reload = false;
    assert!(update(&opts).await.unwrap().ends_with("-> 4.97.0"));
    assert_eq!(installed_version(&install.dir).unwrap(), "4.97.0");
    assert_eq!(*install.reloads.lock().unwrap(), 0);
    std::fs::remove_dir_all(&install.root).unwrap();
}
