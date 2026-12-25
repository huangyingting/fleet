//! Security events delivered to SIEM collectors: generic JSON, NDJSON,
//! Splunk HEC and Azure Monitor (Logs Ingestion API with a managed identity
//! token from a stand-in IMDS).

use std::io::Read;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::HeaderMap;
use serde_json::Value;
use wafi_auth::keys::KeyStore;
use wafi_core::config::{Config, Edge, SecurityConfig, Site, SiteKind};
use wafi_core::public_router;
use wafi_core::security::export::{ExporterConfig, HttpFormat};
use wafi_gateway::{Settings, build};

type Seen = Arc<Mutex<Vec<(String, HeaderMap, String)>>>;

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

/// Records (path and query, headers, decompressed body).
async fn collector(seen: Seen) -> SocketAddr {
    let record = move |uri: axum::http::Uri, headers: HeaderMap, body: axum::body::Bytes| {
        let seen = seen.clone();
        async move {
            let text = if headers.get("content-encoding").is_some_and(|v| v == "gzip") {
                let mut out = String::new();
                flate2::read::GzDecoder::new(&body[..])
                    .read_to_string(&mut out)
                    .unwrap();
                out
            } else {
                String::from_utf8_lossy(&body).to_string()
            };
            seen.lock().unwrap().push((uri.to_string(), headers, text));
            axum::http::StatusCode::NO_CONTENT
        }
    };
    serve(axum::Router::new().fallback(record)).await
}

async fn gateway(dir: &std::path::Path, exporters: Vec<ExporterConfig>) -> String {
    std::fs::write(
        dir.join("policy.toml"),
        "[[rules]]\nname = \"admin\"\naction = \"block\"\nwhen = { path = [\"/admin\"] }\n\n[[rules]]\nname = \"watch\"\naction = \"log\"\nwhen = { path = [\"/watch\"] }\n",
    )
    .unwrap();
    let upstream = serve(axum::Router::new().fallback(|| async { "ok" })).await;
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
            state_dir: None,
            redis: None,
            exporters,
            policy_channel: Default::default(),
        },
        ..Config::default()
    };
    let app = build(Settings::new(config, KeyStore::from_entries(vec![]))).unwrap();
    format!("http://{}", serve(public_router(app)).await)
}

async fn traffic(url: &str) {
    let http = reqwest::Client::new();
    for path in ["/admin", "/watch", "/fine"] {
        http.get(format!("{url}{path}"))
            .header("x-forwarded-for", "198.51.100.3")
            .header("authorization", "Bearer do-not-export")
            .send()
            .await
            .unwrap();
    }
}

/// Wait until `path` received `events` events in total (JSON arrays or
/// lines), then return all its requests' headers and events.
async fn received(seen: &Seen, path: &str, events: usize) -> (Vec<HeaderMap>, Vec<Value>) {
    for _ in 0..60 {
        let (headers, all) = {
            let seen = seen.lock().unwrap();
            let mut headers = Vec::new();
            let mut all = Vec::new();
            for (_, h, body) in seen.iter().filter(|(p, _, _)| p.starts_with(path)) {
                headers.push(h.clone());
                match serde_json::from_str::<Value>(body) {
                    Ok(Value::Array(items)) => all.extend(items),
                    _ => all.extend(
                        body.lines()
                            .map(|l| serde_json::from_str::<Value>(l).unwrap()),
                    ),
                }
            }
            (headers, all)
        };
        if all.len() >= events {
            return (headers, all);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{path} did not receive {events} events");
}

#[tokio::test]
async fn http_collectors_receive_batches() {
    let dir = std::env::temp_dir().join(format!("wafi-export-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("token"), "t0k3n").unwrap();
    let seen: Seen = Arc::default();
    let addr = collector(seen.clone()).await;
    let http =
        |format: HttpFormat, path: &str, actions: Option<Vec<String>>| ExporterConfig::Http {
            name: None,
            url: format!("http://{addr}{path}"),
            format,
            headers: [("x-source".to_string(), "wafi".to_string())].into(),
            token_file: Some(dir.join("token")),
            gzip: path != "/plain",
            actions,
            flush_secs: Some(1),
        };
    let url = gateway(
        &dir,
        vec![
            http(HttpFormat::JsonArray, "/array", None),
            http(HttpFormat::Ndjson, "/plain", Some(vec!["block".into()])),
            http(HttpFormat::SplunkHec, "/services/collector/event", None),
        ],
    )
    .await;
    traffic(&url).await;

    let (headers, events) = received(&seen, "/array", 2).await;
    assert_eq!(headers[0]["authorization"], "Bearer t0k3n");
    assert_eq!(headers[0]["x-source"], "wafi");
    assert_eq!(headers[0]["content-encoding"], "gzip");
    let actions: Vec<&str> = events
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    assert_eq!(actions, ["block", "log"]);
    assert_eq!(events[0]["rule"], "admin");
    assert_eq!(events[0]["headers"]["authorization"], "[redacted]");

    let (headers, events) = received(&seen, "/plain", 1).await;
    assert!(headers[0].get("content-encoding").is_none());
    assert_eq!(headers[0]["content-type"], "application/x-ndjson");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let (_, events_later) = received(&seen, "/plain", 1).await;
    assert_eq!(events_later.len(), 1, "only blocks are exported there");
    assert_eq!(events[0]["action"], "block");

    let (headers, events) = received(&seen, "/services/collector/event", 2).await;
    assert_eq!(headers[0]["authorization"], "Splunk t0k3n");
    assert_eq!(events[0]["sourcetype"], "wafi:security");
    assert_eq!(events[0]["event"]["rule"], "admin");
    let all = format!("{:?}", seen.lock().unwrap());
    assert!(!all.contains("do-not-export"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn azure_monitor_logs_ingestion() {
    let dir = std::env::temp_dir().join(format!("wafi-export-az-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let tokens: Seen = Arc::default();
    let token_log = tokens.clone();
    let imds = serve(axum::Router::new().fallback(
        move |uri: axum::http::Uri, headers: HeaderMap| {
            let token_log = token_log.clone();
            async move {
                token_log
                    .lock()
                    .unwrap()
                    .push((uri.to_string(), headers, String::new()));
                axum::Json(serde_json::json!({"access_token": "mi-token", "expires_in": "3600"}))
            }
        },
    ))
    .await;
    // SAFETY: set before any thread of this test binary reads it.
    unsafe { std::env::set_var("WAFI_IMDS_ENDPOINT", format!("http://{imds}/token")) };
    let seen: Seen = Arc::default();
    let addr = collector(seen.clone()).await;
    let url = gateway(
        &dir,
        vec![ExporterConfig::AzureMonitor {
            name: Some("sentinel".into()),
            endpoint: format!("http://{addr}"),
            dcr_immutable_id: "dcr-0123456789abcdef".into(),
            stream: "Custom-WaFiSecurity_CL".into(),
            client_id: Some("11111111-2222-3333-4444-555555555555".into()),
            actions: None,
            flush_secs: Some(1),
        }],
    )
    .await;
    traffic(&url).await;
    let (headers, records) = received(&seen, "/dataCollectionRules/", 2).await;
    let path = seen.lock().unwrap()[0].0.clone();
    assert_eq!(
        path,
        "/dataCollectionRules/dcr-0123456789abcdef/streams/Custom-WaFiSecurity_CL?api-version=2023-01-01"
    );
    assert_eq!(headers[0]["authorization"], "Bearer mi-token");
    assert_eq!(headers[0]["content-encoding"], "gzip");
    let time = records[0]["TimeGenerated"].as_str().unwrap();
    assert!(time.ends_with('Z') && time.len() == 24, "{time}");
    let token_request = &tokens.lock().unwrap()[0];
    assert!(
        token_request
            .0
            .contains("resource=https%3A%2F%2Fmonitor.azure.com")
    );
    assert!(
        token_request
            .0
            .contains("client_id=11111111-2222-3333-4444-555555555555")
    );
    assert_eq!(token_request.1["metadata"], "true");
    std::fs::remove_dir_all(dir).unwrap();
}
