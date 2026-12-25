//! Proxy features end to end: rewrites, redirects and header rules; CORS;
//! load balancing; retries and timeouts; tracing; client certificates;
//! the response cache.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use wafi_http::router::Path as UrlPath;
use http::{HeaderMap, Method, StatusCode, Uri};
use wafi_http::router::IntoResponse;
use wafi_http::router::{any, post};
use wafi_http::router::{Json, Router};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use wafi_auth::keys::{KeyStore, new_key};
use wafi_core::config::Config;
use wafi_core::{admin_router, public_router};
use wafi_gateway::{Settings, build};

async fn serve(router: Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        wafi_http::router::serve(
            listener,
            router,
        )
        .await
        .unwrap()
    });
    addr
}

fn dead() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// Echoes what it got (named); `/slow` takes a second; `/status/{code}`.
fn upstream(name: &'static str) -> Router {
    Router::new()
        .route(
            "/slow",
            any(move || async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Json(json!({"upstream": name}))
            }),
        )
        .route(
            "/status/{code}",
            any(move |UrlPath(code): UrlPath<u16>| async move {
                (StatusCode::from_u16(code).unwrap(), Json(json!({"upstream": name})))
            }),
        )
        .fallback(move |method: Method, uri: Uri, headers: HeaderMap| async move {
            let h: serde_json::Map<String, Value> = headers
                .keys()
                .map(|k| {
                    let values: Vec<Value> = headers
                        .get_all(k)
                        .iter()
                        .map(|v| Value::from(v.to_str().unwrap_or("")))
                        .collect();
                    (k.to_string(), Value::from(values))
                })
                .collect();
            (
                [("x-powered-by", "express")],
                Json(json!({"upstream": name, "method": method.as_str(), "uri": uri.to_string(), "headers": h})),
            )
        })
}

/// Always 503.
fn failing() -> Router {
    Router::new().fallback(|| async {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"upstream": "failing"})),
        )
    })
}

struct Gw {
    addr: SocketAddr,
    admin: SocketAddr,
    secret: String,
}

async fn gateway(sites: &str) -> Gw {
    wafi_gateway::install();
    let text = format!(
        "admin_token_file = \"/unused\"\nkeys_file = \"/unused\"\ntrust_loopback_forwarded_for = true\n{sites}"
    );
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    let (entry, secret) = new_key("caller", 1_000, 1_000_000, 64, None);
    let mut settings = Settings::from_config(config, KeyStore::from_entries(vec![entry])).unwrap();
    settings.admin_token = "admin".into();
    let gw = build(settings).unwrap();
    gw.app.spawn_maintenance();
    let admin = serve(admin_router(gw.clone())).await;
    let addr = serve(public_router(gw)).await;
    Gw {
        addr,
        admin,
        secret,
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

async fn send(
    gw: &Gw,
    method: Method,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> (u16, HeaderMap, Value) {
    let mut request = client()
        .request(method, format!("http://{}{path}", gw.addr))
        .header("host", host);
    for (k, v) in headers {
        request = request.header(*k, *v);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = response.bytes().await.unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&body).unwrap_or(Value::Null),
    )
}

async fn get(gw: &Gw, host: &str, path: &str, headers: &[(&str, &str)]) -> (u16, HeaderMap, Value) {
    send(gw, Method::GET, host, path, headers).await
}

#[tokio::test]
async fn rewrites_redirects_and_header_rules() {
    let up = serve(upstream("a")).await;
    let gw = gateway(&format!(
        r#"
[[sites]]
hosts = ["rules.test"]
kind = "proxy"
upstreams = ["http://{up}"]
rewrites = [{{ regex = "^/v1/(.*)$", to = "/api/$1" }}]
redirects = [
  {{ path = "/old/*", to = "https://new.test{{path}}", status = 301 }},
  {{ regex = "^/go/(.*)$", to = "/$1" }},
]

  [sites.headers.request]
  set = {{ "X-Env" = "prod", "X-Client" = "{{client_ip}}" }}
  remove = ["X-Debug"]

  [sites.headers.response]
  set = {{ "X-Frame-Options" = "DENY" }}
  remove = ["X-Powered-By"]
  default = {{ "Cache-Control" = "no-store" }}

  [[sites.routes]]
  path = "/api/"
  upstreams = ["http://{up}"]

    [sites.routes.headers.response]
    set = {{ "X-Route" = "api" }}
"#
    ))
    .await;

    // Rewritten before routing; header rules both ways.
    let (status, headers, body) =
        get(&gw, "rules.test", "/v1/users?q=1", &[("x-debug", "1")]).await;
    assert_eq!(status, 200);
    assert_eq!(body["uri"], "/api/users?q=1");
    assert_eq!(body["headers"]["x-env"], json!(["prod"]));
    assert_eq!(body["headers"]["x-client"], json!(["127.0.0.1"]));
    assert!(body["headers"].get("x-debug").is_none());
    assert_eq!(headers["x-frame-options"], "DENY");
    assert!(!headers.contains_key("x-powered-by"));
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(headers["x-route"], "api", "the route of the rewritten path");

    // Redirects keep the query; never to another host by a path.
    let (status, headers, _) = get(&gw, "rules.test", "/old/a/b?x=1", &[]).await;
    assert_eq!(status, 301);
    assert_eq!(headers["location"], "https://new.test/old/a/b?x=1");
    let (status, headers, _) = get(&gw, "rules.test", "/go//evil.test/x", &[]).await;
    assert_eq!(status, 302);
    assert_eq!(headers["location"], "/evil.test/x");
}

#[tokio::test]
async fn answers_cors() {
    let up = serve(upstream("a")).await;
    let gw = gateway(&format!(
        r#"
[[sites]]
hosts = ["api.test"]
kind = "proxy"
upstreams = ["http://{up}"]

  [sites.cors]
  allow_origins = ["https://app.test", "https://*.example.com"]
  allow_methods = ["GET", "POST", "DELETE"]
  allow_credentials = true
  expose_headers = ["X-Request-Id"]

  [sites.auth]
"#
    ))
    .await;
    // A preflight needs no credentials.
    let preflight = [
        ("origin", "https://app.test"),
        ("access-control-request-method", "DELETE"),
        (
            "access-control-request-headers",
            "authorization, content-type",
        ),
    ];
    let (status, headers, _) = send(&gw, Method::OPTIONS, "api.test", "/items/1", &preflight).await;
    assert_eq!(status, 204);
    assert_eq!(headers["access-control-allow-origin"], "https://app.test");
    assert_eq!(headers["access-control-allow-credentials"], "true");
    assert_eq!(headers["access-control-allow-methods"], "GET, POST, DELETE");
    assert_eq!(
        headers["access-control-allow-headers"],
        "authorization, content-type"
    );
    assert_eq!(headers["access-control-max-age"], "600");
    // Not an allowed origin: no permission.
    let (status, headers, _) = send(
        &gw,
        Method::OPTIONS,
        "api.test",
        "/items/1",
        &[
            ("origin", "https://evil.test"),
            ("access-control-request-method", "GET"),
        ],
    )
    .await;
    assert_eq!(status, 204);
    assert!(!headers.contains_key("access-control-allow-origin"));
    // Refusals carry the headers too, so scripts can read them.
    let (status, headers, _) =
        get(&gw, "api.test", "/", &[("origin", "https://x.example.com")]).await;
    assert_eq!(status, 401);
    assert_eq!(
        headers["access-control-allow-origin"],
        "https://x.example.com"
    );
    assert!(headers.get_all("vary").iter().any(|v| v == "Origin"));
    let bearer = format!("Bearer {}", gw.secret);
    let (status, headers, _) = get(
        &gw,
        "api.test",
        "/",
        &[("origin", "https://app.test"), ("authorization", &bearer)],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(headers["access-control-allow-origin"], "https://app.test");
    assert_eq!(headers["access-control-expose-headers"], "X-Request-Id");
}

#[tokio::test]
async fn balances_load() {
    let (a, b, c) = (
        serve(upstream("a")).await,
        serve(upstream("b")).await,
        serve(upstream("c")).await,
    );
    let gw = gateway(&format!(
        r#"
[[sites]]
hosts = ["wrr.test"]
kind = "proxy"
upstreams = ["http://{a}", "http://{b}"]
lb = {{ policy = "round_robin", weights = [3, 1] }}

[[sites]]
hosts = ["hash.test"]
kind = "proxy"
upstreams = ["http://{a}", "http://{b}", "http://{c}"]
lb = {{ policy = "ip_hash" }}

[[sites]]
hosts = ["header.test"]
kind = "proxy"
upstreams = ["http://{a}", "http://{b}", "http://{c}"]
lb = {{ policy = "header", header = "x-user" }}

[[sites]]
hosts = ["sticky.test"]
kind = "proxy"
upstreams = ["http://{a}", "http://{b}", "http://{c}"]
lb = {{ policy = "cookie", cookie_max_age_secs = 60 }}

[[sites]]
hosts = ["least.test"]
kind = "proxy"
upstreams = ["http://{a}", "http://{b}"]
lb = {{ policy = "least_conn" }}
"#
    ))
    .await;
    let name = |v: &Value| v["upstream"].as_str().unwrap().to_string();

    let mut counts: HashMap<String, usize> = HashMap::new();
    for _ in 0..8 {
        *counts
            .entry(name(&get(&gw, "wrr.test", "/", &[]).await.2))
            .or_default() += 1;
    }
    assert_eq!((counts["a"], counts["b"]), (6, 2), "weights 3:1");

    // The same client, the same upstream; clients spread.
    let mut seen = std::collections::HashSet::new();
    for i in 0..30 {
        let ip = format!("198.51.100.{i}");
        let first = name(
            &get(&gw, "hash.test", "/", &[("x-forwarded-for", &ip)])
                .await
                .2,
        );
        for _ in 0..3 {
            assert_eq!(
                name(
                    &get(&gw, "hash.test", "/", &[("x-forwarded-for", &ip)])
                        .await
                        .2
                ),
                first
            );
        }
        seen.insert(first);
    }
    assert!(seen.len() >= 2, "{seen:?}");
    let user = name(&get(&gw, "header.test", "/", &[("x-user", "alice")]).await.2);
    for _ in 0..5 {
        assert_eq!(
            name(&get(&gw, "header.test", "/", &[("x-user", "alice")]).await.2),
            user
        );
    }

    // Sticky sessions.
    let (_, headers, body) = get(&gw, "sticky.test", "/", &[]).await;
    let cookie = headers["set-cookie"].to_str().unwrap().to_string();
    assert!(
        cookie.starts_with("wafi_upstream=")
            && cookie.contains("HttpOnly")
            && cookie.contains("Max-Age=60"),
        "{cookie}"
    );
    let pair = cookie.split(';').next().unwrap().to_string();
    for _ in 0..6 {
        let (_, headers, again) = get(&gw, "sticky.test", "/", &[("cookie", &pair)]).await;
        assert_eq!(name(&again), name(&body));
        assert!(!headers.contains_key("set-cookie"), "already set");
    }

    // Least connections: a busy upstream is avoided.
    let gw = Arc::new(gw);
    let slow = {
        let gw = gw.clone();
        tokio::spawn(async move { name(&get(&gw, "least.test", "/slow", &[]).await.2) })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut fast = std::collections::HashSet::new();
    for _ in 0..4 {
        fast.insert(name(&get(&gw, "least.test", "/", &[]).await.2));
    }
    let busy = slow.await.unwrap();
    assert_eq!(fast.len(), 1);
    assert!(!fast.contains(&busy), "{busy} was busy");
}

#[tokio::test]
async fn retries_by_method_and_times_out_per_route() {
    let up = serve(upstream("a")).await;
    let bad = serve(failing()).await;
    let down = dead();
    let gw = gateway(&format!(
        r#"
[[sites]]
hosts = ["down.test"]
kind = "proxy"
upstreams = ["http://{down}", "http://{up}"]
lb = {{ policy = "first" }}

[[sites]]
hosts = ["failing.test"]
kind = "proxy"
upstreams = ["http://{bad}", "http://{up}"]
lb = {{ policy = "first" }}

[[sites]]
hosts = ["failing-post.test"]
kind = "proxy"
upstreams = ["http://{bad}", "http://{up}"]
lb = {{ policy = "first" }}

[[sites]]
hosts = ["posts.test"]
kind = "proxy"
upstreams = ["http://{bad}", "http://{up}"]
lb = {{ policy = "first" }}
retries = {{ non_idempotent = true }}

[[sites]]
hosts = ["once.test"]
kind = "proxy"
upstreams = ["http://{bad}", "http://{up}"]
lb = {{ policy = "first" }}
retries = {{ tries = 1 }}

[[sites]]
hosts = ["slow.test"]
kind = "proxy"
upstreams = ["http://{up}"]
timeouts = {{ first_byte_ms = 200 }}
"#
    ))
    .await;
    // Nothing was sent to a dead upstream: POST goes on too.
    let (status, _, body) = send(&gw, Method::POST, "down.test", "/", &[]).await;
    assert_eq!((status, body["upstream"].as_str()), (200, Some("a")));
    // A 503 after sending: GET is sent again, POST is not (unless allowed).
    let (status, _, body) = get(&gw, "failing.test", "/", &[]).await;
    assert_eq!((status, body["upstream"].as_str()), (200, Some("a")));
    let (status, _, body) = send(&gw, Method::POST, "failing-post.test", "/", &[]).await;
    assert_eq!((status, body["upstream"].as_str()), (503, Some("failing")));
    // The upstream that failed is avoided for a while (passive health).
    let (status, _, body) = send(&gw, Method::POST, "failing.test", "/", &[]).await;
    assert_eq!((status, body["upstream"].as_str()), (200, Some("a")));
    let (status, _, _) = send(&gw, Method::POST, "posts.test", "/", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(get(&gw, "once.test", "/", &[]).await.0, 503, "tries = 1");
    // The route's own first-byte timeout.
    let started = Instant::now();
    assert_eq!(get(&gw, "slow.test", "/slow", &[]).await.0, 504);
    assert!(started.elapsed() < Duration::from_millis(900));
}

#[tokio::test]
async fn traces_requests() {
    let up = serve(upstream("a")).await;
    let exported: Arc<Mutex<Vec<Value>>> = Arc::default();
    let collector = {
        let exported = exported.clone();
        serve(Router::new().route(
            "/v1/traces",
            post(move |Json(body): Json<Value>| {
                let exported = exported.clone();
                async move {
                    exported.lock().unwrap().push(body);
                    StatusCode::OK
                }
            }),
        ))
        .await
    };
    let gw = gateway(&format!(
        r#"
[tracing]
endpoint = "http://{collector}/v1/traces"
service_name = "gw-test"

[[sites]]
hosts = ["trace.test"]
kind = "proxy"
upstreams = ["http://{up}"]
"#
    ))
    .await;
    let trace = "4bf92f3577b34da6a3ce929d0e0e4736";
    let parent = "00f067aa0ba902b7";
    let (status, _, body) = get(
        &gw,
        "trace.test",
        "/x",
        &[("traceparent", &format!("00-{trace}-{parent}-01"))],
    )
    .await;
    assert_eq!(status, 200);
    let sent = body["headers"]["traceparent"][0]
        .as_str()
        .unwrap()
        .to_string();
    let parts: Vec<&str> = sent.split('-').collect();
    assert_eq!(
        (parts[1], parts[3]),
        (trace, "01"),
        "the client's trace goes on"
    );
    assert_ne!(parts[2], parent);
    // Not sampled by the client: propagated, not recorded.
    let quiet = "11111111111111111111111111111111";
    let (_, _, body) = get(
        &gw,
        "trace.test",
        "/y",
        &[("traceparent", &format!("00-{quiet}-{parent}-00"))],
    )
    .await;
    assert!(
        body["headers"]["traceparent"][0]
            .as_str()
            .unwrap()
            .ends_with("-00")
    );

    let deadline = Instant::now() + Duration::from_secs(8);
    let spans = loop {
        let spans: Vec<Value> = exported
            .lock()
            .unwrap()
            .iter()
            .flat_map(|batch| {
                batch["resourceSpans"][0]["scopeSpans"][0]["spans"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
            })
            .collect();
        if spans.iter().filter(|s| s["traceId"] == trace).count() >= 2 || Instant::now() > deadline
        {
            break spans;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let batch = exported.lock().unwrap()[0].clone();
    assert_eq!(
        batch["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"],
        "gw-test"
    );
    let server = spans
        .iter()
        .find(|s| s["traceId"] == trace && s["kind"] == 2)
        .expect("server span");
    let upstream_span = spans
        .iter()
        .find(|s| s["traceId"] == trace && s["kind"] == 3)
        .expect("client span");
    assert_eq!(server["parentSpanId"], parent);
    assert_eq!(upstream_span["parentSpanId"], server["spanId"]);
    assert_eq!(
        upstream_span["spanId"], parts[2],
        "the upstream's parent is the client span"
    );
    let status_code = server["attributes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["key"] == "http.response.status_code")
        .unwrap();
    assert_eq!(status_code["value"]["intValue"], "200");
    assert!(!spans.iter().any(|s| s["traceId"] == quiet), "not sampled");
}

/// Counts requests per path; serves the cache tests' resources.
fn cache_upstream(calls: Arc<Mutex<HashMap<String, usize>>>) -> Router {
    Router::new().fallback(move |uri: Uri, headers: HeaderMap| {
        let calls = calls.clone();
        async move {
            let path = uri.path().to_string();
            let conditional = headers
                .get("if-none-match")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let n = {
                let mut calls = calls.lock().unwrap();
                let key = if conditional.is_some() {
                    format!("{path}?conditional")
                } else {
                    path.clone()
                };
                let n = calls.entry(key).or_default();
                *n += 1;
                *n
            };
            let body = format!("{path} #{n}");
            match path.as_str() {
                "/cached" => {
                    ([("cache-control", "max-age=60"), ("etag", "\"v1\"")], body).into_response()
                }
                "/public" => ([("cache-control", "public, max-age=60")], body).into_response(),
                "/private" => ([("cache-control", "private, max-age=60")], body).into_response(),
                "/vary" => {
                    let lang = headers
                        .get("accept-language")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-")
                        .to_string();
                    (
                        [("cache-control", "max-age=60"), ("vary", "Accept-Language")],
                        format!("{body} {lang}"),
                    )
                        .into_response()
                }
                "/short" if conditional.as_deref() == Some("\"s1\"") => (
                    StatusCode::NOT_MODIFIED,
                    [("cache-control", "max-age=1"), ("etag", "\"s1\"")],
                )
                    .into_response(),
                "/short" => {
                    ([("cache-control", "max-age=1"), ("etag", "\"s1\"")], body).into_response()
                }
                "/flaky" if n > 1 => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                "/flaky" => {
                    ([("cache-control", "max-age=1, stale-if-error=60")], body).into_response()
                }
                "/slow" => {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    ([("cache-control", "max-age=60")], body).into_response()
                }
                _ => body.into_response(),
            }
        }
    })
}

async fn text(
    gw: &Gw,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> (u16, HeaderMap, String) {
    let mut request = client()
        .get(format!("http://{}{path}", gw.addr))
        .header("host", host);
    for (k, v) in headers {
        request = request.header(*k, *v);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    (status, headers, response.text().await.unwrap())
}

#[tokio::test]
async fn caches_responses() {
    let calls: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
    let up = serve(cache_upstream(calls.clone())).await;
    let gw = gateway(&format!(
        r#"
[[sites]]
hosts = ["cache.test"]
kind = "proxy"
upstreams = ["http://{up}"]
cache = {{}}

[[sites]]
hosts = ["ttl.test"]
kind = "proxy"
upstreams = ["http://{up}"]
cache = {{ default_ttl_secs = 60 }}

[[sites]]
hosts = ["private.test"]
kind = "proxy"
upstreams = ["http://{up}"]
cache = {{}}

  [sites.auth]
"#
    ))
    .await;
    let count = |path: &str| calls.lock().unwrap().get(path).copied().unwrap_or(0);

    let (_, headers, first) = text(&gw, "cache.test", "/cached", &[]).await;
    assert!(
        headers["cache-status"]
            .to_str()
            .unwrap()
            .contains("fwd=miss; stored")
    );
    let (_, headers, second) = text(&gw, "cache.test", "/cached", &[]).await;
    assert_eq!(
        (first.as_str(), second.as_str()),
        ("/cached #1", "/cached #1")
    );
    assert!(headers["cache-status"].to_str().unwrap().contains("hit"));
    assert!(headers.contains_key("age"));
    assert_eq!(count("/cached"), 1);
    // The client's own validators: 304 from the cache.
    let (status, _, _) = text(&gw, "cache.test", "/cached", &[("if-none-match", "\"v1\"")]).await;
    assert_eq!(status, 304);
    // HEAD from the GET entry.
    let response = client()
        .head(format!("http://{}/cached", gw.addr))
        .header("host", "cache.test")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(count("/cached"), 1);

    // Not stored: private, or nothing said (unless a default TTL).
    for _ in 0..2 {
        text(&gw, "cache.test", "/private", &[]).await;
        text(&gw, "cache.test", "/plain", &[]).await;
        text(&gw, "ttl.test", "/other", &[]).await;
    }
    assert_eq!(
        (count("/private"), count("/plain"), count("/other")),
        (2, 2, 1)
    );

    // A response per variant.
    for lang in ["en", "de", "en", "de"] {
        let (_, _, body) = text(&gw, "cache.test", "/vary", &[("accept-language", lang)]).await;
        assert!(body.ends_with(lang), "{body}");
    }
    assert_eq!(count("/vary"), 2);

    // Stale: revalidated with the upstream (304), served from the cache.
    text(&gw, "cache.test", "/short", &[]).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let (status, headers, body) = text(&gw, "cache.test", "/short", &[]).await;
    assert_eq!((status, body.as_str()), (200, "/short #1"));
    assert!(
        headers["cache-status"]
            .to_str()
            .unwrap()
            .contains("fwd=stale")
    );
    assert_eq!(count("/short?conditional"), 1);
    // The upstream fails: the stale copy (stale-if-error).
    text(&gw, "cache.test", "/flaky", &[]).await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let (status, headers, body) = text(&gw, "cache.test", "/flaky", &[]).await;
    assert_eq!((status, body.as_str()), (200, "/flaky #1"));
    assert!(
        headers["cache-status"]
            .to_str()
            .unwrap()
            .contains("fwd-status=error")
    );

    // Concurrent misses: one goes upstream.
    let gw = Arc::new(gw);
    let burst: Vec<_> = (0..10)
        .map(|_| {
            let gw = gw.clone();
            tokio::spawn(async move { text(&gw, "cache.test", "/slow", &[]).await.2 })
        })
        .collect();
    for task in burst {
        assert_eq!(task.await.unwrap(), "/slow #1");
    }
    assert_eq!(count("/slow"), 1);

    // Authenticated callers share only what is marked public.
    let bearer = format!("Bearer {}", gw.secret);
    for _ in 0..2 {
        text(
            &gw,
            "private.test",
            "/cached",
            &[("authorization", &bearer)],
        )
        .await;
        text(
            &gw,
            "private.test",
            "/public",
            &[("authorization", &bearer)],
        )
        .await;
    }
    assert_eq!(count("/cached"), 3, "1 earlier + 2 authenticated");
    assert_eq!(count("/public"), 1);

    // Purged through the admin API.
    let response = client()
        .delete(format!(
            "http://{}/admin/v1/cache?site=cache.test&prefix=/cached",
            gw.admin
        ))
        .bearer_auth("admin")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    text(&gw, "cache.test", "/cached", &[]).await;
    assert_eq!(count("/cached"), 4);
}

/// A CA, a server certificate for the test names, a client certificate,
/// and one from no known CA.
struct Pki {
    dir: PathBuf,
    ca: String,
    server: (String, String),
    client: (String, String),
    stranger: (String, String),
}

fn pki() -> Pki {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };
    let dir = std::env::temp_dir().join(format!("wafi-mtls-{}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, content: &str| {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path.display().to_string()
    };
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let leaf = |names: Vec<String>, usage| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(names).unwrap();
        params.extended_key_usages = vec![usage];
        (
            params.signed_by(&key, &issuer).unwrap().pem(),
            key.serialize_pem(),
        )
    };
    let server = leaf(
        ["mtls.test", "open.test", "opt.test"]
            .map(String::from)
            .to_vec(),
        ExtendedKeyUsagePurpose::ServerAuth,
    );
    let client = leaf(vec!["alice".into()], ExtendedKeyUsagePurpose::ClientAuth);
    let stranger = rcgen::generate_simple_self_signed(vec!["mallory".to_string()]).unwrap();
    Pki {
        ca: write("ca.pem", &ca.pem()),
        server: (
            write("server.pem", &server.0),
            write("server.key", &server.1),
        ),
        client,
        stranger: (stranger.cert.pem(), stranger.signing_key.serialize_pem()),
        dir,
    }
}

/// Records whether the server asked for a client certificate.
#[derive(Debug, Default)]
struct AskRecorder(std::sync::atomic::AtomicBool);

impl rustls::client::ResolvesClientCert for AskRecorder {
    fn resolve(
        &self,
        _: &[&[u8]],
        _: &[rustls::SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.0.store(true, Ordering::SeqCst);
        None
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// A raw HTTP/1.1 request over TLS to `sni` with `Host: host`: whether a
/// certificate was asked for, and the status.
async fn raw_tls(addr: SocketAddr, ca: &Path, sni: &str, host: &str) -> (bool, u16) {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_file(ca).unwrap())
        .unwrap();
    let recorder = Arc::new(AskRecorder::default());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_client_cert_resolver(recorder.clone());
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(sni.to_string().try_into().unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(
        format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    let status = String::from_utf8_lossy(&out)
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (recorder.0.load(Ordering::SeqCst), status)
}

#[tokio::test]
async fn asks_for_client_certificates_by_site() {
    let pki = pki();
    let up = serve(upstream("a")).await;
    let (cert, key, ca) = (&pki.server.0, &pki.server.1, &pki.ca);
    wafi_gateway::install();
    let config = Config::parse(&format!(
        r#"
admin_token_file = "/unused"
keys_file = "/unused"
listen = "127.0.0.1:0"
http3 = true

[tls]
mode = "files"
cert_file = "{cert}"
key_file = "{key}"

[client_certs]
ca_file = "{ca}"

[[sites]]
hosts = ["mtls.test"]
kind = "proxy"
upstreams = ["http://{up}"]
client_certs = "required"
forward_client_cert = true

[[sites]]
hosts = ["opt.test"]
kind = "proxy"
upstreams = ["http://{up}"]
client_certs = "optional"

[[sites]]
hosts = ["open.test"]
kind = "proxy"
upstreams = ["http://{up}"]
"#
    ))
    .unwrap();
    config.validate().unwrap();
    let (entry, _) = new_key("caller", 1_000, 1_000_000, 8, None);
    let gw =
        build(Settings::from_config(config, KeyStore::from_entries(vec![entry])).unwrap()).unwrap();
    let app = gw.app.clone();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    tokio::spawn(async move {
        let tls = wafi_core::edge::tls_config(&app).unwrap();
        wafi_core::edge::serve_public(app, wafi_core::public_service(gw), listener, tls, stopped)
            .await
            .unwrap()
    });

    let client = |identity: Option<&(String, String)>| {
        let mut builder = reqwest::Client::builder()
            .tls_certs_only(
                reqwest::Certificate::from_pem_bundle(&std::fs::read(&pki.ca).unwrap()).unwrap(),
            )
            .resolve("mtls.test", addr)
            .resolve("open.test", addr)
            .resolve("opt.test", addr);
        if let Some((cert, key)) = identity {
            builder = builder.identity(
                reqwest::Identity::from_pem(format!("{cert}\n{key}").as_bytes()).unwrap(),
            );
        }
        builder.build().unwrap()
    };
    let url = |host: &str| format!("https://{host}:{}/", addr.port());
    let call = |c: reqwest::Client,
                host: &'static str,
                headers: &'static [(&'static str, &'static str)]| {
        let url = url(host);
        async move {
            let mut request = c.get(url);
            for (k, v) in headers {
                request = request.header(*k, *v);
            }
            match request.send().await {
                Ok(r) => {
                    let status = r.status().as_u16();
                    let alt_svc = r.headers().contains_key("alt-svc");
                    (
                        status,
                        alt_svc,
                        r.json::<Value>().await.unwrap_or(Value::Null),
                    )
                }
                Err(_) => (0, false, Value::Null),
            }
        }
    };

    // Required: with a certificate of the CA, passed on (RFC 9440).
    let (status, alt_svc, body) = call(client(Some(&pki.client)), "mtls.test", &[]).await;
    assert_eq!(status, 200);
    assert!(!alt_svc, "no HTTP/3 for sites with client certificates");
    let leaf = {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;
        let der = CertificateDer::from_pem_slice(pki.client.0.as_bytes()).unwrap();
        format!(":{}:", wafi_common::base64::encode(&der))
    };
    assert_eq!(body["headers"]["client-cert"], json!([leaf]));
    // Without one: refused; with one from no known CA: no handshake.
    assert_eq!(call(client(None), "mtls.test", &[]).await.0, 403);
    assert_eq!(
        call(client(Some(&pki.stranger)), "mtls.test", &[]).await.0,
        0
    );
    // Optional: either way.
    assert_eq!(call(client(None), "opt.test", &[]).await.0, 200);
    assert_eq!(
        call(client(Some(&pki.client)), "opt.test", &[]).await.0,
        200
    );
    // Other sites are not asked, and cannot be sent a certificate header.
    let (status, alt_svc, body) =
        call(client(None), "open.test", &[("client-cert", ":Zm9v:")]).await;
    assert_eq!(status, 200);
    assert!(alt_svc);
    assert!(body["headers"].get("client-cert").is_none());

    let ca = Path::new(&pki.ca);
    assert_eq!(
        raw_tls(addr, ca, "open.test", "open.test").await,
        (false, 200)
    );
    assert_eq!(
        raw_tls(addr, ca, "mtls.test", "mtls.test").await,
        (true, 403)
    );
    // A connection made for another name cannot be used for this one.
    assert_eq!(
        raw_tls(addr, ca, "open.test", "mtls.test").await,
        (false, 421)
    );
    std::fs::remove_dir_all(&pki.dir).unwrap();
}

#[tokio::test]
async fn pass6_response_header_rules_apply_before_cache_and_mtls_not_shared() {
    wafi_gateway::install();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_clone = hits.clone();
    let up = serve(Router::new().fallback(move || {
        let hits = hits_clone.clone();
        async move {
            let n = hits.fetch_add(1, Ordering::Relaxed) + 1;
            (
                [(http::header::CACHE_CONTROL, "public, max-age=60")],
                format!("resp-{n}"),
            )
        }
    }))
    .await;

    let text = format!(
        r#"
admin_token_file = "/unused"
keys_file = "/unused"

[[sites]]
hosts = ["priv-rule.test"]
kind = "proxy"
upstreams = ["http://{up}"]
cache = {{ max_bytes = 1048576, max_entry_bytes = 65536, default_ttl_secs = 60 }}
[sites.headers.response]
set = {{ "Cache-Control" = "private, no-store" }}
"#
    );
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    let gw = build(Settings::from_config(config, KeyStore::from_entries(vec![])).unwrap()).unwrap();
    let addr = serve(public_router(gw)).await;
    let client = reqwest::Client::new();

    let r1 = client
        .get(format!("http://{addr}/account"))
        .header("host", "priv-rule.test")
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    assert_eq!(r1.headers()["cache-control"], "private, no-store");
    let b1 = r1.text().await.unwrap();

    let r2 = client
        .get(format!("http://{addr}/account"))
        .header("host", "priv-rule.test")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    let b2 = r2.text().await.unwrap();
    assert_ne!(
        b1, b2,
        "site response Cache-Control: private, no-store must prevent caching"
    );
    assert_eq!(hits.load(Ordering::Relaxed), 2);
}
