use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, Uri, header};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_http::body::{Body, to_bytes};
use wafi_http::router::{
    ConnectInfo, DEFAULT_JSON_LIMIT, Extension, FromRef, IntoResponse, Json, Next, Path, Query,
    Request, Response, Router, State, any, delete, get, middleware, post, put, serve,
    serve_with_graceful_shutdown,
};
use wafi_http::sse::{Event, KeepAlive, Sse};

fn make_req(method: Method, uri: &str, body: Body) -> Request {
    http::Request::builder()
        .method(method)
        .uri(uri)
        .body(body)
        .unwrap()
}

async fn read_body_string(resp: Response) -> String {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn static_and_dynamic_dispatch_405_allow_and_head_stripping() {
    let app = Router::new()
        .route(
            "/items",
            get(|| async { "list" }).post(|| async { "created" }),
        )
        .route(
            "/items/{id}",
            get(|Path(id): Path<u64>| async move { format!("item:{id}") })
                .delete(|Path(id): Path<u64>| async move { format!("del:{id}") }),
        )
        .route("/any", any(|m: Method| async move { m.to_string() }));

    // Static GET
    let resp = app
        .call(make_req(Method::GET, "/items", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_body_string(resp).await, "list");

    // Automatic HEAD on GET route strips body but preserves status & headers
    let resp = app
        .call(make_req(Method::HEAD, "/items", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/plain; charset=utf-8"
    );
    assert!(read_body_string(resp).await.is_empty());

    // Method not allowed returns 405 with Allow header
    let resp = app
        .call(make_req(Method::DELETE, "/items", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    let allow = resp.headers().get(header::ALLOW).unwrap().to_str().unwrap();
    assert!(allow.contains("GET") && allow.contains("HEAD") && allow.contains("POST"));

    // Dynamic u64 param
    let resp = app
        .call(make_req(Method::GET, "/items/42", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_body_string(resp).await, "item:42");

    // Invalid u64 parse -> 400
    let resp = app
        .call(make_req(Method::GET, "/items/not-a-number", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Trailing slash mismatch -> 404 (no silent normalization)
    let resp = app
        .call(make_req(Method::GET, "/items/", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Double slash -> 404
    let resp = app
        .call(make_req(Method::GET, "/items//42", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // `any` route accepts arbitrary methods
    let resp = app
        .call(make_req(Method::PATCH, "/any", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_body_string(resp).await, "PATCH");
}

#[tokio::test]
async fn path_param_rejects_traversal_nul_slashes_and_bad_percent_encoding() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = hits.clone();
    let app = Router::new()
        .route(
            "/files/{name}",
            get(move |Path(name): Path<String>| {
                let hits = hits_clone.clone();
                async move {
                    hits.fetch_add(1, Ordering::Relaxed);
                    name
                }
            }),
        )
        // Second dynamic route with distinct trailing literal verifies non-matching
        // first route doesn't prematurely reject paths meant for route 2.
        .route(
            "/a/{id}/alpha",
            get(|Path(id): Path<String>| async move { format!("alpha:{id}") }),
        )
        .route(
            "/a/{id}/beta",
            get(|Path(id): Path<String>| async move { format!("beta:{id}") }),
        );

    let malicious = [
        "/files/..",
        "/files/.",
        "/files/%2e%2e",
        "/files/%2E",
        "/files/foo%00bar",
        "/files/foo%2fbar",
        "/files/foo%2Fbar",
        "/files/foo%5cbar",
        "/files/foo%5Cbar",
        "/files/bad%2",
        "/files/bad%GG",
        "/files/%ff%fe",
    ];
    for path in malicious {
        let resp = app.call(make_req(Method::GET, path, Body::empty())).await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "malicious path {path:?} must be rejected with 400"
        );
    }
    assert_eq!(
        hits.load(Ordering::Relaxed),
        0,
        "handler must never run for invalid params"
    );

    // Valid IPv6 and percent-encoded UTF-8 work cleanly
    let resp = app
        .call(make_req(Method::GET, "/files/2001:db8::5", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_body_string(resp).await, "2001:db8::5");

    let resp = app
        .call(make_req(Method::GET, "/files/hello%20world", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_body_string(resp).await, "hello world");

    // Non-matching literal on route 1 must still match route 2
    let resp = app
        .call(make_req(Method::GET, "/a/ok/beta", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_body_string(resp).await, "beta:ok");
}

#[tokio::test]
async fn middleware_scoping_prevents_auth_bypass_and_route_oracle() {
    async fn require_bearer(req: Request, next: Next) -> Response {
        let ok = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            == Some("Bearer secret");
        if !ok {
            return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        }
        next.run(req).await
    }

    // Exact admin_router pattern: protected routes + .layer(auth), THEN open UI/login routes.
    let app = Router::new()
        .route("/admin/v1/bans", get(|| async { "bans" }))
        .route(
            "/admin/v1/bans/{ip}",
            put(|Path(ip): Path<String>| async move { format!("banned:{ip}") }),
        )
        .layer(middleware::from_fn(require_bearer))
        .route("/admin/ui/login", get(|| async { "login-page" }));

    // Unauthenticated access to protected static route -> 401
    let resp = app
        .call(make_req(Method::GET, "/admin/v1/bans", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Unauthenticated access to unknown path -> 401 (no route enumeration via 404!)
    let resp = app
        .call(make_req(
            Method::GET,
            "/admin/v1/nonexistent",
            Body::empty(),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Unauthenticated traversal probe to protected dynamic route -> 401 (NOT 400 route oracle!)
    let resp = app
        .call(make_req(Method::PUT, "/admin/v1/bans/..", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Authenticated traversal probe to protected dynamic route -> 400 (blocked before handler)
    let mut authed_bad = make_req(Method::PUT, "/admin/v1/bans/..", Body::empty());
    authed_bad.headers_mut().insert(
        header::AUTHORIZATION,
        http::HeaderValue::from_static("Bearer secret"),
    );
    let resp = app.call(authed_bad).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Authenticated valid request -> 200
    let mut authed_ok = make_req(Method::PUT, "/admin/v1/bans/198.51.100.1", Body::empty());
    authed_ok.headers_mut().insert(
        header::AUTHORIZATION,
        http::HeaderValue::from_static("Bearer secret"),
    );
    let resp = app.call(authed_ok).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_body_string(resp).await, "banned:198.51.100.1");

    // Open route registered AFTER .layer(auth) remains publicly accessible
    let resp = app
        .call(make_req(Method::GET, "/admin/ui/login", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_body_string(resp).await, "login-page");
}

#[derive(Clone)]
struct OuterState {
    prefix: String,
    count: Arc<AtomicUsize>,
}

#[derive(Clone)]
struct SubState(String);

impl FromRef<OuterState> for SubState {
    fn from_ref(input: &OuterState) -> Self {
        SubState(input.prefix.clone())
    }
}

#[derive(Deserialize)]
struct PageQuery {
    limit: usize,
    #[serde(default)]
    tag: String,
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
struct BanPayload {
    ttl_secs: u64,
    reason: Option<String>,
}

#[tokio::test]
async fn extractors_state_from_ref_query_extension_and_json_hardening() {
    let outer = OuterState {
        prefix: "wafi".into(),
        count: Arc::new(AtomicUsize::new(0)),
    };

    async fn add_ext(State(st): State<OuterState>, mut req: Request, next: Next) -> Response {
        st.count.fetch_add(1, Ordering::Relaxed);
        req.extensions_mut().insert("operator-1".to_string());
        next.run(req).await
    }

    let app = Router::new()
        .route(
            "/info",
            get(
                |State(sub): State<SubState>,
                 Extension(op): Extension<String>,
                 Query(q): Query<PageQuery>,
                 uri: Uri,
                 headers: HeaderMap| async move {
                    format!(
                        "{}:{}:{}:{}:{}:{}",
                        sub.0,
                        op,
                        q.limit,
                        q.tag,
                        uri.path(),
                        headers
                            .get("x-test")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("-")
                    )
                },
            ),
        )
        .route(
            "/strict",
            post(|Json(p): Json<BanPayload>| async move { Json(p) }),
        )
        .route(
            "/opt",
            put(|body: Option<Json<BanPayload>>| async move {
                match body {
                    Some(Json(p)) => format!("some:{}", p.ttl_secs),
                    None => "none".to_string(),
                }
            }),
        )
        .layer(middleware::from_fn_with_state(outer.clone(), add_ext))
        .layer(middleware::map_response(|mut resp: Response| async move {
            resp.headers_mut()
                .insert("x-layered", http::HeaderValue::from_static("yes"));
            resp
        }))
        .with_state(outer.clone());

    let mut req = make_req(Method::GET, "/info?limit=25&tag=waf", Body::empty());
    req.headers_mut()
        .insert("x-test", http::HeaderValue::from_static("ok"));
    let resp = app.call(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-layered").unwrap(), "yes");
    assert_eq!(
        read_body_string(resp).await,
        "wafi:operator-1:25:waf:/info:ok"
    );
    assert_eq!(outer.count.load(Ordering::Relaxed), 1);

    // Invalid query -> 400
    let resp = app
        .call(make_req(Method::GET, "/info?limit=nan", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Json: missing Content-Type -> 415
    let resp = app
        .call(make_req(
            Method::POST,
            "/strict",
            Body::from(r#"{"ttl_secs":60}"#),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Json: spoofed / wrong Content-Type -> 415
    for bad_ct in [
        "text/plain",
        "application/json-evil",
        "application/a/b+json",
        "/+json",
    ] {
        let mut req = make_req(Method::POST, "/strict", Body::from(r#"{"ttl_secs":60}"#));
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            http::HeaderValue::from_str(bad_ct).unwrap(),
        );
        let resp = app.call(req).await;
        assert_eq!(
            resp.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type {bad_ct:?} must be rejected with 415"
        );
    }

    // Json: valid application/problem+json & charset parameter accepted
    for good_ct in [
        "application/json",
        "application/json; charset=utf-8",
        "application/problem+json",
    ] {
        let mut req = make_req(Method::POST, "/strict", Body::from(r#"{"ttl_secs":60}"#));
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            http::HeaderValue::from_str(good_ct).unwrap(),
        );
        let resp = app.call(req).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "Content-Type {good_ct:?} should succeed"
        );
    }

    // Json: syntax error -> 400, schema/type error -> 422
    let mut syntax_err = make_req(Method::POST, "/strict", Body::from("{bad"));
    syntax_err.headers_mut().insert(
        header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    assert_eq!(app.call(syntax_err).await.status(), StatusCode::BAD_REQUEST);

    let mut type_err = make_req(
        Method::POST,
        "/strict",
        Body::from(r#"{"ttl_secs":"wrong"}"#),
    );
    type_err.headers_mut().insert(
        header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    assert_eq!(
        app.call(type_err).await.status(),
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Json: OOM protection (> 2 MiB) -> 413 Payload Too Large
    let huge = vec![b' '; DEFAULT_JSON_LIMIT + 1];
    let mut huge_req = make_req(Method::POST, "/strict", Body::from(huge));
    huge_req.headers_mut().insert(
        header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    assert_eq!(
        app.call(huge_req).await.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );

    // Option<Json<T>>: empty body with no Content-Type -> None
    let resp = app.call(make_req(Method::PUT, "/opt", Body::empty())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_body_string(resp).await, "none");

    // Option<Json<T>>: non-empty body without Content-Type -> 415 (NOT silent None!)
    let resp = app
        .call(make_req(
            Method::PUT,
            "/opt",
            Body::from(r#"{"ttl_secs":10}"#),
        ))
        .await;
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Option<Json<T>>: malformed JSON with JSON Content-Type -> 400 (NOT silent None!)
    let mut bad_opt = make_req(Method::PUT, "/opt", Body::from("{broken"));
    bad_opt.headers_mut().insert(
        header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    assert_eq!(app.call(bad_opt).await.status(), StatusCode::BAD_REQUEST);

    // Option<Json<T>>: valid JSON -> Some
    let mut ok_opt = make_req(Method::PUT, "/opt", Body::from(r#"{"ttl_secs":99}"#));
    ok_opt.headers_mut().insert(
        header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    let resp = app.call(ok_opt).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(read_body_string(resp).await, "some:99");
}

#[tokio::test]
async fn sse_sanitizes_injection_splits_multiline_data_and_emits_keepalive() {
    // Frame-level injection test: \r, \n, \0 in event/id cannot forge new SSE fields
    let crafted = Event::default()
        .event("ban\r\ndata: injected\0")
        .id("1\nevent: evil")
        .retry(Duration::from_millis(2500))
        .data("line1\r\nline2\nline3")
        .encode();
    let text = std::str::from_utf8(&crafted).unwrap();
    assert_eq!(
        text,
        "event: bandata: injected\nid: 1event: evil\nretry: 2500\ndata: line1\ndata: line2\ndata: line3\n\n"
    );

    // End-to-end SSE handler with keep-alive timer
    struct DelayedEvents {
        step: u8,
        sleep: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
    }
    impl futures_core::Stream for DelayedEvents {
        type Item = Result<Event, Infallible>;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            match self.step {
                0 => {
                    self.step = 1;
                    self.sleep = Some(Box::pin(tokio::time::sleep(Duration::from_millis(60))));
                    std::task::Poll::Ready(Some(Ok(Event::default().event("hello").data("one"))))
                }
                1 => {
                    if let Some(s) = &mut self.sleep
                        && s.as_mut().poll(cx).is_pending()
                    {
                        return std::task::Poll::Pending;
                    }
                    self.sleep = None;
                    self.step = 2;
                    std::task::Poll::Ready(Some(Ok(Event::default().event("bye").data("two"))))
                }
                _ => std::task::Poll::Ready(None),
            }
        }
    }

    let app = Router::new().route(
        "/events",
        get(|| async {
            Sse::new(DelayedEvents {
                step: 0,
                sleep: None,
            })
            .keep_alive(
                KeepAlive::new()
                    .interval(Duration::from_millis(20))
                    .text("ping\r\ndata: spoof"),
            )
        }),
    );

    let resp = app
        .call(make_req(Method::GET, "/events", Body::empty()))
        .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/event-stream"
    );
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-cache"
    );
    let body = read_body_string(resp).await;
    assert!(
        body.contains("event: hello\ndata: one\n\n"),
        "got: {body:?}"
    );
    assert!(
        body.contains(": pingdata: spoof\n\n"),
        "keep-alive must fire and sanitize CRLF; got: {body:?}"
    );
    assert!(body.contains("event: bye\ndata: two\n\n"), "got: {body:?}");
}

#[tokio::test]
async fn tcp_serve_connect_info_keepalive_and_graceful_shutdown() {
    let app = Router::new()
        .route(
            "/whoami",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move {
                format!("peer={}", peer.ip())
            }),
        )
        .route(
            "/echo",
            post(|body: Bytes| async move { (StatusCode::CREATED, body) }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve_with_graceful_shutdown(listener, app, async move {
            let _ = rx.await;
        })
        .await
        .unwrap();
    });

    // Two pipelined/sequential requests over one keep-alive TCP connection
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /whoami HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let n = stream.read(&mut buf).await.unwrap();
    let resp1 = String::from_utf8_lossy(&buf[..n]);
    assert!(resp1.starts_with("HTTP/1.1 200"), "resp1: {resp1:?}");
    assert!(resp1.contains("peer=127.0.0.1"), "resp1: {resp1:?}");

    stream
        .write_all(
            b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        )
        .await
        .unwrap();
    let mut resp2_bytes = Vec::new();
    stream.read_to_end(&mut resp2_bytes).await.unwrap();
    let resp2 = String::from_utf8_lossy(&resp2_bytes);
    assert!(resp2.starts_with("HTTP/1.1 201"), "resp2: {resp2:?}");
    assert!(resp2.ends_with("hello"), "resp2: {resp2:?}");

    // Trigger graceful shutdown and verify clean exit
    let _ = tx.send(());
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .expect("server must drain promptly")
        .unwrap();

    // Smoke-check serve() signature compiles
    let _ = serve;
}

#[tokio::test]
async fn router_merge_preserves_independent_layers_and_fallback() {
    let protected = Router::new()
        .route("/secret", get(|| async { "top-secret" }))
        .layer(middleware::map_response(|mut r: Response| async move {
            r.headers_mut()
                .insert("x-scope", http::HeaderValue::from_static("protected"));
            r
        }));

    let public = Router::new()
        .route("/public", get(|| async { "open" }))
        .route("/remove", delete(|| async { StatusCode::NO_CONTENT }));

    let merged = protected.merge(public);

    let r1 = merged
        .call(make_req(Method::GET, "/secret", Body::empty()))
        .await;
    assert_eq!(r1.headers().get("x-scope").unwrap(), "protected");

    let r2 = merged
        .call(make_req(Method::GET, "/public", Body::empty()))
        .await;
    assert!(r2.headers().get("x-scope").is_none());
    assert_eq!(read_body_string(r2).await, "open");

    let r3 = merged
        .call(make_req(Method::DELETE, "/remove", Body::empty()))
        .await;
    assert_eq!(r3.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn router_specificity_catchall_disjoint_merge_head_cl_and_empty_json() {
    #[derive(Deserialize)]
    struct Payload {
        #[allow(dead_code)]
        n: u32,
    }

    // Register catch-all BEFORE more-specific dynamic route; specificity must win!
    let app = Router::new()
        .route(
            "/files/{*rest}",
            get(|Path(rest): Path<String>| async move { format!("catch:{rest}") }),
        )
        .route(
            "/files/{name}/meta",
            get(|Path(name): Path<String>| async move { format!("meta:{name}") }),
        )
        // Disjoint method merge on the exact same path
        .route("/items", get(|| async { "list-body" }))
        .route("/items", post(|| async { "created" }))
        .route(
            "/opt-json",
            put(|body: Option<Json<Payload>>| async move {
                if body.is_some() { "some" } else { "none" }
            }),
        );

    // More-specific `/files/{name}/meta` beats `/files/{*rest}`
    let r = app
        .call(make_req(Method::GET, "/files/app/meta", Body::empty()))
        .await;
    assert_eq!(read_body_string(r).await, "meta:app");

    // Multi-segment catch-all works and rejects traversal `..`
    let r = app
        .call(make_req(Method::GET, "/files/a/b/c.js", Body::empty()))
        .await;
    assert_eq!(read_body_string(r).await, "catch:a/b/c.js");

    let r = app
        .call(make_req(Method::GET, "/files/a/../secret", Body::empty()))
        .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // Disjoint method merge + HEAD preserves Content-Length while stripping body
    let r_get = app
        .call(make_req(Method::GET, "/items", Body::empty()))
        .await;
    assert_eq!(read_body_string(r_get).await, "list-body");

    let r_post = app
        .call(make_req(Method::POST, "/items", Body::empty()))
        .await;
    assert_eq!(read_body_string(r_post).await, "created");

    let r_head = app
        .call(make_req(Method::HEAD, "/items", Body::empty()))
        .await;
    assert_eq!(r_head.status(), StatusCode::OK);
    assert_eq!(r_head.headers().get(header::CONTENT_LENGTH).unwrap(), "9");
    assert!(read_body_string(r_head).await.is_empty());

    // Option<Json<T>> with Content-Type: application/json and empty body -> 400 (NOT silent None!)
    let mut empty_json = make_req(Method::PUT, "/opt-json", Body::empty());
    empty_json.headers_mut().insert(
        header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    assert_eq!(app.call(empty_json).await.status(), StatusCode::BAD_REQUEST);
}
