#![no_main]

use std::sync::OnceLock;

use http::{Request, Response, StatusCode};
use libfuzzer_sys::fuzz_target;
use tokio::runtime::Runtime;
use wafi_http::Body;
use wafi_http::router::{Next, Path, Router, get, middleware};
use wafi_http::simd::{
    find_ctl_or_crlf, find_ctl_portable, find_json_escape, find_json_escape_portable,
    is_valid_h2_header_name, is_valid_h2_name_portable,
};
use wafi_http::sse::Event;

fn rt() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build fuzz tokio runtime")
    })
}

fn test_router() -> &'static Router<()> {
    static ROUTER: OnceLock<Router<()>> = OnceLock::new();
    ROUTER.get_or_init(|| {
        let protected = Router::new()
            .route(
                "/admin/bans/{id}",
                get(|Path(id): Path<String>| async move {
                    // Security invariant: decoded path param MUST NEVER contain
                    // path separators, NUL, or dot-segments.
                    assert!(!id.contains('/'), "path param leaked '/': {id:?}");
                    assert!(!id.contains('\\'), "path param leaked '\\\\': {id:?}");
                    assert!(!id.contains('\0'), "path param leaked NUL: {id:?}");
                    assert!(id != "." && id != "..", "path param leaked dot-segment: {id:?}");
                    (StatusCode::OK, id)
                }),
            )
            .layer(middleware::from_fn(|req: Request<Body>, next: Next| async move {
                if req.headers().get("x-auth").and_then(|v| v.to_str().ok()) != Some("ok") {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(Body::empty())
                        .unwrap();
                }
                next.run(req).await
            }));

        Router::new()
            .route(
                "/public/{a}",
                get(|Path(a): Path<String>| async move {
                    assert!(!a.contains('/') && !a.contains('\\') && !a.contains('\0'));
                    assert!(a != "." && a != "..");
                    StatusCode::OK
                }),
            )
            .route("/public/literal", get(|| async { StatusCode::ACCEPTED }))
            .merge(protected)
    })
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 8192 {
        return;
    }

    // 1. SIMD vs Portable Scalar Differential Checks across all alignments 0..16.
    let max_off = data.len().min(16);
    for off in 0..=max_off {
        let s = &data[off..];
        assert_eq!(
            find_ctl_or_crlf(s),
            find_ctl_portable(s),
            "SIMD find_ctl_or_crlf diverged from portable at offset {off}"
        );
        assert_eq!(
            is_valid_h2_header_name(s),
            is_valid_h2_name_portable(s),
            "SIMD is_valid_h2_header_name diverged from portable at offset {off}"
        );
        assert_eq!(
            find_json_escape(s),
            find_json_escape_portable(s),
            "SIMD find_json_escape diverged from portable at offset {off}"
        );
    }

    // 2. SSE framing injection invariants.
    let text = String::from_utf8_lossy(data);
    let parts: Vec<&str> = text.split('|').collect();
    let p0 = parts.first().copied().unwrap_or("");
    let p1 = parts.get(1).copied().unwrap_or("");
    let p2 = parts.get(2).copied().unwrap_or("");
    let p3 = parts.get(3).copied().unwrap_or("");
    let encoded = Event::default()
        .comment(p0)
        .event(p1)
        .id(p2)
        .data(p3)
        .encode();
    assert!(!encoded.contains(&b'\r'), "SSE leaked raw CR");
    assert!(encoded.ends_with(b"\n\n"), "SSE frame must end with double LF");
    let body_str = std::str::from_utf8(&encoded[..encoded.len() - 2]).expect("SSE UTF-8");
    for line in body_str.split('\n') {
        assert!(!line.is_empty(), "SSE injected blank line inside single event");
        if line.starts_with(": ")
            || line.starts_with("event: ")
            || line.starts_with("id: ")
            || line.starts_with("retry: ")
        {
            assert!(!line.contains('\0'), "SSE control/header field leaked raw NUL: {line:?}");
        } else {
            assert!(
                line.starts_with("data: "),
                "SSE line had unexpected field prefix: {line:?}"
            );
        }
    }

    // 3. Router matching, path-traversal, and auth-middleware oracle invariants.
    let router = test_router();
    let raw_seg: String = data
        .iter()
        .take(96)
        .filter(|&&b| (0x21..=0x7e).contains(&b))
        .map(|&b| b as char)
        .collect();
    if !raw_seg.is_empty() {
        let protected_uri = format!("/admin/bans/{raw_seg}");
        if let Ok(uri) = protected_uri.parse::<http::Uri>() {
            rt().block_on(async {
                // Without auth: matched protected route MUST return 401 (never 400 or 200).
                let req = Request::builder().uri(uri.clone()).body(Body::empty()).unwrap();
                let resp = router.call(req).await;
                if resp.status() != StatusCode::NOT_FOUND {
                    assert_eq!(
                        resp.status(),
                        StatusCode::UNAUTHORIZED,
                        "unauthenticated probe to {uri} returned {} instead of 401/404",
                        resp.status()
                    );
                }

                // With auth: valid params return 200 (after handler asserts no traversal),
                // malicious params return 400.
                let req = Request::builder()
                    .uri(uri)
                    .header("x-auth", "ok")
                    .body(Body::empty())
                    .unwrap();
                let resp = router.call(req).await;
                assert!(
                    matches!(
                        resp.status(),
                        StatusCode::OK | StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND
                    ),
                    "unexpected status {} for authenticated probe",
                    resp.status()
                );
            });
        }

        let pub_uri = format!("/public/{raw_seg}");
        if let Ok(uri) = pub_uri.parse::<http::Uri>() {
            rt().block_on(async {
                let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
                let _ = router.call(req).await;
            });
        }
    }
});
