#![no_main]

use std::sync::OnceLock;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::BodyExt;
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio::sync::watch;
use wafi_http::Body;
use wafi_http::buf::ConnBuf;
use wafi_http::h1::parse::{Limits, ParseStatus, parse_response_head};
use wafi_http::h1::server::{NoopHooks, ServerBody, ServerConfig, serve};
use wafi_http::headers::ParsedHeaders;

fn rt() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build fuzz tokio runtime")
    })
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 8192 {
        return;
    }

    let (part1, part2) = if data.len() > 8 {
        let mid = (data[0] as usize % (data.len() - 1)) + 1;
        (data[..mid].to_vec(), data[mid..].to_vec())
    } else {
        (data.to_vec(), Vec::new())
    };

    rt().block_on(async {
        let (mut client_io, server_io) = tokio::io::duplex(16 * 1024);
        let (_drain_tx, drain_rx) = watch::channel(false);
        let cfg = ServerConfig {
            limits: Limits {
                max_header_bytes: 4096,
                max_headers: 32,
            },
            header_read_timeout: Duration::from_millis(50),
            idle_timeout: Some(Duration::from_millis(50)),
            drain_grace: Duration::from_millis(50),
        };

        let server = tokio::spawn(async move {
            let _ = serve(
                server_io,
                ConnBuf::new(),
                cfg,
                drain_rx,
                NoopHooks,
                |req: Request<ServerBody>| async move {
                    let is_head = req.method() == http::Method::HEAD;
                    let is_upgrade = req.headers().contains_key(http::header::UPGRADE)
                        && req.uri().path() == "/ws";
                    // Drain up to 4096 bytes of request body.
                    let mut body_len = 0usize;
                    let mut body = req.into_body();
                    while let Some(frame) = body.frame().await {
                        match frame {
                            Ok(f) => {
                                if let Some(d) = f.data_ref() {
                                    body_len += d.len();
                                    if body_len > 4096 {
                                        break;
                                    }
                                }
                            }
                            Err(_) => {
                                return Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .body(Body::empty())
                                    .unwrap();
                            }
                        }
                    }
                    if is_upgrade {
                        return Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header("upgrade", "websocket")
                            .header("connection", "upgrade")
                            .body(Body::empty())
                            .unwrap();
                    }
                    let payload = if is_head {
                        Bytes::new()
                    } else {
                        Bytes::from(format!("ok:{body_len}"))
                    };
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("x-seen", body_len.to_string())
                        .body(Body::from(payload))
                        .unwrap()
                },
            )
            .await;
        });

        let client = tokio::spawn(async move {
            for part in [part1, part2] {
                if !part.is_empty() && client_io.write_all(&part).await.is_err() {
                    break;
                }
            }
            let _ = client_io.shutdown().await;
            let mut out = Vec::new();
            let mut buf = [0u8; 4096];
            while out.len() < 32 * 1024 {
                match client_io.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                }
            }
            out
        });

        let res = tokio::time::timeout(Duration::from_millis(400), async {
            let (_, out) = tokio::join!(server, client);
            out.unwrap_or_default()
        })
        .await;
        let out = res.expect("h1::server hung on fuzzed input");

        // Wire invariant: if the server wrote any bytes, the first response
        // head MUST parse cleanly with our own strict response parser.
        if !out.is_empty() {
            let mut headers = ParsedHeaders::with_capacity(32);
            match parse_response_head(&out, false, &mut headers, Limits::default()) {
                Ok(ParseStatus::Complete(head)) => {
                    assert!(
                        (100..=599).contains(&head.status),
                        "invalid emitted HTTP status: {}",
                        head.status
                    );
                }
                Ok(ParseStatus::Incomplete) => {
                    // Only possible if output was truncated at our 32 KiB cap.
                    assert!(out.len() >= 32 * 1024, "server emitted truncated response head");
                }
                Err(e) => {
                    panic!(
                        "server emitted invalid HTTP/1.1 response head: {e:?}; wire={:?}",
                        String::from_utf8_lossy(&out[..out.len().min(256)])
                    );
                }
            }
        }
    });
});
