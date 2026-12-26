//! Adversarial security & RFC 9112 conformance test suite for HTTP/1.1
//! parsing, framing, chunked decoding, and inline upstream client.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, header};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use wafi_http::h1::client::{ClientConfig, Origin, UpgradeOutcome, send, upgrade};
use wafi_http::h1::parse::{
    BodyFraming, ChunkDecoder, ChunkStep, Limits, ParseError, ParseStatus, Version,
    parse_request_head, parse_response_head,
};
use wafi_http::headers::ParsedHeaders;

fn parse_req(raw: &[u8]) -> Result<ParseStatus<wafi_http::h1::parse::RequestHead>, ParseError> {
    let mut h = ParsedHeaders::default();
    parse_request_head(raw, &mut h, Limits::default())
}

fn parse_resp(
    raw: &[u8],
    is_head: bool,
) -> Result<ParseStatus<wafi_http::h1::parse::ResponseHead>, ParseError> {
    let mut h = ParsedHeaders::default();
    parse_response_head(raw, is_head, &mut h, Limits::default())
}

// ---------------------------------------------------------------------------
// 1. HTTP/1.1 Request Smuggling & Header Injection Defenses
// ---------------------------------------------------------------------------

#[test]
fn rejects_cl_te_and_te_cl_smuggling() {
    let cl_te = b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(parse_req(cl_te), Err(ParseError::ConflictingFraming));

    let te_cl = b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n";
    assert_eq!(parse_req(te_cl), Err(ParseError::ConflictingFraming));

    // Even when CL is 0, CL + TE is strictly forbidden.
    let cl0_te = b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert_eq!(parse_req(cl0_te), Err(ParseError::ConflictingFraming));
}

#[test]
fn rejects_obfuscated_and_duplicate_transfer_encoding() {
    let attacks: &[&[u8]] = &[
        b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: xchunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked, identity\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: identity, chunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: \r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
        // Whitespace before colon (classic TE.TE obfuscation!)
        b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding : chunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding\t: chunked\r\n\r\n",
        // Obs-fold on Transfer-Encoding
        b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding:\r\n chunked\r\n\r\n",
        // Vertical tab / NUL / CR inside value
        b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: \x0bchunked\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\x00\r\n\r\n",
    ];
    for raw in attacks {
        assert!(
            parse_req(raw).is_err(),
            "MUST reject TE attack: {:?}",
            String::from_utf8_lossy(raw)
        );
    }
}

#[test]
fn rejects_conflicting_or_malformed_content_length() {
    let attacks: &[&[u8]] = &[
        b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5, 10\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: +5\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: -5\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5 5\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: \r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5,\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 99999999999999999999999999\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0x10\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length : 5\r\n\r\n",
    ];
    for raw in attacks {
        assert!(
            parse_req(raw).is_err(),
            "MUST reject CL attack: {:?}",
            String::from_utf8_lossy(raw)
        );
    }

    // Identical repeated CL is allowed per RFC 9112 §6.3 item 5.
    let dup_same =
        b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 42\r\nContent-Length: 42\r\n\r\n";
    let head = match parse_req(dup_same).unwrap() {
        ParseStatus::Complete(h) => h,
        _ => panic!("expected complete"),
    };
    assert_eq!(head.framing, BodyFraming::Fixed(42));
}

#[test]
fn rejects_bare_lf_obs_fold_and_control_bytes() {
    let attacks: &[&[u8]] = &[
        b"GET / HTTP/1.1\nHost: a.test\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.test\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.test\r\n\n",
        b"GET / HTTP/1.1\r\nHost: a.test\r\nX-A: foo\r\n bar\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.test\r\nX-A: foo\r\n\tbar\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.test\r\nX-A: foo\x00bar\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.test\r\nX-A: foo\x7fbar\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.test\r\nX-A: foo\rbar\r\n\r\n",
        b"GET /bad path HTTP/1.1\r\nHost: a.test\r\n\r\n",
        b"GET /\x00 HTTP/1.1\r\nHost: a.test\r\n\r\n",
        b"GET / HTTP/1.1\r\n: empty-name\r\nHost: a.test\r\n\r\n",
        b"GET / HTTP/1.1\r\nBad Name: val\r\nHost: a.test\r\n\r\n",
        b"\r\nGET / HTTP/1.1\r\nHost: a.test\r\n\r\n",
    ];
    for raw in attacks {
        assert!(
            parse_req(raw).is_err(),
            "MUST reject malformed request: {:?}",
            String::from_utf8_lossy(raw)
        );
    }
}

#[test]
fn enforces_host_version_and_bounds() {
    // Missing Host in HTTP/1.1
    assert_eq!(
        parse_req(b"GET / HTTP/1.1\r\n\r\n"),
        Err(ParseError::InvalidHost)
    );
    // Duplicate Host in HTTP/1.1
    assert_eq!(
        parse_req(b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n"),
        Err(ParseError::InvalidHost)
    );
    // Host injection with @ or /
    assert_eq!(
        parse_req(b"GET / HTTP/1.1\r\nHost: evil.test@a.test\r\n\r\n"),
        Err(ParseError::InvalidHost)
    );
    assert_eq!(
        parse_req(b"GET / HTTP/1.1\r\nHost: a.test/evil\r\n\r\n"),
        Err(ParseError::InvalidHost)
    );
    // HTTP/1.0 without Host is allowed and defaults to close
    let h10 = match parse_req(b"GET / HTTP/1.0\r\n\r\n").unwrap() {
        ParseStatus::Complete(h) => h,
        _ => panic!("expected complete"),
    };
    assert_eq!(h10.version, Version::Http10);
    assert!(!h10.keep_alive);
    // Unsupported HTTP version -> 505
    assert_eq!(
        parse_req(b"GET / HTTP/2.0\r\nHost: a.test\r\n\r\n"),
        Err(ParseError::UnsupportedVersion)
    );
    assert_eq!(ParseError::UnsupportedVersion.status_code(), 505);
    // Unknown Expect -> 417
    assert_eq!(
        parse_req(b"POST / HTTP/1.1\r\nHost: a.test\r\nExpect: something-else\r\n\r\n"),
        Err(ParseError::ExpectationFailed)
    );
    // Header size cap -> 431
    let mut headers = ParsedHeaders::default();
    let res = parse_request_head(
        b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Big: 0123456789abcdef0123456789abcdef\r\n\r\n",
        &mut headers,
        Limits {
            max_header_bytes: 40,
            max_headers: 10,
        },
    );
    assert_eq!(res, Err(ParseError::HeadersTooLarge));
    // Header count cap -> 431
    let res = parse_request_head(
        b"GET / HTTP/1.1\r\nHost: a.test\r\nA: 1\r\nB: 2\r\n\r\n",
        &mut headers,
        Limits {
            max_header_bytes: 1024,
            max_headers: 2,
        },
    );
    assert_eq!(res, Err(ParseError::HeadersTooLarge));
}

// ---------------------------------------------------------------------------
// 2. Response Desync & Chunked Decoder Security
// ---------------------------------------------------------------------------

#[test]
fn response_head_prevents_desync_on_head_204_304_and_cl_te() {
    // HEAD response with Content-Length MUST have Empty wire framing!
    let head = match parse_resp(b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n", true).unwrap() {
        ParseStatus::Complete(h) => h,
        _ => panic!("expected complete"),
    };
    assert_eq!(head.framing, BodyFraming::Empty);
    assert!(head.keep_alive);

    // 204 & 304 MUST have Empty wire framing even if CL/TE headers are present.
    for code in ["204 No Content", "304 Not Modified"] {
        let raw = format!("HTTP/1.1 {code}\r\nContent-Length: 50\r\n\r\n");
        let h = match parse_resp(raw.as_bytes(), false).unwrap() {
            ParseStatus::Complete(h) => h,
            _ => panic!("expected complete"),
        };
        assert_eq!(h.framing, BodyFraming::Empty);
    }

    // Upstream response with BOTH CL and TE MUST be rejected!
    assert_eq!(
        parse_resp(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
            false
        ),
        Err(ParseError::ConflictingFraming)
    );
    // Upstream response with chunked not final MUST be rejected!
    assert_eq!(
        parse_resp(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            false
        ),
        Err(ParseError::InvalidTransferEncoding)
    );
}

#[test]
fn chunked_decoder_handles_valid_streams_and_rejects_smuggling() {
    // Valid multi-chunk stream with chunk-ext and safe trailer, fed 1 byte at a time!
    let wire = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Checksum: ok\r\n\r\nNEXT";
    let mut dec = ChunkDecoder::new();
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let mut done = false;
    for &byte in wire {
        buf.push(byte);
        loop {
            match dec.decode(&buf).unwrap() {
                ChunkStep::NeedMore => break,
                ChunkStep::Data {
                    start,
                    end,
                    consumed,
                } => {
                    out.extend_from_slice(&buf[start..end]);
                    buf.drain(..consumed);
                }
                ChunkStep::Done { consumed } => {
                    buf.drain(..consumed);
                    done = true;
                    break;
                }
            }
        }
        if done {
            break;
        }
    }
    assert!(done);
    assert_eq!(out, b"hello world");
    // Unconsumed bytes after terminating CRLF must remain intact for the next request.
    assert_eq!(buf, b"");

    // Smuggling / malformed chunk attacks
    let bad_chunks: &[&[u8]] = &[
        b" 5\r\nhello\r\n0\r\n\r\n",                // leading space
        b"+5\r\nhello\r\n0\r\n\r\n",                // leading sign
        b"-5\r\nhello\r\n0\r\n\r\n",                // negative sign
        b"0x5\r\nhello\r\n0\r\n\r\n",               // 0x prefix
        b"5 \r\nhello\r\n0\r\n\r\n",                // trailing space without ';'
        b"5\nhello\r\n0\r\n\r\n",                   // bare LF after size
        b"5\r\nhello\n0\r\n\r\n",                   // bare LF after data
        b"5\r\nhelloXX0\r\n\r\n",                   // missing CRLF after data
        b"10000000000000000\r\n",                   // >16 hex digits / u64 overflow
        b"0\r\nTransfer-Encoding: chunked\r\n\r\n", // forbidden framing trailer
        b"0\r\nContent-Length: 5\r\n\r\n",          // forbidden CL trailer
        b"0\r\nHost: evil.test\r\n\r\n",            // forbidden Host trailer
        b"0\r\nAuthorization: Bearer x\r\n\r\n",    // forbidden auth trailer
        b"0\r\nX-Fold: a\r\n b\r\n\r\n",            // obs-fold in trailer
    ];
    for raw in bad_chunks {
        let mut dec = ChunkDecoder::new();
        let mut slice = &raw[..];
        let mut failed = false;
        loop {
            match dec.decode(slice) {
                Err(_) => {
                    failed = true;
                    break;
                }
                Ok(ChunkStep::NeedMore) | Ok(ChunkStep::Done { .. }) => break,
                Ok(ChunkStep::Data { consumed, .. }) => slice = &slice[consumed..],
            }
        }
        assert!(
            failed,
            "MUST reject malicious chunk stream: {:?}",
            String::from_utf8_lossy(raw)
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Inline Upstream Client Pool, Streaming, Stale-Conn Retry, & WebSocket Upgrade
// ---------------------------------------------------------------------------

fn test_client() -> ClientConfig {
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    ClientConfig::new(tls, Duration::from_secs(2))
}

#[tokio::test]
async fn inline_client_reuses_connections_handles_chunked_head_and_early_drop() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("HEAD ") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12345\r\n\r\n")
                            .await;
                    } else if req.starts_with("GET /chunked ") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
                            .await;
                    } else if req.starts_with("GET /slow ") {
                        // Send headers + first chunk, wait for client before finishing.
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\nhello")
                            .await;
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        let _ = sock.write_all(&vec![b'x'; 99995]).await;
                    } else if req.starts_with("GET /close ") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbye")
                            .await;
                        return;
                    } else if req.starts_with("GET /100 ") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                            .await;
                    }
                }
            });
        }
    });

    let origin = Origin::parse(&format!("http://{addr}")).unwrap();
    let client = test_client();

    // 1. Reuse one connection across 5 normal GETs + HEAD + chunked + 100 Continue!
    for path in ["/", "/", "/100", "/chunked"] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(path)
            .header(header::HOST, "a.test")
            .body(http_body_util::Empty::<Bytes>::new())
            .unwrap();
        let resp = send(&client, &origin, req).await.unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        match path {
            "/100" => assert_eq!(&body[..], b"ok"),
            "/chunked" => assert_eq!(&body[..], b"hello world"),
            _ => assert_eq!(&body[..], b"hello"),
        }
    }
    let head_req = Request::builder()
        .method(Method::HEAD)
        .uri("/")
        .header(header::HOST, "a.test")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let head_resp = send(&client, &origin, head_req).await.unwrap();
    assert_eq!(head_resp.status(), 200);
    assert!(
        head_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    // 2. Dropping an unread streaming body MUST close the connection (never poison pool!).
    let slow_req = Request::builder()
        .method(Method::GET)
        .uri("/slow")
        .header(header::HOST, "a.test")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let slow_resp = send(&client, &origin, slow_req).await.unwrap();
    drop(slow_resp);

    // Next request must dial a fresh connection (accepted == 2).
    let req2 = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header(header::HOST, "a.test")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let body2 = send(&client, &origin, req2)
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&body2[..], b"hello");
    assert_eq!(accepted.load(Ordering::SeqCst), 2);

    // 3. `Connection: close` is not returned to the pool (next request dials conn #3).
    let close_req = Request::builder()
        .method(Method::GET)
        .uri("/close")
        .header(header::HOST, "a.test")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let bye = send(&client, &origin, close_req)
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&bye[..], b"bye");
    let req3 = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header(header::HOST, "a.test")
        .body(http_body_util::Empty::<Bytes>::new())
        .unwrap();
    let _ = send(&client, &origin, req3)
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn inline_client_upgrade_preserves_pipelined_frames_after_101() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await.unwrap();
        // Send 101 headers AND an immediate WebSocket frame in the SAME TCP write!
        sock.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nFRAME1",
        )
        .await
        .unwrap();
        let mut echo = [0u8; 6];
        sock.read_exact(&mut echo).await.unwrap();
        sock.write_all(&echo).await.unwrap();
    });

    let origin = Origin::parse(&format!("http://{addr}")).unwrap();
    let client = test_client();
    let mut headers = http::HeaderMap::new();
    headers.insert(header::UPGRADE, "websocket".parse().unwrap());
    headers.insert(header::CONNECTION, "Upgrade".parse().unwrap());

    match upgrade(&client, &origin, "/ws", &headers).await.unwrap() {
        UpgradeOutcome::Upgraded { mut stream, .. } => {
            let mut got = [0u8; 6];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"FRAME1");
            stream.write_all(b"CLIENT").await.unwrap();
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"CLIENT");
        }
        UpgradeOutcome::Rejected(_) => panic!("expected 101 upgrade"),
    }
}

// ===========================================================================
// 4. Direct HTTP/1.1 Server (`wafi_http::h1::server`) security & RFC 9112 tests
// ===========================================================================

async fn spawn_test_server<F, Fut>(
    cfg: wafi_http::h1::server::ServerConfig,
    drain: tokio::sync::watch::Receiver<bool>,
    handler: F,
) -> std::net::SocketAddr
where
    F: Fn(http::Request<wafi_http::h1::server::ServerBody>) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = http::Response<http_body_util::Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let _ = tcp.set_nodelay(true);
            let drain = drain.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                let _ = wafi_http::h1::server::serve(
                    tcp,
                    wafi_http::buf::ConnBuf::new(),
                    cfg,
                    drain,
                    wafi_http::h1::server::NoopHooks,
                    handler,
                )
                .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn server_rejects_smuggling_and_closes_socket_immediately() {
    use http_body_util::Full;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = hits.clone();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let addr = spawn_test_server(
        wafi_http::h1::server::ServerConfig {
            limits: Limits {
                max_header_bytes: 512,
                max_headers: 16,
            },
            ..Default::default()
        },
        rx,
        move |_req| {
            let h = hits_clone.clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                http::Response::new(Full::new(Bytes::from_static(b"ok")))
            }
        },
    )
    .await;

    let cases: &[(&[u8], &str)] = &[
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: a\r\n\r\n",
            "HTTP/1.1 400",
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
            "HTTP/1.1 400",
        ),
        (b"GET / HTTP/1.1\nHost: a\n\n", "HTTP/1.1 400"),
        (b"GET / HTTP/2.0\r\nHost: a\r\n\r\n", "HTTP/1.1 505"),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nExpect: unknown\r\n\r\n",
            "HTTP/1.1 417",
        ),
    ];

    for (payload, expected_status) in cases {
        let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        sock.write_all(payload).await.unwrap();
        let mut out = Vec::new();
        sock.read_to_end(&mut out).await.unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(
            text.starts_with(expected_status),
            "expected {expected_status}, got: {text:?}"
        );
        assert!(
            text.to_ascii_lowercase().contains("connection: close"),
            "error response must send Connection: close: {text:?}"
        );
    }

    // Oversized header -> 431
    let mut big = b"GET / HTTP/1.1\r\nHost: a\r\nX-Pad: ".to_vec();
    big.extend(std::iter::repeat_n(b'a', 600));
    big.extend_from_slice(b"\r\n\r\n");
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(&big).await.unwrap();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 431"));

    // None of the smuggling/malformed probes ever reached the handler!
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn server_slowloris_header_timeout_returns_408_and_closes() {
    use http_body_util::Full;
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let addr = spawn_test_server(
        wafi_http::h1::server::ServerConfig {
            header_read_timeout: Duration::from_millis(150),
            ..Default::default()
        },
        rx,
        |_req| async { http::Response::new(Full::new(Bytes::from_static(b"ok"))) },
    )
    .await;

    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(b"GET /slow HTTP/1.1\r\nHost: a\r\n")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 408"));
}

#[tokio::test]
async fn server_early_rejection_of_unread_body_forces_connection_close() {
    use http_body_util::Full;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = hits.clone();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let addr = spawn_test_server(Default::default(), rx, move |_req| {
        let h = hits_clone.clone();
        async move {
            h.fetch_add(1, Ordering::SeqCst);
            http::Response::builder()
                .status(403)
                .body(Full::new(Bytes::from_static(b"denied")))
                .unwrap()
        }
    })
    .await;

    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(b"POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\n0123456789")
        .await
        .unwrap();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(text.to_ascii_lowercase().contains("connection: close"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn server_expect_100_continue_on_demand_and_early_rejection() {
    use http_body_util::Full;
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let addr = spawn_test_server(Default::default(), rx, |req| async move {
        if req.uri().path() == "/deny" {
            return http::Response::builder()
                .status(403)
                .body(Full::new(Bytes::from_static(b"no")))
                .unwrap();
        }
        let body = req.into_body().collect().await.unwrap().to_bytes();
        http::Response::new(Full::new(body))
    })
    .await;

    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        b"POST /echo HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
    )
    .await
    .unwrap();
    let mut interim = [0u8; 64];
    let n = sock.read(&mut interim).await.unwrap();
    assert_eq!(&interim[..n], b"HTTP/1.1 100 Continue\r\n\r\n");
    sock.write_all(b"hello").await.unwrap();
    let mut resp = [0u8; 256];
    let n = sock.read(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp[..n]);
    assert!(text.starts_with("HTTP/1.1 200 OK"));
    assert!(text.ends_with("\r\n\r\nhello"));

    let mut sock2 = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock2
        .write_all(
            b"POST /deny HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 500\r\n\r\n",
        )
        .await
        .unwrap();
    let mut out = Vec::new();
    sock2.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains("100 Continue"));
    assert!(text.starts_with("HTTP/1.1 403 Forbidden"));
}

#[tokio::test]
async fn server_handles_pipelining_chunked_head_204_http10_and_drain() {
    use http_body_util::Full;
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let addr = spawn_test_server(Default::default(), drain_rx, |req| async move {
        let path = req.uri().path().to_string();
        let method = req.method().clone();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        if path == "/204" {
            return http::Response::builder()
                .status(204)
                .header("content-length", "99")
                .body(Full::new(Bytes::from_static(b"must-not-send")))
                .unwrap();
        }
        if method == http::Method::HEAD {
            return http::Response::builder()
                .status(200)
                .header("content-length", "5")
                .body(Full::new(Bytes::from_static(b"hello")))
                .unwrap();
        }
        if path == "/echo" {
            return http::Response::new(Full::new(body));
        }
        http::Response::new(Full::new(Bytes::from(format!("path={path}"))))
    })
    .await;

    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        concat!(
            "HEAD /h HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET /204 HTTP/1.1\r\nHost: a\r\n\r\n",
            "GET /final HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("HTTP/1.1 200 OK"), "{text}");
    assert!(text.contains("HTTP/1.1 204 No Content"), "{text}");
    assert!(!text.contains("must-not-send"), "{text}");
    assert!(text.contains("path=/final"), "{text}");
    assert!(!text.contains("hello"), "{text}");

    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req_bytes = b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    for &b in req_bytes {
        sock.write_all(&[b]).await.unwrap();
    }
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    assert!(String::from_utf8_lossy(&out).ends_with("\r\n\r\nhello world"));

    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(b"GET /v10 HTTP/1.0\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 200 OK"));
    assert!(text.contains("connection: close"));
    assert!(text.ends_with("path=/v10"));

    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _ = drain_tx.send(true);
    sock.write_all(b"GET /draining HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("connection: close"));
    assert!(text.ends_with("path=/draining"));
}

#[tokio::test]
async fn server_upgrade_101_preserves_pipelined_client_frames() {
    use http_body_util::Full;
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let addr = spawn_test_server(Default::default(), rx, |mut req| async move {
        let on_upgrade = req
            .extensions_mut()
            .remove::<wafi_http::h1::server::OnUpgrade>()
            .expect("OnUpgrade extension must be present when Upgrade header sent");
        tokio::spawn(async move {
            let mut io = on_upgrade.upgraded().await.unwrap();
            let mut buf = [0u8; 8];
            io.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"HELLO-WS");
            io.write_all(b"WORLD-WS").await.unwrap();
            let _ = io.shutdown().await;
        });
        http::Response::builder()
            .status(101)
            .header("upgrade", "websocket")
            .header("connection", "upgrade")
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;

    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nHELLO-WS",
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
    assert!(text.ends_with("\r\n\r\nWORLD-WS"), "got: {text:?}");
}

#[test]
fn http10_transfer_encoding_and_response_non_chunked_te_are_rejected() {
    // Alert 8: HTTP/1.0 does not define Transfer-Encoding (RFC 9112 §6.1).
    let mut headers = ParsedHeaders::default();
    let res = parse_request_head(
        b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
        &mut headers,
        Limits::default(),
    );
    assert_eq!(res, Err(ParseError::InvalidTransferEncoding));

    // Alert 8: Response Transfer-Encoding with unhandled codings before chunked
    // (e.g. `gzip, chunked`) must be rejected.
    assert_eq!(
        parse_resp(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
            false
        ),
        Err(ParseError::InvalidTransferEncoding)
    );
}

#[tokio::test]
async fn server_rejects_upgrade_without_connection_token_or_with_body() {
    use http_body_util::Full;
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let addr = spawn_test_server(Default::default(), rx, |mut req| async move {
        let has_upgrade = req
            .extensions_mut()
            .remove::<wafi_http::h1::server::OnUpgrade>()
            .is_some();
        if req.uri().path() == "/force101" {
            // Even if a buggy handler emits 101 when preconditions weren't met,
            // server must NOT hand off raw socket bytes.
            return http::Response::builder()
                .status(101)
                .header("upgrade", "websocket")
                .header("connection", "upgrade")
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        http::Response::new(Full::new(Bytes::from(format!("upgrade={has_upgrade}"))))
    })
    .await;

    // Missing Connection: upgrade -> no OnUpgrade, and forced 101 turns into 502.
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        b"GET /check HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    assert!(String::from_utf8_lossy(&out).ends_with("\r\n\r\nupgrade=false"));

    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        b"GET /force101 HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    assert!(
        String::from_utf8_lossy(&out).starts_with("HTTP/1.1 502 "),
        "got: {:?}",
        String::from_utf8_lossy(&out)
    );

    // Non-empty body on upgrade -> no OnUpgrade attached.
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        b"GET /check HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 4\r\n\r\nBODY",
    )
    .await
    .unwrap();
    let mut buf = [0u8; 256];
    let n = sock.read(&mut buf).await.unwrap();
    assert!(
        String::from_utf8_lossy(&buf[..n]).ends_with("\r\n\r\nupgrade=false"),
        "got: {:?}",
        String::from_utf8_lossy(&buf[..n])
    );
}

#[tokio::test]
async fn server_closes_silent_zero_byte_connection_on_idle_timeout() {
    use http_body_util::Full;
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let cfg = wafi_http::h1::server::ServerConfig {
        idle_timeout: Some(Duration::from_millis(80)),
        ..Default::default()
    };
    let addr = spawn_test_server(cfg, rx, |_req| async move {
        http::Response::new(Full::new(Bytes::from_static(b"ok")))
    })
    .await;

    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf))
        .await
        .expect("silent 0-byte connection must be closed by idle_timeout")
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn to_bytes_caps_preallocation_for_inflated_size_hint() {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct LyingBody(u8);
    impl http_body::Body for LyingBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            let step = self.0;
            self.0 += 1;
            match step {
                0 => Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from_static(b"a"))))),
                1 => Poll::Ready(Some(Ok(http_body::Frame::data(Bytes::from_static(b"b"))))),
                _ => Poll::Ready(None),
            }
        }
        fn size_hint(&self) -> http_body::SizeHint {
            // Untrusted enormous exact Content-Length hint that would OOM if
            // passed straight to BytesMut::with_capacity.
            http_body::SizeHint::with_exact((usize::MAX / 2) as u64)
        }
    }

    let body = wafi_http::Body::new(LyingBody(0));
    let out = wafi_http::body::to_bytes(body, usize::MAX / 2)
        .await
        .expect("capped pre-allocation must not OOM");
    assert_eq!(out, Bytes::from_static(b"ab"));
}

#[tokio::test]
async fn h1_client_does_not_replay_non_idempotent_post_on_stale_keepalive() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let conns_srv = conns.clone();

    tokio::spawn(async move {
        // Conn 1: serve 1 GET keep-alive, then read the next request (POST) and
        // drop the socket immediately without responding (simulating upstream
        // closing after receiving a non-idempotent POST).
        let (mut s1, _) = listener.accept().await.unwrap();
        conns_srv.fetch_add(1, Ordering::SeqCst);
        let mut buf = [0u8; 512];
        let _ = s1.read(&mut buf).await;
        let _ = s1
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
            .await;
        let _ = s1.read(&mut buf).await;
        drop(s1);

        // Conn 2 (only reached if client illegally redials POST or retries GET).
        if let Ok((mut s2, _)) = listener.accept().await {
            conns_srv.fetch_add(1, Ordering::SeqCst);
            let _ = s2.read(&mut buf).await;
            let _ = s2
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nretry",
                )
                .await;
        }
    });

    let client = wafi_http::h1::client::ClientConfig::default_platform(Duration::from_secs(5))
        .expect("default platform TLS config");
    let origin = wafi_http::h1::client::Origin::parse(&format!("http://{addr}")).unwrap();

    // Prime pooled keep-alive connection with GET.
    let req1 = http::Request::builder()
        .method(http::Method::GET)
        .uri("/prime")
        .body(wafi_http::Body::empty())
        .unwrap();
    let r1 = wafi_http::h1::client::send(&client, &origin, req1)
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    drop(r1);

    // Non-idempotent POST on the stale keep-alive socket MUST NOT auto-replay!
    let req2 = http::Request::builder()
        .method(http::Method::POST)
        .uri("/charge")
        .body(wafi_http::Body::from(Bytes::from_static(b"amount=100")))
        .unwrap();
    assert!(
        wafi_http::h1::client::send(&client, &origin, req2)
            .await
            .is_err(),
        "non-idempotent POST must not silently replay on stale keep-alive EOF"
    );
    assert_eq!(
        conns.load(Ordering::SeqCst),
        1,
        "client must not have dialed a second connection to replay POST"
    );
}

#[tokio::test]
async fn server_rejects_mismatched_absolute_form_and_authority_form_targets() {
    use http_body_util::Full;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = hits.clone();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let addr = spawn_test_server(Default::default(), rx, move |_req| {
        let h = hits_srv.clone();
        async move {
            h.fetch_add(1, Ordering::SeqCst);
            http::Response::new(Full::new(Bytes::from_static(b"ok")))
        }
    })
    .await;

    // 1. Absolute-form authority conflicts with Host header -> 400 (prevents cache poisoning / vhost bypass)
    let mut s1 = tokio::net::TcpStream::connect(addr).await.unwrap();
    s1.write_all(b"GET http://public.example.com/page HTTP/1.1\r\nHost: admin.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut out1 = Vec::new();
    s1.read_to_end(&mut out1).await.unwrap();
    assert!(
        String::from_utf8_lossy(&out1).starts_with("HTTP/1.1 400"),
        "expected 400 for mismatched Host vs absolute-form, got: {:?}",
        String::from_utf8_lossy(&out1)
    );

    // 2. Non-CONNECT authority-form -> 400
    let mut s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
    s2.write_all(b"GET public.example.com HTTP/1.1\r\nHost: public.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut out2 = Vec::new();
    s2.read_to_end(&mut out2).await.unwrap();
    assert!(
        String::from_utf8_lossy(&out2).starts_with("HTTP/1.1 400"),
        "expected 400 for non-CONNECT authority-form, got: {:?}",
        String::from_utf8_lossy(&out2)
    );

    // 3. Matching absolute-form target + Host -> 200 OK
    let mut s3 = tokio::net::TcpStream::connect(addr).await.unwrap();
    s3.write_all(
        b"GET http://public.example.com/page HTTP/1.1\r\nHost: PUBLIC.EXAMPLE.COM\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut out3 = Vec::new();
    s3.read_to_end(&mut out3).await.unwrap();
    assert!(
        String::from_utf8_lossy(&out3).starts_with("HTTP/1.1 200"),
        "expected 200 for matching absolute-form, got: {:?}",
        String::from_utf8_lossy(&out3)
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn upgrade_101_forbids_framing_headers_in_parser_and_server() {
    use http_body_util::Full;

    // Parser rejects 101 Switching Protocols carrying Content-Length or Transfer-Encoding
    assert_eq!(
        parse_resp(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nContent-Length: 5\r\n\r\n",
            false
        ),
        Err(ParseError::ConflictingFraming)
    );
    assert_eq!(
        parse_resp(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\nTransfer-Encoding: chunked\r\n\r\n",
            false
        ),
        Err(ParseError::ConflictingFraming)
    );

    // Server strips Content-Length and Transfer-Encoding from outgoing 101 responses
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let addr = spawn_test_server(Default::default(), rx, |mut req| async move {
        let on_upgrade = req
            .extensions_mut()
            .remove::<wafi_http::h1::server::OnUpgrade>()
            .unwrap();
        tokio::spawn(async move {
            let mut io = on_upgrade.upgraded().await.unwrap();
            let _ = io.write_all(b"OK").await;
            let _ = io.shutdown().await;
        });
        http::Response::builder()
            .status(101)
            .header("upgrade", "websocket")
            .header("connection", "upgrade")
            .header("content-length", "42")
            .header("transfer-encoding", "chunked")
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;

    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(
        b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    sock.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).to_ascii_lowercase();
    assert!(text.starts_with("http/1.1 101 switching protocols\r\n"));
    assert!(
        !text.contains("content-length:"),
        "101 must strip Content-Length: {text:?}"
    );
    assert!(
        !text.contains("transfer-encoding:"),
        "101 must strip Transfer-Encoding: {text:?}"
    );
}

#[test]
fn request_host_rejects_non_numeric_and_invalid_ports() {
    for bad in [
        b"GET / HTTP/1.1\r\nHost: victim.com:evil.com\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: victim.com:abc\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: victim.com:99999\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: victim.com:0\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: victim.com:\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: :8080\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: [::1]:evil\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: [::1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a:b:c\r\n\r\n",
    ] {
        let mut headers = ParsedHeaders::default();
        assert_eq!(
            parse_request_head(bad, &mut headers, Limits::default()),
            Err(ParseError::InvalidHost),
            "bad Host header must be rejected: {:?}",
            String::from_utf8_lossy(bad)
        );
    }

    for good in [
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".as_slice(),
        b"GET / HTTP/1.1\r\nHost: example.com:8443\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: [::1]:443\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n",
    ] {
        let mut headers = ParsedHeaders::default();
        assert!(
            matches!(
                parse_request_head(good, &mut headers, Limits::default()),
                Ok(ParseStatus::Complete(_))
            ),
            "valid Host header must be accepted: {:?}",
            String::from_utf8_lossy(good)
        );
    }
}

#[tokio::test]
async fn pass6_slow_post_body_idle_timeout_and_initial_silent_header_timeout() {
    use http_body_util::Full;

    // 1. Slow-POST streaming body (Fixed & Chunked) must time out via body_read_idle_timeout.
    let (_tx, rx) = tokio::sync::watch::channel(false);
    let cfg = wafi_http::h1::server::ServerConfig {
        header_read_timeout: Duration::from_millis(120),
        idle_timeout: None,
        body_read_idle_timeout: Some(Duration::from_millis(100)),
        ..Default::default()
    };
    let addr = spawn_test_server(cfg, rx, |req| async move {
        match req.into_body().collect().await {
            Ok(_) => http::Response::new(Full::new(Bytes::from_static(b"ok"))),
            Err(_) => http::Response::builder()
                .status(408)
                .body(Full::new(Bytes::from_static(b"timeout")))
                .unwrap(),
        }
    })
    .await;

    // Fixed-length body that stalls after headers
    let mut s_fixed = tokio::net::TcpStream::connect(addr).await.unwrap();
    s_fixed
        .write_all(b"POST /slow HTTP/1.1\r\nHost: a\r\nContent-Length: 100000\r\n\r\npart")
        .await
        .unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), s_fixed.read_to_end(&mut out))
        .await
        .expect("Slow-POST fixed body must time out promptly")
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out).starts_with("HTTP/1.1 408"),
        "expected 408 on Slow-POST fixed body, got: {:?}",
        String::from_utf8_lossy(&out)
    );

    // Chunked body that stalls mid-stream
    let mut s_chunk = tokio::net::TcpStream::connect(addr).await.unwrap();
    s_chunk
        .write_all(
            b"POST /slow HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n",
        )
        .await
        .unwrap();
    let mut out2 = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), s_chunk.read_to_end(&mut out2))
        .await
        .expect("Slow-POST chunked body must time out promptly")
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out2).starts_with("HTTP/1.1 408"),
        "expected 408 on Slow-POST chunked body, got: {:?}",
        String::from_utf8_lossy(&out2)
    );

    // 2. Silent 0-byte initial connection with idle_timeout: None must still
    //    expire within header_read_timeout.
    let mut s_silent = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), s_silent.read(&mut buf))
        .await
        .expect("silent initial connection with idle_timeout=None must expire under header_read_timeout")
        .unwrap();
    assert_eq!(n, 0);
}
