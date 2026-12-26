//! wafi-http's outbound client against reqwest 0.13.5 (which it replaced
//! for WaFi's own calls, the LLM backend requests among them): one
//! request and its whole response per iteration, over a kept-alive
//! connection to a server on another thread, plain HTTP on loopback (TLS
//! is rustls on both sides, so it is left out).
//!
//! - GET with a 1 KB response;
//! - POST of a 2 KB JSON body with a 1 KB JSON response (a chat
//!   completion's shape);
//! - GET with a 64 KB chunked response read piece by piece (a stream).

#[macro_use]
mod harness;

use std::net::SocketAddr;

use harness::{Criterion, Throughput, black_box};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The response for a request target.
fn answer(target: &str) -> Vec<u8> {
    match target {
        "/1k" | "/chat" => {
            let body = format!("{{\"text\":\"{}\"}}", "x".repeat(1013));
            format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        }
        _ => {
            let mut out = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
            for _ in 0..64 {
                out.extend_from_slice(b"400\r\n");
                out.extend_from_slice(&[b'y'; 1024]);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
            out
        }
    }
}

/// A keep-alive server on its own thread.
fn server() -> SocketAddr {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            let answers: Vec<(&str, Vec<u8>)> =
                ["/1k", "/chat", "/stream"].map(|t| (t, answer(t))).into();
            let answers = std::sync::Arc::new(answers);
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.set_nodelay(true).unwrap();
                let answers = answers.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(8192);
                    let mut chunk = [0u8; 8192];
                    loop {
                        // A whole request: its head, then Content-Length bytes.
                        let (head_end, length) = loop {
                            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head = std::str::from_utf8(&buf[..end]).unwrap();
                                let length = head
                                    .lines()
                                    .find_map(|l| {
                                        let (n, v) = l.split_once(':')?;
                                        n.eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse::<usize>().unwrap())
                                    })
                                    .unwrap_or(0);
                                if buf.len() >= end + 4 + length {
                                    break (end, length);
                                }
                            }
                            match socket.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        };
                        let head = std::str::from_utf8(&buf[..head_end]).unwrap();
                        let target = head.split(' ').nth(1).unwrap_or("/");
                        let target = target
                            .rsplit_once("//")
                            .map_or(target, |(_, t)| &t[t.find('/').unwrap_or(t.len())..]);
                        let response = &answers.iter().find(|(t, _)| *t == target).unwrap().1;
                        if socket.write_all(response).await.is_err() {
                            return;
                        }
                        buf.drain(..head_end + 4 + length);
                    }
                });
            }
        });
    });
    rx.recv().unwrap()
}

fn client(c: &mut Criterion) {
    let addr = server();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let ours = wafi_http::client::Client::builder()
        .no_proxy()
        .build()
        .unwrap();
    let theirs = reqwest::Client::builder().no_proxy().build().unwrap();
    let payload = bytes::Bytes::from(format!(
        "{{\"model\":\"m\",\"messages\":[{{\"role\":\"user\",\"content\":\"{}\"}}]}}",
        "z".repeat(1990)
    ));
    let url = |path: &str| format!("http://{addr}{path}");
    let (get_1k, chat, stream) = (url("/1k"), url("/chat"), url("/stream"));

    let mut g = c.benchmark_group("http_client/GET 1 KB");
    g.throughput(Throughput::Bytes(1024));
    g.bench_function("ours", |b| {
        b.iter(|| {
            runtime.block_on(async {
                let r = ours.get(black_box(&get_1k)).send().await.unwrap();
                r.bytes().await.unwrap().len()
            })
        })
    });
    g.bench_function("reqwest", |b| {
        b.iter(|| {
            runtime.block_on(async {
                let r = theirs.get(black_box(&get_1k)).send().await.unwrap();
                r.bytes().await.unwrap().len()
            })
        })
    });
    g.finish();

    let mut g = c.benchmark_group("http_client/POST 2 KB JSON, 1 KB back");
    g.throughput(Throughput::Bytes(payload.len() as u64 + 1024));
    g.bench_function("ours", |b| {
        b.iter(|| {
            runtime.block_on(async {
                let r = ours
                    .post(black_box(&chat))
                    .header("content-type", "application/json")
                    .bearer_auth("key")
                    .body(payload.clone())
                    .send()
                    .await
                    .unwrap();
                r.bytes().await.unwrap().len()
            })
        })
    });
    g.bench_function("reqwest", |b| {
        b.iter(|| {
            runtime.block_on(async {
                let r = theirs
                    .post(black_box(&chat))
                    .header("content-type", "application/json")
                    .bearer_auth("key")
                    .body(payload.clone())
                    .send()
                    .await
                    .unwrap();
                r.bytes().await.unwrap().len()
            })
        })
    });
    g.finish();

    let mut g = c.benchmark_group("http_client/GET 64 KB chunked, streamed");
    g.throughput(Throughput::Bytes(64 * 1024));
    g.bench_function("ours", |b| {
        b.iter(|| {
            runtime.block_on(async {
                let mut r = ours.get(black_box(&stream)).send().await.unwrap();
                let mut n = 0;
                while let Some(piece) = r.chunk().await.unwrap() {
                    n += piece.len();
                }
                n
            })
        })
    });
    g.bench_function("reqwest", |b| {
        b.iter(|| {
            runtime.block_on(async {
                let mut r = theirs.get(black_box(&stream)).send().await.unwrap();
                let mut n = 0;
                while let Some(piece) = r.chunk().await.unwrap() {
                    n += piece.len();
                }
                n
            })
        })
    });
    g.finish();
}

/// A streamed body fed by a task through a channel (SSE completions, HTTP/3
/// request bodies): 64 chunks of 1 KB, sent and read on one thread, through
/// `Body::from_channel` and as before, tokio-stream 0.1.19's
/// `ReceiverStream` through `Body::from_stream`.
fn channel_body(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let chunk = bytes::Bytes::from(vec![b'z'; 1024]);
    let run = |make: fn(
        tokio::sync::mpsc::Receiver<Result<bytes::Bytes, std::io::Error>>,
    ) -> wafi_http::Body| {
        let chunk = chunk.clone();
        runtime.block_on(async move {
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            let body = make(rx);
            let send = async move {
                for _ in 0..64 {
                    tx.send(Ok(chunk.clone())).await.unwrap();
                }
            };
            let (_, all) = tokio::join!(send, wafi_http::body::to_bytes(body, 1 << 20));
            all.unwrap().len()
        })
    };
    let mut g = c.benchmark_group("streamed body/64 x 1 KB through a channel");
    g.throughput(Throughput::Bytes(64 * 1024));
    g.bench_function("ours", |b| {
        b.iter(|| black_box(run(wafi_http::Body::from_channel)))
    });
    g.bench_function("tokio-stream", |b| {
        b.iter(|| {
            black_box(run(|rx| {
                wafi_http::Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
            }))
        })
    });
    g.finish();
}

bench_group!(benches, client, channel_body);
bench_main!(benches);
