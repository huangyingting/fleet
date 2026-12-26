//! wafi-http's WebSocket frames against tokio-tungstenite 0.28 (which the
//! relay used): reading a client's masked frames as the relay's server
//! side does (small text messages, larger binary ones, fragmented text),
//! and sending messages as its client side does (masked). Over an
//! in-memory transport, so the frame code is what is measured.

#[macro_use]
mod harness;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::{SinkExt, StreamExt};
use harness::{Criterion, Throughput, black_box};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Reads a fixed byte string; writes go nowhere.
struct Mem {
    data: &'static [u8],
    at: usize,
}

impl AsyncRead for Mem {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = buf.remaining().min(self.data.len() - self.at);
        let at = self.at;
        buf.put_slice(&self.data[at..at + n]);
        self.at += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Mem {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A masked client frame.
fn frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![if fin { 0x80 } else { 0 } | opcode];
    match payload.len() {
        n @ 0..=125 => out.push(0x80 | n as u8),
        n @ 126..=0xFFFF => {
            out.push(0x80 | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(0x80 | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    let mask = [0x37, 0xfa, 0x21, 0x3d];
    out.extend_from_slice(&mask);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    out
}

fn websocket(c: &mut Criterion) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let chat: Vec<u8> = (0..1000)
        .flat_map(|i| {
            frame(
                true,
                1,
                format!("{{\"type\":\"msg\",\"id\":{i},\"text\":\"hello there\"}}").as_bytes(),
            )
        })
        .collect();
    let blobs: Vec<u8> = (0..64)
        .flat_map(|_| frame(true, 2, &[0x5a; 16 * 1024]))
        .collect();
    let fragments: Vec<u8> = (0..200)
        .flat_map(|_| {
            [
                frame(false, 1, "première partie, ".repeat(20).as_bytes()),
                frame(false, 0, "deuxième partie, ".repeat(20).as_bytes()),
                frame(true, 0, "fin".as_bytes()),
            ]
            .concat()
        })
        .collect();
    for (name, bytes) in [
        ("1000 small text", chat),
        ("64 x 16 KB binary", blobs),
        ("200 fragmented text", fragments),
    ] {
        let bytes: &'static [u8] = Box::leak(bytes.into_boxed_slice());
        let mut g = c.benchmark_group(format!("websocket/read {name}"));
        g.throughput(Throughput::Bytes(bytes.len() as u64));
        g.bench_function("ours", |b| {
            b.iter(|| {
                runtime.block_on(async {
                    let mut ws = wafi_http::ws::WebSocket::new(
                        Mem {
                            data: black_box(bytes),
                            at: 0,
                        },
                        wafi_http::ws::Role::Server,
                        wafi_http::ws::Limits::default(),
                    );
                    let mut n = 0;
                    while let Some(Ok(_)) = ws.recv().await {
                        n += 1;
                    }
                    n
                })
            })
        });
        g.bench_function("tokio-tungstenite", |b| {
            b.iter(|| {
                runtime.block_on(async {
                    let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                        Mem {
                            data: black_box(bytes),
                            at: 0,
                        },
                        tokio_tungstenite::tungstenite::protocol::Role::Server,
                        None,
                    )
                    .await;
                    let mut n = 0;
                    while let Some(Ok(_)) = ws.next().await {
                        n += 1;
                    }
                    n
                })
            })
        });
        g.finish();
    }

    let text = "{\"type\":\"msg\",\"text\":\"hello there, a reply of some length\"}".to_string();
    let mut g = c.benchmark_group("websocket/send 1000 text, masked");
    g.throughput(Throughput::Bytes((text.len() * 1000) as u64));
    g.bench_function("ours", |b| {
        b.iter(|| {
            runtime.block_on(async {
                let mut ws = wafi_http::ws::WebSocket::new(
                    Mem { data: &[], at: 0 },
                    wafi_http::ws::Role::Client,
                    wafi_http::ws::Limits::default(),
                );
                for _ in 0..1000 {
                    ws.send(wafi_http::ws::Message::Text(black_box(text.clone())))
                        .await
                        .unwrap();
                }
            })
        })
    });
    g.bench_function("tokio-tungstenite", |b| {
        b.iter(|| {
            runtime.block_on(async {
                let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                    Mem { data: &[], at: 0 },
                    tokio_tungstenite::tungstenite::protocol::Role::Client,
                    None,
                )
                .await;
                for _ in 0..1000 {
                    ws.send(tokio_tungstenite::tungstenite::Message::text(black_box(
                        text.clone(),
                    )))
                    .await
                    .unwrap();
                }
            })
        })
    });
    g.finish();
}

bench_group!(benches, websocket);
bench_main!(benches);
