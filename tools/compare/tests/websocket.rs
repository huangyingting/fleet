//! `wafi_http::ws`, the WebSocket relay's frame reader, against
//! tungstenite 0.28 (which it replaced), in the server role (frames from a
//! client): for random streams of frames (text, binary, fragments, pings,
//! pongs, closes; masked; some with random edits), both must give the same
//! messages, and both refuse or neither.

use std::io::{Cursor, Read, Write};

use bytes::Bytes;
use wafi_compare::{Rng, each, same};
use wafi_http::ws::{Limits, Message, Role, WebSocket};

/// A comparable message.
fn ours_token(m: Message) -> String {
    match m {
        Message::Text(t) => format!("text {t:?}"),
        Message::Binary(b) => format!("binary {:?}", &b[..]),
        Message::Ping(b) => format!("ping {:?}", &b[..]),
        Message::Pong(b) => format!("pong {:?}", &b[..]),
        Message::Close(c) => format!("close {c:?}"),
    }
}

fn theirs_token(m: tungstenite::Message) -> Option<String> {
    use tungstenite::Message as M;
    Some(match m {
        M::Text(t) => format!("text {:?}", t.as_str()),
        M::Binary(b) => format!("binary {:?}", &b[..]),
        M::Ping(b) => format!("ping {:?}", &b[..]),
        M::Pong(b) => format!("pong {:?}", &b[..]),
        M::Close(c) => format!(
            "close {:?}",
            c.map(|c| (u16::from(c.code), c.reason.to_string()))
        ),
        M::Frame(_) => return None,
    })
}

const LIMITS: (usize, usize) = (4096, 2048);

fn ours(bytes: &[u8]) -> (Vec<String>, Option<String>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (mut a, b) = tokio::io::duplex(1 << 20);
        let data = bytes.to_vec();
        tokio::io::AsyncWriteExt::write_all(&mut a, &data)
            .await
            .unwrap();
        drop(a);
        let limits = Limits {
            max_message: LIMITS.0,
            max_frame: LIMITS.1,
        };
        let mut ws = WebSocket::new(b, Role::Server, limits);
        let mut out = Vec::new();
        while let Some(m) = ws.recv().await {
            match m {
                Ok(m) => out.push(ours_token(m)),
                // Cut off in a frame: the relay ends, as tungstenite's
                // reset does.
                Err(e) if e.to_string().contains("closed in a frame") => return (out, None),
                Err(e) => return (out, Some(e.to_string())),
            }
        }
        (out, None)
    })
}

/// A stream tungstenite reads from and writes (its replies) to nowhere.
struct Io(Cursor<Vec<u8>>);

impl Read for Io {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Io {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn theirs(bytes: &[u8]) -> (Vec<String>, Option<String>, bool) {
    let config = tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(LIMITS.0))
        .max_frame_size(Some(LIMITS.1));
    let mut ws = tungstenite::WebSocket::from_raw_socket(
        Io(Cursor::new(bytes.to_vec())),
        tungstenite::protocol::Role::Server,
        Some(config),
    );
    let mut out = Vec::new();
    loop {
        match ws.read() {
            Ok(m) => {
                let close = m.is_close();
                if let Some(t) = theirs_token(m) {
                    out.push(t);
                }
                if close {
                    return (out, None, false);
                }
            }
            Err(tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed) => {
                return (out, None, false);
            }
            // The input ending between frames without a close: the stream
            // ends (ours) or is reported (theirs); the relay ends either way.
            Err(tungstenite::Error::Protocol(
                tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
            )) => return (out, None, true),
            // The input ending cleanly between frames.
            Err(e) => return (out, Some(e.to_string()), false),
        }
    }
}

fn frame(rng: &mut Rng, fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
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
    let mask = rng.u32(..).to_be_bytes();
    out.extend_from_slice(&mask);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    out
}

fn payload(rng: &mut Rng) -> Vec<u8> {
    match rng.u8(..5) {
        0 => Vec::new(),
        1 => "héllo wörld".as_bytes().to_vec(),
        2 => vec![b'a'; rng.usize(100..3000)],
        3 => (0..rng.usize(1..40)).map(|_| rng.u8(..)).collect(),
        _ => b"{\"q\":\"1 OR 1=1\"}".to_vec(),
    }
}

fn stream(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..rng.usize(1..6) {
        match rng.u8(..8) {
            0 => {
                // A fragmented message, maybe with a ping between.
                let opcode = if rng.bool() { 1 } else { 2 };
                out.extend(frame(rng, false, opcode, b"ab"));
                if rng.bool() {
                    out.extend(frame(rng, true, 9, b"p"));
                }
                let p = payload(rng);
                out.extend(frame(rng, true, 0, &p));
            }
            1 => out.extend(frame(rng, true, 9, b"ping")),
            2 => out.extend(frame(rng, true, 10, b"")),
            3 => {
                let code =
                    [1000u16, 1001, 1005, 1006, 1012, 2999, 3000, 4999, 5000][rng.usize(..9)];
                let mut p = code.to_be_bytes().to_vec();
                p.extend_from_slice(b"bye");
                out.extend(frame(rng, true, 8, &p));
            }
            4 => {
                let p = payload(rng);
                out.extend(frame(rng, true, 2, &p));
            }
            _ => {
                let p = payload(rng);
                out.extend(frame(rng, true, 1, &p));
            }
        }
    }
    out
}

#[test]
fn frames_agree_with_tungstenite() {
    each(
        "websocket frames",
        50_000,
        |rng: &mut Rng, _| {
            let s = stream(rng);
            if rng.u8(..3) == 0 {
                return wafi_compare::mutate(
                    rng,
                    &s,
                    &[0x00, 0x80, 0x81, 0x88, 0x89, 0x7e, 0x7f, 0xff],
                );
            }
            s
        },
        |bytes: &Vec<u8>| {
            let (o, oe) = ours(bytes);
            let (mut t, mut te, reset_without_close) = theirs(bytes);
            // An invalid close frame: tungstenite reports a close of its own
            // (1002), ours an error; the connection ends either way.
            if oe.is_some()
                && te.is_none()
                && t.last()
                    .is_some_and(|m| m == "close Some((1002, \"Protocol violation\"))")
                && o.len() + 1 == t.len()
            {
                t.pop();
                te = Some("invalid close".into());
            }
            // A truncated trailing frame whose header already violates RFC 6455
            // (e.g. unmasked client frame, RSV bits, unknown opcode, fragmented
            // or >125B control, oversized length): ours rejects the header
            // immediately without waiting for payload bytes, whereas tungstenite
            // buffers until EOF and reports ResetWithoutClosingHandshake.
            if oe.is_some() && te.is_none() && reset_without_close && o == t {
                te = Some("reset on truncated invalid frame header".into());
            }
            same("messages", &o, &t)?;
            same("refused", oe.is_some(), te.is_some())
                .map_err(|e| format!("{e} (ours {oe:?}, theirs {te:?}, messages {o:?})"))
        },
    );
    let _ = Bytes::new();
}
