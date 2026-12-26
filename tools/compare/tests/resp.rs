//! wafi-core's RESP2 reply reader (`redis::read_replies`, the reader a
//! connection uses: its buffer, its compaction, replies resumed across
//! reads; built with the `test-hooks` feature) against `redis` 1.8.5's
//! `parse_redis_value`: random replies (every RESP2 type, nested arrays,
//! empty and nil ones, binary bulk strings), whole and split into random
//! reads, several in a row; and the same with random edits, where both
//! must read the same or both refuse.
//!
//! Deliberate differences (README.md): ours reads RESP2 only (RESP3's
//! `%`, `~`, `,`, `#`, `(`, `=`, `>`, `|`, `_`, `!` are errors; `redis`
//! reads them), refuses what a limit bounds (bulk strings over 64 MiB,
//! arrays over 2^20 items, nesting over 8; `redis` nests up to 100), and
//! reads numbers and lines strictly: nothing but the number in an
//! integer or a length line (`redis` trims white space and takes a `+`),
//! no negative length but -1, the null (`redis` reads any as a null), no bare LF inside a line (`redis` reads up
//! to CRLF), no `+`/`-` sign games in lengths.

use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};
use wafi_compare::{self as compare, Rng, each};
use wafi_core::redis::{Value, read_replies};

/// A stream handing out `data` in reads that end at `cuts`.
struct Chunks {
    data: Vec<u8>,
    cuts: Vec<usize>,
    at: usize,
}

impl AsyncRead for Chunks {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let next = self
            .cuts
            .iter()
            .copied()
            .find(|&c| c > self.at)
            .unwrap_or(self.data.len());
        let end = next.min(self.at + buf.remaining());
        let at = self.at;
        buf.put_slice(&self.data[at..end]);
        self.at = end;
        Poll::Ready(Ok(()))
    }
}

/// Ours: `count` replies from `data` read in pieces ending at `cuts`.
fn ours(data: &[u8], cuts: &[usize], count: usize) -> anyhow::Result<Vec<Value>> {
    let stream = Chunks {
        data: data.to_vec(),
        cuts: cuts.to_vec(),
        at: 0,
    };
    thread_local! {
        static RUNTIME: tokio::runtime::Runtime =
            tokio::runtime::Builder::new_current_thread().build().unwrap();
    }
    RUNTIME.with(|rt| rt.block_on(read_replies(stream, count)))
}

/// `redis`'s reading as ours would have it (`Okay` is `+OK`), or `None`
/// for what ours does not read (RESP3).
fn convert(v: redis::Value) -> Option<Value> {
    Some(match v {
        redis::Value::Nil => Value::Nil,
        redis::Value::Int(n) => Value::Int(n),
        redis::Value::BulkString(b) => Value::Bulk(b),
        redis::Value::SimpleString(s) => Value::Simple(s),
        redis::Value::Okay => Value::Simple("OK".into()),
        redis::Value::Array(items) => {
            Value::Array(items.into_iter().map(convert).collect::<Option<_>>()?)
        }
        redis::Value::ServerError(e) => Value::Error(match e.details() {
            Some(d) => format!("{} {d}", e.code()),
            None => e.code().to_string(),
        }),
        _ => return None,
    })
}

fn theirs(data: &[u8]) -> Option<Value> {
    convert(redis::parse_redis_value(data).ok()?)
}

/// A random RESP2 reply, `depth` levels of arrays at most.
fn reply(rng: &mut Rng, depth: usize, out: &mut Vec<u8>) {
    match rng.u8(..if depth == 0 { 6 } else { 8 }) {
        0 => {
            let n = rng.usize(0..12);
            let text = compare::from_alphabet(rng, b"abcOK xyz-:+0123456789", n);
            out.push(b'+');
            out.extend_from_slice(&text);
            out.extend_from_slice(b"\r\n");
        }
        1 => {
            let words = [
                "ERR unknown command",
                "WRONGTYPE Operation against a key",
                "NOSCRIPT No matching script",
                "LOADING",
                "MOVED 3999 127.0.0.1:6381",
                "ERR",
            ];
            out.extend_from_slice(format!("-{}\r\n", words[rng.usize(..words.len())]).as_bytes());
        }
        2 => out.extend_from_slice(format!(":{}\r\n", rng.i64(..) >> rng.u32(0..63)).as_bytes()),
        3 => out.extend_from_slice(b"$-1\r\n"),
        4 | 5 => {
            let n = match rng.u8(..8) {
                0 => rng.usize(0..20_000),
                _ => rng.usize(0..40),
            };
            let bytes = compare::bytes(rng, n);
            out.extend_from_slice(format!("${n}\r\n").as_bytes());
            out.extend_from_slice(&bytes);
            out.extend_from_slice(b"\r\n");
        }
        6 => out.extend_from_slice(if rng.bool() { b"*-1\r\n" } else { b"*0\r\n" }),
        _ => {
            let n = rng.usize(1..6);
            out.extend_from_slice(format!("*{n}\r\n").as_bytes());
            for _ in 0..n {
                reply(rng, depth - 1, out);
            }
        }
    }
}

/// Places to cut `len` bytes into reads.
fn cuts(rng: &mut Rng, len: usize) -> Vec<usize> {
    let mut cuts: Vec<usize> = match rng.u8(..4) {
        0 => Vec::new(),
        1 if len < 2000 => (1..len).collect(), // a byte at a time
        _ => (0..rng.usize(1..8)).map(|_| rng.usize(0..=len)).collect(),
    };
    cuts.sort_unstable();
    cuts
}

#[test]
fn replies_agree() {
    each(
        "resp",
        50_000,
        |rng, _| {
            let mut data = Vec::new();
            reply(rng, 4, &mut data);
            let c = cuts(rng, data.len());
            (data, c)
        },
        |(data, cuts)| {
            let theirs = theirs(data).ok_or("redis refused a reply generated as RESP2")?;
            match ours(data, cuts, 1) {
                Ok(v) if v == [theirs.clone()] => Ok(()),
                other => Err(format!("ours {other:?}, theirs {theirs:?}")),
            }
        },
    );
}

/// Several replies in one stream, as pipelined commands get them.
#[test]
fn pipelined_replies_agree() {
    each(
        "resp pipelined",
        10_000,
        |rng, _| {
            let (mut data, mut each) = (Vec::new(), Vec::new());
            for _ in 0..rng.usize(1..10) {
                let mut one = Vec::new();
                reply(rng, 3, &mut one);
                data.extend_from_slice(&one);
                each.push(one);
            }
            let c = cuts(rng, data.len());
            (data, c, each)
        },
        |(data, cuts, each)| {
            let theirs: Vec<Value> = each.iter().map(|r| theirs(r).unwrap()).collect();
            match ours(data, cuts, each.len()) {
                Ok(v) if v == theirs => Ok(()),
                other => Err(format!("ours {other:?}, theirs {theirs:?}")),
            }
        },
    );
}

/// Whether `data` uses what ours refuses by design (above).
fn by_design(data: &[u8]) -> bool {
    let lines: Vec<&[u8]> = data.split(|&b| b == b'\n').collect();
    lines.iter().any(|l| {
        l.first().is_some_and(|b| b"%~,#(=>|_!".contains(b))
            // A negative length other than -1 (the null): refused by ours,
            // a null to `redis`.
            || (l.starts_with(b"$-") || l.starts_with(b"*-")) && l != b"$-1\r" && l != b"*-1\r"
            || l.first().is_some_and(|b| b":$*".contains(b))
                && l.get(1..l.len().saturating_sub(1))
                    .unwrap_or_default()
                    .iter()
                    .any(|b| !b.is_ascii_digit() && *b != b'-')
            || l.contains(&b'\r') && !l.ends_with(b"\r")
    }) || data.windows(2).any(|w| w[1] == b'\n' && w[0] != b'\r')
}

#[test]
fn damaged_replies_agree() {
    let (mut both_refused, mut by_design_count) = (0, 0);
    each(
        "resp damaged",
        100_000,
        |rng, _| {
            let mut data = Vec::new();
            reply(rng, 3, &mut data);
            let data = compare::mutate(rng, &data, b"\r\n*$:+-0123456789%~,#_ ");
            let c = cuts(rng, data.len());
            (data, c)
        },
        |(data, cuts)| {
            let theirs = theirs(data);
            let ours = ours(data, cuts, 1).ok().and_then(|mut v| v.pop());
            match (&ours, &theirs) {
                (a, b) if a == b => {
                    both_refused += usize::from(a.is_none());
                    Ok(())
                }
                _ if by_design(data) => {
                    by_design_count += 1;
                    Ok(())
                }
                _ => Err(format!("ours {ours:?}, theirs {theirs:?}")),
            }
        },
    );
    eprintln!("resp damaged: {both_refused} refused by both, {by_design_count} differ by design");
}

/// Limits ours keeps that `redis` does not (above): nesting, and lengths
/// past the limits refused before anything is read or allocated.
#[test]
fn limits_are_kept() {
    let nested = |n: usize| [b"*1\r\n".repeat(n), b":1\r\n".to_vec()].concat();
    assert!(ours(&nested(8), &[], 1).is_ok());
    assert!(ours(&nested(9), &[], 1).is_err());
    for huge in [
        &b"$67108865\r\n"[..],
        b"*1048577\r\n",
        b"$9223372036854775807\r\n",
        b"*9223372036854775807\r\n",
    ] {
        assert!(
            ours(huge, &[], 1).is_err(),
            "{}",
            String::from_utf8_lossy(huge)
        );
    }
    // A line longer than 64 KiB without a line feed is refused, not
    // waited for.
    let long = [b"+".to_vec(), vec![b'a'; 70_000]].concat();
    assert!(ours(&long, &[], 1).is_err());
}
