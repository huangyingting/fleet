//! Limits of the Redis reply reader (`redis::read_replies`, which a
//! connection runs; built with `--features test-hooks`): lengths past the
//! limits refused before anything is allocated for them, nesting past 8
//! refused, lines without an end refused once past 64 KiB rather than
//! waited for, malformed replies refused, a connection closed mid-reply
//! an error; and a reply read the same however the reads split it.

#![cfg(feature = "test-hooks")]

use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};
use wafi_core::redis::{Value, read_replies};

/// A stream handing out `data` `chunk` bytes at a time.
struct Chunks<'a>(&'a [u8], usize);

impl AsyncRead for Chunks<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let n = self.0.len().min(self.1).min(buf.remaining());
        let (head, rest) = self.0.split_at(n);
        buf.put_slice(head);
        self.0 = rest;
        Poll::Ready(Ok(()))
    }
}

fn read(data: &[u8], chunk: usize, count: usize) -> anyhow::Result<Vec<Value>> {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(read_replies(Chunks(data, chunk), count))
}

#[test]
fn lengths_past_the_limits_are_refused_up_front() {
    for huge in [
        &b"$67108865\r\n"[..],       // 64 MiB + 1
        b"*1048577\r\n",             // 2^20 + 1 items
        b"$9223372036854775807\r\n", // i64::MAX
        b"*9223372036854775807\r\n",
        b"$99999999999999999999\r\n", // past i64
        b"$-99999999999999999999\r\n",
    ] {
        // Refused at once (nothing follows the length: had the reader
        // waited for the body, the stream's end would say "closed").
        let e = read(huge, 1 << 20, 1).unwrap_err().to_string();
        assert!(
            !e.contains("closed"),
            "{}: {e}",
            String::from_utf8_lossy(huge)
        );
    }
    // Just within: read (the body follows).
    let mut ok = b"$1048576\r\n".to_vec();
    ok.extend(vec![b'x'; 1 << 20]);
    ok.extend_from_slice(b"\r\n");
    assert!(matches!(&read(&ok, 1 << 16, 1).unwrap()[0], Value::Bulk(b) if b.len() == 1 << 20));
}

#[test]
fn nesting_past_eight_is_refused() {
    let nested = |n: usize| [b"*1\r\n".repeat(n), b":1\r\n".to_vec()].concat();
    assert!(read(&nested(8), 64, 1).is_ok());
    assert!(read(&nested(9), 64, 1).is_err());
    assert!(read(&nested(100_000), 64, 1).is_err());
}

#[test]
fn lines_without_an_end_are_refused_past_64_kib() {
    for &kind in b"+-:$*" {
        let mut line = vec![kind];
        line.extend(vec![b'1'; 70_000]);
        let e = read(&line, 4096, 1).unwrap_err().to_string();
        assert!(!e.contains("closed"), "{}: {e}", kind as char);
    }
}

#[test]
fn malformed_replies_are_refused() {
    for bad in [
        &b"$3\r\nabcde\r\n"[..], // body longer than its length
        b"$3\r\nab\r\n\r\n",
        b"+OK\n", // LF without CR
        b"+OK\rX\n",
        b"?what\r\n", // unknown type
        b":12a\r\n",
        b": 12\r\n",
        b"$\r\n",
        b"*-\r\n",
        b"\r\n",
        b"+\xff\xfe\r\n", // not UTF-8
    ] {
        assert!(
            read(bad, 3, 1).is_err(),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn closed_mid_reply_is_an_error() {
    let whole = b"*3\r\n$5\r\nhello\r\n:7\r\n*2\r\n+a\r\n-ERR b\r\n";
    for cut in 0..whole.len() {
        assert!(read(&whole[..cut], 2, 1).is_err(), "cut at {cut}");
    }
    assert_eq!(read(whole, 2, 1).unwrap().len(), 1);
}

/// Every way of splitting a pipeline of replies into reads gives the same
/// replies.
#[test]
fn reads_split_anywhere_give_the_same_replies() {
    let mut data = Vec::new();
    data.extend_from_slice(b"+OK\r\n:-42\r\n$-1\r\n*-1\r\n*0\r\n$0\r\n\r\n");
    data.extend_from_slice(b"*2\r\n$3\r\nfoo\r\n*2\r\n$1\r\nx\r\n:1\r\n-ERR wrong\r\n");
    let big = vec![b'z'; 40_000];
    data.extend_from_slice(format!("${}\r\n", big.len()).as_bytes());
    data.extend_from_slice(&big);
    data.extend_from_slice(b"\r\n");
    let want = read(&data, data.len(), 9).unwrap();
    assert_eq!(want.len(), 9);
    for chunk in [1, 2, 3, 5, 7, 13, 64, 1000, 16_384, 16_385] {
        assert_eq!(read(&data, chunk, 9).unwrap(), want, "reads of {chunk}");
    }
}
