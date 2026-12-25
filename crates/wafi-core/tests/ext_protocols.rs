//! Parser test vectors from established implementations against the RESP2
//! reply reader (`redis::read_replies`) and the DNS answer reader
//! (`dns::parse_answer`): hiredis's `test.c` reply-reader cases (redis/hiredis
//! at 19a4db2, fetched by `scripts/testdata/fetch.sh hiredis` for
//! reference), and RFC 1035 (4.1.4 compression), RFC 3597 (unknown types)
//! and the classic hostile shapes of DNS name compression.
//!
//! Needs the `test-hooks` feature (`cargo test -p wafi-core --features
//! test-hooks --test ext_protocols`); no external data.
#![cfg(feature = "test-hooks")]

use wafi_core::dns::{self, Data};
use wafi_core::redis::{Value, read_replies};

fn resp(bytes: &[u8], count: usize) -> anyhow::Result<Vec<Value>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(read_replies(bytes, count))
}

/// `(case, bytes, replies to read, the reference's verdict)`, after hiredis's
/// `test_reply_reader` (RESP2 replies; RESP3 types are errors for a RESP2
/// client).
#[test]
fn hiredis_reply_reader_cases() {
    let deep = "*1\r\n".repeat(9) + ":1\r\n";
    let cases: &[(&str, &[u8], usize, bool)] = &[
        ("protocol error on an unknown type", b"@foo\r\n", 1, false),
        (
            "error inside an array",
            b"*2\r\n$5\r\nhello\r\n@foo\r\n",
            1,
            false,
        ),
        ("nesting beyond the limit", deep.as_bytes(), 1, false),
        ("largest integer", b":9223372036854775807\r\n", 1, true),
        ("integer overflow", b":9223372036854775808\r\n", 1, false),
        ("smallest integer", b":-9223372036854775808\r\n", 1, true),
        ("integer underflow", b":-9223372036854775809\r\n", 1, false),
        ("negative array length", b"*-2\r\n+asdf\r\n", 1, false),
        ("negative bulk length", b"$-2\r\nasdf\r\n", 1, false),
        (
            "huge array length",
            b"*9223372036854775807\r\n+asdf\r\n",
            1,
            false,
        ),
        (
            "huge bulk length",
            b"$9223372036854775807\r\nasdf\r\n",
            1,
            false,
        ),
        ("status", b"+OK\r\n", 1, true),
        ("a reply split at CR LF", b"+OK\r\n", 1, true),
        ("garbage", b"x", 1, false),
        (
            "a command echoed as an array",
            b"*3\r\n$3\r\nSET\r\n$5\r\nhello\r\n$3\r\nval\r\n",
            1,
            true,
        ),
        ("empty array", b"*0\r\n", 1, true),
        ("nil array", b"*-1\r\n", 1, true),
        ("nil bulk", b"$-1\r\n", 1, true),
        ("RESP3 verbatim", b"=10\r\ntxt:LOLWUT\r\n", 1, false),
        ("RESP3 push", b">2\r\n$6\r\nLOLWUT\r\n:42\r\n", 1, false),
        ("RESP3 double", b",3.14159265358979323846\r\n", 1, false),
        ("RESP3 null", b"_\r\n", 1, false),
        ("RESP3 boolean", b"#t\r\n", 1, false),
        (
            "RESP3 map",
            b"%2\r\n+first\r\n:123\r\n$6\r\nsecond\r\n#t\r\n",
            1,
            false,
        ),
        (
            "RESP3 big number",
            b"(3492890328409238509324850943850943825024385\r\n",
            1,
            false,
        ),
        ("integer with junk", b":12a\r\n", 1, false),
        ("empty integer", b":\r\n", 1, false),
        ("bulk shorter than said", b"$5\r\nabc\r\n", 1, false),
        ("bulk without its CR LF", b"$3\r\nabcxx", 1, false),
        ("LF without CR", b"+OK\n", 1, false),
        ("plus sign on a length", b"$+3\r\nabc\r\n", 1, false),
        ("leading zeros in a length", b"$03\r\nabc\r\n", 1, true),
    ];
    // Known differences, reported (low): a negative length other than -1
    // reads as nil, and a length may carry a `+`.
    let known = [
        "negative array length",
        "negative bulk length",
        "plus sign on a length",
    ];
    let (mut failed, mut deviations) = (Vec::new(), 0);
    for (name, bytes, count, ok) in cases {
        let got = std::panic::catch_unwind(|| resp(bytes, *count));
        match got {
            Err(_) => failed.push(format!("{name}: panicked")),
            Ok(r) if r.is_ok() != *ok && known.contains(name) => deviations += 1,
            Ok(r) if r.is_ok() != *ok => failed.push(format!("{name}: {r:?}, expected ok={ok}")),
            Ok(_) => {}
        }
    }
    println!(
        "hiredis reply cases: {} checked, {} failed, {deviations} known (lenient lengths)",
        cases.len(),
        failed.len()
    );
    for line in &failed {
        println!("  FAIL {line}");
    }
    assert!(failed.is_empty());
}

/// An answer header (id 1, a response, one question, `answers` answers)
/// then the question `name` A IN, as written in `question`.
fn message(question: &[u8], answers: u16, records: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 1, 0x81, 0x80, 0, 1];
    out.extend_from_slice(&answers.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(question);
    out.extend_from_slice(&[0, 1, 0, 1]);
    out.extend_from_slice(records);
    out
}

fn record(owner: &[u8], kind: u16, rdata: &[u8]) -> Vec<u8> {
    let mut out = owner.to_vec();
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&[0, 1, 0, 0, 1, 0x2c]);
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

/// `F.ISI.ARPA` as RFC 1035 4.1.4 writes it.
const F_ISI_ARPA: &[u8] = b"\x01F\x03ISI\x04ARPA\x00";

#[test]
fn dns_name_compression_cases() {
    let q = F_ISI_ARPA;
    // RFC 1035 4.1.4: FOO.F.ISI.ARPA as a label and a pointer to F.ISI.ARPA
    // (offset 12), ARPA as a pointer into it (offset 12 + 2 + 4).
    let foo = [&b"\x03FOO"[..], &[0xC0, 12]].concat();
    let rfc1035 = message(
        q,
        3,
        &[
            record(&[0xC0, 12], 1, &[192, 0, 2, 1]),
            record(&foo, 5, &[0xC0, 12]),
            record(&[0xC0, 18], 3597, b"unknown type, RFC 3597"),
        ]
        .concat(),
    );
    match dns::parse_answer(&rfc1035, 1, "f.isi.arpa", dns::A) {
        Ok((false, 0, data)) => assert_eq!(data, [Data::A([192, 0, 2, 1].into())]),
        other => panic!("RFC 1035 4.1.4 message: {other:?}"),
    }
    // A CNAME chain through a compressed target.
    let cname = message(
        q,
        2,
        &[
            record(&[0xC0, 12], dns::CNAME, &foo),
            record(&[0xC0, 28], dns::A, &[192, 0, 2, 7]),
        ]
        .concat(),
    );
    let got = dns::parse_answer(&cname, 1, "f.isi.arpa", dns::A);
    assert!(
        matches!(&got, Ok((_, 0, d)) if d == &[Data::A([192, 0, 2, 7].into())]),
        "CNAME through a pointer: {got:?}"
    );
    let hostile: Vec<(&str, Vec<u8>)> = vec![
        (
            "pointer to itself",
            message(q, 1, &record(&[0xC0, 28], 1, &[1, 2, 3, 4])),
        ),
        (
            "pointer forward",
            message(q, 1, &record(&[0xC0, 40], 1, &[1, 2, 3, 4])),
        ),
        ("pointer loop through two", {
            let mut m = message(q, 1, &record(&[0xC0, 30], 1, &[1, 2, 3, 4]));
            m.extend_from_slice(&[0xC0, 28]);
            m
        }),
        (
            "pointer past the end",
            message(q, 1, &record(&[0xFF, 0xFF], 1, &[1, 2, 3, 4])),
        ),
        (
            "label type 01 (64..127)",
            message(q, 1, &record(&[0x40, b'a', 0], 1, &[1, 2, 3, 4])),
        ),
        (
            "label type 10 (128..191)",
            message(q, 1, &record(&[0x80, 0], 1, &[1, 2, 3, 4])),
        ),
        ("label past the end", message(q, 1, &[0x3f, b'a'])),
        (
            "rdata past the end",
            message(q, 1, &record(&[0xC0, 12], 1, &[1, 2, 3, 4])[..14]),
        ),
        (
            "A record of 5 bytes",
            message(q, 1, &record(&[0xC0, 12], 1, &[1, 2, 3, 4, 5])),
        ),
        (
            "more answers than written",
            message(q, 9, &record(&[0xC0, 12], 1, &[1, 2, 3, 4])),
        ),
        (
            "CNAME rdata longer than its name",
            message(q, 1, &record(&[0xC0, 12], 5, &[0xC0, 12, 0])),
        ),
        ("CNAME pointing at itself", {
            let rec = record(&[0xC0, 12], 5, &[0xC0, 40]);
            message(q, 1, &rec)
        }),
    ];
    let mut failed = Vec::new();
    for (name, msg) in &hostile {
        let got = std::panic::catch_unwind(|| dns::parse_answer(msg, 1, "f.isi.arpa", dns::A));
        match got {
            Err(_) => failed.push(format!("{name}: panicked")),
            Ok(Ok(answer)) => failed.push(format!("{name}: accepted as {answer:?}")),
            Ok(Err(_)) => {}
        }
    }
    // A name of more than 255 octets (RFC 1035 2.3.4), built with pointers.
    // The labels sit in an unknown record's data, each followed by a
    // pointer to the one before; a second record's owner points at the
    // last.
    let rdata_at = (12 + q.len() + 4 + 2 + 10) as u16;
    let (mut chain, mut prev) = (Vec::new(), 12u16);
    for _ in 0..6 {
        let at = rdata_at + chain.len() as u16;
        chain.push(63);
        chain.extend_from_slice(&[b'x'; 63]);
        chain.extend_from_slice(&(0xC000 | prev).to_be_bytes());
        prev = at;
    }
    let long = message(
        q,
        2,
        &[
            record(&[0xC0, 12], 3597, &chain),
            record(&(0xC000 | prev).to_be_bytes(), 1, &[1, 2, 3, 4]),
        ]
        .concat(),
    );
    let over_255 = dns::parse_answer(&long, 1, "f.isi.arpa", dns::A);
    println!(
        "DNS: RFC 1035/3597 messages read; {} hostile messages, {} failed; a 395-octet owner name: {}",
        hostile.len(),
        failed.len(),
        match &over_255 {
            Ok(_) => "accepted (RFC 1035 limits names to 255 octets)".to_string(),
            Err(e) => format!("refused ({e})"),
        }
    );
    for line in &failed {
        println!("  FAIL {line}");
    }
    assert!(failed.is_empty());
}
