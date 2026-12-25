//! The DNS stub resolver's checks on answers, against a local server that
//! misbehaves: a stub resolver must take only the answer to its own
//! question, from the server it asked, and must not hang or loop on what
//! comes back (RFC 5452's defences a stub can make: a random ID and port
//! per question, the question repeated, the source checked by a
//! connected socket; truncation retried over TCP).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use wafi_core::dns::{A, CNAME, Data, Resolver, TXT};

/// A name as DNS writes it.
fn name(n: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in n.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// An answer: header (`id`, `flags`), `questions` copies of the question
/// (`qname`, `kind`), then `records` (owner, type, rdata).
fn answer(
    id: u16,
    flags: u16,
    questions: u16,
    qname: &str,
    kind: u16,
    records: &[(&str, u16, Vec<u8>)],
) -> Vec<u8> {
    let mut out = Vec::new();
    for n in [id, flags, questions, records.len() as u16, 0, 0] {
        out.extend_from_slice(&n.to_be_bytes());
    }
    for _ in 0..questions {
        out.extend_from_slice(&name(qname));
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
    }
    for (owner, rtype, rdata) in records {
        out.extend_from_slice(&name(owner));
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&60u32.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    out
}

/// The ID and name of a question received.
fn asked(q: &[u8]) -> (u16, String) {
    let id = u16::from_be_bytes([q[0], q[1]]);
    let mut at = 12;
    let mut labels = Vec::new();
    while q[at] != 0 {
        let len = usize::from(q[at]);
        labels.push(String::from_utf8(q[at + 1..at + 1 + len].to_vec()).unwrap());
        at += 1 + len;
    }
    (id, labels.join("."))
}

fn ip(a: u8) -> Vec<u8> {
    vec![192, 0, 2, a]
}

async fn server() -> (UdpSocket, SocketAddr) {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    (udp, addr)
}

fn resolver(addr: SocketAddr, timeout_ms: u64) -> Resolver {
    Resolver::new(vec![addr])
        .with_timeout(Duration::from_millis(timeout_ms))
        .with_attempts(1)
}

/// Answers to another ID, another question, from another port, not
/// marked as answers, or with two questions are all passed over; the
/// real answer after them is taken.
#[tokio::test]
async fn takes_only_the_answer_to_its_question() {
    let (udp, addr) = server().await;
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, from) = udp.recv_from(&mut buf).await.unwrap();
        let (id, q) = asked(&buf[..n]);
        let wrong = [
            answer(id ^ 1, 0x8180, 1, &q, A, &[(&q, A, ip(66))]),
            answer(id, 0x8180, 1, "evil.example", A, &[(&q, A, ip(66))]),
            answer(id, 0x8180, 1, &q, 28, &[(&q, A, ip(66))]),
            answer(id, 0x0180, 1, &q, A, &[(&q, A, ip(66))]),
            answer(id, 0x8180, 2, &q, A, &[(&q, A, ip(66))]),
            answer(id, 0x8180, 0, &q, A, &[(&q, A, ip(66))]),
            vec![0xff; 3],
        ];
        // From another port of the same host: dropped by the connected
        // socket, whatever it holds.
        other
            .send_to(&answer(id, 0x8180, 1, &q, A, &[(&q, A, ip(66))]), from)
            .await
            .unwrap();
        for w in wrong {
            udp.send_to(&w, from).await.unwrap();
        }
        udp.send_to(&answer(id, 0x8180, 1, &q, A, &[(&q, A, ip(1))]), from)
            .await
            .unwrap();
    });
    let got = resolver(addr, 2000)
        .lookup("www.example.com", A)
        .await
        .unwrap();
    assert_eq!(got, [Data::A([192, 0, 2, 1].into())]);
}

/// A truncated answer is asked again over TCP; a TCP answer to another
/// ID, or cut short, is an error (not a hang).
#[tokio::test]
async fn truncation_goes_to_tcp_which_is_checked_too() {
    for tcp_reply in ["good", "wrong id", "cut short", "closed"] {
        let (udp, addr) = server().await;
        let tcp = TcpListener::bind(addr).await.unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            let (id, q) = asked(&buf[..n]);
            udp.send_to(&answer(id, 0x8380, 1, &q, A, &[]), from)
                .await
                .unwrap();
            let (mut s, _) = tcp.accept().await.unwrap();
            let len = s.read_u16().await.unwrap();
            let mut query = vec![0; usize::from(len)];
            s.read_exact(&mut query).await.unwrap();
            let (id, q) = asked(&query);
            let records: Vec<(&str, u16, Vec<u8>)> =
                (0..100).map(|i| (q.as_str(), A, ip(i))).collect();
            let reply = match tcp_reply {
                "wrong id" => answer(id ^ 0x8000, 0x8180, 1, &q, A, &records),
                _ => answer(id, 0x8180, 1, &q, A, &records),
            };
            let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&reply);
            match tcp_reply {
                "cut short" => s.write_all(&framed[..framed.len() / 2]).await.unwrap(),
                "closed" => {}
                _ => s.write_all(&framed).await.unwrap(),
            }
        });
        let started = Instant::now();
        let got = resolver(addr, 1000).lookup("big.example", A).await;
        assert!(started.elapsed() < Duration::from_secs(3), "{tcp_reply}");
        match tcp_reply {
            // More than fits in 1232 bytes of UDP.
            "good" => assert_eq!(got.unwrap().len(), 100),
            _ => assert!(got.is_err(), "{tcp_reply}: {got:?}"),
        }
    }
}

/// A server failing (SERVFAIL, REFUSED) or silent: the next is asked; a
/// name that does not exist (NXDOMAIN) has no records.
#[tokio::test]
async fn failures_and_missing_names() {
    let (failing, failing_addr) = server().await;
    let (good, good_addr) = server().await;
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (n, from) = failing.recv_from(&mut buf).await.unwrap();
            let (id, q) = asked(&buf[..n]);
            failing
                .send_to(&answer(id, 0x8182, 1, &q, A, &[]), from)
                .await
                .unwrap();
        }
    });
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (n, from) = good.recv_from(&mut buf).await.unwrap();
            let (id, q) = asked(&buf[..n]);
            let reply = match q.as_str() {
                "missing.example" => answer(id, 0x8183, 1, &q, A, &[]),
                _ => answer(id, 0x8180, 1, &q, A, &[(&q, A, ip(7))]),
            };
            good.send_to(&reply, from).await.unwrap();
        }
    });
    let r = Resolver::new(vec![failing_addr, good_addr]).with_timeout(Duration::from_secs(2));
    assert_eq!(
        r.lookup("host.example", A).await.unwrap(),
        [Data::A([192, 0, 2, 7].into())]
    );
    assert_eq!(r.lookup("missing.example", A).await.unwrap(), []);
    // Only the failing one: an error.
    assert!(
        resolver(failing_addr, 1000)
            .lookup("host.example", A)
            .await
            .is_err()
    );
    // Silent: an error after the timeout, not before or long after.
    let (_silent, silent_addr) = server().await;
    let started = Instant::now();
    assert!(
        resolver(silent_addr, 300)
            .lookup("host.example", A)
            .await
            .is_err()
    );
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(250) && took < Duration::from_secs(2),
        "{took:?}"
    );
}

/// CNAME chains: followed within the answer, at most 8 deep; a loop ends.
#[tokio::test]
async fn cname_chains_are_bounded() {
    let (udp, addr) = server().await;
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            let (id, q) = asked(&buf[..n]);
            let records: Vec<(String, u16, Vec<u8>)> = match q.as_str() {
                "loop.example" => vec![
                    ("loop.example".into(), CNAME, name("b.example")),
                    ("b.example".into(), CNAME, name("loop.example")),
                    ("b.example".into(), A, ip(9)),
                ],
                _ => {
                    let mut r: Vec<(String, u16, Vec<u8>)> = (0..20)
                        .map(|i| {
                            let from = if i == 0 {
                                q.clone()
                            } else {
                                format!("c{i}.example")
                            };
                            (from, CNAME, name(&format!("c{}.example", i + 1)))
                        })
                        .collect();
                    r.push(("c4.example".into(), A, ip(4)));
                    r.push(("c20.example".into(), A, ip(20)));
                    r
                }
            };
            let refs: Vec<(&str, u16, Vec<u8>)> = records
                .iter()
                .map(|(o, t, d)| (o.as_str(), *t, d.clone()))
                .collect();
            udp.send_to(&answer(id, 0x8180, 1, &q, A, &refs), from)
                .await
                .unwrap();
        }
    });
    let r = resolver(addr, 2000);
    // The loop's other name has an address: it is in the chain.
    assert_eq!(
        r.lookup("loop.example", A).await.unwrap(),
        [Data::A([192, 0, 2, 9].into())]
    );
    // Twenty links: the address 4 links down is found, the one 20 down
    // is past the bound.
    assert_eq!(
        r.lookup("chain.example", A).await.unwrap(),
        [Data::A([192, 0, 2, 4].into())]
    );
}

/// Names and records the resolver refuses to send or read.
#[tokio::test]
async fn bad_names_and_records() {
    let (udp, addr) = server().await;
    // A label over 63 bytes or a name over 253: refused before sending.
    let r = resolver(addr, 200);
    assert!(r.lookup(&"a".repeat(64), A).await.is_err());
    assert!(r.lookup(&"abcdefghi.".repeat(26), A).await.is_err());
    // An answer whose only records loop through compression pointers, or
    // whose A record has 5 bytes: not taken (a timeout).
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            let (id, q) = asked(&buf[..n]);
            let mut looped = answer(id, 0x8180, 1, &q, TXT, &[]);
            looped[7] = 1;
            let at = looped.len();
            looped.extend_from_slice(&[0xc0, at as u8, 0, 16, 0, 1, 0, 0, 0, 1, 0, 1, 0]);
            udp.send_to(&looped, from).await.unwrap();
            udp.send_to(
                &answer(id, 0x8180, 1, &q, TXT, &[(&q, A, vec![1, 2, 3, 4, 5])]),
                from,
            )
            .await
            .unwrap();
        }
    });
    assert!(resolver(addr, 300).lookup("x.example", TXT).await.is_err());
}
