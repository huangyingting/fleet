//! A DNS stub resolver: questions to the system's recursive resolvers
//! (`/etc/resolv.conf`) or configured ones, for what the gateway looks up
//! itself (bot verification by reverse and forward DNS, DNS blocklists,
//! ACME DNS-01 propagation). No cache: callers keep what they need.
//!
//! UDP (with EDNS0 for answers up to 1232 bytes), over TCP when an answer
//! comes truncated. Spoofed answers are refused as a stub resolver can:
//! each question has a random ID and its own socket (a random source port
//! from the system), connected to the server, and an answer must repeat
//! the ID and the question. Every name and record is read with bounds
//! checks (compression pointers may only point backwards).
//!
//! Format: RFC 1035, EDNS0 RFC 6891, DNS over TCP RFC 7766.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const A: u16 = 1;
pub const CNAME: u16 = 5;
pub const PTR: u16 = 12;
pub const TXT: u16 = 16;
pub const AAAA: u16 = 28;
const OPT: u16 = 41;
const IN: u16 = 1;
/// The UDP answer size offered (the DNS flag day 2020 value).
const UDP_SIZE: u16 = 1232;
/// CNAMEs followed at most, within an answer.
const MAX_CNAMES: usize = 8;

/// A record of an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Data {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    /// A name (PTR, CNAME), fully qualified with its final dot.
    Name(String),
    /// A TXT record's strings, joined.
    Txt(Vec<u8>),
    Other,
}

#[derive(Clone, Debug)]
struct Record {
    name: String,
    kind: u16,
    data: Data,
}

#[derive(Clone, Debug)]
pub struct Resolver {
    servers: Vec<SocketAddr>,
    timeout: Duration,
    attempts: usize,
}

impl Resolver {
    /// The servers of `/etc/resolv.conf` (its `timeout:` and `attempts:`
    /// options too).
    pub fn system() -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string("/etc/resolv.conf").context("reading /etc/resolv.conf")?;
        let resolver = Self::from_resolv_conf(&text);
        ensure!(
            !resolver.servers.is_empty(),
            "/etc/resolv.conf names no nameserver"
        );
        Ok(resolver)
    }

    fn from_resolv_conf(text: &str) -> Self {
        let mut resolver = Self::new(Vec::new());
        for line in text.lines() {
            let mut words = line.split_whitespace();
            match words.next() {
                Some("nameserver") => {
                    // An IPv6 address may carry a zone (fe80::1%eth0), which
                    // a socket address cannot: such servers are skipped.
                    if let Some(ip) = words.next().and_then(|w| w.parse::<IpAddr>().ok()) {
                        resolver.servers.push(SocketAddr::new(ip, 53));
                    }
                }
                Some("options") => {
                    for option in words {
                        if let Some(n) =
                            option.strip_prefix("timeout:").and_then(|n| n.parse().ok())
                        {
                            resolver.timeout = Duration::from_secs(n);
                        } else if let Some(n) = option
                            .strip_prefix("attempts:")
                            .and_then(|n| n.parse().ok())
                        {
                            resolver.attempts = n;
                        }
                    }
                }
                _ => {}
            }
        }
        resolver
    }

    pub fn new(servers: Vec<SocketAddr>) -> Self {
        Self {
            servers,
            timeout: Duration::from_secs(5),
            attempts: 2,
        }
    }

    /// The wait for each server's answer.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Rounds over the servers.
    pub fn with_attempts(mut self, attempts: usize) -> Self {
        self.attempts = attempts.max(1);
        self
    }

    /// The records of `kind` for `name` (fully qualified; a final dot is
    /// optional), following CNAMEs within the answer. A name that does not
    /// exist has none; a failure of every server is an error.
    pub async fn lookup(&self, name: &str, kind: u16) -> anyhow::Result<Vec<Data>> {
        let name = name.trim_end_matches('.');
        ensure!(!self.servers.is_empty(), "no DNS server");
        let mut last = None;
        for _ in 0..self.attempts {
            for server in &self.servers {
                match self.ask(*server, name, kind).await {
                    Ok(records) => return Ok(follow(records, name, kind)),
                    Err(e) => last = Some(e),
                }
            }
        }
        Err(last.expect("a server was asked"))
    }

    /// The names of `ip` (PTR), each with its final dot.
    pub async fn reverse(&self, ip: IpAddr) -> anyhow::Result<Vec<String>> {
        let names = self.lookup(&reverse_name(ip), PTR).await?;
        Ok(names
            .into_iter()
            .filter_map(|d| match d {
                Data::Name(n) => Some(n),
                _ => None,
            })
            .collect())
    }

    /// The addresses of `name`: its A and AAAA records, asked together.
    pub async fn ips(&self, name: &str) -> anyhow::Result<Vec<IpAddr>> {
        let (v4, v6) = tokio::join!(self.lookup(name, A), self.lookup(name, AAAA));
        if let (Err(e), Err(_)) = (&v4, &v6) {
            bail!("{e:#}");
        }
        Ok(v4
            .unwrap_or_default()
            .into_iter()
            .chain(v6.unwrap_or_default())
            .filter_map(|d| match d {
                Data::A(a) => Some(IpAddr::V4(a)),
                Data::Aaaa(a) => Some(IpAddr::V6(a)),
                _ => None,
            })
            .collect())
    }

    /// The TXT records of `name`, each's strings joined.
    pub async fn txt(&self, name: &str) -> anyhow::Result<Vec<Vec<u8>>> {
        Ok(self
            .lookup(name, TXT)
            .await?
            .into_iter()
            .filter_map(|d| match d {
                Data::Txt(t) => Some(t),
                _ => None,
            })
            .collect())
    }

    /// One server's answer records.
    async fn ask(&self, server: SocketAddr, name: &str, kind: u16) -> anyhow::Result<Vec<Record>> {
        let id = wafi_common::rand::u64(..) as u16;
        let query = query(id, name, kind)?;
        let answer = tokio::time::timeout(self.timeout, async {
            let local: SocketAddr = if server.is_ipv4() {
                (Ipv4Addr::UNSPECIFIED, 0).into()
            } else {
                (Ipv6Addr::UNSPECIFIED, 0).into()
            };
            let socket = tokio::net::UdpSocket::bind(local).await?;
            socket.connect(server).await?;
            socket.send(&query).await?;
            let mut buf = vec![0u8; usize::from(UDP_SIZE)];
            loop {
                let n = socket.recv(&mut buf).await?;
                // Not ours (a late answer to another ID, or garbage): keep
                // waiting for ours until the timeout.
                if let Ok(answer) = parse(&buf[..n], id, name, kind) {
                    return anyhow::Ok(answer);
                }
            }
        })
        .await
        .with_context(|| format!("DNS {server}: no answer"))??;
        let answer = if answer.truncated {
            tokio::time::timeout(self.timeout, ask_tcp(server, &query, id, name, kind))
                .await
                .with_context(|| format!("DNS {server} (TCP): no answer"))??
        } else {
            answer
        };
        match answer.rcode {
            0 | 3 => Ok(answer.records), // no error; no such name
            rcode => bail!("DNS {server}: {name} failed (rcode {rcode})"),
        }
    }
}

async fn ask_tcp(
    server: SocketAddr,
    query: &[u8],
    id: u16,
    name: &str,
    kind: u16,
) -> anyhow::Result<Answer> {
    let mut stream = tokio::net::TcpStream::connect(server).await?;
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(query);
    stream.write_all(&framed).await?;
    let len = stream.read_u16().await?;
    let mut buf = vec![0u8; usize::from(len)];
    stream.read_exact(&mut buf).await?;
    parse(&buf, id, name, kind)
}

/// The name a reverse (PTR) question asks about.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut out = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                for nibble in [byte & 0x0f, byte >> 4] {
                    out.push(char::from(HEX[usize::from(nibble)]));
                    out.push('.');
                }
            }
            out + "ip6.arpa"
        }
    }
}

/// The records of `kind` for `name` and the names it is a CNAME of.
fn follow(records: Vec<Record>, name: &str, kind: u16) -> Vec<Data> {
    let mut names = vec![name.to_ascii_lowercase()];
    for _ in 0..MAX_CNAMES {
        let current = names.last().expect("a name");
        let next = records.iter().find_map(|r| match &r.data {
            Data::Name(target) if r.kind == CNAME && r.name.eq_ignore_ascii_case(current) => {
                Some(target.trim_end_matches('.').to_ascii_lowercase())
            }
            _ => None,
        });
        match next {
            Some(target) if !names.contains(&target) => names.push(target),
            _ => break,
        }
    }
    records
        .into_iter()
        .filter(|r| r.kind == kind && names.iter().any(|n| r.name.eq_ignore_ascii_case(n)))
        .map(|r| r.data)
        .collect()
}

/// A question: header (recursion desired), the question, an EDNS0 OPT.
fn query(id: u16, name: &str, kind: u16) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
    encode_name(name, &mut out)?;
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&IN.to_be_bytes());
    // OPT: root name, type, UDP size, extended rcode/version/flags, no data.
    out.push(0);
    out.extend_from_slice(&OPT.to_be_bytes());
    out.extend_from_slice(&UDP_SIZE.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    Ok(out)
}

fn encode_name(name: &str, out: &mut Vec<u8>) -> anyhow::Result<()> {
    ensure!(name.len() <= 253, "DNS name too long: {name}");
    if !name.is_empty() {
        for label in name.split('.') {
            ensure!(
                !label.is_empty() && label.len() <= 63,
                "DNS name has an empty or long label: {name}"
            );
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    Ok(())
}

/// An answer read as a lookup reads it: whether it came truncated, its
/// rcode, and the records of `kind` for `name` (CNAMEs followed), for
/// fuzzing.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn parse_answer(
    msg: &[u8],
    id: u16,
    name: &str,
    kind: u16,
) -> anyhow::Result<(bool, u8, Vec<Data>)> {
    let answer = parse(msg, id, name, kind)?;
    Ok((
        answer.truncated,
        answer.rcode,
        follow(answer.records, name, kind),
    ))
}

struct Answer {
    truncated: bool,
    rcode: u8,
    records: Vec<Record>,
}

/// Read an answer to question `id` for (`name`, `kind`).
fn parse(msg: &[u8], id: u16, name: &str, kind: u16) -> anyhow::Result<Answer> {
    let word = |at: usize| -> anyhow::Result<u16> {
        Ok(u16::from_be_bytes(
            msg.get(at..at + 2)
                .context("DNS answer too short")?
                .try_into()
                .expect("2 bytes"),
        ))
    };
    ensure!(word(0)? == id, "DNS answer to another question");
    let flags = word(2)?;
    ensure!(flags & 0x8000 != 0, "DNS message is not an answer");
    let (questions, answers) = (word(4)?, word(6)?);
    ensure!(questions == 1, "DNS answer does not repeat the question");
    let (qname, mut at) = read_name(msg, 12)?;
    ensure!(
        qname.trim_end_matches('.').eq_ignore_ascii_case(name)
            && word(at)? == kind
            && word(at + 2)? == IN,
        "DNS answer to another question"
    );
    at += 4;
    let mut records = Vec::new();
    for _ in 0..answers {
        let (mut owner, next) = read_name(msg, at)?;
        let (rtype, class, len) = (word(next)?, word(next + 2)?, usize::from(word(next + 8)?));
        let start = next + 10;
        let rdata = msg
            .get(start..start + len)
            .context("DNS record ends early")?;
        at = start + len;
        if class != IN {
            continue;
        }
        let data = match rtype {
            A if len == 4 => Data::A(Ipv4Addr::from(<[u8; 4]>::try_from(rdata).expect("4 bytes"))),
            AAAA if len == 16 => {
                Data::Aaaa(Ipv6Addr::from(<[u8; 16]>::try_from(rdata).expect("16")))
            }
            CNAME | PTR => {
                let (target, end) = read_name(msg, start)?;
                ensure!(end == at, "DNS name record of the wrong length");
                Data::Name(target)
            }
            TXT => {
                let mut text = Vec::new();
                let mut rest = rdata;
                while let Some((&n, tail)) = rest.split_first() {
                    let part = tail
                        .get(..usize::from(n))
                        .context("DNS TXT string ends early")?;
                    text.extend_from_slice(part);
                    rest = &tail[usize::from(n)..];
                }
                Data::Txt(text)
            }
            A | AAAA => bail!("DNS address record of the wrong length"),
            _ => Data::Other,
        };
        // A name read ends with its one final dot (dots in labels are
        // escaped).
        owner.pop();
        records.push(Record {
            name: owner,
            kind: rtype,
            data,
        });
    }
    Ok(Answer {
        truncated: flags & 0x0200 != 0,
        rcode: (flags & 0x000f) as u8,
        records,
    })
}

/// The name at `at` (with its final dot) and the offset after it there.
fn read_name(msg: &[u8], mut at: usize) -> anyhow::Result<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    // The name's length on the wire: each label's length byte and bytes,
    // and the root's zero byte; RFC 1035 allows 255 (pointers aside).
    let mut octets = 1;
    // Pointers must go backwards, so there are no loops; the length is
    // bounded too.
    let mut limit = at;
    loop {
        let len = *msg.get(at).context("DNS name ends early")?;
        match len >> 6 {
            0 if len == 0 => {
                if name.is_empty() {
                    name.push('.');
                }
                return Ok((name, end.unwrap_or(at + 1)));
            }
            0 => {
                let label = msg
                    .get(at + 1..at + 1 + usize::from(len))
                    .context("DNS label ends early")?;
                for &b in label {
                    // Names are ASCII in practice; anything else is escaped.
                    if b.is_ascii_graphic() && b != b'.' && b != b'\\' {
                        name.push(b as char);
                    } else {
                        name.push_str(&format!("\\{b:03}"));
                    }
                }
                name.push('.');
                octets += 1 + usize::from(len);
                ensure!(octets <= 255, "DNS name longer than 255 octets");
                at += 1 + usize::from(len);
            }
            3 => {
                let target = usize::from(u16::from_be_bytes([
                    len & 0x3f,
                    *msg.get(at + 1).context("DNS pointer ends early")?,
                ]));
                ensure!(
                    target < limit,
                    "DNS compression pointer does not point back"
                );
                end.get_or_insert(at + 2);
                limit = target;
                at = target;
            }
            _ => bail!("DNS label type unknown"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer message: the question, then (owner, type, rdata) records,
    /// owner names written as a pointer to the question's name.
    fn answer(id: u16, name: &str, kind: u16, flags: u16, records: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut out = id.to_be_bytes().to_vec();
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        out.extend_from_slice(&(records.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        encode_name(name, &mut out).unwrap();
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&IN.to_be_bytes());
        for (rtype, rdata) in records {
            out.extend_from_slice(&[0xC0, 12]);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&IN.to_be_bytes());
            out.extend_from_slice(&300u32.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
        out
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn the_fuzzing_hook_reads_as_a_lookup_does() {
        let msg = answer(7, "a.example", A, 0x8380, &[(A, vec![192, 0, 2, 1])]);
        let (truncated, rcode, data) = parse_answer(&msg, 7, "a.example", A).unwrap();
        assert_eq!((truncated, rcode), (true, 0));
        assert_eq!(data, [Data::A(Ipv4Addr::new(192, 0, 2, 1))]);
        assert!(parse_answer(&msg, 8, "a.example", A).is_err());
    }

    #[test]
    fn names_are_at_most_255_octets() {
        // Three labels of 63 and one of `last`, then the root.
        let name = |last: usize| {
            let mut wire = Vec::new();
            for len in [63, 63, 63, last] {
                wire.push(len as u8);
                wire.extend(std::iter::repeat_n(b'a', len));
            }
            wire.push(0);
            wire
        };
        let (text, end) = read_name(&name(61), 0).unwrap();
        assert_eq!((text.len(), end), (254, 255));
        assert!(read_name(&name(62), 0).is_err());
        // Through a pointer, the octets it points at count too.
        let mut msg = name(61);
        msg.splice(0..0, [1, b'b']);
        let at = msg.len();
        msg.extend([1, b'c', 0xC0, 2]);
        assert!(read_name(&msg, at).is_err());
    }

    #[test]
    fn reads_answers_and_refuses_others() {
        let msg = answer(
            7,
            "example.com",
            A,
            0x8180,
            &[(A, vec![192, 0, 2, 1]), (A, vec![192, 0, 2, 2])],
        );
        let got = parse(&msg, 7, "EXAMPLE.com", A).unwrap();
        assert_eq!(
            follow(got.records, "example.com", A),
            [
                Data::A([192, 0, 2, 1].into()),
                Data::A([192, 0, 2, 2].into())
            ]
        );
        // Another ID, another question, not an answer.
        assert!(parse(&msg, 8, "example.com", A).is_err());
        assert!(parse(&msg, 7, "example.org", A).is_err());
        assert!(parse(&msg, 7, "example.com", AAAA).is_err());
        assert!(
            parse(
                &answer(7, "example.com", A, 0x0100, &[]),
                7,
                "example.com",
                A
            )
            .is_err()
        );
        // Truncated anywhere: an error, never a panic.
        for len in 0..msg.len() {
            assert!(parse(&msg[..len], 7, "example.com", A).is_err());
        }
        // A pointer to itself or forward: refused.
        let mut looped = answer(7, "example.com", A, 0x8180, &[(A, vec![192, 0, 2, 1])]);
        let at = looped.len() - 16;
        looped[at..at + 2].copy_from_slice(&[0xC0, at as u8]);
        assert!(parse(&looped, 7, "example.com", A).is_err());
        // Truncation and rcodes are reported.
        let tc = parse(
            &answer(7, "example.com", A, 0x8383, &[]),
            7,
            "example.com",
            A,
        )
        .unwrap();
        assert!(tc.truncated && tc.rcode == 3);
    }

    #[test]
    fn follows_cnames_and_reads_names_and_text() {
        // www -> cdn (CNAME, its name in full), then cdn's A.
        let mut cdn = Vec::new();
        encode_name("cdn.example.net", &mut cdn).unwrap();
        let mut msg = answer(1, "www.example.com", A, 0x8180, &[(CNAME, cdn)]);
        msg[7] = 2; // two answers
        encode_name("cdn.example.net", &mut msg).unwrap();
        msg.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7]);
        let got = parse(&msg, 1, "www.example.com", A).unwrap();
        assert_eq!(
            follow(got.records, "www.example.com", A),
            [Data::A([198, 51, 100, 7].into())]
        );

        let mut ptr = Vec::new();
        encode_name("crawl-1.googlebot.com", &mut ptr).unwrap();
        let name = reverse_name("66.249.66.1".parse().unwrap());
        assert_eq!(name, "1.66.249.66.in-addr.arpa");
        let got = parse(&answer(2, &name, PTR, 0x8180, &[(PTR, ptr)]), 2, &name, PTR).unwrap();
        assert_eq!(
            follow(got.records, &name, PTR),
            [Data::Name("crawl-1.googlebot.com.".into())]
        );
        assert_eq!(
            reverse_name("2001:db8::1".parse().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
        assert_eq!(
            reverse_name("::ffff:192.0.2.1".parse().unwrap()),
            "1.2.0.192.in-addr.arpa"
        );

        let txt = vec![3, b'a', b'b', b'c', 2, b'd', b'e'];
        let got = parse(
            &answer(3, "_acme-challenge.x", TXT, 0x8180, &[(TXT, txt)]),
            3,
            "_acme-challenge.x",
            TXT,
        )
        .unwrap();
        assert_eq!(
            follow(got.records, "_acme-challenge.x", TXT),
            [Data::Txt(b"abcde".to_vec())]
        );
    }

    #[test]
    fn reads_resolv_conf() {
        let r = Resolver::from_resolv_conf(
            "# comment\nnameserver 168.63.129.16\nnameserver fe80::1%eth0\nnameserver 2001:db8::53\nsearch x\noptions timeout:2 attempts:3 rotate\n",
        );
        assert_eq!(
            r.servers,
            [
                "168.63.129.16:53".parse().unwrap(),
                "[2001:db8::53]:53".parse().unwrap()
            ]
        );
        assert_eq!((r.timeout, r.attempts), (Duration::from_secs(2), 3));
        assert!(query(1, &"a".repeat(64), A).is_err());
    }

    /// A local server: an answer with the wrong ID first (ignored), then a
    /// truncated one, so the question goes again over TCP.
    #[tokio::test]
    async fn asks_over_udp_then_tcp() {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            assert_eq!(&buf[n - 10..n - 8], &[0, 41]); // EDNS0 OPT
            udp.send_to(
                &answer(id ^ 1, "host.test", A, 0x8180, &[(A, vec![1, 1, 1, 1])]),
                from,
            )
            .await
            .unwrap();
            udp.send_to(&answer(id, "host.test", A, 0x8380, &[]), from)
                .await
                .unwrap();
            let (mut stream, _) = tcp.accept().await.unwrap();
            let len = stream.read_u16().await.unwrap();
            let mut q = vec![0u8; usize::from(len)];
            stream.read_exact(&mut q).await.unwrap();
            let id = u16::from_be_bytes([q[0], q[1]]);
            let reply = answer(id, "host.test", A, 0x8180, &[(A, vec![203, 0, 113, 5])]);
            stream
                .write_all(&(reply.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&reply).await.unwrap();
        });
        let resolver = Resolver::new(vec![addr]).with_timeout(Duration::from_secs(5));
        assert_eq!(
            resolver.lookup("host.test.", A).await.unwrap(),
            [Data::A([203, 0, 113, 5].into())]
        );
        // No server answering: an error after the timeout.
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = Resolver::new(vec![silent.local_addr().unwrap()])
            .with_timeout(Duration::from_millis(100))
            .with_attempts(1);
        assert!(resolver.lookup("host.test", A).await.is_err());
    }
}
