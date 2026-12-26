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

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use wafi_common::metrics::IntCounterVec;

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
    ttl: u32,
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
        Ok(self
            .lookup_with_ttl(name, kind)
            .await?
            .into_iter()
            .map(|(d, _)| d)
            .collect())
    }

    /// Like [`lookup`](Self::lookup), preserving each matching record's wire TTL.
    pub async fn lookup_with_ttl(&self, name: &str, kind: u16) -> anyhow::Result<Vec<(Data, u32)>> {
        let name = name.trim_end_matches('.');
        ensure!(!self.servers.is_empty(), "no DNS server");
        let mut last = None;
        for _ in 0..self.attempts {
            for server in &self.servers {
                match self.ask(*server, name, kind).await {
                    Ok(records) => return Ok(follow_with_ttl(records, name, kind)),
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
        Ok(self.ips_with_ttl(name).await?.0)
    }

    /// The addresses of `name` along with the minimum wire TTL across returned
    /// A/AAAA (and followed CNAME) records.
    ///
    /// Queries A and AAAA concurrently; once either family succeeds with
    /// usable addresses, waits at most 250 ms for the sibling family so a
    /// broken/blackholed AAAA path cannot stall an otherwise usable A result.
    pub async fn ips_with_ttl(&self, name: &str) -> anyhow::Result<(Vec<IpAddr>, u32)> {
        const SIBLING_GRACE: Duration = Duration::from_millis(250);
        let fut_v4 = self.lookup_with_ttl(name, A);
        let fut_v6 = self.lookup_with_ttl(name, AAAA);
        tokio::pin!(fut_v4);
        tokio::pin!(fut_v6);

        let (v4, v6) = tokio::select! {
            r4 = &mut fut_v4 => {
                let has_v4 = r4.as_ref().is_ok_and(|recs| !recs.is_empty());
                let r6 = if has_v4 {
                    tokio::time::timeout(SIBLING_GRACE, &mut fut_v6)
                        .await
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("AAAA sibling grace elapsed")))
                } else {
                    fut_v6.await
                };
                (r4, r6)
            }
            r6 = &mut fut_v6 => {
                let has_v6 = r6.as_ref().is_ok_and(|recs| !recs.is_empty());
                let r4 = if has_v6 {
                    tokio::time::timeout(SIBLING_GRACE, &mut fut_v4)
                        .await
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("A sibling grace elapsed")))
                } else {
                    fut_v4.await
                };
                (r4, r6)
            }
        };

        if let (Err(e), Err(_)) = (&v4, &v6) {
            bail!("{e:#}");
        }
        let mut ips = Vec::new();
        let mut min_ttl: Option<u32> = None;
        for (data, ttl) in v4
            .unwrap_or_default()
            .into_iter()
            .chain(v6.unwrap_or_default())
        {
            let ip = match data {
                Data::A(a) => IpAddr::V4(a),
                Data::Aaaa(a) => IpAddr::V6(a),
                _ => continue,
            };
            ips.push(ip);
            min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
        }
        Ok((ips, min_ttl.unwrap_or(0)))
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
#[cfg(any(test, feature = "test-hooks"))]
fn follow(records: Vec<Record>, name: &str, kind: u16) -> Vec<Data> {
    follow_with_ttl(records, name, kind)
        .into_iter()
        .map(|(d, _)| d)
        .collect()
}

fn follow_with_ttl(records: Vec<Record>, name: &str, kind: u16) -> Vec<(Data, u32)> {
    let mut names = vec![name.to_ascii_lowercase()];
    let mut cname_min_ttl: Option<u32> = None;
    for _ in 0..MAX_CNAMES {
        let current = names.last().expect("a name");
        let next = records.iter().find_map(|r| match &r.data {
            Data::Name(target) if r.kind == CNAME && r.name.eq_ignore_ascii_case(current) => {
                Some((target.trim_end_matches('.').to_ascii_lowercase(), r.ttl))
            }
            _ => None,
        });
        match next {
            Some((target, ttl)) if !names.contains(&target) => {
                cname_min_ttl = Some(cname_min_ttl.map_or(ttl, |cur| cur.min(ttl)));
                names.push(target);
            }
            _ => break,
        }
    }
    records
        .into_iter()
        .filter(|r| r.kind == kind && names.iter().any(|n| r.name.eq_ignore_ascii_case(n)))
        .map(|r| {
            let eff_ttl = cname_min_ttl.map_or(r.ttl, |c| r.ttl.min(c));
            (r.data, eff_ttl)
        })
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
        let ttl = u32::from_be_bytes(
            msg.get(next + 4..next + 8)
                .context("DNS record TTL ends early")?
                .try_into()
                .expect("4 bytes"),
        );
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
            ttl,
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

#[derive(Clone, Debug, Serialize)]
pub struct DnsEntrySnapshot {
    pub host: String,
    pub ips: Vec<String>,
    pub ttl_secs: u32,
    pub stale: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct DnsCacheSnapshot {
    pub entries: Vec<DnsEntrySnapshot>,
    pub hits: u64,
    pub stale_hits: u64,
    pub misses: u64,
    pub errors: u64,
}

struct CacheEntry {
    ips: Vec<IpAddr>,
    fresh_until: Instant,
    stale_until: Instant,
    ttl_secs: u32,
    rr: AtomicUsize,
}

impl CacheEntry {
    fn rotated(&self) -> Vec<IpAddr> {
        let len = self.ips.len();
        if len <= 1 {
            return self.ips.clone();
        }
        let start = self.rr.fetch_add(1, Ordering::Relaxed) % len;
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(&self.ips[start..]);
        out.extend_from_slice(&self.ips[..start]);
        out
    }
}

enum UpstreamQuery {
    Records(Vec<IpAddr>, u32),
    /// Authoritative empty answer (NXDOMAIN / NODATA) — must invalidate stale records.
    Empty,
}

type CoalescedResult = Result<Arc<CacheEntry>, String>;
type InFlightMap = Mutex<HashMap<String, watch::Receiver<Option<CoalescedResult>>>>;

struct InFlightGuard<'a> {
    map: &'a InFlightMap,
    key: String,
    tx: Option<watch::Sender<Option<CoalescedResult>>>,
}

impl<'a> InFlightGuard<'a> {
    fn finish(mut self, res: CoalescedResult) {
        self.map
            .lock()
            .expect("dns in_flight lock")
            .remove(&self.key);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(Some(res));
        }
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            self.map
                .lock()
                .expect("dns in_flight lock")
                .remove(&self.key);
            let _ = tx.send(Some(Err("DNS lookup cancelled".into())));
        }
    }
}

/// Async TTL-respecting DNS cache with stale-while-revalidate, cold-miss
/// singleflight coalescing, authoritative NXDOMAIN eviction, and bounded
/// outage resilience.
///
/// - Literal IP addresses bypass the cache completely (zero locks/allocs).
/// - Fresh hits serve cached addresses immediately with round-robin rotation.
/// - Stale hits (past fresh TTL, within `stale_grace`) return cached addresses
///   immediately while spawning at most one deduplicated background refresh per
///   hostname (with backoff on repeated errors).
/// - Concurrent cold misses for the same hostname coalesce onto a single
///   upstream query.
/// - Authoritative NXDOMAIN / NODATA answers invalidate stale entries so
///   deleted records do not stay routable.
/// - During a transient DNS outage, stale entries continue to be served only
///   until `stale_grace` expires.
pub struct CachingResolver {
    resolver: Option<Resolver>,
    allow_system_fallback: bool,
    min_ttl: Duration,
    max_ttl: Duration,
    stale_grace: Duration,
    entries: RwLock<HashMap<String, Arc<CacheEntry>>>,
    in_flight: InFlightMap,
    refresh_backoff: Mutex<HashMap<String, Instant>>,
    hits: AtomicU64,
    stale_hits: AtomicU64,
    misses: AtomicU64,
    errors: AtomicU64,
    metrics: Option<IntCounterVec>,
}

impl CachingResolver {
    /// Production resolver backed by `/etc/resolv.conf` (when available) with
    /// `/etc/hosts` precedence + OS fallback for local names such as `localhost`.
    pub fn system(metrics: Option<IntCounterVec>) -> Arc<Self> {
        Arc::new(Self {
            resolver: Resolver::system().ok(),
            allow_system_fallback: true,
            min_ttl: Duration::from_secs(5),
            max_ttl: Duration::from_secs(300),
            stale_grace: Duration::from_secs(3600),
            entries: RwLock::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            refresh_backoff: Mutex::new(HashMap::new()),
            hits: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            metrics,
        })
    }

    /// Custom resolver with explicit TTL bounds (no OS fallback).
    pub fn with_resolver(
        resolver: Resolver,
        min_ttl: Duration,
        max_ttl: Duration,
        stale_grace: Duration,
        metrics: Option<IntCounterVec>,
    ) -> Arc<Self> {
        Arc::new(Self {
            resolver: Some(resolver),
            allow_system_fallback: false,
            min_ttl,
            max_ttl,
            stale_grace,
            entries: RwLock::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
            refresh_backoff: Mutex::new(HashMap::new()),
            hits: AtomicU64::new(0),
            stale_hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            metrics,
        })
    }

    fn record_metric(&self, outcome: &str) {
        if let Some(m) = &self.metrics {
            m.with_label_values(&[outcome]).inc();
        }
    }

    /// Resolve `host` to rotated `IpAddr`s. Literal IPs bypass caching.
    pub async fn resolve(self: &Arc<Self>, host: &str) -> anyhow::Result<Vec<IpAddr>> {
        let stripped = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let key = stripped.to_ascii_lowercase();
        let now = Instant::now();

        let cached = {
            let guard = self.entries.read().expect("dns cache lock");
            guard.get(&key).cloned()
        };

        if let Some(entry) = &cached {
            if now < entry.fresh_until {
                self.hits.fetch_add(1, Ordering::Relaxed);
                self.record_metric("hit");
                return Ok(entry.rotated());
            }
            if now < entry.stale_until {
                self.stale_hits.fetch_add(1, Ordering::Relaxed);
                self.record_metric("stale_hit");
                self.spawn_refresh(key);
                return Ok(entry.rotated());
            }
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        self.record_metric("miss");

        // Coalesce concurrent cold misses for the same hostname onto one query.
        let mut follower = None;
        let leader = {
            let mut map = self.in_flight.lock().expect("dns in_flight lock");
            if let Some(rx) = map.get(&key) {
                follower = Some(rx.clone());
                None
            } else {
                let (tx, rx) = watch::channel(None);
                map.insert(key.clone(), rx);
                Some(InFlightGuard {
                    map: &self.in_flight,
                    key: key.clone(),
                    tx: Some(tx),
                })
            }
        };

        if let Some(mut rx) = follower {
            let _ = rx.wait_for(|v| v.is_some()).await;
            return match rx.borrow().as_ref() {
                Some(Ok(entry)) => Ok(entry.rotated()),
                Some(Err(msg)) => Err(anyhow::anyhow!("{msg}")),
                None => Err(anyhow::anyhow!("DNS coalesced lookup aborted for {key}")),
            };
        }

        let guard = leader.expect("leader present when not following");
        match self.query_upstream(&key).await {
            Ok(UpstreamQuery::Records(ips, ttl_secs)) => {
                let entry = self.insert(&key, ips, ttl_secs);
                let out = entry.rotated();
                guard.finish(Ok(entry));
                Ok(out)
            }
            Ok(UpstreamQuery::Empty) => {
                self.entries.write().expect("dns cache lock").remove(&key);
                let msg = format!("DNS returned no address records for {key}");
                guard.finish(Err(msg.clone()));
                bail!("{msg}");
            }
            Err(e) => {
                self.errors.fetch_add(1, Ordering::Relaxed);
                self.record_metric("error");
                if let Some(entry) = cached
                    && Instant::now() < entry.stale_until
                {
                    self.stale_hits.fetch_add(1, Ordering::Relaxed);
                    self.record_metric("stale_hit");
                    let out = entry.rotated();
                    guard.finish(Ok(entry));
                    return Ok(out);
                }
                guard.finish(Err(format!("{e:#}")));
                Err(e)
            }
        }
    }

    /// Resolve `(host, port)` into rotated `SocketAddr`s.
    pub async fn resolve_addr(
        self: &Arc<Self>,
        host: &str,
        port: u16,
    ) -> anyhow::Result<Vec<SocketAddr>> {
        let ips = self.resolve(host).await?;
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    fn spawn_refresh(self: &Arc<Self>, key: String) {
        let now = Instant::now();
        {
            let mut bo = self.refresh_backoff.lock().expect("dns backoff lock");
            if bo.get(&key).is_some_and(|&until| now < until) {
                return;
            }
            if bo.len() > 4096 {
                bo.retain(|_, until| now < *until);
            }
        }
        let tx = {
            let mut map = self.in_flight.lock().expect("dns in_flight lock");
            if map.contains_key(&key) {
                return;
            }
            let (tx, rx) = watch::channel(None);
            map.insert(key.clone(), rx);
            tx
        };
        let this = self.clone();
        tokio::spawn(async move {
            let guard = InFlightGuard {
                map: &this.in_flight,
                key: key.clone(),
                tx: Some(tx),
            };
            match this.query_upstream(&key).await {
                Ok(UpstreamQuery::Records(ips, ttl_secs)) => {
                    this.refresh_backoff
                        .lock()
                        .expect("dns backoff lock")
                        .remove(&key);
                    let entry = this.insert(&key, ips, ttl_secs);
                    guard.finish(Ok(entry));
                }
                Ok(UpstreamQuery::Empty) => {
                    // Authoritative NXDOMAIN/NODATA: evict stale entry so
                    // deleted records do not stay routable.
                    this.entries.write().expect("dns cache lock").remove(&key);
                    guard.finish(Err(format!("DNS returned no address records for {key}")));
                }
                Err(e) => {
                    this.errors.fetch_add(1, Ordering::Relaxed);
                    this.record_metric("error");
                    this.refresh_backoff
                        .lock()
                        .expect("dns backoff lock")
                        .insert(key.clone(), Instant::now() + Duration::from_secs(5));
                    tracing::debug!(host = %key, error = %format!("{e:#}"), "background DNS revalidation failed; keeping stale entry");
                    guard.finish(Err(format!("{e:#}")));
                }
            }
        });
    }

    fn insert(&self, key: &str, ips: Vec<IpAddr>, ttl_secs: u32) -> Arc<CacheEntry> {
        let now = Instant::now();
        let ttl = Duration::from_secs(u64::from(ttl_secs))
            .max(self.min_ttl)
            .min(self.max_ttl);
        let entry = Arc::new(CacheEntry {
            ips,
            fresh_until: now + ttl,
            stale_until: now + ttl + self.stale_grace,
            ttl_secs,
            rr: AtomicUsize::new(0),
        });
        let mut guard = self.entries.write().expect("dns cache lock");
        // Bound cache cardinality to protect against unbounded random-label lookups.
        if guard.len() >= 4096 && !guard.contains_key(key) {
            guard.retain(|_, v| now < v.stale_until);
            if guard.len() >= 4096
                && let Some(oldest) = guard.keys().next().cloned()
            {
                guard.remove(&oldest);
            }
        }
        guard.insert(key.to_string(), entry.clone());
        entry
    }

    async fn query_upstream(&self, host: &str) -> anyhow::Result<UpstreamQuery> {
        if self.allow_system_fallback {
            // Honor `/etc/hosts` overrides before DNS (standard NSS `files dns`).
            if let Some(ips) = lookup_etc_hosts(host) {
                return Ok(UpstreamQuery::Records(ips, 30));
            }
            if host.eq_ignore_ascii_case("localhost") {
                let (ips, ttl) = lookup_system_hosts(host).await?;
                return Ok(UpstreamQuery::Records(ips, ttl));
            }
        }
        if let Some(resolver) = &self.resolver {
            match resolver.ips_with_ttl(host).await {
                Ok((ips, ttl)) if !ips.is_empty() => return Ok(UpstreamQuery::Records(ips, ttl)),
                Ok(_) => {
                    if !self.allow_system_fallback {
                        return Ok(UpstreamQuery::Empty);
                    }
                    // Fall through to OS resolver for search-domain / mDNS names.
                }
                Err(e) if !self.allow_system_fallback => return Err(e),
                Err(_) => {}
            }
        }
        if self.allow_system_fallback {
            let (ips, ttl) = lookup_system_hosts(host).await?;
            return Ok(UpstreamQuery::Records(ips, ttl));
        }
        bail!("no DNS resolver available for {host}")
    }

    pub fn snapshot(&self) -> DnsCacheSnapshot {
        let now = Instant::now();
        let guard = self.entries.read().expect("dns cache lock");
        let mut entries: Vec<DnsEntrySnapshot> = guard
            .iter()
            .map(|(host, e)| DnsEntrySnapshot {
                host: host.clone(),
                ips: e.ips.iter().map(ToString::to_string).collect(),
                ttl_secs: e.ttl_secs,
                stale: now >= e.fresh_until,
            })
            .collect();
        entries.sort_by(|a, b| a.host.cmp(&b.host));
        DnsCacheSnapshot {
            entries,
            hits: self.hits.load(Ordering::Relaxed),
            stale_hits: self.stale_hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

fn lookup_etc_hosts(host: &str) -> Option<Vec<IpAddr>> {
    let text = std::fs::read_to_string("/etc/hosts").ok()?;
    let mut ips = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(addr_str) = parts.next() else {
            continue;
        };
        let Ok(ip) = addr_str.parse::<IpAddr>() else {
            continue;
        };
        if parts.any(|alias| alias.eq_ignore_ascii_case(host)) && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    (!ips.is_empty()).then_some(ips)
}

async fn lookup_system_hosts(host: &str) -> anyhow::Result<(Vec<IpAddr>, u32)> {
    let addrs: Vec<IpAddr> = tokio::net::lookup_host((host, 0))
        .await
        .with_context(|| format!("system lookup for {host}"))?
        .map(|s| s.ip())
        .collect();
    ensure!(!addrs.is_empty(), "no addresses found for {host}");
    Ok((addrs, 30))
}

/// The WAF's `@rbl` resolver: blocklist names answered from a cache, never
/// waiting on DNS in the request. A name not in the cache is not listed
/// yet: it is asked in the background, and the requests after the answer
/// see it. Bounded both ways an attacker could push: lookups in flight (a
/// flood of new addresses asks at most [`RBL_IN_FLIGHT`] names at once) and
/// names kept ([`RBL_ENTRIES`], then it starts over). Answers are kept for
/// their TTL, between one minute and one hour; a failed lookup for a minute.
pub struct RblCache {
    resolver: Resolver,
    runtime: tokio::runtime::Handle,
    shared: Arc<RblShared>,
}

/// What [`RblCache`] shares with its lookups in the background.
#[derive(Default)]
struct RblShared {
    answers: Mutex<HashMap<String, (Option<Ipv4Addr>, Instant)>>,
    in_flight: AtomicUsize,
}

impl RblShared {
    fn store(&self, name: String, answer: Option<Ipv4Addr>, ttl: Duration) {
        let Ok(mut answers) = self.answers.lock() else {
            return;
        };
        if answers.len() >= RBL_ENTRIES {
            answers.clear();
        }
        answers.insert(name, (answer, Instant::now() + ttl));
    }
}

/// Most `@rbl` lookups running at once.
pub const RBL_IN_FLIGHT: usize = 256;
/// Most names [`RblCache`] keeps.
pub const RBL_ENTRIES: usize = 100_000;

impl RblCache {
    /// A cache asking the system's resolvers, run on the current tokio
    /// runtime; `None` outside one or without a nameserver.
    pub fn system() -> Option<Self> {
        let runtime = tokio::runtime::Handle::try_current().ok()?;
        let resolver = Resolver::system()
            .map_err(|e| tracing::warn!(error = %e, "no DNS for @rbl; it matches nothing"))
            .ok()?;
        Some(Self::new(resolver, runtime))
    }

    /// A cache asking `resolver`, its lookups run on `runtime`.
    pub fn new(resolver: Resolver, runtime: tokio::runtime::Handle) -> Self {
        Self {
            resolver,
            runtime,
            shared: Arc::default(),
        }
    }
}

impl wafi_modsec::engine::dns::DnsResolver for RblCache {
    fn resolve_ipv4(&self, name: &str) -> Option<Ipv4Addr> {
        let now = Instant::now();
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let shared = &self.shared;
        {
            let answers = shared.answers.lock().ok()?;
            if let Some((answer, until)) = answers.get(&name)
                && now < *until
            {
                return *answer;
            }
        }
        // Asked once at a time: the slot is taken before the lookup starts,
        // and a full table of lookups asks nothing more.
        if shared.in_flight.fetch_add(1, Ordering::AcqRel) >= RBL_IN_FLIGHT {
            shared.in_flight.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        // A placeholder, so the requests before the answer do not ask again.
        shared.store(name.clone(), None, Duration::from_secs(10));
        let shared = Arc::clone(shared);
        let resolver = self.resolver.clone();
        self.runtime.spawn(async move {
            let answer = resolver.lookup_with_ttl(&name, A).await;
            let (ip, ttl) = match answer {
                Ok(records) => records
                    .into_iter()
                    .find_map(|(data, ttl)| match data {
                        Data::A(ip) => Some((Some(ip), ttl)),
                        _ => None,
                    })
                    .unwrap_or((None, 60)),
                Err(_) => (None, 60),
            };
            let ttl = Duration::from_secs(u64::from(ttl).clamp(60, 3600));
            shared.store(name, ip, ttl);
            shared.in_flight.fetch_sub(1, Ordering::AcqRel);
        });
        None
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

    fn answer_with_ttl(
        id: u16,
        name: &str,
        kind: u16,
        ttl: u32,
        records: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut out = id.to_be_bytes().to_vec();
        out.extend_from_slice(&0x8180u16.to_be_bytes());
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
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
        out
    }

    #[tokio::test]
    async fn caching_resolver_rotates_revalidates_and_survives_outage() {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let mode = Arc::new(AtomicUsize::new(0)); // 0=v1, 1=v2, 2=outage (silent)
        let queries = Arc::new(AtomicUsize::new(0));
        let m_clone = mode.clone();
        let q_clone = queries.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                if n < 18 {
                    continue;
                }
                q_clone.fetch_add(1, Ordering::SeqCst);
                let cur = m_clone.load(Ordering::SeqCst);
                if cur == 2 {
                    continue; // simulate DNS outage
                }
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                let (_, end_name) = read_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[end_name], buf[end_name + 1]]);
                let records = match (qtype, cur) {
                    (A, 0) => vec![(A, vec![10, 0, 0, 1]), (A, vec![10, 0, 0, 2])],
                    (A, 1) => vec![(A, vec![10, 0, 0, 99])],
                    _ => vec![],
                };
                let reply = answer_with_ttl(id, "svc.internal", qtype, 1, &records);
                let _ = udp.send_to(&reply, from).await;
            }
        });

        let resolver = Resolver::new(vec![addr])
            .with_timeout(Duration::from_millis(80))
            .with_attempts(1);
        let cache = CachingResolver::with_resolver(
            resolver,
            Duration::from_millis(80),
            Duration::from_secs(60),
            Duration::from_secs(30),
            None,
        );

        // Literal IP bypasses DNS entirely.
        assert_eq!(
            cache.resolve("127.0.0.1").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );
        assert_eq!(queries.load(Ordering::SeqCst), 0);

        // First lookup populates cache (A + AAAA = 2 UDP queries).
        let first = cache.resolve("svc.internal").await.unwrap();
        assert_eq!(
            first,
            vec![
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            ]
        );
        let q_after_miss = queries.load(Ordering::SeqCst);
        assert_eq!(q_after_miss, 2);

        // Second lookup is a fresh cache hit and rotates IPs without hitting DNS.
        let second = cache.resolve("svc.internal").await.unwrap();
        assert_eq!(
            second,
            vec![
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            ]
        );
        assert_eq!(queries.load(Ordering::SeqCst), q_after_miss);

        // Wait for fresh TTL (1s wire TTL clamped to max=60s? No, wire TTL is 1s!).
        // Wait: wire TTL is 1s -> use 1s wait? Better: test stale-while-revalidate
        // using a 0s wire TTL clamped to min_ttl (80ms)!
        mode.store(1, Ordering::SeqCst);
        // Force a 0-TTL entry test via a separate hostname to avoid 1s sleep.
        let udp2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr2 = udp2.local_addr().unwrap();
        let mode2 = Arc::new(AtomicUsize::new(0));
        let m2 = mode2.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = udp2.recv_from(&mut buf).await {
                if n < 18 {
                    continue;
                }
                let cur = m2.load(Ordering::SeqCst);
                if cur == 2 {
                    continue;
                }
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                let (_, end_name) = read_name(&buf[..n], 12).unwrap();
                let qtype = u16::from_be_bytes([buf[end_name], buf[end_name + 1]]);
                let records = match (qtype, cur) {
                    (A, 0) => vec![(A, vec![10, 1, 0, 1])],
                    (A, 1) => vec![(A, vec![10, 1, 0, 2])],
                    _ => vec![],
                };
                // ttl = 1s, max_ttl = 100ms in cache2 below!
                let reply = answer_with_ttl(id, "fast.internal", qtype, 1, &records);
                let _ = udp2.send_to(&reply, from).await;
            }
        });
        let cache2 = CachingResolver::with_resolver(
            Resolver::new(vec![addr2])
                .with_timeout(Duration::from_millis(60))
                .with_attempts(1),
            Duration::from_millis(50),
            Duration::from_millis(100),
            Duration::from_secs(30),
            None,
        );
        assert_eq!(
            cache2.resolve("fast.internal").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1))]
        );
        mode2.store(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(130)).await;
        // Stale hit returns old IP immediately while spawning background refresh!
        assert_eq!(
            cache2.resolve("fast.internal").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1))]
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        // Background refresh updated the cache to v2!
        assert_eq!(
            cache2.resolve("fast.internal").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2))]
        );

        // Simulate complete DNS outage + wait past fresh TTL -> still serves v2 from stale grace!
        mode2.store(2, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(130)).await;
        assert_eq!(
            cache2.resolve("fast.internal").await.unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2))]
        );
        let snap = cache2.snapshot();
        assert_eq!(snap.entries.len(), 1);
        assert!(snap.stale_hits >= 2);
    }

    /// `@rbl`'s cache: a name not known yet is not listed, and asked in the
    /// background; then it is answered from the cache, listed or not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rbl_cache_answers_after_asking_in_the_background() {
        use wafi_modsec::engine::dns::DnsResolver;
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (_, from) = udp.recv_from(&mut buf).await.unwrap();
                let id = u16::from_be_bytes([buf[0], buf[1]]);
                // The question's name, its labels read from offset 12.
                let mut at = 12;
                let mut labels = Vec::new();
                while buf[at] != 0 {
                    let len = usize::from(buf[at]);
                    labels.push(String::from_utf8_lossy(&buf[at + 1..at + 1 + len]).into_owned());
                    at += 1 + len;
                }
                let name = labels.join(".");
                let reply = if name == "2.0.0.127.zen.test" {
                    answer(id, &name, A, 0x8180, &[(A, vec![127, 0, 0, 4])])
                } else {
                    answer(id, &name, A, 0x8183, &[])
                };
                udp.send_to(&reply, from).await.unwrap();
            }
        });
        let resolver = Resolver::new(vec![addr]).with_timeout(Duration::from_secs(2));
        let cache = RblCache::new(resolver, tokio::runtime::Handle::current());
        let settled = |name: &str| {
            let name = name.to_string();
            let cache = &cache;
            async move {
                let first = cache.resolve_ipv4(&name);
                for _ in 0..200 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    let entry = cache.shared.answers.lock().unwrap().get(&name).copied();
                    if entry
                        .is_some_and(|(_, until)| until > Instant::now() + Duration::from_secs(30))
                    {
                        break;
                    }
                }
                (first, cache.resolve_ipv4(&name))
            }
        };
        assert_eq!(
            settled("2.0.0.127.zen.test").await,
            (None, Some(Ipv4Addr::new(127, 0, 0, 4)))
        );
        assert_eq!(settled("9.9.9.9.zen.test").await, (None, None));
        assert_eq!(cache.shared.in_flight.load(Ordering::Acquire), 0);
    }
}
