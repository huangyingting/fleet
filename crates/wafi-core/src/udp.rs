//! UDP proxies (`[[udp]]`): datagrams from clients forwarded to upstreams
//! (DNS, game servers, VoIP, syslog), replies sent back.
//!
//! * Sessions: one per client address, with its own upstream socket (so
//!   replies find their way back); closed after `idle_timeout_secs` without
//!   traffic either way; at most `max_sessions`, and `max_sessions_per_source`
//!   per client (IPv6 per /64). An idle session holds no buffer, so a flood
//!   of new sources (UDP sources are easily forged) costs little memory.
//! * Protection: bans and network bans (as for HTTP; the XDP filter drops
//!   them before they arrive, and caps each source's packet rate on these
//!   ports), throttles (their requests per second as packets per second),
//!   `packets_per_second_per_source` (IPv6 per /64), an allow list.
//! * Upstreams in turn, per new session.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use tokio::net::UdpSocket;

use crate::config::UdpProxy;
use crate::ext::Gateway;
use crate::security::ipset::{IpSet, client_key};

fn now_ms() -> u64 {
    crate::security::reputation::now_ms()
}

struct Session {
    upstream: Arc<UdpSocket>,
    /// Last datagram either way (Unix ms).
    last: AtomicU64,
}

/// A token bucket per source: packets per second.
struct Bucket {
    tokens: f64,
    at: Instant,
}

struct Listener {
    gw: Arc<Gateway>,
    config: UdpProxy,
    allow: Option<IpSet>,
    socket: Arc<UdpSocket>,
    sessions: DashMap<SocketAddr, Arc<Session>>,
    /// Sessions per source (IPv6 per /64).
    per_source: DashMap<IpAddr, usize>,
    buckets: DashMap<IpAddr, Bucket>,
    next: AtomicUsize,
    packets: wafi_common::metrics::IntCounterVec,
    active: wafi_common::metrics::IntGauge,
}

impl Listener {
    fn count(&self, result: &str) {
        self.packets
            .with_label_values(&[self.config.name.as_str(), result])
            .inc();
    }

    /// Whether a source may send another packet now.
    fn within_rate(&self, ip: IpAddr, per_second: u32) -> bool {
        if per_second == 0 {
            return true;
        }
        let rate = f64::from(per_second);
        let now = Instant::now();
        let mut bucket = self.buckets.entry(client_key(ip)).or_insert(Bucket {
            tokens: rate,
            at: now,
        });
        let elapsed = now.duration_since(bucket.at).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * rate).min(rate);
        bucket.at = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether a datagram from `client` goes on.
    fn admit(&self, client: SocketAddr) -> bool {
        let ip = client.ip().to_canonical();
        let security = &self.gw.app.security;
        if self.allow.as_ref().is_some_and(|a| !a.contains(ip)) {
            self.count("not_allowed");
            return false;
        }
        if security.client_ip.is_trusted(ip) {
            return true;
        }
        if security.state.banned(ip).is_some() {
            self.count("banned");
            return false;
        }
        let mut rate = self.config.packets_per_second_per_source;
        if let Some(throttle) = security.state.throttled(ip) {
            rate = match rate {
                0 => throttle.requests_per_second,
                r => r.min(throttle.requests_per_second),
            };
        }
        if !self.within_rate(ip, rate) {
            self.count("rate_limited");
            return false;
        }
        true
    }

    async fn session(self: &Arc<Self>, client: SocketAddr) -> Option<Arc<Session>> {
        if let Some(session) = self.sessions.get(&client) {
            return Some(session.clone());
        }
        if self.sessions.len() >= self.config.max_sessions {
            self.count("full");
            return None;
        }
        let source = client_key(client.ip().to_canonical());
        if self
            .per_source
            .get(&source)
            .is_some_and(|n| *n >= self.config.max_sessions_per_source)
        {
            self.count("full");
            return None;
        }
        let upstreams = &self.config.upstreams;
        let target = &upstreams[self.next.fetch_add(1, Ordering::Relaxed) % upstreams.len()];
        // Addresses need no lookup (a name is looked up per new session).
        let addr = match target.parse::<SocketAddr>() {
            Ok(addr) => addr,
            Err(_) => match tokio::net::lookup_host(target.as_str()).await {
                Ok(mut addrs) => addrs.next()?,
                Err(e) => {
                    tracing::warn!(udp = %self.config.name, upstream = %target, error = %e, "upstream does not resolve");
                    self.count("error");
                    return None;
                }
            },
        };
        let bind: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let upstream = match UdpSocket::bind(bind).await {
            Ok(socket) if socket.connect(addr).await.is_ok() => Arc::new(socket),
            _ => {
                self.count("error");
                return None;
            }
        };
        let session = Arc::new(Session {
            upstream,
            last: AtomicU64::new(now_ms()),
        });
        self.sessions.insert(client, session.clone());
        *self.per_source.entry(source).or_default() += 1;
        self.active.inc();
        // Replies back to the client, until the session idles out.
        let this = self.clone();
        let reader = session.clone();
        tokio::spawn(async move {
            let idle = Duration::from_secs(this.config.idle_timeout_secs.max(1));
            loop {
                match tokio::time::timeout(idle, reader.upstream.readable()).await {
                    Ok(Ok(())) => match receive(&reader.upstream) {
                        Some(Ok(reply)) => {
                            reader.last.store(now_ms(), Ordering::Relaxed);
                            if this.socket.send_to(&reply, client).await.is_ok() {
                                this.count("returned");
                            }
                        }
                        // Readiness that was not (it happens): wait again.
                        None => {}
                        // A port unreachable from the upstream, say: try
                        // again until idle.
                        Some(Err(_)) => tokio::time::sleep(Duration::from_millis(50)).await,
                    },
                    Ok(Err(_)) => tokio::time::sleep(Duration::from_millis(50)).await,
                    Err(_) => {
                        let quiet = now_ms().saturating_sub(reader.last.load(Ordering::Relaxed));
                        if quiet >= idle.as_millis() as u64 {
                            break;
                        }
                    }
                }
            }
            this.sessions.remove(&client);
            if let dashmap::Entry::Occupied(mut n) = this.per_source.entry(source) {
                *n.get_mut() -= 1;
                if *n.get() == 0 {
                    n.remove();
                }
            }
            this.active.dec();
        });
        Some(session)
    }
}

/// One datagram waiting on a socket, copied out of a per-thread buffer
/// (sessions hold none while they wait); `None` when nothing was there.
fn receive(socket: &UdpSocket) -> Option<std::io::Result<bytes::Bytes>> {
    thread_local! {
        static BUFFER: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0u8; 65_535]);
    }
    BUFFER.with_borrow_mut(|buf| match socket.try_recv(buf) {
        Ok(n) => Some(Ok(bytes::Bytes::copy_from_slice(&buf[..n]))),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => None,
        Err(e) => Some(Err(e)),
    })
}

/// Serve one `[[udp]]` listener until `stop`.
pub async fn serve(
    gw: Arc<Gateway>,
    config: UdpProxy,
    socket: UdpSocket,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let metrics = &gw.app.metrics;
    let allow = if config.allow.is_empty() {
        None
    } else {
        Some(IpSet::parse(config.allow.iter().map(String::as_str))?)
    };
    let listener = Arc::new(Listener {
        active: metrics
            .udp_sessions
            .with_label_values(&[config.name.as_str()]),
        packets: metrics.udp_packets.clone(),
        gw,
        allow,
        socket: Arc::new(socket),
        sessions: DashMap::new(),
        per_source: DashMap::new(),
        buckets: DashMap::new(),
        next: AtomicUsize::new(0),
        config,
    });
    tracing::info!(udp = %listener.config.name, listen = %listener.config.listen, "UDP proxy listening");
    // Full buckets need no memory.
    let sweeper = {
        let l = listener.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                let now = Instant::now();
                l.buckets
                    .retain(|_, b| now.duration_since(b.at) < Duration::from_secs(60));
            }
        })
    };
    let stopped = crate::edge::until_set(stop);
    tokio::pin!(stopped);
    let mut buf = vec![0u8; 65_535];
    loop {
        let (n, client) = tokio::select! {
            _ = &mut stopped => break,
            received = listener.socket.recv_from(&mut buf) => match received {
                Ok(received) => received,
                // ICMP errors surface here on some systems: keep serving.
                Err(_) => continue,
            },
        };
        if !listener.admit(client) {
            continue;
        }
        let Some(session) = listener.session(client).await else {
            continue;
        };
        session.last.store(now_ms(), Ordering::Relaxed);
        if session.upstream.send(&buf[..n]).await.is_ok() {
            listener.count("forwarded");
        } else {
            listener.count("error");
        }
    }
    sweeper.abort();
    tracing::info!(udp = %listener.config.name, "UDP proxy stopped");
    Ok(())
}
