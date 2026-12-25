//! Layer-4 proxies (`[[tcp]]`): hardened TCP listeners that forward connections
//! to upstreams for databases, SSH, message brokers, or TLS services by SNI.
//!
//! * TLS: raw bytes, terminated by the gateway (its certificates), or passed
//!   through untouched and routed by the ClientHello's SNI name.
//! * Inbound & outbound PROXY protocol: accepts v1/v2 from trusted proxies
//!   (zero-over-read so SNI peek and TLS accept work seamlessly) and emits
//!   outbound PROXY protocol v2 headers with the real client address.
//! * Protection: global FD budget guard, bans, allow list, per-IP connection
//!   caps and connection-rate limits, per-upstream bulkheads, passive circuit
//!   breakers, and TCP keepalive + Linux `TCP_USER_TIMEOUT` on both sockets.
//! * Relay: deadlock-free concurrent bidirectional relay with zero per-chunk
//!   allocations (on filter-less fast path), exact half-close (`SHUT_WR`),
//!   bounded `write_timeout_ms`, atomic-timestamp `idle_timeout_secs` watchdog,
//!   and hard `max_session_secs` deadlines.
//! * Reloads hand the listener over; open connections drain for `drain_secs`.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow, bail};
use bytes::Bytes;
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::bulkhead::{Bulkhead, BulkheadPermit, FdPermit};
use crate::config::{TcpLbPolicy, TcpProtocol, TcpProxy, TcpTls, host_port};
use crate::edge::ConnectionLimiter;
use crate::ext::{Gateway, StreamContext, StreamSession};
use crate::protocols::{CompiledProtocolPolicy, PreConnectOutcome, ProtocolInspector};
use crate::proxy_proto::ProxyHeader;
use crate::ratelimit::IpRateLimiter;
use crate::security::ipset::{IpSet, client_key};
use crate::upstream_pool::PoolPolicy;

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

fn now_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
}

struct TcpUpstream {
    spec: String,
    active: AtomicUsize,
    consecutive_failures: AtomicU32,
    circuit_open_until: AtomicU64,
    half_open_in_flight: AtomicBool,
    bulkhead: Option<Arc<Bulkhead>>,
}

struct HalfOpenProbeGuard<'a> {
    upstream: &'a TcpUpstream,
    active: bool,
}

impl Drop for HalfOpenProbeGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.upstream
                .half_open_in_flight
                .store(false, Ordering::Release);
        }
    }
}

impl TcpUpstream {
    fn new(spec: String, max_connections: usize) -> Arc<Self> {
        let bulkhead = (max_connections > 0)
            .then(|| Bulkhead::new(max_connections, Duration::ZERO, 1, false, 1));
        Arc::new(Self {
            spec,
            active: AtomicUsize::new(0),
            consecutive_failures: AtomicU32::new(0),
            circuit_open_until: AtomicU64::new(0),
            half_open_in_flight: AtomicBool::new(false),
            bulkhead,
        })
    }

    #[inline]
    fn active(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    #[inline]
    fn is_healthy(&self) -> bool {
        let until = self.circuit_open_until.load(Ordering::Acquire);
        until == 0 || (now_ms() >= until && !self.half_open_in_flight.load(Ordering::Acquire))
    }

    /// Enforce the circuit breaker's open window and limit half-open recovery
    /// to a single concurrent probe once the window expires.
    fn try_claim_attempt(&self) -> Option<HalfOpenProbeGuard<'_>> {
        let until = self.circuit_open_until.load(Ordering::Acquire);
        if until == 0 {
            return Some(HalfOpenProbeGuard {
                upstream: self,
                active: false,
            });
        }
        if now_ms() < until {
            return None;
        }
        self.half_open_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| HalfOpenProbeGuard {
                upstream: self,
                active: true,
            })
    }

    #[inline]
    fn has_capacity(&self) -> bool {
        self.bulkhead.as_ref().is_none_or(|b| b.has_capacity())
    }

    fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.circuit_open_until.store(0, Ordering::Release);
    }

    /// Record a connect failure. Returns `true` when the circuit newly opens.
    fn record_failure(&self, open_ms: u64, threshold: u32) -> bool {
        if open_ms == 0 {
            return false;
        }
        let fails = self.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;
        if fails < threshold.max(1) {
            return false;
        }
        self.consecutive_failures.store(0, Ordering::Relaxed);
        let now = now_ms();
        let until = now.saturating_add(open_ms);
        let prev = self.circuit_open_until.swap(until, Ordering::AcqRel);
        prev == 0 || now >= prev
    }
}

struct UpstreamSessionGuard {
    upstream: Arc<TcpUpstream>,
    _permit: Option<BulkheadPermit>,
}

impl UpstreamSessionGuard {
    fn acquire(upstream: Arc<TcpUpstream>, permit: Option<BulkheadPermit>) -> Self {
        upstream.active.fetch_add(1, Ordering::AcqRel);
        Self {
            upstream,
            _permit: permit,
        }
    }
}

impl Drop for UpstreamSessionGuard {
    fn drop(&mut self) {
        self.upstream.active.fetch_sub(1, Ordering::AcqRel);
    }
}

struct UpstreamPool {
    upstreams: Vec<Arc<TcpUpstream>>,
    next: AtomicUsize,
    lb: TcpLbPolicy,
}

impl UpstreamPool {
    fn new(
        specs: &[String],
        lb: TcpLbPolicy,
        max_upstream_connections: usize,
        shared: &mut HashMap<String, Arc<TcpUpstream>>,
    ) -> Self {
        let upstreams = specs
            .iter()
            .map(|s| {
                shared
                    .entry(s.clone())
                    .or_insert_with(|| TcpUpstream::new(s.clone(), max_upstream_connections))
                    .clone()
            })
            .collect();
        Self {
            upstreams,
            next: AtomicUsize::new(0),
            lb,
        }
    }

    fn is_empty(&self) -> bool {
        self.upstreams.is_empty()
    }

    /// Ordered candidate list honoring health, circuit-breaker open windows,
    /// per-upstream bulkhead capacity, and the configured LB policy. Actively
    /// open circuits (`now < circuit_open_until`) are strictly excluded until
    /// their open window expires for a bounded half-open probe.
    fn ordered(&self, client_ip: IpAddr) -> Vec<Arc<TcpUpstream>> {
        let n = self.upstreams.len();
        if n == 0 {
            return Vec::new();
        }
        let mut ready: Vec<usize> = Vec::with_capacity(n);
        let mut busy_healthy: Vec<usize> = Vec::new();
        for (i, u) in self.upstreams.iter().enumerate() {
            if u.is_healthy() {
                if u.has_capacity() {
                    ready.push(i);
                } else {
                    busy_healthy.push(i);
                }
            }
        }

        let mut out = Vec::with_capacity(ready.len() + busy_healthy.len());
        if !ready.is_empty() {
            self.append_ordered(&ready, client_ip, &mut out);
        }
        if !busy_healthy.is_empty() {
            self.append_ordered(&busy_healthy, client_ip, &mut out);
        }
        out
    }

    fn append_ordered(
        &self,
        indices: &[usize],
        client_ip: IpAddr,
        out: &mut Vec<Arc<TcpUpstream>>,
    ) {
        let len = indices.len();
        if len == 0 {
            return;
        }
        match self.lb {
            TcpLbPolicy::First => {
                for &i in indices {
                    out.push(self.upstreams[i].clone());
                }
            }
            TcpLbPolicy::RoundRobin => {
                let start = self.next.fetch_add(1, Ordering::Relaxed) % len;
                for k in 0..len {
                    out.push(self.upstreams[indices[(start + k) % len]].clone());
                }
            }
            TcpLbPolicy::LeastConn => {
                let start = self.next.fetch_add(1, Ordering::Relaxed);
                let mut ranked: Vec<(usize, usize, usize)> = (0..len)
                    .map(|k| {
                        let idx = indices[(start + k) % len];
                        (self.upstreams[idx].active(), k, idx)
                    })
                    .collect();
                ranked.sort_unstable();
                for (_, _, idx) in ranked {
                    out.push(self.upstreams[idx].clone());
                }
            }
            TcpLbPolicy::IpHash => {
                // Rendezvous (Highest Random Weight) hashing against stable
                // upstream identities so an unrelated busy/tripped peer does
                // not remap clients belonging to other backends.
                let mut ranked: Vec<(u64, usize)> = indices
                    .iter()
                    .map(|&idx| (rendezvous_score(client_ip, &self.upstreams[idx].spec), idx))
                    .collect();
                ranked.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                for (_, idx) in ranked {
                    out.push(self.upstreams[idx].clone());
                }
            }
        }
    }
}

fn rendezvous_score(ip: IpAddr, spec: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    let mix = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x100000001b3);
        }
    };
    match ip.to_canonical() {
        IpAddr::V4(v4) => mix(&mut h, &v4.octets()),
        IpAddr::V6(v6) => mix(&mut h, &v6.octets()),
    }
    mix(&mut h, b"|");
    mix(&mut h, spec.as_bytes());
    // Final avalanching mix (SplitMix64) for uniform ordering.
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58476d1ce4e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d049bb133111eb);
    h ^ (h >> 31)
}

struct Listener {
    gw: Arc<Gateway>,
    proxy: TcpProxy,
    bound_addr: SocketAddr,
    allow: IpSet,
    trusted_proxies: IpSet,
    limiter: Arc<ConnectionLimiter>,
    ip_limiter: Option<IpRateLimiter>,
    /// TLS termination (ALPN cleared: no HTTP here).
    tls: Option<tokio_rustls::TlsAcceptor>,
    /// TLS to upstreams with settings (client certificate, private CA).
    upstream_tls: Option<crate::upstream_tls::TlsClients>,
    default_pool: UpstreamPool,
    route_pools: BTreeMap<String, UpstreamPool>,
    socket_policy: PoolPolicy,
    protocol_policy: Option<Arc<CompiledProtocolPolicy>>,
}

impl Listener {
    fn pool_for(&self, route_key: Option<&str>) -> Option<&UpstreamPool> {
        if self.proxy.tls == TcpTls::Passthrough {
            if let Some(name) = route_key {
                if let Some(pool) = self.route_pools.get(name) {
                    return Some(pool);
                }
                if let Some((_, rest)) = name.split_once('.')
                    && let Some(pool) = self.route_pools.get(&format!("*.{rest}"))
                {
                    return Some(pool);
                }
            }
            return (!self.default_pool.is_empty()).then_some(&self.default_pool);
        }
        if self.proxy.protocol == TcpProtocol::Postgres {
            if let Some(db) = route_key
                && let Some(pool) = self.route_pools.get(db)
            {
                return Some(pool);
            }
            return (!self.default_pool.is_empty()).then_some(&self.default_pool);
        }
        (!self.default_pool.is_empty()).then_some(&self.default_pool)
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct TcpUpstreamSnapshot {
    pub spec: String,
    pub active: usize,
    pub healthy: bool,
    pub consecutive_failures: u32,
    pub bulkhead_in_flight: Option<usize>,
    pub bulkhead_limit: Option<usize>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TcpPoolSnapshot {
    pub route: String,
    pub upstreams: Vec<TcpUpstreamSnapshot>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TcpListenerSnapshot {
    pub name: String,
    pub listen: String,
    pub protocol: String,
    pub lb: String,
    pub pools: Vec<TcpPoolSnapshot>,
}

/// Live registry of active L4 TCP listeners for `/admin/v1/debug/tcp`.
#[derive(Default)]
pub struct TcpRegistry {
    listeners: RwLock<Vec<Weak<Listener>>>,
}

impl TcpRegistry {
    fn register(&self, listener: &Arc<Listener>) {
        let mut guard = self.listeners.write().expect("tcp registry lock");
        guard.retain(|w| w.strong_count() > 0);
        guard.push(Arc::downgrade(listener));
    }

    fn unregister(&self, listener: &Arc<Listener>) {
        let mut guard = self.listeners.write().expect("tcp registry lock");
        guard.retain(|w| {
            w.upgrade()
                .is_some_and(|existing| !Arc::ptr_eq(&existing, listener))
        });
    }

    pub fn snapshot(&self) -> Vec<TcpListenerSnapshot> {
        let guard = self.listeners.read().expect("tcp registry lock");
        let mut out = Vec::new();
        for weak in guard.iter() {
            let Some(l) = weak.upgrade() else {
                continue;
            };
            let mut pools = Vec::new();
            if !l.default_pool.is_empty() {
                pools.push(TcpPoolSnapshot {
                    route: "*".into(),
                    upstreams: l.default_pool.snapshot(),
                });
            }
            for (route, pool) in &l.route_pools {
                pools.push(TcpPoolSnapshot {
                    route: route.clone(),
                    upstreams: pool.snapshot(),
                });
            }
            out.push(TcpListenerSnapshot {
                name: l.proxy.name.clone(),
                listen: l.bound_addr.to_string(),
                protocol: l.proxy.protocol.as_str().into(),
                lb: format!("{:?}", l.proxy.lb).to_ascii_lowercase(),
                pools,
            });
        }
        out
    }
}

impl UpstreamPool {
    fn snapshot(&self) -> Vec<TcpUpstreamSnapshot> {
        self.upstreams
            .iter()
            .map(|u| TcpUpstreamSnapshot {
                spec: u.spec.clone(),
                active: u.active(),
                healthy: u.is_healthy(),
                consecutive_failures: u.consecutive_failures.load(Ordering::Relaxed),
                bulkhead_in_flight: u.bulkhead.as_ref().map(|b| b.in_flight()),
                bulkhead_limit: u.bulkhead.as_ref().map(|b| b.limit()),
            })
            .collect()
    }
}

/// Serve one `[[tcp]]` listener until `stop` turns true, then let open
/// connections go on for `drain_secs`.
pub async fn serve(
    gw: Arc<Gateway>,
    proxy: TcpProxy,
    listener: std::net::TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let tls = match (proxy.tls, tls) {
        (TcpTls::Terminate, Some(config)) => {
            let mut config = (*config).clone();
            config.alpn_protocols.clear();
            Some(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
        }
        (TcpTls::Terminate, None) => bail!("tcp {}: TLS termination without [tls]", proxy.name),
        _ => None,
    };
    let app = &gw.app;
    let trusted = IpSet::parse(app.config.edge.trusted_proxies.iter().map(String::as_str))?;
    let refused = app
        .metrics
        .tcp_connections
        .with_label_values(&[proxy.name.as_str(), "limit"]);
    let socket_policy = PoolPolicy {
        tcp_keepalive: (proxy.tcp_keepalive_secs > 0)
            .then(|| Duration::from_secs(proxy.tcp_keepalive_secs)),
        tcp_user_timeout: (proxy.tcp_user_timeout_ms > 0)
            .then(|| Duration::from_millis(proxy.tcp_user_timeout_ms)),
        ..PoolPolicy::default()
    };
    let upstream_tls = proxy
        .upstream_tls
        .settings()
        .map(|t| {
            crate::upstream_tls::TlsClients::new_with_policy(
                t,
                Duration::from_millis(proxy.connect_timeout_ms),
                socket_policy,
                (proxy.write_timeout_ms > 0).then(|| Duration::from_millis(proxy.write_timeout_ms)),
            )
        })
        .transpose()
        .with_context(|| format!("tcp {}", proxy.name))?;
    let mut shared_upstreams: HashMap<String, Arc<TcpUpstream>> = HashMap::new();
    let default_pool = UpstreamPool::new(
        &proxy.upstreams,
        proxy.lb,
        proxy.max_upstream_connections,
        &mut shared_upstreams,
    );
    let route_pools = proxy
        .routes
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                UpstreamPool::new(
                    v,
                    proxy.lb,
                    proxy.max_upstream_connections,
                    &mut shared_upstreams,
                ),
            )
        })
        .collect();
    let ip_limiter = (proxy.connections_per_minute_per_ip > 0)
        .then(|| IpRateLimiter::new(proxy.connections_per_minute_per_ip));
    let protocol_policy = (proxy.protocol != TcpProtocol::Raw).then(|| {
        CompiledProtocolPolicy::compile_with_routes(
            &proxy.name,
            proxy.protocol,
            &proxy.protocol_policy,
            !proxy.routes.is_empty(),
        )
    });
    let listener = tokio::net::TcpListener::from_std(listener)?;
    let bound_addr = listener.local_addr()?;
    // When `accept_proxy_protocol` is enabled, `connection()` recovers the real
    // client IP before checking connection limits, so clients that happen to
    // fall inside a broad `trusted_proxies` range must not be exempted.
    let limiter_exempt = if proxy.accept_proxy_protocol {
        IpSet::default()
    } else {
        trusted.clone()
    };
    let state = Arc::new(Listener {
        upstream_tls,
        bound_addr,
        allow: IpSet::parse(proxy.allow.iter().map(String::as_str))?,
        trusted_proxies: trusted,
        limiter: ConnectionLimiter::new(
            proxy.max_connections,
            proxy.max_connections_per_ip,
            limiter_exempt,
            refused,
        ),
        ip_limiter,
        gw: gw.clone(),
        tls,
        default_pool,
        route_pools,
        socket_policy,
        protocol_policy,
        proxy,
    });
    app.tcp_registry.register(&state);
    let name = state.proxy.name.clone();
    tracing::info!(tcp = %name, listen = %bound_addr, "serving TCP");
    let mut connections = tokio::task::JoinSet::new();
    let stopped = crate::edge::until_set(stop);
    tokio::pin!(stopped);
    let mut sweep = tokio::time::interval(Duration::from_secs(30));
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            _ = sweep.tick(), if state.ip_limiter.is_some() => {
                if let Some(lim) = &state.ip_limiter {
                    lim.sweep();
                }
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        tracing::warn!(tcp = %name, error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                if app.rss_guard.is_overloaded() {
                    app.rss_guard.record_shed();
                    app.metrics
                        .tcp_connections
                        .with_label_values(&[name.as_str(), "rss_shed"])
                        .inc();
                    drop(tcp);
                    continue;
                }
                let Some(fd_permit) = app.fd_budget.try_acquire(2) else {
                    app.metrics
                        .fd_rejected
                        .with_label_values(&[name.as_str()])
                        .inc();
                    app.metrics
                        .tcp_connections
                        .with_label_values(&[name.as_str(), "fd_limit"])
                        .inc();
                    drop(tcp);
                    continue;
                };
                let state = state.clone();
                connections.spawn(async move {
                    let outcome = connection(&state, tcp, peer, fd_permit).await;
                    let label = match &outcome {
                        Ok(label) => *label,
                        Err(e) => {
                            tracing::debug!(tcp = %state.proxy.name, %peer, error = %format!("{e:#}"), "TCP connection ended");
                            "error"
                        }
                    };
                    state
                        .gw
                        .app
                        .metrics
                        .tcp_connections
                        .with_label_values(&[state.proxy.name.as_str(), label])
                        .inc();
                });
            }
        }
    }
    app.tcp_registry.unregister(&state);
    drop(listener);
    let drain = Duration::from_secs(state.proxy.drain_secs);
    tracing::info!(tcp = %name, open = connections.len(), "TCP listener stopped; draining");
    if tokio::time::timeout(drain, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tracing::warn!(tcp = %name, left = connections.len(), "TCP drain time over; closing connections");
        connections.abort_all();
    }
    Ok(())
}

/// One connection, to its end; returns the outcome for metrics.
async fn connection(
    state: &Arc<Listener>,
    mut tcp: TcpStream,
    peer: SocketAddr,
    _fd_permit: FdPermit,
) -> anyhow::Result<&'static str> {
    let app = &state.gw.app;
    let proxy = &state.proxy;
    crate::upstream_pool::configure_tcp_socket(&tcp, state.socket_policy);

    let handshake = Duration::from_millis(app.config.edge.tls_handshake_timeout_ms);
    let mut local = tcp.local_addr()?;
    let peer_ip = peer.ip().to_canonical();
    let mut client_addr = SocketAddr::new(peer_ip, peer.port());
    let mut proxied = false;

    // Inbound PROXY protocol v1/v2 (only accepted from configured trusted proxies).
    if proxy.accept_proxy_protocol {
        if !state.trusted_proxies.contains(peer_ip) {
            return Ok("untrusted_proxy_protocol");
        }
        match tokio::time::timeout(handshake, crate::proxy_proto::read_header(&mut tcp)).await {
            Ok(Ok(ProxyHeader::Proxied {
                client,
                destination,
            })) => {
                client_addr = SocketAddr::new(client.ip().to_canonical(), client.port());
                local = destination;
                proxied = true;
            }
            Ok(Ok(ProxyHeader::Local)) => {}
            Ok(Err(e)) => {
                tracing::debug!(tcp = %proxy.name, %peer, error = %format!("{e:#}"), "invalid inbound PROXY header");
                return Ok("bad_proxy_protocol");
            }
            Err(_) => return Ok("bad_proxy_protocol"),
        }
    }

    let ip = client_addr.ip().to_canonical();
    if !app.security.client_ip.is_trusted(ip) && app.security.state.banned(ip).is_some() {
        return Ok("banned");
    }
    if !proxy.allow.is_empty() && !state.allow.contains(ip) {
        return Ok("not_allowed");
    }
    // Only exempt non-proxied direct peers matching `trusted_proxies`; once
    // PROXY protocol recovers a real client IP, enforce rate limits on it even
    // if it falls inside a broad proxy CIDR.
    let exempt_rate_limit = !proxied && state.trusted_proxies.contains(ip);
    if let Some(ip_limiter) = &state.ip_limiter
        && !exempt_rate_limit
        && ip_limiter.check(client_key(ip)).is_err()
    {
        return Ok("rate_limited");
    }
    let Some(_guard) = state.limiter.try_acquire(client_key(ip)) else {
        return Ok("limit");
    };

    // Where it goes: passthrough routes by the name in the ClientHello,
    // read without consuming it. Protocol-aware listeners resolve their pool
    // after optional pre-connect handshake inspection (e.g., Postgres DB name).
    let mut server_name = None;
    let passthrough_pool = match proxy.tls {
        TcpTls::Passthrough => {
            let hello = tokio::time::timeout(handshake, crate::security::ja4::peek_hello(&tcp))
                .await
                .ok()
                .flatten();
            server_name = hello.as_deref().and_then(crate::security::ja4::server_name);
            match state.pool_for(server_name.as_deref()) {
                Some(pool) => Some(pool),
                None => return Ok("no_route"),
            }
        }
        _ => None,
    };

    let mut client: Box<dyn Io> = match &state.tls {
        Some(acceptor) => {
            let stream = tokio::time::timeout(handshake, acceptor.accept(tcp))
                .await
                .context("TLS handshake timed out")??;
            if proxy.require_client_cert && stream.get_ref().1.peer_certificates().is_none() {
                return Ok("no_client_cert");
            }
            server_name = stream.get_ref().1.server_name().map(str::to_string);
            Box::new(stream)
        }
        None => Box::new(tcp),
    };

    // Optional protocol-aware pre-connect inspection (Postgres StartupMessage /
    // SSLRequest, SSH-2.0 banner). Runs before upstream dial so disallowed
    // peers never consume backend sockets and Postgres can route by database.
    let mut protocol_route: Option<String> = None;
    let mut prefetched = Bytes::new();
    let mut inspector: Option<Box<dyn ProtocolInspector>> = None;
    if let Some(policy) = &state.protocol_policy {
        match crate::protocols::pre_connect(
            &mut client,
            client_addr,
            policy.clone(),
            crate::protocols::ProtocolMetrics::from_metrics(&app.metrics),
            handshake,
        )
        .await?
        {
            PreConnectOutcome::Continue {
                route_key,
                prefetched: bytes,
                inspector: insp,
            } => {
                protocol_route = route_key;
                prefetched = bytes;
                inspector = Some(insp);
            }
            PreConnectOutcome::Blocked(outcome) => return Ok(outcome),
        }
    }

    let pool = match passthrough_pool {
        Some(p) => p,
        None => match state.pool_for(protocol_route.as_deref()) {
            Some(p) => p,
            None => return Ok("no_route"),
        },
    };

    let ctx = StreamContext {
        listener: proxy.name.clone(),
        client: client_addr,
        local,
        server_name,
    };
    let mut sessions: Vec<Box<dyn StreamSession>> = Vec::new();
    for filter in state.gw.stream_filters(&proxy.name) {
        let mut session = filter
            .begin(&ctx)
            .with_context(|| format!("stream filter {}", filter.name()))?;
        if !session.connect().await? {
            return Ok("refused_by_filter");
        }
        sessions.push(session);
    }

    let (mut upstream, _up_guard) = match connect_pool(state, pool, ctx.client, local).await {
        ConnectResult::Connected(stream, guard) => (stream, guard),
        ConnectResult::Saturated => return Ok("upstream_saturated"),
        ConnectResult::Unavailable => return Ok("upstream_unavailable"),
    };

    if !prefetched.is_empty() {
        match write_with_timeout(&mut upstream, &prefetched, write_timeout_opt(proxy)).await {
            Ok(()) => {
                app.metrics
                    .tcp_bytes
                    .with_label_values(&[proxy.name.as_str(), "upstream"])
                    .inc_by(prefetched.len() as u64);
            }
            Err(RelayError::WriteTimeout) => return Ok("write_timeout"),
            Err(RelayError::Io(e)) => return Err(e),
        }
    }

    let active = app
        .metrics
        .tcp_active
        .with_label_values(&[proxy.name.as_str()]);
    active.inc();
    let started = Instant::now();
    let outcome = match inspector {
        Some(insp) if !insp.is_passthrough() => {
            relay_protocol(state, client, upstream, insp, &mut sessions).await
        }
        _ if sessions.is_empty() => relay_direct(state, client, upstream).await,
        _ => relay_filtered(state, client, upstream, &mut sessions).await,
    };
    active.dec();
    app.metrics
        .tcp_session_duration
        .with_label_values(&[proxy.name.as_str()])
        .observe(started.elapsed().as_secs_f64());
    outcome
}

/// The upstreams for a passthrough connection's name: an exact route, a
/// wildcard one, or the default list.
#[cfg(test)]
fn route<'a>(proxy: &'a TcpProxy, name: Option<&str>) -> Option<&'a [String]> {
    if let Some(name) = name {
        if let Some(list) = proxy.routes.get(name) {
            return Some(list);
        }
        if let Some((_, rest)) = name.split_once('.')
            && let Some(list) = proxy.routes.get(&format!("*.{rest}"))
        {
            return Some(list);
        }
    }
    (!proxy.upstreams.is_empty()).then_some(proxy.upstreams.as_slice())
}

enum ConnectResult {
    Connected(Box<dyn Io>, UpstreamSessionGuard),
    Saturated,
    Unavailable,
}

/// Connect to the ordered upstreams from `pool`, honoring per-upstream
/// bulkheads, half-open probe bounds, pending-dial `least_conn` accounting,
/// and passive circuit-breaker failures.
async fn connect_pool(
    state: &Listener,
    pool: &UpstreamPool,
    client: SocketAddr,
    local: SocketAddr,
) -> ConnectResult {
    let proxy = &state.proxy;
    let candidates = pool.ordered(client.ip());
    let mut saw_saturated = false;
    let mut attempted_any = false;
    for up in candidates {
        let Some(_probe_guard) = up.try_claim_attempt() else {
            continue;
        };
        let permit = match &up.bulkhead {
            Some(bh) => match bh.try_acquire() {
                Ok(p) => Some(p),
                Err(_) => {
                    saw_saturated = true;
                    continue;
                }
            },
            None => None,
        };
        attempted_any = true;
        // Reserve the active slot before dialing so `least_conn` accounts for
        // slow in-flight connects immediately (automatically decremented on
        // error or cancellation via `Drop`).
        let guard = UpstreamSessionGuard::acquire(up.clone(), permit);
        match connect_one(state, &up.spec, client, local).await {
            Ok(stream) => {
                up.record_success();
                return ConnectResult::Connected(stream, guard);
            }
            Err(e) => {
                drop(guard);
                if up.record_failure(proxy.circuit_open_ms, proxy.circuit_consecutive_failures) {
                    state
                        .gw
                        .app
                        .metrics
                        .tcp_upstream_trips
                        .with_label_values(&[proxy.name.as_str(), up.spec.as_str()])
                        .inc();
                }
                tracing::warn!(
                    tcp = %proxy.name,
                    upstream = %up.spec,
                    error = %format!("{e:#}"),
                    "upstream unavailable"
                );
            }
        }
    }
    if saw_saturated && !attempted_any {
        ConnectResult::Saturated
    } else {
        ConnectResult::Unavailable
    }
}

async fn connect_one(
    state: &Listener,
    spec: &str,
    client: SocketAddr,
    local: SocketAddr,
) -> anyhow::Result<Box<dyn Io>> {
    let proxy = &state.proxy;
    let (host, port) = host_port(spec).ok_or_else(|| anyhow!("not host:port"))?;
    let timeout = Duration::from_millis(proxy.connect_timeout_ms);
    let deadline = Instant::now() + timeout;
    let addrs = tokio::time::timeout(timeout, state.gw.app.dns_cache.resolve_addr(host, port))
        .await
        .context("DNS resolution timed out")?
        .with_context(|| format!("resolving {host}:{port}"))?;
    let mut tcp = None;
    let mut last_err = None;
    for addr in addrs {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            bail!("connecting timed out");
        };
        match tokio::time::timeout(remaining, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                tcp = Some(stream);
                break;
            }
            Ok(Err(e)) => last_err = Some(anyhow::Error::from(e)),
            Err(_) => bail!("connecting timed out"),
        }
    }
    let mut tcp = match tcp {
        Some(s) => s,
        None => return Err(last_err.unwrap_or_else(|| anyhow!("no upstream addresses"))),
    };
    crate::upstream_pool::configure_tcp_socket(&tcp, state.socket_policy);
    if proxy.proxy_protocol {
        let hdr = proxy_v2(client, local);
        write_with_timeout(&mut tcp, &hdr, write_timeout_opt(proxy)).await?;
    }
    if !proxy.upstream_tls.enabled() {
        return Ok(Box::new(tcp));
    }
    let name =
        rustls::pki_types::ServerName::try_from(host.to_string()).context("upstream name")?;
    let config = match &state.upstream_tls {
        Some(clients) => clients.current().tcp.clone(),
        None => upstream_tls()?,
    };
    let handshake = Duration::from_millis(state.gw.app.config.edge.tls_handshake_timeout_ms);
    let stream = tokio::time::timeout(
        handshake,
        tokio_rustls::TlsConnector::from(config).connect(name, tcp),
    )
    .await
    .context("upstream TLS handshake timed out")?
    .context("TLS to the upstream")?;
    Ok(Box::new(stream))
}

fn upstream_tls() -> anyhow::Result<Arc<rustls::ClientConfig>> {
    static CONFIG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    if let Some(config) = CONFIG.get() {
        return Ok(config.clone());
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())?;
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(CONFIG.get_or_init(|| Arc::new(config)).clone())
}

/// A PROXY protocol v2 header (TCP over IPv4 or IPv6).
pub fn proxy_v2(client: SocketAddr, local: SocketAddr) -> Vec<u8> {
    let mut out = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    out.push(0x21); // version 2, PROXY
    let (client, local) = match (client.ip().to_canonical(), local.ip().to_canonical()) {
        (IpAddr::V4(c), IpAddr::V4(l)) => {
            out.push(0x11);
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&c.octets());
            out.extend_from_slice(&l.octets());
            (client.port(), local.port())
        }
        (c, l) => {
            let v6 = |ip: IpAddr| match ip {
                IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                IpAddr::V6(v6) => v6,
            };
            out.push(0x21);
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&v6(c).octets());
            out.extend_from_slice(&v6(l).octets());
            (client.port(), local.port())
        }
    };
    out.extend_from_slice(&client.to_be_bytes());
    out.extend_from_slice(&local.to_be_bytes());
    out
}

#[inline]
fn write_timeout_opt(proxy: &TcpProxy) -> Option<Duration> {
    (proxy.write_timeout_ms > 0).then(|| Duration::from_millis(proxy.write_timeout_ms))
}

#[inline]
fn relay_buf_size(proxy: &TcpProxy) -> usize {
    proxy.relay_buffer_bytes.clamp(4 * 1024, 256 * 1024)
}

enum RelayError {
    WriteTimeout,
    Io(anyhow::Error),
}

async fn write_with_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    timeout_opt: Option<Duration>,
) -> std::result::Result<(), RelayError> {
    match timeout_opt {
        Some(limit) => match tokio::time::timeout(limit, writer.write_all(data)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(RelayError::Io(e.into())),
            Err(_) => Err(RelayError::WriteTimeout),
        },
        None => writer
            .write_all(data)
            .await
            .map_err(|e| RelayError::Io(e.into())),
    }
}

impl From<RelayError> for anyhow::Error {
    fn from(e: RelayError) -> Self {
        match e {
            RelayError::WriteTimeout => anyhow!("write timed out"),
            RelayError::Io(err) => err,
        }
    }
}

/// Lazy idle watchdog: sleeps until `last_activity + idle` without resetting
/// the Tokio timer wheel on every data chunk.
async fn idle_watchdog(start: Instant, last_activity_ms: &AtomicU64, idle: Duration) {
    let idle_ms = idle.as_millis() as u64;
    if idle_ms == 0 {
        std::future::pending::<()>().await;
        return;
    }
    let sleep = tokio::time::sleep(idle);
    tokio::pin!(sleep);
    loop {
        sleep.as_mut().await;
        let now = start.elapsed().as_millis() as u64;
        let last = last_activity_ms.load(Ordering::Relaxed);
        let elapsed = now.saturating_sub(last);
        if elapsed >= idle_ms {
            return;
        }
        let rem = Duration::from_millis(idle_ms - elapsed);
        sleep.as_mut().reset(tokio::time::Instant::now() + rem);
    }
}

async fn max_session_deadline(max_secs: u64) {
    if max_secs == 0 {
        std::future::pending::<()>().await;
    } else {
        tokio::time::sleep(Duration::from_secs(max_secs)).await;
    }
}

async fn pump_one<R, W>(
    mut reader: R,
    mut writer: W,
    buf_len: usize,
    write_to: Option<Duration>,
    start: Instant,
    activity: &AtomicU64,
    counter: wafi_common::metrics::IntCounter,
) -> std::result::Result<(), RelayError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; buf_len];
    loop {
        let n = reader
            .read(&mut buf)
            .await
            .map_err(|e| RelayError::Io(e.into()))?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        activity.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
        write_with_timeout(&mut writer, &buf[..n], write_to).await?;
        activity.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
        counter.inc_by(n as u64);
    }
}

async fn relay_split_direct<CR, CW, UR, UW>(
    state: &Listener,
    client_read: CR,
    client_write: CW,
    upstream_read: UR,
    upstream_write: UW,
    start: Instant,
    last_activity_ms: AtomicU64,
) -> anyhow::Result<&'static str>
where
    CR: AsyncRead + Unpin,
    CW: AsyncWrite + Unpin,
    UR: AsyncRead + Unpin,
    UW: AsyncWrite + Unpin,
{
    let metrics = &state.gw.app.metrics;
    let name = state.proxy.name.as_str();
    let sent_up = metrics.tcp_bytes.with_label_values(&[name, "upstream"]);
    let sent_down = metrics.tcp_bytes.with_label_values(&[name, "downstream"]);
    let idle = Duration::from_secs(state.proxy.idle_timeout_secs);
    let write_to = write_timeout_opt(&state.proxy);
    let buf_len = relay_buf_size(&state.proxy);
    let max_session = state.proxy.max_session_secs;

    let c2u = pump_one(
        client_read,
        upstream_write,
        buf_len,
        write_to,
        start,
        &last_activity_ms,
        sent_up,
    );
    let u2c = pump_one(
        upstream_read,
        client_write,
        buf_len,
        write_to,
        start,
        &last_activity_ms,
        sent_down,
    );

    let max_deadline = async {
        if max_session == 0 {
            std::future::pending::<()>().await;
        } else {
            let rem = Duration::from_secs(max_session).saturating_sub(start.elapsed());
            tokio::time::sleep(rem).await;
        }
    };

    tokio::select! {
        res = async { tokio::try_join!(c2u, u2c) } => match res {
            Ok(((), ())) => Ok("completed"),
            Err(RelayError::WriteTimeout) => {
                tracing::debug!(tcp = %name, "TCP write timed out");
                Ok("write_timeout")
            }
            Err(RelayError::Io(e)) => Err(e),
        },
        _ = idle_watchdog(start, &last_activity_ms, idle) => {
            tracing::debug!(tcp = %name, "idle connection closed");
            Ok("idle_timeout")
        }
        _ = max_deadline => {
            tracing::debug!(tcp = %name, "max session duration reached");
            Ok("max_session")
        }
    }
}

/// Zero-allocation, deadlock-free concurrent bidirectional relay used whenever
/// no stream filters or protocol inspectors are active.
async fn relay_direct(
    state: &Listener,
    client: Box<dyn Io>,
    upstream: Box<dyn Io>,
) -> anyhow::Result<&'static str> {
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    relay_split_direct(
        state,
        client_read,
        client_write,
        upstream_read,
        upstream_write,
        Instant::now(),
        AtomicU64::new(0),
    )
    .await
}

/// Protocol-aware L4.5 relay for PostgreSQL, MySQL, Redis, and SSH.
/// Automatically promotes to zero-overhead concurrent [`relay_split_direct`]
/// once `inspector.is_passthrough()` turns true (e.g., SSH after banner audit
/// or TLS-upgraded database streams) when no wasm stream filters are attached.
async fn relay_protocol(
    state: &Listener,
    client: Box<dyn Io>,
    upstream: Box<dyn Io>,
    mut inspector: Box<dyn ProtocolInspector>,
    sessions: &mut [Box<dyn StreamSession>],
) -> anyhow::Result<&'static str> {
    let metrics = &state.gw.app.metrics;
    let name = state.proxy.name.as_str();
    let sent_up = metrics.tcp_bytes.with_label_values(&[name, "upstream"]);
    let sent_down = metrics.tcp_bytes.with_label_values(&[name, "downstream"]);
    let idle = Duration::from_secs(state.proxy.idle_timeout_secs);
    let write_to = write_timeout_opt(&state.proxy);
    let buf_len = relay_buf_size(&state.proxy);
    let max_session = state.proxy.max_session_secs;

    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let mut from_client = vec![0u8; buf_len];
    let mut from_upstream = vec![0u8; buf_len];
    let (mut client_open, mut upstream_open) = (true, true);
    let start = Instant::now();
    let last_activity_ms = AtomicU64::new(0);
    let mut promote = false;

    let inner = async {
        while client_open || upstream_open {
            if sessions.is_empty() && inspector.is_passthrough() && client_open && upstream_open {
                promote = true;
                return Ok("promote");
            }
            tokio::select! {
                read = client_read.read(&mut from_client), if client_open => {
                    let n = read?;
                    let end = n == 0;
                    client_open = !end;
                    last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                    let action = if n > 0 {
                        inspector.on_client(&from_client[..n])
                    } else {
                        Default::default()
                    };
                    if !action.reply_to_client.is_empty() {
                        match write_with_timeout(&mut client_write, &action.reply_to_client, write_to).await {
                            Ok(()) => {
                                last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                                sent_down.inc_by(action.reply_to_client.len() as u64);
                            }
                            Err(RelayError::WriteTimeout) => return Ok("write_timeout"),
                            Err(RelayError::Io(e)) => return Err(e),
                        }
                    }
                    let mut data = action.forward;
                    for session in sessions.iter_mut() {
                        let out = session.downstream(data, end).await?;
                        if out.close {
                            return Ok("completed");
                        }
                        data = out.data;
                    }
                    if !data.is_empty() {
                        match write_with_timeout(&mut upstream_write, &data, write_to).await {
                            Ok(()) => {
                                last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                                sent_up.inc_by(data.len() as u64);
                            }
                            Err(RelayError::WriteTimeout) => return Ok("write_timeout"),
                            Err(RelayError::Io(e)) => return Err(e),
                        }
                    }
                    if action.close {
                        return Ok(action.close_outcome.unwrap_or("completed"));
                    }
                    if end {
                        let _ = upstream_write.shutdown().await;
                    }
                }
                read = upstream_read.read(&mut from_upstream), if upstream_open => {
                    let n = read?;
                    let end = n == 0;
                    upstream_open = !end;
                    last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                    let action = if n > 0 {
                        inspector.on_upstream(&from_upstream[..n])
                    } else {
                        Default::default()
                    };
                    let mut data = action.forward;
                    for session in sessions.iter_mut().rev() {
                        let out = session.upstream(data, end).await?;
                        if out.close {
                            return Ok("completed");
                        }
                        data = out.data;
                    }
                    if !data.is_empty() {
                        match write_with_timeout(&mut client_write, &data, write_to).await {
                            Ok(()) => {
                                last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                                sent_down.inc_by(data.len() as u64);
                            }
                            Err(RelayError::WriteTimeout) => return Ok("write_timeout"),
                            Err(RelayError::Io(e)) => return Err(e),
                        }
                    }
                    if action.close {
                        return Ok(action.close_outcome.unwrap_or("completed"));
                    }
                    if end {
                        let _ = client_write.shutdown().await;
                    }
                }
            }
        }
        Ok("completed")
    };

    // Enforce idle & max-session deadlines *around* the entire relay future so
    // a blocked write, filter, or shutdown can never outlive configured limits.
    let res = tokio::select! {
        r = inner => r,
        _ = idle_watchdog(start, &last_activity_ms, idle) => {
            tracing::debug!(tcp = %name, "idle connection closed");
            Ok("idle_timeout")
        }
        _ = max_session_deadline(max_session) => {
            tracing::debug!(tcp = %name, "max session duration reached");
            Ok("max_session")
        }
    };
    if promote {
        let last = last_activity_ms.load(Ordering::Relaxed);
        return relay_split_direct(
            state,
            client_read,
            client_write,
            upstream_read,
            upstream_write,
            start,
            AtomicU64::new(last),
        )
        .await;
    }
    res
}

/// Copy both ways through stream filters until both sides are done, a filter
/// closes the connection, or idle / write / max-session limits expire.
async fn relay_filtered(
    state: &Listener,
    client: Box<dyn Io>,
    upstream: Box<dyn Io>,
    sessions: &mut [Box<dyn StreamSession>],
) -> anyhow::Result<&'static str> {
    let metrics = &state.gw.app.metrics;
    let name = state.proxy.name.as_str();
    let (sent_up, sent_down) = (
        metrics.tcp_bytes.with_label_values(&[name, "upstream"]),
        metrics.tcp_bytes.with_label_values(&[name, "downstream"]),
    );
    let idle = Duration::from_secs(state.proxy.idle_timeout_secs);
    let write_to = write_timeout_opt(&state.proxy);
    let buf_len = relay_buf_size(&state.proxy);
    let max_session = state.proxy.max_session_secs;

    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);
    let mut from_client = vec![0u8; buf_len];
    let mut from_upstream = vec![0u8; buf_len];
    let (mut client_open, mut upstream_open) = (true, true);
    let start = Instant::now();
    let last_activity_ms = AtomicU64::new(0);

    let inner = async {
        while client_open || upstream_open {
            tokio::select! {
                read = client_read.read(&mut from_client), if client_open => {
                    let n = read?;
                    let end = n == 0;
                    client_open = !end;
                    last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                    let mut data = Bytes::copy_from_slice(&from_client[..n]);
                    for session in sessions.iter_mut() {
                        let out = session.downstream(data, end).await?;
                        if out.close {
                            return Ok("completed");
                        }
                        data = out.data;
                    }
                    if !data.is_empty() {
                        match write_with_timeout(&mut upstream_write, &data, write_to).await {
                            Ok(()) => {
                                last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                                sent_up.inc_by(data.len() as u64);
                            }
                            Err(RelayError::WriteTimeout) => return Ok("write_timeout"),
                            Err(RelayError::Io(e)) => return Err(e),
                        }
                    }
                    if end {
                        tracing::debug!(tcp = %name, "client closed its side");
                        let _ = upstream_write.shutdown().await;
                    }
                }
                read = upstream_read.read(&mut from_upstream), if upstream_open => {
                    let n = read?;
                    let end = n == 0;
                    upstream_open = !end;
                    last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                    let mut data = Bytes::copy_from_slice(&from_upstream[..n]);
                    for session in sessions.iter_mut().rev() {
                        let out = session.upstream(data, end).await?;
                        if out.close {
                            return Ok("completed");
                        }
                        data = out.data;
                    }
                    if !data.is_empty() {
                        match write_with_timeout(&mut client_write, &data, write_to).await {
                            Ok(()) => {
                                last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                                sent_down.inc_by(data.len() as u64);
                            }
                            Err(RelayError::WriteTimeout) => return Ok("write_timeout"),
                            Err(RelayError::Io(e)) => return Err(e),
                        }
                    }
                    if end {
                        tracing::debug!(tcp = %name, "upstream closed its side");
                        let _ = client_write.shutdown().await;
                    }
                }
            }
        }
        Ok("completed")
    };

    tokio::select! {
        r = inner => r,
        _ = idle_watchdog(start, &last_activity_ms, idle) => {
            tracing::debug!(tcp = %name, "idle connection closed");
            Ok("idle_timeout")
        }
        _ = max_session_deadline(max_session) => {
            tracing::debug!(tcp = %name, "max session duration reached");
            Ok("max_session")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_protocol_headers() {
        let v4 = proxy_v2(
            "192.0.2.1:5000".parse().unwrap(),
            "198.51.100.2:5432".parse().unwrap(),
        );
        assert_eq!(&v4[..12], b"\r\n\r\n\0\r\nQUIT\n");
        assert_eq!(v4[12..16], [0x21, 0x11, 0, 12]);
        assert_eq!(v4[16..20], [192, 0, 2, 1]);
        assert_eq!(v4[24..26], 5000u16.to_be_bytes());
        assert_eq!(v4.len(), 28);
        let v6 = proxy_v2(
            "[2001:db8::1]:1".parse().unwrap(),
            "[2001:db8::2]:2".parse().unwrap(),
        );
        assert_eq!(v6[13], 0x21);
        assert_eq!(v6.len(), 16 + 36);
    }

    #[test]
    fn passthrough_routes() {
        let proxy: TcpProxy = toml::from_str(
            "name = \"t\"\nlisten = \"127.0.0.1:1\"\ntls = \"passthrough\"\nupstreams = [\"d:1\"]\n[routes]\n\"a.example.com\" = [\"a:1\"]\n\"*.b.example.com\" = [\"b:1\"]\n",
        )
        .unwrap();
        assert_eq!(route(&proxy, Some("a.example.com")).unwrap(), ["a:1"]);
        assert_eq!(route(&proxy, Some("x.b.example.com")).unwrap(), ["b:1"]);
        assert_eq!(route(&proxy, Some("x.y.b.example.com")).unwrap(), ["d:1"]);
        assert_eq!(route(&proxy, None).unwrap(), ["d:1"]);
    }

    #[test]
    fn least_conn_and_circuit_breaker_ordering() {
        let mut shared = HashMap::new();
        let pool = UpstreamPool::new(
            &["a:1".into(), "b:2".into(), "c:3".into()],
            TcpLbPolicy::LeastConn,
            0,
            &mut shared,
        );
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        pool.upstreams[0].active.store(5, Ordering::Relaxed);
        pool.upstreams[1].active.store(1, Ordering::Relaxed);
        pool.upstreams[2].active.store(3, Ordering::Relaxed);
        let order: Vec<String> = pool
            .ordered(ip)
            .into_iter()
            .map(|u| u.spec.clone())
            .collect();
        assert_eq!(order, ["b:2", "c:3", "a:1"]);

        // Trip b:2 after 2 failures -> skipped completely while healthy peers exist.
        assert!(!pool.upstreams[1].record_failure(60_000, 2));
        assert!(pool.upstreams[1].record_failure(60_000, 2));
        let order: Vec<String> = pool
            .ordered(ip)
            .into_iter()
            .map(|u| u.spec.clone())
            .collect();
        assert_eq!(order, ["c:3", "a:1"]);
    }

    #[test]
    fn single_upstream_enforces_circuit_open_and_single_half_open_probe() {
        let mut shared = HashMap::new();
        let pool = UpstreamPool::new(&["only:1".into()], TcpLbPolicy::RoundRobin, 0, &mut shared);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(pool.ordered(ip).len(), 1);
        assert!(pool.upstreams[0].record_failure(50, 1));
        // While circuit_open_until is active, even a single-upstream pool returns empty.
        assert!(pool.ordered(ip).is_empty());

        std::thread::sleep(Duration::from_millis(60));
        // Once expired, at most ONE half-open probe is permitted concurrently.
        let probe1 = pool.upstreams[0].try_claim_attempt();
        assert!(probe1.is_some());
        assert!(pool.upstreams[0].try_claim_attempt().is_none());
        assert!(pool.ordered(ip).is_empty());
        drop(probe1);
        assert_eq!(pool.ordered(ip).len(), 1);
    }

    #[test]
    fn ip_hash_uses_rendezvous_hashing_for_minimal_disruption() {
        let mut shared = HashMap::new();
        let pool = UpstreamPool::new(
            &["a:1".into(), "b:2".into(), "c:3".into(), "d:4".into()],
            TcpLbPolicy::IpHash,
            0,
            &mut shared,
        );
        let before: Vec<String> = (0u8..100)
            .map(|i| pool.ordered(IpAddr::from([10, 0, 0, i]))[0].spec.clone())
            .collect();
        pool.upstreams[1].record_failure(60_000, 1); // trip b:2
        for (i, prev) in before.iter().enumerate() {
            let now = pool.ordered(IpAddr::from([10, 0, 0, i as u8]))[0]
                .spec
                .clone();
            if prev != "b:2" {
                assert_eq!(&now, prev, "unaffected client {i} must stay pinned");
            } else {
                assert_ne!(now, "b:2");
            }
        }
    }
}
