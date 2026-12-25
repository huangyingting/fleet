//! Public listener: TLS termination (ACME or PEM files) and connection-level
//! protections — global and per-IP connection caps, TLS handshake and header
//! read timeouts, HTTP/2 stream limits, and closing connections that only
//! hold a slot: idle ones (no request in flight; sooner when the listener is
//! nearly full), ones whose client stopped taking a response, and silent
//! WebSockets.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Context as _;
use dashmap::DashMap;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::App;
use crate::config::{Edge, Tls};

/// Minimal stream acceptor abstraction replacing `axum-server`.
pub trait Accept<I, S> {
    type Stream;
    type Service;
    type Future: Future<Output = io::Result<(Self::Stream, Self::Service)>>;

    fn accept(&self, stream: I, service: S) -> Self::Future;
}

/// Identity acceptor for plain TCP connections.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultAcceptor;

impl<I, S> Accept<I, S> for DefaultAcceptor {
    type Stream = I;
    type Service = S;
    type Future = std::future::Ready<io::Result<(I, S)>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        std::future::ready(Ok((stream, service)))
    }
}

/// The TLS side of a connection, for its requests.
#[derive(Debug, Default)]
pub struct TlsInfo {
    /// The name the client asked for (SNI).
    pub server_name: Option<String>,
    /// The handshake asked for a client certificate (a site with
    /// `client_certs`).
    pub asked: bool,
    /// The certificate the client presented, verified.
    pub client_cert: Option<ClientCert>,
}

/// A verified client certificate, leaf first.
#[derive(Debug)]
pub struct ClientCert {
    pub chain: Vec<CertificateDer<'static>>,
    pub subject: String,
}

impl ClientCert {
    fn new(chain: &[CertificateDer<'_>]) -> Option<Self> {
        let leaf = chain.first()?;
        let subject = x509_parser::parse_x509_certificate(leaf)
            .map(|(_, c)| c.subject().to_string())
            .unwrap_or_default();
        Some(Self {
            chain: chain.iter().map(|c| c.clone().into_owned()).collect(),
            subject,
        })
    }

    /// `Client-Cert` and `Client-Cert-Chain` (RFC 9440): DER as byte
    /// sequences (`:base64:`).
    pub fn rfc9440(&self) -> (axum::http::HeaderValue, Option<axum::http::HeaderValue>) {
        let item = |c: &CertificateDer| format!(":{}:", wafi_common::base64::encode(c));
        let leaf = axum::http::HeaderValue::from_str(&item(&self.chain[0])).expect("base64");
        let chain = (self.chain.len() > 1).then(|| {
            let list: Vec<String> = self.chain[1..].iter().map(item).collect();
            axum::http::HeaderValue::from_str(&list.join(", ")).expect("base64")
        });
        (leaf, chain)
    }
}

/// Connections that may carry TLS details.
pub trait ConnInfo {
    fn tls_info(&self) -> Option<Arc<TlsInfo>> {
        None
    }
    fn alpn(&self) -> Option<&[u8]> {
        None
    }
}

impl ConnInfo for TcpStream {}

/// A TLS connection, with what the handshake established.
pub struct TlsConn {
    inner: tokio_rustls::server::TlsStream<TcpStream>,
    info: Arc<TlsInfo>,
}

impl ConnInfo for TlsConn {
    fn tls_info(&self) -> Option<Arc<TlsInfo>> {
        Some(self.info.clone())
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.inner.get_ref().1.alpn_protocol()
    }
}

impl AsyncRead for TlsConn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for TlsConn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

pub struct ConnectionLimiter {
    max_total: usize,
    max_per_ip: usize,
    total: AtomicUsize,
    per_ip: DashMap<IpAddr, usize>,
    /// Trusted proxies carry many clients' connections: no per-IP cap.
    exempt: crate::security::ipset::IpSet,
    rejected: wafi_common::metrics::IntCounter,
}

impl ConnectionLimiter {
    pub fn new(
        max_total: usize,
        max_per_ip: usize,
        exempt: crate::security::ipset::IpSet,
        rejected: wafi_common::metrics::IntCounter,
    ) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_ip,
            total: AtomicUsize::new(0),
            per_ip: DashMap::new(),
            exempt,
            rejected,
        })
    }

    /// Share of the connection cap in use.
    pub(crate) fn load(&self) -> f64 {
        self.total.load(Ordering::Relaxed) as f64 / self.max_total.max(1) as f64
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<ConnectionGuard> {
        if self.total.fetch_add(1, Ordering::AcqRel) >= self.max_total {
            self.total.fetch_sub(1, Ordering::AcqRel);
            self.rejected.inc();
            return None;
        }
        if self.exempt.contains(ip) {
            return Some(ConnectionGuard {
                limiter: self.clone(),
                ip: None,
            });
        }
        let mut count = self.per_ip.entry(ip).or_insert(0);
        if *count >= self.max_per_ip {
            drop(count);
            self.total.fetch_sub(1, Ordering::AcqRel);
            self.rejected.inc();
            return None;
        }
        *count += 1;
        Some(ConnectionGuard {
            limiter: self.clone(),
            ip: Some(ip),
        })
    }
}

pub struct ConnectionGuard {
    limiter: Arc<ConnectionLimiter>,
    /// None for exempt (trusted proxy) connections.
    ip: Option<IpAddr>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.limiter.total.fetch_sub(1, Ordering::AcqRel);
        if let Some(ip) = &self.ip {
            self.limiter.per_ip.remove_if_mut(ip, |_, count| {
                *count -= 1;
                *count == 0
            });
        }
    }
}

/// A connection stream that releases its limiter slot (and forgets its
/// TLS fingerprint) when closed.
pub struct GuardedStream<S> {
    inner: S,
    tls: Option<Arc<TlsInfo>>,
    _guard: ConnectionGuard,
    _ja4: Option<crate::security::ja4::Ja4Guard>,
    activity: Registration,
    h2: H2Meter,
    flooded: wafi_common::metrics::IntCounter,
}

impl<S: ConnInfo> GuardedStream<S> {
    fn alpn(&self) -> Option<&[u8]> {
        self.inner.alpn()
    }

    fn disable_h2_meter(&mut self) {
        self.h2.state = MeterState::Off;
    }
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Control frames a client may send at once, and per second after that.
const H2_CONTROL_BURST: f64 = 500.0;
const H2_CONTROL_PER_SEC: f64 = 50.0;

/// Watches an HTTP/2 client's frames for floods of frames that cost the
/// server work but carry no request: PING and SETTINGS (each answered),
/// PRIORITY, and empty DATA. (WINDOW_UPDATE is not counted: downloads
/// legitimately send many.) Reads frame headers only; other protocols turn
/// it off at the first bytes.
struct H2Meter {
    state: MeterState,
    tokens: f64,
    last: std::time::Instant,
    fingerprint: H2Fingerprinting,
}

enum MeterState {
    Preface(usize),
    Header([u8; 9], usize),
    /// Bytes left of a frame's payload, kept when the fingerprint wants it.
    Payload(usize, bool),
    Off,
}

/// The client's first SETTINGS frame and connection WINDOW_UPDATE, read
/// as they pass (`SETTINGS|WINDOW_UPDATE`, as `1:65536;2:0;4:6291456|15663105`;
/// `00` for a WINDOW_UPDATE not sent before the first request).
#[derive(Default)]
struct H2Fingerprinting {
    settings: Option<String>,
    window: Option<u32>,
    /// The payload being read (kind, bytes).
    payload: Option<(u8, Vec<u8>)>,
    done: bool,
    ready: Option<String>,
}

impl H2Fingerprinting {
    fn frame(&mut self, kind: u8, flags: u8, stream: u32, len: usize) -> bool {
        if self.done {
            return false;
        }
        match kind {
            // HEADERS: the first request; what was sent before it is all.
            1 => {
                self.finish();
                false
            }
            4 if flags & 1 == 0 && self.settings.is_none() && len <= 120 => {
                self.payload = Some((4, Vec::with_capacity(len)));
                true
            }
            8 if stream == 0 && self.window.is_none() && len == 4 => {
                self.payload = Some((8, Vec::with_capacity(4)));
                true
            }
            _ => false,
        }
    }

    fn bytes(&mut self, data: &[u8]) {
        if let Some((_, buf)) = &mut self.payload {
            buf.extend_from_slice(data);
        }
    }

    fn end(&mut self) {
        match self.payload.take() {
            Some((4, buf)) => {
                let settings: Vec<String> = buf
                    .as_chunks::<6>()
                    .0
                    .iter()
                    .map(|s| {
                        format!(
                            "{}:{}",
                            u16::from_be_bytes([s[0], s[1]]),
                            u32::from_be_bytes([s[2], s[3], s[4], s[5]])
                        )
                    })
                    .collect();
                self.settings = Some(settings.join(";"));
            }
            Some((8, buf)) if buf.len() == 4 => {
                self.window =
                    Some(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) & 0x7fff_ffff);
            }
            _ => {}
        }
        if self.settings.is_some() && self.window.is_some() {
            self.finish();
        }
    }

    fn finish(&mut self) {
        if self.done {
            return;
        }
        self.done = true;
        if let Some(settings) = self.settings.take() {
            let window = self.window.map_or("00".to_string(), |w| w.to_string());
            self.ready = Some(format!("{settings}|{window}"));
        }
    }
}

impl H2Meter {
    fn new() -> Self {
        Self {
            state: MeterState::Preface(0),
            tokens: H2_CONTROL_BURST,
            last: std::time::Instant::now(),
            fingerprint: H2Fingerprinting::default(),
        }
    }

    /// Whether it still reads (an HTTP/2 connection).
    fn active(&self) -> bool {
        !matches!(self.state, MeterState::Off)
    }

    /// Feed received bytes; false when the client floods control frames.
    fn feed(&mut self, mut data: &[u8]) -> bool {
        while !data.is_empty() {
            match &mut self.state {
                MeterState::Off => return true,
                MeterState::Preface(seen) => {
                    let take = (H2_PREFACE.len() - *seen).min(data.len());
                    if data[..take] != H2_PREFACE[*seen..*seen + take] {
                        self.state = MeterState::Off;
                        return true;
                    }
                    *seen += take;
                    data = &data[take..];
                    if *seen == H2_PREFACE.len() {
                        self.state = MeterState::Header([0; 9], 0);
                    }
                }
                MeterState::Header(header, have) => {
                    let take = (9 - *have).min(data.len());
                    header[*have..*have + take].copy_from_slice(&data[..take]);
                    *have += take;
                    data = &data[take..];
                    if *have == 9 {
                        let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
                        let (kind, flags) = (header[3], header[4]);
                        let stream =
                            u32::from_be_bytes([header[5], header[6], header[7], header[8]])
                                & 0x7fff_ffff;
                        let control = match kind {
                            // SETTINGS, PING: not acknowledgements.
                            4 | 6 => flags & 1 == 0,
                            // PRIORITY.
                            2 => true,
                            // Empty DATA that does not end the stream.
                            0 => len == 0 && flags & 1 == 0,
                            _ => false,
                        };
                        if control && !self.take() {
                            return false;
                        }
                        let keep = self.fingerprint.frame(kind, flags, stream, len);
                        self.state = if len > 0 {
                            MeterState::Payload(len, keep)
                        } else {
                            if keep {
                                self.fingerprint.end();
                            }
                            MeterState::Header([0; 9], 0)
                        };
                    }
                }
                MeterState::Payload(left, keep) => {
                    let take = (*left).min(data.len());
                    if *keep {
                        self.fingerprint.bytes(&data[..take]);
                    }
                    *left -= take;
                    data = &data[take..];
                    if *left == 0 {
                        if *keep {
                            self.fingerprint.end();
                        }
                        self.state = MeterState::Header([0; 9], 0);
                    }
                }
            }
        }
        true
    }

    fn take(&mut self) -> bool {
        let now = std::time::Instant::now();
        let refill = now.duration_since(self.last).as_secs_f64() * H2_CONTROL_PER_SEC;
        self.last = now;
        self.tokens = (self.tokens + refill).min(H2_CONTROL_BURST);
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for GuardedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let activity = self.activity.activity.clone();
        // A connection closed by the watcher reads as ended: HTTP/1 and
        // HTTP/2 shut down, a spliced WebSocket stops.
        if activity.closed.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        activity.waker.register(cx.waker());
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            activity.last_io.store(now_ms(), Ordering::Relaxed);
            if self.h2.active() {
                if !self.h2.feed(&buf.filled()[before..]) {
                    // An HTTP/2 control-frame flood: drop what was read and
                    // end the connection.
                    buf.set_filled(before);
                    self.flooded.inc();
                    activity.close();
                    return Poll::Ready(Ok(()));
                }
                if let Some(fingerprint) = self.h2.fingerprint.ready.take() {
                    let _ = activity.h2_fingerprint.set(fingerprint.into());
                }
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for GuardedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let activity = self.activity.activity.clone();
        if activity.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        activity.waker.register(cx.waker());
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            activity.last_io.store(now_ms(), Ordering::Relaxed);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let activity = self.activity.activity.clone();
        if activity.closed.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        activity.waker.register(cx.waker());
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            activity.last_io.store(now_ms(), Ordering::Relaxed);
        }
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Milliseconds on a monotonic clock.
fn now_ms() -> u64 {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
        + 1
}

/// What one connection is doing, for the watcher.
pub struct Activity {
    /// Requests whose responses have not finished.
    active: AtomicUsize,
    /// Requests started on the connection.
    requests: AtomicU64,
    /// When the last request finished (or the connection opened).
    idle_since: AtomicU64,
    /// Last byte read or written.
    last_io: AtomicU64,
    /// Upgraded to a WebSocket: judged by traffic, not by requests.
    upgraded: AtomicBool,
    /// Per HTTP/2 response: when it last handed data over without being
    /// asked for more (0: not waiting on the client).
    streams: Mutex<Vec<Weak<AtomicU64>>>,
    /// The same for the HTTP/1 response (one at a time).
    handed: AtomicU64,
    closed: AtomicBool,
    waker: futures_util::task::AtomicWaker,
    /// The HTTP/2 client's fingerprint: its first SETTINGS and connection
    /// WINDOW_UPDATE (the first fields of Akamai's HTTP/2 fingerprint).
    pub h2_fingerprint: std::sync::OnceLock<Arc<str>>,
}

impl Activity {
    fn new() -> Self {
        let now = now_ms();
        Self {
            active: AtomicUsize::new(0),
            requests: AtomicU64::new(0),
            idle_since: AtomicU64::new(now),
            last_io: AtomicU64::new(now),
            upgraded: AtomicBool::new(false),
            streams: Mutex::new(Vec::new()),
            handed: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            waker: futures_util::task::AtomicWaker::new(),
            h2_fingerprint: std::sync::OnceLock::new(),
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.waker.wake();
    }
}

/// Every open connection's activity, by peer address (set at accept time,
/// read by the request middleware).
#[derive(Clone, Default)]
pub struct Connections(Arc<DashMap<SocketAddr, Arc<Activity>>>);

impl Connections {
    fn register(&self, peer: SocketAddr) -> Registration {
        let activity = Arc::new(Activity::new());
        self.0.insert(peer, activity.clone());
        Registration {
            connections: self.clone(),
            peer,
            activity,
        }
    }

    pub fn get(&self, peer: &SocketAddr) -> Option<Arc<Activity>> {
        self.0.get(peer).map(|a| a.clone())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Close the connections that only hold a slot; returns how many, by
    /// reason.
    fn sweep(&self, limits: &Sweep, load: f64) -> [usize; 3] {
        let now = now_ms();
        // Nearly full: idle connections go first, so new clients get in.
        let idle_limit = if load >= 0.8 {
            limits.idle_ms.min(PRESSURE_IDLE_MS)
        } else {
            limits.idle_ms
        };
        let stalled = |since: u64| since != 0 && now.saturating_sub(since) > limits.send_ms;
        let mut closed = [0; 3];
        for entry in self.0.iter() {
            let a = entry.value();
            if a.closed.load(Ordering::Acquire) {
                continue;
            }
            let reason = if a.upgraded.load(Ordering::Acquire) {
                (now.saturating_sub(a.last_io.load(Ordering::Relaxed)) > limits.websocket_idle_ms)
                    .then_some(2)
            } else if a.active.load(Ordering::Acquire) == 0 {
                (now.saturating_sub(a.idle_since.load(Ordering::Relaxed)) > idle_limit).then_some(0)
            } else if stalled(a.handed.load(Ordering::Relaxed)) {
                Some(1)
            } else {
                let mut streams = a.streams.lock().unwrap();
                streams.retain(|s| s.strong_count() > 0);
                streams
                    .iter()
                    .filter_map(Weak::upgrade)
                    .any(|s| stalled(s.load(Ordering::Relaxed)))
                    .then_some(1)
            };
            if let Some(reason) = reason {
                a.close();
                closed[reason] += 1;
            }
        }
        closed
    }
}

/// Idle limit while the listener is at 80% of its connection cap or more.
const PRESSURE_IDLE_MS: u64 = 5_000;

struct Sweep {
    idle_ms: u64,
    send_ms: u64,
    websocket_idle_ms: u64,
}

/// Removes a connection from [`Connections`] when it closes.
struct Registration {
    connections: Connections,
    peer: SocketAddr,
    activity: Arc<Activity>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.connections
            .0
            .remove_if(&self.peer, |_, a| Arc::ptr_eq(a, &self.activity));
    }
}

/// A response body that reports to its connection's [`Activity`]: the
/// request counts as in flight until it is dropped, and a body waiting on
/// the client is noted for the sweep.
pub(crate) struct Tracked {
    inner: axum::body::Body,
    activity: Arc<Activity>,
    /// When data was last handed over without the next frame being asked
    /// for (0: not waiting on the client): the connection's own slot for
    /// HTTP/1, one per stream for HTTP/2.
    handed: Option<Arc<AtomicU64>>,
}

impl Tracked {
    /// Counts a request in flight on the connection.
    fn start(activity: &Activity) {
        activity.active.fetch_add(1, Ordering::AcqRel);
        activity.requests.fetch_add(1, Ordering::AcqRel);
    }

    /// Tracks a response's body (its request counted by [`Tracked::start`]).
    fn new(activity: Arc<Activity>, inner: axum::body::Body, http1: bool) -> Self {
        let handed = (!http1).then(|| {
            let handed = Arc::new(AtomicU64::new(0));
            activity
                .streams
                .lock()
                .unwrap()
                .push(Arc::downgrade(&handed));
            handed
        });
        Self {
            inner,
            activity,
            handed,
        }
    }

    fn handed(&self) -> &AtomicU64 {
        self.handed.as_deref().unwrap_or(&self.activity.handed)
    }
}

impl hyper::body::Body for Tracked {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let result = Pin::new(&mut self.inner).poll_frame(cx);
        let waiting = matches!(&result, Poll::Ready(Some(Ok(_))));
        self.handed()
            .store(if waiting { now_ms() } else { 0 }, Ordering::Relaxed);
        result
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        if self.handed.is_none() {
            self.activity.handed.store(0, Ordering::Relaxed);
        }
        if self.activity.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.activity.idle_since.store(now_ms(), Ordering::Relaxed);
        }
    }
}

/// The HTTP/2 fingerprint of a request's connection (request extension).
#[derive(Clone, Debug)]
pub struct H2Fingerprint(pub Arc<str>);

/// Whether a TLS client fingerprint (from an address) is refused.
type RefuseJa4 = Arc<dyn Fn(&str, IpAddr) -> bool + Send + Sync>;

/// Admission control and handshake timeout around an inner (TLS) acceptor.
#[derive(Clone)]
pub struct EdgeAcceptor<A> {
    inner: A,
    limiter: Arc<ConnectionLimiter>,
    handshake_timeout: Duration,
    /// TLS listeners record each connection's JA4 fingerprint here.
    ja4: Option<crate::security::ja4::Ja4Registry>,
    connections: Connections,
    /// Peers refused before the TLS handshake (banned addresses).
    refuse: Arc<dyn Fn(IpAddr) -> bool + Send + Sync>,
    /// TLS client fingerprints refused before the handshake (`ja4_deny`,
    /// JA4 bans).
    refuse_ja4: RefuseJa4,
    /// Connections closed for HTTP/2 control-frame floods.
    flooded: wafi_common::metrics::IntCounter,
}

impl<A, S> Accept<TcpStream, S> for EdgeAcceptor<A>
where
    A: Accept<TcpStream, S> + Clone + Send + Sync + 'static,
    A::Future: Send + 'static,
    A::Stream: AsyncRead + AsyncWrite + Unpin + ConnInfo,
    S: Send + 'static,
{
    type Stream = GuardedStream<A::Stream>;
    type Service = A::Service;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let limiter = self.limiter.clone();
        let inner = self.inner.clone();
        let handshake_timeout = self.handshake_timeout;
        let ja4 = self.ja4.clone();
        let connections = self.connections.clone();
        let refuse = self.refuse.clone();
        let refuse_ja4 = self.refuse_ja4.clone();
        let flooded = self.flooded.clone();
        Box::pin(async move {
            let peer = stream.peer_addr()?;
            // A banned client gets nothing, not even a TLS handshake (an
            // ECDSA signature per connection is what a handshake flood
            // costs the gateway).
            if refuse(peer.ip().to_canonical()) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "banned"));
            }
            let guard = limiter
                .try_acquire(crate::security::ipset::client_key(peer.ip()))
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::ConnectionRefused, "connection limit reached")
                })?;
            stream.set_nodelay(true)?;
            let handshake = async {
                // Fingerprint the ClientHello before the TLS library reads it.
                let fingerprint = match &ja4 {
                    Some(registry) => match crate::security::ja4::peek(&stream).await {
                        // A refused client gets no ServerHello (and costs no
                        // signature).
                        Some(fp) if refuse_ja4(&fp, peer.ip().to_canonical()) => {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "JA4 fingerprint refused",
                            ));
                        }
                        Some(fp) => Some(registry.insert(peer, fp)),
                        None => None,
                    },
                    None => None,
                };
                let (stream, service) = inner.accept(stream, service).await?;
                Ok::<_, io::Error>((stream, service, fingerprint))
            };
            let (stream, service, fingerprint) = tokio::time::timeout(handshake_timeout, handshake)
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out")
                })??;
            Ok((
                GuardedStream {
                    tls: stream.tls_info(),
                    inner: stream,
                    _guard: guard,
                    _ja4: fingerprint,
                    activity: connections.register(peer),
                    h2: H2Meter::new(),
                    flooded,
                },
                service,
            ))
        })
    }
}

fn h2_builder(edge: &Edge) -> hyper::server::conn::http2::Builder<TokioExecutor> {
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .max_concurrent_streams(edge.http2_max_concurrent_streams)
        .max_header_list_size(edge.max_header_bytes as u32)
        .keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(20));
    builder
}

fn h1_server_config(edge: &Edge) -> wafi_http::h1::server::ServerConfig {
    wafi_http::h1::server::ServerConfig {
        header_read_timeout: Duration::from_millis(edge.header_read_timeout_ms),
        limits: wafi_http::h1::parse::Limits {
            max_header_bytes: edge.max_header_bytes.max(8192),
            max_headers: 100,
        },
        drain_grace: DRAIN_GRACE,
    }
}

/// Hooks connecting `wafi_http::h1::server` directly to [`Activity`] without
/// any per-request `Tracked` wrapper box.
struct EdgeH1Hooks {
    activity: Arc<Activity>,
}

impl wafi_http::h1::server::ServerHooks for EdgeH1Hooks {
    #[inline]
    fn on_request_start(&self) {
        self.activity.active.fetch_add(1, Ordering::AcqRel);
        self.activity.requests.fetch_add(1, Ordering::AcqRel);
    }

    #[inline]
    fn on_request_end(&self) {
        self.activity.handed.store(0, Ordering::Relaxed);
        if self.activity.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.activity.idle_since.store(now_ms(), Ordering::Relaxed);
        }
    }

    #[inline]
    fn on_write_start(&self) {
        self.activity.handed.store(now_ms(), Ordering::Relaxed);
    }

    #[inline]
    fn on_write_end(&self) {
        self.activity.handed.store(0, Ordering::Relaxed);
    }

    #[inline]
    fn on_upgrade(&self) {
        self.activity.upgraded.store(true, Ordering::Release);
        self.activity.handed.store(0, Ordering::Relaxed);
    }
}

/// Replays bytes already read during cleartext protocol sniffing before
/// delegating reads to `inner` (used only for cleartext h2c prior-knowledge).
struct PrefixedIo<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let take = (self.prefix.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + take]);
            self.pos += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// The public listeners' crypto: aws-lc-rs, key exchange limited to
/// X25519MLKEM768 (post-quantum), X25519 and P-256.
///
/// rustls ranks P-384 above X25519 and picks by rank, not by the key shares
/// a client sent; most clients send an X25519 share but list P-384 too
/// (OpenSSL, curl, Python, many SDKs), and each got a HelloRetryRequest: a
/// round trip more and the costliest curve, for every connection. Without
/// P-384 and P-521, the X25519 share is used at once; P-256 is mandatory
/// for TLS 1.3 clients (RFC 8446 §9.1), so nobody is left out.
pub fn server_provider() -> Arc<rustls::crypto::CryptoProvider> {
    use rustls::crypto::aws_lc_rs::kx_group;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
    ];
    Arc::new(provider)
}

fn rustls_config(
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
    clients: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let provider = server_provider();
    // Safe defaults: TLS 1.2 and 1.3 with AEAD suites only.
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?;
    let builder = match clients {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(resolver);
    // `acme-tls/1` is only ever negotiated by ACME validation servers
    // (TLS-ALPN-01); ordinary clients offer h2/http1.1.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"acme-tls/1".to_vec()];
    Ok(Arc::new(config))
}

/// Plain-HTTP listener that redirects every request to HTTPS, and answers
/// HTTP-01 challenges.
pub async fn serve_redirect(
    listener: std::net::TcpListener,
    https_port: u16,
    acme: Option<Arc<crate::acme::Acme>>,
    stop: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    use axum::http::{Response, StatusCode, header};
    use bytes::Bytes;
    use http_body_util::Full;

    let listener = tokio::net::TcpListener::from_std(listener)?;
    tracing::info!(listen = %listener.local_addr()?, "redirecting HTTP to HTTPS");
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let mut conns = tokio::task::JoinSet::new();
    let cfg = wafi_http::h1::server::ServerConfig::default();
    tokio::pin!(stop);

    loop {
        tokio::select! {
            _ = &mut stop => break,
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((tcp, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let _ = tcp.set_nodelay(true);
                let acme = acme.clone();
                let drain = drain_rx.clone();
                conns.spawn(async move {
                    let _ = wafi_http::h1::server::serve(
                        tcp,
                        wafi_http::buf::ConnBuf::new(),
                        cfg,
                        drain,
                        wafi_http::h1::server::NoopHooks,
                        move |req| {
                            let acme = acme.clone();
                            async move {
                                if let (Some(acme), Some(token)) =
                                    (&acme, crate::acme::http01_token(req.uri().path()))
                                    && let Some(answer) = acme.http01(token)
                                {
                                    return Response::builder()
                                        .status(StatusCode::OK)
                                        .header(header::CONTENT_TYPE, "text/plain")
                                        .body(Full::new(Bytes::from(answer)))
                                        .unwrap();
                                }
                                let host = req
                                    .headers()
                                    .get(header::HOST)
                                    .and_then(|h| h.to_str().ok())
                                    .map(|h| h.rsplit_once(':').map_or(h, |(name, _)| name).to_string());
                                let Some(host) = host.filter(|h| {
                                    !h.is_empty()
                                        && h.chars()
                                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
                                }) else {
                                    return Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .body(Full::new(Bytes::from_static(b"missing or invalid Host")))
                                        .unwrap();
                                };
                                let port = if https_port == 443 {
                                    String::new()
                                } else {
                                    format!(":{https_port}")
                                };
                                let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
                                Response::builder()
                                    .status(StatusCode::PERMANENT_REDIRECT)
                                    .header(header::LOCATION, format!("https://{host}{port}{path}"))
                                    .body(Full::new(Bytes::new()))
                                    .unwrap()
                            }
                        },
                    )
                    .await;
                });
            }
        }
    }
    drop(listener);
    let _ = drain_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

/// Serves one certificate for every connection.
#[derive(Debug)]
struct FixedCert(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for FixedCert {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

fn file_resolver(
    cert_file: &std::path::Path,
    key_file: &std::path::Path,
) -> anyhow::Result<Arc<dyn rustls::server::ResolvesServerCert>> {
    let certs = CertificateDer::pem_file_iter(cert_file)
        .with_context(|| format!("reading {}", cert_file.display()))?
        .collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key_file)
        .with_context(|| format!("reading {}", key_file.display()))?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let certified = rustls::sign::CertifiedKey::from_der(certs, key, &provider)?;
    Ok(Arc::new(FixedCert(Arc::new(certified))))
}

/// Validate a certificate/key pair (used by `wafi-gateway check`).
pub fn check_certificate_files(
    cert_file: &std::path::Path,
    key_file: &std::path::Path,
) -> anyhow::Result<()> {
    file_resolver(cert_file, key_file).map(|_| ())
}

/// The public listeners' TLS: the rustls configuration and, with ACME, the
/// certificate manager (on-demand certificates, HTTP-01 answers).
#[derive(Clone)]
pub struct TlsSetup {
    pub config: Arc<rustls::ServerConfig>,
    pub acme: Option<Arc<crate::acme::Acme>>,
    /// For the names of sites with `client_certs`: a configuration that
    /// asks for (and verifies) client certificates.
    pub client_auth: Option<ClientAuthSetup>,
}

#[derive(Clone)]
pub struct ClientAuthSetup {
    pub config: Arc<rustls::ServerConfig>,
    /// Names whose handshake asks for a certificate.
    hosts: std::collections::HashSet<String>,
    /// Every site name (others go to the default site).
    known: std::collections::HashSet<String>,
    /// The default site asks for one.
    default: bool,
}

impl ClientAuthSetup {
    fn asks(&self, name: Option<&str>) -> bool {
        match name {
            Some(name) if self.known.contains(name) => self.hosts.contains(name),
            _ => self.default,
        }
    }
}

/// Client certificates must chain to `[client_certs]` CAs (and not be
/// revoked); clients without one are let through the handshake, and sites
/// decide (`required` or `optional`), as nginx's `ssl_verify_client`.
fn client_verifier(
    certs: &crate::config::ClientCerts,
) -> anyhow::Result<Arc<dyn rustls::server::danger::ClientCertVerifier>> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(&certs.ca_file)
        .with_context(|| format!("client_certs: {}", certs.ca_file.display()))?
    {
        roots.add(cert?)?;
    }
    anyhow::ensure!(
        !roots.is_empty(),
        "client_certs: no CA in {}",
        certs.ca_file.display()
    );
    let mut crls = Vec::new();
    for file in &certs.crl_files {
        for crl in rustls::pki_types::CertificateRevocationListDer::pem_file_iter(file)
            .with_context(|| format!("client_certs: {}", file.display()))?
        {
            crls.push(crl?);
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    Ok(
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .with_crls(crls)
            .allow_unauthenticated()
            .build()?,
    )
}

fn client_auth(
    app: &App,
    resolver: Arc<dyn rustls::server::ResolvesServerCert>,
) -> anyhow::Result<Option<ClientAuthSetup>> {
    let Some(certs) = &app.config.client_certs else {
        return Ok(None);
    };
    let sites = &app.config.sites;
    Ok(Some(ClientAuthSetup {
        config: rustls_config(resolver, Some(client_verifier(certs)?))?,
        hosts: sites
            .iter()
            .filter(|s| s.client_certs.is_some())
            .flat_map(|s| s.hosts.iter().cloned())
            .collect(),
        known: sites.iter().flat_map(|s| s.hosts.iter().cloned()).collect(),
        default: sites
            .iter()
            .any(|s| s.hosts.is_empty() && s.client_certs.is_some()),
    }))
}

/// The TLS of the public listeners (certificate files or ACME, whose
/// issuance and renewal start here), or None for plain HTTP. Built once:
/// HTTP/3 uses it too.
pub fn tls_config(app: &App) -> anyhow::Result<Option<TlsSetup>> {
    Ok(match &app.config.tls {
        None => None,
        Some(Tls::Files {
            cert_file,
            key_file,
        }) => {
            tracing::info!(cert = %cert_file.display(), "TLS with certificate files");
            let resolver = file_resolver(cert_file, key_file)?;
            Some(TlsSetup {
                config: rustls_config(resolver.clone(), None)?,
                acme: None,
                client_auth: client_auth(app, resolver)?,
            })
        }
        Some(
            tls @ Tls::Acme {
                domains, on_demand, ..
            },
        ) => {
            let groups = crate::acme::domain_groups(&app.config, domains);
            anyhow::ensure!(
                !groups.is_empty() || on_demand.is_some(),
                "ACME needs [tls] domains, sites with hosts, or on_demand"
            );
            let acme = crate::acme::Acme::new(tls, groups, app.client.clone())?;
            acme.spawn();
            tracing::info!("TLS with automatic certificates");
            Some(TlsSetup {
                config: rustls_config(acme.clone(), None)?,
                client_auth: client_auth(app, acme.clone())?,
                acme: Some(acme),
            })
        }
    })
}

/// TLS handshakes that read the ClientHello first: a name without a
/// certificate gets one on demand (when ACME allows it) before the
/// handshake goes on.
#[derive(Clone)]
pub struct TlsAcceptor {
    config: Arc<rustls::ServerConfig>,
    acme: Option<Arc<crate::acme::Acme>>,
    client_auth: Option<ClientAuthSetup>,
    /// How long a handshake waits for an on-demand certificate; issuance
    /// goes on after that, for the client's next attempt.
    wait: Duration,
}

impl<S: Send + 'static> Accept<TcpStream, S> for TlsAcceptor {
    type Stream = TlsConn;
    type Service = S;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, S)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let (config, acme, wait) = (self.config.clone(), self.acme.clone(), self.wait);
        let client_auth = self.client_auth.clone();
        Box::pin(async move {
            let start =
                tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream)
                    .await?;
            if let Some(acme) = acme.filter(|a| a.on_demand()) {
                let hello = start.client_hello();
                let validation = hello.alpn().is_some_and(|mut protocols| {
                    protocols.any(|p| p == crate::acme::ACME_TLS_ALPN)
                });
                let name = hello.server_name().map(str::to_ascii_lowercase);
                if let (Some(name), false) = (name, validation)
                    && acme.lookup(&name).is_none()
                {
                    let task = tokio::spawn(async move { acme.ensure(&name).await });
                    let _ = tokio::time::timeout(wait, task).await;
                }
            }
            // Sites with client certificates get a handshake that asks for
            // one; the others are spared the browser's certificate prompt.
            let name = start
                .client_hello()
                .server_name()
                .map(str::to_ascii_lowercase);
            let (config, asked) = match &client_auth {
                Some(auth) if auth.asks(name.as_deref()) => (auth.config.clone(), true),
                _ => (config, false),
            };
            let tls = start.into_stream(config).await?;
            let connection = tls.get_ref().1;
            let info = TlsInfo {
                server_name: connection.server_name().map(str::to_string),
                asked,
                client_cert: connection.peer_certificates().and_then(ClientCert::new),
            };
            Ok((
                TlsConn {
                    inner: tls,
                    info: Arc::new(info),
                },
                service,
            ))
        })
    }
}

/// Serve the public service on `listener` until `stop` turns true, then
/// drain: no new connections; a connection still waiting for its first
/// request gets it served (it may have been accepted an instant before a
/// successor took over); every connection finishes its requests, for up to
/// 60 s.
pub async fn serve_public(
    app: Arc<App>,
    service: impl Into<crate::PublicService>,
    listener: std::net::TcpListener,
    tls: Option<TlsSetup>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let service = service.into();
    let edge = app.config.edge.clone();
    let limiter = ConnectionLimiter::new(
        edge.max_connections,
        edge.max_connections_per_ip,
        crate::security::ipset::IpSet::parse(edge.trusted_proxies.iter().map(String::as_str))?,
        app.metrics.connections_rejected.clone(),
    );
    let handshake_timeout = Duration::from_millis(edge.tls_handshake_timeout_ms);
    let refuse: Arc<dyn Fn(IpAddr) -> bool + Send + Sync> = {
        let app = app.clone();
        let banned = app
            .metrics
            .connections_closed
            .with_label_values(&["banned"]);
        Arc::new(move |ip| {
            // Behind a trusted proxy the client is only known from headers.
            let refused =
                !app.security.client_ip.is_trusted(ip) && app.security.state.banned(ip).is_some();
            if refused {
                banned.inc();
            }
            refused
        })
    };
    {
        let (connections, limiter) = (app.connections.clone(), limiter.clone());
        let closed_metric = app.metrics.connections_closed.clone();
        let limits = Sweep {
            idle_ms: edge.idle_timeout_ms,
            send_ms: edge.send_timeout_ms,
            websocket_idle_ms: edge.websocket_idle_timeout_ms,
        };
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                let load =
                    limiter.total.load(Ordering::Relaxed) as f64 / limiter.max_total.max(1) as f64;
                let closed = connections.sweep(&limits, load);
                for (reason, n) in ["idle", "send_stall", "websocket_idle"].iter().zip(closed) {
                    if n > 0 {
                        closed_metric.with_label_values(&[reason]).inc_by(n as u64);
                    }
                }
            }
        });
    }
    let refuse_ja4: RefuseJa4 = {
        let security = app.security.clone();
        Arc::new(move |ja4, ip| security.refuse_ja4(ja4, ip))
    };
    let h2 = h2_builder(&edge);
    let h1 = h1_server_config(&edge);
    let listen = listener.local_addr()?;
    let flooded = app
        .metrics
        .connections_closed
        .with_label_values(&["h2_flood"]);
    macro_rules! edge_acceptor {
        ($inner:expr, $ja4:expr) => {
            EdgeAcceptor {
                inner: $inner,
                limiter,
                handshake_timeout,
                ja4: $ja4,
                connections: app.connections.clone(),
                refuse,
                refuse_ja4,
                flooded,
            }
        };
    }
    let header_timeout = Duration::from_millis(edge.header_read_timeout_ms);
    match tls {
        None => {
            tracing::warn!(%listen, "serving plain HTTP; configure [tls] for production");
            let acceptor = edge_acceptor!(DefaultAcceptor, None);
            accept_loops(
                app,
                service.clone(),
                listener,
                acceptor,
                h1,
                h2,
                header_timeout,
                stop,
            )
            .await
        }
        Some(tls) => {
            tracing::info!(%listen, "serving HTTPS");
            let acceptor = edge_acceptor!(
                TlsAcceptor {
                    config: tls.config,
                    acme: tls.acme,
                    client_auth: tls.client_auth,
                    wait: handshake_timeout.saturating_sub(Duration::from_secs(2)),
                },
                Some(app.security.ja4.clone())
            );
            accept_loops(
                app,
                service.clone(),
                listener,
                acceptor,
                h1,
                h2,
                header_timeout,
                stop,
            )
            .await
        }
    }
}

/// The accept loop on this runtime, or (`edge.per_core_runtime`) one per
/// core, each on a single-threaded runtime of its own thread, taking
/// connections from the same socket: a connection and the tasks it spawns
/// (its upstream connections) stay on one core, as with nginx's workers.
#[allow(clippy::too_many_arguments)]
async fn accept_loops<A>(
    app: Arc<App>,
    service: crate::PublicService,
    listener: std::net::TcpListener,
    acceptor: EdgeAcceptor<A>,
    h1: wafi_http::h1::server::ServerConfig,
    h2: hyper::server::conn::http2::Builder<TokioExecutor>,
    header_timeout: Duration,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()>
where
    A: Accept<TcpStream, ()> + Clone + Send + Sync + 'static,
    A::Future: Send + 'static,
    A::Stream: AsyncRead + AsyncWrite + Unpin + Send + ConnInfo + 'static,
{
    // The connection's TLS details go with each request only where a site
    // reads them (client certificates).
    let tls_details = app
        .config
        .sites
        .iter()
        .any(|s| s.client_certs.is_some() || s.forward_client_cert);
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    if !app.config.edge.per_core_runtime || cores <= 1 {
        let listener = tokio::net::TcpListener::from_std(listener)?;
        return accept_loop(
            service,
            tls_details,
            listener,
            acceptor,
            h1,
            h2,
            header_timeout,
            stop,
        )
        .await;
    }
    tracing::info!(threads = cores, "serving on one runtime per core");
    let mut finished = Vec::with_capacity(cores);
    for i in 0..cores {
        let listener = listener.try_clone()?;
        let (service, acceptor, h2, stop) = (
            service.clone(),
            acceptor.clone(),
            h2.clone(),
            stop.clone(),
        );
        let (done, wait) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name(format!("wafi-edge-{i}"))
            .spawn(move || {
                let result = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(anyhow::Error::from)
                    .and_then(|runtime| {
                        runtime.block_on(async move {
                            let listener = tokio::net::TcpListener::from_std(listener)?;
                            accept_loop(
                                service,
                                tls_details,
                                listener,
                                acceptor,
                                h1,
                                h2,
                                header_timeout,
                                stop,
                            )
                            .await
                        })
                    });
                let _ = done.send(result);
            })?;
        finished.push(wait);
    }
    for wait in finished {
        wait.await
            .map_err(|_| anyhow::anyhow!("an edge thread ended abruptly"))??;
    }
    Ok(())
}

/// How long connections may take to finish once the listener stops.
const DRAIN: Duration = Duration::from_secs(60);
/// When draining: how long HTTP/1 connections are told to close (each
/// response carries `Connection: close`, and the client reconnects to the
/// successor) before idle ones are closed. Closing an idle keep-alive
/// connection at once races with a request the client is sending on it
/// (Envoy and HAProxy drain the same way).
const DRAIN_GRACE: Duration = Duration::from_secs(3);

/// Resolves once the flag is true (never, if its sender is gone).
pub(crate) async fn until_set(mut flag: tokio::sync::watch::Receiver<bool>) {
    loop {
        if *flag.borrow_and_update() {
            return;
        }
        if flag.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_h1<S>(
    stream: GuardedStream<S>,
    read_buf: wafi_http::buf::ConnBuf,
    peer: SocketAddr,
    tls: Option<Arc<TlsInfo>>,
    public: crate::PublicService,
    cfg: wafi_http::h1::server::ServerConfig,
    drain: tokio::sync::watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let hooks = EdgeH1Hooks {
        activity: stream.activity.activity.clone(),
    };
    let _ = wafi_http::h1::server::serve(stream, read_buf, cfg, drain, hooks, move |req| {
        let public = public.clone();
        let tls = tls.clone();
        async move {
            let (parts, body) = req.into_parts();
            let body = match body {
                wafi_http::h1::server::ServerBody::Empty => axum::body::Body::empty(),
                wafi_http::h1::server::ServerBody::Full(Some(b)) => axum::body::Body::from(b),
                wafi_http::h1::server::ServerBody::Full(None) => axum::body::Body::empty(),
                stream => axum::body::Body::new(stream),
            };
            let mut req = axum::http::Request::from_parts(parts, body);
            req.extensions_mut()
                .insert(axum::extract::ConnectInfo(peer));
            if let Some(tls) = tls {
                req.extensions_mut().insert(tls);
            }
            match &public {
                crate::PublicService::Direct(gw) => {
                    crate::serve_request(gw.clone(), peer, req).await
                }
                crate::PublicService::Router(router) => {
                    tower::ServiceExt::oneshot(router.clone(), req)
                        .await
                        .expect("axum Router is infallible")
                }
            }
        }
    })
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn serve_h2<S>(
    io: S,
    activity: Arc<Activity>,
    peer: SocketAddr,
    tls: Option<Arc<TlsInfo>>,
    public: crate::PublicService,
    h2: Arc<hyper::server::conn::http2::Builder<TokioExecutor>>,
    header_timeout: Duration,
    drain: tokio::sync::watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let served = activity.clone();
    let service = tower::service_fn(move |mut req: axum::http::Request<hyper::body::Incoming>| {
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(peer));
        if let Some(tls) = &tls {
            req.extensions_mut().insert(tls.clone());
        }
        if let Some(fingerprint) = served.h2_fingerprint.get() {
            req.extensions_mut()
                .insert(H2Fingerprint(fingerprint.clone()));
        }
        Tracked::start(&served);
        let response = match &public {
            crate::PublicService::Router(router) => {
                futures_util::future::Either::Left(tower::ServiceExt::oneshot(router.clone(), req))
            }
            crate::PublicService::Direct(gw) => futures_util::future::Either::Right(Box::pin(
                futures_util::FutureExt::map(
                    crate::serve_request(gw.clone(), peer, req.map(axum::body::Body::new)),
                    Ok::<_, std::convert::Infallible>,
                ),
            )),
        };
        let activity = served.clone();
        async move {
            let response = response.await?;
            let (parts, body) = response.into_parts();
            let body = Tracked::new(activity, body, false);
            Ok::<_, std::convert::Infallible>(axum::http::Response::from_parts(parts, body))
        }
    });
    let service = hyper_util::service::TowerToHyperService::new(service);
    let conn = h2.serve_connection(hyper_util::rt::TokioIo::new(io), service);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => return,
        _ = until_set(drain) => {}
    }
    tokio::select! {
        _ = conn.as_mut() => return,
        _ = tokio::time::sleep(DRAIN_GRACE) => {}
    }
    let first_request = async {
        while activity.requests.load(Ordering::Acquire) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        _ = conn.as_mut() => return,
        _ = tokio::time::timeout(header_timeout, first_request) => {}
    }
    conn.as_mut().graceful_shutdown();
    let _ = conn.await;
}

/// Sniff cleartext or non-ALPN connections for HTTP/2 prior knowledge
/// (`PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n`). HTTP/1.1 requests mismatch on byte 0
/// or 1 and pass the already-buffered bytes straight to `wafi_http::h1::server`
/// with zero extra reads or copies.
async fn sniff_h2_or_h1<S: AsyncRead + Unpin>(
    stream: &mut S,
    header_timeout: Duration,
    drain: &mut tokio::sync::watch::Receiver<bool>,
) -> Option<(bool, wafi_http::buf::ConnBuf)> {
    let mut buf = wafi_http::buf::ConnBuf::new();
    let mut deadline: Option<tokio::time::Instant> = None;

    loop {
        let filled = buf.filled();
        let cmp = filled.len().min(H2_PREFACE.len());
        if filled[..cmp] != H2_PREFACE[..cmp] {
            return Some((false, buf));
        }
        if filled.len() >= H2_PREFACE.len() {
            return Some((true, buf));
        }
        if !filled.is_empty() && deadline.is_none() {
            deadline = Some(tokio::time::Instant::now() + header_timeout);
        }

        let read_res = match deadline {
            Some(dl) => match tokio::time::timeout_at(dl, buf.read_more(stream, 4096)).await {
                Ok(r) => r,
                Err(_) => return None,
            },
            None => {
                if *drain.borrow_and_update() {
                    deadline = Some(tokio::time::Instant::now() + DRAIN_GRACE + header_timeout);
                    continue;
                }
                tokio::select! {
                    biased;
                    r = buf.read_more(stream, 4096) => r,
                    changed = drain.changed() => {
                        if changed.is_ok() && *drain.borrow() {
                            deadline = Some(tokio::time::Instant::now() + DRAIN_GRACE + header_timeout);
                        }
                        continue;
                    }
                }
            }
        };

        match read_res {
            Ok(0) | Err(_) => return None,
            Ok(_) => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn accept_loop<A>(
    public: crate::PublicService,
    tls_details: bool,
    listener: tokio::net::TcpListener,
    acceptor: EdgeAcceptor<A>,
    h1: wafi_http::h1::server::ServerConfig,
    h2: hyper::server::conn::http2::Builder<TokioExecutor>,
    header_timeout: Duration,
    stop: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()>
where
    A: Accept<TcpStream, ()> + Clone + Send + Sync + 'static,
    A::Future: Send + 'static,
    A::Stream: AsyncRead + AsyncWrite + Unpin + Send + ConnInfo + 'static,
{
    let h2 = Arc::new(h2);
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let mut connections = tokio::task::JoinSet::new();
    let stopped = until_set(stop);
    tokio::pin!(stopped);
    loop {
        tokio::select! {
            _ = &mut stopped => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        // Out of descriptors, say: back off instead of spinning.
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let (acceptor, public, h2) = (acceptor.clone(), public.clone(), h2.clone());
                let mut drain = drain_rx.clone();
                connections.spawn(async move {
                    let mut stream = match acceptor.accept(tcp, ()).await {
                        Ok((stream, _)) => stream,
                        Err(e) => {
                            tracing::debug!(%peer, error = %e, "connection refused or handshake failed");
                            return;
                        }
                    };
                    let activity = stream.activity.activity.clone();
                    let tls = stream.tls.clone().filter(|_| tls_details);
                    match stream.alpn() {
                        Some(b"http/1.1") => {
                            stream.disable_h2_meter();
                            serve_h1(
                                stream,
                                wafi_http::buf::ConnBuf::new(),
                                peer,
                                tls,
                                public,
                                h1,
                                drain,
                            )
                            .await;
                        }
                        Some(b"h2") => {
                            serve_h2(
                                stream,
                                activity,
                                peer,
                                tls,
                                public,
                                h2,
                                header_timeout,
                                drain,
                            )
                            .await;
                        }
                        _ => {
                            let Some((is_h2, buf)) =
                                sniff_h2_or_h1(&mut stream, header_timeout, &mut drain).await
                            else {
                                return;
                            };
                            if is_h2 {
                                let prefixed = PrefixedIo {
                                    prefix: buf.filled().to_vec(),
                                    pos: 0,
                                    inner: stream,
                                };
                                serve_h2(
                                    prefixed,
                                    activity,
                                    peer,
                                    tls,
                                    public,
                                    h2,
                                    header_timeout,
                                    drain,
                                )
                                .await;
                            } else {
                                stream.disable_h2_meter();
                                serve_h1(stream, buf, peer, tls, public, h1, drain).await;
                            }
                        }
                    }
                });
            }
        }
    }
    // Stop accepting (the listener closes here; a successor holds its own
    // copy of the socket), then drain.
    drop(listener);
    let _ = drain_tx.send(true);
    let open = connections.len();
    tracing::info!(open, "listener stopped; draining connections");
    if tokio::time::timeout(DRAIN, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tracing::warn!(
            left = connections.len(),
            "drain time over; closing the remaining connections"
        );
        connections.abort_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u32;
        let mut f = vec![
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
            kind,
            flags,
            0,
            0,
            0,
            1,
        ];
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn x25519_shares_are_taken_without_a_retry() {
        use rustls::crypto::aws_lc_rs::kx_group;
        let cert = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        let certified = rustls::sign::CertifiedKey::from_der(
            vec![cert.cert.der().clone()],
            key,
            &rustls::crypto::aws_lc_rs::default_provider(),
        )
        .unwrap();
        let server_config = rustls_config(Arc::new(FixedCert(Arc::new(certified))), None).unwrap();
        // As OpenSSL 3.0: an X25519 share, P-384 listed too.
        let handshake = |groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>| {
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = groups;
            let mut roots = rustls::RootCertStore::empty();
            roots.add(cert.cert.der().clone()).unwrap();
            let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            let mut client = rustls::ClientConnection::new(
                Arc::new(client_config),
                "a.test".try_into().unwrap(),
            )
            .unwrap();
            let mut server = rustls::ServerConnection::new(server_config.clone()).unwrap();
            while client.is_handshaking() || server.is_handshaking() {
                let mut buf = Vec::new();
                client.write_tls(&mut buf).unwrap();
                server.read_tls(&mut buf.as_slice()).unwrap();
                server.process_new_packets().unwrap();
                let mut buf = Vec::new();
                server.write_tls(&mut buf).unwrap();
                client.read_tls(&mut buf.as_slice()).unwrap();
                client.process_new_packets().unwrap();
            }
            (
                server.negotiated_key_exchange_group().unwrap().name(),
                server.handshake_kind(),
            )
        };
        assert_eq!(
            handshake(vec![kx_group::X25519, kx_group::SECP384R1]),
            (
                rustls::NamedGroup::X25519,
                Some(rustls::HandshakeKind::Full)
            )
        );
        // Post-quantum clients get the hybrid; P-384-only clients get P-256.
        assert_eq!(
            handshake(vec![kx_group::X25519MLKEM768, kx_group::X25519]).0,
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            handshake(vec![kx_group::SECP384R1, kx_group::SECP256R1]),
            (
                rustls::NamedGroup::secp256r1,
                Some(rustls::HandshakeKind::FullWithHelloRetryRequest)
            )
        );
    }

    #[test]
    fn h2_fingerprints_are_read_as_they_pass() {
        let on_stream = |kind: u8, flags: u8, stream: u32, payload: &[u8]| {
            let len = payload.len() as u32;
            let mut f = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
            f.extend_from_slice(&stream.to_be_bytes());
            f.extend_from_slice(payload);
            f
        };
        let settings: Vec<u8> = [(1u16, 65536u32), (2, 0), (4, 6291456), (6, 262144)]
            .iter()
            .flat_map(|(id, v)| id.to_be_bytes().into_iter().chain(v.to_be_bytes()))
            .collect();
        let mut stream = H2_PREFACE.to_vec();
        stream.extend(on_stream(4, 0, 0, &settings));
        stream.extend(on_stream(8, 0, 0, &15663105u32.to_be_bytes()));
        stream.extend(on_stream(1, 4, 1, b"headers"));
        // Fed a few bytes at a time, as reads come.
        let mut meter = H2Meter::new();
        assert!(stream.chunks(5).all(|c| meter.feed(c)));
        assert_eq!(
            meter.fingerprint.ready.as_deref(),
            Some("1:65536;2:0;4:6291456;6:262144|15663105")
        );
        // Without a connection WINDOW_UPDATE before the first request.
        let mut stream = H2_PREFACE.to_vec();
        stream.extend(on_stream(4, 0, 0, &settings[..12]));
        stream.extend(on_stream(1, 4, 1, b"h"));
        let mut meter = H2Meter::new();
        assert!(meter.feed(&stream));
        assert_eq!(meter.fingerprint.ready.as_deref(), Some("1:65536;2:0|00"));
        // HTTP/1: none.
        let mut meter = H2Meter::new();
        assert!(meter.feed(b"GET / HTTP/1.1\r\n\r\n"));
        assert!(!meter.active());
        assert!(meter.fingerprint.ready.is_none());
    }

    #[test]
    fn h2_control_floods_are_detected() {
        // A PING flood trips the meter, however the bytes are split.
        let mut stream = H2_PREFACE.to_vec();
        for _ in 0..600 {
            stream.extend(frame(6, 0, &[0; 8]));
        }
        let mut meter = H2Meter::new();
        assert!(
            !stream.chunks(7).all(|c| meter.feed(c)),
            "PING flood not detected"
        );

        // Acknowledgements, WINDOW_UPDATEs and real data do not count.
        let mut stream = H2_PREFACE.to_vec();
        for _ in 0..5_000 {
            stream.extend(frame(4, 1, &[]));
            stream.extend(frame(8, 0, &[0, 0, 0x10, 0]));
            stream.extend(frame(0, 0, &[b'x'; 100]));
        }
        let mut meter = H2Meter::new();
        assert!(stream.chunks(1000).all(|c| meter.feed(c)));

        // Not HTTP/2: the meter stands aside.
        let mut meter = H2Meter::new();
        assert!(meter.feed(b"GET / HTTP/1.1\r\n\r\n"));
        assert!(matches!(meter.state, MeterState::Off));
        assert!(meter.feed(&frame(6, 0, &[0; 8]).repeat(10_000)));
    }
}
