//! Inline, direct-drive HTTP/1.1 upstream client with a per-thread lock-free
//! idle connection pool (zero per-connection tasks, zero channels).
//!
//! Replaces `hyper::client::conn::http1`, `hyper_util::client::legacy::Client`,
//! and `hyper_rustls::HttpsConnector` for HTTP/1.1 upstreams (both default
//! and custom `upstream_tls` mTLS/CA routes).

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{self, HeaderName, HeaderValue};
use http::uri::Authority;
use http::{Method, Request, Response, StatusCode, Uri};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::buf::{ConnBuf, PooledBuf, write_all_slices};
use crate::h1::parse::{
    BodyFraming, ChunkDecoder, ChunkStep, Limits, ParseStatus, parse_response_head,
};
use crate::headers::ParsedHeaders;
use crate::simd::is_valid_header_value;

/// Default idle lifetime of an upstream connection in the per-thread pool.
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Default maximum idle connections retained per `(origin, client)` per thread.
const DEFAULT_MAX_IDLE: usize = 1024;
/// Default maximum wall-clock lifetime of a pooled upstream connection so
/// deployments / DNS rotations never pin sockets indefinitely.
const DEFAULT_MAX_LIFETIME: Duration = Duration::from_secs(300);
/// Default TCP keepalive idle time on upstream sockets.
const DEFAULT_TCP_KEEPALIVE: Duration = Duration::from_secs(60);
/// Default Linux `TCP_USER_TIMEOUT` so unacknowledged packets on a blackholed
/// upstream reap the socket in 30 s instead of ~15 min.
const DEFAULT_TCP_USER_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum response body size read into a single contiguous buffer if already
/// completely present in `ConnBuf` after reading the response head.
const INLINE_BODY_CAP: usize = 64 * 1024;

static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_ORIGIN_ID: AtomicU64 = AtomicU64::new(1);

/// Connection-pool hygiene and TCP socket liveness settings for HTTP/1.1
/// upstreams.
#[derive(Clone, Copy, Debug)]
pub struct PoolPolicy {
    pub idle_timeout: Duration,
    pub max_idle_per_origin: usize,
    pub max_conn_lifetime: Option<Duration>,
    pub tcp_keepalive: Option<Duration>,
    pub tcp_user_timeout: Option<Duration>,
}

impl Default for PoolPolicy {
    fn default() -> Self {
        Self {
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_idle_per_origin: DEFAULT_MAX_IDLE,
            max_conn_lifetime: Some(DEFAULT_MAX_LIFETIME),
            tcp_keepalive: Some(DEFAULT_TCP_KEEPALIVE),
            tcp_user_timeout: Some(DEFAULT_TCP_USER_TIMEOUT),
        }
    }
}

/// Apply TCP_NODELAY, TCP keepalive, and (on Linux) TCP_USER_TIMEOUT to an
/// upstream socket without `unsafe`.
pub fn configure_tcp_socket(tcp: &TcpStream, policy: PoolPolicy) {
    let _ = tcp.set_nodelay(true);
    let sock = socket2::SockRef::from(tcp);
    if let Some(idle) = policy.tcp_keepalive
        && !idle.is_zero()
    {
        let interval = Duration::from_secs(15)
            .min(idle)
            .max(Duration::from_secs(1));
        let ka = socket2::TcpKeepalive::new()
            .with_time(idle)
            .with_interval(interval);
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
        let ka = ka.with_retries(3);
        let _ = sock.set_tcp_keepalive(&ka);
    }
    #[cfg(target_os = "linux")]
    if let Some(ut) = policy.tcp_user_timeout
        && !ut.is_zero()
    {
        let _ = sock.set_tcp_user_timeout(Some(ut));
    }
}

/// Configuration for dialing HTTP/1.1 upstreams (plain TCP or TLS).
/// Each instance gets a unique `id` so reloaded `upstream_tls` certificates
/// never reuse connections from an older certificate generation.
#[derive(Clone)]
pub struct ClientConfig {
    id: u64,
    tls: TlsConnector,
    connect_timeout: Duration,
    write_timeout: Option<Duration>,
    pool: PoolPolicy,
    limits: Limits,
    /// Addresses dialled for a host instead of resolving it (the URL's
    /// port is kept), e.g. addresses already checked against SSRF.
    resolve: Arc<Vec<(String, Vec<IpAddr>)>>,
    /// The local address connections are made from.
    local_address: Option<IpAddr>,
    /// Resolves host names (not IP literals) instead of the system
    /// resolver, e.g. to refuse addresses an outbound call must not reach.
    resolver: Option<Arc<dyn Resolve>>,
}

/// What [`Resolve::resolve`] returns.
pub type Resolving = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>>;

/// A resolver of host names for [`ClientConfig::with_resolver`].
pub trait Resolve: Send + Sync + 'static {
    /// The addresses of `host` (a name, never an IP literal); an error
    /// refuses the connection.
    fn resolve(&self, host: &str) -> Resolving;
}

impl ClientConfig {
    /// Build a client config with the given `rustls::ClientConfig` (with
    /// `alpn_protocols` enforced to `http/1.1`).
    pub fn new(mut tls: rustls::ClientConfig, connect_timeout: Duration) -> Self {
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Self {
            id: NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed),
            tls: TlsConnector::from(Arc::new(tls)),
            connect_timeout,
            write_timeout: None,
            pool: PoolPolicy::default(),
            limits: Limits {
                max_header_bytes: 64 * 1024,
                max_headers: 128,
            },
            resolve: Arc::default(),
            local_address: None,
            resolver: None,
        }
    }

    /// Build the default upstream client using the platform root certificates
    /// and `aws-lc-rs`.
    pub fn default_platform(connect_timeout: Duration) -> Result<Self, rustls::Error> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls_platform_verifier::Verifier::new(provider.clone())?;
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        Ok(Self::new(tls, connect_timeout))
    }

    pub fn with_pool_policy(mut self, pool: PoolPolicy) -> Self {
        self.pool = pool;
        self
    }

    pub fn with_write_timeout(mut self, write_timeout: Option<Duration>) -> Self {
        self.write_timeout = write_timeout.filter(|d| !d.is_zero());
        self
    }

    /// Dial `host` at `addrs` instead of resolving it. A new pool identity:
    /// connections made otherwise are never reused for it.
    pub fn with_resolve(mut self, host: &str, addrs: Vec<IpAddr>) -> Self {
        let mut resolve = (*self.resolve).clone();
        resolve.retain(|(h, _)| !h.eq_ignore_ascii_case(host));
        resolve.push((host.to_ascii_lowercase(), addrs));
        self.resolve = Arc::new(resolve);
        self.id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
        self
    }

    /// Resolve host names with `resolver`. A new pool identity, as for
    /// `with_resolve`.
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolve>) -> Self {
        self.resolver = Some(resolver);
        self.id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
        self
    }

    /// Connect from `address`. A new pool identity, as for `with_resolve`.
    pub fn with_local_address(mut self, address: IpAddr) -> Self {
        self.local_address = Some(address);
        self.id = NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed);
        self
    }

    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    pub fn pool_policy(&self) -> PoolPolicy {
        self.pool
    }
}

/// An upstream's parsed base origin: scheme, host, port, authority, and path prefix.
#[derive(Clone, Debug)]
pub struct Origin {
    id: u64,
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub authority: Authority,
    /// The base URL's path without a trailing slash (`""` for none).
    pub path: String,
    /// The forward proxy the origin is reached through, if any.
    proxy: Option<Arc<ProxyRoute>>,
}

/// An HTTP forward proxy: `https` origins are tunnelled through it with
/// `CONNECT`, `http` ones are sent to it in absolute form.
#[derive(Debug)]
pub struct ProxyRoute {
    /// The proxy's host (IPv6 in brackets) and port.
    pub host: String,
    pub port: u16,
    /// `Proxy-Authorization`, from credentials in the proxy URL.
    pub authorization: Option<HeaderValue>,
}

impl Origin {
    pub fn parse(base: &str) -> Option<Self> {
        let uri: Uri = base.parse().ok()?;
        let https = match uri.scheme_str()? {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let raw_authority = uri.authority()?;
        let host = raw_authority.host().to_string();
        if host.is_empty() {
            return None;
        }
        // Strip any embedded `userinfo@` so credentials are never transmitted
        // in the HTTP `Host` header or plain-HTTP proxy request-target.
        let clean_authority = match raw_authority.port_u16() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        let authority: http::uri::Authority = clean_authority.parse().ok()?;
        let port = raw_authority
            .port_u16()
            .unwrap_or(if https { 443 } else { 80 });
        Some(Self {
            id: NEXT_ORIGIN_ID.fetch_add(1, Ordering::Relaxed),
            https,
            host,
            port,
            authority,
            path: uri.path().trim_end_matches('/').to_string(),
            proxy: None,
        })
    }

    /// The same origin reached through `proxy`, with a pool identity of its
    /// own.
    pub fn with_proxy(mut self, proxy: Arc<ProxyRoute>) -> Self {
        self.proxy = Some(proxy);
        self.id = NEXT_ORIGIN_ID.fetch_add(1, Ordering::Relaxed);
        self
    }

    /// `host:port`, as `CONNECT` names it.
    fn host_port(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// Extract the hostname without IPv6 brackets for `TcpStream::connect`
    /// and `ServerName::try_from`.
    fn connect_host(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&self.host)
    }
}

/// Why an upstream request got no response.
#[derive(Debug)]
pub enum Error {
    /// Failed to establish a TCP/TLS connection (nothing was sent).
    Connect(io::Error),
    /// The connection or HTTP protocol failed after sending (or while sending).
    Failed(Box<dyn std::error::Error + Send + Sync>),
}

impl Error {
    pub fn is_connect(&self) -> bool {
        matches!(self, Self::Connect(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(e) => write!(f, "connect: {e}"),
            Self::Failed(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

/// Raw upstream transport: plain TCP or TLS 1.2/1.3.
pub enum UpstreamStream {
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl UpstreamStream {
    /// Non-blocking liveness probe for idle upstream connections:
    /// returns `false` if the peer has already sent FIN/RST, TLS close_notify,
    /// or unsolicited plaintext bytes (including bytes already buffered inside
    /// `rustls`), which must never be reused.
    fn is_cleanly_idle(&mut self) -> bool {
        let mut probe = [0u8; 1];
        match self {
            Self::Tcp(tcp) => {
                matches!(tcp.try_read(&mut probe), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
            }
            Self::Tls(tls) => {
                let mut cx = Context::from_waker(std::task::Waker::noop());
                let mut read_buf = ReadBuf::new(&mut probe);
                matches!(
                    Pin::new(tls.as_mut()).poll_read(&mut cx, &mut read_buf),
                    Poll::Pending
                )
            }
        }
    }
}

impl AsyncRead for UpstreamStream {
    #[inline]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    #[inline]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    #[inline]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    #[inline]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }

    #[inline]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write_vectored(cx, bufs),
        }
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(s) => s.is_write_vectored(),
            Self::Tls(s) => s.is_write_vectored(),
        }
    }
}

/// One upstream HTTP/1.1 connection carrying its own warm unzeroed read and
/// write buffers and reusable parsed header slots.
struct UpstreamConn {
    io: UpstreamStream,
    read_buf: ConnBuf,
    write_buf: PooledBuf,
    parsed_headers: ParsedHeaders,
    created_at: Instant,
}

impl UpstreamConn {
    async fn connect(client: &ClientConfig, origin: &Origin) -> Result<Self, Error> {
        let host = origin.connect_host();
        let timed_out = |what| Error::Connect(io::Error::new(io::ErrorKind::TimedOut, what));
        let tcp = match &origin.proxy {
            None if client.resolve.is_empty()
                && client.local_address.is_none()
                && client.resolver.is_none() =>
            {
                tokio::time::timeout(
                    client.connect_timeout,
                    TcpStream::connect((host, origin.port)),
                )
                .await
            }
            None => {
                tokio::time::timeout(client.connect_timeout, dial(client, host, origin.port)).await
            }
            Some(proxy) => {
                let proxy_host = proxy
                    .host
                    .strip_prefix('[')
                    .and_then(|h| h.strip_suffix(']'))
                    .unwrap_or(&proxy.host);
                tokio::time::timeout(client.connect_timeout, async {
                    let mut tcp = dial(client, proxy_host, proxy.port).await?;
                    if origin.https {
                        tunnel(&mut tcp, origin, proxy).await?;
                    }
                    Ok(tcp)
                })
                .await
            }
        }
        .map_err(|_| timed_out("connect timeout"))?
        .map_err(Error::Connect)?;
        configure_tcp_socket(&tcp, client.pool);
        let io = if origin.https {
            let server_name = ServerName::try_from(host.to_string()).map_err(|_| {
                Error::Connect(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid TLS server name: {host}"),
                ))
            })?;
            let tls =
                tokio::time::timeout(client.connect_timeout, client.tls.connect(server_name, tcp))
                    .await
                    .map_err(|_| {
                        Error::Connect(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "TLS handshake timeout",
                        ))
                    })?
                    .map_err(Error::Connect)?;
            UpstreamStream::Tls(Box::new(tls))
        } else {
            UpstreamStream::Tcp(tcp)
        };
        Ok(Self {
            io,
            read_buf: ConnBuf::new_large(),
            write_buf: PooledBuf::new(),
            parsed_headers: ParsedHeaders::with_capacity(24),
            created_at: Instant::now(),
        })
    }
}

/// Connect to `host:port`: the client's addresses for the host if it has
/// some, else the resolver's, in turn; from its local address if set.
async fn dial(client: &ClientConfig, host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = match client
        .resolve
        .iter()
        .find(|(h, _)| h.eq_ignore_ascii_case(host))
    {
        Some((_, ips)) => ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect(),
        None => match &client.resolver {
            Some(resolver) => resolver
                .resolve(host)
                .await?
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
            None => tokio::net::lookup_host((host, port)).await?.collect(),
        },
    };
    let mut last = None;
    for addr in addrs {
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }?;
        if let Some(local) = client.local_address {
            if local.is_ipv4() != addr.is_ipv4() {
                continue;
            }
            socket.bind(SocketAddr::new(local, 0))?;
        }
        match socket.connect(addr).await {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no usable address for {host}"),
        )
    }))
}

/// Open a `CONNECT` tunnel to `origin` through the proxy `tcp` is
/// connected to.
async fn tunnel(tcp: &mut TcpStream, origin: &Origin, proxy: &ProxyRoute) -> io::Result<()> {
    use tokio::io::AsyncReadExt;
    let target = origin.host_port();
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nhost: {target}\r\n").into_bytes();
    if let Some(auth) = &proxy.authorization {
        request.extend_from_slice(b"proxy-authorization: ");
        request.extend_from_slice(auth.as_bytes());
        request.extend_from_slice(b"\r\n");
    }
    request.extend_from_slice(b"\r\n");
    tcp.write_all(&request).await?;
    // The proxy's answer, to the blank line (nothing follows it before the
    // TLS handshake, which we start).
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 8 * 1024 || tcp.read(&mut byte).await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "proxy closed or sent an oversized CONNECT response",
            ));
        }
        head.push(byte[0]);
    }
    let status = head
        .strip_prefix(b"HTTP/1.")
        .and_then(|rest| rest.get(2..5))
        .and_then(|code| std::str::from_utf8(code).ok())
        .and_then(|code| code.parse::<u16>().ok());
    match status {
        Some(200..=299) => Ok(()),
        Some(code) => Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("proxy refused CONNECT to {target}: {code}"),
        )),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid CONNECT response",
        )),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct PoolKey {
    client_id: u64,
    origin_id: u64,
}

impl PoolKey {
    #[inline]
    fn new(client_id: u64, origin: &Origin) -> Self {
        Self {
            client_id,
            origin_id: origin.id,
        }
    }
}

struct IdleEntry {
    conn: UpstreamConn,
    since: Instant,
    expires_at: Instant,
}

thread_local! {
    static IDLE: RefCell<Vec<(PoolKey, VecDeque<IdleEntry>)>> = const { RefCell::new(Vec::new()) };
    static CHECKIN_COUNT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

fn checkout(key: &PoolKey, policy: PoolPolicy) -> Option<UpstreamConn> {
    if policy.max_idle_per_origin == 0 {
        return None;
    }
    IDLE.try_with(|lists| {
        let mut lists = lists.borrow_mut();
        let list = &mut lists.iter_mut().find(|(k, _)| k == key)?.1;
        let now = Instant::now();
        while let Some(mut idle) = list.pop_back() {
            if now.duration_since(idle.since) >= policy.idle_timeout {
                list.clear();
                return None;
            }
            if now >= idle.expires_at
                || policy
                    .max_conn_lifetime
                    .is_some_and(|max| now.duration_since(idle.conn.created_at) >= max)
            {
                continue;
            }
            if idle.conn.read_buf.is_empty() && idle.conn.io.is_cleanly_idle() {
                return Some(idle.conn);
            }
        }
        None
    })
    .ok()
    .flatten()
}

fn checkin(key: PoolKey, conn: UpstreamConn, policy: PoolPolicy) {
    // Security invariant: never pool a connection with leftover unread bytes.
    if !conn.read_buf.is_empty() || policy.max_idle_per_origin == 0 {
        return;
    }
    let now = Instant::now();
    if policy
        .max_conn_lifetime
        .is_some_and(|max| now.duration_since(conn.created_at) >= max)
    {
        return;
    }
    let idle_deadline = now + policy.idle_timeout;
    let expires_at = match policy.max_conn_lifetime {
        Some(max) => idle_deadline.min(conn.created_at + max),
        None => idle_deadline,
    };
    let should_sweep = CHECKIN_COUNT
        .try_with(|c| {
            let n = c.get().wrapping_add(1);
            c.set(n);
            n % 32 == 0
        })
        .unwrap_or(false);
    let _ = IDLE.try_with(|lists| {
        let mut lists = lists.borrow_mut();
        if should_sweep && lists.len() > 1 {
            lists.retain_mut(|(k, list)| {
                list.retain(|idle| now < idle.expires_at);
                !list.is_empty() || *k == key
            });
        }
        let idx = match lists.iter().position(|(k, _)| *k == key) {
            Some(i) => i,
            None => {
                lists.push((key, VecDeque::new()));
                lists.len() - 1
            }
        };
        let list = &mut lists[idx].1;
        while list
            .front()
            .is_some_and(|idle| now.duration_since(idle.since) >= policy.idle_timeout)
        {
            list.pop_front();
        }
        if list.len() < policy.max_idle_per_origin {
            list.push_back(IdleEntry {
                conn,
                since: now,
                expires_at,
            });
        }
    });
}

/// Response body returned by [`send`]: either an already-complete in-memory
/// payload (zero-box fast path; connection already returned to the pool!) or
/// a streaming body that drives `UpstreamConn` inline and returns it to the
/// thread-local pool once cleanly drained.
pub enum ResponseBody {
    Complete(Option<Bytes>),
    Streaming(Box<StreamingBody>),
}

impl ResponseBody {
    /// True when the response body was already completely received with the
    /// response head (or is empty) and the upstream connection has already
    /// finished serving this request.
    #[inline]
    pub fn is_complete(&self) -> bool {
        matches!(self, Self::Complete(_))
    }

    /// Take the complete bytes if this body is already in memory.
    #[inline]
    pub fn take_complete(self) -> Result<Bytes, Self> {
        match self {
            Self::Complete(bytes) => Ok(bytes.unwrap_or_default()),
            other => Err(other),
        }
    }

    /// Attach lazy idle-read and total-duration timeouts to a streaming
    /// response body. No-op (zero allocation, zero timer) when the response
    /// body is already `Complete`.
    #[inline]
    pub fn apply_stream_timeouts(
        &mut self,
        idle_timeout: Option<Duration>,
        total_deadline: Option<tokio::time::Instant>,
    ) {
        if let Self::Streaming(stream) = self {
            stream.set_timeouts(idle_timeout, total_deadline);
        }
    }
}

impl HttpBody for ResponseBody {
    type Data = Bytes;
    type Error = io::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Complete(opt) => match opt.take() {
                Some(b) if !b.is_empty() => Poll::Ready(Some(Ok(Frame::data(b)))),
                _ => Poll::Ready(None),
            },
            Self::Streaming(stream) => Pin::new(stream.as_mut()).poll_frame(cx),
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Complete(opt) => opt.as_ref().is_none_or(|b| b.is_empty()),
            Self::Streaming(s) => s.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Complete(opt) => {
                let len = opt.as_ref().map_or(0, |b| b.len()) as u64;
                SizeHint::with_exact(len)
            }
            Self::Streaming(s) => s.size_hint(),
        }
    }
}

/// Streaming response body that owns the `UpstreamConn` while bytes remain on
/// the wire, returning it to the per-thread idle pool on clean completion and
/// closing it if dropped early or timed out.
pub struct StreamingBody {
    conn: Option<UpstreamConn>,
    pool_key: Option<PoolKey>,
    pool_policy: PoolPolicy,
    state: StreamBodyState,
    idle_timeout: Option<Duration>,
    total_deadline: Option<tokio::time::Instant>,
    /// Lazily created only when a socket read returns `Poll::Pending` while at
    /// least one timeout is active.
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// True once `timer` is armed for the current pending wait; cleared on
    /// receiving any new bytes from the upstream socket.
    timer_armed: bool,
}

enum StreamBodyState {
    Fixed(u64),
    Chunked(ChunkDecoder),
    UntilEof,
    Done,
}

impl StreamingBody {
    fn new(
        conn: UpstreamConn,
        pool_key: Option<PoolKey>,
        pool_policy: PoolPolicy,
        state: StreamBodyState,
    ) -> Self {
        Self {
            conn: Some(conn),
            pool_key,
            pool_policy,
            state,
            idle_timeout: None,
            total_deadline: None,
            timer: None,
            timer_armed: false,
        }
    }

    pub fn set_timeouts(
        &mut self,
        idle_timeout: Option<Duration>,
        total_deadline: Option<tokio::time::Instant>,
    ) {
        self.idle_timeout = idle_timeout.filter(|d| !d.is_zero());
        self.total_deadline = total_deadline;
        self.timer_armed = false;
    }

    fn finish(&mut self, clean: bool) {
        self.state = StreamBodyState::Done;
        self.timer = None;
        self.timer_armed = false;
        if let Some(conn) = self.conn.take()
            && clean
            && let Some(key) = self.pool_key.take()
        {
            checkin(key, conn, self.pool_policy);
        }
    }

    /// Enforce `idle_timeout` / `total_deadline` when a socket read yields
    /// `Poll::Pending`, registering the Tokio timer waker cleanly.
    fn poll_pending_timeout(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.idle_timeout.is_none() && self.total_deadline.is_none() {
            return Poll::Pending;
        }
        if !self.timer_armed {
            let now = tokio::time::Instant::now();
            let deadline = match (self.idle_timeout, self.total_deadline) {
                (Some(idle), Some(tot)) => (now + idle).min(tot),
                (Some(idle), None) => now + idle,
                (None, Some(tot)) => tot,
                (None, None) => return Poll::Pending,
            };
            if deadline <= now {
                let msg = if self.total_deadline.is_some_and(|t| now >= t) {
                    "upstream response total timeout"
                } else {
                    "upstream response idle timeout"
                };
                self.finish(false);
                return Poll::Ready(Some(Err(io::Error::new(io::ErrorKind::TimedOut, msg))));
            }
            if let Some(sleep) = self.timer.as_mut() {
                sleep.as_mut().reset(deadline);
            } else {
                self.timer = Some(Box::pin(tokio::time::sleep_until(deadline)));
            }
            self.timer_armed = true;
        }
        match self.timer.as_mut().unwrap().as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => {
                let now = tokio::time::Instant::now();
                let msg = if self.total_deadline.is_some_and(|t| now >= t) {
                    "upstream response total timeout"
                } else {
                    "upstream response idle timeout"
                };
                self.finish(false);
                Poll::Ready(Some(Err(io::Error::new(io::ErrorKind::TimedOut, msg))))
            }
        }
    }
}

impl HttpBody for StreamingBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        loop {
            if let Some(total) = this.total_deadline
                && !matches!(this.state, StreamBodyState::Done)
                && tokio::time::Instant::now() >= total
            {
                this.finish(false);
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream response total timeout",
                ))));
            }
            match &mut this.state {
                StreamBodyState::Done => return Poll::Ready(None),
                StreamBodyState::Fixed(remaining) => {
                    if *remaining == 0 {
                        this.finish(true);
                        return Poll::Ready(None);
                    }
                    let Some(conn) = this.conn.as_mut() else {
                        this.state = StreamBodyState::Done;
                        return Poll::Ready(None);
                    };
                    if !conn.read_buf.is_empty() {
                        let take = (conn.read_buf.len() as u64).min(*remaining) as usize;
                        let chunk = Bytes::copy_from_slice(&conn.read_buf.filled()[..take]);
                        conn.read_buf.consume(take);
                        *remaining -= take as u64;
                        if *remaining == 0 {
                            this.finish(true);
                        }
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                    // Read directly from the upstream socket into `conn.read_buf` without stack zeroing.
                    let want = (*remaining).min(16 * 1024) as usize;
                    match conn
                        .read_buf
                        .poll_read_more(cx, &mut conn.io, want.max(4096))
                    {
                        Poll::Pending => return this.poll_pending_timeout(cx),
                        Poll::Ready(Err(e)) => {
                            this.finish(false);
                            return Poll::Ready(Some(Err(e)));
                        }
                        Poll::Ready(Ok(0)) => {
                            this.finish(false);
                            return Poll::Ready(Some(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "upstream closed before Content-Length reached",
                            ))));
                        }
                        Poll::Ready(Ok(_)) => {
                            this.timer_armed = false;
                            // Loop around to emit from `conn.read_buf`.
                        }
                    }
                }
                StreamBodyState::Chunked(decoder) => {
                    let Some(conn) = this.conn.as_mut() else {
                        this.state = StreamBodyState::Done;
                        return Poll::Ready(None);
                    };
                    match decoder.decode(conn.read_buf.filled()) {
                        Ok(ChunkStep::Data {
                            start,
                            end,
                            consumed,
                        }) => {
                            let chunk = if end > start {
                                Some(Bytes::copy_from_slice(&conn.read_buf.filled()[start..end]))
                            } else {
                                None
                            };
                            conn.read_buf.consume(consumed);
                            if let Some(chunk) = chunk {
                                return Poll::Ready(Some(Ok(Frame::data(chunk))));
                            }
                            // Consumed framing metadata; continue decoding.
                        }
                        Ok(ChunkStep::Done { consumed }) => {
                            conn.read_buf.consume(consumed);
                            this.finish(true);
                            return Poll::Ready(None);
                        }
                        Ok(ChunkStep::NeedMore) => {
                            match conn.read_buf.poll_read_more(cx, &mut conn.io, 8192) {
                                Poll::Pending => return this.poll_pending_timeout(cx),
                                Poll::Ready(Err(e)) => {
                                    this.finish(false);
                                    return Poll::Ready(Some(Err(e)));
                                }
                                Poll::Ready(Ok(0)) => {
                                    this.finish(false);
                                    return Poll::Ready(Some(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "upstream closed mid-chunked body",
                                    ))));
                                }
                                Poll::Ready(Ok(_)) => {
                                    this.timer_armed = false;
                                }
                            }
                        }
                        Err(e) => {
                            this.finish(false);
                            return Poll::Ready(Some(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid chunked upstream response: {e}"),
                            ))));
                        }
                    }
                }
                StreamBodyState::UntilEof => {
                    let Some(conn) = this.conn.as_mut() else {
                        this.state = StreamBodyState::Done;
                        return Poll::Ready(None);
                    };
                    if !conn.read_buf.is_empty() {
                        let chunk = Bytes::copy_from_slice(conn.read_buf.filled());
                        conn.read_buf.clear();
                        return Poll::Ready(Some(Ok(Frame::data(chunk))));
                    }
                    match conn.read_buf.poll_read_more(cx, &mut conn.io, 16 * 1024) {
                        Poll::Pending => return this.poll_pending_timeout(cx),
                        Poll::Ready(Err(e)) => {
                            this.finish(false);
                            return Poll::Ready(Some(Err(e)));
                        }
                        Poll::Ready(Ok(0)) => {
                            this.finish(false);
                            return Poll::Ready(None);
                        }
                        Poll::Ready(Ok(_)) => {
                            this.timer_armed = false;
                        }
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self.state, StreamBodyState::Done)
    }

    fn size_hint(&self) -> SizeHint {
        match self.state {
            StreamBodyState::Fixed(rem) => SizeHint::with_exact(rem),
            StreamBodyState::Done => SizeHint::with_exact(0),
            StreamBodyState::Chunked(_) | StreamBodyState::UntilEof => SizeHint::new(),
        }
    }
}

/// Send an HTTP/1.1 request to `origin` inline on the current task, reusing
/// an idle connection from this thread's pool when available.
pub async fn send<B>(
    client: &ClientConfig,
    origin: &Origin,
    req: Request<B>,
) -> Result<Response<ResponseBody>, Error>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    send_inner(client, origin, req, false).await
}

/// Like [`send`], but omits RFC 9110 §7.6.1 hop-by-hop response headers (and
/// headers nominated by `Connection`) while constructing the response
/// `HeaderMap`, avoiding a second post-parse `strip_hop_by_hop` pass on proxy
/// responses.
pub async fn send_proxied<B>(
    client: &ClientConfig,
    origin: &Origin,
    req: Request<B>,
) -> Result<Response<ResponseBody>, Error>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    send_inner(client, origin, req, true).await
}

async fn send_inner<B>(
    client: &ClientConfig,
    origin: &Origin,
    req: Request<B>,
    strip_hop_by_hop: bool,
) -> Result<Response<ResponseBody>, Error>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (parts, mut body) = req.into_parts();
    // Determine if the body is known-empty or can be taken inline without
    // losing replayability on a stale keep-alive connection.
    let mut replay_body: Option<Bytes> =
        if body.is_end_stream() || body.size_hint().exact() == Some(0) {
            Some(Bytes::new())
        } else {
            None
        };

    // If the body has a small exact size <= 64 KiB and is not yet marked empty,
    // collect it once (keeping single-frame `Bytes` zero-copy without a `Vec`).
    if replay_body.is_none()
        && let Some(exact) = body.size_hint().exact()
        && exact <= INLINE_BODY_CAP as u64
    {
        let mut single: Option<Bytes> = None;
        let mut multi: Option<Vec<u8>> = None;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| Error::Failed(e.into()))?;
            if let Ok(data) = frame.into_data() {
                if data.is_empty() {
                    continue;
                }
                if let Some(buf) = multi.as_mut() {
                    buf.extend_from_slice(&data);
                } else if let Some(first) = single.take() {
                    let mut buf =
                        Vec::with_capacity((exact as usize).max(first.len() + data.len()));
                    buf.extend_from_slice(&first);
                    buf.extend_from_slice(&data);
                    multi = Some(buf);
                } else {
                    single = Some(data);
                }
            }
        }
        replay_body = Some(match (multi, single) {
            (Some(buf), _) => Bytes::from(buf),
            (None, Some(b)) => b,
            (None, None) => Bytes::new(),
        });
    }

    let pool_key = PoolKey::new(client.id, origin);
    let is_head = parts.method == Method::HEAD;

    // 1. Try a checked-out idle connection first.
    if let Some(mut conn) = checkout(&pool_key, client.pool) {
        match send_on_conn(
            &mut conn,
            origin,
            &parts,
            replay_body.as_deref(),
            if replay_body.is_none() {
                Some(&mut body)
            } else {
                None
            },
            client.limits,
            client.write_timeout,
            is_head,
            strip_hop_by_hop,
        )
        .await
        {
            Ok(resp) => return Ok(finish_response(conn, pool_key, client.pool, resp)),
            Err(SendConnError::Retryable(_))
                if replay_body.is_some() && parts.method.is_idempotent() =>
            {
                // Idle connection was closed by upstream right as we used it;
                // transparently redial once for idempotent methods (RFC 9110 §9.2.2).
                drop(conn);
            }
            Err(e) => return Err(Error::Failed(e.into_boxed())),
        }
    }

    // 2. Cold path: dial a fresh connection (boxed so TCP/DNS/TLS connect and
    //    duplicate `send_on_conn` state stay off every keep-alive stack frame).
    Box::pin(dial_and_send(
        client,
        origin,
        pool_key,
        parts,
        replay_body,
        body,
        is_head,
        strip_hop_by_hop,
    ))
    .await
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn dial_and_send<B>(
    client: &ClientConfig,
    origin: &Origin,
    pool_key: PoolKey,
    parts: http::request::Parts,
    replay_body: Option<Bytes>,
    mut body: B,
    is_head: bool,
    strip_hop_by_hop: bool,
) -> Result<Response<ResponseBody>, Error>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut conn = UpstreamConn::connect(client, origin).await?;
    let resp = send_on_conn(
        &mut conn,
        origin,
        &parts,
        replay_body.as_deref(),
        if replay_body.is_none() {
            Some(&mut body)
        } else {
            None
        },
        client.limits,
        client.write_timeout,
        is_head,
        strip_hop_by_hop,
    )
    .await
    .map_err(|e| Error::Failed(e.into_boxed()))?;
    Ok(finish_response(conn, pool_key, client.pool, resp))
}

#[cold]
#[inline(never)]
async fn write_streaming_body<B>(
    conn: &mut UpstreamConn,
    stream: &mut B,
    streaming_len: Option<u64>,
) -> Result<(), SendConnError>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    conn.io
        .write_all(&conn.write_buf)
        .await
        .map_err(SendConnError::Retryable)?;
    let use_chunked = streaming_len.is_none();
    let mut written: u64 = 0;
    while let Some(frame) = stream.frame().await {
        let frame = frame.map_err(|e| SendConnError::Fatal(e.into()))?;
        if let Ok(data) = frame.into_data()
            && !data.is_empty()
        {
            if let Some(expected) = streaming_len {
                written = written.saturating_add(data.len() as u64);
                if written > expected {
                    return Err(SendConnError::Fatal(
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "request body exceeded declared Content-Length",
                        )
                        .into(),
                    ));
                }
            }
            if use_chunked {
                conn.write_buf.clear();
                use std::io::Write;
                let _ = write!(&mut conn.write_buf, "{:x}\r\n", data.len());
                conn.io
                    .write_all(&conn.write_buf)
                    .await
                    .map_err(|e| SendConnError::Fatal(e.into()))?;
                conn.io
                    .write_all(&data)
                    .await
                    .map_err(|e| SendConnError::Fatal(e.into()))?;
                conn.io
                    .write_all(b"\r\n")
                    .await
                    .map_err(|e| SendConnError::Fatal(e.into()))?;
            } else {
                conn.io
                    .write_all(&data)
                    .await
                    .map_err(|e| SendConnError::Fatal(e.into()))?;
            }
        }
    }
    if let Some(expected) = streaming_len
        && written != expected
    {
        return Err(SendConnError::Fatal(
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "request body ended before declared Content-Length",
            )
            .into(),
        ));
    }
    if use_chunked {
        conn.io
            .write_all(b"0\r\n\r\n")
            .await
            .map_err(|e| SendConnError::Fatal(e.into()))?;
    }
    Ok(())
}

struct ParsedUpstreamResponse {
    status: StatusCode,
    headers: http::HeaderMap,
    framing: BodyFraming,
    keep_alive: bool,
}

enum SendConnError {
    Retryable(io::Error),
    Fatal(Box<dyn std::error::Error + Send + Sync>),
}

impl SendConnError {
    fn into_boxed(self) -> Box<dyn std::error::Error + Send + Sync> {
        match self {
            Self::Retryable(e) => e.into(),
            Self::Fatal(e) => e,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_on_conn<B>(
    conn: &mut UpstreamConn,
    origin: &Origin,
    parts: &http::request::Parts,
    buffered_body: Option<&[u8]>,
    mut streaming_body: Option<&mut B>,
    limits: Limits,
    write_timeout: Option<Duration>,
    is_head: bool,
    strip_hop_by_hop: bool,
) -> Result<ParsedUpstreamResponse, SendConnError>
where
    B: HttpBody<Data = Bytes> + Unpin,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    conn.write_buf.clear();
    let streaming_len = if let Some(b) = buffered_body {
        Some(b.len() as u64)
    } else if let Some(stream) = streaming_body.as_ref() {
        stream.size_hint().exact()
    } else {
        Some(0)
    };

    write_request_head(&mut conn.write_buf, origin, parts, streaming_len)
        .map_err(SendConnError::Fatal)?;

    // Fast path: coalesce tiny buffered bodies (<= 2 KiB) into `write_buf`, or
    // send larger bodies zero-copy via `poll_write_vectored` in a single write.
    if let Some(body) = buffered_body {
        if let Some(wt) = write_timeout {
            Box::pin(write_buffered_with_timeout(conn, body, wt)).await?;
        } else if body.is_empty() {
            conn.io
                .write_all(&conn.write_buf)
                .await
                .map_err(SendConnError::Retryable)?;
        } else if body.len() > 2048 && conn.io.is_write_vectored() {
            write_all_slices(&mut conn.io, &conn.write_buf, &[body])
                .await
                .map_err(SendConnError::Retryable)?;
        } else if body.len() <= 32 * 1024 {
            conn.write_buf.extend_from_slice(body);
            conn.io
                .write_all(&conn.write_buf)
                .await
                .map_err(SendConnError::Retryable)?;
        } else {
            conn.io
                .write_all(&conn.write_buf)
                .await
                .map_err(SendConnError::Retryable)?;
            conn.io
                .write_all(body)
                .await
                .map_err(SendConnError::Retryable)?;
        }
    } else if let Some(stream) = streaming_body.as_mut() {
        if let Some(wt) = write_timeout {
            tokio::time::timeout(
                wt,
                Box::pin(write_streaming_body(conn, stream, streaming_len)),
            )
            .await
            .map_err(|_| {
                SendConnError::Fatal(
                    io::Error::new(io::ErrorKind::TimedOut, "upstream request write timeout")
                        .into(),
                )
            })??;
        } else {
            Box::pin(write_streaming_body(conn, stream, streaming_len)).await?;
        }
    }

    // Read response head, skipping any `1xx` interim responses (except `101`,
    // which is rejected on ordinary non-upgrade requests).
    let mut first_read = true;
    loop {
        if !conn.read_buf.is_empty() {
            match parse_response_head(
                conn.read_buf.filled(),
                is_head,
                &mut conn.parsed_headers,
                limits,
            ) {
                Ok(ParseStatus::Complete(head)) => {
                    if (100..200).contains(&head.status) && head.status != 101 {
                        // Discard 100 Continue / 103 Early Hints and read the final response.
                        conn.read_buf.consume(head.head_len);
                        continue;
                    }
                    if head.status == 101 {
                        return Err(SendConnError::Fatal(
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "unexpected 101 Switching Protocols on non-upgrade request",
                            )
                            .into(),
                        ));
                    }
                    let status = StatusCode::from_u16(head.status)
                        .map_err(|e| SendConnError::Fatal(e.into()))?;
                    let header_map = if strip_hop_by_hop {
                        conn.parsed_headers
                            .to_header_map_stripped(conn.read_buf.filled())
                    } else {
                        conn.parsed_headers.to_header_map(conn.read_buf.filled())
                    }
                    .map_err(|e| SendConnError::Fatal(e.into()))?;
                    conn.read_buf.consume(head.head_len);
                    return Ok(ParsedUpstreamResponse {
                        status,
                        headers: header_map,
                        framing: head.framing,
                        keep_alive: head.keep_alive,
                    });
                }
                Ok(ParseStatus::Incomplete) => {}
                Err(e) => return Err(SendConnError::Fatal(e.into())),
            }
        }
        let n = conn
            .read_buf
            .read_more(&mut conn.io, 4096)
            .await
            .map_err(|e| {
                if first_read {
                    SendConnError::Retryable(e)
                } else {
                    SendConnError::Fatal(e.into())
                }
            })?;
        if n == 0 {
            let e = io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream closed connection before response",
            );
            return Err(if first_read {
                SendConnError::Retryable(e)
            } else {
                SendConnError::Fatal(e.into())
            });
        }
        first_read = false;
    }
}

#[cold]
#[inline(never)]
async fn write_buffered_with_timeout(
    conn: &mut UpstreamConn,
    body: &[u8],
    write_timeout: Duration,
) -> Result<(), SendConnError> {
    let write_fut = async {
        if body.is_empty() {
            conn.io
                .write_all(&conn.write_buf)
                .await
                .map_err(SendConnError::Retryable)
        } else if body.len() > 2048 && conn.io.is_write_vectored() {
            write_all_slices(&mut conn.io, &conn.write_buf, &[body])
                .await
                .map_err(SendConnError::Retryable)
        } else if body.len() <= 32 * 1024 {
            conn.write_buf.extend_from_slice(body);
            conn.io
                .write_all(&conn.write_buf)
                .await
                .map_err(SendConnError::Retryable)
        } else {
            conn.io
                .write_all(&conn.write_buf)
                .await
                .map_err(SendConnError::Retryable)?;
            conn.io
                .write_all(body)
                .await
                .map_err(SendConnError::Retryable)
        }
    };
    tokio::time::timeout(write_timeout, write_fut)
        .await
        .map_err(|_| {
            SendConnError::Fatal(
                io::Error::new(io::ErrorKind::TimedOut, "upstream request write timeout").into(),
            )
        })?
}

fn finish_response(
    mut conn: UpstreamConn,
    pool_key: PoolKey,
    pool_policy: PoolPolicy,
    parsed: ParsedUpstreamResponse,
) -> Response<ResponseBody> {
    let body = match parsed.framing {
        BodyFraming::Empty => {
            if parsed.keep_alive {
                checkin(pool_key, conn, pool_policy);
            }
            ResponseBody::Complete(None)
        }
        BodyFraming::Fixed(len) => {
            let avail = conn.read_buf.len() as u64;
            if avail >= len && len <= INLINE_BODY_CAP as u64 {
                // Fast path: the entire response body already arrived in the
                // first read with the headers! Return the connection to the
                // thread-local pool immediately (zero `Box<StreamingBody>`).
                let n = len as usize;
                let data = Bytes::copy_from_slice(&conn.read_buf.filled()[..n]);
                conn.read_buf.consume(n);
                if parsed.keep_alive {
                    checkin(pool_key, conn, pool_policy);
                }
                ResponseBody::Complete(Some(data))
            } else {
                ResponseBody::Streaming(Box::new(StreamingBody::new(
                    conn,
                    parsed.keep_alive.then_some(pool_key),
                    pool_policy,
                    StreamBodyState::Fixed(len),
                )))
            }
        }
        BodyFraming::Chunked => ResponseBody::Streaming(Box::new(StreamingBody::new(
            conn,
            parsed.keep_alive.then_some(pool_key),
            pool_policy,
            StreamBodyState::Chunked(ChunkDecoder::new()),
        ))),
        BodyFraming::UntilEof => ResponseBody::Streaming(Box::new(StreamingBody::new(
            conn,
            None,
            pool_policy,
            StreamBodyState::UntilEof,
        ))),
    };
    let mut resp = Response::new(body);
    *resp.status_mut() = parsed.status;
    *resp.headers_mut() = parsed.headers;
    resp
}

/// Serialize an HTTP/1.1 request head into `out` with defensive validation
/// against CRLF/CTL injection.
fn write_request_head(
    out: &mut Vec<u8>,
    origin: &Origin,
    parts: &http::request::Parts,
    body_len: Option<u64>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let method = parts.method.as_str().as_bytes();
    if method.is_empty()
        || !method
            .iter()
            .all(|&b| crate::headers::TCHAR_LUT[b as usize])
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTP method").into());
    }
    let path = parts.uri.path_and_query().map_or("/", |pq| pq.as_str());
    // Through a forward proxy, a plain-HTTP request names its origin.
    let absolute;
    let target = match &origin.proxy {
        Some(_) if !origin.https => {
            absolute = format!("http://{}{path}", origin.authority);
            absolute.as_bytes()
        }
        _ => path.as_bytes(),
    };
    if !target.iter().all(|&b| (0x21..=0x7E).contains(&b)) {
        return Err(
            io::Error::new(io::ErrorKind::InvalidInput, "invalid HTTP request target").into(),
        );
    }

    out.extend_from_slice(method);
    out.push(b' ');
    out.extend_from_slice(target);
    out.extend_from_slice(b" HTTP/1.1\r\n");

    let mut has_host = false;
    let mut saw_cl = false;
    for (name, val) in &parts.headers {
        let vb = val.as_bytes();
        if !is_valid_header_value(vb) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid header value (CTL/CRLF)",
            )
            .into());
        }
        if *name == header::HOST {
            has_host = true;
        } else if *name == header::CONTENT_LENGTH {
            // Always emit our authoritative framing below so wire length
            // matches the exact body bytes written (anti-smuggling).
            saw_cl = true;
            continue;
        } else if *name == header::TRANSFER_ENCODING {
            // We control wire Transfer-Encoding ourselves to prevent CL+TE smuggling!
            continue;
        }
        let nb = name.as_str().as_bytes();
        out.extend_from_slice(nb);
        out.extend_from_slice(b": ");
        out.extend_from_slice(vb);
        out.extend_from_slice(b"\r\n");
    }

    if !has_host {
        out.extend_from_slice(b"host: ");
        out.extend_from_slice(origin.authority.as_str().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if let Some(ProxyRoute {
        authorization: Some(auth),
        ..
    }) = origin.proxy.as_deref()
        && !origin.https
    {
        out.extend_from_slice(b"proxy-authorization: ");
        out.extend_from_slice(auth.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    match body_len {
        Some(0) => {
            if saw_cl || matches!(parts.method, Method::POST | Method::PUT | Method::PATCH) {
                out.extend_from_slice(b"content-length: 0\r\n");
            }
        }
        Some(n) => {
            use std::io::Write;
            let _ = write!(out, "content-length: {n}\r\n");
        }
        None => {
            out.extend_from_slice(b"transfer-encoding: chunked\r\n");
        }
    }

    out.extend_from_slice(b"\r\n");
    Ok(())
}

// ---------------------------------------------------------------------------
// Direct HTTP/1.1 Upgrade Handshake (WebSocket 101 Switching Protocols)
// ---------------------------------------------------------------------------

/// An upgraded raw bidirectional stream that preserves any bytes already read
/// from the socket after the `101 Switching Protocols` response headers.
pub struct UpgradedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> UpgradedStream<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for UpgradedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let take = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..take]);
            self.pos += take;
            if self.pos == self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for UpgradedStream<S> {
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

/// Outcome of an upstream HTTP/1.1 upgrade handshake (e.g. WebSocket).
pub enum UpgradeOutcome {
    /// Upstream accepted with `101 Switching Protocols`.
    Upgraded {
        headers: http::HeaderMap,
        stream: UpgradedStream<UpstreamStream>,
    },
    /// Upstream refused the upgrade with a non-101 HTTP response.
    Rejected(Response<ResponseBody>),
}

/// Perform an inline HTTP/1.1 upgrade handshake (e.g. WebSocket) on a fresh
/// connection to `origin`, with zero `hyper` involvement and zero spawned tasks.
pub async fn upgrade(
    client: &ClientConfig,
    origin: &Origin,
    target: &str,
    headers: &http::HeaderMap,
) -> Result<UpgradeOutcome, Error> {
    let mut conn = UpstreamConn::connect(client, origin).await?;
    let uri: Uri = target.parse().map_err(|e: http::uri::InvalidUri| {
        Error::Failed(io::Error::new(io::ErrorKind::InvalidInput, e).into())
    })?;
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    let req = builder.body(()).map_err(|e| Error::Failed(e.into()))?;
    let (parts, _) = req.into_parts();

    conn.write_buf.clear();
    write_request_head(&mut conn.write_buf, origin, &parts, Some(0)).map_err(Error::Failed)?;
    conn.io
        .write_all(&conn.write_buf)
        .await
        .map_err(|e| Error::Failed(e.into()))?;

    let mut parsed_headers = ParsedHeaders::with_capacity(24);
    loop {
        if !conn.read_buf.is_empty() {
            match parse_response_head(
                conn.read_buf.filled(),
                false,
                &mut parsed_headers,
                client.limits,
            ) {
                Ok(ParseStatus::Complete(head)) => {
                    if (100..200).contains(&head.status) && head.status != 101 {
                        conn.read_buf.consume(head.head_len);
                        continue;
                    }
                    let status =
                        StatusCode::from_u16(head.status).map_err(|e| Error::Failed(e.into()))?;
                    let header_map = parsed_headers
                        .to_header_map(conn.read_buf.filled())
                        .map_err(|e| Error::Failed(e.into()))?;
                    conn.read_buf.consume(head.head_len);

                    if status == StatusCode::SWITCHING_PROTOCOLS {
                        if header_map.contains_key(http::header::CONTENT_LENGTH)
                            || header_map.contains_key(http::header::TRANSFER_ENCODING)
                        {
                            return Err(Error::Failed(
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "upstream 101 response carried forbidden framing header",
                                )
                                .into(),
                            ));
                        }
                        let leftover = conn.read_buf.take_remaining();
                        let UpstreamConn { io, .. } = conn;
                        return Ok(UpgradeOutcome::Upgraded {
                            headers: header_map,
                            stream: UpgradedStream::new(io, leftover),
                        });
                    }
                    let pool_key = PoolKey::new(client.id, origin);
                    return Ok(UpgradeOutcome::Rejected(finish_response(
                        conn,
                        pool_key,
                        client.pool,
                        ParsedUpstreamResponse {
                            status,
                            headers: header_map,
                            framing: head.framing,
                            keep_alive: false,
                        },
                    )));
                }
                Ok(ParseStatus::Incomplete) => {}
                Err(e) => return Err(Error::Failed(e.into())),
            }
        }
        let n = conn
            .read_buf
            .read_more(&mut conn.io, 4096)
            .await
            .map_err(|e| Error::Failed(e.into()))?;
        if n == 0 {
            return Err(Error::Failed(
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upstream closed before upgrade response",
                )
                .into(),
            ));
        }
    }
}

/// Format a `HeaderName` / `HeaderValue` pair safely into an HTTP/1.1 buffer.
#[inline]
pub fn write_header(out: &mut Vec<u8>, name: &HeaderName, value: &HeaderValue) -> bool {
    let vb = value.as_bytes();
    if !is_valid_header_value(vb) {
        return false;
    }
    out.extend_from_slice(name.as_str().as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(vb);
    out.extend_from_slice(b"\r\n");
    true
}

/// Strip standard hop-by-hop headers AND any headers nominated by the
/// `Connection` header (RFC 9110 §7.6.1).
pub fn strip_hop_by_hop(headers: &mut http::HeaderMap) {
    // Collect any Connection-nominated header names first.
    let mut extra: Vec<HeaderName> = Vec::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim();
                if !t.is_empty()
                    && let Ok(name) = HeaderName::from_bytes(t.as_bytes())
                {
                    extra.push(name);
                }
            }
        }
    }
    for name in extra {
        headers.remove(&name);
    }
    for name in [
        header::CONNECTION,
        HeaderName::from_static("keep-alive"),
        header::PROXY_AUTHENTICATE,
        header::PROXY_AUTHORIZATION,
        HeaderName::from_static("proxy-connection"),
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
    ] {
        headers.remove(&name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_client(policy: PoolPolicy) -> ClientConfig {
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        ClientConfig::new(tls, Duration::from_secs(2)).with_pool_policy(policy)
    }

    #[tokio::test]
    async fn streaming_body_idle_timeout_aborts_and_closes_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                let n_conn = count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if tcp.read(&mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if n_conn == 0 {
                        // Send headers + first chunk, then stall forever.
                        let _ = tcp
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
                            )
                            .await;
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    } else {
                        let _ = tcp
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await;
                    }
                });
            }
        });

        let client = test_client(PoolPolicy::default());
        let origin = Origin::parse(&format!("http://{addr}")).unwrap();
        let req = Request::builder()
            .uri("/")
            .body(crate::Body::empty())
            .unwrap();
        let mut resp = send(&client, &origin, req).await.unwrap();
        resp.body_mut()
            .apply_stream_timeouts(Some(Duration::from_millis(80)), None);

        let mut body = resp.into_body();
        // First chunk arrives immediately.
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(&first[..], b"hello");

        // Next read stalls and must fail with TimedOut around 80 ms.
        let start = Instant::now();
        let err = body.frame().await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(1));

        // Subsequent request must open a fresh connection (broken one was NOT pooled).
        let req2 = Request::builder()
            .uri("/")
            .body(crate::Body::empty())
            .unwrap();
        let resp2 = send(&client, &origin, req2).await.unwrap();
        let bytes = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"ok");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn streaming_body_total_timeout_defeats_trickle_upstream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = tcp.read(&mut buf).await;
            let _ = tcp
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await;
            // Trickle 1 byte every 20 ms forever (defeats a 200 ms idle timeout).
            for _ in 0..100 {
                if tcp.write_all(b"1\r\nx\r\n").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        let client = test_client(PoolPolicy::default());
        let origin = Origin::parse(&format!("http://{addr}")).unwrap();
        let req = Request::builder()
            .uri("/")
            .body(crate::Body::empty())
            .unwrap();
        let mut resp = send(&client, &origin, req).await.unwrap();
        resp.body_mut().apply_stream_timeouts(
            Some(Duration::from_millis(500)),
            Some(tokio::time::Instant::now() + Duration::from_millis(120)),
        );

        let start = Instant::now();
        let res = resp.into_body().collect().await;
        let err = res.expect_err("trickle stream must trip total timeout");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn pool_max_conn_lifetime_rotates_old_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    break;
                };
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while tcp.read(&mut buf).await.unwrap_or(0) > 0 {
                        if tcp
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });
            }
        });

        let policy = PoolPolicy {
            max_conn_lifetime: Some(Duration::from_millis(60)),
            ..PoolPolicy::default()
        };
        let client = test_client(policy);
        let origin = Origin::parse(&format!("http://{addr}")).unwrap();

        for _ in 0..2 {
            let req = Request::builder()
                .uri("/")
                .body(crate::Body::empty())
                .unwrap();
            let resp = send(&client, &origin, req).await.unwrap();
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&bytes[..], b"ok");
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        tokio::time::sleep(Duration::from_millis(80)).await;
        let req = Request::builder()
            .uri("/")
            .body(crate::Body::empty())
            .unwrap();
        let resp = send(&client, &origin, req).await.unwrap();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"ok");
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            2,
            "connection past max_conn_lifetime must be rotated"
        );
    }
}
