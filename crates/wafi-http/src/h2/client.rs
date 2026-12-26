//! High-performance, security-hardened multiplexed RFC 9113 HTTP/2 client.
//!
//! Design & security highlights:
//! - `#![forbid(unsafe_code)]` with zero panics on untrusted server bytes.
//! - Single-task connection driver polling reads, writes, request bodies,
//!   flow-control updates, and keepalive timers directly with write coalescing
//!   and zero per-stream spawned tasks or locks.
//! - Full bidirectional streaming and trailers support for gRPC (`te: trailers`,
//!   trailers-only responses, DATA + trailing `HEADERS`, 1xx informational skip,
//!   immediate `RST_STREAM(CANCEL)` on request body errors such as `MessageLimit`).
//! - Connection pooling per `(is_https, host, port)` with singleflight dial
//!   coalescing, `SETTINGS_MAX_CONCURRENT_STREAMS` enforcement, `GOAWAY`
//!   draining, and TLS config isolation per [`H2Client`] instance.
//! - Strict RFC 9113 defenses against malicious upstreams: initial `SETTINGS`
//!   verification, `PUSH_PROMISE` rejection (`ENABLE_PUSH = 0`), even/idle
//!   stream rejection, CVE-2024-27316 `CONTINUATION` flood and HPACK bomb
//!   protection, strict pseudo/regular header and `Content-Length` validation,
//!   exact flow-control accounting, and control-frame flood limits.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body::{Body as HttpBody, Frame as BodyFrame, SizeHint};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_rustls::TlsConnector;

use crate::body::{Body, Error as BodyError};
use crate::h2::frame::{
    CONNECTION_PREFACE, DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, ErrorCode,
    FRAME_HEADER_LEN, Frame, FrameError, FrameHeader, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, Setting,
    parse_frame, write_data_frame, write_goaway, write_headers_sequence, write_ping,
    write_rst_stream, write_settings, write_settings_ack, write_window_update,
};
use crate::h2::hpack::{Decoder as HpackDecoder, Encoder as HpackEncoder, HpackError};
use crate::h2::{is_valid_header_value, is_valid_regular_header_name};

/// Maximum client stream ID allowed before retiring a connection for new streams.
const MAX_CLIENT_STREAM_ID: u32 = 0x7fff_fff0;

/// Soft high-water mark for coalescing outbound DATA frames before yielding to socket writes.
const WRITE_HIGH_WATER: usize = 64 * 1024;

/// Hard cap on queued outbound bytes (protects against PING/SETTINGS flood by non-reading peer).
const MAX_WRITE_BUF_BYTES: usize = 4 * 1024 * 1024;

/// Cap our HPACK encoder dynamic table size against peers advertising huge `HEADER_TABLE_SIZE`.
const MAX_ENCODER_TABLE_SIZE: usize = 64 * 1024;

/// Maximum remembered locally-reset stream IDs so in-flight frames after `RST_STREAM(CANCEL)`
/// do not tear down healthy multiplexed streams.
const MAX_REMEMBERED_RESETS: usize = 512;

/// Maximum consecutive 1xx informational responses permitted on a single stream.
const MAX_INFO_RESPONSES: usize = 16;

/// Maximum consecutive empty DATA frames (without `END_STREAM`) allowed before aborting.
const MAX_CONSECUTIVE_EMPTY_DATA: usize = 64;

/// Non-`END_STREAM` `DATA` frames smaller than this threshold are counted toward
/// `MAX_CONSECUTIVE_TINY_DATA` to stop 1-byte `DATA` memory amplification.
const MIN_UNMETERED_DATA_FRAME_BYTES: usize = 64;

/// Maximum consecutive tiny (< 64 byte) non-`END_STREAM` DATA frames allowed.
const MAX_CONSECUTIVE_TINY_DATA: usize = 512;

/// Maximum unread `DATA` frame chunks queued per response stream / connection.
const MAX_QUEUED_DATA_CHUNKS_PER_STREAM: usize = 2048;
const MAX_QUEUED_DATA_CHUNKS_PER_CONN: usize = 8192;

/// Maximum `SETTINGS_INITIAL_WINDOW_SIZE` entries accepted within a single `SETTINGS` frame.
const MAX_INITIAL_WINDOW_SETTINGS_PER_FRAME: usize = 4;

/// Maximum consecutive non-productive control frames (PING/SETTINGS/PRIORITY/Unknown) allowed.
const MAX_CONSECUTIVE_CONTROL_FRAMES: usize = 256;

/// Maximum concurrent HTTP/2 connections cached per origin in the pool.
/// Prevents an upstream advertising `SETTINGS_MAX_CONCURRENT_STREAMS = 0`
/// from causing unbounded TCP/TLS dialing.
const MAX_CONNS_PER_POOL_KEY: usize = 32;

/// Maximum poll iterations per driver tick to preserve Tokio cooperative fairness.
const MAX_POLL_ITERS: usize = 32;

/// Maximum time spent attempting to flush a terminal `GOAWAY` frame before closing.
const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(1);

// ---------------------------------------------------------------------------
// Public Configuration & Error Types
// ---------------------------------------------------------------------------

/// Configuration parameters for [`H2Client`] and [`connect_io`].
#[derive(Clone, Copy, Debug)]
pub struct H2ClientConfig {
    pub connect_timeout: Duration,
    pub pool_idle_timeout: Duration,
    pub initial_window_size: u32,
    pub conn_window_size: u32,
    pub max_frame_size: u32,
    pub max_header_list_size: usize,
    pub max_continuation_frames: usize,
    pub keepalive_interval: Option<Duration>,
    pub keepalive_timeout: Duration,
}

impl Default for H2ClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            pool_idle_timeout: Duration::from_secs(90),
            initial_window_size: 1_048_576,
            conn_window_size: 4_194_304,
            max_frame_size: 16_384,
            max_header_list_size: 65_536,
            max_continuation_frames: 8,
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_timeout: Duration::from_secs(20),
        }
    }
}

/// Errors returned by [`H2Client`] and [`H2Connection`].
#[derive(Debug)]
pub enum H2ClientError {
    InvalidUri(String),
    Connect(io::Error),
    Tls(io::Error),
    AlpnNotH2,
    Protocol(ErrorCode),
    StreamReset(ErrorCode),
    BodyError(BodyError),
    HeaderListTooLarge,
    GoAway(ErrorCode),
    ConnectionClosed,
    Timeout,
}

impl fmt::Display for H2ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUri(msg) => write!(f, "invalid HTTP/2 URI: {msg}"),
            Self::Connect(e) => write!(f, "HTTP/2 TCP connect error: {e}"),
            Self::Tls(e) => write!(f, "HTTP/2 TLS handshake error: {e}"),
            Self::AlpnNotH2 => f.write_str("TLS server did not negotiate ALPN h2"),
            Self::Protocol(code) => write!(f, "HTTP/2 protocol error: {code}"),
            Self::StreamReset(code) => write!(f, "HTTP/2 stream reset by peer: {code}"),
            Self::BodyError(e) => write!(f, "HTTP/2 request body error: {e}"),
            Self::HeaderListTooLarge => f.write_str("HTTP/2 response header list too large"),
            Self::GoAway(code) => write!(f, "HTTP/2 connection received GOAWAY: {code}"),
            Self::ConnectionClosed => f.write_str("HTTP/2 connection closed"),
            Self::Timeout => f.write_str("HTTP/2 operation timed out"),
        }
    }
}

impl std::error::Error for H2ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(e) | Self::Tls(e) => Some(e),
            Self::BodyError(e) => Some(e),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Response Body (`H2ClientBody`)
// ---------------------------------------------------------------------------

enum BodyEvent {
    Data { data: Bytes, end_stream: bool },
    Trailers(Box<HeaderMap>),
    Error(BodyError),
}

enum CtrlMsg {
    Consumed { stream_id: u32, amount: u32 },
    CancelStream { stream_id: u32, dropped_bytes: u32 },
}

/// Streaming HTTP/2 response body delivering DATA frames and trailing HEADERS.
///
/// Replenishes receive flow-control windows with backpressure as data is
/// consumed and sends `RST_STREAM(CANCEL)` cleanly if dropped before EOF.
pub struct H2ClientBody {
    stream_id: u32,
    rx: Option<mpsc::UnboundedReceiver<BodyEvent>>,
    ctrl_tx: Option<mpsc::UnboundedSender<CtrlMsg>>,
    stream_queued_chunks: Option<Arc<std::sync::atomic::AtomicUsize>>,
    conn_queued_chunks: Option<Arc<std::sync::atomic::AtomicUsize>>,
    remaining_cl: Option<u64>,
    finished: bool,
}

impl H2ClientBody {
    fn empty() -> Self {
        Self {
            stream_id: 0,
            rx: None,
            ctrl_tx: None,
            stream_queued_chunks: None,
            conn_queued_chunks: None,
            remaining_cl: Some(0),
            finished: true,
        }
    }

    fn streaming(
        stream_id: u32,
        rx: mpsc::UnboundedReceiver<BodyEvent>,
        ctrl_tx: mpsc::UnboundedSender<CtrlMsg>,
        stream_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
        conn_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
        expected_cl: Option<u64>,
    ) -> Self {
        Self {
            stream_id,
            rx: Some(rx),
            ctrl_tx: Some(ctrl_tx),
            stream_queued_chunks: Some(stream_queued_chunks),
            conn_queued_chunks: Some(conn_queued_chunks),
            remaining_cl: expected_cl,
            finished: false,
        }
    }
}

impl fmt::Debug for H2ClientBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("H2ClientBody")
            .field("stream_id", &self.stream_id)
            .field("finished", &self.finished)
            .finish()
    }
}

impl Drop for H2ClientBody {
    fn drop(&mut self) {
        let mut dropped_bytes = 0u32;
        let mut dropped_chunks = 0usize;
        if let Some(mut rx) = self.rx.take() {
            rx.close();
            while let Ok(ev) = rx.try_recv() {
                if let BodyEvent::Data { data, .. } = ev {
                    dropped_bytes =
                        dropped_bytes.saturating_add(data.len().min(u32::MAX as usize) as u32);
                    dropped_chunks += 1;
                }
            }
        }
        if dropped_chunks > 0 {
            if let Some(c) = &self.stream_queued_chunks {
                c.fetch_sub(dropped_chunks, Ordering::Relaxed);
            }
            if let Some(c) = &self.conn_queued_chunks {
                c.fetch_sub(dropped_chunks, Ordering::Relaxed);
            }
        }
        if (!self.finished || dropped_bytes > 0)
            && let Some(ctrl_tx) = self.ctrl_tx.take()
        {
            let _ = ctrl_tx.send(CtrlMsg::CancelStream {
                stream_id: self.stream_id,
                dropped_bytes,
            });
        }
    }
}

impl HttpBody for H2ClientBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
        if self.finished {
            return Poll::Ready(None);
        }
        let Some(rx) = self.rx.as_mut() else {
            self.finished = true;
            return Poll::Ready(None);
        };

        match rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.finished = true;
                self.rx = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(BodyEvent::Data { data, end_stream })) => {
                if let Some(c) = &self.stream_queued_chunks {
                    c.fetch_sub(1, Ordering::Relaxed);
                }
                if let Some(c) = &self.conn_queued_chunks {
                    c.fetch_sub(1, Ordering::Relaxed);
                }
                let len = data.len();
                if let Some(rem) = self.remaining_cl.as_mut() {
                    *rem = rem.saturating_sub(len as u64);
                }
                if len > 0
                    && let Some(ctrl_tx) = self.ctrl_tx.as_ref()
                {
                    let _ = ctrl_tx.send(CtrlMsg::Consumed {
                        stream_id: self.stream_id,
                        amount: len.min(u32::MAX as usize) as u32,
                    });
                }
                if end_stream {
                    self.finished = true;
                    self.rx = None;
                }
                Poll::Ready(Some(Ok(BodyFrame::data(data))))
            }
            Poll::Ready(Some(BodyEvent::Trailers(trailers))) => {
                self.finished = true;
                self.rx = None;
                Poll::Ready(Some(Ok(BodyFrame::trailers(*trailers))))
            }
            Poll::Ready(Some(BodyEvent::Error(err))) => {
                self.finished = true;
                self.rx = None;
                Poll::Ready(Some(Err(err)))
            }
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        self.finished
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        if self.finished {
            SizeHint::with_exact(0)
        } else if let Some(rem) = self.remaining_cl {
            SizeHint::with_exact(rem)
        } else {
            SizeHint::default()
        }
    }
}

// ---------------------------------------------------------------------------
// Shared Connection State & Permit Accounting
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum FatalReason {
    Protocol(ErrorCode),
    HeaderListTooLarge,
    GoAway(ErrorCode),
    Timeout,
    Closed,
}

impl FatalReason {
    fn to_client_error(self) -> H2ClientError {
        match self {
            Self::Protocol(code) => H2ClientError::Protocol(code),
            Self::HeaderListTooLarge => H2ClientError::HeaderListTooLarge,
            Self::GoAway(code) => H2ClientError::GoAway(code),
            Self::Timeout => H2ClientError::Timeout,
            Self::Closed => H2ClientError::ConnectionClosed,
        }
    }
}

struct ConnShared {
    closed: AtomicBool,
    draining: AtomicBool,
    active_streams: AtomicUsize,
    max_concurrent_streams: AtomicU32,
    next_stream_id: AtomicU32,
    idle_since: Mutex<Option<Instant>>,
    fatal: Mutex<Option<FatalReason>>,
}

impl ConnShared {
    fn new() -> Self {
        Self {
            closed: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            active_streams: AtomicUsize::new(0),
            max_concurrent_streams: AtomicU32::new(u32::MAX),
            next_stream_id: AtomicU32::new(1),
            idle_since: Mutex::new(Some(Instant::now())),
            fatal: Mutex::new(None),
        }
    }

    fn set_fatal(&self, reason: FatalReason) {
        if let Ok(mut guard) = self.fatal.lock()
            && guard.is_none()
        {
            *guard = Some(reason);
        }
    }

    fn fatal_error(&self) -> H2ClientError {
        self.fatal
            .lock()
            .ok()
            .and_then(|g| *g)
            .map(FatalReason::to_client_error)
            .unwrap_or(H2ClientError::ConnectionClosed)
    }

    fn mark_draining(&self, goaway_code: Option<ErrorCode>) {
        self.draining.store(true, Ordering::Release);
        if let Some(code) = goaway_code {
            self.set_fatal(FatalReason::GoAway(code));
        }
    }

    fn mark_closed(&self, reason: FatalReason) {
        self.set_fatal(reason);
        self.draining.store(true, Ordering::Release);
        self.closed.store(true, Ordering::Release);
    }

    fn is_idle_expired(&self, idle_timeout: Duration) -> bool {
        if self.active_streams.load(Ordering::Acquire) > 0 {
            return false;
        }
        self.idle_since
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|since| since.elapsed() >= idle_timeout)
    }

    fn mark_active(&self) {
        if let Ok(mut guard) = self.idle_since.lock() {
            *guard = None;
        }
    }

    fn mark_maybe_idle(&self) {
        if self.active_streams.load(Ordering::Acquire) == 0
            && let Ok(mut guard) = self.idle_since.lock()
            && guard.is_none()
        {
            *guard = Some(Instant::now());
        }
    }
}

/// RAII token tracking one reserved/active stream slot on a connection.
struct StreamPermit {
    shared: Arc<ConnShared>,
}

impl Drop for StreamPermit {
    fn drop(&mut self) {
        let prev = self.shared.active_streams.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            self.shared.mark_maybe_idle();
        }
    }
}

// ---------------------------------------------------------------------------
// Low-Level Multiplexed Connection Handle (`H2Connection`)
// ---------------------------------------------------------------------------

struct NewStreamCmd {
    method: String,
    scheme: String,
    authority: String,
    path: String,
    headers: Vec<(Bytes, Bytes)>,
    req_body: Option<Body>,
    is_head: bool,
    resp_tx: oneshot::Sender<Result<Response<H2ClientBody>, H2ClientError>>,
    _permit: StreamPermit,
}

/// Handle to a single live multiplexed HTTP/2 connection.
///
/// Cloning is cheap (`Arc`-backed) and multiple callers can send concurrent
/// requests over the same underlying connection.
#[derive(Clone)]
pub struct H2Connection {
    cmd_tx: mpsc::UnboundedSender<NewStreamCmd>,
    shared: Arc<ConnShared>,
    default_https: bool,
}

/// Creates a multiplexed HTTP/2 client connection over any `AsyncRead + AsyncWrite`
/// transport (useful for deterministic testing with `tokio::io::duplex` or custom
/// transports).
pub fn connect_io<IO>(io: IO, config: H2ClientConfig) -> H2Connection
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    H2Connection::spawn(io, config, false)
}

impl H2Connection {
    /// Creates a multiplexed HTTP/2 client connection over an arbitrary transport.
    pub fn connect_io<IO>(io: IO, config: H2ClientConfig) -> Self
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        Self::spawn(io, config, false)
    }

    fn spawn<IO>(io: IO, config: H2ClientConfig, default_https: bool) -> Self
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(ConnShared::new());
        let driver = ConnectionDriver::new(io, config, cmd_rx, ctrl_tx, ctrl_rx, shared.clone());
        tokio::spawn(driver);
        Self {
            cmd_tx,
            shared,
            default_https,
        }
    }

    /// Returns `true` if the connection has permanently closed.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }

    /// Returns `true` if the connection can still accept new streams.
    #[inline]
    pub fn is_usable(&self) -> bool {
        !self.shared.closed.load(Ordering::Acquire)
            && !self.shared.draining.load(Ordering::Acquire)
            && self.shared.next_stream_id.load(Ordering::Acquire) < MAX_CLIENT_STREAM_ID
    }

    /// Returns the number of currently active or reserved streams on this connection.
    #[inline]
    pub fn active_streams(&self) -> usize {
        self.shared.active_streams.load(Ordering::Acquire)
    }

    /// Attempts to reserve a concurrency slot for pooling without exceeding
    /// the peer's `SETTINGS_MAX_CONCURRENT_STREAMS` or stream ID ceiling.
    fn try_reserve_for_pool(&self, idle_timeout: Duration) -> Option<StreamPermit> {
        if !self.is_usable() || self.shared.is_idle_expired(idle_timeout) {
            return None;
        }
        loop {
            let cur = self.shared.active_streams.load(Ordering::Acquire);
            let max = self.shared.max_concurrent_streams.load(Ordering::Acquire) as usize;
            if cur >= max || !self.is_usable() {
                return None;
            }
            if self
                .shared
                .active_streams
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.shared.mark_active();
                return Some(StreamPermit {
                    shared: self.shared.clone(),
                });
            }
        }
    }

    /// Sends an HTTP/2 request over this connection and returns the response once
    /// final response headers arrive.
    pub async fn request<B>(&self, req: Request<B>) -> Result<Response<H2ClientBody>, H2ClientError>
    where
        B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if self.shared.closed.load(Ordering::Acquire)
            || self.shared.draining.load(Ordering::Acquire)
        {
            return Err(self.shared.fatal_error());
        }
        self.shared.active_streams.fetch_add(1, Ordering::AcqRel);
        self.shared.mark_active();
        let permit = StreamPermit {
            shared: self.shared.clone(),
        };
        let target = extract_conn_request_target(req.uri(), req.headers(), self.default_https)?;
        self.send_with_permit(req, target, permit).await
    }

    async fn send_with_permit<B>(
        &self,
        req: Request<B>,
        target: RequestTarget,
        permit: StreamPermit,
    ) -> Result<Response<H2ClientBody>, H2ClientError>
    where
        B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (parts, body) = req.into_parts();
        let is_head = parts.method == Method::HEAD;
        let method = parts.method.as_str().to_string();
        let exact_body_len = if body.is_end_stream() {
            Some(0u64)
        } else {
            body.size_hint().exact()
        };
        let mut headers = sanitize_request_headers(&parts.headers);
        // RFC 9113 §8.1.1: never forward unverified, duplicate, malformed, or
        // mismatched `content-length` headers alongside streamed DATA frames.
        let cl_valid = match exact_body_len {
            None => false,
            Some(expected) => {
                let mut seen_cl = false;
                let mut all_match = true;
                for (name, val) in &headers {
                    if name.as_ref() == b"content-length" {
                        seen_cl = true;
                        if parse_content_length(val) != Some(expected) {
                            all_match = false;
                            break;
                        }
                    }
                }
                !seen_cl || all_match
            }
        };
        if !cl_valid {
            headers.retain(|(name, _)| name.as_ref() != b"content-length");
        }
        let req_body = if body.is_end_stream() {
            None
        } else {
            Some(Body::new(body))
        };

        let (resp_tx, resp_rx) = oneshot::channel();
        let cmd = NewStreamCmd {
            method,
            scheme: target.scheme,
            authority: target.authority,
            path: target.path,
            headers,
            req_body,
            is_head,
            resp_tx,
            _permit: permit,
        };

        if self.cmd_tx.send(cmd).is_err() {
            return Err(self.shared.fatal_error());
        }

        match resp_rx.await {
            Ok(res) => res,
            Err(_) => Err(self.shared.fatal_error()),
        }
    }
}

// ---------------------------------------------------------------------------
// Pooled Multiplexed Client (`H2Client`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PoolKey {
    is_https: bool,
    host: String,
    port: u16,
}

#[derive(Clone)]
enum DialState {
    InProgress,
    Ready(H2Connection),
    Failed(Arc<String>),
}

struct PoolEntry {
    conns: Vec<H2Connection>,
    dialing: Option<watch::Receiver<DialState>>,
}

struct H2ClientInner {
    tls: TlsConnector,
    config: H2ClientConfig,
    pool: Mutex<HashMap<PoolKey, PoolEntry>>,
    resolver: Option<Arc<dyn crate::h1::client::Resolve>>,
}

/// Pooled, multiplexed RFC 9113 HTTP/2 client supporting both `h2c` (`http://`)
/// and TLS with mandatory ALPN `h2` (`https://`).
///
/// Each `H2Client` owns its own connection pool and TLS configuration,
/// providing natural certificate/TLS isolation on reload.
#[derive(Clone)]
pub struct H2Client {
    inner: Arc<H2ClientInner>,
}

impl H2Client {
    /// Creates a new [`H2Client`] with its own connection pool and TLS config.
    ///
    /// Forces `alpn_protocols = vec![b"h2".to_vec()]` on the provided TLS
    /// configuration so HTTPS connections always negotiate HTTP/2.
    pub fn new(mut tls: rustls::ClientConfig, config: H2ClientConfig) -> Self {
        tls.alpn_protocols = vec![b"h2".to_vec()];
        Self {
            inner: Arc::new(H2ClientInner {
                tls: TlsConnector::from(Arc::new(tls)),
                config,
                pool: Mutex::new(HashMap::new()),
                resolver: None,
            }),
        }
    }

    /// Creates a new [`H2Client`] whose dialer resolves and validates every
    /// target host/IP through `resolver` before opening a TCP connection.
    pub fn with_dns_resolver(
        mut tls: rustls::ClientConfig,
        config: H2ClientConfig,
        resolver: Arc<dyn crate::h1::client::Resolve>,
    ) -> Self {
        tls.alpn_protocols = vec![b"h2".to_vec()];
        Self {
            inner: Arc::new(H2ClientInner {
                tls: TlsConnector::from(Arc::new(tls)),
                config,
                pool: Mutex::new(HashMap::new()),
                resolver: Some(resolver),
            }),
        }
    }

    /// Low-level constructor attaching an HTTP/2 client connection directly to
    /// an existing `AsyncRead + AsyncWrite` stream.
    pub fn connect_io<IO>(io: IO, config: H2ClientConfig) -> H2Connection
    where
        IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        connect_io(io, config)
    }

    /// Sends an HTTP/2 request, reusing an existing multiplexed connection from
    /// the pool when available or establishing a new one transparently.
    pub async fn request<B>(&self, req: Request<B>) -> Result<Response<H2ClientBody>, H2ClientError>
    where
        B: HttpBody<Data = Bytes> + Send + Unpin + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (key, connect_host, target) = parse_client_uri(req.uri())?;
        let (conn, permit) = self.acquire_connection(&key, &connect_host).await?;
        conn.send_with_permit(req, target, permit).await
    }

    async fn acquire_connection(
        &self,
        key: &PoolKey,
        connect_host: &str,
    ) -> Result<(H2Connection, StreamPermit), H2ClientError> {
        let idle_timeout = self.inner.config.pool_idle_timeout;

        loop {
            enum Action {
                Use(H2Connection, StreamPermit),
                WaitDial(watch::Receiver<DialState>),
                Dial(watch::Sender<DialState>),
            }

            let action = {
                let mut pool = self
                    .inner
                    .pool
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let entry = pool.entry(key.clone()).or_insert_with(|| PoolEntry {
                    conns: Vec::new(),
                    dialing: None,
                });

                // Evict closed, draining, stream-ID-exhausted, or idle-expired connections.
                entry
                    .conns
                    .retain(|c| c.is_usable() && !c.shared.is_idle_expired(idle_timeout));

                // Prefer the live connection with the fewest active streams that still has capacity.
                let mut picked = None;
                let mut best_idx = None;
                let mut best_load = usize::MAX;
                for (i, c) in entry.conns.iter().enumerate() {
                    let load = c.active_streams();
                    if load < best_load {
                        best_load = load;
                        best_idx = Some(i);
                    }
                }
                if let Some(i) = best_idx
                    && let Some(permit) = entry.conns[i].try_reserve_for_pool(idle_timeout)
                {
                    picked = Some((entry.conns[i].clone(), permit));
                }
                if picked.is_none() {
                    for c in &entry.conns {
                        if let Some(permit) = c.try_reserve_for_pool(idle_timeout) {
                            picked = Some((c.clone(), permit));
                            break;
                        }
                    }
                }

                if let Some((conn, permit)) = picked {
                    Action::Use(conn, permit)
                } else if let Some(rx) = entry.dialing.clone() {
                    Action::WaitDial(rx)
                } else if entry.conns.len() >= MAX_CONNS_PER_POOL_KEY {
                    return Err(H2ClientError::Protocol(ErrorCode::EnhanceYourCalm));
                } else {
                    let (tx, rx) = watch::channel(DialState::InProgress);
                    entry.dialing = Some(rx);
                    Action::Dial(tx)
                }
            };

            match action {
                Action::Use(conn, permit) => return Ok((conn, permit)),
                Action::WaitDial(mut rx) => loop {
                    let state = rx.borrow().clone();
                    match state {
                        DialState::InProgress => {
                            if rx.changed().await.is_err() {
                                break;
                            }
                        }
                        DialState::Ready(conn) => {
                            if let Some(permit) = conn.try_reserve_for_pool(idle_timeout) {
                                return Ok((conn, permit));
                            }
                            break;
                        }
                        DialState::Failed(reason) => {
                            return Err(H2ClientError::Connect(io::Error::other(reason.as_str())));
                        }
                    }
                },
                Action::Dial(tx) => {
                    let mut guard = DialGuard {
                        inner: self.inner.clone(),
                        key: key.clone(),
                        tx: Some(tx),
                        completed: false,
                    };
                    let conn = match self.dial_connection(key, connect_host).await {
                        Ok(conn) => conn,
                        Err(err) => {
                            guard.finish_failed(err.to_string());
                            return Err(err);
                        }
                    };
                    // Reserve our own slot before publishing so the dialer always gets a slot.
                    conn.shared.active_streams.fetch_add(1, Ordering::AcqRel);
                    conn.shared.mark_active();
                    let permit = StreamPermit {
                        shared: conn.shared.clone(),
                    };
                    guard.finish_ready(conn.clone());
                    return Ok((conn, permit));
                }
            }
        }
    }

    async fn dial_connection(
        &self,
        key: &PoolKey,
        connect_host: &str,
    ) -> Result<H2Connection, H2ClientError> {
        let cfg = self.inner.config;
        let is_https = key.is_https;
        let port = key.port;
        let tls = self.inner.tls.clone();
        let resolver = self.inner.resolver.clone();
        let host_owned = connect_host.to_string();

        let fut = async move {
            let tcp = if let Some(resolver) = resolver {
                let ips = resolver
                    .resolve(&host_owned)
                    .await
                    .map_err(H2ClientError::Connect)?;
                let mut last_err = None;
                let mut connected = None;
                for ip in ips {
                    match TcpStream::connect(std::net::SocketAddr::new(ip, port)).await {
                        Ok(s) => {
                            connected = Some(s);
                            break;
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
                match connected {
                    Some(s) => s,
                    None => {
                        return Err(H2ClientError::Connect(last_err.unwrap_or_else(|| {
                            io::Error::other("DNS resolver returned no addresses")
                        })));
                    }
                }
            } else {
                TcpStream::connect((host_owned.as_str(), port))
                    .await
                    .map_err(H2ClientError::Connect)?
            };
            let _ = tcp.set_nodelay(true);

            if is_https {
                let server_name = ServerName::try_from(host_owned.clone()).map_err(|_| {
                    H2ClientError::InvalidUri(format!("invalid TLS host: {host_owned}"))
                })?;
                let tls_stream = tls
                    .connect(server_name, tcp)
                    .await
                    .map_err(H2ClientError::Tls)?;
                let negotiated = tls_stream.get_ref().1.alpn_protocol();
                if negotiated != Some(b"h2".as_slice()) {
                    return Err(H2ClientError::AlpnNotH2);
                }
                Ok(H2Connection::spawn(tls_stream, cfg, true))
            } else {
                Ok(H2Connection::spawn(tcp, cfg, false))
            }
        };

        tokio::time::timeout(cfg.connect_timeout, fut)
            .await
            .map_err(|_| H2ClientError::Timeout)?
    }
}

/// Ensures singleflight `dialing` state is always cleaned up on error or task cancellation.
struct DialGuard {
    inner: Arc<H2ClientInner>,
    key: PoolKey,
    tx: Option<watch::Sender<DialState>>,
    completed: bool,
}

impl DialGuard {
    fn finish_ready(&mut self, conn: H2Connection) {
        self.completed = true;
        {
            let mut pool = self
                .inner
                .pool
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = pool.get_mut(&self.key) {
                entry.dialing = None;
                entry.conns.push(conn.clone());
            }
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(DialState::Ready(conn));
        }
    }

    fn finish_failed(&mut self, reason: String) {
        self.completed = true;
        {
            let mut pool = self
                .inner
                .pool
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(entry) = pool.get_mut(&self.key) {
                entry.dialing = None;
                if entry.conns.is_empty() {
                    pool.remove(&self.key);
                }
            }
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(DialState::Failed(Arc::new(reason)));
        }
    }
}

impl Drop for DialGuard {
    fn drop(&mut self) {
        if !self.completed {
            {
                let mut pool = self
                    .inner
                    .pool
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(entry) = pool.get_mut(&self.key) {
                    entry.dialing = None;
                    if entry.conns.is_empty() {
                        pool.remove(&self.key);
                    }
                }
            }
            if let Some(tx) = self.tx.take() {
                let _ = tx.send(DialState::Failed(Arc::new(
                    "upstream dial cancelled".to_string(),
                )));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// URI & Header Helpers
// ---------------------------------------------------------------------------

struct RequestTarget {
    scheme: String,
    authority: String,
    path: String,
}

fn format_authority(host: &str, port: u16, is_https: bool) -> String {
    let default_port = if is_https { 443 } else { 80 };
    let needs_brackets = host.contains(':') && !host.starts_with('[');
    if port == default_port {
        if needs_brackets {
            format!("[{host}]")
        } else {
            host.to_string()
        }
    } else if needs_brackets {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn parse_client_uri(uri: &Uri) -> Result<(PoolKey, String, RequestTarget), H2ClientError> {
    let scheme_str = uri
        .scheme_str()
        .ok_or_else(|| H2ClientError::InvalidUri("missing URI scheme".to_string()))?;
    let is_https = if scheme_str.eq_ignore_ascii_case("https") {
        true
    } else if scheme_str.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err(H2ClientError::InvalidUri(format!(
            "unsupported URI scheme: {scheme_str}"
        )));
    };

    let authority = uri
        .authority()
        .ok_or_else(|| H2ClientError::InvalidUri("missing URI authority".to_string()))?;
    let raw_host = authority.host();
    if raw_host.is_empty() {
        return Err(H2ClientError::InvalidUri("empty URI host".to_string()));
    }
    let port = authority
        .port_u16()
        .unwrap_or(if is_https { 443 } else { 80 });
    let connect_host = strip_ipv6_brackets(raw_host).to_string();
    if connect_host.is_empty() {
        return Err(H2ClientError::InvalidUri("empty URI host".to_string()));
    }

    let formatted_authority = format_authority(raw_host, port, is_https);
    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string();

    let key = PoolKey {
        is_https,
        host: raw_host.to_ascii_lowercase(),
        port,
    };
    let target = RequestTarget {
        scheme: if is_https {
            "https".to_string()
        } else {
            "http".to_string()
        },
        authority: formatted_authority,
        path,
    };
    Ok((key, connect_host, target))
}

fn extract_conn_request_target(
    uri: &Uri,
    headers: &HeaderMap,
    default_https: bool,
) -> Result<RequestTarget, H2ClientError> {
    if uri.scheme_str().is_some() || uri.authority().is_some() {
        let (_, _, target) = parse_client_uri(uri)?;
        return Ok(target);
    }

    let scheme = if default_https { "https" } else { "http" }.to_string();
    let authority = headers
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or("localhost")
        .to_string();
    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string();
    Ok(RequestTarget {
        scheme,
        authority,
        path,
    })
}

#[inline]
fn is_hop_by_hop_request_header(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection"
            | b"keep-alive"
            | b"proxy-connection"
            | b"transfer-encoding"
            | b"upgrade"
            | b"host"
    )
}

#[inline]
fn is_forbidden_response_header(name: &[u8], value: &[u8]) -> bool {
    match name {
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade" => {
            true
        }
        b"te" => !value.eq_ignore_ascii_case(b"trailers"),
        _ => false,
    }
}

fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&b) = bytes.first() {
        if b == b' ' || b == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = bytes.last() {
        if b == b' ' || b == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn sanitize_request_headers(headers: &HeaderMap) -> Vec<(Bytes, Bytes)> {
    let mut out = Vec::with_capacity(headers.len());
    for (name, value) in headers {
        let name_bytes = name.as_str().as_bytes();
        if is_hop_by_hop_request_header(name_bytes) {
            continue;
        }
        let val_bytes = trim_ows(value.as_bytes());
        if name_bytes == b"te" {
            if val_bytes.eq_ignore_ascii_case(b"trailers") {
                out.push((Bytes::from_static(b"te"), Bytes::from_static(b"trailers")));
            }
            continue;
        }
        if !is_valid_regular_header_name(name_bytes) || !is_valid_header_value(val_bytes) {
            continue;
        }
        out.push((
            Bytes::copy_from_slice(name_bytes),
            Bytes::copy_from_slice(val_bytes),
        ));
    }
    out
}

fn parse_status_code(val: &[u8]) -> Option<StatusCode> {
    if val.len() != 3 || !val.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let code =
        ((val[0] - b'0') as u16) * 100 + ((val[1] - b'0') as u16) * 10 + ((val[2] - b'0') as u16);
    if !(100..=599).contains(&code) {
        return None;
    }
    StatusCode::from_u16(code).ok()
}

fn parse_content_length(val: &[u8]) -> Option<u64> {
    if val.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in val {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(acc)
}

struct ValidatedResponseHeaders {
    status: StatusCode,
    headers: HeaderMap,
    content_length: Option<u64>,
}

fn validate_response_headers(
    fields: &[(Bytes, Bytes)],
) -> Result<ValidatedResponseHeaders, ErrorCode> {
    let mut status: Option<StatusCode> = None;
    let mut seen_regular = false;
    let mut content_length: Option<u64> = None;
    let mut headers = HeaderMap::with_capacity(fields.len());

    for (name, value) in fields {
        if name.starts_with(b":") {
            if seen_regular {
                return Err(ErrorCode::ProtocolError);
            }
            if name.as_ref() != b":status" || status.is_some() {
                return Err(ErrorCode::ProtocolError);
            }
            let code = parse_status_code(value).ok_or(ErrorCode::ProtocolError)?;
            status = Some(code);
        } else {
            seen_regular = true;
            if !is_valid_regular_header_name(name) || !is_valid_header_value(value) {
                return Err(ErrorCode::ProtocolError);
            }
            if is_forbidden_response_header(name, value) {
                return Err(ErrorCode::ProtocolError);
            }
            if name.as_ref() == b"content-length" {
                let parsed = parse_content_length(value).ok_or(ErrorCode::ProtocolError)?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(ErrorCode::ProtocolError);
                }
                content_length = Some(parsed);
            }
            let hname = HeaderName::from_bytes(name).map_err(|_| ErrorCode::ProtocolError)?;
            let hval = HeaderValue::from_bytes(value).map_err(|_| ErrorCode::ProtocolError)?;
            headers.append(hname, hval);
        }
    }

    let status = status.ok_or(ErrorCode::ProtocolError)?;
    Ok(ValidatedResponseHeaders {
        status,
        headers,
        content_length,
    })
}

fn validate_response_trailers(fields: &[(Bytes, Bytes)]) -> Result<HeaderMap, ErrorCode> {
    let mut trailers = HeaderMap::with_capacity(fields.len());
    for (name, value) in fields {
        if name.starts_with(b":") {
            return Err(ErrorCode::ProtocolError);
        }
        if !is_valid_regular_header_name(name) || !is_valid_header_value(value) {
            return Err(ErrorCode::ProtocolError);
        }
        if is_forbidden_response_header(name, value) || crate::headers::is_forbidden_trailer(name) {
            return Err(ErrorCode::ProtocolError);
        }
        let hname = HeaderName::from_bytes(name).map_err(|_| ErrorCode::ProtocolError)?;
        let hval = HeaderValue::from_bytes(value).map_err(|_| ErrorCode::ProtocolError)?;
        trailers.append(hname, hval);
    }
    Ok(trailers)
}

// ---------------------------------------------------------------------------
// Connection Driver State Machine
// ---------------------------------------------------------------------------

struct ContinuationState {
    stream_id: u32,
    end_stream: bool,
    is_locally_reset: bool,
    frames_received: usize,
    block: BytesMut,
}

struct StreamState {
    is_head: bool,
    final_headers_received: bool,
    info_responses_received: usize,
    recv_eof: bool,
    send_closed: bool,
    send_eof_pending: bool,
    send_window: i64,
    recv_window: i64,
    recv_unacked: u32,
    expected_content_length: Option<u64>,
    recv_bytes: u64,
    resp_tx: Option<oneshot::Sender<Result<Response<H2ClientBody>, H2ClientError>>>,
    body_tx: Option<mpsc::UnboundedSender<BodyEvent>>,
    queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
    req_body: Option<Body>,
    send_buf: Bytes,
    send_trailers: Option<HeaderMap>,
    _permit: StreamPermit,
}

enum ConnFailure {
    Protocol(ErrorCode),
    HeaderListTooLarge,
    Timeout,
    Closed,
}

impl ConnFailure {
    fn goaway_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Protocol(code) => Some(*code),
            Self::HeaderListTooLarge => Some(ErrorCode::EnhanceYourCalm),
            Self::Timeout => Some(ErrorCode::NoError),
            Self::Closed => None,
        }
    }

    fn fatal_reason(&self) -> FatalReason {
        match self {
            Self::Protocol(code) => FatalReason::Protocol(*code),
            Self::HeaderListTooLarge => FatalReason::HeaderListTooLarge,
            Self::Timeout => FatalReason::Timeout,
            Self::Closed => FatalReason::Closed,
        }
    }
}

enum DriverMode {
    Running,
    FlushingShutdown {
        deadline: Pin<Box<tokio::time::Sleep>>,
    },
}

struct LocallyResetTracker {
    order: VecDeque<u32>,
    set: HashSet<u32>,
}

impl LocallyResetTracker {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            set: HashSet::new(),
        }
    }

    fn insert(&mut self, stream_id: u32) {
        if self.set.insert(stream_id) {
            if self.order.len() >= MAX_REMEMBERED_RESETS
                && let Some(old) = self.order.pop_front()
            {
                self.set.remove(&old);
            }
            self.order.push_back(stream_id);
        }
    }

    #[inline]
    fn contains(&self, stream_id: u32) -> bool {
        self.set.contains(&stream_id)
    }
}

struct ConnectionDriver<IO> {
    io: IO,
    config: H2ClientConfig,
    local_initial_window_size: u32,
    local_conn_window_target: u32,
    local_max_frame_size: u32,

    cmd_rx: mpsc::UnboundedReceiver<NewStreamCmd>,
    cmd_closed: bool,
    ctrl_tx: mpsc::UnboundedSender<CtrlMsg>,
    ctrl_rx: mpsc::UnboundedReceiver<CtrlMsg>,
    shared: Arc<ConnShared>,

    read_buf: BytesMut,
    io_read_scratch: Box<[u8; 16_384]>,
    write_buf: Vec<u8>,
    write_pos: usize,
    needs_flush: bool,

    hpack_encoder: HpackEncoder,
    hpack_decoder: HpackDecoder,
    header_scratch: Vec<u8>,
    decoded_headers: Vec<(Bytes, Bytes)>,

    server_settings_received: bool,
    awaiting_settings_ack: bool,
    goaway_received: bool,
    goaway_code: ErrorCode,
    peer_initial_window_size: u32,
    peer_max_frame_size: u32,
    peer_max_concurrent_streams: u32,

    conn_send_window: i64,
    conn_recv_window: i64,
    conn_recv_unacked: u32,
    conn_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,

    next_stream_id: u32,
    last_allocated_stream_id: u32,
    rr_cursor: u32,

    streams: BTreeMap<u32, StreamState>,
    pending_streams: VecDeque<NewStreamCmd>,
    locally_reset: LocallyResetTracker,
    continuation: Option<ContinuationState>,

    consecutive_empty_data: usize,
    consecutive_tiny_data: usize,
    consecutive_control_frames: usize,

    last_read_activity: Instant,
    ping_seq: u64,
    pending_keepalive: Option<([u8; 8], Instant)>,
    keepalive_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    idle_since: Option<Instant>,
    idle_timer: Option<Pin<Box<tokio::time::Sleep>>>,

    mode: DriverMode,
}

impl<IO> ConnectionDriver<IO>
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    fn new(
        io: IO,
        config: H2ClientConfig,
        cmd_rx: mpsc::UnboundedReceiver<NewStreamCmd>,
        ctrl_tx: mpsc::UnboundedSender<CtrlMsg>,
        ctrl_rx: mpsc::UnboundedReceiver<CtrlMsg>,
        shared: Arc<ConnShared>,
    ) -> Self {
        let local_initial_window_size = config.initial_window_size.min(MAX_WINDOW_SIZE);
        let local_max_frame_size = config
            .max_frame_size
            .clamp(DEFAULT_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE);
        let clamped_conn_window = config.conn_window_size.min(MAX_WINDOW_SIZE);
        let local_conn_window_target = clamped_conn_window.max(DEFAULT_INITIAL_WINDOW_SIZE);

        let mut write_buf = Vec::with_capacity(4096);
        // RFC 9113 §3.4 client connection preface + initial SETTINGS (+ conn WINDOW_UPDATE).
        write_buf.extend_from_slice(CONNECTION_PREFACE);
        let settings = [
            Setting::EnablePush(false),
            Setting::InitialWindowSize(local_initial_window_size),
            Setting::MaxFrameSize(local_max_frame_size),
            Setting::MaxHeaderListSize(config.max_header_list_size.min(u32::MAX as usize) as u32),
        ];
        write_settings(&mut write_buf, &settings);
        if clamped_conn_window > DEFAULT_INITIAL_WINDOW_SIZE {
            write_window_update(
                &mut write_buf,
                0,
                clamped_conn_window - DEFAULT_INITIAL_WINDOW_SIZE,
            );
        }

        let now = Instant::now();
        let keepalive_timer = config
            .keepalive_interval
            .filter(|d| !d.is_zero())
            .map(|interval| Box::pin(tokio::time::sleep(interval)));
        let idle_timer = if !config.pool_idle_timeout.is_zero() {
            Some(Box::pin(tokio::time::sleep(config.pool_idle_timeout)))
        } else {
            None
        };

        Self {
            io,
            config,
            local_initial_window_size,
            local_conn_window_target,
            local_max_frame_size,
            cmd_rx,
            cmd_closed: false,
            ctrl_tx,
            ctrl_rx,
            shared,
            read_buf: BytesMut::with_capacity(16_384),
            io_read_scratch: Box::new([0u8; 16_384]),
            write_buf,
            write_pos: 0,
            needs_flush: true,
            hpack_encoder: HpackEncoder::new(),
            hpack_decoder: HpackDecoder::new(),
            header_scratch: Vec::with_capacity(512),
            decoded_headers: Vec::with_capacity(32),
            server_settings_received: false,
            awaiting_settings_ack: true,
            goaway_received: false,
            goaway_code: ErrorCode::NoError,
            peer_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            peer_max_concurrent_streams: u32::MAX,
            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE as i64,
            conn_recv_window: local_conn_window_target as i64,
            conn_recv_unacked: 0,
            conn_queued_chunks: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            next_stream_id: 1,
            last_allocated_stream_id: 0,
            rr_cursor: 0,
            streams: BTreeMap::new(),
            pending_streams: VecDeque::new(),
            locally_reset: LocallyResetTracker::new(),
            continuation: None,
            consecutive_empty_data: 0,
            consecutive_tiny_data: 0,
            consecutive_control_frames: 0,
            last_read_activity: now,
            ping_seq: 1,
            pending_keepalive: None,
            keepalive_timer,
            idle_since: Some(now),
            idle_timer,
            mode: DriverMode::Running,
        }
    }

    #[inline]
    fn conn_window_threshold(&self) -> u32 {
        (self.local_conn_window_target / 2).max(1)
    }

    #[inline]
    fn stream_window_threshold(&self) -> u32 {
        (self.local_initial_window_size / 2).max(1)
    }

    fn maybe_flush_conn_window(&mut self) {
        if self.conn_recv_unacked >= self.conn_window_threshold() {
            let max_add = (MAX_WINDOW_SIZE as i64 - self.conn_recv_window).max(0) as u32;
            let inc = self.conn_recv_unacked.min(max_add);
            if inc > 0 {
                write_window_update(&mut self.write_buf, 0, inc);
                self.conn_recv_window += inc as i64;
                self.conn_recv_unacked -= inc;
                self.needs_flush = true;
            }
        }
    }

    fn maybe_flush_stream_window(&mut self, stream_id: u32) {
        let threshold = self.stream_window_threshold();
        if let Some(st) = self.streams.get_mut(&stream_id)
            && !st.recv_eof
            && st.recv_unacked >= threshold
        {
            let max_add = (MAX_WINDOW_SIZE as i64 - st.recv_window).max(0) as u32;
            let inc = st.recv_unacked.min(max_add);
            if inc > 0 {
                write_window_update(&mut self.write_buf, stream_id, inc);
                st.recv_window += inc as i64;
                st.recv_unacked -= inc;
                self.needs_flush = true;
            }
        }
    }

    fn account_conn_unacked(&mut self, amount: u32) {
        if amount == 0 {
            return;
        }
        self.conn_recv_unacked = self.conn_recv_unacked.saturating_add(amount);
        self.maybe_flush_conn_window();
    }

    fn cancel_stream_locally(&mut self, stream_id: u32, code: ErrorCode) {
        if let Some(st) = self.streams.remove(&stream_id)
            && (!st.recv_eof || !st.send_closed)
        {
            write_rst_stream(&mut self.write_buf, stream_id, code);
            self.locally_reset.insert(stream_id);
            self.needs_flush = true;
        }
    }

    fn fail_stream_protocol(&mut self, stream_id: u32, code: ErrorCode) {
        if let Some(mut st) = self.streams.remove(&stream_id) {
            write_rst_stream(&mut self.write_buf, stream_id, code);
            self.locally_reset.insert(stream_id);
            self.needs_flush = true;
            if let Some(tx) = st.resp_tx.take() {
                let _ = tx.send(Err(H2ClientError::Protocol(code)));
            } else if let Some(tx) = st.body_tx.take() {
                let _ = tx.send(BodyEvent::Error(BodyError::new(H2ClientError::Protocol(
                    code,
                ))));
            }
        }
    }

    fn enter_failure_shutdown(&mut self, failure: ConnFailure) {
        let reason = failure.fatal_reason();
        self.shared.mark_closed(reason);

        // Fail all queued pending streams.
        while let Some(cmd) = self.pending_streams.pop_front() {
            let _ = cmd.resp_tx.send(Err(reason.to_client_error()));
        }

        // Fail all active streams.
        let active: Vec<(u32, StreamState)> =
            std::mem::take(&mut self.streams).into_iter().collect();
        for (_, mut st) in active {
            if let Some(tx) = st.resp_tx.take() {
                let _ = tx.send(Err(reason.to_client_error()));
            } else if let Some(tx) = st.body_tx.take() {
                let _ = tx.send(BodyEvent::Error(BodyError::new(reason.to_client_error())));
            }
        }

        if let Some(code) = failure.goaway_code() {
            write_goaway(&mut self.write_buf, 0, code, &[]);
            self.needs_flush = true;
            self.mode = DriverMode::FlushingShutdown {
                deadline: Box::pin(tokio::time::sleep(SHUTDOWN_FLUSH_TIMEOUT)),
            };
        } else {
            self.write_buf.clear();
            self.write_pos = 0;
            self.needs_flush = false;
            self.mode = DriverMode::FlushingShutdown {
                deadline: Box::pin(tokio::time::sleep(Duration::ZERO)),
            };
        }
    }

    fn drain_ctrl(&mut self, cx: &mut Context<'_>) -> bool {
        let mut progressed = false;
        while let Poll::Ready(Some(msg)) = self.ctrl_rx.poll_recv(cx) {
            progressed = true;
            match msg {
                CtrlMsg::Consumed { stream_id, amount } => {
                    self.account_conn_unacked(amount);
                    if let Some(st) = self.streams.get_mut(&stream_id)
                        && !st.recv_eof
                    {
                        st.recv_unacked = st.recv_unacked.saturating_add(amount);
                        self.maybe_flush_stream_window(stream_id);
                    }
                }
                CtrlMsg::CancelStream {
                    stream_id,
                    dropped_bytes,
                } => {
                    self.account_conn_unacked(dropped_bytes);
                    self.cancel_stream_locally(stream_id, ErrorCode::Cancel);
                }
            }
        }
        progressed
    }

    fn poll_cancelled_waiters(&mut self, cx: &mut Context<'_>) -> bool {
        let mut had = false;
        let mut cancelled = Vec::new();
        for (&stream_id, st) in self.streams.iter_mut() {
            if let Some(ref mut tx) = st.resp_tx
                && tx.poll_closed(cx).is_ready()
            {
                cancelled.push(stream_id);
            }
        }
        if !cancelled.is_empty() {
            had = true;
            for stream_id in cancelled {
                self.cancel_stream_locally(stream_id, ErrorCode::Cancel);
            }
        }
        // Also prune cancelled queued requests waiting behind peer concurrency
        // limits so they immediately release their `StreamPermit` and request body.
        let before = self.pending_streams.len();
        self.pending_streams
            .retain_mut(|cmd| cmd.resp_tx.poll_closed(cx).is_pending());
        if self.pending_streams.len() != before {
            had = true;
        }
        had
    }

    fn drain_new_streams(&mut self, cx: &mut Context<'_>) -> bool {
        let mut progressed = false;
        if !self.cmd_closed {
            loop {
                match self.cmd_rx.poll_recv(cx) {
                    Poll::Ready(Some(cmd)) => {
                        progressed = true;
                        if self.goaway_received {
                            let _ = cmd
                                .resp_tx
                                .send(Err(H2ClientError::GoAway(self.goaway_code)));
                        } else {
                            self.pending_streams.push_back(cmd);
                        }
                    }
                    Poll::Ready(None) => {
                        self.cmd_closed = true;
                        break;
                    }
                    Poll::Pending => break,
                }
            }
        }

        while !self.pending_streams.is_empty()
            && (self.streams.len() as u32) < self.peer_max_concurrent_streams
        {
            if self.goaway_received {
                if let Some(cmd) = self.pending_streams.pop_front() {
                    let _ = cmd
                        .resp_tx
                        .send(Err(H2ClientError::GoAway(self.goaway_code)));
                }
                continue;
            }
            if self.next_stream_id >= MAX_CLIENT_STREAM_ID {
                self.shared.mark_draining(None);
                while let Some(cmd) = self.pending_streams.pop_front() {
                    let _ = cmd.resp_tx.send(Err(H2ClientError::ConnectionClosed));
                }
                break;
            }

            let Some(cmd) = self.pending_streams.pop_front() else {
                break;
            };
            progressed = true;

            let stream_id = self.next_stream_id;
            self.next_stream_id = self.next_stream_id.saturating_add(2);
            self.last_allocated_stream_id = stream_id;
            self.shared
                .next_stream_id
                .store(self.next_stream_id, Ordering::Release);
            if self.next_stream_id >= MAX_CLIENT_STREAM_ID {
                self.shared.mark_draining(None);
            }

            self.header_scratch.clear();
            self.hpack_encoder.encode_header(
                b":method",
                cmd.method.as_bytes(),
                &mut self.header_scratch,
            );
            self.hpack_encoder.encode_header(
                b":scheme",
                cmd.scheme.as_bytes(),
                &mut self.header_scratch,
            );
            self.hpack_encoder.encode_header(
                b":authority",
                cmd.authority.as_bytes(),
                &mut self.header_scratch,
            );
            self.hpack_encoder.encode_header(
                b":path",
                cmd.path.as_bytes(),
                &mut self.header_scratch,
            );
            for (name, val) in &cmd.headers {
                self.hpack_encoder
                    .encode_header(name, val, &mut self.header_scratch);
            }

            let has_body = cmd.req_body.is_some();
            write_headers_sequence(
                &mut self.write_buf,
                stream_id,
                &self.header_scratch,
                !has_body,
                self.peer_max_frame_size,
            );
            self.needs_flush = true;
            self.idle_since = None;

            let state = StreamState {
                is_head: cmd.is_head,
                final_headers_received: false,
                info_responses_received: 0,
                recv_eof: false,
                send_closed: !has_body,
                send_eof_pending: false,
                send_window: self.peer_initial_window_size as i64,
                recv_window: self.local_initial_window_size as i64,
                recv_unacked: 0,
                expected_content_length: None,
                recv_bytes: 0,
                resp_tx: Some(cmd.resp_tx),
                body_tx: None,
                queued_chunks: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                req_body: cmd.req_body,
                send_buf: Bytes::new(),
                send_trailers: None,
                _permit: cmd._permit,
            };
            self.streams.insert(stream_id, state);
        }

        progressed
    }

    fn poll_request_bodies_and_write_data(&mut self, cx: &mut Context<'_>) -> bool {
        let mut progressed = false;
        let mut body_errors: Vec<(u32, BodyError)> = Vec::new();

        // 1. Poll active request bodies whose single-chunk buffer is currently empty.
        for (&stream_id, st) in self.streams.iter_mut() {
            if st.send_closed
                || !st.send_buf.is_empty()
                || st.send_trailers.is_some()
                || st.send_eof_pending
            {
                continue;
            }
            let Some(body) = st.req_body.as_mut() else {
                continue;
            };
            loop {
                match Pin::new(&mut *body).poll_frame(cx) {
                    Poll::Pending => break,
                    Poll::Ready(None) => {
                        st.req_body = None;
                        st.send_eof_pending = true;
                        progressed = true;
                        break;
                    }
                    Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                        Ok(data) => {
                            if data.is_empty() {
                                continue;
                            }
                            progressed = true;
                            st.send_buf = data;
                            if body.is_end_stream() {
                                st.req_body = None;
                                st.send_eof_pending = true;
                            }
                            break;
                        }
                        Err(frame) => {
                            if let Ok(trailers) = frame.into_trailers() {
                                progressed = true;
                                st.send_trailers = Some(trailers);
                                st.req_body = None;
                                break;
                            }
                        }
                    },
                    Poll::Ready(Some(Err(err))) => {
                        progressed = true;
                        st.req_body = None;
                        body_errors.push((stream_id, err));
                        break;
                    }
                }
            }
        }

        // Immediately RST_STREAM(CANCEL) any stream whose request body errored (e.g., MessageLimit).
        for (stream_id, err) in body_errors {
            if let Some(mut st) = self.streams.remove(&stream_id) {
                write_rst_stream(&mut self.write_buf, stream_id, ErrorCode::Cancel);
                self.locally_reset.insert(stream_id);
                self.needs_flush = true;
                if let Some(tx) = st.resp_tx.take() {
                    let _ = tx.send(Err(H2ClientError::BodyError(err)));
                } else if let Some(tx) = st.body_tx.take() {
                    let _ = tx.send(BodyEvent::Error(err));
                }
            }
        }

        // 2. Round-robin emit outbound DATA / trailing HEADERS / empty DATA(END_STREAM).
        let mut completed_streams: Vec<u32> = Vec::new();
        while self.write_buf.len().saturating_sub(self.write_pos) < WRITE_HIGH_WATER {
            let mut wrote_in_round = false;

            // Gather candidate stream IDs in round-robin order without allocation when empty.
            if self.streams.is_empty() {
                break;
            }
            let ids: Vec<u32> = self
                .streams
                .range((self.rr_cursor.saturating_add(1))..)
                .map(|(&id, _)| id)
                .chain(self.streams.range(..=self.rr_cursor).map(|(&id, _)| id))
                .collect();

            for stream_id in ids {
                if self.write_buf.len().saturating_sub(self.write_pos) >= WRITE_HIGH_WATER {
                    break;
                }
                let Some(st) = self.streams.get_mut(&stream_id) else {
                    continue;
                };
                if st.send_closed {
                    continue;
                }

                if !st.send_buf.is_empty() {
                    let avail = self.conn_send_window.min(st.send_window);
                    if avail <= 0 {
                        continue;
                    }
                    let max_chunk = (self.peer_max_frame_size as usize).max(1);
                    let take = st.send_buf.len().min(avail as usize).min(max_chunk);
                    let chunk = st.send_buf.split_to(take);
                    self.conn_send_window -= take as i64;
                    st.send_window -= take as i64;

                    let is_final =
                        st.send_buf.is_empty() && st.send_eof_pending && st.send_trailers.is_none();
                    write_data_frame(&mut self.write_buf, stream_id, &chunk, is_final);
                    self.needs_flush = true;
                    if is_final {
                        st.send_closed = true;
                        st.send_eof_pending = false;
                        if st.recv_eof {
                            completed_streams.push(stream_id);
                        }
                    }
                    self.rr_cursor = stream_id;
                    wrote_in_round = true;
                    progressed = true;
                } else if let Some(trailers) = st.send_trailers.take() {
                    let sanitized = sanitize_request_headers(&trailers);
                    self.header_scratch.clear();
                    for (name, val) in &sanitized {
                        if crate::headers::is_forbidden_trailer(name) {
                            continue;
                        }
                        self.hpack_encoder
                            .encode_header(name, val, &mut self.header_scratch);
                    }
                    if !self.header_scratch.is_empty() {
                        write_headers_sequence(
                            &mut self.write_buf,
                            stream_id,
                            &self.header_scratch,
                            true,
                            self.peer_max_frame_size,
                        );
                    } else {
                        write_data_frame(&mut self.write_buf, stream_id, &[], true);
                    }
                    self.needs_flush = true;
                    st.send_closed = true;
                    st.send_eof_pending = false;
                    if st.recv_eof {
                        completed_streams.push(stream_id);
                    }
                    self.rr_cursor = stream_id;
                    wrote_in_round = true;
                    progressed = true;
                } else if st.send_eof_pending {
                    write_data_frame(&mut self.write_buf, stream_id, &[], true);
                    self.needs_flush = true;
                    st.send_closed = true;
                    st.send_eof_pending = false;
                    if st.recv_eof {
                        completed_streams.push(stream_id);
                    }
                    self.rr_cursor = stream_id;
                    wrote_in_round = true;
                    progressed = true;
                }
            }

            if !wrote_in_round {
                break;
            }
        }

        for id in completed_streams {
            self.streams.remove(&id);
        }

        progressed
    }

    fn poll_reads(&mut self, cx: &mut Context<'_>) -> Result<ReadOutcome, ConnFailure> {
        let mut total_read = 0usize;
        const READ_BUDGET: usize = 64 * 1024;

        loop {
            if total_read >= READ_BUDGET {
                return Ok(ReadOutcome::Progressed);
            }
            let mut rb = ReadBuf::new(&mut self.io_read_scratch[..]);
            match Pin::new(&mut self.io).poll_read(cx, &mut rb) {
                Poll::Pending => {
                    return Ok(if total_read > 0 {
                        ReadOutcome::Progressed
                    } else {
                        ReadOutcome::Pending
                    });
                }
                Poll::Ready(Err(_)) => return Err(ConnFailure::Closed),
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        // Peer closed transport cleanly (EOF).
                        if !self.read_buf.is_empty()
                            || !self.streams.is_empty()
                            || !self.pending_streams.is_empty()
                            || self.continuation.is_some()
                        {
                            return Err(ConnFailure::Closed);
                        }
                        return Ok(ReadOutcome::CleanEof);
                    }
                    self.read_buf.extend_from_slice(filled);
                    total_read += filled.len();
                    self.last_read_activity = Instant::now();
                    self.process_buffered_frames()?;
                }
            }
        }
    }

    fn process_buffered_frames(&mut self) -> Result<(), ConnFailure> {
        while let Some(hdr) = FrameHeader::parse_slice(&self.read_buf) {
            // Reject oversized frame BEFORE waiting for or allocating its payload.
            if hdr.length > self.local_max_frame_size {
                return Err(ConnFailure::Protocol(ErrorCode::FrameSizeError));
            }
            let total_len = FRAME_HEADER_LEN + hdr.length as usize;
            if self.read_buf.len() < total_len {
                break;
            }
            let raw = self.read_buf.split_to(total_len).freeze();
            let payload = raw.slice(FRAME_HEADER_LEN..);

            let frame = match parse_frame(hdr, payload, self.local_max_frame_size) {
                Ok(f) => f,
                Err(FrameError::Connection(code)) => return Err(ConnFailure::Protocol(code)),
                Err(FrameError::Stream { stream_id, code }) => {
                    if !self.server_settings_received || self.continuation.is_some() {
                        return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
                    }
                    if stream_id == 0
                        || stream_id.is_multiple_of(2)
                        || stream_id > self.last_allocated_stream_id
                    {
                        return Err(ConnFailure::Protocol(code));
                    }
                    self.fail_stream_protocol(stream_id, code);
                    continue;
                }
            };

            self.handle_frame(frame)?;
        }

        if self.read_buf.is_empty() && self.read_buf.capacity() > 256 * 1024 {
            self.read_buf = BytesMut::with_capacity(16_384);
        }
        Ok(())
    }

    fn handle_frame(&mut self, frame: Frame) -> Result<(), ConnFailure> {
        // 1. RFC 9113 §3.5: Server's first frame MUST be a non-ACK SETTINGS frame.
        if !self.server_settings_received {
            match frame {
                Frame::Settings {
                    ack: false,
                    settings,
                } => {
                    self.server_settings_received = true;
                    return self.apply_peer_settings(&settings);
                }
                _ => return Err(ConnFailure::Protocol(ErrorCode::ProtocolError)),
            }
        }

        // 2. RFC 9113 §6.10: Strict CONTINUATION sequence enforcement (CVE-2024-27316).
        if self.continuation.is_some() {
            return self.handle_continuation_frame(frame);
        }

        match frame {
            Frame::Settings { ack, settings } => {
                if ack {
                    if self.awaiting_settings_ack {
                        self.awaiting_settings_ack = false;
                    } else {
                        self.consecutive_control_frames += 1;
                        if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                            return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                        }
                    }
                } else {
                    self.consecutive_control_frames += settings.len().max(1);
                    if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                        return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                    }
                    self.apply_peer_settings(&settings)?;
                }
                Ok(())
            }
            Frame::PushPromise { .. } => {
                // Client explicitly sent SETTINGS_ENABLE_PUSH = 0.
                Err(ConnFailure::Protocol(ErrorCode::ProtocolError))
            }
            Frame::Continuation { .. } => {
                // Unsolicited CONTINUATION outside a HEADERS block.
                Err(ConnFailure::Protocol(ErrorCode::ProtocolError))
            }
            Frame::Headers {
                stream_id,
                end_stream,
                end_headers,
                header_block,
                ..
            } => {
                self.consecutive_control_frames = 0;
                self.consecutive_empty_data = 0;
                self.handle_headers_start(stream_id, end_stream, end_headers, header_block)
            }
            Frame::Data {
                stream_id,
                end_stream,
                data,
                flow_controlled_len,
            } => {
                if !data.is_empty() {
                    self.consecutive_control_frames = 0;
                }
                self.handle_data(stream_id, end_stream, data, flow_controlled_len)
            }
            Frame::RstStream {
                stream_id,
                error_code,
            } => self.handle_rst_stream(stream_id, error_code),
            Frame::WindowUpdate {
                stream_id,
                increment,
            } => self.handle_window_update(stream_id, increment),
            Frame::Ping { ack, opaque_data } => {
                if ack {
                    if let Some((expected, _)) = self.pending_keepalive
                        && expected == opaque_data
                    {
                        self.pending_keepalive = None;
                        if let Some(interval) =
                            self.config.keepalive_interval.filter(|d| !d.is_zero())
                            && let Some(timer) = self.keepalive_timer.as_mut()
                        {
                            timer.as_mut().reset(tokio::time::Instant::now() + interval);
                        }
                    } else {
                        self.consecutive_control_frames += 1;
                        if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                            return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                        }
                    }
                } else {
                    self.consecutive_control_frames += 1;
                    if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                        return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                    }
                    write_ping(&mut self.write_buf, opaque_data, true);
                    self.needs_flush = true;
                }
                Ok(())
            }
            Frame::GoAway {
                last_stream_id,
                error_code,
                ..
            } => {
                if self.goaway_received {
                    self.consecutive_control_frames += 1;
                    if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                        return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                    }
                }
                self.handle_goaway(last_stream_id, error_code);
                Ok(())
            }
            Frame::Priority { .. } | Frame::Unknown { .. } => {
                self.consecutive_control_frames += 1;
                if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                    return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                }
                Ok(())
            }
        }
    }

    fn apply_peer_settings(&mut self, settings: &[Setting]) -> Result<(), ConnFailure> {
        let mut initial_window_updates = 0usize;
        for &setting in settings {
            match setting {
                Setting::HeaderTableSize(val) => {
                    let capped = (val as usize).min(MAX_ENCODER_TABLE_SIZE);
                    self.hpack_encoder.update_max_size(capped);
                }
                Setting::EnablePush(_) => {}
                Setting::MaxConcurrentStreams(val) => {
                    self.peer_max_concurrent_streams = val;
                    self.shared
                        .max_concurrent_streams
                        .store(val, Ordering::Release);
                }
                Setting::InitialWindowSize(new_val) => {
                    initial_window_updates += 1;
                    if initial_window_updates > MAX_INITIAL_WINDOW_SETTINGS_PER_FRAME {
                        return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                    }
                    let delta = (new_val as i64) - (self.peer_initial_window_size as i64);
                    self.peer_initial_window_size = new_val;
                    for st in self.streams.values_mut() {
                        let updated = st.send_window.checked_add(delta);
                        match updated {
                            Some(w) if w <= MAX_WINDOW_SIZE as i64 => st.send_window = w,
                            _ => return Err(ConnFailure::Protocol(ErrorCode::FlowControlError)),
                        }
                    }
                }
                Setting::MaxFrameSize(val) => {
                    self.peer_max_frame_size = val;
                }
                Setting::MaxHeaderListSize(_) => {}
            }
        }
        write_settings_ack(&mut self.write_buf);
        self.needs_flush = true;
        Ok(())
    }

    fn validate_server_stream_id(&self, stream_id: u32) -> Result<StreamLookup, ConnFailure> {
        if stream_id == 0
            || stream_id.is_multiple_of(2)
            || stream_id > self.last_allocated_stream_id
        {
            return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
        }
        if self.streams.contains_key(&stream_id) {
            return Ok(StreamLookup::Active);
        }
        if self.locally_reset.contains(stream_id) {
            return Ok(StreamLookup::LocallyReset);
        }
        Ok(StreamLookup::Closed)
    }

    fn handle_headers_start(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        header_block: Bytes,
    ) -> Result<(), ConnFailure> {
        let lookup = self.validate_server_stream_id(stream_id)?;
        let is_locally_reset = match lookup {
            StreamLookup::Active => false,
            StreamLookup::LocallyReset => true,
            StreamLookup::Closed => return Err(ConnFailure::Protocol(ErrorCode::StreamClosed)),
        };

        let raw_cap = self.config.max_header_list_size.saturating_add(64);
        if header_block.len() > raw_cap {
            return Err(ConnFailure::HeaderListTooLarge);
        }

        if end_headers {
            self.finish_header_block(stream_id, end_stream, is_locally_reset, &header_block)
        } else {
            let mut block = BytesMut::with_capacity(header_block.len());
            block.extend_from_slice(&header_block);
            self.continuation = Some(ContinuationState {
                stream_id,
                end_stream,
                is_locally_reset,
                frames_received: 0,
                block,
            });
            Ok(())
        }
    }

    fn handle_continuation_frame(&mut self, frame: Frame) -> Result<(), ConnFailure> {
        let Some(mut state) = self.continuation.take() else {
            return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
        };
        let Frame::Continuation {
            stream_id,
            end_headers,
            header_block,
        } = frame
        else {
            return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
        };
        if stream_id != state.stream_id {
            return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
        }

        state.frames_received += 1;
        if state.frames_received > self.config.max_continuation_frames {
            return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
        }

        let raw_cap = self.config.max_header_list_size.saturating_add(64);
        if state.block.len().saturating_add(header_block.len()) > raw_cap {
            return Err(ConnFailure::HeaderListTooLarge);
        }
        state.block.extend_from_slice(&header_block);

        if end_headers {
            let block = state.block.freeze();
            self.finish_header_block(
                state.stream_id,
                state.end_stream,
                state.is_locally_reset,
                &block,
            )
        } else {
            self.continuation = Some(state);
            Ok(())
        }
    }

    fn finish_header_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        is_locally_reset: bool,
        block: &[u8],
    ) -> Result<(), ConnFailure> {
        // Always decode HPACK to keep dynamic table synchronized across streams.
        self.decoded_headers.clear();
        if let Err(err) = self.hpack_decoder.decode(
            block,
            self.config.max_header_list_size,
            &mut self.decoded_headers,
        ) {
            return match err {
                HpackError::HeaderListTooLarge => Err(ConnFailure::HeaderListTooLarge),
                _ => Err(ConnFailure::Protocol(ErrorCode::CompressionError)),
            };
        }

        if is_locally_reset {
            return Ok(());
        }

        let Some(st) = self.streams.get(&stream_id) else {
            return Err(ConnFailure::Protocol(ErrorCode::StreamClosed));
        };
        if st.recv_eof {
            return Err(ConnFailure::Protocol(ErrorCode::StreamClosed));
        }

        if !st.final_headers_received {
            let validated = match validate_response_headers(&self.decoded_headers) {
                Ok(v) => v,
                Err(code) => {
                    self.fail_stream_protocol(stream_id, code);
                    return Ok(());
                }
            };

            // 1xx informational response handling (RFC 9113 §8.1 / §8.6).
            if validated.status.is_informational() {
                if validated.status == StatusCode::SWITCHING_PROTOCOLS || end_stream {
                    self.fail_stream_protocol(stream_id, ErrorCode::ProtocolError);
                    return Ok(());
                }
                if let Some(st) = self.streams.get_mut(&stream_id) {
                    st.info_responses_received += 1;
                    if st.info_responses_received > MAX_INFO_RESPONSES {
                        self.fail_stream_protocol(stream_id, ErrorCode::EnhanceYourCalm);
                    }
                }
                return Ok(());
            }

            let no_body_expected = st.is_head
                || validated.status == StatusCode::NO_CONTENT
                || validated.status == StatusCode::NOT_MODIFIED;
            let expected_cl = if no_body_expected {
                Some(0)
            } else {
                validated.content_length
            };

            // If END_STREAM is set on initial HEADERS, non-zero Content-Length is an underflow.
            if end_stream
                && let Some(expected) = expected_cl
                && expected != 0
            {
                self.fail_stream_protocol(stream_id, ErrorCode::ProtocolError);
                return Ok(());
            }

            let stream_queued_chunks = self
                .streams
                .get(&stream_id)
                .map(|st| st.queued_chunks.clone())
                .unwrap_or_else(|| Arc::new(std::sync::atomic::AtomicUsize::new(0)));
            let (body, body_tx) = if end_stream {
                (H2ClientBody::empty(), None)
            } else {
                let (tx, rx) = mpsc::unbounded_channel();
                (
                    H2ClientBody::streaming(
                        stream_id,
                        rx,
                        self.ctrl_tx.clone(),
                        stream_queued_chunks,
                        self.conn_queued_chunks.clone(),
                        if no_body_expected {
                            Some(0)
                        } else {
                            validated.content_length
                        },
                    ),
                    Some(tx),
                )
            };

            let mut resp = Response::new(body);
            *resp.status_mut() = validated.status;
            *resp.version_mut() = Version::HTTP_2;
            *resp.headers_mut() = validated.headers;

            let mut should_remove = false;
            if let Some(st) = self.streams.get_mut(&stream_id) {
                st.final_headers_received = true;
                st.expected_content_length = expected_cl;
                st.recv_eof = end_stream;
                st.body_tx = body_tx;
                if let Some(tx) = st.resp_tx.take()
                    && tx.send(Ok(resp)).is_err()
                    && !end_stream
                {
                    // Caller dropped request future right as headers arrived.
                    self.cancel_stream_locally(stream_id, ErrorCode::Cancel);
                    return Ok(());
                }
                should_remove = st.recv_eof && st.send_closed;
            }
            if should_remove {
                self.streams.remove(&stream_id);
            }
            Ok(())
        } else {
            // Trailing HEADERS frame: MUST have END_STREAM set (RFC 9113 §8.1).
            if !end_stream {
                self.fail_stream_protocol(stream_id, ErrorCode::ProtocolError);
                return Ok(());
            }
            let trailers = match validate_response_trailers(&self.decoded_headers) {
                Ok(t) => t,
                Err(code) => {
                    self.fail_stream_protocol(stream_id, code);
                    return Ok(());
                }
            };

            // Verify Content-Length exact match on END_STREAM.
            if let Some(st) = self.streams.get(&stream_id)
                && let Some(expected) = st.expected_content_length
                && st.recv_bytes != expected
            {
                self.fail_stream_protocol(stream_id, ErrorCode::ProtocolError);
                return Ok(());
            }

            let mut should_remove = false;
            if let Some(st) = self.streams.get_mut(&stream_id) {
                st.recv_eof = true;
                if let Some(tx) = st.body_tx.take() {
                    let _ = tx.send(BodyEvent::Trailers(Box::new(trailers)));
                }
                should_remove = st.send_closed;
            }
            if should_remove {
                self.streams.remove(&stream_id);
            }
            Ok(())
        }
    }

    fn handle_data(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        data: Bytes,
        flow_controlled_len: u32,
    ) -> Result<(), ConnFailure> {
        let lookup = self.validate_server_stream_id(stream_id)?;

        // Connection-level receive flow control ALWAYS applies to DATA frames (RFC 9113 §6.9).
        if (flow_controlled_len as i64) > self.conn_recv_window {
            return Err(ConnFailure::Protocol(ErrorCode::FlowControlError));
        }
        self.conn_recv_window -= flow_controlled_len as i64;

        match lookup {
            StreamLookup::Closed => {
                return Err(ConnFailure::Protocol(ErrorCode::StreamClosed));
            }
            StreamLookup::LocallyReset => {
                self.account_conn_unacked(flow_controlled_len);
                return Ok(());
            }
            StreamLookup::Active => {}
        }

        // Track empty / tiny non-final DATA floods (CVE-2019-9518 & 1-byte amplification).
        if data.is_empty() && !end_stream {
            self.consecutive_empty_data += 1;
            if self.consecutive_empty_data > MAX_CONSECUTIVE_EMPTY_DATA {
                return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
            }
        } else {
            self.consecutive_empty_data = 0;
        }
        if data.len() < MIN_UNMETERED_DATA_FRAME_BYTES && !end_stream {
            self.consecutive_tiny_data += 1;
            if self.consecutive_tiny_data > MAX_CONSECUTIVE_TINY_DATA {
                return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
            }
        } else {
            self.consecutive_tiny_data = 0;
        }

        let data_len = data.len() as u32;
        let pad_bytes = flow_controlled_len.saturating_sub(data_len);

        // Validate stream state and per-stream flow control.
        let stream_check = {
            let Some(st) = self.streams.get_mut(&stream_id) else {
                return Err(ConnFailure::Protocol(ErrorCode::StreamClosed));
            };
            if st.recv_eof {
                Err((ErrorCode::StreamClosed, true))
            } else if !st.final_headers_received {
                Err((ErrorCode::ProtocolError, false))
            } else if (flow_controlled_len as i64) > st.recv_window {
                Err((ErrorCode::FlowControlError, false))
            } else {
                st.recv_window -= flow_controlled_len as i64;
                if pad_bytes > 0 && !end_stream {
                    st.recv_unacked = st.recv_unacked.saturating_add(pad_bytes);
                }
                let new_recv = st.recv_bytes.checked_add(data_len as u64);
                match (new_recv, st.expected_content_length) {
                    (None, _) => Err((ErrorCode::ProtocolError, false)),
                    (Some(n), Some(expected)) if n > expected => {
                        Err((ErrorCode::ProtocolError, false))
                    }
                    (Some(n), Some(expected)) if end_stream && n != expected => {
                        Err((ErrorCode::ProtocolError, false))
                    }
                    (Some(n), _) => {
                        st.recv_bytes = n;
                        Ok(())
                    }
                }
            }
        };

        if let Err((code, is_conn_err)) = stream_check {
            self.account_conn_unacked(flow_controlled_len);
            if is_conn_err {
                return Err(ConnFailure::Protocol(code));
            }
            self.fail_stream_protocol(stream_id, code);
            return Ok(());
        }

        if pad_bytes > 0 {
            self.account_conn_unacked(pad_bytes);
            if !end_stream {
                self.maybe_flush_stream_window(stream_id);
            }
        }

        let mut should_remove = false;
        let mut rejected_bytes = 0u32;
        if let Some(st) = self.streams.get_mut(&stream_id) {
            if !data.is_empty() {
                if let Some(tx) = st.body_tx.as_ref() {
                    let stream_q = st.queued_chunks.load(Ordering::Relaxed);
                    let conn_q = self.conn_queued_chunks.load(Ordering::Relaxed);
                    if stream_q >= MAX_QUEUED_DATA_CHUNKS_PER_STREAM
                        || conn_q >= MAX_QUEUED_DATA_CHUNKS_PER_CONN
                    {
                        return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                    }
                    st.queued_chunks.fetch_add(1, Ordering::Relaxed);
                    self.conn_queued_chunks.fetch_add(1, Ordering::Relaxed);
                    if tx.send(BodyEvent::Data { data, end_stream }).is_err() {
                        st.queued_chunks.fetch_sub(1, Ordering::Relaxed);
                        self.conn_queued_chunks.fetch_sub(1, Ordering::Relaxed);
                        rejected_bytes = data_len;
                    }
                } else {
                    rejected_bytes = data_len;
                }
            }
            if end_stream {
                st.recv_eof = true;
                st.body_tx = None;
                should_remove = st.send_closed;
            }
        }

        if rejected_bytes > 0 {
            self.account_conn_unacked(rejected_bytes);
            if !end_stream {
                self.cancel_stream_locally(stream_id, ErrorCode::Cancel);
                return Ok(());
            }
        }

        if should_remove {
            self.streams.remove(&stream_id);
        }

        Ok(())
    }

    fn handle_rst_stream(
        &mut self,
        stream_id: u32,
        error_code: ErrorCode,
    ) -> Result<(), ConnFailure> {
        if stream_id == 0
            || stream_id.is_multiple_of(2)
            || stream_id > self.last_allocated_stream_id
        {
            return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
        }
        if let Some(mut st) = self.streams.remove(&stream_id) {
            self.consecutive_control_frames = 0;
            if let Some(tx) = st.resp_tx.take() {
                let _ = tx.send(Err(H2ClientError::StreamReset(error_code)));
            } else if !st.recv_eof
                && let Some(tx) = st.body_tx.take()
            {
                let _ = tx.send(BodyEvent::Error(BodyError::new(
                    H2ClientError::StreamReset(error_code),
                )));
            }
        } else {
            self.consecutive_control_frames += 1;
            if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
            }
        }
        Ok(())
    }

    fn handle_window_update(&mut self, stream_id: u32, increment: u32) -> Result<(), ConnFailure> {
        if stream_id == 0 {
            if increment < 1024 {
                self.consecutive_control_frames += 1;
                if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                    return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                }
            }
            let next = self.conn_send_window.checked_add(increment as i64);
            match next {
                Some(w) if w <= MAX_WINDOW_SIZE as i64 => {
                    self.conn_send_window = w;
                    Ok(())
                }
                _ => Err(ConnFailure::Protocol(ErrorCode::FlowControlError)),
            }
        } else {
            if stream_id.is_multiple_of(2) || stream_id > self.last_allocated_stream_id {
                return Err(ConnFailure::Protocol(ErrorCode::ProtocolError));
            }
            if let Some(st) = self.streams.get_mut(&stream_id) {
                if increment < 1024 {
                    self.consecutive_control_frames += 1;
                    if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                        return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                    }
                }
                let next = st.send_window.checked_add(increment as i64);
                match next {
                    Some(w) if w <= MAX_WINDOW_SIZE as i64 => {
                        st.send_window = w;
                    }
                    _ => {
                        self.fail_stream_protocol(stream_id, ErrorCode::FlowControlError);
                    }
                }
            } else {
                self.consecutive_control_frames += 1;
                if self.consecutive_control_frames > MAX_CONSECUTIVE_CONTROL_FRAMES {
                    return Err(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                }
            }
            Ok(())
        }
    }

    fn handle_goaway(&mut self, last_stream_id: u32, error_code: ErrorCode) {
        self.goaway_received = true;
        self.goaway_code = error_code;
        self.shared.mark_draining(Some(error_code));

        while let Some(cmd) = self.pending_streams.pop_front() {
            let _ = cmd.resp_tx.send(Err(H2ClientError::GoAway(error_code)));
        }

        // Streams with ID > last_stream_id were never processed by the peer and must fail.
        let affected: Vec<u32> = self
            .streams
            .range((last_stream_id.saturating_add(1))..)
            .map(|(&id, _)| id)
            .collect();
        for id in affected {
            if let Some(mut st) = self.streams.remove(&id) {
                if let Some(tx) = st.resp_tx.take() {
                    let _ = tx.send(Err(H2ClientError::GoAway(error_code)));
                } else if let Some(tx) = st.body_tx.take() {
                    let _ = tx.send(BodyEvent::Error(BodyError::new(H2ClientError::GoAway(
                        error_code,
                    ))));
                }
            }
        }
    }

    fn poll_flush_writes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => {
                    if self.write_pos >= 65_536 && self.write_pos * 2 >= self.write_buf.len() {
                        self.write_buf.drain(..self.write_pos);
                        self.write_pos = 0;
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
            }
        }

        if !self.write_buf.is_empty() {
            self.write_buf.clear();
            self.write_pos = 0;
            if self.write_buf.capacity() > 256 * 1024 {
                self.write_buf.shrink_to(65_536);
            }
        }

        if self.needs_flush {
            match Pin::new(&mut self.io).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    self.needs_flush = false;
                }
            }
        }

        Poll::Ready(Ok(()))
    }

    fn poll_timers(&mut self, cx: &mut Context<'_>) -> Result<bool, ConnFailure> {
        // 1. Keepalive PING + timeout.
        if let Some(interval) = self.config.keepalive_interval.filter(|d| !d.is_zero())
            && let Some(timer) = self.keepalive_timer.as_mut()
        {
            while timer.as_mut().poll(cx).is_ready() {
                if let Some((_, deadline)) = self.pending_keepalive {
                    if Instant::now() >= deadline {
                        return Err(ConnFailure::Timeout);
                    }
                    timer
                        .as_mut()
                        .reset(tokio::time::Instant::from_std(deadline));
                } else {
                    let elapsed = self.last_read_activity.elapsed();
                    if elapsed >= interval {
                        let seq = self.ping_seq;
                        self.ping_seq = self.ping_seq.wrapping_add(1);
                        let opaque = seq.to_be_bytes();
                        write_ping(&mut self.write_buf, opaque, false);
                        self.needs_flush = true;
                        let deadline = Instant::now() + self.config.keepalive_timeout;
                        self.pending_keepalive = Some((opaque, deadline));
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::from_std(deadline));
                    } else {
                        let next_wake = self.last_read_activity + interval;
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::from_std(next_wake));
                    }
                }
            }
        }

        // 2. Pool idle timeout when no streams are active.
        if self.streams.is_empty() && self.pending_streams.is_empty() {
            let now = Instant::now();
            let since = *self.idle_since.get_or_insert(now);
            let idle_timeout = self.config.pool_idle_timeout;
            if !idle_timeout.is_zero() {
                if since.elapsed() >= idle_timeout {
                    return Ok(true);
                }
                if let Some(timer) = self.idle_timer.as_mut() {
                    while timer.as_mut().poll(cx).is_ready() {
                        if since.elapsed() >= idle_timeout {
                            return Ok(true);
                        }
                        let deadline = since + idle_timeout;
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::from_std(deadline));
                    }
                }
            }
        } else {
            self.idle_since = None;
        }

        Ok(false)
    }
}

enum StreamLookup {
    Active,
    LocallyReset,
    Closed,
}

enum ReadOutcome {
    Pending,
    Progressed,
    CleanEof,
}

impl<IO> Future for ConnectionDriver<IO>
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();

        for iter in 0..MAX_POLL_ITERS {
            if matches!(this.mode, DriverMode::FlushingShutdown { .. }) {
                match this.poll_flush_writes(cx) {
                    Poll::Ready(Ok(())) => {
                        let _ = Pin::new(&mut this.io).poll_shutdown(cx);
                        return Poll::Ready(());
                    }
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Pending => {
                        if let DriverMode::FlushingShutdown { deadline } = &mut this.mode
                            && deadline.as_mut().poll(cx).is_ready()
                        {
                            return Poll::Ready(());
                        }
                        return Poll::Pending;
                    }
                }
            }

            let mut progressed = false;

            if this.drain_ctrl(cx) {
                progressed = true;
            }
            if this.poll_cancelled_waiters(cx) {
                progressed = true;
            }
            if this.drain_new_streams(cx) {
                progressed = true;
            }

            match this.poll_reads(cx) {
                Ok(ReadOutcome::Progressed) => {
                    progressed = true;
                }
                Ok(ReadOutcome::Pending) => {}
                Ok(ReadOutcome::CleanEof) => {
                    this.shared.mark_closed(FatalReason::Closed);
                    return Poll::Ready(());
                }
                Err(failure) => {
                    this.enter_failure_shutdown(failure);
                    continue;
                }
            }

            if this.poll_request_bodies_and_write_data(cx) {
                progressed = true;
            }

            // Protect against slow-reading peer causing unbounded control-frame write buildup.
            if this.write_buf.len().saturating_sub(this.write_pos) > MAX_WRITE_BUF_BYTES {
                this.enter_failure_shutdown(ConnFailure::Protocol(ErrorCode::EnhanceYourCalm));
                continue;
            }

            match this.poll_timers(cx) {
                Ok(true) => {
                    // Graceful idle shutdown.
                    this.shared.mark_closed(FatalReason::Closed);
                    write_goaway(&mut this.write_buf, 0, ErrorCode::NoError, &[]);
                    this.needs_flush = true;
                    this.mode = DriverMode::FlushingShutdown {
                        deadline: Box::pin(tokio::time::sleep(SHUTDOWN_FLUSH_TIMEOUT)),
                    };
                    continue;
                }
                Ok(false) => {}
                Err(failure) => {
                    this.enter_failure_shutdown(failure);
                    continue;
                }
            }

            // Flush any pending outbound frames.
            if this.write_pos < this.write_buf.len() || this.needs_flush {
                match this.poll_flush_writes(cx) {
                    Poll::Ready(Ok(())) => {
                        progressed = true;
                    }
                    Poll::Ready(Err(_)) => {
                        this.enter_failure_shutdown(ConnFailure::Closed);
                        continue;
                    }
                    Poll::Pending => {}
                }
            }

            // Clean exit once draining/dropped and all remaining streams + writes finished.
            if this.streams.is_empty()
                && this.pending_streams.is_empty()
                && (this.goaway_received || this.cmd_closed)
                && this.write_pos >= this.write_buf.len()
                && !this.needs_flush
            {
                let reason = if this.goaway_received {
                    FatalReason::GoAway(this.goaway_code)
                } else {
                    FatalReason::Closed
                };
                this.shared.mark_closed(reason);
                return Poll::Ready(());
            }

            if !progressed {
                return Poll::Pending;
            }
            if iter + 1 == MAX_POLL_ITERS {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }

        Poll::Pending
    }
}
