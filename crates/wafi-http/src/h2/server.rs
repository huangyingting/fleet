//! High-performance, security-hardened RFC 9113 HTTP/2 server.
//!
//! Security & RFC 9113 defenses:
//! - `#![forbid(unsafe_code)]`; zero panics on untrusted wire bytes.
//! - Exact 24-byte connection preface + mandatory initial non-ACK `SETTINGS`.
//! - Rapid Reset (CVE-2023-44487) AND MadeYouReset (CVE-2025-8671) token bucket
//!   metering both client-sent `RST_STREAM` and server-emitted `RST_STREAM`
//!   caused by client stream errors.
//! - CONTINUATION flood (CVE-2024-27316): frame count cap, total encoded byte
//!   cap, strict non-interleaving enforcement, and incomplete-block timeout.
//! - Control-frame flood metering (non-ACK `PING`, non-ACK `SETTINGS`,
//!   `PRIORITY`, empty non-`END_STREAM` `DATA`, unknown extension frames).
//! - HPACK bomb and compression-error defense via bounded `hpack::Decoder`,
//!   always terminating with connection-level `GOAWAY` if HPACK state desyncs.
//! - Strict RFC 9113 §8.3.1 pseudo-header, `:authority`/`host` consistency,
//!   hop-by-hop header, and `Content-Length` validation.
//! - Connection + per-stream receive/send flow control with backpressure and
//!   batched `WINDOW_UPDATE` replenishment.
//! - Akamai-style H2 fingerprint extraction (`SETTINGS|WINDOW_UPDATE`).
//! - 2-phase graceful `GOAWAY` drain and keepalive `PING` health checking.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use http_body::{Body as HttpBody, Frame as BodyFrame, SizeHint};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc, watch};

use crate::body::Error as BodyError;
use crate::buf::{ConnBuf, PooledBuf};
use crate::h1::server::cached_date_value;
use crate::h2::frame::{
    self, CONNECTION_PREFACE, DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, ErrorCode,
    FRAME_HEADER_LEN, Frame, FrameError, FrameHeader, MAX_MAX_FRAME_SIZE, MAX_WINDOW_SIZE, Setting,
    flags, frame_type,
};
use crate::h2::hpack::{self, HeaderField, HpackError};
use crate::h2::{is_valid_header_value, is_valid_regular_header_name};
use crate::headers::{KnownHeader, is_valid_token};

/// Soft write-buffer high-water mark before pausing new DATA framing.
const WRITE_BUF_HIGH_WATER: usize = 64 * 1024;
/// Hard write-buffer cap before pausing socket reads (prevents unbounded growth
/// if a peer stops reading control responses).
const WRITE_BUF_HARD_CAP: usize = 256 * 1024;
/// Maximum in-flight response body chunks queued per stream handler task.
const RESPONSE_CHUNK_PERMITS: usize = 4;
/// Maximum number of recently closed stream IDs tracked for RFC 9113 §5.1.
const RECENTLY_CLOSED_CAP: usize = 1024;
/// Maximum client `SETTINGS` payload length recorded for H2 fingerprinting
/// (matches `crates/wafi-core/src/edge.rs`).
const FINGERPRINT_MAX_SETTINGS_LEN: usize = 120;
/// Maximum HPACK encoder dynamic table size our server will allocate even if a
/// peer advertises a huge `SETTINGS_HEADER_TABLE_SIZE`.
const MAX_SERVER_ENCODER_TABLE_SIZE: usize = 65_536;
/// Timeout for flushing a terminal `GOAWAY` frame before closing the socket.
const GOAWAY_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
/// Opaque payload for the 2-phase graceful drain `PING`.
const DRAIN_PING_OPAQUE: [u8; 8] = *b"WAFIDRN1";
/// Non-`END_STREAM` `DATA` frames smaller than this threshold are metered
/// against `control_bucket` to stop 1-byte `DATA` heap amplification floods.
const MIN_UNMETERED_DATA_FRAME_BYTES: usize = 64;
/// Maximum unread `DATA` frame chunks queued per stream before terminating the
/// connection with `ENHANCE_YOUR_CALM`.
const MAX_QUEUED_DATA_CHUNKS_PER_STREAM: usize = 2048;
/// Maximum unread `DATA` frame chunks queued across all streams on a connection.
const MAX_QUEUED_DATA_CHUNKS_PER_CONN: usize = 8192;
/// Maximum `SETTINGS_INITIAL_WINDOW_SIZE` entries accepted within a single
/// `SETTINGS` frame.
const MAX_INITIAL_WINDOW_SETTINGS_PER_FRAME: usize = 4;

// ---------------------------------------------------------------------------
// Public Configuration & Lifecycle Hooks
// ---------------------------------------------------------------------------

/// Configuration for the RFC 9113 HTTP/2 server.
#[derive(Clone, Copy, Debug)]
pub struct H2ServerConfig {
    pub max_concurrent_streams: u32,
    pub initial_window_size: u32,
    pub conn_window_size: u32,
    pub max_frame_size: u32,
    pub max_header_list_size: usize,
    pub header_table_size: usize,
    pub max_continuation_frames: usize,
    pub max_rst_burst: f64,
    pub max_rst_per_sec: f64,
    pub max_control_burst: f64,
    pub max_control_per_sec: f64,
    pub keepalive_interval: Option<Duration>,
    pub keepalive_timeout: Duration,
    pub header_read_timeout: Duration,
    pub drain_grace: Duration,
}

impl Default for H2ServerConfig {
    fn default() -> Self {
        Self {
            max_concurrent_streams: 128,
            initial_window_size: 1_048_576,
            conn_window_size: 4_194_304,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_header_list_size: 65_536,
            header_table_size: hpack::DEFAULT_HEADER_TABLE_SIZE,
            max_continuation_frames: 8,
            max_rst_burst: 100.0,
            max_rst_per_sec: 50.0,
            max_control_burst: 500.0,
            max_control_per_sec: 50.0,
            keepalive_interval: Some(Duration::from_secs(30)),
            keepalive_timeout: Duration::from_secs(20),
            header_read_timeout: Duration::from_secs(15),
            drain_grace: Duration::from_secs(30),
        }
    }
}

impl H2ServerConfig {
    #[inline]
    fn effective_max_frame_size(&self) -> u32 {
        self.max_frame_size
            .clamp(DEFAULT_MAX_FRAME_SIZE, MAX_MAX_FRAME_SIZE)
    }

    #[inline]
    fn effective_initial_window_size(&self) -> u32 {
        self.initial_window_size.min(MAX_WINDOW_SIZE)
    }

    #[inline]
    fn effective_conn_window_size(&self) -> u32 {
        self.conn_window_size
            .clamp(DEFAULT_INITIAL_WINDOW_SIZE, MAX_WINDOW_SIZE)
    }

    #[inline]
    fn max_encoded_header_block_bytes(&self) -> usize {
        self.max_header_list_size.saturating_mul(2).max(65_536)
    }
}

/// Connection and stream observability/security hooks invoked inline by the
/// HTTP/2 connection task.
pub trait H2ServerHooks: Send + Sync + 'static {
    fn on_stream_start(&self) {}
    fn on_stream_end(&self) {}
    fn on_stream_waiting(&self, _stream_id: u32, _waiting: bool) {}
    fn on_h2_flood(&self) {}
    fn on_h2_fingerprint(&self, _fingerprint: &str) {}
}

/// Default no-op implementation of [`H2ServerHooks`].
#[derive(Clone, Copy, Default)]
pub struct NoopH2Hooks;

impl H2ServerHooks for NoopH2Hooks {}

// ---------------------------------------------------------------------------
// Streaming Request Body (`H2RecvBody`)
// ---------------------------------------------------------------------------

enum RecvBodyItem {
    Data(Bytes),
    Trailers(Box<HeaderMap>),
    Error(BodyError),
}

enum ConnCmd {
    ReleaseRecvWindow { stream_id: u32, amount: u32 },
    RecvBodyDropped { stream_id: u32, unread_bytes: u32 },
}

struct StreamRecvBody {
    stream_id: u32,
    rx: mpsc::UnboundedReceiver<RecvBodyItem>,
    cmd_tx: mpsc::UnboundedSender<ConnCmd>,
    stream_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
    conn_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
    remaining_cl: Option<u64>,
    done: bool,
}

impl Drop for StreamRecvBody {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        // Close the channel before draining so the connection task sees
        // `send()` fail immediately and cannot enqueue another DATA chunk
        // after we finish accounting for unread bytes/chunks.
        self.rx.close();
        let mut unread: u32 = 0;
        let mut unread_chunks: usize = 0;
        while let Ok(item) = self.rx.try_recv() {
            if let RecvBodyItem::Data(b) = item {
                unread = unread.saturating_add(b.len().min(u32::MAX as usize) as u32);
                unread_chunks += 1;
            }
        }
        if unread_chunks > 0 {
            self.stream_queued_chunks
                .fetch_sub(unread_chunks, std::sync::atomic::Ordering::Relaxed);
            self.conn_queued_chunks
                .fetch_sub(unread_chunks, std::sync::atomic::Ordering::Relaxed);
        }
        let _ = self.cmd_tx.send(ConnCmd::RecvBodyDropped {
            stream_id: self.stream_id,
            unread_bytes: unread,
        });
    }
}

enum RecvBodyRepr {
    Empty,
    Stream(StreamRecvBody),
}

/// Incoming HTTP/2 request body yielding `DATA` chunks and optional trailing
/// `HEADERS` while providing receive flow-control backpressure to the
/// connection task.
pub struct H2RecvBody {
    repr: RecvBodyRepr,
}

impl H2RecvBody {
    #[inline]
    fn empty() -> Self {
        Self {
            repr: RecvBodyRepr::Empty,
        }
    }

    #[inline]
    fn streaming(
        stream_id: u32,
        rx: mpsc::UnboundedReceiver<RecvBodyItem>,
        cmd_tx: mpsc::UnboundedSender<ConnCmd>,
        stream_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
        conn_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
        content_length: Option<u64>,
    ) -> Self {
        Self {
            repr: RecvBodyRepr::Stream(StreamRecvBody {
                stream_id,
                rx,
                cmd_tx,
                stream_queued_chunks,
                conn_queued_chunks,
                remaining_cl: content_length,
                done: false,
            }),
        }
    }
}

impl fmt::Debug for H2RecvBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.repr {
            RecvBodyRepr::Empty => f.write_str("H2RecvBody::Empty"),
            RecvBodyRepr::Stream(s) => f
                .debug_struct("H2RecvBody::Stream")
                .field("stream_id", &s.stream_id)
                .field("done", &s.done)
                .field("remaining_cl", &s.remaining_cl)
                .finish(),
        }
    }
}

impl HttpBody for H2RecvBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
        match &mut self.get_mut().repr {
            RecvBodyRepr::Empty => Poll::Ready(None),
            RecvBodyRepr::Stream(s) => {
                if s.done {
                    return Poll::Ready(None);
                }
                match s.rx.poll_recv(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(None) => {
                        s.done = true;
                        Poll::Ready(None)
                    }
                    Poll::Ready(Some(RecvBodyItem::Data(bytes))) => {
                        s.stream_queued_chunks
                            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        s.conn_queued_chunks
                            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        let len = bytes.len().min(u32::MAX as usize) as u32;
                        if len > 0 {
                            let _ = s.cmd_tx.send(ConnCmd::ReleaseRecvWindow {
                                stream_id: s.stream_id,
                                amount: len,
                            });
                            if let Some(rem) = &mut s.remaining_cl {
                                *rem = rem.saturating_sub(bytes.len() as u64);
                            }
                        }
                        Poll::Ready(Some(Ok(BodyFrame::data(bytes))))
                    }
                    Poll::Ready(Some(RecvBodyItem::Trailers(trailers))) => {
                        s.done = true;
                        Poll::Ready(Some(Ok(BodyFrame::trailers(*trailers))))
                    }
                    Poll::Ready(Some(RecvBodyItem::Error(err))) => {
                        s.done = true;
                        Poll::Ready(Some(Err(err)))
                    }
                }
            }
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match &self.repr {
            RecvBodyRepr::Empty => true,
            RecvBodyRepr::Stream(s) => s.done,
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match &self.repr {
            RecvBodyRepr::Empty => SizeHint::with_exact(0),
            RecvBodyRepr::Stream(s) => {
                if s.done {
                    SizeHint::with_exact(0)
                } else if let Some(rem) = s.remaining_cl {
                    SizeHint::with_exact(rem)
                } else {
                    SizeHint::new()
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Public Entry Point
// ---------------------------------------------------------------------------

/// Serve HTTP/2 requests over `io`, starting from any already-sniffed `prefix`
/// bytes (e.g. from cleartext h2c protocol detection).
pub async fn serve<IO, S, F, Fut, B>(
    mut io: IO,
    prefix: &[u8],
    config: H2ServerConfig,
    drain: watch::Receiver<bool>,
    hooks: S,
    handler: F,
) -> io::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: H2ServerHooks,
    F: Fn(Request<H2RecvBody>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut read_buf = ConnBuf::new_large();
    if !prefix.is_empty() {
        read_buf.extend_from_slice(prefix);
    }

    // 1. Validate exact 24-byte client connection preface within header_read_timeout.
    let preface_deadline = tokio::time::Instant::now() + config.header_read_timeout;
    loop {
        let filled = read_buf.filled();
        let check_len = filled.len().min(CONNECTION_PREFACE.len());
        if filled[..check_len] != CONNECTION_PREFACE[..check_len] {
            let _ = io.shutdown().await;
            return Ok(());
        }
        if filled.len() >= CONNECTION_PREFACE.len() {
            read_buf.consume(CONNECTION_PREFACE.len());
            break;
        }
        let need = CONNECTION_PREFACE.len() - filled.len();
        match tokio::time::timeout_at(preface_deadline, read_buf.read_more(&mut io, need)).await {
            Ok(Ok(0)) => {
                let _ = io.shutdown().await;
                return Ok(());
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let _ = io.shutdown().await;
                return Ok(());
            }
        }
    }

    // 2. Construct connection state and enqueue Server Connection Preface.
    let mut conn = Connection::new(io, read_buf, config, drain, hooks, handler);
    conn.enqueue_server_preface();

    // 3. Drive the connection event loop until clean shutdown or terminal error.
    let run_res = conn.run().await;

    // 4. Flush any terminal GOAWAY frame and close the socket cleanly.
    conn.finish_shutdown(run_res).await
}

// ---------------------------------------------------------------------------
// Security Meters & Fingerprinting
// ---------------------------------------------------------------------------

struct TokenBucket {
    tokens: f64,
    burst: f64,
    per_sec: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(burst: f64, per_sec: f64) -> Self {
        let burst = if burst.is_finite() && burst > 0.0 {
            burst
        } else {
            0.0
        };
        let per_sec = if per_sec.is_finite() && per_sec > 0.0 {
            per_sec
        } else {
            0.0
        };
        Self {
            tokens: burst,
            burst,
            per_sec,
            last: Instant::now(),
        }
    }

    #[inline]
    fn take(&mut self) -> bool {
        self.take_n(1.0)
    }

    #[inline]
    fn take_n(&mut self, cost: f64) -> bool {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        if self.per_sec > 0.0 {
            self.tokens = (self.tokens + elapsed * self.per_sec).min(self.burst);
        }
        if self.tokens < cost {
            return false;
        }
        self.tokens -= cost;
        true
    }
}

/// Akamai-style H2 fingerprint extractor matching `crates/wafi-core/src/edge.rs`:
/// `SETTINGS|WINDOW_UPDATE` (e.g. `1:65536;2:0;4:6291456|15663105`, or `...|00`
/// if the first `HEADERS` arrives without a prior connection `WINDOW_UPDATE`).
#[derive(Default)]
struct H2FingerprintExtractor {
    settings: Option<String>,
    window: Option<u32>,
    done: bool,
}

impl H2FingerprintExtractor {
    fn on_settings_payload(&mut self, raw_payload: &[u8], hooks: &impl H2ServerHooks) {
        if self.done || self.settings.is_some() || raw_payload.len() > FINGERPRINT_MAX_SETTINGS_LEN
        {
            return;
        }
        let mut out = String::with_capacity(raw_payload.len() * 2);
        for (idx, chunk) in raw_payload.as_chunks::<6>().0.iter().enumerate() {
            if idx > 0 {
                out.push(';');
            }
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{id}:{val}");
        }
        self.settings = Some(out);
        if self.window.is_some() {
            self.finish(hooks);
        }
    }

    fn on_conn_window_update(&mut self, increment: u32, hooks: &impl H2ServerHooks) {
        if self.done || self.window.is_some() {
            return;
        }
        self.window = Some(increment);
        if self.settings.is_some() {
            self.finish(hooks);
        }
    }

    fn on_first_headers(&mut self, hooks: &impl H2ServerHooks) {
        if !self.done {
            self.finish(hooks);
        }
    }

    fn finish(&mut self, hooks: &impl H2ServerHooks) {
        if self.done {
            return;
        }
        self.done = true;
        if let Some(settings) = self.settings.take() {
            let fp = match self.window {
                Some(w) => format!("{settings}|{w}"),
                None => format!("{settings}|00"),
            };
            hooks.on_h2_fingerprint(&fp);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClosedReason {
    /// Server sent `RST_STREAM` on a stream that never had an open request body
    /// (e.g. refused stream or invalid initial headers).
    ServerReset,
    /// Server sent `RST_STREAM` while client was still sending request body/trailers.
    ServerResetReceiving,
    /// Client sent `RST_STREAM`.
    ClientReset,
    /// Client sent `END_STREAM` and the stream completed cleanly.
    RemoteEnded,
}

/// Bounded ring + map of recently closed stream IDs.
struct RecentlyClosed {
    order: VecDeque<u32>,
    reasons: HashMap<u32, ClosedReason>,
}

impl RecentlyClosed {
    fn new() -> Self {
        Self {
            order: VecDeque::new(),
            reasons: HashMap::new(),
        }
    }

    fn insert(&mut self, stream_id: u32, reason: ClosedReason) {
        if let Some(existing) = self.reasons.get_mut(&stream_id) {
            *existing = reason;
            return;
        }
        if self.order.len() >= RECENTLY_CLOSED_CAP
            && let Some(oldest) = self.order.pop_front()
        {
            self.reasons.remove(&oldest);
        }
        self.order.push_back(stream_id);
        self.reasons.insert(stream_id, reason);
    }

    #[inline]
    fn get(&self, stream_id: u32) -> Option<ClosedReason> {
        self.reasons.get(&stream_id).copied()
    }
}

// ---------------------------------------------------------------------------
// Stream & Handler Event Structures
// ---------------------------------------------------------------------------

struct ResponseHead {
    status: StatusCode,
    headers: HeaderMap,
}

enum StreamEvent {
    /// Complete response whose entire body (if any) and optional trailers were
    /// already synchronously available — enables single-write coalescing.
    CompleteResponse {
        stream_id: u32,
        head: ResponseHead,
        data: Bytes,
        trailers: Option<HeaderMap>,
    },
    /// Streaming response head (optionally accompanied by a ready first chunk).
    ResponseHead {
        stream_id: u32,
        head: ResponseHead,
        first_data: Option<Bytes>,
    },
    ResponseData {
        stream_id: u32,
        data: Bytes,
    },
    ResponseTrailers {
        stream_id: u32,
        trailers: HeaderMap,
    },
    ResponseEnd {
        stream_id: u32,
    },
    ResponseError {
        stream_id: u32,
    },
}

struct PendingHeaderBlock {
    stream_id: u32,
    end_stream: bool,
    is_trailers: bool,
    /// True if this is an in-flight trailer block for a stream the server
    /// recently reset (must still decode HPACK to avoid dynamic table desync).
    discard_after_decode: bool,
    buf: Vec<u8>,
    continuation_count: usize,
    started_at: Instant,
    max_encoded_bytes: usize,
}

struct StreamState {
    remote_end_stream: bool,
    local_end_stream: bool,
    recv_window: i64,
    recv_consumed: u32,
    send_window: i64,
    expected_content_length: Option<u64>,
    received_data_bytes: u64,
    body_tx: Option<mpsc::UnboundedSender<RecvBodyItem>>,
    queued_chunks: Arc<std::sync::atomic::AtomicUsize>,
    recv_body_dropped: bool,
    pending_head: Option<ResponseHead>,
    headers_sent: bool,
    pending_data: VecDeque<(Bytes, bool)>, // (chunk, releases_permit)
    pending_trailers: Option<HeaderMap>,
    body_finished: bool,
    queued_for_write: bool,
    waiting_hook_active: bool,
    send_sem: Arc<Semaphore>,
    task_handle: Option<tokio::task::JoinHandle<()>>,
}

impl StreamState {
    #[inline]
    fn set_waiting(&mut self, stream_id: u32, waiting: bool, hooks: &impl H2ServerHooks) {
        if self.waiting_hook_active != waiting {
            self.waiting_hook_active = waiting;
            hooks.on_stream_waiting(stream_id, waiting);
        }
    }

    #[inline]
    fn has_pending_write(&self) -> bool {
        if self.local_end_stream {
            return false;
        }
        (!self.headers_sent && self.pending_head.is_some())
            || !self.pending_data.is_empty()
            || (self.headers_sent && self.body_finished)
    }
}

enum DrainState {
    None,
    Phase1 {
        phase2_deadline: Instant,
        final_deadline: Instant,
    },
    Phase2 {
        last_stream_id: u32,
        final_deadline: Instant,
    },
}

#[derive(Clone, Copy, Debug)]
struct TerminalGoAway {
    last_stream_id: u32,
    error_code: ErrorCode,
    debug_data: &'static [u8],
}

// ---------------------------------------------------------------------------
// Core HTTP/2 Connection State Machine
// ---------------------------------------------------------------------------

struct Connection<IO, S, F, Fut, B>
where
    S: H2ServerHooks,
{
    io: IO,
    read_buf: ConnBuf,
    write_buf: PooledBuf,
    write_pos: usize,
    needs_flush: bool,
    /// Stream IDs currently blocked waiting on a pending socket write.
    socket_write_waiting: Vec<u32>,
    /// Stream IDs that contributed response bytes currently queued in `write_buf`.
    streams_in_write_buf: Vec<u32>,

    config: H2ServerConfig,
    hooks: S,
    handler: F,
    _marker: std::marker::PhantomData<fn() -> (Fut, B)>,

    hpack_decoder: hpack::Decoder,
    hpack_encoder: hpack::Encoder,
    decoded_fields: Vec<HeaderField>,
    hpack_encode_buf: Vec<u8>,

    /// True until the mandatory client initial non-ACK `SETTINGS` is received.
    awaiting_initial_settings: bool,
    initial_settings_deadline: Instant,
    /// True until client acknowledges our server `SETTINGS`.
    awaiting_settings_ack: bool,

    effective_max_frame_size: u32,
    stream_recv_window_target: u32,
    conn_recv_window_target: u32,
    conn_recv_window: i64,
    conn_recv_consumed: u32,
    conn_queued_chunks: Arc<std::sync::atomic::AtomicUsize>,

    conn_send_window: i64,
    peer_initial_window_size: u32,
    peer_max_frame_size: u32,

    max_client_stream_id: u32,
    active_streams: HashMap<u32, StreamState>,
    recently_closed: RecentlyClosed,
    write_queue: VecDeque<u32>,

    pending_headers: Option<PendingHeaderBlock>,
    rst_bucket: TokenBucket,
    control_bucket: TokenBucket,
    fingerprint: H2FingerprintExtractor,

    resp_tx: mpsc::UnboundedSender<StreamEvent>,
    resp_rx: mpsc::UnboundedReceiver<StreamEvent>,
    cmd_tx: mpsc::UnboundedSender<ConnCmd>,
    cmd_rx: mpsc::UnboundedReceiver<ConnCmd>,

    drain_fut: Option<Pin<Box<dyn Future<Output = bool> + Send>>>,
    drain_state: DrainState,

    last_read_at: Instant,
    keepalive_seq: u32,
    pending_keepalive: Option<([u8; 8], Instant)>,

    read_eof: bool,
    peer_goaway_received: bool,
    terminal_goaway: Option<TerminalGoAway>,
    done: bool,
}

impl<IO, S, F, Fut, B> Drop for Connection<IO, S, F, Fut, B>
where
    S: H2ServerHooks,
{
    fn drop(&mut self) {
        self.socket_write_waiting.clear();
        for (sid, mut st) in self.active_streams.drain() {
            if let Some(handle) = st.task_handle.take() {
                handle.abort();
            }
            if st.waiting_hook_active {
                st.waiting_hook_active = false;
                self.hooks.on_stream_waiting(sid, false);
            }
            self.hooks.on_stream_end();
        }
    }
}

impl<IO, S, F, Fut, B> Connection<IO, S, F, Fut, B>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: H2ServerHooks,
    F: Fn(Request<H2RecvBody>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    fn new(
        io: IO,
        read_buf: ConnBuf,
        config: H2ServerConfig,
        mut drain: watch::Receiver<bool>,
        hooks: S,
        handler: F,
    ) -> Self {
        let now = Instant::now();
        let effective_max_frame_size = config.effective_max_frame_size();
        let stream_recv_window_target = config.effective_initial_window_size();
        let conn_recv_window_target = config.effective_conn_window_size();

        // Allow RFC default 4096 until client ACKs our SETTINGS if config < 4096.
        let initial_decoder_limit = config
            .header_table_size
            .max(hpack::DEFAULT_HEADER_TABLE_SIZE);

        let (resp_tx, resp_rx) = mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();

        let already_draining = *drain.borrow();
        let drain_fut = if already_draining {
            None
        } else {
            Some(
                Box::pin(async move { drain.wait_for(|v| *v).await.is_ok() })
                    as Pin<Box<dyn Future<Output = bool> + Send>>,
            )
        };

        let mut conn = Self {
            io,
            read_buf,
            write_buf: PooledBuf::new_large(),
            write_pos: 0,
            needs_flush: false,
            socket_write_waiting: Vec::new(),
            streams_in_write_buf: Vec::new(),

            config,
            hooks,
            handler,
            _marker: std::marker::PhantomData,

            hpack_decoder: hpack::Decoder::with_max_size(initial_decoder_limit),
            hpack_encoder: hpack::Encoder::with_max_size(hpack::DEFAULT_HEADER_TABLE_SIZE),
            decoded_fields: Vec::with_capacity(32),
            hpack_encode_buf: Vec::with_capacity(512),

            awaiting_initial_settings: true,
            initial_settings_deadline: now + config.header_read_timeout,
            awaiting_settings_ack: true,

            effective_max_frame_size,
            stream_recv_window_target,
            conn_recv_window_target,
            conn_recv_window: conn_recv_window_target as i64,
            conn_recv_consumed: 0,
            conn_queued_chunks: Arc::new(std::sync::atomic::AtomicUsize::new(0)),

            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE as i64,
            peer_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,

            max_client_stream_id: 0,
            active_streams: HashMap::with_capacity(16),
            recently_closed: RecentlyClosed::new(),
            write_queue: VecDeque::with_capacity(16),

            pending_headers: None,
            rst_bucket: TokenBucket::new(config.max_rst_burst, config.max_rst_per_sec),
            control_bucket: TokenBucket::new(config.max_control_burst, config.max_control_per_sec),
            fingerprint: H2FingerprintExtractor::default(),

            resp_tx,
            resp_rx,
            cmd_tx,
            cmd_rx,

            drain_fut,
            drain_state: DrainState::None,

            last_read_at: now,
            keepalive_seq: 0,
            pending_keepalive: None,

            read_eof: false,
            peer_goaway_received: false,
            terminal_goaway: None,
            done: false,
        };

        if already_draining {
            conn.start_drain_phase1();
        }
        conn
    }

    fn enqueue_server_preface(&mut self) {
        let header_table_size = self.config.header_table_size.min(u32::MAX as usize) as u32;
        let max_header_list_size = self.config.max_header_list_size.min(u32::MAX as usize) as u32;
        let settings = [
            Setting::HeaderTableSize(header_table_size),
            Setting::EnablePush(false),
            Setting::MaxConcurrentStreams(self.config.max_concurrent_streams),
            Setting::InitialWindowSize(self.stream_recv_window_target),
            Setting::MaxFrameSize(self.effective_max_frame_size),
            Setting::MaxHeaderListSize(max_header_list_size),
        ];
        frame::write_settings(&mut self.write_buf, &settings);

        if self.conn_recv_window_target > DEFAULT_INITIAL_WINDOW_SIZE {
            let inc = self.conn_recv_window_target - DEFAULT_INITIAL_WINDOW_SIZE;
            frame::write_window_update(&mut self.write_buf, 0, inc);
        }
    }

    async fn run(&mut self) -> io::Result<()> {
        let mut timer = Box::pin(tokio::time::sleep(Duration::from_secs(3600)));
        let mut armed_deadline: Option<Instant> = None;

        std::future::poll_fn(|cx| self.poll_loop(cx, &mut timer, &mut armed_deadline)).await
    }

    fn poll_loop(
        &mut self,
        cx: &mut Context<'_>,
        timer: &mut Pin<Box<tokio::time::Sleep>>,
        armed_deadline: &mut Option<Instant>,
    ) -> Poll<io::Result<()>> {
        // Bound consecutive iterations per poll so a single chatty H2 peer
        // cannot starve other connections sharing a single-threaded worker.
        const MAX_POLL_ITERS: usize = 32;
        let mut iters = 0usize;
        loop {
            let mut progressed = false;

            // 1. Check graceful drain trigger.
            if let Some(fut) = &mut self.drain_fut
                && let Poll::Ready(should_drain) = fut.as_mut().poll(cx)
            {
                self.drain_fut = None;
                if should_drain {
                    self.start_drain_phase1();
                    progressed = true;
                }
            }

            // 2. Drain window-release / dropped-body commands from H2RecvBody.
            while let Poll::Ready(Some(cmd)) = self.cmd_rx.poll_recv(cx) {
                self.handle_conn_cmd(cmd);
                progressed = true;
            }

            // 3. Process already-buffered incoming frames BEFORE reading more.
            if self.process_buffered_frames() {
                progressed = true;
            }
            if self.terminal_goaway.is_some() || self.done {
                return Poll::Ready(Ok(()));
            }

            // 4. Read more bytes from socket if we haven't hit EOF and write_buf
            //    isn't past our hard memory cap.
            if !self.read_eof && self.pending_write_bytes() < WRITE_BUF_HARD_CAP {
                let min_spare = self.desired_read_spare();
                match self.read_buf.poll_read_more(cx, &mut self.io, min_spare) {
                    Poll::Ready(Ok(0)) => {
                        self.read_eof = true;
                        self.on_read_eof();
                        progressed = true;
                    }
                    Poll::Ready(Ok(_)) => {
                        self.last_read_at = Instant::now();
                        // Must keep looping until poll_read_more returns Pending
                        // (registering the read waker) or hits EOF/cap.
                        progressed = true;
                        let _ = self.process_buffered_frames();
                        if self.terminal_goaway.is_some() || self.done {
                            return Poll::Ready(Ok(()));
                        }
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {}
                }
            }

            // 5. Drain handler response events.
            while let Poll::Ready(Some(ev)) = self.resp_rx.poll_recv(cx) {
                self.handle_stream_event(ev);
                progressed = true;
            }

            // 6. Frame queued stream responses into write_buf.
            if self.flush_stream_writes() {
                progressed = true;
            }

            // 7. Drive non-blocking socket writes & flush.
            match self.poll_flush_write_buf(cx) {
                Poll::Ready(Ok(wrote_any)) => {
                    if wrote_any {
                        progressed = true;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }

            // 8. Check clean termination conditions.
            if self.should_exit_cleanly() {
                self.done = true;
                return Poll::Ready(Ok(()));
            }

            // 9. Handle timers (initial settings, continuation timeout, drain, keepalive).
            if let Some(deadline) = self.next_deadline() {
                let now = Instant::now();
                if now >= deadline {
                    self.handle_expired_timers(now);
                    if self.terminal_goaway.is_some() || self.done {
                        return Poll::Ready(Ok(()));
                    }
                    progressed = true;
                } else {
                    if *armed_deadline != Some(deadline) {
                        timer
                            .as_mut()
                            .reset(tokio::time::Instant::from_std(deadline));
                        *armed_deadline = Some(deadline);
                    }
                    if timer.as_mut().poll(cx).is_ready() {
                        *armed_deadline = None;
                        self.handle_expired_timers(Instant::now().max(deadline));
                        if self.terminal_goaway.is_some() || self.done {
                            return Poll::Ready(Ok(()));
                        }
                        progressed = true;
                    }
                }
            }

            if !progressed {
                return Poll::Pending;
            }
            iters += 1;
            if iters >= MAX_POLL_ITERS {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    }

    async fn finish_shutdown(&mut self, run_res: io::Result<()>) -> io::Result<()> {
        // Abort active handlers before flushing terminal GOAWAY.
        if self.terminal_goaway.is_some() || run_res.is_err() {
            self.abort_all_active_streams();
        }

        if let Some(goaway) = self.terminal_goaway.take() {
            frame::write_goaway(
                &mut self.write_buf,
                goaway.last_stream_id,
                goaway.error_code,
                goaway.debug_data,
            );
            let flush_fut = async {
                if self.write_pos < self.write_buf.len() {
                    self.io.write_all(&self.write_buf[self.write_pos..]).await?;
                    self.write_buf.clear();
                    self.write_pos = 0;
                }
                self.io.flush().await
            };
            let _ = tokio::time::timeout(GOAWAY_FLUSH_TIMEOUT, flush_fut).await;
            let _ = self.io.shutdown().await;
            return Ok(());
        }

        match run_res {
            Ok(()) => {
                if self.write_pos < self.write_buf.len() {
                    let _ = tokio::time::timeout(
                        GOAWAY_FLUSH_TIMEOUT,
                        self.io.write_all(&self.write_buf[self.write_pos..]),
                    )
                    .await;
                    self.write_buf.clear();
                    self.write_pos = 0;
                }
                let _ = tokio::time::timeout(GOAWAY_FLUSH_TIMEOUT, self.io.flush()).await;
                let _ = self.io.shutdown().await;
                Ok(())
            }
            Err(e) => {
                let _ = self.io.shutdown().await;
                Err(e)
            }
        }
    }

    fn desired_read_spare(&self) -> usize {
        let filled = self.read_buf.filled();
        if let Some(hdr) = FrameHeader::parse_slice(filled) {
            let need = FRAME_HEADER_LEN.saturating_add(hdr.length as usize);
            let cap = FRAME_HEADER_LEN.saturating_add(self.effective_max_frame_size as usize);
            if need <= cap && need > filled.len() {
                return (need - filled.len()).max(4096);
            }
        }
        16 * 1024
    }

    #[inline]
    fn pending_write_bytes(&self) -> usize {
        self.write_buf.len().saturating_sub(self.write_pos)
    }

    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut wrote_any = false;
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.io).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Ready(Ok(0)) => {
                    self.clear_socket_write_waiting();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero bytes to HTTP/2 transport",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                    self.needs_flush = true;
                    wrote_any = true;
                }
                Poll::Ready(Err(e)) => {
                    self.clear_socket_write_waiting();
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    self.mark_socket_write_waiting();
                    return if wrote_any {
                        Poll::Ready(Ok(true))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }

        if self.write_pos > 0 {
            self.write_buf.clear();
            self.write_pos = 0;
            self.streams_in_write_buf.clear();
            self.clear_socket_write_waiting();
        }

        if self.needs_flush {
            match Pin::new(&mut self.io).poll_flush(cx) {
                Poll::Ready(Ok(())) => {
                    self.needs_flush = false;
                    return Poll::Ready(Ok(true));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    return if wrote_any {
                        Poll::Ready(Ok(true))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }

        Poll::Ready(Ok(wrote_any))
    }

    fn mark_socket_write_waiting(&mut self) {
        for &sid in &self.streams_in_write_buf {
            if let Some(st) = self.active_streams.get_mut(&sid)
                && !st.waiting_hook_active
            {
                st.set_waiting(sid, true, &self.hooks);
                self.socket_write_waiting.push(sid);
            }
        }
    }

    fn clear_socket_write_waiting(&mut self) {
        for sid in self.socket_write_waiting.drain(..) {
            if let Some(st) = self.active_streams.get_mut(&sid) {
                // Only clear if not also blocked on flow-control window.
                let fc_blocked = !st.pending_data.is_empty()
                    && (self.conn_send_window <= 0 || st.send_window <= 0);
                if !fc_blocked {
                    st.set_waiting(sid, false, &self.hooks);
                }
            }
        }
    }

    fn should_exit_cleanly(&self) -> bool {
        if self.write_pos < self.write_buf.len() || self.needs_flush {
            return false;
        }
        if !self.active_streams.is_empty() {
            return false;
        }
        if self.read_eof {
            return true;
        }
        if matches!(self.drain_state, DrainState::Phase2 { .. }) {
            return true;
        }
        if self.peer_goaway_received {
            return true;
        }
        false
    }

    fn on_read_eof(&mut self) {
        // Incomplete header block on EOF is discarded.
        self.pending_headers = None;
        // Signal UnexpectedEof to any streams still awaiting request body, and
        // abort any streams permanently starved of peer send window (since no
        // further WINDOW_UPDATE or SETTINGS can ever arrive after EOF).
        let mut to_close_clean = Vec::new();
        let mut to_abort_starved = Vec::new();
        for (&sid, st) in &mut self.active_streams {
            if !st.remote_end_stream {
                st.remote_end_stream = true;
                if let Some(tx) = st.body_tx.take() {
                    let _ = tx.send(RecvBodyItem::Error(BodyError::new(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "client closed connection before request body completed",
                    ))));
                }
                if st.local_end_stream {
                    to_close_clean.push(sid);
                    continue;
                }
            }
            if !st.local_end_stream
                && !st.pending_data.is_empty()
                && (self.conn_send_window <= 0 || st.send_window <= 0)
            {
                to_abort_starved.push(sid);
            }
        }
        for sid in to_close_clean {
            self.close_stream(sid, ClosedReason::RemoteEnded, false);
        }
        for sid in to_abort_starved {
            self.close_stream(sid, ClosedReason::ClientReset, true);
        }
    }

    // -----------------------------------------------------------------------
    // Timers: Preface Settings, CONTINUATION Timeout, Drain, Keepalive
    // -----------------------------------------------------------------------

    fn next_deadline(&self) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |d: Instant| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(d),
                None => d,
            });
        };

        if self.awaiting_initial_settings && !self.read_eof {
            consider(self.initial_settings_deadline);
        }
        if let Some(pending) = &self.pending_headers {
            consider(pending.started_at + self.config.header_read_timeout);
        }
        match self.drain_state {
            DrainState::None => {}
            DrainState::Phase1 {
                phase2_deadline,
                final_deadline,
            } => {
                consider(phase2_deadline);
                consider(final_deadline);
            }
            DrainState::Phase2 { final_deadline, .. } => {
                consider(final_deadline);
            }
        }
        if !self.read_eof {
            if let Some((_, dl)) = self.pending_keepalive {
                consider(dl);
            } else if let Some(interval) = self.config.keepalive_interval {
                consider(self.last_read_at + interval);
            }
        }
        earliest
    }

    fn handle_expired_timers(&mut self, now: Instant) {
        if self.awaiting_initial_settings && !self.read_eof && now >= self.initial_settings_deadline
        {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"initial settings timeout");
            return;
        }

        if let Some(pending) = &self.pending_headers
            && now >= pending.started_at + self.config.header_read_timeout
        {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(ErrorCode::EnhanceYourCalm, b"header block timeout");
            return;
        }

        match self.drain_state {
            DrainState::None => {}
            DrainState::Phase1 {
                phase2_deadline,
                final_deadline,
            } => {
                if now >= final_deadline {
                    self.abort_all_active_streams();
                    self.done = true;
                    return;
                }
                if now >= phase2_deadline {
                    self.advance_drain_phase2(final_deadline);
                }
            }
            DrainState::Phase2 { final_deadline, .. } => {
                if now >= final_deadline {
                    self.abort_all_active_streams();
                    self.done = true;
                    return;
                }
            }
        }

        if !self.read_eof {
            if let Some((_, dl)) = self.pending_keepalive {
                if now >= dl {
                    self.set_terminal_goaway(ErrorCode::NoError, b"keepalive timeout");
                }
            } else if let Some(interval) = self.config.keepalive_interval
                && now >= self.last_read_at + interval
            {
                self.keepalive_seq = self.keepalive_seq.wrapping_add(1);
                let seq = self.keepalive_seq.to_be_bytes();
                let opaque = [b'W', b'K', b'A', b'L', seq[0], seq[1], seq[2], seq[3]];
                frame::write_ping(&mut self.write_buf, opaque, false);
                self.pending_keepalive = Some((opaque, now + self.config.keepalive_timeout));
            }
        }
    }

    fn start_drain_phase1(&mut self) {
        if !matches!(self.drain_state, DrainState::None) {
            return;
        }
        let now = Instant::now();
        let phase2_wait = (self.config.drain_grace / 4).min(Duration::from_secs(1));
        let phase2_deadline = now + phase2_wait;
        let final_deadline = now + self.config.drain_grace;

        frame::write_goaway(
            &mut self.write_buf,
            MAX_WINDOW_SIZE,
            ErrorCode::NoError,
            b"",
        );
        frame::write_ping(&mut self.write_buf, DRAIN_PING_OPAQUE, false);

        self.drain_state = DrainState::Phase1 {
            phase2_deadline,
            final_deadline,
        };
    }

    fn advance_drain_phase2(&mut self, final_deadline: Instant) {
        if !matches!(self.drain_state, DrainState::Phase1 { .. }) {
            return;
        }
        let last_stream_id = self.max_client_stream_id;
        frame::write_goaway(&mut self.write_buf, last_stream_id, ErrorCode::NoError, b"");
        self.drain_state = DrainState::Phase2 {
            last_stream_id,
            final_deadline,
        };
    }

    // -----------------------------------------------------------------------
    // Incoming Frame Parsing & Dispatch
    // -----------------------------------------------------------------------

    fn process_buffered_frames(&mut self) -> bool {
        let mut any = false;
        while self.terminal_goaway.is_none() && !self.done {
            let filled = self.read_buf.filled();
            let Some(hdr) = FrameHeader::parse_slice(filled) else {
                break;
            };

            // Fast early rejections on 9-byte header BEFORE buffering payload!
            if hdr.length > self.effective_max_frame_size {
                self.set_terminal_goaway(ErrorCode::FrameSizeError, b"frame exceeds max size");
                return true;
            }

            if self.awaiting_initial_settings
                && (hdr.frame_type != frame_type::SETTINGS
                    || (hdr.flags & flags::ACK) != 0
                    || hdr.stream_id != 0)
            {
                self.set_terminal_goaway(
                    ErrorCode::ProtocolError,
                    b"first frame must be non-ACK SETTINGS",
                );
                return true;
            }

            if let Some(pending) = &self.pending_headers {
                if hdr.frame_type != frame_type::CONTINUATION || hdr.stream_id != pending.stream_id
                {
                    self.set_terminal_goaway(
                        ErrorCode::ProtocolError,
                        b"interleaved frame during CONTINUATION",
                    );
                    return true;
                }
                if pending.continuation_count + 1 > self.config.max_continuation_frames
                    || pending.buf.len().saturating_add(hdr.length as usize)
                        > pending.max_encoded_bytes
                {
                    self.hooks.on_h2_flood();
                    self.set_terminal_goaway(
                        ErrorCode::EnhanceYourCalm,
                        b"CONTINUATION flood limit exceeded",
                    );
                    return true;
                }
            } else if hdr.frame_type == frame_type::CONTINUATION {
                self.set_terminal_goaway(ErrorCode::ProtocolError, b"unexpected CONTINUATION");
                return true;
            }

            let total_len = FRAME_HEADER_LEN + hdr.length as usize;
            if filled.len() < total_len {
                break;
            }

            let payload = Bytes::copy_from_slice(&filled[FRAME_HEADER_LEN..total_len]);
            self.read_buf.consume(total_len);
            any = true;

            // Capture raw client SETTINGS payload for exact Akamai fingerprinting
            // (preserving unknown/GREASE setting IDs before parse_frame filters them).
            let raw_settings_for_fp = if hdr.frame_type == frame_type::SETTINGS
                && (hdr.flags & flags::ACK) == 0
                && hdr.stream_id == 0
                && !self.fingerprint.done
                && self.fingerprint.settings.is_none()
            {
                Some(payload.clone())
            } else {
                None
            };

            let parsed = frame::parse_frame(hdr, payload, self.effective_max_frame_size);
            match parsed {
                Ok(frame) => {
                    if let Some(raw_fp) = raw_settings_for_fp {
                        self.fingerprint.on_settings_payload(&raw_fp, &self.hooks);
                    }
                    self.handle_frame(frame);
                }
                Err(FrameError::Connection(code)) => {
                    self.set_terminal_goaway(code, b"frame error");
                    return true;
                }
                Err(FrameError::Stream { stream_id, code }) => {
                    // RFC 9113 §5.1: WINDOW_UPDATE on an idle stream is a connection error.
                    if hdr.frame_type == frame_type::WINDOW_UPDATE
                        && self.is_idle_client_stream(stream_id)
                    {
                        self.set_terminal_goaway(
                            ErrorCode::ProtocolError,
                            b"WINDOW_UPDATE on idle stream",
                        );
                        return true;
                    }
                    self.send_client_error_rst_stream(stream_id, code);
                }
            }
        }
        any
    }

    fn handle_frame(&mut self, frame: Frame) {
        match frame {
            Frame::Settings { ack, settings } => self.handle_settings(ack, settings),
            Frame::Ping { ack, opaque_data } => self.handle_ping(ack, opaque_data),
            Frame::WindowUpdate {
                stream_id,
                increment,
            } => self.handle_window_update(stream_id, increment),
            Frame::Headers {
                stream_id,
                end_stream,
                end_headers,
                priority: _,
                header_block,
            } => self.handle_headers(stream_id, end_stream, end_headers, header_block),
            Frame::Continuation {
                stream_id,
                end_headers,
                header_block,
            } => self.handle_continuation(stream_id, end_headers, header_block),
            Frame::Data {
                stream_id,
                end_stream,
                data,
                flow_controlled_len,
            } => self.handle_data(stream_id, end_stream, data, flow_controlled_len),
            Frame::RstStream {
                stream_id,
                error_code: _,
            } => self.handle_rst_stream(stream_id),
            Frame::Priority { .. } => {
                if !self.control_bucket.take() {
                    self.hooks.on_h2_flood();
                    self.set_terminal_goaway(
                        ErrorCode::EnhanceYourCalm,
                        b"control frame flood (PRIORITY)",
                    );
                }
            }
            Frame::PushPromise { .. } => {
                self.set_terminal_goaway(
                    ErrorCode::ProtocolError,
                    b"client cannot send PUSH_PROMISE",
                );
            }
            Frame::GoAway { .. } => {
                if self.peer_goaway_received {
                    if !self.control_bucket.take() {
                        self.hooks.on_h2_flood();
                        self.set_terminal_goaway(
                            ErrorCode::EnhanceYourCalm,
                            b"control frame flood (GOAWAY)",
                        );
                    }
                } else {
                    self.peer_goaway_received = true;
                }
            }
            Frame::Unknown { .. } => {
                if !self.control_bucket.take() {
                    self.hooks.on_h2_flood();
                    self.set_terminal_goaway(
                        ErrorCode::EnhanceYourCalm,
                        b"control frame flood (unknown)",
                    );
                }
            }
        }
    }

    fn handle_settings(&mut self, ack: bool, settings: Vec<Setting>) {
        if ack {
            if self.awaiting_settings_ack {
                self.awaiting_settings_ack = false;
                self.hpack_decoder
                    .set_allowed_max_size(self.config.header_table_size);
            } else if !self.control_bucket.take() {
                self.hooks.on_h2_flood();
                self.set_terminal_goaway(
                    ErrorCode::EnhanceYourCalm,
                    b"control frame flood (unsolicited SETTINGS ACK)",
                );
            }
            return;
        }

        let is_initial = self.awaiting_initial_settings;
        if is_initial {
            self.awaiting_initial_settings = false;
        } else if !self.control_bucket.take_n(settings.len().max(1) as f64) {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"control frame flood (SETTINGS)",
            );
            return;
        }

        let mut window_increased = false;
        let mut initial_window_updates = 0usize;
        for setting in settings {
            match setting {
                Setting::HeaderTableSize(size) => {
                    let effective = (size as usize)
                        .min(self.config.header_table_size)
                        .min(MAX_SERVER_ENCODER_TABLE_SIZE);
                    self.hpack_encoder.update_max_size(effective);
                }
                Setting::EnablePush(_) | Setting::MaxConcurrentStreams(_) => {}
                Setting::InitialWindowSize(new_init) => {
                    initial_window_updates += 1;
                    if initial_window_updates > MAX_INITIAL_WINDOW_SETTINGS_PER_FRAME {
                        self.hooks.on_h2_flood();
                        self.set_terminal_goaway(
                            ErrorCode::EnhanceYourCalm,
                            b"SETTINGS_INITIAL_WINDOW_SIZE flood",
                        );
                        return;
                    }
                    let delta = (new_init as i64) - (self.peer_initial_window_size as i64);
                    self.peer_initial_window_size = new_init;
                    for st in self.active_streams.values_mut() {
                        let updated = st.send_window + delta;
                        if updated > MAX_WINDOW_SIZE as i64 {
                            self.set_terminal_goaway(
                                ErrorCode::FlowControlError,
                                b"SETTINGS_INITIAL_WINDOW_SIZE overflow",
                            );
                            return;
                        }
                        st.send_window = updated;
                    }
                    if delta > 0 {
                        window_increased = true;
                    }
                }
                Setting::MaxFrameSize(v) => {
                    self.peer_max_frame_size = v;
                }
                Setting::MaxHeaderListSize(_) => {}
            }
        }

        frame::write_settings_ack(&mut self.write_buf);
        if window_increased {
            self.enqueue_all_writable();
        }
    }

    fn handle_ping(&mut self, ack: bool, opaque_data: [u8; 8]) {
        if ack {
            let mut matched = false;
            if let Some((expected, _)) = self.pending_keepalive
                && expected == opaque_data
            {
                self.pending_keepalive = None;
                matched = true;
            }
            if opaque_data == DRAIN_PING_OPAQUE
                && let DrainState::Phase1 { final_deadline, .. } = self.drain_state
            {
                self.advance_drain_phase2(final_deadline);
                matched = true;
            }
            if !matched && !self.control_bucket.take() {
                self.hooks.on_h2_flood();
                self.set_terminal_goaway(
                    ErrorCode::EnhanceYourCalm,
                    b"control frame flood (unsolicited PING ACK)",
                );
            }
            return;
        }

        if !self.control_bucket.take() {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(ErrorCode::EnhanceYourCalm, b"control frame flood (PING)");
            return;
        }
        frame::write_ping(&mut self.write_buf, opaque_data, true);
    }

    fn handle_window_update(&mut self, stream_id: u32, increment: u32) {
        if stream_id == 0 {
            self.fingerprint
                .on_conn_window_update(increment, &self.hooks);
            if increment < 1024 && !self.control_bucket.take() {
                self.hooks.on_h2_flood();
                self.set_terminal_goaway(
                    ErrorCode::EnhanceYourCalm,
                    b"control frame flood (tiny WINDOW_UPDATE)",
                );
                return;
            }
            let updated = self.conn_send_window + (increment as i64);
            if updated > MAX_WINDOW_SIZE as i64 {
                self.set_terminal_goaway(
                    ErrorCode::FlowControlError,
                    b"connection WINDOW_UPDATE overflow",
                );
                return;
            }
            let was_blocked = self.conn_send_window <= 0;
            self.conn_send_window = updated;
            if was_blocked && self.conn_send_window > 0 {
                self.enqueue_all_writable();
            }
            return;
        }

        if self.is_idle_client_stream(stream_id) {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"WINDOW_UPDATE on idle stream");
            return;
        }

        if let Some(st) = self.active_streams.get_mut(&stream_id) {
            if increment < 1024 && !self.control_bucket.take() {
                self.hooks.on_h2_flood();
                self.set_terminal_goaway(
                    ErrorCode::EnhanceYourCalm,
                    b"control frame flood (tiny stream WINDOW_UPDATE)",
                );
                return;
            }
            let updated = st.send_window + (increment as i64);
            if updated > MAX_WINDOW_SIZE as i64 {
                self.send_client_error_rst_stream(stream_id, ErrorCode::FlowControlError);
                return;
            }
            st.send_window = updated;
            if st.send_window > 0 && self.conn_send_window > 0 && st.has_pending_write() {
                self.enqueue_write(stream_id);
            }
        } else if !self.control_bucket.take() {
            // Closed-stream WINDOW_UPDATE flood.
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"control frame flood (closed-stream WINDOW_UPDATE)",
            );
        }
    }

    fn handle_headers(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        end_headers: bool,
        header_block: Bytes,
    ) {
        self.fingerprint.on_first_headers(&self.hooks);

        // Client stream IDs MUST be odd (RFC 9113 §5.1.1).
        if stream_id == 0 || (stream_id & 1) == 0 {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"invalid client stream ID");
            return;
        }

        let (is_trailers, discard_after_decode) = if self.active_streams.contains_key(&stream_id) {
            (true, false)
        } else if stream_id <= self.max_client_stream_id {
            if self.recently_closed.get(stream_id) == Some(ClosedReason::ServerResetReceiving)
                && end_stream
            {
                (true, true)
            } else {
                self.set_terminal_goaway(
                    ErrorCode::ProtocolError,
                    b"non-monotonic or closed stream HEADERS",
                );
                return;
            }
        } else {
            (false, false)
        };

        let max_encoded = self.config.max_encoded_header_block_bytes();
        if header_block.len() > max_encoded {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(ErrorCode::EnhanceYourCalm, b"header block too large");
            return;
        }

        if end_headers {
            self.finish_header_block(
                stream_id,
                end_stream,
                is_trailers,
                discard_after_decode,
                &header_block,
            );
        } else {
            let mut buf = Vec::with_capacity(header_block.len().min(max_encoded));
            buf.extend_from_slice(&header_block);
            self.pending_headers = Some(PendingHeaderBlock {
                stream_id,
                end_stream,
                is_trailers,
                discard_after_decode,
                buf,
                continuation_count: 0,
                started_at: Instant::now(),
                max_encoded_bytes: max_encoded,
            });
        }
    }

    fn handle_continuation(&mut self, stream_id: u32, end_headers: bool, header_block: Bytes) {
        let Some(mut pending) = self.pending_headers.take() else {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"unexpected CONTINUATION");
            return;
        };
        if pending.stream_id != stream_id {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"CONTINUATION stream mismatch");
            return;
        }
        pending.continuation_count += 1;
        if pending.continuation_count > self.config.max_continuation_frames
            || pending.buf.len().saturating_add(header_block.len()) > pending.max_encoded_bytes
        {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"CONTINUATION flood limit exceeded",
            );
            return;
        }
        pending.buf.extend_from_slice(&header_block);

        if end_headers {
            self.finish_header_block(
                pending.stream_id,
                pending.end_stream,
                pending.is_trailers,
                pending.discard_after_decode,
                &pending.buf,
            );
        } else {
            self.pending_headers = Some(pending);
        }
    }

    fn finish_header_block(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        is_trailers: bool,
        discard_after_decode: bool,
        block: &[u8],
    ) {
        // ALWAYS HPACK-decode first so the dynamic table remains synchronized
        // with the peer even if the stream is refused or reset.
        self.decoded_fields.clear();
        if let Err(err) = self.hpack_decoder.decode_fields(
            block,
            self.config.max_header_list_size,
            &mut self.decoded_fields,
        ) {
            match err {
                HpackError::HeaderListTooLarge => {
                    self.hooks.on_h2_flood();
                    self.set_terminal_goaway(
                        ErrorCode::EnhanceYourCalm,
                        b"HPACK header list too large",
                    );
                }
                _ => {
                    self.set_terminal_goaway(
                        ErrorCode::CompressionError,
                        b"HPACK compression error",
                    );
                }
            }
            return;
        }

        if discard_after_decode {
            return;
        }

        if is_trailers {
            self.handle_decoded_trailers(stream_id, end_stream);
        } else {
            self.handle_decoded_request(stream_id, end_stream);
        }
    }

    fn handle_decoded_trailers(&mut self, stream_id: u32, end_stream: bool) {
        let Some(st) = self.active_streams.get(&stream_id) else {
            return;
        };

        if st.remote_end_stream {
            self.send_client_error_rst_stream(stream_id, ErrorCode::StreamClosed);
            return;
        }

        if !end_stream {
            self.send_client_error_rst_stream(stream_id, ErrorCode::ProtocolError);
            return;
        }

        let trailers = match validate_trailers(&self.decoded_fields) {
            Ok(map) => map,
            Err(()) => {
                self.send_client_error_rst_stream(stream_id, ErrorCode::ProtocolError);
                return;
            }
        };

        // Verify Content-Length at END_STREAM.
        if let Some(expected) = st.expected_content_length
            && st.received_data_bytes != expected
        {
            self.send_client_error_rst_stream(stream_id, ErrorCode::ProtocolError);
            return;
        }

        let mut finished_both = false;
        if let Some(st) = self.active_streams.get_mut(&stream_id) {
            st.remote_end_stream = true;
            if let Some(tx) = st.body_tx.take()
                && !st.recv_body_dropped
            {
                let _ = tx.send(RecvBodyItem::Trailers(Box::new(trailers)));
            }
            finished_both = st.local_end_stream;
        }
        if finished_both {
            self.close_stream(stream_id, ClosedReason::RemoteEnded, false);
        }
    }

    fn handle_decoded_request(&mut self, stream_id: u32, end_stream: bool) {
        // Track highest seen stream ID for monotonicity enforcement.
        if stream_id > self.max_client_stream_id {
            self.max_client_stream_id = stream_id;
        }

        // Reject streams above GOAWAY Phase 2 last_stream_id.
        if let DrainState::Phase2 { last_stream_id, .. } = self.drain_state
            && stream_id > last_stream_id
        {
            self.send_client_error_rst_stream(stream_id, ErrorCode::RefusedStream);
            return;
        }

        // Enforce SETTINGS_MAX_CONCURRENT_STREAMS.
        if self.active_streams.len() >= self.config.max_concurrent_streams as usize {
            self.send_client_error_rst_stream_with_reason(
                stream_id,
                ErrorCode::RefusedStream,
                if end_stream {
                    ClosedReason::ServerReset
                } else {
                    ClosedReason::ServerResetReceiving
                },
            );
            return;
        }

        let validated = match validate_request_headers(&self.decoded_fields, end_stream) {
            Ok(v) => v,
            Err(()) => {
                self.send_client_error_rst_stream_with_reason(
                    stream_id,
                    ErrorCode::ProtocolError,
                    if end_stream {
                        ClosedReason::ServerReset
                    } else {
                        ClosedReason::ServerResetReceiving
                    },
                );
                return;
            }
        };

        let is_head = validated.method == Method::HEAD;
        let stream_queued_chunks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (body, body_tx) = if end_stream {
            (H2RecvBody::empty(), None)
        } else {
            let (tx, rx) = mpsc::unbounded_channel();
            (
                H2RecvBody::streaming(
                    stream_id,
                    rx,
                    self.cmd_tx.clone(),
                    stream_queued_chunks.clone(),
                    self.conn_queued_chunks.clone(),
                    validated.content_length,
                ),
                Some(tx),
            )
        };

        let mut req = Request::new(body);
        *req.method_mut() = validated.method;
        *req.uri_mut() = validated.uri;
        *req.version_mut() = Version::HTTP_2;
        *req.headers_mut() = validated.headers;

        let send_sem = Arc::new(Semaphore::new(RESPONSE_CHUNK_PERMITS));
        let handler = self.handler.clone();
        let resp_tx = self.resp_tx.clone();
        let task_sem = send_sem.clone();

        let task_handle = tokio::spawn(async move {
            drive_handler(stream_id, is_head, req, handler, resp_tx, task_sem).await;
        });

        self.hooks.on_stream_start();
        self.active_streams.insert(
            stream_id,
            StreamState {
                remote_end_stream: end_stream,
                local_end_stream: false,
                recv_window: self.stream_recv_window_target as i64,
                recv_consumed: 0,
                send_window: self.peer_initial_window_size as i64,
                expected_content_length: validated.content_length,
                received_data_bytes: 0,
                body_tx,
                queued_chunks: stream_queued_chunks,
                recv_body_dropped: false,
                pending_head: None,
                headers_sent: false,
                pending_data: VecDeque::new(),
                pending_trailers: None,
                body_finished: false,
                queued_for_write: false,
                waiting_hook_active: false,
                send_sem,
                task_handle: Some(task_handle),
            },
        );
    }

    fn handle_data(
        &mut self,
        stream_id: u32,
        end_stream: bool,
        data: Bytes,
        flow_controlled_len: u32,
    ) {
        // Meter empty or tiny non-END_STREAM DATA frames against control-frame
        // flood budget to stop 1-byte DATA heap amplification floods.
        if data.len() < MIN_UNMETERED_DATA_FRAME_BYTES && !end_stream && !self.control_bucket.take()
        {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"control frame flood (tiny DATA)",
            );
            return;
        }

        // DATA on idle stream is a connection PROTOCOL_ERROR (RFC 9113 §5.1).
        if self.is_idle_client_stream(stream_id) {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"DATA on idle stream");
            return;
        }

        // Connection-level flow-control accounting applies to EVERY DATA frame,
        // even for closed or recently-reset streams.
        self.conn_recv_window -= flow_controlled_len as i64;
        if self.conn_recv_window < 0 {
            self.set_terminal_goaway(
                ErrorCode::FlowControlError,
                b"connection receive window exceeded",
            );
            return;
        }

        if !self.active_streams.contains_key(&stream_id) {
            // Stream is closed: immediately replenish connection window for discarded bytes.
            self.credit_conn_recv_consumed(flow_controlled_len);
            if self.recently_closed.get(stream_id) != Some(ClosedReason::ServerResetReceiving)
                && self.recently_closed.get(stream_id) != Some(ClosedReason::ServerReset)
            {
                self.send_client_error_rst_stream(stream_id, ErrorCode::StreamClosed);
            }
            return;
        }

        let pad_bytes = flow_controlled_len.saturating_sub(data.len() as u32);
        let data_len = data.len() as u32;

        // Check stream state & flow-control window.
        let (is_half_closed_remote, stream_underflow, cl_violation) = {
            let st = self.active_streams.get_mut(&stream_id).unwrap();
            if st.remote_end_stream {
                (true, false, false)
            } else {
                st.recv_window -= flow_controlled_len as i64;
                if st.recv_window < 0 {
                    (false, true, false)
                } else {
                    let next_total = st.received_data_bytes.checked_add(data.len() as u64);
                    let cl_bad = match (next_total, st.expected_content_length) {
                        (None, _) => true,
                        (Some(t), Some(cl)) if t > cl || (end_stream && t != cl) => true,
                        (Some(t), _) => {
                            st.received_data_bytes = t;
                            false
                        }
                    };
                    (false, false, cl_bad)
                }
            }
        };

        if is_half_closed_remote {
            self.credit_conn_recv_consumed(flow_controlled_len);
            self.send_client_error_rst_stream(stream_id, ErrorCode::StreamClosed);
            return;
        }

        if stream_underflow {
            self.credit_conn_recv_consumed(flow_controlled_len);
            self.send_client_error_rst_stream(stream_id, ErrorCode::FlowControlError);
            return;
        }

        if cl_violation {
            self.credit_conn_recv_consumed(flow_controlled_len);
            self.send_client_error_rst_stream(stream_id, ErrorCode::ProtocolError);
            return;
        }

        // Padding bytes are never queued in H2RecvBody, so release immediately.
        if pad_bytes > 0 {
            self.credit_conn_recv_consumed(pad_bytes);
            if !end_stream {
                self.credit_stream_recv_consumed(stream_id, pad_bytes);
            }
        }

        let mut close_cleanly = false;
        let mut reset_early_no_error = false;
        if let Some(st) = self.active_streams.get_mut(&stream_id) {
            if st.recv_body_dropped {
                // Handler already dropped H2RecvBody: release connection window
                // immediately so other streams aren't starved.
                if data_len > 0 {
                    self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(data_len);
                }
                if st.local_end_stream
                    && !end_stream
                    && st.recv_window < (self.stream_recv_window_target as i64 / 2)
                {
                    reset_early_no_error = true;
                }
            } else if !data.is_empty() {
                if let Some(tx) = &st.body_tx {
                    let stream_q = st.queued_chunks.load(std::sync::atomic::Ordering::Relaxed);
                    let conn_q = self
                        .conn_queued_chunks
                        .load(std::sync::atomic::Ordering::Relaxed);
                    if stream_q >= MAX_QUEUED_DATA_CHUNKS_PER_STREAM
                        || conn_q >= MAX_QUEUED_DATA_CHUNKS_PER_CONN
                    {
                        self.hooks.on_h2_flood();
                        self.set_terminal_goaway(
                            ErrorCode::EnhanceYourCalm,
                            b"DATA chunk queue limit exceeded",
                        );
                        return;
                    }
                    st.queued_chunks
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    self.conn_queued_chunks
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if tx.send(RecvBodyItem::Data(data)).is_err() {
                        st.queued_chunks
                            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        self.conn_queued_chunks
                            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                        st.recv_body_dropped = true;
                        st.body_tx = None;
                        self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(data_len);
                    }
                } else {
                    self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(data_len);
                }
            }

            if end_stream {
                st.remote_end_stream = true;
                st.body_tx = None;
                if st.local_end_stream {
                    close_cleanly = true;
                }
            }
        }

        self.maybe_flush_conn_window_update();

        if reset_early_no_error {
            frame::write_rst_stream(&mut self.write_buf, stream_id, ErrorCode::NoError);
            self.close_stream(stream_id, ClosedReason::ServerResetReceiving, false);
        } else if close_cleanly {
            self.close_stream(stream_id, ClosedReason::RemoteEnded, false);
        }
    }

    fn handle_rst_stream(&mut self, stream_id: u32) {
        // RFC 9113 §6.4: RST_STREAM on an idle stream is a connection PROTOCOL_ERROR.
        if self.is_idle_client_stream(stream_id) {
            self.set_terminal_goaway(ErrorCode::ProtocolError, b"RST_STREAM on idle stream");
            return;
        }

        // CVE-2023-44487 Rapid Reset defense.
        if !self.rst_bucket.take() {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(ErrorCode::EnhanceYourCalm, b"rapid reset flood detected");
            return;
        }

        if self.active_streams.contains_key(&stream_id) {
            self.close_stream(stream_id, ClosedReason::ClientReset, true);
        }
    }

    // -----------------------------------------------------------------------
    // Receive Flow-Control Replenishment
    // -----------------------------------------------------------------------

    fn handle_conn_cmd(&mut self, cmd: ConnCmd) {
        match cmd {
            ConnCmd::ReleaseRecvWindow { stream_id, amount } => {
                if amount == 0 {
                    return;
                }
                self.credit_conn_recv_consumed(amount);
                self.credit_stream_recv_consumed(stream_id, amount);
            }
            ConnCmd::RecvBodyDropped {
                stream_id,
                unread_bytes,
            } => {
                if unread_bytes > 0 {
                    self.credit_conn_recv_consumed(unread_bytes);
                }
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    st.recv_body_dropped = true;
                    st.body_tx = None;
                }
            }
        }
    }

    #[inline]
    fn credit_conn_recv_consumed(&mut self, amount: u32) {
        self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(amount);
        self.maybe_flush_conn_window_update();
    }

    #[inline]
    fn maybe_flush_conn_window_update(&mut self) {
        let threshold = (self.conn_recv_window_target / 2).max(1);
        if self.conn_recv_consumed >= threshold {
            let max_add = (MAX_WINDOW_SIZE as i64) - self.conn_recv_window;
            let inc = (self.conn_recv_consumed as i64).min(max_add).max(0) as u32;
            if inc > 0 {
                frame::write_window_update(&mut self.write_buf, 0, inc);
                self.conn_recv_window += inc as i64;
                self.conn_recv_consumed -= inc;
            }
        }
    }

    #[inline]
    fn credit_stream_recv_consumed(&mut self, stream_id: u32, amount: u32) {
        let threshold = (self.stream_recv_window_target / 2).max(1);
        let Some(st) = self.active_streams.get_mut(&stream_id) else {
            return;
        };
        if st.remote_end_stream || st.recv_body_dropped {
            return;
        }
        st.recv_consumed = st.recv_consumed.saturating_add(amount);
        if st.recv_consumed >= threshold {
            let max_add = (MAX_WINDOW_SIZE as i64) - st.recv_window;
            let inc = (st.recv_consumed as i64).min(max_add).max(0) as u32;
            if inc > 0 {
                frame::write_window_update(&mut self.write_buf, stream_id, inc);
                st.recv_window += inc as i64;
                st.recv_consumed -= inc;
            }
        }
    }

    // -----------------------------------------------------------------------
    // Handler Response Events & Fair Multiplexed Outgoing Framing
    // -----------------------------------------------------------------------

    fn handle_stream_event(&mut self, ev: StreamEvent) {
        match ev {
            StreamEvent::CompleteResponse {
                stream_id,
                head,
                data,
                trailers,
            } => {
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    if st.local_end_stream {
                        return;
                    }
                    st.pending_head = Some(head);
                    if !data.is_empty() {
                        st.pending_data.push_back((data, false));
                    }
                    st.pending_trailers = trailers;
                    st.body_finished = true;
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseHead {
                stream_id,
                head,
                first_data,
            } => {
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    if st.local_end_stream {
                        return;
                    }
                    st.pending_head = Some(head);
                    if let Some(chunk) = first_data
                        && !chunk.is_empty()
                    {
                        st.pending_data.push_back((chunk, false));
                    }
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseData { stream_id, data } => {
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    if st.local_end_stream {
                        st.send_sem.add_permits(1);
                        return;
                    }
                    if data.is_empty() {
                        st.send_sem.add_permits(1);
                        return;
                    }
                    st.pending_data.push_back((data, true));
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseTrailers {
                stream_id,
                trailers,
            } => {
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    if st.local_end_stream {
                        return;
                    }
                    st.pending_trailers = Some(trailers);
                    st.body_finished = true;
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseEnd { stream_id } => {
                if let Some(st) = self.active_streams.get_mut(&stream_id) {
                    if st.local_end_stream {
                        return;
                    }
                    st.body_finished = true;
                    self.enqueue_write(stream_id);
                }
            }
            StreamEvent::ResponseError { stream_id } => {
                if self.active_streams.contains_key(&stream_id) {
                    frame::write_rst_stream(
                        &mut self.write_buf,
                        stream_id,
                        ErrorCode::InternalError,
                    );
                    let reason = if self
                        .active_streams
                        .get(&stream_id)
                        .is_some_and(|s| !s.remote_end_stream)
                    {
                        ClosedReason::ServerResetReceiving
                    } else {
                        ClosedReason::ServerReset
                    };
                    self.close_stream(stream_id, reason, false);
                }
            }
        }
    }

    #[inline]
    fn enqueue_write(&mut self, stream_id: u32) {
        if let Some(st) = self.active_streams.get_mut(&stream_id)
            && !st.queued_for_write
        {
            st.queued_for_write = true;
            self.write_queue.push_back(stream_id);
        }
    }

    fn enqueue_all_writable(&mut self) {
        let mut to_enqueue = Vec::new();
        for (&sid, st) in &self.active_streams {
            if !st.queued_for_write
                && st.has_pending_write()
                && (st.pending_data.is_empty()
                    || (!st.headers_sent && st.pending_head.is_some())
                    || (self.conn_send_window > 0 && st.send_window > 0))
            {
                to_enqueue.push(sid);
            }
        }
        for sid in to_enqueue {
            self.enqueue_write(sid);
        }
    }

    fn flush_stream_writes(&mut self) -> bool {
        let mut wrote_any = false;
        let max_frame = self.peer_max_frame_size as usize;

        while self.pending_write_bytes() < WRITE_BUF_HIGH_WATER {
            let Some(sid) = self.write_queue.pop_front() else {
                break;
            };
            let Some(st) = self.active_streams.get_mut(&sid) else {
                continue;
            };
            st.queued_for_write = false;
            if st.local_end_stream {
                continue;
            }

            let mut stream_wrote = false;

            // 1. Write response HEADERS (coalesced with END_STREAM if empty body).
            if !st.headers_sent
                && let Some(head) = st.pending_head.take()
            {
                let end_stream_on_headers =
                    st.body_finished && st.pending_data.is_empty() && st.pending_trailers.is_none();

                self.hpack_encode_buf.clear();
                encode_response_headers(
                    &mut self.hpack_encoder,
                    head.status,
                    &head.headers,
                    &mut self.hpack_encode_buf,
                );
                frame::write_headers_sequence(
                    &mut self.write_buf,
                    sid,
                    &self.hpack_encode_buf,
                    end_stream_on_headers,
                    self.peer_max_frame_size,
                );
                st.headers_sent = true;
                stream_wrote = true;
                wrote_any = true;
                if end_stream_on_headers {
                    st.local_end_stream = true;
                }
            }

            // 2. Write response DATA frames subject to connection + stream windows.
            let mut frames_written_this_turn = 0usize;
            let mut eof_window_starved = false;
            while st.headers_sent
                && !st.local_end_stream
                && !st.pending_data.is_empty()
                && self.write_buf.len().saturating_sub(self.write_pos) < WRITE_BUF_HIGH_WATER
            {
                let avail = self.conn_send_window.min(st.send_window);
                if avail <= 0 {
                    if self.read_eof {
                        eof_window_starved = true;
                        break;
                    }
                    st.set_waiting(sid, true, &self.hooks);
                    break;
                }
                st.set_waiting(sid, false, &self.hooks);

                let max_send = (avail as usize).min(max_frame).max(1);
                let (chunk, releases_permit) = st.pending_data.pop_front().unwrap();
                let send_bytes = if chunk.len() <= max_send {
                    if releases_permit {
                        st.send_sem.add_permits(1);
                    }
                    chunk
                } else {
                    let mut rest = chunk;
                    let head_part = rest.split_to(max_send);
                    st.pending_data.push_front((rest, releases_permit));
                    head_part
                };

                let is_last =
                    st.pending_data.is_empty() && st.body_finished && st.pending_trailers.is_none();

                frame::write_data_frame(&mut self.write_buf, sid, &send_bytes, is_last);
                self.conn_send_window -= send_bytes.len() as i64;
                st.send_window -= send_bytes.len() as i64;
                stream_wrote = true;
                wrote_any = true;
                frames_written_this_turn += 1;

                if is_last {
                    st.local_end_stream = true;
                    break;
                }

                // Yield to other runnable streams after 1 frame for fair multiplexing.
                if !self.write_queue.is_empty() && frames_written_this_turn >= 1 {
                    break;
                }
            }

            // 3. Write trailers or empty END_STREAM DATA when body finished.
            if st.headers_sent
                && !st.local_end_stream
                && st.pending_data.is_empty()
                && st.body_finished
            {
                st.set_waiting(sid, false, &self.hooks);
                if let Some(trailers) = st.pending_trailers.take() {
                    self.hpack_encode_buf.clear();
                    encode_response_trailers(
                        &mut self.hpack_encoder,
                        &trailers,
                        &mut self.hpack_encode_buf,
                    );
                    if !self.hpack_encode_buf.is_empty() {
                        frame::write_headers_sequence(
                            &mut self.write_buf,
                            sid,
                            &self.hpack_encode_buf,
                            true,
                            self.peer_max_frame_size,
                        );
                    } else {
                        frame::write_data_frame(&mut self.write_buf, sid, &[], true);
                    }
                } else {
                    frame::write_data_frame(&mut self.write_buf, sid, &[], true);
                }
                st.local_end_stream = true;
                stream_wrote = true;
                wrote_any = true;
            }

            if eof_window_starved {
                self.close_stream(sid, ClosedReason::ClientReset, true);
                continue;
            }

            let both_ended = st.local_end_stream && st.remote_end_stream;
            let reset_dropped_upload = st.local_end_stream
                && !st.remote_end_stream
                && st.recv_body_dropped
                && st.recv_window < (self.stream_recv_window_target as i64 / 2);
            let re_enqueue = !st.local_end_stream
                && st.has_pending_write()
                && (st.pending_data.is_empty()
                    || (self.conn_send_window > 0 && st.send_window > 0));

            if stream_wrote
                && !both_ended
                && !reset_dropped_upload
                && !self.streams_in_write_buf.contains(&sid)
            {
                self.streams_in_write_buf.push(sid);
            }

            if both_ended {
                self.close_stream(sid, ClosedReason::RemoteEnded, false);
            } else if reset_dropped_upload {
                frame::write_rst_stream(&mut self.write_buf, sid, ErrorCode::NoError);
                self.close_stream(sid, ClosedReason::ServerResetReceiving, false);
            } else if re_enqueue {
                self.enqueue_write(sid);
            }
        }

        wrote_any
    }

    // -----------------------------------------------------------------------
    // Stream Error / Reset / Connection Error Helpers
    // -----------------------------------------------------------------------

    #[inline]
    fn is_idle_client_stream(&self, stream_id: u32) -> bool {
        stream_id == 0 || (stream_id & 1) == 0 || stream_id > self.max_client_stream_id
    }

    fn send_client_error_rst_stream(&mut self, stream_id: u32, code: ErrorCode) {
        let reason = if self
            .active_streams
            .get(&stream_id)
            .is_some_and(|s| !s.remote_end_stream)
        {
            ClosedReason::ServerResetReceiving
        } else {
            ClosedReason::ServerReset
        };
        self.send_client_error_rst_stream_with_reason(stream_id, code, reason);
    }

    fn send_client_error_rst_stream_with_reason(
        &mut self,
        stream_id: u32,
        code: ErrorCode,
        reason: ClosedReason,
    ) {
        // CVE-2025-8671 MadeYouReset defense: meter every server-emitted
        // RST_STREAM caused by client stream errors!
        if !self.rst_bucket.take() {
            self.hooks.on_h2_flood();
            self.set_terminal_goaway(
                ErrorCode::EnhanceYourCalm,
                b"stream reset flood detected (MadeYouReset)",
            );
            return;
        }

        frame::write_rst_stream(&mut self.write_buf, stream_id, code);
        if self.active_streams.contains_key(&stream_id) {
            self.close_stream(stream_id, reason, true);
        } else {
            self.recently_closed.insert(stream_id, reason);
        }
    }

    fn close_stream(&mut self, stream_id: u32, reason: ClosedReason, notify_body_error: bool) {
        if let Some(mut st) = self.active_streams.remove(&stream_id) {
            if notify_body_error {
                if let Some(tx) = st.body_tx.take() {
                    let _ = tx.send(RecvBodyItem::Error(BodyError::new(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        format!("HTTP/2 stream {stream_id} reset"),
                    ))));
                }
                if let Some(handle) = st.task_handle.take() {
                    handle.abort();
                }
            }
            st.set_waiting(stream_id, false, &self.hooks);
            self.hooks.on_stream_end();
        }
        // Only server-reset reasons are ever queried on late client frames;
        // skipping cleanly ended / client-reset streams avoids HashMap churn
        // on every normal HTTP/2 request.
        if matches!(
            reason,
            ClosedReason::ServerReset | ClosedReason::ServerResetReceiving
        ) {
            self.recently_closed.insert(stream_id, reason);
        }
    }

    fn abort_all_active_streams(&mut self) {
        self.clear_socket_write_waiting();
        for (sid, mut st) in self.active_streams.drain() {
            if let Some(tx) = st.body_tx.take() {
                let _ = tx.send(RecvBodyItem::Error(BodyError::new(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "HTTP/2 connection closed",
                ))));
            }
            if let Some(handle) = st.task_handle.take() {
                handle.abort();
            }
            if st.waiting_hook_active {
                st.waiting_hook_active = false;
                self.hooks.on_stream_waiting(sid, false);
            }
            self.hooks.on_stream_end();
        }
    }

    fn set_terminal_goaway(&mut self, error_code: ErrorCode, debug_data: &'static [u8]) {
        if self.terminal_goaway.is_none() {
            let last_stream_id = match self.drain_state {
                DrainState::Phase2 { last_stream_id, .. } => last_stream_id,
                _ => self.max_client_stream_id,
            };
            self.terminal_goaway = Some(TerminalGoAway {
                last_stream_id,
                error_code,
                debug_data,
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Spawned Handler Driver (Coalescing Fast Path + Bounded Streaming)
// ---------------------------------------------------------------------------

async fn drive_handler<F, Fut, B>(
    stream_id: u32,
    is_head: bool,
    req: Request<H2RecvBody>,
    handler: F,
    resp_tx: mpsc::UnboundedSender<StreamEvent>,
    send_sem: Arc<Semaphore>,
) where
    F: Fn(Request<H2RecvBody>) -> Fut,
    Fut: Future<Output = Response<B>>,
    B: HttpBody<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let response = handler(req).await;
    let (parts, body) = response.into_parts();
    let head = ResponseHead {
        status: parts.status,
        headers: parts.headers,
    };

    // HEAD, 204, 304 never transmit a message body.
    if is_head || matches!(head.status.as_u16(), 204 | 304) {
        let _ = resp_tx.send(StreamEvent::CompleteResponse {
            stream_id,
            head,
            data: Bytes::new(),
            trailers: None,
        });
        return;
    }

    let mut body = Box::pin(body);

    if body.is_end_stream() {
        let _ = resp_tx.send(StreamEvent::CompleteResponse {
            stream_id,
            head,
            data: Bytes::new(),
            trailers: None,
        });
        return;
    }

    // Synchronous single-poll probe: if the response body is already ready
    // (e.g. `Body::from(...)` / `Full`), coalesce HEADERS + DATA(END_STREAM)
    // without blocking streaming/full-duplex bodies!
    let mut first_data: Option<Bytes> = None;
    match poll_frame_now(body.as_mut()) {
        Poll::Ready(None) => {
            let _ = resp_tx.send(StreamEvent::CompleteResponse {
                stream_id,
                head,
                data: Bytes::new(),
                trailers: None,
            });
            return;
        }
        Poll::Ready(Some(Err(_))) => {
            let _ = resp_tx.send(StreamEvent::ResponseError { stream_id });
            return;
        }
        Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
            Ok(data) => {
                if body.is_end_stream() {
                    let _ = resp_tx.send(StreamEvent::CompleteResponse {
                        stream_id,
                        head,
                        data,
                        trailers: None,
                    });
                    return;
                }
                // Check if the stream ends or yields trailers immediately next.
                match poll_frame_now(body.as_mut()) {
                    Poll::Ready(None) => {
                        let _ = resp_tx.send(StreamEvent::CompleteResponse {
                            stream_id,
                            head,
                            data,
                            trailers: None,
                        });
                        return;
                    }
                    Poll::Ready(Some(Err(_))) => {
                        let _ = resp_tx.send(StreamEvent::ResponseError { stream_id });
                        return;
                    }
                    Poll::Ready(Some(Ok(frame2))) => match frame2.into_trailers() {
                        Ok(tr) => {
                            let _ = resp_tx.send(StreamEvent::CompleteResponse {
                                stream_id,
                                head,
                                data,
                                trailers: Some(tr),
                            });
                            return;
                        }
                        Err(frame2) => {
                            if resp_tx
                                .send(StreamEvent::ResponseHead {
                                    stream_id,
                                    head,
                                    first_data: Some(data),
                                })
                                .is_err()
                            {
                                return;
                            }
                            if let Ok(d2) = frame2.into_data()
                                && !d2.is_empty()
                            {
                                let Ok(permit) = send_sem.acquire().await else {
                                    return;
                                };
                                permit.forget();
                                if resp_tx
                                    .send(StreamEvent::ResponseData {
                                        stream_id,
                                        data: d2,
                                    })
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        }
                    },
                    Poll::Pending => {
                        first_data = Some(data);
                        if resp_tx
                            .send(StreamEvent::ResponseHead {
                                stream_id,
                                head,
                                first_data: first_data.take(),
                            })
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
            Err(frame) => {
                if let Ok(tr) = frame.into_trailers() {
                    // Trailers-only response (e.g. gRPC status-only response).
                    let _ = resp_tx.send(StreamEvent::CompleteResponse {
                        stream_id,
                        head,
                        data: Bytes::new(),
                        trailers: Some(tr),
                    });
                    return;
                }
                if resp_tx
                    .send(StreamEvent::ResponseHead {
                        stream_id,
                        head,
                        first_data: None,
                    })
                    .is_err()
                {
                    return;
                }
            }
        },
        Poll::Pending => {
            if resp_tx
                .send(StreamEvent::ResponseHead {
                    stream_id,
                    head,
                    first_data: first_data.take(),
                })
                .is_err()
            {
                return;
            }
        }
    }

    // Stream remaining frames with bounded per-stream backpressure.
    loop {
        let next = std::future::poll_fn(|cx| match body.as_mut().poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(f))) => Poll::Ready(Some(Ok(f))),
            Poll::Ready(Some(Err(_))) => Poll::Ready(Some(Err(()))),
        })
        .await;
        match next {
            None => {
                let _ = resp_tx.send(StreamEvent::ResponseEnd { stream_id });
                return;
            }
            Some(Err(())) => {
                let _ = resp_tx.send(StreamEvent::ResponseError { stream_id });
                return;
            }
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => {
                    if data.is_empty() {
                        continue;
                    }
                    let Ok(permit) = send_sem.acquire().await else {
                        return;
                    };
                    permit.forget();
                    if resp_tx
                        .send(StreamEvent::ResponseData { stream_id, data })
                        .is_err()
                    {
                        return;
                    }
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        let _ = resp_tx.send(StreamEvent::ResponseTrailers {
                            stream_id,
                            trailers,
                        });
                        return;
                    }
                }
            },
        }
    }
}

/// Performs a single non-blocking `poll_frame` using a no-op waker, erasing
/// `B::Error` so it never lives across an `.await` boundary.
#[inline]
fn poll_frame_now<B: HttpBody>(body: Pin<&mut B>) -> Poll<Option<Result<BodyFrame<B::Data>, ()>>> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match body.poll_frame(&mut cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(None) => Poll::Ready(None),
        Poll::Ready(Some(Ok(f))) => Poll::Ready(Some(Ok(f))),
        Poll::Ready(Some(Err(_))) => Poll::Ready(Some(Err(()))),
    }
}

// ---------------------------------------------------------------------------
// Strict RFC 9113 §8.3.1 Request & Trailer Validation
// ---------------------------------------------------------------------------

struct ValidatedRequest {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    content_length: Option<u64>,
}

fn validate_request_headers(
    fields: &[HeaderField],
    end_stream: bool,
) -> Result<ValidatedRequest, ()> {
    let mut method_bytes: Option<&[u8]> = None;
    let mut scheme_bytes: Option<&[u8]> = None;
    let mut path_bytes: Option<&[u8]> = None;
    let mut authority_bytes: Option<&[u8]> = None;

    let mut seen_regular = false;
    let mut host_bytes: Option<&[u8]> = None;
    let mut content_length: Option<u64> = None;
    let mut cookie_parts: Vec<&[u8]> = Vec::new();
    let mut headers = HeaderMap::with_capacity(fields.len());

    for field in fields {
        let name = field.name.as_ref();
        let val = field.value.as_ref();
        if name.is_empty() {
            return Err(());
        }

        if name[0] == b':' {
            if seen_regular {
                return Err(());
            }
            match name {
                b":method" => {
                    if method_bytes.is_some() || !is_valid_token(val) {
                        return Err(());
                    }
                    method_bytes = Some(val);
                }
                b":scheme" => {
                    if scheme_bytes.is_some() || !is_valid_scheme(val) {
                        return Err(());
                    }
                    scheme_bytes = Some(val);
                }
                b":path" => {
                    if path_bytes.is_some() || !is_valid_path(val) {
                        return Err(());
                    }
                    path_bytes = Some(val);
                }
                b":authority" => {
                    if authority_bytes.is_some() || !is_valid_authority(val) {
                        return Err(());
                    }
                    authority_bytes = Some(val);
                }
                // Reject `:status` and all unknown pseudo-headers.
                _ => return Err(()),
            }
            continue;
        }

        seen_regular = true;

        if !is_valid_regular_header_name(name) || !is_valid_header_value(val) {
            return Err(());
        }

        let known = KnownHeader::from_bytes(name);
        match known {
            KnownHeader::Connection
            | KnownHeader::KeepAlive
            | KnownHeader::ProxyConnection
            | KnownHeader::TransferEncoding
            | KnownHeader::Upgrade => return Err(()),
            KnownHeader::Te => {
                if !val.eq_ignore_ascii_case(b"trailers") {
                    return Err(());
                }
            }
            KnownHeader::Host => {
                if !is_valid_authority(val) {
                    return Err(());
                }
                if host_bytes.is_some() {
                    // Reject duplicate Host headers (RFC 9110 §7.2).
                    return Err(());
                }
                host_bytes = Some(val);
            }
            KnownHeader::ContentLength => {
                let parsed = parse_content_length(val)?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(());
                }
                content_length = Some(parsed);
            }
            KnownHeader::Cookie => {
                cookie_parts.push(val);
                continue;
            }
            _ => {}
        }

        let hname = HeaderName::from_bytes(name).map_err(|_| ())?;
        let hval = HeaderValue::from_bytes(val).map_err(|_| ())?;
        headers.append(hname, hval);
    }

    // RFC 9113 §8.2.3: concatenate multiple Cookie header fields with "; ".
    if cookie_parts.len() == 1 {
        let hval = HeaderValue::from_bytes(cookie_parts[0]).map_err(|_| ())?;
        headers.append(http::header::COOKIE, hval);
    } else if cookie_parts.len() > 1 {
        let total =
            cookie_parts.iter().map(|c| c.len()).sum::<usize>() + (cookie_parts.len() - 1) * 2;
        let mut joined = Vec::with_capacity(total);
        for (i, part) in cookie_parts.iter().enumerate() {
            if i > 0 {
                joined.extend_from_slice(b"; ");
            }
            joined.extend_from_slice(part);
        }
        let hval = HeaderValue::from_bytes(&joined).map_err(|_| ())?;
        headers.append(http::header::COOKIE, hval);
    }

    let method = Method::from_bytes(method_bytes.ok_or(())?).map_err(|_| ())?;

    // Check Host vs :authority consistency (prevents Host/:authority smuggling).
    if let (Some(auth), Some(host)) = (authority_bytes, host_bytes)
        && !auth.eq_ignore_ascii_case(host)
    {
        return Err(());
    }

    // Empty body Content-Length validation on END_STREAM HEADERS.
    if end_stream
        && let Some(cl) = content_length
        && cl != 0
    {
        return Err(());
    }

    let uri = if method == Method::CONNECT {
        // RFC 9113 §8.5: CONNECT requires :authority and forbids :scheme and :path.
        if scheme_bytes.is_some() || path_bytes.is_some() {
            return Err(());
        }
        let auth = authority_bytes.ok_or(())?;
        Uri::builder().authority(auth).build().map_err(|_| ())?
    } else {
        let scheme = scheme_bytes.ok_or(())?;
        let path = path_bytes.ok_or(())?;
        if path == b"*" {
            if method != Method::OPTIONS {
                return Err(());
            }
            Uri::builder().path_and_query("*").build().map_err(|_| ())?
        } else {
            if !path.starts_with(b"/") {
                return Err(());
            }
            if let Some(auth) = authority_bytes {
                Uri::builder()
                    .scheme(scheme)
                    .authority(auth)
                    .path_and_query(path)
                    .build()
                    .map_err(|_| ())?
            } else {
                Uri::builder()
                    .path_and_query(path)
                    .build()
                    .map_err(|_| ())?
            }
        }
    };

    Ok(ValidatedRequest {
        method,
        uri,
        headers,
        content_length,
    })
}

fn validate_trailers(fields: &[HeaderField]) -> Result<HeaderMap, ()> {
    let mut map = HeaderMap::with_capacity(fields.len());
    for field in fields {
        let name = field.name.as_ref();
        let val = field.value.as_ref();
        if name.is_empty() || name[0] == b':' {
            return Err(());
        }
        if !is_valid_regular_header_name(name) || !is_valid_header_value(val) {
            return Err(());
        }
        if crate::headers::is_forbidden_trailer(name) {
            return Err(());
        }
        let hname = HeaderName::from_bytes(name).map_err(|_| ())?;
        let hval = HeaderValue::from_bytes(val).map_err(|_| ())?;
        map.append(hname, hval);
    }
    Ok(map)
}

#[inline]
fn is_valid_scheme(s: &[u8]) -> bool {
    let Some(&first) = s.first() else {
        return false;
    };
    if !first.is_ascii_alphabetic() {
        return false;
    }
    s[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

#[inline]
fn is_valid_path(p: &[u8]) -> bool {
    if p.is_empty() {
        return false;
    }
    for &b in p {
        // Reject CTLs, whitespace, DEL, and non-ASCII bytes.
        if b <= 0x20 || b >= 0x7f {
            return false;
        }
    }
    true
}

#[inline]
fn is_valid_authority(a: &[u8]) -> bool {
    if a.is_empty() {
        return false;
    }
    for &b in a {
        // Reject CTLs, whitespace, userinfo '@', path/query/fragment delimiters,
        // backslash, DEL, and non-ASCII.
        if b <= 0x20 || b >= 0x7f || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#') {
            return false;
        }
    }
    http::uri::Authority::try_from(a).is_ok()
}

#[inline]
fn parse_content_length(v: &[u8]) -> Result<u64, ()> {
    if v.is_empty() {
        return Err(());
    }
    let mut acc: u64 = 0;
    for &b in v {
        if !b.is_ascii_digit() {
            return Err(());
        }
        acc = acc
            .checked_mul(10)
            .and_then(|n| n.checked_add((b - b'0') as u64))
            .ok_or(())?;
    }
    Ok(acc)
}

// ---------------------------------------------------------------------------
// Response Header & Trailer Encoding
// ---------------------------------------------------------------------------

#[inline]
fn is_hop_by_hop_response_header(known: KnownHeader) -> bool {
    matches!(
        known,
        KnownHeader::Connection
            | KnownHeader::KeepAlive
            | KnownHeader::ProxyConnection
            | KnownHeader::TransferEncoding
            | KnownHeader::Upgrade
            | KnownHeader::Te
    )
}

fn encode_response_headers(
    encoder: &mut hpack::Encoder,
    status: StatusCode,
    headers: &HeaderMap,
    dst: &mut Vec<u8>,
) {
    encoder.encode_response_status(status.as_u16(), dst);

    let is_204 = status == StatusCode::NO_CONTENT;
    let mut has_date = false;

    for (name, val) in headers {
        let nb = name.as_str().as_bytes();
        let vb = val.as_bytes();
        let known = KnownHeader::from_bytes(nb);
        if is_hop_by_hop_response_header(known) {
            continue;
        }
        if is_204 && known == KnownHeader::ContentLength {
            continue;
        }
        if !is_valid_header_value(vb) {
            continue;
        }
        if known == KnownHeader::Date {
            has_date = true;
        }
        encoder.encode_header(nb, vb, dst);
    }

    if !has_date {
        let date_val = cached_date_value();
        encoder.encode_header(b"date", date_val.as_bytes(), dst);
    }
}

fn encode_response_trailers(encoder: &mut hpack::Encoder, trailers: &HeaderMap, dst: &mut Vec<u8>) {
    for (name, val) in trailers {
        let nb = name.as_str().as_bytes();
        let vb = val.as_bytes();
        if nb.is_empty() || nb[0] == b':' {
            continue;
        }
        let known = KnownHeader::from_bytes(nb);
        if is_hop_by_hop_response_header(known) || crate::headers::is_forbidden_trailer(nb) {
            continue;
        }
        if !is_valid_header_value(vb) {
            continue;
        }
        encoder.encode_header(nb, vb, dst);
    }
}
