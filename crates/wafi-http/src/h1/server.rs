#![forbid(unsafe_code)]

//! Direct-drive HTTP/1.1 server (RFC 9112) combining nginx's per-connection
//! buffer reuse and single-write fast path with strict anti-smuggling framing.
//!
//! Architecture:
//! - One connection = one task (zero `hyper::server::conn::http1`, zero
//!   `Rewind`, zero `TokioIo`, zero `TowerToHyperService`, zero `Tracked` box).
//! - Unzeroed thread-local pooled `ConnBuf` / `PooledBuf` reused across requests.
//! - Empty and small (`<= 64 KiB`) already-buffered request bodies pass straight
//!   to the handler with zero channels, zero `tokio::select!`, and zero boxes.
//! - Large / chunked / `Expect: 100-continue` uploads stream with bounded
//!   backpressure inside the same connection task (zero `tokio::spawn`).
//! - Small responses (`<= 32 KiB`) coalesce status line + headers + cached Date
//!   + body into a single `write_all` syscall.
//! - Protocol errors always reply with the RFC status code (`400`/`408`/`414`/
//!   `417`/`431`/`505`) + `Connection: close` and immediately close the socket.

use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, mpsc, oneshot, watch};

use crate::buf::{ConnBuf, PooledBuf, write_all_slices};
use crate::h1::client::UpgradedStream;
use crate::h1::parse::{
    BodyFraming, ChunkDecoder, ChunkStep, Limits, ParseError, ParseStatus, has_connection_token,
    parse_request_head,
};
use crate::headers::{KnownHeader, ParsedHeaders, is_forbidden_trailer};
use crate::simd::is_valid_header_value;

/// Maximum request body size taken directly from `read_buf` without streaming.
const INLINE_REQ_BODY_CAP: usize = 64 * 1024;
/// Maximum response body size coalesced into `write_buf` for a single syscall.
const COALESCE_RESP_BODY_CAP: usize = 32 * 1024;
/// Bounded streaming request body channel depth (4 * ~16 KiB = ~64 KiB window).
const STREAM_BODY_CHANNEL_CAP: usize = 4;

/// Type-erased bidirectional upgraded stream (`101 Switching Protocols`).
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}
pub type BoxedIo = Box<dyn AsyncReadWrite>;

/// Request extension inserted ONLY when an HTTP/1.1 request carries an
/// `Upgrade` header. Calling [`OnUpgrade::upgraded`] resolves once the server
/// has written and flushed the `101 Switching Protocols` response.
#[derive(Clone)]
pub struct OnUpgrade {
    rx: Arc<Mutex<Option<oneshot::Receiver<BoxedIo>>>>,
}

impl OnUpgrade {
    fn new(rx: oneshot::Receiver<BoxedIo>) -> Self {
        Self {
            rx: Arc::new(Mutex::new(Some(rx))),
        }
    }

    /// Wait for the server to finish writing the `101` response and hand over
    /// the raw connection (preserving any pipelined post-handshake bytes).
    pub async fn upgraded(self) -> io::Result<BoxedIo> {
        let rx = self
            .rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or_else(|| io::Error::other("upgrade already taken"))?;
        rx.await
            .map_err(|_| io::Error::new(io::ErrorKind::ConnectionAborted, "upgrade canceled"))
    }
}

/// Lifecycle hooks invoked inline by the HTTP/1.1 connection loop (monomorphized;
/// zero boxing / zero dynamic dispatch).
pub trait ServerHooks {
    fn on_request_start(&self) {}
    fn on_write_start(&self) {}
    fn on_write_end(&self) {}
    fn on_request_end(&self) {}
    fn on_upgrade(&self) {}
}

/// Default no-op hooks.
#[derive(Clone, Copy, Default)]
pub struct NoopHooks;
impl ServerHooks for NoopHooks {}

/// HTTP/1.1 server configuration.
#[derive(Clone, Copy, Debug)]
pub struct ServerConfig {
    pub limits: Limits,
    pub header_read_timeout: Duration,
    /// Maximum idle wait time for the first byte of a request (both initial
    /// silent connections and keep-alive pauses between requests).
    pub idle_timeout: Option<Duration>,
    /// Maximum idle wait between consecutive socket reads while streaming an
    /// HTTP/1.1 request body (`Content-Length` or `Transfer-Encoding: chunked`).
    /// Prevents Slow-POST clients from pinning connections indefinitely.
    pub body_read_idle_timeout: Option<Duration>,
    /// Grace period after shutdown signal during which responses carry
    /// `Connection: close` before idle connections are closed.
    pub drain_grace: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            header_read_timeout: Duration::from_secs(10),
            idle_timeout: Some(Duration::from_secs(60)),
            body_read_idle_timeout: Some(Duration::from_secs(30)),
            drain_grace: Duration::from_secs(3),
        }
    }
}

/// Incoming HTTP/1.1 request body.
pub enum ServerBody {
    Empty,
    Full(Option<Bytes>),
    Stream(StreamingRequestBody),
}

impl ServerBody {
    #[inline]
    pub fn is_empty_fast(&self) -> bool {
        matches!(self, Self::Empty)
    }
}

impl HttpBody for ServerBody {
    type Data = Bytes;
    type Error = io::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Empty => Poll::Ready(None),
            Self::Full(opt) => match opt.take() {
                Some(b) if !b.is_empty() => Poll::Ready(Some(Ok(Frame::data(b)))),
                _ => Poll::Ready(None),
            },
            Self::Stream(s) => Pin::new(s).poll_frame(cx),
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Full(opt) => opt.as_ref().is_none_or(|b| b.is_empty()),
            Self::Stream(s) => s.done,
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Empty => SizeHint::with_exact(0),
            Self::Full(opt) => SizeHint::with_exact(opt.as_ref().map_or(0, |b| b.len()) as u64),
            Self::Stream(s) => s.size_hint,
        }
    }
}

/// Bounded streaming request body driven by the connection task.
pub struct StreamingRequestBody {
    rx: mpsc::Receiver<Result<Bytes, io::Error>>,
    expect_notify: Option<Arc<Notify>>,
    size_hint: SizeHint,
    done: bool,
}

impl HttpBody for StreamingRequestBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.done {
            return Poll::Ready(None);
        }
        // Trigger `100 Continue` only when the handler actually starts reading!
        if let Some(notify) = self.expect_notify.take() {
            notify.notify_one();
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(Some(Err(e))) => {
                self.done = true;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                self.done = true;
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done
    }

    fn size_hint(&self) -> SizeHint {
        self.size_hint
    }
}

/// Serve HTTP/1.x requests on `io` starting from an already-allocated (and
/// optionally pre-populated) `read_buf`.
pub async fn serve<S, H, F, Fut, ResBody>(
    mut io: S,
    mut read_buf: ConnBuf,
    cfg: ServerConfig,
    drain: watch::Receiver<bool>,
    hooks: H,
    mut handler: F,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: ServerHooks,
    F: FnMut(Request<ServerBody>) -> Fut,
    Fut: Future<Output = Response<ResBody>>,
    ResBody: HttpBody<Data = Bytes> + Unpin,
    ResBody::Error: std::fmt::Display,
{
    let mut write_buf = PooledBuf::new();
    let mut parsed_headers = ParsedHeaders::with_capacity(32);
    let mut requests_served: u64 = 0;
    let mut drain_deadline: Option<tokio::time::Instant> = None;
    // Register a single waiter on the shared `watch` channel for the lifetime
    // of this connection instead of linking/unlinking on every keep-alive read.
    let mut drain_watch = drain.clone();
    let drain_wait = drain_watch.wait_for(|&draining| draining);
    tokio::pin!(drain_wait);

    loop {
        // Check if graceful drain was triggered before starting the next request.
        if *drain.borrow() && drain_deadline.is_none() {
            drain_deadline = Some(tokio::time::Instant::now() + cfg.drain_grace);
        }

        // 1. Read the next request head (with header_read_timeout once bytes arrive,
        //    or immediately for a brand-new connection).
        let head = match read_request_head(
            &mut io,
            &mut read_buf,
            &mut parsed_headers,
            cfg,
            requests_served,
            drain_wait.as_mut(),
            &mut drain_deadline,
        )
        .await?
        {
            ReadHeadOutcome::Parsed(head) => head,
            ReadHeadOutcome::Closed => return Ok(()),
            ReadHeadOutcome::ProtocolError(status) => {
                let _ = write_error_response(&mut io, &mut write_buf, status).await;
                let _ = io.shutdown().await;
                return Ok(());
            }
        };

        // 2. Build `http::Request<ServerBody>` from zero-copy parsed spans.
        let filled = read_buf.filled();
        let method = match Method::from_bytes(head.method(filled)) {
            Ok(m) => m,
            Err(_) => {
                let _ =
                    write_error_response(&mut io, &mut write_buf, StatusCode::BAD_REQUEST).await;
                let _ = io.shutdown().await;
                return Ok(());
            }
        };
        let raw_target = head.target(filled);
        let uri: http::Uri = match raw_target.try_into() {
            Ok(u) => u,
            Err(_) => {
                let _ =
                    write_error_response(&mut io, &mut write_buf, StatusCode::BAD_REQUEST).await;
                let _ = io.shutdown().await;
                return Ok(());
            }
        };
        let header_map = match parsed_headers.to_header_map(filled) {
            Ok(m) => m,
            Err(_) => {
                let _ =
                    write_error_response(&mut io, &mut write_buf, StatusCode::BAD_REQUEST).await;
                let _ = io.shutdown().await;
                return Ok(());
            }
        };
        // RFC 9112 §3.2: validate request-target form and reject absolute-form
        // targets whose authority conflicts with the `Host` header (prevents
        // cache poisoning and virtual-host/WAF/auth confusion).
        if method != Method::CONNECT {
            if raw_target == b"*" {
                if method != Method::OPTIONS {
                    let _ = write_error_response(&mut io, &mut write_buf, StatusCode::BAD_REQUEST)
                        .await;
                    let _ = io.shutdown().await;
                    return Ok(());
                }
            } else if !raw_target.starts_with(b"/") {
                // Authority-form is only valid for CONNECT; non-origin targets
                // must be absolute-form with scheme + authority matching Host.
                let (Some(_scheme), Some(auth)) = (uri.scheme(), uri.authority()) else {
                    let _ = write_error_response(&mut io, &mut write_buf, StatusCode::BAD_REQUEST)
                        .await;
                    let _ = io.shutdown().await;
                    return Ok(());
                };
                if let Some(host_hdr) = header_map.get(http::header::HOST)
                    && !auth
                        .as_str()
                        .as_bytes()
                        .eq_ignore_ascii_case(host_hdr.as_bytes())
                {
                    let _ = write_error_response(&mut io, &mut write_buf, StatusCode::BAD_REQUEST)
                        .await;
                    let _ = io.shutdown().await;
                    return Ok(());
                }
            }
        }
        let is_head_req = method == Method::HEAD;
        let version = head.version.to_http();
        let mut keep_alive = head.keep_alive;
        let expect_continue = head.expect_continue;
        let framing = head.framing;
        // RFC 9110 §7.8: only allow protocol upgrade handoff when the client
        // explicitly negotiated `Connection: upgrade` + `Upgrade` AND carried
        // no request body (prevents smuggling unread body bytes into the
        // upgraded stream).
        let can_upgrade = parsed_headers.get_first(KnownHeader::Upgrade).is_some()
            && has_connection_token(filled, &parsed_headers, b"upgrade")
            && matches!(framing, BodyFraming::Empty | BodyFraming::Fixed(0));
        read_buf.consume(head.head_len);

        // 3. Construct the request body (zero-channel fast path for Empty or
        //    small already-buffered bodies; inline pumped stream otherwise).
        let (body, stream_pump) = match framing {
            BodyFraming::Empty => (ServerBody::Empty, None),
            BodyFraming::Fixed(0) => (ServerBody::Empty, None),
            BodyFraming::Fixed(len)
                if !expect_continue
                    && len <= INLINE_REQ_BODY_CAP as u64
                    && read_buf.len() as u64 >= len =>
            {
                let n = len as usize;
                let bytes = Bytes::copy_from_slice(&read_buf.filled()[..n]);
                read_buf.consume(n);
                (ServerBody::Full(Some(bytes)), None)
            }
            BodyFraming::Fixed(len) => {
                let (tx, rx) = mpsc::channel(STREAM_BODY_CHANNEL_CAP);
                let notify = expect_continue.then(|| Arc::new(Notify::new()));
                let body = ServerBody::Stream(StreamingRequestBody {
                    rx,
                    expect_notify: notify.clone(),
                    size_hint: SizeHint::with_exact(len),
                    done: false,
                });
                (body, Some((tx, notify, PumpMode::Fixed(len))))
            }
            BodyFraming::Chunked => {
                let (tx, rx) = mpsc::channel(STREAM_BODY_CHANNEL_CAP);
                let notify = expect_continue.then(|| Arc::new(Notify::new()));
                let body = ServerBody::Stream(StreamingRequestBody {
                    rx,
                    expect_notify: notify.clone(),
                    size_hint: SizeHint::new(),
                    done: false,
                });
                (
                    body,
                    Some((tx, notify, PumpMode::Chunked(ChunkDecoder::new()))),
                )
            }
            BodyFraming::UntilEof => {
                // Requests never have UntilEof framing (RFC 9112 §6.3).
                let _ =
                    write_error_response(&mut io, &mut write_buf, StatusCode::BAD_REQUEST).await;
                let _ = io.shutdown().await;
                return Ok(());
            }
        };

        let mut req = Request::new(body);
        *req.method_mut() = method;
        *req.uri_mut() = uri;
        *req.version_mut() = version;
        *req.headers_mut() = header_map;

        // Allocate an upgrade channel ONLY when the request satisfies strict
        // upgrade preconditions (zero overhead on normal HTTP requests!).
        let upgrade_tx = if can_upgrade {
            let (tx, rx) = oneshot::channel();
            req.extensions_mut().insert(OnUpgrade::new(rx));
            Some(tx)
        } else {
            None
        };

        requests_served += 1;
        hooks.on_request_start();

        // 4. Execute handler (inline fast path for Empty/Full; boxed
        //    concurrent same-task pump for Streaming so `serve` does not embed
        //    two copies of `Fut` + streaming state on every GET stack frame).
        let (response, body_clean) = match stream_pump {
            None => (handler(req).await, true),
            Some((tx, notify, mode)) => {
                Box::pin(drive_streaming_handler(
                    &mut io,
                    &mut read_buf,
                    tx,
                    notify,
                    mode,
                    cfg.body_read_idle_timeout,
                    handler(req),
                ))
                .await
            }
        };

        if !body_clean {
            // Unread or malformed client request body: never reuse socket!
            keep_alive = false;
        }

        // Check drain status before writing response headers so clients
        // gracefully reconnect to a successor during rolling handoff.
        if *drain.borrow() {
            if drain_deadline.is_none() {
                drain_deadline = Some(tokio::time::Instant::now() + cfg.drain_grace);
            }
            keep_alive = false;
        }

        // 5. Handle `101 Switching Protocols` upgrade handoff.
        if response.status() == StatusCode::SWITCHING_PROTOCOLS {
            if body_clean
                && matches!(framing, BodyFraming::Empty | BodyFraming::Fixed(0))
                && let Some(tx) = upgrade_tx
            {
                let res =
                    write_upgrade_response(&mut io, &mut write_buf, response.headers(), &hooks)
                        .await;
                drop(response);
                hooks.on_upgrade();
                hooks.on_request_end();
                res?;
                let leftover = if read_buf.is_empty() {
                    Vec::new()
                } else {
                    read_buf.filled().to_vec()
                };
                let _ = tx.send(Box::new(UpgradedStream::new(io, leftover)));
                return Ok(());
            }
            // Handler returned 101 without a valid upgrade precondition or clean
            // request body — refuse to hand off raw socket bytes and close.
            drop(response);
            let _ = write_error_response(&mut io, &mut write_buf, StatusCode::BAD_GATEWAY).await;
            hooks.on_request_end();
            let _ = io.shutdown().await;
            return Ok(());
        }

        // 6. Write HTTP/1.x response (coalesced single-write fast path or streaming).
        let write_res = write_response(
            &mut io,
            &mut write_buf,
            response,
            version,
            is_head_req,
            &mut keep_alive,
            &hooks,
        )
        .await;
        hooks.on_request_end();

        match write_res {
            Ok(()) => {}
            Err(_) => {
                let _ = io.shutdown().await;
                return Ok(());
            }
        }

        if !keep_alive {
            let _ = io.shutdown().await;
            return Ok(());
        }
    }
}

enum ReadHeadOutcome {
    Parsed(crate::h1::parse::RequestHead),
    Closed,
    ProtocolError(StatusCode),
}

#[allow(clippy::too_many_arguments)]
async fn read_request_head<S, DW, R>(
    io: &mut S,
    read_buf: &mut ConnBuf,
    parsed_headers: &mut ParsedHeaders,
    cfg: ServerConfig,
    requests_served: u64,
    mut drain_wait: Pin<&mut DW>,
    drain_deadline: &mut Option<tokio::time::Instant>,
) -> io::Result<ReadHeadOutcome>
where
    S: AsyncRead + Unpin,
    DW: Future<Output = Result<R, watch::error::RecvError>>,
{
    let mut header_deadline: Option<tokio::time::Instant> = None;
    let idle_deadline: Option<tokio::time::Instant> = cfg
        .idle_timeout
        .filter(|d| !d.is_zero())
        .map(|d| tokio::time::Instant::now() + d);

    loop {
        if !read_buf.is_empty() {
            match parse_request_head(read_buf.filled(), parsed_headers, cfg.limits) {
                Ok(ParseStatus::Complete(head)) => return Ok(ReadHeadOutcome::Parsed(head)),
                Ok(ParseStatus::Incomplete) => {
                    // Partial request bytes received: arm the Slowloris header timeout.
                    if header_deadline.is_none() {
                        header_deadline =
                            Some(tokio::time::Instant::now() + cfg.header_read_timeout);
                    }
                }
                Err(e) => return Ok(ReadHeadOutcome::ProtocolError(error_status(e))),
            }
        } else if requests_served == 0 {
            // Newly accepted connection waiting for its first byte: always arm
            // `header_read_timeout` immediately so silent TCP connections expire
            // promptly even when `idle_timeout` is `None`.
            if header_deadline.is_none() {
                header_deadline = Some(tokio::time::Instant::now() + cfg.header_read_timeout);
            }
        }

        // If draining and we have already served at least one request and the
        // drain grace period has elapsed while idle, close immediately.
        if read_buf.is_empty()
            && requests_served > 0
            && let Some(dl) = *drain_deadline
            && tokio::time::Instant::now() >= dl
        {
            return Ok(ReadHeadOutcome::Closed);
        }

        // Compute the earliest active timeout (header timeout, idle timeout, or drain grace).
        let read_res = match (header_deadline, *drain_deadline, idle_deadline) {
            (Some(hdl), _, idl) => {
                let effective = idl.map_or(hdl, |i| i.min(hdl));
                match tokio::time::timeout_at(effective, read_buf.read_more(io, 4096)).await {
                    Ok(res) => res,
                    Err(_) => {
                        return Ok(if read_buf.is_empty() {
                            ReadHeadOutcome::Closed
                        } else {
                            ReadHeadOutcome::ProtocolError(StatusCode::REQUEST_TIMEOUT)
                        });
                    }
                }
            }
            (None, Some(ddl), idl) => {
                let effective = idl.map_or(ddl, |i| i.min(ddl));
                match tokio::time::timeout_at(effective, read_buf.read_more(io, 4096)).await {
                    Ok(res) => res,
                    Err(_) => {
                        if idl.is_some_and(|i| i <= ddl) || requests_served > 0 {
                            return Ok(ReadHeadOutcome::Closed);
                        }
                        // First request grace after drain: arm header_read_timeout.
                        header_deadline =
                            Some(tokio::time::Instant::now() + cfg.header_read_timeout);
                        continue;
                    }
                }
            }
            (None, None, Some(idl)) => {
                // Wait for incoming bytes, idle deadline, or drain signal.
                tokio::select! {
                    biased;
                    res = tokio::time::timeout_at(idl, read_buf.read_more(io, 4096)) => {
                        match res {
                            Ok(r) => r,
                            Err(_) => return Ok(ReadHeadOutcome::Closed),
                        }
                    }
                    draining = drain_wait.as_mut() => {
                        if draining.is_ok() {
                            *drain_deadline = Some(tokio::time::Instant::now() + cfg.drain_grace);
                        } else {
                            return Ok(ReadHeadOutcome::Closed);
                        }
                        continue;
                    }
                }
            }
            (None, None, None) => {
                // Wait for either incoming bytes or the drain signal.
                tokio::select! {
                    biased;
                    res = read_buf.read_more(io, 4096) => res,
                    draining = drain_wait.as_mut() => {
                        if draining.is_ok() {
                            *drain_deadline = Some(tokio::time::Instant::now() + cfg.drain_grace);
                        } else {
                            return Ok(ReadHeadOutcome::Closed);
                        }
                        continue;
                    }
                }
            }
        };

        match read_res {
            Ok(0) => {
                // Clean EOF between requests -> Closed; mid-header -> Closed.
                return Ok(ReadHeadOutcome::Closed);
            }
            Ok(_) => {
                // Loop back and parse; `ParseStatus::Incomplete` arms
                // `header_deadline` if the request head is only partial.
            }
            Err(e) => {
                // BrokenPipe / ConnectionReset / Closed by sweeper.
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionAborted
                ) {
                    return Ok(ReadHeadOutcome::Closed);
                }
                return Err(e);
            }
        }
    }
}

enum PumpMode {
    Fixed(u64),
    Chunked(ChunkDecoder),
}

/// Read body bytes from `io` into `read_buf` enforcing an optional per-read
/// idle timeout so Slow-POST clients cannot pin streaming handlers indefinitely.
async fn read_body_more<S: AsyncRead + Unpin>(
    io: &mut S,
    read_buf: &mut ConnBuf,
    idle_timeout: Option<Duration>,
) -> io::Result<usize> {
    match idle_timeout {
        Some(limit) => match tokio::time::timeout(limit, read_buf.read_more(io, 16 * 1024)).await {
            Ok(res) => res,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "request body read timed out",
            )),
        },
        None => read_buf.read_more(io, 16 * 1024).await,
    }
}

/// Concurrently run `handler_fut` and pump the client's request body from `io`
/// into `tx` on the SAME task (zero `tokio::spawn`). Returns `(response, body_clean)`.
#[cold]
#[inline(never)]
async fn drive_streaming_handler<S, Fut, ResBody>(
    io: &mut S,
    read_buf: &mut ConnBuf,
    tx: mpsc::Sender<Result<Bytes, io::Error>>,
    expect_notify: Option<Arc<Notify>>,
    mut mode: PumpMode,
    body_read_idle_timeout: Option<Duration>,
    handler_fut: Fut,
) -> (Response<ResBody>, bool)
where
    S: AsyncRead + AsyncWrite + Unpin,
    Fut: Future<Output = Response<ResBody>>,
{
    tokio::pin!(handler_fut);
    let mut tx_opt = Some(tx);
    let mut body_clean = false;
    let mut waiting_expect = expect_notify;

    loop {
        if tx_opt.is_none() {
            // Body finished (or errored/abandoned); just await handler completion.
            let resp = handler_fut.await;
            return (resp, body_clean);
        }

        // If `Expect: 100-continue` is pending and no body bytes have arrived yet,
        // wait until EITHER the handler finishes (early rejection -> skip 100 Continue!)
        // OR the handler starts polling the body (`notify`).
        if let Some(notify) = waiting_expect.as_ref() {
            if read_buf.is_empty() {
                let notified = notify.notified();
                tokio::select! {
                    biased;
                    resp = &mut handler_fut => {
                        drop(tx_opt);
                        return (resp, false);
                    }
                    _ = notified => {
                        waiting_expect = None;
                        if io.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err()
                            || io.flush().await.is_err()
                        {
                            drop(tx_opt);
                            let resp = handler_fut.await;
                            return (resp, false);
                        }
                    }
                }
            } else {
                // Client sent body bytes eagerly without waiting for 100 Continue.
                waiting_expect = None;
            }
        }

        let tx = tx_opt.take().expect("checked is_some above");

        // Wait for channel capacity (backpressure!) while still polling handler.
        let permit = tokio::select! {
            biased;
            resp = &mut handler_fut => {
                return (resp, false);
            }
            permit = tx.reserve_owned() => {
                match permit {
                    Ok(p) => p,
                    Err(_) => {
                        // Handler dropped `ServerBody` early without reading it.
                        body_clean = false;
                        continue;
                    }
                }
            }
        };

        // Produce one chunk from `read_buf` or read more from `io`.
        match &mut mode {
            PumpMode::Fixed(remaining) => {
                if *remaining == 0 {
                    drop(permit);
                    body_clean = true;
                    continue;
                }
                if !read_buf.is_empty() {
                    let take = (*remaining).min(read_buf.len() as u64) as usize;
                    let chunk = Bytes::copy_from_slice(&read_buf.filled()[..take]);
                    read_buf.consume(take);
                    *remaining -= take as u64;
                    let tx_back = permit.send(Ok(chunk));
                    if *remaining == 0 {
                        drop(tx_back);
                        body_clean = true;
                    } else {
                        tx_opt = Some(tx_back);
                    }
                    continue;
                }
                let read = tokio::select! {
                    biased;
                    resp = &mut handler_fut => {
                        drop(permit);
                        return (resp, false);
                    }
                    r = read_body_more(io, read_buf, body_read_idle_timeout) => r,
                };
                match read {
                    Ok(0) => {
                        let _ = permit.send(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "client disconnected before Content-Length complete",
                        )));
                        body_clean = false;
                    }
                    Ok(_) => {
                        tx_opt = Some(permit.release());
                    }
                    Err(e) => {
                        let _ = permit.send(Err(e));
                        body_clean = false;
                    }
                }
            }
            PumpMode::Chunked(decoder) => {
                if !read_buf.is_empty() {
                    match decoder.decode(read_buf.filled()) {
                        Ok(ChunkStep::Data {
                            start,
                            end,
                            consumed,
                        }) => {
                            let chunk = if end > start {
                                Some(Bytes::copy_from_slice(&read_buf.filled()[start..end]))
                            } else {
                                None
                            };
                            read_buf.consume(consumed);
                            tx_opt = Some(if let Some(chunk) = chunk {
                                permit.send(Ok(chunk))
                            } else {
                                permit.release()
                            });
                            continue;
                        }
                        Ok(ChunkStep::NeedMore) => {
                            // Fall through to read more bytes from socket.
                        }
                        Ok(ChunkStep::Done { consumed }) => {
                            read_buf.consume(consumed);
                            drop(permit);
                            body_clean = true;
                            continue;
                        }
                        Err(e) => {
                            let _ = permit.send(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid chunked request body: {e}"),
                            )));
                            body_clean = false;
                            continue;
                        }
                    }
                }
                let read = tokio::select! {
                    biased;
                    resp = &mut handler_fut => {
                        drop(permit);
                        return (resp, false);
                    }
                    r = read_body_more(io, read_buf, body_read_idle_timeout) => r,
                };
                match read {
                    Ok(0) => {
                        let _ = permit.send(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "client disconnected before chunked body finished",
                        )));
                        body_clean = false;
                    }
                    Ok(_) => {
                        tx_opt = Some(permit.release());
                    }
                    Err(e) => {
                        let _ = permit.send(Err(e));
                        body_clean = false;
                    }
                }
            }
        }
    }
}

fn error_status(err: ParseError) -> StatusCode {
    StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::BAD_REQUEST)
}

async fn write_error_response<S: AsyncWrite + Unpin>(
    io: &mut S,
    write_buf: &mut Vec<u8>,
    status: StatusCode,
) -> io::Result<()> {
    write_buf.clear();
    write_status_line(write_buf, status);
    write_buf.extend_from_slice(b"content-length: 0\r\nconnection: close\r\n");
    write_cached_date_header(write_buf);
    write_buf.extend_from_slice(b"\r\n");
    io.write_all(write_buf).await?;
    io.flush().await
}

async fn write_upgrade_response<S: AsyncWrite + Unpin, H: ServerHooks>(
    io: &mut S,
    write_buf: &mut Vec<u8>,
    headers: &HeaderMap,
    hooks: &H,
) -> io::Result<()> {
    write_buf.clear();
    write_buf.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
    let mut has_date = false;
    for (name, val) in headers {
        let nb = name.as_str().as_bytes();
        let vb = val.as_bytes();
        if !is_valid_header_value(vb) {
            continue;
        }
        // RFC 9112 §6.3: 101 Switching Protocols MUST NOT carry framing headers.
        if nb.eq_ignore_ascii_case(b"content-length")
            || nb.eq_ignore_ascii_case(b"transfer-encoding")
        {
            continue;
        }
        if nb.eq_ignore_ascii_case(b"date") {
            has_date = true;
        }
        write_buf.extend_from_slice(nb);
        write_buf.extend_from_slice(b": ");
        write_buf.extend_from_slice(vb);
        write_buf.extend_from_slice(b"\r\n");
    }
    if !has_date {
        write_cached_date_header(write_buf);
    }
    write_buf.extend_from_slice(b"\r\n");
    hooks.on_write_start();
    let res = async {
        io.write_all(write_buf).await?;
        io.flush().await
    }
    .await;
    hooks.on_write_end();
    res
}

async fn write_response<S, H, ResBody>(
    io: &mut S,
    write_buf: &mut Vec<u8>,
    response: Response<ResBody>,
    req_version: Version,
    is_head_req: bool,
    keep_alive: &mut bool,
    hooks: &H,
) -> io::Result<()>
where
    S: AsyncWrite + Unpin,
    H: ServerHooks,
    ResBody: HttpBody<Data = Bytes> + Unpin,
    ResBody::Error: std::fmt::Display,
{
    let (parts, mut body) = response.into_parts();
    let code = parts.status.as_u16();
    let bodyless_status = (100..200).contains(&code) || code == 204 || code == 304;
    let bodyless = is_head_req || bodyless_status;

    // Inspect handler headers for Date, Content-Length, and Connection: close
    // via direct HeaderMap lookups (avoiding a full header-table walk).
    let has_date = parts.headers.contains_key(http::header::DATE);
    if parts.headers.contains_key(http::header::CONNECTION) {
        for val in parts.headers.get_all(http::header::CONNECTION) {
            if val
                .as_bytes()
                .split(|&b| b == b',')
                .any(|t| trim_ows(t).eq_ignore_ascii_case(b"close"))
            {
                *keep_alive = false;
                break;
            }
        }
    }
    let mut header_cl: Option<u64> = None;
    for val in parts.headers.get_all(http::header::CONTENT_LENGTH) {
        if let Ok(s) = std::str::from_utf8(val.as_bytes())
            && let Ok(n) = s.trim().parse::<u64>()
        {
            header_cl = Some(n);
        }
    }

    let exact_len = if bodyless {
        None
    } else if body.is_end_stream() {
        Some(0u64)
    } else {
        body.size_hint().exact().or(header_cl)
    };

    // Determine wire framing.
    let use_chunked = if bodyless || exact_len.is_some() {
        false
    } else if req_version == Version::HTTP_11 {
        true
    } else {
        // HTTP/1.0 does not support chunked encoding: delimit by EOF.
        *keep_alive = false;
        false
    };

    // Fast path: collect complete response bodies (<= 32 KiB) so we can emit
    // headers + body in a single syscall — coalesced into `write_buf` for small
    // payloads (<= 2 KiB) or sent zero-copy via `poll_write_vectored` above that.
    const VECTORED_THRESHOLD: usize = 2048;
    enum Coalesced {
        Empty,
        One(Bytes),
        Multi { chunks: Vec<Bytes>, total: usize },
    }
    let mut coalesced: Option<Coalesced> = None;
    let mut final_exact_len = exact_len;
    if !bodyless
        && let Some(len) = exact_len
        && len <= COALESCE_RESP_BODY_CAP as u64
    {
        if len == 0 {
            coalesced = Some(Coalesced::Empty);
        } else {
            let mut single: Option<Bytes> = None;
            let mut multi: Option<Vec<Bytes>> = None;
            let mut total: usize = 0;
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|e| io::Error::other(e.to_string()))?;
                if let Ok(data) = frame.into_data() {
                    if data.is_empty() {
                        continue;
                    }
                    total = total.saturating_add(data.len());
                    if total > COALESCE_RESP_BODY_CAP {
                        *keep_alive = false;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "response body exceeded Content-Length",
                        ));
                    }
                    if let Some(chunks) = multi.as_mut() {
                        chunks.push(data);
                    } else if let Some(first) = single.take() {
                        multi = Some(vec![first, data]);
                    } else {
                        single = Some(data);
                    }
                }
            }
            if let Some(hcl) = header_cl
                && total as u64 != hcl
            {
                *keep_alive = false;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "response body size did not match Content-Length",
                ));
            }
            final_exact_len = Some(total as u64);
            coalesced = Some(match (multi, single) {
                (Some(chunks), _) => Coalesced::Multi { chunks, total },
                (None, Some(b)) => Coalesced::One(b),
                (None, None) => Coalesced::Empty,
            });
        }
    }

    write_buf.clear();
    write_status_line(write_buf, parts.status);

    // Emit response headers, stripping transfer-encoding (we control framing),
    // connection (we emit authoritative Connection header below), and forbidden
    // Content-Length on 1xx/204.
    let omit_cl_header = (100..200).contains(&code) || code == 204;
    let mut emitted_cl = false;
    for (name, val) in &parts.headers {
        let vb = val.as_bytes();
        if !is_valid_header_value(vb) {
            continue;
        }
        if *name == http::header::TRANSFER_ENCODING || *name == http::header::CONNECTION {
            continue;
        }
        if *name == http::header::CONTENT_LENGTH {
            if omit_cl_header || use_chunked {
                continue;
            }
            if !bodyless && final_exact_len.is_some() {
                // Emit authoritative single Content-Length below.
                continue;
            }
            if emitted_cl {
                continue;
            }
            emitted_cl = true;
        }
        let nb = name.as_str().as_bytes();
        write_buf.extend_from_slice(nb);
        write_buf.extend_from_slice(b": ");
        write_buf.extend_from_slice(vb);
        write_buf.extend_from_slice(b"\r\n");
    }

    if !bodyless {
        if let Some(len) = final_exact_len {
            write_buf.extend_from_slice(b"content-length: ");
            write_u64(write_buf, len);
            write_buf.extend_from_slice(b"\r\n");
        } else if use_chunked {
            write_buf.extend_from_slice(b"transfer-encoding: chunked\r\n");
        }
    } else if (code == 304 || is_head_req)
        && !emitted_cl
        && let Some(len) = body.size_hint().exact()
    {
        write_buf.extend_from_slice(b"content-length: ");
        write_u64(write_buf, len);
        write_buf.extend_from_slice(b"\r\n");
    }

    if !*keep_alive {
        write_buf.extend_from_slice(b"connection: close\r\n");
    } else if req_version == Version::HTTP_10 {
        write_buf.extend_from_slice(b"connection: keep-alive\r\n");
    }

    if !has_date {
        write_cached_date_header(write_buf);
    }
    write_buf.extend_from_slice(b"\r\n");

    // 1. Coalesced / vectored single-syscall path (Empty or <= 32 KiB complete body).
    if let Some(data) = coalesced {
        hooks.on_write_start();
        let res = async {
            match &data {
                Coalesced::Empty => {
                    io.write_all(write_buf).await?;
                }
                Coalesced::One(b) if b.len() > VECTORED_THRESHOLD && io.is_write_vectored() => {
                    write_all_slices(io, write_buf, std::slice::from_ref(b)).await?;
                }
                Coalesced::One(b) => {
                    write_buf.extend_from_slice(b);
                    io.write_all(write_buf).await?;
                }
                Coalesced::Multi { chunks, total }
                    if *total > VECTORED_THRESHOLD && io.is_write_vectored() =>
                {
                    write_all_slices(io, write_buf, chunks).await?;
                }
                Coalesced::Multi { chunks, .. } => {
                    for c in chunks {
                        write_buf.extend_from_slice(c);
                    }
                    io.write_all(write_buf).await?;
                }
            }
            io.flush().await
        }
        .await;
        hooks.on_write_end();
        return res;
    }

    // 2. Bodyless response (HEAD, 1xx, 204, 304).
    if bodyless {
        hooks.on_write_start();
        let res = async {
            io.write_all(write_buf).await?;
            io.flush().await
        }
        .await;
        hooks.on_write_end();
        return res;
    }

    // 3. Streaming response: write head first, then stream frames.
    hooks.on_write_start();
    let head_res = io.write_all(write_buf).await;
    hooks.on_write_end();
    head_res?;

    if use_chunked {
        let mut trailers: Option<HeaderMap> = None;
        while let Some(frame) = body.frame().await {
            let frame = match frame {
                Ok(f) => f,
                Err(e) => {
                    *keep_alive = false;
                    return Err(io::Error::other(e.to_string()));
                }
            };
            match frame.into_data() {
                Ok(data) => {
                    if data.is_empty() {
                        continue;
                    }
                    write_buf.clear();
                    write_hex_usize(write_buf, data.len());
                    write_buf.extend_from_slice(b"\r\n");
                    if data.len() > VECTORED_THRESHOLD && io.is_write_vectored() {
                        hooks.on_write_start();
                        let tail: [&[u8]; 2] = [data.as_ref(), b"\r\n"];
                        let r = write_all_slices(io, write_buf, &tail).await;
                        hooks.on_write_end();
                        r?;
                    } else if data.len() <= 32 * 1024 {
                        write_buf.extend_from_slice(&data);
                        write_buf.extend_from_slice(b"\r\n");
                        hooks.on_write_start();
                        let r = io.write_all(write_buf).await;
                        hooks.on_write_end();
                        r?;
                    } else {
                        hooks.on_write_start();
                        let r = async {
                            io.write_all(write_buf).await?;
                            io.write_all(&data).await?;
                            io.write_all(b"\r\n").await
                        }
                        .await;
                        hooks.on_write_end();
                        r?;
                    }
                }
                Err(frame) => {
                    if let Ok(tr) = frame.into_trailers() {
                        trailers = Some(tr);
                    }
                }
            }
        }
        write_buf.clear();
        write_buf.extend_from_slice(b"0\r\n");
        if let Some(tr) = trailers {
            for (name, val) in &tr {
                let nb = name.as_str().as_bytes();
                let vb = val.as_bytes();
                if is_forbidden_trailer(nb) || !is_valid_header_value(vb) {
                    continue;
                }
                write_buf.extend_from_slice(nb);
                write_buf.extend_from_slice(b": ");
                write_buf.extend_from_slice(vb);
                write_buf.extend_from_slice(b"\r\n");
            }
        }
        write_buf.extend_from_slice(b"\r\n");
        hooks.on_write_start();
        let r = async {
            io.write_all(write_buf).await?;
            io.flush().await
        }
        .await;
        hooks.on_write_end();
        r?;
    } else {
        // Fixed Content-Length or HTTP/1.0 UntilEof streaming.
        let mut written: u64 = 0;
        while let Some(frame) = body.frame().await {
            let frame = match frame {
                Ok(f) => f,
                Err(e) => {
                    *keep_alive = false;
                    return Err(io::Error::other(e.to_string()));
                }
            };
            if let Ok(data) = frame.into_data()
                && !data.is_empty()
            {
                if let Some(expected) = final_exact_len {
                    written = written.saturating_add(data.len() as u64);
                    if written > expected {
                        *keep_alive = false;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "streaming response exceeded Content-Length",
                        ));
                    }
                }
                hooks.on_write_start();
                let r = io.write_all(&data).await;
                hooks.on_write_end();
                r?;
            }
        }
        hooks.on_write_start();
        let r = io.flush().await;
        hooks.on_write_end();
        r?;
        if let Some(expected) = final_exact_len
            && written != expected
        {
            *keep_alive = false;
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "streaming response ended before Content-Length",
            ));
        }
    }

    Ok(())
}

#[inline]
fn trim_ows(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first() {
        if first == b' ' || first == b'\t' {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = b.last() {
        if last == b' ' || last == b'\t' {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

#[inline]
fn write_status_line(buf: &mut Vec<u8>, status: StatusCode) {
    let static_line: Option<&'static [u8]> = match status.as_u16() {
        200 => Some(b"HTTP/1.1 200 OK\r\n"),
        201 => Some(b"HTTP/1.1 201 Created\r\n"),
        204 => Some(b"HTTP/1.1 204 No Content\r\n"),
        206 => Some(b"HTTP/1.1 206 Partial Content\r\n"),
        301 => Some(b"HTTP/1.1 301 Moved Permanently\r\n"),
        302 => Some(b"HTTP/1.1 302 Found\r\n"),
        304 => Some(b"HTTP/1.1 304 Not Modified\r\n"),
        307 => Some(b"HTTP/1.1 307 Temporary Redirect\r\n"),
        308 => Some(b"HTTP/1.1 308 Permanent Redirect\r\n"),
        400 => Some(b"HTTP/1.1 400 Bad Request\r\n"),
        401 => Some(b"HTTP/1.1 401 Unauthorized\r\n"),
        403 => Some(b"HTTP/1.1 403 Forbidden\r\n"),
        404 => Some(b"HTTP/1.1 404 Not Found\r\n"),
        405 => Some(b"HTTP/1.1 405 Method Not Allowed\r\n"),
        408 => Some(b"HTTP/1.1 408 Request Timeout\r\n"),
        413 => Some(b"HTTP/1.1 413 Payload Too Large\r\n"),
        414 => Some(b"HTTP/1.1 414 URI Too Long\r\n"),
        415 => Some(b"HTTP/1.1 415 Unsupported Media Type\r\n"),
        417 => Some(b"HTTP/1.1 417 Expectation Failed\r\n"),
        429 => Some(b"HTTP/1.1 429 Too Many Requests\r\n"),
        431 => Some(b"HTTP/1.1 431 Request Header Fields Too Large\r\n"),
        500 => Some(b"HTTP/1.1 500 Internal Server Error\r\n"),
        502 => Some(b"HTTP/1.1 502 Bad Gateway\r\n"),
        503 => Some(b"HTTP/1.1 503 Service Unavailable\r\n"),
        504 => Some(b"HTTP/1.1 504 Gateway Timeout\r\n"),
        505 => Some(b"HTTP/1.1 505 HTTP Version Not Supported\r\n"),
        _ => None,
    };
    if let Some(line) = static_line {
        buf.extend_from_slice(line);
        return;
    }
    buf.extend_from_slice(b"HTTP/1.1 ");
    let code = status.as_u16();
    buf.push(b'0' + ((code / 100) % 10) as u8);
    buf.push(b'0' + ((code / 10) % 10) as u8);
    buf.push(b'0' + (code % 10) as u8);
    buf.push(b' ');
    if let Some(reason) = status.canonical_reason() {
        buf.extend_from_slice(reason.as_bytes());
    }
    buf.extend_from_slice(b"\r\n");
}

#[inline]
fn write_u64(buf: &mut Vec<u8>, mut n: u64) {
    if n == 0 {
        buf.push(b'0');
        return;
    }
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    while n > 0 {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    buf.extend_from_slice(&tmp[i..]);
}

#[inline]
fn write_hex_usize(buf: &mut Vec<u8>, mut n: usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if n == 0 {
        buf.push(b'0');
        return;
    }
    let mut tmp = [0u8; 16];
    let mut i = tmp.len();
    while n > 0 {
        i -= 1;
        tmp[i] = HEX[n & 0xf];
        n >>= 4;
    }
    buf.extend_from_slice(&tmp[i..]);
}

// ---------------------------------------------------------------------------
// Thread-local per-second cached IMF-fixdate header (`ngx_cached_http_time`)
// ---------------------------------------------------------------------------

struct CachedDate {
    secs: u64,
    /// `"date: Thu, 01 Jan 1970 00:00:00 GMT\r\n"` (always 37 bytes).
    line: [u8; 37],
}

thread_local! {
    static DATE_CACHE: RefCell<CachedDate> = const {
        RefCell::new(CachedDate {
            secs: u64::MAX,
            line: *b"date: Thu, 01 Jan 1970 00:00:00 GMT\r\n",
        })
    };
}

/// Append a cached RFC 9110 IMF-fixdate `date: ...\r\n` header (formatted at
/// most once per second per worker thread, zero allocations).
#[inline]
pub fn write_cached_date_header(out: &mut Vec<u8>) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    DATE_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if cache.secs != secs {
            cache.secs = secs;
            format_imf_fixdate(secs, &mut cache.line);
        }
        out.extend_from_slice(&cache.line);
    });
}

/// Return just the 29-byte RFC 9110 date value (e.g. `"Thu, 01 Jan 1970 00:00:00 GMT"`)
/// for HTTP/2 `date` headers as well.
#[inline]
pub fn cached_date_value() -> HeaderValue {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    DATE_CACHE.with(|cell| {
        let mut cache = cell.borrow_mut();
        if cache.secs != secs {
            cache.secs = secs;
            format_imf_fixdate(secs, &mut cache.line);
        }
        // Bytes 6..35 are `"Thu, 01 Jan 1970 00:00:00 GMT"` (pure ASCII).
        HeaderValue::from_bytes(&cache.line[6..35]).expect("valid ASCII date")
    })
}

/// Howard Hinnant's branchless `civil_from_days` algorithm: formats a Unix
/// timestamp as `"date: Wdy, DD Mon YYYY HH:MM:SS GMT\r\n"` into a 37-byte array.
fn format_imf_fixdate(secs: u64, dst: &mut [u8; 37]) {
    const DAYS: [&[u8; 3]; 7] = [b"Thu", b"Fri", b"Sat", b"Sun", b"Mon", b"Tue", b"Wed"];
    const MONTHS: [&[u8; 3]; 12] = [
        b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov",
        b"Dec",
    ];
    let days = (secs / 86_400) as i64;
    let sod = (secs % 86_400) as u32;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as usize;
    let year = (if month <= 2 { y + 1 } else { y }) as u32;
    let wday = ((days.rem_euclid(7)) as usize) % 7;

    dst[0..6].copy_from_slice(b"date: ");
    dst[6..9].copy_from_slice(DAYS[wday]);
    dst[9..11].copy_from_slice(b", ");
    dst[11] = b'0' + (day / 10) as u8;
    dst[12] = b'0' + (day % 10) as u8;
    dst[13] = b' ';
    dst[14..17].copy_from_slice(MONTHS[month - 1]);
    dst[17] = b' ';
    dst[18] = b'0' + ((year / 1000) % 10) as u8;
    dst[19] = b'0' + ((year / 100) % 10) as u8;
    dst[20] = b'0' + ((year / 10) % 10) as u8;
    dst[21] = b'0' + (year % 10) as u8;
    dst[22] = b' ';
    dst[23] = b'0' + (hour / 10) as u8;
    dst[24] = b'0' + (hour % 10) as u8;
    dst[25] = b':';
    dst[26] = b'0' + (min / 10) as u8;
    dst[27] = b'0' + (min % 10) as u8;
    dst[28] = b':';
    dst[29] = b'0' + (sec / 10) as u8;
    dst[30] = b'0' + (sec % 10) as u8;
    dst[31..37].copy_from_slice(b" GMT\r\n");
}

/// Helper to build a `HeaderName` safely for tests/internal callers.
#[allow(dead_code)]
fn _keep_header_name_import(_: HeaderName) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imf_fixdate_matches_known_epochs() {
        let mut line = [0u8; 37];
        format_imf_fixdate(0, &mut line);
        assert_eq!(&line, b"date: Thu, 01 Jan 1970 00:00:00 GMT\r\n");

        // 2024-02-29 23:59:59 UTC (leap day!) = 1709251199
        format_imf_fixdate(1_709_251_199, &mut line);
        assert_eq!(&line, b"date: Thu, 29 Feb 2024 23:59:59 GMT\r\n");

        // 2026-04-19 12:34:56 UTC = 1776602096
        format_imf_fixdate(1_776_602_096, &mut line);
        assert_eq!(&line, b"date: Sun, 19 Apr 2026 12:34:56 GMT\r\n");
    }
}
