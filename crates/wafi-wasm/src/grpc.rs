//! gRPC for plugins (`proxy_grpc_call`, `proxy_grpc_stream`): HTTP/2 (h2c
//! for `http://` upstreams, TLS with ALPN for `https://`), messages framed as
//! the gRPC spec says, the status from the trailers. Messages are bytes: the
//! plugin encodes and decodes them (protobuf, usually).

use std::time::Duration;

use anyhow::anyhow;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http_body_util::BodyExt;
use tokio::sync::mpsc;

use crate::abi::Pairs;

/// What happens on a call, as the plugin hears of it.
#[derive(Debug)]
pub enum GrpcEvent {
    InitialMetadata(Pairs),
    Message(Vec<u8>),
    TrailingMetadata(Pairs),
    Close { code: u32, message: String },
}

/// What a plugin sends on an open stream.
#[derive(Debug)]
pub enum StreamSend {
    Message(Vec<u8>),
    /// No more messages from the plugin (half-close).
    End,
    /// Abandon the call.
    Cancel,
}

/// gRPC status codes the host itself reports.
pub mod code {

    pub const UNKNOWN: u32 = 2;
    pub const DEADLINE_EXCEEDED: u32 = 4;
    pub const RESOURCE_EXHAUSTED: u32 = 8;
    pub const INTERNAL: u32 = 13;
    pub const UNAVAILABLE: u32 = 14;
}

/// Largest message accepted from an upstream or sent by a plugin.
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;
/// Maximum framed messages buffered inside the forwarder while HTTP/2 flow
/// control is stalled.
const MAX_PENDING_SENDS: usize = 64;

pub struct Request {
    pub base: String,
    pub service: String,
    pub method: String,
    pub metadata: Pairs,
    pub timeout: Option<Duration>,
    pub max_lifetime: Duration,
}

/// Make a call; `sends` carries the plugin's messages (a unary call has one
/// message and an `End`), and `cancel` signals immediate cancellation even when
/// `sends` is full. Events go to `events`, always ending with `Close`.
pub async fn call(
    request: Request,
    sends: mpsc::Receiver<StreamSend>,
    cancel: tokio::sync::oneshot::Receiver<()>,
    events: impl Fn(GrpcEvent) + Send + 'static,
) {
    let deadline = request
        .timeout
        .map_or(request.max_lifetime, |t| t.min(request.max_lifetime));
    let run = run(request, sends, cancel, &events);
    let outcome = match tokio::time::timeout(deadline, run).await {
        Ok(outcome) => outcome,
        Err(_) => Err((code::DEADLINE_EXCEEDED, "deadline exceeded".into())),
    };
    let (code, message) = match outcome {
        Ok(status) => status,
        Err(status) => status,
    };
    events(GrpcEvent::Close { code, message });
}

type Status = (u32, String);

async fn run(
    request: Request,
    mut sends: mpsc::Receiver<StreamSend>,
    external_cancel: tokio::sync::oneshot::Receiver<()>,
    events: &(impl Fn(GrpcEvent) + Send),
) -> Result<Status, Status> {
    let unavailable = |e: anyhow::Error| (code::UNAVAILABLE, format!("{e:#}"));
    let client = h2_client().map_err(unavailable)?;
    let valid_service = !request.service.is_empty()
        && !request.service.contains("..")
        && request
            .service
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    let valid_method = !request.method.is_empty()
        && request
            .method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if !valid_service || !valid_method {
        return Err((code::INTERNAL, "invalid gRPC service or method name".into()));
    }
    let base_url = crate::validate_upstream_url(&request.base)
        .map_err(|e| (code::INTERNAL, format!("upstream URL: {e}")))?;
    let path = format!("/{}/{}", request.service, request.method);
    let origin = base_url.origin();
    let base: http::Uri = origin
        .parse()
        .map_err(|e| (code::INTERNAL, format!("upstream URL: {e}")))?;
    let authority = base
        .authority()
        .ok_or_else(|| (code::INTERNAL, "upstream URL missing authority".into()))?;
    let uri = http::Uri::builder()
        .scheme(base_url.scheme())
        .authority(authority.as_str())
        .path_and_query(path.as_str())
        .build()
        .map_err(|e| (code::INTERNAL, format!("method path: {e}")))?;
    let mut builder = http::Request::post(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(timeout) = request.timeout {
        builder = builder.header("grpc-timeout", format!("{}m", timeout.as_millis().max(1)));
    }
    for (k, v) in request.metadata.iter().filter(|(k, _)| !k.starts_with(':')) {
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(k.as_bytes()),
            http::HeaderValue::from_bytes(v),
        ) && !crate::is_forbidden_plugin_call_header(&name)
            && name != http::header::CONTENT_TYPE
        {
            builder = builder.header(name, value);
        }
    }
    let (data_tx, mut data_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    // Drive plugin sends independently of HTTP/2 body polling so `Cancel` is
    // observed immediately even when outbound flow control is stalled or after
    // `End` (half-close) while waiting on a slow upstream response.
    let forwarder = tokio::spawn(async move {
        let mut data_tx = Some(data_tx);
        let mut pending = std::collections::VecDeque::<Bytes>::new();
        let mut eof = false;
        let mut sends_closed = false;
        let mut cancel_tx = Some(cancel_tx);
        loop {
            if !pending.is_empty() {
                let Some(tx) = data_tx.as_ref() else { return };
                tokio::select! {
                    biased;
                    item = sends.recv(), if !sends_closed && pending.len() < MAX_PENDING_SENDS => match item {
                        Some(StreamSend::Message(m)) if !eof => pending.push_back(frame(&m)),
                        Some(StreamSend::Message(_)) | Some(StreamSend::End) => eof = true,
                        Some(StreamSend::Cancel) => {
                            let _ = tx.try_send(Err(std::io::Error::other("cancelled")));
                            if let Some(ctx) = cancel_tx.take() {
                                let _ = ctx.send(());
                            }
                            return;
                        }
                        None if !eof => {
                            let _ = tx.try_send(Err(std::io::Error::other("cancelled")));
                            if let Some(ctx) = cancel_tx.take() {
                                let _ = ctx.send(());
                            }
                            return;
                        }
                        None => sends_closed = true,
                    },
                    permit = tx.reserve() => {
                        let Ok(permit) = permit else { return };
                        if let Some(bytes) = pending.pop_front() {
                            permit.send(Ok(bytes));
                        }
                    }
                }
            } else if eof {
                // Clean half-close: drop `data_tx` so H2 emits END_STREAM, then
                // stay alive listening only for an explicit `StreamSend::Cancel`
                // (ignore `None`, since unary calls drop their sender right after `End`).
                drop(data_tx.take());
                if sends_closed {
                    return;
                }
                while let Some(item) = sends.recv().await {
                    if matches!(item, StreamSend::Cancel) {
                        if let Some(ctx) = cancel_tx.take() {
                            let _ = ctx.send(());
                        }
                        return;
                    }
                }
                return;
            } else {
                match sends.recv().await {
                    Some(StreamSend::Message(m)) => pending.push_back(frame(&m)),
                    Some(StreamSend::End) => eof = true,
                    Some(StreamSend::Cancel) | None => {
                        if let Some(tx) = data_tx.as_ref() {
                            let _ = tx.try_send(Err(std::io::Error::other("cancelled")));
                        }
                        if let Some(ctx) = cancel_tx.take() {
                            let _ = ctx.send(());
                        }
                        return;
                    }
                }
            }
        }
    });
    struct AbortOnDrop(tokio::task::AbortHandle);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _forwarder_guard = AbortOnDrop(forwarder.abort_handle());

    let body_stream = futures_util::stream::poll_fn(move |cx| data_rx.poll_recv(cx));
    let req = builder
        .body(wafi_http::Body::from_stream(body_stream))
        .map_err(|e| (code::INTERNAL, e.to_string()))?;

    let cancelled = async move {
        // Only an explicit `Ok(())` on either channel signals cancellation;
        // dropping the sender after a normal `StreamSend::End` waits for `receive`.
        let inner = async {
            if cancel_rx.await.is_ok() {
                return;
            }
            std::future::pending::<()>().await;
        };
        let outer = async {
            if external_cancel.await.is_ok() {
                return;
            }
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = inner => {}
            () = outer => {}
        }
    };

    let receive = async {
        let response = client
            .request(req)
            .await
            .map_err(|e| unavailable(anyhow!(e)))?;
        let (parts, mut body) = response.into_parts();
        if parts.status != http::StatusCode::OK {
            return Err((
                code::UNAVAILABLE,
                format!("HTTP status {} from the upstream", parts.status),
            ));
        }
        // Trailers-only: the status is in the headers.
        if let Some(status) = status_of(&parts.headers) {
            return Ok(status);
        }
        events(GrpcEvent::InitialMetadata(pairs(&parts.headers)));
        let mut buffer = BytesMut::new();
        let mut trailers = http::HeaderMap::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|e| unavailable(anyhow!(e)))?;
            match frame.into_data() {
                Ok(data) => {
                    buffer.extend_from_slice(&data);
                    while let Some(message) = unframe(&mut buffer)? {
                        events(GrpcEvent::Message(message));
                    }
                }
                Err(frame) => {
                    if let Ok(tr) = frame.into_trailers() {
                        trailers = tr;
                    }
                }
            }
        }
        events(GrpcEvent::TrailingMetadata(pairs(&trailers)));
        Ok(status_of(&trailers).unwrap_or((code::UNKNOWN, "no grpc-status".into())))
    };
    let timed_receive = async {
        match request.timeout {
            Some(limit) => match tokio::time::timeout(limit, receive).await {
                Ok(res) => res,
                Err(_) => Err((code::DEADLINE_EXCEEDED, "deadline exceeded".into())),
            },
            None => receive.await,
        }
    };
    tokio::select! {
        outcome = timed_receive => outcome,
        () = cancelled => Err((code::UNKNOWN, "cancelled".into())),
    }
}

fn frame(message: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(5 + message.len());
    out.put_u8(0);
    out.put_u32(message.len() as u32);
    out.extend_from_slice(message);
    out.freeze()
}

/// One complete message off the front of `buffer`, if there is one.
fn unframe(buffer: &mut BytesMut) -> Result<Option<Vec<u8>>, Status> {
    if buffer.len() < 5 {
        return Ok(None);
    }
    if buffer[0] != 0 {
        return Err((
            code::INTERNAL,
            "compressed messages are not supported".into(),
        ));
    }
    let len = u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
    if len > MAX_MESSAGE {
        return Err((code::RESOURCE_EXHAUSTED, format!("message of {len} bytes")));
    }
    if buffer.len() < 5 + len {
        return Ok(None);
    }
    buffer.advance(5);
    Ok(Some(buffer.split_to(len).to_vec()))
}

fn status_of(headers: &http::HeaderMap) -> Option<Status> {
    let code = headers.get("grpc-status")?.to_str().ok()?.parse().ok()?;
    let message = headers
        .get("grpc-message")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    Some((code, message))
}

fn pairs(headers: &http::HeaderMap) -> Pairs {
    headers
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.as_bytes().to_vec()))
        .collect()
}

/// Shared pooled HTTP/2 client for plugin gRPC calls (`http://` h2c and
/// `https://` TLS ALPN h2).
fn h2_client() -> anyhow::Result<wafi_http::h2::client::H2Client> {
    static CLIENT: std::sync::OnceLock<wafi_http::h2::client::H2Client> =
        std::sync::OnceLock::new();
    if let Some(client) = CLIENT.get() {
        return Ok(client.clone());
    }
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())?;
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(verifier))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let cfg = wafi_http::h2::client::H2ClientConfig {
        connect_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let client = wafi_http::h2::client::H2Client::with_dns_resolver(
        tls,
        cfg,
        std::sync::Arc::new(wafi_core::SafeBackendDnsResolver),
    );
    Ok(CLIENT.get_or_init(|| client).clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        let mut buffer = BytesMut::new();
        buffer.extend_from_slice(&frame(b"hello"));
        buffer.extend_from_slice(&frame(b""));
        buffer.extend_from_slice(&frame(b"wor")[..6]);
        assert_eq!(unframe(&mut buffer).unwrap().unwrap(), b"hello");
        assert_eq!(unframe(&mut buffer).unwrap().unwrap(), b"");
        assert_eq!(unframe(&mut buffer).unwrap(), None, "incomplete");
        let mut huge = BytesMut::from(&[0u8, 0xff, 0xff, 0xff, 0xff][..]);
        assert!(unframe(&mut huge).is_err());
        let mut compressed = BytesMut::from(&[1u8, 0, 0, 0, 0][..]);
        assert!(unframe(&mut compressed).is_err());
    }
}
