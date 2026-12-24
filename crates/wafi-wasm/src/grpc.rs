//! gRPC for plugins (`proxy_grpc_call`, `proxy_grpc_stream`): HTTP/2 (h2c
//! for `http://` upstreams, TLS with ALPN for `https://`), messages framed as
//! the gRPC spec says, the status from the trailers. Messages are bytes: the
//! plugin encodes and decodes them (protobuf, usually).

use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use bytes::{Buf, BufMut, Bytes, BytesMut};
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

/// Largest message accepted from an upstream.
const MAX_MESSAGE: usize = 4 * 1024 * 1024;

pub struct Request {
    pub base: String,
    pub service: String,
    pub method: String,
    pub metadata: Pairs,
    pub timeout: Option<Duration>,
}

/// Make a call; `sends` carries the plugin's messages (a unary call has one
/// message and an `End`). Events go to `events`, always ending with
/// `Close`.
pub async fn call(
    request: Request,
    sends: mpsc::UnboundedReceiver<StreamSend>,
    events: impl Fn(GrpcEvent) + Send + 'static,
) {
    let deadline = request.timeout;
    let run = run(request, sends, &events);
    let outcome = match deadline {
        Some(limit) => match tokio::time::timeout(limit, run).await {
            Ok(outcome) => outcome,
            Err(_) => Err((code::DEADLINE_EXCEEDED, "deadline exceeded".into())),
        },
        None => run.await,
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
    mut sends: mpsc::UnboundedReceiver<StreamSend>,
    events: &(impl Fn(GrpcEvent) + Send),
) -> Result<Status, Status> {
    let unavailable = |e: anyhow::Error| (code::UNAVAILABLE, format!("{e:#}"));
    let mut sender = connect(&request.base).await.map_err(unavailable)?;
    let path = format!("/{}/{}", request.service, request.method);
    let base: http::Uri = request
        .base
        .parse()
        .map_err(|e| (code::INTERNAL, format!("upstream URL: {e}")))?;
    let uri = http::Uri::builder()
        .scheme(base.scheme_str().unwrap_or("http"))
        .authority(base.authority().map(|a| a.as_str()).unwrap_or("localhost"))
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
        ) {
            builder = builder.header(name, value);
        }
    }
    let req = builder
        .body(())
        .map_err(|e| (code::INTERNAL, e.to_string()))?;
    sender = sender.ready().await.map_err(|e| unavailable(anyhow!(e)))?;
    let (response, mut send) = sender
        .send_request(req, false)
        .map_err(|e| unavailable(anyhow!(e)))?;

    // The plugin's messages, as it sends them.
    let forward = async move {
        while let Some(item) = sends.recv().await {
            match item {
                StreamSend::Message(m) => {
                    if send.send_data(frame(&m), false).is_err() {
                        return;
                    }
                }
                StreamSend::End => {
                    let _ = send.send_data(Bytes::new(), true);
                    return;
                }
                StreamSend::Cancel => {
                    send.send_reset(h2::Reason::CANCEL);
                    return;
                }
            }
        }
        // The plugin went away: end the call.
        send.send_reset(h2::Reason::CANCEL);
    };
    let receive = async {
        let response = response.await.map_err(|e| unavailable(anyhow!(e)))?;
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
        while let Some(data) = body.data().await {
            let data = data.map_err(|e| unavailable(anyhow!(e)))?;
            let _ = body.flow_control().release_capacity(data.len());
            buffer.extend_from_slice(&data);
            while let Some(message) = unframe(&mut buffer)? {
                events(GrpcEvent::Message(message));
            }
        }
        let trailers = body
            .trailers()
            .await
            .map_err(|e| unavailable(anyhow!(e)))?
            .unwrap_or_default();
        events(GrpcEvent::TrailingMetadata(pairs(&trailers)));
        Ok(status_of(&trailers).unwrap_or((code::UNKNOWN, "no grpc-status".into())))
    };
    let (_, outcome) = tokio::join!(forward, receive);
    outcome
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

/// An HTTP/2 connection to `base` (`http://host:port` or `https://...`).
async fn connect(base: &str) -> anyhow::Result<h2::client::SendRequest<Bytes>> {
    let uri: http::Uri = base.parse().context("upstream URL")?;
    let host = uri.host().context("upstream host")?.to_string();
    let tls = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        other => bail!("upstream scheme {other:?}"),
    };
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    let tcp = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect((host.as_str(), port)),
    )
    .await
    .context("connecting timed out")??;
    tcp.set_nodelay(true)?;
    if tls {
        let connector = tokio_rustls::TlsConnector::from(tls_config()?);
        let name = rustls::pki_types::ServerName::try_from(host).context("upstream name")?;
        let stream = connector.connect(name, tcp).await.context("TLS")?;
        let (sender, connection) = h2::client::handshake(stream).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(sender)
    } else {
        let (sender, connection) = h2::client::handshake(tcp).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(sender)
    }
}

fn tls_config() -> anyhow::Result<std::sync::Arc<rustls::ClientConfig>> {
    static CONFIG: std::sync::OnceLock<std::sync::Arc<rustls::ClientConfig>> =
        std::sync::OnceLock::new();
    if let Some(config) = CONFIG.get() {
        return Ok(config.clone());
    }
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(CONFIG.get_or_init(|| std::sync::Arc::new(config)).clone())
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
