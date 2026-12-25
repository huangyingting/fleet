//! gRPC through proxy sites (`grpc = true`): HTTP/2 to the upstream (h2c
//! for `http://`, TLS with ALPN for `https://`), request and response
//! bodies streamed both ways, trailers (where gRPC puts its status)
//! forwarded, refusals in gRPC's own form.
//!
//! The edge guard checks a gRPC request as any other: bans, policy rules,
//! authentication, the WAF on its headers. Its messages are binary
//! (protobuf): the WAF does not read them; each is limited to the site's
//! `max_body_bytes`.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use http_body_util::BodyExt;
use hyper::body::Frame;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

/// gRPC status codes the gateway answers with.
pub mod code {
    pub const INVALID_ARGUMENT: u32 = 3;
    pub const DEADLINE_EXCEEDED: u32 = 4;
    pub const NOT_FOUND: u32 = 5;
    pub const PERMISSION_DENIED: u32 = 7;
    pub const RESOURCE_EXHAUSTED: u32 = 8;
    pub const UNIMPLEMENTED: u32 = 12;
    pub const INTERNAL: u32 = 13;
    pub const UNAVAILABLE: u32 = 14;
    pub const UNAUTHENTICATED: u32 = 16;
}

/// A gRPC request (not gRPC-Web, which browsers speak over HTTP/1).
pub fn is_grpc(headers: &HeaderMap) -> bool {
    const PREFIX: &str = "application/grpc";
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| {
            let t = t.trim().as_bytes();
            t.len() >= PREFIX.len()
                && t[..PREFIX.len()].eq_ignore_ascii_case(PREFIX.as_bytes())
                && matches!(t.get(PREFIX.len()), None | Some(b'+') | Some(b';'))
        })
}

/// The gRPC status for an HTTP refusal.
pub fn status_for(http: StatusCode) -> u32 {
    match http.as_u16() {
        400 | 411 | 431 => code::INVALID_ARGUMENT,
        401 => code::UNAUTHENTICATED,
        403 | 421 => code::PERMISSION_DENIED,
        404 => code::UNIMPLEMENTED,
        408 | 504 => code::DEADLINE_EXCEEDED,
        413 | 429 => code::RESOURCE_EXHAUSTED,
        502 | 503 => code::UNAVAILABLE,
        _ => code::INTERNAL,
    }
}

/// A trailers-only gRPC answer: HTTP 200, the status in the headers.
pub fn error(code: u32, message: &str) -> Response {
    let mut response = Response::new(Body::empty());
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    headers.insert("grpc-status", HeaderValue::from(code));
    // grpc-message is percent-encoded text.
    let encoded: String = message
        .bytes()
        .map(|b| {
            if (0x20..0x7f).contains(&b) && b != b'%' {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    if let Ok(v) = HeaderValue::from_str(&encoded) {
        headers.insert("grpc-message", v);
    }
    response
}

/// A refusal turned into gRPC's form, its message kept.
pub fn refusal(status: StatusCode, message: &str) -> Response {
    error(status_for(status), message)
}

pub type GrpcClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Body>;

/// The HTTP/2 client for upstreams without `upstream_tls`: h2c for
/// `http://` (prior knowledge), TLS with ALPN for `https://` (the system's
/// roots).
pub fn shared_client() -> anyhow::Result<&'static GrpcClient> {
    static CLIENT: OnceLock<GrpcClient> = OnceLock::new();
    if let Some(c) = CLIENT.get() {
        return Ok(c);
    }
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())?;
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(verifier))
        .with_no_client_auth();
    Ok(CLIENT.get_or_init(|| client_with(tls)))
}

/// An HTTP/2 client with its own TLS (`upstream_tls`); ALPN is set here.
pub fn client_with(tls: rustls::ClientConfig) -> GrpcClient {
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(Duration::from_secs(5)));
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http2()
        .wrap_connector(http);
    Client::builder(TokioExecutor::new())
        .http2_only(true)
        .pool_idle_timeout(Duration::from_secs(90))
        .build(connector)
}

/// Send `req` to `url` (the upstream's base and the request's path) and
/// stream the answer back. `max_message`: the largest message accepted
/// from the client.
pub async fn forward(
    client: &GrpcClient,
    url: &str,
    req: Request,
    mut headers: HeaderMap,
    max_message: usize,
    first_byte: Duration,
) -> Result<Response, (u32, String)> {
    // gRPC needs this hop-by-hop header on every hop.
    headers.insert(header::TE, HeaderValue::from_static("trailers"));
    headers.remove(header::HOST);
    let (parts, body) = req.into_parts();
    let oversized = Arc::new(AtomicBool::new(false));
    let body = Body::new(MessageLimit {
        inner: body,
        max: max_message,
        pending: 0,
        header: [0; 5],
        header_len: 0,
        oversized: oversized.clone(),
    });
    let mut upstream = hyper::Request::builder()
        .method(parts.method)
        .uri(url)
        .version(axum::http::Version::HTTP_2)
        .body(body)
        .map_err(|e| (code::INTERNAL, e.to_string()))?;
    *upstream.headers_mut() = headers;
    let response = tokio::time::timeout(first_byte, client.request(upstream))
        .await
        .map_err(|_| {
            (
                code::DEADLINE_EXCEEDED,
                "the upstream did not answer in time".to_string(),
            )
        })?
        .map_err(|e| {
            // The client's message, not the upstream, ended it.
            if oversized.load(Ordering::Relaxed) {
                (
                    code::RESOURCE_EXHAUSTED,
                    format!("message over {max_message} bytes"),
                )
            } else {
                (code::UNAVAILABLE, format!("upstream unavailable: {e}"))
            }
        })?;
    let (parts, body) = response.into_parts();
    let mut out = Response::from_parts(parts, Body::new(body.map_err(axum::Error::new)));
    // The client's protocol, not the upstream's.
    *out.version_mut() = axum::http::Version::default();
    Ok(out)
}

/// A request body whose gRPC messages may not exceed `max` bytes (each
/// is prefixed by a flag byte and a 4-byte length).
struct MessageLimit {
    inner: Body,
    max: usize,
    /// Bytes of the current message still to come.
    pending: usize,
    /// The next message's prefix, as far as it has come.
    header: [u8; 5],
    header_len: usize,
    /// Set when a message was over the limit.
    oversized: Arc<AtomicBool>,
}

impl MessageLimit {
    fn check(&mut self, mut data: &[u8]) -> Result<(), axum::Error> {
        while !data.is_empty() {
            if self.pending > 0 {
                let n = self.pending.min(data.len());
                self.pending -= n;
                data = &data[n..];
                continue;
            }
            let n = (5 - self.header_len).min(data.len());
            self.header[self.header_len..self.header_len + n].copy_from_slice(&data[..n]);
            self.header_len += n;
            data = &data[n..];
            if self.header_len == 5 {
                let len = u32::from_be_bytes([
                    self.header[1],
                    self.header[2],
                    self.header[3],
                    self.header[4],
                ]) as usize;
                self.header_len = 0;
                if len > self.max {
                    self.oversized.store(true, Ordering::Relaxed);
                    return Err(axum::Error::new(std::io::Error::other(format!(
                        "gRPC message of {len} bytes (limit {})",
                        self.max
                    ))));
                }
                self.pending = len;
            }
        }
        Ok(())
    }
}

impl hyper::body::Body for MessageLimit {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref()
                    && let Err(e) = this.check(data)
                {
                    return Poll::Ready(Some(Err(e)));
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_grpc_and_maps_refusals() {
        let with = |t: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::CONTENT_TYPE, t.parse().unwrap());
            is_grpc(&h)
        };
        assert!(with("application/grpc"));
        assert!(with("application/grpc+proto"));
        assert!(with("Application/GRPC; charset=utf-8"));
        assert!(!with("application/grpc-web"));
        assert!(!with("application/json"));
        assert_eq!(status_for(StatusCode::FORBIDDEN), code::PERMISSION_DENIED);
        assert_eq!(
            status_for(StatusCode::TOO_MANY_REQUESTS),
            code::RESOURCE_EXHAUSTED
        );
        let answer = error(code::UNAVAILABLE, "down 100%");
        assert_eq!(answer.status(), 200);
        assert_eq!(answer.headers()["grpc-status"], "14");
        assert_eq!(answer.headers()["grpc-message"], "down 100%25");
    }

    #[test]
    fn limits_each_message() {
        let mut limit = MessageLimit {
            inner: Body::empty(),
            max: 4,
            pending: 0,
            header: [0; 5],
            header_len: 0,
            oversized: Arc::default(),
        };
        // Two messages of 4 bytes, the second split oddly.
        let ok = [0u8, 0, 0, 0, 4, 1, 2, 3, 4, 0, 0, 0];
        assert!(limit.check(&ok).is_ok());
        assert!(limit.check(&[0, 4, 9, 9]).is_ok());
        assert!(limit.check(&[9, 9]).is_ok());
        assert!(limit.check(&[0, 0, 0, 0, 5]).is_err(), "5 bytes is over");
    }

    #[tokio::test]
    async fn message_limit_streams_frames_and_rejects_oversized() {
        let oversized = Arc::new(AtomicBool::new(false));
        let ok_payload = Bytes::from_static(&[0, 0, 0, 0, 4, 1, 2, 3, 4]);
        let body = Body::new(MessageLimit {
            inner: Body::from(ok_payload.clone()),
            max: 4,
            pending: 0,
            header: [0; 5],
            header_len: 0,
            oversized: oversized.clone(),
        });
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected, ok_payload);
        assert!(!oversized.load(Ordering::Relaxed));

        let bad_payload = Bytes::from_static(&[0, 0, 0, 0, 5, 1, 2, 3, 4, 5]);
        let body = Body::new(MessageLimit {
            inner: Body::from(bad_payload),
            max: 4,
            pending: 0,
            header: [0; 5],
            header_len: 0,
            oversized: oversized.clone(),
        });
        assert!(body.collect().await.is_err());
        assert!(oversized.load(Ordering::Relaxed));
    }
}
