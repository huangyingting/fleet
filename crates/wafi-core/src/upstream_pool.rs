//! Upstream HTTP/1.1 connections, kept per thread and driven inline on the
//! request's task (`wafi_http::h1::client`).
//!
//! No `tokio::spawn`, no `mpsc` request channel, no `oneshot` response
//! channel, and no cross-thread pool mutex: each request checks out a
//! connection from this thread's idle deque, writes and parses inline, and
//! returns it immediately on completion (or closes it on early drop / error).

use wafi_http::Body;
use http::{Request, Response};

pub use wafi_http::h1::client::{
    ClientConfig as Connector, Error, Origin, PoolPolicy, ResponseBody, UpgradeOutcome,
    UpgradedStream, UpstreamStream, configure_tcp_socket, strip_hop_by_hop, upgrade,
};

/// Sends `req` (origin-form target) to `origin` on an idle connection of this
/// thread, or dials a new one. Returns `Response<ResponseBody>` so callers
/// can avoid boxing already-complete bodies.
pub async fn send_raw(
    connector: &Connector,
    origin: &Origin,
    req: Request<Body>,
) -> Result<Response<ResponseBody>, Error> {
    wafi_http::h1::client::send(connector, origin, req).await
}

/// Like [`send_raw`], but strips hop-by-hop response headers while building
/// the upstream response `HeaderMap`.
pub async fn send_raw_proxied(
    connector: &Connector,
    origin: &Origin,
    req: Request<Body>,
) -> Result<Response<ResponseBody>, Error> {
    wafi_http::h1::client::send_proxied(connector, origin, req).await
}

/// Sends `req` (origin-form target) to `origin`, converting the response into
/// an `wafi_http::Body`.
pub async fn send(
    connector: &Connector,
    origin: &Origin,
    req: Request<Body>,
) -> Result<Response<Body>, Error> {
    let resp = send_raw(connector, origin, req).await?;
    Ok(resp.map(into_axum_body))
}

#[inline]
pub fn into_axum_body(body: ResponseBody) -> Body {
    match body {
        ResponseBody::Complete(Some(bytes)) if !bytes.is_empty() => Body::from(bytes),
        ResponseBody::Complete(_) => Body::empty(),
        ResponseBody::Streaming(stream) => Body::new(*stream),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use http::header;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// An upstream answering "hello" (closing after each response with
    /// `close`); counts its connections.
    async fn upstream(close: bool) -> (Arc<Origin>, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            loop {
                let (mut tcp, _) = listener.accept().await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = tcp.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let resp = if close {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
                                .as_slice()
                        } else {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".as_slice()
                        };
                        if tcp.write_all(resp).await.is_err() || close {
                            break;
                        }
                    }
                });
            }
        });
        let origin = Origin::parse(&format!("http://{addr}")).unwrap();
        (Arc::new(origin), accepted)
    }

    /// An upstream that sends headers first and delays the body bytes so
    /// dropping the response unread leaves bytes still in flight on the wire.
    async fn slow_body_upstream() -> (Arc<Origin>, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            loop {
                let (mut tcp, _) = listener.accept().await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = tcp.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if tcp
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
                            .await
                            .is_err()
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        if tcp.write_all(b"hello").await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let origin = Origin::parse(&format!("http://{addr}")).unwrap();
        (Arc::new(origin), accepted)
    }

    fn connector() -> Connector {
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        crate::upstream_tls::connector(tls, Duration::from_secs(2))
    }

    fn get() -> Request<Body> {
        Request::builder()
            .uri("/x")
            .header(header::HOST, "a.test")
            .body(Body::empty())
            .unwrap()
    }

    async fn read(response: Response<Body>) -> bytes::Bytes {
        wafi_http::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn requests_reuse_the_thread_s_connection() {
        let (origin, accepted) = upstream(false).await;
        let connector = connector();
        for _ in 0..5 {
            let response = send(&connector, &origin, get()).await.unwrap();
            assert_eq!(&read(response).await[..], b"hello");
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn closed_connections_are_replaced() {
        let (origin, accepted) = upstream(true).await;
        let connector = connector();
        for _ in 0..3 {
            let response = send(&connector, &origin, get()).await.unwrap();
            assert_eq!(&read(response).await[..], b"hello");
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_body_dropped_unread_does_not_return_its_connection() {
        let (origin, accepted) = slow_body_upstream().await;
        let connector = connector();
        drop(send(&connector, &origin, get()).await.unwrap());
        let response = send(&connector, &origin, get()).await.unwrap();
        assert_eq!(&read(response).await[..], b"hello");
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn unreachable_upstreams_fail_to_connect() {
        let origin = Arc::new(Origin::parse("http://127.0.0.1:1").unwrap());
        let error = send(&connector(), &origin, get()).await.unwrap_err();
        assert!(error.is_connect(), "{error}");
    }

    #[test]
    fn origins_are_parsed_once() {
        let origin = Origin::parse("https://up.test:8443/api/").unwrap();
        assert!(origin.https);
        assert_eq!(origin.authority.as_str(), "up.test:8443");
        assert_eq!(origin.path, "/api");
        assert!(Origin::parse("unix:/run/x.sock").is_none());
        assert!(Origin::parse("http://a.test").unwrap().path.is_empty());
    }
}
