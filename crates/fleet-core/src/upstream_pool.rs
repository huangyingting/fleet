//! Upstream HTTP/1.1 connections, kept per thread.
//!
//! With a runtime per core (`edge.per_core_runtime`), a request, the
//! upstream connection it uses and that connection's task all stay on one
//! core. Connections are hyper's low-level client connections
//! (`hyper::client::conn::http1`); idle ones wait in a plain per-thread
//! list. A general client pool adds, for every request, a lock, a pool
//! checkout racing a connect, and a task waiting for the connection to be
//! idle again; here a connection goes back to the list when its response
//! body is dropped after its end.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::uri::{Authority, Scheme};
use axum::http::{Request, Response, Uri, header};
use hyper::body::{Body as _, Incoming};
use hyper::client::conn::http1::SendRequest;

/// Dials upstreams: TCP (no delay, connect timeout), TLS for `https`.
pub type Connector =
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>;

/// How long an idle connection is kept.
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Idle connections kept per upstream and thread.
const MAX_IDLE: usize = 1024;

/// An upstream's base URL, parsed once: where its connections go, and the
/// path it puts before each request's.
#[derive(Debug)]
pub struct Origin {
    https: bool,
    authority: Authority,
    /// `scheme://authority/`, what the connector dials.
    dial: Uri,
    /// The base URL's path without a trailing slash ("" for none).
    pub path: String,
}

impl Origin {
    pub fn parse(base: &str) -> Option<Self> {
        let uri: Uri = base.parse().ok()?;
        let https = match uri.scheme_str()? {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let authority = uri.authority()?.clone();
        let dial = Uri::builder()
            .scheme(if https { Scheme::HTTPS } else { Scheme::HTTP })
            .authority(authority.clone())
            .path_and_query("/")
            .build()
            .ok()?;
        Some(Self {
            https,
            authority,
            dial,
            path: uri.path().trim_end_matches('/').to_string(),
        })
    }

    fn same(&self, other: &Origin) -> bool {
        self.https == other.https && self.authority == other.authority
    }
}

/// Why a request got no response.
#[derive(Debug)]
pub enum Error {
    /// No connection (nothing was sent).
    Connect(Box<dyn std::error::Error + Send + Sync>),
    /// The connection failed with the request sent, or partly sent.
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

struct Idle {
    sender: SendRequest<Body>,
    since: Instant,
}

thread_local! {
    static IDLE: RefCell<Vec<(Arc<Origin>, VecDeque<Idle>)>> = const { RefCell::new(Vec::new()) };
}

/// The most recently used open connection to `origin`, if any.
fn checkout(origin: &Origin) -> Option<SendRequest<Body>> {
    IDLE.try_with(|lists| {
        let mut lists = lists.borrow_mut();
        let list = &mut lists.iter_mut().find(|(o, _)| o.same(origin))?.1;
        while let Some(idle) = list.pop_back() {
            if idle.since.elapsed() >= IDLE_TIMEOUT {
                // The rest are older still.
                list.clear();
                return None;
            }
            if !idle.sender.is_closed() {
                return Some(idle.sender);
            }
        }
        None
    })
    .ok()
    .flatten()
}

fn checkin(origin: &Arc<Origin>, sender: SendRequest<Body>) {
    if sender.is_closed() {
        return;
    }
    let _ = IDLE.try_with(|lists| {
        let mut lists = lists.borrow_mut();
        let i = match lists.iter().position(|(o, _)| o.same(origin)) {
            Some(i) => i,
            None => {
                lists.push((origin.clone(), VecDeque::new()));
                lists.len() - 1
            }
        };
        let list = &mut lists[i].1;
        let now = Instant::now();
        while list.front().is_some_and(|idle| {
            now.duration_since(idle.since) >= IDLE_TIMEOUT || idle.sender.is_closed()
        }) {
            list.pop_front();
        }
        if list.len() < MAX_IDLE {
            list.push_back(Idle { sender, since: now });
        }
    });
}

/// Sends `req` (origin-form target) to `origin` on an idle connection of
/// this thread, or a new one.
pub async fn send(
    connector: &Connector,
    origin: &Arc<Origin>,
    mut req: Request<Body>,
) -> Result<Response<Body>, Error> {
    if !req.headers().contains_key(header::HOST)
        && let Ok(host) = origin.authority.as_str().parse()
    {
        req.headers_mut().insert(header::HOST, host);
    }
    if let Some(mut sender) = checkout(origin) {
        // Idle but possibly still finishing the previous response.
        if sender.ready().await.is_ok() {
            match sender.try_send_request(req).await {
                Ok(response) => return Ok(pooled(response, sender, origin)),
                // Not sent (the upstream closed the connection meanwhile):
                // on a new connection.
                Err(mut e) => match e.take_message() {
                    Some(unsent) => req = unsent,
                    None => return Err(Error::Failed(e.into_error().into())),
                },
            }
        }
    }
    let io = tower::ServiceExt::oneshot(connector.clone(), origin.dial.clone())
        .await
        .map_err(Error::Connect)?;
    let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
        .handshake(io)
        .await
        .map_err(|e| Error::Connect(e.into()))?;
    tokio::spawn(async move {
        if let Err(e) = conn.with_upgrades().await {
            tracing::debug!(error = %e, "upstream connection ended");
        }
    });
    let response = sender
        .send_request(req)
        .await
        .map_err(|e| Error::Failed(e.into()))?;
    Ok(pooled(response, sender, origin))
}

fn pooled(
    response: Response<Incoming>,
    sender: SendRequest<Body>,
    origin: &Arc<Origin>,
) -> Response<Body> {
    response.map(|body| {
        Body::new(Pooled {
            body,
            back: Some((sender, origin.clone())),
            done: false,
        })
    })
}

/// A response body that returns its connection to the idle list once read
/// to the end (a body dropped early closes it).
struct Pooled {
    body: Incoming,
    back: Option<(SendRequest<Body>, Arc<Origin>)>,
    done: bool,
}

impl hyper::body::Body for Pooled {
    type Data = bytes::Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(cx);
        if let Poll::Ready(None) = frame {
            self.done = true;
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

impl Drop for Pooled {
    fn drop(&mut self) {
        if (self.done || self.body.is_end_stream())
            && let Some((sender, origin)) = self.back.take()
        {
            checkin(&origin, sender);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// An upstream answering "hello" (closing after each response with
    /// `close`); counts its connections.
    async fn upstream(close: bool) -> (Arc<Origin>, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |_req| async move {
                        let mut response = Response::new(http_body_util::Full::new(
                            bytes::Bytes::from_static(b"hello"),
                        ));
                        if close {
                            response
                                .headers_mut()
                                .insert(header::CONNECTION, "close".parse().unwrap());
                        }
                        Ok::<_, std::convert::Infallible>(response)
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(tcp), service)
                        .await;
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
        axum::body::to_bytes(response.into_body(), 1024)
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
        let (origin, accepted) = upstream(false).await;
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
        assert_eq!(origin.dial.to_string(), "https://up.test:8443/");
        assert_eq!(origin.path, "/api");
        assert!(Origin::parse("unix:/run/x.sock").is_none());
        assert!(Origin::parse("http://a.test").unwrap().path.is_empty());
    }
}
