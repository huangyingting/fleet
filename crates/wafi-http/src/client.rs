//! An outbound HTTP/1.1 client for WaFi's own calls: ACME, threat feeds,
//! OAuth/OIDC, cloud metadata, log export, model and rule downloads, the
//! controller's actuator, LLM backends and plugin callouts. It replaces
//! `reqwest` with the API those callers used, on top of the inline,
//! per-thread pooled connections of [`crate::h1::client`].
//!
//! What it does as `reqwest` did: redirects (followed up to ten, or not),
//! forward proxies from `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY` unless told
//! otherwise, overall and connect timeouts, `https_only`, fixed addresses
//! for a host, a local address, JSON, query strings and forms. What it does
//! not: HTTP/2 to the origin, cookies, response decompression (none of the
//! callers asked for them).
//!
//! A redirect to another origin drops `Authorization`, `Cookie` and
//! `Proxy-Authorization`; one that changes the method to `GET` drops the
//! body and its headers.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode, Uri};
use http_body::Body as HttpBody;
use http_body_util::Full;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::time::Instant;

use crate::h1::client::{self as h1, ClientConfig, Origin, PoolPolicy, ProxyRoute, ResponseBody};

pub use crate::h1::client::{Resolve, Resolving};

/// Redirects followed by default, as `reqwest` follows them.
const DEFAULT_REDIRECTS: usize = 10;
/// Origins remembered for pooling; past this the cache starts again.
const MAX_ORIGINS: usize = 256;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Which redirects are followed.
#[derive(Clone, Copy, Debug)]
pub struct Redirect(usize);

impl Redirect {
    /// Follow none: a 3xx is the response.
    pub fn none() -> Self {
        Self(0)
    }

    /// Follow up to `max`, then fail.
    pub fn limited(max: usize) -> Self {
        Self(max)
    }
}

impl Default for Redirect {
    fn default() -> Self {
        Self(DEFAULT_REDIRECTS)
    }
}

/// Builds a [`Client`].
#[must_use]
pub struct ClientBuilder {
    timeout: Option<Duration>,
    connect_timeout: Duration,
    redirect: Redirect,
    env_proxy: bool,
    https_only: bool,
    user_agent: Option<HeaderValue>,
    resolve: Vec<(String, Vec<IpAddr>)>,
    local_address: Option<IpAddr>,
    resolver: Option<Arc<dyn Resolve>>,
    tls: Option<rustls::ClientConfig>,
    pool: PoolPolicy,
    error: Option<Error>,
}

impl Default for ClientBuilder {
    fn default() -> Self {
        Self {
            timeout: None,
            connect_timeout: Duration::from_secs(30),
            redirect: Redirect::default(),
            env_proxy: true,
            https_only: false,
            user_agent: None,
            resolve: Vec::new(),
            local_address: None,
            resolver: None,
            tls: None,
            pool: PoolPolicy::default(),
            error: None,
        }
    }
}

impl ClientBuilder {
    /// The whole of each request, its body read included.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// TCP and TLS connection set-up (through a proxy, the tunnel too).
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// How long an idle connection is kept for reuse.
    pub fn pool_idle_timeout(mut self, timeout: Duration) -> Self {
        self.pool.idle_timeout = timeout;
        self
    }

    /// Idle connections kept per origin (per thread).
    pub fn pool_max_idle_per_host(mut self, max: usize) -> Self {
        self.pool.max_idle_per_origin = max;
        self
    }

    /// Kept for `reqwest`'s callers: sockets always have `TCP_NODELAY`.
    pub fn tcp_nodelay(self, _nodelay: bool) -> Self {
        self
    }

    /// Ignore the proxy environment variables: connect directly.
    pub fn no_proxy(mut self) -> Self {
        self.env_proxy = false;
        self
    }

    pub fn redirect(mut self, redirect: Redirect) -> Self {
        self.redirect = redirect;
        self
    }

    /// Refuse `http://` URLs, redirects included.
    pub fn https_only(mut self, https_only: bool) -> Self {
        self.https_only = https_only;
        self
    }

    pub fn user_agent<V>(mut self, value: V) -> Self
    where
        V: TryInto<HeaderValue>,
        V::Error: Into<http::Error>,
    {
        match value.try_into() {
            Ok(v) => self.user_agent = Some(v),
            Err(e) => {
                let e: http::Error = e.into();
                self.error = Some(Error::builder(Box::new(e)));
            }
        }
        self
    }

    /// Connect to `host` at these addresses instead of resolving it; their
    /// ports are ignored, the URL's are used.
    pub fn resolve_to_addrs(mut self, host: &str, addrs: &[SocketAddr]) -> Self {
        self.resolve
            .push((host.to_string(), addrs.iter().map(SocketAddr::ip).collect()));
        self
    }

    /// Connect from this local address.
    pub fn local_address(mut self, address: impl Into<Option<IpAddr>>) -> Self {
        self.local_address = address.into();
        self
    }

    /// Resolve host names (not IP literals) with `resolver`.
    pub fn dns_resolver(mut self, resolver: Arc<dyn Resolve>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Use this TLS configuration (roots, client certificate) instead of
    /// the platform's verifier. Its ALPN is set to HTTP/1.1.
    pub fn use_preconfigured_tls(mut self, tls: rustls::ClientConfig) -> Self {
        self.tls = Some(tls);
        self
    }

    pub fn build(self) -> Result<Client, Error> {
        if let Some(e) = self.error {
            return Err(e);
        }
        let mut h1 = match self.tls {
            Some(tls) => ClientConfig::new(tls, self.connect_timeout),
            None => ClientConfig::default_platform(self.connect_timeout)
                .map_err(|e| Error::builder(e.into()))?,
        }
        .with_pool_policy(self.pool);
        for (host, addrs) in self.resolve {
            h1 = h1.with_resolve(&host, addrs);
        }
        if let Some(address) = self.local_address {
            h1 = h1.with_local_address(address);
        }
        if let Some(resolver) = self.resolver {
            h1 = h1.with_resolver(resolver);
        }
        let proxies = if self.env_proxy {
            Proxies::from_env()
        } else {
            Proxies::default()
        };
        Ok(Client {
            inner: Arc::new(Inner {
                h1,
                timeout: self.timeout,
                redirect: self.redirect,
                proxies,
                https_only: self.https_only,
                user_agent: self.user_agent,
                origins: Mutex::new(HashMap::new()),
            }),
        })
    }
}

/// An HTTP client: cheap to clone, connections pooled per thread.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

struct Inner {
    h1: ClientConfig,
    timeout: Option<Duration>,
    redirect: Redirect,
    proxies: Proxies,
    https_only: bool,
    user_agent: Option<HeaderValue>,
    /// One [`Origin`] per scheme and authority, so connections are reused.
    origins: Mutex<HashMap<(bool, String), Origin>>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    /// Defaults: the platform's roots, proxies from the environment, ten
    /// redirects, no overall timeout.
    ///
    /// # Panics
    /// If the platform's certificate verifier cannot be set up.
    pub fn new() -> Self {
        Self::builder()
            .build()
            .expect("the platform certificate verifier")
    }

    pub fn builder() -> ClientBuilder {
        ClientBuilder::default()
    }

    pub fn get(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::GET, url)
    }

    pub fn post(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::POST, url)
    }

    pub fn put(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::PUT, url)
    }

    pub fn patch(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::PATCH, url)
    }

    pub fn delete(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::DELETE, url)
    }

    pub fn head(&self, url: impl IntoUrl) -> RequestBuilder {
        self.request(Method::HEAD, url)
    }

    pub fn request(&self, method: Method, url: impl IntoUrl) -> RequestBuilder {
        let url = url.into_url();
        RequestBuilder {
            client: self.clone(),
            method,
            error: url
                .as_ref()
                .err()
                .map(|e| Error::builder(e.to_string().into())),
            url: url.ok(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            timeout: None,
        }
    }

    /// The pooled origin for `url`, through a proxy if one applies.
    fn origin(&self, url: &Uri) -> Result<Origin, Error> {
        let https = match url.scheme_str() {
            Some("https") => true,
            Some("http") if self.inner.https_only => {
                return Err(
                    Error::new(Kind::Builder, "an http:// URL with https_only").with_url(url)
                );
            }
            Some("http") => false,
            _ => return Err(Error::new(Kind::Builder, "URL scheme is not http(s)").with_url(url)),
        };
        let Some(authority) = url.authority() else {
            return Err(Error::new(Kind::Builder, "URL without a host").with_url(url));
        };
        let clean_authority = match authority.port_u16() {
            Some(p) => format!("{}:{p}", authority.host().to_ascii_lowercase()),
            None => authority.host().to_ascii_lowercase(),
        };
        let key = (https, clean_authority);
        let mut origins = self.inner.origins.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(origin) = origins.get(&key) {
            return Ok(origin.clone());
        }
        let scheme = if https { "https" } else { "http" };
        let mut origin = Origin::parse(&format!("{scheme}://{}", key.1))
            .ok_or_else(|| Error::new(Kind::Builder, "invalid URL").with_url(url))?;
        if let Some(proxy) = self.inner.proxies.route(https, &origin.host) {
            origin = origin.with_proxy(proxy);
        }
        if origins.len() >= MAX_ORIGINS {
            origins.clear();
        }
        origins.insert(key, origin.clone());
        Ok(origin)
    }

    async fn execute(
        &self,
        mut method: Method,
        mut url: Uri,
        mut headers: HeaderMap,
        mut body: Bytes,
    ) -> Result<Response, Error> {
        if let Some(agent) = &self.inner.user_agent {
            headers
                .entry(header::USER_AGENT)
                .or_insert_with(|| agent.clone());
        }
        headers
            .entry(header::ACCEPT)
            .or_insert_with(|| HeaderValue::from_static("*/*"));
        let mut redirects = 0;
        loop {
            let origin = self.origin(&url)?;
            let mut request = http::Request::new(Full::new(body.clone()));
            *request.method_mut() = method.clone();
            *request.uri_mut() = url.clone();
            *request.headers_mut() = headers.clone();
            let response = h1::send(&self.inner.h1, &origin, request)
                .await
                .map_err(|e| Error::from_h1(e).with_url(&url))?;
            let status = response.status();
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|l| l.to_str().ok())
                .map(str::to_string);
            let (Some(location), true) = (location, status.is_redirection()) else {
                let (parts, body) = response.into_parts();
                return Ok(Response {
                    status,
                    headers: parts.headers,
                    url,
                    body,
                });
            };
            if self.inner.redirect.0 == 0 || status == StatusCode::NOT_MODIFIED {
                let (parts, body) = response.into_parts();
                return Ok(Response {
                    status,
                    headers: parts.headers,
                    url,
                    body,
                });
            }
            redirects += 1;
            if redirects > self.inner.redirect.0 {
                return Err(Error::new(Kind::Redirect, "too many redirects").with_url(&url));
            }
            drop(response);
            let next = join(&url, &location).ok_or_else(|| {
                Error::new(Kind::Redirect, "invalid redirect location").with_url(&url)
            })?;
            if next.authority() != url.authority() || next.scheme() != url.scheme() {
                for name in [
                    header::AUTHORIZATION,
                    header::COOKIE,
                    header::PROXY_AUTHORIZATION,
                ] {
                    headers.remove(name);
                }
            }
            // 303, and 301/302 after a POST, become a GET without a body.
            if status == StatusCode::SEE_OTHER
                || (matches!(status, StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND)
                    && method == Method::POST)
            {
                if method != Method::HEAD {
                    method = Method::GET;
                }
                body = Bytes::new();
                for name in [
                    header::CONTENT_TYPE,
                    header::CONTENT_LENGTH,
                    header::CONTENT_ENCODING,
                    header::TRANSFER_ENCODING,
                ] {
                    headers.remove(name);
                }
            }
            url = next;
        }
    }
}

/// `location`, relative to `base` or absolute.
fn join(base: &Uri, location: &str) -> Option<Uri> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return location.parse().ok();
    }
    let scheme = base.scheme_str()?;
    if let Some(rest) = location.strip_prefix("//") {
        return format!("{scheme}://{rest}").parse().ok();
    }
    let authority = base.authority()?;
    if location.starts_with('/') {
        return format!("{scheme}://{authority}{location}").parse().ok();
    }
    if let Some(query) = location.strip_prefix('?') {
        return format!("{scheme}://{authority}{}?{query}", base.path())
            .parse()
            .ok();
    }
    let dir = &base.path()[..base.path().rfind('/').map_or(0, |i| i + 1)];
    let dir = if dir.is_empty() { "/" } else { dir };
    format!("{scheme}://{authority}{dir}{location}")
        .parse()
        .ok()
}

/// What a request can be sent to: a URL string, or a parsed [`Uri`].
pub trait IntoUrl {
    fn into_url(self) -> Result<Uri, http::uri::InvalidUri>;
}

impl IntoUrl for &str {
    fn into_url(self) -> Result<Uri, http::uri::InvalidUri> {
        self.parse()
    }
}

impl IntoUrl for String {
    fn into_url(self) -> Result<Uri, http::uri::InvalidUri> {
        self.parse()
    }
}

impl IntoUrl for &String {
    fn into_url(self) -> Result<Uri, http::uri::InvalidUri> {
        self.parse()
    }
}

impl IntoUrl for Uri {
    fn into_url(self) -> Result<Uri, http::uri::InvalidUri> {
        Ok(self)
    }
}

impl IntoUrl for &Uri {
    fn into_url(self) -> Result<Uri, http::uri::InvalidUri> {
        Ok(self.clone())
    }
}

/// A request being built; [`send`](Self::send) sends it.
#[must_use]
pub struct RequestBuilder {
    client: Client,
    method: Method,
    url: Option<Uri>,
    headers: HeaderMap,
    body: Bytes,
    timeout: Option<Duration>,
    error: Option<Error>,
}

impl RequestBuilder {
    fn fail(mut self, e: impl Into<BoxError>) -> Self {
        if self.error.is_none() {
            self.error = Some(Error::builder(e.into()));
        }
        self
    }

    pub fn header<K, V>(mut self, name: K, value: V) -> Self
    where
        K: TryInto<HeaderName>,
        K::Error: Into<http::Error>,
        V: TryInto<HeaderValue>,
        V::Error: Into<http::Error>,
    {
        match (name.try_into(), value.try_into()) {
            (Ok(name), Ok(value)) => {
                self.headers.insert(name, value);
                self
            }
            (Err(e), _) => self.fail(e.into()),
            (_, Err(e)) => self.fail(e.into()),
        }
    }

    /// Add these headers, replacing ones of the same name.
    pub fn headers(mut self, headers: HeaderMap) -> Self {
        let mut last = None;
        for (name, value) in headers {
            let name = match name {
                Some(name) => {
                    self.headers.remove(&name);
                    last = Some(name.clone());
                    name
                }
                None => match &last {
                    Some(name) => name.clone(),
                    None => continue,
                },
            };
            self.headers.append(name, value);
        }
        self
    }

    pub fn bearer_auth(self, token: impl fmt::Display) -> Self {
        let mut value = match HeaderValue::try_from(format!("Bearer {token}")) {
            Ok(v) => v,
            Err(e) => return self.fail(e),
        };
        value.set_sensitive(true);
        self.header(header::AUTHORIZATION, value)
    }

    pub fn basic_auth(self, user: impl fmt::Display, password: Option<impl fmt::Display>) -> Self {
        let credentials = match password {
            Some(password) => format!("{user}:{password}"),
            None => format!("{user}:"),
        };
        let encoded = wafi_common::codec::base64::encode(credentials);
        let mut value = match HeaderValue::try_from(format!("Basic {encoded}")) {
            Ok(v) => v,
            Err(e) => return self.fail(e),
        };
        value.set_sensitive(true);
        self.header(header::AUTHORIZATION, value)
    }

    /// Append these pairs to the URL's query.
    pub fn query<T: Serialize + ?Sized>(mut self, query: &T) -> Self {
        let Some(url) = &self.url else {
            return self;
        };
        let pairs = match wafi_common::form::to_string(query) {
            Ok(pairs) => pairs,
            Err(e) => return self.fail(e),
        };
        if pairs.is_empty() {
            return self;
        }
        let path_and_query = match url.query() {
            Some(q) if !q.is_empty() => format!("{}?{q}&{pairs}", url.path()),
            _ => format!("{}?{pairs}", url.path()),
        };
        let mut parts = url.clone().into_parts();
        match path_and_query.parse() {
            Ok(pq) => parts.path_and_query = Some(pq),
            Err(e) => return self.fail(e),
        }
        match Uri::from_parts(parts) {
            Ok(url) => self.url = Some(url),
            Err(e) => return self.fail(e),
        }
        self
    }

    pub fn json<T: Serialize + ?Sized>(mut self, json: &T) -> Self {
        match serde_json::to_vec(json) {
            Ok(body) => {
                self.body = body.into();
                self.headers
                    .entry(header::CONTENT_TYPE)
                    .or_insert_with(|| HeaderValue::from_static("application/json"));
                self
            }
            Err(e) => self.fail(e),
        }
    }

    pub fn form<T: Serialize + ?Sized>(mut self, form: &T) -> Self {
        match wafi_common::form::to_string(form) {
            Ok(body) => {
                self.body = body.into();
                self.headers.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/x-www-form-urlencoded"),
                );
                self
            }
            Err(e) => self.fail(e),
        }
    }

    pub fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
        self
    }

    /// The whole of this request, its body read included (instead of the
    /// client's).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub async fn send(self) -> Result<Response, Error> {
        if let Some(e) = self.error {
            return Err(e);
        }
        let Some(url) = self.url else {
            return Err(Error::new(Kind::Builder, "no URL"));
        };
        let timeout = self.timeout.or(self.client.inner.timeout);
        let send = self
            .client
            .execute(self.method, url.clone(), self.headers, self.body);
        let Some(timeout) = timeout else {
            return send.await;
        };
        let deadline = Instant::now() + timeout;
        let mut response = tokio::time::timeout_at(deadline, send)
            .await
            .map_err(|_| Error::new(Kind::Timeout, "operation timed out").with_url(&url))??;
        response.body.apply_stream_timeouts(None, Some(deadline));
        Ok(response)
    }
}

/// A response; its body is read with [`bytes`](Self::bytes),
/// [`chunk`](Self::chunk) or [`bytes_stream`](Self::bytes_stream).
pub struct Response {
    status: StatusCode,
    headers: HeaderMap,
    url: Uri,
    body: ResponseBody,
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("url", &self.url)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

impl Response {
    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The URL answered, after redirects.
    pub fn url(&self) -> &Uri {
        &self.url
    }

    pub fn content_length(&self) -> Option<u64> {
        self.body.size_hint().exact()
    }

    /// An error for a 4xx or 5xx status.
    pub fn error_for_status(self) -> Result<Self, Error> {
        match self.status_error() {
            Some(e) => Err(e),
            None => Ok(self),
        }
    }

    pub fn error_for_status_ref(&self) -> Result<&Self, Error> {
        match self.status_error() {
            Some(e) => Err(e),
            None => Ok(self),
        }
    }

    fn status_error(&self) -> Option<Error> {
        (self.status.is_client_error() || self.status.is_server_error()).then(|| {
            let mut e = Error::new(Kind::Status, format!("HTTP status {}", self.status))
                .with_url(&self.url);
            e.status = Some(self.status);
            e
        })
    }

    /// The next piece of the body, or `None` at its end.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, Error> {
        loop {
            let frame = std::future::poll_fn(|cx| Pin::new(&mut self.body).poll_frame(cx)).await;
            match frame {
                None => return Ok(None),
                Some(Err(e)) => return Err(Error::body(e).with_url(&self.url)),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        return Ok(Some(data));
                    }
                }
            }
        }
    }

    /// The whole body.
    pub async fn bytes(mut self) -> Result<Bytes, Error> {
        let body = std::mem::replace(&mut self.body, ResponseBody::Complete(None));
        let mut body = match body.take_complete() {
            Ok(bytes) => return Ok(bytes),
            Err(body) => body,
        };
        let mut out = BytesMut::new();
        loop {
            let frame = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
            match frame {
                None => return Ok(out.freeze()),
                Some(Err(e)) => return Err(Error::body(e).with_url(&self.url)),
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        out.extend_from_slice(&data);
                    }
                }
            }
        }
    }

    /// The body as text (invalid UTF-8 replaced).
    pub async fn text(self) -> Result<String, Error> {
        let bytes = self.bytes().await?;
        Ok(match String::from_utf8(bytes.into()) {
            Ok(text) => text,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        })
    }

    pub async fn json<T: DeserializeOwned>(self) -> Result<T, Error> {
        let url = self.url.clone();
        let bytes = self.bytes().await?;
        serde_json::from_slice(&bytes).map_err(|e| Error::new(Kind::Decode, e).with_url(&url))
    }

    /// The body as a stream of pieces.
    pub fn bytes_stream(self) -> BytesStream {
        BytesStream {
            body: self.body,
            url: self.url,
        }
    }
}

/// [`Response::bytes_stream`].
pub struct BytesStream {
    body: ResponseBody,
    url: Uri,
}

impl futures_core::Stream for BytesStream {
    type Item = Result<Bytes, Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            match Pin::new(&mut this.body).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Some(Err(Error::body(e).with_url(&this.url))));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        return Poll::Ready(Some(Ok(data)));
                    }
                }
            }
        }
    }
}

/// Forward proxies from the environment, as `reqwest` and curl read them.
#[derive(Default)]
struct Proxies {
    http: Option<Arc<ProxyRoute>>,
    https: Option<Arc<ProxyRoute>>,
    no_proxy: Vec<NoProxy>,
}

enum NoProxy {
    All,
    Domain(String),
    Ip(IpAddr),
    Net(IpAddr, u8),
}

impl Proxies {
    fn from_env() -> Self {
        let var = |names: &[&str]| {
            names
                .iter()
                .find_map(|n| std::env::var(n).ok().filter(|v| !v.trim().is_empty()))
        };
        let all = var(&["all_proxy", "ALL_PROXY"]);
        let http = var(&["http_proxy", "HTTP_PROXY"]).or_else(|| all.clone());
        let https = var(&["https_proxy", "HTTPS_PROXY"]).or(all);
        let no_proxy = var(&["no_proxy", "NO_PROXY"]).unwrap_or_default();
        Self {
            http: http.as_deref().and_then(proxy_route),
            https: https.as_deref().and_then(proxy_route),
            no_proxy: no_proxy
                .split(',')
                .map(str::trim)
                .filter(|e| !e.is_empty())
                .map(no_proxy_entry)
                .collect(),
        }
    }

    fn route(&self, https: bool, host: &str) -> Option<Arc<ProxyRoute>> {
        let proxy = if https { &self.https } else { &self.http };
        let proxy = proxy.as_ref()?;
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host)
            .to_ascii_lowercase();
        let ip = host.parse::<IpAddr>().ok();
        let bypass = self.no_proxy.iter().any(|entry| match entry {
            NoProxy::All => true,
            NoProxy::Domain(d) => host == *d || host.ends_with(&format!(".{d}")),
            NoProxy::Ip(a) => ip == Some(*a),
            NoProxy::Net(net, bits) => ip.is_some_and(|ip| in_net(ip, *net, *bits)),
        });
        (!bypass).then(|| proxy.clone())
    }
}

fn no_proxy_entry(entry: &str) -> NoProxy {
    if entry == "*" {
        return NoProxy::All;
    }
    if let Some((net, bits)) = entry.split_once('/')
        && let (Ok(net), Ok(bits)) = (net.parse::<IpAddr>(), bits.parse::<u8>())
    {
        return NoProxy::Net(net, bits);
    }
    let bare = entry
        .strip_prefix('[')
        .and_then(|e| e.strip_suffix(']'))
        .unwrap_or(entry);
    match bare.parse::<IpAddr>() {
        Ok(ip) => NoProxy::Ip(ip),
        Err(_) => NoProxy::Domain(
            entry
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .to_ascii_lowercase(),
        ),
    }
}

fn in_net(ip: IpAddr, net: IpAddr, bits: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(ip), IpAddr::V4(net)) if bits <= 32 => {
            let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            u32::from(ip) & mask == u32::from(net) & mask
        }
        (IpAddr::V6(ip), IpAddr::V6(net)) if bits <= 128 => {
            let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            u128::from(ip) & mask == u128::from(net) & mask
        }
        _ => false,
    }
}

/// An `http://[user:password@]host[:port]` proxy URL (`host:port` alone
/// too). Other schemes are not supported and ignored, with a warning.
fn proxy_route(url: &str) -> Option<Arc<ProxyRoute>> {
    let url = url.trim();
    let rest = match url.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
        Some((scheme, _)) => {
            tracing::warn!(scheme, "proxy scheme not supported; connecting directly");
            return None;
        }
        None => url,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (credentials, host_port) = match authority.rsplit_once('@') {
        Some((c, h)) => (Some(c), h),
        None => (None, authority),
    };
    let uri: Uri = format!("http://{host_port}").parse().ok()?;
    let host = uri.host()?.to_string();
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    let authorization = credentials.and_then(|c| {
        let decode = |s: &str| {
            String::from_utf8(wafi_common::codec::percent::decode(s.as_bytes()).into_owned()).ok()
        };
        let (user, password) = c.split_once(':').unwrap_or((c, ""));
        let encoded =
            wafi_common::codec::base64::encode(format!("{}:{}", decode(user)?, decode(password)?));
        let mut value = HeaderValue::try_from(format!("Basic {encoded}")).ok()?;
        value.set_sensitive(true);
        Some(value)
    });
    Some(Arc::new(ProxyRoute {
        host,
        port: uri.port_u16().unwrap_or(80),
        authorization,
    }))
}

/// Why a request failed.
pub struct Error {
    kind: Kind,
    url: Option<Uri>,
    status: Option<StatusCode>,
    source: BoxError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Builder,
    Connect,
    Request,
    Timeout,
    Redirect,
    Status,
    Body,
    Decode,
}

impl Error {
    fn new(kind: Kind, source: impl Into<BoxError>) -> Self {
        Self {
            kind,
            url: None,
            status: None,
            source: source.into(),
        }
    }

    fn builder(source: BoxError) -> Self {
        Self::new(Kind::Builder, source)
    }

    fn with_url(mut self, url: &Uri) -> Self {
        self.url = Some(url.clone());
        self
    }

    fn from_h1(e: h1::Error) -> Self {
        let timed_out = |e: &(dyn std::error::Error + 'static)| {
            e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::TimedOut)
        };
        match e {
            h1::Error::Connect(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                Self::new(Kind::Timeout, e)
            }
            h1::Error::Connect(e) => Self::new(Kind::Connect, e),
            h1::Error::Failed(e) if timed_out(e.as_ref()) => Self::new(Kind::Timeout, e),
            h1::Error::Failed(e) => Self::new(Kind::Request, e),
        }
    }

    fn body(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::TimedOut {
            Self::new(Kind::Timeout, e)
        } else {
            Self::new(Kind::Body, e)
        }
    }

    pub fn is_timeout(&self) -> bool {
        self.kind == Kind::Timeout
    }

    /// Nothing was sent: the connection could not be made.
    pub fn is_connect(&self) -> bool {
        self.kind == Kind::Connect
    }

    pub fn is_status(&self) -> bool {
        self.kind == Kind::Status
    }

    pub fn is_request(&self) -> bool {
        self.kind == Kind::Request
    }

    pub fn is_body(&self) -> bool {
        self.kind == Kind::Body
    }

    pub fn is_decode(&self) -> bool {
        self.kind == Kind::Decode
    }

    pub fn is_redirect(&self) -> bool {
        self.kind == Kind::Redirect
    }

    pub fn is_builder(&self) -> bool {
        self.kind == Kind::Builder
    }

    /// The status of an [`error_for_status`](Response::error_for_status)
    /// error.
    pub fn status(&self) -> Option<StatusCode> {
        self.status
    }

    pub fn url(&self) -> Option<&Uri> {
        self.url.as_ref()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            Kind::Builder => "invalid request",
            Kind::Connect => "error connecting",
            Kind::Request => "error sending request",
            Kind::Timeout => "request timed out",
            Kind::Redirect => "error following a redirect",
            Kind::Status => "error status",
            Kind::Body => "error reading the response body",
            Kind::Decode => "error decoding the response body",
        };
        f.write_str(what)?;
        if let Some(url) = &self.url {
            // Without userinfo or query, which may hold credentials.
            write!(
                f,
                " for {}://{}",
                url.scheme_str().unwrap_or("?"),
                url.host().unwrap_or(""),
            )?;
            if let Some(port) = url.port_u16() {
                write!(f, ":{port}")?;
            }
            f.write_str(url.path())?;
        }
        write!(f, ": {}", self.source)
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}
