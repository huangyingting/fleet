//! Lightweight, security-hardened HTTP router, extractors, middleware, and
//! server built directly on [`crate::h1::server`] and [`crate::body::Body`].
//!
//! Replaces `axum` / `axum::serve` across WaFi's control-plane and edge
//! listeners with zero `hyper` / `axum` dependencies and `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, StatusCode, Uri, header};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::body::{Body, to_bytes};
use crate::buf::ConnBuf;
use crate::h1::server::{NoopHooks, ServerConfig};
use crate::sse::{Event, Sse};

/// HTTP request with WaFi's zero-boxing [`Body`].
pub type Request<T = Body> = http::Request<T>;

/// HTTP response with WaFi's zero-boxing [`Body`].
pub type Response<T = Body> = http::Response<T>;

/// Heap-allocated `Send` future returned by type-erased route endpoints.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Type-erased request handler taking a stateless [`Request`].
pub type Endpoint = Arc<dyn Fn(Request) -> BoxFuture<'static, Response> + Send + Sync>;

type StateEndpoint<S> = Arc<dyn Fn(Request, S) -> BoxFuture<'static, Response> + Send + Sync>;

/// Maximum body size accepted by the [`Json`] extractor (2 MiB, matching axum).
pub const DEFAULT_JSON_LIMIT: usize = 2 * 1024 * 1024;

/// Maximum body size accepted by [`String`] / [`Bytes`] extractors (16 MiB).
pub const DEFAULT_BODY_LIMIT: usize = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Marker types for extractor coherence
// ---------------------------------------------------------------------------

#[doc(hidden)]
pub mod private {
    pub struct ViaParts;
    pub struct ViaRequest;
}

// ---------------------------------------------------------------------------
// Responses (`IntoResponse`)
// ---------------------------------------------------------------------------

/// Types that can be converted into an HTTP [`Response`].
pub trait IntoResponse {
    fn into_response(self) -> Response;
}

impl IntoResponse for Response {
    #[inline]
    fn into_response(self) -> Response {
        self
    }
}

impl IntoResponse for Body {
    #[inline]
    fn into_response(self) -> Response {
        http::Response::new(self)
    }
}

impl IntoResponse for () {
    #[inline]
    fn into_response(self) -> Response {
        http::Response::new(Body::empty())
    }
}

impl IntoResponse for Infallible {
    #[inline]
    fn into_response(self) -> Response {
        match self {}
    }
}

impl IntoResponse for StatusCode {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = http::Response::new(Body::empty());
        *resp.status_mut() = self;
        resp
    }
}

impl IntoResponse for &'static str {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = http::Response::new(Body::from(self));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        resp
    }
}

impl IntoResponse for String {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = http::Response::new(Body::from(self));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        resp
    }
}

impl IntoResponse for &'static [u8] {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = http::Response::new(Body::from(self));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        resp
    }
}

impl IntoResponse for Vec<u8> {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = http::Response::new(Body::from(self));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        resp
    }
}

impl IntoResponse for Bytes {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = http::Response::new(Body::from(self));
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        resp
    }
}

impl<T: IntoResponse, E: IntoResponse> IntoResponse for Result<T, E> {
    #[inline]
    fn into_response(self) -> Response {
        match self {
            Ok(ok) => ok.into_response(),
            Err(err) => err.into_response(),
        }
    }
}

impl<R: IntoResponse> IntoResponse for (StatusCode, R) {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = self.1.into_response();
        *resp.status_mut() = self.0;
        resp
    }
}

impl<R: IntoResponse> IntoResponse for (HeaderMap, R) {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = self.1.into_response();
        extend_headers(resp.headers_mut(), self.0);
        resp
    }
}

impl<R: IntoResponse> IntoResponse for (StatusCode, HeaderMap, R) {
    #[inline]
    fn into_response(self) -> Response {
        let mut resp = self.2.into_response();
        *resp.status_mut() = self.0;
        extend_headers(resp.headers_mut(), self.1);
        resp
    }
}

impl<K, V, const N: usize> IntoResponse for [(K, V); N]
where
    K: TryInto<HeaderName>,
    V: TryInto<HeaderValue>,
{
    fn into_response(self) -> Response {
        (self, ()).into_response()
    }
}

impl<K, V, R, const N: usize> IntoResponse for ([(K, V); N], R)
where
    K: TryInto<HeaderName>,
    V: TryInto<HeaderValue>,
    R: IntoResponse,
{
    fn into_response(self) -> Response {
        let mut resp = self.1.into_response();
        for (k, v) in self.0 {
            if let (Ok(name), Ok(val)) = (k.try_into(), v.try_into()) {
                resp.headers_mut().insert(name, val);
            }
        }
        resp
    }
}

impl<K, V, R, const N: usize> IntoResponse for (StatusCode, [(K, V); N], R)
where
    K: TryInto<HeaderName>,
    V: TryInto<HeaderValue>,
    R: IntoResponse,
{
    fn into_response(self) -> Response {
        let mut resp = self.2.into_response();
        *resp.status_mut() = self.0;
        for (k, v) in self.1 {
            if let (Ok(name), Ok(val)) = (k.try_into(), v.try_into()) {
                resp.headers_mut().insert(name, val);
            }
        }
        resp
    }
}

impl<S, E> IntoResponse for Sse<S>
where
    S: Stream<Item = Result<Event, E>> + Send + 'static,
    E: Into<Box<dyn std::error::Error + Send + Sync + 'static>> + 'static,
{
    #[inline]
    fn into_response(self) -> Response {
        self.into_http_response()
    }
}

fn extend_headers(dst: &mut HeaderMap, src: HeaderMap) {
    let mut current: Option<HeaderName> = None;
    for (name, value) in src {
        if let Some(n) = name {
            dst.insert(n.clone(), value);
            current = Some(n);
        } else if let Some(n) = &current {
            dst.append(n.clone(), value);
        }
    }
}

/// JSON request extractor and response serializer (`application/json`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Json<T>(pub T);

impl<T: Serialize> IntoResponse for Json<T> {
    fn into_response(self) -> Response {
        match serde_json::to_vec(&self.0) {
            Ok(bytes) => {
                let mut resp = http::Response::new(Body::from(bytes));
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                resp
            }
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("JSON serialization error: {err}"),
            )
                .into_response(),
        }
    }
}

// ---------------------------------------------------------------------------
// Extractors
// ---------------------------------------------------------------------------

/// Extract sub-state from an outer router state (compatible with `axum::extract::FromRef`).
pub trait FromRef<T> {
    fn from_ref(input: &T) -> Self;
}

impl<T: Clone> FromRef<T> for T {
    #[inline]
    fn from_ref(input: &T) -> Self {
        input.clone()
    }
}

/// Extract router state.
#[derive(Clone, Copy, Debug, Default)]
pub struct State<S>(pub S);

/// Peer socket address injected by [`serve`] or tests.
#[derive(Clone, Copy, Debug)]
pub struct ConnectInfo<T>(pub T);

/// Request extension extractor.
#[derive(Clone, Copy, Debug)]
pub struct Extension<T>(pub T);

/// Captured path parameter extractor (`Path<String>`, `Path<u32>`, `Path<u64>`, ...).
#[derive(Clone, Debug)]
pub struct Path<T>(pub T);

/// URL query string extractor deserialized via `serde_urlencoded`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Query<T>(pub T);

#[derive(Clone, Debug)]
struct PathParams(Vec<(String, String)>);

#[derive(Clone, Copy, Debug)]
struct InvalidPathParam;

/// Extract a value from request head parts without consuming the body.
pub trait FromRequestParts<S>: Sized {
    fn from_request_parts(parts: &mut http::request::Parts, state: &S) -> Result<Self, Response>;
}

/// Extract a value from the full [`Request`] (including the body).
pub trait FromRequest<S, M = private::ViaRequest>: Sized {
    fn from_request(req: Request, state: &S) -> BoxFuture<'_, Result<Self, Response>>;
}

impl<S: Sync, T: FromRequestParts<S> + Send + 'static> FromRequest<S, private::ViaParts> for T {
    fn from_request(req: Request, state: &S) -> BoxFuture<'_, Result<Self, Response>> {
        let (mut parts, _body) = req.into_parts();
        let res = T::from_request_parts(&mut parts, state);
        Box::pin(std::future::ready(res))
    }
}

impl<S, Inner> FromRequestParts<S> for State<Inner>
where
    Inner: FromRef<S>,
{
    #[inline]
    fn from_request_parts(_parts: &mut http::request::Parts, state: &S) -> Result<Self, Response> {
        Ok(State(Inner::from_ref(state)))
    }
}

impl<S, T> FromRequestParts<S> for ConnectInfo<T>
where
    T: Clone + Send + Sync + 'static,
{
    #[inline]
    fn from_request_parts(parts: &mut http::request::Parts, _state: &S) -> Result<Self, Response> {
        parts
            .extensions
            .get::<ConnectInfo<T>>()
            .cloned()
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "missing ConnectInfo").into_response())
    }
}

impl<S, T> FromRequestParts<S> for Extension<T>
where
    T: Clone + Send + Sync + 'static,
{
    #[inline]
    fn from_request_parts(parts: &mut http::request::Parts, _state: &S) -> Result<Self, Response> {
        parts
            .extensions
            .get::<T>()
            .cloned()
            .map(Extension)
            .ok_or_else(|| (StatusCode::INTERNAL_SERVER_ERROR, "missing Extension").into_response())
    }
}

impl<S> FromRequestParts<S> for HeaderMap {
    #[inline]
    fn from_request_parts(parts: &mut http::request::Parts, _state: &S) -> Result<Self, Response> {
        Ok(parts.headers.clone())
    }
}

impl<S> FromRequestParts<S> for Method {
    #[inline]
    fn from_request_parts(parts: &mut http::request::Parts, _state: &S) -> Result<Self, Response> {
        Ok(parts.method.clone())
    }
}

impl<S> FromRequestParts<S> for Uri {
    #[inline]
    fn from_request_parts(parts: &mut http::request::Parts, _state: &S) -> Result<Self, Response> {
        Ok(parts.uri.clone())
    }
}

impl<S, T> FromRequestParts<S> for Path<T>
where
    T: FromStr,
{
    fn from_request_parts(parts: &mut http::request::Parts, _state: &S) -> Result<Self, Response> {
        let Some(params) = parts.extensions.get::<PathParams>() else {
            return Err((StatusCode::BAD_REQUEST, "missing path parameter").into_response());
        };
        let Some((_, raw)) = params.0.first() else {
            return Err((StatusCode::BAD_REQUEST, "missing path parameter").into_response());
        };
        T::from_str(raw)
            .map(Path)
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid path parameter").into_response())
    }
}

impl<S, T> FromRequestParts<S> for Query<T>
where
    T: DeserializeOwned,
{
    fn from_request_parts(parts: &mut http::request::Parts, _state: &S) -> Result<Self, Response> {
        let query = parts.uri.query().unwrap_or("");
        serde_urlencoded::from_str(query)
            .map(Query)
            .map_err(|_| (StatusCode::BAD_REQUEST, "invalid query string").into_response())
    }
}

impl<S: Sync> FromRequest<S, private::ViaRequest> for Request {
    #[inline]
    fn from_request(req: Request, _state: &S) -> BoxFuture<'_, Result<Self, Response>> {
        Box::pin(std::future::ready(Ok(req)))
    }
}

impl<S: Sync> FromRequest<S, private::ViaRequest> for Bytes {
    fn from_request(req: Request, _state: &S) -> BoxFuture<'_, Result<Self, Response>> {
        Box::pin(async move {
            to_bytes(req.into_body(), DEFAULT_BODY_LIMIT)
                .await
                .map_err(|_| (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response())
        })
    }
}

impl<S: Sync> FromRequest<S, private::ViaRequest> for String {
    fn from_request(req: Request, _state: &S) -> BoxFuture<'_, Result<Self, Response>> {
        Box::pin(async move {
            let bytes = to_bytes(req.into_body(), DEFAULT_BODY_LIMIT)
                .await
                .map_err(|_| {
                    (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response()
                })?;
            String::from_utf8(bytes.to_vec())
                .map_err(|_| (StatusCode::BAD_REQUEST, "invalid UTF-8 body").into_response())
        })
    }
}

fn is_json_content_type(headers: &HeaderMap) -> Option<bool> {
    let ct = headers.get(header::CONTENT_TYPE)?;
    let ct_str = ct.to_str().ok()?;
    let mime = ct_str.split(';').next().unwrap_or("").trim();
    if mime.eq_ignore_ascii_case("application/json") {
        return Some(true);
    }
    if let Some((ty, sub)) = mime.split_once('/') {
        let valid_token = |s: &str| {
            !s.is_empty()
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
                })
        };
        if valid_token(ty)
            && valid_token(sub)
            && sub.len() > 5
            && sub[sub.len() - 5..].eq_ignore_ascii_case("+json")
        {
            return Some(true);
        }
    }
    Some(false)
}

fn parse_json_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<Json<T>, Response> {
    serde_json::from_slice(bytes).map(Json).map_err(|err| {
        let status = if err.is_syntax() || err.is_eof() {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        };
        (status, format!("invalid JSON: {err}")).into_response()
    })
}

impl<S: Sync, T> FromRequest<S, private::ViaRequest> for Json<T>
where
    T: DeserializeOwned + Send + 'static,
{
    fn from_request(req: Request, _state: &S) -> BoxFuture<'_, Result<Self, Response>> {
        Box::pin(async move {
            match is_json_content_type(req.headers()) {
                Some(true) => {}
                Some(false) => {
                    return Err((
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        "expected content-type: application/json",
                    )
                        .into_response());
                }
                None => {
                    return Err((
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        "missing content-type: application/json",
                    )
                        .into_response());
                }
            }
            let bytes = to_bytes(req.into_body(), DEFAULT_JSON_LIMIT)
                .await
                .map_err(|_| {
                    (StatusCode::PAYLOAD_TOO_LARGE, "JSON payload too large").into_response()
                })?;
            parse_json_bytes(&bytes)
        })
    }
}

impl<S: Sync, T> FromRequest<S, private::ViaRequest> for Option<Json<T>>
where
    T: DeserializeOwned + Send + 'static,
{
    fn from_request(req: Request, _state: &S) -> BoxFuture<'_, Result<Self, Response>> {
        Box::pin(async move {
            let ct = is_json_content_type(req.headers());
            if ct == Some(false) {
                return Err((
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "expected content-type: application/json",
                )
                    .into_response());
            }
            let bytes = to_bytes(req.into_body(), DEFAULT_JSON_LIMIT)
                .await
                .map_err(|_| {
                    (StatusCode::PAYLOAD_TOO_LARGE, "JSON payload too large").into_response()
                })?;
            if bytes.is_empty() {
                return Ok(None);
            }
            if ct.is_none() {
                return Err((
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "missing content-type: application/json",
                )
                    .into_response());
            }
            parse_json_bytes(&bytes).map(Some)
        })
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Async HTTP handler accepting extractors and returning any [`IntoResponse`].
pub trait Handler<T, S>: Clone + Send + Sync + 'static {
    fn call(self, req: Request, state: S) -> BoxFuture<'static, Response>;
}

impl<F, Fut, Res, S> Handler<((),), S> for F
where
    F: FnOnce() -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Res> + Send + 'static,
    Res: IntoResponse,
    S: Send + Sync + 'static,
{
    fn call(self, _req: Request, _state: S) -> BoxFuture<'static, Response> {
        Box::pin(async move { self().await.into_response() })
    }
}

macro_rules! impl_handler {
    ([$($ty:ident),*], $last:ident) => {
        #[allow(non_snake_case, unused_mut)]
        impl<F, Fut, Res, S, M, $($ty,)* $last> Handler<(M, $($ty,)* $last), S> for F
        where
            F: FnOnce($($ty,)* $last) -> Fut + Clone + Send + Sync + 'static,
            Fut: Future<Output = Res> + Send + 'static,
            Res: IntoResponse,
            S: Send + Sync + 'static,
            $($ty: FromRequestParts<S> + Send,)*
            $last: FromRequest<S, M> + Send,
        {
            fn call(self, req: Request, state: S) -> BoxFuture<'static, Response> {
                Box::pin(async move {
                    let (mut parts, body) = req.into_parts();
                    $(
                        let $ty = match $ty::from_request_parts(&mut parts, &state) {
                            Ok(v) => v,
                            Err(resp) => return resp,
                        };
                    )*
                    let req = http::Request::from_parts(parts, body);
                    let $last = match $last::from_request(req, &state).await {
                        Ok(v) => v,
                        Err(resp) => return resp,
                    };
                    self($($ty,)* $last).await.into_response()
                })
            }
        }
    };
}

impl_handler!([], T1);
impl_handler!([T1], T2);
impl_handler!([T1, T2], T3);
impl_handler!([T1, T2, T3], T4);
impl_handler!([T1, T2, T3, T4], T5);
impl_handler!([T1, T2, T3, T4, T5], T6);
impl_handler!([T1, T2, T3, T4, T5, T6], T7);
impl_handler!([T1, T2, T3, T4, T5, T6, T7], T8);

fn wrap_handler<H, T, S>(handler: H) -> StateEndpoint<S>
where
    H: Handler<T, S>,
    S: Clone + Send + Sync + 'static,
{
    Arc::new(move |req, state| handler.clone().call(req, state))
}

// ---------------------------------------------------------------------------
// Method routing
// ---------------------------------------------------------------------------

/// Dispatches requests for a single URL pattern by HTTP method.
pub struct MethodRouter<S = ()> {
    get: Option<StateEndpoint<S>>,
    head: Option<StateEndpoint<S>>,
    post: Option<StateEndpoint<S>>,
    put: Option<StateEndpoint<S>>,
    delete: Option<StateEndpoint<S>>,
    patch: Option<StateEndpoint<S>>,
    any: Option<StateEndpoint<S>>,
}

impl<S> Clone for MethodRouter<S> {
    fn clone(&self) -> Self {
        Self {
            get: self.get.clone(),
            head: self.head.clone(),
            post: self.post.clone(),
            put: self.put.clone(),
            delete: self.delete.clone(),
            patch: self.patch.clone(),
            any: self.any.clone(),
        }
    }
}

impl<S> Default for MethodRouter<S> {
    fn default() -> Self {
        Self {
            get: None,
            head: None,
            post: None,
            put: None,
            delete: None,
            patch: None,
            any: None,
        }
    }
}

impl<S: Clone + Send + Sync + 'static> MethodRouter<S> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
    {
        self.get = Some(wrap_handler(handler));
        self
    }

    pub fn head<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
    {
        self.head = Some(wrap_handler(handler));
        self
    }

    pub fn post<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
    {
        self.post = Some(wrap_handler(handler));
        self
    }

    pub fn put<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
    {
        self.put = Some(wrap_handler(handler));
        self
    }

    pub fn delete<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
    {
        self.delete = Some(wrap_handler(handler));
        self
    }

    pub fn patch<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
    {
        self.patch = Some(wrap_handler(handler));
        self
    }

    pub fn any<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
    {
        self.any = Some(wrap_handler(handler));
        self
    }

    fn into_endpoint(self) -> StateEndpoint<S> {
        let allow = self.allow_header();
        Arc::new(move |req: Request, state: S| {
            if req.extensions().get::<InvalidPathParam>().is_some() {
                return Box::pin(std::future::ready(
                    (StatusCode::BAD_REQUEST, "invalid path parameter").into_response(),
                ));
            }
            let method = req.method().clone();
            if method == Method::GET
                && let Some(h) = &self.get
            {
                return h(req, state);
            }
            if method == Method::HEAD {
                if let Some(h) = &self.head {
                    return h(req, state);
                }
                if let Some(h) = &self.get {
                    let fut = h(req, state);
                    return Box::pin(async move {
                        let resp = fut.await;
                        let (parts, _body) = resp.into_parts();
                        http::Response::from_parts(parts, Body::empty())
                    });
                }
            }
            if method == Method::POST
                && let Some(h) = &self.post
            {
                return h(req, state);
            }
            if method == Method::PUT
                && let Some(h) = &self.put
            {
                return h(req, state);
            }
            if method == Method::DELETE
                && let Some(h) = &self.delete
            {
                return h(req, state);
            }
            if method == Method::PATCH
                && let Some(h) = &self.patch
            {
                return h(req, state);
            }
            if let Some(h) = &self.any {
                return h(req, state);
            }
            let allow = allow.clone();
            Box::pin(async move {
                let mut resp = StatusCode::METHOD_NOT_ALLOWED.into_response();
                if let Some(v) = allow {
                    resp.headers_mut().insert(header::ALLOW, v);
                }
                resp
            })
        })
    }

    fn allow_header(&self) -> Option<HeaderValue> {
        let mut methods: Vec<&'static str> = Vec::new();
        if self.get.is_some() {
            methods.push("GET");
            if self.head.is_none() {
                methods.push("HEAD");
            }
        }
        if self.head.is_some() {
            methods.push("HEAD");
        }
        if self.post.is_some() {
            methods.push("POST");
        }
        if self.put.is_some() {
            methods.push("PUT");
        }
        if self.delete.is_some() {
            methods.push("DELETE");
        }
        if self.patch.is_some() {
            methods.push("PATCH");
        }
        if methods.is_empty() {
            None
        } else {
            HeaderValue::from_str(&methods.join(", ")).ok()
        }
    }
}

pub fn get<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().get(handler)
}

pub fn head<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().head(handler)
}

pub fn post<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().post(handler)
}

pub fn put<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().put(handler)
}

pub fn delete<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().delete(handler)
}

pub fn patch<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().patch(handler)
}

pub fn any<H, T, S>(handler: H) -> MethodRouter<S>
where
    H: Handler<T, S>,
    S: Clone + Send + Sync + 'static,
{
    MethodRouter::new().any(handler)
}

// ---------------------------------------------------------------------------
// Middleware & Layers
// ---------------------------------------------------------------------------

/// The next stage in a middleware pipeline.
#[derive(Clone)]
pub struct Next {
    inner: Endpoint,
}

impl Next {
    #[inline]
    pub fn run(self, req: Request) -> BoxFuture<'static, Response> {
        (self.inner)(req)
    }
}

/// Composable middleware layer wrapping an [`Endpoint`].
pub trait Layer: Clone + Send + Sync + 'static {
    fn wrap(&self, next: Endpoint) -> Endpoint;
}

pub mod middleware {
    use super::*;

    /// Handler trait for middleware functions passed to [`from_fn`] / [`from_fn_with_state`].
    pub trait MiddlewareFn<T, S>: Clone + Send + Sync + 'static {
        fn call(self, req: Request, next: Next, state: S) -> BoxFuture<'static, Response>;
    }

    impl<F, Fut, Res, S> MiddlewareFn<(), S> for F
    where
        F: FnOnce(Request, Next) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Res> + Send + 'static,
        Res: IntoResponse,
        S: Send + Sync + 'static,
    {
        fn call(self, req: Request, next: Next, _state: S) -> BoxFuture<'static, Response> {
            Box::pin(async move { self(req, next).await.into_response() })
        }
    }

    macro_rules! impl_middleware_fn {
        ($($ty:ident),+) => {
            #[allow(non_snake_case)]
            impl<F, Fut, Res, S, $($ty),+> MiddlewareFn<($($ty,)+), S> for F
            where
                F: FnOnce($($ty,)+ Request, Next) -> Fut + Clone + Send + Sync + 'static,
                Fut: Future<Output = Res> + Send + 'static,
                Res: IntoResponse,
                S: Send + Sync + 'static,
                $($ty: FromRequestParts<S> + Send,)+
            {
                fn call(self, req: Request, next: Next, state: S) -> BoxFuture<'static, Response> {
                    Box::pin(async move {
                        let (mut parts, body) = req.into_parts();
                        $(
                            let $ty = match $ty::from_request_parts(&mut parts, &state) {
                                Ok(v) => v,
                                Err(resp) => return resp,
                            };
                        )+
                        let req = http::Request::from_parts(parts, body);
                        self($($ty,)+ req, next).await.into_response()
                    })
                }
            }
        };
    }

    impl_middleware_fn!(T1);
    impl_middleware_fn!(T1, T2);
    impl_middleware_fn!(T1, T2, T3);
    impl_middleware_fn!(T1, T2, T3, T4);

    pub struct FromFnLayer<F, T, S> {
        f: F,
        state: S,
        _marker: std::marker::PhantomData<fn() -> T>,
    }

    impl<F: Clone, T, S: Clone> Clone for FromFnLayer<F, T, S> {
        fn clone(&self) -> Self {
            Self {
                f: self.f.clone(),
                state: self.state.clone(),
                _marker: std::marker::PhantomData,
            }
        }
    }

    impl<F, T, S> Layer for FromFnLayer<F, T, S>
    where
        F: MiddlewareFn<T, S>,
        T: 'static,
        S: Clone + Send + Sync + 'static,
    {
        fn wrap(&self, next: Endpoint) -> Endpoint {
            let f = self.f.clone();
            let state = self.state.clone();
            Arc::new(move |req| f.clone().call(req, Next { inner: next.clone() }, state.clone()))
        }
    }

    /// Create a stateless middleware layer from an async function.
    pub fn from_fn<F, T>(f: F) -> FromFnLayer<F, T, ()>
    where
        F: MiddlewareFn<T, ()>,
    {
        FromFnLayer {
            f,
            state: (),
            _marker: std::marker::PhantomData,
        }
    }

    /// Create a stateful middleware layer from an async function.
    pub fn from_fn_with_state<F, T, S>(state: S, f: F) -> FromFnLayer<F, T, S>
    where
        F: MiddlewareFn<T, S>,
        S: Clone + Send + Sync + 'static,
    {
        FromFnLayer {
            f,
            state,
            _marker: std::marker::PhantomData,
        }
    }

    pub struct MapResponseLayer<F> {
        f: F,
    }

    impl<F: Clone> Clone for MapResponseLayer<F> {
        fn clone(&self) -> Self {
            Self { f: self.f.clone() }
        }
    }

    impl<F, Fut, Res> Layer for MapResponseLayer<F>
    where
        F: Fn(Response) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Res> + Send + 'static,
        Res: IntoResponse,
    {
        fn wrap(&self, next: Endpoint) -> Endpoint {
            let f = self.f.clone();
            Arc::new(move |req| {
                let next = next.clone();
                let f = f.clone();
                Box::pin(async move {
                    let resp = next(req).await;
                    f(resp).await.into_response()
                })
            })
        }
    }

    /// Transform every response emitted by wrapped routes.
    pub fn map_response<F, Fut, Res>(f: F) -> MapResponseLayer<F>
    where
        F: Fn(Response) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Res> + Send + 'static,
        Res: IntoResponse,
    {
        MapResponseLayer { f }
    }
}

// ---------------------------------------------------------------------------
// Path matching
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Segment {
    Literal(String),
    Param(String),
}

#[derive(Clone, Debug)]
struct RoutePattern {
    raw: String,
    static_path: Option<String>,
    segments: Vec<Segment>,
    trailing_slash: bool,
}

enum MatchResult {
    NoMatch,
    Matched(Vec<(String, String)>),
    InvalidParam,
}

impl RoutePattern {
    fn parse(pattern: &str) -> Self {
        assert!(
            pattern.starts_with('/'),
            "route pattern must start with '/': {pattern:?}"
        );
        let trailing_slash = pattern.len() > 1 && pattern.ends_with('/');
        let trimmed = pattern.trim_matches('/');
        let mut segments = Vec::new();
        let mut has_param = false;
        if !trimmed.is_empty() {
            for part in trimmed.split('/') {
                if let Some(name) = part.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                    assert!(
                        !name.is_empty(),
                        "empty path parameter in pattern: {pattern:?}"
                    );
                    has_param = true;
                    segments.push(Segment::Param(name.to_string()));
                } else {
                    segments.push(Segment::Literal(part.to_string()));
                }
            }
        }
        Self {
            raw: pattern.to_string(),
            static_path: (!has_param).then(|| pattern.to_string()),
            segments,
            trailing_slash,
        }
    }

    /// Match a raw URL path strictly segment-by-segment without collapsing
    /// `..` or `//`. Checks segment count and all literal segments first so
    /// non-matching routes never reject a path intended for another route.
    fn match_path(&self, path: &str) -> MatchResult {
        if !path.starts_with('/') {
            return MatchResult::NoMatch;
        }
        let path_trailing = path.len() > 1 && path.ends_with('/');
        if path_trailing != self.trailing_slash {
            return MatchResult::NoMatch;
        }
        if self.segments.is_empty() {
            return if path == "/" {
                MatchResult::Matched(Vec::new())
            } else {
                MatchResult::NoMatch
            };
        }
        // Reject empty internal segments (`//`).
        let inner = &path[1..path.len() - usize::from(path_trailing)];
        let actual_segs: Vec<&str> = inner.split('/').collect();
        if actual_segs.len() != self.segments.len() {
            return MatchResult::NoMatch;
        }
        for (seg, actual) in self.segments.iter().zip(actual_segs.iter()) {
            if actual.is_empty() {
                return MatchResult::NoMatch;
            }
            if let Segment::Literal(lit) = seg
                && actual != lit
            {
                return MatchResult::NoMatch;
            }
        }
        let mut params = Vec::new();
        for (seg, actual) in self.segments.iter().zip(actual_segs.iter()) {
            if let Segment::Param(name) = seg {
                // Reject dot-segments, NUL, path separators, and malformed
                // percent-encoding so traversal payloads never bind as IDs.
                let Ok(decoded) = percent_decode_segment(actual) else {
                    return MatchResult::InvalidParam;
                };
                if decoded.is_empty() || decoded == "." || decoded == ".." {
                    return MatchResult::InvalidParam;
                }
                params.push((name.clone(), decoded));
            }
        }
        MatchResult::Matched(params)
    }
}

/// Strict percent-decoding for a single URL path parameter segment.
/// Rejects truncated/non-hex `%` escapes, NUL (`%00`), path separators
/// (`%2f`/`%5c`), and invalid UTF-8.
fn percent_decode_segment(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    if !bytes.contains(&b'%') {
        if bytes.iter().any(|&b| b == 0 || b == b'/' || b == b'\\') {
            return Err(());
        }
        return Ok(input.to_string());
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or(())?;
            let lo = hex_nibble(bytes[i + 2]).ok_or(())?;
            let b = (hi << 4) | lo;
            if b == 0 || b == b'/' || b == b'\\' {
                return Err(());
            }
            out.push(b);
            i += 3;
        } else {
            let b = bytes[i];
            if b == 0 || b == b'/' || b == b'\\' {
                return Err(());
            }
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

struct RouteEntry<S> {
    pattern: RoutePattern,
    endpoint: StateEndpoint<S>,
}

impl<S> Clone for RouteEntry<S> {
    fn clone(&self) -> Self {
        Self {
            pattern: self.pattern.clone(),
            endpoint: self.endpoint.clone(),
        }
    }
}

/// Composable HTTP router with exact & `{param}` matching, per-route middleware
/// scoping, and O(1) static route dispatch.
pub struct Router<S = ()> {
    static_routes: HashMap<String, StateEndpoint<S>>,
    dynamic_routes: Vec<RouteEntry<S>>,
    fallback: Option<StateEndpoint<S>>,
}

impl<S> Clone for Router<S> {
    fn clone(&self) -> Self {
        Self {
            static_routes: self.static_routes.clone(),
            dynamic_routes: self.dynamic_routes.clone(),
            fallback: self.fallback.clone(),
        }
    }
}

impl<S> Default for Router<S> {
    fn default() -> Self {
        Self {
            static_routes: HashMap::new(),
            dynamic_routes: Vec::new(),
            fallback: None,
        }
    }
}

impl<S: Clone + Send + Sync + 'static> Router<S> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a route pattern (literal or containing `{param}` segments).
    pub fn route(mut self, path: &str, method_router: MethodRouter<S>) -> Self {
        let pattern = RoutePattern::parse(path);
        let endpoint = method_router.into_endpoint();
        if let Some(static_path) = pattern.static_path {
            self.static_routes.insert(static_path, endpoint);
        } else {
            self.dynamic_routes.retain(|r| r.pattern.raw != pattern.raw);
            self.dynamic_routes.push(RouteEntry { pattern, endpoint });
        }
        self
    }

    /// Register a fallback handler invoked when no route matches.
    pub fn fallback<H, T>(mut self, handler: H) -> Self
    where
        H: Handler<T, S>,
    {
        self.fallback = Some(wrap_handler(handler));
        self
    }

    /// Supply state `S`, producing a stateless router (or one awaiting outer state `S2`).
    pub fn with_state<S2>(self, state: S) -> Router<S2>
    where
        S2: Clone + Send + Sync + 'static,
    {
        let bind = |ep: StateEndpoint<S>, state: S| -> StateEndpoint<S2> {
            Arc::new(move |req, _outer: S2| ep(req, state.clone()))
        };
        let static_routes = self
            .static_routes
            .into_iter()
            .map(|(k, ep)| (k, bind(ep, state.clone())))
            .collect();
        let dynamic_routes = self
            .dynamic_routes
            .into_iter()
            .map(|entry| RouteEntry {
                pattern: entry.pattern,
                endpoint: bind(entry.endpoint, state.clone()),
            })
            .collect();
        let fallback = self.fallback.map(|fb| bind(fb, state));
        Router {
            static_routes,
            dynamic_routes,
            fallback,
        }
    }

    /// Merge another router's routes into `self`.
    pub fn merge(mut self, other: Router<S>) -> Self {
        for (k, ep) in other.static_routes {
            self.static_routes.insert(k, ep);
        }
        for entry in other.dynamic_routes {
            self.dynamic_routes
                .retain(|r| r.pattern.raw != entry.pattern.raw);
            self.dynamic_routes.push(entry);
        }
        if self.fallback.is_none() {
            self.fallback = other.fallback;
        }
        self
    }

    /// Wrap all currently registered routes (and the current fallback, creating
    /// a default 404 fallback if none was set) with middleware `layer`.
    ///
    /// Routes registered or merged *after* `.layer(...)` are intentionally not
    /// wrapped, matching `axum::Router::layer` security scoping (e.g. open
    /// `/admin/ui/login` routes registered after `require_admin`).
    pub fn layer<L: Layer>(mut self, layer: L) -> Self {
        let wrap = |ep: StateEndpoint<S>| -> StateEndpoint<S> {
            let layer = layer.clone();
            Arc::new(move |req: Request, state: S| {
                let ep = ep.clone();
                let next: Endpoint = Arc::new(move |req| ep(req, state.clone()));
                layer.wrap(next)(req)
            })
        };
        self.static_routes = self
            .static_routes
            .into_iter()
            .map(|(k, ep)| (k, wrap(ep)))
            .collect();
        self.dynamic_routes = self
            .dynamic_routes
            .into_iter()
            .map(|entry| RouteEntry {
                pattern: entry.pattern,
                endpoint: wrap(entry.endpoint),
            })
            .collect();
        let fb = self
            .fallback
            .unwrap_or_else(|| Arc::new(|_req, _state| Box::pin(async { StatusCode::NOT_FOUND.into_response() })));
        self.fallback = Some(wrap(fb));
        self
    }
}

impl Router<()> {
    /// Dispatch a single [`Request`] through this router.
    pub fn call(&self, mut req: Request) -> BoxFuture<'static, Response> {
        let path = req.uri().path();
        if let Some(ep) = self.static_routes.get(path) {
            return ep(req, ());
        }
        for entry in &self.dynamic_routes {
            match entry.pattern.match_path(path) {
                MatchResult::Matched(params) => {
                    req.extensions_mut().insert(PathParams(params));
                    return (entry.endpoint)(req, ());
                }
                MatchResult::InvalidParam => {
                    req.extensions_mut().insert(InvalidPathParam);
                    return (entry.endpoint)(req, ());
                }
                MatchResult::NoMatch => continue,
            }
        }
        if let Some(fb) = &self.fallback {
            return fb(req, ());
        }
        Box::pin(std::future::ready(StatusCode::NOT_FOUND.into_response()))
    }

    /// Convenience alias for [`Router::call`] (matches `tower::ServiceExt::oneshot`).
    #[inline]
    pub fn oneshot(self, req: Request) -> BoxFuture<'static, Response> {
        self.call(req)
    }

    /// Convert this stateless router into a reusable [`Endpoint`].
    pub fn into_endpoint(self) -> Endpoint {
        Arc::new(move |req| self.call(req))
    }
}

// ---------------------------------------------------------------------------
// HTTP/1.1 Server (`serve` / `serve_with_graceful_shutdown`)
// ---------------------------------------------------------------------------

/// Serve a [`Router`] on a Tokio `TcpListener` using WaFi's direct HTTP/1.1
/// engine (`wafi_http::h1::server`), automatically injecting
/// [`ConnectInfo<SocketAddr>`] on every request.
pub async fn serve(listener: tokio::net::TcpListener, router: Router) -> io::Result<()> {
    serve_with_graceful_shutdown(listener, router, std::future::pending()).await
}

/// Default maximum concurrent connections handled by [`serve`] /
/// [`serve_with_graceful_shutdown`].
const DEFAULT_MAX_CONNECTIONS: usize = 4096;

/// Serve a [`Router`] until `shutdown` resolves, then gracefully drain open
/// HTTP/1.1 connections.
pub async fn serve_with_graceful_shutdown<F>(
    listener: tokio::net::TcpListener,
    router: Router,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send,
{
    let (drain_tx, drain_rx) = tokio::sync::watch::channel(false);
    let mut conns = tokio::task::JoinSet::new();
    let permits = Arc::new(tokio::sync::Semaphore::new(DEFAULT_MAX_CONNECTIONS));
    let cfg = ServerConfig::default();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::debug!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    drop(tcp);
                    continue;
                };
                let _ = tcp.set_nodelay(true);
                let router = router.clone();
                let drain = drain_rx.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    let _ = crate::h1::server::serve(
                        tcp,
                        ConnBuf::new(),
                        cfg,
                        drain,
                        NoopHooks,
                        move |req| {
                            let router = router.clone();
                            async move {
                                let (parts, server_body) = req.into_parts();
                                let mut req = http::Request::from_parts(parts, Body::from(server_body));
                                req.extensions_mut().insert(ConnectInfo(peer));
                                router.call(req).await
                            }
                        },
                    )
                    .await;
                });
            }
        }
    }

    drop(listener);
    let _ = drain_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while conns.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}
