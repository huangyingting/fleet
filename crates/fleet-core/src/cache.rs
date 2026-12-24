//! The response cache of proxy sites (`cache`): a shared HTTP cache in
//! memory (RFC 9111).
//!
//! * Stored: GET responses with explicit freshness (`s-maxage`, `max-age`,
//!   `Expires`), or 200s for `default_ttl_secs`. Not stored: `no-store`,
//!   `private`, `no-cache`, `Set-Cookie`, `Vary: *`, responses over
//!   `max_entry_bytes`.
//! * Authenticated requests (`Authorization`, a caller the gateway
//!   authenticated, a `forward_auth` site) are answered from the cache, and
//!   stored, only for responses marked `public`, `s-maxage` or
//!   `must-revalidate` (§3.5).
//! * `Vary` keeps a response per variant (up to 8).
//! * Stale entries with validators are revalidated (`If-None-Match`,
//!   `If-Modified-Since`); `stale-if-error` (or `stale_if_error_secs`)
//!   serves a stale entry when the upstream fails.
//! * Concurrent misses for one entry wait for the first (request
//!   collapsing).
//! * Clients' `If-None-Match` / `If-Modified-Since` get 304s from the
//!   cache. Clients' `Cache-Control` is ignored unless
//!   `honor_client_no_cache` (as nginx and Varnish).
//! * `Cache-Status` (RFC 9211) tells what happened.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use dashmap::DashMap;

const MAX_VARIANTS: usize = 8;
/// Stale entries with validators are kept this long for revalidation.
const KEEP_FOR_REVALIDATION: Duration = Duration::from_secs(600);
const NAME: &str = "fleet-gateway";

struct Entry {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    /// Request header values the response varies on.
    vary: Vec<(HeaderName, Option<HeaderValue>)>,
    stored: Instant,
    /// `Age` when it was received.
    initial_age: Duration,
    fresh_for: Duration,
    stale_if_error: Duration,
    /// May answer authenticated requests.
    shared_with_auth: bool,
}

impl Entry {
    fn age(&self) -> Duration {
        self.initial_age + self.stored.elapsed()
    }

    fn fresh(&self) -> bool {
        self.age() < self.fresh_for
    }

    fn validators(&self) -> (Option<&HeaderValue>, Option<&HeaderValue>) {
        (
            self.headers.get(header::ETAG),
            self.headers.get(header::LAST_MODIFIED),
        )
    }

    fn retention(&self) -> Duration {
        let keep = match self.validators() {
            (None, None) => self.stale_if_error,
            _ => self.stale_if_error.max(KEEP_FOR_REVALIDATION),
        };
        (self.fresh_for + keep).saturating_sub(self.initial_age)
    }

    fn weight(&self) -> u32 {
        let headers: usize = self
            .headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len())
            .sum();
        (self.body.len() + headers + 256).min(u32::MAX as usize) as u32
    }

    fn matches(&self, request: &HeaderMap) -> bool {
        self.vary
            .iter()
            .all(|(name, value)| joined(request, name).as_ref() == value.as_ref())
    }
}

/// A header's values as one (comma-joined).
fn joined(headers: &HeaderMap, name: &HeaderName) -> Option<HeaderValue> {
    let values: Vec<&[u8]> = headers.get_all(name).iter().map(|v| v.as_bytes()).collect();
    match values.len() {
        0 => None,
        1 => headers.get(name).cloned(),
        _ => HeaderValue::from_bytes(&values.join(&b", "[..])).ok(),
    }
}

#[derive(Clone)]
struct Variants(Arc<Vec<Arc<Entry>>>);

struct Expiry;

impl moka::Expiry<String, Variants> for Expiry {
    fn expire_after_create(&self, _: &String, value: &Variants, _: Instant) -> Option<Duration> {
        value.0.iter().map(|e| e.retention()).max()
    }

    fn expire_after_update(
        &self,
        key: &String,
        value: &Variants,
        now: Instant,
        _: Option<Duration>,
    ) -> Option<Duration> {
        self.expire_after_create(key, value, now)
    }
}

pub struct Cache {
    config: crate::config::Cache,
    entries: moka::sync::Cache<String, Variants>,
    locks: Arc<DashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    lookups: prometheus::IntCounterVec,
    bytes: prometheus::IntGauge,
    site: String,
}

/// What the response directives say.
#[derive(Default)]
struct Directives {
    no_store: bool,
    no_cache: bool,
    private: bool,
    public: bool,
    must_revalidate: bool,
    s_maxage: Option<u64>,
    max_age: Option<u64>,
    stale_if_error: Option<u64>,
}

fn directives(headers: &HeaderMap) -> Directives {
    let mut d = Directives::default();
    for value in headers.get_all(header::CACHE_CONTROL).iter() {
        let Ok(value) = value.to_str() else { continue };
        for item in value.split(',') {
            let (name, arg) = match item.split_once('=') {
                Some((n, a)) => (n.trim(), Some(a.trim().trim_matches('"'))),
                None => (item.trim(), None),
            };
            let seconds = || arg.and_then(|a| a.parse::<u64>().ok());
            match name.to_ascii_lowercase().as_str() {
                "no-store" => d.no_store = true,
                // A qualified no-cache (with field names) is treated as plain.
                "no-cache" => d.no_cache = true,
                "private" => d.private = true,
                "public" => d.public = true,
                "must-revalidate" | "proxy-revalidate" => d.must_revalidate = true,
                "s-maxage" => d.s_maxage = seconds(),
                "max-age" => d.max_age = seconds(),
                "stale-if-error" => d.stale_if_error = seconds(),
                _ => {}
            }
        }
    }
    d
}

fn date(headers: &HeaderMap, name: header::HeaderName) -> Option<SystemTime> {
    httpdate::parse_http_date(headers.get(name)?.to_str().ok()?).ok()
}

/// Lock for one entry's miss; the lock's slot goes when nobody waits.
struct Fill {
    key: String,
    locks: Arc<DashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for Fill {
    fn drop(&mut self) {
        self.guard.take();
        self.locks
            .remove_if(&self.key, |_, lock| Arc::strong_count(lock) == 1);
    }
}

impl Cache {
    pub fn new(
        config: &crate::config::Cache,
        site: &str,
        lookups: prometheus::IntCounterVec,
        bytes: prometheus::IntGauge,
    ) -> Self {
        Self {
            entries: moka::sync::Cache::builder()
                .max_capacity(config.max_bytes)
                .weigher(|_: &String, v: &Variants| {
                    v.0.iter()
                        .map(|e| e.weight())
                        .fold(0u32, u32::saturating_add)
                })
                .expire_after(Expiry)
                .support_invalidation_closures()
                .build(),
            config: config.clone(),
            locks: Arc::default(),
            lookups,
            bytes,
            site: site.to_string(),
        }
    }

    fn count(&self, result: &str) {
        self.lookups
            .with_label_values(&[self.site.as_str(), result])
            .inc();
    }

    /// Drop entries (whose path starts with `prefix`).
    pub fn purge(&self, prefix: Option<&str>) {
        match prefix {
            None => self.entries.invalidate_all(),
            Some(prefix) => {
                let prefix = prefix.to_string();
                let _ = self.entries.invalidate_entries_if(move |key, _| {
                    key.find('/')
                        .is_some_and(|i| key[i..].starts_with(prefix.as_str()))
                });
            }
        }
    }

    fn lookup(&self, key: &str, request: &HeaderMap, authenticated: bool) -> Option<Arc<Entry>> {
        self.entries
            .get(key)?
            .0
            .iter()
            .find(|e| e.matches(request) && (!authenticated || e.shared_with_auth))
            .cloned()
    }

    /// Serve `req` from the cache, or through `inner` (the proxy),
    /// storing what may be stored.
    pub async fn serve<F, Fut>(
        self: &Arc<Self>,
        mut req: Request,
        authenticated: bool,
        inner: F,
    ) -> Response
    where
        F: FnOnce(Request) -> Fut,
        Fut: std::future::Future<Output = Response>,
    {
        let method = req.method().clone();
        let cacheable_request = (method == Method::GET || method == Method::HEAD)
            && !req.headers().contains_key(header::RANGE);
        if !cacheable_request {
            return inner(req).await;
        }
        let authenticated = authenticated || req.headers().contains_key(header::AUTHORIZATION);
        let host = crate::sites::request_host(&req).unwrap_or_default();
        let key = format!(
            "{host}{}",
            req.uri().path_and_query().map_or("/", |p| p.as_str())
        );
        let client_no_cache = self.config.honor_client_no_cache && {
            let d = directives(req.headers());
            d.no_cache || d.no_store || d.max_age == Some(0)
        };
        let mut stale = None;
        if !client_no_cache && let Some(entry) = self.lookup(&key, req.headers(), authenticated) {
            if entry.fresh() {
                self.count("hit");
                return self.answer(&entry, &req, "hit");
            }
            stale = Some(entry);
        }
        // One miss at a time per entry; the others wait for its response.
        let mut fill = None;
        if method == Method::GET && !client_no_cache && self.config.lock_timeout_ms > 0 {
            let lock = self.locks.entry(key.clone()).or_default().clone();
            let wait = Duration::from_millis(self.config.lock_timeout_ms);
            if let Ok(guard) = tokio::time::timeout(wait, lock.lock_owned()).await {
                fill = Some(Fill {
                    key: key.clone(),
                    locks: self.locks.clone(),
                    guard: Some(guard),
                });
                if let Some(entry) = self.lookup(&key, req.headers(), authenticated)
                    && entry.fresh()
                {
                    self.count("hit");
                    return self.answer(&entry, &req, "hit; collapsed");
                }
            }
        }
        // The client's own headers (answers and variants go by them, not by
        // the conditions added below).
        let request_headers = req.headers().clone();
        // Revalidate a stale entry, unless the client brought its own
        // conditions.
        let client_conditional = req.headers().contains_key(header::IF_NONE_MATCH)
            || req.headers().contains_key(header::IF_MODIFIED_SINCE);
        let mut revalidating = false;
        if let Some(entry) = &stale
            && method == Method::GET
            && !client_conditional
        {
            let (etag, modified) = entry.validators();
            if let Some(etag) = etag {
                req.headers_mut()
                    .insert(header::IF_NONE_MATCH, etag.clone());
                revalidating = true;
            } else if let Some(modified) = modified {
                req.headers_mut()
                    .insert(header::IF_MODIFIED_SINCE, modified.clone());
                revalidating = true;
            }
        }
        let mut response = inner(req).await;
        let status = response.status();

        if let Some(entry) = &stale {
            if revalidating && status == StatusCode::NOT_MODIFIED {
                let refreshed = self.refresh(entry, response.headers());
                self.put(&key, refreshed.clone(), &request_headers);
                self.count("revalidated");
                return self.respond(
                    &refreshed,
                    &method,
                    &request_headers,
                    "hit; fwd=stale; fwd-status=304",
                );
            }
            let stale_window = entry
                .stale_if_error
                .max(Duration::from_secs(self.config.stale_if_error_secs));
            if (status.is_server_error() || status == StatusCode::GATEWAY_TIMEOUT)
                && entry.age() < entry.fresh_for + stale_window
            {
                self.count("stale");
                return self.respond(
                    entry,
                    &method,
                    &request_headers,
                    "hit; fwd=stale; fwd-status=error",
                );
            }
        }
        if method == Method::HEAD {
            self.count("miss");
            mark(&mut response, "fwd=miss");
            return response;
        }
        match self.storable(&response, authenticated) {
            Some(policy) => {
                self.count("miss");
                mark(&mut response, "fwd=miss; stored");
                let (parts, body) = response.into_parts();
                let fill_body = FillBody {
                    inner: body,
                    buffer: Vec::new(),
                    size: 0,
                    max: self.config.max_entry_bytes,
                    expected: parts
                        .headers
                        .get(header::CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok()?.parse().ok()),
                    done: Some(Pending {
                        cache: self.clone(),
                        key,
                        status: parts.status,
                        headers: stored_headers(&parts.headers),
                        request: request_headers,
                        policy,
                        _fill: fill,
                    }),
                };
                Response::from_parts(parts, Body::new(fill_body))
            }
            None => {
                self.count(if stale.is_some() { "expired" } else { "miss" });
                mark(&mut response, "fwd=miss");
                response
            }
        }
    }

    /// Freshness of a response that may be stored, or None.
    fn storable(&self, response: &Response, authenticated: bool) -> Option<Policy> {
        let headers = response.headers();
        let status = response.status().as_u16();
        let d = directives(headers);
        if d.no_store || d.private || d.no_cache || headers.contains_key(header::SET_COOKIE) {
            return None;
        }
        let vary = vary_names(headers)?;
        if authenticated && !(d.public || d.s_maxage.is_some() || d.must_revalidate) {
            return None;
        }
        if headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
            .is_some_and(|len| len > self.config.max_entry_bytes)
        {
            return None;
        }
        let explicit = d
            .s_maxage
            .or(d.max_age)
            .map(Duration::from_secs)
            .or_else(|| {
                let expires = date(headers, header::EXPIRES)?;
                let now = date(headers, header::DATE).unwrap_or_else(SystemTime::now);
                Some(expires.duration_since(now).unwrap_or_default())
            });
        let fresh_for = match explicit {
            Some(f)
                if matches!(
                    status,
                    200 | 203 | 204 | 300 | 301 | 302 | 307 | 308 | 404 | 405 | 410 | 414 | 501
                ) =>
            {
                f
            }
            None if status == 200 && self.config.default_ttl_secs > 0 => {
                Duration::from_secs(self.config.default_ttl_secs)
            }
            _ => return None,
        };
        if fresh_for.is_zero()
            && !headers.contains_key(header::ETAG)
            && !headers.contains_key(header::LAST_MODIFIED)
        {
            return None;
        }
        let initial_age = headers
            .get(header::AGE)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
            .map_or(Duration::ZERO, Duration::from_secs);
        Some(Policy {
            fresh_for,
            initial_age,
            stale_if_error: Duration::from_secs(d.stale_if_error.unwrap_or(0)),
            shared_with_auth: d.public || d.s_maxage.is_some() || d.must_revalidate,
            vary,
        })
    }

    fn put(&self, key: &str, entry: Arc<Entry>, _request: &HeaderMap) {
        let mut variants: Vec<Arc<Entry>> = self
            .entries
            .get(key)
            .map(|v| v.0.as_ref().clone())
            .unwrap_or_default();
        // The same variant is replaced; the oldest goes beyond the limit.
        variants.retain(|e| e.vary != entry.vary);
        variants.insert(0, entry);
        variants.truncate(MAX_VARIANTS);
        self.entries
            .insert(key.to_string(), Variants(Arc::new(variants)));
        self.bytes.set(self.entries.weighted_size() as i64);
    }

    /// A stale entry renewed by a 304 (its headers updated).
    fn refresh(&self, entry: &Entry, not_modified: &HeaderMap) -> Arc<Entry> {
        let mut headers = entry.headers.clone();
        for name in [
            header::CACHE_CONTROL,
            header::EXPIRES,
            header::DATE,
            header::ETAG,
            header::LAST_MODIFIED,
            header::VARY,
        ] {
            if let Some(value) = not_modified.get(&name) {
                headers.insert(name, value.clone());
            }
        }
        let d = directives(&headers);
        let fresh_for = d
            .s_maxage
            .or(d.max_age)
            .map(Duration::from_secs)
            .or_else(|| {
                let expires = date(&headers, header::EXPIRES)?;
                Some(
                    expires
                        .duration_since(SystemTime::now())
                        .unwrap_or_default(),
                )
            })
            .unwrap_or_else(|| {
                if self.config.default_ttl_secs > 0 {
                    Duration::from_secs(self.config.default_ttl_secs)
                } else {
                    entry.fresh_for
                }
            });
        Arc::new(Entry {
            status: entry.status,
            headers,
            body: entry.body.clone(),
            vary: entry.vary.clone(),
            stored: Instant::now(),
            initial_age: Duration::ZERO,
            fresh_for,
            stale_if_error: entry.stale_if_error,
            shared_with_auth: entry.shared_with_auth,
        })
    }

    fn answer(&self, entry: &Entry, req: &Request, status: &str) -> Response {
        self.respond(entry, req.method(), req.headers(), status)
    }

    /// An entry as the response: 304 when the client's conditions hold.
    fn respond(
        &self,
        entry: &Entry,
        method: &Method,
        request: &HeaderMap,
        status: &str,
    ) -> Response {
        let ttl = entry.fresh_for.saturating_sub(entry.age()).as_secs();
        let not_modified = match request.get(header::IF_NONE_MATCH) {
            Some(condition) => entry
                .headers
                .get(header::ETAG)
                .is_some_and(|etag| etag_matches(condition, etag)),
            None => match (
                date(request, header::IF_MODIFIED_SINCE),
                date(&entry.headers, header::LAST_MODIFIED),
            ) {
                (Some(since), Some(modified)) => modified <= since,
                _ => false,
            },
        } && matches!(entry.status, StatusCode::OK);
        let mut response = if not_modified {
            let mut r = Response::new(Body::empty());
            *r.status_mut() = StatusCode::NOT_MODIFIED;
            for name in [
                header::ETAG,
                header::CACHE_CONTROL,
                header::EXPIRES,
                header::VARY,
                header::LAST_MODIFIED,
                header::DATE,
            ] {
                if let Some(v) = entry.headers.get(&name) {
                    r.headers_mut().insert(name, v.clone());
                }
            }
            r
        } else {
            let body = if *method == Method::HEAD {
                Body::empty()
            } else {
                Body::from(entry.body.clone())
            };
            let mut r = Response::new(body);
            *r.status_mut() = entry.status;
            *r.headers_mut() = entry.headers.clone();
            r
        };
        let headers = response.headers_mut();
        headers.insert(header::AGE, HeaderValue::from(entry.age().as_secs()));
        if let Ok(v) = HeaderValue::from_str(&format!("{NAME}; {status}; ttl={ttl}")) {
            headers.insert("cache-status", v);
        }
        response
    }
}

/// `If-None-Match` against an ETag: weak comparison (RFC 9110 §13.1.2).
fn etag_matches(condition: &HeaderValue, etag: &HeaderValue) -> bool {
    let Ok(condition) = condition.to_str() else {
        return false;
    };
    let strip = |t: &str| t.trim().trim_start_matches("W/").to_string();
    let etag = strip(etag.to_str().unwrap_or(""));
    condition.trim() == "*" || condition.split(',').any(|c| strip(c) == etag)
}

/// The request headers a response varies on; None for `Vary: *`.
fn vary_names(headers: &HeaderMap) -> Option<Vec<HeaderName>> {
    let mut names: Vec<HeaderName> = Vec::new();
    for value in headers.get_all(header::VARY).iter() {
        for name in value.to_str().ok()?.split(',') {
            let name = name.trim();
            if name == "*" {
                return None;
            }
            if let Ok(name) = HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes())
                && !names.contains(&name)
            {
                names.push(name);
            }
        }
    }
    // An encoded body without `Vary: Accept-Encoding` would reach clients
    // that cannot decode it.
    if headers.contains_key(header::CONTENT_ENCODING) && !names.contains(&header::ACCEPT_ENCODING) {
        names.push(header::ACCEPT_ENCODING);
    }
    Some(names)
}

/// The headers kept with an entry (not hop-by-hop ones).
fn stored_headers(headers: &HeaderMap) -> HeaderMap {
    let mut out = headers.clone();
    for name in [
        "connection",
        "keep-alive",
        "transfer-encoding",
        "cache-status",
        "age",
    ] {
        out.remove(name);
    }
    out
}

fn mark(response: &mut Response, status: &str) {
    if let Ok(v) = HeaderValue::from_str(&format!("{NAME}; {status}")) {
        response.headers_mut().insert("cache-status", v);
    }
}

struct Policy {
    fresh_for: Duration,
    initial_age: Duration,
    stale_if_error: Duration,
    shared_with_auth: bool,
    vary: Vec<HeaderName>,
}

/// An entry waiting for its body.
struct Pending {
    cache: Arc<Cache>,
    key: String,
    status: StatusCode,
    headers: HeaderMap,
    request: HeaderMap,
    policy: Policy,
    _fill: Option<Fill>,
}

/// A response body copied into the cache as it streams to the client;
/// stored once complete (not when cut short or too large).
struct FillBody {
    inner: Body,
    buffer: Vec<Bytes>,
    size: usize,
    max: usize,
    /// `Content-Length`: hyper stops at that many bytes, without a last
    /// poll.
    expected: Option<usize>,
    done: Option<Pending>,
}

impl FillBody {
    /// The whole body went through: store it.
    /// Everything came: by the stream's end, or by the declared length.
    fn whole(&self) -> bool {
        hyper::body::Body::is_end_stream(&self.inner) || self.expected == Some(self.size)
    }

    fn complete(&mut self) {
        let Some(pending) = self.done.take() else {
            return;
        };
        let body: Bytes = std::mem::take(&mut self.buffer).concat().into();
        let vary = pending
            .policy
            .vary
            .iter()
            .map(|name| (name.clone(), joined(&pending.request, name)))
            .collect();
        let entry = Arc::new(Entry {
            status: pending.status,
            headers: pending.headers,
            body,
            vary,
            stored: Instant::now(),
            initial_age: pending.policy.initial_age,
            fresh_for: pending.policy.fresh_for,
            stale_if_error: pending.policy.stale_if_error,
            shared_with_auth: pending.policy.shared_with_auth,
        });
        pending.cache.put(&pending.key, entry, &pending.request);
    }
}

impl Drop for FillBody {
    fn drop(&mut self) {
        // An empty body is never polled; a sized one ends without a last
        // poll.
        if self.whole() {
            self.complete();
        }
    }
}

impl hyper::body::Body for FillBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, axum::Error>>> {
        use std::task::Poll;
        let polled = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.size += data.len();
                    if self.size > self.max {
                        // Too large: let it through, keep nothing.
                        self.done = None;
                        self.buffer.clear();
                    } else if self.done.is_some() {
                        let data = data.clone();
                        self.buffer.push(data);
                    }
                }
            }
            Poll::Ready(Some(Err(_))) => {
                self.done = None;
                self.buffer.clear();
            }
            Poll::Ready(None) => self.complete(),
            Poll::Pending => {}
        }
        if self.whole() {
            self.complete();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_directives_and_etags() {
        let mut h = HeaderMap::new();
        h.insert(
            header::CACHE_CONTROL,
            "public, max-age=60, s-maxage=\"120\"".parse().unwrap(),
        );
        h.append(header::CACHE_CONTROL, "stale-if-error=30".parse().unwrap());
        let d = directives(&h);
        assert!(d.public && !d.private);
        assert_eq!(
            (d.max_age, d.s_maxage, d.stale_if_error),
            (Some(60), Some(120), Some(30))
        );
        let etag = HeaderValue::from_static("\"v1\"");
        assert!(etag_matches(&HeaderValue::from_static("W/\"v1\""), &etag));
        assert!(etag_matches(
            &HeaderValue::from_static("\"v0\", \"v1\""),
            &etag
        ));
        assert!(etag_matches(&HeaderValue::from_static("*"), &etag));
        assert!(!etag_matches(&HeaderValue::from_static("\"v2\""), &etag));
        let mut v = HeaderMap::new();
        v.insert(header::VARY, "Accept-Language".parse().unwrap());
        v.insert(header::CONTENT_ENCODING, "gzip".parse().unwrap());
        assert_eq!(
            vary_names(&v).unwrap(),
            [
                HeaderName::from_static("accept-language"),
                header::ACCEPT_ENCODING
            ]
        );
        v.insert(header::VARY, "*".parse().unwrap());
        assert!(vary_names(&v).is_none());
    }
}
