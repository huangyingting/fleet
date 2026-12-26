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

use bytes::Bytes;
use dashmap::DashMap;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use wafi_http::Body;
use wafi_http::router::Request;
use wafi_http::router::Response;

const MAX_VARIANTS: usize = 8;
/// Stale entries with validators are kept this long for revalidation.
const KEEP_FOR_REVALIDATION: Duration = Duration::from_secs(600);
const NAME: &str = "wafi-gateway";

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

    fn weight(&self) -> u64 {
        let headers: usize = self
            .headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len())
            .sum();
        (self.body.len() + headers + 256) as u64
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

pub struct Cache {
    config: crate::config::Cache,
    entries: wafi_common::lru::Lru<String, Variants>,
    locks: Arc<DashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    lookups: wafi_common::metrics::IntCounterVec,
    bytes: wafi_common::metrics::IntGauge,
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
    wafi_common::httpdate::parse(headers.get(name)?.to_str().ok()?)
}

/// Cleans up a key's collapsing mutex entry when the last handle drops,
/// including when a waiter times out or is cancelled before acquiring the lock.
struct LockSlot {
    key: String,
    locks: Arc<DashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl Drop for LockSlot {
    fn drop(&mut self) {
        self.locks
            .remove_if(&self.key, |_, lock| Arc::strong_count(lock) == 1);
    }
}

/// Lock for one entry's miss; the lock's slot goes when nobody waits.
/// Field order matters: `guard` drops before `_slot` so `Arc::strong_count`
/// drops to 1 before `LockSlot::drop` checks whether to remove the map entry.
struct Fill {
    _guard: tokio::sync::OwnedMutexGuard<()>,
    _slot: LockSlot,
}

impl Cache {
    pub fn new(
        config: &crate::config::Cache,
        site: &str,
        lookups: wafi_common::metrics::IntCounterVec,
        bytes: wafi_common::metrics::IntGauge,
    ) -> Self {
        Self {
            entries: wafi_common::lru::Lru::new(config.max_bytes),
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
            None => self.entries.clear(),
            Some(prefix) => {
                let norm = crate::sites::encode_uri_path_bytes(
                    &crate::security::policy::normalize_path(prefix),
                );
                self.entries.retain(|key, _| {
                    let path = key.split('\0').nth(1).unwrap_or("");
                    !path.starts_with(&norm)
                });
            }
        }
        self.bytes.set(self.entries.weight() as i64);
    }

    fn cache_key(host: &str, uri: &http::Uri) -> String {
        // Re-encode URI-reserved delimiters (`?`, `#`, `%`, spaces, etc.) after
        // path normalization and separate host/path/query with `\0` so `%3F` in
        // a path can never collide with a real `?` query string and cache keys
        // match `ProxyRoute::upstream_target`.
        let norm_path = crate::sites::encode_uri_path_bytes(
            &crate::security::policy::normalize_path(uri.path()),
        );
        match uri.query() {
            Some(q) => format!("{host}\0{norm_path}\0{q}"),
            None => format!("{host}\0{norm_path}"),
        }
    }

    fn evict_variant(&self, key: &str, vary: &[(HeaderName, Option<HeaderValue>)]) {
        let Some(existing) = self.entries.get(key) else {
            return;
        };
        let mut variants: Vec<Arc<Entry>> = existing.0.as_ref().clone();
        variants.retain(|e| e.vary != vary);
        if variants.is_empty() {
            self.entries.retain(|k, _| k != key);
        } else {
            let ttl = variants.iter().map(|e| e.retention()).max();
            let weight = variants.iter().map(|e| e.weight()).sum();
            self.entries
                .insert(key.to_string(), Variants(Arc::new(variants)), weight, ttl);
        }
        self.bytes.set(self.entries.weight() as i64);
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
        req: Request,
        authenticated: bool,
        inner: F,
    ) -> Response
    where
        F: FnOnce(Request) -> Fut,
        Fut: std::future::Future<Output = Response>,
    {
        self.serve_with_vary_headers(req, None, authenticated, inner)
            .await
    }

    /// Like [`Self::serve`], evaluating `Vary` variant keys against
    /// `vary_headers` (the canonical upstream-visible headers after
    /// sanitization, `X-Forwarded-*` synthesis, and request header rules)
    /// when supplied, preventing cache poisoning via spoofed headers that are
    /// stripped or rewritten before reaching the origin.
    pub async fn serve_with_vary_headers<F, Fut>(
        self: &Arc<Self>,
        mut req: Request,
        vary_headers: Option<HeaderMap>,
        authenticated: bool,
        inner: F,
    ) -> Response
    where
        F: FnOnce(Request) -> Fut,
        Fut: std::future::Future<Output = Response>,
    {
        let method = req.method().clone();
        let cacheable_request = (method == Method::GET || method == Method::HEAD)
            && !req.headers().contains_key(header::RANGE)
            && !req.headers().contains_key(header::UPGRADE);
        if !cacheable_request {
            return inner(req).await;
        }
        let authenticated = authenticated
            || req.headers().contains_key(header::AUTHORIZATION)
            || vary_headers
                .as_ref()
                .is_some_and(|h| h.contains_key(header::AUTHORIZATION));
        let host = crate::sites::request_host(&req).unwrap_or_default();
        let key = Self::cache_key(&host, req.uri());
        let client_no_cache = self.config.honor_client_no_cache && {
            let d = directives(req.headers());
            d.no_cache || d.no_store || d.max_age == Some(0)
        };
        let mut stale = None;
        if !client_no_cache {
            let vary_ref = vary_headers.as_ref().unwrap_or_else(|| req.headers());
            if let Some(entry) = self.lookup(&key, vary_ref, authenticated) {
                if entry.fresh() {
                    self.count("hit");
                    return self.answer(&entry, &req, "hit");
                }
                stale = Some(entry);
            }
        }
        // One miss at a time per entry; the others wait for its response.
        let mut fill = None;
        if method == Method::GET && !client_no_cache && self.config.lock_timeout_ms > 0 {
            let slot = LockSlot {
                key: key.clone(),
                locks: self.locks.clone(),
            };
            let lock = self.locks.entry(key.clone()).or_default().clone();
            let wait = Duration::from_millis(self.config.lock_timeout_ms);
            let acquired = tokio::time::timeout(wait, lock.lock_owned()).await;
            if let Ok(guard) = acquired {
                fill = Some(Fill {
                    _guard: guard,
                    _slot: slot,
                });
                let vary_ref = vary_headers.as_ref().unwrap_or_else(|| req.headers());
                if let Some(entry) = self.lookup(&key, vary_ref, authenticated)
                    && entry.fresh()
                {
                    self.count("hit");
                    return self.answer(&entry, &req, "hit; collapsed");
                }
            }
            // If `acquired` timed out (or this future is cancelled mid-await),
            // `lock` / the `lock_owned()` future drops before `slot`, so
            // `LockSlot::drop` reclaims the DashMap entry when nobody else waits.
        }
        // The client's own headers (conditional validators go by them) and
        // canonical upstream-visible headers (Vary variants go by them).
        let client_headers = req.headers().clone();
        let vary_snapshot = vary_headers.unwrap_or_else(|| client_headers.clone());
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
                match self.refresh(entry, response.headers(), authenticated, &vary_snapshot) {
                    Ok(refreshed) => {
                        if refreshed.vary != entry.vary {
                            self.evict_variant(&key, &entry.vary);
                        }
                        self.put(&key, refreshed.clone(), &vary_snapshot);
                        self.count("revalidated");
                        return self.respond(
                            &refreshed,
                            &method,
                            &client_headers,
                            "hit; fwd=stale; fwd-status=304",
                        );
                    }
                    Err(merged_headers) => {
                        // The 304 response updated directives or Vary in a way
                        // that forbids shared caching (e.g. private, no-store,
                        // no-cache, Set-Cookie, Vary: *). Evict the stale
                        // entry and serve this caller once without storing.
                        self.evict_variant(&key, &entry.vary);
                        self.count("expired");
                        let body = if method == Method::HEAD {
                            Body::empty()
                        } else {
                            Body::from(entry.body.clone())
                        };
                        let mut out = Response::new(body);
                        *out.status_mut() = entry.status;
                        *out.headers_mut() = merged_headers;
                        mark(&mut out, "fwd=stale; fwd-status=304");
                        out.extensions_mut()
                            .insert(crate::rules::ResponseRulesApplied);
                        return out;
                    }
                }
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
                    &client_headers,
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
                        request: vary_snapshot,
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
        // Kept as long as its longest-kept variant, weighed as all of them.
        let ttl = variants.iter().map(|e| e.retention()).max();
        let weight = variants.iter().map(|e| e.weight()).sum();
        self.entries
            .insert(key.to_string(), Variants(Arc::new(variants)), weight, ttl);
        self.bytes.set(self.entries.weight() as i64);
    }

    /// A stale entry renewed by a 304 (all values of updated headers merged,
    /// and storability / Vary / auth rules re-evaluated). Returns `Err(headers)`
    /// when the refreshed representation must NOT remain in the shared cache.
    fn refresh(
        &self,
        entry: &Entry,
        not_modified: &HeaderMap,
        authenticated: bool,
        request_headers: &HeaderMap,
    ) -> Result<Arc<Entry>, HeaderMap> {
        let mut headers = entry.headers.clone();
        for name in [
            header::CACHE_CONTROL,
            header::EXPIRES,
            header::DATE,
            header::ETAG,
            header::LAST_MODIFIED,
            header::VARY,
            header::AGE,
            header::SET_COOKIE,
        ] {
            if not_modified.contains_key(&name) {
                headers.remove(&name);
                for value in not_modified.get_all(&name) {
                    headers.append(name.clone(), value.clone());
                }
            }
        }
        let d = directives(&headers);
        if d.no_store || d.private || d.no_cache || headers.contains_key(header::SET_COOKIE) {
            return Err(headers);
        }
        let Some(vary_list) = vary_names(&headers) else {
            return Err(headers);
        };
        let shared_with_auth = d.public || d.s_maxage.is_some() || d.must_revalidate;
        if authenticated && !shared_with_auth {
            return Err(headers);
        }
        let fresh_for = d
            .s_maxage
            .or(d.max_age)
            .map(Duration::from_secs)
            .or_else(|| {
                let expires = date(&headers, header::EXPIRES)?;
                let now = date(&headers, header::DATE).unwrap_or_else(SystemTime::now);
                Some(expires.duration_since(now).unwrap_or_default())
            })
            .unwrap_or_else(|| {
                if self.config.default_ttl_secs > 0 {
                    Duration::from_secs(self.config.default_ttl_secs)
                } else {
                    entry.fresh_for
                }
            });
        if fresh_for.is_zero()
            && !headers.contains_key(header::ETAG)
            && !headers.contains_key(header::LAST_MODIFIED)
        {
            return Err(headers);
        }
        let initial_age = headers
            .get(header::AGE)
            .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
            .map_or(Duration::ZERO, Duration::from_secs);
        let vary = vary_list
            .into_iter()
            .map(|name| {
                let value = joined(request_headers, &name);
                (name, value)
            })
            .collect();
        Ok(Arc::new(Entry {
            status: entry.status,
            headers: stored_headers(&headers),
            body: entry.body.clone(),
            vary,
            stored: Instant::now(),
            initial_age,
            fresh_for,
            stale_if_error: Duration::from_secs(d.stale_if_error.unwrap_or(0)),
            shared_with_auth,
        }))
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
                for v in entry.headers.get_all(&name) {
                    r.headers_mut().append(name.clone(), v.clone());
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
            .extensions_mut()
            .insert(crate::rules::ResponseRulesApplied);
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
    crate::upstream_pool::strip_hop_by_hop(&mut out);
    for name in ["cache-status", "age"] {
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
        http_body::Body::is_end_stream(&self.inner) || self.expected == Some(self.size)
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

impl http_body::Body for FillBody {
    type Data = Bytes;
    type Error = wafi_http::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, wafi_http::Error>>> {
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

    fn size_hint(&self) -> http_body::SizeHint {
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

    fn test_cache() -> Arc<Cache> {
        let reg = wafi_common::metrics::Registry::new();
        let lookups = wafi_common::metrics::IntCounterVec::new(
            wafi_common::metrics::Opts::new("test_cache_lookups", "lookups"),
            &["site", "result"],
        )
        .unwrap();
        let bytes = wafi_common::metrics::IntGauge::new("test_cache_bytes", "bytes").unwrap();
        let _ = reg.register(Box::new(lookups.clone()));
        let _ = reg.register(Box::new(bytes.clone()));
        Arc::new(Cache::new(
            &crate::config::Cache {
                max_bytes: 1 << 20,
                max_entry_bytes: 1 << 16,
                default_ttl_secs: 0,
                stale_if_error_secs: 0,
                honor_client_no_cache: false,
                lock_timeout_ms: 0,
            },
            "test",
            lookups,
            bytes,
        ))
    }

    fn make_req(uri: &str, headers: &[(&str, &str)]) -> Request {
        let mut b = http::Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::HOST, "example.test");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn normalized_cache_key_matches_purge_prefix() {
        let cache = test_cache();
        for uri in ["/a/../secret", "/%73ecret?x=1", "//secret"] {
            let resp = cache
                .serve(make_req(uri, &[]), false, |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "public, max-age=60")
                        .body(Body::from("secret-data"))
                        .unwrap()
                })
                .await;
            let _ = http_body_util::BodyExt::collect(resp.into_body()).await;
        }
        // Canonical path hits immediately before purge.
        let hit = cache
            .serve(make_req("/secret", &[]), false, |_| async {
                panic!("should hit normalized cache key");
            })
            .await;
        assert!(
            hit.headers()["cache-status"]
                .to_str()
                .unwrap()
                .contains("hit")
        );
        // Purging /secret evicts all non-canonical spellings too.
        cache.purge(Some("/secret"));
        for uri in ["/secret", "/a/../secret", "/%73ecret?x=1"] {
            let miss = cache
                .serve(make_req(uri, &[]), false, |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Body::from("fresh"))
                        .unwrap()
                })
                .await;
            assert!(
                miss.headers()["cache-status"]
                    .to_str()
                    .unwrap()
                    .contains("fwd=miss"),
                "URI {uri} survived purge"
            );
        }
    }

    #[tokio::test]
    async fn refresh_304_merges_multi_headers_evicts_private_and_updates_vary() {
        let cache = test_cache();
        // Prime an immediately stale entry (max-age=0 with ETag).
        let first = cache
            .serve(make_req("/doc", &[("x-tenant", "a")]), false, |_| async {
                http::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::ETAG, "\"v1\"")
                    .header(header::CACHE_CONTROL, "public, max-age=0")
                    .body(Body::from("body-a"))
                    .unwrap()
            })
            .await;
        let _ = http_body_util::BodyExt::collect(first.into_body()).await;

        // 304 adds Vary: X-Tenant and extends TTL.
        let reval = cache
            .serve(make_req("/doc", &[("x-tenant", "a")]), false, |_| async {
                http::Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(header::CACHE_CONTROL, "public, max-age=60")
                    .header(header::VARY, "X-Tenant")
                    .body(Body::empty())
                    .unwrap()
            })
            .await;
        assert_eq!(reval.status(), StatusCode::OK);

        // Tenant B must NOT hit Tenant A's refreshed entry after Vary updated.
        let tenant_b = cache
            .serve(make_req("/doc", &[("x-tenant", "b")]), false, |_| async {
                http::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(Body::from("body-b"))
                    .unwrap()
            })
            .await;
        assert!(
            tenant_b.headers()["cache-status"]
                .to_str()
                .unwrap()
                .contains("fwd=miss")
        );

        // Now prime a stale entry and revalidate with multi-header Cache-Control: private.
        let stale = cache
            .serve(make_req("/priv", &[]), false, |_| async {
                http::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::ETAG, "\"p1\"")
                    .header(header::CACHE_CONTROL, "public, max-age=0")
                    .body(Body::from("was-public"))
                    .unwrap()
            })
            .await;
        let _ = http_body_util::BodyExt::collect(stale.into_body()).await;

        let reval_priv = cache
            .serve(make_req("/priv", &[]), false, |_| async {
                http::Response::builder()
                    .status(StatusCode::NOT_MODIFIED)
                    .header(header::CACHE_CONTROL, "max-age=60")
                    .header(header::CACHE_CONTROL, "private")
                    .body(Body::empty())
                    .unwrap()
            })
            .await;
        assert_eq!(reval_priv.status(), StatusCode::OK);

        // Entry must have been evicted so the next caller misses.
        let after = cache
            .serve(make_req("/priv", &[]), false, |_| async {
                http::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(Body::from("now-private"))
                    .unwrap()
            })
            .await;
        assert!(
            after.headers()["cache-status"]
                .to_str()
                .unwrap()
                .contains("fwd=miss")
        );
    }

    #[tokio::test]
    async fn pass7_wave7a2_7a3_cache_key_encoding_purge_and_upgrade_bypass() {
        let k_encoded_q = Cache::cache_key("example.test", &"/a%3Fb".parse::<http::Uri>().unwrap());
        let k_real_q = Cache::cache_key("example.test", &"/a?b".parse::<http::Uri>().unwrap());
        assert_ne!(
            k_encoded_q, k_real_q,
            "percent-encoded '?' in path must not collide with real query string"
        );
        let k_pct = Cache::cache_key("example.test", &"/a%252Fb".parse::<http::Uri>().unwrap());
        let k_slash = Cache::cache_key("example.test", &"/a%2Fb".parse::<http::Uri>().unwrap());
        assert_ne!(k_pct, k_slash, "double-encoded percent must stay distinct");

        let cache = test_cache();

        // Populate /a and /b; drain bodies so tee stream commits entries.
        for path in ["/a", "/b"] {
            let req = http::Request::builder()
                .method(Method::GET)
                .uri(path)
                .header(header::HOST, "site.test")
                .body(Body::empty())
                .unwrap();
            let resp = cache
                .serve(req, false, |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "public, max-age=60")
                        .body(Body::from(path))
                        .unwrap()
                })
                .await;
            let _ = wafi_http::body::to_bytes(resp.into_body(), 1024)
                .await
                .unwrap();
        }
        cache.purge(Some("/a"));
        let check_a = cache
            .serve(
                http::Request::builder()
                    .method(Method::GET)
                    .uri("/a")
                    .header(header::HOST, "site.test")
                    .body(Body::empty())
                    .unwrap(),
                false,
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Body::from("fresh-a"))
                        .unwrap()
                },
            )
            .await;
        assert!(
            check_a.headers()["cache-status"]
                .to_str()
                .unwrap()
                .contains("fwd=miss")
        );
        let check_b = cache
            .serve(
                http::Request::builder()
                    .method(Method::GET)
                    .uri("/b")
                    .header(header::HOST, "site.test")
                    .body(Body::empty())
                    .unwrap(),
                false,
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Body::from("should-not-be-called"))
                        .unwrap()
                },
            )
            .await;
        assert!(
            check_b.headers()["cache-status"]
                .to_str()
                .unwrap()
                .contains("hit")
        );

        // Upgrade requests must never hit or populate the cache.
        let ws_req = || {
            http::Request::builder()
                .method(Method::GET)
                .uri("/ws")
                .header(header::HOST, "site.test")
                .header(header::UPGRADE, "websocket")
                .body(Body::empty())
                .unwrap()
        };
        let r1 = cache
            .serve(ws_req(), false, |_| async {
                http::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CACHE_CONTROL, "public, max-age=60")
                    .body(Body::from("v1"))
                    .unwrap()
            })
            .await;
        assert!(r1.headers().get("cache-status").is_none());
        assert_eq!(
            wafi_http::body::to_bytes(r1.into_body(), 1024)
                .await
                .unwrap()
                .as_ref(),
            b"v1"
        );
        let r2 = cache
            .serve(ws_req(), false, |_| async {
                http::Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CACHE_CONTROL, "public, max-age=60")
                    .body(Body::from("v2"))
                    .unwrap()
            })
            .await;
        assert!(r2.headers().get("cache-status").is_none());
        assert_eq!(
            wafi_http::body::to_bytes(r2.into_body(), 1024)
                .await
                .unwrap()
                .as_ref(),
            b"v2"
        );
        let normal_ws = cache
            .serve(
                http::Request::builder()
                    .method(Method::GET)
                    .uri("/ws")
                    .header(header::HOST, "site.test")
                    .body(Body::empty())
                    .unwrap(),
                false,
                |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Body::from("v3"))
                        .unwrap()
                },
            )
            .await;
        assert!(
            normal_ws.headers()["cache-status"]
                .to_str()
                .unwrap()
                .contains("fwd=miss")
        );
    }

    #[tokio::test]
    async fn pass13_cache_lock_slot_reclaimed_on_waiter_timeout() {
        let cfg = crate::config::Cache {
            max_bytes: 1024 * 1024,
            max_entry_bytes: 64 * 1024,
            default_ttl_secs: 60,
            stale_if_error_secs: 0,
            lock_timeout_ms: 25,
            honor_client_no_cache: false,
        };
        let lookups = wafi_common::metrics::IntCounterVec::new(
            wafi_common::metrics::Opts::new("cache_lock_test_lookups", "-"),
            &["site", "result"],
        )
        .unwrap();
        let bytes = wafi_common::metrics::IntGauge::new("cache_lock_test_bytes", "-").unwrap();
        let cache = Arc::new(Cache::new(&cfg, "t", lookups, bytes));
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();

        let c1 = cache.clone();
        let h1 = tokio::spawn(async move {
            let req = http::Request::builder()
                .method(Method::GET)
                .uri("/slow")
                .header(header::HOST, "site.test")
                .body(Body::empty())
                .unwrap();
            let resp = c1
                .serve(req, false, |_| async move {
                    let _ = rx.await;
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Body::from("done"))
                        .unwrap()
                })
                .await;
            let _ = wafi_http::body::to_bytes(resp.into_body(), 1024).await;
        });

        // Give h1 time to acquire the lock, then launch a waiter that times out.
        tokio::time::sleep(Duration::from_millis(10)).await;
        let c2 = cache.clone();
        let h2 = tokio::spawn(async move {
            let req = http::Request::builder()
                .method(Method::GET)
                .uri("/slow")
                .header(header::HOST, "site.test")
                .body(Body::empty())
                .unwrap();
            let resp = c2
                .serve(req, false, |_| async {
                    http::Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CACHE_CONTROL, "no-store")
                        .body(Body::from("waiter"))
                        .unwrap()
                })
                .await;
            let _ = wafi_http::body::to_bytes(resp.into_body(), 1024).await;
        });

        let _ = tx.send(());
        h1.await.unwrap();
        h2.await.unwrap();
        assert_eq!(
            cache.locks.len(),
            0,
            "collapsing lock DashMap must not leak entries after timeout/completion"
        );
    }
}
