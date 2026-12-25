//! Sites: which hostnames are served and how (reverse proxy, files, or an
//! extension's kind such as the LLM API), and the dispatch of requests to
//! them.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::{Request, StatusCode, header};
use wafi_http::router::{IntoResponse, Response};

use crate::config::{Config, SiteKind};
use crate::ext::Gateway;
use crate::waf::WafMode;

/// Serializes rare circuit-breaker ejection checks (`max_ejection_percent`)
/// across concurrent requests so two peers cannot simultaneously read
/// `already_ejected < max_ejected` and both trip past the configured cap.
static EJECTION_LOCK: Mutex<()> = Mutex::new(());

/// RAII guard for a single half-open recovery probe on an [`Upstream`].
pub struct HalfOpenPermit<'a> {
    upstream: &'a Upstream,
}

impl Drop for HalfOpenPermit<'_> {
    fn drop(&mut self) {
        self.upstream
            .half_open_probe
            .store(false, Ordering::Release);
    }
}

/// One upstream server of a proxy route, with passive health (failed
/// requests), active health (probes), optional per-upstream concurrency
/// bulkhead, EWMA latency, and slow-start recovery ramp.
pub struct Upstream {
    pub base: String,
    /// `base` parsed (None: not an http(s) URL).
    pub(crate) origin: Option<Arc<crate::upstream_pool::Origin>>,
    /// Names it in sticky-session cookies without revealing its address.
    pub id: String,
    circuit_open_until: AtomicU64,
    /// Monotonic generation incremented on every `trip()`; prevents stale
    /// in-flight responses from clearing a newer circuit trip.
    circuit_gen: AtomicU64,
    /// True while a single half-open probe is in flight after `circuit_open_until`
    /// expires, preventing thundering-herd retries against a recovering peer.
    half_open_probe: AtomicBool,
    /// Timestamp (ms since `epoch`) at which the circuit exited open state for
    /// slow-start weight ramping (`0` = not in slow start).
    recovered_at_ms: AtomicU64,
    consecutive_failures: AtomicU32,
    consecutive_5xx: AtomicU32,
    /// Exponentially weighted moving average upstream latency in microseconds.
    ewma_latency_us: AtomicU64,
    epoch: Instant,
    /// Failed its health checks.
    down: AtomicBool,
    /// Requests in flight (`least_conn`).
    pub(crate) active: AtomicUsize,
    /// Optional per-upstream concurrency bulkhead (`max_upstream_in_flight`).
    pub bulkhead: Option<Arc<crate::bulkhead::Bulkhead>>,
}

impl Upstream {
    #[cfg(test)]
    pub(crate) fn new(base: &str) -> Arc<Self> {
        Self::with_bulkhead(base, None)
    }

    pub(crate) fn with_bulkhead(
        base: &str,
        bulkhead: Option<Arc<crate::bulkhead::Bulkhead>>,
    ) -> Arc<Self> {
        use sha2::Digest;
        let base = base.trim_end_matches('/').to_string();
        let id = wafi_common::hex::encode(&sha2::Sha256::digest(base.as_bytes())[..8]);
        Arc::new(Self {
            origin: crate::upstream_pool::Origin::parse(&base).map(Arc::new),
            base,
            id,
            circuit_open_until: AtomicU64::new(0),
            circuit_gen: AtomicU64::new(0),
            half_open_probe: AtomicBool::new(false),
            recovered_at_ms: AtomicU64::new(0),
            consecutive_failures: AtomicU32::new(0),
            consecutive_5xx: AtomicU32::new(0),
            ewma_latency_us: AtomicU64::new(0),
            epoch: Instant::now(),
            down: AtomicBool::new(false),
            active: AtomicUsize::new(0),
            bulkhead,
        })
    }

    pub fn in_flight(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    pub fn ewma_latency_us(&self) -> u64 {
        self.ewma_latency_us.load(Ordering::Relaxed)
    }

    pub fn is_circuit_open(&self) -> bool {
        let until = self.circuit_open_until.load(Ordering::Acquire);
        until != 0 && (self.epoch.elapsed().as_millis() as u64) < until
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures.load(Ordering::Relaxed)
    }

    pub fn consecutive_5xx(&self) -> u32 {
        self.consecutive_5xx.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn circuit_generation(&self) -> u64 {
        self.circuit_gen.load(Ordering::Acquire)
    }

    #[inline]
    pub fn healthy(&self) -> bool {
        if self.down.load(Ordering::Relaxed) {
            return false;
        }
        let until = self.circuit_open_until.load(Ordering::Acquire);
        if until == 0 {
            return true;
        }
        if (self.epoch.elapsed().as_millis() as u64) < until {
            return false;
        }
        !self.half_open_probe.load(Ordering::Acquire)
    }

    /// Begin a request attempt to this upstream, returning its current circuit
    /// generation and (if the circuit was half-open) a guard limiting recovery
    /// probes to one concurrent request. Returns `None` when another request
    /// is already running the single half-open probe.
    pub fn try_begin_attempt(&self) -> Option<(u64, Option<HalfOpenPermit<'_>>)> {
        let until = self.circuit_open_until.load(Ordering::Acquire);
        if until == 0 {
            return Some((self.circuit_gen.load(Ordering::Acquire), None));
        }
        let now = self.epoch.elapsed().as_millis() as u64;
        if now < until {
            return Some((self.circuit_gen.load(Ordering::Acquire), None));
        }
        self.half_open_probe
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        Some((
            self.circuit_gen.load(Ordering::Acquire),
            Some(HalfOpenPermit { upstream: self }),
        ))
    }

    /// True when the upstream is healthy AND its per-upstream bulkhead (if
    /// configured) currently has spare capacity.
    #[inline]
    pub fn has_bulkhead_capacity(&self) -> bool {
        self.bulkhead.as_ref().is_none_or(|b| b.has_capacity())
    }

    /// Set by health checks.
    pub fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::Relaxed);
    }

    pub fn is_down(&self) -> bool {
        self.down.load(Ordering::Relaxed)
    }

    pub fn trip(&self, duration: Duration) {
        let now = self.epoch.elapsed().as_millis() as u64;
        let until = now.saturating_add(duration.as_millis() as u64).max(1);
        self.circuit_gen.fetch_add(1, Ordering::AcqRel);
        self.circuit_open_until.store(until, Ordering::Release);
        self.half_open_probe.store(false, Ordering::Release);
        if self.recovered_at_ms.load(Ordering::Relaxed) != 0 {
            self.recovered_at_ms.store(0, Ordering::Relaxed);
        }
    }

    /// Trip the circuit breaker only if `max_ejection_percent` permits ejecting
    /// another peer in `siblings` (serialized atomically across threads).
    pub fn trip_within_ejection_cap(
        &self,
        cfg: &crate::config::Circuit,
        siblings: &[Arc<Upstream>],
    ) -> bool {
        if cfg.max_ejection_percent < 100 && !siblings.is_empty() {
            let _guard = EJECTION_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let max_ejected = (siblings.len() * usize::from(cfg.max_ejection_percent)) / 100;
            let already_ejected = siblings
                .iter()
                .filter(|u| !std::ptr::eq(u.as_ref(), self) && (u.is_down() || u.is_circuit_open()))
                .count();
            if already_ejected >= max_ejected {
                return false;
            }
            self.trip(Duration::from_millis(cfg.open_ms));
            return true;
        }
        self.trip(Duration::from_millis(cfg.open_ms));
        true
    }

    #[inline]
    pub fn reset(&self) {
        if self.circuit_open_until.load(Ordering::Acquire) != 0 {
            self.circuit_open_until.store(0, Ordering::Release);
        }
        if self.consecutive_failures.load(Ordering::Relaxed) != 0 {
            self.consecutive_failures.store(0, Ordering::Relaxed);
        }
        if self.consecutive_5xx.load(Ordering::Relaxed) != 0 {
            self.consecutive_5xx.store(0, Ordering::Relaxed);
        }
    }

    /// Record a successful upstream response, updating EWMA latency and
    /// preserving any active slow-start recovery window. Only clears failure
    /// counters / open circuit when `observed_gen` matches the current circuit
    /// generation so stale in-flight completions never clear a newer trip.
    #[inline]
    pub fn record_success(&self, observed_gen: u64, latency_us: Option<u64>, slow_start_ms: u64) {
        if self.circuit_gen.load(Ordering::Acquire) == observed_gen {
            if self.consecutive_failures.load(Ordering::Relaxed) != 0 {
                self.consecutive_failures.store(0, Ordering::Relaxed);
            }
            if self.consecutive_5xx.load(Ordering::Relaxed) != 0 {
                self.consecutive_5xx.store(0, Ordering::Relaxed);
            }
            let prev_until = self.circuit_open_until.load(Ordering::Acquire);
            if prev_until != 0 {
                let swapped = self.circuit_open_until.swap(0, Ordering::AcqRel);
                if swapped != 0 && slow_start_ms > 0 {
                    let now = self.epoch.elapsed().as_millis() as u64;
                    if now.saturating_sub(swapped) < slow_start_ms {
                        self.recovered_at_ms
                            .store(swapped.max(1), Ordering::Relaxed);
                    }
                }
            }
        }
        if let Some(us) = latency_us {
            let sample = us.max(1);
            let prev = self.ewma_latency_us.load(Ordering::Relaxed);
            let next = if prev == 0 {
                sample
            } else {
                (prev * 3 + sample) / 4
            };
            self.ewma_latency_us.store(next, Ordering::Relaxed);
        }
    }

    /// Record a transport/timeout failure (`is_5xx = false`) or 502/503/504
    /// response (`is_5xx = true`), tripping the passive circuit breaker when
    /// the consecutive threshold is reached and `max_ejection_percent` permits.
    /// Returns `true` if this call ejected the upstream.
    pub fn record_failure(
        &self,
        cfg: &crate::config::Circuit,
        siblings: &[Arc<Upstream>],
        is_5xx: bool,
    ) -> bool {
        if is_5xx {
            if self.consecutive_failures.load(Ordering::Relaxed) != 0 {
                self.consecutive_failures.store(0, Ordering::Relaxed);
            }
            if cfg.consecutive_5xx == 0 {
                return false;
            }
            let count = self.consecutive_5xx.fetch_add(1, Ordering::Relaxed) + 1;
            if count < cfg.consecutive_5xx {
                return false;
            }
            self.consecutive_5xx.store(0, Ordering::Relaxed);
        } else {
            if self.consecutive_5xx.load(Ordering::Relaxed) != 0 {
                self.consecutive_5xx.store(0, Ordering::Relaxed);
            }
            let threshold = cfg.consecutive_failures.max(1);
            let count = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
            if count < threshold {
                return false;
            }
            self.consecutive_failures.store(0, Ordering::Relaxed);
        }

        self.trip_within_ejection_cap(cfg, siblings)
    }

    /// Slow-start traffic weight multiplier in `10..=100` percent. Returns
    /// `100` immediately when `slow_start_ms == 0` or the upstream is in steady
    /// state.
    #[inline]
    pub fn slow_start_factor(&self, slow_start_ms: u64) -> u32 {
        if slow_start_ms == 0 {
            return 100;
        }
        let until = self.circuit_open_until.load(Ordering::Relaxed);
        let start = if until != 0 {
            let now = self.epoch.elapsed().as_millis() as u64;
            if now < until {
                return 10;
            }
            let elapsed = now.saturating_sub(until);
            if elapsed >= slow_start_ms {
                return 100;
            }
            return 10 + ((elapsed * 90) / slow_start_ms) as u32;
        } else {
            self.recovered_at_ms.load(Ordering::Relaxed)
        };
        if start == 0 {
            return 100;
        }
        let elapsed = (self.epoch.elapsed().as_millis() as u64).saturating_sub(start);
        if elapsed >= slow_start_ms {
            self.recovered_at_ms.store(0, Ordering::Relaxed);
            return 100;
        }
        10 + ((elapsed * 90) / slow_start_ms) as u32
    }
}

/// A directory served as files.
pub type Files = crate::static_files::Files;

fn files(root: &std::path::Path, spa: bool) -> Files {
    Files::new(root, spa)
}

pub struct ProxyRoute {
    pub prefix: String,
    /// Upstreams get the path without the prefix.
    pub strip: bool,
    pub upstreams: Vec<Arc<Upstream>>,
    /// Instead of upstreams: files.
    pub files: Option<Files>,
    /// Credentials for the upstreams (`upstream_auth`).
    pub auth: Option<Arc<crate::upstream_auth::Credentials>>,
    /// Clients with the route's `upstream_tls` (or its own connect
    /// timeout); None: the shared ones.
    pub tls: Option<Arc<crate::upstream_tls::TlsClients>>,
    pub balancer: crate::balance::Balancer,
    pub retries: crate::config::Retries,
    /// Instead of the global first-byte timeout.
    pub first_byte: Option<Duration>,
    /// Effective idle read timeout for streaming upstream responses.
    pub idle_timeout: Option<Duration>,
    /// Effective total request/response deadline.
    pub total_timeout: Option<Duration>,
    /// Optional route/site concurrency bulkhead.
    pub bulkhead: Option<Arc<crate::bulkhead::Bulkhead>>,
    /// True when any upstream on this route has its own concurrency bulkhead.
    pub has_upstream_bulkhead: bool,
    /// The route's header changes (after the site's).
    pub headers: crate::rules::Headers,
}

#[inline]
fn needs_route_normalization(path: &str) -> bool {
    let b = path.as_bytes();
    b.contains(&b'%')
        || b.contains(&b'\\')
        || b.contains(&b';')
        || b.windows(2).any(|w| w == b"//" || w == b"/.")
}

#[inline]
fn has_path_ambiguity(path: &str) -> bool {
    let b = path.as_bytes();
    b.contains(&b'%')
        || b.contains(&b'\\')
        || b.contains(&b';')
        || b.windows(2).any(|w| w == b".." || w == b"//" || w == b"/.")
}

#[inline]
fn route_matches_prefix(norm_path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return norm_path.starts_with('/');
    }
    if prefix.ends_with('/') {
        norm_path.starts_with(prefix)
    } else {
        norm_path == prefix
            || norm_path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Re-encode any byte that is not valid raw inside an HTTP request-target path
/// (e.g., spaces decoded from `%20`, `?` from `%3F`, or `%` from `%25` during
/// normalization) so downstream origins never double-decode or confuse path
/// delimiters with query strings.
pub(crate) fn encode_uri_path_bytes(path: &str) -> String {
    let needs_encode = path.bytes().any(|b| {
        b <= 0x20
            || b >= 0x7f
            || matches!(
                b,
                b'%' | b'<' | b'>' | b'"' | b'#' | b'?' | b'{' | b'}' | b'|' | b'\\' | b'^' | b'`'
            )
    });
    if !needs_encode {
        return path.to_string();
    }
    let mut out = String::with_capacity(path.len() + 8);
    for b in path.bytes() {
        if b <= 0x20
            || b >= 0x7f
            || matches!(
                b,
                b'%' | b'<' | b'>' | b'"' | b'#' | b'?' | b'{' | b'}' | b'|' | b'\\' | b'^' | b'`'
            )
        {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        } else {
            out.push(b as char);
        }
    }
    out
}

impl ProxyRoute {
    /// The path (and query) the upstream gets for `path_and_query`, and the
    /// prefix taken off, if any. Paths containing traversal or normalization
    /// ambiguity (`..`, `..;`, `\\`, `%2e`, `%2f`, etc.) are normalized before
    /// forwarding or prefix stripping so upstream resolution matches gateway
    /// routing and policy enforcement.
    pub fn upstream_target<'a>(&self, path_and_query: &'a str) -> (Cow<'a, str>, Option<&str>) {
        let prefix = self.prefix.trim_end_matches('/');
        let (raw_path, query) = match path_and_query.find('?') {
            Some(q) => (&path_and_query[..q], Some(&path_and_query[q..])),
            None => (path_and_query, None),
        };
        let raw_matches = !prefix.is_empty() && route_matches_prefix(raw_path, prefix);
        let must_normalize =
            has_path_ambiguity(raw_path) || (self.strip && !prefix.is_empty() && !raw_matches);
        if !must_normalize {
            return match path_and_query.strip_prefix(prefix) {
                Some(rest) if self.strip && !prefix.is_empty() => {
                    let rest = if rest.starts_with('/') {
                        Cow::Borrowed(rest)
                    } else {
                        // "/api" -> "/", "/api?x" -> "/?x"
                        Cow::Owned(format!("/{rest}"))
                    };
                    (rest, Some(prefix))
                }
                _ => (Cow::Borrowed(path_and_query), None),
            };
        }
        let norm = encode_uri_path_bytes(&crate::security::policy::normalize_path(raw_path));
        if self.strip && !prefix.is_empty() && route_matches_prefix(&norm, prefix) {
            let stripped = &norm[prefix.len()..];
            let mut target = if stripped.starts_with('/') {
                stripped.to_string()
            } else {
                format!("/{stripped}")
            };
            if let Some(q) = query {
                target.push_str(q);
            }
            (Cow::Owned(target), Some(prefix))
        } else {
            let mut target = norm;
            if let Some(q) = query {
                target.push_str(q);
            }
            (Cow::Owned(target), None)
        }
    }

    /// Upstreams in the order to try (by the route's `lb`), healthy
    /// first.
    pub fn order(&self) -> Vec<Arc<Upstream>> {
        self.balancer.order(&self.upstreams, None)
    }

    /// As [`order`](Self::order), for a request (hashing, sticky sessions).
    pub fn order_for(&self, pick: &crate::balance::Pick) -> Vec<Arc<Upstream>> {
        self.balancer.order(&self.upstreams, Some(pick))
    }

    /// The first upstream to try for a request, without allocating an ordered list.
    pub fn first_for(&self, pick: &crate::balance::Pick) -> Option<Arc<Upstream>> {
        self.balancer.first(&self.upstreams, Some(pick))
    }
}

/// Pre-resolved `site_requests` counters for common HTTP statuses, eliminating
/// per-request `MetricVec::with_label_values` DashMap lookups on the hot path.
pub(crate) struct SiteRequestCounters {
    s200: wafi_common::metrics::IntCounter,
    s204: wafi_common::metrics::IntCounter,
    s301: wafi_common::metrics::IntCounter,
    s302: wafi_common::metrics::IntCounter,
    s304: wafi_common::metrics::IntCounter,
    s400: wafi_common::metrics::IntCounter,
    s403: wafi_common::metrics::IntCounter,
    s404: wafi_common::metrics::IntCounter,
    s500: wafi_common::metrics::IntCounter,
    s502: wafi_common::metrics::IntCounter,
    s503: wafi_common::metrics::IntCounter,
    s504: wafi_common::metrics::IntCounter,
}

impl SiteRequestCounters {
    fn new(vec: &wafi_common::metrics::IntCounterVec, site: &str) -> Self {
        Self {
            s200: vec.with_label_values(&[site, "200"]),
            s204: vec.with_label_values(&[site, "204"]),
            s301: vec.with_label_values(&[site, "301"]),
            s302: vec.with_label_values(&[site, "302"]),
            s304: vec.with_label_values(&[site, "304"]),
            s400: vec.with_label_values(&[site, "400"]),
            s403: vec.with_label_values(&[site, "403"]),
            s404: vec.with_label_values(&[site, "404"]),
            s500: vec.with_label_values(&[site, "500"]),
            s502: vec.with_label_values(&[site, "502"]),
            s503: vec.with_label_values(&[site, "503"]),
            s504: vec.with_label_values(&[site, "504"]),
        }
    }

    #[inline]
    fn get(&self, status: u16) -> Option<&wafi_common::metrics::IntCounter> {
        Some(match status {
            200 => &self.s200,
            204 => &self.s204,
            301 => &self.s301,
            302 => &self.s302,
            304 => &self.s304,
            400 => &self.s400,
            403 => &self.s403,
            404 => &self.s404,
            500 => &self.s500,
            502 => &self.s502,
            503 => &self.s503,
            504 => &self.s504,
            _ => return None,
        })
    }
}

pub struct Site {
    /// Name for logs and metrics: the first host, or "default".
    pub name: String,
    /// Pre-promoted `HeaderValue` for `name` when `name` is an explicit host,
    /// avoiding per-request `HeaderValue::from_str` + `promotable_even_clone`.
    pub(crate) host_header: Option<http::HeaderValue>,
    /// Pre-resolved `site_requests` counters for common status codes.
    pub(crate) request_counters: Option<SiteRequestCounters>,
    pub kind: SiteKind,
    /// None: the global WAF mode.
    pub waf: Option<WafMode>,
    pub max_body_bytes: usize,
    /// Longest prefix first.
    pub routes: Vec<ProxyRoute>,
    pub compress: bool,
    pub health_check: Option<crate::config::HealthCheck>,
    pub forward_auth: Option<crate::config::ForwardAuth>,
    /// Forwards gRPC.
    pub grpc: bool,
    /// Rewrites, redirects, header changes, CORS.
    pub rules: crate::rules::SiteRules,
    pub cache: Option<Arc<crate::cache::Cache>>,
    pub client_certs: Option<crate::config::ClientCertMode>,
    pub forward_client_cert: bool,
    /// API discovery and validation (`[sites.api]`).
    pub api: Option<Arc<crate::api::SiteApi>>,
    /// Proof of origin on upstream requests (`origin_auth`).
    pub origin_auth: Option<Arc<crate::origin::OriginAuth>>,
}

impl Site {
    #[inline]
    pub(crate) fn inc_request_status(
        &self,
        status: u16,
        fallback: &wafi_common::metrics::IntCounterVec,
    ) {
        if let Some(counters) = &self.request_counters
            && let Some(c) = counters.get(status)
        {
            c.inc();
            return;
        }
        let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        fallback
            .with_label_values(&[self.name.as_str(), code.as_str()])
            .inc();
    }

    pub fn waf_mode(&self, global: Option<WafMode>) -> WafMode {
        self.waf.or(global).unwrap_or(WafMode::Off)
    }

    pub fn route(&self, path: &str) -> Option<&ProxyRoute> {
        let norm: Cow<'_, str> = if needs_route_normalization(path) {
            Cow::Owned(crate::security::policy::normalize_path(path))
        } else {
            Cow::Borrowed(path)
        };
        self.routes
            .iter()
            .find(|r| route_matches_prefix(&norm, &r.prefix))
    }
}

pub struct Sites {
    by_host: HashMap<String, Arc<Site>>,
    default: Option<Arc<Site>>,
}

impl Sites {
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        Self::build(config, None)
    }

    /// The sites, their caches counted in `metrics`.
    pub fn build(
        config: &Config,
        metrics: Option<&crate::metrics::Metrics>,
    ) -> anyhow::Result<Self> {
        let mut by_host = HashMap::new();
        let mut default = None;
        let product = crate::ext::product();
        let sites: Vec<crate::config::Site> = if config.sites.is_empty() && product.implicit_site {
            vec![crate::config::Site {
                kind: SiteKind::new(product.default_kind),
                ..Default::default()
            }]
        } else {
            config.sites.clone()
        };
        for site in sites {
            // Routes without their own share the site's (and its tokens).
            let site_auth = site
                .upstream_auth
                .as_ref()
                .map(|a| crate::upstream_auth::Credentials::new(a).map(Arc::new))
                .transpose()?;
            let pool_policy = config.upstream_pool.policy();
            let global_write = config.timeouts.write_opt();
            let resolve_opt_ms =
                |route_v: Option<u64>, site_v: Option<u64>, global: Option<Duration>| match route_v
                    .or(site_v)
                {
                    Some(0) => None,
                    Some(ms) => Some(Duration::from_millis(ms)),
                    None => global,
                };
            // Clients for `upstream_tls`, or for a connect/write timeout of the
            // site's or route's own (merging route & site timeout fields
            // independently so overriding only `write_ms` preserves site
            // `connect_ms` and vice versa).
            let clients =
                |tls: Option<&crate::config::UpstreamTls>,
                 connect_ms: Option<u64>,
                 write_ms: Option<u64>|
                 -> anyhow::Result<Option<Arc<crate::upstream_tls::TlsClients>>> {
                    let connect = connect_ms.map(Duration::from_millis);
                    let write = write_ms.map(|ms| (ms > 0).then(|| Duration::from_millis(ms)));
                    if tls.is_none() && connect.is_none() && write.is_none() {
                        return Ok(None);
                    }
                    let tls = tls.cloned().unwrap_or_default();
                    Ok(Some(Arc::new(
                        crate::upstream_tls::TlsClients::new_with_policy(
                            &tls,
                            connect.unwrap_or(config.timeouts.connect()),
                            pool_policy,
                            write.unwrap_or(global_write),
                        )?,
                    )))
                };
            let site_connect_ms = site.timeouts.as_ref().and_then(|t| t.connect_ms);
            let site_write_ms = site.timeouts.as_ref().and_then(|t| t.write_ms);
            let site_tls = clients(site.upstream_tls.as_ref(), site_connect_ms, site_write_ms)?;
            let build_route_bulkhead = |cfg: Option<&crate::config::BulkheadConfig>| {
                cfg.filter(|b| b.max_in_flight > 0).map(|b| {
                    crate::bulkhead::Bulkhead::new(
                        b.max_in_flight,
                        Duration::from_millis(b.queue_timeout_ms),
                        b.retry_after_secs,
                        b.adaptive,
                        b.adaptive_min_limit,
                    )
                })
            };
            let site_bulkhead = build_route_bulkhead(site.bulkhead.as_ref());
            let route = |prefix: &str,
                         strip: bool,
                         upstreams: &[String],
                         route: Option<&crate::config::SiteRoute>,
                         files: Option<Files>|
             -> anyhow::Result<ProxyRoute> {
                let has_upstreams = !upstreams.is_empty();
                let auth = match route.and_then(|r| r.upstream_auth.as_ref()) {
                    Some(a) => Some(Arc::new(crate::upstream_auth::Credentials::new(a)?)),
                    None => site_auth.clone().filter(|_| has_upstreams),
                };
                let own_tls = route.and_then(|r| r.upstream_tls.as_ref());
                let own_timeouts = route.and_then(|r| r.timeouts.as_ref());
                let route_connect_ms = own_timeouts.and_then(|t| t.connect_ms);
                let route_write_ms = own_timeouts.and_then(|t| t.write_ms);
                let tls = if own_tls.is_some()
                    || route_connect_ms.is_some()
                    || route_write_ms.is_some()
                {
                    clients(
                        own_tls.or(site.upstream_tls.as_ref()),
                        route_connect_ms.or(site_connect_ms),
                        route_write_ms.or(site_write_ms),
                    )?
                } else {
                    site_tls.clone().filter(|_| has_upstreams)
                };
                let first_byte = own_timeouts
                    .and_then(|t| t.first_byte_ms)
                    .or_else(|| site.timeouts.as_ref().and_then(|t| t.first_byte_ms))
                    .map(Duration::from_millis);
                let idle_timeout = resolve_opt_ms(
                    own_timeouts.and_then(|t| t.idle_ms),
                    site.timeouts.as_ref().and_then(|t| t.idle_ms),
                    config.timeouts.idle_opt(),
                );
                let total_timeout = resolve_opt_ms(
                    own_timeouts.and_then(|t| t.total_ms),
                    site.timeouts.as_ref().and_then(|t| t.total_ms),
                    config.timeouts.total_opt(),
                );
                let own_bulkhead_cfg = route.and_then(|r| r.bulkhead.as_ref());
                let eff_bulkhead_cfg = own_bulkhead_cfg.or(site.bulkhead.as_ref());
                let bulkhead = match own_bulkhead_cfg {
                    Some(cfg) => build_route_bulkhead(Some(cfg)),
                    None => site_bulkhead.clone(),
                };
                let has_upstream_bulkhead =
                    eff_bulkhead_cfg.is_some_and(|b| b.max_upstream_in_flight > 0);
                let built_upstreams: Vec<Arc<Upstream>> = upstreams
                    .iter()
                    .map(|u| {
                        let ubh = eff_bulkhead_cfg
                            .filter(|b| b.max_upstream_in_flight > 0)
                            .map(|b| {
                                crate::bulkhead::Bulkhead::new(
                                    b.max_upstream_in_flight,
                                    Duration::from_millis(b.queue_timeout_ms),
                                    b.retry_after_secs,
                                    false,
                                    1,
                                )
                            });
                        Upstream::with_bulkhead(u, ubh)
                    })
                    .collect();
                Ok(ProxyRoute {
                    prefix: prefix.into(),
                    strip,
                    upstreams: built_upstreams,
                    files,
                    auth,
                    tls,
                    balancer: crate::balance::Balancer::new_with_slow_start(
                        route.and_then(|r| r.lb.as_ref()).or(site.lb.as_ref()),
                        upstreams.len(),
                        config.circuit.slow_start_ms,
                    ),
                    retries: route
                        .and_then(|r| r.retries.clone())
                        .or_else(|| site.retries.clone())
                        .unwrap_or_default(),
                    first_byte,
                    idle_timeout,
                    total_timeout,
                    bulkhead,
                    has_upstream_bulkhead,
                    headers: match route {
                        Some(r) => crate::rules::Headers::new(&r.headers)?,
                        None => crate::rules::Headers::default(),
                    },
                })
            };
            let mut routes: Vec<ProxyRoute> = Vec::new();
            for r in &site.routes {
                let files = r.root.as_deref().map(|root| files(root, site.spa));
                routes.push(route(
                    &r.path,
                    r.strip_prefix,
                    &r.upstreams,
                    Some(r),
                    files,
                )?);
            }
            if !site.upstreams.is_empty() {
                routes.push(route("/", false, &site.upstreams, None, None)?);
            }
            if let Some(root) = &site.root {
                routes.push(route("/", false, &[], None, Some(files(root, site.spa)))?);
            }
            routes.sort_by_key(|r| std::cmp::Reverse(r.prefix.len()));
            let name = site
                .hosts
                .first()
                .cloned()
                .unwrap_or_else(|| "default".into());
            let cache = site.cache.as_ref().map(|c| {
                let (lookups, bytes) = match metrics {
                    Some(m) => (
                        m.cache_lookups.clone(),
                        m.cache_bytes.with_label_values(&[name.as_str()]),
                    ),
                    None => (
                        wafi_common::metrics::IntCounterVec::new(
                            wafi_common::metrics::Opts::new("cache_lookups_total", "-"),
                            &["site", "result"],
                        )
                        .expect("metric"),
                        wafi_common::metrics::IntGauge::new("cache_bytes", "-").expect("metric"),
                    ),
                };
                Arc::new(crate::cache::Cache::new(c, &name, lookups, bytes))
            });
            let api = site
                .api
                .clone()
                .map(|api| crate::api::SiteApi::new(api).map(Arc::new))
                .transpose()
                .map_err(|e| e.context(format!("site {name}: api")))?;
            let origin_auth = site
                .origin_auth
                .as_ref()
                .map(|o| crate::origin::OriginAuth::new(o).map(Arc::new))
                .transpose()
                .map_err(|e| e.context(format!("site {name}: origin_auth")))?;
            let host_header = site
                .hosts
                .first()
                .and_then(|h| http::HeaderValue::from_str(h).ok())
                .inspect(|v| {
                    // Promote once so per-request clones never hit `promotable_even_clone`.
                    let _promoted = v.clone();
                });
            let request_counters =
                metrics.map(|m| SiteRequestCounters::new(&m.site_requests, &name));
            let runtime = Arc::new(Site {
                origin_auth,
                name,
                host_header,
                request_counters,
                kind: if site.kind.0.is_empty() {
                    SiteKind::new(product.default_kind)
                } else {
                    site.kind
                },
                waf: site.waf,
                max_body_bytes: site.max_body_bytes.unwrap_or(config.max_body_bytes),
                routes,
                compress: site.compress,
                health_check: site.health_check.clone(),
                forward_auth: site.forward_auth.clone(),
                grpc: site.grpc,
                rules: crate::rules::SiteRules::new(
                    &site.rewrites,
                    &site.redirects,
                    &site.headers,
                    site.cors.as_ref(),
                )?,
                cache,
                client_certs: site.client_certs,
                forward_client_cert: site.forward_client_cert,
                api,
            });
            if site.hosts.is_empty() {
                default = Some(runtime.clone());
            }
            for host in site.hosts {
                by_host.insert(host, runtime.clone());
            }
        }
        Ok(Self { by_host, default })
    }

    /// Every site once.
    pub fn all(&self) -> Vec<Arc<Site>> {
        let mut all: Vec<Arc<Site>> = Vec::new();
        for site in self.by_host.values().chain(self.default.iter()) {
            if !all.iter().any(|s| Arc::ptr_eq(s, site)) {
                all.push(site.clone());
            }
        }
        all
    }

    pub fn find(&self, host: Option<&str>) -> Option<Arc<Site>> {
        self.find_ref(host).cloned()
    }

    #[inline]
    pub fn find_ref(&self, host: Option<&str>) -> Option<&Arc<Site>> {
        if self.by_host.is_empty() {
            return self.default.as_ref();
        }
        host.and_then(|h| self.by_host.get(h))
            .or(self.default.as_ref())
    }
}

/// Active health checks of one proxy site: every upstream is probed each
/// `interval_secs`; `fails` failures in a row take it out of rotation,
/// `passes` successes bring it back. When every upstream is out, requests
/// still try them (in rotation order): checks never take a site down by
/// themselves.
pub async fn health_checks(
    client: wafi_http::client::Client,
    site: Arc<Site>,
    gauge: wafi_common::metrics::IntGaugeVec,
) {
    let Some(check) = site.health_check.clone() else {
        return;
    };
    // Each with its route's client (`upstream_tls`). Probes carry no
    // credentials: health endpoints are expected to be open.
    type Tls = Option<Arc<crate::upstream_tls::TlsClients>>;
    let upstreams: Vec<(Arc<Upstream>, Tls)> = site
        .routes
        .iter()
        .flat_map(|r| r.upstreams.iter().map(|u| (u.clone(), r.tls.clone())))
        .collect();
    let mut fails = vec![0u32; upstreams.len()];
    let mut passes = vec![0u32; upstreams.len()];
    let host = site.name.clone();
    let mut tick = tokio::time::interval(Duration::from_secs(check.interval_secs));
    loop {
        tick.tick().await;
        let probes = upstreams.iter().map(|(u, tls)| {
            let client = tls
                .as_ref()
                .map_or(client.clone(), |t| t.current().http.clone());
            let request = client
                .get(format!("{}{}", u.base, check.path))
                .header(header::HOST, host.as_str())
                .header(header::USER_AGENT, "wafi-gateway-health-check")
                .timeout(Duration::from_millis(check.timeout_ms));
            async move {
                request
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success() || r.status().is_redirection())
            }
        });
        let results = futures_util::future::join_all(probes).await;
        for (i, ok) in results.into_iter().enumerate() {
            let upstream = &upstreams[i].0;
            if ok {
                fails[i] = 0;
                passes[i] += 1;
                if upstream.is_down() && passes[i] >= check.passes {
                    upstream.set_down(false);
                    tracing::info!(site = %site.name, upstream = %upstream.base, "upstream passes its health checks again");
                }
            } else {
                passes[i] = 0;
                fails[i] += 1;
                if !upstream.is_down() && fails[i] >= check.fails {
                    upstream.set_down(true);
                    tracing::warn!(site = %site.name, upstream = %upstream.base, "upstream fails its health checks: out of rotation");
                }
            }
            gauge
                .with_label_values(&[site.name.as_str(), upstream.base.as_str()])
                .set(i64::from(!upstream.is_down()));
        }
    }
}

/// Marks a response the site wants compressed.
#[derive(Clone, Copy)]
pub struct Compress;

/// Serve a request that passed the edge guard: its site's `forward_auth`,
/// request filters, the site (proxy, files or an extension's handler), then
/// response filters.
pub async fn dispatch(
    gw: Arc<Gateway>,
    peer: std::net::SocketAddr,
    mut req: wafi_http::router::Request,
) -> Response {
    let app = gw.app.clone();
    // The edge guard found the host and the site already.
    let host = match req.extensions().get::<crate::security::RequestContext>() {
        Some(ctx) if !ctx.host.is_empty() => Some(ctx.host.clone()),
        _ => request_host(&req),
    };
    let found = req.extensions().get::<Arc<Site>>().cloned();
    let Some(site) = found.or_else(|| app.sites.find(host.as_deref())) else {
        if crate::grpc::is_grpc(req.headers()) {
            return crate::grpc::refusal(StatusCode::MISDIRECTED_REQUEST, "unknown host");
        }
        return (StatusCode::MISDIRECTED_REQUEST, "unknown host").into_response();
    };
    let host = host.unwrap_or_default();
    if let Some(resp) = crate::site_proxy::check_rss_shed(&app, &site, &req) {
        return resp;
    }
    crate::site_proxy::strip_client_connection_headers(req.headers_mut());
    let web = site.kind.is_web();
    if web
        && site.forward_auth.is_some()
        && let Some(response) = Box::pin(crate::site_proxy::forward_auth(
            &app, &site, peer, &host, &mut req,
        ))
        .await
    {
        return response;
    }
    if site.rules.has_redirects() {
        let ctx = req
            .extensions()
            .get::<crate::security::RequestContext>()
            .cloned()
            .unwrap_or_else(|| crate::guard::context(&app, peer, &req));
        if let Some(response) = crate::rules::apply_redirect(&app, &site, &ctx, &req) {
            return response;
        }
    }
    let handler = gw.handler(&site).cloned();
    let serve = {
        let (app, site) = (app.clone(), site.clone());
        move |req: wafi_http::router::Request| async move {
            match (handler, site.cache.clone()) {
                (Some(handler), _) => handler.handle(site, req).await,
                (None, Some(cache)) => {
                    // A caller the gateway, forward_auth, or mTLS authenticated:
                    // only responses meant for any caller are shared.
                    let authenticated = site.forward_auth.is_some()
                        || site.client_certs.is_some()
                        || has_verified_client_cert(&req)
                        || req.extensions().get::<crate::ext::Principal>().is_some();
                    let mut req = req;
                    prepare_cached_client_cert(&site, &mut req);
                    let rule_ctx = site.has_response_rules().then(|| {
                        crate::rules::ResponseRuleContext::capture(&app, peer, &host, &req)
                    });
                    let vary_headers =
                        crate::site_proxy::canonical_cache_headers(&app, &site, peer, &host, &req);
                    Box::pin(cache.serve_with_vary_headers(
                        req,
                        Some(vary_headers),
                        authenticated,
                        move |req| async move {
                            let mut resp =
                                crate::site_proxy::handle(app, site.clone(), peer, host, req).await;
                            if let Some(rule_ctx) = rule_ctx {
                                rule_ctx.apply(&site, &mut resp);
                            }
                            resp
                        },
                    ))
                    .await
                }
                (None, None) => crate::site_proxy::handle(app, site, peer, host, req).await,
            }
        }
    };
    let filters = gw.filters(&site);
    let mut response = if filters.is_empty() {
        serve(req).await
    } else {
        Box::pin(crate::filters::run(&app, &site, filters, peer, req, serve)).await
    };
    if web && site.compress {
        response.extensions_mut().insert(Compress);
    }
    response
}

/// Fast-path direct dispatch for requests that already passed
/// [`crate::guard::try_guard_fast`]: keeps the async state machine minimal by
/// boxing `forward_auth`, custom `SiteHandler`, cache, and WASM filter paths.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_fast(
    gw: Arc<Gateway>,
    peer: std::net::SocketAddr,
    peer_ip: Option<http::HeaderValue>,
    site: Arc<Site>,
    ip: std::net::IpAddr,
    policy: Arc<crate::security::policy::Policy>,
    mut req: wafi_http::router::Request,
) -> Response {
    if let Some(resp) = crate::site_proxy::check_rss_shed(&gw.app, &site, &req) {
        return resp;
    }
    crate::site_proxy::strip_client_connection_headers(req.headers_mut());
    let web = site.kind.is_web();
    if (web && site.forward_auth.is_some())
        || site.cache.is_some()
        || gw.handler(&site).is_some()
        || !gw.filters(&site).is_empty()
    {
        let ctx = crate::guard::context_for_fast(&gw.app, peer, ip, &site, &req);
        return Box::pin(dispatch_direct(
            gw,
            peer,
            peer_ip,
            Some(site),
            ctx,
            policy,
            req,
        ))
        .await;
    }
    let compress = web && site.compress;
    let mut response =
        crate::site_proxy::handle_fast(gw.app.clone(), site, peer, peer_ip, ip, policy, req).await;
    if compress {
        response.extensions_mut().insert(Compress);
    }
    response
}

/// Direct-pipeline dispatch bypassing `req.extensions()` lookups for
/// `Arc<Site>` and `RequestContext` on the pure reverse-proxy fast path.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn dispatch_direct(
    gw: Arc<Gateway>,
    peer: std::net::SocketAddr,
    peer_ip: Option<http::HeaderValue>,
    site: Option<Arc<Site>>,
    mut ctx: crate::security::RequestContext,
    policy: Arc<crate::security::policy::Policy>,
    mut req: wafi_http::router::Request,
) -> Response {
    let app = &gw.app;
    let Some(site) = site else {
        if crate::grpc::is_grpc(req.headers()) {
            return crate::grpc::refusal(StatusCode::MISDIRECTED_REQUEST, "unknown host");
        }
        return (StatusCode::MISDIRECTED_REQUEST, "unknown host").into_response();
    };
    if let Some(resp) = crate::site_proxy::check_rss_shed(app, &site, &req) {
        return resp;
    }
    crate::site_proxy::strip_client_connection_headers(req.headers_mut());
    let web = site.kind.is_web();
    if web && site.forward_auth.is_some() {
        crate::guard::ensure_request_id(&mut ctx);
        let host = ctx.host.clone();
        req.extensions_mut().insert(ctx.clone());
        if let Some(response) = Box::pin(crate::site_proxy::forward_auth(
            app, &site, peer, &host, &mut req,
        ))
        .await
        {
            return response;
        }
    }
    if site.rules.has_redirects()
        && let Some(response) = crate::rules::apply_redirect(app, &site, &ctx, &req)
    {
        return response;
    }
    let handler = gw.handler(&site).cloned();
    let filters = gw.filters(&site);
    if handler.is_none() && site.cache.is_none() && filters.is_empty() {
        let mut response = crate::site_proxy::handle_direct(
            gw.app.clone(),
            site.clone(),
            peer,
            peer_ip,
            ctx,
            policy,
            req,
        )
        .await;
        if web && site.compress {
            response.extensions_mut().insert(Compress);
        }
        return response;
    }
    Box::pin(dispatch_cold(gw, peer, site, ctx, handler, req)).await
}

#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
async fn dispatch_cold(
    gw: Arc<Gateway>,
    peer: std::net::SocketAddr,
    site: Arc<Site>,
    mut ctx: crate::security::RequestContext,
    handler: Option<Arc<dyn crate::ext::SiteHandler>>,
    mut req: wafi_http::router::Request,
) -> Response {
    let web = site.kind.is_web();
    let filters = gw.filters(&site);
    // Cold/optional path (custom SiteHandler, cache, or WASM filters): populate
    // ConnectInfo + request_id + extensions identically to the Router path.
    crate::guard::ensure_request_id(&mut ctx);
    let host = ctx.host.clone();
    req.extensions_mut()
        .insert(wafi_http::router::ConnectInfo(peer));
    req.extensions_mut().insert(site.clone());
    req.extensions_mut().insert(ctx);
    let app = gw.app.clone();
    let serve = {
        let (app, site) = (app.clone(), site.clone());
        move |req: wafi_http::router::Request| async move {
            match (handler, site.cache.clone()) {
                (Some(handler), _) => handler.handle(site, req).await,
                (None, Some(cache)) => {
                    let authenticated = site.forward_auth.is_some()
                        || site.client_certs.is_some()
                        || has_verified_client_cert(&req)
                        || req.extensions().get::<crate::ext::Principal>().is_some();
                    let mut req = req;
                    prepare_cached_client_cert(&site, &mut req);
                    let rule_ctx = site.has_response_rules().then(|| {
                        crate::rules::ResponseRuleContext::capture(&app, peer, &host, &req)
                    });
                    let vary_headers =
                        crate::site_proxy::canonical_cache_headers(&app, &site, peer, &host, &req);
                    Box::pin(cache.serve_with_vary_headers(
                        req,
                        Some(vary_headers),
                        authenticated,
                        move |req| async move {
                            let mut resp =
                                crate::site_proxy::handle(app, site.clone(), peer, host, req).await;
                            if let Some(rule_ctx) = rule_ctx {
                                rule_ctx.apply(&site, &mut resp);
                            }
                            resp
                        },
                    ))
                    .await
                }
                (None, None) => crate::site_proxy::handle(app, site, peer, host, req).await,
            }
        }
    };
    let mut response = if filters.is_empty() {
        serve(req).await
    } else {
        Box::pin(crate::filters::run(&app, &site, filters, peer, req, serve)).await
    };
    if web && site.compress {
        response.extensions_mut().insert(Compress);
    }
    response
}

fn has_verified_client_cert(req: &wafi_http::router::Request) -> bool {
    req.extensions()
        .get::<Arc<crate::edge::TlsInfo>>()
        .and_then(|t| t.client_cert.as_ref())
        .is_some()
}

impl Site {
    pub(crate) fn has_response_rules(&self) -> bool {
        !self.rules.headers.response.is_empty()
            || self.rules.cors.is_some()
            || self.routes.iter().any(|r| !r.headers.response.is_empty())
    }
}

/// Replace any client-supplied `Client-Cert` / `Client-Cert-Chain` headers with
/// the verified TLS client certificate before `Cache::serve` clones request
/// headers for `Vary` matching, preventing spoofed or missing `Vary: Client-Cert`
/// cache keys.
fn prepare_cached_client_cert(site: &Site, req: &mut wafi_http::router::Request) {
    let cert = if site.forward_client_cert {
        req.extensions()
            .get::<Arc<crate::edge::TlsInfo>>()
            .and_then(|t| t.client_cert.as_ref())
            .map(|c| c.rfc9440())
    } else {
        None
    };
    let headers = req.headers_mut();
    headers.remove("client-cert");
    headers.remove("client-cert-chain");
    if let Some((leaf, chain)) = cert {
        headers.insert(http::HeaderName::from_static("client-cert"), leaf);
        if let Some(chain) = chain {
            headers.insert(http::HeaderName::from_static("client-cert-chain"), chain);
        }
    }
}

/// Host of a request (HTTP/2 authority or Host header), lower case, no port,
/// borrowing directly from the request without allocation when already clean.
#[inline]
pub fn request_host_cow<B>(req: &Request<B>) -> Option<std::borrow::Cow<'_, str>> {
    use std::borrow::Cow;
    let raw = req.uri().host().or_else(|| {
        req.headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
    })?;
    if raw.starts_with('[') {
        return Some(match raw.find(']') {
            Some(end) => {
                let slice = &raw[..=end];
                if slice.bytes().any(|b| b.is_ascii_uppercase()) {
                    Cow::Owned(slice.to_ascii_lowercase())
                } else {
                    Cow::Borrowed(slice)
                }
            }
            None => Cow::Owned(format!("{}]", raw.to_ascii_lowercase())),
        });
    }
    let host = raw.rsplit_once(':').map_or(raw, |(h, _)| h);
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        Some(Cow::Owned(host.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(host))
    }
}

/// Host of a request (HTTP/2 authority or Host header), lower case, no port.
pub fn request_host<B>(req: &Request<B>) -> Option<String> {
    request_host_cow(req).map(std::borrow::Cow::into_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Site as SiteConfig, SiteRoute};

    fn config() -> Config {
        Config {
            sites: vec![
                SiteConfig {
                    hosts: vec!["llm.example.com".into()],
                    kind: SiteKind::new("llm"),
                    upstreams: vec![],
                    routes: vec![],
                    waf: None,
                    max_body_bytes: None,
                    ..Default::default()
                },
                SiteConfig {
                    hosts: vec!["app.example.com".into()],
                    kind: SiteKind::proxy(),
                    upstreams: vec!["http://root".into()],
                    routes: vec![SiteRoute {
                        path: "/api/".into(),
                        upstreams: vec!["http://api1".into(), "http://api2".into()],
                        ..Default::default()
                    }],
                    waf: Some(WafMode::Detect),
                    max_body_bytes: Some(10),
                    ..Default::default()
                },
            ],
            ..Config::default()
        }
    }

    #[test]
    fn finds_sites_by_host_and_routes_by_longest_prefix() {
        let sites = Sites::from_config(&config()).unwrap();
        assert!(
            sites.find(Some("unknown.example.com")).is_none(),
            "no default site configured"
        );
        let app = sites.find(Some("app.example.com")).unwrap();
        assert_eq!(app.route("/api/users").unwrap().prefix, "/api/");
        assert_eq!(app.route("/index.html").unwrap().prefix, "/");
        assert_eq!(app.waf_mode(Some(WafMode::Block)), WafMode::Detect);
        assert_eq!(
            sites.find(Some("llm.example.com")).unwrap().kind,
            SiteKind::new("llm")
        );
    }

    #[test]
    fn round_robin_prefers_healthy_upstreams() {
        let sites = Sites::from_config(&config()).unwrap();
        let app = sites.find(Some("app.example.com")).unwrap();
        let route = app.route("/api/x").unwrap();
        let first: Vec<String> = (0..4).map(|_| route.order()[0].base.clone()).collect();
        assert_eq!(
            first,
            ["http://api1", "http://api2", "http://api1", "http://api2"]
        );
        route.upstreams[0].trip(Duration::from_secs(60));
        for _ in 0..4 {
            assert_eq!(route.order()[0].base, "http://api2");
        }
    }

    #[test]
    fn host_parsing() {
        let req = |host: &str| {
            Request::builder()
                .uri("/")
                .header(header::HOST, host)
                .body(())
                .unwrap()
        };
        assert_eq!(
            request_host(&req("App.Example.com:8443")).unwrap(),
            "app.example.com"
        );
        assert_eq!(request_host(&req("[::1]:443")).unwrap(), "[::1]");
        let h2 = Request::builder()
            .uri("https://llm.example.com/v1/models")
            .body(())
            .unwrap();
        assert_eq!(request_host(&h2).unwrap(), "llm.example.com");
    }

    #[test]
    fn without_sites_the_bare_core_serves_nothing() {
        // Products with an implicit site (wafi-gateway: the LLM API) get one
        // catch-all site; the bare core has none.
        let sites = Sites::from_config(&Config::default()).unwrap();
        assert!(sites.find(Some("anything")).is_none());
    }

    #[test]
    fn circuit_generation_prevents_stale_success_clearing_trip_and_limits_half_open() {
        let u = Upstream::new("http://u1");
        let stale_gen = u.circuit_generation();
        u.trip(Duration::from_millis(60));
        assert!(u.is_circuit_open());

        // Stale in-flight success from before the trip must NOT clear the open circuit.
        u.record_success(stale_gen, Some(100), 0);
        assert!(u.is_circuit_open());

        // Wait for open window to expire -> only 1 concurrent half-open probe allowed.
        std::thread::sleep(Duration::from_millis(75));
        let (probe_gen, guard) = u.try_begin_attempt().expect("first half-open probe");
        assert!(guard.is_some());
        assert!(
            !u.healthy(),
            "peer with active half-open probe stays out of general pool"
        );
        assert!(
            u.try_begin_attempt().is_none(),
            "second concurrent probe rejected"
        );

        u.record_success(probe_gen, Some(50), 0);
        drop(guard);
        assert!(u.healthy());
    }

    #[test]
    fn record_failure_resets_opposite_counter_on_interleaved_errors() {
        let u = Upstream::new("http://u1");
        let cfg = crate::config::Circuit {
            open_ms: 10_000,
            consecutive_failures: 2,
            consecutive_5xx: 2,
            max_ejection_percent: 100,
            slow_start_ms: 0,
        };
        let siblings = vec![u.clone()];
        assert!(!u.record_failure(&cfg, &siblings, false));
        assert_eq!(u.consecutive_failures(), 1);
        assert!(!u.record_failure(&cfg, &siblings, true));
        assert_eq!(u.consecutive_failures(), 0);
        assert_eq!(u.consecutive_5xx(), 1);
        assert!(!u.record_failure(&cfg, &siblings, false));
        assert_eq!(u.consecutive_5xx(), 0);
        assert_eq!(u.consecutive_failures(), 1);
        assert!(!u.is_circuit_open());
    }

    #[test]
    fn pass3_alert5_site_route_and_upstream_target_normalize_ambiguous_paths() {
        let mut cfg = Config::default();
        cfg.sites.push(SiteConfig {
            hosts: vec!["app.example.com".into()],
            kind: SiteKind::proxy(),
            routes: vec![
                SiteRoute {
                    path: "/admin".into(),
                    upstreams: vec!["http://admin".into()],
                    strip_prefix: true,
                    ..SiteRoute::default()
                },
                SiteRoute {
                    path: "/".into(),
                    upstreams: vec!["http://web".into()],
                    ..SiteRoute::default()
                },
            ],
            ..SiteConfig::default()
        });
        let sites = Sites::from_config(&cfg).unwrap();
        let app = sites.find(Some("app.example.com")).unwrap();

        // Encoded prefix, double slashes, dot-segments, and path-parameter traversal
        // must route to `/admin`, NOT fall through to `/`.
        for bypass in [
            "/%61dmin/users",
            "//admin/users",
            "/public/../admin/users",
            "/public/..;/admin/users",
            "/admin",
            "/admin/",
        ] {
            let r = app.route(bypass).expect("route");
            assert_eq!(
                r.prefix, "/admin",
                "bypass path `{bypass}` must match /admin"
            );
        }

        // Segment boundary: `/administrator` must NOT match `/admin`.
        let other = app.route("/administrator").expect("route");
        assert_eq!(other.prefix, "/");

        // `upstream_target` normalizes traversal and percent-encoded segments before
        // stripping prefix or joining to upstream base path.
        let admin_route = app.route("/admin").unwrap();
        assert_eq!(
            admin_route.upstream_target("/%61dmin/users?x=1").0,
            "/users?x=1"
        );

        // `/admin/../secret` normalizes to `/secret`, so it routes to `/` not `/admin`!
        let r2 = app.route("/admin/../secret").unwrap();
        assert_eq!(r2.prefix, "/");
        assert_eq!(r2.upstream_target("/admin/../secret").0, "/secret");

        let r3 = app.route("/admin/%2e%2e/secret").unwrap();
        assert_eq!(r3.prefix, "/");
        assert_eq!(r3.upstream_target("/admin/%2e%2e/secret").0, "/secret");

        // Clean paths with benign percent-encoding keep exact encoding.
        assert_eq!(
            admin_route.upstream_target("/admin/hello%20world?q=1").0,
            "/hello%20world?q=1"
        );
        // Encoded prefix + benign space keeps valid URI encoding after normalization.
        assert_eq!(
            admin_route.upstream_target("/%61dmin/hello%20world?q=1").0,
            "/hello%20world?q=1"
        );
    }
}
