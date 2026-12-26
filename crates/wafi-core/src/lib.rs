//! WaFi Gateway core: a reverse proxy and WAF. Listeners (HTTP/1, HTTP/2,
//! HTTP/3), TLS with automatic certificates, the XDP packet filter, the edge
//! guard (bans, policy rules, rate limits, OWASP CRS), sites (reverse proxy,
//! files) and the extension API ([`ext`]) through which authentication, the
//! LLM API and plugins are added.

pub mod acme;
pub mod admin;
pub mod admin_auth;
pub mod api;
pub mod azure;
pub mod balance;
pub mod bulkhead;
pub mod cache;
pub mod cli;
pub mod coding;
pub mod compress;
pub mod config;
pub mod crs;
pub mod dns;
pub mod edge;
pub mod ext;
pub mod filters;
pub mod forward_auth;
pub mod grpc;
pub mod guard;
#[cfg(unix)]
pub mod handoff;
pub mod http3;
/// Moved to `wafi_common` so the WAF engine can use it (`@validateSchema`).
pub use wafi_common::json_schema;
pub mod jws;
pub mod metrics;
pub mod origin;
pub mod paths;
pub mod protocols;
pub mod proxy_proto;
pub mod ratelimit;
pub mod redis;
pub mod reqlog;
pub mod rules;
pub mod runtime_guard;
pub mod security;
pub mod site_proxy;
pub mod sites;
pub mod static_files;
pub mod tcp;
pub mod trace;
pub mod udp;
pub mod upstream_auth;
pub mod upstream_pool;
pub mod upstream_tls;
pub mod waf;
pub mod x509;
#[cfg(target_os = "linux")]
pub mod xdp;

use std::sync::Arc;

use wafi_http::router::ConnectInfo;
use wafi_http::router::Router;
use wafi_http::router::{get, post, put};

use crate::config::Config;
use crate::ext::Gateway;
use crate::metrics::Metrics;
use crate::ratelimit::IpRateLimiter;
use crate::reqlog::RequestLog;
use crate::security::Security;
use crate::waf::Waf;

/// The core's state, shared by every request.
pub struct App {
    pub config: Config,
    pub ip_limiter: IpRateLimiter,
    /// Policy, bans, audit and the (reloadable) WAF.
    pub security: Arc<Security>,
    pub sites: sites::Sites,
    /// Client for side requests of proxy sites (forward_auth, token
    /// endpoints, health checks): never follows redirects, no overall
    /// timeout.
    pub proxy_client: wafi_http::client::Client,
    /// Dials the upstreams of proxied requests (without `upstream_tls`);
    /// their connections are kept per thread (`upstream_pool`).
    pub upstream: upstream_pool::Connector,
    /// Open public connections and what they are doing.
    pub connections: edge::Connections,
    /// Process-wide cap on concurrently buffered HTTP request bodies.
    pub body_budget: Arc<bulkhead::MemoryBudget>,
    /// Process-wide file descriptor admission guard across L7 + L4 listeners.
    pub fd_budget: Arc<bulkhead::FdBudget>,
    /// Process RSS memory watermark guard (cache eviction + load shedding).
    pub rss_guard: Arc<runtime_guard::RssGuard>,
    /// TTL-respecting async DNS cache with stale-while-revalidate.
    pub dns_cache: Arc<dns::CachingResolver>,
    /// Live registry of active L4 TCP listeners for admin debug introspection.
    pub tcp_registry: Arc<tcp::TcpRegistry>,
    pub metrics: Metrics,
    pub reqlog: RequestLog,
    /// General outbound client (feeds, identity providers, APIs).
    pub client: wafi_http::client::Client,
    /// Client for instance metadata (managed identity tokens).
    pub imds: wafi_http::client::Client,
    /// Distributed tracing (`[tracing]`).
    pub tracer: Option<Arc<trace::Tracer>>,
    pub admin_token: String,
    /// Signed console sessions and sign-in state.
    pub admin_sessions: admin_auth::Sessions,
}

impl App {
    pub fn new(mut config: Config, admin_token: String) -> anyhow::Result<Arc<Self>> {
        config.resolve_kinds();
        let admin_sessions = admin_auth::Sessions::open(config.security.state_dir.as_deref())?;
        let metrics = Metrics::new();
        let reqlog = match &config.request_log {
            Some(path) => RequestLog::spawn(path.clone(), metrics.log_dropped.clone())?,
            None => RequestLog::disabled(metrics.log_dropped.clone()),
        };
        let dns_resolver = Arc::new(SafeBackendDnsResolver);
        let client = wafi_http::client::Client::builder()
            .connect_timeout(config.timeouts.connect())
            .pool_idle_timeout(std::time::Duration::from_secs(90))
            .pool_max_idle_per_host(256)
            .tcp_nodelay(true)
            .no_proxy()
            .redirect(wafi_http::client::Redirect::none())
            .dns_resolver(dns_resolver.clone())
            .build()?;
        Ok(Arc::new(Self {
            ip_limiter: IpRateLimiter::new(config.edge.requests_per_minute_per_ip),
            security: Arc::new(Security::new(&config, &metrics)?),
            sites: sites::Sites::build(&config, Some(&metrics))?,
            tracer: config
                .tracing
                .as_ref()
                .map(|t| Arc::new(trace::Tracer::new(t, metrics.trace_dropped.clone()))),
            proxy_client: wafi_http::client::Client::builder()
                .connect_timeout(config.timeouts.connect())
                .pool_idle_timeout(std::time::Duration::from_secs(90))
                .tcp_nodelay(true)
                .no_proxy()
                .redirect(wafi_http::client::Redirect::none())
                .dns_resolver(dns_resolver)
                .build()?,
            imds: wafi_http::client::Client::builder()
                .no_proxy()
                .redirect(wafi_http::client::Redirect::none())
                .build()?,
            upstream: upstream_tls::default_connector_with_policy(
                config.timeouts.connect(),
                config.upstream_pool.policy(),
                config.timeouts.write_opt(),
            )?,
            connections: edge::Connections::default(),
            body_budget: bulkhead::MemoryBudget::new(
                config.edge.max_buffered_body_bytes,
                Some(metrics.body_budget_bytes.clone()),
            ),
            fd_budget: bulkhead::FdBudget::new(
                config.edge.max_open_fds,
                Some(metrics.fd_budget_used.clone()),
                Some(metrics.fd_budget_limit.clone()),
            ),
            rss_guard: runtime_guard::RssGuard::new(
                config.edge.rss_soft_limit_bytes,
                config.edge.rss_hard_limit_bytes,
                Some(metrics.process_rss_bytes.clone()),
                Some(metrics.rss_pressure_level.clone()),
                Some(metrics.rss_evictions.clone()),
                Some(metrics.rss_shed.clone()),
            ),
            dns_cache: dns::CachingResolver::system(Some(metrics.dns_lookups.clone())),
            tcp_registry: Arc::new(tcp::TcpRegistry::default()),
            config,
            metrics,
            reqlog,
            client,
            admin_sessions,
            admin_token,
        }))
    }

    /// The WAF currently in force.
    pub fn waf(&self) -> Option<Arc<Waf>> {
        self.security.waf()
    }

    /// Sample process RSS against soft/hard watermarks, evicting response
    /// caches across sites when the soft watermark is reached.
    pub fn check_rss_pressure(&self) -> runtime_guard::RssPressure {
        let (_, pressure) = self.rss_guard.sample();
        if pressure >= runtime_guard::RssPressure::Soft && self.rss_guard.should_evict(5_000) {
            let mut purged = 0usize;
            for site in self.sites.all() {
                if let Some(cache) = &site.cache {
                    cache.purge(None);
                    purged += 1;
                }
            }
            self.rss_guard.record_eviction();
            tracing::warn!(
                rss_bytes = self.rss_guard.rss_bytes(),
                ?pressure,
                purged_caches = purged,
                "RSS soft watermark reached; evicted response caches"
            );
        }
        pressure
    }

    /// Periodic housekeeping: security policy reloads and feeds, health
    /// checks, rate-limit sweeps, RSS watermark sampling.
    pub fn spawn_maintenance(self: &Arc<Self>) {
        self.security.spawn_tasks(self.client.clone());
        if let Some(tracer) = &self.tracer {
            tracer.spawn(self.client.clone());
        }
        for site in self.sites.all() {
            if site.health_check.is_some() {
                tokio::spawn(sites::health_checks(
                    self.proxy_client.clone(),
                    site,
                    self.metrics.upstream_healthy.clone(),
                ));
            }
        }
        let sweep_app = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                let Some(app) = sweep_app.upgrade() else {
                    break;
                };
                app.ip_limiter.sweep();
            }
        });
        let rss_app = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let Some(app) = rss_app.upgrade() else {
                    break;
                };
                let _ = app.check_rss_pressure();
            }
        });
    }
}

/// What a public listener serves (`edge::serve_public`).
#[derive(Clone)]
pub enum PublicService {
    /// The router, with the stages the configuration uses.
    Router(Router),
    /// The request pipeline called directly ([`serve_request`]): no stage
    /// configured, so no router (its routing, boxed service and handler
    /// futures) either.
    Direct(Arc<Gateway>),
}

impl From<Router> for PublicService {
    fn from(router: Router) -> Self {
        Self::Router(router)
    }
}

/// The public listeners' service: [`public_router`], or the pipeline
/// directly when the configuration uses none of its optional stages.
pub fn public_service(gw: Arc<Gateway>) -> PublicService {
    let (rules, compress) = stages(&gw.app.config);
    if rules || compress || gw.app.config.http3 || gw.app.tracer.is_some() {
        PublicService::Router(public_router(gw))
    } else {
        PublicService::Direct(gw)
    }
}

/// The optional per-site stages the configuration uses: site rules
/// (rewrites, redirects, CORS, response headers) and compression.
fn stages(config: &config::Config) -> (bool, bool) {
    let sites = &config.sites;
    let rules = sites.iter().any(|s| {
        !s.rewrites.is_empty()
            || !s.redirects.is_empty()
            || s.cors.is_some()
            || !s.headers.response.is_empty()
            || s.routes.iter().any(|r| !r.headers.response.is_empty())
    });
    (rules, sites.iter().any(|s| s.compress))
}

/// The request pipeline: the edge guard, then the site's handler; HSTS and
/// nosniff on every response (`rules::site_rules` sets them on its own
/// responses). Connection activity is tracked by the connection's service
/// (`edge::accept_loop`).
pub async fn serve_request(
    gw: Arc<Gateway>,
    peer: std::net::SocketAddr,
    req: wafi_http::router::Request,
) -> wafi_http::router::Response {
    serve_request_direct(gw, peer, None, req).await
}

pub(crate) async fn serve_request_direct(
    gw: Arc<Gateway>,
    peer: std::net::SocketAddr,
    peer_ip: Option<http::HeaderValue>,
    req: wafi_http::router::Request,
) -> wafi_http::router::Response {
    let mut response = guard::guarded_direct(gw, peer, peer_ip, req).await;
    security_headers(response.headers_mut());
    response
}

/// The public listener: requests pass the edge guard (bans, policy, budget,
/// authentication, WAF on headers), then go to their site by host.
pub fn public_router(gw: Arc<Gateway>) -> Router {
    let app = gw.app.clone();
    // Each stage costs every request something (a boxed future, a service
    // clone): only those the configuration uses are put in.
    let (rules, compress) = stages(&app.config);
    let handler_gw = gw.clone();
    let mut router = Router::new().fallback(
        move |ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
              req: wafi_http::router::Request| {
            serve_request(handler_gw.clone(), peer, req)
        },
    );
    if rules {
        router = router.layer(wafi_http::router::middleware::from_fn_with_state(
            gw.clone(),
            rules::site_rules,
        ));
    }
    if app.config.http3 {
        // HTTP/3 offered on the same port, for a day; not for sites with
        // client certificates (HTTP/3 does not ask for them).
        let alt_svc =
            http::HeaderValue::from_str(&format!("h3=\":{}\"; ma=86400", app.config.listen.port()))
                .ok();
        let app = app.clone();
        router = router.layer(wafi_http::router::middleware::from_fn(
            move |req: wafi_http::router::Request, next: wafi_http::router::middleware::Next| {
                let alt_svc = alt_svc.clone().filter(|_| {
                    let host = sites::request_host(&req);
                    app.sites
                        .find(host.as_deref())
                        .is_none_or(|s| s.client_certs.is_none())
                });
                async move {
                    let mut response = next.run(req).await;
                    if let Some(value) = alt_svc {
                        response.headers_mut().insert(http::header::ALT_SVC, value);
                    }
                    response
                }
            },
        ));
    }
    if compress {
        // Responses of sites with `compress`, when the client accepts it;
        // not event streams, images or tiny bodies (the default
        // predicate), nor what the upstream already compressed.
        router = router.layer(wafi_http::router::middleware::from_fn(
            |req: wafi_http::router::Request, next: wafi_http::router::Next| async move {
                let accept = req
                    .headers()
                    .get_all(http::header::ACCEPT_ENCODING)
                    .iter()
                    .fold(http::HeaderMap::new(), |mut h, v| {
                        h.append(http::header::ACCEPT_ENCODING, v.clone());
                        h
                    });
                let response = next.run(req).await;
                if response.extensions().get::<sites::Compress>().is_none() {
                    return response;
                }
                compress::response(&accept, response)
            },
        ));
    }
    if app.tracer.is_some() {
        router = router.layer(wafi_http::router::middleware::from_fn_with_state(
            app.clone(),
            trace::trace_requests,
        ));
    }
    router
}

/// Every response: HSTS and no MIME sniffing.
pub(crate) fn security_headers(headers: &mut http::HeaderMap) {
    use http::{HeaderValue, header};
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000; includeSubDomains"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}

/// The loopback admin API: the core's routes and the extensions', behind
/// the admin token.
pub fn admin_router(gw: Arc<Gateway>) -> Router {
    let mut router = Router::new()
        .route("/admin/v1/security/reload", post(admin::reload_security))
        .route("/admin/v1/security/bans", get(admin::list_bans))
        .route("/admin/v1/security/ip_sets/{name}", get(admin::ip_set))
        .route(
            "/admin/v1/security/bans/{ip}",
            put(admin::put_ban).delete(admin::delete_ban),
        )
        .route("/admin/v1/security/reputation", get(admin::reputation_top))
        .route(
            "/admin/v1/security/reputation/{ip}",
            get(admin::reputation_get).delete(admin::reputation_reset),
        )
        .route("/admin/v1/security/throttles", get(admin::list_throttles))
        .route(
            "/admin/v1/security/throttles/{ip}",
            put(admin::put_throttle).delete(admin::delete_throttle),
        )
        .route("/admin/v1/security/ja4_bans", get(admin::list_ja4_bans))
        .route(
            "/admin/v1/security/ja4_bans/{ja4}",
            put(admin::put_ja4_ban).delete(admin::delete_ja4_ban),
        )
        .route("/admin/v1/security/asn_flags", get(admin::list_asn_flags))
        .route(
            "/admin/v1/security/asn_flags/{asn}",
            put(admin::put_asn_flag).delete(admin::delete_asn_flag),
        )
        .route(
            "/admin/v1/security/under_attack",
            get(admin::get_under_attack)
                .put(admin::put_under_attack)
                .delete(admin::delete_under_attack),
        )
        .route("/admin/v1/security/enforcement", get(admin::enforcement))
        .route("/admin/v1/security/intel", get(admin::intel))
        .route("/admin/v1/security/overview", get(admin::overview))
        .route("/admin/v1/security/events", get(admin::events))
        .route(
            "/admin/v1/security/policy",
            get(admin::get_policy).post(admin::publish_policy),
        )
        .route(
            "/admin/v1/security/policy/validate",
            post(admin::validate_policy),
        )
        .route(
            "/admin/v1/security/policy/versions",
            get(admin::policy_versions),
        )
        .route(
            "/admin/v1/security/policy/versions/{version}",
            get(admin::policy_version),
        )
        .route(
            "/admin/v1/security/policy/rollback/{version}",
            post(admin::rollback_policy),
        )
        .route(
            "/admin/v1/security/policy/promote",
            post(admin::promote_policy),
        )
        .route(
            "/admin/v1/security/policy/status",
            get(admin::policy_status),
        )
        .route(
            "/admin/v1/security/rules/{rule}/promote",
            post(admin::promote_rule),
        )
        .route(
            "/admin/v1/security/patches",
            get(admin::list_patches).post(admin::put_patch),
        )
        .route(
            "/admin/v1/security/patches/{id}",
            wafi_http::router::delete(admin::delete_patch),
        )
        .route(
            "/admin/v1/security/patches/{id}/promote",
            post(admin::promote_patch),
        )
        .route("/admin/v1/security/rules/stats", get(admin::rule_stats))
        .route(
            "/admin/v1/security/waf/suggestions",
            get(admin::waf_suggestions),
        )
        .route("/admin/v1/api/inventory", get(admin::api_inventory))
        .route("/admin/v1/api/openapi", get(admin::api_openapi))
        .route(
            "/admin/v1/security/enforcement/stream",
            get(admin::enforcement_stream),
        )
        .route(
            "/admin/v1/cache",
            wafi_http::router::delete(admin::purge_cache),
        )
        .route("/admin/v1/security/geo_networks", get(admin::geo_networks))
        .route("/admin/v1/debug/upstreams", get(admin::debug_upstreams))
        .route("/admin/v1/debug/runtime", get(admin::debug_runtime))
        .route("/admin/v1/debug/tcp", get(admin::debug_tcp))
        .route("/metrics", get(admin::metrics))
        .with_state(gw.clone());
    for ext in &gw.extensions {
        if let Some(routes) = ext.admin_routes() {
            router = router.merge(routes);
        }
    }
    let mut router = router.route("/admin/v1/whoami", get(admin::whoami)).layer(
        wafi_http::router::middleware::from_fn_with_state(gw.clone(), admin::require_admin),
    );
    // The console's files and the sign-in routes are open (the files hold
    // no data; the sign-in starts and finishes there).
    router = router
        .route("/admin/ui", get(admin::ui_root))
        .route("/admin/ui/", get(admin::ui_index))
        .route("/admin/ui/app.js", get(admin::ui_script))
        .route("/admin/ui/app.css", get(admin::ui_style));
    for ext in &gw.extensions {
        if let Some(login) = ext.admin_authenticator().and_then(|a| a.login_routes()) {
            router = router.merge(login);
        }
    }
    router
}

/// Returns `true` for link-local / cloud-metadata / unspecified / multicast /
/// broadcast IPv4 addresses that outbound backend/guardrail clients must never
/// target.
pub fn is_forbidden_backend_v4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified()
        || o[0] == 0
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        // Alibaba Cloud metadata endpoint
        || o == [100, 100, 100, 200]
}

/// Returns `true` for link-local / cloud-metadata (including AWS EC2 IPv6
/// IMDSv2 `fd00:ec2::/32`) / NAT64 (`64:ff9b::/96` wrapping forbidden IPv4 and
/// `64:ff9b:1::/48`) / IPv4-mapped / IPv4-compatible / IPv4-translated
/// (`::ffff:0:0:0/96`) / 6to4 / Teredo wrapping forbidden IPv4 / unspecified /
/// multicast / deprecated site-local IPv6 addresses.
pub fn is_forbidden_backend_v6(ip: std::net::Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_backend_v4(v4);
    }
    let segs = ip.segments();
    let tail_v4 = std::net::Ipv4Addr::new(
        (segs[6] >> 8) as u8,
        segs[6] as u8,
        (segs[7] >> 8) as u8,
        segs[7] as u8,
    );
    // IPv4-compatible (`::a.b.c.d`, excluding `::` and `::1`).
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
        return is_forbidden_backend_v4(tail_v4);
    }
    // IPv4-translated / SIIT (`::ffff:0:a.b.c.d`, RFC 2765).
    if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
        return is_forbidden_backend_v4(tail_v4);
    }
    // NAT64 well-known prefix (`64:ff9b::/96`, RFC 6052).
    if segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return is_forbidden_backend_v4(tail_v4);
    }
    // NAT64 local-use prefix (`64:ff9b:1::/48`, RFC 8215 — variable embedded v4 offset).
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return true;
    }
    // 6to4 (`2002::/16`, RFC 3056) with embedded IPv4 in segments 1..3.
    if segs[0] == 0x2002 {
        let embedded = std::net::Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            segs[1] as u8,
            (segs[2] >> 8) as u8,
            segs[2] as u8,
        );
        if is_forbidden_backend_v4(embedded) {
            return true;
        }
    }
    // Teredo (`2001:0000::/32`, RFC 4380) with server IPv4 in segments 2..4 and
    // obfuscated client IPv4 in segments 6..8.
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        let server_v4 = std::net::Ipv4Addr::new(
            (segs[2] >> 8) as u8,
            segs[2] as u8,
            (segs[3] >> 8) as u8,
            segs[3] as u8,
        );
        let client_v4 = std::net::Ipv4Addr::new(
            ((segs[6] >> 8) as u8) ^ 0xff,
            (segs[6] as u8) ^ 0xff,
            ((segs[7] >> 8) as u8) ^ 0xff,
            (segs[7] as u8) ^ 0xff,
        );
        if is_forbidden_backend_v4(server_v4) || is_forbidden_backend_v4(client_v4) {
            return true;
        }
    }
    // Discard-only prefix (`100::/64`, RFC 6666).
    let is_discard = segs[0..4] == [0x0100, 0, 0, 0];
    // AWS EC2 IPv6 IMDSv2 / VPC link services (`fd00:ec2::/32`, notably `fd00:ec2::254`).
    let is_aws_ec2_imds = segs[0] == 0xfd00 && segs[1] == 0x0ec2;
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
    ip.is_unspecified()
        || ip.is_multicast()
        || is_link_local
        || is_site_local
        || is_discard
        || is_aws_ec2_imds
}

pub fn is_forbidden_backend_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_forbidden_backend_v4(v4),
        std::net::IpAddr::V6(v6) => is_forbidden_backend_v6(v6),
    }
}

pub fn is_forbidden_metadata_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.azure.internal"
            | "metadata.azure.com"
    )
}

/// Connect-time `wafi_http::client::Resolve` wrapper that rejects metadata hostnames
/// and any DNS answer containing link-local, cloud-metadata, NAT64-metadata,
/// unspecified, multicast, or broadcast IP addresses (defending against DNS
/// rebinding on outbound HTTP clients).
#[derive(Debug, Default, Clone, Copy)]
pub struct SafeBackendDnsResolver;

impl wafi_http::client::Resolve for SafeBackendDnsResolver {
    fn resolve(&self, host: &str) -> wafi_http::client::Resolving {
        let host = host.to_string();
        Box::pin(async move {
            let refuse = |kind, message: String| std::io::Error::new(kind, message);
            if is_forbidden_metadata_host(&host) {
                return Err(refuse(
                    std::io::ErrorKind::PermissionDenied,
                    format!("outbound connection to metadata host {host:?} is forbidden"),
                ));
            }
            let bare = host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(&host);
            if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
                if is_forbidden_backend_ip(ip) {
                    return Err(refuse(
                        std::io::ErrorKind::PermissionDenied,
                        format!("outbound connection to forbidden IP {ip}"),
                    ));
                }
                return Ok(vec![ip]);
            }
            let addrs: Vec<std::net::IpAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .map(|a| a.ip())
                .collect();
            if addrs.is_empty() {
                return Err(refuse(
                    std::io::ErrorKind::AddrNotAvailable,
                    format!("no DNS records for {host:?}"),
                ));
            }
            if let Some(bad) = addrs.iter().find(|ip| is_forbidden_backend_ip(**ip)) {
                return Err(refuse(
                    std::io::ErrorKind::PermissionDenied,
                    format!("outbound DNS resolution for {host:?} returned forbidden IP {bad}"),
                ));
            }
            Ok(addrs)
        })
    }
}

#[cfg(test)]
mod net_guard_tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn forbidden_backend_ip_blocks_ipv6_metadata_nat64_siit_and_tunnel_wrappings() {
        for bad in [
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.0",
            "0.1.2.3",
            "255.255.255.255",
            "224.0.0.1",
            "::",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "fd00:ec2::254",
            "fd00:ec2::253",
            "::ffff:169.254.169.254",
            "::ffff:0:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "2002:a9fe:a9fe::1",
            "2001:0:4136:e378:8000:63bf:5601:5601", // Teredo XOR of 169.254.169.254
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(is_forbidden_backend_ip(ip), "{bad} must be forbidden");
        }
        for allowed in [
            "127.0.0.1",
            "::1",
            "10.0.0.5",
            "192.168.1.10",
            "93.184.216.34",
            "64:ff9b::93.184.216.34",
            "fd12:3456:789a::1",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(!is_forbidden_backend_ip(ip), "{allowed} should be allowed");
        }
    }

    #[tokio::test]
    async fn safe_backend_dns_resolver_rejects_metadata_hostname() {
        use wafi_http::client::Resolve;
        let resolver = SafeBackendDnsResolver;
        let res = resolver.resolve("metadata.google.internal").await;
        assert!(
            res.is_err(),
            "metadata hostname must be rejected at DNS resolve time"
        );
    }
}
