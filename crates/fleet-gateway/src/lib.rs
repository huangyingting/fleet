//! Fleet gateway: OpenAI-compatible data plane in front of Spot GPU nodes.

pub mod acme;
pub mod admin;
pub mod auth;
pub mod config;
pub mod crs;
pub mod edge;
pub mod error;
pub mod forward_auth;
#[cfg(unix)]
pub mod handoff;
pub mod http3;
pub mod keys;
pub mod limits;
pub mod metrics;
pub mod nodes;
pub mod oauth;
pub mod proxy;
pub mod reqlog;
pub mod routing;
pub mod security;
pub mod site_proxy;
pub mod sites;
pub mod sse;
pub mod validate;
pub mod waf;
#[cfg(target_os = "linux")]
pub mod xdp;

use std::sync::Arc;

use axum::Router;
use axum::extract::ConnectInfo;
use axum::http::StatusCode;
use axum::routing::{get, post, put};

use crate::config::Config;
use crate::keys::KeyStore;
use crate::limits::{AuthLockoutTracker, IpRateLimiter, Limiter};
use crate::metrics::Metrics;
use crate::nodes::NodeRegistry;
use crate::reqlog::RequestLog;
use crate::routing::Router as ModelRouter;
use crate::security::Security;
use crate::waf::Waf;

pub struct App {
    pub config: Config,
    pub keys: Arc<KeyStore>,
    pub limiter: Limiter,
    pub lockout: AuthLockoutTracker,
    pub ip_limiter: IpRateLimiter,
    /// Policy, bans, audit and the (reloadable) WAF.
    pub security: Arc<Security>,
    pub router: ModelRouter,
    /// OAuth providers (including the Entra preset), when any.
    pub oauth: Option<Arc<oauth::Validator>>,
    /// Quota identities of OAuth principals, by principal ID.
    pub principals: dashmap::DashMap<String, Arc<keys::KeyEntry>>,
    /// Client for instance metadata (managed identity tokens).
    pub imds: reqwest::Client,
    pub sites: sites::Sites,
    /// Reverse-proxy client: never follows redirects, no overall timeout
    /// (downloads and event streams may be long).
    pub proxy_client: reqwest::Client,
    pub nodes: NodeRegistry,
    /// Open public connections and what they are doing.
    pub connections: edge::Connections,
    pub metrics: Metrics,
    pub reqlog: RequestLog,
    pub client: reqwest::Client,
    pub backend_key: Option<String>,
    pub admin_token: String,
}

impl App {
    pub fn new(
        config: Config,
        keys: Arc<KeyStore>,
        backend_key: Option<String>,
        admin_token: String,
    ) -> anyhow::Result<Arc<Self>> {
        let metrics = Metrics::new();
        let reqlog = match &config.request_log {
            Some(path) => RequestLog::spawn(path.clone(), metrics.log_dropped.clone())?,
            None => RequestLog::disabled(metrics.log_dropped.clone()),
        };
        let client = reqwest::Client::builder()
            .connect_timeout(config.timeouts.connect())
            .pool_idle_timeout(std::time::Duration::from_secs(90))
            .pool_max_idle_per_host(256)
            .tcp_nodelay(true)
            .no_proxy()
            .build()?;
        let app = Arc::new(Self {
            limiter: Limiter::new(config.max_concurrent_requests),
            lockout: AuthLockoutTracker::new(config.auth_lockout.clone()),
            ip_limiter: IpRateLimiter::new(config.edge.requests_per_minute_per_ip),
            security: Arc::new(Security::new(&config, &metrics)?),
            router: ModelRouter::from_config(&config)?,
            oauth: {
                let providers: Vec<oauth::Provider> = config
                    .entra
                    .iter()
                    .map(oauth::Provider::entra)
                    .chain(config.oauth.iter().map(oauth::Provider::from_config))
                    .collect();
                if providers.is_empty() {
                    None
                } else {
                    Some(oauth::Validator::new(providers, client.clone())?)
                }
            },
            principals: dashmap::DashMap::new(),
            imds: reqwest::Client::builder().no_proxy().build()?,
            sites: sites::Sites::from_config(&config),
            proxy_client: reqwest::Client::builder()
                .connect_timeout(config.timeouts.connect())
                .pool_idle_timeout(std::time::Duration::from_secs(90))
                .tcp_nodelay(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            nodes: NodeRegistry::with_static(
                config
                    .pools
                    .iter()
                    .map(|p| (p.name.clone(), p.backends.clone()))
                    .collect(),
            ),
            connections: edge::Connections::default(),
            config,
            keys,
            metrics,
            reqlog,
            client: client.clone(),
            backend_key,
            admin_token,
        });
        app.restore_node_table();
        Ok(app)
    }

    /// The WAF currently in force.
    pub fn waf(&self) -> Option<Arc<Waf>> {
        self.security.waf()
    }

    /// Load the node table saved by the previous process, if any.
    fn restore_node_table(&self) {
        let Some(path) = &self.config.node_table_file else {
            return;
        };
        let table = match std::fs::read(path) {
            Ok(raw) => serde_json::from_slice::<fleet_common::gateway::NodeTable>(&raw),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                tracing::warn!(error = %e, "could not read the saved node table");
                return;
            }
        };
        match table {
            Ok(table) => {
                let (version, count) = (table.version, table.nodes.len());
                if self.nodes.update(table).is_ok() {
                    tracing::info!(version, nodes = count, "restored the saved node table");
                }
            }
            Err(e) => tracing::warn!(error = %e, "ignoring a corrupt saved node table"),
        }
    }

    /// Periodic housekeeping (lockout sweeps, OAuth key refresh, security
    /// policy reloads and feeds).
    pub fn spawn_maintenance(self: &Arc<Self>) {
        self.security.spawn_tasks(self.client.clone());
        for site in self.sites.all() {
            if site.health_check.is_some() {
                tokio::spawn(sites::health_checks(
                    self.proxy_client.clone(),
                    site,
                    self.metrics.upstream_healthy.clone(),
                ));
            }
        }
        if let Some(oauth) = &self.oauth {
            oauth.spawn_refresher();
        }
        let app = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                app.lockout.sweep();
                app.ip_limiter.sweep();
            }
        });
    }
}

async fn not_found() -> axum::response::Response {
    error::openai_error(
        StatusCode::NOT_FOUND,
        "invalid_request_error",
        "not_found",
        "unknown endpoint",
    )
}

/// The public listener: requests are dispatched by host to the LLM API or to
/// a reverse-proxy site, after the edge guard (IP budget, WAF on headers).
pub fn public_router(app: Arc<App>) -> Router {
    let llm = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/models", get(proxy::list_models))
        .route("/v1/chat/completions", post(proxy::completions))
        .route("/v1/completions", post(proxy::completions))
        // Azure OpenAI URL styles, so Azure OpenAI SDKs work unchanged.
        .route("/openai/v1/models", get(proxy::list_models))
        .route("/openai/v1/chat/completions", post(proxy::completions))
        .route("/openai/v1/completions", post(proxy::completions))
        .route(
            "/openai/deployments/{deployment}/chat/completions",
            post(proxy::completions),
        )
        .route(
            "/openai/deployments/{deployment}/completions",
            post(proxy::completions),
        )
        .fallback(not_found)
        .layer(axum::middleware::map_response(api_headers))
        .with_state(app.clone());
    let dispatch_app = app.clone();
    Router::new()
        .fallback(
            move |ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
                  req: axum::extract::Request| {
                let app = dispatch_app.clone();
                let llm = llm.clone();
                async move { dispatch(app, llm, peer, req).await }
            },
        )
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            proxy::edge_guard,
        ))
        .layer(axum::middleware::map_response(security_headers))
        .layer(axum::middleware::map_response({
            // HTTP/3 offered on the same port, for a day.
            let alt_svc = app
                .config
                .http3
                .then(|| {
                    axum::http::HeaderValue::from_str(&format!(
                        "h3=\":{}\"; ma=86400",
                        app.config.listen.port()
                    ))
                    .ok()
                })
                .flatten();
            move |mut response: axum::response::Response| {
                let alt_svc = alt_svc.clone();
                async move {
                    if let Some(value) = alt_svc {
                        response
                            .headers_mut()
                            .insert(axum::http::header::ALT_SVC, value);
                    }
                    response
                }
            }
        }))
        .layer(
            // Responses of sites with `compress`, when the client accepts it;
            // not event streams, images or tiny bodies (the default
            // predicate), nor what the upstream already compressed.
            tower_http::compression::CompressionLayer::new()
                .no_deflate()
                .compress_when(tower_http::compression::Predicate::and(
                    tower_http::compression::predicate::DefaultPredicate::new(),
                    |_: StatusCode,
                     _: axum::http::Version,
                     _: &axum::http::HeaderMap,
                     extensions: &axum::http::Extensions| {
                        extensions.get::<Compress>().is_some()
                    },
                )),
        )
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            edge::track_requests,
        ))
}

/// Marks a response the site wants compressed.
#[derive(Clone, Copy)]
struct Compress;

async fn dispatch(
    app: Arc<App>,
    llm: Router,
    peer: std::net::SocketAddr,
    req: axum::extract::Request,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    use tower::ServiceExt;
    let host = sites::request_host(&req);
    match app.sites.find(host.as_deref()) {
        None => (StatusCode::MISDIRECTED_REQUEST, "unknown host").into_response(),
        Some(site) if site.kind != config::SiteKind::Llm => {
            let compress = site.compress;
            let mut response =
                site_proxy::handle(app, site, peer, host.unwrap_or_default(), req).await;
            if compress {
                response.extensions_mut().insert(Compress);
            }
            response
        }
        Some(_) => match llm.oneshot(req).await {
            Ok(response) => response,
            Err(never) => match never {},
        },
    }
}

/// Every response: HSTS and no MIME sniffing.
async fn security_headers(mut response: axum::response::Response) -> axum::response::Response {
    use axum::http::{HeaderValue, header};
    let headers = response.headers_mut();
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000; includeSubDomains"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

/// The JSON API is never rendered or framed by browsers. Proxied sites keep
/// whatever their applications send.
async fn api_headers(mut response: axum::response::Response) -> axum::response::Response {
    use axum::http::{HeaderValue, header};
    let headers = response.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    response
}

pub fn admin_router(app: Arc<App>) -> Router {
    Router::new()
        .route(
            "/admin/v1/nodes",
            put(admin::put_nodes).get(admin::get_nodes),
        )
        .route("/admin/v1/keys/reload", post(admin::reload_keys))
        .route("/admin/v1/security/reload", post(admin::reload_security))
        .route("/admin/v1/security/bans", get(admin::list_bans))
        .route("/admin/v1/security/ip_sets/{name}", get(admin::ip_set))
        .route(
            "/admin/v1/security/bans/{ip}",
            put(admin::put_ban).delete(admin::delete_ban),
        )
        .route("/metrics", get(admin::metrics))
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            admin::require_token,
        ))
        .with_state(app)
}
