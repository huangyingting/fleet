//! The extension API. The core serves `proxy` and `static` sites behind the
//! edge guard (bans, policy rules, rate limits, WAF); extensions, compiled
//! in, add:
//!
//! * site kinds (the LLM API) with their own handler and error format;
//! * authentication of requests ([`Authenticator`]);
//! * request and response filters ([`Filter`], e.g. proxy-wasm plugins);
//! * configuration keys, `[[sites]]` keys and security policy sections of
//!   their own;
//! * admin routes, background tasks, metrics and commands.
//!
//! The core fixes the order, so an extension cannot skip a security stage:
//!
//! 1. connection limits, bans (XDP, before TLS), TLS;
//! 2. host checks, policy rules and bans, the per-address budget;
//! 3. authentication (local checks: keys, JWTs; failures count toward
//!    lockouts and automatic bans);
//! 4. WAF on the request line and headers;
//! 5. `forward_auth` (an external service, so after the WAF);
//! 6. request filters;
//! 7. the site: proxy, files, or an extension's handler (WAF on the body);
//! 8. response filters.
//!
//! A product (wafi-gateway, wafi-edge) [`install`]s the modules it
//! includes before loading its configuration.

use std::any::Any;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use wafi_http::router::Request;
use http::{HeaderValue, StatusCode, header};
use wafi_http::router::{IntoResponse, Response};
use futures_util::future::BoxFuture;

use crate::App;
use crate::config::Config;
use crate::reqlog::RequestRecord;
use crate::security::RequestContext;
use crate::security::policy::Policy;
use crate::sites::Site;

/// What a module contributes before anything runs: its configuration,
/// policy sections and commands. Static; [`Module::start`] builds the
/// running [`Extension`].
pub trait Module: Sync + Send + 'static {
    fn name(&self) -> &'static str;
    /// Top-level configuration keys it owns (`keys_file`, `models`, ...).
    fn config_keys(&self) -> &'static [&'static str] {
        &[]
    }
    /// Keys it owns in `[[sites]]` tables (`auth`, `plugins`, ...).
    fn site_keys(&self) -> &'static [&'static str] {
        &[]
    }
    /// Site kinds it serves (`llm`, ...).
    fn site_kinds(&self) -> &'static [&'static str] {
        &[]
    }
    /// Security policy sections it owns (`llm`, ...).
    fn policy_sections(&self) -> &'static [&'static str] {
        &[]
    }
    /// Compile one of its policy sections; done on every policy (re)load.
    fn compile_policy(&self, section: &str, _value: toml::Value) -> anyhow::Result<PolicyPart> {
        anyhow::bail!("{} does not compile policy section {section}", self.name())
    }
    /// Check its configuration (when loading it, and for `check`).
    fn validate(&self, _config: &Config) -> anyhow::Result<()> {
        Ok(())
    }
    /// What `check` reports about it (secrets and files read, as when
    /// serving).
    fn check(&self, _config: &Config, _policy: &Policy) -> anyhow::Result<Vec<String>> {
        Ok(Vec::new())
    }
    /// Start it for a running gateway.
    fn start(&self, app: &Arc<App>) -> anyhow::Result<Arc<dyn Extension>>;
    /// A command of its own (`keys`, `guard`, ...).
    fn command(&self) -> Option<wafi_common::cli::Command> {
        None
    }
    fn run_command<'a>(
        &'a self,
        _matches: &'a wafi_common::cli::Matches,
    ) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async { anyhow::bail!("no such command") })
    }
}

/// A compiled policy section, found again with [`Policy::part`].
pub type PolicyPart = Arc<dyn Any + Send + Sync>;

/// A running extension.
pub trait Extension: Send + Sync + 'static {
    fn name(&self) -> &'static str;
    /// The handler of one of its site kinds.
    fn site_handler(&self, _kind: &str) -> Option<Arc<dyn SiteHandler>> {
        None
    }
    fn authenticator(&self) -> Option<Arc<dyn Authenticator>> {
        None
    }
    /// Filters for a site, in order.
    fn filters(&self, _site: &Site) -> anyhow::Result<Vec<Arc<dyn Filter>>> {
        Ok(Vec::new())
    }
    /// Stream filters for a TCP listener, in order.
    fn stream_filters(
        &self,
        _tcp: &crate::config::TcpProxy,
    ) -> anyhow::Result<Vec<Arc<dyn StreamFilter>>> {
        Ok(Vec::new())
    }
    /// Routes on the admin listener (behind its token).
    fn admin_routes(&self) -> Option<wafi_http::router::Router> {
        None
    }
    /// Signs operators in to the admin API (`[admin_auth]`).
    fn admin_authenticator(&self) -> Option<Arc<dyn crate::admin_auth::AdminAuthenticator>> {
        None
    }
    /// Background work (started once the gateway serves).
    fn spawn_tasks(&self) {}
    /// Called before metrics are rendered (to refresh gauges).
    fn before_metrics(&self) {}
}

/// Serves the sites of an extension's kind.
pub trait SiteHandler: Send + Sync + 'static {
    /// A request that passed the edge guard and authentication.
    fn handle(&self, site: Arc<Site>, req: Request) -> BoxFuture<'static, Response>;
    /// Every request must be authenticated (except `public_paths`).
    fn requires_auth(&self) -> bool {
        false
    }
    /// Paths open without authentication (exact, normalized).
    fn public_paths(&self) -> &[&str] {
        &[]
    }
    /// A refusal in the site's format.
    fn error_response(&self, error: &ErrorInfo<'_>) -> Response {
        text_error(error)
    }
    /// A request refused before it reached [`SiteHandler::handle`] (its
    /// log record is written by the core).
    fn refused(&self, _record: &RequestRecord) {}
}

/// A refusal, for the site to render.
#[derive(Clone, Debug)]
pub struct ErrorInfo<'a> {
    pub status: StatusCode,
    pub category: Category,
    /// Machine-readable reason (`ip_rate_limit`, `invalid_api_key`, ...).
    pub code: &'a str,
    pub message: &'a str,
    pub retry_after: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    /// Refused by policy, the WAF, or for a malformed request.
    Blocked,
    /// No or invalid credentials.
    Unauthenticated,
    RateLimited,
    /// A dependency (an identity provider, say) is down.
    Unavailable,
}

/// Plain-text refusals (web sites).
pub fn text_error(error: &ErrorInfo<'_>) -> Response {
    (
        error.status,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        error.message.to_string(),
    )
        .into_response()
}

/// A site's refusal with `Retry-After` when it has one.
pub fn render_error(handler: Option<&dyn SiteHandler>, error: &ErrorInfo<'_>) -> Response {
    let mut response = match handler {
        Some(h) => h.error_response(error),
        None => text_error(error),
    };
    if let Some(seconds) = error.retry_after
        && let Ok(v) = HeaderValue::from_str(&seconds.to_string())
    {
        response.headers_mut().insert(header::RETRY_AFTER, v);
    }
    response
}

/// Who made a request, set by an [`Authenticator`] as a request extension.
#[derive(Clone)]
pub struct Principal {
    /// Stable ID: an API key's ID, or `provider:subject`.
    pub id: String,
    /// For logs: a key's name, a user name or e-mail.
    pub name: String,
    /// The authenticator's own record (an API key's quotas, say).
    pub data: Arc<dyn Any + Send + Sync>,
}

impl Principal {
    pub fn data<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.data.downcast_ref()
    }
}

impl std::fmt::Debug for Principal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Principal")
            .field("id", &self.id)
            .field("name", &self.name)
            .finish()
    }
}

/// Headers naming the principal to upstreams; only the gateway sets them
/// (clients' are removed from every request).
pub const PRINCIPAL_HEADER: &str = "x-wafi-principal";
pub const PRINCIPAL_NAME_HEADER: &str = "x-wafi-principal-name";

pub enum AuthOutcome {
    /// The site does not authenticate this request.
    Skip,
    Allow(Principal),
    Deny(AuthDenial),
}

pub struct AuthDenial {
    pub status: StatusCode,
    pub category: Category,
    pub code: &'static str,
    pub message: &'static str,
    pub retry_after: Option<u64>,
    /// The client's fault (bad credentials): audited and counted toward an
    /// automatic ban. Not when the identity provider is down.
    pub strike: bool,
}

/// Authenticates requests before the WAF looks at them.
pub trait Authenticator: Send + Sync + 'static {
    /// Whether the site's own configuration asks for authentication (sites
    /// whose kind requires it are asked regardless). Checked first, so
    /// sites without it pay nothing.
    fn covers(&self, _site: &Site) -> bool {
        true
    }

    /// `required`: the site's kind needs a principal. The authenticator
    /// decides for other sites from their configuration.
    fn authenticate<'a>(
        &'a self,
        site: &'a Site,
        required: bool,
        ctx: &'a RequestContext,
        req: &'a mut Request,
    ) -> BoxFuture<'a, AuthOutcome>;
}

/// A request and response filter (a plugin).
pub trait Filter: Send + Sync + 'static {
    fn name(&self) -> &str;
    /// Wants the request body (buffered, up to the site's limit).
    fn wants_request_body(&self) -> bool {
        false
    }
    /// Wants the response body, chunk by chunk as it streams
    /// ([`FilterStream::response_body`]).
    fn wants_response_body(&self) -> bool {
        false
    }
    /// One request's passage through the filter.
    fn begin(&self, ctx: &FilterContext) -> anyhow::Result<Box<dyn FilterStream>>;
}

/// What a filter knows about a request besides its headers.
#[derive(Clone, Debug)]
pub struct FilterContext {
    pub request_id: String,
    pub client: std::net::SocketAddr,
    pub site: String,
    pub principal: Option<String>,
    /// The site's body limit.
    pub max_body_bytes: usize,
    /// `https` or `http`.
    pub scheme: &'static str,
}

/// Set on `parts.extensions` during [`FilterStream::request`] so filters that
/// do not buffer the request body still know accurately whether the incoming
/// stream carries a body (including HTTP/2 & HTTP/3 streams without
/// `Content-Length`).
#[derive(Clone, Copy, Debug)]
pub struct RequestHasBody(pub bool);

/// A filter's view of one request; dropped when the request ends.
pub trait FilterStream: Send {
    /// Before the site: may change the request, or answer it.
    fn request<'a>(
        &'a mut self,
        parts: &'a mut http::request::Parts,
        body: Option<&'a mut Bytes>,
    ) -> BoxFuture<'a, anyhow::Result<Option<Response>>>;
    /// After the site, its status and headers: may change them, or
    /// replace the response.
    fn response<'a>(
        &'a mut self,
        parts: &'a mut http::response::Parts,
    ) -> BoxFuture<'a, anyhow::Result<Option<Response>>>;
    /// The response body as it streams (filters that want it): a chunk in,
    /// what to send on now out. A filter holding data back returns nothing
    /// and everything it held by the call with `end` (whose chunk may be
    /// empty). An error aborts the response: its headers are already sent.
    fn response_body(&mut self, chunk: Bytes, _end: bool) -> BoxFuture<'_, anyhow::Result<Bytes>> {
        Box::pin(async move { Ok(chunk) })
    }
}

/// A filter of TCP connections (a layer-4 plugin).
pub trait StreamFilter: Send + Sync + 'static {
    fn name(&self) -> &str;
    /// One connection's passage through the filter.
    fn begin(&self, ctx: &StreamContext) -> anyhow::Result<Box<dyn StreamSession>>;
}

/// What a stream filter knows about a connection.
#[derive(Clone, Debug)]
pub struct StreamContext {
    /// The TCP listener's name.
    pub listener: String,
    pub client: std::net::SocketAddr,
    /// The address the client connected to.
    pub local: std::net::SocketAddr,
    /// The name the client asked for (TLS SNI), when known.
    pub server_name: Option<String>,
}

/// Data a stream filter lets through, and whether to close the connection.
pub struct StreamOut {
    pub data: Bytes,
    pub close: bool,
}

impl StreamOut {
    pub fn pass(data: Bytes) -> Self {
        Self { data, close: false }
    }
}

/// A filter's view of one connection; dropped when it closes.
pub trait StreamSession: Send {
    /// A new connection: false refuses it.
    fn connect(&mut self) -> BoxFuture<'_, anyhow::Result<bool>>;
    /// Data from the client (`end`: it closed its side); what goes on to
    /// the upstream now. A filter holding data back returns nothing.
    fn downstream(&mut self, data: Bytes, end: bool) -> BoxFuture<'_, anyhow::Result<StreamOut>>;
    /// Data from the upstream; what goes on to the client now.
    fn upstream(&mut self, data: Bytes, end: bool) -> BoxFuture<'_, anyhow::Result<StreamOut>>;
}

/// The product: its modules and defaults.
pub struct Product {
    /// `wafi-gateway`, `wafi-edge`.
    pub name: &'static str,
    pub about: &'static str,
    pub modules: Vec<&'static dyn Module>,
    /// Kind of sites that do not name one.
    pub default_kind: &'static str,
    /// Without any `[[sites]]`: one catch-all site of the default kind.
    pub implicit_site: bool,
}

static PRODUCT: OnceLock<Product> = OnceLock::new();

/// Register the product's modules (once, before loading configuration).
/// Later calls are ignored.
pub fn install(product: Product) {
    let _ = PRODUCT.set(product);
}

/// The installed product; the bare core when none was.
pub fn product() -> &'static Product {
    PRODUCT.get_or_init(|| Product {
        name: "wafi-core",
        about: "WaFi Gateway core",
        modules: Vec::new(),
        default_kind: crate::config::SiteKind::PROXY,
        implicit_site: false,
    })
}

pub fn modules() -> &'static [&'static dyn Module] {
    &product().modules
}

/// The site kinds served: the core's and the modules'.
pub fn known_kinds() -> Vec<&'static str> {
    let mut kinds = vec![
        crate::config::SiteKind::PROXY,
        crate::config::SiteKind::STATIC,
    ];
    for m in modules() {
        kinds.extend(m.site_kinds());
    }
    kinds
}

/// A running gateway: the core and its extensions.
pub struct Gateway {
    pub app: Arc<App>,
    pub extensions: Vec<Arc<dyn Extension>>,
    handlers: HashMap<String, Arc<dyn SiteHandler>>,
    authenticator: Option<Arc<dyn Authenticator>>,
    filters: HashMap<String, Vec<Arc<dyn Filter>>>,
    stream_filters: HashMap<String, Vec<Arc<dyn StreamFilter>>>,
}

impl Gateway {
    /// Start the installed product's modules.
    pub fn start(app: Arc<App>) -> anyhow::Result<Arc<Self>> {
        let extensions = modules()
            .iter()
            .map(|m| m.start(&app))
            .collect::<anyhow::Result<Vec<_>>>()?;
        Self::new(app, extensions)
    }

    /// A gateway with these extensions (tests, embedding).
    pub fn new(app: Arc<App>, extensions: Vec<Arc<dyn Extension>>) -> anyhow::Result<Arc<Self>> {
        let mut handlers = HashMap::new();
        let mut authenticator = None;
        for ext in &extensions {
            if let Some(a) = ext.authenticator() {
                anyhow::ensure!(
                    authenticator.is_none(),
                    "two extensions authenticate requests"
                );
                authenticator = Some(a);
            }
        }
        let mut filters = HashMap::new();
        for site in app.sites.all() {
            let kind = site.kind.as_str();
            if kind != crate::config::SiteKind::PROXY && kind != crate::config::SiteKind::STATIC {
                let handler = extensions
                    .iter()
                    .find_map(|e| e.site_handler(kind))
                    .ok_or_else(|| anyhow::anyhow!("no extension serves sites of kind {kind}"))?;
                anyhow::ensure!(
                    !handler.requires_auth() || authenticator.is_some(),
                    "sites of kind {kind} need an authentication extension"
                );
                handlers.insert(kind.to_string(), handler);
            }
            let mut chain = Vec::new();
            for ext in &extensions {
                chain.extend(ext.filters(&site)?);
            }
            if !chain.is_empty() {
                filters.insert(site.name.clone(), chain);
            }
        }
        let mut stream_filters = HashMap::new();
        for tcp in &app.config.tcp {
            let mut chain = Vec::new();
            for ext in &extensions {
                chain.extend(ext.stream_filters(tcp)?);
            }
            anyhow::ensure!(
                chain.len() == tcp.plugins.len(),
                "tcp {}: its plugins need the wasm module",
                tcp.name
            );
            stream_filters.insert(tcp.name.clone(), chain);
        }
        Ok(Arc::new(Self {
            app,
            extensions,
            handlers,
            authenticator,
            filters,
            stream_filters,
        }))
    }

    pub fn handler(&self, site: &Site) -> Option<&Arc<dyn SiteHandler>> {
        self.handlers.get(site.kind.as_str())
    }

    pub fn authenticator(&self) -> Option<&Arc<dyn Authenticator>> {
        self.authenticator.as_ref()
    }

    pub fn filters(&self, site: &Site) -> &[Arc<dyn Filter>] {
        self.filters.get(&site.name).map_or(&[], Vec::as_slice)
    }

    pub fn stream_filters(&self, listener: &str) -> &[Arc<dyn StreamFilter>] {
        self.stream_filters.get(listener).map_or(&[], Vec::as_slice)
    }

    /// The core's and the extensions' background work.
    pub fn spawn_tasks(&self) {
        self.app.spawn_maintenance();
        for ext in &self.extensions {
            ext.spawn_tasks();
        }
    }

    /// Prometheus text for `/metrics`.
    pub fn render_metrics(&self) -> String {
        for ext in &self.extensions {
            ext.before_metrics();
        }
        let mut out = self.app.metrics.render();
        if let Some(xdp) = &self.app.config.xdp {
            out.push_str(&crate::xdp::metrics(&xdp.stats_file));
        }
        out
    }
}
