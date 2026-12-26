//! Gateway configuration (`/etc/wafi/gateway.toml`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, ensure};
use serde::Deserialize;
use toml::Spanned;
use toml::de::{DeTable, DeValue};

use crate::waf::WafMode;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Public listener (HTTPS when `[tls]` is configured).
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// TLS termination; plain HTTP when absent (local development only).
    pub tls: Option<Tls>,
    /// Optional plain-HTTP listener (usually :80) that redirects to HTTPS.
    pub http_redirect_listen: Option<SocketAddr>,
    /// Admin API and Prometheus metrics; keep on loopback.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: SocketAddr,
    pub admin_token_file: PathBuf,
    /// JSON-lines request log; disabled when absent.
    pub request_log: Option<PathBuf>,
    /// Trust `X-Forwarded-For` from loopback peers (a local proxy). Off
    /// when the gateway terminates client connections itself.
    #[serde(default)]
    pub trust_loopback_forwarded_for: bool,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub circuit: Circuit,
    #[serde(default)]
    pub upstream_pool: UpstreamPoolConfig,
    #[serde(default)]
    pub edge: Edge,
    /// Embedded OWASP CRS evaluation; disabled when absent.
    pub waf: Option<crate::waf::WafConfig>,
    /// Security policy (rules, IP sets, geography, bans, CRS tuning), audit
    /// log and state.
    #[serde(default)]
    pub security: SecurityConfig,
    /// Hostnames served and what each serves. Without sites, one LLM site
    /// answers every host.
    #[serde(default)]
    pub sites: Vec<Site>,
    /// The kernel packet filter run by `wafi-gateway xdp run` (a separate,
    /// privileged process).
    pub xdp: Option<Xdp>,
    /// Also serve HTTP/3 (QUIC) on UDP at the `listen` address; needs
    /// `[tls]` and the UDP port open. Responses advertise it (Alt-Svc).
    #[serde(default)]
    pub http3: bool,
    /// Layer-4 proxies: TCP listeners forwarding connections (databases,
    /// MQTT, any TLS service by name).
    #[serde(default)]
    pub tcp: Vec<TcpProxy>,
    /// UDP proxies: datagrams forwarded to upstreams, replies sent back
    /// (DNS, games, VoIP).
    #[serde(default)]
    pub udp: Vec<UdpProxy>,
    /// Watch the network link for floods that fill it.
    pub volumetric: Option<crate::security::volumetric::VolumetricConfig>,
    /// Client certificates (mutual TLS) for sites and TCP proxies that ask
    /// for them: the CAs they must chain to.
    pub client_certs: Option<ClientCerts>,
    /// Distributed tracing (OpenTelemetry, exported over OTLP/HTTP).
    pub tracing: Option<Tracing>,
    /// Top-level settings of extension modules (`keys_file`, `models`,
    /// ...), by key; each module reads its own (see [`Config::section`]).
    #[serde(skip)]
    pub ext: Sections,
}

/// What a site serves: `proxy` (upstream servers), `static` (files), or a
/// kind an extension adds (`llm`). Sites that name none get the product's
/// default kind.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Deserialize)]
#[serde(transparent)]
pub struct SiteKind(pub String);

impl SiteKind {
    pub const PROXY: &'static str = "proxy";
    pub const STATIC: &'static str = "static";

    pub fn new(kind: &str) -> Self {
        Self(kind.to_string())
    }
    pub fn proxy() -> Self {
        Self::new(Self::PROXY)
    }
    pub fn static_files() -> Self {
        Self::new(Self::STATIC)
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// Served by the core (proxy or files), as opposed to an extension.
    /// A site naming no kind has the product's default.
    pub fn is_web(&self) -> bool {
        let kind = if self.0.is_empty() {
            crate::ext::product().default_kind
        } else {
            &self.0
        };
        kind == Self::PROXY || kind == Self::STATIC
    }
}

impl PartialEq<&str> for SiteKind {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl std::fmt::Display for SiteKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// Hostnames (exact, lower case). Empty: the default site.
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub kind: SiteKind,
    /// Proxy sites: upstreams for paths without a more specific route.
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// Proxy and static sites: path-prefix routes (longest prefix wins).
    #[serde(default)]
    pub routes: Vec<SiteRoute>,
    /// Overrides the global WAF mode for this site.
    pub waf: Option<WafMode>,
    /// Overrides the global body limit for this site.
    pub max_body_bytes: Option<usize>,
    /// Static sites: the directory served (and for paths without a more
    /// specific route).
    pub root: Option<PathBuf>,
    /// Static files: unknown paths get `index.html` (single-page apps).
    #[serde(default)]
    pub spa: bool,
    /// Compress responses (zstd, br, gzip, as the client accepts) that
    /// arrive uncompressed. Off by default, as in Caddy and nginx: a page
    /// mixing secrets with reflected input can leak through compressed
    /// sizes (BREACH).
    #[serde(default)]
    pub compress: bool,
    /// Proxy sites: probe every upstream; failing ones get no traffic.
    pub health_check: Option<HealthCheck>,
    /// Proxy sites: forward gRPC (HTTP/2 to upstreams, streaming both
    /// ways, trailers). Messages are not WAF-inspected (binary protobuf);
    /// each is limited to `max_body_bytes`.
    #[serde(default)]
    pub grpc: bool,
    /// Proxy and static sites: an external service authorizes every
    /// request first.
    pub forward_auth: Option<ForwardAuth>,
    /// Proxy sites: the credentials the gateway presents to the upstreams
    /// (routes may set their own).
    pub upstream_auth: Option<UpstreamAuth>,
    /// Proxy sites: TLS to `https://` upstreams (client certificate,
    /// trusted CAs); routes may set their own.
    pub upstream_tls: Option<UpstreamTls>,
    /// Headers set, added or removed on requests (to upstreams) and
    /// responses; routes add their own.
    #[serde(default)]
    pub headers: HeaderRules,
    /// Cross-origin requests from browsers (CORS).
    pub cors: Option<Cors>,
    /// Redirects, in order; the first that matches answers.
    #[serde(default)]
    pub redirects: Vec<Redirect>,
    /// Path rewrites, in order, before anything else sees the request.
    #[serde(default)]
    pub rewrites: Vec<Rewrite>,
    /// Proxy sites: how upstreams are chosen; routes may set their own.
    pub lb: Option<LoadBalancing>,
    /// Proxy sites: when a request goes to another upstream.
    pub retries: Option<Retries>,
    /// Proxy sites: instead of the global `[timeouts]`.
    pub timeouts: Option<RouteTimeouts>,
    /// Proxy sites: per-site and per-upstream concurrency bulkhead isolation.
    pub bulkhead: Option<BulkheadConfig>,
    /// Proxy sites: responses kept in memory and served again (RFC 9111).
    pub cache: Option<Cache>,
    /// Ask TLS clients for a certificate (`[client_certs]`): `required`
    /// refuses requests without one.
    pub client_certs: Option<ClientCertMode>,
    /// Proxy sites: pass the client certificate to the upstream in
    /// `Client-Cert` and `Client-Cert-Chain` (RFC 9440).
    #[serde(default)]
    pub forward_client_cert: bool,
    /// API discovery and validation against an OpenAPI description.
    pub api: Option<crate::api::ApiConfig>,
    /// Prove to the upstream that requests came through WaFi.
    pub origin_auth: Option<crate::origin::OriginAuthConfig>,
    /// Settings of extension modules in this site (`auth`, `plugins`, ...);
    /// read with [`Config::site_section`].
    #[serde(skip)]
    pub ext: BTreeMap<String, Spanned<DeValue<'static>>>,
}

/// An authentication service (Authelia, Authentik, oauth2-proxy, ...)
/// asked about every request, as Caddy's `forward_auth`, Traefik's
/// ForwardAuth or nginx's `auth_request`: it gets a GET with the request's
/// headers plus `X-Forwarded-Method`, `-Uri`, `-Host`, `-Proto`, `-For`. A
/// 2xx lets the request through, with `copy_headers` from its answer; any
/// other answer (a login redirect, 401, 403) goes to the client as is.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardAuth {
    pub url: String,
    /// Headers of the service's answer passed to the upstream (the
    /// signed-in user, say). Clients cannot send them themselves.
    #[serde(default)]
    pub copy_headers: Vec<String>,
    /// Paths that need no authentication (and their subpaths).
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    #[serde(default = "default_forward_auth_timeout")]
    pub timeout_ms: u64,
}

fn default_forward_auth_timeout() -> u64 {
    5_000
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteRoute {
    pub path: String,
    /// Upstream servers, or
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// a directory of files.
    pub root: Option<PathBuf>,
    /// Take `path` off the request path before proxying (`/api/users` ->
    /// `/users`), as Caddy's `handle_path`; the upstream gets the prefix in
    /// `X-Forwarded-Prefix`. Files routes always strip it.
    #[serde(default)]
    pub strip_prefix: bool,
    /// Instead of the site's `upstream_auth`.
    pub upstream_auth: Option<UpstreamAuth>,
    /// Instead of the site's `upstream_tls`.
    pub upstream_tls: Option<UpstreamTls>,
    /// After the site's.
    #[serde(default)]
    pub headers: HeaderRules,
    /// Instead of the site's.
    pub lb: Option<LoadBalancing>,
    pub retries: Option<Retries>,
    pub timeouts: Option<RouteTimeouts>,
    /// Instead of the site's `bulkhead`.
    pub bulkhead: Option<BulkheadConfig>,
}

/// Header changes: `set` replaces, `add` appends, `default` sets when
/// absent, `remove` deletes. Values may hold placeholders: `{client_ip}`,
/// `{host}`, `{method}`, `{path}`, `{query}`, `{uri}`, `{scheme}`,
/// `{request_id}`, `{trace_id}`, `{principal}`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HeaderOps {
    #[serde(default)]
    pub set: BTreeMap<String, String>,
    #[serde(default)]
    pub add: BTreeMap<String, String>,
    #[serde(default)]
    pub default: BTreeMap<String, String>,
    #[serde(default)]
    pub remove: Vec<String>,
}

impl HeaderOps {
    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
            && self.add.is_empty()
            && self.default.is_empty()
            && self.remove.is_empty()
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HeaderRules {
    /// Proxy sites: on the request to the upstream.
    #[serde(default)]
    pub request: HeaderOps,
    /// On the response to the client (refusals included).
    #[serde(default)]
    pub response: HeaderOps,
}

/// CORS (the Fetch standard): preflights answered by the gateway, and the
/// `Access-Control-*` headers on responses to allowed origins.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Cors {
    /// `https://app.example.com`, `https://*.example.com` (any subdomain),
    /// or `*`.
    pub allow_origins: Vec<String>,
    #[serde(default = "default_cors_methods")]
    pub allow_methods: Vec<String>,
    /// Request headers allowed; `*` (the default) allows those a preflight
    /// asks for.
    #[serde(default = "default_cors_headers")]
    pub allow_headers: Vec<String>,
    /// Response headers scripts may read.
    #[serde(default)]
    pub expose_headers: Vec<String>,
    /// Cookies and credentials (not with `*` origins).
    #[serde(default)]
    pub allow_credentials: bool,
    /// How long browsers keep a preflight's answer.
    #[serde(default = "default_cors_max_age")]
    pub max_age_secs: u64,
}

fn default_cors_methods() -> Vec<String> {
    ["GET", "HEAD", "POST"].map(String::from).to_vec()
}

fn default_cors_headers() -> Vec<String> {
    vec!["*".into()]
}

fn default_cors_max_age() -> u64 {
    600
}

/// Which request paths a redirect or rewrite applies to: `path` (exact,
/// or a prefix ending in `*`) or `regex` (captures as `$1`...).
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Redirect {
    pub path: Option<String>,
    pub regex: Option<String>,
    /// Where to: a path or an absolute URL, with `$1`... and placeholders
    /// (`{path}`, `{query}`, `{uri}`, `{host}`). The query is kept unless
    /// `to` has one.
    pub to: String,
    /// 301, 302 (default), 303, 307 or 308.
    #[serde(default = "default_redirect_status")]
    pub status: u16,
}

fn default_redirect_status() -> u16 {
    302
}

/// An internal rewrite of the path (and query): the request goes on as if
/// it had been for `to`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rewrite {
    pub path: Option<String>,
    pub regex: Option<String>,
    pub to: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LbPolicy {
    /// In turn, by weight (smooth weighted round robin, as nginx).
    #[default]
    RoundRobin,
    /// The fewest requests in flight relative to weight.
    LeastConn,
    /// At random, by weight.
    Random,
    /// The first healthy one, in the order listed (failover).
    First,
    /// By client address (consistent: rendezvous hashing).
    IpHash,
    /// By a request header's value (consistent); round robin without it.
    Header,
    /// Sticky sessions: a cookie names the upstream a client was given.
    Cookie,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LoadBalancing {
    #[serde(default)]
    pub policy: LbPolicy,
    /// One per upstream, in order (default 1 each).
    #[serde(default)]
    pub weights: Vec<u32>,
    /// `header`: the header hashed.
    pub header: Option<String>,
    /// `cookie`: its name (default `wafi_upstream`).
    pub cookie: Option<String>,
    /// `cookie`: lifetime; a session cookie by default.
    pub cookie_max_age_secs: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RetryOn {
    /// The upstream could not be reached (nothing was sent).
    ConnectFailure,
    /// No response headers within the first-byte timeout.
    Timeout,
    #[serde(rename = "5xx")]
    Status5xx,
    #[serde(rename = "502")]
    Status502,
    #[serde(rename = "503")]
    Status503,
    #[serde(rename = "504")]
    Status504,
}

/// Retries go to the next upstream (the same one when there is one), for
/// requests whose body can be sent again. Methods that are not idempotent
/// (POST, PATCH) are retried only when nothing was sent, unless
/// `non_idempotent` (as nginx's `proxy_next_upstream`).
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Retries {
    /// Attempts in all (default: one per upstream); 1 means no retries.
    pub tries: Option<usize>,
    #[serde(default = "default_retry_on")]
    pub on: Vec<RetryOn>,
    #[serde(default)]
    pub non_idempotent: bool,
}

impl Default for Retries {
    fn default() -> Self {
        Self {
            tries: None,
            on: default_retry_on(),
            non_idempotent: false,
        }
    }
}

fn default_retry_on() -> Vec<RetryOn> {
    vec![
        RetryOn::ConnectFailure,
        RetryOn::Timeout,
        RetryOn::Status502,
        RetryOn::Status503,
        RetryOn::Status504,
    ]
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RouteTimeouts {
    pub connect_ms: Option<u64>,
    /// Until the response headers.
    pub first_byte_ms: Option<u64>,
    /// Longest silence between response stream chunks (`Some(0)` disables).
    pub idle_ms: Option<u64>,
    /// Hard wall-clock deadline for the entire request/response (`Some(0)` disables).
    pub total_ms: Option<u64>,
    /// Maximum time allowed to write the upstream request body (`Some(0)` disables).
    pub write_ms: Option<u64>,
}

/// Concurrency bulkhead and optional adaptive concurrency limiter isolating
/// slow or overloaded upstreams from healthy sibling sites on the same gateway.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BulkheadConfig {
    /// Maximum concurrent in-flight requests allowed for this site/route
    /// (`0` = unlimited).
    pub max_in_flight: usize,
    /// Maximum concurrent in-flight requests allowed per individual upstream
    /// (`0` = unlimited).
    pub max_upstream_in_flight: usize,
    /// Wait up to this many milliseconds for a bulkhead slot before shedding
    /// with `503 Service Unavailable` (`0` = fail immediately).
    pub queue_timeout_ms: u64,
    /// Value emitted in `Retry-After` on `503` bulkhead shedding.
    pub retry_after_secs: u64,
    /// Enable Gradient2 / Little's Law adaptive concurrency limiting bounded
    /// by `[adaptive_min_limit, max_in_flight]` when `max_in_flight > 0`.
    pub adaptive: bool,
    /// Minimum concurrency floor when `adaptive = true`.
    pub adaptive_min_limit: usize,
}

impl Default for BulkheadConfig {
    fn default() -> Self {
        Self {
            max_in_flight: 0,
            max_upstream_in_flight: 0,
            queue_timeout_ms: 0,
            retry_after_secs: 1,
            adaptive: false,
            adaptive_min_limit: 4,
        }
    }
}

/// An in-memory HTTP cache (RFC 9111) for a proxy site.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Cache {
    /// Memory for the site's entries (those least likely to be used again,
    /// approximately least recently used, go first).
    #[serde(default = "default_cache_bytes")]
    pub max_bytes: u64,
    /// Larger responses are not kept.
    #[serde(default = "default_cache_entry_bytes")]
    pub max_entry_bytes: usize,
    /// For 200 responses that say nothing of freshness (nginx's
    /// `proxy_cache_valid`); 0: only what the upstream allows.
    #[serde(default)]
    pub default_ttl_secs: u64,
    /// A stale response served when the upstream fails (beyond what its
    /// `stale-if-error` allows).
    #[serde(default)]
    pub stale_if_error_secs: u64,
    /// Concurrent misses for one entry: one goes upstream, the others wait
    /// for its response (up to this long), as nginx's `proxy_cache_lock`.
    #[serde(default = "default_cache_lock")]
    pub lock_timeout_ms: u64,
    /// Honour clients' `Cache-Control: no-cache` (off, as nginx and
    /// Varnish: clients could otherwise send every request upstream).
    #[serde(default)]
    pub honor_client_no_cache: bool,
}

fn default_cache_bytes() -> u64 {
    256 << 20
}

fn default_cache_entry_bytes() -> usize {
    8 << 20
}

fn default_cache_lock() -> u64 {
    5_000
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClientCertMode {
    Required,
    Optional,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClientCerts {
    /// CA certificates (PEM) client certificates must chain to.
    pub ca_file: PathBuf,
    /// Revocation lists (PEM).
    #[serde(default)]
    pub crl_files: Vec<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Tracing {
    /// OTLP/HTTP traces endpoint (`http://collector:4318/v1/traces`).
    pub endpoint: String,
    /// Sent with each export (an API key, say).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_service_name")]
    pub service_name: String,
    /// Share of new traces recorded (0 to 1).
    #[serde(default = "default_sample_ratio")]
    pub sample_ratio: f64,
    /// Continue the client's trace (`traceparent`), keeping its sampling
    /// decision; else every request starts a trace.
    #[serde(default = "default_true")]
    pub accept_incoming: bool,
}

fn default_service_name() -> String {
    "wafi-gateway".into()
}

fn default_sample_ratio() -> f64 {
    1.0
}

/// Credentials the gateway sends to upstreams, in place of whatever the
/// client sent in that header (Envoy's credential injector, nginx's
/// `proxy_set_header Authorization`). Secrets come from files, re-read when
/// they change.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum UpstreamAuth {
    /// A static key or token.
    ApiKey {
        key_file: PathBuf,
        /// The header it goes in.
        #[serde(default = "default_credential_header")]
        header: String,
        /// Put before the key with a space; `Bearer` by default in
        /// `Authorization`, nothing elsewhere. `""` for the bare key.
        scheme: Option<String>,
    },
    /// OAuth 2.0 client credentials grant (RFC 6749 §4.4): the gateway gets
    /// an access token from `token_url`, caches it, renews it before it
    /// expires, and sends it as `Authorization: Bearer`.
    Oauth {
        token_url: String,
        client_id: String,
        /// `client_secret_basic` and `client_secret_post`.
        client_secret_file: Option<PathBuf>,
        /// Space-separated scopes.
        scope: Option<String>,
        /// More form parameters of the token request (`audience` for
        /// Auth0, `resource` for Entra v1 endpoints, ...).
        #[serde(default)]
        params: BTreeMap<String, String>,
        /// How the client authenticates to the token endpoint:
        /// `client_secret_basic` (HTTP Basic, the RFC's default),
        /// `client_secret_post` (in the form), or `private_key_jwt` (a JWT
        /// signed with `private_key_file`, RFC 7523; no shared secret).
        #[serde(default)]
        client_auth: ClientAuth,
        /// `private_key_jwt`: the signing key (PEM: PKCS#8, PKCS#1 RSA or
        /// SEC1 EC), re-read when it changes.
        private_key_file: Option<PathBuf>,
        /// `private_key_jwt`: the key's certificate; its thumbprints go in
        /// the JWT header (`x5t`, `x5t#S256`), as Microsoft Entra ID needs.
        certificate_file: Option<PathBuf>,
        /// `private_key_jwt`: `kid` in the JWT header.
        key_id: Option<String>,
        /// `private_key_jwt`: RS256 (RSA keys), ES256 (P-256), ES384
        /// (P-384) or EdDSA (Ed25519) by default; PS256 and others on
        /// request.
        signing_alg: Option<String>,
        /// `private_key_jwt`: the JWT's audience; the token endpoint by
        /// default (Auth0 wants its issuer URL).
        assertion_audience: Option<String>,
        /// Sender-constrained tokens (DPoP, RFC 9449): each token is bound
        /// to a key of the gateway, and every request carries a proof
        /// signed with it, so a stolen token is useless elsewhere.
        #[serde(default)]
        dpop: bool,
    },
    /// An Entra token of the VM's managed identity for `resource` (Azure
    /// services, apps behind Entra), as `Authorization: Bearer`.
    ManagedIdentity {
        resource: String,
        /// A user-assigned identity.
        client_id: Option<String>,
    },
}

/// `upstream_tls` of a TCP proxy: on or off, or with settings.
#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(untagged)]
pub enum TcpUpstreamTls {
    On(bool),
    With(UpstreamTls),
}

impl Default for TcpUpstreamTls {
    fn default() -> Self {
        Self::On(false)
    }
}

impl UpstreamTls {
    fn check(&self) -> anyhow::Result<()> {
        ensure!(
            self.cert_file.is_some() == self.key_file.is_some(),
            "upstream_tls: cert_file and key_file go together"
        );
        ensure!(
            self.cert_file.is_some() || self.ca_file.is_some(),
            "upstream_tls: set cert_file and key_file, ca_file, or both"
        );
        for file in [&self.cert_file, &self.key_file, &self.ca_file]
            .into_iter()
            .flatten()
        {
            ensure!(
                file.is_file(),
                "upstream_tls: {} is not a file",
                file.display()
            );
        }
        Ok(())
    }
}

impl TcpUpstreamTls {
    pub fn enabled(&self) -> bool {
        matches!(self, Self::On(true) | Self::With(_))
    }

    pub fn settings(&self) -> Option<&UpstreamTls> {
        match self {
            Self::With(tls) => Some(tls),
            Self::On(_) => None,
        }
    }
}

fn default_credential_header() -> String {
    "authorization".into()
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuth {
    #[default]
    ClientSecretBasic,
    ClientSecretPost,
    PrivateKeyJwt,
}

/// Algorithms `private_key_jwt` signs with.
pub const SIGNING_ALGS: &[&str] = &[
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA",
];

/// TLS to `https://` upstreams beyond the defaults (the system's roots, no
/// client certificate): nginx's `proxy_ssl_certificate` and
/// `proxy_ssl_trusted_certificate`, Caddy's `tls_client_auth` and
/// `tls_trusted_ca_certs`. Read at start and on reload.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTls {
    /// Client certificate (PEM, with its chain) and key (mutual TLS).
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    /// CA certificates (PEM) trusted for the upstreams' certificates,
    /// instead of the system's roots (a private CA).
    pub ca_file: Option<PathBuf>,
}

/// A UDP listener forwarding datagrams to upstreams.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UdpProxy {
    /// Names it in logs and metrics.
    pub name: String,
    pub listen: SocketAddr,
    /// `host:port`, in turn for new sessions.
    pub upstreams: Vec<String>,
    /// A session ends after this long without a datagram either way.
    #[serde(default = "default_udp_idle")]
    pub idle_timeout_secs: u64,
    #[serde(default = "default_udp_sessions")]
    pub max_sessions: usize,
    /// Sessions one source may hold (IPv6: per /64): forged sources cannot
    /// take every session, nor one client all of them.
    #[serde(default = "default_udp_sessions_per_source")]
    pub max_sessions_per_source: usize,
    /// Datagrams per second from one source (IPv6: per /64); 0: no limit.
    #[serde(default)]
    pub packets_per_second_per_source: u32,
    /// Sources allowed (addresses, CIDR); everyone when empty.
    #[serde(default)]
    pub allow: Vec<String>,
}

fn default_udp_idle() -> u64 {
    60
}
fn default_udp_sessions() -> usize {
    100_000
}
fn default_udp_sessions_per_source() -> usize {
    64
}

/// A TCP listener forwarding connections to upstreams (layer 4).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpProxy {
    /// Names it in logs, metrics and hand-overs.
    pub name: String,
    pub listen: SocketAddr,
    /// `host:port`, in turn (round robin; the next when one refuses).
    #[serde(default)]
    pub upstreams: Vec<String>,
    #[serde(default)]
    pub tls: TcpTls,
    /// `tls = "terminate"`: the names its certificate covers (from ACME,
    /// as for sites).
    #[serde(default)]
    pub hosts: Vec<String>,
    /// `tls = "passthrough"`: upstreams by the name the client asks for
    /// (SNI; `*.example.com` matches one label); others go to `upstreams`.
    #[serde(default)]
    pub routes: BTreeMap<String, Vec<String>>,
    /// Connect to upstreams with TLS: `true` (checked against the
    /// system's roots), or the settings of sites' `upstream_tls` (client
    /// certificate, private CA).
    #[serde(default)]
    pub upstream_tls: TcpUpstreamTls,
    /// Send upstreams a PROXY protocol v2 header with the client address.
    #[serde(default)]
    pub proxy_protocol: bool,
    /// Accept an inbound PROXY protocol v1/v2 header from `edge.trusted_proxies`
    /// to recover the real client IP before allowlist, ban, SNI, or TLS stages.
    #[serde(default)]
    pub accept_proxy_protocol: bool,
    /// Load-balancing policy across TCP upstreams (`round_robin`, `least_conn`,
    /// `ip_hash`, `first`). `least_conn` is recommended for long-lived DB/SSH.
    #[serde(default)]
    pub lb: TcpLbPolicy,
    /// `tls = "terminate"`: clients must present a certificate of
    /// `[client_certs]`.
    #[serde(default)]
    pub require_client_cert: bool,
    /// Clients allowed (addresses, CIDR); everyone when empty. Bans apply
    /// either way.
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default = "default_tcp_connections")]
    pub max_connections: usize,
    #[serde(default = "default_tcp_connections_per_ip")]
    pub max_connections_per_ip: usize,
    /// Per-upstream active connection bulkhead (`0` = unlimited). When one
    /// upstream reaches this cap, new connections spill to an idle peer.
    #[serde(default)]
    pub max_upstream_connections: usize,
    /// Per-IP new connection rate limit per minute (`0` = unlimited). Protects
    /// DB/SSH backends against connection storms and brute-force floods.
    #[serde(default)]
    pub connections_per_minute_per_ip: u32,
    #[serde(default = "default_tcp_connect_timeout")]
    pub connect_timeout_ms: u64,
    /// Maximum time to wait for a single write chunk to flush (`0` = disabled).
    /// Prevents slow-read clients or stalled upstreams from pinning sessions.
    #[serde(default = "default_tcp_write_timeout")]
    pub write_timeout_ms: u64,
    /// Silence in both directions after which a connection is closed.
    #[serde(default = "default_tcp_idle")]
    pub idle_timeout_secs: u64,
    /// Hard wall-clock cap on a single TCP session (`0` = unlimited). Defeats
    /// trickle keepalives and forces periodic re-authentication when needed.
    #[serde(default)]
    pub max_session_secs: u64,
    /// TCP keepalive idle probe interval on both client and upstream sockets
    /// (`0` = disabled). Reaps half-open dead peers promptly.
    #[serde(default = "default_tcp_keepalive")]
    pub tcp_keepalive_secs: u64,
    /// Linux `TCP_USER_TIMEOUT` on client and upstream sockets (`0` = disabled).
    #[serde(default = "default_tcp_user_timeout")]
    pub tcp_user_timeout_ms: u64,
    /// Passive circuit-breaker ejection window after consecutive upstream
    /// connect failures (`0` = disabled).
    #[serde(default = "default_tcp_circuit_open")]
    pub circuit_open_ms: u64,
    /// Consecutive connect failures required to eject a TCP upstream.
    #[serde(default = "default_tcp_circuit_failures")]
    pub circuit_consecutive_failures: u32,
    /// Per-direction relay buffer size in bytes (clamped to 4 KiB..256 KiB).
    #[serde(default = "default_tcp_relay_buffer")]
    pub relay_buffer_bytes: usize,
    /// After a reload or stop, how long open connections may go on.
    #[serde(default = "default_tcp_drain")]
    pub drain_secs: u64,
    /// Protocol-aware L4.5 engine (`raw`, `postgres`, `mysql`, `redis`, `ssh`).
    /// `raw` (default) adds zero inspection overhead.
    #[serde(default)]
    pub protocol: TcpProtocol,
    /// Policy rules, allowlists, blocked commands, and slow-command thresholds
    /// applied when `protocol != "raw"`.
    #[serde(default)]
    pub protocol_policy: ProtocolPolicy,
    /// Stream filters (proxy-wasm plugins), in order.
    #[serde(default)]
    pub plugins: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpProtocol {
    #[default]
    Raw,
    Postgres,
    Mysql,
    Redis,
    Ssh,
}

impl TcpProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Postgres => "postgres",
            Self::Mysql => "mysql",
            Self::Redis => "redis",
            Self::Ssh => "ssh",
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolPolicy {
    /// Allowed database usernames (empty = allow all). Applies to Postgres/MySQL.
    #[serde(default)]
    pub allowed_users: Vec<String>,
    /// Allowed database/schema names (empty = allow all). Applies to Postgres/MySQL.
    #[serde(default)]
    pub allowed_databases: Vec<String>,
    /// Blocked commands or leading SQL verbs (case-insensitive), e.g.
    /// `["FLUSHALL", "CONFIG", "KEYS"]` for Redis or `["DROP", "TRUNCATE"]`
    /// for Postgres/MySQL.
    #[serde(default)]
    pub blocked_commands: Vec<String>,
    /// Read-only enforcement: blocks mutating SQL verbs (Postgres/MySQL) or
    /// mutating Redis commands while keeping the client session usable.
    #[serde(default)]
    pub read_only: bool,
    /// Slow query/command threshold in milliseconds (`0` = disabled).
    #[serde(default)]
    pub slow_command_ms: u64,
    /// Maximum failed AUTH responses per Redis session before closing (`0` = unlimited).
    #[serde(default)]
    pub max_auth_failures: u32,
    /// PostgreSQL: reply `'N'` to client `SSLRequest` packets so the client
    /// proceeds with a cleartext `StartupMessage` inside the gateway tunnel,
    /// enabling full database routing and SQL policy inspection. Automatically
    /// enforced whenever any policy (`allowed_users`, `allowed_databases`,
    /// `read_only`, `blocked_commands`) or `tcp.routes` entry is configured.
    #[serde(default)]
    pub postgres_reject_ssl: bool,
    /// SSH: require `SSH-2.0-` client banner prefix (rejects SSH-1.x / malformed).
    #[serde(default = "default_true")]
    pub ssh_require_v2: bool,
    /// SSH: allowed client banner substrings (empty = allow all SSH-2.0 clients).
    #[serde(default)]
    pub ssh_allowed_clients: Vec<String>,
    /// SSH: blocked client banner substrings (case-insensitive).
    #[serde(default)]
    pub ssh_blocked_clients: Vec<String>,
    /// SSH: timeout in milliseconds to receive the client banner line.
    #[serde(default = "default_ssh_banner_timeout_ms")]
    pub ssh_banner_timeout_ms: u64,
    /// SSH: tarpit delay in milliseconds before closing a rejected SSH client (`0` = immediate).
    #[serde(default)]
    pub ssh_tarpit_ms: u64,
}

impl Default for ProtocolPolicy {
    fn default() -> Self {
        Self {
            allowed_users: Vec::new(),
            allowed_databases: Vec::new(),
            blocked_commands: Vec::new(),
            read_only: false,
            slow_command_ms: 0,
            max_auth_failures: 0,
            postgres_reject_ssl: false,
            ssh_require_v2: true,
            ssh_allowed_clients: Vec::new(),
            ssh_blocked_clients: Vec::new(),
            ssh_banner_timeout_ms: default_ssh_banner_timeout_ms(),
            ssh_tarpit_ms: 0,
        }
    }
}

fn default_ssh_banner_timeout_ms() -> u64 {
    5_000
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpLbPolicy {
    #[default]
    RoundRobin,
    LeastConn,
    IpHash,
    First,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpTls {
    /// Bytes as they come.
    #[default]
    None,
    /// The gateway terminates TLS (its certificates) and forwards plain
    /// bytes (or TLS again with `upstream_tls`).
    Terminate,
    /// TLS passes through untouched, routed by the name in the
    /// ClientHello.
    Passthrough,
}

fn default_tcp_connections() -> usize {
    10_000
}
fn default_tcp_connections_per_ip() -> usize {
    100
}
fn default_tcp_connect_timeout() -> u64 {
    5_000
}
fn default_tcp_write_timeout() -> u64 {
    30_000
}
fn default_tcp_idle() -> u64 {
    600
}
fn default_tcp_keepalive() -> u64 {
    60
}
fn default_tcp_user_timeout() -> u64 {
    30_000
}
fn default_tcp_circuit_open() -> u64 {
    10_000
}
fn default_tcp_circuit_failures() -> u32 {
    3
}
fn default_tcp_relay_buffer() -> usize {
    32 * 1024
}
fn default_tcp_drain() -> u64 {
    60
}

/// `host:port` (IPv6 hosts in brackets) with a port.
pub fn host_port(spec: &str) -> Option<(&str, u16)> {
    let (host, port) = spec.rsplit_once(':')?;
    let port = port.parse().ok()?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    (!host.is_empty()).then_some((host, port))
}

/// Active health checks of a proxy site's upstreams.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheck {
    /// Requested with GET on every upstream.
    #[serde(default = "default_health_path")]
    pub path: String,
    #[serde(default = "default_health_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_health_timeout")]
    pub timeout_ms: u64,
    /// Consecutive failures that take an upstream out.
    #[serde(default = "default_health_count")]
    pub fails: u32,
    /// Consecutive successes that bring it back.
    #[serde(default = "default_health_count")]
    pub passes: u32,
}

fn default_health_path() -> String {
    "/".into()
}
fn default_health_interval() -> u64 {
    10
}
fn default_health_timeout() -> u64 {
    2_000
}
fn default_health_count() -> u32 {
    2
}

/// XDP guard: drops banned and block-listed sources and SYN floods in the
/// network driver, before the kernel's TCP stack or the gateway see them.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Xdp {
    /// Network interface carrying the public traffic (e.g. eth0).
    pub interface: String,
    /// native (in the driver), generic (in the kernel stack; any device),
    /// or auto: native when the driver supports it.
    #[serde(default)]
    pub mode: XdpAttach,
    /// New TCP connections (SYNs) per second per source (IPv6: per /64);
    /// 0 turns the limit off.
    #[serde(default = "default_syn_per_second")]
    pub syn_per_second: u32,
    /// SYNs a source may send at once beyond the rate.
    #[serde(default = "default_syn_burst")]
    pub syn_burst: u32,
    /// `[ip_sets]` of the security policy dropped outright (e.g. Spamhaus
    /// DROP). The gateway's bans always are.
    #[serde(default)]
    pub deny_ip_sets: Vec<String>,
    /// Sources never dropped (operators, monitoring); `edge.trusted_proxies`
    /// are added.
    #[serde(default)]
    pub allow: Vec<String>,
    /// How often bans and IP sets are copied into the kernel.
    #[serde(default = "default_xdp_sync")]
    pub sync_secs: u64,
    /// Drop TCP SYNs to ports the gateway does not listen on (`listen`,
    /// `http_redirect_listen`, `[[tcp]]`, `open_ports`): scans and floods
    /// of random ports never reach the stack. Replies to the gateway's own
    /// connections are not SYNs, and pass.
    #[serde(default)]
    pub drop_closed_ports: bool,
    /// More ports open to new connections (SSH, say).
    #[serde(default)]
    pub open_ports: Vec<u16>,
    /// While a listener's SYN queue is full (a SYN flood, spoofed sources
    /// included), answer SYNs with SYN cookies in the driver.
    #[serde(default = "default_true")]
    pub syn_cookies: bool,
    /// QUIC handshake packets per second per source to the HTTP/3 port
    /// (with `http3`); 0 turns the limit off.
    #[serde(default = "default_quic_per_second")]
    pub quic_per_second: u32,
    #[serde(default = "default_quic_burst")]
    pub quic_burst: u32,
    /// Datagrams per second per source to the `[[udp]]` proxies' ports; 0
    /// turns the limit off.
    #[serde(default)]
    pub udp_per_second: u32,
    #[serde(default = "default_quic_burst")]
    pub udp_burst: u32,
    /// Countries (ISO codes) dropped outright, from the security policy's
    /// `[geo]` databases.
    #[serde(default)]
    pub deny_countries: Vec<String>,
    /// Networks (AS numbers) dropped outright.
    #[serde(default)]
    pub deny_asns: Vec<u32>,
    /// Where the guard's counters are written, for the gateway's metrics.
    #[serde(default = "default_xdp_stats")]
    pub stats_file: PathBuf,
}

fn default_quic_per_second() -> u32 {
    50
}

fn default_quic_burst() -> u32 {
    100
}

fn default_xdp_stats() -> PathBuf {
    "/run/wafi-xdp/stats.json".into()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XdpAttach {
    #[default]
    Auto,
    Native,
    Generic,
}

fn default_syn_per_second() -> u32 {
    50
}
fn default_syn_burst() -> u32 {
    100
}
fn default_xdp_sync() -> u64 {
    2
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, tag = "mode", rename_all = "snake_case")]
pub enum Tls {
    /// Certificates from an ACME CA (Let's Encrypt by default). Every
    /// site's hostnames get their own certificate; `domains` adds one more
    /// (for the default site; `*.example.com` needs DNS-01).
    Acme {
        #[serde(default)]
        domains: Vec<String>,
        contact: Option<String>,
        cache_dir: PathBuf,
        /// false uses the Let's Encrypt staging directory.
        #[serde(default = "default_true")]
        production: bool,
        /// A different ACME CA (e.g. a private one); overrides `production`.
        directory_url: Option<String>,
        /// PEM CA bundle trusted for `directory_url` (private CAs).
        directory_ca_file: Option<PathBuf>,
        /// How the CA checks control of a name: tls-alpn-01 (on the HTTPS
        /// port), http-01 (needs `http_redirect_listen` on port 80) or
        /// dns-01 (a TXT record through `dns`; wildcards, and hosts the CA
        /// cannot reach).
        #[serde(default)]
        challenge: AcmeChallenge,
        /// The DNS provider for dns-01.
        dns: Option<Box<DnsProvider>>,
        /// Resolvers that must see the TXT record before the CA is asked to
        /// check it (host:port); the system's by default.
        #[serde(default)]
        dns_resolvers: Vec<String>,
        #[serde(default = "default_dns_propagation")]
        dns_propagation_timeout_secs: u64,
        /// Certificates issued during the TLS handshake for names not known
        /// in advance (customers' own domains, say), as Caddy's on-demand
        /// TLS.
        on_demand: Option<OnDemandTls>,
    },
    /// Certificate and key from PEM files.
    Files {
        cert_file: PathBuf,
        key_file: PathBuf,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
pub enum AcmeChallenge {
    #[default]
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01,
    #[serde(rename = "http-01")]
    Http01,
    #[serde(rename = "dns-01")]
    Dns01,
}

/// Where dns-01 TXT records are written.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, tag = "provider", rename_all = "snake_case")]
pub enum DnsProvider {
    /// An Azure DNS zone, with the VM's managed identity (DNS Zone
    /// Contributor on the zone) or a bearer token file.
    Azure {
        subscription: String,
        resource_group: String,
        zone: String,
        /// A user-assigned identity's client ID.
        managed_identity_client_id: Option<String>,
        /// A bearer token instead of the managed identity.
        token_file: Option<PathBuf>,
        /// Overridable for tests and sovereign clouds.
        management_url: Option<String>,
    },
    /// A Cloudflare zone, with an API token allowed Zone.DNS:Edit.
    Cloudflare {
        zone_id: String,
        api_token_file: PathBuf,
        api_url: Option<String>,
    },
    /// Any other DNS: a command run as `<command...> present|cleanup <fqdn>
    /// <value>` (an RFC 2136 nsupdate script, a lego or acme.sh hook, ...).
    Exec { command: Vec<String> },
}

/// Who may get a certificate on demand: names matching `allow`
/// (`*.example.com` matches one label), or names a service at `ask`
/// approves (GET `ask?domain=<name>` answering 2xx), as in Caddy.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnDemandTls {
    #[serde(default)]
    pub allow: Vec<String>,
    pub ask: Option<String>,
    /// New certificates per minute at most (a CA's rate limits are the
    /// operator's to keep).
    #[serde(default = "default_on_demand_rate")]
    pub per_minute: u32,
}

fn default_dns_propagation() -> u64 {
    180
}
fn default_on_demand_rate() -> u32 {
    10
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// Policy file, reloaded when it (or a file it references) changes.
    pub policy_file: Option<PathBuf>,
    /// JSON lines, one per security decision.
    pub audit_log: Option<PathBuf>,
    /// Bans and downloaded IP lists survive restarts here.
    pub state_dir: Option<PathBuf>,
    /// Share rate-limit counters and bans between gateway instances.
    pub redis: Option<crate::security::shared::RedisConfig>,
    /// Send security events to SIEMs (Azure Monitor / Sentinel, Splunk,
    /// any HTTP collector).
    #[serde(default)]
    pub exporters: Vec<crate::security::export::ExporterConfig>,
    /// Published policy versions this instance applies: `all`, or `canary`
    /// (also the canary versions, before they are promoted).
    #[serde(default)]
    pub policy_channel: crate::security::distribution::Stage,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredHeader {
    pub name: String,
    /// Accepted values (exact match).
    pub values: Vec<String>,
}

/// Connection-level protections applied before any request is parsed.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Edge {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    /// Pre-authentication request budget per client IP.
    pub requests_per_minute_per_ip: u32,
    pub tls_handshake_timeout_ms: u64,
    /// Slow-header (slowloris) protection.
    pub header_read_timeout_ms: u64,
    /// Slow-body protection.
    pub body_read_timeout_ms: u64,
    /// Limits request line plus headers for HTTP/1.
    pub max_header_bytes: usize,
    pub http2_max_concurrent_streams: u32,
    /// Close connections without a request in flight for this long (HTTP/2
    /// clients otherwise keep them forever by answering PINGs). 5 s while
    /// the listener is at 80% of `max_connections`.
    pub idle_timeout_ms: u64,
    /// Serve HTTPS/HTTP connections on one single-threaded runtime per core
    /// (as nginx's workers): a connection, and the upstream connections its
    /// requests use, stay on one core. Otherwise one work-stealing runtime.
    pub per_core_runtime: bool,
    /// Close connections whose client has not taken response data for this
    /// long (slow-read attacks hold upstream connections otherwise).
    pub send_timeout_ms: u64,
    /// Close WebSockets with no traffic either way for this long.
    pub websocket_idle_timeout_ms: u64,
    /// Proxies or CDNs in front of the gateway (addresses or CIDRs). For
    /// their connections the client address comes from `client_ip_header`
    /// and the per-IP connection cap does not apply.
    pub trusted_proxies: Vec<String>,
    /// e.g. x-forwarded-for, cf-connecting-ip, x-azure-clientip.
    pub client_ip_header: String,
    /// Refuse requests without this header value (e.g. Azure Front Door's
    /// X-Azure-FDID), so the origin cannot be reached around the proxy.
    pub require_header: Option<RequiredHeader>,
    /// Process-wide cap on concurrently buffered HTTP request bodies (bytes;
    /// `0` = unlimited). Prevents many slow uploads from exhausting gateway RAM.
    pub max_buffered_body_bytes: usize,
    /// Process-wide soft file descriptor admission budget across L7 + L4
    /// listeners (`0` = auto-detect from `RLIMIT_NOFILE` minus safety headroom).
    pub max_open_fds: usize,
    /// Soft RSS memory watermark in bytes (`0` = monitor only). When exceeded,
    /// response caches are evicted across sites to reclaim memory.
    pub rss_soft_limit_bytes: u64,
    /// Hard RSS memory watermark in bytes (`0` = disabled). When exceeded,
    /// non-exempt incoming HTTP requests (`503`) and new L4 TCP sessions shed
    /// before the kernel OOM killer triggers.
    pub rss_hard_limit_bytes: u64,
}

impl Default for Edge {
    fn default() -> Self {
        Self {
            max_connections: 20_000,
            max_connections_per_ip: 256,
            requests_per_minute_per_ip: 1_200,
            tls_handshake_timeout_ms: 10_000,
            header_read_timeout_ms: 10_000,
            body_read_timeout_ms: 30_000,
            max_header_bytes: 32 * 1024,
            http2_max_concurrent_streams: 128,
            idle_timeout_ms: 60_000,
            per_core_runtime: true,
            send_timeout_ms: 60_000,
            websocket_idle_timeout_ms: 600_000,
            trusted_proxies: Vec::new(),
            client_ip_header: "x-forwarded-for".into(),
            require_header: None,
            max_buffered_body_bytes: 256 * 1024 * 1024,
            max_open_fds: 0,
            rss_soft_limit_bytes: 0,
            rss_hard_limit_bytes: 0,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Timeouts {
    pub connect_ms: u64,
    /// Until response headers and, for streams, the first chunk arrive.
    pub first_byte_ms: u64,
    /// Longest silence between stream chunks (`0` = disabled).
    pub idle_ms: u64,
    /// Hard wall-clock deadline for an entire proxied request (`0` = disabled).
    pub total_ms: u64,
    /// Maximum time to write a request body to an upstream (`0` = disabled).
    pub write_ms: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect_ms: 3_000,
            first_byte_ms: 60_000,
            idle_ms: 60_000,
            total_ms: 1_800_000,
            write_ms: 0,
        }
    }
}

impl Timeouts {
    pub fn connect(&self) -> Duration {
        Duration::from_millis(self.connect_ms)
    }
    pub fn first_byte(&self) -> Duration {
        Duration::from_millis(self.first_byte_ms)
    }
    pub fn idle(&self) -> Duration {
        Duration::from_millis(self.idle_ms)
    }
    pub fn idle_opt(&self) -> Option<Duration> {
        (self.idle_ms > 0).then(|| Duration::from_millis(self.idle_ms))
    }
    pub fn total(&self) -> Duration {
        Duration::from_millis(self.total_ms)
    }
    pub fn total_opt(&self) -> Option<Duration> {
        (self.total_ms > 0).then(|| Duration::from_millis(self.total_ms))
    }
    pub fn write_opt(&self) -> Option<Duration> {
        (self.write_ms > 0).then(|| Duration::from_millis(self.write_ms))
    }
}

/// Passive circuit breaking and outlier eviction for upstreams.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Circuit {
    /// How long an ejected upstream stays out of rotation.
    pub open_ms: u64,
    /// Consecutive transport/timeout failures required before tripping the
    /// circuit (`1` trips immediately on the first error).
    pub consecutive_failures: u32,
    /// Consecutive 502/503/504 upstream responses required before tripping
    /// (`0` disables 5xx-only passive ejection unless retried).
    pub consecutive_5xx: u32,
    /// Maximum percentage of a route's upstreams that may be ejected at once
    /// (`0..=100`; e.g. `50` keeps at least half the pool serving during
    /// partial outages).
    pub max_ejection_percent: u8,
    /// Gradual traffic ramp-up window after an ejected upstream recovers
    /// (`0` = immediate full weight).
    pub slow_start_ms: u64,
}

impl Default for Circuit {
    fn default() -> Self {
        Self {
            open_ms: 10_000,
            consecutive_failures: 1,
            consecutive_5xx: 0,
            max_ejection_percent: 100,
            slow_start_ms: 0,
        }
    }
}

impl Circuit {
    /// True when only legacy 1-failure trip semantics are active (keeps the
    /// zero-overhead reverse-proxy fast path active).
    #[inline]
    pub fn is_simple(&self) -> bool {
        self.consecutive_failures <= 1
            && self.consecutive_5xx == 0
            && self.max_ejection_percent >= 100
            && self.slow_start_ms == 0
    }
}

/// Upstream HTTP/1.1 connection pool lifecycle and TCP liveness settings.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UpstreamPoolConfig {
    /// Evict idle pooled upstream connections after this many milliseconds.
    pub idle_timeout_ms: u64,
    /// Maximum idle connections retained per upstream origin per worker thread.
    pub max_idle_per_origin: usize,
    /// Maximum wall-clock lifetime of a pooled upstream connection (`0` = unlimited).
    pub max_lifetime_ms: u64,
    /// TCP keepalive idle probe time on upstream sockets (`0` = OS default).
    pub tcp_keepalive_ms: u64,
    /// Linux `TCP_USER_TIMEOUT` on upstream sockets (`0` = OS default).
    pub tcp_user_timeout_ms: u64,
}

impl Default for UpstreamPoolConfig {
    fn default() -> Self {
        Self {
            idle_timeout_ms: 90_000,
            max_idle_per_origin: 1024,
            max_lifetime_ms: 300_000,
            tcp_keepalive_ms: 60_000,
            tcp_user_timeout_ms: 30_000,
        }
    }
}

impl UpstreamPoolConfig {
    pub fn policy(&self) -> crate::upstream_pool::PoolPolicy {
        crate::upstream_pool::PoolPolicy {
            idle_timeout: Duration::from_millis(self.idle_timeout_ms),
            max_idle_per_origin: self.max_idle_per_origin,
            max_conn_lifetime: (self.max_lifetime_ms > 0)
                .then(|| Duration::from_millis(self.max_lifetime_ms)),
            tcp_keepalive: (self.tcp_keepalive_ms > 0)
                .then(|| Duration::from_millis(self.tcp_keepalive_ms)),
            tcp_user_timeout: (self.tcp_user_timeout_ms > 0)
                .then(|| Duration::from_millis(self.tcp_user_timeout_ms)),
        }
    }
}

fn default_listen() -> SocketAddr {
    "127.0.0.1:8080".parse().unwrap()
}
fn default_admin_listen() -> SocketAddr {
    "127.0.0.1:9101".parse().unwrap()
}
fn default_true() -> bool {
    true
}
fn default_max_body_bytes() -> usize {
    1024 * 1024
}

impl Default for Config {
    /// Development defaults; production values come from the config file.
    fn default() -> Self {
        Self {
            listen: default_listen(),
            tls: None,
            http_redirect_listen: None,
            admin_listen: default_admin_listen(),
            admin_token_file: PathBuf::new(),
            request_log: None,
            trust_loopback_forwarded_for: false,
            max_body_bytes: default_max_body_bytes(),
            timeouts: Timeouts::default(),
            circuit: Circuit::default(),
            upstream_pool: UpstreamPoolConfig::default(),
            edge: Edge::default(),
            waf: None,
            security: SecurityConfig::default(),
            sites: Vec::new(),
            xdp: None,
            http3: false,
            tcp: Vec::new(),
            udp: Vec::new(),
            volumetric: None,
            client_certs: None,
            tracing: None,
            ext: Sections::default(),
        }
    }
}

impl Config {
    /// Read the configuration file: the core's settings and those of the
    /// installed modules ([`crate::ext::install`]), all checked.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let config = Self::parse(&raw).with_context(|| format!("parsing {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    /// Parse configuration text (not checked). Keys of installed modules
    /// are set aside for them, in `ext` and each site's `ext`; any other
    /// unknown key is an error.
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        // Module settings are read later, from the parsed values: they keep
        // borrowing the text, which a process loads once or twice.
        let text: &'static str = Box::leak(text.to_owned().into_boxed_str());
        let modules = crate::ext::modules();
        let mut root = DeTable::parse(text).map_err(|e| with_input(e, text))?;
        let mut sections = BTreeMap::new();
        for key in modules.iter().flat_map(|m| m.config_keys()) {
            if let Some(value) = root.get_mut().remove(*key) {
                sections.insert(key.to_string(), value);
            }
        }
        let site_keys: Vec<&str> = modules
            .iter()
            .flat_map(|m| m.site_keys())
            .copied()
            .collect();
        let mut site_sections = Vec::new();
        if let Some(sites) = root.get_mut().get_mut("sites")
            && let DeValue::Array(sites) = sites.get_mut()
        {
            for site in sites.iter_mut() {
                let mut own = BTreeMap::new();
                if let DeValue::Table(table) = site.get_mut() {
                    for key in &site_keys {
                        if let Some(value) = table.remove(*key) {
                            own.insert(key.to_string(), value);
                        }
                    }
                }
                site_sections.push(own);
            }
        }
        let mut config = Config::deserialize(toml::de::Deserializer::from(root))
            .map_err(|e| with_input(e, text))?;
        config.ext = Sections {
            source: text,
            values: sections,
        };
        for (site, own) in config.sites.iter_mut().zip(site_sections) {
            site.ext = own;
        }
        config.resolve_kinds();
        Ok(config)
    }

    /// Sites that name no kind get the product's default.
    pub fn resolve_kinds(&mut self) {
        for site in &mut self.sites {
            if site.kind.0.is_empty() {
                site.kind = SiteKind::new(crate::ext::product().default_kind);
            }
        }
    }

    /// A module's settings: its top-level keys, read together as `T`.
    pub fn section<T: serde::de::DeserializeOwned>(&self, keys: &[&str]) -> anyhow::Result<T> {
        let mut table = DeTable::new();
        for key in keys {
            if let Some(value) = self.ext.values.get(*key) {
                table.insert(
                    Spanned::new(0..0, std::borrow::Cow::Owned(key.to_string())),
                    value.clone(),
                );
            }
        }
        T::deserialize(toml::de::Deserializer::from(Spanned::new(0..0, table)))
            .map_err(|e| with_input(e, self.ext.source))
    }

    /// A module's setting in a site (`[sites.auth]`, say), if present.
    pub fn site_section<T: serde::de::DeserializeOwned>(
        &self,
        site: &Site,
        key: &str,
    ) -> anyhow::Result<Option<T>> {
        let Some(value) = site.ext.get(key) else {
            return Ok(None);
        };
        T::deserialize(toml::de::ValueDeserializer::from(value.clone()))
            .map(Some)
            .map_err(|e| with_input(e, self.ext.source))
            .with_context(|| format!("sites.{key}"))
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.max_body_bytes >= 1024,
            "max_body_bytes is unreasonably small"
        );
        ensure!(
            self.circuit.max_ejection_percent <= 100,
            "circuit.max_ejection_percent must be 0..=100"
        );
        ensure!(
            self.edge.rss_soft_limit_bytes == 0
                || self.edge.rss_hard_limit_bytes == 0
                || self.edge.rss_soft_limit_bytes <= self.edge.rss_hard_limit_bytes,
            "edge.rss_soft_limit_bytes must be <= edge.rss_hard_limit_bytes"
        );
        if let Some(certs) = &self.client_certs {
            for file in std::iter::once(&certs.ca_file).chain(&certs.crl_files) {
                ensure!(
                    file.is_file(),
                    "client_certs: {} is not a file",
                    file.display()
                );
            }
        }
        if let Some(tracing) = &self.tracing {
            ensure!(
                tracing.endpoint.starts_with("http://") || tracing.endpoint.starts_with("https://"),
                "tracing.endpoint must be an http(s) URL"
            );
            ensure!(
                (0.0..=1.0).contains(&tracing.sample_ratio),
                "tracing.sample_ratio: 0 to 1"
            );
            for (name, value) in &tracing.headers {
                ensure!(
                    http::HeaderName::from_bytes(name.as_bytes()).is_ok()
                        && http::HeaderValue::from_str(value).is_ok(),
                    "tracing.headers: {name}"
                );
            }
        }

        let kinds = crate::ext::known_kinds();
        let mut hosts = HashSet::new();
        let mut default_sites = 0;
        for site in &self.sites {
            let kind = if site.kind.0.is_empty() {
                crate::ext::product().default_kind
            } else {
                site.kind.as_str()
            };
            ensure!(
                kinds.contains(&kind),
                "site {:?}: kind {kind} is not served by {} (kinds: {})",
                site.hosts,
                crate::ext::product().name,
                kinds.join(", ")
            );
            let web = kind == SiteKind::PROXY || kind == SiteKind::STATIC;
            if site.hosts.is_empty() {
                default_sites += 1;
            }
            for host in &site.hosts {
                ensure!(
                    host == &host.to_ascii_lowercase(),
                    "site host {host} must be lower case"
                );
                ensure!(
                    hosts.insert(host.as_str()),
                    "host {host} appears in two sites"
                );
            }
            if kind == SiteKind::STATIC {
                ensure!(
                    site.root.is_some(),
                    "static site {:?} has no root",
                    site.hosts
                );
                ensure!(
                    site.upstreams.is_empty(),
                    "static site {:?} has upstreams",
                    site.hosts
                );
            } else {
                ensure!(
                    site.root.is_none() && !site.spa,
                    "site {:?}: root and spa are for static sites (or routes with root)",
                    site.hosts
                );
            }
            for route in &site.routes {
                ensure!(
                    route.upstreams.is_empty() != route.root.is_none(),
                    "route {} needs either upstreams or root",
                    route.path
                );
            }
            for root in site
                .root
                .iter()
                .chain(site.routes.iter().filter_map(|r| r.root.as_ref()))
            {
                ensure!(root.is_dir(), "root {} is not a directory", root.display());
            }
            ensure!(
                !site.grpc || kind == SiteKind::PROXY,
                "site {:?}: grpc is for proxy sites",
                site.hosts
            );
            if let Some(check) = &site.health_check {
                ensure!(kind == SiteKind::PROXY, "health_check is for proxy sites");
                ensure!(
                    check.path.starts_with('/'),
                    "health_check.path must start with /"
                );
                ensure!(
                    check.interval_secs >= 1,
                    "health_check.interval_secs must be at least 1"
                );
                ensure!(
                    check.fails >= 1 && check.passes >= 1,
                    "health_check fails and passes must be at least 1"
                );
            }
            if let Some(auth) = &site.forward_auth {
                ensure!(
                    web,
                    "forward_auth is for proxy and static sites ({kind} sites have their own authentication)"
                );
                ensure!(
                    auth.url.starts_with("http://") || auth.url.starts_with("https://"),
                    "forward_auth.url must be an http(s) URL"
                );
                for name in &auth.copy_headers {
                    ensure!(
                        http::HeaderName::from_bytes(name.as_bytes()).is_ok(),
                        "forward_auth.copy_headers: {name} is not a header name"
                    );
                }
                for path in &auth.exclude_paths {
                    ensure!(
                        path.starts_with('/') && !path.trim_end_matches('/').is_empty(),
                        "forward_auth.exclude_paths: {path} must be a path below /"
                    );
                }
                ensure!(
                    auth.timeout_ms >= 1,
                    "forward_auth.timeout_ms must be at least 1"
                );
            }
            validate_upstream_access(site, kind)?;
            validate_site_rules(self, site, kind)
                .with_context(|| format!("site {:?}", site.hosts))?;
            if kind == SiteKind::PROXY {
                ensure!(
                    !site.upstreams.is_empty() || !site.routes.is_empty(),
                    "proxy site {:?} has no upstreams",
                    site.hosts
                );
                for upstream in site
                    .upstreams
                    .iter()
                    .chain(site.routes.iter().flat_map(|r| &r.upstreams))
                {
                    ensure!(
                        upstream.starts_with("http://") || upstream.starts_with("https://"),
                        "upstream {upstream} must be an http(s) URL"
                    );
                }
                for route in &site.routes {
                    ensure!(
                        route.path.starts_with('/'),
                        "route path {} must start with /",
                        route.path
                    );
                    ensure!(
                        !route.strip_prefix || route.path != "/",
                        "route /: strip_prefix has nothing to strip"
                    );
                }
            }
        }
        ensure!(default_sites <= 1, "only one site may omit hosts");
        if self.waf.is_none() {
            ensure!(
                self.sites
                    .iter()
                    .all(|s| matches!(s.waf, None | Some(WafMode::Off))),
                "a site enables the WAF but [waf] (rules) is not configured"
            );
        }

        crate::security::ClientIp::from_config(self)?;
        if let Some(redis) = &self.security.redis {
            redis.validate()?;
        }
        for exporter in &self.security.exporters {
            exporter.validate()?;
        }
        if let Some(required) = &self.edge.require_header {
            ensure!(
                !required.values.is_empty(),
                "edge.require_header.values must not be empty"
            );
        }
        ensure!(!self.http3 || self.tls.is_some(), "http3 needs [tls]");
        let mut tcp_names = HashSet::new();
        let mut taken = vec![self.listen, self.admin_listen];
        taken.extend(self.http_redirect_listen);
        if let Some(v) = &self.volumetric {
            v.validate()?;
        }
        let mut udp_names = HashSet::new();
        for udp in &self.udp {
            let name = &udp.name;
            ensure!(
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "udp.name {name:?}: letters, digits, - and _ only"
            );
            ensure!(
                udp_names.insert(name.as_str()),
                "udp {name} is defined twice"
            );
            ensure!(!udp.upstreams.is_empty(), "udp {name} has no upstreams");
            for upstream in &udp.upstreams {
                ensure!(
                    host_port(upstream).is_some(),
                    "udp {name}: upstream {upstream} is not host:port"
                );
            }
            ensure!(
                udp.max_sessions >= 1 && udp.max_sessions_per_source >= 1,
                "udp {name}: max_sessions and max_sessions_per_source must be at least 1"
            );
            crate::security::ipset::IpSet::parse(udp.allow.iter().map(String::as_str))
                .with_context(|| format!("udp {name}: allow"))?;
            ensure!(
                !(self.http3 && udp.listen.port() == self.listen.port()),
                "udp {name}: port {} is HTTP/3's",
                udp.listen.port()
            );
        }
        for tcp in &self.tcp {
            let name = &tcp.name;
            ensure!(
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "tcp.name {name:?}: letters, digits, - and _ only"
            );
            ensure!(
                tcp_names.insert(name.as_str()),
                "tcp {name} is defined twice"
            );
            ensure!(
                !taken.contains(&tcp.listen),
                "tcp {name}: {} is already a listener",
                tcp.listen
            );
            taken.push(tcp.listen);
            for upstream in tcp.upstreams.iter().chain(tcp.routes.values().flatten()) {
                ensure!(
                    host_port(upstream).is_some(),
                    "tcp {name}: upstream {upstream} is not host:port"
                );
            }
            if let Some(tls) = tcp.upstream_tls.settings() {
                tls.check().with_context(|| format!("tcp {name}"))?;
            }
            match tcp.tls {
                TcpTls::Passthrough => {
                    ensure!(
                        tcp.protocol == TcpProtocol::Raw,
                        "tcp {name}: protocol inspection is incompatible with tls = \"passthrough\""
                    );
                    ensure!(
                        !tcp.upstreams.is_empty() || !tcp.routes.is_empty(),
                        "tcp {name} has no upstreams or routes"
                    );
                    ensure!(
                        !tcp.upstream_tls.enabled(),
                        "tcp {name}: upstream_tls with passthrough would encrypt twice"
                    );

                    for host in tcp.routes.keys() {
                        ensure!(
                            crate::acme::valid_hostname(host),
                            "tcp {name}: route {host} is not a host name or *.domain"
                        );
                    }
                }
                TcpTls::Terminate | TcpTls::None => {
                    if tcp.protocol == TcpProtocol::Postgres {
                        ensure!(
                            !tcp.upstreams.is_empty() || !tcp.routes.is_empty(),
                            "tcp {name} has no upstreams or database routes"
                        );
                        for db in tcp.routes.keys() {
                            ensure!(
                                !db.is_empty() && !db.contains('\0'),
                                "tcp {name}: route {db:?} is not a valid database name"
                            );
                        }
                    } else {
                        ensure!(!tcp.upstreams.is_empty(), "tcp {name} has no upstreams");
                        ensure!(
                            tcp.routes.is_empty(),
                            "tcp {name}: routes are for tls = \"passthrough\" or protocol = \"postgres\""
                        );
                    }
                }
            }
            ensure!(
                !tcp.require_client_cert
                    || (tcp.tls == TcpTls::Terminate && self.client_certs.is_some()),
                "tcp {name}: require_client_cert needs tls = \"terminate\" and [client_certs]"
            );
            if tcp.tls == TcpTls::Terminate {
                ensure!(
                    self.tls.is_some(),
                    "tcp {name}: tls = \"terminate\" needs [tls]"
                );
                ensure!(
                    !tcp.hosts.is_empty() || matches!(self.tls, Some(Tls::Files { .. })),
                    "tcp {name}: name its certificate's hosts"
                );
                for host in &tcp.hosts {
                    ensure!(
                        crate::acme::valid_hostname(host) && !host.starts_with("*."),
                        "tcp {name}: host {host} is not a host name"
                    );
                }
            }
            crate::security::ipset::IpSet::parse(tcp.allow.iter().map(String::as_str))
                .with_context(|| format!("tcp {name}: allow"))?;
            ensure!(
                tcp.max_connections >= 1
                    && tcp.max_connections_per_ip >= 1
                    && tcp.connect_timeout_ms >= 1
                    && tcp.idle_timeout_secs >= 1,
                "tcp {name}: limits and timeouts must be at least 1"
            );
        }
        if let Some(Tls::Acme {
            domains,
            challenge,
            dns,
            on_demand,
            ..
        }) = &self.tls
        {
            for name in domains {
                ensure!(
                    crate::acme::valid_hostname(&name.to_ascii_lowercase()),
                    "tls.domains: {name} is not a host name"
                );
                ensure!(
                    !name.starts_with("*.") || dns.is_some(),
                    "tls.domains: {name} is a wildcard, which needs dns-01 ([tls] dns)"
                );
            }
            match challenge {
                AcmeChallenge::Dns01 => ensure!(dns.is_some(), "challenge dns-01 needs [tls] dns"),
                AcmeChallenge::Http01 => ensure!(
                    self.http_redirect_listen.is_some(),
                    "challenge http-01 needs http_redirect_listen (port 80)"
                ),
                AcmeChallenge::TlsAlpn01 => {}
            }
            match dns.as_deref() {
                Some(DnsProvider::Exec { command }) => {
                    ensure!(!command.is_empty(), "tls.dns: command must not be empty")
                }
                Some(DnsProvider::Azure { zone, .. }) => {
                    ensure!(!zone.is_empty(), "tls.dns: zone must be set")
                }
                Some(DnsProvider::Cloudflare { zone_id, .. }) => {
                    ensure!(!zone_id.is_empty(), "tls.dns: zone_id must be set")
                }
                None => {}
            }
            if let Some(od) = on_demand {
                ensure!(
                    !od.allow.is_empty() || od.ask.is_some(),
                    "tls.on_demand needs allow or ask: otherwise anyone could make the gateway request certificates"
                );
                for pattern in &od.allow {
                    ensure!(
                        crate::acme::valid_hostname(pattern),
                        "tls.on_demand.allow: {pattern} is not a host name or *.domain"
                    );
                }
                if let Some(ask) = &od.ask {
                    ensure!(
                        ask.starts_with("http://") || ask.starts_with("https://"),
                        "tls.on_demand.ask must be an http(s) URL"
                    );
                }
                ensure!(
                    od.per_minute >= 1,
                    "tls.on_demand.per_minute must be at least 1"
                );
            }
        }
        if let Some(xdp) = &self.xdp {
            ensure!(!xdp.interface.is_empty(), "xdp.interface must be set");
            ensure!(
                xdp.syn_per_second == 0 || xdp.syn_burst >= 1,
                "xdp.syn_burst must be at least 1"
            );
            ensure!(xdp.sync_secs >= 1, "xdp.sync_secs must be at least 1");
            ensure!(
                xdp.quic_per_second == 0 || xdp.quic_burst >= 1,
                "xdp.quic_burst must be at least 1"
            );
            ensure!(
                xdp.udp_per_second == 0 || xdp.udp_burst >= 1,
                "xdp.udp_burst must be at least 1"
            );
            for country in &xdp.deny_countries {
                ensure!(
                    country.len() == 2 && country.bytes().all(|b| b.is_ascii_alphabetic()),
                    "xdp.deny_countries: {country} is not an ISO country code"
                );
            }
            ensure!(
                (xdp.deny_countries.is_empty() && xdp.deny_asns.is_empty())
                    || self.security.policy_file.is_some(),
                "xdp.deny_countries and deny_asns need the security policy's [geo] databases"
            );
            crate::security::ipset::IpSet::parse(xdp.allow.iter().map(String::as_str))
                .context("xdp.allow")?;
        }
        for module in crate::ext::modules() {
            module
                .validate(self)
                .with_context(|| format!("{} settings", module.name()))?;
        }
        Ok(())
    }
}

/// Settings of extension modules, with the text they came from (for error
/// positions).
#[derive(Clone, Debug, Default)]
pub struct Sections {
    pub source: &'static str,
    pub values: BTreeMap<String, Spanned<DeValue<'static>>>,
}

impl Sections {
    pub fn contains(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    /// Settings given as TOML text (tests, embedding).
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let text: &'static str = Box::leak(text.to_owned().into_boxed_str());
        let root = DeTable::parse(text).map_err(|e| with_input(e, text))?;
        let values = root
            .into_inner()
            .into_iter()
            .map(|(k, v)| (k.into_inner().into_owned(), v))
            .collect();
        Ok(Self {
            source: text,
            values,
        })
    }
}

/// Headers, CORS, redirects, rewrites, load balancing, retries, timeouts,
/// cache and client certificates of a site.
fn validate_site_rules(config: &Config, site: &Site, kind: &str) -> anyhow::Result<()> {
    let proxy = kind == SiteKind::PROXY;
    let rules = std::iter::once(&site.headers).chain(site.routes.iter().map(|r| &r.headers));
    for rules in rules {
        ensure!(
            proxy || rules.request.is_empty(),
            "headers.request is for proxy sites"
        );
        check_header_ops(&rules.request, crate::rules::PROTECTED_REQUEST)
            .context("headers.request")?;
        check_header_ops(&rules.response, crate::rules::PROTECTED_RESPONSE)
            .context("headers.response")?;
    }
    if let Some(cors) = &site.cors {
        ensure!(
            !cors.allow_origins.is_empty(),
            "cors.allow_origins is empty"
        );
        for origin in &cors.allow_origins {
            ensure!(
                crate::rules::valid_origin_pattern(origin),
                "cors.allow_origins: {origin} is not *, scheme://host[:port] or scheme://*.domain"
            );
        }
        ensure!(
            !(cors.allow_credentials && cors.allow_origins.iter().any(|o| o == "*")),
            "cors: allow_credentials cannot go with * origins (browsers refuse it)"
        );
        for method in &cors.allow_methods {
            ensure!(
                http::Method::from_bytes(method.as_bytes()).is_ok(),
                "cors.allow_methods: {method}"
            );
        }
        for name in cors.allow_headers.iter().chain(&cors.expose_headers) {
            ensure!(
                name == "*" || http::HeaderName::from_bytes(name.as_bytes()).is_ok(),
                "cors: {name} is not a header name"
            );
        }
    }
    for redirect in &site.redirects {
        crate::rules::check_matcher(redirect.path.as_deref(), redirect.regex.as_deref())
            .context("redirects")?;
        crate::rules::check_target(&redirect.to, true).context("redirects.to")?;
        ensure!(
            matches!(redirect.status, 301 | 302 | 303 | 307 | 308),
            "redirects.status {} is not a redirect",
            redirect.status
        );
    }
    for rewrite in &site.rewrites {
        crate::rules::check_matcher(rewrite.path.as_deref(), rewrite.regex.as_deref())
            .context("rewrites")?;
        crate::rules::check_target(&rewrite.to, false).context("rewrites.to")?;
    }
    let proxy_only = site.lb.is_some()
        || site.retries.is_some()
        || site.timeouts.is_some()
        || site.cache.is_some()
        || site.forward_client_cert
        || site
            .routes
            .iter()
            .any(|r| r.lb.is_some() || r.retries.is_some() || r.timeouts.is_some());
    ensure!(
        proxy || !proxy_only,
        "lb, retries, timeouts, cache and forward_client_cert are for proxy sites"
    );
    let mut balanced: Vec<(&LoadBalancing, usize)> = Vec::new();
    if let Some(lb) = &site.lb {
        if !site.upstreams.is_empty() {
            balanced.push((lb, site.upstreams.len()));
        }
        for route in site
            .routes
            .iter()
            .filter(|r| r.lb.is_none() && !r.upstreams.is_empty())
        {
            balanced.push((lb, route.upstreams.len()));
        }
    }
    for route in &site.routes {
        if let Some(lb) = &route.lb {
            ensure!(
                !route.upstreams.is_empty(),
                "route {}: lb without upstreams",
                route.path
            );
            balanced.push((lb, route.upstreams.len()));
        }
    }
    for (lb, upstreams) in balanced {
        ensure!(
            lb.weights.is_empty() || lb.weights.len() == upstreams,
            "lb.weights: one per upstream ({upstreams})"
        );
        ensure!(
            lb.weights.iter().all(|w| *w >= 1 && *w <= 1000),
            "lb.weights: 1 to 1000"
        );
        ensure!(
            (lb.policy == LbPolicy::Header) == lb.header.is_some(),
            "lb.header is for (and needed by) policy = \"header\""
        );
        if let Some(header) = &lb.header {
            ensure!(
                http::HeaderName::from_bytes(header.as_bytes()).is_ok(),
                "lb.header: {header}"
            );
        }
        ensure!(
            lb.policy == LbPolicy::Cookie
                || (lb.cookie.is_none() && lb.cookie_max_age_secs.is_none()),
            "lb.cookie is for policy = \"cookie\""
        );
        if let Some(cookie) = &lb.cookie {
            ensure!(
                !cookie.is_empty()
                    && cookie
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
                "lb.cookie: {cookie} is not a cookie name"
            );
        }
    }
    let retries = site
        .retries
        .iter()
        .chain(site.routes.iter().filter_map(|r| r.retries.as_ref()));
    for retries in retries {
        ensure!(
            retries.tries.is_none_or(|t| (1..=10).contains(&t)),
            "retries.tries: 1 to 10"
        );
    }
    let timeouts = site
        .timeouts
        .iter()
        .chain(site.routes.iter().filter_map(|r| r.timeouts.as_ref()));
    for timeouts in timeouts {
        ensure!(
            timeouts.connect_ms.is_none_or(|t| t >= 1)
                && timeouts.first_byte_ms.is_none_or(|t| t >= 1),
            "timeouts must be at least 1 ms"
        );
    }
    if let Some(cache) = &site.cache {
        ensure!(
            cache.max_bytes >= cache.max_entry_bytes as u64 && cache.max_entry_bytes >= 1,
            "cache: max_entry_bytes must be at least 1 and at most max_bytes"
        );
    }
    if let Some(_mode) = site.client_certs {
        ensure!(
            config.client_certs.is_some(),
            "client_certs needs the global [client_certs] (its CAs)"
        );
        ensure!(config.tls.is_some(), "client_certs needs [tls]");
    }
    ensure!(
        !site.forward_client_cert || site.client_certs.is_some(),
        "forward_client_cert needs client_certs"
    );
    Ok(())
}

fn check_header_ops(ops: &HeaderOps, protected: &[&str]) -> anyhow::Result<()> {
    let names = ops
        .set
        .keys()
        .chain(ops.add.keys())
        .chain(ops.default.keys())
        .chain(&ops.remove);
    for name in names {
        ensure!(
            http::HeaderName::from_bytes(name.as_bytes()).is_ok(),
            "{name} is not a header name"
        );
        let lower = name.to_ascii_lowercase();
        ensure!(
            !protected.contains(&lower.as_str()),
            "{name} is managed by the gateway"
        );
    }
    for value in ops
        .set
        .values()
        .chain(ops.add.values())
        .chain(ops.default.values())
    {
        crate::rules::check_template(value)?;
        ensure!(
            !value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0),
            "header values cannot hold line breaks"
        );
    }
    Ok(())
}

/// `upstream_auth` and `upstream_tls` of a site and its routes.
fn validate_upstream_access(site: &Site, kind: &str) -> anyhow::Result<()> {
    let name = &site.hosts;
    let routes_set = site
        .routes
        .iter()
        .any(|r| r.upstream_auth.is_some() || r.upstream_tls.is_some());
    if kind != SiteKind::PROXY {
        ensure!(
            site.upstream_auth.is_none() && site.upstream_tls.is_none() && !routes_set,
            "site {name:?}: upstream_auth and upstream_tls are for proxy sites"
        );
        return Ok(());
    }
    for route in &site.routes {
        ensure!(
            route.root.is_none() || (route.upstream_auth.is_none() && route.upstream_tls.is_none()),
            "route {}: upstream_auth and upstream_tls are for routes with upstreams",
            route.path
        );
    }
    let auths = site
        .upstream_auth
        .iter()
        .chain(site.routes.iter().filter_map(|r| r.upstream_auth.as_ref()));
    for auth in auths {
        match auth {
            UpstreamAuth::ApiKey {
                key_file,
                header,
                scheme,
            } => {
                let parsed = http::HeaderName::from_bytes(header.as_bytes());
                ensure!(
                    parsed.is_ok(),
                    "upstream_auth.header: {header} is not a header name"
                );
                let lower = header.to_ascii_lowercase();
                ensure!(
                    !matches!(
                        lower.as_str(),
                        "host" | "content-length" | "transfer-encoding" | "connection" | "te"
                    ) && !lower.starts_with("x-forwarded-"),
                    "upstream_auth.header: {header} cannot carry credentials"
                );
                ensure!(
                    scheme
                        .as_deref()
                        .is_none_or(|s| s.bytes().all(|b| b.is_ascii_graphic())),
                    "upstream_auth.scheme must be one word"
                );
                ensure!(
                    key_file.is_file(),
                    "upstream_auth.key_file {} is not a file",
                    key_file.display()
                );
            }
            UpstreamAuth::Oauth {
                token_url,
                client_id,
                client_secret_file,
                params,
                client_auth,
                private_key_file,
                certificate_file,
                signing_alg,
                ..
            } => {
                match client_auth {
                    ClientAuth::PrivateKeyJwt => {
                        ensure!(
                            client_secret_file.is_none(),
                            "upstream_auth: private_key_jwt uses private_key_file, not client_secret_file"
                        );
                        let key = private_key_file
                            .as_ref()
                            .context("upstream_auth: private_key_jwt needs private_key_file")?;
                        for file in std::iter::once(key).chain(certificate_file) {
                            ensure!(
                                file.is_file(),
                                "upstream_auth: {} is not a file",
                                file.display()
                            );
                        }
                        ensure!(
                            signing_alg
                                .as_deref()
                                .is_none_or(|a| SIGNING_ALGS.contains(&a)),
                            "upstream_auth.signing_alg: one of {}",
                            SIGNING_ALGS.join(", ")
                        );
                    }
                    _ => {
                        let secret = client_secret_file
                            .as_ref()
                            .context("upstream_auth: client_secret_file is needed (or client_auth = \"private_key_jwt\")")?;
                        ensure!(
                            secret.is_file(),
                            "upstream_auth.client_secret_file {} is not a file",
                            secret.display()
                        );
                        ensure!(
                            private_key_file.is_none() && certificate_file.is_none(),
                            "upstream_auth: private_key_file is for client_auth = \"private_key_jwt\""
                        );
                    }
                }
                let url: http::Uri = token_url
                    .parse()
                    .with_context(|| format!("upstream_auth.token_url {token_url}"))?;
                // The client secret goes there: TLS, except on this machine.
                let local = match url.host() {
                    Some("localhost") => true,
                    Some(host) => host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback()),
                    None => false,
                };
                ensure!(
                    url.scheme_str() == Some("https")
                        || (url.scheme_str() == Some("http") && local),
                    "upstream_auth.token_url must be https:// (http:// only on loopback)"
                );
                ensure!(!client_id.is_empty(), "upstream_auth.client_id is empty");
                for key in params.keys() {
                    ensure!(
                        !matches!(
                            key.as_str(),
                            "grant_type"
                                | "client_id"
                                | "client_secret"
                                | "scope"
                                | "client_assertion"
                                | "client_assertion_type"
                        ),
                        "upstream_auth.params: {key} is set by the gateway"
                    );
                }
            }
            UpstreamAuth::ManagedIdentity { resource, .. } => {
                ensure!(!resource.is_empty(), "upstream_auth.resource is empty");
            }
        }
    }
    // Each TLS setting must reach an https:// upstream.
    let mut uses: Vec<(&UpstreamTls, &[String])> = Vec::new();
    if let Some(tls) = &site.upstream_tls {
        uses.push((tls, &site.upstreams));
    }
    for route in &site.routes {
        if let Some(tls) = route.upstream_tls.as_ref().or(site.upstream_tls.as_ref()) {
            uses.push((tls, &route.upstreams));
        }
    }
    for tls in site
        .upstream_tls
        .iter()
        .chain(site.routes.iter().filter_map(|r| r.upstream_tls.as_ref()))
    {
        tls.check()?;
        let reaches = uses
            .iter()
            .filter(|(t, _)| std::ptr::eq(*t, tls))
            .any(|(_, ups)| ups.iter().any(|u| u.starts_with("https://")));
        ensure!(
            reaches,
            "site {name:?}: upstream_tls applies to no https:// upstream"
        );
    }
    Ok(())
}

/// A TOML error rendered with its line and column.
fn with_input(mut e: toml::de::Error, text: &str) -> anyhow::Error {
    e.set_input(Some(text));
    anyhow::anyhow!("{e}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acme_settings_are_checked() {
        let check = |redirect: &str, tls: &str| {
            let text = format!("mode = \"acme\"\ncache_dir = \"/tmp\"\n{tls}");
            let config = Config {
                tls: Some(toml::from_str(&text).map_err(|e| e.to_string())?),
                http_redirect_listen: (!redirect.is_empty()).then(|| redirect.parse().unwrap()),
                ..Config::default()
            };
            config.validate().map_err(|e| e.to_string())
        };
        assert_eq!(check("", "domains = [\"a.example.com\"]"), Ok(()));
        assert!(
            check("", "domains = [\"*.example.com\"]")
                .unwrap_err()
                .contains("wildcard")
        );
        assert!(
            check("", "domains = [\"bad name\"]")
                .unwrap_err()
                .contains("not a host name")
        );
        let dns = "dns = { provider = \"exec\", command = [\"/bin/hook\"] }";
        assert_eq!(
            check(
                "",
                &format!("challenge = \"dns-01\"\ndomains = [\"*.example.com\"]\n{dns}")
            ),
            Ok(())
        );
        assert!(
            check("", "challenge = \"dns-01\"")
                .unwrap_err()
                .contains("needs [tls] dns")
        );
        assert!(
            check("", "dns = { provider = \"exec\", command = [] }")
                .unwrap_err()
                .contains("command")
        );
        assert!(
            check(
                "",
                "dns = { provider = \"azure\", subscription = \"s\", resource_group = \"g\", zone = \"\" }"
            )
            .unwrap_err()
            .contains("zone")
        );
        assert!(
            check("", "challenge = \"http-01\"")
                .unwrap_err()
                .contains("http_redirect_listen")
        );
        assert_eq!(check("0.0.0.0:80", "challenge = \"http-01\""), Ok(()));
        // On demand: an open door unless restricted.
        assert!(
            check("", "on_demand = {}")
                .unwrap_err()
                .contains("allow or ask")
        );
        assert_eq!(
            check("", "on_demand = { allow = [\"*.customers.example.com\"] }"),
            Ok(())
        );
        assert!(
            check("", "on_demand = { ask = \"file:///etc/passwd\" }")
                .unwrap_err()
                .contains("http(s)")
        );
        assert!(
            check("", "on_demand = { allow = [\"a.com\"], per_minute = 0 }")
                .unwrap_err()
                .contains("per_minute")
        );
    }

    #[test]
    fn upstream_access_is_checked() {
        let dir = std::env::temp_dir().join(format!("wafi-config-upstream-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("secret");
        std::fs::write(&file, "s").unwrap();
        let file = file.display().to_string();
        let check = |upstream: &str, settings: &str| {
            Config::parse(&format!(
                "admin_token_file = \"/unused\"\n[[sites]]\nhosts = [\"a.test\"]\nkind = \"proxy\"\nupstreams = [\"{upstream}\"]\n{settings}\n"
            ))
            .and_then(|c| c.validate())
            .map_err(|e| format!("{e:#}"))
        };
        let oauth = |url: &str| {
            format!(
                "upstream_auth = {{ kind = \"oauth\", token_url = \"{url}\", client_id = \"c\", client_secret_file = \"{file}\" }}"
            )
        };
        assert_eq!(check("http://u", &oauth("https://idp.test/token")), Ok(()));
        assert!(check("http://u", &oauth("http://127.0.0.1:9000/token")).is_ok());
        // The client secret is not sent in clear over the network.
        assert!(
            check("http://u", &oauth("http://idp.test/token"))
                .unwrap_err()
                .contains("https")
        );
        let key = |extra: &str| {
            format!("upstream_auth = {{ kind = \"api_key\", key_file = \"{file}\"{extra} }}")
        };
        assert!(check("http://u", &key("")).is_ok());
        assert!(
            check("http://u", &key(", header = \"host\""))
                .unwrap_err()
                .contains("cannot carry")
        );
        assert!(
            check("http://u", &key(", scheme = \"a b\""))
                .unwrap_err()
                .contains("one word")
        );
        assert!(
            check(
                "http://u",
                "upstream_auth = { kind = \"api_key\", key_file = \"/nonexistent\" }"
            )
            .unwrap_err()
            .contains("not a file")
        );
        let tls = |fields: &str| format!("upstream_tls = {{ {fields} }}");
        let ca = format!("ca_file = \"{file}\"");
        assert!(check("https://u", &tls(&ca)).is_ok());
        // Nothing to apply it to over plain HTTP.
        assert!(
            check("http://u", &tls(&ca))
                .unwrap_err()
                .contains("no https://")
        );
        assert!(
            check("https://u", &tls(&format!("cert_file = \"{file}\"")))
                .unwrap_err()
                .contains("go together")
        );
        assert!(
            check("https://u", &tls(""))
                .unwrap_err()
                .contains("set cert_file")
        );
        let jwt = |extra: &str| {
            format!(
                "upstream_auth = {{ kind = \"oauth\", token_url = \"https://idp.test/token\", client_id = \"c\", client_auth = \"private_key_jwt\"{extra} }}"
            )
        };
        assert_eq!(
            check(
                "http://u",
                &jwt(&format!(", private_key_file = \"{file}\", dpop = true"))
            ),
            Ok(())
        );
        assert!(
            check("http://u", &jwt(""))
                .unwrap_err()
                .contains("needs private_key_file")
        );
        assert!(
            check(
                "http://u",
                &jwt(&format!(
                    ", private_key_file = \"{file}\", client_secret_file = \"{file}\""
                ))
            )
            .unwrap_err()
            .contains("not client_secret_file")
        );
        assert!(
            check(
                "http://u",
                &jwt(&format!(
                    ", private_key_file = \"{file}\", signing_alg = \"HS256\""
                ))
            )
            .unwrap_err()
            .contains("signing_alg")
        );
        // A secret is needed otherwise.
        assert!(check("http://u", "upstream_auth = { kind = \"oauth\", token_url = \"https://idp.test/token\", client_id = \"c\" }")
            .unwrap_err()
            .contains("client_secret_file"));
        // TCP proxies: true, or settings checked as for sites.
        let tcp = |tls: &str| {
            Config::parse(&format!(
                "admin_token_file = \"/unused\"\n[[tcp]]\nname = \"t\"\nlisten = \"127.0.0.1:1\"\nupstreams = [\"u:1\"]\nupstream_tls = {tls}\n"
            ))
            .and_then(|c| c.validate())
            .map_err(|e| format!("{e:#}"))
        };
        assert_eq!(tcp("true"), Ok(()));
        assert_eq!(tcp(&format!("{{ ca_file = \"{file}\" }}")), Ok(()));
        assert!(
            tcp(&format!("{{ cert_file = \"{file}\" }}"))
                .unwrap_err()
                .contains("go together")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn site_rules_are_checked() {
        let check = |site: &str, extra: &str| {
            Config::parse(&format!(
                "admin_token_file = \"/unused\"\n{extra}\n[[sites]]\nhosts = [\"a.test\"]\nkind = \"proxy\"\nupstreams = [\"http://u1\", \"http://u2\"]\n{site}\n"
            ))
            .and_then(|c| c.validate())
            .map_err(|e| format!("{e:#}"))
        };
        let fails = |site: &str, text: &str| {
            let error = check(site, "").unwrap_err();
            assert!(error.contains(text), "{site}: {error}");
        };
        assert_eq!(
            check(
                "lb = { policy = \"round_robin\", weights = [2, 1] }\nretries = { tries = 2, on = [\"connect_failure\", \"5xx\"] }\ntimeouts = { first_byte_ms = 500 }\ncache = { default_ttl_secs = 10 }\nredirects = [{ path = \"/a\", to = \"https://b.test{uri}\", status = 308 }]\nrewrites = [{ regex = \"^/x/(.*)\", to = \"/y/$1\" }]\n[sites.headers.request]\nset = { \"X-Id\" = \"{request_id}\" }\n[sites.cors]\nallow_origins = [\"https://*.example.com\"]\nallow_credentials = true",
                ""
            ),
            Ok(())
        );
        fails("lb = { weights = [1] }", "one per upstream");
        fails("lb = { policy = \"header\" }", "lb.header");
        fails(
            "lb = { policy = \"cookie\", cookie = \"a b\" }",
            "cookie name",
        );
        fails("retries = { tries = 0 }", "retries.tries");
        fails(
            "redirects = [{ path = \"/a\", to = \"{path}\" }]",
            "must start with /",
        );
        fails(
            "redirects = [{ path = \"/a\", to = \"/b\", status = 200 }]",
            "not a redirect",
        );
        fails("rewrites = [{ regex = \"(\", to = \"/b\" }]", "regex");
        fails(
            "rewrites = [{ path = \"/a\", to = \"https://b.test/\" }]",
            "must start with /",
        );
        fails(
            "[sites.headers.request]\nset = { \"X\" = \"{nope}\" }",
            "unknown placeholder",
        );
        fails(
            "[sites.headers.response]\nremove = [\"Content-Length\"]",
            "managed by the gateway",
        );
        fails(
            "[sites.headers.request]\nset = { \"X-WaFi-Principal\" = \"admin\" }",
            "managed by the gateway",
        );
        fails(
            "[sites.cors]\nallow_origins = [\"*\"]\nallow_credentials = true",
            "allow_credentials",
        );
        fails(
            "[sites.cors]\nallow_origins = [\"https://a.test/path\"]",
            "allow_origins",
        );
        fails("client_certs = \"required\"", "[client_certs]");
        fails(
            "forward_client_cert = true",
            "forward_client_cert needs client_certs",
        );
        let tracing = |ratio: &str| {
            check(
                "",
                &format!(
                    "[tracing]\nendpoint = \"http://c:4318/v1/traces\"\nsample_ratio = {ratio}"
                ),
            )
        };
        assert_eq!(tracing("0.5"), Ok(()));
        assert!(tracing("1.5").unwrap_err().contains("sample_ratio"));
    }

    #[test]
    fn xdp_settings_are_checked() {
        let check = |xdp: &str| {
            Config::parse(&format!(
                "admin_token_file = \"/unused\"\n[security]\npolicy_file = \"/unused\"\n[xdp]\ninterface = \"eth0\"\n{xdp}\n"
            ))
            .and_then(|c| c.validate())
            .map_err(|e| format!("{e:#}"))
        };
        assert_eq!(
            check(
                "drop_closed_ports = true\nopen_ports = [22]\nquic_per_second = 10\ndeny_countries = [\"KP\"]\ndeny_asns = [64496]"
            ),
            Ok(())
        );
        assert!(
            check("deny_countries = [\"Korea\"]")
                .unwrap_err()
                .contains("ISO")
        );
        assert!(check("quic_burst = 0").unwrap_err().contains("quic_burst"));
        let without_policy = Config::parse(
            "admin_token_file = \"/unused\"\n[xdp]\ninterface = \"eth0\"\ndeny_countries = [\"KP\"]\n",
        )
        .and_then(|c| c.validate())
        .unwrap_err();
        assert!(format!("{without_policy:#}").contains("[geo]"));
    }
}
