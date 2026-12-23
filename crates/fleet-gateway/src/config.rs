//! Gateway configuration (`/etc/fleet/gateway.toml`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, ensure};
use serde::Deserialize;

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
    pub keys_file: PathBuf,
    /// Shared secret presented to backends (vLLM `--api-key`).
    pub backend_api_key_file: Option<PathBuf>,
    /// JSON-lines request log; disabled when absent.
    pub request_log: Option<PathBuf>,
    /// Last node table from the controller, so a restarted gateway serves
    /// immediately instead of waiting for the next push.
    pub node_table_file: Option<PathBuf>,
    /// Trust `X-Forwarded-For` from loopback peers (a local proxy). Off
    /// when the gateway terminates client connections itself.
    #[serde(default)]
    pub trust_loopback_forwarded_for: bool,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    /// Upper bound on concurrent proxied requests across all keys.
    #[serde(default = "default_max_concurrent")]
    pub max_concurrent_requests: usize,
    /// Backends tried per request (only before any byte reaches the client).
    #[serde(default = "default_max_attempts")]
    pub max_attempts: usize,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub auth_lockout: AuthLockout,
    #[serde(default)]
    pub circuit: Circuit,
    #[serde(default)]
    pub edge: Edge,
    #[serde(default)]
    pub request_limits: RequestLimits,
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
    /// Microsoft Entra ID bearer tokens for LLM requests (a preset of
    /// `[[oauth]]`).
    pub entra: Option<Entra>,
    /// OAuth 2.0 / OpenID Connect providers whose bearer tokens are
    /// accepted for LLM requests, next to Fleet API keys.
    #[serde(default)]
    pub oauth: Vec<OAuth>,
    /// The kernel packet filter run by `fleet-gateway xdp run` (a separate,
    /// privileged process).
    pub xdp: Option<Xdp>,
    /// Also serve HTTP/3 (QUIC) on UDP at the `listen` address; needs
    /// `[tls]` and the UDP port open. Responses advertise it (Alt-Svc).
    #[serde(default)]
    pub http3: bool,
    /// Public model names and where requests for them go. Without models,
    /// every pool is exposed under its own name.
    #[serde(default)]
    pub models: Vec<ModelRoute>,
    /// External OpenAI-compatible endpoints usable as targets.
    #[serde(default)]
    pub providers: Vec<Provider>,
    /// Backends defined in configuration (standalone use without the
    /// controller); merged with controller-managed nodes of the same pool.
    #[serde(default)]
    pub pools: Vec<StaticPool>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteKind {
    /// OpenAI / Azure OpenAI compatible LLM API.
    #[default]
    Llm,
    /// Plain reverse proxy to upstream servers.
    Proxy,
    /// Files from a directory (`root`).
    Static,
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
    /// Proxy and static sites: an external service authorizes every
    /// request first.
    pub forward_auth: Option<ForwardAuth>,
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

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entra {
    /// Tenant IDs whose tokens are accepted.
    pub tenants: Vec<String>,
    /// Accepted `aud` values. Include https://cognitiveservices.azure.com to
    /// accept the tokens Azure OpenAI SDKs request.
    pub audiences: Vec<String>,
    /// When set, the token's `roles` must contain at least one of these.
    #[serde(default)]
    pub required_roles: Vec<String>,
    /// When set, only these object IDs (users, service principals) are allowed.
    #[serde(default)]
    pub allowed_object_ids: Vec<String>,
    /// Models Entra principals may use; all when absent.
    pub models: Option<Vec<String>>,
    #[serde(default = "default_rpm")]
    pub rpm: u32,
    #[serde(default = "default_tpm")]
    pub tpm: u64,
    #[serde(default = "default_principal_concurrency")]
    pub max_concurrency: u32,
    #[serde(default = "default_jwks_url")]
    pub jwks_url: String,
}

/// An OAuth 2.0 / OpenID Connect provider (Okta, Auth0, Keycloak, Amazon
/// Cognito, Google, Authing, ...). JWT access tokens are verified with the
/// provider's published keys; opaque tokens with its introspection endpoint.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuth {
    /// Names the provider in principal IDs (`name:subject`), logs and
    /// metrics.
    pub name: String,
    /// The `iss` of its JWT access tokens. Signing keys are found by OpenID
    /// Connect discovery under it, unless `jwks_url` is set.
    pub issuer: Option<String>,
    pub jwks_url: Option<String>,
    /// For opaque (non-JWT) access tokens.
    pub introspection: Option<Introspection>,
    /// Accepted `aud` values (any of them).
    #[serde(default)]
    pub audiences: Vec<String>,
    /// The claim naming the caller (dotted paths reach nested claims).
    #[serde(default = "default_subject_claim")]
    pub subject_claim: String,
    /// Claims tried, in order, for the name shown in logs.
    #[serde(default = "default_name_claims")]
    pub name_claims: Vec<String>,
    /// Scopes the token must all carry (`scope` or `scp`).
    #[serde(default)]
    pub required_scopes: Vec<String>,
    /// When set, the roles claim must contain at least one of these.
    #[serde(default)]
    pub required_roles: Vec<String>,
    /// Where roles are: `roles`, or e.g. `realm_access.roles` (Keycloak),
    /// `groups`, `cognito:groups`.
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
    /// When set, only these subjects are allowed.
    #[serde(default)]
    pub allowed_subjects: Vec<String>,
    /// Claims that must have one of the listed values (e.g. a tenant or
    /// organisation ID).
    #[serde(default)]
    pub required_claims: BTreeMap<String, Vec<String>>,
    /// Models this provider's callers may use; all when absent.
    pub models: Option<Vec<String>>,
    /// Limits per caller.
    #[serde(default = "default_rpm")]
    pub rpm: u32,
    #[serde(default = "default_tpm")]
    pub tpm: u64,
    #[serde(default = "default_principal_concurrency")]
    pub max_concurrency: u32,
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

/// RFC 7662 token introspection, authenticated with client_secret_basic.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Introspection {
    pub url: String,
    pub client_id: String,
    pub client_secret_file: PathBuf,
    /// How long an active token's answer is reused (never past its expiry).
    #[serde(default = "default_introspection_cache")]
    pub cache_secs: u64,
}

fn default_subject_claim() -> String {
    "sub".into()
}
fn default_name_claims() -> Vec<String> {
    [
        "preferred_username",
        "email",
        "upn",
        "username",
        "client_id",
        "azp",
    ]
    .map(String::from)
    .to_vec()
}
fn default_roles_claim() -> String {
    "roles".into()
}
fn default_introspection_cache() -> u64 {
    60
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    /// Targets in order; the next one only when the previous cannot serve.
    #[default]
    Priority,
    /// Spread by weight; the others remain fallbacks.
    Weighted,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRoute {
    /// Name clients send in `model` (or the Azure deployment name).
    pub name: String,
    #[serde(default)]
    pub strategy: Strategy,
    pub targets: Vec<Target>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// A pool of Fleet nodes or static backends.
    pub pool: Option<String>,
    /// An external provider.
    pub provider: Option<String>,
    /// Model name sent upstream; defaults to the pool name, or the route name
    /// for providers.
    pub model: Option<String>,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub name: String,
    /// OpenAI-compatible base URL including the version path, e.g.
    /// https://x.openai.azure.com/openai/v1 or https://api.openai.com/v1.
    pub base_url: String,
    #[serde(default)]
    pub auth: ProviderAuth,
    /// Extra request headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum ProviderAuth {
    #[default]
    None,
    /// Key from a file, sent as `Authorization: Bearer` or in `header`
    /// (e.g. `api-key` for Azure OpenAI).
    ApiKey {
        key_file: PathBuf,
        #[serde(default = "default_auth_header")]
        header: String,
    },
    /// Entra token of the VM's managed identity for `resource`.
    ManagedIdentity {
        #[serde(default = "default_cognitive_resource")]
        resource: String,
        client_id: Option<String>,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticPool {
    pub name: String,
    /// Backend base URLs (without `/v1`).
    pub backends: Vec<String>,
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
            send_timeout_ms: 60_000,
            websocket_idle_timeout_ms: 600_000,
            trusted_proxies: Vec::new(),
            client_ip_header: "x-forwarded-for".into(),
            require_header: None,
        }
    }
}

/// Positive validation of request parameters that drive backend cost.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RequestLimits {
    pub max_output_tokens: u64,
    pub max_n: u64,
    pub max_messages: usize,
    pub max_logprobs: u64,
    pub max_stop_sequences: usize,
}

impl Default for RequestLimits {
    fn default() -> Self {
        Self {
            max_output_tokens: 16_384,
            max_n: 4,
            max_messages: 2_048,
            max_logprobs: 20,
            max_stop_sequences: 8,
        }
    }
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Timeouts {
    pub connect_ms: u64,
    /// Until response headers and, for streams, the first chunk arrive.
    pub first_byte_ms: u64,
    /// Longest silence between stream chunks.
    pub idle_ms: u64,
    pub total_ms: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect_ms: 3_000,
            first_byte_ms: 60_000,
            idle_ms: 60_000,
            total_ms: 1_800_000,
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
    pub fn total(&self) -> Duration {
        Duration::from_millis(self.total_ms)
    }
}

/// Temporarily block client IPs that repeatedly fail authentication.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthLockout {
    pub max_failures: u32,
    pub window_secs: u64,
    pub block_secs: u64,
}

impl Default for AuthLockout {
    fn default() -> Self {
        Self {
            max_failures: 20,
            window_secs: 60,
            block_secs: 600,
        }
    }
}

/// Passive circuit breaking on connection failures and 502/503/504.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Circuit {
    pub open_ms: u64,
}

impl Default for Circuit {
    fn default() -> Self {
        Self { open_ms: 10_000 }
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
fn default_max_concurrent() -> usize {
    2048
}
fn default_max_attempts() -> usize {
    3
}
fn default_rpm() -> u32 {
    600
}
fn default_tpm() -> u64 {
    1_000_000
}
fn default_principal_concurrency() -> u32 {
    32
}
fn default_weight() -> u32 {
    1
}
fn default_jwks_url() -> String {
    "https://login.microsoftonline.com/common/discovery/v2.0/keys".into()
}
fn default_auth_header() -> String {
    "authorization".into()
}
fn default_cognitive_resource() -> String {
    "https://cognitiveservices.azure.com".into()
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
            keys_file: PathBuf::new(),
            backend_api_key_file: None,
            request_log: None,
            node_table_file: None,
            trust_loopback_forwarded_for: false,
            max_body_bytes: default_max_body_bytes(),
            max_concurrent_requests: default_max_concurrent(),
            max_attempts: default_max_attempts(),
            timeouts: Timeouts::default(),
            auth_lockout: AuthLockout::default(),
            circuit: Circuit::default(),
            edge: Edge::default(),
            request_limits: RequestLimits::default(),
            waf: None,
            security: SecurityConfig::default(),
            sites: Vec::new(),
            entra: None,
            oauth: Vec::new(),
            xdp: None,
            http3: false,
            models: Vec::new(),
            providers: Vec::new(),
            pools: Vec::new(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let config: Config =
            toml::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(self.max_attempts >= 1, "max_attempts must be at least 1");
        ensure!(
            self.max_body_bytes >= 1024,
            "max_body_bytes is unreasonably small"
        );

        let mut hosts = HashSet::new();
        let mut default_sites = 0;
        for site in &self.sites {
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
            if site.kind == SiteKind::Static {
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
            if let Some(check) = &site.health_check {
                ensure!(
                    site.kind == SiteKind::Proxy,
                    "health_check is for proxy sites"
                );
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
                    site.kind != SiteKind::Llm,
                    "forward_auth is for proxy and static sites (LLM sites have their own authentication)"
                );
                ensure!(
                    auth.url.starts_with("http://") || auth.url.starts_with("https://"),
                    "forward_auth.url must be an http(s) URL"
                );
                for name in &auth.copy_headers {
                    ensure!(
                        axum::http::HeaderName::from_bytes(name.as_bytes()).is_ok(),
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
            if site.kind == SiteKind::Proxy {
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

        let providers: HashSet<&str> = self.providers.iter().map(|p| p.name.as_str()).collect();
        ensure!(
            providers.len() == self.providers.len(),
            "duplicate provider names"
        );
        let pools: HashSet<&str> = self.pools.iter().map(|p| p.name.as_str()).collect();
        ensure!(pools.len() == self.pools.len(), "duplicate pool names");
        let mut names = HashSet::new();
        for route in &self.models {
            ensure!(
                names.insert(route.name.as_str()),
                "duplicate model {}",
                route.name
            );
            ensure!(
                !route.targets.is_empty(),
                "model {} has no targets",
                route.name
            );
            for target in &route.targets {
                match (&target.pool, &target.provider) {
                    (Some(_), None) => {}
                    (None, Some(p)) => ensure!(
                        providers.contains(p.as_str()),
                        "model {} uses unknown provider {p}",
                        route.name
                    ),
                    _ => anyhow::bail!(
                        "each target of model {} needs exactly one of pool or provider",
                        route.name
                    ),
                }
            }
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
        if let Some(entra) = &self.entra {
            ensure!(!entra.tenants.is_empty(), "entra.tenants must not be empty");
            ensure!(
                !entra.audiences.is_empty(),
                "entra.audiences must not be empty"
            );
        }
        ensure!(!self.http3 || self.tls.is_some(), "http3 needs [tls]");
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
            crate::security::ipset::IpSet::parse(xdp.allow.iter().map(String::as_str))
                .context("xdp.allow")?;
        }
        let mut names: HashSet<&str> = HashSet::new();
        if self.entra.is_some() {
            names.insert("entra");
        }
        for o in &self.oauth {
            ensure!(
                !o.name.is_empty()
                    && o.name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "oauth.name {:?}: letters, digits, - and _ only",
                o.name
            );
            ensure!(
                names.insert(&o.name),
                "oauth provider {} is defined twice (entra is taken by [entra])",
                o.name
            );
            ensure!(
                o.issuer.is_some() || o.introspection.is_some(),
                "oauth {}: set issuer (JWT access tokens) or introspection (opaque tokens)",
                o.name
            );
            ensure!(
                o.jwks_url.is_none() || o.issuer.is_some(),
                "oauth {}: jwks_url needs issuer",
                o.name
            );
            // Without an audience or scope, tokens the provider issued for
            // any other application would be accepted.
            ensure!(
                !o.audiences.is_empty() || !o.required_scopes.is_empty(),
                "oauth {}: set audiences or required_scopes",
                o.name
            );
            for url in o
                .issuer
                .iter()
                .chain(&o.jwks_url)
                .chain(o.introspection.as_ref().map(|i| &i.url))
            {
                ensure!(
                    url.starts_with("https://")
                        || url.starts_with("http://127.0.0.1")
                        || url.starts_with("http://localhost"),
                    "oauth {}: {url} must be https",
                    o.name
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_example_is_valid() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/standalone/gateway.example.toml");
        let text = std::fs::read_to_string(path).unwrap();
        let config: Config = toml::from_str(&text).unwrap();
        config.validate().unwrap();
        assert!(config.security.policy_file.is_some());
    }

    #[test]
    fn oauth_providers_are_checked() {
        #[derive(Deserialize)]
        struct Auth {
            #[serde(default)]
            oauth: Vec<OAuth>,
            entra: Option<Entra>,
        }
        let check = |text: &str| {
            let auth: Auth = toml::from_str(text).unwrap();
            let config = Config {
                oauth: auth.oauth,
                entra: auth.entra,
                ..Config::default()
            };
            config.validate().map_err(|e| e.to_string())
        };
        let ok = "[[oauth]]\nname = \"okta\"\nissuer = \"https://example.okta.com\"\naudiences = [\"api://fleet\"]\n";
        assert_eq!(check(ok), Ok(()));
        assert!(
            check(&ok.replace("audiences = [\"api://fleet\"]", ""))
                .unwrap_err()
                .contains("audiences or required_scopes")
        );
        assert!(
            check(&ok.replace("https://example", "http://example"))
                .unwrap_err()
                .contains("https")
        );
        assert!(check(&format!("{ok}{ok}")).unwrap_err().contains("twice"));
        assert!(
            check("[[oauth]]\nname = \"x\"\naudiences = [\"a\"]\n")
                .unwrap_err()
                .contains("issuer")
        );
        let entra = "[entra]\ntenants = [\"t\"]\naudiences = [\"a\"]\n";
        assert!(
            check(&format!("{entra}{}", ok.replace("okta", "entra")))
                .unwrap_err()
                .contains("twice")
        );
    }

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
}
