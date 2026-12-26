//! Security policy file: IP sets, geography, request rules, automatic bans
//! and CRS tuning. Compiled into matchers once per (re)load.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, bail, ensure};
use http::{HeaderMap, HeaderName};
use regex::Regex;
use serde::Deserialize;

use super::antivirus::AntivirusConfig;
use super::bots::{Bot, BotConfig, Lookups, compile_bots};
use super::challenge::ChallengeConfig;
use super::feeds::{Feed, Feeds};
use super::geo::{Geo, GeoInfo};
use super::ipset::IpSet;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFile {
    #[serde(default)]
    pub geo: GeoFiles,
    /// Named address lists usable in rule conditions.
    #[serde(default)]
    pub ip_sets: BTreeMap<String, IpSetSource>,
    /// Ban addresses that keep getting blocked.
    pub auto_ban: Option<AutoBan>,
    /// Evaluated in order before the WAF; the first allow, block,
    /// rate-limit, ban or challenge decision ends evaluation.
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub waf: WafTuning,
    /// Proof-of-work settings for challenge rules.
    pub challenge: Option<ChallengeConfig>,
    /// Crawlers verified by reverse DNS, in addition to the built-in ones
    /// (Googlebot, Bingbot, Applebot, Yandex, Baidu, Petal, Naver, Sogou).
    #[serde(default)]
    pub bots: Vec<BotConfig>,
    /// Deep inspection for reverse-proxy sites, keyed by any hostname of
    /// the site.
    #[serde(default)]
    pub sites: BTreeMap<String, SiteInspection>,
    /// ClamAV daemon for `scan_uploads`.
    pub antivirus: Option<AntivirusConfig>,
    /// Client reputation: signals, the ladder of responses, escalation.
    pub reputation: Option<super::reputation::ReputationConfig>,
    /// JA4 fingerprints refused before the TLS handshake.
    #[serde(default)]
    pub ja4_deny: Vec<String>,
    /// The under-attack mode's settings and automatic trigger.
    pub under_attack: Option<super::under_attack::UnderAttackConfig>,
    /// Behaviour detectors over responses (failed logins, 404 bursts...).
    #[serde(default)]
    pub behavior: Vec<super::behavior::BehaviorConfig>,
    /// Client consistency checks: a browser User-Agent its TLS fingerprint,
    /// headers or HTTP/2 settings contradict.
    pub client_checks: Option<ClientChecks>,
    /// Threat intelligence export on the public listener (`/.wafi/intel`).
    pub intel: Option<IntelConfig>,
    /// Sections of extension modules (`[llm]`, ...), compiled by them.
    #[serde(skip)]
    pub ext: BTreeMap<String, toml::Value>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteInspection {
    /// Run the CRS response rules (data leakage, SQL error pages, web
    /// shells) over upstream responses.
    #[serde(default)]
    pub inspect_responses: bool,
    /// Responses are buffered and inspected up to this size; beyond it only
    /// the first part is inspected.
    #[serde(default = "default_response_limit")]
    pub response_limit_bytes: usize,
    /// Response content types inspected.
    #[serde(default = "default_response_types")]
    pub response_types: Vec<String>,
    /// JSON Schema validation of request bodies.
    #[serde(default)]
    pub schemas: Vec<SchemaRoute>,
    /// Scan multipart uploads and binary bodies with ClamAV.
    #[serde(default)]
    pub scan_uploads: bool,
    /// Inspect WebSocket messages.
    pub websocket: Option<WebSocketInspection>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchemaRoute {
    /// Exact path, or a prefix ending in `*` (`/api/orders/*`).
    pub path: String,
    #[serde(default = "default_schema_methods")]
    pub methods: Vec<String>,
    /// JSON Schema file (draft 4 to 2020-12); local `$ref`s resolve
    /// relative to it.
    pub schema_file: PathBuf,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WebSocketInspection {
    /// Run the WAF over client messages (text as JSON; other text wrapped).
    #[serde(default = "default_true")]
    pub waf: bool,
    #[serde(default = "default_ws_message")]
    pub max_message_bytes: usize,
    /// Client messages per minute per connection; 0: unlimited.
    #[serde(default)]
    pub max_messages_per_minute: u32,
    #[serde(default = "default_true")]
    pub allow_binary: bool,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GeoFiles {
    /// MaxMind GeoLite2/GeoIP2 Country or DB-IP Country Lite (.mmdb).
    pub country_database: Option<PathBuf>,
    /// MaxMind GeoLite2 ASN or DB-IP ASN Lite (.mmdb).
    pub asn_database: Option<PathBuf>,
}

/// Any combination of inline addresses, a local file and a URL feed.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpSetSource {
    #[serde(default)]
    pub addresses: Vec<String>,
    /// One address or CIDR per line; `#` and `;` start comments.
    pub file: Option<PathBuf>,
    /// Downloaded list in the same format (e.g. Spamhaus DROP), refreshed
    /// periodically and cached on disk.
    pub url: Option<String>,
    #[serde(default = "default_refresh")]
    pub refresh_secs: u64,
    /// Request headers for `url`.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// A bearer token for `url` (another deployment's intelligence export).
    pub bearer_token_file: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AutoBan {
    /// Blocked requests from one address within `window_secs`...
    #[serde(default = "default_ban_threshold")]
    pub threshold: u64,
    #[serde(default = "default_ban_window")]
    pub window_secs: u64,
    /// ...ban it for this long.
    #[serde(default = "default_ban_secs")]
    pub ban_secs: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// Skip the remaining rules and the WAF.
    Allow,
    Block,
    /// Record and continue.
    Log,
    RateLimit,
    /// Block and ban the address for `ban_secs`.
    Ban,
    /// Require a browser proof-of-work challenge.
    Challenge,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub name: String,
    pub action: ActionKind,
    /// All given conditions must hold; a list matches any of its entries.
    /// Without conditions the rule matches every request.
    #[serde(default)]
    pub when: Conditions,
    /// The rule does not apply when these conditions hold.
    pub unless: Option<Conditions>,
    /// Response status for block and ban (403) or rate_limit (429).
    pub status: Option<u16>,
    pub limit: Option<RateLimitConfig>,
    pub ban_secs: Option<u64>,
    /// Record what the rule would do without doing it.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    pub requests: u64,
    pub window_secs: u64,
    /// What a counter is kept per: any of ip, host, path, method, country,
    /// asn, header:<name>. Empty: one counter for all matching requests.
    #[serde(default = "default_limit_by")]
    pub by: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Conditions {
    /// Addresses or CIDRs.
    #[serde(default)]
    pub ip: Vec<String>,
    /// Names from `[ip_sets]`.
    #[serde(default)]
    pub ip_set: Vec<String>,
    /// ISO country codes (needs `[geo] country_database`).
    #[serde(default)]
    pub country: Vec<String>,
    /// Autonomous system numbers (needs an ASN database).
    #[serde(default)]
    pub asn: Vec<u32>,
    /// Hostnames; `*.example.com` matches subdomains.
    #[serde(default)]
    pub host: Vec<String>,
    /// Path prefixes (after percent-decoding and dot-segment removal).
    #[serde(default)]
    pub path: Vec<String>,
    pub path_regex: Option<String>,
    #[serde(default)]
    pub method: Vec<String>,
    pub user_agent: Option<String>,
    /// Header name to regex; the header must be present and match.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Regex over the raw query string.
    pub query: Option<String>,
    /// JA4 TLS client fingerprints.
    #[serde(default)]
    pub ja4: Vec<String>,
    /// The client is (true) or is not (false) a crawler verified through
    /// reverse and forward DNS.
    pub verified_bot: Option<bool>,
    /// The User-Agent claims to be a known crawler (verified or not).
    pub claimed_bot: Option<bool>,
    /// Verified crawlers by name (googlebot, bingbot, ...).
    #[serde(default)]
    pub bot: Vec<String>,
    /// DNS blocklist zones (e.g. zen.spamhaus.org); matches when listed in any.
    #[serde(default)]
    pub dnsbl: Vec<String>,
    /// The client is (true) or is not (false) the browser its User-Agent
    /// claims, by its TLS fingerprint, headers and HTTP/2 settings.
    pub client_mismatch: Option<bool>,
    /// HTTP/2 fingerprints (`SETTINGS|WINDOW_UPDATE`, as
    /// `1:65536;2:0;4:6291456;6:262144|15663105`).
    #[serde(default)]
    pub h2_fingerprint: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntelConfig {
    /// Bearer token other deployments present (`GET /.wafi/intel`).
    pub export_token_file: PathBuf,
    /// Clients listed from this reputation score up.
    #[serde(default = "default_intel_score")]
    pub min_score: f64,
    /// Bans (clients and networks) listed too.
    #[serde(default = "default_true")]
    pub include_bans: bool,
}

/// `[intel]`, with its token read.
#[derive(Clone, Debug)]
pub struct IntelExport {
    pub token: String,
    pub min_score: f64,
    pub include_bans: bool,
}

fn default_intel_score() -> f64 {
    20.0
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientChecks {
    /// Signal the reputation (`client_mismatch`) and audit, once per client
    /// every ten minutes.
    #[serde(default = "default_true")]
    pub signal: bool,
}

/// CRS settings for all sites and per site.
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WafTuning {
    #[serde(flatten)]
    pub global: CrsTuning,
    /// Keyed by any hostname of a configured site.
    #[serde(default)]
    pub sites: BTreeMap<String, CrsTuning>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CrsTuning {
    /// CRS paranoia level 1-4.
    pub paranoia: Option<u8>,
    /// Inbound anomaly score that blocks (CRS default 5).
    pub anomaly_threshold: Option<u32>,
    /// Rule IDs or ranges ("942100" or "942100-942999") to turn off.
    #[serde(default)]
    pub disable_rules: Vec<String>,
    /// Stop rules from inspecting specific variables.
    #[serde(default)]
    pub exclusions: Vec<Exclusion>,
    /// Replaces the allowed methods (e.g. ["GET", "POST", "PUT"]).
    pub allowed_methods: Option<Vec<String>>,
    /// Replaces the allowed request content types.
    pub allowed_content_types: Option<Vec<String>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Exclusion {
    /// Rule IDs (single IDs, not ranges).
    #[serde(default)]
    pub rules: Vec<String>,
    /// CRS tags, e.g. `attack-xss`, `attack-sqli`.
    #[serde(default)]
    pub tags: Vec<String>,
    /// A ModSecurity target such as `ARGS:password` or `REQUEST_COOKIES:session`.
    pub target: String,
    /// Only for paths starting with this prefix.
    pub path: Option<String>,
}

fn default_refresh() -> u64 {
    86_400
}
fn default_ban_threshold() -> u64 {
    20
}
fn default_ban_window() -> u64 {
    60
}
fn default_ban_secs() -> u64 {
    3_600
}
fn default_true() -> bool {
    true
}
fn default_response_limit() -> usize {
    1024 * 1024
}
fn default_response_types() -> Vec<String> {
    [
        "text/html",
        "text/plain",
        "application/json",
        "application/xml",
        "text/xml",
    ]
    .map(String::from)
    .to_vec()
}
fn default_schema_methods() -> Vec<String> {
    ["POST", "PUT", "PATCH"].map(String::from).to_vec()
}
fn default_ws_message() -> usize {
    1024 * 1024
}
fn default_limit_by() -> Vec<String> {
    vec!["ip".into()]
}

/// What the rules see of a request.
pub struct Facts<'a> {
    pub ip: IpAddr,
    pub geo: &'a GeoInfo,
    pub host: &'a str,
    pub method: &'a str,
    /// Normalized with [`normalize_path`].
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a HeaderMap,
    pub ja4: Option<&'a str>,
    /// DNS answers (verified bots, blocklists), looked up on demand.
    pub lookups: &'a Lookups,
    /// Why the client is not the browser it claims (`client_checks`).
    pub mismatch: Option<&'a str>,
    /// The HTTP/2 fingerprint of the client's connection.
    pub h2: Option<&'a str>,
}

impl Facts<'_> {
    pub fn user_agent(&self) -> Option<&str> {
        self.headers
            .get(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
    }
}

/// Percent-decode, use `/` for `\`, drop path parameters (`;...` in a
/// segment), collapse repeated slashes and resolve `.`/`..` segments, so
/// `/%61dmin`, `//admin`, `/x/../admin`, `/admin;x` and `/x/..;/admin` all
/// match a rule for `/admin`: Java servers (Tomcat, Jetty, Spring) route
/// `/public/..;/admin` to `/admin`, and a rule must see what they see.
pub fn normalize_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            decoded.push((hi * 16 + lo) as u8);
            i += 3;
            continue;
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    let text = String::from_utf8_lossy(&decoded).replace('\\', "/");
    let mut segments: Vec<&str> = Vec::new();
    for segment in text.split('/') {
        let segment = segment.split(';').next().unwrap_or_default();
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    let mut out = String::with_capacity(text.len());
    for s in &segments {
        out.push('/');
        out.push_str(s);
    }
    if out.is_empty() || (text.ends_with('/') && !segments.is_empty()) {
        out.push('/');
    }
    out
}

/// A named set: fixed addresses plus any URL feeds (updated in place).
#[derive(Clone, Default)]
pub struct IpMatcher {
    fixed: Arc<IpSet>,
    feeds: Vec<Arc<Feed>>,
}

impl IpMatcher {
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.fixed.contains(ip) || self.feeds.iter().any(|f| f.contains(ip))
    }

    /// Everything in the set now (feeds as last downloaded).
    pub fn snapshot(&self) -> IpSet {
        self.feeds.iter().fold((*self.fixed).clone(), |set, feed| {
            set.union(&feed.snapshot())
        })
    }
}

enum HostPattern {
    Exact(String),
    Suffix(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LimitPart {
    Ip,
    Host,
    Path,
    Method,
    Country,
    Asn,
    Ja4,
    Header(HeaderName),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Allow,
    Block {
        status: u16,
    },
    Log,
    RateLimit {
        requests: u64,
        window_secs: u64,
        by: Vec<LimitPart>,
        status: u16,
    },
    Ban {
        secs: u64,
        status: u16,
    },
    Challenge,
}

impl Action {
    pub fn name(&self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Block { .. } => "block",
            Action::Log => "log",
            Action::RateLimit { .. } => "rate_limit",
            Action::Ban { .. } => "ban",
            Action::Challenge => "challenge",
        }
    }
}

#[derive(Default)]
struct Matcher {
    ip: Vec<IpMatcher>,
    country: HashSet<String>,
    asn: HashSet<u32>,
    host: Vec<HostPattern>,
    path: Vec<String>,
    path_regex: Option<Regex>,
    method: Vec<String>,
    user_agent: Option<Regex>,
    headers: Vec<(HeaderName, Regex)>,
    query: Option<Regex>,
    ja4: HashSet<String>,
    verified_bot: Option<bool>,
    claimed_bot: Option<bool>,
    bot: Vec<String>,
    dnsbl: Vec<String>,
    client_mismatch: Option<bool>,
    h2: HashSet<String>,
}

impl Matcher {
    fn needs_dns(&self) -> bool {
        self.verified_bot.is_some() || !self.bot.is_empty() || !self.dnsbl.is_empty()
    }

    async fn matches(&self, f: &Facts<'_>, bots: &[Bot]) -> bool {
        if !self.matches_local(f, bots) {
            return false;
        }
        if !self.needs_dns() {
            return true;
        }
        if self.verified_bot.is_some() || !self.bot.is_empty() {
            let verified = f.lookups.verified_bot(bots, f.ip, f.user_agent()).await;
            if self
                .verified_bot
                .is_some_and(|want| want != verified.is_some())
            {
                return false;
            }
            if !self.bot.is_empty() && !verified.is_some_and(|name| self.bot.contains(&name)) {
                return false;
            }
        }
        if !self.dnsbl.is_empty() {
            let mut listed = false;
            for zone in &self.dnsbl {
                if f.lookups.listed(f.ip, zone).await {
                    listed = true;
                    break;
                }
            }
            if !listed {
                return false;
            }
        }
        true
    }

    /// Conditions that need no network lookups.
    fn matches_local(&self, f: &Facts<'_>, bots: &[Bot]) -> bool {
        (self.ip.is_empty() || self.ip.iter().any(|s| s.contains(f.ip)))
            && (self.country.is_empty()
                || f.geo
                    .country
                    .as_ref()
                    .is_some_and(|c| self.country.contains(c)))
            && (self.asn.is_empty() || f.geo.asn.is_some_and(|a| self.asn.contains(&a)))
            && (self.host.is_empty()
                || self.host.iter().any(|p| match p {
                    HostPattern::Exact(h) => f.host == h,
                    HostPattern::Suffix(s) => f.host.ends_with(s.as_str()),
                }))
            && (self.path.is_empty() || self.path.iter().any(|p| f.path.starts_with(p.as_str())))
            && self.path_regex.as_ref().is_none_or(|r| r.is_match(f.path))
            && (self.method.is_empty()
                || self.method.iter().any(|m| m.eq_ignore_ascii_case(f.method)))
            && self.user_agent.as_ref().is_none_or(|r| {
                f.headers
                    .get(http::header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|ua| r.is_match(ua))
            })
            && self.headers.iter().all(|(name, r)| {
                f.headers
                    .get_all(name)
                    .iter()
                    .any(|v| v.to_str().is_ok_and(|v| r.is_match(v)))
            })
            && self.query.as_ref().is_none_or(|r| r.is_match(f.query))
            && (self.ja4.is_empty() || f.ja4.is_some_and(|j| self.ja4.contains(j)))
            && self
                .client_mismatch
                .is_none_or(|want| want == f.mismatch.is_some())
            && (self.h2.is_empty() || f.h2.is_some_and(|h| self.h2.contains(h)))
            && self.claimed_bot.is_none_or(|want| {
                want == f
                    .user_agent()
                    .and_then(|ua| super::bots::claimed(bots, ua))
                    .is_some()
            })
    }
}

pub struct Rule {
    pub name: String,
    pub action: Action,
    pub dry_run: bool,
    when: Matcher,
    unless: Option<Matcher>,
}

impl Rule {
    pub async fn matches(&self, facts: &Facts<'_>, bots: &[Bot]) -> bool {
        if !self.when.matches(facts, bots).await {
            return false;
        }
        match &self.unless {
            Some(unless) => !unless.matches(facts, bots).await,
            None => true,
        }
    }

    /// The rate-limit counter this request belongs to.
    pub fn limit_key(&self, f: &Facts<'_>) -> String {
        let Action::RateLimit { by, .. } = &self.action else {
            return self.name.clone();
        };
        let mut key = self.name.clone();
        for part in by {
            key.push('|');
            match part {
                LimitPart::Ip => key.push_str(&super::ipset::client_key(f.ip).to_string()),
                LimitPart::Host => key.push_str(f.host),
                LimitPart::Path => key.push_str(f.path),
                LimitPart::Method => key.push_str(f.method),
                LimitPart::Country => key.push_str(f.geo.country.as_deref().unwrap_or("-")),
                LimitPart::Asn => key.push_str(&f.geo.asn.unwrap_or(0).to_string()),
                LimitPart::Ja4 => key.push_str(f.ja4.unwrap_or("-")),
                LimitPart::Header(name) => key.push_str(
                    f.headers
                        .get(name)
                        .and_then(|v| v.to_str().ok())
                        .map_or("-", |v| &v[..v.len().min(256)]),
                ),
            }
        }
        key
    }
}

#[derive(Default)]
pub struct Policy {
    pub rules: Vec<Rule>,
    pub auto_ban: Option<AutoBan>,
    pub geo: Geo,
    pub waf: WafTuning,
    /// Files whose changes trigger a reload (policy, IP lists, databases).
    pub watched: Vec<PathBuf>,
    /// Feed URLs in use.
    pub feed_urls: HashSet<String>,
    /// `[ip_sets]` by name.
    pub ip_sets: BTreeMap<String, IpMatcher>,
    pub bots: Vec<Bot>,
    pub challenge: ChallengeConfig,
    /// Deep inspection by site name.
    pub sites: std::collections::HashMap<String, Arc<SitePolicy>>,
    pub antivirus: Option<AntivirusConfig>,
    pub reputation: Option<super::reputation::ReputationPolicy>,
    pub ja4_deny: HashSet<String>,
    pub under_attack: super::under_attack::UnderAttackConfig,
    pub behavior: Vec<super::behavior::Detector>,
    /// Signal client mismatches (`[client_checks]`).
    pub client_checks: Option<ClientChecks>,
    /// Requests' consistency is checked (signalled, or a rule asks).
    pub checks_clients: bool,
    /// A rule asks for HTTP/2 fingerprints.
    pub uses_h2: bool,
    pub intel: Option<IntelExport>,
    /// Compiled sections of extension modules, by section name.
    pub parts: std::collections::HashMap<String, crate::ext::PolicyPart>,
}

pub struct SchemaCheck {
    path: String,
    prefix: bool,
    methods: Vec<String>,
    pub file: PathBuf,
    pub validator: crate::json_schema::Validator,
}

pub struct SitePolicy {
    pub inspect_responses: bool,
    pub response_limit_bytes: usize,
    pub response_types: Vec<String>,
    pub schemas: Vec<SchemaCheck>,
    pub scan_uploads: bool,
    pub websocket: Option<WebSocketInspection>,
}

impl SitePolicy {
    /// The schema for a request, if one applies. Paths are compared as
    /// the policy rules see them (percent-decoded, `.`/`..` resolved), and
    /// also without regard to case or a trailing slash: many applications
    /// route `/api/Orders/` to the handler of `/api/orders`, and the schema
    /// must not be sidestepped that way.
    pub fn schema_for(&self, method: &str, path: &str) -> Option<&SchemaCheck> {
        fn canonical(path: &str) -> String {
            let path = normalize_path(path).to_ascii_lowercase();
            match path.trim_end_matches('/') {
                "" => "/".into(),
                trimmed => trimmed.into(),
            }
        }
        let path = canonical(path);
        self.schemas.iter().find(|s| {
            s.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
                && if s.prefix {
                    path.starts_with(&canonical(&s.path))
                } else {
                    path == canonical(&s.path)
                }
        })
    }

    /// Whether responses of this content type are inspected.
    pub fn inspects(&self, content_type: Option<&str>) -> bool {
        if !self.inspect_responses {
            return false;
        }
        // RFC 9110 §5.3 allows proxies/HTTP2 to fold multiple `Content-Type`
        // headers into one comma-separated value (e.g. `image/png, text/html`);
        // treat any unquoted comma as an ambiguous multi-value Content-Type.
        if content_type.is_some_and(has_unquoted_comma) {
            return true;
        }
        let media = content_type
            .and_then(|c| c.split(';').next())
            .map(|c| c.trim().to_ascii_lowercase())
            .unwrap_or_default();
        self.response_types
            .iter()
            .any(|t| t.eq_ignore_ascii_case(&media))
    }

    /// Whether a response with `headers` should be inspected: checks every
    /// `Content-Type` header value and treats duplicate, comma-folded, or
    /// non-UTF-8 `Content-Type` headers as inspectable when response inspection
    /// is on.
    pub fn inspects_headers(&self, headers: &http::HeaderMap) -> bool {
        if !self.inspect_responses {
            return false;
        }
        let mut cts = headers.get_all(http::header::CONTENT_TYPE).iter();
        let Some(first) = cts.next() else {
            return self.inspects(None);
        };
        let mut matched = first.to_str().map_or(true, |s| self.inspects(Some(s)));
        let mut duplicate = false;
        for next in cts {
            duplicate = true;
            if next.to_str().map_or(true, |s| self.inspects(Some(s))) {
                matched = true;
            }
        }
        matched || duplicate
    }
}

fn has_unquoted_comma(value: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    for b in value.bytes() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_quotes => escaped = true,
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => return true,
            _ => {}
        }
    }
    false
}

fn regex(field: &str, rule: &str, pattern: &str) -> anyhow::Result<Regex> {
    regex::RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .build()
        .with_context(|| format!("rule {rule}: invalid {field} regex"))
}

/// Host-trusted local filesystem paths (scoped strictly by role), secret-bearing
/// feeds, and endpoints loaded from the local on-disk `policy_file`. Remote HTTP
/// policy submissions (`POST /admin/v1/security/policy/validate` and
/// `POST /admin/v1/security/policy`) may keep these unchanged in their original
/// role, but cannot introduce new local filesystem paths, reuse a path across
/// roles (e.g. `intel.export_token_file` as an `ip_sets.*.file`), redirect
/// `bearer_token_file` to a different URL, mutate `antivirus.clamd`, or alter
/// extension endpoints/credential files.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TrustedPolicyRefs {
    #[serde(default)]
    pub ip_set_files: HashSet<PathBuf>,
    #[serde(default)]
    pub geo_country_db: Option<PathBuf>,
    #[serde(default)]
    pub geo_asn_db: Option<PathBuf>,
    #[serde(default)]
    pub schema_files: HashSet<PathBuf>,
    #[serde(default)]
    pub intel_export_token_file: Option<PathBuf>,
    #[serde(default)]
    pub bearer_token_feeds: HashSet<(String, PathBuf)>,
    #[serde(default)]
    pub feed_urls: HashSet<String>,
    #[serde(default)]
    pub antivirus_clamd: Option<String>,
    #[serde(default)]
    pub ext_sensitive: BTreeMap<String, toml::Value>,
}

fn collect_ext_sensitive(
    prefix: &str,
    value: &toml::Value,
    out: &mut BTreeMap<String, toml::Value>,
) {
    match value {
        toml::Value::Table(map) => {
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                if matches!(
                    k.as_str(),
                    "endpoint" | "auth" | "model_dir" | "url" | "clamd"
                ) || k.ends_with("_file")
                    || k.ends_with("_dir")
                    || k.ends_with("_path")
                    || k.ends_with("_database")
                {
                    out.insert(path, v.clone());
                } else {
                    collect_ext_sensitive(&path, v, out);
                }
            }
        }
        toml::Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                collect_ext_sensitive(&format!("{prefix}[{idx}]"), item, out);
            }
        }
        _ => {}
    }
}

impl PolicyFile {
    /// Extract the set of host-trusted local file references, secret-bearing
    /// feeds, and sensitive endpoints from a policy loaded from local disk.
    pub fn extract_trusted_refs(&self) -> TrustedPolicyRefs {
        let mut refs = TrustedPolicyRefs::default();
        for source in self.ip_sets.values() {
            if let Some(p) = &source.file {
                refs.ip_set_files.insert(p.clone());
            }
            if let Some(url) = &source.url {
                refs.feed_urls.insert(url.clone());
                if let Some(tok) = &source.bearer_token_file {
                    refs.bearer_token_feeds.insert((url.clone(), tok.clone()));
                }
            }
        }
        refs.geo_country_db = self.geo.country_database.clone();
        refs.geo_asn_db = self.geo.asn_database.clone();
        for site in self.sites.values() {
            for route in &site.schemas {
                refs.schema_files.insert(route.schema_file.clone());
            }
        }
        refs.intel_export_token_file = self.intel.as_ref().map(|i| i.export_token_file.clone());
        if let Some(av) = &self.antivirus {
            refs.antivirus_clamd = Some(av.clamd.clone());
        }
        for (section, value) in &self.ext {
            collect_ext_sensitive(section, value, &mut refs.ext_sensitive);
        }
        refs
    }

    /// Verify that a policy submitted over the HTTP admin API does not
    /// introduce arbitrary host filesystem paths, swap paths across roles,
    /// redirect secret token files to new URLs, target private/internal SSRF
    /// destinations, or alter host-only sockets/endpoints.
    pub fn validate_remote_submission(&self, trusted: &TrustedPolicyRefs) -> anyhow::Result<()> {
        for (name, source) in &self.ip_sets {
            if let Some(path) = &source.file {
                ensure!(
                    trusted.ip_set_files.contains(path),
                    "ip_sets.{name}.file cannot introduce or change local filesystem paths via HTTP policy API"
                );
            }
            if let Some(tok) = &source.bearer_token_file {
                let url = source.url.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("ip_sets.{name}.bearer_token_file requires a trusted url")
                })?;
                ensure!(
                    trusted
                        .bearer_token_feeds
                        .contains(&(url.to_string(), tok.clone())),
                    "ip_sets.{name}.bearer_token_file cannot reference a new file or redirect to a different url via HTTP policy API"
                );
            }
            if let Some(url) = &source.url
                && !trusted.feed_urls.contains(url)
            {
                super::feeds::validate_public_feed_url(url)
                    .with_context(|| format!("ip_sets.{name}.url"))?;
            }
        }
        if let Some(path) = &self.geo.country_database {
            ensure!(
                trusted.geo_country_db.as_ref() == Some(path),
                "geo.country_database cannot introduce or change local filesystem paths via HTTP policy API"
            );
        }
        if let Some(path) = &self.geo.asn_database {
            ensure!(
                trusted.geo_asn_db.as_ref() == Some(path),
                "geo.asn_database cannot introduce or change local filesystem paths via HTTP policy API"
            );
        }
        for (host, site) in &self.sites {
            for route in &site.schemas {
                ensure!(
                    trusted.schema_files.contains(&route.schema_file),
                    "sites.\"{host}\".schemas.schema_file cannot introduce or change local filesystem paths via HTTP policy API"
                );
            }
        }
        if let Some(intel) = &self.intel {
            ensure!(
                trusted.intel_export_token_file.as_ref() == Some(&intel.export_token_file),
                "intel.export_token_file cannot introduce or change local filesystem paths via HTTP policy API"
            );
        }
        if let Some(av) = &self.antivirus {
            ensure!(
                trusted.antivirus_clamd.as_deref() == Some(av.clamd.as_str()),
                "antivirus.clamd cannot introduce or change local socket/TCP endpoints via HTTP policy API"
            );
        }
        let mut incoming_ext = BTreeMap::new();
        for (section, value) in &self.ext {
            collect_ext_sensitive(section, value, &mut incoming_ext);
        }
        for (key, value) in &incoming_ext {
            ensure!(
                trusted.ext_sensitive.get(key) == Some(value),
                "extension field `{key}` cannot introduce or change local files/endpoints via HTTP policy API"
            );
        }
        Ok(())
    }
}

impl Policy {
    /// Parse a policy file. Sections of installed modules are set aside
    /// for them; any other unknown section is an error.
    pub fn parse(text: &str) -> anyhow::Result<PolicyFile> {
        use serde::Deserialize;
        let with_input = |mut e: toml::de::Error| {
            e.set_input(Some(text));
            anyhow::anyhow!("{e}")
        };
        let mut root = toml::de::DeTable::parse(text).map_err(with_input)?;
        let mut ext = BTreeMap::new();
        for module in crate::ext::modules() {
            for name in module.policy_sections() {
                if let Some(value) = root.get_mut().remove(*name) {
                    let value = toml::Value::deserialize(toml::de::ValueDeserializer::from(value))
                        .map_err(with_input)?;
                    ext.insert(name.to_string(), value);
                }
            }
        }
        let mut file =
            PolicyFile::deserialize(toml::de::Deserializer::from(root)).map_err(with_input)?;
        file.ext = ext;
        Ok(file)
    }

    /// A module's compiled section (`llm`, say).
    pub fn part<T: std::any::Any + Send + Sync>(&self, name: &str) -> Option<Arc<T>> {
        self.parts
            .get(name)
            .and_then(|p| p.clone().downcast::<T>().ok())
    }

    /// Compile a policy. Reads IP list files and geo databases; feeds are
    /// registered with `feeds` (their content arrives asynchronously).
    pub fn compile(
        file: PolicyFile,
        feeds: &Feeds,
        config: &crate::config::Config,
    ) -> anyhow::Result<Self> {
        Self::compile_with_trusted_feeds(file, feeds, config, None)
    }

    /// Compile a policy while enforcing SSRF-hardened `public_only` fetching on
    /// any feed URL not listed in `trusted_feed_urls`.
    pub fn compile_with_trusted_feeds(
        file: PolicyFile,
        feeds: &Feeds,
        config: &crate::config::Config,
        trusted_feed_urls: Option<&HashSet<String>>,
    ) -> anyhow::Result<Self> {
        let mut watched = Vec::new();
        // The export token file is watched: a rotated token reloads.
        let file_intel_path = file.intel.as_ref().map(|i| i.export_token_file.clone());
        let mut feed_urls = HashSet::new();
        let mut sets: BTreeMap<String, IpMatcher> = BTreeMap::new();
        for (name, source) in &file.ip_sets {
            let mut fixed = IpSet::parse(source.addresses.iter().map(String::as_str))
                .with_context(|| format!("ip_sets.{name}"))?;
            if let Some(path) = &source.file {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("ip_sets.{name}: reading {}", path.display()))?;
                fixed = fixed.union(
                    &IpSet::parse_text(&text)
                        .with_context(|| format!("ip_sets.{name}: {}", path.display()))?,
                );
                watched.push(path.clone());
            }
            let mut set_feeds = Vec::new();
            if let Some(url) = &source.url {
                ensure!(
                    url.starts_with("https://") || url.starts_with("http://"),
                    "ip_sets.{name}: url must be http(s)"
                );
                ensure!(
                    source.refresh_secs >= 60,
                    "ip_sets.{name}: refresh_secs must be at least 60"
                );
                let mut headers: Vec<(String, String)> = source
                    .headers
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                if let Some(file) = &source.bearer_token_file {
                    let token = wafi_common::util::read_secret(file)
                        .with_context(|| format!("ip_sets.{name}: bearer_token_file"))?;
                    headers.push(("authorization".into(), format!("Bearer {token}")));
                }
                let public_only = trusted_feed_urls.is_some_and(|trusted| !trusted.contains(url));
                set_feeds.push(feeds.register_with_policy(
                    url,
                    source.refresh_secs,
                    headers,
                    public_only,
                ));
                feed_urls.insert(url.clone());
            }
            ensure!(
                !fixed.is_empty() || !set_feeds.is_empty() || source.file.is_some(),
                "ip_sets.{name} has no addresses, file or url"
            );
            sets.insert(
                name.clone(),
                IpMatcher {
                    fixed: Arc::new(fixed),
                    feeds: set_feeds,
                },
            );
        }

        let geo = Geo::open(
            file.geo.country_database.as_deref(),
            file.geo.asn_database.as_deref(),
        )?;
        watched.extend(file.geo.country_database.iter().cloned());
        watched.extend(file.geo.asn_database.iter().cloned());

        let bots = compile_bots(&file.bots)?;
        let compile_matcher = |rule: &str, c: &Conditions| -> anyhow::Result<Matcher> {
            let mut m = Matcher::default();
            if !c.ip.is_empty() {
                let set = IpSet::parse(c.ip.iter().map(String::as_str))
                    .with_context(|| format!("rule {rule}: ip"))?;
                m.ip.push(IpMatcher {
                    fixed: Arc::new(set),
                    feeds: Vec::new(),
                });
            }
            for name in &c.ip_set {
                match sets.get(name) {
                    Some(set) => m.ip.push(set.clone()),
                    None => bail!("rule {rule}: unknown ip_set {name}"),
                }
            }
            if !c.country.is_empty() {
                ensure!(
                    file.geo.country_database.is_some(),
                    "rule {rule} uses country but [geo] country_database is not set"
                );
                m.country = c.country.iter().map(|s| s.to_ascii_uppercase()).collect();
            }
            if !c.asn.is_empty() {
                ensure!(
                    file.geo.asn_database.is_some() || file.geo.country_database.is_some(),
                    "rule {rule} uses asn but no geo database is set"
                );
                m.asn = c.asn.iter().copied().collect();
            }
            for host in &c.host {
                let host = host.to_ascii_lowercase();
                m.host.push(match host.strip_prefix('*') {
                    Some(suffix) => {
                        ensure!(
                            suffix.starts_with('.'),
                            "rule {rule}: host wildcards look like *.example.com"
                        );
                        HostPattern::Suffix(suffix.to_string())
                    }
                    None => HostPattern::Exact(host),
                });
            }
            for path in &c.path {
                ensure!(
                    path.starts_with('/'),
                    "rule {rule}: path {path} must start with /"
                );
                m.path.push(path.clone());
            }
            m.path_regex = c
                .path_regex
                .as_deref()
                .map(|p| regex("path_regex", rule, p))
                .transpose()?;
            m.method = c.method.clone();
            m.user_agent = c
                .user_agent
                .as_deref()
                .map(|p| regex("user_agent", rule, p))
                .transpose()?;
            for (name, pattern) in &c.headers {
                let header = HeaderName::try_from(name.to_ascii_lowercase())
                    .with_context(|| format!("rule {rule}: invalid header name {name}"))?;
                m.headers.push((header, regex("header", rule, pattern)?));
            }
            m.query = c
                .query
                .as_deref()
                .map(|p| regex("query", rule, p))
                .transpose()?;
            for fp in &c.ja4 {
                ensure!(
                    fp.len() == 36 && fp.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                    "rule {rule}: {fp:?} is not a JA4 fingerprint"
                );
                m.ja4.insert(fp.to_ascii_lowercase());
            }
            m.verified_bot = c.verified_bot;
            m.claimed_bot = c.claimed_bot;
            m.client_mismatch = c.client_mismatch;
            m.h2 = c.h2_fingerprint.iter().cloned().collect();
            for name in &c.bot {
                ensure!(
                    bots.iter().any(|b| &b.name == name),
                    "rule {rule}: unknown bot {name}"
                );
            }
            m.bot = c.bot.clone();
            for zone in &c.dnsbl {
                ensure!(
                    zone.contains('.')
                        && zone
                            .chars()
                            .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-'),
                    "rule {rule}: {zone:?} is not a DNS zone"
                );
            }
            m.dnsbl = c.dnsbl.iter().map(|z| z.to_ascii_lowercase()).collect();
            Ok(m)
        };

        let mut names = HashSet::new();
        let mut rules = Vec::new();
        for rule in &file.rules {
            let name = rule.name.as_str();
            ensure!(
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
                "rule names use letters, digits, - _ . ({name:?})"
            );
            ensure!(names.insert(name), "duplicate rule name {name}");
            if let Some(status) = rule.status {
                ensure!(
                    (400..=599).contains(&status),
                    "rule {name}: status must be 4xx or 5xx"
                );
            }
            let action = match rule.action {
                ActionKind::Allow => Action::Allow,
                ActionKind::Log => Action::Log,
                ActionKind::Challenge => Action::Challenge,
                ActionKind::Block => Action::Block {
                    status: rule.status.unwrap_or(403),
                },
                ActionKind::Ban => Action::Ban {
                    secs: rule.ban_secs.unwrap_or(default_ban_secs()),
                    status: rule.status.unwrap_or(403),
                },
                ActionKind::RateLimit => {
                    let Some(limit) = &rule.limit else {
                        bail!("rule {name}: rate_limit needs limit = {{ requests, window_secs }}");
                    };
                    ensure!(
                        limit.requests >= 1 && limit.window_secs >= 1,
                        "rule {name}: limit must be positive"
                    );
                    let by = limit
                        .by
                        .iter()
                        .map(|part| {
                            Ok(match part.as_str() {
                                "ip" => LimitPart::Ip,
                                "host" => LimitPart::Host,
                                "path" => LimitPart::Path,
                                "method" => LimitPart::Method,
                                "country" => LimitPart::Country,
                                "asn" => LimitPart::Asn,
                                "ja4" => LimitPart::Ja4,
                                other => match other.strip_prefix("header:") {
                                    Some(h) => LimitPart::Header(
                                        HeaderName::try_from(h.to_ascii_lowercase()).with_context(
                                            || format!("rule {name}: bad header in by"),
                                        )?,
                                    ),
                                    None => bail!("rule {name}: unknown limit key {other}"),
                                },
                            })
                        })
                        .collect::<anyhow::Result<Vec<_>>>()?;
                    Action::RateLimit {
                        requests: limit.requests,
                        window_secs: limit.window_secs,
                        by,
                        status: rule.status.unwrap_or(429),
                    }
                }
            };
            ensure!(
                rule.limit.is_none() || matches!(action, Action::RateLimit { .. }),
                "rule {name}: limit only applies to rate_limit"
            );
            rules.push(Rule {
                name: name.to_string(),
                action,
                dry_run: rule.dry_run,
                when: compile_matcher(name, &rule.when)?,
                unless: rule
                    .unless
                    .as_ref()
                    .map(|u| compile_matcher(name, u))
                    .transpose()?,
            });
        }

        let tunings = std::iter::once(&file.waf.global).chain(file.waf.sites.values());
        for tuning in tunings {
            if let Some(p) = tuning.paranoia {
                ensure!((1..=4).contains(&p), "waf paranoia must be 1-4");
            }
            if let Some(t) = tuning.anomaly_threshold {
                ensure!(t >= 1, "waf anomaly_threshold must be positive");
            }
        }
        if let Some(ban) = &file.auto_ban {
            ensure!(
                ban.threshold >= 1 && ban.window_secs >= 1 && ban.ban_secs >= 1,
                "auto_ban values must be positive"
            );
        }

        let mut sites = std::collections::HashMap::new();
        for (key, inspection) in &file.sites {
            let Some(site) = config
                .sites
                .iter()
                .find(|s| s.hosts.iter().any(|h| h == key))
            else {
                bail!("sites.\"{key}\" is not a hostname of a configured site");
            };
            ensure!(
                site.kind.is_web(),
                "sites.\"{key}\": deep inspection applies to web (proxy or static) sites"
            );
            let name = site.hosts[0].clone();
            ensure!(!sites.contains_key(&name), "sites names {name} twice");
            ensure!(
                !inspection.scan_uploads || file.antivirus.is_some(),
                "sites.\"{key}\".scan_uploads needs [antivirus]"
            );
            ensure!(
                inspection.response_limit_bytes >= 1024,
                "response_limit_bytes is too small"
            );
            let mut schemas = Vec::new();
            for route in &inspection.schemas {
                ensure!(
                    route.path.starts_with('/'),
                    "schema path {} must start with /",
                    route.path
                );
                let text = std::fs::read_to_string(&route.schema_file)
                    .with_context(|| format!("reading {}", route.schema_file.display()))?;
                let base = std::fs::canonicalize(&route.schema_file)?;
                // Relative references are files beside it; numbers are
                // read exactly.
                let validator = crate::json_schema::Validator::from_text(
                    &text,
                    &format!("file://{}", base.display()),
                    &crate::json_schema::file_loader,
                )
                .map_err(|e| {
                    anyhow::anyhow!("{}: invalid schema: {e:#}", route.schema_file.display())
                })?;
                watched.push(route.schema_file.clone());
                let (path, prefix) = match route.path.strip_suffix('*') {
                    Some(p) => (p.to_string(), true),
                    None => (route.path.clone(), false),
                };
                schemas.push(SchemaCheck {
                    path,
                    prefix,
                    methods: route.methods.clone(),
                    file: route.schema_file.clone(),
                    validator,
                });
            }
            sites.insert(
                name,
                Arc::new(SitePolicy {
                    inspect_responses: inspection.inspect_responses,
                    response_limit_bytes: inspection.response_limit_bytes,
                    response_types: inspection.response_types.clone(),
                    schemas,
                    scan_uploads: inspection.scan_uploads,
                    websocket: inspection.websocket,
                }),
            );
        }
        if let Some(av) = &file.antivirus {
            av.validate()?;
        }

        let challenge = file.challenge;
        if let Some(c) = &challenge {
            ensure!(
                (1..=24).contains(&c.difficulty),
                "challenge.difficulty must be 1-24"
            );
            ensure!(c.ttl_secs >= 60, "challenge.ttl_secs must be at least 60");
        }
        let reputation = file
            .reputation
            .map(|r| {
                super::reputation::ReputationPolicy::compile(r, &|name| sets.contains_key(name))
            })
            .transpose()
            .context("[reputation]")?;
        let under_attack = file.under_attack.unwrap_or_default();
        under_attack.validate()?;
        let mut behavior = Vec::new();
        for detector in file.behavior {
            let detector = super::behavior::Detector::compile(detector)?;
            ensure!(
                !behavior
                    .iter()
                    .any(|d: &super::behavior::Detector| d.name == detector.name),
                "behavior: two detectors named {}",
                detector.name
            );
            behavior.push(detector);
        }
        for ja4 in &file.ja4_deny {
            ensure!(
                ja4.len() == 36 && ja4.as_bytes()[10] == b'_' && ja4.as_bytes()[23] == b'_',
                "ja4_deny: {ja4:?} is not a JA4 fingerprint (a_b_c, 36 characters)"
            );
        }
        let rule_conditions = || {
            file.rules
                .iter()
                .flat_map(|r| std::iter::once(&r.when).chain(r.unless.as_ref()))
        };
        let checks_clients =
            file.client_checks.is_some() || rule_conditions().any(|c| c.client_mismatch.is_some());
        let uses_h2 = rule_conditions().any(|c| !c.h2_fingerprint.is_empty());
        let intel = file
            .intel
            .map(|i| {
                let token = wafi_common::util::read_secret(&i.export_token_file)
                    .context("intel.export_token_file")?;
                ensure!(
                    token.len() >= 16,
                    "intel: the export token needs 16 characters or more"
                );
                Ok::<_, anyhow::Error>(IntelExport {
                    token,
                    min_score: i.min_score,
                    include_bans: i.include_bans,
                })
            })
            .transpose()?;
        if let Some(file) = &file_intel_path {
            watched.push(file.clone());
        }
        Ok(Self {
            intel,
            client_checks: file.client_checks,
            checks_clients,
            uses_h2,
            behavior,
            reputation,
            ja4_deny: file.ja4_deny.into_iter().collect(),
            under_attack,
            rules,
            auto_ban: file.auto_ban,
            geo,
            waf: file.waf,
            watched,
            feed_urls,
            ip_sets: sets,
            bots,
            challenge: challenge.unwrap_or_default(),
            sites,
            antivirus: file.antivirus,
            parts: file
                .ext
                .into_iter()
                .map(|(name, value)| {
                    let module = crate::ext::modules()
                        .iter()
                        .find(|m| m.policy_sections().contains(&name.as_str()))
                        .ok_or_else(|| anyhow::anyhow!("no module owns policy section [{name}]"))?;
                    let part = module
                        .compile_policy(&name, value)
                        .with_context(|| format!("[{name}]"))?;
                    Ok((name, part))
                })
                .collect::<anyhow::Result<_>>()?,
        })
    }

    pub fn uses_geo(&self) -> bool {
        !self.geo.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookups() -> &'static Lookups {
        static LOOKUPS: std::sync::OnceLock<Lookups> = std::sync::OnceLock::new();
        LOOKUPS.get_or_init(|| {
            Lookups::new(Arc::new(super::super::bots::DnsChecks::new(
                super::super::bots::Dns::Unavailable,
            )))
        })
    }

    fn facts<'a>(ip: &str, path: &'a str, headers: &'a HeaderMap, geo: &'a GeoInfo) -> Facts<'a> {
        Facts {
            ip: ip.parse().unwrap(),
            geo,
            host: "app.example.com",
            method: "GET",
            path,
            query: "",
            headers,
            ja4: None,
            lookups: lookups(),
            mismatch: None,
            h2: None,
        }
    }

    fn compile(text: &str) -> anyhow::Result<Policy> {
        Policy::compile(
            Policy::parse(text)?,
            &Feeds::new(None),
            &crate::config::Config::default(),
        )
    }

    #[test]
    fn path_normalization_defeats_encoding_tricks() {
        assert_eq!(normalize_path("/%61dmin/x"), "/admin/x");
        assert_eq!(normalize_path("//admin"), "/admin");
        assert_eq!(normalize_path("/x/../admin"), "/admin");
        assert_eq!(normalize_path("/x/./y/"), "/x/y/");
        assert_eq!(normalize_path("/..\\admin"), "/admin");
        assert_eq!(normalize_path("/"), "/");
        assert_eq!(normalize_path(""), "/");
        assert_eq!(normalize_path("/a%2"), "/a%2");
        // Path parameters, as Java servers read them.
        assert_eq!(normalize_path("/admin;jsessionid=1"), "/admin");
        assert_eq!(normalize_path("/admin;x/panel"), "/admin/panel");
        assert_eq!(normalize_path("/public/..;/admin"), "/admin");
        assert_eq!(normalize_path("/public/%2e%2e%3b/admin"), "/admin");
        assert_eq!(normalize_path("/;x/admin"), "/admin");
    }

    #[tokio::test]
    async fn conditions_combine_with_and_lists_with_or() {
        let policy = compile(
            r#"
            [ip_sets.office]
            addresses = ["203.0.113.0/24"]

            [[rules]]
            name = "admin-office-only"
            action = "block"
            when = { path = ["/admin"] }
            unless = { ip_set = ["office"] }

            [[rules]]
            name = "scanners"
            action = "block"
            status = 404
            when = { user_agent = "(?i)nikto|masscan", method = ["GET", "HEAD"] }

            [[rules]]
            name = "api-header"
            action = "log"
            when = { host = ["*.example.com"], headers = { "x-debug" = "^1$" } }
            "#,
        )
        .unwrap();
        let geo = GeoInfo::default();
        let h = HeaderMap::new();
        let rule = |i: usize| &policy.rules[i];
        assert!(
            rule(0)
                .matches(&facts("198.51.100.1", "/admin/users", &h, &geo), &[])
                .await
        );
        assert!(
            !rule(0)
                .matches(&facts("203.0.113.5", "/admin/users", &h, &geo), &[])
                .await
        );
        assert!(
            !rule(0)
                .matches(&facts("198.51.100.1", "/public", &h, &geo), &[])
                .await
        );
        let mut ua = HeaderMap::new();
        ua.insert("user-agent", "Mozilla/5.0 Nikto/2.5".parse().unwrap());
        assert!(
            rule(1)
                .matches(&facts("198.51.100.1", "/", &ua, &geo), &[])
                .await
        );
        assert_eq!(rule(1).action, Action::Block { status: 404 });
        assert!(
            !rule(1)
                .matches(&facts("198.51.100.1", "/", &h, &geo), &[])
                .await
        );
        let mut debug = HeaderMap::new();
        debug.insert("x-debug", "1".parse().unwrap());
        assert!(
            rule(2)
                .matches(&facts("198.51.100.1", "/", &debug, &geo), &[])
                .await
        );
        assert!(
            !rule(2)
                .matches(&facts("198.51.100.1", "/", &h, &geo), &[])
                .await
        );
    }

    #[tokio::test]
    async fn geo_conditions_and_rate_limit_keys() {
        let dir = std::env::temp_dir().join(format!("wafi-policy-{}", wafi_common::rand::u64(..)));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("geo.mmdb");
        std::fs::write(
            &db,
            super::super::geo::testdb::build(&[("198.51.100.0/24", "KP", 64500)]),
        )
        .unwrap();
        let policy = compile(&format!(
            r#"
            [geo]
            country_database = "{}"

            [[rules]]
            name = "geo"
            action = "block"
            when = {{ country = ["kp"] }}

            [[rules]]
            name = "login"
            action = "rate_limit"
            limit = {{ requests = 5, window_secs = 60, by = ["ip", "header:x-tenant"] }}
            "#,
            db.display()
        ))
        .unwrap();
        assert_eq!(policy.watched, vec![db.clone()]);
        let kp = policy.geo.lookup("198.51.100.7".parse().unwrap());
        let other = policy.geo.lookup("192.0.2.1".parse().unwrap());
        let h = HeaderMap::new();
        assert!(
            policy.rules[0]
                .matches(&facts("198.51.100.7", "/", &h, &kp), &[])
                .await
        );
        assert!(
            !policy.rules[0]
                .matches(&facts("192.0.2.1", "/", &h, &other), &[])
                .await
        );
        let mut tenant = HeaderMap::new();
        tenant.insert("x-tenant", "acme".parse().unwrap());
        assert_eq!(
            policy.rules[1].limit_key(&facts("192.0.2.1", "/", &tenant, &other)),
            "login|192.0.2.1|acme"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_invalid_policies() {
        for (text, needle) in [
            (
                "[[rules]]\nname = \"a\"\naction = \"block\"\nwhen = { ip_set = [\"x\"] }",
                "unknown ip_set",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"rate_limit\"",
                "needs limit",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"block\"\nwhen = { country = [\"CN\"] }",
                "country_database",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"block\"\nwhen = { path_regex = \"(\" }",
                "regex",
            ),
            (
                "[[rules]]\nname = \"a\"\naction = \"log\"\n[[rules]]\nname = \"a\"\naction = \"log\"",
                "duplicate",
            ),
            ("[waf]\nparanoia = 7", "paranoia"),
            (
                "[[rules]]\nname = \"a\"\naction = \"block\"\nbogus = 1",
                "unknown field",
            ),
        ] {
            let err = format!(
                "{:#}",
                compile(text)
                    .err()
                    .unwrap_or_else(|| panic!("accepted: {text}"))
            );
            assert!(err.contains(needle), "{text}: {err}");
        }
    }

    #[test]
    fn pass5_alert4_remote_policy_blocks_arbitrary_files_secret_exfil_and_ssrf() {
        // Baseline host-trusted policy loaded from local disk.
        let trusted_file = Policy::parse(
            r#"
            [ip_sets.partner]
            url = "https://partner.internal/.wafi/intel"
            bearer_token_file = "/etc/wafi/partner.token"
            [antivirus]
            clamd = "unix:/run/clamav/clamd.ctl"
            "#,
        )
        .unwrap();
        let trusted = trusted_file.extract_trusted_refs();

        // Keeping trusted references intact while editing rules succeeds.
        let ok_remote = Policy::parse(
            r#"
            [ip_sets.partner]
            url = "https://partner.internal/.wafi/intel"
            bearer_token_file = "/etc/wafi/partner.token"
            [antivirus]
            clamd = "unix:/run/clamav/clamd.ctl"
            [[rules]]
            name = "new-rule"
            action = "block"
            when = { path = ["/evil"] }
            "#,
        )
        .unwrap();
        assert!(ok_remote.validate_remote_submission(&trusted).is_ok());

        // Introducing arbitrary local file paths, redirecting bearer_token_file,
        // targeting private/metadata URLs, or mutating antivirus.clamd fails.
        for bad_toml in [
            "[ip_sets.leak]\nfile = \"/var/lib/wafi/admin-session.key\"",
            "[geo]\ncountry_database = \"/etc/passwd\"",
            "[intel]\nexport_token_file = \"/etc/wafi/admin.token\"",
            "[ip_sets.exfil]\nurl = \"https://attacker.example/steal\"\nbearer_token_file = \"/etc/wafi/partner.token\"",
            "[ip_sets.ssrf]\nurl = \"http://169.254.169.254/latest/meta-data/\"",
            "[ip_sets.ssrf2]\nurl = \"https://127.0.0.1/internal\"",
            "[antivirus]\nclamd = \"tcp:127.0.0.1:6379\"",
        ] {
            let parsed = Policy::parse(bad_toml).unwrap();
            assert!(
                parsed.validate_remote_submission(&trusted).is_err(),
                "remote policy must reject: {bad_toml}"
            );
        }

        // IpSet::parse error must not echo raw file contents verbatim.
        let secret = "super-secret-admin-session-key-deadbeef";
        let err = format!("{:#}", IpSet::parse([secret]).unwrap_err());
        assert!(
            !err.contains(secret),
            "IpSet::parse error leaked raw content: {err}"
        );
    }

    #[test]
    fn pass6_inspects_headers_checks_all_content_type_values() {
        let insp = SitePolicy {
            inspect_responses: true,
            response_types: vec!["text/html".into(), "application/json".into()],
            response_limit_bytes: 1024,
            schemas: Vec::new(),
            scan_uploads: false,
            websocket: None,
        };
        let mut single_safe = http::HeaderMap::new();
        single_safe.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("image/png"),
        );
        assert!(!insp.inspects_headers(&single_safe));

        let mut dup = http::HeaderMap::new();
        dup.append(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("image/png"),
        );
        dup.append(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/html"),
        );
        assert!(insp.inspects_headers(&dup));
    }

    #[test]
    fn pass6_alert15_trusted_refs_are_role_scoped() {
        let trusted_file = Policy::parse(
            r#"
            [geo]
            country_database = "/var/lib/wafi/geo.mmdb"
            [intel]
            export_token_file = "/etc/wafi/intel-export.token"
            [[sites.api.schemas]]
            path = "/v1"
            schema_file = "/etc/wafi/api-schema.json"
            "#,
        )
        .unwrap();
        let trusted = trusted_file.extract_trusted_refs();

        // Cross-role file reuse must fail: none of the non-ip_set files may be
        // referenced as an `ip_sets.*.file` (nor may a schema be swapped into geo).
        for bad_toml in [
            "[ip_sets.leak1]\nfile = \"/etc/wafi/intel-export.token\"",
            "[ip_sets.leak2]\nfile = \"/etc/wafi/api-schema.json\"",
            "[ip_sets.leak3]\nfile = \"/var/lib/wafi/geo.mmdb\"",
            "[geo]\nasn_database = \"/var/lib/wafi/geo.mmdb\"",
            "[[sites.api.schemas]]\npath = \"/v1\"\nschema_file = \"/etc/wafi/intel-export.token\"",
        ] {
            let parsed = Policy::parse(bad_toml).unwrap();
            assert!(
                parsed.validate_remote_submission(&trusted).is_err(),
                "cross-role file reuse must be rejected: {bad_toml}"
            );
        }
    }
}
