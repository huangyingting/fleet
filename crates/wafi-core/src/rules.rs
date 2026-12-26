//! Per-site request rules: path rewrites and redirects (before anything
//! else sees the request, as nginx's rewrite phase), header changes on
//! requests to upstreams and on responses, and CORS.

use std::sync::Arc;

use anyhow::{Context, bail, ensure};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use wafi_http::router::middleware::Next;
use wafi_http::router::{ConnectInfo, Request, State};
use wafi_http::router::{IntoResponse, Response};

use crate::config::{Cors, HeaderOps, HeaderRules, Redirect, Rewrite};
use crate::ext::Gateway;
use crate::sites::Site;

/// Request headers rules cannot touch: framing, hop-by-hop, the identity
/// the gateway vouches for.
pub const PROTECTED_REQUEST: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "te",
    "upgrade",
    "proxy-connection",
    "x-wafi-principal",
    "x-wafi-principal-name",
];
/// Response headers rules cannot touch: framing and encoding.
pub const PROTECTED_RESPONSE: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "content-encoding",
    "upgrade",
];

const VARIABLES: &[&str] = &[
    "client_ip",
    "host",
    "method",
    "path",
    "query",
    "uri",
    "scheme",
    "request_id",
    "trace_id",
    "principal",
];

/// The request identifier, set before the edge guard so that rules and
/// logs share it.
#[derive(Clone)]
pub struct RequestId(pub Arc<str>);

/// What placeholders stand for in one request.
#[derive(Default)]
pub struct Vars<'a> {
    pub client_ip: String,
    pub host: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub scheme: &'a str,
    pub request_id: &'a str,
    pub trace_id: &'a str,
    pub principal: &'a str,
}

impl Vars<'_> {
    fn get(&self, name: &str) -> String {
        match name {
            "client_ip" => self.client_ip.clone(),
            "host" => self.host.into(),
            "method" => self.method.into(),
            "path" => self.path.into(),
            "query" => self.query.into(),
            "uri" if self.query.is_empty() => self.path.into(),
            "uri" => format!("{}?{}", self.path, self.query),
            "scheme" => self.scheme.into(),
            "request_id" => self.request_id.into(),
            "trace_id" => self.trace_id.into(),
            "principal" => self.principal.into(),
            _ => String::new(),
        }
    }
}

#[derive(Debug)]
enum Part {
    Text(String),
    Var(String),
    /// `$1`...
    Capture(usize),
}

/// A string with placeholders (and, in rewrites and redirects, `$n`).
#[derive(Debug)]
pub struct Template(Vec<Part>);

impl Template {
    fn parse(text: &str, captures: bool) -> anyhow::Result<Self> {
        let mut parts = Vec::new();
        let mut literal = String::new();
        let mut chars = text.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            match c {
                '{' => {
                    let end = text[i..]
                        .find('}')
                        .with_context(|| format!("unclosed {{ in {text}"))?;
                    let name = &text[i + 1..i + end];
                    ensure!(
                        VARIABLES.contains(&name),
                        "unknown placeholder {{{name}}} (known: {})",
                        VARIABLES.join(", ")
                    );
                    if !literal.is_empty() {
                        parts.push(Part::Text(std::mem::take(&mut literal)));
                    }
                    parts.push(Part::Var(name.into()));
                    while chars.peek().is_some_and(|(j, _)| *j <= i + end) {
                        chars.next();
                    }
                }
                '$' if captures && chars.peek().is_some_and(|(_, d)| d.is_ascii_digit()) => {
                    let (_, digit) = chars.next().expect("peeked");
                    if !literal.is_empty() {
                        parts.push(Part::Text(std::mem::take(&mut literal)));
                    }
                    parts.push(Part::Capture(digit.to_digit(10).expect("digit") as usize));
                }
                c => literal.push(c),
            }
        }
        if !literal.is_empty() {
            parts.push(Part::Text(literal));
        }
        Ok(Self(parts))
    }

    fn expand(&self, vars: &Vars, captures: Option<&regex::Captures>) -> String {
        let mut out = String::new();
        for part in &self.0 {
            match part {
                Part::Text(t) => out.push_str(t),
                Part::Var(name) => out.push_str(&vars.get(name)),
                Part::Capture(n) => {
                    if let Some(m) = captures.and_then(|c| c.get(*n)) {
                        out.push_str(m.as_str());
                    }
                }
            }
        }
        out
    }

    fn uses(&self, name: &str) -> bool {
        self.0
            .iter()
            .any(|p| matches!(p, Part::Var(n) if n == name))
    }
}

pub fn check_template(text: &str) -> anyhow::Result<()> {
    Template::parse(text, false).map(|_| ())
}

pub fn check_matcher(path: Option<&str>, regex: Option<&str>) -> anyhow::Result<()> {
    match (path, regex) {
        (Some(path), None) => ensure!(path.starts_with('/'), "path {path} must start with /"),
        (None, Some(re)) => {
            regex::Regex::new(re).with_context(|| format!("regex {re}"))?;
        }
        _ => bail!("set path or regex"),
    }
    Ok(())
}

pub fn check_target(to: &str, absolute_allowed: bool) -> anyhow::Result<()> {
    let template = Template::parse(to, true)?;
    let starts = match template.0.first() {
        Some(Part::Text(t)) => t.as_str(),
        _ => "",
    };
    let absolute = starts.starts_with("https://") || starts.starts_with("http://");
    ensure!(
        starts.starts_with('/') || (absolute_allowed && absolute),
        "{to} must start with / {}",
        if absolute_allowed {
            "or http(s)://host"
        } else {
            ""
        }
    );
    Ok(())
}

/// `*`, `scheme://host[:port]`, or `scheme://*.domain`.
pub fn valid_origin_pattern(origin: &str) -> bool {
    if origin == "*" {
        return true;
    }
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    let host = rest.strip_prefix("*.").unwrap_or(rest);
    matches!(scheme, "http" | "https")
        && !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b))
}

enum Matcher {
    Exact(String),
    Prefix(String),
    Regex(regex::Regex),
}

impl Matcher {
    fn new(path: Option<&str>, regex: Option<&str>) -> anyhow::Result<Self> {
        Ok(match (path, regex) {
            (Some(p), _) => match p.strip_suffix('*') {
                Some(prefix) => Self::Prefix(prefix.into()),
                None => Self::Exact(p.into()),
            },
            (None, Some(re)) => Self::Regex(regex::Regex::new(re)?),
            (None, None) => bail!("set path or regex"),
        })
    }

    /// Whether `path` matches, and the captures of a regex.
    fn matches<'p>(&self, path: &'p str) -> Option<Option<regex::Captures<'p>>> {
        match self {
            Self::Exact(p) => (path == p).then_some(None),
            Self::Prefix(p) => path.starts_with(p.as_str()).then_some(None),
            Self::Regex(re) => re.captures(path).map(Some),
        }
    }
}

struct Rule {
    matcher: Matcher,
    to: Template,
}

impl Rule {
    /// The new path-and-query for `path`/`query`, when the rule matches.
    fn apply(&self, path: &str, query: &str, vars: &Vars) -> Option<String> {
        let captures = self.matcher.matches(path)?;
        let mut target = self.to.expand(vars, captures.as_ref());
        // The original query goes on unless the target has its own (or
        // places it).
        if !query.is_empty()
            && !target.contains('?')
            && !self.to.uses("query")
            && !self.to.uses("uri")
        {
            target.push('?');
            target.push_str(query);
        }
        Some(target)
    }
}

/// Compiled header changes.
#[derive(Default)]
pub struct Ops {
    set: Vec<(HeaderName, Template)>,
    add: Vec<(HeaderName, Template)>,
    default: Vec<(HeaderName, Template)>,
    remove: Vec<HeaderName>,
}

impl Ops {
    fn new(ops: &HeaderOps) -> anyhow::Result<Self> {
        let compile = |map: &std::collections::BTreeMap<String, String>| {
            map.iter()
                .map(|(k, v)| {
                    Ok((
                        HeaderName::from_bytes(k.to_ascii_lowercase().as_bytes())?,
                        Template::parse(v, false)?,
                    ))
                })
                .collect::<anyhow::Result<Vec<_>>>()
        };
        Ok(Self {
            set: compile(&ops.set)?,
            add: compile(&ops.add)?,
            default: compile(&ops.default)?,
            remove: ops
                .remove
                .iter()
                .map(|n| HeaderName::from_bytes(n.to_ascii_lowercase().as_bytes()))
                .collect::<Result<_, _>>()?,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
            && self.add.is_empty()
            && self.default.is_empty()
            && self.remove.is_empty()
    }

    /// Remove, then set, add, and set what is missing.
    pub fn apply(&self, headers: &mut HeaderMap, vars: &Vars) {
        for name in &self.remove {
            headers.remove(name);
        }
        let value = |t: &Template| HeaderValue::from_str(&t.expand(vars, None)).ok();
        for (name, template) in &self.set {
            if let Some(v) = value(template) {
                headers.insert(name.clone(), v);
            }
        }
        for (name, template) in &self.add {
            if let Some(v) = value(template) {
                headers.append(name.clone(), v);
            }
        }
        for (name, template) in &self.default {
            if !headers.contains_key(name)
                && let Some(v) = value(template)
            {
                headers.insert(name.clone(), v);
            }
        }
    }
}

/// A site's or route's header changes.
#[derive(Default)]
pub struct Headers {
    pub request: Ops,
    pub response: Ops,
}

impl Headers {
    pub fn new(rules: &HeaderRules) -> anyhow::Result<Self> {
        Ok(Self {
            request: Ops::new(&rules.request)?,
            response: Ops::new(&rules.response)?,
        })
    }
}

pub struct CompiledCors {
    origins: Vec<String>,
    any_origin: bool,
    methods: HeaderValue,
    headers: Option<HeaderValue>,
    expose: Option<HeaderValue>,
    credentials: bool,
    max_age: HeaderValue,
}

impl CompiledCors {
    fn new(cors: &Cors) -> anyhow::Result<Self> {
        let join = |list: &[String]| HeaderValue::from_str(&list.join(", "));
        Ok(Self {
            any_origin: cors.allow_origins.iter().any(|o| o == "*"),
            origins: cors
                .allow_origins
                .iter()
                .map(|o| o.to_ascii_lowercase())
                .collect(),
            methods: join(&cors.allow_methods)?,
            headers: (!cors.allow_headers.iter().any(|h| h == "*"))
                .then(|| join(&cors.allow_headers))
                .transpose()?,
            expose: (!cors.expose_headers.is_empty())
                .then(|| join(&cors.expose_headers))
                .transpose()?,
            credentials: cors.allow_credentials,
            max_age: HeaderValue::from(cors.max_age_secs),
        })
    }

    fn allows(&self, origin: &str) -> bool {
        if self.any_origin {
            return true;
        }
        let origin = origin.to_ascii_lowercase();
        self.origins
            .iter()
            .any(|pattern| match pattern.split_once("://*.") {
                Some((scheme, domain)) => origin
                    .strip_prefix(scheme)
                    .and_then(|o| o.strip_prefix("://"))
                    .is_some_and(|host| {
                        host.strip_suffix(domain)
                            .is_some_and(|sub| sub.ends_with('.') && sub.len() > 1)
                    }),
                None => *pattern == origin,
            })
    }

    /// `Access-Control-Allow-Origin` (and friends) for an allowed origin.
    fn allow_origin(&self, origin: &str, headers: &mut HeaderMap) -> bool {
        if !self.allows(origin) {
            return false;
        }
        // `*` only without credentials; the origin itself otherwise.
        let value = if self.any_origin && !self.credentials {
            HeaderValue::from_static("*")
        } else {
            match HeaderValue::from_str(origin) {
                Ok(v) => v,
                Err(_) => return false,
            }
        };
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
        if self.credentials {
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        true
    }

    /// The answer to a preflight (`OPTIONS` with
    /// `Access-Control-Request-Method`): 204, with the permissions when the
    /// origin is allowed (else none, and the browser refuses).
    pub fn preflight(&self, request: &HeaderMap) -> Response {
        let mut response = StatusCode::NO_CONTENT.into_response();
        let headers = response.headers_mut();
        headers.insert(
            header::VARY,
            HeaderValue::from_static(
                "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
            ),
        );
        let Some(origin) = request.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
            return response;
        };
        if !self.allow_origin(origin, headers) {
            return response;
        }
        headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, self.methods.clone());
        let allowed = match &self.headers {
            Some(list) => Some(list.clone()),
            // `*`: what the browser asks for.
            None => request.get(header::ACCESS_CONTROL_REQUEST_HEADERS).cloned(),
        };
        if let Some(allowed) = allowed {
            headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, allowed);
        }
        headers.insert(header::ACCESS_CONTROL_MAX_AGE, self.max_age.clone());
        response
    }

    /// The headers of an actual (not preflight) response.
    fn decorate(&self, origin: Option<&str>, headers: &mut HeaderMap) {
        if !self.any_origin || self.credentials {
            headers.append(header::VARY, HeaderValue::from_static("Origin"));
        }
        if let Some(origin) = origin
            && self.allow_origin(origin, headers)
            && let Some(expose) = &self.expose
        {
            headers.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, expose.clone());
        }
    }
}

pub fn is_preflight(req: &Request) -> bool {
    req.method() == Method::OPTIONS
        && req.headers().contains_key(header::ORIGIN)
        && req
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
}

/// A site's rules, compiled.
#[derive(Default)]
pub struct SiteRules {
    rewrites: Vec<Rule>,
    redirects: Vec<(Rule, StatusCode)>,
    pub headers: Headers,
    pub cors: Option<CompiledCors>,
}

impl SiteRules {
    pub fn new(
        rewrites: &[Rewrite],
        redirects: &[Redirect],
        headers: &HeaderRules,
        cors: Option<&Cors>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            rewrites: rewrites
                .iter()
                .map(|r| {
                    Ok(Rule {
                        matcher: Matcher::new(r.path.as_deref(), r.regex.as_deref())?,
                        to: Template::parse(&r.to, true)?,
                    })
                })
                .collect::<anyhow::Result<_>>()?,
            redirects: redirects
                .iter()
                .map(|r| {
                    Ok((
                        Rule {
                            matcher: Matcher::new(r.path.as_deref(), r.regex.as_deref())?,
                            to: Template::parse(&r.to, true)?,
                        },
                        StatusCode::from_u16(r.status)?,
                    ))
                })
                .collect::<anyhow::Result<_>>()?,
            headers: Headers::new(headers)?,
            cors: cors.map(CompiledCors::new).transpose()?,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rewrites.is_empty()
            && self.redirects.is_empty()
            && self.headers.response.is_empty()
            && self.cors.is_none()
    }

    pub(crate) fn has_redirects(&self) -> bool {
        !self.redirects.is_empty()
    }
}

/// A path built from user input never starts with `//`, `/\`, or ASCII
/// control/whitespace that browsers strip before interpreting `//host` as
/// protocol-relative: collapse leading slashes/backslashes/whitespace to `/`.
fn safe_path(target: String) -> String {
    let lead = target.trim_start_matches(|c: char| c.is_ascii_control() || c.is_ascii_whitespace());
    if lead.starts_with('/') || lead.starts_with('\\') {
        let rest = &lead[1..];
        let after =
            rest.trim_start_matches(|c: char| c.is_ascii_control() || c.is_ascii_whitespace());
        if lead.len() != target.len()
            || lead.starts_with('\\')
            || after.starts_with('/')
            || after.starts_with('\\')
        {
            return format!(
                "/{}",
                after.trim_start_matches(|c: char| {
                    matches!(c, '/' | '\\') || c.is_ascii_control() || c.is_ascii_whitespace()
                })
            );
        }
    }
    target
}

/// Extension marker indicating site/route response headers and CORS were
/// already applied (e.g. inside the cache miss/revalidation path before
/// `Cache::storable`/`Cache::refresh`), preventing double application in
/// `site_rules`.
#[derive(Clone, Copy)]
pub(crate) struct ResponseRulesApplied;

/// Snapshot of request metadata needed to evaluate site/route response header
/// rules and CORS before `Cache::serve` decides whether a response is storable.
pub(crate) struct ResponseRuleContext {
    client_ip: String,
    host: String,
    method: String,
    path: String,
    query: String,
    scheme: &'static str,
    request_id: String,
    trace_id: String,
    origin: Option<String>,
}

impl ResponseRuleContext {
    pub(crate) fn capture(
        app: &crate::App,
        peer: std::net::SocketAddr,
        host: &str,
        req: &Request,
    ) -> Self {
        let request_id = req
            .extensions()
            .get::<RequestId>()
            .map(|r| r.0.to_string())
            .unwrap_or_default();
        let trace_id = req
            .extensions()
            .get::<crate::trace::TraceContext>()
            .map(|t| t.trace_id())
            .unwrap_or_default();
        Self {
            client_ip: crate::guard::client_ip(app, peer, req.headers()).to_string(),
            host: host.to_string(),
            method: req.method().as_str().to_string(),
            path: req.uri().path().to_string(),
            query: req.uri().query().unwrap_or("").to_string(),
            scheme: if app.config.tls.is_some() {
                "https"
            } else {
                "http"
            },
            request_id,
            trace_id,
            origin: req
                .headers()
                .get(header::ORIGIN)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
        }
    }

    pub(crate) fn apply(&self, site: &crate::sites::Site, response: &mut Response) {
        if response
            .extensions()
            .get::<ResponseRulesApplied>()
            .is_some()
        {
            return;
        }
        let vars = Vars {
            client_ip: self.client_ip.clone(),
            host: &self.host,
            method: &self.method,
            path: &self.path,
            query: &self.query,
            scheme: self.scheme,
            request_id: &self.request_id,
            trace_id: &self.trace_id,
            principal: "",
        };
        let headers = response.headers_mut();
        site.rules.headers.response.apply(headers, &vars);
        if let Some(route) = site.route(&self.path) {
            route.headers.response.apply(headers, &vars);
        }
        if let Some(cors) = &site.rules.cors {
            cors.decorate(self.origin.as_deref(), headers);
        }
        response.extensions_mut().insert(ResponseRulesApplied);
    }
}

/// The outermost per-site stage: rewrites, redirects, then (on the way
/// back, refusals included) the site's and route's response headers and
/// CORS.
pub async fn site_rules(
    State(gw): State<Arc<Gateway>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    // Also on redirects and preflights answered here, and over any header
    // rule.
    let mut response = apply_site_rules(&gw, peer, req, next).await;
    crate::security_headers(response.headers_mut());
    response
}

/// Canonical path used for rewrite/redirect rule matching: percent-decodes
/// and resolves `.`/`..`/`//`, and strips RFC 3986 path-segment matrix
/// parameters (`;...`) before re-normalizing so `/%61dmin`, `/./admin`,
/// `/admin;v=1`, and `/foo/..;v=1/admin` cannot bypass rule prefixes.
fn rule_match_path(raw_path: &str) -> String {
    let normalized = crate::security::policy::normalize_path(raw_path);
    if !normalized.contains(';') {
        return normalized;
    }
    let stripped: String = normalized
        .split('/')
        .map(|seg| seg.split(';').next().unwrap_or(seg))
        .collect::<Vec<_>>()
        .join("/");
    crate::security::policy::normalize_path(&stripped)
}

/// Evaluate a site's redirect rules AFTER `edge_guard` (bans, policy, rate
/// limits, mTLS, duplicate-Host, auth, WAF) has already accepted the request.
pub(crate) fn apply_redirect(
    app: &crate::App,
    site: &Site,
    ctx: &crate::security::RequestContext,
    req: &Request,
) -> Option<Response> {
    if site.rules.redirects.is_empty() {
        return None;
    }
    let raw_path = req.uri().path();
    let match_path = rule_match_path(raw_path);
    let query = req.uri().query().unwrap_or("");
    let trace_id = req
        .extensions()
        .get::<crate::trace::TraceContext>()
        .map(|t| t.trace_id())
        .unwrap_or_default();
    let principal = req
        .extensions()
        .get::<crate::ext::Principal>()
        .map_or("", |p| p.id.as_str());
    let vars = Vars {
        client_ip: ctx.ip.to_string(),
        host: &ctx.host,
        method: req.method().as_str(),
        path: raw_path,
        query,
        scheme: if app.config.tls.is_some() {
            "https"
        } else {
            "http"
        },
        request_id: &ctx.request_id,
        trace_id: &trace_id,
        principal,
    };
    let (to, status) = site
        .rules
        .redirects
        .iter()
        .find_map(|(r, status)| r.apply(&match_path, query, &vars).map(|to| (to, *status)))?;
    let to = safe_path(to);
    if to.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Some((StatusCode::BAD_REQUEST, "bad redirect").into_response());
    }
    Some(match HeaderValue::from_str(&to) {
        Ok(location) => (status, [(header::LOCATION, location)]).into_response(),
        Err(_) => (StatusCode::BAD_REQUEST, "bad redirect").into_response(),
    })
}

async fn apply_site_rules(
    gw: &Arc<Gateway>,
    peer: std::net::SocketAddr,
    mut req: Request,
    next: Next,
) -> Response {
    let app = &gw.app;
    let request_id: Arc<str> = crate::guard::request_id().into();
    req.extensions_mut().insert(RequestId(request_id.clone()));
    let host = crate::sites::request_host(&req);
    let Some(site) = app
        .sites
        .find(host.as_deref())
        .filter(|s| !s.rules.is_empty() || s.has_response_rules())
    else {
        return next.run(req).await;
    };
    let host = host.unwrap_or_default();
    let client_ip = crate::guard::client_ip(app, peer, req.headers()).to_string();
    let scheme = if app.config.tls.is_some() {
        "https"
    } else {
        "http"
    };
    let trace_id = req
        .extensions()
        .get::<crate::trace::TraceContext>()
        .map(|t| t.trace_id())
        .unwrap_or_default();
    let method = req.method().clone();
    let (path, query) = (
        req.uri().path().to_string(),
        req.uri().query().unwrap_or("").to_string(),
    );
    let match_path = rule_match_path(&path);
    let vars = Vars {
        client_ip,
        host: &host,
        method: method.as_str(),
        path: &path,
        query: &query,
        scheme,
        request_id: &request_id,
        trace_id: &trace_id,
        principal: "",
    };
    // The first rewrite that matches (evaluated on the normalized,
    // matrix-parameter-stripped path so dot-segments or encoding cannot evade).
    if let Some(target) = site
        .rules
        .rewrites
        .iter()
        .find_map(|r| r.apply(&match_path, &query, &vars))
    {
        let target = safe_path(target);
        match rewrite_uri(req.uri(), &target) {
            Some(uri) => *req.uri_mut() = uri,
            None => return (StatusCode::BAD_REQUEST, "bad rewritten path").into_response(),
        }
    }
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let (path, query) = (
        req.uri().path().to_string(),
        req.uri().query().unwrap_or("").to_string(),
    );
    let vars = Vars {
        path: &path,
        query: &query,
        ..vars
    };
    // Redirects run AFTER edge_guard inside site dispatch so IP bans, policy
    // blocks, rate limits, mTLS, duplicate-Host, auth, and WAF cannot be
    // bypassed by a redirect rule.
    let mut response = next.run(req).await;
    if response
        .extensions_mut()
        .remove::<ResponseRulesApplied>()
        .is_none()
    {
        let headers = response.headers_mut();
        site.rules.headers.response.apply(headers, &vars);
        if let Some(route) = site.route(&path) {
            route.headers.response.apply(headers, &vars);
        }
        if let Some(cors) = &site.rules.cors {
            cors.decorate(origin.as_deref(), headers);
        }
    }
    response
}

/// `uri` with a new path and query.
fn rewrite_uri(uri: &http::Uri, target: &str) -> Option<http::Uri> {
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(target.parse().ok()?);
    http::Uri::from_parts(parts).ok()
}

/// The request header changes of a site and route, for a request going to
/// an upstream.
pub fn apply_request(
    site: &Site,
    route: &crate::sites::ProxyRoute,
    headers: &mut HeaderMap,
    vars: &Vars,
) {
    site.rules.headers.request.apply(headers, vars);
    route.headers.request.apply(headers, vars);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars() -> Vars<'static> {
        Vars {
            client_ip: "192.0.2.1".into(),
            host: "a.test",
            method: "GET",
            path: "/x",
            query: "q=1",
            scheme: "https",
            request_id: "r1",
            ..Default::default()
        }
    }

    #[test]
    fn templates_and_rules() {
        let t = Template::parse("{scheme}://{host}{uri} from {client_ip}", false).unwrap();
        assert_eq!(
            t.expand(&vars(), None),
            "https://a.test/x?q=1 from 192.0.2.1"
        );
        assert!(Template::parse("{nope}", false).is_err());
        assert!(Template::parse("{host", false).is_err());

        let rule = Rule {
            matcher: Matcher::new(None, Some("^/blog/(\\d+)$")).unwrap(),
            to: Template::parse("/posts/$1", true).unwrap(),
        };
        assert_eq!(
            rule.apply("/blog/42", "a=b", &vars()).unwrap(),
            "/posts/42?a=b"
        );
        assert!(rule.apply("/blog/x", "", &vars()).is_none());
        let prefix = Rule {
            matcher: Matcher::new(Some("/old/*"), None).unwrap(),
            to: Template::parse("https://new.test{path}", true).unwrap(),
        };
        assert_eq!(
            prefix.apply("/old/a", "", &vars()).unwrap(),
            "https://new.test/x"
        );
        // Never a path that browsers read as another host, including HTAB/control prefixes.
        assert_eq!(safe_path("//evil.test/x".into()), "/evil.test/x");
        assert_eq!(safe_path("/\\evil.test".into()), "/evil.test");
        assert_eq!(safe_path("/\t/evil.test/x".into()), "/evil.test/x");
        assert_eq!(safe_path(" \t//evil.test".into()), "/evil.test");
        assert!(check_target("{path}", true).is_err());
        assert!(check_target("/a/$1", false).is_ok());
        assert!(check_target("https://x.test/", false).is_err());
    }

    #[test]
    fn header_ops() {
        let ops = Ops::new(&HeaderOps {
            set: [("X-Env".to_string(), "prod".to_string())].into(),
            add: [("Via".to_string(), "wafi".to_string())].into(),
            default: [("Cache-Control".to_string(), "no-store".to_string())].into(),
            remove: vec!["Server".into()],
        })
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("server", "nginx".parse().unwrap());
        headers.insert("x-env", "dev".parse().unwrap());
        headers.insert("via", "1.1 cdn".parse().unwrap());
        headers.insert("cache-control", "max-age=60".parse().unwrap());
        ops.apply(&mut headers, &vars());
        assert!(!headers.contains_key("server"));
        assert_eq!(headers["x-env"], "prod");
        assert_eq!(headers.get_all("via").iter().count(), 2);
        assert_eq!(
            headers["cache-control"], "max-age=60",
            "default only when absent"
        );
    }

    #[test]
    fn cors_origins() {
        let cors = |origins: &[&str], credentials| {
            CompiledCors::new(&Cors {
                allow_origins: origins.iter().map(|o| o.to_string()).collect(),
                allow_methods: vec!["GET".into()],
                allow_headers: vec!["*".into()],
                expose_headers: vec![],
                allow_credentials: credentials,
                max_age_secs: 600,
            })
            .unwrap()
        };
        let c = cors(&["https://app.test", "https://*.example.com"], true);
        assert!(c.allows("https://app.test"));
        assert!(c.allows("https://a.b.example.com"));
        assert!(!c.allows("https://example.com"));
        assert!(!c.allows("https://evilexample.com"));
        assert!(!c.allows("http://app.test"));
        let mut h = HeaderMap::new();
        c.decorate(Some("https://app.test"), &mut h);
        assert_eq!(h["access-control-allow-origin"], "https://app.test");
        assert_eq!(h["access-control-allow-credentials"], "true");
        assert_eq!(h["vary"], "Origin");
        let any = cors(&["*"], false);
        let mut h = HeaderMap::new();
        any.decorate(Some("https://x.test"), &mut h);
        assert_eq!(h["access-control-allow-origin"], "*");
        assert!(valid_origin_pattern("https://*.example.com"));
        assert!(!valid_origin_pattern("https://app.test/path"));
    }

    #[test]
    fn rule_match_path_strips_matrix_params_and_normalizes() {
        assert_eq!(rule_match_path("/admin;v=1/secret"), "/admin/secret");
        assert_eq!(rule_match_path("/a/b;foo=bar/../admin"), "/a/admin");
        assert_eq!(rule_match_path("/%61dmin;x=1/panel"), "/admin/panel");
    }
}
