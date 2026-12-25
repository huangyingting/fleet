//! The edge guard: what every public request passes before its site sees
//! it. Host checks, the browser challenge, bans and policy rules, the
//! per-address budget, authentication (extensions), and the WAF on the
//! request line and headers. Refusals are audited and counted toward
//! automatic bans.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use wafi_http::router::{ConnectInfo, Request, State};
use http::{HeaderMap, HeaderValue, StatusCode, Uri, Version, header};
use wafi_http::router::middleware::Next;
use wafi_http::router::{IntoResponse, Response};
use tokio::time::timeout;

use crate::App;
use crate::ext::{
    AuthOutcome, Category, ErrorInfo, Gateway, PRINCIPAL_HEADER, PRINCIPAL_NAME_HEADER,
    SiteHandler, render_error,
};
use crate::reqlog::RequestRecord;
use crate::security::audit::SecurityEvent;
use crate::security::policy::{Facts, normalize_path};
use crate::security::{Decision, Denial, Notes, RequestContext, challenge};
use crate::waf::{RequestHead, Verdict, WafMode};

/// The client's address: the peer, or behind trusted proxies the address
/// they report.
pub fn client_ip(app: &App, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    app.security.client_ip.resolve(peer, headers)
}

/// The request's identifier: the one given before the guard, or a new one.
fn given_request_id(req: &Request) -> String {
    req.extensions()
        .get::<crate::rules::RequestId>()
        .map_or_else(request_id, |id| id.0.to_string())
}

fn trace_id(req: &Request) -> Option<String> {
    req.extensions()
        .get::<crate::trace::TraceContext>()
        .map(|t| t.trace_id())
}

pub fn request_id() -> String {
    use std::fmt::Write;
    let mut id = String::with_capacity(20);
    let _ = write!(id, "req_{:016x}", wafi_common::rand::u64(..));
    id
}

pub fn http_version(version: Version) -> &'static str {
    match version {
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    }
}

/// Marks a request the WAF matched in detect mode.
#[derive(Clone, Debug)]
pub struct WafDetected(pub String);

/// How a site renders a refusal of the security layer.
pub fn denial_error(denial: &Denial) -> ErrorInfo<'static> {
    let status = StatusCode::from_u16(denial.status).unwrap_or(StatusCode::FORBIDDEN);
    let (category, code, message) = match (denial.source, denial.action) {
        ("ip_rate", _) => (
            Category::RateLimited,
            "ip_rate_limit",
            "too many requests from this address",
        ),
        (_, "rate_limit") => (
            Category::RateLimited,
            "rate_limited",
            "too many requests; retry later",
        ),
        _ => (
            Category::Blocked,
            "blocked",
            "request blocked by security policy",
        ),
    };
    let retry_after = match denial.retry_after {
        Some(seconds) if denial.action == "rate_limit" || denial.source == "ban" => Some(seconds),
        _ => None,
    };
    ErrorInfo {
        status,
        category,
        code,
        message,
        retry_after,
    }
}

/// A refusal of the security layer, in the site's format.
pub fn denial_response(denial: &Denial, handler: Option<&dyn SiteHandler>) -> Response {
    render_error(handler, &denial_error(denial))
}

/// Count, log and audit a WAF verdict. Returns the request log tag and, in
/// block mode, the denial (already audited and counted toward auto-ban).
pub async fn waf_verdict(
    app: &App,
    ctx: &RequestContext,
    mode: WafMode,
    verdict: &Verdict,
    request: (&str, &Uri, &HeaderMap),
    source: &'static str,
) -> (String, Option<Denial>) {
    let (method, uri, headers) = request;
    let rules = verdict.rules.join(",");
    app.metrics.waf.with_label_values(&[mode.as_str()]).inc();
    for rule in &verdict.rules {
        app.metrics
            .waf_rules
            .with_label_values(&[rule.as_str()])
            .inc();
    }
    let ip = ctx.ip;
    tracing::warn!(%ip, site = ?ctx.site, mode = mode.as_str(), rules = %rules, path = %truncate(uri.path(), 200), request_id = %ctx.request_id, "WAF match");
    let block = mode == WafMode::Block;
    let site = ctx.site.as_deref().unwrap_or(ctx.host.as_str());
    for rule in &verdict.rules {
        let variables: Vec<&str> = verdict
            .variables
            .iter()
            .filter(|(r, _)| r == rule)
            .map(|(_, v)| v.as_str())
            .collect();
        app.security.rule_stats.record(
            "waf",
            rule,
            &crate::security::rule_stats::Hit {
                site,
                path: uri.path(),
                blocked: block,
                request_id: &ctx.request_id,
                variables: &variables,
            },
        );
    }
    let mut event = SecurityEvent::new(
        ctx,
        method,
        uri,
        headers,
        if block { "block" } else { "detect" },
        source,
        if block { verdict.status } else { 0 },
    );
    event.waf_rules = verdict.rules.clone();
    app.security.refused(event, ip, block).await;
    let denial = block.then_some(Denial {
        status: verdict.status,
        source: "waf",
        rule: None,
        action: "block",
        retry_after: None,
    });
    (format!("{}:{rules}", mode.as_str()), denial)
}

/// A challenge rule matched and the client holds no clearance: browsers get
/// the proof-of-work page, other clients a plain refusal.
fn challenge_response(
    app: &App,
    ctx: &RequestContext,
    req: &Request,
    rule: &str,
    handler: Option<&dyn SiteHandler>,
) -> Response {
    // Challenges of enforcement (reputation, under attack, a flagged
    // network) carry its name as their source; the rest are rules'.
    let source = match rule {
        "reputation" | "under_attack" | "asn" => rule,
        _ => "rule",
    };
    let event = SecurityEvent::new(
        ctx,
        req.method().as_str(),
        req.uri(),
        req.headers(),
        "challenge",
        source,
        403,
    );
    app.security.audit.record(event.rule(rule));
    app.metrics.rejected.with_label_values(&["challenge"]).inc();
    let browser = req
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"));
    if !browser {
        let denial = Denial {
            status: 403,
            source: "rule",
            rule: Some(rule.to_string()),
            action: "challenge",
            retry_after: None,
        };
        let mut response = denial_response(&denial, handler);
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    }
    let policy = app.security.policy.load();
    let difficulty = policy.challenge.difficulty;
    let user_agent = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let token = app.security.challenger.issue(
        ctx.ip,
        user_agent,
        difficulty,
        crate::security::state::now(),
    );
    let script_nonce = format!("{:016x}", wafi_common::rand::u64(..));
    let target = req.uri().path_and_query().map_or("/", |p| p.as_str());
    let html = challenge::page(
        &token,
        difficulty,
        challenge::safe_return(target),
        &script_nonce,
    );
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{script_nonce}'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    );
    let mut response = (
        StatusCode::FORBIDDEN,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        html,
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&csp) {
        response
            .headers_mut()
            .insert(header::CONTENT_SECURITY_POLICY, v);
    }
    response
}

#[derive(serde::Deserialize)]
struct Solution {
    token: String,
    nonce: String,
    #[serde(rename = "return", default)]
    return_to: String,
}

/// `POST /.wafi/challenge`: check the proof of work and issue a clearance.
async fn solve_challenge(app: &App, ctx: &RequestContext, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let user_agent = parts
        .headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = if parts.method == http::Method::POST {
        timeout(
            std::time::Duration::from_secs(10),
            wafi_http::body::to_bytes(body, 4096),
        )
        .await
        .ok()
        .and_then(Result::ok)
    } else {
        None
    };
    let solution = body.and_then(|b| serde_urlencoded::from_bytes::<Solution>(&b).ok());
    let now = crate::security::state::now();
    let solved = solution.as_ref().is_some_and(|s| {
        app.security
            .challenger
            .verify_solution(&s.token, &s.nonce, ctx.ip, &user_agent, now)
    });
    if !solved {
        let event = SecurityEvent::new(
            ctx,
            parts.method.as_str(),
            &parts.uri,
            &parts.headers,
            "block",
            "challenge",
            403,
        );
        app.security
            .refused(event.detail("invalid challenge solution"), ctx.ip, true)
            .await;
        return (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "challenge failed; reload the page to try again",
        )
            .into_response();
    }
    let ttl = app.security.policy.load().challenge.ttl_secs;
    let cookie = app
        .security
        .challenger
        .clearance(ctx.ip, &user_agent, ttl, now);
    let secure = if app.config.tls.is_some() {
        "; Secure"
    } else {
        ""
    };
    let target = solution
        .as_ref()
        .map_or("/", |s| challenge::safe_return(&s.return_to));
    let mut response = (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, target.to_string())],
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&format!(
        "{}={cookie}; Path=/; Max-Age={ttl}; HttpOnly; SameSite=Lax{secure}",
        challenge::COOKIE
    )) {
        response.headers_mut().insert(header::SET_COOKIE, v);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// [`context`], taken out of the request rather than copied.
pub fn take_context(app: &App, peer: SocketAddr, req: &mut Request) -> RequestContext {
    match req.extensions_mut().remove::<RequestContext>() {
        Some(ctx) => ctx,
        None => context(app, peer, req),
    }
}

/// The request context set by [`edge_guard`] (or a minimal one).
pub fn context(app: &App, peer: SocketAddr, req: &Request) -> RequestContext {
    req.extensions()
        .get::<RequestContext>()
        .cloned()
        .unwrap_or_else(|| RequestContext {
            request_id: given_request_id(req),
            ip: client_ip(app, peer, req.headers()),
            trace_id: trace_id(req),
            ..Default::default()
        })
}

/// Runs before routing for every public request: origin check, bans and
/// policy rules, per-IP request budget, then WAF evaluation of the request
/// line and headers. Refusals are audited; blocks count toward auto-ban.
pub async fn edge_guard(
    State(gw): State<Arc<Gateway>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    guarded(gw, peer, req, |req| next.run(req)).await
}

/// [`edge_guard`] with the rest of the pipeline as a plain function: the
/// public router calls it with the dispatcher directly, without a
/// middleware layer (a boxed future and a service clone per request).
pub(crate) async fn guarded<F, Fut>(
    gw: Arc<Gateway>,
    peer: SocketAddr,
    mut req: Request,
    next: F,
) -> Response
where
    F: FnOnce(Request) -> Fut,
    Fut: std::future::Future<Output = Response>,
{
    let started = Instant::now();
    let app = gw.app.clone();
    app.security.requests.add(1);
    let grpc = crate::grpc::is_grpc(req.headers());
    // Only the gateway names the caller to upstreams.
    req.headers_mut().remove(PRINCIPAL_HEADER);
    req.headers_mut().remove(PRINCIPAL_NAME_HEADER);
    // Routing, the WAF, the policy and the upstream must all see the same
    // host: one Host header (RFC 9112 §3.2), and for absolute-form targets
    // and HTTP/2 the target's authority, which takes precedence over Host
    // (RFC 9112 §3.2.2).
    if req.headers().get_all(header::HOST).iter().nth(1).is_some() {
        return (StatusCode::BAD_REQUEST, "more than one Host header").into_response();
    }
    if let Some(host) = req.uri().host() {
        // Without any userinfo the authority may carry.
        let authority = match req.uri().port_u16() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        if let Ok(value) = HeaderValue::from_str(&authority) {
            req.headers_mut().insert(header::HOST, value);
        }
    }
    let ip = client_ip(&app, peer, req.headers());
    let host = crate::sites::request_host(&req);
    let site = app.sites.find(host.as_deref());
    // Refusals in the site's format (JSON for an API, text for web sites).
    let handler = site.as_ref().and_then(|s| gw.handler(s)).cloned();
    let handler = handler.as_deref();
    let policy = app.security.policy.load_full();
    let mut ctx = RequestContext {
        request_id: given_request_id(&req),
        ip,
        geo: if policy.uses_geo() {
            policy.geo.lookup(ip)
        } else {
            Default::default()
        },
        host: host.unwrap_or_default(),
        site: site.as_ref().map(|s| s.name.clone()),
        skip_waf: false,
        ja4: app.security.ja4.get(&peer),
        h2: None,
        trace_id: trace_id(&req),
    };

    // Client consistency (`[client_checks]`, rules on client_mismatch or
    // h2_fingerprint).
    let h2 = (policy.uses_h2 || policy.checks_clients)
        .then(|| {
            req.extensions()
                .get::<crate::edge::H2Fingerprint>()
                .map(|f| f.0.clone())
        })
        .flatten();
    let mismatch = if policy.checks_clients {
        // The TLS fingerprint is the client's own only when it connected
        // directly (not through a proxy).
        let own_ja4 = (ip == peer.ip().to_canonical())
            .then_some(ctx.ja4.as_deref())
            .flatten();
        let secure = app.config.tls.is_some()
            || req
                .headers()
                .get("x-forwarded-proto")
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"https"));
        crate::security::consistency::mismatch(req.headers(), own_ja4, secure, h2.as_deref())
    } else {
        None
    };
    ctx.h2 = h2.clone();
    if let Some(reason) = mismatch
        && policy.client_checks.as_ref().is_some_and(|c| c.signal)
        && app
            .security
            .state
            .hit_local(
                &format!("mm|{}", crate::security::ipset::client_key(ip)),
                600,
            )
            .count
            == 1
    {
        let event = SecurityEvent::new(
            &ctx,
            req.method().as_str(),
            req.uri(),
            req.headers(),
            "detect",
            "consistency",
            0,
        );
        app.security.audit.record(event.detail(reason));
        let security = app.security.clone();
        tokio::spawn(async move { security.signal(ip, "client_mismatch").await });
    }

    // Threat intelligence for other deployments (`[intel]`); banned clients
    // go on to be refused like any request.
    if req.uri().path() == crate::security::INTEL_PATH
        && let Some(intel) = &policy.intel
        && app.security.state.banned(ip).is_none()
    {
        let presented = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        if !wafi_common::util::bearer_matches(presented, &intel.token) {
            // Guessing the token counts toward a ban.
            let event = SecurityEvent::new(
                &ctx,
                req.method().as_str(),
                req.uri(),
                req.headers(),
                "block",
                "intel",
                401,
            );
            app.security
                .refused(
                    event.detail("wrong or missing intelligence token"),
                    ip,
                    true,
                )
                .await;
            return (StatusCode::UNAUTHORIZED, "a bearer token is required").into_response();
        }
        let list = app.security.intel(intel.min_score, intel.include_bans);
        let body = format!(
            "# WaFi threat intelligence, {} networks\n{}\n",
            list.len(),
            list.join("\n")
        );
        return (
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response();
    }

    let origin_ok = app.security.client_ip.origin_ok(req.headers());
    if req.uri().path() == challenge::PATH && origin_ok && app.security.state.banned(ip).is_none() {
        return Box::pin(solve_challenge(&app, &ctx, req)).await;
    }

    let mut notes = Notes::new();
    let mut decision =
        if origin_ok && policy.rules.is_empty() && app.security.patches.load().rules.is_empty() {
            // No rules: bans only, without the rules' machinery.
            app.security
                .ban_decision(ip)
                .unwrap_or(Decision::Pass { skip_waf: false })
        } else if origin_ok {
            let path = normalize_path(req.uri().path());
            let lookups = app.security.lookups();
            let facts = Facts {
                ip,
                geo: &ctx.geo,
                host: &ctx.host,
                method: req.method().as_str(),
                path: &path,
                query: req.uri().query().unwrap_or(""),
                headers: req.headers(),
                ja4: ctx.ja4.as_deref(),
                lookups: &lookups,
                mismatch,
                h2: h2.as_deref(),
            };
            // Boxed: a large future, kept out of every request's state.
            Box::pin(app.security.evaluate(&policy, &facts, &mut notes)).await
        } else {
            Decision::Deny(Denial {
                status: 403,
                source: "origin",
                rule: None,
                action: "block",
                retry_after: None,
            })
        };
    drop(policy);
    for (rule, action, source) in notes {
        let event = SecurityEvent::new(
            &ctx,
            req.method().as_str(),
            req.uri(),
            req.headers(),
            action,
            source,
            0,
        );
        app.security.audit.record(event.rule(rule));
    }

    // Enforcement past the rules (allow rules exempt): throttles, flagged
    // networks, the under-attack mode, the reputation ladder.
    if let Decision::Pass { skip_waf: false } = decision
        && let Some(enforced) = app.security.enforce(&crate::security::Client {
            ip,
            asn: ctx.geo.asn,
            headers: req.headers(),
            browser: crate::security::is_browser_navigation(req.headers()),
        })
    {
        decision = enforced;
    }
    if let Decision::Pass { skip_waf } = decision {
        ctx.skip_waf = skip_waf;
        // Allow-listed sources are exempt from the per-IP budget too; under
        // attack the budget shrinks.
        let factor = if app.security.state.under_attack().is_some() {
            app.security.policy.load().under_attack.budget_factor
        } else {
            1.0
        };
        if !skip_waf && let Err(retry_after) = app.ip_limiter.check_scaled(ip, factor) {
            decision = Decision::Deny(Denial {
                status: 429,
                source: "ip_rate",
                rule: None,
                action: "rate_limit",
                retry_after: Some(retry_after),
            });
        }
    }

    // Client certificates (`client_certs`): a connection that did not ask
    // for one (HTTP/2 reused for another name, HTTP/3) is sent to make one
    // that does (421, as nginx); `required` refuses requests without.
    if let (Decision::Pass { .. }, Some(mode)) =
        (&decision, site.as_ref().and_then(|s| s.client_certs))
    {
        let tls = req.extensions().get::<Arc<crate::edge::TlsInfo>>();
        let refusal = match tls {
            Some(tls) if tls.asked => (mode == crate::config::ClientCertMode::Required
                && tls.client_cert.is_none())
            .then_some((
                StatusCode::FORBIDDEN,
                "client_cert_required",
                "a client certificate is required",
            )),
            _ => Some((
                StatusCode::MISDIRECTED_REQUEST,
                "client_cert_misdirected",
                "this connection cannot be used for this host",
            )),
        };
        if let Some((status, reason, message)) = refusal {
            let response = refused(
                &gw,
                handler,
                &ctx,
                &req,
                (status, message).into_response(),
                reason,
                None,
                None,
                started,
            );
            return as_grpc(grpc, response, message);
        }
    }

    // CORS preflights are answered here: after bans, rules and budgets,
    // before authentication (browsers send them without credentials).
    if let (Decision::Pass { .. }, Some(cors)) =
        (&decision, site.as_ref().and_then(|s| s.rules.cors.as_ref()))
        && crate::rules::is_preflight(&req)
    {
        return cors.preflight(req.headers());
    }

    // gRPC only where the site takes it (refused clearly, not by the WAF
    // over its content type).
    if grpc && matches!(decision, Decision::Pass { .. }) && site.as_ref().is_some_and(|s| !s.grpc) {
        let _ = refused(
            &gw,
            handler,
            &ctx,
            &req,
            StatusCode::NOT_IMPLEMENTED.into_response(),
            "grpc_not_enabled",
            None,
            None,
            started,
        );
        return crate::grpc::error(
            crate::grpc::code::UNIMPLEMENTED,
            "gRPC is not enabled for this site",
        );
    }

    // Authentication, before the WAF: requests without valid credentials
    // are refused at the cost of a key lookup or a signature check.
    let auth = gw.authenticator().filter(|auth| {
        site.as_ref()
            .is_some_and(|s| auth.covers(s) || handler.is_some_and(|h| h.requires_auth()))
    });
    if let (Decision::Pass { .. }, Some(site), Some(auth)) = (&decision, &site, auth) {
        let required = handler.is_some_and(|h| {
            h.requires_auth() && {
                let normalized = normalize_path(req.uri().path());
                !h.public_paths().iter().any(|p| *p == normalized)
            }
        });
        match auth.authenticate(site, required, &ctx, &mut req).await {
            AuthOutcome::Skip => {}
            AuthOutcome::Allow(principal) => {
                req.extensions_mut().insert(principal);
            }
            AuthOutcome::Deny(denial) => {
                let event = SecurityEvent::new(
                    &ctx,
                    req.method().as_str(),
                    req.uri(),
                    req.headers(),
                    "block",
                    "auth",
                    denial.status.as_u16(),
                )
                .detail(denial.code);
                app.security.refused(event, ip, denial.strike).await;
                let error = ErrorInfo {
                    status: denial.status,
                    category: denial.category,
                    code: denial.code,
                    message: denial.message,
                    retry_after: denial.retry_after,
                };
                let response = render_error(handler, &error);
                let response = refused(
                    &gw,
                    handler,
                    &ctx,
                    &req,
                    response,
                    denial.code,
                    None,
                    None,
                    started,
                );
                return as_grpc(grpc, response, denial.message);
            }
        }
    }

    // The site's API description (`[sites.api]`): unknown paths, methods
    // and query parameters, before the WAF spends anything on them.
    let api = site.as_ref().and_then(|s| s.api.clone());
    if let (Decision::Pass { .. }, Some(spec)) =
        (&decision, api.as_ref().and_then(|a| a.spec.as_ref()))
    {
        let path = normalize_path(req.uri().path());
        match spec.check(
            req.method().as_str(),
            &path,
            req.uri().query().unwrap_or(""),
        ) {
            Ok(operation) => {
                req.extensions_mut()
                    .insert(crate::api::ApiOperation(operation));
            }
            Err(violation) => {
                let block = api
                    .as_ref()
                    .is_some_and(|a| a.config.enforce == crate::api::ApiEnforce::Block);
                let event = SecurityEvent::new(
                    &ctx,
                    req.method().as_str(),
                    req.uri(),
                    req.headers(),
                    if block { "block" } else { "detect" },
                    "api",
                    if block { violation.status } else { 0 },
                )
                .detail(violation.reason.clone());
                app.security.refused(event, ip, false).await;
                if block {
                    let status =
                        StatusCode::from_u16(violation.status).unwrap_or(StatusCode::BAD_REQUEST);
                    let body = wafi_http::router::Json(serde_json::json!({
                        "error": "request not in the API description",
                        "detail": violation.reason,
                    }));
                    let response = refused(
                        &gw,
                        handler,
                        &ctx,
                        &req,
                        (status, body).into_response(),
                        "api",
                        None,
                        None,
                        started,
                    );
                    return as_grpc(grpc, response, "request not in the API description");
                }
            }
        }
    }

    let mut waf_denial = None;
    let mode = site.as_ref().map_or(WafMode::Off, |s| {
        s.waf_mode(app.waf().as_ref().map(|w| w.mode))
    });
    if let (Decision::Pass { skip_waf: false }, Some(waf), true) =
        (&decision, app.waf(), mode != WafMode::Off)
    {
        let uri = req
            .uri()
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/");
        let head = RequestHead {
            method: req.method().as_str(),
            uri,
            version: http_version(req.version()),
            headers: req.headers(),
            authority: req.uri().authority().map(|a| a.as_str()),
            peer: SocketAddr::new(ip, peer.port()),
        };
        // Requests without a body are evaluated completely here (CRS checks
        // query arguments in phase 2); bodies are inspected after
        // authentication by the handler.
        let has_body = declares_body(req.headers(), req.body());
        let verdict = if has_body {
            waf.check_head(&head)
        } else {
            waf.check_body(&head, b"")
        };
        if let Some(verdict) = verdict {
            let (tag, denial) = Box::pin(waf_verdict(
                &app,
                &ctx,
                mode,
                &verdict,
                (req.method().as_str(), req.uri(), req.headers()),
                "waf",
            ))
            .await;
            match denial {
                Some(denial) => waf_denial = Some((tag, denial)),
                None => {
                    req.extensions_mut().insert(WafDetected(tag));
                }
            }
        }
        if has_body {
            // Only the head was inspected: the handler owes the body phase.
            req.extensions_mut().insert(WafBodyPending);
        }
    }

    let (denial, waf_tag) = match (decision, waf_denial) {
        (Decision::Challenge { rule }, _) => {
            let response = challenge_response(&app, &ctx, &req, &rule, handler);
            return as_grpc(grpc, response, "request blocked by security policy");
        }
        (Decision::Deny(denial), _) => {
            let event = SecurityEvent::new(
                &ctx,
                req.method().as_str(),
                req.uri(),
                req.headers(),
                denial.action,
                denial.source,
                denial.status,
            );
            let event = match &denial.rule {
                Some(rule) => event.rule(rule.clone()),
                None => event,
            };
            let strike = denial.source == "rule" && denial.action == "block";
            app.security.refused(event, ip, strike).await;
            (denial, None)
        }
        (Decision::Pass { .. }, Some((tag, denial))) => (denial, Some(tag)),
        (Decision::Pass { .. }, None) => {
            if let Some(site) = site {
                req.extensions_mut().insert(site);
            }
            req.extensions_mut().insert(ctx);
            let discover = api.filter(|a| a.config.discover);
            let observe = !app.security.policy.load().behavior.is_empty();
            if discover.is_none() && !observe {
                return next(req).await;
            }
            // API discovery and behaviour detectors look at the response.
            let method = req.method().clone();
            let path = normalize_path(req.uri().path());
            let seen = discover.as_ref().map(|_| {
                let query = req.uri().query().unwrap_or("").to_string();
                let content_type = req
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                (query, content_type)
            });
            let response = next(req).await;
            let status = response.status().as_u16();
            if let (Some(api), Some((query, content_type))) = (&discover, &seen) {
                api.inventory.record(
                    api.config.max_endpoints,
                    method.as_str(),
                    &path,
                    query,
                    content_type.as_deref(),
                    status,
                );
            }
            if observe && app.security.observes(method.as_str(), &path, status) {
                let security = app.security.clone();
                tokio::spawn(
                    async move { security.observe(ip, method.as_str(), &path, status).await },
                );
            }
            return response;
        }
    };
    let reason = match (denial.source, denial.action) {
        ("waf", _) => "waf",
        ("ip_rate", _) => "ip_rate_limit",
        ("ban", _) => "banned",
        ("origin", _) => "origin",
        ("throttle", _) => "throttled",
        ("reputation", _) => "reputation",
        ("under_attack", _) => "under_attack",
        ("asn", _) => "asn_flag",
        (_, "rate_limit") => "rule_rate_limit",
        _ => "rule",
    };
    let response = denial_response(&denial, handler);
    let response = refused(
        &gw,
        handler,
        &ctx,
        &req,
        response,
        reason,
        denial.rule.clone(),
        waf_tag,
        started,
    );
    as_grpc(grpc, response, denial_error(&denial).message)
}

/// A refusal of a gRPC call in gRPC's form (HTTP 200, the status in
/// `grpc-status`), as gRPC clients expect; logged with its HTTP status.
fn as_grpc(grpc: bool, response: Response, message: &str) -> Response {
    if grpc {
        crate::grpc::refusal(response.status(), message)
    } else {
        response
    }
}

/// Count and log a request refused before its site served it.
#[allow(clippy::too_many_arguments)]
fn refused(
    gw: &Gateway,
    handler: Option<&dyn SiteHandler>,
    ctx: &RequestContext,
    req: &Request,
    response: Response,
    reason: &str,
    security: Option<String>,
    waf: Option<String>,
    started: Instant,
) -> Response {
    let app = &gw.app;
    app.metrics.rejected.with_label_values(&[reason]).inc();
    let record = RequestRecord {
        ts: wafi_common::util::unix_now(),
        request_id: ctx.request_id.clone(),
        endpoint: truncate(req.uri().path(), 200),
        client_ip: ctx.ip.to_string(),
        user_agent: req
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| truncate(s, 200)),
        waf,
        ja4: ctx.ja4.as_deref().map(str::to_string),
        trace_id: ctx.trace_id.clone(),
        status: response.status().as_u16(),
        outcome: format!("rejected:{reason}"),
        security,
        duration_ms: started.elapsed().as_millis() as u64,
        ..Default::default()
    };
    if let Some(handler) = handler {
        handler.refused(&record);
    }
    app.reqlog.record(record);
    response
}

/// Whether a request carries a body: a body stream not yet ended with the
/// headers (chunked, HTTP/2, HTTP/3), a `Transfer-Encoding` header, or any
/// `Content-Length` header that is non-zero or unparsable.
/// The edge guard, filters, and handlers must agree on this, or a request
/// could fall between their WAF/filter phases.
pub fn declares_body(headers: &HeaderMap, body: &wafi_http::Body) -> bool {
    if !http_body::Body::is_end_stream(body) {
        return true;
    }
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return true;
    }
    for len in headers.get_all(header::CONTENT_LENGTH) {
        let is_zero = len
            .to_str()
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .is_some_and(|n| n == 0);
        if !is_zero {
            return true;
        }
    }
    false
}

/// Set by the edge guard when it inspected only the head of a request: the
/// body phase (where CRS checks arguments) is the handler's to run.
#[derive(Clone, Copy)]
pub struct WafBodyPending;

pub fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    match s.char_indices().nth(max) {
        Some((idx, _)) => s[..idx].to_owned(),
        None => s.to_owned(),
    }
}

/// Borrowed prefix of `s` containing at most `max` Unicode scalar values.
/// Zero allocations and O(1) fast path when `s.len() <= max`.
#[inline]
pub fn truncate_str(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    match s.char_indices().nth(max) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}
