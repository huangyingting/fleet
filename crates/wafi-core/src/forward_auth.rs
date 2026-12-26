//! `forward_auth`: an external authentication service decides on every
//! request to a site before it reaches the upstream (Caddy's
//! `forward_auth`, Traefik's ForwardAuth, nginx's `auth_request`). It runs
//! before the body is read, so unauthenticated requests cost no body
//! inspection.

use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, bail};
use futures_util::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, header};
use wafi_http::Body;
use wafi_http::router::Response;

use crate::App;
use crate::config::ForwardAuth;

/// Largest answer passed on to a refused client (a login page, say).
const MAX_DENIAL_BODY: usize = 64 * 1024;

pub enum Decision {
    /// Go on; these headers (from `copy_headers`) go to the upstream.
    Allow(HeaderMap),
    /// The service's answer, for the client.
    Deny(Response),
}

/// Whether `raw_path` needs no authentication (see [`crate::paths::under_any`]).
pub fn excluded(auth: &ForwardAuth, raw_path: &str) -> bool {
    crate::paths::under_any(&auth.exclude_paths, raw_path)
}

/// Remove the headers only the service may set: a client must not pass as
/// a signed-in user by sending them.
pub fn strip_identity(auth: &ForwardAuth, headers: &mut HeaderMap) {
    for name in &auth.copy_headers {
        headers.remove(name.as_str());
    }
}

/// Build the canonical `X-Forwarded-Uri` matching the normalized path WaFi
/// evaluates and forwards upstream (including `%XX` decoding, `\\` -> `/`,
/// dot-segment resolution, `;` matrix-param stripping, and safe re-encoding),
/// so external `forward_auth` services cannot disagree with WaFi on path
/// boundaries.
pub(crate) fn canonical_forwarded_uri(uri: &Uri) -> String {
    let norm =
        crate::sites::encode_uri_path_bytes(&crate::security::policy::normalize_path(uri.path()));
    match uri.query() {
        Some(q) => format!("{norm}?{q}"),
        None => norm,
    }
}

/// Ask the service about a request.
pub async fn check(
    app: &App,
    auth: &ForwardAuth,
    (method, uri, incoming): (&Method, &Uri, &HeaderMap),
    host: &str,
    client: IpAddr,
) -> anyhow::Result<Decision> {
    let mut headers = crate::site_proxy::upstream_headers(app, incoming, client, host, false);
    for name in [
        header::HOST,
        header::CONTENT_LENGTH,
        header::TRANSFER_ENCODING,
        header::EXPECT,
    ] {
        headers.remove(name);
    }
    headers.insert(
        HeaderName::from_static("x-forwarded-method"),
        HeaderValue::from_str(method.as_str())?,
    );
    let forwarded_uri = canonical_forwarded_uri(uri);
    headers.insert(
        HeaderName::from_static("x-forwarded-uri"),
        HeaderValue::from_str(&forwarded_uri)?,
    );
    let response = app
        .proxy_client
        .get(&auth.url)
        .headers(headers)
        .timeout(Duration::from_millis(auth.timeout_ms))
        .send()
        .await
        .context("forward_auth request")?;
    let status = response.status();
    if status.is_success() {
        let mut copied = HeaderMap::new();
        for name in &auth.copy_headers {
            let name = HeaderName::from_bytes(name.as_bytes())?;
            for value in response.headers().get_all(&name) {
                copied.append(name.clone(), value.clone());
            }
        }
        return Ok(Decision::Allow(copied));
    }
    let mut out = Response::builder().status(status);
    for (name, value) in response.headers() {
        if crate::site_proxy::HOP_BY_HOP.contains(&name.as_str()) || name == header::CONTENT_LENGTH
        {
            continue;
        }
        out = out.header(name, value);
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("forward_auth answer")?;
        if body.len() + chunk.len() > MAX_DENIAL_BODY {
            bail!("forward_auth answer larger than {MAX_DENIAL_BODY} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Decision::Deny(out.body(Body::from(body))?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_forwarded_uri_eliminates_path_differentials() {
        for (raw, expected) in [
            ("/admin", "/admin"),
            ("/admin?tab=users", "/admin?tab=users"),
            ("/public/../admin?x=1", "/admin?x=1"),
            ("/public/..;/admin", "/admin"),
            ("/admin;jsessionid=abc", "/admin"),
            ("/%61dmin", "/admin"),
            ("/api//v1/./items", "/api/v1/items"),
            ("/files/my%20doc.pdf", "/files/my%20doc.pdf"),
            ("/files/a%3Fb?k=v", "/files/a%3Fb?k=v"),
        ] {
            let uri: Uri = raw.parse().unwrap();
            assert_eq!(canonical_forwarded_uri(&uri), expected, "for {raw}");
        }
    }
}
