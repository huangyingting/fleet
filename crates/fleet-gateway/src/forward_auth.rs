//! `forward_auth`: an external authentication service decides on every
//! request to a site before it reaches the upstream (Caddy's
//! `forward_auth`, Traefik's ForwardAuth, nginx's `auth_request`). It runs
//! before the body is read, so unauthenticated requests cost no body
//! inspection.

use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, bail};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, header};
use axum::response::Response;
use futures_util::StreamExt;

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

/// Whether `raw_path` needs no authentication. Compared normalized (decoded,
/// dot segments resolved) on segment boundaries, so `/public/../admin` is not
/// under `/public`; paths with `;` (parameters some servers strip, as in
/// `/public/..;/admin`) always need authentication.
pub fn excluded(auth: &ForwardAuth, raw_path: &str) -> bool {
    if auth.exclude_paths.is_empty() || raw_path.contains(';') {
        return false;
    }
    let path = crate::security::policy::normalize_path(raw_path);
    auth.exclude_paths.iter().any(|p| {
        let p = p.trim_end_matches('/');
        path == p
            || path
                .strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Remove the headers only the service may set: a client must not pass as
/// a signed-in user by sending them.
pub fn strip_identity(auth: &ForwardAuth, headers: &mut HeaderMap) {
    for name in &auth.copy_headers {
        headers.remove(name.as_str());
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
    let uri = uri.path_and_query().map_or("/", |p| p.as_str());
    headers.insert(
        HeaderName::from_static("x-forwarded-uri"),
        HeaderValue::from_str(uri)?,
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
    fn exclusions_follow_normalized_paths() {
        let auth = ForwardAuth {
            url: "http://auth".into(),
            copy_headers: vec![],
            exclude_paths: vec!["/public/".into(), "/healthz".into()],
            timeout_ms: 1000,
        };
        assert!(excluded(&auth, "/public/logo.png"));
        assert!(excluded(&auth, "/public"));
        assert!(excluded(&auth, "/healthz"));
        assert!(!excluded(&auth, "/healthzx"));
        assert!(!excluded(&auth, "/publicity"));
        assert!(!excluded(&auth, "/public/../admin"));
        assert!(!excluded(&auth, "/public/%2e%2e/admin"));
        assert!(!excluded(&auth, "/public/..%2Fadmin"));
        assert!(!excluded(&auth, "/public\\..\\admin"));
        assert!(!excluded(&auth, "/public/..;/admin"));
        assert!(!excluded(&auth, "/admin"));
    }
}
