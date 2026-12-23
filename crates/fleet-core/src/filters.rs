//! Runs a site's filters (plugins) around it: request filters in order
//! before the site, response filters in reverse order after it. A filter
//! that fails stops the request (fail closed): a plugin may be a security
//! control.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::App;
use crate::ext::{Filter, FilterContext, Principal};
use crate::sites::Site;

/// Response bodies buffered for filters at most (larger ones fail).
const MAX_RESPONSE_BODY: usize = 16 * 1024 * 1024;

pub async fn run<F, Fut>(
    app: &Arc<App>,
    site: &Site,
    filters: &[Arc<dyn Filter>],
    peer: SocketAddr,
    req: Request,
    serve: F,
) -> Response
where
    F: FnOnce(Request) -> Fut,
    Fut: std::future::Future<Output = Response>,
{
    let ctx = crate::guard::context(app, peer, &req);
    let filter_ctx = FilterContext {
        request_id: ctx.request_id.clone(),
        client: SocketAddr::new(ctx.ip, peer.port()),
        site: site.name.clone(),
        principal: req.extensions().get::<Principal>().map(|p| p.id.clone()),
        max_body_bytes: site.max_body_bytes,
        scheme: if app.config.tls.is_some() {
            "https"
        } else {
            "http"
        },
    };
    let mut streams = Vec::with_capacity(filters.len());
    for filter in filters {
        match filter.begin(&filter_ctx) {
            Ok(stream) => streams.push(stream),
            Err(e) => return failed(filter.name(), &ctx.request_id, e),
        }
    }

    // Request phase.
    let (mut parts, mut body) = req.into_parts();
    let wants_body = filters.iter().any(|f| f.wants_request_body());
    let mut buffered = if wants_body {
        let body = std::mem::take(&mut body);
        let limit = Duration::from_millis(app.config.edge.body_read_timeout_ms);
        match tokio::time::timeout(limit, axum::body::to_bytes(body, site.max_body_bytes)).await {
            Ok(Ok(bytes)) => Some(bytes),
            Ok(Err(_)) => {
                return (StatusCode::PAYLOAD_TOO_LARGE, "request body too large").into_response();
            }
            Err(_) => {
                return (
                    StatusCode::REQUEST_TIMEOUT,
                    "request body was not received in time",
                )
                    .into_response();
            }
        }
    } else {
        None
    };
    let mut body = Some(body);
    for (filter, stream) in filters.iter().zip(streams.iter_mut()) {
        let view = if filter.wants_request_body() {
            buffered.as_mut()
        } else {
            None
        };
        match stream.request(&mut parts, view).await {
            Ok(None) => {}
            Ok(Some(response)) => return response,
            Err(e) => return failed(filter.name(), &ctx.request_id, e),
        }
    }
    let body = match buffered {
        Some(bytes) => {
            set_length(&mut parts.headers, bytes.len());
            Body::from(bytes)
        }
        None => body.take().unwrap_or_default(),
    };

    let response = serve(Request::from_parts(parts, body)).await;

    // Response phase, innermost filter first.
    let (mut parts, mut body) = response.into_parts();
    let wants_body = filters.iter().any(|f| f.wants_response_body());
    let mut buffered: Option<Bytes> = if wants_body {
        let body = std::mem::take(&mut body);
        match axum::body::to_bytes(body, MAX_RESPONSE_BODY).await {
            Ok(bytes) => Some(bytes),
            Err(e) => return failed("response body", &ctx.request_id, anyhow::anyhow!(e)),
        }
    } else {
        None
    };
    let mut body = Some(body);
    for (filter, stream) in filters.iter().zip(streams.iter_mut()).rev() {
        let view = if filter.wants_response_body() {
            buffered.as_mut()
        } else {
            None
        };
        match stream.response(&mut parts, view).await {
            Ok(None) => {}
            Ok(Some(response)) => return response,
            Err(e) => return failed(filter.name(), &ctx.request_id, e),
        }
    }
    let body = match buffered {
        Some(bytes) => {
            set_length(&mut parts.headers, bytes.len());
            Body::from(bytes)
        }
        None => body.take().unwrap_or_default(),
    };
    Response::from_parts(parts, body)
}

fn set_length(headers: &mut axum::http::HeaderMap, len: usize) {
    headers.remove(header::TRANSFER_ENCODING);
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
}

fn failed(filter: &str, request_id: &str, error: anyhow::Error) -> Response {
    tracing::error!(%filter, %request_id, error = %format!("{error:#}"), "filter failed; request stopped");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "request could not be processed",
    )
        .into_response()
}
