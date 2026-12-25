//! Runs a site's filters (plugins) around it: request filters in order
//! before the site, response filters in reverse order after it, response
//! bodies chunk by chunk as they stream. A filter that fails stops the
//! request (fail closed): a plugin may be a security control.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, StatusCode, header};
use wafi_http::Body;
use wafi_http::router::Request;
use wafi_http::router::{IntoResponse, Response};

use crate::App;
use crate::ext::{Filter, FilterContext, Principal};
use crate::sites::Site;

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
    let has_body = crate::guard::declares_body(&parts.headers, &body);
    let wants_body = filters.iter().any(|f| f.wants_request_body());
    let mut buffered = if wants_body {
        let body = std::mem::take(&mut body);
        let limit = Duration::from_millis(app.config.edge.body_read_timeout_ms);
        match tokio::time::timeout(limit, wafi_http::body::to_bytes(body, site.max_body_bytes))
            .await
        {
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
    parts
        .extensions
        .insert(crate::ext::RequestHasBody(has_body));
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
    parts.extensions.remove::<crate::ext::RequestHasBody>();
    let body = match buffered {
        Some(bytes) => {
            set_length(&mut parts.headers, bytes.len());
            Body::from(bytes)
        }
        None => body.take().unwrap_or_default(),
    };

    let response = serve(Request::from_parts(parts, body)).await;

    // Response phase, innermost filter first: status and headers now, the
    // body as it streams.
    let (mut parts, body) = response.into_parts();
    for (filter, stream) in filters.iter().zip(streams.iter_mut()).rev() {
        match stream.response(&mut parts).await {
            Ok(None) => {}
            Ok(Some(response)) => return response,
            Err(e) => return failed(filter.name(), &ctx.request_id, e),
        }
    }
    let wants: Vec<bool> = filters.iter().map(|f| f.wants_response_body()).collect();
    if !wants.iter().any(|w| *w) {
        return Response::from_parts(parts, body);
    }
    // Filters may change the body's length.
    parts.headers.remove(header::CONTENT_LENGTH);
    let names: Vec<String> = filters.iter().map(|f| f.name().to_string()).collect();
    let state = BodyState {
        inner: body.into_data_stream(),
        streams: streams
            .into_iter()
            .zip(wants)
            .zip(names)
            .map(|((s, w), n)| (s, w, n))
            .collect(),
        request_id: ctx.request_id,
        done: false,
    };
    Response::from_parts(
        parts,
        Body::from_stream(futures_util::stream::unfold(state, next_chunk)),
    )
}

/// A response body on its way through the filters. Dropped (and the
/// filters' views of the request with it) when the body ends.
struct BodyState {
    inner: wafi_http::body::BodyDataStream,
    streams: Vec<(Box<dyn crate::ext::FilterStream>, bool, String)>,
    request_id: String,
    done: bool,
}

async fn next_chunk(mut st: BodyState) -> Option<(Result<Bytes, std::io::Error>, BodyState)> {
    use futures_util::StreamExt;
    if st.done {
        return None;
    }
    loop {
        let (chunk, end) = match st.inner.next().await {
            Some(Ok(chunk)) => (chunk, false),
            Some(Err(e)) => {
                st.done = true;
                return Some((Err(std::io::Error::other(e)), st));
            }
            None => (Bytes::new(), true),
        };
        let mut data = chunk;
        for (stream, wants, name) in st.streams.iter_mut().rev() {
            if !*wants {
                continue;
            }
            match stream.response_body(data, end).await {
                Ok(out) => data = out,
                Err(e) => {
                    tracing::error!(filter = %name, request_id = %st.request_id, error = %format!("{e:#}"), "filter failed; response aborted");
                    st.done = true;
                    return Some((Err(std::io::Error::other(e.to_string())), st));
                }
            }
        }
        if end {
            st.done = true;
            return (!data.is_empty()).then_some((Ok(data), st));
        }
        if !data.is_empty() {
            return Some((Ok(data), st));
        }
    }
}
fn set_length(headers: &mut http::HeaderMap, len: usize) {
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
