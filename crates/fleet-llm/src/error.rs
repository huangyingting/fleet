//! OpenAI-style error responses.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use fleet_core::ext::{Category, ErrorInfo};
use serde_json::json;

pub fn openai_error(status: StatusCode, kind: &str, code: &str, message: &str) -> Response {
    (
        status,
        Json(json!({"error": {"message": message, "type": kind, "code": code}})),
    )
        .into_response()
}

pub fn with_retry_after(mut response: Response, seconds: u64) -> Response {
    if let Ok(value) = HeaderValue::from_str(&seconds.max(1).to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// The OpenAI error type of a refusal.
pub fn openai_kind(category: Category) -> &'static str {
    match category {
        Category::Blocked | Category::Unauthenticated => "invalid_request_error",
        Category::RateLimited => "rate_limit_error",
        Category::Unavailable => "service_unavailable",
    }
}

/// A refusal as the OpenAI API words it, with `Retry-After` when known.
pub fn api_error(error: &ErrorInfo<'_>) -> Response {
    let response = openai_error(
        error.status,
        openai_kind(error.category),
        error.code,
        error.message,
    );
    match error.retry_after {
        Some(seconds) => with_retry_after(response, seconds),
        None => response,
    }
}
