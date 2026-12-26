//! Server-Sent Events (SSE) response builder (`text/event-stream`).
//!
//! Security & spec properties:
//! - `#![forbid(unsafe_code)]`.
//! - Sanitizes `\r` and `\n` in `event` and `id` fields so untrusted values
//!   cannot inject extra SSE frames.
//! - Splits multi-line `data` fields into separate `data: <line>\n` lines per
//!   the WHATWG EventSource specification.
//! - Supports periodic keep-alive comments (`: keep-alive\n\n`) that flush
//!   through reverse proxies cleanly and terminate immediately on drop.

#![forbid(unsafe_code)]

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use http::{HeaderValue, Response, StatusCode, header};

use crate::body::{Body, Error};

/// A single Server-Sent Event frame.
#[derive(Clone, Debug, Default)]
pub struct Event {
    event: Option<String>,
    id: Option<String>,
    data: Option<String>,
    retry: Option<u64>,
    comment: Option<String>,
}

impl Event {
    #[inline]
    pub fn event(mut self, name: impl Into<String>) -> Self {
        self.event = Some(name.into());
        self
    }

    #[inline]
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    #[inline]
    pub fn data(mut self, data: impl Into<String>) -> Self {
        self.data = Some(data.into());
        self
    }

    #[inline]
    pub fn retry(mut self, duration: Duration) -> Self {
        self.retry = Some(duration.as_millis() as u64);
        self
    }

    #[inline]
    pub fn comment(mut self, comment: impl Into<String>) -> Self {
        self.comment = Some(comment.into());
        self
    }

    /// Serialize this event into RFC/WHATWG wire format ending with `\n\n`.
    pub fn encode(&self) -> Bytes {
        let mut out = String::with_capacity(64);
        if let Some(comment) = &self.comment {
            for line in split_lines(comment) {
                out.push_str(": ");
                for ch in line.chars() {
                    if ch != '\0' {
                        out.push(ch);
                    }
                }
                out.push('\n');
            }
        }
        if let Some(event) = &self.event {
            out.push_str("event: ");
            push_sanitized_single_line(&mut out, event);
            out.push('\n');
        }
        if let Some(id) = &self.id {
            out.push_str("id: ");
            push_sanitized_single_line(&mut out, id);
            out.push('\n');
        }
        if let Some(retry) = self.retry {
            use fmt::Write as _;
            let _ = writeln!(&mut out, "retry: {retry}");
        }
        if let Some(data) = &self.data {
            for line in split_lines(data) {
                out.push_str("data: ");
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push('\n');
        Bytes::from(out)
    }
}

fn push_sanitized_single_line(out: &mut String, s: &str) {
    for ch in s.chars() {
        if ch != '\r' && ch != '\n' && ch != '\0' {
            out.push(ch);
        }
    }
}

fn split_lines(s: &str) -> impl Iterator<Item = &str> {
    // Handle empty string as a single empty line; normalize CRLF and CR.
    let mut rest = Some(s);
    std::iter::from_fn(move || {
        let current = rest?;
        match current.find(['\r', '\n']) {
            Some(idx) => {
                let line = &current[..idx];
                let bytes = current.as_bytes();
                let next_start = if bytes[idx] == b'\r' && bytes.get(idx + 1) == Some(&b'\n') {
                    idx + 2
                } else {
                    idx + 1
                };
                rest = Some(&current[next_start..]);
                Some(line)
            }
            None => {
                rest = None;
                Some(current)
            }
        }
    })
}

/// Periodic SSE keep-alive comment configuration.
#[derive(Clone, Debug)]
pub struct KeepAlive {
    interval: Duration,
    text: String,
}

impl Default for KeepAlive {
    fn default() -> Self {
        Self::new()
    }
}

impl KeepAlive {
    pub fn new() -> Self {
        Self {
            interval: Duration::from_secs(15),
            text: String::new(),
        }
    }

    pub fn interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    pub fn text(mut self, text: impl Into<String>) -> Self {
        self.text = text.into();
        self
    }
}

/// Server-Sent Events HTTP response wrapping an async stream of [`Event`]s.
pub struct Sse<S> {
    stream: S,
    keep_alive: Option<KeepAlive>,
}

impl<S> Sse<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            keep_alive: None,
        }
    }

    pub fn keep_alive(mut self, keep_alive: KeepAlive) -> Self {
        self.keep_alive = Some(keep_alive);
        self
    }
}

struct SseStream<S> {
    stream: Pin<Box<S>>,
    keep_alive_bytes: Option<Bytes>,
    interval: Option<tokio::time::Interval>,
}

impl<S, E> Stream for SseStream<S>
where
    S: Stream<Item = Result<Event, E>>,
    E: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
{
    type Item = Result<Bytes, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.stream.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(event))) => {
                if let Some(interval) = &mut self.interval {
                    interval.reset();
                }
                return Poll::Ready(Some(Ok(event.encode())));
            }
            Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(Error::new(e)))),
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Pending => {}
        }
        if let Some(interval) = &mut self.interval
            && interval.poll_tick(cx).is_ready()
            && let Some(bytes) = &self.keep_alive_bytes
        {
            return Poll::Ready(Some(Ok(bytes.clone())));
        }
        Poll::Pending
    }
}

impl<S, E> Sse<S>
where
    S: Stream<Item = Result<Event, E>> + Send + 'static,
    E: Into<Box<dyn std::error::Error + Send + Sync + 'static>> + 'static,
{
    pub fn into_http_response(self) -> Response<Body> {
        let (keep_alive_bytes, interval) = match self.keep_alive {
            Some(ka) => {
                let mut text = String::from(":");
                if !ka.text.is_empty() {
                    text.push(' ');
                    push_sanitized_single_line(&mut text, &ka.text);
                }
                text.push_str("\n\n");
                let mut timer = tokio::time::interval(ka.interval.max(Duration::from_millis(1)));
                timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                // Reset so the first tick waits a full interval.
                timer.reset();
                (Some(Bytes::from(text)), Some(timer))
            }
            None => (None, None),
        };
        let body_stream = SseStream {
            stream: Box::pin(self.stream),
            keep_alive_bytes,
            interval,
        };
        let mut resp = Response::new(Body::from_stream(body_stream));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_strips_nul_and_cr_from_control_and_comment_fields() {
        let encoded = Event::default()
            .comment("hello\0world\r\nsecond\0line")
            .event("ev\0\r\ninjected")
            .id("id\0\r\ninjected")
            .data("a\r\nb\rc")
            .encode();
        let text = std::str::from_utf8(&encoded).unwrap();
        assert!(!text.contains('\r'));
        assert!(!text.contains('\0'));
        assert_eq!(
            text,
            ": helloworld\n: secondline\nevent: evinjected\nid: idinjected\ndata: a\ndata: b\ndata: c\n\n"
        );
    }
}
