//! Incremental SSE processing for streamed completions: captures the usage
//! chunk the gateway asked for and hides it from clients that did not.

use bytes::{Bytes, BytesMut};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
}

impl Usage {
    pub fn from_value(v: &Value) -> Option<Self> {
        let usage = v.get("usage")?;
        if usage.is_null() {
            return None;
        }
        Some(Self {
            prompt_tokens: usage
                .get("prompt_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            completion_tokens: usage
                .get("completion_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        })
    }
}

pub struct SseProcessor {
    buffer: BytesMut,
    forward_usage_chunk: bool,
    pub usage: Option<Usage>,
    /// Output protection (redaction, blocking) applied to each chunk.
    pub filter: Option<crate::security::llm::StreamFilter>,
}

impl SseProcessor {
    pub fn new(forward_usage_chunk: bool) -> Self {
        Self {
            buffer: BytesMut::new(),
            forward_usage_chunk,
            usage: None,
            filter: None,
        }
    }

    /// Output protection ended the stream.
    pub fn stopped(&self) -> bool {
        self.filter.as_ref().is_some_and(|f| f.stopped)
    }

    /// Run one complete event through the output filter.
    fn filter_event(&mut self, event: &[u8], body_len: usize, out: &mut BytesMut) {
        let Some(filter) = self.filter.as_mut() else {
            out.extend_from_slice(event);
            return;
        };
        let body = &event[..body_len];
        let data = std::str::from_utf8(body)
            .ok()
            .filter(|b| !b.trim().contains('\n'))
            .and_then(|b| b.trim().strip_prefix("data:"))
            .map(str::trim);
        let Some(data) = data else {
            out.extend_from_slice(event);
            return;
        };
        if data == "[DONE]" {
            if let Some(chunk) = filter.flush() {
                out.extend_from_slice(format!("data: {chunk}\n\n").as_bytes());
            }
            out.extend_from_slice(event);
            return;
        }
        match serde_json::from_str::<Value>(data) {
            Ok(mut json) => {
                if filter.chunk(&mut json) {
                    out.extend_from_slice(format!("data: {json}\n\n").as_bytes());
                }
            }
            Err(_) => out.extend_from_slice(event),
        }
    }

    /// Feed upstream bytes; returns complete events to forward (may be empty).
    pub fn push(&mut self, chunk: &[u8]) -> Option<Bytes> {
        self.buffer.extend_from_slice(chunk);
        let mut out = BytesMut::new();
        while let Some(end) = find_event_end(&self.buffer) {
            let event = self.buffer.split_to(end.0 + end.1);
            if self.keep(&event[..end.0]) {
                self.filter_event(&event, end.0, &mut out);
            }
        }
        (!out.is_empty()).then(|| out.freeze())
    }

    /// Remaining bytes at end of stream (an unterminated final event).
    pub fn finish(&mut self) -> Option<Bytes> {
        let mut out = BytesMut::new();
        if !self.buffer.is_empty() {
            let rest = self.buffer.split().freeze();
            if self.keep(&rest) {
                let len = rest.len();
                self.filter_event(&rest, len, &mut out);
            }
        }
        // Held-back text of a stream that ended without [DONE].
        if let Some(chunk) = self.filter.as_mut().and_then(|f| f.flush()) {
            out.extend_from_slice(format!("data: {chunk}\n\n").as_bytes());
        }
        (!out.is_empty()).then(|| out.freeze())
    }

    /// Inspect one event; returns whether to forward it.
    fn keep(&mut self, event: &[u8]) -> bool {
        // Cheap pre-filter: only events mentioning usage need parsing.
        if memchr_contains(event, b"\"usage\"") {
            for line in event.split(|b| *b == b'\n') {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                let Some(data) = line.strip_prefix(b"data:") else {
                    continue;
                };
                let Ok(value) = serde_json::from_slice::<Value>(data.trim_ascii()) else {
                    continue;
                };
                if let Some(usage) = Usage::from_value(&value) {
                    self.usage = Some(usage);
                    let no_choices = value
                        .get("choices")
                        .and_then(Value::as_array)
                        .is_some_and(|c| c.is_empty());
                    if no_choices && !self.forward_usage_chunk {
                        return false;
                    }
                }
            }
        }
        true
    }
}

/// Position of the first event terminator: (index, terminator length).
fn find_event_end(buf: &[u8]) -> Option<(usize, usize)> {
    let lf = buf.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2));
    let crlf = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4));
    match (lf, crlf) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (a, b) => a.or(b),
    }
}

fn memchr_contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHUNK: &str = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}],\"usage\":null}\n\n";
    const USAGE: &str = "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":5,\"total_tokens\":8}}\n\n";
    const DONE: &str = "data: [DONE]\n\n";

    #[test]
    fn hides_injected_usage_chunk() {
        let mut p = SseProcessor::new(false);
        let all = format!("{CHUNK}{USAGE}{DONE}");
        let mut out = Vec::new();
        // Feed byte by byte to exercise event reassembly.
        for b in all.as_bytes() {
            if let Some(bytes) = p.push(std::slice::from_ref(b)) {
                out.extend_from_slice(&bytes);
            }
        }
        assert_eq!(String::from_utf8(out).unwrap(), format!("{CHUNK}{DONE}"));
        assert_eq!(
            p.usage,
            Some(Usage {
                prompt_tokens: 3,
                completion_tokens: 5
            })
        );
    }

    #[test]
    fn forwards_usage_when_client_asked() {
        let mut p = SseProcessor::new(true);
        let all = format!("{CHUNK}{USAGE}{DONE}");
        let out = p.push(all.as_bytes()).unwrap();
        assert_eq!(out, Bytes::from(all));
        assert!(p.usage.is_some());
    }

    #[test]
    fn flushes_unterminated_tail() {
        let mut p = SseProcessor::new(false);
        assert!(p.push(b"data: partial").is_none());
        assert_eq!(p.finish().unwrap(), Bytes::from_static(b"data: partial"));
    }
}
