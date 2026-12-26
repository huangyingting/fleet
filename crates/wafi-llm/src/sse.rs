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
    /// Whether the single optional leading UTF-8 BOM (WHATWG EventSource) has
    /// been checked/stripped at the start of the stream.
    bom_checked: bool,
    forward_usage_chunk: bool,
    pub usage: Option<Usage>,
    /// Conservative fallback completion-token estimate accumulated as chunks
    /// arrive, used when a stream terminates without a final `usage` chunk
    /// (client disconnect, guardrail halt, timeout, or upstream omitting usage).
    estimated_completion_tokens: u64,
    /// Output protection (redaction, blocking) applied to each chunk.
    pub filter: Option<crate::guard::StreamFilter>,
    /// Whether an SSE `data: [DONE]` terminator has already been observed;
    /// any non-empty event arriving after `[DONE]` fails closed when output
    /// filtering is active so an upstream cannot flush-and-resume split secrets.
    done_seen: bool,
}

impl SseProcessor {
    pub fn new(forward_usage_chunk: bool) -> Self {
        Self {
            buffer: BytesMut::new(),
            bom_checked: false,
            forward_usage_chunk,
            usage: None,
            estimated_completion_tokens: 0,
            filter: None,
            done_seen: false,
        }
    }

    /// Strip a single leading UTF-8 BOM (`EF BB BF`) per WHATWG EventSource.
    /// Returns `false` if we have 1-2 bytes that might still complete a BOM
    /// and EOF has not been reached yet.
    fn strip_leading_bom(&mut self, eof: bool) -> bool {
        if self.bom_checked {
            return true;
        }
        const BOM: &[u8; 3] = b"\xEF\xBB\xBF";
        if self.buffer.len() >= 3 {
            if self.buffer.starts_with(BOM) {
                let _ = self.buffer.split_to(3);
            }
            self.bom_checked = true;
            return true;
        }
        if eof {
            self.bom_checked = true;
            return true;
        }
        if !self.buffer.is_empty() && !BOM.starts_with(&self.buffer) {
            self.bom_checked = true;
            return true;
        }
        false
    }

    pub fn estimated_completion_tokens(&self) -> u64 {
        self.estimated_completion_tokens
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
        if filter.stopped {
            return;
        }
        let parsed = parse_sse_event(&event[..body_len]);
        if self.done_seen {
            if !parsed.data_lines.is_empty()
                || !parsed.other_lines.is_empty()
                || !parsed.comment_lines.is_empty()
                || !parsed.unknown_lines.is_empty()
            {
                filter.fail_closed("post_done_stream_chunk");
            }
            return;
        }
        // Fail closed on unrecognized non-SSE lines (e.g. raw JSON returned
        // without `data:` framing) or non-UTF-8/sensitive metadata lines when
        // output filtering is active.
        if !parsed.unknown_lines.is_empty() {
            filter.fail_closed("uninspectable_sse_event");
            return;
        }
        // Validate every non-data SSE control line (`event:`, `id:`, `retry:`)
        // and comment line (`: ...`) for UTF-8, strict syntax/bounds, and
        // output guardrails (including cross-event split-secret detection).
        // When output filtering is active:
        // - `event:` must be a standard LLM SSE event name (fail closed otherwise)
        // - `id:` and `retry:` are scanned for secrets/PII (including cross-event
        //   splits) and stripped from forwarded output so unheld control lines
        //   cannot leak `(N-1)+1` bytes before detection
        // - comment payloads (`: ...`) are scanned and stripped to bare `:\n\n`.
        let mut forward_control_lines: Vec<&[u8]> = Vec::new();
        for &line in &parsed.other_lines {
            let Ok(text) = std::str::from_utf8(line) else {
                filter.fail_closed("uninspectable_sse_event");
                return;
            };
            let (field, raw_val) = match text.split_once(':') {
                Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
                None => (text, ""),
            };
            match field {
                "retry" => {
                    if !is_valid_guarded_retry(raw_val) {
                        filter.fail_closed("uninspectable_sse_event");
                        return;
                    }
                    if !filter.inspect_sse_control_line("retry", raw_val) {
                        return;
                    }
                }
                "event" => {
                    if !filter.inspect_sse_control_line("event", raw_val) {
                        return;
                    }
                    if !is_standard_sse_event_name(raw_val) {
                        filter.fail_closed("uninspectable_sse_event");
                        return;
                    }
                    forward_control_lines.push(line);
                }
                "id" => {
                    if !filter.inspect_sse_control_line("id", raw_val) {
                        return;
                    }
                }
                _ => {
                    filter.fail_closed("uninspectable_sse_event");
                    return;
                }
            }
        }
        for line in &parsed.comment_lines {
            let Ok(text) = std::str::from_utf8(line) else {
                filter.fail_closed("uninspectable_sse_event");
                return;
            };
            let raw_val = text.strip_prefix(':').unwrap_or(text);
            let raw_val = raw_val.strip_prefix(' ').unwrap_or(raw_val);
            if !filter.inspect_sse_control_line("comment", raw_val) {
                return;
            }
        }
        if parsed.data_lines.is_empty() {
            if forward_control_lines.is_empty() {
                if !parsed.comment_lines.is_empty() {
                    // Preserve keepalive liveness without forwarding untrusted
                    // comment text.
                    out.extend_from_slice(b":\n\n");
                }
            } else {
                for line in &forward_control_lines {
                    out.extend_from_slice(line);
                    out.extend_from_slice(b"\n");
                }
                out.extend_from_slice(b"\n");
            }
            return;
        }
        let data_bytes = parsed.join_data();
        // Fail closed on invalid UTF-8 or non-JSON data payloads when output
        // filtering is active so unfiltered text cannot bypass the filter.
        let Ok(data) = std::str::from_utf8(&data_bytes) else {
            return;
        };
        let trimmed = data.trim();
        if trimmed == "[DONE]" {
            self.done_seen = true;
            if let Some(chunk) = filter.flush() {
                out.extend_from_slice(format!("data: {chunk}\n\n").as_bytes());
            }
            write_sse_event(&forward_control_lines, b"[DONE]", out);
            return;
        }
        if let Ok(mut json) = serde_json::from_str::<Value>(trimmed)
            && filter.chunk(&mut json)
        {
            write_sse_event(&forward_control_lines, json.to_string().as_bytes(), out);
        }
    }

    /// Feed upstream bytes; returns complete events to forward (may be empty).
    pub fn push(&mut self, chunk: &[u8]) -> Option<Bytes> {
        self.buffer.extend_from_slice(chunk);
        if !self.strip_leading_bom(false) {
            return None;
        }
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
        self.strip_leading_bom(true);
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
        if self.done_seen && self.filter.is_some() {
            // Route post-[DONE] events into `filter_event` so the guard fails
            // closed even if the trailing event is a hidden `usage` chunk.
            return true;
        }
        // Cheap pre-filter: only events mentioning usage need parsing.
        if memchr_contains(event, b"\"usage\"") {
            let parsed = parse_sse_event(event);
            if !parsed.data_lines.is_empty() {
                let data = parsed.join_data();
                if let Ok(value) = serde_json::from_slice::<Value>(data.trim_ascii())
                    && let Some(usage) = Usage::from_value(&value)
                {
                    self.usage = Some(usage);
                    let no_choices = value
                        .get("choices")
                        .and_then(Value::as_array)
                        .is_some_and(|c| c.is_empty());
                    if no_choices && !self.forward_usage_chunk {
                        return false;
                    }
                    if no_choices {
                        return true;
                    }
                }
            }
        }
        // Account approximate output tokens for every non-[DONE] content chunk
        // so streams aborted before the final usage chunk still charge TPM.
        if memchr_contains(event, b"data:")
            && !memchr_contains(event, b"[DONE]")
            && (memchr_contains(event, b"\"delta\"") || memchr_contains(event, b"\"text\""))
        {
            let est = ((event.len().saturating_sub(180)) as u64 / 4).max(1);
            self.estimated_completion_tokens = self.estimated_completion_tokens.saturating_add(est);
        }
        true
    }
}

struct ParsedSseEvent<'a> {
    data_lines: Vec<&'a [u8]>,
    other_lines: Vec<&'a [u8]>,
    comment_lines: Vec<&'a [u8]>,
    unknown_lines: Vec<&'a [u8]>,
}

impl ParsedSseEvent<'_> {
    fn join_data(&self) -> Vec<u8> {
        let total = self.data_lines.iter().map(|l| l.len()).sum::<usize>()
            + self.data_lines.len().saturating_sub(1);
        let mut out = Vec::with_capacity(total);
        for (i, line) in self.data_lines.iter().enumerate() {
            if i > 0 {
                out.push(b'\n');
            }
            out.extend_from_slice(line);
        }
        out
    }
}

/// Parse SSE lines per WHATWG EventSource: `\r\n`, `\n`, and `\r` terminate
/// lines; multiple `data:` fields concatenate with `\n` after stripping at most
/// one leading space after `:`.
fn parse_sse_event(body: &[u8]) -> ParsedSseEvent<'_> {
    let mut data_lines = Vec::new();
    let mut other_lines = Vec::new();
    let mut comment_lines = Vec::new();
    let mut unknown_lines = Vec::new();
    let mut i = 0;
    while i < body.len() {
        let start = i;
        while i < body.len() && body[i] != b'\n' && body[i] != b'\r' {
            i += 1;
        }
        let line = &body[start..i];
        if i < body.len() {
            if body[i] == b'\r' && i + 1 < body.len() && body[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
        }
        if line.is_empty() {
            continue;
        }
        if line.starts_with(b":") {
            comment_lines.push(line);
            continue;
        }
        let (field, value) = match line.iter().position(|&b| b == b':') {
            Some(colon) => {
                let mut val = &line[colon + 1..];
                if let Some(rest) = val.strip_prefix(b" ") {
                    val = rest;
                }
                (&line[..colon], val)
            }
            None => (line, &b""[..]),
        };
        if field == b"data" {
            data_lines.push(value);
        } else if matches!(field, b"event" | b"id" | b"retry") {
            other_lines.push(line);
        } else {
            unknown_lines.push(line);
        }
    }
    ParsedSseEvent {
        data_lines,
        other_lines,
        comment_lines,
        unknown_lines,
    }
}

/// Standard SSE `event:` names emitted by OpenAI (Chat Completions,
/// Responses, Assistants) and Anthropic Messages API streams. When output
/// guardrails are active, only these known protocol event names are forwarded
/// so `event:` cannot be used as an unheld covert exfiltration channel.
fn is_standard_sse_event_name(name: &str) -> bool {
    matches!(
        name,
        "message"
            | "delta"
            | "done"
            | "ping"
            | "error"
            | "message_start"
            | "message_delta"
            | "message_stop"
            | "content_block_start"
            | "content_block_delta"
            | "content_block_stop"
            | "response.created"
            | "response.in_progress"
            | "response.completed"
            | "response.failed"
            | "response.incomplete"
            | "response.queued"
            | "response.output_item.added"
            | "response.output_item.done"
            | "response.content_part.added"
            | "response.content_part.done"
            | "response.output_text.delta"
            | "response.output_text.done"
            | "response.refusal.delta"
            | "response.refusal.done"
            | "response.function_call_arguments.delta"
            | "response.function_call_arguments.done"
            | "response.reasoning_summary_part.added"
            | "response.reasoning_summary_part.done"
            | "response.reasoning_summary_text.delta"
            | "response.reasoning_summary_text.done"
            | "response.reasoning_text.delta"
            | "response.reasoning_text.done"
            | "thread.created"
            | "thread.run.created"
            | "thread.run.queued"
            | "thread.run.in_progress"
            | "thread.run.requires_action"
            | "thread.run.completed"
            | "thread.run.incomplete"
            | "thread.run.failed"
            | "thread.run.cancelling"
            | "thread.run.cancelled"
            | "thread.run.expired"
            | "thread.run.step.created"
            | "thread.run.step.in_progress"
            | "thread.run.step.delta"
            | "thread.run.step.completed"
            | "thread.run.step.failed"
            | "thread.run.step.cancelled"
            | "thread.run.step.expired"
            | "thread.message.created"
            | "thread.message.in_progress"
            | "thread.message.delta"
            | "thread.message.completed"
            | "thread.message.incomplete"
    )
}

/// Maximum `retry:` delay (1 hour = 3,600,000 ms, <= 7 ASCII digits) accepted
/// when output guardrails are active — strictly shorter than numeric PII
/// formats (phone >= 10, Aadhaar/MyNumber 12, credit card 13–19, ID 16–18).
const MAX_GUARDED_SSE_RETRY_MS: u32 = 3_600_000;

fn is_valid_guarded_retry(raw_val: &str) -> bool {
    !raw_val.is_empty()
        && raw_val.len() <= 7
        && raw_val.bytes().all(|b| b.is_ascii_digit())
        && raw_val
            .parse::<u32>()
            .is_ok_and(|ms| ms <= MAX_GUARDED_SSE_RETRY_MS)
}

fn write_sse_event(other_lines: &[&[u8]], data: &[u8], out: &mut BytesMut) {
    for line in other_lines {
        out.extend_from_slice(line);
        out.extend_from_slice(b"\n");
    }
    out.extend_from_slice(b"data: ");
    out.extend_from_slice(data);
    out.extend_from_slice(b"\n\n");
}

/// Position of the first event terminator: (index, terminator length).
/// Recognizes any pair of WHATWG SSE line endings (`\r\n`, `\n`, `\r`), waiting
/// if a trailing `\r` might be the first half of `\r\n`.
fn find_event_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < buf.len() {
        let first_len = match buf[i] {
            b'\n' => 1,
            b'\r' => {
                if i + 1 >= buf.len() {
                    return None;
                }
                if buf[i + 1] == b'\n' { 2 } else { 1 }
            }
            _ => {
                i += 1;
                continue;
            }
        };
        let next = i + first_len;
        if next >= buf.len() {
            return None;
        }
        let second_len = match buf[next] {
            b'\n' => 1,
            b'\r' => {
                if next + 1 >= buf.len() {
                    return None;
                }
                if buf[next + 1] == b'\n' { 2 } else { 1 }
            }
            _ => {
                i = next;
                continue;
            }
        };
        return Some((i, first_len + second_len));
    }
    None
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

    #[test]
    fn pass6_alert17_multiline_sse_data_and_non_json_filtered_fail_closed() {
        let cfg: crate::guard::LlmConfig = toml::from_str(
            r#"
            [output]
            pii = "redact"
            secrets = "block"
            "#,
        )
        .unwrap();
        let guard = std::sync::Arc::new(crate::guard::LlmGuard::compile(&cfg).unwrap());

        let mut p = SseProcessor::new(false);
        p.filter = guard.stream_filter(true);

        // 1. Multi-line SSE data with event metadata is reassembled and PII-redacted.
        let multiline = concat!(
            "event: message\r\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":\r\n",
            "data: {\"content\":\"email alice@example.com now\"},\"finish_reason\":\"stop\"}]}\r\n\r\n"
        );
        let out = p.push(multiline.as_bytes()).unwrap();
        let text = String::from_utf8(out.to_vec()).unwrap();
        assert!(
            text.contains("event: message\n"),
            "metadata preserved: {text}"
        );
        assert!(
            !text.contains("alice@example.com"),
            "PII must be redacted: {text}"
        );
        assert!(
            text.contains("[REDACTED:email]"),
            "expected redaction placeholder: {text}"
        );

        // 2. Non-JSON data payload fails closed when output filter is active.
        assert!(
            p.push(b"data: raw secret alice@example.com\n\n").is_none(),
            "non-JSON SSE data must not bypass output filter"
        );

        // 3. Multi-line usage chunk is still captured and hidden.
        let usage = concat!(
            "data: {\"choices\":[],\"usage\":\n",
            "data: {\"prompt_tokens\":4,\"completion_tokens\":7}}\n\n"
        );
        assert!(p.push(usage.as_bytes()).is_none());
        assert_eq!(
            p.usage,
            Some(Usage {
                prompt_tokens: 4,
                completion_tokens: 7
            })
        );

        // 4. Once output protection stops the stream, subsequent events in the
        //    same chunk must be dropped rather than leaked.
        let secret_and_trailing = concat!(
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\\n-----END PRIVATE KEY-----\"},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"trailing leaked text\"},\"finish_reason\":\"stop\"}]}\n\n"
        );
        let out = p.push(secret_and_trailing.as_bytes()).unwrap();
        let text = String::from_utf8(out.to_vec()).unwrap();
        assert!(p.stopped());
        assert!(
            !text.contains("PRIVATE KEY"),
            "secret must not leak: {text}"
        );
        assert!(
            !text.contains("trailing leaked text"),
            "events buffered after stop must be dropped: {text}"
        );
        assert!(
            p.estimated_completion_tokens() > 0,
            "streamed bytes must produce non-zero fallback completion token estimate"
        );
    }
}
