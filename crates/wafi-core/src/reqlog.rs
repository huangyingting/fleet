//! Structured per-request log. Records pass through a bounded channel to a
//! writer task; when the channel is full records are dropped and counted so
//! logging can never stall request handling.

use std::path::PathBuf;
use std::sync::Arc;

use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

#[derive(Clone, Debug, Default, Serialize)]
pub struct RequestRecord {
    pub ts: f64,
    pub request_id: String,
    /// The authenticated caller (an API key's ID, `provider:subject`).
    pub key_id: Option<String>,
    pub endpoint: String,
    /// The upstream that served the request.
    pub node: Option<String>,
    pub status: u16,
    /// completed | client_disconnected | upstream_error | timeout | rejected:<reason>
    pub outcome: String,
    pub attempts: u32,
    pub ttfb_ms: Option<u64>,
    pub duration_ms: u64,
    pub client_ip: String,
    pub user_agent: Option<String>,
    /// WAF match: `<mode>:<rule ids>`.
    pub waf: Option<String>,
    /// JA4 TLS client fingerprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
    /// The trace it belongs to (tracing on).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    /// Security rule or ban that refused the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security: Option<String>,
    /// Fields of extensions (the LLM API's model and tokens, say).
    #[serde(flatten)]
    pub ext: serde_json::Map<String, serde_json::Value>,
}

#[derive(Clone)]
pub struct RequestLog {
    tx: Option<mpsc::Sender<RequestRecord>>,
    dropped: wafi_common::metrics::IntCounter,
    /// Extension fields every record carries (null when not set), so the
    /// log has one shape.
    defaults: Arc<std::sync::RwLock<serde_json::Map<String, serde_json::Value>>>,
}

impl RequestLog {
    pub fn disabled(dropped: wafi_common::metrics::IntCounter) -> Self {
        Self {
            tx: None,
            dropped,
            defaults: Default::default(),
        }
    }

    pub fn spawn(path: PathBuf, dropped: wafi_common::metrics::IntCounter) -> anyhow::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let (tx, mut rx) = mpsc::channel::<RequestRecord>(65_536);
        tokio::spawn(async move {
            let mut file = None;
            let mut buf = Vec::with_capacity(64 * 1024);
            while let Some(first) = rx.recv().await {
                buf.clear();
                for record in std::iter::once(first)
                    .chain(std::iter::from_fn(|| rx.try_recv().ok()).take(1023))
                {
                    write_record_json(&mut buf, &record);
                    buf.push(b'\n');
                }
                // Reopen when needed so external rotation (rename) works.
                if file.is_none() || !path.exists() {
                    file = tokio::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&path)
                        .await
                        .ok();
                }
                if let Some(f) = file.as_mut()
                    && let Err(e) = f.write_all(&buf).await
                {
                    tracing::warn!(error = %e, "request log write failed");
                    file = None;
                }
            }
        });
        Ok(Self {
            tx: Some(tx),
            dropped,
            defaults: Default::default(),
        })
    }

    /// Fields every record gets unless set (an extension's, null or false).
    pub fn set_defaults(&self, fields: serde_json::Map<String, serde_json::Value>) {
        self.defaults.write().unwrap().extend(fields);
    }

    /// Whether records are written (callers may skip building them).
    pub fn enabled(&self) -> bool {
        self.tx.is_some()
    }

    pub fn record(&self, mut record: RequestRecord) {
        if self.tx.is_none() {
            return;
        }
        for (key, value) in self.defaults.read().unwrap().iter() {
            record
                .ext
                .entry(key.clone())
                .or_insert_with(|| value.clone());
        }
        if let Some(tx) = &self.tx
            && tx.try_send(record).is_err()
        {
            self.dropped.inc();
        }
    }
}

/// Write a `RequestRecord` as compact JSON directly into `buf`, bypassing
/// `serde`'s `FlatMapSerializer` (required by `#[serde(flatten)]`) and using
/// `wafi_http::simd::find_json_escape` for bulk string escaping.
fn write_record_json(buf: &mut Vec<u8>, r: &RequestRecord) {
    buf.extend_from_slice(br#"{"ts":"#);
    if r.ts.is_finite() {
        let _ = serde_json::to_writer(&mut *buf, &r.ts);
    } else {
        buf.extend_from_slice(b"null");
    }
    buf.extend_from_slice(br#","request_id":"#);
    write_json_str(buf, &r.request_id);
    buf.extend_from_slice(br#","key_id":"#);
    write_json_opt_str(buf, r.key_id.as_deref());
    buf.extend_from_slice(br#","endpoint":"#);
    write_json_str(buf, &r.endpoint);
    buf.extend_from_slice(br#","node":"#);
    write_json_opt_str(buf, r.node.as_deref());
    buf.extend_from_slice(br#","status":"#);
    write_u64(buf, r.status as u64);
    buf.extend_from_slice(br#","outcome":"#);
    write_json_str(buf, &r.outcome);
    buf.extend_from_slice(br#","attempts":"#);
    write_u64(buf, r.attempts as u64);
    buf.extend_from_slice(br#","ttfb_ms":"#);
    match r.ttfb_ms {
        Some(ms) => write_u64(buf, ms),
        None => buf.extend_from_slice(b"null"),
    }
    buf.extend_from_slice(br#","duration_ms":"#);
    write_u64(buf, r.duration_ms);
    buf.extend_from_slice(br#","client_ip":"#);
    write_json_str(buf, &r.client_ip);
    buf.extend_from_slice(br#","user_agent":"#);
    write_json_opt_str(buf, r.user_agent.as_deref());
    buf.extend_from_slice(br#","waf":"#);
    write_json_opt_str(buf, r.waf.as_deref());
    if let Some(ja4) = r.ja4.as_deref() {
        buf.extend_from_slice(br#","ja4":"#);
        write_json_str(buf, ja4);
    }
    if let Some(trace_id) = r.trace_id.as_deref() {
        buf.extend_from_slice(br#","trace_id":"#);
        write_json_str(buf, trace_id);
    }
    if let Some(security) = r.security.as_deref() {
        buf.extend_from_slice(br#","security":"#);
        write_json_str(buf, security);
    }
    for (k, v) in &r.ext {
        buf.push(b',');
        write_json_str(buf, k);
        buf.push(b':');
        let _ = serde_json::to_writer(&mut *buf, v);
    }
    buf.push(b'}');
}

#[inline]
fn write_json_opt_str(buf: &mut Vec<u8>, s: Option<&str>) {
    match s {
        Some(v) => write_json_str(buf, v),
        None => buf.extend_from_slice(b"null"),
    }
}

#[inline]
fn write_json_str(buf: &mut Vec<u8>, s: &str) {
    buf.push(b'"');
    let mut rest = s.as_bytes();
    while !rest.is_empty() {
        let Some(safe) = wafi_http::simd::find_json_escape(rest) else {
            buf.extend_from_slice(rest);
            break;
        };
        if safe > 0 {
            buf.extend_from_slice(&rest[..safe]);
        }
        let b = rest[safe];
        match b {
            b'"' => buf.extend_from_slice(br#"\""#),
            b'\\' => buf.extend_from_slice(br#"\\"#),
            0x08 => buf.extend_from_slice(br#"\b"#),
            0x0C => buf.extend_from_slice(br#"\f"#),
            b'\n' => buf.extend_from_slice(br#"\n"#),
            b'\r' => buf.extend_from_slice(br#"\r"#),
            b'\t' => buf.extend_from_slice(br#"\t"#),
            c => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                buf.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(c >> 4) as usize],
                    HEX[(c & 0x0f) as usize],
                ]);
            }
        }
        rest = &rest[safe + 1..];
    }
    buf.push(b'"');
}

#[inline]
fn write_u64(buf: &mut Vec<u8>, mut n: u64) {
    if n == 0 {
        buf.push(b'0');
        return;
    }
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    while n > 0 {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    buf.extend_from_slice(&tmp[i..]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_json_writer_matches_serde_json_output() {
        let mut ext = serde_json::Map::new();
        ext.insert("model".into(), serde_json::json!("gpt-5"));
        ext.insert("tokens".into(), serde_json::json!(42));
        ext.insert("flag".into(), serde_json::Value::Null);

        let record = RequestRecord {
            ts: 1_713_500_000.125,
            request_id: "req-\"quote\"\\slash\n\t\x01".into(),
            key_id: Some("k1".into()),
            endpoint: "example.com/api?a=1&b=你好".into(),
            node: Some("http://127.0.0.1:8080".into()),
            status: 200,
            outcome: "completed".into(),
            attempts: 1,
            ttfb_ms: Some(12),
            duration_ms: 34,
            client_ip: "127.0.0.1".into(),
            user_agent: Some("curl/8.0\r\n\x08\x0c".into()),
            waf: None,
            ja4: Some("t13d1516h2_8daaf6152771_e5627efa2ab1".into()),
            trace_id: None,
            security: Some("allow".into()),
            ext,
        };

        let mut buf = Vec::new();
        write_record_json(&mut buf, &record);
        let parsed: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        let expected: serde_json::Value = serde_json::to_value(&record).unwrap();
        assert_eq!(parsed, expected);

        let empty = RequestRecord::default();
        buf.clear();
        write_record_json(&mut buf, &empty);
        let parsed_empty: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        let expected_empty: serde_json::Value = serde_json::to_value(&empty).unwrap();
        assert_eq!(parsed_empty, expected_empty);
    }
}
