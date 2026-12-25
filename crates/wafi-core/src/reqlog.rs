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
                    if serde_json::to_writer(&mut buf, &record).is_ok() {
                        buf.push(b'\n');
                    }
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
