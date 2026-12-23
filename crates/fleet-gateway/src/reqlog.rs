//! Structured per-request log. Records pass through a bounded channel to a
//! writer task; when the channel is full records are dropped and counted so
//! logging can never stall request handling.

use std::path::PathBuf;

use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

#[derive(Clone, Debug, Default, Serialize)]
pub struct RequestRecord {
    pub ts: f64,
    pub request_id: String,
    pub key_id: Option<String>,
    pub model: Option<String>,
    pub endpoint: String,
    pub node: Option<String>,
    pub region: Option<String>,
    pub stream: bool,
    pub status: u16,
    /// completed | client_disconnected | upstream_error | timeout | rejected:<reason>
    pub outcome: String,
    pub attempts: u32,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    pub ttfb_ms: Option<u64>,
    pub duration_ms: u64,
    pub client_ip: String,
    pub user_agent: Option<String>,
    /// WAF match: `<mode>:<rule ids>`.
    pub waf: Option<String>,
    /// JA4 TLS client fingerprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
    /// Security rule or ban that refused the request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security: Option<String>,
}

#[derive(Clone)]
pub struct RequestLog {
    tx: Option<mpsc::Sender<RequestRecord>>,
    dropped: prometheus::IntCounter,
}

impl RequestLog {
    pub fn disabled(dropped: prometheus::IntCounter) -> Self {
        Self { tx: None, dropped }
    }

    pub fn spawn(path: PathBuf, dropped: prometheus::IntCounter) -> anyhow::Result<Self> {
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
        })
    }

    pub fn record(&self, record: RequestRecord) {
        if let Some(tx) = &self.tx
            && tx.try_send(record).is_err()
        {
            self.dropped.inc();
        }
    }
}
