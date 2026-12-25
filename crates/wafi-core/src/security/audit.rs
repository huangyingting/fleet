//! Security audit log: one JSON line per security decision (block, rate
//! limit, ban, challenge, WAF detection, logged rule match). Records pass
//! through a bounded channel; when it is full they are dropped and counted,
//! so auditing never slows requests down.

use std::collections::BTreeMap;
use std::path::PathBuf;

use axum::http::{HeaderMap, Uri};
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use super::RequestContext;

/// Header values never written to the audit log.
const REDACTED: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "api-key",
    "x-api-key",
    "cookie",
    "set-cookie",
    "x-functions-key",
    "ocp-apim-subscription-key",
];
const MAX_VALUE: usize = 512;
const MAX_HEADERS: usize = 64;

#[derive(Clone, Debug, Default, Serialize)]
pub struct SecurityEvent {
    pub ts: f64,
    pub request_id: String,
    /// block | rate_limit | ban | challenge | detect | log | dry_run | allow
    pub action: String,
    /// rule | waf | ban | auto_ban | origin | ip_rate | admin | ...
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub waf_rules: Vec<String>,
    pub status: u16,
    pub client_ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    pub host: String,
    pub method: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
    /// The client's HTTP/2 fingerprint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2: Option<String>,
    /// Who made an admin change (`name (id)`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

fn clip(s: &str) -> String {
    let mut end = s.len().min(MAX_VALUE);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

impl SecurityEvent {
    pub fn new(
        ctx: &RequestContext,
        method: &str,
        uri: &Uri,
        headers: &HeaderMap,
        action: &str,
        source: &str,
        status: u16,
    ) -> Self {
        let mut redacted = BTreeMap::new();
        for (name, value) in headers.iter().take(MAX_HEADERS) {
            let n = name.as_str();
            let v = if REDACTED.contains(&n) {
                "[redacted]".to_string()
            } else {
                clip(&String::from_utf8_lossy(value.as_bytes()))
            };
            redacted
                .entry(n.to_string())
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&v);
                })
                .or_insert(v);
        }
        Self {
            ts: wafi_common::util::unix_now(),
            request_id: ctx.request_id.clone(),
            action: action.into(),
            source: source.into(),
            status,
            client_ip: ctx.ip.to_string(),
            country: ctx.geo.country.clone(),
            asn: ctx.geo.asn,
            site: ctx.site.clone(),
            host: ctx.host.clone(),
            method: method.into(),
            path: clip(uri.path()),
            query: uri.query().map(clip),
            user_agent: headers
                .get(axum::http::header::USER_AGENT)
                .map(|v| clip(&String::from_utf8_lossy(v.as_bytes()))),
            headers: redacted,
            ja4: ctx.ja4.as_deref().map(str::to_string),
            h2: ctx.h2.as_deref().map(str::to_string),
            ..Default::default()
        }
    }

    pub fn rule(mut self, rule: impl Into<String>) -> Self {
        self.rule = Some(rule.into());
        self
    }

    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

#[derive(Clone)]
pub struct AuditLog {
    tx: Option<mpsc::Sender<SecurityEvent>>,
    dropped: wafi_common::metrics::IntCounter,
    /// The latest events, for the console (with or without a log file).
    recent: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<SecurityEvent>>>,
}

/// Events kept in memory for the console.
const RECENT: usize = 1000;

impl AuditLog {
    pub fn disabled(dropped: wafi_common::metrics::IntCounter) -> Self {
        Self {
            tx: None,
            dropped,
            recent: Default::default(),
        }
    }

    /// The latest events, newest first, that `keep` keeps.
    pub fn recent(
        &self,
        limit: usize,
        keep: impl Fn(&SecurityEvent) -> bool,
    ) -> Vec<SecurityEvent> {
        self.recent
            .lock()
            .unwrap()
            .iter()
            .rev()
            .filter(|e| keep(e))
            .take(limit)
            .cloned()
            .collect()
    }

    /// Write events to `path` (JSON lines) and/or hand them to exporters.
    pub fn spawn(
        path: Option<PathBuf>,
        exporters: super::export::Exporters,
        dropped: wafi_common::metrics::IntCounter,
    ) -> anyhow::Result<Self> {
        if path.is_none() && exporters.is_empty() {
            return Ok(Self::disabled(dropped));
        }
        if let Some(dir) = path.as_ref().and_then(|p| p.parent()) {
            std::fs::create_dir_all(dir)?;
        }
        let (tx, mut rx) = mpsc::channel::<SecurityEvent>(16_384);
        tokio::spawn(async move {
            let mut file = None;
            let mut buf = Vec::with_capacity(64 * 1024);
            while let Some(first) = rx.recv().await {
                buf.clear();
                for event in std::iter::once(first)
                    .chain(std::iter::from_fn(|| rx.try_recv().ok()).take(511))
                {
                    let event = std::sync::Arc::new(event);
                    exporters.send(&event);
                    if path.is_some() && serde_json::to_writer(&mut buf, event.as_ref()).is_ok() {
                        buf.push(b'\n');
                    }
                }
                let Some(path) = &path else { continue };
                // Reopen when needed so external rotation (rename) works.
                if file.is_none() || !path.exists() {
                    file = tokio::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                        .await
                        .ok();
                }
                if let Some(f) = file.as_mut()
                    && let Err(e) = f.write_all(&buf).await
                {
                    tracing::warn!(error = %e, "security audit log write failed");
                    file = None;
                }
            }
        });
        Ok(Self {
            tx: Some(tx),
            dropped,
            recent: Default::default(),
        })
    }

    pub fn record(&self, event: SecurityEvent) {
        {
            let mut recent = self.recent.lock().unwrap();
            if recent.len() == RECENT {
                recent.pop_front();
            }
            recent.push_back(event.clone());
        }
        if let Some(tx) = &self.tx
            && tx.try_send(event).is_err()
        {
            self.dropped.inc();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_credentials_and_clips_values() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer secret".parse().unwrap());
        headers.insert("api-key", "secret".parse().unwrap());
        headers.insert("cookie", "session=secret".parse().unwrap());
        headers.insert(
            "x-long",
            axum::http::HeaderValue::from_bytes("é".repeat(400).as_bytes()).unwrap(),
        );
        headers.append("x-multi", "a".parse().unwrap());
        headers.append("x-multi", "b".parse().unwrap());
        let ctx = RequestContext {
            request_id: "req_1".into(),
            ip: "203.0.113.1".parse().unwrap(),
            ..Default::default()
        };
        let uri: Uri = "/login?user=x".parse().unwrap();
        let event = SecurityEvent::new(&ctx, "POST", &uri, &headers, "block", "rule", 403);
        let json = serde_json::to_string(&event).unwrap();
        assert!(!json.contains("secret"), "{json}");
        assert_eq!(event.headers["authorization"], "[redacted]");
        assert_eq!(event.headers["x-multi"], "a, b");
        assert!(event.headers["x-long"].len() <= MAX_VALUE);
        assert_eq!(event.query.as_deref(), Some("user=x"));
    }
}
