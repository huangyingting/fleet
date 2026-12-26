//! Delivery of security audit events to SIEMs: Azure Monitor (Logs
//! Ingestion API, so Microsoft Sentinel can use them), Splunk HTTP Event
//! Collector, or any HTTP endpoint taking JSON. Events are batched (500 or
//! every 5 seconds), compressed, retried; when a destination stays down,
//! events are dropped and counted rather than slowing requests.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::audit::SecurityEvent;

const BATCH: usize = 500;
const FLUSH: Duration = Duration::from_secs(5);
/// Logs Ingestion accepts 1 MB per call; leave room.
const MAX_BODY: usize = 900 * 1024;
const QUEUE: usize = 20_000;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
pub enum ExporterConfig {
    /// Azure Monitor Logs Ingestion API with the VM's managed identity
    /// (needs Monitoring Metrics Publisher on the data collection rule).
    AzureMonitor {
        name: Option<String>,
        /// Data collection endpoint or the DCR's logs ingestion endpoint.
        endpoint: String,
        dcr_immutable_id: String,
        /// e.g. Custom-WaFiSecurity_CL
        stream: String,
        /// User-assigned identity (client ID).
        client_id: Option<String>,
        /// Only these actions (block, rate_limit, ban, ...); all by default.
        actions: Option<Vec<String>>,
        /// Longest wait before a partial batch is sent (default 5).
        flush_secs: Option<u64>,
    },
    Http {
        name: Option<String>,
        url: String,
        #[serde(default)]
        format: HttpFormat,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        /// Sent as `Authorization: Bearer` (Splunk: `Splunk <token>`).
        token_file: Option<PathBuf>,
        #[serde(default = "yes")]
        gzip: bool,
        actions: Option<Vec<String>>,
        flush_secs: Option<u64>,
    },
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HttpFormat {
    /// A JSON array of events.
    #[default]
    JsonArray,
    /// One JSON event per line.
    Ndjson,
    /// Splunk HTTP Event Collector (`/services/collector/event`).
    SplunkHec,
}

fn yes() -> bool {
    true
}

impl ExporterConfig {
    pub fn name(&self) -> String {
        match self {
            ExporterConfig::AzureMonitor { name, .. } => {
                name.clone().unwrap_or_else(|| "azure_monitor".into())
            }
            ExporterConfig::Http { name, format, .. } => {
                name.clone().unwrap_or_else(|| match format {
                    HttpFormat::SplunkHec => "splunk".into(),
                    _ => "http".into(),
                })
            }
        }
    }

    fn actions(&self) -> Option<&Vec<String>> {
        match self {
            ExporterConfig::AzureMonitor { actions, .. } | ExporterConfig::Http { actions, .. } => {
                actions.as_ref()
            }
        }
    }

    fn flush_interval(&self) -> Duration {
        match self {
            ExporterConfig::AzureMonitor { flush_secs, .. }
            | ExporterConfig::Http { flush_secs, .. } => {
                flush_secs.map_or(FLUSH, |s| Duration::from_secs(s.max(1)))
            }
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        match self {
            ExporterConfig::AzureMonitor {
                endpoint,
                dcr_immutable_id,
                stream,
                ..
            } => {
                validate_exporter_url(endpoint, "exporter endpoint")?;
                anyhow::ensure!(
                    dcr_immutable_id.starts_with("dcr-")
                        && dcr_immutable_id.len() > 4
                        && dcr_immutable_id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
                    "dcr_immutable_id must look like dcr-<id> using only [A-Za-z0-9._-]"
                );
                anyhow::ensure!(
                    (stream.starts_with("Custom-") || stream.starts_with("Microsoft-"))
                        && stream
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
                    "stream must look like Custom-<Table>_CL using only [A-Za-z0-9._-]"
                );
            }
            ExporterConfig::Http {
                url, token_file, ..
            } => {
                validate_exporter_url(url, "exporter url")?;
                if let Some(file) = token_file {
                    wafi_common::util::read_secret(file)?;
                }
            }
        }
        Ok(())
    }
}

fn validate_exporter_url(raw: &str, label: &str) -> anyhow::Result<()> {
    let parsed =
        wafi_http::url::Url::parse(raw).map_err(|e| anyhow::anyhow!("{label} is invalid: {e}"))?;
    anyhow::ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "{label} must not contain userinfo"
    );
    anyhow::ensure!(parsed.port() != Some(0), "{label} has invalid port 0");
    let is_loopback = match parsed.host() {
        wafi_http::url::Host::Domain(d) => {
            anyhow::ensure!(
                !crate::is_forbidden_metadata_host(d),
                "{label} cannot target metadata host {d}"
            );
            d == "localhost"
        }
        wafi_http::url::Host::Ipv4(v4) => {
            anyhow::ensure!(
                !crate::is_forbidden_backend_ip(std::net::IpAddr::V4(*v4)),
                "{label} cannot target forbidden IP {v4}"
            );
            v4.is_loopback()
        }
        wafi_http::url::Host::Ipv6(v6) => {
            anyhow::ensure!(
                !crate::is_forbidden_backend_ip(std::net::IpAddr::V6(*v6)),
                "{label} cannot target forbidden IP {v6}"
            );
            v6.is_loopback()
        }
    };
    anyhow::ensure!(
        parsed.scheme() == "https" || (parsed.scheme() == "http" && is_loopback),
        "{label} must use https:// (plain http:// is allowed only for loopback)"
    );
    Ok(())
}

/// An event as Azure Monitor and Sentinel see it: TimeGenerated plus the
/// event's own fields.
fn azure_record(event: &SecurityEvent) -> Value {
    let mut record = serde_json::to_value(event).unwrap_or_default();
    let seconds = event.ts.trunc() as i64;
    let nanos = (event.ts.fract() * 1e9) as u32;
    let time = chrono_like(seconds, nanos);
    record["TimeGenerated"] = Value::String(time);
    record
}

/// RFC 3339 UTC without a date library.
fn chrono_like(seconds: i64, nanos: u32) -> String {
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        nanos / 1_000_000
    )
}

struct Exporter {
    config: ExporterConfig,
    name: String,
    client: wafi_http::client::Client,
    imds: wafi_http::client::Client,
    token: tokio::sync::Mutex<Option<(String, Instant)>>,
    bearer: Option<String>,
    sent: wafi_common::metrics::IntCounterVec,
}

impl Exporter {
    /// Request bodies for a batch, each within the size limit, with the
    /// number of events in each.
    fn bodies(&self, events: &[Arc<SecurityEvent>]) -> Vec<(Vec<u8>, u64)> {
        let lines: Vec<Vec<u8>> = events
            .iter()
            .map(|e| {
                let value = match &self.config {
                    ExporterConfig::AzureMonitor { .. } => azure_record(e),
                    ExporterConfig::Http { format: HttpFormat::SplunkHec, .. } => {
                        json!({"time": e.ts, "sourcetype": "wafi:security", "source": "wafi-gateway", "event": e.as_ref()})
                    }
                    ExporterConfig::Http { .. } => serde_json::to_value(e.as_ref()).unwrap_or_default(),
                };
                serde_json::to_vec(&value).unwrap_or_default()
            })
            .collect();
        let array = matches!(
            self.config,
            ExporterConfig::AzureMonitor { .. }
                | ExporterConfig::Http {
                    format: HttpFormat::JsonArray,
                    ..
                }
        );
        let mut bodies = Vec::new();
        let mut current: Vec<u8> = Vec::new();
        let mut count = 0;
        for line in lines {
            if !current.is_empty() && current.len() + line.len() + 2 > MAX_BODY {
                bodies.push((std::mem::take(&mut current), count));
                count = 0;
            }
            if !current.is_empty() {
                current.push(if array { b',' } else { b'\n' });
            }
            current.extend(line);
            count += 1;
        }
        if !current.is_empty() {
            bodies.push((current, count));
        }
        if array {
            for (body, _) in &mut bodies {
                body.insert(0, b'[');
                body.push(b']');
            }
        }
        bodies
    }

    async fn send(&self, body: Vec<u8>) -> anyhow::Result<()> {
        let (url, gzip) = match &self.config {
            ExporterConfig::AzureMonitor {
                endpoint,
                dcr_immutable_id,
                stream,
                ..
            } => (
                format!(
                    "{}/dataCollectionRules/{dcr_immutable_id}/streams/{stream}?api-version=2023-01-01",
                    endpoint.trim_end_matches('/')
                ),
                true,
            ),
            ExporterConfig::Http { url, gzip, .. } => (url.clone(), *gzip),
        };
        let content_type = match &self.config {
            ExporterConfig::Http {
                format: HttpFormat::Ndjson,
                ..
            } => "application/x-ndjson",
            _ => "application/json",
        };
        let mut request = self.client.post(url).header("content-type", content_type);
        let body = if gzip {
            request = request.header("content-encoding", "gzip");
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder.write_all(&body)?;
            encoder.finish()?
        } else {
            body
        };
        match &self.config {
            ExporterConfig::AzureMonitor { client_id, .. } => {
                let token = crate::azure::managed_identity_token(
                    &self.imds,
                    "https://monitor.azure.com",
                    client_id.as_deref(),
                    &self.token,
                )
                .await
                .context("managed identity token for Azure Monitor")?;
                request = request.bearer_auth(token);
            }
            ExporterConfig::Http {
                headers, format, ..
            } => {
                for (name, value) in headers {
                    request = request.header(name, value);
                }
                if let Some(token) = &self.bearer {
                    let scheme = if *format == HttpFormat::SplunkHec {
                        "Splunk"
                    } else {
                        "Bearer"
                    };
                    request = request.header("authorization", format!("{scheme} {token}"));
                }
            }
        }
        let response = request.body(body).send().await?;
        let status = response.status();
        anyhow::ensure!(
            status.is_success(),
            "{status}: {}",
            response
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(300)
                .collect::<String>()
        );
        Ok(())
    }

    async fn flush(&self, batch: &mut Vec<Arc<SecurityEvent>>) {
        if batch.is_empty() {
            return;
        }
        for (body, count) in self.bodies(batch) {
            let mut delay = Duration::from_secs(1);
            let mut result = "failed";
            for attempt in 1..=3 {
                match self.send(body.clone()).await {
                    Ok(()) => {
                        result = "ok";
                        break;
                    }
                    Err(e) if attempt == 3 => {
                        tracing::warn!(exporter = %self.name, error = %format!("{e:#}"), events = count, "security events could not be exported; dropping them");
                    }
                    Err(_) => {
                        tokio::time::sleep(delay).await;
                        delay *= 4;
                    }
                }
            }
            self.sent
                .with_label_values(&[self.name.as_str(), result])
                .inc_by(count);
        }
        batch.clear();
    }

    async fn run(self, mut rx: mpsc::Receiver<Arc<SecurityEvent>>) {
        let mut batch = Vec::with_capacity(BATCH);
        let period = self.config.flush_interval();
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        loop {
            tokio::select! {
                next = rx.recv() => match next {
                    Some(event) => {
                        batch.push(event);
                        if batch.len() >= BATCH {
                            self.flush(&mut batch).await;
                        }
                    }
                    None => {
                        self.flush(&mut batch).await;
                        return;
                    }
                },
                _ = tick.tick() => self.flush(&mut batch).await,
            }
        }
    }
}

/// An exporter's action filter and queue.
type Queue = (Option<Vec<String>>, mpsc::Sender<Arc<SecurityEvent>>);

/// Senders feeding each exporter's task.
pub struct Exporters {
    queues: Vec<Queue>,
    dropped: wafi_common::metrics::IntCounter,
}

impl Exporters {
    pub fn spawn(
        configs: &[ExporterConfig],
        metrics: &crate::metrics::Metrics,
    ) -> anyhow::Result<Self> {
        let mut queues = Vec::new();
        for config in configs {
            config.validate()?;
            let bearer = match config {
                ExporterConfig::Http {
                    token_file: Some(f),
                    ..
                } => Some(wafi_common::util::read_secret(f)?),
                _ => None,
            };
            let exporter = Exporter {
                name: config.name(),
                config: config.clone(),
                client: wafi_http::client::Client::builder()
                    .redirect(wafi_http::client::Redirect::none())
                    .no_proxy()
                    .dns_resolver(Arc::new(crate::SafeBackendDnsResolver))
                    .timeout(Duration::from_secs(30))
                    .build()?,
                imds: wafi_http::client::Client::builder()
                    .redirect(wafi_http::client::Redirect::none())
                    .no_proxy()
                    .build()?,
                token: tokio::sync::Mutex::new(None),
                bearer,
                sent: metrics.security_exported.clone(),
            };
            let (tx, rx) = mpsc::channel(QUEUE);
            tokio::spawn(exporter.run(rx));
            queues.push((config.actions().cloned(), tx));
        }
        Ok(Self {
            queues,
            dropped: metrics.audit_dropped.clone(),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.queues.is_empty()
    }

    pub fn send(&self, event: &Arc<SecurityEvent>) {
        for (actions, tx) in &self.queues {
            if actions
                .as_ref()
                .is_some_and(|a| !a.iter().any(|x| *x == event.action))
            {
                continue;
            }
            if tx.try_send(event.clone()).is_err() {
                self.dropped.inc();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_rfc3339() {
        assert_eq!(chrono_like(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            chrono_like(1_798_000_000, 123_000_000),
            "2026-12-23T04:26:40.123Z"
        );
        assert_eq!(chrono_like(951_782_400, 0), "2000-02-29T00:00:00.000Z");
    }

    #[test]
    fn export_urls_and_sentinel_ids_are_validated() {
        assert!(validate_exporter_url("https://logs.example.com/ingest", "webhook").is_ok());
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "https://metadata.google.internal/v1",
            "https://user:pass@logs.example.com/ingest",
            "https://logs.example.com:0/ingest",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_exporter_url(bad, "webhook").is_err(),
                "expected rejection for export URL: {bad}"
            );
        }
        let azure = |dcr: &str, stream: &str| ExporterConfig::AzureMonitor {
            name: None,
            endpoint: "https://dce.eastus-1.ingest.monitor.azure.com".into(),
            dcr_immutable_id: dcr.into(),
            stream: stream.into(),
            client_id: None,
            actions: None,
            flush_secs: None,
        };
        assert!(azure("dcr-abc_123", "Custom-Wafi_CL").validate().is_ok());
        for (dcr, stream) in [
            ("dcr-../evil", "Custom-Wafi_CL"),
            ("dcr-a/b", "Custom-Wafi_CL"),
            ("dcr-abc", "Custom-Wafi?x=1"),
            ("dcr-abc", "Custom-Wafi#frag"),
        ] {
            assert!(
                azure(dcr, stream).validate().is_err(),
                "expected rejection for dcr={dcr} stream={stream}"
            );
        }
    }
}
