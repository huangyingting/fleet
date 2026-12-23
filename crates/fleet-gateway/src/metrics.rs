//! Prometheus metrics. Labels are restricted to bounded sets (configured
//! models, node IDs, status codes) — per-key analytics belong in the request
//! log, not here.

use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry,
    TextEncoder,
};

/// Prompt-injection model latency (process-wide: models are shared across
/// policy reloads).
pub static GUARD_SECONDS: std::sync::LazyLock<prometheus::Histogram> =
    std::sync::LazyLock::new(|| {
        prometheus::Histogram::with_opts(
            HistogramOpts::new(
                "fleet_gateway_injection_model_seconds",
                "Prompt-injection model time to a verdict, queueing included",
            )
            .buckets(vec![0.01, 0.025, 0.05, 0.1, 0.2, 0.4, 0.8, 1.6, 3.2]),
        )
        .unwrap()
    });

/// Texts per prompt-injection model batch.
pub static GUARD_BATCH: std::sync::LazyLock<prometheus::Histogram> =
    std::sync::LazyLock::new(|| {
        prometheus::Histogram::with_opts(
            HistogramOpts::new(
                "fleet_gateway_injection_model_batch_size",
                "Texts scored together by the prompt-injection model",
            )
            .buckets(vec![1.0, 2.0, 4.0, 8.0, 16.0, 32.0]),
        )
        .unwrap()
    });

/// Prompt-injection model outcomes: injection, safe, cached, skipped,
/// timeout, error.
pub static GUARD_RESULTS: std::sync::LazyLock<IntCounterVec> = std::sync::LazyLock::new(|| {
    IntCounterVec::new(
        Opts::new(
            "fleet_gateway_injection_model_results_total",
            "Prompt-injection model verdicts by result",
        ),
        &["result"],
    )
    .unwrap()
});

pub struct Metrics {
    registry: Registry,
    shared: Registry,
    pub requests: IntCounterVec,
    pub duration: HistogramVec,
    pub ttft: HistogramVec,
    pub tokens: IntCounterVec,
    pub inflight: IntGauge,
    pub upstream_attempts: IntCounterVec,
    pub rejected: IntCounterVec,
    pub log_dropped: prometheus::IntCounter,
    pub node_inflight: IntGaugeVec,
    pub node_ready: IntGaugeVec,
    pub upstream_healthy: IntGaugeVec,
    pub table_version: IntGauge,
    pub connections_rejected: prometheus::IntCounter,
    pub connections_closed: IntCounterVec,
    pub waf: IntCounterVec,
    pub waf_rules: IntCounterVec,
    pub site_requests: IntCounterVec,
    pub security_decisions: IntCounterVec,
    pub security_rule_matches: IntCounterVec,
    pub security_reloads: IntCounterVec,
    pub audit_dropped: prometheus::IntCounter,
    pub redis_errors: prometheus::IntCounter,
    pub security_exported: IntCounterVec,
}

impl Metrics {
    pub fn new() -> Self {
        let registry = Registry::new_custom(Some("fleet_gateway".into()), None).unwrap();
        let latency_buckets = vec![
            0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0,
        ];
        let requests = IntCounterVec::new(
            Opts::new(
                "requests_total",
                "Completed requests by model, status and outcome",
            ),
            &["model", "status", "outcome"],
        )
        .unwrap();
        let duration = HistogramVec::new(
            HistogramOpts::new("request_duration_seconds", "End-to-end request duration")
                .buckets(latency_buckets.clone()),
            &["model"],
        )
        .unwrap();
        let ttft = HistogramVec::new(
            HistogramOpts::new(
                "time_to_first_byte_seconds",
                "Time until the first response byte (first token for streams)",
            )
            .buckets(latency_buckets),
            &["model"],
        )
        .unwrap();
        let tokens = IntCounterVec::new(
            Opts::new("tokens_total", "Tokens by model and kind"),
            &["model", "kind"],
        )
        .unwrap();
        let inflight =
            IntGauge::new("inflight_requests", "Requests currently being proxied").unwrap();
        let upstream_attempts = IntCounterVec::new(
            Opts::new(
                "upstream_attempts_total",
                "Backend attempts by node and outcome",
            ),
            &["node", "outcome"],
        )
        .unwrap();
        let rejected = IntCounterVec::new(
            Opts::new("rejected_total", "Requests rejected before proxying"),
            &["reason"],
        )
        .unwrap();
        let log_dropped = prometheus::IntCounter::new(
            "request_log_dropped_total",
            "Request log records dropped under pressure",
        )
        .unwrap();
        let node_inflight = IntGaugeVec::new(
            Opts::new("node_inflight_requests", "In-flight requests per node"),
            &["node", "region", "model"],
        )
        .unwrap();
        let node_ready = IntGaugeVec::new(
            Opts::new("node_ready", "1 when the node accepts new requests"),
            &["node", "region", "model"],
        )
        .unwrap();
        let upstream_healthy = IntGaugeVec::new(
            Opts::new(
                "upstream_healthy",
                "1 when a proxy upstream passes its health checks",
            ),
            &["site", "upstream"],
        )
        .unwrap();
        let table_version =
            IntGauge::new("node_table_version", "Version of the node table in use").unwrap();
        let connections_rejected = prometheus::IntCounter::new(
            "connections_rejected_total",
            "Connections refused by global or per-IP connection limits",
        )
        .unwrap();
        let connections_closed = IntCounterVec::new(
            Opts::new(
                "connections_closed_total",
                "Connections closed by the gateway: idle, send_stall, websocket_idle, banned (refused before TLS), h2_flood",
            ),
            &["reason"],
        )
        .unwrap();
        let waf = IntCounterVec::new(
            Opts::new("waf_matches_total", "Requests matched by the WAF, by mode"),
            &["mode"],
        )
        .unwrap();
        let waf_rules = IntCounterVec::new(
            Opts::new("waf_rule_matches_total", "WAF matches by CRS rule"),
            &["rule"],
        )
        .unwrap();
        let site_requests = IntCounterVec::new(
            Opts::new(
                "site_requests_total",
                "Reverse-proxy site requests by site and status",
            ),
            &["site", "status"],
        )
        .unwrap();
        let security_decisions = IntCounterVec::new(
            Opts::new(
                "security_decisions_total",
                "Requests refused by the security layer, by source and action",
            ),
            &["source", "action"],
        )
        .unwrap();
        let security_rule_matches = IntCounterVec::new(
            Opts::new(
                "security_rule_matches_total",
                "Security policy rule matches by rule and action",
            ),
            &["rule", "action"],
        )
        .unwrap();
        let security_reloads = IntCounterVec::new(
            Opts::new(
                "security_reloads_total",
                "Security policy reloads by result",
            ),
            &["result"],
        )
        .unwrap();
        let audit_dropped = prometheus::IntCounter::new(
            "security_audit_dropped_total",
            "Security audit records dropped under pressure",
        )
        .unwrap();
        let redis_errors = prometheus::IntCounter::new(
            "security_redis_errors_total",
            "Redis operations that failed or timed out (local state used instead)",
        )
        .unwrap();
        let security_exported = IntCounterVec::new(
            Opts::new(
                "security_exported_total",
                "Security events sent to SIEM exporters, by exporter and result",
            ),
            &["exporter", "result"],
        )
        .unwrap();
        // Process-wide collectors carry their full names (no registry prefix).
        let shared = Registry::new();
        shared.register(Box::new(GUARD_SECONDS.clone())).unwrap();
        shared.register(Box::new(GUARD_RESULTS.clone())).unwrap();
        shared.register(Box::new(GUARD_BATCH.clone())).unwrap();
        for collector in [
            Box::new(security_exported.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(redis_errors.clone()),
            Box::new(security_decisions.clone()),
            Box::new(security_rule_matches.clone()),
            Box::new(security_reloads.clone()),
            Box::new(audit_dropped.clone()),
            Box::new(site_requests.clone()),
            Box::new(connections_rejected.clone()),
            Box::new(connections_closed.clone()),
            Box::new(waf.clone()),
            Box::new(waf_rules.clone()),
            Box::new(requests.clone()),
            Box::new(duration.clone()),
            Box::new(ttft.clone()),
            Box::new(tokens.clone()),
            Box::new(inflight.clone()),
            Box::new(upstream_attempts.clone()),
            Box::new(rejected.clone()),
            Box::new(log_dropped.clone()),
            Box::new(node_inflight.clone()),
            Box::new(node_ready.clone()),
            Box::new(upstream_healthy.clone()),
            Box::new(table_version.clone()),
        ] {
            registry.register(collector).unwrap();
        }
        Self {
            registry,
            shared,
            requests,
            duration,
            ttft,
            tokens,
            inflight,
            upstream_attempts,
            rejected,
            log_dropped,
            node_inflight,
            node_ready,
            upstream_healthy,
            table_version,
            connections_rejected,
            connections_closed,
            waf,
            waf_rules,
            site_requests,
            security_decisions,
            security_rule_matches,
            security_reloads,
            audit_dropped,
            redis_errors,
            security_exported,
        }
    }

    pub fn render(&self, nodes: &crate::nodes::NodeRegistry) -> String {
        self.node_inflight.reset();
        self.node_ready.reset();
        for node in nodes.nodes() {
            let labels = [node.id.as_str(), node.region.as_str(), node.model.as_str()];
            self.node_inflight
                .with_label_values(&labels)
                .set(node.inflight() as i64);
            self.node_ready
                .with_label_values(&labels)
                .set(i64::from(node.is_ready()));
        }
        self.table_version.set(nodes.version() as i64);
        let mut out = Vec::new();
        let mut families = self.registry.gather();
        families.extend(self.shared.gather());
        TextEncoder::new().encode(&families, &mut out).unwrap();
        String::from_utf8(out).unwrap_or_default()
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}
