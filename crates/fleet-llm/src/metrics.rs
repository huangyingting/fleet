//! Prometheus metrics of the LLM API, registered in the core's registry
//! (`fleet_gateway_*`).

use prometheus::{
    HistogramOpts, HistogramVec, IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry,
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

pub struct LlmMetrics {
    pub requests: IntCounterVec,
    pub duration: HistogramVec,
    pub ttft: HistogramVec,
    pub tokens: IntCounterVec,
    pub inflight: IntGauge,
    pub upstream_attempts: IntCounterVec,
    pub node_inflight: IntGaugeVec,
    pub node_ready: IntGaugeVec,
    pub table_version: IntGauge,
}

impl LlmMetrics {
    /// Create and register them (`registry`: the core's; `shared`: for
    /// process-wide collectors).
    pub fn register(registry: &Registry, shared: &Registry) -> Self {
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
        let table_version =
            IntGauge::new("node_table_version", "Version of the node table in use").unwrap();
        for collector in [
            Box::new(requests.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(duration.clone()),
            Box::new(ttft.clone()),
            Box::new(tokens.clone()),
            Box::new(inflight.clone()),
            Box::new(upstream_attempts.clone()),
            Box::new(node_inflight.clone()),
            Box::new(node_ready.clone()),
            Box::new(table_version.clone()),
        ] {
            registry.register(collector).unwrap();
        }
        // Several gateways in one process (tests) share the statics.
        let _ = shared.register(Box::new(GUARD_SECONDS.clone()));
        let _ = shared.register(Box::new(GUARD_RESULTS.clone()));
        let _ = shared.register(Box::new(GUARD_BATCH.clone()));
        Self {
            requests,
            duration,
            ttft,
            tokens,
            inflight,
            upstream_attempts,
            node_inflight,
            node_ready,
            table_version,
        }
    }

    /// Node gauges from the current table.
    pub fn refresh_nodes(&self, nodes: &crate::nodes::NodeRegistry) {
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
    }
}
