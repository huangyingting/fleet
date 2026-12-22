//! Controller metrics.

use prometheus::{
    Encoder, Histogram, HistogramOpts, IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry,
    TextEncoder,
};

pub struct Metrics {
    registry: Registry,
    pub node_status: IntGaugeVec,
    pub model_target: IntGaugeVec,
    pub model_ready: IntGaugeVec,
    pub model_selected: IntGaugeVec,
    pub evictions: IntCounterVec,
    pub start_failures: IntCounterVec,
    pub node_failures: IntCounterVec,
    pub backoff_active: IntGaugeVec,
    pub actuator_errors: IntCounterVec,
    pub recovery_seconds: Histogram,
    pub epoch: IntGauge,
}

impl Metrics {
    pub fn new() -> Self {
        let registry = Registry::new_custom(Some("fleet_controller".into()), None).unwrap();
        let node_status = IntGaugeVec::new(
            Opts::new("node_status", "1 for the node's current status"),
            &["node", "region", "status"],
        )
        .unwrap();
        let model_target = IntGaugeVec::new(
            Opts::new("model_target_replicas", "Configured replicas"),
            &["model"],
        )
        .unwrap();
        let model_ready = IntGaugeVec::new(
            Opts::new("model_ready_replicas", "Routable replicas"),
            &["model"],
        )
        .unwrap();
        let model_selected = IntGaugeVec::new(
            Opts::new("model_selected_replicas", "Replicas selected to run"),
            &["model"],
        )
        .unwrap();
        let evictions = IntCounterVec::new(
            Opts::new("evictions_total", "Eviction notices"),
            &["region", "event_type"],
        )
        .unwrap();
        let start_failures = IntCounterVec::new(
            Opts::new("start_failures_total", "Failed VM starts"),
            &["region", "class"],
        )
        .unwrap();
        let node_failures = IntCounterVec::new(
            Opts::new("node_failures_total", "Boot timeouts and unhealthy nodes"),
            &["region", "kind"],
        )
        .unwrap();
        let backoff_active = IntGaugeVec::new(
            Opts::new(
                "backoff_active",
                "1 while a region/quota scope is in backoff",
            ),
            &["scope"],
        )
        .unwrap();
        let actuator_errors = IntCounterVec::new(
            Opts::new("actuator_errors_total", "Failed actuator calls"),
            &["actuator", "op"],
        )
        .unwrap();
        let recovery_seconds = Histogram::with_opts(
            HistogramOpts::new(
                "recovery_seconds",
                "Time a model spent below its replica target",
            )
            .buckets(vec![10.0, 30.0, 60.0, 120.0, 300.0, 600.0, 1200.0, 3600.0]),
        )
        .unwrap();
        let epoch = IntGauge::new("epoch", "Controller epoch").unwrap();
        for c in [
            Box::new(node_status.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(model_target.clone()),
            Box::new(model_ready.clone()),
            Box::new(model_selected.clone()),
            Box::new(evictions.clone()),
            Box::new(start_failures.clone()),
            Box::new(node_failures.clone()),
            Box::new(backoff_active.clone()),
            Box::new(actuator_errors.clone()),
            Box::new(recovery_seconds.clone()),
            Box::new(epoch.clone()),
        ] {
            registry.register(c).unwrap();
        }
        Self {
            registry,
            node_status,
            model_target,
            model_ready,
            model_selected,
            evictions,
            start_failures,
            node_failures,
            backoff_active,
            actuator_errors,
            recovery_seconds,
            epoch,
        }
    }

    pub fn render(&self) -> String {
        let mut out = Vec::new();
        TextEncoder::new()
            .encode(&self.registry.gather(), &mut out)
            .unwrap();
        String::from_utf8(out).unwrap_or_default()
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}
