//! Prometheus metrics of the core. Extensions register theirs in the same
//! registry (`registry`), so every metric keeps its `wafi_gateway_` name.
//! Labels are restricted to bounded sets (sites, rules, status codes);
//! per-caller analytics belong in the request log.

use prometheus::{Encoder, IntCounterVec, IntGaugeVec, Opts, Registry, TextEncoder};

pub struct Metrics {
    /// Metrics named `wafi_gateway_*`; extensions register theirs here.
    pub registry: Registry,
    /// Process-wide collectors that carry their full names.
    pub shared: Registry,
    pub rejected: IntCounterVec,
    pub log_dropped: prometheus::IntCounter,
    pub upstream_healthy: IntGaugeVec,
    pub cache_lookups: IntCounterVec,
    pub cache_bytes: IntGaugeVec,
    pub trace_dropped: IntCounterVec,
    pub upstream_retries: IntCounterVec,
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
    pub tcp_connections: IntCounterVec,
    pub tcp_active: IntGaugeVec,
    pub tcp_bytes: IntCounterVec,
    pub reputation_signals: IntCounterVec,
    pub reputation_clients: prometheus::IntGauge,
    pub enforcement: IntCounterVec,
    pub enforcement_entries: IntGaugeVec,
    pub under_attack: prometheus::IntGauge,
    pub udp_packets: IntCounterVec,
    pub udp_sessions: IntGaugeVec,
    pub nic_rx_bits: prometheus::IntGauge,
    pub nic_rx_packets: prometheus::IntGauge,
    pub nic_rx_dropped: prometheus::IntGauge,
    pub nic_utilization: prometheus::IntGauge,
}

impl Metrics {
    pub fn new() -> Self {
        let registry = Registry::new_custom(Some("wafi_gateway".into()), None).unwrap();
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
        let upstream_healthy = IntGaugeVec::new(
            Opts::new(
                "upstream_healthy",
                "1 when a proxy upstream passes its health checks",
            ),
            &["site", "upstream"],
        )
        .unwrap();
        let cache_lookups = IntCounterVec::new(
            Opts::new(
                "cache_lookups_total",
                "Response cache lookups by result (hit, miss, expired, stale, revalidated)",
            ),
            &["site", "result"],
        )
        .unwrap();
        let cache_bytes = IntGaugeVec::new(
            Opts::new("cache_bytes", "Memory held by a site's response cache"),
            &["site"],
        )
        .unwrap();
        let trace_dropped = IntCounterVec::new(
            Opts::new("trace_spans_dropped_total", "Trace spans not exported"),
            &["reason"],
        )
        .unwrap();
        let upstream_retries = IntCounterVec::new(
            Opts::new(
                "upstream_retries_total",
                "Requests sent again to an upstream, by reason",
            ),
            &["site", "reason"],
        )
        .unwrap();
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
        let tcp_connections = IntCounterVec::new(
            Opts::new(
                "tcp_connections_total",
                "TCP proxy connections by listener and outcome",
            ),
            &["listener", "outcome"],
        )
        .unwrap();
        let tcp_active = IntGaugeVec::new(
            Opts::new("tcp_active_connections", "Open TCP proxy connections"),
            &["listener"],
        )
        .unwrap();
        let tcp_bytes = IntCounterVec::new(
            Opts::new(
                "tcp_bytes_total",
                "Bytes relayed by TCP proxies (upstream: client to upstream)",
            ),
            &["listener", "direction"],
        )
        .unwrap();
        let reputation_signals = IntCounterVec::new(
            Opts::new(
                "reputation_signals_total",
                "Reputation signals recorded, by signal",
            ),
            &["signal"],
        )
        .unwrap();
        let reputation_clients = prometheus::IntGauge::new(
            "reputation_clients",
            "Clients with a reputation score on this instance",
        )
        .unwrap();
        let enforcement = IntCounterVec::new(Opts::new("enforcement_total", "Responses the edge escalated to (challenge, rate_limit, throttle, ban, net_ban, asn_flag, ja4_refused)"), &["action", "source"]).unwrap();
        let enforcement_entries = IntGaugeVec::new(
            Opts::new(
                "enforcement_entries",
                "Enforcement in force, by kind (bans, throttles, ja4_bans, asn_flags)",
            ),
            &["kind"],
        )
        .unwrap();
        let under_attack =
            prometheus::IntGauge::new("under_attack", "1 while the under-attack mode is on")
                .unwrap();
        let udp_packets = IntCounterVec::new(Opts::new("udp_packets_total", "UDP proxy datagrams by result (forwarded, returned, banned, rate_limited, full, not_allowed, error)"), &["listener", "result"]).unwrap();
        let udp_sessions = IntGaugeVec::new(
            Opts::new("udp_sessions", "Open UDP proxy sessions"),
            &["listener"],
        )
        .unwrap();
        let nic_rx_bits = prometheus::IntGauge::new(
            "nic_rx_bits_per_second",
            "Incoming bandwidth on the public interface",
        )
        .unwrap();
        let nic_rx_packets = prometheus::IntGauge::new(
            "nic_rx_packets_per_second",
            "Incoming packets per second on the public interface",
        )
        .unwrap();
        let nic_rx_dropped = prometheus::IntGauge::new(
            "nic_rx_dropped_per_second",
            "Incoming packets the interface dropped per second",
        )
        .unwrap();
        let nic_utilization = prometheus::IntGauge::new(
            "nic_utilization_percent",
            "Share of the link capacity in use, incoming",
        )
        .unwrap();
        let shared = Registry::new();
        for collector in [
            Box::new(rejected.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(log_dropped.clone()),
            Box::new(upstream_healthy.clone()),
            Box::new(cache_lookups.clone()),
            Box::new(cache_bytes.clone()),
            Box::new(trace_dropped.clone()),
            Box::new(upstream_retries.clone()),
            Box::new(connections_rejected.clone()),
            Box::new(connections_closed.clone()),
            Box::new(waf.clone()),
            Box::new(waf_rules.clone()),
            Box::new(site_requests.clone()),
            Box::new(security_decisions.clone()),
            Box::new(security_rule_matches.clone()),
            Box::new(security_reloads.clone()),
            Box::new(audit_dropped.clone()),
            Box::new(redis_errors.clone()),
            Box::new(security_exported.clone()),
            Box::new(tcp_connections.clone()),
            Box::new(tcp_active.clone()),
            Box::new(tcp_bytes.clone()),
            Box::new(reputation_signals.clone()),
            Box::new(reputation_clients.clone()),
            Box::new(enforcement.clone()),
            Box::new(enforcement_entries.clone()),
            Box::new(under_attack.clone()),
            Box::new(udp_packets.clone()),
            Box::new(udp_sessions.clone()),
            Box::new(nic_rx_bits.clone()),
            Box::new(nic_rx_packets.clone()),
            Box::new(nic_rx_dropped.clone()),
            Box::new(nic_utilization.clone()),
        ] {
            registry.register(collector).unwrap();
        }
        Self {
            registry,
            shared,
            rejected,
            log_dropped,
            upstream_healthy,
            cache_lookups,
            cache_bytes,
            trace_dropped,
            upstream_retries,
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
            tcp_connections,
            tcp_active,
            tcp_bytes,
            reputation_signals,
            reputation_clients,
            enforcement,
            enforcement_entries,
            under_attack,
            udp_packets,
            udp_sessions,
            nic_rx_bits,
            nic_rx_packets,
            nic_rx_dropped,
            nic_utilization,
        }
    }

    pub fn render(&self) -> String {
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
