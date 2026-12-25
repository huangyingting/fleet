//! Routable nodes and backend selection.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use wafi_common::gateway::{GatewayNode, NodeTable, RouteState};

/// Returns `true` for link-local / cloud-metadata / unspecified / multicast /
/// broadcast addresses that an outbound backend or guardrail client must never
/// target.
pub(crate) fn is_forbidden_backend_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified()
        || o[0] == 0
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        // Alibaba Cloud metadata endpoint
        || o == [100, 100, 100, 200]
}

pub(crate) fn is_forbidden_backend_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_backend_v4(v4);
    }
    let segs = ip.segments();
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
        let v4 = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        return is_forbidden_backend_v4(v4);
    }
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
    ip.is_unspecified() || ip.is_multicast() || is_link_local || is_site_local
}

pub(crate) fn is_forbidden_backend_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_backend_v4(v4),
        IpAddr::V6(v6) => is_forbidden_backend_v6(v6),
    }
}

pub(crate) fn is_forbidden_metadata_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "metadata"
            | "metadata.google.internal"
            | "metadata.goog"
            | "instance-data"
            | "instance-data.ec2.internal"
            | "metadata.azure.internal"
            | "metadata.azure.com"
    )
}

/// Validate a node backend `base_url` as a strict `http://` or `https://`
/// origin-only URL (no userinfo, path, query, or fragment) and reject
/// unspecified, multicast, broadcast, link-local, or cloud-metadata targets.
/// Returns the canonical origin (`scheme://host[:port]`).
pub fn validate_node_base_url(raw: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(raw).map_err(|e| format!("invalid base_url: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("base_url scheme must be http or https".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("base_url must not contain userinfo".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("base_url must not contain query or fragment".into());
    }
    if !matches!(url.path(), "" | "/") {
        return Err("base_url must be origin-only with no path".into());
    }
    let Some(host_str) = url.host_str() else {
        return Err("base_url must include a host".into());
    };
    if host_str.is_empty() {
        return Err("base_url must include a host".into());
    }
    let unbracketed = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if is_forbidden_backend_ip(ip) {
            return Err("base_url targets a forbidden IP range".into());
        }
    } else if is_forbidden_metadata_host(unbracketed) {
        return Err("base_url targets a forbidden metadata host".into());
    }
    Ok(url.origin().ascii_serialization())
}

pub struct NodeRuntime {
    pub id: String,
    pub region: String,
    pub model: String,
    pub base_url: String,
    ready: AtomicBool,
    inflight: AtomicU64,
    /// Milliseconds since `epoch` until which the circuit is open.
    circuit_open_until: AtomicU64,
    epoch: Instant,
}

impl NodeRuntime {
    fn new(node: &GatewayNode) -> Self {
        Self {
            id: node.id.clone(),
            region: node.region.clone(),
            model: node.model.clone(),
            base_url: node.base_url.trim_end_matches('/').to_string(),
            ready: AtomicBool::new(node.state == RouteState::Ready),
            inflight: AtomicU64::new(0),
            circuit_open_until: AtomicU64::new(0),
            epoch: Instant::now(),
        }
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    pub fn inflight(&self) -> u64 {
        self.inflight.load(Ordering::Relaxed)
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    pub fn circuit_open(&self) -> bool {
        self.now_ms() < self.circuit_open_until.load(Ordering::Relaxed)
    }

    /// Stop preferring this node for `duration` after a failure.
    pub fn trip(&self, duration: Duration) {
        let until = self.now_ms() + duration.as_millis() as u64;
        self.circuit_open_until.store(until, Ordering::Relaxed);
    }

    pub fn reset_circuit(&self) {
        self.circuit_open_until.store(0, Ordering::Relaxed);
    }

    pub fn acquire(self: &Arc<Self>) -> InflightGuard {
        self.inflight.fetch_add(1, Ordering::Relaxed);
        InflightGuard(self.clone())
    }
}

/// Decrements the node's in-flight count when the request ends.
pub struct InflightGuard(Arc<NodeRuntime>);

impl InflightGuard {
    pub fn node(&self) -> &Arc<NodeRuntime> {
        &self.0
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.inflight.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Default)]
struct Table {
    version: u64,
    nodes: Vec<Arc<NodeRuntime>>,
    by_model: HashMap<String, Vec<Arc<NodeRuntime>>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum UpdateError {
    Stale { current: u64 },
    InvalidNode { id: String, reason: String },
}

pub struct NodeRegistry {
    table: ArcSwap<Table>,
    update_lock: std::sync::Mutex<()>,
    /// Backends from configuration; always present alongside controller nodes.
    static_nodes: Vec<Arc<NodeRuntime>>,
}

impl Default for NodeRegistry {
    fn default() -> Self {
        Self::with_static(Vec::new())
    }
}

fn index(nodes: &[Arc<NodeRuntime>]) -> HashMap<String, Vec<Arc<NodeRuntime>>> {
    let mut by_model: HashMap<String, Vec<Arc<NodeRuntime>>> = HashMap::new();
    for node in nodes {
        by_model
            .entry(node.model.clone())
            .or_default()
            .push(node.clone());
    }
    by_model
}

impl NodeRegistry {
    /// A registry with configured pools: one ready node per backend URL.
    pub fn with_static(pools: Vec<(String, Vec<String>)>) -> Self {
        let static_nodes: Vec<Arc<NodeRuntime>> = pools
            .into_iter()
            .flat_map(|(pool, backends)| {
                backends.into_iter().enumerate().map(move |(i, url)| {
                    Arc::new(NodeRuntime::new(&GatewayNode {
                        id: format!("static:{pool}:{i}"),
                        region: "static".into(),
                        model: pool.clone(),
                        base_url: url,
                        state: RouteState::Ready,
                    }))
                })
            })
            .collect();
        Self {
            table: ArcSwap::from_pointee(Table {
                version: 0,
                nodes: static_nodes.clone(),
                by_model: index(&static_nodes),
            }),
            update_lock: std::sync::Mutex::new(()),
            static_nodes,
        }
    }

    pub fn version(&self) -> u64 {
        self.table.load().version
    }

    /// Replace the table. Runtimes (in-flight counters, circuits) survive for
    /// nodes whose identity and address are unchanged; a node that disappears
    /// keeps serving the requests already routed to it.
    pub fn update(&self, incoming: NodeTable) -> Result<(), UpdateError> {
        let _guard = self.update_lock.lock().unwrap();
        let current = self.table.load();
        if incoming.version < current.version {
            return Err(UpdateError::Stale {
                current: current.version,
            });
        }
        let mut validated: Vec<(&GatewayNode, String)> = Vec::with_capacity(incoming.nodes.len());
        for node in incoming
            .nodes
            .iter()
            .filter(|n| !n.id.starts_with("static:"))
        {
            if node.id.is_empty() || node.model.is_empty() {
                return Err(UpdateError::InvalidNode {
                    id: node.id.clone(),
                    reason: "node id and model must be non-empty".into(),
                });
            }
            let canonical_url = validate_node_base_url(&node.base_url).map_err(|reason| {
                UpdateError::InvalidNode {
                    id: node.id.clone(),
                    reason,
                }
            })?;
            validated.push((node, canonical_url));
        }
        let existing: HashMap<&str, &Arc<NodeRuntime>> = current
            .nodes
            .iter()
            .filter(|n| !n.id.starts_with("static:"))
            .map(|n| (n.id.as_str(), n))
            .collect();
        let mut nodes = Vec::with_capacity(validated.len() + self.static_nodes.len());
        for (node, canonical_url) in validated {
            let runtime = match existing.get(node.id.as_str()) {
                Some(rt) if rt.base_url == canonical_url && rt.model == node.model => (*rt).clone(),
                _ => {
                    let mut normalized = node.clone();
                    normalized.base_url = canonical_url;
                    Arc::new(NodeRuntime::new(&normalized))
                }
            };
            runtime
                .ready
                .store(node.state == RouteState::Ready, Ordering::Relaxed);
            nodes.push(runtime);
        }
        nodes.extend(self.static_nodes.iter().cloned());
        let by_model = index(&nodes);
        self.table.store(Arc::new(Table {
            version: incoming.version,
            nodes,
            by_model,
        }));
        Ok(())
    }

    pub fn nodes(&self) -> Vec<Arc<NodeRuntime>> {
        self.table.load().nodes.clone()
    }

    /// Models that currently have at least one node in the table.
    pub fn models(&self) -> Vec<String> {
        let mut models: Vec<String> = self.table.load().by_model.keys().cloned().collect();
        models.sort();
        models
    }

    pub fn has_model(&self, model: &str) -> bool {
        self.table.load().by_model.contains_key(model)
    }

    /// Power-of-two-choices on in-flight requests among ready nodes, skipping
    /// `exclude`. Nodes with an open circuit are used only when nothing else
    /// is available.
    pub fn select(&self, model: &str, exclude: &[String]) -> Option<Arc<NodeRuntime>> {
        let table = self.table.load();
        let candidates: Vec<&Arc<NodeRuntime>> = table
            .by_model
            .get(model)?
            .iter()
            .filter(|n| n.is_ready() && !exclude.contains(&n.id))
            .collect();
        let healthy: Vec<&Arc<NodeRuntime>> = candidates
            .iter()
            .copied()
            .filter(|n| !n.circuit_open())
            .collect();
        let pool = if healthy.is_empty() {
            candidates
        } else {
            healthy
        };
        match pool.len() {
            0 => None,
            1 => Some(pool[0].clone()),
            len => {
                let a = wafi_common::rand::usize(..len);
                let mut b = wafi_common::rand::usize(..len - 1);
                if b >= a {
                    b += 1;
                }
                let pick = if pool[b].inflight() < pool[a].inflight() {
                    pool[b]
                } else {
                    pool[a]
                };
                Some(pick.clone())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, model: &str, state: RouteState) -> GatewayNode {
        GatewayNode {
            id: id.into(),
            region: "r".into(),
            model: model.into(),
            base_url: format!("http://{id}"),
            state,
        }
    }

    #[test]
    fn rejects_stale_versions() {
        let reg = NodeRegistry::default();
        reg.update(NodeTable {
            version: 5,
            nodes: vec![],
        })
        .unwrap();
        assert_eq!(
            reg.update(NodeTable {
                version: 4,
                nodes: vec![]
            }),
            Err(UpdateError::Stale { current: 5 })
        );
        assert!(
            reg.update(NodeTable {
                version: 5,
                nodes: vec![]
            })
            .is_ok()
        );
    }

    #[test]
    fn selects_ready_nodes_only() {
        let reg = NodeRegistry::default();
        reg.update(NodeTable {
            version: 1,
            nodes: vec![
                node("a", "m", RouteState::Draining),
                node("b", "m", RouteState::Ready),
            ],
        })
        .unwrap();
        for _ in 0..20 {
            assert_eq!(reg.select("m", &[]).unwrap().id, "b");
        }
        assert!(reg.select("m", &["b".into()]).is_none());
        assert!(reg.select("other", &[]).is_none());
    }

    #[test]
    fn prefers_less_loaded_and_closed_circuits() {
        let reg = NodeRegistry::default();
        reg.update(NodeTable {
            version: 1,
            nodes: vec![
                node("a", "m", RouteState::Ready),
                node("b", "m", RouteState::Ready),
            ],
        })
        .unwrap();
        let a = reg.nodes().into_iter().find(|n| n.id == "a").unwrap();
        let _guards: Vec<_> = (0..5).map(|_| a.acquire()).collect();
        for _ in 0..20 {
            assert_eq!(reg.select("m", &[]).unwrap().id, "b");
        }
        let b = reg.nodes().into_iter().find(|n| n.id == "b").unwrap();
        b.trip(Duration::from_secs(60));
        assert_eq!(reg.select("m", &[]).unwrap().id, "a");
    }

    #[test]
    fn static_pools_survive_controller_updates() {
        let reg = NodeRegistry::with_static(vec![("p".into(), vec!["http://s1".into()])]);
        assert_eq!(reg.select("p", &[]).unwrap().id, "static:p:0");
        reg.update(NodeTable {
            version: 3,
            nodes: vec![node("a", "p", RouteState::Ready)],
        })
        .unwrap();
        assert_eq!(reg.nodes().len(), 2);
        reg.update(NodeTable {
            version: 4,
            nodes: vec![],
        })
        .unwrap();
        assert_eq!(reg.select("p", &[]).unwrap().id, "static:p:0");
    }

    #[test]
    fn runtime_survives_state_change() {
        let reg = NodeRegistry::default();
        reg.update(NodeTable {
            version: 1,
            nodes: vec![node("a", "m", RouteState::Ready)],
        })
        .unwrap();
        let before = reg.nodes()[0].clone();
        let _guard = before.acquire();
        reg.update(NodeTable {
            version: 2,
            nodes: vec![node("a", "m", RouteState::Draining)],
        })
        .unwrap();
        let after = reg.nodes()[0].clone();
        assert!(Arc::ptr_eq(&before, &after));
        assert_eq!(after.inflight(), 1);
        assert!(!after.is_ready());
    }

    #[test]
    fn pass8_wave8c_validates_node_base_urls_against_ssrf_and_smuggling() {
        for ok in [
            ("http://127.0.0.1:8000", "http://127.0.0.1:8000"),
            ("https://10.0.0.5:8443/", "https://10.0.0.5:8443"),
            (
                "http://vllm-0.internal:8000/",
                "http://vllm-0.internal:8000",
            ),
            ("http://[::1]:8000", "http://[::1]:8000"),
        ] {
            assert_eq!(validate_node_base_url(ok.0).unwrap(), ok.1);
        }
        for bad in [
            "http://169.254.169.254",
            "http://[::ffff:169.254.169.254]",
            "http://[::169.254.169.254]",
            "http://100.100.100.200",
            "http://metadata.google.internal",
            "http://metadata.goog.",
            "http://0.0.0.0:8000",
            "http://[fe80::1]:8000",
            "file:///etc/passwd",
            "ftp://10.0.0.5:21",
            "http://user:pass@10.0.0.5:8000",
            "http://10.0.0.5:8000/v1/extra",
            "http://10.0.0.5:8000/?foo=bar",
            "http://10.0.0.5:8000/#frag",
        ] {
            assert!(
                validate_node_base_url(bad).is_err(),
                "expected invalid node URL to be rejected: {bad}"
            );
        }

        let reg = NodeRegistry::default();
        let err = reg
            .update(NodeTable {
                version: 1,
                nodes: vec![GatewayNode {
                    id: "bad".into(),
                    region: "r".into(),
                    model: "m".into(),
                    base_url: "http://169.254.169.254".into(),
                    state: RouteState::Ready,
                }],
            })
            .unwrap_err();
        assert!(matches!(err, UpdateError::InvalidNode { id, .. } if id == "bad"));
    }
}
