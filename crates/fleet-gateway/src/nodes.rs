//! Routable nodes and backend selection.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use fleet_common::gateway::{GatewayNode, NodeTable, RouteState};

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
}

pub struct NodeRegistry {
    table: ArcSwap<Table>,
    update_lock: std::sync::Mutex<()>,
}

impl Default for NodeRegistry {
    fn default() -> Self {
        Self {
            table: ArcSwap::from_pointee(Table::default()),
            update_lock: std::sync::Mutex::new(()),
        }
    }
}

impl NodeRegistry {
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
        let existing: HashMap<&str, &Arc<NodeRuntime>> =
            current.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let mut nodes = Vec::with_capacity(incoming.nodes.len());
        for node in &incoming.nodes {
            let runtime = match existing.get(node.id.as_str()) {
                Some(rt)
                    if rt.base_url == node.base_url.trim_end_matches('/')
                        && rt.model == node.model =>
                {
                    (*rt).clone()
                }
                _ => Arc::new(NodeRuntime::new(node)),
            };
            runtime
                .ready
                .store(node.state == RouteState::Ready, Ordering::Relaxed);
            nodes.push(runtime);
        }
        let mut by_model: HashMap<String, Vec<Arc<NodeRuntime>>> = HashMap::new();
        for node in &nodes {
            by_model
                .entry(node.model.clone())
                .or_default()
                .push(node.clone());
        }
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
                let a = fastrand::usize(..len);
                let mut b = fastrand::usize(..len - 1);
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
}
