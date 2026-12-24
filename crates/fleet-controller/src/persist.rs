//! Durable controller state.

use std::path::Path;

use anyhow::Context;
use serde::{Deserialize, Serialize};

use crate::planner::PlannerState;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Persisted {
    /// Incremented on every controller start; fences older instances.
    pub epoch: u64,
    /// Incremented whenever any actuator's desired state changes.
    pub generation: u64,
    #[serde(default)]
    pub planner: PlannerState,
}

impl Persisted {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read(path) {
            Ok(raw) => {
                serde_json::from_slice(&raw).with_context(|| format!("parsing {}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        fleet_common::util::atomic_write(path, &serde_json::to_vec_pretty(self)?, 0o600)
    }
}
