//! Controller ↔ per-tenant actuator Function protocol.
//!
//! Timestamps are Unix seconds (float) so the Python side can produce them
//! without extra dependencies.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesiredPower {
    Running,
    Deallocated,
}

/// Azure power state, normalised from `PowerState/<x>` codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerState {
    Running,
    Starting,
    Stopping,
    Stopped,
    Deallocating,
    Deallocated,
    Unknown,
}

impl PowerState {
    /// The VM holds (or is acquiring) compute capacity.
    pub fn is_allocated_or_starting(self) -> bool {
        matches!(self, PowerState::Running | PowerState::Starting)
    }

    pub fn is_down(self) -> bool {
        matches!(
            self,
            PowerState::Deallocated
                | PowerState::Deallocating
                | PowerState::Stopped
                | PowerState::Stopping
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    Start,
    Deallocate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Pending,
    Succeeded,
    Failed,
}

/// Why an action failed, as classified by the actuator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// No Spot capacity (`OverconstrainedAllocationRequest`, ...).
    Capacity,
    /// Subscription/regional vCPU quota exhausted.
    Quota,
    /// Throttling, timeouts, ARM 5xx.
    Transient,
    Other,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionRecord {
    pub kind: ActionKind,
    pub at: f64,
    pub status: ActionStatus,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub error_class: Option<ErrorClass>,
    #[serde(default)]
    pub error_message: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VmState {
    /// Actuator inventory alias.
    pub name: String,
    pub location: Option<String>,
    pub power_state: PowerState,
    pub desired: Option<DesiredPower>,
    pub last_action: Option<ActionRecord>,
    /// Unix seconds before which the actuator will not retry a failed start.
    pub backoff_until: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StatesResponse {
    pub tenant: String,
    pub epoch: u64,
    pub generation: u64,
    pub observed_at: f64,
    pub vms: Vec<VmState>,
    /// Non-fatal observation errors (for example one subscription failed).
    #[serde(default)]
    pub errors: Vec<String>,
}

/// Replaces the actuator's complete desired state. VMs absent from `vms` are
/// left alone (used while a node drains before eviction).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredRequest {
    pub epoch: u64,
    pub generation: u64,
    pub vms: BTreeMap<String, DesiredPower>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActuatorError {
    pub error: String,
    #[serde(default)]
    pub message: String,
    /// Present on `stale_epoch` / `stale_generation` rejections.
    #[serde(default)]
    pub epoch: Option<u64>,
    #[serde(default)]
    pub generation: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_response_parses_python_shape() {
        let raw = r#"{
            "tenant": "tenant-a", "epoch": 3, "generation": 9, "observed_at": 1.5,
            "vms": [{"name": "jpe-1", "location": "japaneast", "power_state": "deallocated",
                     "desired": "running", "backoff_until": 0,
                     "last_action": {"kind": "start", "at": 1.0, "status": "failed",
                                     "error_code": "OverconstrainedAllocationRequest",
                                     "error_class": "capacity", "error_message": "x"}}],
            "errors": []
        }"#;
        let parsed: StatesResponse = serde_json::from_str(raw).unwrap();
        let action = parsed.vms[0].last_action.as_ref().unwrap();
        assert_eq!(action.error_class, Some(ErrorClass::Capacity));
        assert_eq!(parsed.vms[0].power_state, PowerState::Deallocated);
    }

    #[test]
    fn desired_request_serializes_snake_case() {
        let mut vms = BTreeMap::new();
        vms.insert("a".to_string(), DesiredPower::Running);
        let body = serde_json::to_string(&DesiredRequest {
            epoch: 1,
            generation: 2,
            vms,
        })
        .unwrap();
        assert_eq!(body, r#"{"epoch":1,"generation":2,"vms":{"a":"running"}}"#);
    }
}
