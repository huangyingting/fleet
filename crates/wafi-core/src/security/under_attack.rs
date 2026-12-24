//! The under-attack mode: a switch for large application-layer attacks.
//! While on, browsers must hold a challenge clearance, other clients get a
//! tight rate limit, every client's request budget shrinks, and the driver's
//! SYN rates tighten. It is turned on and off by operators, or by the
//! automatic trigger (`[under_attack.auto]`): a request rate or a share of
//! refused requests sustained for `for_secs`, off again after `calm_secs`
//! below both.

use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnderAttackConfig {
    /// Each client's request budget (`edge.requests_per_minute_per_ip`) is
    /// multiplied by this.
    #[serde(default = "default_budget")]
    pub budget_factor: f64,
    /// The driver's SYN rates per source are multiplied by this.
    #[serde(default = "default_syn")]
    pub syn_factor: f64,
    /// Requests per minute for clients that cannot solve a challenge (API
    /// clients, scripts) and hold no clearance.
    #[serde(default = "default_api_rpm")]
    pub api_requests_per_minute: u32,
    /// How long the mode lasts when turned on without a duration.
    #[serde(default = "default_secs")]
    pub default_secs: u64,
    pub auto: Option<AutoTrigger>,
}

impl Default for UnderAttackConfig {
    fn default() -> Self {
        Self {
            budget_factor: default_budget(),
            syn_factor: default_syn(),
            api_requests_per_minute: default_api_rpm(),
            default_secs: default_secs(),
            auto: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoTrigger {
    /// Requests per second (this instance) that turn the mode on.
    pub requests_per_second: Option<f64>,
    /// Share of requests refused that turns the mode on...
    pub refused_ratio: Option<f64>,
    /// ...with at least this many requests per second.
    #[serde(default = "default_min_rps")]
    pub min_requests_per_second: f64,
    #[serde(default = "default_for")]
    pub for_secs: u64,
    #[serde(default = "default_calm")]
    pub calm_secs: u64,
}

fn default_budget() -> f64 {
    0.25
}
fn default_syn() -> f64 {
    0.5
}
fn default_api_rpm() -> u32 {
    60
}
fn default_secs() -> u64 {
    3_600
}
fn default_min_rps() -> f64 {
    50.0
}
fn default_for() -> u64 {
    30
}
fn default_calm() -> u64 {
    600
}

impl UnderAttackConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.budget_factor > 0.0 && self.budget_factor <= 1.0,
            "under_attack.budget_factor must be in (0, 1]"
        );
        anyhow::ensure!(
            self.syn_factor > 0.0 && self.syn_factor <= 1.0,
            "under_attack.syn_factor must be in (0, 1]"
        );
        anyhow::ensure!(
            self.default_secs >= 1,
            "under_attack.default_secs must be at least 1"
        );
        if let Some(auto) = &self.auto {
            anyhow::ensure!(
                auto.requests_per_second.is_some() || auto.refused_ratio.is_some(),
                "under_attack.auto needs requests_per_second or refused_ratio"
            );
            if let Some(r) = auto.refused_ratio {
                anyhow::ensure!(
                    r > 0.0 && r <= 1.0,
                    "under_attack.auto.refused_ratio must be in (0, 1]"
                );
            }
            anyhow::ensure!(
                auto.for_secs >= 1,
                "under_attack.auto.for_secs must be at least 1"
            );
        }
        Ok(())
    }
}

/// The automatic trigger's memory between ticks.
#[derive(Default, Debug)]
pub struct Monitor {
    /// Since when the thresholds have been exceeded.
    over_since: Option<u64>,
    /// Since when traffic has been calm.
    calm_since: Option<u64>,
}

impl Monitor {
    /// One observation (requests and refusals per second at `now`): turn
    /// the mode on (`Some(true)`), off (`Some(false)`), or leave it.
    /// `on` says whether the mode is on, `auto` whether the trigger turned
    /// it on (operators' modes are theirs to end).
    pub fn observe(
        &mut self,
        trigger: &AutoTrigger,
        now: u64,
        rps: f64,
        refused_ratio: f64,
        on: bool,
        auto: bool,
    ) -> Option<bool> {
        let over = trigger.requests_per_second.is_some_and(|t| rps >= t)
            || trigger
                .refused_ratio
                .is_some_and(|t| rps >= trigger.min_requests_per_second && refused_ratio >= t);
        if over {
            self.calm_since = None;
            let since = *self.over_since.get_or_insert(now);
            if !on && now.saturating_sub(since) + 1 >= trigger.for_secs {
                return Some(true);
            }
        } else {
            self.over_since = None;
            let since = *self.calm_since.get_or_insert(now);
            if on && auto && now.saturating_sub(since) + 1 >= trigger.calm_secs {
                return Some(false);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trigger() -> AutoTrigger {
        AutoTrigger {
            requests_per_second: Some(1000.0),
            refused_ratio: Some(0.5),
            min_requests_per_second: 50.0,
            for_secs: 3,
            calm_secs: 5,
        }
    }

    #[test]
    fn sustained_load_turns_it_on_and_calm_off() {
        let t = trigger();
        let mut m = Monitor::default();
        assert_eq!(m.observe(&t, 100, 2000.0, 0.0, false, false), None);
        assert_eq!(m.observe(&t, 101, 2000.0, 0.0, false, false), None);
        assert_eq!(m.observe(&t, 102, 2000.0, 0.0, false, false), Some(true));
        // Calm for five seconds, then off.
        for s in 103..107 {
            assert_eq!(m.observe(&t, s, 10.0, 0.0, true, true), None);
        }
        assert_eq!(m.observe(&t, 107, 10.0, 0.0, true, true), Some(false));
    }

    #[test]
    fn refusals_count_only_with_enough_traffic() {
        let t = trigger();
        let mut m = Monitor::default();
        for s in 0..5 {
            assert_eq!(m.observe(&t, s, 10.0, 0.9, false, false), None);
        }
        let mut m = Monitor::default();
        m.observe(&t, 0, 100.0, 0.9, false, false);
        m.observe(&t, 1, 100.0, 0.9, false, false);
        assert_eq!(m.observe(&t, 2, 100.0, 0.9, false, false), Some(true));
    }

    #[test]
    fn a_spike_resets_and_operators_modes_stay() {
        let t = trigger();
        let mut m = Monitor::default();
        m.observe(&t, 0, 2000.0, 0.0, false, false);
        m.observe(&t, 1, 10.0, 0.0, false, false);
        assert_eq!(m.observe(&t, 2, 2000.0, 0.0, false, false), None);
        // A manual mode is not ended by calm.
        let mut m = Monitor::default();
        for s in 0..20 {
            assert_eq!(m.observe(&t, s, 1.0, 0.0, true, false), None);
        }
    }

    #[test]
    fn configurations_are_checked() {
        assert!(UnderAttackConfig::default().validate().is_ok());
        let bad = UnderAttackConfig {
            syn_factor: 0.0,
            ..Default::default()
        };
        assert!(bad.validate().is_err());
        let no_threshold = UnderAttackConfig {
            auto: Some(AutoTrigger {
                requests_per_second: None,
                refused_ratio: None,
                min_requests_per_second: 1.0,
                for_secs: 1,
                calm_secs: 1,
            }),
            ..Default::default()
        };
        assert!(no_threshold.validate().is_err());
    }
}
