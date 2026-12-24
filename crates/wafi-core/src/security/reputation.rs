//! Client reputation: one score per client (an IPv4 address, an IPv6 /64)
//! that signals add to (WAF and rule blocks, rate limits, failed
//! authentication and challenges, refused fingerprints, behaviour
//! detectors) and that halves every `half_life_secs`. The ladder maps
//! scores to responses: a challenge, a rate limit, a throttle in the driver,
//! a ban. Several instances share scores through Redis.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;

use anyhow::{bail, ensure};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use super::ipset::client_key;

/// Points per signal when `[reputation.signals]` does not say.
pub const DEFAULT_SIGNALS: &[(&str, f64)] = &[
    ("waf_block", 5.0),
    ("waf_detect", 1.0),
    ("rule_block", 3.0),
    ("rate_limited", 1.0),
    ("auth_failure", 2.0),
    ("challenge_failed", 3.0),
    ("ja4_refused", 5.0),
    ("client_mismatch", 4.0),
    ("api_violation", 3.0),
    ("antivirus", 10.0),
    ("schema", 2.0),
];

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReputationConfig {
    /// A score halves in this time.
    #[serde(default = "default_half_life")]
    pub half_life_secs: u64,
    /// Clients tracked at most (the lowest scores go first).
    #[serde(default = "default_max_clients")]
    pub max_clients: usize,
    /// Points per signal (added to the defaults); 0 turns one off.
    #[serde(default)]
    pub signals: BTreeMap<String, f64>,
    /// Responses by score, any order.
    #[serde(default)]
    pub ladder: Vec<StepConfig>,
    /// Bans spreading over a network or an autonomous system.
    pub escalation: Option<Escalation>,
    /// Initial score of clients in these `[ip_sets]` (threat intelligence).
    #[serde(default)]
    pub seed_ip_sets: BTreeMap<String, f64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StepAction {
    /// Browsers solve the challenge; other clients get the step's rate
    /// limit (60 a minute when none is set).
    Challenge,
    RateLimit,
    /// New connections per second in the driver, requests per second here.
    Throttle,
    Ban,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepConfig {
    pub score: f64,
    pub action: StepAction,
    pub requests_per_minute: Option<u32>,
    pub connections_per_second: Option<u32>,
    pub requests_per_second: Option<u32>,
    /// How long a throttle or ban lasts.
    pub secs: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Escalation {
    #[serde(default = "default_window")]
    pub window_secs: u64,
    #[serde(default = "default_prefix_v4")]
    pub prefix_v4: u8,
    #[serde(default = "default_prefix_v6")]
    pub prefix_v6: u8,
    /// Bans within one network in `window_secs` that ban the network; 0
    /// turns it off.
    #[serde(default = "default_bans_per_prefix")]
    pub bans_per_prefix: u64,
    #[serde(default = "default_prefix_ban")]
    pub prefix_ban_secs: u64,
    /// Bans within one autonomous system that flag it; 0 turns it off
    /// (needs an ASN database).
    #[serde(default)]
    pub bans_per_asn: u64,
    #[serde(default = "default_asn_action")]
    pub asn_action: super::state::FlagAction,
    #[serde(default = "default_asn_rpm")]
    pub asn_requests_per_minute: u32,
    #[serde(default = "default_prefix_ban")]
    pub asn_secs: u64,
}

fn default_half_life() -> u64 {
    600
}
fn default_max_clients() -> usize {
    1_000_000
}
fn default_window() -> u64 {
    600
}
fn default_prefix_v4() -> u8 {
    24
}
fn default_prefix_v6() -> u8 {
    48
}
fn default_bans_per_prefix() -> u64 {
    5
}
fn default_prefix_ban() -> u64 {
    1_800
}
fn default_asn_action() -> super::state::FlagAction {
    super::state::FlagAction::Challenge
}
fn default_asn_rpm() -> u32 {
    60
}

/// A step of the ladder, compiled.
#[derive(Clone, Debug, PartialEq)]
pub struct Step {
    pub score: f64,
    pub action: StepAction,
    pub requests_per_minute: u32,
    pub connections_per_second: u32,
    pub requests_per_second: u32,
    pub secs: u64,
}

/// `[reputation]`, compiled.
#[derive(Clone, Debug)]
pub struct ReputationPolicy {
    pub half_life_secs: u64,
    pub max_clients: usize,
    pub signals: BTreeMap<String, f64>,
    /// Ascending by score.
    pub ladder: Vec<Step>,
    pub escalation: Option<Escalation>,
    pub seed_ip_sets: BTreeMap<String, f64>,
}

impl ReputationPolicy {
    pub fn compile(
        config: ReputationConfig,
        ip_sets: &dyn Fn(&str) -> bool,
    ) -> anyhow::Result<Self> {
        ensure!(
            config.half_life_secs >= 1,
            "reputation.half_life_secs must be at least 1"
        );
        let mut signals: BTreeMap<String, f64> = DEFAULT_SIGNALS
            .iter()
            .map(|(k, v)| (k.to_string(), *v))
            .collect();
        for (name, points) in config.signals {
            ensure!(
                points.is_finite() && points >= 0.0,
                "reputation.signals.{name}: points must be 0 or more"
            );
            signals.insert(name, points);
        }
        let mut ladder = Vec::new();
        for step in config.ladder {
            ensure!(
                step.score.is_finite() && step.score > 0.0,
                "reputation.ladder: scores must be above 0"
            );
            let secs = step.secs.unwrap_or(match step.action {
                StepAction::Ban => 3_600,
                _ => 600,
            });
            ensure!(secs >= 1, "reputation.ladder: secs must be at least 1");
            let compiled = Step {
                score: step.score,
                action: step.action,
                requests_per_minute: step.requests_per_minute.unwrap_or(60),
                connections_per_second: step.connections_per_second.unwrap_or(2),
                requests_per_second: step.requests_per_second.unwrap_or(2),
                secs,
            };
            if step.action == StepAction::RateLimit && step.requests_per_minute.is_none() {
                bail!("reputation.ladder: a rate_limit step needs requests_per_minute");
            }
            ladder.push(compiled);
        }
        ladder.sort_by(|a, b| a.score.total_cmp(&b.score));
        if ladder.windows(2).any(|w| w[0].score == w[1].score) {
            bail!("reputation.ladder: two steps at the same score");
        }
        if let Some(e) = &config.escalation {
            ensure!(
                (8..=32).contains(&e.prefix_v4),
                "reputation.escalation.prefix_v4 must be 8-32"
            );
            ensure!(
                (16..=64).contains(&e.prefix_v6),
                "reputation.escalation.prefix_v6 must be 16-64"
            );
            ensure!(
                e.window_secs >= 1,
                "reputation.escalation.window_secs must be at least 1"
            );
        }
        for (name, points) in &config.seed_ip_sets {
            ensure!(
                ip_sets(name),
                "reputation.seed_ip_sets: no ip_set named {name}"
            );
            ensure!(
                points.is_finite() && *points >= 0.0,
                "reputation.seed_ip_sets.{name}: points must be 0 or more"
            );
        }
        Ok(Self {
            half_life_secs: config.half_life_secs,
            max_clients: config.max_clients.max(1),
            signals,
            ladder,
            escalation: config.escalation,
            seed_ip_sets: config.seed_ip_sets,
        })
    }

    pub fn points(&self, signal: &str) -> f64 {
        self.signals.get(signal).copied().unwrap_or(0.0)
    }

    /// The highest step a score reaches (within a hundredth of a point:
    /// two signals of 10 reach 20 despite the milliseconds of decay
    /// between them).
    pub fn step(&self, score: f64) -> Option<&Step> {
        self.ladder.iter().rev().find(|s| score + 0.01 >= s.score)
    }

    pub fn half_life_ms(&self) -> u64 {
        self.half_life_secs * 1000
    }
}

/// One signal in a client's recent history.
#[derive(Clone, Debug, Serialize)]
pub struct Signal {
    pub signal: String,
    pub points: f64,
    /// Unix milliseconds.
    pub at: u64,
}

#[derive(Clone, Debug)]
struct Score {
    value: f64,
    /// Unix milliseconds the value was computed at.
    at: u64,
    recent: VecDeque<Signal>,
}

const RECENT: usize = 8;

/// A client's score, for the admin API.
#[derive(Clone, Debug, Serialize)]
pub struct ClientScore {
    pub client: IpAddr,
    pub score: f64,
    pub recent: Vec<Signal>,
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn decayed(value: f64, from_ms: u64, to_ms: u64, half_life_ms: u64) -> f64 {
    if to_ms <= from_ms {
        return value;
    }
    value * 0.5f64.powf((to_ms - from_ms) as f64 / half_life_ms.max(1) as f64)
}

/// The scores this instance knows.
#[derive(Default)]
pub struct Reputation {
    scores: DashMap<IpAddr, Score>,
}

impl Reputation {
    /// The client's score now.
    pub fn current(&self, ip: IpAddr, half_life_ms: u64) -> f64 {
        self.current_at(ip, half_life_ms, now_ms())
    }

    fn current_at(&self, ip: IpAddr, half_life_ms: u64, now: u64) -> f64 {
        self.scores
            .get(&client_key(ip))
            .map_or(0.0, |s| decayed(s.value, s.at, now, half_life_ms))
    }

    /// Record a signal locally; the previous and new scores.
    pub fn add(&self, ip: IpAddr, signal: &str, points: f64, half_life_ms: u64) -> (f64, f64) {
        self.add_at(ip, signal, points, half_life_ms, now_ms())
    }

    fn add_at(
        &self,
        ip: IpAddr,
        signal: &str,
        points: f64,
        half_life_ms: u64,
        now: u64,
    ) -> (f64, f64) {
        let mut entry = self.scores.entry(client_key(ip)).or_insert(Score {
            value: 0.0,
            at: now,
            recent: VecDeque::new(),
        });
        let before = decayed(entry.value, entry.at, now, half_life_ms);
        entry.value = before + points;
        entry.at = now;
        if entry.recent.len() == RECENT {
            entry.recent.pop_front();
        }
        entry.recent.push_back(Signal {
            signal: signal.to_string(),
            points,
            at: now,
        });
        (before, entry.value)
    }

    /// Adopt a value computed elsewhere (Redis, another instance).
    pub fn set(&self, ip: IpAddr, value: f64, at: u64) {
        let mut entry = self.scores.entry(client_key(ip)).or_insert(Score {
            value,
            at,
            recent: VecDeque::new(),
        });
        if at >= entry.at {
            entry.value = value;
            entry.at = at;
        }
    }

    pub fn reset(&self, ip: IpAddr) -> bool {
        self.scores.remove(&client_key(ip)).is_some()
    }

    pub fn len(&self) -> usize {
        self.scores.len()
    }

    pub fn is_empty(&self) -> bool {
        self.scores.is_empty()
    }

    pub fn get(&self, ip: IpAddr, half_life_ms: u64) -> Option<ClientScore> {
        let now = now_ms();
        let score = self.scores.get(&client_key(ip))?;
        Some(ClientScore {
            client: client_key(ip),
            score: decayed(score.value, score.at, now, half_life_ms),
            recent: score.recent.iter().cloned().collect(),
        })
    }

    /// The highest scores.
    pub fn top(&self, n: usize, half_life_ms: u64) -> Vec<ClientScore> {
        let now = now_ms();
        let mut all: Vec<ClientScore> = self
            .scores
            .iter()
            .map(|s| ClientScore {
                client: *s.key(),
                score: decayed(s.value, s.at, now, half_life_ms),
                recent: s.recent.iter().cloned().collect(),
            })
            .collect();
        all.sort_by(|a, b| b.score.total_cmp(&a.score));
        all.truncate(n);
        all
    }

    /// Forget scores that decayed away, then the lowest beyond the cap.
    pub fn sweep(&self, half_life_ms: u64, max_clients: usize) {
        let now = now_ms();
        self.scores
            .retain(|_, s| decayed(s.value, s.at, now, half_life_ms) >= 0.1);
        let excess = self.scores.len().saturating_sub(max_clients);
        if excess > 0 {
            let mut values: Vec<(IpAddr, f64)> = self
                .scores
                .iter()
                .map(|s| (*s.key(), decayed(s.value, s.at, now, half_life_ms)))
                .collect();
            values.sort_by(|a, b| a.1.total_cmp(&b.1));
            for (ip, _) in values.into_iter().take(excess) {
                self.scores.remove(&ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(toml: &str) -> anyhow::Result<ReputationPolicy> {
        ReputationPolicy::compile(toml::from_str(toml)?, &|name| name == "partner")
    }

    #[test]
    fn scores_add_and_halve() {
        let rep = Reputation::default();
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        let half = 600_000;
        assert_eq!(rep.add_at(ip, "waf_block", 5.0, half, 1_000), (0.0, 5.0));
        assert_eq!(rep.add_at(ip, "waf_block", 5.0, half, 1_000), (5.0, 10.0));
        // One half-life later: half; two: a quarter.
        assert!((rep.current_at(ip, half, 601_000) - 5.0).abs() < 1e-9);
        assert!((rep.current_at(ip, half, 1_201_000) - 2.5).abs() < 1e-9);
        // IPv6 clients by /64.
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::2".parse().unwrap();
        rep.add_at(a, "rule_block", 3.0, half, 1_000);
        assert!((rep.current_at(b, half, 1_000) - 3.0).abs() < 1e-9);
        // History keeps the last eight signals.
        for _ in 0..10 {
            rep.add(ip, "rate_limited", 1.0, half);
        }
        assert_eq!(rep.get(ip, half).unwrap().recent.len(), 8);
        assert!(rep.reset(ip));
        assert_eq!(rep.current(ip, half), 0.0);
    }

    #[test]
    fn sweep_drops_decayed_and_caps() {
        let rep = Reputation::default();
        // A minute old with a one-second half-life: decayed away.
        rep.add_at(
            "198.51.100.1".parse().unwrap(),
            "x",
            1.0,
            1_000,
            now_ms() - 60_000,
        );
        rep.add("198.51.100.2".parse().unwrap(), "x", 5.0, 1_000);
        rep.add("198.51.100.3".parse().unwrap(), "x", 9.0, 1_000);
        rep.sweep(1_000, 10);
        assert_eq!(rep.len(), 2);
        // Over the cap, the lowest go first.
        rep.sweep(600_000, 1);
        let top = rep.top(5, 600_000);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].client, "198.51.100.3".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn the_ladder_picks_the_highest_step_reached() {
        let p = policy(
            r#"
            [signals]
            waf_block = 7
            [[ladder]]
            score = 80
            action = "ban"
            [[ladder]]
            score = 10
            action = "challenge"
            [[ladder]]
            score = 40
            action = "throttle"
            connections_per_second = 3
            "#,
        )
        .unwrap();
        assert_eq!(p.points("waf_block"), 7.0);
        assert_eq!(p.points("rule_block"), 3.0);
        assert_eq!(p.points("unknown"), 0.0);
        assert!(p.step(9.9).is_none());
        assert_eq!(p.step(10.0).unwrap().action, StepAction::Challenge);
        let throttle = p.step(79.0).unwrap();
        assert_eq!(throttle.action, StepAction::Throttle);
        assert_eq!(throttle.connections_per_second, 3);
        assert_eq!(p.step(1e9).unwrap().action, StepAction::Ban);
        assert_eq!(p.step(1e9).unwrap().secs, 3_600);
    }

    #[test]
    fn bad_configurations_are_refused() {
        assert!(policy("half_life_secs = 0").is_err());
        assert!(policy("[signals]\nwaf_block = -1").is_err());
        assert!(policy("[[ladder]]\nscore = 5\naction = \"rate_limit\"").is_err());
        assert!(policy(
            "[[ladder]]\nscore = 5\naction = \"ban\"\n[[ladder]]\nscore = 5\naction = \"challenge\""
        )
        .is_err());
        assert!(policy("[escalation]\nprefix_v4 = 4").is_err());
        assert!(policy("[seed_ip_sets]\nnope = 10").is_err());
        assert!(policy("[seed_ip_sets]\npartner = 10").is_ok());
    }
}
