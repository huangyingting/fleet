//! Behaviour detectors (`[[behavior]]`): what a client does over a window,
//! judged from the responses it gets — failed logins (credential stuffing),
//! bursts of 404s (enumeration), many distinct paths (scraping), 401/403
//! storms. A detector that fires adds its points to the client's reputation
//! (signal `behavior:<name>`) and writes an audit event.

use std::collections::HashSet;
use std::net::IpAddr;

use anyhow::ensure;
use dashmap::DashMap;
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BehaviorConfig {
    pub name: String,
    /// Paths (exact, or a prefix ending in `*`); any when empty.
    #[serde(default)]
    pub path: Vec<String>,
    /// Methods; any when empty.
    #[serde(default)]
    pub method: Vec<String>,
    /// Response statuses that count; any when empty.
    #[serde(default)]
    pub status: Vec<u16>,
    /// Matching responses in `window_secs` that fire the detector...
    pub threshold: Option<u64>,
    /// ...or distinct paths requested in `window_secs`.
    pub distinct_paths: Option<u64>,
    #[serde(default = "default_window")]
    pub window_secs: u64,
    /// Reputation points when it fires.
    #[serde(default = "default_points")]
    pub points: f64,
}

fn default_window() -> u64 {
    60
}
fn default_points() -> f64 {
    10.0
}

#[derive(Clone, Debug)]
enum PathPattern {
    Exact(String),
    Prefix(String),
}

/// A compiled detector.
#[derive(Clone, Debug)]
pub struct Detector {
    pub name: String,
    paths: Vec<PathPattern>,
    methods: Vec<String>,
    statuses: Vec<u16>,
    pub threshold: Option<u64>,
    pub distinct_paths: Option<u64>,
    pub window_secs: u64,
    pub points: f64,
    /// The reputation signal it gives.
    pub signal: String,
}

impl Detector {
    pub fn compile(config: BehaviorConfig) -> anyhow::Result<Self> {
        ensure!(
            !config.name.is_empty()
                && config
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "behavior: a name of letters, digits, _ and - (got {:?})",
            config.name
        );
        ensure!(
            config.threshold.is_some() != config.distinct_paths.is_some(),
            "behavior {}: one of threshold or distinct_paths",
            config.name
        );
        ensure!(
            config.threshold.is_none_or(|t| t >= 1) && config.distinct_paths.is_none_or(|d| d >= 1),
            "behavior {}: thresholds must be at least 1",
            config.name
        );
        ensure!(
            config.window_secs >= 1,
            "behavior {}: window_secs must be at least 1",
            config.name
        );
        ensure!(
            config.points.is_finite() && config.points >= 0.0,
            "behavior {}: points must be 0 or more",
            config.name
        );
        let paths = config
            .path
            .iter()
            .map(|p| match p.strip_suffix('*') {
                Some(prefix) => PathPattern::Prefix(prefix.to_string()),
                None => PathPattern::Exact(p.clone()),
            })
            .collect();
        Ok(Self {
            signal: format!("behavior:{}", config.name),
            name: config.name,
            paths,
            methods: config
                .method
                .iter()
                .map(|m| m.to_ascii_uppercase())
                .collect(),
            statuses: config.status,
            threshold: config.threshold,
            distinct_paths: config.distinct_paths,
            window_secs: config.window_secs,
            points: config.points,
        })
    }

    /// Whether a response counts for this detector.
    pub fn matches(&self, method: &str, path: &str, status: u16) -> bool {
        (self.statuses.is_empty() || self.statuses.contains(&status))
            && (self.methods.is_empty() || self.methods.iter().any(|m| m == method))
            && (self.paths.is_empty()
                || self.paths.iter().any(|p| match p {
                    PathPattern::Exact(e) => e == path,
                    PathPattern::Prefix(prefix) => path.starts_with(prefix.as_str()),
                }))
    }
}

struct Seen {
    /// Unix second the window ends.
    end: u64,
    paths: HashSet<u64>,
}

/// Distinct paths per client and detector (this instance).
#[derive(Default)]
pub struct DistinctPaths {
    seen: DashMap<(String, IpAddr), Seen>,
}

impl DistinctPaths {
    /// Count a path; the number of distinct paths in the window (capped
    /// just past `limit`, which is all a detector needs to know).
    pub fn add(
        &self,
        detector: &str,
        client: IpAddr,
        path: &str,
        window: u64,
        limit: u64,
        now: u64,
    ) -> u64 {
        use std::hash::BuildHasher;
        // A fixed key per process is enough to count distinct paths.
        static KEY: std::sync::OnceLock<std::collections::hash_map::RandomState> =
            std::sync::OnceLock::new();
        let hash = KEY
            .get_or_init(std::collections::hash_map::RandomState::new)
            .hash_one(path);
        let mut entry = self
            .seen
            .entry((detector.to_string(), client))
            .or_insert(Seen {
                end: 0,
                paths: HashSet::new(),
            });
        if now >= entry.end {
            entry.end = (now / window.max(1) + 1) * window.max(1);
            entry.paths.clear();
        }
        if (entry.paths.len() as u64) <= limit {
            entry.paths.insert(hash);
        }
        entry.paths.len() as u64
    }

    pub fn sweep(&self, now: u64) {
        self.seen.retain(|_, s| s.end > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detector(toml: &str) -> anyhow::Result<Detector> {
        Detector::compile(toml::from_str(toml)?)
    }

    #[test]
    fn detectors_match_on_path_method_and_status() {
        let d = detector(
            r#"
            name = "credential_stuffing"
            path = ["/login", "/api/auth/*"]
            method = ["post"]
            status = [401, 403]
            threshold = 10
            "#,
        )
        .unwrap();
        assert_eq!(d.signal, "behavior:credential_stuffing");
        assert!(d.matches("POST", "/login", 401));
        assert!(d.matches("POST", "/api/auth/token", 403));
        assert!(!d.matches("GET", "/login", 401));
        assert!(!d.matches("POST", "/login", 200));
        assert!(!d.matches("POST", "/logins", 401));
        let any = detector("name = \"enum\"\nstatus = [404]\nthreshold = 30").unwrap();
        assert!(any.matches("GET", "/anything", 404));
    }

    #[test]
    fn bad_detectors_are_refused() {
        assert!(detector("name = \"x y\"\nthreshold = 1").is_err());
        assert!(detector("name = \"x\"").is_err());
        assert!(detector("name = \"x\"\nthreshold = 1\ndistinct_paths = 2").is_err());
        assert!(detector("name = \"x\"\nthreshold = 0").is_err());
        assert!(detector("name = \"x\"\nthreshold = 1\npoints = -1").is_err());
    }

    #[test]
    fn distinct_paths_per_window() {
        let seen = DistinctPaths::default();
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(seen.add("s", ip, "/a", 60, 3, 120), 1);
        assert_eq!(seen.add("s", ip, "/a", 60, 3, 121), 1);
        assert_eq!(seen.add("s", ip, "/b", 60, 3, 122), 2);
        assert_eq!(seen.add("s", ip, "/c", 60, 3, 123), 3);
        assert_eq!(seen.add("s", ip, "/d", 60, 3, 124), 4);
        // Capped just past the limit.
        assert_eq!(seen.add("s", ip, "/e", 60, 3, 125), 4);
        // A new window starts over.
        assert_eq!(seen.add("s", ip, "/a", 60, 3, 180), 1);
        seen.sweep(500);
        assert!(seen.seen.is_empty());
    }
}
