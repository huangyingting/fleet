//! Security layer in front of routing: address bans, request rules (IP sets,
//! geography, paths, headers, rate limits), automatic bans, per-site CRS
//! tuning and a security audit log. The policy file and WAF rules reload
//! while the gateway runs.

pub mod antivirus;
pub mod audit;
pub mod behavior;
pub mod bots;
pub mod challenge;
pub mod consistency;
pub mod counter;
pub mod distribution;
pub mod export;
pub mod feeds;
pub mod geo;
pub mod ipset;
pub mod ja4;
mod mmdb;
pub mod patches;
pub mod policy;
pub mod reputation;
pub mod rule_stats;
pub mod shared;
pub mod state;
pub mod under_attack;
pub mod volumetric;
pub mod waf_tuning;

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::Context;
use arc_swap::{ArcSwap, ArcSwapOption};
use http::{HeaderMap, HeaderName};

use self::audit::{AuditLog, SecurityEvent};
use self::bots::{Dns, DnsChecks};
use self::challenge::Challenger;
use self::feeds::Feeds;
use self::geo::GeoInfo;
use self::ipset::IpSet;
use self::ja4::Ja4Registry;
use self::policy::{Action, Facts, Policy, PolicyFile};
use self::state::State;
use crate::config::Config;
use crate::metrics::Metrics;
use crate::waf::Waf;

/// What the edge learned about a request, available to later stages as a
/// request extension.
#[derive(Clone, Debug)]
pub struct RequestContext {
    pub request_id: String,
    pub ip: IpAddr,
    pub geo: GeoInfo,
    pub host: String,
    pub site: Option<String>,
    /// An allow rule matched: no WAF inspection.
    pub skip_waf: bool,
    /// JA4 fingerprint of the TLS connection.
    pub ja4: Option<Arc<str>>,
    /// HTTP/2 fingerprint of the connection (when the policy uses it).
    pub h2: Option<Arc<str>>,
    /// The request's trace (tracing on).
    pub trace_id: Option<String>,
}

impl Default for RequestContext {
    fn default() -> Self {
        Self {
            request_id: String::new(),
            ip: IpAddr::from([0, 0, 0, 0]),
            geo: GeoInfo::default(),
            host: String::new(),
            site: None,
            skip_waf: false,
            ja4: None,
            h2: None,
            trace_id: None,
        }
    }
}

/// A request the security layer refuses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Denial {
    pub status: u16,
    /// rule | ban | origin | waf | ip_rate
    pub source: &'static str,
    pub rule: Option<String>,
    /// block | rate_limit | ban
    pub action: &'static str,
    pub retry_after: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Pass {
        skip_waf: bool,
    },
    Deny(Denial),
    /// Serve the browser challenge (the request has no valid clearance).
    Challenge {
        rule: String,
    },
}

/// Rule matches recorded without a decision (log actions, dry runs).
/// (rule, action, source).
pub type Notes = Vec<(String, &'static str, &'static str)>;

/// Resolves the real client behind trusted proxies.
pub struct ClientIp {
    pub(crate) trusted: IpSet,
    header: HeaderName,
    required: Option<(HeaderName, Vec<String>)>,
}

impl ClientIp {
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        let edge = &config.edge;
        let mut entries: Vec<&str> = edge.trusted_proxies.iter().map(String::as_str).collect();
        if config.trust_loopback_forwarded_for {
            entries.extend(["127.0.0.0/8", "::1"]);
        }
        let trusted = IpSet::parse(entries).context("edge.trusted_proxies")?;
        let header = HeaderName::try_from(edge.client_ip_header.to_ascii_lowercase())
            .context("edge.client_ip_header")?;
        let required = edge
            .require_header
            .as_ref()
            .map(|r| {
                Ok::<_, anyhow::Error>((
                    HeaderName::try_from(r.name.to_ascii_lowercase())
                        .context("edge.require_header.name")?,
                    r.values.clone(),
                ))
            })
            .transpose()?;
        Ok(Self {
            trusted,
            header,
            required,
        })
    }

    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        self.trusted.contains(ip)
    }

    /// The client address: the peer, or for trusted peers the right-most
    /// untrusted address in the client IP header (proxies append to it).
    /// Walks strictly right-to-left so client-injected garbage on the left
    /// (`X-Forwarded-For: invalid, 203.0.113.50`) never causes a fallback to
    /// the trusted proxy's internal IP.
    pub fn resolve(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        let peer_ip = peer.ip().to_canonical();
        if !self.trusted.contains(peer_ip) {
            return peer_ip;
        }
        let values: Vec<&http::HeaderValue> = headers.get_all(&self.header).iter().collect();
        let mut last_valid: Option<IpAddr> = None;
        'walk: for value in values.into_iter().rev() {
            let Ok(text) = value.to_str() else {
                break 'walk;
            };
            for entry in text.rsplit(',') {
                let entry = entry.trim();
                // Tolerate "ip:port" and "[v6]:port".
                let ip = entry
                    .parse::<IpAddr>()
                    .ok()
                    .or_else(|| entry.parse::<SocketAddr>().ok().map(|s| s.ip()));
                match ip {
                    Some(ip) => {
                        let ip = ip.to_canonical();
                        if !self.trusted.contains(ip) {
                            return ip;
                        }
                        last_valid = Some(ip);
                    }
                    None => break 'walk,
                }
            }
        }
        last_valid.unwrap_or(peer_ip)
    }

    /// False when `require_header` is configured and the request lacks it.
    pub fn origin_ok(&self, headers: &HeaderMap) -> bool {
        match &self.required {
            None => true,
            Some((name, values)) => headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| values.iter().any(|allowed| allowed == v)),
        }
    }
}

/// Modification times of the files a policy depends on.
type Fingerprint = Vec<(PathBuf, Option<SystemTime>, u64)>;

fn fingerprint(paths: &[PathBuf]) -> Fingerprint {
    paths
        .iter()
        .map(|p| {
            let meta = std::fs::metadata(p).ok();
            (
                p.clone(),
                meta.as_ref().and_then(|m| m.modified().ok()),
                meta.map_or(0, |m| m.len()),
            )
        })
        .collect()
}

struct Loaded {
    policy: Policy,
    tuning: String,
    waf: Option<Option<Waf>>,
    fingerprint: Fingerprint,
    trusted_refs: Option<policy::TrustedPolicyRefs>,
    from_api: bool,
}

/// Persisted provenance of an API-distributed policy written over `policy_file`,
/// preserving the original disk-trusted references and the API-written SHA-256
/// across process restarts so API-submitted policies are never promoted into
/// host-trusted references upon restart.
#[derive(serde::Serialize, serde::Deserialize)]
struct PolicyProvenance {
    api_policy_sha256: [u8; 32],
    trusted_refs: policy::TrustedPolicyRefs,
}

fn provenance_path(config: &Config) -> Option<PathBuf> {
    let policy_file = config.security.policy_file.as_ref()?;
    match &config.security.state_dir {
        Some(dir) => Some(dir.join("policy-provenance.json")),
        None => Some(PathBuf::from(format!(
            "{}.provenance.json",
            policy_file.display()
        ))),
    }
}

fn load_provenance(path: Option<&PathBuf>) -> Option<PolicyProvenance> {
    let path = path?;
    let raw = std::fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn save_provenance(path: Option<&PathBuf>, prov: &PolicyProvenance) -> anyhow::Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let bytes = serde_json::to_vec(prov)?;
    wafi_common::util::atomic_write(path, &bytes, 0o640)
        .with_context(|| format!("writing {}", path.display()))
}

fn clear_provenance(path: Option<&PathBuf>) {
    if let Some(path) = path {
        let _ = std::fs::remove_file(path);
    }
}

pub struct Security {
    config: Arc<Config>,
    pub policy: ArcSwap<Policy>,
    waf: ArcSwapOption<Waf>,
    tuning: Mutex<String>,
    fingerprint: Mutex<Fingerprint>,
    /// Host-trusted local file paths, secret-bearing feeds, and endpoints
    /// loaded from local disk (never expanded by HTTP policy APIs).
    trusted_refs: Mutex<policy::TrustedPolicyRefs>,
    /// SHA-256 of the last policy text written by `apply_version()` so the
    /// subsequent reload/file-watch (and process restarts via `provenance_file`)
    /// do not treat API-written URLs as host-local.
    last_api_policy_hash: Mutex<Option<[u8; 32]>>,
    provenance_file: Option<PathBuf>,
    reload_lock: tokio::sync::Mutex<()>,
    pub feeds: Feeds,
    pub state: State,
    pub audit: AuditLog,
    pub client_ip: ClientIp,
    pub challenger: Challenger,
    /// JA4 fingerprints of open TLS connections.
    pub ja4: Ja4Registry,
    /// Client reputation scores.
    pub reputation: reputation::Reputation,
    /// Distinct paths per client, for behaviour detectors.
    distinct: behavior::DistinctPaths,
    /// Published policy versions (with a policy file).
    pub distribution: Option<distribution::Distribution>,
    /// Rule hits, for tuning false positives.
    pub rule_stats: rule_stats::RuleStats,
    /// Virtual patches in force, and where they are kept.
    pub patches: ArcSwap<patches::PatchSet>,
    pub patch_store: patches::PatchStore,
    /// Requests guarded and refused, for the under-attack trigger (per
    /// thread: every request adds to it).
    pub requests: counter::Sharded,
    pub refusals: counter::Sharded,
    dns: ArcSwap<DnsChecks>,
    metrics: SecurityMetrics,
}

/// Where other deployments read this one's threat intelligence.
pub const INTEL_PATH: &str = "/.wafi/intel";

/// What a request shows the enforcement checks (`Security::enforce`).
pub struct Client<'a> {
    pub ip: IpAddr,
    pub asn: Option<u32>,
    pub headers: &'a HeaderMap,
    /// The request is a browser's page load (it can solve a challenge).
    pub browser: bool,
}

/// Whether a request is a browser loading a page: the challenge is a page,
/// so only such requests can be sent to it.
pub fn is_browser_navigation(headers: &HeaderMap) -> bool {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    match header("sec-fetch-mode") {
        Some(mode) => mode == "navigate",
        None => header("accept").is_some_and(|a| a.contains("text/html")),
    }
}

#[derive(Clone)]
struct SecurityMetrics {
    decisions: wafi_common::metrics::IntCounterVec,
    rule_matches: wafi_common::metrics::IntCounterVec,
    reloads: wafi_common::metrics::IntCounterVec,
    signals: wafi_common::metrics::IntCounterVec,
    clients: wafi_common::metrics::IntGauge,
    enforcement: wafi_common::metrics::IntCounterVec,
    entries: wafi_common::metrics::IntGaugeVec,
    under_attack: wafi_common::metrics::IntGauge,
    nic_rx_bits: wafi_common::metrics::IntGauge,
    nic_rx_packets: wafi_common::metrics::IntGauge,
    nic_rx_dropped: wafi_common::metrics::IntGauge,
    nic_utilization: wafi_common::metrics::IntGauge,
}

impl Security {
    pub fn new(config: &Config, metrics: &Metrics) -> anyhow::Result<Self> {
        let config = Arc::new(config.clone());
        let state_dir = config.security.state_dir.clone();
        let feeds = Feeds::new(state_dir.clone());
        // Virtual patches kept here (with Redis they arrive with the sync).
        let patch_file = state_dir.as_ref().map(|d| d.join("patches.json"));
        let local_patches: Vec<patches::Patch> = match &config.security.redis {
            Some(_) => Vec::new(),
            None => patch_file
                .as_ref()
                .and_then(|p| std::fs::read(p).ok())
                .and_then(|raw| serde_json::from_slice(&raw).ok())
                .unwrap_or_default(),
        };
        let patch_set = patches::PatchSet::compile(local_patches, &config, state::now())?;
        let provenance_file = provenance_path(&config);
        let saved_prov = load_provenance(provenance_file.as_ref());
        let loaded = Self::load(
            &config,
            &feeds,
            None,
            true,
            &patch_set.seclang,
            saved_prov.as_ref().map(|p| &p.trusted_refs),
            saved_prov.as_ref().map(|p| p.api_policy_sha256),
        )?;
        let (initial_trusted_refs, initial_api_hash) = if loaded.from_api {
            let prov = saved_prov.expect("from_api requires matching saved provenance");
            (prov.trusted_refs, Some(prov.api_policy_sha256))
        } else {
            if saved_prov.is_some() {
                clear_provenance(provenance_file.as_ref());
            }
            (loaded.trusted_refs.unwrap_or_default(), None)
        };
        let shared = config
            .security
            .redis
            .clone()
            .map(|r| shared::Shared::new(r, metrics.redis_errors.clone()).map(Arc::new))
            .transpose()?;
        let distribution = config.security.policy_file.clone().and_then(|file| {
            distribution::Distribution::new(
                file,
                state_dir.as_deref(),
                shared.clone(),
                config.security.policy_channel,
            )
        });
        let audit = AuditLog::spawn(
            config.security.audit_log.clone(),
            export::Exporters::spawn(&config.security.exporters, metrics)?,
            metrics.audit_dropped.clone(),
        )?;
        let security = Self {
            client_ip: ClientIp::from_config(&config)?,
            challenger: Challenger::open(state_dir.as_deref())?,
            ja4: Ja4Registry::default(),
            reputation: reputation::Reputation::default(),
            distinct: behavior::DistinctPaths::default(),
            distribution,
            rule_stats: rule_stats::RuleStats::default(),
            patches: ArcSwap::from_pointee(patch_set),
            patch_store: match &shared {
                Some(shared) => patches::PatchStore::Redis(shared.clone()),
                None => patches::PatchStore::Local(patch_file),
            },
            requests: counter::Sharded::default(),
            refusals: counter::Sharded::default(),
            dns: ArcSwap::from_pointee(DnsChecks::new(Dns::system())),
            policy: ArcSwap::from_pointee(loaded.policy),
            waf: ArcSwapOption::new(loaded.waf.flatten().map(Arc::new)),
            tuning: Mutex::new(loaded.tuning),
            fingerprint: Mutex::new(loaded.fingerprint),
            trusted_refs: Mutex::new(initial_trusted_refs),
            last_api_policy_hash: Mutex::new(initial_api_hash),
            provenance_file,
            reload_lock: tokio::sync::Mutex::new(()),
            feeds,
            state: State::with_shared(state_dir.map(|d| d.join("bans.json")), shared.clone()),
            audit,
            metrics: SecurityMetrics {
                decisions: metrics.security_decisions.clone(),
                rule_matches: metrics.security_rule_matches.clone(),
                reloads: metrics.security_reloads.clone(),
                signals: metrics.reputation_signals.clone(),
                clients: metrics.reputation_clients.clone(),
                enforcement: metrics.enforcement.clone(),
                entries: metrics.enforcement_entries.clone(),
                under_attack: metrics.under_attack.clone(),
                nic_rx_bits: metrics.nic_rx_bits.clone(),
                nic_rx_packets: metrics.nic_rx_packets.clone(),
                nic_rx_dropped: metrics.nic_rx_dropped.clone(),
                nic_utilization: metrics.nic_utilization.clone(),
            },
            config,
        };
        *security.state.syn_factor.lock().unwrap() = security.policy.load().under_attack.syn_factor;
        Ok(security)
    }

    /// Read and compile the policy; load the WAF when its tuning changed
    /// (`previous` is the tuning in use) or when forced.
    fn load(
        config: &Config,
        feeds: &Feeds,
        previous: Option<&str>,
        force_waf: bool,
        patches: &str,
        trusted_refs: Option<&policy::TrustedPolicyRefs>,
        last_api_hash: Option<[u8; 32]>,
    ) -> anyhow::Result<Loaded> {
        use sha2::Digest;

        let mut paths = Vec::new();
        let (file, from_api) = match &config.security.policy_file {
            Some(path) => {
                paths.push(path.clone());
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading {}", path.display()))?;
                let digest: [u8; 32] = sha2::Sha256::digest(text.as_bytes()).into();
                let from_api = last_api_hash == Some(digest);
                let parsed =
                    Policy::parse(&text).with_context(|| format!("parsing {}", path.display()))?;
                (parsed, from_api)
            }
            None => (PolicyFile::default(), false),
        };
        let new_trusted_refs = if from_api {
            None
        } else {
            Some(file.extract_trusted_refs())
        };
        let trusted_feed_urls = if from_api {
            trusted_refs.map(|r| &r.feed_urls)
        } else {
            None
        };
        let policy = Policy::compile_with_trusted_feeds(file, feeds, config, trusted_feed_urls)?;
        let mut tuning = waf_tuning::generate(config, &policy.waf)?;
        tuning.push_str(&waf_tuning::response_directives(&policy));
        tuning.push_str(patches);
        let waf = match &config.waf {
            Some(waf_config) if force_waf || previous != Some(tuning.as_str()) => {
                Some(Waf::load_with(waf_config, &tuning).context("loading WAF rules")?)
            }
            _ => None,
        };
        paths.extend(policy.watched.iter().cloned());
        Ok(Loaded {
            fingerprint: fingerprint(&paths),
            policy,
            tuning,
            waf,
            trusted_refs: new_trusted_refs,
            from_api,
        })
    }

    /// Compile the policy and load the tuned WAF without starting anything
    /// (`wafi-gateway check`).
    pub fn check(config: &Config) -> anyhow::Result<(Policy, Option<Waf>)> {
        let feeds = Feeds::new(None);
        let loaded = Self::load(config, &feeds, None, true, "", None, None)?;
        Ok((loaded.policy, loaded.waf.flatten()))
    }

    /// Reload the policy (and the WAF when its tuning changed or `force_waf`).
    /// On error everything stays as it was.
    pub async fn reload(self: &Arc<Self>, force_waf: bool) -> anyhow::Result<()> {
        let _guard = self.reload_lock.lock().await;
        self.reload_locked(force_waf).await
    }

    /// Internal reload helper; caller MUST hold `self.reload_lock`.
    async fn reload_locked(self: &Arc<Self>, force_waf: bool) -> anyhow::Result<()> {
        let this = self.clone();
        let previous = self.tuning.lock().unwrap().clone();
        let trusted_snapshot = self.trusted_refs.lock().unwrap().clone();
        let last_api_hash = *self.last_api_policy_hash.lock().unwrap();
        let result = tokio::task::spawn_blocking(move || {
            let patches = this.patches.load().seclang.clone();
            Self::load(
                &this.config,
                &this.feeds,
                Some(&previous),
                force_waf,
                &patches,
                Some(&trusted_snapshot),
                last_api_hash,
            )
        })
        .await
        .context("reload task failed")?;
        match result {
            Ok(loaded) => {
                let rules = loaded.policy.rules.len();
                *self.state.syn_factor.lock().unwrap() = loaded.policy.under_attack.syn_factor;
                self.feeds.retain(&loaded.policy.feed_urls);
                self.policy.store(Arc::new(loaded.policy));
                if let Some(waf) = loaded.waf {
                    self.waf.store(waf.map(Arc::new));
                    tracing::info!("WAF rules reloaded");
                }
                if let Some(refs) = loaded.trusted_refs {
                    *self.trusted_refs.lock().unwrap() = refs;
                }
                if !loaded.from_api {
                    *self.last_api_policy_hash.lock().unwrap() = None;
                    clear_provenance(self.provenance_file.as_ref());
                }
                *self.tuning.lock().unwrap() = loaded.tuning;
                *self.fingerprint.lock().unwrap() = loaded.fingerprint;
                self.metrics.reloads.with_label_values(&["ok"]).inc();
                tracing::info!(rules, "security policy loaded");
                Ok(())
            }
            Err(e) => {
                // Do not retry the same broken files every tick.
                let mut paths = vec![];
                paths.extend(self.config.security.policy_file.iter().cloned());
                paths.extend(self.policy.load().watched.iter().cloned());
                *self.fingerprint.lock().unwrap() = fingerprint(&paths);
                self.metrics.reloads.with_label_values(&["error"]).inc();
                tracing::error!(error = %format!("{e:#}"), "security policy reload failed; keeping the previous policy");
                Err(e)
            }
        }
    }

    pub fn waf(&self) -> Option<Arc<Waf>> {
        self.waf.load_full()
    }

    /// DNS checks (bot verification, blocklists) for a request.
    pub fn lookups(&self) -> bots::Lookups {
        bots::Lookups::new(self.dns.load_full())
    }

    /// Replace the resolver used for bot verification and blocklists.
    pub fn set_dns(&self, dns: Dns) {
        self.dns.store(Arc::new(DnsChecks::new(dns)));
    }

    /// Background work: reload on file changes, refresh feeds, expire state,
    /// persist enforcement, watch for attacks.
    pub fn spawn_tasks(self: &Arc<Self>, client: wafi_http::client::Client) {
        if self.state.shared.is_some() {
            self.spawn_sync();
        }
        let this = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(2));
            let mut n: u64 = 0;
            loop {
                tick.tick().await;
                n += 1;
                let paths: Vec<PathBuf> = this
                    .fingerprint
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|f| f.0.clone())
                    .collect();
                let current = tokio::task::spawn_blocking(move || fingerprint(&paths))
                    .await
                    .unwrap_or_default();
                if current != *this.fingerprint.lock().unwrap() {
                    tracing::info!("security policy files changed; reloading");
                    let _ = this.reload(false).await;
                }
                if n.is_multiple_of(5) {
                    this.dns.load().sweep();
                    this.state.sweep();
                    this.state.persist().await;
                    if let Some(rep) = &this.policy.load().reputation {
                        this.reputation.sweep(rep.half_life_ms(), rep.max_clients);
                    }
                    this.distinct.sweep(state::now());
                    let now = state::now();
                    if this.patches.load().patches.iter().any(|p| !p.live(now)) {
                        this.refresh_patches().await;
                    }
                    this.gauges();
                }
                if n % 15 == 1 {
                    this.feeds.refresh_due(&client).await;
                }
            }
        });
        let this = self.clone();
        tokio::spawn(async move { this.watch_attacks().await });
        if let Some(config) = self.config.volumetric.clone() {
            let this = self.clone();
            tokio::spawn(async move { this.watch_link(config).await });
        }
        if self.distribution.is_some() {
            let this = self.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(30));
                loop {
                    tick.tick().await;
                    this.sync_policy().await;
                }
            });
        }
    }

    /// Read the patches again (from Redis, or this instance's file) and
    /// put them in force; the WAF is reloaded when SecLang patches changed.
    pub async fn refresh_patches(self: &Arc<Self>) {
        let all = match self.patch_store.load().await {
            Ok(all) => all,
            Err(e) => {
                tracing::warn!(error = %format!("{e:#}"), "virtual patches unavailable");
                return;
            }
        };
        let set = match patches::PatchSet::compile(all, &self.config, state::now()) {
            Ok(set) => set,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "virtual patches not applied");
                return;
            }
        };
        let waf_changed = set.seclang != self.patches.load().seclang;
        let count = set.patches.len();
        self.patches.store(Arc::new(set));
        tracing::info!(patches = count, "virtual patches in force");
        if waf_changed {
            let _ = self.reload(false).await;
        }
    }

    /// Check a patch with the others: its conditions, and for SecLang, that
    /// the WAF loads with it.
    pub async fn validate_patch(&self, patch: &patches::Patch) -> anyhow::Result<()> {
        patch.validate()?;
        let mut all = self.patches.load().patches.clone();
        all.retain(|p| p.id != patch.id);
        all.push(patch.clone());
        let set = patches::PatchSet::compile(all, &self.config, state::now())?;
        if patch.seclang.is_some()
            && let Some(waf) = self.config.waf.clone()
        {
            let policy = self.policy.load_full();
            let config = self.config.clone();
            tokio::task::spawn_blocking(move || {
                let mut tuning = waf_tuning::generate(&config, &policy.waf)?;
                tuning.push_str(&waf_tuning::response_directives(&policy));
                tuning.push_str(&set.seclang);
                Waf::load_with(&waf, &tuning).context("loading WAF rules with the patch")
            })
            .await
            .context("validation task failed")??;
        }
        Ok(())
    }

    /// Check a policy text submitted via HTTP API the way a reload would
    /// (rules, IP lists, geo databases, the WAF with its tuning), without
    /// touching anything — rejecting any new/altered host filesystem paths,
    /// redirected token files, or private/internal SSRF feed URLs.
    pub async fn validate_policy(&self, text: &str) -> anyhow::Result<()> {
        let config = self.config.clone();
        let text = text.to_string();
        let trusted = self.trusted_refs.lock().unwrap().clone();
        tokio::task::spawn_blocking(move || {
            let file = Policy::parse(&text)?;
            file.validate_remote_submission(&trusted)?;
            let policy = Policy::compile_with_trusted_feeds(
                file,
                &Feeds::new(None),
                &config,
                Some(&trusted.feed_urls),
            )?;
            let mut tuning = waf_tuning::generate(&config, &policy.waf)?;
            tuning.push_str(&waf_tuning::response_directives(&policy));
            if let Some(waf) = &config.waf {
                Waf::load_with(waf, &tuning).context("loading WAF rules")?;
            }
            Ok(())
        })
        .await
        .context("validation task failed")?
    }

    /// Apply a published version here: validated, provenance persisted, written
    /// over the policy file, and reloaded under `reload_lock`; reported either way.
    pub async fn apply_version(self: &Arc<Self>, version: u64) -> anyhow::Result<()> {
        use sha2::Digest;

        let distribution = self
            .distribution
            .as_ref()
            .context("no policy file to distribute to")?;
        let result = async {
            let found = distribution
                .get(version)
                .await?
                .with_context(|| format!("no policy version {version}"))?;
            let text = found.text.context("the version has no text")?;
            let _guard = self.reload_lock.lock().await;
            self.validate_policy(&text).await?;
            let digest: [u8; 32] = sha2::Sha256::digest(text.as_bytes()).into();
            let trusted_snapshot = self.trusted_refs.lock().unwrap().clone();
            let prov = PolicyProvenance {
                api_policy_sha256: digest,
                trusted_refs: trusted_snapshot,
            };
            save_provenance(self.provenance_file.as_ref(), &prov)?;
            let prev_hash = *self.last_api_policy_hash.lock().unwrap();
            *self.last_api_policy_hash.lock().unwrap() = Some(digest);
            if let Err(e) = distribution.write(&text) {
                *self.last_api_policy_hash.lock().unwrap() = prev_hash;
                return Err(e);
            }
            self.reload_locked(false).await
        }
        .await;
        match &result {
            Ok(()) => tracing::info!(version, "policy version applied"),
            Err(e) => {
                tracing::error!(version, error = %format!("{e:#}"), "policy version not applied")
            }
        }
        distribution
            .report(
                Some(version),
                result.as_ref().map(|_| ()).map_err(|e| format!("{e:#}")),
            )
            .await;
        result
    }

    /// Apply the version this instance's channel points at, if it runs
    /// another; report to the others.
    pub async fn sync_policy(self: &Arc<Self>) {
        let Some(distribution) = &self.distribution else {
            return;
        };
        let wanted = match distribution.pointers().await {
            Ok(pointers) => distribution.wanted(&pointers),
            Err(e) => {
                tracing::debug!(error = %format!("{e:#}"), "policy versions unavailable");
                return;
            }
        };
        let applied = distribution
            .applied
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|s| s.version);
        match wanted {
            Some(version) if Some(version) != applied => {
                let _ = self.apply_version(version).await;
            }
            _ => distribution.heartbeat().await,
        }
    }

    /// Gauges of what is enforced.
    fn gauges(&self) {
        let bans = self.state.bans();
        let nets = bans.iter().filter(|b| b.prefix_len.is_some()).count();
        for (kind, n) in [
            ("bans", bans.len() - nets),
            ("net_bans", nets),
            ("throttles", self.state.throttles().len()),
            ("ja4_bans", self.state.ja4_bans().len()),
            ("asn_flags", self.state.asn_flags().len()),
        ] {
            self.metrics
                .entries
                .with_label_values(&[kind])
                .set(n as i64);
        }
        self.metrics.clients.set(self.reputation.len() as i64);
    }

    /// The under-attack mode's automatic trigger, once a second.
    async fn watch_attacks(self: Arc<Self>) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let mut monitor = under_attack::Monitor::default();
        let (mut requests, mut refusals) = (0u64, 0u64);
        loop {
            tick.tick().await;
            let (r, f) = (self.requests.total(), self.refusals.total());
            let (rps, refused) = (r.saturating_sub(requests), f.saturating_sub(refusals));
            (requests, refusals) = (r, f);
            let mode = self.state.under_attack();
            self.metrics.under_attack.set(i64::from(mode.is_some()));
            let policy = self.policy.load();
            let Some(trigger) = &policy.under_attack.auto else {
                continue;
            };
            let ratio = if rps == 0 {
                0.0
            } else {
                refused as f64 / rps as f64
            };
            let now = state::now();
            match monitor.observe(
                trigger,
                now,
                rps as f64,
                ratio,
                mode.is_some(),
                mode.as_ref().is_some_and(|m| m.auto),
            ) {
                Some(true) => {
                    let reason = format!("auto: {rps} requests/s, {:.0}% refused", ratio * 100.0);
                    tracing::warn!(%reason, "under attack: mode on");
                    self.set_under_attack(Some((policy.under_attack.default_secs, reason)), true)
                        .await;
                }
                Some(false) => {
                    tracing::info!("attack over: under-attack mode off");
                    self.set_under_attack(None, true).await;
                }
                None => {}
            }
        }
    }

    /// The network link, once a second: rates for the metrics, and a flood
    /// filling it audited (and the under-attack mode turned on).
    async fn watch_link(self: Arc<Self>, config: volumetric::VolumetricConfig) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        let started = std::time::Instant::now();
        let mut watch = volumetric::Watch::default();
        let mut previous: Option<volumetric::Sample> = None;
        let capacity = config.capacity_mbps as f64 * 1_000_000.0;
        loop {
            tick.tick().await;
            let at = started.elapsed().as_secs_f64();
            let sample = match volumetric::read(&config.statistics_dir, &config.interface, at) {
                Ok(sample) => sample,
                Err(e) => {
                    tracing::debug!(error = %e, interface = %config.interface, "interface counters unavailable");
                    continue;
                }
            };
            let Some(before) = previous.replace(sample) else {
                continue;
            };
            let rates = volumetric::rates(&before, &sample);
            let utilization = rates.bits_per_second / capacity;
            self.metrics.nic_rx_bits.set(rates.bits_per_second as i64);
            self.metrics
                .nic_rx_packets
                .set(rates.packets_per_second as i64);
            self.metrics
                .nic_rx_dropped
                .set(rates.dropped_per_second as i64);
            self.metrics
                .nic_utilization
                .set((utilization * 100.0) as i64);
            if !watch.observe(&config, utilization, state::now()) {
                continue;
            }
            let detail = format!(
                "{:.0}% of the link ({:.0} Mbit/s, {:.0} packets/s, {:.0} dropped/s)",
                utilization * 100.0,
                rates.bits_per_second / 1e6,
                rates.packets_per_second,
                rates.dropped_per_second
            );
            tracing::error!(%detail, "volumetric attack suspected: see docs/ddos-runbook.md");
            self.audit.record(SecurityEvent {
                ts: wafi_common::util::unix_now(),
                action: "detect".into(),
                source: "volumetric_suspected".into(),
                detail: Some(detail.clone()),
                ..Default::default()
            });
            if config.under_attack && self.state.under_attack().is_none() {
                let secs = self.policy.load().under_attack.default_secs;
                self.set_under_attack(Some((secs, format!("volumetric: {detail}"))), true)
                    .await;
            }
        }
    }

    /// Turn the under-attack mode on for `secs` (with a reason), or off;
    /// audited.
    pub async fn set_under_attack(&self, on: Option<(u64, String)>, auto: bool) {
        let now = state::now();
        let mode = on.map(|(secs, reason)| state::UnderAttack {
            since: now,
            until: now + secs.max(1),
            reason,
            auto,
        });
        let event = SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: if mode.is_some() { "on" } else { "off" }.into(),
            source: "under_attack".into(),
            detail: mode.as_ref().map(|m| m.reason.clone()),
            ..Default::default()
        };
        self.state.set_under_attack(mode).await;
        self.audit.record(event);
    }

    /// Keep the local state in step with Redis: an initial sync (which also
    /// uploads what only this instance knew), pub/sub updates, and a full
    /// refresh every 30 seconds in case a message was missed.
    fn spawn_sync(self: &Arc<Self>) {
        let this = self.clone();
        tokio::spawn(async move {
            let shared = this.state.shared.clone().expect("checked");
            let local = this.state.snapshot();
            shared::attempt(&shared, "seed", shared.seed(&local)).await;
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                if let Some(snapshot) =
                    shared::attempt(&shared, "sync", shared.snapshot(state::now())).await
                {
                    this.state.replace(snapshot);
                }
            }
        });
        let this = self.clone();
        tokio::spawn(async move {
            let shared = this.state.shared.clone().expect("checked");
            loop {
                match shared.subscribe().await {
                    Ok(mut pubsub) => {
                        // Catch up on anything missed while disconnected.
                        if let Some(snapshot) =
                            shared::attempt(&shared, "sync", shared.snapshot(state::now())).await
                        {
                            this.state.replace(snapshot);
                        }
                        let renew = tokio::time::Instant::now() + Duration::from_secs(45 * 60);
                        loop {
                            let next = if shared.renews() {
                                match tokio::time::timeout_at(renew, pubsub.next()).await {
                                    Ok(next) => next,
                                    Err(_) => break, // renew credentials
                                }
                            } else {
                                pubsub.next().await
                            };
                            let Some(message) = next else { break };
                            match serde_json::from_slice::<shared::Message>(&message) {
                                Ok(shared::Message::Score { ip, value, at }) => {
                                    this.reputation.set(ip, value, at)
                                }
                                Ok(shared::Message::Patches) => {
                                    let this = this.clone();
                                    tokio::spawn(async move { this.refresh_patches().await });
                                }
                                Ok(shared::Message::Policy { stage, .. }) => {
                                    if this.distribution.as_ref().is_some_and(|d| d.takes(stage)) {
                                        let this = this.clone();
                                        tokio::spawn(async move { this.sync_policy().await });
                                    }
                                }
                                Ok(change) => this.state.apply(change),
                                Err(e) => {
                                    tracing::warn!(error = %e, "ignoring a malformed state message")
                                }
                            }
                        }
                    }
                    Err(e) => {
                        shared.errors.inc();
                        tracing::warn!(error = %format!("{e:#}"), "Redis subscription failed; retrying");
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
            }
        });
    }

    fn deny(&self, denial: Denial) -> Decision {
        self.metrics
            .decisions
            .with_label_values(&[denial.source, denial.action])
            .inc();
        Decision::Deny(denial)
    }

    /// Bans and rules, in policy order. `notes` collects matches that only
    /// record (log rules, dry runs).
    /// The refusal of a banned source, if it is banned.
    pub fn ban_decision(&self, ip: IpAddr) -> Option<Decision> {
        let ban = self.state.banned(ip)?;
        Some(self.deny(Denial {
            status: 403,
            source: "ban",
            rule: Some(ban.reason),
            action: "block",
            retry_after: Some(ban.until.saturating_sub(state::now()).max(1)),
        }))
    }

    pub async fn evaluate(
        &self,
        policy: &Policy,
        facts: &Facts<'_>,
        notes: &mut Notes,
    ) -> Decision {
        if let Some(decision) = self.ban_decision(facts.ip) {
            return decision;
        }
        // Virtual patches first.
        let patches = self.patches.load();
        for (patch, rule) in &patches.rules {
            if !patch.live(state::now()) || !rule.matches(facts, &policy.bots).await {
                continue;
            }
            self.rule_stats.record(
                "patch",
                &patch.id,
                &rule_stats::Hit {
                    site: facts.host,
                    path: facts.path,
                    blocked: !rule.dry_run,
                    request_id: "",
                    variables: &[],
                },
            );
            if rule.dry_run {
                notes.push((patch.id.clone(), "detect", "patch"));
                continue;
            }
            return self.deny(Denial {
                status: patch.status,
                source: "patch",
                rule: Some(patch.id.clone()),
                action: "block",
                retry_after: None,
            });
        }
        for rule in &policy.rules {
            if !rule.matches(facts, &policy.bots).await {
                continue;
            }
            let action = rule.action.name();
            self.rule_stats.record(
                "rule",
                &rule.name,
                &rule_stats::Hit {
                    site: facts.host,
                    path: facts.path,
                    blocked: !rule.dry_run
                        && matches!(
                            rule.action,
                            Action::Block { .. } | Action::Ban { .. } | Action::RateLimit { .. }
                        ),
                    request_id: "",
                    variables: &[],
                },
            );
            self.metrics
                .rule_matches
                .with_label_values(&[
                    rule.name.as_str(),
                    if rule.dry_run { "dry_run" } else { action },
                ])
                .inc();
            let denial = match &rule.action {
                Action::Allow if !rule.dry_run => return Decision::Pass { skip_waf: true },
                Action::Allow | Action::Log => None,
                Action::Block { status } => Some(Denial {
                    status: *status,
                    source: "rule",
                    rule: Some(rule.name.clone()),
                    action: "block",
                    retry_after: None,
                }),
                Action::Ban { secs, status } => {
                    if !rule.dry_run {
                        Box::pin(self.ban(facts.ip, *secs, &format!("rule:{}", rule.name))).await;
                    }
                    Some(Denial {
                        status: *status,
                        source: "rule",
                        rule: Some(rule.name.clone()),
                        action: "ban",
                        retry_after: Some(*secs),
                    })
                }
                Action::RateLimit {
                    requests,
                    window_secs,
                    status,
                    ..
                } => {
                    let hit = self.state.hit(&rule.limit_key(facts), *window_secs).await;
                    (hit.count > *requests).then(|| Denial {
                        status: *status,
                        source: "rule",
                        rule: Some(rule.name.clone()),
                        action: "rate_limit",
                        retry_after: Some(hit.retry_after),
                    })
                }
                Action::Challenge => {
                    let cleared = challenge::cookie_value(facts.headers).is_some_and(|cookie| {
                        self.challenger.cleared(
                            cookie,
                            facts.ip,
                            facts.user_agent().unwrap_or(""),
                            state::now(),
                        )
                    });
                    if rule.dry_run {
                        if !cleared {
                            notes.push((rule.name.clone(), "dry_run", "rule"));
                        }
                    } else if !cleared {
                        self.metrics
                            .decisions
                            .with_label_values(&["rule", "challenge"])
                            .inc();
                        return Decision::Challenge {
                            rule: rule.name.clone(),
                        };
                    }
                    continue;
                }
            };
            match denial {
                Some(_) if rule.dry_run => notes.push((rule.name.clone(), "dry_run", "rule")),
                Some(denial) => return self.deny(denial),
                None if matches!(rule.action, Action::Log) || rule.dry_run => {
                    notes.push((rule.name.clone(), "log", "rule"))
                }
                None => {}
            }
        }
        Decision::Pass { skip_waf: false }
    }

    /// Count a blocked request toward the automatic ban of its source.
    /// Returns the ban when this block triggered one.
    pub async fn strike(&self, ip: IpAddr) -> Option<state::Ban> {
        let policy = self.policy.load();
        let auto = policy.auto_ban?;
        if self.client_ip.is_trusted(ip) {
            return None;
        }
        let hit = self
            .state
            .hit(
                &format!("strike|{}", ipset::client_key(ip)),
                auto.window_secs,
            )
            .await;
        if hit.count < auto.threshold || self.state.banned(ip).is_some() {
            return None;
        }
        let ban = Box::pin(self.ban(
            ip,
            auto.ban_secs,
            &format!("auto_ban:{} blocks in {}s", hit.count, auto.window_secs),
        ))
        .await;
        self.metrics
            .decisions
            .with_label_values(&["auto_ban", "ban"])
            .inc();
        tracing::warn!(%ip, secs = auto.ban_secs, "address banned after repeated blocked requests");
        Some(ban)
    }

    /// Audit a refused request and count it toward auto-ban. Boxed: a large
    /// future (strikes may go to Redis), kept out of the request paths'
    /// state.
    pub fn refused(
        &self,
        event: SecurityEvent,
        ip: IpAddr,
        counts_as_strike: bool,
    ) -> futures_util::future::BoxFuture<'_, ()> {
        Box::pin(async move {
            let template = event.clone();
            let signal = signal_of(&event.source, &event.action);
            if !matches!(
                event.action.as_str(),
                "detect" | "log" | "dry_run" | "allow"
            ) {
                self.refusals.add(1);
            }
            self.audit.record(event);
            if let Some(signal) = signal {
                self.signal(ip, signal).await;
            }
            if counts_as_strike && let Some(ban) = self.strike(ip).await {
                let mut ban_event = template;
                ban_event.action = "ban".into();
                ban_event.source = "auto_ban".into();
                ban_event.rule = None;
                ban_event.detail = Some(ban.reason);
                self.audit.record(ban_event);
            }
        })
    }
}

/// The reputation signal a refusal or detection gives, by its audit source
/// and action.
fn signal_of(source: &str, action: &str) -> Option<&'static str> {
    let waf = source.starts_with("waf") || source == "websocket";
    Some(match (source, action) {
        (_, "block" | "ban") if waf => "waf_block",
        (_, "detect") if waf => "waf_detect",
        ("rule", "block" | "ban") => "rule_block",
        ("rule", "rate_limit") | ("ip_rate", _) => "rate_limited",
        ("auth", _) => "auth_failure",
        ("challenge", _) => "challenge_failed",
        ("antivirus", "block") => "antivirus",
        ("schema", "block") => "schema",
        ("api", "block" | "detect") => "api_violation",
        ("behavior", _) => return None,
        _ => return None,
    })
}

impl Security {
    /// Ban a client for a policy reason (a rule, automatic bans, the
    /// reputation ladder), then see whether its network has had enough.
    pub async fn ban(&self, ip: IpAddr, secs: u64, reason: &str) -> state::Ban {
        let ban = self.state.ban(ip, secs, reason).await;
        let source = reason.split(':').next().unwrap_or("policy");
        self.metrics
            .enforcement
            .with_label_values(&["ban", source])
            .inc();
        Box::pin(self.escalate(ip)).await;
        ban
    }

    /// Whether a network holds a trusted proxy (never banned as a whole).
    fn protects(&self, net: ipnet::IpNet) -> bool {
        self.client_ip
            .trusted
            .to_cidrs()
            .iter()
            .any(|t| net.contains(t) || t.contains(&net))
    }

    /// Bans spreading over a network or an autonomous system
    /// (`[reputation.escalation]`).
    async fn escalate(&self, ip: IpAddr) {
        let policy = self.policy.load_full();
        let Some(esc) = policy
            .reputation
            .as_ref()
            .and_then(|r| r.escalation.as_ref())
        else {
            return;
        };
        let ip = ip.to_canonical();
        if esc.bans_per_prefix > 0 {
            let len = if ip.is_ipv4() {
                esc.prefix_v4
            } else {
                esc.prefix_v6
            };
            if let Ok(net) = ipnet::IpNet::new(ip, len).map(|n| n.trunc())
                && !self.state.net_banned(net)
                && !self.protects(net)
            {
                let hit = self.state.hit(&format!("esc|{net}"), esc.window_secs).await;
                if hit.count >= esc.bans_per_prefix {
                    let reason = format!("escalation:{} bans in {net}", hit.count);
                    self.state.ban_net(net, esc.prefix_ban_secs, &reason).await;
                    self.metrics
                        .enforcement
                        .with_label_values(&["net_ban", "escalation"])
                        .inc();
                    tracing::warn!(%net, secs = esc.prefix_ban_secs, "network banned after repeated bans");
                    self.audit.record(SecurityEvent {
                        ts: wafi_common::util::unix_now(),
                        action: "ban".into(),
                        source: "escalation".into(),
                        client_ip: net.to_string(),
                        detail: Some(reason),
                        ..Default::default()
                    });
                }
            }
        }
        if esc.bans_per_asn > 0
            && let Some(asn) = policy.geo.lookup(ip).asn
            && self.state.asn_flag(asn).is_none()
        {
            let hit = self
                .state
                .hit(&format!("esc-asn|{asn}"), esc.window_secs)
                .await;
            if hit.count >= esc.bans_per_asn {
                let now = state::now();
                let reason = format!("escalation:{} bans in AS{asn}", hit.count);
                self.state
                    .flag_asn(state::AsnFlag {
                        asn,
                        until: now + esc.asn_secs,
                        created: now,
                        reason: reason.clone(),
                        action: esc.asn_action,
                        requests_per_minute: esc.asn_requests_per_minute,
                    })
                    .await;
                self.metrics
                    .enforcement
                    .with_label_values(&["asn_flag", "escalation"])
                    .inc();
                tracing::warn!(
                    asn,
                    secs = esc.asn_secs,
                    "network (AS) flagged after repeated bans"
                );
                self.audit.record(SecurityEvent {
                    ts: wafi_common::util::unix_now(),
                    action: "flag".into(),
                    source: "escalation".into(),
                    asn: Some(asn),
                    detail: Some(reason),
                    ..Default::default()
                });
            }
        }
    }

    /// Record a reputation signal for a client; when its score reaches a
    /// new step of the ladder, apply it. Boxed: it may go to Redis.
    pub fn signal<'a>(
        &'a self,
        ip: IpAddr,
        signal: &'a str,
    ) -> futures_util::future::BoxFuture<'a, ()> {
        Box::pin(async move {
            let points = match &self.policy.load().reputation {
                Some(rep) => rep.points(signal),
                None => return,
            };
            self.signal_points(ip, signal, points).await;
        })
    }

    /// [`signal`](Self::signal) with its points given (behaviour
    /// detectors carry theirs).
    pub fn signal_points<'a>(
        &'a self,
        ip: IpAddr,
        signal: &'a str,
        points: f64,
    ) -> futures_util::future::BoxFuture<'a, ()> {
        Box::pin(async move {
            let policy = self.policy.load_full();
            let Some(rep) = &policy.reputation else {
                return;
            };
            if points <= 0.0 || self.client_ip.is_trusted(ip) || self.state.banned(ip).is_some() {
                return;
            }
            self.metrics.signals.with_label_values(&[signal]).inc();
            let half = rep.half_life_ms();
            let (mut before, mut after) = self.reputation.add(ip, signal, points, half);
            if let Some(shared) = &self.state.shared {
                let now = reputation::now_ms();
                if let Some(value) = shared::attempt(
                    shared,
                    "reputation",
                    shared.add_score(ipset::client_key(ip), points, now, half),
                )
                .await
                {
                    self.reputation.set(ip, value, now);
                    (before, after) = (value - points, value);
                }
            }
            let reached = rep.step(after);
            if reached.is_none() || reached == rep.step(before) {
                return;
            }
            let step = reached.expect("checked").clone();
            self.apply_step(ip, &step, after).await;
        })
    }

    /// A client reached a step of the ladder.
    async fn apply_step(&self, ip: IpAddr, step: &reputation::Step, score: f64) {
        let reason = format!("reputation:score {score:.0}");
        let action = match step.action {
            reputation::StepAction::Challenge => "challenge",
            reputation::StepAction::RateLimit => "rate_limit",
            reputation::StepAction::Throttle => "throttle",
            reputation::StepAction::Ban => "ban",
        };
        tracing::warn!(%ip, score, action, "client reached a reputation step");
        match step.action {
            reputation::StepAction::Ban => {
                self.ban(ip, step.secs, &reason).await;
            }
            reputation::StepAction::Throttle => {
                self.state
                    .throttle(
                        ip,
                        step.secs,
                        step.connections_per_second,
                        step.requests_per_second,
                        &reason,
                    )
                    .await;
                self.metrics
                    .enforcement
                    .with_label_values(&["throttle", "reputation"])
                    .inc();
            }
            // Applied to requests from the score (`enforce`); other
            // instances learn the score.
            _ => {
                if let Some(shared) = &self.state.shared {
                    shared::attempt(
                        shared,
                        "reputation",
                        shared.announce_score(ipset::client_key(ip), score, reputation::now_ms()),
                    )
                    .await;
                }
            }
        }
        self.audit.record(SecurityEvent {
            ts: wafi_common::util::unix_now(),
            action: action.into(),
            source: "reputation".into(),
            client_ip: ip.to_string(),
            detail: Some(reason),
            ..Default::default()
        });
    }

    fn enforced(&self, action: &'static str, source: &'static str) {
        self.metrics
            .enforcement
            .with_label_values(&[action, source])
            .inc();
    }

    fn limited(&self, source: &'static str, rule: String, retry_after: u64) -> Decision {
        self.enforced("rate_limit", source);
        self.deny(Denial {
            status: 429,
            source,
            rule: Some(rule),
            action: "rate_limit",
            retry_after: Some(retry_after),
        })
    }

    fn challenged(&self, source: &'static str) -> Decision {
        self.enforced("challenge", source);
        self.metrics
            .decisions
            .with_label_values(&[source, "challenge"])
            .inc();
        Decision::Challenge {
            rule: source.to_string(),
        }
    }

    /// What enforcement says of a request the rules let pass: a throttled
    /// client's per-second budget, a flagged network, the under-attack
    /// mode, the client's step on the reputation ladder.
    pub fn enforce(&self, client: &Client<'_>) -> Option<Decision> {
        let policy = self.policy.load();
        self.enforce_inner(
            client.ip,
            client.asn,
            client.headers,
            Some(client.browser),
            &policy,
        )
    }

    /// Hot-path variant of [`enforce`](Self::enforce) that reuses an already
    /// loaded [`Policy`] and defers `is_browser_navigation` header lookups
    /// until dynamic enforcement is actually active.
    pub fn enforce_with_policy(
        &self,
        ip: IpAddr,
        asn: Option<u32>,
        headers: &HeaderMap,
        policy: &Policy,
    ) -> Option<Decision> {
        self.enforce_inner(ip, asn, headers, None, policy)
    }

    fn enforce_inner(
        &self,
        ip: IpAddr,
        asn: Option<u32>,
        headers: &HeaderMap,
        browser: Option<bool>,
        policy: &Policy,
    ) -> Option<Decision> {
        let has_throttles = self.state.has_throttles();
        let has_asn = asn.is_some() && self.state.has_asn_flags();
        let has_ua = self.state.has_under_attack();
        if !has_throttles && !has_asn && !has_ua && policy.reputation.is_none() {
            return None;
        }
        if self.client_ip.is_trusted(ip) {
            return None;
        }
        let key = ipset::client_key(ip);
        if has_throttles && let Some(throttle) = self.state.throttled(ip) {
            let hit = self.state.hit_local(&format!("thr|{key}"), 1);
            if hit.count > u64::from(throttle.requests_per_second) {
                return Some(self.limited("throttle", throttle.reason, hit.retry_after));
            }
        }
        let is_browser = || browser.unwrap_or_else(|| is_browser_navigation(headers));
        let cleared = || {
            challenge::cookie_value(headers).is_some_and(|cookie| {
                let ua = headers
                    .get(http::header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                self.challenger.cleared(cookie, ip, ua, state::now())
            })
        };
        if has_asn
            && let Some(asn) = asn
            && let Some(flag) = self.state.asn_flag(asn)
        {
            let challenge = flag.action == state::FlagAction::Challenge;
            if !(challenge && cleared()) {
                if challenge && is_browser() {
                    return Some(self.challenged("asn"));
                }
                let hit = self.state.hit_local(&format!("asn|{key}"), 60);
                if hit.count > u64::from(flag.requests_per_minute) {
                    return Some(self.limited("asn", flag.reason, hit.retry_after));
                }
            }
        }
        if has_ua && self.state.under_attack().is_some() && !cleared() {
            if is_browser() {
                return Some(self.challenged("under_attack"));
            }
            let hit = self.state.hit_local(&format!("ua|{key}"), 60);
            if hit.count > u64::from(policy.under_attack.api_requests_per_minute) {
                return Some(self.limited("under_attack", "under attack".into(), hit.retry_after));
            }
        }
        let rep = policy.reputation.as_ref()?;
        let mut score = self.reputation.current(ip, rep.half_life_ms());
        // A client first seen in a seeded list (threat intelligence) starts
        // with its points.
        if score == 0.0 && !rep.seed_ip_sets.is_empty() {
            for (name, points) in &rep.seed_ip_sets {
                if policy.ip_sets.get(name).is_some_and(|set| set.contains(ip)) {
                    let seed = format!("seed:{name}");
                    score = self
                        .reputation
                        .add(ip, &seed, *points, rep.half_life_ms())
                        .1;
                    break;
                }
            }
        }
        let step = rep.step(score)?;
        let rate_limit = |rpm: u32| {
            let hit = self.state.hit_local(&format!("rep|{key}"), 60);
            (hit.count > u64::from(rpm))
                .then(|| self.limited("reputation", format!("score {score:.0}"), hit.retry_after))
        };
        match step.action {
            reputation::StepAction::Challenge if cleared() => None,
            reputation::StepAction::Challenge if is_browser() => {
                Some(self.challenged("reputation"))
            }
            reputation::StepAction::Challenge | reputation::StepAction::RateLimit => {
                rate_limit(step.requests_per_minute)
            }
            // Applied when reached (a throttle or a ban, shared); here only
            // if this instance learned the score but not the enforcement.
            reputation::StepAction::Throttle | reputation::StepAction::Ban => {
                rate_limit(step.requests_per_second.saturating_mul(60))
            }
        }
    }

    /// Threat intelligence: the networks of banned clients and of clients
    /// with a high score (never a trusted proxy's), sorted, one each.
    pub fn intel(&self, min_score: f64, include_bans: bool) -> Vec<String> {
        let mut nets: std::collections::BTreeSet<ipnet::IpNet> = std::collections::BTreeSet::new();
        if include_bans {
            nets.extend(self.state.bans().iter().map(|b| b.network()));
        }
        let half = self
            .policy
            .load()
            .reputation
            .as_ref()
            .map_or(600_000, |r| r.half_life_ms());
        nets.extend(
            self.reputation
                .top(usize::MAX, half)
                .into_iter()
                .take_while(|c| c.score + 0.01 >= min_score)
                .map(|c| state::client_net(c.client)),
        );
        nets.into_iter()
            .filter(|net| !self.protects(*net))
            .map(|net| net.to_string())
            .collect()
    }

    /// Whether a response to this request counts for a behaviour detector
    /// (checked before spending anything on it).
    pub fn observes(&self, method: &str, path: &str, status: u16) -> bool {
        self.policy
            .load()
            .behavior
            .iter()
            .any(|d| d.matches(method, path, status))
    }

    /// Count a response toward the behaviour detectors it matches; a
    /// detector that fires signals the client's reputation and is audited.
    pub async fn observe(&self, ip: IpAddr, method: &str, path: &str, status: u16) {
        if self.client_ip.is_trusted(ip) {
            return;
        }
        let policy = self.policy.load_full();
        let key = ipset::client_key(ip);
        for detector in policy
            .behavior
            .iter()
            .filter(|d| d.matches(method, path, status))
        {
            let fired = match (detector.threshold, detector.distinct_paths) {
                (Some(threshold), _) => {
                    let hit = self
                        .state
                        .hit(&format!("bh|{}|{key}", detector.name), detector.window_secs)
                        .await;
                    (hit.count == threshold)
                        .then(|| format!("{} in {}s", hit.count, detector.window_secs))
                }
                (None, Some(limit)) => {
                    let n = self.distinct.add(
                        &detector.name,
                        key,
                        path,
                        detector.window_secs,
                        limit,
                        state::now(),
                    );
                    (n == limit).then(|| format!("{n} distinct paths in {}s", detector.window_secs))
                }
                (None, None) => None,
            };
            let Some(detail) = fired else { continue };
            tracing::warn!(%ip, detector = %detector.name, %detail, "behaviour detector fired");
            self.metrics
                .enforcement
                .with_label_values(&["detect", "behavior"])
                .inc();
            self.audit.record(SecurityEvent {
                ts: wafi_common::util::unix_now(),
                action: "detect".into(),
                source: "behavior".into(),
                rule: Some(detector.name.clone()),
                client_ip: ip.to_string(),
                method: method.to_string(),
                path: path.chars().take(200).collect(),
                status,
                detail: Some(detail),
                ..Default::default()
            });
            self.signal_points(ip, &detector.signal, detector.points)
                .await;
        }
    }

    /// Whether a TLS client fingerprint is refused before the handshake
    /// (`ja4_deny`, JA4 bans). Refusals are counted, sampled into the audit
    /// log (five a minute per fingerprint) and signalled.
    pub fn refuse_ja4(self: &Arc<Self>, ja4: &str, ip: IpAddr) -> bool {
        let denied =
            self.policy.load().ja4_deny.contains(ja4) || self.state.ja4_banned(ja4).is_some();
        if !denied || self.client_ip.is_trusted(ip) {
            return false;
        }
        self.enforced("ja4_refused", "ja4");
        if self.state.hit_local(&format!("ja4log|{ja4}"), 60).count <= 5 {
            self.audit.record(SecurityEvent {
                ts: wafi_common::util::unix_now(),
                action: "block".into(),
                source: "ja4".into(),
                client_ip: ip.to_string(),
                ja4: Some(ja4.to_string()),
                ..Default::default()
            });
        }
        let this = self.clone();
        tokio::spawn(async move { this.signal(ip, "ja4_refused").await });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Edge, RequiredHeader};

    fn resolver(trusted: &[&str], header: &str) -> ClientIp {
        ClientIp::from_config(&Config {
            edge: Edge {
                trusted_proxies: trusted.iter().map(|s| s.to_string()).collect(),
                client_ip_header: header.into(),
                require_header: Some(RequiredHeader {
                    name: "X-Azure-FDID".into(),
                    values: vec!["fd-1".into()],
                }),
                ..Edge::default()
            },
            ..Config::default()
        })
        .unwrap()
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(HeaderName::try_from(*k).unwrap(), v.parse().unwrap());
        }
        h
    }

    #[test]
    fn client_ip_behind_trusted_proxies() {
        let r = resolver(&["10.0.0.0/8", "147.243.0.0/16"], "x-forwarded-for");
        let proxy: SocketAddr = "10.1.2.3:5000".parse().unwrap();
        let direct: SocketAddr = "198.51.100.9:5000".parse().unwrap();
        let xff = headers(&[("x-forwarded-for", "1.2.3.4, 203.0.113.7, 147.243.1.1")]);
        assert_eq!(
            r.resolve(proxy, &xff),
            "203.0.113.7".parse::<IpAddr>().unwrap()
        );
        // Untrusted peers cannot choose their address.
        assert_eq!(r.resolve(direct, &xff), direct.ip());
        // Several header lines form one list; ports are tolerated.
        let split = headers(&[
            ("x-forwarded-for", "1.2.3.4"),
            ("x-forwarded-for", "203.0.113.8:443"),
        ]);
        assert_eq!(
            r.resolve(proxy, &split),
            "203.0.113.8".parse::<IpAddr>().unwrap()
        );
        // Garbage falls back to the peer.
        assert_eq!(
            r.resolve(proxy, &headers(&[("x-forwarded-for", "nonsense")])),
            proxy.ip()
        );
        assert_eq!(r.resolve(proxy, &HeaderMap::new()), proxy.ip());

        let cf = resolver(&["173.245.48.0/20"], "CF-Connecting-IP");
        assert_eq!(
            cf.resolve(
                "173.245.48.1:1".parse().unwrap(),
                &headers(&[("cf-connecting-ip", "2001:db8::5")])
            ),
            "2001:db8::5".parse::<IpAddr>().unwrap()
        );

        assert!(r.origin_ok(&headers(&[("x-azure-fdid", "fd-1")])));
        assert!(!r.origin_ok(&headers(&[("x-azure-fdid", "fd-2")])));
        assert!(!r.origin_ok(&HeaderMap::new()));
    }

    #[test]
    fn pass3_alert6_xff_walks_right_to_left_immune_to_attacker_left_poisoning() {
        let r = resolver(&["10.0.0.0/8", "147.243.0.0/16"], "x-forwarded-for");
        let proxy: SocketAddr = "10.1.2.3:5000".parse().unwrap();

        // Attacker prepends garbage token before the real IP appended by the trusted proxy.
        let poisoned = headers(&[(
            "x-forwarded-for",
            "garbage-not-an-ip, 198.51.100.42, 147.243.1.1",
        )]);
        assert_eq!(
            r.resolve(proxy, &poisoned),
            "198.51.100.42".parse::<IpAddr>().unwrap(),
            "right-to-left walk must extract attacker IP without falling back to trusted peer"
        );

        // Attacker sends a separate header line with invalid UTF-8 / garbage before the proxy's header.
        let mut multi = HeaderMap::new();
        multi.append(
            HeaderName::from_static("x-forwarded-for"),
            http::HeaderValue::from_bytes(b"\xff\xfe, spoof").unwrap(),
        );
        multi.append(
            HeaderName::from_static("x-forwarded-for"),
            http::HeaderValue::from_static("203.0.113.55, 10.9.9.9"),
        );
        assert_eq!(
            r.resolve(proxy, &multi),
            "203.0.113.55".parse::<IpAddr>().unwrap()
        );

        // If every right-side entry is trusted and then an attacker's garbage appears
        // directly to the left of the trusted hop, preserve the leftmost valid trusted IP
        // rather than blindly collapsing to an empty state.
        let only_trusted_right = headers(&[("x-forwarded-for", "not-an-ip, 147.243.1.1")]);
        assert_eq!(
            r.resolve(proxy, &only_trusted_right),
            "147.243.1.1".parse::<IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn pass6_alert13_api_policy_provenance_survives_restart() {
        use sha2::Digest;

        let dir = std::env::temp_dir().join(format!("wafi-prov-{}", wafi_common::rand::u64(..)));
        std::fs::create_dir_all(&dir).unwrap();
        let policy_path = dir.join("policy.toml");
        let state_dir = dir.join("state");
        std::fs::create_dir_all(&state_dir).unwrap();

        let token_path = dir.join("partner.token");
        std::fs::write(&token_path, "secret-partner-token\n").unwrap();

        let disk_policy = format!(
            r#"
[ip_sets.partner]
url = "https://partner.internal/feed"
bearer_token_file = "{}"
"#,
            token_path.display()
        );
        std::fs::write(&policy_path, &disk_policy).unwrap();

        let mut cfg = Config::default();
        cfg.security.policy_file = Some(policy_path.clone());
        cfg.security.state_dir = Some(state_dir.clone());
        let cfg = Arc::new(cfg);

        // Simulate an API-submitted policy that was validated and written to
        // `policy.toml` alongside its persisted provenance sidecar.
        let api_policy = r#"
[[rules]]
name = "api-rule"
action = "block"
when = { path = ["/api-added"] }
"#;
        let orig = Security::new(&cfg, &crate::metrics::Metrics::new()).unwrap();
        let orig_trusted = orig.trusted_refs.lock().unwrap().clone();
        assert!(
            orig_trusted
                .feed_urls
                .contains("https://partner.internal/feed")
        );
        let prov = PolicyProvenance {
            api_policy_sha256: sha2::Sha256::digest(api_policy.as_bytes()).into(),
            trusted_refs: orig_trusted.clone(),
        };
        save_provenance(orig.provenance_file.as_ref(), &prov).unwrap();
        std::fs::write(&policy_path, api_policy).unwrap();
        drop(orig);

        // Restarting Security::new with the API-written policy on disk MUST
        // preserve the original disk-trusted refs (not drop or promote the API text)
        // and continue enforcing remote submission checks.
        let restarted = Arc::new(Security::new(&cfg, &crate::metrics::Metrics::new()).unwrap());
        assert_eq!(
            *restarted.last_api_policy_hash.lock().unwrap(),
            Some(prov.api_policy_sha256)
        );
        assert_eq!(*restarted.trusted_refs.lock().unwrap(), orig_trusted);
        assert!(
            restarted
                .validate_policy("[ip_sets.evil]\nfile = \"/etc/passwd\"")
                .await
                .is_err()
        );

        // If an operator subsequently edits `policy.toml` on disk (hash mismatch),
        // reload clears the stale provenance sidecar and promotes the operator edit.
        let op_policy = r#"
[[rules]]
name = "op-rule"
action = "block"
when = { path = ["/operator"] }
"#;
        std::fs::write(&policy_path, op_policy).unwrap();
        restarted.reload(false).await.unwrap();
        assert_eq!(*restarted.last_api_policy_hash.lock().unwrap(), None);
        assert!(!restarted.provenance_file.as_ref().unwrap().exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
