//! Security state: rate-limit counters (fixed windows) and what the edge
//! enforces: address and network bans, throttles, JA4 bans, flagged
//! networks (ASNs) and the under-attack mode. Enforcement survives restarts
//! through JSON files, and every change is announced on a broadcast channel
//! (`changes`), which the XDP guard follows (`admin::enforcement_stream`).

use super::ipset::client_key;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use arc_swap::ArcSwapOption;
use dashmap::DashMap;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ban {
    pub ip: IpAddr,
    /// Unix seconds.
    pub until: u64,
    pub created: u64,
    pub reason: String,
    /// A network ban: `ip` is the network, this its prefix length. A client
    /// ban (an address, or an IPv6 /64) has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_len: Option<u8>,
}

impl Ban {
    /// What the ban covers: the network, or the client (an IPv4 address or
    /// an IPv6 /64).
    pub fn network(&self) -> IpNet {
        match self.prefix_len {
            Some(len) => IpNet::new(self.ip, len)
                .map(|n| n.trunc())
                .unwrap_or_else(|_| client_net(self.ip)),
            None => client_net(self.ip),
        }
    }
}

/// A client's network: an IPv4 address, or an IPv6 /64.
pub fn client_net(ip: IpAddr) -> IpNet {
    match client_key(ip) {
        IpAddr::V4(v4) => IpNet::V4(ipnet::Ipv4Net::from(v4)),
        IpAddr::V6(v6) => IpNet::new(IpAddr::V6(v6), 64).expect("valid prefix"),
    }
}

/// A source slowed down: new connections per second in the driver (XDP),
/// requests per second at the edge.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Throttle {
    pub ip: IpAddr,
    pub until: u64,
    pub created: u64,
    pub reason: String,
    pub connections_per_second: u32,
    pub requests_per_second: u32,
}

/// A TLS client fingerprint refused before the handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ja4Ban {
    pub ja4: String,
    pub until: u64,
    pub created: u64,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlagAction {
    /// Browsers solve the challenge; other clients are rate-limited.
    Challenge,
    RateLimit,
}

/// A network (autonomous system) many banned clients came from: its
/// requests are challenged or rate-limited for a while.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AsnFlag {
    pub asn: u32,
    pub until: u64,
    pub created: u64,
    pub reason: String,
    pub action: FlagAction,
    /// For `rate_limit` (and `challenge` for non-browser clients).
    pub requests_per_minute: u32,
}

/// The under-attack mode (`[under_attack]`): browsers must hold a challenge
/// clearance, budgets tighten, the driver's SYN rates too.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UnderAttack {
    pub since: u64,
    pub until: u64,
    pub reason: String,
    /// Turned on by the automatic trigger (and so off by it).
    #[serde(default)]
    pub auto: bool,
}

/// Something with an expiry.
pub trait Expiring {
    fn until(&self) -> u64;
}

impl Expiring for Ban {
    fn until(&self) -> u64 {
        self.until
    }
}
impl Expiring for Throttle {
    fn until(&self) -> u64 {
        self.until
    }
}
impl Expiring for Ja4Ban {
    fn until(&self) -> u64 {
        self.until
    }
}
impl Expiring for AsnFlag {
    fn until(&self) -> u64 {
        self.until
    }
}

/// A change to what the driver enforces, for the XDP guard.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Change {
    Ban {
        cidr: String,
    },
    Unban {
        cidr: String,
    },
    Throttle {
        cidr: String,
        connections_per_second: u32,
    },
    Unthrottle {
        cidr: String,
    },
    /// The under-attack mode began or ended (SYN rates scaled by this).
    Mode {
        syn_factor: f64,
    },
    /// The lists were replaced wholesale (a sync with other instances):
    /// take a fresh snapshot.
    Resync,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    /// Requests counted in the current window, including this one.
    pub count: u64,
    /// Seconds until the window resets.
    pub retry_after: u64,
}

struct Window {
    end: u64,
    count: u64,
}

/// What is persisted besides bans.
#[derive(Default, Serialize, Deserialize)]
struct Persisted {
    #[serde(default)]
    throttles: Vec<Throttle>,
    #[serde(default)]
    ja4_bans: Vec<Ja4Ban>,
    #[serde(default)]
    asn_flags: Vec<AsnFlag>,
    #[serde(default)]
    under_attack: Option<UnderAttack>,
}

pub struct State {
    counters: DashMap<String, Window>,
    /// Client bans, by client key.
    bans: DashMap<IpAddr, Ban>,
    /// Number of entries in `bans` (checked on every request).
    ban_count: AtomicUsize,
    /// Network bans, by network.
    net_bans: DashMap<IpNet, Ban>,
    /// Whether there are any network bans (checked on every request).
    net_count: AtomicUsize,
    throttles: DashMap<IpAddr, Throttle>,
    throttle_count: AtomicUsize,
    ja4_bans: DashMap<String, Ja4Ban>,
    asn_flags: DashMap<u32, AsnFlag>,
    asn_flag_count: AtomicUsize,
    under_attack: ArcSwapOption<UnderAttack>,
    /// The SYN factor the under-attack mode applies in the driver.
    pub syn_factor: std::sync::Mutex<f64>,
    bans_file: Option<PathBuf>,
    enforcement_file: Option<PathBuf>,
    dirty: AtomicBool,
    /// Handed over to a successor process: it owns the state file now.
    retired: AtomicBool,
    changes: tokio::sync::broadcast::Sender<Change>,
    /// Redis, when several instances share counters and enforcement.
    pub shared: Option<std::sync::Arc<super::shared::Shared>>,
}

pub fn now() -> u64 {
    wafi_common::util::unix_now() as u64
}

fn read_json<T: serde::de::DeserializeOwned>(path: &std::path::Path, what: &str) -> Option<T> {
    match std::fs::read(path) {
        Ok(raw) => match serde_json::from_slice::<T>(&raw) {
            Ok(value) => Some(value),
            Err(e) => {
                tracing::warn!(error = %e, file = what, "ignoring a corrupt state file");
                None
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            tracing::warn!(error = %e, file = what, "could not read a state file");
            None
        }
    }
}

impl State {
    pub fn new(bans_file: Option<PathBuf>) -> Self {
        Self::with_shared(bans_file, None)
    }

    pub fn with_shared(
        bans_file: Option<PathBuf>,
        shared: Option<std::sync::Arc<super::shared::Shared>>,
    ) -> Self {
        let enforcement_file = bans_file
            .as_ref()
            .map(|f| f.with_file_name("enforcement.json"));
        let state = Self {
            counters: DashMap::new(),
            bans: DashMap::new(),
            ban_count: AtomicUsize::new(0),
            net_bans: DashMap::new(),
            net_count: AtomicUsize::new(0),
            throttles: DashMap::new(),
            throttle_count: AtomicUsize::new(0),
            ja4_bans: DashMap::new(),
            asn_flags: DashMap::new(),
            asn_flag_count: AtomicUsize::new(0),
            under_attack: ArcSwapOption::empty(),
            syn_factor: std::sync::Mutex::new(1.0),
            bans_file,
            enforcement_file,
            dirty: AtomicBool::new(false),
            retired: AtomicBool::new(false),
            changes: tokio::sync::broadcast::channel(4096).0,
            shared,
        };
        let now = now();
        if let Some(list) = state
            .bans_file
            .as_deref()
            .and_then(|p| read_json::<Vec<Ban>>(p, "bans"))
        {
            for ban in list.into_iter().filter(|b| b.until > now) {
                state.insert_ban(ban);
            }
            tracing::info!(
                bans = state.bans.len() + state.net_bans.len(),
                "restored address bans"
            );
        }
        if let Some(saved) = state
            .enforcement_file
            .as_deref()
            .and_then(|p| read_json::<Persisted>(p, "enforcement"))
        {
            for t in saved.throttles.into_iter().filter(|t| t.until > now) {
                state.insert_throttle(t);
            }
            for b in saved.ja4_bans.into_iter().filter(|b| b.until > now) {
                state.ja4_bans.insert(b.ja4.clone(), b);
            }
            for f in saved.asn_flags.into_iter().filter(|f| f.until > now) {
                if state.asn_flags.insert(f.asn, f).is_none() {
                    state.asn_flag_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            if let Some(mode) = saved.under_attack.filter(|m| m.until > now) {
                state.under_attack.store(Some(std::sync::Arc::new(mode)));
            }
        }
        state
    }

    /// Changes to what the driver enforces, from now on.
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<Change> {
        self.changes.subscribe()
    }

    fn announce(&self, change: Change) {
        let _ = self.changes.send(change);
    }

    /// Count one event for `key` in a fixed window of `window_secs`.
    pub async fn hit(&self, key: &str, window_secs: u64) -> Hit {
        let now = now();
        if let Some(shared) = &self.shared {
            let window_secs = window_secs.max(1);
            let window = now / window_secs;
            if let Some(count) =
                super::shared::attempt(shared, "count", shared.hit(key, window, window_secs)).await
            {
                return Hit {
                    count,
                    retry_after: ((window + 1) * window_secs).saturating_sub(now).max(1),
                };
            }
        }
        self.hit_at(key, window_secs, now)
    }

    /// [`hit`](Self::hit) on this instance only (counts that need no
    /// agreement, such as per-second throttles).
    pub fn hit_local(&self, key: &str, window_secs: u64) -> Hit {
        self.hit_at(key, window_secs, now())
    }

    fn hit_at(&self, key: &str, window_secs: u64, now: u64) -> Hit {
        let window_secs = window_secs.max(1);
        let mut entry = self
            .counters
            .entry(key.to_string())
            .or_insert(Window { end: 0, count: 0 });
        if now >= entry.end {
            entry.end = (now / window_secs + 1) * window_secs;
            entry.count = 0;
        }
        entry.count += 1;
        Hit {
            count: entry.count,
            retry_after: entry.end.saturating_sub(now).max(1),
        }
    }

    // ----- bans

    fn insert_ban(&self, ban: Ban) {
        match ban.prefix_len {
            Some(_) => {
                if self.net_bans.insert(ban.network(), ban).is_none() {
                    self.net_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            None => {
                if self.bans.insert(client_key(ban.ip), ban).is_none() {
                    self.ban_count.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    fn remove_ban(&self, net: IpNet, prefix: bool) -> Option<Ban> {
        if prefix {
            let removed = self.net_bans.remove(&net).map(|(_, b)| b);
            if removed.is_some() {
                self.net_count.fetch_sub(1, Ordering::Relaxed);
            }
            removed
        } else {
            let removed = self.bans.remove(&net.addr()).map(|(_, b)| b);
            if removed.is_some() {
                self.ban_count.fetch_sub(1, Ordering::Relaxed);
            }
            removed
        }
    }

    /// The ban covering `ip`: its own, or its network's.
    pub fn banned(&self, ip: IpAddr) -> Option<Ban> {
        let has_bans = self.ban_count.load(Ordering::Relaxed) != 0;
        let has_nets = self.net_count.load(Ordering::Relaxed) != 0;
        if !has_bans && !has_nets {
            return None;
        }
        let now = now();
        if has_bans
            && let Some(ban) = self.bans.get(&client_key(ip))
            && ban.until > now
        {
            return Some(ban.clone());
        }
        if !has_nets {
            return None;
        }
        let ip = ip.to_canonical();
        self.net_bans
            .iter()
            .filter(|b| b.until > now && b.key().contains(&ip))
            .max_by_key(|b| b.key().prefix_len())
            .map(|b| b.clone())
    }

    /// Whether this network is banned as a whole.
    pub fn net_banned(&self, net: IpNet) -> bool {
        self.net_bans
            .get(&net.trunc())
            .is_some_and(|b| b.until > now())
    }

    /// Ban a client: the ban records the address, and covers its /64 for
    /// IPv6.
    pub async fn ban(&self, ip: IpAddr, secs: u64, reason: &str) -> Ban {
        self.ban_ban(Ban {
            ip: ip.to_canonical(),
            until: now() + secs,
            created: now(),
            reason: reason.chars().take(200).collect(),
            prefix_len: None,
        })
        .await
    }

    /// Ban a whole network.
    pub async fn ban_net(&self, net: IpNet, secs: u64, reason: &str) -> Ban {
        let net = net.trunc();
        self.ban_ban(Ban {
            ip: net.addr(),
            until: now() + secs,
            created: now(),
            reason: reason.chars().take(200).collect(),
            prefix_len: Some(net.prefix_len()),
        })
        .await
    }

    async fn ban_ban(&self, ban: Ban) -> Ban {
        let cidr = ban.network().to_string();
        self.insert_ban(ban.clone());
        self.dirty.store(true, Ordering::Relaxed);
        self.announce(Change::Ban { cidr });
        if let Some(shared) = &self.shared {
            super::shared::attempt(shared, "ban", shared.ban(&ban)).await;
        }
        ban
    }

    /// Lift a client ban, or with `prefix_len` a network ban.
    pub async fn unban_net(&self, ip: IpAddr, prefix_len: Option<u8>) -> bool {
        let net = match prefix_len {
            Some(len) => match IpNet::new(ip.to_canonical(), len) {
                Ok(n) => n.trunc(),
                Err(_) => return false,
            },
            None => client_net(ip),
        };
        let mut removed = self.remove_ban(net, prefix_len.is_some()).is_some();
        if let Some(shared) = &self.shared {
            // Another instance may hold the ban even if this one does not.
            removed |= super::shared::attempt(shared, "unban", shared.unban(net, prefix_len))
                .await
                .is_some();
        }
        if removed {
            self.dirty.store(true, Ordering::Relaxed);
            self.announce(Change::Unban {
                cidr: net.to_string(),
            });
        }
        removed
    }

    pub async fn unban(&self, ip: IpAddr) -> bool {
        self.unban_net(ip, None).await
    }

    pub fn bans(&self) -> Vec<Ban> {
        let now = now();
        let mut list: Vec<Ban> = self
            .bans
            .iter()
            .map(|b| b.clone())
            .chain(self.net_bans.iter().map(|b| b.clone()))
            .filter(|b| b.until > now)
            .collect();
        list.sort_by_key(|b| b.created);
        list
    }

    // ----- throttles

    fn insert_throttle(&self, throttle: Throttle) {
        if self
            .throttles
            .insert(client_key(throttle.ip), throttle)
            .is_none()
        {
            self.throttle_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The throttle on `ip`'s client, if any.
    pub fn throttled(&self, ip: IpAddr) -> Option<Throttle> {
        if self.throttle_count.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let throttle = self.throttles.get(&client_key(ip))?;
        (throttle.until > now()).then(|| throttle.clone())
    }

    pub async fn throttle(
        &self,
        ip: IpAddr,
        secs: u64,
        connections_per_second: u32,
        requests_per_second: u32,
        reason: &str,
    ) -> Throttle {
        let throttle = Throttle {
            ip: ip.to_canonical(),
            until: now() + secs,
            created: now(),
            reason: reason.chars().take(200).collect(),
            connections_per_second: connections_per_second.max(1),
            requests_per_second: requests_per_second.max(1),
        };
        self.insert_throttle(throttle.clone());
        self.dirty.store(true, Ordering::Relaxed);
        self.announce(Change::Throttle {
            cidr: client_net(ip).to_string(),
            connections_per_second: throttle.connections_per_second,
        });
        if let Some(shared) = &self.shared {
            super::shared::attempt(shared, "throttle", shared.throttle(&throttle)).await;
        }
        throttle
    }

    pub async fn unthrottle(&self, ip: IpAddr) -> bool {
        let mut removed = self.throttles.remove(&client_key(ip)).is_some();
        if removed {
            self.throttle_count.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(shared) = &self.shared {
            removed |= super::shared::attempt(shared, "unthrottle", shared.unthrottle(ip))
                .await
                .is_some();
        }
        if removed {
            self.dirty.store(true, Ordering::Relaxed);
            self.announce(Change::Unthrottle {
                cidr: client_net(ip).to_string(),
            });
        }
        removed
    }

    pub fn throttles(&self) -> Vec<Throttle> {
        let now = now();
        let mut list: Vec<Throttle> = self
            .throttles
            .iter()
            .map(|t| t.clone())
            .filter(|t| t.until > now)
            .collect();
        list.sort_by_key(|t| t.created);
        list
    }

    // ----- JA4 bans

    pub fn ja4_banned(&self, ja4: &str) -> Option<Ja4Ban> {
        if self.ja4_bans.is_empty() {
            return None;
        }
        let ban = self.ja4_bans.get(ja4)?;
        (ban.until > now()).then(|| ban.clone())
    }

    pub async fn ban_ja4(&self, ja4: &str, secs: u64, reason: &str) -> Ja4Ban {
        let ban = Ja4Ban {
            ja4: ja4.to_string(),
            until: now() + secs,
            created: now(),
            reason: reason.chars().take(200).collect(),
        };
        self.ja4_bans.insert(ban.ja4.clone(), ban.clone());
        self.dirty.store(true, Ordering::Relaxed);
        if let Some(shared) = &self.shared {
            super::shared::attempt(shared, "ja4 ban", shared.ban_ja4(&ban)).await;
        }
        ban
    }

    pub async fn unban_ja4(&self, ja4: &str) -> bool {
        let mut removed = self.ja4_bans.remove(ja4).is_some();
        if let Some(shared) = &self.shared {
            removed |= super::shared::attempt(shared, "ja4 unban", shared.unban_ja4(ja4))
                .await
                .is_some();
        }
        if removed {
            self.dirty.store(true, Ordering::Relaxed);
        }
        removed
    }

    pub fn ja4_bans(&self) -> Vec<Ja4Ban> {
        let now = now();
        let mut list: Vec<Ja4Ban> = self
            .ja4_bans
            .iter()
            .map(|b| b.clone())
            .filter(|b| b.until > now)
            .collect();
        list.sort_by_key(|b| b.created);
        list
    }

    /// Fast lock-free check for whether any client throttle exists.
    #[inline]
    pub fn has_throttles(&self) -> bool {
        self.throttle_count.load(Ordering::Relaxed) != 0
    }

    /// Fast lock-free check for whether any ASN flag exists.
    #[inline]
    pub fn has_asn_flags(&self) -> bool {
        self.asn_flag_count.load(Ordering::Relaxed) != 0
    }

    /// Fast lock-free check for whether an under-attack record is loaded
    /// (avoids cloning `Arc<UnderAttack>` and calling `SystemTime::now()` when off).
    #[inline]
    pub fn has_under_attack(&self) -> bool {
        self.under_attack.load().is_some()
    }

    // ----- flagged networks

    pub fn asn_flag(&self, asn: u32) -> Option<AsnFlag> {
        if self.asn_flag_count.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let flag = self.asn_flags.get(&asn)?;
        (flag.until > now()).then(|| flag.clone())
    }

    pub async fn flag_asn(&self, flag: AsnFlag) -> AsnFlag {
        if self.asn_flags.insert(flag.asn, flag.clone()).is_none() {
            self.asn_flag_count.fetch_add(1, Ordering::Relaxed);
        }
        self.dirty.store(true, Ordering::Relaxed);
        if let Some(shared) = &self.shared {
            super::shared::attempt(shared, "asn flag", shared.flag_asn(&flag)).await;
        }
        flag
    }

    pub async fn clear_asn(&self, asn: u32) -> bool {
        let mut removed = self.asn_flags.remove(&asn).is_some();
        if removed {
            self.asn_flag_count.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(shared) = &self.shared {
            removed |= super::shared::attempt(shared, "asn clear", shared.clear_asn(asn))
                .await
                .is_some();
        }
        if removed {
            self.dirty.store(true, Ordering::Relaxed);
        }
        removed
    }

    pub fn asn_flags(&self) -> Vec<AsnFlag> {
        let now = now();
        let mut list: Vec<AsnFlag> = self
            .asn_flags
            .iter()
            .map(|f| f.clone())
            .filter(|f| f.until > now)
            .collect();
        list.sort_by_key(|f| f.created);
        list
    }

    // ----- under-attack mode

    pub fn under_attack(&self) -> Option<std::sync::Arc<UnderAttack>> {
        self.under_attack
            .load_full()
            .filter(|mode| mode.until > now())
    }

    /// Turn the mode on (`Some`) or off (`None`), here and on every
    /// instance.
    pub async fn set_under_attack(&self, mode: Option<UnderAttack>) {
        self.store_under_attack(mode.clone());
        if let Some(shared) = &self.shared {
            super::shared::attempt(
                shared,
                "under attack",
                shared.set_under_attack(mode.as_ref()),
            )
            .await;
        }
    }

    fn store_under_attack(&self, mode: Option<UnderAttack>) {
        let was = self.under_attack().is_some();
        let now_on = mode.as_ref().is_some_and(|m| m.until > now());
        self.under_attack.store(mode.map(std::sync::Arc::new));
        self.dirty.store(true, Ordering::Relaxed);
        if was != now_on {
            let factor = if now_on {
                *self.syn_factor.lock().unwrap()
            } else {
                1.0
            };
            self.announce(Change::Mode { syn_factor: factor });
        }
    }

    /// The SYN factor in force (1 outside the mode).
    pub fn current_syn_factor(&self) -> f64 {
        if self.under_attack().is_some() {
            *self.syn_factor.lock().unwrap()
        } else {
            1.0
        }
    }

    // ----- sharing

    /// Apply a change announced by another instance.
    pub fn apply(&self, message: super::shared::Message) {
        use super::shared::Message;
        match message {
            Message::Ban { ban } => {
                let cidr = ban.network().to_string();
                self.insert_ban(ban);
                self.announce(Change::Ban { cidr });
            }
            Message::Unban { ip, prefix_len } => {
                let net = match prefix_len {
                    Some(len) => IpNet::new(ip, len).map(|n| n.trunc()).ok(),
                    None => Some(client_net(ip)),
                };
                if let Some(net) = net
                    && self.remove_ban(net, prefix_len.is_some()).is_some()
                {
                    self.announce(Change::Unban {
                        cidr: net.to_string(),
                    });
                }
            }
            Message::Throttle { throttle } => {
                let change = Change::Throttle {
                    cidr: client_net(throttle.ip).to_string(),
                    connections_per_second: throttle.connections_per_second,
                };
                self.insert_throttle(throttle);
                self.announce(change);
            }
            Message::Unthrottle { ip } => {
                if self.throttles.remove(&client_key(ip)).is_some() {
                    self.throttle_count.fetch_sub(1, Ordering::Relaxed);
                    self.announce(Change::Unthrottle {
                        cidr: client_net(ip).to_string(),
                    });
                }
            }
            Message::Ja4Ban { ban } => {
                self.ja4_bans.insert(ban.ja4.clone(), ban);
            }
            Message::Ja4Unban { ja4 } => {
                self.ja4_bans.remove(&ja4);
            }
            Message::Asn { flag } => {
                if self.asn_flags.insert(flag.asn, flag).is_none() {
                    self.asn_flag_count.fetch_add(1, Ordering::Relaxed);
                }
            }
            Message::AsnClear { asn } => {
                if self.asn_flags.remove(&asn).is_some() {
                    self.asn_flag_count.fetch_sub(1, Ordering::Relaxed);
                }
            }
            Message::UnderAttack { mode } => self.store_under_attack(mode),
            // Scores and policies are other modules'.
            Message::Score { .. } | Message::Policy { .. } | Message::Patches => {}
        }
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// Adopt the shared lists.
    pub fn replace(&self, shared: super::shared::Snapshot) {
        let keep: std::collections::HashSet<IpNet> = shared.bans.iter().map(Ban::network).collect();
        self.bans.retain(|_, b| keep.contains(&b.network()));
        self.net_bans.retain(|net, _| keep.contains(net));
        for ban in shared.bans {
            self.insert_ban(ban);
        }
        self.ban_count.store(self.bans.len(), Ordering::Relaxed);
        self.net_count.store(self.net_bans.len(), Ordering::Relaxed);
        let keep: std::collections::HashSet<IpAddr> =
            shared.throttles.iter().map(|t| client_key(t.ip)).collect();
        self.throttles.retain(|ip, _| keep.contains(ip));
        for throttle in shared.throttles {
            self.throttles.insert(client_key(throttle.ip), throttle);
        }
        self.throttle_count
            .store(self.throttles.len(), Ordering::Relaxed);
        self.ja4_bans.clear();
        for ban in shared.ja4_bans {
            self.ja4_bans.insert(ban.ja4.clone(), ban);
        }
        self.asn_flags.clear();
        for flag in shared.asn_flags {
            self.asn_flags.insert(flag.asn, flag);
        }
        self.asn_flag_count
            .store(self.asn_flags.len(), Ordering::Relaxed);
        if self.under_attack.load_full().as_deref() != shared.under_attack.as_ref() {
            self.store_under_attack(shared.under_attack);
        }
        self.dirty.store(true, Ordering::Relaxed);
        self.announce(Change::Resync);
    }

    /// Everything this instance enforces, for seeding Redis.
    pub fn snapshot(&self) -> super::shared::Snapshot {
        super::shared::Snapshot {
            bans: self.bans(),
            throttles: self.throttles(),
            ja4_bans: self.ja4_bans(),
            asn_flags: self.asn_flags(),
            under_attack: self.under_attack().map(|m| (*m).clone()),
        }
    }

    /// Drop expired windows and enforcement.
    pub fn sweep(&self) {
        let now = now();
        self.counters.retain(|_, w| w.end > now);
        let mut expired = Vec::new();
        self.bans.retain(|_, b| {
            let live = b.until > now;
            if !live {
                expired.push(Change::Unban {
                    cidr: b.network().to_string(),
                });
            }
            live
        });
        self.net_bans.retain(|net, b| {
            let live = b.until > now;
            if !live {
                expired.push(Change::Unban {
                    cidr: net.to_string(),
                });
            }
            live
        });
        self.ban_count.store(self.bans.len(), Ordering::Relaxed);
        self.net_count.store(self.net_bans.len(), Ordering::Relaxed);
        self.throttles.retain(|_, t| {
            let live = t.until > now;
            if !live {
                expired.push(Change::Unthrottle {
                    cidr: client_net(t.ip).to_string(),
                });
            }
            live
        });
        self.throttle_count
            .store(self.throttles.len(), Ordering::Relaxed);
        let before = self.ja4_bans.len() + self.asn_flags.len();
        self.ja4_bans.retain(|_, b| b.until > now);
        self.asn_flags.retain(|_, f| f.until > now);
        self.asn_flag_count
            .store(self.asn_flags.len(), Ordering::Relaxed);
        if let Some(mode) = self.under_attack.load_full()
            && mode.until <= now
        {
            self.store_under_attack(None);
        }
        if !expired.is_empty() || before != self.ja4_bans.len() + self.asn_flags.len() {
            self.dirty.store(true, Ordering::Relaxed);
        }
        for change in expired {
            self.announce(change);
        }
    }

    /// Stop writing the state file (a successor process has taken over).
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Relaxed);
    }

    /// Write the state files if anything changed.
    pub async fn persist(&self) {
        if self.retired.load(Ordering::Relaxed) || !self.dirty.swap(false, Ordering::Relaxed) {
            return;
        }
        let mut writes = Vec::new();
        if let Some(path) = self.bans_file.clone()
            && let Ok(bytes) = serde_json::to_vec_pretty(&self.bans())
        {
            writes.push((path, bytes));
        }
        if let Some(path) = self.enforcement_file.clone()
            && let Ok(bytes) = serde_json::to_vec_pretty(&Persisted {
                throttles: self.throttles(),
                ja4_bans: self.ja4_bans(),
                asn_flags: self.asn_flags(),
                under_attack: self.under_attack().map(|m| (*m).clone()),
            })
        {
            writes.push((path, bytes));
        }
        if writes.is_empty() {
            return;
        }
        let written = tokio::task::spawn_blocking(move || {
            for (path, bytes) in writes {
                wafi_common::util::atomic_write(&path, &bytes, 0o640)?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await;
        if !matches!(written, Ok(Ok(()))) {
            self.dirty.store(true, Ordering::Relaxed);
            tracing::warn!("could not persist the security state");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_windows() {
        let state = State::new(None);
        assert_eq!(
            state.hit_at("k", 60, 120),
            Hit {
                count: 1,
                retry_after: 60
            }
        );
        assert_eq!(
            state.hit_at("k", 60, 150),
            Hit {
                count: 2,
                retry_after: 30
            }
        );
        assert_eq!(state.hit_at("other", 60, 150).count, 1);
        assert_eq!(
            state.hit_at("k", 60, 180),
            Hit {
                count: 1,
                retry_after: 60
            }
        );
    }

    #[tokio::test]
    async fn bans_expire_and_persist() {
        let dir = std::env::temp_dir().join(format!("wafi-state-{}", wafi_common::rand::u64(..)));
        let file = dir.join("bans.json");
        let state = State::new(Some(file.clone()));
        let ip: IpAddr = "198.51.100.4".parse().unwrap();
        state.ban(ip, 600, "manual").await;
        state.ban("2001:db8::1".parse().unwrap(), 600, "x").await;
        assert_eq!(
            state
                .banned("::ffff:198.51.100.4".parse().unwrap())
                .unwrap()
                .reason,
            "manual"
        );
        state.persist().await;

        let restored = State::new(Some(file.clone()));
        assert_eq!(restored.bans().len(), 2);
        assert!(restored.unban(ip).await);
        assert!(restored.banned(ip).is_none());
        restored.persist().await;
        assert_eq!(State::new(Some(file)).bans().len(), 1);

        state.ban(ip, 0, "expired").await;
        assert!(state.banned(ip).is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn network_bans_cover_their_addresses() {
        let state = State::new(None);
        let mut changes = state.subscribe();
        state
            .ban_net("203.0.113.77/24".parse().unwrap(), 600, "escalation")
            .await;
        assert_eq!(
            changes.try_recv().unwrap(),
            Change::Ban {
                cidr: "203.0.113.0/24".into()
            }
        );
        assert!(state.banned("203.0.113.9".parse().unwrap()).is_some());
        assert!(state.banned("203.0.114.9".parse().unwrap()).is_none());
        assert!(state.net_banned("203.0.113.0/24".parse().unwrap()));
        // A client ban and a network ban side by side.
        state.ban("2001:db8::7".parse().unwrap(), 600, "x").await;
        assert_eq!(
            changes.try_recv().unwrap(),
            Change::Ban {
                cidr: "2001:db8::/64".into()
            }
        );
        assert_eq!(state.bans().len(), 2);
        assert!(
            state
                .unban_net("203.0.113.0".parse().unwrap(), Some(24))
                .await
        );
        assert!(state.banned("203.0.113.9".parse().unwrap()).is_none());
        assert_eq!(
            changes.try_recv().unwrap(),
            Change::Unban {
                cidr: "203.0.113.0/24".into()
            }
        );
    }

    #[tokio::test]
    async fn throttles_flags_and_modes_persist_and_expire() {
        let dir = std::env::temp_dir().join(format!("wafi-state-{}", wafi_common::rand::u64(..)));
        let file = dir.join("bans.json");
        let state = State::new(Some(file.clone()));
        let ip: IpAddr = "198.51.100.8".parse().unwrap();
        state.throttle(ip, 600, 2, 3, "reputation").await;
        state
            .ban_ja4("t13d1516h2_8daaf6152771_e5627efa2ab1", 600, "tool")
            .await;
        state
            .flag_asn(AsnFlag {
                asn: 64500,
                until: now() + 600,
                created: now(),
                reason: "bans".into(),
                action: FlagAction::Challenge,
                requests_per_minute: 30,
            })
            .await;
        *state.syn_factor.lock().unwrap() = 0.5;
        let mut changes = state.subscribe();
        state
            .set_under_attack(Some(UnderAttack {
                since: now(),
                until: now() + 600,
                reason: "test".into(),
                auto: false,
            }))
            .await;
        assert_eq!(
            changes.try_recv().unwrap(),
            Change::Mode { syn_factor: 0.5 }
        );
        assert_eq!(state.current_syn_factor(), 0.5);
        state.persist().await;

        let restored = State::new(Some(file));
        assert_eq!(restored.throttled(ip).unwrap().requests_per_second, 3);
        assert!(
            restored
                .ja4_banned("t13d1516h2_8daaf6152771_e5627efa2ab1")
                .is_some()
        );
        assert_eq!(
            restored.asn_flag(64500).unwrap().action,
            FlagAction::Challenge
        );
        assert!(restored.under_attack().is_some());

        assert!(restored.unthrottle(ip).await);
        assert!(restored.throttled(ip).is_none());
        restored.set_under_attack(None).await;
        assert!(restored.under_attack().is_none());
        // Expired entries are swept, and the driver is told.
        let mut changes = restored.subscribe();
        restored.throttle(ip, 0, 1, 1, "short").await;
        let _ = changes.try_recv();
        restored.sweep();
        assert_eq!(
            changes.try_recv().unwrap(),
            Change::Unthrottle {
                cidr: "198.51.100.8/32".into()
            }
        );
        std::fs::remove_dir_all(dir).unwrap();
    }
}
