//! `wafi-gateway xdp run`: loads the XDP guard (xdp/xdp_guard.c) onto the
//! public interface and keeps its tables in step with the gateway: the
//! gateway's bans and chosen `[ip_sets]` are dropped in the network driver,
//! each source's new-connection (SYN) rate is capped, and throttled sources
//! get their own, lower rate. It follows the gateway's enforcement stream
//! (server-sent events), so a ban reaches the driver as it is made; a full
//! snapshot every 30 seconds (and whenever the stream is down) is the
//! fallback.
//!
//! It runs as its own privileged service (CAP_BPF, CAP_NET_ADMIN), reading
//! the gateway through the admin API, so the gateway itself stays
//! unprivileged. The program is attached through a BPF link: when this
//! process stops, for any reason, the filter is gone and traffic flows as
//! without it.

use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, bail};
use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{Array, HashMap as BpfHashMap, MapData, PerCpuArray};
use aya::programs::{Xdp, XdpMode};

use crate::config::{Config, XdpAttach};
use crate::security::ipset::IpSet;
use serde_json::json;

static OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp_guard.o"));

/// Azure's virtual public IP for platform services, never dropped.
const AZURE_PLATFORM: &str = "168.63.129.16/32";

/// Where the statistics table is pinned for `wafi-gateway xdp status`.
pub const STATS_PIN: &str = "/sys/fs/bpf/wafi-xdp-stats";

const STATS: [&str; 10] = [
    "passed",
    "allowed",
    "denied",
    "syn_limited",
    "syn",
    "closed_port",
    "syn_cookie",
    "quic_limited",
    "throttled",
    "udp_limited",
];

/// How often the whole enforcement is read even while the stream runs.
const SNAPSHOT_EVERY: Duration = Duration::from_secs(30);

/// A source as the program keys it: IPv4 address, or IPv6 /64.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Source {
    family: u32,
    addr: [u8; 16],
}

// SAFETY: plain bytes, the layout of `struct source` in xdp_guard.c.
unsafe impl aya::Pod for Source {}

#[repr(C)]
#[derive(Clone, Copy)]
struct ThrottleRate {
    interval_ns: u64,
    tolerance_ns: u64,
}

// SAFETY: plain integers, the layout of `struct throttle` in xdp_guard.c.
unsafe impl aya::Pod for ThrottleRate {}

/// The source key of a throttled client's network (`a.b.c.d/32` or an
/// IPv6 /64).
fn source_of(cidr: &str) -> Option<Source> {
    let net: ipnet::IpNet = cidr.parse().ok()?;
    let mut addr = [0u8; 16];
    match net.addr() {
        IpAddr::V4(v4) => {
            addr[..4].copy_from_slice(&v4.octets());
            Some(Source { family: 4, addr })
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => {
                addr[..4].copy_from_slice(&v4.octets());
                Some(Source { family: 4, addr })
            }
            None => {
                addr[..8].copy_from_slice(&v6.octets()[..8]);
                Some(Source { family: 6, addr })
            }
        },
    }
}

/// What the gateway enforces in the driver.
#[derive(Default, Clone, Debug, PartialEq)]
struct Enforcement {
    bans: Prefixes,
    /// Throttled sources and their new connections per second.
    throttles: std::collections::HashMap<Source, u32>,
    syn_factor: f64,
}

fn parse_enforcement(body: &serde_json::Value) -> Enforcement {
    let mut bans = Prefixes::default();
    for cidr in body["bans"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c.as_str())
    {
        if let Ok(net) = cidr.parse::<ipnet::IpNet>() {
            add(&mut bans, net);
        }
    }
    let throttles = body["throttles"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|t| {
            Some((
                source_of(t["cidr"].as_str()?)?,
                t["connections_per_second"]
                    .as_u64()?
                    .clamp(1, u32::MAX as u64) as u32,
            ))
        })
        .collect();
    Enforcement {
        bans,
        throttles,
        syn_factor: body["syn_factor"].as_f64().unwrap_or(1.0).clamp(0.01, 1.0),
    }
}

/// What the stream delivers.
#[derive(Debug)]
enum Streamed {
    Snapshot(Enforcement),
    Change(serde_json::Value),
    Down,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Settings {
    syn_interval_ns: u64,
    syn_tolerance_ns: u64,
    drop_closed_ports: u64,
    syn_cookies: u64,
    /// Network byte order.
    quic_port: u64,
    quic_interval_ns: u64,
    quic_tolerance_ns: u64,
    udp_interval_ns: u64,
    udp_tolerance_ns: u64,
}

// SAFETY: plain integers, the layout of `struct config` in xdp_guard.c.
unsafe impl aya::Pod for Settings {}

/// One prefix table (IPv4 or IPv6) and what this process put in it.
struct Table<const N: usize> {
    map: LpmTrie<MapData, [u8; N], u8>,
    entries: HashSet<([u8; N], u32)>,
}

impl<const N: usize> Table<N> {
    fn new(map: aya::maps::Map) -> anyhow::Result<Self> {
        Ok(Self {
            map: LpmTrie::try_from(map)?,
            entries: HashSet::new(),
        })
    }

    fn insert(&mut self, entry: ([u8; N], u32)) -> anyhow::Result<bool> {
        if self.entries.contains(&entry) {
            return Ok(false);
        }
        self.map.insert(&Key::new(entry.1, entry.0), &1, 0)?;
        self.entries.insert(entry);
        Ok(true)
    }

    fn remove(&mut self, entry: &([u8; N], u32)) -> bool {
        if !self.entries.remove(entry) {
            return false;
        }
        let _ = self.map.remove(&Key::new(entry.1, entry.0));
        true
    }

    /// Make the table hold exactly `wanted`.
    fn sync(&mut self, wanted: &HashSet<([u8; N], u32)>) -> anyhow::Result<(usize, usize)> {
        let (mut added, mut removed) = (0, 0);
        for entry in wanted.difference(&self.entries.clone()) {
            self.map.insert(&Key::new(entry.1, entry.0), &1, 0)?;
            self.entries.insert(*entry);
            added += 1;
        }
        for entry in self.entries.clone().difference(wanted) {
            let _ = self.map.remove(&Key::new(entry.1, entry.0));
            self.entries.remove(entry);
            removed += 1;
        }
        Ok((added, removed))
    }
}

type Prefixes = (HashSet<([u8; 4], u32)>, HashSet<([u8; 16], u32)>);

/// One prefix, as [`add`] files it.
fn one(net: ipnet::IpNet) -> Prefixes {
    let mut prefixes = Prefixes::default();
    add(&mut prefixes, net);
    prefixes
}

fn add(prefixes: &mut Prefixes, net: ipnet::IpNet) {
    match net {
        ipnet::IpNet::V4(n) => {
            prefixes
                .0
                .insert((n.network().octets(), n.prefix_len() as u32));
        }
        ipnet::IpNet::V6(n) => match n.network().to_ipv4_mapped() {
            // IPv4-mapped entries match IPv4 packets.
            Some(v4) if n.prefix_len() >= 96 => {
                prefixes.0.insert((v4.octets(), n.prefix_len() as u32 - 96));
            }
            _ => {
                prefixes
                    .1
                    .insert((n.network().octets(), n.prefix_len() as u32));
            }
        },
    }
}

fn set_prefixes(set: &IpSet) -> Prefixes {
    let mut prefixes = Prefixes::default();
    for net in set.to_cidrs() {
        add(&mut prefixes, net);
    }
    prefixes
}

/// Reads bans and IP sets from the gateway's admin API.
struct Gateway {
    http: wafi_http::client::Client,
    base: String,
    token: String,
}

impl Gateway {
    async fn get(&self, path: &str) -> anyhow::Result<serde_json::Value> {
        Ok(self
            .http
            .get(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .timeout(Duration::from_secs(10))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    /// What the gateway enforces now: bans (clients and networks),
    /// throttles, the SYN factor.
    async fn enforcement(&self) -> anyhow::Result<Enforcement> {
        Ok(parse_enforcement(
            &self.get("/admin/v1/security/enforcement").await?,
        ))
    }

    /// Follow the gateway's enforcement stream, reconnecting with backoff;
    /// `Down` whenever it breaks.
    async fn follow(self: std::sync::Arc<Self>, out: tokio::sync::mpsc::Sender<Streamed>) {
        use futures_util::StreamExt;
        let mut backoff = Duration::from_secs(1);
        loop {
            let response = self
                .http
                .get(format!(
                    "{}/admin/v1/security/enforcement/stream",
                    self.base
                ))
                .bearer_auth(&self.token)
                .send()
                .await
                .and_then(|r| r.error_for_status());
            match response {
                Ok(response) => {
                    backoff = Duration::from_secs(1);
                    let mut body = response.bytes_stream();
                    let mut buffer = String::new();
                    let (mut event, mut data) = (String::new(), String::new());
                    'read: while let Some(chunk) = body.next().await {
                        let Ok(chunk) = chunk else { break };
                        buffer.push_str(&String::from_utf8_lossy(&chunk));
                        while let Some(end) = buffer.find('\n') {
                            let line: String = buffer.drain(..=end).collect();
                            let line = line.trim_end_matches(['\r', '\n']);
                            if line.is_empty() {
                                let parsed = serde_json::from_str::<serde_json::Value>(&data);
                                let item = match (event.as_str(), parsed) {
                                    ("snapshot", Ok(v)) => {
                                        Some(Streamed::Snapshot(parse_enforcement(&v)))
                                    }
                                    ("change", Ok(v)) => Some(Streamed::Change(v)),
                                    _ => None,
                                };
                                if let Some(item) = item
                                    && out.send(item).await.is_err()
                                {
                                    return;
                                }
                                event.clear();
                                data.clear();
                            } else if let Some(v) = line.strip_prefix("event:") {
                                event = v.trim().to_string();
                            } else if let Some(v) = line.strip_prefix("data:") {
                                data.push_str(v.trim_start());
                            }
                            if buffer.len() > 4 << 20 {
                                break 'read;
                            }
                        }
                    }
                }
                Err(e) => tracing::debug!(error = %e, "enforcement stream unavailable"),
            }
            if out.send(Streamed::Down).await.is_err() {
                return;
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    /// The networks of countries and ASNs, from the gateway's geo databases.
    async fn geo(&self, countries: &[String], asns: &[u32]) -> anyhow::Result<IpSet> {
        let asns: Vec<String> = asns.iter().map(u32::to_string).collect();
        let body = self
            .get(&format!(
                "/admin/v1/security/geo_networks?countries={}&asns={}",
                countries.join(","),
                asns.join(",")
            ))
            .await?;
        IpSet::parse(
            body["cidrs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|c| c.as_str()),
        )
    }

    async fn ip_set(&self, name: &str) -> anyhow::Result<IpSet> {
        let body = self
            .get(&format!("/admin/v1/security/ip_sets/{name}"))
            .await?;
        IpSet::parse(
            body["cidrs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|c| c.as_str()),
        )
    }
}

/// What the configuration sets in the kernel; compared on reload.
#[derive(PartialEq)]
struct Applied {
    allowed: Prefixes,
    settings: [u64; 9],
    open_ports: HashSet<u16>,
    /// The `[[udp]]` proxies' ports.
    udp_ports: HashSet<u16>,
}

fn applied(config: &Config) -> anyhow::Result<Applied> {
    let xdp = config
        .xdp
        .as_ref()
        .context("no [xdp] section in the configuration")?;
    // Allowed sources; Azure's platform address (health probes, DHCP, DNS)
    // always passes.
    let allow = IpSet::parse(
        xdp.allow
            .iter()
            .chain(&config.edge.trusted_proxies)
            .map(String::as_str)
            .chain([AZURE_PLATFORM]),
    )?;
    let interval = |rate: u32| {
        if rate == 0 {
            0
        } else {
            1_000_000_000 / u64::from(rate)
        }
    };
    let (syn, quic, udp) = (
        interval(xdp.syn_per_second),
        interval(xdp.quic_per_second),
        interval(xdp.udp_per_second),
    );
    let quic_port = if config.http3 {
        u64::from(config.listen.port().to_be())
    } else {
        0
    };
    let mut open_ports: HashSet<u16> = xdp.open_ports.iter().copied().collect();
    open_ports.insert(config.listen.port());
    open_ports.extend(config.http_redirect_listen.map(|a| a.port()));
    open_ports.extend(config.tcp.iter().map(|t| t.listen.port()));
    Ok(Applied {
        allowed: set_prefixes(&allow),
        settings: [
            syn,
            syn * u64::from(xdp.syn_burst),
            u64::from(xdp.drop_closed_ports),
            u64::from(xdp.syn_cookies),
            quic_port,
            quic,
            quic * u64::from(xdp.quic_burst),
            udp,
            udp * u64::from(xdp.udp_burst),
        ],
        open_ports,
        udp_ports: config.udp.iter().map(|u| u.listen.port()).collect(),
    })
}

/// The kernel side: the program's tables.
struct Kernel {
    deny4: Table<4>,
    deny6: Table<16>,
    allow4: Table<4>,
    allow6: Table<16>,
    settings: Array<MapData, Settings>,
    ports: Array<MapData, u8>,
    open: HashSet<u16>,
    udp_ports: Array<MapData, u8>,
    udp_open: HashSet<u16>,
    throttles: BpfHashMap<MapData, Source, ThrottleRate>,
    throttled: std::collections::HashMap<Source, u32>,
    /// The SYN factor the settings were applied with.
    factor: f64,
}

/// A rate as the program counts it: nanoseconds between packets.
fn interval(per_second: u32) -> u64 {
    1_000_000_000 / u64::from(per_second.max(1))
}

impl Kernel {
    /// The configuration, rates scaled by `factor` (the under-attack mode).
    fn apply(&mut self, applied: &Applied, factor: f64) -> anyhow::Result<()> {
        self.allow4.sync(&applied.allowed.0)?;
        self.allow6.sync(&applied.allowed.1)?;
        let s = &applied.settings;
        let scale = |ns: u64| (ns as f64 / factor.clamp(0.01, 1.0)) as u64;
        self.settings.set(
            0,
            &Settings {
                syn_interval_ns: scale(s[0]),
                syn_tolerance_ns: scale(s[1]),
                drop_closed_ports: s[2],
                syn_cookies: s[3],
                quic_port: s[4],
                quic_interval_ns: scale(s[5]),
                quic_tolerance_ns: scale(s[6]),
                udp_interval_ns: scale(s[7]),
                udp_tolerance_ns: scale(s[8]),
            },
            0,
        )?;
        self.factor = factor;
        for port in self.open.difference(&applied.open_ports) {
            self.ports.set(u32::from(*port), &0, 0)?;
        }
        for port in &applied.open_ports {
            self.ports.set(u32::from(*port), &1, 0)?;
        }
        self.open = applied.open_ports.clone();
        for port in self.udp_open.difference(&applied.udp_ports) {
            self.udp_ports.set(u32::from(*port), &0, 0)?;
        }
        for port in &applied.udp_ports {
            self.udp_ports.set(u32::from(*port), &1, 0)?;
        }
        self.udp_open = applied.udp_ports.clone();
        Ok(())
    }

    fn throttle(&mut self, source: Source, per_second: u32) -> anyhow::Result<()> {
        // A burst of two connections, then the rate.
        let rate = ThrottleRate {
            interval_ns: interval(per_second),
            tolerance_ns: interval(per_second) * 2,
        };
        self.throttles.insert(&source, &rate, 0)?;
        self.throttled.insert(source, per_second);
        Ok(())
    }

    fn unthrottle(&mut self, source: &Source) {
        if self.throttled.remove(source).is_some() {
            let _ = self.throttles.remove(source);
        }
    }

    /// Make the throttle table hold exactly `wanted`.
    fn sync_throttles(
        &mut self,
        wanted: &std::collections::HashMap<Source, u32>,
    ) -> anyhow::Result<()> {
        let current = self.throttled.clone();
        for source in current.keys().filter(|s| !wanted.contains_key(*s)) {
            self.unthrottle(source);
        }
        for (source, rate) in wanted {
            if current.get(source) != Some(rate) {
                self.throttle(*source, *rate)?;
            }
        }
        Ok(())
    }
}

pub async fn run(path: &std::path::Path) -> anyhow::Result<()> {
    let mut config = Config::load(path)?;
    let settings = config
        .xdp
        .clone()
        .context("no [xdp] section in the configuration")?;
    if OBJECT.is_empty() {
        bail!("this wafi-gateway was built without clang, so without the XDP guard");
    }
    let mut ebpf = aya::Ebpf::load(OBJECT)
        .context("loading the XDP guard (needs CAP_BPF and CAP_NET_ADMIN)")?;
    let map = |ebpf: &mut aya::Ebpf, name: &str| ebpf.take_map(name).context(name.to_string());
    let mut kernel = Kernel {
        deny4: Table::new(map(&mut ebpf, "deny_v4")?)?,
        deny6: Table::new(map(&mut ebpf, "deny_v6")?)?,
        allow4: Table::new(map(&mut ebpf, "allow_v4")?)?,
        allow6: Table::new(map(&mut ebpf, "allow_v6")?)?,
        settings: Array::try_from(map(&mut ebpf, "settings")?)?,
        ports: Array::try_from(map(&mut ebpf, "open_ports")?)?,
        open: HashSet::new(),
        udp_ports: Array::try_from(map(&mut ebpf, "udp_ports")?)?,
        udp_open: HashSet::new(),
        throttles: BpfHashMap::try_from(map(&mut ebpf, "throttles")?)?,
        throttled: std::collections::HashMap::new(),
        factor: 1.0,
    };
    let stats = map(&mut ebpf, "stats")?;
    let _ = std::fs::remove_file(STATS_PIN);
    if let Err(e) = stats.pin(STATS_PIN) {
        tracing::warn!(error = %e, "could not pin the statistics for `wafi-gateway xdp status`");
    }
    let stats: PerCpuArray<MapData, u64> = PerCpuArray::try_from(stats)?;
    let mut current = applied(&config)?;
    kernel.apply(&current, 1.0)?;

    let program: &mut Xdp = ebpf
        .program_mut("xdp_guard")
        .context("xdp_guard")?
        .try_into()?;
    program.load()?;
    let iface = settings.interface.as_str();
    let name = std::ffi::CString::new(iface).context("xdp.interface")?;
    if settings.mode != XdpAttach::Generic {
        // Hyper-V/Azure (netvsc) runs XDP in the driver only with LRO off;
        // harmless elsewhere.
        match std::process::Command::new("ethtool")
            .args(["-K", iface, "lro", "off"])
            .output()
        {
            Ok(out) if out.status.success() => {
                tracing::info!(interface = iface, "LRO off for native XDP")
            }
            _ => tracing::debug!(interface = iface, "could not turn LRO off"),
        }
    }
    let native = match settings.mode {
        XdpAttach::Native => {
            program.attach(&name, XdpMode::Driver)?;
            true
        }
        XdpAttach::Generic => {
            program.attach(&name, XdpMode::Skb)?;
            false
        }
        XdpAttach::Auto => match program.attach(&name, XdpMode::Driver) {
            Ok(_) => true,
            Err(e) => {
                tracing::warn!(error = %e, interface = iface, "native XDP refused (on Azure: ethtool -K {iface} lro off); using generic XDP");
                program.attach(&name, XdpMode::Skb)?;
                false
            }
        },
    };
    let mode = if native { "native" } else { "generic" };
    tracing::info!(
        interface = iface,
        mode,
        syn_per_second = settings.syn_per_second,
        syn_cookies = settings.syn_cookies,
        drop_closed_ports = settings.drop_closed_ports,
        allowed = current.allowed.0.len() + current.allowed.1.len(),
        "XDP guard attached"
    );

    let token = std::fs::read_to_string(&config.admin_token_file)
        .with_context(|| format!("reading {}", config.admin_token_file.display()))?
        .trim()
        .to_string();
    let gateway = std::sync::Arc::new(Gateway {
        http: wafi_http::client::Client::builder().no_proxy().build()?,
        base: format!("http://{}", config.admin_listen),
        token,
    });
    let (stream_tx, mut stream) = tokio::sync::mpsc::channel(1024);
    let follower = tokio::spawn(gateway.clone().follow(stream_tx));
    let mut tick = tokio::time::interval(Duration::from_secs(settings.sync_secs));
    let mut reported = std::time::Instant::now();
    let mut written = std::time::Instant::now() - Duration::from_secs(60);
    let mut reread = std::time::Instant::now();
    let mut sets: Vec<(String, IpSet)> = Vec::new();
    let mut sets_fetched: Option<std::time::Instant> = None;
    let mut geo: Prefixes = Prefixes::default();
    let mut geo_fetched: Option<std::time::Instant> = None;
    // The gateway's enforcement as last applied, and whether the stream
    // keeps it current.
    let mut enforced = Enforcement {
        syn_factor: 1.0,
        ..Default::default()
    };
    let mut streaming = false;
    let mut snapshot_at: Option<std::time::Instant> = None;
    // Prefixes from IP sets and countries (not to be removed by an unban).
    let mut listed: Prefixes = Prefixes::default();
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    loop {
        let mut reload = false;
        let mut pushed = None;
        tokio::select! {
            _ = tick.tick() => {}
            Some(item) = stream.recv() => pushed = Some(item),
            _ = hangup.recv() => reload = true,
            _ = tokio::signal::ctrl_c() => break,
            _ = terminate.recv() => break,
        }
        match pushed {
            // A change as it happens: straight into the tables.
            Some(Streamed::Change(change)) => {
                streaming = true;
                if let Err(e) = apply_change(&mut kernel, &mut enforced, &listed, &current, &change)
                {
                    tracing::warn!(error = %format!("{e:#}"), "XDP: could not apply a change");
                }
                continue;
            }
            Some(Streamed::Snapshot(snapshot)) => {
                streaming = true;
                enforced = snapshot;
                snapshot_at = Some(std::time::Instant::now());
                tracing::debug!("XDP: following the gateway's enforcement stream");
            }
            Some(Streamed::Down) => {
                if streaming {
                    tracing::warn!("XDP: enforcement stream lost; polling until it is back");
                }
                streaming = false;
                continue;
            }
            None => {}
        }
        // The configuration (allowed sources, rates, ports, countries) is
        // read again on SIGHUP and every 30 s; a broken one is ignored.
        if reload || reread.elapsed() > Duration::from_secs(30) {
            reread = std::time::Instant::now();
            match Config::load(path).and_then(|c| applied(&c).map(|a| (c, a))) {
                Ok((fresh, wanted)) => {
                    let geo_changed = fresh
                        .xdp
                        .as_ref()
                        .map(|x| (&x.deny_countries, &x.deny_asns))
                        != config
                            .xdp
                            .as_ref()
                            .map(|x| (&x.deny_countries, &x.deny_asns));
                    if wanted != current {
                        kernel.apply(&wanted, enforced.syn_factor)?;
                        tracing::info!("XDP settings reloaded");
                        current = wanted;
                    }
                    let sets_changed = fresh.xdp.as_ref().map(|x| &x.deny_ip_sets)
                        != config.xdp.as_ref().map(|x| &x.deny_ip_sets);
                    if sets_changed {
                        sets_fetched = None;
                    }
                    if geo_changed {
                        geo_fetched = None;
                    }
                    config = fresh;
                }
                Err(e) => {
                    tracing::warn!(error = %format!("{e:#}"), "XDP: configuration not reloaded (keeping the current one)")
                }
            }
        }
        let xdp = config.xdp.clone().unwrap_or(settings.clone());
        // IP sets change at most every few minutes; countries with their
        // databases.
        if sets_fetched.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
            let mut fresh = Vec::new();
            for name in &xdp.deny_ip_sets {
                match gateway.ip_set(name).await {
                    Ok(set) => fresh.push((name.clone(), set)),
                    Err(e) => {
                        tracing::warn!(set = %name, error = %format!("{e:#}"), "could not read the IP set; keeping the last copy")
                    }
                }
            }
            if fresh.len() == xdp.deny_ip_sets.len() {
                sets = fresh;
                sets_fetched = Some(std::time::Instant::now());
            }
        }
        if geo_fetched.is_none_or(|t| t.elapsed() > Duration::from_secs(600)) {
            if xdp.deny_countries.is_empty() && xdp.deny_asns.is_empty() {
                geo = Prefixes::default();
                geo_fetched = Some(std::time::Instant::now());
            } else {
                match gateway.geo(&xdp.deny_countries, &xdp.deny_asns).await {
                    Ok(set) => {
                        geo = set_prefixes(&set);
                        geo_fetched = Some(std::time::Instant::now());
                        tracing::info!(
                            networks = geo.0.len() + geo.1.len(),
                            "XDP: countries and networks loaded"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "could not read the countries' networks; keeping the last copy")
                    }
                }
            }
        }
        // Without the stream (or every 30 s with it), the whole
        // enforcement is read.
        if !streaming || snapshot_at.is_none_or(|t| t.elapsed() > SNAPSHOT_EVERY) {
            match gateway.enforcement().await {
                Ok(fresh) => {
                    enforced = fresh;
                    snapshot_at = Some(std::time::Instant::now());
                }
                Err(e) => {
                    // Keep the tables as they are: never open up on an error.
                    tracing::warn!(error = %format!("{e:#}"), "could not read the gateway's enforcement");
                    continue;
                }
            }
        }
        listed = Prefixes::default();
        for (_, set) in &sets {
            let p = set_prefixes(set);
            listed.0.extend(p.0);
            listed.1.extend(p.1);
        }
        listed.0.extend(geo.0.iter().copied());
        listed.1.extend(geo.1.iter().copied());
        let mut deny = listed.clone();
        deny.0.extend(enforced.bans.0.iter().copied());
        deny.1.extend(enforced.bans.1.iter().copied());
        let (a4, r4) = kernel.deny4.sync(&deny.0)?;
        let (a6, r6) = kernel.deny6.sync(&deny.1)?;
        if a4 + r4 + a6 + r6 > 0 {
            tracing::info!(
                added = a4 + a6,
                removed = r4 + r6,
                entries = deny.0.len() + deny.1.len(),
                "XDP deny list updated"
            );
        }
        kernel.sync_throttles(&enforced.throttles)?;
        set_factor(&mut kernel, &current, &mut enforced, None)?;
        if written.elapsed() >= Duration::from_secs(5) {
            written = std::time::Instant::now();
            let totals = read_stats(&stats)?;
            let state = json!({
                "updated": wafi_common::util::unix_now(),
                "mode": mode,
                "streaming": streaming,
                "deny_entries": deny.0.len() + deny.1.len(),
                "allow_entries": current.allowed.0.len() + current.allowed.1.len(),
                "throttle_entries": kernel.throttled.len(),
                "counters": totals.iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<serde_json::Map<_, _>>(),
            });
            if let Err(e) = write_stats(&xdp.stats_file, &state) {
                tracing::debug!(error = %format!("{e:#}"), "could not write the XDP statistics file");
            }
            if reported.elapsed() > Duration::from_secs(60) {
                reported = std::time::Instant::now();
                tracing::info!(?totals, "XDP guard counters");
            }
        }
    }
    follower.abort();
    let _ = std::fs::remove_file(STATS_PIN);
    let _ = std::fs::remove_file(&settings.stats_file);
    tracing::info!("XDP guard detached");
    Ok(())
}

/// The SYN factor (the under-attack mode): rates rescaled when it
/// changes. `to` is the new factor (`None`: re-apply the current one if the
/// kernel's differs).
fn set_factor(
    kernel: &mut Kernel,
    current: &Applied,
    enforced: &mut Enforcement,
    to: Option<f64>,
) -> anyhow::Result<()> {
    let factor = to.unwrap_or(enforced.syn_factor).clamp(0.01, 1.0);
    enforced.syn_factor = factor;
    if kernel.factor != factor {
        kernel.apply(current, factor)?;
        tracing::info!(factor, "XDP: SYN rates scaled (under-attack mode)");
    }
    Ok(())
}

/// One change from the gateway's stream, applied to the tables (an unban
/// leaves prefixes the IP sets and countries hold).
fn apply_change(
    kernel: &mut Kernel,
    enforced: &mut Enforcement,
    listed: &Prefixes,
    current: &Applied,
    change: &serde_json::Value,
) -> anyhow::Result<()> {
    let cidr = || {
        change["cidr"]
            .as_str()
            .and_then(|c| c.parse::<ipnet::IpNet>().ok())
    };
    match change["type"].as_str() {
        Some("ban") => {
            if let Some(net) = cidr() {
                let p = one(net);
                for e in &p.0 {
                    kernel.deny4.insert(*e)?;
                    enforced.bans.0.insert(*e);
                }
                for e in &p.1 {
                    kernel.deny6.insert(*e)?;
                    enforced.bans.1.insert(*e);
                }
                tracing::debug!(%net, "XDP: ban applied");
            }
        }
        Some("unban") => {
            if let Some(net) = cidr() {
                let p = one(net);
                for e in &p.0 {
                    enforced.bans.0.remove(e);
                    if !listed.0.contains(e) {
                        kernel.deny4.remove(e);
                    }
                }
                for e in &p.1 {
                    enforced.bans.1.remove(e);
                    if !listed.1.contains(e) {
                        kernel.deny6.remove(e);
                    }
                }
            }
        }
        Some("throttle") => {
            if let (Some(source), Some(rate)) = (
                change["cidr"].as_str().and_then(source_of),
                change["connections_per_second"].as_u64(),
            ) {
                let rate = rate.clamp(1, u32::MAX as u64) as u32;
                kernel.throttle(source, rate)?;
                enforced.throttles.insert(source, rate);
            }
        }
        Some("unthrottle") => {
            if let Some(source) = change["cidr"].as_str().and_then(source_of) {
                kernel.unthrottle(&source);
                enforced.throttles.remove(&source);
            }
        }
        Some("mode") => {
            let factor = change["syn_factor"].as_f64().unwrap_or(1.0);
            set_factor(kernel, current, enforced, Some(factor))?;
        }
        _ => {}
    }
    Ok(())
}

/// The statistics file, replaced whole (readable by the gateway).
fn write_stats(path: &std::path::Path, state: &serde_json::Value) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec(state)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// The guard's counters for the gateway's `/metrics` (from its statistics
/// file; nothing when the guard is not running).
pub fn metrics(path: &std::path::Path) -> String {
    let Ok(text) = std::fs::read_to_string(path) else {
        return String::new();
    };
    let Ok(state) = serde_json::from_str::<serde_json::Value>(&text) else {
        return String::new();
    };
    let age = wafi_common::util::unix_now() - state["updated"].as_f64().unwrap_or(0.0);
    let running = age < 30.0;
    let mut out = String::from(
        "# HELP wafi_gateway_xdp_attached 1 while the XDP guard runs (by mode)\n# TYPE wafi_gateway_xdp_attached gauge\n",
    );
    out.push_str(&format!(
        "wafi_gateway_xdp_attached{{mode=\"{}\"}} {}\n",
        state["mode"].as_str().unwrap_or("unknown"),
        u8::from(running)
    ));
    if !running {
        return out;
    }
    out.push_str("# HELP wafi_gateway_xdp_packets_total Packets seen by the XDP guard, by what it did\n# TYPE wafi_gateway_xdp_packets_total counter\n");
    if let Some(counters) = state["counters"].as_object() {
        for (name, value) in counters {
            out.push_str(&format!(
                "wafi_gateway_xdp_packets_total{{result=\"{name}\"}} {}\n",
                value.as_u64().unwrap_or(0)
            ));
        }
    }
    for (name, help) in [
        ("deny_entries", "Prefixes in the XDP deny list"),
        ("allow_entries", "Prefixes in the XDP allow list"),
        ("throttle_entries", "Sources throttled in the XDP guard"),
    ] {
        out.push_str(&format!(
            "# HELP wafi_gateway_xdp_{name} {help}\n# TYPE wafi_gateway_xdp_{name} gauge\nwafi_gateway_xdp_{name} {}\n",
            state[name].as_u64().unwrap_or(0)
        ));
    }
    out
}

fn read_stats(stats: &PerCpuArray<MapData, u64>) -> anyhow::Result<Vec<(&'static str, u64)>> {
    let mut out = Vec::new();
    for (i, name) in STATS.iter().enumerate() {
        let per_cpu = stats.get(&(i as u32), 0)?;
        out.push((*name, per_cpu.iter().sum()));
    }
    Ok(out)
}

/// Counters of a running guard (`wafi-gateway xdp status`).
pub fn status() -> anyhow::Result<Vec<(&'static str, u64)>> {
    let data =
        MapData::from_pin(STATS_PIN).context("no running XDP guard (statistics not pinned)")?;
    let stats: PerCpuArray<MapData, u64> =
        PerCpuArray::try_from(aya::maps::Map::PerCpuArray(data))?;
    read_stats(&stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforcement_from_the_gateway() {
        let e = parse_enforcement(&json!({
            "bans": ["198.51.100.1/32", "2001:db8::/64", "203.0.113.0/24", "::ffff:192.0.2.0/120", "junk"],
            "throttles": [
                {"cidr": "198.51.100.2/32", "connections_per_second": 3},
                {"cidr": "2001:db8:1::/64", "connections_per_second": 0},
                {"cidr": "nonsense", "connections_per_second": 3}
            ],
            "syn_factor": 0.5,
        }));
        assert!(e.bans.0.contains(&([198, 51, 100, 1], 32)));
        assert!(e.bans.0.contains(&([203, 0, 113, 0], 24)));
        // IPv4-mapped networks match IPv4 packets.
        assert!(e.bans.0.contains(&([192, 0, 2, 0], 24)));
        assert_eq!(e.bans.1.len(), 1);
        assert_eq!(e.throttles.len(), 2);
        let v4 = source_of("198.51.100.2/32").unwrap();
        assert_eq!(v4.family, 4);
        assert_eq!(&v4.addr[..4], &[198, 51, 100, 2]);
        assert_eq!(e.throttles[&v4], 3);
        // IPv6 by its /64, as the program keys sources; a zero rate is one.
        let v6 = source_of("2001:db8:1::/64").unwrap();
        assert_eq!(v6.family, 6);
        assert_eq!(&v6.addr[8..], &[0; 8]);
        assert_eq!(e.throttles[&v6], 1);
        assert_eq!(e.syn_factor, 0.5);
        assert_eq!(parse_enforcement(&json!({})).syn_factor, 1.0);
    }

    #[test]
    fn metrics_from_the_statistics_file() {
        let path = std::env::temp_dir().join(format!("wafi-xdp-stats-{}.json", std::process::id()));
        assert_eq!(metrics(&path), "", "no file, no metrics");
        let state = |updated: f64| {
            json!({"updated": updated, "mode": "native", "deny_entries": 1717, "allow_entries": 3,
                   "counters": {"denied": 42, "syn_cookie": 7}})
        };
        write_stats(&path, &state(wafi_common::util::unix_now())).unwrap();
        let text = metrics(&path);
        assert!(
            text.contains("wafi_gateway_xdp_attached{mode=\"native\"} 1"),
            "{text}"
        );
        assert!(text.contains("wafi_gateway_xdp_packets_total{result=\"denied\"} 42"));
        assert!(text.contains("wafi_gateway_xdp_deny_entries 1717"));
        // A stale file: the guard stopped.
        write_stats(&path, &state(wafi_common::util::unix_now() - 120.0)).unwrap();
        let text = metrics(&path);
        assert!(text.contains("wafi_gateway_xdp_attached{mode=\"native\"} 0"));
        assert!(!text.contains("packets_total"));
        std::fs::remove_file(path).unwrap();
    }
}
