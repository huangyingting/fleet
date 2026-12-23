//! `fleet-gateway xdp run`: loads the XDP guard (xdp/xdp_guard.c) onto the
//! public interface and keeps its tables in step with the gateway: the
//! gateway's bans and chosen `[ip_sets]` are dropped in the network driver,
//! and each source's new-connection (SYN) rate is capped.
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
use aya::maps::{Array, MapData, PerCpuArray};
use aya::programs::{Xdp, XdpMode};

use crate::config::{Config, XdpAttach};
use crate::security::ipset::IpSet;

static OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp_guard.o"));

/// Azure's virtual public IP for platform services, never dropped.
const AZURE_PLATFORM: &str = "168.63.129.16/32";

/// Where the statistics table is pinned for `fleet-gateway xdp status`.
pub const STATS_PIN: &str = "/sys/fs/bpf/fleet-xdp-stats";

const STATS: [&str; 5] = ["passed", "allowed", "denied", "syn_limited", "syn"];

#[repr(C)]
#[derive(Clone, Copy)]
struct Settings {
    syn_interval_ns: u64,
    syn_tolerance_ns: u64,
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
    http: reqwest::Client,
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

    /// Banned sources: an IPv4 address, or an IPv6 /64.
    async fn bans(&self) -> anyhow::Result<Prefixes> {
        let mut prefixes = Prefixes::default();
        for ban in self.get("/admin/v1/security/bans").await?["bans"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let Some(ip) = ban["ip"].as_str().and_then(|ip| ip.parse::<IpAddr>().ok()) else {
                continue;
            };
            let net = match crate::security::ipset::client_key(ip) {
                IpAddr::V4(v4) => ipnet::IpNet::V4(v4.into()),
                IpAddr::V6(v6) => ipnet::IpNet::V6(ipnet::Ipv6Net::new(v6, 64)?),
            };
            add(&mut prefixes, net);
        }
        Ok(prefixes)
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

pub async fn run(config: &Config) -> anyhow::Result<()> {
    let settings = config
        .xdp
        .as_ref()
        .context("no [xdp] section in the configuration")?;
    if OBJECT.is_empty() {
        bail!("this fleet-gateway was built without clang, so without the XDP guard");
    }
    let mut ebpf = aya::Ebpf::load(OBJECT)
        .context("loading the XDP guard (needs CAP_BPF and CAP_NET_ADMIN)")?;
    let mut table4: Vec<Table<4>> = Vec::new();
    let mut table6: Vec<Table<16>> = Vec::new();
    for name in ["deny_v4", "allow_v4"] {
        table4.push(Table::new(ebpf.take_map(name).context(name)?)?);
    }
    for name in ["deny_v6", "allow_v6"] {
        table6.push(Table::new(ebpf.take_map(name).context(name)?)?);
    }
    let mut knobs: Array<MapData, Settings> =
        Array::try_from(ebpf.take_map("settings").context("settings")?)?;
    let rate = settings.syn_per_second;
    let interval = if rate == 0 {
        0
    } else {
        1_000_000_000 / rate as u64
    };
    knobs.set(
        0,
        &Settings {
            syn_interval_ns: interval,
            syn_tolerance_ns: interval * settings.syn_burst as u64,
        },
        0,
    )?;
    let stats = ebpf.take_map("stats").context("stats")?;
    let _ = std::fs::remove_file(STATS_PIN);
    if let Err(e) = stats.pin(STATS_PIN) {
        tracing::warn!(error = %e, "could not pin the statistics for `fleet-gateway xdp status`");
    }
    let stats: PerCpuArray<MapData, u64> = PerCpuArray::try_from(stats)?;

    // Allowed sources: fixed for the life of the process. Azure's platform
    // address (health probes, DHCP, DNS) always passes.
    let allow = IpSet::parse(
        settings
            .allow
            .iter()
            .chain(&config.edge.trusted_proxies)
            .map(String::as_str)
            .chain([AZURE_PLATFORM]),
    )?;
    let allowed = set_prefixes(&allow);
    table4[1].sync(&allowed.0)?;
    table6[1].sync(&allowed.1)?;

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
                // Hyper-V/Azure (netvsc) needs LRO off for native XDP.
                tracing::warn!(error = %e, interface = iface, "native XDP refused (on Azure: ethtool -K {iface} lro off); using generic XDP");
                program.attach(&name, XdpMode::Skb)?;
                false
            }
        },
    };
    tracing::info!(
        interface = iface,
        mode = if native { "native" } else { "generic" },
        syn_per_second = rate,
        syn_burst = settings.syn_burst,
        allowed = allowed.0.len() + allowed.1.len(),
        "XDP guard attached"
    );

    let token = std::fs::read_to_string(&config.admin_token_file)
        .with_context(|| format!("reading {}", config.admin_token_file.display()))?
        .trim()
        .to_string();
    let gateway = Gateway {
        http: reqwest::Client::builder().no_proxy().build()?,
        base: format!("http://{}", config.admin_listen),
        token,
    };
    let mut tick = tokio::time::interval(Duration::from_secs(settings.sync_secs));
    let mut reported = std::time::Instant::now();
    let mut sets: Vec<(String, IpSet)> = Vec::new();
    let mut sets_fetched: Option<std::time::Instant> = None;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = tokio::signal::ctrl_c() => break,
            _ = terminate.recv() => break,
        }
        // IP sets change at most every few minutes; bans any second.
        if sets_fetched.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
            let mut fresh = Vec::new();
            for name in &settings.deny_ip_sets {
                match gateway.ip_set(name).await {
                    Ok(set) => fresh.push((name.clone(), set)),
                    Err(e) => {
                        tracing::warn!(set = %name, error = %format!("{e:#}"), "could not read the IP set; keeping the last copy")
                    }
                }
            }
            if fresh.len() == settings.deny_ip_sets.len() {
                sets = fresh;
                sets_fetched = Some(std::time::Instant::now());
            }
        }
        let mut deny = match gateway.bans().await {
            Ok(bans) => bans,
            Err(e) => {
                // Keep the tables as they are: never open up on an error.
                tracing::warn!(error = %format!("{e:#}"), "could not read the gateway's bans");
                continue;
            }
        };
        for (_, set) in &sets {
            let p = set_prefixes(set);
            deny.0.extend(p.0);
            deny.1.extend(p.1);
        }
        let (a4, r4) = table4[0].sync(&deny.0)?;
        let (a6, r6) = table6[0].sync(&deny.1)?;
        if a4 + r4 + a6 + r6 > 0 {
            tracing::info!(
                added = a4 + a6,
                removed = r4 + r6,
                entries = deny.0.len() + deny.1.len(),
                "XDP deny list updated"
            );
        }
        if reported.elapsed() > Duration::from_secs(60) {
            reported = std::time::Instant::now();
            let totals = read_stats(&stats)?;
            tracing::info!(?totals, "XDP guard counters");
        }
    }
    let _ = std::fs::remove_file(STATS_PIN);
    tracing::info!("XDP guard detached");
    Ok(())
}

fn read_stats(stats: &PerCpuArray<MapData, u64>) -> anyhow::Result<Vec<(&'static str, u64)>> {
    let mut out = Vec::new();
    for (i, name) in STATS.iter().enumerate() {
        let per_cpu = stats.get(&(i as u32), 0)?;
        out.push((*name, per_cpu.iter().sum()));
    }
    Ok(out)
}

/// Counters of a running guard (`fleet-gateway xdp status`).
pub fn status() -> anyhow::Result<Vec<(&'static str, u64)>> {
    let data =
        MapData::from_pin(STATS_PIN).context("no running XDP guard (statistics not pinned)")?;
    let stats: PerCpuArray<MapData, u64> =
        PerCpuArray::try_from(aya::maps::Map::PerCpuArray(data))?;
    read_stats(&stats)
}
