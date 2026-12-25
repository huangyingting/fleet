//! IP address sets: CIDR lists merged into sorted, non-overlapping ranges so
//! membership is a binary search regardless of list size.

use std::net::{IpAddr, Ipv6Addr};

use anyhow::Context;

/// The address that stands for a client in limits, lockouts and bans: an
/// IPv4 address as is, an IPv6 address by its /64. A /64 is what one
/// subscriber gets, so per-address limits would mean nothing to an
/// attacker who can use any of its 2^64 addresses.
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

fn merge<T: Ord + Copy + num_like::Successor>(mut ranges: Vec<(T, T)>) -> Vec<(T, T)> {
    ranges.sort_unstable();
    let mut merged: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && (start <= last.1 || last.1.successor() == Some(start))
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged
}

mod num_like {
    pub trait Successor: Sized {
        fn successor(self) -> Option<Self>;
    }
    impl Successor for u32 {
        fn successor(self) -> Option<Self> {
            self.checked_add(1)
        }
    }
    impl Successor for u128 {
        fn successor(self) -> Option<Self> {
            self.checked_add(1)
        }
    }
}

fn contains<T: Ord + Copy>(ranges: &[(T, T)], value: T) -> bool {
    match ranges.binary_search_by(|(start, _)| start.cmp(&value)) {
        Ok(_) => true,
        Err(0) => false,
        Err(i) => ranges[i - 1].1 >= value,
    }
}

impl IpSet {
    /// Parse entries: addresses or CIDRs, one per item. Text after `#` or `;`
    /// is ignored (feed comments such as Spamhaus' `; SBL123`).
    pub fn parse<'a>(entries: impl IntoIterator<Item = &'a str>) -> anyhow::Result<Self> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for (idx, raw) in entries.into_iter().enumerate() {
            let entry = raw.split(['#', ';']).next().unwrap_or("").trim();
            if entry.is_empty() {
                continue;
            }
            let net: ipnet::IpNet = match entry.parse() {
                Ok(net) => net,
                Err(_) => entry
                    .parse::<IpAddr>()
                    .map(ipnet::IpNet::from)
                    .with_context(|| {
                        format!("entry {}: not an IP address or CIDR", idx + 1)
                    })?,
            };
            match net {
                ipnet::IpNet::V4(n) => v4.push((u32::from(n.network()), u32::from(n.broadcast()))),
                ipnet::IpNet::V6(n) => {
                    v6.push((u128::from(n.network()), u128::from(n.broadcast())))
                }
            }
        }
        Ok(Self {
            v4: merge(v4),
            v6: merge(v6),
        })
    }

    /// Parse a downloaded or local list: one entry per line, or JSON lines
    /// with a `cidr` field (Spamhaus `drop_v4.json`/`drop_v6.json`; lines
    /// without one, such as their metadata, are skipped).
    pub fn parse_text(text: &str) -> anyhow::Result<Self> {
        let mut entries: Vec<String> = Vec::new();
        for (line_no, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with('{') {
                let value: serde_json::Value = serde_json::from_str(trimmed)
                    .with_context(|| format!("invalid JSON entry on line {}", line_no + 1))?;
                if let Some(cidr) = value.get("cidr").and_then(|v| v.as_str()) {
                    entries.push(cidr.to_string());
                }
            } else {
                entries.push(line.to_string());
            }
        }
        Self::parse(entries.iter().map(String::as_str))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(v4) => contains(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => contains(&self.v6, u128::from(v6)),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Number of merged ranges (for logs).
    pub fn ranges(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn union(&self, other: &IpSet) -> IpSet {
        Self {
            v4: merge(self.v4.iter().chain(&other.v4).copied().collect()),
            v6: merge(self.v6.iter().chain(&other.v6).copied().collect()),
        }
    }

    /// The set as the fewest CIDR blocks (for kernel prefix tables).
    pub fn to_cidrs(&self) -> Vec<ipnet::IpNet> {
        let mut out = Vec::new();
        for &(start, end) in &self.v4 {
            for (net, len) in range_cidrs(start as u128, end as u128, 32) {
                let addr = std::net::Ipv4Addr::from(net as u32);
                out.push(ipnet::IpNet::V4(
                    ipnet::Ipv4Net::new(addr, len).expect("valid prefix"),
                ));
            }
        }
        for &(start, end) in &self.v6 {
            for (net, len) in range_cidrs(start, end, 128) {
                out.push(ipnet::IpNet::V6(
                    ipnet::Ipv6Net::new(Ipv6Addr::from(net), len).expect("valid prefix"),
                ));
            }
        }
        out
    }
}

/// Split the inclusive range `start..=end` of `bits`-bit addresses into
/// aligned blocks: (network, prefix length).
fn range_cidrs(mut start: u128, end: u128, bits: u8) -> Vec<(u128, u8)> {
    let mut out = Vec::new();
    loop {
        // The largest block aligned at `start` that ends within the range;
        // `start` being a multiple of the block size, its end cannot
        // overflow.
        let mut size = if start == 0 {
            bits as u32
        } else {
            start.trailing_zeros().min(bits as u32)
        };
        let last = |size: u32| {
            if size >= 128 {
                u128::MAX
            } else {
                start + ((1u128 << size) - 1)
            }
        };
        while last(size) > end {
            size -= 1;
        }
        out.push((start, bits - size as u8));
        if last(size) >= end {
            return out;
        }
        start = last(size) + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn matches_addresses_and_networks() {
        let set = IpSet::parse([
            "203.0.113.0/24",
            "198.51.100.7",
            "2001:db8::/32",
            "10.0.0.0/8",
        ])
        .unwrap();
        assert!(set.contains(ip("203.0.113.255")));
        assert!(!set.contains(ip("203.0.114.0")));
        assert!(set.contains(ip("198.51.100.7")));
        assert!(!set.contains(ip("198.51.100.8")));
        assert!(set.contains(ip("2001:db8:1::5")));
        assert!(!set.contains(ip("2001:db9::1")));
        assert!(
            set.contains(ip("::ffff:10.1.2.3")),
            "IPv4-mapped IPv6 is treated as IPv4"
        );
    }

    #[test]
    fn parses_feed_formats_and_merges() {
        let text =
            "# Spamhaus DROP\n1.10.16.0/20 ; SBL256894\n1.10.16.5\n\n1.10.32.0/20 # adjacent\n";
        let set = IpSet::parse_text(text).unwrap();
        assert_eq!(set.ranges(), 1, "overlapping and adjacent ranges merge");
        assert!(set.contains(ip("1.10.40.1")));
        assert!(IpSet::parse(["not-an-ip"]).is_err());

        let json = "{\"cidr\":\"2001:678:254::/48\",\"sblid\":\"SBL1\"}\n{\"type\":\"metadata\",\"timestamp\":1}\n";
        let set = IpSet::parse_text(json).unwrap();
        assert!(set.contains(ip("2001:678:254::9")));
        assert_eq!(set.ranges(), 1);
    }

    #[test]
    fn boundaries() {
        let set = IpSet::parse(["0.0.0.0/0"]).unwrap();
        assert!(set.contains(ip("255.255.255.255")));
        assert!(!set.contains(ip("::1")));
        let set = IpSet::parse(["255.255.255.255", "::/0"]).unwrap();
        assert!(set.contains(ip("255.255.255.255")) && set.contains(ip("ffff::1")));
    }

    #[test]
    fn ranges_become_minimal_cidrs() {
        let cidrs = |entries: &[&str]| -> Vec<String> {
            IpSet::parse(entries.iter().copied())
                .unwrap()
                .to_cidrs()
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(
            cidrs(&["10.0.0.0/8", "198.51.100.7"]),
            ["10.0.0.0/8", "198.51.100.7/32"]
        );
        // 10.0.0.0/24 and 10.0.1.0/24 merge into one /23.
        assert_eq!(cidrs(&["10.0.0.0/24", "10.0.1.0/24"]), ["10.0.0.0/23"]);
        assert_eq!(
            cidrs(&["10.0.0.1/32", "10.0.0.2/31"]),
            ["10.0.0.1/32", "10.0.0.2/31"]
        );
        assert_eq!(cidrs(&["0.0.0.0/0", "::/0"]), ["0.0.0.0/0", "::/0"]);
        assert_eq!(
            cidrs(&["2001:db8::/64", "2001:db8:0:1::/64"]),
            ["2001:db8::/63"]
        );
        // Every address of a random set is covered, and nothing else.
        let set =
            IpSet::parse(["192.0.2.3", "192.0.2.4/30", "192.0.2.9", "192.0.2.200/29"]).unwrap();
        let again = IpSet::parse(
            set.to_cidrs()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .iter()
                .map(String::as_str),
        )
        .unwrap();
        assert_eq!(set, again);
    }

    #[test]
    fn pass6_alert15_invalid_json_line_error_redacts_file_contents() {
        let secret = "{\"secret_token\":\"super-secret-value-99999\"";
        let err = format!("{:#}", IpSet::parse_text(secret).unwrap_err());
        assert!(
            !err.contains("super-secret-value-99999"),
            "invalid JSON error leaked secret text: {err}"
        );
    }
}
