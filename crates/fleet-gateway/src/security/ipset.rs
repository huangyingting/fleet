//! IP address sets: CIDR lists merged into sorted, non-overlapping ranges so
//! membership is a binary search regardless of list size.

use std::net::IpAddr;

use anyhow::Context;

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
        for raw in entries {
            let entry = raw.split(['#', ';']).next().unwrap_or("").trim();
            if entry.is_empty() {
                continue;
            }
            let net: ipnet::IpNet = match entry.parse() {
                Ok(net) => net,
                Err(_) => entry
                    .parse::<IpAddr>()
                    .map(ipnet::IpNet::from)
                    .with_context(|| format!("not an IP address or CIDR: {entry:?}"))?,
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
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('{') {
                let value: serde_json::Value =
                    serde_json::from_str(trimmed).with_context(|| {
                        format!("invalid JSON line: {}", &trimmed[..trimmed.len().min(80)])
                    })?;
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
}
