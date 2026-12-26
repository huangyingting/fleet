//! Network operators (@ipMatch).
//!
//! The value is read as `str::parse::<IpAddr>` reads it (the same strings
//! are addresses, the same ones are not; a test holds the two together),
//! by a direct reader: an IPv4 address in one pass, IPv6 groups with at
//! most one `::` and a dotted quad in the last 32 bits. The networks are
//! kept apart by family as address ranges, merged and sorted, so a long
//! list is a binary search, and a very long IPv4 one (a list file) an index
//! on the top 16 bits and a search of the ranges under it. That beats a
//! radix tree (nginx's `ngx_radix32tree_find`, a node a bit) and a
//! path-compressed trie: ~/wafi-work/perf-io/ipbench.

use super::traits::{Operator, OperatorResult};
use crate::error::{Error, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// An address block: the bits its addresses share and which bits those
/// are (the leading `prefix` ones, masked once here rather than per match).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Network {
    V4 { bits: u32, mask: u32 },
    V6 { bits: u128, mask: u128 },
}

impl Network {
    fn new(addr: IpAddr, prefix: u8) -> Self {
        match addr {
            IpAddr::V4(addr) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
                Network::V4 {
                    bits: u32::from(addr) & mask,
                    mask,
                }
            }
            IpAddr::V6(addr) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
                Network::V6 {
                    bits: u128::from(addr) & mask,
                    mask,
                }
            }
        }
    }
}

/// An address as a number, for [`Ranges`].
trait Address: Copy + Ord {
    /// The next address, if there is one.
    fn next(self) -> Option<Self>;
}

impl Address for u32 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
}

impl Address for u128 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
}

/// Address ranges `starts[i]..=ends[i]`, sorted, none overlapping or
/// touching another (those are merged).
struct Ranges<T> {
    starts: Vec<T>,
    ends: Vec<T>,
}

impl<T: Address> Ranges<T> {
    fn new(mut ranges: Vec<(T, T)>) -> Self {
        ranges.sort_unstable();
        let (mut starts, mut ends): (Vec<T>, Vec<T>) = (Vec::new(), Vec::new());
        for (start, end) in ranges {
            match ends.last_mut() {
                Some(last) if start <= *last || last.next() == Some(start) => {
                    *last = end.max(*last);
                }
                _ => {
                    starts.push(start);
                    ends.push(end);
                }
            }
        }
        Self { starts, ends }
    }

    /// Whether a range of `starts[from..to]` holds `ip`.
    #[inline(always)]
    fn holds(&self, ip: T, from: usize, to: usize) -> bool {
        let starts = &self.starts[from..to];
        if starts.len() <= 8 {
            // A short list read through, without a branch per range
            return starts
                .iter()
                .zip(&self.ends[from..to])
                .fold(false, |hit, (&start, &end)| {
                    hit | (start <= ip && ip <= end)
                });
        }
        // The last range starting at or before ip
        let n = starts.partition_point(|&start| start <= ip);
        n > 0 && self.ends[from + n - 1] >= ip
    }

    #[inline]
    fn contains(&self, ip: T) -> bool {
        self.holds(ip, 0, self.starts.len())
    }
}

/// From how many IPv4 ranges on [`V4Ranges`] keeps its index (256 KiB).
const INDEX_FROM: usize = 1024;

/// The IPv4 ranges, and for a long list an index on the top 16 bits:
/// `first[h]` is the first range that ends at or after `h << 16`, so the
/// range holding an address of block `h`, if any, is one of
/// `first[h]..=first[h + 1]`, a range or two for most blocks.
struct V4Ranges {
    ranges: Ranges<u32>,
    first: Option<Box<[u32]>>,
}

impl V4Ranges {
    fn new(ranges: Vec<(u32, u32)>) -> Self {
        let ranges = Ranges::new(ranges);
        let first = (ranges.starts.len() >= INDEX_FROM).then(|| {
            let mut first = Vec::with_capacity(65537);
            let mut i = 0;
            for block in 0..=65536u64 {
                while i < ranges.ends.len() && u64::from(ranges.ends[i]) < block << 16 {
                    i += 1;
                }
                first.push(i as u32);
            }
            first.into_boxed_slice()
        });
        Self { ranges, first }
    }

    #[inline(always)]
    fn contains(&self, ip: u32) -> bool {
        match &self.first {
            Some(first) => {
                let block = (ip >> 16) as usize;
                let to = (first[block + 1] as usize + 1).min(self.ranges.starts.len());
                self.ranges.holds(ip, first[block] as usize, to)
            }
            None => self.ranges.contains(ip),
        }
    }
}

/// IP match operator (@ipMatch).
pub struct IpMatchOperator {
    /// IPv4 networks (IPv4-mapped IPv6 ones too).
    v4: V4Ranges,
    /// The other IPv6 networks.
    v6: Ranges<u128>,
    /// Whether the rule negates the operator (`!@ipMatch`), which decides
    /// what a value with a NUL byte gives (see [`Operator::execute`]).
    negated: bool,
}

impl IpMatchOperator {
    /// Create from a comma- and/or whitespace-separated IP/CIDR list.
    pub fn new(ips: &str) -> Result<Self> {
        let networks = ips
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(Self::parse_network)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::InvalidIp {
                value: ips.to_string(),
                message: e.to_string(),
            })?;

        Ok(Self::from_networks(networks))
    }

    /// Create from a file containing IPs/CIDRs.
    pub fn from_file(path: &str) -> Result<Self> {
        let content = std::fs::read_to_string(path).map_err(|e| Error::RuleFileLoad {
            path: path.into(),
            source: e,
        })?;

        let mut networks = Vec::new();
        for (line_no, raw) in content.lines().enumerate() {
            let l = raw.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let net = Self::parse_network(l).map_err(|_| Error::InvalidIp {
                value: path.to_string(),
                message: format!("invalid IP address or network on line {}", line_no + 1),
            })?;
            networks.push(net);
        }

        Ok(Self::from_networks(networks))
    }

    fn from_networks(networks: Vec<Network>) -> Self {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for network in networks {
            match network {
                Network::V4 { bits, mask } => v4.push((bits, bits | !mask)),
                Network::V6 { bits, mask } => v6.push((bits, bits | !mask)),
            }
        }
        Self {
            v4: V4Ranges::new(v4),
            v6: Ranges::new(v6),
            negated: false,
        }
    }

    /// The operator of a negated rule (`!@ipMatch`): a value with a NUL
    /// byte is then no match, so that the rule fires (v3.0.19).
    pub fn negated(mut self, negated: bool) -> Self {
        self.negated = negated;
        self
    }

    /// `address`, `address/length`, or for IPv4 `address/netmask`.
    fn parse_network(value: &str) -> std::result::Result<Network, String> {
        let invalid = || format!("invalid IP address or network {value:?}");
        let (addr, prefix) = match value.split_once('/') {
            Some((_, p)) if p.contains('/') => return Err(invalid()),
            Some((a, p)) => (a, Some(p)),
            None => (value, None),
        };
        let length = |max: u8| -> std::result::Result<u8, String> {
            match prefix {
                None => Ok(max),
                Some(p) => p
                    .parse::<u8>()
                    .ok()
                    .filter(|n| *n <= max)
                    .ok_or_else(invalid),
            }
        };
        if let Ok(v4) = addr.parse::<Ipv4Addr>() {
            let prefix = match prefix.and_then(|p| p.parse::<Ipv4Addr>().ok()) {
                // A netmask: its ones must come first.
                Some(mask) => {
                    let bits = u32::from(mask);
                    if bits.leading_ones() + bits.trailing_zeros() != 32 {
                        return Err(invalid());
                    }
                    bits.leading_ones() as u8
                }
                None => length(32)?,
            };
            return Ok(Network::new(IpAddr::V4(v4), prefix));
        }
        let v6 = addr.parse::<Ipv6Addr>().map_err(|_| invalid())?;
        let prefix = length(128)?;
        // An IPv4-mapped block is the IPv4 block it maps (masked first:
        // prefixes shorter than /96 do not keep the mapping).
        let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
        let masked = Ipv6Addr::from(u128::from(v6) & mask);
        Ok(match masked.to_canonical() {
            IpAddr::V4(v4) => Network::new(IpAddr::V4(v4), prefix - 96),
            _ => Network::new(IpAddr::V6(v6), prefix),
        })
    }

    /// Check if an IP is in any of the networks.
    fn contains(&self, ip: &IpAddr) -> bool {
        match (ip, ip.to_canonical()) {
            (_, IpAddr::V4(v4)) if self.v4.contains(u32::from(v4)) => true,
            (IpAddr::V4(_), _) => false,
            // An IPv6 address, IPv4-mapped or not, is in the IPv6 networks
            // that cover it (`::/0`, `::/80` hold the mapped ones too).
            (IpAddr::V6(v6), _) => self.v6.contains(u128::from(*v6)),
        }
    }
}

impl Operator for IpMatchOperator {
    /// A value with a NUL byte is not an address, but a backend that reads
    /// it as a C string sees the address before the NUL; so, as v3.0.19
    /// does, a rule looks up that part, unless it is negated (an allow
    /// list), where the value is no match and the rule fires: "10.0.0.1\0x"
    /// gets past neither a deny list nor an allow list.
    fn execute(&self, value: &str) -> OperatorResult {
        // An address has no NUL, so the NUL is looked for only when the
        // value is none; a negated rule then has its no match already.
        let ip = parse_ip(value).or_else(|| {
            if self.negated || !value.as_bytes().contains(&0) {
                return None;
            }
            let nul = value.bytes().position(|b| b == 0)?;
            parse_ip(&value[..nul])
        });
        match ip {
            Some(ip) if self.contains(&ip) => OperatorResult::matched(value.to_string()),
            _ => OperatorResult::no_match(),
        }
    }

    fn name(&self) -> &'static str {
        "ipMatch"
    }
}

/// The address `text` is, as `text.parse::<IpAddr>()` reads it: IPv4 if
/// it starts with a dotted quad (then nothing may follow), else IPv6.
#[inline(always)]
fn parse_ip(text: &str) -> Option<IpAddr> {
    let b = text.as_bytes();
    if let Some((v4, end)) = ipv4_at(b, 0) {
        return (end == b.len()).then_some(IpAddr::V4(v4));
    }
    ipv6(b).map(IpAddr::V6)
}

/// A dotted quad from `at`, and where it ends: four decimal numbers to
/// 255, of at most three digits, none with a leading zero.
#[inline(always)]
fn ipv4_at(b: &[u8], at: usize) -> Option<(Ipv4Addr, usize)> {
    let (a, at) = octet_at(b, at)?;
    let (c, at) = octet_at(b, dot_at(b, at)?)?;
    let (d, at) = octet_at(b, dot_at(b, at)?)?;
    let (e, at) = octet_at(b, dot_at(b, at)?)?;
    Some((Ipv4Addr::new(a, c, d, e), at))
}

#[inline(always)]
fn dot_at(b: &[u8], at: usize) -> Option<usize> {
    (b.get(at) == Some(&b'.')).then_some(at + 1)
}

/// One number of a dotted quad, written out for one, two or three digits.
#[inline(always)]
fn octet_at(b: &[u8], at: usize) -> Option<(u8, usize)> {
    let digit = |at: usize| b.get(at).map(|c| c.wrapping_sub(b'0')).filter(|d| *d <= 9);
    let first = digit(at)?;
    let Some(second) = digit(at + 1) else {
        return Some((first, at + 1));
    };
    if first == 0 {
        return None;
    }
    let Some(third) = digit(at + 2) else {
        return Some((first * 10 + second, at + 2));
    };
    if digit(at + 3).is_some() {
        return None;
    }
    let value = u16::from(first) * 100 + u16::from(second) * 10 + u16::from(third);
    Some((u8::try_from(value).ok()?, at + 3))
}

/// Hexadecimal digits' values; 16 for bytes that are none.
static HEX: [u8; 256] = {
    let mut table = [16u8; 256];
    let mut i = 0;
    while i < 10 {
        table[b'0' as usize + i] = i as u8;
        i += 1;
    }
    let mut i = 0;
    while i < 6 {
        table[b'a' as usize + i] = 10 + i as u8;
        table[b'A' as usize + i] = 10 + i as u8;
        i += 1;
    }
    table
};

/// An IPv6 address: groups, then `::` and more groups unless there are
/// eight; a dotted quad only as the last two groups, and not before `::`.
fn ipv6(b: &[u8]) -> Option<Ipv6Addr> {
    let mut at = 0;
    let mut groups = [0u16; 8];
    let (head, head_v4) = groups_at(b, &mut at, &mut groups);
    if head < 8 {
        if head_v4 || b.get(at..at + 2) != Some(b"::") {
            return None;
        }
        at += 2;
        let mut tail = [0u16; 7];
        let (n, _) = groups_at(b, &mut at, &mut tail[..8 - (head + 1)]);
        groups[8 - n..].copy_from_slice(&tail[..n]);
    }
    (at == b.len()).then(|| Ipv6Addr::from(groups))
}

/// Groups from `at` (separated by `:`) into `groups`, as many as there
/// are and fit; `at` moves past them. Also whether the last was a dotted
/// quad (two groups, which ends them). A group that does not read leaves
/// `at` before its `:`.
fn groups_at(b: &[u8], at: &mut usize, groups: &mut [u16]) -> (usize, bool) {
    let limit = groups.len();
    for i in 0..limit {
        let mut p = *at;
        if i > 0 {
            if b.get(p) != Some(&b':') {
                return (i, false);
            }
            p += 1;
        }
        // A dotted quad starts with a decimal digit and has a dot by its
        // fourth byte; anything else is not worth reading as one.
        if i + 1 < limit
            && b.get(p).is_some_and(u8::is_ascii_digit)
            && b.get(p + 1..(p + 4).min(b.len()))
                .is_some_and(|s| s.contains(&b'.'))
        {
            if let Some((v4, end)) = ipv4_at(b, p) {
                let [a, b, c, d] = v4.octets();
                groups[i] = u16::from_be_bytes([a, b]);
                groups[i + 1] = u16::from_be_bytes([c, d]);
                *at = end;
                return (i + 2, true);
            }
        }
        let start = p;
        let mut value = 0u16;
        while let Some(&digit) = b.get(p).map(|&c| &HEX[usize::from(c)]).filter(|d| **d < 16) {
            if p - start == 4 {
                return (i, false);
            }
            value = value << 4 | u16::from(digit);
            p += 1;
        }
        if p == start {
            return (i, false);
        }
        groups[i] = value;
        *at = p;
    }
    (limit, false)
}

/// `@rbl`: whether the value is on a DNS blocklist (ModSecurity v3's
/// `operators/rbl.cc`). An IPv4 address `a.b.c.d` is asked as
/// `d.c.b.a.<zone>` (with the SecHttpBlKey key in front for httpbl.org, which
/// demands one); any other value as `<value>.<zone>`. Listed when the name
/// has an IPv4 address. The engine asks its resolver (`engine::dns`).
pub struct RblOperator {
    zone: String,
    needs_key: bool,
}

impl RblOperator {
    /// The operator for blocklist `zone`.
    pub fn new(zone: &str) -> Self {
        let zone = zone.trim().to_owned();
        Self {
            needs_key: zone.contains("httpbl.org"),
            zone,
        }
    }

    /// The name to ask about `value`, with `key` the SecHttpBlKey; `None`
    /// when the zone demands a key and none is set.
    pub(crate) fn query(&self, value: &str, key: Option<&str>) -> Option<String> {
        let Ok(ip) = value.trim().parse::<std::net::Ipv4Addr>() else {
            return Some(format!("{value}.{}", self.zone));
        };
        let [a, b, c, d] = ip.octets();
        let name = format!("{d}.{c}.{b}.{a}.{}", self.zone);
        if !self.needs_key {
            return Some(name);
        }
        key.filter(|key| !key.is_empty())
            .map(|key| format!("{key}.{name}"))
    }
}

impl Operator for RblOperator {
    // The engine asks its resolver; on its own the operator knows nothing.
    fn execute(&self, _value: &str) -> OperatorResult {
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "rbl"
    }

    fn as_rbl(&self) -> Option<&RblOperator> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reader takes exactly the strings std's does, as the same
    /// address: random strings of the characters addresses are made of
    /// (and some others), and pieces of addresses.
    #[test]
    fn reads_addresses_as_std_does() {
        let pieces = [
            "0", "1", "00", "01", "9", "25", "255", "256", "300", "1234", "12345", "ffff", "FfFf",
            "fffff", "db8", "g", ":", "::", ":::", ".", "..", "1.2.3.4", "0.0.0.0", "::ffff:", "%",
            " ", "-", "+", "/", "\u{e9}", "a", "A",
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..200_000 {
            let mut text = String::new();
            for _ in 0..next() % 12 {
                text.push_str(pieces[(next() % pieces.len() as u64) as usize]);
            }
            assert_eq!(parse_ip(&text), text.parse::<IpAddr>().ok(), "{text:?}");
        }
        for text in [
            "1.2.3.4",
            "1.2.3.4:80",
            "1.2.3",
            "1.2.3.4.5",
            "01.2.3.4",
            "::",
            "::1",
            "1::",
            "1:2:3:4:5:6:7:8",
            "1:2:3:4:5:6:7:8:9",
            "1:2:3:4:5:6:7::",
            "::1:2:3:4:5:6:7",
            "1:2:3:4:5:6:1.2.3.4",
            "::ffff:1.2.3.4",
            "1.2.3.4::",
            "1:2.3.4.5::",
            "1::2::3",
            "1:2:3:4:5:6:7:1.2.3.4",
            "::1.2.3.4",
            "fe80::1%eth0",
            "",
            " ::1",
            "[::1]",
        ] {
            assert_eq!(parse_ip(text), text.parse::<IpAddr>().ok(), "{text:?}");
        }
    }

    #[test]
    fn ipv6_networks_hold_the_ipv4_mapped_addresses_they_cover() {
        let op = IpMatchOperator::new("0:0::/80").unwrap();
        assert!(
            op.execute("0000:0000:0000:0000:0000:ffff:ffff:ffff")
                .matched
        );
        assert!(op.execute("::ffff:10.1.2.3").matched);
        assert!(!op.execute("10.1.2.3").matched);
        assert!(
            !IpMatchOperator::new("::ffff:0:0/97")
                .unwrap()
                .execute("::ffff:200.0.0.1")
                .matched
        );
    }

    #[test]
    fn a_nul_byte_ends_the_address_unless_the_rule_is_negated() {
        let op = IpMatchOperator::new("10.0.0.0/8, 2001:db8::/32").unwrap();
        assert!(op.execute("10.0.0.1\0x").matched);
        assert!(op.execute("2001:db8::1\0").matched);
        assert!(!op.execute("192.0.2.1\0x").matched);
        assert!(!op.execute("\0").matched);
        assert!(!op.execute("\x0010.0.0.1").matched);
        let negated = IpMatchOperator::new("10.0.0.0/8").unwrap().negated(true);
        assert!(!negated.execute("10.0.0.1\0x").matched);
        assert!(negated.execute("10.0.0.1").matched);
    }

    #[test]
    fn long_lists_match() {
        let list: Vec<String> = (0..37).map(|i| format!("10.{i}.0.0/16")).collect();
        let op = IpMatchOperator::new(&list.join(",")).unwrap();
        for i in 0..40 {
            assert_eq!(op.execute(&format!("10.{i}.1.2")).matched, i < 37, "{i}");
        }
    }

    /// The ranges (read through, searched, indexed) hold what the networks
    /// hold, one by one: random lists, addresses in, at the edges of and
    /// just outside their networks, and random ones.
    #[test]
    fn ranges_hold_what_the_networks_hold() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for size in [1usize, 3, 8, 9, 20, 300, INDEX_FROM - 1, INDEX_FROM, 5000] {
            let networks: Vec<Network> = (0..size)
                .map(|i| {
                    let r = next();
                    if i % 4 == 3 {
                        // IPv6, under a few /32s so that some overlap
                        let prefix = (32 + r % 97) as u8;
                        let addr = (u128::from(0x2001_0db8u32 + (r >> 40) as u32 % 4) << 96)
                            | u128::from(next()) << 32;
                        Network::new(IpAddr::V6(Ipv6Addr::from(addr)), prefix)
                    } else {
                        let prefix = [8u8, 12, 16, 20, 24, 24, 28, 31, 32, 0][(r % 10) as usize];
                        // A rare /0 or /8 would cover everything
                        let prefix = if size > 20 && prefix < 12 { 24 } else { prefix };
                        Network::new(IpAddr::V4(Ipv4Addr::from((r >> 32) as u32)), prefix)
                    }
                })
                .collect();
            let op = IpMatchOperator::from_networks(networks.clone());
            assert_eq!(
                op.v4.first.is_some(),
                op.v4.ranges.starts.len() >= INDEX_FROM
            );
            let naive = |ip: &IpAddr| {
                networks.iter().any(|n| match (*n, ip.to_canonical(), ip) {
                    (Network::V4 { bits, mask }, IpAddr::V4(v4), _) => u32::from(v4) & mask == bits,
                    (Network::V6 { bits, mask }, _, IpAddr::V6(v6)) => {
                        u128::from(*v6) & mask == bits
                    }
                    _ => false,
                })
            };
            let mut probes: Vec<IpAddr> = Vec::new();
            for n in &networks {
                match *n {
                    Network::V4 { bits, mask } => {
                        for a in [
                            bits,
                            bits | !mask,
                            bits.wrapping_sub(1),
                            (bits | !mask).wrapping_add(1),
                        ] {
                            probes.push(IpAddr::V4(Ipv4Addr::from(a)));
                        }
                        probes.push(IpAddr::V6(Ipv4Addr::from(bits).to_ipv6_mapped()));
                    }
                    Network::V6 { bits, mask } => {
                        for a in [
                            bits,
                            bits | !mask,
                            bits.wrapping_sub(1),
                            (bits | !mask).wrapping_add(1),
                        ] {
                            probes.push(IpAddr::V6(Ipv6Addr::from(a)));
                        }
                    }
                }
            }
            for _ in 0..2000 {
                probes.push(IpAddr::V4(Ipv4Addr::from(next() as u32)));
            }
            for ip in &probes {
                assert_eq!(op.contains(ip), naive(ip), "{size} networks, {ip}");
            }
        }
    }

    #[test]
    fn test_ip_match_single() {
        let op = IpMatchOperator::new("192.168.1.1").unwrap();
        assert!(op.execute("192.168.1.1").matched);
        assert!(!op.execute("192.168.1.2").matched);
    }

    #[test]
    fn mapped_addresses_use_the_network_number_after_masking() {
        let addrs = ["192.0.2.8", "::ffff:c000:208", "::fffe:c000:208", "::1"];
        for (prefix, expected) in [
            ("192.0.2.8", [true, true, false, false]),
            ("::ffff:192.0.2.8/120", [true, true, false, false]),
            ("::ffff:192.0.2.8/96", [true, true, false, false]),
            // ::fffe:0:0/95 covers all of ::ffff:0:0/96.
            ("::ffff:192.0.2.8/95", [false, true, true, false]),
            ("::/0", [false, true, true, true]),
        ] {
            let op = IpMatchOperator::new(prefix).unwrap();
            assert_eq!(addrs.map(|ip| op.execute(ip).matched), expected, "{prefix}");
        }
    }

    #[test]
    fn test_ip_match_cidr() {
        let op = IpMatchOperator::new("192.168.1.0/24").unwrap();
        assert!(op.execute("192.168.1.1").matched);
        assert!(op.execute("192.168.1.255").matched);
        assert!(!op.execute("192.168.2.1").matched);
    }

    #[test]
    fn test_ip_match_multiple() {
        let op = IpMatchOperator::new("10.0.0.0/8 192.168.0.0/16").unwrap();
        assert!(op.execute("10.1.2.3").matched);
        assert!(op.execute("192.168.1.1").matched);
        assert!(!op.execute("172.16.0.1").matched);
    }

    #[test]
    fn test_ip_match_comma_separated() {
        // CRS REQUEST-905 uses the comma-separated form, e.g. "127.0.0.1,::1".
        let op = IpMatchOperator::new("127.0.0.1,::1").unwrap();
        assert!(op.execute("127.0.0.1").matched);
        assert!(op.execute("::1").matched);
        assert!(!op.execute("10.0.0.1").matched);
    }

    #[test]
    fn test_ip_match_comma_and_space_mixed() {
        let op = IpMatchOperator::new("10.0.0.0/8, 192.168.0.0/16").unwrap();
        assert!(op.execute("10.1.2.3").matched);
        assert!(op.execute("192.168.1.1").matched);
    }

    #[test]
    fn from_file_invalid_line_redacts_raw_contents() {
        let path = std::env::temp_dir().join(format!(
            "wafi-modsec-ipmatch-redact-{}.txt",
            std::process::id()
        ));
        std::fs::write(&path, "secret-line-alpha-98765\n").unwrap();
        let err = match IpMatchOperator::from_file(path.to_str().unwrap()) {
            Ok(_) => {
                let _ = std::fs::remove_file(&path);
                panic!("expected invalid IP error");
            }
            Err(e) => e,
        };
        let _ = std::fs::remove_file(&path);
        let msg = err.to_string();
        assert!(
            !msg.contains("secret-line-alpha-98765"),
            "from_file error must not echo raw file contents: {msg}"
        );
    }
}
