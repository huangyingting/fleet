//! A reader of MaxMind DB files (the format of MaxMind GeoIP2/GeoLite2 and
//! DB-IP databases): a binary search tree over address bits whose leaves
//! point into a data section of typed values, with metadata at the end.
//! Only what the gateway asks of them is decoded: one value at a path of
//! map keys (`country.iso_code`, `autonomous_system_number`). Every read
//! is checked against the file, so a corrupt or hostile file fails to
//! load or to answer, never reads out of bounds.
//!
//! Format: <https://maxmind.github.io/MaxMind-DB/>. Checked against the
//! `maxminddb` crate (0.34) it replaces on the DB-IP lite country and ASN
//! databases: the same 2.1 million networks with the same values, and the
//! same answers for 400,000 random IPv4 and IPv6 addresses.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, bail, ensure};

const METADATA_MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";
/// The metadata is in the file's last 128 KiB.
const METADATA_WINDOW: usize = 128 * 1024;
/// Maps and arrays nested deeper than this are refused.
const MAX_DEPTH: usize = 32;

/// A value's place in a data section, its type and its size field.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct Item {
    kind: u8,
    size: usize,
    /// The value's payload.
    start: usize,
}

/// A data section (or the metadata, decoded the same way).
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct Section<'a> {
    bytes: &'a [u8],
}

// The types read or skipped specially (the others, as double, bytes,
// int32 and float, are skipped by their size).
const POINTER: u8 = 1;
const STRING: u8 = 2;
const DOUBLE: u8 = 3;
const UINT16: u8 = 5;
const UINT32: u8 = 6;
const MAP: u8 = 7;
const UINT64: u8 = 9;
const UINT128: u8 = 10;
const ARRAY: u8 = 11;
const BOOLEAN: u8 = 14;
const FLOAT: u8 = 15;

/// What is wrong with a file, as decoding finds it: a message and nothing
/// to allocate, so that the decoder's every step stays cheap (lookups make
/// thousands); it becomes an `anyhow::Error` where the reader answers.
#[derive(Debug)]
pub(crate) struct Bad(&'static str);

impl std::fmt::Display for Bad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Bad {}

type Res<T> = Result<T, Bad>;

/// `ensure!` for [`Bad`].
macro_rules! check {
    ($cond:expr, $msg:literal) => {
        if !$cond {
            return Err(Bad($msg));
        }
    };
}

impl<'a> Section<'a> {
    #[inline]
    fn byte(&self, at: usize) -> Res<u8> {
        self.bytes
            .get(at)
            .copied()
            .ok_or(Bad("MaxMind data ends early"))
    }

    #[inline]
    fn slice(&self, at: usize, len: usize) -> Res<&'a [u8]> {
        at.checked_add(len)
            .and_then(|end| self.bytes.get(at..end))
            .ok_or(Bad("MaxMind data ends early"))
    }

    /// The value at `at` (through a pointer, to what it points at) and the
    /// offset after it (after the pointer, for a pointer).
    #[inline]
    fn item(&self, at: usize) -> Res<(Item, usize)> {
        let (item, next) = self.header(at)?;
        if item.kind != POINTER {
            return Ok((item, next));
        }
        let (target, _) = self.header(item.size)?;
        check!(target.kind != POINTER, "MaxMind pointer to a pointer");
        Ok((target, next))
    }

    /// The value at `at` as written (a pointer's `size` is its target).
    #[inline]
    fn header(&self, at: usize) -> Res<(Item, usize)> {
        // Most values are a control byte and a size under 29 (or a short
        // pointer): read with one bounds check.
        if let Some(&[control, next, ..]) = self.bytes.get(at..at + 2) {
            let kind = control >> 5;
            let size = usize::from(control & 0x1f);
            if kind == POINTER && (control >> 3) & 3 == 0 {
                let target = (usize::from(control & 7) << 8) | usize::from(next);
                let item = Item {
                    kind,
                    size: target,
                    start: at + 2,
                };
                return Ok((item, at + 2));
            }
            if kind > POINTER && size < 29 {
                let start = at + 1;
                let payload = if matches!(kind, MAP | BOOLEAN) {
                    0
                } else {
                    size
                };
                check!(
                    start + payload <= self.bytes.len(),
                    "MaxMind data ends early"
                );
                let item = Item { kind, size, start };
                return Ok((item, start + payload));
            }
        }
        let control = self.byte(at)?;
        let mut at = at + 1;
        let mut kind = control >> 5;
        if kind == POINTER {
            let high = usize::from(control & 7);
            let (target, len) = match (control >> 3) & 3 {
                0 => ((high << 8) | self.be(at, 1)?, 1),
                1 => (((high << 16) | self.be(at, 2)?) + 2048, 2),
                2 => (((high << 24) | self.be(at, 3)?) + 526_336, 3),
                _ => (self.be(at, 4)?, 4),
            };
            return Ok((
                Item {
                    kind,
                    size: target,
                    start: at + len,
                },
                at + len,
            ));
        }
        if kind == 0 {
            kind = self
                .byte(at)?
                .checked_add(7)
                .ok_or(Bad("MaxMind type out of range"))?;
            at += 1;
            check!((8..=15).contains(&kind), "MaxMind type unknown");
        }
        let mut size = usize::from(control & 0x1f);
        if size >= 29 {
            let (base, len) = match size {
                29 => (29, 1),
                30 => (285, 2),
                _ => (65_821, 3),
            };
            size = base + self.be(at, len)?;
            at += len;
        }
        let payload = match kind {
            MAP | ARRAY | BOOLEAN => 0,
            _ => size,
        };
        self.slice(at, payload)?;
        Ok((
            Item {
                kind,
                size,
                start: at,
            },
            at + payload,
        ))
    }

    /// `len` bytes from `at`, big-endian.
    #[inline]
    fn be(&self, at: usize, len: usize) -> Res<usize> {
        Ok(self
            .slice(at, len)?
            .iter()
            .fold(0usize, |n, b| (n << 8) | usize::from(*b)))
    }

    /// The offset after the value at `at`.
    fn skip(&self, at: usize, depth: usize) -> Res<usize> {
        check!(depth <= MAX_DEPTH, "MaxMind data nested too deep");
        let (item, mut next) = self.header(at)?;
        match item.kind {
            MAP => {
                for _ in 0..item.size {
                    next = self.skip(next, depth + 1)?;
                    next = self.skip(next, depth + 1)?;
                }
            }
            ARRAY => {
                for _ in 0..item.size {
                    next = self.skip(next, depth + 1)?;
                }
            }
            _ => {}
        }
        Ok(next)
    }

    /// A string's bytes (map keys, compared as bytes, need no more).
    #[inline]
    fn string_bytes(&self, item: Item) -> Res<&'a [u8]> {
        check!(item.kind == STRING, "MaxMind value is not a string");
        self.slice(item.start, item.size)
    }

    fn string(&self, item: Item) -> Res<&'a str> {
        std::str::from_utf8(self.string_bytes(item)?)
            .map_err(|_| Bad("MaxMind string is not UTF-8"))
    }

    /// A double, or a float widened to one (`location.latitude`).
    fn double(&self, item: Item) -> Res<f64> {
        match (item.kind, item.size) {
            (DOUBLE, 8) => {
                let bytes = self.slice(item.start, 8)?;
                Ok(f64::from_be_bytes(bytes.try_into().expect("8 bytes")))
            }
            (FLOAT, 4) => {
                let bytes = self.slice(item.start, 4)?;
                Ok(f64::from(f32::from_be_bytes(
                    bytes.try_into().expect("4 bytes"),
                )))
            }
            _ => Err(Bad("MaxMind value is not a floating-point number")),
        }
    }

    fn unsigned(&self, item: Item) -> Res<u64> {
        let max = match item.kind {
            UINT16 => 2,
            UINT32 => 4,
            UINT64 => 8,
            UINT128 => 16,
            _ => return Err(Bad("MaxMind value is not an unsigned integer")),
        };
        check!(item.size <= max, "MaxMind integer too long");
        let bytes = self.slice(item.start, item.size)?;
        let value = bytes.iter().fold(0u128, |n, b| (n << 8) | u128::from(*b));
        u64::try_from(value).map_err(|_| Bad("MaxMind integer out of range"))
    }

    /// The keys of the map at `at`, each a string and none twice (the
    /// specification refuses a map that breaks either); for each, where its
    /// value is.
    fn keys(&self, at: usize) -> Res<Vec<(&'a str, usize)>> {
        let (map, _) = self.item(at)?;
        check!(map.kind == MAP, "MaxMind metadata is not a map");
        let mut keys: Vec<(&'a str, usize)> = Vec::new();
        let mut next = map.start;
        for _ in 0..map.size {
            let (name, after) = self.item(next)?;
            check!(name.kind == STRING, "MaxMind map key is not a string");
            let name = self.string(name)?;
            check!(
                keys.iter().all(|(key, _)| *key != name),
                "MaxMind map key is repeated"
            );
            keys.push((name, after));
            next = self.skip(after, 1)?;
        }
        Ok(keys)
    }

    /// The value at `path` (map keys) from the value at `at`.
    fn find(&self, at: usize, path: &[&str]) -> Res<Option<Item>> {
        let (mut item, _) = self.item(at)?;
        for key in path {
            if item.kind != MAP {
                return Ok(None);
            }
            let mut next = item.start;
            let mut found = None;
            for _ in 0..item.size {
                let (name, after) = self.item(next)?;
                if self.string_bytes(name)? == key.as_bytes() {
                    found = Some(self.item(after)?.0);
                    break;
                }
                next = self.skip(after, 1)?;
            }
            match found {
                Some(value) => item = value,
                None => return Ok(None),
            }
        }
        Ok(Some(item))
    }
}

/// A value the gateway reads at a path.
pub trait Field: Sized {
    /// The value of `item` in `section`, if it is of this type.
    fn read(section: &Section<'_>, item: Item) -> anyhow::Result<Self>;
}

impl Field for String {
    fn read(section: &Section<'_>, item: Item) -> anyhow::Result<Self> {
        Ok(section.string(item)?.to_string())
    }
}

impl Field for f64 {
    fn read(section: &Section<'_>, item: Item) -> anyhow::Result<Self> {
        Ok(section.double(item)?)
    }
}

impl Field for u32 {
    fn read(section: &Section<'_>, item: Item) -> anyhow::Result<Self> {
        u32::try_from(section.unsigned(item)?).context("MaxMind integer out of range")
    }
}

pub struct Reader {
    bytes: Vec<u8>,
    node_count: usize,
    record_size: usize,
    ip_version: u8,
    /// Where the data section starts, and ends (at the metadata).
    data: usize,
    data_end: usize,
    /// The node IPv4 addresses start from (after 96 zero bits, in an IPv6
    /// tree), and its depth.
    ipv4_start: usize,
    ipv4_depth: usize,
    /// Where the tree walk is after the top [`V4_INDEX_BITS`] bits of an
    /// IPv4 address (and [`V6_INDEX_BITS`] of an IPv6 one), and after how
    /// many of them (fewer where a leaf comes first): a lookup starts there.
    v4_index: Vec<(u32, u8)>,
    v6_index: Vec<(u32, u8)>,
}

/// Bits of an address the lookup index takes the tree walk through: 2^16
/// entries for IPv4 (512 KiB), which saves 16 of a walk's 20 to 32 steps.
const V4_INDEX_BITS: usize = 16;
const V6_INDEX_BITS: usize = 8;
/// Steps a listing of the networks may take, per node of the tree (see
/// [`Reader::networks`]).
const WALK_STEPS_PER_NODE: usize = 64;

impl Reader {
    pub fn from_bytes(bytes: Vec<u8>) -> anyhow::Result<Self> {
        let window = bytes.len().saturating_sub(METADATA_WINDOW);
        let marker = bytes[window..]
            .windows(METADATA_MARKER.len())
            .rposition(|w| w == METADATA_MARKER)
            .context("no MaxMind metadata")?;
        let metadata = Section {
            bytes: &bytes[window + marker + METADATA_MARKER.len()..],
        };
        // Only the keys the reader needs are decoded, but the map's keys,
        // and those of `description`, must be distinct strings.
        for (key, at) in metadata.keys(0)? {
            if key == "description" {
                metadata
                    .keys(at)
                    .map_err(anyhow::Error::from)
                    .context("MaxMind metadata description")?;
            }
        }
        let number = |key: &str| -> anyhow::Result<usize> {
            let item = metadata
                .find(0, &[key])?
                .with_context(|| format!("MaxMind metadata has no {key}"))?;
            Ok(usize::try_from(metadata.unsigned(item)?)?)
        };
        let major = number("binary_format_major_version")?;
        ensure!(
            major == 2,
            "MaxMind format version {major} is not supported"
        );
        let node_count = number("node_count")?;
        let record_size = number("record_size")?;
        ensure!(
            matches!(record_size, 24 | 28 | 32),
            "MaxMind record size {record_size} is not supported"
        );
        let ip_version = match number("ip_version")? {
            4 => 4,
            6 => 6,
            v => bail!("MaxMind IP version {v} is not supported"),
        };
        let tree = node_count
            .checked_mul(record_size / 4)
            .context("MaxMind tree too large")?;
        let data = tree + 16;
        ensure!(
            data <= window + marker,
            "MaxMind tree does not fit in the file"
        );
        let mut reader = Self {
            bytes,
            node_count,
            record_size,
            ip_version,
            data,
            data_end: window + marker,
            ipv4_start: 0,
            ipv4_depth: 0,
            v4_index: Vec::new(),
            v6_index: Vec::new(),
        };
        if ip_version == 6 {
            let mut node = 0;
            let mut depth = 0;
            while depth < 96 && node < node_count {
                node = reader.record(node, 0)?;
                depth += 1;
            }
            (reader.ipv4_start, reader.ipv4_depth) = (node, depth);
        }
        reader.v4_index = reader.index(reader.ipv4_start, V4_INDEX_BITS)?;
        if ip_version == 6 {
            reader.v6_index = reader.index(0, V6_INDEX_BITS)?;
        }
        Ok(reader)
    }

    /// Record `bit` (0: left, 1: right) of `node`.
    /// The index of the tree walk through the top `bits` bits from `start`
    /// (see [`Reader::v4_index`]).
    fn index(&self, start: usize, bits: usize) -> anyhow::Result<Vec<(u32, u8)>> {
        (0..1u128 << bits)
            .map(|prefix| {
                let mut node = start;
                let mut depth = 0;
                while depth < bits && node < self.node_count {
                    let bit = (prefix >> (bits - 1 - depth)) & 1;
                    node = self.record(node, bit as usize)?;
                    depth += 1;
                }
                let node = u32::try_from(node).context("MaxMind tree too large")?;
                Ok((node, depth as u8))
            })
            .collect()
    }

    /// From `node`, `depth` bits into the top `width` bits of `bits`, down
    /// the rest of the way (the walk made for the record size, so a node is
    /// one read).
    #[inline]
    fn walk_from(&self, bits: u128, width: usize, depth: usize, node: usize) -> Res<usize> {
        match self.record_size {
            24 => self.walk::<24>(bits, width, depth, node),
            28 => self.walk::<28>(bits, width, depth, node),
            _ => self.walk::<32>(bits, width, depth, node),
        }
    }

    #[inline]
    fn walk<const SIZE: usize>(
        &self,
        bits: u128,
        width: usize,
        depth: usize,
        mut node: usize,
    ) -> Res<usize> {
        let be = |b: &[u8]| b.iter().fold(0usize, |n, x| (n << 8) | usize::from(*x));
        for i in depth..width {
            if node >= self.node_count {
                break;
            }
            let at = node * SIZE / 4;
            let b = self
                .bytes
                .get(at..at + SIZE / 4)
                .ok_or(Bad("MaxMind node out of range"))?;
            let right = (bits >> (width - 1 - i)) & 1 == 1;
            node = match (SIZE, right) {
                (24, false) => be(&b[0..3]),
                (24, true) => be(&b[3..6]),
                (28, false) => (usize::from(b[3] & 0xF0) << 20) | be(&b[0..3]),
                (28, true) => (usize::from(b[3] & 0x0F) << 24) | be(&b[4..7]),
                (_, false) => be(&b[0..4]),
                (_, true) => be(&b[4..8]),
            };
        }
        Ok(node)
    }

    fn record(&self, node: usize, bit: usize) -> anyhow::Result<usize> {
        let at = node * self.record_size / 4;
        let b = self
            .bytes
            .get(at..at + self.record_size / 4)
            .context("MaxMind node out of range")?;
        let be = |s: &[u8]| s.iter().fold(0usize, |n, x| (n << 8) | usize::from(*x));
        Ok(match (self.record_size, bit) {
            (24, 0) => be(&b[0..3]),
            (24, _) => be(&b[3..6]),
            (28, 0) => (usize::from(b[3] & 0xF0) << 20) | be(&b[0..3]),
            (28, _) => (usize::from(b[3] & 0x0F) << 24) | be(&b[4..7]),
            (_, 0) => be(&b[0..4]),
            (_, _) => be(&b[4..8]),
        })
    }

    fn section(&self) -> Section<'_> {
        Section {
            bytes: &self.bytes[self.data..self.data_end],
        }
    }

    /// The data offset a record value past the nodes points at.
    fn data_offset(&self, value: usize) -> anyhow::Result<usize> {
        // Values from node_count + 1 to node_count + 15 fall in the 16-byte
        // separator between the tree and the data: not valid records.
        let offset = value
            .checked_sub(self.node_count + 16)
            .filter(|&offset| offset < self.data_end - self.data);
        offset.ok_or_else(|| anyhow::anyhow!("MaxMind record points outside the data"))
    }

    /// The record of the network holding `ip`, if any.
    pub fn record_of(&self, ip: IpAddr) -> anyhow::Result<Option<usize>> {
        let (bits, width, index, index_bits): (u128, usize, &[(u32, u8)], usize) = match ip {
            IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32, &self.v4_index, V4_INDEX_BITS),
            IpAddr::V6(v6) if self.ip_version == 6 => {
                (u128::from(v6), 128, &self.v6_index, V6_INDEX_BITS)
            }
            IpAddr::V6(_) => return Ok(None),
        };
        // Through the index, then the rest of the way.
        let (node, depth) = index[(bits >> (width - index_bits)) as usize];
        let node = self.walk_from(bits, width, usize::from(depth), node as usize)?;
        if node > self.node_count {
            return self.data_offset(node).map(Some);
        }
        Ok(None)
    }

    /// The value at `path` in a record.
    pub fn get<T: Field>(&self, record: usize, path: &[&str]) -> anyhow::Result<Option<T>> {
        let section = self.section();
        section
            .find(record, path)?
            .map(|item| T::read(&section, item))
            .transpose()
    }

    /// Every network whose record `keep` accepts: IPv4 ones (an IPv6
    /// tree's `::/96`) as IPv4, the IPv4 tree's other names in IPv6 (as
    /// `::ffff:0:0/96`) left out.
    ///
    /// The walk follows every path, so a subtree reached by several (a
    /// writer such as MaxMind's `mmdbwriter` merges identical ones) is
    /// walked once for each. A tree without shared subtrees takes
    /// `2 * node_count + 1` steps; one taking [`WALK_STEPS_PER_NODE`] times
    /// its size is refused. A crafted tree of 32 nodes, each one's two
    /// records the next node, has 2^32 paths: refused at once, a corrupt or
    /// hostile download fails the reload instead of exhausting memory.
    /// (MaxMind's test databases, written with shared subtrees, take up to
    /// 3.4 steps a node; the DB-IP ones, without, 2.)
    pub fn networks(
        &self,
        mut keep: impl FnMut(usize) -> anyhow::Result<bool>,
    ) -> anyhow::Result<Vec<(IpAddr, u8)>> {
        let mut out = Vec::new();
        let width = if self.ip_version == 6 { 128 } else { 32 };
        let ipv4_tree = self.ip_version == 6 && self.ipv4_start < self.node_count;
        let budget = WALK_STEPS_PER_NODE.saturating_mul(self.node_count + 1);
        let mut steps = 0usize;
        // (node, the address bits so far, their count)
        let mut stack = vec![(0usize, 0u128, 0usize)];
        while let Some((node, bits, depth)) = stack.pop() {
            steps += 1;
            ensure!(
                steps <= budget,
                "MaxMind tree has too many paths to list ({budget} steps for {} nodes)",
                self.node_count
            );
            // The IPv4 tree reached by another way than ::/96 (as
            // ::ffff:0:0/96, or Teredo's 2001::/32, 6to4's 2002::/16): an
            // alias.
            if ipv4_tree && node == self.ipv4_start && !(depth == self.ipv4_depth && bits == 0) {
                continue;
            }
            if node >= self.node_count {
                if node > self.node_count && keep(self.data_offset(node)?)? {
                    let full = if depth == width {
                        bits
                    } else {
                        bits << (width - depth)
                    };
                    out.push(if width == 32 {
                        (IpAddr::V4(Ipv4Addr::from(full as u32)), depth as u8)
                    } else if depth >= 96 && full >> 32 == 0 && self.ipv4_depth == 96 {
                        (IpAddr::V4(Ipv4Addr::from(full as u32)), (depth - 96) as u8)
                    } else {
                        (IpAddr::V6(Ipv6Addr::from(full)), depth as u8)
                    });
                }
                continue;
            }
            ensure!(depth < width, "MaxMind tree deeper than the address");
            // Right first, so the left (lower addresses) comes out first.
            stack.push((self.record(node, 1)?, (bits << 1) | 1, depth + 1));
            stack.push((self.record(node, 0)?, bits << 1, depth + 1));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_sizes_pointers_and_refuses_garbage() {
        // A map {"a": "x", "b": <pointer to the "x">} and a long string.
        let mut data = vec![0xE2, 0x41, b'a', 0x41, b'x', 0x41, b'b', 0x20, 0x03];
        data.extend_from_slice(&[0x5D, 1]);
        data.extend(std::iter::repeat_n(b'z', 30));
        let section = Section { bytes: &data };
        let b = section.find(0, &["b"]).unwrap().unwrap();
        assert_eq!(section.string(b).unwrap(), "x");
        assert!(section.find(0, &["c"]).unwrap().is_none());
        assert!(section.find(0, &["a", "deeper"]).unwrap().is_none());
        let (long, next) = section.item(9).unwrap();
        assert_eq!(
            (section.string(long).unwrap().len(), next),
            (30, data.len())
        );
        // Truncated values and pointers to pointers fail; nothing panics.
        assert!(Section { bytes: &data[..12] }.item(9).is_err());
        let bad = [0x20, 0x02, 0x20, 0x00];
        assert!(Section { bytes: &bad }.item(0).is_err());
        for len in 0..data.len() {
            let _ = Section {
                bytes: &data[..len],
            }
            .find(0, &["b"]);
        }
        assert!(Reader::from_bytes(b"not a database".to_vec()).is_err());
    }

    /// A database of one node: its left record (0.0.0.0/1) the data's first
    /// value, its right one (128.0.0.0/1) `right`; then `metadata`.
    fn database(right: u32, metadata: &[(&str, u8)]) -> Vec<u8> {
        let mut db = Vec::new();
        db.extend_from_slice(&17u32.to_be_bytes()[1..]);
        db.extend_from_slice(&right.to_be_bytes()[1..]);
        db.extend([0; 16]);
        db.extend([0xE1, 0x41, b'k', 0x41, b'v']); // {"k": "v"}
        db.extend_from_slice(METADATA_MARKER);
        db.push(0xE0 | metadata.len() as u8);
        for (key, value) in metadata {
            db.push(0x40 | key.len() as u8);
            db.extend_from_slice(key.as_bytes());
            db.extend([0xA1, *value]); // uint16
        }
        db
    }

    const METADATA: [(&str, u8); 4] = [
        ("binary_format_major_version", 2),
        ("node_count", 1),
        ("record_size", 24),
        ("ip_version", 4),
    ];

    #[test]
    fn records_point_into_the_data_only() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let ok = Reader::from_bytes(database(17, &METADATA)).unwrap();
        let record = ok.record_of(ip("10.0.0.1")).unwrap().unwrap();
        assert_eq!(
            ok.get::<String>(record, &["k"]).unwrap().as_deref(),
            Some("v")
        );
        // One past the data's 5 bytes is the metadata: refused.
        let past = Reader::from_bytes(database(17 + 5, &METADATA)).unwrap();
        assert!(past.record_of(ip("200.0.0.1")).is_err());
        assert!(past.record_of(ip("10.0.0.1")).unwrap().is_some());
    }

    #[test]
    fn metadata_keys_are_distinct() {
        let mut repeated = METADATA.to_vec();
        repeated.push(("node_count", 1));
        assert!(Reader::from_bytes(database(17, &repeated)).is_err());
    }
}
