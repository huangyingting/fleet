//! Country and network (ASN) lookups from MaxMind-format databases:
//! MaxMind GeoLite2/GeoIP2 Country and ASN, or the free DB-IP "lite"
//! databases, which use the same layout.
//!
//! Every network of a country (or of an AS) points at one data record, so
//! an answer is kept by record ([`Memo`]): a lookup walks the tree, and
//! decodes the record only the first time (a country database has a few
//! hundred records for millions of networks).

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use anyhow::Context;

use wafi_common::mmdb::Reader;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GeoInfo {
    /// ISO 3166-1 alpha-2, upper case.
    pub country: Option<String>,
    pub asn: Option<u32>,
}

#[derive(Default)]
pub struct Geo {
    country: Option<Reader>,
    asn: Option<Reader>,
    /// Country codes by record of the country database.
    countries: Memo,
    /// ASNs by record of the database they come from.
    asns: Memo,
}

/// Answers by data record: a direct-mapped table of words, each the
/// record's offset (plus one) and its answer, read and written without a
/// lock. A record that lost its slot to another is decoded again.
struct Memo(Box<[AtomicU64]>);

const MEMO_SLOTS: usize = 4096;

impl Default for Memo {
    fn default() -> Self {
        Self((0..MEMO_SLOTS).map(|_| AtomicU64::new(0)).collect())
    }
}

impl Memo {
    fn slot(&self, key: u32) -> &AtomicU64 {
        &self.0[(key.wrapping_mul(0x9E37_79B1) >> 20) as usize % MEMO_SLOTS]
    }

    fn get(&self, record: usize) -> Option<u32> {
        let key = u32::try_from(record + 1).ok()?;
        let word = self.slot(key).load(Relaxed);
        (word >> 32 == u64::from(key)).then_some(word as u32)
    }

    fn put(&self, record: usize, value: u32) {
        if let Ok(key) = u32::try_from(record + 1) {
            self.slot(key)
                .store(u64::from(key) << 32 | u64::from(value), Relaxed);
        }
    }
}

/// A country code as a memo answer: two letters, and a bit set so that no
/// code is 0 (which is no code).
fn code_word(code: &str) -> Option<u32> {
    match code.as_bytes() {
        &[a, b] if a.is_ascii() && b.is_ascii() => Some(
            1 << 16 | u32::from(a.to_ascii_uppercase()) << 8 | u32::from(b.to_ascii_uppercase()),
        ),
        _ => None,
    }
}

/// The networks a reader lists, as `IpNet`s.
fn net(networks: Vec<(IpAddr, u8)>) -> anyhow::Result<Vec<ipnet::IpNet>> {
    networks
        .into_iter()
        .map(|(addr, prefix)| Ok(ipnet::IpNet::new(addr, prefix)?))
        .collect()
}

fn open(path: &Path) -> anyhow::Result<Reader> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Reader::from_bytes(bytes)
        .with_context(|| format!("{} is not a MaxMind database", path.display()))
}

impl Geo {
    pub fn open(country: Option<&Path>, asn: Option<&Path>) -> anyhow::Result<Self> {
        Ok(Self {
            country: country.map(open).transpose()?,
            asn: asn.map(open).transpose()?,
            ..Self::default()
        })
    }

    pub fn from_bytes(country: Option<Vec<u8>>, asn: Option<Vec<u8>>) -> anyhow::Result<Self> {
        Ok(Self {
            country: country.map(Reader::from_bytes).transpose()?,
            asn: asn.map(Reader::from_bytes).transpose()?,
            ..Self::default()
        })
    }

    pub fn is_empty(&self) -> bool {
        self.country.is_none() && self.asn.is_none()
    }

    /// The networks of `countries` and `asns` (aggregated), for dropping
    /// them before the network stack (the XDP guard). Each database's tree
    /// is walked once, keeping only the matching networks; a record's
    /// answer is decoded once, however many networks share it.
    pub fn networks(
        &self,
        countries: &[String],
        asns: &[u32],
    ) -> anyhow::Result<Vec<ipnet::IpNet>> {
        let mut out = Vec::new();
        if !countries.is_empty() {
            let db = self
                .country
                .as_ref()
                .context("no country database ([geo] country_database)")?;
            let wanted: Vec<String> = countries.iter().map(|c| c.to_ascii_uppercase()).collect();
            let mut answers: HashMap<usize, bool> = HashMap::new();
            out.extend(net(db.networks(|record| {
                if let Some(&keep) = answers.get(&record) {
                    return Ok(keep);
                }
                let code: Option<String> = db.get(record, &["country", "iso_code"])?;
                let keep = code.is_some_and(|c| wanted.iter().any(|w| w.eq_ignore_ascii_case(&c)));
                answers.insert(record, keep);
                Ok(keep)
            })?)?);
        }
        if !asns.is_empty() {
            let db = self
                .asn
                .as_ref()
                .or(self.country.as_ref())
                .context("no ASN database ([geo] asn_database)")?;
            let mut answers: HashMap<usize, bool> = HashMap::new();
            out.extend(net(db.networks(|record| {
                if let Some(&keep) = answers.get(&record) {
                    return Ok(keep);
                }
                let asn: Option<u32> = db.get(record, &["autonomous_system_number"])?;
                let keep = asn.is_some_and(|a| asns.contains(&a));
                answers.insert(record, keep);
                Ok(keep)
            })?)?);
        }
        Ok(ipnet::IpNet::aggregate(&out))
    }

    pub fn lookup(&self, ip: IpAddr) -> GeoInfo {
        let ip = ip.to_canonical();
        let country = self.country.as_ref().and_then(|db| {
            let record = db.record_of(ip).ok()??;
            match self.countries.get(record) {
                Some(0) => return None,
                Some(word) => {
                    return Some(
                        String::from_utf8_lossy(&[(word >> 8) as u8, word as u8]).into_owned(),
                    );
                }
                None => {}
            }
            match db.get::<String>(record, &["country", "iso_code"]) {
                Ok(Some(mut code)) => {
                    if let Some(word) = code_word(&code) {
                        self.countries.put(record, word);
                    }
                    code.make_ascii_uppercase();
                    Some(code)
                }
                Ok(None) => {
                    self.countries.put(record, 0);
                    None
                }
                Err(_) => None,
            }
        });
        // The ASN database, or the country database if it also carries ASNs.
        let asn = self.asn.as_ref().or(self.country.as_ref()).and_then(|db| {
            let record = db.record_of(ip).ok()??;
            if let Some(asn) = self.asns.get(record) {
                return Some(asn);
            }
            let asn: u32 = db.get(record, &["autonomous_system_number"]).ok()??;
            self.asns.put(record, asn);
            Some(asn)
        });
        GeoInfo { country, asn }
    }
}

/// Builds small IPv4 MaxMind databases for tests.
#[doc(hidden)]
pub mod testdb {
    enum Rec {
        Node(usize),
        Empty,
        Data(usize),
    }

    fn control(kind: u8, size: usize, out: &mut Vec<u8>) {
        assert!(size < 29);
        if kind > 7 {
            out.push(size as u8);
            out.push(kind - 7);
        } else {
            out.push((kind << 5) | size as u8);
        }
    }
    fn string(s: &str, out: &mut Vec<u8>) {
        control(2, s.len(), out);
        out.extend_from_slice(s.as_bytes());
    }
    fn uint(kind: u8, v: u64, out: &mut Vec<u8>) {
        let bytes = v.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        control(kind, 8 - skip, out);
        out.extend_from_slice(&bytes[skip..]);
    }

    /// `entries`: (CIDR, country, ASN).
    pub fn build(entries: &[(&str, &str, u32)]) -> Vec<u8> {
        let mut data = Vec::new();
        let mut nodes: Vec<[Rec; 2]> = vec![[Rec::Empty, Rec::Empty]];
        for (cidr, country, asn) in entries {
            let net: ipnet::Ipv4Net = cidr.parse().unwrap();
            let offset = data.len();
            control(7, 2, &mut data);
            string("country", &mut data);
            control(7, 1, &mut data);
            string("iso_code", &mut data);
            string(country, &mut data);
            string("autonomous_system_number", &mut data);
            uint(6, u64::from(*asn), &mut data);
            let bits = u32::from(net.network());
            let mut node = 0;
            for i in 0..net.prefix_len() {
                let bit = ((bits >> (31 - i)) & 1) as usize;
                if i + 1 == net.prefix_len() {
                    nodes[node][bit] = Rec::Data(offset);
                } else {
                    node = match nodes[node][bit] {
                        Rec::Node(n) => n,
                        _ => {
                            nodes.push([Rec::Empty, Rec::Empty]);
                            let n = nodes.len() - 1;
                            nodes[node][bit] = Rec::Node(n);
                            n
                        }
                    };
                }
            }
        }
        let count = nodes.len();
        let mut out = Vec::new();
        for pair in &nodes {
            for rec in pair {
                let value = match rec {
                    Rec::Node(n) => *n,
                    Rec::Empty => count,
                    Rec::Data(off) => count + 16 + off,
                } as u32;
                out.extend_from_slice(&value.to_be_bytes()[1..]);
            }
        }
        out.extend_from_slice(&[0; 16]);
        out.extend_from_slice(&data);
        out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
        control(7, 9, &mut out);
        string("node_count", &mut out);
        uint(6, count as u64, &mut out);
        string("record_size", &mut out);
        uint(5, 24, &mut out);
        string("ip_version", &mut out);
        uint(5, 4, &mut out);
        string("database_type", &mut out);
        string("WaFi-Test", &mut out);
        string("languages", &mut out);
        control(11, 0, &mut out);
        string("binary_format_major_version", &mut out);
        uint(5, 2, &mut out);
        string("binary_format_minor_version", &mut out);
        uint(5, 0, &mut out);
        string("build_epoch", &mut out);
        uint(9, 1_700_000_000, &mut out);
        string("description", &mut out);
        control(7, 0, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn looks_up_country_and_asn() {
        let db = testdb::build(&[
            ("203.0.113.0/24", "jp", 64500),
            ("198.51.100.0/25", "KP", 64501),
        ]);
        let geo = Geo::from_bytes(Some(db), None).unwrap();
        assert_eq!(
            geo.lookup("203.0.113.9".parse().unwrap()),
            GeoInfo {
                country: Some("JP".into()),
                asn: Some(64500)
            }
        );
        assert_eq!(
            geo.lookup("198.51.100.1".parse().unwrap())
                .country
                .as_deref(),
            Some("KP")
        );
        assert_eq!(
            geo.lookup("198.51.100.200".parse().unwrap()),
            GeoInfo::default()
        );
        assert_eq!(
            geo.lookup("::ffff:203.0.113.9".parse().unwrap()).asn,
            Some(64500)
        );
        assert_eq!(
            geo.lookup("2001:db8::1".parse().unwrap()),
            GeoInfo::default()
        );
        assert!(Geo::from_bytes(Some(b"garbage".to_vec()), None).is_err());
    }

    /// Answers from the memo are the decoder's: every address twice, and
    /// many networks sharing records, codes of other lengths included.
    #[test]
    fn memo_answers_as_the_decoder_does() {
        let entries: Vec<(String, &str, u32)> = (0..64u32)
            .map(|i| {
                let code = ["jp", "US", "KP", "XYZ", "q"][i as usize % 5];
                (format!("10.{i}.0.0/16"), code, 64_500 + i % 7)
            })
            .collect();
        let refs: Vec<(&str, &str, u32)> = entries
            .iter()
            .map(|(n, c, a)| (n.as_str(), *c, *a))
            .collect();
        let geo = Geo::from_bytes(Some(testdb::build(&refs)), None).unwrap();
        for round in 0..3 {
            for i in 0..70u32 {
                let ip: IpAddr = format!("10.{i}.1.{round}").parse().unwrap();
                let want = entries
                    .get(i as usize)
                    .map_or(GeoInfo::default(), |(_, c, a)| GeoInfo {
                        country: Some(c.to_ascii_uppercase()),
                        asn: Some(*a),
                    });
                assert_eq!(geo.lookup(ip), want, "{ip} in round {round}");
            }
        }
    }

    #[test]
    fn lists_the_networks_of_countries_and_asns() {
        let db = testdb::build(&[
            ("203.0.113.0/25", "JP", 64500),
            ("203.0.113.128/25", "JP", 64500),
            ("198.51.100.0/25", "KP", 64501),
            ("192.0.2.0/24", "SG", 64502),
        ]);
        let geo = Geo::from_bytes(Some(db), None).unwrap();
        let cidrs = |countries: &[&str], asns: &[u32]| -> Vec<String> {
            let countries: Vec<String> = countries.iter().map(|c| c.to_string()).collect();
            geo.networks(&countries, asns)
                .unwrap()
                .iter()
                .map(|n| n.to_string())
                .collect()
        };
        // Adjacent networks merged.
        assert_eq!(cidrs(&["jp"], &[]), ["203.0.113.0/24"]);
        assert_eq!(
            cidrs(&["KP"], &[64502]),
            ["192.0.2.0/24", "198.51.100.0/25"]
        );
        assert!(cidrs(&["US"], &[]).is_empty());
        assert!(Geo::default().networks(&["JP".into()], &[]).is_err());
    }
}
