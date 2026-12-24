//! Country and network (ASN) lookups from MaxMind-format databases:
//! MaxMind GeoLite2/GeoIP2 Country and ASN, or the free DB-IP "lite"
//! databases, which use the same layout.

use std::net::IpAddr;
use std::path::Path;

use anyhow::Context;
use maxminddb::{Reader, path};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GeoInfo {
    /// ISO 3166-1 alpha-2, upper case.
    pub country: Option<String>,
    pub asn: Option<u32>,
}

#[derive(Default)]
pub struct Geo {
    country: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
}

fn open(path: &Path) -> anyhow::Result<Reader<Vec<u8>>> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    Reader::from_source(bytes)
        .with_context(|| format!("{} is not a MaxMind database", path.display()))
}

impl Geo {
    pub fn open(country: Option<&Path>, asn: Option<&Path>) -> anyhow::Result<Self> {
        Ok(Self {
            country: country.map(open).transpose()?,
            asn: asn.map(open).transpose()?,
        })
    }

    pub fn from_bytes(country: Option<Vec<u8>>, asn: Option<Vec<u8>>) -> anyhow::Result<Self> {
        Ok(Self {
            country: country.map(Reader::from_source).transpose()?,
            asn: asn.map(Reader::from_source).transpose()?,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.country.is_none() && self.asn.is_none()
    }

    /// The networks of `countries` and `asns` (aggregated), for dropping
    /// them before the network stack (the XDP guard).
    pub fn networks(
        &self,
        countries: &[String],
        asns: &[u32],
    ) -> anyhow::Result<Vec<ipnet::IpNet>> {
        let mut out = Vec::new();
        let convert = |n: maxminddb::LookupResult<'_, Vec<u8>>| -> anyhow::Result<ipnet::IpNet> {
            let network = n.network()?;
            Ok(ipnet::IpNet::new(network.ip(), network.prefix())?)
        };
        if !countries.is_empty() {
            let db = self
                .country
                .as_ref()
                .context("no country database ([geo] country_database)")?;
            let wanted: Vec<String> = countries.iter().map(|c| c.to_ascii_uppercase()).collect();
            for item in db.networks(Default::default())? {
                let item = item?;
                let code: Option<&str> = item.decode_path(&path!["country", "iso_code"])?;
                if code.is_some_and(|c| wanted.iter().any(|w| w.eq_ignore_ascii_case(c))) {
                    out.push(convert(item)?);
                }
            }
        }
        if !asns.is_empty() {
            let db = self
                .asn
                .as_ref()
                .or(self.country.as_ref())
                .context("no ASN database ([geo] asn_database)")?;
            for item in db.networks(Default::default())? {
                let item = item?;
                let asn: Option<u32> = item.decode_path(&path!["autonomous_system_number"])?;
                if asn.is_some_and(|a| asns.contains(&a)) {
                    out.push(convert(item)?);
                }
            }
        }
        Ok(ipnet::IpNet::aggregate(&out))
    }

    pub fn lookup(&self, ip: IpAddr) -> GeoInfo {
        let ip = ip.to_canonical();
        let country = self.country.as_ref().and_then(|db| {
            let found = db.lookup(ip).ok()?;
            let code: Option<&str> = found.decode_path(&path!["country", "iso_code"]).ok()?;
            code.map(|c| c.to_ascii_uppercase())
        });
        // The ASN database, or the country database if it also carries ASNs.
        let asn = self.asn.as_ref().or(self.country.as_ref()).and_then(|db| {
            db.lookup(ip)
                .ok()?
                .decode_path::<u32>(&path!["autonomous_system_number"])
                .ok()?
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
        string("Fleet-Test", &mut out);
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
