//! wafi-core's MaxMind DB lookups (`security::Geo`, on `wafi_common::mmdb`)
//! against `Geo` as it was (6c09ae0), on `maxminddb` 0.34.1: lookups of
//! random addresses and the networks of countries and ASNs, on
//!
//! - the DB-IP lite databases, where `WAFI_TEST_MMDB` names a directory
//!   with `dbip-country.mmdb` and `dbip-asn.mmdb`;
//! - small databases built here (`security::geo::testdb`), random
//!   networks;
//! - those with random edits (bad offsets, sizes, types, pointers):
//!   lookups must agree, and neither may panic; both may refuse to open.
//!
//! Deliberate differences (README.md), all on damaged files: ours reads
//! only the metadata it uses (`maxminddb` refuses a file whose
//! `database_type` or `description` is missing or not UTF-8); ours
//! refuses some files `maxminddb` opens (a tree record pointing into the
//! 16-byte separator); and ours gives no answer from a record with a
//! damaged value before the one it looks for (a map key that is not
//! UTF-8), where `maxminddb` skips it; while `maxminddb` gives none from a
//! record with a malformed value it passes (a double of 0 bytes), which
//! ours skips by its size. So on damaged files the two never give
//! different answers, but one may give none.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use wafi_compare::{self as compare, Rng, each, same};
use wafi_core::security::geo::{Geo, testdb};

/// `Geo` as it was, on `maxminddb`.
mod old {
    use std::net::IpAddr;

    use anyhow::Context;
    use maxminddb::{Reader, path};

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct GeoInfo {
        pub country: Option<String>,
        pub asn: Option<u32>,
    }

    #[derive(Default)]
    pub struct Geo {
        country: Option<Reader<Vec<u8>>>,
        asn: Option<Reader<Vec<u8>>>,
    }

    impl Geo {
        pub fn from_bytes(country: Option<Vec<u8>>, asn: Option<Vec<u8>>) -> anyhow::Result<Self> {
            Ok(Self {
                country: country.map(Reader::from_source).transpose()?,
                asn: asn.map(Reader::from_source).transpose()?,
            })
        }

        pub fn networks(
            &self,
            countries: &[String],
            asns: &[u32],
        ) -> anyhow::Result<Vec<ipnet::IpNet>> {
            let mut out = Vec::new();
            let convert =
                |n: maxminddb::LookupResult<'_, Vec<u8>>| -> anyhow::Result<ipnet::IpNet> {
                    let network = n.network()?;
                    Ok(ipnet::IpNet::new(network.ip(), network.prefix())?)
                };
            if !countries.is_empty() {
                let db = self.country.as_ref().context("no country database")?;
                let wanted: Vec<String> =
                    countries.iter().map(|c| c.to_ascii_uppercase()).collect();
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
                    .context("no ASN database")?;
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
            let asn = self.asn.as_ref().or(self.country.as_ref()).and_then(|db| {
                db.lookup(ip)
                    .ok()?
                    .decode_path::<u32>(&path!["autonomous_system_number"])
                    .ok()?
            });
            GeoInfo { country, asn }
        }
    }
}

fn address(rng: &mut Rng) -> IpAddr {
    match rng.u8(..4) {
        0 => IpAddr::V6(Ipv6Addr::from(rng.u128(..))),
        1 => IpAddr::V6(Ipv4Addr::from(rng.u32(..)).to_ipv6_mapped()),
        _ => IpAddr::V4(Ipv4Addr::from(rng.u32(..))),
    }
}

/// The lookups of `count` random addresses agree (with `damaged`, one may
/// give no answer where the other gives one, never another; see above).
fn lookups_agree(
    ours: &Geo,
    theirs: &old::Geo,
    rng: &mut Rng,
    count: usize,
    damaged: bool,
) -> Result<(), String> {
    for _ in 0..count {
        let ip = address(rng);
        let (a, b) = (ours.lookup(ip), theirs.lookup(ip));
        let country_ok =
            a.country == b.country || (damaged && (a.country.is_none() || b.country.is_none()));
        let asn_ok = a.asn == b.asn || (damaged && (a.asn.is_none() || b.asn.is_none()));
        if !(country_ok && asn_ok) {
            return Err(format!("{ip}: ours {a:?}, theirs {b:?}"));
        }
    }
    Ok(())
}

/// The DB-IP lite databases, where at hand.
#[test]
fn dbip_databases_agree() {
    let Some(dir) = compare::data_dir("WAFI_TEST_MMDB") else {
        eprintln!("WAFI_TEST_MMDB not set; skipping");
        return;
    };
    let read = |name: &str| std::fs::read(dir.join(name)).ok();
    let (country, asn) = (read("dbip-country.mmdb"), read("dbip-asn.mmdb"));
    let ours = Geo::from_bytes(country.clone(), asn.clone()).unwrap();
    let theirs = old::Geo::from_bytes(country, asn).unwrap();
    let mut rng = compare::rng("dbip");
    lookups_agree(
        &ours,
        &theirs,
        &mut rng,
        compare::iterations(400_000),
        false,
    )
    .unwrap();
    for (countries, asns) in [
        (vec!["CN".to_string(), "ru".to_string()], vec![]),
        (vec!["SG".to_string()], vec![13335, 8075, 16509]),
        (vec![], vec![4134]),
    ] {
        assert_eq!(
            ours.networks(&countries, &asns).unwrap(),
            theirs.networks(&countries, &asns).unwrap(),
            "{countries:?} {asns:?}"
        );
    }
}

const COUNTRIES: &[&str] = &["SG", "US", "cn", "DE", "", "XXL", "é"];

/// A database of random networks.
fn database(rng: &mut Rng) -> (Vec<u8>, Vec<(String, String, u32)>) {
    let mut entries = Vec::new();
    for _ in 0..rng.usize(0..12) {
        let prefix = rng.u8(1..=32);
        let net = ipnet::Ipv4Net::new(Ipv4Addr::from(rng.u32(..)), prefix)
            .unwrap()
            .trunc();
        let country = COUNTRIES[rng.usize(..COUNTRIES.len())].to_string();
        entries.push((net.to_string(), country, rng.u32(..)));
    }
    // More specific networks after the ones holding them, as the builder
    // wants them.
    entries.sort_by_key(|(net, _, _)| net.parse::<ipnet::Ipv4Net>().unwrap().prefix_len());
    let refs: Vec<(&str, &str, u32)> = entries
        .iter()
        .map(|(n, c, a)| (n.as_str(), c.as_str(), *a))
        .collect();
    (testdb::build(&refs), entries)
}

#[test]
fn built_databases_agree() {
    each(
        "built mmdb",
        3_000,
        |rng, _| database(rng),
        |(db, entries)| {
            let ours =
                Geo::from_bytes(Some(db.clone()), None).map_err(|e| format!("ours: {e:#}"))?;
            let theirs = old::Geo::from_bytes(Some(db.clone()), None)
                .map_err(|e| format!("theirs: {e:#}"))?;
            let mut rng = compare::rng("built mmdb lookups");
            lookups_agree(&ours, &theirs, &mut rng, 200, false)?;
            // Addresses inside each network.
            for (net, _, _) in entries {
                let net: ipnet::Ipv4Net = net.parse().unwrap();
                for ip in [net.network(), net.broadcast()] {
                    let (a, b) = (ours.lookup(ip.into()), theirs.lookup(ip.into()));
                    same("lookup", (a.country, a.asn), (b.country, b.asn))?;
                }
            }
            let countries: Vec<String> = COUNTRIES.iter().map(|c| c.to_string()).collect();
            let asns: Vec<u32> = entries.iter().map(|e| e.2).collect();
            same(
                "networks",
                ours.networks(&countries, &asns).map_err(|e| e.to_string()),
                theirs
                    .networks(&countries, &asns)
                    .map_err(|e| e.to_string()),
            )
        },
    );
}

/// Damaged databases: random edits anywhere (most hit the tree, the data
/// or the metadata's numbers). Neither may panic; where both open, the
/// lookups agree.
#[test]
fn damaged_databases_agree() {
    let (mut opened, mut refused, mut only_ours) = (0, 0, 0);
    each(
        "damaged mmdb",
        20_000,
        |rng, _| {
            let (db, _) = database(rng);
            let mut db = db;
            for _ in 0..rng.usize(1..4) {
                if db.is_empty() {
                    break;
                }
                let at = rng.usize(..db.len());
                db[at] = match rng.u8(..4) {
                    0 => 0xff,
                    1 => 0,
                    2 => db[at] ^ (1 << rng.u8(..8)),
                    _ => rng.u8(..),
                };
            }
            if rng.u8(..8) == 0 {
                let cut = rng.usize(..db.len());
                db.truncate(cut);
            }
            db
        },
        |db| {
            let ours = Geo::from_bytes(Some(db.clone()), None);
            let theirs = old::Geo::from_bytes(Some(db.clone()), None);
            match (ours, theirs) {
                (Ok(ours), Ok(theirs)) => {
                    opened += 1;
                    let mut rng = compare::rng("damaged mmdb lookups");
                    let result = lookups_agree(&ours, &theirs, &mut rng, 100, true);
                    if result.is_err() {
                        compare::dump("damaged.mmdb", db);
                    }
                    result
                }
                (Err(_), _) => {
                    refused += 1;
                    Ok(())
                }
                // maxminddb reads all of the metadata, ours what it uses.
                (Ok(_), Err(_)) => {
                    only_ours += 1;
                    Ok(())
                }
            }
        },
    );
    eprintln!(
        "damaged mmdb: {opened} opened by both, {refused} refused by ours, {only_ours} by maxminddb only"
    );
}
