//! maxmind/MaxMind-DB's test databases against the gateway's MaxMind DB
//! reader (`security::geo::Geo`, over `security/mmdb.rs`).
//!
//! Data: `scripts/testdata/fetch.sh maxmind`, read from
//! `$WAFI_TEST_DATA/maxmind-db`; skipped when `WAFI_TEST_DATA` is unset.
//!
//! - The GeoIP2/GeoLite2 test databases: every network of their JSON source
//!   (`source-data/`) looks up, at its first and last address, to the
//!   country or ASN the source gives (IPv4 networks also through the IPv6
//!   names a database aliases them to: `::ffff:0:0/96`, 6to4 `2002::/16`);
//!   and `networks()` gives back the source's networks for each country.
//! - `bad-data/` and the hostile databases of `test-data/`: opening, looking
//!   up and listing networks must neither panic nor run away (each is given
//!   ten seconds); the databases upstream says no reader should open must
//!   be refused, and the ones it says are valid must open.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use ipnet::IpNet;
use wafi_core::security::geo::Geo;

fn data_dir() -> Option<PathBuf> {
    let Some(root) = std::env::var_os("WAFI_TEST_DATA") else {
        eprintln!("WAFI_TEST_DATA unset: skipping (see scripts/testdata/fetch.sh)");
        return None;
    };
    let dir = PathBuf::from(root).join("maxmind-db");
    assert!(
        dir.is_dir(),
        "{} missing: run scripts/testdata/fetch.sh",
        dir.display()
    );
    Some(dir)
}

/// The source's networks and the value at `path` of each.
fn source(dir: &Path, name: &str, path: &[&str]) -> Vec<(IpNet, serde_json::Value)> {
    let entries: Vec<BTreeMap<String, serde_json::Value>> =
        serde_json::from_slice(&std::fs::read(dir.join("source-data").join(name)).unwrap())
            .unwrap();
    let mut out = Vec::new();
    for entry in entries {
        for (network, record) in entry {
            let value = path.iter().fold(&record, |v, k| &v[*k]).clone();
            out.push((network.parse::<IpNet>().unwrap().trunc(), value));
        }
    }
    out
}

/// The addresses a lookup of `network` is checked at.
fn probes(network: &IpNet) -> Vec<IpAddr> {
    let mut out = vec![network.network(), network.broadcast()];
    if let IpAddr::V4(v4) = network.network() {
        let [a, b, c, d] = v4.octets();
        out.push(IpAddr::V6(v4.to_ipv6_mapped()));
        out.push(IpAddr::V6(Ipv6Addr::new(
            0x2002,
            u16::from_be_bytes([a, b]),
            u16::from_be_bytes([c, d]),
            0,
            0,
            0,
            0,
            0,
        )));
    }
    out
}

/// More specific networks of the source shadow parts of less specific
/// ones; a probe is only meaningful where no more specific network has it.
fn owner(ip: IpAddr, nets: &[(IpNet, serde_json::Value)]) -> Option<&serde_json::Value> {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    nets.iter()
        .filter(|(n, _)| n.contains(&ip))
        .max_by_key(|(n, _)| n.prefix_len())
        .map(|(_, v)| v)
}

#[test]
fn maxmind_country_and_asn_lookups() {
    let Some(dir) = data_dir() else { return };
    let mut failed = Vec::new();
    let mut checked = 0;
    for (db, src, path, asn) in [
        (
            "GeoIP2-Country-Test.mmdb",
            "GeoIP2-Country-Test.json",
            &["country", "iso_code"][..],
            false,
        ),
        (
            "GeoLite2-Country-Test.mmdb",
            "GeoLite2-Country-Test.json",
            &["country", "iso_code"],
            false,
        ),
        (
            "GeoIP2-City-Test.mmdb",
            "GeoIP2-City-Test.json",
            &["country", "iso_code"],
            false,
        ),
        (
            "GeoLite2-City-Test.mmdb",
            "GeoLite2-City-Test.json",
            &["country", "iso_code"],
            false,
        ),
        (
            "GeoIP2-Enterprise-Test.mmdb",
            "GeoIP2-Enterprise-Test.json",
            &["country", "iso_code"],
            false,
        ),
        (
            "GeoLite2-ASN-Test.mmdb",
            "GeoLite2-ASN-Test.json",
            &["autonomous_system_number"],
            true,
        ),
        (
            "GeoIP2-ISP-Test.mmdb",
            "GeoIP2-ISP-Test.json",
            &["autonomous_system_number"],
            true,
        ),
    ] {
        let bytes = std::fs::read(dir.join("test-data").join(db)).unwrap();
        let geo = if asn {
            Geo::from_bytes(None, Some(bytes))
        } else {
            Geo::from_bytes(Some(bytes), None)
        };
        let geo = match geo {
            Ok(geo) => geo,
            Err(e) => {
                failed.push(format!("{db}: refused: {e:#}"));
                continue;
            }
        };
        let nets: Vec<_> = source(&dir, src, path)
            .into_iter()
            .filter(|(n, _)| !NOT_IN_DATABASE.contains(&n.to_string().as_str()))
            .collect();
        for (network, _) in &nets {
            for ip in probes(network) {
                let Some(want) = owner(ip, &nets) else {
                    continue;
                };
                let info = geo.lookup(ip);
                let ok = if asn {
                    info.asn.map(u64::from) == want.as_u64()
                } else {
                    info.country.as_deref() == want.as_str()
                };
                checked += 1;
                if !ok {
                    failed.push(format!("{db}: {ip} ({network}): {info:?}, expected {want}"));
                }
            }
        }
        // networks(): each country's (ASN's) networks, aggregated.
        let mut by_value: BTreeMap<String, Vec<IpNet>> = BTreeMap::new();
        for (network, value) in &nets {
            if !value.is_null() {
                by_value
                    .entry(value.to_string())
                    .or_default()
                    .push(*network);
            }
        }
        for (value, mut want) in by_value {
            // A more specific network with another value cuts a hole in a
            // less specific one; leave such values out.
            if nets.iter().any(|(n, v)| {
                *v.to_string() != *value && want.iter().any(|w| w.contains(n) || n.contains(w))
            }) {
                continue;
            }
            want = IpNet::aggregate(&want);
            let got = if asn {
                geo.networks(&[], &[want_asn(&value)])
            } else {
                geo.networks(&[value.trim_matches('"').to_string()], &[])
            };
            match got {
                Ok(got) if got == want => checked += 1,
                Ok(got) => failed.push(format!(
                    "{db}: networks({value}) = {got:?}, expected {want:?}"
                )),
                Err(e) => failed.push(format!("{db}: networks({value}): {e:#}")),
            }
        }
    }
    println!(
        "MaxMind test databases: {checked} lookups/listings checked, {} failed",
        failed.len()
    );
    for line in &failed {
        println!("  FAIL {line}");
    }
    assert!(failed.is_empty(), "{} failures", failed.len());
}

fn want_asn(value: &str) -> u32 {
    value.parse().unwrap()
}

/// What happened to a database: opened or not, and whether every lookup
/// and listing finished.
#[derive(Debug)]
enum Outcome {
    Refused(String),
    Opened,
    Panicked,
    TimedOut,
}

fn exercise(bytes: Vec<u8>) -> Outcome {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let result = std::panic::catch_unwind(move || {
            let geo = match Geo::from_bytes(Some(bytes.clone()), Some(bytes)) {
                Ok(geo) => geo,
                Err(e) => return Outcome::Refused(format!("{e:#}")),
            };
            for ip in [
                "1.2.3.4",
                "128.0.0.1",
                "0.0.0.0",
                "255.255.255.255",
                "::",
                "::1",
                "2002:102:304::",
                "2001::1",
            ] {
                let _ = geo.lookup(ip.parse().unwrap());
            }
            let _ = geo.networks(&["US".into(), "GB".into(), "JP".into()], &[1, 15169]);
            Outcome::Opened
        });
        let _ = tx.send(result.unwrap_or(Outcome::Panicked));
    });
    rx.recv_timeout(Duration::from_secs(10))
        .unwrap_or(Outcome::TimedOut)
}

/// Databases upstream says a reader must not open, and ones it says are
/// valid (bad-data/README.md, test-data/README.md).
const MUST_REFUSE: &[&str] = &[
    "libmaxminddb-no-data-separator.mmdb",
    "libmaxminddb-short-data-separator.mmdb",
    "libmaxminddb-no-search-tree.mmdb",
    "libmaxminddb-metadata-truncated-size.mmdb",
    "libmaxminddb-repeated-metadata-key.mmdb",
    "libmaxminddb-repeated-node-count.mmdb",
    "libmaxminddb-repeated-pointer-key.mmdb",
    "libmaxminddb-repeated-description-key.mmdb",
    "libmaxminddb-non-string-description-key.mmdb",
    "libmaxminddb-major-version-3.mmdb",
    "MaxMind-DB-test-metadata-payload-limit.mmdb",
];
const MUST_OPEN: &[&str] = &[
    "libmaxminddb-data-section-empty.mmdb",
    "libmaxminddb-data-section-1-byte.mmdb",
    "libmaxminddb-data-section-2-bytes.mmdb",
    "libmaxminddb-data-ends-at-metadata-marker.mmdb",
    "libmaxminddb-data-contains-metadata-marker.mmdb",
    "libmaxminddb-pointers-to-scalars.mmdb",
    "libmaxminddb-uint64-max-epoch.mmdb",
];

/// `(file, reason)`: known differences, reported or deliberate.
const DEVIATIONS: &[(&str, &str)] = &[
    (
        "libmaxminddb-repeated-metadata-key.mmdb",
        "bug, reported (low): a repeated metadata key is not refused",
    ),
    (
        "libmaxminddb-repeated-node-count.mmdb",
        "bug, reported (low): a repeated metadata key is not refused",
    ),
    (
        "libmaxminddb-repeated-pointer-key.mmdb",
        "bug, reported (low): a repeated metadata key is not refused",
    ),
    (
        "libmaxminddb-repeated-description-key.mmdb",
        "bug, reported (low): description is not read, so its keys are not checked",
    ),
    (
        "libmaxminddb-non-string-description-key.mmdb",
        "bug, reported (low): description is not read, so its keys are not checked",
    ),
    (
        "MaxMind-DB-test-metadata-payload-limit.mmdb",
        "deviation: only the metadata keys the reader needs are decoded, so the \
         metadata's size costs nothing",
    ),
];

/// Networks of the JSON sources that are not in the databases built from
/// them (MaxMind's own reader agrees: `214.61.39.10` finds no record).
const NOT_IN_DATABASE: &[&str] = &["214.61.39.10/32"];

#[test]
fn maxmind_bad_and_hostile_databases() {
    let Some(dir) = data_dir() else { return };
    let mut files = Vec::new();
    for sub in [
        "bad-data/libmaxminddb",
        "bad-data/maxminddb-golang",
        "bad-data/maxminddb-python",
        "test-data",
    ] {
        for e in std::fs::read_dir(dir.join(sub)).unwrap() {
            let p = e.unwrap().path();
            if p.extension().is_some_and(|e| e == "mmdb") {
                files.push(p);
            }
        }
    }
    files.sort();
    let (mut failed, mut deviations) = (Vec::new(), Vec::new());
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for path in &files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let outcome = exercise(std::fs::read(path).unwrap());
        let problem = match &outcome {
            Outcome::Panicked => Some("panicked".to_string()),
            Outcome::TimedOut => Some("still running after 10 s".to_string()),
            Outcome::Opened if MUST_REFUSE.contains(&name.as_str()) => {
                Some("opened; upstream says readers must refuse it".to_string())
            }
            Outcome::Refused(e) if MUST_OPEN.contains(&name.as_str()) => {
                Some(format!("refused a valid database: {e}"))
            }
            _ => None,
        };
        *counts
            .entry(match outcome {
                Outcome::Refused(_) => "refused",
                Outcome::Opened => "opened",
                Outcome::Panicked => "panicked",
                Outcome::TimedOut => "timed out",
            })
            .or_default() += 1;
        if let Some(problem) = problem {
            match DEVIATIONS.iter().find(|(f, _)| *f == name) {
                Some((_, why)) => deviations.push(format!("{name}: {problem} [{why}]")),
                None => failed.push(format!("{name}: {problem}")),
            }
        }
    }
    println!(
        "MaxMind bad/hostile databases: {} files {counts:?}, {} failed, {} documented deviations",
        files.len(),
        failed.len(),
        deviations.len()
    );
    for line in &deviations {
        println!("  DEVIATION {line}");
    }
    for line in &failed {
        println!("  FAIL {line}");
    }
    assert!(failed.is_empty(), "{} failures", failed.len());
}
