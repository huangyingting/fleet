//! MaxMind databases crafted to break a reader (`security::Geo`, on
//! `wafi_common::mmdb`): bad offsets and sizes in the tree, the data and the
//! metadata, truncation anywhere, pointers to pointers, nesting past the
//! limit, and a tree whose nodes share children (a listing of its
//! networks must not run away). Opening may fail and lookups may give
//! nothing, but nothing panics, reads out of bounds or hangs.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use wafi_core::security::geo::{Geo, testdb};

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

/// An IPv4 database of 24-bit records from `nodes` (left, right) and
/// `data`, with metadata `fields` (name, value) over the usual ones.
fn database(nodes: &[(u32, u32)], data: &[u8], fields: &[(&str, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (l, r) in nodes {
        out.extend_from_slice(&l.to_be_bytes()[1..]);
        out.extend_from_slice(&r.to_be_bytes()[1..]);
    }
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(data);
    out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
    let mut meta: Vec<(&str, u64)> = vec![
        ("node_count", nodes.len() as u64),
        ("record_size", 24),
        ("ip_version", 4),
        ("binary_format_major_version", 2),
    ];
    for (k, v) in fields {
        match meta.iter_mut().find(|m| m.0 == *k) {
            Some(m) => m.1 = *v,
            None => meta.push((k, *v)),
        }
    }
    control(7, meta.len(), &mut out);
    for (k, v) in meta {
        string(k, &mut out);
        uint(6, v, &mut out);
    }
    out
}

/// `{"country": {"iso_code": "SG"}, "autonomous_system_number": 13335}`.
fn record() -> Vec<u8> {
    let mut d = Vec::new();
    control(7, 2, &mut d);
    string("country", &mut d);
    control(7, 1, &mut d);
    string("iso_code", &mut d);
    string("SG", &mut d);
    string("autonomous_system_number", &mut d);
    uint(6, 13335, &mut d);
    d
}

fn bounded<T>(limit: Duration, f: impl FnOnce() -> T) -> T {
    // Unoptimized builds (cargo test) run far slower; a quadratic case
    // still takes far longer than this.
    let limit = if cfg!(debug_assertions) {
        limit * 20
    } else {
        limit
    };
    let started = Instant::now();
    let out = f();
    assert!(started.elapsed() < limit, "took {:?}", started.elapsed());
    out
}

fn ips() -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = (0..64u32)
        .map(|i| Ipv4Addr::from(i.wrapping_mul(0x9e37_79b9)).into())
        .collect();
    out.push("2001:db8::1".parse().unwrap());
    out.push("::ffff:1.2.3.4".parse().unwrap());
    out
}

/// Look up, list networks: whatever the answers, in bounded time.
fn exercise(db: &[u8]) {
    bounded(Duration::from_secs(10), || {
        let Ok(geo) = Geo::from_bytes(Some(db.to_vec()), Some(db.to_vec())) else {
            return;
        };
        for ip in ips() {
            let _ = geo.lookup(ip);
        }
        let _ = geo.networks(&["SG".into()], &[13335]);
    });
}

#[test]
fn a_sound_database_answers() {
    let n = 1;
    let db = database(&[(n + 16, n)], &record(), &[]);
    let geo = Geo::from_bytes(Some(db), None).unwrap();
    let info = geo.lookup(Ipv4Addr::new(1, 2, 3, 4).into());
    assert_eq!(
        (info.country.as_deref(), info.asn),
        (Some("SG"), Some(13335))
    );
    assert!(
        geo.lookup(Ipv4Addr::new(200, 2, 3, 4).into())
            .country
            .is_none()
    );
}

/// Tree records pointing past the data, into the 16-byte separator, at
/// nodes that do not exist; node counts larger than the file.
#[test]
fn bad_tree_records() {
    let data = record();
    let n = 1u32;
    for left in [
        n + 1,
        n + 8,
        n + 15,
        n + 16 + data.len() as u32,
        n + 16 + 100_000,
        0xff_ffff,
        2,
        0,
    ] {
        exercise(&database(&[(left, n)], &data, &[]));
    }
    for count in [2u64, 1 << 20, u64::from(u32::MAX), u64::MAX] {
        let db = database(&[(n + 16, n)], &data, &[("node_count", count)]);
        exercise(&db);
        // A tree larger than the file is refused (2 nodes still fit:
        // the separator's zeros read as a node).
        if count > 2 {
            assert!(
                Geo::from_bytes(Some(db), None).is_err(),
                "node_count {count}"
            );
        }
    }
}

#[test]
fn bad_metadata() {
    let data = record();
    let tree = [(17u32, 1u32)];
    for (field, value) in [
        ("record_size", 25),
        ("record_size", 0),
        ("ip_version", 5),
        ("binary_format_major_version", 3),
    ] {
        let db = database(&tree, &data, &[(field, value)]);
        assert!(
            Geo::from_bytes(Some(db.clone()), None).is_err(),
            "{field} {value}"
        );
        exercise(&db);
    }
    let mut no_marker = database(&tree, &data, &[]);
    let at = no_marker
        .windows(3)
        .rposition(|w| w == b"\xAB\xCD\xEF")
        .unwrap();
    no_marker[at] = 0;
    assert!(Geo::from_bytes(Some(no_marker), None).is_err());
}

/// Values cut short, pointers to pointers and past the data, nesting
/// past 32, and every truncation of a sound database.
#[test]
fn bad_data() {
    let tree = [(17u32, 1u32)];
    // A string longer than the data.
    let mut long = Vec::new();
    control(7, 1, &mut long);
    string("country", &mut long);
    long.push((2 << 5) | 28);
    exercise(&database(&tree, &long, &[]));
    // A pointer to a pointer, and one past the data.
    for pointer in [
        &[0x20u8, 0x02, 0x20, 0x00][..],
        &[0x38, 0xff, 0xff, 0xff, 0xff],
    ] {
        exercise(&database(&tree, pointer, &[]));
    }
    // Maps nested 40 deep, each `{"country": ...}`.
    let mut deep = Vec::new();
    for _ in 0..40 {
        control(7, 1, &mut deep);
        string("country", &mut deep);
    }
    string("SG", &mut deep);
    exercise(&database(&tree, &deep, &[]));
    // A map claiming 2^24 entries.
    let mut huge = vec![(7 << 5) | 31, 0xff, 0xff, 0xff];
    string("country", &mut huge);
    exercise(&database(&tree, &huge, &[]));
    // Every truncation, and every single byte changed, of a built one.
    let db = testdb::build(&[("1.2.3.0/24", "SG", 13335), ("10.0.0.0/8", "US", 64500)]);
    for len in 0..db.len() {
        exercise(&db[..len]);
    }
    for at in 0..db.len() {
        for b in [0x00, 0xff, db[at] ^ 0x80] {
            let mut d = db.clone();
            d[at] = b;
            exercise(&d);
        }
    }
}

/// A tree of 32 nodes, each with both records pointing at the next, the
/// last at the data: every IPv4 address has a record, through 2^32 paths.
/// Lookups take 32 steps; listing the networks must not walk the paths
/// one by one (2^32 of them), nor run away in memory.
#[test]
fn shared_subtrees_do_not_run_away() {
    let n = 32u32;
    let nodes: Vec<(u32, u32)> = (0..n)
        .map(|i| {
            if i + 1 < n {
                (i + 1, i + 1)
            } else {
                (n + 16, n + 16)
            }
        })
        .collect();
    let db = database(&nodes, &record(), &[]);
    let geo = Geo::from_bytes(Some(db), None).unwrap();
    assert_eq!(
        geo.lookup(Ipv4Addr::new(8, 8, 8, 8).into()).asn,
        Some(13335)
    );
    let listed = bounded(Duration::from_secs(10), || {
        geo.networks(&["SG".into()], &[])
    });
    // Either refused or the whole space, aggregated.
    if let Ok(networks) = listed {
        assert_eq!(networks, ["0.0.0.0/0".parse::<ipnet::IpNet>().unwrap()]);
    }
}
