//! MaxMind DB files (wafi-core's `security::Geo`, on `mmdb.rs`): opened,
//! looked up at addresses from the input and fixed ones, and their
//! networks listed for some countries and ASNs. No panic, no hang (a
//! hostile tree must not make the listing run away), country codes in
//! upper case.
#![no_main]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use libfuzzer_sys::fuzz_target;
use wafi_core::security::geo::Geo;

fuzz_target!(|data: &[u8]| {
    let Ok(geo) = Geo::from_bytes(Some(data.to_vec()), Some(data.to_vec())) else {
        return;
    };
    let mut ips: Vec<IpAddr> = vec![
        Ipv4Addr::new(1, 2, 3, 4).into(),
        Ipv4Addr::UNSPECIFIED.into(),
        Ipv4Addr::BROADCAST.into(),
        Ipv6Addr::LOCALHOST.into(),
        "2001:db8::1".parse().unwrap(),
        "::ffff:10.0.0.1".parse().unwrap(),
    ];
    for c in data.as_chunks::<4>().0.iter().take(8) {
        ips.push(Ipv4Addr::from(u32::from_be_bytes(*c)).into());
    }
    for ip in ips {
        let info = geo.lookup(ip);
        if let Some(c) = info.country {
            assert_eq!(c, c.to_ascii_uppercase());
        }
    }
    let _ = geo.networks(&["US".to_string(), "sg".to_string()], &[13335, 0]);
});
