//! `@rbl` with the resolver the host gives the engine, and `@geoLookup` with
//! `SecGeoLookupDb` filling GEO (ModSecurity v3's operators).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

use wafi_modsec::engine::dns::DnsResolver;
use wafi_modsec::ModSecurity;

/// A resolver that knows a few names and records what it was asked.
#[derive(Default)]
struct Fake {
    names: HashMap<String, Ipv4Addr>,
    asked: Mutex<Vec<String>>,
}

impl DnsResolver for Fake {
    fn resolve_ipv4(&self, name: &str) -> Option<Ipv4Addr> {
        self.asked.lock().unwrap().push(name.to_owned());
        self.names.get(name).copied()
    }
}

/// The rules that matched a request from `ip`, and TX:0.
fn run(waf: &ModSecurity, ip: &str) -> (Vec<String>, Option<String>) {
    let mut tx = waf.new_transaction();
    tx.set_client_addr(ip, 40000);
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    let zero = tx
        .tx()
        .iter()
        .find(|(k, _)| *k == "0")
        .map(|(_, v)| v.to_string());
    (tx.matched_rules().to_vec(), zero)
}

#[test]
fn rbl_asks_the_reversed_address_under_the_zone() {
    let fake = Arc::new(Fake {
        names: HashMap::from([(
            "2.0.0.127.zen.spamhaus.org".into(),
            Ipv4Addr::new(127, 0, 0, 4),
        )]),
        ..Fake::default()
    });
    let rules = r#"SecRuleEngine On
SecRule REMOTE_ADDR "@rbl zen.spamhaus.org" "id:1,phase:1,pass,capture""#;
    let waf = ModSecurity::from_string(rules)
        .unwrap()
        .with_dns_resolver(fake.clone());
    assert_eq!(
        run(&waf, "127.0.0.2"),
        (vec!["1".into()], Some("127.0.0.2".into()))
    );
    assert_eq!(run(&waf, "10.1.2.3").0, Vec::<String>::new());
    assert_eq!(
        fake.asked.lock().unwrap().as_slice(),
        ["2.0.0.127.zen.spamhaus.org", "3.2.1.10.zen.spamhaus.org"]
    );
    // Without a resolver nothing is listed.
    let alone = ModSecurity::from_string(rules).unwrap();
    assert!(run(&alone, "127.0.0.2").0.is_empty());
}

#[test]
fn httpbl_needs_its_key() {
    let fake = Arc::new(Fake::default());
    let rules = |key: &str| {
        format!(
            "SecRuleEngine On\n{key}SecRule REMOTE_ADDR \"@rbl dnsbl.httpbl.org\" \"id:1,phase:1,pass\""
        )
    };
    let without = ModSecurity::from_string(&rules(""))
        .unwrap()
        .with_dns_resolver(fake.clone());
    run(&without, "1.2.3.4");
    assert!(fake.asked.lock().unwrap().is_empty());
    let with = ModSecurity::from_string(&rules("SecHttpBlKey abcdefghijkl\n"))
        .unwrap()
        .with_dns_resolver(fake.clone());
    run(&with, "1.2.3.4");
    assert_eq!(
        fake.asked.lock().unwrap().as_slice(),
        ["abcdefghijkl.4.3.2.1.dnsbl.httpbl.org"]
    );
}

#[test]
fn geo_lookup_fills_geo() {
    // MaxMind's test database, as v3's suite uses it (WAFI_TEST_DATA).
    let Some(data) = std::env::var_os("WAFI_TEST_DATA") else {
        eprintln!("WAFI_TEST_DATA unset: skipping");
        return;
    };
    let db =
        std::path::Path::new(&data).join("modsecurity/test/test-cases/data/GeoIP2-City-Test.mmdb");
    let rules = format!(
        r#"SecRuleEngine On
SecGeoLookupDb {}
SecRule REMOTE_ADDR "@geoLookup" "id:1,phase:1,pass"
SecRule GEO:COUNTRY_CODE "@streq BR" "id:2,phase:1,pass"
SecRule GEO:LATITUDE "@beginsWith -8.05" "id:3,phase:1,pass""#,
        db.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();
    assert_eq!(run(&waf, "200.249.12.31").0, ["1", "2", "3"]);
    // An address the database does not hold, and one that is no address.
    assert!(run(&waf, "10.0.0.1").0.is_empty());
    // No database, no match (as v3).
    let none = ModSecurity::from_string("SecRule REMOTE_ADDR \"@geoLookup\" \"id:1,phase:1,pass\"")
        .unwrap();
    assert!(run(&none, "200.249.12.31").0.is_empty());
    // A database that does not open fails the load.
    assert!(ModSecurity::from_string("SecGeoLookupDb /nonexistent.mmdb").is_err());
}
