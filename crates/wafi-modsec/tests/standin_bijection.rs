//! Request bytes that are themselves the UTF-8 of a stand-in (U+F780 to
//! U+F7FF, `src/bytes.rs`): the engine holds each of their three bytes as
//! a stand-in, so what it reads back is the request's bytes, as ModSecurity
//! reads them, not one byte for the character. Before, a value holding the
//! UTF-8 of U+F7A0 read as the byte 0xA0 (a SQL separator), counted one
//! byte where it sent three, and a digest holding `EF 9F xx` hex-encoded
//! short.

use wafi_modsec::ModSecurity;
use wafi_modsec::transformations::{HexEncode, Md5, Sha1, Transformation};

const RULES: &str = r#"
SecRuleEngine On
SecRule ARGS:q "@detectSQLi" "id:1,phase:1,deny,status:403,t:none"
SecRule ARGS:n "@gt 5" "id:2,phase:1,deny,status:413,t:none,t:length"
SecRule ARGS:x "@rx ^\xef\x9e\xa0$" "id:3,phase:1,deny,status:418,t:none"
"#;

/// The status the rules answer a GET of `path` with, if they block it.
fn get(path: &str) -> Option<u16> {
    let engine = ModSecurity::from_string(RULES).expect("the rules load");
    let mut tx = engine.new_transaction();
    tx.process_uri(path, "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "app.test").unwrap();
    tx.process_request_headers().unwrap();
    tx.intervention().map(|i| i.status)
}

#[test]
fn the_utf8_of_a_stand_in_is_not_a_sql_separator() {
    // U+F7A0 between the words; libinjection (C, 4.0.3) on these bytes
    // finds no injection
    assert_eq!(get("/?q=1%ef%9e%a0OR%ef%9e%a01%3d1"), None);
    // The byte 0xA0 itself still separates them
    assert_eq!(get("/?q=1%a0OR%a01%3d1"), Some(403));
}

#[test]
fn the_utf8_of_a_stand_in_is_three_bytes_long() {
    // Two characters, six bytes: over the limit of five
    assert_eq!(get("/?n=%ef%9e%a0%ef%9f%bf"), Some(413));
    // Five bytes that are not UTF-8: five stand-ins, at the limit
    assert_eq!(get("/?n=%a0%a0%a0%a0%a0"), None);
    // An operator reading bytes sees the request's three
    assert_eq!(get("/?x=%ef%9e%a0"), Some(418));
    assert_eq!(get("/?x=%a0"), None);
}

#[test]
fn digests_hex_encode_in_full() {
    // md5("v29880") holds EF 9F 8A, the UTF-8 of U+F7CA
    let md5 = Md5.transform("v29880");
    assert_eq!(
        HexEncode.transform(&md5),
        "fbf2eff8e282ca903968fcaeef9f8ace"
    );
    // Every digest of a run of inputs is 16 (20) bytes once hex-encoded
    for i in 0..20_000 {
        let input = format!("v{i}");
        assert_eq!(
            HexEncode.transform(&Md5.transform(&input)).len(),
            32,
            "{input}"
        );
        assert_eq!(
            HexEncode.transform(&Sha1.transform(&input)).len(),
            40,
            "{input}"
        );
    }
}
