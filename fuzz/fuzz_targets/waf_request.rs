//! Whole requests through the WAF as the gateway loads it (its engine
//! settings, the OWASP CRS in third_party/coreruleset with the gateway's
//! tuning): the input read as an HTTP/1.1 request (request line, headers
//! to an empty line, then the body). No panic; a request either passes
//! or is stopped with a status.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use wafi_modsec::ModSecurity;

fn engine() -> &'static ModSecurity {
    static ENGINE: OnceLock<ModSecurity> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let r = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
        let directives = format!(
            "Include \"{r}/deploy/gateway/waf/wafi-engine.conf\"\n\
             Include \"{r}/third_party/coreruleset/crs-setup.conf.example\"\n\
             Include \"{r}/deploy/gateway/waf/wafi-before-crs.conf\"\n\
             SecRule REQUEST_HEADERS:Host \"@rx ^(?:app\\.test|localhost)(?::[0-9]+)?$\" \"id:9000100,phase:1,pass,nolog,t:none,t:lowercase,setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS|',setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json|'\"\n\
             Include \"{r}/third_party/coreruleset/rules/*.conf\"\n"
        );
        ModSecurity::from_string(&directives).expect("the gateway's rules load")
    })
}

fuzz_target!(
    // Loaded before the first input (and its timeout).
    init: {
        engine();
    },
    |data: &[u8]| {
    let (line, rest) = wafi_fuzz::split(data, b'\n');
    let mut parts = line.splitn(3, |&b| b == b' ');
    let (method, uri) = (parts.next().unwrap_or(b"GET"), parts.next().unwrap_or(b"/"));
    let mut tx = engine().new_transaction();
    tx.set_client_addr("192.0.2.1", 40000);
    if tx.process_uri_bytes(uri, method, b"HTTP/1.1").is_err() {
        return;
    }
    let mut rest = rest;
    loop {
        let (header, after) = wafi_fuzz::split(rest, b'\n');
        rest = after;
        let header = header.strip_suffix(b"\r").unwrap_or(header);
        if header.is_empty() {
            break;
        }
        let (name, value) = wafi_fuzz::split(header, b':');
        let value = value.strip_prefix(b" ").unwrap_or(value);
        if tx.add_request_header_bytes(name, value).is_err() {
            return;
        }
    }
    if tx.process_request_headers().is_err() || tx.has_intervention() {
        return;
    }
    let _ = tx.append_request_body(rest);
    let _ = tx.process_request_body();
    if let Some(i) = tx.intervention() {
        assert!((100..600).contains(&i.status) || i.status == 0, "status {}", i.status);
    }
});
