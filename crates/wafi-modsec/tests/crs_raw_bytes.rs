//! Query strings with bytes that are not UTF-8, through the rules a WaFi
//! reverse-proxy site runs (the gateway's engine settings, CRS at paranoia
//! level 1): libinjection must read the request's bytes as they came, as
//! the C library does, not the stand-ins the engine carries them as
//! (`src/bytes.rs`). 0xA0 (a non-breaking space in Latin-1) separates SQL
//! words for MySQL; read as its stand-in (three bytes), `1 OR 1=1` with
//! it between the words was no injection to @detectSQLi.

use std::path::PathBuf;
use std::sync::OnceLock;

use wafi_modsec::ModSecurity;

/// What the gateway generates for a proxy site (as crs_request_bodies.rs).
const TUNING: &str = r#"SecAction "id:9000100,phase:1,pass,nolog,t:none,setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS|',setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json|'""#;

fn engine() -> &'static ModSecurity {
    static ENGINE: OnceLock<ModSecurity> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let repo = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .canonicalize()
            .expect("the repository");
        let r = repo.display();
        ModSecurity::from_string(&format!(
            "Include \"{r}/deploy/gateway/waf/wafi-engine.conf\"\n\
             Include \"{r}/third_party/coreruleset/crs-setup.conf.example\"\n\
             Include \"{r}/deploy/gateway/waf/wafi-before-crs.conf\"\n\
             {TUNING}\n\
             Include \"{r}/third_party/coreruleset/rules/*.conf\"\n"
        ))
        .expect("the gateway's rules load")
    })
}

/// The status the rules answer a GET with, if they block it, and the
/// detection rules that matched.
fn get(path: &str) -> (Option<u16>, Vec<String>) {
    let mut tx = engine().new_transaction();
    tx.process_uri(path, "GET", "HTTP/1.1").unwrap();
    for (name, value) in [
        ("Host", "app.test"),
        (
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
        ),
        ("Accept", "*/*"),
    ] {
        tx.add_request_header(name, value).unwrap();
    }
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    let rules = tx
        .matched_rules()
        .iter()
        .map(ToString::to_string)
        .filter(|id| {
            id.parse::<u32>()
                .is_ok_and(|n| n % 1000 >= 100 && !(949_000..950_000).contains(&n))
        })
        .collect();
    (tx.intervention().map(|i| i.status), rules)
}

#[test]
fn sql_injection_with_latin1_separators_is_blocked() {
    for path in ["/?q=1%a0OR%a01%3d1", "/?q=x%27%a0or%a0%271%27%3d%271"] {
        let (status, rules) = get(path);
        assert_eq!(status, Some(403), "{path}: {rules:?}");
        assert!(rules.iter().any(|r| r == "942100"), "{path}: {rules:?}");
    }
}

#[test]
fn text_with_latin1_bytes_passes() {
    for path in [
        "/?q=caf%e9%a0au%a0lait",
        "/?name=J%fcrgen%a0M%fcller&page=2",
    ] {
        let (status, rules) = get(path);
        assert_eq!(status, None, "{path}: {rules:?}");
    }
}
