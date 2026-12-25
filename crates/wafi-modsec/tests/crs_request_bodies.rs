//! Request bodies through the rules a WaFi reverse-proxy site runs: the
//! gateway's engine settings (deploy/gateway/waf), the vendored OWASP CRS at
//! paranoia level 1, and the content-type tuning the gateway generates for a
//! site (wafi-core's security/waf_tuning.rs), which admits multipart and
//! XML bodies.
//!
//! What a body processor extracts decides what the CRS rules see, so these
//! check decisions, not variables: an upload a backend stores as `.php` is
//! blocked however its file name is written.

use std::path::PathBuf;
use std::sync::OnceLock;

use wafi_modsec::ModSecurity;

/// What the gateway generates for a proxy site: the CRS defaults for
/// methods and content types (as benches/crs_transaction/workload.rs).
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

/// The status the rules answer a POST with, if they block it, and the
/// detection rules that matched.
fn post(content_type: &str, body: &[u8]) -> (Option<u16>, Vec<String>) {
    let mut tx = engine().new_transaction();
    tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
    for (name, value) in [
        ("Host", "app.test"),
        (
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
        ),
        ("Accept", "*/*"),
        ("Content-Type", content_type),
        ("Content-Length", &body.len().to_string()),
    ] {
        tx.add_request_header(name, value).unwrap();
    }
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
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

/// A one-part upload with this Content-Disposition.
fn upload(disposition: &str) -> (Option<u16>, Vec<String>) {
    post(
        "multipart/form-data; boundary=b",
        format!(
            "--b\r\nContent-Disposition: {disposition}\r\n\
             Content-Type: application/octet-stream\r\n\r\n\
             GIF89a\r\n--b--\r\n"
        )
        .as_bytes(),
    )
}

fn assert_blocked_by(outcome: (Option<u16>, Vec<String>), rule: &str, what: &str) {
    let (status, rules) = outcome;
    assert!(status.is_some(), "{what}: not blocked");
    assert!(
        rules.iter().any(|r| r == rule),
        "{what}: {rule} did not match ({rules:?})"
    );
}

#[test]
fn an_ordinary_upload_is_allowed() {
    let (status, rules) = upload(r#"form-data; name="upload"; filename="cat.gif""#);
    assert_eq!(status, None, "{rules:?}");
}

#[test]
fn a_php_upload_is_blocked() {
    assert_blocked_by(
        upload(r#"form-data; name="upload"; filename="shell.php""#),
        "933110",
        "filename",
    );
}

/// PHP and RFC 7578 backends use `filename`; RFC 2231 decoders use
/// `filename*`. The rules see both, so neither can hide the other.
#[test]
fn filename_star_does_not_hide_filename() {
    for disposition in [
        r#"form-data; name="upload"; filename="shell.php"; filename*=utf-8''safe.jpg"#,
        r#"form-data; name="upload"; filename*=utf-8''safe.jpg; filename="shell.php""#,
        r#"form-data; name="upload"; filename="shell.php"; filename*=utf-8''%00"#,
        r#"form-data; name="upload"; filename="safe.jpg"; filename*=utf-8''shell.php"#,
        r#"form-data; name="upload"; filename="safe.jpg"; filename*=utf-8''shell.%70hp"#,
    ] {
        assert_blocked_by(upload(disposition), "933110", disposition);
    }
}

/// The two names agreeing is the ordinary case (.NET sends both for ASCII
/// names) and is not an error.
#[test]
fn equal_filename_and_filename_star_are_allowed() {
    let (status, rules) =
        upload(r#"form-data; name="upload"; filename="cat.gif"; filename*=utf-8''cat.gif"#);
    assert_eq!(status, None, "{rules:?}");
}
