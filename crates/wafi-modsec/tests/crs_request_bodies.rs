//! Request bodies through the rules a WaFi reverse-proxy site runs: the
//! gateway's engine settings (deploy/gateway/waf), the vendored OWASP CRS at
//! paranoia level 1, and the content-type tuning the gateway generates for a
//! site (wafi-core's security/waf_tuning.rs), which admits multipart and
//! XML bodies.
//!
//! What a body processor extracts decides what the CRS rules see, so these
//! check decisions, not variables: an upload a backend stores as `.php` is
//! blocked however its file name is written, a body the processors cannot
//! read in full is refused (wafi-engine.conf's 200002–200016), and what
//! browsers, curl, HTTP libraries and LLM clients send passes.

use std::path::PathBuf;
use std::sync::OnceLock;

use wafi_modsec::ModSecurity;

/// What the gateway generates for a proxy site: the CRS defaults for
/// methods and content types (as benches/crs_transaction/workload.rs).
const TUNING: &str = r#"SecAction "id:9000100,phase:1,pass,nolog,t:none,setvar:'tx.allowed_methods=|GET| |HEAD| |POST| |OPTIONS|',setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |text/xml| |application/xml| |application/soap+xml| |application/json|'""#;

/// The rules as the gateway loads them, with the request-body checks of
/// wafi-engine.conf (`strict`) or without them, to see what CRS alone does.
fn engine(strict: bool) -> &'static ModSecurity {
    static ENGINES: [OnceLock<ModSecurity>; 2] = [OnceLock::new(), OnceLock::new()];
    ENGINES[usize::from(strict)].get_or_init(|| {
        let repo = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .canonicalize()
            .expect("the repository");
        let r = repo.display();
        let without = if strict {
            ""
        } else {
            "SecRuleRemoveById 200002-200016"
        };
        ModSecurity::from_string(&format!(
            "Include \"{r}/deploy/gateway/waf/wafi-engine.conf\"\n\
             Include \"{r}/third_party/coreruleset/crs-setup.conf.example\"\n\
             Include \"{r}/deploy/gateway/waf/wafi-before-crs.conf\"\n\
             {TUNING}\n\
             Include \"{r}/third_party/coreruleset/rules/*.conf\"\n\
             {without}\n"
        ))
        .expect("the gateway's rules load")
    })
}

/// The status the rules answer a POST with, if they block it, and the
/// detection rules that matched.
fn send(strict: bool, path: &str, content_type: &str, body: &[u8]) -> (Option<u16>, Vec<String>) {
    let mut tx = engine(strict).new_transaction();
    tx.process_uri(path, "POST", "HTTP/1.1").unwrap();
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
    let intervention = tx.intervention();
    let rules = tx
        .matched_rules()
        .iter()
        .chain(intervention.iter().flat_map(|i| &i.rule_ids))
        .map(ToString::to_string)
        .filter(|id| {
            // Detections, as wafi-core's waf.rs counts them
            id.parse::<u32>().is_ok_and(|n| {
                (n % 1000 >= 100 && !(949_000..950_000).contains(&n))
                    || (200_002..=200_016).contains(&n)
            })
        })
        .collect();
    (intervention.map(|i| i.status), rules)
}

/// Through the gateway's rules.
fn post(content_type: &str, body: &[u8]) -> (Option<u16>, Vec<String>) {
    send(true, "/upload", content_type, body)
}

/// A one-part upload with this Content-Disposition, through CRS alone or
/// the gateway's rules.
fn upload_to(strict: bool, disposition: &str) -> (Option<u16>, Vec<String>) {
    send(
        strict,
        "/upload",
        "multipart/form-data; boundary=b",
        format!(
            "--b\r\nContent-Disposition: {disposition}\r\n\
             Content-Type: application/octet-stream\r\n\r\n\
             GIF89a\r\n--b--\r\n"
        )
        .as_bytes(),
    )
}

fn upload(disposition: &str) -> (Option<u16>, Vec<String>) {
    upload_to(true, disposition)
}

fn assert_blocked_by(outcome: (Option<u16>, Vec<String>), rule: &str, what: &str) {
    let (status, rules) = outcome;
    assert!(status.is_some(), "{what}: not blocked");
    assert!(
        rules.iter().any(|r| r == rule),
        "{what}: {rule} did not match ({rules:?})"
    );
}

fn assert_allowed(outcome: (Option<u16>, Vec<String>), what: &str) {
    let (status, rules) = outcome;
    assert_eq!(status, None, "{what}: blocked by {rules:?}");
}

#[test]
fn an_ordinary_upload_is_allowed() {
    assert_allowed(
        upload(r#"form-data; name="upload"; filename="cat.gif""#),
        "cat.gif",
    );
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
/// `filename*`. The rules see both, so neither can hide the other: CRS
/// alone blocks each of these.
#[test]
fn filename_star_does_not_hide_filename() {
    for disposition in [
        r#"form-data; name="upload"; filename="shell.php"; filename*=utf-8''safe.jpg"#,
        r#"form-data; name="upload"; filename*=utf-8''safe.jpg; filename="shell.php""#,
        r#"form-data; name="upload"; filename="shell.php"; filename*=utf-8''%00"#,
        r#"form-data; name="upload"; filename="safe.jpg"; filename*=utf-8''shell.php"#,
        r#"form-data; name="upload"; filename="safe.jpg"; filename*=utf-8''shell.%70hp"#,
    ] {
        assert_blocked_by(upload_to(false, disposition), "933110", disposition);
        assert!(upload(disposition).0.is_some(), "{disposition}");
    }
}

/// The two names agreeing is the ordinary case (.NET sends both for ASCII
/// names) and is not an error.
#[test]
fn equal_filename_and_filename_star_are_allowed() {
    assert_allowed(
        upload(r#"form-data; name="upload"; filename="cat.gif"; filename*=utf-8''cat.gif"#),
        "filename and filename*",
    );
}

/// A file name given twice: backends that keep the last one store a `.php`
/// file. The body is refused, and even without the request-body checks the
/// rules see every file name given.
#[test]
fn a_repeated_file_name_is_refused_and_every_one_inspected() {
    let twice = "--b\r\n\
        Content-Disposition: form-data; name=\"upload\"; filename=\"a.jpg\"\r\n\
        Content-Disposition: form-data; name=\"upload\"; filename=\"shell.php\"\r\n\
        \r\nx\r\n--b--\r\n";
    let ct = "multipart/form-data; boundary=b";
    assert_blocked_by(
        post(ct, twice.as_bytes()),
        "200002",
        "two Content-Dispositions",
    );
    assert_blocked_by(
        send(false, "/upload", ct, twice.as_bytes()),
        "933110",
        "two Content-Dispositions, CRS alone",
    );
    let disposition = r#"form-data; name="upload"; filename="a.jpg"; filename="shell.php""#;
    assert_blocked_by(upload(disposition), "200002", "two filename parameters");
    assert_blocked_by(
        upload_to(false, disposition),
        "933110",
        "two filename parameters, CRS alone",
    );
}

/// A part holding a multipart body of its own (GHSA-f2wv-xwh6-49f2): the
/// files in it are not parsed, so the part is refused.
#[test]
fn a_nested_multipart_part_is_refused() {
    let body = "--b\r\n\
        Content-Disposition: form-data; name=\"files\"\r\n\
        Content-Type: multipart/mixed; boundary=inner\r\n\r\n\
        --inner\r\n\
        Content-Disposition: file; filename=\"shell.php\"\r\n\
        Content-Type: application/x-php\r\n\r\n\
        <?php system($_GET['c']); ?>\r\n\
        --inner--\r\n\
        --b--\r\n";
    assert_blocked_by(
        post("multipart/form-data; boundary=b", body.as_bytes()),
        "200003",
        "nested multipart",
    );
}

/// `filename=` inside a quoted part name: a file to backends that search
/// the header for it.
#[test]
fn a_file_name_inside_the_part_name_is_refused() {
    assert_blocked_by(
        upload(r#"form-data; name="a; filename=shell.php; ""#),
        "200016",
        "filename in name",
    );
}

/// An XML document whose DTD declares entities or attribute defaults: a
/// backend's parser applies them, this one does not, so it is refused.
#[test]
fn an_xml_internal_subset_is_refused() {
    for body in [
        r#"<!DOCTYPE r [<!ATTLIST user name CDATA "' OR 'a' LIKE '%">]><r><user/></r>"#,
        r#"<!DOCTYPE r [<!ENTITY e "1 union select password from users">]><r>&e;</r>"#,
        r#"<?xml version="1.1"?><job><id>'&#x85;UNION&#x85;SELECT</id></job>"#,
        r#"<?xml version="1.0" encoding="KOI-7"?><order><note>1 union select</note></order>"#,
    ] {
        assert_blocked_by(post("text/xml", body.as_bytes()), "200002", body);
    }
    // A DOCTYPE with an external identifier only is ordinary (and not loaded)
    assert_allowed(
        post(
            "application/xml",
            br#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE note SYSTEM "note.dtd"><note><to>Tove</to></note>"#,
        ),
        "external DTD",
    );
}

/// Multipart bodies as clients send them: a text field, a file with binary
/// content, a field ending in a signature line (`-- `), each client's
/// boundary and header style.
#[test]
fn what_browsers_and_libraries_send_is_allowed() {
    let binary: Vec<u8> = (0u32..4096)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let body = |boundary: &str, field: &str, file: &str| {
        let mut b = format!(
            "--{boundary}\r\n{field}\r\n\r\nSee you soon,\r\n-- \r\nAlice\r\n--{boundary}\r\n{file}\r\n\r\n"
        )
        .into_bytes();
        b.extend_from_slice(&binary);
        b.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        b
    };
    for (client, content_type, field, file) in [
        (
            "Chrome",
            "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW",
            "Content-Disposition: form-data; name=\"message\"",
            "Content-Disposition: form-data; name=\"photo\"; filename=\"IMG 0001.jpg\"\r\nContent-Type: image/jpeg",
        ),
        (
            "Firefox",
            "multipart/form-data; boundary=---------------------------735323031399963166993862150",
            "Content-Disposition: form-data; name=\"message\"",
            "Content-Disposition: form-data; name=\"photo\"; filename=\"holiday.png\"\r\nContent-Type: image/png",
        ),
        (
            "Safari",
            "multipart/form-data; boundary=----WebKitFormBoundaryuL67FWkv1CA",
            "Content-Disposition: form-data; name=\"message\"",
            "Content-Disposition: form-data; name=\"photo\"; filename=\"IMG_0042.HEIC\"\r\nContent-Type: image/heic",
        ),
        (
            "curl",
            "multipart/form-data; boundary=------------------------d74496d66958873e",
            "Content-Disposition: form-data; name=\"message\"",
            "Content-Disposition: form-data; name=\"file\"; filename=\"report.pdf\"\r\nContent-Type: application/pdf",
        ),
        (
            ".NET HttpClient",
            "multipart/form-data; boundary=\"3f1b2c4d-5e6f-4a1b-9c8d-7e6f5a4b3c2d\"",
            "Content-Type: text/plain; charset=utf-8\r\nContent-Disposition: form-data; name=message",
            "Content-Type: application/octet-stream\r\nContent-Disposition: form-data; name=file; filename=report.pdf; filename*=utf-8''report.pdf",
        ),
        (
            "Python requests",
            "multipart/form-data; boundary=8b1f7c0e3d2a4b5c9e6f1a2b3c4d5e6f",
            "Content-Disposition: form-data; name=\"message\"",
            "Content-Disposition: form-data; name=\"file\"; filename=\"data.bin\"",
        ),
        (
            "Go",
            "multipart/form-data; boundary=3c5f2a9d4e8b1c7f6a0d2e9b8c4f1a3d5e7b9c0a2d4f6e8a1c3b5d7f9e0a",
            "Content-Disposition: form-data; name=\"message\"",
            "Content-Disposition: form-data; name=\"file\"; filename=\"data.bin\"\r\nContent-Type: application/octet-stream",
        ),
    ] {
        let boundary = content_type
            .split("boundary=")
            .nth(1)
            .unwrap()
            .trim_matches('"');
        assert_allowed(post(content_type, &body(boundary, field, file)), client);
    }
    // A form with an empty file input
    assert_allowed(
        upload(r#"form-data; name="attachment"; filename="""#),
        "empty file input",
    );
}

/// What LLM API clients send: JSON the gateway's WAF parses into ARGS.
#[test]
fn llm_api_requests_are_allowed() {
    let chat = r#"{"model":"gpt-4o","messages":[{"role":"system","content":"You are a helpful assistant."},{"role":"user","content":"Summarise this: the quarterly numbers are up 4% and costs are down."}],"temperature":0.2,"max_tokens":512,"stream":true,"tools":[{"type":"function","function":{"name":"get_weather","description":"Weather for a city","parameters":{"type":"object","properties":{"city":{"type":"string"},"unit":{"type":"string","enum":["c","f"]}},"required":["city"]}}}]}"#;
    let embeddings = r#"{"model":"text-embedding-3-small","input":["first passage","second passage"],"encoding_format":"float"}"#;
    // Inputs as token ids, as LangChain sends them: thousands of values
    let ids: Vec<String> = (0..8191)
        .map(|i| (i * 7919 % 100_000).to_string())
        .collect();
    let tokens = format!(
        r#"{{"model":"text-embedding-3-small","input":[[{}],[{}]]}}"#,
        ids.join(","),
        ids[..300].join(",")
    );
    for (path, body) in [
        ("/v1/chat/completions", chat),
        ("/v1/embeddings", embeddings),
        ("/v1/embeddings", &tokens),
        ("/v1/chat/completions", ""),
    ] {
        assert_allowed(send(true, path, "application/json", body.as_bytes()), path);
    }
}

/// A body the JSON processor cannot parse is refused (200002) rather than
/// passed uninspected.
#[test]
fn malformed_json_is_refused() {
    assert_blocked_by(
        send(
            true,
            "/api/orders",
            "application/json",
            br#"{"item": "book", "note": "1' or '1'='1"#,
        ),
        "200002",
        "truncated JSON",
    );
}

/// Argument names repeat the keys (or element names) of their ancestors, so
/// a short body with a long key over many leaves would build names many
/// times its size, and every ARGS rule would read them all: 54 KB of JSON
/// took 9 s of CPU. The names and values a body may build are bounded (8
/// times its size, at least 64 KiB); a body over that is refused, early.
#[test]
fn argument_names_repeating_a_long_key_are_refused_in_bounded_time() {
    let leaves = |n: usize, leaf: &str| vec![leaf; n].concat();
    let key = "k".repeat(30_000);
    let json = format!("{{\"{key}\":{{{}\"a\":1}}}}", leaves(4095, "\"a\":1,"));
    let xml = format!("<{key}>{}</{key}>", leaves(4096, "<a>1</a>"));
    for (content_type, body) in [("application/json", json), ("text/xml", xml)] {
        // Only the request is timed: the rules are loaded, and the patterns
        // compiled on first use, by an ordinary request first
        let ordinary: &[u8] = match content_type {
            "text/xml" => b"<order><item>book</item></order>",
            _ => br#"{"order":{"item":"book"}}"#,
        };
        assert_eq!(post(content_type, ordinary).0, None, "{content_type}");
        let started = std::time::Instant::now();
        let outcome = post(content_type, body.as_bytes());
        let elapsed = started.elapsed();
        assert_blocked_by(outcome, "200002", content_type);
        // A release build takes milliseconds; the bound is for debug builds
        // on a busy machine
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "{content_type}: {elapsed:?}"
        );
    }
}
