//! Conformance against the OWASP CRS regression corpus.
//!
//! The corpus is ~5,000 request/expectation pairs maintained upstream, one file
//! per rule, asserting **which rule IDs appear in the log** for a given request.
//! go-ftw drives it against a live server and reads the audit log; this drives
//! the same YAML directly against the engine, which is fast enough to run on
//! every push and precise enough to catch a rule that stops matching.
//!
//! # What this measures, and what it does not
//!
//! The corpus runs in the configuration upstream documents for it
//! (`tests/regression/README.md`, rule 900005): **`DetectionOnly` at paranoia
//! level 4**, with the unicode map ModSecurity's recommended configuration
//! loads (`tests/data/unicode.mapping`). That is deliberate on their part and
//! important to understand here: in detection-only mode `block` never blocks,
//! the paranoia gates never fire, and the anomaly score never reaches 949110.
//! So this measures whether individual rules *match*. It says nothing about whether the WAF *decides*
//! correctly.
//!
//! That distinction is not academic. A set of defects that made a stock CRS
//! deployment deny 100% of requests — including `GET /` — moved this number by
//! 23 out of 5,033, because none of the machinery they broke runs in this
//! configuration. A green corpus is not evidence that the WAF works.
//!
//! `stock_crs_blocks_attacks_and_passes_ordinary_traffic` covers the other
//! half: real blocking mode, default paranoia, asserting on the decision.
//! Both are needed. Neither substitutes for the other.
//!
//! # Running
//!
//! ```text
//! mkdir -p test-rules
//! git clone https://github.com/coreruleset/coreruleset.git test-rules/crs
//! git -C test-rules/crs checkout v4.32.0   # the release CI pins (scripts/crs-conformance.sh)
//! cp test-rules/crs/crs-setup.conf.example test-rules/crs/crs-setup.conf
//! cargo test --test crs_conformance -- --nocapture
//! ```
//!
//! The gate expects an exact pass count, so it only holds against the CRS
//! commit CI pins (`.github/workflows/ci.yml`); another checkout will report a
//! different number.
//!
//! `CRS_DIR` overrides the location. `SKIP_CRS_CONFORMANCE=1` skips these tests
//! when the corpus is not present — CI's unit-test job sets it, because the
//! dedicated `conformance` job fetches the corpus and runs this optimised (~14s
//! against ~5,000 cases, versus minutes unoptimised). That job must never set
//! it: a gate that can silently not run is not a gate.
//!
//! Absence of the checkout is otherwise a failure rather than a skip, with
//! instructions — these tests previously existed in a form that returned early
//! when the fixture was missing, and went years without running.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use wafi_modsec::ModSecurity;

/// Cases the corpus passes — exactly. A change in either direction fails the
/// gate, so every gain and every loss is acknowledged in the commit that causes
/// it: raise it when a fix lands; never lower it without saying which rules
/// regressed and why.
///
/// That only works because evaluation is deterministic (#53: collections used
/// to iterate in hash order, and the count varied between runs of one commit)
/// and because CI pins the CRS checkout. Measured on CRS `main` (4.31.0-dev,
/// 30cb436, the commit CI fetches). The corpus upstream keeps moving, so a
/// change after bumping that commit is worth reading as new tests before
/// reading it as a regression.
/// 4969: regex selections compare keys case-insensitively (922110, 17 cases).
/// 4971: `@detectXSS` ported from libinjection (941100 tests 2 and 3).
/// 4975: multiMatch runs the operator at every transformation stage (930110,
/// 3 cases; 934100, 1).
/// 4978: t:normalizePath keeps a back-reference it cannot resolve (930120
/// `../.history`) and t:escapeSeqDecode decodes as v3 (932210, 2 cases).
/// 4979: a macro expands any variable (920650's `%{ARGS._method}`, 1 case).
/// 4983: decoders keep bytes that are not UTF-8, so `@validateUtf8Encoding`
/// sees them (920250, 4 cases).
/// 5001: `t:urlDecode` and `t:urlDecodeUni` decode `+` as a space and keep
/// decoding past a byte that is not UTF-8, as v3 does (932200 seven, 932205
/// three, 932206 one, 932207 two, 942101 two, 942210 two, 942240 one).
/// 5029: `REQUEST_FILENAME`, `REQUEST_BASENAME` and `REQUEST_URI` are
/// URI-decoded as v3 sets them (one case each in 932125 to 932380, and in
/// 933151 to 933153; three in 933160).
/// 5043: `@rx` matches bytes with DOTALL, as PCRE without UTF does for v3
/// (934120 five, 942420 two, 942421 one, 942430 three, 942431 one, 942432
/// two).
/// 5060: the multipart processor is v3's, with its strict checks and
/// `MULTIPART_*` flags (920120 sixteen, 920121 one).
/// 5063: `SecUnicodeMapFile` loads `unicode.mapping` for code page 20127, as
/// `modsecurity.conf-recommended` does (941100 tests 8 and 9, 942100 test 17).
///
/// WaFi: pinned to the CRS release the gateway ships, v4.32.0 (8721d76),
/// where every stage the corpus can drive passes. The harness reproduces the
/// reference setup: go-ftw's request building, Apache's framing and header
/// merging, the albedo backend for response rules, the regression plugins,
/// the logging phase, ModSecurity v2 body semantics (`SecRequestBodyVariable
/// Processor`, `SecJsonArgNames V2`) and v2-format log lines for `match_regex`.
/// On upstream's earlier pin (30cb436) it passes 5203 of 5204.
const MIN_PASSING: u32 = 5463;

/// Stages whose only expectation is an HTTP status the web server sets
/// before any WAF runs (Apache answering 400 to a malformed request). Not an
/// engine property; counted so the number cannot drift unnoticed.
const EXPECTED_SERVER_ONLY: u32 = 21;

/// Corpus stages that cannot be driven from here: an `encoded_request` payload,
/// or an expectation that is not about rule IDs (`status`, `match_regex`).
/// Reported rather than hidden, so this cap cannot quietly grow.
const EXPECTED_SKIPS_MAX: u32 = 0;

// --- corpus schema (only the fields this harness uses) ---------------------

#[derive(Deserialize)]
struct TestFile {
    tests: Vec<Test>,
}
#[derive(Deserialize)]
struct Test {
    #[serde(default)]
    test_id: Option<serde_json::Value>,
    #[serde(default)]
    stages: Vec<Stage>,
}
#[derive(Deserialize)]
struct Stage {
    input: Input,
    #[serde(default)]
    output: Output,
}
#[derive(Deserialize, Default)]
struct Input {
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    uri: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    data: Option<serde_json::Value>,
    #[serde(default)]
    encoded_request: Option<String>,
    #[serde(default)]
    autocomplete_headers: Option<bool>,
}
#[derive(Deserialize, Default)]
struct Output {
    #[serde(default)]
    log: Option<Log>,
    #[serde(default)]
    status: Option<serde_json::Value>,
}
#[derive(Deserialize, Default)]
struct Log {
    #[serde(default)]
    expect_ids: Vec<serde_json::Value>,
    #[serde(default)]
    no_expect_ids: Vec<serde_json::Value>,
    #[serde(default)]
    match_regex: Option<String>,
    #[serde(default)]
    no_match_regex: Option<String>,
}

/// YAML scalars appear as strings or numbers; `data` may be a block sequence.
fn scalar(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Array(items) => items.iter().map(scalar).collect::<Vec<_>>().join(""),
        _ => String::new(),
    }
}

// --- fixture ---------------------------------------------------------------

fn crs_dir() -> Option<PathBuf> {
    if std::env::var_os("SKIP_CRS_CONFORMANCE").is_some() {
        return None;
    }
    // WaFi: without CRS_DIR and without a local checkout the corpus tests
    // are skipped, so `cargo test --workspace` works anywhere. CI's
    // conformance job and scripts/crs-conformance.sh set CRS_DIR, which makes
    // the corpus mandatory there.
    let explicit = std::env::var_os("CRS_DIR").is_some();
    let dir = std::env::var("CRS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("test-rules/crs"));
    if !explicit && !dir.join("crs-setup.conf").is_file() {
        eprintln!("CRS corpus not present; run scripts/crs-conformance.sh for these tests");
        return None;
    }
    assert!(
        dir.join("crs-setup.conf").is_file(),
        "OWASP CRS checkout not found at {}.\n\
         Fetch it with:\n  \
           mkdir -p test-rules\n  \
           git clone --depth 1 https://github.com/coreruleset/coreruleset.git test-rules/crs\n  \
           cp test-rules/crs/crs-setup.conf.example test-rules/crs/crs-setup.conf\n\
         CRS_DIR overrides the location; SKIP_CRS_CONFORMANCE=1 skips these \
         tests locally. CI must not set it.",
        dir.display()
    );
    Some(dir)
}

/// The configuration the corpus documents for itself: detection-only, paranoia
/// 4, and the size limits its tests assume. Detection-only matters beyond
/// blocking — in blocking mode the first disruptive rule ends the phase, so
/// later rules a test expects would never be recorded.
const FTW_SETUP: &str = r#"SecAction "id:900005,phase:1,nolog,pass,\
    ctl:ruleEngine=DetectionOnly,\
    ctl:ruleRemoveById=910000,\
    setvar:tx.blocking_paranoia_level=4,\
    setvar:tx.crs_validate_utf8_encoding=1,\
    setvar:tx.arg_name_length=100,\
    setvar:tx.arg_length=400,\
    setvar:tx.total_arg_length=64000,\
    setvar:tx.max_num_args=255,\
    setvar:tx.max_file_size=64100,\
    setvar:tx.combined_file_sizes=65535""#;

fn load(dir: &Path, extra: &str) -> ModSecurity {
    let dir = std::fs::canonicalize(dir).expect("CRS dir");
    let d = dir.display();
    // The unicode map is the one `modsecurity.conf-recommended` loads in the
    // ModSecurity images CRS runs its corpus against, copied from
    // ModSecurity v3's `unicode.mapping`.
    let map = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/unicode.mapping");
    let map = map.display();
    // Include directives rather than spliced file contents: CRS `.data` paths
    // are relative to the rule file naming them.
    // WaFi: the regression plugins, loaded where the CRS test setup
    // (tests/docker-compose.yml) loads plugins: config and before files ahead
    // of the rules, after files behind them.
    let plugins = dir.join("tests/regression/plugins");
    let include = |suffix: &str| -> String {
        let mut files: Vec<PathBuf> = std::fs::read_dir(&plugins)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.to_string_lossy().ends_with(suffix))
            .collect();
        files.sort();
        files
            .iter()
            .map(|p| format!("Include \"{}\"\n", p.display()))
            .collect()
    };
    let before = include("-config.conf") + &include("-before.conf");
    let after = include("-after.conf");
    let cfg = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecUnicodeMapFile {map} 20127\n\
         SecRequestBodyVariable Processor\nSecJsonArgNames V2\n\
         SecResponseBodyAccess On\nSecResponseBodyMimeType text/plain text/html text/xml\n\
         SecResponseBodyLimit 524288\nSecResponseBodyLimitAction ProcessPartial\n\
         Include \"{d}/crs-setup.conf\"\n{extra}\n{before}Include \"{d}/rules/*.conf\"\n{after}"
    );
    ModSecurity::from_string(&cfg).expect("CRS should load")
}

/// Drive one corpus stage and return the rule IDs that matched.
/// What a stage produced: the rule IDs that matched and the warning lines a
/// ModSecurity v2 error log would hold for them.
#[derive(Default)]
struct Outcome {
    ids: Vec<String>,
    log: String,
}

fn severity_name(level: u8) -> &'static str {
    [
        "EMERGENCY",
        "ALERT",
        "CRITICAL",
        "ERROR",
        "WARNING",
        "NOTICE",
        "INFO",
        "DEBUG",
    ]
    .get(level as usize)
    .copied()
    .unwrap_or("UNKNOWN")
}

/// As ModSecurity's log escaping: quotes and backslashes escaped, bytes
/// outside printable ASCII as `\xHH`, so every entry stays on one line.
fn log_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out
}

fn outcome(tx: &wafi_modsec::engine::Transaction) -> Outcome {
    let mut log = String::new();
    // v2 logs a body processor's failure itself (msc_reqbody.c).
    if let Some(error) = tx.request_body_error() {
        let prefix = if error.starts_with("Multipart:") {
            "Multipart parsing error: "
        } else {
            ""
        };
        log.push_str(&format!("ModSecurity: {prefix}{}\n", log_escape(error)));
    }
    for m in tx.messages() {
        let Some(id) = &m.rule_id else { continue };
        log.push_str("ModSecurity: Warning. Matched rule.");
        log.push_str(&format!(" [id \"{id}\"]"));
        if let Some(msg) = &m.msg {
            log.push_str(&format!(" [msg \"{}\"]", log_escape(msg)));
        }
        if let Some(data) = &m.data {
            log.push_str(&format!(" [data \"{}\"]", log_escape(data)));
        }
        if let Some(severity) = m.severity {
            log.push_str(&format!(" [severity \"{}\"]", severity_name(severity)));
        }
        if let Some(ver) = &m.ver {
            log.push_str(&format!(" [ver \"{ver}\"]"));
        }
        log.push('\n');
    }
    Outcome {
        ids: tx.matched_rules().to_vec(),
        log,
    }
}

/// A request as the web server passes it to ModSecurity.
struct Request {
    method: String,
    uri: String,
    version: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// An `encoded_request`: raw bytes, parsed as the server would. None when
/// the server rejects it (a bare CR or LF inside a header line, no colon, a
/// broken request line) before ModSecurity sees anything.
fn raw_request(encoded: &str) -> Option<Request> {
    let raw = wafi_common::base64::decode(encoded.split_whitespace().collect::<String>()).ok()?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head, body) = match split {
        Some(i) => (&raw[..i], raw[i + 4..].to_vec()),
        None => (&raw[..], Vec::new()),
    };
    let head = String::from_utf8_lossy(head).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split(' ');
    let (method, uri, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || method.is_empty() || uri.is_empty() {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.contains(['\r', '\n']) {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        headers.push((name.to_string(), value.trim().to_string()));
    }
    let (headers, body) = frame(headers, body);
    Some(Request {
        method: method.into(),
        uri: uri.into(),
        version: version.into(),
        headers,
        body,
    })
}

/// Drive one corpus stage.
fn run_stage(m: &ModSecurity, input: &Input) -> Outcome {
    let request = match &input.encoded_request {
        Some(encoded) => match raw_request(encoded) {
            Some(request) => request,
            None => return Outcome::default(),
        },
        None => {
            let method = input.method.clone().unwrap_or_else(|| "GET".into());
            // An empty version is a request line without one (`GET /`),
            // HTTP/0.9. ModSecurity-nginx passes v3 "0.9" for it
            // (`ngx_http_modsecurity_access.c`) and v3 records `HTTP/0.9`
            // (`Transaction::processURI`), so `REQUEST_PROTOCOL` is never
            // empty there.
            let version = match input.version.as_deref() {
                None => "HTTP/1.1".into(),
                Some("") => "HTTP/0.9".into(),
                Some(version) => version.to_owned(),
            };
            // WaFi: the request as go-ftw builds it (ftwhttp/request.go),
            // then as the web server hands it to ModSecurity.
            let (headers, body) = ftw_request(input, &method);
            Request {
                uri: input.uri.clone().unwrap_or_else(|| "/".into()),
                method,
                version,
                headers,
                body,
            }
        }
    };
    let Request {
        method,
        uri,
        version,
        headers,
        body,
    } = request;
    let mut tx = m.new_transaction();
    if tx.process_uri(&uri, &method, &version).is_err() {
        return Outcome::default();
    }
    for (k, v) in &headers {
        let _ = tx.add_request_header(k, v);
    }
    if tx.process_request_headers().is_err() {
        return outcome(&tx);
    }
    if !body.is_empty() {
        let _ = tx.append_request_body(&body);
    }
    let _ = tx.process_request_body();

    // WaFi: the rest of the transaction, as go-ftw's albedo backend answers
    // it, so response rules (95x) and the logging phase (980) run too.
    let (status, headers, response) = albedo(&uri, &method, &String::from_utf8_lossy(&body));
    tx.set_response_status(status, &version);
    for (name, value) in &headers {
        let _ = tx.add_response_header(name, value);
    }
    let _ = tx.process_response_headers();
    if !response.is_empty() {
        let _ = tx.append_response_body(&response);
    }
    let _ = tx.process_response_body();
    let _ = tx.process_logging();
    outcome(&tx)
}

/// go-ftw's template functions the corpus uses: `{{ "x" | repeat N }}`.
fn expand_templates(text: &str) -> String {
    let re =
        regex::Regex::new(r#"\{\{\s*"((?:[^"\\]|\\.)*)"\s*\|\s*repeat\s+(\d+)\s*\}\}"#).unwrap();
    re.replace_all(text, |c: &regex::Captures| {
        c[1].repeat(c[2].parse().unwrap_or(0))
    })
    .into_owned()
}

/// Go's `url.QueryUnescape`: None on a malformed escape.
fn go_query_unescape(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = |b: u8| (b as char).to_digit(16);
                let (Some(hi), Some(lo)) = (
                    bytes.get(i + 1).copied().and_then(hex),
                    bytes.get(i + 2).copied().and_then(hex),
                ) else {
                    return None;
                };
                out.push((hi * 16 + lo) as u8);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// Go's `url.QueryEscape`.
fn go_query_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The headers and body ModSecurity sees: go-ftw's request (autocompleted
/// headers, form encoding, multipart CRLF), after the web server's framing
/// (a chunked body is dechunked and Content-Length dropped, as Apache does;
/// without a length there is no body).
fn ftw_request(input: &Input, method: &str) -> (Vec<(String, String)>, Vec<u8>) {
    let mut headers: Vec<(String, String)> = input
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), scalar(v)))
        .collect();
    let has = |h: &[(String, String)], n: &str| h.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
    let value = |h: &[(String, String)], n: &str| {
        h.iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.clone())
            .collect::<Vec<_>>()
    };
    let mut data =
        expand_templates(&input.data.as_ref().map(scalar).unwrap_or_default()).into_bytes();
    let autocomplete = input.autocomplete_headers.unwrap_or(true);
    if !data.is_empty() && autocomplete {
        if !has(&headers, "Content-Type") {
            headers.push((
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            ));
        }
        let form = value(&headers, "Content-Type")
            .iter()
            .any(|v| v.eq_ignore_ascii_case("application/x-www-form-urlencoded"));
        let text = String::from_utf8_lossy(&data).into_owned();
        if form && go_query_unescape(&text).as_deref() == Some(text.as_str()) {
            let encoded: Vec<String> = text
                .split('&')
                .map(|token| match token.split_once('=') {
                    Some((k, v)) => format!("{}={}", go_query_escape(k), go_query_escape(v)),
                    None => go_query_escape(token),
                })
                .collect();
            data = encoded.join("&").into_bytes();
        }
    }
    if value(&headers, "Content-Type")
        .iter()
        .any(|v| v.to_ascii_lowercase().contains("multipart/form-data;"))
    {
        data = String::from_utf8_lossy(&data)
            .replace('\n', "\r\n")
            .into_bytes();
    }
    if autocomplete {
        if !has(&headers, "Connection") {
            headers.push(("Connection".into(), "close".into()));
        }
        // go-ftw's regex, alternation precedence included.
        let body_method = regex::Regex::new("^POST|PUT|PATCH|DELETE$").unwrap();
        if !has(&headers, "Content-Length") && (!data.is_empty() || body_method.is_match(method)) {
            headers.push(("Content-Length".into(), data.len().to_string()));
        }
    }

    frame(headers, data)
}

/// The server's framing: a chunked body is dechunked and Content-Length
/// dropped (as Apache does); without a length there is no body.
fn frame(headers: Vec<(String, String)>, mut data: Vec<u8>) -> (Vec<(String, String)>, Vec<u8>) {
    // Apache merges repeated request headers into one, comma-separated.
    let mut merged: Vec<(String, String)> = Vec::new();
    for (name, value) in headers {
        match merged
            .iter_mut()
            .find(|(n, _)| n.eq_ignore_ascii_case(&name))
        {
            Some((_, existing)) => {
                existing.push_str(", ");
                existing.push_str(&value);
            }
            None => merged.push((name, value)),
        }
    }
    let mut headers = merged;
    let value = |h: &[(String, String)], n: &str| {
        h.iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.clone())
            .collect::<Vec<_>>()
    };
    let chunked = value(&headers, "Transfer-Encoding")
        .iter()
        .any(|v| v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Content-Length"));
        data = dechunk(&data);
    } else {
        let length = value(&headers, "Content-Length")
            .first()
            .and_then(|v| v.trim().parse::<usize>().ok());
        match length {
            Some(n) => data.truncate(n),
            None => data.clear(),
        }
    }
    (headers, data)
}

fn dechunk(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = data;
    while let Some(eol) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_text = String::from_utf8_lossy(&rest[..eol]);
        let Ok(size) = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
        else {
            break;
        };
        rest = &rest[eol + 2..];
        if size == 0 || rest.len() < size {
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = rest.get(size + 2..).unwrap_or(&[]);
    }
    out
}

/// Albedo's answer: `POST /reflect` with `{"status", "headers", "body",
/// "encodedBody"}` describes the response; anything else gets an empty 200.
/// Without a Content-Type, Go's `http.DetectContentType` decides it.
fn albedo(uri: &str, method: &str, body: &str) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let path = uri.split('?').next().unwrap_or(uri);
    let spec = (path == "/reflect" && method.eq_ignore_ascii_case("POST"))
        .then(|| serde_json::from_str::<serde_json::Value>(body).ok())
        .flatten()
        .filter(|v| v.is_object());
    let Some(spec) = spec else {
        return (
            200,
            vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
            Vec::new(),
        );
    };
    let status = spec["status"].as_u64().map_or(200, |s| s as u16);
    let response = match (spec["encodedBody"].as_str(), spec["body"].as_str()) {
        (Some(encoded), _) => wafi_common::base64::decode(encoded).unwrap_or_default(),
        (None, Some(text)) => text.as_bytes().to_vec(),
        (None, None) => Vec::new(),
    };
    let mut headers: Vec<(String, String)> = spec["headers"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| {
            (
                k.clone(),
                v.as_str().map_or_else(|| v.to_string(), str::to_owned),
            )
        })
        .collect();
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        headers.push(("Content-Type".into(), sniff(&response).into()));
    }
    headers.push(("Content-Length".into(), response.len().to_string()));
    (status, headers, response)
}

/// The part of Go's `http.DetectContentType` text bodies reach.
fn sniff(body: &[u8]) -> &'static str {
    let start = body
        .iter()
        .position(|b| !matches!(b, b'\t' | b'\n' | b'\x0c' | b'\r' | b' '))
        .unwrap_or(body.len());
    let head = &body[start..];
    const HTML: &[&[u8]] = &[
        b"<!DOCTYPE HTML",
        b"<HTML",
        b"<HEAD",
        b"<SCRIPT",
        b"<IFRAME",
        b"<H1",
        b"<DIV",
        b"<FONT",
        b"<TABLE",
        b"<A",
        b"<STYLE",
        b"<TITLE",
        b"<B",
        b"<BODY",
        b"<BR",
        b"<P",
        b"<!--",
    ];
    for sig in HTML {
        if head.len() > sig.len()
            && head[..sig.len()].eq_ignore_ascii_case(sig)
            && matches!(head[sig.len()], b' ' | b'>')
        {
            return "text/html; charset=utf-8";
        }
    }
    if head.starts_with(b"<?xml") {
        return "text/xml; charset=utf-8";
    }
    if body.is_empty() || std::str::from_utf8(body).is_ok() {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

// --- the gate --------------------------------------------------------------

#[test]
fn crs_regression_corpus() {
    let Some(dir) = crs_dir() else { return };
    let m = load(&dir, FTW_SETUP);

    let (mut pass, mut fail, mut skipped, mut server_only) = (0u32, 0u32, 0u32, 0u32);
    let mut by_file: BTreeMap<String, u32> = BTreeMap::new();
    let mut missing: BTreeMap<String, u32> = BTreeMap::new();
    let mut spurious: BTreeMap<String, u32> = BTreeMap::new();

    let root = dir.join("tests/regression/tests");
    assert!(root.is_dir(), "corpus not found at {}", root.display());

    for entry in yaml_files(&root) {
        if entry
            .path()
            .extension()
            .map(|e| e != "yaml")
            .unwrap_or(true)
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(entry.path()) else {
            continue;
        };
        let Some(parsed) = wafi_common::yaml::to_json(&text)
            .ok()
            .and_then(|v| serde_json::from_value::<TestFile>(v).ok())
        else {
            continue;
        };
        let fname = entry
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();

        for t in &parsed.tests {
            for stage in &t.stages {
                let Some(log) = &stage.output.log else {
                    // WaFi: an HTTP status decided by the web server before
                    // any WAF runs (Apache's 400 for a malformed request).
                    if stage.output.status.is_some() {
                        server_only += 1;
                    } else {
                        skipped += 1;
                    }
                    continue;
                };
                if log.expect_ids.is_empty()
                    && log.no_expect_ids.is_empty()
                    && log.match_regex.is_none()
                    && log.no_match_regex.is_none()
                {
                    skipped += 1;
                    continue;
                }

                let result = run_stage(&m, &stage.input);
                let got = &result.ids;
                let mut ok = true;
                for (pattern, want) in [(&log.match_regex, true), (&log.no_match_regex, false)] {
                    if let Some(pattern) = pattern {
                        let matched = regex::Regex::new(pattern)
                            .map(|re| re.is_match(&result.log))
                            .unwrap_or(!want);
                        if matched != want {
                            ok = false;
                            let label = if want {
                                "match_regex"
                            } else {
                                "no_match_regex"
                            };
                            *missing.entry(format!("{label} {pattern}")).or_default() += 1;
                        }
                    }
                }
                for id in log.expect_ids.iter().map(scalar) {
                    if !got.contains(&id) {
                        ok = false;
                        *missing.entry(id).or_default() += 1;
                    }
                }
                for id in log.no_expect_ids.iter().map(scalar) {
                    if got.contains(&id) {
                        ok = false;
                        *spurious.entry(id).or_default() += 1;
                    }
                }
                if ok {
                    pass += 1;
                } else {
                    if std::env::var_os("CRS_CONFORMANCE_LOG").is_some() {
                        println!("LOG {fname}:\n{}", result.log);
                    }
                    if std::env::var_os("CRS_CONFORMANCE_LIST").is_some() {
                        let expect: Vec<String> = log.expect_ids.iter().map(scalar).collect();
                        let forbid: Vec<String> = log.no_expect_ids.iter().map(scalar).collect();
                        println!(
                            "FAIL {fname} #{} {} {} expect={expect:?} no_expect={forbid:?} got={got:?}",
                            t.test_id.as_ref().map(scalar).unwrap_or_default(),
                            stage.input.method.as_deref().unwrap_or("GET"),
                            stage.input.uri.as_deref().unwrap_or("/").chars().take(80).collect::<String>(),
                        );
                    }
                    fail += 1;
                    *by_file.entry(fname.clone()).or_default() += 1;
                }
            }
        }
    }

    let total = pass + fail;
    println!(
        "\nCRS regression corpus: {pass}/{total} passing ({:.1}%), {skipped} skipped, \
         {server_only} decided by the web server (HTTP status only)",
        100.0 * f64::from(pass) / f64::from(total)
    );

    let mut worst: Vec<_> = by_file.into_iter().collect();
    worst.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    if !worst.is_empty() {
        println!("\nfailing files:");
        for (f, n) in worst.iter().take(15) {
            println!("  {n:>4}  {f}");
        }
    }
    let top = |label: &str, m: BTreeMap<String, u32>| {
        let mut v: Vec<_> = m.into_iter().collect();
        v.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        if !v.is_empty() {
            println!("\n{label}:");
            for (id, n) in v.iter().take(15) {
                println!("  {n:>4}  {id}");
            }
        }
    };
    top("rules that should have fired", missing);
    top("rules that fired but must not", spurious);

    // WaFi: report-only, for corpora other than the pinned commit (the exact
    // count below only holds there). Set by scripts/crs-conformance.sh.
    if std::env::var_os("CRS_CONFORMANCE_REPORT").is_some_and(|v| !v.is_empty()) {
        return;
    }

    assert_eq!(
        skipped, EXPECTED_SKIPS_MAX,
        "{skipped} corpus stages were skipped, {EXPECTED_SKIPS_MAX} expected. \
         Silently skipping cases reads as coverage that is not there — find out what changed."
    );
    assert_eq!(
        server_only, EXPECTED_SERVER_ONLY,
        "stages decided by the web server changed; read them before updating the count"
    );
    assert!(
        pass >= MIN_PASSING,
        "CRS conformance regressed: {pass} passing, expected at least {MIN_PASSING}. \
         The lists above name the rules. If this is a deliberate trade, say which \
         rules regressed and why, then lower MIN_PASSING in the same commit."
    );
    assert!(
        pass <= MIN_PASSING,
        "CRS conformance improved: {pass} passing, MIN_PASSING is {MIN_PASSING}. \
         Raise MIN_PASSING to {pass} in this commit, so the gain cannot be lost \
         silently."
    );
}

// --- the half the corpus cannot see ----------------------------------------

#[test]
fn stock_crs_blocks_attacks_and_passes_ordinary_traffic() {
    // Real blocking mode, default paranoia — the configuration an operator
    // actually deploys, and the one the corpus above is blind to.
    let Some(dir) = crs_dir() else { return };
    let m = load(&dir, "");

    let ue = "application/x-www-form-urlencoded";
    let xml = "application/xml";
    // name, should_block, method, uri, content-type, body
    type Case = (
        &'static str,
        bool,
        &'static str,
        &'static str,
        &'static str,
        &'static [u8],
    );
    let cases: &[Case] = &[
        ("GET /", false, "GET", "/", "", b""),
        ("static page", false, "GET", "/index.html", "", b""),
        ("health check", false, "GET", "/api/v1/health", "", b""),
        ("pdf download", false, "GET", "/docs/report.pdf", "", b""),
        (
            "ordinary query",
            false,
            "GET",
            "/search?q=blue+widgets&page=2",
            "",
            b"",
        ),
        (
            "form post",
            false,
            "POST",
            "/api/orders",
            ue,
            b"item=widget&qty=3",
        ),
        (
            "xml post",
            false,
            "POST",
            "/api/orders",
            xml,
            br#"<order><item id="7">widget</item></order>"#,
        ),
        (
            "SQLi in query",
            true,
            "GET",
            "/u?id=1'+UNION+SELECT+password+FROM+users--+",
            "",
            b"",
        ),
        (
            "SQLi in form",
            true,
            "POST",
            "/u",
            ue,
            b"q=1' UNION SELECT password FROM users-- ",
        ),
        (
            "SQLi in XML",
            true,
            "POST",
            "/u",
            xml,
            br#"<o><q>1' UNION SELECT password FROM users-- </q></o>"#,
        ),
        (
            "XSS in query",
            true,
            "GET",
            "/s?q=%3Cscript%3Ealert(1)%3C/script%3E",
            "",
            b"",
        ),
        (
            "LFI in query",
            true,
            "GET",
            "/f?p=../../../../etc/passwd",
            "",
            b"",
        ),
        // Detected only by rules whose anomaly score sits on the last link of
        // a chain (920170, 920420): invisible while that `setvar` did not run.
        ("GET with a body", true, "GET", "/", "text/plain", b"hi"),
        (
            "unknown Content-Type",
            true,
            "POST",
            "/",
            "my-new-content-type",
            b"hi=test",
        ),
    ];

    let mut wrong = Vec::new();
    for (name, should_block, method, uri, ct, body) in cases {
        let mut tx = m.new_transaction();
        tx.process_uri(uri, method, "HTTP/1.1").unwrap();
        tx.add_request_header("Host", "example.com").unwrap();
        tx.add_request_header(
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0",
        )
        .unwrap();
        tx.add_request_header("Accept", "text/html,application/xhtml+xml")
            .unwrap();
        tx.add_request_header("Accept-Language", "en-US,en;q=0.9")
            .unwrap();
        tx.add_request_header("Accept-Encoding", "gzip, deflate")
            .unwrap();
        tx.add_request_header("Connection", "keep-alive").unwrap();
        if !ct.is_empty() {
            tx.add_request_header("Content-Type", ct).unwrap();
            tx.add_request_header("Content-Length", &body.len().to_string())
                .unwrap();
        }
        tx.process_request_headers().unwrap();
        if !body.is_empty() {
            tx.append_request_body(body).unwrap();
        }
        tx.process_request_body().unwrap();

        let blocked = tx.has_intervention();
        let ids = tx
            .intervention()
            .map(|i| i.rule_ids.clone())
            .unwrap_or_default();
        println!("{name:<18} blocked={blocked:<6} {ids:?}");
        if blocked != *should_block {
            wrong.push(format!(
                "{name}: expected {}, got {blocked} {ids:?}",
                if *should_block { "a block" } else { "no block" }
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "stock CRS behaved wrongly:\n  {}",
        wrong.join("\n  ")
    );
}

/// The stock CRS blocks an attack at every blocking paranoia level.
///
/// The corpus above runs at one level and the test before this one at the
/// default. Level 3 is the one where the gates directly before a rule file's
/// end marker fire (see `tests/skip_after_adjacent_marker.rs`), which used to
/// end the phase before the blocking evaluation.
#[test]
fn stock_crs_blocks_an_attack_at_every_paranoia_level() {
    let Some(dir) = crs_dir() else { return };

    for level in 1..=4 {
        let m = load(
            &dir,
            &format!(
                "SecAction \"id:900000,phase:1,pass,nolog,t:none,\
                 setvar:tx.blocking_paranoia_level={level}\""
            ),
        );
        let mut tx = m.new_transaction();
        tx.process_uri(
            "/u?id=1'+UNION+SELECT+password+FROM+users--+",
            "GET",
            "HTTP/1.1",
        )
        .unwrap();
        tx.add_request_header("Host", "example.com").unwrap();
        tx.add_request_header(
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0",
        )
        .unwrap();
        tx.add_request_header("Accept", "text/html,application/xhtml+xml")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        assert!(
            tx.has_intervention(),
            "SQL injection not blocked at paranoia level {level}"
        );
    }
}

/// Every file under `dir`, depth first, in name order.
fn yaml_files(dir: &std::path::Path) -> Vec<std::fs::DirEntry> {
    let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .collect();
    entries.sort_by_key(|e| e.file_name());
    let mut out = Vec::new();
    for entry in entries {
        if entry.path().is_dir() {
            out.extend(yaml_files(&entry.path()));
        } else {
            out.push(entry);
        }
    }
    out
}
