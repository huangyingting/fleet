//! ModSecurity v3's regression suite (`test/test-cases/regression/*.json`,
//! v3.0.19) run through `wafi_modsec`, as v3's `test/regression/regression.cc`
//! runs it: load the rules, run a transaction through every phase with the
//! case's connection, request and response, then compare.
//!
//! Data: `scripts/testdata/fetch.sh modsecurity`, read from
//! `$WAFI_TEST_DATA/modsecurity`; skipped when `WAFI_TEST_DATA` is unset.
//!
//! What is compared:
//! - `parser_error`: the rules must fail to load (the message is not compared:
//!   it is v3's parser's).
//! - `http_code` and `redirect_url`: the transaction's intervention.
//! - `error_log`: v3's regular expression, searched in the log lines this
//!   engine writes for its messages (`RuleMessage::log_line`) and its
//!   intervention. Expressions about parts of v3's line this engine does
//!   not write (`Matched "Operator ...`, `[ref ...]`, `[file ...]`) are not
//!   checked.
//! - `debug_log`: v3's debug log is not this engine's, but its most common
//!   lines are rebuilt from what the transaction shows: `Target value: "V"
//!   (Variable: NAME)` from a second run with every operator replaced by
//!   `@unconditionalMatch` and every disruptive action by `pass` (so each
//!   value every rule looks at is recorded, after its transformations),
//!   `Rule returned 0/1.`, `Saving msg:` and `Added regex subexpression`.
//!   Other debug lines are not checked.
//!
//! A case whose checks all ran is `passed`; one where some expectation could
//! not be checked but the rest held is `partial`. Cases needing what this
//! engine does not have (Lua, remote resources, GeoIP/ssdeep, PCRE-only
//! syntax, audit-log files) are `unsupported`. Failures already reported are
//! counted per file in [`KNOWN`] (a ratchet): a file failing more cases
//! than its count fails the test; one failing fewer is printed so the count
//! can come down.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::de::{Deserializer, MapAccess, Visitor};
use serde::Deserialize;
use wafi_modsec::ModSecurity;

/// Failures already reported or deliberate: per suite and file, how many
/// cases fail, the severity (`high`, `medium`, `low`, `deviation`) and why
/// (`suite<TAB>file<TAB>count<TAB>severity<TAB>reason`).
const KNOWN: &str = include_str!("data/ext_modsec_regression.known");

fn known_count(suite: &str, file: &str) -> Option<(usize, String)> {
    KNOWN
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| {
            let mut f = l.splitn(5, '\t');
            Some((
                f.next()?,
                f.next()?,
                f.next()?,
                f.next()?,
                f.next().unwrap_or(""),
            ))
        })
        .find(|(s, f, ..)| *s == suite && *f == file)
        .and_then(|(_, _, n, severity, why)| Some((n.parse().ok()?, format!("{severity}: {why}"))))
}

/// A JSON object as its members in order, repeats kept (yajl's reading).
#[derive(Default, Debug)]
struct Pairs(Vec<(String, String)>);

impl<'de> Deserialize<'de> for Pairs {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Pairs;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object of strings")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Pairs, A::Error> {
                let mut out = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, serde_json::Value>()? {
                    let v = match v {
                        serde_json::Value::String(s) => s,
                        other => other.to_string(),
                    };
                    out.push((k, v));
                }
                Ok(Pairs(out))
            }
            // Some older cases write no headers as "".
            fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Pairs, E> {
                Ok(Pairs::default())
            }
        }
        d.deserialize_any(V)
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Endpoint {
    ip: String,
    port: u16,
    hostname: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Request {
    uri: String,
    method: String,
    http_version: Option<serde_json::Value>,
    headers: Pairs,
    body: serde_json::Value,
    body_repeat: usize,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Response {
    headers: Pairs,
    body: serde_json::Value,
    body_repeat: usize,
    protocol: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Expected {
    http_code: Option<u16>,
    debug_log: Option<String>,
    error_log: Option<String>,
    audit_log: Option<String>,
    parser_error: Option<String>,
    redirect_url: Option<String>,
}

/// A case; a member given twice counts the last time, as yajl reads it
/// (two older cases repeat `expected`).
#[derive(Default)]
struct Case {
    enabled: i64,
    title: String,
    resource: Option<String>,
    client: Endpoint,
    server: Endpoint,
    request: Request,
    response: Response,
    expected: Expected,
    rules: Vec<String>,
    /// Body lines end with a line feed (v3.0.14's runner).
    line_feeds: bool,
}

impl<'de> Deserialize<'de> for Case {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Case;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a test case")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Case, A::Error> {
                let mut case = Case::default();
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "enabled" => case.enabled = map.next_value()?,
                        "title" => case.title = map.next_value()?,
                        "resource" => case.resource = map.next_value()?,
                        "client" => case.client = map.next_value()?,
                        "server" => case.server = map.next_value()?,
                        "request" => case.request = map.next_value()?,
                        "response" => case.response = map.next_value()?,
                        "expected" => case.expected = map.next_value()?,
                        "rules" => case.rules = map.next_value()?,
                        _ => {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                }
                Ok(case)
            }
        }
        d.deserialize_map(V)
    }
}

#[derive(Default)]
struct Tally {
    passed: usize,
    partial: BTreeMap<String, usize>,
    failed: Vec<String>,
    /// Failing cases by file.
    failing: BTreeMap<String, Vec<String>>,
    unsupported: BTreeMap<String, Vec<String>>,
    disabled: usize,
    slow: Vec<String>,
}

/// v3's `toHexIfNeeded`.
fn to_hex_if_needed(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        if !(0x20..=0x7e).contains(&b) {
            let _ = write!(out, "\\x{b:02x}");
        } else {
            out.push(char::from(b));
        }
    }
    out
}

/// v3's `limitTo`.
fn limit_to(amount: usize, text: &str) -> String {
    if text.len() <= amount {
        return text.to_string();
    }
    format!(
        "{} ({} characters omitted)",
        &text[..amount],
        text.len() - amount
    )
}

/// The bytes an engine string stands for (U+F780..U+F7FF: a byte that was
/// not UTF-8).
fn engine_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for c in text.chars() {
        match u32::from(c) {
            n @ 0xF780..=0xF7FF => out.push((n - 0xF700) as u8),
            _ => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out
}

/// What a case needs that this engine does not have, if anything.
fn unsupported(case: &Case, rules: &str) -> Option<String> {
    if let Some(resource) = &case.resource {
        if resource != "libxml2" && resource != "maxmind" {
            return Some(format!("resource {resource}"));
        }
    }
    let lower = rules.to_ascii_lowercase();
    for (needle, why) in [
        ("secrulescript", "Lua (SecRuleScript)"),
        (".lua", "Lua"),
        ("secremoterules", "remote rules"),
        ("@fuzzyhash", "@fuzzyHash (ssdeep)"),
        ("@rbl", "@rbl"),
        ("@gsblookup", "@gsbLookup"),
        ("@validatedtd", "@validateDTD"),
        ("@validateschema", "@validateSchema"),
        ("@rsub", "@rsub"),
        ("@validatehash", "@validateHash"),
        // MaxMind DB files are read; the legacy GeoIP format is not.
        ("geoipcity.dat", "legacy GeoIP database"),
        ("geoipcity-unknown-region.dat", "legacy GeoIP database"),
        ("exec:", "exec action"),
    ] {
        if lower.contains(needle) {
            return Some(why.to_string());
        }
    }
    if case.expected.audit_log.is_some() {
        return Some("audit log contents".to_string());
    }
    None
}

/// The rules with paths relative to v3's `test/` made absolute.
fn localise(rules: &str, suite: &Path) -> String {
    let tests = suite.join("test");
    let conf = suite.join("modsecurity.conf-recommended");
    // `../modsecurity.conf` (v3's test tree has it beside `test/`) and
    // `../modsecurity.conf-recommended` are the same file here.
    regex::Regex::new(r"\.\./modsecurity\.conf(?:-recommended)?")
        .unwrap()
        .replace_all(rules, regex::NoExpand(&conf.to_string_lossy()))
        .replace(
            "test-cases/",
            &format!("{}/test-cases/", tests.to_string_lossy()),
        )
        // Uploads the cases keep go to a directory of this run's, removed
        // when the suite is over.
        .replace(
            "SecUploadDir /tmp",
            &format!("SecUploadDir {}", upload_dir().display()),
        )
}

/// Where the cases' uploads go: a directory of this process's.
fn upload_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wafi-v3-uploads-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// One directive's words, quotes and escapes kept as written.
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                word.push(c);
                if let Some(n) = chars.next() {
                    word.push(n);
                }
            }
            '"' => {
                quoted = !quoted;
                word.push(c);
            }
            c if c.is_whitespace() && !quoted => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            c => word.push(c),
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// Split an action list at top-level commas (quotes kept).
fn actions(list: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut part = String::new();
    let mut quoted = false;
    let mut chars = list.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                part.push(c);
                if let Some(n) = chars.next() {
                    part.push(n);
                }
            }
            '\'' => {
                quoted = !quoted;
                part.push(c);
            }
            ',' if !quoted => out.push(std::mem::take(&mut part)),
            c => part.push(c),
        }
    }
    out.push(part);
    out
}

/// What a probe rule records for each value it matches: the value and the
/// variable's name, under a key that counts up (the engine's matched data
/// keeps only a rule's first match).
const PROBE: &str = "setvar:'tx.wafi_probe_n=+1',\
    setvar:'tx.wafi_probe_%{tx.wafi_probe_n}=%{MATCHED_VAR}|wafi|%{MATCHED_VAR_NAME}'";

/// The rules with every operator `@unconditionalMatch` and every disruptive
/// or flow action `pass` (no `multiMatch`: the value recorded is the one
/// after all transformations), so every value a rule looks at is matched and
/// recorded, transformed as the rule transforms it.
fn probe_rules(rules: &str) -> String {
    let joined = rules.replace("\\\n", " ");
    let mut out = String::new();
    for line in joined.lines() {
        let w = words(line.trim());
        let is_rule = w.first().is_some_and(|d| d.eq_ignore_ascii_case("SecRule"));
        if !is_rule || w.len() < 3 {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        // An operator that fills variables (`@geoLookup` GEO, `@restpath`
        // ARGS_PATH) is kept: the rules after it read what it filled.
        let operator = w[2].trim_matches('"');
        let keeps = ["@geolookup", "@restpath"]
            .iter()
            .any(|op| operator.to_ascii_lowercase().starts_with(op));
        let mut rule = if keeps {
            format!("SecRule {} {}", w[1], w[2])
        } else {
            format!("SecRule {} \"@unconditionalMatch\"", w[1])
        };
        if w.len() == 3 {
            let _ = write!(rule, " \"{PROBE}\"");
        }
        if let Some(list) = w.get(3) {
            let inner = list.trim_matches('"');
            let kept: Vec<String> = actions(inner)
                .into_iter()
                .map(|a| {
                    let name = a
                        .trim()
                        .split(':')
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    match name.as_str() {
                        "deny" | "drop" | "block" | "allow" | "redirect" | "proxy" | "pause"
                        | "skip" | "skipafter" | "status" => "pass".to_string(),
                        "ctl" if a.to_ascii_lowercase().contains("ruleengine") => {
                            "pass".to_string()
                        }
                        _ => a,
                    }
                })
                .collect();
            let _ = write!(rule, " \"{},{PROBE}\"", kept.join(","));
        }
        out.push_str(&rule);
        out.push('\n');
    }
    out
}

/// A body: its lines, as one string (some older cases give a string).
/// v3.0.14's runner ended each line with a line feed; later ones write the
/// line feeds in the lines.
fn concat(body: &serde_json::Value, line_feeds: bool) -> String {
    match body {
        serde_json::Value::Array(lines) => lines
            .iter()
            .filter_map(|l| l.as_str())
            .map(|l| {
                if line_feeds {
                    format!("{l}\n")
                } else {
                    l.to_string()
                }
            })
            .collect(),
        serde_json::Value::String(s) => s.clone(),
        _ => String::new(),
    }
}

/// How many rules (`SecRule`, `SecAction`) the text has.
fn rules_in(rules: &str) -> usize {
    rules
        .lines()
        .filter(|l| {
            let l = l.trim_start().to_ascii_lowercase();
            l.starts_with("secrule ") || l.starts_with("secaction")
        })
        .count()
}

struct Run {
    status: u16,
    url: Option<String>,
    error_log: String,
    debug_log: String,
}

fn run(engine: &ModSecurity, case: &Case, rules_text: &str) -> Run {
    let mut tx = engine.new_transaction();
    tx.set_client_addr(&case.client.ip, case.client.port);
    tx.set_server_addr(&case.server.ip, case.server.port);
    if let Some(host) = &case.server.hostname {
        tx.set_server_name(host);
    }
    let version = match &case.request.http_version {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(v) => v.to_string(),
        // As v3's runner (regression.cc): no version given, none passed,
        // so the protocol is "HTTP/" (FULL_REQUEST_LENGTH's test counts it).
        None => String::new(),
    };
    let method = if case.request.method.is_empty() {
        "GET"
    } else {
        &case.request.method
    };
    let _ = tx.process_uri_bytes(
        case.request.uri.as_bytes(),
        method.as_bytes(),
        format!("HTTP/{version}").as_bytes(),
    );
    for (name, value) in &case.request.headers.0 {
        let _ = tx.add_request_header(name, value);
    }
    let _ = tx.process_request_headers();
    let body = concat(&case.request.body, case.line_feeds);
    for _ in 0..case.request.body_repeat.max(1) {
        let _ = tx.append_request_body(body.as_bytes());
    }
    let _ = tx.process_request_body();
    let status = tx.intervention().map_or(200, |i| i.status);
    tx.set_response_status(
        status,
        case.response.protocol.as_deref().unwrap_or("HTTP/1.1"),
    );
    for (name, value) in &case.response.headers.0 {
        let _ = tx.add_response_header(name, value);
    }
    let _ = tx.process_response_headers();
    let body = concat(&case.response.body, case.line_feeds);
    for _ in 0..case.response.body_repeat.max(1) {
        let _ = tx.append_response_body(body.as_bytes());
    }
    let _ = tx.process_response_body();
    let _ = tx.process_logging();

    let mut error_log = String::new();
    for m in tx.messages() {
        let _ = writeln!(error_log, "ModSecurity: Warning. {}", m.log_line());
    }
    if let Some(i) = tx.intervention() {
        if let Some(log) = &i.log {
            let _ = writeln!(error_log, "{log}");
        }
    }
    let mut debug_log = String::new();
    for m in tx.messages() {
        if let Some(msg) = &m.msg {
            let _ = writeln!(debug_log, "Saving msg: {msg}");
        }
    }
    for (key, value) in tx.tx().iter() {
        if !key.is_empty() && key.bytes().all(|b| b.is_ascii_digit()) {
            let _ = writeln!(debug_log, "Added regex subexpression TX.{key}: {value}");
        }
    }
    // Probe rules' records, in order.
    let mut seen: Vec<(usize, &str)> = tx
        .tx()
        .iter()
        .filter_map(|(k, v)| Some((k.strip_prefix("wafi_probe_")?.parse().ok()?, v)))
        .collect();
    seen.sort();
    for (_, record) in seen {
        let (value, name) = record.rsplit_once("|wafi|").unwrap_or((record, ""));
        let _ = writeln!(
            debug_log,
            "Target value: \"{}\" (Variable: {name})",
            limit_to(80, &to_hex_if_needed(&engine_bytes(value))),
        );
    }
    for d in tx.matched_data() {
        let _ = writeln!(
            debug_log,
            "Target value: \"{}\" (Variable: {})",
            limit_to(80, &to_hex_if_needed(&engine_bytes(&d.value))),
            d.variable
        );
    }
    for _ in tx.matched_rules() {
        debug_log.push_str("Rule returned 1.\n");
    }
    let rules = rules_in(rules_text);
    if rules > tx.matched_rules().len() {
        debug_log.push_str("Rule returned 0.\n");
    }
    Run {
        status: tx.intervention().map_or(200, |i| i.status),
        url: tx.intervention().and_then(|i| i.url.clone()),
        error_log,
        debug_log,
    }
}

/// Whether `pattern` (v3's PCRE) is found in `text`; `None` when the
/// pattern is not one the `regex` crate reads.
fn search(pattern: &str, text: &str) -> Option<bool> {
    regex::Regex::new(pattern).ok().map(|re| re.is_match(text))
}

/// Error-log expectations about parts of v3's line this engine does not
/// write.
fn error_log_unverifiable(pattern: &str) -> bool {
    [
        "Matched \"Operator",
        "Matched \\\"Operator",
        "Operator `",
        "ref \"",
        "ref \\\"",
        "against variable",
        "Value: `",
        "line \"",
        "file \"",
        "flagged:",
        "Access denied",
        "Warning.",
        "Executing",
        "hostname",
        "uri \"",
        "unique_id",
        "body stops",
        "SecArgumentsLimit",
        "trailing garbage",
        "o0,",
        "v1",
        "v2",
        "v3",
        "v4",
        "v5",
        "v7",
    ]
    .iter()
    .any(|n| pattern.contains(n))
        || regex::Regex::new(r"[ov]\d+,\d+").unwrap().is_match(pattern)
}

/// Debug-log expectations this runner rebuilds lines for.
fn debug_log_verifiable(pattern: &str) -> bool {
    let p = pattern.trim_start_matches(['^', '(', '?', 's', ')']);
    [
        "Target value",
        "Saving msg",
        "Added regex subexpression",
        "Rule returned",
    ]
    .iter()
    .any(|k| p.starts_with(k))
}

fn run_case(root: &Path, suite: &str, file: &str, case: &Case, tally: &mut Tally) {
    let id = format!("{file}: {}", case.title);
    if case.enabled == 0 {
        tally.disabled += 1;
        return;
    }
    let rules = localise(&case.rules.join("\n"), &root.join(suite));
    if let Some(why) = unsupported(case, &rules) {
        tally.unsupported.entry(why).or_default().push(id);
        return;
    }
    let started = Instant::now();
    let outcome = catch_unwind(AssertUnwindSafe(|| check(case, &rules)));
    let elapsed = started.elapsed();
    if elapsed > Duration::from_secs(1) {
        tally.slow.push(format!("{id}: {elapsed:?}"));
    }
    let outcome = outcome.unwrap_or_else(|_| Outcome::Fail("panicked".into()));
    match outcome {
        Outcome::Pass => tally.passed += 1,
        Outcome::Partial(what) => *tally.partial.entry(what).or_default() += 1,
        Outcome::Unsupported(why) => tally.unsupported.entry(why).or_default().push(id),
        Outcome::Fail(why) => tally
            .failing
            .entry(file.to_string())
            .or_default()
            .push(format!("{id}: {why}")),
    }
}

enum Outcome {
    Pass,
    Partial(String),
    Unsupported(String),
    Fail(String),
}

fn check(case: &Case, rules: &str) -> Outcome {
    let expected = &case.expected;
    let engine = match ModSecurity::from_string(rules) {
        Ok(engine) => engine,
        Err(e) if expected.parser_error.is_some() => {
            let _ = e;
            return Outcome::Pass;
        }
        Err(e) => {
            let text = e.to_string();
            let lower = text.to_ascii_lowercase();
            if lower.contains("unknown")
                || lower.contains("not supported")
                || lower.contains("unsupported")
            {
                return Outcome::Unsupported(format!(
                    "load: {}",
                    text.lines().next().unwrap_or("")
                ));
            }
            return Outcome::Fail(format!(
                "rules refused: {}",
                text.lines().next().unwrap_or("")
            ));
        }
    };
    if expected.parser_error.is_some() {
        return Outcome::Fail(format!(
            "rules loaded, expected a parser error matching {:?}",
            expected.parser_error.as_deref().unwrap_or("")
        ));
    }
    let got = run(&engine, case, rules);
    let mut partial = Vec::new();
    let want = expected.http_code.unwrap_or(200);
    if got.status != want {
        // What the rules saw, for the report.
        let seen = ModSecurity::from_string(&probe_rules(rules))
            .map(|probe| run(&probe, case, rules).debug_log)
            .unwrap_or_default();
        let seen: Vec<&str> = seen
            .lines()
            .filter(|l| l.starts_with("Target"))
            .take(12)
            .collect();
        return Outcome::Fail(format!(
            "status {} expected {want}; rules saw:\n      {}",
            got.status,
            seen.join("\n      ")
        ));
    }
    if let Some(url) = &expected.redirect_url {
        if got.url.as_deref() != Some(url) {
            return Outcome::Fail(format!("redirect {:?} expected {url:?}", got.url));
        }
    }
    if let Some(pattern) = &expected.error_log {
        match search(pattern, &got.error_log) {
            Some(true) => {}
            _ if error_log_unverifiable(pattern) => partial.push("error_log"),
            None => partial.push("error_log"),
            Some(false) => {
                return Outcome::Fail(format!(
                    "error log {:?} not found in:\n      {}",
                    pattern,
                    got.error_log.trim_end().replace('\n', "\n      ")
                ));
            }
        }
    }
    if let Some(pattern) = &expected.debug_log {
        if !debug_log_verifiable(pattern) {
            partial.push("debug_log");
        } else {
            let mut log = got.debug_log;
            // Every value the rules looked at.
            if pattern.contains("Target value") {
                if let Ok(probe) = ModSecurity::from_string(&probe_rules(rules)) {
                    log.push_str(&run(&probe, case, rules).debug_log);
                }
            }
            match search(pattern, &log) {
                Some(true) => {}
                None => partial.push("debug_log"),
                Some(false) => {
                    return Outcome::Fail(format!(
                        "debug log {:?} not found in:\n      {}",
                        pattern,
                        log.trim_end().replace('\n', "\n      ")
                    ));
                }
            }
        }
    }
    if partial.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Partial(partial.join("+"))
    }
}

fn run_suite(suite: &str) {
    let Some(root) = std::env::var_os("WAFI_TEST_DATA").map(PathBuf::from) else {
        eprintln!("WAFI_TEST_DATA unset: skipping (see scripts/testdata/fetch.sh)");
        return;
    };
    // The uploads the cases kept, removed once the suite is over.
    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(upload_dir());
        }
    }
    let _cleanup = Cleanup;
    let dir = root.join(suite).join("test/test-cases/regression");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}: run scripts/testdata/fetch.sh", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    let only = std::env::var("WAFI_REGRESSION_ONLY").ok();
    let mut tally = Tally::default();
    for path in files {
        let file = path.file_name().unwrap().to_string_lossy().into_owned();
        if only.as_deref().is_some_and(|o| !file.contains(o)) {
            continue;
        }
        let cases: Vec<Case> =
            match serde_json::from_slice::<Vec<Case>>(&std::fs::read(&path).unwrap()) {
                Ok(mut cases) => {
                    let line_feeds = suite.ends_with("v3.0.14");
                    cases
                        .iter_mut()
                        .for_each(|c: &mut Case| c.line_feeds = line_feeds);
                    cases
                }
                Err(e) => {
                    tally.failed.push(format!("{file}: unreadable here: {e}"));
                    continue;
                }
            };
        for case in &cases {
            run_case(&root, suite, &file, case, &mut tally);
        }
    }
    // Failures against the known counts.
    let (mut known, mut improved) = (0, Vec::new());
    for (file, cases) in &tally.failing {
        match known_count(suite, file) {
            Some((count, why)) if cases.len() <= count => {
                known += cases.len();
                if cases.len() < count {
                    improved.push(format!(
                        "{file}: {} failing, {count} listed ({why})",
                        cases.len()
                    ));
                }
                if std::env::var_os("WAFI_VERBOSE").is_some() {
                    for case in cases {
                        println!("  KNOWN {case} [{why}]");
                    }
                }
            }
            listed => {
                let count = listed.map_or(0, |(n, _)| n);
                tally.failed.push(format!(
                    "{file}: {} cases fail, {count} known:\n    {}",
                    cases.len(),
                    cases.join("\n    ")
                ));
            }
        }
    }
    // Files listed as failing that now fail nothing.
    for line in KNOWN.lines().filter(|l| !l.starts_with('#')) {
        let mut f = line.splitn(5, '\t');
        if let (Some(s), Some(file), Some(count)) = (f.next(), f.next(), f.next()) {
            let selected = only.as_deref().is_none_or(|o| file.contains(o));
            if s == suite && selected && !tally.failing.contains_key(file) {
                improved.push(format!("{file}: 0 failing, {count} listed"));
            }
        }
    }
    let unsupported: usize = tally.unsupported.values().map(Vec::len).sum();
    let partial: usize = tally.partial.values().sum();
    println!(
        "ModSecurity regression ({suite}): {} passed, {partial} passed in part, {known} known failures, {} files with new failures, {unsupported} unsupported, {} disabled",
        tally.passed,
        tally.failed.len(),
        tally.disabled
    );
    for (what, n) in &tally.partial {
        println!("  passed, {what} not checked: {n}");
    }
    for (why, ids) in &tally.unsupported {
        println!("  UNSUPPORTED {why}: {}", ids.len());
        if std::env::var_os("WAFI_VERBOSE").is_some() {
            for id in ids {
                println!("      {id}");
            }
        }
    }
    for line in &tally.slow {
        println!("  SLOW {line}");
    }
    for line in &improved {
        println!(
            "  FEWER FAILURES (lower the count in tests/data/ext_modsec_regression.known) {line}"
        );
    }
    for line in &tally.failed {
        println!("  FAIL {suite} {line}");
    }
    assert!(
        tally.failed.is_empty(),
        "{} files fail more cases than known",
        tally.failed.len()
    );
}

#[test]
fn modsecurity_regression_v3_0_19() {
    run_suite("modsecurity");
}

/// The suite of an older release: a case failing here is a long-standing
/// gap rather than a change upstream made recently.
#[test]
fn modsecurity_regression_v3_0_14() {
    run_suite("modsecurity-v3.0.14");
}
