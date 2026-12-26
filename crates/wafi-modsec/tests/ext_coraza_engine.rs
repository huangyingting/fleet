//! Coraza v3.9.0's engine test profiles (`testing/engine`, 165 profiles)
//! run through `wafi_modsec`, as Coraza's `testing/coraza_test.go` runs
//! them: for every stage of every test, a new engine with the profile's
//! rules, a transaction with the stage's request (a GET of `/` over
//! HTTP/1.1 from 127.0.0.1:80 unless it says otherwise, a Content-Length
//! for a body) and a 200 response (its headers and body the stage's
//! output ones, `Content-Type: text/html` by default), every phase run.
//!
//! Data: `scripts/testdata/coraza-profiles.sh` dumps the profiles to
//! `<dir>/profiles.json` beside the files they read (`testing/testdata`);
//! the runner reads `$WAFI_TEST_CORAZA` (that directory) and is skipped
//! when it is unset.
//!
//! What is compared:
//! - triggered and not triggered rules: the rules that matched (Coraza
//!   looks for `id "N"` in each matched rule's error log);
//! - the interruption: action (`deny`, `drop` or `redirect`), status and
//!   rule;
//! - `log_contains` / `no_log_contains`: searched in the log lines of this
//!   engine's messages (`RuleMessage::log_line`) and its intervention.
//!
//! Profiles failing already are counted in [`KNOWN`] (a ratchet, as the
//! ModSecurity runners keep): a profile failing more tests than its count
//! fails the run; one failing fewer is printed so the count can come down.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use serde::Deserialize;
use wafi_common::base64;
use wafi_modsec::ModSecurity;

/// Failures already known: per profile, how many tests fail, the severity
/// (`high`, `medium`, `low`, `deviation`) and why
/// (`profile<TAB>count<TAB>severity<TAB>reason`).
const KNOWN: &str = include_str!("data/ext_coraza_engine.known");

fn known(profile: &str) -> Option<(usize, String)> {
    KNOWN
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| {
            let mut f = l.splitn(4, '\t');
            Some((f.next()?, f.next()?, f.next()?, f.next().unwrap_or("")))
        })
        .find(|(p, ..)| *p == profile)
        .and_then(|(_, n, severity, why)| Some((n.parse().ok()?, format!("{severity}: {why}"))))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Profile {
    rules: String,
    meta: Meta,
    tests: Option<Vec<Test>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Meta {
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Test {
    title: String,
    stages: Option<Vec<Stage>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Stage {
    stage: SubStage,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SubStage {
    input: Input,
    output: Output,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
struct Input {
    dest_addr: String,
    port: u16,
    method: String,
    #[serde(rename = "URI")]
    uri: String,
    version: String,
    data: String,
    headers: Option<BTreeMap<String, String>>,
    raw_request: Option<String>,
    encoded_request: String,
    stop_magic: bool,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
struct Output {
    headers: Option<BTreeMap<String, String>>,
    data: Option<serde_json::Value>,
    log_contains: String,
    no_log_contains: String,
    triggered_rules: Option<Vec<i64>>,
    non_triggered_rules: Option<Vec<i64>>,
    interruption: Option<Interruption>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "PascalCase", default)]
struct Interruption {
    #[serde(rename = "RuleID")]
    rule_id: i64,
    action: String,
    status: u16,
}

/// Coraza's `bodyToString`: a string as it is, a list of lines each ended
/// by CRLF and one CRLF more.
fn body_text(data: &serde_json::Value) -> String {
    match data {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(lines) => {
            let mut out = String::new();
            for line in lines {
                out.push_str(line.as_str().unwrap_or(""));
                out.push_str("\r\n");
            }
            out + "\r\n"
        }
        _ => String::new(),
    }
}

/// The request a stage sends.
struct Request {
    method: String,
    uri: String,
    protocol: String,
    headers: Vec<(String, String)>,
    body: String,
}

/// A request as Coraza's `SetRawRequest` reads one (the body `None` when
/// there is no blank line).
fn raw_request(raw: &str) -> Option<(Request, Option<String>)> {
    let mut lines: Vec<&str> = raw.split("\r\n").collect();
    if lines.len() < 2 {
        lines = raw.split('\n').collect();
        if lines.len() < 2 {
            return None;
        }
    }
    let request_line: Vec<&str> = lines[0].split(' ').collect();
    let [method, uri, protocol] = request_line[..] else {
        return None;
    };
    let mut headers = Vec::new();
    let mut i = 1;
    while i < lines.len() && !lines[i].is_empty() {
        let (name, value) = lines[i].split_once(':')?;
        headers.push((name.trim().to_owned(), value.trim().to_owned()));
        i += 1;
    }
    let body = (i < lines.len()).then(|| lines[i + 1..].join("\r\n"));
    let request = Request {
        method: method.into(),
        uri: uri.into(),
        protocol: protocol.into(),
        headers,
        body: String::new(),
    };
    Some((request, body))
}

fn request(input: &Input) -> Result<Request, String> {
    let mut req = Request {
        method: if input.method.is_empty() {
            "GET".into()
        } else {
            input.method.clone()
        },
        uri: if input.uri.is_empty() {
            "/".into()
        } else {
            input.uri.clone()
        },
        protocol: if input.version.is_empty() {
            "HTTP/1.1".into()
        } else {
            input.version.clone()
        },
        headers: input
            .headers
            .iter()
            .flatten()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        body: String::new(),
    };
    let set_body = |req: &mut Request, body: String| {
        if body.is_empty() {
            return;
        }
        if !input.stop_magic {
            // A map: "content-length" replaces only that exact key.
            req.headers.retain(|(k, _)| k != "content-length");
            req.headers
                .push(("content-length".into(), body.len().to_string()));
        }
        req.body = body;
    };
    let raw = if !input.encoded_request.is_empty() {
        Some(
            base64::decode(&input.encoded_request)
                .map_err(|e| format!("encoded request: {e:?}"))?,
        )
    } else {
        // []byte is base64 in Go's JSON.
        input
            .raw_request
            .as_ref()
            .map(|r| base64::decode(r).unwrap_or_else(|_| r.clone().into_bytes()))
    };
    if let Some(raw) = raw.filter(|r| !r.is_empty()) {
        let raw = String::from_utf8_lossy(&raw).into_owned();
        let (parsed, body) = raw_request(&raw).ok_or("invalid raw request")?;
        req = parsed;
        if let Some(body) = body {
            set_body(&mut req, body);
        }
    }
    set_body(&mut req, input.data.clone());
    Ok(req)
}

enum Outcome {
    Pass,
    Fail(String),
}

fn run_stage(dir: &Path, rules: &str, stage: &SubStage) -> Outcome {
    // The rules read their files beside them, as Coraza's root FS has it.
    let conf = dir.join(".wafi-profile.conf");
    std::fs::write(&conf, rules).expect("write the profile's rules");
    let engine = ModSecurity::from_file(&conf.to_string_lossy());
    let _ = std::fs::remove_file(&conf);
    let engine = match engine {
        Ok(engine) => engine,
        Err(e) => {
            return Outcome::Fail(format!(
                "rules refused: {}",
                e.to_string().lines().next().unwrap_or("")
            ))
        }
    };
    let req = match request(&stage.input) {
        Ok(req) => req,
        Err(e) => return Outcome::Fail(e),
    };
    let mut tx = engine.new_transaction();
    tx.set_client_addr("127.0.0.1", 80);
    tx.set_server_addr(&stage.input.dest_addr, stage.input.port);
    let _ = tx.process_uri(&req.uri, &req.method, &req.protocol);
    for (name, value) in &req.headers {
        let _ = tx.add_request_header(name, value);
    }
    let _ = tx.process_request_headers();
    if !req.body.is_empty() {
        let _ = tx.append_request_body(req.body.as_bytes());
    }
    let _ = tx.process_request_body();
    tx.set_response_status(200, "HTTP/1.1");
    let response_headers =
        stage.output.headers.clone().unwrap_or_else(|| {
            BTreeMap::from([("Content-Type".to_owned(), "text/html".to_owned())])
        });
    for (name, value) in &response_headers {
        let _ = tx.add_response_header(name, value);
    }
    let _ = tx.process_response_headers();
    if let Some(body) = stage
        .output
        .data
        .as_ref()
        .map(body_text)
        .filter(|b| !b.is_empty())
    {
        let _ = tx.append_response_body(body.as_bytes());
    }
    let _ = tx.process_response_body();
    let _ = tx.process_logging();

    let matched: Vec<i64> = tx
        .matched_rules()
        .iter()
        .filter_map(|id| id.parse().ok())
        .collect();
    let mut log = String::new();
    for m in tx.messages() {
        let _ = writeln!(log, "{}", m.log_line());
    }
    if let Some(log_line) = tx.intervention().and_then(|i| i.log.clone()) {
        let _ = writeln!(log, "{log_line}");
    }
    let out = &stage.output;
    let mut errors = Vec::new();
    for id in out.triggered_rules.iter().flatten() {
        if !matched.contains(id) {
            errors.push(format!("rule {id} not triggered"));
        }
    }
    for id in out.non_triggered_rules.iter().flatten() {
        if matched.contains(id) {
            errors.push(format!("rule {id} triggered"));
        }
    }
    if !out.log_contains.is_empty() && !log.contains(&out.log_contains) {
        errors.push(format!("log lacks {:?}", out.log_contains));
    }
    if !out.no_log_contains.is_empty() && log.contains(&out.no_log_contains) {
        errors.push(format!("log has {:?}", out.no_log_contains));
    }
    match (&out.interruption, tx.intervention()) {
        (None, Some(i)) => errors.push(format!("interrupted ({}) by {:?}", i.status, i.rule_ids)),
        (Some(_), None) => errors.push("not interrupted".into()),
        (Some(want), Some(got)) => {
            let action = if got.drop_connection {
                "drop"
            } else if got.url.is_some() {
                "redirect"
            } else {
                "deny"
            };
            if want.action != action {
                errors.push(format!("action {action}, not {}", want.action));
            }
            if want.status != 0 && want.status != got.status {
                errors.push(format!("status {}, not {}", got.status, want.status));
            }
            if want.rule_id != 0 && !got.rule_ids.iter().any(|id| id.parse() == Ok(want.rule_id)) {
                errors.push(format!("rule {:?}, not {}", got.rule_ids, want.rule_id));
            }
        }
        (None, None) => {}
    }
    if errors.is_empty() {
        Outcome::Pass
    } else {
        Outcome::Fail(format!("{} (matched {matched:?})", errors.join("; ")))
    }
}

#[test]
fn coraza_engine_profiles_v3_9_0() {
    // Opt-in: the profiles are dumped with Go (scripts/testdata/coraza-profiles.sh).
    let Some(root) = std::env::var_os("WAFI_TEST_CORAZA") else {
        eprintln!("WAFI_TEST_CORAZA unset: skipping (see scripts/testdata/coraza-profiles.sh)");
        return;
    };
    let root = Path::new(&root).to_path_buf();
    let text = std::fs::read_to_string(root.join("profiles.json")).unwrap_or_else(|e| {
        panic!(
            "{}: {e}: run scripts/testdata/coraza-profiles.sh",
            root.display()
        )
    });
    let profiles: Vec<Profile> = serde_json::from_str(&text).expect("profiles.json");
    let dir = root.join("testdata");
    let verbose = std::env::var_os("WAFI_VERBOSE").is_some();
    let (mut passed, mut failed) = (0usize, 0usize);
    let mut regressions = Vec::new();
    let mut fewer = Vec::new();
    for profile in &profiles {
        let mut failures = Vec::new();
        for test in profile.tests.iter().flatten() {
            for (n, stage) in test.stages.iter().flatten().enumerate() {
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    run_stage(&dir, &profile.rules, &stage.stage)
                }))
                .unwrap_or_else(|_| Outcome::Fail("panicked".into()));
                match outcome {
                    Outcome::Pass => passed += 1,
                    Outcome::Fail(why) => {
                        failed += 1;
                        failures.push(format!("{} [{n}]: {why}", test.title));
                    }
                }
            }
        }
        let name = &profile.meta.name;
        let allowed = known(name);
        let count = failures.len();
        match &allowed {
            Some((n, _)) if count < *n => fewer.push(format!("{name}: {count} < {n}")),
            _ => {}
        }
        if count > allowed.as_ref().map_or(0, |(n, _)| *n) {
            regressions.push(format!(
                "{name}: {count} failing\n    {}",
                failures.join("\n    ")
            ));
        } else if verbose && count > 0 {
            println!(
                "  KNOWN {name} [{}]\n    {}",
                allowed.unwrap().1,
                failures.join("\n    ")
            );
        }
    }
    println!(
        "Coraza engine profiles: {} profiles, {passed} stages passed, {failed} failed",
        profiles.len()
    );
    for f in &fewer {
        println!("FEWER FAILURES {f}: lower the count in ext_coraza_engine.known");
    }
    assert!(
        regressions.is_empty(),
        "unexpected failures:\n{}",
        regressions.join("\n")
    );
}
