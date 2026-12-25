//! zentinel-modsec CLI tool.

use std::path::PathBuf;
use tracing::info;
use wafi_common::cli::{Arg, Command};
use wafi_modsec::{Intervention, ModSecurity, Result};

fn command() -> Command {
    let rules = |help| Arg::option("rules").short('r').required().help(help);
    Command::new("wafi-modsec")
        .about(env!("CARGO_PKG_DESCRIPTION"))
        .version(env!("CARGO_PKG_VERSION"))
        .arg(
            Arg::count("verbose")
                .short('v')
                .help("Increase logging verbosity"),
        )
        .subcommand(
            Command::new("check")
                .about("Check if rules parse correctly")
                .arg(rules("Path to rules file or directory")),
        )
        .subcommand(
            Command::new("test")
                .about("Test a request against rules")
                .arg(rules("Path to rules file"))
                .arg(Arg::option("uri").short('u').required().help("Request URI"))
                .arg(
                    Arg::option("method")
                        .short('m')
                        .default("GET")
                        .help("Request method"),
                )
                .arg(
                    Arg::option("header")
                        .short('H')
                        .multiple()
                        .help("Request headers (format: \"Name: Value\")"),
                )
                .arg(Arg::option("body").short('b').help("Request body")),
        )
        .subcommand(
            Command::new("dump")
                .about("Print parsed rules")
                .arg(rules("Path to rules file")),
        )
}

fn main() -> Result<()> {
    let matches = command().parse();

    // Setup logging
    let filter = match matches.count("verbose") {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let (name, m) = matches.subcommand().expect("a subcommand is required");
    let rules: PathBuf = m.required("rules");
    match name {
        "check" => check_rules(&rules),
        "test" => {
            let (uri, method): (String, String) = (m.required("uri"), m.required("method"));
            let headers: Vec<String> = m.values("header").unwrap_or_default();
            let body: Option<String> = m.get("body");
            test_request(&rules, &uri, &method, &headers, body.as_deref())
        }
        _ => dump_rules(&rules),
    }
}

fn check_rules(path: &PathBuf) -> Result<()> {
    info!("Checking rules from {:?}", path);

    let path_str = path.to_string_lossy();
    let modsec = ModSecurity::from_file(&path_str)?;

    println!("Successfully parsed {} rules", modsec.rule_count());
    Ok(())
}

fn test_request(
    rules_path: &PathBuf,
    uri: &str,
    method: &str,
    headers: &[String],
    body: Option<&str>,
) -> Result<()> {
    info!("Testing request against rules from {:?}", rules_path);

    let path_str = rules_path.to_string_lossy();
    let modsec = ModSecurity::from_file(&path_str)?;
    let mut tx = modsec.new_transaction();

    // Process URI
    tx.process_uri(uri, method, "HTTP/1.1")?;

    // Add headers
    for header in headers {
        if let Some((name, value)) = header.split_once(':') {
            tx.add_request_header(name.trim(), value.trim())?;
        }
    }

    // Process request headers
    tx.process_request_headers()?;

    // Check for intervention after phase 1
    if let Some(intervention) = tx.intervention() {
        print_blocked(1, intervention);
        return Ok(());
    }

    // Phase 2 runs for a request without a body too, as a ModSecurity v3
    // connector calls processRequestBody for every request: its rules also
    // read the method, the query string and the headers.
    if let Some(body_data) = body {
        tx.append_request_body(body_data.as_bytes())?;
    }
    tx.process_request_body()?;

    if let Some(intervention) = tx.intervention() {
        print_blocked(2, intervention);
        return Ok(());
    }

    println!("ALLOWED");
    println!("  Matched rules: {:?}", tx.matched_rules());
    println!("  Anomaly score: {}", tx.anomaly_score());

    Ok(())
}

fn print_blocked(phase: u8, intervention: &Intervention) {
    println!("BLOCKED (Phase {phase})");
    println!("  Status: {}", intervention.status);
    println!("  Rules: {:?}", intervention.rule_ids);
    if let Some(ref log) = intervention.log {
        println!("  Message: {}", log);
    }
}

fn dump_rules(path: &PathBuf) -> Result<()> {
    info!("Dumping rules from {:?}", path);

    let path_str = path.to_string_lossy();
    let modsec = ModSecurity::from_file(&path_str)?;

    println!("Total rules: {}", modsec.rule_count());
    println!("\nRules by phase:");

    for phase_num in 1..=5 {
        if let Some(phase) = wafi_modsec::engine::phase::Phase::from_number(phase_num) {
            let rules = modsec.ruleset().rules_for_phase(phase);
            if !rules.is_empty() {
                println!("\n  Phase {} ({}):", phase_num, phase.name());
                for rule in rules {
                    let id = rule.id.as_deref().unwrap_or("no-id");
                    println!("    - Rule {}", id);
                }
            }
        }
    }

    Ok(())
}
