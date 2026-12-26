//! One engine of the WAF head-to-head (scripts/bench/waf-compare/): loads a
//! rule configuration, checks each fixture's verdict, then times the
//! request lifecycle (connection, URI, headers, phases 1–2 and logging) of
//! each, `reps` times after a warm-up. The libmodsecurity and Coraza
//! harnesses next to run.sh do the same, line for line.
//!
//!   cargo run --release -p wafi-modsec --example waf_compare -- <conf> <fixtures.json> <reps>
//!
//! Prints `check <fixture> <status>` and `time <fixture> <µs per request>`.

use std::hint::black_box;
use std::time::Instant;

use wafi_modsec::{ModSecurity, Transaction};

struct Fixture {
    name: String,
    method: String,
    uri: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn fixtures(path: &str) -> Vec<Fixture> {
    let text = std::fs::read_to_string(path).expect("fixtures");
    let value: serde_json::Value = serde_json::from_str(&text).expect("fixtures JSON");
    let s = |v: &serde_json::Value| v.as_str().expect("a string").to_string();
    value
        .as_array()
        .expect("an array")
        .iter()
        .map(|f| Fixture {
            name: s(&f["name"]),
            method: s(&f["method"]),
            uri: s(&f["uri"]),
            headers: f["headers"]
                .as_array()
                .expect("headers")
                .iter()
                .map(|h| (s(&h[0]), s(&h[1])))
                .collect(),
            body: s(&f["body"]).into_bytes(),
        })
        .collect()
}

fn request(waf: &ModSecurity, f: &Fixture) -> Transaction {
    let mut tx = waf.new_transaction();
    tx.set_client_addr("127.0.0.1", 40000);
    tx.set_server_addr("127.0.0.1", 443);
    tx.process_uri(&f.uri, &f.method, "HTTP/1.1").unwrap();
    for (name, value) in &f.headers {
        tx.add_request_header(name, value).unwrap();
    }
    if !f.body.is_empty() {
        tx.add_request_header("Content-Length", &f.body.len().to_string())
            .unwrap();
    }
    tx.process_request_headers().unwrap();
    if !f.body.is_empty() {
        tx.append_request_body(&f.body).unwrap();
    }
    tx.process_request_body().unwrap();
    tx.process_logging().unwrap();
    tx
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [conf, fixtures_path, reps] = args.as_slice() else {
        panic!("usage: waf_compare <conf> <fixtures.json> <reps>");
    };
    let reps: u32 = reps.parse().expect("reps");
    let waf = ModSecurity::from_file(conf).expect("rules");
    let fixtures = fixtures(fixtures_path);
    for f in &fixtures {
        let status = request(&waf, f).intervention().map_or(0, |i| i.status);
        println!("check {} {status}", f.name);
    }
    for f in &fixtures {
        for _ in 0..reps / 10 + 10 {
            drop(black_box(request(&waf, f)));
        }
        let start = Instant::now();
        for _ in 0..reps {
            drop(black_box(request(&waf, f)));
        }
        println!(
            "time {} {:.2}",
            f.name,
            start.elapsed().as_secs_f64() * 1e6 / f64::from(reps)
        );
    }
}
