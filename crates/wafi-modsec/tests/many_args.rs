//! Requests with many parameters, all with distinct names or all with
//! one name, or with long names alike but for their ends: the engine's
//! work grows linearly with them (keyed hashing, no lists searched per
//! parameter), so a client cannot make a request cost quadratic time.

use std::time::{Duration, Instant};

use wafi_modsec::ModSecurity;

const RULES: &str = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "application/x-www-form-urlencoded" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED"
SecRule ARGS_NAMES "@rx ^zz_never$" "id:2,phase:2,deny,status:403"
SecRule ARGS "@contains never-there" "id:3,phase:2,deny,status:403,t:none,t:urlDecodeUni,t:lowercase"
SecRule &ARGS "@gt 1000000" "id:4,phase:2,deny,status:403"
"#;

/// How a parameter of a shape is written, by its number.
type Parameter = Box<dyn Fn(usize) -> String>;

/// The time of one request whose body is `body`.
fn time(engine: &ModSecurity, body: &str) -> Duration {
    let started = Instant::now();
    let mut tx = engine.new_transaction();
    tx.process_uri("/form", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    assert!(tx.intervention().is_none());
    started.elapsed()
}

/// The least of three runs (the machine's noise is all upward).
fn best(engine: &ModSecurity, body: &str) -> Duration {
    (0..3).map(|_| time(engine, body)).min().unwrap()
}

#[test]
fn many_parameters_take_linear_time() {
    let engine = ModSecurity::from_string(RULES).unwrap();
    let prefix = "p".repeat(200);
    let shapes: [(&str, Parameter); 3] = [
        ("distinct", Box::new(|i| format!("a{i}=v{i}"))),
        ("one name", Box::new(|i| format!("same=v{i}"))),
        ("long, alike", Box::new(move |i| format!("{prefix}{i}=v"))),
    ];
    for (name, param) in shapes {
        let body = |n: usize| (0..n).map(&param).collect::<Vec<_>>().join("&");
        let (small, large) = (body(5_000), body(20_000));
        let (t1, t4) = (best(&engine, &small), best(&engine, &large));
        // Four times the parameters: about four times the time (linear),
        // not sixteen (quadratic). Below a millisecond, noise rules.
        let ratio = t4.as_secs_f64() / t1.as_secs_f64().max(1e-3);
        assert!(
            ratio < 8.0,
            "{name}: {t1:?} for 5,000, {t4:?} for 20,000 (x{ratio:.1})"
        );
    }
}
