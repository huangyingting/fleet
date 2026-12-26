//! Request bodies and values built to exhaust the WAF: nesting (JSON,
//! XML, multipart parts), hostile shapes for libinjection and the
//! transformations; each processed on a thread with tokio's 2 MiB stack
//! (no stack overflow, which would abort the gateway), in time that grows
//! linearly with the input (values of 100 and 400 KB, bodies of 1 and
//! 4 MB: at most 10× the time for 4× the input; quadratic is 16×).

use std::time::{Duration, Instant};

use wafi_modsec::libinjection::{sqli, xss};
use wafi_modsec::transformations::create_transformation;
use wafi_modsec::ModSecurity;

const RULES: &str = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 134217728
SecRequestBodyNoFilesLimit 134217728
SecRule REQUEST_HEADERS:Content-Type "@rx ^application/json" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "@rx ^(?:application|text)/xml" "id:2,phase:1,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule ARGS|ARGS_NAMES|XML:/* "@detectSQLi" "id:3,phase:2,pass,log,t:none,t:urlDecodeUni,t:htmlEntityDecode,t:lowercase"
SecRule ARGS|XML:/* "@detectXSS" "id:4,phase:2,pass,log,t:none,t:jsDecode,t:cssDecode"
SecRule REQBODY_ERROR "!@eq 0" "id:5,phase:2,pass,nolog"
"#;

/// `f` on a 2 MiB stack; its time.
fn on_small_stack(f: impl FnOnce() + Send + 'static) -> Duration {
    let started = Instant::now();
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .expect("panicked or overflowed its stack");
    started.elapsed()
}

fn engine() -> &'static ModSecurity {
    static E: std::sync::OnceLock<ModSecurity> = std::sync::OnceLock::new();
    E.get_or_init(|| ModSecurity::from_string(RULES).unwrap())
}

/// A request with `body` of `content_type` through the rules.
fn request(content_type: &'static str, body: Vec<u8>) -> Duration {
    on_small_stack(move || {
        let mut tx = engine().new_transaction();
        tx.process_uri("/api", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Host", "example.com").unwrap();
        tx.add_request_header("Content-Type", content_type).unwrap();
        tx.process_request_headers().unwrap();
        let _ = tx.append_request_body(&body);
        let _ = tx.process_request_body();
    })
}

#[test]
fn deeply_nested_bodies_do_not_overflow_the_stack() {
    for n in [1_000usize, 100_000] {
        request(
            "application/json",
            ("[".repeat(n) + &"]".repeat(n)).into_bytes(),
        );
        request(
            "application/json",
            ("{\"a\":".repeat(n) + "1" + &"}".repeat(n)).into_bytes(),
        );
        request(
            "application/xml",
            ("<a>".repeat(n) + &"</a>".repeat(n)).into_bytes(),
        );
        request(
            "application/xml",
            format!("<r>{}</r>", "<a x=\"1\">".repeat(n)).into_bytes(),
        );
        let mut multipart = String::new();
        for i in 0..n.min(20_000) {
            multipart += &format!(
                "--B\r\nContent-Disposition: form-data; name=\"f{i}\"\r\nContent-Type: multipart/mixed; boundary=B{i}\r\n\r\n--B{i}\r\n"
            );
        }
        multipart += "--B--\r\n";
        request("multipart/form-data; boundary=B", multipart.into_bytes());
    }
}

/// The time of `f` on inputs of 100 and 400 KB built by `make`: the least
/// of five runs each, and the growth per 4× of input.
fn growth(make: &dyn Fn(usize) -> String, f: &dyn Fn(&str)) -> (Vec<Duration>, f64) {
    let measure = || {
        // (Smaller unoptimized: the same growth, in less time.)
        let sizes = if cfg!(debug_assertions) {
            [25_000usize, 100_000]
        } else {
            [100_000, 400_000]
        };
        let times: Vec<Duration> = sizes
            .iter()
            .map(|&n| {
                let input = make(n);
                (0..5)
                    .map(|_| {
                        let started = Instant::now();
                        f(&input);
                        started.elapsed()
                    })
                    .min()
                    .unwrap()
            })
            .collect();
        // Four times the input: about four times the time, at most
        // ten (quadratic is sixteen; caches bend
        // the curve past eight). Under 50 µs the clock's grain
        // rules.
        let ratio = times[1].as_secs_f64() / times[0].as_secs_f64().max(50e-6);
        (times, ratio)
    };
    // A loaded machine bends single measurements: a case is slow only if
    // it is slow three times.
    let mut best = measure();
    for _ in 0..2 {
        if best.1 <= 10.0 {
            break;
        }
        let again = measure();
        if again.1 < best.1 {
            best = again;
        }
    }
    best
}

/// What makes an input of a given size.
type Make = Box<dyn Fn(usize) -> String>;

/// Shapes of request values that make naive scanners quadratic.
fn shapes() -> Vec<(&'static str, Make)> {
    let fill = |unit: &'static str| -> Make {
        Box::new(move |n| unit.repeat(n / unit.len().max(1) + 1)[..n].to_string())
    };
    vec![
        ("parentheses", fill("(")),
        ("quotes", fill("'\"`")),
        ("comment opens", fill("/*")),
        ("comment mixes", fill("/*--#*/")),
        ("backslashes", fill("\\")),
        ("percents", fill("%")),
        ("unicode escapes", fill("%u00")),
        ("entities", fill("&#")),
        ("named entities", fill("&lt")),
        ("tags", fill("<a ")),
        ("attributes", fill(" onx=")),
        ("path segments", fill("/../")),
        ("dots", fill(".")),
        ("whitespace", fill(" \t")),
        ("words", fill("select union ")),
        ("digits", fill("1")),
        ("hex", fill("0x")),
        ("semicolons", fill(";")),
        ("carets", fill("^")),
    ]
}

#[test]
fn transformations_and_detectors_grow_linearly() {
    let names = [
        "urlDecode",
        "urlDecodeUni",
        "base64Decode",
        "base64DecodeExt",
        "hexDecode",
        "htmlEntityDecode",
        "jsDecode",
        "cssDecode",
        "urlEncode",
        "lowercase",
        "compressWhitespace",
        "removeWhitespace",
        "normalizePath",
        "normalizePathWin",
        "removeComments",
        "replaceComments",
        "cmdLine",
        "removeCommentsChar",
        "sqlHexDecode",
        "utf8toUnicode",
        "escapeSeqDecode",
        "trim",
    ];
    let mut slow = Vec::new();
    for (shape, make) in shapes() {
        for name in names {
            let t = create_transformation(name).unwrap();
            let (times, ratio) = growth(&*make, &|s| {
                t.transform(s);
            });
            if ratio > 10.0 {
                slow.push(format!("{name} on {shape}: {times:?} (x{ratio:.0} per 4x)"));
            }
        }
        let (times, ratio) = growth(&*make, &|s| {
            sqli::is_sqli(s);
        });
        if ratio > 10.0 {
            slow.push(format!(
                "detectSQLi on {shape}: {times:?} (x{ratio:.1} per 4x)"
            ));
        }
        let (times, ratio) = growth(&*make, &|s| {
            xss::is_xss(s);
        });
        if ratio > 10.0 {
            slow.push(format!(
                "detectXSS on {shape}: {times:?} (x{ratio:.1} per 4x)"
            ));
        }
    }
    assert!(
        slow.is_empty(),
        "grows faster than linearly:\n{}",
        slow.join("\n")
    );
}

#[test]
fn bodies_grow_linearly() {
    let bodies: Vec<(&'static str, &'static str, Make)> = vec![
        (
            "form",
            "application/x-www-form-urlencoded",
            Box::new(|n| "a=1&".repeat(n / 4)),
        ),
        (
            "json",
            "application/json",
            Box::new(|n| format!("[{}1]", "\"x\",".repeat(n / 4))),
        ),
        (
            "json keys",
            "application/json",
            Box::new(|n| {
                format!(
                    "{{{}\"z\":1}}",
                    (0..n / 8)
                        .map(|i| format!("\"k{i}\":1,"))
                        .collect::<String>()
                )
            }),
        ),
        (
            "xml",
            "application/xml",
            Box::new(|n| format!("<r>{}</r>", "<a>x</a>".repeat(n / 8))),
        ),
        (
            "xml attributes",
            "application/xml",
            Box::new(|n| {
                format!(
                    "<r {}/>",
                    (0..n / 8)
                        .map(|i| format!("a{i}=\"\" "))
                        .collect::<String>()
                )
            }),
        ),
        (
            "multipart",
            "multipart/form-data; boundary=B",
            Box::new(|n| {
                (0..n / 64)
                    .map(|i| {
                        format!("--B\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nv\r\n")
                    })
                    .collect::<String>()
                    + "--B--\r\n"
            }),
        ),
        (
            "multipart boundaries",
            "multipart/form-data; boundary=B",
            Box::new(|n| {
                format!(
                    "--B\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n{}\r\n--B--\r\n",
                    "\r\n--".repeat(n / 4)
                )
            }),
        ),
    ];
    let mut slow = Vec::new();
    for (name, content_type, make) in bodies {
        // 1 MB and 4 MB (below, allocation and cache effects bend the
        // curve): four times the body, at most ten times the time
        // (quadratic is sixteen).
        let sizes = if cfg!(debug_assertions) {
            [250_000usize, 1_000_000]
        } else {
            [1_000_000, 4_000_000]
        };
        let times: Vec<Duration> = sizes
            .iter()
            .map(|&n| {
                (0..3)
                    .map(|_| request(content_type, make(n).into_bytes()))
                    .min()
                    .unwrap()
            })
            .collect();
        let ratio = times[1].as_secs_f64() / times[0].as_secs_f64().max(1e-3);
        if ratio > 10.0 {
            slow.push(format!("{name}: {times:?} (x{ratio:.1} per 4x)"));
        }
    }
    assert!(
        slow.is_empty(),
        "grows faster than linearly:\n{}",
        slow.join("\n")
    );
}

#[test]
fn pass7_wave7a4_7a5_media_type_essence_and_no_files_limit() {
    // 1. Leading whitespace in Content-Type still selects URLENCODED and enforces NoFilesLimit.
    let engine = ModSecurity::from_string(
        r#"
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRequestBodyLimit 1048576
        SecRequestBodyNoFilesLimit 32
        SecRule REQBODY_PROCESSOR "^URLENCODED$" "id:1001,phase:1,pass,log"
        SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,deny,status:413"
        "#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/submit", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header(
        "Content-Type",
        "  application/x-www-form-urlencoded ; charset=utf-8",
    )
    .unwrap();
    tx.process_request_headers().unwrap();
    assert!(
        tx.matched_rules().iter().any(|r| r == "1001"),
        "leading-whitespace form Content-Type must set REQBODY_PROCESSOR=URLENCODED"
    );
    tx.append_request_body(&[b'a'; 64]).unwrap();
    tx.process_request_body().unwrap();
    let blocked = tx
        .intervention()
        .expect("must reject oversized form body via REQBODY_ERROR");
    assert_eq!(blocked.status, 413);

    // 2. Spoofed parameter values must not trigger wrong body processor (JSON or MULTIPART).
    let engine2 = ModSecurity::from_string(
        r#"
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRule REQBODY_PROCESSOR "^JSON$" "id:1002,phase:1,pass,log"
        SecRule REQBODY_ERROR "!@eq 0" "id:1003,phase:2,deny,status:400"
        SecRule ARGS_POST:json.q "^evil$" "id:1005,phase:2,deny,status:403"
        "#,
    )
    .unwrap();
    let mut tx2 = engine2.new_transaction();
    tx2.process_uri("/text", "POST", "HTTP/1.1").unwrap();
    tx2.add_request_header("Content-Type", "text/plain; note=application/json")
        .unwrap();
    tx2.process_request_headers().unwrap();
    assert!(
        !tx2.matched_rules().iter().any(|r| r == "1002"),
        "parameter value containing application/json must not set REQBODY_PROCESSOR=JSON"
    );
    tx2.append_request_body(b"plain text not json {{{").unwrap();
    tx2.process_request_body().unwrap();
    assert!(
        !tx2.has_intervention(),
        "parameter value containing application/json must not invoke JSON parser"
    );

    let mut tx2b = engine2.new_transaction();
    tx2b.process_uri("/json", "POST", "HTTP/1.1").unwrap();
    tx2b.add_request_header(
        "Content-Type",
        "application/json; note=\"multipart/form-data\"",
    )
    .unwrap();
    tx2b.process_request_headers().unwrap();
    tx2b.append_request_body(br#"{"q":"evil"}"#).unwrap();
    tx2b.process_request_body().unwrap();
    assert_eq!(
        tx2b.intervention().map(|i| i.status),
        Some(403),
        "application/json with quoted multipart parameter must still parse JSON and inspect ARGS_POST"
    );

    let mut tx2c = engine2.new_transaction();
    tx2c.process_uri("/json", "POST", "HTTP/1.1").unwrap();
    tx2c.add_request_header("Content-Type", "application/json; note=multipart/form-data")
        .unwrap();
    tx2c.process_request_headers().unwrap();
    tx2c.append_request_body(br#"{"q":"evil"}"#).unwrap();
    tx2c.process_request_body().unwrap();
    assert_eq!(
        tx2c.intervention().map(|i| i.status),
        Some(400),
        "application/json with malformed unquoted non-token parameter must fail closed via REQBODY_ERROR"
    );

    // 3. Phase-1 ctl:requestBodyProcessor=URLENCODED on text/plain enforces NoFilesLimit.
    let engine3 = ModSecurity::from_string(
        r#"
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRequestBodyLimit 1048576
        SecRequestBodyNoFilesLimit 32
        SecRule REQUEST_HEADERS:Content-Type "^text/plain" "id:1004,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED"
        SecRule REQBODY_ERROR "!@eq 0" "id:200003,phase:2,deny,status:413"
        "#,
    )
    .unwrap();
    let mut tx3 = engine3.new_transaction();
    tx3.process_uri("/ctl", "POST", "HTTP/1.1").unwrap();
    tx3.add_request_header("Content-Type", "text/plain")
        .unwrap();
    tx3.process_request_headers().unwrap();
    tx3.append_request_body(&[b'x'; 64]).unwrap();
    tx3.process_request_body().unwrap();
    let blocked3 = tx3
        .intervention()
        .expect("ctl URLENCODED must enforce SecRequestBodyNoFilesLimit");
    assert_eq!(blocked3.status, 413);
}
