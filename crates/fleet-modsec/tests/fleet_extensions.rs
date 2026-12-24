//! Behaviour Fleet added or changed in its copy of the engine (FLEET.md):
//! REQBODY_PROCESSOR at header time, `ctl:requestBodyProcessor` taking effect
//! at once, `SecRequestBodyVariable` and `SecJsonArgNames`.

use fleet_modsec::ModSecurity;

/// Run one request through `rules`; the IDs that matched.
fn run(rules: &str, content_type: Option<&str>, body: &str) -> Vec<String> {
    let m = ModSecurity::from_string(&format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n{rules}"
    ))
    .expect("rules load");
    let mut tx = m.new_transaction();
    tx.process_uri("/submit", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    if let Some(ct) = content_type {
        tx.add_request_header("Content-Type", ct).unwrap();
    }
    tx.add_request_header("Content-Length", &body.len().to_string())
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

fn has(ids: &[String], id: &str) -> bool {
    ids.iter().any(|i| i == id)
}

#[test]
fn body_processor_is_known_in_phase_one() {
    let rules = r#"
        SecRule REQBODY_PROCESSOR "@streq MULTIPART" "id:1,phase:1,pass,log"
        SecRule REQBODY_PROCESSOR "@streq URLENCODED" "id:2,phase:1,pass,log"
    "#;
    let multipart = run(rules, Some("multipart/form-data; boundary=x"), "--x--\r\n");
    assert!(has(&multipart, "1") && !has(&multipart, "2"));
    let form = run(rules, Some("application/x-www-form-urlencoded"), "a=b");
    assert!(has(&form, "2") && !has(&form, "1"));
    assert!(run(rules, Some("application/json"), "{}").is_empty());
}

#[test]
fn ctl_request_body_processor_is_visible_to_later_rules() {
    let rules = r#"
        SecRule REQUEST_HEADERS:Content-Type "@beginsWith text/json" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
        SecRule REQBODY_PROCESSOR "@streq JSON" "id:2,phase:1,pass,log"
    "#;
    assert!(has(&run(rules, Some("text/json"), "{}"), "2"));
    assert!(!has(&run(rules, Some("text/plain"), "x"), "2"));
}

#[test]
fn request_body_variable_modes() {
    let probe = r#"SecRule REQUEST_BODY "@contains secret" "id:9,phase:2,pass,log""#;
    let force = r#"SecRule REQBODY_PROCESSOR "!@rx (?:URLENCODED|MULTIPART|XML|JSON)" "id:8,phase:1,pass,nolog,ctl:forceRequestBodyVariable=On""#;
    let json = r#"{"k":"secret"}"#;
    // Default (Always): the raw body is visible whatever the processor.
    assert!(has(&run(probe, Some("application/json"), json), "9"));

    let v2 = format!("SecRequestBodyVariable Processor\n{probe}");
    assert!(!has(&run(&v2, Some("application/json"), json), "9"));
    assert!(!has(
        &run(&v2, Some("application/xml"), "<a>secret</a>"),
        "9"
    ));
    assert!(has(
        &run(&v2, Some("application/x-www-form-urlencoded"), "k=secret"),
        "9"
    ));
    assert!(!has(&run(&v2, Some("text/plain"), "secret"), "9"));
    let forced = format!("SecRequestBodyVariable Processor\n{force}\n{probe}");
    assert!(has(&run(&forced, Some("text/plain"), "secret"), "9"));
    // Forcing does not apply when a processor ran (as in v2).
    assert!(!has(&run(&forced, Some("application/json"), json), "9"));
}

#[test]
fn json_argument_names() {
    let body = r#"{"a":{"b":1},"r":["x","y"],"m":[{"c":"z"}]}"#;
    let names = |mode: &str| {
        let rules = format!(
            "{mode}\n\
             SecRule ARGS_NAMES \"@streq json.a.b\" \"id:1,phase:2,pass,log\"\n\
             SecRule ARGS_NAMES \"@streq json.r.1\" \"id:2,phase:2,pass,log\"\n\
             SecRule ARGS_NAMES \"@streq a.b\" \"id:3,phase:2,pass,log\"\n\
             SecRule ARGS_NAMES \"@streq r.r\" \"id:4,phase:2,pass,log\"\n\
             SecRule ARGS_NAMES \"@streq m.m.c\" \"id:5,phase:2,pass,log\"\n\
             SecRule ARGS:r.r \"@streq y\" \"id:6,phase:2,pass,log\""
        );
        let mut ids = run(&rules, Some("application/json"), body);
        ids.sort();
        ids
    };
    assert_eq!(names(""), ["1", "2"]);
    assert_eq!(names("SecJsonArgNames V3"), ["1", "2"]);
    assert_eq!(names("SecJsonArgNames V2"), ["3", "4", "5", "6"]);

    let top =
        "SecJsonArgNames V2\nSecRule ARGS_NAMES \"@streq array.array\" \"id:7,phase:2,pass,log\"";
    assert!(has(&run(top, Some("application/json"), r#"["x"]"#), "7"));
}

#[test]
fn directive_values_are_checked() {
    for bad in ["SecRequestBodyVariable Sometimes", "SecJsonArgNames V4"] {
        assert!(ModSecurity::from_string(bad).is_err(), "{bad}");
    }
    for good in [
        "SecRequestBodyVariable always",
        "SecRequestBodyVariable Processor",
        "SecJsonArgNames v2",
    ] {
        assert!(ModSecurity::from_string(good).is_ok(), "{good}");
    }
}
