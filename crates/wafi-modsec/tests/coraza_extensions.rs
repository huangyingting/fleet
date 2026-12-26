//! Coraza's extensions to SecLang: `SecDataset` with `@pmFromDataset` and
//! `@ipMatchFromDataset`, `@validateNid`, and `@restpath` with `ARGS_PATH`.
//! The cases of Coraza's own engine profiles run in `ext_coraza_engine`;
//! these hold what the engine must keep regardless.

use wafi_modsec::ModSecurity;

/// The rules that matched a GET of `uri` from `ip`.
fn matched(rules: &str, uri: &str, ip: &str) -> Vec<String> {
    let waf = ModSecurity::from_string(rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.set_client_addr(ip, 40000);
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

const DATASETS: &str = "SecRuleEngine On
SecDataset paths `
/admin
# a comment, not an entry
  /wp-login.php

|2f|etc|2f|passwd
`
SecDataset nets `
10.0.0.0/8
192.168.1.7
`
SecRule REQUEST_URI \"@pmFromDataset paths\" \"id:1,phase:1,pass\"
SecRule REMOTE_ADDR \"@ipMatchFromDataset nets\" \"id:2,phase:1,pass\"
SecRule REMOTE_ADDR \"!@ipMatchFromDataset nets\" \"id:3,phase:1,pass\"";

#[test]
fn datasets_are_lists_for_their_operators() {
    assert_eq!(matched(DATASETS, "/ADMIN/x", "10.1.2.3"), ["1", "2"]);
    assert_eq!(
        matched(DATASETS, "/wp-login.php", "192.168.1.7"),
        ["1", "2"]
    );
    // `|hex|` runs are decoded, blanks around an entry trimmed.
    assert_eq!(matched(DATASETS, "/x?f=/etc/passwd", "8.8.8.8"), ["1", "3"]);
    assert_eq!(matched(DATASETS, "/# a comment", "8.8.8.8"), ["3"]);
}

#[test]
fn a_dataset_is_named_before_it_is_used_and_closed() {
    let missing =
        ModSecurity::from_string(r#"SecRule ARGS "@pmFromDataset nope" "id:1,phase:2,pass""#);
    assert!(missing
        .unwrap_err()
        .to_string()
        .contains("dataset \"nope\" not found"));
    let open = ModSecurity::from_string("SecDataset d `\nentry\n");
    assert!(open
        .unwrap_err()
        .to_string()
        .contains("backticks left open"));
    // An entry with a macro is matched as written.
    let waf = "SecDataset d `\n%{tx.x}\n`\nSecRule REQUEST_URI \"@pmFromDataset d\" \"id:1,phase:1,pass\"";
    assert_eq!(matched(waf, "/%25%7Btx.x%7D", "1.1.1.1"), ["1"]);
}

#[test]
fn validate_nid_checks_each_candidate() {
    let rules = r#"SecRule ARGS:rut "@validateNid cl [0-9.]{7,10}-[0-9Kk]" "id:1,phase:1,pass,capture"
SecRule ARGS:ssn "@validateNid us [0-9]{3}-?[0-9]{2}-?[0-9]{4}" "id:2,phase:1,pass""#;
    // 12.345.678-5 is a valid RUT; 12.345.678-4 is not.
    assert_eq!(matched(rules, "/?rut=12.345.678-5", "1.1.1.1"), ["1"]);
    assert!(matched(rules, "/?rut=12.345.678-4", "1.1.1.1").is_empty());
    // An invalid candidate does not hide a valid one after it.
    assert_eq!(
        matched(rules, "/?rut=11.111.111-2+12.345.678-5", "1.1.1.1"),
        ["1"]
    );
    assert_eq!(matched(rules, "/?ssn=219-09-9999", "1.1.1.1"), ["2"]);
    // Area 666, a zero group, one repeated digit, an ascending run.
    for ssn in ["666-12-3456", "219-00-9999", "111-11-1111", "123-45-6789"] {
        assert!(
            matched(rules, &format!("/?ssn={ssn}"), "1.1.1.1").is_empty(),
            "{ssn}"
        );
    }
    assert!(ModSecurity::from_string(r#"SecRule ARGS "@validateNid fr ." "id:1""#).is_err());
}

#[test]
fn restpath_fills_args_path() {
    let rules = r#"SecRuleEngine On
SecRule REQUEST_URI "@restpath /users/{id}/posts/{post}" "id:1,phase:1,pass,nolog"
SecRule ARGS_PATH:id "!@rx ^[0-9]+$" "id:2,phase:1,deny,status:403"
SecRule ARGS_PATH:post "@streq 7" "id:3,phase:1,pass""#;
    assert_eq!(
        matched(rules, "/users/12/posts/7?x=1", "1.1.1.1"),
        ["1", "3"]
    );
    assert_eq!(
        matched(rules, "/users/1'OR'1/posts/2", "1.1.1.1"),
        ["1", "2"]
    );
    // An encoded slash stays in the placeholder.
    assert_eq!(
        matched(rules, "/users/a%2Fb/posts/7", "1.1.1.1"),
        ["1", "2"]
    );
    // Only at the start of the path.
    assert!(matched(rules, "/x/users/1/posts/2", "1.1.1.1").is_empty());
}

/// Path arguments are part of ARGS for the rules after `@restpath` in the
/// same phase, those whose regexes the literal prefilter or the widths of
/// the arguments would pass over included: both were taken before the path
/// arguments existed.
#[test]
fn rules_after_restpath_see_the_path_arguments_in_args() {
    let rules = r#"SecRuleEngine On
SecRule ARGS "@rx ^[0-9]+$" "id:1,phase:1,pass,nolog,t:none,t:lowercase"
SecRule REQUEST_URI "@restpath /api/{name}" "id:2,phase:1,pass,nolog"
SecRule ARGS "@rx (?i)union\s+select" "id:3,phase:1,deny,status:403,t:none,t:lowercase"
SecRule ARGS_NAMES "@streq name" "id:4,phase:1,pass"
SecRule ARGS_COMBINED_SIZE "@gt 20" "id:5,phase:1,pass""#;
    let hits = matched(rules, "/api/1%20UNION%20SELECT%20password?q=1", "1.1.1.1");
    assert_eq!(hits, ["1", "2", "3"]);
    let hits = matched(rules, "/api/0123456789abcdefghij?q=1", "1.1.1.1");
    assert_eq!(hits, ["1", "2", "4", "5"]);
}

/// The statuses and rules of a request: `uri`, and `body` as a urlencoded
/// POST when there is one.
fn run(rules: &str, method: &str, uri: &str, body: &str) -> (Option<u16>, Vec<String>) {
    let waf = ModSecurity::from_string(rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri(uri, method, "HTTP/1.1").unwrap();
    if !body.is_empty() {
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
            .unwrap();
    }
    tx.process_request_headers().unwrap();
    tx.append_request_body(body.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    (
        tx.intervention().map(|i| i.status),
        tx.matched_rules().to_vec(),
    )
}

/// Arguments dropped over SecArgumentsLimit set ARGUMENTS_LIMIT_REACHED;
/// urlencoded body arguments dropped are a body error, which the usual
/// REQBODY_ERROR rule rejects (they would go uninspected).
#[test]
fn dropped_arguments_are_reported() {
    let rules = r#"SecRuleEngine On
SecRequestBodyAccess On
SecArgumentsLimit 2
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:1,phase:2,pass"
SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,deny,status:400""#;
    assert_eq!(run(rules, "GET", "/?a=1&b=2", ""), (None, vec![]));
    assert_eq!(
        run(rules, "GET", "/?a=1&b=2&c=3", ""),
        (None, vec!["1".into()])
    );
    assert_eq!(
        run(rules, "POST", "/", "a=1&b=2&c=3"),
        (Some(400), vec!["1".into(), "200002".into()])
    );
    assert_eq!(run(rules, "POST", "/", "a=1&b=2"), (None, vec![]));
}

#[test]
fn uri_parse_error_flags_targets_go_does_not_read() {
    let rules = r#"SecRule URI_PARSE_ERROR "@eq 1" "id:1,phase:1,pass""#;
    let flagged = |method: &str, uri: &str| !run(rules, method, uri, "").1.is_empty();
    for uri in [
        "/a#b",
        "/a?b#c",
        "/a%zz",
        "/a%4",
        "x:opaque/path",
        "relative",
        "http://h:x/",
    ] {
        assert!(flagged("GET", uri), "{uri}");
    }
    for uri in ["/", "/a%41?q=%zz", "*", "http://h:80/p?q", "http:/p"] {
        assert!(!flagged("GET", uri), "{uri}");
    }
    assert!(!flagged("CONNECT", "shop.example:443"));
    assert!(flagged("CONNECT", ":443"));
}

#[test]
fn request_xml_is_xml_under_its_own_name() {
    let rules = r#"SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "xml" "id:1,phase:1,pass,ctl:requestBodyProcessor=XML"
SecRule REQUEST_XML:/* "@streq attack" "id:2,phase:2,pass,chain"
  SecRule MATCHED_VAR_NAME "@beginsWith REQUEST_XML:""#;
    let waf = ModSecurity::from_string(rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/xml")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(b"<r><a>attack</a></r>").unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2"]);
}

/// The response of a GET of `/`: `content_type` and `body`, and the rules
/// that matched.
fn respond(rules: &str, content_type: &str, body: &str) -> Vec<String> {
    let waf = ModSecurity::from_string(rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.set_response_status(200, "HTTP/1.1");
    tx.add_response_header("Content-Type", content_type)
        .unwrap();
    tx.process_response_headers().unwrap();
    tx.append_response_body(body.as_bytes()).unwrap();
    tx.process_response_body().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn a_json_response_fills_response_args() {
    let rules = r#"SecRuleEngine On
SecResponseBodyAccess On
SecResponseBodyMimeType application/json
SecResponseBodyJsonDepthLimit 3
SecRule RESPONSE_HEADERS:Content-Type "@beginsWith application/json" "id:1,phase:3,pass,ctl:responseBodyProcessor=JSON"
SecRule RES_BODY_PROCESSOR "@streq JSON" "id:2,phase:4,pass"
SecRule RESPONSE_ARGS:json.user.ssn "@rx ^\d{3}-\d{2}-\d{4}$" "id:3,phase:4,pass"
SecRule RES_BODY_ERROR "!@eq 0" "id:4,phase:4,pass""#;
    let ok = r#"{"user":{"ssn":"219-09-9999"}}"#;
    assert_eq!(respond(rules, "application/json", ok), ["1", "2", "3"]);
    // Read up to the error, which is reported.
    let cut = r#"{"user":{"ssn":"219-09-9999"},"#;
    assert_eq!(
        respond(rules, "application/json", cut),
        ["1", "2", "3", "4"]
    );
    // Deeper than SecResponseBodyJsonDepthLimit.
    let deep = r#"{"a":{"b":{"c":{"d":1}}}}"#;
    assert_eq!(respond(rules, "application/json", deep), ["1", "2", "4"]);
    // No processor chosen: nothing read.
    assert!(respond(rules, "text/html", ok).is_empty());
}

#[test]
fn ignored_compilation_errors_drop_the_whole_chain() {
    let rules = r#"SecRuleEngine On
SecIgnoreRuleCompilationErrors On
SecRule REQUEST_URI "@beginsWith /pay" "id:1,phase:1,deny,status:403,chain"
    SecRule ARGS:card "@unknownOperator x" "chain"
        SecRule ARGS:card "@rx ." "setvar:tx.leak=1"
SecRule TX:leak "@eq 1" "id:2,phase:1,pass"
SecRule REQUEST_URI "@beginsWith /pay" id:3,phase:1,pass,chain
    SecRule REQUEST_URI "@rx ." ""
SecRule UNKNOWN_VARIABLE "@rx ." "id:4,phase:1,pass,chain"
SecMarker END
SecRule ARGS "@contains attack" "id:5,phase:1,deny,status:403""#;
    assert_eq!(
        matched(rules, "/pay?card=1", "1.1.1.1"),
        Vec::<String>::new()
    );
    assert_eq!(matched(rules, "/x?q=attack", "1.1.1.1"), ["5"]);
    // Off (the default), a faulty rule fails the load.
    let strict = rules.replace("SecIgnoreRuleCompilationErrors On", "");
    assert!(ModSecurity::from_string(&strict).is_err());
}
