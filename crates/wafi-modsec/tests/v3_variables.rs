//! Variables ModSecurity v3.0.19 (and Coraza) give that this engine did not:
//! HIGHEST_SEVERITY, RULE and `%{rule.*}`, ENV with `setenv`, REMOTE_USER,
//! URLENCODED_ERROR, STATUS / STATUS_LINE / RESPONSE_PROTOCOL /
//! RESPONSE_CONTENT_LENGTH, MODSEC_BUILD and MSC_PCRE_*. ENV holds only
//! what `setenv` set: the process environment is not exposed.

use wafi_modsec::ModSecurity;

fn status(rules: &str, uri: &str, headers: &[(&str, &str)]) -> Option<u16> {
    let waf = ModSecurity::from_string(&format!("SecRuleEngine On\n{rules}")).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    for (name, value) in headers {
        tx.add_request_header(name, value).unwrap();
    }
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.intervention().map(|i| i.status)
}

#[test]
fn highest_severity_is_the_most_severe_match_so_far() {
    let rules = r#"
SecRule HIGHEST_SEVERITY "@eq 255" "id:1,phase:1,pass,nolog,setvar:tx.before=1"
SecAction "id:2,phase:1,pass,nolog,severity:WARNING"
SecAction "id:3,phase:1,pass,nolog,severity:CRITICAL"
SecAction "id:4,phase:1,pass,nolog,severity:NOTICE"
SecRule TX:before "@eq 1" "id:5,phase:1,chain,deny,status:403"
    SecRule HIGHEST_SEVERITY "@eq 2""#;
    assert_eq!(status(rules, "/", &[]), Some(403));
}

#[test]
fn rule_macros_name_the_running_rule() {
    let rules = r#"
SecAction "id:7,phase:1,pass,nolog,rev:3,severity:4,msg:'id %{rule.id}',setvar:'tx.seen=%{rule.id}/%{rule.rev}/%{rule.severity}/%{rule.msg}'"
SecRule TX:seen "@streq 7/3/4/id 7" "id:8,phase:1,deny,status:403""#;
    assert_eq!(status(rules, "/", &[]), Some(403));
    // A rule's msg naming rule.msg does not recurse.
    let rules = r#"
SecAction "id:9,phase:1,pass,nolog,msg:'a %{rule.msg}',setvar:'tx.m=%{rule.msg}'"
SecRule TX:m "@rx ^a a %\\{rule\\.msg\\}$" "id:10,phase:1,deny,status:403""#;
    assert_eq!(status(rules, "/", &[]), Some(403));
}

#[test]
fn setenv_fills_env_and_nothing_else_does() {
    let rules = r#"
SecAction "id:1,phase:1,pass,nolog,setenv:'probe=%{REQUEST_METHOD}-x'"
SecRule ENV:probe "@streq GET-x" "id:2,phase:1,deny,status:403""#;
    assert_eq!(status(rules, "/", &[]), Some(403));
    // The process environment is not ENV.
    let rules = r#"SecRule &ENV:PATH "@gt 0" "id:3,phase:1,deny,status:403""#;
    assert_eq!(status(rules, "/", &[]), None);
}

#[test]
fn remote_user_comes_from_basic_credentials() {
    let rules = r#"SecRule REMOTE_USER "@streq alice" "id:1,phase:1,deny,status:403""#;
    // alice:secret
    for header in [
        "Basic YWxpY2U6c2VjcmV0",
        "basic YWxpY2U6c2VjcmV0",
        "BASIC YWxpY2U6c2VjcmV0",
        "BaSiC\tYWxpY2U6c2VjcmV0",
    ] {
        assert_eq!(
            status(rules, "/", &[("Authorization", header)]),
            Some(403),
            "REMOTE_USER must match RFC 9110 case-insensitive Basic scheme: {header}"
        );
    }
    // Second Authorization header carrying Basic must still be extracted.
    assert_eq!(
        status(
            rules,
            "/",
            &[
                ("Authorization", "Bearer decoy"),
                ("Authorization", "basic YWxpY2U6c2VjcmV0"),
            ],
        ),
        Some(403)
    );
    let bearer = [("Authorization", "Bearer YWxpY2U6c2VjcmV0")];
    assert_eq!(status(rules, "/", &bearer), None);
}

#[test]
fn urlencoded_error_flags_a_broken_escape() {
    let rules = r#"SecRule URLENCODED_ERROR "@eq 1" "id:1,phase:2,deny,status:403""#;
    assert_eq!(status(rules, "/?a=%zz", &[]), Some(403));
    assert_eq!(status(rules, "/?a=%41&b=%", &[]), Some(403));
    assert_eq!(status(rules, "/?a=%41", &[]), None);
}

#[test]
fn build_and_pcre_variables() {
    let rules = r#"
SecRule MODSEC_BUILD "@streq 030019100" "id:1,phase:1,pass,nolog,setvar:tx.build=1"
SecRule MSC_PCRE_LIMITS_EXCEEDED "@eq 0" "id:2,phase:1,pass,nolog,setvar:tx.pcre=1"
SecRule TX:build "@eq 1" "id:3,phase:1,chain,deny,status:403"
    SecRule TX:pcre "@eq 1""#;
    assert_eq!(status(rules, "/", &[]), Some(403));
}

#[test]
fn response_status_line_protocol_and_length() {
    let waf = ModSecurity::from_string(
        r#"SecRuleEngine On
SecResponseBodyAccess On
SecRule STATUS "@eq 201" "id:1,phase:3,pass,nolog,setvar:tx.s=1"
SecRule STATUS_LINE "@eq 201" "id:2,phase:3,pass,nolog,setvar:tx.l=1"
SecRule RESPONSE_PROTOCOL "@streq HTTP/1.1" "id:3,phase:3,pass,nolog,setvar:tx.p=1"
SecRule RESPONSE_CONTENT_LENGTH "@eq 5" "id:4,phase:4,chain,deny,status:403"
    SecRule TX:s "@eq 1" "chain"
        SecRule TX:l "@eq 1" "chain"
            SecRule TX:p "@eq 1""#,
    )
    .unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.set_response_status(201, "HTTP/1.1");
    tx.add_response_header("Content-Type", "text/html").unwrap();
    tx.process_response_headers().unwrap();
    tx.append_response_body(b"hello").unwrap();
    tx.process_response_body().unwrap();
    assert_eq!(tx.intervention().map(|i| i.status), Some(403));
}

#[test]
fn webserver_error_log_is_refused_as_v3_refuses_it() {
    let rule = r#"SecRule WEBSERVER_ERROR_LOG "@rx ." "id:1,phase:1,pass""#;
    let Err(err) = ModSecurity::from_string(rule) else {
        panic!("loaded");
    };
    assert!(
        err.to_string().contains("not supported by libModSecurity"),
        "{err}"
    );
}
