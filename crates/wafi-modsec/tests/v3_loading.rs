//! Rule files ModSecurity v3 loads, and a multipart Content-Type it parses,
//! kept so: escaped quotes inside action values, several `id` actions in a
//! rule (v3 loads it; inline virtual patches are held to one elsewhere),
//! and `multipart/form-data` followed by anything (a malformed separator
//! is the multipart parser's to flag). A quoted string the file never
//! closes is still refused.

use wafi_modsec::ModSecurity;

#[test]
fn escaped_quotes_in_action_values_load() {
    for rule in [
        r#"SecRule REQUEST_FILENAME "@unconditionalMatch" "id:1,phase:2,pass,ctl:ruleRemoveTargetById=2;ARGS:foo\'bar""#,
        r#"SecRule REQUEST_METHOD "@unconditionalMatch" "id:3,phase:1,pass,log,msg:prefix%{REQUEST_METHOD}\"suffix""#,
        r#"SecRule REQUEST_METHOD "@unconditionalMatch" "id:4,phase:1,pass,logdata:'\'%{REQUEST_METHOD}\' x'""#,
    ] {
        assert!(ModSecurity::from_string(rule).is_ok(), "{rule}");
    }
}

#[test]
fn lone_quote_in_unquoted_action_does_not_swallow_trailing_deny_and_unclosed_quoted_value_errors() {
    // A lone quote inside an unquoted value must NOT swallow `,deny`.
    let waf = ModSecurity::from_string(
        r#"
        SecRuleEngine On
        SecRule REQUEST_URI "@contains /test" "id:10,phase:1,msg:foo'bar,deny,status:403"
        "#,
    )
    .unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/test", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.intervention().map(|i| i.status), Some(403));

    // A genuinely unclosed quoted action value (quote right after `:`) must error.
    assert!(ModSecurity::from_string(
        r#"SecRule REQUEST_URI "@contains /test" "id:11,phase:1,msg:'unclosed,deny""#
    )
    .is_err());

    // Inline virtual patch validation must allow quotes/apostrophes in the
    // operator regex while still enforcing balanced quotes & single id in actions.
    assert!(wafi_modsec::parser::validate_inline_secrule(
        r#"SecRule ARGS "@rx (?i)o'reilly" "id:9001,phase:2,deny,status:403""#
    )
    .is_ok());
    assert!(wafi_modsec::parser::validate_inline_secrule(
        r#"SecRule ARGS "@rx test" "id:9001,phase:2,msg:'unclosed,deny""#
    )
    .is_err());
    assert!(wafi_modsec::parser::validate_inline_secrule(
        r#"SecRule ARGS "@rx test" "id:9001,phase:2,id:9002,deny""#
    )
    .is_err());
}

#[test]
fn several_id_actions_load_as_v3_loads_them() {
    let waf = ModSecurity::from_string(
        r#"SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,capture,id:105""#,
    );
    assert!(waf.is_ok());
}

#[test]
fn a_quote_the_file_never_closes_is_refused() {
    assert!(ModSecurity::from_string(r#"SecRule ARGS "@rx a" "id:1,phase:1,block"#).is_err());
}

#[test]
fn a_malformed_multipart_separator_is_flagged() {
    let waf = ModSecurity::from_string(
        r#"
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:10,phase:2,deny,status:403"
        "#,
    )
    .unwrap();
    for ct in [
        "multipart/form-data, boundary=XyZ",
        "multipart/form-data boundary=XyZ",
    ] {
        let mut tx = waf.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(
            b"--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--XyZ--\r\n",
        )
        .unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(tx.intervention().map(|i| i.status), Some(403), "{ct}");
    }
    // Spoofing in a parameter is not multipart.
    let mut tx = waf.new_transaction();
    tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/json; note=multipart/form-data")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(b"{}").unwrap();
    tx.process_request_body().unwrap();
    assert!(tx.intervention().is_none());
}

/// `application/x-www-form-urlencoded` followed by anything is a form, as
/// v3 (and PHP) read it: the urlencoded processor runs and
/// `SecRequestBodyNoFilesLimit` holds.
#[test]
fn a_urlencoded_prefix_is_a_form() {
    let waf = ModSecurity::from_string(
        r#"
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRequestBodyNoFilesLimit 16
        SecRule REQBODY_PROCESSOR "!@streq URLENCODED" "id:9,phase:2,deny,status:400"
        SecRule REQBODY_ERROR "!@eq 0" "id:10,phase:2,deny,status:413"
        "#,
    )
    .unwrap();
    for ct in [
        "application/x-www-form-urlencoded",
        "application/x-www-form-urlencoded, x",
        "application/x-www-form-urlencodedX",
        " Application/X-WWW-Form-Urlencoded;charset=utf-8",
    ] {
        let mut tx = waf.new_transaction();
        tx.process_uri("/form", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(b"a=1&b=22222222222222222222222222")
            .unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(tx.intervention().map(|i| i.status), Some(413), "{ct}");
    }
}
