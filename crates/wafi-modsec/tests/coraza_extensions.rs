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
