//! Operators and macro forms ModSecurity v3.0.19 has that this engine did
//! not: `@rxGlobal` (every match, all their groups as captures),
//! `@verifySVNR`, MSC_PCRE_ERROR for a macro-made pattern that does not
//! compile, and `%{COLLECTION:key}` macros (a rule target's form).

use wafi_modsec::ModSecurity;

fn status(rules: &str, uri: &str) -> Option<u16> {
    let waf = ModSecurity::from_string(&format!("SecRuleEngine On\n{rules}")).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.intervention().map(|i| i.status)
}

#[test]
fn rx_global_captures_every_match() {
    // Two matches of (\d+)-(\d+): TX:0 the first match, TX:1 and TX:2 its
    // groups, TX:3 the second match, TX:4 and TX:5 its groups.
    let rules = r#"
SecRule ARGS:r "@rxGlobal (\d+)-(\d+)" "id:1,phase:1,pass,nolog,capture"
SecRule TX:0 "@streq 1-2" "id:2,phase:1,chain,deny,status:403"
    SecRule TX:2 "@streq 2" "chain"
        SecRule TX:3 "@streq 30-40" "chain"
            SecRule TX:5 "@streq 40""#;
    assert_eq!(status(rules, "/?r=1-2,30-40"), Some(403));
    assert_eq!(status(rules, "/?r=1-2"), None);
}

#[test]
fn rx_global_counts_an_empty_match_once() {
    let rules = r#"
SecRule ARGS:a "@rxGlobal \s*$" "id:1,phase:1,pass,nolog,capture"
SecRule &TX:/^[0-9]+$/ "!@eq 1" "id:2,phase:1,deny,status:403""#;
    assert_eq!(status(rules, "/?a=xxx"), None);
}

#[test]
fn verify_svnr_checks_the_check_digit() {
    let rule = r#"SecRule ARGS:n "@verifySVNR \d{10}" "id:1,phase:1,deny,status:403""#;
    // Weights 3 7 9 _ 5 8 4 2 1 6 over 123?010180: 3+14+27+0+8+0+2+8+0 =
    // 62, 62 % 11 = 7, the fourth digit.
    assert_eq!(status(rule, "/?n=1237010180"), Some(403));
    assert_eq!(status(rule, "/?n=1230010180"), None);
    // A placeholder is refused although its check digit holds.
    assert_eq!(status(rule, "/?n=0000000000"), None);
}

#[test]
fn a_macro_pattern_that_does_not_compile_sets_msc_pcre_error() {
    let rules = r#"
SecRule ARGS:subject "@rx %{ARGS:patt}" "id:1,phase:1,pass,nolog"
SecRule MSC_PCRE_ERROR "@streq 1" "id:2,phase:1,chain,deny,status:409"
    SecRule TX:MSC_PCRE_ERROR "@streq 1""#;
    assert_eq!(status(rules, "/?patt=%28&subject=wwww"), Some(409));
    assert_eq!(status(rules, "/?patt=w&subject=wwww"), None);
}

#[test]
fn macros_take_the_colon_form() {
    let rule = r#"SecRule ARGS:subject "@rxGlobal %{ARGS:patt}" "id:1,phase:1,deny,status:403""#;
    assert_eq!(status(rule, "/?patt=%28a%7cb%29&subject=a"), Some(403));
    let rule = r#"SecRule ARGS:subject "@streq %{ARGS:patt}" "id:1,phase:1,deny,status:403""#;
    assert_eq!(status(rule, "/?patt=a&subject=a"), Some(403));
}
