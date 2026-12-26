//! Persistent collections, as ModSecurity v3 keeps them: IP, SESSION,
//! USER, GLOBAL and RESOURCE live across the transactions of one engine,
//! one record per key a rule names (`initcol`, `setsid`, `setuid`,
//! `setrsc`), under `SecWebAppId`; variables expire with `expirevar`. A
//! setvar on a collection no rule named takes nothing.

use std::sync::Arc;

use wafi_modsec::ModSecurity;

/// One request from `ip` with `cookie`; the status of any intervention.
fn request(waf: &ModSecurity, ip: &str, cookie: &str) -> Option<u16> {
    let mut tx = waf.new_transaction();
    tx.set_client_addr(ip, 40000);
    tx.process_uri("/login", "GET", "HTTP/1.1").unwrap();
    if !cookie.is_empty() {
        tx.add_request_header("Cookie", cookie).unwrap();
    }
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.intervention().map(|i| i.status)
}

const RATE_LIMIT: &str = r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1"
SecRule IP:hits "@gt 3" "id:2,phase:1,deny,status:429""#;

#[test]
fn a_counter_lives_across_transactions_per_key() {
    let waf = ModSecurity::from_string(RATE_LIMIT).unwrap();
    for _ in 0..3 {
        assert_eq!(request(&waf, "10.0.0.1", ""), None);
    }
    assert_eq!(request(&waf, "10.0.0.1", ""), Some(429));
    // Another address has a record of its own.
    assert_eq!(request(&waf, "10.0.0.2", ""), None);
}

#[test]
fn a_reloaded_engine_keeps_the_collections_it_is_given() {
    let first = ModSecurity::from_string(RATE_LIMIT).unwrap();
    for _ in 0..3 {
        request(&first, "10.0.0.9", "");
    }
    let second = ModSecurity::from_string(RATE_LIMIT)
        .unwrap()
        .with_collections(Arc::clone(first.collections()));
    assert_eq!(request(&second, "10.0.0.9", ""), Some(429));
    // An engine of its own starts empty.
    let fresh = ModSecurity::from_string(RATE_LIMIT).unwrap();
    assert_eq!(request(&fresh, "10.0.0.9", ""), None);
}

#[test]
fn an_expired_variable_is_gone() {
    let waf = ModSecurity::from_string(
        r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1,expirevar:ip.hits=0"
SecRule IP:hits "@gt 1" "id:2,phase:1,deny,status:429""#,
    )
    .unwrap();
    for _ in 0..4 {
        assert_eq!(request(&waf, "10.0.0.3", ""), None);
    }
}

#[test]
fn setsid_names_the_session_and_sessionid() {
    let waf = ModSecurity::from_string(
        r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setsid:%{REQUEST_COOKIES:sid}"
SecRule SESSIONID "@streq abc" "id:2,phase:1,pass,nolog,setvar:session.seen=+1"
SecRule SESSION:seen "@ge 2" "id:3,phase:1,deny,status:403""#,
    )
    .unwrap();
    assert_eq!(request(&waf, "10.0.0.4", "sid=abc"), None);
    // The same session from another address.
    assert_eq!(request(&waf, "10.0.0.5", "sid=abc"), Some(403));
    assert_eq!(request(&waf, "10.0.0.5", "sid=xyz"), None);
}

#[test]
fn a_setvar_on_a_collection_no_rule_named_takes_nothing() {
    let waf = ModSecurity::from_string(
        r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:ip.hits=+1"
SecRule &IP:hits "@gt 0" "id:2,phase:1,deny,status:403"
SecRule TX:hits "@gt 0" "id:3,phase:1,deny,status:500""#,
    )
    .unwrap();
    assert_eq!(request(&waf, "10.0.0.6", ""), None);
    assert_eq!(request(&waf, "10.0.0.6", ""), None);
}

#[test]
fn web_app_id_keeps_applications_apart() {
    let rules = |app: &str| {
        format!(
            r#"SecRuleEngine On
SecWebAppId {app}
SecAction "id:1,phase:1,pass,nolog,initcol:global=all,setvar:global.n=+1"
SecRule GLOBAL:n "@gt 1" "id:2,phase:1,deny,status:403"
SecRule WEBAPPID "!@streq {app}" "id:3,phase:1,deny,status:500""#
        )
    };
    let shop = ModSecurity::from_string(&rules("shop")).unwrap();
    let blog = ModSecurity::from_string(&rules("blog"))
        .unwrap()
        .with_collections(Arc::clone(shop.collections()));
    assert_eq!(request(&shop, "10.0.0.7", ""), None);
    assert_eq!(request(&blog, "10.0.0.7", ""), None);
    assert_eq!(request(&shop, "10.0.0.7", ""), Some(403));
}

#[test]
fn huge_macro_expirevar_does_not_panic_or_wipe_collection() {
    let waf = ModSecurity::from_string(
        r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1,expirevar:ip.hits=%{ARGS:ttl}"
SecRule IP:hits "@gt 2" "id:2,phase:1,deny,status:429""#,
    )
    .unwrap();
    let req_with_ttl = |ttl: &str| -> Option<u16> {
        let mut tx = waf.new_transaction();
        tx.set_client_addr("10.0.0.8", 40000);
        tx.process_uri(&format!("/login?ttl={ttl}"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        tx.intervention().map(|i| i.status)
    };
    assert_eq!(req_with_ttl("9223372036854775807"), None);
    assert_eq!(req_with_ttl("9223372036854775807"), None);
    assert_eq!(req_with_ttl("9223372036854775807"), Some(429));
}

#[test]
fn chained_continuation_link_runs_expirevar_and_setenv() {
    let waf = ModSecurity::from_string(
        r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1"
SecRule REQUEST_URI "@beginsWith /reset" "id:2,phase:1,pass,nolog,chain"
  SecRule ARGS:confirm "@streq yes" "expirevar:ip.hits=0,setenv:chain_tag=ok"
SecRule ENV:chain_tag "@streq ok" "id:3,phase:1,deny,status:418"
SecRule IP:hits "@gt 1" "id:4,phase:1,deny,status:429""#,
    )
    .unwrap();
    let run = |uri: &str| -> Option<u16> {
        let mut tx = waf.new_transaction();
        tx.set_client_addr("10.0.0.10", 40000);
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        tx.intervention().map(|i| i.status)
    };
    // Full chain match: continuation link sets ENV:chain_tag=ok (rule 3 -> 418)
    // AND expires ip.hits=0 so the next request starts fresh instead of hitting 429.
    assert_eq!(run("/reset?confirm=yes"), Some(418));
    // Chain continuation does NOT match: neither setenv nor expirevar runs;
    // ip.hits was expired by the previous request so it is 1 now (allowed).
    assert_eq!(run("/reset?confirm=no"), None);
    // Next request increments ip.hits to 2 -> rule 4 denies with 429.
    assert_eq!(run("/reset?confirm=no"), Some(429));
}
