//! The `ctl:` actions Coraza adds or takes further than ModSecurity v3:
//! removing rules and targets by message, key regexes in target removals,
//! removals that reach a chain's links, and per-transaction body settings.

use wafi_modsec::ModSecurity;

/// The rules that matched, and the status of any intervention, for `uri`
/// with a POST `body` (none when empty) and a response of `content_type`
/// with `response`.
fn run(
    rules: &str,
    uri: &str,
    body: &str,
    content_type: &str,
    response: &str,
) -> (Option<u16>, Vec<String>) {
    let waf = ModSecurity::from_string(rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri(
        uri,
        if body.is_empty() { "GET" } else { "POST" },
        "HTTP/1.1",
    )
    .unwrap();
    if !body.is_empty() {
        tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
            .unwrap();
    }
    tx.process_request_headers().unwrap();
    tx.append_request_body(body.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    tx.set_response_status(200, "HTTP/1.1");
    tx.add_response_header("Content-Type", content_type)
        .unwrap();
    tx.process_response_headers().unwrap();
    tx.append_response_body(response.as_bytes()).unwrap();
    tx.process_response_body().unwrap();
    (
        tx.intervention().map(|i| i.status),
        tx.matched_rules().to_vec(),
    )
}

fn matched(rules: &str, uri: &str) -> Vec<String> {
    run(rules, uri, "", "text/html", "").1
}

#[test]
fn rules_and_targets_are_removed_by_message() {
    let rules = r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveByMsg=noisy; detail,ctl:ruleRemoveTargetByMsg=shell;ARGS:q"
SecRule ARGS "@rx attack" "id:2,phase:1,pass,msg:'noisy; detail'"
SecRule ARGS "@rx attack" "id:3,phase:1,pass,msg:'noisy'"
SecRule ARGS "@rx attack" "id:4,phase:1,pass,msg:'shell'""#;
    assert_eq!(matched(rules, "/?q=attack"), ["1", "3"]);
    // The other arguments still reach rule 4.
    assert_eq!(matched(rules, "/?q=attack&r=attack"), ["1", "3", "4"]);
}

#[test]
fn a_key_regex_removes_the_keys_it_matches() {
    let rules = r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=2;ARGS_GET:/^json\.\d+\.desc$/"
SecRule ARGS_GET "@rx attack" "id:2,phase:1,pass""#;
    assert_eq!(
        matched(rules, "/?json.0.desc=attack&json.1.desc=attack"),
        ["1"]
    );
    assert_eq!(
        matched(rules, "/?json.0.desc=attack&json.x.desc=attack"),
        ["1", "2"]
    );
    // As a rule's own key regex: ASCII case folded.
    assert_eq!(matched(rules, "/?JSON.0.DESC=attack"), ["1"]);
}

#[test]
fn target_removals_reach_a_chains_links() {
    let rules = r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=2;ARGS_GET:content,ctl:ruleRemoveTargetByTag=app;ARGS_GET:content"
SecRule REQUEST_METHOD "@streq GET" "id:2,phase:1,pass,chain"
    SecRule ARGS_GET "@rx attack" ""
SecRule REQUEST_METHOD "@streq GET" "id:3,phase:1,pass,tag:app,chain"
    SecRule ARGS_GET "@rx attack" """#;
    assert_eq!(matched(rules, "/?content=attack"), ["1"]);
    assert_eq!(matched(rules, "/?other=attack"), ["1", "2", "3"]);
}

#[test]
fn body_settings_change_before_their_body_only() {
    let request = r#"SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1000
SecRule REQUEST_URI "@beginsWith /small" "id:1,phase:1,pass,nolog,ctl:requestBodyLimit=5"
SecRule REQUEST_URI "@beginsWith /late" "id:2,phase:2,pass,nolog,ctl:requestBodyLimit=5""#;
    assert_eq!(
        run(request, "/small", "a=123456789", "text/html", "").0,
        Some(403)
    );
    assert_eq!(
        run(request, "/late", "a=123456789", "text/html", "").0,
        None
    );
    // Zero would lift the limit: refused.
    let zero = request.replace("requestBodyLimit=5", "requestBodyLimit=0");
    assert_eq!(run(&zero, "/small", "a=123456789", "text/html", "").0, None);

    let response = r#"SecRuleEngine On
SecResponseBodyAccess On
SecResponseBodyMimeType text/html
SecRule REQUEST_URI "@beginsWith /off" "id:1,phase:1,pass,nolog,ctl:responseBodyAccess=Off"
SecRule REQUEST_URI "@beginsWith /force" "id:2,phase:1,pass,nolog,ctl:forceResponseBodyVariable=On"
SecRule RESPONSE_BODY "@contains secret" "id:9,phase:4,deny,status:403""#;
    assert_eq!(run(response, "/x", "", "text/html", "secret").0, Some(403));
    assert_eq!(run(response, "/off", "", "text/html", "secret").0, None);
    assert_eq!(
        run(response, "/x", "", "application/json", "secret").0,
        None
    );
    assert_eq!(
        run(response, "/force", "", "application/json", "secret").0,
        Some(403)
    );
}
