//! FULL_REQUEST and FULL_REQUEST_LENGTH as ModSecurity v3.0.19 gives them:
//! from phase 2, the request line, a blank line, one `name: value` line
//! per header, a blank line and the body; without the body when body
//! access is off (v3 keeps none then). The length counts bytes.

use wafi_modsec::ModSecurity;

fn status(rules: &str, body: &[u8]) -> Option<u16> {
    let waf = ModSecurity::from_string(&format!("SecRuleEngine On\n{rules}")).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/index.php?a=1", "POST", "HTTP/1.1")
        .unwrap();
    tx.add_request_header("Host", "localhost").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    tx.intervention().map(|i| i.status)
}

#[test]
fn full_request_holds_line_headers_and_body() {
    let rule = r#"SecRequestBodyAccess On
SecRule FULL_REQUEST "@rx ^POST /index\.php\?a=1 HTTP/1\.1\n\nhost: localhost\ncontent-type: application/x-www-form-urlencoded\n\nb=1$" "id:1,phase:2,deny,status:403""#;
    assert_eq!(status(rule, b"b=1"), Some(403));
}

#[test]
fn the_length_counts_bytes() {
    // 28 + 2 + (16 + 48) + 1 + 3 (one body byte is not ASCII).
    let rule = r#"SecRequestBodyAccess On
SecRule FULL_REQUEST_LENGTH "@eq 98" "id:1,phase:2,deny,status:403""#;
    assert_eq!(status(rule, b"b=\xe9"), Some(403));
}

#[test]
fn without_body_access_the_body_is_left_out() {
    let rule = r#"SecRequestBodyAccess Off
SecRule FULL_REQUEST "@rx \n\n$" "id:1,phase:2,deny,status:403"
SecRule FULL_REQUEST "@contains secret" "id:2,phase:2,deny,status:401""#;
    assert_eq!(status(rule, b"b=secret"), Some(403));
}

#[test]
fn there_is_none_in_phase_1() {
    let rule = r#"SecRule FULL_REQUEST "@rx ." "id:1,phase:1,deny,status:403""#;
    assert_eq!(status(rule, b""), None);
}
