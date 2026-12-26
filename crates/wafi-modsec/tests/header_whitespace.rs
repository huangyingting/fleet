//! Spaces and tabs around a header value are not part of it (RFC 9110
//! §5.5), as ModSecurity v3.0.19 treats them: REQUEST_HEADERS holds the
//! trimmed value, the body processor is chosen from it, and
//! RESPONSE_CONTENT_TYPE is the bare media type.

use wafi_modsec::ModSecurity;

fn request(rules: &str, headers: &[(&str, &str)], body: &[u8]) -> Option<u16> {
    let waf = ModSecurity::from_string(&format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n{rules}"
    ))
    .unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    for (name, value) in headers {
        tx.add_request_header(name, value).unwrap();
    }
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    tx.intervention().map(|i| i.status)
}

#[test]
fn request_header_values_are_trimmed() {
    let rule = r#"SecRule REQUEST_HEADERS:X-Test "@streq value" "id:1,phase:1,deny,status:403""#;
    assert_eq!(request(rule, &[("X-Test", "\t value \t")], b""), Some(403));
    let rule = r#"SecRule REQUEST_HEADERS:X-Test "@rx ^a \t b$" "id:1,phase:1,deny,status:403""#;
    assert_eq!(request(rule, &[("X-Test", "a \t b")], b""), Some(403));
    let rule = r#"SecRule REQUEST_HEADERS:X-Test "@eq 0" "id:1,phase:1,deny,status:403,t:length""#;
    assert_eq!(request(rule, &[("X-Test", " \t ")], b""), Some(403));
}

#[test]
fn a_blank_before_the_content_type_does_not_hide_the_body() {
    let rule = r#"SecRule ARGS "@contains MARKER" "id:1,phase:2,deny,status:403""#;
    for ct in [
        "\tapplication/x-www-form-urlencoded",
        " application/x-www-form-urlencoded \t",
    ] {
        assert_eq!(
            request(rule, &[("Content-Type", ct)], b"a=MARKER"),
            Some(403),
            "{ct:?}"
        );
    }
}

#[test]
fn response_content_type_is_the_media_type() {
    let waf = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRule RESPONSE_CONTENT_TYPE \"@streq text/html\" \"id:1,phase:3,deny,status:403\"",
    )
    .unwrap();
    for ct in [
        "text/html ; charset=utf-8",
        "\ttext/html;charset=utf-8",
        "text/html ",
    ] {
        let mut tx = waf.new_transaction();
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        tx.add_response_header("Content-Type", ct).unwrap();
        tx.set_response_status(200, "HTTP/1.1");
        tx.process_response_headers().unwrap();
        assert_eq!(tx.intervention().map(|i| i.status), Some(403), "{ct:?}");
    }
}
