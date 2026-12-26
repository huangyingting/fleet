//! A comma in a request's Content-Type: a second media type folded in after
//! one (`application/x-www-form-urlencoded, multipart/form-data; ...`) makes
//! the body ambiguous, a request body error; a comma inside an unquoted
//! multipart boundary is no folding, and the multipart parser flags its
//! quoting (MULTIPART_INVALID_QUOTING), as ModSecurity v3 does.

use wafi_modsec::ModSecurity;

fn status(rules: &str, content_type: &str, body: &[u8]) -> Option<u16> {
    let waf = ModSecurity::from_string(&format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n{rules}"
    ))
    .unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", content_type).unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    tx.intervention().map(|i| i.status)
}

const BODY: &[u8] =
    b"--ab,cd\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--ab,cd--\r\n";

#[test]
fn a_comma_in_an_unquoted_boundary_is_flagged_as_quoting() {
    let rule = r#"SecRule MULTIPART_INVALID_QUOTING "!@eq 0" "id:1,phase:2,deny,status:403""#;
    assert_eq!(
        status(rule, "multipart/form-data; boundary=ab,cd", BODY),
        Some(403)
    );
    let rule = r#"SecRule REQBODY_ERROR "!@eq 0" "id:1,phase:2,deny,status:400""#;
    assert_eq!(
        status(rule, "multipart/form-data; boundary=ab,cd", BODY),
        None
    );
}

#[test]
fn a_second_media_type_folded_in_is_a_body_error() {
    let rule = r#"SecRule REQBODY_ERROR "!@eq 0" "id:1,phase:2,deny,status:400""#;
    for content_type in [
        "application/x-www-form-urlencoded, multipart/form-data; boundary=ab",
        "multipart/form-data; boundary=ab, application/json",
    ] {
        assert_eq!(
            status(rule, content_type, b"--ab\r\n\r\n--ab--\r\n"),
            Some(400),
            "{content_type}"
        );
    }
}
