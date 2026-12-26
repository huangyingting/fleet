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
        r#"text/plain; x="a, multipart/form-data; boundary=ab"#,
        "(x)multipart/form-data; boundary=ab",
        "multipart / form-data; boundary=ab",
        "multipart(x)/form-data; boundary=ab",
    ] {
        assert_eq!(
            status(rule, content_type, b"--ab\r\n\r\n--ab--\r\n"),
            Some(400),
            "{content_type}"
        );
    }
}

#[test]
fn response_mime_fails_closed_on_unclosed_quote_and_cfws_content_type() {
    let waf = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecResponseBodyAccess On\n\
         SecResponseBodyMimeType text/html\n\
         SecRule RESPONSE_BODY \"@contains SECRET_LEAK\" \"id:10,phase:4,deny,status:500\"",
    )
    .unwrap();
    for ct in [
        r#"image/png; x="a, text/html"#,
        "(x)text/html",
        "text / html",
        "text(x)/html",
        r#"image/png; x="unclosed"#,
    ] {
        let mut tx = waf.new_transaction();
        tx.process_uri("/resp", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        tx.add_response_header("Content-Type", ct).unwrap();
        tx.set_response_status(200, "HTTP/1.1");
        tx.process_response_headers().unwrap();
        tx.append_response_body(b"payload SECRET_LEAK here")
            .unwrap();
        tx.process_response_body().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(500),
            "Phase 4 must fail closed and inspect malformed response Content-Type: {ct}"
        );
    }
}
