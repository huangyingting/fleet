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

#[test]
fn pass21_folded_xml_json_urlencoded_and_forced_processor_raise_reqbody_error() {
    let rule = r#"SecRule REQBODY_ERROR "!@eq 0" "id:1,phase:2,deny,status:400""#;

    // Alert 5: Single-header comma-folded XML, JSON, and URLENCODED headers
    // must raise REQBODY_ERROR on non-empty bodies.
    for (ct, body) in [
        (
            "application/x-www-form-urlencoded, application/xml",
            b"<r><!--&user=admin' OR 1=1-- --></r>".as_slice(),
        ),
        (
            "application/x-www-form-urlencoded, application/json",
            br#"{"user":"admin"}"#.as_slice(),
        ),
        ("application/json, application/xml", b"<r>ok</r>".as_slice()),
        (
            "text/plain, application/x-www-form-urlencoded",
            b"user=admin".as_slice(),
        ),
    ] {
        assert_eq!(
            status(rule, ct, body),
            Some(400),
            "Alert 5: folded Content-Type must raise REQBODY_ERROR: {ct}"
        );
    }

    // Alert 6 (Phase 2): Stray or comment-embedded quotes must NEVER toggle
    // quote mode to hide a comma-folded media type.
    for ct in [
        r#"text/plain; ("a), application/json; ("b)"#,
        r#"text/plain; "a, application/json; "b"#,
        r#"text/plain; x=a"b, application/json; "c"#,
        r#"text/plain; x="a" "b, application/json; "c"#,
    ] {
        assert_eq!(
            status(rule, ct, br#"{"q":"evil"}"#),
            Some(400),
            "Alert 6 Phase 2: stray/comment quote must raise REQBODY_ERROR: {ct}"
        );
        // And the folded JSON media type must still be dispatched to JSON!
        let json_rule = r#"SecRule ARGS_POST:json.q "^evil$" "id:2,phase:2,deny,status:403""#;
        assert_eq!(
            status(json_rule, ct, br#"{"q":"evil"}"#),
            Some(403),
            "Alert 6 Phase 2: folded JSON must still be inspected behind stray/comment quote: {ct}"
        );
    }

    // Preserved RFC 2046 ModSecurity v3 contract: unquoted boundary with `=`
    // triggers MULTIPART_INVALID_QUOTING without falsely raising REQBODY_ERROR.
    let eq_body = b"------=_Part_1\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n------=_Part_1--\r\n";
    let iq_rule = r#"SecRule MULTIPART_INVALID_QUOTING "!@eq 0" "id:1,phase:2,deny,status:403""#;
    assert_eq!(
        status(
            iq_rule,
            "multipart/form-data; boundary=----=_Part_1",
            eq_body
        ),
        Some(403)
    );
    assert_eq!(
        status(rule, "multipart/form-data; boundary=----=_Part_1", eq_body),
        None
    );

    // Alert 6 (Phase 4): Stray or comment-embedded quotes in response
    // Content-Type must fail closed and inspect RESPONSE_BODY.
    let waf4 = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecResponseBodyAccess On\n\
         SecResponseBodyMimeType text/html\n\
         SecRule RESPONSE_BODY \"@contains SECRET_LEAK\" \"id:10,phase:4,deny,status:500\"",
    )
    .unwrap();
    for ct in [
        r#"image/png; "a, text/html; "b"#,
        r#"image/png; ("a), text/html; ("b)"#,
        r#"image/png; x=a"b, text/html; "c"#,
        r#"image/png; x="a" "b, text/html; "c"#,
    ] {
        let mut tx = waf4.new_transaction();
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
            "Alert 6 Phase 4: stray/comment quote must fail closed and inspect body: {ct}"
        );
    }

    // Alert 7: Forced `ctl:requestBodyProcessor=...` must still raise
    // REQBODY_ERROR when Content-Type is ambiguous/malformed.
    for (proc_name, ct, body) in [
        (
            "URLENCODED",
            "application/x-www-form-urlencoded, application/json",
            b"a=1".as_slice(),
        ),
        (
            "JSON",
            "text/plain, application/json",
            br#"{"a":1}"#.as_slice(),
        ),
        ("XML", "(x)application/xml", b"<r>ok</r>".as_slice()),
        (
            "MULTIPART",
            "text/plain, multipart/form-data; boundary=ab",
            b"--ab\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--ab--\r\n".as_slice(),
        ),
    ] {
        let rules = format!(
            "SecAction \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor={proc_name}\"\n\
             SecRule REQBODY_ERROR \"!@eq 0\" \"id:2,phase:2,deny,status:400\""
        );
        assert_eq!(
            status(&rules, ct, body),
            Some(400),
            "Alert 7: forced ctl:requestBodyProcessor={proc_name} must enforce REQBODY_ERROR for {ct}"
        );
    }
}
