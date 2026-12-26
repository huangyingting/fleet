//! Values a rule must see as a backend reads them: a negated `@rx` judges
//! the whole value, not one line of it; PCRE's octal escapes are bytes; a
//! key selects whatever its case; a multipart field sent quoted-printable or
//! base64 is inspected decoded too; a cookie value keeps its blanks; a
//! response header loses them, as a request header does.

use wafi_modsec::ModSecurity;

/// The rules that matched a GET of `uri` with `headers`.
fn get(rules: &str, uri: &str, headers: &[(&str, &str)]) -> Vec<String> {
    let waf = ModSecurity::from_string(rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    for (name, value) in headers {
        tx.add_request_header(name, value).unwrap();
    }
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn a_negated_rx_judges_the_whole_value() {
    let rules = r#"SecRule ARGS:id "!@rx ^[0-9]+$" "id:1,phase:1,pass"
SecRule ARGS:id "!@rx (?m)^[0-9]+$" "id:2,phase:1,pass""#;
    assert!(get(rules, "/?id=123", &[]).is_empty());
    // A clean line does not let another one through.
    assert_eq!(get(rules, "/?id=12%0aattack", &[]), ["1"]);
    assert_eq!(get(rules, "/?id=attack%0a12", &[]), ["1"]);
    assert_eq!(get(rules, "/?id=12%0a", &[]), ["1"]);
    // Unless the rule asks for lines.
    assert!(!get(rules, "/?id=12%0aattack", &[]).contains(&"2".to_string()));
}

#[test]
fn octal_escapes_are_bytes() {
    let rules = r#"SecRule ARGS:r "@rx \342\200\250" "id:1,phase:1,pass"
SecRule ARGS:n "@rx \012x" "id:2,phase:1,pass""#;
    assert_eq!(get(rules, "/?r=%E2%80%A8", &[]), ["1"]);
    assert_eq!(get(rules, "/?n=%0Ax", &[]), ["2"]);
    assert!(get(rules, "/?r=abc&n=12x", &[]).is_empty());
}

#[test]
fn a_key_selects_whatever_its_case() {
    let rules = r#"SecRule ARGS:id "@contains attack" "id:1,phase:1,pass"
SecRule REQUEST_COOKIES:SID "@contains attack" "id:2,phase:1,pass"
SecRule &ARGS:id "@eq 2" "id:3,phase:1,pass"
SecRule ARGS:is_admin "@streq 1" "id:4,phase:1,pass""#;
    assert_eq!(
        get(rules, "/?ID=attack", &[("Cookie", "sid=attack")]),
        ["1", "2"]
    );
    assert_eq!(get(rules, "/?id=1&Id=attack", &[]), ["1", "3"]);
    // Unicode case folding: `ſ` is `s` to a backend comparing that way.
    assert_eq!(get(rules, "/?i%C5%BF_admin=1", &[]), ["4"]);
}

/// A multipart POST of `body`; the rules that matched.
fn multipart(rules: &str, body: &str) -> Vec<String> {
    let waf = ModSecurity::from_string(rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "multipart/form-data; boundary=b")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn an_encoded_multipart_field_is_inspected_decoded_too() {
    let rules = r#"SecRequestBodyAccess On
SecRule ARGS_POST:q "@contains <script>" "id:1,phase:2,pass"
SecRule ARGS_POST:q "@contains =3Cscript" "id:2,phase:2,pass"
SecRule ARGS_POST:q "@contains union select" "id:3,phase:2,pass""#;
    let qp = "--b\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=3Cscript=3E\r\n--b--\r\n";
    assert_eq!(multipart(rules, qp), ["1", "2"]);
    let b64 = "--b\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Transfer-Encoding: base64\r\n\r\ndW5pb24gc2VsZWN0\r\n--b--\r\n";
    assert_eq!(multipart(rules, b64), ["3"]);
}

#[test]
fn a_cookie_value_keeps_its_blanks() {
    let rules = r#"SecRule REQUEST_COOKIES:theme "@rx ^ onload" "id:1,phase:1,pass"
SecRule REQUEST_COOKIES_NAMES "@streq theme" "id:2,phase:1,pass""#;
    assert_eq!(
        get(rules, "/", &[("Cookie", "a=1;  theme= onload=1")]),
        ["1", "2"]
    );
}

#[test]
fn a_response_header_loses_its_blanks() {
    let waf = ModSecurity::from_string(
        r#"SecRule RESPONSE_HEADERS:X-Served-By "@rx ^backend$" "id:1,phase:3,pass""#,
    )
    .unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.set_response_status(200, "HTTP/1.1");
    tx.add_response_header("X-Served-By", " backend\t").unwrap();
    tx.process_response_headers().unwrap();
    assert_eq!(tx.matched_rules(), ["1"]);
}
