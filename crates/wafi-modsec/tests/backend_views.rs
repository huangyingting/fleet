//! Values a rule must see as a backend reads them: a negated `@rx` judges
//! the whole value, not one line of it; PCRE's octal escapes are bytes; a
//! key selects whatever its case; a multipart field sent quoted-printable or
//! base64 is inspected decoded too; a cookie value keeps its blanks; a
//! response header loses them, as a request header does; an argument is
//! found under the name PHP gives it; `@pm` finds a phrase that is not
//! ASCII in lower case too; transformations read bytes as v3 does.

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
fn a_cookie_without_a_value_is_a_value_too() {
    let rules = r#"SecRule REQUEST_COOKIES "@contains {{" "id:1,phase:1,pass"
SecRule REQUEST_COOKIES_NAMES "@contains {{" "id:2,phase:1,pass""#;
    assert_eq!(
        get(rules, "/", &[("Cookie", "theme=dark; {{payload}}")]),
        ["1", "2"]
    );
    assert_eq!(get(rules, "/", &[("Cookie", "lang={{payload}}")]), ["1"]);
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

#[test]
fn an_argument_is_found_under_its_php_name() {
    let rules = r#"SecRequestBodyAccess On
SecRule ARGS:user_id "@eq 1" "id:1,phase:2,pass"
SecRule ARGS_NAMES "@streq user_id" "id:2,phase:2,pass"
SecRule &ARGS "@gt 1" "id:3,phase:2,pass"
SecRule REQUEST_COOKIES:sess_id "@streq x" "id:4,phase:2,pass"
SecRule ARGS:/^user_i/ "@eq 1" "id:5,phase:2,pass""#;
    for uri in [
        "/?user.id=1",
        "/?%20user+id=1",
        "/?user%5Bid=1",
        "/?user_id=1",
    ] {
        assert_eq!(get(rules, uri, &[]), ["1", "2", "5"], "{uri}");
    }
    // An array index is not part of the name; a NUL ends it.
    assert!(get(rules, "/?user[id]=1", &[]).is_empty());
    assert_eq!(get(rules, "/?user.id%00x=1", &[]), ["1", "2", "5"]);
    assert_eq!(get(rules, "/", &[("Cookie", "sess.id=x")]), ["4"]);
    // A form body too, and a multipart field.
    let form = |body: &str, kind: &str| {
        let waf = ModSecurity::from_string(rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", kind).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body.as_bytes()).unwrap();
        tx.process_request_body().unwrap();
        tx.matched_rules().to_vec()
    };
    let urlencoded = "application/x-www-form-urlencoded";
    assert_eq!(form("user.id=1", urlencoded), ["1", "2", "5"]);
    let part = "--b\r\nContent-Disposition: form-data; name=\"user.id\"\r\n\r\n1\r\n--b--\r\n";
    assert_eq!(
        form(part, "multipart/form-data; boundary=b"),
        ["1", "2", "5"]
    );
    // A file's field name too ($_FILES).
    let files = r#"SecRequestBodyAccess On
SecRule FILES:avatar_file "@streq a.jpg" "id:1,phase:2,pass"
SecRule FILES_NAMES:avatar_file "@streq avatar.file" "id:2,phase:2,pass"
SecRule FILES_SIZES:avatar_file "@eq 2" "id:3,phase:2,pass"
SecRule &FILES "@eq 1" "id:4,phase:2,pass""#;
    let waf = ModSecurity::from_string(files).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "multipart/form-data; boundary=a")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(
        b"--a\r\nContent-Disposition: form-data; name=\"avatar.file\"; filename=\"a.jpg\"\r\n\r\nxx\r\n--a--\r\n",
    )
    .unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2", "3", "4"]);
    // Not a JSON member: PHP does not read a JSON body into $_POST.
    let json = r#"SecRequestBodyAccess On
SecAction "id:9,phase:1,pass,ctl:requestBodyProcessor=JSON"
SecRule ARGS:json_a "@eq 1" "id:1,phase:2,pass"
SecRule ARGS:json.a "@eq 1" "id:2,phase:2,pass""#;
    let waf = ModSecurity::from_string(json).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/json")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(br#"{"a": 1}"#).unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), ["9", "2"]);
}

#[test]
fn pm_finds_a_phrase_that_is_not_ascii_in_lower_case_too() {
    let rules = r#"SecRule ARGS "@pm Админ" "id:1,phase:1,pass"
SecRule ARGS "@pm Админ" "id:2,phase:1,pass,t:lowercase""#;
    assert_eq!(
        get(rules, "/?q=%D0%90%D0%B4%D0%BC%D0%B8%D0%BD", &[]),
        ["1", "2"]
    );
    assert_eq!(
        get(rules, "/?q=%D0%B0%D0%B4%D0%BC%D0%B8%D0%BD", &[]),
        ["1", "2"]
    );
    assert!(get(rules, "/?q=other", &[]).is_empty());
}

#[test]
fn transformations_read_bytes_as_v3_does() {
    let rules = r#"SecRule ARGS:q "@rx ^eval\(" "id:1,phase:1,pass,t:removeWhitespace"
SecRule ARGS:q "@rx \xbc$" "id:2,phase:1,pass,t:lowercase"
SecRule ARGS:f "@contains .ssh/" "id:3,phase:1,pass,t:normalizePathWin""#;
    assert_eq!(get(rules, "/?q=eval%A0(1)", &[]), ["1"]);
    assert_eq!(get(rules, "/?q=eval%C2%A0%E2%80%83(1)", &[]), ["1"]);
    // Lower case is A-Z only: the bytes of a capital that is not ASCII stay.
    assert_eq!(get(rules, "/?q=%C6%BC", &[]), ["2"]);
    assert_eq!(
        get(rules, "/?f=.ssh%3A%3A%24INDEX_ALLOCATION/id_rsa", &[]),
        ["3"]
    );
}
