//! Tests for the XML request body processor.
//!
//! XML bodies were not inspected at all: they fell through to the urlencoded
//! parser, which finds nothing in them, so `ARGS` was empty and rules like
//! CRS 942100 had nothing to look at — the same gap the JSON processor
//! closed, and the last one from zentinelproxy/zentinel#340.
//!
//! XML brings hazards JSON does not, and most of this file is about them.
//! Expanding attacker-supplied entity definitions is the mechanism behind
//! both XXE and billion-laughs, so this engine does not expand them — and
//! says so through `REQBODY_ERROR` rather than quietly inspecting less than
//! the origin application will.
//!
//! As in ModSecurity v3, the document reaches `ARGS` only with
//! `SecParseXmlIntoArgs On` or `OnlyArgs`, so the rules here that read `ARGS`
//! turn it on.

use wafi_modsec::ModSecurity;

fn run(rules: &str, content_type: &str, body: &[u8]) -> bool {
    let m = ModSecurity::from_string(rules).expect("rules should load");
    let mut tx = m.new_transaction();
    tx.process_uri("/api", "POST", "HTTP/1.1").unwrap();
    if !content_type.is_empty() {
        tx.add_request_header("Content-Type", content_type).unwrap();
    }
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    tx.has_intervention()
}

fn contains(body: &[u8], needle: &str) -> bool {
    let rules =
        format!("SecRuleEngine On\nSecParseXmlIntoArgs On\nSecRule ARGS \"@contains {needle}\" \"id:1,phase:2,deny\"");
    run(&rules, "application/xml", body)
}

const SQLI_RULE: &str = "SecRuleEngine On\n\
     SecParseXmlIntoArgs On\n\
     SecRule ARGS \"@detectSQLi\" \"id:942100,phase:2,deny,status:403\"";

const BODY_ERROR_RULE: &str = "SecRuleEngine On\n\
     SecRule REQBODY_ERROR \"!@eq 0\" \"id:200002,phase:2,deny,status:400\"";

// ---------------------------------------------------------------------------
// Detection
// ---------------------------------------------------------------------------

#[test]
fn sqli_in_element_text_is_detected() {
    assert!(run(
        SQLI_RULE,
        "application/xml",
        br#"<order><q>1 UNION SELECT password FROM users</q></order>"#
    ));
}

/// v3 never puts attributes in `ARGS`; `XML://@*` reads them.
#[test]
fn sqli_in_an_attribute_is_detected() {
    assert!(run(
        "SecRuleEngine On\n\
         SecRule XML://@* \"@detectSQLi\" \"id:942100,phase:2,deny\"",
        "application/xml",
        br#"<order q="1 UNION SELECT password FROM users"/>"#
    ));
}

/// CDATA is text deliberately marked as not-markup, which makes it an obvious
/// place to hide a payload.
#[test]
fn sqli_in_cdata_is_detected() {
    assert!(run(
        SQLI_RULE,
        "application/xml",
        br#"<o><q><![CDATA[1 UNION SELECT password FROM users]]></q></o>"#
    ));
}

#[test]
fn sqli_nested_deeply_is_detected() {
    assert!(run(
        SQLI_RULE,
        "application/xml",
        br#"<a><b><c><d>1 UNION SELECT password FROM users</d></c></b></a>"#
    ));
}

#[test]
fn clean_xml_traffic_passes() {
    assert!(!run(
        SQLI_RULE,
        "application/xml",
        br#"<order><q>laptop</q><qty>2</qty></order>"#
    ));
}

#[test]
fn xml_content_types_are_recognised() {
    let payload = br#"<o><q>1 UNION SELECT password FROM users</q></o>"#;
    for ct in [
        "application/xml",
        "text/xml",
        "APPLICATION/XML",
        "application/xml; charset=utf-8",
        // RFC 6839 structured suffix — SOAP is the one that matters here.
        "application/soap+xml",
        "application/atom+xml",
    ] {
        assert!(run(SQLI_RULE, ct, payload), "{ct} should be parsed as XML");
    }
}

#[test]
fn ctl_can_force_the_xml_processor() {
    let rules = "SecRuleEngine On\n\
         SecParseXmlIntoArgs On\n\
         SecAction \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
         SecRule ARGS \"@detectSQLi\" \"id:942100,phase:2,deny\"";
    assert!(run(
        rules,
        "",
        br#"<o><q>1 UNION SELECT password FROM users</q></o>"#
    ));
}

#[test]
fn reqbody_processor_reports_xml() {
    let rules = "SecRuleEngine On\n\
         SecRule REQBODY_PROCESSOR \"@streq XML\" \"id:1,phase:2,deny\"";
    assert!(run(rules, "application/xml", br#"<a>x</a>"#));
}

// ---------------------------------------------------------------------------
// Argument naming
// ---------------------------------------------------------------------------

#[test]
fn elements_are_named_by_their_path() {
    let rules = "SecRuleEngine On\n\
         SecParseXmlIntoArgs On\n\
         SecRule ARGS:xml.order.item \"@streq widget\" \"id:1,phase:2,deny\"";
    assert!(run(
        rules,
        "application/xml",
        br#"<order><item>widget</item></order>"#
    ));
}

#[test]
fn attributes_are_in_xml_not_args() {
    let attribute = |target: &str| {
        let rules = format!(
            "SecRuleEngine On\nSecParseXmlIntoArgs On\nSecRule {target} \"@streq 7\" \"id:1,phase:2,deny\""
        );
        run(
            &rules,
            "application/xml",
            br#"<order><item id="7">widget</item></order>"#,
        )
    };
    assert!(attribute("XML://@*"));
    assert!(!attribute("ARGS"));
}

#[test]
fn an_element_with_a_child_is_not_an_argument() {
    let rules = "SecRuleEngine On\n\
         SecParseXmlIntoArgs On\n\
         SecRule ARGS_NAMES \"@streq xml.order\" \"id:1,phase:2,deny\"";
    assert!(!run(
        rules,
        "application/xml",
        br#"<order>pre<item>widget</item></order>"#
    ));
}

// ---------------------------------------------------------------------------
// Entities: the part that matters
// ---------------------------------------------------------------------------

#[test]
fn predefined_entities_are_decoded() {
    assert!(contains(br#"<a>x&amp;y</a>"#, "x&y"));
    assert!(contains(br#"<a>a&lt;b</a>"#, "a<b"));
}

#[test]
fn numeric_character_references_are_decoded() {
    assert!(contains(br#"<a>UNION&#32;SELECT x</a>"#, "UNION SELECT"));
    assert!(contains(br#"<a>UNION&#x20;SELECT x</a>"#, "UNION SELECT"));
}

/// An evasion the first version of this processor was vulnerable to.
///
/// quick-xml delivers text in fragments split around every entity reference.
/// Emitting each fragment as its own argument would cut a payload into pieces
/// too small for any rule to match, so text is accumulated per element and
/// flushed whole.
#[test]
fn a_payload_split_by_an_entity_reference_is_reassembled() {
    assert!(run(
        SQLI_RULE,
        "application/xml",
        br#"<o><q>1 UNION&#32;SELECT password FROM users</q></o>"#
    ));
}

/// XXE. The file must not be read, and its contents must not reach `ARGS`.
#[test]
fn an_external_entity_is_not_resolved() {
    let xxe = br#"<?xml version="1.0"?>
        <!DOCTYPE d [<!ENTITY x SYSTEM "file:///etc/passwd">]>
        <d>&x;</d>"#;

    assert!(
        !contains(xxe, "root:"),
        "external entity content must never reach ARGS"
    );
}

/// Billion laughs. Must not expand, and must not take measurable time.
#[test]
fn an_entity_expansion_bomb_does_not_expand() {
    let bomb = br#"<?xml version="1.0"?><!DOCTYPE lolz [
<!ENTITY lol "lol">
<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
<!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
<!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
<!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
<!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">
<!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">
<!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">
]><lolz>&lol9;</lolz>"#;

    let start = std::time::Instant::now();
    let _ = run(SQLI_RULE, "application/xml", bomb);
    let elapsed = start.elapsed();

    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "entity expansion should not be happening at all, took {elapsed:?}"
    );
}

/// Not expanding a custom entity is safe, but it means the origin application
/// may see content this engine did not. That must be visible rather than
/// silently treated as a fully inspected body — the same reasoning as the
/// JSON processing limits.
#[test]
fn an_unexpanded_custom_entity_sets_reqbody_error() {
    let hidden = br#"<?xml version="1.0"?>
        <!DOCTYPE d [<!ENTITY p "1 UNION SELECT password FROM users">]>
        <d>&p;</d>"#;

    assert!(
        !contains(hidden, "UNION SELECT"),
        "the entity must not be expanded"
    );
    assert!(
        run(BODY_ERROR_RULE, "application/xml", hidden),
        "but the operator must be able to see that something was not inspected"
    );
}

/// The counterpart: ordinary XML, including documents using the predefined
/// entities, must not trip that error. A body-error rule that fires on normal
/// traffic would be turned off within a day.
#[test]
fn ordinary_xml_does_not_set_reqbody_error() {
    assert!(!run(
        BODY_ERROR_RULE,
        "application/xml",
        br#"<order><q>laptop</q></order>"#
    ));
    assert!(!run(
        BODY_ERROR_RULE,
        "application/xml",
        br#"<order><q>Bell &amp; Sons &lt;Ltd&gt;</q></order>"#
    ));
}

// ---------------------------------------------------------------------------
// Malformed input and limits
// ---------------------------------------------------------------------------

/// `<item/>` is a complete element. Read as an opening tag alone it stayed
/// open to the end of the document, which then looked truncated.
#[test]
fn a_self_closing_element_does_not_set_reqbody_error() {
    for body in [
        &br#"<order><item sku="a"/></order>"#[..],
        br#"<order q="1"/>"#,
        b"<a><b/><c/></a>",
    ] {
        assert!(
            !run(BODY_ERROR_RULE, "application/xml", body),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
}

/// What follows a self-closing element is its sibling, not its child.
#[test]
fn an_element_after_a_self_closing_one_is_named_by_its_own_path() {
    let named = |name: &str| {
        let rules =
            format!("SecRuleEngine On\nSecParseXmlIntoArgs On\nSecRule ARGS:{name} \"@streq tea\" \"id:1,phase:2,deny\"");
        run(
            &rules,
            "application/xml",
            br#"<order><item sku="a"/><note>tea</note></order>"#,
        )
    };
    assert!(named("xml.order.note"));
    assert!(!named("xml.order.item.note"));
}

#[test]
fn mismatched_tags_set_reqbody_error() {
    assert!(run(BODY_ERROR_RULE, "application/xml", b"<a><b></a>"));
}

#[test]
fn a_malformed_attribute_sets_reqbody_error() {
    // libxml2, which reads the body for ModSecurity, rejects each of these.
    for body in [
        &b"<a x=1>t</a>"[..],
        b"<a x=name>t</a>",
        br#"<a x=\"1\">t</a>"#,
        b"<a x>t</a>",
        br#"<a x="1" x="2">t</a>"#,
        br#"<a x="1>t</a>"#,
        br#"<a><b y='1' z=2>t</b></a>"#,
    ] {
        assert!(
            run(BODY_ERROR_RULE, "application/xml", body),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
    for body in [&br#"<a x="1">t</a>"#[..], br#"<a x = '1' y="">t</a>"#] {
        assert!(
            !run(BODY_ERROR_RULE, "application/xml", body),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
}

#[test]
fn truncated_markup_sets_reqbody_error() {
    assert!(run(BODY_ERROR_RULE, "application/xml", b"<a><b>text"));
}

#[test]
fn an_empty_body_is_not_a_parse_error() {
    // Routine on POST and DELETE; reporting it would be a false positive.
    assert!(!run(BODY_ERROR_RULE, "application/xml", b""));
    assert!(!run(BODY_ERROR_RULE, "application/xml", b"  \n\t "));
}

#[test]
fn deeply_nested_xml_is_reported_rather_than_silently_truncated() {
    let deep = format!("{}payload{}", "<a>".repeat(500), "</a>".repeat(500));
    assert!(run(BODY_ERROR_RULE, "application/xml", deep.as_bytes()));
}

/// Every value's name repeats its ancestors' element names: past the budget
/// of argument bytes (8 times the body, at least 64 KiB) the body is
/// reported. Many elements under short names are not.
#[test]
fn names_repeating_a_long_element_are_reported() {
    let many: String = (0..1000).map(|i| format!("<v>{i}</v>")).collect();
    let doc = format!("<{0}>{many}</{0}>", "r".repeat(1000));
    assert!(run(BODY_ERROR_RULE, "application/xml", doc.as_bytes()));
    let many: String = (0..5000).map(|i| format!("<v>{i}</v>")).collect();
    let doc = format!("<root>{many}</root>");
    assert!(!run(BODY_ERROR_RULE, "application/xml", doc.as_bytes()));
}

#[test]
fn a_malformed_body_does_not_abort_the_transaction() {
    // Phase 2 still runs, so the ruleset decides what to do about the failure.
    let rules = "SecRuleEngine On\n\
         SecRule REQUEST_URI \"@contains /api\" \"id:1,phase:2,deny\"";
    assert!(run(rules, "application/xml", b"<a><b></a>"));
}

#[test]
fn a_non_xml_content_type_is_not_parsed_as_xml() {
    let rules = "SecRuleEngine On\n\
         SecRule ARGS:xml.a \"@rx .\" \"id:1,phase:2,deny\"";
    assert!(!run(rules, "text/plain", b"<a>value</a>"));
}

#[test]
fn elementless_out_of_root_multiple_roots_and_non_ascii_charset_set_reqbody_error() {
    // Non-ASCII HTTP Content-Type charset must be refused before parsing.
    for ct in [
        "application/xml; charset=utf-7",
        "application/xml; charset=\"utf-16\"",
        "text/xml; charset=ibm037",
    ] {
        assert!(run(BODY_ERROR_RULE, ct, b"<a>ok</a>"), "{ct}");
    }
    // Allowed HTTP Content-Type charsets continue to work.
    for ct in [
        "application/xml; charset=utf-8",
        "application/xml; charset=iso-8859-1",
    ] {
        assert!(!run(BODY_ERROR_RULE, ct, b"<a>ok</a>"), "{ct}");
    }
    // Leading UTF-8 BOM is accepted on valid XML.
    assert!(!run(
        BODY_ERROR_RULE,
        "application/xml",
        b"\xEF\xBB\xBF<a>ok</a>"
    ));

    // Elementless, out-of-root text/CDATA/entity-ref, and multiple-root bodies
    // must all fail closed (REQBODY_ERROR=1).
    for bad in [
        &b"SELECT 1 UNION SELECT 2"[..],
        b"<!-- comment only -->",
        b"<?xml version=\"1.0\"?>",
        b"<a>ok</a> trailing_payload",
        b"leading_payload<a>ok</a>",
        b"<![CDATA[payload]]>",
        b"&custom;",
        b"<a>1</a><b>2</b>",
    ] {
        assert!(
            run(BODY_ERROR_RULE, "application/xml", bad),
            "expected REQBODY_ERROR for {}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn xmlns_entities_are_validated_and_latin1_attributes_are_preserved() {
    // Malformed or unresolved entities inside xmlns declarations must trigger REQBODY_ERROR.
    assert!(run(
        BODY_ERROR_RULE,
        "application/xml",
        br#"<a xmlns="http://example.com/&unknown;">ok</a>"#
    ));
    assert!(run(
        BODY_ERROR_RULE,
        "application/xml",
        br#"<a xmlns:p="http://example.com/&broken">ok</a>"#
    ));
    // Valid xmlns with predefined entity still passes.
    assert!(!run(
        BODY_ERROR_RULE,
        "application/xml",
        br#"<a xmlns="http://example.com/a&amp;b">ok</a>"#
    ));

    // ISO-8859-1 attribute value containing non-UTF-8 bytes must not abort parsing
    // and must be inspected in XML collection with entities expanded.
    let latin1_xml =
        b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a v=\"caf\xe9 &lt;script&gt;\">ok</a>";
    assert!(!run(BODY_ERROR_RULE, "application/xml", latin1_xml));
    let rules = "SecRuleEngine On\n\
         SecRule XML \"@contains <script>\" \"id:55,phase:2,deny\"";
    assert!(run(rules, "application/xml", latin1_xml));
}

#[test]
fn pass17_content_type_charset_smuggling_sets_reqbody_error() {
    let body = br#"<root><v>ok</v></root>"#;
    // Valid quoted parameter with benign semicolon and valid quoted charset passes.
    assert!(!run(
        BODY_ERROR_RULE,
        r#"application/xml; foo="a;b"; charset="UTF-8""#,
        body
    ));

    // All charset smuggling / parser-differential Content-Type forms must set REQBODY_ERROR.
    for ct in [
        r#"application/xml; foo="a; charset=utf-16"; charset=utf-8"#,
        r#"application/xml; charset="utf-8; foo=bar""#,
        r#"application/xml; charset=utf-8; charset=utf-16"#,
        r#"application/xml; charset=utf-8; charset=utf-8"#,
        r#"application/xml; charset="utf-8"#,
        r#"application/xml; charset="utf-8\"""#,
        r#"application/xml; foo="unterminated\"#,
        r#"application/xml; charset=utf-16"#,
        // Wave-18: quoted parameter names / leading quotes before `=` and
        // quotes spanning segments[0] (media type) must also fail closed.
        r#"application/xml; ";charset=utf-7;""#,
        r#"application/xml; charset=utf-8; ";charset=utf-7;""#,
        r#"application/xml ";charset=utf-7;""#,
        r#"application/xml; "bad=name"=val"#,
        r#"application/xml; foo=bar"baz"#,
        // Wave-19 (Alerts 5 & 6): unquoted non-token params, unquoted commas,
        // RFC 2231 charset*, quoted-pair smuggling (`c\harset`), RFC 2045
        // comments, and reverse-order comma-folded Content-Type headers.
        r#"application/xml; x=1 charset=utf-7"#,
        r#"application/xml; x=1, charset=utf-7"#,
        r#"application/xml; charset*=UTF-7''%2BADw-"#,
        r#"application/xml; charset*0=utf-7"#,
        r#"application/xml; x="a; c\harset=utf-7""#,
        r#"application/xml(x); charset=utf-7"#,
        r#"text/plain, application/xml; charset=utf-7"#,
        r#"application/xml; bareparam"#,
        // Wave-20 (Alert 8): unclosed-quote comma swallowing and leading/infix
        // RFC 2045 comments or whitespace around `/`.
        r#"text/plain; x="a, application/xml; charset=utf-7"#,
        r#"(x)application/xml; charset=utf-7"#,
        r#"application(x)/xml; charset=utf-7"#,
        r#"application / xml; charset=utf-7"#,
    ] {
        assert!(
            run(BODY_ERROR_RULE, ct, body),
            "expected REQBODY_ERROR for smuggled Content-Type: {ct}"
        );
    }

    // Duplicate Content-Type headers (text/plain followed by application/xml)
    // must still route to XML and fail closed via REQBODY_ERROR.
    let engine = ModSecurity::from_string(BODY_ERROR_RULE).unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/xml", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "text/plain").unwrap();
    tx.add_request_header("Content-Type", "application/xml; charset=utf-7")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    assert!(
        tx.has_intervention(),
        "duplicate Content-Type with application/xml must set REQBODY_ERROR"
    );

    // Reverse-order comma-folded multipart Content-Type must route to
    // MULTIPART and set MULTIPART_STRICT_ERROR / REQBODY_ERROR.
    let mp_engine = ModSecurity::from_string(
        "SecRuleEngine On\n\
         SecRequestBodyAccess On\n\
         SecRule REQBODY_PROCESSOR \"@streq MULTIPART\" \"id:10,phase:1,pass,log\"\n\
         SecRule MULTIPART_STRICT_ERROR \"!@eq 0\" \"id:11,phase:2,deny,status:403\"",
    )
    .unwrap();
    let mut mp_tx = mp_engine.new_transaction();
    mp_tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
    mp_tx
        .add_request_header(
            "Content-Type",
            "text/plain, multipart/form-data; boundary=x",
        )
        .unwrap();
    mp_tx.process_request_headers().unwrap();
    assert!(
        mp_tx.matched_rules().iter().any(|r| r == "10"),
        "reverse-order comma-folded multipart Content-Type must set REQBODY_PROCESSOR=MULTIPART in phase 1"
    );
    mp_tx
        .append_request_body(
            b"--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--x--\r\n",
        )
        .unwrap();
    mp_tx.process_request_body().unwrap();
    assert!(
        mp_tx.has_intervention(),
        "reverse-order comma-folded multipart Content-Type must trigger MULTIPART_STRICT_ERROR"
    );
}
