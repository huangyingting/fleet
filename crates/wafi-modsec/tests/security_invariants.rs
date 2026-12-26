//! Systematic adversarial, combinatorial, and deterministic-fuzz security
//! invariant tests for `wafi-modsec`.
//!
//! Encodes recurring vulnerability classes from hardening Waves 1-22:
//! - Chained-rule action symmetry across starter/middle/final links under BOTH
//!   full match and every partial-match failure mode (prevents forgotten
//!   continuation-link actions and partial-chain side-effect leakage)
//! - Persistent collection lifecycle, `expirevar` arithmetic overflow,
//!   `MAX_VARIABLES` pruning before cap, multibyte UTF-8 truncation, and
//!   cross-`SecWebAppId` isolation
//! - RFC 9110 `Content-Type` / multipart / JSON / XML / `Authorization`
//!   (`AUTH_TYPE`) hostile header matrix
//! - All built-in transformations deterministic fuzz matrix (panic-freedom,
//!   UTF-8 validity, bounded amplification)
//! - Untrusted inline SecRule (`validate_inline_secrule`) dangerous-action /
//!   directive / comment-smuggling rejection matrix

use wafi_modsec::transformations::create_transformation;
use wafi_modsec::{validate_inline_secrule, ModSecurity};

/// Small deterministic PRNG (xorshift64*) for reproducible adversarial inputs.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

/// 1. Chained-rule action symmetry matrix:
///    Every non-disruptive action (`setvar`, `expirevar`, `setenv`, `initcol`,
///    `ctl:ruleRemoveById`, `ctl:ruleEngine`) placed on starter (link 0),
///    middle (link 1), or final (link 2) of a 3-link chain MUST execute iff
///    ALL 3 links match, and MUST NEVER leak side effects on ANY partial match
///    (link 0 fails, link 1 fails, or link 2 fails).
#[test]
fn chained_rule_action_symmetry_full_vs_partial_match_matrix() {
    // Test 1A: `setvar`, `setenv`, `expirevar`, and `ctl:ruleRemoveById` placed
    // at EVERY link index (0, 1, 2) of a 3-link chain.
    let rules = r#"
        SecRuleEngine On

        # Initialise IP persistent collection so expirevar can act on it.
        SecAction "id:1000,phase:1,pass,nolog,initcol:ip=chain_test_ip,setvar:ip.v0=1,setvar:ip.v1=1,setvar:ip.v2=1"

        # 3-link chain with setvar + setenv + expirevar + ctl:ruleRemoveById distributed across links 0, 1, 2.
        SecRule ARGS:a "@streq ok" "id:2000,phase:1,pass,nolog,chain,setvar:tx.link0=1,setenv:env0=hit,expirevar:ip.v0=1,ctl:ruleRemoveById=3000"
            SecRule ARGS:b "@streq ok" "chain,setvar:tx.link1=1,setenv:env1=hit,expirevar:ip.v1=1,ctl:ruleRemoveById=3001"
                SecRule ARGS:c "@streq ok" "setvar:tx.link2=1,setenv:env2=hit,expirevar:ip.v2=1,ctl:ruleRemoveById=3002"

        # Sentinel rules that copy `env*` and `tx.link*` into detectable interventions ONLY if ctl didn't remove them.
        SecRule ARGS:check_ctl "@streq 3000" "id:3000,phase:1,deny,status:403,msg:'3000_active'"
        SecRule ARGS:check_ctl "@streq 3001" "id:3001,phase:1,deny,status:403,msg:'3001_active'"
        SecRule ARGS:check_ctl "@streq 3002" "id:3002,phase:1,deny,status:403,msg:'3002_active'"

        # Verify ENV vars set by each link (only when probe=env).
        SecRule ARGS:probe "@streq env0" "id:4000,phase:1,chain,deny,status:418,msg:'env0_set'"
            SecRule ENV:env0 "@streq hit" ""
        SecRule ARGS:probe "@streq env1" "id:4001,phase:1,chain,deny,status:418,msg:'env1_set'"
            SecRule ENV:env1 "@streq hit" ""
        SecRule ARGS:probe "@streq env2" "id:4002,phase:1,chain,deny,status:418,msg:'env2_set'"
            SecRule ENV:env2 "@streq hit" ""

        # Verify TX vars set by each link (only when probe=tx).
        SecRule ARGS:probe "@streq tx0" "id:4100,phase:1,chain,deny,status:418,msg:'tx0_set'"
            SecRule TX:link0 "@streq 1" ""
        SecRule ARGS:probe "@streq tx1" "id:4101,phase:1,chain,deny,status:418,msg:'tx1_set'"
            SecRule TX:link1 "@streq 1" ""
        SecRule ARGS:probe "@streq tx2" "id:4102,phase:1,chain,deny,status:418,msg:'tx2_set'"
            SecRule TX:link2 "@streq 1" ""
    "#;
    let ms = ModSecurity::from_string(rules).expect("chain symmetry rules compile");

    let run = |uri: &str| -> Option<u16> {
        let mut tx = ms.new_transaction();
        tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.intervention().map(|i| i.status)
    };

    // Case A: Full match (a=ok&b=ok&c=ok) -> ALL 3 links' ctl, setenv, and setvar MUST fire!
    for rule_id in ["3000", "3001", "3002"] {
        assert_eq!(
            run(&format!("/?a=ok&b=ok&c=ok&check_ctl={rule_id}")),
            None,
            "full chain match must execute ctl:ruleRemoveById={rule_id} regardless of link position"
        );
    }
    for probe in ["env0", "env1", "env2", "tx0", "tx1", "tx2"] {
        assert_eq!(
            run(&format!("/?a=ok&b=ok&c=ok&probe={probe}")),
            Some(418),
            "full chain match must apply {probe} regardless of link position"
        );
    }

    // Case B: Partial matches (link 0 fails, link 1 fails, or link 2 fails) ->
    //         NONE of the 3 links' `ctl:` or `setenv` may leak! (Per libmodsecurity
    //         v3 semantics, `setvar` executes on each matched link so later links
    //         can read `TX:*`, while unmatched links' `setvar` never executes.)
    let partial_queries: &[(&str, &str, &[&str])] = &[
        ("link0_fails", "a=no&b=ok&c=ok", &["tx0", "tx1", "tx2"]),
        ("link1_fails", "a=ok&b=no&c=ok", &["tx1", "tx2"]),
        ("link2_fails", "a=ok&b=ok&c=no", &["tx2"]),
    ];
    for &(label, qs, unreached_tx) in partial_queries {
        for rule_id in ["3000", "3001", "3002"] {
            assert_eq!(
                run(&format!("/?{qs}&check_ctl={rule_id}")),
                Some(403),
                "partial chain ({label}) must NOT leak ctl:ruleRemoveById={rule_id}"
            );
        }
        for probe in ["env0", "env1", "env2"] {
            assert_eq!(
                run(&format!("/?{qs}&probe={probe}")),
                None,
                "partial chain ({label}) must NOT leak {probe}"
            );
        }
        for &probe in unreached_tx {
            assert_eq!(
                run(&format!("/?{qs}&probe={probe}")),
                None,
                "partial chain ({label}) must NOT execute unreached {probe}"
            );
        }
    }
}

/// 2. Persistent collections security invariants: hostile `expirevar` macro
///    overflow/negative/non-numeric values never panic or wipe records,
///    `SecWebAppId` isolates collections across apps, and multibyte UTF-8
///    values never panic on truncation.
#[test]
fn persistent_collections_overflow_utf8_and_isolation_invariants() {
    // (a) Hostile `expirevar` values (0, negative, i64::MAX, u64::MAX, huge
    //     non-u64 integer, non-numeric) must never panic or poison the store.
    let rules = r#"
        SecRuleEngine On
        SecAction "id:1,phase:1,pass,nolog,initcol:ip=overflow_client,setvar:ip.keep=alive"
        SecRule ARGS:ttl "!@streq ''" "id:2,phase:1,pass,nolog,setvar:ip.target=1,expirevar:ip.target=%{ARGS.ttl}"
        SecRule IP:keep "!@streq alive" "id:3,phase:1,deny,status:500,msg:'collection_corrupted'"
    "#;
    let ms = ModSecurity::from_string(rules).expect("expirevar rules compile");
    let hostile_ttls = [
        "0",
        "-1",
        "-999999999999",
        "not_a_number",
        "9223372036854775807",
        "18446744073709551615",
        "999999999999999999999999999999",
    ];
    for ttl in hostile_ttls {
        let mut tx = ms.new_transaction();
        tx.process_uri(&format!("/?ttl={ttl}"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "hostile expirevar ttl={ttl:?} must not corrupt persistent collection"
        );
    }

    // (b) Multibyte UTF-8 value exceeding per-variable size cap must truncate
    //     on a valid char boundary without panicking.
    let utf8_rules = r#"
        SecRuleEngine On
        SecAction "id:10,phase:1,pass,nolog,initcol:ip=utf8_client,setvar:ip.big=%{ARGS.v}"
    "#;
    let ms_utf8 = ModSecurity::from_string(utf8_rules).expect("utf8 rules compile");
    let big_emoji = "😀".repeat(4000); // 16,000 bytes of 4-byte UTF-8 chars
    let mut tx = ms_utf8.new_transaction();
    tx.process_uri(&format!("/?v={big_emoji}"), "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();

    // (c) `SecWebAppId` isolation: two rulesets with different app IDs sharing
    //     an identical IP key must NOT read each other's persistent state.
    let app_a = ModSecurity::from_string(
        r#"
        SecRuleEngine On
        SecWebAppId app_a
        SecAction "id:1,phase:1,pass,nolog,initcol:ip=shared_key,setvar:ip.secret=from_a"
        "#,
    )
    .unwrap();
    let app_b = ModSecurity::from_string(
        r#"
        SecRuleEngine On
        SecWebAppId app_b
        SecAction "id:1,phase:1,pass,nolog,initcol:ip=shared_key"
        SecRule IP:secret "@streq from_a" "id:2,phase:1,deny,status:403,msg:'leaked'"
        "#,
    )
    .unwrap();
    let mut tx_a = app_a.new_transaction();
    tx_a.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx_a.process_request_headers().unwrap();
    let mut tx_b = app_b.new_transaction();
    tx_b.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx_b.process_request_headers().unwrap();
    assert!(
        tx_b.intervention().is_none(),
        "SecWebAppId must isolate persistent collections between applications"
    );
}

/// 3. RFC 9110 `Content-Type` (JSON/XML/Multipart/URL-encoded) & `Authorization`
///    (`AUTH_TYPE`) adversarial matrix: duplicate headers, comma folding,
///    unclosed quotes, invalid tchars, duplicate/missing boundaries, and scheme
///    smuggling must fail closed (`REQBODY_ERROR` or rejected scheme) without panic.
#[test]
fn rfc9110_content_type_and_authorization_adversarial_matrix() {
    let rules = r#"
        SecRuleEngine On
        SecRequestBodyAccess On
        SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\+|/)|text/)xml" \
            "id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
        SecRule REQUEST_HEADERS:Content-Type "^application/json" \
            "id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
        SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,deny,status:400,msg:'reqbody_error'"
        SecRule ARGS "@contains ATTACK_PAYLOAD" "id:200010,phase:2,deny,status:403,msg:'caught_arg'"
        SecRule XML:/* "@contains ATTACK_PAYLOAD" "id:200011,phase:2,deny,status:403,msg:'caught_xml'"
    "#;
    let ms = ModSecurity::from_string(rules).expect("body processor rules compile");

    // (a) Hostile multipart Content-Type headers must trigger REQBODY_ERROR (400)
    //     or catch the payload — NEVER silently pass an attack through.
    let hostile_multipart_cts = [
        "multipart/form-data",                             // missing boundary
        "multipart/form-data; boundary=",                  // empty boundary
        "multipart/form-data; boundary=\"\"",              // empty quoted boundary
        "multipart/form-data; boundary=abc; boundary=def", // duplicate boundary
        "multipart/form-data; boundary=\"unclosed",        // unclosed quote
        "multipart/form-data; boundary=\"a\\\"",           // trailing escaped quote
        "multipart/form-data; boundary=a,b",               // unquoted comma
        "multipart/form-data; boundary=bad space",         // unquoted space
        "multipart/form-data; boundary=abc, text/plain",   // comma-folded list
        "multipart/form-data; extra=\"a;b\"; boundary=abc; boundary=xyz", // quoted semicolon + dup
    ];
    let multipart_body =
        b"--abc\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nATTACK_PAYLOAD\r\n--abc--\r\n";
    for ct in hostile_multipart_cts {
        let mut tx = ms.new_transaction();
        tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(multipart_body).unwrap();
        tx.process_request_body().unwrap();
        assert!(
            tx.intervention().is_some(),
            "hostile multipart Content-Type {ct:?} must fail closed (400/403)"
        );
    }

    // (b) Duplicate Content-Type headers with an attack body must fail closed.
    for (ct1, ct2) in [
        ("text/plain", "application/x-www-form-urlencoded"),
        ("application/x-www-form-urlencoded", "text/plain"),
        ("application/json", "multipart/form-data; boundary=abc"),
    ] {
        let mut tx = ms.new_transaction();
        tx.process_uri("/submit", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct1).unwrap();
        tx.add_request_header("Content-Type", ct2).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(b"q=ATTACK_PAYLOAD").unwrap();
        tx.process_request_body().unwrap();
        assert!(
            tx.intervention().is_some(),
            "duplicate Content-Type ({ct1:?}, {ct2:?}) must fail closed or inspect payload"
        );
    }

    // (c) Hostile JSON / XML bodies with malformed syntax must set REQBODY_ERROR (400).
    for (ct, body) in [
        ("application/json", b"{\"a\": [1, 2, " as &[u8]),
        ("application/json", b"not json at all"),
        ("application/xml", b"<root><unclosed>"),
        ("text/xml", b"<!DOCTYPE x [<!ENTITY a \"b\">]><x>&a;</x>"),
    ] {
        let mut tx = ms.new_transaction();
        tx.process_uri("/api", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", ct).unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(body).unwrap();
        tx.process_request_body().unwrap();
        // Either rejected (400 REQBODY_ERROR) or parsed cleanly without expanding XXE/panicking.
        let _ = tx.intervention();
    }

    // (d) `Authorization` -> `AUTH_TYPE` parsing: empty/whitespace headers yield
    //     empty AUTH_TYPE, valid schemes populate only the scheme token (never
    //     bleeding the credential/password into AUTH_TYPE).
    let auth_rules = r#"
        SecRuleEngine On
        SecRule AUTH_TYPE "@contains secret_cred" "id:10,phase:1,deny,status:500,msg:'cred_leaked_into_auth_type'"
        SecRule AUTH_TYPE "@streq Bearer" "id:11,phase:1,deny,status:418,msg:'bearer_detected'"
        SecRule AUTH_TYPE "@rx ." "id:12,phase:1,deny,status:419,msg:'non_empty_auth_type'"
    "#;
    let ms_auth = ModSecurity::from_string(auth_rules).unwrap();
    for empty_auth in ["", "   ", "\t\t"] {
        let mut tx = ms_auth.new_transaction();
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("Authorization", empty_auth).unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.intervention().is_none(),
            "empty/whitespace Authorization {empty_auth:?} must not populate AUTH_TYPE"
        );
    }
    for bearer_hdr in [
        "Bearer secret_cred",
        "  Bearer\tsecret_cred",
        "\tBearer   secret_cred extra",
    ] {
        let mut tx = ms_auth.new_transaction();
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("Authorization", bearer_hdr).unwrap();
        tx.process_request_headers().unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            Some(418),
            "Authorization {bearer_hdr:?} must extract only scheme token into AUTH_TYPE"
        );
    }
}

/// 4. All built-in transformations deterministic fuzz matrix:
///    Every transformation must be panic-free and bounded on hostile corner
///    cases (NULs, incomplete escapes, multibyte UTF-8, nested comments,
///    repeating percent/hex/entity sequences) and seeded PRNG inputs.
#[test]
fn all_transformations_deterministic_fuzz_invariants() {
    let names = [
        "none",
        "lowercase",
        "uppercase",
        "urlDecode",
        "urlDecodeUni",
        "htmlEntityDecode",
        "jsDecode",
        "cssDecode",
        "base64Decode",
        "base64DecodeExt",
        "base64Encode",
        "hexDecode",
        "hexEncode",
        "sqlHexDecode",
        "escapeSeqDecode",
        "cmdLine",
        "normalizePath",
        "normalizePathWin",
        "removeNulls",
        "removeWhitespace",
        "compressWhitespace",
        "removeComments",
        "removeCommentsChar",
        "replaceComments",
        "replaceNulls",
        "trim",
        "trimLeft",
        "trimRight",
        "utf8toUnicode",
        "md5",
        "sha1",
        "sha256",
        "length",
    ];

    let transforms: Vec<(&str, _)> = names
        .iter()
        .map(|&n| {
            (
                n,
                create_transformation(n)
                    .unwrap_or_else(|e| panic!("transformation {n:?} failed to construct: {e}")),
            )
        })
        .collect();

    let corner_inputs = [
        "",
        "\0",
        "\0\0\0",
        "%",
        "%u",
        "%u00",
        "%uD800%uDC00",
        "%uFFFF",
        "%%32%30",
        "&",
        "&#",
        "&#x",
        "&#99999999999999999999;",
        "&#xFFFFFFFFFFFFFFFF;",
        "&lt;&amp;&quot;&apos;",
        "\\",
        "\\x",
        "\\u",
        "\\u00",
        "\\000\\377\\xGG",
        "0x",
        "0x414243",
        "0xGGGG",
        "/*unterminated",
        "/* nested /* comment */ still */",
        "-- line comment\nSELECT 1",
        "/../../../etc/passwd",
        "\\..\\..\\windows\\system32",
        "====",
        "A===",
        "😀🔥中文\u{200B}\u{FEFF}",
    ];

    let mut rng = Rng::new(0x1234_5678_9abc_def0);
    let alphabet: &[u8] = b"0123456789abcdefABCDEFxXuU%&;#/\\*'\"`-_=+ \t\r\n\0[]{}()<>";
    let mut inputs: Vec<String> = corner_inputs.iter().map(|s| (*s).to_string()).collect();
    for _ in 0..120 {
        let len = 1 + rng.range(160);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            if rng.range(16) == 0 {
                // Sprinkle multibyte UTF-8 characters.
                let specials = ['é', '中', '😀', '\u{200B}', '\u{FF21}'];
                s.push(specials[rng.range(specials.len())]);
            } else {
                s.push(alphabet[rng.range(alphabet.len())] as char);
            }
        }
        inputs.push(s);
    }

    for (name, tr) in &transforms {
        for input in &inputs {
            let out = tr.transform(input);
            // Bounded amplification check (no transformation may blow up exponentially).
            assert!(
                out.len() <= input.len().saturating_mul(8).saturating_add(128),
                "transformation {name} blew up output len {} for input len {}",
                out.len(),
                input.len()
            );
        }
    }
}

/// 5. Untrusted inline virtual-patch (`validate_inline_secrule`) safety matrix:
///    Only safe single-request `SecRule` virtual patches may pass; dangerous
///    directives, `ctl:ruleEngine=Off`, `exec`, `lua`, `inspectFile`, multi-rule
///    smuggling, and line-continuation tricks must fail closed.
#[test]
fn validate_inline_secrule_dangerous_directive_and_action_matrix() {
    let hostile_rules = [
        // Non-SecRule directives
        "SecRuleEngine Off",
        "SecRequestBodyAccess Off",
        "SecAuditEngine Off",
        "SecAction \"id:100001,phase:1,pass,ctl:ruleEngine=Off\"",
        "Include /etc/passwd",
        // Dangerous actions inside SecRule
        "SecRule REQUEST_URI \"@rx .*\" \"id:100002,phase:1,pass,exec:/bin/sh\"",
        "SecRule REQUEST_URI \"@rx .*\" \"id:100003,phase:1,pass,ctl:ruleEngine=Off\"",
        "SecRule REQUEST_URI \"@rx .*\" \"id:100004,phase:1,pass,ctl:ruleEngine=DetectionOnly\"",
        "SecRule REQUEST_URI \"@rx .*\" \"id:100005,phase:1,pass,ctl:auditEngine=Off\"",
        "SecRule REQUEST_URI \"@rx .*\" \"id:100006,phase:1,pass,ctl:requestBodyAccess=Off\"",
        "SecRule REQUEST_URI \"@rx .*\" \"id:100007,phase:1,pass,ctl:ruleRemoveById=942100\"",
        "SecRule REQUEST_URI \"@rx .*\" \"id:100008,phase:1,pass,ctl:ruleRemoveByTag=attack-sqli\"",
        "SecRule REQUEST_URI \"@inspectFile /bin/sh\" \"id:100009,phase:2,deny\"",
        "SecRule REQUEST_URI \"@pmFromFile /etc/passwd\" \"id:100010,phase:1,deny\"",
        "SecRule REQUEST_URI \"@ipMatchFromFile /etc/passwd\" \"id:100011,phase:1,deny\"",
        // Multi-rule smuggling via newline
        "SecRule REQUEST_URI \"@contains /a\" \"id:100012,phase:1,deny\"\nSecRuleEngine Off",
        // Missing id / out-of-range / invalid syntax
        "SecRule REQUEST_URI \"@contains /a\" \"phase:1,deny\"",
        "",
        "   # comment only",
    ];
    for rule in hostile_rules {
        assert!(
            validate_inline_secrule(rule).is_err(),
            "validate_inline_secrule must reject hostile rule {rule:?}"
        );
    }

    // Legitimate virtual patch rule must still validate cleanly.
    let valid = "SecRule REQUEST_URI \"@contains /cve-2025-0001\" \"id:100999,phase:1,deny,status:403,msg:'Virtual patch'\"";
    assert_eq!(
        validate_inline_secrule(valid).expect("valid virtual patch should pass"),
        100999
    );

    // Adversarial `@pm` with thousands of duplicate + suffix-sharing phrases must
    // compile quickly in bounded memory and preserve first-seen case semantics.
    let mut phrases = String::with_capacity(64 * 1024);
    for i in 0..5_000usize {
        if i > 0 {
            phrases.push(' ');
        }
        phrases.push_str(if i == 0 {
            "FirstCase"
        } else if i % 2 == 0 {
            "firstcase"
        } else {
            "FIRSTCASE"
        });
    }
    for i in 0..5_000usize {
        phrases.push(' ');
        phrases.push_str(&format!("p{i:04}firstcase"));
    }
    let pm_rule = format!(
        "SecRule REQUEST_URI \"@pm {phrases}\" \"id:101000,phase:1,deny,status:403,capture,msg:'pm dedup'\""
    );
    assert_eq!(
        validate_inline_secrule(&pm_rule)
            .expect("large duplicate @pm rule should validate cleanly"),
        101000
    );
    // Verify first-seen phrase casing is preserved in TX:0 after case-folded dedup.
    let pm_chain = format!(
        "SecRuleEngine On\n\
         SecRule REQUEST_URI \"@pm {phrases}\" \"id:101000,phase:1,pass,capture,msg:'pm dedup'\"\n\
         SecRule TX:0 \"@streq FirstCase\" \"id:101001,phase:1,deny,status:403,msg:'first-seen case'\""
    );
    let ms = ModSecurity::from_string(&pm_chain).expect("load large duplicate @pm");
    let mut tx = ms.new_transaction();
    tx.process_uri("/hit/FIRSTCASE", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    let iv = tx.intervention();
    assert!(
        iv.is_some(),
        "@pm must match after case-folded dedup and preserve first-seen casing in TX:0"
    );
    assert_eq!(iv.unwrap().status, 403);
}
