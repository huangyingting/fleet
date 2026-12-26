//! IDNA against web-platform-tests' `url/resources/toascii.json` and
//! Punycode against RFC 3492's sample strings (section 7.1).
//!
//! Data: `scripts/testdata/fetch.sh wpt rfc`, read from `$WAFI_TEST_DATA`;
//! skipped when `WAFI_TEST_DATA` is unset.
//!
//! toascii.json is the URL Standard's "domain to ASCII" (not strict): UTS #46
//! ToASCII, nontransitional, with CheckHyphens, UseSTD3ASCIIRules and
//! VerifyDnsLength off and CheckBidi and CheckJoiners on. A case tagged
//! `urlStandardOnly` also refuses what a URL host may not contain (the
//! forbidden domain code points), which is checked here after ToASCII.

use std::path::PathBuf;

use wafi_common::idna::{self, Options, punycode};

/// `(input, reason)`: deliberate deviations from toascii.json.
const DEVIATIONS: &[(&str, &str)] = &[
    // The URL Standard now hands an ASCII domain back lowercased without
    // looking into its `xn--` labels; UTS #46 ToASCII (what JSON Schema's
    // `hostname` and `idn-hostname` mean, and IdnaTestV2) decodes and
    // checks them.
    ("xn--a", URL_ASCII),
    ("xn--a.xn--zca", URL_ASCII),
    ("xn--ls8h=", URL_ASCII),
    ("xn--1ug.example", URL_ASCII),
    ("xn--a-yoc", URL_ASCII),
    ("xn--zn7c.com", URL_ASCII),
    ("xn--0.com", URL_ASCII),
];

const URL_ASCII: &str = "URL Standard: ASCII domains are not checked (UTS #46 checks xn-- labels)";

fn data_dir() -> Option<PathBuf> {
    let Some(root) = std::env::var_os("WAFI_TEST_DATA") else {
        eprintln!("WAFI_TEST_DATA unset: skipping (see scripts/testdata/fetch.sh)");
        return None;
    };
    Some(PathBuf::from(root))
}

/// The URL Standard's forbidden domain code points.
fn forbidden_domain(c: char) -> bool {
    matches!(
        c,
        '\0'..='\u{1f}'
            | ' '
            | '#'
            | '%'
            | '/'
            | ':'
            | '<'
            | '>'
            | '?'
            | '@'
            | '['
            | '\\'
            | ']'
            | '^'
            | '|'
            | '\u{7f}'
    )
}

#[test]
fn wpt_toascii() {
    let Some(root) = data_dir() else { return };
    let path = root.join("wpt/toascii.json");
    let cases: Vec<serde_json::Value> = serde_json::from_slice(
        &std::fs::read(&path)
            .unwrap_or_else(|e| panic!("{}: {e}: run scripts/testdata/fetch.sh", path.display())),
    )
    .unwrap();
    let options = Options {
        check_hyphens: false,
        check_bidi: true,
        check_joiners: true,
        use_std3_ascii_rules: false,
        verify_dns_length: false,
    };
    let (mut passed, mut failed, mut deviations) = (0, Vec::new(), Vec::new());
    for case in cases.iter().filter(|c| c.is_object()) {
        let input = case["input"].as_str().unwrap();
        let expected = case["output"].as_str();
        let got = std::panic::catch_unwind(|| idna::to_ascii(input, options));
        let got = match got {
            Err(_) => {
                failed.push(format!("{input:?}: panicked"));
                continue;
            }
            Ok(got) => got.ok().filter(|ascii| {
                !(case["urlStandardOnly"].as_bool() == Some(true)
                    && (ascii.is_empty() || ascii.chars().any(forbidden_domain)))
            }),
        };
        if got.as_deref() == expected {
            passed += 1;
        } else if let Some((_, why)) = DEVIATIONS.iter().find(|(i, _)| *i == input) {
            deviations.push(format!("{input:?}: {got:?}, expected {expected:?} [{why}]"));
        } else {
            failed.push(format!(
                "{input:?} ({}): {got:?}, expected {expected:?}",
                case["comment"].as_str().unwrap_or("")
            ));
        }
    }
    println!(
        "WPT toascii.json: {passed} passed, {} failed, {} documented deviations",
        failed.len(),
        deviations.len()
    );
    for line in &deviations {
        println!("  DEVIATION {line}");
    }
    for line in &failed {
        println!("  FAIL {line}");
    }
    assert!(failed.is_empty(), "{} failures", failed.len());
}

/// RFC 3492 7.1: `(X) name` then `u+XXXX` code points (`U+` marks a
/// mixed-case annotation, which does not change the code point), then
/// `Punycode: ...` with `\` continuing a line.
fn rfc3492_samples(text: &str) -> Vec<(String, String, String)> {
    let section = text
        // (The last mention: the first is the table of contents.)
        .rsplit_once("7.1 Sample strings")
        .and_then(|(_, rest)| rest.split_once("7.2 Decoding traces"))
        .map(|(s, _)| s)
        .expect("RFC 3492 section 7.1");
    let mut out = Vec::new();
    let (mut name, mut points, mut puny, mut continued) =
        (String::new(), String::new(), String::new(), false);
    for line in section.lines() {
        let t = line.trim();
        if continued {
            let part = t.trim_end_matches('\\');
            puny.push_str(part);
            continued = t.ends_with('\\');
            if !continued {
                out.push((name.clone(), points.clone(), std::mem::take(&mut puny)));
            }
            continue;
        }
        if t.starts_with('(') && t.as_bytes().get(2) == Some(&b')') {
            name = t.to_string();
            points.clear();
        } else if let Some(p) = t.strip_prefix("Punycode:") {
            let p = p.trim();
            puny = p.trim_end_matches('\\').to_string();
            continued = p.ends_with('\\');
            if !continued {
                out.push((name.clone(), points.clone(), std::mem::take(&mut puny)));
            }
        } else {
            for word in t.split_whitespace() {
                if let Some(hex) = word.strip_prefix("u+").or_else(|| word.strip_prefix("U+"))
                    && let Some(c) = u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                {
                    points.push(c);
                }
            }
        }
    }
    out
}

#[test]
fn rfc3492_sample_strings() {
    let Some(root) = data_dir() else { return };
    let text = std::fs::read_to_string(root.join("rfc/rfc3492.txt"))
        .expect("rfc3492.txt: run scripts/testdata/fetch.sh");
    let samples = rfc3492_samples(&text);
    assert!(samples.len() >= 19, "found {} samples", samples.len());
    let mut failed = Vec::new();
    for (name, unicode, puny) in &samples {
        match punycode::decode(puny) {
            Some(decoded) if &decoded == unicode => {}
            other => failed.push(format!("{name}: decode {puny:?} = {other:?}")),
        }
        // Encoders need not reproduce the mixed-case annotation.
        match punycode::encode(unicode) {
            Some(encoded) if encoded.eq_ignore_ascii_case(puny) => {}
            other => failed.push(format!("{name}: encode = {other:?}, expected {puny:?}")),
        }
    }
    println!(
        "RFC 3492 samples: {} decoded and encoded, {} failed",
        samples.len(),
        failed.len()
    );
    for line in &failed {
        println!("  FAIL {line}");
    }
    assert!(failed.is_empty());
}

/// The host of an `http(s)://` URL as the URL Standard's parser finds it
/// (tabs and newlines removed, userinfo and port cut off), percent-decoded;
/// `None` for hosts this test leaves out: IPv6 literals, and names ending
/// in a number (the IPv4 parser's).
fn url_host(input: &str) -> Option<Vec<u8>> {
    let trimmed = input.trim_matches(|c: char| c <= ' ');
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let rest = cleaned.split_once(':')?.1.trim_start_matches(['/', '\\']);
    let authority = &rest[..rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len())];
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if host.starts_with('[') {
        return None;
    }
    let host = host.rsplit_once(':').map_or(host, |(h, _)| h);
    let decoded = wafi_common::percent::decode(host.as_bytes()).into_owned();
    let last = String::from_utf8_lossy(&decoded);
    let last = last.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    let numeric = !last.is_empty()
        && (last.bytes().all(|b| b.is_ascii_digit())
            || last.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("0x")));
    (!numeric).then_some(decoded)
}

/// `urltestdata.json`'s `http(s)` URLs without a base: the host must come
/// out as `hostname` (through ToASCII as in [`wpt_toascii`]), or be refused
/// where the URL is a failure.
#[test]
fn wpt_urltestdata_hosts() {
    let Some(root) = data_dir() else { return };
    let cases: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(root.join("wpt/urltestdata.json")).unwrap()).unwrap();
    let options = Options {
        check_hyphens: false,
        check_bidi: true,
        check_joiners: true,
        use_std3_ascii_rules: false,
        verify_dns_length: false,
    };
    let (mut passed, mut skipped, mut deviations, mut failed) = (0, 0, 0, Vec::new());
    for case in cases.iter().filter(|c| c.is_object()) {
        let input = case["input"].as_str().unwrap();
        let special = ["http://", "https://"]
            .iter()
            .any(|s| input.trim_start().to_ascii_lowercase().starts_with(s));
        if !special || !matches!(case["base"].as_str(), None | Some("about:blank")) {
            continue;
        }
        let Some(host) = url_host(input) else {
            skipped += 1;
            continue;
        };
        let failure = case["failure"].as_bool() == Some(true);
        let text = String::from_utf8_lossy(&host);
        let got = if host.is_empty() {
            None
        } else {
            idna::to_ascii(&text, options)
                .ok()
                .filter(|a| !a.is_empty() && !a.chars().any(forbidden_domain))
        };
        let want = case["hostname"].as_str();
        if failure && got.is_none() || !failure && got.as_deref() == want {
            passed += 1;
        } else if !failure
            && text.is_ascii()
            && text
                .split('.')
                .any(|l| l.to_ascii_lowercase().starts_with("xn--"))
        {
            // As in toascii.json: the URL Standard does not check ASCII names.
            deviations += 1;
        } else if failure {
            // A failure for another reason than the host (the port, a
            // path character): not this reader's to report.
            if std::env::var_os("WAFI_VERBOSE").is_some() {
                println!("  FAILURE ELSEWHERE? {input:?}: host {text:?} gives {got:?}");
            }
            skipped += 1;
        } else {
            failed.push(format!(
                "{input:?}: host {text:?} gives {got:?}, expected {want:?}"
            ));
        }
    }
    println!(
        "WPT urltestdata hosts: {passed} passed, {} failed, {deviations} ASCII xn-- names (deviation), {skipped} not applicable (IP addresses, failures elsewhere)",
        failed.len()
    );
    for line in &failed {
        println!("  FAIL {line}");
    }
    assert!(failed.is_empty(), "{} failures", failed.len());
}
