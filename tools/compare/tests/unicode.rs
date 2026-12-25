//! Unicode text handling in wafi-common against the crates it replaced:
//!
//! - `unicode::nfc` and `is_nfc` against `icu_normalizer` 2.4.0 (what
//!   `idna` 1.1.0 normalized with) and `unicode-normalization`;
//! - `idna::to_ascii` and `to_unicode` (UTS #46, nontransitional, every
//!   check on) against `idna` 1.1.0, and `idna::punycode` against its
//!   Punycode;
//! - `idna::hostname` and `idn_hostname` against `jsonschema` 0.67.0's
//!   `hostname` and `idn-hostname` formats, which they replaced;
//! - `ecma_regex` against V8 (`new RegExp(p, "u")` in Node.js, where
//!   `node` is on the PATH), as no replaced crate checked ECMA-262 syntax
//!   (`jsonschema` checked `format: regex` with `fancy-regex`'s syntax,
//!   and the Rust ECMA-262 engines are laxer than the specification).
//!
//! Deliberate differences (README.md): ours follows Unicode 18 (UCD 18,
//! IdnaTestV2 18); the crates follow older versions, so characters
//! assigned, or given new properties, since differ (src/diff/unicode.rs,
//! `newer_unicode`). The hostname formats' differences are below.

use wafi_common::{ecma_regex, idna};
use wafi_compare::diff::unicode::{self as diff, newer_unicode};
use wafi_compare::{self as compare, Rng, each, same};

/// Text likely to change under NFC: letters with combining marks in
/// random order, Hangul jamo, singletons, compatibility characters.
fn normalizable(rng: &mut Rng, _: usize) -> String {
    let mut s = String::new();
    for _ in 0..rng.usize(0..16) {
        let c = match rng.u8(..8) {
            0 => char::from_u32(rng.u32(0x300..0x370)).unwrap(),
            1 => char::from_u32(rng.u32(0x1100..0x1200)).unwrap(),
            2 => char::from_u32(rng.u32(0xac00..0xd7a4)).unwrap(),
            3 => [
                '\u{212b}', '\u{2126}', '\u{0344}', '\u{0f73}', '\u{1e9b}', '\u{fb2c}', '\u{0958}',
            ][rng.usize(..7)],
            4 => char::from_u32(rng.u32(0x591..0x5c8)).unwrap_or('a'),
            _ => compare::char(rng),
        };
        s.push(c);
    }
    s
}

#[test]
fn nfc_agrees() {
    each("nfc", 300_000, normalizable, |s| diff::nfc(s));
}

/// Domain names: labels of ASCII, of other scripts (to be mapped,
/// normalized, Punycode-encoded), A-labels (`xn--`, valid and not),
/// with hyphens, joiners, right-to-left text, the four full stops,
/// lengths around 63 and 253.
fn domain(rng: &mut Rng, _: usize) -> String {
    let mut labels = Vec::new();
    for _ in 0..rng.usize(1..5) {
        let label = match rng.u8(..10) {
            0..=2 => String::from_utf8({
                let n = rng.usize(0..12);
                compare::from_alphabet(rng, b"abcxyz019-", n)
            })
            .unwrap(),
            3 => {
                let n = rng.usize(1..6);
                compare::text(rng, n)
            }
            4 => {
                let t = {
                    let n = rng.usize(1..6);
                    compare::text(rng, n)
                };
                match idna::punycode::encode(&t) {
                    Some(p) => format!("xn--{p}"),
                    None => t,
                }
            }
            5 => format!(
                "xn--{}",
                String::from_utf8({
                    let n = rng.usize(0..10);
                    compare::from_alphabet(rng, b"abc019-", n)
                })
                .unwrap()
            ),
            6 => [
                "a\u{200d}b",
                "\u{0628}\u{0660}",
                "\u{05d0}1",
                "ab--cd",
                "-a",
                "a-",
                "Ａｂｃ",
                "ß",
                "ς",
                "İ",
                "\u{0640}\u{07fa}",
                "a\u{00b7}l",
                "\u{30fb}",
                "\u{0663}\u{06f3}",
            ][rng.usize(..14)]
            .to_string(),
            7 => "a".repeat([62, 63, 64][rng.usize(..3)]),
            8 => normalizable(rng, 0),
            _ => String::from_utf8({
                let n = rng.usize(1..6);
                compare::from_alphabet(rng, b"ABCdef_ !*", n)
            })
            .unwrap(),
        };
        labels.push(label);
    }
    let dot = [".", ".", ".", "\u{3002}", "\u{ff0e}", "\u{ff61}"][rng.usize(..6)];
    let mut name = labels.join(dot);
    if rng.u8(..8) == 0 {
        name.push('.');
    }
    if rng.u8(..20) == 0 {
        name = format!("{}.{}", "abcdefghij.".repeat(23), name);
    }
    name
}

#[test]
fn uts46_agrees() {
    each("uts46", 200_000, domain, |name| diff::uts46(name));
}

#[test]
fn punycode_agrees() {
    each(
        "punycode",
        300_000,
        |rng, i| match i % 3 {
            0 => {
                let n = rng.usize(0..20);
                compare::text(rng, n)
            }
            1 => String::from_utf8({
                let n = rng.usize(0..20);
                compare::from_alphabet(rng, b"abcdefxyzABC0123456789-", n)
            })
            .unwrap(),
            _ => idna::punycode::encode(&{
                let n = rng.usize(0..10);
                compare::text(rng, n)
            })
            .unwrap_or_default(),
        },
        |s| diff::punycode(s),
    );
}

/// The formats `jsonschema` 0.67.0 checked these with.
fn format_validator(format: &str) -> jsonschema::Validator {
    jsonschema::options()
        .should_validate_formats(true)
        .build(&serde_json::json!({"$schema": "http://json-schema.org/draft-07/schema#", "format": format}))
        .unwrap()
}

/// `hostname` exactly for names without A-labels; with them ours checks
/// the A-labels (draft 7 on, as the JSON Schema Test Suite has it), which
/// `jsonschema` did not, so only one way. `idn-hostname` only one way too: `jsonschema` 0.67.0
/// took almost any text (empty labels, spaces, controls, labels over 63
/// bytes), ours what RFC 5890 to 5893 and UTS #46 allow (and the JSON
/// Schema Test Suite checks; README.md). So what ours takes, `jsonschema`
/// took, and `idna`'s strict ToASCII takes too.
#[test]
fn hostname_formats_agree() {
    use ::idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
    let hostname = format_validator("hostname");
    let idn_hostname = format_validator("idn-hostname");
    let uts46 = Uts46::new();
    let (mut stricter, mut newer) = (0, 0);
    each("hostname formats", 100_000, domain, |name| {
        let value = serde_json::Value::String(name.clone());
        let (ours, theirs) = (idna::hostname(name, true), hostname.is_valid(&value));
        let strict = |name: &str| {
            uts46
                .to_ascii(
                    name.as_bytes(),
                    AsciiDenyList::STD3,
                    Hyphens::Check,
                    DnsLength::VerifyAllowRootDot,
                )
                .is_ok()
        };
        if ours && reserved_ldh(name) {
            // `ab--cd`: RFC 1123 takes it; jsonschema and UTS #46's
            // CheckHyphens refuse labels with `--` third and fourth that
            // are not A-labels (README.md).
        } else if name.to_ascii_lowercase().contains("xn--") {
            // A-labels: as idna's strict ToASCII takes them (jsonschema
            // refused some valid ones, `xn--f-1bb`).
            if ours
                && !strict(name)
                && !newer_unicode(
                    &idna::to_unicode(name, Default::default())
                        .unwrap_or_default()
                        .join("."),
                )
            {
                return Err("hostname: ours took an A-label idna refuses".into());
            }
        } else {
            same("hostname", ours, theirs)?;
        }
        if !idna::idn_hostname(name) {
            stricter += usize::from(idn_hostname.is_valid(&value));
            return Ok(());
        }
        if newer_unicode(name) {
            newer += 1;
            return Ok(());
        }
        same(
            "idn-hostname (jsonschema took it)",
            true,
            idn_hostname.is_valid(&value),
        )?;
        same("idn-hostname (idna's ToASCII takes it)", true, strict(name))
    });
    eprintln!(
        "idn-hostname: {stricter} names jsonschema took and ours refuses; {newer} newer than idna's Unicode"
    );
}

/// Whether a label has `--` third and fourth (RFC 5890's reserved LDH
/// labels).
fn reserved_ldh(name: &str) -> bool {
    name.split('.')
        .any(|l| l.get(2..4) == Some("--") && !l.to_ascii_lowercase().starts_with("xn"))
}

/// Patterns: random ones from the syntax's pieces, which are mostly
/// invalid somewhere; and edits of valid ones.
fn pattern(rng: &mut Rng, _: usize) -> String {
    const PIECES: &[&str] = &[
        "a",
        "b",
        ".",
        "^",
        "$",
        "|",
        "(",
        ")",
        "(?:",
        "(?=",
        "(?!",
        "(?<=",
        "(?<!",
        "(?<n>",
        "(?<m>",
        "\\k<n>",
        "\\1",
        "\\2",
        "\\10",
        "[",
        "]",
        "[^",
        "-",
        "a-z",
        "z-a",
        "\\d",
        "\\w",
        "\\s",
        "\\b",
        "\\B",
        "\\p{L}",
        "\\p{Script=Greek}",
        "\\P{Lu}",
        "\\p{Bogus}",
        "\\u0041",
        "\\u{1F600}",
        "\\x41",
        "\\c",
        "\\cA",
        "\\0",
        "\\/",
        "\\-",
        "\\a",
        "*",
        "+",
        "?",
        "*?",
        "{2}",
        "{2,}",
        "{2,3}",
        "{3,2}",
        "{",
        "}",
        "{,3}",
        "\\",
        "\\.",
        "(?i:",
        "(?-i:",
        "(?i-m:",
        "é",
        "😀",
    ];
    (0..rng.usize(0..8))
        .map(|_| PIECES[rng.usize(..PIECES.len())])
        .collect()
}

/// Which of `patterns` V8 compiles in Unicode mode, if Node.js is at
/// hand.
fn v8_valid(patterns: &[String]) -> Option<Vec<bool>> {
    use std::io::Write as _;
    let script = r#"
        const input = require("fs").readFileSync(0, "utf8");
        const out = JSON.parse(input).map(p => { try { new RegExp(p, "u"); return true; } catch (e) { return false; } });
        process.stdout.write(JSON.stringify(out));
    "#;
    let mut child = std::process::Command::new("node")
        .args(["-e", script])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let input = serde_json::to_vec(patterns).unwrap();
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let output = child.wait_with_output().ok()?;
    serde_json::from_slice(&output.stdout).ok()
}

#[test]
fn ecma_regex_agrees_with_v8() {
    let mut rng = compare::rng("ecma regex");
    let patterns: Vec<String> = (0..compare::iterations(200_000))
        .map(|i| pattern(&mut rng, i))
        .collect();
    let Some(v8) = v8_valid(&patterns) else {
        eprintln!("node not found; skipping");
        return;
    };
    let mut disagreements: Vec<(&String, bool, bool)> = patterns
        .iter()
        .zip(v8)
        .filter_map(|(p, v8)| {
            let ours = ecma_regex::is_valid(p);
            (ours != v8).then_some((p, ours, v8))
        })
        .collect();
    disagreements.sort();
    disagreements.dedup();
    for (p, ours, v8) in disagreements.iter().take(40) {
        eprintln!("{p:?}: ours {ours}, V8 {v8}");
    }
    assert!(
        disagreements.is_empty(),
        "{} patterns read differently",
        disagreements.len()
    );
}
