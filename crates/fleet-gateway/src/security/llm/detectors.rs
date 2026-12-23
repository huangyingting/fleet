//! Sensitive-data detectors for prompts and completions: personal data
//! (contact details, payment cards, IBANs, national IDs across Asia) and
//! credentials. Formats are matched by regex and confirmed by checksums or
//! date checks where the scheme has them, to keep false positives down.
//!
//! Word boundaries are checked by hand (ASCII letters and digits only):
//! `\b` does not separate digits from CJK text, where IDs often appear
//! without spaces ("身份证号11010519491231002X").

use regex::Regex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Pii,
    Secret,
}

/// A detected span (byte offsets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub kind: String,
    pub class: Class,
    pub start: usize,
    pub end: usize,
}

type Validator = fn(&str) -> bool;

pub struct Detector {
    pub name: String,
    pub class: Class,
    regex: Regex,
    validate: Option<Validator>,
    /// Require non-alphanumeric characters around the match.
    bounded: bool,
}

fn digits(s: &str) -> Vec<u32> {
    s.chars().filter_map(|c| c.to_digit(10)).collect()
}

fn luhn(s: &str) -> bool {
    let d = digits(s);
    if !(13..=19).contains(&d.len()) {
        return false;
    }
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            if i % 2 == 1 {
                if x * 2 > 9 { x * 2 - 9 } else { x * 2 }
            } else {
                x
            }
        })
        .sum();
    sum.is_multiple_of(10) && matches!(d[0], 2..=6)
}

fn iban(s: &str) -> bool {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !(15..=34).contains(&compact.len()) {
        return false;
    }
    let rearranged = format!("{}{}", &compact[4..], &compact[..4]);
    let mut remainder: u64 = 0;
    for c in rearranged.chars() {
        let Some(v) = c.to_digit(36) else {
            return false;
        };
        for digit in v.to_string().chars() {
            remainder = (remainder * 10 + u64::from(digit.to_digit(10).unwrap())) % 97;
        }
    }
    remainder == 1
}

fn phone(s: &str) -> bool {
    (8..=15).contains(&digits(s).len())
}

fn ipv4(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified())
}

fn date(yy: u32, mm: u32, dd: u32) -> bool {
    let _ = yy;
    (1..=12).contains(&mm) && (1..=31).contains(&dd)
}

fn cn_resident_id(s: &str) -> bool {
    const W: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    let chars: Vec<char> = s.chars().collect();
    if chars.len() != 18 {
        return false;
    }
    let sum: u32 = chars[..17]
        .iter()
        .zip(W)
        .map(|(c, w)| c.to_digit(10).unwrap_or(0) * w)
        .sum();
    let check = b"10X98765432"[(sum % 11) as usize] as char;
    chars[17].to_ascii_uppercase() == check
}

fn hk_id(s: &str) -> bool {
    let clean: Vec<char> = s.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    let (letters, rest) =
        clean.split_at(clean.iter().take_while(|c| c.is_ascii_alphabetic()).count());
    if !(1..=2).contains(&letters.len()) || rest.len() != 7 {
        return false;
    }
    let mut values: Vec<u32> = Vec::new();
    if letters.len() == 1 {
        values.push(36);
    }
    values.extend(letters.iter().map(|c| c.to_digit(36).unwrap()));
    values.extend(rest[..6].iter().map(|c| c.to_digit(10).unwrap_or(99)));
    let sum: u32 = values.iter().zip((2..=9).rev()).map(|(v, w)| v * w).sum();
    let check = match 11 - sum % 11 {
        10 => 'A',
        11 => '0',
        n => char::from_digit(n, 10).unwrap(),
    };
    rest[6].to_ascii_uppercase() == check
}

fn tw_id(s: &str) -> bool {
    const LETTERS: &str = "ABCDEFGHJKLMNPQRSTUVXYWZIO";
    let chars: Vec<char> = s.chars().collect();
    let Some(index) = LETTERS.find(chars[0]) else {
        return false;
    };
    let code = index as u32 + 10;
    let d = digits(&s[1..]);
    if d.len() != 9 {
        return false;
    }
    let mut sum = code / 10 + (code % 10) * 9;
    for (i, w) in (1..=8).rev().enumerate() {
        sum += d[i] * w;
    }
    sum += d[8];
    sum.is_multiple_of(10)
}

fn jp_my_number(s: &str) -> bool {
    let d = digits(s);
    if d.len() != 12 {
        return false;
    }
    let q: u32 = (1..=11)
        .map(|n| d[11 - n] * if n <= 6 { n as u32 + 1 } else { n as u32 - 5 })
        .sum();
    let r = q % 11;
    d[11] == if r <= 1 { 0 } else { 11 - r }
}

fn kr_rrn(s: &str) -> bool {
    let d = digits(s);
    d.len() == 13 && date(d[0] * 10 + d[1], d[2] * 10 + d[3], d[4] * 10 + d[5])
}

fn sg_nric(s: &str) -> bool {
    let chars: Vec<char> = s.chars().collect();
    let d = digits(&s[1..8]);
    if d.len() != 7 {
        return false;
    }
    let weights = [2, 7, 6, 5, 4, 3, 2];
    let mut sum: u32 = d.iter().zip(weights).map(|(x, w)| x * w).sum();
    if matches!(chars[0], 'T' | 'G') {
        sum += 4;
    }
    let table = match chars[0] {
        'S' | 'T' => "JZIHGFEDCBA",
        'F' | 'G' => "XWUTRQPNMLK",
        _ => return false,
    };
    table.chars().nth((sum % 11) as usize) == Some(chars[8])
}

fn my_nric(s: &str) -> bool {
    let d = digits(s);
    d.len() == 12 && date(d[0] * 10 + d[1], d[2] * 10 + d[3], d[4] * 10 + d[5])
}

fn verhoeff(s: &str) -> bool {
    const D: [[u8; 10]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ];
    const P: [[u8; 10]; 8] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
        [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
        [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
    ];
    let d = digits(s);
    if d.len() != 12 {
        return false;
    }
    let mut c = 0u8;
    for (i, x) in d.iter().rev().enumerate() {
        c = D[c as usize][P[i % 8][*x as usize] as usize];
    }
    c == 0
}

fn th_national_id(s: &str) -> bool {
    let d = digits(s);
    if d.len() != 13 {
        return false;
    }
    let sum: u32 = (0..12).map(|i| d[i] * (13 - i as u32)).sum();
    (11 - sum % 11) % 10 == d[12]
}

fn id_nik(s: &str) -> bool {
    let d = digits(s);
    if d.len() != 16 {
        return false;
    }
    let day = d[6] * 10 + d[7];
    let day = if day > 40 { day - 40 } else { day };
    date(d[10] * 10 + d[11], d[8] * 10 + d[9], day)
}

/// (name, class, regex, validator, bounded)
#[allow(clippy::type_complexity)]
const BUILTIN: &[(&str, Class, &str, Option<Validator>, bool)] = &[
    (
        "email",
        Class::Pii,
        r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}",
        None,
        true,
    ),
    (
        "credit_card",
        Class::Pii,
        r"\d(?:[ -]?\d){12,18}",
        Some(luhn),
        true,
    ),
    (
        "iban",
        Class::Pii,
        r"[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}",
        Some(iban),
        true,
    ),
    (
        "cn_resident_id",
        Class::Pii,
        r"[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx]",
        Some(cn_resident_id),
        true,
    ),
    (
        "hk_id",
        Class::Pii,
        r"[A-Z]{1,2}\d{6}\(?[0-9A]\)?",
        Some(hk_id),
        true,
    ),
    ("tw_id", Class::Pii, r"[A-Z][12]\d{8}", Some(tw_id), true),
    (
        "jp_my_number",
        Class::Pii,
        r"\d{4}[ -]?\d{4}[ -]?\d{4}",
        Some(jp_my_number),
        true,
    ),
    (
        "kr_rrn",
        Class::Pii,
        r"\d{6}-[1-8]\d{6}",
        Some(kr_rrn),
        true,
    ),
    (
        "sg_nric",
        Class::Pii,
        r"[STFG]\d{7}[A-Z]",
        Some(sg_nric),
        true,
    ),
    (
        "my_nric",
        Class::Pii,
        r"\d{6}-\d{2}-\d{4}",
        Some(my_nric),
        true,
    ),
    (
        "in_aadhaar",
        Class::Pii,
        r"[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}",
        Some(verhoeff),
        true,
    ),
    (
        "in_pan",
        Class::Pii,
        r"[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]",
        None,
        true,
    ),
    (
        "th_national_id",
        Class::Pii,
        r"\d[ -]?\d{4}[ -]?\d{5}[ -]?\d{2}[ -]?\d",
        Some(th_national_id),
        true,
    ),
    ("id_nik", Class::Pii, r"\d{16}", Some(id_nik), true),
    (
        "phone",
        Class::Pii,
        r"\+[1-9]\d{0,2}[ -]?(?:\(\d{1,4}\)[ -]?)?\d{1,4}(?:[ -]?\d{2,4}){1,4}|1[3-9]\d{9}|0[789]0-?\d{4}-?\d{4}|01[016789]-?\d{3,4}-?\d{4}",
        Some(phone),
        true,
    ),
    (
        "ip_address",
        Class::Pii,
        r"(?:\d{1,3}\.){3}\d{1,3}",
        Some(ipv4),
        true,
    ),
    (
        "private_key",
        Class::Secret,
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?s:.*?)(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\z)",
        None,
        false,
    ),
    (
        "aws_access_key",
        Class::Secret,
        r"(?:AKIA|ASIA)[0-9A-Z]{16}",
        None,
        true,
    ),
    (
        "github_token",
        Class::Secret,
        r"gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255}",
        None,
        true,
    ),
    (
        "openai_key",
        Class::Secret,
        r"sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{40,}",
        None,
        true,
    ),
    (
        "anthropic_key",
        Class::Secret,
        r"sk-ant-[A-Za-z0-9_-]{32,}",
        None,
        true,
    ),
    (
        "fleet_key",
        Class::Secret,
        r"sk-fleet-[0-9a-f]{48}",
        None,
        true,
    ),
    (
        "slack_token",
        Class::Secret,
        r"xox[abposr]-[A-Za-z0-9-]{10,}",
        None,
        true,
    ),
    (
        "google_api_key",
        Class::Secret,
        r"AIza[0-9A-Za-z_-]{35}",
        None,
        true,
    ),
    (
        "stripe_key",
        Class::Secret,
        r"(?:sk|rk)_live_[0-9A-Za-z]{24,}",
        None,
        true,
    ),
    (
        "jwt",
        Class::Secret,
        r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
        None,
        true,
    ),
    (
        "azure_storage_key",
        Class::Secret,
        r"AccountKey=[A-Za-z0-9+/]{86}==",
        None,
        false,
    ),
    (
        "azure_sas",
        Class::Secret,
        r"[?&]sig=[A-Za-z0-9%+/=]{40,}",
        None,
        false,
    ),
    (
        "connection_string_password",
        Class::Secret,
        r"(?i)(?:password|pwd)=[^;\s]{6,}",
        None,
        false,
    ),
];

/// Names of the built-in personal-data detectors.
pub fn pii_names() -> Vec<&'static str> {
    BUILTIN
        .iter()
        .filter(|d| d.1 == Class::Pii)
        .map(|d| d.0)
        .collect()
}

/// Personal-data detectors on by default (IP addresses are common in code
/// and logs, so they are opt-in).
pub fn default_pii() -> Vec<String> {
    pii_names()
        .into_iter()
        .filter(|n| *n != "ip_address")
        .map(String::from)
        .collect()
}

pub fn builtin(names: &[String], secrets: bool) -> anyhow::Result<Vec<Detector>> {
    for name in names {
        anyhow::ensure!(
            BUILTIN.iter().any(|d| d.0 == name && d.1 == Class::Pii),
            "unknown personal-data detector {name} (known: {})",
            pii_names().join(", ")
        );
    }
    Ok(BUILTIN
        .iter()
        .filter(|d| match d.1 {
            Class::Pii => names.iter().any(|n| n == d.0),
            Class::Secret => secrets,
        })
        .map(|(name, class, pattern, validate, bounded)| Detector {
            name: name.to_string(),
            class: *class,
            regex: Regex::new(pattern).expect("built-in pattern"),
            validate: *validate,
            bounded: *bounded,
        })
        .collect())
}

pub fn custom(name: &str, pattern: &str, class: Class) -> anyhow::Result<Detector> {
    Ok(Detector {
        name: name.to_string(),
        class,
        regex: regex::RegexBuilder::new(pattern)
            .size_limit(1 << 20)
            .build()
            .map_err(|e| anyhow::anyhow!("pattern {name}: {e}"))?,
        validate: None,
        bounded: false,
    })
}

fn bounded_at(text: &str, start: usize, end: usize) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut before = text[..start].chars().rev();
    let mut after = text[end..].chars();
    let (b1, b2) = (before.next(), before.next());
    let (a1, a2) = (after.next(), after.next());
    // "1.2.3.4.5" is not an address and "v1.4111..." not a card number.
    let dotted = |dot: Option<char>, next: Option<char>| {
        dot == Some('.') && next.is_some_and(|c| c.is_ascii_digit())
    };
    // Digit groups continuing past the match ("4111 1111 1111 1112") belong
    // to a longer number.
    let numeric = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit());
    let grouped =
        |sep: Option<char>, next: Option<char>| matches!(sep, Some(' ' | '-')) && numeric(next);
    let matched = &text[start..end];
    !b1.is_some_and(word)
        && !a1.is_some_and(word)
        && !dotted(b1, b2)
        && !dotted(a1, a2)
        && !(numeric(matched.chars().next()) && grouped(b1, b2))
        && !(numeric(matched.chars().next_back()) && grouped(a1, a2))
}

/// All findings, earliest first, non-overlapping (the first detector to
/// claim a span keeps it).
pub fn scan(detectors: &[Detector], text: &str) -> Vec<Finding> {
    let mut found: Vec<Finding> = Vec::new();
    for d in detectors {
        for m in d.regex.find_iter(text) {
            if d.bounded && !bounded_at(text, m.start(), m.end()) {
                continue;
            }
            if d.validate.is_some_and(|v| !v(m.as_str())) {
                continue;
            }
            if found.iter().any(|f| m.start() < f.end && f.start < m.end()) {
                continue;
            }
            found.push(Finding {
                kind: d.name.clone(),
                class: d.class,
                start: m.start(),
                end: m.end(),
            });
        }
    }
    found.sort_by_key(|f| f.start);
    found
}

/// Replace the given findings with `[REDACTED:<kind>]`.
pub fn redact(text: &str, findings: &[Finding]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for f in findings {
        out.push_str(&text[at..f.start]);
        out.push_str(&format!("[REDACTED:{}]", f.kind));
        at = f.end;
    }
    out.push_str(&text[at..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<Detector> {
        let mut names = default_pii();
        names.push("ip_address".into());
        builtin(&names, true).unwrap()
    }

    fn kinds(text: &str) -> Vec<String> {
        scan(&all(), text).into_iter().map(|f| f.kind).collect()
    }

    #[test]
    fn finds_valid_identifiers_and_ignores_invalid_ones() {
        let cases = [
            ("mail alice@example.co.jp now", "email"),
            ("card 4111 1111 1111 1111 exp", "credit_card"),
            ("IBAN GB82 WEST 1234 5698 7654 32.", "iban"),
            ("身份证号11010519491231002X，谢谢", "cn_resident_id"),
            ("HKID A123456(3)", "hk_id"),
            ("身分證 A123456789", "tw_id"),
            ("マイナンバー 1234 5678 9018", "jp_my_number"),
            ("주민번호 900101-1234567", "kr_rrn"),
            ("NRIC S1234567D", "sg_nric"),
            ("IC 900101-14-5678", "my_nric"),
            ("Aadhaar 2341 2341 2346", "in_aadhaar"),
            ("PAN ABCPE1234F", "in_pan"),
            ("บัตร 1-1017-00230-70-8", "th_national_id"),
            ("NIK 3174095705850001", "id_nik"),
            ("call +81 90-1234-5678", "phone"),
            ("手机13812345678", "phone"),
            ("host 10.20.30.40", "ip_address"),
            ("key AKIAIOSFODNN7EXAMPLE", "aws_access_key"),
            (
                "token ghp_0123456789abcdefghijklmnopqrstuvwxyzAB",
                "github_token",
            ),
            (
                "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
                "anthropic_key",
            ),
            (
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
                "private_key",
            ),
            (
                "auth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlX2hlcmU",
                "jwt",
            ),
            ("Server=x;Password=hunter22;", "connection_string_password"),
        ];
        for (text, kind) in cases {
            assert_eq!(kinds(text), vec![kind.to_string()], "{text}");
        }
        for text in [
            "card 4111 1111 1111 1112",
            "IBAN GB82 WEST 1234 5698 7654 33",
            "身份证号110105194912310021",
            "HKID A123456(4)",
            "A123456788",
            "1234 5678 9019",
            "S1234567A",
            "2341 2341 2345",
            "order 12345678901234567890",
            "version 1.2.3.4.5",
            "x4111111111111111x",
            "phone +1 2",
        ] {
            assert!(kinds(text).is_empty(), "{text}: {:?}", kinds(text));
        }
    }

    #[test]
    fn redaction() {
        let text = "Email bob@example.com, card 4111111111111111.";
        let findings = scan(&all(), text);
        assert_eq!(
            redact(text, &findings),
            "Email [REDACTED:email], card [REDACTED:credit_card]."
        );
        assert!(!default_pii().contains(&"ip_address".to_string()));
        assert!(builtin(&["passport".into()], false).is_err());
    }
}
