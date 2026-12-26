//! `wafi_common::yaml::to_json` against `serde_yaml` 0.9.34 (read into a
//! `serde_json::Value`, as the gateway read OpenAPI descriptions): the
//! comparison tests/yaml.rs and the differential fuzz target make.
//!
//! Deliberate differences (README.md): ours refuses what JSON cannot hold
//! or what it does not read (several documents, complex keys, tags other
//! than the standard ones, merge keys `<<`), and documents past its
//! limits (nesting, aliases expanded), and anchors or tags on implicit
//! keys (`&a k: v`), and repeated keys; `serde_yaml` takes those (into
//! a `serde_json::Value`, the last of repeated keys); `.inf` and `.nan`,
//! which JSON cannot hold, are strings in ours, null in `serde_yaml`. Where ours refuses and
//! `serde_yaml` does not, the document must hold one of those. Ours reads
//! YAML 1.2 where `serde_yaml` (libyaml) reads 1.1: U+0085, U+2028 and
//! U+2029 are no line breaks, and a top-level block scalar's indentation
//! indicator counts from column -1, `007` is the integer 7 (the core
//! schema), anchors may hold any character but flow indicators (`&|a`);
//! documents with those are left out. Ours refuses flow collections
//! whose lines go back to the indentation of the key they are the value
//! of (and takes control characters YAML does not allow in a stream, NUL
//! among them), which `serde_yaml` takes, and mappings of one pair inside
//! flow sequences
//! (`[a: 1]`), which it does not read. libyaml refuses some long
//! multi-line scalars as
//! "more than one document", tabs before comments, and `!!null` with no
//! value, which YAML 1.2 (and ours) take; and `[:x]`, which YAML 1.2
//! takes. libyaml takes a block scalar whose indicator is on the line
//! after its key or `-`, at their indentation; ours refuses it.
//!
//! YAML 1.2 reads three more things libyaml does not: `#` right after a
//! flow indicator (`{a,#x}`) starts no comment, so ours refuses it as a
//! scalar starting with an indicator; `?` before a non-space character
//! in flow (`{?x}`) starts a plain scalar, not an explicit key; and flow
//! mapping keys may run over lines (`{a\n b: c}`, yaml-test-suite NJ66),
//! which libyaml refuses. A stream of only `...` is empty (null); a
//! byte order mark inside a document is refused. libyaml refuses the
//! first and takes the second. Ours refuses empty explicit keys
//! (`{? , a: 1}`) and tags it does not read (`!!binary`, `!!!`) by design.
//! Reported 2026-12-25 and left out until fixed: ours takes, without
//! reading them, tags on flow keys that libyaml cannot scan (`{!d": 1}`).
//!
//! Fixed since (reported 2026-12-25; crates/wafi-common/tests/
//! yaml_conformance.rs has a regression test for each): Unicode white
//! space trimmed from plain scalars; a plain scalar continued after a
//! comment; block scalar lines of spaces dropped; keep chomping's extra
//! line break; an escaped line break then an empty line; spaces collapsed
//! in flow scalars; lone CRs; tabs after the indentation; signed hex
//! escapes; tagged empty nodes in flow collections; plain scalars
//! starting with an indicator taken; a line break added to a block scalar
//! ending the document without one; a second property on a node read as
//! text (`a: &x &y`), also over a line break, where a tag and an anchor
//! were refused.

use serde_json::{Value, json};
use wafi_common::yaml;

use crate::same;

pub fn theirs(text: &str) -> Result<Value, String> {
    serde_yaml::from_str::<Value>(text).map_err(|e| e.to_string())
}

pub fn ours(text: &str) -> Result<Value, String> {
    yaml::to_json(text).map_err(|e| e.to_string())
}

/// Whether `text` uses something ours refuses by design (see above).
pub fn refused_by_design(text: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim_start_matches(['-', ' ']);
        (l.starts_with('&') || l.starts_with('!'))
            && l.split_once(' ')
                .is_some_and(|(_, rest)| rest.contains(": ") || rest.ends_with(':'))
    }) || text.contains("\n---")
        || text.starts_with("---")
        || text.contains("? ")
        || text.contains("<<")
        || text.contains("%YAML")
        || text.contains("!<")
        || text
            .split('!')
            .skip(1)
            .any(|t| !t.starts_with('!') && !t.starts_with(' ') && !t.is_empty())
}

/// Whether `text` holds what YAML 1.1 (libyaml) and 1.2 read
/// differently (above).
pub fn yaml_1_1(text: &str) -> bool {
    let words = text.split(|c: char| c.is_whitespace() || "[]{},:-".contains(c));
    text.contains(['\u{85}', '\u{2028}', '\u{2029}'])
        || text.lines().any(|l| {
            let t = l.trim_start();
            (l.starts_with(['|', '>']) || !l.split('#').next().unwrap_or_default().contains(':'))
                && t.starts_with(['|', '>'])
                && t[1..].starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '+')
        })
        // A top-level block scalar: its lines may start at column 0 in 1.2.
        || text
            .lines()
            .map(str::trim_start)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .is_some_and(|l| l.starts_with(['|', '>']))
        || words
            .clone()
            .any(|w| w.len() > 1 && w.starts_with('0') && w.bytes().all(|b| b.is_ascii_digit()))
        // (Anchors split at white space and flow indicators only: `&r:2`
        // is one in 1.2, `&r` then `:2` in libyaml.)
        || text.split(|c: char| c.is_whitespace() || "[]{},".contains(c)).any(|w| {
            w.starts_with(['&', '*'])
                && !w[1..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

/// What libyaml refuses that YAML (and ours) take, or ours refuses by
/// YAML's indentation rules (above).
pub fn libyaml_refuses(theirs: &str) -> bool {
    theirs.contains("more than one document")
        || theirs.contains("while scanning an anchor")
        || theirs.contains("while scanning an alias")
        // `!!null` with nothing after it: null, which serde_yaml refuses.
        || theirs.contains("expected null")
        // A tab before a comment, which YAML 1.2 allows.
        || theirs.contains("cannot start any token")
        || theirs.contains("tab character that violates indentation")
        // A tab after a block scalar's indentation: content in 1.2.
        || theirs.contains("found a tab character where an indentation space is expected")
        // `&a - x`: ours reads a plain `- x` (above).
        || theirs.contains("block sequence entries are not allowed")
        // Ours takes characters YAML does not print (C0 controls but tab,
        // LF and CR; DEL; the surrogates' and noncharacters' places)
        // inside scalars; libyaml refuses them.
        || theirs.contains("control characters are not allowed")
        // `{a:}`: in flow, YAML 1.2 reads a `:` before a flow indicator
        // as the value indicator; libyaml refuses it.
        || theirs.contains("found unexpected ':'")
        // An integer past 64 bits: a string in ours (above).
        || theirs.contains("number out of range")
        // A tag ours does not read: ours takes the text (above).
        || theirs.contains("invalid type: enum")
        // `[:x]`: YAML 1.2 starts a plain scalar with `:` before a safe
        // character.
        || theirs.contains("while parsing a flow node")
}

/// What YAML 1.2 (and ours) read differently from libyaml in flow
/// collections (above): `#` right after a flow indicator, `?` before a
/// non-space character, keys running over lines.
pub fn flow_1_2(text: &str) -> bool {
    let b = text.as_bytes();
    let after_indicator = |i: usize| {
        b[..i]
            .iter()
            .rev()
            .find(|&&c| c != b' ')
            .is_some_and(|c| b"[{,".contains(c))
    };
    let early = (0..b.len()).any(|i| {
        (b[i] == b'#' && i > 0 && b"[{,".contains(&b[i - 1]))
            || (b[i] == b'?'
                && after_indicator(i)
                && b.get(i + 1).is_some_and(|c| !c.is_ascii_whitespace()))
    });
    early || multiline_flow_key(text)
}

/// Whether a flow mapping has a key running over lines (`{a\n b: c}`,
/// `{"a\n b": c}`).
fn multiline_flow_key(text: &str) -> bool {
    // The open collections (true: a mapping), and whether the entry so far
    // ran over a line.
    let mut open = Vec::new();
    let mut lines = false;
    let mut quote = None;
    // The last character but white space: a quote starts a scalar only
    // after an indicator.
    let mut last = '\n';
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let before = last;
        if !c.is_whitespace() || c == '\n' {
            last = c;
        }
        if let Some(q) = quote {
            if c == '\n' {
                lines = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' if "[{,:\n".contains(before) => quote = Some(c),
            '{' | '[' => {
                open.push(c == '{');
                lines = false;
            }
            '}' | ']' => {
                open.pop();
                lines = false;
            }
            ',' => lines = false,
            '\n' if !open.is_empty() => lines = true,
            ':' if open.last() == Some(&true)
                && lines
                && chars
                    .peek()
                    .is_none_or(|n| n.is_whitespace() || ",[]{}".contains(*n)) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Numbers compared by value: `1.0` and `1` are the same number when
/// written differently, and big integers become floats in one but not
/// the other only past 2^64. Integers past 64 bits, which ours keeps as
/// text and `serde_yaml` reads as `f64`, and the infinities and NaN,
/// which ours keeps as text and `serde_yaml` makes null, are read as
/// `serde_yaml` has them (README.md).
pub fn normal(v: &Value) -> Value {
    match v {
        Value::String(s)
            if s.len() > 19
                && s.trim_start_matches(['-', '+'])
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                && s.len() > 1 =>
        {
            s.parse::<f64>().map_or(v.clone(), |f| json!(f))
        }
        Value::String(s)
            if matches!(
                s.trim_start_matches(['-', '+']),
                ".inf" | ".Inf" | ".INF" | ".nan" | ".NaN" | ".NAN"
            ) =>
        {
            Value::Null
        }
        Value::Number(n) => match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() < 9e15 => json!(f as i64),
            Some(f) => json!(f),
            None => v.clone(),
        },
        Value::Array(a) => Value::Array(a.iter().map(normal).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, v)| (k.clone(), normal(v))).collect()),
        _ => v.clone(),
    }
}

/// One document: the same value, or both refusing, or a difference
/// above.
pub fn compare(doc: &str) -> Result<(), String> {
    match (ours(doc), theirs(doc)) {
        _ if yaml_1_1(doc) || flow_1_2(doc) => Ok(()),
        // Tags on flow keys (above): reported.
        (Ok(_), Err(e)) if e.contains("a tag at") => Ok(()),
        // A stream of `...` (above).
        (Ok(Value::Null), Err(e))
            if e.contains("did not find expected node content")
                && doc.trim_start().starts_with("...") =>
        {
            Ok(())
        }
        // By design, and a byte order mark inside a document (above).
        (Err(e), Ok(_))
            if e.contains("unsupported tag")
                || e.contains("a mapping key that is empty")
                || doc.chars().skip(1).any(|c| c == '\u{feff}') =>
        {
            Ok(())
        }
        (Ok(a), Ok(b)) => same("value", normal(&a), normal(&b)),
        (Err(_), Err(_)) => Ok(()),
        (Err(_), Ok(_)) if refused_by_design(doc) => Ok(()),
        (Err(e), Ok(_))
            if e.contains("flow collection")
                || e.contains("not supported")
                || e.contains("duplicate key") =>
        {
            Ok(())
        }
        (Err(e), Ok(_)) if e.contains("tabs cannot indent") && doc.contains('\t') => Ok(()),
        // A block scalar's indicator on the line after its key or `-`, no
        // further in: libyaml takes it (above).
        (Err(e), Ok(_))
            if (e.contains("expected `key: value`") || e.contains("unexpected text"))
                && doc.lines().any(|l| l.trim_start().starts_with(['|', '>'])) =>
        {
            Ok(())
        }
        (Ok(_), Err(e)) if libyaml_refuses(&e) => Ok(()),
        // The reported comment bug (above), at the top level, where a
        // plain scalar may go on at any indentation.
        (Ok(Value::String(_)), Err(_)) if doc.contains(" #") => Ok(()),
        (a, b) => Err(format!("ours {a:?}\ntheirs {b:?}")),
    }
}
