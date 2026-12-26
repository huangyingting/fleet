//! `wafi_common::yaml::to_json` against `serde_yaml` 0.9.34 (read into a
//! `serde_json::Value`, as the gateway read OpenAPI descriptions):
//!
//! - the YAML files in the repository (its workflows, and the CRS
//!   regression tests where scripts/crs-conformance.sh checked them out),
//!   and a directory of more where `WAFI_TEST_YAML_CORPUS` names one
//!   (`scripts/testdata/fetch.sh crs_tests`, OpenAPI descriptions);
//! - random JSON values written as YAML in random styles (block and flow
//!   collections, compact sequences, plain, quoted and block scalars,
//!   anchors and aliases, comments), which both must read back as the
//!   value;
//! - pieces of the corpus with random edits, where both must agree on the
//!   value or both refuse.
//!
//! The comparison and its deliberate differences are in src/diff/yaml.rs
//! (shared with the differential fuzz target, fuzz/).

use serde_json::{Map, Value, json};
use wafi_compare::diff::yaml::{
    compare as compare_doc, normal, ours, refused_by_design, theirs, yaml_1_1,
};
use wafi_compare::{self as compare, Rng, each, same};

/// Every YAML file under `dir`.
fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files(&path, out);
        } else if path.extension().is_some_and(|e| e == "yaml" || e == "yml") {
            out.push(path);
        }
    }
}

fn corpus() -> Vec<(String, String)> {
    let mut paths = Vec::new();
    files(
        &compare::repo().join("crates/wafi-modsec/test-rules"),
        &mut paths,
    );
    files(&compare::repo().join(".github"), &mut paths);
    if let Some(dir) = compare::data_dir("WAFI_TEST_YAML_CORPUS") {
        files(&dir, &mut paths);
    }
    paths.sort();
    paths
        .into_iter()
        .filter_map(|p| Some((p.display().to_string(), std::fs::read_to_string(&p).ok()?)))
        .collect()
}

#[test]
fn corpus_agrees() {
    let corpus = corpus();
    // The CRS regression tests (crates/wafi-modsec/test-rules, or
    // `scripts/testdata/fetch.sh crs_tests` and WAFI_TEST_YAML_CORPUS)
    // are 337 files; the repository's own workflows a few.
    eprintln!("yaml corpus: {} files", corpus.len());
    assert!(!corpus.is_empty());
    let mut failures = Vec::new();
    for (name, text) in &corpus {
        match (ours(text), theirs(text)) {
            (Ok(a), Ok(b)) if normal(&a) == normal(&b) => {}
            (Err(_), Err(_)) => {}
            (Err(_), Ok(_)) if refused_by_design(text) => {}
            _ if yaml_1_1(text) => {}
            (a, b) => failures.push(format!("{name}: ours {:?}, theirs {:?}", a.err(), b.err())),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// A random JSON value, `depth` levels at most.
fn value(rng: &mut Rng, depth: usize) -> Value {
    let pick = if depth == 0 { rng.u8(..6) } else { rng.u8(..9) };
    match pick {
        0 => Value::Null,
        1 => Value::Bool(rng.bool()),
        2 => json!(rng.i64(..) >> rng.u32(0..63)),
        3 => {
            let f = (rng.f64() - 0.5) * 10f64.powi(rng.i32(-10..20));
            json!(f)
        }
        4 | 5 => Value::String(string(rng)),
        6 | 7 => Value::Array(
            (0..rng.usize(0..5))
                .map(|_| value(rng, depth - 1))
                .collect(),
        ),
        _ => {
            let mut map = Map::new();
            for _ in 0..rng.usize(0..5) {
                map.insert(key(rng), value(rng, depth - 1));
            }
            Value::Object(map)
        }
    }
}

/// Strings YAML writes in different ways: ones that look like other
/// scalars, with quotes, escapes, indicators, spaces at the ends, lines.
fn string(rng: &mut Rng) -> String {
    const TRICKY: &[&str] = &[
        "", " ", "null", "Null", "~", "true", "False", "yes", "no", "on", "1", "-1", "1.5", "1e3",
        ".inf", "-.Inf", ".nan", "0x1F", "0o17", "+12", "007", "1_000", "a: b", "a #b", "#c",
        "- x", "[a]", "{a}", "'", "\"", "\\", "a\nb", "a\n\nb\n", "\t", " lead", "trail ", "é",
        "😀", "\u{a0}", "\u{2028}", "*x", "&y", "!z", "|", ">", "%", "@", "`", "?", ",", "---",
        "...",
    ];
    match rng.u8(..3) {
        0 => TRICKY[rng.usize(..TRICKY.len())].to_string(),
        1 => {
            let n = rng.usize(0..8);
            compare::text(rng, n)
        }
        _ => String::from_utf8({
            let n = rng.usize(1..10);
            compare::from_alphabet(rng, b"abc xyz:-#'\"\\\n", n)
        })
        .unwrap(),
    }
}

fn key(rng: &mut Rng) -> String {
    match rng.u8(..3) {
        0 => string(rng),
        _ => String::from_utf8({
            let n = rng.usize(1..8);
            compare::from_alphabet(rng, b"abcdefghij_-0123", n)
        })
        .unwrap(),
    }
}

/// `v` written as YAML in random styles.
struct Writer<'r> {
    rng: &'r mut Rng,
    out: String,
    anchors: usize,
}

impl Writer<'_> {
    /// A scalar in a style that reads back as `s`.
    fn string(&mut self, s: &str) -> String {
        let plain_safe = !s.is_empty()
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && serde_yaml::from_str::<Value>(s).ok() == Some(Value::String(s.into()));
        match self.rng.u8(..3) {
            0 if plain_safe => s.to_string(),
            1 if !s
                .chars()
                .any(|c| c.is_control() || c == '\u{2028}' || c == '\u{a0}') =>
            {
                format!("'{}'", s.replace('\'', "''"))
            }
            _ => serde_json::to_string(s).unwrap(),
        }
    }

    fn scalar(&mut self, v: &Value) -> String {
        match v {
            Value::String(s) => self.string(s),
            Value::Null => ["null", "~", ""][self.rng.usize(..2)].to_string(),
            _ => v.to_string(),
        }
    }

    /// `v` in flow style (`[...]`, `{...}`).
    fn flow(&mut self, v: &Value) -> String {
        match v {
            Value::Array(a) => {
                let items: Vec<String> = a.iter().map(|v| self.flow(v)).collect();
                format!("[{}]", items.join(", "))
            }
            Value::Object(o) => {
                let items: Vec<String> = o
                    .iter()
                    .map(|(k, v)| format!("{}: {}", self.string_key(k), self.flow(v)))
                    .collect();
                format!("{{{}}}", items.join(", "))
            }
            Value::String(s) => serde_json::to_string(s).unwrap(),
            _ => v.to_string(),
        }
    }

    fn string_key(&mut self, k: &str) -> String {
        serde_json::to_string(k).unwrap()
    }

    /// A value after `key:` or `-` at `indent`: on the same line (a
    /// scalar, flow, an empty collection) or on the next lines.
    fn after(&mut self, v: &Value, indent: usize) {
        let empty = match v {
            Value::Array(a) => a.is_empty(),
            Value::Object(o) => o.is_empty(),
            _ => true,
        };
        if empty || self.rng.u8(..5) == 0 {
            let text = match v {
                Value::String(s)
                    if s.contains('\n')
                        && self.rng.bool()
                        && !s.starts_with(' ')
                        && !s.contains(['\r', '\t'])
                        && s.chars().all(|c| !c.is_control() || c == '\n') =>
                {
                    // A literal block scalar, with the chomping that keeps
                    // the value's final line breaks.
                    let trailing = s.len() - s.trim_end_matches('\n').len();
                    let chomp = match trailing {
                        0 => "-",
                        1 => "",
                        _ => "+",
                    };
                    let pad = " ".repeat(indent + 2);
                    let body: Vec<String> = s
                        .trim_end_matches('\n')
                        .split('\n')
                        .map(|l| {
                            if l.is_empty() {
                                String::new()
                            } else {
                                format!("{pad}{l}")
                            }
                        })
                        .collect();
                    let tail = "\n".repeat(trailing.saturating_sub(1));
                    if body.first().is_some_and(|l| l.is_empty()) {
                        // A leading empty line needs an indentation indicator.
                        format!("|2{chomp}\n{}\n{tail}", body.join("\n"))
                    } else {
                        format!("|{chomp}\n{}\n{tail}", body.join("\n"))
                    }
                }
                Value::Array(_) | Value::Object(_) => self.flow(v),
                _ => self.scalar(v),
            };
            if text.ends_with('\n') {
                self.out.push(' ');
                self.out.push_str(&text);
                return;
            }
            if !text.is_empty() {
                self.out.push(' ');
            }
            self.out.push_str(&text);
            if self.rng.u8(..6) == 0 {
                self.out.push_str("  # comment");
            }
            self.out.push('\n');
        } else {
            if self.rng.u8(..8) == 0 {
                self.anchors += 1;
                self.out.push_str(&format!(" &a{}", self.anchors));
            }
            self.out.push('\n');
            self.block(v, indent + 2);
        }
    }

    /// A collection in block style at `indent`.
    fn block(&mut self, v: &Value, indent: usize) {
        let pad = " ".repeat(indent);
        match v {
            Value::Array(a) => {
                for item in a {
                    self.out.push_str(&pad);
                    self.out.push('-');
                    self.after(item, indent);
                }
            }
            Value::Object(o) => {
                for (k, item) in o {
                    self.out.push_str(&pad);
                    let k = self.string_key(k);
                    self.out.push_str(&k);
                    self.out.push(':');
                    self.after(item, indent);
                }
            }
            _ => {
                let s = self.scalar(v);
                self.out.push_str(&pad);
                self.out.push_str(&s);
                self.out.push('\n');
            }
        }
    }
}

/// A document holding `v`, in random styles; sometimes by serde_yaml's
/// own writer.
fn document(rng: &mut Rng, v: &Value) -> String {
    if rng.u8(..4) == 0 {
        return serde_yaml::to_string(v).unwrap();
    }
    let mut w = Writer {
        rng,
        out: String::new(),
        anchors: 0,
    };
    match v {
        Value::Array(a) if !a.is_empty() => w.block(v, 0),
        Value::Object(o) if !o.is_empty() => w.block(v, 0),
        _ => {
            let s = w.flow(v);
            w.out = s + "\n";
        }
    }
    if w.rng.u8(..5) == 0 {
        w.out.insert_str(0, "# a comment\n\n");
    }
    w.out
}

#[test]
fn generated_documents_read_back() {
    each(
        "yaml documents",
        20_000,
        |rng, _| {
            let v = value(rng, 4);
            let text = document(rng, &v);
            (v, text)
        },
        |(v, text)| {
            if yaml_1_1(text) || refused_by_design(text) {
                return Ok(());
            }
            let theirs = theirs(text);
            // Only documents serde_yaml reads as the value test anything
            // (the writer can make ones that mean something else).
            if theirs.as_ref().map(normal).ok() != Some(normal(v)) {
                return Ok(());
            }
            same("value", ours(text).map(|v| normal(&v)), Ok(normal(v)))
        },
    );
}

/// Pieces of the corpus, edited: the same value or both refusing.
#[test]
fn edited_documents_agree() {
    const BITS: &[&str] = &[
        "'", "\"", "\\", ":", ": ", " ", "  ", "\t", "\n", "\n\n", "#", " #", "-", "- ", "[", "]",
        "{", "}", ",", "&a ", "*a", "!!str ", "!!int ", "!!float ", "!!bool ", "!!null ", "|", ">",
        "|-", ">+", "|2", "''", "\\x4", "\\u00e9", "\\\n", "é", "\u{a0}", "~", "null", "1e3", ".5",
        "0x1F", "+4", "\r\n", "0o7", "1_0", ".inf", "Yes",
    ];
    let corpus = corpus();
    let lines: Vec<Vec<&str>> = corpus
        .iter()
        .map(|(_, t)| t.split_inclusive('\n').collect())
        .collect();
    each(
        "yaml edits",
        100_000,
        |rng, _| {
            let file = &lines[rng.usize(..lines.len())];
            let from = rng.usize(..file.len().max(1));
            let mut doc: String = file[from..(from + rng.usize(1..40)).min(file.len())].concat();
            for _ in 0..rng.usize(0..4) {
                let mut at = rng.usize(..=doc.len());
                while !doc.is_char_boundary(at) {
                    at -= 1;
                }
                doc.insert_str(at, BITS[rng.usize(..BITS.len())]);
            }
            doc
        },
        |doc| compare_doc(doc),
    );
}
