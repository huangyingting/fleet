//! tc39/test262's RegExp syntax tests against `wafi_common::ecma_regex`
//! (ECMA-262 patterns in Unicode mode, the `u` flag).
//!
//! Data: `scripts/testdata/fetch.sh test262`, read from
//! `$WAFI_TEST_DATA/test262`; skipped when `WAFI_TEST_DATA` is unset.
//!
//! Patterns are taken from the tests' source: regular expression literals
//! (`/.../u`), and `RegExp(...)` / `new RegExp(...)` calls whose pattern and
//! flags are string literals. A pattern is expected to be an early error
//! when it is the literal of a `negative: {phase: parse, type: SyntaxError}`
//! test, or when its call is inside `assert.throws(SyntaxError, ...)`;
//! otherwise it is expected to be valid. Only patterns whose flags have `u`
//! and not `v` are checked (the checker is for the `u` grammar). Tests of
//! features the checker leaves out on purpose are listed in [`DEVIATIONS`].

use std::path::{Path, PathBuf};

use wafi_common::ecma_regex;

/// `(file name substring, reason)`: deliberate deviations.
const DEVIATIONS: &[(&str, &str)] = &[];

/// Proposals not in the edition the checker follows (ES2025), by test262
/// feature name: their tests are not run.
const PROPOSALS: &[&str] = &["regexp-buffer-boundaries"];

/// The test's `features:` list names a proposal left out.
fn proposal(src: &str) -> Option<&'static str> {
    let meta = src.split_once("/*---")?.1.split_once("---*/")?.0;
    let features = meta.split_once("features:")?.1.lines().next()?;
    PROPOSALS.iter().copied().find(|p| features.contains(p))
}

#[derive(Debug)]
struct Case {
    file: String,
    pattern: String,
    flags: String,
    invalid: bool,
}

/// The test's front matter says it is a parse-phase SyntaxError.
fn negative_parse(src: &str) -> bool {
    let Some(meta) = src
        .split_once("/*---")
        .and_then(|(_, rest)| rest.split_once("---*/"))
        .map(|(meta, _)| meta)
    else {
        return false;
    };
    meta.contains("negative:") && meta.contains("phase: parse") && meta.contains("SyntaxError")
}

/// A JS string literal's value, from the quote at `at`; and where it ends.
fn js_string(c: &[char], at: usize) -> Option<(String, usize)> {
    let quote = c[at];
    let mut out = String::new();
    let mut i = at + 1;
    let hex = |s: &[char]| u32::from_str_radix(&s.iter().collect::<String>(), 16).ok();
    while i < c.len() {
        match c[i] {
            ch if ch == quote => return Some((out, i + 1)),
            '\n' if quote != '`' => return None,
            '\\' => {
                let e = *c.get(i + 1)?;
                i += 2;
                match e {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'v' => out.push('\u{b}'),
                    '0' if !c.get(i).is_some_and(char::is_ascii_digit) => out.push('\0'),
                    'x' => {
                        out.push(char::from_u32(hex(c.get(i..i + 2)?)?)?);
                        i += 2;
                    }
                    'u' if c.get(i) == Some(&'{') => {
                        let end = i + c[i..].iter().position(|&x| x == '}')?;
                        out.push(char::from_u32(hex(&c[i + 1..end])?)?);
                        i = end + 1;
                    }
                    'u' => {
                        let unit = hex(c.get(i..i + 4)?)?;
                        i += 4;
                        // A surrogate pair written as two escapes.
                        if (0xD800..0xDC00).contains(&unit)
                            && c.get(i) == Some(&'\\')
                            && c.get(i + 1) == Some(&'u')
                            && let Some(low) = c.get(i + 2..i + 6).and_then(hex)
                            && (0xDC00..0xE000).contains(&low)
                        {
                            let cp = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                            out.push(char::from_u32(cp)?);
                            i += 6;
                            continue;
                        }
                        // A lone surrogate cannot be a Rust string.
                        out.push(char::from_u32(unit)?);
                    }
                    '\n' => {}
                    other => out.push(other),
                }
            }
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    None
}

/// The regular expression literal at `at` (a `/`): body, flags, end.
fn regex_literal(c: &[char], at: usize) -> Option<(String, String, usize)> {
    let mut i = at + 1;
    let mut class = false;
    while i < c.len() {
        match c[i] {
            '\n' => return None,
            '\\' => i += 1,
            '[' => class = true,
            ']' => class = false,
            '/' if !class => break,
            _ => {}
        }
        i += 1;
    }
    if i >= c.len() || i == at + 1 {
        return None;
    }
    let body: String = c[at + 1..i].iter().collect();
    let mut j = i + 1;
    while j < c.len() && c[j].is_ascii_alphabetic() {
        j += 1;
    }
    Some((body, c[i + 1..j].iter().collect(), j))
}

/// Every pattern in `src`, with whether the test expects it to be an error.
fn patterns(file: &str, src: &str) -> Vec<Case> {
    let negative = negative_parse(src);
    let c: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    // Where `assert.throws(SyntaxError, ...)` calls end (by parenthesis).
    let mut throws_until: Vec<usize> = Vec::new();
    let mut depth = 0usize;
    let mut i = 0;
    // The last significant character, to tell a regex from a division.
    let mut last = ';';
    let starts_with = |i: usize, s: &str| {
        s.chars()
            .enumerate()
            .all(|(k, ch)| c.get(i + k) == Some(&ch))
    };
    while i < c.len() {
        let ch = c[i];
        // Comments.
        if ch == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '/' && c.get(i + 1) == Some(&'*') {
            i += 2;
            while i + 1 < c.len() && !(c[i] == '*' && c[i + 1] == '/') {
                i += 1;
            }
            i += 2;
            continue;
        }
        if ch == '"' || ch == '\'' || ch == '`' {
            i = js_string(&c, i).map_or(i + 1, |(_, end)| end);
            last = '"';
            continue;
        }
        if starts_with(i, "assert.throws(SyntaxError") {
            throws_until.push(depth + 1);
        }
        if (starts_with(i, "RegExp(") && (i == 0 || !c[i - 1].is_alphanumeric()))
            && !starts_with(i.saturating_sub(1), ".RegExp(")
        {
            let mut j = i + "RegExp(".len();
            let mut args = Vec::new();
            loop {
                while j < c.len() && c[j].is_whitespace() {
                    j += 1;
                }
                match c.get(j) {
                    Some('"' | '\'') => match js_string(&c, j) {
                        Some((s, end)) => {
                            args.push(s);
                            j = end;
                        }
                        None => break,
                    },
                    _ => break,
                }
                while j < c.len() && c[j].is_whitespace() {
                    j += 1;
                }
                if c.get(j) == Some(&',') {
                    j += 1;
                } else {
                    break;
                }
            }
            if c.get(j) == Some(&')') && args.len() == 2 {
                out.push(Case {
                    file: file.to_string(),
                    pattern: args[0].clone(),
                    flags: args[1].clone(),
                    invalid: !throws_until.is_empty(),
                });
            }
        }
        match ch {
            '(' => depth += 1,
            ')' => {
                if throws_until.last() == Some(&depth) {
                    throws_until.pop();
                }
                depth = depth.saturating_sub(1);
            }
            '/' if matches!(
                last,
                '(' | ',' | '=' | ':' | '[' | '!' | '&' | '|' | '?' | '{' | '}' | ';' | '>'
            ) =>
            {
                if let Some((body, flags, end)) = regex_literal(&c, i) {
                    out.push(Case {
                        file: file.to_string(),
                        pattern: body,
                        flags,
                        invalid: negative,
                    });
                    i = end;
                    last = 'x';
                    continue;
                }
            }
            _ => {}
        }
        if !ch.is_whitespace() {
            last = ch;
        }
        i += 1;
    }
    out
}

fn js_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries {
        let p = e.unwrap().path();
        if p.is_dir() {
            js_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "js")
            && !p.to_string_lossy().contains("_FIXTURE")
        {
            out.push(p);
        }
    }
}

#[test]
fn test262_regexp_syntax() {
    let Some(root) = std::env::var_os("WAFI_TEST_DATA").map(PathBuf::from) else {
        eprintln!("WAFI_TEST_DATA unset: skipping (see scripts/testdata/fetch.sh)");
        return;
    };
    let root = root.join("test262");
    assert!(
        root.is_dir(),
        "{} missing: run scripts/testdata/fetch.sh",
        root.display()
    );
    let mut files = Vec::new();
    for dir in [
        "test/built-ins/RegExp",
        "test/language/literals/regexp",
        "test/annexB/language/literals/regexp",
    ] {
        js_files(&root.join(dir), &mut files);
    }
    files.sort();
    let (mut passed, mut failed, mut deviations, mut skipped_flags) =
        (0, Vec::new(), Vec::new(), 0);
    let mut seen = std::collections::HashSet::new();
    let mut proposals = std::collections::BTreeMap::new();
    let mut early_errors = 0;
    for path in &files {
        let src = std::fs::read_to_string(path).unwrap();
        let name = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        // Annex B's literal syntax is not Unicode mode's.
        if name.contains("annexB") {
            continue;
        }
        if let Some(p) = proposal(&src) {
            *proposals.entry(p).or_insert(0) += 1;
            continue;
        }
        for case in patterns(&name, &src) {
            // Flags that are themselves an error (`uu`) are not the pattern's.
            let mut flags: Vec<char> = case.flags.chars().collect();
            flags.sort_unstable();
            flags.dedup();
            if flags.len() != case.flags.chars().count() {
                continue;
            }
            if !case.flags.contains('u') || case.flags.contains('v') {
                skipped_flags += 1;
                continue;
            }
            if !seen.insert((case.pattern.clone(), case.invalid)) {
                continue;
            }
            if case.invalid {
                early_errors += 1;
            }
            let got = std::panic::catch_unwind(|| ecma_regex::check(&case.pattern));
            let verdict = match &got {
                Err(_) => Err("panicked".to_string()),
                Ok(Ok(())) if case.invalid => Err("accepted, expected an early error".into()),
                Ok(Err(e)) if !case.invalid => Err(format!("refused: {e}")),
                Ok(_) => Ok(()),
            };
            match verdict {
                Ok(()) => passed += 1,
                Err(why) => {
                    let line = format!(
                        "{}: /{}/{}: {why}",
                        case.file,
                        case.pattern.escape_debug(),
                        case.flags
                    );
                    match DEVIATIONS.iter().find(|(f, _)| case.file.contains(f)) {
                        Some((_, reason)) => deviations.push(format!("{line} [{reason}]")),
                        None => failed.push(line),
                    }
                }
            }
        }
    }
    println!(
        "test262 RegExp (u flag): {passed} passed ({early_errors} early errors among the distinct patterns), {} failed, {} documented deviations; {skipped_flags} patterns without u (or with v) not checked",
        failed.len(),
        deviations.len()
    );
    for (p, n) in &proposals {
        println!("  not run: {n} files of proposal {p}");
    }
    for line in &deviations {
        println!("  DEVIATION {line}");
    }
    for line in &failed {
        println!("  FAIL {line}");
    }
    assert!(failed.is_empty(), "{} failures", failed.len());
}
