//! `@restpath` (Coraza): a path template with `{name}` placeholders, matched
//! at the start of the value, its placeholders' text stored in `ARGS_PATH`.
//! As Coraza's `internal/operators/restpath.go`, with its URL helpers
//! (`internal/url`).
//!
//! The template's text outside the placeholders is literal; a placeholder is
//! one or more characters other than `/` and `?` (other than `/` in
//! `REQUEST_FILENAME`, which has no query). On `REQUEST_URI` and
//! `REQUEST_FILENAME`, which are percent-decoded, the segments are taken from
//! the target as sent when the value is that target decoded (untransformed,
//! or only lower-cased), so an encoded `/` or `?` stays inside a placeholder
//! as a router keeps it.
//!
//! The operator stores into the transaction, which [`Operator::execute`]
//! cannot: the engine runs [`RestPathOperator::evaluate`] with the variable
//! the value came from and the request's raw target, and adds what it
//! returns to `ARGS_PATH` (`Transaction::evaluate_rule`).

use regex::bytes::Regex;

use super::traits::{Operator, OperatorResult};
use crate::error::{Error, Result};
use crate::parser::VariableName;

/// The `@restpath` operator.
pub struct RestPathOperator {
    /// Matches any value, optionally after `scheme://host`.
    any: Regex,
    /// Matches a target in origin form (no scheme skipped).
    target: Regex,
    /// [`target`](Self::target) for `REQUEST_FILENAME`: a `?` is path.
    path: Regex,
}

impl RestPathOperator {
    /// Compile `template`.
    pub fn new(template: &str) -> Result<Self> {
        Ok(Self {
            any: compile(template, "[^?/]", true)?,
            target: compile(template, "[^?/]", false)?,
            path: compile(template, "[^/]", false)?,
        })
    }

    /// Match `value`, of `variable`, in a request whose target as sent is
    /// `raw_target` and method `method`: the placeholders' `(name, text)`,
    /// or `None` when the template does not match.
    pub(crate) fn evaluate(
        &self,
        variable: VariableName,
        value: &str,
        raw_target: &str,
        method: &str,
    ) -> Option<Vec<(String, String)>> {
        let value = crate::bytes::request_bytes(value);
        match variable {
            VariableName::RequestUriRaw => {
                groups(&self.target, &canonical_path(&origin_form(&value)), true)
            }
            VariableName::RequestUri | VariableName::RequestFilename => {
                let raw = crate::bytes::request_bytes(raw_target);
                let mut raw = strip_fragment(&raw);
                let mut authority_form = false;
                if method == "CONNECT" {
                    (raw, authority_form) = connect_target(raw);
                }
                if !authority_form {
                    raw = origin_form(&raw);
                }
                if variable == VariableName::RequestFilename {
                    if let Some(at) = raw.iter().position(|&b| b == b'?') {
                        raw.truncate(at);
                    }
                }
                let decoded = percent_decode(&raw);
                if *value == *decoded {
                    groups(&self.target, &canonical_path(&raw), true)
                } else if *value == *lower_ascii(&decoded, false) {
                    groups(
                        &self.target,
                        &lower_ascii(&canonical_path(&raw), true),
                        true,
                    )
                } else if variable == VariableName::RequestFilename {
                    groups(&self.path, &value, false)
                } else {
                    groups(&self.target, &value, false)
                }
            }
            _ => groups(&self.any, &canonical_path(&value), true),
        }
    }
}

impl Operator for RestPathOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let value = crate::bytes::request_bytes(value);
        if self.any.is_match(&canonical_path(&value)) {
            OperatorResult::matched(String::new())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "restpath"
    }

    fn as_rest_path(&self) -> Option<&RestPathOperator> {
        Some(self)
    }
}

/// The regex of `template`: its text quoted, each `{name}` a group `name`
/// of `class` repeated, anchored at the start (after an optional
/// `scheme://host` with `scheme_and_host`).
fn compile(template: &str, class: &str, scheme_and_host: bool) -> Result<Regex> {
    let template = if template.contains('%') {
        crate::bytes::text(&canonical_path(template.as_bytes()))
    } else {
        template.to_owned()
    };
    let mut pattern = String::new();
    let mut rest = template.as_str();
    // `\{([^\}]+)\}`: a brace, one or more characters but `}`, a brace.
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        match after.find('}') {
            Some(close) if close > 0 => {
                pattern.push_str(&regex::escape(&rest[..open]));
                pattern.push_str(&format!("(?P<{}>{class}+)", &after[..close]));
                rest = &after[close + 1..];
            }
            _ => {
                pattern.push_str(&regex::escape(&rest[..open + 1]));
                rest = after;
            }
        }
    }
    pattern.push_str(&regex::escape(rest));
    let pattern = if scheme_and_host {
        format!("^(?:[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*)?(?:{pattern})")
    } else {
        format!("^(?:{pattern})")
    };
    regex::bytes::RegexBuilder::new(&pattern)
        .unicode(false)
        .build()
        .map_err(|e| Error::parse(format!("@restpath {template}: {e}"), ""))
}

/// The named groups of `re`'s match in `value`; their `%2F`, `%3F` and `%25`
/// decoded when `value` came from [`canonical_path`].
fn groups(re: &Regex, value: &[u8], canonical: bool) -> Option<Vec<(String, String)>> {
    let captures = re.captures(value)?;
    Some(
        re.capture_names()
            .enumerate()
            .filter_map(|(i, name)| Some((name?, captures.get(i)?.as_bytes())))
            .map(|(name, text)| {
                let text = if canonical {
                    restore_separators(text)
                } else {
                    text.to_vec()
                };
                (name.to_owned(), crate::bytes::text(&text))
            })
            .collect(),
    )
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// The path part (before any `?`) with its escapes decoded as a router
/// decodes them, but for `%2F`, `%3F` and `%25` (kept, upper-cased), which
/// change how the path splits; a `%` starting no escape becomes `%25`.
fn canonical_path(s: &[u8]) -> Vec<u8> {
    if !s.contains(&b'%') {
        return s.to_vec();
    }
    let (path, query) = match s.iter().position(|&b| b == b'?') {
        Some(at) => (&s[..at], Some(&s[at + 1..])),
        None => (s, None),
    };
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < path.len() {
        let c = path[i];
        if c != b'%' {
            out.push(c);
            i += 1;
            continue;
        }
        let escape = (i + 2 < path.len())
            .then(|| Some((hex(path[i + 1])?, hex(path[i + 2])?)))
            .flatten();
        match escape {
            None => out.extend_from_slice(b"%25"),
            Some((high, low)) => {
                let byte = high << 4 | low;
                if matches!(byte, b'/' | b'?' | b'%') {
                    out.push(b'%');
                    out.extend(path[i + 1..i + 3].iter().map(u8::to_ascii_uppercase));
                } else {
                    out.push(byte);
                }
                i += 2;
            }
        }
        i += 1;
    }
    if let Some(query) = query {
        out.push(b'?');
        out.extend_from_slice(query);
    }
    out
}

/// `s` lower-cased in ASCII; with `keep_escapes`, the two characters after a
/// `%` kept, so the escapes [`canonical_path`] kept still read as escapes.
fn lower_ascii(s: &[u8], keep_escapes: bool) -> Vec<u8> {
    let mut out = s.to_vec();
    let mut i = 0;
    while i < out.len() {
        if out[i] == b'%' && keep_escapes {
            i += 3;
            continue;
        }
        out[i] = out[i].to_ascii_lowercase();
        i += 1;
    }
    out
}

/// The three escapes [`canonical_path`] kept, decoded.
fn restore_separators(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let next = s.get(i..i + 3);
        let byte = match next {
            Some(b"%2F") => Some(b'/'),
            Some(b"%3F") => Some(b'?'),
            Some(b"%25") => Some(b'%'),
            _ => None,
        };
        match byte {
            Some(byte) => {
                out.push(byte);
                i += 3;
            }
            None => {
                out.push(s[i]);
                i += 1;
            }
        }
    }
    out
}

/// Every `%` with two hex digits decoded, any other `%` kept.
fn percent_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' && i + 2 < s.len() {
            if let (Some(high), Some(low)) = (hex(s[i + 1]), hex(s[i + 2])) {
                out.push(high << 4 | low);
                i += 3;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

/// The target without a `#fragment` before or without a query (Coraza's
/// `StripRawFragment`).
fn strip_fragment(uri: &[u8]) -> Vec<u8> {
    let Some(hash) = uri.iter().position(|&b| b == b'#') else {
        return uri.to_vec();
    };
    match uri.iter().position(|&b| b == b'?') {
        None => uri[..hash].to_vec(),
        Some(query) if hash < query => [&uri[..hash], &uri[query..]].concat(),
        Some(_) => uri.to_vec(),
    }
}

/// A CONNECT target as Go's net/http reads it, and whether it is a bare
/// authority (Coraza's `ConnectTarget`).
fn connect_target(uri: Vec<u8>) -> (Vec<u8>, bool) {
    if uri.starts_with(b"/") {
        (uri, false)
    } else if uri.iter().any(|&b| b == b'/' || b == b'?') {
        ([b"http://".as_slice(), &uri].concat(), false)
    } else {
        (uri, true)
    }
}

/// A target starting with a URI scheme without the scheme and authority
/// (Coraza's `OriginFormTarget`); any other target as it is.
fn origin_form(uri: &[u8]) -> Vec<u8> {
    let Some(colon) = uri.iter().position(|&b| b == b':') else {
        return uri.to_vec();
    };
    let (scheme, rest) = (&uri[..colon], &uri[colon + 1..]);
    let is_scheme = !scheme.is_empty()
        && scheme.iter().enumerate().all(|(i, &c)| {
            c.is_ascii_alphabetic()
                || (i > 0 && (c.is_ascii_digit() || matches!(c, b'+' | b'-' | b'.')))
        });
    if !is_scheme {
        return uri.to_vec();
    }
    let rooted = |s: &[u8]| [b"/".as_slice(), s].concat();
    let Some(authority) = rest.strip_prefix(b"//") else {
        // No authority: the path and query follow the scheme.
        return if rest.is_empty() || rest[0] == b'?' {
            rooted(rest)
        } else {
            rest.to_vec()
        };
    };
    match authority.iter().position(|&b| b == b'/' || b == b'?') {
        None => b"/".to_vec(),
        // No path before the query: origin form has at least "/".
        Some(at) if authority[at] == b'?' => rooted(&authority[at..]),
        Some(at) => authority[at..].to_vec(),
    }
}
