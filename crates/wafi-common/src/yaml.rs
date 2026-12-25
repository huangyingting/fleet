//! YAML documents (OpenAPI descriptions) as JSON values, read here rather
//! than by a third-party parser.
//!
//! What JSON can hold, as YAML 1.2 writes it: block and flow mappings and
//! sequences (compact ones too: `- name: x`), plain, single- and
//! double-quoted scalars (several lines included), literal and folded block
//! scalars (`|`, `>`, with chomping and indentation indicators), comments,
//! anchors and aliases, the core schema's nulls, booleans and numbers, and
//! the standard tags (`!!str`, `!!int`, `!!float`, `!!bool`, `!!null`).
//! Anything else (several documents, complex keys, other tags) is refused
//! with the line it is on, never guessed at.
//!
//! Within limits: aliases count as everything they repeat, so a small file
//! of nested aliases (a "billion laughs") cannot expand into gigabytes, and
//! nesting is bounded.
//!
//! Lines, keys and one-line quoted values are read where they lie in the
//! text; only the values the document holds are copied out.
//!
//! Deliberately, where YAML 1.2 and libyaml (YAML 1.1, what `serde_yaml`
//! read with) differ or allow what is not read here:
//! - An anchor or a tag on an implicit mapping key (`&a k: v`) is refused
//!   (cleanly: not supported), as are complex keys.
//! - Only line feeds and carriage returns break lines: U+0085, U+2028 and
//!   U+2029 are text (YAML 1.2); white space is spaces and tabs only, so
//!   NBSP and other Unicode spaces are text too.
//! - A top-level block scalar's indentation indicator counts from column
//!   -1, its parent's indentation (YAML 1.2; libyaml counts from 0).
//! - A stream without a document (only comments) reads as `null`.
//! - As libyaml does, quoted scalars' continuation lines may be indented
//!   less than YAML wants, and a `#` right after a quoted scalar or a
//!   block scalar's header starts a comment.

mod lines;

use std::borrow::Cow;
use std::collections::HashMap;

use serde_json::map::Entry;
use serde_json::{Map, Number, Value};

/// Values a document may hold, aliases counted as what they stand for.
const MAX_NODES: usize = 1_000_000;
/// Total expanded string and key bytes a document may materialize, including
/// alias expansions (checked before cloning anchored values).
const MAX_EXPANDED_BYTES: usize = 64 * 1024 * 1024;
/// Collections inside each other.
const MAX_DEPTH: usize = 128;

/// A document as a JSON value.
pub fn to_json(text: &str) -> anyhow::Result<Value> {
    to_json_within(text, MAX_NODES)
}

fn to_json_within(text: &str, max_nodes: usize) -> anyhow::Result<Value> {
    to_json_within_limits(text, max_nodes, MAX_EXPANDED_BYTES)
}

fn to_json_within_limits(
    text: &str,
    max_nodes: usize,
    max_bytes: usize,
) -> anyhow::Result<Value> {
    // A carriage return alone is a line break too (YAML 1.2's b-char): as
    // `\n` (and CR LF as one).
    let text: Cow<str> = match text.as_bytes().iter().position(|&b| b == b'\r') {
        Some(at)
            if text.as_bytes()[at..]
                .windows(2)
                .any(|w| w[0] == b'\r' && w[1] != b'\n')
                || text.ends_with('\r') =>
        {
            Cow::Owned(text.replace("\r\n", "\n").replace('\r', "\n"))
        }
        _ => Cow::Borrowed(text),
    };
    let mut reader = Reader::new(&text, max_nodes, max_bytes).map_err(anyhow::Error::msg)?;
    reader.document().map_err(anyhow::Error::msg)
}

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy)]
struct Line<'a> {
    /// 1-based, for messages.
    no: usize,
    /// Leading spaces.
    indent: usize,
    /// The rest of the line.
    text: &'a str,
}

/// A scalar as written, before the schema gives it a type.
struct Scalar {
    text: String,
    /// Plain (unquoted, not a block scalar): only these can be null, a
    /// boolean or a number without a tag.
    plain: bool,
}

struct Reader<'a> {
    lines: Vec<Line<'a>>,
    /// The last line has no line break.
    unterminated: bool,
    pos: usize,
    /// Anchor name -> `(value, node_count, byte_count)`.
    anchors: HashMap<String, (Value, usize, usize)>,
    nodes: usize,
    max_nodes: usize,
    bytes: usize,
    max_bytes: usize,
    depth: usize,
}

/// YAML's white space is spaces and tabs only (other Unicode spaces, such
/// as NBSP, are text): trimming as YAML trims.
trait White {
    fn trim_white(&self) -> &str;
    fn trim_white_start(&self) -> &str;
    fn trim_white_end(&self) -> &str;
}

impl White for str {
    fn trim_white(&self) -> &str {
        self.trim_matches([' ', '\t'])
    }

    fn trim_white_start(&self) -> &str {
        self.trim_start_matches([' ', '\t'])
    }

    fn trim_white_end(&self) -> &str {
        self.trim_end_matches([' ', '\t'])
    }
}

fn is_blank(text: &str) -> bool {
    let t = text.trim_white_start();
    t.is_empty() || t.starts_with('#')
}

/// A document marker (`---` or `...`, then white space or nothing) at the
/// start of a line.
fn is_marker(line: &Line) -> bool {
    line.indent == 0
        && (line.text.starts_with("---") || line.text.starts_with("..."))
        && matches!(line.text.as_bytes().get(3), None | Some(b' ' | b'\t'))
}

/// `? key`: an explicit key (emitters write long keys so).
fn is_explicit_key(text: &str) -> bool {
    text == "?" || text.starts_with("? ") || text.starts_with("?\t")
}

fn is_seq_entry(text: &str) -> bool {
    text == "-" || text.starts_with("- ") || text.starts_with("-\t")
}

/// Text up to a comment (`#` after whitespace).
fn before_comment(text: &str) -> &str {
    let mut previous_space = true;
    for (i, &b) in text.as_bytes().iter().enumerate() {
        if b == b'#' && previous_space {
            return &text[..i];
        }
        previous_space = b == b' ' || b == b'\t';
    }
    text
}

fn only_comment(text: &str) -> bool {
    before_comment(text).trim_white().is_empty()
}

impl<'a> Reader<'a> {
    fn new(text: &'a str, max_nodes: usize, max_bytes: usize) -> Result<Self> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut lines = Vec::with_capacity(text.len() / 32);
        lines::each(text, |start, end, indent| {
            lines.push(Line {
                no: lines.len() + 1,
                indent,
                text: &text[start + indent..end],
            });
        });
        // A final line break ends the last line; it does not start another.
        let unterminated = !text.ends_with('\n');
        if !unterminated {
            lines.pop();
        }
        Ok(Self {
            lines,
            unterminated,
            pos: 0,
            anchors: HashMap::new(),
            nodes: 0,
            max_nodes,
            bytes: 0,
            max_bytes,
            depth: 0,
        })
    }

    fn line_no(&self) -> usize {
        self.lines
            .get(self.pos)
            .or(self.lines.last())
            .map_or(1, |l| l.no)
    }

    fn error<T>(&self, message: impl std::fmt::Display) -> Result<T> {
        Err(format!("line {}: {message}", self.line_no()))
    }

    fn count(&mut self, nodes: usize) -> Result<()> {
        self.nodes = self.nodes.saturating_add(nodes);
        if self.nodes > self.max_nodes {
            return self.error(format!(
                "more than {} values (aliases count as what they repeat)",
                self.max_nodes
            ));
        }
        Ok(())
    }

    fn charge_bytes(&mut self, bytes: usize) -> Result<()> {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > self.max_bytes {
            return self.error(format!(
                "expanded YAML exceeds {} bytes (aliases count as what they repeat)",
                self.max_bytes
            ));
        }
        Ok(())
    }

    fn enter(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return self.error(format!("nested more than {MAX_DEPTH} deep"));
        }
        Ok(())
    }

    fn skip_blank(&mut self) {
        while self.pos < self.lines.len() && is_blank(self.lines[self.pos].text) {
            self.pos += 1;
        }
    }

    /// At a `---` or `...` line.
    fn at_marker(&self) -> bool {
        self.lines.get(self.pos).is_some_and(is_marker)
    }

    /// The line at `pos` may start a node in block context: tabs cannot
    /// indent YAML.
    fn no_tab(&self) -> Result<()> {
        match self.lines.get(self.pos) {
            Some(l) if l.text.starts_with('\t') => self.error("tabs cannot indent YAML"),
            _ => Ok(()),
        }
    }

    fn document(&mut self) -> Result<Value> {
        self.skip_blank();
        let mut directive = false;
        while self.pos < self.lines.len()
            && self.lines[self.pos].indent == 0
            && self.lines[self.pos].text.starts_with('%')
        {
            // `%YAML 1.x`, once, perhaps with a comment.
            let text = self.lines[self.pos].text;
            let Some(version) = text.strip_prefix("%YAML") else {
                return self.error("only the %YAML directive is understood");
            };
            let version = before_comment(version);
            let number = version.trim_white();
            let well_formed = version.starts_with([' ', '\t'])
                && number.split_once('.').is_some_and(|(major, minor)| {
                    [major, minor]
                        .iter()
                        .all(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
                });
            if directive || !well_formed {
                return self.error("a %YAML directive must be one, `%YAML 1.2`");
            }
            directive = true;
            self.pos += 1;
            self.skip_blank();
        }
        let start = self
            .lines
            .get(self.pos)
            .filter(|l| is_marker(l) && l.text.starts_with("---"));
        if directive && start.is_none() {
            return self.error("a directive must be followed by a document (`---`)");
        }
        // Nothing but comments: null, as YAML has it.
        if self.pos >= self.lines.len() {
            return Ok(Value::Null);
        }
        let value = match start.map(|l| l.text) {
            Some(t) => {
                self.pos += 1;
                if t.len() > 3 {
                    self.value_after(t[3..].trim_white_start(), 0, None)?
                } else {
                    self.node(0)?
                }
            }
            None => self.node(0)?,
        };
        self.skip_blank();
        if self.pos < self.lines.len() {
            let l = &self.lines[self.pos];
            if is_marker(l) && l.text.starts_with("...") {
                if !only_comment(&l.text[3..]) {
                    return self.error("text after the document's end (`...`)");
                }
                self.pos += 1;
                self.skip_blank();
            }
            if self.pos < self.lines.len() {
                return if self.at_marker() {
                    self.error("only one document is read")
                } else {
                    self.error("unexpected text (check the indentation)")
                };
            }
        }
        Ok(value)
    }

    /// The node starting on the next line indented at least `min_indent`
    /// (null when there is none).
    fn node(&mut self, min_indent: usize) -> Result<Value> {
        self.enter()?;
        self.skip_blank();
        let value = if self.pos >= self.lines.len()
            || self.lines[self.pos].indent < min_indent
            || self.at_marker()
        {
            Ok(Value::Null)
        } else {
            self.no_tab()?;
            let Line { indent, text, .. } = self.lines[self.pos];
            if is_seq_entry(text) {
                self.sequence(indent)
            } else if is_explicit_key(text) || self.split_key(text)?.is_some() {
                self.mapping(indent)
            } else if text.starts_with(['[', '{']) {
                // A flow collection counts its own levels; this line is one
                // of them, not one more.
                self.pos += 1;
                self.depth -= 1;
                let value = self.value_after(text, min_indent, None);
                self.depth += 1;
                value
            } else {
                self.pos += 1;
                self.value_after(text, min_indent, None)
            }
        };
        self.depth -= 1;
        value
    }

    fn sequence(&mut self, indent: usize) -> Result<Value> {
        self.count(1)?;
        let mut items = Vec::new();
        loop {
            self.skip_blank();
            if self.pos >= self.lines.len() || self.at_marker() {
                break;
            }
            let Line {
                indent: l_indent,
                text,
                no,
            } = self.lines[self.pos];
            if l_indent < indent || !is_seq_entry(text) {
                if l_indent > indent {
                    return self.error("bad indentation of a sequence entry");
                }
                break;
            }
            if l_indent > indent {
                return self.error("bad indentation of a sequence entry");
            }
            let after_dash = &text[1..];
            let rest = after_dash.trim_white_start();
            let column = indent + 1 + (after_dash.len() - rest.len());
            let (anchor, tag, bare) = self.properties(rest)?;
            let consumed = rest.len() - bare.len();
            if !bare.is_empty() && (is_seq_entry(bare) || self.split_key(bare)?.is_some()) {
                if text[..text.len() - bare.len()].contains('\t') {
                    return self.error("tabs cannot indent YAML");
                }
                // A compact collection: `- name: x` or `- - x`, its entries
                // lined up after the dash.
                self.lines[self.pos] = Line {
                    no,
                    indent: column + consumed,
                    text: bare,
                };
                let start = self.nodes;
                let start_bytes = self.bytes;
                let value = self.node(column + consumed)?;
                let value = self.collection_tag(value, tag.as_deref())?;
                items.push(self.anchored(anchor, value, start, start_bytes));
            } else {
                self.pos += 1;
                items.push(self.value_after(rest, indent + 1, None)?);
            }
        }
        Ok(Value::Array(items))
    }

    fn mapping(&mut self, indent: usize) -> Result<Value> {
        self.count(1)?;
        let mut entries = Map::new();
        loop {
            self.skip_blank();
            if self.pos >= self.lines.len() || self.at_marker() {
                break;
            }
            let Line {
                indent: l_indent,
                text,
                ..
            } = self.lines[self.pos];
            if l_indent < indent {
                break;
            }
            if l_indent > indent {
                return self.error("bad indentation of a mapping entry");
            }
            self.no_tab()?;
            if is_seq_entry(text) {
                break;
            }
            if is_explicit_key(text) {
                let (key, value) = self.explicit_entry(text, indent)?;
                match entries.entry(key) {
                    Entry::Occupied(e) => {
                        return self.error(format!("duplicate key {:?}", e.key()));
                    }
                    Entry::Vacant(e) => e.insert(value),
                };
                continue;
            }
            let Some((key, after)) = self.split_key(text)? else {
                return self.error("expected `key: value`");
            };
            let key = key.into_owned();
            self.charge_bytes(key.len())?;
            let slot = match entries.entry(key) {
                Entry::Occupied(e) => return self.error(format!("duplicate key {:?}", e.key())),
                Entry::Vacant(slot) => slot,
            };
            self.count(1)?;
            self.pos += 1;
            slot.insert(self.value_after(after.trim_white_start(), indent + 1, Some(indent))?);
        }
        Ok(Value::Object(entries))
    }

    /// `? key` then `: value` at the same indentation. The key must be a
    /// scalar (JSON keys are text).
    fn explicit_entry(&mut self, text: &'a str, indent: usize) -> Result<(String, Value)> {
        let rest = text[1..].trim_white_start();
        if only_comment(rest)
            || rest.starts_with(['[', '{', '&', '*', '!'])
            || is_seq_entry(rest)
            || is_explicit_key(rest)
            || self.split_key(rest)?.is_some()
        {
            return self.error("complex keys are not supported (only text keys)");
        }
        self.count(1)?;
        self.pos += 1;
        let key = if rest.starts_with(['"', '\'']) {
            self.quoted_lines(rest, indent + 1)?
        } else if rest.starts_with(['|', '>']) {
            self.block_scalar(rest, indent + 1)?
        } else {
            self.plain_lines(rest, indent + 1)?
        };
        self.charge_bytes(key.len())?;
        self.skip_blank();
        let colon = self.lines.get(self.pos).filter(|l| {
            l.indent == indent
                && (l.text == ":" || l.text.starts_with(": ") || l.text.starts_with(":\t"))
        });
        let value = match colon.map(|l| (l.no, &l.text[1..])) {
            // `: key: value` or `: - item`: a compact collection, its
            // entries lined up after the colon.
            Some((no, after))
                if {
                    let a = after.trim_white_start();
                    is_seq_entry(a) || self.split_key(a)?.is_some()
                } =>
            {
                let column = indent + 1 + (after.len() - after.trim_white_start().len());
                self.lines[self.pos] = Line {
                    no,
                    indent: column,
                    text: after.trim_white_start(),
                };
                self.node(column)?
            }
            Some((_, after)) => {
                self.pos += 1;
                self.value_after(after.trim_white_start(), indent + 1, Some(indent))?
            }
            None => Value::Null,
        };
        Ok((key, value))
    }

    /// A mapping entry's key and what follows its colon, if `text` is one.
    fn split_key<'t>(&self, text: &'t str) -> Result<Option<(Cow<'t, str>, &'t str)>> {
        if text.starts_with(['"', '\'']) {
            let Some((key, end)) = quoted(text) else {
                return Ok(None);
            };
            let after = text[end..].trim_white_start();
            return Ok(after
                .strip_prefix(':')
                .filter(|a| a.is_empty() || a.starts_with([' ', '\t']))
                .map(|a| (Cow::Owned(key), a)));
        }
        if text.starts_with(['[', '{', '&', '*', '!', '|', '>', '#']) {
            return Ok(None);
        }
        let bytes = text.as_bytes();
        let mut previous_space = false;
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'#' && previous_space {
                break;
            }
            if b == b':' && bytes.get(i + 1).is_none_or(|&n| n == b' ' || n == b'\t') {
                let key = text[..i].trim_white_end();
                if key.is_empty() {
                    return self.error("a mapping entry without a key");
                }
                // (`[`, `{`, `&`, `*`, `!`, `|`, `>`, `#` and quotes are
                // taken above.)
                if key.starts_with([']', '}', ',', '@', '`', '%']) {
                    return self.error(format!(
                        "a key cannot start with {:?} (quote it)",
                        &key[..1]
                    ));
                }
                return Ok(Some((Cow::Borrowed(key), &text[i + 1..])));
            }
            previous_space = b == b' ' || b == b'\t';
        }
        Ok(None)
    }

    /// Anchors (`&name`) and tags (`!!str`) in front of a node.
    fn properties<'t>(&self, text: &'t str) -> Result<(Option<String>, Option<String>, &'t str)> {
        let (mut anchor, mut tag, mut rest) = (None, None, text);
        loop {
            // (Neither tags nor anchor names hold white space or flow
            // indicators.)
            let word_end = |s: &str| {
                s.find([' ', '\t', '\n', ',', '[', ']', '{', '}'])
                    .unwrap_or(s.len())
            };
            if anchor.is_none() && rest.starts_with('&') {
                let end = word_end(rest);
                if end == 1 {
                    return self.error("an anchor without a name");
                }
                anchor = Some(rest[1..end].to_string());
                rest = rest[end..].trim_white_start();
            } else if tag.is_none() && rest.starts_with('!') {
                let end = word_end(rest);
                tag = Some(rest[..end].to_string());
                rest = rest[end..].trim_white_start();
            } else if rest.starts_with(['&', '!']) {
                // (Neither starts a plain scalar.)
                return self.error("a node has at most one anchor and one tag");
            } else {
                return Ok((anchor, tag, rest));
            }
        }
    }

    fn anchored(
        &mut self,
        anchor: Option<String>,
        value: Value,
        start_nodes: usize,
        start_bytes: usize,
    ) -> Value {
        if let Some(name) = anchor {
            let nodes = (self.nodes - start_nodes).max(1);
            let bytes = self.bytes.saturating_sub(start_bytes);
            self.anchors.insert(name, (value.clone(), nodes, bytes));
        }
        value
    }

    fn alias(&mut self, text: &str) -> Result<Value> {
        let name = text[1..].trim_white();
        let Some(&(_, nodes, bytes)) = self.anchors.get(name) else {
            return self.error(format!("an alias of an unknown anchor ({name})"));
        };
        // Enforce both node and expanded-byte limits BEFORE cloning `Value`
        // so alias bombs cannot allocate megabytes before being rejected.
        self.count(nodes)?;
        self.charge_bytes(bytes)?;
        Ok(self.anchors.get(name).expect("checked").0.clone())
    }

    /// The value after a mapping's colon or a sequence's dash (`rest`), its
    /// further lines indented at least `min_indent`. After a mapping key at
    /// `seq_indent`, a sequence may also start at the key's own indentation.
    fn value_after(
        &mut self,
        rest: &str,
        min_indent: usize,
        seq_indent: Option<usize>,
    ) -> Result<Value> {
        let (mut anchor, mut tag, mut rest) = self.properties(rest)?;
        // Properties may go on after a line break (s-separate): the next
        // line's are this node's too, and a scalar or flow collection there
        // is the node, as if on this line. (A block collection is read
        // below.)
        while (anchor.is_some() || tag.is_some()) && only_comment(rest) {
            self.skip_blank();
            let Some(&Line { indent, text, .. }) = self.lines.get(self.pos) else {
                break;
            };
            if indent < min_indent || self.at_marker() {
                break;
            }
            if !text.starts_with(['&', '!']) {
                if !is_seq_entry(text) && !is_explicit_key(text) && self.split_key(text)?.is_none()
                {
                    rest = text;
                    self.pos += 1;
                }
                break;
            }
            let (more_anchor, more_tag, more) = self.properties(text)?;
            if anchor.is_some() && more_anchor.is_some() || tag.is_some() && more_tag.is_some() {
                return self.error("a node has at most one anchor and one tag");
            }
            (anchor, tag, rest) = (anchor.or(more_anchor), tag.or(more_tag), more);
            self.pos += 1;
        }
        if is_seq_entry(rest) || is_explicit_key(rest) {
            return self.error("a block collection cannot start on the line of its key");
        }
        if (anchor.is_some() || tag.is_some()) && self.split_key(rest)?.is_some() {
            return self.error("anchors and tags on mapping keys are not supported");
        }
        if rest.starts_with('*') {
            if anchor.is_some() || tag.is_some() {
                return self.error("an alias cannot have an anchor or a tag");
            }
            if before_comment(rest).trim_white().contains(' ') {
                return self.error("text after an alias");
            }
            return self.alias(before_comment(rest).trim_white());
        }
        let start = self.nodes;
        let start_bytes = self.bytes;
        let value = if only_comment(rest) {
            self.skip_blank();
            let next = (self.pos < self.lines.len() && !self.at_marker())
                .then(|| (self.lines[self.pos].indent, self.lines[self.pos].text));
            match next {
                Some((indent, _)) if indent >= min_indent => {
                    let value = self.node(min_indent)?;
                    self.collection_tag(value, tag.as_deref())?
                }
                Some((indent, text)) if Some(indent) == seq_indent && is_seq_entry(text) => {
                    self.enter()?;
                    let value = self.sequence(indent)?;
                    self.depth -= 1;
                    self.collection_tag(value, tag.as_deref())?
                }
                _ => {
                    self.count(1)?;
                    // Nothing: null, or an empty string when tagged so.
                    self.resolve(
                        Scalar {
                            text: String::new(),
                            plain: true,
                        },
                        tag.as_deref(),
                    )?
                }
            }
        } else if rest.starts_with(['|', '>']) {
            self.count(1)?;
            let text = self.block_scalar(rest, min_indent)?;
            self.resolve(Scalar { text, plain: false }, tag.as_deref())?
        } else if rest.starts_with(['[', '{']) {
            let value = self.flow_lines(rest, min_indent)?;
            self.collection_tag(value, tag.as_deref())?
        } else if rest.starts_with(['"', '\'']) {
            self.count(1)?;
            let text = self.quoted_lines(rest, min_indent)?;
            self.resolve(Scalar { text, plain: false }, tag.as_deref())?
        } else {
            self.count(1)?;
            let text = self.plain_lines(rest, min_indent)?;
            self.resolve(Scalar { text, plain: true }, tag.as_deref())?
        };
        Ok(self.anchored(anchor, value, start, start_bytes))
    }

    fn collection_tag(&self, value: Value, tag: Option<&str>) -> Result<Value> {
        match (tag, &value) {
            (None | Some("!"), _)
            | (Some("!!map"), Value::Object(_))
            | (Some("!!seq"), Value::Array(_)) => Ok(value),
            (Some("!!str"), Value::Null) => Ok(Value::String(String::new())),
            (Some("!!null"), Value::Null) => Ok(value),
            (Some(tag), _) => self.error(format!("the tag {tag} does not fit this value")),
        }
    }

    /// A plain scalar: this line's text, and the more indented lines that
    /// continue it (folded: one line break a space, blank lines breaks).
    fn plain_lines(&mut self, first: &str, min_indent: usize) -> Result<String> {
        let first_no = self.lines[self.pos.saturating_sub(1).min(self.lines.len() - 1)].no;
        let mut text = plain_piece(first, first_no, true)?.to_string();
        // A comment ends the value: no line may continue it after one.
        let mut commented = before_comment(first).len() < first.len();
        let mut breaks = 0;
        let mut ahead = self.pos;
        while ahead < self.lines.len() {
            let l = &self.lines[ahead];
            if l.text.trim_white().is_empty() {
                breaks += 1;
                ahead += 1;
                continue;
            }
            if l.indent < min_indent || is_marker(l) {
                break;
            }
            if l.text.trim_white_start().starts_with('#') {
                commented = true;
                ahead += 1;
                continue;
            }
            if commented {
                return Err(format!(
                    "line {}: a plain value goes on after a comment",
                    l.no
                ));
            }
            let piece = plain_piece(l.text, l.no, false)?;
            if breaks == 0 {
                text.push(' ');
            } else {
                text.extend(std::iter::repeat_n('\n', breaks));
            }
            text.push_str(piece);
            commented = before_comment(l.text).len() < l.text.len();
            breaks = 0;
            ahead += 1;
            self.pos = ahead;
        }
        Ok(text)
    }

    /// A quoted scalar that may go on over the next lines (indented less
    /// than `min_indent`, as YAML wants them, too, as libyaml reads them;
    /// but not by tabs).
    fn quoted_lines(&mut self, first: &str, min_indent: usize) -> Result<String> {
        let start_line = self.line_no().saturating_sub(1).max(1);
        let open = first.as_bytes()[0];
        let mut scanner = QuotedScanner::new(open);
        let mut source = Cow::Borrowed(first);
        let mut closed = scanner.feed(&first.as_bytes()[1..]);
        while !closed {
            let Some(&line) = self.lines.get(self.pos) else {
                return Err(format!("line {start_line}: a quoted value is never closed"));
            };
            if is_marker(&line) {
                return self.error("a document marker inside a quoted value");
            }
            if line.indent < min_indent && line.text.starts_with('\t') {
                return self.error("tabs cannot indent YAML");
            }
            let more = source.to_mut();
            more.push('\n');
            more.push_str(line.text);
            self.pos += 1;
            scanner.feed(b"\n");
            closed = scanner.feed(line.text.as_bytes());
        }
        let Some((text, end)) = quoted(&source) else {
            return Err(format!("line {start_line}: invalid escape in quoted value"));
        };
        if !only_comment(&source[end..]) {
            return Err(format!("line {start_line}: text after a quoted value"));
        }
        Ok(text)
    }

    /// A flow collection that may go on over the next lines.
    fn flow_lines(&mut self, first: &str, min_indent: usize) -> Result<Value> {
        let start_line = self.line_no().saturating_sub(1).max(1);
        let mut scanner = FlowScanner::new();
        let mut source = Cow::Borrowed(first);
        let mut closed = scanner.feed(first);
        while !closed {
            if self.pos >= self.lines.len()
                || self.lines[self.pos].indent < min_indent
                    && !self.lines[self.pos].text.trim_white().is_empty()
                    && self.lines[self.pos].indent == 0
                    && min_indent > 0
            {
                return Err(format!(
                    "line {start_line}: a flow collection is never closed"
                ));
            }
            if is_marker(&self.lines[self.pos]) {
                return self.error("a document marker inside a flow collection");
            }
            let line_text = self.lines[self.pos].text;
            let more = source.to_mut();
            more.push('\n');
            more.push_str(line_text);
            self.pos += 1;
            scanner.feed("\n");
            closed = scanner.feed(line_text);
        }
        let mut flow = Flow {
            source: &source,
            at: 0,
            line: start_line,
        };
        let value = self.flow_node(&mut flow)?;
        flow.skip_space();
        if flow.at < source.len() {
            return flow.error("text after a flow collection");
        }
        Ok(value)
    }

    fn block_scalar(&mut self, header: &str, min_indent: usize) -> Result<String> {
        let literal = header.starts_with('|');
        let (mut chomp, mut indicator) = ('c', None);
        let mut chars = header[1..].chars();
        let mut used = 1;
        for c in chars.by_ref() {
            match c {
                '+' | '-' if chomp == 'c' => chomp = c,
                '1'..='9' if indicator.is_none() => indicator = c.to_digit(10),
                _ => break,
            }
            used += 1;
        }
        if !only_comment(&header[used..]) {
            return self.error("text after a block scalar's header");
        }
        // The parent's indentation is one less than its content's minimum.
        // Lines of spaces only are empty, unless they have more spaces than
        // the content's indentation (those are content).
        let parent = min_indent as isize - 1;
        let content_indent = match indicator {
            Some(d) => (parent + d as isize).max(0) as usize,
            None => {
                // The first line with more than spaces, if indented more
                // than the parent; empty lines before it no more than it.
                let mut ahead = self.pos;
                let mut widest = 0;
                while let Some(l) = self.lines.get(ahead).filter(|l| l.text.is_empty()) {
                    widest = widest.max(l.indent);
                    ahead += 1;
                }
                match self.lines.get(ahead) {
                    Some(l) if l.indent as isize > parent && !is_marker(l) => {
                        if widest > l.indent {
                            return self.error(
                                "a blank line in a block scalar is indented more than its first line",
                            );
                        }
                        l.indent
                    }
                    _ => usize::MAX,
                }
            }
        };
        let mut lines: Vec<Indented> = Vec::new();
        while let Some(&l) = self.lines.get(self.pos) {
            if is_marker(&l) {
                break;
            }
            if l.text.is_empty() {
                lines.push((l.indent.saturating_sub(content_indent), ""));
            } else if l.indent >= content_indent {
                lines.push((l.indent - content_indent, l.text));
            } else if l.text.trim_white().is_empty() {
                // White space with a tab where the indentation is: an
                // error inside the scalar, after its content the end.
                if lines.iter().all(|line| is_empty_line(*line)) {
                    return self.error("tabs cannot indent YAML");
                }
                break;
            } else {
                break;
            }
            self.pos += 1;
        }
        let trailing = lines
            .iter()
            .rev()
            .take_while(|l| is_empty_line(**l))
            .count();
        let content = &lines[..lines.len() - trailing];
        // Content on the input's last line, without a line break, adds
        // none. (Spaces there do count as an empty line: yaml-test-suite
        // JEF9.)
        let content_break = trailing > 0 || !(self.unterminated && self.pos == self.lines.len());
        let mut text = if literal {
            let mut text = String::new();
            for (i, line) in content.iter().enumerate() {
                if i > 0 {
                    text.push('\n');
                }
                push_indented(&mut text, *line);
            }
            text
        } else {
            fold(content)
        };
        match chomp {
            '-' => {}
            '+' => {
                if !content.is_empty() && content_break {
                    text.push('\n');
                }
                text.extend(std::iter::repeat_n('\n', trailing));
            }
            _ => {
                if !content.is_empty() && content_break {
                    text.push('\n');
                }
            }
        }
        Ok(text)
    }

    /// A node in flow. Its collections count toward the nesting limit
    /// (`[`/`{` arms), its scalars do not, as in block style.
    fn flow_node(&mut self, flow: &mut Flow) -> Result<Value> {
        self.flow_value(flow)
    }

    fn flow_value(&mut self, flow: &mut Flow) -> Result<Value> {
        flow.skip_space();
        let rest = &flow.source[flow.at..];
        let (anchor, tag, bare) = self.properties(rest).map_err(|e| flow.relabel(e))?;
        flow.at += rest.len() - bare.len();
        if bare.len() < rest.len() {
            flow.skip_space();
        }
        let start = self.nodes;
        let start_bytes = self.bytes;
        let value = match flow.peek() {
            Some('[') => {
                flow.at += 1;
                self.enter().map_err(|e| flow.relabel(e))?;
                self.count(1).map_err(|e| flow.relabel(e))?;
                let mut items = Vec::new();
                loop {
                    flow.skip_space();
                    match flow.peek() {
                        Some(']') => {
                            flow.at += 1;
                            break;
                        }
                        None => return flow.error("a flow sequence is never closed"),
                        _ => {}
                    }
                    items.push(self.flow_node(flow)?);
                    flow.skip_space();
                    match flow.peek() {
                        Some(',') => flow.at += 1,
                        Some(']') => {}
                        Some(':') => {
                            return flow.error("mappings inside flow sequences are not supported");
                        }
                        _ => return flow.error("expected `,` or `]`"),
                    }
                }
                self.depth -= 1;
                self.collection_tag(Value::Array(items), tag.as_deref())
                    .map_err(|e| flow.relabel(e))?
            }
            Some('{') => {
                flow.at += 1;
                self.enter().map_err(|e| flow.relabel(e))?;
                self.count(1).map_err(|e| flow.relabel(e))?;
                let mut entries = Map::new();
                loop {
                    flow.skip_space();
                    match flow.peek() {
                        Some('}') => {
                            flow.at += 1;
                            break;
                        }
                        None => return flow.error("a flow mapping is never closed"),
                        _ => {}
                    }
                    // `? key`: an explicit key.
                    let explicit = flow.source[flow.at..].starts_with('?') && !flow.plain_starts();
                    if explicit {
                        flow.at += 1;
                        flow.skip_space();
                    }
                    let rest = &flow.source[flow.at..];
                    let (anchor, tag, bare) = self.properties(rest).map_err(|e| flow.relabel(e))?;
                    if anchor.is_some() {
                        return flow.error("anchors on mapping keys are not supported");
                    }
                    flow.at += rest.len() - bare.len();
                    if bare.len() < rest.len() {
                        flow.skip_space();
                    }
                    let key = match flow.peek() {
                        // An empty key: text when tagged, else no text.
                        Some(',' | '}' | ':') | None if tag.is_some() => String::new(),
                        Some(',' | '}' | ':') | None => {
                            return flow.error("a mapping key that is empty (not text)");
                        }
                        Some('"' | '\'') => {
                            let Some((key, end)) = quoted(&flow.source[flow.at..]) else {
                                return flow.error("a quoted key is never closed");
                            };
                            flow.at += end;
                            key
                        }
                        Some('[' | '{' | '*') => {
                            return flow.error("complex keys are not supported");
                        }
                        _ if !flow.plain_starts() => {
                            return flow.error("a key cannot start with an indicator (quote it)");
                        }
                        _ => flow.plain()?,
                    };
                    if entries.contains_key(&key) {
                        return flow.error(format!("duplicate key {key:?}"));
                    }
                    self.count(1).map_err(|e| flow.relabel(e))?;
                    self.charge_bytes(key.len()).map_err(|e| flow.relabel(e))?;
                    flow.skip_space();
                    let value = if flow.peek() == Some(':') {
                        flow.at += 1;
                        flow.skip_space();
                        if matches!(flow.peek(), Some(',' | '}')) {
                            Value::Null
                        } else {
                            self.flow_node(flow)?
                        }
                    } else {
                        Value::Null
                    };
                    entries.insert(key, value);
                    flow.skip_space();
                    match flow.peek() {
                        Some(',') => flow.at += 1,
                        Some('}') => {}
                        _ => return flow.error("expected `,` or `}`"),
                    }
                }
                self.depth -= 1;
                self.collection_tag(Value::Object(entries), tag.as_deref())
                    .map_err(|e| flow.relabel(e))?
            }
            Some('*') => {
                if anchor.is_some() || tag.is_some() {
                    return flow.error("an alias cannot have an anchor or a tag");
                }
                let name = flow.plain()?;
                return self.alias(&name).map_err(|e| flow.relabel(e));
            }
            Some('"' | '\'') => {
                let Some((text, end)) = quoted(&flow.source[flow.at..]) else {
                    return flow.error("a quoted value is never closed");
                };
                flow.at += end;
                self.count(1).map_err(|e| flow.relabel(e))?;
                self.resolve(Scalar { text, plain: false }, tag.as_deref())
                    .map_err(|e| flow.relabel(e))?
            }
            // An empty node with properties: its tag says what it is.
            Some(',' | ']' | '}') | None if tag.is_some() || anchor.is_some() => {
                self.count(1).map_err(|e| flow.relabel(e))?;
                let empty = Scalar {
                    text: String::new(),
                    plain: true,
                };
                self.resolve(empty, tag.as_deref())
                    .map_err(|e| flow.relabel(e))?
            }
            _ if !flow.plain_starts() => {
                return flow.error("a value cannot start with an indicator (quote it)");
            }
            _ => {
                let text = flow.plain()?;
                self.count(1).map_err(|e| flow.relabel(e))?;
                self.resolve(Scalar { text, plain: true }, tag.as_deref())
                    .map_err(|e| flow.relabel(e))?
            }
        };
        Ok(self.anchored(anchor, value, start, start_bytes))
    }

    /// A scalar's value: under the core schema when plain and untagged,
    /// else as its tag says (text when quoted).
    fn resolve(&mut self, scalar: Scalar, tag: Option<&str>) -> Result<Value> {
        let Scalar { text, plain } = scalar;
        let fits = |value: Value, kind: &str| -> Result<Value> {
            let ok = match kind {
                "int" => value.as_i64().is_some() || value.as_u64().is_some(),
                "float" => value.is_number(),
                "bool" => value.is_boolean(),
                _ => value.is_null(),
            };
            if ok {
                Ok(value)
            } else {
                self.error(format!("{text:?} is not a {kind}"))
            }
        };
        let value = match tag {
            None if plain => core(text),
            None | Some("!") | Some("!!str") => Value::String(text),
            Some("!!int") => fits(core(text.clone()), "int")?,
            Some("!!float") => fits(core(text.clone()), "float")?,
            Some("!!bool") => fits(core(text.clone()), "bool")?,
            Some("!!null") => fits(core(text.clone()), "null")?,
            Some(other) => return self.error(format!("unsupported tag {other}")),
        };
        if let Value::String(ref s) = value {
            self.charge_bytes(s.len())?;
        }
        Ok(value)
    }
}

/// One line of a plain scalar (line `no`), comment and spaces trimmed.
/// Only its first line is held to how a value may start.
fn plain_piece(line: &str, no: usize, first: bool) -> Result<&str> {
    let text = before_comment(line).trim_white();
    if first && text.starts_with([']', '}', ',', '@', '`', '%']) {
        return Err(format!(
            "line {no}: a value cannot start with {:?}",
            &text[..1]
        ));
    }
    let bytes = text.as_bytes();
    let colon_space = |i: usize| bytes.get(i + 1).is_none_or(|&n| n == b' ' || n == b'\t');
    if bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b':' && colon_space(i))
    {
        return Err(format!(
            "line {no}: a plain value cannot contain `: ` (quote it, or check the indentation)"
        ));
    }
    Ok(text)
}

/// A plain scalar under YAML 1.2's core schema.
fn core(text: String) -> Value {
    // Infinities and NaN (`.inf`, `.nan`) have no JSON form: they stay text.
    core_value(&text).unwrap_or(Value::String(text))
}

/// A plain scalar's null, boolean or number, if it is one.
fn core_value(text: &str) -> Option<Value> {
    // Text, most often: only these characters start anything else.
    if text.bytes().next().is_some_and(|b| {
        !matches!(
            b,
            b'~' | b'n' | b'N' | b't' | b'T' | b'f' | b'F' | b'-' | b'+' | b'.' | b'0'..=b'9'
        )
    }) {
        return None;
    }
    match text {
        "" | "~" | "null" | "Null" | "NULL" => return Some(Value::Null),
        "true" | "True" | "TRUE" => return Some(Value::Bool(true)),
        "false" | "False" | "FALSE" => return Some(Value::Bool(false)),
        _ => {}
    }
    let (sign, digits) = match text.strip_prefix('-') {
        Some(d) => (-1i64, d),
        None => (1, text.strip_prefix('+').unwrap_or(text)),
    };
    // (Digits only: `from_str_radix` would take a sign too.)
    let radix = |prefix: &str, radix: u32| {
        digits
            .strip_prefix(prefix)
            .filter(|d| {
                !d.is_empty()
                    && sign == 1
                    && !text.starts_with('+')
                    && d.chars().all(|c| c.is_digit(radix))
            })
            .and_then(|d| i64::from_str_radix(d, radix).ok())
    };
    if let Some(n) = radix("0x", 16).or_else(|| radix("0o", 8)) {
        return Some(Value::Number(n.into()));
    }
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(n) = text.trim_start_matches('+').parse::<i64>() {
            return Some(Value::Number(n.into()));
        }
        if let Ok(n) = text.trim_start_matches('+').parse::<u64>() {
            return Some(Value::Number(n.into()));
        }
    }
    if is_float(digits)
        && let Some(n) = text
            .trim_start_matches('+')
            .parse::<f64>()
            .ok()
            .and_then(Number::from_f64)
    {
        return Some(Value::Number(n));
    }
    None
}

/// `1.5`, `.5`, `2.`, `1e3`, `1.5E-3`: digits with a point, an exponent or
/// both.
fn is_float(text: &str) -> bool {
    let (mantissa, exponent) = match text.find(['e', 'E']) {
        Some(i) => (&text[..i], Some(&text[i + 1..])),
        None => (text, None),
    };
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (mantissa, None),
    };
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let mantissa_ok = digits(whole)
        && fraction.is_none_or(digits)
        && (!whole.is_empty() || fraction.is_some_and(|f| !f.is_empty()));
    let exponent_ok = exponent.is_none_or(|e| {
        let e = e.strip_prefix(['+', '-']).unwrap_or(e);
        !e.is_empty() && digits(e)
    });
    mantissa_ok && exponent_ok && (fraction.is_some() || exponent.is_some())
}

/// A block scalar's line: the spaces it is indented by beyond the content,
/// and its text (neither for an empty line).
type Indented<'a> = (usize, &'a str);

fn is_empty_line((spaces, text): Indented) -> bool {
    spaces == 0 && text.is_empty()
}

fn push_indented(out: &mut String, (spaces, text): Indented) {
    out.extend(std::iter::repeat_n(' ', spaces));
    out.push_str(text);
}

/// Folded block scalar lines: a line break between two lines of text is a
/// space; blank lines are breaks; more indented lines keep theirs.
fn fold(lines: &[Indented]) -> String {
    let mut out = String::new();
    let (mut breaks, mut previous_more, mut first) = (0, false, true);
    for &line in lines {
        if is_empty_line(line) {
            breaks += 1;
            continue;
        }
        let more = line.0 > 0 || line.1.starts_with('\t');
        if first {
            out.extend(std::iter::repeat_n('\n', breaks));
        } else if breaks == 0 {
            out.push(if more || previous_more { '\n' } else { ' ' });
        } else {
            if more || previous_more {
                out.push('\n');
            }
            out.extend(std::iter::repeat_n('\n', breaks));
        }
        push_indented(&mut out, line);
        (breaks, previous_more, first) = (0, more, false);
    }
    out
}

/// Incremental quote-closure scanner for multi-line quoted scalars (`O(N)`
/// total across continuation lines instead of rescanning from byte 0).
struct QuotedScanner {
    open: u8,
    escaped: bool,
    closed: bool,
}

impl QuotedScanner {
    fn new(open: u8) -> Self {
        Self {
            open,
            escaped: false,
            closed: false,
        }
    }

    fn feed(&mut self, bytes: &[u8]) -> bool {
        if self.closed {
            return true;
        }
        if self.open == b'\'' {
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    self.closed = true;
                    return true;
                }
                i += 1;
            }
            return false;
        }
        for &b in bytes {
            if self.escaped {
                self.escaped = false;
                continue;
            }
            if b == b'\\' {
                self.escaped = true;
            } else if b == b'"' {
                self.closed = true;
                return true;
            }
        }
        false
    }
}

/// Incremental flow-bracket closure scanner (`O(N)` total across multi-line
/// flow collections).
struct FlowScanner {
    depth: i32,
    quote: Option<char>,
    escaped: bool,
    in_comment: bool,
    previous: char,
    closed: bool,
}

impl FlowScanner {
    fn new() -> Self {
        Self {
            depth: 0,
            quote: None,
            escaped: false,
            in_comment: false,
            previous: ' ',
            closed: false,
        }
    }

    fn feed(&mut self, chunk: &str) -> bool {
        if self.closed {
            return true;
        }
        let mut chars = chunk.chars().peekable();
        while let Some(c) = chars.next() {
            if self.in_comment {
                if c == '\n' {
                    self.in_comment = false;
                    self.previous = '\n';
                }
                continue;
            }
            if self.escaped {
                self.escaped = false;
                self.previous = c;
                continue;
            }
            match self.quote {
                Some('"') if c == '\\' => {
                    self.escaped = true;
                }
                Some(q) if c == q => {
                    if q == '\'' && chars.peek() == Some(&'\'') {
                        chars.next();
                        self.previous = '\'';
                        continue;
                    }
                    self.quote = None;
                }
                Some(_) => {}
                None => match c {
                    '"' | '\''
                        if matches!(
                            self.previous,
                            ' ' | '\t' | '\n' | '[' | '{' | ',' | ':'
                        ) =>
                    {
                        self.quote = Some(c);
                    }
                    '[' | '{' => self.depth += 1,
                    ']' | '}' => {
                        self.depth -= 1;
                        if self.depth == 0 {
                            self.closed = true;
                            return true;
                        }
                    }
                    '#' if matches!(self.previous, ' ' | '\t' | '\n') => {
                        self.in_comment = true;
                    }
                    _ => {}
                },
            }
            self.previous = c;
        }
        self.depth <= 0
    }
}

/// A quoted scalar at the start of `source`: its text, and where it ends.
/// Line breaks inside fold into spaces (blank lines into breaks).
fn quoted(source: &str) -> Option<(String, usize)> {
    let bytes = source.as_bytes();
    let open = *bytes.first().filter(|&&b| b == b'"' || b == b'\'')?;
    let special = |b: u8| b == open || b == b'\n' || (b == b'\\' && open == b'"');
    let mut out = String::new();
    // Escaped characters are kept even when they are whitespace before a
    // line break: only what precedes this many bytes may be trimmed.
    let mut kept = 0;
    let mut at = 1;
    loop {
        // Up to the next quote, escape or line break, as it is.
        let run = bytes[at..].iter().position(|&b| special(b))?;
        out.push_str(&source[at..at + run]);
        at += run;
        match bytes[at] {
            b'\'' if open == b'\'' && bytes.get(at + 1) == Some(&b'\'') => {
                out.push('\'');
                at += 2;
            }
            b'\'' | b'"' => return Some((out, at + 1)),
            b'\\' => {
                let e = source[at + 1..].chars().next()?;
                at += 1 + e.len_utf8();
                // Exactly `n` hex digits (no sign, which `from_str_radix`
                // would take).
                let mut hex = |n: usize| {
                    let digits = source.get(at..at + n)?;
                    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return None;
                    }
                    at += n;
                    u32::from_str_radix(digits, 16)
                        .ok()
                        .and_then(char::from_u32)
                };
                match e {
                    '0' => out.push('\0'),
                    'a' => out.push('\x07'),
                    'b' => out.push('\x08'),
                    't' | '\t' => out.push('\t'),
                    'n' => out.push('\n'),
                    'v' => out.push('\x0b'),
                    'f' => out.push('\x0c'),
                    'r' => out.push('\r'),
                    'e' => out.push('\x1b'),
                    ' ' => out.push(' '),
                    '"' => out.push('"'),
                    '/' => out.push('/'),
                    '\\' => out.push('\\'),
                    'N' => out.push('\u{85}'),
                    '_' => out.push('\u{a0}'),
                    'L' => out.push('\u{2028}'),
                    'P' => out.push('\u{2029}'),
                    'x' => out.push(hex(2)?),
                    'u' => out.push(hex(4)?),
                    'U' => out.push(hex(8)?),
                    // An escaped line break joins the lines without a space;
                    // empty lines after it are line breaks.
                    '\n' => loop {
                        while matches!(bytes.get(at), Some(b' ' | b'\t')) {
                            at += 1;
                        }
                        if bytes.get(at) != Some(&b'\n') {
                            break;
                        }
                        out.push('\n');
                        at += 1;
                    },
                    _ => return None,
                }
                kept = out.len();
            }
            _ => {
                // A line break.
                at += 1;
                while out.len() > kept && out.ends_with([' ', '\t']) {
                    out.pop();
                }
                let mut breaks = 0;
                loop {
                    while matches!(bytes.get(at), Some(b' ' | b'\t')) {
                        at += 1;
                    }
                    if bytes.get(at) == Some(&b'\n') {
                        at += 1;
                        breaks += 1;
                    } else {
                        break;
                    }
                }
                if breaks == 0 {
                    out.push(' ');
                } else {
                    out.extend(std::iter::repeat_n('\n', breaks));
                }
            }
        }
    }
}

/// Reading position in a flow collection (which may span lines).
struct Flow<'s> {
    source: &'s str,
    at: usize,
    /// Its first line, for messages.
    line: usize,
}

impl Flow<'_> {
    fn peek(&self) -> Option<char> {
        self.source[self.at..].chars().next()
    }

    fn current_line(&self) -> usize {
        self.line + self.source[..self.at].matches('\n').count()
    }

    fn error<T>(&self, message: impl std::fmt::Display) -> Result<T> {
        Err(format!("line {}: {message}", self.current_line()))
    }

    /// An error from the reader, with this position's line.
    fn relabel(&self, e: String) -> String {
        match e.split_once(": ") {
            Some((head, rest)) if head.starts_with("line ") => {
                format!("line {}: {rest}", self.current_line())
            }
            _ => e,
        }
    }

    /// White space, line breaks and comments (a `#` right after a token
    /// starts none).
    fn skip_space(&mut self) {
        let mut previous_space =
            self.at == 0 || matches!(self.source.as_bytes()[self.at - 1], b' ' | b'\t' | b'\n');
        while let Some(c) = self.peek() {
            if c == '#' && previous_space {
                match self.source[self.at..].find('\n') {
                    Some(n) => self.at += n,
                    None => self.at = self.source.len(),
                }
            } else if matches!(c, ' ' | '\t' | '\n') {
                self.at += 1;
                previous_space = true;
            } else {
                return;
            }
        }
    }

    /// Whether a plain scalar may start here: not with an indicator, nor
    /// with `-`, `?` or `:` before white space, a flow indicator or the end.
    fn plain_starts(&self) -> bool {
        let rest = &self.source.as_bytes()[self.at..];
        match rest.first() {
            Some(b'-' | b'?' | b':') => !matches!(
                rest.get(1),
                None | Some(b' ' | b'\t' | b'\n' | b',' | b'[' | b']' | b'{' | b'}')
            ),
            Some(b'#' | b'|' | b'>' | b'%' | b'@' | b'`') => false,
            _ => true,
        }
    }

    /// A plain scalar (or alias name, or key): up to a flow indicator, a
    /// `:` before white space, a flow indicator or the end, or a comment;
    /// line breaks inside fold as YAML folds them (one a space, more
    /// breaks), and spaces between words stay.
    fn plain(&mut self) -> Result<String> {
        let start = self.at;
        let mut previous_space = false;
        while let Some(c) = self.peek() {
            let after = self.source.as_bytes().get(self.at + c.len_utf8());
            let ends_value = after.is_none_or(|n| {
                matches!(n, b' ' | b'\t' | b'\n' | b',' | b'[' | b']' | b'{' | b'}')
            });
            if ",[]{}".contains(c) || (c == ':' && ends_value) || (c == '#' && previous_space) {
                break;
            }
            previous_space = matches!(c, ' ' | '\t' | '\n');
            self.at += c.len_utf8();
        }
        let raw = &self.source[start..self.at];
        let mut lines = raw.split('\n').map(str::trim_white);
        let mut text = lines.next().unwrap_or_default().to_string();
        let mut breaks = 0;
        for line in lines {
            if line.is_empty() {
                breaks += 1;
                continue;
            }
            if breaks == 0 {
                text.push(' ');
            } else {
                text.extend(std::iter::repeat_n('\n', breaks));
            }
            text.push_str(line);
            breaks = 0;
        }
        if text.is_empty() {
            return self.error("expected a value");
        }
        Ok(text)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn yaml(text: &str) -> Value {
        to_json(text).unwrap_or_else(|e| panic!("{e}\n---\n{text}"))
    }

    fn error(text: &str) -> String {
        to_json(text).unwrap_err().to_string()
    }

    #[test]
    fn openapi_documents_become_json() {
        let doc = yaml(
            r#"
# The shop's API.
openapi: 3.0.3
info: {title: shop, version: "1"}
servers:
- url: https://api.example.com/v1   # production
paths:
  /orders/{id}:
    get:
      summary: Get an order
      description: Returns the order, with its lines and
        its customer, when the caller may see it.

        Otherwise 404.
      parameters:
        - name: id
          in: path
          required: true
          schema: {type: integer, minimum: 1}
        - $ref: '#/components/parameters/Fields'
      responses:
        200: {description: ok}
        "404":
          description: missing
components:
  parameters:
    Fields: {name: fields, in: query, schema: {type: array, items: {type: string}}}
"#,
        );
        assert_eq!(doc["openapi"], "3.0.3");
        assert_eq!(doc["info"]["version"], "1");
        assert_eq!(doc["servers"][0]["url"], "https://api.example.com/v1");
        let get = &doc["paths"]["/orders/{id}"]["get"];
        assert_eq!(
            get["description"],
            "Returns the order, with its lines and its customer, when the caller may see it.\nOtherwise 404."
        );
        assert_eq!(get["parameters"][0]["required"], true);
        assert_eq!(get["parameters"][0]["schema"]["minimum"], 1);
        assert_eq!(
            get["parameters"][1]["$ref"],
            "#/components/parameters/Fields"
        );
        // Response codes are keys, so text.
        assert_eq!(get["responses"]["200"]["description"], "ok");
        assert_eq!(get["responses"]["404"]["description"], "missing");
        assert_eq!(
            doc["components"]["parameters"]["Fields"]["schema"]["items"]["type"],
            "string"
        );
    }

    #[test]
    fn scalars_follow_the_core_schema() {
        let doc = yaml(
            "a: [true, False, ~, null, 0x1F, 0o17, -3, +4, 2.5, .5, 1e3, -1.5E-2, .inf, -.Inf, .nan, \"007\", '1.0', 007, 12abc, 1.2.3, 18446744073709551615]\nb: !!str 12\nc: !!int \"12\"\nd: !!float 2\ne: !!str\nf:\ng: ''\nh: \"\"\n",
        );
        assert_eq!(
            doc["a"],
            json!([
                true,
                false,
                null,
                null,
                31,
                15,
                -3,
                4,
                2.5,
                0.5,
                1000.0,
                -0.015,
                ".inf",
                "-.Inf",
                ".nan",
                "007",
                "1.0",
                7,
                "12abc",
                "1.2.3",
                18446744073709551615u64
            ])
        );
        assert_eq!(doc["b"], "12");
        assert_eq!(doc["c"], 12);
        assert_eq!(doc["d"], 2);
        assert_eq!(doc["e"], "");
        assert_eq!(doc["f"], Value::Null);
        assert_eq!(doc["g"], "");
        assert_eq!(doc["h"], "");
    }

    #[test]
    fn quoted_scalars_escape_and_fold() {
        let doc = yaml(
            "a: 'it''s # not a comment'\nb: \"tab\\there \\u00e9\\x41 \\\"q\\\" \\\\ \\/\"\nc: \"one\n  two\n\n  three\"\nd: \"joined\\\n   here\"\ne: 'multi\n   line'\n\"quoted key\": 1\n'single': 2\n",
        );
        assert_eq!(doc["a"], "it's # not a comment");
        assert_eq!(doc["b"], "tab\there éA \"q\" \\ /");
        assert_eq!(doc["c"], "one two\nthree");
        assert_eq!(doc["d"], "joinedhere");
        // Escaped whitespace before a line break stays.
        assert_eq!(
            yaml("x: \"a\\t\n  b \\ \n  c   \n  d\""),
            json!({"x": "a\t b   c d"})
        );
        assert_eq!(doc["e"], "multi line");
        assert_eq!(doc["quoted key"], 1);
        assert_eq!(doc["single"], 2);
    }

    #[test]
    fn block_scalars_keep_or_fold_lines() {
        let doc = yaml(
            "literal: |\n  one\n    two\n\n  three\n\nfolded: >\n  one\n  two\n\n  three\n    indented\n  four\nstrip: |-\n  text\n\n\nkeep: |+\n  text\n\n\nindicated: |2\n    starts indented\nhash: |\n  # not a comment\nempty: |\nnext: x\n",
        );
        assert_eq!(doc["literal"], "one\n  two\n\nthree\n");
        assert_eq!(doc["folded"], "one two\nthree\n  indented\nfour\n");
        assert_eq!(doc["strip"], "text");
        assert_eq!(doc["keep"], "text\n\n\n");
        assert_eq!(doc["indicated"], "  starts indented\n");
        assert_eq!(doc["hash"], "# not a comment\n");
        assert_eq!(doc["empty"], "");
        assert_eq!(doc["next"], "x");
    }

    #[test]
    fn sequences_nest_compactly() {
        let doc = yaml(
            "list:\n- a\n-   b: 1\n    c: 2\n- - x\n  - y\n-\n  - z\n- [p, {q: r}]\nother: 1\ntop:\n  - 1\n  -\n    k: v\n",
        );
        assert_eq!(
            doc["list"],
            json!(["a", {"b": 1, "c": 2}, ["x", "y"], ["z"], ["p", {"q": "r"}]])
        );
        assert_eq!(doc["other"], 1);
        // Long keys, written explicitly.
        assert_eq!(
            yaml(
                "map:\n  ? a very long\n    key\n  : type: object\n  ? \"quoted\"\n  : 2\n  ? alone\n  short: 3\n"
            ),
            json!({"map": {"a very long key": {"type": "object"}, "quoted": 2, "alone": null, "short": 3}})
        );
        assert_eq!(doc["top"], json!([1, {"k": "v"}]));
        assert_eq!(yaml("- 1\n- 2\n"), json!([1, 2]));
        assert_eq!(
            yaml("just text\n  on two lines\n"),
            "just text on two lines"
        );
        // Only a value's first line is held to how values start.
        assert_eq!(
            yaml("a: x\n  `y` and\n  @z\n"),
            json!({"a": "x `y` and @z"})
        );
    }

    #[test]
    fn flow_collections_span_lines() {
        let doc = yaml(
            "a: [1, 2,\n    3]  # comment\nb: {x: 1, \"y\": [a, b], z: , w}\nc: {\"json\":true,\"n\":[1,2]}\nd: [http://example.com/a:b, 'q, r']\ne: []\nf: {}\n",
        );
        assert_eq!(doc["a"], json!([1, 2, 3]));
        assert_eq!(
            doc["b"],
            json!({"x": 1, "y": ["a", "b"], "z": null, "w": null})
        );
        assert_eq!(doc["c"], json!({"json": true, "n": [1, 2]}));
        assert_eq!(doc["d"], json!(["http://example.com/a:b", "q, r"]));
        assert_eq!(doc["e"], json!([]));
        assert_eq!(doc["f"], json!({}));
    }

    #[test]
    fn documents_markers_and_line_ends() {
        assert_eq!(yaml("%YAML 1.2\n---\na: 1\n...\n"), json!({"a": 1}));
        assert_eq!(yaml("--- {a: 1}\n"), json!({"a": 1}));
        assert_eq!(yaml("\u{feff}a: 1\r\nb: 2\r\n"), json!({"a": 1, "b": 2}));
        assert_eq!(yaml("a: 1"), json!({"a": 1}));
        assert_eq!(yaml(""), Value::Null);
        assert_eq!(yaml("# only a comment\n---\n"), Value::Null);
    }

    #[test]
    fn anchors_are_repeated_within_bounds() {
        let doc = yaml(
            "base: &b {type: string, maxLength: 8}\nname: *b\nlist: [*b, *b]\nitem: &i\n  x: 1\ncopy: *i\nscalar: &s hello\nagain: *s\n",
        );
        assert_eq!(doc["name"], json!({"type": "string", "maxLength": 8}));
        assert_eq!(doc["list"][1]["maxLength"], 8);
        assert_eq!(doc["copy"], json!({"x": 1}));
        assert_eq!(doc["again"], "hello");
        // A billion laughs: nine levels of ten aliases each would be a
        // billion values from a few hundred bytes.
        let mut bomb = String::from("a: &a [x, x, x, x, x, x, x, x, x, x]\n");
        let mut previous = 'a';
        for level in 'b'..='j' {
            let p = format!("*{previous}");
            bomb.push_str(&format!(
                "{level}: &{level} [{p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}, {p}]\n"
            ));
            previous = level;
        }
        assert!(error(&bomb).contains("more than 1000000 values"));
        // Small budgets: four values for `a` (its sequence, two items and
        // the key), each alias three more.
        assert!(to_json_within("a: &a [1, 2]\nb: [*a, *a]\n", 8).is_err());
        assert!(to_json_within("a: &a [1, 2]\nb: [*a, *a]\n", 20).is_ok());
    }

    #[test]
    fn pass6_alert19_expanded_bytes_limit_and_linear_multiline_scanners() {
        // String-amplifying alias bomb with low node count (< MAX_NODES) must
        // be rejected by the expanded-byte budget before cloning.
        let big = "x".repeat(1024);
        let doc = format!(
            "a: &a \"{big}\"\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a]\nc: [*b, *b, *b, *b, *b]\n"
        );
        let err = to_json_within_limits(&doc, MAX_NODES, 16 * 1024)
            .expect_err("alias byte amplification must be rejected");
        assert!(err.to_string().contains("expanded YAML exceeds"), "{err}");

        // Multi-line double-quoted scalar with backslash continuations and
        // single-quoted scalar with doubled quotes parse linearly and accurately.
        let mut dq = String::from("q: \"");
        for i in 0..500 {
            dq.push_str(&format!("line{i}\\\n  "));
        }
        dq.push_str("end\"\n");
        let parsed = yaml(&dq);
        let s = parsed["q"].as_str().unwrap();
        assert!(s.starts_with("line0line1") && s.ends_with("line499end"));

        let mut sq = String::from("s: '");
        for _ in 0..500 {
            sq.push_str("it''s\n  ");
        }
        sq.push_str("ok'\n");
        let parsed = yaml(&sq);
        let s = parsed["s"].as_str().unwrap();
        assert!(s.starts_with("it's it's") && s.ends_with("ok"));

        // Multi-line flow collection with comments and quoted brackets parses accurately.
        let mut flow = String::from("f: [\n");
        for i in 0..500 {
            flow.push_str(&format!("  \"item[{i}]\", # comment {i}\n"));
        }
        flow.push_str("  'last''s']\n");
        let parsed = yaml(&flow);
        let arr = parsed["f"].as_array().unwrap();
        assert_eq!(arr.len(), 501);
        assert_eq!(arr[0], "item[0]");
        assert_eq!(arr[500], "last's");
    }

    /// Cases from YAML's test suite and differential tests (bugs since
    /// fixed), each as YAML 1.2 reads it.
    #[test]
    fn white_space_and_line_breaks_as_yaml_has_them() {
        // Block scalars: lines of spaces beyond the indentation are
        // content; keep chomping adds no break past the text's end.
        assert_eq!(yaml("k: |-\n  a\n    \n"), json!({"k": "a\n  "}));
        assert_eq!(yaml("k: |\n  a\n   \n"), json!({"k": "a\n \n"}));
        assert_eq!(yaml("k: |+\n  a\n\n"), json!({"k": "a\n\n"}));
        assert_eq!(yaml("- |+\n  a\n\n"), json!(["a\n\n"]));
        assert_eq!(yaml("|+\n  a\n\n"), json!("a\n\n"));
        // An escaped line break, then an empty line: a line break.
        assert_eq!(yaml("k: \"a\\\n\n b\""), json!({"k": "a\nb"}));
        // Spaces between words in flow collections stay.
        assert_eq!(yaml("k: [a  b]"), json!({"k": ["a  b"]}));
        assert_eq!(yaml("k: {x: a  b}"), json!({"k": {"x": "a  b"}}));
        // A carriage return alone breaks lines.
        assert_eq!(yaml("# c\ra: 1\n"), json!({"a": 1}));
        assert_eq!(yaml("a: 1\rb: 2\r"), json!({"a": 1, "b": 2}));
        // Tabs after the indentation are content or separation.
        assert_eq!(yaml("k: |\n  a\n  \tb\n"), json!({"k": "a\n\tb\n"}));
        assert_eq!(yaml("k: a\n  \tb\n"), json!({"k": "a b"}));
        assert!(error("a:\n\tb: 1\n").contains("tabs"));
        // NBSP and other Unicode spaces are text.
        assert_eq!(yaml("a: \u{a0}b\n"), json!({"a": "\u{a0}b"}));
        assert_eq!(yaml("a: b\u{2003}\n"), json!({"a": "b\u{2003}"}));
        assert_eq!(yaml("\u{a0}\n"), json!("\u{a0}"));
        // `---<tab>` starts a document.
        assert_eq!(yaml("---\tscalar\n"), json!("scalar"));
    }

    #[test]
    fn flow_collections_as_yaml_has_them() {
        // `:` is a value's indicator only before white space or the end.
        assert_eq!(yaml("{http://foo.com}"), json!({"http://foo.com": null}));
        assert_eq!(yaml("{? k: v}"), json!({"k": "v"}));
        // Standard tags on empty nodes.
        assert_eq!(yaml("{!!null : 1}"), json!({"": 1}));
        assert_eq!(yaml("{!!bool }"), json!({"": null}));
        assert_eq!(yaml("[!!str , a]"), json!(["", "a"]));
        for (text, why) in [
            ("[-]", "indicator"),
            ("[a,#b]", "indicator"),
            ("[a, b]#c", "after a flow collection"),
            ("{\n? \n}", "empty"),
            ("[\n---\n]", "marker"),
        ] {
            let e = error(text);
            assert!(e.contains(why), "{text:?}: {e}");
        }
    }

    #[test]
    fn invalid_documents_are_refused() {
        for (text, why) in [
            ("a: b # c\n  d\n", "after a comment"),
            ("word1  # comment\nword2\n", "after a comment"),
            ("] x: 1\n", "cannot start"),
            (", y: 2\n", "cannot start"),
            ("} log: 1\n", "cannot start"),
            ("a: %x\n", "cannot start"),
            ("key: - a\n", "on the line of its key"),
            ("&anchor - entry\n", "on the line of its key"),
            ("- \t- a\n", "tabs"),
            ("---\nkey: value\n... invalid\n", "end"),
            ("%YAML 1.2\n", "followed by a document"),
            ("%YAML 1.2\n%YAML 1.2\n---\na: 1\n", "%YAML"),
            ("%YAML 1.2 foo\n---\na: 1\n", "%YAML"),
            ("---\n\"\n---\n\"\n", "marker"),
            ("k: >\n \n  \n   \n invalid\n", "blank line"),
            ("foo: |\n\t\nbar: 1\n", "tabs"),
            // Hex escapes take hex digits only (`from_str_radix` would
            // take a sign).
            ("a: \"\\x+4\"\n", ""),
            ("a: \"\\u+041\"\n", ""),
            ("a: \"\\U+0000041\"\n", ""),
        ] {
            let e = error(text);
            assert!(e.contains(why), "{text:?}: {e}");
        }
        assert_eq!(
            yaml("a: 0x+1\nb: 0o-7\n"),
            json!({"a": "0x+1", "b": "0o-7"})
        );
    }

    #[test]
    fn malformed_documents_are_refused_with_their_line() {
        for (text, why) in [
            ("a: 1\na: 2\n", "line 2: duplicate key \"a\""),
            ("? [1, 2]\n: x\n", "complex keys"),
            ("? a: 1\n: x\n", "complex keys"),
            ("a: *nowhere\n", "unknown anchor"),
            ("a: !!int abc\n", "not a int"),
            ("a: !!binary aGk=\n", "unsupported tag !!binary"),
            ("a: [1, 2\n", "never closed"),
            ("a: 'open\n", "never closed"),
            ("a: 1\n---\nb: 2\n", "only one document"),
            ("a:\n\tb: 1\n", "tabs"),
            ("a: b: c\n", "line 1: a plain value cannot contain"),
            ("a:\n  b: 1\n c: 2\n", "line 3"),
            ("- a\nb: 1\n", "line 2"),
            ("a: @x\n", "cannot start with"),
            ("%TAG ! tag:x\n---\na: 1\n", "%YAML"),
        ] {
            let e = error(text);
            assert!(e.contains(why), "{text:?}: {e}");
        }
        let deep = "[".repeat(300) + &"]".repeat(300);
        assert!(error(&deep).contains("nested"));
        let mut deep_block = String::new();
        for i in 0..300 {
            deep_block.push_str(&format!("{}k:\n", " ".repeat(i)));
        }
        assert!(error(&deep_block).contains("nested"));
    }
}
