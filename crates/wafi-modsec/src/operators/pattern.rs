//! Pattern matching operators (@rx, @pm).
//!
//! Optimized with lazy regex compilation for fast rule parsing.

use super::requirements::MatchRequirements;
use super::traits::{Operator, OperatorResult};
use crate::error::{Error, Result};
use crate::line_regex::{LineAnchors, LineRegex, Syntax};
use regex_syntax::hir::Hir;
use std::sync::OnceLock;
use wafi_common::multi_literal::MultiLiteral;

/// The largest DFA an operator's strings get, in bytes; a larger one is an
/// NFA. Phrase files can hold thousands of phrases, and every `@pm` has its
/// own automaton.
const DFA_BUDGET: usize = 1 << 20;

/// Regex operator (@rx) with lazy compilation.
///
/// Matched as ModSecurity matches: PCRE without its UTF flag and with DOTALL
/// and MULTILINE (`Regex::Regex` in libmodsecurity v3, which `Rx::init` asks
/// for MULTILINE unless built with `MODSEC_REGEX_DOLLAR_ENDONLY`). `^` and `$`
/// match at the start and end of each line, a line ending at a line feed as
/// PCRE's default newline has it; `\A` and `\z` anchor to the whole value.
/// As in PCRE, `^` does not match after a newline that ends the value (see
/// `LineRegex` in src/line_regex.rs). The pattern runs over the value's
/// bytes, so `\xe2\x80\x99` in a CRS pattern is the three bytes of `’`
/// rather than U+00E2 and two control characters; `\w`, `\d`, `\s`, `\b` and
/// `(?i)` are ASCII; and `.` is any byte, a newline included. A byte the
/// decoders kept because it was not UTF-8 is matched as that byte
/// (crate::bytes). A pattern that only Unicode mode can express (`\p{L}`, a
/// class of non-ASCII characters) is compiled in Unicode mode, still over the
/// value's bytes and with DOTALL and MULTILINE.
///
/// The pattern's *syntax* is validated when the rule is loaded, but the
/// automaton is only built on first use — CRS defines hundreds of regex rules
/// and most requests exercise few of them.
///
/// The distinction matters: an invalid pattern must be a load error. If it
/// were discovered at match time there would be nothing useful to do about it,
/// and the rule would silently never match — a dead rule that looks alive.
pub struct RxOperator {
    pattern_str: String,
    /// `None` once compilation has been attempted and failed, so a pattern
    /// that passes syntax validation but cannot be built (an oversized
    /// program, say) is reported once rather than retried per request.
    compiled: OnceLock<Option<LineRegex>>,
    /// The mode [`parse`] chose for the pattern.
    syntax: Syntax,
    /// What the pattern's `^` and `$` need, from the same parse.
    anchors: LineAnchors,
    /// What the pattern says every match needs, checked before the regex
    /// runs. A value it rules out never reaches the regex, so a pattern that
    /// cannot be built is reported at the first value that does.
    requirements: MatchRequirements,
    /// Strings one of which every match holds, in lower case
    /// ([`required_literals`]).
    literals: Option<Box<[Box<[u8]>]>>,
    /// An automaton of `literals`, built at first use
    /// ([`Operator::rules_out_bytes`]).
    literal_search: OnceLock<Option<MultiLiteral>>,
}

impl RxOperator {
    /// Create a new regex operator, validating the pattern's syntax.
    ///
    /// Parsing with `regex-syntax` catches every syntax error the full
    /// compiler would, without building the automaton, so loading stays fast
    /// while a malformed pattern fails loudly at load instead of turning into
    /// a rule that can never match.
    #[inline]
    pub fn new(pattern: &str) -> Result<Self> {
        if pattern.is_empty() {
            return Err(Error::RegexCompile {
                pattern: pattern.to_string(),
                source: regex::Error::Syntax("empty pattern".to_string()),
            });
        }

        let (hir, syntax) = parse(pattern).map_err(|e| Error::RegexCompile {
            pattern: pattern.to_string(),
            source: regex::Error::Syntax(e),
        })?;

        Ok(Self {
            pattern_str: pattern.to_string(),
            compiled: OnceLock::new(),
            syntax,
            anchors: LineAnchors::of(&hir),
            requirements: MatchRequirements::of(&hir),
            literals: required_literals(&hir),
            literal_search: OnceLock::new(),
        })
    }

    /// Get or compile the regex pattern.
    ///
    /// Returns `None` if compilation failed. Syntax was already validated in
    /// [`RxOperator::new`], so reaching this is rare — a program too large to
    /// build, for instance. It is reported once, because a rule that cannot
    /// match must not do so silently.
    #[inline]
    fn get_regex(&self) -> Option<&LineRegex> {
        self.compiled
            .get_or_init(
                || match compile(&self.pattern_str, self.syntax, self.anchors) {
                    Ok(regex) => Some(regex),
                    Err(e) => {
                        tracing::error!(
                            pattern = %self.pattern_str,
                            error = %e,
                            "regex could not be compiled at first use; this rule can never match"
                        );
                        None
                    }
                },
            )
            .as_ref()
    }
}

/// The pattern parsed as PCRE reads it for ModSecurity (bytes, DOTALL,
/// MULTILINE), and that mode; or, for a pattern only Unicode mode can express,
/// parsed in that mode, and it. The error is Unicode mode's, as text, when
/// neither parses.
fn parse(pattern: &str) -> std::result::Result<(regex_syntax::hir::Hir, Syntax), String> {
    let syntax = |unicode: bool| Syntax {
        unicode,
        case_insensitive: false,
    };
    match syntax(false).parse(&byte_escapes(pattern)) {
        Ok(hir) => Ok((hir, syntax(false))),
        Err(_) => syntax(true)
            .parse(pattern)
            .map(|hir| (hir, syntax(true)))
            .map_err(|e| e.to_string()),
    }
}

/// The shortest string [`required_literals`] offers.
const MIN_LITERAL: usize = 2;
/// The most strings [`required_literals`] offers.
const MAX_LITERALS: usize = 1024;
/// Up to how many strings [`required_literals`] compares in pairs, finding
/// those that hold another; more are searched with an automaton.
const PAIRWISE_LITERALS: usize = 32;
/// How deep [`required_literals`] looks into nested groups.
const LITERAL_DEPTH: usize = 6;

/// Strings, in lower case, one of which every match of `hir` holds when
/// ASCII case is ignored; `None` when there is no such set of at least
/// [`MIN_LITERAL`] bytes each, and at most [`MAX_LITERALS`] of them.
///
/// The prefixes every match starts with and the suffixes every match ends
/// with, as the `regex` crate extracts them for its prefilters (assertions
/// are taken to hold, which can only add strings), qualify; so do those of
/// any part of a concatenation, as a match holds a match of each part, of a
/// repetition's content when it repeats at least once, and the union of
/// those of every alternative. Of all these the set whose shortest string is
/// longest is chosen, the smaller on a tie. A string that holds another of
/// the set is left out, as a value with it holds the other too.
///
/// A value without any of them is one the pattern cannot match, which lets a
/// rule that needs one be passed over without running its regex
/// (`engine::literals`).
fn required_literals(hir: &Hir) -> Option<Box<[Box<[u8]>]>> {
    literal_set(&fold_ascii_case(hir), LITERAL_DEPTH).map(|(_, set)| set.into_boxed_slice())
}

/// `hir` with every ASCII capital letter it accepts accepted as the small
/// letter instead. Lower-cased, any match of `hir` matches it; so a set of
/// strings, in lower case, one of which every match of it holds is one that
/// every match of `hir` holds when ASCII case is ignored. A case-insensitive
/// word is one string here, where its case variants would number two to the
/// power of its length.
fn fold_ascii_case(hir: &Hir) -> Hir {
    use regex_syntax::hir::{
        Capture, Class, ClassBytes, ClassBytesRange, ClassUnicode, ClassUnicodeRange, HirKind,
        Repetition,
    };
    // A range, and the small letters of the capitals in it (the range again
    // when there are none); the capitals are taken out of the class after.
    fn fold<T: Copy + Ord>(start: T, end: T, a: T, z: T, lower: impl Fn(T) -> T) -> [(T, T); 2] {
        if end < a || start > z {
            [(start, end); 2]
        } else {
            [(start, end), (lower(start.max(a)), lower(end.min(z)))]
        }
    }
    match hir.kind() {
        HirKind::Literal(literal) => Hir::literal(literal.0.to_ascii_lowercase()),
        HirKind::Class(Class::Bytes(class)) => {
            let ranges = class.iter().flat_map(|range| {
                fold(range.start(), range.end(), b'A', b'Z', |b| {
                    b.to_ascii_lowercase()
                })
                .map(|(start, end)| ClassBytesRange::new(start, end))
            });
            let mut folded = ClassBytes::new(ranges);
            folded.difference(&ClassBytes::new([ClassBytesRange::new(b'A', b'Z')]));
            Hir::class(Class::Bytes(folded))
        }
        HirKind::Class(Class::Unicode(class)) => {
            let ranges = class.iter().flat_map(|range| {
                fold(range.start(), range.end(), 'A', 'Z', |c| {
                    c.to_ascii_lowercase()
                })
                .map(|(start, end)| ClassUnicodeRange::new(start, end))
            });
            let mut folded = ClassUnicode::new(ranges);
            folded.difference(&ClassUnicode::new([ClassUnicodeRange::new('A', 'Z')]));
            Hir::class(Class::Unicode(folded))
        }
        HirKind::Empty | HirKind::Look(_) => hir.clone(),
        HirKind::Repetition(repetition) => Hir::repetition(Repetition {
            sub: Box::new(fold_ascii_case(&repetition.sub)),
            ..repetition.clone()
        }),
        HirKind::Capture(capture) => Hir::capture(Capture {
            sub: Box::new(fold_ascii_case(&capture.sub)),
            ..capture.clone()
        }),
        HirKind::Concat(parts) => Hir::concat(parts.iter().map(fold_ascii_case).collect()),
        HirKind::Alternation(alternatives) => {
            Hir::alternation(alternatives.iter().map(fold_ascii_case).collect())
        }
    }
}

/// [`required_literals`] of `hir`, with its shortest string's length,
/// looking `depth` groups deep.
fn literal_set(hir: &Hir, depth: usize) -> Option<(usize, Vec<Box<[u8]>>)> {
    use regex_syntax::hir::literal::{ExtractKind, Extractor};
    use regex_syntax::hir::HirKind;
    let mut candidates: Vec<Vec<Box<[u8]>>> = [ExtractKind::Prefix, ExtractKind::Suffix]
        .into_iter()
        .filter_map(|kind| {
            let seq = Extractor::new().kind(kind).extract(hir);
            Some(
                seq.literals()?
                    .iter()
                    .map(|literal| literal.as_bytes().to_ascii_lowercase().into_boxed_slice())
                    .collect(),
            )
        })
        .collect();
    if depth > 0 {
        match hir.kind() {
            HirKind::Concat(parts) => candidates.extend(
                parts
                    .iter()
                    .filter_map(|part| literal_set(part, depth - 1))
                    .map(|(_, set)| set),
            ),
            HirKind::Capture(capture) => {
                candidates.extend(literal_set(&capture.sub, depth - 1).map(|(_, set)| set))
            }
            HirKind::Repetition(repetition) if repetition.min > 0 => {
                candidates.extend(literal_set(&repetition.sub, depth - 1).map(|(_, set)| set))
            }
            HirKind::Alternation(alternatives) => {
                let union: Option<Vec<Box<[u8]>>> = alternatives
                    .iter()
                    .map(|alternative| literal_set(alternative, depth - 1).map(|(_, set)| set))
                    .try_fold(Vec::new(), |mut union, set| {
                        union.extend(set?);
                        Some(union)
                    });
                candidates.extend(union);
            }
            _ => {}
        }
    }
    candidates
        .into_iter()
        .filter_map(|mut set| {
            // Shortest first, so that a string holding an earlier one is
            // found to be redundant.
            set.sort_unstable_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
            set.dedup();
            let shortest = set.first()?.len();
            if shortest < MIN_LITERAL {
                return None;
            }
            // A string holding a kept one is left out (one holding a dropped
            // one holds what that one held). Few strings are compared in
            // pairs; for many, one pass of an automaton of the set over each
            // finds the others it holds, all shorter (the set has no
            // duplicates), so already decided.
            let search =
                (set.len() > PAIRWISE_LITERALS).then(|| MultiLiteral::with_budget(&set, false, 0));
            let mut kept = vec![false; set.len()];
            let mut count = 0;
            for (i, literal) in set.iter().enumerate() {
                let redundant = match &search {
                    Some(search) => {
                        let mut redundant = false;
                        search.scan(literal, |output| {
                            if !redundant {
                                redundant =
                                    search.output(output).any(|&other| kept[other as usize]);
                            }
                        });
                        redundant
                    }
                    None => set[..i].iter().zip(&kept).any(|(shorter, &kept)| {
                        kept && memchr::memmem::find(literal, shorter).is_some()
                    }),
                };
                if !redundant {
                    // Too many: given up on before looking at the rest.
                    if count == MAX_LITERALS {
                        return None;
                    }
                    kept[i] = true;
                    count += 1;
                }
            }
            let kept: Vec<Box<[u8]>> = set
                .into_iter()
                .zip(kept)
                .filter_map(|(literal, kept)| kept.then_some(literal))
                .collect();
            Some((shortest, kept))
        })
        .max_by_key(|(shortest, set)| (*shortest, std::cmp::Reverse(set.len())))
}

/// The pattern compiled in the mode [`parse`] chose, with what its parse
/// found of its line anchors.
fn compile(
    pattern: &str,
    syntax: Syntax,
    anchors: LineAnchors,
) -> std::result::Result<LineRegex, regex::Error> {
    let pattern = if syntax.unicode {
        std::borrow::Cow::Borrowed(pattern)
    } else {
        byte_escapes(pattern)
    };
    LineRegex::build(&pattern, syntax, anchors)
}

/// The pattern compiled at once as `@rx` compiles it, with PCRE's
/// `PCRE2_DOTALL` and `PCRE2_MULTILINE`, as `@verifyCC` compiles its argument
/// (`VerifyCC::init` in v3's operators/verify_cc.cc) and `Utils::Regex`
/// compiles one by default (utils/regex.cc).
pub(super) fn compile_multi_line(pattern: &str) -> Result<LineRegex> {
    let error = |source: regex::Error| Error::RegexCompile {
        pattern: pattern.to_string(),
        source,
    };
    let (hir, syntax) = parse(pattern).map_err(|e| error(regex::Error::Syntax(e)))?;
    compile(pattern, syntax, LineAnchors::of(&hir)).map_err(error)
}

/// The pattern with each `\x{HH}` of at most a byte's value written `\xHH`.
///
/// Without UTF, PCRE reads `\x{e2}` as the byte 0xE2, as it reads `\xe2`
/// (CRS 942430 and its siblings spell the UTF-8 of `’` as
/// `\x{e2}\x80[\x98\x99]`). The `regex` crate reads the braced form as the
/// code point U+00E2 even with Unicode mode off, which is two bytes of UTF-8.
fn byte_escapes(pattern: &str) -> std::borrow::Cow<'_, str> {
    let octal = pattern
        .as_bytes()
        .windows(3)
        .any(|w| w[0] == b'\\' && w[1].is_ascii_digit() && w[2].is_ascii_digit());
    if !pattern.contains("\\x{") && !octal {
        return std::borrow::Cow::Borrowed(pattern);
    }
    let b = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' || i + 1 >= b.len() {
            let c = pattern[i..].chars().next().expect("on a char boundary");
            out.push(c);
            i += c.len_utf8();
            continue;
        }
        if b[i + 1] == b'x' && b.get(i + 2) == Some(&b'{') {
            if let Some(close) = b[i + 3..].iter().position(|&c| c == b'}') {
                let digits = &pattern[i + 3..i + 3 + close];
                if let Ok(byte) = u8::from_str_radix(digits, 16) {
                    if !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_hexdigit()) {
                        out.push_str(&format!("\\x{byte:02x}"));
                        i += 4 + close;
                        continue;
                    }
                }
            }
        }
        // PCRE's octal escapes: `\0` and up to two more octal digits, or
        // two or three octal digits from 1 (a single digit, or one starting
        // with 8 or 9, would be a back-reference, which this engine refuses).
        if let Some(len) = octal_escape(&b[i + 1..]) {
            let digits = &pattern[i + 1..i + 1 + len];
            if let Ok(byte) = u8::from_str_radix(digits, 8) {
                out.push_str(&format!("\\x{byte:02x}"));
                i += 1 + len;
                continue;
            }
        }
        // Any other escape: both characters as they are, so an escaped
        // backslash does not start one
        out.push('\\');
        let c = pattern[i + 1..].chars().next().expect("on a char boundary");
        out.push(c);
        i += 1 + c.len_utf8();
    }
    std::borrow::Cow::Owned(out)
}

impl Operator for RxOperator {
    fn minimum_match_widths(&self) -> Option<(usize, usize, usize)> {
        Some(self.requirements.widths())
    }

    fn execute(&self, value: &str) -> OperatorResult {
        // The request's bytes: a byte that was not UTF-8 as itself
        let haystack = crate::bytes::request_bytes(value);
        let haystack = &*haystack;
        if self.requirements.rule_out(haystack) {
            return OperatorResult::no_match();
        }
        let Some(regex) = self.get_regex() else {
            return OperatorResult::no_match();
        };
        Self::search(regex.for_haystack(haystack), haystack)
    }

    /// A negated `@rx` (an allowlist: the value must match) reads `^` and
    /// `$` as the start and end of the whole value, unless the pattern
    /// writes `(?m)` itself: in v3's multi-line mode one clean line would
    /// let any other line through (`!@rx ^[0-9]+$` passing `12\nattack`).
    /// Stricter than v3, as Coraza is.
    fn execute_for_rule(&self, value: &str, negated: bool) -> OperatorResult {
        if !negated {
            return self.execute(value);
        }
        let haystack = crate::bytes::request_bytes(value);
        let haystack = &*haystack;
        OperatorResult {
            matched: !self.requirements.rule_out(haystack)
                && self
                    .get_regex()
                    .is_some_and(|regex| regex.for_lines(false).is_match(haystack)),
            ..OperatorResult::default()
        }
    }

    fn execute_profiled(
        &self,
        value: &str,
        negated: bool,
        profile: &crate::bytes::Profile,
    ) -> OperatorResult {
        if self.requirements.rule_out_profile(profile) {
            return OperatorResult::no_match();
        }
        let Some(regex) = self.get_regex() else {
            return OperatorResult::no_match();
        };
        let haystack = profile.bytes(value);
        if negated {
            // The whole value, as `execute_for_rule` says.
            return OperatorResult {
                matched: regex.for_lines(false).is_match(&haystack),
                ..OperatorResult::default()
            };
        }
        let program = regex.for_lines(profile.has(b'\n'));
        Self::search(program, &haystack)
    }

    fn rules_out_profile(&self, profile: &crate::bytes::Profile) -> bool {
        self.requirements.rule_out_profile(profile)
    }

    fn rules_out_bytes(&self, bytes: &[u8]) -> bool {
        self.literal_search
            .get_or_init(|| {
                let literals = self.literals.as_deref()?;
                Some(MultiLiteral::with_budget(literals, true, DFA_BUDGET))
            })
            .as_ref()
            .is_some_and(|search| !search.is_match(bytes))
    }

    fn required_literals(&self) -> Option<&[Box<[u8]>]> {
        self.literals.as_deref()
    }

    fn name(&self) -> &'static str {
        "rx"
    }

    fn supports_capture(&self) -> bool {
        true
    }
}

impl RxOperator {
    /// The match of `regex`, the program for `haystack`, with its groups.
    #[inline]
    fn search(regex: crate::line_regex::Program<'_>, haystack: &[u8]) -> OperatorResult {
        if regex.captures_len() == 1 {
            // The matched bytes back as text, as below
            return regex
                .find(haystack)
                .map_or_else(OperatorResult::no_match, |hit| {
                    OperatorResult::matched(crate::bytes::text(hit.as_bytes()))
                });
        }

        // Most values do not match. `is_match` answers that without building
        // capture slots, which `captures` allocates before it searches.
        if !regex.is_match(haystack) {
            return OperatorResult::no_match();
        }

        if let Some(captures) = regex.captures(haystack) {
            // Matched bytes back as text: a part of a character, or a byte
            // that is not UTF-8, as its stand-in (crate::bytes)
            let text = |(start, end): (usize, usize)| crate::bytes::text(&haystack[start..end]);
            let matched_value = captures[0].map(text);
            let capture_groups: Vec<String> = captures
                .into_iter()
                .skip(1) // Skip the full match
                // A group that did not take part stays in its slot (empty), so
                // TX:2 is always the second group.
                .map(|c| c.map(text).unwrap_or_default())
                .collect();

            OperatorResult {
                matched: true,
                captures: capture_groups,
                matched_value,
            }
        } else {
            OperatorResult::no_match()
        }
    }
}

/// `@rxGlobal` (ModSecurity v3, `operators/rx_global.cc`): `@rx`'s pattern,
/// flags and prefilter, searching on after each match to the end of the
/// value. The captures are every match's groups in turn, the whole match
/// first (as `Regex::searchGlobal` numbers them: TX:0 the first match, TX:1
/// its first group, then the next match), up to the ten TX keys `@rx`
/// fills. An empty match moves the search on by one byte.
pub struct RxGlobalOperator {
    rx: RxOperator,
}

impl RxGlobalOperator {
    /// Create the operator, validating the pattern as `@rx` does.
    pub fn new(pattern: &str) -> Result<Self> {
        Ok(Self {
            rx: RxOperator::new(pattern)?,
        })
    }
}

/// The most captures a match records: TX:0 to TX:9.
const GLOBAL_CAPTURES: usize = 10;

impl Operator for RxGlobalOperator {
    fn minimum_match_widths(&self) -> Option<(usize, usize, usize)> {
        self.rx.minimum_match_widths()
    }

    fn execute(&self, value: &str) -> OperatorResult {
        let haystack = crate::bytes::request_bytes(value);
        let haystack = &*haystack;
        if self.rx.requirements.rule_out(haystack) {
            return OperatorResult::no_match();
        }
        let Some(regex) = self.rx.get_regex() else {
            return OperatorResult::no_match();
        };
        let regex = regex.for_haystack(haystack);
        let mut locations = regex.capture_locations();
        let mut flat: Vec<String> = Vec::new();
        let mut start = 0;
        while start <= haystack.len() {
            let Some(found) = regex.captures_read_at(&mut locations, haystack, start) else {
                break;
            };
            for group in 0..locations.len() {
                if flat.len() == GLOBAL_CAPTURES {
                    break;
                }
                let text = locations
                    .get(group)
                    .map(|(from, to)| crate::bytes::text(&haystack[from..to]));
                flat.push(text.unwrap_or_default());
            }
            start = if found.end() > found.start() {
                found.end()
            } else {
                found.end() + 1
            };
        }
        if flat.is_empty() {
            return OperatorResult::no_match();
        }
        let mut flat = flat.into_iter();
        let whole = flat.next();
        OperatorResult {
            matched: true,
            captures: flat.collect(),
            matched_value: whole,
        }
    }

    fn name(&self) -> &'static str {
        "rxGlobal"
    }
}

/// Phrase match operator (@pm, @pmFromFile): the phrases as bytes, found in
/// the value's bytes (crate::bytes), ASCII case ignored, as v3's Aho-Corasick
/// (`acmp`) finds them.
pub struct PmOperator {
    automaton: MultiLiteral,
    patterns: Vec<Box<[u8]>>,
    /// The phrases in lower case, when they are all ASCII
    /// ([`Operator::required_literals`]).
    literals: Option<Box<[Box<[u8]>]>>,
}

/// The most phrases a [`PmOperator`] offers as its required strings: a
/// longer list searches a value as well on its own, and would make the
/// automaton of every rule with its chain large (`engine::literals`).
const MAX_PHRASES: usize = MAX_LITERALS;

/// `phrases` in lower case, if there are few enough and all are ASCII: then
/// a value holds one, ASCII case ignored, exactly when the operator matches,
/// whether a byte that is not UTF-8 is read as itself or as its stand-in
/// (crate::bytes), as no ASCII phrase can take part of either.
fn phrase_literals(phrases: &[Box<[u8]>]) -> Option<Box<[Box<[u8]>]>> {
    (phrases.len() <= MAX_PHRASES && phrases.iter().all(|phrase| phrase.is_ascii())).then(|| {
        phrases
            .iter()
            .map(|phrase| phrase.to_ascii_lowercase().into_boxed_slice())
            .collect()
    })
}

/// v3.0.19's `parse_pm_content` (`operators/pm.cc`, Apache-2.0, Copyright
/// (c) 2015 - 2021 Trustwave Holdings, Inc.): the operand without the quotes
/// around it, `|hex|` runs as their bytes, `\:`, `\;`, `\\` and `\"` as
/// the character. Any other escape or a non-hex character in a run leaves
/// the operand as it was.
fn parse_pm_content(op_parm: &str) -> Vec<u8> {
    let raw = op_parm.as_bytes();
    let Some(offset) = raw.iter().position(|&c| c != b' ' && c != b'\t') else {
        return raw.to_vec();
    };
    let mut content = &raw[offset..];
    if content.len() >= 2 && content[0] == b'"' && raw.last() == Some(&b'"') {
        content = &content[1..content.len() - 1];
    }
    if content.is_empty() {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(content.len());
    let (mut bin, mut esc) = (false, false);
    let mut pending: Option<u8> = None;
    for &c in content {
        if c == b'|' {
            bin = !bin;
        } else if !esc && c == b'\\' {
            esc = true;
        } else if bin {
            let Some(digit) = (c as char).to_digit(16).map(|d| d as u8) else {
                return raw.to_vec();
            };
            match pending.take() {
                Some(high) => out.push(high * 16 + digit),
                None => pending = Some(digit),
            }
        } else if esc {
            if !matches!(c, b':' | b';' | b'\\' | b'"') {
                return raw.to_vec();
            }
            out.push(c);
            esc = false;
        } else {
            out.push(c);
        }
    }
    out
}

/// Coraza's `decodeHexPhrase` (`internal/operators/hex_content.go`): the
/// `|hex|` runs of one phrase as their bytes, two digits a byte, blanks
/// between bytes skipped; the phrase as written when a run is empty, has an
/// odd digit, a blank inside a byte or a character that is not hex, or is
/// left open.
fn decode_hex_phrase(phrase: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    use std::borrow::Cow;
    if !phrase.contains(&b'|') {
        return Cow::Borrowed(phrase);
    }
    let mut out = Vec::with_capacity(phrase.len());
    let (mut in_hex, mut high, mut start) = (false, None::<u8>, 0);
    for &c in phrase {
        match c {
            b'|' => {
                if in_hex && (high.is_some() || out.len() == start) {
                    return Cow::Borrowed(phrase);
                }
                in_hex = !in_hex;
                start = out.len();
            }
            b' ' if in_hex => {
                if high.is_some() {
                    return Cow::Borrowed(phrase);
                }
            }
            _ if in_hex => {
                let Some(digit) = (c as char).to_digit(16).map(|d| d as u8) else {
                    return Cow::Borrowed(phrase);
                };
                match high.take() {
                    Some(h) => out.push(h << 4 | digit),
                    None => high = Some(digit),
                }
            }
            _ => out.push(c),
        }
    }
    if in_hex {
        return Cow::Borrowed(phrase);
    }
    Cow::Owned(out)
}

/// The length of the octal escape at the start of `after` (what follows a
/// backslash), as PCRE reads one: `0` with up to two more octal digits, or
/// two or three octal digits starting from 1 to 7. `None` for none.
fn octal_escape(after: &[u8]) -> Option<usize> {
    let octal = |b: &u8| (b'0'..=b'7').contains(b);
    let run = after.iter().take(3).take_while(|b| octal(b)).count();
    match after.first()? {
        b'0' => Some(run.max(1)),
        b'1'..=b'7' if run >= 2 => Some(run),
        _ => None,
    }
}

/// Whether `c` separates phrases, as C's `isspace` (the `>>` of v3's
/// `istringstream`): space, tab, LF, VT, FF, CR.
fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

impl PmOperator {
    /// Create a new phrase match operator from its operand: phrases parted
    /// by white space, after v3's `parse_pm_content` (quotes, `|hex|`).
    pub fn new(patterns_str: &str) -> Result<Self> {
        let content = parse_pm_content(patterns_str);
        let patterns: Vec<Box<[u8]>> = content
            .split(|&c| is_space(c))
            .filter(|phrase| !phrase.is_empty())
            .map(Box::from)
            .collect();

        if patterns.is_empty() {
            return Err(Error::PatternSet {
                message: "empty pattern list".to_string(),
            });
        }
        Self::from_phrases(patterns)
    }

    /// Create a phrase match operator from its files, as v3's
    /// `pm_from_file.cc`: the operand's space-separated paths (resolved by
    /// the parser beside the rule file), each file's lines as bytes, as they
    /// are (not trimmed), but for an empty line and one whose first
    /// character other than white space is `#`. A file without a phrase
    /// loads, and its list matches nothing. v3 also downloads an `https://`
    /// list; this engine reads no list from the network at load.
    pub fn from_file(path: &str) -> Result<Self> {
        let mut patterns: Vec<Box<[u8]>> = Vec::new();
        for file in path.split(' ').filter(|token| !token.is_empty()) {
            if file.starts_with("https://") {
                return Err(Error::PatternSet {
                    message: format!("phrase lists are read from files, not downloaded: {file}"),
                });
            }
            let content = std::fs::read(file).map_err(|source| Error::RuleFileLoad {
                path: file.into(),
                source,
            })?;
            let mut lines: Vec<&[u8]> = content.split(|&c| c == b'\n').collect();
            // The empty piece after a final line feed is no line
            if lines.last().is_some_and(|line| line.is_empty()) {
                lines.pop();
            }
            for line in lines {
                let comment = match line.iter().position(|&c| c == b'#') {
                    Some(hash) => line[..hash].iter().all(|&c| is_space(c)),
                    None => line.is_empty(),
                };
                if !comment {
                    patterns.push(Box::from(line));
                }
            }
        }
        Self::from_phrases(patterns)
    }

    /// The operator of `patterns`. A phrase that is not ASCII is also
    /// looked for in lower case, as Coraza adds it: the matcher folds only
    /// ASCII letters, so `@pm Админ` would otherwise miss `админ`, which a
    /// backend comparing without case takes for it (v3 misses it).
    fn from_phrases(patterns: Vec<Box<[u8]>>) -> Result<Self> {
        let mut seen = std::collections::HashSet::with_capacity(patterns.len());
        let mut deduped = Vec::with_capacity(patterns.len());
        for phrase in patterns {
            let lower = std::str::from_utf8(&phrase)
                .ok()
                .filter(|text| !text.is_ascii())
                .map(str::to_lowercase)
                .filter(|lower| lower.as_bytes() != &phrase[..]);
            if seen.insert(phrase.to_ascii_lowercase()) {
                deduped.push(phrase);
            }
            if let Some(lower) = lower {
                if seen.insert(lower.as_bytes().to_ascii_lowercase()) {
                    deduped.push(lower.into_bytes().into_boxed_slice());
                }
            }
        }
        let automaton = MultiLiteral::with_budget(&deduped, true, DFA_BUDGET);
        Ok(Self {
            automaton,
            literals: phrase_literals(&deduped),
            patterns: deduped,
        })
    }

    /// Create a phrase match operator from a `SecDataset` list (Coraza's
    /// `@pmFromDataset`): the entries, a line each, with their `|hex|` runs
    /// decoded and ASCII white space trimmed (an entry that is not ASCII
    /// also in lower case, as for every phrase).
    pub fn from_dataset(entries: &str) -> Result<Self> {
        let mut patterns: Vec<Box<[u8]>> = Vec::new();
        for entry in entries.split('\n') {
            let phrase = decode_hex_phrase(entry.as_bytes());
            let phrase = phrase.trim_ascii();
            if phrase.is_empty() {
                continue;
            }
            patterns.push(Box::from(phrase));
        }
        Self::from_phrases(patterns)
    }

    /// Whether the operator holds no phrase, as a phrase file may.
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
}

impl Operator for PmOperator {
    fn minimum_match_widths(&self) -> Option<(usize, usize, usize)> {
        // Matching folds ASCII case. It preserves length and membership in
        // both alphabets, including for phrases read from a file.
        let mut token = usize::MAX;
        let mut dotted = usize::MAX;
        let mut alphanumeric = usize::MAX;
        for phrase in &self.patterns {
            if phrase.iter().all(|&b| super::is_token(b)) {
                token = token.min(phrase.len());
                if phrase.iter().all(|&b| super::is_dotted(b)) {
                    dotted = dotted.min(phrase.len());
                }
                if phrase.iter().all(|b| b.is_ascii_alphanumeric()) {
                    alphanumeric = alphanumeric.min(phrase.len());
                }
            }
        }
        Some((token, dotted, alphanumeric))
    }

    fn required_literals(&self) -> Option<&[Box<[u8]>]> {
        self.literals.as_deref()
    }

    fn execute(&self, value: &str) -> OperatorResult {
        // The request's bytes: a byte that was not UTF-8 as itself
        let haystack = crate::bytes::request_bytes(value);
        match self.automaton.find(&haystack) {
            Some(phrase) => {
                OperatorResult::matched(crate::bytes::text(&self.patterns[phrase as usize]))
            }
            None => OperatorResult::no_match(),
        }
    }

    fn name(&self) -> &'static str {
        "pm"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rx_simple() {
        let op = RxOperator::new("^admin").unwrap();
        assert!(op.execute("admin").matched);
        assert!(!op.execute("user").matched);
    }

    #[test]
    fn test_rx_captures() {
        let op = RxOperator::new(r"user=(\w+)").unwrap();
        let result = op.execute("user=john");
        assert!(result.matched);
        assert_eq!(result.captures, vec!["john"]);
    }

    #[test]
    fn phrase_file_widths_use_only_entries_in_each_alphabet() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "x y\nab.cd\nlongword\nÉ\n").unwrap();
        let op = PmOperator::from_file(file.path().to_str().unwrap()).unwrap();
        assert_eq!(op.minimum_match_widths(), Some((5, 5, 8)));
        assert!(op.execute("AB.CD").matched);
        assert!(op.execute("x y").matched);
        assert!(op.execute("É").matched);
    }

    #[test]
    fn a_phrase_file_without_phrases_matches_nothing() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "# no phrase yet\n\n").unwrap();
        let op = PmOperator::from_file(file.path().to_str().unwrap()).unwrap();
        assert!(!op.execute("").matched);
        assert!(!op.execute("# no phrase yet").matched);
        assert_eq!(
            op.minimum_match_widths(),
            Some((usize::MAX, usize::MAX, usize::MAX))
        );
    }

    #[test]
    fn test_pm_simple() {
        let op = PmOperator::new("admin root user").unwrap();
        assert!(op.execute("the admin user").matched);
        assert!(!op.execute("guest").matched);
    }

    /// v3.0.19's parse_pm_content, and phrases found in the value's bytes
    #[test]
    fn phrases_are_bytes_with_hex_runs() {
        let value = |bytes: &[u8]| crate::bytes::text(bytes);
        let op = PmOperator::new("|ffd8ff| |89504e47|").unwrap();
        assert!(op.execute(&value(b"\xff\xd8\xff\xe0")).matched);
        assert!(!op.execute(&value(b"\xff\xd8")).matched);
        let op = PmOperator::new("aa|ff|x |ff|").unwrap();
        let result = op.execute(&value(b"AA\xff"));
        assert!(result.matched);
        assert_eq!(result.matched_value.as_deref(), Some(&*value(b"\xff")));
        // Quotes around the operand go; the escapes v3 knows are the character
        let op = PmOperator::new(r#""a\:b c\;d""#).unwrap();
        assert!(op.execute("x a:b").matched && op.execute("c;d").matched);
        // An unknown escape or a bad hex run leaves the operand as it is
        assert!(PmOperator::new(r"a\qb").unwrap().execute(r"a\qb").matched);
        assert!(PmOperator::new("|zz|").unwrap().execute("|zz|").matched);
        // Any white space parts phrases
        let op = PmOperator::new("one\x0btwo").unwrap();
        assert!(op.execute("two").matched);
    }

    /// v3.0.19's pm_from_file: several files, lines as they are
    #[test]
    fn phrase_files_are_read_as_bytes() {
        let a = tempfile::NamedTempFile::new().unwrap();
        let b = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(a.path(), b"\xffraw\n  # comment\nx#y\n").unwrap();
        std::fs::write(b.path(), b"two words \r\n").unwrap();
        let op = PmOperator::from_file(&format!("{} {}", a.path().display(), b.path().display()))
            .unwrap();
        assert!(op.execute(&crate::bytes::text(b"..\xffRAW..")).matched);
        assert!(op.execute("x#y").matched);
        assert!(!op.execute("  # comment").matched);
        // Not trimmed: the space and CR belong to the phrase
        assert!(!op.execute("two words").matched);
        assert!(op.execute("two words \r").matched);
        assert!(PmOperator::from_file("https://example.test/list").is_err());
    }

    #[test]
    fn test_pm_case_insensitive() {
        let op = PmOperator::new("ADMIN").unwrap();
        assert!(op.execute("admin").matched);
        assert!(op.execute("Admin").matched);
    }

    fn rx(pattern: &str, value: &str) -> bool {
        RxOperator::new(pattern).unwrap().execute(value).matched
    }

    /// PCRE without UTF and with DOTALL, as ModSecurity compiles `@rx`.
    #[test]
    fn patterns_match_bytes_as_pcre_does() {
        // CRS 942430's alternatives spell the UTF-8 of ´ and ’
        let p = r"(?:\x{c2}\x{b4}|\x{e2}\x80[\x98\x99])";
        assert!(rx(p, "it\u{2019}s"));
        assert!(rx(p, "\u{b4}"));
        assert!(
            !rx(p, "\u{e2}\u{80}\u{99}"),
            "a braced escape is a byte, not U+00E2"
        );
        assert!(rx(r"^\xe2\x80\x99$", "\u{2019}"));
        assert!(rx("a.b", "a\nb"), "DOTALL");
        assert!(!rx(r"^\w+$", "caf\u{e9}"), "\\w is ASCII");
        assert!(!rx("(?i)^k$", "\u{212a}"), "case folding is ASCII");
        assert!(rx("(?i)^select$", "SeLeCt"));
        assert!(rx("^.{3}$", "\u{2019}"), ". is one byte");
        // A byte the decoders kept as a stand-in is matched as itself
        assert!(rx(r"\xc0\xaf", &crate::bytes::text(b"..\xc0\xaf..")));
        // Patterns only Unicode mode can write still work
        assert!(rx(r"\p{Greek}", "\u{3b1}"));
        assert!(rx("[\u{e9}]", "caf\u{e9}"));
    }

    #[test]
    fn braced_byte_escapes_are_rewritten_outside_escaped_backslashes() {
        assert_eq!(byte_escapes(r"\x{e2}\x{9}"), r"\xe2\x09");
        assert_eq!(byte_escapes(r"\\x{e2}"), r"\\x{e2}");
        assert_eq!(byte_escapes(r"\x{2019}"), r"\x{2019}");
        assert_eq!(byte_escapes("caf\u{e9}\\x{41}"), "caf\u{e9}\\x41");
    }

    #[test]
    fn captures_come_back_as_text() {
        let r = RxOperator::new(r"(\xe2\x80\x99)(x)?")
            .unwrap()
            .execute("a\u{2019}");
        assert_eq!(r.captures, ["\u{2019}", ""]);
        assert_eq!(r.matched_value.as_deref(), Some("\u{2019}"));
    }

    #[test]
    fn a_pattern_without_groups_and_a_negated_rule_match_the_same_bytes() {
        let value = crate::bytes::text(b"a\xff\nb");
        let matched = Some(crate::bytes::text(b"\xff\n"));
        let op = RxOperator::new(r"\xff.").unwrap();
        let r = op.execute(&value);
        assert!(r.captures.is_empty());
        assert_eq!(r.matched_value, matched);
        assert_eq!(op.execute_for_rule(&value, false).matched_value, matched);
        let r = op.execute_for_rule(&value, true);
        assert!(r.matched && r.matched_value.is_none() && r.captures.is_empty());
        assert!(!op.execute_for_rule("a\u{ff}b", true).matched);
    }

    /// Whether `haystack`, ASCII case ignored, holds one of `literals`.
    fn holds_one(literals: &[Box<[u8]>], haystack: &[u8]) -> bool {
        let haystack = haystack.to_ascii_lowercase();
        literals
            .iter()
            .any(|literal| memchr::memmem::find(&haystack, literal).is_some())
    }

    #[test]
    fn every_match_holds_a_required_literal() {
        let patterns = [
            r"(?i)<script[^>]*>[\s\S]*?",
            r"(?i)union.*?select.*?from",
            r"(?i)(?:^|[^\-0-9a-z])(?:powershell(?:\.exe)?|Add-(?:Co(?:mputer|ntent)|History))",
            r"(?i)\b(?:a(?:llow_url_(?:fopen|include)|pc.(?:coredump_unmap))|basename)\b",
            r"(?:self|document|t(?:his|op)|window)[\s\x0b]*(?:/\*|[\)\[]).+?(?:\]|\*/)",
            r"(?i)(?:\$|&dollar;?)(?:\{|&l(?:brace|cub);?)",
            r"(ab)+c|x(?:yz){2,}",
            r"(?i)caf\xc3\xa9|\x{e2}\x80[\x98\x99]",
            r"\p{Greek}+abc|(?i)k\d",
            r"^.*$",
            r"a?b?",
        ];
        let haystacks: [&[u8]; 14] = [
            b"<SCRIPT src=x>alert(1)",
            b"1 UnIoN all SeLeCt x FrOm y",
            b";PowerShell.exe -c x",
            b"x Add-Content y",
            b"allow_url_include=1",
            b"window/*x*/",
            b"${jndi}",
            b"&dollar;&lcub;x",
            b"ababc",
            b"xyzyzyz",
            "CAF\u{c9} caf\u{e9} it\u{2019}s".as_bytes(),
            "\u{3b1}abc \u{212a}1 K2".as_bytes(),
            b"nothing to see",
            b"",
        ];
        for pattern in patterns {
            let op = RxOperator::new(pattern).unwrap();
            let Some(literals) = op.required_literals() else {
                continue;
            };
            assert!(literals.iter().all(|l| l.len() >= MIN_LITERAL), "{pattern}");
            let regex = op.get_regex().unwrap();
            for haystack in haystacks {
                for start in 0..haystack.len() {
                    let haystack = &haystack[start..];
                    if regex.for_haystack(haystack).is_match(haystack) {
                        assert!(
                            holds_one(literals, haystack),
                            "/{pattern}/ matches {haystack:?} without any of {literals:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn literals_are_found_inside_patterns_and_reduced() {
        let literals = |pattern: &str| {
            RxOperator::new(pattern)
                .unwrap()
                .required_literals()
                .map(|set| {
                    set.iter()
                        .map(|l| String::from_utf8_lossy(l).into_owned())
                        .collect::<Vec<_>>()
                })
        };
        // 64 case variants of one prefix, lower-cased into one
        assert_eq!(literals(r"(?i)<script[^>]*>"), Some(vec!["<script".into()]));
        // From inside a concatenation whose start is a broad class
        assert_eq!(
            literals(r"(?i)(?:^|[^a-z])(?:powershell|add-content)"),
            Some(vec!["powershell".into(), "add-content".into()])
        );
        // A string that holds another is left out
        assert_eq!(literals("ab|abc|xab"), Some(vec!["ab".into()]));
        // Too short, or none at all
        assert_eq!(literals("a|bc"), None);
        assert_eq!(literals(r"\d+"), None);
        assert_eq!(literals("x?"), None);
    }

    #[test]
    fn ascii_phrases_are_required_literals() {
        let op = PmOperator::new("Admin root").unwrap();
        let set: Vec<&[u8]> = op
            .required_literals()
            .unwrap()
            .iter()
            .map(|l| &**l)
            .collect();
        assert_eq!(set, [&b"admin"[..], b"root"]);
        assert!(PmOperator::new("caf\u{e9}")
            .unwrap()
            .required_literals()
            .is_none());
    }
}
