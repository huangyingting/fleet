//! Patterns compiled with PCRE's MULTILINE flag, as ModSecurity v3 compiles
//! `@rx` and regex key selections (`Utils::Regex` in `src/utils/regex.cc`).

use regex_automata::meta::{self, Regex};
use regex_automata::util::captures::Captures;
use regex_automata::util::syntax;
use regex_automata::{Input, MatchKind, PatternID};
use regex_syntax::hir::{Hir, HirKind, Look};
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// The flags a pattern is parsed and compiled with, besides the DOTALL and
/// MULTILINE that `Utils::Regex` always sets. One value configures both the
/// parse that [`LineAnchors`] reads and the programs, so they cannot disagree.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Syntax {
    pub(crate) unicode: bool,
    pub(crate) case_insensitive: bool,
}

impl Syntax {
    /// `pattern` parsed as it is compiled, in multi-line mode. The error is
    /// the one compiling it would give.
    pub(crate) fn parse(self, pattern: &str) -> Result<Hir, regex::Error> {
        regex_syntax::ParserBuilder::new()
            .unicode(self.unicode)
            .case_insensitive(self.case_insensitive)
            .utf8(false)
            .dot_matches_new_line(true)
            .multi_line(true)
            .build()
            .parse(pattern)
            .map_err(|error| regex::Error::Syntax(error.to_string()))
    }

    /// `pattern` compiled as it is parsed, but for multi-line, which
    /// [`LineRegex::build`] sets per program: as the `regex` crate compiles
    /// a `bytes::Regex` (its `Builder::build_one_bytes`, with its default
    /// limits).
    fn build(self, pattern: &str, multi_line: bool) -> Result<Searcher, regex::Error> {
        let config = meta::Config::new()
            .nfa_size_limit(Some(10 * (1 << 20)))
            .hybrid_cache_capacity(2 * (1 << 20))
            .match_kind(MatchKind::LeftmostFirst)
            .utf8_empty(false);
        let syntax = syntax::Config::new()
            .unicode(self.unicode)
            .case_insensitive(self.case_insensitive)
            .dot_matches_new_line(true)
            .multi_line(multi_line)
            .utf8(false);
        meta::Builder::new()
            .configure(config)
            .syntax(syntax)
            .build(pattern)
            .map(Searcher::new)
            // As the `regex` crate reports it (`Error::from_meta_build_error`)
            .map_err(|error| match error.size_limit() {
                Some(limit) => regex::Error::CompiledTooBig(limit),
                None => regex::Error::Syntax(match error.syntax_error() {
                    Some(syntax) => syntax.to_string(),
                    None => error.to_string(),
                }),
            })
    }
}

/// A compiled program with the room its searches need kept per thread.
///
/// A `regex` crate regex keeps that room (a `meta::Cache`) in a pool that
/// serves the first thread to search without locking and every other one
/// through a mutex; the gateway runs a thread per core, all searching the
/// same rules. Here each thread keeps a cache of its own for every program,
/// in a table indexed by the program's [`CacheSlot`].
#[derive(Debug)]
struct Searcher {
    regex: Regex,
    slot: CacheSlot,
}

/// Where a [`Searcher`]'s cache is in each thread's table, and the number
/// telling this searcher from an earlier one that had the same index.
#[derive(Debug)]
struct CacheSlot {
    index: usize,
    id: u64,
}

/// Indexes of the searchers dropped, for new ones; and how many there are.
static FREE_SLOTS: Mutex<(Vec<usize>, usize)> = Mutex::new((Vec::new(), 0));
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// A thread's cache for a slot, with the id of the searcher it was made for.
type SlotCache = (u64, meta::Cache);

thread_local! {
    /// This thread's caches, by slot index, with the id of the searcher each
    /// was made for.
    static CACHES: RefCell<Vec<Option<Box<SlotCache>>>> = const { RefCell::new(Vec::new()) };
}

impl CacheSlot {
    fn new() -> Self {
        let mut free = FREE_SLOTS.lock().unwrap_or_else(|e| e.into_inner());
        let index = free.0.pop().unwrap_or_else(|| {
            free.1 += 1;
            free.1 - 1
        });
        Self {
            index,
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        }
    }
}

impl Drop for CacheSlot {
    fn drop(&mut self) {
        // A thread's cache for this index is replaced when another searcher
        // with it first searches there, as the id differs.
        FREE_SLOTS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .0
            .push(self.index);
    }
}

impl Searcher {
    fn new(regex: Regex) -> Self {
        Self {
            regex,
            slot: CacheSlot::new(),
        }
    }

    /// `search` with this thread's cache for this program.
    #[inline]
    fn with_cache<R>(&self, search: impl FnOnce(&Regex, &mut meta::Cache) -> R) -> R {
        let mut search = Some(search);
        let found = CACHES.try_with(|caches| {
            // A search does not search again, so the table is free; but
            // should it not be, the search makes a cache of its own below.
            let mut caches = caches.try_borrow_mut().ok()?;
            let CacheSlot { index, id } = self.slot;
            if caches.len() <= index {
                caches.resize_with(index + 1, || None);
            }
            let entry = &mut caches[index];
            if entry.as_ref().is_none_or(|entry| entry.0 != id) {
                *entry = Some(Box::new((id, self.regex.create_cache())));
            }
            let cache = &mut entry.as_mut()?.1;
            search.take().map(|search| search(&self.regex, cache))
        });
        match (found, search) {
            (Ok(Some(result)), _) => result,
            (_, Some(search)) => search(&self.regex, &mut self.regex.create_cache()),
            (_, None) => unreachable!("a search that ran returned"),
        }
    }
}

/// A match: where it is in its haystack.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Found<'h> {
    haystack: &'h [u8],
    start: usize,
    end: usize,
}

impl<'h> Found<'h> {
    #[inline]
    pub(crate) fn start(&self) -> usize {
        self.start
    }

    #[inline]
    pub(crate) fn end(&self) -> usize {
        self.end
    }

    #[inline]
    pub(crate) fn as_bytes(&self) -> &'h [u8] {
        &self.haystack[self.start..self.end]
    }
}

/// Room for the groups of a match, as the `regex` crate's
/// `CaptureLocations`.
pub(crate) struct CaptureLocations(Captures);

impl CaptureLocations {
    /// The number of groups, the whole match included.
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.0.group_info().group_len(PatternID::ZERO)
    }

    /// Where group `i` is, if it took part in the match.
    #[inline]
    pub(crate) fn get(&self, i: usize) -> Option<(usize, usize)> {
        self.0.get_group(i).map(|span| (span.start, span.end))
    }
}

/// What a pattern's line anchors need from [`LineRegex`], read from its parse.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LineAnchors {
    /// Whether the pattern has a `^` or `$` that multi-line mode made a line
    /// anchor.
    anchors_lines: bool,
    final_caret: FinalCaret,
}

/// Whether a match can end at a `^`, which PCRE and the `regex` crate place
/// differently at the end of a haystack.
///
/// PCRE's multi-line `^` matches after a newline, except a newline that ends
/// the subject (pcre2test: `/^$/m` finds no match in `a\n`); the `regex`
/// crate's matches there too. A match can only use a `^` at the end of the
/// haystack if nothing after the `^` has to consume a byte.
#[derive(Clone, Copy, Debug)]
enum FinalCaret {
    /// Every `^` is followed by something that consumes: no match differs.
    Never,
    /// A `^` can end a match. An empty match at the end of a haystack ending
    /// in a line feed is PCRE's only when `matches_empty`: when the pattern
    /// matches empty there with `^` failing.
    Possible { matches_empty: bool },
}

impl LineAnchors {
    /// The line anchors of `hir`, parsed with [`Syntax::parse`].
    pub(crate) fn of(hir: &Hir) -> Self {
        Self {
            anchors_lines: hir.properties().look_set().contains_anchor_line(),
            final_caret: if caret_can_end_a_match(hir, true) {
                FinalCaret::Possible {
                    matches_empty: matches_empty_after_final_newline(hir),
                }
            } else {
                FinalCaret::Never
            },
        }
    }
}

/// Whether `hir` has a `^` after which the rest of the pattern can match
/// empty, `rest_can_be_empty` saying whether what follows `hir` can. It errs
/// towards `true`: then a match is only checked that needs no check.
fn caret_can_end_a_match(hir: &Hir, rest_can_be_empty: bool) -> bool {
    match hir.kind() {
        HirKind::Look(Look::StartLF) => rest_can_be_empty,
        HirKind::Repetition(repetition) => {
            caret_can_end_a_match(&repetition.sub, rest_can_be_empty)
        }
        HirKind::Capture(capture) => caret_can_end_a_match(&capture.sub, rest_can_be_empty),
        HirKind::Alternation(alternatives) => alternatives
            .iter()
            .any(|alternative| caret_can_end_a_match(alternative, rest_can_be_empty)),
        HirKind::Concat(parts) => parts.iter().enumerate().any(|(i, part)| {
            caret_can_end_a_match(
                part,
                rest_can_be_empty
                    && parts[i + 1..]
                        .iter()
                        .all(|rest| rest.properties().minimum_len() == Some(0)),
            )
        }),
        _ => false,
    }
}

/// Whether `hir` matches empty at the end of a haystack that ends in a line
/// feed, as PCRE matches there: the previous byte is a newline, none follows,
/// and `^` fails.
fn matches_empty_after_final_newline(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Empty => true,
        HirKind::Literal(_) | HirKind::Class(_) => false,
        HirKind::Look(look) => match look {
            // `$`, `\z`, and a word boundary's half that only needs a
            // non-word byte (the newline before, or nothing after)
            Look::End
            | Look::EndLF
            | Look::EndCRLF
            | Look::WordAsciiNegate
            | Look::WordUnicodeNegate
            | Look::WordStartHalfAscii
            | Look::WordEndHalfAscii
            | Look::WordStartHalfUnicode
            | Look::WordEndHalfUnicode => true,
            // `\A` past the start, `^` after the final newline, and a word
            // boundary between two non-word positions
            Look::Start
            | Look::StartLF
            | Look::StartCRLF
            | Look::WordAscii
            | Look::WordUnicode
            | Look::WordStartAscii
            | Look::WordEndAscii
            | Look::WordStartUnicode
            | Look::WordEndUnicode => false,
        },
        HirKind::Repetition(repetition) => {
            repetition.min == 0 || matches_empty_after_final_newline(&repetition.sub)
        }
        HirKind::Capture(capture) => matches_empty_after_final_newline(&capture.sub),
        HirKind::Concat(parts) => parts.iter().all(matches_empty_after_final_newline),
        HirKind::Alternation(alternatives) => {
            alternatives.iter().any(matches_empty_after_final_newline)
        }
    }
}

/// A multi-line pattern, with a second program for values that have no line
/// to anchor at.
///
/// Without a line feed in the haystack, the start and end of a line are the
/// start and end of the haystack, so the pattern compiled without multi-line
/// finds the same matches. It is the faster program for a pattern that starts
/// with `^`: the `regex` crate runs it as one anchored attempt, where the
/// multi-line program has to look for a line start at every byte. Most values
/// a rule inspects have no line feed.
#[derive(Debug)]
pub(crate) struct LineRegex {
    /// The pattern without multi-line, for a haystack without a line feed.
    whole: Searcher,
    /// The pattern with multi-line, for a pattern with a line anchor.
    lines: Option<Searcher>,
    final_caret: FinalCaret,
}

impl LineRegex {
    /// `pattern` parsed and compiled with `syntax`.
    pub(crate) fn new(pattern: &str, syntax: Syntax) -> Result<Self, regex::Error> {
        let hir = syntax.parse(pattern)?;
        Self::build(pattern, syntax, LineAnchors::of(&hir))
    }

    /// `pattern` compiled with `syntax`, its `anchors` read from its parse
    /// with the same `syntax`: with multi-line for a haystack with a line
    /// feed when it has line anchors, and without for any other.
    pub(crate) fn build(
        pattern: &str,
        syntax: Syntax,
        anchors: LineAnchors,
    ) -> Result<Self, regex::Error> {
        let lines = if anchors.anchors_lines {
            Some(syntax.build(pattern, true)?)
        } else {
            None
        };
        let whole = syntax.build(pattern, false)?;
        Ok(Self {
            whole,
            lines,
            final_caret: anchors.final_caret,
        })
    }

    /// The program that matches `haystack` as PCRE's multi-line pattern does.
    #[inline]
    pub(crate) fn for_haystack(&self, haystack: &[u8]) -> Program<'_> {
        self.for_lines(self.lines.is_some() && memchr::memchr(b'\n', haystack).is_some())
    }

    /// The program for a haystack that holds a line feed, or does not.
    #[inline]
    pub(crate) fn for_lines(&self, line_feed: bool) -> Program<'_> {
        match &self.lines {
            Some(lines) if line_feed => Program {
                regex: lines,
                empty_final_line_not_pcre: matches!(
                    self.final_caret,
                    FinalCaret::Possible {
                        matches_empty: false
                    }
                ),
            },
            _ => Program {
                regex: &self.whole,
                empty_final_line_not_pcre: false,
            },
        }
    }
}

/// A [`LineRegex`]'s program for one haystack, or for a suffix of it: a
/// suffix has a line feed only if the haystack has, and ends where it ends.
pub(crate) struct Program<'r> {
    regex: &'r Searcher,
    /// Whether a match the `regex` crate finds empty at the end of a haystack
    /// ending in a line feed is not PCRE's: there only a `^` lets the pattern
    /// match empty (see [`Program::find`]).
    empty_final_line_not_pcre: bool,
}

impl Program<'_> {
    /// The number of groups, the whole match included.
    #[inline]
    pub(crate) fn captures_len(&self) -> usize {
        self.regex.regex.group_info().group_len(PatternID::ZERO)
    }

    /// Whether the pattern matches `haystack`.
    #[inline]
    pub(crate) fn is_match(&self, haystack: &[u8]) -> bool {
        if self.empty_final_line_not_pcre {
            self.find(haystack).is_some()
        } else {
            // What `Regex::is_match` asks of the regex
            let input = Input::new(haystack).earliest(true);
            self.regex
                .with_cache(|regex, cache| regex.search_half_with(cache, &input).is_some())
        }
    }

    /// Whether a match the `regex` crate finds at `start` in `haystack` is
    /// PCRE's.
    #[inline]
    fn is_pcre(&self, haystack: &[u8], start: usize) -> bool {
        !(self.empty_final_line_not_pcre
            && start == haystack.len()
            && haystack.last() == Some(&b'\n'))
    }

    /// The leftmost match in `haystack`.
    ///
    /// PCRE's and the `regex` crate's differ only on a match through a `^`
    /// at the end of a haystack ending in a line feed. Where every such `^`
    /// comes first in the pattern (`^...$`, `(?:^|;)\s*$`), that match is
    /// empty and starts at the end: no match starts earlier, even with that
    /// `^`, so PCRE's is the empty one there, if the pattern matches empty
    /// there without `^`, or none. Any other match uses no such `^` and is
    /// PCRE's too, with the same groups: PCRE prefers the paths the `regex`
    /// crate does. A pattern where that `^` follows a consumed byte (`\n^`)
    /// can still match where PCRE does not.
    #[inline]
    pub(crate) fn find<'h>(&self, haystack: &'h [u8]) -> Option<Found<'h>> {
        self.find_at(haystack, 0)
    }

    /// The leftmost match in `haystack` from `start` on, as [`Program::find`]
    /// finds it; the bytes before `start` are there for assertions to read.
    #[inline]
    pub(crate) fn find_at<'h>(&self, haystack: &'h [u8], start: usize) -> Option<Found<'h>> {
        let input = Input::new(haystack).span(start..haystack.len());
        self.regex
            .with_cache(|regex, cache| regex.search_with(cache, &input))
            .filter(|found| self.is_pcre(haystack, found.start()))
            .map(|found| Found {
                haystack,
                start: found.start(),
                end: found.end(),
            })
    }

    /// Room for the groups of a match, for [`Program::captures_read_at`].
    #[inline]
    pub(crate) fn capture_locations(&self) -> CaptureLocations {
        CaptureLocations(self.regex.regex.create_captures())
    }

    /// The leftmost match in `haystack` from `start` on, as
    /// [`Program::find_at`] finds it, with its groups written to `locations`.
    #[inline]
    pub(crate) fn captures_read_at<'h>(
        &self,
        locations: &mut CaptureLocations,
        haystack: &'h [u8],
        start: usize,
    ) -> Option<Found<'h>> {
        let input = Input::new(haystack).span(start..haystack.len());
        self.regex
            .with_cache(|regex, cache| regex.search_captures_with(cache, &input, &mut locations.0));
        locations
            .0
            .get_match()
            .filter(|found| self.is_pcre(haystack, found.start()))
            .map(|found| Found {
                haystack,
                start: found.start(),
                end: found.end(),
            })
    }

    /// The leftmost match in `haystack`, with its groups, as [`Program::find`]
    /// finds it: each group's place in `haystack`, if it took part.
    #[inline]
    pub(crate) fn captures(&self, haystack: &[u8]) -> Option<Vec<Option<(usize, usize)>>> {
        let mut locations = self.capture_locations();
        self.captures_read_at(&mut locations, haystack, 0)?;
        Some((0..locations.len()).map(|i| locations.get(i)).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::{FinalCaret, LineAnchors, LineRegex, Syntax};

    const BYTES: Syntax = Syntax {
        unicode: false,
        case_insensitive: false,
    };

    fn build(pattern: &str) -> LineRegex {
        LineRegex::build(
            pattern,
            BYTES,
            LineAnchors::of(&BYTES.parse(pattern).unwrap()),
        )
        .unwrap()
    }

    fn is_match(pattern: &str, haystack: &[u8]) -> bool {
        build(pattern).for_haystack(haystack).is_match(haystack)
    }

    #[test]
    fn a_line_anchor_matches_at_each_line() {
        assert!(is_match("^foo$", b"foo"));
        assert!(is_match("^foo$", b"bar\nfoo\nbaz"));
        assert!(!is_match("^foo$", b"barfoo"));
    }

    #[test]
    fn a_pattern_without_line_anchors_has_one_program() {
        assert!(build("foo").lines.is_none());
        assert!(build(r"\Afoo\z").lines.is_none());
        assert!(build("^foo").lines.is_some());
    }

    /// Each case checked with pcre2test 10.49, `/.../ms`.
    #[test]
    fn a_caret_does_not_match_after_a_final_newline() {
        for (pattern, haystack, pcre) in [
            ("^[a-z0-9]*$", &b"1 or 1=1\n"[..], false),
            ("^[a-z0-9]*$", b"abc\n", true),
            ("^$", b"a\n", false),
            ("^$", b"a\n\nb", true),
            ("^$", b"\n", true),
            (r"(?:^|;)\s*$", b"a\n", false),
            (r"(?:^|;)\s*$", b"a;\n", true),
            ("(x|^)$", b"ab\n", false),
            ("(\n|^)$", b"ab\n", true),
            (r"^$|\z", b"ab\n", true),
            ("(^)|($)", b"ab\n", true),
            (r"^\b|^\B", b"ab\n", true),
        ] {
            let re = build(pattern);
            let program = re.for_haystack(haystack);
            assert_eq!(
                program.is_match(haystack),
                pcre,
                "/{pattern}/ on {haystack:?}"
            );
            assert_eq!(
                program.find(haystack).is_some(),
                pcre,
                "/{pattern}/ on {haystack:?}"
            );
            assert_eq!(
                program.captures(haystack).is_some(),
                pcre,
                "/{pattern}/ on {haystack:?}"
            );
        }
    }

    /// The divergence docs/v3-compatibility.md lists: pcre2test finds no
    /// match for `/\n^/m` or `/.*^$/ms` in `a\n`, and matches `a\n` of
    /// `a\n\n` with `/.*^$/ms`.
    #[test]
    fn a_caret_after_a_consumed_final_newline_still_matches() {
        assert!(is_match("\n^", b"a\n"));
        assert!(!is_match("\n^", b"a"));
        let rx = build("(?s).*^$");
        let found = |haystack: &'static [u8]| {
            rx.for_haystack(haystack)
                .find(haystack)
                .map(|m| m.as_bytes())
        };
        assert_eq!(found(b"a\n"), Some(&b"a\n"[..]));
        assert_eq!(found(b"a\n\n"), Some(&b"a\n\n"[..]));
    }

    #[test]
    fn only_a_caret_the_rest_can_follow_empty_is_checked() {
        let final_caret = |pattern| build(pattern).final_caret;
        assert!(matches!(final_caret("^foo"), FinalCaret::Never));
        assert!(matches!(final_caret("(?:^|;)cmd"), FinalCaret::Never));
        assert!(matches!(final_caret("foo$"), FinalCaret::Never));
        assert!(matches!(
            final_caret("^[a-z]*$"),
            FinalCaret::Possible {
                matches_empty: false
            }
        ));
        assert!(matches!(
            final_caret(r"^|\z"),
            FinalCaret::Possible {
                matches_empty: true
            }
        ));
    }
}
