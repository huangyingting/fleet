//! The tokenizer of SentencePiece Unigram models as Hugging Face's
//! `tokenizers` runs them from a `tokenizer.json` (DeBERTa-v3 and its
//! kin), reproduced exactly: the same token ids for every input.
//!
//! 1. Added tokens (`[CLS]`, `[MASK]`, ...) are cut out of the text where
//!    they appear literally (those marked `normalized` after normalising).
//! 2. Each remaining piece is normalised by the steps the file lists: Strip
//!    (surrounding whitespace), Precompiled (SentencePiece's character map:
//!    NFKC and the model's own rules, one grapheme cluster at a time) and
//!    Replace (a string or regex, e.g. runs of spaces to one).
//! 3. Metaspace: spaces become `▁`, a `▁` is put in front, and the piece is
//!    split before every `▁`.
//! 4. Each word is cut into vocabulary pieces by the Viterbi search for the
//!    highest total score; characters no piece covers become `[UNK]`
//!    (consecutive ones merged).
//!
//! Other components in a tokenizer.json are refused at load rather than
//! approximated.
//!
//! For speed (every prompt is tokenized before the model sees it): the
//! vocabulary is a double-array trie, one lookup per byte of the search,
//! built at load from the sorted pieces (it also answers exact lookups);
//! ASCII characters between other ASCII characters, each a cluster of its
//! own, skip cluster segmentation and take their replacement from a table,
//! and runs of printable ASCII, which SentencePiece's maps leave alone, are
//! copied whole; byte scans go eight bytes at a time; a text's words reuse
//! the search's buffers; nothing is cached between texts. The search
//! itself, most of the time, is a chain of dependent table lookups that
//! vector instructions do not help.

mod grapheme_data;
mod graphemes;

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, bail, ensure};
use serde_json::Value;

pub struct Tokenizer {
    /// Added tokens matched in the raw text, and after normalisation.
    raw_tokens: AddedTokens,
    normalized_tokens: AddedTokens,
    /// Every added token by its content.
    added: HashMap<String, u32>,
    steps: Vec<Step>,
    replacement: char,
    unigram: Unigram,
}

/// A normalisation step.
enum Step {
    Strip { left: bool, right: bool },
    Precompiled(Box<CharsMap>),
    Replace { pattern: regex::Regex, with: String },
}

impl Tokenizer {
    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let json: Value = serde_json::from_str(&text)
            .with_context(|| format!("{} is not JSON", path.display()))?;
        Self::from_json(&json)
    }

    pub fn from_json(json: &Value) -> anyhow::Result<Self> {
        // The normaliser: Strip, Precompiled and Replace steps, alone or in
        // a Sequence.
        let listed: Vec<&Value> = match json["normalizer"]["type"].as_str() {
            None => Vec::new(),
            Some("Sequence") => json["normalizer"]["normalizers"]
                .as_array()
                .context("normalizer Sequence without normalizers")?
                .iter()
                .collect(),
            Some(_) => vec![&json["normalizer"]],
        };
        let mut steps = Vec::new();
        for step in listed {
            steps.push(match step["type"].as_str() {
                Some("Strip") => Step::Strip {
                    left: step["strip_left"].as_bool().unwrap_or(true),
                    right: step["strip_right"].as_bool().unwrap_or(true),
                },
                Some("Precompiled") => {
                    let blob = step["precompiled_charsmap"]
                        .as_str()
                        .context("Precompiled without a charsmap")?;
                    let bytes = wafi_common::base64::decode(blob)
                        .context("precompiled_charsmap is not base64")?;
                    Step::Precompiled(Box::new(CharsMap::parse(&bytes)?))
                }
                Some("Replace") => {
                    let pattern = match (
                        step["pattern"]["String"].as_str(),
                        step["pattern"]["Regex"].as_str(),
                    ) {
                        (Some(literal), _) => regex::escape(literal),
                        (None, Some(regex)) => regex.to_string(),
                        _ => bail!("Replace without a String or Regex pattern"),
                    };
                    Step::Replace {
                        pattern: regex::Regex::new(&pattern)
                            .with_context(|| format!("Replace pattern {pattern}"))?,
                        with: step["content"]
                            .as_str()
                            .context("Replace without content")?
                            .to_string(),
                    }
                }
                other => bail!(
                    "unsupported normalizer step {other:?} (Strip, Precompiled and Replace are)"
                ),
            });
        }
        // The pre-tokenizer: Metaspace, alone or in a Sequence of one.
        let pre = match json["pre_tokenizer"]["type"].as_str() {
            Some("Sequence") => {
                let list = json["pre_tokenizer"]["pretokenizers"]
                    .as_array()
                    .context("empty Sequence")?;
                ensure!(
                    list.len() == 1,
                    "only a single Metaspace pre-tokenizer is supported"
                );
                &list[0]
            }
            _ => &json["pre_tokenizer"],
        };
        ensure!(
            pre["type"] == "Metaspace",
            "unsupported pre-tokenizer {}",
            pre["type"]
        );
        ensure!(
            pre["prepend_scheme"].as_str().unwrap_or("always") == "always"
                && pre["split"].as_bool().unwrap_or(true),
            "only Metaspace with prepend_scheme \"always\" and split is supported"
        );
        let replacement = pre["replacement"]
            .as_str()
            .and_then(|r| r.chars().next())
            .unwrap_or('▁');
        let unigram = Unigram::from_json(&json["model"])?;
        let mut raw_tokens = Vec::new();
        let mut normalized_tokens = Vec::new();
        let mut added = HashMap::new();
        for token in json["added_tokens"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
        {
            let content = token["content"]
                .as_str()
                .context("added token without content")?
                .to_string();
            let id = token["id"].as_u64().context("added token without id")? as u32;
            for flag in ["single_word", "lstrip", "rstrip"] {
                ensure!(
                    !token[flag].as_bool().unwrap_or(false),
                    "added token {content:?}: {flag} is not supported"
                );
            }
            added.insert(content.clone(), id);
            if token["normalized"].as_bool().unwrap_or(true) {
                normalized_tokens.push((content, id));
            } else {
                raw_tokens.push((content, id));
            }
        }
        let mut tokenizer = Self {
            raw_tokens: AddedTokens::new(raw_tokens),
            normalized_tokens: AddedTokens::new(Vec::new()),
            added,
            steps,
            replacement,
            unigram,
        };
        // Normalised tokens are matched in their normalised form.
        tokenizer.normalized_tokens = AddedTokens::new(
            normalized_tokens
                .into_iter()
                .map(|(content, id)| (tokenizer.normalize(&content).into_owned(), id))
                .filter(|(content, _)| !content.is_empty())
                .collect(),
        );
        Ok(tokenizer)
    }

    /// A token's id: an added token's, else the vocabulary's.
    pub fn token_id(&self, token: &str) -> Option<u32> {
        self.added
            .get(token)
            .copied()
            .or_else(|| self.unigram.trie.get(token.as_bytes()))
    }

    /// The token ids of `text` (no special tokens added).
    pub fn encode(&self, text: &str) -> Vec<u32> {
        let mut ids = Vec::with_capacity(text.len() / 4);
        let mut scratch = Scratch::default();
        for (piece, token) in split_tokens(text, &self.raw_tokens) {
            if let Some(id) = token {
                ids.push(id);
                continue;
            }
            let normalized = self.normalize(piece);
            for (piece, token) in split_tokens(&normalized, &self.normalized_tokens) {
                match token {
                    Some(id) => ids.push(id),
                    None if piece.is_empty() => {}
                    None => self.words(piece, &mut ids, &mut scratch),
                }
            }
        }
        ids
    }

    fn normalize<'t>(&self, text: &'t str) -> Cow<'t, str> {
        let mut text = Cow::Borrowed(text);
        for step in &self.steps {
            text = match step {
                Step::Strip { left, right } => {
                    fn strip(mut t: &str, left: bool, right: bool) -> &str {
                        if left {
                            t = t.trim_start_matches(char::is_whitespace);
                        }
                        if right {
                            t = t.trim_end_matches(char::is_whitespace);
                        }
                        t
                    }
                    match text {
                        Cow::Borrowed(t) => Cow::Borrowed(strip(t, *left, *right)),
                        Cow::Owned(t) => Cow::Owned(strip(&t, *left, *right).to_string()),
                    }
                }
                Step::Precompiled(map) => Cow::Owned(map.normalize(&text)),
                Step::Replace { pattern, with } => {
                    // Unchanged (no match) text is kept rather than copied.
                    let replaced = match pattern.replace_all(&text, with.as_str()) {
                        Cow::Owned(replaced) => Some(replaced),
                        Cow::Borrowed(_) => None,
                    };
                    replaced.map_or(text, Cow::Owned)
                }
            };
        }
        text
    }

    /// Metaspace, then the model, for one normalised piece: a word starts
    /// at every space or replacement character (which it begins with, as
    /// the replacement), the first one also where the piece starts.
    fn words(&self, piece: &str, ids: &mut Vec<u32>, scratch: &mut Scratch) {
        let mut buf = [0; 4];
        let replacement = self.replacement.encode_utf8(&mut buf).as_bytes();
        let bytes = piece.as_bytes();
        let mut word = |raw: &str, scratch: &mut Scratch| {
            let rest = match raw.as_bytes()[0] {
                b' ' => &raw[1..],
                _ if raw.as_bytes().starts_with(replacement) => &raw[replacement.len()..],
                _ => raw,
            };
            scratch.word.clear();
            scratch.word.push(self.replacement);
            scratch.word.push_str(rest);
            self.unigram.encode(&scratch.word, ids, &mut scratch.best);
        };
        let mut start = 0;
        let mut from = 1;
        while let Some(found) = bytes
            .get(from..)
            .and_then(|rest| find_either(rest, b' ', replacement[0]))
        {
            let i = from + found;
            if bytes[i] == b' ' || bytes[i..].starts_with(replacement) {
                word(&piece[start..i], scratch);
                start = i;
            }
            from = i + 1;
        }
        word(&piece[start..], scratch);
    }
}

/// Buffers reused across the words of a text.
#[derive(Default)]
struct Scratch {
    word: String,
    best: Vec<Best>,
}

/// Added tokens, and the bytes they start with (the one byte, where they
/// all start with the same: `[`, as a rule).
struct AddedTokens {
    tokens: Vec<(String, u32)>,
    first: [bool; 256],
    only_first: Option<u8>,
}

impl AddedTokens {
    fn new(tokens: Vec<(String, u32)>) -> Self {
        let mut first = [false; 256];
        for (content, _) in &tokens {
            if let Some(&b) = content.as_bytes().first() {
                first[b as usize] = true;
            }
        }
        let mut starts = (0..=255u8).filter(|&b| first[b as usize]);
        let only_first = match (starts.next(), starts.next()) {
            (Some(b), None) => Some(b),
            _ => None,
        };
        Self {
            tokens,
            first,
            only_first,
        }
    }
}

/// `text` cut at the added tokens: leftmost matches, the longest at a
/// position; the pieces between them (possibly empty) as they are.
fn split_tokens<'t>(text: &'t str, tokens: &AddedTokens) -> Vec<(&'t str, Option<u32>)> {
    let mut out = Vec::new();
    if tokens.tokens.is_empty() {
        out.push((text, None));
        return out;
    }
    let bytes = text.as_bytes();
    let mut copied = 0;
    let mut at = 0;
    // Only where a token's first byte is (never inside a character, as
    // that is a leading byte).
    let next = |rest: &[u8]| match tokens.only_first {
        Some(b) => find_either(rest, b, b),
        None => rest.iter().position(|&b| tokens.first[b as usize]),
    };
    while let Some(skip) = next(&bytes[at..]) {
        at += skip;
        let found = tokens
            .tokens
            .iter()
            .filter(|(content, _)| bytes[at..].starts_with(content.as_bytes()))
            .max_by_key(|(content, _)| content.len());
        match found {
            Some((content, id)) => {
                if at > copied {
                    out.push((&text[copied..at], None));
                }
                out.push((&text[at..at + content.len()], Some(*id)));
                at += content.len();
                copied = at;
            }
            None => at += 1,
        }
    }
    if copied < text.len() || out.is_empty() {
        out.push((&text[copied..], None));
    }
    out
}

/// SentencePiece's precompiled character map: a double-array trie (the
/// darts-clone layout) from byte strings to offsets of their replacements
/// in a blob of NUL-terminated strings.
struct CharsMap {
    array: Vec<u32>,
    normalized: String,
    /// Each ASCII character's replacement (a range of `normalized`).
    ascii: [Option<(u32, u32)>; 128],
    /// Whether printable ASCII (space to `~`) has none, as SentencePiece's
    /// maps have it: runs of it are then copied as they are.
    printable_kept: bool,
}

impl CharsMap {
    fn parse(bytes: &[u8]) -> anyhow::Result<Self> {
        ensure!(bytes.len() >= 4, "precompiled_charsmap is too short");
        let size = u32::from_le_bytes(bytes[..4].try_into().expect("4 bytes")) as usize;
        ensure!(
            size % 4 == 0 && 4 + size <= bytes.len(),
            "precompiled_charsmap's trie does not fit"
        );
        let array = bytes[4..4 + size]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|b| u32::from_le_bytes(*b))
            .collect();
        let normalized = String::from_utf8(bytes[4 + size..].to_vec())
            .ok()
            .context("precompiled_charsmap's strings are not UTF-8")?;
        let mut map = Self {
            array,
            normalized,
            ascii: [None; 128],
            printable_kept: false,
        };
        for b in 0..128u8 {
            map.ascii[b as usize] = map.transform(&[b]).map(|r| {
                let start = r.as_ptr() as usize - map.normalized.as_ptr() as usize;
                (start as u32, (start + r.len()) as u32)
            });
        }
        map.printable_kept = (b' '..=b'~').all(|b| map.ascii[b as usize].is_none());
        Ok(map)
    }

    /// The value of the shortest key that is a prefix of `key`.
    fn shortest(&self, key: &[u8]) -> Option<u32> {
        let unit = |pos: usize| self.array.get(pos).copied();
        let has_leaf = |u: u32| (u >> 8) & 1 == 1;
        let value = |u: u32| u & ((1 << 31) - 1);
        let label = |u: u32| u & ((1 << 31) | 0xFF);
        let offset = |u: u32| ((u >> 10) << ((u & (1 << 9)) >> 6)) as usize;
        let mut pos = offset(unit(0)?);
        for &c in key {
            if c == 0 {
                return None;
            }
            pos ^= c as usize;
            let u = unit(pos)?;
            if label(u) != c as u32 {
                return None;
            }
            pos ^= offset(u);
            if has_leaf(u)
                && let Some(leaf) = unit(pos)
            {
                return Some(value(leaf));
            }
        }
        None
    }

    /// The replacement for `chunk`: that of the shortest key it starts with
    /// (standing for all of the chunk, as `tokenizers` has it).
    fn transform(&self, chunk: &[u8]) -> Option<&str> {
        let first = self.shortest(chunk)? as usize;
        let rest = self.normalized.get(first..)?;
        Some(rest.split('\0').next().unwrap_or(rest))
    }

    /// The map applied one grapheme cluster at a time (one character at a
    /// time within clusters of six bytes or more, or that it has no key
    /// for).
    ///
    /// An ASCII character between two others (CR LF aside) is a cluster of
    /// its own, after which clusters are found as at the start of a text:
    /// those are looked up in a table, and only the text between them is
    /// cut into clusters.
    fn normalize(&self, text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        // Up to here, the text is in `out` (from here, it is to be cut into
        // clusters).
        let mut pending = 0;
        let mut i = 0;
        while let Some(&b) = bytes.get(i) {
            if b >= 0x80 {
                i += 1;
                continue;
            }
            if self.printable_kept && (b' '..=b'~').contains(&b) {
                // A run of printable ASCII: all but perhaps its ends are
                // clusters of their own, and stay as they are.
                let end = i + printable_ascii(&bytes[i..]);
                let first = if i == 0 || bytes[i - 1] < 0x80 {
                    i
                } else {
                    i + 1
                };
                let last = if bytes.get(end).is_none_or(|&n| n < 0x80) {
                    end
                } else {
                    end - 1
                };
                if first < last {
                    if pending < first {
                        self.clusters(&text[pending..first], &mut out);
                    }
                    out.push_str(&text[first..last]);
                    pending = last;
                }
                i = end;
                continue;
            }
            let alone = (i == 0 || bytes[i - 1] < 0x80)
                && bytes.get(i + 1).is_none_or(|&n| n < 0x80)
                && !(b == b'\r' && bytes.get(i + 1) == Some(&b'\n'))
                && !(b == b'\n' && i > 0 && bytes[i - 1] == b'\r');
            if alone {
                if pending < i {
                    self.clusters(&text[pending..i], &mut out);
                }
                match self.ascii[b as usize] {
                    Some((start, end)) => {
                        out.push_str(&self.normalized[start as usize..end as usize])
                    }
                    None => out.push(b as char),
                }
                pending = i + 1;
            }
            i += 1;
        }
        if pending < text.len() {
            self.clusters(&text[pending..], &mut out);
        }
        out
    }

    fn clusters(&self, text: &str, out: &mut String) {
        for grapheme in graphemes::graphemes(text) {
            if grapheme.len() < 6 {
                if let Some(replacement) = self.transform(grapheme.as_bytes()) {
                    out.push_str(replacement);
                    continue;
                }
                // A single character: no key, as just found.
                if grapheme.chars().nth(1).is_none() {
                    out.push_str(grapheme);
                    continue;
                }
            }
            for (i, c) in grapheme.char_indices() {
                match self.transform(&grapheme.as_bytes()[i..i + c.len_utf8()]) {
                    Some(replacement) => out.push_str(replacement),
                    None => out.push(c),
                }
            }
        }
    }
}

/// A Unigram model: pieces with log-probabilities.
struct Unigram {
    scores: Vec<f64>,
    trie: Trie,
    unk_id: u32,
    /// `min_score - 10`, as SentencePiece penalises unknown characters.
    unk_score: f64,
}

/// The best way found to a position of a word: the last piece's id, the
/// total score, and where that piece starts (`UNREACHED` before any).
#[derive(Clone, Copy)]
struct Best {
    id: u32,
    score: f64,
    from: usize,
}

const UNREACHED: usize = usize::MAX;

impl Unigram {
    fn from_json(model: &Value) -> anyhow::Result<Self> {
        ensure!(
            model["type"] == "Unigram",
            "unsupported model {}",
            model["type"]
        );
        ensure!(
            !model["byte_fallback"].as_bool().unwrap_or(false),
            "byte_fallback is not supported"
        );
        let vocab = model["vocab"].as_array().context("Unigram without vocab")?;
        ensure!(!vocab.is_empty(), "empty vocabulary");
        let unk_id = model["unk_id"].as_u64().context("Unigram without unk_id")? as u32;
        ensure!(
            (unk_id as usize) < vocab.len(),
            "unk_id outside the vocabulary"
        );
        let mut scores = Vec::with_capacity(vocab.len());
        let mut pieces = Vec::with_capacity(vocab.len());
        let mut min = f64::INFINITY;
        for (id, entry) in vocab.iter().enumerate() {
            let piece = entry[0].as_str().context("vocab entry without a piece")?;
            let score = entry[1].as_f64().context("vocab entry without a score")?;
            pieces.push((piece.as_bytes(), id as u32));
            scores.push(score);
            min = min.min(score);
        }
        Ok(Self {
            scores,
            trie: Trie::new(pieces),
            unk_id,
            unk_score: min - 10.0,
        })
    }

    /// The best segmentation of a word (SentencePiece's optimised Viterbi
    /// search), its ids appended.
    fn encode(&self, word: &str, out: &mut Vec<u32>, best: &mut Vec<Best>) {
        if word.is_empty() {
            return;
        }
        let size = word.len();
        let bytes = word.as_bytes();
        best.clear();
        best.resize(
            size + 1,
            Best {
                id: 0,
                score: 0.0,
                from: UNREACHED,
            },
        );
        let mut at = 0;
        while at < size {
            let here = best[at].score;
            let char_len = utf8_len(bytes[at]);
            let mut single = false;
            let mut node = Trie::ROOT;
            for (end, &b) in bytes.iter().enumerate().skip(at) {
                let Some(next) = self.trie.child(node, b) else {
                    break;
                };
                node = next;
                let id = self.trie.units[node as usize].id;
                if id == Trie::NONE {
                    continue;
                }
                let end = end + 1;
                let candidate = self.scores[id as usize] + here;
                let slot = &mut best[end];
                if slot.from == UNREACHED || candidate > slot.score {
                    *slot = Best {
                        id,
                        score: candidate,
                        from: at,
                    };
                }
                if end - at == char_len {
                    single = true;
                }
            }
            if !single {
                let candidate = self.unk_score + here;
                let slot = &mut best[at + char_len];
                if slot.from == UNREACHED || candidate > slot.score {
                    *slot = Best {
                        id: self.unk_id,
                        score: candidate,
                        from: at,
                    };
                }
            }
            at += char_len;
        }
        // Back from the end: pieces, unknown runs merged into one (whose
        // id is the vocabulary's if the run happens to be a piece).
        let mark = out.len();
        let unknown = |run: &str| self.trie.get(run.as_bytes()).unwrap_or(self.unk_id);
        let mut unknown_from: Option<usize> = None;
        let mut unknown_to = size;
        let mut end = size;
        while end > 0 {
            let node = best[end];
            debug_assert!(node.from != UNREACHED, "every position is reached");
            if node.id == self.unk_id {
                if unknown_from.is_none() {
                    unknown_to = end;
                }
                unknown_from = Some(node.from);
            } else {
                if let Some(u) = unknown_from.take() {
                    out.push(unknown(&word[u..unknown_to]));
                }
                out.push(node.id);
            }
            end = node.from;
        }
        if let Some(u) = unknown_from {
            out.push(unknown(&word[u..unknown_to]));
        }
        out[mark..].reverse();
    }
}

/// Where the first `a` or `b` in `bytes` is, eight bytes at a time.
fn find_either(bytes: &[u8], a: u8, b: u8) -> Option<usize> {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    // A zero byte in `x` (flagged exactly at the first).
    let zero = |x: u64| x.wrapping_sub(ONES) & !x & HIGH;
    let mut i = 0;
    while let Some(word) = bytes.get(i..i + 8) {
        let x = u64::from_le_bytes(word.try_into().expect("8 bytes"));
        let found = zero(x ^ (ONES * u64::from(a))) | zero(x ^ (ONES * u64::from(b)));
        if found != 0 {
            return Some(i + found.trailing_zeros() as usize / 8);
        }
        i += 8;
    }
    bytes[i..]
        .iter()
        .position(|&c| c == a || c == b)
        .map(|j| i + j)
}

/// How many bytes `bytes` starts with are printable ASCII (space to `~`),
/// eight at a time.
fn printable_ascii(bytes: &[u8]) -> usize {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGH: u64 = 0x8080_8080_8080_8080;
    let mut i = 0;
    while let Some(word) = bytes.get(i..i + 8) {
        let x = u64::from_le_bytes(word.try_into().expect("8 bytes"));
        // Bytes below a space, or from DEL up (adding one makes their top
        // bit set): borrows and carries only ever flag bytes after the
        // first such.
        let below = x.wrapping_sub(ONES * 0x20) & !x & HIGH;
        let above = (x.wrapping_add(ONES) | x) & HIGH;
        let outside = below | above;
        if outside != 0 {
            return i + outside.trailing_zeros() as usize / 8;
        }
        i += 8;
    }
    i + bytes[i..]
        .iter()
        .take_while(|b| (b' '..=b'~').contains(b))
        .count()
}

/// The length of the UTF-8 sequence `lead` starts.
fn utf8_len(lead: u8) -> usize {
    match lead {
        0..0xE0 => 1 + (lead >= 0xC0) as usize,
        0xE0..0xF0 => 3,
        _ => 4,
    }
}

/// A byte trie of the vocabulary, for the pieces a text starts with: a
/// double array, where node `n`'s child by byte `b` is the unit at
/// `base(n) + b` if that unit's `check` is `n`, so that each step is one
/// lookup.
struct Trie {
    units: Vec<Unit>,
}

#[derive(Clone, Copy)]
struct Unit {
    base: u32,
    /// The parent (`FREE` if the unit is not a node).
    check: u32,
    /// The id of the piece ending here (`NONE` if none does).
    id: u32,
}

impl Trie {
    const ROOT: u32 = 0;
    const NONE: u32 = u32::MAX;
    const FREE: u32 = u32::MAX;

    /// From the pieces and their ids (the last id where a piece is listed
    /// twice).
    fn new(pieces: Vec<(&[u8], u32)>) -> Self {
        // Copied together first: they are compared many times over.
        let arena: Vec<u8> = pieces.iter().flat_map(|p| p.0).copied().collect();
        let mut at = 0;
        let pieces: Vec<(&[u8], u32)> = pieces
            .iter()
            .map(|&(piece, id)| {
                at += piece.len();
                (&arena[at - piece.len()..at], id)
            })
            .collect();
        // By their first eight bytes (big-endian, so in byte order) first.
        let prefix = |p: &[u8]| {
            let mut head = [0; 8];
            let n = p.len().min(8);
            head[..n].copy_from_slice(&p[..n]);
            u64::from_be_bytes(head)
        };
        let mut keyed: Vec<(u64, &[u8], u32)> =
            pieces.iter().map(|&(p, id)| (prefix(p), p, id)).collect();
        keyed.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| (a.1, a.2).cmp(&(b.1, b.2))));
        let mut pieces: Vec<(&[u8], u32)> = keyed.into_iter().map(|(_, p, id)| (p, id)).collect();
        pieces.dedup_by(|later, earlier| {
            let same = later.0 == earlier.0;
            if same {
                earlier.1 = later.1;
            }
            same
        });
        let free = Unit {
            base: 0,
            check: Self::FREE,
            id: Self::NONE,
        };
        let mut units = vec![Unit {
            check: Self::ROOT,
            ..free
        }];
        // The first free unit at or after each (path-compressed; one more
        // entry for the end), for finding room for a node's children.
        let mut next_free: Vec<u32> = vec![1, 1];
        fn find(next_free: &mut [u32], i: usize) -> usize {
            let mut j = i;
            while j < next_free.len() && next_free[j] as usize != j {
                j = next_free[j] as usize;
            }
            let mut k = i;
            while k < next_free.len() && next_free[k] as usize != k {
                let up = next_free[k] as usize;
                next_free[k] = j as u32;
                k = up;
            }
            j
        }
        const TRIES: usize = 16;
        // Sorted, a node's pieces are consecutive: placed breadth first
        // from (its unit, range of pieces, depth).
        let mut queue = std::collections::VecDeque::from([(0usize, 0, pieces.len(), 0)]);
        let mut labels = Vec::new();
        let mut ranges = Vec::new();
        while let Some((node, mut lo, hi, depth)) = queue.pop_front() {
            if lo < hi && pieces[lo].0.len() == depth {
                units[node].id = pieces[lo].1;
                lo += 1;
            }
            labels.clear();
            ranges.clear();
            while lo < hi {
                let label = pieces[lo].0[depth];
                let end = lo + pieces[lo..hi].partition_point(|p| p.0[depth] <= label);
                labels.push(label as usize);
                ranges.push((lo, end));
                lo = end;
            }
            let Some(&lowest) = labels.first() else {
                continue;
            };
            // The lowest base above 0 whose units for every label are free,
            // among the first few free units (else past the end: a node
            // with many children would try ever more of them).
            let mut slot = find(&mut next_free, lowest + 1);
            let mut tries = 0;
            let base = loop {
                let base = slot - lowest;
                let fits = labels
                    .iter()
                    .all(|&l| units.get(base + l).is_none_or(|u| u.check == Self::FREE));
                if fits {
                    break base;
                }
                tries += 1;
                if tries == TRIES {
                    break units.len().max(lowest + 1) - lowest;
                }
                slot = find(&mut next_free, slot + 1);
            };
            let top = base + labels[labels.len() - 1] + 1;
            if units.len() < top {
                units.resize(top, free);
                next_free.extend(next_free.len() as u32..=top as u32);
            }
            units[node].base = base as u32;
            for (&label, &(lo, end)) in labels.iter().zip(&ranges) {
                let child = base + label;
                units[child].check = node as u32;
                next_free[child] = child as u32 + 1;
                queue.push_back((child, lo, end, depth + 1));
            }
        }
        // Room for any byte after the last base, so lookups need no bound.
        units.resize(units.len() + 256, free);
        Self { units }
    }

    /// The id of the piece `key` (the last where it is listed twice).
    fn get(&self, key: &[u8]) -> Option<u32> {
        let mut node = Self::ROOT;
        for &b in key {
            node = self.child(node, b)?;
        }
        Some(self.units[node as usize].id).filter(|&id| id != Self::NONE)
    }

    #[inline]
    fn child(&self, node: u32, b: u8) -> Option<u32> {
        let i = self.units[node as usize].base + b as u32;
        (self.units[i as usize].check == node).then_some(i)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tiny() -> Tokenizer {
        let json = serde_json::json!({
            "normalizer": {"type": "Sequence", "normalizers": [
                {"type": "Strip", "strip_left": true, "strip_right": true},
                {"type": "Replace", "pattern": {"Regex": " {2,}"}, "content": " "}
            ]},
            "pre_tokenizer": {"type": "Metaspace", "replacement": "▁", "prepend_scheme": "always"},
            "model": {"type": "Unigram", "unk_id": 3, "byte_fallback": false, "vocab": [
                ["[PAD]", 0.0], ["[CLS]", 0.0], ["[SEP]", 0.0], ["[UNK]", 0.0],
                ["▁", -2.0], ["▁he", -3.0], ["llo", -3.0], ["▁hello", -4.0], ["h", -5.0], ["e", -5.0],
                ["l", -5.0], ["o", -5.0], ["▁w", -4.0], ["orld", -4.0]
            ]},
            "added_tokens": [
                {"id": 1, "content": "[CLS]", "normalized": false},
                {"id": 3, "content": "[UNK]", "normalized": true}
            ]
        });
        Tokenizer::from_json(&json).unwrap()
    }

    #[test]
    fn unigram_pipeline() {
        let t = tiny();
        // The best segmentation: ▁hello (-4) beats ▁he + llo (-6).
        assert_eq!(t.encode("hello"), [7]);
        assert_eq!(t.encode("  hello world "), [7, 12, 13]);
        // Runs of spaces are one space (Replace), so no lone ▁ piece.
        assert_eq!(t.encode("hello   world"), [7, 12, 13]);
        // Unknown characters, merged: "zz" is one [UNK].
        assert_eq!(t.encode("hello zz"), [7, 4, 3]);
        // Added tokens where they appear.
        assert_eq!(t.encode("[CLS]hello[UNK]"), [1, 7, 3]);
        assert_eq!(t.encode(""), Vec::<u32>::new());
        assert_eq!(t.encode("   "), Vec::<u32>::new());
        assert_eq!(
            split_tokens("a[CLS]", &t.raw_tokens),
            [("a", None), ("[CLS]", Some(1))]
        );
    }

    #[test]
    fn byte_scans_agree_with_plain_loops() {
        let mut seed = 0x2545_F491u32;
        for n in 0..300 {
            let bytes: Vec<u8> = (0..n)
                .map(|_| {
                    seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    [b'a', b' ', b'[', b'~', 0x7F, 0x1F, 0xE2, 0x80, b'z']
                        [(seed >> 28) as usize % 9]
                })
                .collect();
            for from in [0, n / 3, n / 2] {
                let rest = &bytes[from..];
                assert_eq!(
                    printable_ascii(rest),
                    rest.iter()
                        .take_while(|b| (b' '..=b'~').contains(b))
                        .count()
                );
                for (a, b) in [(b' ', 0xE2), (b'[', b'['), (0x80, 0x7F)] {
                    assert_eq!(
                        find_either(rest, a, b),
                        rest.iter().position(|&c| c == a || c == b)
                    );
                }
            }
        }
    }

    #[test]
    fn trie_finds_the_pieces_a_text_starts_with() {
        let pieces: Vec<(&[u8], u32)> = vec![
            (b"ab", 0),
            (b"a", 1),
            (b"abc", 2),
            (b"ab", 3),
            (b"b", 4),
            ("▁é".as_bytes(), 5),
        ];
        let trie = Trie::new(pieces);
        let ids = |text: &[u8]| {
            let mut node = Trie::ROOT;
            let mut ids = Vec::new();
            for &b in text {
                let Some(next) = trie.child(node, b) else {
                    break;
                };
                node = next;
                if trie.units[node as usize].id != Trie::NONE {
                    ids.push(trie.units[node as usize].id);
                }
            }
            ids
        };
        // "ab" is listed twice: its last id.
        assert_eq!(ids(b"abcd"), [1, 3, 2]);
        assert_eq!(ids(b"b"), [4]);
        assert_eq!(ids("▁é▁".as_bytes()), [5]);
        assert_eq!(ids(b"c"), Vec::<u32>::new());
        assert_eq!(ids(b""), Vec::<u32>::new());
    }
}
