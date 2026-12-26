//! The values a phase's rules test, transformed once.
//!
//! CRS applies the same transformation chains (`t:none,t:urlDecodeUni,
//! t:lowercase` and a few dozen more) to the same request values in hundreds
//! of rules. A phase keeps each value's transformed text with the [`Profile`]
//! of its bytes, so a rule after the first reads them instead of running the
//! chain again and scanning the result before its operator runs.
//!
//! A value is known by where it is stored: only values the request (or the
//! response) holds are kept, which no rule changes while a phase runs, and
//! the cache is emptied before every phase. A chain is known by the number
//! the ruleset gave it ([`TransformationPipeline::id`]).
//!
//! [`TransformationPipeline::id`]: crate::transformations::TransformationPipeline::id

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use super::literals::ChainLiterals;
use crate::bytes::Profile;
use crate::parser::VariableName;
use crate::transformations::{Transformation, TransformationPipeline};

/// The chain number of no transformation: the value as it is.
pub(crate) const UNTRANSFORMED: u32 = 1;

/// The most entries a phase keeps; later values are transformed by each rule.
const MAX_ENTRIES: usize = 1 << 14;
/// The most transformed text a phase keeps, in bytes.
const MAX_TEXT: usize = 1 << 20;
/// What a cache may keep allocated between phases, so that one large request
/// does not hold its memory for good.
const RETAIN_ENTRIES: usize = 1 << 12;
const RETAIN_TEXT: usize = 1 << 16;

/// Whether the values of `variable` are stored in the request or the
/// response, unchanged while a phase runs.
pub(crate) fn holds_request_data(variable: VariableName) -> bool {
    use VariableName::*;
    matches!(
        variable,
        Args | ArgsGet
            | ArgsPost
            | ArgsPath
            | ArgsNames
            | ArgsGetNames
            | ArgsPostNames
            | RequestUri
            | RequestUriRaw
            | RequestFilename
            | RequestBasename
            | PathInfo
            | RequestMethod
            | RequestProtocol
            | RequestHeaders
            | RequestHeadersNames
            | RequestCookies
            | RequestCookiesNames
            | RequestBody
            | QueryString
            | ResponseHeaders
            | ResponseHeadersNames
            | ResponseBody
    )
}

/// A value, by where it is and its length, with a chain number.
#[derive(PartialEq, Eq)]
struct Key {
    at: usize,
    len: usize,
    chain: u32,
}

impl std::hash::Hash for Key {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        // One word: a value is longer than 2^32 bytes, or a ruleset has 2^32
        // chains, only where a collision costs a comparison.
        state.write_u64(
            self.at as u64 ^ ((self.len as u64) << 32 | u64::from(self.chain)).rotate_left(17),
        );
    }
}

/// A value's transformed text and the profile of its bytes.
struct Entry {
    /// Where the text is in [`ValueCache::text`]; `None` when it is the
    /// value itself.
    text: Option<(u32, u32)>,
    profile: Profile,
    /// `(literal_group, offset_in_marks)` for the rules whose strings the text
    /// holds, once a rule asked (super::literals). Tagged with `literal_group`
    /// so entries can never return another group's bitset.
    marks: Option<(u32, u32)>,
}

/// Values a phase transformed, by value and chain.
#[derive(Default)]
pub(crate) struct ValueCache {
    index: HashMap<Key, u32, BuildHasherDefault<KeyHasher>>,
    entries: Vec<Entry>,
    text: String,
    marks: Vec<u64>,
    /// What the values of a variable transformed by a chain hold together
    /// ([`summary`](Self::summary)).
    unions: Vec<Union>,
    /// Where the summary of a variable and chain is in `unions`.
    union_index: HashMap<(VariableName, u32), u32, BuildHasherDefault<KeyHasher>>,
}

/// The summary of the values of a variable transformed by a chain.
struct Union {
    /// Their profiles added up, and where their marks OR'd are in
    /// [`ValueCache::marks`]; `None` when not every value has an entry.
    profile: Option<Profile>,
    marks: Option<u32>,
}

/// What every value of a target, transformed, holds together: a value that
/// holds a byte, or is as long, is among them. A rule that none of the values
/// can match passes over the target.
pub(crate) struct Summary<'c> {
    /// The values' profiles added up ([`Profile::add`]), if every value has
    /// an entry.
    pub(crate) profile: Option<&'c Profile>,
    /// The values' marks OR'd, if every value could be marked: the rule
    /// with slot `s` needs bit `s`.
    marks: Option<&'c [u64]>,
}

impl Summary<'_> {
    /// Whether some value holds a string of the rule with slot `slot`;
    /// `true` when the marks are not known.
    #[inline]
    pub(crate) fn holds(&self, slot: u32) -> bool {
        self.marks
            .is_none_or(|marks| marks[slot as usize / 64] & (1 << (slot % 64)) != 0)
    }
}

thread_local! {
    /// The cache the last phase on this thread used, emptied, so that a
    /// phase allocates nothing for it.
    static SPARE: RefCell<Option<ValueCache>> = const { RefCell::new(None) };
}

impl ValueCache {
    /// An empty cache, reusing this thread's spare one.
    pub(crate) fn take() -> Self {
        SPARE
            .try_with(|spare| spare.borrow_mut().take())
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    /// Forget every value, as when the request's data changed under it
    /// (`@restpath` adding `ARGS_PATH`).
    pub(crate) fn clear(&mut self) {
        self.index.clear();
        self.entries.clear();
        self.text.clear();
        self.marks.clear();
        self.unions.clear();
        self.union_index.clear();
    }

    /// Empty this cache and keep it as this thread's spare, unless it grew
    /// large.
    pub(crate) fn give_back(mut self) {
        if self.entries.capacity() > RETAIN_ENTRIES
            || self.text.capacity() > RETAIN_TEXT
            || self.marks.capacity() > RETAIN_ENTRIES
        {
            return;
        }
        self.clear();
        let _ = SPARE.try_with(|spare| *spare.borrow_mut() = Some(self));
    }

    /// The entry of `value` transformed by chain `chain`, if there is one.
    #[inline]
    pub(crate) fn find(&self, value: &str, chain: u32) -> Option<usize> {
        if self.entries.is_empty() {
            return None;
        }
        self.index.get(&key(value, chain)).map(|&i| i as usize)
    }

    /// Keep `transformed`, what chain `chain` made of `value`. Gives it back
    /// when the cache is full.
    pub(crate) fn insert<'v>(
        &mut self,
        value: &str,
        chain: u32,
        transformed: Cow<'v, str>,
    ) -> Result<usize, Cow<'v, str>> {
        let changed = matches!(transformed, Cow::Owned(_)) && *transformed != *value;
        if self.entries.len() >= MAX_ENTRIES
            || changed && self.text.len() + transformed.len() > MAX_TEXT
        {
            return Err(transformed);
        }
        let text = changed.then(|| {
            let start = self.text.len();
            self.text.push_str(&transformed);
            (start as u32, transformed.len() as u32)
        });
        let index = self.entries.len();
        self.entries.push(Entry {
            text,
            profile: Profile::of(&transformed),
            marks: None,
        });
        self.index.insert(key(value, chain), index as u32);
        Ok(index)
    }

    /// The entry of `value` transformed by chain `chain`, which is the chain
    /// of entry `from` followed by `transformation`, made from `from`'s text,
    /// along with whether `transformation` actually changed the text.
    /// Returns `None` when the cache is full.
    ///
    /// Never aliases two distinct chain IDs to the same `Entry` in `self.index`,
    /// because each chain has its own `ChainLiterals` group and bitset layout.
    pub(crate) fn derive(
        &mut self,
        value: &str,
        from: usize,
        chain: u32,
        transformation: &dyn Transformation,
    ) -> Option<(usize, bool)> {
        let current = match self.entries[from].text {
            Some((start, len)) => &self.text[start as usize..(start + len) as usize],
            None => value,
        };
        if transformation.leaves_unchanged(current) {
            return Some((from, false));
        }
        if let Some(index) = self.find(value, chain) {
            let changed = if self.entries[index].text == self.entries[from].text {
                false
            } else {
                let existing = match self.entries[index].text {
                    Some((start, len)) => &self.text[start as usize..(start + len) as usize],
                    None => value,
                };
                existing != current
            };
            return Some((index, changed));
        }
        if self.entries.len() >= MAX_ENTRIES {
            return None;
        }
        // As `TransformationPipeline::find_stage` tells a stage that changed.
        let next = match transformation.transform(current) {
            Cow::Owned(next) if next != current => next,
            _ => {
                // Allocate a distinct Entry for `chain` sharing `from`'s text
                // slice and profile, with fresh `marks: None`, so `chain`'s
                // literal group never collides with `from`'s literal group.
                let index = self.entries.len();
                let source_text = self.entries[from].text;
                let source_profile = self.entries[from].profile;
                self.entries.push(Entry {
                    text: source_text,
                    profile: source_profile,
                    marks: None,
                });
                self.index.insert(key(value, chain), index as u32);
                return Some((index, false));
            }
        };
        if self.text.len() + next.len() > MAX_TEXT {
            return None;
        }
        let start = self.text.len();
        self.text.push_str(&next);
        let index = self.entries.len();
        self.entries.push(Entry {
            text: Some((start as u32, next.len() as u32)),
            profile: Profile::of(&next),
            marks: None,
        });
        self.index.insert(key(value, chain), index as u32);
        Some((index, true))
    }

    /// The entry of `value` as it is ([`UNTRANSFORMED`]). `None` when the
    /// cache is full.
    pub(crate) fn untransformed_entry(&mut self, value: &str) -> Option<usize> {
        match self.find(value, UNTRANSFORMED) {
            Some(index) => Some(index),
            None => self.insert(value, UNTRANSFORMED, Cow::Borrowed(value)).ok(),
        }
    }

    /// The profile of `value` as it is, kept as the entry of
    /// [`UNTRANSFORMED`]. `None` when the cache is full.
    pub(crate) fn untransformed(&mut self, value: &str) -> Option<&Profile> {
        let index = self.untransformed_entry(value)?;
        Some(&self.entries[index].profile)
    }

    /// Whether the text of entry `index`, made of `value`, holds a string of
    /// the rule in slot `slot` of `literals`, the strings of the entry's
    /// chain.
    pub(crate) fn has_literal(
        &mut self,
        index: usize,
        value: &str,
        literals: &ChainLiterals,
        slot: u32,
    ) -> bool {
        let at = self.marks_at(index, value, literals);
        self.marks[at + slot as usize / 64] & (1 << (slot % 64)) != 0
    }

    /// Where in [`marks`](Self::marks) the marks of entry `index`, made of
    /// `value`, are: worked out by `literals`, the strings of the entry's
    /// chain, the first time a rule asks.
    fn marks_at(&mut self, index: usize, value: &str, literals: &ChainLiterals) -> usize {
        let group = literals.group();
        let entry = &self.entries[index];
        if let Some((cached_group, at)) = entry.marks {
            if cached_group == group {
                return at as usize;
            }
        }
        let at = self.marks.len();
        self.marks.resize(at + literals.words(), 0);
        let text = match entry.text {
            Some((start, len)) => &self.text[start as usize..(start + len) as usize],
            None => value,
        };
        literals.mark(&entry.profile.bytes(text), &mut self.marks[at..]);
        self.entries[index].marks = Some((group, at as u32));
        at
    }

    /// What every value of `variable`, transformed by `pipeline`, holds
    /// together ([`Summary`]): worked out the first time a rule with a slot
    /// among `literals`, the strings of the chain's group, asks in a phase,
    /// and kept with the values transformed, for the rules after; `None`
    /// before.
    ///
    /// `visit` hands over every value of the variable, as a target without
    /// a key selection visits them. A value that cannot be kept, as one the
    /// request does not hold, leaves the summary empty, which rules nothing
    /// out.
    pub(crate) fn summary(
        &mut self,
        variable: VariableName,
        pipeline: &TransformationPipeline,
        literals: Option<&ChainLiterals>,
        visit: impl Fn(&mut dyn FnMut(Cow<'_, str>)),
    ) -> Option<Summary<'_>> {
        let chain = pipeline.id();
        let index = match self.union_index.get(&(variable, chain)) {
            Some(&index) => index as usize,
            // Worth working out only for a rule whose strings may rule the
            // target out: the profile alone seldom does, as the values hold
            // most bytes together, and it would transform every value of a
            // target the rule's own checks pass over cheaply.
            None => {
                let literals = literals?;
                let words = literals.words();
                let at = self.marks.len();
                self.marks.resize(at + words, 0);
                let mut profile = Some(Profile::default());
                visit(&mut |value| {
                    let entry = match value {
                        Cow::Borrowed(value) => self.entry_of(value, pipeline).map(|e| (e, value)),
                        Cow::Owned(_) => None,
                    };
                    let Some((entry, value)) = entry else {
                        profile = None;
                        return;
                    };
                    if let Some(union) = &mut profile {
                        union.add(&self.entries[entry].profile);
                    }
                    let marks = self.marks_at(entry, value, literals);
                    for word in 0..words {
                        self.marks[at + word] |= self.marks[marks + word];
                    }
                });
                self.unions.push(Union {
                    marks: profile.is_some().then_some(at as u32),
                    profile,
                });
                self.union_index
                    .insert((variable, chain), self.unions.len() as u32 - 1);
                self.unions.len() - 1
            }
        };
        let union = &self.unions[index];
        Some(Summary {
            profile: union.profile.as_ref(),
            marks: union.marks.map(|at| &self.marks[at as usize..]),
        })
    }

    /// The entry of `value`, a value the request holds, transformed by
    /// `pipeline`, made now if there is none. `None` when the cache is full.
    fn entry_of(&mut self, value: &str, pipeline: &TransformationPipeline) -> Option<usize> {
        let chain = pipeline.id();
        match self.find(value, chain) {
            Some(index) => Some(index),
            None => self.insert(value, chain, pipeline.apply(value)).ok(),
        }
    }

    /// The text of entry `index`, made of `value`, and its profile.
    #[inline]
    pub(crate) fn get<'a>(&'a self, index: usize, value: &'a str) -> (&'a str, &'a Profile) {
        let entry = &self.entries[index];
        let text = match entry.text {
            Some((start, len)) => &self.text[start as usize..(start + len) as usize],
            None => value,
        };
        (text, &entry.profile)
    }
}

#[inline]
fn key(value: &str, chain: u32) -> Key {
    Key {
        at: value.as_ptr() as usize,
        len: value.len(),
        chain,
    }
}

/// A hasher for [`Key`]s: addresses, lengths and chain numbers, none of
/// which a request chooses, mixed by multiplication.
#[derive(Default)]
struct KeyHasher(u64);

impl Hasher for KeyHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(u64::from(b));
        }
    }

    #[inline]
    fn write_u32(&mut self, n: u32) {
        self.write_u64(u64::from(n));
    }

    #[inline]
    fn write_usize(&mut self, n: usize) {
        self.write_u64(n as u64);
    }

    #[inline]
    fn write_u64(&mut self, n: u64) {
        // A folded multiply: the high and low halves of the 128-bit product.
        let product = u128::from(self.0 ^ n) * 0x9E37_79B9_7F4A_7C15;
        self.0 = (product as u64) ^ (product >> 64) as u64;
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_known_by_where_they_are() {
        let mut cache = ValueCache::default();
        let a = String::from("Hello");
        let b = String::from("Hello");
        assert_eq!(cache.find(&a, 2), None);
        let i = cache.insert(&a, 2, Cow::Owned("hello".into())).unwrap();
        assert_eq!(cache.find(&a, 2), Some(i));
        assert_eq!(cache.find(&b, 2), None);
        assert_eq!(cache.find(&a, 3), None);
        assert_eq!(cache.find(&a[..4], 2), None);
        assert_eq!(cache.get(i, &a).0, "hello");
        let j = cache.insert(&a, 3, Cow::Borrowed(&a)).unwrap();
        let (text, profile) = cache.get(j, &a);
        assert_eq!(text.as_ptr(), a.as_ptr());
        assert!(profile.has(b'H'));
        assert_eq!(cache.untransformed(&b).map(Profile::len), Some(5));
    }

    #[test]
    fn a_full_cache_hands_the_text_back() {
        let mut cache = ValueCache::default();
        let big = "x".repeat(MAX_TEXT);
        let value = String::from("y");
        assert!(cache
            .insert(&value, 2, Cow::Owned(big.clone() + "z"))
            .is_err());
        assert!(cache.insert(&value, 2, Cow::Owned(big)).is_ok());
        assert!(cache.insert(&value, 3, Cow::Owned("zz".into())).is_err());
        assert!(cache.insert(&value, 4, Cow::Borrowed(&value)).is_ok());
    }
}
