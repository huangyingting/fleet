//! Unicode character properties and normalization (NFC), from the tables
//! `scripts/gen_unicode.py` generates out of the Unicode Character Database
//! (`unicode_data.rs`): what host names (`idna`) and ECMAScript patterns
//! (`ecma_regex`) need of Unicode, and no more.
//!
//! Lookups: the generated tables are sorted ranges; at compile time each
//! gets an index of where each 256-code-point page starts in it (planes 0
//! and 1), the characters of one and two UTF-8 bytes their values directly,
//! and NFC per-page bitmaps of the characters it may change. NFC passes
//! over text that cannot change (most text) by page and byte ranges, and
//! works only on the short segments around characters that may.

use crate::unicode_data as data;

/// IDNA2008 derived property values (RFC 5892); unassigned code points
/// are [`Idna::Disallowed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Idna {
    Pvalid,
    ContextJ,
    ContextO,
    Disallowed,
}

/// UTS #46 statuses; a mapping is (offset, length) in the mappings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Uts46 {
    Valid,
    Ignored,
    Mapped(u32, u16),
    Deviation,
    Disallowed,
}

/// Bidi_Class values the Bidi rule (RFC 5893) names; any other is `Other`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
pub enum Bidi {
    L,
    R,
    AL,
    AN,
    EN,
    ES,
    CS,
    ET,
    ON,
    BN,
    Nsm,
    Other,
}

/// Joining_Type values (U: none).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Joining {
    C,
    D,
    L,
    R,
    T,
    U,
}

/// The scripts IDNA2008's contextual rules name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Script {
    Greek,
    Hebrew,
    Hiragana,
    Katakana,
    Han,
}

/// Code points below which the tables have a page index (planes 0 and 1,
/// where nearly all text is).
const INDEXED: u32 = 0x20000;
const PAGES: usize = (INDEXED >> 8) as usize;

/// A sorted range table, with each page of 256 code points' first range
/// (one ending in the page or after it), worked out at compile time: a
/// lookup searches the few ranges of one page rather than the table.
struct Ranges<T: 'static> {
    table: &'static [(u32, u32, T)],
    pages: [u16; PAGES + 1],
}

impl<T: Copy> Ranges<T> {
    const fn new(table: &'static [(u32, u32, T)]) -> Self {
        assert!(table.len() < u16::MAX as usize);
        let mut pages = [0; PAGES + 1];
        let (mut i, mut page) = (0, 0);
        while page <= PAGES {
            while i < table.len() && table[i].1 < (page as u32) << 8 {
                i += 1;
            }
            pages[page] = i as u16;
            page += 1;
        }
        Self { table, pages }
    }

    fn find(&self, c: char) -> Option<T> {
        let range = page_range(&self.pages, c, self.table.len());
        let table = &self.table[range];
        let c = c as u32;
        table
            .binary_search_by(|(lo, hi, _)| {
                if *hi < c {
                    std::cmp::Ordering::Less
                } else if *lo > c {
                    std::cmp::Ordering::Greater
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .ok()
            .map(|i| table[i].2)
    }

    /// The values of the characters below `N` (`absent` where there is
    /// none).
    const fn low<const N: usize>(&self, absent: T) -> [T; N] {
        let mut out = [absent; N];
        let mut i = 0;
        while i < self.table.len() && (self.table[i].0 as usize) < N {
            let (lo, hi, value) = self.table[i];
            let mut c = lo;
            while c <= hi && (c as usize) < N {
                out[c as usize] = value;
                c += 1;
            }
            i += 1;
        }
        out
    }
}

/// A sorted table of ranges a property holds in, indexed as [`Ranges`].
struct Set {
    table: &'static [(u32, u32)],
    pages: [u16; PAGES + 1],
}

impl Set {
    const fn new(table: &'static [(u32, u32)]) -> Self {
        assert!(table.len() < u16::MAX as usize);
        let mut pages = [0; PAGES + 1];
        let (mut i, mut page) = (0, 0);
        while page <= PAGES {
            while i < table.len() && table[i].1 < (page as u32) << 8 {
                i += 1;
            }
            pages[page] = i as u16;
            page += 1;
        }
        Self { table, pages }
    }

    fn contains(&self, c: char) -> bool {
        let range = page_range(&self.pages, c, self.table.len());
        let c = c as u32;
        self.table[range]
            .binary_search_by(|(lo, hi)| {
                if *hi < c {
                    std::cmp::Ordering::Less
                } else if *lo > c {
                    std::cmp::Ordering::Greater
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }
}

/// The ranges of a table that may hold `c`: those from its page's first to
/// the next page's first (which may begin in `c`'s page).
fn page_range(pages: &[u16; PAGES + 1], c: char, len: usize) -> std::ops::Range<usize> {
    let page = (c as u32 >> 8) as usize;
    if page < PAGES {
        pages[page] as usize..(pages[page + 1] as usize + 1).min(len)
    } else {
        pages[PAGES] as usize..len
    }
}

static IDNA2008: Ranges<Idna> = Ranges::new(&data::IDNA2008);
static UTS46: Ranges<Uts46> = Ranges::new(&data::UTS46);
static BIDI: Ranges<Bidi> = Ranges::new(&data::BIDI);
static JOINING: Ranges<Joining> = Ranges::new(&data::JOINING);
static SCRIPT: Ranges<Script> = Ranges::new(&data::SCRIPT);
static COMBINING_CLASS: Ranges<u8> = Ranges::new(&data::COMBINING_CLASS);
static MARK: Set = Set::new(&data::MARK);
static ID_START: Set = Set::new(&data::ID_START);
static ID_CONTINUE: Set = Set::new(&data::ID_CONTINUE);
static NFC_NOT: Set = Set::new(&data::NFC_NOT);

// Most host names are ASCII: their characters' values at hand.
static ASCII_IDNA2008: [Idna; 128] = IDNA2008.low(Idna::Disallowed);
// Characters of one or two UTF-8 bytes (Latin, Greek, Cyrillic, Hebrew,
// Arabic...) directly.
static LOW_UTS46: [Uts46; 0x800] = UTS46.low(Uts46::Disallowed);
static LOW_BIDI: [Bidi; 0x800] = BIDI.low(Bidi::L);

/// Each ASCII character's UTS #46 mapping where it is one ASCII character,
/// not a full stop and not right-to-left (Bidi R, AL or AN): the character
/// itself where it is valid as it is. 0 for any other.
static ASCII_SIMPLE: [u8; 128] = {
    let mut out = [0u8; 128];
    let mut b = 0;
    while b < 128 {
        let mapped = match LOW_UTS46[b] {
            Uts46::Valid | Uts46::Deviation => b as u8,
            Uts46::Mapped(at, 1) => data::UTS46_MAPPINGS.as_bytes()[at as usize],
            _ => 0,
        };
        let rtl =
            mapped < 128 && matches!(LOW_BIDI[mapped as usize], Bidi::R | Bidi::AL | Bidi::AN);
        if mapped < 128 && mapped != b'.' && !rtl {
            out[b] = mapped;
        }
        b += 1;
    }
    out
};

// No ASCII character is right-to-left (Bidi R, AL or AN): host names rely
// on it.
const _: () = {
    let mut b = 0;
    while b < 128 {
        assert!(!matches!(LOW_BIDI[b], Bidi::R | Bidi::AL | Bidi::AN));
        b += 1;
    }
};

/// The pages (planes 0 and 1) all of whose code points are UTS #46 valid,
/// IDNA2008 PVALID, Bidi L and stable under NFC: Han, Hangul syllables and
/// the like, which host names pass over without looking each one up.
static PLAIN_PAGES: [bool; PAGES] = {
    let mut plain = [false; PAGES];
    let mut page = 0;
    while page < PAGES {
        let (first, last) = ((page as u32) << 8, ((page as u32) << 8) | 0xFF);
        // Each table's first range ending in the page or after it: it must
        // cover the whole page (for Bidi, or start after it: L where the
        // table has nothing).
        let (lo, hi, value) = data::UTS46[UTS46.pages[page] as usize];
        let uts46 = lo <= first && hi >= last && matches!(value, Uts46::Valid);
        let (lo, hi, value) = data::IDNA2008[IDNA2008.pages[page] as usize];
        let idna = lo <= first && hi >= last && matches!(value, Idna::Pvalid);
        let bidi = match BIDI.pages[page] as usize {
            i if i == data::BIDI.len() => true,
            i => {
                let (lo, hi, value) = data::BIDI[i];
                lo > last || (lo <= first && hi >= last && matches!(value, Bidi::L))
            }
        };
        plain[page] = uts46 && idna && bidi && NFC_PAGES[page] == 0;
        page += 1;
    }
    plain
};

/// Whether `c` is on a page of [`PLAIN_PAGES`]: valid in host names as it
/// is (UTS #46, IDNA2008), left-to-right, stable under NFC.
pub(crate) fn plain(c: char) -> bool {
    PLAIN_PAGES.get(c as usize >> 8) == Some(&true)
}

// UTS #46 maps ASCII to itself or, upper case, to lower case, where it
// maps it simply (ASCII names rely on it).
const _: () = {
    let mut b = 0;
    while b < 128 {
        let mapped = ASCII_SIMPLE[b];
        assert!(mapped == 0 || mapped == (b as u8).to_ascii_lowercase());
        b += 1;
    }
    // Nor is any ASCII character a mark (V6).
    let mut i = 0;
    while i < data::MARK.len() {
        assert!(data::MARK[i].0 >= 0x80);
        i += 1;
    }
};

/// [`ASCII_SIMPLE`]'s mapping of an ASCII byte (0 for none).
pub(crate) fn ascii_simple(b: u8) -> u8 {
    ASCII_SIMPLE.get(b as usize).copied().unwrap_or(0)
}

pub fn idna2008(c: char) -> Idna {
    match ASCII_IDNA2008.get(c as usize) {
        Some(&value) => value,
        None => IDNA2008.find(c).unwrap_or(Idna::Disallowed),
    }
}

pub fn uts46(c: char) -> Uts46 {
    match LOW_UTS46.get(c as usize) {
        Some(&value) => value,
        None => UTS46.find(c).unwrap_or(Uts46::Disallowed),
    }
}

/// A UTS #46 mapping's replacement.
pub fn uts46_mapping(offset: u32, len: u16) -> &'static str {
    &data::UTS46_MAPPINGS[offset as usize..offset as usize + len as usize]
}

pub fn bidi(c: char) -> Bidi {
    match LOW_BIDI.get(c as usize) {
        Some(&value) => value,
        None => BIDI.find(c).unwrap_or(Bidi::L),
    }
}

pub fn joining(c: char) -> Joining {
    JOINING.find(c).unwrap_or(Joining::U)
}

pub fn script(c: char) -> Option<Script> {
    SCRIPT.find(c)
}

pub fn combining_class(c: char) -> u8 {
    let cp = c as u32;
    match NFC_PAGES.get((cp >> 8) as usize) {
        Some(0) => 0,
        Some(&page) => NFC_CLASSES[page as usize - 1][(cp & 0xFF) as usize],
        None => COMBINING_CLASS.find(c).unwrap_or(0),
    }
}

/// General_Category Mark (Mn, Mc, Me).
pub fn is_mark(c: char) -> bool {
    MARK.contains(c)
}

pub fn is_id_start(c: char) -> bool {
    ID_START.contains(c)
}

pub fn is_id_continue(c: char) -> bool {
    ID_CONTINUE.contains(c)
}

/// A General_Category value's name or alias (`L`, `Letter`, ...).
pub fn is_general_category(name: &str) -> bool {
    data::GENERAL_CATEGORIES.binary_search(&name).is_ok()
}

/// A Script value's name or alias (`Grek`, `Greek`, ...).
pub fn is_script(name: &str) -> bool {
    data::SCRIPTS.binary_search(&name).is_ok()
}

// Hangul syllables are (de)composed by arithmetic (Unicode, section 3.12).
const S_BASE: u32 = 0xAC00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11A7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const N_COUNT: u32 = V_COUNT * T_COUNT;
const S_COUNT: u32 = L_COUNT * N_COUNT;

/// A table of single code points (the first field) sorted by them, with
/// each page's first entry, as [`Ranges`].
struct Points<const N: usize> {
    table: &'static [(u32, u32, u32); N],
    /// Each entry's first two fields as one number, to search by.
    keys: [u64; N],
    pages: [u16; PAGES + 1],
    /// Each code point below 256's first entry (Latin letters are the
    /// first of hundreds of composites).
    latin: [u16; 257],
}

impl<const N: usize> Points<N> {
    const fn new(table: &'static [(u32, u32, u32); N]) -> Self {
        assert!(N < u16::MAX as usize);
        let mut keys = [0; N];
        let mut i = 0;
        while i < N {
            keys[i] = (table[i].0 as u64) << 32 | table[i].1 as u64;
            i += 1;
        }
        let mut pages = [0; PAGES + 1];
        let (mut i, mut page) = (0, 0);
        while page <= PAGES {
            while i < N && table[i].0 < (page as u32) << 8 {
                i += 1;
            }
            pages[page] = i as u16;
            page += 1;
        }
        let mut latin = [0; 257];
        let (mut i, mut c) = (0, 0);
        while c <= 256 {
            while i < N && table[i].0 < c {
                i += 1;
            }
            latin[c as usize] = i as u16;
            c += 1;
        }
        Self {
            table,
            keys,
            pages,
            latin,
        }
    }

    /// The first entry at or after `(first, second)`, among those of
    /// `first`'s page (of `first` itself, below 256).
    fn at_or_after(&self, first: u32, second: u32) -> Option<&(u32, u32, u32)> {
        let page = (first >> 8) as usize;
        let range = match self.pages.get(page + 1) {
            _ if first < 256 => {
                self.latin[first as usize] as usize..self.latin[first as usize + 1] as usize
            }
            Some(&end) => self.pages[page] as usize..end as usize,
            None => self.pages[PAGES] as usize..N,
        };
        let key = u64::from(first) << 32 | u64::from(second);
        let i = range.start + self.keys[range.clone()].partition_point(|&k| k < key);
        (i < range.end).then(|| &self.table[i])
    }
}

/// The pages (planes 0 and 1) with a character that has a canonical
/// decomposition, numbered from 1, and those characters by code point.
static DECOMPOSING_PAGES: [u8; PAGES] = {
    let mut pages = [0u8; PAGES];
    let (mut count, mut i) = (0, 0);
    while i < data::DECOMPOSITIONS.len() {
        let page = (data::DECOMPOSITIONS[i].0 >> 8) as usize;
        if page < PAGES && pages[page] == 0 {
            count += 1;
            assert!(count < 256);
            pages[page] = count as u8;
        }
        i += 1;
    }
    pages
};

const DECOMPOSING_PAGE_COUNT: usize = {
    let (mut count, mut page) = (0, 0);
    while page < PAGES {
        if DECOMPOSING_PAGES[page] != 0 {
            count += 1;
        }
        page += 1;
    }
    count
};

static DECOMPOSING: [[u64; 4]; DECOMPOSING_PAGE_COUNT] = {
    let mut bits = [[0u64; 4]; DECOMPOSING_PAGE_COUNT];
    let mut i = 0;
    while i < data::DECOMPOSITIONS.len() {
        let c = data::DECOMPOSITIONS[i].0;
        if c < INDEXED {
            let page = DECOMPOSING_PAGES[(c >> 8) as usize] as usize - 1;
            bits[page][(c as usize & 0xFF) / 64] |= 1 << (c % 64);
        }
        i += 1;
    }
    bits
};

/// Whether `c` may have a canonical decomposition (certainly not, if not).
fn may_decompose(c: u32) -> bool {
    match DECOMPOSING_PAGES.get((c >> 8) as usize) {
        Some(0) => false,
        Some(&page) => {
            DECOMPOSING[page as usize - 1][(c as usize & 0xFF) / 64] >> (c % 64) & 1 != 0
        }
        None => true,
    }
}

static DECOMPOSITIONS: Points<{ data::DECOMPOSITIONS.len() }> = Points::new(&data::DECOMPOSITIONS);
/// The primary composites by their two characters, in an open-addressed
/// hash table built at compile time (about half full): one or two probes
/// a lookup, as composing text looks up every starter and mark pair.
static COMPOSITIONS: [(u64, u32); COMPOSITION_SLOTS] = {
    let mut table = [(0u64, 0u32); COMPOSITION_SLOTS];
    assert!(data::COMPOSITIONS.len() * 2 <= COMPOSITION_SLOTS);
    let mut i = 0;
    while i < data::COMPOSITIONS.len() {
        let (a, b, composite) = data::COMPOSITIONS[i];
        let key = composition_key(a, b);
        let mut slot = composition_slot(key);
        while table[slot].0 != 0 {
            slot = (slot + 1) % COMPOSITION_SLOTS;
        }
        table[slot] = (key, composite);
        i += 1;
    }
    table
};

const COMPOSITION_SLOTS: usize = 2048;

/// Never 0 (the empty slot): every first character is above U+0000.
const fn composition_key(a: u32, b: u32) -> u64 {
    (a as u64) << 32 | b as u64
}

const fn composition_slot(key: u64) -> usize {
    (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (64 - COMPOSITION_SLOTS.trailing_zeros())) as usize
}

/// `c`'s full canonical decomposition, appended to `out` with each
/// character's combining class.
/// `c`'s full canonical decomposition, yielded in order with each character's
/// combining class.
fn decompose_each(c: char, f: &mut impl FnMut(char, u8)) {
    let cp = c as u32;
    if (S_BASE..S_BASE + S_COUNT).contains(&cp) {
        let s = cp - S_BASE;
        f(
            char::from_u32(L_BASE + s / N_COUNT).expect("a Hangul jamo"),
            0,
        );
        f(
            char::from_u32(V_BASE + (s % N_COUNT) / T_COUNT).expect("a Hangul jamo"),
            0,
        );
        if !s.is_multiple_of(T_COUNT) {
            f(
                char::from_u32(T_BASE + s % T_COUNT).expect("a Hangul jamo"),
                0,
            );
        }
        return;
    }
    if !may_decompose(cp) {
        f(c, combining_class(c));
        return;
    }
    match DECOMPOSITIONS.at_or_after(cp, 0) {
        Some(&(at, first, second)) if at == cp => {
            decompose_each(char::from_u32(first).expect("a character"), f);
            if second != 0 {
                decompose_each(char::from_u32(second).expect("a character"), f);
            }
        }
        _ => f(c, combining_class(c)),
    }
}

fn decompose(c: char, out: &mut Vec<(char, u8)>) {
    decompose_each(c, &mut |dc, class| out.push((dc, class)));
}

/// The primary composite of `a` and `b`, if any.
fn compose(a: char, b: char) -> Option<char> {
    let (a, b) = (a as u32, b as u32);
    if (L_BASE..L_BASE + L_COUNT).contains(&a) && (V_BASE..V_BASE + V_COUNT).contains(&b) {
        return char::from_u32(S_BASE + ((a - L_BASE) * V_COUNT + (b - V_BASE)) * T_COUNT);
    }
    if (S_BASE..S_BASE + S_COUNT).contains(&a)
        && (a - S_BASE).is_multiple_of(T_COUNT)
        && (T_BASE + 1..T_BASE + T_COUNT).contains(&b)
    {
        return char::from_u32(a + (b - T_BASE));
    }
    if !composes_second(b) {
        return None;
    }
    let key = composition_key(a, b);
    let mut slot = composition_slot(key);
    loop {
        match COMPOSITIONS[slot] {
            (k, composite) if k == key => return char::from_u32(composite),
            (0, _) => return None,
            _ => slot = (slot + 1) % COMPOSITION_SLOTS,
        }
    }
}

/// Characters below this neither change under NFC nor make others change
/// (the tables' first such character, U+0300).
const FIRST_UNSTABLE: u32 = {
    let (a, b) = (data::NFC_NOT[0].0, data::COMBINING_CLASS[0].0);
    if a < b { a } else { b }
};

/// The pages (of 256 code points, planes 0 and 1) with a non-starter or a
/// character NFC may change, numbered from 1 (0: none such).
static NFC_PAGES: [u8; PAGES] = {
    let mut pages = [0u8; PAGES];
    let mut count = 0;
    let mut page = 0;
    while page < PAGES {
        if page_has(&data::NFC_NOT, page) || page_has_class(page) {
            count += 1;
            assert!(count < 256);
            pages[page] = count as u8;
        }
        page += 1;
    }
    pages
};

/// How many pages [`NFC_PAGES`] numbers.
const NFC_PAGE_COUNT: usize = {
    let (mut count, mut page) = (0, 0);
    while page < PAGES {
        if NFC_PAGES[page] != 0 {
            count += 1;
        }
        page += 1;
    }
    count
};

/// Those pages' combining classes, and which of their characters are
/// unstable (see [`unstable`]), by code point.
static NFC_CLASSES: [[u8; 256]; NFC_PAGE_COUNT] = {
    let mut classes = [[0u8; 256]; NFC_PAGE_COUNT];
    let mut i = 0;
    while i < data::COMBINING_CLASS.len() {
        let (lo, hi, class) = data::COMBINING_CLASS[i];
        let mut c = lo;
        while c <= hi && c < INDEXED {
            classes[NFC_PAGES[(c >> 8) as usize] as usize - 1][(c & 0xFF) as usize] = class;
            c += 1;
        }
        i += 1;
    }
    classes
};

static NFC_UNSTABLE: [[u64; 4]; NFC_PAGE_COUNT] = {
    let mut bits = [[0u64; 4]; NFC_PAGE_COUNT];
    let mut i = 0;
    while i < data::NFC_NOT.len() {
        let (lo, hi) = data::NFC_NOT[i];
        let mut c = lo;
        while c <= hi && c < INDEXED {
            let page = NFC_PAGES[(c >> 8) as usize] as usize - 1;
            bits[page][(c as usize & 0xFF) / 64] |= 1 << (c % 64);
            c += 1;
        }
        i += 1;
    }
    let mut page = 0;
    while page < NFC_PAGE_COUNT {
        let mut c = 0;
        while c < 256 {
            if NFC_CLASSES[page][c] != 0 {
                bits[page][c / 64] |= 1 << (c % 64);
            }
            c += 1;
        }
        page += 1;
    }
    bits
};

/// Which characters of those pages are the second of a primary composite
/// (all are NFC_Quick_Check Maybe, so on those pages).
static NFC_SECONDS: [[u64; 4]; NFC_PAGE_COUNT] = {
    let mut bits = [[0u64; 4]; NFC_PAGE_COUNT];
    let mut i = 0;
    while i < data::COMPOSITIONS.len() {
        let b = data::COMPOSITIONS[i].1;
        assert!(b < INDEXED && NFC_PAGES[(b >> 8) as usize] != 0);
        let page = NFC_PAGES[(b >> 8) as usize] as usize - 1;
        bits[page][(b as usize & 0xFF) / 64] |= 1 << (b % 64);
        i += 1;
    }
    bits
};

/// Whether `b` is the second character of some primary composite in the
/// table (Hangul aside).
fn composes_second(b: u32) -> bool {
    match NFC_PAGES.get((b >> 8) as usize) {
        Some(&page) if page != 0 => {
            NFC_SECONDS[page as usize - 1][(b as usize & 0xFF) / 64] >> (b % 64) & 1 != 0
        }
        _ => false,
    }
}

const fn page_has(table: &[(u32, u32)], page: usize) -> bool {
    let (first, last) = ((page as u32) << 8, ((page as u32) << 8) | 0xFF);
    let mut i = 0;
    while i < table.len() {
        if table[i].0 <= last && table[i].1 >= first {
            return true;
        }
        i += 1;
    }
    false
}

const fn page_has_class(page: usize) -> bool {
    let (first, last) = ((page as u32) << 8, ((page as u32) << 8) | 0xFF);
    let mut i = 0;
    while i < data::COMBINING_CLASS.len() {
        let (lo, hi, class) = data::COMBINING_CLASS[i];
        if class != 0 && lo <= last && hi >= first {
            return true;
        }
        i += 1;
    }
    false
}

/// Whether `c` may change under NFC (NFC_Quick_Check No or Maybe) or is a
/// non-starter: what is not is a stable boundary, where NFC can work on
/// the text before and after it apart.
fn unstable(c: char) -> bool {
    let cp = c as u32;
    if cp < FIRST_UNSTABLE {
        return false;
    }
    match NFC_PAGES.get((cp >> 8) as usize) {
        Some(0) => false,
        Some(&page) => {
            NFC_UNSTABLE[page as usize - 1][(cp as usize & 0xFF) / 64] >> (cp % 64) & 1 != 0
        }
        None => NFC_NOT.contains(c) || combining_class(c) != 0,
    }
}

/// The first byte of [`FIRST_UNSTABLE`]'s UTF-8 form: bytes below it
/// (ASCII, continuation bytes, and the first bytes of characters below it)
/// never start an unstable character.
const FIRST_UNSTABLE_BYTE: u8 = {
    assert!(FIRST_UNSTABLE >= 0x80 && FIRST_UNSTABLE < 0x800);
    0xC0 | (FIRST_UNSTABLE >> 6) as u8
};

/// How many of `bytes` come before the first that is at least
/// [`FIRST_UNSTABLE_BYTE`], eight at a time.
fn below_unstable(bytes: &[u8]) -> usize {
    const HIGH: u64 = 0x8080_8080_8080_8080;
    const LOW: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    // A byte's low seven bits plus this carry into its top bit exactly
    // when they are at least the threshold's (and never into the next).
    const ADD: u64 = (0x80 - (FIRST_UNSTABLE_BYTE & 0x7F) as u64) * 0x0101_0101_0101_0101;
    let mut i = 0;
    while let Some(word) = bytes.get(i..i + 8) {
        let word = u64::from_le_bytes(word.try_into().expect("8 bytes"));
        let at_least = word & HIGH & ((word & LOW) + ADD);
        if at_least != 0 {
            return i + at_least.trailing_zeros() as usize / 8;
        }
        i += 8;
    }
    i + bytes[i..]
        .iter()
        .take_while(|&&b| b < FIRST_UNSTABLE_BYTE)
        .count()
}

/// Where `s`'s first unstable character at or after `from` (a character
/// boundary) is. Characters below [`FIRST_UNSTABLE`] are skipped eight
/// bytes at a time, and others by their page alone where it has none.
fn next_unstable(s: &str, from: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = from;
    while let Some(&b) = bytes.get(i) {
        if b < FIRST_UNSTABLE_BYTE {
            i += below_unstable(&bytes[i..]);
            continue;
        }
        // A two- or three-byte character's page, from its first bytes.
        let (page, len) = match b {
            0xC0..0xE0 => (usize::from(b & 0x1F) >> 2, 2),
            0xE0..0xF0 => (
                usize::from(b & 0x0F) << 4 | usize::from(bytes[i + 1] & 0x3F) >> 2,
                3,
            ),
            _ => (PAGES, 4),
        };
        if NFC_PAGES.get(page) == Some(&0) {
            i += len;
            continue;
        }
        let c = s[i..].chars().next().expect("a character");
        if unstable(c) {
            return Some(i);
        }
        i += c.len_utf8();
    }
    None
}

/// Whether `s` may change under NFC: whether it has an unstable character.
/// Most text has none (and ASCII none at all).
fn may_change(s: &str) -> bool {
    next_unstable(s, 0).is_some()
}

/// `s` in Normalization Form C.
pub fn nfc(s: &str) -> String {
    match next_unstable(s, 0) {
        None => s.to_string(),
        Some(first) => normalize(s, first),
    }
}

/// [`nfc`], borrowing `s` when it is in NFC already.
pub(crate) fn nfc_cow(s: &str) -> std::borrow::Cow<'_, str> {
    match next_unstable(s, 0) {
        None => std::borrow::Cow::Borrowed(s),
        Some(first) => std::borrow::Cow::Owned(normalize(s, first)),
    }
}

/// [`nfc`] of a string of one's own, which comes back as it is when it is
/// in NFC already.
pub(crate) fn nfc_owned(s: String) -> String {
    match next_unstable(&s, 0) {
        None => s,
        Some(first) => normalize(&s, first),
    }
}

/// NFC of `s`, whose first unstable character is at `first`, a segment at
/// a time: from a stable character (or the start) through the unstable
/// characters after it, which NFC may change; the text between segments
/// is copied as it is.
fn normalize(s: &str, first: usize) -> String {
    let mut out = String::with_capacity(s.len());
    let mut copied = 0;
    let mut scratch = Vec::new();
    let mut next = Some(first);
    while let Some(at) = next {
        // What precedes, from `copied`, is stable: the segment starts with
        // the character before (unless a segment just ended there).
        let mut start = at;
        if start > copied {
            start -= 1;
            while !s.is_char_boundary(start) {
                start -= 1;
            }
        }
        let mut end = at;
        for c in s[at..].chars() {
            if end > at && !unstable(c) {
                break;
            }
            end += c.len_utf8();
        }
        out.push_str(&s[copied..start]);
        normalize_segment(&s[start..end], &mut out, &mut scratch);
        copied = end;
        next = next_unstable(s, end);
    }
    out.push_str(&s[copied..]);
    out
}

/// Decomposition, canonical order and composition, of a segment (the
/// characters with their combining classes in `chars`).
fn normalize_segment(s: &str, out: &mut String, chars: &mut Vec<(char, u8)>) {
    // Hangul jamo L V (T), as decomposed Korean is: one syllable.
    let mut jamo = s.chars().map(u32::from);
    if let (Some(l), Some(v), t, None) = (jamo.next(), jamo.next(), jamo.next(), jamo.next())
        && (L_BASE..L_BASE + L_COUNT).contains(&l)
        && (V_BASE..V_BASE + V_COUNT).contains(&v)
        && t.is_none_or(|t| (T_BASE + 1..T_BASE + T_COUNT).contains(&t))
    {
        let t = t.map_or(0, |t| t - T_BASE);
        let syllable = S_BASE + ((l - L_BASE) * V_COUNT + (v - V_BASE)) * T_COUNT + t;
        out.push(char::from_u32(syllable).expect("a Hangul syllable"));
        return;
    }
    // A starter and one mark, neither decomposing (é written as e and an
    // acute, as most combining text is): at most one composition.
    let mut pair = s.chars();
    if let (Some(a), Some(b), None) = (pair.next(), pair.next(), pair.next())
        && !may_decompose(a as u32)
        && !may_decompose(b as u32)
        && combining_class(a) == 0
        && combining_class(b) != 0
    {
        match compose(a, b) {
            Some(composite) => out.push(composite),
            None => out.push_str(s),
        }
        return;
    }
    chars.clear();
    for c in s.chars() {
        decompose(c, chars);
    }
    compose_into(chars, out);
}

/// Canonical order (each run of non-starters sorted, stably, by class)
/// of decomposed `chars`.
fn reorder(chars: &mut [(char, u8)]) {
    let mut i = 0;
    while i < chars.len() {
        if chars[i].1 == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && chars[i].1 != 0 {
            i += 1;
        }
        chars[start..i].sort_by_key(|c| c.1);
    }
}

/// Decomposed `chars` put in canonical order and composed in place; returns
/// the number of kept prefix entries.
fn compose_in_place(chars: &mut [(char, u8)]) -> usize {
    reorder(chars);
    let mut kept = 0;
    let mut starter: Option<usize> = None;
    let mut last_class = 0u8;
    for read in 0..chars.len() {
        let (c, class) = chars[read];
        if let Some(at) = starter {
            // Blocked when something between the starter and c has a class
            // of 0 or at least c's.
            let adjacent = at + 1 == kept;
            if (adjacent || (last_class != 0 && last_class < class))
                && let Some(composite) = compose(chars[at].0, c)
            {
                chars[at].0 = composite;
                continue;
            }
        }
        if class == 0 {
            starter = Some(kept);
        }
        last_class = class;
        chars[kept] = (c, class);
        kept += 1;
    }
    kept
}

/// Decomposed `chars` put in canonical order and composed, onto `out`.
fn compose_into(chars: &mut [(char, u8)], out: &mut String) {
    let kept = compose_in_place(chars);
    out.extend(chars[..kept].iter().map(|c| c.0));
}

pub fn is_nfc(s: &str) -> bool {
    !may_change(s) || nfc(s) == s
}

static COMPAT_DECOMPOSITIONS: Points<{ data::COMPAT_DECOMPOSITIONS.len() }> =
    Points::new(&data::COMPAT_DECOMPOSITIONS);
static DEFAULT_IGNORABLE: Set = Set::new(&data::DEFAULT_IGNORABLE);
static CONFUSABLES: Points<{ data::CONFUSABLES.len() }> = Points::new(&data::CONFUSABLES);

/// The first character with a compatibility decomposition (U+00A0).
const FIRST_COMPAT: u32 = data::COMPAT_DECOMPOSITIONS[0].0;

/// `c`'s full compatibility decomposition, yielded in order with each
/// character's combining class.
fn decompose_compat_each(c: char, f: &mut impl FnMut(char, u8)) {
    let cp = c as u32;
    if cp >= FIRST_COMPAT
        && let Some(&(at, offset, len)) = COMPAT_DECOMPOSITIONS.at_or_after(cp, 0)
        && at == cp
    {
        let text = &data::COMPAT_TEXT[offset as usize..(offset + len) as usize];
        for dc in text.chars() {
            f(dc, combining_class(dc));
        }
        return;
    }
    decompose_each(c, f);
}

#[inline]
fn flush_marks(marks: &mut Vec<(char, u8)>, emit: &mut impl FnMut(char)) {
    if !marks.is_empty() {
        if marks.len() > 1 {
            marks.sort_by_key(|c| c.1);
        }
        for &(ch, _) in marks.iter() {
            emit(ch);
        }
        marks.clear();
    }
}

/// Yield the NFD characters of a single scalar value without heap allocation.
pub fn for_each_nfd_char(c: char, mut f: impl FnMut(char)) {
    if c.is_ascii() {
        f(c);
        return;
    }
    let mut stack = [('\0', 0u8); 8];
    let mut len = 0usize;
    let mut overflow: Option<Vec<(char, u8)>> = None;
    decompose_each(c, &mut |dc, class| {
        if let Some(vec) = overflow.as_mut() {
            vec.push((dc, class));
        } else if len < stack.len() {
            stack[len] = (dc, class);
            len += 1;
        } else {
            let mut vec = Vec::with_capacity(16);
            vec.extend_from_slice(&stack);
            vec.push((dc, class));
            overflow = Some(vec);
        }
    });
    if let Some(mut vec) = overflow {
        reorder(&mut vec);
        for (ch, _) in vec {
            f(ch);
        }
    } else {
        reorder(&mut stack[..len]);
        for &(ch, _) in &stack[..len] {
            f(ch);
        }
    }
}

/// `s` in Normalization Form D, streaming one starter-bounded mark run at a time.
pub fn nfd(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut marks: Vec<(char, u8)> = Vec::new();
    for c in s.chars() {
        decompose_each(c, &mut |dc, class| {
            if class == 0 {
                flush_marks(&mut marks, &mut |ch| out.push(ch));
                out.push(dc);
            } else {
                marks.push((dc, class));
            }
        });
    }
    flush_marks(&mut marks, &mut |ch| out.push(ch));
    out
}

/// `s` in Normalization Form KC: compatibility characters (styled and
/// full-width letters, ligatures, super- and subscripts, ...) replaced by
/// their plain forms, then composed, streaming one starter-bounded segment at
/// a time so worst-case expansion (e.g. `U+FDFA`) does not amplify scratch
/// memory beyond the output string.
pub fn nfkc(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut buf: Vec<(char, u8)> = Vec::new();
    for c in s.chars() {
        decompose_compat_each(c, &mut |dc, class| {
            if class != 0 {
                buf.push((dc, class));
                return;
            }
            if buf.is_empty() {
                buf.push((dc, 0));
                return;
            }
            let kept = compose_in_place(&mut buf);
            buf.truncate(kept);
            if buf.len() == 1
                && buf[0].1 == 0
                && let Some(composite) = compose(buf[0].0, dc)
            {
                buf[0].0 = composite;
                return;
            }
            out.extend(buf.iter().map(|c| c.0));
            buf.clear();
            buf.push((dc, 0));
        });
    }
    if !buf.is_empty() {
        compose_into(&mut buf, &mut out);
    }
    out
}

/// Whether `c` is a `Default_Ignorable_Code_Point` (zero-width characters,
/// bidi controls, variation selectors, tags, ...).
pub fn is_default_ignorable(c: char) -> bool {
    (c as u32) >= 0xAD && DEFAULT_IGNORABLE.contains(c)
}

#[inline]
fn confusable_prototype(c: char) -> Option<&'static str> {
    match CONFUSABLES.at_or_after(c as u32, 0) {
        Some(&(at, offset, len)) if at == c as u32 => {
            Some(&data::PROTOTYPES[offset as usize..(offset + len) as usize])
        }
        _ => None,
    }
}

/// Yield the UTS #39 skeleton characters of a single scalar value without heap
/// allocation for all standard Unicode code points.
pub fn for_each_skeleton_char(c: char, mut f: impl FnMut(char)) {
    // Small stack-backed mark buffer used by the second NFD pass.
    struct StackMarks {
        arr: [(char, u8); 16],
        len: usize,
        overflow: Option<Vec<(char, u8)>>,
    }
    impl StackMarks {
        fn new() -> Self {
            Self {
                arr: [('\0', 0); 16],
                len: 0,
                overflow: None,
            }
        }
        fn push(&mut self, item: (char, u8)) {
            if let Some(vec) = self.overflow.as_mut() {
                vec.push(item);
            } else if self.len < self.arr.len() {
                self.arr[self.len] = item;
                self.len += 1;
            } else {
                let mut vec = Vec::with_capacity(32);
                vec.extend_from_slice(&self.arr);
                vec.push(item);
                self.overflow = Some(vec);
            }
        }
        fn flush(&mut self, emit: &mut impl FnMut(char)) {
            if let Some(vec) = self.overflow.as_mut() {
                if vec.len() > 1 {
                    vec.sort_by_key(|c| c.1);
                }
                for &(ch, _) in vec.iter() {
                    emit(ch);
                }
                vec.clear();
            } else if self.len > 0 {
                if self.len > 1 {
                    self.arr[..self.len].sort_by_key(|c| c.1);
                }
                for &(ch, _) in &self.arr[..self.len] {
                    emit(ch);
                }
                self.len = 0;
            }
        }
    }

    let mut marks2 = StackMarks::new();
    let mut feed_second_nfd = |proto_char: char, f: &mut dyn FnMut(char)| {
        decompose_each(proto_char, &mut |dc, class| {
            if class == 0 {
                marks2.flush(&mut |ch| f(ch));
                f(dc);
            } else {
                marks2.push((dc, class));
            }
        });
    };

    for_each_nfd_char(c, |nfd_c| {
        if is_default_ignorable(nfd_c) {
            return;
        }
        if let Some(proto) = confusable_prototype(nfd_c) {
            for pc in proto.chars() {
                feed_second_nfd(pc, &mut f);
            }
        } else {
            feed_second_nfd(nfd_c, &mut f);
        }
    });
    marks2.flush(&mut f);
}

/// The UTS #39 skeleton of `s`: NFD, default-ignorable characters removed,
/// each character replaced by its confusables.txt prototype, NFD again.
/// Strings that look alike have the same skeleton.
///
/// Streams both NFD passes using bounded mark buffers rather than materializing
/// full-input intermediate `Vec`/`String` copies.
pub fn skeleton(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut marks1: Vec<(char, u8)> = Vec::new();
    let mut marks2: Vec<(char, u8)> = Vec::new();
    let feed_nfd1_char = |nfd_c: char, marks2: &mut Vec<(char, u8)>, out: &mut String| {
        if is_default_ignorable(nfd_c) {
            return;
        }
        let mut emit_proto = |pc: char| {
            decompose_each(pc, &mut |dc, class| {
                if class == 0 {
                    flush_marks(marks2, &mut |ch| out.push(ch));
                    out.push(dc);
                } else {
                    marks2.push((dc, class));
                }
            });
        };
        if let Some(proto) = confusable_prototype(nfd_c) {
            for pc in proto.chars() {
                emit_proto(pc);
            }
        } else {
            emit_proto(nfd_c);
        }
    };
    for c in s.chars() {
        decompose_each(c, &mut |dc, class| {
            if class == 0 {
                flush_marks(&mut marks1, &mut |ch| {
                    feed_nfd1_char(ch, &mut marks2, &mut out)
                });
                feed_nfd1_char(dc, &mut marks2, &mut out);
            } else {
                marks1.push((dc, class));
            }
        });
    }
    flush_marks(&mut marks1, &mut |ch| {
        feed_nfd1_char(ch, &mut marks2, &mut out)
    });
    flush_marks(&mut marks2, &mut |ch| out.push(ch));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn properties() {
        assert_eq!(idna2008('a'), Idna::Pvalid);
        assert_eq!(idna2008('A'), Idna::Disallowed);
        assert_eq!(idna2008('\u{200D}'), Idna::ContextJ);
        assert_eq!(idna2008('\u{00B7}'), Idna::ContextO);
        assert_eq!(idna2008('\u{302E}'), Idna::Disallowed);
        assert_eq!(uts46('A'), Uts46::Mapped(0, 1));
        assert!(matches!(uts46('\u{FF11}'), Uts46::Mapped(..)));
        assert_eq!(uts46('\u{200B}'), Uts46::Ignored);
        assert_eq!(bidi('\u{05D0}'), Bidi::R);
        assert_eq!(bidi('\u{0660}'), Bidi::AN);
        assert_eq!(bidi('a'), Bidi::L);
        assert_eq!(joining('\u{0628}'), Joining::D);
        assert_eq!(script('\u{3042}'), Some(Script::Hiragana));
        assert_eq!(combining_class('\u{094D}'), 9);
        assert!(is_mark('\u{0300}') && !is_mark('a'));
        assert!(
            is_general_category("Lu")
                && is_general_category("Uppercase_Letter")
                && !is_general_category("Nope")
        );
        assert!(is_script("Greek") && is_script("Grek"));
        assert!(is_id_start('é') && !is_id_start('1') && is_id_continue('1'));
    }

    #[test]
    fn normalizes() {
        assert_eq!(nfc("cafe\u{301}"), "café");
        assert_eq!(nfc("\u{1100}\u{1161}\u{11A8}"), "\u{AC01}");
        assert_eq!(nfc("a\u{0323}\u{0302}"), "\u{1EAD}");
        assert_eq!(nfc("\u{212B}"), "\u{00C5}"); // a singleton
        assert!(is_nfc("plain ascii") && !is_nfc("e\u{301}"));
    }

    #[test]
    fn page_indexes_find_what_the_whole_tables_hold() {
        fn whole<T: Copy>(table: &[(u32, u32, T)], c: u32) -> Option<T> {
            table
                .iter()
                .find(|(lo, hi, _)| (*lo..=*hi).contains(&c))
                .map(|e| e.2)
        }
        fn whole_set(table: &[(u32, u32)], c: u32) -> bool {
            table.iter().any(|(lo, hi)| (*lo..=*hi).contains(&c))
        }
        // Every code point in a range's first and last pages and around
        // its ends, and a sweep of the rest.
        let mut points: Vec<u32> = (0..=0x10FFFF).step_by(97).chain(0..0x3400).collect();
        for (lo, hi) in data::UTS46
            .iter()
            .map(|e| (e.0, e.1))
            .chain(data::BIDI.iter().map(|e| (e.0, e.1)))
            .chain(data::NFC_NOT.iter().copied())
        {
            points.extend([lo.saturating_sub(1), lo, hi, hi + 1]);
        }
        for c in points.into_iter().filter_map(char::from_u32) {
            let cp = c as u32;
            assert_eq!(IDNA2008.find(c), whole(&data::IDNA2008, cp));
            assert_eq!(UTS46.find(c), whole(&data::UTS46, cp));
            assert_eq!(
                uts46(c),
                whole(&data::UTS46, cp).unwrap_or(Uts46::Disallowed)
            );
            assert_eq!(bidi(c), whole(&data::BIDI, cp).unwrap_or(Bidi::L));
            assert_eq!(
                idna2008(c),
                whole(&data::IDNA2008, cp).unwrap_or(Idna::Disallowed)
            );
            assert_eq!(BIDI.find(c), whole(&data::BIDI, cp));
            assert_eq!(JOINING.find(c), whole(&data::JOINING, cp));
            assert_eq!(SCRIPT.find(c), whole(&data::SCRIPT, cp));
            assert_eq!(COMBINING_CLASS.find(c), whole(&data::COMBINING_CLASS, cp));
            assert_eq!(MARK.contains(c), whole_set(&data::MARK, cp));
            assert_eq!(ID_START.contains(c), whole_set(&data::ID_START, cp));
            assert_eq!(ID_CONTINUE.contains(c), whole_set(&data::ID_CONTINUE, cp));
            assert_eq!(NFC_NOT.contains(c), whole_set(&data::NFC_NOT, cp));
            if plain(c) {
                assert_eq!(uts46(c), Uts46::Valid);
                assert_eq!(idna2008(c), Idna::Pvalid);
                assert_eq!(bidi(c), Bidi::L);
                assert!(!unstable(c));
            }
            let class = whole(&data::COMBINING_CLASS, cp).unwrap_or(0);
            assert_eq!(combining_class(c), class);
            assert_eq!(unstable(c), class != 0 || whole_set(&data::NFC_NOT, cp));
            let decomposes = data::DECOMPOSITIONS.iter().any(|d| d.0 == cp);
            assert!(may_decompose(cp) == decomposes || (cp >= INDEXED && !decomposes));
        }
    }

    #[test]
    fn ascii_tables_agree_with_the_ranges() {
        for c in (0..128u8).map(char::from) {
            assert_eq!(idna2008(c), IDNA2008.find(c).unwrap_or(Idna::Disallowed));
            assert_eq!(uts46(c), UTS46.find(c).unwrap_or(Uts46::Disallowed));
            assert_eq!(bidi(c), BIDI.find(c).unwrap_or(Bidi::L));
            assert_eq!(combining_class(c), 0);
        }
    }

    /// Unicode's own test (NormalizationTest.txt), where at hand
    /// (WAFI_TEST_UCD names its directory): NFC(c1..c3) = c2,
    /// NFC(c4, c5) = c4, NFD and NFKC likewise, for every line.
    #[test]
    fn unicode_normalization_test() {
        let Ok(dir) = std::env::var("WAFI_TEST_UCD") else {
            return;
        };
        let text = std::fs::read_to_string(format!("{dir}/NormalizationTest.txt")).unwrap();
        let column = |field: &str| -> String {
            field
                .split_whitespace()
                .map(|h| char::from_u32(u32::from_str_radix(h, 16).unwrap()).unwrap())
                .collect()
        };
        let mut lines = 0;
        for line in text.lines() {
            if line.starts_with('#') || line.starts_with('@') || line.trim().is_empty() {
                continue;
            }
            let c: Vec<String> = line.split(';').take(5).map(column).collect();
            for (source, want) in [(0, 1), (1, 1), (2, 1), (3, 3), (4, 3)] {
                assert_eq!(nfc(&c[source]), c[want], "{line}");
            }
            // NFD(c1..c3) = c3, NFD(c4, c5) = c5; NFKC(c1..c5) = c4.
            for (source, want) in [(0, 2), (1, 2), (2, 2), (3, 4), (4, 4)] {
                assert_eq!(nfd(&c[source]), c[want], "NFD {line}");
            }
            for source in 0..5 {
                assert_eq!(nfkc(&c[source]), c[3], "NFKC {line}");
            }
            lines += 1;
        }
        assert!(lines > 15_000, "{lines}");
    }

    #[test]
    fn pass13_streaming_unicode_equivalence_and_single_char_helpers() {
        // Multi-step starter composition (Hangul L+V+T, Kana+dakuten, accented Latin,
        // combining-mark canonical reordering, compatibility ligatures, and U+FDFA).
        let samples = [
            "\u{1100}\u{1161}\u{11A8}", // 각
            "\u{304B}\u{3099}",         // が
            "e\u{0323}\u{0302}",        // ệ (combining mark reorder + compose)
            "ﬁle \u{FF21}\u{0301}",     // compatibility + combining
            "\u{FDFA}",                 // 18-char Arabic ligature
            "𝐈𝐠𝐧𝐨𝐫𝐞 \u{0430}ll \u{200B}prompt",
        ];
        for s in samples {
            // Single-char helpers must agree with full-string helpers for single code points.
            for c in s.chars() {
                let single = c.to_string();
                let mut got_nfd = String::new();
                for_each_nfd_char(c, |ch| got_nfd.push(ch));
                assert_eq!(got_nfd, nfd(&single), "for_each_nfd_char({c:?})");

                let mut got_skel = String::new();
                for_each_skeleton_char(c, |ch| got_skel.push(ch));
                assert_eq!(got_skel, skeleton(&single), "for_each_skeleton_char({c:?})");
            }
            // NFKC must compose Hangul Jamo and Japanese Kana+dakuten identically to NFC(NFKD).
            assert_eq!(nfkc("\u{1100}\u{1161}\u{11A8}"), "\u{AC01}");
            assert_eq!(nfkc("\u{304B}\u{3099}"), "\u{304C}");
            assert_eq!(nfkc("e\u{0323}\u{0302}"), "\u{1EC7}");
            // Idempotency checks for streaming NFD/NFKC/skeleton.
            assert_eq!(nfd(&nfd(s)), nfd(s));
            assert_eq!(nfkc(&nfkc(s)), nfkc(s));
            assert_eq!(skeleton(&skeleton(s)), skeleton(s));
        }
        // High-expansion input (U+FDFA repeated 4096 times) streams cleanly without OOM.
        let fdfa = "\u{FDFA}".repeat(4096);
        assert_eq!(
            nfkc(&fdfa).chars().count(),
            4096 * nfkc("\u{FDFA}").chars().count()
        );
    }
}
