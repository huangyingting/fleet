//! Extended grapheme clusters (Unicode Standard Annex #29, Unicode 18.0),
//! as the tokenizer's character map is applied per cluster. The property
//! table (one byte per code point, in blocks of 128 shared where they are
//! alike) is generated from the Unicode Character Database
//! (scripts/gen_graphemes.py, grapheme_data.rs). Unicode 18.0 is also what
//! unicode-segmentation 1.14, which `tokenizers` splits text with, follows;
//! the two differ where Unicode versions do (18.0 relaxed rule GB9c).

use super::grapheme_data::{BLOCK, BLOCKS, PROPS};

/// Grapheme_Cluster_Break values (`Other` is the absence of one), named as
/// Unicode names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(clippy::upper_case_acronyms)]
pub(super) enum Break {
    Other,
    CR,
    LF,
    Control,
    Extend,
    ZWJ,
    RegionalIndicator,
    Prepend,
    SpacingMark,
    L,
    V,
    T,
    LV,
    LVT,
}

/// Indic_Conjunct_Break values (`None` is the absence of one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Incb {
    None,
    Consonant,
    Extend,
    Linker,
}

/// The Break values by their number in the property table (the order of
/// the enum; 14 and 15 are not used).
const BREAKS: [Break; 16] = {
    use Break::*;
    [
        Other,
        CR,
        LF,
        Control,
        Extend,
        ZWJ,
        RegionalIndicator,
        Prepend,
        SpacingMark,
        L,
        V,
        T,
        LV,
        LVT,
        Other,
        Other,
    ]
};

const INCBS: [Incb; 4] = [Incb::None, Incb::Consonant, Incb::Extend, Incb::Linker];

#[derive(Clone, Copy)]
struct Props {
    gcb: Break,
    incb: Incb,
    pict: bool,
}

fn props(c: char) -> Props {
    // ASCII is common and simple: printable ASCII is Other everywhere.
    if (' '..='~').contains(&c) {
        return Props {
            gcb: Break::Other,
            incb: Incb::None,
            pict: false,
        };
    }
    let c = c as usize;
    let packed = PROPS[BLOCKS[c / BLOCK] as usize * BLOCK + c % BLOCK];
    Props {
        gcb: BREAKS[(packed & 0xF) as usize],
        incb: INCBS[(packed >> 4 & 3) as usize],
        pict: packed & 0x40 != 0,
    }
}

/// The extended grapheme clusters of `text`, in order.
pub(super) fn graphemes(text: &str) -> impl Iterator<Item = &str> {
    let mut chars = text.char_indices().peekable();
    let mut start = 0;
    // What the rules need to know about the characters so far.
    let mut previous: Option<Props> = None;
    // GB12/13: regional indicators in a row ending at the previous one.
    let mut regional = 0usize;
    // GB11: the text so far ends with Extended_Pictographic Extend*, or
    // with that and a ZWJ.
    let mut pict_extend = false;
    let mut pict_zwj = false;
    // GB9c: the text so far ends with Linker [Extend Linker]* (InCB).
    let mut linked = false;
    std::iter::from_fn(move || {
        loop {
            let Some((i, c)) = chars.next() else {
                if start < text.len() {
                    let piece = &text[start..];
                    start = text.len();
                    return Some(piece);
                }
                return None;
            };
            let p = props(c);
            let boundary = match previous {
                None => false,
                Some(prev) => breaks(prev, p, regional, pict_zwj, linked),
            };
            // Carry the state over this character.
            regional = if p.gcb == Break::RegionalIndicator {
                regional + 1
            } else {
                0
            };
            pict_zwj = p.gcb == Break::ZWJ && pict_extend;
            pict_extend = p.pict || (pict_extend && p.gcb == Break::Extend);
            linked = match p.incb {
                Incb::Linker => true,
                Incb::Extend => linked,
                _ => false,
            };
            previous = Some(p);
            if boundary && i > start {
                let piece = &text[start..i];
                start = i;
                return Some(piece);
            }
        }
    })
}

/// Whether there is a boundary between a character with `prev` and one
/// with `next` (UAX #29, rules GB3 to GB999).
fn breaks(prev: Props, next: Props, regional: usize, pict_zwj: bool, linked: bool) -> bool {
    use Break::*;
    match (prev.gcb, next.gcb) {
        (CR, LF) => false,                                    // GB3
        (Control | CR | LF, _) => true,                       // GB4
        (_, Control | CR | LF) => true,                       // GB5
        (L, L | V | LV | LVT) => false,                       // GB6
        (LV | V, V | T) => false,                             // GB7
        (LVT | T, T) => false,                                // GB8
        (_, Extend | ZWJ) => false,                           // GB9
        (_, SpacingMark) => false,                            // GB9a
        (Prepend, _) => false,                                // GB9b
        _ if linked && next.incb == Incb::Consonant => false, // GB9c
        (ZWJ, _) if pict_zwj && next.pict => false,           // GB11
        // GB12, GB13: an odd number of regional indicators before.
        (RegionalIndicator, RegionalIndicator) => regional % 2 == 0,
        _ => true, // GB999
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clusters() {
        let g = |s| graphemes(s).collect::<Vec<_>>();
        assert_eq!(g("abc"), ["a", "b", "c"]);
        assert_eq!(g("a\u{301}b"), ["a\u{301}", "b"]);
        assert_eq!(g("\r\n\n"), ["\r\n", "\n"]);
        // A family emoji (ZWJ sequence), flags in pairs.
        assert_eq!(
            g("👨\u{200d}👩\u{200d}👧!"),
            ["👨\u{200d}👩\u{200d}👧", "!"]
        );
        assert_eq!(g("🇯🇵🇰🇷🇨"), ["🇯🇵", "🇰🇷", "🇨"]);
        // Hangul jamo, Devanagari conjunct (क्ष).
        assert_eq!(
            g("\u{1100}\u{1161}\u{11A8}x"),
            ["\u{1100}\u{1161}\u{11A8}", "x"]
        );
        assert_eq!(g("\u{915}\u{94D}\u{937}"), ["\u{915}\u{94D}\u{937}"]);
        assert_eq!(g(""), Vec::<&str>::new());
        // GB9c as Unicode 18 has it: a Linker joins the next consonant
        // whatever precedes it; ZWNJ (not InCB=Extend) ends the conjunct.
        assert_eq!(g("2\u{94D}\u{95A}\u{353}"), ["2\u{94D}\u{95A}\u{353}"]);
        assert_eq!(
            g("2\u{94D}\u{200C}\u{95A}"),
            ["2\u{94D}\u{200C}", "\u{95A}"]
        );
    }

    /// Unicode's own conformance test (GraphemeBreakTest.txt), where it is
    /// at hand (WAFI_TEST_UCD names its directory).
    #[test]
    fn unicode_conformance() {
        let Ok(dir) = std::env::var("WAFI_TEST_UCD") else {
            return;
        };
        let text = std::fs::read_to_string(format!("{dir}/GraphemeBreakTest.txt")).unwrap();
        let mut cases = 0;
        for line in text.lines() {
            let line = line.split('#').next().unwrap().trim();
            if line.is_empty() {
                continue;
            }
            // ÷ 0020 × 0308 ÷ ...
            let mut want = Vec::new();
            let mut current = String::new();
            for token in line.split_whitespace() {
                match token {
                    "÷" => {
                        if !current.is_empty() {
                            want.push(std::mem::take(&mut current));
                        }
                    }
                    "×" => {}
                    hex => {
                        current.push(char::from_u32(u32::from_str_radix(hex, 16).unwrap()).unwrap())
                    }
                }
            }
            let input: String = want.concat();
            let got: Vec<String> = graphemes(&input).map(String::from).collect();
            assert_eq!(got, want, "{line}");
            cases += 1;
        }
        assert!(cases > 700, "{cases} cases");
    }
}
