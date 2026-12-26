//! `wafi_common::unicode`'s NFD, NFKC, Default_Ignorable_Code_Point and
//! UTS #39 skeletons against unicode-normalization 0.1.26 and
//! unicode-security 0.1.4 (both Unicode 18.0, as ours), which the LLM
//! guard used: every code point alone, then random strings of the
//! characters that change (styled and full-width letters, ligatures,
//! marks, Hangul, confusables, ignorables) among plain ones.

use unicode_normalization::UnicodeNormalization;
use wafi_common::unicode;
use wafi_compare::{Rng, each, same};

fn chars() -> impl Iterator<Item = char> {
    (0..=0x10FFFFu32).filter_map(char::from_u32)
}

#[test]
fn every_code_point() {
    let mut differ = Vec::new();
    for c in chars() {
        let s = c.to_string();
        let checks = [
            ("nfd", unicode::nfd(&s), s.nfd().collect::<String>()),
            ("nfkc", unicode::nfkc(&s), s.nfkc().collect::<String>()),
            (
                "skeleton",
                unicode::skeleton(&s),
                unicode_security::skeleton(&s).collect::<String>(),
            ),
        ];
        for (what, ours, theirs) in checks {
            if ours != theirs {
                differ.push(format!(
                    "U+{:04X} {what}: ours {ours:?}, theirs {theirs:?}",
                    c as u32
                ));
            }
        }
        let theirs_ignorable =
            unicode_security::skeleton(&s).next().is_none() && s.nfd().count() == 1;
        if theirs_ignorable != unicode::is_default_ignorable(c) {
            differ.push(format!(
                "U+{:04X} ignorable: ours {}, theirs {theirs_ignorable}",
                c as u32,
                unicode::is_default_ignorable(c)
            ));
        }
    }
    assert!(
        differ.is_empty(),
        "{} differ:\n{}",
        differ.len(),
        differ[..differ.len().min(30)].join("\n")
    );
}

/// Characters strings are built from: plain ones, and samples of those
/// that change.
fn piece(rng: &mut Rng) -> char {
    const SAMPLES: &[u32] = &[
        0x41, 0x61, 0x49, 0x6C, 0x31, 0x20, 0x2E, 0xE9, 0x65, 0x301, 0x300, 0x323, 0x327, 0x308,
        0x1D400, 0x1D41A, 0x1D7CE, 0xFF21, 0xFF41, 0xFB01, 0x2163, 0x2460, 0x00B2, 0x2082, 0x0430,
        0x0435, 0x043E, 0x0440, 0x0456, 0x03BF, 0x0391, 0x200B, 0x200D, 0xFE0F, 0xE0041, 0x00AD,
        0x2066, 0xAC00, 0xAC01, 0x1100, 0x1161, 0x11A8, 0x3131, 0x3200, 0x320E, 0x1E9B, 0x0F73,
        0x0F75, 0x0344, 0x2126, 0x212B, 0x1F150, 0x1F1E6, 0x2FA1D, 0x05D0, 0x0627, 0x0915, 0x093C,
        0x0E01, 0x4E00, 0x30AB, 0x3099, 0xFF76, 0xFF9E, 0x2028, 0xA0, 0x0F0C, 0x3000,
    ];
    if rng.u8(..4) == 0 {
        return char::from_u32(rng.u32(0x80..0x30000)).unwrap_or('x');
    }
    char::from_u32(SAMPLES[rng.usize(..SAMPLES.len())]).unwrap()
}

#[test]
fn random_strings() {
    each(
        "nfkc and skeletons",
        200_000,
        |rng: &mut Rng, _| {
            (0..rng.usize(1..12))
                .map(|_| piece(rng))
                .collect::<String>()
        },
        |s: &String| {
            same("nfd", unicode::nfd(s), s.nfd().collect())?;
            same("nfkc", unicode::nfkc(s), s.nfkc().collect())?;
            same(
                "skeleton",
                unicode::skeleton(s),
                unicode_security::skeleton(s).collect(),
            )
        },
    );
}
