//! wafi-common's NFC, UTS #46 and Punycode against `icu_normalizer`
//! 2.4.0, `unicode-normalization` and `idna` 1.1.0: the comparisons
//! tests/unicode.rs and the differential fuzz targets make.
//!
//! Deliberate differences (README.md): ours follows Unicode 18 (UCD 18,
//! IdnaTestV2 18); the crates follow older versions, so characters
//! assigned, or given new properties, since differ: inputs holding a
//! character unassigned to the crates (`newer_unicode`) pass whatever
//! the answers.

use ::idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use wafi_common::{idna, unicode};

use crate::same;

/// Whether `s` holds a character the older crates do not know (not
/// assigned in their Unicode version): the comparison cannot say who is
/// right there.
pub fn newer_unicode(s: &str) -> bool {
    s.chars().any(|c| {
        icu_properties::CodePointMapData::<icu_properties::props::GeneralCategory>::new().get(c)
            == icu_properties::props::GeneralCategory::Unassigned
    })
}

/// NFC of `s` against both crates, and `is_nfc`.
pub fn nfc(s: &str) -> Result<(), String> {
    if newer_unicode(s) {
        return Ok(());
    }
    let ours = unicode::nfc(s);
    let theirs = icu_normalizer::ComposingNormalizerBorrowed::new_nfc()
        .normalize(s)
        .into_owned();
    same("nfc (icu_normalizer)", &ours, &theirs)?;
    use unicode_normalization::UnicodeNormalization as _;
    let other: String = s.nfc().collect();
    same("nfc (unicode-normalization)", &ours, &other)?;
    same("is_nfc", unicode::is_nfc(s), ours == s)
}

/// UTS #46 ToASCII and ToUnicode of `name` (nontransitional, every check
/// on), against `idna`.
pub fn uts46(name: &str) -> Result<(), String> {
    if newer_unicode(name) {
        return Ok(());
    }
    let uts46 = Uts46::new();
    let theirs = uts46
        .to_ascii(
            name.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::Check,
            DnsLength::Verify,
        )
        .map(|c| c.into_owned())
        .ok();
    let ours = idna::to_ascii(name, idna::Options::default()).ok();
    same("to_ascii", ours, theirs)?;
    let (unicode, result) = uts46.to_unicode(name.as_bytes(), AsciiDenyList::STD3, Hyphens::Check);
    let theirs = result
        .ok()
        .map(|()| unicode.split('.').map(str::to_string).collect::<Vec<_>>());
    let ours = idna::to_unicode(name, idna::Options::default()).ok();
    same("to_unicode", ours, theirs)
}

/// Punycode of `s`, both ways, against `idna`'s.
pub fn punycode(s: &str) -> Result<(), String> {
    same(
        "encode",
        idna::punycode::encode(s),
        ::idna::punycode::encode_str(s),
    )?;
    same(
        "decode",
        idna::punycode::decode(s),
        ::idna::punycode::decode_to_string(s),
    )
}
