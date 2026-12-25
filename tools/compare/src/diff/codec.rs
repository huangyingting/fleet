//! `wafi_common::{hex, base64, percent}` against `hex` 0.4.3, `base64`
//! 0.22.1 (STANDARD and URL_SAFE_NO_PAD, as the gateway used them),
//! `percent-encoding` 2.3.2 and `form_urlencoded` 1.2.3: the comparisons
//! tests/codec.rs and the differential fuzz target make, results and
//! errors alike. No deliberate differences.

use base64::Engine as _;
use wafi_common::{base64 as b64, hex, percent};

use crate::same;

/// Hexadecimal: encoding `t`, and decoding it (whole, and into slices of
/// the right length and a wrong one).
pub fn hex(t: &[u8]) -> Result<(), String> {
    same("encode", hex::encode(t), ::hex::encode(t))?;
    let theirs = ::hex::decode(t).map_err(|e| match e {
        ::hex::FromHexError::OddLength => hex::Error::OddLength,
        ::hex::FromHexError::InvalidHexCharacter { c, .. } => hex::Error::InvalidDigit(c),
        ::hex::FromHexError::InvalidStringLength => hex::Error::WrongLength,
    });
    same("decode", hex::decode(t), theirs)?;
    for len in [t.len() / 2, t.len() / 2 + 1] {
        let (mut a, mut b) = (vec![0; len], vec![0; len]);
        let ours = hex::decode_to_slice(t, &mut a).is_ok();
        let theirs = ::hex::decode_to_slice(t, &mut b).is_ok();
        same("decode_to_slice", ours, theirs)?;
        if ours {
            same("decode_to_slice output", a, b)?;
        }
    }
    Ok(())
}

/// Base64, both alphabets: encoding `t` and decoding it.
pub fn base64(t: &[u8]) -> Result<(), String> {
    let standard = base64::engine::general_purpose::STANDARD;
    let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    same("encode", b64::encode(t), standard.encode(t))?;
    same("encode_url", b64::encode_url(t), url.encode(t))?;
    same("decode", b64::decode(t).ok(), standard.decode(t).ok())?;
    same("decode_url", b64::decode_url(t).ok(), url.decode(t).ok())
}

/// Percent-decoding `t`, reading it as a form, writing it as a form
/// value, and writing its `k=v` pairs as a form.
pub fn percent(t: &[u8]) -> Result<(), String> {
    let theirs: std::borrow::Cow<[u8]> = percent_encoding::percent_decode(t).into();
    let ours = percent::decode(t);
    same("decode", &*ours, &*theirs)?;
    same(
        "decode borrows when nothing changes",
        matches!(ours, std::borrow::Cow::Borrowed(_)),
        !t.contains(&b'%'),
    )?;
    let theirs: Vec<(String, String)> = form_urlencoded::parse(t)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    same("parse_form", percent::parse_form(t), theirs)?;
    same(
        "form_value",
        percent::form_value(t),
        form_urlencoded::byte_serialize(t).collect::<String>(),
    )?;
    let text = String::from_utf8_lossy(t);
    let pairs = text.split('&').filter_map(|p| p.split_once('='));
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs.clone() {
        serializer.append_pair(k, v);
    }
    same("form", percent::form(pairs), serializer.finish())
}

/// Every codec on `t`.
pub fn all(t: &[u8]) -> Result<(), String> {
    hex(t)?;
    base64(t)?;
    percent(t)
}
