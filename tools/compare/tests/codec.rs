//! `wafi_common::{hex, base64, percent}` against `hex` 0.4.3, `base64`
//! 0.22.1 (STANDARD and URL_SAFE_NO_PAD, as the gateway used them),
//! `percent-encoding` 2.3.2 and `form_urlencoded` 1.2.3: random bytes,
//! valid encodings, valid encodings with an edit, and text from each
//! codec's alphabet, of every length around the vector kernels' blocks;
//! results and errors alike. Each test runs at every SIMD level this CPU
//! has (`compare::at_every_level`).

use base64::Engine as _;
use wafi_common::{base64 as b64, hex, percent};
use wafi_compare::diff::codec as diff;
use wafi_compare::{self as compare, Rng, at_every_level, each, same};

/// A length: short ones (the plain code's), around the 32- and 64-byte
/// blocks, the 256 VBMI starts from, and a few long ones.
fn length(rng: &mut Rng) -> usize {
    match rng.u8(..10) {
        0..=4 => rng.usize(0..80),
        5..=7 => rng.usize(80..400),
        8 => rng.usize(400..5000),
        _ => [255, 256, 257, 1023, 1024, 1025, 4096, 4097][rng.usize(..8)],
    }
}

const ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_=%& .*~\x00\xff\xc3\xa9gG\r\n";

/// Inputs for decoders: random bytes, text from the alphabets, valid
/// encodings of random bytes, and those with an edit.
fn texts(rng: &mut Rng, _: usize) -> Vec<u8> {
    let len = length(rng);
    let raw = compare::bytes(rng, len);
    match rng.u8(..8) {
        0 => raw,
        1 => compare::from_alphabet(rng, ALPHABET, len),
        2 => hex::encode(&raw).into_bytes(),
        3 => b64::encode(&raw).into_bytes(),
        4 => b64::encode_url(&raw).into_bytes(),
        5 => compare::mutate(
            rng,
            hex::encode(&raw).as_bytes(),
            b"0123456789abcdefABCDEFgG",
        ),
        6 => compare::mutate(rng, b64::encode(&raw).as_bytes(), ALPHABET),
        _ => compare::mutate(rng, b64::encode_url(&raw).as_bytes(), ALPHABET),
    }
}

#[test]
fn hex_agrees() {
    if at_every_level("hex_agrees") {
        return;
    }
    each("hex", 60_000, texts, |t| diff::hex(t));
}

#[test]
fn base64_agrees() {
    if at_every_level("base64_agrees") {
        return;
    }
    each("base64", 60_000, texts, |t| diff::base64(t));
}

#[test]
fn percent_and_forms_agree() {
    if at_every_level("percent_and_forms_agree") {
        return;
    }
    each(
        "percent",
        60_000,
        |rng, i| match i % 3 {
            0 => texts(rng, i),
            _ => {
                let len = length(rng);
                compare::from_alphabet(rng, b"%%%++&&==abcAF09zZ \x00\xff\xc3\xa9", len)
            }
        },
        |t| diff::percent(t),
    );
}

/// Edge cases written out: RFC 4648's vectors, padding and trailing bits,
/// every byte in every place of a group.
#[test]
fn edge_cases_agree() {
    let standard = base64::engine::general_purpose::STANDARD;
    let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut cases: Vec<Vec<u8>> = [
        "", "=", "==", "===", "====", "Zg", "Zg=", "Zg==", "Zg===", "Zh==", "Zm8", "Zm8=", "Zm9=",
        "Zm9v", "Zm9vYg", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy", "Zm9v\n", " Zm9v", "Zm9v====",
        "Z===", "-_8", "+/8=", "+/8", "-_8=", "AAAA====", "A", "AA", "AAA", "AAAAA", "%", "%%",
        "%2", "%2g", "%zz", "%%41", "a+b", "+%2B+", "&&=&", "=a=b", "abc", "ABCDEF", "0x", "Gg",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    for b in 0..=255u8 {
        for at in 0..4 {
            let mut group = b"AAAA".to_vec();
            group[at] = b;
            cases.push(group.clone());
            group.truncate(at + 1);
            cases.push(group);
        }
        cases.push(vec![b'%', b, b'0']);
        cases.push(vec![b, b]);
    }
    for t in &cases {
        let check = || -> Result<(), String> {
            same("decode", b64::decode(t).ok(), standard.decode(t).ok())?;
            same("decode_url", b64::decode_url(t).ok(), url.decode(t).ok())?;
            same("hex", hex::decode(t).ok(), ::hex::decode(t).ok())?;
            let theirs: std::borrow::Cow<[u8]> = percent_encoding::percent_decode(t).into();
            same("percent", &*percent::decode(t), &*theirs)
        };
        if let Err(e) = check() {
            panic!("{:?}: {e}", String::from_utf8_lossy(t));
        }
    }
}
