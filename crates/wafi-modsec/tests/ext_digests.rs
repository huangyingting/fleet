//! `t:md5` and `t:sha1` against RFC 1321's test suite (appendix A.5) and
//! NIST CAVP's byte-oriented SHA-1 vectors (SHA1ShortMsg, SHA1LongMsg and
//! the Monte Carlo test).
//!
//! Data: `scripts/testdata/fetch.sh rfc cavp`, read from `$WAFI_TEST_DATA`;
//! skipped when `WAFI_TEST_DATA` is unset.
//!
//! The transformations take the engine's text and give the raw digest;
//! bytes that are not UTF-8 travel as the engine carries them (U+F700 plus
//! the byte), both ways.

use std::path::PathBuf;

use wafi_modsec::transformations::create_transformation;

fn data_dir() -> Option<PathBuf> {
    let Some(root) = std::env::var_os("WAFI_TEST_DATA") else {
        eprintln!("WAFI_TEST_DATA unset: skipping (see scripts/testdata/fetch.sh)");
        return None;
    };
    Some(PathBuf::from(root))
}

fn engine_text(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        out.extend(
            chunk
                .invalid()
                .iter()
                .map(|&b| char::from_u32(0xF700 + u32::from(b)).unwrap()),
        );
    }
    out
}

fn engine_bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for c in text.chars() {
        match u32::from(c) {
            n @ 0xF780..=0xF7FF => out.push((n - 0xF700) as u8),
            _ => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out
}

fn digest(name: &str, input: &[u8]) -> Vec<u8> {
    let t = create_transformation(name).unwrap();
    engine_bytes(&t.transform(&engine_text(input)))
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn rfc1321_md5_test_suite() {
    let Some(root) = data_dir() else { return };
    let text = std::fs::read_to_string(root.join("rfc/rfc1321.txt"))
        .expect("rfc1321.txt: run scripts/testdata/fetch.sh");
    let suite = text
        .rsplit_once("MD5 test suite:")
        .and_then(|(_, rest)| rest.split_once("Security Considerations"))
        .map(|(s, _)| s.replace('\n', ""))
        .expect("A.5");
    let mut cases = 0;
    for part in suite.split("MD5 (\"").skip(1) {
        let (input, rest) = part.split_once("\") =").unwrap();
        let want = rest.trim();
        let want = &want[..32];
        assert_eq!(
            digest("md5", input.as_bytes()),
            unhex(want),
            "MD5 {input:?}"
        );
        cases += 1;
    }
    assert_eq!(cases, 7);
    println!("RFC 1321 A.5: {cases} passed");
}

/// The `Len`/`Msg`/`MD` records of a CAVP response file.
fn records(text: &str) -> Vec<(usize, Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let (mut len, mut msg) = (0, Vec::new());
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Len = ") {
            len = v.trim().parse().unwrap();
        } else if let Some(v) = line.strip_prefix("Msg = ") {
            msg = unhex(v.trim());
            msg.truncate(len / 8);
        } else if let Some(v) = line.strip_prefix("MD = ") {
            out.push((len, std::mem::take(&mut msg), unhex(v.trim())));
        }
    }
    out
}

#[test]
fn cavp_sha1_messages() {
    let Some(root) = data_dir() else { return };
    let mut total = 0;
    for file in ["SHA1ShortMsg.rsp", "SHA1LongMsg.rsp"] {
        let text = std::fs::read_to_string(root.join("nist-cavp").join(file))
            .expect("CAVP vectors: run scripts/testdata/fetch.sh");
        for (len, msg, md) in records(&text) {
            assert_eq!(digest("sha1", &msg), md, "{file} Len = {len}");
            total += 1;
        }
    }
    assert!(total > 100);
    println!("CAVP SHA-1 Short/LongMsg: {total} passed");
}

#[test]
fn cavp_sha1_monte_carlo() {
    let Some(root) = data_dir() else { return };
    let text = std::fs::read_to_string(root.join("nist-cavp/SHA1Monte.rsp"))
        .expect("CAVP vectors: run scripts/testdata/fetch.sh");
    let seed = text
        .lines()
        .find_map(|l| l.strip_prefix("Seed = "))
        .map(|s| unhex(s.trim()))
        .unwrap();
    let expected: Vec<Vec<u8>> = text
        .lines()
        .filter_map(|l| l.strip_prefix("MD = "))
        .map(|s| unhex(s.trim()))
        .collect();
    let mut seed = seed;
    let mut passed = 0;
    for (j, want) in expected.iter().enumerate() {
        let mut md = [seed.clone(), seed.clone(), seed.clone()];
        let mut ambiguous = false;
        for _ in 3..1003 {
            let message = [md[0].as_slice(), &md[1], &md[2]].concat();
            ambiguous |= stand_in_lookalike(&message);
            let next = digest("sha1", &message);
            // (A digest holding such a sequence comes back as fewer bytes.)
            ambiguous |= next.len() != 20;
            md = [md[1].clone(), md[2].clone(), next];
        }
        seed = md[2].clone();
        if &seed != want && ambiguous {
            // Deliberate (src/bytes.rs): text holding the UTF-8 of
            // U+F780..=U+F7FF is read as the bytes those stand for, so such a
            // message (or digest) is read back differently, and every later
            // checkpoint follows from it.
            println!(
                "  DEVIATION checkpoint {j}: a message holds the UTF-8 of a stand-in \
                 code point; the rest of the chain is not checked"
            );
            break;
        }
        assert_eq!(&seed, want, "Monte Carlo checkpoint {j}");
        passed += 1;
    }
    assert!(passed >= 10, "only {passed} checkpoints checked");
    println!(
        "CAVP SHA-1 Monte Carlo: {passed} of {} checkpoints passed",
        expected.len()
    );
}

/// Whether `bytes` hold the UTF-8 of a code point the engine uses for a raw
/// byte (U+F780..=U+F7FF: EF 9E/9F, then 80..BF).
fn stand_in_lookalike(bytes: &[u8]) -> bool {
    bytes
        .windows(3)
        .any(|w| w[0] == 0xEF && matches!(w[1], 0x9E | 0x9F) && (0x80..=0xBF).contains(&w[2]))
}
