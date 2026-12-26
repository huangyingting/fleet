//! Every vector kernel of wafi-common (hexadecimal, Base64 both ways and
//! both alphabets, the search for `%` and `+` in percent-decoding and
//! forms, YAML's line splitting) gives what the plain code gives, at
//! every SIMD level this CPU has, over random lengths (around the 16-,
//! 32- and 64-byte blocks and the 256 bytes from which Base64 uses
//! AVX-512, up to 70 KB) and every alignment of the input (offsets 0 to
//! 63 into a 64-byte-aligned buffer).
//!
//! The level is chosen once per process (`WAFI_SIMD`), so the test runs
//! itself again at each level; each run writes a digest per case, and
//! the digests are compared with the portable run's.

use std::hash::{DefaultHasher, Hash, Hasher};

use wafi_common::{base64, hex, percent, simd, yaml};

/// A 64-byte-aligned buffer.
#[repr(align(64))]
struct Aligned([u8; 70_000 + 64]);

/// xorshift64*: the same inputs in every run.
fn next(state: &mut u64) -> u64 {
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

/// The cases: (length, offset, kind).
fn cases() -> Vec<(usize, usize, u8)> {
    let mut state = 0x9e37_79b9_7f4a_7c15;
    let mut out = Vec::new();
    for len in (0..=600).chain([1023, 1024, 1025, 4095, 4096, 4097, 65_535, 65_536, 69_999]) {
        for _ in 0..3 {
            let offset = (next(&mut state) % 64) as usize;
            let kind = (next(&mut state) % 6) as u8;
            out.push((len, offset, kind));
        }
    }
    out
}

/// The input of a case, at its offset in `buf`.
fn input(buf: &mut Aligned, (len, offset, kind): (usize, usize, u8), seed: u64) -> &[u8] {
    let mut state = seed | 1;
    let raw: Vec<u8> = (0..len).map(|_| next(&mut state) as u8).collect();
    let text: Vec<u8> = match kind {
        0 => raw,
        1 => hex::encode(&raw).into_bytes(),
        2 => base64::encode(&raw).into_bytes(),
        3 => base64::encode_url(&raw).into_bytes(),
        4 => raw
            .iter()
            .map(|b| b"%2541+=&ab\n\r: -_"[usize::from(b % 16)])
            .collect(),
        _ => {
            // A valid encoding with one byte changed.
            let mut t = base64::encode(&raw).into_bytes();
            if !t.is_empty() {
                let i = (next(&mut state) as usize) % t.len();
                t[i] = b"=%-_+/!A\xff"[(next(&mut state) % 9) as usize];
            }
            t
        }
    };
    let text = &text[..text.len().min(len)];
    buf.0[offset..offset + text.len()].copy_from_slice(text);
    &buf.0[offset..offset + text.len()]
}

/// A digest of everything the kernels give for `t`.
fn digest(t: &[u8]) -> u64 {
    let mut h = DefaultHasher::new();
    hex::encode(t).hash(&mut h);
    format!("{:?}", hex::decode(t)).hash(&mut h);
    base64::encode(t).hash(&mut h);
    base64::encode_url(t).hash(&mut h);
    format!("{:?}", base64::decode(t)).hash(&mut h);
    format!("{:?}", base64::decode_url(t)).hash(&mut h);
    percent::decode(t).hash(&mut h);
    percent::parse_form(t).hash(&mut h);
    let text = String::from_utf8_lossy(t);
    format!("{:?}", yaml::to_json(&text).map_err(|e| e.to_string())).hash(&mut h);
    h.finish()
}

/// This process's digests, one line per case, to the file in
/// `WAFI_SIMD_DIGESTS` (run by `every_kernel_agrees_with_the_plain_code`).
#[test]
fn digests_at_this_level() {
    let Some(path) = std::env::var_os("WAFI_SIMD_DIGESTS") else {
        return;
    };
    let mut buf = Box::new(Aligned([0; 70_064]));
    let lines: Vec<String> = cases()
        .into_iter()
        .enumerate()
        .map(|(i, case)| digest(input(&mut buf, case, i as u64)).to_string())
        .collect();
    std::fs::write(path, lines.join("\n")).unwrap();
}

#[test]
fn every_kernel_agrees_with_the_plain_code() {
    if std::env::var_os("WAFI_SIMD_DIGESTS").is_some() {
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let dir = std::env::temp_dir().join(format!("wafi-simd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut runs = Vec::new();
    for level in simd::supported() {
        let path = dir.join(level.name());
        let status = std::process::Command::new(&exe)
            .args(["--exact", "digests_at_this_level", "--test-threads=1"])
            .env("WAFI_SIMD", level.name())
            .env("WAFI_SIMD_DIGESTS", &path)
            .output()
            .unwrap();
        assert!(
            status.status.success(),
            "{}: {}",
            level.name(),
            String::from_utf8_lossy(&status.stderr)
        );
        runs.push((level.name(), std::fs::read_to_string(&path).unwrap()));
    }
    std::fs::remove_dir_all(&dir).unwrap();
    let (_, portable) = runs.last().expect("portable is always a level");
    let cases = cases();
    for (level, digests) in &runs {
        for (i, (a, b)) in digests.lines().zip(portable.lines()).enumerate() {
            assert_eq!(
                a, b,
                "{level}: case {i} (length, offset, kind {:?}) differs from the plain code",
                cases[i]
            );
        }
        assert_eq!(digests.lines().count(), cases.len(), "{level}");
    }
    eprintln!(
        "{} cases at {:?}",
        cases.len(),
        runs.iter().map(|r| r.0).collect::<Vec<_>>()
    );
}
