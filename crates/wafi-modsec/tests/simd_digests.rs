//! SHA-1 on the CPU's SHA instructions (x86-64 SHA extensions, Armv8
//! SHA1) gives what the portable rounds give, for every length around
//! the 64-byte blocks and their padding and inputs at every alignment, at
//! every SIMD level this CPU has (the kernel is chosen once per process,
//! so the test runs itself again at each level, `WAFI_SIMD`); MD5 the
//! same (it has one path, checked alongside).

use std::hash::{DefaultHasher, Hash, Hasher};

use wafi_modsec::transformations::{HexEncode, Md5, Sha1, Transformation, UrlDecode};

/// The cases: (length, offset into an aligned buffer).
fn cases() -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for len in (0..=300).chain([511, 512, 513, 1023, 1024, 4095, 4096, 65_536]) {
        out.push((len, len % 64));
        out.push((len, (len * 7 + 3) % 64));
    }
    out
}

/// The digests of a case, as rules see them (`t:urlDecode` makes the
/// bytes, then `t:sha1` or `t:md5`, then `t:hexEncode`).
fn digest((len, offset): (usize, usize)) -> u64 {
    let bytes: Vec<u8> = (0..offset + len).map(|i| (i * 131 + 17) as u8).collect();
    let escaped: String = bytes[offset..]
        .iter()
        .map(|b| format!("%{b:02x}"))
        .collect();
    let text = UrlDecode.transform(&escaped).into_owned();
    let mut h = DefaultHasher::new();
    HexEncode.transform(&Sha1.transform(&text)).hash(&mut h);
    HexEncode.transform(&Md5.transform(&text)).hash(&mut h);
    h.finish()
}

#[test]
fn digests_at_this_level() {
    let Some(path) = std::env::var_os("WAFI_DIGEST_OUT") else {
        return;
    };
    let lines: Vec<String> = cases().into_iter().map(|c| digest(c).to_string()).collect();
    std::fs::write(path, lines.join("\n")).unwrap();
}

#[test]
fn sha_instructions_agree_with_the_portable_rounds() {
    if std::env::var_os("WAFI_DIGEST_OUT").is_some() {
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let dir = std::env::temp_dir().join(format!("wafi-digests-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut runs = Vec::new();
    for level in wafi_common::simd::supported() {
        let path = dir.join(level.name());
        let status = std::process::Command::new(&exe)
            .args(["--exact", "digests_at_this_level", "--test-threads=1"])
            .env("WAFI_SIMD", level.name())
            .env("WAFI_DIGEST_OUT", &path)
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
    let (_, portable) = runs.last().unwrap();
    let cases = cases();
    for (level, digests) in &runs {
        assert_eq!(digests.lines().count(), cases.len(), "{level}");
        for (i, (a, b)) in digests.lines().zip(portable.lines()).enumerate() {
            assert_eq!(a, b, "{level}: (length, offset) {:?}", cases[i]);
        }
    }
}
