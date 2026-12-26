//! Small helpers used by every binary.

use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;

pub fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or_default()
}

/// Read a secret file and trim surrounding whitespace.
pub fn read_secret(path: &Path) -> anyhow::Result<String> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading secret {}", path.display()))?;
    let value = raw.trim().to_string();
    anyhow::ensure!(!value.is_empty(), "secret {} is empty", path.display());
    Ok(value)
}

/// Extract the token from an `Authorization: Bearer <token>` header value,
/// matching the auth scheme case-insensitively per RFC 9110 §11.1.
pub fn bearer_token(header: &str) -> Option<&str> {
    let trimmed = header.trim_start_matches([' ', '\t']);
    let (scheme, rest) = trimmed.split_once([' ', '\t'])?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim_matches([' ', '\t']);
    (!token.is_empty()).then_some(token)
}

/// Constant-time check of an `Authorization: Bearer <token>` header value.
/// An empty expected token always fails closed so unset secrets never match.
pub fn bearer_matches(header: Option<&str>, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let Some(token) = header.and_then(bearer_token) else {
        return false;
    };
    ct_eq(token.as_bytes(), expected.as_bytes())
}

/// Whether two secrets are equal, in a time that depends only on their
/// lengths (not on where they differ). They are compared 32 bytes at a
/// time (which the compiler turns into vector instructions), then eight,
/// then one; the accumulated difference passes through `black_box` after
/// each step, so the compiler cannot stop at the first one.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let word = |x: &[u8; 8], y: &[u8; 8]| u64::from_ne_bytes(*x) ^ u64::from_ne_bytes(*y);
    let ((a_blocks, a), (b_blocks, b)) = (a.as_chunks::<32>(), b.as_chunks::<32>());
    let mut difference = 0u64;
    for (x, y) in a_blocks.iter().zip(b_blocks) {
        let (x, y) = (x.as_chunks::<8>().0, y.as_chunks::<8>().0);
        let block = x.iter().zip(y).fold(0, |d, (x, y)| d | word(x, y));
        difference = std::hint::black_box(difference | block);
    }
    let ((a_words, a_rest), (b_words, b_rest)) = (a.as_chunks::<8>(), b.as_chunks::<8>());
    for (x, y) in a_words.iter().zip(b_words) {
        difference = std::hint::black_box(difference | word(x, y));
    }
    for (x, y) in a_rest.iter().zip(b_rest) {
        difference = std::hint::black_box(difference | u64::from(x ^ y));
    }
    std::hint::black_box(difference) == 0
}

/// Durably replace `path` with `contents` (write temp, fsync, rename).
pub fn atomic_write(path: &Path, contents: &[u8], mode: u32) -> anyhow::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("state")
    ));
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("creating {}", tmp.display()))?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    if let Ok(dir_handle) = std::fs::File::open(dir) {
        let _ = dir_handle.sync_all();
    }
    Ok(())
}

/// Initialise `tracing` with JSON output when `WAFI_LOG_FORMAT=json`.
pub fn init_logging() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if std::env::var("WAFI_LOG_FORMAT").as_deref() == Ok("json") {
        builder.json().flatten_event(true).init();
    } else {
        builder.init();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_requires_exact_token() {
        assert!(bearer_matches(Some("Bearer abc"), "abc"));
        assert!(bearer_matches(Some("bearer abc"), "abc"));
        assert!(bearer_matches(Some("BEARER abc"), "abc"));
        assert!(bearer_matches(Some("bEaReR\tabc"), "abc"));
        assert_eq!(bearer_token("BEARER  tok "), Some("tok"));
        assert_eq!(bearer_token("Bearer   "), None);
        assert_eq!(bearer_token("Basic abc"), None);
        assert!(!bearer_matches(Some("Bearer abcd"), "abc"));
        assert!(!bearer_matches(Some("abc"), "abc"));
        assert!(!bearer_matches(None, "abc"));
        assert!(!bearer_matches(Some("Bearer "), ""));
        assert!(!bearer_matches(Some("Bearer admin"), ""));
    }

    #[test]
    fn ct_eq_compares_every_byte() {
        let a: Vec<u8> = (0..=100).collect();
        for len in 0..=a.len() {
            assert!(ct_eq(&a[..len], &a[..len]));
            for i in 0..len {
                let mut b = a[..len].to_vec();
                b[i] ^= 0x80;
                assert!(!ct_eq(&a[..len], &b), "{len} {i}");
            }
        }
        assert!(!ct_eq(b"abc", b"abcd"));
    }

    #[test]
    fn atomic_write_replaces_file() {
        let dir = std::env::temp_dir().join(format!("wafi-common-{}", std::process::id()));
        let path = dir.join("state.json");
        atomic_write(&path, b"one", 0o600).unwrap();
        atomic_write(&path, b"two", 0o600).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "two");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
