//! Path prefixes compared the way upstreams will see the path.

/// Whether `raw_path` is one of `prefixes` or below one. Compared normalized
/// (decoded, dot segments resolved) on segment boundaries, so
/// `/public/../admin` is not under `/public`; paths with `;` (parameters some
/// servers strip, as in `/public/..;/admin`) are under none.
pub fn under_any(prefixes: &[String], raw_path: &str) -> bool {
    if prefixes.is_empty()
        || raw_path.contains(';')
        || raw_path
            .as_bytes()
            .windows(3)
            .any(|w| w.eq_ignore_ascii_case(b"%3b"))
    {
        return false;
    }
    let path = crate::security::policy::normalize_path(raw_path);
    prefixes.iter().any(|p| {
        let p = p.trim_end_matches('/');
        path == p
            || path
                .strip_prefix(p)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_follow_normalized_paths() {
        let prefixes = vec!["/public/".to_string(), "/healthz".to_string()];
        assert!(under_any(&prefixes, "/public/logo.png"));
        assert!(under_any(&prefixes, "/public"));
        assert!(under_any(&prefixes, "/healthz"));
        assert!(!under_any(&prefixes, "/healthzx"));
        assert!(!under_any(&prefixes, "/publicity"));
        assert!(!under_any(&prefixes, "/public/../admin"));
        assert!(!under_any(&prefixes, "/public/%2e%2e/admin"));
        assert!(!under_any(&prefixes, "/public/..%2Fadmin"));
        assert!(!under_any(&prefixes, "/public\\..\\admin"));
        assert!(!under_any(&prefixes, "/public/..;/admin"));
        assert!(!under_any(&prefixes, "/public/..%3b/admin"));
        assert!(!under_any(&prefixes, "/public/%3B/admin"));
        assert!(!under_any(&prefixes, "/admin"));
        assert!(!under_any(&[], "/public"));
    }
}
