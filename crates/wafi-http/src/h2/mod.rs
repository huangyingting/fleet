//! Strict RFC 9113 HTTP/2 frame codec and RFC 7541 HPACK header compression.

#![forbid(unsafe_code)]

pub mod client;
pub mod frame;
pub mod hpack;
pub mod server;

/// Validates an HTTP/2 regular (non-pseudo) header name per RFC 9113 §8.2:
/// non-empty, strictly lowercase `tchar` (no uppercase, `:`, whitespace, CTL, or non-ASCII).
#[inline]
pub fn is_valid_regular_header_name(name: &[u8]) -> bool {
    crate::simd::is_valid_h2_header_name(name)
}

/// Validates an HTTP/2 header field value per RFC 9113 §8.2.1:
/// rejects NUL, CR, LF, other CTLs (except HTAB), DEL, and leading/trailing SP or HTAB.
#[inline]
pub fn is_valid_header_value(value: &[u8]) -> bool {
    if let (Some(&first), Some(&last)) = (value.first(), value.last())
        && (matches!(first, b' ' | b'\t') || matches!(last, b' ' | b'\t'))
    {
        return false;
    }
    crate::simd::find_ctl_or_crlf(value).is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h2_header_validation_helpers() {
        assert!(is_valid_regular_header_name(b"content-type"));
        assert!(is_valid_regular_header_name(b"x-custom_header.1"));
        assert!(!is_valid_regular_header_name(b""));
        assert!(!is_valid_regular_header_name(b"Content-Type"));
        assert!(!is_valid_regular_header_name(b":status"));
        assert!(!is_valid_regular_header_name(b"bad header"));

        assert!(is_valid_header_value(b""));
        assert!(is_valid_header_value(b"application/json; charset=utf-8"));
        assert!(is_valid_header_value(b"a\tb"));
        assert!(!is_valid_header_value(b" leading"));
        assert!(!is_valid_header_value(b"trailing "));
        assert!(!is_valid_header_value(b"\tleading"));
        assert!(!is_valid_header_value(b"trailing\t"));
        assert!(!is_valid_header_value(b"bad\r\nvalue"));
        assert!(!is_valid_header_value(b"bad\0value"));
        assert!(!is_valid_header_value(b"bad\x7fvalue"));
    }
}
