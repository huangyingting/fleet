//! Detection operators (@detectSQLi, @detectXSS).
//!
//! These use our pure Rust libinjection implementation, on the request's
//! bytes as they came: a byte that is not UTF-8 (`%a0`) reaches the engine
//! as a stand-in character (`crate::bytes`), several bytes long, which
//! libinjection would read as other bytes than a C build does (and so miss
//! `1%a0OR%a01=1`, where 0xA0 is a separator).

use super::traits::{Operator, OperatorResult};
use crate::libinjection;

/// SQL injection detection operator (@detectSQLi).
pub struct DetectSqliOperator;

impl Operator for DetectSqliOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let bytes = crate::bytes::request_bytes(value);
        let result = libinjection::sqli::detect_sqli_bytes(&bytes);
        if result.is_injection {
            OperatorResult::matched(result.fingerprint.unwrap_or_default())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "detectSQLi"
    }
}

/// XSS detection operator (@detectXSS).
pub struct DetectXssOperator;

impl Operator for DetectXssOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        // libinjection has no XSS fingerprint; ModSecurity reports the whole
        // input as the match (`detect_xss.cc` stores it as TX.0).
        if libinjection::xss::is_xss_bytes(&crate::bytes::request_bytes(value)) {
            OperatorResult::matched(value.to_string())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "detectXSS"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every byte 0x80–0xFF between SQL or HTML words, as the engine carries
    /// it (a stand-in when it is no UTF-8), against libinjection 4.0.3 in C
    /// (test-suites' oracle, `lij_oracle_403`): only 0xA0 separates SQL
    /// words, with these fingerprints, and no such byte makes these XSS.
    #[test]
    fn bytes_above_ascii_read_as_the_c_library_reads_them() {
        let sqli = [
            (&b"1\x00OR\x001=1"[..], "1&1"),
            (b"x'\x00or\x00'1'='1", "s&sos"),
            (b"1\x00UNION\x00SELECT\x001", "1UE1"),
        ];
        let xss = [
            &b"<a\x00href=javascript:alert(1)>"[..],
            b"<img\x00src=x\x00onerror=alert(1)>",
        ];
        let with = |template: &[u8], byte: u8| {
            let bytes: Vec<u8> = template
                .iter()
                .map(|&b| if b == 0 { byte } else { b })
                .collect();
            crate::bytes::text(&bytes)
        };
        for byte in 0x80..=0xffu8 {
            for (template, fingerprint) in sqli {
                let result = DetectSqliOperator.execute(&with(template, byte));
                let want = (byte == 0xa0).then_some(fingerprint);
                assert_eq!(
                    result
                        .matched
                        .then(|| result.matched_value.clone().unwrap_or_default()),
                    want.map(str::to_string),
                    "{byte:#x} in {}",
                    String::from_utf8_lossy(template)
                );
            }
            for template in xss {
                assert!(!DetectXssOperator.execute(&with(template, byte)).matched);
            }
        }
    }
}
