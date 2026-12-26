//! The DER certificate reader (wafi_core::x509, for ACME renewals and
//! client certificates): any input parses or fails without a panic, and a
//! parsed certificate answers every question.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(cert) = wafi_core::x509::parse(data) {
        let _ = cert.subject().len();
        let _ = cert.extension_oids().count();
        let _ = cert.dns_names();
        let _ = (cert.not_before, cert.not_after);
    }
});
