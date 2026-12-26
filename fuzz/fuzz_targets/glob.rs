//! Glob patterns (wafi-common's `glob::matches`, ModSecurity's `Include`
//! patterns): a pattern and a name, split at a NUL. No panic, no hang
//! (matching backtracks only to the last `*`); an escaped name matches
//! itself.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_common::glob;

fuzz_target!(|data: &[u8]| {
    let (pattern, name) = wafi_fuzz::split(data, 0);
    let (Some(pattern), Some(name)) = (wafi_fuzz::text(pattern), wafi_fuzz::text(name)) else {
        return;
    };
    let _ = glob::matches(pattern, name);
    assert_eq!(
        glob::matches(&glob::escape(name), name),
        Ok(true),
        "{name:?}"
    );
});
