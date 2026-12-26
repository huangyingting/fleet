//! The tar reader (wafi_common::tar, for CRS releases): any input reads
//! to the end or an error without a panic, an entry's data is never more
//! than its size, and an archive never yields more entries than it has
//! blocks.
#![no_main]

use std::io::Read;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut archive = wafi_common::tar::Archive::new(data);
    let mut entries = 0;
    while let Ok(Some(entry)) = archive.next_entry() {
        entries += 1;
        assert!(entries <= data.len() / 512);
        let mut read = Vec::new();
        if archive.data().take(1 << 20).read_to_end(&mut read).is_ok() {
            assert!(read.len() as u64 <= entry.size);
        }
    }
});
