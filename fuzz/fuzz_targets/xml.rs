//! The WAF's XML body reader (wafi_modsec::xml): any input reads to the
//! end or an error, without a panic, each event taking input forward;
//! every attribute's value normalises or fails cleanly.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_modsec::xml::{Event, Reader};

fuzz_target!(|data: &[u8]| {
    let mut reader = Reader::new(data);
    // Every event but the last consumes at least one byte.
    for _ in 0..=data.len() + 1 {
        match reader.next_event() {
            Ok(Event::Eof) | Err(_) => return,
            Ok(Event::Start(tag)) => {
                let _ = (tag.name(), tag.local_name());
                for attribute in tag.attributes() {
                    match attribute {
                        Ok(a) => {
                            let _ = a.normalized_value();
                        }
                        Err(_) => break,
                    }
                }
            }
            Ok(_) => {}
        }
        assert!(reader.depth() <= data.len());
    }
    panic!("the reader did not advance");
});
