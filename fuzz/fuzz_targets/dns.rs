//! DNS answers as a lookup reads them (wafi-core's `dns::parse_answer`),
//! asked the question the message holds (so the answer's records are
//! read) or another. No panic; names end with their dot and stay within
//! the bound (1024 characters and a label); a TXT record's text is no
//! longer than the message.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_core::dns::{self, Data};

fuzz_target!(|msg: &[u8]| {
    let id = msg.get(..2).map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
    let (name, kind) = wafi_fuzz::question(msg).unwrap_or(("example.com".into(), dns::A));
    for kind in [kind, dns::A, dns::TXT] {
        let Ok((_, rcode, records)) = dns::parse_answer(msg, id, &name, kind) else {
            continue;
        };
        assert!(rcode < 16);
        for record in records {
            match record {
                Data::Name(n) => assert!(n.ends_with('.') && n.len() <= 1024 + 63 * 4 + 1, "{n:?}"),
                Data::Txt(t) => assert!(t.len() <= msg.len()),
                _ => {}
            }
        }
    }
});
