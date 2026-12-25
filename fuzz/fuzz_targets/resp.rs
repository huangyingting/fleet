//! RESP2 replies as a Redis connection reads them (wafi-core's
//! `redis::read_replies`: the buffer, its compaction, replies resumed
//! across reads). Input: a byte choosing how many replies to read (1 to
//! 4), one choosing the size of the reads, then the stream. No panic;
//! what is read stays within the limits (nesting 8, arrays 2^20 items,
//! bulk strings 64 MiB) and, written again the shortest way, reads back
//! the same and is no longer than what was read.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_fuzz::{Chunks, block_on, depth, encode};

fuzz_target!(|data: &[u8]| {
    let [count, chunk, stream @ ..] = data else {
        return;
    };
    let count = usize::from(count % 4 + 1);
    let chunk = usize::from(*chunk).max(1);
    let Ok(replies) = block_on(wafi_core::redis::read_replies(
        Chunks {
            data: stream,
            chunk,
        },
        count,
    )) else {
        return;
    };
    assert_eq!(replies.len(), count);
    let mut again = Vec::new();
    for reply in &replies {
        assert!(depth(reply) <= 9, "nested past the limit");
        encode(reply, &mut again);
    }
    assert!(
        again.len() <= stream.len(),
        "{} bytes from {}",
        again.len(),
        stream.len()
    );
    let read = block_on(wafi_core::redis::read_replies(
        Chunks {
            data: &again,
            chunk: 7,
        },
        count,
    ));
    assert_eq!(read.ok().as_ref(), Some(&replies), "not read back the same");
});
