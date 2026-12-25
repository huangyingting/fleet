#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_http::h1::parse::{ChunkDecoder, ChunkStep};

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Done { out: Vec<u8>, consumed: usize },
    NeedMore { out: Vec<u8>, consumed: usize },
    Err,
}

fn run_whole(input: &[u8]) -> Outcome {
    let mut dec = ChunkDecoder::new();
    let mut out = Vec::new();
    let mut off = 0usize;
    loop {
        match dec.decode(&input[off..]) {
            Ok(ChunkStep::NeedMore) => return Outcome::NeedMore { out, consumed: off },
            Ok(ChunkStep::Data {
                start,
                end,
                consumed,
            }) => {
                assert!(start <= end && end <= input.len() - off);
                assert!(consumed <= input.len() - off);
                assert!(consumed > 0 || end > start, "stalled ChunkDecoder");
                out.extend_from_slice(&input[off + start..off + end]);
                off += consumed;
            }
            Ok(ChunkStep::Done { consumed }) => {
                assert!(consumed <= input.len() - off);
                off += consumed;
                assert!(dec.is_done());
                return Outcome::Done { out, consumed: off };
            }
            Err(_) => return Outcome::Err,
        }
    }
}

fn run_split(input: &[u8], step: usize) -> Outcome {
    let mut dec = ChunkDecoder::new();
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let mut total_consumed = 0usize;
    let mut pos = 0usize;

    while pos < input.len() {
        let take = step.max(1).min(input.len() - pos);
        buf.extend_from_slice(&input[pos..pos + take]);
        pos += take;

        loop {
            match dec.decode(&buf) {
                Ok(ChunkStep::NeedMore) => break,
                Ok(ChunkStep::Data {
                    start,
                    end,
                    consumed,
                }) => {
                    assert!(start <= end && end <= buf.len());
                    assert!(consumed <= buf.len());
                    assert!(consumed > 0 || end > start, "stalled split ChunkDecoder");
                    out.extend_from_slice(&buf[start..end]);
                    buf.drain(..consumed);
                    total_consumed += consumed;
                }
                Ok(ChunkStep::Done { consumed }) => {
                    assert!(consumed <= buf.len());
                    buf.drain(..consumed);
                    total_consumed += consumed;
                    assert!(dec.is_done());
                    return Outcome::Done {
                        out,
                        consumed: total_consumed,
                    };
                }
                Err(_) => return Outcome::Err,
            }
        }
    }

    Outcome::NeedMore {
        out,
        consumed: total_consumed,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 32_768 {
        return;
    }
    let split = ((data[0] as usize) % 13) + 1;
    let payload = &data[1..];

    let whole = run_whole(payload);
    let split_1 = run_split(payload, 1);
    let split_n = run_split(payload, split);

    // Every TCP packetization boundary MUST agree on Done vs Err and exact payload + consumed bytes!
    match (&whole, &split_1) {
        (Outcome::Done { out: a, consumed: ca }, Outcome::Done { out: b, consumed: cb }) => {
            assert_eq!(a, b);
            assert_eq!(ca, cb);
        }
        (Outcome::Err, Outcome::Err) => {}
        (Outcome::NeedMore { out: a, .. }, Outcome::NeedMore { out: b, .. }) => {
            assert_eq!(a, b);
        }
        _ => panic!("chunked whole vs 1-byte split diverged: whole={whole:?}, split_1={split_1:?}"),
    }
    match (&whole, &split_n) {
        (Outcome::Done { out: a, consumed: ca }, Outcome::Done { out: b, consumed: cb }) => {
            assert_eq!(a, b);
            assert_eq!(ca, cb);
        }
        (Outcome::Err, Outcome::Err) => {}
        (Outcome::NeedMore { out: a, .. }, Outcome::NeedMore { out: b, .. }) => {
            assert_eq!(a, b);
        }
        _ => panic!("chunked whole vs {split}-byte split diverged: whole={whole:?}, split_n={split_n:?}"),
    }
});
