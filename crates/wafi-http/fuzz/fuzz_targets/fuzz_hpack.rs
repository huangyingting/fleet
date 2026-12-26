#![no_main]

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use wafi_http::h2::hpack::{
    Decoder, Encoder, HEADER_ENTRY_OVERHEAD, huffman_decode, huffman_encode, huffman_encoded_len,
};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 32_768 {
        return;
    }

    // 1. Direct Huffman decode fuzzing + round-trip Huffman encode->decode.
    let mut huf_out = Vec::new();
    let _ = huffman_decode(data, &mut huf_out);

    let mut enc_buf = Vec::new();
    huffman_encode(data, &mut enc_buf);
    assert_eq!(enc_buf.len(), huffman_encoded_len(data));
    let mut rt_out = Vec::new();
    huffman_decode(&enc_buf, &mut rt_out).expect("huffman_encode output must decode cleanly");
    assert_eq!(rt_out.as_slice(), data);

    // 2. Single-block HPACK decode with strict header list limit (bomb defense).
    const MAX_LIST: usize = 4096;
    let mut dec = Decoder::new();
    let mut headers: Vec<(Bytes, Bytes)> = Vec::new();
    if dec.decode(data, MAX_LIST, &mut headers).is_ok() {
        let total_size: usize = headers
            .iter()
            .map(|(k, v)| k.len() + v.len() + HEADER_ENTRY_OVERHEAD)
            .sum();
        assert!(
            total_size <= MAX_LIST,
            "HPACK decoded size {total_size} exceeded limit {MAX_LIST}"
        );
    }

    // 3. Multi-block stateful HPACK decoding (exercises dynamic table persistence & evictions).
    let mut multi_dec = Decoder::with_max_size(1024);
    let mut pos = 0usize;
    let mut blocks = 0usize;
    while pos < data.len() && blocks < 8 {
        let len = (data[pos] as usize) % 64;
        pos += 1;
        let end = (pos + len).min(data.len());
        headers.clear();
        if multi_dec.decode(&data[pos..end], MAX_LIST, &mut headers).is_err() {
            break;
        }
        let total_size: usize = headers
            .iter()
            .map(|(k, v)| k.len() + v.len() + HEADER_ENTRY_OVERHEAD)
            .sum();
        assert!(total_size <= MAX_LIST);
        pos = end;
        blocks += 1;
    }

    // 4. Arbitrary Header Encode -> Decode lossless round-trip (both Huffman on & off).
    let mut pairs: Vec<(&[u8], &[u8])> = Vec::new();
    let mut cur = 0usize;
    while cur + 2 <= data.len() && pairs.len() < 16 {
        let klen = (data[cur] as usize) % 32;
        let vlen = (data[cur + 1] as usize) % 64;
        cur += 2;
        if cur + klen + vlen > data.len() {
            break;
        }
        pairs.push((&data[cur..cur + klen], &data[cur + klen..cur + klen + vlen]));
        cur += klen + vlen;
    }
    if !pairs.is_empty() {
        for &huffman in &[true, false] {
            let mut enc = Encoder::with_max_size(512);
            enc.set_use_huffman(huffman);
            let mut block = Vec::new();
            enc.encode(pairs.iter().copied(), &mut block);
            let mut rt_dec = Decoder::with_max_size(512);
            let mut out = Vec::new();
            rt_dec
                .decode(&block, 1024 * 1024, &mut out)
                .expect("HPACK encoder output must decode cleanly");
            assert_eq!(out.len(), pairs.len());
            for ((ek, ev), (dk, dv)) in pairs.iter().zip(out.iter()) {
                assert_eq!(*ek, dk.as_ref());
                assert_eq!(*ev, dv.as_ref());
            }
        }
    }
});
