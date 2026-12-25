//! The guard's tokenizer (wafi-guard's `tokenizer::Tokenizer`, the
//! DeBERTa-v3 SentencePiece unigram with its normalizer) on any text, as
//! prompts reach it. The model's tokenizer.json with its vocabulary cut
//! to 3000 pieces (data/tokenizer-mini.json: the normalizer, its
//! precompiled character map and the pre-tokenizer whole). No panic, no
//! hang; ids within the vocabulary.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use wafi_guard::tokenizer::Tokenizer;

pub fn tokenizer() -> &'static Tokenizer {
    static T: OnceLock<Tokenizer> = OnceLock::new();
    T.get_or_init(|| {
        let json = serde_json::from_str(include_str!("../data/tokenizer-mini.json")).unwrap();
        Tokenizer::from_json(&json).unwrap()
    })
}

fuzz_target!(
    // Loaded before the first input (and its timeout).
    init: {
        tokenizer();
    },
    |data: &[u8]| {
    let Some(text) = wafi_fuzz::text(data) else {
        return;
    };
    for id in tokenizer().encode(text) {
        assert!(id < 3000, "{id}");
    }
});
