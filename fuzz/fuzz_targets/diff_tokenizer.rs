//! Differential: the guard's tokenizer against Hugging Face's
//! `tokenizers` 0.23.2, both on data/tokenizer-mini.json (the model's
//! tokenizer, its vocabulary cut to 3000 pieces): the same ids for any
//! text.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;

const JSON: &str = include_str!("../data/tokenizer-mini.json");

fn both() -> &'static (wafi_guard::tokenizer::Tokenizer, tokenizers::Tokenizer) {
    static BOTH: OnceLock<(wafi_guard::tokenizer::Tokenizer, tokenizers::Tokenizer)> =
        OnceLock::new();
    BOTH.get_or_init(|| {
        let ours =
            wafi_guard::tokenizer::Tokenizer::from_json(&serde_json::from_str(JSON).unwrap())
                .unwrap();
        let mut theirs: tokenizers::Tokenizer = JSON.parse().unwrap();
        theirs.with_truncation(None).unwrap();
        (ours, theirs)
    })
}

fuzz_target!(
    // Loaded before the first input (and its timeout).
    init: {
        both();
    },
    |data: &[u8]| {
    let Some(text) = wafi_fuzz::text(data) else {
        return;
    };
    let (ours, theirs) = both();
    let want = theirs.encode(text, false).unwrap();
    assert_eq!(ours.encode(text), want.get_ids(), "{text:?}");
});
