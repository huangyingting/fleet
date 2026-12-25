//! The tokenizer against Hugging Face's `tokenizers` (0.23.2): the ids it
//! gave for 569 texts (CRS payloads, docs, random mixes of scripts, special
//! tokens, emoji, Indic conjuncts, control characters, one text over 512
//! tokens) are in tests/fixtures/tokenizer.json. Needs the model's
//! tokenizer.json (WAFI_TEST_GUARD_MODEL); skipped without.

use serde_json::Value;

#[test]
fn ids_match_hugging_face() {
    let Ok(dir) = std::env::var("WAFI_TEST_GUARD_MODEL") else {
        eprintln!("WAFI_TEST_GUARD_MODEL not set; skipping");
        return;
    };
    let tokenizer = wafi_guard::tokenizer::Tokenizer::from_file(
        &std::path::Path::new(&dir).join("tokenizer.json"),
    )
    .unwrap();
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tokenizer.json");
    let fixture: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = fixture["cases"].as_array().unwrap();
    assert!(cases.len() > 500);
    for case in cases {
        let text = case["text"].as_str().unwrap();
        let want: Vec<u32> = case["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|id| id.as_u64().unwrap() as u32)
            .collect();
        assert_eq!(tokenizer.encode(text), want, "{text:?}");
    }
    assert_eq!(tokenizer.token_id("[CLS]"), Some(1));
    assert_eq!(tokenizer.token_id("[SEP]"), Some(2));
    assert_eq!(tokenizer.token_id("no such token"), None);
}
