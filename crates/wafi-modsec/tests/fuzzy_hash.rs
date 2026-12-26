//! `@fuzzyHash`: a value whose ssdeep digest scores at least the threshold
//! against one in the file matches (ModSecurity v3's operator).

use wafi_modsec::ModSecurity;

/// A text long enough for a digest of many pieces.
fn text(variant: u32) -> String {
    (0..400)
        .map(|i| {
            format!(
                "line {i}: the quick brown fox {} jumps\n",
                i * 7 % 13 + variant * (i % 50 == 0) as u32
            )
        })
        .collect()
}

/// The rules that matched a POST of `body`.
fn post(waf: &ModSecurity, body: &str) -> Vec<String> {
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "text/plain").unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn a_similar_value_matches() {
    let dir = std::env::temp_dir().join(format!("wafi-fuzzy-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("ssdeep.txt");
    let digest = wafi_common::ssdeep::hash(text(0).as_bytes()).unwrap();
    std::fs::write(
        &list,
        format!("ssdeep,1.1--blocksize:hash:hash,filename\n{digest},\"known\"\n"),
    )
    .unwrap();
    let rules = format!(
        "SecRequestBodyAccess On\n\
         SecRule REQUEST_BODY \"@fuzzyHash {} 50\" \"id:1,phase:2,pass\"",
        list.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();
    assert_eq!(post(&waf, &text(0)), ["1"]);
    assert_eq!(post(&waf, &text(1)), ["1"]);
    assert!(post(&waf, &"unrelated content here\n".repeat(300)).is_empty());
    // A threshold that is no number, or no threshold, refuses the rules.
    for operand in [format!("{} x", list.display()), list.display().to_string()] {
        let rule = format!("SecRule REQUEST_BODY \"@fuzzyHash {operand}\" \"id:1\"");
        assert!(ModSecurity::from_string(&rule).is_err(), "{operand}");
    }
    let _ = std::fs::remove_dir_all(dir);
}
