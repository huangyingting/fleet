//! `@validateSchema` with a JSON Schema file (Coraza's operator): a value
//! that is not a document the schema accepts matches.

use wafi_modsec::ModSecurity;

/// A schema file of this test's own.
fn schema_file(name: &str, schema: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("wafi-schema-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("schema.json");
    std::fs::write(&path, schema).unwrap();
    path
}

/// The rules that matched a JSON POST of `body`.
fn post(waf: &ModSecurity, body: &str) -> Vec<String> {
    let mut tx = waf.new_transaction();
    tx.process_uri("/api", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/json")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn a_body_the_schema_refuses_matches() {
    let path = schema_file(
        "body",
        r#"{"type": "object", "properties": {"age": {"type": "integer", "minimum": 0}},
            "required": ["age"], "additionalProperties": false}"#,
    );
    let rules = format!(
        "SecRequestBodyAccess On\n\
         SecRule REQUEST_BODY \"@validateSchema {}\" \"id:1,phase:2,pass\"",
        path.display()
    );
    let waf = ModSecurity::from_string(&rules).unwrap();
    assert!(post(&waf, r#"{"age": 30}"#).is_empty());
    assert_eq!(post(&waf, r#"{"age": -1}"#), ["1"]);
    assert_eq!(post(&waf, r#"{"age": 30, "admin": true}"#), ["1"]);
    assert_eq!(post(&waf, r#"{"age": "30"}"#), ["1"]);
    // Not JSON, and a repeated name (which one counts depends on the backend).
    assert_eq!(post(&waf, r#"{"age": 30"#), ["1"]);
    assert_eq!(post(&waf, r#"{"age": -1, "age": 30}"#), ["1"]);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

#[test]
fn a_schema_that_does_not_load_refuses_the_rules() {
    let missing = "SecRule REQUEST_BODY \"@validateSchema /nonexistent/schema.json\" \"id:1\"";
    assert!(ModSecurity::from_string(missing).is_err());
    let path = schema_file("bad", r#"{"type": "#);
    let rules = format!(
        "SecRule REQUEST_BODY \"@validateSchema {}\" \"id:1\"",
        path.display()
    );
    assert!(ModSecurity::from_string(&rules).is_err());
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
