//! Uploaded files written to disk (`SecUploadDir`, `SecUploadKeepFiles`,
//! `SecTmpSaveUploadedFiles`, `SecUploadFileLimit`, `SecUploadFileMode`),
//! `FILES_TMPNAMES` and `FILES_TMP_CONTENT`, and `@inspectFile`.

use std::path::PathBuf;

use wafi_modsec::ModSecurity;

/// A directory of this test's own, empty.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wafi-uploads-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const BODY: &str = "--b\r\nContent-Disposition: form-data; name=\"a\"; filename=\"../../etc/x.php\"\r\n\r\n<?php evil(); ?>\r\n--b\r\nContent-Disposition: form-data; name=\"c\"; filename=\"c.txt\"\r\n\r\nsecond\r\n--b--\r\n";

/// A multipart POST of [`BODY`]; `check` sees the transaction before it
/// goes; the rules that matched.
fn upload(rules: &str, check: impl FnOnce(&wafi_modsec::Transaction)) -> Vec<String> {
    let waf = ModSecurity::from_string(rules).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/up", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "multipart/form-data; boundary=b")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(BODY.as_bytes()).unwrap();
    tx.process_request_body().unwrap();
    check(&tx);
    tx.matched_rules().to_vec()
}

fn files_in(dir: &PathBuf) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    files
}

#[test]
fn saved_uploads_are_inspected_then_removed() {
    let dir = scratch("saved");
    let rules = format!(
        r#"SecRuleEngine On
SecRequestBodyAccess On
SecTmpSaveUploadedFiles On
SecUploadDir {}
SecRule &FILES_TMPNAMES "@eq 2" "id:1,phase:2,pass"
SecRule FILES_TMP_CONTENT:a "@contains evil()" "id:2,phase:2,pass"
SecRule FILES_TMPNAMES "@contains ../" "id:3,phase:2,pass""#,
        dir.display()
    );
    let hits = upload(&rules, |_| {
        let files = files_in(&dir);
        assert_eq!(files.len(), 2);
        // The engine's name, nothing of the client's.
        for file in &files {
            let name = file.file_name().unwrap().to_string_lossy().into_owned();
            assert!(name.contains("-file-") && !name.contains("php"), "{name}");
        }
        let contents: Vec<String> = files
            .iter()
            .map(|f| std::fs::read_to_string(f).unwrap())
            .collect();
        assert!(contents.contains(&"<?php evil(); ?>".to_string()));
    });
    assert_eq!(hits, ["1", "2"]);
    // Gone with the transaction.
    assert!(files_in(&dir).is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn kept_uploads_stay_with_their_mode() {
    let dir = scratch("kept");
    let rules = format!(
        "SecRequestBodyAccess On\nSecUploadKeepFiles On\nSecUploadDir {}\nSecUploadFileMode 0640",
        dir.display()
    );
    upload(&rules, |_| {});
    let files = files_in(&dir);
    assert_eq!(files.len(), 2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in &files {
            assert_eq!(
                std::fs::metadata(file).unwrap().permissions().mode() & 0o7777,
                0o640
            );
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn the_file_limit_is_an_error() {
    let dir = scratch("limit");
    let rules = format!(
        r#"SecRuleEngine On
SecRequestBodyAccess On
SecTmpSaveUploadedFiles On
SecUploadDir {}
SecUploadFileLimit 1
SecRule MULTIPART_FILE_LIMIT_EXCEEDED "@eq 1" "id:1,phase:2,pass"
SecRule REQBODY_ERROR "@eq 1" "id:2,phase:2,pass"
SecRule &FILES_TMPNAMES "@eq 1" "id:3,phase:2,pass""#,
        dir.display()
    );
    assert_eq!(
        upload(&rules, |_| assert_eq!(files_in(&dir).len(), 1)),
        ["1", "2", "3"]
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn without_the_directives_nothing_is_written() {
    let rules = r#"SecRequestBodyAccess On
SecRule &FILES_TMPNAMES "@eq 0" "id:1,phase:2,pass""#;
    assert_eq!(upload(rules, |_| {}), ["1"]);
    assert!(ModSecurity::from_string("SecUploadFileMode 0689").is_err());
}

#[cfg(unix)]
#[test]
fn inspect_file_asks_the_program() {
    // /bin/echo prints its argument: one starting with 1 is approved.
    let rules = r#"SecRuleEngine On
SecRule ARGS:v "@inspectFile /bin/echo" "id:1,phase:1,pass""#;
    let run = |query: &str| {
        let waf = ModSecurity::from_string(rules).unwrap();
        let mut tx = waf.new_transaction();
        tx.process_uri(&format!("/?v={query}"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.matched_rules().to_vec()
    };
    assert!(run("1-clean").is_empty());
    assert_eq!(run("0-infected"), ["1"]);
    // A NUL byte cannot be passed whole: not approved.
    assert_eq!(run("1%00x"), ["1"]);
    // A program that is not there, and a Lua approver, are refused at load.
    assert!(
        ModSecurity::from_string(r#"SecRule ARGS "@inspectFile /nonexistent/scan" "id:1""#)
            .is_err()
    );
    assert!(ModSecurity::from_string(r#"SecRule ARGS "@inspectFile /tmp/x.lua" "id:1""#).is_err());
}
