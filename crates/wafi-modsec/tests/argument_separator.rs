//! SecArgumentSeparator, as ModSecurity v3.0.19 applies it: the arguments
//! of a query string and of a urlencoded body are split on the configured
//! byte, so a rule on `ARGS:name` sees an argument a `;`-separated request
//! carries. The value is one character after blanks and quotes are
//! dropped; anything else fails the load.

use wafi_modsec::ModSecurity;

fn waf(separator_line: &str) -> ModSecurity {
    ModSecurity::from_string(&format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n{separator_line}\n\
         SecRule ARGS:redirect \"@rx ^https?://\" \"id:1001,phase:2,deny,status:403\"\n"
    ))
    .unwrap()
}

fn status(waf: &ModSecurity, uri: &str, body: &[u8]) -> Option<u16> {
    let mut tx = waf.new_transaction();
    tx.process_uri(uri, "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/x-www-form-urlencoded")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    tx.intervention().map(|i| i.status)
}

#[test]
fn the_separator_splits_query_strings_and_bodies() {
    for line in [
        "SecArgumentSeparator ;",
        "SecArgumentSeparator \";\"",
        "SecArgumentSeparator \";\" ",
        "SecArgumentSeparator ';'",
        "SecArgumentSeparator ;\t",
        "SecArgumentSeparator ;\r",
    ] {
        let waf = waf(line);
        let uri = "/?a=1;redirect=https://example.org/";
        assert_eq!(status(&waf, uri, b""), Some(403), "{line:?} query");
        let body = b"a=1;redirect=https://example.org/";
        assert_eq!(status(&waf, "/", body), Some(403), "{line:?} body");
        // `&` is now part of a value, not a separator.
        let body = b"a=1&redirect=https://example.org/";
        assert_eq!(status(&waf, "/", body), None, "{line:?} &");
    }
}

#[test]
fn without_the_directive_arguments_split_on_ampersands() {
    let waf = waf("");
    assert_eq!(status(&waf, "/?a=1&redirect=https://x/", b""), Some(403));
    assert_eq!(status(&waf, "/?a=1;redirect=https://x/", b""), None);
}

#[test]
fn more_than_one_character_fails_the_load() {
    for line in [
        "SecArgumentSeparator ; # comment",
        "SecArgumentSeparator &&",
        "SecArgumentSeparator \"\"",
        "SecArgumentSeparator é",
    ] {
        let err = ModSecurity::from_string(line)
            .err()
            .unwrap_or_else(|| panic!("{line:?}"));
        assert!(
            err.to_string()
                .contains("Argument separator should be set to a single character."),
            "{line:?}: {err}"
        );
    }
}
