//! YAML 1.2 points where `wafi_common::yaml` read documents otherwise
//! than the specification (and serde_yaml/libyaml) do, found by
//! tools/compare's differential tests and reported 2026-12-25 (the
//! report: ~/wafi-work/reports/test-hardening.md) and fixed the same
//! day. Each test is the regression test for one. The last two were found
//! by the long fuzzing campaign.

use serde_json::json;
use wafi_common::yaml::to_json;

fn read(text: &str) -> serde_json::Value {
    to_json(text).unwrap_or_else(|e| panic!("{text:?}: {e}"))
}

/// Only space and tab are white space around a plain scalar (YAML's
/// s-white): a no-break space or an em space is part of the value.
#[test]
fn unicode_spaces_are_content() {
    assert_eq!(read("a: \u{a0}b\n"), json!({"a": "\u{a0}b"}));
    assert_eq!(read("a: b\u{a0}\n"), json!({"a": "b\u{a0}"}));
    assert_eq!(read("a: \u{2003}b\n"), json!({"a": "\u{2003}b"}));
    assert_eq!(read("\u{a0}\n"), json!("\u{a0}"));
}

/// A line of a block scalar holding only spaces past the content's
/// indentation is content.
#[test]
fn block_scalar_lines_of_spaces_are_content() {
    assert_eq!(read("k: |-\n  a\n    \n"), json!({"k": "a\n  "}));
    assert_eq!(read("k: |\n  a\n   \n"), json!({"k": "a\n \n"}));
}

/// Keep chomping keeps the final line breaks there are, no more.
#[test]
fn keep_chomping_adds_nothing() {
    assert_eq!(read("k: |+\n  a\n\n"), json!({"k": "a\n\n"}));
    assert_eq!(read("- |+\n  a\n\n"), json!(["a\n\n"]));
    assert_eq!(read("|+\n a\n\n"), json!("a\n\n"));
}

/// In a double-quoted scalar, an escaped line break then an empty
/// line is a line feed.
#[test]
fn escaped_break_then_empty_line() {
    assert_eq!(read("k: \"a\\\n\n b\"\n"), json!({"k": "a\nb"}));
    assert_eq!(read("k: \"a\\\n b\"\n"), json!({"k": "ab"}));
}

/// Plain scalars keep the spaces inside a line, in flow collections
/// too.
#[test]
fn flow_plain_scalars_keep_inner_spaces() {
    assert_eq!(read("k: [a  b]\n"), json!({"k": ["a  b"]}));
    assert_eq!(read("k: {x: a  b}\n"), json!({"k": {"x": "a  b"}}));
    assert_eq!(read("k: [a\tb]\n"), json!({"k": ["a\tb"]}));
}

/// A lone CR is a line break (b-char).
#[test]
fn lone_cr_breaks_lines() {
    assert_eq!(read("# c\ra: 1\n"), json!({"a": 1}));
    assert_eq!(read("a: 1\rb: 2\r"), json!({"a": 1, "b": 2}));
}

/// A plain scalar ends at a comment: a line after it does not
/// continue it.
#[test]
fn comment_ends_a_plain_scalar() {
    assert!(to_json("a: b # c\n  d\n").is_err());
    assert!(to_json("x # c\n  y\n").is_err());
}

/// A tab after the indentation is content in a block scalar, and
/// separation on a plain scalar's next line.
#[test]
fn tabs_after_indentation() {
    assert_eq!(read("k: |\n  a\n  \tb\n"), json!({"k": "a\n\tb\n"}));
    assert_eq!(read("k: |\n  a\n   \tb\n"), json!({"k": "a\n \tb\n"}));
    assert_eq!(read("k: a\n  \tb\n"), json!({"k": "a b"}));
}

/// Hex escapes are hex digits only (no sign).
#[test]
fn hex_escapes_take_no_sign() {
    for text in ["k: \"\\x+4\"\n", "k: \"\\u+041\"\n", "k: \"\\U+0000041\"\n"] {
        assert!(to_json(text).is_err(), "{text:?}");
    }
}

/// A standard tag on an empty node in a flow collection tags an
/// empty value; an anchor alone leaves it null.
#[test]
fn tagged_empty_nodes_in_flow() {
    assert!(to_json("k: {!!null : 1}\n").map_or(true, |v| v["k"].get("!!null").is_none()));
    assert_eq!(read("k: [!!str , a]\n"), json!({"k": ["", "a"]}));
    assert_eq!(read("k: [&a ]\n"), json!({"k": [null]}));
    assert_eq!(read("k: [&a , *a]\n"), json!({"k": [null, null]}));
}

/// A block scalar ending the document without a line break keeps none
/// (b-chomped-last: a line break, or the end of the input).
#[test]
fn block_scalar_at_the_end_without_a_line_break() {
    assert_eq!(read("a: |\n  x"), json!({"a": "x"}));
    assert_eq!(read("a: >\n  x"), json!({"a": "x"}));
    assert_eq!(read("a: |+\n  x"), json!({"a": "x"}));
    assert_eq!(read("- |\n  x"), json!(["x"]));
    assert_eq!(read("|\n x"), json!("x"));
    assert_eq!(read("a: |\n  x\n"), json!({"a": "x\n"}));
    // (A last line of spaces is an empty line: yaml-test-suite JEF9.)
    assert_eq!(read("a: |+\n  x\n  "), json!({"a": "x\n\n"}));
}

/// A node has at most one anchor and one tag; what follows them is no
/// plain scalar (`&` starts none).
#[test]
fn a_second_anchor_is_refused() {
    assert!(to_json("a: &x &y\n").is_err());
    assert!(to_json("a: &- &b c\n").is_err());
    assert!(to_json("a: !!str !!int 1\n").is_err());
    assert!(to_json("[&x &y a]").is_err());
}

/// Flow collections nest 128 deep, as compact block ones do (they took
/// two levels fewer), so a document read from block YAML reads back when
/// written as JSON, which is YAML flow.
#[test]
fn flow_nests_as_deep_as_block() {
    let compact = |n: usize| format!("{}x\n", "- ".repeat(n));
    let sequences = |n: usize| format!("{}x{}\n", "[".repeat(n), "]".repeat(n));
    let mappings = |n: usize| format!("{}x: 1{}\n", "{a: ".repeat(n - 1) + "{", "}".repeat(n));
    for (n, ok) in [(128, true), (129, false)] {
        for doc in [compact(n), sequences(n), mappings(n)] {
            assert_eq!(to_json(&doc).is_ok(), ok, "{n} levels: {}", &doc[..12]);
        }
        let under_key = (
            format!("k:\n  {}", compact(n - 1)),
            format!("k: {}", sequences(n - 1)),
        );
        assert_eq!(to_json(&under_key.0).is_ok(), ok);
        assert_eq!(to_json(&under_key.1).is_ok(), ok);
    }
    // The deepest block document, its scalar on a line of its own.
    let block: String = (0..127).map(|i| format!("{}-\n", "  ".repeat(i))).collect();
    let value = to_json(&format!("{block}{}x\n", "  ".repeat(127))).unwrap();
    assert_eq!(to_json(&value.to_string()).unwrap(), value);
}

/// Properties may be separated by a line break (s-separate), from each
/// other and from their node: a tag then an anchor so is one node's, two
/// anchors so are refused, as on one line.
#[test]
fn properties_over_a_line_break() {
    assert_eq!(read("a: !!str\n  &c x\n"), json!({"a": "x"}));
    assert!(to_json("a: &b\n  &c x\n").is_err());
    assert!(to_json("- &b\n  &c x\n").is_err());
    assert_eq!(
        read("a: &b\n  !!str x\nc: *b\n"),
        json!({"a": "x", "c": "x"})
    );
    assert_eq!(read("- !!str\n  |\n   x\n"), json!(["x\n"]));
    assert_eq!(read("a: !!str\n  123\n"), json!({"a": "123"}));
}
