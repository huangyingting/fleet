//! `wafi_http::url::Url` against the `url` crate 2.5.9 (which the SSRF
//! checks on LLM node and content-safety URLs were written with): for
//! random `http`/`https` URLs built from tricky pieces, both must refuse,
//! or agree on the scheme, credentials, host, port, path, query and
//! fragment. Hosts above all: numeric IPv4 forms, percent-encoding,
//! IDNA, brackets, trailing dots.

use wafi_compare::{Rng, each, same};

const SCHEMES: &[&str] = &[
    "http://",
    "https://",
    "HTTP://",
    "http:",
    "http:/",
    "https:\\\\",
    "http:///",
    " http://",
    "ftp://",
];
const USERINFO: &[&str] = &[
    "", "", "", "u@", "u:p@", ":@", "@", "a%40b:c@", "u:@", "x@y@",
];
const HOSTS: &[&str] = &[
    "example.com",
    "EXAMPLE.com",
    "example.com.",
    "127.0.0.1",
    "127.1",
    "0x7f.1",
    "0177.0.0.1",
    "2130706433",
    "0x7f000001",
    "%31%32%37.0.0.1",
    "127.0.0.1.",
    "256.0.0.1",
    "1.2.3.4.5",
    "0x100000000",
    "[::1]",
    "[::ffff:127.0.0.1]",
    "[0:0::1]",
    "[::1",
    "169.254.169.254",
    "metadata.google.internal",
    "bücher.example",
    "xn--bcher-kva.example",
    "ex%41mple.com",
    "a..b",
    "",
    " ",
    "a b",
    "x%00y",
    "1.2.3.09",
    "1.2.3.0x",
    "0x",
    "09",
    "1.0x1.3",
    "%2e",
    "例え.テスト",
    "ＥＸＡＭＰＬＥ.com",
    "a\u{00AD}b.com",
    "xn--",
    "a.1",
    "localhost",
];
const PORTS: &[&str] = &[
    "", "", "", ":80", ":443", ":8080", ":", ":0", ":65535", ":65536", ":0080", ":x",
];
const PATHS: &[&str] = &[
    "",
    "/",
    "/a",
    "/a/./b/../c",
    "/%2e%2e/x",
    "\\a\\b",
    "/a/..",
    "/./",
    "/a b",
    "/é",
];
const TAILS: &[&str] = &["", "", "?q=1", "?", "#f", "?a#b", "#", "?x=%20"];

fn pick<'a>(rng: &mut Rng, list: &[&'a str]) -> &'a str {
    list[rng.usize(..list.len())]
}

#[test]
fn urls_agree_with_the_url_crate() {
    each(
        "urls",
        50_000,
        |rng, _| {
            format!(
                "{}{}{}{}{}{}",
                pick(rng, SCHEMES),
                pick(rng, USERINFO),
                pick(rng, HOSTS),
                pick(rng, PORTS),
                pick(rng, PATHS),
                pick(rng, TAILS)
            )
        },
        |input| {
            let theirs = url::Url::parse(input)
                .ok()
                .filter(|u| matches!(u.scheme(), "http" | "https"));
            let ours = wafi_http::url::Url::parse(input).ok();
            match (ours, theirs) {
                (None, None) => Ok(()),
                (Some(o), Some(t)) => {
                    same("scheme", o.scheme(), t.scheme())?;
                    same("host", Some(o.host_str()), t.host_str().map(str::to_string))?;
                    same("port", o.port(), t.port())?;
                    same("username", o.username(), t.username())?;
                    same("password", o.password(), t.password())?;
                    same("query", o.query(), t.query())?;
                    same("fragment", o.fragment(), t.fragment())?;
                    // (Paths are compared once percent-encoding is the
                    // same: ours keeps the bytes as sent.)
                    if t.path().is_ascii() && o.path().is_ascii() && !o.path().contains(' ') {
                        same("path", o.path(), t.path())?;
                    }
                    same("origin", o.origin(), t.origin().ascii_serialization())
                }
                (o, t) => Err(format!(
                    "ours {:?}, theirs {:?}",
                    o.map(|u| u.to_string()),
                    t.map(|u| u.to_string())
                )),
            }
        },
    );
}
