//! Client consistency: a User-Agent claiming a browser that its TLS
//! fingerprint, its headers or its HTTP/2 settings contradict. Tools that
//! borrow a browser's User-Agent (curl, Python, Go, headless scripts)
//! rarely fake the rest. The checks cost a few string comparisons.

use axum::http::HeaderMap;

/// The browser a User-Agent claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Browser {
    /// Chrome, Edge, Opera, Brave...: Chromium, with its major version.
    Chromium(u32),
    Firefox(u32),
    Safari,
}

fn major(ua: &str, token: &str) -> Option<u32> {
    let rest = &ua[ua.find(token)? + token.len()..];
    rest.split(|c: char| !c.is_ascii_digit())
        .next()?
        .parse()
        .ok()
}

/// The browser a User-Agent claims to be, if any (crawlers that mention
/// one are not browsers).
pub fn claimed_browser(ua: &str) -> Option<Browser> {
    if !ua.starts_with("Mozilla/5.0") {
        return None;
    }
    let lower = ua.to_ascii_lowercase();
    if [
        "bot",
        "spider",
        "crawl",
        "compatible;",
        "headless",
        "lighthouse",
    ]
    .iter()
    .any(|w| lower.contains(w))
    {
        return None;
    }
    if let Some(v) = major(ua, "Firefox/") {
        return Some(Browser::Firefox(v));
    }
    if let Some(v) = major(ua, "Chrome/").or_else(|| major(ua, "CriOS/")) {
        return Some(Browser::Chromium(v));
    }
    if ua.contains("Safari/") && ua.contains("Version/") {
        return Some(Browser::Safari);
    }
    None
}

/// What a JA4 fingerprint (`t13d1516h2_...`) says of the client.
#[derive(Debug, PartialEq, Eq)]
pub struct Ja4 {
    pub tls13: bool,
    pub ciphers: u32,
    pub extensions: u32,
    /// ALPN's first and last characters (`h2`, `h1`; `00`: none).
    pub alpn: String,
}

pub fn parse_ja4(ja4: &str) -> Option<Ja4> {
    let a = ja4.split('_').next()?;
    if a.len() != 10 || !a.is_ascii() {
        return None;
    }
    Some(Ja4 {
        tls13: &a[1..3] == "13",
        ciphers: a[4..6].parse().ok()?,
        extensions: a[6..8].parse().ok()?,
        alpn: a[8..10].to_string(),
    })
}

/// Why a request's client is not the browser it claims, if it is not.
/// `ja4` is the TLS fingerprint of the client's own connection (none
/// behind a proxy), `secure` whether the client used HTTPS (browsers send
/// fetch metadata only then), `h2` the HTTP/2 fingerprint.
pub fn mismatch(
    headers: &HeaderMap,
    ja4: Option<&str>,
    secure: bool,
    h2: Option<&str>,
) -> Option<&'static str> {
    let ua = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())?;
    let browser = claimed_browser(ua)?;
    if let Some(fp) = ja4.and_then(parse_ja4) {
        if fp.alpn == "00" {
            return Some("tls: no ALPN");
        }
        if !fp.tls13 {
            return Some("tls: no TLS 1.3");
        }
        // Browsers offer 15-20 cipher suites and 13-20 extensions; OpenSSL
        // and Python clients 30 and more.
        if fp.ciphers > 24 {
            return Some("tls: too many cipher suites");
        }
        if fp.ciphers < 8 || fp.extensions < 9 {
            return Some("tls: too few ciphers or extensions");
        }
    }
    let has = |name: &str| headers.contains_key(name);
    if secure {
        match browser {
            // Fetch metadata since Chrome 76, client hints since 89.
            Browser::Chromium(v) if v >= 90 && !has("sec-fetch-mode") => {
                return Some("headers: no sec-fetch-mode");
            }
            Browser::Chromium(v) if v >= 90 && !has("sec-ch-ua") => {
                return Some("headers: no sec-ch-ua");
            }
            Browser::Firefox(v) if v >= 90 && !has("sec-fetch-mode") => {
                return Some("headers: no sec-fetch-mode");
            }
            _ => {}
        }
    }
    // Chromium and Firefox open HTTP/2 with a header table size of 65536.
    if let Some(h2) = h2
        && matches!(browser, Browser::Chromium(_) | Browser::Firefox(_))
        && !h2
            .split('|')
            .next()
            .unwrap_or("")
            .split(';')
            .any(|s| s == "1:65536")
    {
        return Some("http2: settings");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    const EDGE: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0";
    const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
    const SAFARI: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15";
    const GOOGLEBOT: &str = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; +http://www.google.com/bot.html) Chrome/131.0.0.0 Safari/537.36";

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                axum::http::HeaderName::try_from(*k).unwrap(),
                v.parse().unwrap(),
            );
        }
        h
    }

    fn chrome_headers(ua: &str) -> HeaderMap {
        headers(&[
            ("user-agent", ua),
            ("sec-ch-ua", "\"Chromium\";v=\"131\""),
            ("sec-fetch-mode", "navigate"),
        ])
    }

    #[test]
    fn user_agents_are_classified() {
        assert_eq!(claimed_browser(CHROME), Some(Browser::Chromium(131)));
        assert_eq!(claimed_browser(EDGE), Some(Browser::Chromium(131)));
        assert_eq!(claimed_browser(FIREFOX), Some(Browser::Firefox(133)));
        assert_eq!(claimed_browser(SAFARI), Some(Browser::Safari));
        assert_eq!(claimed_browser(GOOGLEBOT), None);
        assert_eq!(claimed_browser("curl/8.5.0"), None);
        assert_eq!(claimed_browser("python-requests/2.31"), None);
    }

    #[test]
    fn real_browsers_pass() {
        // Fingerprints as browsers send them (JA4 and HTTP/2 settings).
        let cases = [
            (
                CHROME,
                "t13d1516h2_8daaf6152771_02713d6af862",
                "1:65536;2:0;4:6291456;6:262144|15663105",
            ),
            (
                EDGE,
                "t13d1516h2_8daaf6152771_e5627efa2ab1",
                "1:65536;2:0;4:6291456;6:262144|15663105",
            ),
        ];
        for (ua, ja4, h2) in cases {
            assert_eq!(
                mismatch(&chrome_headers(ua), Some(ja4), true, Some(h2)),
                None,
                "{ua}"
            );
        }
        let firefox = headers(&[("user-agent", FIREFOX), ("sec-fetch-mode", "navigate")]);
        assert_eq!(
            mismatch(
                &firefox,
                Some("t13d1715h2_5b57614c22b0_3d5424432f57"),
                true,
                Some("1:65536;2:0;4:131072;5:16384|12517377")
            ),
            None
        );
        let safari = headers(&[("user-agent", SAFARI)]);
        assert_eq!(
            mismatch(
                &safari,
                Some("t13d2014h2_a09f3c656075_14788d8d241b"),
                true,
                Some("2:0;3:100;4:2097152;9:1|10420225")
            ),
            None
        );
        // Behind a proxy: no fingerprint of the client's own; plain HTTP:
        // no fetch metadata expected.
        assert_eq!(mismatch(&chrome_headers(CHROME), None, true, None), None);
        assert_eq!(
            mismatch(&headers(&[("user-agent", CHROME)]), None, false, None),
            None
        );
    }

    #[test]
    fn tools_borrowing_a_browser_user_agent_are_caught() {
        // Python (no ALPN), curl/OpenSSL (31 suites), an old TLS stack.
        assert_eq!(
            mismatch(
                &chrome_headers(CHROME),
                Some("t13d4907h1_0d8feac7bc37_7395dae3b2f3"),
                true,
                None
            ),
            Some("tls: too many cipher suites")
        );
        assert_eq!(
            mismatch(
                &chrome_headers(CHROME),
                Some("t13d171500_5b57614c22b0_3d5424432f57"),
                true,
                None
            ),
            Some("tls: no ALPN")
        );
        assert_eq!(
            mismatch(
                &chrome_headers(CHROME),
                Some("t12d1516h2_8daaf6152771_02713d6af862"),
                true,
                None
            ),
            Some("tls: no TLS 1.3")
        );
        // A Go client: a plausible handshake, but no browser headers.
        let go = headers(&[("user-agent", CHROME)]);
        assert_eq!(
            mismatch(
                &go,
                Some("t13d1312h2_f57a46bbacb6_e7c285222651"),
                true,
                None
            ),
            Some("headers: no sec-fetch-mode")
        );
        assert_eq!(
            mismatch(
                &headers(&[("user-agent", CHROME), ("sec-fetch-mode", "cors")]),
                None,
                true,
                None
            ),
            Some("headers: no sec-ch-ua")
        );
        // HTTP/2 settings no Chromium sends.
        assert_eq!(
            mismatch(
                &chrome_headers(CHROME),
                None,
                true,
                Some("3:100;4:10485760;2:0|1048510465")
            ),
            Some("http2: settings")
        );
        // Crawlers and tools that say what they are: not judged.
        assert_eq!(
            mismatch(
                &headers(&[("user-agent", GOOGLEBOT)]),
                Some("t13d4907h1_x_y"),
                true,
                None
            ),
            None
        );
        assert_eq!(
            mismatch(
                &headers(&[("user-agent", "curl/8.5.0")]),
                Some("t13d3112h2_x_y"),
                true,
                None
            ),
            None
        );
    }

    #[test]
    fn ja4_parts() {
        let fp = parse_ja4("t13d1516h2_8daaf6152771_02713d6af862").unwrap();
        assert_eq!(
            fp,
            Ja4 {
                tls13: true,
                ciphers: 15,
                extensions: 16,
                alpn: "h2".into()
            }
        );
        assert!(parse_ja4("nonsense").is_none());
    }
}
