//! `http`/`https` URLs parsed as the WHATWG URL standard parses them (as
//! the `url` crate did), for code that decides on a URL's host: SSRF
//! checks must see `http://127.1/`, `http://0x7f.0.0.1/`,
//! `http://2130706433/` and `http://%31%32%37.0.0.1/` as 127.0.0.1, as a
//! browser and the system resolver do, and a domain as its ASCII form.
//!
//! Only the special schemes WaFi fetches from are read: `http` and
//! `https`. Tabs and newlines are removed and leading or trailing C0
//! controls and spaces trimmed; `\` is `/`; the host is percent-decoded,
//! mapped by UTS #46 (non-transitional, no STD3 rules, hyphens and DNS
//! lengths unchecked) and refused with a forbidden code point; a host
//! whose last label is a number is an IPv4 address in the WHATWG forms
//! (decimal, `0x` hex, leading-zero octal, one to four parts).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A URL's host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Host {
    /// ASCII, lower case.
    Domain(String),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

impl Host {
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Domain(_) => None,
            Self::Ipv4(ip) => Some(IpAddr::V4(*ip)),
            Self::Ipv6(ip) => Some(IpAddr::V6(*ip)),
        }
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(d) => f.write_str(d),
            Self::Ipv4(ip) => write!(f, "{ip}"),
            Self::Ipv6(ip) => write!(f, "[{}]", ipv6_text(ip)),
        }
    }
}

/// The WHATWG IPv6 serialization: lower-case hex pieces, the first longest
/// run of two or more zero pieces as `::`, no embedded IPv4.
fn ipv6_text(ip: &Ipv6Addr) -> String {
    let pieces = ip.segments();
    let (mut best, mut run) = ((0, 0), (0, 0));
    for (i, &p) in pieces.iter().enumerate() {
        if p == 0 {
            if run.1 == 0 {
                run.0 = i;
            }
            run.1 += 1;
            if run.1 > best.1 {
                best = run;
            }
        } else {
            run = (0, 0);
        }
    }
    let mut out = String::new();
    let mut i = 0;
    while i < 8 {
        if best.1 >= 2 && i == best.0 {
            out.push_str(if i == 0 { "::" } else { ":" });
            i += best.1;
            continue;
        }
        out.push_str(&format!("{:x}", pieces[i]));
        if i < 7 {
            out.push(':');
        }
        i += 1;
    }
    out
}

/// Userinfo percent-encoded as the WHATWG userinfo set has it.
fn encode_userinfo(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let encode = !(0x21..=0x7e).contains(&b)
            || matches!(
                b,
                b'"' | b'#'
                    | b'<'
                    | b'>'
                    | b'?'
                    | b'`'
                    | b'{'
                    | b'}'
                    | b'/'
                    | b':'
                    | b';'
                    | b'='
                    | b'@'
                    | b'['
                    | b'\\'
                    | b']'
                    | b'^'
                    | b'|'
            );
        if encode {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

/// A parsed `http` or `https` URL.
#[derive(Clone, Debug)]
pub struct Url {
    https: bool,
    username: String,
    password: String,
    host: Host,
    port: Option<u16>,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
}

impl Url {
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim_matches(|c: char| c <= ' ');
        let input: String = trimmed
            .chars()
            .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
            .collect();
        let Some((scheme, rest)) = input.split_once(':') else {
            return Err("relative URL without a base".into());
        };
        let https = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            "" => return Err("relative URL without a base".into()),
            other => return Err(format!("unsupported scheme {other}")),
        };
        let rest = rest.trim_start_matches(['/', '\\']);
        let authority_end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
        let (authority, rest) = rest.split_at(authority_end);
        let (userinfo, host_port) = match authority.rfind('@') {
            Some(at) => (Some(&authority[..at]), &authority[at + 1..]),
            None => (None, authority),
        };
        let (username, password) = match userinfo {
            Some(info) => match info.split_once(':') {
                Some((u, p)) => (encode_userinfo(u), encode_userinfo(p)),
                None => (encode_userinfo(info), String::new()),
            },
            None => (String::new(), String::new()),
        };
        // The port follows the last `:` outside brackets.
        let (host, port) = match host_port.rfind(':') {
            Some(colon) if !host_port[colon..].contains(']') => {
                (&host_port[..colon], Some(&host_port[colon + 1..]))
            }
            _ => (host_port, None),
        };
        let default = if https { 443 } else { 80 };
        let port = match port {
            None | Some("") => None,
            Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
                let n: u16 = p.parse().map_err(|_| "invalid port".to_string())?;
                (n != default).then_some(n)
            }
            Some(_) => return Err("invalid port".into()),
        };
        if host.is_empty() {
            return Err("empty host".into());
        }
        let host = parse_host(host)?;
        let (before_fragment, fragment) = match rest.split_once('#') {
            Some((b, f)) => (b, Some(f.to_string())),
            None => (rest, None),
        };
        let (path, query) = match before_fragment.split_once('?') {
            Some((p, q)) => (p, Some(q.to_string())),
            None => (before_fragment, None),
        };
        Ok(Self {
            https,
            username,
            password,
            host,
            port,
            path: normalize_path(&path.replace('\\', "/")),
            query,
            fragment,
        })
    }

    pub fn scheme(&self) -> &'static str {
        if self.https { "https" } else { "http" }
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    /// `None` when empty, as in the `url` crate.
    pub fn password(&self) -> Option<&str> {
        (!self.password.is_empty()).then_some(self.password.as_str())
    }

    pub fn host(&self) -> &Host {
        &self.host
    }

    /// The host as serialized: a domain, dotted IPv4, bracketed IPv6.
    pub fn host_str(&self) -> String {
        self.host.to_string()
    }

    /// The port given, unless it is the scheme's default.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    pub fn port_or_known_default(&self) -> u16 {
        self.port.unwrap_or(if self.https { 443 } else { 80 })
    }

    /// Never empty: `/` at least.
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn query(&self) -> Option<&str> {
        self.query.as_deref()
    }

    pub fn fragment(&self) -> Option<&str> {
        self.fragment.as_deref()
    }

    /// `scheme://host[:port]`.
    pub fn origin(&self) -> String {
        match self.port {
            Some(port) => format!("{}://{}:{port}", self.scheme(), self.host),
            None => format!("{}://{}", self.scheme(), self.host),
        }
    }
}

impl fmt::Display for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://", self.scheme())?;
        if !self.username.is_empty() || !self.password.is_empty() {
            f.write_str(&self.username)?;
            if !self.password.is_empty() {
                write!(f, ":{}", self.password)?;
            }
            f.write_str("@")?;
        }
        write!(f, "{}", self.host)?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        f.write_str(&self.path)?;
        if let Some(q) = &self.query {
            write!(f, "?{q}")?;
        }
        if let Some(fr) = &self.fragment {
            write!(f, "#{fr}")?;
        }
        Ok(())
    }
}

/// `.` and `..` segments resolved, `%2e` among them; `/` when empty.
fn normalize_path(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let last = segments.len().saturating_sub(1);
    for (i, segment) in segments.iter().enumerate() {
        let lower = segment.to_ascii_lowercase();
        let dot = matches!(lower.as_str(), "." | "%2e");
        let dots = matches!(lower.as_str(), ".." | ".%2e" | "%2e." | "%2e%2e");
        if dots {
            out.pop();
            if i == last {
                out.push("");
            }
        } else if dot {
            if i == last {
                out.push("");
            }
        } else {
            out.push(segment);
        }
    }
    format!("/{}", out.join("/"))
}

/// The WHATWG host parser, for special schemes.
fn parse_host(input: &str) -> Result<Host, String> {
    if let Some(inner) = input.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or("invalid IPv6 address")?;
        return inner
            .parse::<Ipv6Addr>()
            .map(Host::Ipv6)
            .map_err(|_| "invalid IPv6 address".into());
    }
    let decoded = wafi_common::codec::percent::decode(input.as_bytes());
    let decoded = std::str::from_utf8(&decoded).map_err(|_| "host is not UTF-8".to_string())?;
    let options = wafi_common::idna::Options {
        check_hyphens: false,
        check_bidi: true,
        check_joiners: true,
        use_std3_ascii_rules: false,
        verify_dns_length: false,
    };
    let ascii = wafi_common::idna::to_ascii(decoded, options)
        .map_err(|e| format!("invalid domain: {e}"))?;
    if ascii.is_empty() {
        return Err("empty host".into());
    }
    if ascii.chars().any(|c| {
        c <= ' '
            || c == '\u{7f}'
            || matches!(
                c,
                '#' | '%' | '/' | ':' | '<' | '>' | '?' | '@' | '[' | '\\' | ']' | '^' | '|'
            )
    }) {
        return Err("forbidden code point in host".into());
    }
    if ends_in_number(&ascii) {
        return ipv4(&ascii).map(Host::Ipv4);
    }
    Ok(Host::Domain(ascii))
}

/// Whether the last label (a trailing dot ignored) is a number: digits, or
/// `0x` and hex digits.
fn ends_in_number(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    let last = host.rsplit('.').next().unwrap_or_default();
    if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    last.strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The WHATWG IPv4 parser.
fn ipv4(host: &str) -> Result<Ipv4Addr, String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 4 {
        return Err("invalid IPv4 address".into());
    }
    let mut numbers = Vec::with_capacity(4);
    for part in &parts {
        let (digits, radix) =
            if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
                (hex, 16)
            } else if part.len() > 1 && part.starts_with('0') {
                (&part[1..], 8)
            } else {
                (*part, 10)
            };
        if part.is_empty() {
            return Err("invalid IPv4 address".into());
        }
        let n = if digits.is_empty() {
            0
        } else {
            u64::from_str_radix(digits, radix).map_err(|_| "invalid IPv4 address".to_string())?
        };
        numbers.push(n);
    }
    let (last, init) = numbers.split_last().ok_or("invalid IPv4 address")?;
    if init.iter().any(|&n| n > 255) || *last >= 256u64.pow(5 - numbers.len() as u32) {
        return Err("invalid IPv4 address".into());
    }
    let mut ip = *last;
    for (i, n) in init.iter().enumerate() {
        ip += n << (8 * (3 - i));
    }
    u32::try_from(ip)
        .map(Ipv4Addr::from)
        .map_err(|_| "invalid IPv4 address".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(url: &str) -> Result<String, String> {
        Url::parse(url).map(|u| u.host_str())
    }

    #[test]
    fn hosts_as_browsers_read_them() {
        for loopback in [
            "http://127.0.0.1/",
            "http://127.1/",
            "http://0x7f.1/",
            "http://0177.0.0.1/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://%31%32%37.0.0.1/",
            "http://127.0.0.1./",
            "HTTP://127.0.0.1",
            "http:\\\\127.0.0.1\\x",
            " http://127.0.0.1/ ",
        ] {
            assert_eq!(host(loopback).as_deref(), Ok("127.0.0.1"), "{loopback}");
        }
        assert_eq!(
            host("http://[::ffff:127.0.0.1]/").as_deref(),
            Ok("[::ffff:7f00:1]")
        );
        assert_eq!(host("http://[0:0::1]/").as_deref(), Ok("[::1]"));
        assert_eq!(
            host("http://[1:0:0:2:0:0:0:3]/").as_deref(),
            Ok("[1:0:0:2::3]")
        );
        assert_eq!(Url::parse("http://x@y@h/").unwrap().username(), "x%40y");
        assert_eq!(host("http://EXAMPLE.com/").as_deref(), Ok("example.com"));
        assert_eq!(
            host("https://bücher.example/").as_deref(),
            Ok("xn--bcher-kva.example")
        );
        assert_eq!(
            host("http://169.254.169.254/").as_deref(),
            Ok("169.254.169.254")
        );
        for bad in [
            "http://256.0.0.1/",
            "http://1.2.3.4.5/",
            "http://0x100000000/",
            "http://a b/",
            "http://[::1/",
            "http:///",
            "ftp://x/",
            "http://x:99999/",
            "http://x%00y/",
        ] {
            assert!(host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parts_and_serialization() {
        let url = Url::parse("https://u:p@Host.example:443/a/./b/../c?q=1#f").unwrap();
        assert_eq!(url.username(), "u");
        assert_eq!(url.password(), Some("p"));
        assert_eq!(url.port(), None);
        assert_eq!(url.path(), "/a/c");
        assert_eq!(url.query(), Some("q=1"));
        assert_eq!(url.fragment(), Some("f"));
        assert_eq!(url.origin(), "https://host.example");
        assert_eq!(url.to_string(), "https://u:p@host.example/a/c?q=1#f");
        let url = Url::parse("http://h:8080").unwrap();
        assert_eq!((url.path(), url.origin()), ("/", "http://h:8080".into()));
        assert_eq!(Url::parse("http://@h/").unwrap().username(), "");
        assert_eq!(Url::parse("http://h/x/..").unwrap().path(), "/");
    }
}
