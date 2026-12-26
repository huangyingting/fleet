//! Upload scanning with ClamAV's clamd (INSTREAM protocol over a Unix or TCP
//! socket). Multipart form uploads are split into their file parts; other
//! binary bodies are scanned whole.

use std::time::Duration;

use anyhow::{Context, bail};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const CHUNK: usize = 64 * 1024;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AntivirusConfig {
    /// `unix:/run/clamav/clamd.ctl` or `tcp:127.0.0.1:3310`.
    pub clamd: String,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    /// Let uploads through when clamd cannot be reached (default: refuse).
    #[serde(default)]
    pub fail_open: bool,
}

fn default_timeout() -> u64 {
    15_000
}

impl AntivirusConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.clamd.starts_with("unix:") || self.clamd.starts_with("tcp:"),
            "antivirus.clamd must be unix:<path> or tcp:<host:port>"
        );
        Ok(())
    }
}

/// What a scan found.
#[derive(Debug, PartialEq, Eq)]
pub enum Scan {
    Clean,
    /// Signature name and the part (file name) it was found in.
    Infected {
        signature: String,
        part: String,
    },
}

async fn instream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    data: &[u8],
) -> anyhow::Result<Option<String>> {
    stream.write_all(b"zINSTREAM\0").await?;
    for chunk in data.chunks(CHUNK) {
        stream
            .write_all(&(chunk.len() as u32).to_be_bytes())
            .await?;
        stream.write_all(chunk).await?;
    }
    stream.write_all(&[0, 0, 0, 0]).await?;
    stream.flush().await?;
    let mut reply = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        reply.extend_from_slice(&buf[..n]);
        if reply.contains(&0) || reply.len() > 4096 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&reply);
    let text = text.trim_end_matches(['\0', '\n']).trim();
    // "stream: OK" | "stream: Eicar-Signature FOUND" | "... ERROR"
    let verdict = text.strip_prefix("stream:").unwrap_or(text).trim();
    if verdict == "OK" {
        return Ok(None);
    }
    if let Some(signature) = verdict.strip_suffix("FOUND") {
        return Ok(Some(signature.trim().to_string()));
    }
    bail!("clamd: {text}")
}

/// Scan one buffer; Some(signature) when infected.
pub async fn scan_bytes(config: &AntivirusConfig, data: &[u8]) -> anyhow::Result<Option<String>> {
    let deadline = Duration::from_millis(config.timeout_ms);
    let run = async {
        if let Some(path) = config.clamd.strip_prefix("unix:") {
            let stream = tokio::net::UnixStream::connect(path)
                .await
                .with_context(|| format!("connecting to clamd at {path}"))?;
            instream(stream, data).await
        } else {
            let addr = config.clamd.strip_prefix("tcp:").unwrap_or(&config.clamd);
            let stream = tokio::net::TcpStream::connect(addr)
                .await
                .with_context(|| format!("connecting to clamd at {addr}"))?;
            instream(stream, data).await
        }
    };
    tokio::time::timeout(deadline, run)
        .await
        .context("clamd timed out")?
}

struct StrictContentTypeParam<'a> {
    name: &'a str,
    raw: &'a str,
    decoded: String,
}

/// Validate a single RFC 9110 `Content-Type` header end-to-end (rejecting
/// unquoted commas, unclosed quotes, trailing escapes, malformed `token/token`
/// media types, non-token parameter names, non-token unquoted parameter values,
/// and invalid quoted strings) and return the lowercased media type plus parsed
/// parameters.
fn parse_strict_content_type(
    content_type: &str,
) -> Option<(String, Vec<StrictContentTypeParam<'_>>)> {
    let bytes = content_type.as_bytes();
    let mut segments: Vec<&str> = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut seg_start = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            continue;
        }
        match b {
            b'"' => in_quotes = true,
            b',' => return None,
            b';' => {
                segments.push(&content_type[seg_start..i]);
                seg_start = i + 1;
            }
            _ => {}
        }
    }
    if in_quotes || escaped {
        return None;
    }
    segments.push(&content_type[seg_start..]);

    let media_type = segments[0].trim();
    let (mt, mst) = media_type.split_once('/')?;
    if !is_rfc9110_token(mt) || !is_rfc9110_token(mst) {
        return None;
    }

    let mut params = Vec::new();
    for raw_param in segments.into_iter().skip(1) {
        let param = raw_param.trim();
        if param.is_empty() {
            continue;
        }
        let (name, val) = param.split_once('=')?;
        let name = name.trim();
        let val = val.trim();
        if !is_rfc9110_token(name) {
            return None;
        }
        let decoded = if val.starts_with('"') {
            if val.len() < 2 || !val.ends_with('"') {
                return None;
            }
            let inner = &val[1..val.len() - 1];
            let mut out = String::with_capacity(inner.len());
            let mut esc = false;
            for ch in inner.chars() {
                if esc {
                    out.push(ch);
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    return None;
                } else {
                    out.push(ch);
                }
            }
            if esc {
                return None;
            }
            out
        } else {
            if !is_rfc9110_token(val) {
                return None;
            }
            val.to_string()
        };
        params.push(StrictContentTypeParam {
            name,
            raw: param,
            decoded,
        });
    }
    Some((media_type.to_ascii_lowercase(), params))
}

/// Whether a request body is scanned: multipart uploads and binary types;
/// JSON, text and URL-encoded forms are left to the WAF. Any malformed,
/// comma-folded, unclosed-quote, or non-RFC 9110 `Content-Type` header is
/// always scanned rather than skipped.
pub fn scannable(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else {
        return true;
    };
    let Some((media, _)) = parse_strict_content_type(ct) else {
        return true;
    };
    let Some((mt, _)) = media.split_once('/') else {
        return true;
    };
    !(mt == "text"
        || media == "application/json"
        || media.ends_with("+json")
        || media == "application/x-www-form-urlencoded")
}

/// Header-aware version of [`scannable`]: if a request carries multiple
/// `Content-Type` headers or an invalid (non-UTF-8) `Content-Type`, always
/// scan so an attacker cannot hide a multipart/binary upload behind a first
/// `Content-Type: text/plain` header.
pub fn scannable_headers(headers: &http::HeaderMap) -> bool {
    let mut iter = headers.get_all(http::header::CONTENT_TYPE).iter();
    let Some(first) = iter.next() else {
        return true;
    };
    if iter.next().is_some() {
        return true;
    }
    match first.to_str() {
        Ok(ct) => scannable(Some(ct)),
        Err(_) => true,
    }
}

fn is_rfc9110_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Detect repeated or malformed `boundary=` parameters in a
/// `multipart/form-data` Content-Type header using an RFC 9110 quote-aware
/// parameter scanner (forcing whole-body AV scan on parser differentials such
/// as duplicate boundaries, unquoted commas, RFC 2231 `boundary*`, quoted-pair
/// / quoted-semicolon smuggling, non-token parameter names or unquoted values,
/// malformed media types, or unclosed quotes).
fn has_duplicate_boundary(content_type: &str) -> bool {
    let Some((_, params)) = parse_strict_content_type(content_type) else {
        return true;
    };
    let mut count = 0usize;
    for StrictContentTypeParam {
        name,
        raw: raw_param,
        decoded,
    } in params
    {
        if name.len() > 8 && name[..9].eq_ignore_ascii_case("boundary*") {
            return true;
        }
        if (raw_param.contains(';') || decoded.contains(';'))
            && (raw_param.to_ascii_lowercase().contains("boundary")
                || decoded.to_ascii_lowercase().contains("boundary"))
        {
            return true;
        }
        if name.eq_ignore_ascii_case("boundary") {
            count += 1;
            if count > 1 || decoded.contains(';') {
                return true;
            }
        }
    }
    false
}

/// Scan a request body: each part of a multipart upload (and the whole body
/// when the parts are malformed, ambiguous, or contain preamble/epilogue
/// bytes), or the whole body otherwise.
pub async fn scan_body(
    config: &AntivirusConfig,
    content_type: Option<&str>,
    body: &bytes::Bytes,
) -> anyhow::Result<Scan> {
    let media = content_type
        .and_then(|c| c.split(';').next())
        .map(str::trim);
    if let Some(content_type) = content_type
        && media.is_some_and(|m| m.eq_ignore_ascii_case("multipart/form-data"))
    {
        let dup_boundary = has_duplicate_boundary(content_type);
        // The WAF's parser, so the parts scanned are the parts it inspected.
        let multipart = wafi_modsec::variables::parse_multipart(content_type, body, None);
        for (index, part) in multipart.parts.iter().enumerate() {
            if part.value.is_empty() {
                continue;
            }
            if let Some(signature) = scan_bytes(config, &part.value).await? {
                let name = part.filenames.first().unwrap_or(&part.name);
                return Ok(Scan::Infected {
                    signature,
                    part: if name.is_empty() {
                        format!("part {}", index + 1)
                    } else {
                        name.clone()
                    },
                });
            }
        }
        // Only skip the whole-body fallback when the multipart stream was
        // completely unambiguous, had at least one parsed part, and raised
        // zero strict/boundary/preamble/epilogue anomalies.
        if !dup_boundary
            && multipart.error.is_none()
            && !multipart.flags.strict_error()
            && multipart.flags.unmatched_boundary == 0
            && !multipart.flags.data_before
            && !multipart.flags.data_after
            && !multipart.parts.is_empty()
        {
            return Ok(Scan::Clean);
        }
    }
    Ok(match scan_bytes(config, body).await? {
        Some(signature) => Scan::Infected {
            signature,
            part: "body".into(),
        },
        None => Scan::Clean,
    })
}

/// A minimal clamd for tests: reports `Eicar-Test-Signature` when the
/// stream contains the EICAR test string.
#[doc(hidden)]
pub async fn fake_clamd() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut command = [0u8; 10];
                if socket.read_exact(&mut command).await.is_err() || &command != b"zINSTREAM\0" {
                    return;
                }
                let mut data = Vec::new();
                loop {
                    let mut len = [0u8; 4];
                    if socket.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let len = u32::from_be_bytes(len) as usize;
                    if len == 0 {
                        break;
                    }
                    let mut chunk = vec![0u8; len];
                    if socket.read_exact(&mut chunk).await.is_err() {
                        return;
                    }
                    data.extend(chunk);
                }
                let eicar = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE";
                let reply: &[u8] = if data.windows(eicar.len()).any(|w| w == eicar) {
                    b"stream: Eicar-Test-Signature FOUND\0"
                } else {
                    b"stream: OK\0"
                };
                let _ = socket.write_all(reply).await;
            });
        }
    });
    addr
}

/// The EICAR antivirus test file (harmless by design).
#[doc(hidden)]
pub const EICAR: &str = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scans_multipart_parts_and_raw_bodies() {
        let addr = fake_clamd().await;
        let config = AntivirusConfig {
            clamd: format!("tcp:{addr}"),
            timeout_ms: 2000,
            fail_open: false,
        };
        let multipart = format!(
            "--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"invoice.pdf\"\r\nContent-Type: application/pdf\r\n\r\n{EICAR}\r\n--XyZ--\r\n"
        );
        let found = scan_body(
            &config,
            Some("multipart/form-data; boundary=XyZ"),
            &multipart.into(),
        )
        .await
        .unwrap();
        assert_eq!(
            found,
            Scan::Infected {
                signature: "Eicar-Test-Signature".into(),
                part: "invoice.pdf".into()
            }
        );
        let clean = scan_body(
            &config,
            Some("application/pdf"),
            &bytes::Bytes::from_static(b"%PDF-1.7"),
        )
        .await
        .unwrap();
        assert_eq!(clean, Scan::Clean);

        // A part without a name, or a boundary that never closes: the
        // body is scanned whole as well, so nothing goes unscanned.
        for body in [
            format!("--XyZ\r\nContent-Disposition: form-data\r\n\r\n{EICAR}\r\n--XyZ--\r\n"),
            format!("--XyZ\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n{EICAR}"),
        ] {
            let found = scan_body(
                &config,
                Some("multipart/form-data; boundary=XyZ"),
                &body.into(),
            )
            .await
            .unwrap();
            assert!(matches!(found, Scan::Infected { .. }), "{found:?}");
        }

        let down = AntivirusConfig {
            clamd: "tcp:127.0.0.1:1".into(),
            ..config
        };
        assert!(scan_bytes(&down, b"x").await.is_err());
        assert!(scannable(Some("multipart/form-data; boundary=x")));
        assert!(scannable(Some("application/octet-stream")));
        assert!(scannable(Some("text/plain, multipart/form-data")));
        assert!(scannable(Some(r#"text/plain ";boundary=x;""#)));
        // Wave-19 (Alert 4): unquoted comma or malformed parameter AFTER `;`
        // must never bypass AV scanning.
        assert!(scannable(Some(
            "text/plain; charset=utf-8, multipart/form-data; boundary=----Evil"
        )));
        assert!(scannable(Some(
            "application/json; charset=utf-8, application/octet-stream"
        )));
        assert!(scannable(Some(r#"text/plain; x="unclosed"#)));
        assert!(scannable(Some("text/plain; x=1 boundary=evil")));
        assert!(scannable(Some("text/plain; bareparam")));
        assert!(!scannable(Some("application/json; charset=utf-8")));
        assert!(!scannable(Some(r#"application/json; charset="UTF-8""#)));
        assert!(!scannable(Some("text/plain")));

        // Multiple Content-Type headers where one is scannable must trigger scanning.
        let mut multi_ct = http::HeaderMap::new();
        multi_ct.append(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain"),
        );
        multi_ct.append(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("multipart/form-data; boundary=XyZ"),
        );
        assert!(scannable_headers(&multi_ct));

        // Preamble, epilogue, unmatched boundary, empty parts, and duplicate
        // boundary parameters all fall back to whole-body scanning.
        for (ct, body) in [
            (
                "multipart/form-data; boundary=XyZ",
                format!(
                    "{EICAR}\r\n--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n--XyZ--\r\n"
                ),
            ),
            (
                "multipart/form-data; boundary=XyZ",
                format!(
                    "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n--XyZ--\r\n{EICAR}"
                ),
            ),
            (
                "multipart/form-data; boundary=XyZ; boundary=Other",
                format!(
                    "--Other\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n{EICAR}\r\n--Other--\r\n"
                ),
            ),
            (
                r#"multipart/form-data; foo="x; boundary=Other"; boundary=XyZ"#,
                format!(
                    "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n--XyZ--\r\n--Other\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n{EICAR}\r\n--Other--\r\n"
                ),
            ),
            (
                r#"multipart/form-data; boundary=XyZ; ";boundary=Other;""#,
                format!(
                    "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n--XyZ--\r\n--Other\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n{EICAR}\r\n--Other--\r\n"
                ),
            ),
            (
                r#"multipart/form-data ";boundary=Other;""#,
                format!(
                    "--Other\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n{EICAR}\r\n--Other--\r\n"
                ),
            ),
            (
                r#"multipart/form-data; boundary="XyZ"#,
                format!("raw {EICAR} payload"),
            ),
            (
                "multipart/form-data; boundary=NoMatch",
                format!("raw {EICAR} payload"),
            ),
            // Wave-19 (Alert 5 sibling): unquoted non-token params, unquoted
            // commas, RFC 2231 boundary*, and quoted-pair smuggling (`b\oundary`).
            (
                "multipart/form-data; x=1 boundary=Other; boundary=XyZ",
                format!(
                    "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n--XyZ--\r\n--Other\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n{EICAR}\r\n--Other--\r\n"
                ),
            ),
            (
                "multipart/form-data; x=1, boundary=Other; boundary=XyZ",
                format!(
                    "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n--XyZ--\r\n--Other\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n{EICAR}\r\n--Other--\r\n"
                ),
            ),
            (
                "multipart/form-data; boundary=XyZ; boundary*=UTF-8''Other",
                format!(
                    "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n--XyZ--\r\n--Other\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n{EICAR}\r\n--Other--\r\n"
                ),
            ),
            (
                "multipart/form-data; boundary=XyZ; boundary*0=Other",
                format!(
                    "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n--XyZ--\r\n--Other\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n{EICAR}\r\n--Other--\r\n"
                ),
            ),
            (
                r#"multipart/form-data; x="a; b\oundary=Other"; boundary=XyZ"#,
                format!(
                    "--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nok\r\n--XyZ--\r\n--Other\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n{EICAR}\r\n--Other--\r\n"
                ),
            ),
        ] {
            let found = scan_body(&config, Some(ct), &body.into()).await.unwrap();
            assert!(
                matches!(found, Scan::Infected { .. }),
                "expected fallback whole-body infection for ct={ct}, got {found:?}"
            );
        }
    }
}
