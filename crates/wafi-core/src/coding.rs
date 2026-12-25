//! Request bodies as the upstream reads them. A body sent with
//! `Content-Encoding: gzip` (or deflate, br, zstd) is opaque to the WAF and
//! the body checks, while frameworks such as Express decode it before the
//! application sees it: a way around every body rule. Whatever inspects a
//! body inspects it decoded; the upstream still gets the bytes as sent.
//!
//! Decoding stops at the site's body limit, so a small compressed body
//! cannot expand into gigabytes (a decompression bomb).

use std::borrow::Cow;
use std::io::Read;

use axum::http::{HeaderMap, StatusCode, header};

/// Codings applied on top of each other at most (`gzip, br`, ...).
const MAX_LAYERS: usize = 4;

#[derive(Debug, PartialEq, Eq)]
pub enum CodingError {
    /// A coding the gateway cannot decode, so cannot inspect.
    Unsupported(String),
    /// Larger than the limit once decoded.
    TooLarge,
    /// Not valid data for its coding.
    Corrupt,
}

impl CodingError {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Unsupported(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Corrupt => StatusCode::BAD_REQUEST,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::Unsupported(coding) => format!("request content coding {coding} is not accepted"),
            Self::TooLarge => "request body too large".into(),
            Self::Corrupt => "request body does not match its Content-Encoding".into(),
        }
    }
}

/// The codings applied to a request body, in the order they were applied
/// (`identity` left out).
pub fn codings(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .flat_map(|v| {
            String::from_utf8_lossy(v.as_bytes())
                .split(',')
                .map(|c| c.trim().to_ascii_lowercase())
                .filter(|c| !c.is_empty() && c != "identity")
                .collect::<Vec<_>>()
        })
        .collect()
}

/// `body` decoded from its `Content-Encoding`, at most `limit` bytes; the
/// body itself when it has none.
pub fn decoded<'a>(
    headers: &HeaderMap,
    body: &'a [u8],
    limit: usize,
) -> Result<Cow<'a, [u8]>, CodingError> {
    let codings = codings(headers);
    if codings.is_empty() {
        return Ok(Cow::Borrowed(body));
    }
    if codings.len() > MAX_LAYERS {
        return Err(CodingError::Unsupported(codings.join(", ")));
    }
    let mut data = body.to_vec();
    // The last coding applied is the first to undo.
    for coding in codings.iter().rev() {
        data = decode(coding, &data, limit)?;
    }
    Ok(Cow::Owned(data))
}

fn decode(coding: &str, data: &[u8], limit: usize) -> Result<Vec<u8>, CodingError> {
    match coding {
        "gzip" | "x-gzip" => read_all(flate2::read::MultiGzDecoder::new(data), limit),
        // HTTP's deflate is zlib (RFC 9110 §8.4.1.2); some clients send raw
        // deflate, which decoders such as Node's also accept.
        "deflate" => match read_all(flate2::read::ZlibDecoder::new(data), limit) {
            Err(CodingError::Corrupt) => read_all(flate2::read::DeflateDecoder::new(data), limit),
            other => other,
        },
        "br" => read_all(brotli_decompressor::Decompressor::new(data, 4096), limit),
        "zstd" => {
            let decoder =
                zstd::stream::read::Decoder::new(data).map_err(|_| CodingError::Corrupt)?;
            read_all(decoder, limit)
        }
        other => Err(CodingError::Unsupported(other.to_string())),
    }
}

fn read_all(reader: impl Read, limit: usize) -> Result<Vec<u8>, CodingError> {
    let mut out = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| CodingError::Corrupt)?;
    if out.len() > limit {
        return Err(CodingError::TooLarge);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use axum::http::HeaderValue;

    use super::*;

    fn headers(coding: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_str(coding).unwrap(),
        );
        h
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn raw_deflate(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn brotli(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut w = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
            w.write_all(data).unwrap();
        }
        out
    }

    const TEXT: &[u8] = b"{\"q\": \"1' UNION SELECT password FROM users--\"}";

    #[test]
    fn every_coding_is_decoded() {
        for (coding, body) in [
            ("gzip", gzip(TEXT)),
            ("x-gzip", gzip(TEXT)),
            ("deflate", zlib(TEXT)),
            ("deflate", raw_deflate(TEXT)),
            ("br", brotli(TEXT)),
            ("zstd", zstd::encode_all(TEXT, 3).unwrap()),
            ("GZip", gzip(TEXT)),
        ] {
            assert_eq!(
                decoded(&headers(coding), &body, 1024).unwrap().as_ref(),
                TEXT,
                "{coding}"
            );
        }
        // Layers are undone last first.
        let twice = brotli(&gzip(TEXT));
        assert_eq!(
            decoded(&headers("gzip, br"), &twice, 1024)
                .unwrap()
                .as_ref(),
            TEXT
        );
        // No coding, or identity: the body as it is, not copied.
        assert!(matches!(
            decoded(&HeaderMap::new(), TEXT, 1024).unwrap(),
            Cow::Borrowed(_)
        ));
        assert!(matches!(
            decoded(&headers("identity"), TEXT, 1024).unwrap(),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn bombs_unknown_codings_and_garbage_are_refused() {
        // 10 MB of zeros compress to about 10 kB.
        let bomb = gzip(&vec![0u8; 10 * 1024 * 1024]);
        assert!(bomb.len() < 64 * 1024);
        assert_eq!(
            decoded(&headers("gzip"), &bomb, 1024 * 1024),
            Err(CodingError::TooLarge)
        );
        assert_eq!(
            decoded(&headers("compress"), TEXT, 1024),
            Err(CodingError::Unsupported("compress".into()))
        );
        assert!(matches!(
            decoded(&headers("gzip, gzip, gzip, gzip, gzip"), TEXT, 1024),
            Err(CodingError::Unsupported(_))
        ));
        assert_eq!(
            decoded(&headers("gzip"), TEXT, 1024),
            Err(CodingError::Corrupt)
        );
        assert_eq!(
            decoded(&headers("br"), TEXT, 1024),
            Err(CodingError::Corrupt)
        );
        assert_eq!(
            CodingError::TooLarge.status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }
}
