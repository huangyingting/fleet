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

use http::{HeaderMap, StatusCode, header};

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
    /// Global gateway body memory budget was exhausted mid-decompression.
    BudgetExceeded,
}

impl CodingError {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Unsupported(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::Corrupt => StatusCode::BAD_REQUEST,
            Self::BudgetExceeded => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::Unsupported(coding) => format!("request content coding {coding} is not accepted"),
            Self::TooLarge => "request body too large".into(),
            Self::Corrupt => "request body does not match its Content-Encoding".into(),
            Self::BudgetExceeded => "gateway body buffer capacity reached".into(),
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
    decoded_with_budget(headers, body, limit, None).map(|(out, _)| out)
}

/// Like [`decoded`], reserving decoded bytes incrementally from `budget`
/// during decompression so concurrent compressed bodies cannot bypass the
/// global body memory budget before allocation finishes.
pub fn decoded_with_budget<'a>(
    headers: &HeaderMap,
    body: &'a [u8],
    limit: usize,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Cow<'a, [u8]>, Option<crate::bulkhead::MemoryPermit>), CodingError> {
    let codings = codings(headers);
    if codings.is_empty() {
        return Ok((Cow::Borrowed(body), None));
    }
    if codings.len() > MAX_LAYERS {
        return Err(CodingError::Unsupported(codings.join(", ")));
    }
    let mut data = body.to_vec();
    let mut permit: Option<crate::bulkhead::MemoryPermit> = None;
    // The last coding applied is the first to undo.
    for coding in codings.iter().rev() {
        let (next_data, next_permit) = decode(coding, &data, limit, budget)?;
        data = next_data;
        permit = next_permit;
    }
    Ok((Cow::Owned(data), permit))
}

/// Prefix-bounded variant of [`decoded_with_budget`] for streaming response
/// inspection (`SecResponseBodyLimitAction ProcessPartial`).
///
/// Decodes up to `limit` output bytes from `body`, stopping cleanly once
/// `limit` decoded bytes have been produced rather than failing with
/// [`CodingError::TooLarge`]. When `complete` is `false` (the compressed input
/// was truncated at the wire buffer limit), an unexpected EOF after producing
/// decoded bytes is treated as a clean prefix truncation rather than corrupt
/// data. Corrupt headers, unsupported encodings, trailing garbage on complete
/// inputs, and memory-budget exhaustion still return an error so callers can
/// fail closed.
pub fn decoded_prefix_with_budget<'a>(
    headers: &HeaderMap,
    body: &'a [u8],
    limit: usize,
    complete: bool,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Cow<'a, [u8]>, Option<crate::bulkhead::MemoryPermit>), CodingError> {
    let codings = codings(headers);
    if codings.is_empty() {
        return Ok((Cow::Borrowed(body), None));
    }
    if codings.len() > MAX_LAYERS {
        return Err(CodingError::Unsupported(codings.join(", ")));
    }
    if limit == 0 {
        return Ok((Cow::Borrowed(&[]), None));
    }
    let mut data = body.to_vec();
    let mut permit: Option<crate::bulkhead::MemoryPermit> = None;
    let mut layer_complete = complete;
    // The last coding applied is the first to undo.
    for coding in codings.iter().rev() {
        let (next_data, next_permit, truncated) =
            decode_prefix(coding, &data, limit, layer_complete, budget)?;
        data = next_data;
        permit = next_permit;
        if truncated {
            layer_complete = false;
        }
    }
    Ok((Cow::Owned(data), permit))
}

fn decode_prefix(
    coding: &str,
    data: &[u8],
    limit: usize,
    complete: bool,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>, bool), CodingError> {
    if data.is_empty() {
        return Err(CodingError::Corrupt);
    }
    match coding {
        "gzip" | "x-gzip" => {
            let mut dec = flate2::bufread::MultiGzDecoder::new(data);
            let (out, permit, truncated) = read_prefix(&mut dec, limit, complete, budget)?;
            if !truncated && complete && !dec.into_inner().is_empty() {
                return Err(CodingError::Corrupt);
            }
            Ok((out, permit, truncated))
        }
        "deflate" => {
            let mut zlib_trailing = false;
            let zlib_res = (|| {
                let mut dec = flate2::bufread::ZlibDecoder::new(data);
                let (out, permit, truncated) = read_prefix(&mut dec, limit, complete, budget)?;
                if !truncated
                    && complete
                    && (dec.total_in() as usize != data.len() || !dec.into_inner().is_empty())
                {
                    zlib_trailing = true;
                    return Err(CodingError::Corrupt);
                }
                Ok((out, permit, truncated))
            })();
            match zlib_res {
                Ok((out, permit, truncated)) => {
                    // Reject zlib/raw-deflate polyglots: if RFC 1951 raw
                    // deflate also accepts the same byte stream and produces a
                    // different plaintext, fail closed rather than risking a
                    // WAF-vs-downstream parser differential.
                    if raw_deflate_decodes_differently(data, limit, complete, &out) {
                        return Err(CodingError::Corrupt);
                    }
                    Ok((out, permit, truncated))
                }
                Err(CodingError::Corrupt) if zlib_trailing => Err(CodingError::Corrupt),
                Err(CodingError::Corrupt) => {
                    let mut dec = flate2::bufread::DeflateDecoder::new(data);
                    let (out, permit, truncated) = read_prefix(&mut dec, limit, complete, budget)?;
                    if !truncated
                        && complete
                        && (dec.total_in() as usize != data.len() || !dec.into_inner().is_empty())
                    {
                        return Err(CodingError::Corrupt);
                    }
                    Ok((out, permit, truncated))
                }
                other => other,
            }
        }
        "br" => decode_brotli_prefix(data, limit, complete, budget),
        "zstd" => {
            let mut decoder =
                zstd::stream::read::Decoder::with_buffer(data).map_err(|_| CodingError::Corrupt)?;
            // For prefix inspection of potentially large upstream responses,
            // allow standard zstd HTTP compression windows (up to 8 MiB,
            // wlog 23) while still blocking libzstd's 128 MiB bomb default.
            let max_wlog = limit
                .max(1 << 22)
                .next_power_of_two()
                .trailing_zeros()
                .clamp(22, 23);
            decoder
                .window_log_max(max_wlog)
                .map_err(|_| CodingError::Corrupt)?;
            let (out, permit, truncated) = read_prefix(&mut decoder, limit, complete, budget)?;
            if !truncated && complete && !decoder.finish().is_empty() {
                return Err(CodingError::Corrupt);
            }
            Ok((out, permit, truncated))
        }
        other => Err(CodingError::Unsupported(other.to_string())),
    }
}

fn decode_brotli_prefix(
    data: &[u8],
    limit: usize,
    complete: bool,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>, bool), CodingError> {
    use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};

    let mut state = BrotliState::new(
        StandardAlloc::default(),
        StandardAlloc::default(),
        StandardAlloc::default(),
    );
    let mut available_in = data.len();
    let mut input_offset = 0usize;
    let mut total_out = 0usize;
    let mut out = Vec::new();
    let mut permit = match budget {
        Some(b) => Some(b.try_reserve(0).ok_or(CodingError::BudgetExceeded)?),
        None => None,
    };
    let mut buf = [0u8; 8192];
    loop {
        let remaining = limit.saturating_sub(out.len());
        if remaining == 0 {
            return Ok((out, permit, true));
        }
        let mut available_out = buf.len().min(remaining);
        let mut output_offset = 0usize;
        let res = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            data,
            &mut available_out,
            &mut output_offset,
            &mut buf,
            &mut total_out,
            &mut state,
        );
        if output_offset > 0 {
            if let Some(p) = permit.as_mut()
                && !p.try_grow(output_offset)
            {
                return Err(CodingError::BudgetExceeded);
            }
            out.extend_from_slice(&buf[..output_offset]);
        }
        match res {
            BrotliResult::ResultSuccess => {
                if complete && (available_in != 0 || input_offset != data.len()) {
                    return Err(CodingError::Corrupt);
                }
                return Ok((out, permit, false));
            }
            BrotliResult::NeedsMoreOutput => {
                if out.len() >= limit {
                    return Ok((out, permit, true));
                }
            }
            BrotliResult::NeedsMoreInput => {
                if !complete && !out.is_empty() {
                    return Ok((out, permit, true));
                }
                return Err(CodingError::Corrupt);
            }
            BrotliResult::ResultFailure => {
                return Err(CodingError::Corrupt);
            }
        }
    }
}

fn read_prefix(
    mut reader: impl Read,
    limit: usize,
    complete: bool,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>, bool), CodingError> {
    let mut out = Vec::new();
    let mut permit = match budget {
        Some(b) => Some(b.try_reserve(0).ok_or(CodingError::BudgetExceeded)?),
        None => None,
    };
    let mut buf = [0u8; 8192];
    loop {
        let remaining = limit.saturating_sub(out.len());
        if remaining == 0 {
            return Ok((out, permit, true));
        }
        let to_read = buf.len().min(remaining);
        match reader.read(&mut buf[..to_read]) {
            Ok(0) => return Ok((out, permit, false)),
            Ok(n) => {
                if let Some(p) = permit.as_mut()
                    && !p.try_grow(n)
                {
                    return Err(CodingError::BudgetExceeded);
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(err) => {
                if !complete && !out.is_empty() && err.kind() == std::io::ErrorKind::UnexpectedEof {
                    return Ok((out, permit, true));
                }
                return Err(CodingError::Corrupt);
            }
        }
    }
}

/// Returns `true` if `data` also decodes cleanly as RFC 1951 raw deflate
/// (respecting `limit` and `complete`) AND yields different plaintext bytes
/// than `zlib_out`, indicating an ambiguous zlib/raw-deflate polyglot.
fn raw_deflate_decodes_differently(
    data: &[u8],
    limit: usize,
    complete: bool,
    zlib_out: &[u8],
) -> bool {
    let mut dec = flate2::bufread::DeflateDecoder::new(data);
    let mut buf = [0u8; 8192];
    let mut pos = 0usize;
    let mut differs = false;
    loop {
        let remaining = limit.saturating_sub(pos);
        if remaining == 0 {
            break;
        }
        let to_read = buf.len().min(remaining);
        match dec.read(&mut buf[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                let expected = zlib_out.get(pos..pos + n);
                if expected != Some(chunk) {
                    differs = true;
                }
                pos += n;
            }
            Err(err) => {
                if !complete && pos > 0 && err.kind() == std::io::ErrorKind::UnexpectedEof {
                    break;
                }
                return false;
            }
        }
    }
    // Note: do NOT dismiss a clean raw-deflate `Ok(0)` simply because trailing
    // bytes remain (such as a zlib wrapper's 4-byte Adler-32 trailer) — most
    // HTTP raw-deflate decoders (Go, Node, Python, zlib) stop at `BFINAL=1`
    // and ignore trailing bytes, which is the exact zlib/raw-deflate polyglot.
    differs || pos != zlib_out.len()
}

fn decode(
    coding: &str,
    data: &[u8],
    limit: usize,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>), CodingError> {
    if data.is_empty() {
        return Err(CodingError::Corrupt);
    }
    match coding {
        "gzip" | "x-gzip" => {
            let mut dec = flate2::bufread::MultiGzDecoder::new(data);
            let res = read_all(&mut dec, limit, budget)?;
            if !dec.into_inner().is_empty() {
                return Err(CodingError::Corrupt);
            }
            Ok(res)
        }
        // HTTP's deflate is zlib (RFC 9110 §8.4.1.2); some clients send raw
        // deflate, which decoders such as Node's also accept. Both paths
        // require consuming every input byte so trailing payloads cannot
        // smuggle past WAF inspection.
        "deflate" => {
            let mut zlib_trailing = false;
            let zlib_res = (|| {
                let mut dec = flate2::bufread::ZlibDecoder::new(data);
                let res = read_all(&mut dec, limit, budget)?;
                if dec.total_in() as usize != data.len() || !dec.into_inner().is_empty() {
                    zlib_trailing = true;
                    return Err(CodingError::Corrupt);
                }
                Ok(res)
            })();
            match zlib_res {
                Ok((out, permit)) => {
                    if raw_deflate_decodes_differently(data, limit, true, &out) {
                        return Err(CodingError::Corrupt);
                    }
                    Ok((out, permit))
                }
                Err(CodingError::Corrupt) if zlib_trailing => Err(CodingError::Corrupt),
                Err(CodingError::Corrupt) => {
                    let mut dec = flate2::bufread::DeflateDecoder::new(data);
                    let res = read_all(&mut dec, limit, budget)?;
                    if dec.total_in() as usize != data.len() || !dec.into_inner().is_empty() {
                        return Err(CodingError::Corrupt);
                    }
                    Ok(res)
                }
                other => other,
            }
        }
        "br" => decode_brotli(data, limit, budget),
        "zstd" => {
            let mut decoder =
                zstd::stream::read::Decoder::with_buffer(data).map_err(|_| CodingError::Corrupt)?;
            // Cap the zstd decompression window relative to `limit` (1 KiB..=4 MiB)
            // so a 20-byte frame cannot force libzstd's default 128 MiB window
            // allocation per concurrent request.
            let max_wlog = limit
                .max(1024)
                .next_power_of_two()
                .trailing_zeros()
                .clamp(10, 22);
            decoder
                .window_log_max(max_wlog)
                .map_err(|_| CodingError::Corrupt)?;
            let res = read_all(&mut decoder, limit, budget)?;
            if !decoder.finish().is_empty() {
                return Err(CodingError::Corrupt);
            }
            Ok(res)
        }
        other => Err(CodingError::Unsupported(other.to_string())),
    }
}

fn decode_brotli(
    data: &[u8],
    limit: usize,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>), CodingError> {
    use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};

    let mut state = BrotliState::new(
        StandardAlloc::default(),
        StandardAlloc::default(),
        StandardAlloc::default(),
    );
    let mut available_in = data.len();
    let mut input_offset = 0usize;
    let mut total_out = 0usize;
    let mut out = Vec::new();
    let mut permit = match budget {
        Some(b) => Some(b.try_reserve(0).ok_or(CodingError::BudgetExceeded)?),
        None => None,
    };
    let mut buf = [0u8; 8192];
    loop {
        let mut available_out = buf.len();
        let mut output_offset = 0usize;
        let res = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            data,
            &mut available_out,
            &mut output_offset,
            &mut buf,
            &mut total_out,
            &mut state,
        );
        if output_offset > 0 {
            if out.len().saturating_add(output_offset) > limit {
                return Err(CodingError::TooLarge);
            }
            if let Some(p) = permit.as_mut()
                && !p.try_grow(output_offset)
            {
                return Err(CodingError::BudgetExceeded);
            }
            out.extend_from_slice(&buf[..output_offset]);
        }
        match res {
            BrotliResult::ResultSuccess => {
                if available_in != 0 || input_offset != data.len() {
                    return Err(CodingError::Corrupt);
                }
                return Ok((out, permit));
            }
            BrotliResult::NeedsMoreOutput => continue,
            BrotliResult::NeedsMoreInput | BrotliResult::ResultFailure => {
                return Err(CodingError::Corrupt);
            }
        }
    }
}

fn read_all(
    mut reader: impl Read,
    limit: usize,
    budget: Option<&std::sync::Arc<crate::bulkhead::MemoryBudget>>,
) -> Result<(Vec<u8>, Option<crate::bulkhead::MemoryPermit>), CodingError> {
    let mut out = Vec::new();
    let mut permit = match budget {
        Some(b) => Some(b.try_reserve(0).ok_or(CodingError::BudgetExceeded)?),
        None => None,
    };
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).map_err(|_| CodingError::Corrupt)?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > limit {
            return Err(CodingError::TooLarge);
        }
        if let Some(p) = permit.as_mut()
            && !p.try_grow(n)
        {
            return Err(CodingError::BudgetExceeded);
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok((out, permit))
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use http::HeaderValue;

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

    #[test]
    fn trailing_bytes_and_budget_exhaustion_are_rejected() {
        let trailing = b"TRAILING";
        let mut gz = gzip(TEXT);
        gz.extend_from_slice(trailing);
        assert_eq!(
            decoded(&headers("gzip"), &gz, 1024),
            Err(CodingError::Corrupt)
        );

        let mut zl = zlib(TEXT);
        zl.extend_from_slice(trailing);
        assert_eq!(
            decoded(&headers("deflate"), &zl, 1024),
            Err(CodingError::Corrupt)
        );

        let mut raw = raw_deflate(TEXT);
        raw.extend_from_slice(trailing);
        assert_eq!(
            decoded(&headers("deflate"), &raw, 1024),
            Err(CodingError::Corrupt)
        );

        let mut br = brotli(TEXT);
        br.extend_from_slice(trailing);
        assert_eq!(
            decoded(&headers("br"), &br, 1024),
            Err(CodingError::Corrupt)
        );

        let mut zs = zstd::encode_all(TEXT, 3).unwrap();
        zs.extend_from_slice(trailing);
        assert_eq!(
            decoded(&headers("zstd"), &zs, 1024),
            Err(CodingError::Corrupt)
        );

        let budget = crate::bulkhead::MemoryBudget::new(16, None);
        assert!(matches!(
            decoded_with_budget(&headers("gzip"), &gzip(TEXT), 1024, Some(&budget)),
            Err(CodingError::BudgetExceeded)
        ));
    }
}
