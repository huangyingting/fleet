//! Response compression for sites with `compress` (replacing tower-http's
//! `CompressionLayer`): gzip, brotli or zstd, whichever the client's
//! `Accept-Encoding` ranks highest (zstd, then brotli, then gzip when it
//! ranks them alike). Not for responses that are already encoded or
//! partial, nor event streams, gRPC, images other than SVG, or bodies
//! known to be under 32 bytes.
//!
//! A streamed body is compressed as it comes: what has been compressed is
//! flushed out whenever the upstream has nothing more yet, so a stream
//! is no later than uncompressed.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http_body::{Body as HttpBody, Frame, SizeHint};
use std::io::Write;
use wafi_http::router::Response;

/// Bodies known to be smaller than this are sent as they are.
const MIN_SIZE: u64 = 32;
/// Compressed output is sent once this much has gathered.
const OUT_PIECE: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Coding {
    Gzip,
    Brotli,
    Zstd,
}

impl Coding {
    fn name(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
        }
    }
}

/// The coding to use for a client sending these request headers.
fn choose(request: &HeaderMap) -> Option<Coding> {
    let mut best: Option<(f32, Coding)> = None;
    // Later wins ties: zstd, then brotli, then gzip.
    for coding in [Coding::Gzip, Coding::Brotli, Coding::Zstd] {
        let q = crate::static_files::quality(request, coding.name());
        if q > 0.0 && best.is_none_or(|(b, _)| q >= b) {
            best = Some((q, coding));
        }
    }
    best.map(|(_, c)| c)
}

/// Whether a response may be compressed.
fn compressible(response: &Response) -> bool {
    let headers = response.headers();
    if headers.contains_key(header::CONTENT_ENCODING) || headers.contains_key(header::CONTENT_RANGE)
    {
        return false;
    }
    if matches!(response.status().as_u16(), 101 | 204 | 304) {
        return false;
    }
    if response
        .body()
        .size_hint()
        .exact()
        .is_some_and(|n| n < MIN_SIZE)
    {
        return false;
    }
    let media = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase())
        .unwrap_or_default();
    !(media == "text/event-stream"
        || media.starts_with("application/grpc")
        || (media.starts_with("image/") && media != "image/svg+xml"))
}

/// `response`, compressed for a client that sent `request` headers, if
/// it may be.
pub fn response(request: &HeaderMap, mut response: Response) -> Response {
    let Some(coding) = choose(request) else {
        return response;
    };
    if !compressible(&response) {
        return response;
    }
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_ENCODING,
        HeaderValue::from_static(coding.name()),
    );
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::ACCEPT_RANGES);
    headers.append(header::VARY, HeaderValue::from_static("accept-encoding"));
    let (parts, body) = response.into_parts();
    let body = match body.try_into_bytes() {
        // Whole already: compressed at once.
        Ok(bytes) => {
            let mut encoder = Encoder::new(coding);
            let out = encoder
                .write(&bytes)
                .and_then(|()| encoder.finish())
                .unwrap_or_default();
            wafi_http::Body::from(Bytes::from(out))
        }
        Err(body) => wafi_http::Body::from_body(Compressed {
            inner: body,
            encoder: Some(Encoder::new(coding)),
            unflushed: false,
        }),
    };
    http::Response::from_parts(parts, body)
}

enum Encoder {
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>),
    Zstd(zstd::stream::write::Encoder<'static, Vec<u8>>),
}

impl Encoder {
    /// Levels as tower-http's defaults: gzip 6, brotli 4, zstd 3.
    fn new(coding: Coding) -> Self {
        match coding {
            Coding::Gzip => Self::Gzip(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::new(6),
            )),
            Coding::Brotli => Self::Brotli(Box::new(brotli::CompressorWriter::new(
                Vec::new(),
                4096,
                4,
                22,
            ))),
            Coding::Zstd => {
                Self::Zstd(zstd::stream::write::Encoder::new(Vec::new(), 3).expect("zstd level 3"))
            }
        }
    }

    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Gzip(e) => e.write_all(data),
            Self::Brotli(e) => e.write_all(data),
            Self::Zstd(e) => e.write_all(data),
        }
    }

    /// Everything written so far, compressed and taken.
    fn flush(&mut self) -> std::io::Result<Vec<u8>> {
        match self {
            Self::Gzip(e) => {
                e.flush()?;
                Ok(std::mem::take(e.get_mut()))
            }
            Self::Brotli(e) => {
                e.flush()?;
                Ok(std::mem::take(e.get_mut()))
            }
            Self::Zstd(e) => {
                e.flush()?;
                Ok(std::mem::take(e.get_mut()))
            }
        }
    }

    /// The compressed output not taken yet, without flushing.
    fn take(&mut self) -> Vec<u8> {
        match self {
            Self::Gzip(e) => std::mem::take(e.get_mut()),
            Self::Brotli(e) => std::mem::take(e.get_mut()),
            Self::Zstd(e) => std::mem::take(e.get_mut()),
        }
    }

    fn buffered(&mut self) -> usize {
        match self {
            Self::Gzip(e) => e.get_ref().len(),
            Self::Brotli(e) => e.get_ref().len(),
            Self::Zstd(e) => e.get_ref().len(),
        }
    }

    /// The end of the stream: the rest of the output.
    fn finish(self) -> std::io::Result<Vec<u8>> {
        match self {
            Self::Gzip(e) => e.finish(),
            Self::Brotli(e) => Ok(e.into_inner()),
            Self::Zstd(e) => e.finish(),
        }
    }
}

/// A streamed body, compressed.
struct Compressed {
    inner: wafi_http::Body,
    /// `None` once finished.
    encoder: Option<Encoder>,
    /// Input written since the last flush.
    unflushed: bool,
}

impl HttpBody for Compressed {
    type Data = Bytes;
    type Error = wafi_http::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        loop {
            let Some(encoder) = this.encoder.as_mut() else {
                return Poll::Ready(None);
            };
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    let Ok(data) = frame.into_data() else {
                        // (Trailers are dropped, as with tower-http.)
                        continue;
                    };
                    if let Err(e) = encoder.write(&data) {
                        this.encoder = None;
                        return Poll::Ready(Some(Err(wafi_http::Error::new(e))));
                    }
                    this.unflushed = true;
                    if encoder.buffered() >= OUT_PIECE {
                        let out = encoder.take();
                        return Poll::Ready(Some(Ok(Frame::data(out.into()))));
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    this.encoder = None;
                    return Poll::Ready(Some(Err(e)));
                }
                Poll::Ready(None) => {
                    let encoder = this.encoder.take().expect("checked above");
                    return match encoder.finish() {
                        Ok(out) if out.is_empty() => Poll::Ready(None),
                        Ok(out) => Poll::Ready(Some(Ok(Frame::data(out.into())))),
                        Err(e) => Poll::Ready(Some(Err(wafi_http::Error::new(e)))),
                    };
                }
                Poll::Pending => {
                    // Nothing more yet: send what there is.
                    if !this.unflushed {
                        return Poll::Pending;
                    }
                    this.unflushed = false;
                    return match encoder.flush() {
                        Ok(out) if out.is_empty() => Poll::Pending,
                        Ok(out) => Poll::Ready(Some(Ok(Frame::data(out.into())))),
                        Err(e) => {
                            this.encoder = None;
                            Poll::Ready(Some(Err(wafi_http::Error::new(e))))
                        }
                    };
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.encoder.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn accept(v: &'static str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static(v));
        h
    }

    fn decode(coding: &str, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        match coding {
            "gzip" => {
                flate2::read::GzDecoder::new(bytes)
                    .read_to_end(&mut out)
                    .unwrap();
            }
            "br" => {
                brotli_decompressor::Decompressor::new(bytes, 4096)
                    .read_to_end(&mut out)
                    .unwrap();
            }
            "zstd" => {
                out = zstd::stream::decode_all(bytes).unwrap();
            }
            _ => unreachable!(),
        }
        out
    }

    #[test]
    fn negotiation() {
        assert_eq!(choose(&accept("gzip")), Some(Coding::Gzip));
        assert_eq!(choose(&accept("gzip, br")), Some(Coding::Brotli));
        assert_eq!(choose(&accept("gzip, br, zstd")), Some(Coding::Zstd));
        assert_eq!(choose(&accept("gzip;q=1, br;q=0.5")), Some(Coding::Gzip));
        assert_eq!(choose(&accept("identity")), None);
        assert_eq!(choose(&accept("*;q=0")), None);
        assert_eq!(choose(&HeaderMap::new()), None);
    }

    #[tokio::test]
    async fn whole_and_streamed_bodies_round_trip() {
        let text: Vec<u8> = (0..200_000).map(|i| b"abcdefgh "[i % 9]).collect();
        for (accepts, coding) in [("gzip", "gzip"), ("br", "br"), ("zstd", "zstd")] {
            let whole = http::Response::new(wafi_http::Body::from(text.clone()));
            let r = response(&accept(accepts), whole);
            assert_eq!(r.headers()[header::CONTENT_ENCODING], coding);
            let bytes = http_body_util::BodyExt::collect(r.into_body())
                .await
                .unwrap()
                .to_bytes();
            assert!(bytes.len() < text.len() / 10);
            assert_eq!(decode(coding, &bytes), text);

            let pieces: Vec<Result<Bytes, std::io::Error>> = text
                .chunks(7000)
                .map(|c| Ok(Bytes::copy_from_slice(c)))
                .collect();
            let streamed = http::Response::new(wafi_http::Body::from_stream(
                futures_util::stream::iter(pieces),
            ));
            let r = response(&accept(accepts), streamed);
            let bytes = http_body_util::BodyExt::collect(r.into_body())
                .await
                .unwrap()
                .to_bytes();
            assert_eq!(decode(coding, &bytes), text);
        }
    }

    #[test]
    fn what_is_left_alone() {
        let with = |name: header::HeaderName, value: &'static str| {
            let mut r = http::Response::new(wafi_http::Body::from(vec![b'x'; 100]));
            r.headers_mut()
                .insert(name, HeaderValue::from_static(value));
            response(&accept("gzip"), r)
        };
        assert!(
            !with(header::CONTENT_TYPE, "text/event-stream")
                .headers()
                .contains_key(header::CONTENT_ENCODING)
        );
        assert!(
            !with(header::CONTENT_TYPE, "image/png")
                .headers()
                .contains_key(header::CONTENT_ENCODING)
        );
        assert!(
            with(header::CONTENT_TYPE, "image/svg+xml")
                .headers()
                .contains_key(header::CONTENT_ENCODING)
        );
        assert_eq!(
            with(header::CONTENT_ENCODING, "br").headers()[header::CONTENT_ENCODING],
            "br"
        );
        let tiny = response(
            &accept("gzip"),
            http::Response::new(wafi_http::Body::from("tiny")),
        );
        assert!(!tiny.headers().contains_key(header::CONTENT_ENCODING));
    }
}
