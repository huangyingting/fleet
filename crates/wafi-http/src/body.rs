//! Zero-allocation inline HTTP body for WaFi's hot path.
//!
//! Unlike `axum::body::Body` (which heap-boxes every `Full<Bytes>` response in
//! an `UnsyncBoxBody`), [`Body`] stores empty and single-buffer bodies inline
//! so typical responses and buffered requests incur zero heap allocations and
//! zero dynamic-dispatch hops.

#![forbid(unsafe_code)]

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Bytes, BytesMut};
use http_body::{Body as HttpBody, Frame, SizeHint};

/// Type-erased body error (drop-in replacement for `axum::Error`).
pub struct Error {
    inner: Box<dyn std::error::Error + Send + Sync + 'static>,
}

impl Error {
    #[inline]
    pub fn new<E>(err: E) -> Self
    where
        E: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    {
        Self { inner: err.into() }
    }

    #[inline]
    pub fn into_inner(self) -> Box<dyn std::error::Error + Send + Sync + 'static> {
        self.inner
    }
}

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.inner, f)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.inner)
    }
}

/// Error returned by [`to_bytes`] when a body exceeds the configured byte limit.
#[derive(Debug)]
pub struct LengthLimitError {
    pub limit: usize,
}

impl fmt::Display for LengthLimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "body exceeded length limit of {} bytes", self.limit)
    }
}

impl std::error::Error for LengthLimitError {}

type DynBody = Pin<Box<dyn HttpBody<Data = Bytes, Error = Error> + Send + 'static>>;

enum Repr {
    Empty,
    Full(Option<Bytes>),
    Boxed(DynBody),
}

/// Inline HTTP body used throughout WaFi's request/response pipeline.
pub struct Body {
    repr: Repr,
}

impl Body {
    /// An empty body (zero allocations).
    #[inline]
    pub const fn empty() -> Self {
        Self { repr: Repr::Empty }
    }

    /// Wrap any `http_body::Body` with `Data = Bytes`.
    pub fn new<B>(body: B) -> Self
    where
        B: HttpBody<Data = Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    {
        Self {
            repr: Repr::Boxed(Box::pin(MapErrBody {
                inner: Box::pin(body),
            })),
        }
    }

    /// Construct a body from an already-`Error`-typed `http_body::Body` without
    /// adding a `MapErrBody` wrapper.
    pub fn from_body<B>(body: B) -> Self
    where
        B: HttpBody<Data = Bytes, Error = Error> + Send + 'static,
    {
        Self {
            repr: Repr::Boxed(Box::pin(body)),
        }
    }

    /// Construct a streaming body from a channel receiver of data/trailer frames.
    pub fn from_frame_channel(
        rx: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, Error>>,
    ) -> Self {
        Self {
            repr: Repr::Boxed(Box::pin(ChannelFrameBody { rx })),
        }
    }

    /// Construct a streaming body from a `futures_util::Stream`-like async
    /// stream of `Result<O, E>` data chunks.
    pub fn from_stream<S, O, E>(stream: S) -> Self
    where
        S: futures_core::Stream<Item = Result<O, E>> + Send + 'static,
        O: Into<Bytes> + 'static,
        E: Into<Box<dyn std::error::Error + Send + Sync + 'static>> + 'static,
    {
        Self {
            repr: Repr::Boxed(Box::pin(StreamBody {
                stream: Box::pin(stream),
            })),
        }
    }

    /// A streaming body of what `rx`'s senders send, ending when they are
    /// all gone. The receiver is polled directly, in one allocation
    /// (tokio-stream's `ReceiverStream` through [`Body::from_stream`] took
    /// two, and an adapter's poll).
    pub fn from_channel<O, E>(rx: tokio::sync::mpsc::Receiver<Result<O, E>>) -> Self
    where
        O: Into<Bytes> + Send + 'static,
        E: Into<Box<dyn std::error::Error + Send + Sync + 'static>> + Send + 'static,
    {
        Self {
            repr: Repr::Boxed(Box::pin(ChannelBody { rx })),
        }
    }

    /// Zero-copy fast path: if the body is empty or a single inline `Bytes`
    /// buffer, consume it immediately without polling.
    #[inline]
    pub fn try_into_bytes(self) -> Result<Bytes, Self> {
        match self.repr {
            Repr::Empty => Ok(Bytes::new()),
            Repr::Full(Some(b)) => Ok(b),
            Repr::Full(None) => Ok(Bytes::new()),
            other => Err(Self { repr: other }),
        }
    }

    /// Returns a view of the inline bytes if this body is `Empty` or `Full`.
    #[inline]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match &self.repr {
            Repr::Empty => Some(&[]),
            Repr::Full(Some(b)) => Some(b.as_ref()),
            Repr::Full(None) => Some(&[]),
            Repr::Boxed(_) => None,
        }
    }

    /// Convert this body into a `Stream` of data chunks (`Bytes`), ignoring
    /// trailer frames.
    #[inline]
    pub fn into_data_stream(self) -> BodyDataStream {
        BodyDataStream { body: self }
    }
}

impl Default for Body {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.repr {
            Repr::Empty => f.write_str("Body::Empty"),
            Repr::Full(Some(b)) => f.debug_tuple("Body::Full").field(&b.len()).finish(),
            Repr::Full(None) => f.write_str("Body::Full(consumed)"),
            Repr::Boxed(_) => f.write_str("Body::Boxed(..)"),
        }
    }
}

impl From<()> for Body {
    #[inline]
    fn from(_: ()) -> Self {
        Self::empty()
    }
}

impl From<Bytes> for Body {
    #[inline]
    fn from(bytes: Bytes) -> Self {
        if bytes.is_empty() {
            Self::empty()
        } else {
            Self {
                repr: Repr::Full(Some(bytes)),
            }
        }
    }
}

impl From<Vec<u8>> for Body {
    #[inline]
    fn from(vec: Vec<u8>) -> Self {
        Self::from(Bytes::from(vec))
    }
}

impl From<&'static [u8]> for Body {
    #[inline]
    fn from(slice: &'static [u8]) -> Self {
        Self::from(Bytes::from_static(slice))
    }
}

impl From<String> for Body {
    #[inline]
    fn from(s: String) -> Self {
        Self::from(Bytes::from(s))
    }
}

impl From<&'static str> for Body {
    #[inline]
    fn from(s: &'static str) -> Self {
        Self::from(Bytes::from_static(s.as_bytes()))
    }
}

impl From<crate::h1::server::ServerBody> for Body {
    #[inline]
    fn from(body: crate::h1::server::ServerBody) -> Self {
        match body {
            crate::h1::server::ServerBody::Empty => Self::empty(),
            crate::h1::server::ServerBody::Full(Some(b)) => Self::from(b),
            crate::h1::server::ServerBody::Full(None) => Self::empty(),
            stream => Self::new(stream),
        }
    }
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut self.get_mut().repr {
            Repr::Empty => Poll::Ready(None),
            Repr::Full(slot) => match slot.take() {
                Some(bytes) if !bytes.is_empty() => Poll::Ready(Some(Ok(Frame::data(bytes)))),
                _ => Poll::Ready(None),
            },
            Repr::Boxed(inner) => inner.as_mut().poll_frame(cx),
        }
    }

    #[inline]
    fn is_end_stream(&self) -> bool {
        match &self.repr {
            Repr::Empty => true,
            Repr::Full(slot) => slot.as_ref().is_none_or(Bytes::is_empty),
            Repr::Boxed(inner) => inner.is_end_stream(),
        }
    }

    #[inline]
    fn size_hint(&self) -> SizeHint {
        match &self.repr {
            Repr::Empty => SizeHint::with_exact(0),
            Repr::Full(Some(b)) => SizeHint::with_exact(b.len() as u64),
            Repr::Full(None) => SizeHint::with_exact(0),
            Repr::Boxed(inner) => inner.size_hint(),
        }
    }
}

/// Collect a [`Body`] into a contiguous [`Bytes`] buffer, failing if the
/// accumulated length exceeds `limit` bytes.
pub async fn to_bytes(body: Body, limit: usize) -> Result<Bytes, Error> {
    match body.repr {
        Repr::Empty | Repr::Full(None) => Ok(Bytes::new()),
        Repr::Full(Some(b)) => {
            if b.len() > limit {
                return Err(Error::new(LengthLimitError { limit }));
            }
            Ok(b)
        }
        Repr::Boxed(mut inner) => {
            let hint = inner.size_hint();
            if hint.lower() > limit as u64 {
                return Err(Error::new(LengthLimitError { limit }));
            }
            let mut first: Option<Bytes> = None;
            let mut buf: Option<BytesMut> = None;
            let mut total: usize = 0;

            while let Some(frame) = std::future::poll_fn(|cx| inner.as_mut().poll_frame(cx)).await {
                let frame = frame?;
                if let Ok(data) = frame.into_data() {
                    if data.is_empty() {
                        continue;
                    }
                    total = total
                        .checked_add(data.len())
                        .ok_or_else(|| Error::new(LengthLimitError { limit }))?;
                    if total > limit {
                        return Err(Error::new(LengthLimitError { limit }));
                    }
                    if let Some(acc) = buf.as_mut() {
                        acc.extend_from_slice(&data);
                    } else if let Some(prev) = first.take() {
                        // Cap upfront pre-allocation from untrusted Content-Length hints
                        // so a peer sending `Content-Length: 16 MiB` + two 1-byte frames
                        // cannot force a 16 MiB allocation before delivering bytes.
                        const MAX_PREALLOC: usize = 64 * 1024;
                        let hint_cap = hint
                            .exact()
                            .map(|e| (e as usize).min(limit).min(MAX_PREALLOC))
                            .unwrap_or(0);
                        let cap = (prev.len() + data.len()).max(hint_cap);
                        let mut acc = BytesMut::with_capacity(cap);
                        acc.extend_from_slice(&prev);
                        acc.extend_from_slice(&data);
                        buf = Some(acc);
                    } else {
                        first = Some(data);
                    }
                }
            }

            if let Some(acc) = buf {
                Ok(acc.freeze())
            } else {
                Ok(first.unwrap_or_default())
            }
        }
    }
}

/// Stream of data chunks yielded by [`Body::into_data_stream`].
pub struct BodyDataStream {
    body: Body,
}

impl futures_core::Stream for BodyDataStream {
    type Item = Result<Bytes, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match Pin::new(&mut self.body).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(Some(Ok(frame))) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        return Poll::Ready(Some(Ok(data)));
                    }
                }
            }
        }
    }
}

struct MapErrBody<B> {
    inner: Pin<Box<B>>,
}

impl<B> HttpBody for MapErrBody<B>
where
    B: HttpBody<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
{
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.inner.as_mut().poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(Error::new(e)))),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

struct ChannelFrameBody {
    rx: tokio::sync::mpsc::Receiver<Result<Frame<Bytes>, Error>>,
}

impl HttpBody for ChannelFrameBody {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx.poll_recv(cx)
    }
}

struct ChannelBody<O, E> {
    rx: tokio::sync::mpsc::Receiver<Result<O, E>>,
}

impl<O, E> HttpBody for ChannelBody<O, E>
where
    O: Into<Bytes>,
    E: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
{
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(Frame::data(chunk.into())))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(Error::new(e)))),
        }
    }
}

struct StreamBody<S> {
    stream: Pin<Box<S>>,
}

impl<S, O, E> HttpBody for StreamBody<S>
where
    S: futures_core::Stream<Item = Result<O, E>>,
    O: Into<Bytes>,
    E: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
{
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.stream.as_mut().poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(chunk))) => Poll::Ready(Some(Ok(Frame::data(chunk.into())))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(Error::new(e)))),
        }
    }
}

#[cfg(test)]
mod channel_tests {
    use super::*;

    #[tokio::test]
    async fn a_channel_body_yields_what_is_sent_then_ends() {
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
        let body = Body::from_channel(rx);
        tokio::spawn(async move {
            for part in ["data: 1\n\n", "data: 2\n\n"] {
                tx.send(Ok(Bytes::from_static(part.as_bytes())))
                    .await
                    .unwrap();
            }
        });
        let all = to_bytes(body, 1024).await.unwrap();
        assert_eq!(&all[..], b"data: 1\n\ndata: 2\n\n");

        // A sent error ends the body with it.
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(2);
        tx.send(Ok(Bytes::from_static(b"x"))).await.unwrap();
        tx.send(Err(std::io::Error::other("upstream reset")))
            .await
            .unwrap();
        let error = to_bytes(Body::from_channel(rx), 1024).await.unwrap_err();
        assert!(error.to_string().contains("upstream reset"), "{error}");
    }
}
