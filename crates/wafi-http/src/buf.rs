//! Reusable unzeroed connection I/O buffers.
//!
//! Reads go straight into `Vec<u8>`'s spare capacity via
//! `tokio::io::AsyncReadExt::read_buf` (which wraps `ReadBuf::uninit`), so
//! buffers are never zero-initialised and require zero `unsafe` code here.

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::future::Future;
use std::io;
use std::ops::{Deref, DerefMut};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt};

/// A `Vec<u8>` owned by a connection that automatically returns itself to the
/// current thread's warm buffer pool on drop.
pub struct PooledBuf(Vec<u8>);

impl PooledBuf {
    #[inline]
    pub fn new() -> Self {
        Self(take_buf())
    }
}

impl Default for PooledBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl Deref for PooledBuf {
    type Target = Vec<u8>;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for PooledBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        put_buf(std::mem::take(&mut self.0));
    }
}

/// Default initial buffer capacity for HTTP connection read/write buffers.
pub const DEFAULT_BUF_CAP: usize = 16 * 1024;
/// Maximum buffer capacity retained in the thread-local pool (larger
/// buffers are dropped after the connection closes so a single huge request
/// cannot bloat idle memory).
const MAX_POOLED_CAP: usize = 64 * 1024;
/// Maximum idle buffers kept per thread.
const MAX_POOLED_BUFS: usize = 256;

thread_local! {
    static BUF_POOL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// Take a warm unzeroed buffer of at least `DEFAULT_BUF_CAP` bytes from the
/// current thread's pool, or allocate one without zeroing.
pub fn take_buf() -> Vec<u8> {
    BUF_POOL
        .try_with(|pool| pool.borrow_mut().pop())
        .ok()
        .flatten()
        .unwrap_or_else(|| Vec::with_capacity(DEFAULT_BUF_CAP))
}

/// Return a buffer to the current thread's pool for reuse.
pub fn put_buf(mut buf: Vec<u8>) {
    buf.clear();
    if buf.capacity() < DEFAULT_BUF_CAP || buf.capacity() > MAX_POOLED_CAP {
        return;
    }
    let _ = BUF_POOL.try_with(|pool| {
        let mut pool = pool.borrow_mut();
        if pool.len() < MAX_POOLED_BUFS {
            pool.push(buf);
        }
    });
}

/// A cursor-backed reusable byte buffer for reading from a socket without
/// `BytesMut::split_to` reference-count churn or zero-initialised allocations.
pub struct ConnBuf {
    buf: Vec<u8>,
    pos: usize,
}

impl ConnBuf {
    /// Acquire a warm buffer from the thread-local pool.
    pub fn new() -> Self {
        Self {
            buf: take_buf(),
            pos: 0,
        }
    }

    /// Create with a specific initial capacity (unpooled allocation if larger).
    pub fn with_capacity(cap: usize) -> Self {
        let mut buf = take_buf();
        if buf.capacity() < cap {
            buf.reserve(cap - buf.len());
        }
        Self { buf, pos: 0 }
    }

    /// Unread bytes currently buffered.
    #[inline]
    pub fn filled(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    /// Number of unread bytes currently buffered.
    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len() - self.pos
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    /// Consume `n` bytes from the front. Resets both cursors to 0 in O(1)
    /// once the buffer becomes empty (the common keep-alive case).
    #[inline]
    pub fn consume(&mut self, n: usize) {
        debug_assert!(n <= self.len());
        self.pos += n;
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
    }

    /// Append bytes directly (used for tests or prefix injection).
    #[inline]
    pub fn extend_from_slice(&mut self, data: &[u8]) {
        if self.pos > 0 && self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        self.buf.extend_from_slice(data);
    }

    /// Clear all buffered data while retaining allocation.
    #[inline]
    pub fn clear(&mut self) {
        self.buf.clear();
        self.pos = 0;
    }

    /// Compact unread bytes to the start of the backing allocation so spare
    /// capacity can be reused without growing the `Vec`.
    #[inline]
    pub fn compact(&mut self) {
        if self.pos == 0 {
            return;
        }
        let rem = self.buf.len() - self.pos;
        if rem == 0 {
            self.buf.clear();
        } else {
            self.buf.copy_within(self.pos.., 0);
            self.buf.truncate(rem);
        }
        self.pos = 0;
    }

    /// Ensure at least `min_spare` bytes of spare capacity are available
    /// without exceeding `max_cap` total unread bytes; compacts first before
    /// reallocating.
    #[inline]
    pub fn ensure_spare(&mut self, min_spare: usize) {
        let spare = self.buf.capacity() - self.buf.len();
        if spare >= min_spare {
            return;
        }
        if self.pos > 0 {
            self.compact();
            let spare = self.buf.capacity() - self.buf.len();
            if spare >= min_spare {
                return;
            }
        }
        self.buf.reserve(min_spare);
    }

    /// Read more bytes from `io` into spare capacity without zeroing.
    /// Returns the number of bytes read (`0` means clean EOF).
    pub async fn read_more<R: AsyncRead + Unpin>(
        &mut self,
        io: &mut R,
        min_spare: usize,
    ) -> io::Result<usize> {
        self.ensure_spare(min_spare);
        io.read_buf(&mut self.buf).await
    }

    /// Poll-based version of [`Self::read_more`] for `http_body::Body::poll_frame`
    /// and custom connection state machines (zero stack buffer zeroing, zero unsafe).
    #[inline]
    pub fn poll_read_more<R: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut R,
        min_spare: usize,
    ) -> Poll<io::Result<usize>> {
        self.ensure_spare(min_spare);
        let fut = std::pin::pin!(io.read_buf(&mut self.buf));
        fut.poll(cx)
    }

    /// Extract the remaining unread bytes into a freshly owned `Vec<u8>`
    /// (used only on protocol upgrade handoff, e.g. WebSocket 101).
    pub fn take_remaining(&mut self) -> Vec<u8> {
        if self.is_empty() {
            return Vec::new();
        }
        let out = self.filled().to_vec();
        self.clear();
        out
    }
}

impl Default for ConnBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ConnBuf {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.buf);
        put_buf(buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consume_and_compact_keep_allocation() {
        let mut b = ConnBuf::new();
        let cap = b.buf.capacity();
        assert!(cap >= DEFAULT_BUF_CAP);
        b.extend_from_slice(b"hello world");
        assert_eq!(b.filled(), b"hello world");
        b.consume(6);
        assert_eq!(b.filled(), b"world");
        b.compact();
        assert_eq!(b.filled(), b"world");
        assert_eq!(b.pos, 0);
        b.consume(5);
        assert!(b.is_empty());
        assert_eq!(b.pos, 0);
        assert_eq!(b.buf.capacity(), cap);
    }
}
