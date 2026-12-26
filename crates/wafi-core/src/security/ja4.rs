//! JA4 TLS client fingerprints (FoxIO JA4 specification).
//!
//! The TLS ClientHello is peeked from the TCP stream before the handshake,
//! fingerprinted, and kept for the life of the connection, keyed by the
//! peer address so request handlers can look it up.

use std::net::SocketAddr;
use std::sync::Arc;

use dashmap::DashMap;
use sha2::{Digest, Sha256};

const MAX_HELLO: usize = 16 * 1024 + 5;

fn grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

fn u16s(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect()
}

fn hash12(text: &str) -> String {
    if text.is_empty() {
        return "000000000000".into();
    }
    wafi_common::hex::encode(Sha256::digest(text.as_bytes()))[..12].to_string()
}

fn join(values: &[u16]) -> String {
    values
        .iter()
        .map(|v| format!("{v:04x}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// Total bytes of the TLS record holding the ClientHello, once its header
/// has arrived; None if this is not a TLS handshake.
pub fn record_len(prefix: &[u8]) -> Option<usize> {
    if prefix.len() < 5 || prefix[0] != 0x16 || prefix[1] != 0x03 {
        return None;
    }
    Some(5 + u16::from_be_bytes([prefix[3], prefix[4]]) as usize)
}

/// Outcome of reassembling one or more consecutive TLS Handshake (`0x16`)
/// records into a single `ClientHello` handshake body.
enum HelloAssembly<'a> {
    /// Complete ClientHello body (after the 4-byte Handshake header) and total
    /// raw record bytes consumed.
    Complete {
        body: std::borrow::Cow<'a, [u8]>,
        total_bytes: usize,
    },
    /// First TLS Handshake record is complete, not a ClientHello (`msg_type != 1`).
    OtherHandshake { total_bytes: usize },
    /// Valid TLS Handshake prefix; more bytes are required to complete the
    /// ClientHello (still within `MAX_HELLO`).
    Incomplete,
    /// Not a TLS Handshake record at all (e.g., plaintext HTTP on a TLS port).
    NotTls,
    /// Malformed or oversized TLS Handshake record (empty record, length >
    /// `MAX_HELLO`, or non-handshake record interleaved mid-ClientHello).
    Malformed(&'static str),
}

fn reassemble_client_hello(buf: &[u8]) -> HelloAssembly<'_> {
    if buf.is_empty() {
        return HelloAssembly::Incomplete;
    }
    if buf[0] != 0x16 || (buf.len() >= 2 && buf[1] != 0x03) {
        return HelloAssembly::NotTls;
    }
    if buf.len() < 5 {
        return HelloAssembly::Incomplete;
    }
    let rec0_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if rec0_len == 0 {
        return HelloAssembly::Malformed("empty TLS handshake record");
    }
    let rec0_end = 5 + rec0_len;
    if rec0_end > MAX_HELLO {
        return HelloAssembly::Malformed("TLS ClientHello exceeds inspection limit");
    }
    if buf.len() < rec0_end {
        // Early bound check if the 4-byte Handshake header already arrived.
        if buf.len() >= 9 && buf[5] == 0x01 {
            let hello_len =
                ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
            if 4 + hello_len > MAX_HELLO {
                return HelloAssembly::Malformed("TLS ClientHello exceeds inspection limit");
            }
        }
        return HelloAssembly::Incomplete;
    }

    let frag0 = &buf[5..rec0_end];
    if frag0[0] != 0x01 {
        return HelloAssembly::OtherHandshake {
            total_bytes: rec0_end,
        };
    }
    // Single-record fast path (zero allocation).
    if frag0.len() >= 4 {
        let hello_len =
            ((frag0[1] as usize) << 16) | ((frag0[2] as usize) << 8) | (frag0[3] as usize);
        if 4 + hello_len > MAX_HELLO {
            return HelloAssembly::Malformed("TLS ClientHello exceeds inspection limit");
        }
        if frag0.len() >= 4 + hello_len {
            return HelloAssembly::Complete {
                body: std::borrow::Cow::Borrowed(&frag0[4..4 + hello_len]),
                total_bytes: rec0_end,
            };
        }
    }

    // Multi-record reassembly per RFC 8446 §5.1 / RFC 5246 §6.2.1.
    let mut assembled = Vec::with_capacity(frag0.len().max(256));
    assembled.extend_from_slice(frag0);
    let mut offset = rec0_end;
    loop {
        if assembled.len() >= 4 {
            let hello_len = ((assembled[1] as usize) << 16)
                | ((assembled[2] as usize) << 8)
                | (assembled[3] as usize);
            if 4 + hello_len > MAX_HELLO {
                return HelloAssembly::Malformed("TLS ClientHello exceeds inspection limit");
            }
            if assembled.len() >= 4 + hello_len {
                assembled.truncate(4 + hello_len);
                assembled.drain(..4);
                return HelloAssembly::Complete {
                    body: std::borrow::Cow::Owned(assembled),
                    total_bytes: offset,
                };
            }
        }
        if offset >= MAX_HELLO {
            return HelloAssembly::Malformed("fragmented TLS ClientHello exceeds inspection limit");
        }
        if buf.len() - offset < 5 {
            return HelloAssembly::Incomplete;
        }
        if buf[offset] != 0x16 || buf[offset + 1] != 0x03 {
            return HelloAssembly::Malformed("unexpected record type mid-ClientHello");
        }
        let rlen = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        if rlen == 0 {
            return HelloAssembly::Malformed("empty TLS handshake record");
        }
        let next_end = offset + 5 + rlen;
        if next_end > MAX_HELLO {
            return HelloAssembly::Malformed("fragmented TLS ClientHello exceeds inspection limit");
        }
        if buf.len() < next_end {
            return HelloAssembly::Incomplete;
        }
        assembled.extend_from_slice(&buf[offset + 5..next_end]);
        offset = next_end;
    }
}

/// The name a ClientHello asks for (SNI), lower case.
pub fn server_name(record: &[u8]) -> Option<String> {
    let HelloAssembly::Complete { body, .. } = reassemble_client_hello(record) else {
        return None;
    };
    let mut r = Reader(&body);
    r.u16()?;
    r.take(32)?;
    r.vec8()?;
    r.vec16()?;
    r.vec8()?;
    let mut e = Reader(r.vec16()?);
    while !e.0.is_empty() {
        let kind = e.u16()?;
        let data = e.vec16()?;
        if kind != 0 {
            continue;
        }
        let mut list = Reader(Reader(data).vec16()?);
        while !list.0.is_empty() {
            let name_type = list.u8()?;
            let name = list.vec16()?;
            if name_type == 0 {
                let name = std::str::from_utf8(name).ok()?.to_ascii_lowercase();
                return Some(name);
            }
        }
    }
    None
}

/// JA4 of a ClientHello across one or more TLS handshake records (headers included).
pub fn fingerprint(record: &[u8]) -> Option<String> {
    let HelloAssembly::Complete { body, .. } = reassemble_client_hello(record) else {
        return None;
    };
    let mut r = Reader(&body);
    let legacy_version = r.u16()?;
    r.take(32)?;
    r.vec8()?;
    let ciphers: Vec<u16> = u16s(r.vec16()?)
        .into_iter()
        .filter(|c| !grease(*c))
        .collect();
    r.vec8()?;
    let extensions = if r.0.is_empty() { &[][..] } else { r.vec16()? };

    let mut ext_types = Vec::new();
    let mut sni = false;
    let mut alpn: Option<Vec<u8>> = None;
    let mut versions: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();
    let mut e = Reader(extensions);
    while !e.0.is_empty() {
        let kind = e.u16()?;
        let data = e.vec16()?;
        if grease(kind) {
            continue;
        }
        ext_types.push(kind);
        let mut d = Reader(data);
        match kind {
            0x0000 => sni = true,
            0x0010 => {
                let list = d.vec16()?;
                alpn = Reader(list).vec8().map(<[u8]>::to_vec);
            }
            0x002b => {
                versions = u16s(d.vec8()?)
                    .into_iter()
                    .filter(|v| !grease(*v))
                    .collect()
            }
            0x000d => {
                sig_algs = u16s(d.vec16()?)
                    .into_iter()
                    .filter(|v| !grease(*v))
                    .collect()
            }
            _ => {}
        }
    }

    let version = versions.iter().copied().max().unwrap_or(legacy_version);
    let version = match version {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        _ => "00",
    };
    let alpn = match alpn.filter(|a| !a.is_empty()) {
        None => "00".to_string(),
        Some(a) => {
            let (first, last) = (a[0], a[a.len() - 1]);
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                format!("{}{}", first as char, last as char)
            } else {
                let h = wafi_common::hex::encode(&a);
                format!("{}{}", &h[..1], &h[h.len() - 1..])
            }
        }
    };
    let a = format!(
        "t{version}{}{:02}{:02}{alpn}",
        if sni { 'd' } else { 'i' },
        ciphers.len().min(99),
        ext_types.len().min(99),
    );
    let mut sorted_ciphers = ciphers.clone();
    sorted_ciphers.sort_unstable();
    let mut sorted_ext: Vec<u16> = ext_types
        .iter()
        .copied()
        .filter(|t| *t != 0x0000 && *t != 0x0010)
        .collect();
    sorted_ext.sort_unstable();
    let c_input = if sig_algs.is_empty() {
        join(&sorted_ext)
    } else {
        format!("{}_{}", join(&sorted_ext), join(&sig_algs))
    };
    let c = if sorted_ext.is_empty() {
        "000000000000".to_string()
    } else {
        hash12(&c_input)
    };
    Some(format!("{a}_{}_{c}", hash12(&join(&sorted_ciphers))))
}

/// Fingerprints of open connections, by peer address.
#[derive(Clone, Default)]
pub struct Ja4Registry(Arc<DashMap<SocketAddr, Arc<str>>>);

impl Ja4Registry {
    pub fn get(&self, peer: &SocketAddr) -> Option<Arc<str>> {
        self.0.get(peer).map(|v| v.clone())
    }

    /// Remember a connection's fingerprint until the guard is dropped.
    pub fn insert(&self, peer: SocketAddr, ja4: String) -> Ja4Guard {
        self.0.insert(peer, ja4.into());
        Ja4Guard {
            registry: self.clone(),
            peer,
        }
    }
}

pub struct Ja4Guard {
    registry: Ja4Registry,
    peer: SocketAddr,
}

impl Drop for Ja4Guard {
    fn drop(&mut self) {
        self.registry.0.remove(&self.peer);
    }
}

/// Peek (without consuming) the ClientHello across one or more TLS records and
/// fingerprint it.
pub async fn peek(stream: &tokio::net::TcpStream) -> Option<String> {
    fingerprint(&peek_hello(stream).await?)
}

/// Like [`peek`], but returns `Err` on malformed, oversized, or excessively
/// fragmented TLS `ClientHello` records so the TLS acceptor fails closed rather
/// than bypassing JA4 bans and rules.
pub async fn peek_strict(stream: &tokio::net::TcpStream) -> Result<Option<String>, &'static str> {
    match peek_hello_inner(stream).await? {
        Some(bytes) => Ok(fingerprint(&bytes)),
        None => Ok(None),
    }
}

/// The TLS Handshake record(s) carrying the ClientHello, not consumed.
///
/// A hello may arrive in multiple TCP segments or fragmented across multiple
/// TLS `0x16` handshake records (post-quantum key shares or intentional
/// record-splitting). Until the ClientHello is complete, the socket's readiness
/// is cleared and the next segment awaited: no sleeping, no spinning.
pub async fn peek_hello(stream: &tokio::net::TcpStream) -> Option<Vec<u8>> {
    peek_hello_inner(stream).await.ok().flatten()
}

async fn peek_hello_inner(stream: &tokio::net::TcpStream) -> Result<Option<Vec<u8>>, &'static str> {
    use std::os::fd::AsRawFd;
    let mut buf = vec![0u8; MAX_HELLO];
    let fd = stream.as_raw_fd();
    let mut saw_tls_handshake = false;
    for _ in 0..64 {
        stream.readable().await.map_err(|_| "socket read error")?;
        let peeked = stream.try_io(tokio::io::Interest::READABLE, || {
            // SAFETY: recv(2) into our buffer on a descriptor the stream
            // owns; MSG_PEEK leaves the bytes for the TLS library.
            let n = unsafe {
                libc::recv(
                    fd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let n = n as usize;
            if n == 0 {
                return Ok(Ok(None));
            }
            if buf[0] == 0x16 {
                saw_tls_handshake = true;
            }
            match reassemble_client_hello(&buf[..n]) {
                HelloAssembly::Complete { total_bytes, .. }
                | HelloAssembly::OtherHandshake { total_bytes } => Ok(Ok(Some(total_bytes))),
                HelloAssembly::NotTls => Ok(Ok(None)),
                HelloAssembly::Malformed(reason) => Ok(Err(reason)),
                HelloAssembly::Incomplete => Err(std::io::ErrorKind::WouldBlock.into()),
            }
        });
        match peeked {
            Ok(Ok(Some(needed))) => {
                buf.truncate(needed);
                return Ok(Some(buf));
            }
            Ok(Ok(None)) => return Ok(None),
            Ok(Err(reason)) => return Err(reason),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => return Ok(None),
        }
    }
    if saw_tls_handshake {
        Err("excessively fragmented TLS ClientHello")
    } else {
        Ok(None)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn waits_for_a_hello_in_pieces_without_sleeping() {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // A record of 1,800 bytes (as a post-quantum ClientHello), sent in
        // two parts 30 ms apart.
        let mut record = vec![0x16, 0x03, 0x01, 0x07, 0x03];
        record.resize(5 + 0x0703, 0xab);
        let sent = record.clone();
        tokio::spawn(async move {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client.set_nodelay(true).unwrap();
            client.write_all(&sent[..700]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
            client.write_all(&sent[700..]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let (server, _) = listener.accept().await.unwrap();
        let started = std::time::Instant::now();
        let hello = tokio::time::timeout(Duration::from_secs(2), peek_hello(&server))
            .await
            .expect("no stall")
            .unwrap();
        assert_eq!(hello, record);
        assert!(started.elapsed() < Duration::from_millis(500));
        // Still there for the TLS library.
        let mut again = vec![0u8; 10];
        assert_eq!(server.peek(&mut again).await.unwrap(), 10);
    }

    fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut out = kind.to_be_bytes().to_vec();
        out.extend((data.len() as u16).to_be_bytes());
        out.extend(data);
        out
    }

    fn list16(items: &[u16]) -> Vec<u8> {
        let mut out = ((items.len() * 2) as u16).to_be_bytes().to_vec();
        for i in items {
            out.extend(i.to_be_bytes());
        }
        out
    }

    /// The ClientHello behind the JA4 specification's Chrome example, with
    /// GREASE values added (they must be ignored).
    pub(crate) fn chrome_hello() -> Vec<u8> {
        let ciphers = [
            0x1a1a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let mut exts = Vec::new();
        exts.extend(ext(0x2a2a, &[]));
        let mut sni = vec![0, 14, 0, 0, 11];
        sni.extend(b"example.com");
        exts.extend(ext(0x0000, &sni));
        for kind in [
            0x0017, 0xff01, 0x000a, 0x000b, 0x0023, 0x0005, 0x0012, 0x0033, 0x002d, 0x001b, 0x4469,
            0x0015,
        ] {
            exts.extend(ext(kind, &[]));
        }
        exts.extend(ext(0x0010, &[0, 3, 2, b'h', b'2']));
        exts.extend(ext(
            0x000d,
            &list16(&[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
            ]),
        ));
        exts.extend(ext(0x002b, &[6, 0x3a, 0x3a, 0x03, 0x04, 0x03, 0x03]));
        let mut hello = vec![0x03, 0x03];
        hello.extend([7u8; 32]);
        hello.push(0);
        hello.extend(list16(&ciphers));
        hello.extend([1, 0]);
        hello.extend((exts.len() as u16).to_be_bytes());
        hello.extend(exts);
        let mut handshake = vec![0x01];
        handshake.extend(&(hello.len() as u32).to_be_bytes()[1..]);
        handshake.extend(hello);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend((handshake.len() as u16).to_be_bytes());
        record.extend(handshake);
        record
    }

    #[test]
    fn matches_the_specification_example() {
        let hello = chrome_hello();
        assert_eq!(record_len(&hello), Some(hello.len()));
        assert_eq!(
            fingerprint(&hello).unwrap(),
            "t13d1516h2_8daaf6152771_e5627efa2ab1"
        );
    }

    #[test]
    fn rejects_garbage_and_truncation() {
        let hello = chrome_hello();
        assert_eq!(fingerprint(&hello[..hello.len() - 10]), None);
        assert_eq!(fingerprint(b"GET / HTTP/1.1\r\n\r\n"), None);
        assert_eq!(record_len(b"GET / HTTP/1.1"), None);
        assert!(grease(0x0a0a) && grease(0xfafa) && !grease(0x0a1a) && !grease(0x1301));
    }

    #[tokio::test]
    async fn pass3_alert7_reassembles_fragmented_client_hello_and_rejects_malformed() {
        use tokio::io::AsyncWriteExt;

        let single = chrome_hello();
        let expected_fp = fingerprint(&single).unwrap();
        let expected_sni = server_name(&single).unwrap();
        assert_eq!(expected_sni, "example.com");

        // Split the TLS Handshake payload (`single[5..]`) across multiple 3-byte TLS records
        // (RFC 8446 §5.1 fragmentation) and verify both `fingerprint()` and `server_name()`.
        let hs_payload = &single[5..];
        let mut fragmented = Vec::new();
        for chunk in hs_payload.chunks(7) {
            fragmented.extend_from_slice(&[0x16, 0x03, 0x01]);
            fragmented.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            fragmented.extend_from_slice(chunk);
        }
        assert_eq!(
            fingerprint(&fragmented).as_deref(),
            Some(expected_fp.as_str())
        );
        assert_eq!(server_name(&fragmented).as_deref(), Some("example.com"));

        // Verify `peek_strict` reassembles over a real TCP stream without consuming bytes.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let frag_clone = fragmented.clone();
        tokio::spawn(async move {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client.set_nodelay(true).unwrap();
            client.write_all(&frag_clone[..25]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            client.write_all(&frag_clone[25..]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let (server, _) = listener.accept().await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), peek_strict(&server))
            .await
            .expect("no stall")
            .expect("valid fragmented ClientHello");
        assert_eq!(got.as_deref(), Some(expected_fp.as_str()));

        // Verify zero-length TLS Handshake record fails closed.
        let empty_rec = [0x16u8, 0x03, 0x01, 0x00, 0x00];
        assert!(matches!(
            reassemble_client_hello(&empty_rec),
            HelloAssembly::Malformed(_)
        ));
        assert_eq!(fingerprint(&empty_rec), None);
    }
}
