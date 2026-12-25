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
    fn u24(&mut self) -> Option<usize> {
        self.take(3)
            .map(|b| (b[0] as usize) << 16 | (b[1] as usize) << 8 | b[2] as usize)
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

/// The name a ClientHello asks for (SNI), lower case.
pub fn server_name(record: &[u8]) -> Option<String> {
    let mut r = Reader(record);
    if r.u8()? != 0x16 {
        return None;
    }
    r.u16()?;
    let mut r = Reader(r.vec16()?);
    if r.u8()? != 0x01 {
        return None;
    }
    let len = r.u24()?;
    let mut r = Reader(r.take(len)?);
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

/// JA4 of a ClientHello in a TLS record (header included).
pub fn fingerprint(record: &[u8]) -> Option<String> {
    let mut r = Reader(record);
    if r.u8()? != 0x16 {
        return None;
    }
    r.u16()?;
    let body = r.vec16()?;
    let mut r = Reader(body);
    if r.u8()? != 0x01 {
        return None;
    }
    let len = r.u24()?;
    // A ClientHello split over several records is not fingerprinted.
    let mut r = Reader(r.take(len)?);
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

/// Peek (without consuming) the first TLS record and fingerprint it.
pub async fn peek(stream: &tokio::net::TcpStream) -> Option<String> {
    fingerprint(&peek_hello(stream).await?)
}

/// The first TLS record of a connection (the ClientHello), not consumed.
///
/// A hello may come in several segments (post-quantum key shares make
/// browsers' hellos larger than one). Until it is whole, the socket's
/// readiness is cleared and the next segment awaited: no sleeping, no
/// spinning. The non-blocking peek runs inside `try_io`, so a segment that
/// arrives during the peek is not missed.
pub async fn peek_hello(stream: &tokio::net::TcpStream) -> Option<Vec<u8>> {
    use std::os::fd::AsRawFd;
    let mut buf = vec![0u8; MAX_HELLO];
    let fd = stream.as_raw_fd();
    for _ in 0..64 {
        stream.readable().await.ok()?;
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
            match (n, record_len(&buf[..n])) {
                (0, _) => Ok(None),
                (n, Some(needed)) if n >= needed => Ok(Some(needed)),
                // Not a TLS record: nothing to fingerprint.
                (n, None) if n >= 5 => Ok(None),
                // Part of it: wait for more.
                _ => Err(std::io::ErrorKind::WouldBlock.into()),
            }
        });
        match peeked {
            Ok(Some(needed)) => {
                buf.truncate(needed);
                return Some(buf);
            }
            Ok(None) => return None,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => return None,
        }
    }
    None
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
}
