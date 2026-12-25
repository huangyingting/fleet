//! Strict, zero-over-read PROXY Protocol v1 & v2 inbound header parser.
//!
//! Reads the exact wire header bytes via `read_exact` (never over-reading a
//! single byte past the end of the header and never busy-spinning on partial
//! fragments). Any subsequent application bytes (e.g. a TLS `ClientHello` for
//! SNI passthrough, PostgreSQL `SSLRequest`, or SSH banner) remain untouched
//! in the kernel socket buffer so downstream peekers and TLS acceptors work
//! seamlessly without needing an extra buffering wrapper.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{Context, bail};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// 12-byte PROXY protocol v2 binary signature (`\r\n\r\n\0\r\nQUIT\n`).
const V2_SIG: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

/// Maximum PROXY v1 text line length per HAProxy spec (including `\r\n`).
const V1_MAX_LEN: usize = 107;

/// Maximum PROXY v2 total header length we accept (16-byte fixed header +
/// addresses + optional TLVs such as AWS PrivateLink / TLS metadata). Bounded
/// to defeat header-flood memory abuse.
const V2_MAX_LEN: usize = 4096;

/// Parsed result of an inbound PROXY protocol header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyHeader {
    /// `PROXY` command with real client & destination addresses.
    Proxied {
        client: SocketAddr,
        destination: SocketAddr,
    },
    /// `LOCAL` (v2) or `UNKNOWN` (v1) health-check / local connection: keep
    /// the socket's own peer/local addresses.
    Local,
}

/// Read and validate one PROXY protocol v1 or v2 header from `stream` without
/// consuming a single byte past the end of the header or spinning on partial
/// TCP fragments.
pub async fn read_header(stream: &mut TcpStream) -> anyhow::Result<ProxyHeader> {
    let mut first = [0u8; 1];
    match stream.read_exact(&mut first).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            bail!("connection closed before PROXY protocol header");
        }
        Err(e) => return Err(e).context("reading PROXY protocol header"),
    }

    match first[0] {
        // PROXY protocol v2 starts with `\r` (first byte of 12-byte signature).
        b'\r' => {
            let mut hdr = [0u8; 16];
            hdr[0] = first[0];
            stream
                .read_exact(&mut hdr[1..])
                .await
                .context("reading PROXY v2 fixed header")?;
            if hdr[..12] != V2_SIG {
                bail!("invalid PROXY v2 signature");
            }
            let payload_len = u16::from_be_bytes([hdr[14], hdr[15]]) as usize;
            let total_len = 16 + payload_len;
            if total_len > V2_MAX_LEN {
                bail!("PROXY v2 header exceeds {V2_MAX_LEN} bytes ({total_len})");
            }
            let mut exact = vec![0u8; total_len];
            exact[..16].copy_from_slice(&hdr);
            if payload_len > 0 {
                stream
                    .read_exact(&mut exact[16..])
                    .await
                    .context("reading PROXY v2 payload")?;
            }
            parse_v2(&exact)
        }
        // PROXY protocol v1 starts with `"PROXY "`.
        b'P' => {
            let mut line = [0u8; V1_MAX_LEN];
            line[0] = first[0];
            stream
                .read_exact(&mut line[1..6])
                .await
                .context("reading PROXY v1 prefix")?;
            if &line[..6] != b"PROXY " {
                bail!("invalid PROXY v1 signature");
            }
            let mut len = 6usize;
            while len < V1_MAX_LEN {
                let b = stream
                    .read_u8()
                    .await
                    .context("reading PROXY v1 header line")?;
                line[len] = b;
                len += 1;
                if len >= 2 && line[len - 2] == b'\r' && line[len - 1] == b'\n' {
                    return parse_v1(&line[..len]);
                }
            }
            bail!("PROXY v1 header exceeds {V1_MAX_LEN} bytes or missing CRLF");
        }
        _ => bail!("invalid PROXY protocol signature"),
    }
}

/// Parse a complete PROXY protocol v1 line (including trailing `\r\n`).
pub fn parse_v1(line: &[u8]) -> anyhow::Result<ProxyHeader> {
    if line.len() > V1_MAX_LEN {
        bail!("PROXY v1 line too long");
    }
    let body = line
        .strip_suffix(b"\r\n")
        .ok_or_else(|| anyhow::anyhow!("PROXY v1 header missing CRLF"))?;
    let text = std::str::from_utf8(body).context("PROXY v1 header is not UTF-8")?;
    let mut parts = text.split(' ');
    if parts.next() != Some("PROXY") {
        bail!("PROXY v1 missing PROXY prefix");
    }
    match parts.next() {
        Some("UNKNOWN") => Ok(ProxyHeader::Local),
        Some("TCP4") => {
            let src_ip: Ipv4Addr = parts
                .next()
                .ok_or_else(|| anyhow::anyhow!("PROXY v1 TCP4 missing src ip"))?
                .parse()
                .context("PROXY v1 TCP4 invalid src ip")?;
            let dst_ip: Ipv4Addr = parts
                .next()
                .ok_or_else(|| anyhow::anyhow!("PROXY v1 TCP4 missing dst ip"))?
                .parse()
                .context("PROXY v1 TCP4 invalid dst ip")?;
            let src_port: u16 = parts
                .next()
                .ok_or_else(|| anyhow::anyhow!("PROXY v1 TCP4 missing src port"))?
                .parse()
                .context("PROXY v1 TCP4 invalid src port")?;
            let dst_port: u16 = parts
                .next()
                .ok_or_else(|| anyhow::anyhow!("PROXY v1 TCP4 missing dst port"))?
                .parse()
                .context("PROXY v1 TCP4 invalid dst port")?;
            if parts.next().is_some() {
                bail!("PROXY v1 TCP4 unexpected trailing tokens");
            }
            Ok(ProxyHeader::Proxied {
                client: SocketAddr::new(IpAddr::V4(src_ip), src_port),
                destination: SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
            })
        }
        Some("TCP6") => {
            let src_ip: Ipv6Addr = parts
                .next()
                .ok_or_else(|| anyhow::anyhow!("PROXY v1 TCP6 missing src ip"))?
                .parse()
                .context("PROXY v1 TCP6 invalid src ip")?;
            let dst_ip: Ipv6Addr = parts
                .next()
                .ok_or_else(|| anyhow::anyhow!("PROXY v1 TCP6 missing dst ip"))?
                .parse()
                .context("PROXY v1 TCP6 invalid dst ip")?;
            let src_port: u16 = parts
                .next()
                .ok_or_else(|| anyhow::anyhow!("PROXY v1 TCP6 missing src port"))?
                .parse()
                .context("PROXY v1 TCP6 invalid src port")?;
            let dst_port: u16 = parts
                .next()
                .ok_or_else(|| anyhow::anyhow!("PROXY v1 TCP6 missing dst port"))?
                .parse()
                .context("PROXY v1 TCP6 invalid dst port")?;
            if parts.next().is_some() {
                bail!("PROXY v1 TCP6 unexpected trailing tokens");
            }
            Ok(ProxyHeader::Proxied {
                client: SocketAddr::new(IpAddr::V6(src_ip).to_canonical(), src_port),
                destination: SocketAddr::new(IpAddr::V6(dst_ip).to_canonical(), dst_port),
            })
        }
        other => bail!("unsupported PROXY v1 protocol: {other:?}"),
    }
}

/// Parse a complete PROXY protocol v2 binary frame (16-byte header + payload).
pub fn parse_v2(frame: &[u8]) -> anyhow::Result<ProxyHeader> {
    if frame.len() < 16 || frame[..12] != V2_SIG {
        bail!("invalid PROXY v2 signature");
    }
    let ver_cmd = frame[12];
    let version = ver_cmd >> 4;
    let command = ver_cmd & 0x0f;
    if version != 2 {
        bail!("unsupported PROXY v2 version {version}");
    }
    let fam_proto = frame[13];
    let len = u16::from_be_bytes([frame[14], frame[15]]) as usize;
    if frame.len() != 16 + len {
        bail!("PROXY v2 length mismatch");
    }
    let payload = &frame[16..];
    match command {
        0x0 => Ok(ProxyHeader::Local),
        0x1 => match fam_proto {
            // AF_UNSPEC
            0x00 => Ok(ProxyHeader::Local),
            // AF_INET + STREAM (TCP over IPv4)
            0x11 => {
                if payload.len() < 12 {
                    bail!("PROXY v2 IPv4 payload truncated");
                }
                let src_ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
                let dst_ip = Ipv4Addr::new(payload[4], payload[5], payload[6], payload[7]);
                let src_port = u16::from_be_bytes([payload[8], payload[9]]);
                let dst_port = u16::from_be_bytes([payload[10], payload[11]]);
                Ok(ProxyHeader::Proxied {
                    client: SocketAddr::new(IpAddr::V4(src_ip), src_port),
                    destination: SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
                })
            }
            // AF_INET6 + STREAM (TCP over IPv6)
            0x21 => {
                if payload.len() < 36 {
                    bail!("PROXY v2 IPv6 payload truncated");
                }
                let src_octets: [u8; 16] = payload[0..16].try_into().unwrap();
                let dst_octets: [u8; 16] = payload[16..32].try_into().unwrap();
                let src_port = u16::from_be_bytes([payload[32], payload[33]]);
                let dst_port = u16::from_be_bytes([payload[34], payload[35]]);
                Ok(ProxyHeader::Proxied {
                    client: SocketAddr::new(
                        IpAddr::V6(Ipv6Addr::from(src_octets)).to_canonical(),
                        src_port,
                    ),
                    destination: SocketAddr::new(
                        IpAddr::V6(Ipv6Addr::from(dst_octets)).to_canonical(),
                        dst_port,
                    ),
                })
            }
            other => bail!("unsupported PROXY v2 family/protocol 0x{other:02x}"),
        },
        other => bail!("unsupported PROXY v2 command 0x{other:02x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[test]
    fn parses_v1_variants_and_rejects_malformed() {
        assert_eq!(
            parse_v1(b"PROXY TCP4 203.0.113.7 198.51.100.2 54321 5432\r\n").unwrap(),
            ProxyHeader::Proxied {
                client: "203.0.113.7:54321".parse().unwrap(),
                destination: "198.51.100.2:5432".parse().unwrap(),
            }
        );
        assert_eq!(
            parse_v1(b"PROXY TCP6 2001:db8::1 2001:db8::2 4444 22\r\n").unwrap(),
            ProxyHeader::Proxied {
                client: "[2001:db8::1]:4444".parse().unwrap(),
                destination: "[2001:db8::2]:22".parse().unwrap(),
            }
        );
        assert_eq!(
            parse_v1(b"PROXY UNKNOWN\r\n").unwrap(),
            ProxyHeader::Local
        );
        assert!(parse_v1(b"PROXY TCP4 1.2.3.4 5.6.7.8 80 80\n").is_err());
        assert!(parse_v1(b"GET / HTTP/1.1\r\n").is_err());
    }

    #[test]
    fn parses_v2_with_tlvs_and_local() {
        let mut frame = crate::tcp::proxy_v2(
            "203.0.113.9:60000".parse().unwrap(),
            "10.0.0.1:5432".parse().unwrap(),
        );
        // Append a dummy 5-byte TLV and update length (12 -> 17).
        frame.extend_from_slice(&[0x20, 0x00, 0x02, b'o', b'k']);
        frame[14..16].copy_from_slice(&17u16.to_be_bytes());
        assert_eq!(
            parse_v2(&frame).unwrap(),
            ProxyHeader::Proxied {
                client: "203.0.113.9:60000".parse().unwrap(),
                destination: "10.0.0.1:5432".parse().unwrap(),
            }
        );

        let mut local = V2_SIG.to_vec();
        local.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
        assert_eq!(parse_v2(&local).unwrap(), ProxyHeader::Local);
    }

    #[tokio::test]
    async fn read_header_leaves_trailing_payload_untouched_for_peek() {
        for header in [
            b"PROXY TCP4 198.51.100.42 127.0.0.1 12345 5432\r\n".to_vec(),
            crate::tcp::proxy_v2(
                "198.51.100.42:12345".parse().unwrap(),
                "127.0.0.1:5432".parse().unwrap(),
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let hdr_clone = header.clone();
            let client_task = tokio::spawn(async move {
                let mut c = TcpStream::connect(addr).await.unwrap();
                let mut combined = hdr_clone;
                combined.extend_from_slice(b"SSH-2.0-OpenSSH_9.6\r\n");
                c.write_all(&combined).await.unwrap();
            });
            let (mut server, _) = listener.accept().await.unwrap();
            let parsed = read_header(&mut server).await.unwrap();
            assert_eq!(
                parsed,
                ProxyHeader::Proxied {
                    client: "198.51.100.42:12345".parse().unwrap(),
                    destination: "127.0.0.1:5432".parse().unwrap(),
                }
            );
            // Trailing payload MUST still be peekable AND readable intact!
            let mut peeked = [0u8; 21];
            let pn = server.peek(&mut peeked).await.unwrap();
            assert_eq!(&peeked[..pn], b"SSH-2.0-OpenSSH_9.6\r\n");
            let mut read = [0u8; 21];
            server.read_exact(&mut read).await.unwrap();
            assert_eq!(&read, b"SSH-2.0-OpenSSH_9.6\r\n");
            client_task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn read_header_handles_byte_by_byte_trickle_and_large_v2_tlvs() {
        let mut large_v2 = crate::tcp::proxy_v2(
            "198.51.100.77:55555".parse().unwrap(),
            "10.0.0.2:443".parse().unwrap(),
        );
        // Append 1000 bytes of TLV padding (total v2 payload > old 512 B cap).
        let tlv_payload = vec![b'x'; 1000];
        large_v2.push(0x20);
        large_v2.extend_from_slice(&(tlv_payload.len() as u16).to_be_bytes());
        large_v2.extend_from_slice(&tlv_payload);
        let new_len = (large_v2.len() - 16) as u16;
        large_v2[14..16].copy_from_slice(&new_len.to_be_bytes());

        for header in [
            b"PROXY TCP4 198.51.100.77 10.0.0.2 55555 443\r\n".to_vec(),
            large_v2,
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let hdr_clone = header.clone();
            let client_task = tokio::spawn(async move {
                let mut c = TcpStream::connect(addr).await.unwrap();
                // Trickle first few bytes individually, then the remainder + payload.
                for &b in &hdr_clone[..hdr_clone.len().min(8)] {
                    c.write_all(&[b]).await.unwrap();
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                }
                c.write_all(&hdr_clone[hdr_clone.len().min(8)..])
                    .await
                    .unwrap();
                c.write_all(b"OK").await.unwrap();
            });
            let (mut server, _) = listener.accept().await.unwrap();
            let parsed = read_header(&mut server).await.unwrap();
            assert_eq!(
                parsed,
                ProxyHeader::Proxied {
                    client: "198.51.100.77:55555".parse().unwrap(),
                    destination: "10.0.0.2:443".parse().unwrap(),
                }
            );
            let mut tail = [0u8; 2];
            server.read_exact(&mut tail).await.unwrap();
            assert_eq!(&tail, b"OK");
            client_task.await.unwrap();
        }
    }
}
