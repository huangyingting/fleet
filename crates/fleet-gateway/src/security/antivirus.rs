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

/// Whether a request body is scanned: multipart uploads and binary types;
/// JSON, text and URL-encoded forms are left to the WAF.
pub fn scannable(content_type: Option<&str>) -> bool {
    let media = content_type
        .and_then(|c| c.split(';').next())
        .map(|c| c.trim().to_ascii_lowercase())
        .unwrap_or_default();
    !(media.starts_with("text/")
        || media == "application/json"
        || media.ends_with("+json")
        || media == "application/x-www-form-urlencoded")
}

/// Scan a request body: each file part of a multipart upload, or the whole
/// body otherwise.
pub async fn scan_body(
    config: &AntivirusConfig,
    content_type: Option<&str>,
    body: &bytes::Bytes,
) -> anyhow::Result<Scan> {
    if let Some(boundary) = content_type.and_then(|c| multer::parse_boundary(c).ok()) {
        let source = body.clone();
        let stream =
            futures_util::stream::once(async move { Ok::<_, std::convert::Infallible>(source) });
        let mut multipart = multer::Multipart::new(stream, boundary);
        let mut index = 0;
        while let Some(field) = multipart
            .next_field()
            .await
            .context("malformed multipart body")?
        {
            index += 1;
            let name = field
                .file_name()
                .or(field.name())
                .map(str::to_string)
                .unwrap_or_else(|| format!("part {index}"));
            let data = field.bytes().await.context("malformed multipart body")?;
            if data.is_empty() {
                continue;
            }
            if let Some(signature) = scan_bytes(config, &data).await? {
                return Ok(Scan::Infected {
                    signature,
                    part: name,
                });
            }
        }
        return Ok(Scan::Clean);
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

        let down = AntivirusConfig {
            clamd: "tcp:127.0.0.1:1".into(),
            ..config
        };
        assert!(scan_bytes(&down, b"x").await.is_err());
        assert!(scannable(Some("multipart/form-data; boundary=x")));
        assert!(scannable(Some("application/octet-stream")));
        assert!(!scannable(Some("application/json; charset=utf-8")));
        assert!(!scannable(Some("text/plain")));
    }
}
