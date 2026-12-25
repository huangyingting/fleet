//! Exhaustive functional, streaming, gRPC, TLS/ALPN, pooling, flow-control,
//! and adversarial RFC 9113 security test suite for `wafi_http::h2::client`.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Version};
use http_body::{Body as HttpBody, Frame as BodyFrame};
use http_body_util::BodyExt;
use rcgen::{CertificateParams, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

use wafi_http::body::{Body, Error as BodyError};
use wafi_http::h2::client::{H2Client, H2ClientBody, H2ClientConfig, H2ClientError, connect_io};
use wafi_http::h2::frame::{
    self, CONNECTION_PREFACE, DEFAULT_MAX_FRAME_SIZE, ErrorCode, FRAME_HEADER_LEN, Frame,
    FrameHeader, Setting, flags, frame_type, parse_frame, write_continuation_frame,
    write_data_frame, write_goaway, write_headers_frame, write_ping, write_rst_stream,
    write_settings, write_settings_ack, write_window_update,
};
use wafi_http::h2::hpack::{Decoder as HpackDecoder, Encoder as HpackEncoder};

// ---------------------------------------------------------------------------
// Test Helpers: Minimal Mock H2 Server Peer (zero dependency on h2::server)
// ---------------------------------------------------------------------------

struct MockH2Peer<IO> {
    io: IO,
    encoder: HpackEncoder,
    decoder: HpackDecoder,
    max_frame_size: u32,
}

impl<IO: AsyncRead + AsyncWrite + Unpin> MockH2Peer<IO> {
    fn new(io: IO) -> Self {
        Self {
            io,
            encoder: HpackEncoder::new(),
            decoder: HpackDecoder::new(),
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
        }
    }

    async fn read_raw_frame(&mut self) -> io::Result<Option<(FrameHeader, Bytes)>> {
        let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
        match self.io.read_exact(&mut hdr_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let hdr = FrameHeader::parse(&hdr_buf);
        let mut payload = vec![0u8; hdr.length as usize];
        if !payload.is_empty() {
            self.io.read_exact(&mut payload).await?;
        }
        Ok(Some((hdr, Bytes::from(payload))))
    }

    async fn read_frame(&mut self) -> io::Result<Option<Frame>> {
        let Some((hdr, payload)) = self.read_raw_frame().await? else {
            return Ok(None);
        };
        let frame = parse_frame(hdr, payload, self.max_frame_size.max(16_777_215))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(Some(frame))
    }

    /// Reads the client's 24-byte connection preface + initial SETTINGS frame
    /// (verifying `ENABLE_PUSH = false`) and sends server `SETTINGS` + `SETTINGS ACK`.
    async fn handshake(&mut self, server_settings: &[Setting]) -> io::Result<Vec<Setting>> {
        let mut preface = [0u8; 24];
        self.io.read_exact(&mut preface).await?;
        assert_eq!(&preface, CONNECTION_PREFACE, "client preface mismatch");

        let first = self
            .read_frame()
            .await?
            .expect("expected client initial SETTINGS");
        let client_settings = match first {
            Frame::Settings {
                ack: false,
                settings,
            } => settings,
            other => panic!("expected non-ACK client SETTINGS, got {other:?}"),
        };
        assert!(
            client_settings.contains(&Setting::EnablePush(false)),
            "client MUST send SETTINGS_ENABLE_PUSH = 0"
        );

        let mut out = Vec::new();
        write_settings(&mut out, server_settings);
        write_settings_ack(&mut out);
        self.io.write_all(&out).await?;
        self.io.flush().await?;

        Ok(client_settings)
    }

    /// Reads the client preface + initial SETTINGS without sending server SETTINGS yet
    /// (used for testing malicious first-frame rejections).
    async fn read_client_preface_only(&mut self) -> io::Result<()> {
        let mut preface = [0u8; 24];
        self.io.read_exact(&mut preface).await?;
        assert_eq!(&preface, CONNECTION_PREFACE);
        let first = self.read_frame().await?;
        assert!(matches!(first, Some(Frame::Settings { ack: false, .. })));
        Ok(())
    }

    /// Reads the next frame that is NOT a `SETTINGS(ACK)` or `WINDOW_UPDATE`.
    async fn read_non_control_frame(&mut self) -> io::Result<Option<Frame>> {
        loop {
            match self.read_frame().await? {
                Some(Frame::Settings { ack: true, .. }) | Some(Frame::WindowUpdate { .. }) => {
                    continue;
                }
                other => return Ok(other),
            }
        }
    }

    fn decode_headers(&mut self, block: &[u8]) -> Vec<(Bytes, Bytes)> {
        let mut out = Vec::new();
        self.decoder
            .decode(block, 65_536, &mut out)
            .expect("client HPACK must decode cleanly");
        out
    }

    async fn send_headers(
        &mut self,
        stream_id: u32,
        headers: &[(&[u8], &[u8])],
        end_stream: bool,
    ) -> io::Result<()> {
        let mut block = Vec::new();
        self.encoder.encode(headers.iter().copied(), &mut block);
        let mut wire = Vec::new();
        write_headers_frame(&mut wire, stream_id, &block, end_stream, true);
        self.io.write_all(&wire).await?;
        self.io.flush().await
    }

    async fn send_data(&mut self, stream_id: u32, data: &[u8], end_stream: bool) -> io::Result<()> {
        let mut wire = Vec::new();
        write_data_frame(&mut wire, stream_id, data, end_stream);
        self.io.write_all(&wire).await?;
        self.io.flush().await
    }

    async fn send_raw(&mut self, wire: &[u8]) -> io::Result<()> {
        self.io.write_all(wire).await?;
        self.io.flush().await
    }

    async fn expect_goaway(&mut self) -> Option<ErrorCode> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(rem, self.read_frame()).await {
                Ok(Ok(Some(Frame::GoAway { error_code, .. }))) => return Some(error_code),
                Ok(Ok(Some(_))) => continue,
                _ => return None,
            }
        }
        None
    }

    async fn expect_rst_stream(&mut self, target_stream: u32) -> Option<ErrorCode> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(rem, self.read_frame()).await {
                Ok(Ok(Some(Frame::RstStream {
                    stream_id,
                    error_code,
                }))) if stream_id == target_stream => return Some(error_code),
                Ok(Ok(Some(_))) => continue,
                _ => return None,
            }
        }
        None
    }
}

/// Permissive certificate verifier used ONLY in test clients to trust
/// ephemeral `rcgen` self-signed certificates.
#[derive(Debug)]
struct TrustTestCert {
    expected_der: Vec<u8>,
}

impl ServerCertVerifier for TrustTestCert {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.expected_der.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "unexpected test server certificate".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

fn default_test_tls_client() -> rustls::ClientConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TrustTestCert {
            expected_der: Vec::new(),
        }))
        .with_no_client_auth()
}

fn generate_self_signed_tls(alpn: Vec<Vec<u8>>) -> (rustls::ServerConfig, rustls::ClientConfig) {
    let key = KeyPair::generate().unwrap();
    let params =
        CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_der = cert.der().to_vec();
    let key_der = key.serialize_der();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        )
        .unwrap();
    server_cfg.alpn_protocols = alpn;

    let client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TrustTestCert {
            expected_der: cert_der,
        }))
        .with_no_client_auth();

    (server_cfg, client_cfg)
}

async fn collect_body_and_trailers(
    mut body: H2ClientBody,
) -> Result<(Bytes, Option<HeaderMap>), BodyError> {
    let mut data = Vec::new();
    let mut trailers = None;
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        match frame.into_data() {
            Ok(chunk) => data.extend_from_slice(&chunk),
            Err(frame) => {
                if let Ok(t) = frame.into_trailers() {
                    trailers = Some(t);
                }
            }
        }
    }
    Ok((Bytes::from(data), trailers))
}

fn header_value<'a>(headers: &'a [(Bytes, Bytes)], name: &[u8]) -> Option<&'a [u8]> {
    headers
        .iter()
        .find(|(k, _)| k.as_ref() == name)
        .map(|(_, v)| v.as_ref())
}

// ---------------------------------------------------------------------------
// 1. h2c GET/POST, Header Sanitization & Multiplexing Over Single TCP Conn
// ---------------------------------------------------------------------------

#[tokio::test]
async fn h2c_get_post_headers_and_single_connection_multiplexing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let seen_streams = Arc::new(std::sync::Mutex::new(Vec::<u32>::new()));
    let seen_headers = Arc::new(std::sync::Mutex::new(Vec::<Vec<(Bytes, Bytes)>>::new()));

    let acc = accepted.clone();
    let ss = seen_streams.clone();
    let sh = seen_headers.clone();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            acc.fetch_add(1, Ordering::SeqCst);
            let ss = ss.clone();
            let sh = sh.clone();
            tokio::spawn(async move {
                let mut peer = MockH2Peer::new(tcp);
                if peer
                    .handshake(&[Setting::MaxConcurrentStreams(100)])
                    .await
                    .is_err()
                {
                    return;
                }
                let mut req_bodies: HashMap<u32, Vec<u8>> = HashMap::new();
                let mut req_paths: HashMap<u32, String> = HashMap::new();
                while let Ok(Some(frame)) = peer.read_non_control_frame().await {
                    match frame {
                        Frame::Headers {
                            stream_id,
                            end_stream,
                            header_block,
                            ..
                        } => {
                            let hdrs = peer.decode_headers(&header_block);
                            let path = String::from_utf8_lossy(
                                header_value(&hdrs, b":path").unwrap_or(b""),
                            )
                            .into_owned();
                            ss.lock().unwrap().push(stream_id);
                            sh.lock().unwrap().push(hdrs);
                            req_paths.insert(stream_id, path.clone());
                            req_bodies.insert(stream_id, Vec::new());
                            if end_stream {
                                let reply = format!("GET:{path}:stream={stream_id}");
                                let cl = reply.len().to_string();
                                let _ = peer
                                    .send_headers(
                                        stream_id,
                                        &[
                                            (b":status", b"200"),
                                            (b"x-stream-id", stream_id.to_string().as_bytes()),
                                            (b"content-length", cl.as_bytes()),
                                        ],
                                        false,
                                    )
                                    .await;
                                let _ = peer.send_data(stream_id, reply.as_bytes(), true).await;
                            }
                        }
                        Frame::Data {
                            stream_id,
                            end_stream,
                            data,
                            ..
                        } => {
                            if let Some(buf) = req_bodies.get_mut(&stream_id) {
                                buf.extend_from_slice(&data);
                            }
                            if end_stream {
                                let body = req_bodies.remove(&stream_id).unwrap_or_default();
                                let path = req_paths.remove(&stream_id).unwrap_or_default();
                                let reply = format!(
                                    "POST:{path}:{}:stream={stream_id}",
                                    String::from_utf8_lossy(&body)
                                );
                                let _ = peer
                                    .send_headers(
                                        stream_id,
                                        &[
                                            (b":status", b"201"),
                                            (b"x-stream-id", stream_id.to_string().as_bytes()),
                                        ],
                                        false,
                                    )
                                    .await;
                                let _ = peer.send_data(stream_id, reply.as_bytes(), true).await;
                            }
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    let client = H2Client::new(default_test_tls_client(), H2ClientConfig::default());

    // Launch 5 concurrent requests on a cold pool: singleflight dial coalescing must
    // multiplex all 5 over a single TCP connection with odd stream IDs 1, 3, 5, 7, 9.
    let mut handles = Vec::new();
    for i in 0..5usize {
        let c = client.clone();
        handles.push(tokio::spawn(async move {
            let req = if i % 2 == 0 {
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{addr}/item/{i}?q=1"))
                    .header("x-custom", format!("val-{i}"))
                    .header("te", "trailers")
                    .header("connection", "keep-alive")
                    .header("keep-alive", "timeout=5")
                    .header("proxy-connection", "keep-alive")
                    .header("transfer-encoding", "chunked")
                    .header("upgrade", "h2c")
                    .header("host", "spoofed.example")
                    .body(Body::empty())
                    .unwrap()
            } else {
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/submit/{i}"))
                    .header("content-type", "text/plain")
                    .body(Body::from(format!("payload-{i}")))
                    .unwrap()
            };
            let resp = c.request(req).await.unwrap();
            assert_eq!(resp.version(), Version::HTTP_2);
            let status = resp.status();
            let sid = resp
                .headers()
                .get("x-stream-id")
                .unwrap()
                .to_str()
                .unwrap()
                .parse::<u32>()
                .unwrap();
            let (bytes, trailers) = collect_body_and_trailers(resp.into_body()).await.unwrap();
            assert!(trailers.is_none());
            (i, status, sid, String::from_utf8(bytes.to_vec()).unwrap())
        }));
    }

    let mut sids = Vec::new();
    for h in handles {
        let (i, status, sid, body) = h.await.unwrap();
        sids.push(sid);
        if i % 2 == 0 {
            assert_eq!(status, StatusCode::OK);
            assert_eq!(body, format!("GET:/item/{i}?q=1:stream={sid}"));
        } else {
            assert_eq!(status, StatusCode::CREATED);
            assert_eq!(body, format!("POST:/submit/{i}:payload-{i}:stream={sid}"));
        }
    }

    sids.sort();
    assert_eq!(sids, vec![1, 3, 5, 7, 9]);
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "all 5 concurrent requests MUST share 1 TCP connection"
    );

    // Verify hop-by-hop stripping and `te: trailers` preservation on GET requests.
    let hdrs_snapshot = seen_headers.lock().unwrap().clone();
    assert_eq!(hdrs_snapshot.len(), 5);
    let expected_authority = format!("{addr}");
    for hdrs in &hdrs_snapshot {
        assert_eq!(header_value(hdrs, b":scheme"), Some(b"http".as_slice()));
        assert_eq!(
            header_value(hdrs, b":authority"),
            Some(expected_authority.as_bytes())
        );
        assert!(header_value(hdrs, b"connection").is_none());
        assert!(header_value(hdrs, b"keep-alive").is_none());
        assert!(header_value(hdrs, b"proxy-connection").is_none());
        assert!(header_value(hdrs, b"transfer-encoding").is_none());
        assert!(header_value(hdrs, b"upgrade").is_none());
        assert!(header_value(hdrs, b"host").is_none());
        if header_value(hdrs, b":method") == Some(b"GET".as_slice()) {
            assert_eq!(header_value(hdrs, b"te"), Some(b"trailers".as_slice()));
        }
    }
}

#[tokio::test]
async fn authority_omits_default_port_and_handles_ipv6_and_head_204_304() {
    let (client_io, server_io) = tokio::io::duplex(65_536);
    let server = tokio::spawn(async move {
        let mut peer = MockH2Peer::new(server_io);
        peer.handshake(&[]).await.unwrap();

        // Stream 1: default http port 80 + IPv6 literal, HEAD with non-zero Content-Length.
        let Frame::Headers {
            stream_id,
            end_stream,
            header_block,
            ..
        } = peer.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected HEADERS");
        };
        assert_eq!(stream_id, 1);
        assert!(end_stream);
        let hdrs = peer.decode_headers(&header_block);
        assert_eq!(
            header_value(&hdrs, b":authority"),
            Some(b"[::1]".as_slice())
        );
        assert_eq!(header_value(&hdrs, b":path"), Some(b"/".as_slice()));
        peer.send_headers(
            1,
            &[(b":status", b"200"), (b"content-length", b"12345")],
            true,
        )
        .await
        .unwrap();

        // Stream 3: default https port 443 -> 204 No Content with content-length header.
        let Frame::Headers {
            stream_id,
            header_block,
            ..
        } = peer.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected HEADERS");
        };
        assert_eq!(stream_id, 3);
        let hdrs = peer.decode_headers(&header_block);
        assert_eq!(
            header_value(&hdrs, b":authority"),
            Some(b"example.test".as_slice())
        );
        peer.send_headers(3, &[(b":status", b"204")], true)
            .await
            .unwrap();

        // Stream 5: IPv6 with non-default port -> 304 Not Modified with content-length.
        let Frame::Headers {
            stream_id,
            header_block,
            ..
        } = peer.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected HEADERS");
        };
        assert_eq!(stream_id, 5);
        let hdrs = peer.decode_headers(&header_block);
        assert_eq!(
            header_value(&hdrs, b":authority"),
            Some(b"[::1]:8443".as_slice())
        );
        peer.send_headers(
            5,
            &[(b":status", b"304"), (b"content-length", b"999")],
            true,
        )
        .await
        .unwrap();
    });

    let conn = connect_io(client_io, H2ClientConfig::default());

    let r1 = conn
        .request(
            Request::builder()
                .method(Method::HEAD)
                .uri("http://[::1]:80")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert!(r1.body().is_end_stream());

    let r2 = conn
        .request(
            Request::builder()
                .method(Method::GET)
                .uri("https://example.test:443/no-content")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::NO_CONTENT);

    let r3 = conn
        .request(
            Request::builder()
                .method(Method::GET)
                .uri("https://[::1]:8443/cached")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::NOT_MODIFIED);

    server.await.unwrap();
}

// ---------------------------------------------------------------------------
// 2. TLS + ALPN `h2` End-to-End & ALPN Mismatch Rejection (`AlpnNotH2`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tls_alpn_h2_end_to_end_and_alpn_mismatch_rejected() {
    // (a) Valid TLS server negotiating ALPN `h2`.
    let (server_cfg, client_cfg) = generate_self_signed_tls(vec![b"h2".to_vec()]);
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let tls = acceptor.accept(tcp).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            let mut peer = MockH2Peer::new(tls);
            peer.handshake(&[]).await.unwrap();
            if let Ok(Some(Frame::Headers {
                stream_id,
                header_block,
                ..
            })) = peer.read_non_control_frame().await
            {
                let hdrs = peer.decode_headers(&header_block);
                assert_eq!(header_value(&hdrs, b":scheme"), Some(b"https".as_slice()));
                peer.send_headers(stream_id, &[(b":status", b"200"), (b"x-tls", b"ok")], false)
                    .await
                    .unwrap();
                peer.send_data(stream_id, b"hello over tls h2", true)
                    .await
                    .unwrap();
            }
        }
    });

    let client = H2Client::new(client_cfg, H2ClientConfig::default());
    let resp = client
        .request(
            Request::builder()
                .uri(format!("https://{addr}/secure"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.version(), Version::HTTP_2);
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-tls").unwrap(), "ok");
    let (bytes, _) = collect_body_and_trailers(resp.into_body()).await.unwrap();
    assert_eq!(bytes, Bytes::from_static(b"hello over tls h2"));

    // (b) Server offering only `http/1.1` ALPN MUST be rejected with AlpnNotH2.
    let (bad_server_cfg, bad_client_cfg) = generate_self_signed_tls(vec![b"http/1.1".to_vec()]);
    let bad_acceptor = TlsAcceptor::from(Arc::new(bad_server_cfg));
    let bad_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_addr = bad_listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((tcp, _)) = bad_listener.accept().await {
            let _ = bad_acceptor.accept(tcp).await;
        }
    });

    let bad_client = H2Client::new(bad_client_cfg, H2ClientConfig::default());
    let err = bad_client
        .request(
            Request::builder()
                .uri(format!("https://{bad_addr}/reject"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, H2ClientError::AlpnNotH2 | H2ClientError::Tls(_)),
        "expected AlpnNotH2 (or TLS no_application_protocol alert), got {err:?}"
    );

    // (c) Server with NO ALPN protocols configured (negotiates None) MUST fail with exact AlpnNotH2!
    let (no_alpn_server_cfg, no_alpn_client_cfg) = generate_self_signed_tls(vec![]);
    let no_alpn_acceptor = TlsAcceptor::from(Arc::new(no_alpn_server_cfg));
    let no_alpn_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let no_alpn_addr = no_alpn_listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((tcp, _)) = no_alpn_listener.accept().await {
            let _ = no_alpn_acceptor.accept(tcp).await;
        }
    });

    let no_alpn_client = H2Client::new(no_alpn_client_cfg, H2ClientConfig::default());
    let err = no_alpn_client
        .request(
            Request::builder()
                .uri(format!("https://{no_alpn_addr}/no-alpn"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, H2ClientError::AlpnNotH2),
        "expected exact AlpnNotH2 when server negotiates no ALPN, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// 3. Full Bidirectional Streaming (Echo Before Client Finishes Sending)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn full_bidirectional_streaming_with_request_and_response_trailers() {
    let (client_io, server_io) = tokio::io::duplex(65_536);

    let server = tokio::spawn(async move {
        let mut peer = MockH2Peer::new(server_io);
        peer.handshake(&[]).await.unwrap();

        let Frame::Headers {
            stream_id,
            end_stream,
            ..
        } = peer.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected request HEADERS");
        };
        assert_eq!(stream_id, 1);
        assert!(!end_stream);

        // Immediately send response headers so client starts receiving while still uploading.
        peer.send_headers(
            1,
            &[(b":status", b"200"), (b"content-type", b"application/grpc")],
            false,
        )
        .await
        .unwrap();

        let mut saw_req_trailer = false;
        while let Ok(Some(frame)) = peer.read_non_control_frame().await {
            match frame {
                Frame::Data {
                    stream_id: 1,
                    data,
                    end_stream,
                    ..
                } => {
                    if !data.is_empty() {
                        let mut echoed = b"echo:".to_vec();
                        echoed.extend_from_slice(&data);
                        peer.send_data(1, &echoed, false).await.unwrap();
                    }
                    if end_stream {
                        break;
                    }
                }
                Frame::Headers {
                    stream_id: 1,
                    end_stream: true,
                    header_block,
                    ..
                } => {
                    let trailers = peer.decode_headers(&header_block);
                    assert_eq!(
                        header_value(&trailers, b"x-client-trailer"),
                        Some(b"final".as_slice())
                    );
                    saw_req_trailer = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(saw_req_trailer, "server MUST receive request trailers");

        peer.send_headers(1, &[(b"grpc-status", b"0")], true)
            .await
            .unwrap();
    });

    let conn = connect_io(client_io, H2ClientConfig::default());
    let (tx, rx) = mpsc::channel::<Result<BodyFrame<Bytes>, BodyError>>(4);
    let req = Request::builder()
        .method(Method::POST)
        .uri("http://grpc.test/bidi.Echo/Stream")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Body::from_frame_channel(rx))
        .unwrap();

    let resp = conn.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let mut resp_body = resp.into_body();

    // Send chunk 1 and read its echo BEFORE sending chunk 2 or closing request body!
    tx.send(Ok(BodyFrame::data(Bytes::from_static(b"ping-1"))))
        .await
        .unwrap();
    let f1 = resp_body.frame().await.unwrap().unwrap();
    assert_eq!(f1.into_data().unwrap(), Bytes::from_static(b"echo:ping-1"));

    // Send chunk 2 and read its echo while stream is still open!
    tx.send(Ok(BodyFrame::data(Bytes::from_static(b"ping-2"))))
        .await
        .unwrap();
    let f2 = resp_body.frame().await.unwrap().unwrap();
    assert_eq!(f2.into_data().unwrap(), Bytes::from_static(b"echo:ping-2"));

    // Send request trailers to close client->server half.
    let mut req_trailers = HeaderMap::new();
    req_trailers.insert("x-client-trailer", HeaderValue::from_static("final"));
    tx.send(Ok(BodyFrame::trailers(req_trailers)))
        .await
        .unwrap();
    drop(tx);

    // Read response trailers and EOF.
    let f3 = resp_body.frame().await.unwrap().unwrap();
    let resp_trailers = f3.into_trailers().expect("expected response trailers");
    assert_eq!(resp_trailers.get("grpc-status").unwrap(), "0");
    assert!(resp_body.frame().await.is_none());

    server.await.unwrap();
}

// ---------------------------------------------------------------------------
// 4. gRPC Trailers, Trailers-Only Responses & 1xx Informational Skip
// ---------------------------------------------------------------------------

#[tokio::test]
async fn grpc_trailers_trailers_only_and_100_continue_skip() {
    let (client_io, server_io) = tokio::io::duplex(65_536);

    let server = tokio::spawn(async move {
        let mut peer = MockH2Peer::new(server_io);
        peer.handshake(&[]).await.unwrap();

        // Stream 1: DATA + trailing HEADERS(END_STREAM) with grpc-status: 0.
        let Frame::Headers { stream_id: 1, .. } =
            peer.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected stream 1");
        };
        peer.send_headers(
            1,
            &[(b":status", b"200"), (b"content-type", b"application/grpc")],
            false,
        )
        .await
        .unwrap();
        peer.send_data(1, b"\x00\x00\x00\x00\x02hi", false)
            .await
            .unwrap();
        peer.send_headers(1, &[(b"grpc-status", b"0"), (b"grpc-message", b"ok")], true)
            .await
            .unwrap();

        // Stream 3: Trailers-only response (HEADERS(END_STREAM) with grpc-status: 14).
        let Frame::Headers { stream_id: 3, .. } =
            peer.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected stream 3");
        };
        peer.send_headers(
            3,
            &[
                (b":status", b"200"),
                (b"content-type", b"application/grpc"),
                (b"grpc-status", b"14"),
                (b"grpc-message", b"unavailable"),
            ],
            true,
        )
        .await
        .unwrap();

        // Stream 5: 100 Continue + 103 Early Hints skipped before 200 OK.
        let Frame::Headers { stream_id: 5, .. } =
            peer.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected stream 5");
        };
        peer.send_headers(5, &[(b":status", b"100")], false)
            .await
            .unwrap();
        peer.send_headers(
            5,
            &[(b":status", b"103"), (b"link", b"</a.js>; rel=preload")],
            false,
        )
        .await
        .unwrap();
        peer.send_headers(5, &[(b":status", b"200"), (b"x-final", b"yes")], false)
            .await
            .unwrap();
        peer.send_data(5, b"after-1xx", true).await.unwrap();
    });

    let conn = connect_io(client_io, H2ClientConfig::default());

    // (a) DATA + trailing HEADERS.
    let r1 = conn
        .request(Request::post("/grpc/ok").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let (data, trailers) = collect_body_and_trailers(r1.into_body()).await.unwrap();
    assert_eq!(data, Bytes::from_static(b"\x00\x00\x00\x00\x02hi"));
    let trailers = trailers.expect("expected gRPC trailers");
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");
    assert_eq!(trailers.get("grpc-message").unwrap(), "ok");

    // (b) Trailers-only response.
    let r2 = conn
        .request(Request::post("/grpc/fail").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(r2.headers().get("grpc-status").unwrap(), "14");
    assert_eq!(r2.headers().get("grpc-message").unwrap(), "unavailable");
    assert!(r2.body().is_end_stream());
    let (data, trailers) = collect_body_and_trailers(r2.into_body()).await.unwrap();
    assert!(data.is_empty());
    assert!(trailers.is_none());

    // (c) 100 Continue + 103 skipped before 200 OK.
    let r3 = conn
        .request(Request::get("/with-100").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    assert_eq!(r3.headers().get("x-final").unwrap(), "yes");
    let (data, _) = collect_body_and_trailers(r3.into_body()).await.unwrap();
    assert_eq!(data, Bytes::from_static(b"after-1xx"));

    server.await.unwrap();
}

// ---------------------------------------------------------------------------
// 5. Request Body Error (MessageLimit) -> RST_STREAM(CANCEL) + BodyError
// ---------------------------------------------------------------------------

struct FailingRequestBody {
    chunks: Vec<Result<Bytes, io::Error>>,
}

impl HttpBody for FailingRequestBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<BodyFrame<Self::Data>, Self::Error>>> {
        if self.chunks.is_empty() {
            return Poll::Ready(None);
        }
        let next = self.chunks.remove(0);
        Poll::Ready(Some(next.map(BodyFrame::data)))
    }
}

#[tokio::test]
async fn request_body_error_sends_rst_stream_cancel_and_returns_body_error() {
    let (client_io, server_io) = tokio::io::duplex(65_536);

    let server = tokio::spawn(async move {
        let mut peer = MockH2Peer::new(server_io);
        peer.handshake(&[]).await.unwrap();

        // Stream 1: fails BEFORE server sends response headers.
        let Frame::Headers {
            stream_id: 1,
            end_stream: false,
            ..
        } = peer.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected stream 1 HEADERS");
        };
        let rst = peer.expect_rst_stream(1).await;
        assert_eq!(
            rst,
            Some(ErrorCode::Cancel),
            "client MUST send RST_STREAM(CANCEL) on request body error"
        );

        // Stream 3: fails AFTER server already sent response headers (bidirectional).
        let Frame::Headers {
            stream_id: 3,
            end_stream: false,
            ..
        } = peer.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected stream 3 HEADERS");
        };
        peer.send_headers(3, &[(b":status", b"200")], false)
            .await
            .unwrap();
        let rst3 = peer.expect_rst_stream(3).await;
        assert_eq!(rst3, Some(ErrorCode::Cancel));
    });

    let conn = connect_io(client_io, H2ClientConfig::default());

    // Case A: Request body fails before response headers arrive.
    let failing_body = FailingRequestBody {
        chunks: vec![
            Ok(Bytes::from_static(b"ok-prefix")),
            Err(io::Error::other("gRPC message exceeded limit")),
        ],
    };
    let err = conn
        .request(Request::post("/grpc/oversized").body(failing_body).unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(err, H2ClientError::BodyError(_)),
        "expected BodyError, got {err:?}"
    );

    // Case B: Request body fails after response headers have already arrived.
    let (tx, rx) = mpsc::channel::<Result<BodyFrame<Bytes>, BodyError>>(4);
    let resp = conn
        .request(
            Request::post("/grpc/bidi-oversized")
                .body(Body::from_frame_channel(rx))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    tx.send(Err(BodyError::new(io::Error::other("oversized chunk 2"))))
        .await
        .unwrap();
    let body_err = collect_body_and_trailers(resp.into_body())
        .await
        .unwrap_err();
    assert!(body_err.to_string().contains("oversized chunk 2"));

    server.await.unwrap();
}

// ---------------------------------------------------------------------------
// 6. Early Drop of H2ClientBody -> RST_STREAM(CANCEL) Without Hurting Siblings
// ---------------------------------------------------------------------------

#[tokio::test]
async fn early_body_drop_cancels_stream_without_breaking_multiplexed_siblings() {
    let (client_io, server_io) = tokio::io::duplex(65_536);

    let server = tokio::spawn(async move {
        let mut peer = MockH2Peer::new(server_io);
        peer.handshake(&[]).await.unwrap();

        // Read both stream 1 and stream 3 HEADERS.
        let mut opened = Vec::new();
        while opened.len() < 2 {
            if let Frame::Headers { stream_id, .. } =
                peer.read_non_control_frame().await.unwrap().unwrap()
            {
                opened.push(stream_id);
            }
        }
        opened.sort();
        assert_eq!(opened, vec![1, 3]);

        // Send headers + initial DATA chunk on both streams.
        peer.send_headers(1, &[(b":status", b"200")], false)
            .await
            .unwrap();
        peer.send_headers(3, &[(b":status", b"200")], false)
            .await
            .unwrap();
        peer.send_data(1, b"stream1-part1", false).await.unwrap();
        peer.send_data(3, b"stream3-part1", false).await.unwrap();

        // Wait for client's RST_STREAM(1, CANCEL) after stream 1 body is dropped.
        let rst = peer.expect_rst_stream(1).await;
        assert_eq!(rst, Some(ErrorCode::Cancel));

        // Even if server sends an in-flight DATA + HEADERS on already-reset stream 1
        // (updating HPACK dynamic table!), stream 3 MUST remain healthy!
        peer.send_data(1, b"in-flight-after-reset", false)
            .await
            .unwrap();
        peer.send_headers(1, &[(b"x-inflight-hpack", b"must-stay-in-sync")], true)
            .await
            .unwrap();

        // Finish stream 3 cleanly, referencing a dynamic HPACK header after stream 1's reset.
        peer.send_data(3, b"+part2", false).await.unwrap();
        peer.send_headers(
            3,
            &[
                (b"x-inflight-hpack", b"must-stay-in-sync"),
                (b"grpc-status", b"0"),
            ],
            true,
        )
        .await
        .unwrap();
    });

    let conn = connect_io(client_io, H2ClientConfig::default());
    let (r1, r3) = tokio::join!(
        conn.request(Request::get("/s1").body(Body::empty()).unwrap()),
        conn.request(Request::get("/s3").body(Body::empty()).unwrap()),
    );
    let mut b1 = r1.unwrap().into_body();
    let b3 = r3.unwrap().into_body();

    // Read one chunk from stream 1 and drop it early!
    let c1 = b1.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(c1, Bytes::from_static(b"stream1-part1"));
    drop(b1);

    // Stream 3 must complete completely intact with trailers!
    let (data3, trailers3) = collect_body_and_trailers(b3).await.unwrap();
    assert_eq!(data3, Bytes::from_static(b"stream3-part1+part2"));
    let t3 = trailers3.expect("expected trailers on stream 3");
    assert_eq!(t3.get("grpc-status").unwrap(), "0");
    assert_eq!(t3.get("x-inflight-hpack").unwrap(), "must-stay-in-sync");

    server.await.unwrap();
}

// ---------------------------------------------------------------------------
// 7. Large Bidirectional Flow Control (> 256 KiB With Small Initial Windows)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn large_body_bidirectional_flow_control_and_batched_window_updates() {
    const TOTAL_BYTES: usize = 300 * 1024; // 300 KiB > 256 KiB
    const SMALL_WINDOW: u32 = 4096;

    let upload_payload: Vec<u8> = (0..TOTAL_BYTES)
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    let download_payload: Vec<u8> = (0..TOTAL_BYTES)
        .map(|i| ((i * 17 + 13) & 0xff) as u8)
        .collect();

    let expected_upload = upload_payload.clone();
    let server_download = download_payload.clone();

    let (client_io, server_io) = tokio::io::duplex(32_768);
    let conn_wu_count = Arc::new(AtomicUsize::new(0));
    let stream_wu_count = Arc::new(AtomicUsize::new(0));
    let cwu = conn_wu_count.clone();
    let swu = stream_wu_count.clone();

    let server = tokio::spawn(async move {
        let mut peer = MockH2Peer::new(server_io);
        // Server sets a small INITIAL_WINDOW_SIZE (4 KiB) to test client outbound flow control!
        peer.handshake(&[Setting::InitialWindowSize(SMALL_WINDOW)])
            .await
            .unwrap();

        let mut received = Vec::with_capacity(TOTAL_BYTES);
        let mut req_eof = false;
        let mut resp_sent = 0usize;
        let mut client_conn_win: i64 = 65_535;
        let mut client_stream_win: i64 = SMALL_WINDOW as i64;
        let mut server_conn_unacked: u32 = 0;
        let mut server_stream_unacked: u32 = 0;

        // First read request HEADERS on stream 1.
        loop {
            match peer.read_frame().await.unwrap().unwrap() {
                Frame::Headers { stream_id: 1, .. } => break,
                Frame::WindowUpdate {
                    stream_id: 0,
                    increment,
                } => {
                    client_conn_win += increment as i64;
                }
                _ => {}
            }
        }

        // Send response HEADERS immediately so upload & download happen concurrently.
        peer.send_headers(
            1,
            &[
                (b":status", b"200"),
                (b"content-length", TOTAL_BYTES.to_string().as_bytes()),
            ],
            false,
        )
        .await
        .unwrap();

        // Interleave sending response chunks (respecting client's small 4 KiB stream window
        // and connection window) while receiving client's 300 KiB upload and issuing
        // server WINDOW_UPDATEs!
        while !req_eof || resp_sent < TOTAL_BYTES {
            // Send as much response DATA as client windows allow.
            while resp_sent < TOTAL_BYTES {
                let avail = client_conn_win.min(client_stream_win);
                if avail <= 0 {
                    break;
                }
                let take = (TOTAL_BYTES - resp_sent).min(avail as usize).min(2048);
                let chunk = &server_download[resp_sent..resp_sent + take];
                resp_sent += take;
                client_conn_win -= take as i64;
                client_stream_win -= take as i64;
                peer.send_data(1, chunk, resp_sent == TOTAL_BYTES)
                    .await
                    .unwrap();
            }

            if req_eof && resp_sent == TOTAL_BYTES {
                break;
            }

            let Some(frame) = peer.read_frame().await.unwrap() else {
                break;
            };
            match frame {
                Frame::Data {
                    stream_id: 1,
                    data,
                    end_stream,
                    flow_controlled_len,
                } => {
                    received.extend_from_slice(&data);
                    server_conn_unacked += flow_controlled_len;
                    server_stream_unacked += flow_controlled_len;
                    let mut out = Vec::new();
                    if server_conn_unacked >= 16_384 {
                        write_window_update(&mut out, 0, server_conn_unacked);
                        server_conn_unacked = 0;
                    }
                    if !end_stream && server_stream_unacked >= SMALL_WINDOW / 2 {
                        write_window_update(&mut out, 1, server_stream_unacked);
                        server_stream_unacked = 0;
                    }
                    if !out.is_empty() {
                        peer.send_raw(&out).await.unwrap();
                    }
                    if end_stream {
                        req_eof = true;
                    }
                }
                Frame::WindowUpdate {
                    stream_id: 0,
                    increment,
                } => {
                    cwu.fetch_add(1, Ordering::Relaxed);
                    client_conn_win += increment as i64;
                }
                Frame::WindowUpdate {
                    stream_id: 1,
                    increment,
                } => {
                    swu.fetch_add(1, Ordering::Relaxed);
                    client_stream_win += increment as i64;
                }
                _ => {}
            }
        }

        assert_eq!(received.len(), expected_upload.len());
        assert_eq!(received, expected_upload);
    });

    let cfg = H2ClientConfig {
        initial_window_size: SMALL_WINDOW,
        conn_window_size: 65_535,
        ..H2ClientConfig::default()
    };
    let conn = connect_io(client_io, cfg);

    // Stream upload in 3 KiB chunks while concurrently reading the 300 KiB download.
    let (tx, rx) = mpsc::channel::<Result<BodyFrame<Bytes>, BodyError>>(8);
    let uploader = tokio::spawn(async move {
        for chunk in upload_payload.chunks(3072) {
            tx.send(Ok(BodyFrame::data(Bytes::copy_from_slice(chunk))))
                .await
                .unwrap();
        }
    });

    let resp = conn
        .request(
            Request::post("/big-echo")
                .body(Body::from_frame_channel(rx))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let (downloaded, _) = collect_body_and_trailers(resp.into_body()).await.unwrap();
    uploader.await.unwrap();
    server.await.unwrap();

    assert_eq!(downloaded.len(), download_payload.len());
    assert_eq!(downloaded.as_ref(), download_payload.as_slice());

    let c_updates = conn_wu_count.load(Ordering::Relaxed);
    let s_updates = stream_wu_count.load(Ordering::Relaxed);
    assert!(
        (4..=32).contains(&c_updates),
        "expected batched connection WINDOW_UPDATEs, got {c_updates}"
    );
    assert!(
        (50..=200).contains(&s_updates),
        "expected batched stream WINDOW_UPDATEs for 4 KiB window over 300 KiB, got {s_updates}"
    );
}

#[tokio::test]
async fn server_shrinks_initial_window_size_to_negative_and_replenishes() {
    let (client_io, server_io) = tokio::io::duplex(65_536);

    let server = tokio::spawn(async move {
        let mut peer = MockH2Peer::new(server_io);
        peer.handshake(&[Setting::InitialWindowSize(8192)])
            .await
            .unwrap();

        let Frame::Headers { stream_id: 1, .. } =
            peer.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected stream 1 HEADERS");
        };

        // Read first chunk (<= 8192), then shrink INITIAL_WINDOW_SIZE to 1024 (making send_window negative!).
        let Frame::Data {
            stream_id: 1,
            data: first_chunk,
            end_stream: false,
            ..
        } = peer.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected first DATA");
        };
        let mut total = first_chunk.to_vec();

        let mut shrink = Vec::new();
        write_settings(&mut shrink, &[Setting::InitialWindowSize(1024)]);
        peer.send_raw(&shrink).await.unwrap();

        // Wait for SETTINGS ACK, then open window wide enough for remaining data.
        let mut acked = false;
        while !acked {
            match peer.read_frame().await.unwrap().unwrap() {
                Frame::Settings { ack: true, .. } => acked = true,
                Frame::Data { data, .. } => total.extend_from_slice(&data),
                _ => {}
            }
        }
        let mut wu = Vec::new();
        write_window_update(&mut wu, 1, 32_768);
        write_window_update(&mut wu, 0, 32_768);
        peer.send_raw(&wu).await.unwrap();

        while let Ok(Some(frame)) = peer.read_non_control_frame().await {
            if let Frame::Data {
                stream_id: 1,
                data,
                end_stream,
                ..
            } = frame
            {
                total.extend_from_slice(&data);
                if end_stream {
                    break;
                }
            }
        }
        assert_eq!(total.len(), 16_384);
        peer.send_headers(1, &[(b":status", b"200")], true)
            .await
            .unwrap();
    });

    let conn = connect_io(client_io, H2ClientConfig::default());
    let (tx, rx) = mpsc::channel::<Result<BodyFrame<Bytes>, BodyError>>(4);
    let uploader = tokio::spawn(async move {
        tx.send(Ok(BodyFrame::data(Bytes::from(vec![b'a'; 4096]))))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        tx.send(Ok(BodyFrame::data(Bytes::from(vec![b'b'; 12_288]))))
            .await
            .unwrap();
    });

    let resp = conn
        .request(
            Request::post("/shrink-window")
                .body(Body::from_frame_channel(rx))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    uploader.await.unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn h2_client_rejects_forbidden_response_trailers_and_strips_unverified_streaming_cl() {
    let (client_io, server_io) = tokio::io::duplex(65_536);

    let server = tokio::spawn(async move {
        let mut peer = MockH2Peer::new(server_io);
        peer.handshake(&[]).await.unwrap();

        // Stream 1: streaming POST carrying bogus Content-Length: 0 must have
        // content-length stripped before reaching upstream.
        let Frame::Headers {
            stream_id: 1,
            header_block,
            ..
        } = peer.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected stream 1 HEADERS");
        };
        let hdrs = peer.decode_headers(&header_block);
        assert!(
            header_value(&hdrs, b"content-length").is_none(),
            "streaming H2 request must not forward unverified Content-Length"
        );
        // Drain request DATA(END_STREAM)
        while let Ok(Some(frame)) = peer.read_non_control_frame().await {
            if matches!(
                frame,
                Frame::Data {
                    stream_id: 1,
                    end_stream: true,
                    ..
                }
            ) {
                break;
            }
        }
        // Server injects forbidden `set-cookie` trailer -> client must reject!
        peer.send_headers(1, &[(b":status", b"200")], false)
            .await
            .unwrap();
        peer.send_data(1, b"hello", false).await.unwrap();
        peer.send_headers(1, &[(b"set-cookie", b"sid=evil")], true)
            .await
            .unwrap();
        let rst = peer.expect_rst_stream(1).await;
        assert_eq!(rst, Some(ErrorCode::ProtocolError));
    });

    let conn = connect_io(client_io, H2ClientConfig::default());
    let (tx, rx) = mpsc::channel::<Result<BodyFrame<Bytes>, BodyError>>(4);
    tx.send(Ok(BodyFrame::data(Bytes::from_static(b"actual-payload"))))
        .await
        .unwrap();
    drop(tx);

    let resp = conn
        .request(
            Request::post("/stream")
                .header("content-length", "0")
                .body(Body::from_frame_channel(rx))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let err = collect_body_and_trailers(resp.into_body())
        .await
        .unwrap_err();
    assert!(
        err.to_string().to_ascii_lowercase().contains("protocol"),
        "expected protocol error on forbidden response trailer, got: {err}"
    );
    server.await.unwrap();
}

// ---------------------------------------------------------------------------
// 8. GOAWAY Handling & Transparent New Connection Creation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn goaway_fails_higher_streams_finishes_lower_and_opens_new_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let acc = accepted.clone();

    tokio::spawn(async move {
        // Connection 1: accepts stream 1 & stream 3, sends GOAWAY(last_stream_id=1),
        // then finishes stream 1 normally!
        let (tcp1, _) = listener.accept().await.unwrap();
        acc.fetch_add(1, Ordering::SeqCst);
        let mut peer1 = MockH2Peer::new(tcp1);
        peer1.handshake(&[]).await.unwrap();

        let mut seen = Vec::new();
        while seen.len() < 2 {
            if let Frame::Headers { stream_id, .. } =
                peer1.read_non_control_frame().await.unwrap().unwrap()
            {
                seen.push(stream_id);
            }
        }
        seen.sort();
        assert_eq!(seen, vec![1, 3]);

        // Send GOAWAY with last_stream_id = 1 (stream 3 MUST fail; stream 1 MUST succeed!).
        let mut goaway = Vec::new();
        write_goaway(&mut goaway, 1, ErrorCode::NoError, b"draining");
        peer1.send_raw(&goaway).await.unwrap();

        tokio::time::sleep(Duration::from_millis(20)).await;
        peer1
            .send_headers(1, &[(b":status", b"200")], false)
            .await
            .unwrap();
        peer1.send_data(1, b"stream1-survived", true).await.unwrap();

        // Connection 2: serves the next request transparently!
        let (tcp2, _) = listener.accept().await.unwrap();
        acc.fetch_add(1, Ordering::SeqCst);
        let mut peer2 = MockH2Peer::new(tcp2);
        peer2.handshake(&[]).await.unwrap();
        let Frame::Headers { stream_id: 1, .. } =
            peer2.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected stream 1 on conn 2");
        };
        peer2
            .send_headers(1, &[(b":status", b"200")], false)
            .await
            .unwrap();
        peer2.send_data(1, b"fresh-conn-ok", true).await.unwrap();
    });

    let client = H2Client::new(default_test_tls_client(), H2ClientConfig::default());

    let c1 = client.clone();
    let c2 = client.clone();
    let (res1, res2) = tokio::join!(
        c1.request(
            Request::get(format!("http://{addr}/first"))
                .body(Body::empty())
                .unwrap()
        ),
        c2.request(
            Request::get(format!("http://{addr}/second"))
                .body(Body::empty())
                .unwrap()
        ),
    );

    // One of the two concurrent requests got stream 1 (survived), the other got stream 3 (GoAway).
    let (ok_resp, goaway_err) = match (res1, res2) {
        (Ok(r), Err(e)) | (Err(e), Ok(r)) => (r, e),
        other => panic!(
            "expected one Ok and one GoAway Err, got ({}, {})",
            other.0.is_ok(),
            other.1.is_ok()
        ),
    };
    assert!(
        matches!(goaway_err, H2ClientError::GoAway(ErrorCode::NoError)),
        "expected GoAway(NoError), got {goaway_err:?}"
    );
    let (body1, _) = collect_body_and_trailers(ok_resp.into_body())
        .await
        .unwrap();
    assert_eq!(body1, Bytes::from_static(b"stream1-survived"));

    // Next request MUST transparently open a brand new TCP connection!
    let res3 = client
        .request(
            Request::get(format!("http://{addr}/after-goaway"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (body3, _) = collect_body_and_trailers(res3.into_body()).await.unwrap();
    assert_eq!(body3, Bytes::from_static(b"fresh-conn-ok"));
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

// ---------------------------------------------------------------------------
// 9. Malicious Upstream Security Rejections & Adversarial Fuzzing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rejects_non_settings_first_frame() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("PING first", {
            let mut w = Vec::new();
            write_ping(&mut w, [1; 8], false);
            w
        }),
        ("SETTINGS ACK first", {
            let mut w = Vec::new();
            write_settings_ack(&mut w);
            w
        }),
        (
            "HTTP/1.1 plaintext response",
            b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
        ),
    ];

    for (label, wire) in cases {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.read_client_preface_only().await.unwrap();
            peer.send_raw(&wire).await.unwrap();
            peer.expect_goaway().await
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let err = conn
            .request(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, H2ClientError::Protocol(_)),
            "{label}: expected Protocol error, got {err:?}"
        );
        let goaway = server.await.unwrap();
        assert!(
            matches!(
                goaway,
                Some(ErrorCode::ProtocolError | ErrorCode::FrameSizeError)
            ),
            "{label}: expected client GOAWAY(PROTOCOL_ERROR or FRAME_SIZE_ERROR), got {goaway:?}"
        );
    }
}

#[tokio::test]
async fn rejects_push_promise_despite_enable_push_zero() {
    let (client_io, server_io) = tokio::io::duplex(65_536);
    let server = tokio::spawn(async move {
        let mut peer = MockH2Peer::new(server_io);
        peer.handshake(&[]).await.unwrap();
        let _ = peer.read_non_control_frame().await.unwrap();

        // Craft PUSH_PROMISE frame (stream 1 -> promised stream 2).
        let mut enc = HpackEncoder::new();
        let mut block = Vec::new();
        enc.encode(
            [
                (b":method".as_slice(), b"GET".as_slice()),
                (b":scheme", b"http"),
                (b":authority", b"localhost"),
                (b":path", b"/pushed"),
            ],
            &mut block,
        );
        let mut wire = Vec::new();
        FrameHeader {
            length: (4 + block.len()) as u32,
            frame_type: frame_type::PUSH_PROMISE,
            flags: flags::END_HEADERS,
            stream_id: 1,
        }
        .write(&mut wire);
        wire.extend_from_slice(&2u32.to_be_bytes());
        wire.extend_from_slice(&block);
        peer.send_raw(&wire).await.unwrap();

        peer.expect_goaway().await
    });

    let conn = connect_io(client_io, H2ClientConfig::default());
    let err = conn
        .request(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(err, H2ClientError::Protocol(ErrorCode::ProtocolError)),
        "expected Protocol(ProtocolError), got {err:?}"
    );
    assert_eq!(server.await.unwrap(), Some(ErrorCode::ProtocolError));
}

#[tokio::test]
async fn rejects_server_initiated_even_stream_ids() {
    for send_data_instead in [false, true] {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();

            if send_data_instead {
                peer.send_data(2, b"evil", true).await.unwrap();
            } else {
                peer.send_headers(2, &[(b":status", b"200")], true)
                    .await
                    .unwrap();
            }
            peer.expect_goaway().await
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let err = conn
            .request(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, H2ClientError::Protocol(ErrorCode::ProtocolError)),
            "even stream (data={send_data_instead}): got {err:?}"
        );
        assert_eq!(server.await.unwrap(), Some(ErrorCode::ProtocolError));
    }
}

#[tokio::test]
async fn rejects_invalid_response_pseudo_headers_and_status() {
    type HeaderCase<'a> = (&'a str, &'a [(&'a [u8], &'a [u8])]);
    let invalid_blocks: &[HeaderCase<'_>] = &[
        ("missing :status", &[(b"content-type", b"text/plain")]),
        (
            "duplicate :status",
            &[(b":status", b"200"), (b":status", b"200")],
        ),
        ("2-digit :status", &[(b":status", b"20")]),
        ("4-digit :status", &[(b":status", b"2000")]),
        ("non-numeric :status", &[(b":status", b"20a")]),
        ("out-of-range :status 099", &[(b":status", b"099")]),
        ("out-of-range :status 600", &[(b":status", b"600")]),
        ("101 Switching Protocols", &[(b":status", b"101")]),
        (
            "request pseudo :method in response",
            &[(b":status", b"200"), (b":method", b"GET")],
        ),
        (
            "request pseudo :path in response",
            &[(b":status", b"200"), (b":path", b"/")],
        ),
        (
            "unknown pseudo :foo",
            &[(b":status", b"200"), (b":foo", b"bar")],
        ),
        (
            "pseudo after regular header",
            &[(b"x-before", b"1"), (b":status", b"200")],
        ),
    ];

    for &(label, hdrs) in invalid_blocks {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let owned: Vec<(Vec<u8>, Vec<u8>)> =
            hdrs.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();
            let refs: Vec<(&[u8], &[u8])> = owned
                .iter()
                .map(|(k, v)| (k.as_slice(), v.as_slice()))
                .collect();
            peer.send_headers(1, &refs, true).await.unwrap();
            peer.expect_rst_stream(1).await
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let err = conn
            .request(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, H2ClientError::Protocol(ErrorCode::ProtocolError)),
            "{label}: expected Protocol(ProtocolError), got {err:?}"
        );
        assert_eq!(
            server.await.unwrap(),
            Some(ErrorCode::ProtocolError),
            "{label}: expected RST_STREAM(PROTOCOL_ERROR)"
        );
    }

    // Also verify 100 Continue with END_STREAM is rejected.
    let (client_io, server_io) = tokio::io::duplex(65_536);
    tokio::spawn(async move {
        let mut peer = MockH2Peer::new(server_io);
        peer.handshake(&[]).await.unwrap();
        let _ = peer.read_non_control_frame().await.unwrap();
        peer.send_headers(1, &[(b":status", b"100")], true)
            .await
            .unwrap();
    });
    let conn = connect_io(client_io, H2ClientConfig::default());
    let err = conn
        .request(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        H2ClientError::Protocol(ErrorCode::ProtocolError)
    ));
}

#[tokio::test]
async fn rejects_forbidden_and_malformed_response_headers_and_trailers() {
    let cases: Vec<(&str, &[u8], &[u8])> = vec![
        ("connection", b"connection", b"keep-alive"),
        ("keep-alive", b"keep-alive", b"timeout=5"),
        ("proxy-connection", b"proxy-connection", b"keep-alive"),
        ("transfer-encoding", b"transfer-encoding", b"chunked"),
        ("upgrade", b"upgrade", b"websocket"),
        ("te non-trailers", b"te", b"gzip"),
        ("uppercase header name", b"X-Upper", b"value"),
        ("header name with space", b"bad name", b"value"),
        ("CRLF in value", b"x-val", b"a\r\nb"),
        ("bare LF in value", b"x-val", b"a\nb"),
        ("NUL in value", b"x-val", b"a\0b"),
        ("leading space in value", b"x-val", b" leading"),
        ("trailing space in value", b"x-val", b"trailing "),
    ];

    for (label, name, val) in cases {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let n = name.to_vec();
        let v = val.to_vec();
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();
            peer.send_headers(
                1,
                &[(b":status", b"200"), (n.as_slice(), v.as_slice())],
                true,
            )
            .await
            .unwrap();
            peer.expect_rst_stream(1).await
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let err = conn
            .request(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, H2ClientError::Protocol(ErrorCode::ProtocolError)),
            "{label}: expected Protocol(ProtocolError), got {err:?}"
        );
        assert_eq!(server.await.unwrap(), Some(ErrorCode::ProtocolError));
    }

    // Trailing HEADERS with pseudo-header or missing END_STREAM MUST also be rejected!
    for pseudo_in_trailer in [true, false] {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();
            peer.send_headers(1, &[(b":status", b"200")], false)
                .await
                .unwrap();
            if pseudo_in_trailer {
                peer.send_headers(1, &[(b":status", b"200")], true)
                    .await
                    .unwrap();
            } else {
                // Missing END_STREAM on trailing HEADERS!
                peer.send_headers(1, &[(b"grpc-status", b"0")], false)
                    .await
                    .unwrap();
            }
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let resp = conn
            .request(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let err = collect_body_and_trailers(resp.into_body())
            .await
            .unwrap_err();
        let inner = err
            .into_inner()
            .downcast::<H2ClientError>()
            .expect("expected H2ClientError");
        assert!(matches!(
            *inner,
            H2ClientError::Protocol(ErrorCode::ProtocolError)
        ));
    }
}

#[tokio::test]
async fn rejects_hpack_bomb_and_continuation_flood_and_interleaving() {
    // (a) HPACK bomb: insert one ~3900-byte entry into dynamic table (index 62),
    // then reference index 62 x 200 times in a single small HEADERS frame -> ~780 KiB > 64 KiB!
    {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();

            let mut block = Vec::new();
            // Indexed :status 200 (static index 8 -> 0x88)
            block.push(0x88);
            // Literal with incremental indexing (0x40), new name "x-bomb" (len 6), value 3900 'A's.
            block.push(0x40);
            block.push(6);
            block.extend_from_slice(b"x-bomb");
            // 7-bit prefix integer for 3900: 127 + (3773 = 0xebd -> 0x3d|0x80, 0x1d)
            let val_len = 3900usize;
            block.push(127);
            let mut rem = val_len - 127;
            while rem >= 128 {
                block.push(((rem & 0x7f) as u8) | 0x80);
                rem >>= 7;
            }
            block.push(rem as u8);
            block.extend(std::iter::repeat_n(b'A', val_len));
            // Now repeat indexed reference to dynamic entry 62 (0x80 | 62 = 0xbe) 200 times!
            block.extend(std::iter::repeat_n(0xbeu8, 200));

            let mut wire = Vec::new();
            write_headers_frame(&mut wire, 1, &block, true, true);
            peer.send_raw(&wire).await.unwrap();
            peer.expect_goaway().await
        });

        let cfg = H2ClientConfig {
            max_header_list_size: 16_384,
            ..H2ClientConfig::default()
        };
        let conn = connect_io(client_io, cfg);
        let err = conn
            .request(Request::get("/bomb").body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, H2ClientError::HeaderListTooLarge),
            "expected HeaderListTooLarge for HPACK bomb, got {err:?}"
        );
        assert_eq!(server.await.unwrap(), Some(ErrorCode::EnhanceYourCalm));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(conn.is_closed());
    }

    // (b) CONTINUATION flood (CVE-2024-27316): > max_continuation_frames -> ENHANCE_YOUR_CALM.
    {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();

            let mut wire = Vec::new();
            write_headers_frame(&mut wire, 1, &[0x88], true, false);
            // Send 5 CONTINUATION frames when limit is 4.
            for _ in 0..5 {
                write_continuation_frame(&mut wire, 1, &[], false);
            }
            peer.send_raw(&wire).await.unwrap();
            peer.expect_goaway().await
        });

        let cfg = H2ClientConfig {
            max_continuation_frames: 4,
            ..H2ClientConfig::default()
        };
        let conn = connect_io(client_io, cfg);
        let err = conn
            .request(Request::get("/cont-flood").body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, H2ClientError::Protocol(ErrorCode::EnhanceYourCalm)),
            "expected EnhanceYourCalm for CONTINUATION flood, got {err:?}"
        );
        assert_eq!(server.await.unwrap(), Some(ErrorCode::EnhanceYourCalm));
    }

    // (c) CONTINUATION interleaving violation (PING inserted before END_HEADERS) -> PROTOCOL_ERROR.
    {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();

            let mut wire = Vec::new();
            write_headers_frame(&mut wire, 1, &[0x88], true, false);
            write_ping(&mut wire, [0x42; 8], false);
            write_continuation_frame(&mut wire, 1, &[], true);
            peer.send_raw(&wire).await.unwrap();
            peer.expect_goaway().await
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let err = conn
            .request(Request::get("/interleave").body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            H2ClientError::Protocol(ErrorCode::ProtocolError)
        ));
        assert_eq!(server.await.unwrap(), Some(ErrorCode::ProtocolError));
    }
}

#[tokio::test]
async fn rejects_content_length_malformed_conflicting_underflow_and_overflow() {
    // (a) Malformed and conflicting Content-Length headers.
    type HeaderCase<'a> = (&'a str, &'a [(&'a [u8], &'a [u8])]);
    let bad_cls: &[HeaderCase<'_>] = &[
        (
            "non-numeric",
            &[(b":status", b"200"), (b"content-length", b"abc")],
        ),
        (
            "signed +5",
            &[(b":status", b"200"), (b"content-length", b"+5")],
        ),
        ("empty", &[(b":status", b"200"), (b"content-length", b"")]),
        (
            "conflicting duplicates",
            &[
                (b":status", b"200"),
                (b"content-length", b"5"),
                (b"content-length", b"10"),
            ],
        ),
        (
            "underflow on HEADERS(END_STREAM)",
            &[(b":status", b"200"), (b"content-length", b"10")],
        ),
    ];

    for &(label, hdrs) in bad_cls {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let owned: Vec<(Vec<u8>, Vec<u8>)> =
            hdrs.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();
            let refs: Vec<(&[u8], &[u8])> = owned
                .iter()
                .map(|(k, v)| (k.as_slice(), v.as_slice()))
                .collect();
            peer.send_headers(1, &refs, true).await.unwrap();
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let err = conn
            .request(Request::get("/cl").body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, H2ClientError::Protocol(ErrorCode::ProtocolError)),
            "{label}: expected ProtocolError, got {err:?}"
        );
    }

    // (b) DATA underflow (CL=10, receives 4 bytes + END_STREAM).
    {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();
            peer.send_headers(
                1,
                &[(b":status", b"200"), (b"content-length", b"10")],
                false,
            )
            .await
            .unwrap();
            peer.send_data(1, b"1234", true).await.unwrap();
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let resp = conn
            .request(Request::get("/underflow").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let err = collect_body_and_trailers(resp.into_body())
            .await
            .unwrap_err();
        let inner = err.into_inner().downcast::<H2ClientError>().unwrap();
        assert!(matches!(
            *inner,
            H2ClientError::Protocol(ErrorCode::ProtocolError)
        ));
    }

    // (c) DATA overflow (CL=5, receives 8 bytes).
    {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();
            peer.send_headers(1, &[(b":status", b"200"), (b"content-length", b"5")], false)
                .await
                .unwrap();
            peer.send_data(1, b"12345678", true).await.unwrap();
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let resp = conn
            .request(Request::get("/overflow").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let err = collect_body_and_trailers(resp.into_body())
            .await
            .unwrap_err();
        let inner = err.into_inner().downcast::<H2ClientError>().unwrap();
        assert!(matches!(
            *inner,
            H2ClientError::Protocol(ErrorCode::ProtocolError)
        ));
    }
}

#[tokio::test]
async fn rejects_flow_control_window_overflow_zero_increment_and_recv_underflow() {
    // (a) Connection WINDOW_UPDATE overflow (> 2^31 - 1) -> GOAWAY(FLOW_CONTROL_ERROR).
    {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();

            let mut wire = Vec::new();
            write_window_update(&mut wire, 0, frame::MAX_WINDOW_SIZE);
            peer.send_raw(&wire).await.unwrap();
            peer.expect_goaway().await
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let err = conn
            .request(Request::get("/wu-overflow").body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            H2ClientError::Protocol(ErrorCode::FlowControlError)
        ));
        assert_eq!(server.await.unwrap(), Some(ErrorCode::FlowControlError));
    }

    // (b) Stream WINDOW_UPDATE overflow (> 2^31 - 1) -> RST_STREAM(FLOW_CONTROL_ERROR).
    {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();

            let mut wire = Vec::new();
            write_window_update(&mut wire, 1, frame::MAX_WINDOW_SIZE);
            peer.send_raw(&wire).await.unwrap();
            peer.expect_rst_stream(1).await
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let err = conn
            .request(
                Request::get("/stream-wu-overflow")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            H2ClientError::Protocol(ErrorCode::FlowControlError)
        ));
        assert_eq!(server.await.unwrap(), Some(ErrorCode::FlowControlError));
    }

    // (c) WINDOW_UPDATE with increment == 0 on stream 0 -> GOAWAY(PROTOCOL_ERROR).
    {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();

            let mut wire = Vec::new();
            FrameHeader {
                length: 4,
                frame_type: frame_type::WINDOW_UPDATE,
                flags: 0,
                stream_id: 0,
            }
            .write(&mut wire);
            wire.extend_from_slice(&0u32.to_be_bytes());
            peer.send_raw(&wire).await.unwrap();
            peer.expect_goaway().await
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let err = conn
            .request(Request::get("/wu-zero").body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            H2ClientError::Protocol(ErrorCode::ProtocolError)
        ));
        assert_eq!(server.await.unwrap(), Some(ErrorCode::ProtocolError));
    }

    // (d) Server DATA exceeding client stream receive window -> FLOW_CONTROL_ERROR.
    {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();

            peer.send_headers(1, &[(b":status", b"200")], false)
                .await
                .unwrap();
            // Client configured initial_window_size = 512, server sends 1024 bytes!
            peer.send_data(1, &[b'x'; 1024], true).await.unwrap();
            peer.expect_rst_stream(1).await
        });

        let cfg = H2ClientConfig {
            initial_window_size: 512,
            ..H2ClientConfig::default()
        };
        let conn = connect_io(client_io, cfg);
        let resp = conn
            .request(Request::get("/recv-exceed").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let err = collect_body_and_trailers(resp.into_body())
            .await
            .unwrap_err();
        let inner = err.into_inner().downcast::<H2ClientError>().unwrap();
        assert!(matches!(
            *inner,
            H2ClientError::Protocol(ErrorCode::FlowControlError)
        ));
        assert_eq!(server.await.unwrap(), Some(ErrorCode::FlowControlError));
    }
}

#[tokio::test]
async fn ping_ack_reply_and_keepalive_timeout() {
    // (a) Server sends PING -> client MUST reply with PING ACK with identical opaque bytes.
    {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();

            let opaque = *b"WAFIPING";
            let mut wire = Vec::new();
            write_ping(&mut wire, opaque, false);
            peer.send_raw(&wire).await.unwrap();

            loop {
                if let Frame::Ping {
                    ack: true,
                    opaque_data,
                } = peer.read_frame().await.unwrap().unwrap()
                {
                    assert_eq!(opaque_data, opaque);
                    break;
                }
            }
            peer.send_headers(1, &[(b":status", b"200")], true)
                .await
                .unwrap();
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let resp = conn
            .request(Request::get("/ping").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        server.await.unwrap();
    }

    // (b) Client keepalive PING times out if server never replies with PING ACK.
    {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();

            // Wait for client's keepalive PING, and deliberately do NOT ACK it!
            let mut saw_ping = false;
            while let Ok(Some(frame)) = peer.read_frame().await {
                if let Frame::Ping { ack: false, .. } = frame {
                    saw_ping = true;
                    break;
                }
            }
            assert!(saw_ping, "client MUST send keepalive PING");
            // Keep stream open until client times out and closes.
            let _ = peer.expect_goaway().await;
        });

        let cfg = H2ClientConfig {
            keepalive_interval: Some(Duration::from_millis(40)),
            keepalive_timeout: Duration::from_millis(60),
            ..H2ClientConfig::default()
        };
        let conn = connect_io(client_io, cfg);
        let err = conn
            .request(Request::get("/hang").body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, H2ClientError::Timeout),
            "expected Timeout when keepalive PING goes unacknowledged, got {err:?}"
        );
        server.await.unwrap();
    }
}

/// Simple deterministic xorshift64 PRNG so fuzzing is 100% reproducible.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, max_exclusive: usize) -> usize {
        (self.next_u64() as usize) % max_exclusive.max(1)
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

#[tokio::test]
async fn deterministic_randomized_malformed_server_frames_never_panic() {
    let mut rng = Rng(0x5eed_cafe_beef_1337);

    for seed_idx in 0..160usize {
        let (client_io, server_io) = tokio::io::duplex(32_768);
        let mut payload_plan = Vec::new();

        // Mix raw garbage, valid-SETTINGS-then-mutated-frames, and random frame headers.
        let send_valid_settings_first = seed_idx % 5 != 0;
        let frame_count = 1 + rng.next_usize(6);
        for _ in 0..frame_count {
            let mut f = Vec::new();
            let mode = rng.next_usize(4);
            match mode {
                0 => {
                    // Completely random bytes.
                    let len = 1 + rng.next_usize(64);
                    f.resize(len, 0);
                    rng.fill_bytes(&mut f);
                }
                1 => {
                    // Structurally valid 9-byte header with random type/flags/stream/payload.
                    let len = rng.next_usize(128) as u32;
                    let ftype = (rng.next_u64() % 14) as u8;
                    let fl = (rng.next_u64() & 0xff) as u8;
                    let sid = match rng.next_usize(5) {
                        0 => 0,
                        1 => 1,
                        2 => 2,
                        3 => 3,
                        _ => (rng.next_u64() as u32) & 0x7fff_ffff,
                    };
                    FrameHeader {
                        length: len,
                        frame_type: ftype,
                        flags: fl,
                        stream_id: sid,
                    }
                    .write(&mut f);
                    let actual_len = if rng.next_usize(6) == 0 {
                        // Occasionally truncate payload!
                        (len as usize) / 2
                    } else {
                        len as usize
                    };
                    let start = f.len();
                    f.resize(start + actual_len, 0);
                    rng.fill_bytes(&mut f[start..]);
                }
                2 => {
                    // HEADERS frame on stream 1 with random HPACK payload.
                    let len = rng.next_usize(96);
                    let mut block = vec![0u8; len];
                    rng.fill_bytes(&mut block);
                    write_headers_frame(
                        &mut f,
                        1,
                        &block,
                        rng.next_usize(2) == 0,
                        rng.next_usize(2) == 0,
                    );
                }
                _ => {
                    // Oversize frame header claiming > 16 KiB (should abort immediately).
                    FrameHeader {
                        length: 20_000 + (rng.next_usize(100_000) as u32),
                        frame_type: (rng.next_u64() % 10) as u8,
                        flags: 0,
                        stream_id: (rng.next_u64() % 4) as u32,
                    }
                    .write(&mut f);
                }
            }
            payload_plan.push(f);
        }

        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            if send_valid_settings_first {
                if peer.handshake(&[]).await.is_err() {
                    return;
                }
            } else if peer.read_client_preface_only().await.is_err() {
                return;
            }
            for chunk in payload_plan {
                if peer.send_raw(&chunk).await.is_err() {
                    break;
                }
            }
            drop(peer);
        });

        let cfg = H2ClientConfig {
            keepalive_interval: None,
            ..H2ClientConfig::default()
        };
        let conn = connect_io(client_io, cfg);
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            conn.request(Request::get("/fuzz").body(Body::empty()).unwrap()),
        )
        .await;
        if let Ok(Ok(resp)) = res {
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                collect_body_and_trailers(resp.into_body()),
            )
            .await;
        }
        let _ = server.await;
    }
}

#[tokio::test]
async fn max_concurrent_streams_spillover_opens_second_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let acc = accepted.clone();
    let release = Arc::new(tokio::sync::Notify::new());
    let rel = release.clone();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let conn_id = acc.fetch_add(1, Ordering::SeqCst) + 1;
            let rel = rel.clone();
            tokio::spawn(async move {
                let mut peer = MockH2Peer::new(tcp);
                if peer
                    .handshake(&[Setting::MaxConcurrentStreams(1)])
                    .await
                    .is_err()
                {
                    return;
                }
                while let Ok(Some(Frame::Headers {
                    stream_id,
                    header_block,
                    ..
                })) = peer.read_non_control_frame().await
                {
                    let hdrs = peer.decode_headers(&header_block);
                    let path = header_value(&hdrs, b":path").unwrap_or(b"");
                    if path == b"/hold" {
                        rel.notified().await;
                    }
                    let cid = conn_id.to_string();
                    let _ = peer
                        .send_headers(
                            stream_id,
                            &[(b":status", b"200"), (b"x-conn", cid.as_bytes())],
                            true,
                        )
                        .await;
                }
            });
        }
    });

    let client = H2Client::new(default_test_tls_client(), H2ClientConfig::default());

    // First request learns peer's SETTINGS_MAX_CONCURRENT_STREAMS = 1.
    let warmup = client
        .request(
            Request::get(format!("http://{addr}/warmup"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(warmup.headers().get("x-conn").unwrap(), "1");

    // Hold 1 stream open on conn 1, then send a concurrent request -> MUST spill over to conn 2!
    let c1 = client.clone();
    let held = tokio::spawn(async move {
        c1.request(
            Request::get(format!("http://{addr}/hold"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
    });

    tokio::time::sleep(Duration::from_millis(25)).await;
    let spilled = client
        .request(
            Request::get(format!("http://{addr}/fast"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(spilled.headers().get("x-conn").unwrap(), "2");

    release.notify_waiters();
    let held_resp = held.await.unwrap();
    assert_eq!(held_resp.status(), StatusCode::OK);
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn server_rst_stream_isolates_failed_stream_from_siblings() {
    let (client_io, server_io) = tokio::io::duplex(65_536);

    let server = tokio::spawn(async move {
        let mut peer = MockH2Peer::new(server_io);
        peer.handshake(&[]).await.unwrap();

        let mut sids = Vec::new();
        while sids.len() < 2 {
            if let Frame::Headers { stream_id, .. } =
                peer.read_non_control_frame().await.unwrap().unwrap()
            {
                sids.push(stream_id);
            }
        }
        sids.sort();
        assert_eq!(sids, vec![1, 3]);

        // Reset stream 1 with REFUSED_STREAM, complete stream 3 cleanly.
        let mut wire = Vec::new();
        write_rst_stream(&mut wire, 1, ErrorCode::RefusedStream);
        peer.send_raw(&wire).await.unwrap();

        peer.send_headers(3, &[(b":status", b"200")], false)
            .await
            .unwrap();
        peer.send_data(3, b"sibling-ok", true).await.unwrap();
    });

    let conn = connect_io(client_io, H2ClientConfig::default());
    let (r1, r3) = tokio::join!(
        conn.request(Request::get("/fail").body(Body::empty()).unwrap()),
        conn.request(Request::get("/ok").body(Body::empty()).unwrap()),
    );
    assert!(matches!(
        r1.unwrap_err(),
        H2ClientError::StreamReset(ErrorCode::RefusedStream)
    ));
    let (body3, _) = collect_body_and_trailers(r3.unwrap().into_body())
        .await
        .unwrap();
    assert_eq!(body3, Bytes::from_static(b"sibling-ok"));
    server.await.unwrap();
}

#[tokio::test]
async fn request_future_cancellation_sends_rst_stream_cancel() {
    let (client_io, server_io) = tokio::io::duplex(65_536);

    let server = tokio::spawn(async move {
        let mut peer = MockH2Peer::new(server_io);
        peer.handshake(&[]).await.unwrap();
        let Frame::Headers { stream_id: 1, .. } =
            peer.read_non_control_frame().await.unwrap().unwrap()
        else {
            panic!("expected stream 1");
        };
        peer.expect_rst_stream(1).await
    });

    let conn = connect_io(client_io, H2ClientConfig::default());
    let timed = tokio::time::timeout(
        Duration::from_millis(30),
        conn.request(Request::get("/slow").body(Body::empty()).unwrap()),
    )
    .await;
    assert!(timed.is_err(), "request should time out");
    assert_eq!(server.await.unwrap(), Some(ErrorCode::Cancel));
}

#[tokio::test]
async fn invalid_uri_rejected_before_network() {
    let client = H2Client::new(default_test_tls_client(), H2ClientConfig::default());
    for bad_uri in ["/relative-only", "ftp://example.com/file"] {
        let err = client
            .request(Request::get(bad_uri).body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, H2ClientError::InvalidUri(_)),
            "{bad_uri}: expected InvalidUri, got {err:?}"
        );
    }
}

#[tokio::test]
async fn control_frame_and_empty_data_flood_triggers_enhance_your_calm() {
    // (a) Empty non-final DATA flood (CVE-2019-9518).
    {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();
            peer.send_headers(1, &[(b":status", b"200")], false)
                .await
                .unwrap();
            let mut flood = Vec::new();
            for _ in 0..80 {
                write_data_frame(&mut flood, 1, &[], false);
            }
            let _ = peer.send_raw(&flood).await;
            peer.expect_goaway().await
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let resp = conn
            .request(Request::get("/empty-data").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let err = collect_body_and_trailers(resp.into_body())
            .await
            .unwrap_err();
        let inner = err.into_inner().downcast::<H2ClientError>().unwrap();
        assert!(matches!(
            *inner,
            H2ClientError::Protocol(ErrorCode::EnhanceYourCalm)
        ));
        assert_eq!(server.await.unwrap(), Some(ErrorCode::EnhanceYourCalm));
    }

    // (b) PING flood -> GOAWAY(ENHANCE_YOUR_CALM).
    {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();
            let mut flood = Vec::new();
            for i in 0..300u64 {
                write_ping(&mut flood, i.to_be_bytes(), false);
            }
            let _ = peer.send_raw(&flood).await;
            peer.expect_goaway().await
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let err = conn
            .request(Request::get("/ping-flood").body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            H2ClientError::Protocol(ErrorCode::EnhanceYourCalm)
        ));
        assert_eq!(server.await.unwrap(), Some(ErrorCode::EnhanceYourCalm));
    }

    // (c) Unsolicited SETTINGS(ACK), unsolicited PING(ACK), and tiny WINDOW_UPDATE floods
    //     must also trigger GOAWAY(ENHANCE_YOUR_CALM) (and WINDOW_UPDATE must not reset the counter).
    for kind in ["settings_ack", "ping_ack", "tiny_wu", "ping_plus_wu"] {
        let (client_io, server_io) = tokio::io::duplex(65_536);
        let server = tokio::spawn(async move {
            let mut peer = MockH2Peer::new(server_io);
            peer.handshake(&[]).await.unwrap();
            let _ = peer.read_non_control_frame().await.unwrap();
            let mut flood = Vec::new();
            for i in 0..300u64 {
                match kind {
                    "settings_ack" => write_settings_ack(&mut flood),
                    "ping_ack" => write_ping(&mut flood, i.to_be_bytes(), true),
                    "tiny_wu" => write_window_update(&mut flood, 0, 1),
                    "ping_plus_wu" => {
                        write_ping(&mut flood, i.to_be_bytes(), false);
                        write_window_update(&mut flood, 0, 4096);
                    }
                    _ => unreachable!(),
                }
            }
            let _ = peer.send_raw(&flood).await;
            peer.expect_goaway().await
        });

        let conn = connect_io(client_io, H2ClientConfig::default());
        let err = conn
            .request(Request::get("/control-flood").body(Body::empty()).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(err, H2ClientError::Protocol(ErrorCode::EnhanceYourCalm)),
            "{kind}: expected EnhanceYourCalm, got {err:?}"
        );
        assert_eq!(
            server.await.unwrap(),
            Some(ErrorCode::EnhanceYourCalm),
            "{kind}: server must observe GOAWAY(ENHANCE_YOUR_CALM)"
        );
    }
}
