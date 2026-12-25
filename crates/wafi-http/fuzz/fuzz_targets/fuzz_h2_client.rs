#![no_main]

use std::sync::OnceLock;
use std::time::Duration;

use http::Request;
use http_body_util::BodyExt;
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use wafi_http::Body;
use wafi_http::h2::client::{H2ClientConfig, connect_io};
use wafi_http::h2::frame::write_settings;

fn rt() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build fuzz tokio runtime")
    })
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 16_384 {
        return;
    }

    let prepend_settings = (data[0] & 1) != 0;
    let send_body = (data[0] & 2) != 0;
    let wire = data[1..].to_vec();

    rt().block_on(async move {
        let (client_io, mut fake_server) = tokio::io::duplex(4096);
        let cfg = H2ClientConfig {
            max_header_list_size: 4096,
            max_continuation_frames: 4,
            keepalive_interval: None,
            ..Default::default()
        };
        let conn = connect_io(client_io, cfg);

        let server_task = tokio::spawn(async move {
            // Drain client preface + initial frames while pushing fuzzed server bytes.
            if prepend_settings {
                let mut s = Vec::new();
                write_settings(&mut s, &[]);
                let _ = fake_server.write_all(&s).await;
            }
            let _ = fake_server.write_all(&wire).await;
            let _ = fake_server.shutdown().await;
            let mut sink = [0u8; 512];
            let mut total = 0usize;
            while total < 32_768 {
                match fake_server.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
        });

        let body = if send_body {
            Body::from("hello-grpc-payload")
        } else {
            Body::empty()
        };
        let req = Request::builder()
            .method(if send_body { "POST" } else { "GET" })
            .uri("http://fuzz.local/service.Method")
            .body(body)
            .unwrap();

        let client_fut = async move {
            if let Ok(resp) = conn.request(req).await {
                let mut body = resp.into_body();
                let mut got = 0usize;
                while let Some(Ok(frame)) = body.frame().await {
                    if let Some(d) = frame.data_ref() {
                        got = got.saturating_add(d.len());
                        if got > 32_768 {
                            break;
                        }
                    }
                }
            }
        };

        let _ = tokio::time::timeout(Duration::from_millis(150), client_fut).await;
        let _ = tokio::time::timeout(Duration::from_millis(150), server_task).await;
    });
});
