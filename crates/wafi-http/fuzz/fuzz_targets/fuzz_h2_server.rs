#![no_main]

use std::sync::OnceLock;
use std::time::Duration;

use http::Response;
use http_body_util::BodyExt;
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Runtime;
use tokio::sync::watch;
use wafi_http::Body;
use wafi_http::h2::frame::CONNECTION_PREFACE;
use wafi_http::h2::server::{H2ServerConfig, NoopH2Hooks, serve};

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

    let prepend_preface = (data[0] & 1) != 0;
    let wire = &data[1..];

    rt().block_on(async move {
        let (mut client, server) = tokio::io::duplex(4096);
        let (_drain_tx, drain_rx) = watch::channel(false);
        let cfg = H2ServerConfig {
            max_concurrent_streams: 8,
            max_header_list_size: 4096,
            max_continuation_frames: 4,
            keepalive_interval: None,
            header_read_timeout: Duration::from_millis(50),
            drain_grace: Duration::from_millis(50),
            ..Default::default()
        };

        let server_task = tokio::spawn(async move {
            let _ = serve(server, &[], cfg, drain_rx, NoopH2Hooks, |req| async move {
                // Collect bounded body to exercise DATA + flow-control paths.
                let mut body = req.into_body();
                let mut total = 0usize;
                while let Some(Ok(frame)) = body.frame().await {
                    if let Some(d) = frame.data_ref() {
                        total = total.saturating_add(d.len());
                        if total > 4096 {
                            break;
                        }
                    }
                }
                Response::new(Body::from("ok"))
            })
            .await;
        });

        let write_fut = async {
            if prepend_preface {
                let _ = client.write_all(CONNECTION_PREFACE).await;
            }
            let _ = client.write_all(wire).await;
            let _ = client.shutdown().await;
            let mut sink = [0u8; 1024];
            let mut read_bytes = 0usize;
            while read_bytes < 65_536 {
                match client.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => read_bytes += n,
                }
            }
        };

        let _ = tokio::time::timeout(Duration::from_millis(150), write_fut).await;
        drop(client);
        let res = tokio::time::timeout(Duration::from_millis(250), server_task).await;
        assert!(res.is_ok(), "H2 server hung on fuzz input");
        res.unwrap().expect("H2 server task panicked on fuzz input");
    });
});
