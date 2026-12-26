//! WebSocket frames (wafi_http::ws) as a server reads them from a client,
//! and as a client reads them from a server: any byte stream ends in
//! messages, an error or the end, without a panic, under small limits
//! (so the limit paths are reached).
#![no_main]

use libfuzzer_sys::fuzz_target;
use wafi_http::ws::{Limits, Role, WebSocket};

fuzz_target!(|data: &[u8]| {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    for role in [Role::Server, Role::Client] {
        runtime.block_on(async {
            let io = tokio::io::join(data, tokio::io::sink());
            let limits = Limits {
                max_message: 4096,
                max_frame: 1024,
            };
            let mut ws = WebSocket::new(io, role, limits);
            for _ in 0..=data.len() / 2 + 1 {
                match ws.recv().await {
                    None | Some(Err(_)) => return,
                    Some(Ok(_)) => {}
                }
            }
            panic!("more messages than a frame header's worth of input");
        });
    }
});
