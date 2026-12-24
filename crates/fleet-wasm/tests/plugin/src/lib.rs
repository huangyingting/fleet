//! A proxy-wasm plugin for fleet-wasm's tests, written against the official
//! Rust SDK as any third-party plugin would be. Configuration: lines of
//! `key=value`:
//!
//! * `deny=<prefix>`: requests under it get 403 from the plugin;
//! * `auth=<upstream>`: requests with `x-ticket` are checked with an HTTP call
//!   to that upstream (`GET /check?ticket=...`); 200 lets them through with
//!   `x-ticket-user` set to the answer, anything else gets 401.
//!
//! * `stream=upper`: response bodies are upper-cased chunk by chunk as they
//!   stream, instead of being held until complete.
//! * `grpc=<upstream>`: `x-grpc-unary: text` makes a unary call to
//!   `test.Echo/Unary` (or the method in `x-grpc-method`), putting the answer
//!   in `x-grpc-reply` (502 with the status if it fails); `x-grpc-stream:
//!   a,b,c` sends the parts on a `test.Echo/Stream` stream and puts what
//!   comes back in `x-grpc-stream-reply`.
//! * `fetch=<upstream>`: the root context fetches `/config` from it every
//!   100 ms; responses carry the latest in `x-fetched`.
//! * `tcp=yes`: a TCP filter instead: client data is held until a line is
//!   complete, then upper-cased; upstream data gets an `up:` prefix; a
//!   client line `QUIT` closes the connection; closes are counted in the
//!   `tcp_closed` metric. `tcp=refuse` refuses every connection.
//!
//! Every request gets `x-plugin-request` and `x-plugin-client` (its source
//! address); request bodies have `secret` replaced; responses get
//! `x-plugin-response` and `x-plugin-count` (requests seen, from shared
//! data), and `upstream` in their body upper-cased (once complete).

use std::time::Duration;

use proxy_wasm::traits::{Context, HttpContext, RootContext, StreamContext};
use proxy_wasm::types::{Action, ContextType, LogLevel, MetricType, PeerType};

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> {
                        Box::new(Root { config: Config::default(), metric: 0, closed_metric: 0, fetching: false })
    });
}}

#[derive(Clone, Default)]
struct Config {
    deny: Option<String>,
    auth: Option<String>,
    stream_upper: bool,
        grpc: Option<String>,
    fetch: Option<String>,
    tcp: Option<String>,
}

struct Root {
    config: Config,
    metric: u32,
    closed_metric: u32,
    fetching: bool,
}

impl Context for Root {
    fn on_http_call_response(&mut self, _token: u32, _headers: usize, body_size: usize, _trailers: usize) {
        self.fetching = false;
        if let Some(body) = self.get_http_call_response_body(0, body_size) {
            let _ = self.set_shared_data("fetched", Some(&body), None);
        }
    }
}

impl RootContext for Root {
    fn on_vm_start(&mut self, _size: usize) -> bool {
                self.metric =
            proxy_wasm::hostcalls::define_metric(MetricType::Counter, "plugin_requests").unwrap();
        self.closed_metric =
            proxy_wasm::hostcalls::define_metric(MetricType::Counter, "tcp_closed").unwrap();
        true
    }

    fn on_configure(&mut self, _size: usize) -> bool {
        let Some(bytes) = self.get_plugin_configuration() else {
            return true;
        };
        let text = String::from_utf8(bytes).unwrap_or_default();
        for line in text.lines() {
            match line.split_once('=') {
                Some(("deny", v)) => self.config.deny = Some(v.trim().to_string()),
                Some(("auth", v)) => self.config.auth = Some(v.trim().to_string()),
                                Some(("stream", "upper")) => self.config.stream_upper = true,
                Some(("grpc", v)) => self.config.grpc = Some(v.trim().to_string()),
                                Some(("fetch", v)) => self.config.fetch = Some(v.trim().to_string()),
                Some(("tcp", v)) => self.config.tcp = Some(v.trim().to_string()),
                _ => {}
            }
        }
                if self.config.fetch.is_some() {
            self.set_tick_period(Duration::from_millis(100));
        }
        proxy_wasm::hostcalls::log(LogLevel::Info, "test plugin configured").unwrap();
        true
    }

    fn on_tick(&mut self) {
        let Some(upstream) = self.config.fetch.clone() else {
            return;
        };
        if self.fetching {
            return;
        }
        let call = self.dispatch_http_call(
            &upstream,
            vec![(":method", "GET"), (":path", "/config"), (":authority", "config")],
            None,
            vec![],
            Duration::from_secs(1),
        );
        self.fetching = call.is_ok();
    }

    fn create_http_context(&self, _context_id: u32) -> Option<Box<dyn HttpContext>> {
                Some(Box::new(Request {
            config: self.config.clone(),
            metric: self.metric,
            parts: Vec::new(),
            server: None,
        }))
    }

        fn create_stream_context(&self, _context_id: u32) -> Option<Box<dyn StreamContext>> {
        Some(Box::new(Conn {
            refuse: self.config.tcp.as_deref() == Some("refuse"),
            closed_metric: self.closed_metric,
        }))
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(if self.config.tcp.is_some() {
            ContextType::StreamContext
        } else {
            ContextType::HttpContext
        })
    }
}

/// A TCP connection.
struct Conn {
    refuse: bool,
    closed_metric: u32,
}

impl Context for Conn {}

impl StreamContext for Conn {
    fn on_new_connection(&mut self) -> Action {
        if self.refuse {
            self.close_downstream();
        }
        Action::Continue
    }

    fn on_downstream_data(&mut self, size: usize, end_of_stream: bool) -> Action {
        let data = self.get_downstream_data(0, size).unwrap_or_default();
        if data.windows(4).any(|w| w == b"QUIT") {
            self.close_downstream();
            return Action::Continue;
        }
        // Whole lines only.
        if !end_of_stream && !data.ends_with(b"\n") {
            return Action::Pause;
        }
        let upper = String::from_utf8_lossy(&data).to_uppercase();
        self.set_downstream_data(0, size, upper.as_bytes());
        Action::Continue
    }

    fn on_upstream_data(&mut self, size: usize, _end_of_stream: bool) -> Action {
        if size > 0 {
            let data = self.get_upstream_data(0, size).unwrap_or_default();
            let mut out = b"up:".to_vec();
            out.extend_from_slice(&data);
            self.set_upstream_data(0, size, &out);
        }
        Action::Continue
    }

    fn on_downstream_close(&mut self, _peer: PeerType) {
        proxy_wasm::hostcalls::increment_metric(self.closed_metric, 1).unwrap();
    }
}

struct Request {
    config: Config,
    metric: u32,
    /// What a gRPC stream sent back, and the server's name.
    parts: Vec<String>,
    server: Option<String>,
}

impl Request {
    /// Count the request in shared data (compare-and-swap, as instances
    /// share it).
    fn count(&self) -> u64 {
        loop {
            let (value, cas) = self.get_shared_data("requests");
            let n = value
                .and_then(|v| String::from_utf8(v).ok())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
                + 1;
            if self
                .set_shared_data("requests", Some(n.to_string().as_bytes()), cas)
                .is_ok()
            {
                return n;
            }
        }
    }
}

impl Context for Request {
    fn on_http_call_response(&mut self, _token: u32, _headers: usize, body_size: usize, _trailers: usize) {
        let status = self.get_http_call_response_header(":status");
        let user = self
            .get_http_call_response_body(0, body_size)
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        if status.as_deref() == Some("200") {
            self.set_http_request_header("x-ticket-user", Some(user.trim()));
            self.resume_http_request();
        } else {
                        self.send_http_response(401, vec![("x-denied-by", "plugin-auth")], Some(b"bad ticket"));
        }
    }

    fn on_grpc_call_response(&mut self, _token: u32, status: u32, size: usize) {
        if status == 0 {
            let reply = self
                .get_grpc_call_response_body(0, size)
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default();
            self.set_http_request_header("x-grpc-reply", Some(&reply));
            self.resume_http_request();
        } else {
            let (code, message) = self.get_grpc_status();
            let body = format!("grpc {code}: {}", message.unwrap_or_default());
            self.send_http_response(502, vec![], Some(body.as_bytes()));
        }
    }

    fn on_grpc_stream_initial_metadata(&mut self, _token: u32, _count: u32) {
        self.server = self
            .get_grpc_stream_initial_metadata_value("x-server")
            .and_then(|v| String::from_utf8(v).ok());
    }

    fn on_grpc_stream_message(&mut self, _token: u32, size: usize) {
        if let Some(part) = self.get_grpc_stream_message(0, size) {
            self.parts.push(String::from_utf8_lossy(&part).into_owned());
        }
    }

    fn on_grpc_stream_close(&mut self, _token: u32, status: u32) {
        let reply = self.parts.join(",");
        self.set_http_request_header("x-grpc-stream-reply", Some(&reply));
        let server = self.server.clone().unwrap_or_default();
        self.set_http_request_header("x-grpc-server", Some(&server));
        self.set_http_request_header("x-grpc-stream-status", Some(&status.to_string()));
        self.resume_http_request();
    }
}

impl HttpContext for Request {
    fn on_http_request_headers(&mut self, _headers: usize, _end_of_stream: bool) -> Action {
        proxy_wasm::hostcalls::increment_metric(self.metric, 1).unwrap();
        self.count();
        let path = self.get_http_request_header(":path").unwrap_or_default();
        if let Some(prefix) = &self.config.deny
            && path.starts_with(prefix.as_str())
        {
            self.send_http_response(
                403,
                vec![("x-denied-by", "plugin"), ("content-type", "text/plain")],
                Some(b"denied by plugin"),
            );
            return Action::Pause;
        }
        self.add_http_request_header("x-plugin-request", "yes");
        let client = self
            .get_property(vec!["source", "address"])
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        self.set_http_request_header("x-plugin-client", Some(&client));
                if let (Some(upstream), Some(text)) =
            (self.config.grpc.clone(), self.get_http_request_header("x-grpc-unary"))
        {
            let method = self
                .get_http_request_header("x-grpc-method")
                .unwrap_or_else(|| "Unary".into());
            let call = self.dispatch_grpc_call(
                &upstream,
                "test.Echo",
                &method,
                vec![("x-meta", b"m")],
                Some(text.as_bytes()),
                Duration::from_secs(1),
            );
            if call.is_err() {
                self.send_http_response(500, vec![], Some(b"grpc call failed"));
            }
            return Action::Pause;
        }
        if let (Some(upstream), Some(list)) =
            (self.config.grpc.clone(), self.get_http_request_header("x-grpc-stream"))
        {
            match self.open_grpc_stream(&upstream, "test.Echo", "Stream", vec![]) {
                Ok(token) => {
                    for part in list.split(',') {
                        self.send_grpc_stream_message(token, Some(part.as_bytes()), false);
                    }
                    self.send_grpc_stream_message(token, None, true);
                }
                Err(_) => self.send_http_response(500, vec![], Some(b"grpc stream failed")),
            }
            return Action::Pause;
        }
        if let (Some(upstream), Some(ticket)) =
            (&self.config.auth, self.get_http_request_header("x-ticket"))
        {
            let path = format!("/check?ticket={ticket}");
            let call = self.dispatch_http_call(
                upstream,
                vec![(":method", "GET"), (":path", &path), (":authority", "auth")],
                None,
                vec![],
                Duration::from_secs(2),
            );
            return match call {
                Ok(_) => Action::Pause,
                Err(_) => {
                    self.send_http_response(500, vec![], Some(b"auth call failed"));
                    Action::Pause
                }
            };
        }
        Action::Continue
    }

    fn on_http_request_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        if !end_of_stream {
            return Action::Pause;
        }
        if let Some(body) = self.get_http_request_body(0, body_size) {
            let text = String::from_utf8_lossy(&body).replace("secret", "[redacted]");
            self.set_http_request_body(0, body_size, text.as_bytes());
        }
        Action::Continue
    }

    fn on_http_response_headers(&mut self, _headers: usize, _end_of_stream: bool) -> Action {
        self.set_http_response_header("x-plugin-response", Some("yes"));
        let (count, _) = self.get_shared_data("requests");
        let count = count
            .and_then(|v| String::from_utf8(v).ok())
            .unwrap_or_default();
                self.set_http_response_header("x-plugin-count", Some(&count));
        if let (Some(fetched), _) = self.get_shared_data("fetched") {
            self.set_http_response_header("x-fetched", Some(&String::from_utf8_lossy(&fetched)));
        }
        Action::Continue
    }

    fn on_http_response_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        if self.config.stream_upper {
            if let Some(chunk) = self.get_http_response_body(0, body_size) {
                let upper = String::from_utf8_lossy(&chunk).to_uppercase();
                self.set_http_response_body(0, body_size, upper.as_bytes());
            }
            return Action::Continue;
        }
        if !end_of_stream {
            return Action::Pause;
        }
        if let Some(body) = self.get_http_response_body(0, body_size) {
            let text = String::from_utf8_lossy(&body).replace("upstream", "UPSTREAM");
            self.set_http_response_body(0, body_size, text.as_bytes());
        }
        Action::Continue
    }
}
