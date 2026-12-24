//! gRPC through proxy sites (`grpc = true`): unary and streaming calls with
//! their trailers, upstream errors, refusals in gRPC's form (policy,
//! authentication, WAF), message limits, and sites without gRPC.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use fleet_auth::keys::{KeyStore, new_key};
use fleet_core::config::Config;
use fleet_core::public_router;
use fleet_gateway::{Settings, build};
use tokio::net::TcpListener;

fn frame(message: &[u8]) -> Bytes {
    let mut out = vec![0u8];
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(message);
    out.into()
}

fn unframe(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    if buffer.len() < 5 {
        return None;
    }
    let len = u32::from_be_bytes(buffer[1..5].try_into().unwrap()) as usize;
    if buffer.len() < 5 + len {
        return None;
    }
    let message = buffer[5..5 + len].to_vec();
    buffer.drain(..5 + len);
    Some(message)
}

/// A gRPC server (h2c) for `test.Echo`: `Unary` answers
/// `echo:<message>:<x-forwarded-for>`; `Fail` answers INVALID_ARGUMENT;
/// `Stream` sends each message back upper-cased as it comes. Records the
/// headers it got.
async fn grpc_server(seen: Arc<Mutex<Vec<http::HeaderMap>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut connection = h2::server::handshake(socket).await.unwrap();
                while let Some(Ok((request, respond))) = connection.accept().await {
                    seen.lock().unwrap().push(request.headers().clone());
                    tokio::spawn(handle(request, respond));
                }
            });
        }
    });
    addr
}

async fn handle(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
) {
    let path = request.uri().path().to_string();
    let client = request
        .headers()
        .get("x-forwarded-for")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    let mut body = request.into_body();
    let ok = || {
        http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap()
    };
    let trailers = |code: &str| {
        let mut t = http::HeaderMap::new();
        t.insert("grpc-status", code.parse().unwrap());
        t
    };
    let mut buffer = Vec::new();
    match path.as_str() {
        "/test.Echo/Unary" => {
            while let Some(Ok(data)) = body.data().await {
                let _ = body.flow_control().release_capacity(data.len());
                buffer.extend_from_slice(&data);
            }
            let message = unframe(&mut buffer).unwrap_or_default();
            let Ok(mut send) = respond.send_response(ok(), false) else {
                return;
            };
            let reply = format!("echo:{}:{client}", String::from_utf8_lossy(&message));
            let _ = send.send_data(frame(reply.as_bytes()), false);
            let _ = send.send_trailers(trailers("0"));
        }
        "/test.Echo/Fail" => {
            let mut r = ok();
            r.headers_mut().insert("grpc-status", "3".parse().unwrap());
            r.headers_mut()
                .insert("grpc-message", "bad input".parse().unwrap());
            let _ = respond.send_response(r, true);
        }
        "/test.Echo/Stream" => {
            let mut send = respond.send_response(ok(), false).unwrap();
            while let Some(Ok(data)) = body.data().await {
                let _ = body.flow_control().release_capacity(data.len());
                buffer.extend_from_slice(&data);
                while let Some(message) = unframe(&mut buffer) {
                    let upper = String::from_utf8_lossy(&message).to_uppercase();
                    send.send_data(frame(upper.as_bytes()), false).unwrap();
                }
            }
            send.send_trailers(trailers("0")).unwrap();
        }
        _ => {
            let mut r = ok();
            r.headers_mut().insert("grpc-status", "12".parse().unwrap());
            let _ = respond.send_response(r, true);
        }
    }
}

/// What a call came to.
#[derive(Debug)]
struct Outcome {
    http: u16,
    messages: Vec<String>,
    status: Option<String>,
    message: Option<String>,
    /// When the first message arrived, from the start of the call.
    first_at: Option<Duration>,
}

/// A gRPC call over h2c: `messages` sent `gap` apart.
async fn call(
    addr: SocketAddr,
    host: &str,
    path: &str,
    messages: &[&[u8]],
    gap: Duration,
    extra: &[(&str, &str)],
) -> Outcome {
    let started = Instant::now();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let mut client = client.ready().await.unwrap();
    let mut request = http::Request::post(format!("http://{host}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    for (k, v) in extra {
        request = request.header(*k, *v);
    }
    let (response, mut send) = client
        .send_request(request.body(()).unwrap(), false)
        .unwrap();
    let sending = async move {
        for (i, m) in messages.iter().enumerate() {
            if i > 0 {
                tokio::time::sleep(gap).await;
            }
            if send.send_data(frame(m), false).is_err() {
                return;
            }
        }
        let _ = send.send_data(Bytes::new(), true);
    };
    let receiving = async move {
        let response = match response.await {
            Ok(r) => r,
            Err(e) => {
                return Outcome {
                    http: 0,
                    messages: vec![],
                    status: None,
                    message: Some(e.to_string()),
                    first_at: None,
                };
            }
        };
        let (parts, mut body) = response.into_parts();
        let header =
            |h: &http::HeaderMap, k: &str| h.get(k).map(|v| v.to_str().unwrap().to_string());
        let mut out = Outcome {
            http: parts.status.as_u16(),
            messages: vec![],
            status: header(&parts.headers, "grpc-status"),
            message: header(&parts.headers, "grpc-message"),
            first_at: None,
        };
        let mut buffer = Vec::new();
        while let Some(Ok(data)) = body.data().await {
            let _ = body.flow_control().release_capacity(data.len());
            buffer.extend_from_slice(&data);
            while let Some(m) = unframe(&mut buffer) {
                out.first_at.get_or_insert(started.elapsed());
                out.messages.push(String::from_utf8_lossy(&m).into_owned());
            }
        }
        if let Ok(Some(trailers)) = body.trailers().await {
            out.status = header(&trailers, "grpc-status").or(out.status);
            out.message = header(&trailers, "grpc-message").or(out.message);
        }
        out
    };
    let (_, out) = tokio::join!(sending, receiving);
    out
}

fn repo(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path)
}

struct Gw {
    addr: SocketAddr,
    secret: String,
    dir: PathBuf,
}

impl Drop for Gw {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A gateway with the WAF (blocking), a policy refusing `/test.Echo/Admin`,
/// and the given sites (`{up}`: the gRPC server).
async fn gateway(sites: &str, up: SocketAddr) -> Gw {
    fleet_gateway::install();
    let dir = std::env::temp_dir().join(format!("fleet-grpc-{}", fastrand::u64(..)));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("policy.toml"),
        "[[rules]]\nname = \"no-admin\"\naction = \"block\"\nwhen = { path = [\"/test.Echo/Admin\"] }\n",
    )
    .unwrap();
    let text = format!(
        r#"
admin_token_file = "/unused"
keys_file = "/unused"

max_body_bytes = 4096

[waf]
mode = "block"
rules = ["{engine}", "{setup}", "{before}", "{rules}"]

[security]
policy_file = "{dir}/policy.toml"

{sites}
"#,
        engine = repo("deploy/gateway/waf/fleet-engine.conf").display(),
        setup = repo("third_party/coreruleset/crs-setup.conf.example").display(),
        before = repo("deploy/gateway/waf/fleet-before-crs.conf").display(),
        rules = repo("third_party/coreruleset/rules/*.conf").display(),
        dir = dir.display(),
        sites = sites.replace("{up}", &up.to_string()),
    );
    let config = Config::parse(&text).unwrap();
    config.validate().unwrap();
    let (entry, secret) = new_key("grpc", 1_000, 1_000_000, 8, None);
    let gw =
        build(Settings::from_config(config, KeyStore::from_entries(vec![entry])).unwrap()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = public_router(gw);
    tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap()
    });
    Gw { addr, secret, dir }
}

const SITES: &str = r#"
[[sites]]
hosts = ["grpc.test"]
kind = "proxy"
upstreams = ["http://{up}"]
grpc = true

[[sites]]
hosts = ["private.test"]
kind = "proxy"
upstreams = ["http://{up}"]
grpc = true
auth = {}

[[sites]]
hosts = ["web.test"]
kind = "proxy"
upstreams = ["http://{up}"]
"#;

#[tokio::test]
async fn proxies_unary_and_streaming_calls() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = grpc_server(seen.clone()).await;
    let gw = gateway(SITES, up).await;
    let none = Duration::ZERO;

    let out = call(
        gw.addr,
        "grpc.test",
        "/test.Echo/Unary",
        &[b"hi"],
        none,
        &[("x-forwarded-for", "6.6.6.6")],
    )
    .await;
    assert_eq!(out.http, 200);
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");
    assert_eq!(
        out.messages,
        ["echo:hi:127.0.0.1"],
        "the gateway sets X-Forwarded-For, not the client"
    );
    let headers = seen.lock().unwrap().last().unwrap().clone();
    assert_eq!(headers["te"], "trailers");

    // Both ways streamed: the first answer comes back while the client is
    // still sending.
    let out = call(
        gw.addr,
        "grpc.test",
        "/test.Echo/Stream",
        &[b"a", b"b", b"c"],
        Duration::from_millis(300),
        &[],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");
    assert_eq!(out.messages, ["A", "B", "C"]);
    assert!(
        out.first_at.unwrap() < Duration::from_millis(400),
        "{out:?}"
    );

    // The upstream's own status.
    let out = call(gw.addr, "grpc.test", "/test.Echo/Fail", &[b"x"], none, &[]).await;
    assert_eq!((out.http, out.status.as_deref()), (200, Some("3")));
    assert_eq!(out.message.as_deref(), Some("bad input"));
}

#[tokio::test]
async fn refuses_in_grpc_form() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let up = grpc_server(seen.clone()).await;
    let gw = gateway(SITES, up).await;
    let none = Duration::ZERO;

    // A policy rule: PERMISSION_DENIED.
    let out = call(gw.addr, "grpc.test", "/test.Echo/Admin", &[b"x"], none, &[]).await;
    assert_eq!(
        (out.http, out.status.as_deref()),
        (200, Some("7")),
        "{out:?}"
    );

    // Authentication: UNAUTHENTICATED without a key, through with one.
    let out = call(
        gw.addr,
        "private.test",
        "/test.Echo/Unary",
        &[b"x"],
        none,
        &[],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("16"), "{out:?}");
    let bearer = format!("Bearer {}", gw.secret);
    let out = call(
        gw.addr,
        "private.test",
        "/test.Echo/Unary",
        &[b"x"],
        none,
        &[("authorization", &bearer)],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");

    // The WAF reads the headers (an attack there is refused)...
    let out = call(
        gw.addr,
        "grpc.test",
        "/test.Echo/Unary",
        &[b"x"],
        none,
        &[("user-agent", "sqlmap/1.7.2#stable (https://sqlmap.org)")],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("7"), "{out:?}");
    // ...not the binary messages, which would only give false alarms.
    let out = call(
        gw.addr,
        "grpc.test",
        "/test.Echo/Unary",
        &[b"' OR 1=1 --"],
        none,
        &[],
    )
    .await;
    assert_eq!(out.status.as_deref(), Some("0"), "{out:?}");

    // Messages over max_body_bytes.
    let big = vec![b'x'; 5000];
    let out = call(gw.addr, "grpc.test", "/test.Echo/Unary", &[&big], none, &[]).await;
    assert_eq!(out.status.as_deref(), Some("8"), "{out:?}");
    assert!(out.messages.is_empty());

    // A site without grpc.
    let out = call(gw.addr, "web.test", "/test.Echo/Unary", &[b"x"], none, &[]).await;
    assert_eq!(out.status.as_deref(), Some("12"), "{out:?}");
}

#[tokio::test]
async fn reports_an_unreachable_upstream() {
    let dead = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let gw = gateway(SITES, dead).await;
    let out = call(
        gw.addr,
        "grpc.test",
        "/test.Echo/Unary",
        &[b"x"],
        Duration::ZERO,
        &[],
    )
    .await;
    assert_eq!(
        (out.http, out.status.as_deref()),
        (200, Some("14")),
        "{out:?}"
    );
}
