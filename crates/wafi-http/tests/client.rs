//! `wafi_http::client` against a small HTTP/1.1 server and forward proxy
//! in the test: what the callers that replaced `reqwest` rely on.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_core::Stream;
use http::StatusCode;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafi_http::client::{Client, Redirect};

/// A request as the server read it.
#[derive(Clone, Debug)]
struct Seen {
    head: String,
    body: Vec<u8>,
}

impl Seen {
    fn line(&self) -> &str {
        self.head.lines().next().unwrap_or_default()
    }

    fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
        })
    }
}

/// Read one request head and its Content-Length body.
async fn read_request(socket: &mut TcpStream) -> Option<Seen> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if socket.read(&mut byte).await.ok()? == 0 {
            return None;
        }
        buf.push(byte[0]);
    }
    let head = String::from_utf8(buf).ok()?;
    let len = head
        .lines()
        .find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    let mut body = vec![0; len];
    socket.read_exact(&mut body).await.ok()?;
    Some(Seen { head, body })
}

type Handler = Arc<dyn Fn(&Seen) -> Vec<u8> + Send + Sync>;

/// A server answering each request with `handler`'s bytes; what it saw is
/// recorded.
async fn server(handler: Handler) -> (SocketAddr, Arc<Mutex<Vec<Seen>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let (handler, log) = (handler.clone(), log.clone());
            tokio::spawn(async move {
                while let Some(request) = read_request(&mut socket).await {
                    log.lock().unwrap().push(request.clone());
                    let answer = handler(&request);
                    if answer.is_empty() {
                        // Never answers.
                        std::future::pending::<()>().await;
                    }
                    if socket.write_all(&answer).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, seen)
}

fn ok(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\ncontent-type: text/plain\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn redirect(status: u16, location: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status} Moved\r\nlocation: {location}\r\ncontent-length: 0\r\n\r\n")
        .into_bytes()
}

fn direct() -> Client {
    Client::builder().no_proxy().build().unwrap()
}

#[tokio::test]
async fn sends_query_json_form_and_auth() {
    let (addr, seen) = server(Arc::new(|r: &Seen| ok(&r.body.len().to_string()))).await;
    let client = direct();
    let base = format!("http://{addr}");

    let text = client
        .get(format!("{base}/a?x=1"))
        .query(&[("q", "a b"), ("n", "2")])
        .bearer_auth("t0k")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(text, "0");
    let r = seen.lock().unwrap()[0].clone();
    assert_eq!(r.line(), "GET /a?x=1&q=a+b&n=2 HTTP/1.1");
    assert_eq!(r.header("authorization").as_deref(), Some("Bearer t0k"));
    assert_eq!(r.header("host"), Some(addr.to_string()));

    let n: u32 = client
        .post(format!("{base}/j"))
        .json(&serde_json::json!({"a": 1}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(n, 7);
    let r = seen.lock().unwrap()[1].clone();
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(r.body, br#"{"a":1}"#);

    client
        .post(format!("{base}/f"))
        .form(&[("k", "v w")])
        .basic_auth("u", Some("p"))
        .send()
        .await
        .unwrap();
    let r = seen.lock().unwrap()[2].clone();
    assert_eq!(r.body, b"k=v+w");
    assert_eq!(r.header("authorization").as_deref(), Some("Basic dTpw"));
}

#[tokio::test]
async fn follows_redirects_as_reqwest_did() {
    let (other, other_seen) = server(Arc::new(|_: &Seen| ok("there"))).await;
    let handler: Handler = Arc::new(move |r: &Seen| match r.line().split(' ').nth(1).unwrap() {
        "/dir/rel" => redirect(302, "next"),
        "/dir/next" => ok("next"),
        "/abs" => redirect(301, "/dir/next"),
        "/post" => redirect(303, "/dir/next"),
        "/keep" => redirect(307, "/echo"),
        "/echo" => ok(&String::from_utf8_lossy(&r.body)),
        "/away" => redirect(302, &format!("http://{other}/x")),
        "/loop" => redirect(302, "/loop"),
        _ => b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n".to_vec(),
    });
    let (addr, seen) = server(handler).await;
    let base = format!("http://{addr}");
    let client = direct();

    let get = |path: &str| client.get(format!("{base}{path}")).send();
    let r = get("/dir/rel").await.unwrap();
    assert_eq!(r.url().path(), "/dir/next");
    assert_eq!(r.text().await.unwrap(), "next");
    let r = get("/abs").await.unwrap();
    assert_eq!(r.url().path(), "/dir/next");
    assert_eq!(r.text().await.unwrap(), "next");

    // 303 after a POST: a GET without the body.
    let r = client
        .post(format!("{base}/post"))
        .body("payload")
        .send()
        .await
        .unwrap();
    assert_eq!(r.text().await.unwrap(), "next");
    let last = seen.lock().unwrap().last().unwrap().clone();
    assert!(last.line().starts_with("GET /dir/next"));
    assert!(last.body.is_empty());

    // 307: the method and body are kept.
    let r = client
        .post(format!("{base}/keep"))
        .body("payload")
        .send()
        .await
        .unwrap();
    assert_eq!(r.text().await.unwrap(), "payload");

    // To another origin: credentials are not sent there.
    let r = client
        .get(format!("{base}/away"))
        .bearer_auth("secret")
        .send()
        .await
        .unwrap();
    assert_eq!(r.text().await.unwrap(), "there");
    assert_eq!(other_seen.lock().unwrap()[0].header("authorization"), None);

    let e = get("/loop").await.unwrap_err();
    assert!(e.is_redirect(), "{e}");

    let none = Client::builder()
        .no_proxy()
        .redirect(Redirect::none())
        .build()
        .unwrap();
    let r = none.get(format!("{base}/abs")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::MOVED_PERMANENTLY);
    let e = r.error_for_status_ref().err();
    assert!(e.is_none());
    let r = none.get(format!("{base}/missing")).send().await.unwrap();
    let e = r.error_for_status().unwrap_err();
    assert_eq!(e.status(), Some(StatusCode::NOT_FOUND));
}

#[tokio::test]
async fn timeouts_and_connect_errors() {
    // A server that never answers.
    let (addr, _) = server(Arc::new(|_: &Seen| Vec::new())).await;
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(200))
        .build()
        .unwrap();
    let e = client
        .get(format!("http://{addr}/"))
        .send()
        .await
        .unwrap_err();
    assert!(e.is_timeout(), "{e}");
    let e = direct()
        .get(format!("http://{addr}/"))
        .timeout(Duration::from_millis(100))
        .send()
        .await
        .unwrap_err();
    assert!(e.is_timeout(), "{e}");

    // Nothing listening.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let e = direct()
        .get(format!("http://127.0.0.1:{port}/"))
        .send()
        .await
        .unwrap_err();
    assert!(e.is_connect(), "{e}");

    let e = Client::builder()
        .no_proxy()
        .https_only(true)
        .build()
        .unwrap()
        .get(format!("http://{addr}/"))
        .send()
        .await
        .unwrap_err();
    assert!(e.is_builder(), "{e}");
}

#[tokio::test]
async fn streams_a_chunked_body() {
    let (addr, _) = server(Arc::new(|_: &Seen| {
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"
            .to_vec()
    }))
    .await;
    let mut r = direct()
        .get(format!("http://{addr}/"))
        .send()
        .await
        .unwrap();
    let mut got = Vec::new();
    while let Some(chunk) = r.chunk().await.unwrap() {
        got.extend_from_slice(&chunk);
    }
    assert_eq!(got, b"abcde");

    let r = direct()
        .get(format!("http://{addr}/"))
        .send()
        .await
        .unwrap();
    let mut stream = Box::pin(r.bytes_stream());
    let mut got = Vec::new();
    while let Some(piece) = std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await {
        got.extend_from_slice(&piece.unwrap());
    }
    assert_eq!(got, b"abcde");
}

#[tokio::test]
async fn fixed_addresses_replace_resolution() {
    let (addr, seen) = server(Arc::new(|_: &Seen| ok("pinned"))).await;
    let client = Client::builder()
        .no_proxy()
        .resolve_to_addrs("feeds.example", &[addr])
        .build()
        .unwrap();
    let text = client
        .get(format!("http://feeds.example:{}/list", addr.port()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(text, "pinned");
    let host = seen.lock().unwrap()[0].header("host").unwrap();
    assert_eq!(host, format!("feeds.example:{}", addr.port()));
}

/// A forward proxy: absolute-form requests are answered directly (as if
/// fetched); `CONNECT` opens a tunnel to the target.
async fn proxy() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                let Some(request) = read_request(&mut socket).await else {
                    return;
                };
                log.lock().unwrap().push(request.head.clone());
                if let Some(target) = request.line().strip_prefix("CONNECT ") {
                    let target = target.split(' ').next().unwrap().to_string();
                    let mut upstream = TcpStream::connect(target).await.unwrap();
                    socket
                        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                        .await
                        .unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
                } else {
                    let _ = socket.write_all(&ok("via proxy")).await;
                }
            });
        }
    });
    (addr, seen)
}

#[tokio::test]
async fn proxies_from_the_environment() {
    let (proxy, seen) = proxy().await;
    // (The environment is read when a client is built.)
    // SAFETY: this test alone sets these variables in this test binary.
    unsafe {
        std::env::set_var("http_proxy", format!("http://us%40r:pw@{proxy}"));
        std::env::set_var("no_proxy", "skip.example,10.0.0.0/8");
    }
    let client = Client::new();
    unsafe {
        std::env::remove_var("http_proxy");
        std::env::remove_var("no_proxy");
    }
    let text = client
        .get("http://origin.example/p?q=1")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(text, "via proxy");
    let head = seen.lock().unwrap()[0].clone();
    assert!(
        head.starts_with("GET http://origin.example/p?q=1 HTTP/1.1\r\n"),
        "{head}"
    );
    // "us@r:pw"
    assert!(
        head.contains("proxy-authorization: Basic dXNAcjpwdw=="),
        "{head}"
    );

    // NO_PROXY: connected directly (and refused: nothing listens there).
    let e = client
        .get("http://10.255.255.1:9/")
        .timeout(Duration::from_millis(300))
        .send()
        .await
        .unwrap_err();
    assert!(e.is_timeout() || e.is_connect(), "{e}");
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn connect_tunnels_https_through_a_proxy() {
    // TLS is not needed to see the tunnel: the target is a plain server,
    // so the handshake does not complete after CONNECT succeeded.
    let (target, _) = server(Arc::new(|_: &Seen| ok("x"))).await;
    let (proxy, seen) = proxy().await;
    unsafe {
        std::env::set_var("HTTPS_PROXY", format!("{proxy}"));
    }
    let client = Client::new();
    unsafe {
        std::env::remove_var("HTTPS_PROXY");
    }
    // (The plain server never answers the TLS handshake.)
    let e = client
        .get(format!("https://{target}/"))
        .timeout(Duration::from_secs(1))
        .send()
        .await;
    assert!(e.is_err());
    let head = seen.lock().unwrap()[0].clone();
    assert!(
        head.starts_with(&format!("CONNECT {target} HTTP/1.1\r\n")),
        "{head}"
    );
}

/// A resolver that maps `ok.example` and `127.0.0.1` to loopback and refuses
/// anything else (including forbidden IP literals such as cloud IMDS).
struct Pinned;

impl wafi_http::client::Resolve for Pinned {
    fn resolve(&self, host: &str) -> wafi_http::client::Resolving {
        let ok = host == "ok.example" || host == "127.0.0.1";
        Box::pin(async move {
            if ok {
                Ok(vec![std::net::IpAddr::from([127, 0, 0, 1])])
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "refused by the resolver",
                ))
            }
        })
    }
}

#[tokio::test]
async fn a_resolver_decides_on_names_and_literals() {
    let (addr, _) = server(Arc::new(|_: &Seen| ok("resolved"))).await;
    let client = Client::builder()
        .no_proxy()
        .dns_resolver(Arc::new(Pinned))
        .build()
        .unwrap();
    let r = client
        .get(format!("http://ok.example:{}/", addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(r.text().await.unwrap(), "resolved");
    let e = client
        .get(format!("http://bad.example:{}/", addr.port()))
        .send()
        .await
        .unwrap_err();
    assert!(e.is_connect(), "{e}");
    assert!(format!("{e}").contains("refused by the resolver"), "{e}");
    // Allowed IP literals pass through the resolver.
    let r = client.get(format!("http://{addr}/")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    // Forbidden IP literals are refused by the resolver instead of bypassing it.
    let e = client
        .get("http://169.254.169.254/latest/meta-data/")
        .send()
        .await
        .unwrap_err();
    assert!(e.is_connect(), "{e}");
    assert!(format!("{e}").contains("refused by the resolver"), "{e}");
}

#[tokio::test]
async fn userinfo_is_stripped_from_host_header_and_error_display() {
    let (addr, seen) = server(Arc::new(|_: &Seen| ok("ok"))).await;
    let client = Client::builder().no_proxy().build().unwrap();
    let r = client
        .get(format!("http://alice:s3cr3t@{addr}/check"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let head = seen.lock().unwrap().last().unwrap().head.clone();
    assert!(
        !head.contains("alice") && !head.contains("s3cr3t") && !head.contains('@'),
        "request head must not leak userinfo: {head}"
    );
    let err = client
        .get("http://alice:s3cr3t@127.0.0.1:1/fail?token=xyz")
        .send()
        .await
        .unwrap_err();
    let msg = format!("{err}");
    assert!(
        !msg.contains("alice") && !msg.contains("s3cr3t") && !msg.contains("xyz"),
        "error display must not leak userinfo or query: {msg}"
    );
}
