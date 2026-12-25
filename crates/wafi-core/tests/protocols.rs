//! End-to-end integration tests for Phase 2 protocol-aware L4.5 proxying:
//! PostgreSQL, MySQL, Redis, and SSH over real TCP sockets.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use wafi_core::App;
use wafi_core::config::Config;
use wafi_core::ext::Gateway;
use wafi_core::tcp;

fn bind_std_listener() -> (std::net::TcpListener, SocketAddr) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let addr = l.local_addr().unwrap();
    (l, addr)
}

fn test_config(tcp_block: &str) -> Config {
    let full = format!(
        "listen = \"127.0.0.1:0\"\nadmin_listen = \"127.0.0.1:0\"\nadmin_token_file = \"/dev/null\"\n{tcp_block}"
    );
    let config: Config = toml::from_str(&full).unwrap();
    config.validate().unwrap();
    config
}

fn pg_startup_packet(user: &str, database: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&196_608u32.to_be_bytes());
    body.extend_from_slice(b"user\0");
    body.extend_from_slice(user.as_bytes());
    body.push(0);
    body.extend_from_slice(b"database\0");
    body.extend_from_slice(database.as_bytes());
    body.push(0);
    body.push(0);
    let len = (4 + body.len()) as u32;
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

fn pg_simple_query(sql: &str) -> Vec<u8> {
    let len = (4 + sql.len() + 1) as u32;
    let mut out = Vec::with_capacity(1 + len as usize);
    out.push(b'Q');
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(sql.as_bytes());
    out.push(0);
    out
}

async fn read_pg_message(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await.unwrap();
    let kind = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len - 4];
    stream.read_exact(&mut body).await.unwrap();
    (kind, body)
}

async fn spawn_mock_postgres(tag: &'static str, delay: Duration) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_queries = Arc::new(AtomicUsize::new(0));
    let counter = seen_queries.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let counter = counter.clone();
            tokio::spawn(async move {
                // Read StartupMessage
                let mut len_buf = [0u8; 4];
                if s.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let len = u32::from_be_bytes(len_buf) as usize;
                let mut rest = vec![0u8; len.saturating_sub(4)];
                if s.read_exact(&mut rest).await.is_err() {
                    return;
                }
                // Reply AuthenticationOk + ReadyForQuery
                let auth_ok = [b'R', 0, 0, 0, 8, 0, 0, 0, 0];
                let ready = [b'Z', 0, 0, 0, 5, b'I'];
                let _ = s.write_all(&auth_ok).await;
                let _ = s.write_all(&ready).await;

                loop {
                    let mut hdr = [0u8; 5];
                    if s.read_exact(&mut hdr).await.is_err() {
                        break;
                    }
                    let kind = hdr[0];
                    let msg_len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                    let mut payload = vec![0u8; msg_len.saturating_sub(4)];
                    if s.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    if kind == b'Q' {
                        counter.fetch_add(1, Ordering::Relaxed);
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        let sql = String::from_utf8_lossy(
                            payload.split(|&b| b == 0).next().unwrap_or(&[]),
                        );
                        // Ensure blocked DROP never reaches upstream!
                        assert!(
                            !sql.to_ascii_uppercase().contains("DROP"),
                            "blocked DROP reached mock Postgres {tag}: {sql}"
                        );
                        let resp_tag = format!("{tag}:{sql}\0");
                        let c_len = (4 + resp_tag.len()) as u32;
                        let mut out = vec![b'C'];
                        out.extend_from_slice(&c_len.to_be_bytes());
                        out.extend_from_slice(resp_tag.as_bytes());
                        out.extend_from_slice(&ready);
                        if s.write_all(&out).await.is_err() {
                            break;
                        }
                    } else if kind == b'X' {
                        break;
                    }
                }
            });
        }
    });
    (addr, seen_queries)
}

#[tokio::test]
async fn postgres_routes_by_database_enforces_acl_blocks_sql_and_meters_slow_queries() {
    let (primary_addr, primary_queries) = spawn_mock_postgres("primary", Duration::ZERO).await;
    let (analytics_addr, analytics_queries) =
        spawn_mock_postgres("analytics", Duration::from_millis(55)).await;
    let (std_listener, proxy_addr) = bind_std_listener();

    let toml = format!(
        r#"
[[tcp]]
name = "pg"
listen = "{proxy_addr}"
protocol = "postgres"
upstreams = ["{primary_addr}"]

[tcp.routes]
analytics = ["{analytics_addr}"]

[tcp.protocol_policy]
allowed_users = ["app", "analyst"]
allowed_databases = ["appdb", "analytics"]
read_only = true
slow_command_ms = 40
postgres_reject_ssl = true
"#
    );
    let config = test_config(&toml);
    let tcp_cfg = config.tcp[0].clone();
    let app = App::new(config, "t".into()).unwrap();
    let gw = Gateway::new(app.clone(), Vec::new()).unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(tcp::serve(gw, tcp_cfg, std_listener, None, stop_rx));

    // 1. Disallowed user gets real Postgres Fatal ErrorResponse (28000) without touching upstream.
    let mut bad_user = TcpStream::connect(proxy_addr).await.unwrap();
    bad_user
        .write_all(&pg_startup_packet("evil", "appdb"))
        .await
        .unwrap();
    let (kind, body) = read_pg_message(&mut bad_user).await;
    assert_eq!(kind, b'E');
    assert!(String::from_utf8_lossy(&body).contains("28000"));
    assert_eq!(primary_queries.load(Ordering::Relaxed), 0);

    // 2. Disallowed database gets real Postgres Fatal ErrorResponse (3D000).
    let mut bad_db = TcpStream::connect(proxy_addr).await.unwrap();
    bad_db
        .write_all(&pg_startup_packet("app", "secret"))
        .await
        .unwrap();
    let (kind, body) = read_pg_message(&mut bad_db).await;
    assert_eq!(kind, b'E');
    assert!(String::from_utf8_lossy(&body).contains("3D000"));

    // 3. Allowed analyst connecting to "analytics" via SSLRequest -> 'N' -> StartupMessage -> routed to analytics pool.
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let mut ssl_req = Vec::new();
    ssl_req.extend_from_slice(&8u32.to_be_bytes());
    ssl_req.extend_from_slice(&80_877_103u32.to_be_bytes());
    client.write_all(&ssl_req).await.unwrap();
    let mut ssl_reply = [0u8; 1];
    client.read_exact(&mut ssl_reply).await.unwrap();
    assert_eq!(ssl_reply, [b'N']);

    client
        .write_all(&pg_startup_packet("analyst", "analytics"))
        .await
        .unwrap();
    assert_eq!(read_pg_message(&mut client).await.0, b'R');
    assert_eq!(read_pg_message(&mut client).await.0, b'Z');

    // Allowed SELECT goes to analytics and triggers slow_command_ms (55ms >= 40ms).
    client
        .write_all(&pg_simple_query("SELECT 1"))
        .await
        .unwrap();
    let (kind, body) = read_pg_message(&mut client).await;
    assert_eq!(kind, b'C');
    assert!(String::from_utf8_lossy(&body).starts_with("analytics:SELECT 1"));
    assert_eq!(read_pg_message(&mut client).await.0, b'Z');

    // Blocked multi-statement SQL injection is rejected inline with 'E' (42501) + 'Z', keeping session alive!
    client
        .write_all(&pg_simple_query("/* bypass */ SELECT 1; DROP TABLE users"))
        .await
        .unwrap();
    let (kind, body) = read_pg_message(&mut client).await;
    assert_eq!(kind, b'E');
    assert!(String::from_utf8_lossy(&body).contains("42501"));
    assert_eq!(read_pg_message(&mut client).await.0, b'Z');

    // Subsequent SELECT on the SAME connection still works seamlessly!
    client
        .write_all(&pg_simple_query("SELECT 2"))
        .await
        .unwrap();
    let (kind, body) = read_pg_message(&mut client).await;
    assert_eq!(kind, b'C');
    assert!(String::from_utf8_lossy(&body).starts_with("analytics:SELECT 2"));
    assert_eq!(read_pg_message(&mut client).await.0, b'Z');

    // 4. Allowed "appdb" routes to default pool (primary).
    let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
    c2.write_all(&pg_startup_packet("app", "appdb"))
        .await
        .unwrap();
    assert_eq!(read_pg_message(&mut c2).await.0, b'R');
    assert_eq!(read_pg_message(&mut c2).await.0, b'Z');
    c2.write_all(&pg_simple_query("SELECT 99")).await.unwrap();
    let (kind, body) = read_pg_message(&mut c2).await;
    assert_eq!(kind, b'C');
    assert!(String::from_utf8_lossy(&body).starts_with("primary:SELECT 99"));
    assert_eq!(read_pg_message(&mut c2).await.0, b'Z');

    assert_eq!(analytics_queries.load(Ordering::Relaxed), 2);
    assert_eq!(primary_queries.load(Ordering::Relaxed), 1);
    assert_eq!(
        app.metrics
            .protocol_commands
            .with_label_values(&["pg", "postgres", "select"])
            .get(),
        3
    );
    assert!(
        app.metrics
            .protocol_slow_commands
            .with_label_values(&["pg", "postgres"])
            .get()
            >= 2
    );
    assert_eq!(
        app.metrics
            .protocol_blocked
            .with_label_values(&["pg", "postgres", "command"])
            .get(),
        1
    );
    assert_eq!(
        app.metrics
            .protocol_blocked
            .with_label_values(&["pg", "postgres", "user"])
            .get(),
        1
    );
    assert_eq!(
        app.metrics
            .protocol_blocked
            .with_label_values(&["pg", "postgres", "database"])
            .get(),
        1
    );

    drop(client);
    drop(c2);
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

fn mysql_packet(seq: u8, payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut out = Vec::with_capacity(4 + n);
    out.push((n & 0xff) as u8);
    out.push(((n >> 8) & 0xff) as u8);
    out.push(((n >> 16) & 0xff) as u8);
    out.push(seq);
    out.extend_from_slice(payload);
    out
}

fn mysql_handshake_response(user: &str, db: &str) -> Vec<u8> {
    let flags: u32 = 0x0000_0008 | 0x0000_0200 | 0x0000_8000; // CONNECT_WITH_DB | PROTOCOL_41 | SECURE_CONNECTION
    let mut payload = Vec::new();
    payload.extend_from_slice(&flags.to_le_bytes());
    payload.extend_from_slice(&16_777_216u32.to_le_bytes());
    payload.push(45);
    payload.extend_from_slice(&[0u8; 23]);
    payload.extend_from_slice(user.as_bytes());
    payload.push(0);
    payload.push(0); // 0-byte auth
    payload.extend_from_slice(db.as_bytes());
    payload.push(0);
    mysql_packet(1, &payload)
}

async fn read_mysql_packet(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.unwrap();
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.unwrap();
    (hdr[3], body)
}

async fn spawn_mock_mysql() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                // Server initial handshake greeting (seq=0)
                let greeting = mysql_packet(0, b"\x0a8.0.36-mock\0");
                if s.write_all(&greeting).await.is_err() {
                    return;
                }
                // Client HandshakeResponse41 (seq=1)
                let mut hdr = [0u8; 4];
                if s.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
                let mut body = vec![0u8; len];
                if s.read_exact(&mut body).await.is_err() {
                    return;
                }
                // OK_Packet (seq=2)
                let _ = s
                    .write_all(&mysql_packet(2, &[0x00, 0, 0, 2, 0, 0, 0]))
                    .await;

                loop {
                    let mut h = [0u8; 4];
                    if s.read_exact(&mut h).await.is_err() {
                        break;
                    }
                    let n = (h[0] as usize) | ((h[1] as usize) << 8) | ((h[2] as usize) << 16);
                    let seq = h[3];
                    let mut p = vec![0u8; n];
                    if s.read_exact(&mut p).await.is_err() {
                        break;
                    }
                    if p.first() == Some(&0x03) {
                        let sql = String::from_utf8_lossy(&p[1..]);
                        assert!(
                            !sql.to_ascii_uppercase().contains("DROP"),
                            "blocked DROP reached mock MySQL"
                        );
                        if sql.contains("SLOW") {
                            tokio::time::sleep(Duration::from_millis(45)).await;
                        }
                        if sql.contains("BAD") {
                            let err = wafi_core::protocols::mysql_err_packet(
                                seq.wrapping_add(1),
                                1064,
                                b"42000",
                                "syntax error",
                            );
                            let _ = s.write_all(&err).await;
                        } else {
                            let ok = mysql_packet(seq.wrapping_add(1), &[0x00, 0, 0, 2, 0, 0, 0]);
                            let _ = s.write_all(&ok).await;
                        }
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn mysql_enforces_handshake_acl_blocks_sql_and_tracks_errors() {
    let mock_addr = spawn_mock_mysql().await;
    let (std_listener, proxy_addr) = bind_std_listener();

    let toml = format!(
        r#"
[[tcp]]
name = "mysql"
listen = "{proxy_addr}"
protocol = "mysql"
upstreams = ["{mock_addr}"]

[tcp.protocol_policy]
allowed_users = ["svc"]
allowed_databases = ["orders"]
blocked_commands = ["DROP", "TRUNCATE"]
slow_command_ms = 30
"#
    );
    let config = test_config(&toml);
    let tcp_cfg = config.tcp[0].clone();
    let app = App::new(config, "t".into()).unwrap();
    let gw = Gateway::new(app.clone(), Vec::new()).unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(tcp::serve(gw, tcp_cfg, std_listener, None, stop_rx));

    // 1. Disallowed user receives real MySQL ERR_Packet (1045) and session closes.
    let mut bad = TcpStream::connect(proxy_addr).await.unwrap();
    let (seq, _) = read_mysql_packet(&mut bad).await;
    assert_eq!(seq, 0);
    bad.write_all(&mysql_handshake_response("root", "orders"))
        .await
        .unwrap();
    let (_, body) = read_mysql_packet(&mut bad).await;
    assert_eq!(body[0], 0xff);
    assert_eq!(u16::from_le_bytes([body[1], body[2]]), 1045);

    // 2. Allowed user/db connects and executes allowed, blocked, slow, and failing queries.
    let mut ok_client = TcpStream::connect(proxy_addr).await.unwrap();
    let _ = read_mysql_packet(&mut ok_client).await;
    ok_client
        .write_all(&mysql_handshake_response("svc", "orders"))
        .await
        .unwrap();
    let (_, auth_resp) = read_mysql_packet(&mut ok_client).await;
    assert_eq!(auth_resp[0], 0x00);

    // Slow SELECT -> OK + slow_commands incremented
    let mut q_slow = vec![0x03];
    q_slow.extend_from_slice(b"SELECT SLOW");
    ok_client
        .write_all(&mysql_packet(0, &q_slow))
        .await
        .unwrap();
    let (_, resp) = read_mysql_packet(&mut ok_client).await;
    assert_eq!(resp[0], 0x00);

    // Blocked DROP -> MySQL ERR_Packet (1142), connection stays alive!
    let mut q_drop = vec![0x03];
    q_drop.extend_from_slice(b"DROP TABLE orders");
    ok_client
        .write_all(&mysql_packet(0, &q_drop))
        .await
        .unwrap();
    let (_, resp) = read_mysql_packet(&mut ok_client).await;
    assert_eq!(resp[0], 0xff);
    assert_eq!(u16::from_le_bytes([resp[1], resp[2]]), 1142);

    // Upstream syntax error -> increments protocol_errors
    let mut q_bad = vec![0x03];
    q_bad.extend_from_slice(b"SELECT BAD");
    ok_client.write_all(&mysql_packet(0, &q_bad)).await.unwrap();
    let (_, resp) = read_mysql_packet(&mut ok_client).await;
    assert_eq!(resp[0], 0xff);
    assert_eq!(u16::from_le_bytes([resp[1], resp[2]]), 1064);

    assert_eq!(
        app.metrics
            .protocol_blocked
            .with_label_values(&["mysql", "mysql", "user"])
            .get(),
        1
    );
    assert_eq!(
        app.metrics
            .protocol_blocked
            .with_label_values(&["mysql", "mysql", "command"])
            .get(),
        1
    );
    assert_eq!(
        app.metrics
            .protocol_errors
            .with_label_values(&["mysql", "mysql"])
            .get(),
        1
    );
    assert_eq!(
        app.metrics
            .protocol_slow_commands
            .with_label_values(&["mysql", "mysql"])
            .get(),
        1
    );

    drop(ok_client);
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

async fn spawn_mock_redis() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                while let Ok(n) = s.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    // Process complete RESP commands received by mock server.
                    while let Some(pos) = find_complete_resp(&buf) {
                        let cmd_raw = String::from_utf8_lossy(&buf[..pos]).to_ascii_uppercase();
                        buf.drain(..pos);
                        assert!(
                            !cmd_raw.contains("FLUSHALL") && !cmd_raw.contains("\r\nSET\r\n"),
                            "blocked Redis command leaked to upstream: {cmd_raw:?}"
                        );
                        if cmd_raw.contains("PING") {
                            let _ = s.write_all(b"+PONG\r\n").await;
                        } else if cmd_raw.contains("GET") {
                            tokio::time::sleep(Duration::from_millis(45)).await;
                            let _ = s.write_all(b"$3\r\nval\r\n").await;
                        } else if cmd_raw.contains("AUTH") {
                            let _ = s.write_all(b"-WRONGPASS invalid password\r\n").await;
                        } else {
                            let _ = s.write_all(b"+OK\r\n").await;
                        }
                    }
                }
            });
        }
    });
    addr
}

fn find_complete_resp(buf: &[u8]) -> Option<usize> {
    if buf.is_empty() || buf[0] != b'*' {
        return None;
    }
    let first = buf.windows(2).position(|w| w == b"\r\n")?;
    let count: usize = std::str::from_utf8(&buf[1..first]).ok()?.parse().ok()?;
    let mut pos = first + 2;
    for _ in 0..count {
        if pos >= buf.len() || buf[pos] != b'$' {
            return None;
        }
        let crlf = buf[pos..].windows(2).position(|w| w == b"\r\n")?;
        let blen: usize = std::str::from_utf8(&buf[pos + 1..pos + crlf])
            .ok()?
            .parse()
            .ok()?;
        pos += crlf + 2;
        if pos + blen + 2 > buf.len() {
            return None;
        }
        pos += blen + 2;
    }
    Some(pos)
}

#[tokio::test]
async fn redis_blocks_commands_preserves_pipeline_and_enforces_auth_lockout() {
    let mock_addr = spawn_mock_redis().await;
    let (std_listener, proxy_addr) = bind_std_listener();

    let toml = format!(
        r#"
[[tcp]]
name = "redis"
listen = "{proxy_addr}"
protocol = "redis"
upstreams = ["{mock_addr}"]

[tcp.protocol_policy]
blocked_commands = ["FLUSHALL", "CONFIG"]
read_only = true
slow_command_ms = 30
max_auth_failures = 2
"#
    );
    let config = test_config(&toml);
    let tcp_cfg = config.tcp[0].clone();
    let app = App::new(config, "t".into()).unwrap();
    let gw = Gateway::new(app.clone(), Vec::new()).unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(tcp::serve(gw, tcp_cfg, std_listener, None, stop_rx));

    // 1. Pipeline PING + FLUSHALL (blocked) + SET (blocked by read_only) + GET (slow)
    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let pipeline = concat!(
        "*1\r\n$4\r\nPING\r\n",
        "*1\r\n$8\r\nFLUSHALL\r\n",
        "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n",
        "*2\r\n$3\r\nGET\r\n$1\r\nk\r\n",
    );
    client.write_all(pipeline.as_bytes()).await.unwrap();

    let mut received = String::new();
    let mut buf = [0u8; 1024];
    let expected = concat!(
        "+PONG\r\n",
        "-ERR command 'FLUSHALL' blocked by gateway policy\r\n",
        "-ERR command 'SET' blocked by gateway policy\r\n",
        "$3\r\nval\r\n",
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while received.len() < expected.len() && Instant::now() < deadline {
        let n = tokio::time::timeout(Duration::from_millis(500), client.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        received.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert_eq!(received, expected);

    // 2. Two AUTH failures trigger session lockout (max_auth_failures = 2).
    let auth_cmd = b"*2\r\n$4\r\nAUTH\r\n$5\r\nwrong\r\n";
    client.write_all(auth_cmd).await.unwrap();
    let n = client.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("-WRONGPASS"));

    client.write_all(auth_cmd).await.unwrap();
    let n = client.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("-WRONGPASS"));
    // Gateway closes the connection immediately after the 2nd AUTH failure!
    let eof = tokio::time::timeout(Duration::from_secs(1), client.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(eof, 0, "expected session close after max_auth_failures");

    assert_eq!(
        app.metrics
            .protocol_blocked
            .with_label_values(&["redis", "redis", "command"])
            .get(),
        2
    );
    assert_eq!(
        app.metrics
            .protocol_blocked
            .with_label_values(&["redis", "redis", "auth_failures"])
            .get(),
        1
    );
    assert_eq!(
        app.metrics
            .protocol_errors
            .with_label_values(&["redis", "redis"])
            .get(),
        2
    );
    assert_eq!(
        app.metrics
            .protocol_slow_commands
            .with_label_values(&["redis", "redis"])
            .get(),
        1
    );

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

#[tokio::test]
async fn ssh_enforces_v2_banner_acl_tarpit_and_promotes_to_raw_relay() {
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_conns = Arc::new(AtomicUsize::new(0));
    let conns_clone = backend_conns.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = backend_listener.accept().await else {
                break;
            };
            conns_clone.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                let n = s.read(&mut buf).await.unwrap_or(0);
                assert!(
                    std::str::from_utf8(&buf[..n])
                        .unwrap_or("")
                        .starts_with("SSH-2.0-OpenSSH"),
                    "unexpected banner reached backend sshd"
                );
                let _ = s.write_all(b"SSH-2.0-MockSSHD_9.0\r\n").await;
                // Echo encrypted transport payload after banners.
                while let Ok(m) = s.read(&mut buf).await {
                    if m == 0 {
                        break;
                    }
                    if s.write_all(&buf[..m]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let (std_listener, proxy_addr) = bind_std_listener();
    let toml = format!(
        r#"
[[tcp]]
name = "ssh"
listen = "{proxy_addr}"
protocol = "ssh"
upstreams = ["{backend_addr}"]

[tcp.protocol_policy]
ssh_require_v2 = true
ssh_allowed_clients = ["OpenSSH"]
ssh_blocked_clients = ["masscan"]
ssh_banner_timeout_ms = 120
ssh_tarpit_ms = 70
"#
    );
    let config = test_config(&toml);
    let tcp_cfg = config.tcp[0].clone();
    let app = App::new(config, "t".into()).unwrap();
    let gw = Gateway::new(app.clone(), Vec::new()).unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let server = tokio::spawn(tcp::serve(gw, tcp_cfg, std_listener, None, stop_rx));

    // 1. SSH-1.5 rejected with tarpit delay, never contacts backend sshd!
    let t0 = Instant::now();
    let mut v1 = TcpStream::connect(proxy_addr).await.unwrap();
    v1.write_all(b"SSH-1.5-Legacy\r\n").await.unwrap();
    let mut tmp = [0u8; 64];
    assert_eq!(v1.read(&mut tmp).await.unwrap(), 0);
    assert!(
        t0.elapsed() >= Duration::from_millis(60),
        "expected SSH tarpit delay"
    );
    assert_eq!(backend_conns.load(Ordering::Relaxed), 0);

    // 2. Blocked scanner banner rejected without contacting backend sshd.
    let mut scanner = TcpStream::connect(proxy_addr).await.unwrap();
    scanner.write_all(b"SSH-2.0-masscan\r\n").await.unwrap();
    assert_eq!(scanner.read(&mut tmp).await.unwrap(), 0);
    assert_eq!(backend_conns.load(Ordering::Relaxed), 0);

    // 3. Silent client hits banner_timeout without contacting backend sshd.
    let mut silent = TcpStream::connect(proxy_addr).await.unwrap();
    assert_eq!(silent.read(&mut tmp).await.unwrap(), 0);
    assert_eq!(backend_conns.load(Ordering::Relaxed), 0);

    // 4. Legitimate OpenSSH-2.0 client passes banner audit, receives server banner,
    //    and encrypted transport bytes flow cleanly through the promoted raw relay.
    let mut good = TcpStream::connect(proxy_addr).await.unwrap();
    good.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
    let n = good.read(&mut tmp).await.unwrap();
    assert_eq!(&tmp[..n], b"SSH-2.0-MockSSHD_9.0\r\n");

    let payload = b"encrypted-kex-and-channel-payload-bytes";
    good.write_all(payload).await.unwrap();
    let mut echo = vec![0u8; payload.len()];
    good.read_exact(&mut echo).await.unwrap();
    assert_eq!(echo, payload);
    assert_eq!(backend_conns.load(Ordering::Relaxed), 1);

    // Verify /admin/v1/debug/tcp snapshot reports protocol = "ssh"
    let snap = app.tcp_registry.snapshot();
    assert_eq!(snap[0].protocol, "ssh");

    assert_eq!(
        app.metrics
            .protocol_blocked
            .with_label_values(&["ssh", "ssh", "unsupported_version"])
            .get(),
        1
    );
    assert_eq!(
        app.metrics
            .protocol_blocked
            .with_label_values(&["ssh", "ssh", "blocked_client"])
            .get(),
        1
    );
    assert_eq!(
        app.metrics
            .protocol_blocked
            .with_label_values(&["ssh", "ssh", "banner_timeout"])
            .get(),
        1
    );
    assert_eq!(
        app.metrics
            .protocol_commands
            .with_label_values(&["ssh", "ssh", "handshake"])
            .get(),
        1
    );

    drop(good);
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}
