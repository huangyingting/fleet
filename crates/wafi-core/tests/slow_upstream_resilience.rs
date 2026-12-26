//! Phase 0 / 4a integration tests: slow-upstream resilience, bulkhead
//! isolation SLAs, lazy streaming idle/total timeouts, per-upstream spillover,
//! outlier circuit breakers with max-ejection caps, and global body memory
//! budgeting over real TCP sockets.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use wafi_core::config::Config;
use wafi_core::{App, public_router};

/// Start a real HTTP/1.1 WaFi gateway listener backed by `public_router(app)`.
async fn start_gateway(toml_cfg: &str) -> (SocketAddr, Arc<App>) {
    let full = format!("admin_token_file = \"unused\"\n{toml_cfg}");
    let config: Config = toml::from_str(&full).expect("valid config");
    config.validate().expect("config validates");
    let app = App::new(config, "test-admin".into()).expect("app builds");
    let gw = wafi_core::ext::Gateway::new(app.clone(), vec![]).expect("gateway builds");
    let router = public_router(gw);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        wafi_http::router::serve(listener, router).await.unwrap();
    });
    (addr, app)
}

/// Raw HTTP/1.1 request helper returning `(status_code, raw_headers, body_bytes, eof_clean)`.
async fn raw_http_request(
    addr: SocketAddr,
    host: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> std::io::Result<(u16, String, Vec<u8>)> {
    let mut stream = TcpStream::connect(addr).await?;
    let req = if body.is_empty() {
        format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
    };
    stream.write_all(req.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, status_line))?;

    let mut headers = String::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        headers.push_str(&line);
    }

    let mut resp_body = Vec::new();
    reader.read_to_end(&mut resp_body).await?;
    Ok((code, headers, resp_body))
}

/// Spawn a minimal HTTP/1.1 upstream with configurable delay, status, and body.
async fn fixed_upstream(
    delay: Duration,
    status: u16,
    body: &'static str,
    hits: Arc<AtomicUsize>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let hits = hits.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let mut read_total = 0;
                // Read until end of headers + optional small body.
                loop {
                    let Ok(n) = socket.read(&mut buf[read_total..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    read_total += n;
                    if let Some(pos) = buf[..read_total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr = std::str::from_utf8(&buf[..pos]).unwrap_or("");
                        let cl: usize = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        let have_body = read_total - (pos + 4);
                        if have_body >= cl {
                            break;
                        }
                    }
                    if read_total == buf.len() {
                        break;
                    }
                }
                hits.fetch_add(1, Ordering::Relaxed);
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let reason = match status {
                    200 => "OK",
                    503 => "Service Unavailable",
                    _ => "Status",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

/// Read an HTTP/1.1 request head on a raw accepted socket (ignoring body).
async fn read_request_head(socket: &mut TcpStream) -> bool {
    let mut buf = [0u8; 2048];
    let mut total = 0;
    while total < buf.len() {
        let Ok(n) = socket.read(&mut buf[total..]).await else {
            return false;
        };
        if n == 0 {
            return false;
        }
        total += n;
        if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
            return true;
        }
    }
    true
}

#[tokio::test]
async fn bulkhead_isolates_fast_site_from_saturated_slow_site() {
    let slow_hits = Arc::new(AtomicUsize::new(0));
    let fast_hits = Arc::new(AtomicUsize::new(0));
    let slow_up = fixed_upstream(
        Duration::from_millis(350),
        200,
        "slow-ok",
        slow_hits.clone(),
    )
    .await;
    let fast_up = fixed_upstream(Duration::ZERO, 200, "fast-ok", fast_hits.clone()).await;

    let cfg = format!(
        r#"
[[sites]]
hosts = ["slow.test"]
upstreams = ["http://{slow_up}"]
[sites.bulkhead]
max_in_flight = 4
retry_after_secs = 2

[[sites]]
hosts = ["fast.test"]
upstreams = ["http://{fast_up}"]
"#
    );
    let (gw, app) = start_gateway(&cfg).await;

    // Saturate slow.test with 24 concurrent requests.
    let mut slow_tasks = Vec::new();
    for _ in 0..24 {
        slow_tasks.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let res = raw_http_request(gw, "slow.test", "GET", "/", &[])
                .await
                .unwrap();
            (res.0, res.1, t0.elapsed())
        }));
    }

    // Give the slow flood a brief head start so all 4 bulkhead slots are occupied.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Meanwhile, fast.test must stay fast and 100% healthy.
    let mut fast_max = Duration::ZERO;
    for _ in 0..16 {
        let t0 = Instant::now();
        let (code, _, body) = raw_http_request(gw, "fast.test", "GET", "/", &[])
            .await
            .unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(code, 200);
        assert_eq!(body, b"fast-ok");
        fast_max = fast_max.max(elapsed);
    }
    assert!(
        fast_max < Duration::from_millis(150),
        "fast.test p100 latency degraded under slow.test saturation: {fast_max:?}"
    );

    let mut ok_count = 0usize;
    let mut shed_count = 0usize;
    for t in slow_tasks {
        let (code, headers, elapsed) = t.await.unwrap();
        match code {
            200 => ok_count += 1,
            503 => {
                shed_count += 1;
                assert!(
                    headers.to_ascii_lowercase().contains("retry-after: 2"),
                    "expected Retry-After: 2 header on 503, got: {headers}"
                );
                assert!(
                    elapsed < Duration::from_millis(200),
                    "expected fast-fail 503, took {elapsed:?}"
                );
            }
            other => panic!("unexpected status from slow.test: {other}"),
        }
    }
    assert!(
        (4..=8).contains(&ok_count),
        "unexpected slow ok_count={ok_count}"
    );
    assert!(
        shed_count >= 16,
        "expected bulkhead to shed excess, shed_count={shed_count}"
    );

    let metric = app
        .metrics
        .bulkhead_rejected
        .with_label_values(&["slow.test", "route"])
        .get();
    assert_eq!(metric as usize, shed_count);

    // After in-flight slow requests finish, slow.test recovers cleanly.
    let (code, _, body) = raw_http_request(gw, "slow.test", "GET", "/", &[])
        .await
        .unwrap();
    assert_eq!(code, 200);
    assert_eq!(body, b"slow-ok");
}

#[tokio::test]
async fn bulkhead_bounded_queue_waits_then_sheds() {
    let hits = Arc::new(AtomicUsize::new(0));
    let up = fixed_upstream(Duration::from_millis(110), 200, "queued-ok", hits.clone()).await;

    let cfg = format!(
        r#"
[[sites]]
hosts = ["queued.test"]
upstreams = ["http://{up}"]
[sites.bulkhead]
max_in_flight = 1
queue_timeout_ms = 220
"#
    );
    let (gw, _) = start_gateway(&cfg).await;

    // Two concurrent requests: 2nd waits ~110ms (< 220ms) and succeeds.
    let (r1, r2) = tokio::join!(
        raw_http_request(gw, "queued.test", "GET", "/a", &[]),
        raw_http_request(gw, "queued.test", "GET", "/b", &[]),
    );
    assert_eq!(r1.unwrap().0, 200);
    assert_eq!(r2.unwrap().0, 200);

    // Five concurrent requests: queue_timeout_ms=220 allows only ~2-3, rest shed 503.
    let mut tasks = Vec::new();
    for _ in 0..5 {
        tasks.push(tokio::spawn(async move {
            raw_http_request(gw, "queued.test", "GET", "/burst", &[])
                .await
                .unwrap()
                .0
        }));
    }
    let mut ok = 0;
    let mut shed = 0;
    for t in tasks {
        match t.await.unwrap() {
            200 => ok += 1,
            503 => shed += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    assert!(ok >= 2, "expected at least 2 queued completions, got {ok}");
    assert!(
        shed >= 1,
        "expected queue timeout shedding, got shed={shed}"
    );
}

#[tokio::test]
async fn streaming_mid_body_stall_aborts_on_idle_timeout_and_releases_bulkhead() {
    // First connection sends headers + partial body (huge Content-Length) then stalls.
    // Second connection answers cleanly to prove bulkhead slot was released.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    let first_seen = Arc::new(AtomicBool::new(false));
    let first_seen_srv = first_seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let first = !first_seen_srv.swap(true, Ordering::SeqCst);
            tokio::spawn(async move {
                if !read_request_head(&mut socket).await {
                    return;
                }
                if first {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\npartial",
                        )
                        .await;
                    let _ = socket.flush().await;
                    // Stall far longer than idle_ms=120.
                    tokio::time::sleep(Duration::from_secs(10)).await;
                } else {
                    let _ = socket
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nrecovered")
                        .await;
                }
            });
        }
    });

    let cfg = format!(
        r#"
[[sites]]
hosts = ["stall.test"]
upstreams = ["http://{up_addr}"]
[sites.timeouts]
first_byte_ms = 500
idle_ms = 120
total_ms = 5000
[sites.bulkhead]
max_in_flight = 1
"#
    );
    let (gw, _) = start_gateway(&cfg).await;

    let t0 = Instant::now();
    let (code, _, body) = raw_http_request(gw, "stall.test", "GET", "/stream", &[])
        .await
        .unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(code, 200);
    assert!(body.len() < 100_000, "stream should abort mid-body");
    assert!(
        elapsed < Duration::from_secs(2),
        "idle timeout should abort stalled stream quickly, took {elapsed:?}"
    );

    // Wait briefly for server task drop cleanup, then confirm bulkhead permit was released.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let (code2, _, body2) = raw_http_request(gw, "stall.test", "GET", "/after", &[])
        .await
        .unwrap();
    assert_eq!(code2, 200);
    assert_eq!(body2, b"recovered");
}

#[tokio::test]
async fn streaming_trickle_body_defeated_by_total_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        if !read_request_head(&mut socket).await {
            return;
        }
        let _ = socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n")
            .await;
        // Trickle 1 byte every 35 ms (< idle_ms=300) for up to 3.5 s.
        for _ in 0..100 {
            if socket.write_all(b"x").await.is_err() {
                break;
            }
            let _ = socket.flush().await;
            tokio::time::sleep(Duration::from_millis(35)).await;
        }
    });

    let cfg = format!(
        r#"
[[sites]]
hosts = ["trickle.test"]
upstreams = ["http://{up_addr}"]
[sites.timeouts]
first_byte_ms = 500
idle_ms = 300
total_ms = 220
"#
    );
    let (gw, _) = start_gateway(&cfg).await;

    let t0 = Instant::now();
    let (code, _, body) = raw_http_request(gw, "trickle.test", "GET", "/drip", &[])
        .await
        .unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(code, 200);
    assert!(body.len() < 100_000);
    assert!(
        elapsed < Duration::from_secs(1),
        "total_ms should abort trickling upstream well before 1s, took {elapsed:?}"
    );
}

#[tokio::test]
async fn per_upstream_bulkhead_spills_over_to_idle_peer() {
    let slow_hits = Arc::new(AtomicUsize::new(0));
    let fast_hits = Arc::new(AtomicUsize::new(0));
    let slow_up = fixed_upstream(
        Duration::from_millis(350),
        200,
        "from-slow",
        slow_hits.clone(),
    )
    .await;
    let fast_up = fixed_upstream(Duration::ZERO, 200, "from-fast", fast_hits.clone()).await;

    let cfg = format!(
        r#"
[[sites]]
hosts = ["spill.test"]
upstreams = ["http://{slow_up}", "http://{fast_up}"]
[sites.bulkhead]
max_upstream_in_flight = 1
"#
    );
    let (gw, _) = start_gateway(&cfg).await;

    // Fire 2 concurrent requests so slow_up's single slot is held by one request,
    // then fire 4 more requests while slow_up is still busy: every one of them
    // must spill over to fast_up and complete quickly!
    let slow_holder = tokio::spawn(async move {
        raw_http_request(gw, "spill.test", "GET", "/hold", &[])
            .await
            .unwrap()
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut fast_served = 0usize;
    for _ in 0..4 {
        let t0 = Instant::now();
        let (code, _, body) = raw_http_request(gw, "spill.test", "GET", "/fast", &[])
            .await
            .unwrap();
        assert_eq!(code, 200);
        if body == b"from-fast" {
            fast_served += 1;
            assert!(
                t0.elapsed() < Duration::from_millis(150),
                "spillover request waited on slow upstream"
            );
        }
    }
    assert_eq!(
        fast_served, 4,
        "all 4 requests while slow peer was full should spill to idle peer"
    );
    let (holder_code, _, _) = slow_holder.await.unwrap();
    assert_eq!(holder_code, 200);
}

#[tokio::test]
async fn outlier_circuit_breaker_respects_consecutive_5xx_and_max_ejection_cap() {
    let bad1_hits = Arc::new(AtomicUsize::new(0));
    let bad2_hits = Arc::new(AtomicUsize::new(0));
    let good_hits = Arc::new(AtomicUsize::new(0));
    let bad1 = fixed_upstream(Duration::ZERO, 503, "bad1", bad1_hits.clone()).await;
    let bad2 = fixed_upstream(Duration::ZERO, 503, "bad2", bad2_hits.clone()).await;
    let good = fixed_upstream(Duration::ZERO, 200, "good", good_hits.clone()).await;

    // 3 upstreams, max_ejection_percent = 34 => at most floor(3 * 34 / 100) = 1
    // upstream can be ejected simultaneously!
    let cfg = format!(
        r#"
[circuit]
open_ms = 500
consecutive_failures = 2
consecutive_5xx = 2
max_ejection_percent = 34
slow_start_ms = 300

[[sites]]
hosts = ["cb.test"]
upstreams = ["http://{bad1}", "http://{bad2}", "http://{good}"]
[sites.retries]
tries = 1
"#
    );
    let (gw, app) = start_gateway(&cfg).await;

    // Round 1 (3 requests across bad1, bad2, good): 1st 503 must NOT eject yet.
    for _ in 0..3 {
        let _ = raw_http_request(gw, "cb.test", "GET", "/", &[])
            .await
            .unwrap();
    }
    assert_eq!(bad1_hits.load(Ordering::Relaxed), 1);
    assert_eq!(bad2_hits.load(Ordering::Relaxed), 1);
    assert_eq!(good_hits.load(Ordering::Relaxed), 1);
    assert_eq!(
        app.metrics
            .upstream_circuit_trips
            .with_label_values(&["cb.test", &format!("http://{bad1}"), "5xx"])
            .get(),
        0,
        "single 503 must not trip consecutive_5xx=2 breaker"
    );

    // Round 2: bad1 hits its 2nd consecutive 503 -> EJECTED!
    // bad2 also hits its 2nd consecutive 503 -> capped by max_ejection_percent=34 (1/3)!
    for _ in 0..3 {
        let _ = raw_http_request(gw, "cb.test", "GET", "/", &[])
            .await
            .unwrap();
    }
    let bad1_trips = app
        .metrics
        .upstream_circuit_trips
        .with_label_values(&["cb.test", &format!("http://{bad1}"), "5xx"])
        .get();
    let bad2_trips = app
        .metrics
        .upstream_circuit_trips
        .with_label_values(&["cb.test", &format!("http://{bad2}"), "5xx"])
        .get();
    assert_eq!(
        bad1_trips, 1,
        "bad1 should be ejected after 2 consecutive 503s"
    );
    assert_eq!(
        bad2_trips, 0,
        "max_ejection_percent=34 must prevent ejecting a 2nd upstream simultaneously"
    );

    // Next 4 requests must skip ejected bad1 completely (only hitting bad2 & good).
    let bad1_before = bad1_hits.load(Ordering::Relaxed);
    for _ in 0..4 {
        let _ = raw_http_request(gw, "cb.test", "GET", "/", &[])
            .await
            .unwrap();
    }
    assert_eq!(
        bad1_hits.load(Ordering::Relaxed),
        bad1_before,
        "ejected bad1 should receive zero requests during open_ms"
    );
}

#[tokio::test]
async fn global_memory_budget_sheds_concurrent_buffered_bodies_and_recovers() {
    let hits = Arc::new(AtomicUsize::new(0));
    let up = fixed_upstream(Duration::from_millis(250), 200, "accepted", hits.clone()).await;

    // Enabling WAF detection forces request body buffering; global budget is
    // 1024 B so only one 700 B body can be buffered concurrently.
    let rule_path =
        std::env::temp_dir().join(format!("wafi-membuf-test-{}.conf", std::process::id()));
    std::fs::write(&rule_path, "SecRuleEngine DetectionOnly\n").unwrap();
    let cfg = format!(
        r#"
[edge]
max_buffered_body_bytes = 1024

[waf]
mode = "detect"
rules = [{:?}]

[[sites]]
hosts = ["membuf.test"]
waf = "detect"
max_body_bytes = 1024
upstreams = ["http://{up}"]
"#,
        rule_path.display().to_string()
    );
    let (gw, app) = start_gateway(&cfg).await;

    let payload = vec![b'a'; 700];
    let mut tasks = Vec::new();
    for _ in 0..3 {
        let payload = payload.clone();
        tasks.push(tokio::spawn(async move {
            raw_http_request(gw, "membuf.test", "POST", "/upload", &payload)
                .await
                .unwrap()
                .0
        }));
    }

    let mut ok = 0;
    let mut shed = 0;
    for t in tasks {
        match t.await.unwrap() {
            200 => ok += 1,
            503 => shed += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!(ok, 1, "exactly one 700B body fits in 1024B global budget");
    assert_eq!(
        shed, 2,
        "two concurrent 700B bodies should be shed with 503"
    );
    assert_eq!(
        app.metrics
            .bulkhead_rejected
            .with_label_values(&["membuf.test", "memory"])
            .get(),
        2
    );

    // After in-flight request completes, memory gauge returns to 0 and next POST succeeds.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(app.metrics.body_budget_bytes.get(), 0);
    let (code, _, body) = raw_http_request(gw, "membuf.test", "POST", "/upload", &payload)
        .await
        .unwrap();
    assert_eq!(code, 200);
    assert_eq!(body, b"accepted");
    let _ = std::fs::remove_file(&rule_path);
}

#[tokio::test]
async fn slow_start_ramps_traffic_after_upstream_recovery() {
    // Peer A fails initially (503) to trip its circuit breaker, then switches
    // to healthy (200) once open_ms elapses. During slow_start_ms, Peer B must
    // absorb the majority of traffic while Peer A ramps back up.
    let fail_a = Arc::new(AtomicBool::new(true));
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));

    let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_a = listener_a.local_addr().unwrap();
    let fail_a_srv = fail_a.clone();
    let hits_a_srv = hits_a.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener_a.accept().await else {
                break;
            };
            let fail = fail_a_srv.clone();
            let hits = hits_a_srv.clone();
            tokio::spawn(async move {
                if !read_request_head(&mut socket).await {
                    return;
                }
                hits.fetch_add(1, Ordering::Relaxed);
                let resp = if fail.load(Ordering::Relaxed) {
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\na"
                };
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });
    let up_b = fixed_upstream(Duration::ZERO, 200, "b", hits_b.clone()).await;

    let cfg = format!(
        r#"
[circuit]
open_ms = 120
consecutive_failures = 1
consecutive_5xx = 1
max_ejection_percent = 100
slow_start_ms = 600

[[sites]]
hosts = ["ramp.test"]
upstreams = ["http://{up_a}", "http://{up_b}"]
[sites.retries]
tries = 1
"#
    );
    let (gw, _) = start_gateway(&cfg).await;

    // Trip peer A with a single 503.
    let (c1, _, _) = raw_http_request(gw, "ramp.test", "GET", "/", &[])
        .await
        .unwrap();
    assert_eq!(c1, 503);

    // Flip peer A back to healthy and wait for open_ms=120 to expire.
    fail_a.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(160)).await;

    // Reset counters right at the start of the 600ms slow-start ramp window.
    hits_a.store(0, Ordering::Relaxed);
    hits_b.store(0, Ordering::Relaxed);
    for _ in 0..20 {
        let (code, _, _) = raw_http_request(gw, "ramp.test", "GET", "/", &[])
            .await
            .unwrap();
        assert_eq!(code, 200);
    }
    let a_ramp = hits_a.load(Ordering::Relaxed);
    let b_ramp = hits_b.load(Ordering::Relaxed);
    assert_eq!(a_ramp + b_ramp, 20);
    assert!(
        a_ramp >= 1 && a_ramp < b_ramp,
        "recovering peer A should receive ramped (<50%) traffic: a={a_ramp}, b={b_ramp}"
    );
}
