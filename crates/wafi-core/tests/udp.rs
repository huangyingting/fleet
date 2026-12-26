//! UDP proxies (`[[udp]]`) through real sockets: datagrams both ways,
//! sessions per client, bans, throttles, per-source rates, idle sessions.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use wafi_core::App;
use wafi_core::config::{Config, UdpProxy};
use wafi_core::ext::Gateway;

/// Answers each datagram with `echo:<data>`.
async fn echo_upstream() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let mut out = b"echo:".to_vec();
            out.extend_from_slice(&buf[..n]);
            let _ = socket.send_to(&out, from).await;
        }
    });
    addr
}

/// A gateway serving one UDP proxy.
async fn proxy(extra: &str) -> (SocketAddr, Arc<Gateway>) {
    let upstream = echo_upstream().await;
    let udp: UdpProxy = toml::from_str(&format!(
        "name = \"u\"\nlisten = \"127.0.0.1:0\"\nupstreams = [\"{upstream}\"]\n{extra}"
    ))
    .unwrap();
    let config = Config {
        udp: vec![udp.clone()],
        ..Config::default()
    };
    config.validate().unwrap();
    let app = App::new(config, "admin".into()).unwrap();
    let gw = Gateway::new(app.clone(), vec![]).unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::watch::channel(false);
    std::mem::forget(stop);
    let serving = gw.clone();
    tokio::spawn(async move {
        wafi_core::udp::serve(serving, udp, socket, stopped)
            .await
            .unwrap()
    });
    (addr, gw)
}

async fn client() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

/// The reply to one datagram, if one comes within half a second.
async fn ask(socket: &UdpSocket, to: SocketAddr, data: &[u8]) -> Option<Vec<u8>> {
    socket.send_to(data, to).await.unwrap();
    let mut buf = vec![0u8; 2048];
    match tokio::time::timeout(Duration::from_millis(500), socket.recv(&mut buf)).await {
        Ok(Ok(n)) => Some(buf[..n].to_vec()),
        _ => None,
    }
}

fn metric(gw: &Gateway, needle: &str) -> u64 {
    gw.render_metrics()
        .lines()
        .find(|l| l.starts_with(needle))
        .and_then(|l| l.rsplit(' ').next()?.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn datagrams_go_both_ways_per_client() {
    let (addr, gw) = proxy("").await;
    let (a, b) = (client().await, client().await);
    assert_eq!(ask(&a, addr, b"one").await.unwrap(), b"echo:one");
    assert_eq!(ask(&a, addr, b"two").await.unwrap(), b"echo:two");
    assert_eq!(ask(&b, addr, b"three").await.unwrap(), b"echo:three");
    assert_eq!(metric(&gw, "wafi_gateway_udp_sessions{listener=\"u\"}"), 2);
    assert_eq!(
        metric(
            &gw,
            "wafi_gateway_udp_packets_total{listener=\"u\",result=\"forwarded\"}"
        ),
        3
    );
    assert_eq!(
        metric(
            &gw,
            "wafi_gateway_udp_packets_total{listener=\"u\",result=\"returned\"}"
        ),
        3
    );
}

#[tokio::test]
async fn bans_and_throttles_apply() {
    let (addr, gw) = proxy("").await;
    let c = client().await;
    assert!(ask(&c, addr, b"hi").await.is_some());
    gw.app
        .security
        .state
        .ban("127.0.0.1".parse().unwrap(), 60, "test")
        .await;
    assert!(
        ask(&c, addr, b"hi").await.is_none(),
        "a banned client gets nothing"
    );
    assert!(
        metric(
            &gw,
            "wafi_gateway_udp_packets_total{listener=\"u\",result=\"banned\"}"
        ) >= 1
    );
    gw.app
        .security
        .state
        .unban("127.0.0.1".parse().unwrap())
        .await;
    // A throttle: its requests per second as packets per second.
    gw.app
        .security
        .state
        .throttle("127.0.0.1".parse().unwrap(), 60, 1, 2, "test")
        .await;
    let mut answered = 0;
    for i in 0..10 {
        c.send_to(format!("p{i}").as_bytes(), addr).await.unwrap();
    }
    let mut buf = vec![0u8; 64];
    while let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(300), c.recv(&mut buf)).await {
        answered += 1;
    }
    assert!((1..=3).contains(&answered), "{answered} of 10 answered");
}

#[tokio::test]
async fn sources_are_rate_limited() {
    let (addr, gw) = proxy("packets_per_second_per_source = 5").await;
    let c = client().await;
    for i in 0..30 {
        c.send_to(format!("p{i}").as_bytes(), addr).await.unwrap();
    }
    let mut answered = 0;
    let mut buf = vec![0u8; 64];
    while let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(300), c.recv(&mut buf)).await {
        answered += 1;
    }
    assert!((4..=7).contains(&answered), "{answered} of 30 answered");
    assert!(
        metric(
            &gw,
            "wafi_gateway_udp_packets_total{listener=\"u\",result=\"rate_limited\"}"
        ) >= 20
    );
}

#[tokio::test]
async fn idle_sessions_close() {
    let (addr, gw) = proxy("idle_timeout_secs = 1").await;
    let c = client().await;
    assert!(ask(&c, addr, b"hi").await.is_some());
    assert_eq!(metric(&gw, "wafi_gateway_udp_sessions{listener=\"u\"}"), 1);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(metric(&gw, "wafi_gateway_udp_sessions{listener=\"u\"}"), 0);
    // A new datagram opens a new session.
    assert!(ask(&c, addr, b"again").await.is_some());
}

#[tokio::test]
async fn sources_hold_a_limited_number_of_sessions() {
    let (addr, gw) = proxy("max_sessions_per_source = 2").await;
    let (a, b, c) = (client().await, client().await, client().await);
    assert!(ask(&a, addr, b"one").await.is_some());
    assert!(ask(&b, addr, b"two").await.is_some());
    // A third port of the same address gets no session.
    assert!(ask(&c, addr, b"three").await.is_none());
    assert!(
        metric(
            &gw,
            "wafi_gateway_udp_packets_total{listener=\"u\",result=\"full\"}"
        ) >= 1
    );
    // Sessions already open go on.
    assert_eq!(ask(&a, addr, b"again").await.unwrap(), b"echo:again");
}

#[tokio::test]
async fn sessions_free_their_source_slot_when_idle() {
    let (addr, _gw) = proxy("max_sessions_per_source = 1\nidle_timeout_secs = 1").await;
    let (a, b) = (client().await, client().await);
    assert!(ask(&a, addr, b"one").await.is_some());
    assert!(ask(&b, addr, b"two").await.is_none());
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(ask(&b, addr, b"two").await.unwrap(), b"echo:two");
}

#[tokio::test]
async fn bad_configurations_are_refused() {
    for udp in [
        "name = \"u\"\nlisten = \"127.0.0.1:5353\"\nupstreams = []",
        "name = \"u u\"\nlisten = \"127.0.0.1:5353\"\nupstreams = [\"10.0.0.1:53\"]",
        "name = \"u\"\nlisten = \"127.0.0.1:5353\"\nupstreams = [\"nonsense\"]",
        "name = \"u\"\nlisten = \"127.0.0.1:5353\"\nupstreams = [\"10.0.0.1:53\"]\nmax_sessions_per_source = 0",
    ] {
        let udp: UdpProxy = toml::from_str(udp).unwrap();
        let config = Config {
            udp: vec![udp],
            ..Config::default()
        };
        assert!(config.validate().is_err());
    }
}
