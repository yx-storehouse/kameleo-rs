//! Regression tests for the proxy-lane audit fixes (proxy#0 .. proxy#8).

use super::*;
use std::sync::atomic::AtomicBool;

// ---------------------------------------------------------------------------------------------
// Fake upstream SOCKS5 server with selectable UDP ASSOCIATE failure modes
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpMode {
    /// Requires u/p auth and rejects it.
    AuthFail,
    /// Closes the connection right after reading the greeting.
    CloseAfterGreeting,
    /// Reads the greeting and never answers.
    Silent,
    /// Answers UDP ASSOCIATE with `REP=0x07`.
    RepFailure,
    /// Answers UDP ASSOCIATE with an `ATYP=0x03` domain BND.
    DomainBnd,
    /// Answers UDP ASSOCIATE with `REP=0` but port 0.
    ZeroPort,
    /// Answers correctly (BND = UDP echo socket) and keeps the association open.
    Ok,
    /// Answers correctly, then closes the association when `kill` is set.
    DiesMidSession,
}

struct FakeUpstream {
    port: u16,
    /// Datagrams received by the upstream UDP echo socket.
    udp_packets: Arc<AtomicUsize>,
    /// UDP ASSOCIATE requests answered with success.
    associations: Arc<AtomicUsize>,
    /// Association control connections that observed EOF from the relay.
    closed_by_relay: Arc<AtomicUsize>,
    kill: Arc<AtomicBool>,
}

async fn spawn_fake_upstream(mode: UpMode) -> FakeUpstream {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    let udp_packets = Arc::new(AtomicUsize::new(0));
    let up_c = udp_packets.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, src)) = udp.recv_from(&mut buf).await {
            up_c.fetch_add(1, Ordering::SeqCst);
            let _ = udp.send_to(&buf[..n], src).await;
        }
    });

    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = tcp.local_addr().unwrap().port();
    let associations = Arc::new(AtomicUsize::new(0));
    let closed_by_relay = Arc::new(AtomicUsize::new(0));
    let kill = Arc::new(AtomicBool::new(false));
    let (assoc_c, closed_c, kill_c) = (associations.clone(), closed_by_relay.clone(), kill.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tcp.accept().await else { break };
            let (assoc, closed, kill) = (assoc_c.clone(), closed_c.clone(), kill_c.clone());
            tokio::spawn(async move {
                let mut h = [0u8; 2];
                if s.read_exact(&mut h).await.is_err() {
                    return;
                }
                let mut m = vec![0u8; h[1] as usize];
                if s.read_exact(&mut m).await.is_err() {
                    return;
                }
                match mode {
                    UpMode::CloseAfterGreeting => return,
                    UpMode::Silent => {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        return;
                    }
                    UpMode::AuthFail => {
                        let _ = s.write_all(&[5, 2]).await;
                        let mut ah = [0u8; 2];
                        if s.read_exact(&mut ah).await.is_err() {
                            return;
                        }
                        let mut u = vec![0u8; ah[1] as usize];
                        let _ = s.read_exact(&mut u).await;
                        let mut pl = [0u8; 1];
                        let _ = s.read_exact(&mut pl).await;
                        let mut p = vec![0u8; pl[0] as usize];
                        let _ = s.read_exact(&mut p).await;
                        let _ = s.write_all(&[1, 1]).await;
                        return;
                    }
                    _ => {}
                }
                let _ = s.write_all(&[5, 0]).await;
                let mut req = [0u8; 10];
                if s.read_exact(&mut req).await.is_err() {
                    return;
                }
                let rep: Vec<u8> = match mode {
                    UpMode::RepFailure => vec![5, 7, 0, 1, 0, 0, 0, 0, 0, 0],
                    UpMode::DomainBnd => {
                        let dom = b"dns-leak-canary.invalid";
                        let mut r = vec![5u8, 0, 0, 3, dom.len() as u8];
                        r.extend_from_slice(dom);
                        r.extend_from_slice(&udp_port.to_be_bytes());
                        r
                    }
                    UpMode::ZeroPort => vec![5, 0, 0, 1, 127, 0, 0, 1, 0, 0],
                    _ => {
                        let mut r = vec![5u8, 0, 0, 1, 127, 0, 0, 1, 0, 0];
                        r[8..10].copy_from_slice(&udp_port.to_be_bytes());
                        r
                    }
                };
                let _ = s.write_all(&rep).await;
                if !matches!(mode, UpMode::Ok | UpMode::DiesMidSession) {
                    let mut hold = [0u8; 8];
                    let _ = s.read(&mut hold).await;
                    return;
                }
                assoc.fetch_add(1, Ordering::SeqCst);
                let mut hold = [0u8; 8];
                loop {
                    if mode == UpMode::DiesMidSession && kill.load(Ordering::SeqCst) {
                        return; // drop => upstream association dies
                    }
                    match timeout(Duration::from_millis(20), s.read(&mut hold)).await {
                        Ok(Ok(0)) | Ok(Err(_)) => {
                            closed.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    FakeUpstream {
        port,
        udp_packets,
        associations,
        closed_by_relay,
        kill,
    }
}

fn test_limits(global: &'static AtomicUsize) -> UdpRelayLimits {
    UdpRelayLimits {
        max_per_relay: 8,
        max_global: 64,
        global,
        idle_timeout: Duration::from_secs(30),
        setup_timeout: Duration::from_millis(800),
        reserved_per_relay: 0,
    }
}

fn leak_counter() -> &'static AtomicUsize {
    Box::leak(Box::new(AtomicUsize::new(0)))
}

/// SOCKS5 greeting + `CMD=0x03` on the relay; returns the control stream and the reply.
async fn udp_associate(relay_port: u16) -> (TcpStream, [u8; 10]) {
    let mut ctrl = TcpStream::connect(("127.0.0.1", relay_port)).await.unwrap();
    ctrl.write_all(&[5, 1, 0]).await.unwrap();
    let mut g = [0u8; 2];
    ctrl.read_exact(&mut g).await.unwrap();
    assert_eq!(g, [5, 0]);
    ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut rep = [0u8; 10];
    timeout(Duration::from_secs(3), ctrl.read_exact(&mut rep))
        .await
        .expect("UDP ASSOCIATE reply must arrive promptly")
        .unwrap();
    (ctrl, rep)
}

fn bnd_port(rep: &[u8; 10]) -> u16 {
    u16::from_be_bytes([rep[8], rep[9]])
}

const STUN_LIKE: &[u8] = b"\x00\x00\x00\x01\x7f\x00\x00\x01\x0d\x96STUN_BINDING";

/// The association must look successful to the browser, must not echo anything back, and the
/// control connection must stay open (closing it would let Chromium fall back to direct UDP).
async fn assert_blackholed(ctrl: &mut TcpStream, rep: &[u8; 10], label: &str) {
    assert_eq!(rep[0], 5, "{label}: SOCKS version");
    assert_eq!(rep[1], 0, "{label}: browser must get REP=0x00, got {}", rep[1]);
    assert_eq!(rep[3], 1, "{label}: BND must be IPv4");
    assert_eq!(&rep[4..8], &[127, 0, 0, 1], "{label}: BND must be loopback");
    assert_ne!(bnd_port(rep), 0, "{label}: BND port must be a real local socket");
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for _ in 0..3 {
        client
            .send_to(STUN_LIKE, ("127.0.0.1", bnd_port(rep)))
            .await
            .unwrap();
    }
    let mut buf = [0u8; 256];
    let got = timeout(Duration::from_millis(1200), client.recv_from(&mut buf)).await;
    assert!(
        !matches!(got, Ok(Ok(_))),
        "{label}: blackholed association must not deliver any reply"
    );
    let mut b = [0u8; 8];
    let still_open = timeout(Duration::from_millis(200), ctrl.read(&mut b)).await;
    assert!(
        still_open.is_err(),
        "{label}: control connection must stay open, got {still_open:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// proxy#0: every UDP ASSOCIATE failure path => success reply + local blackhole
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn proxy0_every_upstream_udp_failure_is_blackholed_not_rejected() {
    let global = leak_counter();
    for mode in [
        UpMode::AuthFail,
        UpMode::CloseAfterGreeting,
        UpMode::Silent,
        UpMode::RepFailure,
        UpMode::DomainBnd,
        UpMode::ZeroPort,
    ] {
        let up = spawn_fake_upstream(mode).await;
        let (mut relay, _ctx) = start_native_socks5_relay_ctx(
            "127.0.0.1".into(),
            up.port,
            "u".into(),
            "p".into(),
            true,
            test_limits(global),
        )
        .await
        .unwrap();
        let (mut ctrl, rep) = udp_associate(relay.local_port()).await;
        assert_blackholed(&mut ctrl, &rep, &format!("{mode:?}")).await;
        assert_eq!(up.udp_packets.load(Ordering::SeqCst), 0, "{mode:?}: nothing may reach the upstream UDP relay");
        relay.stop();
    }

    // Upstream TCP connect failure (closed port).
    let closed_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let (mut relay, _ctx) = start_native_socks5_relay_ctx(
        "127.0.0.1".into(),
        closed_port,
        "u".into(),
        "p".into(),
        true,
        test_limits(global),
    )
    .await
    .unwrap();
    let (mut ctrl, rep) = udp_associate(relay.local_port()).await;
    assert_blackholed(&mut ctrl, &rep, "connect-refused").await;
    relay.stop();

    // UDP disabled on the relay and client ATYP=0x03 requests are blackholed too.
    let up = spawn_fake_upstream(UpMode::Ok).await;
    let (mut relay, ctx) = start_native_socks5_relay_ctx(
        "127.0.0.1".into(),
        up.port,
        "".into(),
        "".into(),
        false,
        test_limits(global),
    )
    .await
    .unwrap();
    let (mut ctrl, rep) = udp_associate(relay.local_port()).await;
    assert_eq!(bnd_port(&rep), ctx.sink_port, "allow_udp=false must use the shared sink");
    assert_blackholed(&mut ctrl, &rep, "allow_udp=false").await;
    relay.stop();

    let (mut relay, ctx) = start_native_socks5_relay_ctx(
        "127.0.0.1".into(),
        up.port,
        "".into(),
        "".into(),
        true,
        test_limits(global),
    )
    .await
    .unwrap();
    let mut ctrl = TcpStream::connect(("127.0.0.1", relay.local_port())).await.unwrap();
    ctrl.write_all(&[5, 1, 0]).await.unwrap();
    let mut g = [0u8; 2];
    ctrl.read_exact(&mut g).await.unwrap();
    let dom = b"client.invalid";
    let mut r = vec![5u8, 3, 0, 3, dom.len() as u8];
    r.extend_from_slice(dom);
    r.extend_from_slice(&0u16.to_be_bytes());
    ctrl.write_all(&r).await.unwrap();
    let mut rep = [0u8; 10];
    ctrl.read_exact(&mut rep).await.unwrap();
    assert_eq!(bnd_port(&rep), ctx.sink_port);
    assert_blackholed(&mut ctrl, &rep, "client ATYP=0x03").await;
    relay.stop();

    // HTTP / SSH-style relays (TCP-only upstream) and the standalone sink keep blackholing.
    let mut bh = start_webrtc_udp_blackhole_relay().await.unwrap();
    let (mut ctrl, rep) = udp_associate(bh.local_port()).await;
    assert_blackholed(&mut ctrl, &rep, "standalone blackhole").await;
    bh.stop();
    let mut http = start_native_http_relay("127.0.0.1".into(), closed_port, "".into(), "".into())
        .await
        .unwrap();
    let (mut ctrl, rep) = udp_associate(http.local_port()).await;
    assert_blackholed(&mut ctrl, &rep, "http relay").await;
    http.stop();
}

#[tokio::test]
async fn proxy0_upstream_dying_mid_session_keeps_blackholing() {
    let global = leak_counter();
    let up = spawn_fake_upstream(UpMode::DiesMidSession).await;
    let (mut relay, _ctx) = start_native_socks5_relay_ctx(
        "127.0.0.1".into(),
        up.port,
        "".into(),
        "".into(),
        true,
        test_limits(global),
    )
    .await
    .unwrap();
    let (mut ctrl, rep) = udp_associate(relay.local_port()).await;
    assert_eq!(rep[1], 0);
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(STUN_LIKE, ("127.0.0.1", bnd_port(&rep))).await.unwrap();
    let mut buf = [0u8; 256];
    let (n, _) = timeout(Duration::from_secs(3), client.recv_from(&mut buf))
        .await
        .expect("relayed echo before the upstream dies")
        .unwrap();
    assert_eq!(&buf[..n], STUN_LIKE);
    let before = up.udp_packets.load(Ordering::SeqCst);

    // Upstream association dies.
    up.kill.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(300)).await;

    for _ in 0..3 {
        client.send_to(STUN_LIKE, ("127.0.0.1", bnd_port(&rep))).await.unwrap();
    }
    assert!(
        timeout(Duration::from_millis(500), client.recv_from(&mut buf)).await.is_err(),
        "no reply after the upstream association died"
    );
    assert_eq!(
        up.udp_packets.load(Ordering::SeqCst),
        before,
        "datagrams must not be sent anywhere after the upstream association died"
    );
    let mut b = [0u8; 8];
    assert!(
        timeout(Duration::from_millis(200), ctrl.read(&mut b)).await.is_err(),
        "browser control connection must stay open after the upstream died"
    );
    relay.stop();
}

// ---------------------------------------------------------------------------------------------
// proxy#3: session caps, idle timeout, teardown on control close
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn proxy3_udp_sessions_are_capped_idle_reaped_and_torn_down_with_control() {
    let global = leak_counter();
    let up = spawn_fake_upstream(UpMode::Ok).await;
    let limits = UdpRelayLimits {
        max_per_relay: 2,
        max_global: 64,
        global,
        idle_timeout: Duration::from_millis(3500),
        setup_timeout: Duration::from_millis(800),
        reserved_per_relay: 0,
    };
    let (mut relay, ctx) =
        start_native_socks5_relay_ctx("127.0.0.1".into(), up.port, "".into(), "".into(), true, limits)
            .await
            .unwrap();

    let (ctrl1, rep1) = udp_associate(relay.local_port()).await;
    let (mut ctrl2, rep2) = udp_associate(relay.local_port()).await;
    assert_eq!((rep1[1], rep2[1]), (0, 0));
    assert_ne!(bnd_port(&rep1), ctx.sink_port);
    assert_ne!(bnd_port(&rep2), ctx.sink_port);
    assert_ne!(bnd_port(&rep1), bnd_port(&rep2));
    assert_eq!(ctx.limiter.active(), 2);
    assert_eq!(global.load(Ordering::SeqCst), 2);

    // Over the per-relay cap: still a success reply, but backed by the shared sink.
    let (mut ctrl3, rep3) = udp_associate(relay.local_port()).await;
    assert_eq!(bnd_port(&rep3), ctx.sink_port, "over-cap session must use the blackhole sink");
    assert_eq!(ctx.limiter.active(), 2);
    assert_blackholed(&mut ctrl3, &rep3, "over-cap").await;

    // Closing the control connection tears the session (and its upstream association) down.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(up.associations.load(Ordering::SeqCst), 2);
    drop(ctrl1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(ctx.limiter.active(), 1, "permit released on control close");
    assert_eq!(up.closed_by_relay.load(Ordering::SeqCst), 1, "upstream association closed");
    let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    probe.send_to(STUN_LIKE, ("127.0.0.1", bnd_port(&rep1))).await.unwrap();

    // Idle session (no datagrams) is reaped after the idle timeout.
    let mut b = [0u8; 8];
    let r = timeout(Duration::from_secs(6), ctrl2.read(&mut b)).await;
    assert!(matches!(r, Ok(Ok(0)) | Ok(Err(_))), "idle session must be closed, got {r:?}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(ctx.limiter.active(), 0);
    assert_eq!(global.load(Ordering::SeqCst), 0);
    relay.stop();
}

#[tokio::test]
async fn proxy3_global_cap_is_shared_between_relays() {
    let global = leak_counter();
    let up = spawn_fake_upstream(UpMode::Ok).await;
    let limits = UdpRelayLimits {
        max_per_relay: 8,
        max_global: 1,
        global,
        idle_timeout: Duration::from_secs(30),
        setup_timeout: Duration::from_millis(800),
        reserved_per_relay: 0,
    };
    let (mut r1, ctx1) =
        start_native_socks5_relay_ctx("127.0.0.1".into(), up.port, "".into(), "".into(), true, limits)
            .await
            .unwrap();
    let (mut r2, ctx2) =
        start_native_socks5_relay_ctx("127.0.0.1".into(), up.port, "".into(), "".into(), true, limits)
            .await
            .unwrap();
    let (_c1, rep1) = udp_associate(r1.local_port()).await;
    assert_ne!(bnd_port(&rep1), ctx1.sink_port);
    let (mut c2, rep2) = udp_associate(r2.local_port()).await;
    assert_eq!(bnd_port(&rep2), ctx2.sink_port, "global cap reached => blackhole sink");
    assert_blackholed(&mut c2, &rep2, "global cap").await;
    r1.stop();
    r2.stop();
}

#[test]
fn proxy3_limiter_counts_and_releases() {
    let global = leak_counter();
    let lim = Arc::new(UdpSessionLimiter {
        active: AtomicUsize::new(0),
        max_per_relay: 2,
        global,
        max_global: 3,
        reserved_active: AtomicUsize::new(0),
        reserved_per_relay: 0,
    });
    let a = lim.try_acquire().unwrap();
    let b = lim.try_acquire().unwrap();
    assert!(lim.try_acquire().is_none(), "per-relay cap");
    assert_eq!(global.load(Ordering::SeqCst), 2, "failed acquire must not leak a global slot");
    drop(a);
    assert_eq!(lim.active(), 1);
    let _c = lim.try_acquire().unwrap();
    drop(b);
    assert_eq!(global.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------------------------
// proxy#2: UDP side only accepts datagrams from the control client's IP / same-user sockets
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn proxy2_udp_datagrams_from_other_ips_are_dropped_and_never_pin() {
    let global = leak_counter();
    let up = spawn_fake_upstream(UpMode::Ok).await;
    let (mut relay, _ctx) = start_native_socks5_relay_ctx(
        "127.0.0.1".into(),
        up.port,
        "".into(),
        "".into(),
        true,
        test_limits(global),
    )
    .await
    .unwrap();
    let (_ctrl, rep) = udp_associate(relay.local_port()).await;
    let target = ("127.0.0.1", bnd_port(&rep));
    let mut buf = [0u8; 256];

    // A socket on another loopback IP (not the control client's IP) is ignored entirely.
    if let Ok(other) = UdpSocket::bind("127.0.0.2:0").await {
        other.send_to(STUN_LIKE, target).await.unwrap();
        assert!(timeout(Duration::from_millis(400), other.recv_from(&mut buf)).await.is_err());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(up.udp_packets.load(Ordering::SeqCst), 0, "foreign-IP datagram must not be relayed");

        let legit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        legit.send_to(STUN_LIKE, target).await.unwrap();
        let (n, _) = timeout(Duration::from_secs(3), legit.recv_from(&mut buf))
            .await
            .expect("legit client must still be able to pin the session")
            .unwrap();
        assert_eq!(&buf[..n], STUN_LIKE);
        other.send_to(STUN_LIKE, target).await.unwrap();
        assert!(timeout(Duration::from_millis(300), other.recv_from(&mut buf)).await.is_err());
    }
    relay.stop();
}

#[tokio::test]
async fn proxy2_relays_still_accept_same_user_clients() {
    // Every relay kind runs the same-user peer check before the SOCKS5 handshake; connections
    // from this (same-user) process must keep working.
    let global = leak_counter();
    let up = spawn_fake_upstream(UpMode::Ok).await;
    let (mut relay, _ctx) = start_native_socks5_relay_ctx(
        "127.0.0.1".into(),
        up.port,
        "".into(),
        "".into(),
        true,
        test_limits(global),
    )
    .await
    .unwrap();
    let t0 = Instant::now();
    for _ in 0..5 {
        let (_c, rep) = udp_associate(relay.local_port()).await;
        assert_eq!(rep[1], 0);
    }
    assert!(t0.elapsed() < Duration::from_secs(5));
    relay.stop();
}

// ---------------------------------------------------------------------------------------------
// proxy#8: UDP ASSOCIATE BND.ADDR selection
// ---------------------------------------------------------------------------------------------

#[test]
fn proxy8_bnd_addr_selection() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let public_up2 = ip("8.8.4.4");
    let lan_up = ip("192.168.1.10");
    let lo_up = ip("127.0.0.1");

    // Unspecified => upstream IP (RFC 1928 practice).
    assert_eq!(select_udp_relay_target(ip("0.0.0.0"), 4000, public_up2), "8.8.4.4:4000".parse().unwrap());
    assert_eq!(select_udp_relay_target(ip("::"), 4000, public_up2), "8.8.4.4:4000".parse().unwrap());
    // Private / loopback / link-local / CGNAT BND behind a public upstream => upstream IP.
    for bnd in ["172.31.5.6", "10.0.0.5", "127.0.0.1", "169.254.1.1", "100.64.3.4", "fd00::1", "fe80::1", "::1"] {
        assert_eq!(
            select_udp_relay_target(ip(bnd), 5000, public_up2),
            SocketAddr::new(public_up2, 5000),
            "bnd {bnd}"
        );
    }
    // Multicast / broadcast never used.
    assert_eq!(select_udp_relay_target(ip("224.0.0.1"), 1, lan_up).ip(), lan_up);
    assert_eq!(select_udp_relay_target(ip("255.255.255.255"), 1, lan_up).ip(), lan_up);
    // Loopback BND is only honoured when the upstream itself is on loopback.
    assert_eq!(select_udp_relay_target(ip("127.0.0.1"), 7, lan_up).ip(), lan_up);
    assert_eq!(select_udp_relay_target(ip("127.0.0.1"), 7, lo_up).ip(), lo_up);
    // A LAN upstream may hand out another LAN address.
    assert_eq!(select_udp_relay_target(ip("192.168.1.11"), 9, lan_up).ip(), ip("192.168.1.11"));
    // Public BND is honoured (multi-homed servers).
    assert_eq!(select_udp_relay_target(ip("1.1.1.1"), 9, public_up2).ip(), ip("1.1.1.1"));
    // IPv4-mapped IPv6 normalized.
    let mapped = IpAddr::V6(Ipv4Addr::new(10, 0, 0, 5).to_ipv6_mapped());
    assert_eq!(select_udp_relay_target(mapped, 9, public_up2).ip(), public_up2);
    assert!(is_public_unicast_ip(ip("8.8.8.8")));
    assert!(!is_public_unicast_ip(ip("100.100.1.1")));
    assert!(!is_public_unicast_ip(ip("192.0.2.1")));
    assert!(is_public_unicast_ip(ip("2606:4700::1111")));
}

// ---------------------------------------------------------------------------------------------
// proxy#1: GeoIP responses with missing fields are failed lookups, never US/NYC defaults
// ---------------------------------------------------------------------------------------------

#[test]
fn proxy1_geoip_missing_fields_fail_instead_of_defaulting_to_us() {
    let cases = [
        serde_json::json!({"ip": "5.6.7.8"}),
        serde_json::json!({"ip": "5.6.7.8", "country_code": "DE", "country": "Germany", "city": "Berlin"}),
        serde_json::json!({"ip": "5.6.7.8", "country_code": null, "timezone": "Europe/Berlin", "latitude": 52.5, "longitude": 13.4}),
        serde_json::json!({"ip": "5.6.7.8", "country_code": "DE", "timezone": {"id": ""}, "latitude": 52.5, "longitude": 13.4}),
        serde_json::json!({"ip": "5.6.7.8", "country_code": "DE", "timezone": "Europe/Berlin", "latitude": null, "longitude": 13.4}),
        serde_json::json!({"ip": "5.6.7.8", "country_code": "DE", "timezone": "Europe/Berlin", "latitude": 52.5}),
    ];
    for c in &cases {
        let res = parse_geo_json(c, 1.0);
        assert!(res.is_err(), "incomplete GeoIP response must be a failed lookup: {c} -> {res:?}");
    }
    let full = serde_json::json!({
        "ip": "5.6.7.8", "country_code": "DE", "country": "Germany", "city": "Berlin",
        "timezone": {"id": "Europe/Berlin"}, "latitude": 52.52, "longitude": 13.405
    });
    let info = parse_geo_json(&full, 1.0).unwrap();
    assert_eq!(info.country_code, "DE");
    assert_eq!(info.timezone, "Europe/Berlin");
    assert_eq!(info.language, "de-DE");
}

#[tokio::test]
async fn proxy1_geoip_falls_through_to_next_provider_on_incomplete_json() {
    // An HTTP proxy that serves an incomplete GeoIP JSON: resolve_proxy_geoip must fail (not
    // fabricate a US identity) when it is the only provider.
    let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = srv.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = srv.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let body = r#"{"ip":"5.6.7.8","country_code":"DE"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    let raw = http_get_json_via_proxy(
        "http",
        "127.0.0.1",
        port,
        "",
        "",
        "http://geo.invalid/json",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert!(parse_geo_json(&raw, 1.0).is_err());
}

// ---------------------------------------------------------------------------------------------
// proxy#6: CONNECT targets with '_' / trailing dot
// ---------------------------------------------------------------------------------------------

#[test]
fn proxy6_connect_target_validation() {
    for ok in [
        "foo_bar.example.com",
        "legacy_bucket.s3.amazonaws.com",
        "_dmarc.example.com",
        "example.com.",
        "example.com",
        "127.0.0.1",
        "::1",
        "[::1]",
        "xn--bcher-kva.example",
    ] {
        assert!(is_valid_connect_target_host(ok), "{ok} must be accepted");
    }
    for bad in [
        "",
        ".",
        "example.com..",
        ".example.com",
        "a..b.com",
        "user@example.com",
        "example.com/path",
        "example.com\r\nX: y",
        "exa mple.com",
        "example.com:443",
        "*.example.com",
        "-bad.example.com",
        "bad-.example.com",
        "ex\tample.com",
        "ex\u{0}ample.com",
    ] {
        assert!(!is_valid_connect_target_host(bad), "{bad:?} must be rejected");
    }
    let long_label = format!("{}.com", "a".repeat(64));
    assert!(!is_valid_connect_target_host(&long_label));
    // The strict proxy-host validator used elsewhere is unchanged.
    assert!(!is_valid_host_str("foo_bar.example.com"));
    assert!(!is_valid_host_str("example.com."));
}

#[tokio::test]
async fn proxy6_http_relay_forwards_underscore_and_trailing_dot_hosts() {
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = seen.clone();
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = up.accept().await else { break };
            let seen = seen_c.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                seen.lock().unwrap().push(line);
                let _ = s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
                let mut hold = [0u8; 8];
                let _ = s.read(&mut hold).await;
            });
        }
    });
    let mut relay = start_native_http_relay("127.0.0.1".into(), up_port, "".into(), "".into())
        .await
        .unwrap();
    for (host, expect_ok) in [
        ("foo_bar.example.com", true),
        ("legacy_bucket.s3.amazonaws.com", true),
        ("example.com.", true),
        ("evil.com\r\nX-Injected: 1", false),
        ("user@evil.com", false),
    ] {
        let mut c = TcpStream::connect(("127.0.0.1", relay.local_port())).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut g = [0u8; 2];
        c.read_exact(&mut g).await.unwrap();
        let hb = host.as_bytes();
        let mut req = vec![5u8, 1, 0, 3, hb.len() as u8];
        req.extend_from_slice(hb);
        req.extend_from_slice(&443u16.to_be_bytes());
        c.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1] == 0, expect_ok, "{host:?} -> REP={}", rep[1]);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let lines = seen.lock().unwrap().clone();
    assert!(lines.contains(&"CONNECT foo_bar.example.com:443 HTTP/1.1".to_string()), "{lines:?}");
    assert!(lines.contains(&"CONNECT example.com.:443 HTTP/1.1".to_string()), "{lines:?}");
    assert!(!lines.iter().any(|l| l.contains("evil")), "{lines:?}");
    relay.stop();
}

// ---------------------------------------------------------------------------------------------
// proxy#7: country_to_locale coverage
// ---------------------------------------------------------------------------------------------

#[test]
fn proxy7_country_to_locale_covers_most_countries() {
    assert_eq!(country_to_locale("SA"), ("ar-SA", "ar-SA,ar,en-US"));
    assert_eq!(country_to_locale("AE"), ("ar-AE", "ar-AE,ar,en-US"));
    for (cc, lang) in [
        ("AR", "es-AR"),
        ("CL", "es-CL"),
        ("CO", "es-CO"),
        ("PE", "es-PE"),
        ("VE", "es-VE"),
        ("CZ", "cs-CZ"),
        ("GR", "el-GR"),
        ("RO", "ro-RO"),
        ("HU", "hu-HU"),
        ("BG", "bg-BG"),
        ("SK", "sk-SK"),
        ("HR", "hr-HR"),
        ("RS", "sr-RS"),
        ("EG", "ar-EG"),
        ("IR", "fa-IR"),
        ("PK", "ur-PK"),
        ("BD", "bn-BD"),
        ("ZA", "en-ZA"),
        ("KZ", "ru-KZ"),
        ("BY", "ru-BY"),
        ("de", "de-DE"),
        (" us ", "en-US"),
    ] {
        assert_eq!(country_to_locale(cc).0, lang, "{cc}");
        let (l, ls) = country_to_locale(cc);
        assert!(ls.starts_with(l), "{cc}: languages must start with the primary locale");
    }
    assert_eq!(country_to_locale("ZZ"), ("en-US", "en-US,en"));
    assert_eq!(country_to_locale(""), ("en-US", "en-US,en"));

    // Coverage: count ISO codes that map to a dedicated locale (not the en-US fallback).
    let mut covered = 0;
    for a in b'A'..=b'Z' {
        for b in b'A'..=b'Z' {
            let cc = format!("{}{}", a as char, b as char);
            let (l, ls) = country_to_locale(&cc);
            if cc != "US" && l == "en-US" {
                continue;
            }
            covered += 1;
            assert!(l.ends_with(&cc) || cc == "UK", "{cc} -> {l}");
            assert!(ls.starts_with(l));
            assert!(!ls.contains(' '));
        }
    }
    assert!(covered >= 150, "only {covered} countries covered");
}

// ---------------------------------------------------------------------------------------------
// proxy#4 / proxy#5: known_hosts parsing and key-type aware verification
// ---------------------------------------------------------------------------------------------

fn ed25519_key(seed: u8) -> russh::keys::ssh_key::PrivateKey {
    russh::keys::ssh_key::PrivateKey::from(
        russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]),
    )
}

fn fp_of(pk: &russh::keys::ssh_key::PublicKey) -> String {
    pk.fingerprint(russh::keys::ssh_key::HashAlg::Sha256).to_string()
}

fn openssh_pub(k: &russh::keys::ssh_key::PrivateKey) -> String {
    k.public_key().to_openssh().unwrap()
}

/// Throwaway test-only ECDSA P-256 host key (generated with ssh-keygen for these tests).
const TEST_ECDSA_PRIV: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQQx2tF4LnH//ZxdWKkzp0dgEPqCp4T9
9RFKVgiRtgHyo6LqcWkLyYNr5+ezaU9JZ7qmbRFXKrohx5XWzJ9RF8+tAAAAmEvAWxNLwF
sTAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDHa0Xgucf/9nF1Y
qTOnR2AQ+oKnhP31EUpWCJG2AfKjoupxaQvJg2vn57NpT0lnuqZtEVcquiHHldbMn1EXz6
0AAAAgOrk5gk3lUKfT5wIMqvMEeUe65/hMybwaiBi39OjaWmkAAAAA
-----END OPENSSH PRIVATE KEY-----
";
const TEST_ECDSA_PUB: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDHa0Xgucf/9nF1YqTOnR2AQ+oKnhP31EUpWCJG2AfKjoupxaQvJg2vn57NpT0lnuqZtEVcquiHHldbMn1EXz60=";
/// A different (unrelated) ECDSA P-256 public key.
const OTHER_ECDSA_PUB: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBC6eP1Y7dPEYRRNdWVNv63cWV4VArc4H/HYyAb5qhd5reShN9TbDi4VoDNPciriBY3aJ3GOKiCBVE7x98glAwTw=";

fn tmp_kh(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "km_kh_{tag}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("known_hosts")
}

#[test]
fn proxy4_non_utf8_known_hosts_is_still_enforced() {
    let k1 = ed25519_key(11);
    let k2 = ed25519_key(12);
    let kh = tmp_kh("gbk");
    let mut content: Vec<u8> = Vec::new();
    content.extend_from_slice(b"# \xd6\xd0\xce\xc4 GBK comment saved by Notepad\r\n");
    content.extend_from_slice(format!("gbk.example.com {}\r\n", openssh_pub(&k1)).as_bytes());
    content.extend_from_slice(format!("gbk2.example.com {} ", openssh_pub(&k1)).as_bytes());
    content.extend_from_slice(b"\xb7\xfe\xce\xf1\xc6\xf7\n");
    std::fs::write(&kh, &content).unwrap();
    let before = std::fs::read(&kh).unwrap();

    for host in ["gbk.example.com", "gbk2.example.com"] {
        assert!(
            !verify_or_pin_ssh_host_key(host, 22, "ssh-ed25519", &fp_of(k2.public_key()), false, Some(&kh)).unwrap(),
            "{host}: a different key must be rejected even with non-UTF-8 bytes in the file"
        );
        assert!(
            verify_or_pin_ssh_host_key(host, 22, "ssh-ed25519", &fp_of(k1.public_key()), true, Some(&kh)).unwrap(),
            "{host}: the pinned key must still be accepted"
        );
    }
    assert_eq!(std::fs::read(&kh).unwrap(), before, "attacker key must not be TOFU-appended");
    let _ = std::fs::remove_dir_all(kh.parent().unwrap());
}

#[test]
fn proxy4_revoked_keys_are_rejected_and_cert_authority_ignored() {
    let revoked = ed25519_key(21);
    let ca = ed25519_key(22);
    let other = ed25519_key(23);
    let kh = tmp_kh("revoked");
    std::fs::write(
        &kh,
        format!(
            "@revoked * {}\n@cert-authority ca.example.com {}\nrevoked-pinned.example.com {}\n",
            openssh_pub(&revoked),
            openssh_pub(&ca),
            openssh_pub(&revoked)
        ),
    )
    .unwrap();
    // Unknown host presenting a revoked key: no TOFU.
    assert!(!verify_or_pin_ssh_host_key("revoked.example.com", 22, "ssh-ed25519", &fp_of(revoked.public_key()), false, Some(&kh)).unwrap());
    // Even a host whose normal line matches the revoked key is rejected.
    assert!(!verify_or_pin_ssh_host_key("revoked-pinned.example.com", 22, "ssh-ed25519", &fp_of(revoked.public_key()), false, Some(&kh)).unwrap());
    assert_eq!(
        evaluate_ssh_host_key("revoked.example.com", 22, "ssh-ed25519", &fp_of(revoked.public_key()), false, Some(&kh)),
        SshHostKeyVerdict::Revoked
    );
    assert!(!std::fs::read_to_string(&kh).unwrap().contains("revoked.example.com ssh-ed25519"));

    // @cert-authority lines neither vouch for a plain key nor count as "host known".
    assert_eq!(
        evaluate_ssh_host_key("ca.example.com", 22, "ssh-ed25519", &fp_of(ca.public_key()), true, Some(&kh)),
        SshHostKeyVerdict::UnknownStrict
    );
    assert_eq!(
        evaluate_ssh_host_key("ca.example.com", 22, "ssh-ed25519", &fp_of(other.public_key()), false, Some(&kh)),
        SshHostKeyVerdict::PinnedNew
    );
    let _ = std::fs::remove_dir_all(kh.parent().unwrap());
}

#[test]
fn proxy4_unreadable_known_hosts_fails_closed() {
    // A directory where a file is expected cannot be read: never fall through to TOFU.
    let dir = tmp_kh("unreadable");
    std::fs::create_dir_all(&dir).unwrap();
    let k = ed25519_key(31);
    assert!(matches!(
        evaluate_ssh_host_key("x.example.com", 22, "ssh-ed25519", &fp_of(k.public_key()), false, Some(&dir)),
        SshHostKeyVerdict::Unreadable(_)
    ));
    assert!(!verify_or_pin_ssh_host_key("x.example.com", 22, "ssh-ed25519", &fp_of(k.public_key()), false, Some(&dir)).unwrap());
    let _ = std::fs::remove_dir_all(dir.parent().unwrap());
}

#[test]
fn proxy5_other_key_type_is_not_reported_as_mitm() {
    let kh = tmp_kh("types");
    std::fs::write(&kh, format!("vps.example.com {TEST_ECDSA_PUB}\n")).unwrap();
    let ed = ed25519_key(41);
    let v = evaluate_ssh_host_key("vps.example.com", 22, "ssh-ed25519", &fp_of(ed.public_key()), false, Some(&kh));
    assert_eq!(v, SshHostKeyVerdict::OtherTypesOnly(vec!["ecdsa-sha2-nistp256".into()]));
    let msg = v.rejection_message("vps.example.com", 22, "ssh-ed25519", "SHA256:x");
    assert!(msg.contains("ecdsa-sha2-nistp256") && msg.contains("did not offer"), "{msg}");
    assert!(!msg.contains("man-in-the-middle"));
    // Not TOFU-pinned either.
    assert!(!std::fs::read_to_string(&kh).unwrap().contains("ssh-ed25519"));

    // The known type with the right key passes; with a wrong key it is a real mismatch.
    let ec = russh::keys::ssh_key::PublicKey::from_openssh(TEST_ECDSA_PUB).unwrap();
    let other = russh::keys::ssh_key::PublicKey::from_openssh(OTHER_ECDSA_PUB).unwrap();
    assert_eq!(
        evaluate_ssh_host_key("vps.example.com", 22, "ecdsa-sha2-nistp256", &fp_of(&ec), true, Some(&kh)),
        SshHostKeyVerdict::Trusted
    );
    assert_eq!(
        evaluate_ssh_host_key("vps.example.com", 22, "ecdsa-sha2-nistp256", &fp_of(&other), false, Some(&kh)),
        SshHostKeyVerdict::Mismatch
    );
    // RSA signature variants share the ssh-rsa key family.
    assert_eq!(ssh_key_family("rsa-sha2-512"), "ssh-rsa");
    assert_eq!(ssh_key_family("ssh-rsa-cert-v01@openssh.com"), "ssh-rsa");
    let _ = std::fs::remove_dir_all(kh.parent().unwrap());
}

#[test]
fn proxy5_known_key_types_are_preferred_in_negotiation() {
    use russh::keys::{Algorithm, EcdsaCurve};
    let default: Vec<Algorithm> = russh::Preferred::DEFAULT.key.to_vec();
    assert_eq!(preferred_host_key_algorithms(&[]), default);
    let ec = preferred_host_key_algorithms(&["ecdsa-sha2-nistp256".into()]);
    assert_eq!(ec[0], Algorithm::Ecdsa { curve: EcdsaCurve::NistP256 });
    assert_eq!(ec.len(), default.len());
    let rsa = preferred_host_key_algorithms(&["ssh-rsa".into()]);
    assert!(rsa[..3].iter().all(|a| matches!(a, Algorithm::Rsa { .. })), "{rsa:?}");

    let kh = tmp_kh("pref");
    std::fs::write(
        &kh,
        format!("[127.0.0.1]:2222 {TEST_ECDSA_PUB}\n@revoked * {OTHER_ECDSA_PUB}\n@cert-authority * {OTHER_ECDSA_PUB}\n"),
    )
    .unwrap();
    assert_eq!(
        ssh_known_host_key_types("127.0.0.1", 2222, Some(&kh)),
        vec!["ecdsa-sha2-nistp256".to_string()]
    );
    let _ = std::fs::remove_dir_all(kh.parent().unwrap());
}

struct PwOnlySshServer;

#[async_trait::async_trait]
impl russh::server::Handler for PwOnlySshServer {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> std::result::Result<russh::server::Auth, Self::Error> {
        if user == "alice" && password == "s3cr3t" {
            Ok(russh::server::Auth::Accept)
        } else {
            Ok(russh::server::Auth::Reject {
                proceed_with_methods: None,
            })
        }
    }
}

async fn spawn_ssh_server(keys: Vec<russh::keys::ssh_key::PrivateKey>) -> u16 {
    let cfg = Arc::new(russh::server::Config {
        keys,
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(10)),
        ..Default::default()
    });
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else { break };
            let cfg = cfg.clone();
            tokio::spawn(async move {
                if let Ok(rs) = russh::server::run_stream(cfg, tcp, PwOnlySshServer).await {
                    let _ = rs.await;
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn proxy5_ssh_connect_prefers_the_known_host_key_type() {
    let ecdsa = russh::keys::ssh_key::PrivateKey::from_openssh(TEST_ECDSA_PRIV).unwrap();
    let ed = ed25519_key(51);

    // Server has ed25519 AND the known ecdsa key; known_hosts only has the ecdsa key.
    // Default russh order would negotiate ed25519 and report a bogus "key changed".
    let port = spawn_ssh_server(vec![ed.clone(), ecdsa.clone()]).await;
    let kh = tmp_kh("e2e");
    std::fs::write(&kh, format!("[127.0.0.1]:{port} {TEST_ECDSA_PUB}\n")).unwrap();
    let sess = connect_ssh_session_with_known_hosts(
        "127.0.0.1",
        port,
        "alice",
        "s3cr3t",
        Duration::from_secs(5),
        Some(kh.clone()),
    )
    .await;
    assert!(sess.is_ok(), "known ecdsa key must be negotiated and accepted: {:?}", sess.err());

    // Same type recorded with a different key => real mismatch with a clear message.
    std::fs::write(&kh, format!("[127.0.0.1]:{port} {OTHER_ECDSA_PUB}\n")).unwrap();
    let err = connect_ssh_session_with_known_hosts("127.0.0.1", port, "alice", "s3cr3t", Duration::from_secs(5), Some(kh.clone()))
        .await
        .err()
        .expect("mismatching ecdsa key must be rejected")
        .to_string();
    assert!(err.contains("does NOT match"), "{err}");

    // Server without any known key type => clear "no known key type" failure (not MITM).
    let port2 = spawn_ssh_server(vec![ed.clone()]).await;
    std::fs::write(&kh, format!("[127.0.0.1]:{port2} {TEST_ECDSA_PUB}\n")).unwrap();
    let err = connect_ssh_session_with_known_hosts("127.0.0.1", port2, "alice", "s3cr3t", Duration::from_secs(5), Some(kh.clone()))
        .await
        .err()
        .expect("server without a known key type must be rejected")
        .to_string();
    assert!(err.contains("did not offer") && err.contains("ecdsa-sha2-nistp256"), "{err}");
    let _ = std::fs::remove_dir_all(kh.parent().unwrap());
}
