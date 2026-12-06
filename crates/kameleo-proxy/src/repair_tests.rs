//! Regression tests for the second repair round of the relay hardening (per-profile UDP session
//! fairness, WARN throttling).

use super::*;

fn leaked_counter() -> &'static AtomicUsize {
    Box::leak(Box::new(AtomicUsize::new(0)))
}

#[test]
fn reserved_sessions_do_not_touch_the_shared_pool() {
    let global = leaked_counter();
    let lim = Arc::new(UdpSessionLimiter {
        active: AtomicUsize::new(0),
        max_per_relay: 4,
        global,
        max_global: 1,
        reserved_active: AtomicUsize::new(0),
        reserved_per_relay: 2,
    });
    let a = lim.try_acquire_detailed().unwrap();
    let b = lim.try_acquire_detailed().unwrap();
    assert!(!a.shared && !b.shared, "first sessions use the reserved slots");
    assert_eq!(global.load(Ordering::SeqCst), 0);
    let c = lim.try_acquire_detailed().unwrap();
    assert!(c.shared, "third session comes from the shared pool");
    assert_eq!(global.load(Ordering::SeqCst), 1);
    assert_eq!(lim.try_acquire_detailed().err(), Some(UdpLimitHit::Global));
    assert_eq!(lim.active(), 3, "a refused acquire must not leak a per-relay slot");
    drop(a);
    // The freed reserved slot is reused before the shared pool.
    let d = lim.try_acquire_detailed().unwrap();
    assert!(!d.shared);
    drop((b, c, d));
    assert_eq!(lim.active(), 0);
    assert_eq!(global.load(Ordering::SeqCst), 0);
    assert_eq!(lim.reserved_active.load(Ordering::SeqCst), 0);

    let tiny = Arc::new(UdpSessionLimiter {
        active: AtomicUsize::new(0),
        max_per_relay: 1,
        global,
        max_global: 10,
        reserved_active: AtomicUsize::new(0),
        reserved_per_relay: 4,
    });
    let _x = tiny.try_acquire_detailed().unwrap();
    assert_eq!(tiny.try_acquire_detailed().err(), Some(UdpLimitHit::PerRelay));
}

/// Live relays: profiles that exhausted the shared pool cannot blackhole another profile's first
/// sessions (they still get real relayed UDP from their reserved slots).
#[tokio::test]
async fn exhausted_shared_pool_leaves_other_profiles_their_reserved_sessions() {
    let global = leaked_counter();
    // Simulate other profiles holding the whole shared pool.
    global.store(4, Ordering::SeqCst);
    let limits = UdpRelayLimits {
        max_per_relay: 8,
        max_global: 4,
        global,
        idle_timeout: Duration::from_secs(30),
        setup_timeout: Duration::from_millis(500),
        reserved_per_relay: 2,
    };
    // Upstream that never answers: the relay still hands out a dedicated loopback socket (not the sink).
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    let (mut relay, ctx) =
        start_native_socks5_relay_ctx("127.0.0.1".into(), dead_port, "".into(), "".into(), true, limits)
            .await
            .unwrap();
    let mut ctrls = Vec::new();
    let mut ports = Vec::new();
    for _ in 0..3 {
        let mut c = TcpStream::connect(("127.0.0.1", relay.local_port())).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut g = [0u8; 2];
        c.read_exact(&mut g).await.unwrap();
        c.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0, "always a success reply");
        ports.push(u16::from_be_bytes([rep[8], rep[9]]));
        ctrls.push(c);
    }
    assert_ne!(ports[0], ctx.sink_port, "reserved session 1 is a real session");
    assert_ne!(ports[1], ctx.sink_port, "reserved session 2 is a real session");
    assert_eq!(ports[2], ctx.sink_port, "beyond the reservation the exhausted shared pool => sink");
    assert_eq!(global.load(Ordering::SeqCst), 4, "reserved sessions never charge the shared pool");
    drop(ctrls);
    relay.stop();
}

/// O1: a client refused by the same-user check (foreign owner, or a check that could not be completed)
/// is never simply dropped. Its UDP ASSOCIATE gets a success reply that points at the blackhole sink
/// (no direct-UDP fallback, no proxy access); anything else gets REP=0x02 instead of a relayed stream.
#[tokio::test]
async fn refused_client_udp_associate_gets_the_blackhole_never_a_close() {
    let sink_port = 54_321u16;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (c, _) = listener.accept().await.unwrap();
            tokio::spawn(serve_refused_relay_client(c, sink_port));
        }
    });

    // UDP ASSOCIATE -> success reply pointing at the loopback sink, control connection held open.
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(&[5, 1, 0]).await.unwrap();
    let mut g = [0u8; 2];
    c.read_exact(&mut g).await.unwrap();
    assert_eq!(g, [5, 0]);
    c.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0, "success reply, so the browser never falls back to direct UDP");
    assert_eq!(&rep[4..8], &[127, 0, 0, 1]);
    assert_eq!(u16::from_be_bytes([rep[8], rep[9]]), sink_port, "the association is the blackhole sink");
    let mut probe = [0u8; 1];
    assert!(
        timeout(Duration::from_millis(200), c.read(&mut probe)).await.is_err(),
        "the control connection stays open for the association's lifetime"
    );

    // CONNECT -> REP=0x02 (not allowed), never a relayed stream.
    let mut t = TcpStream::connect(addr).await.unwrap();
    t.write_all(&[5, 1, 0]).await.unwrap();
    t.read_exact(&mut g).await.unwrap();
    t.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80]).await.unwrap();
    let mut rep = [0u8; 10];
    t.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 2, "refused CONNECT is answered 'not allowed by ruleset'");
    drop((c, t));
    server.await.unwrap();
}

/// Live relay: our own (same-user) client is still served normally through the accept loop.
#[tokio::test]
async fn same_user_client_is_served_by_the_blackhole_relay() {
    let mut relay = start_webrtc_udp_blackhole_relay().await.unwrap();
    let mut c = TcpStream::connect(("127.0.0.1", relay.local_port())).await.unwrap();
    c.write_all(&[5, 1, 0]).await.unwrap();
    let mut g = [0u8; 2];
    c.read_exact(&mut g).await.unwrap();
    c.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let mut rep = [0u8; 10];
    c.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0);
    assert_ne!(u16::from_be_bytes([rep[8], rep[9]]), 0);
    drop(c);
    relay.stop();
}

#[test]
fn log_throttle_emits_once_per_interval_and_counts_suppressed() {
    let t = LogThrottle::new();
    assert_eq!(t.allow(Duration::from_millis(200)), Some(0));
    for _ in 0..50 {
        assert_eq!(t.allow(Duration::from_millis(200)), None);
    }
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(t.allow(Duration::from_millis(200)), Some(50), "next line reports the suppressed repeats");
    assert_eq!(t.allow(Duration::from_millis(200)), None);
}
