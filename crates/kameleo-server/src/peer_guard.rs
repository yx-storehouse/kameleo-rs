//! Same-user protection for tokenless requests on the loopback API / CDP / UI listener.
//!
//! In the default (non-strict) loopback mode non-browser clients may call `/api/*` and `/cdp/*`
//! without `X-Kameleo-Token`. On Windows the loopback interface is shared by every logon session,
//! so without this check another local user's process could read every profile's cookies, drive
//! the browsers over `/cdp/{id}`, or scrape the token injected into the UI page. A request that
//! does NOT carry a valid token is therefore only accepted when the process on the client side of
//! its loopback TCP connection runs as the same OS user as the engine (`kameleo_proxy::peer`).
//! Requests with a valid token keep working from wherever they worked before.
//!
//! The peer of a connection is captured by serving the router with
//! [`crate::into_api_service`] (`into_make_service_with_connect_info::<ApiPeer>()`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::extract::connect_info::{ConnectInfo, Connected};
use axum::extract::Request;
use axum::serve::IncomingStream;
use tokio::net::TcpListener;

/// Both endpoints of an accepted API connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApiPeer {
    /// Local (listener-side) address of the accepted connection.
    pub local: SocketAddr,
    /// Remote (client-side) address of the accepted connection.
    pub remote: SocketAddr,
    /// Test hook: a fixed verdict instead of the OS owner lookup (never set by `connect_info`).
    same_user_override: Option<bool>,
}

impl ApiPeer {
    pub fn new(local: SocketAddr, remote: SocketAddr) -> Self {
        Self { local, remote, same_user_override: None }
    }

    /// In-crate tests: a peer whose same-user verdict is fixed (`MockConnectInfo`).
    #[cfg(test)]
    pub(crate) fn with_verdict(local: SocketAddr, remote: SocketAddr, same_user: bool) -> Self {
        Self { local, remote, same_user_override: Some(same_user) }
    }

    /// True when the client connected from a loopback address (IPv4-mapped IPv6 included).
    pub fn is_loopback(&self) -> bool {
        canonical_ip(self.remote.ip()).is_loopback()
    }

    /// True when the client runs on this machine: a loopback peer, or (non-loopback bind) a peer whose
    /// address is the very interface address it connected to, which only a local process can have.
    /// Such connections have a row in the local TCP owner table, so their owner can be verified.
    pub fn is_same_machine(&self) -> bool {
        self.is_loopback() || {
            let r = canonical_ip(self.remote.ip());
            !r.is_unspecified() && r == canonical_ip(self.local.ip())
        }
    }
}

impl Connected<IncomingStream<'_, TcpListener>> for ApiPeer {
    fn connect_info(stream: IncomingStream<'_, TcpListener>) -> Self {
        let remote = *stream.remote_addr();
        // Port 0 never matches an owner-table row, so a failed local_addr() fails closed.
        let local = stream
            .io()
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
        Self::new(local, remote)
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// The peer of `req`: `ConnectInfo<ApiPeer>` when served via [`crate::into_api_service`], else a plain
/// `ConnectInfo<SocketAddr>` combined with `fallback_local` (an unspecified IP matches any local IP).
pub(crate) fn request_peer(req: &Request, fallback_local: SocketAddr) -> Option<ApiPeer> {
    if let Some(ConnectInfo(p)) = req.extensions().get::<ConnectInfo<ApiPeer>>() {
        return Some(*p);
    }
    // In-crate tests inject a fixed peer with axum's `MockConnectInfo` layer (stored under its own type).
    #[cfg(test)]
    if let Some(axum::extract::connect_info::MockConnectInfo(p)) =
        req.extensions().get::<axum::extract::connect_info::MockConnectInfo<ApiPeer>>()
    {
        return Some(*p);
    }
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(remote)| ApiPeer::new(fallback_local, *remote))
}

/// Listener address used when only `ConnectInfo<SocketAddr>` is available.
pub(crate) fn fallback_local_addr(bind_host: &str, port: u16) -> SocketAddr {
    let h = bind_host.trim().trim_start_matches('[').trim_end_matches(']');
    let ip = h
        .parse::<IpAddr>()
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    SocketAddr::new(ip, port)
}

/// Whether the process that owns the client side of this loopback connection runs as our OS user.
/// Fails closed (false) on any lookup error. Off Windows this is always true.
pub(crate) async fn peer_is_same_user(peer: ApiPeer) -> bool {
    if let Some(v) = peer.same_user_override {
        return v;
    }
    // Batched on the proxy crate's dedicated checker thread, so a request flood can never occupy one
    // tokio blocking-pool thread per connection. A saturated checker only delays the verdict
    // (backpressure, then a bounded direct check); only an actual owner lookup can refuse.
    kameleo_proxy::peer::loopback_peer_is_same_user_async(peer.local, peer.remote).await
}

#[cfg(test)]
mod peer_guard_repair_tests {
    use super::*;

    #[test]
    fn same_machine_detection() {
        let lan: SocketAddr = "192.168.1.10:5050".parse().unwrap();
        assert!(ApiPeer::new(lan, "192.168.1.10:40000".parse().unwrap()).is_same_machine());
        assert!(ApiPeer::new(lan, "[::ffff:192.168.1.10]:40000".parse().unwrap()).is_same_machine());
        assert!(!ApiPeer::new(lan, "192.168.1.20:40000".parse().unwrap()).is_same_machine());
        assert!(ApiPeer::new(lan, "127.0.0.1:40000".parse().unwrap()).is_same_machine());
        let any: SocketAddr = "0.0.0.0:5050".parse().unwrap();
        assert!(!ApiPeer::new(any, "0.0.0.0:40000".parse().unwrap()).is_same_machine());
    }
}

#[cfg(test)]
mod peer_guard_tests {
    use super::*;

    #[test]
    fn loopback_detection_includes_mapped_v6() {
        let local: SocketAddr = "127.0.0.1:5050".parse().unwrap();
        assert!(ApiPeer::new(local, "127.0.0.1:40000".parse().unwrap()).is_loopback());
        assert!(ApiPeer::new(local, "[::1]:40000".parse().unwrap()).is_loopback());
        assert!(ApiPeer::new(local, "[::ffff:127.0.0.1]:40000".parse().unwrap()).is_loopback());
        assert!(!ApiPeer::new(local, "192.168.1.20:40000".parse().unwrap()).is_loopback());
        assert!(!ApiPeer::new(local, "[::ffff:10.0.0.1]:40000".parse().unwrap()).is_loopback());
    }

    #[test]
    fn fallback_local_addr_parses_bind_host() {
        assert_eq!(fallback_local_addr("127.0.0.1", 5050), "127.0.0.1:5050".parse().unwrap());
        assert_eq!(fallback_local_addr("[::1]", 5050), "[::1]:5050".parse().unwrap());
        assert_eq!(fallback_local_addr("localhost", 5050), "0.0.0.0:5050".parse().unwrap());
    }

    /// A real loopback connection from this very process is recognised as the same user, and a
    /// made-up connection that has no owner-table row fails closed.
    #[tokio::test]
    async fn real_loopback_connection_is_same_user_and_unknown_fails_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server_side, _) = listener.accept().await.unwrap();
        let peer = ApiPeer::new(server_side.local_addr().unwrap(), server_side.peer_addr().unwrap());
        assert_eq!(peer.remote, client.local_addr().unwrap());
        assert!(peer_is_same_user(peer).await, "own process must pass");
        #[cfg(windows)]
        {
            let bogus = ApiPeer::new(addr, "127.0.0.1:1".parse().unwrap());
            assert!(!peer_is_same_user(bogus).await, "no owner row => fail closed");
        }
        assert!(!peer_is_same_user(ApiPeer::with_verdict(addr, peer.remote, false)).await);
    }
}
