//! Proxy IP refresh: `POST /api/tools/refresh-proxy`.
//!
//! Rotating / mobile proxy providers hand out a "refresh link": an HTTP(S) URL that switches the proxy's
//! exit IP when it is requested. The UI keeps these links in its encrypted vault (a namespace that is
//! opaque to the engine) and sends the link in the request body. The engine requests it ONCE, invalidates
//! the runtime exit-geo cache, waits `settleMs`, then re-tests the proxy and reports the new exit in
//! exactly the `/api/tools/test-proxy` result shape (so the UI's existing geo / latency code applies).
//!
//! * Auth: `X-Kameleo-Token` is ALWAYS required (`security_guard`, like `/api/vault`): the body carries a
//!   secret URL and the route makes an outbound request, so a tokenless local script gets 401.
//! * Request: one `GET`, no caller-controlled method, headers or body, at most [`MAX_REDIRECTS`] redirects
//!   (each re-checked and at most [`MAX_URL_LEN`] bytes, never https -> http), 5 s connect / 20 s total, at
//!   most 64 KiB of the answer read. `route: "direct"` sends it directly (the behaviour before v2.1.4);
//!   `route: "auto"` (the default) follows the system proxy (see below).
//! * System proxy (v2.1.4, `route: "auto"`; [`system_proxy`] reads it fresh per request): some providers
//!   are only reachable through Clash / v2rayN in "系统代理" mode. Precedence of the decision ([`plan_auto`],
//!   `refresh.routeNote`): no proxy for the link's scheme -> direct (`no_system_proxy`, e.g. switched off or
//!   only an `http=` entry for an https link; `system_proxy_unsupported` when the configuration names one
//!   that cannot be used: SOCKS, PAC, an unparsable entry); the link's host in `ProxyOverride`, a local /
//!   LAN IP literal or a `localhost` name, or a name that resolves locally only to LAN addresses -> direct
//!   (`bypassed`, decided before the proxy is touched: no probe); the proxy's own address refused
//!   ([`proxy_addr_refused`]) -> direct (`system_proxy_refused`); no TCP connection to it within 1.5 s (a
//!   name lookup of the proxy's host included) -> direct (`system_proxy_unreachable`, probed BEFORE the
//!   provider is contacted, so the provider is never called twice); otherwise through the proxy. A failure
//!   after the request went to the proxy is reported as-is (no retry, no fallback); `proxy_connect` = the
//!   tunnel / connection through the proxy failed.
//! * Through the proxy the link's host is resolved by the PROXY, so [`GuardedResolver`] never sees it. For
//!   the original URL and every redirect hop: [`AddrPolicy`] as on the direct path, plus a local
//!   pre-resolution ([`classify_pre_resolved`]): nothing resolved (local DNS poisoned / blocked, the Clash
//!   use case) -> the proxy resolves it; every usable address LAN -> that request goes direct (where
//!   [`GuardedResolver`] drops any loopback / refused address, as on the direct path); ANY loopback /
//!   refused address otherwise (only such addresses, or next to a public one: the proxy resolves the name
//!   again and may pick exactly that address) -> refused before that request is sent through the proxy.
//!   The ORIGINAL URL refused this way is `blocked_address`, reported as `route: "direct"`, `proxy: null`
//!   (nothing went anywhere). A refused redirect HOP (`redirect_blocked`, also for the redirect limits
//!   below; `blocked_address` when a LAN hop that went direct is refused by [`GuardedResolver`]) keeps
//!   `route: "system_proxy"` + `proxy`, because the original request already went through the proxy. When the proxy itself is refused / unreachable such a link goes
//!   direct like any other and [`GuardedResolver`] judges it. Redirects are followed manually ([`ProxiedCall`]) with the same limits,
//!   no Referer, and the snippet redaction covers every URL of the chain. The proxy's credentials (userinfo
//!   of the configured proxy URL, in practice the env override) are sent as `Proxy-Authorization` only,
//!   never logged or echoed; `refresh.proxy` is `host:port` of the proxy the request was sent to.
//! * Residual risk: the proxy may resolve a name differently from our pre-check (DNS rebinding through the
//!   proxy, e.g. a name that resolves to nothing locally but to 127.0.0.1 at the proxy). Mitigated by the
//!   always-required token: only the UI (or a holder of the token) can make the engine send a request.
//! * Address policy ([`AddrPolicy`] for every URL, [`GuardedResolver`] for every resolved name):
//!   unspecified / multicast / broadcast / reserved / link-local / cloud-metadata addresses are refused
//!   everywhere. Loopback only when the ORIGINAL URL names it literally, and never on the engine's port
//!   or on a port owned by a running profile (CDP / Juggler, local proxy relays); a DNS name never
//!   resolves to loopback (DNS rebinding). LAN / CGNAT / ULA targets stay allowed: 4G-modem controllers
//!   and local proxy managers are the legitimate use case (the user could open the link in a browser).
//! * Secrecy: the URL is never logged, persisted or echoed. A `reqwest::Error` is never formatted (its
//!   Display / Debug include the URL); error texts are fixed per code; the returned snippet of the
//!   provider's answer has the URL's credentials, query values and path segments redacted; every
//!   response is `Cache-Control: no-store`.
//! * No persistence: nothing is written (store, profile.json, vault). The only store access is one read
//!   of the profile's saved proxy when `profileId` is given without `proxy`. No runtime op lock is taken,
//!   so a refresh also works while the profile runs: the response then says `running` / `starting` and
//!   the live browser keeps spoofing its launch-time exit (WebRTC, timezone, geolocation) until restart.

use std::collections::HashSet;
use std::error::Error as StdError;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderValue, ACCEPT, LOCATION};
use reqwest::{redirect, Url};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use kameleo_core::store::canonical_profile_id;
use kameleo_proxy::{test_proxy_connection_full, DiagnosticStep, ProxyTestResult};

use crate::vault::no_store;
use crate::{parse_proxy_fields, AppState, ProxyFields};

/// The Windows system proxy (env override / registry), read fresh per request.
pub(crate) mod system_proxy;
use system_proxy::{ProxyEndpoint, SystemProxyConfig};

/// Route-specific request body limit.
pub(crate) const BODY_LIMIT: usize = 64 * 1024;
const MAX_URL_LEN: usize = 2048;
const MAX_REDIRECTS: usize = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// The system proxy must accept a TCP connection within this time, else the refresh goes direct.
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
/// At most this much of the provider's answer is read; the connection is then dropped.
const MAX_BODY_READ: usize = 64 * 1024;
const SNIPPET_CHARS: usize = 300;
/// URL parts shorter than this are not redacted from the snippet (`id=7` stays readable).
const MIN_REDACT_CHARS: usize = 4;
const SETTLE_DEFAULT_MS: u64 = 2_000;
const SETTLE_MAX_MS: u64 = 15_000;
const TEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Per-step timeout handed to `test_proxy_connection_full` (same as `/api/tools/test-proxy`).
const TEST_STEP_SECS: u64 = 5;
/// A generic browser UA: some provider WAFs reject requests without one, and an engine-specific UA would
/// tell the provider which software is used.
const USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
/// Alibaba Cloud ECS metadata endpoint (inside CGNAT 100.64/10, which is otherwise allowed).
const CLOUD_METADATA_V4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 200);
/// AWS IPv6 instance metadata endpoint `fd00:ec2::254` (inside the otherwise allowed ULA range).
const CLOUD_METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

// ------------------------------------------------------------------------------------------------
// Result codes
// ------------------------------------------------------------------------------------------------

/// Why a refresh call failed (`refresh.code`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshCode {
    Timeout,
    Dns,
    BlockedAddress,
    Connect,
    RedirectBlocked,
    HttpStatus,
    ProviderFailed,
    /// The request went to the system proxy and the connection / tunnel through it failed (`CONNECT`
    /// answered non-2xx or 407, the proxy closed the connection or refused it).
    ProxyConnect,
}

impl RefreshCode {
    fn as_str(self) -> &'static str {
        match self {
            RefreshCode::Timeout => "timeout",
            RefreshCode::Dns => "dns",
            RefreshCode::BlockedAddress => "blocked_address",
            RefreshCode::Connect => "connect",
            RefreshCode::RedirectBlocked => "redirect_blocked",
            RefreshCode::HttpStatus => "http_status",
            RefreshCode::ProviderFailed => "provider_failed",
            RefreshCode::ProxyConnect => "proxy_connect",
        }
    }

    /// Fixed sentence per code: never derived from a `reqwest::Error`, never containing the URL.
    fn message(self) -> &'static str {
        match self {
            RefreshCode::Timeout => "The refresh link did not answer in time",
            RefreshCode::Dns => "The host name of the refresh link did not resolve",
            RefreshCode::BlockedAddress => "The refresh link resolves to an address the engine refuses to contact",
            RefreshCode::Connect => "Could not connect to the server of the refresh link",
            RefreshCode::RedirectBlocked => "The refresh link redirected to a refused location or redirected too often",
            RefreshCode::HttpStatus => "The provider answered with an HTTP error status",
            RefreshCode::ProviderFailed => "The provider reported that the refresh failed",
            RefreshCode::ProxyConnect => "Could not connect through the system proxy",
        }
    }
}

/// How the provider was contacted (`refresh.route`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    Direct,
    SystemProxy,
}

impl Route {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Route::Direct => "direct",
            Route::SystemProxy => "system_proxy",
        }
    }
}

/// Why `route: "auto"` went direct (`refresh.routeNote`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RouteNote {
    NoSystemProxy,
    Unsupported,
    Bypassed,
    Refused,
    Unreachable,
}

impl RouteNote {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            RouteNote::NoSystemProxy => "no_system_proxy",
            RouteNote::Unsupported => "system_proxy_unsupported",
            RouteNote::Bypassed => "bypassed",
            RouteNote::Refused => "system_proxy_refused",
            RouteNote::Unreachable => "system_proxy_unreachable",
        }
    }
}

/// `refresh.route` / `refresh.proxy` / `refresh.routeNote`: the route of the ORIGINAL request (a redirect hop
/// may go direct, see [`ProxiedCall`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RouteInfo {
    pub(crate) route: Route,
    /// `host:port` of the system proxy used, never its credentials.
    pub(crate) proxy: Option<String>,
    pub(crate) note: Option<RouteNote>,
}

impl RouteInfo {
    pub(crate) fn direct(note: Option<RouteNote>) -> Self {
        Self {
            route: Route::Direct,
            proxy: None,
            note,
        }
    }

    pub(crate) fn system_proxy(proxy: &ProxyEndpoint) -> Self {
        Self {
            route: Route::SystemProxy,
            proxy: Some(proxy.display()),
            note: None,
        }
    }
}

/// Outcome of the one provider call (`refresh` object of the response).
struct RefreshOutcome {
    ok: bool,
    http_status: Option<u16>,
    elapsed_ms: u64,
    code: Option<RefreshCode>,
    error: Option<String>,
    body: Option<String>,
    route: RouteInfo,
}

impl RefreshOutcome {
    fn failed(code: RefreshCode, http_status: Option<u16>, elapsed_ms: u64, body: Option<String>) -> Self {
        let error = match (code, http_status) {
            (RefreshCode::HttpStatus, Some(s)) => format!("Provider answered HTTP {s}"),
            _ => code.message().to_string(),
        };
        Self {
            ok: false,
            http_status,
            elapsed_ms,
            code: Some(code),
            error: Some(error),
            body,
            route: RouteInfo::direct(None),
        }
    }

    fn with_route(mut self, route: RouteInfo) -> Self {
        self.route = route;
        self
    }

    fn to_json(&self) -> Value {
        json!({
            "ok": self.ok,
            "httpStatus": self.http_status,
            "elapsedMs": self.elapsed_ms,
            "code": self.code.map(RefreshCode::as_str),
            "error": self.error,
            "body": self.body,
            "route": match self.route.route {
                Route::Direct => "direct",
                Route::SystemProxy => "system_proxy",
            },
            "proxy": self.route.proxy,
            "routeNote": self.route.note.map(RouteNote::as_str),
        })
    }
}

/// Error response `{"error": msg, "code": code}` (the extra `code` follows the vault's precedent), never
/// cacheable.
fn err(status: StatusCode, code: &'static str, msg: impl fmt::Display) -> Response {
    no_store((status, Json(json!({ "error": msg.to_string(), "code": code }))).into_response())
}

// ------------------------------------------------------------------------------------------------
// Request parsing
// ------------------------------------------------------------------------------------------------

/// Parse the refresh link. Whitespace / control characters are rejected (not stripped) before parsing;
/// the WHATWG parser then normalizes hex / octal / decimal IPv4 spellings and IDN hosts. Userinfo is
/// allowed (reqwest turns it into Basic auth and drops it on cross-host redirects).
fn parse_refresh_url(raw: &str) -> Result<Url, &'static str> {
    if raw.is_empty() {
        return Err("refreshUrl is empty");
    }
    if raw.len() > MAX_URL_LEN {
        return Err("refreshUrl is too long (max 2048 bytes)");
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("refreshUrl must not contain whitespace or control characters");
    }
    let url = Url::parse(raw).map_err(|_| "refreshUrl is not a valid absolute URL")?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("refreshUrl must use http:// or https://");
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err("refreshUrl has no host");
    }
    Ok(url)
}

/// Proxy whose exit is re-tested after a successful refresh.
enum TestProxy {
    None,
    Given(ProxyFields),
    /// The stored profile's `proxy` is not an object / has wrong field types: no test
    /// (`testSkipped: "invalid_stored_proxy"`); starting that profile fails closed anyway.
    InvalidStored,
}

/// `route` of the request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteRequest {
    /// Follow the system proxy when one is configured and usable for this link (default).
    Auto,
    /// Never any proxy (the behaviour before v2.1.4).
    Direct,
}

struct RefreshRequest {
    url: Url,
    proxy: Option<ProxyFields>,
    profile_id: Option<String>,
    check_ip: bool,
    settle: Duration,
    route: RouteRequest,
}

impl RefreshRequest {
    fn parse(body: &Value) -> Result<Self, Response> {
        let bad_body = |msg: &str| err(StatusCode::BAD_REQUEST, "invalid_body", msg);
        let Some(obj) = body.as_object() else {
            return Err(bad_body("Body must be a JSON object"));
        };
        let Some(raw_url) = obj.get("refreshUrl").and_then(Value::as_str) else {
            return Err(bad_body("refreshUrl is required (string)"));
        };
        let url = parse_refresh_url(raw_url).map_err(|m| err(StatusCode::BAD_REQUEST, "invalid_url", m))?;
        let check_ip = match obj.get("checkIp") {
            None | Some(Value::Null) => true,
            Some(v) => v.as_bool().ok_or_else(|| bad_body("Invalid checkIp (must be boolean)"))?,
        };
        let settle_ms = match obj.get("settleMs") {
            None | Some(Value::Null) => SETTLE_DEFAULT_MS,
            Some(v) => v
                .as_u64()
                .filter(|ms| *ms <= SETTLE_MAX_MS)
                .ok_or_else(|| bad_body("Invalid settleMs (must be an integer 0..=15000)"))?,
        };
        let profile_id = match obj.get("profileId") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let raw = v.as_str().ok_or_else(|| bad_body("Invalid profileId (must be string)"))?;
                let id = canonical_profile_id(raw)
                    .ok_or_else(|| err(StatusCode::BAD_REQUEST, "invalid_profile_id", "Invalid profileId"))?;
                Some(id)
            }
        };
        // A non-object `proxy` would silently read as "no proxy" through the field parser (every
        // `Value::get` on a string is None) and skip the IP check: reject it instead (critique #3).
        let proxy = match obj.get("proxy") {
            None | Some(Value::Null) => None,
            Some(v) if v.is_object() => Some(
                parse_proxy_fields(v).map_err(|m| err(StatusCode::BAD_REQUEST, "invalid_proxy", m))?,
            ),
            Some(_) => {
                return Err(err(StatusCode::BAD_REQUEST, "invalid_proxy", "Invalid proxy (must be an object)"));
            }
        };
        let route = match obj.get("route") {
            None | Some(Value::Null) => RouteRequest::Auto,
            Some(Value::String(s)) if s == "auto" => RouteRequest::Auto,
            Some(Value::String(s)) if s == "direct" => RouteRequest::Direct,
            Some(_) => return Err(bad_body("Invalid route (must be \"auto\" or \"direct\")")),
        };
        Ok(Self {
            url,
            proxy,
            profile_id,
            check_ip,
            settle: Duration::from_millis(settle_ms),
            route,
        })
    }
}

// ------------------------------------------------------------------------------------------------
// Address policy
// ------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IpClass {
    /// Never contacted: unspecified, multicast, broadcast / reserved, link-local, cloud metadata.
    Forbidden,
    Loopback,
    /// Public, RFC 1918, CGNAT, ULA, ...
    Other,
}

pub(crate) fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => match embedded_v4(v6) {
            Some(v4) => classify_v4(v4),
            None => classify_v6(v6),
        },
    }
}

fn classify_v4(ip: Ipv4Addr) -> IpClass {
    let o = ip.octets();
    // 0/8 "this network" (incl. 0.0.0.0), 224/4 multicast, 240/4 reserved (incl. 255.255.255.255).
    if o[0] == 0 || ip.is_multicast() || o[0] >= 240 || ip.is_link_local() || ip == CLOUD_METADATA_V4 {
        IpClass::Forbidden
    } else if ip.is_loopback() {
        IpClass::Loopback
    } else {
        IpClass::Other
    }
}

fn classify_v6(ip: Ipv6Addr) -> IpClass {
    let link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
    if ip.is_unspecified() || ip.is_multicast() || link_local || ip == CLOUD_METADATA_V6 {
        IpClass::Forbidden
    } else if ip.is_loopback() {
        IpClass::Loopback
    } else {
        IpClass::Other
    }
}

/// IPv4 carried inside an IPv6 address that the OS stack may route to that IPv4: IPv4-mapped
/// (`::ffff:a.b.c.d`), IPv4-compatible (`::a.b.c.d`, except `::` / `::1`) and NAT64 (`64:ff9b::/96`).
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    let tail = || Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
    if s[..5] == [0; 5] && s[5] == 0xffff {
        return Some(tail());
    }
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4] {
        return Some(tail());
    }
    if s[..6] == [0; 6] && !ip.is_unspecified() && !ip.is_loopback() {
        return Some(tail());
    }
    None
}

/// `localhost` / `*.localhost`, any case, optional trailing dot (RFC 6761: always loopback).
pub(crate) fn is_localhost_name(host: &str) -> bool {
    let h = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    h == "localhost" || h.ends_with(".localhost")
}

enum HostKind {
    Ip(IpAddr),
    LocalhostName,
    Dns,
}

fn host_kind(url: &Url) -> Option<HostKind> {
    let raw = url.host_str()?;
    let h = raw.strip_prefix('[').and_then(|r| r.strip_suffix(']')).unwrap_or(raw);
    if let Ok(ip) = h.parse::<IpAddr>() {
        Some(HostKind::Ip(ip))
    } else if is_localhost_name(h) {
        Some(HostKind::LocalhostName)
    } else {
        Some(HostKind::Dns)
    }
}

fn is_loopback_host(url: &Url) -> bool {
    match host_kind(url) {
        Some(HostKind::LocalhostName) => true,
        Some(HostKind::Ip(ip)) => classify_ip(ip) == IpClass::Loopback,
        _ => false,
    }
}

/// URL-level policy for the original link (`hop == false`) and every redirect hop. Names are checked
/// again by [`GuardedResolver`] on the addresses actually connected to (hyper skips the resolver for IP
/// literals, which is why literals are checked here).
struct AddrPolicy {
    /// The original URL names loopback literally: only then may redirect hops stay on loopback.
    origin_loopback: bool,
    /// The engine's own port and the loopback ports owned by running profiles, snapshotted per request.
    blocked_loopback_ports: HashSet<u16>,
}

impl AddrPolicy {
    fn new(origin: &Url, blocked_loopback_ports: HashSet<u16>) -> Self {
        Self {
            origin_loopback: is_loopback_host(origin),
            blocked_loopback_ports,
        }
    }

    fn check(&self, url: &Url, hop: bool) -> Result<(), RefreshCode> {
        let refused = if hop {
            RefreshCode::RedirectBlocked
        } else {
            RefreshCode::BlockedAddress
        };
        if !matches!(url.scheme(), "http" | "https") {
            return Err(refused);
        }
        match host_kind(url) {
            None => return Err(refused),
            Some(HostKind::Dns) => return Ok(()),
            Some(HostKind::LocalhostName) => {}
            Some(HostKind::Ip(ip)) => match classify_ip(ip) {
                IpClass::Forbidden => return Err(refused),
                IpClass::Other => return Ok(()),
                IpClass::Loopback => {}
            },
        }
        if hop && !self.origin_loopback {
            return Err(refused);
        }
        // `port()` is None for a default port (`http://127.0.0.1/`): compare the effective one.
        match url.port_or_known_default() {
            Some(port) if !self.blocked_loopback_ports.contains(&port) => Ok(()),
            _ => Err(refused),
        }
    }
}

/// Decision of the custom redirect policy: at most [`MAX_REDIRECTS`] hops (`previous` holds every URL
/// requested so far, the original first), never https -> http, every hop re-checked and, like the
/// original link, at most [`MAX_URL_LEN`] bytes long (the final URL feeds [`redact_snippet`]'s tokens,
/// so a provider-chosen ~64 KiB `Location` must not multiply its work).
fn redirect_allowed(policy: &AddrPolicy, next: &Url, previous: &[Url]) -> bool {
    let downgrade = next.scheme() == "http" && previous.last().is_some_and(|p| p.scheme() == "https");
    previous.len() <= MAX_REDIRECTS
        && !downgrade
        && next.as_str().len() <= MAX_URL_LEN
        && policy.check(next, true).is_ok()
}

#[derive(Debug)]
struct RedirectRefused;

impl fmt::Display for RedirectRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("redirect refused")
    }
}

impl StdError for RedirectRefused {}

/// Resolver refusal; recovered by downcast from the `reqwest::Error` source chain to pick the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsRefusal {
    NotFound,
    Blocked,
}

impl fmt::Display for DnsRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DnsRefusal::NotFound => "host name did not resolve",
            DnsRefusal::Blocked => "host name resolved only to refused addresses",
        })
    }
}

impl StdError for DnsRefusal {}

/// Keep only the addresses a refresh may connect to. `localhost` names get the fixed loopback pair (the
/// hosts file is never consulted); any other name keeps only [`IpClass::Other`] addresses, so a DNS name
/// can never reach loopback (DNS rebinding) or a forbidden range.
fn filter_resolved(host: &str, addrs: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, DnsRefusal> {
    if is_localhost_name(host) {
        return Ok(vec![
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        ]);
    }
    if addrs.is_empty() {
        return Err(DnsRefusal::NotFound);
    }
    let kept: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|a| classify_ip(a.ip()) == IpClass::Other)
        .collect();
    if kept.is_empty() {
        Err(DnsRefusal::Blocked)
    } else {
        Ok(kept)
    }
}

fn resolved_or_refused(host: &str, addrs: Vec<SocketAddr>) -> Result<Addrs, Box<dyn StdError + Send + Sync>> {
    match filter_resolved(host, addrs) {
        Ok(kept) => Ok(Box::new(kept.into_iter())),
        Err(refusal) => Err(Box::new(refusal)),
    }
}

/// System resolver plus [`filter_resolved`] for every name the refresh client connects to.
struct GuardedResolver;

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = if is_localhost_name(&host) {
                Vec::new()
            } else {
                match tokio::net::lookup_host((host.as_str(), 0)).await {
                    Ok(it) => it.collect(),
                    Err(_) => Vec::new(),
                }
            };
            resolved_or_refused(&host, addrs)
        })
    }
}

// ------------------------------------------------------------------------------------------------
// System proxy route decision (`route: "auto"`)
// ------------------------------------------------------------------------------------------------

/// Loopback, RFC 1918, CGNAT (100.64/10), link-local, ULA (fc00::/7): a target that is never sent through
/// the system proxy (4G-modem controllers, local proxy managers).
pub(crate) fn is_local_ip(ip: IpAddr) -> bool {
    fn v4(ip: Ipv4Addr) -> bool {
        let o = ip.octets();
        ip.is_loopback() || ip.is_private() || ip.is_link_local() || (o[0] == 100 && (o[1] & 0xc0) == 64)
    }
    match ip {
        IpAddr::V4(ip4) => v4(ip4),
        IpAddr::V6(ip6) => match embedded_v4(ip6) {
            Some(ip4) => v4(ip4),
            None => {
                let s0 = ip6.segments()[0];
                ip6.is_loopback() || (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80
            }
        },
    }
}

/// The link's host itself keeps it off the proxy: it matches `ProxyOverride`, is a local / LAN IP literal
/// or a `localhost` name.
pub(crate) fn target_bypassed(sys: &SystemProxyConfig, url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return true;
    };
    if system_proxy::bypass_matches(&sys.bypass, host) {
        return true;
    }
    match host_kind(url) {
        Some(HostKind::Ip(ip)) => is_local_ip(ip),
        Some(HostKind::LocalhostName) | None => true,
        Some(HostKind::Dns) => false,
    }
}

/// Local pre-resolution of a name that would be sent through the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreResolved {
    /// Nothing resolved locally (poisoned / blocked local DNS): the proxy resolves it.
    Unresolved,
    /// A loopback / refused address ([`IpClass::Loopback`] / [`IpClass::Forbidden`]) and not [`Self::Lan`]:
    /// never sent through the proxy, which resolves the name again and may pick exactly that address.
    Refused,
    /// Every usable address ([`filter_resolved`]) is local / LAN: that request goes direct, where
    /// [`GuardedResolver`] drops the loopback / refused ones.
    Lan,
    /// Only usable addresses, at least one of them public: through the proxy.
    Public,
}

fn classify_pre_resolved(host: &str, ips: Vec<IpAddr>) -> PreResolved {
    let any_refused = ips.iter().any(|ip| classify_ip(*ip) != IpClass::Other);
    let addrs: Vec<SocketAddr> = ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect();
    match filter_resolved(host, addrs) {
        Err(DnsRefusal::NotFound) => PreResolved::Unresolved,
        Err(DnsRefusal::Blocked) => PreResolved::Refused,
        Ok(kept) if kept.iter().all(|a| is_local_ip(a.ip())) => PreResolved::Lan,
        // Dropping the refused address protects only the direct path (GuardedResolver connects to the kept
        // ones); the proxy gets the NAME and may resolve it to 127.0.0.1 / 169.254.169.254.
        Ok(_) if any_refused => PreResolved::Refused,
        Ok(_) => PreResolved::Public,
    }
}

/// The system proxy's own address is refused when it is a forbidden-class address (unspecified,
/// multicast, link-local, cloud metadata ...) or loopback on the engine's port or a port owned by a
/// running profile. Loopback on any other port (Clash's `127.0.0.1:7890`) is the normal case.
fn proxy_addr_refused(ip: IpAddr, port: u16, blocked_loopback_ports: &HashSet<u16>) -> bool {
    match classify_ip(ip) {
        IpClass::Forbidden => true,
        IpClass::Loopback => blocked_loopback_ports.contains(&port),
        IpClass::Other => false,
    }
}

type LookupFuture = Pin<Box<dyn Future<Output = Vec<IpAddr>> + Send>>;

/// Plain name lookup (no filtering): the system proxy's own host name and the pre-resolution of links sent
/// through it. Injectable so tests never depend on real DNS.
trait Lookup: Send + Sync {
    fn lookup(&self, host: &str) -> LookupFuture;
}

/// The system resolver, bounded by [`CONNECT_TIMEOUT`]; an error or a timeout is "nothing resolved".
struct SystemLookup;

impl Lookup for SystemLookup {
    fn lookup(&self, host: &str) -> LookupFuture {
        let host = host.to_string();
        Box::pin(async move {
            match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host.as_str(), 0))).await {
                Ok(Ok(it)) => it.map(|a| a.ip()).collect(),
                _ => Vec::new(),
            }
        })
    }
}

/// Route decision from the configuration alone (pure): the proxy to try for the link's scheme and whether
/// the link's host bypasses it, or direct with the note.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StaticRoute<'a> {
    Direct(RouteNote),
    Candidate { proxy: &'a ProxyEndpoint, bypass: bool },
}

pub(crate) fn static_route<'a>(sys: &'a SystemProxyConfig, target: &Url) -> StaticRoute<'a> {
    match sys.proxy_for(target.scheme()) {
        Some(proxy) => StaticRoute::Candidate {
            proxy,
            bypass: target_bypassed(sys, target),
        },
        // SOCKS / PAC / an unparsable entry: the system would use a proxy the refresh cannot speak.
        None if sys.names_unusable_proxy() => StaticRoute::Direct(RouteNote::Unsupported),
        // Switched off, or nothing for this scheme (only `http=` for an https link): the system goes
        // direct too.
        None => StaticRoute::Direct(RouteNote::NoSystemProxy),
    }
}

/// The system proxy after the refusal check and a successful TCP probe, pinned to the probed address (its
/// name is never resolved again).
#[derive(Debug, Clone)]
pub(crate) struct PreparedProxy {
    pub(crate) endpoint: ProxyEndpoint,
    pub(crate) addr: SocketAddr,
}

/// Resolve and TCP-probe `proxy` using the system resolver (shared with `updater`).
pub(crate) async fn prepare_system_proxy(
    proxy: &ProxyEndpoint,
    blocked_loopback_ports: &HashSet<u16>,
    probe_timeout: Duration,
) -> Result<PreparedProxy, RouteNote> {
    prepare_proxy(proxy, blocked_loopback_ports, &SystemLookup, probe_timeout).await
}

/// Resolve the proxy's host (`localhost` names: the fixed loopback pair, IP literals: as written), refuse it
/// when ANY address is refused ([`proxy_addr_refused`]), else connect to the addresses in turn; the first
/// that accepts is used. One `probe_timeout` bounds the lookup and the connection attempts together.
async fn prepare_proxy(
    proxy: &ProxyEndpoint,
    blocked_loopback_ports: &HashSet<u16>,
    lookup: &dyn Lookup,
    probe_timeout: Duration,
) -> Result<PreparedProxy, RouteNote> {
    let deadline = Instant::now() + probe_timeout;
    let host = proxy.bare_host();
    let ips: Vec<IpAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![ip]
    } else if is_localhost_name(host) {
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)]
    } else {
        tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), lookup.lookup(host))
            .await
            .unwrap_or_default()
    };
    if ips.iter().any(|ip| proxy_addr_refused(*ip, proxy.port, blocked_loopback_ports)) {
        return Err(RouteNote::Refused);
    }
    for ip in ips {
        let addr = SocketAddr::new(ip, proxy.port);
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        if let Ok(Ok(probe)) = tokio::time::timeout(left, tokio::net::TcpStream::connect(addr)).await {
            drop(probe);
            return Ok(PreparedProxy {
                endpoint: proxy.clone(),
                addr,
            });
        }
    }
    Err(RouteNote::Unreachable)
}

/// Pre-resolve the link's host when it is a DNS name (IP literals are judged by [`AddrPolicy`] and
/// [`target_bypassed`]).
async fn pre_resolve(url: &Url, lookup: &dyn Lookup) -> PreResolved {
    match (host_kind(url), url.host_str()) {
        (Some(HostKind::Dns), Some(host)) => classify_pre_resolved(host, lookup.lookup(host).await),
        _ => PreResolved::Public,
    }
}

/// What `route: "auto"` does with the original link.
#[derive(Debug)]
enum Plan {
    Direct(Option<RouteNote>),
    Proxy(PreparedProxy),
    /// The proxy is usable, but the link's name pre-resolved to a loopback / refused address
    /// ([`PreResolved::Refused`]): nothing is sent (`blocked_address`).
    Blocked,
}

/// The decision for `route: "auto"`, in the precedence of the module doc. Nothing is sent to the provider
/// or through the proxy here (the probe only opens and closes a TCP connection to the proxy). A link that
/// bypasses the proxy is decided before the proxy is looked at, so a dead proxy (Clash closed, its flag
/// left on) neither delays it nor changes its note.
async fn plan_auto(
    sys: &SystemProxyConfig,
    url: &Url,
    blocked_loopback_ports: &HashSet<u16>,
    out: &Outbound,
) -> Plan {
    let (proxy, bypass) = match static_route(sys, url) {
        StaticRoute::Direct(note) => return Plan::Direct(Some(note)),
        StaticRoute::Candidate { proxy, bypass } => (proxy, bypass),
    };
    if bypass {
        return Plan::Direct(Some(RouteNote::Bypassed));
    }
    let pre = pre_resolve(url, out.lookup.as_ref()).await;
    if pre == PreResolved::Lan {
        return Plan::Direct(Some(RouteNote::Bypassed));
    }
    let prepared = match prepare_proxy(proxy, blocked_loopback_ports, out.lookup.as_ref(), out.probe_timeout).await {
        Ok(p) => p,
        // Direct like any other link: `GuardedResolver` judges a refused name as on the direct path.
        Err(note) => return Plan::Direct(Some(note)),
    };
    match pre {
        PreResolved::Refused => Plan::Blocked,
        PreResolved::Unresolved | PreResolved::Public | PreResolved::Lan => Plan::Proxy(prepared),
    }
}

// ------------------------------------------------------------------------------------------------
// The provider call
// ------------------------------------------------------------------------------------------------

/// Dedicated per-request direct client (production: [`GuardedResolver`], [`CONNECT_TIMEOUT`],
/// [`REQUEST_TIMEOUT`], see [`Outbound`]): AppState.http follows 10 redirects with Referer on, so it is not
/// reused. Never call `connection_verbose` (it trace-logs raw request bytes, i.e. the URL).
fn build_client_with<R: Resolve + 'static>(
    policy: Arc<AddrPolicy>,
    resolver: Arc<R>,
    connect_timeout: Duration,
    total_timeout: Duration,
) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        // Direct, like the engine's other outbound clients (see the design's open question on system proxies).
        .no_proxy()
        // reqwest's default Referer on redirects would forward the secret query string to the next hop.
        .referer(false)
        .redirect(redirect::Policy::custom(move |attempt| {
            if redirect_allowed(&policy, attempt.url(), attempt.previous()) {
                attempt.follow()
            } else {
                attempt.error(RedirectRefused)
            }
        }))
        .connect_timeout(connect_timeout)
        .timeout(total_timeout)
        .pool_max_idle_per_host(0)
        .user_agent(USER_AGENT)
        .dns_resolver(resolver)
        .build()
}

fn dns_refusal_in_chain(e: &(dyn StdError + 'static)) -> Option<DnsRefusal> {
    let mut cur = Some(e);
    while let Some(err) = cur {
        if let Some(r) = err.downcast_ref::<DnsRefusal>() {
            return Some(*r);
        }
        cur = err.source();
    }
    None
}

/// Map a transport error to a code WITHOUT formatting it (reqwest's Display / Debug include the URL).
fn classify_error(e: &reqwest::Error) -> RefreshCode {
    if e.is_timeout() {
        return RefreshCode::Timeout;
    }
    match dns_refusal_in_chain(e) {
        Some(DnsRefusal::NotFound) => return RefreshCode::Dns,
        Some(DnsRefusal::Blocked) => return RefreshCode::BlockedAddress,
        None => {}
    }
    if e.is_redirect() {
        return RefreshCode::RedirectBlocked;
    }
    RefreshCode::Connect
}

/// hyper-util's `CONNECT` tunnel error. It is not exported by name, so it is named through the `Service`
/// impl of hyper-util's `Tunnel` connector (what reqwest uses for an https link through an HTTP proxy).
type TunnelError = <hyper_util::client::legacy::connect::proxy::Tunnel<
    hyper_util::client::legacy::connect::HttpConnector,
> as tower_service::Service<axum::http::Uri>>::Error;

/// The `CONNECT` to the proxy failed: TCP to the proxy, a non-2xx / 407 answer, or the proxy closed the
/// connection before the tunnel stood.
pub(crate) fn tunnel_failed(e: &(dyn StdError + 'static)) -> bool {
    let mut cur = Some(e);
    while let Some(err) = cur {
        if err.is::<TunnelError>() {
            return true;
        }
        cur = err.source();
    }
    false
}

/// A transport error of a request sent to the system proxy, mapped WITHOUT formatting it. An http link is
/// spoken to the proxy itself (absolute-form `GET`), so every failure before an answer is the proxy's; for
/// an https link only a failed `CONNECT` is (a TLS / connection failure after the tunnel stood is the
/// provider's: `connect`, as on the direct path).
fn classify_proxied_error(e: &reqwest::Error, target: &Url) -> RefreshCode {
    if e.is_timeout() {
        return RefreshCode::Timeout;
    }
    if target.scheme() == "http" || tunnel_failed(e) {
        return RefreshCode::ProxyConnect;
    }
    classify_error(e)
}

/// The injectable parts of the outbound call. Production ([`Outbound::production`]): [`GuardedResolver`],
/// [`SystemLookup`] and the fixed timeouts; tests swap the resolvers and shorten the timeouts.
struct Outbound {
    /// Resolver of every direct client.
    direct_resolver: Arc<dyn Resolve>,
    /// The proxy's own host name and the pre-resolution of links sent through it.
    lookup: Arc<dyn Lookup>,
    connect_timeout: Duration,
    total_timeout: Duration,
    probe_timeout: Duration,
}

impl Outbound {
    fn production() -> Self {
        Self {
            direct_resolver: Arc::new(GuardedResolver),
            lookup: Arc::new(SystemLookup),
            connect_timeout: CONNECT_TIMEOUT,
            total_timeout: REQUEST_TIMEOUT,
            probe_timeout: PROBE_TIMEOUT,
        }
    }

    fn direct_resolver(&self) -> Arc<SharedResolver> {
        Arc::new(SharedResolver(self.direct_resolver.clone()))
    }
}

/// `Arc<dyn Resolve>` as the sized resolver `ClientBuilder::dns_resolver` takes.
struct SharedResolver(Arc<dyn Resolve>);

impl Resolve for SharedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        self.0.resolve(name)
    }
}

/// Resolver of the proxied client: through an HTTP proxy reqwest hands the link's host to the proxy and the
/// proxy itself is an IP literal, so nothing is ever resolved locally. Fails closed should that change.
struct NoLocalResolver;

impl Resolve for NoLocalResolver {
    fn resolve(&self, _name: Name) -> Resolving {
        Box::pin(async { Err(Box::new(DnsRefusal::Blocked) as Box<dyn StdError + Send + Sync>) })
    }
}

/// Client for requests through the system proxy, pinned to the probed address, the proxy's credentials as
/// `Proxy-Authorization`. No redirects ([`ProxiedCall`] follows them), no Referer, never
/// `connection_verbose`, no environment proxies.
fn build_proxy_client(proxy: &PreparedProxy, out: &Outbound) -> reqwest::Result<reqwest::Client> {
    let mut p = reqwest::Proxy::all(format!("http://{}", proxy.addr))?;
    if let Some((user, pass)) = proxy.endpoint.credentials() {
        p = p.basic_auth(user, pass);
    }
    reqwest::Client::builder()
        .no_proxy()
        .proxy(p)
        .referer(false)
        .redirect(redirect::Policy::none())
        .connect_timeout(out.connect_timeout)
        .timeout(out.total_timeout)
        .pool_max_idle_per_host(0)
        .user_agent(USER_AGENT)
        .dns_resolver(Arc::new(NoLocalResolver))
        .build()
}

/// Direct client for the hops of a proxied chain that bypass the proxy (LAN): [`build_client_with`] without
/// redirects ([`ProxiedCall`] follows them).
fn build_direct_hop_client(out: &Outbound) -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .referer(false)
        .redirect(redirect::Policy::none())
        .connect_timeout(out.connect_timeout)
        .timeout(out.total_timeout)
        .pool_max_idle_per_host(0)
        .user_agent(USER_AGENT)
        .dns_resolver(out.direct_resolver())
        .build()
}

fn elapsed_ms(t0: Instant) -> u64 {
    u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// One `GET` of the refresh link. Success = 2xx and the answer is not a JSON failure object.
async fn call_refresh_url(client: &reqwest::Client, url: Url) -> RefreshOutcome {
    let t0 = Instant::now();
    let resp = match client
        .get(url.clone())
        .header(ACCEPT, HeaderValue::from_static("*/*"))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return RefreshOutcome::failed(classify_error(&e), None, elapsed_ms(t0), None),
    };
    let final_url = resp.url().clone();
    read_answer(resp, t0, &[&url, &final_url], false).await
}

/// Read at most [`MAX_BODY_READ`] of the answer and judge it. `urls` (every URL of the chain: original
/// first, final last) feed the snippet redaction; with `via_proxy` an HTTP 407 is the proxy's own answer
/// (`proxy_connect`).
async fn read_answer(mut resp: reqwest::Response, t0: Instant, urls: &[&Url], via_proxy: bool) -> RefreshOutcome {
    let status = resp.status().as_u16();
    let mut body: Vec<u8> = Vec::new();
    let mut body_timed_out = false;
    while body.len() < MAX_BODY_READ {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let take = chunk.len().min(MAX_BODY_READ - body.len());
                body.extend_from_slice(&chunk[..take]);
            }
            Ok(None) => break,
            // The provider already answered with a status: a connection dropped mid-body keeps what was
            // read; only running out of time fails the refresh.
            Err(e) => {
                body_timed_out = e.is_timeout();
                break;
            }
        }
    }
    // Nothing is pooled (`pool_max_idle_per_host(0)`): dropping the response closes the connection, so
    // the rest of an oversized answer is never read.
    drop(resp);
    let ms = elapsed_ms(t0);
    let snippet = redact_snippet(&body, urls);
    if body_timed_out {
        return RefreshOutcome::failed(RefreshCode::Timeout, Some(status), ms, snippet);
    }
    if via_proxy && status == 407 {
        return RefreshOutcome::failed(RefreshCode::ProxyConnect, Some(status), ms, snippet);
    }
    if !(200..300).contains(&status) {
        return RefreshOutcome::failed(RefreshCode::HttpStatus, Some(status), ms, snippet);
    }
    if provider_reported_failure(&body) {
        return RefreshOutcome::failed(RefreshCode::ProviderFailed, Some(status), ms, snippet);
    }
    RefreshOutcome {
        ok: true,
        http_status: Some(status),
        elapsed_ms: ms,
        code: None,
        error: None,
        body: snippet,
        route: RouteInfo::direct(None),
    }
}

/// The redirect target of an answer, resolved against the requested URL, like reqwest's own redirect
/// handling: 301 / 302 / 303 / 307 / 308 with a UTF-8 `Location` that joins to a URL; anything else is the
/// final answer.
fn redirect_location(resp: &reqwest::Response, current: &Url) -> Option<Url> {
    if !matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let raw = resp.headers().get(LOCATION)?;
    current.join(std::str::from_utf8(raw.as_bytes()).ok()?).ok()
}

/// Which client sends one request of a proxied chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leg {
    /// Index into [`ProxiedCall::clients`].
    Proxy(usize),
    Direct,
}

/// The provider call through the system proxy. reqwest's redirect policy is synchronous and cannot
/// pre-resolve, so redirects are followed here: at most [`MAX_REDIRECTS`], each hop checked by
/// [`redirect_allowed`] (hop count, never https -> http, [`MAX_URL_LEN`], [`AddrPolicy`]) and routed again
/// ([`ProxiedCall::leg_for`]: bypass rules and pre-resolution, a name resolving to a refused address
/// ([`PreResolved::Refused`]) is `redirect_blocked` before anything is sent), no Referer, one deadline of
/// `total_timeout` for the whole chain.
struct ProxiedCall<'a> {
    policy: Arc<AddrPolicy>,
    sys: &'a SystemProxyConfig,
    out: &'a Outbound,
    route: RouteInfo,
    /// Proxies looked at so far with the index of their client; `None` = refused / unreachable (a hop that
    /// would use it goes direct).
    proxies: Vec<(ProxyEndpoint, Option<usize>)>,
    clients: Vec<reqwest::Client>,
    /// Hops that bypass the proxy.
    direct: reqwest::Client,
}

impl<'a> ProxiedCall<'a> {
    fn new(
        first: PreparedProxy,
        sys: &'a SystemProxyConfig,
        policy: Arc<AddrPolicy>,
        out: &'a Outbound,
    ) -> reqwest::Result<Self> {
        let client = build_proxy_client(&first, out)?;
        Ok(Self {
            policy,
            sys,
            out,
            route: RouteInfo::system_proxy(&first.endpoint),
            proxies: vec![(first.endpoint, Some(0))],
            clients: vec![client],
            direct: build_direct_hop_client(out)?,
        })
    }

    /// Route of a redirect hop: the same rules and the same order as [`plan_auto`], minus the notes. A hop
    /// whose scheme has its own `ProxyServer` entry (`http=` / `https=`) prepares that proxy first.
    async fn leg_for(&mut self, url: &Url) -> Result<Leg, RefreshCode> {
        let sys: &'a SystemProxyConfig = self.sys;
        let Some(endpoint) = sys.proxy_for(url.scheme()) else {
            return Ok(Leg::Direct);
        };
        if target_bypassed(sys, url) {
            return Ok(Leg::Direct);
        }
        let pre = pre_resolve(url, self.out.lookup.as_ref()).await;
        if pre == PreResolved::Lan {
            return Ok(Leg::Direct);
        }
        let idx = match self.proxies.iter().find(|(e, _)| e == endpoint) {
            Some((_, idx)) => *idx,
            None => {
                let prepared = prepare_proxy(
                    endpoint,
                    &self.policy.blocked_loopback_ports,
                    self.out.lookup.as_ref(),
                    self.out.probe_timeout,
                )
                .await;
                let idx = match prepared {
                    Ok(p) => {
                        let client = build_proxy_client(&p, self.out).map_err(|_| RefreshCode::Connect)?;
                        self.clients.push(client);
                        Some(self.clients.len() - 1)
                    }
                    Err(_) => None,
                };
                self.proxies.push((endpoint.clone(), idx));
                idx
            }
        };
        match (idx, pre) {
            // That proxy is refused / unreachable: direct, where `GuardedResolver` judges the name.
            (None, _) => Ok(Leg::Direct),
            (Some(_), PreResolved::Refused) => Err(RefreshCode::RedirectBlocked),
            (Some(i), _) => Ok(Leg::Proxy(i)),
        }
    }

    async fn run(mut self, url: Url) -> RefreshOutcome {
        let route = self.route.clone();
        let t0 = Instant::now();
        let deadline = t0 + self.out.total_timeout;
        let failed = |code: RefreshCode| RefreshOutcome::failed(code, None, elapsed_ms(t0), None).with_route(route.clone());
        let mut chain: Vec<Url> = vec![url];
        let mut leg = Leg::Proxy(0);
        loop {
            let current = chain[chain.len() - 1].clone();
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return failed(RefreshCode::Timeout);
            }
            let client = match leg {
                Leg::Proxy(i) => &self.clients[i],
                Leg::Direct => &self.direct,
            };
            let sent = client
                .get(current.clone())
                .header(ACCEPT, HeaderValue::from_static("*/*"))
                .timeout(left)
                .send()
                .await;
            let resp = match sent {
                Ok(r) => r,
                Err(e) => {
                    return failed(match leg {
                        Leg::Proxy(_) => classify_proxied_error(&e, &current),
                        Leg::Direct => classify_error(&e),
                    })
                }
            };
            let Some(next) = redirect_location(&resp, &current) else {
                let urls: Vec<&Url> = chain.iter().collect();
                return read_answer(resp, t0, &urls, matches!(leg, Leg::Proxy(_)))
                    .await
                    .with_route(route.clone());
            };
            drop(resp);
            if !redirect_allowed(&self.policy, &next, &chain) {
                return failed(RefreshCode::RedirectBlocked);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            leg = match tokio::time::timeout(left, self.leg_for(&next)).await {
                Ok(Ok(l)) => l,
                Ok(Err(code)) => return failed(code),
                Err(_) => return failed(RefreshCode::Timeout),
            };
            chain.push(next);
        }
    }
}

/// A refresh ready to run: route decided and clients built (a build failure is the handler's 500, before
/// the refresh window opens). Nothing has been sent to the provider or through the proxy yet.
enum PreparedCall<'a> {
    /// `build_client_with`'s client: the direct path, unchanged since v2.1.3.
    Direct { client: reqwest::Client, route: RouteInfo },
    Proxy(ProxiedCall<'a>),
    /// [`Plan::Blocked`]: nothing is sent anywhere, so the route is `direct` without a proxy or note.
    Blocked,
}

impl<'a> PreparedCall<'a> {
    /// `sys`: the system proxy for `route: "auto"`, `None` for `route: "direct"`.
    async fn prepare(
        sys: Option<&'a SystemProxyConfig>,
        policy: Arc<AddrPolicy>,
        url: &Url,
        out: &'a Outbound,
    ) -> reqwest::Result<PreparedCall<'a>> {
        let direct = |policy: Arc<AddrPolicy>, note: Option<RouteNote>| {
            build_client_with(policy, out.direct_resolver(), out.connect_timeout, out.total_timeout).map(|client| {
                PreparedCall::Direct {
                    client,
                    route: RouteInfo::direct(note),
                }
            })
        };
        let Some(sys) = sys else {
            return direct(policy, None);
        };
        match plan_auto(sys, url, &policy.blocked_loopback_ports, out).await {
            Plan::Direct(note) => direct(policy, note),
            Plan::Blocked => Ok(PreparedCall::Blocked),
            Plan::Proxy(p) => Ok(PreparedCall::Proxy(ProxiedCall::new(p, sys, policy, out)?)),
        }
    }

    async fn run(self, url: Url) -> RefreshOutcome {
        match self {
            PreparedCall::Direct { client, route } => call_refresh_url(&client, url).await.with_route(route),
            PreparedCall::Proxy(call) => call.run(url).await,
            PreparedCall::Blocked => RefreshOutcome::failed(RefreshCode::BlockedAddress, None, 0, None),
        }
    }
}

/// Narrow, provider-agnostic failure detection: a JSON object with `success: false`, `ok: false` or
/// `status` in {fail, failed, error}. Anything else that is 2xx counts as success (the UI compares the
/// exit IP before / after, which is the real signal).
fn provider_reported_failure(body: &[u8]) -> bool {
    let body = body.strip_prefix(b"\xEF\xBB\xBF".as_slice()).unwrap_or(body);
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    let Some(obj) = v.as_object() else {
        return false;
    };
    obj.get("success").and_then(Value::as_bool) == Some(false)
        || obj.get("ok").and_then(Value::as_bool) == Some(false)
        || obj
            .get("status")
            .and_then(Value::as_str)
            .is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "fail" | "failed" | "error"))
}

fn percent_decode_lossy(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = b.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok());
            if let Some(v) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Control characters become spaces, whitespace runs collapse to one space, trimmed.
fn normalize_text(s: &str) -> String {
    let spaced: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    spaced.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `t` as a JSON encoder may echo it inside a string: `\` and `"` always escaped, `/` as `\/` (PHP
/// `json_encode`'s default) and every non-ASCII char as lowercase `\uXXXX` UTF-16 units (PHP, Python
/// `json.dumps`) when asked. `t` is already normalized, so it holds no control characters.
fn json_escaped(t: &str, slash: bool, unicode: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(t.len() + 8);
    for c in t.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '/' if slash => out.push_str("\\/"),
            c if unicode && !c.is_ascii() => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// Snippet of the provider's answer for the UI: every userinfo part, query value and path segment of the
/// URL(s) (raw, percent-decoded and JSON-escaped, see [`json_escaped`]) of at least [`MIN_REDACT_CHARS`]
/// chars becomes `***` (longest first), control characters / whitespace are normalized, then it is cut to
/// [`SNIPPET_CHARS`] chars on a char boundary. `None` when nothing is left.
fn redact_snippet(body: &[u8], urls: &[&Url]) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut add = |raw: &str| {
        for t in [normalize_text(raw), normalize_text(&percent_decode_lossy(raw))] {
            if t.chars().count() >= MIN_REDACT_CHARS {
                // The value as a provider may echo it inside a JSON string (escaped slashes / non-ASCII).
                for (slash, unicode) in [(false, false), (true, false), (false, true), (true, true)] {
                    let escaped = json_escaped(&t, slash, unicode);
                    if escaped != t {
                        tokens.push(escaped);
                    }
                }
                tokens.push(t);
            }
        }
    };
    for url in urls {
        add(url.username());
        if let Some(p) = url.password() {
            add(p);
        }
        if let Some(q) = url.query() {
            for part in q.split('&') {
                add(part.split_once('=').map_or(part, |(_, v)| v));
            }
        }
        for (_, v) in url.query_pairs() {
            add(&v);
        }
        if let Some(segments) = url.path_segments() {
            for seg in segments {
                add(seg);
            }
        }
    }
    tokens.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    tokens.dedup();
    let mut text = normalize_text(&String::from_utf8_lossy(body));
    for t in &tokens {
        if text.contains(t.as_str()) {
            text = text.replace(t.as_str(), "***");
        }
    }
    let snippet: String = text.chars().take(SNIPPET_CHARS).collect();
    let snippet = snippet.trim_end().to_string();
    (!snippet.is_empty()).then_some(snippet)
}

// ------------------------------------------------------------------------------------------------
// In-flight guard and geo-cache refresh window
// ------------------------------------------------------------------------------------------------

/// Links being refreshed right now, keyed by the SHA-256 of the parsed URL (the set never holds the
/// secret). Leaf lock: held only for one insert / remove, never across an `.await`.
static REFRESH_INFLIGHT: OnceLock<Mutex<HashSet<[u8; 32]>>> = OnceLock::new();

fn inflight_set() -> std::sync::MutexGuard<'static, HashSet<[u8; 32]>> {
    REFRESH_INFLIGHT
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Single flight per link (a double click must not hit the provider twice). Removed on drop, which also
/// covers a client disconnect: axum drops the handler future.
struct InflightGuard {
    key: [u8; 32],
}

impl InflightGuard {
    fn try_begin(url: &Url) -> Option<Self> {
        let key: [u8; 32] = Sha256::digest(url.as_str().as_bytes()).into();
        let inserted = inflight_set().insert(key);
        if inserted {
            Some(Self { key })
        } else {
            None
        }
    }
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        inflight_set().remove(&self.key);
    }
}

/// The "refresh window" (critique #0): the provider may switch the exit at any moment between our call
/// and the end of the settle period, so the runtime exit-geo cache is cleared (epoch bumped) when the
/// window opens AND again when it closes, on every path (success, failure, test timeout, `checkIp:false`,
/// client disconnect). A start whose GeoIP lookup overlapped the window therefore never caches what it saw.
struct GeoRefreshWindow {
    st: Arc<AppState>,
}

impl GeoRefreshWindow {
    fn open(st: &Arc<AppState>) -> Self {
        st.runtime.clear_proxy_geo_cache();
        Self { st: st.clone() }
    }
}

impl Drop for GeoRefreshWindow {
    fn drop(&mut self) {
        self.st.runtime.clear_proxy_geo_cache();
    }
}

// ------------------------------------------------------------------------------------------------
// Handler
// ------------------------------------------------------------------------------------------------

/// Saved proxy of an active profile (`404` if it is not in the active table, e.g. trashed).
async fn load_stored_proxy(st: &Arc<AppState>, id: &str) -> Result<TestProxy, Response> {
    let store = st.store.clone();
    let id_owned = id.to_string();
    match tokio::task::spawn_blocking(move || store.get_profile(&id_owned)).await {
        Ok(Ok(Some(prof))) => Ok(match prof.get("proxy") {
            None | Some(Value::Null) => TestProxy::None,
            Some(v) if v.is_object() => parse_proxy_fields(v).map_or(TestProxy::InvalidStored, TestProxy::Given),
            Some(_) => TestProxy::InvalidStored,
        }),
        Ok(Ok(None)) => Err(err(StatusCode::NOT_FOUND, "profile_not_found", "Profile not found")),
        Ok(Err(e)) => {
            tracing::warn!("Proxy refresh: profile store read failed: {e:#}");
            Err(err(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Profile store read failed"))
        }
        Err(_) => Err(err(StatusCode::INTERNAL_SERVER_ERROR, "internal", "Profile store read failed")),
    }
}

/// `/api/tools/test-proxy`'s diagnostic, bounded as a whole; a timeout is reported in the same shape.
async fn run_ip_test(p: &ProxyFields) -> ProxyTestResult {
    let test = test_proxy_connection_full(&p.scheme, &p.host, p.port, &p.username, &p.password, TEST_STEP_SECS, true);
    match tokio::time::timeout(TEST_TIMEOUT, test).await {
        Ok(res) => res,
        Err(_) => ProxyTestResult {
            ok: false,
            status: "failed".into(),
            scheme: Some(p.scheme.trim().to_ascii_lowercase()),
            geo: None,
            steps: vec![DiagnosticStep {
                step: "timeout".into(),
                ok: false,
                detail: "Proxy test timed out after 30 s".into(),
            }],
        },
    }
}

/// The system proxy right now, read fresh (proxy tools toggle it at any time). Unit tests pin it per
/// engine port instead of reading the machine's env / registry.
fn current_system_proxy(st: &AppState) -> SystemProxyConfig {
    #[cfg(test)]
    if let Some(cfg) = tests::pinned_system_proxy(st.config.port) {
        return cfg;
    }
    let _ = st;
    system_proxy::read_system_proxy()
}

/// [`Outbound::production`]. A unit test may pin a name table per engine port instead (so a non-local link
/// can reach a loopback mock without real DNS or network).
fn current_outbound(st: &AppState) -> Outbound {
    #[cfg(test)]
    if let Some(out) = tests::pinned_outbound(st.config.port) {
        return out;
    }
    let _ = st;
    Outbound::production()
}

/// `GET /api/tools/system-proxy` (normal `/api` auth): the system proxy `route: "auto"` follows right now,
/// `{source, enabled, server, pac, supported, bypass, schemes: {http, https}}` (see
/// [`SystemProxyConfig::status_json`]); `server` and each `schemes` entry (v2.1.5: the proxy an http / an
/// https link goes through, else `null`) are `host:port`, never the credentials. Never cacheable.
pub(crate) async fn handle_system_proxy(State(st): State<Arc<AppState>>) -> Response {
    no_store(Json(current_system_proxy(&st).status_json()).into_response())
}

/// `POST /api/tools/refresh-proxy` `{refreshUrl, proxy?, profileId?, checkIp?, settleMs?, route?}`.
///
/// Always 200 once the provider was called (like test-proxy), with
/// `{ok, refresh:{ok,httpStatus,elapsedMs,code,error,body,route,proxy,routeNote}, test, testSkipped,
/// profileId, running, starting}`. `route` (`"auto"` default / `"direct"`) and the `refresh.route*`
/// fields: see the module doc. `testSkipped` is null, `refresh_failed`, `disabled` (`checkIp:false`),
/// `no_proxy` or `invalid_stored_proxy` (the saved proxy of `profileId` is not an object / has wrong field
/// types). After a SUCCESSFUL provider call the handler always waits `settleMs` (also with `checkIp:false`
/// or no proxy) before answering: that wait is part of the geo-cache refresh window, during which the
/// provider may still be switching the exit.
pub(crate) async fn handle_refresh_proxy(
    State(st): State<Arc<AppState>>,
    body: Result<Json<Value>, JsonRejection>,
) -> Response {
    // axum's own rejections (400 / 413 / 415 / 422) are kept, but never cacheable either.
    let Json(body) = match body {
        Ok(b) => b,
        Err(rejection) => return no_store(rejection.into_response()),
    };
    let req = match RefreshRequest::parse(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let mut blocked_ports: HashSet<u16> = st.runtime.running_owned_ports().into_iter().collect();
    blocked_ports.insert(st.config.port);
    let policy = Arc::new(AddrPolicy::new(&req.url, blocked_ports));
    if policy.check(&req.url, false).is_err() {
        return err(
            StatusCode::BAD_REQUEST,
            "blocked_address",
            "refreshUrl points to an address the engine refuses to contact",
        );
    }

    let proxy = match (req.proxy, req.profile_id.as_deref()) {
        (Some(p), _) => TestProxy::Given(p),
        (None, Some(id)) => match load_stored_proxy(&st, id).await {
            Ok(p) => p,
            Err(resp) => return resp,
        },
        (None, None) => TestProxy::None,
    };

    let Some(_inflight) = InflightGuard::try_begin(&req.url) else {
        return err(
            StatusCode::CONFLICT,
            "refresh_in_progress",
            "A refresh with this link is already in progress",
        );
    };
    // Route decision (system proxy read fresh, probed) and clients, before the refresh window opens.
    let out = current_outbound(&st);
    let sys = match req.route {
        RouteRequest::Auto => Some(current_system_proxy(&st)),
        RouteRequest::Direct => None,
    };
    let call = match PreparedCall::prepare(sys.as_ref(), policy, &req.url, &out).await {
        Ok(c) => c,
        Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "internal", "HTTP client init failed"),
    };

    let window = GeoRefreshWindow::open(&st);
    let outcome = call.run(req.url).await;
    let profile_note = req
        .profile_id
        .as_deref()
        .map(|id| format!(" (profile {id})"))
        .unwrap_or_default();
    let route_note = match (outcome.route.route, outcome.route.note) {
        (Route::SystemProxy, _) => " via the system proxy".to_string(),
        (Route::Direct, Some(note)) => format!(" direct ({})", note.as_str()),
        (Route::Direct, None) => String::new(),
    };
    // Never the URL, host or proxy credentials.
    match (outcome.ok, outcome.code) {
        (true, _) => tracing::info!(
            "Proxy refresh ok: HTTP {} in {} ms{route_note}{profile_note}",
            outcome.http_status.unwrap_or(0),
            outcome.elapsed_ms
        ),
        (false, code) => tracing::info!(
            "Proxy refresh failed: {} after {} ms{route_note}{profile_note}",
            code.map_or("unknown", RefreshCode::as_str),
            outcome.elapsed_ms
        ),
    }

    let (test, test_skipped) = if !outcome.ok {
        (None, Some("refresh_failed"))
    } else {
        // Inside the refresh window: the provider may still be switching the exit.
        if !req.settle.is_zero() {
            tokio::time::sleep(req.settle).await;
        }
        match proxy {
            _ if !req.check_ip => (None, Some("disabled")),
            TestProxy::None => (None, Some("no_proxy")),
            TestProxy::InvalidStored => (None, Some("invalid_stored_proxy")),
            TestProxy::Given(p) if p.scheme.trim().eq_ignore_ascii_case("none") => (None, Some("no_proxy")),
            TestProxy::Given(p) => (Some(run_ip_test(&p).await), None),
        }
    };
    drop(window);

    // Critique #2: a profile that is STARTING may have resolved its GeoIP before the rotation and is
    // about to commit it; the UI warns on either flag. `starting` is read FIRST: a start commits into
    // `running` before it leaves `starting`, so a start in flight at the first read is reported either
    // way (the reverse order could miss one that commits between the two reads). Each read takes its
    // lock alone.
    let (running, starting) = match req.profile_id.as_deref() {
        Some(id) => {
            let starting = st.runtime.is_starting(id);
            let running = st.runtime.is_running(id);
            (running, starting)
        }
        None => (false, false),
    };
    let ok = outcome.ok && test.as_ref().is_none_or(|t| t.ok);
    no_store(
        (
            StatusCode::OK,
            Json(json!({
                "ok": ok,
                "refresh": outcome.to_json(),
                "test": test,
                "testSkipped": test_skipped,
                "profileId": req.profile_id,
                "running": running,
                "starting": starting,
            })),
        )
            .into_response(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_router, ApiPeer};
    use axum::extract::connect_info::MockConnectInfo;
    use axum::extract::Query;
    use axum::http::header;
    use axum::Router;
    use kameleo_core::config::EngineConfig;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
    use uuid::Uuid;

    const ROUTE: &str = "/api/tools/refresh-proxy";

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn secret() -> String {
        format!("SEKRIT-{}", Uuid::new_v4().simple())
    }

    // ---------------------------------------------------------------- parse_refresh_url

    #[test]
    fn parse_refresh_url_accepts_http_https_userinfo_and_idn() {
        assert!(parse_refresh_url("http://h/x").is_ok());
        let url = parse_refresh_url("https://u:p@h:8443/a?k=v").unwrap();
        assert_eq!((url.username(), url.password(), url.port()), ("u", Some("p"), Some(8443)));
        let idn = parse_refresh_url("http://例え.テスト/rotate").unwrap();
        assert!(idn.host_str().unwrap().starts_with("xn--"), "{idn}");
        let max = format!("http://h/{}", "a".repeat(MAX_URL_LEN - 9));
        assert_eq!(max.len(), MAX_URL_LEN);
        assert!(parse_refresh_url(&max).is_ok());
    }

    #[test]
    fn parse_refresh_url_rejects_bad_input() {
        let long = format!("http://h/{}", "a".repeat(MAX_URL_LEN - 8));
        assert_eq!(long.len(), 2049);
        for bad in [
            "",
            long.as_str(),
            "http://a b",
            "http://a/\r\nX: y",
            "http://a/\tb",
            "http://a/\u{0}b",
            "http://a/\u{a0}b",
            "ftp://h/x",
            "file:///c:/x",
            "javascript:alert(1)",
            "data:text/plain,x",
            "relative/path",
            "/rooted/path",
            "http://",
        ] {
            assert!(parse_refresh_url(bad).is_err(), "{bad:?}");
        }
    }

    // ---------------------------------------------------------------- address policy

    fn origin_check(url: &str, blocked: &[u16]) -> Result<(), RefreshCode> {
        let url = u(url);
        AddrPolicy::new(&url, blocked.iter().copied().collect()).check(&url, false)
    }

    #[test]
    fn classify_ip_matrix() {
        for ip in [
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "169.254.169.254",
            "fe80::1",
            "febf::1",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "240.0.0.1",
            "100.100.100.200",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::ffff:0.0.0.0",
            "64:ff9b::a9fe:a9fe",
        ] {
            assert_eq!(classify_ip(ip.parse().unwrap()), IpClass::Forbidden, "{ip}");
        }
        for ip in ["127.0.0.1", "127.255.0.9", "::1", "::ffff:127.0.0.1", "::127.0.0.1", "64:ff9b::7f00:1"] {
            assert_eq!(classify_ip(ip.parse().unwrap()), IpClass::Loopback, "{ip}");
        }
        for ip in [
            "192.168.1.1",
            "10.0.0.2",
            "100.64.0.1",
            "100.100.100.201",
            "fd00::1",
            "fd00:ec2::253",
            "8.8.8.8",
            "2001:db8::1",
            "fec0::1",
            "::ffff:10.0.0.1",
        ] {
            assert_eq!(classify_ip(ip.parse().unwrap()), IpClass::Other, "{ip}");
        }
    }

    #[test]
    fn origin_policy_matrix() {
        for url in [
            "http://0.0.0.0/",
            "http://0/",
            "http://[::]/",
            "http://169.254.169.254/latest/meta-data",
            "http://[fe80::1]/",
            "http://224.0.0.1/",
            "http://255.255.255.255/",
            "http://240.0.0.1/",
            "http://100.100.100.200/",
            "http://[fd00:ec2::254]/",
            "http://[::ffff:169.254.169.254]/",
        ] {
            assert_eq!(origin_check(url, &[]), Err(RefreshCode::BlockedAddress), "{url}");
        }
        // Every loopback spelling the URL parser normalizes is loopback.
        for url in [
            "http://2130706433/",
            "http://0x7f000001/",
            "http://127.1/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::127.0.0.1]/",
            "http://[64:ff9b::7f00:1]/",
            "http://localhost/",
            "http://LOCALHOST./",
            "http://a.localhost/",
        ] {
            assert!(is_loopback_host(&u(url)), "{url}");
        }
        // The engine port and owned ports are refused on any loopback spelling ...
        let blocked = [47001, 47002];
        for url in [
            "http://127.0.0.1:47001/api/health",
            "http://2130706433:47001/",
            "http://0x7f000001:47001/",
            "http://0177.0.0.1:47001/",
            "http://127.0.0.1.:47001/",
            "http://localhost:47001/",
            "http://LOCALHOST.:47001/",
            "http://[::1]:47001/",
            "http://[::ffff:127.0.0.1]:47001/",
            "http://127.0.0.1:47002/json/version",
        ] {
            assert_eq!(origin_check(url, &blocked), Err(RefreshCode::BlockedAddress), "{url}");
        }
        // ... compared with the scheme's default port when none is written.
        assert_eq!(origin_check("http://127.0.0.1/", &[80]), Err(RefreshCode::BlockedAddress));
        assert_eq!(origin_check("https://localhost/", &[443]), Err(RefreshCode::BlockedAddress));
        assert_eq!(origin_check("https://localhost/", &[80]), Ok(()));
        for url in [
            "http://127.0.0.1:47003/rotate",
            "http://localhost:47003/",
            "http://192.168.1.1/",
            "http://10.0.0.2:8080/x",
            "http://[fd00::1]/",
            "http://100.64.0.1/",
            // A DNS name passes here; the resolver enforces the policy on its addresses.
            "https://provider.example/rotate?key=1",
            "http://127.0.0.1.nip.example/",
        ] {
            assert_eq!(origin_check(url, &blocked), Ok(()), "{url}");
        }
    }

    #[test]
    fn redirect_hop_policy_matrix() {
        let blocked: HashSet<u16> = [47001].into_iter().collect();
        let hop = |p: &AddrPolicy, url: &str| p.check(&u(url), true);

        let lo = AddrPolicy::new(&u("http://127.0.0.1:47005/rotate"), blocked.clone());
        assert_eq!(hop(&lo, "http://127.0.0.1:47006/x"), Ok(()));
        assert_eq!(hop(&lo, "http://localhost:47006/x"), Ok(()));
        assert_eq!(hop(&lo, "http://127.0.0.1:47001/api/profiles"), Err(RefreshCode::RedirectBlocked));
        assert_eq!(hop(&lo, "http://[::1]:47001/"), Err(RefreshCode::RedirectBlocked));
        assert_eq!(hop(&lo, "http://0.0.0.0:47006/"), Err(RefreshCode::RedirectBlocked));

        for origin in ["https://provider.example/r", "http://192.168.1.1/r"] {
            let p = AddrPolicy::new(&u(origin), blocked.clone());
            for h in [
                "http://127.0.0.1:47006/",
                "http://[::1]/",
                "http://localhost/",
                "http://LocalHost.:8080/",
                "http://2130706433:8080/",
                "http://0.0.0.0/",
                "http://169.254.169.254/",
                "ftp://10.0.0.2/x",
                "file:///c:/windows/win.ini",
            ] {
                assert_eq!(hop(&p, h), Err(RefreshCode::RedirectBlocked), "{origin} -> {h}");
            }
            assert_eq!(hop(&p, "http://10.0.0.2/ok"), Ok(()));
            assert_eq!(hop(&p, "https://other.example/ok"), Ok(()));
        }

        // The redirect closure's decision: hop count and https -> http downgrade.
        let p = AddrPolicy::new(&u("https://provider.example/r"), blocked);
        let (http0, https0) = (u("http://provider.example/r"), u("https://provider.example/r"));
        let (next_http, next_https) = (u("http://provider.example/r2"), u("https://provider.example/r2"));
        assert!(!redirect_allowed(&p, &next_http, std::slice::from_ref(&https0)), "https -> http downgrade");
        assert!(!redirect_allowed(&p, &next_http, &[http0.clone(), https0.clone()]), "downgrade after an upgrade");
        assert!(redirect_allowed(&p, &next_https, std::slice::from_ref(&https0)));
        assert!(redirect_allowed(&p, &next_https, std::slice::from_ref(&http0)), "upgrade is fine");
        assert!(redirect_allowed(&p, &next_http, &vec![http0.clone(); 3]), "3rd redirect is followed");
        assert!(!redirect_allowed(&p, &next_http, &vec![http0.clone(); 4]), "4th redirect is refused");
        assert!(!redirect_allowed(&p, &u("http://127.0.0.1:9/"), std::slice::from_ref(&http0)));
        // Every hop is bounded like the original link: the final URL feeds the snippet redaction.
        let at_max = u(&format!("https://provider.example/{}", "a".repeat(MAX_URL_LEN - 25)));
        assert_eq!(at_max.as_str().len(), MAX_URL_LEN);
        assert!(redirect_allowed(&p, &at_max, std::slice::from_ref(&https0)), "a hop of MAX_URL_LEN bytes");
        let over = u(&format!("https://provider.example/{}", "a".repeat(MAX_URL_LEN - 24)));
        assert_eq!(over.as_str().len(), MAX_URL_LEN + 1);
        assert!(!redirect_allowed(&p, &over, std::slice::from_ref(&https0)), "an over-long hop is refused");
    }

    #[test]
    fn filter_resolved_drops_loopback_and_forbidden_addresses() {
        let sa = |s: &str| SocketAddr::new(s.parse().unwrap(), 0);
        assert_eq!(filter_resolved("evil.test", vec![sa("127.0.0.1")]), Err(DnsRefusal::Blocked));
        assert_eq!(filter_resolved("evil.test", vec![sa("::ffff:127.0.0.1")]), Err(DnsRefusal::Blocked));
        assert_eq!(filter_resolved("evil.test", vec![sa("169.254.169.254"), sa("::1")]), Err(DnsRefusal::Blocked));
        assert_eq!(
            filter_resolved("evil.test", vec![sa("127.0.0.1"), sa("93.184.216.34")]),
            Ok(vec![sa("93.184.216.34")])
        );
        assert_eq!(filter_resolved("lan.test", vec![sa("10.0.0.5")]), Ok(vec![sa("10.0.0.5")]));
        assert_eq!(filter_resolved("nothing.test", vec![]), Err(DnsRefusal::NotFound));
        let pair = vec![sa("127.0.0.1"), sa("::1")];
        assert_eq!(filter_resolved("localhost", vec![]), Ok(pair.clone()));
        assert_eq!(filter_resolved("a.localhost.", vec![sa("8.8.8.8")]), Ok(pair), "never the looked-up answer");
    }

    #[tokio::test]
    async fn guarded_resolver_answers_localhost_names_with_the_fixed_pair() {
        for name in ["localhost", "LOCALHOST.", "x.localhost"] {
            let res = GuardedResolver.resolve(name.parse().unwrap()).await;
            let addrs: Vec<SocketAddr> = match res {
                Ok(a) => a.collect(),
                Err(e) => panic!("{name}: {e}"),
            };
            assert_eq!(
                addrs,
                vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), SocketAddr::from((Ipv6Addr::LOCALHOST, 0))],
                "{name}"
            );
        }
    }

    // ---------------------------------------------------------------- snippet / provider answer

    #[test]
    fn redact_snippet_hides_every_url_secret() {
        let url = u("https://usr1:pw123456@h/api/ABCDEF123/rotate?key=SEKRIT99&id=7");
        let body = "user usr1 pass pw123456 path /api/ABCDEF123/ key=SEKRIT99\r\n\t\tid=7 \u{7}done";
        let out = redact_snippet(body.as_bytes(), &[&url]).unwrap();
        for s in ["SEKRIT99", "ABCDEF123", "pw123456", "usr1"] {
            assert!(!out.contains(s), "{s} in {out}");
        }
        assert!(out.contains("id=7"), "{out}");
        assert!(!out.chars().any(char::is_control), "{out:?}");
        assert!(!out.contains("  "), "{out:?}");
        // Percent-encoded secrets are matched decoded as well; the final URL of a redirect chain too.
        let enc = u("http://h/r?token=a%2Fb%2Fc%2Fd");
        let fin = u("http://h/done/FINALTOKEN");
        let out = redact_snippet(b"token a/b/c/d and a%2Fb%2Fc%2Fd and FINALTOKEN", &[&enc, &fin]).unwrap();
        assert!(!out.contains("a/b/c/d") && !out.contains("a%2Fb") && !out.contains("FINALTOKEN"), "{out}");
        // JSON-escaped echoes: PHP's json_encode escapes '/' (and non-ASCII), Python's json.dumps non-ASCII
        // (lowercase UTF-16 units, surrogate pairs above U+FFFF). `~` stands for the backslash below.
        let bs = |s: &str| s.replace('~', "\\");
        let out = redact_snippet(bs(r#"{"msg":"invalid token a~/b~/c~/d"}"#).as_bytes(), &[&enc]).unwrap();
        assert!(!out.contains(&bs("a~/b")) && !out.contains("a/b"), "{out}");
        assert_eq!(out, r#"{"msg":"invalid token ***"}"#);
        // 刷新KEY9, x/éyz and U+1F600 followed by abc.
        let uni = u("http://h/r?k=%E5%88%B7%E6%96%B0KEY9&p=x%2F%C3%A9yz&e=%F0%9F%98%80abc");
        for (who, body) in [
            ("python", r#"{"a":"~u5237~u65b0KEY9","b":"x/~u00e9yz","c":"~ud83d~ude00abc"}"#),
            ("php", r#"{"a":"~u5237~u65b0KEY9","b":"x~/~u00e9yz","c":"~ud83d~ude00abc"}"#),
        ] {
            let out = redact_snippet(bs(body).as_bytes(), &[&uni]).unwrap();
            assert_eq!(out, r#"{"a":"***","b":"***","c":"***"}"#, "{who}");
        }
        // Long multi-byte body: cut on a char boundary.
        let zh = "刷".repeat(400);
        let out = redact_snippet(zh.as_bytes(), &[&url]).unwrap();
        assert_eq!(out.chars().count(), SNIPPET_CHARS);
        // Invalid UTF-8 is replaced, never a panic.
        assert!(redact_snippet(&[0xff, 0xfe, b'o', b'k'], &[&url]).unwrap().ends_with("ok"));
        assert!(redact_snippet(b"", &[&url]).is_none());
        assert!(redact_snippet(b" \r\n\t ", &[&url]).is_none());
    }

    #[test]
    fn provider_failure_detection_is_narrow() {
        for f in [
            r#"{"success":false}"#,
            r#"{"ok":false,"msg":"x"}"#,
            r#"{"status":"FAIL"}"#,
            r#" {"status":" failed "} "#,
            r#"{"status":"error","code":1}"#,
            "\u{feff}{\"success\":false}",
        ] {
            assert!(provider_reported_failure(f.as_bytes()), "{f}");
        }
        for s in [
            r#"{"success":true}"#,
            "ok",
            "",
            r#"[{"success":false}]"#,
            r#"{"code":1001}"#,
            r#"{"success":"false"}"#,
            r#"{"status":"success"}"#,
            r#"{"status":0}"#,
        ] {
            assert!(!provider_reported_failure(s.as_bytes()), "{s}");
        }
    }

    #[test]
    fn inflight_guard_is_single_flight_per_url() {
        let a = u(&format!("http://h/{}", Uuid::new_v4().simple()));
        let b = u(&format!("http://h/{}", Uuid::new_v4().simple()));
        let g1 = InflightGuard::try_begin(&a).expect("first");
        assert!(InflightGuard::try_begin(&a).is_none(), "same link refused while in flight");
        let g2 = InflightGuard::try_begin(&b).expect("another link runs in parallel");
        drop(g1);
        let g3 = InflightGuard::try_begin(&a).expect("released on drop");
        drop((g2, g3));
        assert!(InflightGuard::try_begin(&b).is_some());
    }

    #[test]
    fn parse_proxy_fields_keeps_the_test_proxy_messages() {
        let e = |v: Value| parse_proxy_fields(&v).err().unwrap();
        assert_eq!(e(json!({"scheme": 123})), "Invalid proxy.scheme (must be string)");
        assert_eq!(
            e(json!({"scheme": "ftp"})),
            "Invalid proxy.scheme 'ftp' (allowed: none, http, https, socks5, ssh)"
        );
        assert_eq!(e(json!({"scheme": "http", "port": 70000})), "Invalid proxy.port (must be integer 0..=65535)");
        assert_eq!(e(json!({"scheme": "http", "port": -1})), "Invalid proxy.port (must be integer 0..=65535)");
        assert_eq!(e(json!({"scheme": "http", "host": 5})), "Invalid proxy.host (must be string)");
        let p = parse_proxy_fields(&json!({})).ok().unwrap();
        assert_eq!((p.scheme.as_str(), p.host.as_str(), p.port), ("none", "", 0));
        let p = parse_proxy_fields(&json!({"scheme": "socks5", "host": "h", "port": 1080, "username": "u", "password": "p", "x": 1}))
            .ok()
            .unwrap();
        assert_eq!(
            (p.scheme.as_str(), p.host.as_str(), p.port, p.username.as_str(), p.password.as_str()),
            ("socks5", "h", 1080, "u", "p")
        );
    }

    // ---------------------------------------------------------------- HTTP harness

    struct App {
        st: Arc<AppState>,
        base: String,
        port: u16,
        http: reqwest::Client,
        tmp: PathBuf,
        task: tokio::task::JoinHandle<()>,
    }

    struct Reply {
        status: u16,
        cache_control: Option<String>,
        text: String,
        json: Value,
    }

    /// The system proxy per engine port (read by `current_system_proxy`): every test app is pinned to "none"
    /// unless its test pins another one, so no test depends on the machine's env / registry.
    static PINNED_SYSTEM_PROXY: OnceLock<Mutex<HashMap<u16, SystemProxyConfig>>> = OnceLock::new();

    fn pinned() -> std::sync::MutexGuard<'static, HashMap<u16, SystemProxyConfig>> {
        PINNED_SYSTEM_PROXY
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn pinned_system_proxy(port: u16) -> Option<SystemProxyConfig> {
        pinned().get(&port).cloned()
    }

    /// Name tables per engine port (read by `current_outbound`): an app whose test pins one resolves names
    /// through it and connects every direct name to loopback ([`outbound_from`]) instead of real DNS.
    static PINNED_OUTBOUND: OnceLock<Mutex<HashMap<u16, HashMap<String, Vec<IpAddr>>>>> = OnceLock::new();

    fn pinned_tables() -> std::sync::MutexGuard<'static, HashMap<u16, HashMap<String, Vec<IpAddr>>>> {
        PINNED_OUTBOUND
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn pinned_outbound(port: u16) -> Option<Outbound> {
        pinned_tables().get(&port).cloned().map(outbound_from)
    }

    async fn spawn_app(tag: &str) -> App {
        let tmp = std::env::temp_dir().join(format!("km_refresh_{tag}_{}", Uuid::new_v4().simple()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        pinned().insert(port, SystemProxyConfig::none());
        let mut cfg = EngineConfig::discover(
            Some(tmp.clone()),
            Some(tmp.join("data")),
            Some("127.0.0.1".into()),
            Some(port),
        );
        cfg.kameleo_install_dir = None;
        cfg.kameleo_legacy_workspace = None;
        cfg.c_db_path = None;
        let st = AppState::new(cfg).unwrap();
        let app = build_router(st.clone());
        // Same-user loopback peer: tokenless requests pass the owner check, so 401s come from the token rule.
        let peer = ApiPeer::with_verdict("127.0.0.1:5050".parse().unwrap(), "127.0.0.1:50123".parse().unwrap(), true);
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app.layer(MockConnectInfo(peer)).into_make_service()).await;
        });
        App {
            st,
            base: format!("http://127.0.0.1:{port}"),
            port,
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            tmp,
            task,
        }
    }

    impl App {
        async fn send(
            &self,
            method: reqwest::Method,
            path: &str,
            token: bool,
            headers: &[(&str, &str)],
            body: Option<Value>,
        ) -> Reply {
            let mut rb = self.http.request(method, format!("{}{path}", self.base));
            if token {
                rb = rb.header("X-Kameleo-Token", &self.st.api_token);
            }
            for (k, v) in headers {
                rb = rb.header(*k, *v);
            }
            if let Some(b) = body {
                rb = rb.json(&b);
            }
            let resp = rb.send().await.unwrap();
            let status = resp.status().as_u16();
            let cache_control = resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            let text = resp.text().await.unwrap();
            let json = serde_json::from_str(&text).unwrap_or(Value::String(text.clone()));
            Reply { status, cache_control, text, json }
        }

        async fn refresh(&self, body: Value) -> Reply {
            self.send(reqwest::Method::POST, ROUTE, true, &[], Some(body)).await
        }

        fn epoch(&self) -> u64 {
            self.st.runtime.proxy_geo_cache_epoch()
        }

        /// What `route: "auto"` / `GET /api/tools/system-proxy` of this app see from now on.
        fn pin_system_proxy(&self, cfg: SystemProxyConfig) {
            pinned().insert(self.port, cfg);
        }

        /// The handler of this app resolves names through `table` from now on (see [`outbound`]).
        fn pin_names(&self, table: &[(&str, &[&str])]) {
            pinned_tables().insert(self.port, name_table(table));
        }

        fn stop(self) {
            self.task.abort();
            pinned().remove(&self.port);
            pinned_tables().remove(&self.port);
            let _ = std::fs::remove_dir_all(&self.tmp);
        }
    }

    /// Mock provider: every request counts as a hit; `?key=` is echoed in the answers so redaction is
    /// exercised, `?ms=` delays `/slow`.
    #[derive(Default)]
    struct Mock {
        hits: AtomicUsize,
        engine_port: AtomicU16,
        /// `[Referer, User-Agent, Accept]` of every request to `/ok`.
        ok_headers: Mutex<Vec<[Option<String>; 3]>>,
    }

    impl Mock {
        fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    async fn mock_handler(
        State(m): State<Arc<Mock>>,
        uri: axum::http::Uri,
        headers: axum::http::HeaderMap,
        Query(q): Query<HashMap<String, String>>,
    ) -> Response {
        m.hits.fetch_add(1, Ordering::SeqCst);
        if uri.path() == "/ok" {
            let h = |name: header::HeaderName| headers.get(name).and_then(|v| v.to_str().ok()).map(String::from);
            m.ok_headers
                .lock()
                .unwrap()
                .push([h(header::REFERER), h(header::USER_AGENT), h(header::ACCEPT)]);
        }
        let key = q.get("key").cloned().unwrap_or_default();
        let found = |loc: String| (StatusCode::FOUND, [(header::LOCATION, loc)]).into_response();
        match uri.path() {
            "/rotate" | "/ok" => Json(json!({"success": true, "msg": format!("rotated, key {key}")})).into_response(),
            "/fail" => (StatusCode::INTERNAL_SERVER_ERROR, format!("internal error for key {key}")).into_response(),
            "/falsy" => Json(json!({"success": false, "msg": format!("key {key} invalid")})).into_response(),
            "/slow" => {
                let ms = q.get("ms").and_then(|v| v.parse::<u64>().ok()).unwrap_or(1000);
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Json(json!({"success": true})).into_response()
            }
            "/redir-engine" => found(format!(
                "http://127.0.0.1:{}/api/profiles",
                m.engine_port.load(Ordering::SeqCst)
            )),
            "/loop" => found(format!("/loop?{}", uri.query().unwrap_or(""))),
            "/to-ok" => found(format!("/ok?{}", uri.query().unwrap_or(""))),
            "/to-long" => found(format!("/ok?pad={}&{}", "a".repeat(MAX_URL_LEN), uri.query().unwrap_or(""))),
            "/big" => format!("{key} {}", "A".repeat(1024 * 1024)).into_response(),
            _ => StatusCode::NOT_FOUND.into_response(),
        }
    }

    async fn spawn_mock(engine_port: u16) -> (Arc<Mock>, String) {
        let m = Arc::new(Mock::default());
        m.engine_port.store(engine_port, Ordering::SeqCst);
        let app = Router::new().fallback(mock_handler).with_state(m.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (m, format!("http://127.0.0.1:{port}"))
    }

    fn closed_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    fn no_secret(r: &Reply, secret: &str) {
        assert!(!r.text.contains(secret), "secret echoed: {}", r.text);
        assert_eq!(r.cache_control.as_deref(), Some("no-store"), "{}", r.text);
    }

    use reqwest::Method as M;

    // ---------------------------------------------------------------- HTTP: auth

    #[tokio::test]
    async fn refresh_route_always_requires_the_token_and_same_origin() {
        let app = spawn_app("auth").await;
        let (mock, base) = spawn_mock(app.port).await;
        let body = json!({"refreshUrl": format!("{base}/rotate?key={}", secret()), "checkIp": false, "settleMs": 0});
        let r = app.send(M::POST, ROUTE, false, &[], Some(body.clone())).await;
        assert_eq!(r.status, 401, "{}", r.text);
        assert!(r.text.contains("Unauthorized"), "{}", r.text);
        // Unchanged: a tokenless same-user script may still use test-proxy.
        let r = app.send(M::POST, "/api/tools/test-proxy", false, &[], Some(json!({"scheme": "none"}))).await;
        assert_eq!(r.status, 200, "{}", r.text);
        let r = app
            .send(M::POST, ROUTE, true, &[("Origin", "http://evil.example")], Some(body.clone()))
            .await;
        assert_eq!(r.status, 403, "{}", r.text);
        let r = app.send(M::POST, ROUTE, true, &[("Sec-Fetch-Site", "cross-site")], Some(body.clone())).await;
        assert_eq!(r.status, 403, "{}", r.text);
        let r = app.send(M::GET, ROUTE, true, &[], None).await;
        assert_eq!(r.status, 405, "{}", r.text);
        assert_eq!(mock.hits(), 0, "refused requests never reach the provider");
        let r = app.send(M::GET, "/api/health", true, &[], None).await;
        assert_eq!(r.json["proxyRefresh"], json!(true), "{}", r.text);
        app.stop();
    }

    // ---------------------------------------------------------------- HTTP: provider outcomes

    #[tokio::test]
    async fn refresh_success_without_ip_check() {
        let app = spawn_app("ok").await;
        let (mock, base) = spawn_mock(app.port).await;
        let key = secret();
        let e0 = app.epoch();
        let r = app
            .refresh(json!({"refreshUrl": format!("{base}/rotate?key={key}"), "checkIp": false, "settleMs": 0}))
            .await;
        assert_eq!(r.status, 200, "{}", r.text);
        let v = &r.json;
        assert_eq!(v["ok"], json!(true), "{v}");
        assert_eq!(v["refresh"]["ok"], json!(true));
        assert_eq!(v["refresh"]["httpStatus"], json!(200));
        assert!(v["refresh"]["elapsedMs"].is_u64());
        assert_eq!((v["refresh"]["code"].clone(), v["refresh"]["error"].clone()), (Value::Null, Value::Null));
        assert!(v["refresh"]["body"].as_str().unwrap().contains("***"), "echoed key redacted: {v}");
        assert_eq!(v["test"], Value::Null);
        assert_eq!(v["testSkipped"], json!("disabled"));
        assert_eq!((v["profileId"].clone(), v["running"].clone(), v["starting"].clone()), (Value::Null, json!(false), json!(false)));
        assert_eq!(mock.hits(), 1, "exactly one provider call");
        no_secret(&r, &key);
        assert_eq!(app.epoch(), e0 + 2, "geo cache invalidated when the window opens and when it closes");
        app.stop();
    }

    #[tokio::test]
    async fn refresh_failure_codes_never_echo_the_secret() {
        let app = spawn_app("fail").await;
        let (_mock, base) = spawn_mock(app.port).await;
        let key = secret();

        let e0 = app.epoch();
        let r = app.refresh(json!({"refreshUrl": format!("{base}/fail?key={key}"), "settleMs": 0})).await;
        assert_eq!(r.status, 200, "{}", r.text);
        let v = &r.json;
        assert_eq!((v["ok"].clone(), v["refresh"]["ok"].clone()), (json!(false), json!(false)), "{v}");
        assert_eq!(v["refresh"]["code"], json!("http_status"));
        assert_eq!(v["refresh"]["httpStatus"], json!(500));
        assert_eq!(v["refresh"]["error"], json!("Provider answered HTTP 500"));
        assert_eq!(v["refresh"]["body"], json!("internal error for key ***"));
        assert_eq!((v["test"].clone(), v["testSkipped"].clone()), (Value::Null, json!("refresh_failed")));
        no_secret(&r, &key);
        assert_eq!(app.epoch(), e0 + 2, "a failed call may still have rotated: cache invalidated too");

        let r = app.refresh(json!({"refreshUrl": format!("{base}/falsy?key={key}"), "settleMs": 0})).await;
        let v = &r.json;
        assert_eq!((r.status, v["refresh"]["code"].clone()), (200, json!("provider_failed")), "{v}");
        assert_eq!(v["refresh"]["httpStatus"], json!(200));
        assert!(v["refresh"]["body"].as_str().unwrap().contains("key *** invalid"), "{v}");
        assert_eq!(v["testSkipped"], json!("refresh_failed"));
        no_secret(&r, &key);

        let closed = closed_port();
        let r = app
            .refresh(json!({"refreshUrl": format!("http://127.0.0.1:{closed}/rotate?key={key}"), "settleMs": 0}))
            .await;
        let v = &r.json;
        assert_eq!((r.status, v["refresh"]["code"].clone()), (200, json!("connect")), "{v}");
        assert_eq!((v["refresh"]["httpStatus"].clone(), v["refresh"]["body"].clone()), (Value::Null, Value::Null));
        assert_eq!(v["refresh"]["error"], json!(RefreshCode::Connect.message()));
        assert_eq!((v["test"].clone(), v["testSkipped"].clone()), (Value::Null, json!("refresh_failed")));
        no_secret(&r, &key);
        app.stop();
    }

    #[tokio::test]
    async fn refresh_redirect_policy_is_enforced_per_hop() {
        let app = spawn_app("redir").await;
        let key = secret();

        let (mock, base) = spawn_mock(app.port).await;
        let r = app.refresh(json!({"refreshUrl": format!("{base}/redir-engine?key={key}"), "settleMs": 0})).await;
        assert_eq!((r.status, r.json["refresh"]["code"].clone()), (200, json!("redirect_blocked")), "{}", r.text);
        assert_eq!(mock.hits(), 1);
        no_secret(&r, &key);

        let (mock, base) = spawn_mock(app.port).await;
        let r = app.refresh(json!({"refreshUrl": format!("{base}/loop?key={key}"), "settleMs": 0})).await;
        assert_eq!((r.status, r.json["refresh"]["code"].clone()), (200, json!("redirect_blocked")), "{}", r.text);
        assert_eq!(mock.hits(), 1 + MAX_REDIRECTS, "original request + 3 followed hops, the 4th refused");
        no_secret(&r, &key);

        let (mock, base) = spawn_mock(app.port).await;
        let r = app
            .refresh(json!({"refreshUrl": format!("{base}/to-ok?key={key}"), "checkIp": false, "settleMs": 0}))
            .await;
        assert_eq!((r.status, r.json["refresh"]["ok"].clone()), (200, json!(true)), "{}", r.text);
        assert_eq!(r.json["refresh"]["httpStatus"], json!(200));
        assert_eq!(mock.hits(), 2, "relative same-origin redirect followed");
        no_secret(&r, &key);
        // `.referer(false)`: reqwest would otherwise send the previous URL (secret query included) along.
        assert_eq!(
            *mock.ok_headers.lock().unwrap(),
            vec![[None, Some(USER_AGENT.to_string()), Some("*/*".to_string())]],
            "the redirect hop carries no Referer, and the fixed User-Agent / Accept"
        );

        // A Location longer than MAX_URL_LEN is refused like any other bad hop.
        let (mock, base) = spawn_mock(app.port).await;
        let r = app
            .refresh(json!({"refreshUrl": format!("{base}/to-long?key={key}"), "checkIp": false, "settleMs": 0}))
            .await;
        assert_eq!((r.status, r.json["refresh"]["code"].clone()), (200, json!("redirect_blocked")), "{}", r.text);
        assert_eq!(mock.hits(), 1, "an over-long Location is never followed");
        no_secret(&r, &key);
        app.stop();
    }

    #[tokio::test]
    async fn resolver_refusals_are_recovered_from_the_reqwest_error_chain() {
        /// Answers every name with fixed addresses, filtered exactly like [`GuardedResolver`].
        struct FixedResolver(Vec<IpAddr>);
        impl Resolve for FixedResolver {
            fn resolve(&self, name: Name) -> Resolving {
                let host = name.as_str().to_string();
                let addrs: Vec<SocketAddr> = self.0.iter().map(|ip| SocketAddr::new(*ip, 0)).collect();
                Box::pin(async move { resolved_or_refused(&host, addrs) })
            }
        }
        let url = u("http://rebind.test:47999/rotate?key=x");
        let policy = Arc::new(AddrPolicy::new(&url, HashSet::new()));
        assert_eq!(policy.check(&url, false), Ok(()), "a DNS name passes the URL check");
        // DNS rebinding to loopback.
        let resolver = Arc::new(FixedResolver(vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()]));
        let client = build_client_with(policy.clone(), resolver, CONNECT_TIMEOUT, REQUEST_TIMEOUT).unwrap();
        let out = call_refresh_url(&client, url.clone()).await;
        assert_eq!(out.code, Some(RefreshCode::BlockedAddress));
        assert_eq!(out.error.as_deref(), Some(RefreshCode::BlockedAddress.message()));
        // Nothing resolved.
        let client = build_client_with(policy, Arc::new(FixedResolver(Vec::new())), CONNECT_TIMEOUT, REQUEST_TIMEOUT).unwrap();
        let out = call_refresh_url(&client, url).await;
        assert_eq!(out.code, Some(RefreshCode::Dns));
    }

    #[tokio::test]
    async fn refresh_reads_at_most_64k_and_honours_the_timeout() {
        let app = spawn_app("size").await;
        let (_mock, base) = spawn_mock(app.port).await;
        let key = secret();
        let t0 = Instant::now();
        let r = app
            .refresh(json!({"refreshUrl": format!("{base}/big?key={key}"), "checkIp": false, "settleMs": 0}))
            .await;
        assert_eq!((r.status, r.json["refresh"]["ok"].clone()), (200, json!(true)), "{}", &r.text[..r.text.len().min(400)]);
        let snippet = r.json["refresh"]["body"].as_str().unwrap();
        assert!(snippet.chars().count() <= SNIPPET_CHARS);
        assert!(snippet.starts_with("*** AAAA"), "{snippet}");
        assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", t0.elapsed());
        no_secret(&r, &key);

        let url = u(&format!("{base}/slow?ms=2000&key={key}"));
        let policy = Arc::new(AddrPolicy::new(&url, HashSet::new()));
        let client =
            build_client_with(policy, Arc::new(GuardedResolver), CONNECT_TIMEOUT, Duration::from_millis(500)).unwrap();
        let t0 = Instant::now();
        let out = call_refresh_url(&client, url).await;
        assert_eq!(out.code, Some(RefreshCode::Timeout));
        assert!(t0.elapsed() < Duration::from_millis(1800), "{:?}", t0.elapsed());
        app.stop();
    }

    /// The read cap itself (a finite 1 MiB body looks the same with or without it): a chunked answer that
    /// never ends. With the cap the call returns once 64 KiB arrived; without it the read only stops at
    /// the (here 3 s) timeout with code `timeout`. Only 256 KiB is ever sent, so a regression cannot
    /// exhaust memory.
    #[tokio::test]
    async fn refresh_stops_reading_an_endless_body_at_64k() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let key = secret();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let echoed = key.clone();
        let server = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let mut out = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            let first = format!("{echoed} ");
            out.extend_from_slice(format!("{:x}\r\n{first}\r\n", first.len()).as_bytes());
            let chunk = "A".repeat(8 * 1024);
            for _ in 0..32 {
                out.extend_from_slice(format!("{:x}\r\n{chunk}\r\n", chunk.len()).as_bytes());
            }
            // No terminating `0\r\n\r\n`: the answer never ends on its own.
            let _ = sock.write_all(&out).await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let url = u(&format!("http://127.0.0.1:{port}/endless?key={key}"));
        let policy = Arc::new(AddrPolicy::new(&url, HashSet::new()));
        let client = build_client_with(policy, Arc::new(GuardedResolver), CONNECT_TIMEOUT, Duration::from_secs(3)).unwrap();
        let t0 = Instant::now();
        let out = call_refresh_url(&client, url).await;
        let elapsed = t0.elapsed();
        assert_eq!((out.ok, out.code, out.http_status), (true, None, Some(200)), "{:?}", out.error);
        assert!(elapsed < Duration::from_secs(2), "stopped at 64 KiB, not at the timeout: {elapsed:?}");
        let snippet = out.body.unwrap_or_default();
        assert!(snippet.starts_with("*** AAAA") && !snippet.contains(&key), "{snippet}");
        server.abort();
    }

    // ---------------------------------------------------------------- HTTP: pre-flight

    #[tokio::test]
    async fn refresh_preflight_rejections() {
        let app = spawn_app("pre").await;
        let p = app.port;
        // Never contacted: every case is refused before any outbound request (a closed loopback port).
        let ok_url = format!("http://127.0.0.1:{}/rotate", closed_port());
        let with = |extra: Value| {
            let mut b = json!({"refreshUrl": ok_url});
            for (k, v) in extra.as_object().unwrap() {
                b[k] = v.clone();
            }
            b
        };
        let cases: Vec<(Value, &str)> = vec![
            (json!({"refreshUrl": format!("http://127.0.0.1:{p}/api/health")}), "blocked_address"),
            (json!({"refreshUrl": format!("http://2130706433:{p}/")}), "blocked_address"),
            (json!({"refreshUrl": format!("http://localhost:{p}/")}), "blocked_address"),
            (json!({"refreshUrl": format!("http://[::1]:{p}/")}), "blocked_address"),
            (json!({"refreshUrl": "http://0.0.0.0/"}), "blocked_address"),
            (json!({"refreshUrl": "http://169.254.169.254/latest/meta-data"}), "blocked_address"),
            (json!({"refreshUrl": "http://100.100.100.200/"}), "blocked_address"),
            (json!({"refreshUrl": "ftp://x/"}), "invalid_url"),
            (json!({"refreshUrl": "http://a b/"}), "invalid_url"),
            (json!({"refreshUrl": "http://a/\r\nX: y"}), "invalid_url"),
            (json!({"refreshUrl": format!("http://h/{}", "a".repeat(2100))}), "invalid_url"),
            (json!({}), "invalid_body"),
            (json!([1]), "invalid_body"),
            (json!({"refreshUrl": 5}), "invalid_body"),
            (with(json!({"settleMs": -1})), "invalid_body"),
            (with(json!({"settleMs": 20000})), "invalid_body"),
            (with(json!({"settleMs": 1.5})), "invalid_body"),
            (with(json!({"checkIp": "yes"})), "invalid_body"),
            (with(json!({"profileId": 5})), "invalid_body"),
            (with(json!({"proxy": {"scheme": "http", "port": 70000}})), "invalid_proxy"),
            (with(json!({"proxy": "socks5://h:1"})), "invalid_proxy"),
            (with(json!({"proxy": [1]})), "invalid_proxy"),
            (with(json!({"profileId": "../x"})), "invalid_profile_id"),
        ];
        let e0 = app.epoch();
        for (body, code) in cases {
            let r = app.refresh(body.clone()).await;
            assert_eq!((r.status, r.json["code"].clone()), (400, json!(code)), "{body}: {}", r.text);
            assert!(r.json["error"].is_string(), "{}", r.text);
            assert_eq!(r.cache_control.as_deref(), Some("no-store"));
        }
        assert_eq!(app.epoch(), e0, "pre-flight refusals never open a refresh window");
        let r = app.refresh(with(json!({"proxy": {"scheme": "http", "port": 70000}}))).await;
        assert_eq!(r.json["error"], json!("Invalid proxy.port (must be integer 0..=65535)"));
        let r = app.refresh(with(json!({"proxy": "socks5://h:1"}))).await;
        assert_eq!(r.json["error"], json!("Invalid proxy (must be an object)"));
        // Not JSON / too large: axum's rejection, still no-store.
        let resp = app
            .http
            .post(format!("{}{ROUTE}", app.base))
            .header("X-Kameleo-Token", &app.st.api_token)
            .header("Content-Type", "application/json")
            .body("{not json")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 400);
        assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
        let r = app.refresh(with(json!({"pad": "A".repeat(BODY_LIMIT + 1)}))).await;
        assert_eq!(r.status, 413, "{}", r.text);
        assert_eq!(r.cache_control.as_deref(), Some("no-store"));
        app.stop();
    }

    // ---------------------------------------------------------------- HTTP: concurrency

    #[tokio::test]
    async fn same_link_is_single_flight_and_released_after_completion_or_disconnect() {
        let app = spawn_app("conc").await;
        let (_mock, base) = spawn_mock(app.port).await;
        let body = |url: &str| json!({"refreshUrl": url, "checkIp": false, "settleMs": 0});
        let same = format!("{base}/slow?ms=1000&key={}", secret());
        let other = format!("{base}/slow?ms=1000&key={}", secret());
        let (a, b, c) = tokio::join!(app.refresh(body(&same)), app.refresh(body(&same)), app.refresh(body(&other)));
        let mut codes = vec![a.status, b.status];
        codes.sort_unstable();
        assert_eq!(codes, vec![200, 409], "{} / {}", a.text, b.text);
        let conflict = if a.status == 409 { &a } else { &b };
        assert_eq!(conflict.json["code"], json!("refresh_in_progress"));
        assert_eq!(conflict.json["error"], json!("A refresh with this link is already in progress"));
        assert_eq!(conflict.cache_control.as_deref(), Some("no-store"));
        assert_eq!(c.status, 200, "a different link runs in parallel: {}", c.text);
        let again = app.refresh(body(&same)).await;
        assert_eq!(again.status, 200, "released after completion: {}", again.text);

        // A client that gives up: axum drops the handler future, the guard goes with it.
        let slow = format!("{base}/slow?ms=4000&key={}", secret());
        let gave_up = tokio::time::timeout(Duration::from_millis(400), app.refresh(body(&slow))).await;
        assert!(gave_up.is_err());
        tokio::time::sleep(Duration::from_millis(300)).await;
        let after = app.refresh(body(&slow)).await;
        assert_eq!(after.status, 200, "released on disconnect: {}", after.text);
        app.stop();
    }

    // ---------------------------------------------------------------- HTTP: proxy resolution

    #[tokio::test]
    async fn refresh_tests_the_given_or_the_stored_proxy() {
        let app = spawn_app("px").await;
        let (_mock, base) = spawn_mock(app.port).await;
        let key = secret();
        let rot = format!("{base}/rotate?key={key}");
        let closed = closed_port();

        let r = app
            .refresh(json!({"refreshUrl": rot, "settleMs": 0,
                            "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": closed}}))
            .await;
        let v = &r.json;
        assert_eq!(r.status, 200, "{}", r.text);
        assert_eq!((v["ok"].clone(), v["refresh"]["ok"].clone()), (json!(false), json!(true)), "{v}");
        assert_eq!((v["test"]["ok"].clone(), v["test"]["status"].clone()), (json!(false), json!("failed")));
        assert_eq!(v["test"]["scheme"], json!("socks5"));
        assert!(!v["test"]["steps"].as_array().unwrap().is_empty());
        assert_eq!(v["testSkipped"], Value::Null);
        no_secret(&r, &key);

        let r = app.refresh(json!({"refreshUrl": rot, "settleMs": 0, "proxy": {"scheme": "none"}})).await;
        assert_eq!((r.json["ok"].clone(), r.json["testSkipped"].clone()), (json!(true), json!("no_proxy")), "{}", r.text);
        assert_eq!(r.json["test"], Value::Null);

        // The saved proxy of a profile (id sent in another case), password never echoed.
        let pw = format!("pw-{}", secret());
        let (code, _) = {
            let r = app
                .send(M::POST, "/api/profiles", true, &[], Some(json!({"id": "refreshprof", "name": "R",
                    "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": closed, "username": "u", "password": pw}})))
                .await;
            (r.status, r.json)
        };
        assert_eq!(code, 201);
        let r = app.refresh(json!({"refreshUrl": rot, "settleMs": 0, "profileId": "REFRESHPROF"})).await;
        let v = &r.json;
        assert_eq!(r.status, 200, "{}", r.text);
        assert_eq!(v["test"]["scheme"], json!("socks5"), "the stored proxy was tested: {v}");
        assert_eq!(v["test"]["ok"], json!(false));
        assert_eq!(v["profileId"], json!("refreshprof"));
        assert_eq!((v["running"].clone(), v["starting"].clone()), (json!(false), json!(false)));
        assert!(!r.text.contains(&pw), "{}", r.text);
        no_secret(&r, &key);

        // checkIp:false wins over the stored proxy.
        let r = app
            .refresh(json!({"refreshUrl": rot, "settleMs": 0, "profileId": "refreshprof", "checkIp": false}))
            .await;
        assert_eq!((r.json["test"].clone(), r.json["testSkipped"].clone()), (Value::Null, json!("disabled")));

        let r = app.refresh(json!({"refreshUrl": rot, "settleMs": 0, "profileId": "no-such-profile"})).await;
        assert_eq!((r.status, r.json["error"].clone()), (404, json!("Profile not found")), "{}", r.text);
        assert_eq!(r.cache_control.as_deref(), Some("no-store"));
        // An explicit proxy needs no stored profile.
        let r = app
            .refresh(json!({"refreshUrl": rot, "settleMs": 0, "profileId": "no-such-profile", "proxy": {"scheme": "none"}}))
            .await;
        assert_eq!((r.status, r.json["profileId"].clone()), (200, json!("no-such-profile")), "{}", r.text);

        // A stored proxy that is not an object: refresh still runs, no IP test.
        {
            let con = rusqlite::Connection::open(&app.st.store.db_path).unwrap();
            let raw: String = con
                .query_row("SELECT data_json FROM profiles WHERE id = 'refreshprof'", [], |row| row.get(0))
                .unwrap();
            let mut prof: Value = serde_json::from_str(&raw).unwrap();
            prof["proxy"] = json!("socks5://127.0.0.1:1");
            con.execute(
                "UPDATE profiles SET data_json = ?1 WHERE id = 'refreshprof'",
                rusqlite::params![prof.to_string()],
            )
            .unwrap();
        }
        let r = app.refresh(json!({"refreshUrl": rot, "settleMs": 0, "profileId": "refreshprof"})).await;
        assert_eq!(
            (r.status, r.json["refresh"]["ok"].clone(), r.json["testSkipped"].clone()),
            (200, json!(true), json!("invalid_stored_proxy")),
            "{}",
            r.text
        );

        let r = app.send(M::POST, "/api/profiles/refreshprof/trash", true, &[], None).await;
        assert_eq!(r.status, 200, "{}", r.text);
        let r = app.refresh(json!({"refreshUrl": rot, "settleMs": 0, "profileId": "refreshprof"})).await;
        assert_eq!(r.status, 404, "trashed profile: {}", r.text);
        app.stop();
    }

    #[tokio::test]
    async fn settle_delay_is_applied_after_a_successful_refresh_only() {
        let app = spawn_app("settle").await;
        let (_mock, base) = spawn_mock(app.port).await;
        let t0 = Instant::now();
        let r = app
            .refresh(json!({"refreshUrl": format!("{base}/rotate?key={}", secret()), "checkIp": false, "settleMs": 600}))
            .await;
        assert_eq!(r.json["refresh"]["ok"], json!(true), "{}", r.text);
        assert!(t0.elapsed() >= Duration::from_millis(600), "{:?}", t0.elapsed());
        let t0 = Instant::now();
        let r = app
            .refresh(json!({"refreshUrl": format!("{base}/fail?key={}", secret()), "settleMs": 3000}))
            .await;
        assert_eq!(r.json["refresh"]["ok"], json!(false), "{}", r.text);
        assert!(t0.elapsed() < Duration::from_millis(2500), "no settle after a failure: {:?}", t0.elapsed());
        app.stop();
    }

    // ---------------------------------------------------------------- lib.rs regression

    #[tokio::test]
    async fn test_proxy_keeps_byte_identical_400_messages() {
        let app = spawn_app("tp").await;
        for (body, msg) in [
            (json!({"scheme": 123}), "Invalid proxy.scheme (must be string)"),
            (json!({"scheme": "ftp"}), "Invalid proxy.scheme 'ftp' (allowed: none, http, https, socks5, ssh)"),
            (json!({"scheme": "http", "port": 70000}), "Invalid proxy.port (must be integer 0..=65535)"),
            (json!({"scheme": "http", "host": 5}), "Invalid proxy.host (must be string)"),
        ] {
            let r = app.send(M::POST, "/api/tools/test-proxy", true, &[], Some(body.clone())).await;
            assert_eq!(r.status, 400, "{body}");
            assert_eq!(r.text, json!({"error": msg}).to_string(), "{body}");
        }
        let r = app.send(M::POST, "/api/tools/test-proxy", true, &[], Some(json!({"scheme": "none"}))).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.json["ok"], json!(true));
        assert_eq!(r.json["scheme"], json!("none"));
        app.stop();
    }

    // ---------------------------------------------------------------- system proxy: pure decisions

    fn env_proxy(v: &str) -> SystemProxyConfig {
        SystemProxyConfig::from_env_value(v)
    }

    #[test]
    fn local_ip_classes() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.1.1",
            "::1",
            "fd00::1",
            "fc00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_local_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "100.63.255.255", "203.0.113.5", "2001:db8::1", "fec0::1", "::ffff:8.8.8.8"] {
            assert!(!is_local_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn pre_resolution_classes() {
        let ips = |v: &[&str]| v.iter().map(|s| s.parse().unwrap()).collect::<Vec<IpAddr>>();
        assert_eq!(classify_pre_resolved("x.test", vec![]), PreResolved::Unresolved);
        for refused in [
            &["127.0.0.1"][..],
            &["::1", "169.254.169.254"],
            &["0.0.0.0"],
            &["::ffff:127.0.0.1", "100.100.100.200"],
            // A public address next to a loopback / refused one: the proxy resolves the name again and may
            // pick the refused one, so it is never sent through the proxy.
            &["127.0.0.1", "203.0.113.5"],
            &["203.0.113.5", "169.254.169.254"],
            &["8.8.8.8", "::1"],
            &["2001:db8::1", "fe80::1"],
            &["10.0.0.5", "8.8.8.8", "100.100.100.200"],
        ] {
            assert_eq!(classify_pre_resolved("x.test", ips(refused)), PreResolved::Refused, "{refused:?}");
        }
        // Every usable address LAN: direct, where GuardedResolver drops the loopback / refused ones.
        for lan in [
            &["10.0.0.5"][..],
            &["192.168.1.1", "fd00::1"],
            &["100.64.0.1"],
            &["127.0.0.1", "10.0.0.1"],
            &["192.168.8.1", "169.254.169.254"],
        ] {
            assert_eq!(classify_pre_resolved("x.test", ips(lan)), PreResolved::Lan, "{lan:?}");
        }
        for public in [&["8.8.8.8"][..], &["10.0.0.5", "8.8.8.8"], &["203.0.113.5", "203.0.113.6"], &["2001:db8::1"]] {
            assert_eq!(classify_pre_resolved("x.test", ips(public)), PreResolved::Public, "{public:?}");
        }
        // `localhost` names get the fixed loopback pair (never the looked-up answer): local, never proxied.
        assert_eq!(classify_pre_resolved("a.localhost", ips(&["8.8.8.8"])), PreResolved::Lan);
    }

    #[test]
    fn route_decision_table() {
        let none = SystemProxyConfig::none();
        let px = env_proxy("http://127.0.0.1:7890");
        let reg = |enable, server, bypass, pac| SystemProxyConfig::from_registry(enable, server, bypass, pac);
        let https_only = reg(Some(1), Some("https=127.0.0.1:7890"), Some("*.corp.example;<local>"), None);
        let off = env_proxy("off");
        let garbage = env_proxy("socks5://127.0.0.1:7890");
        let pac = reg(Some(0), Some("127.0.0.1:7890"), None, Some("http://127.0.0.1:33331/pac"));
        let socks = reg(Some(1), Some("socks=127.0.0.1:7891"), None, None);
        let flag_off = reg(Some(0), Some("127.0.0.1:7890"), None, None);
        let http_socks = reg(Some(1), Some("http=127.0.0.1:7890;socks=127.0.0.1:7891"), None, None);
        let https_garbage = reg(Some(1), Some("http=127.0.0.1:7890;https=garbage"), None, None);
        let no_server = reg(Some(1), None, None, None);
        let ftp_only = reg(Some(1), Some("ftp=127.0.0.1:21"), None, None);
        let directs: Vec<(&SystemProxyConfig, &str, RouteNote)> = vec![
            (&none, "https://p.example/r", RouteNote::NoSystemProxy),
            (&none, "http://127.0.0.1:9/r", RouteNote::NoSystemProxy),
            (&off, "https://p.example/r", RouteNote::NoSystemProxy),
            (&flag_off, "https://p.example/r", RouteNote::NoSystemProxy),
            (&garbage, "https://p.example/r", RouteNote::Unsupported),
            (&pac, "https://p.example/r", RouteNote::Unsupported),
            (&socks, "https://p.example/r", RouteNote::Unsupported),
            // Usable for the other scheme only: the system has no proxy for this one (status: supported).
            (&https_only, "http://p.example/r", RouteNote::NoSystemProxy),
            (&no_server, "https://p.example/r", RouteNote::NoSystemProxy),
            (&ftp_only, "https://p.example/r", RouteNote::NoSystemProxy),
            // ... unless the system would send it through SOCKS or the entry for it is garbage.
            (&http_socks, "https://p.example/r", RouteNote::Unsupported),
            (&https_garbage, "https://p.example/r", RouteNote::Unsupported),
        ];
        for (sys, url, note) in directs {
            assert_eq!(static_route(sys, &u(url)), StaticRoute::Direct(note), "{sys:?} {url}");
        }
        let candidate = |sys: &SystemProxyConfig, url: &str| match static_route(sys, &u(url)) {
            StaticRoute::Candidate { proxy, bypass } => (proxy.display(), bypass),
            other => panic!("{url}: {other:?}"),
        };
        for url in [
            "https://p.example/r",
            "http://p.example/r",
            "http://203.0.113.5/r",
            "http://[2001:db8::1]/r",
            "http://172.32.0.1/r",
            "http://11.0.0.1/r",
            "https://modem/r",
        ] {
            assert_eq!(candidate(&px, url), ("127.0.0.1:7890".to_string(), false), "{url}");
        }
        for url in [
            "http://127.0.0.1:9/r",
            "http://localhost:9/r",
            "http://LOCALHOST./r",
            "http://a.localhost/r",
            "http://10.1.2.3/r",
            "http://172.16.0.1/r",
            "http://192.168.8.1/r",
            "http://100.64.0.1/r",
            "http://[fd00::1]/r",
            "http://[::1]:9/r",
            "http://[::ffff:192.168.1.1]/r",
        ] {
            assert_eq!(candidate(&px, url), ("127.0.0.1:7890".to_string(), true), "{url}");
        }
        // ProxyOverride: globs and <local>.
        assert_eq!(candidate(&https_only, "https://x.corp.example/r"), ("127.0.0.1:7890".to_string(), true));
        assert_eq!(candidate(&https_only, "https://modem/r"), ("127.0.0.1:7890".to_string(), true));
        assert_eq!(candidate(&https_only, "https://corp.example/r"), ("127.0.0.1:7890".to_string(), false));
        assert_eq!(candidate(&http_socks, "http://p.example/r"), ("127.0.0.1:7890".to_string(), false));
        assert_eq!(candidate(&https_garbage, "http://p.example/r"), ("127.0.0.1:7890".to_string(), false));
    }

    #[test]
    fn proxy_address_refusal() {
        let blocked: HashSet<u16> = [47001, 47002].into_iter().collect();
        let refused = |ip: &str, port: u16| proxy_addr_refused(ip.parse().unwrap(), port, &blocked);
        for (ip, port) in [
            ("127.0.0.1", 47001),
            ("127.0.0.9", 47002),
            ("::1", 47002),
            ("::ffff:127.0.0.1", 47001),
            ("0.0.0.0", 7890),
            ("::", 7890),
            ("169.254.169.254", 80),
            ("fe80::1", 7890),
            ("224.0.0.1", 7890),
            ("255.255.255.255", 7890),
            ("100.100.100.200", 80),
            ("fd00:ec2::254", 80),
        ] {
            assert!(refused(ip, port), "{ip}:{port}");
        }
        for (ip, port) in [("127.0.0.1", 7890), ("::1", 7890), ("192.168.1.2", 47001), ("10.0.0.2", 7890), ("8.8.8.8", 3128)] {
            assert!(!refused(ip, port), "{ip}:{port}");
        }
    }

    #[test]
    fn route_body_field_and_outcome_json() {
        let parse = |route: Value| {
            let body = json!({"refreshUrl": "http://h/r", "route": route});
            RefreshRequest::parse(&body).map(|r| r.route).map_err(|resp| resp.status().as_u16())
        };
        assert_eq!(RefreshRequest::parse(&json!({"refreshUrl": "http://h/r"})).ok().map(|r| r.route), Some(RouteRequest::Auto));
        assert_eq!(parse(json!(null)), Ok(RouteRequest::Auto));
        assert_eq!(parse(json!("auto")), Ok(RouteRequest::Auto));
        assert_eq!(parse(json!("direct")), Ok(RouteRequest::Direct));
        for bad in [json!("AUTO"), json!("proxy"), json!(""), json!(1), json!(true), json!([]), json!({})] {
            assert_eq!(parse(bad.clone()), Err(400), "{bad}");
        }
        let mut o = RefreshOutcome::failed(RefreshCode::ProxyConnect, None, 3, None);
        assert_eq!(o.to_json()["route"], json!("direct"));
        o = o.with_route(RouteInfo::system_proxy(&system_proxy::parse_endpoint("http://u:SEKRITPW@127.0.0.1:7890").unwrap()));
        let v = o.to_json();
        assert_eq!(
            v,
            json!({"ok": false, "httpStatus": null, "elapsedMs": 3, "code": "proxy_connect",
                   "error": "Could not connect through the system proxy", "body": null,
                   "route": "system_proxy", "proxy": "127.0.0.1:7890", "routeNote": null})
        );
        assert!(!v.to_string().contains("SEKRITPW"));
        for (note, s) in [
            (RouteNote::NoSystemProxy, "no_system_proxy"),
            (RouteNote::Unsupported, "system_proxy_unsupported"),
            (RouteNote::Bypassed, "bypassed"),
            (RouteNote::Refused, "system_proxy_refused"),
            (RouteNote::Unreachable, "system_proxy_unreachable"),
        ] {
            let v = RefreshOutcome::failed(RefreshCode::Connect, None, 0, None)
                .with_route(RouteInfo::direct(Some(note)))
                .to_json();
            assert_eq!((v["route"].clone(), v["proxy"].clone(), v["routeNote"].clone()), (json!("direct"), Value::Null, json!(s)));
        }
    }

    #[test]
    fn read_system_proxy_follows_the_env_override() {
        // Only this test reads the variable (every test app is pinned), so setting it here races nothing.
        std::env::set_var(system_proxy::ENV_VAR, " http://127.0.0.1:7890 ");
        let on = system_proxy::read_system_proxy();
        std::env::set_var(system_proxy::ENV_VAR, "off");
        let off = system_proxy::read_system_proxy();
        std::env::remove_var(system_proxy::ENV_VAR);
        let fallback = system_proxy::read_system_proxy();
        assert_eq!(on.status_json()["server"], json!("127.0.0.1:7890"));
        assert_eq!(on.status_json()["source"], json!("env"));
        assert_eq!((off.status_json()["source"].clone(), off.enabled), (json!("env"), false));
        // Without the override: the registry (read-only) on Windows, else none.
        let src = fallback.status_json()["source"].clone();
        assert!(src == json!("registry") || src == json!("none"), "{src}");
        if !cfg!(windows) {
            assert_eq!(src, json!("none"));
        }
    }

    // ---------------------------------------------------------------- system proxy: mock HTTP proxy

    /// What the mock proxy answers to a `CONNECT`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ConnectMode {
        Refuse502,
        CloseAtOnce,
        EstablishThenClose,
    }

    #[derive(Debug, Clone)]
    struct ProxyReq {
        method: String,
        target: String,
        proxy_auth: Option<String>,
        referer: Option<String>,
        user_agent: Option<String>,
    }

    /// Raw tokio HTTP proxy bound to 127.0.0.1. Counts accepted connections (the reachability probe
    /// included) and the requests received. An absolute-form `GET` is answered by the proxy itself acting
    /// as the provider (nothing is ever forwarded), a `CONNECT` per [`ConnectMode`].
    struct MockProxy {
        port: u16,
        connections: AtomicUsize,
        requests: Mutex<Vec<ProxyReq>>,
        connect_mode: Mutex<ConnectMode>,
        /// A request without exactly this `Proxy-Authorization` gets 407.
        require_auth: Mutex<Option<String>>,
        /// Close an absolute-form `GET` without answering.
        drop_gets: AtomicBool,
        engine_port: AtomicU16,
        /// Location of `/to-lan` (before `?query`).
        lan_hop: Mutex<String>,
    }

    impl MockProxy {
        fn requests(&self) -> Vec<ProxyReq> {
            self.requests.lock().unwrap().clone()
        }

        fn connections(&self) -> usize {
            self.connections.load(Ordering::SeqCst)
        }

        fn shown(&self) -> String {
            format!("127.0.0.1:{}", self.port)
        }

        fn answer(&self, target: &str) -> String {
            let url = u(target);
            let q = url.query().unwrap_or("").to_string();
            let key = url.query_pairs().find(|(k, _)| k == "key").map(|(_, v)| v.into_owned()).unwrap_or_default();
            let port = url.port_or_known_default().unwrap_or(80);
            let found = |loc: String| http_reply("302 Found", &format!("Location: {loc}\r\n"), "");
            match url.path() {
                "/rotate" | "/ok" => http_reply(
                    "200 OK",
                    "Content-Type: application/json\r\n",
                    &json!({"success": true, "msg": format!("rotated, key {key}")}).to_string(),
                ),
                "/fail" => http_reply("500 Internal Server Error", "", &format!("internal error for key {key}")),
                "/to-ok" => found(format!("/ok?{q}")),
                "/loop" => found(format!("/loop?{q}")),
                "/to-engine" => found(format!("http://127.0.0.1:{}/api/profiles", self.engine_port.load(Ordering::SeqCst))),
                "/to-name" => found(format!("http://rebind.test:{port}/ok?{q}")),
                "/to-lan" => found(format!("{}?{q}", self.lan_hop.lock().unwrap())),
                "/to-long" => found(format!("/ok?pad={}&{q}", "a".repeat(MAX_URL_LEN))),
                _ => http_reply("404 Not Found", "", ""),
            }
        }
    }

    fn http_reply(status: &str, extra: &str, body: &str) -> String {
        format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}", body.len())
    }

    async fn proxy_conn(px: Arc<MockProxy>, mut sock: tokio::net::TcpStream) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut head = Vec::new();
        let mut buf = [0u8; 2048];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            match sock.read(&mut buf).await {
                // The reachability probe: connect and close, no request.
                Ok(0) | Err(_) => return,
                Ok(n) => head.extend_from_slice(&buf[..n]),
            }
            if head.len() > 64 * 1024 {
                return;
            }
        }
        let text = String::from_utf8_lossy(&head).into_owned();
        let mut first = text.split("\r\n").next().unwrap_or("").split(' ');
        let method = first.next().unwrap_or("").to_string();
        let target = first.next().unwrap_or("").to_string();
        let header = |name: &str| {
            text.split("\r\n").skip(1).find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim().eq_ignore_ascii_case(name).then(|| v.trim().to_string())
            })
        };
        let req = ProxyReq {
            method: method.clone(),
            target: target.clone(),
            proxy_auth: header("proxy-authorization"),
            referer: header("referer"),
            user_agent: header("user-agent"),
        };
        px.requests.lock().unwrap().push(req.clone());
        let wanted = px.require_auth.lock().unwrap().clone();
        let mode = *px.connect_mode.lock().unwrap();
        let answer: Option<String> = if wanted.is_some() && wanted != req.proxy_auth {
            Some(http_reply(
                "407 Proxy Authentication Required",
                "Proxy-Authenticate: Basic realm=\"mock\"\r\n",
                "proxy auth required",
            ))
        } else if method == "CONNECT" {
            match mode {
                ConnectMode::Refuse502 => Some(http_reply("502 Bad Gateway", "", "")),
                ConnectMode::CloseAtOnce => None,
                ConnectMode::EstablishThenClose => Some("HTTP/1.1 200 Connection established\r\n\r\n".to_string()),
            }
        } else if method == "GET" && target.starts_with("http://") {
            (!px.drop_gets.load(Ordering::SeqCst)).then(|| px.answer(&target))
        } else {
            Some(http_reply("400 Bad Request", "", ""))
        };
        if let Some(a) = answer {
            let _ = sock.write_all(a.as_bytes()).await;
            let _ = sock.flush().await;
        }
        let _ = sock.shutdown().await;
    }

    async fn spawn_proxy() -> Arc<MockProxy> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let px = Arc::new(MockProxy {
            port,
            connections: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
            connect_mode: Mutex::new(ConnectMode::Refuse502),
            require_auth: Mutex::new(None),
            drop_gets: AtomicBool::new(false),
            engine_port: AtomicU16::new(0),
            lan_hop: Mutex::new(String::new()),
        });
        let srv = px.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                srv.connections.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(proxy_conn(srv.clone(), sock));
            }
        });
        px
    }

    /// Name -> addresses; unknown names resolve to nothing.
    struct TableLookup(HashMap<String, Vec<IpAddr>>);

    impl Lookup for TableLookup {
        fn lookup(&self, host: &str) -> LookupFuture {
            let ips = self.0.get(host).cloned().unwrap_or_default();
            Box::pin(async move { ips })
        }
    }

    /// Every name -> 127.0.0.1, UNFILTERED: lets a direct client reach a loopback mock under a DNS name
    /// (production filters with `GuardedResolver`).
    struct LoopbackResolver;

    impl Resolve for LoopbackResolver {
        fn resolve(&self, _name: Name) -> Resolving {
            Box::pin(async { Ok(Box::new(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))].into_iter()) as Addrs) })
        }
    }

    /// [`GuardedResolver`]'s filtering over a name table instead of real DNS.
    struct GuardedTable(HashMap<String, Vec<IpAddr>>);

    impl Resolve for GuardedTable {
        fn resolve(&self, name: Name) -> Resolving {
            let host = name.as_str().to_string();
            let addrs: Vec<SocketAddr> = self
                .0
                .get(&host)
                .map(|ips| ips.iter().map(|ip| SocketAddr::new(*ip, 0)).collect())
                .unwrap_or_default();
            Box::pin(async move { resolved_or_refused(&host, addrs) })
        }
    }

    fn name_table(table: &[(&str, &[&str])]) -> HashMap<String, Vec<IpAddr>> {
        table
            .iter()
            .map(|(host, ips)| (host.to_string(), ips.iter().map(|ip| ip.parse().unwrap()).collect()))
            .collect()
    }

    /// Lookups through `table`, every direct connection to loopback ([`LoopbackResolver`]).
    fn outbound_from(table: HashMap<String, Vec<IpAddr>>) -> Outbound {
        Outbound {
            direct_resolver: Arc::new(LoopbackResolver),
            lookup: Arc::new(TableLookup(table)),
            connect_timeout: CONNECT_TIMEOUT,
            total_timeout: Duration::from_secs(10),
            probe_timeout: PROBE_TIMEOUT,
        }
    }

    fn outbound(table: &[(&str, &[&str])]) -> Outbound {
        outbound_from(name_table(table))
    }

    /// The handler's outbound part (`PreparedCall::prepare` + `run`) for `route: "auto"`.
    async fn run_auto(sys: &SystemProxyConfig, url: &str, blocked: &[u16], out: &Outbound) -> RefreshOutcome {
        let url = u(url);
        let policy = Arc::new(AddrPolicy::new(&url, blocked.iter().copied().collect()));
        assert_eq!(policy.check(&url, false), Ok(()), "{url}");
        let call = PreparedCall::prepare(Some(sys), policy, &url, out).await.unwrap();
        call.run(url).await
    }

    fn basic(user: &str, pass: &str) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let raw = format!("{user}:{pass}");
        let mut out = String::from("Basic ");
        for c in raw.as_bytes().chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(c.get(1).copied().unwrap_or(0)) << 8)
                | u32::from(c.get(2).copied().unwrap_or(0));
            for i in 0..4 {
                out.push(if i <= c.len() { T[((n >> (18 - 6 * i)) & 63) as usize] as char } else { '=' });
            }
        }
        out
    }

    fn gets(px: &MockProxy) -> Vec<String> {
        px.requests().into_iter().filter(|r| r.method == "GET").map(|r| r.target).collect()
    }

    // ---------------------------------------------------------------- system proxy: outbound

    #[tokio::test]
    async fn auto_refresh_goes_through_the_system_proxy() {
        assert_eq!(basic("Aladdin", "open sesame"), "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
        let px = spawn_proxy().await;
        let sys = env_proxy(&format!("http://kmuser:pw%3ASEKRITPW@127.0.0.1:{}", px.port));
        let out = outbound(&[("public.test", &["203.0.113.5"])]);
        let key = secret();

        // Not resolvable locally (poisoned DNS): the proxy resolves it.
        let o = run_auto(&sys, &format!("http://provider.test:8080/rotate?key={key}"), &[], &out).await;
        assert_eq!((o.ok, o.code, o.http_status), (true, None, Some(200)), "{:?}", o.error);
        assert_eq!(o.route, RouteInfo::system_proxy(&system_proxy::parse_endpoint(&px.shown()).unwrap()));
        let v = o.to_json();
        assert_eq!((v["route"].clone(), v["proxy"].clone(), v["routeNote"].clone()), (json!("system_proxy"), json!(px.shown()), Value::Null));
        assert!(v["body"].as_str().unwrap().contains("***"), "{v}");
        let text = v.to_string();
        for s in [key.as_str(), "kmuser", "SEKRITPW"] {
            assert!(!text.contains(s), "{s} in {text}");
        }
        let reqs = px.requests();
        assert_eq!(reqs.len(), 1, "{reqs:?}");
        assert_eq!(reqs[0].method, "GET");
        assert_eq!(reqs[0].target, format!("http://provider.test:8080/rotate?key={key}"), "absolute-form GET");
        assert_eq!(reqs[0].proxy_auth.as_deref(), Some(basic("kmuser", "pw:SEKRITPW").as_str()), "decoded credentials");
        assert_eq!((reqs[0].referer.clone(), reqs[0].user_agent.as_deref()), (None, Some(USER_AGENT)));
        assert_eq!(px.connections(), 2, "the probe, then the request");

        // Resolves to a public address: through the proxy too.
        let o = run_auto(&sys, &format!("http://public.test:8080/rotate?key={key}"), &[], &out).await;
        assert_eq!((o.ok, o.route.route), (true, Route::SystemProxy));
        // An IP literal: no lookup at all.
        let o = run_auto(&sys, &format!("http://203.0.113.9:8080/fail?key={key}"), &[], &out).await;
        assert_eq!((o.code, o.http_status, o.route.route), (Some(RefreshCode::HttpStatus), Some(500), Route::SystemProxy));
        assert_eq!(o.body.as_deref(), Some("internal error for key ***"));
        assert_eq!(gets(&px).len(), 3);
    }

    #[tokio::test]
    async fn redirects_through_the_system_proxy_are_followed_manually() {
        let px = spawn_proxy().await;
        px.engine_port.store(47001, Ordering::SeqCst);
        let sys = env_proxy(&format!("127.0.0.1:{}", px.port));
        let (mock, base) = spawn_mock(0).await;
        let mock_port = u(&base).port().unwrap();
        *px.lan_hop.lock().unwrap() = format!("http://modem.test:{mock_port}/ok");
        let out = outbound(&[("rebind.test", &["127.0.0.1"]), ("modem.test", &["192.168.8.1"])]);
        let key = secret();
        let origin = "http://203.0.113.9:8080";

        // A relative same-origin hop: requested through the proxy again, no Referer.
        let o = run_auto(&sys, &format!("{origin}/to-ok?key={key}"), &[47001], &out).await;
        assert_eq!((o.ok, o.http_status, o.route.route), (true, Some(200), Route::SystemProxy), "{:?}", o.error);
        assert!(o.body.as_deref().unwrap().contains("key ***"), "{:?}", o.body);
        assert_eq!(gets(&px), vec![format!("{origin}/to-ok?key={key}"), format!("{origin}/ok?key={key}")]);
        assert!(px.requests().iter().all(|r| r.referer.is_none()));

        let n = gets(&px).len();
        let o = run_auto(&sys, &format!("{origin}/loop?key={key}"), &[47001], &out).await;
        assert_eq!((o.code, o.route.route), (Some(RefreshCode::RedirectBlocked), Route::SystemProxy));
        assert_eq!(gets(&px).len() - n, 1 + MAX_REDIRECTS, "original + 3 hops, the 4th refused");

        // Refused hops are never requested: the engine's port, an over-long Location, a name that
        // pre-resolves to loopback.
        for path in ["/to-engine", "/to-long", "/to-name"] {
            let n = gets(&px).len();
            let o = run_auto(&sys, &format!("{origin}{path}?key={key}"), &[47001], &out).await;
            assert_eq!(o.code, Some(RefreshCode::RedirectBlocked), "{path}");
            assert_eq!(gets(&px).len() - n, 1, "{path}: only the original request");
        }
        // A hop to a name with a public AND a loopback address is refused too: the proxy resolves the name
        // again and could pick 127.0.0.1. With public addresses only, the hop goes through the proxy.
        let mixed = outbound(&[("rebind.test", &["203.0.113.5", "127.0.0.1"])]);
        let n = gets(&px).len();
        let o = run_auto(&sys, &format!("{origin}/to-name?key={key}"), &[47001], &mixed).await;
        assert_eq!((o.code, o.route.route), (Some(RefreshCode::RedirectBlocked), Route::SystemProxy));
        assert_eq!(gets(&px).len() - n, 1, "mixed: only the original request");
        let public = outbound(&[("rebind.test", &["203.0.113.5", "203.0.113.6"])]);
        let n = gets(&px).len();
        let o = run_auto(&sys, &format!("{origin}/to-name?key={key}"), &[47001], &public).await;
        assert_eq!((o.ok, o.route.route), (true, Route::SystemProxy), "{:?}", o.error);
        assert_eq!(
            gets(&px)[n..].to_vec(),
            vec![format!("{origin}/to-name?key={key}"), format!("http://rebind.test:8080/ok?key={key}")]
        );

        // A hop to a name that resolves only to LAN addresses goes direct (here: to the loopback mock).
        let n = gets(&px).len();
        let o = run_auto(&sys, &format!("{origin}/to-lan?key={key}"), &[47001], &out).await;
        assert_eq!((o.ok, o.route.route), (true, Route::SystemProxy), "{:?}", o.error);
        assert_eq!(gets(&px).len() - n, 1, "the LAN hop did not use the proxy");
        assert_eq!(mock.hits(), 1);
        assert_eq!(mock.ok_headers.lock().unwrap()[0][0], None, "no Referer on the direct hop either");
        assert!(o.body.as_deref().unwrap().contains("key ***"), "{:?}", o.body);
    }

    #[tokio::test]
    async fn pre_resolution_refuses_loopback_names_before_anything_is_sent() {
        let px = spawn_proxy().await;
        let sys = env_proxy(&format!("http://127.0.0.1:{}", px.port));
        let (mock, base) = spawn_mock(0).await;
        let mock_port = u(&base).port().unwrap();
        let out = outbound(&[
            ("rebind.test", &["127.0.0.1", "::1"]),
            ("meta.test", &["169.254.169.254"]),
            // A public address next to a loopback / metadata one: the proxy could resolve it to either.
            ("mixed.test", &["203.0.113.5", "127.0.0.1"]),
            ("mixmeta.test", &["169.254.169.254", "203.0.113.5"]),
            ("lan.test", &["10.0.0.5"]),
            ("lanloop.test", &["10.0.0.5", "127.0.0.1"]),
        ]);
        for name in ["rebind.test", "meta.test", "mixed.test", "mixmeta.test"] {
            let o = run_auto(&sys, &format!("http://{name}:{mock_port}/rotate?key=x"), &[], &out).await;
            assert_eq!(o.code, Some(RefreshCode::BlockedAddress), "{name}");
            assert_eq!(o.error.as_deref(), Some(RefreshCode::BlockedAddress.message()));
            // Nothing went anywhere: no proxy is reported.
            assert_eq!(o.route, RouteInfo::direct(None), "{name}");
            let v = o.to_json();
            assert_eq!((v["route"].clone(), v["proxy"].clone(), v["routeNote"].clone()), (json!("direct"), Value::Null, Value::Null));
        }
        assert!(px.requests().is_empty(), "nothing was sent to the proxy: {:?}", px.requests());
        assert_eq!(mock.hits(), 0);
        // Only LAN addresses (a loopback one beside them is GuardedResolver's to drop): direct (`bypassed`),
        // the proxy is neither used nor probed.
        let conns = px.connections();
        for name in ["lan.test", "lanloop.test"] {
            let o = run_auto(&sys, &format!("http://{name}:{mock_port}/rotate?key=x"), &[], &out).await;
            assert_eq!((o.ok, o.route.clone()), (true, RouteInfo::direct(Some(RouteNote::Bypassed))), "{name}: {:?}", o.error);
        }
        assert_eq!((mock.hits(), px.requests().len(), px.connections()), (2, 0, conns));

        // With the proxy unreachable such a name goes direct like any other link, where the guarded resolver
        // refuses it (nothing is sent either).
        let dead = env_proxy(&format!("127.0.0.1:{}", closed_port()));
        let table: &[(&str, &[&str])] = &[("rebind.test", &["127.0.0.1"])];
        let mut guarded = outbound(table);
        guarded.direct_resolver = Arc::new(GuardedTable(name_table(table)));
        let o = run_auto(&dead, &format!("http://rebind.test:{mock_port}/rotate?key=x"), &[], &guarded).await;
        assert_eq!((o.code, o.route), (Some(RefreshCode::BlockedAddress), RouteInfo::direct(Some(RouteNote::Unreachable))));
        assert_eq!(mock.hits(), 2);
    }

    #[tokio::test]
    async fn bypassed_links_never_wait_for_the_system_proxy() {
        let (mock, base) = spawn_mock(0).await;
        let mock_port = u(&base).port().unwrap();
        let out = outbound(&[("lan.test", &["192.168.8.1"])]);
        let links = [
            format!("{base}/rotate?key=x"),
            format!("http://localhost:{mock_port}/rotate?key=x"),
            format!("http://lan.test:{mock_port}/rotate?key=x"),
        ];
        let px = spawn_proxy().await;
        // Clash closed with its flag left on (a closed loopback port takes ~2 s to refuse on Windows), a proxy
        // on a running profile's port, a live proxy: the link never waits for, or reports on, any of them.
        let dead = env_proxy(&format!("127.0.0.1:{}", closed_port()));
        let live = env_proxy(&px.shown());
        for (sys, blocked) in [(&dead, &[][..]), (&live, &[px.port][..]), (&live, &[][..])] {
            for link in &links {
                let t0 = Instant::now();
                let o = run_auto(sys, link, blocked, &out).await;
                assert_eq!((o.ok, o.route.clone()), (true, RouteInfo::direct(Some(RouteNote::Bypassed))), "{link}: {:?}", o.error);
                assert!(t0.elapsed() < PROBE_TIMEOUT, "{link}: {:?}", t0.elapsed());
            }
        }
        assert_eq!((px.connections(), mock.hits()), (0, 9), "the proxy was never probed");
    }

    /// Answers after the delay (`None`: never).
    struct SlowLookup(Option<Duration>, Vec<IpAddr>);

    impl Lookup for SlowLookup {
        fn lookup(&self, _host: &str) -> LookupFuture {
            let (delay, ips) = (self.0, self.1.clone());
            Box::pin(async move {
                match delay {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
                ips
            })
        }
    }

    #[tokio::test]
    async fn one_probe_budget_covers_the_proxy_name_lookup() {
        let budget = Duration::from_millis(800);
        let slack = Duration::from_millis(400);
        let none = HashSet::new();
        let localhost = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let dead = system_proxy::parse_endpoint(&format!("proxy.test:{}", closed_port())).unwrap();
        // The lookup never answers: unreachable once the budget is spent.
        let t0 = Instant::now();
        let r = prepare_proxy(&dead, &none, &SlowLookup(None, vec![]), budget).await;
        assert!(matches!(r, Err(RouteNote::Unreachable)), "{r:?}");
        assert!(t0.elapsed() < budget + slack, "{:?}", t0.elapsed());
        // A slow lookup, then a dead address: the connection attempt only gets what is left of the budget
        // (before: a fresh budget after the lookup, up to twice as long).
        let t0 = Instant::now();
        let r = prepare_proxy(&dead, &none, &SlowLookup(Some(Duration::from_millis(600)), localhost.clone()), budget).await;
        assert!(matches!(r, Err(RouteNote::Unreachable)), "{r:?}");
        assert!(t0.elapsed() < budget + slack, "{:?}", t0.elapsed());
        // A slow lookup, then a live proxy within the budget: used, pinned to the probed address.
        let px = spawn_proxy().await;
        let live = system_proxy::parse_endpoint(&format!("proxy.test:{}", px.port)).unwrap();
        let r = prepare_proxy(&live, &none, &SlowLookup(Some(Duration::from_millis(300)), localhost), budget).await;
        assert_eq!(r.map(|p| p.addr).ok(), Some(SocketAddr::from((Ipv4Addr::LOCALHOST, px.port))));
    }

    #[tokio::test]
    async fn unreachable_system_proxy_falls_back_to_direct_once() {
        let (mock, base) = spawn_mock(0).await;
        let mock_port = u(&base).port().unwrap();
        let sys = env_proxy(&format!("http://127.0.0.1:{}", closed_port()));
        // A name resolving to a public address (the direct client reaches the loopback mock, see `outbound`).
        let out = outbound(&[("public.test", &["203.0.113.5"])]);
        let t0 = Instant::now();
        let o = run_auto(&sys, &format!("http://public.test:{mock_port}/rotate?key=x"), &[], &out).await;
        assert_eq!((o.ok, o.route.clone()), (true, RouteInfo::direct(Some(RouteNote::Unreachable))), "{:?}", o.error);
        assert_eq!(mock.hits(), 1, "the provider is called exactly once");
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
        // Not resolvable locally: the same.
        let o = run_auto(&sys, &format!("http://provider.test:{mock_port}/rotate?key=x"), &[], &out).await;
        assert_eq!((o.ok, o.route.note), (true, Some(RouteNote::Unreachable)), "{:?}", o.error);
        assert_eq!(mock.hits(), 2);
        // A refused proxy (on a running profile's port): direct as well, never probed.
        let px = spawn_proxy().await;
        let o = run_auto(&env_proxy(&px.shown()), &format!("http://public.test:{mock_port}/rotate?key=x"), &[px.port], &out).await;
        assert_eq!((o.ok, o.route.clone()), (true, RouteInfo::direct(Some(RouteNote::Refused))), "{:?}", o.error);
        assert_eq!((mock.hits(), px.connections()), (3, 0));
    }

    #[tokio::test]
    async fn refused_system_proxy_addresses_are_never_contacted() {
        let px = spawn_proxy().await;
        let url = u("https://provider.example/rotate");
        let plan = |sys: SystemProxyConfig, blocked: &[u16], table: &[(&str, &[&str])]| {
            let blocked: HashSet<u16> = blocked.iter().copied().collect();
            let url = url.clone();
            let out = outbound(table);
            async move { plan_auto(&sys, &url, &blocked, &out).await }
        };
        let is = |p: Plan, note: RouteNote| matches!(p, Plan::Direct(Some(n)) if n == note);
        // The engine's port / a running profile's port on loopback.
        assert!(is(plan(env_proxy(&px.shown()), &[px.port], &[]).await, RouteNote::Refused));
        assert!(is(plan(env_proxy(&format!("localhost:{}", px.port)), &[px.port], &[]).await, RouteNote::Refused));
        assert_eq!(px.connections(), 0, "a refused proxy is not even probed");
        for bad in ["0.0.0.0:7890", "169.254.169.254:80", "[fe80::1]:7890", "224.0.0.1:7890", "100.100.100.200:80"] {
            assert!(is(plan(env_proxy(bad), &[], &[]).await, RouteNote::Refused), "{bad}");
        }
        // A named proxy: refused when ANY of its addresses is, unreachable when it resolves to nothing.
        let named = env_proxy(&format!("proxy.test:{}", px.port));
        assert!(is(plan(named.clone(), &[], &[("proxy.test", &["169.254.169.254", "127.0.0.1"])]).await, RouteNote::Refused));
        assert!(is(plan(named.clone(), &[], &[]).await, RouteNote::Unreachable));
        match plan(named, &[], &[("proxy.test", &["127.0.0.1"])]).await {
            Plan::Proxy(p) => assert_eq!(p.addr, SocketAddr::from((Ipv4Addr::LOCALHOST, px.port))),
            other => panic!("{other:?}"),
        }
        match plan(env_proxy(&format!("localhost:{}", px.port)), &[], &[]).await {
            Plan::Proxy(p) => assert_eq!(p.endpoint.display(), format!("localhost:{}", px.port)),
            other => panic!("{other:?}"),
        }
        assert!(px.requests().is_empty(), "plans never send a request");
    }

    #[tokio::test]
    async fn proxy_connect_is_told_apart_from_connect() {
        let px = spawn_proxy().await;
        let sys = env_proxy(&format!("http://127.0.0.1:{}", px.port));
        let out = outbound(&[]);
        let https = "https://203.0.113.9:8443/rotate?key=x";
        for (mode, code) in [
            (ConnectMode::Refuse502, RefreshCode::ProxyConnect),
            (ConnectMode::CloseAtOnce, RefreshCode::ProxyConnect),
            // The tunnel stood; the TLS handshake with the "provider" failed: as on the direct path.
            (ConnectMode::EstablishThenClose, RefreshCode::Connect),
        ] {
            *px.connect_mode.lock().unwrap() = mode;
            let o = run_auto(&sys, https, &[], &out).await;
            assert_eq!((o.code, o.http_status, o.route.route), (Some(code), None, Route::SystemProxy), "{mode:?}");
            assert_eq!(o.error.as_deref(), Some(code.message()), "{mode:?}");
        }
        let connects: Vec<String> = px.requests().into_iter().filter(|r| r.method == "CONNECT").map(|r| r.target).collect();
        assert_eq!(connects, vec!["203.0.113.9:8443".to_string(); 3]);
        // An http link: the proxy closes the connection without answering.
        px.drop_gets.store(true, Ordering::SeqCst);
        let o = run_auto(&sys, "http://203.0.113.9:8080/rotate?key=x", &[], &out).await;
        assert_eq!((o.code, o.http_status), (Some(RefreshCode::ProxyConnect), None));
        px.drop_gets.store(false, Ordering::SeqCst);
        // The proxy wants other credentials: 407 for http (absolute-form) and https (CONNECT) links.
        *px.require_auth.lock().unwrap() = Some(basic("right", "creds"));
        let wrong = env_proxy(&format!("http://wrong:creds@127.0.0.1:{}", px.port));
        let o = run_auto(&wrong, "http://203.0.113.9:8080/rotate?key=x", &[], &out).await;
        assert_eq!((o.code, o.http_status), (Some(RefreshCode::ProxyConnect), Some(407)));
        let o = run_auto(&wrong, https, &[], &out).await;
        assert_eq!((o.code, o.http_status), (Some(RefreshCode::ProxyConnect), None));
        let right = env_proxy(&format!("http://right:creds@127.0.0.1:{}", px.port));
        let o = run_auto(&right, "http://203.0.113.9:8080/rotate?key=x", &[], &out).await;
        assert_eq!((o.ok, o.http_status), (true, Some(200)), "{:?}", o.error);
    }

    // ---------------------------------------------------------------- system proxy: HTTP

    #[tokio::test]
    async fn refresh_reports_the_route_on_success_and_failure() {
        let app = spawn_app("sysproxy").await;
        let px = spawn_proxy().await;
        let (mock, base) = spawn_mock(app.port).await;
        let key = secret();
        let rot = format!("{base}/rotate?key={key}");
        let refresh_keys = |v: &Value| {
            let mut k: Vec<String> = v["refresh"].as_object().unwrap().keys().cloned().collect();
            k.sort();
            k
        };
        let want_keys = ["body", "code", "elapsedMs", "error", "httpStatus", "ok", "proxy", "route", "routeNote"];

        // Pinned "none": auto goes direct with a note; explicit direct without one.
        let r = app.refresh(json!({"refreshUrl": rot, "checkIp": false, "settleMs": 0})).await;
        assert_eq!(refresh_keys(&r.json), want_keys, "{}", r.text);
        assert_eq!(
            (r.json["refresh"]["route"].clone(), r.json["refresh"]["proxy"].clone(), r.json["refresh"]["routeNote"].clone()),
            (json!("direct"), Value::Null, json!("no_system_proxy"))
        );
        let r = app.refresh(json!({"refreshUrl": rot, "checkIp": false, "settleMs": 0, "route": "direct"})).await;
        assert_eq!((r.json["refresh"]["route"].clone(), r.json["refresh"]["routeNote"].clone()), (json!("direct"), Value::Null));

        app.pin_system_proxy(env_proxy(&format!("http://kmuser:SEKRITPW@127.0.0.1:{}", px.port)));
        // Invalid route values: 400 before anything happens.
        for bad in [json!("AUTO"), json!("proxy"), json!(1), json!(true), json!({})] {
            let r = app.refresh(json!({"refreshUrl": rot, "route": bad})).await;
            assert_eq!((r.status, r.json["code"].clone()), (400, json!("invalid_body")), "{bad}: {}", r.text);
            assert_eq!(r.json["error"], json!("Invalid route (must be \"auto\" or \"direct\")"));
            assert_eq!(r.cache_control.as_deref(), Some("no-store"));
        }
        assert_eq!(px.connections(), 0);
        // `route: "direct"`: the proxy is not even probed.
        let r = app.refresh(json!({"refreshUrl": rot, "checkIp": false, "settleMs": 0, "route": "direct"})).await;
        assert_eq!((r.json["refresh"]["ok"].clone(), r.json["refresh"]["route"].clone()), (json!(true), json!("direct")));
        assert_eq!((r.json["refresh"]["proxy"].clone(), r.json["refresh"]["routeNote"].clone()), (Value::Null, Value::Null));
        assert_eq!(px.connections(), 0);
        // A loopback link with auto: bypassed before the proxy is even probed.
        let r = app.refresh(json!({"refreshUrl": rot, "checkIp": false, "settleMs": 0, "route": null})).await;
        assert_eq!((r.json["refresh"]["route"].clone(), r.json["refresh"]["routeNote"].clone()), (json!("direct"), json!("bypassed")));
        assert_eq!((px.connections(), px.requests().len(), mock.hits()), (0, 0, 4));

        // Through the proxy: success ...
        let e0 = app.epoch();
        let r = app
            .refresh(json!({"refreshUrl": format!("http://203.0.113.9:8080/rotate?key={key}"), "checkIp": false, "settleMs": 0}))
            .await;
        let v = &r.json["refresh"];
        assert_eq!((r.status, v["ok"].clone(), v["httpStatus"].clone()), (200, json!(true), json!(200)), "{}", r.text);
        assert_eq!((v["route"].clone(), v["proxy"].clone(), v["routeNote"].clone()), (json!("system_proxy"), json!(px.shown()), Value::Null));
        assert_eq!(refresh_keys(&r.json), want_keys);
        assert_eq!(app.epoch(), e0 + 2, "the refresh window opens and closes as on the direct path");
        no_secret(&r, &key);
        assert!(!r.text.contains("SEKRITPW") && !r.text.contains("kmuser"), "{}", r.text);
        // ... and failure (same fields).
        let r = app.refresh(json!({"refreshUrl": format!("http://203.0.113.9:8080/fail?key={key}"), "settleMs": 0})).await;
        let v = &r.json["refresh"];
        assert_eq!((v["code"].clone(), v["httpStatus"].clone(), v["body"].clone()), (json!("http_status"), json!(500), json!("internal error for key ***")));
        assert_eq!((v["route"].clone(), v["proxy"].clone(), v["routeNote"].clone()), (json!("system_proxy"), json!(px.shown()), Value::Null));
        assert_eq!(r.json["testSkipped"], json!("refresh_failed"));
        no_secret(&r, &key);
        *px.connect_mode.lock().unwrap() = ConnectMode::Refuse502;
        let r = app.refresh(json!({"refreshUrl": format!("https://203.0.113.9:8443/rotate?key={key}"), "settleMs": 0})).await;
        let v = &r.json["refresh"];
        assert_eq!((v["code"].clone(), v["error"].clone()), (json!("proxy_connect"), json!("Could not connect through the system proxy")));
        assert_eq!((v["route"].clone(), v["httpStatus"].clone()), (json!("system_proxy"), Value::Null));
        assert_eq!(gets(&px).len(), 2);

        // A name with a loopback address next to a public one, the proxy usable: refused before anything is
        // sent, and no proxy is reported (nothing went anywhere). The pinned name table stands in for DNS
        // and lets a direct call to a name reach the loopback mock.
        let mock_port = u(&base).port().unwrap();
        app.pin_names(&[("provider.test", &["203.0.113.5"]), ("mixed.test", &["203.0.113.5", "127.0.0.1"])]);
        let n = px.requests().len();
        let r = app.refresh(json!({"refreshUrl": format!("http://mixed.test:{mock_port}/rotate?key={key}"), "settleMs": 0})).await;
        let v = &r.json["refresh"];
        assert_eq!(
            (v["code"].clone(), v["route"].clone(), v["proxy"].clone(), v["routeNote"].clone()),
            (json!("blocked_address"), json!("direct"), Value::Null, Value::Null),
            "{}",
            r.text
        );
        assert_eq!(refresh_keys(&r.json), want_keys);
        assert_eq!(px.requests().len(), n);
        no_secret(&r, &key);

        // Proxy unreachable / refused: a link that would use it goes direct with the note; a loopback link
        // is bypassed (no probe, no proxy note).
        let named = format!("http://provider.test:{mock_port}/rotate?key={key}");
        let hits = mock.hits();
        for (proxy, note) in [
            (format!("127.0.0.1:{}", closed_port()), "system_proxy_unreachable"),
            (format!("127.0.0.1:{}", app.port), "system_proxy_refused"),
        ] {
            app.pin_system_proxy(env_proxy(&proxy));
            let r = app.refresh(json!({"refreshUrl": named, "checkIp": false, "settleMs": 0})).await;
            let v = &r.json["refresh"];
            assert_eq!(
                (v["ok"].clone(), v["route"].clone(), v["proxy"].clone(), v["routeNote"].clone()),
                (json!(true), json!("direct"), Value::Null, json!(note)),
                "{}",
                r.text
            );
            let r = app.refresh(json!({"refreshUrl": rot, "checkIp": false, "settleMs": 0})).await;
            assert_eq!(r.json["refresh"]["routeNote"], json!("bypassed"), "{note}");
        }
        assert_eq!(mock.hits(), hits + 4, "every refresh called the provider exactly once");
        app.pin_system_proxy(env_proxy("socks5://127.0.0.1:1080"));
        let r = app.refresh(json!({"refreshUrl": rot, "checkIp": false, "settleMs": 0})).await;
        assert_eq!(r.json["refresh"]["routeNote"], json!("system_proxy_unsupported"));
        app.stop();
    }

    #[tokio::test]
    async fn system_proxy_status_endpoint() {
        const PATH: &str = "/api/tools/system-proxy";
        let app = spawn_app("spstatus").await;
        // Normal /api auth: a tokenless same-user script may read it (unlike refresh-proxy).
        let r = app.send(M::GET, PATH, false, &[], None).await;
        assert_eq!(r.status, 200, "{}", r.text);
        assert_eq!(
            r.json,
            json!({"source": "none", "enabled": false, "server": null, "pac": false, "supported": false, "bypass": [],
                   "schemes": {"http": null, "https": null}})
        );
        assert_eq!(r.cache_control.as_deref(), Some("no-store"));
        let r = app.send(M::GET, PATH, true, &[("Origin", "http://evil.example")], None).await;
        assert_eq!(r.status, 403, "{}", r.text);
        let r = app.send(M::POST, PATH, true, &[], None).await;
        assert_eq!(r.status, 405);

        app.pin_system_proxy(env_proxy("http://kmuser:SEKRITPW@127.0.0.1:7890"));
        let r = app.send(M::GET, PATH, true, &[], None).await;
        assert_eq!(
            r.json,
            json!({"source": "env", "enabled": true, "server": "127.0.0.1:7890", "pac": false, "supported": true, "bypass": [],
                   "schemes": {"http": "127.0.0.1:7890", "https": "127.0.0.1:7890"}})
        );
        assert!(!r.text.contains("SEKRITPW") && !r.text.contains("kmuser"), "{}", r.text);
        app.pin_system_proxy(SystemProxyConfig::from_registry(
            Some(0),
            Some("127.0.0.1:7890"),
            Some("localhost;<local>"),
            Some("http://127.0.0.1:33331/pac"),
        ));
        let r = app.send(M::GET, PATH, true, &[], None).await;
        assert_eq!(
            r.json,
            json!({"source": "registry", "enabled": false, "server": null, "pac": true, "supported": false,
                   "bypass": ["localhost", "<local>"], "schemes": {"http": null, "https": null}})
        );
        // v2.1.5: an `http=`-only system proxy shows a `server`, but `schemes` says https links go direct.
        app.pin_system_proxy(SystemProxyConfig::from_registry(Some(1), Some("http=127.0.0.1:8080"), None, None));
        let r = app.send(M::GET, PATH, true, &[], None).await;
        assert_eq!(
            r.json,
            json!({"source": "registry", "enabled": true, "server": "127.0.0.1:8080", "pac": false, "supported": true,
                   "bypass": [], "schemes": {"http": "127.0.0.1:8080", "https": null}})
        );
        let r = app.send(M::GET, "/api/health", true, &[], None).await;
        assert_eq!((r.json["proxyRefresh"].clone(), r.json["proxyRefreshSystemProxy"].clone()), (json!(true), json!(true)));
        app.stop();
    }
}
