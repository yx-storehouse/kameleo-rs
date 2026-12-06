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
//! * Request: one direct `GET` (never the system proxy), no caller-controlled method, headers or body, at
//!   most [`MAX_REDIRECTS`] redirects (each re-checked and at most [`MAX_URL_LEN`] bytes, never https ->
//!   http), 5 s connect / 20 s total, at most 64 KiB of the answer read.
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
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::rejection::JsonRejection;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderValue, ACCEPT};
use reqwest::{redirect, Url};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use kameleo_core::store::canonical_profile_id;
use kameleo_proxy::{test_proxy_connection_full, DiagnosticStep, ProxyTestResult};

use crate::vault::no_store;
use crate::{parse_proxy_fields, AppState, ProxyFields};

/// Route-specific request body limit.
pub(crate) const BODY_LIMIT: usize = 64 * 1024;
const MAX_URL_LEN: usize = 2048;
const MAX_REDIRECTS: usize = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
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
        }
    }

    fn to_json(&self) -> Value {
        json!({
            "ok": self.ok,
            "httpStatus": self.http_status,
            "elapsedMs": self.elapsed_ms,
            "code": self.code.map(RefreshCode::as_str),
            "error": self.error,
            "body": self.body,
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

struct RefreshRequest {
    url: Url,
    proxy: Option<ProxyFields>,
    profile_id: Option<String>,
    check_ip: bool,
    settle: Duration,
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
        Ok(Self {
            url,
            proxy,
            profile_id,
            check_ip,
            settle: Duration::from_millis(settle_ms),
        })
    }
}

// ------------------------------------------------------------------------------------------------
// Address policy
// ------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpClass {
    /// Never contacted: unspecified, multicast, broadcast / reserved, link-local, cloud metadata.
    Forbidden,
    Loopback,
    /// Public, RFC 1918, CGNAT, ULA, ...
    Other,
}

fn classify_ip(ip: IpAddr) -> IpClass {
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
fn is_localhost_name(host: &str) -> bool {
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
// The provider call
// ------------------------------------------------------------------------------------------------

/// Dedicated per-request client: AppState.http follows 10 redirects with Referer on, so it is not reused.
/// Never call `connection_verbose` (it trace-logs raw request bytes, i.e. the URL).
fn build_client(policy: Arc<AddrPolicy>) -> reqwest::Result<reqwest::Client> {
    build_client_with(policy, Arc::new(GuardedResolver), CONNECT_TIMEOUT, REQUEST_TIMEOUT)
}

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

fn elapsed_ms(t0: Instant) -> u64 {
    u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// One `GET` of the refresh link. Success = 2xx and the answer is not a JSON failure object.
async fn call_refresh_url(client: &reqwest::Client, url: Url) -> RefreshOutcome {
    let t0 = Instant::now();
    let mut resp = match client
        .get(url.clone())
        .header(ACCEPT, HeaderValue::from_static("*/*"))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return RefreshOutcome::failed(classify_error(&e), None, elapsed_ms(t0), None),
    };
    let status = resp.status().as_u16();
    let final_url = resp.url().clone();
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
    let snippet = redact_snippet(&body, &[&url, &final_url]);
    if body_timed_out {
        return RefreshOutcome::failed(RefreshCode::Timeout, Some(status), ms, snippet);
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

/// `POST /api/tools/refresh-proxy` `{refreshUrl, proxy?, profileId?, checkIp?, settleMs?}`.
///
/// Always 200 once the provider was called (like test-proxy), with
/// `{ok, refresh:{ok,httpStatus,elapsedMs,code,error,body}, test, testSkipped, profileId, running, starting}`.
/// `testSkipped` is null, `refresh_failed`, `disabled` (`checkIp:false`), `no_proxy` or
/// `invalid_stored_proxy` (the saved proxy of `profileId` is not an object / has wrong field types).
/// After a SUCCESSFUL provider call the handler always waits `settleMs` (also with `checkIp:false` or no
/// proxy) before answering: that wait is part of the geo-cache refresh window, during which the provider
/// may still be switching the exit.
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
    let client = match build_client(policy) {
        Ok(c) => c,
        Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "internal", "HTTP client init failed"),
    };

    let window = GeoRefreshWindow::open(&st);
    let outcome = call_refresh_url(&client, req.url).await;
    drop(client);
    let profile_note = req
        .profile_id
        .as_deref()
        .map(|id| format!(" (profile {id})"))
        .unwrap_or_default();
    // Never the URL, host or proxy credentials.
    match (outcome.ok, outcome.code) {
        (true, _) => tracing::info!(
            "Proxy refresh ok: HTTP {} in {} ms{profile_note}",
            outcome.http_status.unwrap_or(0),
            outcome.elapsed_ms
        ),
        (false, code) => tracing::info!(
            "Proxy refresh failed: {} after {} ms{profile_note}",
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
    use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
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

    async fn spawn_app(tag: &str) -> App {
        let tmp = std::env::temp_dir().join(format!("km_refresh_{tag}_{}", Uuid::new_v4().simple()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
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

        fn stop(self) {
            self.task.abort();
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
}
