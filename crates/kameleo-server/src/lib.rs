//! Axum HTTP REST API, WebSocket CDP reverse proxy, and embedded Roxy 01 UI server.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::connect_info::IntoMakeServiceWithConnectInfo;
use axum::extract::ws::{Message as AxumMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use rust_embed::Embed;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as TungMsg;
use uuid::Uuid;

use kameleo_core::config::EngineConfig;
use kameleo_core::cookies::{
    add_cookies_offline, delete_cookies_offline, list_cookies_offline, normalize_cookies_for_cdp,
    normalize_cookies_for_juggler,
};
use kameleo_core::debug_pipe::{BrowserChannel, DebugTransport};
use kameleo_core::fingerprint::{
    generate_fingerprint, search_c_db_fingerprints_with_version, GenerateFpParams,
};
use kameleo_core::kernel_mgr::{
    detect_active_kernel_version_for_product, install_kernel_archive, list_installed_kernels,
    list_installed_kernels_fast,
};
use kameleo_core::runtime::{is_valid_proxy_scheme, BrowserRuntimeManager};
use kameleo_core::store::{canonical_profile_id, ProfileStore, TableSearchRequest, RUNNING_EDITABLE_FIELDS};
use kameleo_proxy::test_proxy_connection_full;

mod peer_guard;
mod profile_archive;
/// Proxy IP refresh through the provider's rotation link (`POST /api/tools/refresh-proxy`).
mod proxy_refresh;
mod start_status;
mod ui_cookie;
/// Modular online updater (`/api/update/*`, `DELETE /api/kernels/{id}`).
pub mod updater;
pub mod vault;
/// Recoverable recycle bin API (`/api/profiles/{id}/trash`, `/api/trash/...`).
pub mod trash_routes;
/// Non-secret SQLite UI state persistence (`/api/ui-state`, v2.3.0).
pub mod ui_state_routes;
/// Pure-Rust Win32 window arrangement & focus (`/api/windows/*`, v2.3.0).
pub mod windows_mgr;
/// Hybrid anti-bot-safe multi-window input synchronizer (`/api/sync/*`, v2.3.0).
pub mod window_sync;
/// Junglefox Playwright FD 3/4 pipe-to-WebSocket bridge (`--pw-bridge`, v2.4.0).
pub mod pw_bridge;
/// Built-in local Python/Node script runner (`/api/scripts/*`, v2.4.0).
pub mod script_runner;

pub use peer_guard::ApiPeer;

/// The router as a make-service that records both endpoints of every accepted connection
/// ([`ApiPeer`]), which `security_guard` needs for the same-user rule. Every listener serving
/// [`build_router`] must use this (`axum::serve(listener, into_api_service(router))`).
pub fn into_api_service(router: Router) -> IntoMakeServiceWithConnectInfo<Router, ApiPeer> {
    router.into_make_service_with_connect_info::<ApiPeer>()
}

/// Engine startup maintenance shared by `kameleo-engine` and the desktop app: recycle bin
/// reconciliation (fast, synchronous) plus background retries of pending trash purges and of
/// profile directories whose deletion was deferred because files were locked (server-lifecycle#6),
/// and of staging directories orphaned by an interrupted create/import (server-lifecycle#3).
pub fn run_startup_maintenance(state: &AppState) {
    trash_routes::startup_reconcile(state);
    updater::cleanup_staging_dirs(&state.config, Some(&state.updater.startup_exe_path));
    let removed_scripts = script_runner::cleanup_stale_script_tmp(&state.config.data_dir);
    if removed_scripts > 0 {
        tracing::info!("Removed {removed_scripts} stale script staging director(y/ies)");
    }
    let store = state.store.clone();
    let _ = std::thread::Builder::new()
        .name("profile-purge-retry".into())
        .spawn(move || match store.purge_pending_deletions() {
            Ok(0) => {}
            Ok(n) => tracing::info!("Removed {n} profile director(y/ies) left over from earlier deletes/imports"),
            Err(e) => tracing::warn!("Deferred profile cleanup failed: {e:#}"),
        });
}

/// fingerprint#3: per-install salt for the fingerprint generator / c.db search, persisted as 16 hex
/// chars in `<data_dir>/.install_salt` so the catalogue stays stable across restarts but differs
/// between installs. A missing or invalid file is (re)created; concurrent first starts converge on
/// whatever ends up on disk.
pub fn load_or_create_install_salt(data_dir: &Path) -> u64 {
    use std::io::Write;
    let path = data_dir.join(".install_salt");
    let parse = |s: &str| -> Option<u64> {
        let t = s.trim();
        (t.len() == 16 && t.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u64::from_str_radix(t, 16).ok())
            .flatten()
    };
    if let Some(v) = std::fs::read_to_string(&path).ok().as_deref().and_then(parse) {
        return v;
    }
    let salt = (Uuid::new_v4().as_u128() & u128::from(u64::MAX)) as u64;
    let content = format!("{salt:016x}");
    match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(mut f) => {
            let _ = f.write_all(content.as_bytes());
            let _ = f.sync_all();
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // Another starter won the race (keep its value) or the file is invalid (replace it).
            if let Some(v) = std::fs::read_to_string(&path).ok().as_deref().and_then(parse) {
                return v;
            }
            let _ = std::fs::write(&path, content.as_bytes());
        }
        Err(e) => tracing::warn!("Cannot persist {}: {e}; using a per-process salt", path.display()),
    }
    std::fs::read_to_string(&path).ok().as_deref().and_then(parse).unwrap_or(salt)
}

/// Canonical (lowercase) form of a route `{id}`; `None` for a syntactically invalid id. Every handler
/// canonicalizes BEFORE taking runtime locks or calling the store, so `ABC` and `abc` always resolve to
/// the same profile under the same lock (server-lifecycle#2).
fn canon_route_id(id: &str) -> Option<String> {
    canonical_profile_id(id)
}

/// `/cdp/{id}/*` gateway: the running snapshot of the canonical `id`, re-verified (instance alive and
/// its loopback CDP/Juggler listener still owned by the launched browser tree) before any client is
/// connected to the internal endpoint. A freed port re-bound by a foreign process is never proxied to.
fn verified_running_snapshot(
    st: &AppState,
    raw_id: &str,
) -> Result<(String, kameleo_core::runtime::RunningStatusSnapshot), Response> {
    let Some(id) = canon_route_id(raw_id) else {
        return Err(json_err(StatusCode::NOT_FOUND, "Profile not found"));
    };
    let Some(snap) = st.runtime.get_running_snapshot(&id) else {
        return Err(json_err(StatusCode::CONFLICT, "Profile is not running"));
    };
    if let Err(e) = st.runtime.verify_endpoint_owner(&snap) {
        return Err(json_err(StatusCode::CONFLICT, format!("Profile endpoint unavailable: {e}")));
    }
    Ok((id, snap))
}

const UI_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'";

pub fn is_loopback_bind_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let h = h.trim_start_matches('[').trim_end_matches(']');
    if h == "localhost" {
        return true;
    }
    h.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

#[derive(Embed)]
#[folder = "../../ui"]
struct UiAssets;

#[derive(Clone)]
pub struct AppState {
    pub config: EngineConfig,
    pub store: ProfileStore,
    pub runtime: BrowserRuntimeManager,
    pub http: reqwest::Client,
    /// Cryptographic 256-bit session token injected into same-origin UI and checked by security guard.
    pub api_token: String,
    /// When true (set via `KAMELEO_API_TOKEN`), non-browser clients must also supply `X-Kameleo-Token`.
    pub strict_token_all: bool,
    /// Modular online updater state (v2.2.0).
    pub updater: Arc<updater::UpdaterState>,
    /// Multi-window mouse/keyboard/navigation synchronizer (v2.3.0).
    pub sync: Arc<window_sync::SyncManager>,
    /// Built-in local script runner manager (v2.4.0).
    pub scripts: Arc<script_runner::ScriptRunnerManager>,
}

impl AppState {
    pub fn new(config: EngineConfig) -> anyhow::Result<Arc<Self>> {
        Self::new_with_updater(config, updater::SelfMode::Engine, None)
    }

    pub fn new_with_updater(
        config: EngineConfig,
        self_mode: updater::SelfMode,
        restart_hook: Option<updater::RestartHook>,
    ) -> anyhow::Result<Arc<Self>> {
        Self::new_with_options(config, self_mode, restart_hook, false)
    }

    pub fn new_with_options(
        config: EngineConfig,
        self_mode: updater::SelfMode,
        restart_hook: Option<updater::RestartHook>,
        allow_remote_scripts: bool,
    ) -> anyhow::Result<Arc<Self>> {
        // The data dir holds plaintext cookies, proxy credentials and `.api_token`: make sure a pre-existing
        // (e.g. user-supplied `--data-dir`) directory with inherited broad ACLs is owner-only before the store,
        // vault or token are written into it.
        if matches!(kameleo_core::config::fs_trust::dir_is_private(&config.data_dir), Ok(false)) {
            match kameleo_core::config::fs_trust::harden_private_dir(&config.data_dir) {
                Ok(_) => tracing::info!("Restricted data dir {} to the current user", config.data_dir.display()),
                Err(e) => tracing::warn!("Could not restrict data dir {}: {e}", config.data_dir.display()),
            }
        }
        let store = ProfileStore::new(config.clone())?;
        let runtime = BrowserRuntimeManager::new(config.clone(), store.clone());
        kameleo_proxy::set_ssh_known_hosts_path(config.data_dir.join("ssh_known_hosts"));
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .no_proxy()
            .build()?;

        let env_token = std::env::var("KAMELEO_API_TOKEN")
            .ok()
            .map(|s| s.chars().filter(|c| !c.is_control()).collect::<String>())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let non_loopback = !is_loopback_bind_host(&config.host);
        let strict_token_all = env_token.is_some() || non_loopback;
        if non_loopback {
            tracing::warn!(
                "Non-loopback bind host ({}) detected: forcing strict_token_all=true; all API/CDP/UI requests require X-Kameleo-Token",
                config.host
            );
        }
        let api_token = env_token.unwrap_or_else(|| {
            format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
        });
        let _ = std::fs::write(config.data_dir.join(".api_token"), &api_token);
        kameleo_core::fingerprint::set_install_salt(load_or_create_install_salt(&config.data_dir));

        if let Some(cdb) = config.c_db_path.clone() {
            std::thread::spawn(move || {
                let (v, c) = kameleo_core::crypto_ic::warm_cdb_caches(&cdb);
                tracing::info!("Pre-warmed c.db cache: {v} visitors, {c} canvases");
            });
        }
        let updater = updater::UpdaterState::new(self_mode, restart_hook);
        let sync = window_sync::SyncManager::new();
        let scripts_enabled = script_runner::resolve_script_runner_enabled(&config.host, allow_remote_scripts);
        if non_loopback && !scripts_enabled {
            tracing::info!(
                "Script runner disabled on non-loopback bind host ({}) — pass --allow-remote-scripts or set KAMELEO_ALLOW_REMOTE_SCRIPTS=1 to enable",
                config.host
            );
        }
        let scripts = script_runner::ScriptRunnerManager::new(scripts_enabled);
        Ok(Arc::new(Self {
            config,
            store,
            runtime,
            http,
            api_token,
            strict_token_all,
            updater,
            sync,
            scripts,
        }))
    }
}

fn is_loopback_hostname(hostname: &str) -> bool {
    let h = hostname.trim().to_ascii_lowercase();
    if h == "localhost" || h == "[::1]" || h == "::1" {
        return true;
    }
    h.parse::<std::net::Ipv4Addr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn is_loopback_host_header(host: &str, expected_port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    let (hostname, port_opt) = if let Some(rest) = h.strip_prefix("[::1]") {
        if rest.is_empty() {
            ("[::1]", None)
        } else if let Some(p_str) = rest.strip_prefix(':') {
            ("[::1]", Some(p_str))
        } else {
            return false;
        }
    } else if let Some((name, p_str)) = h.split_once(':') {
        (name, Some(p_str))
    } else {
        (h.as_str(), None)
    };

    if !is_loopback_hostname(hostname) {
        return false;
    }

    match port_opt {
        None => true,
        Some(p_str) => {
            !p_str.is_empty()
                && p_str.bytes().all(|b| b.is_ascii_digit())
                && p_str == expected_port.to_string()
        }
    }
}

fn is_valid_non_loopback_host_header(host: &str, expected_port: u16) -> bool {
    let h = host.trim();
    if h.is_empty() || h.contains('@') || h.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return false;
    }
    let (hostname, port_opt) = if let Some(rest) = h.strip_prefix('[') {
        let Some((ip6, tail)) = rest.split_once(']') else {
            return false;
        };
        if ip6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if tail.is_empty() {
            (ip6, None)
        } else if let Some(p_str) = tail.strip_prefix(':') {
            (ip6, Some(p_str))
        } else {
            return false;
        }
    } else if let Some((name, p_str)) = h.split_once(':') {
        (name, Some(p_str))
    } else {
        (h, None)
    };
    if !kameleo_proxy::is_valid_host_str(hostname) {
        return false;
    }
    match port_opt {
        None => true,
        Some(p_str) => {
            !p_str.is_empty()
                && p_str.bytes().all(|b| b.is_ascii_digit())
                && p_str == expected_port.to_string()
        }
    }
}

fn is_allowed_same_origin(origin: &str, port: u16) -> bool {
    let o = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    let Some(host_port) = o.strip_prefix("http://") else {
        return false;
    };
    let port_suffix = format!(":{port}");
    let host_only = if let Some(h) = host_port.strip_suffix(&port_suffix) {
        h
    } else if port == 80 && !host_port.contains(':') {
        host_port
    } else if port == 80 && host_port == "[::1]" {
        "[::1]"
    } else {
        return false;
    };
    is_loopback_hostname(host_only)
}

fn is_allowed_referer(referer: &str, port: u16, loopback_bind: bool, validated_host: &str) -> bool {
    let r = referer.trim();
    if r.is_empty() || r.contains('\\') || r.chars().any(|c| c.is_control()) {
        return false;
    }
    let r_low = r.to_ascii_lowercase();
    let (scheme, rest) = if let Some(s) = r_low.strip_prefix("http://") {
        ("http://", s)
    } else if let Some(s) = r_low.strip_prefix("https://") {
        ("https://", s)
    } else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    let origin = format!("{scheme}{authority}");
    let same_loopback = is_allowed_same_origin(&origin, port);
    if loopback_bind {
        same_loopback
    } else {
        same_loopback
            || origin == format!("http://{validated_host}")
            || origin == format!("https://{validated_host}")
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let h1 = (bytes[i + 1] as char).to_digit(16);
            let h2 = (bytes[i + 2] as char).to_digit(16);
            if let (Some(a), Some(b)) = (h1, h2) {
                out.push(((a << 4) | b) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode_rfc5987(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn escape_html_attr(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\'', "&#39;")
}

fn extract_query_token(query: Option<&str>) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        if let Some(val) = pair.strip_prefix("token=") {
            if !val.is_empty() {
                return Some(percent_decode(val));
            }
        }
    }
    None
}

fn extract_request_token(req: &Request) -> Option<String> {
    if let Some(v) = req.headers().get("x-kameleo-token").and_then(|h| h.to_str().ok()) {
        let t = v.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    if let Some(v) = req.headers().get(header::AUTHORIZATION).and_then(|h| h.to_str().ok()) {
        if let Some(tok) = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")) {
            let t = tok.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    extract_query_token(req.uri().query())
}

/// Hardened local API security guard:
/// 1. Strict loopback `Host` header check (blocks DNS Rebinding).
/// 2. Zero CORS + strict `Origin` & `Sec-Fetch-Site` enforcement on `/api/*` and `/cdp/*`
///    (blocks cross-origin fetch, form CSRF, and Cross-Site WebSocket Hijacking on `/cdp/{id}`).
/// 3. Cryptographic 256-bit `X-Kameleo-Token` required for all browser-originated requests
///    (and for ALL requests when `KAMELEO_API_TOKEN` is explicitly set).
async fn security_guard(
    State(st): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let path_owned = req.uri().path().to_string();
    let path = path_owned.as_str();
    let is_sensitive = path.starts_with("/api/")
        || path.starts_with("/cdp/")
        || path.starts_with("/playwright/")
        || path.starts_with("/profiles/");
    let loopback_bind = is_loopback_bind_host(&st.config.host);

    // 1. Block DNS Rebinding & HTTP/1.0 Host-less bypass on ALL routes (including `/`)
    let validated_host = match req.headers().get(header::HOST).and_then(|h| h.to_str().ok()) {
        Some(host_val) => {
            let host_ok = if loopback_bind {
                is_loopback_host_header(host_val, st.config.port)
            } else {
                is_valid_non_loopback_host_header(host_val, st.config.port)
            };
            if !host_ok {
                return json_err(
                    StatusCode::FORBIDDEN,
                    "Forbidden: invalid or non-loopback Host header (DNS rebinding blocked)",
                );
            }
            host_val.trim().to_ascii_lowercase()
        }
        None => {
            return json_err(StatusCode::FORBIDDEN, "Forbidden: missing Host header");
        }
    };

    // 1b. Same-user rule: a request WITHOUT a valid token (or, for the UI index only, the strict-mode UI
    //     cookie) is served only when the process on the client side of its loopback connection runs as
    //     the same OS user as the engine. Otherwise any other Windows user on the machine could read every
    //     profile's cookies via /api, drive browsers via /cdp, or scrape the token injected into the UI.
    //     Remote (non-loopback) peers only exist with a non-loopback bind, which forces strict mode below.
    let token_valid = extract_request_token(&req)
        .as_deref()
        .map(|t| constant_time_eq(t, &st.api_token))
        .unwrap_or(false);
    let fallback_local = peer_guard::fallback_local_addr(&st.config.host, st.config.port);
    let req_peer = peer_guard::request_peer(&req, fallback_local);
    // `/static/*` only serves the public embedded UI assets (never HTML, never the token): exempt from
    // the owner check so a legitimately token-holding UI of another OS user can load its scripts/styles.
    let public_ui_asset = path.starts_with("/static/");
    // The UI cookie is NOT a substitute for the owner check: it is sent to every port of the host, so a
    // harvested cookie replayed from this machine must still come from a process of our OS user.
    if !token_valid && !public_ui_asset {
        match req_peer {
            Some(peer) if peer.is_same_machine() => {
                if !peer_guard::peer_is_same_user(peer).await {
                    tracing::warn!(
                        "Rejected tokenless {path} request from a local client owned by another OS user (port {})",
                        peer.remote.port()
                    );
                    return json_err(
                        StatusCode::FORBIDDEN,
                        "Forbidden: tokenless request from a process of another OS user (send X-Kameleo-Token)",
                    );
                }
            }
            Some(_) => {}
            None => {
                return json_err(
                    StatusCode::FORBIDDEN,
                    "Forbidden: cannot identify the client connection (send X-Kameleo-Token)",
                );
            }
        }
    }

    // When strict token auth is active (`KAMELEO_API_TOKEN` explicitly set OR bound to a non-loopback
    // interface like `0.0.0.0`), require valid token on `/` & `/index.html` as well so unauthenticated
    // callers cannot scrape the injected `<meta name="kameleo-token">` and bypass strict token auth.
    // A successful token-authenticated index load also sets the HttpOnly/SameSite=Strict
    // `kameleo_ui` cookie, which ONLY these two index paths accept afterwards, so a page refresh
    // (the UI strips `?token=` from the address bar) keeps working. API/CDP routes never read it.
    let mut issue_ui_cookie = false;
    if st.strict_token_all && ui_cookie::is_ui_index_path(path) {
        let provided = extract_request_token(&req);
        let token_valid = provided
            .as_deref()
            .map(|t| constant_time_eq(t, &st.api_token))
            .unwrap_or(false);
        // The cookie is bound to the client IP and this port (never the raw token).
        let cookie_valid = !token_valid
            && req_peer.is_some_and(|p| {
                ui_cookie::ui_cookie_matches(req.headers(), &st.api_token, p.remote.ip(), st.config.port)
            });
        if !token_valid && !cookie_valid {
            return json_err(
                StatusCode::UNAUTHORIZED,
                "Unauthorized: missing or invalid X-Kameleo-Token",
            );
        }
        issue_ui_cookie = token_valid;
    }

    if is_sensitive {
        // 2. Reject any foreign Origin header (blocks CORS + CSRF + CSWSH on WebSocket /cdp/{id})
        if let Some(origin) = req.headers().get(header::ORIGIN).and_then(|h| h.to_str().ok()) {
            let o_low = origin.trim().trim_end_matches('/').to_ascii_lowercase();
            let same_origin = if loopback_bind {
                is_allowed_same_origin(origin, st.config.port)
            } else {
                is_allowed_same_origin(origin, st.config.port)
                    || o_low == format!("http://{validated_host}")
                    || o_low == format!("https://{validated_host}")
            };
            if !same_origin {
                return json_err(StatusCode::FORBIDDEN, "Forbidden: cross-origin request blocked");
            }
        }

        // 2b. Reject any foreign Referer header (supports full 127.0.0.0/8, localhost, [::1], and LAN host when bound non-loopback)
        if let Some(referer) = req.headers().get(header::REFERER).and_then(|h| h.to_str().ok()) {
            if !is_allowed_referer(referer, st.config.port, loopback_bind, &validated_host) {
                return json_err(StatusCode::FORBIDDEN, "Forbidden: cross-origin Referer blocked");
            }
        }

        // 3. Reject cross-site / same-site browser fetch metadata
        if let Some(sfs) = req.headers().get("sec-fetch-site").and_then(|h| h.to_str().ok()) {
            let sl = sfs.trim().to_ascii_lowercase();
            if sl != "same-origin" && sl != "none" {
                return json_err(StatusCode::FORBIDDEN, "Forbidden: cross-site browser request blocked");
            }
        }

        // 4. Require cryptographic session token on all browser-originated requests (or all requests in strict mode)
        let is_browser_req = req.headers().contains_key(header::ORIGIN)
            || req.headers().contains_key(header::REFERER)
            || req.headers().contains_key("sec-fetch-site")
            || req.headers().contains_key("sec-fetch-mode")
            || req.headers().contains_key("sec-fetch-dest");

        // The encrypted vault returns decrypted secrets: always require the token for it (fail-closed),
        // even for non-browser loopback clients in non-strict mode. The proxy refresh route carries a secret
        // provider URL and makes the engine send an outbound request, so it fails closed the same way: a
        // tokenless local script must not be able to use the engine as an outbound request tool.
        let lower = path.to_ascii_lowercase();
        let token_always_required = lower.starts_with("/api/vault")
            || lower.starts_with("/api/tools/refresh-proxy")
            || lower.starts_with("/api/update")
            || lower.starts_with("/api/ui-state")
            || lower.starts_with("/api/windows")
            || lower.starts_with("/api/sync")
            || lower.starts_with("/api/scripts");

        if is_browser_req || st.strict_token_all || token_always_required {
            let provided = extract_request_token(&req);
            let valid = provided
                .as_deref()
                .map(|t| constant_time_eq(t, &st.api_token))
                .unwrap_or(false);
            if !valid {
                return json_err(
                    StatusCode::UNAUTHORIZED,
                    "Unauthorized: missing or invalid X-Kameleo-Token",
                );
            }
        }
    }

    let mut resp = next.run(req).await;
    if issue_ui_cookie && resp.status().is_success() {
        if let Some(cookie) = req_peer
            .and_then(|p| ui_cookie::ui_auth_set_cookie(&st.api_token, p.remote.ip(), st.config.port))
        {
            resp.headers_mut().append(header::SET_COOKIE, cookie);
        }
    }
    let hdrs = resp.headers_mut();
    hdrs.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    hdrs.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    hdrs.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    hdrs.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    resp
}

fn json_err(status: StatusCode, msg: impl ToString) -> Response {
    (status, Json(json!({ "error": msg.to_string() }))).into_response()
}

fn host_from_headers(headers: &HeaderMap, cfg: &EngineConfig) -> String {
    headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| {
            let h = cfg.host.trim();
            if h.contains(':') && !h.starts_with('[') {
                format!("[{h}]:{}", cfg.port)
            } else {
                format!("{h}:{}", cfg.port)
            }
        })
}

fn enrich_profile(
    mut prof: Value,
    status_map: &std::collections::HashMap<String, Value>,
    host: &str,
) -> Value {
    let pid = prof.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    if let Some(rt) = status_map.get(&pid) {
        let mut st = rt.clone();
        st["lifetimeState"] = json!("running");
        st["proxyWsEndpoint"] = json!(format!("ws://{host}/cdp/{pid}"));
        prof["status"] = st;
    } else {
        prof["status"] = json!({"state": "Terminated", "lifetimeState": "terminated"});
    }
    prof
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/health", get(handle_health))
        .route("/api/kernels", get(handle_list_kernels))
        .route("/api/kernels/install", post(handle_install_kernel))
        .route("/api/fingerprints/search", get(handle_search_fingerprints))
        .route("/api/fingerprints/generate", post(handle_generate_fingerprint))
        .route("/api/profiles", get(handle_list_profiles).post(handle_create_profile))
        .route("/api/profiles/search", post(handle_search_profiles))
        .route("/profiles/search", post(handle_search_profiles))
        .route("/api/profiles/stop-all", post(handle_stop_all))
        .route(
            "/api/profiles/import",
            post(handle_import_zip).layer(DefaultBodyLimit::max(
                profile_archive::PROFILE_ARCHIVE_MAX_BYTES as usize,
            )),
        )
        .route("/api/profiles/import-legacy", post(handle_import_legacy))
        .route(
            "/api/profiles/{id}",
            get(handle_get_profile)
                .put(handle_update_profile)
                .delete(handle_delete_profile),
        )
        .route("/api/profiles/{id}/start", post(handle_start_profile))
        .route("/api/profiles/{id}/stop", post(handle_stop_profile))
        .route("/api/profiles/{id}/duplicate", post(handle_duplicate_profile))
        .route("/api/profiles/{id}/export", get(handle_export_zip))
        .route(
            "/api/profiles/{id}/cookies",
            get(handle_list_cookies)
                .post(handle_add_cookies)
                .delete(handle_delete_cookies),
        )
        .merge(trash_routes::router())
        .merge(updater::router())
        .merge(ui_state_routes::router())
        .merge(windows_mgr::router())
        .merge(window_sync::router())
        .merge(script_runner::router())
        .route("/api/tools/test-proxy", post(handle_test_proxy))
        .route(
            "/api/tools/refresh-proxy",
            post(proxy_refresh::handle_refresh_proxy)
                .layer(DefaultBodyLimit::max(proxy_refresh::BODY_LIMIT)),
        )
        // v2.1.4: the system proxy `route: "auto"` follows (for the UI's settings page); normal /api auth.
        .route("/api/tools/system-proxy", get(proxy_refresh::handle_system_proxy))
        .route(
            "/api/vault",
            get(vault::handle_vault_get)
                .put(vault::handle_vault_put)
                .layer(DefaultBodyLimit::max(vault::VAULT_MAX_BODY_BYTES)),
        )
        .route("/cdp/{id}", get(handle_cdp_ws_proxy))
        .route("/cdp/{id}/", get(handle_cdp_ws_proxy))
        .route("/playwright/{id}", get(handle_cdp_ws_proxy))
        .route("/playwright/{id}/", get(handle_cdp_ws_proxy))
        .route("/cdp/{id}/devtools/{kind}/{target_id}", get(handle_cdp_target_ws_proxy))
        .route("/cdp/{id}/json/version", get(handle_cdp_json_version))
        .route("/cdp/{id}/json/version/", get(handle_cdp_json_version))
        .route("/cdp/{id}/json", get(handle_cdp_json_list))
        .route("/cdp/{id}/json/", get(handle_cdp_json_list))
        .route("/cdp/{id}/json/list", get(handle_cdp_json_list))
        .route("/cdp/{id}/json/list/", get(handle_cdp_json_list))
        .route("/", get(handle_ui_index))
        .route("/index.html", get(handle_ui_index))
        .route("/favicon.ico", get(|| async { StatusCode::NO_CONTENT }))
        .route("/static/{*path}", get(handle_ui_static))
        .layer(DefaultBodyLimit::max(128 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), security_guard))
        .with_state(state)
}

async fn handle_health(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    let cfg = st.config.clone();
    let store_for_ver = st.store.clone();
    let (kernels, ui_state_version) = tokio::task::spawn_blocking(move || {
        (
            list_installed_kernels_fast(&cfg, false),
            store_for_ver.get_ui_state_version(),
        )
    })
    .await
    .unwrap_or_default();
    let chroma_count = kernels.iter().filter(|k| k.engine == "chroma").count();
    let junglefox_count = kernels.iter().filter(|k| k.engine == "junglefox").count();
    let active_chroma_ver = kernels
        .iter()
        .find(|k| k.engine == "chroma")
        .map(|k| k.full_version.clone())
        .unwrap_or_default();
    let active_junglefox_ver = kernels
        .iter()
        .find(|k| k.engine == "junglefox")
        .map(|k| k.full_version.clone())
        .unwrap_or_default();
    let running_count = st.runtime.list_status_map().len();
    Json(json!({
        "name": "Kameleo Local Edition (Pure Rust)",
        "version": env!("CARGO_PKG_VERSION"),
        "status": "ok",
        "host": st.config.host,
        "port": st.config.port,
        "hasCdb": st.config.has_cdb(),
        "hasProxyExe": true,
        "pureRustProxy": true,
        "pureRustSsh": true,
        "pureRust7z": true,
        "sqliteWal": true,
        "quicSocks5Udp": true,
        "dualEngine": true,
        // v2.1.3: live profiles carry the server-owned `lastOpenedAt` (UI feature detection, no probing).
        "profileLastOpenedAt": true,
        "embeddedBundle": st.config.is_embedded_bundle,
        "kernelsDir": st.config.kernels_dir.to_string_lossy(),
        "hasLegacyWorkspace": st.config.has_legacy_workspace(),
        "kernelCount": kernels.len(),
        "chromaKernelCount": chroma_count,
        "junglefoxKernelCount": junglefox_count,
        "activeChromaVersion": active_chroma_ver,
        "activeJunglefoxVersion": active_junglefox_ver,
        "runningCount": running_count,
        "runningProfiles": { "total": running_count },
        // Capability flag for UI feature detection: GET /api/profile-ids (one-snapshot live + trash ids).
        "profileIdSnapshot": true,
        // v2.1.3 capability flag: `POST /api/tools/refresh-proxy` exists (the UI feature-detects with it).
        "proxyRefresh": true,
        // v2.1.4: refresh-proxy takes `route` ("auto" follows the system proxy) and reports
        // `refresh.route` / `proxy` / `routeNote`; `GET /api/tools/system-proxy` exists.
        "proxyRefreshSystemProxy": true,
        // v2.1.5: `GET /api/vault` reports `rev` (file revision) + `epoch` (claimed lineage id) and
        // `PUT /api/vault` accepts an optional `baseRev` precondition (see vault.rs). Only the flag
        // is reported here: the epoch itself never appears outside the `/api/vault` bodies.
        "vaultRev": true,
        // v2.2.0: modular online updater (`/api/update/*`, `DELETE /api/kernels/{id}`).
        "updater": true,
        // v2.3.0 Stage 1: SQLite non-secret UI state, Win32 window tiling, and hybrid input sync.
        "uiState": true,
        "uiStateVersion": ui_state_version,
        "windowArrange": cfg!(windows),
        "windowSync": true,
        "syncActive": st.sync.is_active(),
        // v2.4.0 Stage 2: portless debug pipes, Junglefox --pw-bridge, and built-in local script runner.
        "debugPipe": DebugTransport::is_supported(),
        "defaultDebugTransport": BrowserRuntimeManager::default_debug_transport(),
        "pwBridge": true,
        "scriptRunner": true,
        "scriptRunnerEnabled": st.scripts.is_enabled(),
    }))
}

async fn handle_stop_all(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    st.sync.stop("stop_all").await;
    st.runtime.stop_all().await;
    // W2-B6: Re-stop after runtime teardown to close any race with a concurrent `POST /api/sync/start`.
    st.sync.stop("stop_all").await;
    Json(json!({ "stopped": true }))
}

async fn handle_list_kernels(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    let cfg = st.config.clone();
    let kernels = tokio::task::spawn_blocking(move || list_installed_kernels(&cfg))
        .await
        .unwrap_or_default();
    Json(json!({ "kernels": kernels }))
}

async fn handle_install_kernel(
    State(st): State<Arc<AppState>>,
    Json(body): Json<Value>,
) -> Response {
    let path = PathBuf::from(body.get("archivePath").and_then(Value::as_str).unwrap_or(""));
    let cfg = st.config.clone();
    match tokio::task::spawn_blocking(move || install_kernel_archive(&cfg, &path)).await {
        Ok(Ok(v)) => Json(v).into_response(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, install_error_message(&e)),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// The whole anyhow context chain of a failed kernel install (`outer: cause: root cause`), so e.g. a 7z
/// decompression failure also says WHY ("... decompression failed for X: ... unsupported method PPMd").
fn install_error_message(e: &anyhow::Error) -> String {
    format!("{e:#}")
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FpSearchQuery {
    device_type: Option<String>,
    os_family: Option<String>,
    browser_product: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
    major_version: Option<u32>,
}

async fn handle_search_fingerprints(
    State(st): State<Arc<AppState>>,
    Query(q): Query<FpSearchQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(25).clamp(1, 100);
    let bp = q.browser_product.as_deref().unwrap_or("chrome");
    let (k_major, k_full) = detect_active_kernel_version_for_product(&st.config, bp, None);
    let major = match q.major_version {
        None => k_major,
        Some(m) if (1..=9999).contains(&m) => m,
        Some(_) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                "Invalid majorVersion (must be integer 1..=9999)",
            );
        }
    };
    let full_ver = if major == k_major {
        k_full
    } else if bp.eq_ignore_ascii_case("firefox") {
        format!("{major}.0")
    } else if bp.eq_ignore_ascii_case("safari") {
        format!("{major}.0.1")
    } else {
        format!("{major}.0.0.0")
    };
    let items = search_c_db_fingerprints_with_version(
        st.config.c_db_path.as_deref(),
        q.device_type.as_deref(),
        q.os_family.as_deref(),
        q.browser_product.as_deref(),
        q.q.as_deref(),
        limit,
        major,
        &full_ver,
    );
    Json(json!({ "fingerprints": items })).into_response()
}

async fn handle_generate_fingerprint(
    State(st): State<Arc<AppState>>,
    body: Option<Json<Value>>,
) -> Response {
    let b = body.map(|j| j.0).unwrap_or(json!({}));
    let bp = b.get("browserProduct").and_then(Value::as_str).unwrap_or("chrome");
    let (k_major, k_full) = detect_active_kernel_version_for_product(&st.config, bp, None);
    let req_major = match b.get("majorVersion") {
        None | Some(Value::Null) => k_major,
        Some(v) => match v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|&n| (1..=9999).contains(&n))
        {
            Some(m) => m,
            None => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "Invalid majorVersion (must be integer 1..=9999)",
                );
            }
        },
    };
    let req_full = match b.get("fullVersion") {
        None | Some(Value::Null) => {
            if req_major == k_major {
                k_full
            } else if bp.eq_ignore_ascii_case("firefox") {
                format!("{req_major}.0")
            } else if bp.eq_ignore_ascii_case("safari") {
                format!("{req_major}.0.1")
            } else {
                format!("{req_major}.0.0.0")
            }
        }
        Some(v) => {
            let Some(s) = v.as_str() else {
                return json_err(StatusCode::BAD_REQUEST, "Invalid fullVersion (must be string)");
            };
            let t = s.trim();
            if t.is_empty() {
                if req_major == k_major {
                    k_full
                } else if bp.eq_ignore_ascii_case("firefox") {
                    format!("{req_major}.0")
                } else if bp.eq_ignore_ascii_case("safari") {
                    format!("{req_major}.0.1")
                } else {
                    format!("{req_major}.0.0.0")
                }
            } else if t.len() > 32
                || t.starts_with('.')
                || t.ends_with('.')
                || t.contains("..")
                || t.split('.').count() > 4
                || !t.bytes().all(|ch| ch.is_ascii_digit() || ch == b'.')
            {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "Invalid fullVersion (must be dotted numeric version, e.g. 158.0.8127.37)",
                );
            } else {
                t.to_string()
            }
        }
    };
    // runtime-chromium#10: the generated fingerprint must carry a real IANA zone (canonical spelling),
    // like profile create/update; an unknown name is a client error, not a silently stored value.
    let timezone = match b.get("timezone") {
        None | Some(Value::Null) => "America/New_York".to_string(),
        Some(v) => {
            let Some(s) = v.as_str() else {
                return json_err(StatusCode::BAD_REQUEST, "Invalid timezone (must be string)");
            };
            if s.trim().is_empty() {
                "America/New_York".to_string()
            } else {
                match kameleo_core::store::canonical_iana_timezone(s.trim()) {
                    Some(c) => c.to_string(),
                    None => {
                        return json_err(
                            StatusCode::BAD_REQUEST,
                            format!("Invalid timezone '{}': must be an IANA time zone name (e.g. Europe/Berlin)", s.trim()),
                        );
                    }
                }
            }
        }
    };
    let fp = generate_fingerprint(
        st.config.c_db_path.as_deref(),
        GenerateFpParams {
            device_type: b.get("deviceType").and_then(Value::as_str).unwrap_or("desktop").into(),
            os_family: b.get("osFamily").and_then(Value::as_str).unwrap_or("windows").into(),
            browser_product: bp.into(),
            major_version: req_major,
            full_version: req_full,
            language: b.get("language").and_then(Value::as_str).unwrap_or("en-US").into(),
            languages: b.get("languages").and_then(Value::as_str).map(String::from),
            timezone,
            ..Default::default()
        },
    );
    Json(fp).into_response()
}

#[derive(Deserialize, Default)]
struct ProfileQuery {
    q: Option<String>,
    folder: Option<String>,
    tag: Option<String>,
    #[serde(default, alias = "folderExact")]
    folder_exact: Option<bool>,
}

async fn handle_list_profiles(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ProfileQuery>,
) -> Response {
    let q_str = q.q.as_deref().unwrap_or("");
    let f_str = q.folder.as_deref().unwrap_or("");
    let t_str = q.tag.as_deref().unwrap_or("");
    let folder_exact = q.folder_exact.unwrap_or(false);
    let is_unfiltered = q_str.trim().is_empty()
        && (f_str.trim().is_empty() || (!folder_exact && f_str.trim().eq_ignore_ascii_case("ALL")))
        && t_str.trim().is_empty();
    let items = match st.store.list_profiles_with_options(q_str, f_str, t_str, folder_exact) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let folders: Vec<String> = if is_unfiltered {
        items
            .iter()
            .map(|p| p.get("folder").and_then(Value::as_str).unwrap_or("Default").to_string())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    } else {
        st.store.list_folders().unwrap_or_default()
    };
    let smap = st.runtime.list_status_map();
    let host = host_from_headers(&headers, &st.config);
    let enriched: Vec<Value> = items
        .into_iter()
        .map(|p| enrich_profile(p, &smap, &host))
        .collect();
    Json(json!({ "profiles": enriched, "folders": folders })).into_response()
}

async fn handle_search_profiles(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<TableSearchRequest>>,
) -> Response {
    let req = body.map(|j| j.0).unwrap_or_default();
    let smap = st.runtime.list_status_map();
    let host = host_from_headers(&headers, &st.config);
    match st.store.search_profiles(&req, &smap) {
        Ok(mut page) => {
            page.items = page
                .items
                .into_iter()
                .map(|p| enrich_profile(p, &smap, &host))
                .collect();
            Json(page).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn handle_create_profile(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    // Create now stages the profile directory on disk: keep it off the async workers.
    let store = st.store.clone();
    match tokio::task::spawn_blocking(move || store.create_profile(&body)).await {
        Ok(Ok(prof)) => {
            let smap = st.runtime.list_status_map();
            let host = host_from_headers(&headers, &st.config);
            (StatusCode::CREATED, Json(enrich_profile(prof, &smap, &host))).into_response()
        }
        Ok(Err(e)) => json_err(create_error_status(&e), e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// Status for a failed create / archive import: an id that is already taken (live profile, case alias or
/// leftover data directory) is a conflict (409, like restoring a trash entry onto a live id); everything
/// else, including invalid or reserved ids, stays a client error (400).
fn create_error_status(e: &anyhow::Error) -> StatusCode {
    if kameleo_core::store::is_profile_id_conflict(e) {
        StatusCode::CONFLICT
    } else {
        StatusCode::BAD_REQUEST
    }
}

async fn handle_get_profile(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Some(id) = canon_route_id(&id) else {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    };
    match st.store.get_profile(&id) {
        Ok(Some(prof)) => {
            let smap = st.runtime.list_status_map();
            let host = host_from_headers(&headers, &st.config);
            let mut out = enrich_profile(prof, &smap, &host);
            if let Some(snap) = st.runtime.get_running_snapshot(&id) {
                start_status::attach_status_cdp_port(
                    &mut out,
                    &snap,
                    is_loopback_bind_host(&st.config.host),
                );
            }
            Json(out).into_response()
        }
        Ok(None) => json_err(StatusCode::NOT_FOUND, "Profile not found"),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_update_profile(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<Value>,
) -> Response {
    let Some(id) = canon_route_id(&id) else {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    };
    let Some(op_guard) = st.runtime.try_lock_for_offline_op(&id) else {
        if is_metadata_only_update(&body, &id) {
            return update_profile_metadata_while_busy(st, headers, id, body).await;
        }
        return json_err(
            StatusCode::CONFLICT,
            "Cannot modify profile while running, starting, or busy (while it runs only name, notes, tags and folder can be changed)",
        );
    };
    let store = st.store.clone();
    let id_c = id.clone();
    // The guard moves into the blocking task: if the client disconnects, axum drops this future but the write
    // keeps running, and the profile must stay locked until it is done.
    let res = tokio::task::spawn_blocking(move || {
        let _op_guard = op_guard;
        store.update_profile(&id_c, &body)
    })
    .await;
    update_profile_response(&st, &headers, res)
}

/// A PUT body that only changes fields allowed while the profile runs ([`RUNNING_EDITABLE_FIELDS`]). An `id` equal
/// to the route id is tolerated (clients echo it back); anything else (fingerprint, proxy, spoofing, browser
/// settings, ...) still needs the profile stopped.
fn is_metadata_only_update(body: &Value, id: &str) -> bool {
    let Some(obj) = body.as_object() else {
        return false;
    };
    let mut has_field = false;
    for (k, v) in obj {
        if RUNNING_EDITABLE_FIELDS.contains(&k.as_str()) {
            has_field = true;
        } else if !(k == "id" && v.as_str().and_then(canonical_profile_id).as_deref() == Some(id)) {
            return false;
        }
    }
    has_field
}

/// Metadata-only PUT of a running / starting / stopping (or briefly busy) profile. It waits a little for another
/// metadata edit of the same profile instead of failing, and is refused while an offline op (delete, recycle bin,
/// full update, ...) holds the profile.
async fn update_profile_metadata_while_busy(
    st: Arc<AppState>,
    headers: HeaderMap,
    id: String,
    mut body: Value,
) -> Response {
    if let Some(obj) = body.as_object_mut() {
        obj.remove("id");
    }
    let mut guard = None;
    for _ in 0..40 {
        if let Some(g) = st.runtime.try_lock_for_metadata_op(&id) {
            guard = Some(g);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let Some(guard) = guard else {
        return json_err(StatusCode::CONFLICT, "Cannot modify profile while it is busy (another change is in progress)");
    };
    let store = st.store.clone();
    let id_c = id.clone();
    let res = tokio::task::spawn_blocking(move || {
        let _guard = guard; // held until the write is done, even if the client disconnects
        store.update_profile_metadata(&id_c, &body)
    })
    .await;
    update_profile_response(&st, &headers, res)
}

fn update_profile_response(
    st: &AppState,
    headers: &HeaderMap,
    res: Result<anyhow::Result<Option<Value>>, tokio::task::JoinError>,
) -> Response {
    match res {
        Ok(Ok(Some(updated))) => {
            let smap = st.runtime.list_status_map();
            let host = host_from_headers(headers, &st.config);
            Json(enrich_profile(updated, &smap, &host)).into_response()
        }
        Ok(Ok(None)) => json_err(StatusCode::NOT_FOUND, "Profile not found"),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_delete_profile(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Some(id) = canon_route_id(&id) else {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    };
    if st.runtime.is_starting(&id) {
        return json_err(StatusCode::CONFLICT, "Cannot delete profile while starting");
    }
    st.runtime.stop_profile(&id).await;
    // A metadata edit (allowed while the window was still running / stopping) may hold the profile for a few
    // milliseconds more: wait for it briefly instead of failing a delete whose browser is already stopped.
    let mut op_guard = None;
    for attempt in 0..40 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        op_guard = st.runtime.try_lock_for_offline_op(&id);
        if op_guard.is_some() || st.runtime.is_starting(&id) {
            break;
        }
    }
    let Some(op_guard) = op_guard else {
        return json_err(StatusCode::CONFLICT, "Cannot delete profile while running, starting, or busy");
    };
    // delete_profile_ex may retry for ~0.5 s while files are locked: run it on the blocking pool.
    let store = st.store.clone();
    let id_c = id.clone();
    let res = tokio::task::spawn_blocking(move || {
        let _op_guard = op_guard; // held until the delete is done, even if the client disconnects
        store.delete_profile_ex(&id_c)
    })
    .await;
    match res {
        Ok(Ok(o)) if o.deleted => {
            Json(json!({ "deleted": true, "cleanupPending": o.cleanup_pending })).into_response()
        }
        Ok(Ok(_)) => json_err(StatusCode::NOT_FOUND, "Profile not found"),
        Ok(Err(e)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_start_profile(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Some(id) = canon_route_id(&id) else {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    };
    match st.store.get_profile(&id) {
        Ok(Some(_)) => {}
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "Profile not found"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
    let Some(_start_gate) = st.updater.try_begin_profile_start() else {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "Cannot start profile while an update swap, rollback, or engine restart is in progress",
                "code": "update_busy",
            })),
        )
            .into_response();
    };
    match st.runtime.start_profile(&id).await {
        Ok(snap) => {
            let host = host_from_headers(&headers, &st.config);
            // Same fields as the status JSON: `warnings` (possibly []) and `startedAt` are always present.
            let resp = start_status::start_success_json(&id, &snap, &host, is_loopback_bind_host(&st.config.host));
            Json(resp).into_response()
        }
        Err(e) => {
            // State conflicts (starting / modifying / stopping / cancelled by stop) -> 409.
            let code = start_status::start_error_status(&e);
            json_err(code, e.to_string())
        }
    }
}

async fn handle_stop_profile(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    // Stop is idempotent; a valid id is canonicalised so "/stop" on a case alias stops the real profile.
    let id = canon_route_id(&id).unwrap_or(id);
    st.sync.on_profile_stopped(&id).await;
    st.runtime.stop_profile(&id).await;
    // W2-B6: Re-run detach/stop after runtime teardown to close any race with a concurrent `POST /api/sync/start`.
    st.sync.on_profile_stopped(&id).await;
    Json(json!({ "id": id, "state": "Terminated", "lifetimeState": "terminated" }))
}

async fn handle_duplicate_profile(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<Value>>,
) -> Response {
    let Some(id) = canon_route_id(&id) else {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    };
    let Some(op_guard) = st.runtime.try_lock_for_offline_op(&id) else {
        return json_err(StatusCode::CONFLICT, "Stop profile before duplicating");
    };
    let new_name = body
        .as_ref()
        .and_then(|j| j.0.get("name").and_then(Value::as_str))
        .map(String::from);
    let store = st.store.clone();
    let id_c = id.clone();
    match tokio::task::spawn_blocking(move || {
        let _op_guard = op_guard; // held until done, even if the client disconnects
        store.duplicate_profile(&id_c, new_name.as_deref())
    })
    .await
    {
        Ok(Ok(Some(cloned))) => {
            let smap = st.runtime.list_status_map();
            let host = host_from_headers(&headers, &st.config);
            (StatusCode::CREATED, Json(enrich_profile(cloned, &smap, &host))).into_response()
        }
        Ok(Ok(None)) => json_err(StatusCode::NOT_FOUND, "Profile not found"),
        Ok(Err(e)) => json_err(store_error_status(&e), format!("{e:#}")),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// Status for a profile-store failure: validation problems are the client's (400), id collisions are
/// conflicts (409), everything else (I/O, SQLite) stays 500.
fn store_error_status(e: &anyhow::Error) -> StatusCode {
    let msg = format!("{e:#}");
    if kameleo_core::store::is_profile_id_conflict(e) || msg.contains("already exists") || msg.contains("is unavailable") {
        StatusCode::CONFLICT
    } else if msg.starts_with("Invalid ") || msg.contains(": Invalid ") {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

async fn handle_export_zip(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Some(id) = canon_route_id(&id) else {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    };
    let Some(op_guard) = st.runtime.try_lock_for_offline_op(&id) else {
        return json_err(StatusCode::CONFLICT, "Stop profile before exporting");
    };
    let prof = match st.store.get_profile(&id) {
        Ok(Some(p)) => p,
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "Profile not found"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let store = st.store.clone();
    let id_c = id.clone();
    // Export must never hand out an archive that `/api/profiles/import` would reject.
    // Pre-flight from file metadata (server-lifecycle#4): a profile that could never be re-imported is
    // refused BEFORE its files are read and zipped into memory (a multi-GiB profile used to grow the
    // archive Vec until the engine ran out of memory, only to return 413 afterwards).
    let exported = tokio::task::spawn_blocking(move || {
        let _op_guard = op_guard; // held until done, even if the client disconnects
        let (entries, total) = store.export_size_estimate(&id_c)?;
        if let Err(verdict) = profile_archive::check_export_estimate(entries, total) {
            return Ok((Vec::new(), Err(verdict)));
        }
        store.export_profile_zip_bytes(&id_c).map(|bytes| {
            let verdict = profile_archive::check_export_reimportable(&bytes);
            (bytes, verdict)
        })
    })
    .await;
    match exported {
        Ok(Ok((_, Err((code, msg))))) => json_err(code, msg),
        Ok(Ok((bytes, Ok(())))) => {
            let raw_name = prof
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("profile")
                .trim();
            let mut ascii_name = String::new();
            let mut prev_under = false;
            for c in raw_name.chars() {
                if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                    ascii_name.push(c);
                    prev_under = c == '_';
                } else if !prev_under {
                    ascii_name.push('_');
                    prev_under = true;
                }
            }
            let ascii_clean = ascii_name.trim_matches('_').to_string();
            let fallback = if ascii_clean.is_empty() {
                format!("profile_{}", &id[..id.len().min(8)])
            } else {
                ascii_clean
            };
            let utf8_safe: String = raw_name
                .chars()
                .filter(|c| !c.is_control() && !matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
                .collect();
            let utf8_name = if utf8_safe.trim().is_empty() {
                fallback.clone()
            } else {
                utf8_safe.trim().to_string()
            };
            let disp = format!(
                "attachment; filename=\"{fallback}.kprofile.zip\"; filename*=UTF-8''{}.kprofile.zip",
                percent_encode_rfc5987(&utf8_name)
            );
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/zip".to_string()),
                    (header::CONTENT_DISPOSITION, disp),
                ],
                bytes,
            )
                .into_response()
        }
        Ok(Err(e)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_import_zip(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    // Content-Length over the limit is refused at once, without waiting for an import slot.
    if let Some(n) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        if n > profile_archive::PROFILE_ARCHIVE_MAX_BYTES {
            return match profile_archive::read_body_capped(
                &headers,
                axum::body::Body::empty(),
                profile_archive::PROFILE_ARCHIVE_MAX_BYTES,
            )
            .await
            {
                Err(resp) => resp,
                Ok(_) => json_err(StatusCode::PAYLOAD_TOO_LARGE, "Profile archive too large"),
            };
        }
    }
    // Same limit as export (1 GiB), read into a single buffer (no second contiguous copy) under idle and
    // total timeouts. The upload holds no import slot: buffer memory is bounded by a shared byte budget
    // charged as data really arrives, so slow or stalled uploads cannot block other imports.
    let body = match profile_archive::read_import_body(&headers, body).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    // Only the unpacking is limited to MAX_CONCURRENT_ARCHIVE_IMPORTS at once, with a bounded wait.
    let slot = match tokio::time::timeout(
        profile_archive::IMPORT_SLOT_WAIT,
        profile_archive::archive_import_slots().acquire(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(_)) => return json_err(StatusCode::SERVICE_UNAVAILABLE, "Profile import is unavailable"),
        Err(_) => {
            return profile_archive::import_busy(
                "Other profile archives are still being imported; retry in a moment",
            )
        }
    };
    let store = st.store.clone();
    // The slot and the buffer (with its budget charge) live until the unpacking finishes, even if the
    // client disconnects meanwhile.
    match tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let received = body; // the whole value (data + budget charge), not just the captured field
        store.import_profile_zip_bytes(&received.data)
    })
    .await
    {
        Ok(Ok(created)) => {
            let smap = st.runtime.list_status_map();
            let host = host_from_headers(&headers, &st.config);
            (StatusCode::CREATED, Json(enrich_profile(created, &smap, &host))).into_response()
        }
        Ok(Err(e)) => json_err(create_error_status(&e), e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_import_legacy(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let store = st.store.clone();
    match tokio::task::spawn_blocking(move || store.import_from_legacy_kameleo()).await {
        Ok(Ok(imported)) => {
            let smap = st.runtime.list_status_map();
            let host = host_from_headers(&headers, &st.config);
            let enriched: Vec<Value> = imported
                .into_iter()
                .map(|p| enrich_profile(p, &smap, &host))
                .collect();
            Json(json!({ "count": enriched.len(), "profiles": enriched })).into_response()
        }
        Ok(Err(e)) => json_err(store_error_status(&e), format!("{e:#}")),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_list_cookies(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Some(id) = canon_route_id(&id) else {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    };
    if !matches!(st.store.get_profile(&id), Ok(Some(_))) {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    }
    if st.runtime.is_starting(&id) {
        return json_err(StatusCode::CONFLICT, "Profile is currently starting; retry once ready");
    }
    if let Some(snap) = st.runtime.get_running_snapshot(&id) {
        let res = if snap.automation_protocol == "juggler" {
            st.runtime.cdp_call_browser(&snap, "Browser.getCookies", json!({})).await
        } else {
            match st.runtime.cdp_call_browser(&snap, "Storage.getCookies", json!({})).await {
                Ok(v) => Ok(v),
                Err(_) => st.runtime.cdp_call_page(&snap, "Network.getAllCookies", json!({})).await,
            }
        };
        return match res {
            Ok(v) => Json(json!({ "cookies": v.get("cookies").cloned().unwrap_or(json!([])) })).into_response(),
            Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
    }
    let Ok(pdir) = st.store.profile_dir(&id) else {
        return json_err(StatusCode::BAD_REQUEST, "Invalid profile id");
    };
    match tokio::task::spawn_blocking(move || list_cookies_offline(&pdir)).await {
        Ok(Ok(cookies)) => Json(json!({ "cookies": cookies })).into_response(),
        Ok(Err(e)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_add_cookies(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<Value>,
) -> Response {
    let Some(id) = canon_route_id(&id) else {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    };
    if !matches!(st.store.get_profile(&id), Ok(Some(_))) {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    }
    if st.runtime.is_starting(&id) {
        return json_err(StatusCode::CONFLICT, "Profile is currently starting; retry once ready");
    }
    let cookies: Vec<Value> = if let Some(arr) = body.as_array() {
        arr.clone()
    } else if let Some(arr) = body.get("cookies").and_then(Value::as_array) {
        arr.clone()
    } else {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Invalid cookie payload: expected a JSON array [...] or {\"cookies\": [...]}",
        );
    };
    // Enforce identical strict cookie validation for BOTH online and offline imports!
    for c in &cookies {
        let Some(obj) = c.as_object() else {
            return json_err(StatusCode::BAD_REQUEST, "cookie entry must be a JSON object");
        };
        let domain_str = obj
            .get("domain")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(d) = domain_str {
            if d.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
                return json_err(StatusCode::BAD_REQUEST, "cookie domain contains invalid control or whitespace characters");
            }
        }
        let url_str = obj
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_url_host = match url_str {
            Some(u_raw) => {
                if u_raw.chars().any(|ch| ch.is_control()) {
                    return json_err(StatusCode::BAD_REQUEST, "cookie url contains invalid control characters");
                }
                match reqwest::Url::parse(u_raw) {
                    Ok(u) if matches!(u.scheme(), "http" | "https") => {
                        u.host_str().map(|s| !s.is_empty()).unwrap_or(false)
                    }
                    _ => false,
                }
            }
            None => false,
        };
        if domain_str.is_none() && !has_url_host {
            return json_err(StatusCode::BAD_REQUEST, "cookie missing valid domain or http(s) url");
        }
        let Some(name_str) = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return json_err(StatusCode::BAD_REQUEST, "cookie missing name");
        };
        if name_str.chars().any(|ch| ch.is_control()) {
            return json_err(StatusCode::BAD_REQUEST, "cookie name contains invalid control characters");
        }
        if let Some(p_str) = obj.get("path").and_then(Value::as_str) {
            if p_str.chars().any(|ch| ch.is_control()) {
                return json_err(StatusCode::BAD_REQUEST, "cookie path contains invalid control characters");
            }
        }
    }
    if let Some(snap) = st.runtime.get_running_snapshot(&id) {
        let normalized = if snap.automation_protocol == "juggler" {
            normalize_cookies_for_juggler(&cookies)
        } else {
            normalize_cookies_for_cdp(&cookies)
        };
        let len = normalized.len();
        if len == 0 {
            return Json(json!({ "added": 0 })).into_response();
        }
        let payload = json!({ "cookies": normalized });
        let res = if snap.automation_protocol == "juggler" {
            st.runtime
                .cdp_call_browser(&snap, "Browser.setCookies", payload)
                .await
        } else {
            match st
                .runtime
                .cdp_call_browser(&snap, "Storage.setCookies", payload.clone())
                .await
            {
                Ok(v) => Ok(v),
                Err(_) => st.runtime.cdp_call_page(&snap, "Network.setCookies", payload).await,
            }
        };
        return match res {
            Ok(_) => Json(json!({ "added": len })).into_response(),
            Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
    }
    let Some(op_guard) = st.runtime.try_lock_for_offline_op(&id) else {
        return json_err(StatusCode::CONFLICT, "Profile is currently busy; retry once ready");
    };
    // Re-check under the guard: a trash/delete may have finished since the check above (writing now would
    // recreate a row-less profiles/<id> dir).
    if !matches!(st.store.get_profile(&id), Ok(Some(_))) {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    }
    let Ok(pdir) = st.store.profile_dir(&id) else {
        return json_err(StatusCode::BAD_REQUEST, "Invalid profile id");
    };
    match tokio::task::spawn_blocking(move || {
        let _op_guard = op_guard; // held until done, even if the client disconnects
        add_cookies_offline(&pdir, &cookies)
    })
    .await
    {
        Ok(Ok(added)) => Json(json!({ "added": added })).into_response(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_delete_cookies(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Some(id) = canon_route_id(&id) else {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    };
    if !matches!(st.store.get_profile(&id), Ok(Some(_))) {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    }
    if st.runtime.is_starting(&id) {
        return json_err(StatusCode::CONFLICT, "Profile is currently starting; retry once ready");
    }
    if let Some(snap) = st.runtime.get_running_snapshot(&id) {
        let res = if snap.automation_protocol == "juggler" {
            st.runtime
                .cdp_call_browser(&snap, "Browser.clearCookies", json!({}))
                .await
        } else {
            match st
                .runtime
                .cdp_call_browser(&snap, "Storage.clearCookies", json!({}))
                .await
            {
                Ok(v) => Ok(v),
                Err(_) => {
                    st.runtime
                        .cdp_call_page(&snap, "Network.clearBrowserCookies", json!({}))
                        .await
                }
            }
        };
        return match res {
            Ok(_) => Json(json!({ "cleared": true })).into_response(),
            Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        };
    }
    let Some(op_guard) = st.runtime.try_lock_for_offline_op(&id) else {
        return json_err(StatusCode::CONFLICT, "Profile is currently busy; retry once ready");
    };
    // Re-check under the guard (the profile may have been trashed/deleted since the check above).
    if !matches!(st.store.get_profile(&id), Ok(Some(_))) {
        return json_err(StatusCode::NOT_FOUND, "Profile not found");
    }
    let Ok(pdir) = st.store.profile_dir(&id) else {
        return json_err(StatusCode::BAD_REQUEST, "Invalid profile id");
    };
    match tokio::task::spawn_blocking(move || {
        let _op_guard = op_guard; // held until done, even if the client disconnects
        delete_cookies_offline(&pdir)
    })
    .await
    {
        Ok(Ok(())) => Json(json!({ "cleared": true })).into_response(),
        Ok(Err(e)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

/// Proxy connection fields as accepted by `POST /api/tools/test-proxy` (top level of its body) and by
/// `POST /api/tools/refresh-proxy` (its `proxy` object, or the stored profile proxy).
pub(crate) struct ProxyFields {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

/// Parse `scheme` / `host` / `port` / `username` / `password` from a proxy object. Missing or `null`
/// fields fall back to "no proxy" defaults; wrong types are rejected with the exact messages
/// `/api/tools/test-proxy` has always returned (both routes share them, clients match on them).
pub(crate) fn parse_proxy_fields(v: &Value) -> Result<ProxyFields, String> {
    let scheme = match v.get("scheme") {
        None | Some(Value::Null) => "none",
        Some(s) => match s.as_str() {
            Some(s) => s,
            None => return Err("Invalid proxy.scheme (must be string)".to_string()),
        },
    };
    if !is_valid_proxy_scheme(scheme) {
        return Err(format!(
            "Invalid proxy.scheme '{scheme}' (allowed: none, http, https, socks5, ssh)"
        ));
    }
    let port: u16 = match v.get("port") {
        None | Some(Value::Null) => 0,
        Some(p) => match p.as_u64().and_then(|n| u16::try_from(n).ok()) {
            Some(p) => p,
            None => return Err("Invalid proxy.port (must be integer 0..=65535)".to_string()),
        },
    };
    let host = match v.get("host") {
        None | Some(Value::Null) => "",
        Some(h) => match h.as_str() {
            Some(s) => s,
            None => return Err("Invalid proxy.host (must be string)".to_string()),
        },
    };
    Ok(ProxyFields {
        scheme: scheme.to_string(),
        host: host.to_string(),
        port,
        username: v.get("username").and_then(Value::as_str).unwrap_or("").to_string(),
        password: v.get("password").and_then(Value::as_str).unwrap_or("").to_string(),
    })
}

async fn handle_test_proxy(Json(body): Json<Value>) -> Response {
    let p = match parse_proxy_fields(&body) {
        Ok(p) => p,
        Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
    };
    let check_geoip = body.get("checkGeoip").and_then(Value::as_bool).unwrap_or(true);
    let res =
        test_proxy_connection_full(&p.scheme, &p.host, p.port, &p.username, &p.password, 5, check_geoip)
            .await;
    Json(res).into_response()
}

/// Synthesize a Chrome-compatible `/json/version` body from a CDP `Browser.getVersion` RPC result
/// when the browser runs over a portless debug pipe (`debugTransport == "pipe"`).
fn synthesize_cdp_version_json(ver: &Value, host: &str, id: &str, qs: &str) -> Value {
    let browser = ver.get("product").and_then(Value::as_str).unwrap_or("");
    let protocol_ver = ver
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or("1.3");
    let user_agent = ver.get("userAgent").and_then(Value::as_str).unwrap_or("");
    let v8_ver = ver.get("jsVersion").and_then(Value::as_str).unwrap_or("");
    let rev = ver.get("revision").and_then(Value::as_str).unwrap_or("");
    let webkit_ver = if rev.is_empty() {
        String::new()
    } else if rev.starts_with("537.") {
        rev.to_string()
    } else {
        format!("537.36 ({rev})")
    };
    json!({
        "Browser": browser,
        "Protocol-Version": protocol_ver,
        "User-Agent": user_agent,
        "V8-Version": v8_ver,
        "WebKit-Version": webkit_ver,
        "automationProtocol": "cdp",
        "debugTransport": "pipe",
        "webSocketDebuggerUrl": format!("ws://{host}/cdp/{id}{qs}"),
    })
}

/// Synthesize a Chrome-compatible `/json/list` array from a CDP `Target.getTargets` RPC result
/// when the browser runs over a portless debug pipe (`debugTransport == "pipe"`).
fn synthesize_cdp_list_json(res: &Value, host: &str, id: &str, qs: &str) -> Value {
    let items: Vec<Value> = res
        .get("targetInfos")
        .and_then(Value::as_array)
        .map(|infos| {
            infos
                .iter()
                .filter_map(|info| {
                    let target_id = info.get("targetId").and_then(Value::as_str)?;
                    if target_id.is_empty()
                        || target_id.len() > 128
                        || !target_id
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                    {
                        return None;
                    }
                    let target_type = info.get("type").and_then(Value::as_str).unwrap_or("other");
                    let ws_kind = match target_type {
                        "page" | "browser" | "worker" | "service_worker" | "shared_worker"
                        | "iframe" | "other" => target_type,
                        "background_page" | "tab" => "page",
                        _ => "other",
                    };
                    let title = info.get("title").and_then(Value::as_str).unwrap_or("");
                    let url = info.get("url").and_then(Value::as_str).unwrap_or("");
                    Some(json!({
                        "id": target_id,
                        "type": target_type,
                        "title": title,
                        "url": url,
                        "description": "",
                        "devtoolsFrontendUrl": format!(
                            "/devtools/inspector.html?ws={host}/cdp/{id}/devtools/{ws_kind}/{target_id}"
                        ),
                        "webSocketDebuggerUrl": format!(
                            "ws://{host}/cdp/{id}/devtools/{ws_kind}/{target_id}{qs}"
                        ),
                    }))
                })
                .collect()
        })
        .unwrap_or_default();
    Value::Array(items)
}

async fn handle_cdp_json_version(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let (id, snap) = match verified_running_snapshot(&st, &id) {
        Ok(v) => v,
        Err(resp) => return vault::no_store(resp),
    };
    let host = host_from_headers(&headers, &st.config);
    let qs = q
        .get("token")
        .filter(|t| !t.is_empty())
        .map(|t| format!("?token={}", percent_encode_rfc5987(t)))
        .unwrap_or_default();
    let resp = if snap.automation_protocol == "juggler" {
        let mut data = st
            .runtime
            .cdp_call_browser(&snap, "Browser.getVersion", json!({}))
            .await
            .unwrap_or_else(|_| json!({"product": "Firefox/Junglefox"}));
        data["automationProtocol"] = json!("juggler");
        data["debugTransport"] = json!(snap.debug_transport);
        data["webSocketDebuggerUrl"] = json!(format!("ws://{host}/cdp/{id}{qs}"));
        Json(data).into_response()
    } else if snap.debug_transport == "pipe" {
        match st
            .runtime
            .cdp_call_browser(&snap, "Browser.getVersion", json!({}))
            .await
        {
            Ok(ver) => Json(synthesize_cdp_version_json(&ver, &host, &id, &qs)).into_response(),
            Err(e) => json_err(StatusCode::BAD_GATEWAY, e),
        }
    } else {
        match st.http.get(format!("{}/json/version", snap.cdp_http_url)).send().await {
            Ok(resp) => match resp.json::<Value>().await {
                Ok(mut data) => {
                    data["automationProtocol"] = json!("cdp");
                    data["debugTransport"] = json!(snap.debug_transport);
                    data["webSocketDebuggerUrl"] = json!(format!("ws://{host}/cdp/{id}{qs}"));
                    Json(data).into_response()
                }
                Err(e) => json_err(StatusCode::BAD_GATEWAY, e),
            },
            Err(e) => json_err(StatusCode::BAD_GATEWAY, e),
        }
    };
    vault::no_store(resp)
}

/// Rewrite all raw internal Chrome `127.0.0.1:{cdp_port}` WebSocket URLs in `/json/list`
/// to go through the guarded `/cdp/{id}/devtools/...` gateway so internal CDP ports are never leaked.
fn rewrite_cdp_list_json(data: &mut Value, host: &str, id: &str, cdp_port: u16, qs: &str) {
    let raw_v4 = format!("127.0.0.1:{cdp_port}/devtools/");
    let raw_lh = format!("localhost:{cdp_port}/devtools/");
    let raw_v6 = format!("[::1]:{cdp_port}/devtools/");
    let gw_prefix = format!("{host}/cdp/{id}/devtools/");
    let Some(items) = data.as_array_mut() else {
        return;
    };
    for item in items {
        let Some(obj) = item.as_object_mut() else {
            continue;
        };
        if let Some(ws_url) = obj
            .get("webSocketDebuggerUrl")
            .and_then(Value::as_str)
            .map(String::from)
        {
            if let Some(rest) = ws_url
                .strip_prefix(&format!("ws://{raw_v4}"))
                .or_else(|| ws_url.strip_prefix(&format!("ws://{raw_lh}")))
                .or_else(|| ws_url.strip_prefix(&format!("ws://{raw_v6}")))
            {
                obj.insert(
                    "webSocketDebuggerUrl".into(),
                    json!(format!("ws://{gw_prefix}{rest}{qs}")),
                );
            } else {
                obj.insert(
                    "webSocketDebuggerUrl".into(),
                    json!(format!("ws://{host}/cdp/{id}{qs}")),
                );
            }
        }
        if let Some(fe_url) = obj
            .get("devtoolsFrontendUrl")
            .and_then(Value::as_str)
            .map(String::from)
        {
            let rewritten = fe_url
                .replace(&format!("ws={raw_v4}"), &format!("ws={gw_prefix}"))
                .replace(&format!("ws={raw_lh}"), &format!("ws={gw_prefix}"))
                .replace(&format!("ws={raw_v6}"), &format!("ws={gw_prefix}"))
                .replace(&format!("127.0.0.1:{cdp_port}"), host)
                .replace(&format!("localhost:{cdp_port}"), host)
                .replace(&format!("[::1]:{cdp_port}"), host);
            obj.insert("devtoolsFrontendUrl".into(), json!(rewritten));
        }
    }
}

async fn handle_cdp_json_list(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let (id, snap) = match verified_running_snapshot(&st, &id) {
        Ok(v) => v,
        Err(resp) => return vault::no_store(resp),
    };
    let host = host_from_headers(&headers, &st.config);
    let qs = q
        .get("token")
        .filter(|t| !t.is_empty())
        .map(|t| format!("?token={}", percent_encode_rfc5987(t)))
        .unwrap_or_default();
    let resp = if snap.automation_protocol == "juggler" {
        Json(json!([{
            "id": id,
            "type": "browser",
            "title": "Junglefox (Juggler)",
            "url": "",
            "automationProtocol": "juggler",
            "debugTransport": snap.debug_transport,
            "webSocketDebuggerUrl": format!("ws://{host}/cdp/{id}{qs}"),
        }]))
        .into_response()
    } else if snap.debug_transport == "pipe" {
        match st
            .runtime
            .cdp_call_browser(&snap, "Target.getTargets", json!({}))
            .await
        {
            Ok(res) => Json(synthesize_cdp_list_json(&res, &host, &id, &qs)).into_response(),
            Err(e) => json_err(StatusCode::BAD_GATEWAY, e),
        }
    } else {
        match st.http.get(format!("{}/json/list", snap.cdp_http_url)).send().await {
            Ok(resp) => match resp.json::<Value>().await {
                Ok(mut data) => {
                    rewrite_cdp_list_json(&mut data, &host, &id, snap.cdp_port, &qs);
                    Json(data).into_response()
                }
                Err(e) => json_err(StatusCode::BAD_GATEWAY, e),
            },
            Err(e) => json_err(StatusCode::BAD_GATEWAY, e),
        }
    };
    vault::no_store(resp)
}

async fn handle_cdp_target_ws_proxy(
    State(st): State<Arc<AppState>>,
    AxumPath((id, kind, target_id)): AxumPath<(String, String, String)>,
    ws: WebSocketUpgrade,
) -> Response {
    let (_id, snap) = match verified_running_snapshot(&st, &id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if snap.automation_protocol == "juggler" {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Junglefox uses Juggler WebSocket RPC at /cdp/{id} (CDP /devtools/* targets are unsupported)",
        );
    }
    if !matches!(
        kind.as_str(),
        "page" | "browser" | "worker" | "service_worker" | "shared_worker" | "iframe" | "other"
    ) || target_id.is_empty()
        || target_id.len() > 128
        || !target_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return json_err(StatusCode::BAD_REQUEST, "Invalid CDP target path");
    }
    let runtime = st.runtime.clone();
    ws.max_message_size(64 * 1024 * 1024)
        .on_upgrade(move |socket| async move {
            let Ok(Ok(upstream)) = tokio::time::timeout(
                Duration::from_secs(5),
                runtime.open_target_channel(&snap, &kind, &target_id),
            )
            .await
            else {
                return;
            };
            proxy_cdp_channel(socket, upstream).await;
        })
}

async fn handle_cdp_ws_proxy(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    ws: WebSocketUpgrade,
) -> Response {
    let (_id, snap) = match verified_running_snapshot(&st, &id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let runtime = st.runtime.clone();
    ws.max_message_size(64 * 1024 * 1024)
        .on_upgrade(move |socket| async move {
            let Ok(Ok(upstream)) = tokio::time::timeout(
                Duration::from_secs(5),
                runtime.open_channel(&snap),
            )
            .await
            else {
                return;
            };
            proxy_cdp_channel(socket, upstream).await;
        })
}

async fn proxy_cdp_channel(client_ws: WebSocket, upstream: BrowserChannel) {
    let (mut c_sink, mut c_stream) = client_ws.split();
    let (mut u_sink, mut u_stream) = upstream.split();

    let c2u = async {
        while let Some(Ok(msg)) = c_stream.next().await {
            match msg {
                AxumMsg::Text(t) => {
                    if u_sink.send(TungMsg::Text(t.as_str().into())).await.is_err() {
                        break;
                    }
                }
                AxumMsg::Binary(b) => {
                    if u_sink.send(TungMsg::Binary(b)).await.is_err() {
                        break;
                    }
                }
                AxumMsg::Ping(p) => {
                    let _ = u_sink.send(TungMsg::Ping(p)).await;
                }
                AxumMsg::Pong(p) => {
                    let _ = u_sink.send(TungMsg::Pong(p)).await;
                }
                AxumMsg::Close(_) => {
                    let _ = u_sink.close().await;
                    break;
                }
            }
        }
    };

    let u2c = async {
        while let Some(Ok(msg)) = u_stream.next().await {
            match msg {
                TungMsg::Text(t) => {
                    if c_sink.send(AxumMsg::Text(t.as_str().into())).await.is_err() {
                        break;
                    }
                }
                TungMsg::Binary(b) => {
                    if c_sink.send(AxumMsg::Binary(b)).await.is_err() {
                        break;
                    }
                }
                TungMsg::Ping(p) => {
                    let _ = c_sink.send(AxumMsg::Ping(p)).await;
                }
                TungMsg::Pong(p) => {
                    let _ = c_sink.send(AxumMsg::Pong(p)).await;
                }
                TungMsg::Close(_) => {
                    let _ = c_sink.close().await;
                    break;
                }
                TungMsg::Frame(_) => {}
            }
        }
    };

    tokio::select! {
        _ = c2u => {},
        _ = u2c => {},
    }
}

async fn handle_ui_index(State(st): State<Arc<AppState>>) -> Response {
    match UiAssets::get("index.html") {
        Some(file) => {
            let html = String::from_utf8_lossy(&file.data);
            let meta = format!(
                r#"<meta name="kameleo-token" content="{}" />"#,
                escape_html_attr(&st.api_token)
            );
            let injected = if html.contains("</head>") {
                html.replacen("</head>", &format!("  {meta}\n</head>"), 1)
            } else {
                format!("{meta}{html}")
            };
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
                    (header::CACHE_CONTROL, "no-store".to_string()),
                    (header::CONTENT_SECURITY_POLICY, UI_CSP.to_string()),
                ],
                injected,
            )
                .into_response()
        }
        None => (StatusCode::NOT_FOUND, "Not Found").into_response(),
    }
}

async fn handle_ui_static(AxumPath(path): AxumPath<String>) -> Response {
    let clean = path.trim_start_matches('/');
    let low = clean.to_ascii_lowercase();
    // Never serve index.html (or raw HTML) directly via /static/* bypassing token injection & index headers.
    if low == "index.html" || low.ends_with(".html") || low.ends_with(".htm") {
        return (StatusCode::NOT_FOUND, "Not Found").into_response();
    }
    serve_asset(clean)
}

fn serve_asset(path: &str) -> Response {
    match UiAssets::get(path) {
        Some(file) => {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, mime.as_ref().to_string()),
                    (header::CONTENT_SECURITY_POLICY, UI_CSP.to_string()),
                ],
                file.data.into_owned(),
            )
                .into_response()
        }
        None => (StatusCode::NOT_FOUND, "Not Found").into_response(),
    }
}

#[cfg(test)]
mod metadata_edit_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_loopback_host_header_strictness() {
        assert!(is_loopback_host_header("127.0.0.1:5055", 5055));
        assert!(is_loopback_host_header("localhost:5055", 5055));
        assert!(is_loopback_host_header("[::1]:5055", 5055));
        assert!(is_loopback_host_header("127.0.0.1", 5055));
        assert!(is_loopback_host_header("localhost", 5055));
        assert!(is_loopback_host_header("[::1]", 5055));

        assert!(!is_loopback_host_header("127.0.0.1:@evil.com", 5055));
        assert!(!is_loopback_host_header("[::1]:@evil.com", 5055));
        assert!(!is_loopback_host_header("127.0.0.1:5055@evil.com", 5055));
        assert!(!is_loopback_host_header("127.0.0.1:9999", 5055));
        assert!(!is_loopback_host_header("[::1]:9999", 5055));
        assert!(!is_loopback_host_header("localhost:05055", 5055));
        assert!(!is_loopback_host_header("127.0.0.1:5055:extra", 5055));
        assert!(!is_loopback_host_header("127.0.0.1.evil.com:5055", 5055));
        assert!(!is_loopback_host_header("evil.com:5055", 5055));
        assert!(!is_loopback_host_header("", 5055));
    }

    #[test]
    fn test_rewrite_cdp_list_hides_raw_internal_port() {
        let mut raw = json!([
            {
                "id": "PAGE123",
                "type": "page",
                "devtoolsFrontendUrl": "/devtools/inspector.html?ws=127.0.0.1:54321/devtools/page/PAGE123",
                "webSocketDebuggerUrl": "ws://127.0.0.1:54321/devtools/page/PAGE123"
            }
        ]);
        rewrite_cdp_list_json(&mut raw, "127.0.0.1:5055", "prof-1", 54321, "?token=abc");
        let s = serde_json::to_string(&raw).unwrap();
        assert!(!s.contains("54321"), "raw internal Chrome CDP port must never leak: {s}");
        assert_eq!(
            raw[0]["webSocketDebuggerUrl"],
            "ws://127.0.0.1:5055/cdp/prof-1/devtools/page/PAGE123?token=abc"
        );
        assert!(raw[0]["devtoolsFrontendUrl"]
            .as_str()
            .unwrap()
            .contains("ws=127.0.0.1:5055/cdp/prof-1/devtools/page/PAGE123"));
    }

    #[test]
    fn test_synthesize_cdp_pipe_version_and_list() {
        let ver_rpc = json!({
            "protocolVersion": "1.3",
            "product": "Chrome/158.0.8127.37",
            "revision": "@abcdef1234",
            "userAgent": "Mozilla/5.0 Test",
            "jsVersion": "13.6.1"
        });
        let ver = synthesize_cdp_version_json(&ver_rpc, "127.0.0.1:5055", "prof-1", "?token=tok%2B1");
        assert_eq!(ver["Browser"], "Chrome/158.0.8127.37");
        assert_eq!(ver["Protocol-Version"], "1.3");
        assert_eq!(ver["User-Agent"], "Mozilla/5.0 Test");
        assert_eq!(ver["V8-Version"], "13.6.1");
        assert_eq!(ver["WebKit-Version"], "537.36 (@abcdef1234)");
        assert_eq!(ver["automationProtocol"], "cdp");
        assert_eq!(ver["debugTransport"], "pipe");
        assert_eq!(
            ver["webSocketDebuggerUrl"],
            "ws://127.0.0.1:5055/cdp/prof-1?token=tok%2B1"
        );

        let targets_rpc = json!({
            "targetInfos": [
                {
                    "targetId": "TGT_ABC-1",
                    "type": "page",
                    "title": "Example",
                    "url": "https://example.test/"
                },
                {
                    "targetId": "TGT_BG",
                    "type": "background_page",
                    "title": "Ext",
                    "url": "chrome-extension://x/bg.html"
                },
                {
                    "targetId": "../escape",
                    "type": "page",
                    "title": "Bad",
                    "url": "about:blank"
                }
            ]
        });
        let list = synthesize_cdp_list_json(&targets_rpc, "127.0.0.1:5055", "prof-1", "?token=tok%2B1");
        let arr = list.as_array().unwrap();
        assert_eq!(arr.len(), 2, "unsafe targetId must be dropped: {list}");
        assert_eq!(arr[0]["id"], "TGT_ABC-1");
        assert_eq!(arr[0]["type"], "page");
        assert_eq!(arr[0]["title"], "Example");
        assert_eq!(arr[0]["url"], "https://example.test/");
        assert_eq!(
            arr[0]["webSocketDebuggerUrl"],
            "ws://127.0.0.1:5055/cdp/prof-1/devtools/page/TGT_ABC-1?token=tok%2B1"
        );
        assert_eq!(
            arr[0]["devtoolsFrontendUrl"],
            "/devtools/inspector.html?ws=127.0.0.1:5055/cdp/prof-1/devtools/page/TGT_ABC-1"
        );
        assert_eq!(
            arr[1]["webSocketDebuggerUrl"],
            "ws://127.0.0.1:5055/cdp/prof-1/devtools/page/TGT_BG?token=tok%2B1"
        );

        // host_from_headers brackets bare IPv6 cfg.host fallback cleanly.
        let empty_hdrs = HeaderMap::new();
        let cfg_v6 = EngineConfig::discover(None, None, Some("::1".into()), Some(5055));
        assert_eq!(host_from_headers(&empty_hdrs, &cfg_v6), "[::1]:5055");
        let cfg_v6_b = EngineConfig::discover(None, None, Some("[::1]".into()), Some(5055));
        assert_eq!(host_from_headers(&empty_hdrs, &cfg_v6_b), "[::1]:5055");
        let cfg_v4 = EngineConfig::discover(None, None, Some("127.0.0.1".into()), Some(5055));
        assert_eq!(host_from_headers(&empty_hdrs, &cfg_v4), "127.0.0.1:5055");
    }

    #[test]
    fn test_v9_and_b5_loopback_detection_and_enrich_lifetime_state() {
        assert!(is_loopback_bind_host("127.0.0.1"));
        assert!(is_loopback_bind_host("localhost"));
        assert!(is_loopback_bind_host("::1"));
        assert!(is_loopback_bind_host("[::1]"));
        assert!(!is_loopback_bind_host("0.0.0.0"));
        assert!(!is_loopback_bind_host("::"));
        assert!(!is_loopback_bind_host("192.168.1.50"));

        // B5: enrich_profile preserves lifetimeState in both running & terminated states
        let prof = json!({"id": "p1", "name": "Demo"});
        let empty = std::collections::HashMap::new();
        let term = enrich_profile(prof.clone(), &empty, "127.0.0.1:5055");
        assert_eq!(term["status"]["state"], "Terminated");
        assert_eq!(term["status"]["lifetimeState"], "terminated");

        let mut running_map = std::collections::HashMap::new();
        running_map.insert("p1".to_string(), json!({"state": "Running", "automationProtocol": "juggler"}));
        let run = enrich_profile(prof, &running_map, "127.0.0.1:5055");
        assert_eq!(run["status"]["state"], "Running");
        assert_eq!(run["status"]["lifetimeState"], "running");
        assert!(run["status"].get("cdpWsUrl").is_none());
    }

    #[tokio::test]
    async fn test_v9_non_loopback_forces_strict_token_and_blocks_hostless_and_static_index() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let tmp = std::env::temp_dir().join(format!("km_srv_v9_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Configure EngineConfig with host="0.0.0.0" to exercise non-loopback strict_token_all
        let cfg = EngineConfig::discover(None, Some(tmp.clone()), Some("0.0.0.0".into()), Some(port));
        let st = AppState::new(cfg).unwrap();
        assert!(st.strict_token_all, "non-loopback bind must force strict_token_all");
        let token = st.api_token.clone();
        let app = build_router(st);
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, crate::into_api_service(app)).await;
        });

        async fn raw_http(port: u16, req_str: &str) -> String {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(req_str.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), s.read_to_end(&mut buf)).await;
            String::from_utf8_lossy(&buf).into_owned()
        }

        // HTTP/1.0 Host-less GET / must return 403
        let r_nohost = raw_http(port, "GET / HTTP/1.0\r\nConnection: close\r\n\r\n").await;
        assert!(r_nohost.starts_with("HTTP/1.1 403") || r_nohost.starts_with("HTTP/1.0 403"), "expected 403 on hostless /: {r_nohost}");

        // Unauthenticated GET / on non-loopback must return 401 (no token leak)
        let r_unauth_root = raw_http(port, &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(r_unauth_root.starts_with("HTTP/1.1 401"), "expected 401 on unauth /: {r_unauth_root}");
        assert!(!r_unauth_root.contains(&token), "token must not leak on 401");

        // Unauthenticated GET /api/profiles on non-loopback must return 401
        let r_unauth_api = raw_http(port, &format!("GET /api/profiles HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(r_unauth_api.starts_with("HTTP/1.1 401"), "expected 401 on unauth /api/profiles: {r_unauth_api}");

        // Unauthenticated /playwright/{id} & /api/scripts on non-loopback strict mode return 401
        let r_unauth_pw = raw_http(port, &format!("GET /playwright/abc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(r_unauth_pw.starts_with("HTTP/1.1 401"), "expected 401 on unauth /playwright/abc: {r_unauth_pw}");
        let r_unauth_scripts = raw_http(port, &format!("GET /api/scripts HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(r_unauth_scripts.starts_with("HTTP/1.1 401"), "expected 401 on unauth /api/scripts: {r_unauth_scripts}");

        // Authenticated /api/scripts on non-loopback without --allow-remote-scripts returns 403 script_runner_disabled_remote
        let r_auth_scripts = raw_http(
            port,
            &format!("GET /api/scripts HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Kameleo-Token: {token}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(r_auth_scripts.starts_with("HTTP/1.1 403"), "expected 403 remote-disabled /api/scripts: {r_auth_scripts}");
        assert!(
            r_auth_scripts.contains("script_runner_disabled_remote"),
            "expected script_runner_disabled_remote code: {r_auth_scripts}"
        );

        // Opt-in allow_remote_scripts=true enables ScriptRunnerManager on non-loopback bind
        let cfg_opt = EngineConfig::discover(None, Some(tmp.clone()), Some("0.0.0.0".into()), Some(port));
        let st_opt = AppState::new_with_options(cfg_opt, updater::SelfMode::Engine, None, true).unwrap();
        assert!(st_opt.scripts.is_enabled(), "allow_remote_scripts=true must enable script runner");

        // Authenticated GET / succeeds with CSP
        let r_auth_root = raw_http(
            port,
            &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Kameleo-Token: {token}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(r_auth_root.starts_with("HTTP/1.1 200"), "expected 200 on auth /: {r_auth_root}");
        assert!(r_auth_root.to_ascii_lowercase().contains("content-security-policy:"));

        // Direct GET /static/index.html must return 404
        let r_static_html = raw_http(port, &format!("GET /static/index.html HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(r_static_html.starts_with("HTTP/1.1 404"), "expected 404 on /static/index.html: {r_static_html}");

        // Static JS includes CSP header too
        let r_static_js = raw_http(port, &format!("GET /static/app.js HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(r_static_js.starts_with("HTTP/1.1 200"), "expected 200 on /static/app.js");
        assert!(r_static_js.to_ascii_lowercase().contains("content-security-policy:"));

        // Authenticated LAN-host same-origin request succeeds on 0.0.0.0 while foreign Origin is still blocked (403)
        let r_lan_same = raw_http(
            port,
            &format!("GET /api/profiles HTTP/1.1\r\nHost: 192.168.1.50:{port}\r\nOrigin: http://192.168.1.50:{port}\r\nX-Kameleo-Token: {token}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(r_lan_same.starts_with("HTTP/1.1 200"), "expected 200 on authenticated same-origin LAN Host: {r_lan_same}");
        let r_lan_csrf = raw_http(
            port,
            &format!("GET /api/profiles HTTP/1.1\r\nHost: 192.168.1.50:{port}\r\nOrigin: http://evil.example\r\nX-Kameleo-Token: {token}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(r_lan_csrf.starts_with("HTTP/1.1 403"), "expected 403 on cross-origin LAN request: {r_lan_csrf}");

        // Invalid majorVersion on /api/fingerprints/search returns 400
        let r_bad_maj = raw_http(
            port,
            &format!("GET /api/fingerprints/search?majorVersion=0 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Kameleo-Token: {token}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(r_bad_maj.starts_with("HTTP/1.1 400"), "expected 400 on majorVersion=0: {r_bad_maj}");

        srv.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_v211_strict_token_loopback_blocks_root_127_0_0_2_and_crlf_fullver_400() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        // 1. 127.0.0.2 (non-127.0.0.1 IPv4 loopback) accepted by Host and Origin checks
        assert!(is_loopback_host_header("127.0.0.2:5055", 5055));
        assert!(is_loopback_host_header("127.1.2.3:5055", 5055));
        assert!(is_allowed_same_origin("http://127.0.0.2:5055", 5055));
        assert!(!is_loopback_host_header("127.0.0.2.evil.com:5055", 5055));
        assert!(!is_allowed_same_origin("http://127.0.0.2.evil.com:5055", 5055));

        // 2. Loopback bind with strict_token_all=true MUST block unauthenticated GET / (SEC-01)
        let tmp = std::env::temp_dir().join(format!("km_srv_v211_{}", Uuid::new_v4()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), Some("127.0.0.1".into()), Some(port));
        let mut st_inner = (*AppState::new(cfg).unwrap()).clone();
        st_inner.strict_token_all = true;
        st_inner.api_token = "loopback-strict-secret-999".into();
        let token = st_inner.api_token.clone();
        let app = build_router(Arc::new(st_inner));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, crate::into_api_service(app)).await;
        });

        async fn raw_req(port: u16, req_str: &str) -> String {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.write_all(req_str.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), s.read_to_end(&mut buf)).await;
            String::from_utf8_lossy(&buf).into_owned()
        }

        let r_root_unauth = raw_req(port, &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(r_root_unauth.starts_with("HTTP/1.1 401"), "strict loopback GET / without token must return 401: {r_root_unauth}");
        assert!(!r_root_unauth.contains(&token), "secret token must NEVER leak on 401");

        let r_root_auth = raw_req(port, &format!("GET /?token={token} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")).await;
        assert!(r_root_auth.starts_with("HTTP/1.1 200"), "strict loopback GET /?token=... must succeed: {r_root_auth}");

        // 3. CRLF in fullVersion on POST /api/fingerprints/generate MUST return 400
        let body = r#"{"browserProduct":"chrome","majorVersion":158,"fullVersion":"158.0.0.0\r\nX-Injected: 1"}"#;
        let r_crlf = raw_req(
            port,
            &format!(
                "POST /api/fingerprints/generate HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Kameleo-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(r_crlf.starts_with("HTTP/1.1 400"), "CRLF fullVersion must return 400: {r_crlf}");

        // 4. Invalid cookie entry on POST /api/profiles/{id}/cookies returns 400 consistently
        let p_body = r#"{"name":"CkVal"}"#;
        let r_create = raw_req(
            port,
            &format!(
                "POST /api/profiles HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Kameleo-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{p_body}",
                p_body.len()
            ),
        )
        .await;
        let created_json: Value = serde_json::from_str(r_create.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        let pid = created_json["id"].as_str().unwrap();
        let bad_ck = r#"[{"domain":"","name":"","value":"bad"}]"#;
        let r_bad_ck = raw_req(
            port,
            &format!(
                "POST /api/profiles/{pid}/cookies HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Kameleo-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_ck}",
                bad_ck.len()
            ),
        )
        .await;
        assert!(r_bad_ck.starts_with("HTTP/1.1 400"), "invalid cookie must return 400: {r_bad_ck}");

        // 5. Round 2: Referer on 127.0.0.2 works while spoofed/backslash Referer is 403, and ftp:// or CRLF cookies return 400
        assert!(is_allowed_referer("http://127.0.0.2:5055/", 5055, true, "127.0.0.2:5055"));
        assert!(is_allowed_referer("http://127.0.0.2:5055?x=1", 5055, true, "127.0.0.2:5055"));
        assert!(is_allowed_same_origin("http://127.0.0.2", 80));
        assert!(!is_allowed_referer("http://127.0.0.2.evil.com:5055/", 5055, true, "127.0.0.2:5055"));
        assert!(!is_allowed_referer("http://127.0.0.1:5055@evil.com/", 5055, true, "127.0.0.1:5055"));
        assert!(!is_allowed_referer("http://127.0.0.1:5055\\evil.com", 5055, true, "127.0.0.1:5055"));

        let p2_body = r#"{"name":"Ref127002"}"#;
        let r_ref_ok = raw_req(
            port,
            &format!(
                "POST /api/profiles HTTP/1.1\r\nHost: 127.0.0.2:{port}\r\nOrigin: http://127.0.0.2:{port}\r\nReferer: http://127.0.0.2:{port}/\r\nX-Kameleo-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{p2_body}",
                p2_body.len()
            ),
        )
        .await;
        assert!(r_ref_ok.starts_with("HTTP/1.1 201"), "127.0.0.2 Referer must succeed: {r_ref_ok}");

        let ftp_ck = r#"[{"url":"ftp://example.com/a","name":"ftp1","value":"v"}]"#;
        let r_ftp_ck = raw_req(
            port,
            &format!(
                "POST /api/profiles/{pid}/cookies HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Kameleo-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ftp_ck}",
                ftp_ck.len()
            ),
        )
        .await;
        assert!(r_ftp_ck.starts_with("HTTP/1.1 400"), "ftp:// cookie url must return 400: {r_ftp_ck}");

        let crlf_ck = r#"[{"domain":"example.com","name":"bad\r\nname","value":"v"}]"#;
        let r_crlf_ck = raw_req(
            port,
            &format!(
                "POST /api/profiles/{pid}/cookies HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Kameleo-Token: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{crlf_ck}",
                crlf_ck.len()
            ),
        )
        .await;
        assert!(r_crlf_ck.starts_with("HTTP/1.1 400"), "control char in cookie name must return 400: {r_crlf_ck}");

        srv.abort();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

/// Integration of the audit lanes (v2.1.2): same-user rule for tokenless loopback requests, canonical
/// route ids, `delete_profile_ex` response, install salt, timezone 400 and the guarded CDP gateway.
#[cfg(test)]
mod integration_fix_tests {
    use super::*;
    use axum::extract::connect_info::MockConnectInfo;
    use std::net::SocketAddr;

    struct App {
        st: Arc<AppState>,
        base: String,
        http: reqwest::Client,
        tmp: PathBuf,
        task: tokio::task::JoinHandle<()>,
    }

    /// `peer`: `None` = production service (`into_api_service`, real owner lookup); `Some(Some(p))` = fixed
    /// verdict via `MockConnectInfo`; `Some(None)` = no connect info at all.
    async fn spawn_app(tag: &str, peer: Option<Option<ApiPeer>>) -> App {
        let tmp = std::env::temp_dir().join(format!("km_srv_int_{tag}_{}", Uuid::new_v4().simple()));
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
        let st = AppState::new(cfg).unwrap();
        let app = build_router(st.clone());
        let task = match peer {
            None => tokio::spawn(async move {
                let _ = axum::serve(listener, crate::into_api_service(app)).await;
            }),
            Some(Some(p)) => tokio::spawn(async move {
                let _ = axum::serve(listener, app.layer(MockConnectInfo(p)).into_make_service()).await;
            }),
            Some(None) => tokio::spawn(async move {
                let _ = axum::serve(listener, app.into_make_service()).await;
            }),
        };
        App {
            st,
            base: format!("http://127.0.0.1:{port}"),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            tmp,
            task,
        }
    }

    impl App {
        async fn call(&self, method: reqwest::Method, path: &str, token: bool, body: Option<Value>) -> (u16, Value) {
            let mut rb = self.http.request(method, format!("{}{path}", self.base));
            if token {
                rb = rb.header("X-Kameleo-Token", &self.st.api_token);
            }
            if let Some(b) = body {
                rb = rb.json(&b);
            }
            let resp = rb.send().await.unwrap();
            let code = resp.status().as_u16();
            let text = resp.text().await.unwrap();
            (code, serde_json::from_str(&text).unwrap_or(Value::String(text)))
        }

        fn stop(self) {
            self.task.abort();
            let _ = std::fs::remove_dir_all(&self.tmp);
        }
    }

    fn loopback_peer(same_user: bool) -> ApiPeer {
        let local: SocketAddr = "127.0.0.1:5050".parse().unwrap();
        ApiPeer::with_verdict(local, "127.0.0.1:50123".parse().unwrap(), same_user)
    }

    use reqwest::Method as M;

    #[tokio::test]
    async fn tokenless_requests_from_another_os_user_are_rejected_everywhere() {
        let app = spawn_app("foreign", Some(Some(loopback_peer(false)))).await;
        for path in [
            "/api/profiles",
            "/api/health",
            "/api/trash",
            "/api/profile-ids",
            "/api/vault",
            "/cdp/abc/json/version",
            "/cdp/abc/json/list",
            "/",
            "/index.html",
        ] {
            let (code, v) = app.call(M::GET, path, false, None).await;
            assert_eq!(code, 403, "{path}: {v}");
            assert!(v["error"].as_str().unwrap_or("").contains("another OS user"), "{path}: {v}");
        }
        // Public embedded UI assets (never HTML, never the token) stay reachable so a token-holding UI
        // running as another OS user can load its scripts and styles.
        let (code, _) = app.call(M::GET, "/static/app.js", false, None).await;
        assert_eq!(code, 200, "/static/* must not be subject to the owner check");
        // CDP WebSocket upgrade is rejected before the handshake as well.
        let resp = app
            .http
            .get(format!("{}/cdp/abc", app.base))
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        // `/playwright/{id}` alias is rejected before the handshake identically to `/cdp/{id}`.
        let pw_resp = app
            .http
            .get(format!("{}/playwright/abc", app.base))
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .send()
            .await
            .unwrap();
        assert_eq!(pw_resp.status().as_u16(), 403);
        // A valid token keeps working from anywhere it worked before.
        let (code, _) = app.call(M::GET, "/api/profiles", true, None).await;
        assert_eq!(code, 200);
        let (code, _) = app.call(M::GET, "/api/trash", true, None).await;
        assert_eq!(code, 200);
        app.stop();
    }

    #[tokio::test]
    async fn same_user_tokenless_requests_keep_working() {
        // Fixed verdict.
        let app = spawn_app("same", Some(Some(loopback_peer(true)))).await;
        let (code, _) = app.call(M::GET, "/api/profiles", false, None).await;
        assert_eq!(code, 200);
        let (code, _) = app.call(M::GET, "/static/app.js", false, None).await;
        assert_eq!(code, 200);
        // The vault and online updater still always need the token.
        let (code, _) = app.call(M::GET, "/api/vault", false, None).await;
        assert_eq!(code, 401);
        let (code, _) = app.call(M::GET, "/api/update/config", false, None).await;
        assert_eq!(code, 401);
        let (code, cfg_v) = app.call(M::GET, "/api/update/config", true, None).await;
        assert_eq!(code, 200, "{cfg_v}");
        // v2.3.0 Stage 1 & v2.4.0 Stage 2 routes also fail closed (token_always_required).
        for path in [
            "/api/ui-state",
            "/api/windows/monitors",
            "/api/windows",
            "/api/sync/status",
            "/api/scripts",
            "/api/scripts/runtimes",
            "/api/scripts/templates",
            "/api/scripts/runs",
        ] {
            let (code, _) = app.call(M::GET, path, false, None).await;
            assert_eq!(code, 401, "expected 401 tokenless for {path}");
        }
        let (code, scripts_v) = app.call(M::GET, "/api/scripts", true, None).await;
        assert_eq!(code, 200, "{scripts_v}");
        assert_eq!(scripts_v["scripts"], json!([]));
        // `/playwright/{id}` security_guard parity with `/cdp/{id}`:
        // foreign Origin -> 403; same-origin browser request without token -> 401; authenticated -> 409 (not running).
        let pw_foreign = app
            .http
            .get(format!("{}/playwright/abc", app.base))
            .header("Origin", "https://evil.example")
            .send()
            .await
            .unwrap();
        assert_eq!(pw_foreign.status().as_u16(), 403);
        let pw_browser_notok = app
            .http
            .get(format!("{}/playwright/abc", app.base))
            .header("Origin", &app.base)
            .send()
            .await
            .unwrap();
        assert_eq!(pw_browser_notok.status().as_u16(), 401);
        let pw_sfs_cross = app
            .http
            .get(format!("{}/playwright/abc", app.base))
            .header("Sec-Fetch-Site", "cross-site")
            .send()
            .await
            .unwrap();
        assert_eq!(pw_sfs_cross.status().as_u16(), 403);
        let pw_auth = app
            .http
            .get(format!("{}/playwright/abc", app.base))
            .header("X-Kameleo-Token", &app.st.api_token)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
            .send()
            .await
            .unwrap();
        assert_eq!(pw_auth.status().as_u16(), 409);
        let (code, ui_v) = app.call(M::GET, "/api/ui-state", true, None).await;
        assert_eq!(code, 200, "{ui_v}");
        assert_eq!(ui_v["version"], json!(0));
        let (code, sync_v) = app.call(M::GET, "/api/sync/status", true, None).await;
        assert_eq!(code, 200, "{sync_v}");
        assert_eq!(sync_v["active"], json!(false));
        let (code, health_v) = app.call(M::GET, "/api/health", false, None).await;
        assert_eq!(code, 200);
        assert_eq!(health_v["updater"], json!(true));
        assert_eq!(health_v["uiState"], json!(true));
        assert_eq!(health_v["uiStateVersion"], json!(0));
        assert_eq!(health_v["windowArrange"], json!(cfg!(windows)));
        assert_eq!(health_v["windowSync"], json!(true));
        assert_eq!(health_v["syncActive"], json!(false));
        assert_eq!(health_v["debugPipe"], json!(DebugTransport::is_supported()));
        assert_eq!(
            health_v["defaultDebugTransport"],
            json!(BrowserRuntimeManager::default_debug_transport())
        );
        assert_eq!(health_v["pwBridge"], json!(true));
        assert_eq!(health_v["scriptRunner"], json!(true));
        assert_eq!(health_v["scriptRunnerEnabled"], json!(true));
        app.stop();
        // Production service: the real owner lookup recognises this test process as the same user.
        let app = spawn_app("real", None).await;
        let (code, v) = app.call(M::GET, "/api/profiles", false, None).await;
        assert_eq!(code, 200, "{v}");
        let (code, _) = app.call(M::GET, "/", false, None).await;
        assert_eq!(code, 200);
        app.stop();
    }

    #[tokio::test]
    async fn missing_connect_info_fails_closed_for_tokenless_requests() {
        let app = spawn_app("noinfo", Some(None)).await;
        let (code, v) = app.call(M::GET, "/api/profiles", false, None).await;
        assert_eq!(code, 403, "{v}");
        assert!(v["error"].as_str().unwrap().contains("cannot identify"), "{v}");
        let (code, _) = app.call(M::GET, "/api/profiles", true, None).await;
        assert_eq!(code, 200);
        app.stop();
    }

    #[tokio::test]
    async fn route_ids_are_canonicalised_and_delete_reports_cleanup() {
        let app = spawn_app("canon", None).await;
        let (code, v) = app
            .call(M::POST, "/api/profiles", true, Some(json!({"id": "caseid", "name": "C"})))
            .await;
        assert_eq!(code, 201, "{v}");
        // Case alias of an existing id cannot be created (an id conflict: 409, like a restore conflict) ...
        let (code, _) = app
            .call(M::POST, "/api/profiles", true, Some(json!({"id": "CASEID", "name": "dup"})))
            .await;
        assert_eq!(code, 409);
        // ... and every {id} route resolves the alias to the same profile.
        let (code, v) = app.call(M::GET, "/api/profiles/CaseId", true, None).await;
        assert_eq!((code, v["id"].clone()), (200, json!("caseid")));
        let (code, v) = app
            .call(M::PUT, "/api/profiles/CASEID", true, Some(json!({"name": "Renamed"})))
            .await;
        assert_eq!((code, v["id"].clone(), v["name"].clone()), (200, json!("caseid"), json!("Renamed")));
        let (code, v) = app.call(M::GET, "/api/profiles/CASEID/cookies", true, None).await;
        assert_eq!(code, 200, "{v}");
        let (code, v) = app.call(M::POST, "/api/profiles/CASEID/stop", true, None).await;
        assert_eq!((code, v["id"].clone()), (200, json!("caseid")));
        // Not running: the CDP gateway answers 409 (with Cache-Control: no-store), an invalid id 404 (also no-store).
        for (path, expected) in [
            ("/cdp/CASEID/json/version", 409u16),
            ("/cdp/CASEID/json/list", 409u16),
            ("/cdp/bad%20id/json/version", 404u16),
            ("/cdp/bad%20id/json/list", 404u16),
        ] {
            let resp = app
                .http
                .get(format!("{}{path}", app.base))
                .header("X-Kameleo-Token", &app.st.api_token)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status().as_u16(), expected, "{path}");
            let cc = resp
                .headers()
                .get(reqwest::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(
                cc.to_ascii_lowercase().contains("no-store"),
                "{path} missing Cache-Control: no-store (got {cc:?})"
            );
        }
        let (code, _) = app.call(M::GET, "/api/profiles/bad%20id", true, None).await;
        assert_eq!(code, 404);
        // Delete through the alias: typed response with cleanupPending.
        let pdir = app.st.store.profile_dir("caseid").unwrap();
        assert!(pdir.exists());
        let (code, v) = app.call(M::DELETE, "/api/profiles/CASEID", true, None).await;
        assert_eq!((code, v), (200, json!({"deleted": true, "cleanupPending": false})));
        assert!(!pdir.exists());
        let (code, _) = app.call(M::GET, "/api/profiles/caseid", true, None).await;
        assert_eq!(code, 404);
        let (code, _) = app.call(M::DELETE, "/api/profiles/caseid", true, None).await;
        assert_eq!(code, 404);
        app.stop();
    }

    #[tokio::test]
    async fn generate_fingerprint_rejects_unknown_timezones() {
        let app = spawn_app("tz", None).await;
        let (code, v) = app
            .call(M::POST, "/api/fingerprints/generate", true, Some(json!({"timezone": "Mars/Phobos"})))
            .await;
        assert_eq!(code, 400, "{v}");
        let (code, _) = app
            .call(M::POST, "/api/fingerprints/generate", true, Some(json!({"timezone": 5})))
            .await;
        assert_eq!(code, 400);
        let (code, v) = app
            .call(M::POST, "/api/fingerprints/generate", true, Some(json!({"timezone": "europe/berlin"})))
            .await;
        assert_eq!(code, 200, "{v}");
        assert!(v.to_string().contains("Europe/Berlin"), "canonical spelling: {v}");
        app.stop();
    }

    /// R3 (UI #1): the automatic mode's stored value is the fallback used when the proxy's GeoIP lookup
    /// fails, so create and update validate it like a manual one (empty / absent allowed, canonical spelling
    /// stored, anything else 400 with the same error format).
    #[tokio::test]
    async fn automatic_timezone_fallback_is_validated_on_create_and_update() {
        let app = spawn_app("autotz", None).await;
        let tz = |mode: &str, value: Value| json!({"name": "TZ", "spoofing": {"timezone": {"mode": mode, "value": value}}});
        for (mode, bad) in [("automatic", "Evil/Not_A_Zone"), ("manual", "Evil/Not_A_Zone"), ("automatic", "Etc/Unknown")] {
            let (code, v) = app.call(M::POST, "/api/profiles", true, Some(tz(mode, json!(bad)))).await;
            assert_eq!(code, 400, "{mode} {bad}: {v}");
            let msg = v["error"].as_str().unwrap_or_default();
            assert!(msg.starts_with(&format!("Invalid spoofing.timezone.value '{bad}'")), "{msg}");
        }
        let (code, v) = app.call(M::POST, "/api/profiles", true, Some(tz("automatic", json!(5)))).await;
        assert_eq!(code, 400, "{v}");
        let (code, v) = app.call(M::POST, "/api/profiles", true, Some(tz("automatic", json!("europe/berlin")))).await;
        assert_eq!(code, 201, "{v}");
        assert_eq!(v["spoofing"]["timezone"]["value"], "Europe/Berlin", "canonical spelling stored");
        let id = v["id"].as_str().unwrap().to_string();
        for empty in [json!(""), json!("  "), Value::Null] {
            let (code, v) = app.call(M::POST, "/api/profiles", true, Some(tz("automatic", empty.clone()))).await;
            assert_eq!(code, 201, "{empty}: {v}");
            let stored = v["spoofing"]["timezone"]["value"].as_str().unwrap_or_default();
            assert!(kameleo_core::store::canonical_iana_timezone(stored) == Some(stored), "{empty} -> {stored}");
        }
        let (code, v) = app.call(M::POST, "/api/profiles", true, Some(json!({"name": "NoTz"}))).await;
        assert_eq!(code, 201, "{v}");
        // `off` never uses the value: normalized, not rejected.
        let (code, v) = app.call(M::POST, "/api/profiles", true, Some(tz("off", json!("Evil/Not_A_Zone")))).await;
        assert_eq!(code, 201, "{v}");

        // Update: same rules; the stored profile is untouched by a rejected PUT.
        let path = format!("/api/profiles/{id}");
        let (code, v) = app.call(M::PUT, &path, true, Some(tz("automatic", json!("Mars/Base")))).await;
        assert_eq!(code, 400, "{v}");
        assert!(v["error"].as_str().unwrap_or_default().starts_with("Invalid spoofing.timezone.value 'Mars/Base'"), "{v}");
        let (code, v) = app
            .call(M::PUT, &path, true, Some(json!({"spoofing": {"timezone": {"value": "Bad/Zone"}}})))
            .await;
        assert_eq!(code, 400, "value-only PUT on an automatic profile: {v}");
        let (code, v) = app.call(M::GET, &path, true, None).await;
        assert_eq!((code, v["spoofing"]["timezone"]["value"].clone()), (200, json!("Europe/Berlin")));
        let (code, v) = app.call(M::PUT, &path, true, Some(tz("automatic", json!("asia/tokyo")))).await;
        assert_eq!((code, v["spoofing"]["timezone"]["value"].clone()), (200, json!("Asia/Tokyo")), "{v}");
        let (code, v) = app.call(M::PUT, &path, true, Some(json!({"name": "Renamed"}))).await;
        assert_eq!(code, 200, "{v}");
        app.stop();
    }

    /// R3 (UI #4): an id that is already taken is a conflict (409) on create, like restoring a trash entry
    /// onto a live id; reserved / invalid ids stay 400.
    #[tokio::test]
    async fn existing_ids_conflict_on_create_like_restore() {
        let app = spawn_app("idconflict", None).await;
        let (code, v) = app.call(M::POST, "/api/profiles", true, Some(json!({"id": "dup-id", "name": "A"}))).await;
        assert_eq!(code, 201, "{v}");
        for id in ["dup-id", "DUP-ID", "Dup-Id"] {
            let (code, v) = app.call(M::POST, "/api/profiles", true, Some(json!({"id": id, "name": "B"}))).await;
            assert_eq!(code, 409, "{id}: {v}");
            assert!(v["error"].as_str().unwrap_or_default().contains("already exists"), "{v}");
        }
        for id in ["trash", "search", "stop-all", "import", "import-legacy", "bad id", "x/y", &"a".repeat(65)] {
            let (code, v) = app.call(M::POST, "/api/profiles", true, Some(json!({"id": id, "name": "C"}))).await;
            assert_eq!(code, 400, "{id}: {v}");
        }
        // A leftover data directory without a row also makes the id unavailable: 409.
        std::fs::create_dir_all(app.st.config.profiles_dir.join("orphan-dir")).unwrap();
        let (code, v) = app.call(M::POST, "/api/profiles", true, Some(json!({"id": "orphan-dir"}))).await;
        assert_eq!(code, 409, "{v}");
        // Restore onto a live id is 409 as well.
        let (code, v) = app.call(M::POST, "/api/profiles/dup-id/trash", true, None).await;
        assert_eq!(code, 200, "{v}");
        let (code, v) = app.call(M::POST, "/api/profiles", true, Some(json!({"id": "dup-id", "name": "Again"}))).await;
        assert_eq!(code, 201, "{v}");
        let (code, v) = app.call(M::POST, "/api/trash/dup-id/restore", true, None).await;
        assert_eq!(code, 409, "{v}");
        app.stop();
    }

    #[test]
    fn kernel_install_errors_render_the_whole_chain() {
        let e = anyhow::anyhow!("unsupported compression method PPMd")
            .context("Pure-Rust 7z decompression failed for D:\\k\\chroma.7z");
        let msg = install_error_message(&e);
        assert_eq!(
            msg,
            "Pure-Rust 7z decompression failed for D:\\k\\chroma.7z: unsupported compression method PPMd"
        );
        assert_eq!(install_error_message(&anyhow::anyhow!("bad signature")), "bad signature");
    }

    #[test]
    fn store_errors_map_to_client_statuses() {
        let e = anyhow::anyhow!("Profile ID 'abc' already exists (profile IDs are case-insensitive)");
        assert_eq!(store_error_status(&e), StatusCode::CONFLICT);
        let e = anyhow::anyhow!("Profile ID 'abc' is unavailable: a data directory with this ID still exists on disk");
        assert_eq!(store_error_status(&e), StatusCode::CONFLICT);
        let e = anyhow::anyhow!("Invalid proxy.port: must be an integer between 0 and 65535");
        assert_eq!(store_error_status(&e), StatusCode::BAD_REQUEST);
        let e = anyhow::anyhow!("Invalid spoofing.timezone.value 'x'").context("duplicate");
        assert_eq!(store_error_status(&e), StatusCode::BAD_REQUEST);
        let e = anyhow::anyhow!("disk I/O error");
        assert_eq!(store_error_status(&e), StatusCode::INTERNAL_SERVER_ERROR);
        // The typed conflict is authoritative whatever its wording, also behind context.
        let typed = anyhow::Error::new(kameleo_core::store::ProfileIdConflict("taken".into())).context("import");
        assert_eq!(store_error_status(&typed), StatusCode::CONFLICT);
        assert_eq!(create_error_status(&typed), StatusCode::CONFLICT);
        let e = anyhow::anyhow!("Invalid profile ID 'trash': reserved by the API");
        assert_eq!(create_error_status(&e), StatusCode::BAD_REQUEST);
        assert_eq!(create_error_status(&anyhow::anyhow!("anything else")), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn install_salt_is_persisted_and_repaired() {
        let tmp = std::env::temp_dir().join(format!("km_salt_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        let a = load_or_create_install_salt(&tmp);
        let b = load_or_create_install_salt(&tmp);
        assert_eq!(a, b, "stable across restarts");
        let raw = std::fs::read_to_string(tmp.join(".install_salt")).unwrap();
        assert_eq!(raw.len(), 16);
        assert_eq!(u64::from_str_radix(&raw, 16).unwrap(), a);
        // A corrupt file is replaced by a valid one.
        std::fs::write(tmp.join(".install_salt"), "not-hex").unwrap();
        let c = load_or_create_install_salt(&tmp);
        let raw = std::fs::read_to_string(tmp.join(".install_salt")).unwrap();
        assert_eq!(u64::from_str_radix(raw.trim(), 16).unwrap(), c);
        // Another data dir gets another salt.
        let tmp2 = std::env::temp_dir().join(format!("km_salt_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp2).unwrap();
        assert_ne!(load_or_create_install_salt(&tmp2), c);
        let _ = std::fs::remove_dir_all(&tmp);
        let _ = std::fs::remove_dir_all(&tmp2);
    }
}
