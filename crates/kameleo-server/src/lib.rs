//! Axum HTTP REST API, WebSocket CDP reverse proxy, and embedded Roxy 01 UI server.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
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
use kameleo_core::fingerprint::{
    generate_fingerprint, search_c_db_fingerprints_with_version, GenerateFpParams,
};
use kameleo_core::kernel_mgr::{
    detect_active_kernel_version_for_product, install_kernel_archive, list_installed_kernels,
    list_installed_kernels_fast,
};
use kameleo_core::runtime::{is_valid_proxy_scheme, BrowserRuntimeManager};
use kameleo_core::store::{ProfileStore, TableSearchRequest};
use kameleo_proxy::test_proxy_connection_full;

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
}

impl AppState {
    pub fn new(config: EngineConfig) -> anyhow::Result<Arc<Self>> {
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

        if let Some(cdb) = config.c_db_path.clone() {
            std::thread::spawn(move || {
                let (v, c) = kameleo_core::crypto_ic::warm_cdb_caches(&cdb);
                tracing::info!("Pre-warmed c.db cache: {v} visitors, {c} canvases");
            });
        }
        Ok(Arc::new(Self {
            config,
            store,
            runtime,
            http,
            api_token,
            strict_token_all,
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
    let path = req.uri().path();
    let is_sensitive =
        path.starts_with("/api/") || path.starts_with("/cdp/") || path.starts_with("/profiles/");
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

    // When strict token auth is active (`KAMELEO_API_TOKEN` explicitly set OR bound to a non-loopback
    // interface like `0.0.0.0`), require valid token on `/` & `/index.html` as well so unauthenticated
    // callers cannot scrape the injected `<meta name="kameleo-token">` and bypass strict token auth.
    if st.strict_token_all && (path == "/" || path == "/index.html") {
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

        if is_browser_req || st.strict_token_all {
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
        .unwrap_or_else(|| format!("{}:{}", cfg.host, cfg.port))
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
        .route("/api/profiles/import", post(handle_import_zip))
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
        .route("/api/tools/test-proxy", post(handle_test_proxy))
        .route("/cdp/{id}", get(handle_cdp_ws_proxy))
        .route("/cdp/{id}/", get(handle_cdp_ws_proxy))
        .route("/cdp/{id}/devtools/{kind}/{target_id}", get(handle_cdp_target_ws_proxy))
        .route("/cdp/{id}/json/version", get(handle_cdp_json_version))
        .route("/cdp/{id}/json/version/", get(handle_cdp_json_version))
        .route("/cdp/{id}/json", get(handle_cdp_json_list))
        .route("/cdp/{id}/json/", get(handle_cdp_json_list))
        .route("/cdp/{id}/json/list", get(handle_cdp_json_list))
        .route("/cdp/{id}/json/list/", get(handle_cdp_json_list))
        .route("/", get(handle_ui_index))
        .route("/favicon.ico", get(|| async { StatusCode::NO_CONTENT }))
        .route("/static/{*path}", get(handle_ui_static))
        .layer(DefaultBodyLimit::max(128 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), security_guard))
        .with_state(state)
}

async fn handle_health(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    let cfg = st.config.clone();
    let kernels = tokio::task::spawn_blocking(move || list_installed_kernels_fast(&cfg, false))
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
        "version": "2.1.1",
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
    }))
}

async fn handle_stop_all(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    st.runtime.stop_all().await;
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
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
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
            timezone: b.get("timezone").and_then(Value::as_str).unwrap_or("America/New_York").into(),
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
    match st.store.create_profile(&body) {
        Ok(prof) => {
            let smap = st.runtime.list_status_map();
            let host = host_from_headers(&headers, &st.config);
            (StatusCode::CREATED, Json(enrich_profile(prof, &smap, &host))).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn handle_get_profile(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match st.store.get_profile(&id) {
        Ok(Some(prof)) => {
            let smap = st.runtime.list_status_map();
            let host = host_from_headers(&headers, &st.config);
            Json(enrich_profile(prof, &smap, &host)).into_response()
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
    let Some(_op_guard) = st.runtime.try_lock_for_offline_op(&id) else {
        return json_err(StatusCode::CONFLICT, "Cannot modify profile while running, starting, or busy");
    };
    match st.store.update_profile(&id, &body) {
        Ok(Some(updated)) => {
            let smap = st.runtime.list_status_map();
            let host = host_from_headers(&headers, &st.config);
            Json(enrich_profile(updated, &smap, &host)).into_response()
        }
        Ok(None) => json_err(StatusCode::NOT_FOUND, "Profile not found"),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e),
    }
}

async fn handle_delete_profile(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if st.runtime.is_starting(&id) {
        return json_err(StatusCode::CONFLICT, "Cannot delete profile while starting");
    }
    st.runtime.stop_profile(&id).await;
    let Some(_op_guard) = st.runtime.try_lock_for_offline_op(&id) else {
        return json_err(StatusCode::CONFLICT, "Cannot delete profile while running, starting, or busy");
    };
    match st.store.delete_profile(&id) {
        Ok(true) => Json(json!({ "deleted": true })).into_response(),
        Ok(false) => json_err(StatusCode::NOT_FOUND, "Profile not found"),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_start_profile(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match st.store.get_profile(&id) {
        Ok(Some(_)) => {}
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "Profile not found"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
    match st.runtime.start_profile(&id).await {
        Ok(snap) => {
            let host = host_from_headers(&headers, &st.config);
            let mut resp = json!({
                "id": id,
                "state": "Running",
                "lifetimeState": "running",
                "automationProtocol": snap.automation_protocol,
                "proxyWsEndpoint": format!("ws://{host}/cdp/{id}"),
                "kernelPath": snap.kernel_path,
                "resolvedGeo": snap.resolved_geo,
                "effectiveWebRtc": snap.effective_webrtc,
                "effectiveTimezone": snap.effective_timezone,
            });
            // Never expose raw internal Juggler URL (contains secret token) or raw CDP ports on non-loopback binds.
            if snap.automation_protocol == "cdp" && is_loopback_bind_host(&st.config.host) {
                resp["cdpPort"] = json!(snap.cdp_port);
                resp["cdpHttpUrl"] = json!(snap.cdp_http_url);
                resp["cdpWsUrl"] = json!(snap.cdp_ws_url);
            }
            Json(resp).into_response()
        }
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.contains("正在启动中") || msg.contains("正在被修改") {
                StatusCode::CONFLICT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            json_err(code, msg)
        }
    }
}

async fn handle_stop_profile(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> impl IntoResponse {
    st.runtime.stop_profile(&id).await;
    Json(json!({ "id": id, "state": "Terminated", "lifetimeState": "terminated" }))
}

async fn handle_duplicate_profile(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<Value>>,
) -> Response {
    let Some(_op_guard) = st.runtime.try_lock_for_offline_op(&id) else {
        return json_err(StatusCode::CONFLICT, "Stop profile before duplicating");
    };
    let new_name = body
        .as_ref()
        .and_then(|j| j.0.get("name").and_then(Value::as_str))
        .map(String::from);
    let store = st.store.clone();
    let id_c = id.clone();
    match tokio::task::spawn_blocking(move || store.duplicate_profile(&id_c, new_name.as_deref())).await {
        Ok(Ok(Some(cloned))) => {
            let smap = st.runtime.list_status_map();
            let host = host_from_headers(&headers, &st.config);
            (StatusCode::CREATED, Json(enrich_profile(cloned, &smap, &host))).into_response()
        }
        Ok(Ok(None)) => json_err(StatusCode::NOT_FOUND, "Profile not found"),
        Ok(Err(e)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_export_zip(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Some(_op_guard) = st.runtime.try_lock_for_offline_op(&id) else {
        return json_err(StatusCode::CONFLICT, "Stop profile before exporting");
    };
    let prof = match st.store.get_profile(&id) {
        Ok(Some(p)) => p,
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "Profile not found"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let store = st.store.clone();
    let id_c = id.clone();
    match tokio::task::spawn_blocking(move || store.export_profile_zip_bytes(&id_c)).await {
        Ok(Ok(bytes)) => {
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
    body: Bytes,
) -> Response {
    let store = st.store.clone();
    match tokio::task::spawn_blocking(move || store.import_profile_zip_bytes(&body)).await {
        Ok(Ok(created)) => {
            let smap = st.runtime.list_status_map();
            let host = host_from_headers(&headers, &st.config);
            (StatusCode::CREATED, Json(enrich_profile(created, &smap, &host))).into_response()
        }
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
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
        Ok(Err(e)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_list_cookies(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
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
    let Some(_op_guard) = st.runtime.try_lock_for_offline_op(&id) else {
        return json_err(StatusCode::CONFLICT, "Profile is currently busy; retry once ready");
    };
    let Ok(pdir) = st.store.profile_dir(&id) else {
        return json_err(StatusCode::BAD_REQUEST, "Invalid profile id");
    };
    match tokio::task::spawn_blocking(move || add_cookies_offline(&pdir, &cookies)).await {
        Ok(Ok(added)) => Json(json!({ "added": added })).into_response(),
        Ok(Err(e)) => json_err(StatusCode::BAD_REQUEST, e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_delete_cookies(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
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
    let Some(_op_guard) = st.runtime.try_lock_for_offline_op(&id) else {
        return json_err(StatusCode::CONFLICT, "Profile is currently busy; retry once ready");
    };
    let Ok(pdir) = st.store.profile_dir(&id) else {
        return json_err(StatusCode::BAD_REQUEST, "Invalid profile id");
    };
    match tokio::task::spawn_blocking(move || delete_cookies_offline(&pdir)).await {
        Ok(Ok(())) => Json(json!({ "cleared": true })).into_response(),
        Ok(Err(e)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn handle_test_proxy(Json(body): Json<Value>) -> Response {
    let scheme_raw = match body.get("scheme") {
        None | Some(Value::Null) => "none",
        Some(v) => match v.as_str() {
            Some(s) => s,
            None => return json_err(StatusCode::BAD_REQUEST, "Invalid proxy.scheme (must be string)"),
        },
    };
    if !is_valid_proxy_scheme(scheme_raw) {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!("Invalid proxy.scheme '{scheme_raw}' (allowed: none, http, https, socks5, ssh)"),
        );
    }
    let port: u16 = match body.get("port") {
        None | Some(Value::Null) => 0,
        Some(v) => match v.as_u64().and_then(|n| u16::try_from(n).ok()) {
            Some(p) => p,
            None => {
                return json_err(
                    StatusCode::BAD_REQUEST,
                    "Invalid proxy.port (must be integer 0..=65535)",
                );
            }
        },
    };
    let host = match body.get("host") {
        None | Some(Value::Null) => "",
        Some(v) => match v.as_str() {
            Some(s) => s,
            None => return json_err(StatusCode::BAD_REQUEST, "Invalid proxy.host (must be string)"),
        },
    };
    let user = body.get("username").and_then(Value::as_str).unwrap_or("");
    let pass = body.get("password").and_then(Value::as_str).unwrap_or("");
    let check_geoip = body.get("checkGeoip").and_then(Value::as_bool).unwrap_or(true);
    let res = test_proxy_connection_full(scheme_raw, host, port, user, pass, 5, check_geoip).await;
    Json(res).into_response()
}

async fn handle_cdp_json_version(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(snap) = st.runtime.get_running_snapshot(&id) else {
        return json_err(StatusCode::CONFLICT, "Profile is not running");
    };
    let host = host_from_headers(&headers, &st.config);
    let qs = q
        .get("token")
        .filter(|t| !t.is_empty())
        .map(|t| format!("?token={}", percent_encode_rfc5987(t)))
        .unwrap_or_default();
    if snap.automation_protocol == "juggler" {
        let mut data = st
            .runtime
            .cdp_call_browser(&snap, "Browser.getVersion", json!({}))
            .await
            .unwrap_or_else(|_| json!({"product": "Firefox/Junglefox"}));
        data["automationProtocol"] = json!("juggler");
        data["webSocketDebuggerUrl"] = json!(format!("ws://{host}/cdp/{id}{qs}"));
        return Json(data).into_response();
    }
    match st.http.get(format!("{}/json/version", snap.cdp_http_url)).send().await {
        Ok(resp) => match resp.json::<Value>().await {
            Ok(mut data) => {
                data["automationProtocol"] = json!("cdp");
                data["webSocketDebuggerUrl"] = json!(format!("ws://{host}/cdp/{id}{qs}"));
                Json(data).into_response()
            }
            Err(e) => json_err(StatusCode::BAD_GATEWAY, e),
        },
        Err(e) => json_err(StatusCode::BAD_GATEWAY, e),
    }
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
    let Some(snap) = st.runtime.get_running_snapshot(&id) else {
        return json_err(StatusCode::CONFLICT, "Profile is not running");
    };
    let host = host_from_headers(&headers, &st.config);
    let qs = q
        .get("token")
        .filter(|t| !t.is_empty())
        .map(|t| format!("?token={}", percent_encode_rfc5987(t)))
        .unwrap_or_default();
    if snap.automation_protocol == "juggler" {
        return Json(json!([{
            "id": id,
            "type": "browser",
            "title": "Junglefox (Juggler)",
            "url": "",
            "automationProtocol": "juggler",
            "webSocketDebuggerUrl": format!("ws://{host}/cdp/{id}{qs}"),
        }]))
        .into_response();
    }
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
}

async fn handle_cdp_target_ws_proxy(
    State(st): State<Arc<AppState>>,
    AxumPath((id, kind, target_id)): AxumPath<(String, String, String)>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(snap) = st.runtime.get_running_snapshot(&id) else {
        return json_err(StatusCode::CONFLICT, "Profile is not running");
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
    let upstream_url = format!("ws://127.0.0.1:{}/devtools/{kind}/{target_id}", snap.cdp_port);
    ws.max_message_size(64 * 1024 * 1024)
        .on_upgrade(move |socket| proxy_cdp_ws(socket, upstream_url))
}

async fn handle_cdp_ws_proxy(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(snap) = st.runtime.get_running_snapshot(&id) else {
        return json_err(StatusCode::CONFLICT, "Profile is not running");
    };
    let upstream_url = snap.cdp_ws_url.clone();
    ws.max_message_size(64 * 1024 * 1024)
        .on_upgrade(move |socket| proxy_cdp_ws(socket, upstream_url))
}

async fn proxy_cdp_ws(client_ws: WebSocket, upstream_url: String) {
    let mut ws_cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
    ws_cfg.max_message_size = Some(64 * 1024 * 1024);
    ws_cfg.max_frame_size = Some(64 * 1024 * 1024);
    let Ok(Ok((upstream_ws, _))) = tokio::time::timeout(
        Duration::from_secs(5),
        tokio_tungstenite::connect_async_with_config(&upstream_url, Some(ws_cfg), false),
    )
    .await
    else {
        return;
    };
    let (mut c_sink, mut c_stream) = client_ws.split();
    let (mut u_sink, mut u_stream) = upstream_ws.split();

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
            let _ = axum::serve(listener, app).await;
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
            let _ = axum::serve(listener, app).await;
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
