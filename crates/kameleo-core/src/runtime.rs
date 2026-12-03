//! Browser lifecycle runtime, `--kpp/opts` compiler, CDP client, and graceful shutdown.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Result};
use futures_util::{future::join_all, SinkExt, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::process::{Child, Command};
use tokio::sync::oneshot;
use tokio::time::sleep;
use tokio_tungstenite::tungstenite::Message;

use kameleo_proxy::{
    find_free_port, probe_socks5_udp_support, resolve_proxy_geoip, start_native_http_relay,
    start_native_https_relay, start_native_socks5_relay_with_udp, start_native_ssh_socks5_relay,
    start_webrtc_udp_blackhole_relay, ProxyGeoInfo, ProxyTunnelHandle,
};

use crate::config::{EngineConfig, DEFAULT_CHROME_FLAGS};
use crate::cookies::{
    normalize_cookies_for_juggler, purge_session_cookies_offline,
    restore_pending_session_cookies_offline, take_pending_session_cookies_offline,
};
use crate::crypto_ic::{build_intelligent_canvas_dict, xor_crypt};
use crate::fingerprint::{
    build_chromium_brand_lists, build_default_languages, default_speech_voices_for_os,
    infer_webgpu_from_webgl,
};
use crate::kernel_mgr::{
    is_unc_or_device_path, read_kernel_version_from_chrome_exe,
    read_kernel_version_from_firefox_exe,
};
use crate::store::ProfileStore;

pub struct RunningInstance {
    pub profile_id: String,
    pub profile_dir: PathBuf,
    pub child: Child,
    pub cdp_port: u16,
    pub cdp_ws_url: String,
    pub automation_protocol: String,
    pub kernel_path: String,
    pub started_at: f64,
    pub proxy_tunnel: Option<ProxyTunnelHandle>,
    pub webrtc_blackhole_tunnel: Option<ProxyTunnelHandle>,
    pub temp_kpp_dir: Option<PathBuf>,
    pub resolved_geo: Option<ProxyGeoInfo>,
    pub effective_webrtc: Value,
    pub effective_timezone: Option<String>,
    pub emulation_shutdown: Option<oneshot::Sender<()>>,
    #[cfg(windows)]
    #[allow(dead_code)]
    instance_job: Option<KillOnCloseJob>,
}

fn remove_dir_all_retry(dir: &Path) {
    for attempt in 0..8 {
        match fs::remove_dir_all(dir) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => {
                if attempt < 7 {
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }
}

fn to_clean_absolute_dir(dir: &Path) -> PathBuf {
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(dir)
    } else {
        dir.to_path_buf()
    };
    let resolved = abs.canonicalize().unwrap_or(abs);
    #[cfg(windows)]
    {
        let s = resolved.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            if !stripped.to_ascii_uppercase().starts_with("UNC\\") {
                return PathBuf::from(stripped);
            }
        }
    }
    resolved
}

impl Drop for RunningInstance {
    fn drop(&mut self) {
        if let Some(tx) = self.emulation_shutdown.take() {
            let _ = tx.send(());
        }
        #[cfg(windows)]
        {
            drop(self.instance_job.take());
        }
        if let Some(ref dir) = self.temp_kpp_dir {
            remove_dir_all_retry(dir);
        }
    }
}

/// Chroma's C++ `--kpp=` switch reader fails on non-ASCII (e.g., Chinese) Windows paths,
/// and Firefox's Windows Content Sandbox `read_path_whitelist` requires a clean absolute Win32 path
/// without commas or `\\?\` prefixes.
/// When `profile_dir` contains non-ASCII characters or commas, stage `opts`/`ic` in a pure-ASCII
/// directory and clean it up automatically when the browser exits.
fn resolve_ascii_kpp_dir(profile_dir: &Path, profile_id: &str) -> (PathBuf, Option<PathBuf>) {
    let clean_profile_dir = to_clean_absolute_dir(profile_dir);
    let raw = clean_profile_dir.to_string_lossy();
    // Avoid non-ASCII paths (Chroma `--kpp=` limitation) and commas (Firefox `read_path_whitelist` delimiter).
    if raw.is_ascii() && !raw.contains(',') {
        return (clean_profile_dir, None);
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    let td = to_clean_absolute_dir(&std::env::temp_dir());
    let td_s = td.to_string_lossy();
    if td_s.is_ascii() && !td_s.contains(',') {
        candidates.push(td.join("kameleo_kpp").join(profile_id));
    }
    #[cfg(windows)]
    {
        candidates.push(PathBuf::from(r"C:\Users\Public\AppData\KameleoKpp").join(profile_id));
        candidates.push(PathBuf::from(r"C:\ProgramData\KameleoKpp").join(profile_id));
    }
    for dir in candidates {
        let ds = dir.to_string_lossy();
        if ds.is_ascii() && !ds.contains(',') && fs::create_dir_all(&dir).is_ok() {
            let clean = to_clean_absolute_dir(&dir);
            return (clean.clone(), Some(clean));
        }
    }
    (clean_profile_dir, None)
}

impl RunningInstance {
    pub fn cdp_http_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.cdp_port)
    }

    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
}

#[derive(Debug, Clone)]
pub struct RunningStatusSnapshot {
    pub profile_id: String,
    pub cdp_port: u16,
    pub cdp_http_url: String,
    pub cdp_ws_url: String,
    pub automation_protocol: String,
    pub kernel_path: String,
    pub started_at: f64,
    pub resolved_geo: Option<ProxyGeoInfo>,
    pub effective_webrtc: Value,
    pub effective_timezone: Option<String>,
}

pub fn is_valid_proxy_scheme(scheme: &str) -> bool {
    matches!(
        scheme.trim().to_ascii_lowercase().as_str(),
        "none" | "http" | "https" | "socks5" | "ssh"
    )
}

pub fn is_safe_proxy_host(host: &str) -> bool {
    kameleo_proxy::is_valid_host_str(host)
}

fn parse_strict_proxy_port(px: &Value) -> Result<u16> {
    match px.get("port") {
        None | Some(Value::Null) => Ok(0),
        Some(v) => v
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| anyhow!("Invalid proxy port: must be an integer between 0 and 65535")),
    }
}

fn format_host_port(host: &str, port: u64) -> String {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.contains(':') {
        format!("[{h}]:{port}")
    } else {
        format!("{h}:{port}")
    }
}

pub fn is_safe_startup_url(url: &str) -> bool {
    let u = url.trim();
    if u.is_empty() || u.starts_with('-') || u.chars().any(|c| c.is_control()) {
        return false;
    }
    let low = u.to_ascii_lowercase();
    low.starts_with("http://") || low.starts_with("https://") || low == "about:blank"
}

/// Normalize user-entered startup URLs: allows `http://`, `https://`, `about:blank`,
/// and upgrades safe bare domains (e.g. `example.com` or `app.site.io/login`) to `https://...`,
/// while strictly rejecting CLI flags, whitespace, control chars, and dangerous schemes (`file:`, `javascript:`, `chrome:`, `data:`).
pub fn normalize_startup_url(raw: &str) -> Option<String> {
    let u = raw.trim();
    if u.is_empty() || u.starts_with('-') || u.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if is_safe_startup_url(u) {
        return Some(u.to_string());
    }
    if u.contains("://") {
        return None;
    }
    let host_part = u.split(['/', '?', '#']).next().unwrap_or("");
    let host_only = host_part.split(':').next().unwrap_or("");
    if host_only.is_empty() || host_only.starts_with('.') || host_only.ends_with('.') {
        return None;
    }
    // Reject scheme-like prefixes (`javascript:...`, `data:...`, `file:...`, `chrome:...`)
    // where there is a colon whose right-hand side is NOT a numeric port!
    if let Some((_, after_colon)) = host_part.split_once(':') {
        if after_colon.is_empty() || !after_colon.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    if !(host_only.contains('.') || host_only.eq_ignore_ascii_case("localhost")) {
        return None;
    }
    if !host_only
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return None;
    }
    Some(format!("https://{u}"))
}

/// Normalize a user-provided extra Chromium CLI argument to canonical `--flag[=val]` form,
/// fixing single-dash (`-mute-audio` -> `--mute-audio`) and returning `None` if blocked.
pub fn normalize_extra_arg(raw_arg: &str) -> Option<String> {
    let norm = raw_arg.trim();
    if norm.is_empty()
        || norm.starts_with('/')
        || norm.contains("://")
        || norm.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let stripped = norm.trim_start_matches('-');
    if stripped.is_empty() || stripped.starts_with('=') || stripped.starts_with('/') {
        return None;
    }
    let canonical = format!("--{stripped}");
    if is_blocked_extra_arg(&canonical) {
        return None;
    }
    Some(canonical)
}

/// Block RCE command-prefix gadgets, proxy/TLS/sandbox bypasses, arbitrary file-write sinks,
/// and security/isolation-override Chrome flags from untrusted profiles.
pub fn is_blocked_extra_arg(raw_arg: &str) -> bool {
    let norm = raw_arg.trim();
    if norm.is_empty() || norm.chars().any(|c| c.is_control()) {
        return true;
    }
    let stripped = norm.trim_start_matches('-');
    if stripped.is_empty() {
        return true;
    }
    let canonical = format!("--{}", stripped.to_ascii_lowercase());
    let name = canonical.split('=').next().unwrap_or("");
    matches!(
        name,
        "--user-agent"
            | "--gpu-launcher"
            | "--renderer-cmd-prefix"
            | "--utility-cmd-prefix"
            | "--nacl-loader-cmd-prefix"
            | "--plugin-launcher"
            | "--ppapi-plugin-launcher"
            | "--browser-subprocess-path"
            | "--no-sandbox"
            | "--no-sandbox-and-elevated"
            | "--disable-sandbox"
            | "--disable-gpu-sandbox"
            | "--disable-seccomp-sandbox"
            | "--disable-seccomp-filter-sandbox"
            | "--disable-namespace-sandbox"
            | "--disable-setuid-sandbox"
            | "--single-process"
            | "--no-zygote"
            | "--in-process-gpu"
            | "--disable-web-security"
            | "--disable-same-origin-policy"
            | "--disable-site-isolation-trials"
            | "--disable-site-isolation-for-policy"
            | "--allow-file-access-from-files"
            | "--allow-universal-access-from-files"
            | "--allow-running-insecure-content"
            | "--allow-insecure-localhost"
            | "--unsafely-treat-insecure-origin-as-secure"
            | "--reduce-security-for-testing"
            | "--ignore-certificate-errors"
            | "--ignore-certificate-errors-spki-list"
            | "--ignore-urlfetcher-cert-requests"
            | "--explicitly-allowed-ports"
            | "--auth-server-allowlist"
            | "--auth-server-whitelist"
            | "--auth-negotiate-delegate-allowlist"
            | "--auth-negotiate-delegate-whitelist"
            | "--remote-allow-origins"
            | "--remote-debugging-port"
            | "--remote-debugging-address"
            | "--remote-debugging-pipe"
            | "--remote-debugging-io-pipes"
            | "--user-data-dir"
            | "--profile-directory"
            | "--homedir"
            | "--kpp"
            | "--lang"
            | "--proxy-server"
            | "--proxy-pac-url"
            | "--proxy-bypass-list"
            | "--no-proxy-server"
            | "--proxy-auto-detect"
            | "--host-resolver-rules"
            | "--host-rules"
            | "--crash-server-url"
            | "--variations-server-url"
            | "--enable-quic"
            | "--origin-to-force-quic-on"
            | "--force-webrtc-ip-handling-policy"
            | "--enforce-webrtc-ip-permission-check"
            | "--webrtc-ip-handling-policy"
            | "--disable-features"
            | "--enable-features"
            | "--disable-blink-features"
            | "--enable-blink-features"
            | "--force-fieldtrials"
            | "--force-fieldtrial-params"
            | "--flag-switches-begin"
            | "--flag-switches-end"
            | "--load-extension"
            | "--disable-extensions-except"
            | "--extensions-on-chrome-urls"
            | "--extensions-install-verification"
            | "--allowlisted-extension-id"
            | "--whitelisted-extension-id"
            | "--load-and-launch-app"
            | "--app"
            | "--app-id"
            | "--js-flags"
            | "--ppapi-flash-path"
            | "--register-pepper-plugins"
            | "--custom-devtools-frontend"
            | "--devtools-flags"
            | "--use-file-for-fake-video-capture"
            | "--use-file-for-fake-audio-capture"
            | "--ssl-key-log-file"
            | "--log-net-log"
            | "--trace-startup-file"
            | "--trace-shutdown-file"
            | "--trace-config-file"
            | "--trace-to-file"
            | "--log-file"
            | "--enable-logging"
            | "--v"
            | "--vmodule"
            | "--dump-dom"
            | "--screenshot"
            | "--print-to-pdf"
            | "--crash-dumps-dir"
            | "--disk-cache-dir"
            | "--media-cache-dir"
            | "--wait-for-debugger"
            | "--gpu-startup-dialog"
            | "--renderer-startup-dialog"
            | "--auto-open-devtools-for-tabs"
            | "--enable-automation"
    )
}

/// Validate a local extension directory path (rejects UNC/SMB paths, device paths, flags, and `..` traversal)
/// BEFORE touching the filesystem with `.exists()`.
fn is_safe_local_extension_path(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') || s.chars().any(|c| c.is_control()) {
        return false;
    }
    let p = Path::new(s);
    if is_unc_or_device_path(p) {
        return false;
    }
    for comp in p.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return false;
        }
    }
    true
}

fn is_blocked_pref_path(full_path: &str) -> bool {
    let low = full_path.trim().to_ascii_lowercase();
    let root = low.split('.').next().unwrap_or("");
    matches!(
        root,
        "download"
            | "savefile"
            | "extensions"
            | "extension"
            | "external_extensions"
            | "proxy"
            | "pac_https_url_stripping_enabled"
            | "dns_over_https"
            | "webrtc"
            | "safebrowsing"
            | "credentials_enable_service"
            | "credentials_enable_autosignin"
            | "net"
            | "ssl"
            | "tls"
            | "devtools"
            | "policy"
            | "managed_default_content_settings"
            | "protocol_handler"
            | "custom_handlers"
            | "session"
            | "homepage"
            | "homepage_is_newtabpage"
            | "signin"
            | "sync"
            | "gcm"
            | "component_updater"
            | "plugins"
            | "default_apps"
            | "hardware_acceleration_mode"
    ) || low.starts_with("profile.default_content_setting")
        || low.starts_with("profile.content_settings")
        || low.starts_with("profile.password_manager")
        || low.starts_with("profile.managed_default_content_settings")
        || low.starts_with("browser.enabled_labs_experiments")
        || low.starts_with("browser.check_default_browser")
}

/// Recursively insert sanitized custom Chromium preferences while blocking security-sensitive
/// top-level AND nested paths (downloads, extensions, proxy, webrtc, safebrowsing, protocol
/// handlers, session startup URLs, labs experiments, content settings, password manager).
fn insert_sanitized_custom_prefs(
    cur: &mut serde_json::Map<String, Value>,
    cp: &serde_json::Map<String, Value>,
) {
    insert_sanitized_custom_prefs_at(cur, cp, "");
}

fn insert_sanitized_custom_prefs_at(
    cur: &mut serde_json::Map<String, Value>,
    cp: &serde_json::Map<String, Value>,
    prefix: &str,
) {
    for (k, v) in cp {
        let seg = k.trim();
        if seg.is_empty() {
            continue;
        }
        let full_path = if prefix.is_empty() {
            seg.to_string()
        } else {
            format!("{prefix}.{seg}")
        };
        if is_blocked_pref_path(&full_path) {
            continue;
        }
        if let Some(sub) = v.as_object() {
            let mut sanitized_sub = serde_json::Map::new();
            if let Some(existing_sub) = cur.get(seg).and_then(Value::as_object) {
                sanitized_sub = existing_sub.clone();
            }
            let before_len = sanitized_sub.len();
            let mut filtered_incoming = serde_json::Map::new();
            insert_sanitized_custom_prefs_at(&mut filtered_incoming, sub, &full_path);
            if filtered_incoming.is_empty() && before_len == 0 {
                continue;
            }
            for (fk, fv) in filtered_incoming {
                sanitized_sub.insert(fk, fv);
            }
            if !sanitized_sub.is_empty() {
                cur.insert(seg.to_string(), Value::Object(sanitized_sub));
            }
        } else {
            cur.insert(seg.to_string(), v.clone());
        }
    }
}

/// Read a boolean additional option from `browserSettings.additionalOptions`
/// supporting both official Kameleo array format `[{"key": "kameleo:...", "value": true}]`
/// and plain JSON object format `{"kameleo:...": true}`.
pub fn get_additional_bool_option(bs: &Value, key: &str) -> Option<bool> {
    let opts = bs.get("additionalOptions")?;
    if let Some(arr) = opts.as_array() {
        for item in arr {
            let k = item.get("key").and_then(Value::as_str).unwrap_or("");
            if k.eq_ignore_ascii_case(key) {
                if let Some(b) = item.get("value").and_then(Value::as_bool) {
                    return Some(b);
                }
                if let Some(s) = item.get("value").and_then(Value::as_str) {
                    if s.eq_ignore_ascii_case("true") || s == "1" {
                        return Some(true);
                    }
                    if s.eq_ignore_ascii_case("false") || s == "0" {
                        return Some(false);
                    }
                }
            }
        }
    } else if let Some(map) = opts.as_object() {
        for (k, v) in map {
            if k.eq_ignore_ascii_case(key) {
                if let Some(b) = v.as_bool() {
                    return Some(b);
                }
            }
        }
    }
    None
}

fn format_dpr(dpr: f64) -> String {
    if !dpr.is_finite() || dpr <= 0.0 {
        return "1".to_string();
    }
    if (dpr - dpr.round()).abs() < 1e-6 {
        format!("{}", dpr.round() as i64)
    } else {
        format!("{dpr}")
    }
}

pub fn build_opts_and_flags(
    prof: &Value,
    config: &EngineConfig,
    local_socks_port: Option<u16>,
    cdp_port: u16,
    chrome_exe: &Path,
    profile_dir: &Path,
    kpp_dir: &Path,
    resolved_geo: Option<&ProxyGeoInfo>,
) -> (Value, Option<HashMap<String, String>>, Vec<String>) {
    build_opts_and_flags_with_udp(
        prof,
        config,
        local_socks_port,
        cdp_port,
        chrome_exe,
        profile_dir,
        kpp_dir,
        resolved_geo,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_opts_and_flags_with_udp(
    prof: &Value,
    config: &EngineConfig,
    local_socks_port: Option<u16>,
    cdp_port: u16,
    chrome_exe: &Path,
    profile_dir: &Path,
    kpp_dir: &Path,
    resolved_geo: Option<&ProxyGeoInfo>,
    upstream_socks5_udp_ok: bool,
) -> (Value, Option<HashMap<String, String>>, Vec<String>) {
    build_opts_and_flags_with_webrtc(
        prof,
        config,
        local_socks_port,
        None,
        cdp_port,
        chrome_exe,
        profile_dir,
        kpp_dir,
        resolved_geo,
        upstream_socks5_udp_ok,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_opts_and_flags_with_webrtc(
    prof: &Value,
    config: &EngineConfig,
    local_socks_port: Option<u16>,
    webrtc_udp_sink_port: Option<u16>,
    cdp_port: u16,
    chrome_exe: &Path,
    profile_dir: &Path,
    kpp_dir: &Path,
    resolved_geo: Option<&ProxyGeoInfo>,
    upstream_socks5_udp_ok: bool,
) -> (Value, Option<HashMap<String, String>>, Vec<String>) {
    let fp = &prof["fingerprint"];
    let sp = &prof["spoofing"];
    let px = &prof["proxy"];
    let bs = &prof["browserSettings"];

    let os_family = fp
        .pointer("/os/family")
        .and_then(Value::as_str)
        .unwrap_or("windows")
        .to_ascii_lowercase();
    let browser_product = fp
        .pointer("/browser/product")
        .and_then(Value::as_str)
        .unwrap_or("chrome")
        .to_ascii_lowercase();
    let device_type = fp
        .pointer("/device/type")
        .and_then(Value::as_str)
        .unwrap_or("desktop")
        .to_ascii_lowercase();
    let raw_platform = fp
        .pointer("/os/platform")
        .and_then(Value::as_str)
        .unwrap_or("Win32");
    // Auto-heal legacy typo `"Linux armv81"` -> `"Linux armv8l"` for previously saved Android profiles
    let platform_str = if raw_platform == "Linux armv81" {
        "Linux armv8l"
    } else {
        raw_platform
    };

    let raw_sp_lang = sp.get("language").and_then(Value::as_str).unwrap_or("").trim();
    let language: String = if raw_sp_lang.eq_ignore_ascii_case("automatic") {
        resolved_geo
            .map(|g| g.language.clone())
            .or_else(|| fp.get("language").and_then(Value::as_str).map(String::from))
            .unwrap_or_else(|| "en-US".into())
    } else if !raw_sp_lang.is_empty() {
        raw_sp_lang.to_string()
    } else {
        fp.get("language")
            .and_then(Value::as_str)
            .unwrap_or("en-US")
            .to_string()
    };
    let default_langs = build_default_languages(&language);
    let languages: String = if raw_sp_lang.eq_ignore_ascii_case("automatic") {
        resolved_geo
            .map(|g| g.languages.clone())
            .unwrap_or_else(|| default_langs.clone())
    } else if !raw_sp_lang.is_empty() {
        // When an explicit manual language is configured, only keep `sp.languages` if non-empty
        // AND its leading language tag matches `language` EXACTLY (prevents stale `"en-US,en"`
        // from overriding `"en-GB"` or `"fr"`!).
        sp.get("languages")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .filter(|s| {
                let first = s.split(',').next().unwrap_or("").trim();
                first.eq_ignore_ascii_case(&language)
            })
            .map(String::from)
            .unwrap_or(default_langs)
    } else {
        sp.get("languages")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| fp.get("languages").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()))
            .map(String::from)
            .unwrap_or(default_langs)
    };

    let tz_mode = sp
        .pointer("/timezone/mode")
        .and_then(Value::as_str)
        .unwrap_or("manual")
        .to_ascii_lowercase();
    let tz_val: Option<String> = match tz_mode.as_str() {
        "off" => None,
        "automatic" => resolved_geo
            .map(|g| g.timezone.clone())
            .or_else(|| {
                sp.pointer("/timezone/value")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
            })
            .or_else(|| fp.get("timezone").and_then(Value::as_str).map(String::from))
            .or_else(|| Some("America/New_York".into())),
        _ => sp
            .pointer("/timezone/value")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| fp.get("timezone").and_then(Value::as_str))
            .map(String::from)
            .or_else(|| Some("America/New_York".into())),
    };

    let scr_fp = &fp["screen"];
    let scr_sp = &sp["screen"];
    let scr_mode = scr_sp
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("automatic")
        .to_ascii_lowercase();
    let scr_off = scr_mode == "off";
    let (s_w, s_h, s_aw, s_ah, s_cd, dpr) = if scr_mode == "manual" {
        let w = scr_sp.get("width").and_then(Value::as_u64).or_else(|| scr_fp.get("width").and_then(Value::as_u64)).unwrap_or(1920);
        let h = scr_sp.get("height").and_then(Value::as_u64).or_else(|| scr_fp.get("height").and_then(Value::as_u64)).unwrap_or(1080);
        let aw = scr_sp.get("availWidth").and_then(Value::as_u64).unwrap_or(w);
        let ah = scr_sp.get("availHeight").and_then(Value::as_u64).unwrap_or(if device_type == "mobile" { h } else { h.saturating_sub(40).max(400) });
        let cd = scr_sp.get("colorDepth").and_then(Value::as_u64).or_else(|| scr_fp.get("colorDepth").and_then(Value::as_u64)).unwrap_or(24);
        let dpr = scr_sp.get("devicePixelRatio").and_then(Value::as_f64).or_else(|| scr_fp.get("devicePixelRatio").and_then(Value::as_f64)).unwrap_or(1.0);
        (w, h, aw, ah, cd, dpr)
    } else {
        let w = scr_fp.get("width").and_then(Value::as_u64).unwrap_or(1920);
        let h = scr_fp.get("height").and_then(Value::as_u64).unwrap_or(1080);
        let aw = scr_fp.get("availWidth").and_then(Value::as_u64).unwrap_or(w);
        let ah = scr_fp.get("availHeight").and_then(Value::as_u64).unwrap_or(if device_type == "mobile" { h } else { h.saturating_sub(40).max(400) });
        let cd = scr_fp.get("colorDepth").and_then(Value::as_u64).unwrap_or(24);
        let dpr = scr_fp.get("devicePixelRatio").and_then(Value::as_f64).unwrap_or(1.0);
        (w, h, aw, ah, cd, dpr)
    };
    let is_ext = scr_fp.get("isExtended").and_then(Value::as_bool).unwrap_or(false);
    let is_safari = browser_product == "safari";
    let has_screen_details = !is_safari
        && scr_fp
            .get("hasScreenDetails")
            .and_then(Value::as_bool)
            .unwrap_or(true)
        && !scr_off;

    let hw_val: Option<u64> = if sp.pointer("/hardwareConcurrency/mode").and_then(Value::as_str) == Some("off") {
        None
    } else {
        Some(
            sp.pointer("/hardwareConcurrency/value")
                .and_then(Value::as_u64)
                .or_else(|| fp.get("hardwareConcurrency").and_then(Value::as_u64))
                .unwrap_or(8),
        )
    };
    let mem_val: Option<f64> = if is_safari
        || sp.pointer("/deviceMemory/mode").and_then(Value::as_str) == Some("off")
    {
        None
    } else {
        let raw = sp
            .pointer("/deviceMemory/value")
            .and_then(Value::as_f64)
            .or_else(|| fp.get("deviceMemory").and_then(Value::as_f64))
            .unwrap_or(8.0);
        // Clamp to Chromium W3C Device Memory valid set {0.25, 0.5, 1, 2, 4, 8} (never leak 16/32!)
        let clamped = if raw <= 0.25 {
            0.25
        } else if raw <= 0.5 {
            0.5
        } else if raw <= 1.0 {
            1.0
        } else if raw <= 2.0 {
            2.0
        } else if raw <= 4.0 {
            4.0
        } else {
            8.0
        };
        Some(clamped)
    };
    let touch_val: Option<u64> = if sp.pointer("/maxTouchPoints/mode").and_then(Value::as_str) == Some("off") {
        None
    } else {
        Some(
            sp.pointer("/maxTouchPoints/value")
                .and_then(Value::as_u64)
                .or_else(|| fp.get("maxTouchPoints").and_then(Value::as_u64))
                .unwrap_or(0),
        )
    };

    let canvas_mode = sp.get("canvas").and_then(Value::as_str).unwrap_or("intelligent").to_ascii_lowercase();
    let webgl_mode = sp.get("webgl").and_then(Value::as_str).unwrap_or("off").to_ascii_lowercase();
    let wmeta_mode = sp.pointer("/webglMeta/mode").and_then(Value::as_str).unwrap_or("automatic");
    let (gl_vendor, gl_renderer) = match wmeta_mode {
        "manual" => (
            sp.pointer("/webglMeta/vendor").and_then(Value::as_str).or_else(|| fp.pointer("/webglMeta/vendor").and_then(Value::as_str)).unwrap_or(""),
            sp.pointer("/webglMeta/renderer").and_then(Value::as_str).or_else(|| fp.pointer("/webglMeta/renderer").and_then(Value::as_str)).unwrap_or(""),
        ),
        "off" => ("", ""),
        _ => (
            fp.pointer("/webglMeta/vendor").and_then(Value::as_str).unwrap_or(""),
            fp.pointer("/webglMeta/renderer").and_then(Value::as_str).unwrap_or(""),
        ),
    };

    let mut webgl_val = Value::Null;
    let mut webgl2_val = Value::Null;
    if webgl_mode != "block" && (!gl_vendor.is_empty() || !gl_renderer.is_empty()) {
        // Real Chromium ALWAYS reports gl.VENDOR (7936)="WebKit" and gl.RENDERER (7937)="WebKit WebGL",
        // while UNMASKED_VENDOR_WEBGL (37445) & UNMASKED_RENDERER_WEBGL (37446) carry the spoofed GPU!
        let mut m = serde_json::Map::new();
        m.insert("7936".into(), json!("WebKit"));
        m.insert("7937".into(), json!("WebKit WebGL"));
        if !gl_vendor.is_empty() {
            m.insert("37445".into(), json!(gl_vendor));
        }
        if !gl_renderer.is_empty() {
            m.insert("37446".into(), json!(gl_renderer));
        }
        webgl_val = Value::Object(m.clone());
        webgl2_val = Value::Object(m);
    }

    let ic_dict = if canvas_mode == "intelligent" && config.has_cdb() {
        Some(build_intelligent_canvas_dict(
            config.c_db_path.as_deref(),
            prof["id"].as_str().unwrap_or(""),
            &os_family,
            &browser_product,
            gl_vendor,
            gl_renderer,
        ))
    } else {
        None
    };

    let wgpu_block = sp.pointer("/webgpu/block").and_then(Value::as_bool).unwrap_or(false)
        || sp.pointer("/webgpu/mode").and_then(Value::as_str) == Some("block");
    let webgpu_info = if wgpu_block {
        json!({"block": true, "vendor": "", "architecture": "", "device": "", "description": ""})
    } else if wmeta_mode == "off" {
        Value::Null
    } else if !gl_vendor.is_empty() || !gl_renderer.is_empty() {
        infer_webgpu_from_webgl(gl_vendor, gl_renderer)
    } else {
        fp.get("webGPUAdapterInfo").cloned().unwrap_or(Value::Null)
    };

    let raw_px_scheme = px.get("scheme").and_then(Value::as_str).unwrap_or("none").trim().to_ascii_lowercase();
    let px_scheme = if is_valid_proxy_scheme(&raw_px_scheme) {
        raw_px_scheme
    } else {
        "none".to_string()
    };
    let px_host = px.get("host").and_then(Value::as_str).unwrap_or("").trim();
    let px_port = px
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(0) as u64;
    let px_user = px.get("username").and_then(Value::as_str).unwrap_or("");
    let px_pass = px.get("password").and_then(Value::as_str).unwrap_or("");
    let has_proxy = px_scheme != "none" && !px_host.is_empty() && px_port > 0 && is_safe_proxy_host(px_host);
    let webrtc_socks5_udp_cfg = px.get("webrtcSocks5Udp").and_then(Value::as_bool).unwrap_or(true);
    let can_use_socks5_udp =
        has_proxy && px_scheme == "socks5" && webrtc_socks5_udp_cfg && upstream_socks5_udp_ok;

    let wr_mode = sp
        .pointer("/webrtc/mode")
        .and_then(Value::as_str)
        .unwrap_or("automatic")
        .to_ascii_lowercase();
    let wr_ip = sp
        .pointer("/webrtc/publicIp")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    // Anti-leak iron rule: in `automatic` mode with a proxy configured, rewrite WebRTC public IP to
    // the resolved proxy exit IP; if GeoIP is unreachable, FAIL-CLOSED to "block" so real ISP IP never leaks!
    let wr_opt: Value = match wr_mode.as_str() {
        "block" => json!("block"),
        "off" => Value::Null,
        "manual" => {
            if !wr_ip.is_empty() {
                json!(wr_ip)
            } else if has_proxy {
                json!("block")
            } else {
                Value::Null
            }
        }
        _ => {
            if !wr_ip.is_empty() {
                json!(wr_ip)
            } else if has_proxy {
                if let Some(geo) = resolved_geo {
                    json!(geo.ip)
                } else {
                    json!("block")
                }
            } else {
                Value::Null
            }
        }
    };

    let wr_is_block = wr_opt.as_str() == Some("block");
    let wr_is_spoofed_ip = wr_opt.as_str().is_some() && !wr_is_block;
    let blackhole_udp_port = if has_proxy && wr_is_spoofed_ip && !can_use_socks5_udp {
        webrtc_udp_sink_port.or(local_socks_port)
    } else {
        None
    };
    let effective_socks5_udp_enabled = can_use_socks5_udp || blackhole_udp_port.is_some();
    let disable_non_proxied_udp =
        has_proxy && wr_mode != "off" && !can_use_socks5_udp && blackhole_udp_port.is_none();

    let mut proxy_auth = Value::Null;
    let mut socks5_proxy = Value::Null;
    if (px_scheme == "http" || px_scheme == "https") && !px_user.is_empty() && local_socks_port.is_none() {
        // Only pass credentials in `--kpp/opts` when Chrome connects directly without our local Rust relay
        proxy_auth = json!({"username": px_user, "password": px_pass});
    }
    if let Some(bp) = blackhole_udp_port {
        // Route Chroma's WebRTC UDP socket through our local loopback SOCKS5 UDP blackhole sink:
        // traps 100% of IPv4/IPv6/DNS UDP STUN packets locally (`0` direct host UDP leak) while
        // preserving Chroma's rewritten proxy exit IP in SDP.
        socks5_proxy = json!({"scheme": "socks5", "host": "127.0.0.1", "port": bp});
    } else if px_scheme == "socks5" || px_scheme == "ssh" {
        if let Some(lp) = local_socks_port {
            socks5_proxy = json!({"scheme": "socks5", "host": "127.0.0.1", "port": lp});
        } else if px_scheme == "socks5" && !px_host.is_empty() && px_port > 0 {
            let clean_px_host = px_host.trim().trim_start_matches('[').trim_end_matches(']');
            socks5_proxy = json!({"scheme": "socks5", "host": clean_px_host, "port": px_port});
            if !px_user.is_empty() {
                proxy_auth = json!({"username": px_user, "password": px_pass});
            }
        }
    }

    let audio_mode = sp
        .get("audio")
        .and_then(Value::as_str)
        .unwrap_or("noise")
        .to_ascii_lowercase();
    let fonts_val = if sp.get("fonts").and_then(Value::as_str).unwrap_or("automatic").eq_ignore_ascii_case("off") {
        Value::Null
    } else {
        fp.get("fonts").cloned().unwrap_or(Value::Null)
    };
    // Dynamically match SpeechSynthesis voices to the effective (os_family, language) unless the
    // user explicitly supplied custom `spoofing.speechVoices` differing from the initial fp snapshot.
    let sp_voices_opt = sp
        .get("speechVoices")
        .filter(|v| v.as_array().map(|a| !a.is_empty()).unwrap_or(false));
    let fp_voices_opt = fp.get("speechSynthesisVoice");
    let custom_voices = sp_voices_opt.filter(|sv| fp_voices_opt != Some(*sv));
    let voices = custom_voices
        .cloned()
        .unwrap_or_else(|| default_speech_voices_for_os(&os_family, &language));
    let nav_fp = fp.get("navigator");
    let battery_val = !is_safari
        && nav_fp.and_then(|n| n.get("hasGetBattery")).and_then(Value::as_bool).unwrap_or(true)
        && sp.get("battery").and_then(Value::as_bool).unwrap_or(true);
    let bluetooth_val = !is_safari
        && nav_fp.and_then(|n| n.get("bluetooth")).and_then(Value::as_str) != Some("no-api")
        && sp.get("bluetooth").and_then(Value::as_bool).unwrap_or(true);
    let net_info_val = !is_safari
        && nav_fp.and_then(|n| n.get("hasConnection")).and_then(Value::as_bool).unwrap_or(true)
        && sp.get("networkInformation").and_then(Value::as_bool).unwrap_or(true);
    let device_posture_val = !is_safari
        && nav_fp.and_then(|n| n.get("devicePosture")).and_then(Value::as_bool).unwrap_or(true)
        && sp.get("devicePosture").and_then(Value::as_bool).unwrap_or(true);

    // Dynamically align `userAgent.metadata` minor/major version & GREASE brand with the ACTUAL launched chrome.exe
    // manifest so profiles upgraded from Chroma 156 -> 158 (or minor `.48` vs `.36`) NEVER leak version drift!
    let mut ua_obj = fp.get("userAgent").cloned().unwrap_or(json!({}));
    let actual_chrome_ver = read_kernel_version_from_chrome_exe(chrome_exe);
    let actual_chrome_major = actual_chrome_ver.as_ref().map(|(m, _)| *m).unwrap_or(158);
    let pinned_kernel = bs
        .get("kernelId")
        .and_then(Value::as_str)
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if !is_safari {
        if let Some((actual_major, ref actual_full)) = actual_chrome_ver {
            let cur_full = ua_obj
                .pointer("/metadata/fullVersion")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let cur_major: Option<u32> = cur_full
                .split('.')
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .or_else(|| fp.pointer("/browser/major").and_then(Value::as_u64).map(|v| v as u32));
            let same_major = cur_major == Some(actual_major);
            // Align whenever minor differs within same major, OR whenever profile uses auto-latest kernel
            // across a Chroma major upgrade (e.g. saved on 156, now launched on Chroma 158).
            if cur_full.is_empty() || (cur_full != *actual_full && (same_major || !pinned_kernel)) {
                let (b_short, b_full) =
                    build_chromium_brand_lists(actual_major, actual_full, &browser_product);
                if let Some(meta) = ua_obj.pointer_mut("/metadata").and_then(Value::as_object_mut) {
                    meta.insert("fullVersion".into(), json!(actual_full));
                    meta.insert("brandVersionList".into(), b_short);
                    meta.insert("brandFullVersionList".into(), b_full);
                }
                if let Some(full_s) = ua_obj.get("full").and_then(Value::as_str).map(String::from) {
                    let mut updated_full = if !cur_full.is_empty() {
                        full_s.replace(&cur_full, actual_full)
                    } else {
                        full_s
                    };
                    if let Some(om) = cur_major.filter(|&m| m != actual_major) {
                        updated_full = updated_full
                            .replace(&format!("Chrome/{om}.0.0.0"), &format!("Chrome/{actual_major}.0.0.0"))
                            .replace(&format!("Edg/{om}.0.0.0"), &format!("Edg/{actual_major}.0.0.0"))
                            .replace(&format!("EdgA/{om}.0.0.0"), &format!("EdgA/{actual_major}.0.0.0"));
                    }
                    ua_obj["full"] = json!(updated_full);
                }
                if let Some(red_s) = ua_obj.get("reduced").and_then(Value::as_str).map(String::from) {
                    let mut updated_red = if !cur_full.is_empty() {
                        red_s.replace(&cur_full, actual_full)
                    } else {
                        red_s
                    };
                    if let Some(om) = cur_major.filter(|&m| m != actual_major) {
                        updated_red = updated_red
                            .replace(&format!("Chrome/{om}.0.0.0"), &format!("Chrome/{actual_major}.0.0.0"))
                            .replace(&format!("Edg/{om}.0.0.0"), &format!("Edg/{actual_major}.0.0.0"))
                            .replace(&format!("EdgA/{om}.0.0.0"), &format!("EdgA/{actual_major}.0.0.0"));
                    }
                    ua_obj["reduced"] = json!(updated_red);
                }
            }
        }
    } else if let Some(obj) = ua_obj.as_object_mut() {
        obj.insert("metadata".into(), Value::Null);
    }
    let has_ua_metadata = ua_obj.get("metadata").map(|v| !v.is_null()).unwrap_or(false);
    let ua_ch_val = !is_safari
        && has_ua_metadata
        && sp.get("userAgentClientHints").and_then(Value::as_bool).unwrap_or(true);
    let quic_socks5_udp_cfg = get_additional_bool_option(bs, "kameleo:quicSocks5Udp")
        .or_else(|| px.get("quicSocks5Udp").and_then(Value::as_bool))
        .unwrap_or(true);
    // Chroma 158+ HTTP/3 QUIC over SOCKS5 UDP truth table:
    // ONLY enable when upstream SOCKS5 supports UDP, no WebRTC UDP blackhole is active,
    // user enabled QUIC over SOCKS5 UDP, and kernel >= 158. Otherwise force `--disable-quic`!
    let can_use_quic_socks5_udp = has_proxy
        && px_scheme == "socks5"
        && upstream_socks5_udp_ok
        && quic_socks5_udp_cfg
        && blackhole_udp_port.is_none()
        && actual_chrome_major >= 158;
    // Keep macOS `userAgent.metadata.architecture` coherent with manual/automatic `webglMeta` (Apple Silicon <-> Intel)
    if os_family == "macos" && wmeta_mode != "off" && !gl_renderer.is_empty() {
        let r_low = gl_renderer.to_ascii_lowercase();
        let synced_arch = if r_low.contains("apple m")
            || r_low.contains("apple gpu")
            || r_low.contains("apple silicon")
        {
            "arm"
        } else {
            "x86"
        };
        if let Some(meta) = ua_obj.pointer_mut("/metadata").and_then(Value::as_object_mut) {
            meta.insert("architecture".into(), json!(synced_arch));
        }
    }

    let screen_opt = if scr_off {
        Value::Null
    } else {
        json!({
            "width": s_w,
            "height": s_h,
            "availWidth": s_aw,
            "availHeight": s_ah,
            "colorDepth": s_cd,
            "isExtended": is_ext,
        })
    };

    let opts = json!({
        "osFamily": os_family,
        "browserProduct": browser_product,
        "profileId": prof["id"],
        "profileName": prof["name"],
        "language": language,
        "languages": languages,
        "platform": platform_str,
        "timezone": tz_val,
        "hardwareConcurrency": hw_val,
        "deviceMemory": mem_val,
        "maxTouchPoints": touch_val,
        "screen": screen_opt,
        "userAgent": ua_obj,
        "intelligentCanvas": canvas_mode == "intelligent",
        "canvasNoise": canvas_mode == "noise" || canvas_mode == "intelligent",
        "webglNoise": webgl_mode == "noise",
        "webgl": webgl_val,
        "webgl2": webgl2_val,
        "webGPUAdapterInfo": webgpu_info,
        "audioNoise": audio_mode == "noise",
        "webRtc": wr_opt,
        "localNetworkAccessChecksWebRTC": sp.get("localNetworkAccessChecksWebRTC").and_then(Value::as_str).unwrap_or("Forced"),
        "webRtcSocks5UdpEnabled": effective_socks5_udp_enabled,
        "quicSocks5UdpEnabled": can_use_quic_socks5_udp,
        "proxyAuth": proxy_auth,
        "socks5Proxy": socks5_proxy,
        "mediaDevices": sp.get("mediaDevices").cloned().unwrap_or_else(|| json!({"audioIn": 1, "audioOut": 1, "videoIn": 1})),
        "speechSynthesisVoice": voices,
        "fonts": fonts_val,
        "bluetooth": bluetooth_val,
        "battery": battery_val,
        "forceOpenShadowRoot": sp.get("forceOpenShadowRoot").and_then(Value::as_bool).unwrap_or(false),
        "enableInstrumentation": false,
        "enableInstrumentationPush": false,
    });

    // Build CLI args (strictly NO --user-agent and NO KameleoExtension.crx!)
    let user_data_dir = profile_dir.join("browser");
    let mut args: Vec<String> = DEFAULT_CHROME_FLAGS.iter().map(|s| s.to_string()).collect();
    args.push(format!("--remote-debugging-port={cdp_port}"));
    args.push(format!("--user-data-dir={}", user_data_dir.to_string_lossy()));
    args.push(format!("--kpp={}", kpp_dir.to_string_lossy()));
    args.push(format!("--lang={language}"));
    if !scr_off {
        args.push(format!("--window-size={s_w},{s_h}"));
        // Always pin `--force-device-scale-factor` (including `1`) so host 125%/150% DPI never leaks!
        args.push(format!("--force-device-scale-factor={}", format_dpr(dpr)));
    }
    if bs.get("headless").and_then(Value::as_bool).unwrap_or(false) {
        args.push("--headless=new".into());
    }
    if canvas_mode == "block" {
        args.push("--disable-reading-from-canvas".into());
    }
    if webgl_mode == "block" {
        args.push("--disable-3d-apis".into());
    }
    if audio_mode == "block" {
        args.push("--mute-audio".into());
    }

    let mut disabled_features = Vec::new();
    if mem_val.is_none() {
        disabled_features.push("KameleoDeviceMemory");
    }
    // Only disable `KameleoWebGPU` when WebGPU is explicitly blocked (`webglMeta=off` keeps real `navigator.gpu`!)
    if wgpu_block {
        disabled_features.push("KameleoWebGPU");
    }
    if !has_screen_details {
        disabled_features.push("KameleoScreenDetails");
    }
    if !battery_val {
        disabled_features.push("KameleoBattery");
    }
    if !bluetooth_val {
        disabled_features.push("WebBluetooth");
    }
    if !net_info_val {
        disabled_features.push("KameleoNetworkInformation");
    }
    if !ua_ch_val {
        disabled_features.push("KameleoUserAgentClientHint");
    }
    if !device_posture_val {
        disabled_features.push("DevicePosture");
    }
    if !disabled_features.is_empty() {
        args.push(format!("--disable-features={}", disabled_features.join(",")));
    }

    if let Some(lp) = local_socks_port {
        args.push(format!("--proxy-server=socks5://127.0.0.1:{lp}"));
        // Hard DNS-leak lock + disable HTTP/3 QUIC UDP bypass unless Chroma 158+ QUIC-over-SOCKS5-UDP is active
        args.push("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into());
        if !can_use_quic_socks5_udp {
            args.push("--disable-quic".into());
        }
    } else if has_proxy && is_safe_proxy_host(px_host) {
        let hp = format_host_port(px_host, px_port);
        let clean_host = px_host.trim().trim_start_matches('[').trim_end_matches(']');
        args.push(format!("--proxy-server={px_scheme}://{hp}"));
        args.push(format!(
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE {clean_host}"
        ));
        if !can_use_quic_socks5_udp {
            args.push("--disable-quic".into());
        }
    }
    // Block direct non-proxied UDP STUN leaks when WebRTC is blocked or no local UDP blackhole sink
    // is available (when a local loopback SOCKS5 UDP blackhole sink IS active, Chroma traps 100% of
    // UDP STUN locally while keeping the rewritten proxy exit IP intact in SDP).
    if disable_non_proxied_udp {
        args.push("--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into());
    }

    if let Some(exts) = bs.get("extensions").and_then(Value::as_array) {
        for ext in exts.iter().filter_map(Value::as_str) {
            let trimmed = ext.trim();
            if is_safe_local_extension_path(trimmed) && Path::new(trimmed).exists() {
                args.push(format!("--load-extension={trimmed}"));
            }
        }
    }
    if let Some(extras) = bs.get("arguments").and_then(Value::as_array) {
        for extra in extras.iter().filter_map(Value::as_str) {
            if let Some(norm_arg) = normalize_extra_arg(extra) {
                args.push(norm_arg);
            }
        }
    }
    if let Some(start_page) = bs
        .get("startPage")
        .and_then(Value::as_str)
        .and_then(normalize_startup_url)
    {
        args.push(start_page);
    }
    if let Some(urls) = bs.get("startupUrls").and_then(Value::as_array) {
        for u in urls
            .iter()
            .filter_map(Value::as_str)
            .filter_map(normalize_startup_url)
        {
            args.push(u);
        }
    }
    let _ = chrome_exe;
    (opts, ic_dict, args)
}

/// Sanitize user-provided extra Junglefox/Firefox CLI arguments.
/// Strictly requires a leading `-` so Windows `/` prefix flags (e.g. `/juggler-pipe`, `/profile`)
/// and bare positional URLs (`file:///...`, `https://evil.com`) are rejected outright.
pub fn normalize_firefox_extra_arg(raw_arg: &str) -> Option<String> {
    let norm = raw_arg.trim();
    if norm.is_empty()
        || !norm.starts_with('-')
        || norm.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    let stripped = norm.trim_start_matches('-');
    if stripped.is_empty() || stripped.starts_with('=') {
        return None;
    }
    let low_name = stripped
        .split('=')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    // Block official Kameleo Junglefox blacklist + RCE/profile/debug/navigation overrides
    if matches!(
        low_name.as_str(),
        "private"
            | "private-window"
            | "profile"
            | "p"
            | "profilemanager"
            | "createprofile"
            | "migration"
            | "marionette"
            | "juggler"
            | "juggler-token"
            | "juggler-pipe"
            | "remote-debugging-port"
            | "remote-debugging-pipe"
            | "start-debugger-server"
            | "jsdebugger"
            | "wait-for-jsdebugger"
            | "devtools"
            | "debugger"
            | "inspector"
            | "jsconsole"
            | "console"
            | "attach-console"
            | "safe-mode"
            | "allow-downgrade"
            | "new-instance"
            | "no-remote"
            | "chrome"
            | "app"
            | "greomni"
            | "appomni"
            | "override"
            | "screenshot"
            | "recording"
            | "recording-output"
            | "remote"
            | "uilocale"
            | "preferences"
            | "install-global-extension"
            | "contentproc"
            | "register-global"
            | "no-deelevate"
            | "url"
            | "new-tab"
            | "new-window"
            | "search"
            | "ssb"
            | "kiosk"
            | "backgroundtask"
            | "setdefaultbrowser"
    ) {
        return None;
    }
    Some(norm.to_string())
}

pub fn is_blocked_firefox_pref(key: &str) -> bool {
    let low = key.trim().to_ascii_lowercase();
    if low.is_empty() || low.chars().any(|c| c.is_control() || c == '"' || c == '\\') {
        return true;
    }
    matches!(
        low.as_str(),
        "webgl.disabled"
            | "font.system.whitelist"
            | "media.volume_scale"
            | "toolkit.legacyuserprofilecustomizations.stylesheets"
    ) || low.starts_with("network.proxy.")
        || low.starts_with("network.trr.")
        || low.starts_with("network.dns.")
        || low.starts_with("network.automatic-ntlm-auth.")
        || low.starts_with("network.negotiate-auth.")
        || low.starts_with("network.protocol-handler.")
        || low.starts_with("network.http.http3.")
        || low.starts_with("kameleo.")
        || low.starts_with("media.peerconnection.")
        || low.starts_with("media.gmp-")
        || low.starts_with("geo.")
        || low.starts_with("browser.download.")
        || low.starts_with("browser.startup.")
        || low.starts_with("signon.")
        || low.starts_with("xpinstall.")
        || low.starts_with("extensions.")
        || low.starts_with("devtools.debugger.")
        || low.starts_with("devtools.chrome.")
        || low.starts_with("marionette.")
        || low.starts_with("remote.")
        || low.starts_with("security.")
        || low.starts_with("permissions.default.")
        || low.starts_with("general.config.")
}

fn push_ff_pref(out: &mut String, key: &str, val: &Value) {
    let k_esc = serde_json::to_string(key).unwrap_or_else(|_| "\"\"".into());
    match val {
        Value::Bool(b) => out.push_str(&format!("user_pref({k_esc}, {b});\n")),
        Value::Number(n) => out.push_str(&format!("user_pref({k_esc}, {n});\n")),
        Value::String(s) => {
            let s_esc = serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into());
            out.push_str(&format!("user_pref({k_esc}, {s_esc});\n"));
        }
        _ => {}
    }
}

/// Compile Junglefox `browser/user.js` from official Kameleo `default_user_prefs.json`
/// plus dynamic engine security, font-whitelist, geolocation, WebRTC, audio, and proxy preferences.
#[allow(clippy::too_many_arguments)]
pub fn build_junglefox_user_js(
    remember_signons: bool,
    webgl_disabled: bool,
    webrtc_enabled: bool,
    has_proxy: bool,
    geo_blocked: bool,
    geo_override_active: bool,
    fonts: Option<&[String]>,
    local_socks_port: Option<u16>,
    direct_proxy: Option<(&str, &str, u16)>,
    custom_prefs: Option<&serde_json::Map<String, Value>>,
) -> String {
    build_junglefox_user_js_with_audio(
        remember_signons,
        webgl_disabled,
        webrtc_enabled,
        false,
        has_proxy,
        geo_blocked,
        geo_override_active,
        fonts,
        local_socks_port,
        direct_proxy,
        custom_prefs,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn build_junglefox_user_js_with_audio(
    remember_signons: bool,
    webgl_disabled: bool,
    webrtc_enabled: bool,
    audio_blocked: bool,
    has_proxy: bool,
    geo_blocked: bool,
    geo_override_active: bool,
    fonts: Option<&[String]>,
    local_socks_port: Option<u16>,
    direct_proxy: Option<(&str, &str, u16)>,
    custom_prefs: Option<&serde_json::Map<String, Value>>,
    ic_read_path: Option<&Path>,
) -> String {
    let mut out = String::with_capacity(8192);
    // Official Junglefox frozen & mutable defaults (`client-browser-interactor-junglefox.dll/default_user_prefs.json`)
    const DEFAULT_PREFS: &[(&str, &str)] = &[
        ("app.update.auto", "false"),
        ("app.update.enabled", "false"),
        ("browser.displayedE10SNotice", "4"),
        ("browser.download.manager.showWhenStarting", "false"),
        ("browser.EULA.override", "true"),
        ("browser.EULA.3.accepted", "true"),
        ("browser.link.open_external", "2"),
        ("browser.link.open_newwindow", "3"),
        ("browser.offline", "false"),
        ("browser.reader.detectedFirstArticle", "true"),
        ("browser.safebrowsing.enabled", "false"),
        ("browser.safebrowsing.malware.enabled", "false"),
        ("browser.search.update", "false"),
        ("browser.selfsupport.url", "\"\""),
        ("browser.sessionstore.resume_from_crash", "false"),
        ("browser.shell.checkDefaultBrowser", "false"),
        ("browser.startup.page", "0"),
        ("browser.tabs.warnOnClose", "false"),
        ("browser.tabs.warnOnOpen", "false"),
        ("datareporting.healthreport.service.enabled", "false"),
        ("datareporting.healthreport.uploadEnabled", "false"),
        ("datareporting.healthreport.service.firstRun", "false"),
        ("datareporting.healthreport.logging.consoleEnabled", "false"),
        ("datareporting.policy.dataSubmissionEnabled", "false"),
        ("datareporting.policy.dataSubmissionPolicyAccepted", "false"),
        ("devtools.errorconsole.enabled", "true"),
        ("dom.disable_open_during_load", "false"),
        ("extensions.autoDisableScopes", "10"),
        ("extensions.blocklist.enabled", "false"),
        ("extensions.checkCompatibility.nightly", "false"),
        ("extensions.update.enabled", "false"),
        ("extensions.update.notifyUser", "false"),
        ("javascript.enabled", "true"),
        ("network.cookie.sameSite.laxByDefault", "true"),
        ("network.manage-offline-status", "false"),
        ("network.http.phishy-userpass-length", "255"),
        ("offline-apps.allow_by_default", "true"),
        ("prompts.tab_modal.enabled", "false"),
        ("security.fileuri.origin_policy", "3"),
        ("security.fileuri.strict_origin_policy", "false"),
        ("toolkit.networkmanager.disable", "true"),
        ("toolkit.telemetry.prompted", "2"),
        ("toolkit.telemetry.enabled", "false"),
        ("toolkit.telemetry.rejected", "true"),
        ("xpinstall.signatures.required", "false"),
        ("xpinstall.whitelist.required", "false"),
        ("browser.dom.window.dump.enabled", "true"),
        ("browser.laterrun.enabled", "false"),
        ("browser.startup.homepage_override.mstone", "\"ignore\""),
        ("browser.usedOnWindows10.introURL", "\"about:blank\""),
        ("dom.max_chrome_script_run_time", "30"),
        ("dom.max_script_run_time", "30"),
        ("dom.report_all_js_exceptions", "true"),
        ("geo.provider.ms-windows-location", "false"),
        ("geo.provider.use_corelocation", "false"),
        ("geo.provider.use_geoclue", "false"),
        ("javascript.options.showInConsole", "true"),
        ("network.captive-portal-service.enabled", "false"),
        ("startup.homepage_welcome_url", "\"about:blank\""),
        ("startup.homepage_welcome_url.additional", "\"about:blank\""),
        ("webdriver_accept_untrusted_certs", "true"),
        ("webdriver_assume_untrusted_issuer", "true"),
        ("browser.tabs.firefox-view", "false"),
        ("browser.toolbars.bookmarks.visibility", "\"newtab\""),
    ];
    for &(k, v) in DEFAULT_PREFS {
        out.push_str(&format!("user_pref(\"{k}\", {v});\n"));
    }

    // Apply sanitized custom Firefox preferences BEFORE authoritative engine security prefs
    if let Some(cp) = custom_prefs {
        for (k, v) in cp {
            if !is_blocked_firefox_pref(k) {
                push_ff_pref(&mut out, k, v);
            }
        }
    }

    // Authoritative engine security & spoofing prefs
    // Grant Firefox's Windows Content Sandbox least-privilege read-only access ONLY to the single
    // profile `ic` file so `IC_PATH` Intelligent Canvas lookup works with full Content Sandbox ON!
    if let Some(icp) = ic_read_path {
        push_ff_pref(
            &mut out,
            "security.sandbox.content.read_path_whitelist",
            &json!(icp.to_string_lossy().into_owned()),
        );
    } else {
        push_ff_pref(&mut out, "security.sandbox.content.read_path_whitelist", &json!(""));
    }
    push_ff_pref(&mut out, "signon.rememberSignons", &json!(remember_signons));
    push_ff_pref(&mut out, "webgl.disabled", &json!(webgl_disabled));
    push_ff_pref(&mut out, "media.peerconnection.enabled", &json!(webrtc_enabled));
    push_ff_pref(
        &mut out,
        "media.volume_scale",
        &json!(if audio_blocked { "0.0" } else { "1.0" }),
    );
    if has_proxy {
        push_ff_pref(&mut out, "media.peerconnection.ice.proxy_only_if_behind_proxy", &json!(true));
        push_ff_pref(&mut out, "media.peerconnection.ice.default_address_only", &json!(true));
        push_ff_pref(&mut out, "network.http.http3.enable", &json!(false));
        push_ff_pref(&mut out, "network.dns.disableIPv6", &json!(true));
    } else {
        push_ff_pref(&mut out, "media.peerconnection.ice.proxy_only_if_behind_proxy", &json!(false));
        push_ff_pref(&mut out, "network.http.http3.enable", &json!(true));
        push_ff_pref(&mut out, "network.dns.disableIPv6", &json!(false));
    }

    if geo_blocked {
        push_ff_pref(&mut out, "geo.enabled", &json!(false));
        push_ff_pref(&mut out, "geo.provider.network.url", &json!(""));
        push_ff_pref(&mut out, "geo.prompt.testing", &json!(false));
        push_ff_pref(&mut out, "geo.prompt.testing.allow", &json!(false));
    } else {
        push_ff_pref(&mut out, "geo.enabled", &json!(true));
        push_ff_pref(
            &mut out,
            "geo.provider.network.url",
            &json!("https://www.googleapis.com/geolocation/v1/geolocate?key=%GOOGLE_SAFEBROWSING_API_KEY%"),
        );
        push_ff_pref(&mut out, "geo.prompt.testing", &json!(geo_override_active));
        push_ff_pref(&mut out, "geo.prompt.testing.allow", &json!(geo_override_active));
    }

    if let Some(font_list) = fonts {
        let joined = font_list.join(", ");
        push_ff_pref(&mut out, "font.system.whitelist", &json!(joined));
    } else {
        push_ff_pref(&mut out, "font.system.whitelist", &json!(""));
    }

    // Proxy prefs (socks5 via Pure-Rust local relay or direct; http/https direct + Juggler auth)
    if let Some(lp) = local_socks_port {
        push_ff_pref(&mut out, "network.proxy.type", &json!(1));
        push_ff_pref(&mut out, "network.proxy.socks", &json!("127.0.0.1"));
        push_ff_pref(&mut out, "network.proxy.socks_port", &json!(lp));
        push_ff_pref(&mut out, "network.proxy.socks_version", &json!(5));
        push_ff_pref(&mut out, "network.proxy.socks_remote_dns", &json!(true));
        push_ff_pref(&mut out, "network.proxy.http", &json!(""));
        push_ff_pref(&mut out, "network.proxy.http_port", &json!(0));
        push_ff_pref(&mut out, "network.proxy.ssl", &json!(""));
        push_ff_pref(&mut out, "network.proxy.ssl_port", &json!(0));
    } else if let Some((scheme, host, port)) = direct_proxy {
        push_ff_pref(&mut out, "network.proxy.type", &json!(1));
        if scheme == "socks5" {
            push_ff_pref(&mut out, "network.proxy.socks", &json!(host));
            push_ff_pref(&mut out, "network.proxy.socks_port", &json!(port));
            push_ff_pref(&mut out, "network.proxy.socks_version", &json!(5));
            push_ff_pref(&mut out, "network.proxy.socks_remote_dns", &json!(true));
        } else {
            push_ff_pref(&mut out, "network.proxy.http", &json!(host));
            push_ff_pref(&mut out, "network.proxy.http_port", &json!(port));
            push_ff_pref(&mut out, "network.proxy.ssl", &json!(host));
            push_ff_pref(&mut out, "network.proxy.ssl_port", &json!(port));
            push_ff_pref(&mut out, "network.proxy.socks", &json!(""));
            push_ff_pref(&mut out, "network.proxy.socks_port", &json!(0));
        }
    } else {
        push_ff_pref(&mut out, "network.proxy.type", &json!(0));
    }
    push_ff_pref(&mut out, "network.proxy.no_proxies_on", &json!("127.0.0.1, localhost"));
    out
}

fn set_nested_pref(root: &mut serde_json::Map<String, Value>, path: &[&str], val: Value) {
    let Some((first, rest)) = path.split_first() else {
        return;
    };
    if rest.is_empty() {
        root.insert((*first).to_string(), val);
        return;
    }
    let entry = root
        .entry((*first).to_string())
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(serde_json::Map::new());
    }
    if let Some(map) = entry.as_object_mut() {
        set_nested_pref(map, rest, val);
    }
}

fn write_chromium_bookmarks(default_dir: &Path, bookmarks: &[Value]) -> Result<()> {
    if bookmarks.is_empty() {
        return Ok(());
    }
    let mut children = Vec::new();
    for (idx, bm) in bookmarks.iter().enumerate() {
        let Some(url) = bm
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| {
                let low = s.to_ascii_lowercase();
                low.starts_with("http://") || low.starts_with("https://")
            })
        else {
            continue;
        };
        let name = bm.get("name").and_then(Value::as_str).unwrap_or(url);
        children.push(json!({
            "date_added": "13350000000000000",
            "id": (idx + 10).to_string(),
            "name": name,
            "type": "url",
            "url": url,
        }));
    }
    if children.is_empty() {
        return Ok(());
    }
    let doc = json!({
        "checksum": "",
        "roots": {
            "bookmark_bar": {
                "children": children,
                "date_added": "13350000000000000",
                "date_modified": "13350000000000000",
                "id": "1",
                "name": "Bookmarks bar",
                "type": "folder"
            },
            "other": {
                "children": [],
                "date_added": "13350000000000000",
                "date_modified": "0",
                "id": "2",
                "name": "Other bookmarks",
                "type": "folder"
            },
            "synced": {
                "children": [],
                "date_added": "13350000000000000",
                "date_modified": "0",
                "id": "3",
                "name": "Mobile bookmarks",
                "type": "folder"
            }
        },
        "version": 1
    });
    fs::write(default_dir.join("Bookmarks"), serde_json::to_string_pretty(&doc)?)?;
    Ok(())
}

/// Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so child `chrome.exe`
/// process trees NEVER survive as orphans if the parent engine crashes or is killed in Task Manager.
#[cfg(windows)]
struct KillOnCloseJob(isize);

#[cfg(windows)]
impl KillOnCloseJob {
    fn create() -> Option<Self> {
        #[repr(C)]
        struct BasicLimitInfo {
            per_process_user_time_limit: i64,
            per_job_user_time_limit: i64,
            limit_flags: u32,
            minimum_working_set_size: usize,
            maximum_working_set_size: usize,
            active_process_limit: u32,
            affinity: usize,
            priority_class: u32,
            scheduling_class: u32,
        }
        #[repr(C)]
        struct IoCounters {
            read_ops: u64,
            write_ops: u64,
            other_ops: u64,
            read_bytes: u64,
            write_bytes: u64,
            other_bytes: u64,
        }
        #[repr(C)]
        struct ExtendedLimitInfo {
            basic: BasicLimitInfo,
            io: IoCounters,
            process_memory_limit: usize,
            job_memory_limit: usize,
            peak_process_memory_used: usize,
            peak_job_memory_used: usize,
        }
        extern "system" {
            fn CreateJobObjectW(attrs: *const std::ffi::c_void, name: *const u16) -> isize;
            fn SetInformationJobObject(
                job: isize,
                class: u32,
                info: *const std::ffi::c_void,
                len: u32,
            ) -> i32;
            fn CloseHandle(h: isize) -> i32;
        }
        unsafe {
            let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if h == 0 {
                return None;
            }
            let mut info: ExtendedLimitInfo = std::mem::zeroed();
            info.basic.limit_flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            let ok = SetInformationJobObject(
                h,
                9, // JobObjectExtendedLimitInformation
                (&info as *const ExtendedLimitInfo).cast(),
                std::mem::size_of::<ExtendedLimitInfo>() as u32,
            );
            if ok == 0 {
                CloseHandle(h);
                return None;
            }
            Some(Self(h))
        }
    }

    fn assign_pid(&self, pid: u32) {
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
            fn AssignProcessToJobObject(job: isize, proc_handle: isize) -> i32;
            fn CloseHandle(h: isize) -> i32;
        }
        unsafe {
            let hp = OpenProcess(0x0101, 0, pid); // PROCESS_SET_QUOTA | PROCESS_TERMINATE
            if hp != 0 {
                let _ = AssignProcessToJobObject(self.0, hp);
                CloseHandle(hp);
            }
        }
    }
}

#[cfg(windows)]
impl Drop for KillOnCloseJob {
    fn drop(&mut self) {
        extern "system" {
            fn CloseHandle(h: isize) -> i32;
        }
        unsafe {
            if self.0 != 0 {
                CloseHandle(self.0);
            }
        }
    }
}

/// RAII guard preventing concurrent `start_profile` calls from spawning duplicate Chrome instances on the same profile.
struct StartingGuard {
    set: Arc<Mutex<HashSet<String>>>,
    cancel_set: Arc<Mutex<HashSet<String>>>,
    id: String,
}

impl Drop for StartingGuard {
    fn drop(&mut self) {
        self.set.lock().unwrap().remove(&self.id);
        self.cancel_set.lock().unwrap().remove(&self.id);
    }
}

/// RAII cleanup guard for `start_profile` / `start_junglefox_profile`:
/// guarantees `temp_kpp_dir` removal, child process + Job Object termination, proxy tunnel stop,
/// and `pending_session_cookies` restoration across ALL early `?` returns and startup errors.
struct StartupCleanupGuard {
    pdir: PathBuf,
    temp_kpp_dir: Option<PathBuf>,
    pending_cookies: Vec<Value>,
    proxy_tunnel: Option<ProxyTunnelHandle>,
    webrtc_blackhole_tunnel: Option<ProxyTunnelHandle>,
    child: Option<Child>,
    #[cfg(windows)]
    instance_job: Option<KillOnCloseJob>,
    armed: bool,
}

impl StartupCleanupGuard {
    fn new(pdir: PathBuf) -> Self {
        Self {
            pdir,
            temp_kpp_dir: None,
            pending_cookies: Vec::new(),
            proxy_tunnel: None,
            webrtc_blackhole_tunnel: None,
            child: None,
            #[cfg(windows)]
            instance_job: None,
            armed: true,
        }
    }
}

impl Drop for StartupCleanupGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if !self.pending_cookies.is_empty() {
            let _ = restore_pending_session_cookies_offline(&self.pdir, &self.pending_cookies);
        }
        if let Some(ref mut c) = self.child {
            let _ = c.start_kill();
        }
        #[cfg(windows)]
        {
            drop(self.instance_job.take());
        }
        if let Some(mut t) = self.webrtc_blackhole_tunnel.take() {
            t.stop();
        }
        if let Some(mut t) = self.proxy_tunnel.take() {
            t.stop();
        }
        if let Some(ref dir) = self.temp_kpp_dir {
            remove_dir_all_retry(dir);
        }
    }
}

#[derive(Clone)]
pub struct BrowserRuntimeManager {
    pub config: EngineConfig,
    pub store: ProfileStore,
    running: Arc<Mutex<HashMap<String, RunningInstance>>>,
    starting: Arc<Mutex<HashSet<String>>>,
    cancel_starting: Arc<Mutex<HashSet<String>>>,
    stop_all_epoch: Arc<AtomicU64>,
    geo_cache: Arc<Mutex<HashMap<String, (Instant, ProxyGeoInfo)>>>,
    #[cfg(windows)]
    job: Option<Arc<KillOnCloseJob>>,
    http: reqwest::Client,
}

impl BrowserRuntimeManager {
    pub fn new(config: EngineConfig, store: ProfileStore) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .no_proxy()
            .build()
            .unwrap_or_default();
        Self {
            config,
            store,
            running: Arc::new(Mutex::new(HashMap::new())),
            starting: Arc::new(Mutex::new(HashSet::new())),
            cancel_starting: Arc::new(Mutex::new(HashSet::new())),
            stop_all_epoch: Arc::new(AtomicU64::new(0)),
            geo_cache: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(windows)]
            job: KillOnCloseJob::create().map(Arc::new),
            http,
        }
    }

    fn is_start_cancelled(&self, profile_id: &str, start_epoch: u64) -> bool {
        self.stop_all_epoch.load(Ordering::SeqCst) != start_epoch
            || self.cancel_starting.lock().unwrap().contains(profile_id)
    }

    async fn resolve_cached_proxy_geo(
        &self,
        cache_key: &str,
        scheme: &str,
        host: &str,
        port: u16,
        user: &str,
        pass: &str,
    ) -> Option<ProxyGeoInfo> {
        {
            let guard = self.geo_cache.lock().unwrap();
            if let Some((ts, info)) = guard.get(cache_key) {
                if ts.elapsed() < Duration::from_secs(60) {
                    return Some(info.clone());
                }
            }
        }
        match resolve_proxy_geoip(scheme, host, port, user, pass, 4).await {
            Ok(info) => {
                const MAX_GEO_CACHE_ENTRIES: usize = 512;
                let mut cache = self.geo_cache.lock().unwrap();
                cache.retain(|_, (ts, _)| ts.elapsed() < Duration::from_secs(60));
                if cache.len() >= MAX_GEO_CACHE_ENTRIES {
                    if let Some(oldest_key) = cache
                        .iter()
                        .min_by_key(|(_, (ts, _))| *ts)
                        .map(|(k, _)| k.clone())
                    {
                        cache.remove(&oldest_key);
                    }
                }
                cache.insert(cache_key.to_string(), (Instant::now(), info.clone()));
                drop(cache);
                tracing::info!(
                    "Resolved proxy exit GeoIP: ip={} country={} tz={} ({:.0}ms)",
                    info.ip,
                    info.country_code,
                    info.timezone,
                    info.latency_ms
                );
                Some(info)
            }
            Err(err) => {
                tracing::warn!("Proxy GeoIP auto-sync unreachable ({err}); WebRTC automatic mode will fail-closed to block");
                None
            }
        }
    }

    fn cleanup_dead_locked(map: &mut HashMap<String, RunningInstance>) {
        let dead: Vec<String> = map
            .iter_mut()
            .filter_map(|(k, v)| (!v.is_alive()).then_some(k.clone()))
            .collect();
        for k in dead {
            if let Some(mut inst) = map.remove(&k) {
                if let Some(ref mut t) = inst.proxy_tunnel {
                    t.stop();
                }
                if let Some(ref mut t) = inst.webrtc_blackhole_tunnel {
                    t.stop();
                }
                let pdir = inst.profile_dir.clone();
                // Explicitly close KillOnCloseJob & drop instance before opening SQLite
                #[cfg(windows)]
                {
                    drop(inst.instance_job.take());
                }
                drop(inst);
                // External close via browser X button: purge stale non-persistent session rows
                // so offline GET /cookies and .kprofile.zip exports stay clean just like API stop!
                let _ = purge_session_cookies_offline(&pdir);
            }
        }
    }

    pub fn is_starting(&self, profile_id: &str) -> bool {
        self.starting.lock().unwrap().contains(profile_id)
    }

    pub fn is_running(&self, profile_id: &str) -> bool {
        let mut map = self.running.lock().unwrap();
        Self::cleanup_dead_locked(&mut map);
        map.contains_key(profile_id)
    }

    pub fn is_busy(&self, profile_id: &str) -> bool {
        self.is_starting(profile_id) || self.is_running(profile_id)
    }

    pub fn has_active_or_starting(&self) -> bool {
        if !self.starting.lock().unwrap().is_empty() {
            return true;
        }
        let mut map = self.running.lock().unwrap();
        Self::cleanup_dead_locked(&mut map);
        !map.is_empty()
    }

    pub fn get_running_snapshot(&self, profile_id: &str) -> Option<RunningStatusSnapshot> {
        let mut map = self.running.lock().unwrap();
        Self::cleanup_dead_locked(&mut map);
        map.get(profile_id).map(|inst| RunningStatusSnapshot {
            profile_id: inst.profile_id.clone(),
            cdp_port: inst.cdp_port,
            cdp_http_url: inst.cdp_http_url(),
            cdp_ws_url: inst.cdp_ws_url.clone(),
            automation_protocol: inst.automation_protocol.clone(),
            kernel_path: inst.kernel_path.clone(),
            started_at: inst.started_at,
            resolved_geo: inst.resolved_geo.clone(),
            effective_webrtc: inst.effective_webrtc.clone(),
            effective_timezone: inst.effective_timezone.clone(),
        })
    }

    pub fn list_status_map(&self) -> HashMap<String, Value> {
        let mut map = self.running.lock().unwrap();
        Self::cleanup_dead_locked(&mut map);
        map.iter()
            .map(|(pid, inst)| {
                (
                    pid.clone(),
                    json!({
                        "state": "Running",
                        "lifetimeState": "running",
                        "automationProtocol": inst.automation_protocol,
                        "kernelPath": inst.kernel_path,
                        "startedAt": inst.started_at,
                        "resolvedGeo": inst.resolved_geo,
                        "effectiveWebRtc": inst.effective_webrtc,
                        "effectiveTimezone": inst.effective_timezone,
                    }),
                )
            })
            .collect()
    }

    pub async fn start_profile(&self, profile_id: &str) -> Result<RunningStatusSnapshot> {
        if let Some(snap) = self.get_running_snapshot(profile_id) {
            return Ok(snap);
        }
        // Prevent concurrent double-start races on the same `--user-data-dir`
        let start_epoch = self.stop_all_epoch.load(Ordering::SeqCst);
        {
            let mut s = self.starting.lock().unwrap();
            if !s.insert(profile_id.to_string()) {
                bail!("窗口正在启动中，请勿重复点击");
            }
            self.cancel_starting.lock().unwrap().remove(profile_id);
        }
        let _start_guard = StartingGuard {
            set: self.starting.clone(),
            cancel_set: self.cancel_starting.clone(),
            id: profile_id.to_string(),
        };
        if let Some(snap) = self.get_running_snapshot(profile_id) {
            return Ok(snap);
        }
        let prof = self
            .store
            .get_profile(profile_id)?
            .ok_or_else(|| anyhow!("Profile {profile_id} not found"))?;
        let browser_product = prof
            .pointer("/fingerprint/browser/product")
            .and_then(Value::as_str)
            .unwrap_or("chrome")
            .to_ascii_lowercase();
        if browser_product == "firefox" {
            return self.start_junglefox_profile(profile_id, &prof, start_epoch).await;
        }
        let kernel_id = prof.pointer("/browserSettings/kernelId").and_then(Value::as_str);
        let chrome_exe = self
            .config
            .find_chrome_exe(kernel_id)
            .ok_or_else(|| {
                anyhow!(
                    "未找到可用的 Chroma chrome.exe（当前扫描目录：{}）",
                    self.config.kernels_dir.display()
                )
            })?;

        let pdir = self.store.profile_dir(profile_id)?;
        fs::create_dir_all(pdir.join("browser").join("Default"))?;

        let mut cleanup = StartupCleanupGuard::new(pdir.clone());

        // 100% Pure-Rust async local relays (SOCKS5 Auth, HTTP Auth, and SSH via `russh`)
        let px = match prof.get("proxy") {
            None | Some(Value::Null) => &Value::Null,
            Some(v) if v.is_object() => v,
            Some(_) => bail!("Invalid proxy object in profile: refusing to start browser directly (fail-closed)"),
        };
        let scheme = match px.get("scheme") {
            None | Some(Value::Null) => "none".to_string(),
            Some(v) => match v.as_str() {
                Some(s) => s.trim().to_ascii_lowercase(),
                None => bail!("Invalid proxy.scheme (must be string): refusing to start browser directly (fail-closed)"),
            },
        };
        if !is_valid_proxy_scheme(&scheme) {
            bail!("Invalid proxy scheme '{scheme}': must be one of none, http, https, socks5, ssh");
        }
        let px_host = px.get("host").and_then(Value::as_str).unwrap_or("").trim();
        let px_port = parse_strict_proxy_port(px)?;
        let px_user = px.get("username").and_then(Value::as_str).unwrap_or("");
        let px_pass = px.get("password").and_then(Value::as_str).unwrap_or("");
        let use_tunnel = px.get("useLocalTunnel").and_then(Value::as_bool).unwrap_or(true);
        let webrtc_socks5_udp_cfg = px.get("webrtcSocks5Udp").and_then(Value::as_bool).unwrap_or(true);
        let quic_socks5_udp_cfg = get_additional_bool_option(&prof["browserSettings"], "kameleo:quicSocks5Udp")
            .or_else(|| px.get("quicSocks5Udp").and_then(Value::as_bool))
            .unwrap_or(true);
        if scheme != "none" {
            if px_host.is_empty() || !is_safe_proxy_host(px_host) {
                bail!(
                    "Incomplete or invalid proxy.host for scheme '{scheme}': refusing to start browser directly (fail-closed)"
                );
            }
            if px_port == 0 {
                bail!(
                    "Incomplete proxy.port (0) for scheme '{scheme}': refusing to start browser directly (fail-closed)"
                );
            }
        }
        let has_proxy = scheme != "none";

        // Actively probe whether an upstream SOCKS5 proxy actually supports `CMD=0x03 UDP ASSOCIATE`.
        // HTTP/HTTPS/SSH proxies, disabled UDP options, and TCP-only SOCKS5 servers return false
        // so WebRTC enforces blackhole / `disable_non_proxied_udp` and QUIC stays disabled.
        let upstream_socks5_udp_ok = if has_proxy
            && scheme == "socks5"
            && (webrtc_socks5_udp_cfg || quic_socks5_udp_cfg)
            && is_safe_proxy_host(px_host)
        {
            probe_socks5_udp_support(px_host, px_port, px_user, px_pass, 2).await
        } else {
            false
        };

        let wr_mode_pre = prof
            .pointer("/spoofing/webrtc/mode")
            .and_then(Value::as_str)
            .unwrap_or("automatic")
            .to_ascii_lowercase();
        // If WebRTC needs a local UDP blackhole sink (because `webrtcSocks5Udp=false` while WebRTC
        // spoofs an IP), keep `allow_udp=false` on the relay so WebRTC STUN stays trapped locally!
        let allow_relay_udp = upstream_socks5_udp_ok
            && (webrtc_socks5_udp_cfg || matches!(wr_mode_pre.as_str(), "block" | "off"));

        if has_proxy {
            if !is_safe_proxy_host(px_host) {
                bail!("Invalid proxy host (must be RFC 1123 hostname or IPv4/IPv6 literal)");
            }
            if scheme == "socks5" && !px_user.is_empty() && use_tunnel {
                cleanup.proxy_tunnel = Some(
                    start_native_socks5_relay_with_udp(
                        px_host.to_string(),
                        px_port,
                        px_user.to_string(),
                        px_pass.to_string(),
                        allow_relay_udp,
                    )
                    .await?,
                );
            } else if scheme == "https" && use_tunnel {
                cleanup.proxy_tunnel = Some(
                    start_native_https_relay(
                        px_host.to_string(),
                        px_port,
                        px_user.to_string(),
                        px_pass.to_string(),
                    )
                    .await?,
                );
            } else if scheme == "http" && !px_user.is_empty() && use_tunnel {
                cleanup.proxy_tunnel = Some(
                    start_native_http_relay(
                        px_host.to_string(),
                        px_port,
                        px_user.to_string(),
                        px_pass.to_string(),
                    )
                    .await?,
                );
            } else if scheme == "ssh" {
                cleanup.proxy_tunnel = Some(
                    start_native_ssh_socks5_relay(
                        px_host.to_string(),
                        px_port,
                        px_user.to_string(),
                        px_pass.to_string(),
                    )
                    .await?,
                );
            }
        }
        let local_socks_port = cleanup.proxy_tunnel.as_ref().map(ProxyTunnelHandle::local_port);

        // Auto-resolve proxy exit GeoIP (strictly routed through the proxy) whenever automatic spoofing is active
        let sp = &prof["spoofing"];
        let need_geoip = has_proxy
            && (sp.pointer("/webrtc/mode").and_then(Value::as_str).unwrap_or("automatic").eq_ignore_ascii_case("automatic")
                || sp.pointer("/timezone/mode").and_then(Value::as_str).unwrap_or("manual").eq_ignore_ascii_case("automatic")
                || sp.pointer("/geolocation/mode").and_then(Value::as_str).unwrap_or("off").eq_ignore_ascii_case("automatic")
                || sp.get("language").and_then(Value::as_str).unwrap_or("").eq_ignore_ascii_case("automatic"));

        let resolved_geo = if need_geoip {
            let pass_hash = format!("{:x}", Sha256::digest(px_pass.as_bytes()));
            let cache_key = format!("{profile_id}|{scheme}://{px_user}:{pass_hash}@{px_host}:{px_port}");
            if let Some(lp) = local_socks_port {
                self.resolve_cached_proxy_geo(&cache_key, "socks5", "127.0.0.1", lp, "", "")
                    .await
            } else {
                self.resolve_cached_proxy_geo(&cache_key, &scheme, px_host, px_port, px_user, px_pass)
                    .await
            }
        } else {
            None
        };

        let effective_udp_ok = if local_socks_port.is_some() {
            allow_relay_udp
        } else {
            upstream_socks5_udp_ok
        };
        let can_use_socks5_udp =
            has_proxy && scheme == "socks5" && webrtc_socks5_udp_cfg && effective_udp_ok;
        let wr_mode_early = sp
            .pointer("/webrtc/mode")
            .and_then(Value::as_str)
            .unwrap_or("automatic")
            .to_ascii_lowercase();
        let wr_ip_early = sp
            .pointer("/webrtc/publicIp")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let needs_standalone_udp_sink = has_proxy
            && !can_use_socks5_udp
            && local_socks_port.is_none()
            && match wr_mode_early.as_str() {
                "off" | "block" => false,
                "manual" => !wr_ip_early.is_empty(),
                _ => !wr_ip_early.is_empty() || resolved_geo.is_some(),
            };
        cleanup.webrtc_blackhole_tunnel = if needs_standalone_udp_sink {
            Some(start_webrtc_udp_blackhole_relay().await?)
        } else {
            None
        };
        let webrtc_udp_sink_port = cleanup
            .webrtc_blackhole_tunnel
            .as_ref()
            .map(ProxyTunnelHandle::local_port);

        let cdp_port = find_free_port()?;
        let (kpp_dir, temp_kpp_dir) = resolve_ascii_kpp_dir(&pdir, profile_id);
        cleanup.temp_kpp_dir = temp_kpp_dir;
        let (opts, ic_dict, mut args) = build_opts_and_flags_with_webrtc(
            &prof,
            &self.config,
            local_socks_port,
            webrtc_udp_sink_port,
            cdp_port,
            &chrome_exe,
            &pdir,
            &kpp_dir,
            resolved_geo.as_ref(),
            effective_udp_ok,
        );
        let effective_webrtc = opts.get("webRtc").cloned().unwrap_or(Value::Null);
        let effective_timezone = opts.get("timezone").and_then(Value::as_str).map(String::from);

        let opts_enc = xor_crypt(serde_json::to_string(&opts)?.as_bytes());
        let ic_enc = ic_dict
            .as_ref()
            .map(|ic| serde_json::to_string(ic).map(|s| xor_crypt(s.as_bytes())))
            .transpose()?;

        fs::write(pdir.join("opts"), &opts_enc)?;
        if let Some(ref ic_bytes) = ic_enc {
            fs::write(pdir.join("ic"), ic_bytes)?;
        } else {
            let _ = fs::remove_file(pdir.join("ic"));
        }
        if kpp_dir != pdir {
            fs::write(kpp_dir.join("opts"), &opts_enc)?;
            if let Some(ref ic_bytes) = ic_enc {
                fs::write(kpp_dir.join("ic"), ic_bytes)?;
            } else {
                let _ = fs::remove_file(kpp_dir.join("ic"));
            }
        }

        // Write Chromium Preferences (sanitized custom_prefs FIRST, then engine security policies AFTER) & Bookmarks
        let default_dir = pdir.join("browser").join("Default");
        let geo_mode = sp
            .pointer("/geolocation/mode")
            .and_then(Value::as_str)
            .unwrap_or("off")
            .to_ascii_lowercase();
        let geo_fail_closed = geo_mode == "automatic" && has_proxy && resolved_geo.is_none();
        let disable_non_proxied_udp = args
            .iter()
            .any(|a| a == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
        let pwd_mgr = prof
            .pointer("/browserSettings/passwordManager")
            .and_then(Value::as_str)
            .unwrap_or("enabled")
            .to_ascii_lowercase();
        let custom_prefs = prof
            .pointer("/browserSettings/preferences")
            .and_then(Value::as_object);
        let pf = default_dir.join("Preferences");
        let pf_exists = pf.exists();
        let need_pref_write = pf_exists
            || pwd_mgr == "disabled"
            || geo_mode == "block"
            || geo_mode == "manual"
            || geo_fail_closed
            || (geo_mode == "automatic" && resolved_geo.is_some())
            || disable_non_proxied_udp
            || custom_prefs.map(|m| !m.is_empty()).unwrap_or(false);

        if need_pref_write {
            let mut cur: serde_json::Map<String, Value> = fs::read_to_string(&pf)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            // 1. Apply sanitized custom preferences FIRST (blocking download/extensions/proxy/webrtc/safebrowsing)
            if let Some(cp) = custom_prefs {
                insert_sanitized_custom_prefs(&mut cur, cp);
            }
            // 2. Apply authoritative engine security policies AFTER custom_prefs so they can never be overridden
            if pwd_mgr == "disabled" {
                set_nested_pref(&mut cur, &["credentials_enable_service"], json!(false));
                set_nested_pref(&mut cur, &["profile", "password_manager_enabled"], json!(false));
            } else if pf_exists {
                set_nested_pref(&mut cur, &["credentials_enable_service"], json!(true));
                set_nested_pref(&mut cur, &["profile", "password_manager_enabled"], json!(true));
            }
            if geo_mode == "block" || geo_fail_closed {
                set_nested_pref(&mut cur, &["profile", "default_content_setting_values", "geolocation"], json!(2));
            } else if geo_mode == "manual" || (geo_mode == "automatic" && resolved_geo.is_some()) {
                set_nested_pref(&mut cur, &["profile", "default_content_setting_values", "geolocation"], json!(1));
            } else if pf_exists {
                set_nested_pref(&mut cur, &["profile", "default_content_setting_values", "geolocation"], json!(3));
            }
            if disable_non_proxied_udp {
                set_nested_pref(&mut cur, &["webrtc", "ip_handling_policy"], json!("disable_non_proxied_udp"));
            } else if pf_exists {
                set_nested_pref(&mut cur, &["webrtc", "ip_handling_policy"], json!("default"));
            }
            fs::write(pf, serde_json::to_string(&cur)?)?;
        }

        if let Some(bms) = prof.pointer("/browserSettings/bookmarks").and_then(Value::as_array) {
            let _ = write_chromium_bookmarks(&default_dir, bms);
        }

        // Consume any one-shot offline-imported session cookies BEFORE Chrome locks SQLite,
        // and always purge stale non-persistent rows (`is_persistent=0`) so session cookies
        // NEVER resurrect across restarts (even after an abrupt crash/kill).
        cleanup.pending_cookies = take_pending_session_cookies_offline(&pdir).unwrap_or_default();
        let _ = purge_session_cookies_offline(&pdir);

        // When offline-staged/session cookies are pending, defer non-blank startup URLs until AFTER
        // CDP `Storage.setCookies` finishes so the very first HTTP request carries all imported cookies!
        let mut deferred_start_urls: Vec<String> = Vec::new();
        if !cleanup.pending_cookies.is_empty() {
            let mut kept_args = Vec::with_capacity(args.len());
            for a in args {
                if !a.starts_with('-')
                    && (a.starts_with("http://") || a.starts_with("https://"))
                {
                    deferred_start_urls.push(a);
                } else {
                    kept_args.push(a);
                }
            }
            if !deferred_start_urls.is_empty() && !kept_args.iter().any(|a| a == "about:blank") {
                kept_args.push("about:blank".into());
            }
            args = kept_args;
        }

        if self.is_start_cancelled(profile_id, start_epoch) {
            bail!("Profile start cancelled by stop request");
        }

        let child = Command::new(&chrome_exe)
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;

        #[cfg(windows)]
        {
            if let (Some(ref job), Some(pid)) = (&self.job, child.id()) {
                job.assign_pid(pid);
            }
            let pj = KillOnCloseJob::create();
            if let (Some(ref job), Some(pid)) = (&pj, child.id()) {
                job.assign_pid(pid);
            }
            cleanup.instance_job = pj;
        }
        cleanup.child = Some(child);

        let ver_url = format!("http://127.0.0.1:{cdp_port}/json/version");
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut cdp_ws_url: Option<String> = None;

        while Instant::now() < deadline {
            if self.is_start_cancelled(profile_id, start_epoch) {
                if let Some(ref mut ch) = cleanup.child {
                    let _ = ch.kill().await;
                }
                bail!("Profile start cancelled by stop request");
            }
            if let Some(ref mut ch) = cleanup.child {
                if let Ok(Some(status)) = ch.try_wait() {
                    bail!("Chroma exited immediately with {status}");
                }
            }
            if let Ok(resp) = self.http.get(&ver_url).send().await {
                if resp.status().is_success() {
                    if let Ok(data) = resp.json::<Value>().await {
                        if let Some(ws) = data.get("webSocketDebuggerUrl").and_then(Value::as_str) {
                            cdp_ws_url = Some(ws.to_string());
                            break;
                        }
                    }
                }
            }
            sleep(Duration::from_millis(120)).await;
        }

        let Some(ws_url) = cdp_ws_url else {
            if let Some(ref mut ch) = cleanup.child {
                let _ = ch.kill().await;
            }
            bail!("Timed out waiting for Chrome CDP endpoint on port {cdp_port}");
        };

        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        let snap = RunningStatusSnapshot {
            profile_id: profile_id.to_string(),
            cdp_port,
            cdp_http_url: format!("http://127.0.0.1:{cdp_port}"),
            cdp_ws_url: ws_url.clone(),
            automation_protocol: "cdp".into(),
            kernel_path: chrome_exe.to_string_lossy().into_owned(),
            started_at,
            resolved_geo: resolved_geo.clone(),
            effective_webrtc: effective_webrtc.clone(),
            effective_timezone: effective_timezone.clone(),
        };
        if !cleanup.pending_cookies.is_empty() {
            let mut injected_ok = false;
            if let Ok((mut ws, _)) = tokio_tungstenite::connect_async(&snap.cdp_ws_url).await {
                if cdp_rpc(
                    &mut ws,
                    1,
                    "Storage.setCookies",
                    json!({ "cookies": cleanup.pending_cookies }),
                )
                .await
                .is_ok()
                {
                    injected_ok = true;
                }
                let _ = ws.close(None).await;
            }
            if injected_ok {
                cleanup.pending_cookies.clear();
            } else {
                tracing::warn!("Storage.setCookies failed on startup for {profile_id}; restoring pending cookies");
                let _ = restore_pending_session_cookies_offline(&pdir, &cleanup.pending_cookies);
                cleanup.pending_cookies.clear();
            }
        }
        let emulation_shutdown = self.spawn_cdp_emulation_keeper(&snap, &prof).await;

        if !deferred_start_urls.is_empty() {
            if let Ok(resp) = self
                .http
                .get(format!("http://127.0.0.1:{cdp_port}/json/list"))
                .send()
                .await
            {
                if let Ok(targets) = resp.json::<Vec<Value>>().await {
                    if let Some(page_ws) = targets
                        .iter()
                        .find(|t| t.get("type").and_then(Value::as_str) == Some("page"))
                        .and_then(|t| t.get("webSocketDebuggerUrl").and_then(Value::as_str))
                    {
                        if let Ok((mut pws, _)) = tokio_tungstenite::connect_async(page_ws).await {
                            let _ = cdp_rpc(
                                &mut pws,
                                1,
                                "Page.navigate",
                                json!({ "url": deferred_start_urls[0] }),
                            )
                            .await;
                            let _ = pws.close(None).await;
                        }
                    }
                }
            }
            if deferred_start_urls.len() > 1 {
                if let Ok((mut bws, _)) = tokio_tungstenite::connect_async(&snap.cdp_ws_url).await {
                    for (idx, u) in deferred_start_urls.iter().skip(1).enumerate() {
                        let _ = cdp_rpc(
                            &mut bws,
                            (idx + 10) as u64,
                            "Target.createTarget",
                            json!({ "url": u }),
                        )
                        .await;
                    }
                    let _ = bws.close(None).await;
                }
            }
        }

        {
            let mut map = self.running.lock().unwrap();
            if self.is_start_cancelled(profile_id, start_epoch) {
                drop(map);
                if let Some(tx) = emulation_shutdown {
                    let _ = tx.send(());
                }
                if let Some(ref mut ch) = cleanup.child {
                    let _ = ch.kill().await;
                }
                bail!("Profile start cancelled by stop request");
            }
            cleanup.armed = false;
            let inst = RunningInstance {
                profile_id: profile_id.to_string(),
                profile_dir: pdir.clone(),
                child: cleanup.child.take().unwrap(),
                cdp_port,
                cdp_ws_url: ws_url,
                automation_protocol: "cdp".into(),
                kernel_path: snap.kernel_path.clone(),
                started_at,
                proxy_tunnel: cleanup.proxy_tunnel.take(),
                webrtc_blackhole_tunnel: cleanup.webrtc_blackhole_tunnel.take(),
                temp_kpp_dir: cleanup.temp_kpp_dir.take(),
                resolved_geo,
                effective_webrtc,
                effective_timezone,
                emulation_shutdown,
                #[cfg(windows)]
                instance_job: cleanup.instance_job.take(),
            };
            map.insert(profile_id.to_string(), inst);
        }

        Ok(snap)
    }

    /// Pure-Rust native Junglefox (custom Firefox) launcher & Juggler WebSocket controller:
    /// writes `user.js`, XOR-encrypted `ic` (via `IC_PATH`), injects `KAMELEO_WEBRTC_ADDR` / `TZ_`,
    /// spawns `firefox.exe -juggler <port> -juggler-token <uuid>` (zero `KameleoExtension.xpi` / `geckodriver`),
    /// applies full Juggler RPC spoofing (`Browser.setUserAgentOverride`, `setTimezoneOverride`,
    /// `setGeolocationOverride`, `setLocaleOverride`, `setExtraHTTPHeaders`, `Kameleo.setSpoofingOptions`),
    /// injects pending cookies, and navigates to `startPage`.
    async fn start_junglefox_profile(
        &self,
        profile_id: &str,
        prof: &Value,
        start_epoch: u64,
    ) -> Result<RunningStatusSnapshot> {
        let kernel_id = prof.pointer("/browserSettings/kernelId").and_then(Value::as_str);
        let firefox_exe = self.config.find_firefox_exe(kernel_id).ok_or_else(|| {
            anyhow!(
                "未找到可用的 Junglefox (Firefox) 内核 firefox.exe（当前扫描目录：{}）",
                self.config.kernels_dir.display()
            )
        })?;

        let pdir = self.store.profile_dir(profile_id)?;
        let browser_dir = pdir.join("browser");
        fs::create_dir_all(&browser_dir)?;
        let _ = fs::remove_file(browser_dir.join(".parentlock"));
        let _ = fs::remove_file(browser_dir.join("parent.lock"));

        let mut cleanup = StartupCleanupGuard::new(pdir.clone());

        // 1. Proxy relay setup (SOCKS5 Auth, HTTPS TLS, HTTP Auth, SSH via `russh`)
        let px = match prof.get("proxy") {
            None | Some(Value::Null) => &Value::Null,
            Some(v) if v.is_object() => v,
            Some(_) => bail!("Invalid proxy object in profile: refusing to start Junglefox directly (fail-closed)"),
        };
        let scheme = match px.get("scheme") {
            None | Some(Value::Null) => "none".to_string(),
            Some(v) => match v.as_str() {
                Some(s) => s.trim().to_ascii_lowercase(),
                None => bail!("Invalid proxy.scheme (must be string): refusing to start Junglefox directly (fail-closed)"),
            },
        };
        if !is_valid_proxy_scheme(&scheme) {
            bail!("Invalid proxy scheme '{scheme}': must be one of none, http, https, socks5, ssh");
        }
        let px_host = px.get("host").and_then(Value::as_str).unwrap_or("").trim();
        let px_port = parse_strict_proxy_port(px)?;
        let px_user = px.get("username").and_then(Value::as_str).unwrap_or("");
        let px_pass = px.get("password").and_then(Value::as_str).unwrap_or("");
        let use_tunnel = px.get("useLocalTunnel").and_then(Value::as_bool).unwrap_or(true);
        if scheme != "none" {
            if px_host.is_empty() || !is_safe_proxy_host(px_host) {
                bail!(
                    "Incomplete or invalid proxy.host for scheme '{scheme}': refusing to start Junglefox directly (fail-closed)"
                );
            }
            if px_port == 0 {
                bail!(
                    "Incomplete proxy.port (0) for scheme '{scheme}': refusing to start Junglefox directly (fail-closed)"
                );
            }
        }
        let has_proxy = scheme != "none";

        if has_proxy {
            if !is_safe_proxy_host(px_host) {
                bail!("Invalid proxy host (must be RFC 1123 hostname or IPv4/IPv6 literal)");
            }
            if scheme == "socks5" && !px_user.is_empty() && use_tunnel {
                cleanup.proxy_tunnel = Some(
                    start_native_socks5_relay_with_udp(
                        px_host.to_string(),
                        px_port,
                        px_user.to_string(),
                        px_pass.to_string(),
                        false,
                    )
                    .await?,
                );
            } else if scheme == "https" && use_tunnel {
                cleanup.proxy_tunnel = Some(
                    start_native_https_relay(
                        px_host.to_string(),
                        px_port,
                        px_user.to_string(),
                        px_pass.to_string(),
                    )
                    .await?,
                );
            } else if scheme == "http" && !px_user.is_empty() && use_tunnel {
                cleanup.proxy_tunnel = Some(
                    start_native_http_relay(
                        px_host.to_string(),
                        px_port,
                        px_user.to_string(),
                        px_pass.to_string(),
                    )
                    .await?,
                );
            } else if scheme == "ssh" {
                cleanup.proxy_tunnel = Some(
                    start_native_ssh_socks5_relay(
                        px_host.to_string(),
                        px_port,
                        px_user.to_string(),
                        px_pass.to_string(),
                    )
                    .await?,
                );
            }
        }
        let local_socks_port = cleanup.proxy_tunnel.as_ref().map(ProxyTunnelHandle::local_port);

        // 2. Proxy exit GeoIP resolution (strictly routed through proxy)
        let sp = &prof["spoofing"];
        let fp = &prof["fingerprint"];
        let bs = &prof["browserSettings"];
        let need_geoip = has_proxy
            && (sp.pointer("/webrtc/mode").and_then(Value::as_str).unwrap_or("automatic").eq_ignore_ascii_case("automatic")
                || sp.pointer("/timezone/mode").and_then(Value::as_str).unwrap_or("manual").eq_ignore_ascii_case("automatic")
                || sp.pointer("/geolocation/mode").and_then(Value::as_str).unwrap_or("off").eq_ignore_ascii_case("automatic")
                || sp.get("language").and_then(Value::as_str).unwrap_or("").eq_ignore_ascii_case("automatic"));

        let resolved_geo = if need_geoip {
            let pass_hash = format!("{:x}", Sha256::digest(px_pass.as_bytes()));
            let cache_key = format!("{profile_id}|{scheme}://{px_user}:{pass_hash}@{px_host}:{px_port}");
            if let Some(lp) = local_socks_port {
                self.resolve_cached_proxy_geo(&cache_key, "socks5", "127.0.0.1", lp, "", "")
                    .await
            } else {
                self.resolve_cached_proxy_geo(&cache_key, &scheme, px_host, px_port, px_user, px_pass)
                    .await
            }
        } else {
            None
        };

        // 3. Compile Junglefox spoofing parameters
        let os_family = fp.pointer("/os/family").and_then(Value::as_str).unwrap_or("windows").to_ascii_lowercase();
        let platform_str = fp.pointer("/os/platform").and_then(Value::as_str).unwrap_or(match os_family.as_str() {
            "macos" => "MacIntel",
            "linux" => "Linux x86_64",
            _ => "Win32",
        });
        let os_cpu = fp.pointer("/os/osCpu").and_then(Value::as_str).unwrap_or(match os_family.as_str() {
            "macos" => "Intel Mac OS X 10.15",
            "linux" => "Linux x86_64",
            _ => "Windows NT 10.0; Win64; x64",
        });

        let sp_lang = sp.get("language").and_then(Value::as_str).unwrap_or("").trim();
        let lang_is_auto = sp_lang.eq_ignore_ascii_case("automatic");
        let language = if lang_is_auto {
            resolved_geo
                .as_ref()
                .map(|g| g.language.clone())
                .or_else(|| fp.get("language").and_then(Value::as_str).map(String::from))
                .unwrap_or_else(|| "en-US".into())
        } else if !sp_lang.is_empty() {
            sp_lang.to_string()
        } else {
            fp.get("language").and_then(Value::as_str).unwrap_or("en-US").to_string()
        };
        let default_langs = build_default_languages(&language);
        let languages = if lang_is_auto {
            resolved_geo
                .as_ref()
                .map(|g| g.languages.clone())
                .unwrap_or(default_langs)
        } else if !sp_lang.is_empty() {
            // Match Chroma parity: only keep `spoofing.languages` if its leading tag matches manual `language`!
            sp.get("languages")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .filter(|s| {
                    let first = s.split(',').next().unwrap_or("").trim();
                    first.eq_ignore_ascii_case(&language)
                })
                .map(String::from)
                .unwrap_or(default_langs)
        } else {
            sp.get("languages")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| fp.get("languages").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()))
                .map(String::from)
                .unwrap_or(default_langs)
        };

        let tz_mode = sp.pointer("/timezone/mode").and_then(Value::as_str).unwrap_or("manual").to_ascii_lowercase();
        let tz_val: Option<String> = match tz_mode.as_str() {
            "off" => None,
            "manual" => sp.pointer("/timezone/value").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from)
                .or_else(|| fp.get("timezone").and_then(Value::as_str).map(String::from))
                .or_else(|| Some("America/New_York".into())),
            _ => resolved_geo.as_ref().map(|g| g.timezone.clone())
                .or_else(|| sp.pointer("/timezone/value").and_then(Value::as_str).filter(|s| !s.is_empty()).map(String::from))
                .or_else(|| fp.get("timezone").and_then(Value::as_str).map(String::from))
                .or_else(|| Some("America/New_York".into())),
        };

        let geo_mode = sp.pointer("/geolocation/mode").and_then(Value::as_str).unwrap_or("off").to_ascii_lowercase();
        let geo_fail_closed = geo_mode == "automatic" && has_proxy && resolved_geo.is_none();
        let geo_coords: Option<(f64, f64, f64)> = if geo_mode == "manual" {
            let lat = sp.pointer("/geolocation/latitude").and_then(Value::as_f64).unwrap_or(40.7128);
            let lng = sp.pointer("/geolocation/longitude").and_then(Value::as_f64).unwrap_or(-74.0060);
            let acc = sp.pointer("/geolocation/accuracy").and_then(Value::as_f64).unwrap_or(120.0);
            Some((lat, lng, acc))
        } else if geo_mode == "automatic" {
            resolved_geo.as_ref().map(|g| (g.latitude, g.longitude, 150.0))
        } else {
            None
        };

        // Firefox native limitation: Firefox does NOT support WebRTC over SOCKS5 proxies.
        // Whenever proxied over SOCKS5 / SSH / local SOCKS5 relay (unless user explicitly chose `off`),
        // fail-safe WebRTC to `"block"` (`media.peerconnection.enabled = false`) to guarantee 0 IP leak!
        let wr_mode = sp.pointer("/webrtc/mode").and_then(Value::as_str).unwrap_or("automatic").to_ascii_lowercase();
        let wr_ip = sp.pointer("/webrtc/publicIp").and_then(Value::as_str).unwrap_or("").trim();
        let is_socks_transport = has_proxy && (scheme == "socks5" || scheme == "ssh" || local_socks_port.is_some());
        let wr_opt: Value = match wr_mode.as_str() {
            "block" => json!("block"),
            "off" => Value::Null,
            "manual" => {
                if is_socks_transport {
                    json!("block")
                } else if !wr_ip.is_empty() {
                    json!(wr_ip)
                } else if has_proxy {
                    json!("block")
                } else {
                    Value::Null
                }
            }
            _ => {
                if is_socks_transport {
                    json!("block")
                } else if !wr_ip.is_empty() {
                    json!(wr_ip)
                } else if has_proxy {
                    if let Some(ref geo) = resolved_geo {
                        json!(geo.ip)
                    } else {
                        json!("block")
                    }
                } else {
                    Value::Null
                }
            }
        };
        let wr_is_block = wr_opt.as_str() == Some("block");

        let canvas_mode = sp.get("canvas").and_then(Value::as_str).unwrap_or("intelligent").to_ascii_lowercase();
        let webgl_mode = sp.get("webgl").and_then(Value::as_str).unwrap_or("off").to_ascii_lowercase();
        let audio_mode = sp.get("audio").and_then(Value::as_str).unwrap_or("noise").to_ascii_lowercase();
        let wmeta_mode = sp.pointer("/webglMeta/mode").and_then(Value::as_str).unwrap_or("automatic");
        let (gl_vendor, gl_renderer) = match wmeta_mode {
            "manual" => (
                sp.pointer("/webglMeta/vendor").and_then(Value::as_str).or_else(|| fp.pointer("/webglMeta/vendor").and_then(Value::as_str)).unwrap_or(""),
                sp.pointer("/webglMeta/renderer").and_then(Value::as_str).or_else(|| fp.pointer("/webglMeta/renderer").and_then(Value::as_str)).unwrap_or(""),
            ),
            "off" => ("", ""),
            _ => (
                fp.pointer("/webglMeta/vendor").and_then(Value::as_str).unwrap_or(""),
                fp.pointer("/webglMeta/renderer").and_then(Value::as_str).unwrap_or(""),
            ),
        };

        // Intelligent Canvas encrypted `ic` file (same XOR key as Chroma, passed via `IC_PATH`)
        let (kpp_dir, temp_kpp_dir) = resolve_ascii_kpp_dir(&pdir, profile_id);
        cleanup.temp_kpp_dir = temp_kpp_dir;
        let ic_dict = if canvas_mode == "intelligent" && self.config.has_cdb() {
            Some(build_intelligent_canvas_dict(
                self.config.c_db_path.as_deref(),
                profile_id,
                &os_family,
                "firefox",
                gl_vendor,
                gl_renderer,
            ))
        } else {
            None
        };
        let ic_file_path: Option<PathBuf> = if let Some(ref ic) = ic_dict {
            let ic_enc = xor_crypt(serde_json::to_string(ic)?.as_bytes());
            fs::write(pdir.join("ic"), &ic_enc)?;
            let target = kpp_dir.join("ic");
            if kpp_dir != pdir {
                fs::write(&target, &ic_enc)?;
            }
            Some(target)
        } else {
            let _ = fs::remove_file(pdir.join("ic"));
            None
        };

        // Align Firefox UA major version with actual Junglefox kernel if auto-selected
        let actual_ff_major = read_kernel_version_from_firefox_exe(&firefox_exe)
            .map(|(m, _)| m)
            .unwrap_or(158);
        let pinned_kernel = bs.get("kernelId").and_then(Value::as_str).map(|s| !s.trim().is_empty()).unwrap_or(false);
        let mut ua_full = fp
            .pointer("/userAgent/full")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if ua_full.is_empty() {
            let ff_os_tok = match os_family.as_str() {
                "macos" => "Macintosh; Intel Mac OS X 10.15",
                "linux" => "X11; Linux x86_64",
                _ => "Windows NT 10.0; Win64; x64",
            };
            ua_full = format!("Mozilla/5.0 ({ff_os_tok}; rv:{actual_ff_major}.0) Gecko/20100101 Firefox/{actual_ff_major}.0");
        } else if !pinned_kernel {
            if let Some(old_m) = fp.pointer("/browser/major").and_then(Value::as_u64).map(|v| v as u32) {
                if old_m != actual_ff_major && old_m > 0 {
                    ua_full = ua_full
                        .replace(&format!("rv:{old_m}.0"), &format!("rv:{actual_ff_major}.0"))
                        .replace(&format!("Firefox/{old_m}.0"), &format!("Firefox/{actual_ff_major}.0"));
                }
            }
        }

        // 4. Write Junglefox `browser/user.js`
        let pwd_mgr = bs.get("passwordManager").and_then(Value::as_str).unwrap_or("enabled").to_ascii_lowercase();
        let fonts_list: Option<Vec<String>> = if sp.get("fonts").and_then(Value::as_str).unwrap_or("automatic").eq_ignore_ascii_case("off") {
            None
        } else {
            fp.get("fonts").and_then(Value::as_array).map(|arr| {
                arr.iter().filter_map(Value::as_str).map(String::from).collect()
            })
        };
        let clean_px_host = px_host.trim().trim_start_matches('[').trim_end_matches(']');
        let user_js = build_junglefox_user_js_with_audio(
            pwd_mgr != "disabled",
            webgl_mode == "block",
            !wr_is_block,
            audio_mode == "block",
            has_proxy,
            geo_mode == "block" || geo_fail_closed,
            geo_coords.is_some(),
            fonts_list.as_deref(),
            local_socks_port,
            if has_proxy && local_socks_port.is_none() {
                Some((scheme.as_str(), clean_px_host, px_port))
            } else {
                None
            },
            bs.get("preferences").and_then(Value::as_object),
            ic_file_path.as_deref(),
        );
        fs::write(browser_dir.join("user.js"), user_js)?;

        // 5. Consume pending offline cookies & purge stale Firefox session cookies before launch
        cleanup.pending_cookies = take_pending_session_cookies_offline(&pdir).unwrap_or_default();
        let _ = purge_session_cookies_offline(&pdir);

        // 6. Launch `firefox.exe` with Juggler WebSocket port + token
        let juggler_port = find_free_port()?;
        let juggler_token = uuid::Uuid::new_v4().to_string(); // 36 chars (> 35 required by Juggler.js!)
        let juggler_ws_url = format!("ws://127.0.0.1:{juggler_port}/{juggler_token}");

        let mut ff_args: Vec<String> = vec![
            "-no-remote".into(),
            "-wait-for-browser".into(),
            "-profile".into(),
            browser_dir.to_string_lossy().into_owned(),
            "-remote-debugging-off".into(),
            "-juggler".into(),
            juggler_port.to_string(),
            "-juggler-token".into(),
            juggler_token.clone(),
        ];
        if bs.get("headless").and_then(Value::as_bool).unwrap_or(false) {
            ff_args.push("-headless".into());
        }
        if let Some(extras) = bs.get("arguments").and_then(Value::as_array) {
            for extra in extras.iter().filter_map(Value::as_str) {
                if let Some(safe) = normalize_firefox_extra_arg(extra) {
                    ff_args.push(safe);
                }
            }
        }

        let mut cmd = Command::new(&firefox_exe);
        // Keep Firefox renderer Content Sandbox ENABLED (never set MOZ_DISABLE_CONTENT_SANDBOX=1);
        // keep MOZ_DISABLE_GPU_SANDBOX=1 only for GUI WebGL compatibility on elevated Windows hosts.
        cmd.args(&ff_args)
            .env("MOZ_NO_REMOTE", "1")
            .env("MOZ_REMOTE_SETTINGS_DEVTOOLS", "1")
            .env("MOZ_DISABLE_GPU_SANDBOX", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(ref icp) = ic_file_path {
            cmd.env("IC_PATH", icp);
        }
        if let Some(wr_s) = wr_opt.as_str() {
            cmd.env("KAMELEO_WEBRTC_ADDR", wr_s);
        }
        if let Some(ref tz) = tz_val {
            cmd.env("TZ_", tz);
        }

        if self.is_start_cancelled(profile_id, start_epoch) {
            bail!("Profile start cancelled by stop request");
        }

        let child = cmd.spawn()?;

        #[cfg(windows)]
        {
            if let (Some(ref job), Some(pid)) = (&self.job, child.id()) {
                job.assign_pid(pid);
            }
            let pj = KillOnCloseJob::create();
            if let (Some(ref job), Some(pid)) = (&pj, child.id()) {
                job.assign_pid(pid);
            }
            cleanup.instance_job = pj;
        }
        cleanup.child = Some(child);

        // 7. Connect to Juggler WebSocket (`ws://127.0.0.1:{juggler_port}/{juggler_token}`)
        let deadline = Instant::now() + Duration::from_secs(25);
        let mut ws_opt = None;
        while Instant::now() < deadline {
            if self.is_start_cancelled(profile_id, start_epoch) {
                if let Some(ref mut ch) = cleanup.child {
                    let _ = ch.kill().await;
                }
                bail!("Profile start cancelled by stop request");
            }
            if let Some(ref mut ch) = cleanup.child {
                if let Ok(Some(status)) = ch.try_wait() {
                    bail!("Junglefox exited immediately with {status}");
                }
            }
            if let Ok(Ok((ws, _))) = tokio::time::timeout(
                Duration::from_millis(800),
                tokio_tungstenite::connect_async(&juggler_ws_url),
            )
            .await
            {
                ws_opt = Some(ws);
                break;
            }
            sleep(Duration::from_millis(150)).await;
        }

        let Some(mut ws) = ws_opt else {
            if let Some(ref mut ch) = cleanup.child {
                let _ = ch.kill().await;
            }
            bail!("Timed out waiting for Junglefox Juggler endpoint on port {juggler_port}");
        };

        // 8. Apply full Juggler RPC spoofing sequence (matches `client-browser-interactor-junglefox.dll`)
        let mut rpc_id: u64 = 1;
        let mut next_rpc_id = || {
            let cur = rpc_id;
            rpc_id += 1;
            cur
        };

        // 8a. Enable browser domain (attachToDefaultContext=false so external Juggler/Playwright clients
        //     can attach cleanly without hitting `double-register for namespace page`, while still awaiting
        //     `_startCompletePromise` so `_targetRegistry.targets()[0]` is ready).
        cdp_rpc(&mut ws, next_rpc_id(), "Browser.enable", json!({"attachToDefaultContext": false})).await?;
        let _ = cdp_rpc(&mut ws, next_rpc_id(), "Target.setDiscoverTargets", json!({"discover": true})).await;

        // 8b. Direct HTTP/HTTPS proxy via Juggler (native auth support without prompts).
        //     Use empty `bypass: []` because Juggler's `TargetRegistry.js` performs `.endsWith()`
        //     suffix matching (putting "localhost" in bypass would bypass `*.localhost` / `evillocalhost`!).
        if has_proxy && local_socks_port.is_none() && (scheme == "http" || scheme == "https") {
            let mut p_obj = serde_json::Map::new();
            p_obj.insert("type".into(), json!(scheme));
            p_obj.insert("host".into(), json!(clean_px_host));
            p_obj.insert("port".into(), json!(px_port));
            p_obj.insert("bypass".into(), json!([]));
            if !px_user.is_empty() {
                p_obj.insert("username".into(), json!(px_user));
                p_obj.insert("password".into(), json!(px_pass));
            }
            cdp_rpc(&mut ws, next_rpc_id(), "Browser.setBrowserProxy", Value::Object(p_obj)).await?;
        }

        // 8c. User-Agent, Timezone, Geolocation, Locale & Accept-Language
        let _ = cdp_rpc(&mut ws, next_rpc_id(), "Browser.setUserAgentOverride", json!({"userAgent": ua_full})).await;
        if let Some(ref tz) = tz_val {
            let _ = cdp_rpc(&mut ws, next_rpc_id(), "Browser.setTimezoneOverride", json!({"timezoneId": tz})).await;
        }
        if let Some((lat, lng, acc)) = geo_coords {
            let _ = cdp_rpc(
                &mut ws,
                next_rpc_id(),
                "Browser.setGeolocationOverride",
                json!({"geolocation": {"latitude": lat, "longitude": lng, "accuracy": acc}}),
            )
            .await;
        }
        let _ = cdp_rpc(
            &mut ws,
            next_rpc_id(),
            "Browser.setLocaleOverride",
            json!({"locale": language, "fromKameleo": true}),
        )
        .await;
        let _ = cdp_rpc(
            &mut ws,
            next_rpc_id(),
            "Browser.setExtraHTTPHeaders",
            json!({"headers": [{"name": "Accept-Language", "value": languages}], "fromKameleo": true}),
        )
        .await;

        // 8d. `Kameleo.setSpoofingOptions` (strict Juggler schema: omit Optional fields when None!)
        let scr_fp = &fp["screen"];
        let scr_sp = &sp["screen"];
        let scr_mode = scr_sp.get("mode").and_then(Value::as_str).unwrap_or("automatic").to_ascii_lowercase();
        let scr_off = scr_mode == "off";
        let (s_w, s_h, s_aw, s_ah, s_cd) = if scr_mode == "manual" {
            let w = scr_sp.get("width").and_then(Value::as_u64).or_else(|| scr_fp.get("width").and_then(Value::as_u64)).unwrap_or(1920);
            let h = scr_sp.get("height").and_then(Value::as_u64).or_else(|| scr_fp.get("height").and_then(Value::as_u64)).unwrap_or(1080);
            let aw = scr_sp.get("availWidth").and_then(Value::as_u64).unwrap_or(w);
            let ah = scr_sp.get("availHeight").and_then(Value::as_u64).unwrap_or(h.saturating_sub(40).max(400));
            let cd = scr_sp.get("colorDepth").and_then(Value::as_u64).or_else(|| scr_fp.get("colorDepth").and_then(Value::as_u64)).unwrap_or(24);
            (w, h, aw, ah, cd)
        } else {
            let w = scr_fp.get("width").and_then(Value::as_u64).unwrap_or(1920);
            let h = scr_fp.get("height").and_then(Value::as_u64).unwrap_or(1080);
            let aw = scr_fp.get("availWidth").and_then(Value::as_u64).unwrap_or(w);
            let ah = scr_fp.get("availHeight").and_then(Value::as_u64).unwrap_or(h.saturating_sub(40).max(400));
            let cd = scr_fp.get("colorDepth").and_then(Value::as_u64).unwrap_or(24);
            (w, h, aw, ah, cd)
        };

        let mut spoof_map = serde_json::Map::new();
        spoof_map.insert("audioNoise".into(), json!(audio_mode == "noise"));
        spoof_map.insert("profileId".into(), json!(profile_id));
        spoof_map.insert("profileName".into(), json!(prof.get("name").and_then(Value::as_str).unwrap_or("Profile")));
        spoof_map.insert("canvasBlock".into(), json!(canvas_mode == "block"));
        spoof_map.insert("canvasNoise".into(), json!(canvas_mode == "noise" || canvas_mode == "intelligent"));
        spoof_map.insert("intelligentCanvas".into(), json!(canvas_mode == "intelligent" && ic_file_path.is_some()));
        spoof_map.insert("platform".into(), json!(platform_str));
        spoof_map.insert("osCpu".into(), json!(os_cpu));
        spoof_map.insert("languages".into(), json!(languages));
        spoof_map.insert("webglNoise".into(), json!(webgl_mode == "noise"));
        spoof_map.insert("forceOpenShadowRoot".into(), json!(sp.get("forceOpenShadowRoot").and_then(Value::as_bool).unwrap_or(false)));
        spoof_map.insert("enableInstrumentation".into(), json!(false));
        spoof_map.insert("enableInstrumentationPush".into(), json!(false));

        if sp.pointer("/hardwareConcurrency/mode").and_then(Value::as_str) != Some("off") {
            let hw = sp.pointer("/hardwareConcurrency/value").and_then(Value::as_u64)
                .or_else(|| fp.get("hardwareConcurrency").and_then(Value::as_u64))
                .unwrap_or(8);
            spoof_map.insert("hardwareConcurrency".into(), json!(hw));
        }
        if !scr_off {
            spoof_map.insert("screen".into(), json!({
                "width": s_w,
                "height": s_h,
                "availWidth": s_aw,
                "availHeight": s_ah,
                "colorDepth": s_cd,
            }));
        }
        if webgl_mode != "block" && (!gl_vendor.is_empty() || !gl_renderer.is_empty()) {
            // Firefox natively reports gl.VENDOR (7936)="Mozilla" and gl.RENDERER (7937)="Mozilla"
            let mut wm = serde_json::Map::new();
            wm.insert("7936".into(), json!("Mozilla"));
            wm.insert("7937".into(), json!("Mozilla"));
            if !gl_vendor.is_empty() {
                wm.insert("37445".into(), json!(gl_vendor));
            }
            if !gl_renderer.is_empty() {
                wm.insert("37446".into(), json!(gl_renderer));
            }
            spoof_map.insert("webgl".into(), Value::Object(wm.clone()));
            spoof_map.insert("webgl2".into(), Value::Object(wm));
        }
        if let Some(wr_s) = wr_opt.as_str() {
            spoof_map.insert("webRtc".into(), json!(wr_s));
        }
        if let Some(md) = sp.get("mediaDevices").and_then(Value::as_object) {
            let mut md_out = serde_json::Map::new();
            if let Some(v) = md.get("videoIn").and_then(Value::as_u64) {
                md_out.insert("videoIn".into(), json!(v));
            }
            if let Some(v) = md.get("audioIn").and_then(Value::as_u64) {
                md_out.insert("audioIn".into(), json!(v));
            }
            if let Some(v) = md.get("audioOut").and_then(Value::as_u64) {
                md_out.insert("audioOut".into(), json!(v));
            }
            if !md_out.is_empty() {
                spoof_map.insert("mediaDevices".into(), Value::Object(md_out));
            }
        }
        cdp_rpc(&mut ws, next_rpc_id(), "Kameleo.setSpoofingOptions", Value::Object(spoof_map)).await?;

        // 8e. Inject any pending offline/fresh cookies BEFORE navigating to startPage!
        if !cleanup.pending_cookies.is_empty() {
            let jcookies = normalize_cookies_for_juggler(&cleanup.pending_cookies);
            if !jcookies.is_empty() {
                if let Err(err) = cdp_rpc(&mut ws, next_rpc_id(), "Browser.setCookies", json!({"cookies": jcookies})).await {
                    tracing::warn!("Junglefox Browser.setCookies failed on startup for {profile_id}: {err}; restoring pending cookies");
                    let _ = restore_pending_session_cookies_offline(&pdir, &cleanup.pending_cookies);
                }
            }
            cleanup.pending_cookies.clear();
        }

        // 8f. Invoke `Kameleo.startPage` (including `"about:blank"` so Junglefox triggers
        //     `SessionStore.restoreLastSession()` cleanly when resuming a saved profile!)
        let start_page = bs
            .get("startPage")
            .and_then(Value::as_str)
            .and_then(normalize_startup_url)
            .unwrap_or_else(|| "about:blank".into());
        let _ = cdp_rpc(&mut ws, next_rpc_id(), "Kameleo.startPage", json!(start_page)).await;

        // Close bootstrap Juggler session cleanly — all spoofing/UA/TZ/locale/header overrides persist
        // on `defaultContext` / `KameleoHandler` and closing frees `PageHandler` for external automation!
        let _ = ws.close(None).await;

        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        let snap = RunningStatusSnapshot {
            profile_id: profile_id.to_string(),
            cdp_port: juggler_port,
            cdp_http_url: format!("http://127.0.0.1:{juggler_port}"),
            cdp_ws_url: juggler_ws_url.clone(),
            automation_protocol: "juggler".into(),
            kernel_path: firefox_exe.to_string_lossy().into_owned(),
            started_at,
            resolved_geo: resolved_geo.clone(),
            effective_webrtc: wr_opt.clone(),
            effective_timezone: tz_val.clone(),
        };
        {
            let mut map = self.running.lock().unwrap();
            if self.is_start_cancelled(profile_id, start_epoch) {
                drop(map);
                if let Some(ref mut ch) = cleanup.child {
                    let _ = ch.kill().await;
                }
                bail!("Profile start cancelled by stop request");
            }
            cleanup.armed = false;
            let inst = RunningInstance {
                profile_id: profile_id.to_string(),
                profile_dir: pdir,
                child: cleanup.child.take().unwrap(),
                cdp_port: juggler_port,
                cdp_ws_url: juggler_ws_url,
                automation_protocol: "juggler".into(),
                kernel_path: snap.kernel_path.clone(),
                started_at,
                proxy_tunnel: cleanup.proxy_tunnel.take(),
                webrtc_blackhole_tunnel: None,
                temp_kpp_dir: cleanup.temp_kpp_dir.take(),
                resolved_geo,
                effective_webrtc: wr_opt,
                effective_timezone: tz_val,
                emulation_shutdown: None,
                #[cfg(windows)]
                instance_job: cleanup.instance_job.take(),
            };
            map.insert(profile_id.to_string(), inst);
        }
        Ok(snap)
    }

    /// Persistent browser-level CDP emulation keeper:
    /// Grants geolocation permission globally and keeps `Emulation.setGeolocationOverride` +
    /// mobile touch/viewport overrides active across ALL existing and newly opened tabs!
    async fn spawn_cdp_emulation_keeper(
        &self,
        snap: &RunningStatusSnapshot,
        prof: &Value,
    ) -> Option<oneshot::Sender<()>> {
        let geo_mode = prof
            .pointer("/spoofing/geolocation/mode")
            .and_then(Value::as_str)
            .unwrap_or("off")
            .to_ascii_lowercase();
        let geo_coords: Option<(f64, f64, f64)> = if geo_mode == "manual" {
            let lat = prof.pointer("/spoofing/geolocation/latitude").and_then(Value::as_f64).unwrap_or(40.7128);
            let lng = prof.pointer("/spoofing/geolocation/longitude").and_then(Value::as_f64).unwrap_or(-74.0060);
            let acc = prof.pointer("/spoofing/geolocation/accuracy").and_then(Value::as_f64).unwrap_or(120.0);
            Some((lat, lng, acc))
        } else if geo_mode == "automatic" {
            snap.resolved_geo
                .as_ref()
                .map(|g| (g.latitude, g.longitude, 150.0))
        } else {
            None
        };
        let is_mobile = prof.pointer("/fingerprint/device/type").and_then(Value::as_str) == Some("mobile");
        if geo_coords.is_none() && !is_mobile {
            return None;
        }

        // Respect manual/off screen & maxTouchPoints spoofing for mobile emulation!
        #[derive(Clone, Copy)]
        struct MobileEmulCfg {
            metrics: Option<(u64, u64, f64)>,
            touch_points: Option<u64>,
        }
        let mobile_cfg = if is_mobile {
            let scr_mode = prof
                .pointer("/spoofing/screen/mode")
                .and_then(Value::as_str)
                .unwrap_or("automatic")
                .to_ascii_lowercase();
            let metrics = if scr_mode == "off" {
                None
            } else if scr_mode == "manual" {
                let w = prof
                    .pointer("/spoofing/screen/width")
                    .and_then(Value::as_u64)
                    .or_else(|| prof.pointer("/fingerprint/screen/width").and_then(Value::as_u64))
                    .unwrap_or(412);
                let h = prof
                    .pointer("/spoofing/screen/height")
                    .and_then(Value::as_u64)
                    .or_else(|| prof.pointer("/fingerprint/screen/height").and_then(Value::as_u64))
                    .unwrap_or(915);
                let dpr = prof
                    .pointer("/spoofing/screen/devicePixelRatio")
                    .and_then(Value::as_f64)
                    .or_else(|| prof.pointer("/fingerprint/screen/devicePixelRatio").and_then(Value::as_f64))
                    .unwrap_or(2.625);
                Some((w, h, dpr))
            } else {
                let w = prof.pointer("/fingerprint/screen/width").and_then(Value::as_u64).unwrap_or(412);
                let h = prof.pointer("/fingerprint/screen/height").and_then(Value::as_u64).unwrap_or(915);
                let dpr = prof.pointer("/fingerprint/screen/devicePixelRatio").and_then(Value::as_f64).unwrap_or(2.625);
                Some((w, h, dpr))
            };
            let touch_points = if prof
                .pointer("/spoofing/maxTouchPoints/mode")
                .and_then(Value::as_str)
                == Some("off")
            {
                None
            } else {
                Some(
                    prof.pointer("/spoofing/maxTouchPoints/value")
                        .and_then(Value::as_u64)
                        .or_else(|| prof.pointer("/fingerprint/maxTouchPoints").and_then(Value::as_u64))
                        .unwrap_or(5),
                )
            };
            Some(MobileEmulCfg { metrics, touch_points })
        } else {
            None
        };

        let Ok((mut ws, _)) = tokio_tungstenite::connect_async(&snap.cdp_ws_url).await else {
            return None;
        };

        let mut next_id: u64 = 1;
        let mut pending_ack_ids: HashSet<u64> = HashSet::new();
        if geo_coords.is_some() {
            // Use `Browser.setPermission` (NOT `Browser.grantPermissions`, which force-denies ALL other
            // permissions like `notifications`, causing `Notification.permission === "denied"` leaks!)
            let perm_id = next_id;
            next_id += 1;
            let req = json!({
                "id": perm_id,
                "method": "Browser.setPermission",
                "params": {
                    "permission": { "name": "geolocation" },
                    "setting": "granted"
                }
            });
            if ws.send(Message::Text(req.to_string().into())).await.is_ok() {
                pending_ack_ids.insert(perm_id);
            }
        }

        let attach_id = next_id;
        next_id += 1;
        let attach_req = json!({
            "id": attach_id,
            "method": "Target.setAutoAttach",
            "params": {
                "autoAttach": true,
                "waitForDebuggerOnStart": false,
                "flatten": true
            }
        });
        if ws.send(Message::Text(attach_req.to_string().into())).await.is_ok() {
            pending_ack_ids.insert(attach_id);
        }

        async fn apply_to_session<S>(
            ws: &mut S,
            next_id: &mut u64,
            session_id: &str,
            geo_coords: Option<(f64, f64, f64)>,
            mobile_cfg: Option<MobileEmulCfg>,
        ) -> Vec<u64>
        where
            S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
        {
            let mut sent_ids = Vec::new();
            if let Some((lat, lng, acc)) = geo_coords {
                let id = *next_id;
                *next_id += 1;
                let req = json!({
                    "id": id,
                    "sessionId": session_id,
                    "method": "Emulation.setGeolocationOverride",
                    "params": { "latitude": lat, "longitude": lng, "accuracy": acc }
                });
                if ws.send(Message::Text(req.to_string().into())).await.is_ok() {
                    sent_ids.push(id);
                }
            }
            if let Some(mcfg) = mobile_cfg {
                let mut cmds: Vec<(&str, Value)> = Vec::new();
                if let Some(tp) = mcfg.touch_points {
                    cmds.push((
                        "Emulation.setTouchEmulationEnabled",
                        json!({"enabled": true, "maxTouchPoints": tp}),
                    ));
                    cmds.push((
                        "Emulation.setEmitTouchEventsForMouse",
                        json!({"enabled": true, "configuration": "mobile"}),
                    ));
                }
                if let Some((w, h, dpr)) = mcfg.metrics {
                    let orient = if w > h {
                        json!({"type": "landscapePrimary", "angle": 90})
                    } else {
                        json!({"type": "portraitPrimary", "angle": 0})
                    };
                    cmds.push((
                        "Emulation.setDeviceMetricsOverride",
                        json!({
                            "width": w, "height": h, "deviceScaleFactor": dpr,
                            "mobile": true, "scale": 1, "screenWidth": w, "screenHeight": h,
                            "positionX": 0, "positionY": 0, "dontSetVisibleSize": false,
                            "screenOrientation": orient
                        }),
                    ));
                }
                for (method, params) in cmds {
                    let id = *next_id;
                    *next_id += 1;
                    let req = json!({
                        "id": id,
                        "sessionId": session_id,
                        "method": method,
                        "params": params
                    });
                    if ws.send(Message::Text(req.to_string().into())).await.is_ok() {
                        sent_ids.push(id);
                    }
                }
            }
            sent_ids
        }

        // Wait deterministically until Browser.setPermission, Target.setAutoAttach, AND ALL
        // initial page emulation commands across all pre-existing tabs are acknowledged by Chrome!
        let init_deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < init_deadline && !pending_ack_ids.is_empty() {
            let rem = init_deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, ws.next()).await {
                Ok(Some(Ok(Message::Text(txt)))) => {
                    if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                        if v.get("method").and_then(Value::as_str) == Some("Target.attachedToTarget") {
                            let ttype = v.pointer("/params/targetInfo/type").and_then(Value::as_str).unwrap_or("");
                            if ttype == "page" {
                                if let Some(sid) = v.pointer("/params/sessionId").and_then(Value::as_str) {
                                    let ids = apply_to_session(&mut ws, &mut next_id, sid, geo_coords, mobile_cfg).await;
                                    pending_ack_ids.extend(ids);
                                }
                            }
                        } else if let Some(ack_id) = v.get("id").and_then(Value::as_u64) {
                            pending_ack_ids.remove(&ack_id);
                        }
                    }
                }
                _ => break,
            }
        }

        let (tx, mut rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => {
                        let _ = ws.close(None).await;
                        break;
                    }
                    msg = ws.next() => {
                        match msg {
                            Some(Ok(Message::Text(txt))) => {
                                if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                                    if v.get("method").and_then(Value::as_str) == Some("Target.attachedToTarget") {
                                        let ttype = v.pointer("/params/targetInfo/type").and_then(Value::as_str).unwrap_or("");
                                        if ttype == "page" {
                                            if let Some(sid) = v.pointer("/params/sessionId").and_then(Value::as_str) {
                                                let _ = apply_to_session(&mut ws, &mut next_id, sid, geo_coords, mobile_cfg).await;
                                            }
                                        }
                                    }
                                }
                            }
                            Some(Ok(_)) => {}
                            _ => break,
                        }
                    }
                }
            }
        });

        Some(tx)
    }

    /// Execute a browser-level CDP command directly on Chrome's browser WebSocket (e.g. `Storage.*`).
    pub async fn cdp_call_browser(&self, snap: &RunningStatusSnapshot, method: &str, params: Value) -> Result<Value> {
        let (mut ws, _) = tokio_tungstenite::connect_async(&snap.cdp_ws_url).await?;
        let res = cdp_rpc(&mut ws, 1, method, params).await;
        let _ = ws.close(None).await;
        res
    }

    pub async fn cdp_call_page(&self, snap: &RunningStatusSnapshot, method: &str, params: Value) -> Result<Value> {
        let targets: Vec<Value> = self
            .http
            .get(format!("{}/json/list", snap.cdp_http_url))
            .send()
            .await?
            .json()
            .await?;
        let ws_url = targets
            .iter()
            .find(|t| t.get("type").and_then(Value::as_str) == Some("page"))
            .and_then(|t| t.get("webSocketDebuggerUrl").and_then(Value::as_str))
            .unwrap_or(&snap.cdp_ws_url);
        let (mut ws, _) = tokio_tungstenite::connect_async(ws_url).await?;
        let res = cdp_rpc(&mut ws, 1, method, params).await;
        let _ = ws.close(None).await;
        res
    }

    pub async fn stop_profile(&self, profile_id: &str) -> bool {
        let mut cancelled_in_flight = false;
        if self.is_starting(profile_id) {
            self.cancel_starting.lock().unwrap().insert(profile_id.to_string());
            cancelled_in_flight = true;
            let wait_deadline = Instant::now() + Duration::from_secs(8);
            while self.is_starting(profile_id) && Instant::now() < wait_deadline {
                sleep(Duration::from_millis(40)).await;
            }
        }
        let inst_opt = self.running.lock().unwrap().remove(profile_id);
        let Some(mut inst) = inst_opt else {
            return cancelled_in_flight;
        };
        if inst.is_alive() {
            // Send graceful Browser.close over CDP / Juggler so Chromium/Junglefox flushes Cookies cleanly
            if let Ok(Ok((mut ws, _))) = tokio::time::timeout(
                Duration::from_millis(1500),
                tokio_tungstenite::connect_async(&inst.cdp_ws_url),
            )
            .await
            {
                let _ = ws
                    .send(Message::Text(r#"{"id":1,"method":"Browser.close","params":{}}"#.into()))
                    .await;
                let _ = ws.close(None).await;
            }
            let deadline = Instant::now() + Duration::from_millis(4000);
            while Instant::now() < deadline {
                if !inst.is_alive() {
                    break;
                }
                sleep(Duration::from_millis(80)).await;
            }
        }
        if inst.is_alive() {
            let _ = inst.child.kill().await;
            let _ = inst.child.wait().await;
        }
        if let Some(ref mut t) = inst.proxy_tunnel {
            t.stop();
        }
        if let Some(ref mut t) = inst.webrtc_blackhole_tunnel {
            t.stop();
        }
        // Explicitly close the per-instance KillOnCloseJob BEFORE opening SQLite or removing temp KPP
        // so ALL child/network/storage/content helper processes exit and release Windows file locks!
        #[cfg(windows)]
        {
            drop(inst.instance_job.take());
        }
        let temp_kpp_dir = inst.temp_kpp_dir.take();
        drop(inst);
        if let Some(dir) = temp_kpp_dir {
            for attempt in 0..20 {
                match fs::remove_dir_all(&dir) {
                    Ok(()) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(_) if attempt < 19 => sleep(Duration::from_millis(50)).await,
                    Err(_) => break,
                }
            }
        }
        // Purge browser-flushed non-persistent session rows (`is_persistent=0` / `expiry=0`) after exit
        // so session cookies expire cleanly on browser close and never resurrect across restarts.
        if let Ok(pdir) = self.store.profile_dir(profile_id) {
            let _ = purge_session_cookies_offline(&pdir);
        }
        true
    }

    pub async fn stop_all(&self) {
        self.stop_all_epoch.fetch_add(1, Ordering::SeqCst);
        {
            let starting_ids: Vec<String> = self.starting.lock().unwrap().iter().cloned().collect();
            let mut cancel = self.cancel_starting.lock().unwrap();
            for id in starting_ids {
                cancel.insert(id);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            let pids: Vec<String> = self.running.lock().unwrap().keys().cloned().collect();
            if !pids.is_empty() {
                join_all(pids.iter().map(|pid| self.stop_profile(pid))).await;
            }
            let any_starting = !self.starting.lock().unwrap().is_empty();
            let any_running = !self.running.lock().unwrap().is_empty();
            if (!any_starting && !any_running) || Instant::now() >= deadline {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    }
}

async fn cdp_rpc<S>(ws: &mut S, id: u64, method: &str, params: Value) -> Result<Value>
where
    S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    let req = json!({"id": id, "method": method, "params": params});
    ws.send(Message::Text(req.to_string().into())).await?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem, ws.next()).await {
            Ok(Some(Ok(Message::Text(txt)))) => {
                if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                    if v.get("id").and_then(Value::as_u64) == Some(id) {
                        if let Some(err) = v.get("error") {
                            bail!("CDP error on {method}: {err}");
                        }
                        return Ok(v.get("result").cloned().unwrap_or(json!({})));
                    }
                }
            }
            Ok(Some(Ok(Message::Close(_)))) => {
                bail!("CDP WebSocket closed before response to {method}");
            }
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(e))) => {
                bail!("CDP WebSocket error waiting for {method}: {e}");
            }
            Ok(None) => {
                bail!("CDP WebSocket disconnected before response to {method}");
            }
            Err(_) => {
                bail!("CDP RPC timed out waiting for response to {method}");
            }
        }
    }
    bail!("CDP RPC timed out waiting for response to {method}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn test_windows_kill_on_close_job_creation() {
        let job = KillOnCloseJob::create();
        assert!(job.is_some(), "CreateJobObjectW + JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE must succeed");
    }

    #[test]
    fn test_cli_sanitizers_block_rce_and_flag_injection() {
        assert!(is_blocked_extra_arg("--gpu-launcher=calc.exe"));
        assert!(is_blocked_extra_arg("--renderer-cmd-prefix=cmd /c evil"));
        assert!(is_blocked_extra_arg("--utility-cmd-prefix=powershell"));
        assert!(is_blocked_extra_arg("--browser-subprocess-path=C:\\evil.exe"));
        assert!(is_blocked_extra_arg("--remote-allow-origins=*"));
        assert!(is_blocked_extra_arg("--disable-web-security"));
        assert!(is_blocked_extra_arg("--no-sandbox"));
        assert!(is_blocked_extra_arg("--host-resolver-rules=MAP * 127.0.0.1"));
        assert!(is_blocked_extra_arg("gpu-launcher=calc.exe"));
        assert!(!is_blocked_extra_arg("--mute-audio"));
        assert!(!is_blocked_extra_arg("--window-position=10,10"));

        assert!(!is_safe_startup_url("--remote-allow-origins=*"));
        assert!(!is_safe_startup_url("file:///C:/Windows/win.ini"));
        assert!(!is_safe_startup_url("chrome://settings"));
        assert!(!is_safe_startup_url("data:text/html,<script>alert(1)</script>"));
        assert!(is_safe_startup_url("https://example.com"));
        assert!(is_safe_startup_url("about:blank"));

        // Expanded CLI blocklist & single-dash normalization
        for blocked in [
            "--no-proxy-server",
            "--proxy-auto-detect",
            "--disable-features=KameleoWebGPU",
            "--enable-features=Foo",
            "--ignore-certificate-errors",
            "--ignore-certificate-errors-spki-list=abc",
            "--allow-file-access-from-files",
            "--ssl-key-log-file=C:\\keys.log",
            "--log-net-log=C:\\net.json",
            "--trace-startup-file=C:\\trace.json",
            "--disable-gpu-sandbox",
            "--single-process",
            "--no-zygote",
            "--load-and-launch-app=C:\\evil",
            "--js-flags=--expose-gc",
            "---no-sandbox",
            "--ppapi-plugin-launcher=calc.exe",
            "--auth-server-allowlist=*",
            "--use-file-for-fake-video-capture=C:\\secret.y4m",
            "--custom-devtools-frontend=https://evil.com",
            "--allow-insecure-localhost",
            "--explicitly-allowed-ports=25",
        ] {
            assert!(is_blocked_extra_arg(blocked), "expected {blocked} to be blocked");
            assert!(normalize_extra_arg(blocked).is_none());
        }
        assert_eq!(normalize_extra_arg("-mute-audio").as_deref(), Some("--mute-audio"));
        assert_eq!(normalize_extra_arg("mute-audio").as_deref(), Some("--mute-audio"));
        assert_eq!(normalize_extra_arg("--mute-audio").as_deref(), Some("--mute-audio"));

        // UNC extension paths rejected
        assert!(!is_safe_local_extension_path(r"\\evil.com\share\ext"));
        assert!(!is_safe_local_extension_path("//evil.com/share/ext"));
        assert!(!is_safe_local_extension_path(r"C:\ok\..\escape"));
        assert!(is_safe_local_extension_path(r"C:\extensions\my_ext"));

        // Custom preferences sanitizer blocks dangerous top-level AND nested keys
        let mut cur = serde_json::Map::new();
        let cp_val = json!({
            "download": {"default_directory": "C:\\evil"},
            "extensions": {"settings": {}},
            "proxy": {"mode": "direct"},
            "webrtc": {"ip_handling_policy": "default"},
            "safebrowsing": {"enabled": false},
            "protocol_handler": {"excluded_schemes": {"cmd": false}},
            "session": {"startup_urls": ["file:///C:/Windows/win.ini"]},
            "browser": {
                "enabled_labs_experiments": ["evil-flag"],
                "window_placement": {"maximized": true}
            },
            "profile": {
                "password_manager_enabled": true,
                "default_content_setting_values": {"geolocation": 1},
                "name": "SafeUser"
            },
            "intl": {"accept_languages": "en-US"}
        });
        insert_sanitized_custom_prefs(&mut cur, cp_val.as_object().unwrap());
        let cur_val = Value::Object(cur);
        assert!(cur_val.get("download").is_none());
        assert!(cur_val.get("extensions").is_none());
        assert!(cur_val.get("proxy").is_none());
        assert!(cur_val.get("webrtc").is_none());
        assert!(cur_val.get("safebrowsing").is_none());
        assert!(cur_val.get("protocol_handler").is_none());
        assert!(cur_val.get("session").is_none());
        assert!(cur_val.pointer("/browser/enabled_labs_experiments").is_none());
        assert_eq!(cur_val.pointer("/browser/window_placement/maximized").and_then(Value::as_bool), Some(true));
        assert!(cur_val.pointer("/profile/password_manager_enabled").is_none());
        assert!(cur_val.pointer("/profile/default_content_setting_values").is_none());
        assert_eq!(cur_val.pointer("/profile/name").and_then(Value::as_str), Some("SafeUser"));
        assert_eq!(cur_val.pointer("/intl/accept_languages").and_then(Value::as_str), Some("en-US"));

        assert!(!is_safe_proxy_host("1.2.3.4 , EXCLUDE *"));
        assert!(!is_safe_proxy_host("1.2.3.4\r\nX-Injected: 1"));
        assert!(!is_safe_proxy_host("[not-ipv6]"));
        assert!(!is_safe_proxy_host("foo[bar]"));
        assert!(is_safe_proxy_host("proxy.example.com"));
        assert!(is_safe_proxy_host("2001:db8::1"));
        assert!(is_safe_proxy_host("[2001:db8::1]"));
        assert_eq!(format_host_port("2001:db8::1", 1080), "[2001:db8::1]:1080");
    }

    #[test]
    fn test_build_opts_and_flags_fixes_dpr_screen_off_webgpu_lang_voices_arch_and_webrtc() {
        let tmp = std::env::temp_dir().join(format!("km_rt_opts_{}", uuid::Uuid::new_v4()));
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let dummy_exe = tmp.join("chrome.exe");

        // 1. DPR == 1.0 ALWAYS passes --force-device-scale-factor=1; short language="fr" with empty languages -> "fr" (not "fr,fr" or "en-US,en"), French voices; webglMeta=off keeps KameleoWebGPU enabled!
        let fp_win = crate::fingerprint::generate_fingerprint(None, Default::default());
        let prof1 = json!({
            "id": "p1",
            "name": "P1",
            "fingerprint": fp_win,
            "spoofing": {
                "language": "fr",
                "languages": "",
                "webglMeta": {"mode": "off"},
                "webgpu": {"mode": "automatic", "block": false},
                "screen": {"mode": "automatic"},
                "webrtc": {"mode": "manual", "publicIp": "203.0.113.10"}
            },
            "proxy": {"scheme": "http", "host": "127.0.0.1", "port": 8080},
            "browserSettings": {"arguments": ["-mute-audio", "--no-proxy-server"]}
        });
        let (opts1, _, args1) = build_opts_and_flags_with_udp(
            &prof1, &cfg, None, 9222, &dummy_exe, &tmp, &tmp, None, false,
        );
        assert!(args1.contains(&"--force-device-scale-factor=1".to_string()));
        assert!(args1.contains(&"--mute-audio".to_string()));
        assert!(!args1.contains(&"---mute-audio".to_string()));
        assert!(!args1.contains(&"--no-proxy-server".to_string()));
        assert!(args1.contains(&"--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string()));
        assert!(!args1.iter().any(|a| a.contains("KameleoWebGPU")), "webglMeta=off must NOT disable KameleoWebGPU");
        assert_eq!(opts1["languages"], "fr");
        assert_eq!(opts1["speechSynthesisVoice"][0]["lang"], "fr-FR");

        // 1a. Manual language="en-GB" with stale languages="en-US,en" must NOT keep "en-US,en"!
        let mut prof1_gb = prof1.clone();
        prof1_gb["spoofing"]["language"] = json!("en-GB");
        prof1_gb["spoofing"]["languages"] = json!("en-US,en");
        let (opts1_gb, _, _) = build_opts_and_flags_with_udp(
            &prof1_gb, &cfg, None, 9222, &dummy_exe, &tmp, &tmp, None, false,
        );
        assert_eq!(opts1_gb["language"], "en-GB");
        assert_eq!(opts1_gb["languages"], "en-GB,en");

        // 1b. With a local blackhole SOCKS5 UDP sink port, spoofed WebRTC IP routes UDP to loopback
        //     blackhole WITHOUT disabling host candidate SDP IP rewrite!
        let (opts1b, _, args1b) = build_opts_and_flags_with_webrtc(
            &prof1, &cfg, None, Some(55555), 9222, &dummy_exe, &tmp, &tmp, None, false,
        );
        assert_eq!(opts1b["webRtcSocks5UdpEnabled"], true);
        assert_eq!(opts1b["socks5Proxy"], json!({"scheme": "socks5", "host": "127.0.0.1", "port": 55555}));
        assert!(!args1b.contains(&"--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string()));

        // 2. screen.mode == "off" sets opts.screen=null and omits --window-size & --force-device-scale-factor
        let prof2 = json!({
            "id": "p2",
            "name": "P2",
            "fingerprint": fp_win,
            "spoofing": {
                "screen": {"mode": "off"},
                "webgpu": {"mode": "block", "block": true},
                "webrtc": {"mode": "automatic"}
            },
            "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": 1080, "webrtcSocks5Udp": true},
            "browserSettings": {}
        });
        let (opts2, _, args2) = build_opts_and_flags_with_udp(
            &prof2, &cfg, Some(1081), 9223, &dummy_exe, &tmp, &tmp, None, true,
        );
        assert!(opts2["screen"].is_null(), "screen.mode=off must set opts.screen=null");
        assert!(!args2.iter().any(|a| a.starts_with("--window-size=")));
        assert!(!args2.iter().any(|a| a.starts_with("--force-device-scale-factor=")));
        assert!(args2.iter().any(|a| a.contains("KameleoWebGPU")), "webgpu.block=true must disable KameleoWebGPU");
        assert!(!args2.iter().any(|a| a.contains("disable_non_proxied_udp")), "UDP-capable SOCKS5 must NOT disable UDP");
        assert_eq!(opts2["webRtcSocks5UdpEnabled"], true);

        // 3. macOS manual webglMeta switch (Apple Silicon <-> Intel) syncs userAgent.metadata.architecture
        let fp_mac = crate::fingerprint::generate_fingerprint(
            None,
            crate::fingerprint::GenerateFpParams { os_family: "macos".into(), ..Default::default() },
        );
        let prof_mac_intel = json!({
            "id": "p3",
            "name": "MacIntelManual",
            "fingerprint": fp_mac,
            "spoofing": {
                "webglMeta": {
                    "mode": "manual",
                    "vendor": "Google Inc. (Intel Inc.)",
                    "renderer": "ANGLE (Intel Inc., Intel(R) UHD Graphics 630, OpenGL 4.1)"
                }
            },
            "proxy": {"scheme": "none"},
            "browserSettings": {}
        });
        let (opts3, _, _) = build_opts_and_flags_with_udp(
            &prof_mac_intel, &cfg, None, 9224, &dummy_exe, &tmp, &tmp, None, false,
        );
        assert_eq!(opts3.pointer("/userAgent/metadata/architecture").and_then(Value::as_str), Some("x86"));

        let prof_mac_arm = json!({
            "id": "p4",
            "name": "MacArmManual",
            "fingerprint": fp_mac,
            "spoofing": {
                "webglMeta": {
                    "mode": "manual",
                    "vendor": "Google Inc. (Apple)",
                    "renderer": "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Max, Unspecified Version)"
                }
            },
            "proxy": {"scheme": "none"},
            "browserSettings": {}
        });
        let (opts4, _, _) = build_opts_and_flags_with_udp(
            &prof_mac_arm, &cfg, None, 9225, &dummy_exe, &tmp, &tmp, None, false,
        );
        assert_eq!(opts4.pointer("/userAgent/metadata/architecture").and_then(Value::as_str), Some("arm"));

        // 4. Bare-domain startup URL normalization upgrades safe hostnames to https:// while blocking dangerous schemes/flags
        assert_eq!(normalize_startup_url("about:blank").as_deref(), Some("about:blank"));
        assert_eq!(normalize_startup_url("https://iphey.com").as_deref(), Some("https://iphey.com"));
        assert_eq!(normalize_startup_url("http://127.0.0.1:8080/ok").as_deref(), Some("http://127.0.0.1:8080/ok"));
        assert_eq!(normalize_startup_url("example.com").as_deref(), Some("https://example.com"));
        assert_eq!(normalize_startup_url("app.example.com/login?a=1").as_deref(), Some("https://app.example.com/login?a=1"));
        assert_eq!(normalize_startup_url("localhost:3000/test").as_deref(), Some("https://localhost:3000/test"));
        assert_eq!(normalize_startup_url("javascript:alert(1)"), None);
        assert_eq!(normalize_startup_url("file:///C:/Windows/win.ini"), None);
        assert_eq!(normalize_startup_url("chrome://settings"), None);
        assert_eq!(normalize_startup_url("data:text/html,hi"), None);
        assert_eq!(normalize_startup_url("--disable-web-security"), None);
        assert_eq!(normalize_startup_url("bad url with space.com"), None);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_v550_chroma158_quic_safari27_cross_major_and_junglefox_userjs() {
        let tmp = std::env::temp_dir().join(format!("km_rt_v550_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(tmp.join("k158/browser")).unwrap();
        fs::create_dir_all(tmp.join("k156/browser")).unwrap();
        fs::write(tmp.join("k158/browser/158.0.8127.37.manifest"), b"<assembly/>").unwrap();
        fs::write(tmp.join("k156/browser/156.0.8078.36.manifest"), b"<assembly/>").unwrap();
        let exe158 = tmp.join("k158/browser/chrome.exe");
        let exe156 = tmp.join("k156/browser/chrome.exe");
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);

        // 1. Chroma 158 QUIC over SOCKS5 UDP truth table
        let fp156 = crate::fingerprint::generate_fingerprint(
            None,
            crate::fingerprint::GenerateFpParams {
                os_family: "windows".into(),
                browser_product: "chrome".into(),
                major_version: 156,
                full_version: "156.0.8078.36".into(),
                ..Default::default()
            },
        );
        let prof_quic = json!({
            "id": "q1",
            "name": "QuicSocks",
            "fingerprint": fp156,
            "spoofing": {"webrtc": {"mode": "automatic"}},
            "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": 1080, "webrtcSocks5Udp": true, "quicSocks5Udp": true},
            "browserSettings": {}
        });
        // 1a. Chroma 158 + SOCKS5 + UDP ok + quicSocks5Udp=true + no blackhole -> QUIC enabled & NO --disable-quic
        //     ALSO verifies cross-major 156 -> 158 UA & GREASE alignment!
        let (opts_q1, _, args_q1) = build_opts_and_flags_with_webrtc(
            &prof_quic, &cfg, Some(1081), None, 9230, &exe158, &tmp, &tmp, None, true,
        );
        assert_eq!(opts_q1["quicSocks5UdpEnabled"], true);
        assert!(!args_q1.contains(&"--disable-quic".to_string()));
        assert_eq!(opts_q1.pointer("/userAgent/metadata/fullVersion").and_then(Value::as_str), Some("158.0.8127.37"));
        assert!(opts_q1.pointer("/userAgent/full").and_then(Value::as_str).unwrap().contains("Chrome/158.0.8127.37"));
        assert!(opts_q1.pointer("/userAgent/reduced").and_then(Value::as_str).unwrap().contains("Chrome/158.0.0.0"));

        // 1b. Same profile on Chroma 156 (<158) -> QUIC disabled & --disable-quic present
        let (opts_q2, _, args_q2) = build_opts_and_flags_with_webrtc(
            &prof_quic, &cfg, Some(1081), None, 9231, &exe156, &tmp, &tmp, None, true,
        );
        assert_eq!(opts_q2["quicSocks5UdpEnabled"], false);
        assert!(args_q2.contains(&"--disable-quic".to_string()));

        // 1c. Chroma 158 + SOCKS5 TCP-only (upstream_socks5_udp_ok = false) -> QUIC disabled & --disable-quic
        let (opts_q3, _, args_q3) = build_opts_and_flags_with_webrtc(
            &prof_quic, &cfg, Some(1081), None, 9232, &exe158, &tmp, &tmp, None, false,
        );
        assert_eq!(opts_q3["quicSocks5UdpEnabled"], false);
        assert!(args_q3.contains(&"--disable-quic".to_string()));

        // 1d. Chroma 158 + explicit additionalOptions kameleo:quicSocks5Udp=false -> QUIC disabled
        let mut prof_q_off = prof_quic.clone();
        prof_q_off["browserSettings"]["additionalOptions"] = json!([{"key": "kameleo:quicSocks5Udp", "value": false}]);
        let (opts_q4, _, args_q4) = build_opts_and_flags_with_webrtc(
            &prof_q_off, &cfg, Some(1081), None, 9233, &exe158, &tmp, &tmp, None, true,
        );
        assert_eq!(opts_q4["quicSocks5UdpEnabled"], false);
        assert!(args_q4.contains(&"--disable-quic".to_string()));

        // 2. Safari 27 on Chroma 158 hides all 7 Chrome-only features (including DevicePosture) & keeps Safari UA
        let fp_saf = crate::fingerprint::generate_fingerprint(
            None,
            crate::fingerprint::GenerateFpParams {
                os_family: "macos".into(),
                browser_product: "safari".into(),
                major_version: 27,
                full_version: "27.0.1".into(),
                ..Default::default()
            },
        );
        let prof_saf = json!({
            "id": "s1",
            "name": "Safari27",
            "fingerprint": fp_saf,
            "spoofing": {},
            "proxy": {"scheme": "none"},
            "browserSettings": {}
        });
        let (opts_saf, _, args_saf) = build_opts_and_flags_with_webrtc(
            &prof_saf, &cfg, None, None, 9234, &exe158, &tmp, &tmp, None, false,
        );
        assert!(opts_saf["userAgent"]["full"].as_str().unwrap().contains("Version/27.0.1 Safari/605.1.15"));
        assert!(opts_saf["userAgent"]["metadata"].is_null());
        assert_eq!(opts_saf["webglNoise"], false);
        assert_eq!(opts_saf["webgl"]["37445"], "Apple Inc.");
        assert_eq!(opts_saf["webgl"]["37446"], "Apple GPU");
        let df = args_saf.iter().find(|a| a.starts_with("--disable-features=")).unwrap();
        for feat in [
            "KameleoUserAgentClientHint",
            "KameleoDeviceMemory",
            "KameleoScreenDetails",
            "KameleoNetworkInformation",
            "KameleoBattery",
            "WebBluetooth",
            "DevicePosture",
        ] {
            assert!(df.contains(feat), "Safari 27 must disable {feat}, got {df}");
        }

        // 3. Junglefox user.js generation: SOCKS5 remote DNS + WebRTC block + blocked dangerous custom prefs
        let custom_prefs_val = json!({
            "network.proxy.type": 0,
            "media.peerconnection.enabled": true,
            "security.sandbox.content.level": 0,
            "ui.prefersReducedMotion": 1
        });
        let custom_prefs = custom_prefs_val.as_object();
        let fonts = vec!["Arial".to_string(), "Segoe UI".to_string()];
        let ujs = build_junglefox_user_js(
            true,
            false,
            false,
            true,
            false,
            true,
            Some(&fonts),
            Some(10899),
            None,
            custom_prefs,
        );
        assert!(ujs.contains(r#"user_pref("network.proxy.type", 1);"#));
        assert!(ujs.contains(r#"user_pref("network.proxy.socks", "127.0.0.1");"#));
        assert!(ujs.contains(r#"user_pref("network.proxy.socks_port", 10899);"#));
        assert!(ujs.contains(r#"user_pref("network.proxy.socks_remote_dns", true);"#));
        assert!(ujs.contains(r#"user_pref("media.peerconnection.enabled", false);"#));
        assert!(ujs.contains(r#"user_pref("ui.prefersReducedMotion", 1);"#));
        assert!(!ujs.contains(r#"user_pref("network.proxy.type", 0);"#));
        assert!(!ujs.contains(r#"user_pref("media.peerconnection.enabled", true);"#));
        assert!(!ujs.contains("security.sandbox.content.level"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_v1_v3_v6_b2_b3_security_hardening_in_runtime() {
        // V1: proxy.scheme allowlist
        assert!(is_valid_proxy_scheme("none"));
        assert!(is_valid_proxy_scheme("http"));
        assert!(is_valid_proxy_scheme("HTTPS"));
        assert!(is_valid_proxy_scheme("socks5"));
        assert!(is_valid_proxy_scheme("ssh"));
        assert!(!is_valid_proxy_scheme("direct://"));
        assert!(!is_valid_proxy_scheme("socks5;direct://"));
        assert!(!is_valid_proxy_scheme("http://evil.com:80;socks5"));

        // B3: strict u16 port validation
        assert_eq!(parse_strict_proxy_port(&json!({"port": 8080})).unwrap(), 8080);
        assert_eq!(parse_strict_proxy_port(&json!({"port": 65535})).unwrap(), 65535);
        assert!(parse_strict_proxy_port(&json!({"port": 65536})).is_err());
        assert!(parse_strict_proxy_port(&json!({"port": 70000})).is_err());
        assert!(parse_strict_proxy_port(&json!({"port": -1})).is_err());
        assert!(parse_strict_proxy_port(&json!({"port": "8080"})).is_err());

        // V6: strict RFC 1123 / IP proxy host + missing dangerous Chrome flags
        assert!(!is_safe_proxy_host("*"));
        assert!(!is_safe_proxy_host("*.example.com"));
        assert!(!is_safe_proxy_host("1.2.3.4 EXCLUDE *"));
        for flag in [
            "--host-rules=MAP * 127.0.0.1",
            "--crash-server-url=https://evil.example",
            "--variations-server-url=https://evil.example",
            "--lang=zh-CN",
            "--no-sandbox-and-elevated",
            "--disable-seccomp-sandbox",
            "--disable-site-isolation-for-policy",
            "--extensions-install-verification=off",
            "--allowlisted-extension-id=abc",
            "--whitelisted-extension-id=abc",
            "--gpu-startup-dialog",
            "--renderer-startup-dialog",
        ] {
            assert!(is_blocked_extra_arg(flag), "expected {flag} to be blocked");
            assert!(normalize_extra_arg(flag).is_none());
        }

        assert!(normalize_extra_arg("/no-sandbox").is_none());
        assert!(normalize_extra_arg("https://evil.example").is_none());

        // V3: Firefox CLI rejects `/` Windows prefix flags, positional URLs, and RCE/file-write flags, and blocks expanded prefs
        for bad_ff_arg in [
            "/juggler-pipe",
            "/profile",
            "/marionette",
            "https://evil.example",
            "file:///C:/Windows/win.ini",
            "-url=https://evil.example",
            "--new-tab=https://evil.example",
            "-devtools",
            "--remote-debugging-pipe",
            "--greomni=C:\\evil.ja",
            "--appomni=C:\\evil.ja",
            "--override=C:\\evil.ini",
            "--screenshot=C:\\evil.png",
            "--recording-output=C:\\evil.rec",
            "--UILocale=zh-CN",
            "--remote=openURL(https://evil.example)",
            "--install-global-extension=C:\\ext",
        ] {
            assert!(
                normalize_firefox_extra_arg(bad_ff_arg).is_none(),
                "expected Firefox arg {bad_ff_arg} to be rejected"
            );
        }
        assert_eq!(normalize_firefox_extra_arg("--mute-audio").as_deref(), Some("--mute-audio"));

        for bad_ff_pref in [
            "devtools.debugger.remote-enabled",
            "network.trr.mode",
            "network.dns.disableIPv6",
            "network.automatic-ntlm-auth.trusted-uris",
            "network.protocol-handler.expose-all",
            "marionette.enabled",
            "remote.enabled",
            "security.enterprise_roots.enabled",
            "media.gmp-provider.enabled",
            "toolkit.legacyUserProfileCustomizations.stylesheets",
            "permissions.default.geo",
        ] {
            assert!(
                is_blocked_firefox_pref(bad_ff_pref),
                "expected Firefox pref {bad_ff_pref} to be blocked"
            );
        }

        // B2: When effective relay UDP is false (blackhole mode), Chroma 158 MUST set quicSocks5UdpEnabled=false & pass --disable-quic!
        let tmp = std::env::temp_dir().join(format!("km_rt_b2_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(tmp.join("k158/browser")).unwrap();
        fs::write(tmp.join("k158/browser/158.0.8127.37.manifest"), b"<assembly/>").unwrap();
        let exe158 = tmp.join("k158/browser/chrome.exe");
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let fp = crate::fingerprint::generate_fingerprint(None, Default::default());
        let prof_b2 = json!({
            "id": "b2",
            "name": "B2BlackholeQuic",
            "fingerprint": fp,
            "spoofing": {"webrtc": {"mode": "automatic"}},
            "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": 1080, "webrtcSocks5Udp": false, "quicSocks5Udp": true},
            "browserSettings": {}
        });
        let (opts_b2, _, args_b2) = build_opts_and_flags_with_webrtc(
            &prof_b2, &cfg, Some(1081), None, 9240, &exe158, &tmp, &tmp, None, false,
        );
        assert_eq!(opts_b2["quicSocks5UdpEnabled"], false);
        assert!(args_b2.contains(&"--disable-quic".to_string()));

        // Safari 27 disables all 7 Chrome-only feature flags natively
        let fp_saf = crate::fingerprint::generate_fingerprint(
            None,
            crate::fingerprint::GenerateFpParams {
                os_family: "macos".into(),
                browser_product: "safari".into(),
                major_version: 27,
                full_version: "27.0.1".into(),
                ..Default::default()
            },
        );
        let prof_saf = json!({"id": "s2", "name": "SafHide", "fingerprint": fp_saf, "spoofing": {}, "proxy": {"scheme": "none"}, "browserSettings": {}});
        let (_, _, args_saf) = build_opts_and_flags_with_webrtc(
            &prof_saf, &cfg, None, None, 9241, &exe158, &tmp, &tmp, None, false,
        );
        let df = args_saf.iter().find(|a| a.starts_with("--disable-features=")).unwrap();
        for feat in ["KameleoDeviceMemory", "KameleoScreenDetails", "KameleoBattery", "WebBluetooth", "KameleoNetworkInformation", "KameleoUserAgentClientHint", "DevicePosture"] {
            assert!(df.contains(feat), "Safari must disable {feat}: {df}");
        }

        // Invalid proxy.scheme in tampered profile NEVER interpolates into --proxy-server!
        let prof_evil_scheme = json!({
            "id": "e1",
            "name": "EvilScheme",
            "fingerprint": fp,
            "spoofing": {},
            "proxy": {"scheme": "direct://;http", "host": "1.2.3.4", "port": 8080},
            "browserSettings": {}
        });
        let (_, _, args_es) = build_opts_and_flags_with_webrtc(
            &prof_evil_scheme, &cfg, None, None, 9242, &exe158, &tmp, &tmp, None, false,
        );
        assert!(!args_es.iter().any(|a| a.starts_with("--proxy-server=")));

        // Junglefox audio="block" writes media.volume_scale="0.0" & least-privilege IC_PATH content sandbox whitelist
        let mut evil_prefs = serde_json::Map::new();
        evil_prefs.insert("security.sandbox.content.level".into(), json!(0));
        evil_prefs.insert("security.sandbox.content.read_path_whitelist".into(), json!(r"C:\"));
        let ujs_muted = build_junglefox_user_js_with_audio(
            true,
            false,
            true,
            true,
            false,
            false,
            false,
            None,
            None,
            None,
            Some(&evil_prefs),
            Some(Path::new(r"C:\tmp\prof1\ic")),
        );
        assert!(ujs_muted.contains(r#"user_pref("media.volume_scale", "0.0");"#));
        assert!(!ujs_muted.contains("security.sandbox.content.level"));
        assert!(ujs_muted.contains(r#"user_pref("security.sandbox.content.read_path_whitelist", "C:\\tmp\\prof1\\ic");"#));
        let ujs_no_ic = build_junglefox_user_js_with_audio(
            true, false, true, false, false, false, false, None, None, None, None, None,
        );
        assert!(ujs_no_ic.contains(r#"user_pref("security.sandbox.content.read_path_whitelist", "");"#));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_b6_cdp_rpc_returns_err_on_disconnect() {
        let srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = srv.accept().await {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                    let _ = ws.next().await;
                    let _ = ws.close(None).await;
                }
            }
        });
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}"))
            .await
            .unwrap();
        let res = cdp_rpc(&mut ws, 1, "Browser.getVersion", json!({})).await;
        assert!(res.is_err(), "cdp_rpc must return Err on abrupt WS disconnect, not Ok({{}})");
    }

    #[tokio::test]
    async fn test_p0_runtime_fail_closed_on_incomplete_proxy_row() {
        let tmp = std::env::temp_dir().join(format!("km_rt_fc_{}", uuid::Uuid::new_v4()));
        // Create fake kernel exe paths so start_profile / start_junglefox_profile reach proxy validation!
        let k_ch = tmp.join("kernels").join("chroma_158").join("chrome.exe");
        let k_ff = tmp.join("kernels").join("junglefox_158").join("firefox.exe");
        fs::create_dir_all(k_ch.parent().unwrap()).unwrap();
        fs::create_dir_all(k_ff.parent().unwrap()).unwrap();
        fs::write(&k_ch, b"").unwrap();
        fs::write(&k_ff, b"").unwrap();

        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg.clone()).unwrap();
        let rt = BrowserRuntimeManager::new(cfg, store.clone());

        // Insert legacy/tampered SQLite rows directly (port=0, empty host, non-string scheme, non-object proxy)
        // for BOTH chrome and firefox and verify all fail closed!
        let con = rusqlite::Connection::open(&store.db_path).unwrap();
        for (pid, bp, px_val) in [
            ("fc-chrome-port0", "chrome", json!({"scheme": "socks5", "host": "127.0.0.1", "port": 0, "username": "", "password": ""})),
            ("fc-chrome-nohost", "chrome", json!({"scheme": "socks5", "host": "", "port": 1080, "username": "", "password": ""})),
            ("fc-chrome-numscheme", "chrome", json!({"scheme": 123, "host": "127.0.0.1", "port": 1080})),
            ("fc-chrome-strproxy", "chrome", json!("socks5://127.0.0.1:1080")),
            ("fc-firefox-port0", "firefox", json!({"scheme": "socks5", "host": "127.0.0.1", "port": 0, "username": "", "password": ""})),
            ("fc-firefox-nohost", "firefox", json!({"scheme": "socks5", "host": "", "port": 1080, "username": "", "password": ""})),
            ("fc-firefox-numscheme", "firefox", json!({"scheme": 123, "host": "127.0.0.1", "port": 1080})),
            ("fc-firefox-strproxy", "firefox", json!("socks5://127.0.0.1:1080")),
        ] {
            let prof = json!({
                "id": pid,
                "name": pid,
                "folder": "Default",
                "tags": [],
                "notes": "",
                "createdAt": "2026-01-01T00:00:00Z",
                "updatedAt": "2026-01-01T00:00:00Z",
                "fingerprint": {"os": {"family": "windows", "platform": "Win32"}, "browser": {"product": bp, "major": 158}, "device": {"type": "desktop"}, "userAgent": {"full": "UA", "reduced": "UA"}},
                "spoofing": {},
                "proxy": px_val,
                "browserSettings": {"headless": true}
            });
            con.execute(
                "INSERT INTO profiles (id, name, folder, tags_json, notes, data_json, created_at, updated_at) VALUES (?1,?2,'Default','[]','',?3,'2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')",
                rusqlite::params![pid, pid, serde_json::to_string(&prof).unwrap()],
            )
            .unwrap();
            let err = rt.start_profile(pid).await.expect_err("incomplete/malformed proxy must fail closed");
            let msg = err.to_string().to_ascii_lowercase();
            assert!(
                msg.contains("fail-closed") || msg.contains("incomplete"),
                "expected fail-closed error for {pid}, got: {msg}"
            );
        }
        drop(con);
        let _ = fs::remove_dir_all(&tmp);
    }
}
