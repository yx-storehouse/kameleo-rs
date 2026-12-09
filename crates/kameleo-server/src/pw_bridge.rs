//! Built-in Junglefox Playwright pipe bridge (`kameleo-engine.exe --pw-bridge`).
//!
//! Bridges Playwright's NUL-delimited (`\0`) UTF-8 JSON pipe transport on FD 3
//! (bridge reads from Playwright) and FD 4 (bridge writes to Playwright) to the
//! local Kameleo gateway WebSocket (`/playwright/{id}` or `/cdp/{id}`), so no
//! standalone `pw-bridge.exe` or external CRT DLL is required.
//!
//! Security invariants:
//! - Never accepts a raw API token on the command line (neither `--token` flags
//!   nor `?token=...` URL query parameters; only `--token-file` or
//!   `KAMELEO_API_TOKEN`).
//! - Never prints tokens or URL query strings (`?token=...`) to stderr/stdout.
//! - Rejects non-loopback target hosts unless `KAMELEO_PW_BRIDGE_ALLOW_REMOTE=1`.
//! - Restricts target paths strictly to `/cdp/{id}` and `/playwright/{id}` with
//!   a canonical profile ID segment (no traversal, no control characters).
//! - Caps individual pipe & WebSocket frames at 64 MiB and rejects embedded NUL
//!   bytes on WebSocket -> pipe writes.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf, Prefix};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use rustls_pki_types::ServerName;
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderName, HeaderValue, HOST, ORIGIN};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use url::{Host, Url};

/// Maximum UTF-8 JSON frame size across both the pipe and WebSocket (64 MiB).
pub const MAX_PIPE_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Maximum token file size accepted by `--token-file` (4 KiB).
const MAX_TOKEN_FILE_BYTES: usize = 4096;

/// Substring awaited by Playwright's `Firefox.waitForReadyState` on stdout/stderr.
const READY_LINE: &str = "Juggler listening to the pipe\n";

/// Environment variable that opts into non-loopback `--pw-bridge` target hosts.
const ALLOW_REMOTE_ENV: &str = "KAMELEO_PW_BRIDGE_ALLOW_REMOTE";

/// Environment variable used when `--token-file` is omitted.
const API_TOKEN_ENV: &str = "KAMELEO_API_TOKEN";

/// WebSocket connect handshake timeout.
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Bounded async channel depth between pipe threads and the WS pump.
const PIPE_CHANNEL_CAP: usize = 1024;

/// Chunk size read per pipe syscall (64 KiB).
const PIPE_READ_CHUNK: usize = 64 * 1024;

/// Grace period given to the pipe writer to flush final replies (e.g. `Browser.close`).
const PIPE_WRITER_FLUSH_TIMEOUT: Duration = Duration::from_millis(500);

/// Bounded wait while repeatedly issuing `CancelIoEx` during pipe thread teardown.
const PIPE_CANCEL_TIMEOUT: Duration = Duration::from_millis(250);

/// Interval between `CancelIoEx` retries (closes preemption window before `ReadFile`).
const PIPE_CANCEL_TICK: Duration = Duration::from_millis(50);

/// Short wait when no OS cancellation callback exists (e.g. `--stdio`).
const PIPE_STDIO_SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(50);

/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` bit (`0x0400`).
#[cfg_attr(not(windows), allow(dead_code))]
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Windows `FILE_FLAG_OPEN_REPARSE_POINT` bit (`0x0020_0000`).
#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Returns `true` if any CLI argument after `argv[0]` requests `--pw-bridge` mode.
///
/// Scans **all** `args[1..]` because Playwright injects standard Firefox flags
/// (`-no-remote -wait-for-browser -foreground -profile <dir> -juggler-pipe`)
/// *before* caller-supplied `args`.
pub fn should_run_pw_bridge(args: &[String]) -> bool {
    args.iter().skip(1).any(|arg| is_pw_bridge_flag(arg))
}

#[inline]
fn is_pw_bridge_flag(arg: &str) -> bool {
    matches!(arg, "--pw-bridge" | "-pw-bridge")
        || arg.starts_with("--pw-bridge=")
        || arg.starts_with("-pw-bridge=")
}

#[inline]
fn is_known_bridge_flag(arg: &str) -> bool {
    is_pw_bridge_flag(arg)
        || is_raw_token_cli_flag(arg)
        || matches!(
            arg,
            "-target"
                | "--target"
                | "--token-file"
                | "--keep-open"
                | "--forward-close"
                | "--stdio"
        )
        || arg.starts_with("-target=")
        || arg.starts_with("--target=")
        || arg.starts_with("--token-file=")
}

#[inline]
fn is_raw_token_cli_flag(arg: &str) -> bool {
    let key = arg.split('=').next().unwrap_or(arg);
    key.eq_ignore_ascii_case("--token")
        || key.eq_ignore_ascii_case("-token")
        || key.eq_ignore_ascii_case("--api-token")
        || key.eq_ignore_ascii_case("-api-token")
        || key.eq_ignore_ascii_case("--api_token")
        || key.eq_ignore_ascii_case("-api_token")
        || key.eq_ignore_ascii_case("--access-token")
        || key.eq_ignore_ascii_case("-access-token")
        || key.eq_ignore_ascii_case("--access_token")
        || key.eq_ignore_ascii_case("-access_token")
        || key.eq_ignore_ascii_case("--auth-token")
        || key.eq_ignore_ascii_case("--auth_token")
        || key.eq_ignore_ascii_case("--kameleo-token")
        || key.eq_ignore_ascii_case("--kameleo_token")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BridgeConfig {
    ws_url: String,
    token_file: Option<PathBuf>,
    keep_open: bool,
    use_stdio: bool,
}

fn parse_bridge_args(args: &[String]) -> Result<BridgeConfig> {
    let mut saw_bridge = false;
    let mut ws_url: Option<String> = None;
    let mut token_file: Option<PathBuf> = None;
    let mut keep_open = true;
    let mut use_stdio = false;

    let mut set_ws_url = |candidate: String| -> Result<()> {
        let trimmed = candidate.trim();
        if let Ok(parsed) = Url::parse(trimmed) {
            if has_token_query_param(&parsed) {
                let redacted = redact_ws_url(trimmed);
                bail!(
                    "refusing token query parameter in WebSocket target URL; pass --token-file <path> or set {API_TOKEN_ENV}: {redacted}"
                );
            }
        }
        if ws_url.is_some() {
            bail!("multiple WebSocket target URLs passed to --pw-bridge");
        }
        ws_url = Some(candidate);
        Ok(())
    };

    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();

        if is_raw_token_cli_flag(arg) {
            bail!(
                "refusing raw API token on command line; pass --token-file <path> or set {API_TOKEN_ENV}"
            );
        }

        if let Some(val) = arg
            .strip_prefix("--pw-bridge=")
            .or_else(|| arg.strip_prefix("-pw-bridge="))
        {
            saw_bridge = true;
            if val.trim().is_empty() {
                bail!("--pw-bridge=<ws_url> requires a non-empty WebSocket URL");
            }
            set_ws_url(val.to_string())?;
            i += 1;
            continue;
        }

        if arg == "--pw-bridge" || arg == "-pw-bridge" {
            saw_bridge = true;
            if let Some(next) = args.get(i + 1) {
                if next == "-target" || next == "--target" {
                    let target = args
                        .get(i + 2)
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| anyhow!("{next} requires a WebSocket URL"))?;
                    set_ws_url(target.clone())?;
                    i += 3;
                    continue;
                }
                if let Some(val) = next
                    .strip_prefix("-target=")
                    .or_else(|| next.strip_prefix("--target="))
                {
                    if val.trim().is_empty() {
                        bail!("-target=<ws_url> requires a non-empty WebSocket URL");
                    }
                    set_ws_url(val.to_string())?;
                    i += 2;
                    continue;
                }
                // Consume the next argument as the URL unless it is another flag.
                if !is_known_bridge_flag(next) && !next.starts_with('-') && next != "about:blank" {
                    set_ws_url(next.clone())?;
                    i += 2;
                    continue;
                }
            }
            i += 1;
            continue;
        }

        if arg == "-target" || arg == "--target" {
            let target = args
                .get(i + 1)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("{arg} requires a WebSocket URL"))?;
            set_ws_url(target.clone())?;
            i += 2;
            continue;
        }

        if let Some(val) = arg
            .strip_prefix("-target=")
            .or_else(|| arg.strip_prefix("--target="))
        {
            if val.trim().is_empty() {
                bail!("-target=<ws_url> requires a non-empty WebSocket URL");
            }
            set_ws_url(val.to_string())?;
            i += 1;
            continue;
        }

        if arg == "--token-file" {
            let path = args
                .get(i + 1)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("--token-file requires a file path"))?;
            token_file = Some(PathBuf::from(path));
            i += 2;
            continue;
        }

        if let Some(val) = arg.strip_prefix("--token-file=") {
            if val.trim().is_empty() {
                bail!("--token-file=<path> requires a non-empty file path");
            }
            token_file = Some(PathBuf::from(val));
            i += 1;
            continue;
        }

        if arg == "--keep-open" {
            keep_open = true;
            i += 1;
            continue;
        }

        if arg == "--forward-close" {
            keep_open = false;
            i += 1;
            continue;
        }

        if arg == "--stdio" {
            use_stdio = true;
            i += 1;
            continue;
        }

        // Skip Playwright-injected Firefox two-token flags (`-profile <dir>`, `-P <name>`, etc.)
        if matches!(arg, "-profile" | "--profile" | "-P" | "-juggler") {
            if i + 1 < args.len() && !is_known_bridge_flag(&args[i + 1]) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        // Silently ignore remaining Playwright-injected Firefox flags (`-no-remote`,
        // `-wait-for-browser`, `-foreground`, `-juggler-pipe`, `-headless`, `-silent`, `about:blank`).
        i += 1;
    }

    if !saw_bridge {
        bail!("--pw-bridge flag not present");
    }
    let ws_url = ws_url
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("--pw-bridge requires a target WebSocket URL"))?;

    Ok(BridgeConfig {
        ws_url,
        token_file,
        keep_open,
        use_stdio,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ValidatedTarget {
    url: Url,
    scheme: String,
    authority: String,
    redacted: String,
}

/// Redacts query strings (e.g. `?token=...`), fragments, and any userinfo so
/// secrets never appear in stderr output or returned error strings.
pub(crate) fn redact_ws_url(raw: &str) -> String {
    if let Ok(mut parsed) = Url::parse(raw.trim()) {
        let had_query = parsed.query().is_some();
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
        parsed.set_query(None);
        parsed.set_fragment(None);
        let mut s = parsed.to_string();
        if had_query {
            s.push_str("?[REDACTED]");
        }
        return s;
    }
    let before_q = raw.split(['?', '#']).next().unwrap_or("");
    if let Some((scheme_part, rest)) = before_q.split_once("://") {
        // Fail closed on unparseable URLs: strip everything up to the last `@` so
        // userinfo credentials containing `@` or `/` can never leak in error output.
        let host_path = match rest.rfind('@') {
            Some(at) => &rest[at + 1..],
            None => rest,
        };
        let suffix = if raw.contains('?') { "?[REDACTED]" } else { "" };
        format!("{scheme_part}://{host_path}{suffix}")
    } else if raw.contains('?') {
        "<redacted-url>?[REDACTED]".to_string()
    } else {
        "<invalid-url>".to_string()
    }
}

fn is_loopback_host(host: &Host<&str>) -> bool {
    match host {
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
        Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
    }
}

fn is_valid_canonical_profile_id(seg: &str) -> bool {
    !seg.is_empty()
        && seg.len() <= 64
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn raw_path_has_suspicious_encoding(raw: &str) -> bool {
    let without_q = raw.split(['?', '#']).next().unwrap_or(raw);
    let Some((_, after_scheme)) = without_q.split_once("://") else {
        return true;
    };
    let Some(slash) = after_scheme.find('/') else {
        return true;
    };
    let raw_path = &after_scheme[slash..];
    if raw_path.contains('\\') || raw_path.contains('\0') {
        return true;
    }
    if raw_path.split('/').any(|seg| seg == "." || seg == "..") {
        return true;
    }
    let lower = raw_path.to_ascii_lowercase();
    lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%2e")
        || lower.contains("%00")
        || lower.contains("%0a")
        || lower.contains("%0d")
}

fn is_forbidden_token_param_key(key: &str) -> bool {
    let k = key.trim();
    k.eq_ignore_ascii_case("token")
        || k.eq_ignore_ascii_case("api_token")
        || k.eq_ignore_ascii_case("api-token")
        || k.eq_ignore_ascii_case("access_token")
        || k.eq_ignore_ascii_case("access-token")
        || k.eq_ignore_ascii_case("auth_token")
        || k.eq_ignore_ascii_case("auth-token")
        || k.eq_ignore_ascii_case("kameleo_token")
        || k.eq_ignore_ascii_case("kameleo-token")
        || k.eq_ignore_ascii_case("x-kameleo-token")
        || k.eq_ignore_ascii_case("x_kameleo_token")
}

fn has_token_query_param(parsed: &Url) -> bool {
    if parsed
        .query_pairs()
        .any(|(k, _)| is_forbidden_token_param_key(&k))
    {
        return true;
    }
    if let Some(q) = parsed.query() {
        for pair in q.split(['&', ';']) {
            let raw_key = pair.split('=').next().unwrap_or("");
            if is_forbidden_token_param_key(raw_key) {
                return true;
            }
            if let Some((decoded_key, _)) = url::form_urlencoded::parse(pair.as_bytes()).next() {
                if is_forbidden_token_param_key(&decoded_key) {
                    return true;
                }
            }
        }
    }
    false
}

fn validate_bridge_url(raw: &str, allow_remote: bool) -> Result<ValidatedTarget> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("WebSocket target URL is empty");
    }
    if trimmed.chars().any(|c| c.is_control()) {
        bail!("WebSocket target URL contains control characters");
    }
    let redacted = redact_ws_url(trimmed);
    let parsed = Url::parse(trimmed)
        .map_err(|_| anyhow!("invalid WebSocket target URL: {redacted}"))?;

    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "ws" && scheme != "wss" {
        bail!("unsupported URL scheme '{scheme}' (expected ws:// or wss://): {redacted}");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("refusing userinfo credentials in WebSocket target URL: {redacted}");
    }
    if parsed.fragment().is_some() {
        bail!("WebSocket target URL must not contain a fragment: {redacted}");
    }
    if has_token_query_param(&parsed) {
        bail!(
            "refusing token query parameter in WebSocket target URL; pass --token-file <path> or set {API_TOKEN_ENV}: {redacted}"
        );
    }

    let host = parsed
        .host()
        .ok_or_else(|| anyhow!("WebSocket target URL missing host: {redacted}"))?;
    if !allow_remote && !is_loopback_host(&host) {
        bail!(
            "refusing non-loopback --pw-bridge target ({redacted}); set {ALLOW_REMOTE_ENV}=1 to allow remote hosts"
        );
    }

    if raw_path_has_suspicious_encoding(trimmed) {
        bail!("refusing unsafe or traversal path in WebSocket target URL: {redacted}");
    }

    let path = parsed.path();
    let trimmed_path = path.strip_suffix('/').unwrap_or(path);
    let profile_id = trimmed_path
        .strip_prefix("/playwright/")
        .or_else(|| trimmed_path.strip_prefix("/cdp/"))
        .ok_or_else(|| {
            anyhow!(
                "refusing WebSocket target path outside /playwright/{{id}} or /cdp/{{id}}: {redacted}"
            )
        })?;
    if !is_valid_canonical_profile_id(profile_id) {
        bail!(
            "invalid profile id segment in WebSocket target URL (expected 1..=64 ASCII [A-Za-z0-9_-]): {redacted}"
        );
    }

    let host_str = match host {
        Host::Ipv6(ip) => format!("[{ip}]"),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Domain(d) => d.to_string(),
    };
    let authority = match parsed.port() {
        Some(port) => format!("{host_str}:{port}"),
        None => host_str,
    };

    Ok(ValidatedTarget {
        url: parsed,
        scheme,
        authority,
        redacted,
    })
}

fn allow_remote_from_env() -> bool {
    std::env::var(ALLOW_REMOTE_ENV)
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}

fn validate_token_str(raw: &str, source: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{source} is empty");
    }
    if trimmed.len() > MAX_TOKEN_FILE_BYTES {
        bail!("{source} exceeds maximum length ({MAX_TOKEN_FILE_BYTES} bytes)");
    }
    if trimmed.chars().any(|c| c.is_control()) {
        bail!("{source} contains invalid control characters");
    }
    Ok(trimmed.to_string())
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.']);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_reparse_point_attr(attrs: u32) -> bool {
    (attrs & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

fn validate_token_file_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        bail!("--token-file path is empty");
    }

    // Reject control chars (incl. NUL/CR/LF) and UNC / device / NT namespace prefixes
    // (`\\host\share`, `//host/share`, `\/...`, `/\...`, `\\.\...`, `\\?\...`, `\??\...`).
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let units: Vec<u16> = path.as_os_str().encode_wide().collect();
        if units.iter().any(|&u| u < 0x20 || u == 0x7F) {
            bail!("--token-file path contains invalid control characters");
        }
        let is_sep = |u: u16| u == b'\\' as u16 || u == b'/' as u16;
        if units.len() >= 2 && is_sep(units[0]) && is_sep(units[1]) {
            bail!("refusing UNC or device path for --token-file");
        }
        if units.len() >= 4
            && is_sep(units[0])
            && units[1] == b'?' as u16
            && units[2] == b'?' as u16
            && is_sep(units[3])
        {
            bail!("refusing NT object namespace path for --token-file");
        }
    }
    #[cfg(not(windows))]
    {
        let raw = path.to_string_lossy();
        if raw.chars().any(|c| c.is_control()) {
            bail!("--token-file path contains invalid control characters");
        }
        let bytes = raw.as_bytes();
        let is_sep = |b: u8| b == b'\\' || b == b'/';
        if bytes.len() >= 2 && is_sep(bytes[0]) && is_sep(bytes[1]) {
            bail!("refusing UNC or device path for --token-file");
        }
        if bytes.len() >= 4
            && is_sep(bytes[0])
            && bytes[1] == b'?'
            && bytes[2] == b'?'
            && is_sep(bytes[3])
        {
            bail!("refusing NT object namespace path for --token-file");
        }
    }

    for comp in path.components() {
        if let Component::Prefix(prefix) = comp {
            match prefix.kind() {
                Prefix::Disk(_) => {}
                Prefix::UNC(..)
                | Prefix::Verbatim(..)
                | Prefix::VerbatimUNC(..)
                | Prefix::VerbatimDisk(..)
                | Prefix::DeviceNS(..) => {
                    bail!("refusing UNC, verbatim, or device prefix for --token-file");
                }
            }
        }
    }

    if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
        if is_windows_reserved_device_name(fname) {
            bail!("refusing reserved device name for --token-file");
        }
    }

    Ok(())
}

fn open_token_file_safely(path: &Path) -> Result<File> {
    validate_token_file_path(path)?;

    let pre_meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("failed to inspect --token-file '{}'", path.display()))?;
    if pre_meta.file_type().is_symlink() {
        bail!("refusing symlink for --token-file");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if is_reparse_point_attr(pre_meta.file_attributes()) {
            bail!("refusing reparse point for --token-file");
        }
    }
    if !pre_meta.file_type().is_file() {
        bail!("--token-file must be a regular file");
    }
    if pre_meta.len() > MAX_TOKEN_FILE_BYTES as u64 {
        bail!("--token-file exceeds maximum size of {MAX_TOKEN_FILE_BYTES} bytes");
    }

    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_DISK};

        let f = OpenOptions::new()
            .read(true)
            .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .with_context(|| format!("failed to open --token-file '{}'", path.display()))?;
        let ftype = unsafe { GetFileType(f.as_raw_handle() as HANDLE) };
        if ftype != FILE_TYPE_DISK {
            bail!("--token-file must be a regular disk file");
        }
        let hmeta = f
            .metadata()
            .with_context(|| format!("failed to stat open --token-file '{}'", path.display()))?;
        if is_reparse_point_attr(hmeta.file_attributes()) || !hmeta.file_type().is_file() {
            bail!("refusing reparse point or non-regular --token-file");
        }
        if hmeta.len() > MAX_TOKEN_FILE_BYTES as u64 {
            bail!("--token-file exceeds maximum size of {MAX_TOKEN_FILE_BYTES} bytes");
        }
        f
    };

    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::MetadataExt;
        let f = OpenOptions::new()
            .read(true)
            .open(path)
            .with_context(|| format!("failed to open --token-file '{}'", path.display()))?;
        let hmeta = f
            .metadata()
            .with_context(|| format!("failed to stat open --token-file '{}'", path.display()))?;
        if !hmeta.file_type().is_file()
            || hmeta.dev() != pre_meta.dev()
            || hmeta.ino() != pre_meta.ino()
        {
            bail!("refusing swapped or non-regular --token-file");
        }
        if hmeta.len() > MAX_TOKEN_FILE_BYTES as u64 {
            bail!("--token-file exceeds maximum size of {MAX_TOKEN_FILE_BYTES} bytes");
        }
        f
    };

    #[cfg(all(not(windows), not(unix)))]
    let file = {
        let f = OpenOptions::new()
            .read(true)
            .open(path)
            .with_context(|| format!("failed to open --token-file '{}'", path.display()))?;
        let hmeta = f
            .metadata()
            .with_context(|| format!("failed to stat open --token-file '{}'", path.display()))?;
        if !hmeta.file_type().is_file() {
            bail!("--token-file must be a regular file");
        }
        if hmeta.len() > MAX_TOKEN_FILE_BYTES as u64 {
            bail!("--token-file exceeds maximum size of {MAX_TOKEN_FILE_BYTES} bytes");
        }
        f
    };

    Ok(file)
}

fn load_bridge_token(
    token_file: Option<&Path>,
    env_token: Option<String>,
) -> Result<Option<String>> {
    if let Some(path) = token_file {
        let file = open_token_file_safely(path)?;
        let mut buf = Vec::with_capacity(128);
        file.take((MAX_TOKEN_FILE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .with_context(|| format!("failed to read --token-file '{}'", path.display()))?;
        if buf.len() > MAX_TOKEN_FILE_BYTES {
            bail!("--token-file exceeds maximum size of {MAX_TOKEN_FILE_BYTES} bytes");
        }
        let text = String::from_utf8(buf)
            .map_err(|_| anyhow!("--token-file does not contain valid UTF-8"))?;
        let stripped = text.strip_prefix('\u{feff}').unwrap_or(&text);
        return Ok(Some(validate_token_str(stripped, "--token-file")?));
    }

    if let Some(raw) = env_token {
        if raw.trim().is_empty() {
            return Ok(None);
        }
        return Ok(Some(validate_token_str(&raw, API_TOKEN_ENV)?));
    }

    Ok(None)
}

fn build_ws_request(
    target: &ValidatedTarget,
    token: Option<&str>,
) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request> {
    let mut req = target
        .url
        .as_str()
        .into_client_request()
        .map_err(|_| anyhow!("failed to build WebSocket upgrade request for {}", target.redacted))?;

    let host_val = HeaderValue::from_str(&target.authority)
        .map_err(|_| anyhow!("invalid Host header derived from {}", target.redacted))?;
    req.headers_mut().insert(HOST, host_val);

    if let Some(tok) = token {
        let tok_val = HeaderValue::from_str(tok)
            .map_err(|_| anyhow!("API token contains invalid HTTP header bytes"))?;
        req.headers_mut()
            .insert(HeaderName::from_static("x-kameleo-token"), tok_val);

        let origin_scheme = if target.scheme == "wss" { "https" } else { "http" };
        let origin_str = format!("{origin_scheme}://{}", target.authority);
        let origin_val = HeaderValue::from_str(&origin_str)
            .map_err(|_| anyhow!("invalid Origin header derived from {}", target.redacted))?;
        req.headers_mut().insert(ORIGIN, origin_val);
    } else {
        // Omit Origin when unauthenticated so security_guard treats this as a
        // non-browser same-user loopback client in non-strict mode.
        req.headers_mut().remove(ORIGIN);
    }

    Ok(req)
}

/// Incremental NUL (`0x00`) delimited UTF-8 frame decoder with a hard byte cap.
#[derive(Debug)]
struct NulFrameDecoder {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl NulFrameDecoder {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(4096),
            max_bytes,
        }
    }

    /// Appends `chunk` and returns all complete NUL-terminated UTF-8 frames.
    /// Empty consecutive delimiters (`\0\0`) are skipped cleanly.
    fn push(&mut self, mut chunk: &[u8]) -> Result<Vec<String>> {
        let mut out = Vec::new();
        while !chunk.is_empty() {
            if let Some(nul_pos) = chunk.iter().position(|&b| b == 0) {
                let piece = &chunk[..nul_pos];
                let frame_len = self
                    .buf
                    .len()
                    .checked_add(piece.len())
                    .ok_or_else(|| anyhow!("pipe frame length overflow"))?;
                if frame_len > self.max_bytes {
                    self.buf.clear();
                    bail!("pipe frame exceeded {} byte limit", self.max_bytes);
                }
                if frame_len > 0 {
                    if self.buf.is_empty() {
                        let s = std::str::from_utf8(piece)
                            .map_err(|_| anyhow!("pipe frame is not valid UTF-8"))?;
                        out.push(s.to_owned());
                    } else {
                        self.buf.extend_from_slice(piece);
                        let bytes = std::mem::take(&mut self.buf);
                        let s = String::from_utf8(bytes)
                            .map_err(|_| anyhow!("pipe frame is not valid UTF-8"))?;
                        out.push(s);
                    }
                }
                chunk = &chunk[nul_pos + 1..];
            } else {
                let next_len = self
                    .buf
                    .len()
                    .checked_add(chunk.len())
                    .ok_or_else(|| anyhow!("pipe frame length overflow"))?;
                if next_len > self.max_bytes {
                    self.buf.clear();
                    bail!("pipe frame exceeded {} byte limit", self.max_bytes);
                }
                self.buf.extend_from_slice(chunk);
                break;
            }
        }
        Ok(out)
    }

    #[cfg(test)]
    fn buffered_len(&self) -> usize {
        self.buf.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CloseAction {
    Forward,
    Intercept { reply: Option<String> },
}

/// Inspects an outbound JSON message from Playwright for `Browser.close`.
///
/// When `keep_open` is `true` (the default), `Browser.close` is intercepted and
/// answered locally with `{"id": orig_id, "result": {}}` (preserving arbitrary
/// non-null JSON IDs, including Playwright's negative `kBrowserCloseMessageId3`).
fn check_browser_close(frame: &str, keep_open: bool) -> CloseAction {
    if !keep_open || !frame.contains("Browser.close") {
        return CloseAction::Forward;
    }
    let Ok(val) = serde_json::from_str::<Value>(frame) else {
        return CloseAction::Forward;
    };
    let Some(obj) = val.as_object() else {
        return CloseAction::Forward;
    };
    if obj.get("method").and_then(Value::as_str) != Some("Browser.close") {
        return CloseAction::Forward;
    }
    // Only intercept top-level browser close (sessionId absent, null, or empty).
    if let Some(sid) = obj.get("sessionId").and_then(Value::as_str) {
        if !sid.is_empty() {
            return CloseAction::Forward;
        }
    }
    let reply = match obj.get("id") {
        Some(id) if !id.is_null() => Some(serde_json::json!({ "id": id, "result": {} }).to_string()),
        _ => None,
    };
    CloseAction::Intercept { reply }
}

/// Parses the MSVC CRT `STARTUPINFOW.lpReserved2` inherited-FD table and extracts
/// `(fd3_raw_handle, fd4_raw_handle)` without touching the CRT lowio table.
///
/// Binary layout (both 32-bit and 64-bit Windows MSVC/UCRT):
/// - `[0..4]`                                : `count: u32` (LE)
/// - `[4 .. 4 + count]`                      : `flags: [u8; count]` (`0x01 = FOPEN`)
/// - `[4 + count .. 4 + count + count * ptr]`: unaligned LE `usize` HANDLEs
///
/// Handles both standard 5-entry buffers (49 bytes on x64) and larger tables
/// created by Node.js/libuv (`count > 5`).
#[cfg_attr(not(windows), allow(dead_code))]
fn parse_msvc_crt_reserved2(buf: &[u8]) -> Option<(usize, usize)> {
    const FOPEN_FLAG: u8 = 0x01;
    const PTR_SIZE: usize = std::mem::size_of::<usize>();

    if buf.len() < 4 {
        return None;
    }
    let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if count < 5 {
        return None;
    }
    let handles_offset = 4usize.checked_add(count)?;
    let handles_bytes = count.checked_mul(PTR_SIZE)?;
    let total_required = handles_offset.checked_add(handles_bytes)?;
    if buf.len() < total_required {
        return None;
    }

    let flags = &buf[4..handles_offset];
    if (flags[3] & FOPEN_FLAG) == 0 || (flags[4] & FOPEN_FLAG) == 0 {
        return None;
    }

    let read_slot = |slot: usize| -> Option<usize> {
        let off = handles_offset.checked_add(slot.checked_mul(PTR_SIZE)?)?;
        let mut raw = [0u8; PTR_SIZE];
        raw.copy_from_slice(&buf[off..off + PTR_SIZE]);
        let h = usize::from_le_bytes(raw);
        // Reject NULL (0) and INVALID_HANDLE_VALUE (-1isize as usize).
        if h == 0 || h == usize::MAX {
            None
        } else {
            Some(h)
        }
    };

    let h3 = read_slot(3)?;
    let h4 = read_slot(4)?;
    if h3 == h4 {
        return None;
    }
    Some((h3, h4))
}

type CancelFn = Box<dyn Fn() + Send + Sync + 'static>;

struct PipeEndpoints {
    reader: Box<dyn Read + Send + 'static>,
    writer: Box<dyn Write + Send + 'static>,
    cancel_reader: Option<CancelFn>,
    cancel_writer: Option<CancelFn>,
}

fn open_stdio_endpoints() -> PipeEndpoints {
    PipeEndpoints {
        reader: Box::new(std::io::stdin()),
        writer: Box::new(std::io::stdout()),
        cancel_reader: None,
        cancel_writer: None,
    }
}

#[cfg(windows)]
mod win_pipe {
    use super::{parse_msvc_crt_reserved2, PipeEndpoints};
    use anyhow::{bail, Result};
    use std::io::{self, Read, Write};
    use std::ptr;
    use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
    use windows_sys::Win32::System::IO::CancelIoEx;
    use windows_sys::Win32::System::Threading::{GetStartupInfoW, STARTUPINFOW};

    type InvalidParamHandler = extern "C" fn(
        *const u16,
        *const u16,
        *const u16,
        u32,
        usize,
    );

    extern "C" fn noop_invalid_param_handler(
        _expr: *const u16,
        _func: *const u16,
        _file: *const u16,
        _line: u32,
        _reserved: usize,
    ) {
    }

    extern "C" {
        fn _get_osfhandle(fd: i32) -> isize;
        fn _set_thread_local_invalid_parameter_handler(
            handler: Option<InvalidParamHandler>,
        ) -> Option<InvalidParamHandler>;
    }

    struct RawHandleIo(usize);

    impl RawHandleIo {
        #[inline]
        fn as_handle(&self) -> HANDLE {
            self.0 as HANDLE
        }
    }

    impl Read for RawHandleIo {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let to_read = buf.len().min(u32::MAX as usize) as u32;
            let mut n_read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    self.as_handle(),
                    buf.as_mut_ptr(),
                    to_read,
                    &mut n_read,
                    ptr::null_mut(),
                )
            };
            if ok != 0 {
                return Ok(n_read as usize);
            }
            let err = io::Error::last_os_error();
            // ERROR_BROKEN_PIPE (109) and ERROR_OPERATION_ABORTED (995) indicate clean EOF/shutdown.
            match err.raw_os_error() {
                Some(109) | Some(995) => Ok(0),
                _ => Err(err),
            }
        }
    }

    impl Write for RawHandleIo {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            let to_write = buf.len().min(u32::MAX as usize) as u32;
            let mut n_written: u32 = 0;
            let ok = unsafe {
                WriteFile(
                    self.as_handle(),
                    buf.as_ptr(),
                    to_write,
                    &mut n_written,
                    ptr::null_mut(),
                )
            };
            if ok != 0 {
                return Ok(n_written as usize);
            }
            Err(io::Error::last_os_error())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn extract_from_startup_info() -> Option<(usize, usize)> {
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        unsafe { GetStartupInfoW(&mut si) };
        if si.lpReserved2.is_null() || si.cbReserved2 == 0 {
            return None;
        }
        let slice = unsafe { std::slice::from_raw_parts(si.lpReserved2, si.cbReserved2 as usize) };
        parse_msvc_crt_reserved2(slice)
    }

    fn extract_from_crt_osfhandle() -> Option<(usize, usize)> {
        // Temporarily suppress UCRT's invalid-parameter abort handler on this
        // thread in case FD 3/4 is absent under static CRT (`+crt-static`).
        let (h3, h4) = unsafe {
            let prev =
                _set_thread_local_invalid_parameter_handler(Some(noop_invalid_param_handler));
            let r3 = _get_osfhandle(3);
            let r4 = _get_osfhandle(4);
            let _ = _set_thread_local_invalid_parameter_handler(prev);
            (r3, r4)
        };
        let invalid = INVALID_HANDLE_VALUE as isize;
        if h3 == 0 || h3 == -1 || h3 == invalid || h4 == 0 || h4 == -1 || h4 == invalid || h3 == h4
        {
            return None;
        }
        Some((h3 as usize, h4 as usize))
    }

    pub(super) fn open_fd34_endpoints() -> Result<PipeEndpoints> {
        let Some((h_read, h_write)) =
            extract_from_startup_info().or_else(extract_from_crt_osfhandle)
        else {
            bail!(
                "Playwright pipe handles (FD 3 read / FD 4 write) were not inherited; launch via Playwright or pass --stdio"
            );
        };
        let cancel_read_h = h_read;
        let cancel_write_h = h_write;
        Ok(PipeEndpoints {
            reader: Box::new(RawHandleIo(h_read)),
            writer: Box::new(RawHandleIo(h_write)),
            cancel_reader: Some(Box::new(move || unsafe {
                let _ = CancelIoEx(cancel_read_h as HANDLE, ptr::null());
            })),
            cancel_writer: Some(Box::new(move || unsafe {
                let _ = CancelIoEx(cancel_write_h as HANDLE, ptr::null());
            })),
        })
    }
}

#[cfg(unix)]
mod unix_pipe {
    use super::PipeEndpoints;
    use anyhow::Result;
    use std::fs::File;
    use std::os::unix::io::FromRawFd;

    pub(super) fn open_fd34_endpoints() -> Result<PipeEndpoints> {
        // SAFETY: Playwright attaches child stdio[3] (read) and stdio[4] (write).
        let reader = unsafe { File::from_raw_fd(3) };
        let writer = unsafe { File::from_raw_fd(4) };
        Ok(PipeEndpoints {
            reader: Box::new(reader),
            writer: Box::new(writer),
            cancel_reader: None,
            cancel_writer: None,
        })
    }
}

fn open_pipe_endpoints(use_stdio: bool) -> Result<PipeEndpoints> {
    if use_stdio {
        return Ok(open_stdio_endpoints());
    }
    #[cfg(windows)]
    {
        win_pipe::open_fd34_endpoints()
    }
    #[cfg(unix)]
    {
        unix_pipe::open_fd34_endpoints()
    }
    #[cfg(all(not(windows), not(unix)))]
    {
        bail!("FD 3/4 pipe transport is unsupported on this platform; pass --stdio")
    }
}

struct SignalOnDrop(Option<oneshot::Sender<()>>);

impl Drop for SignalOnDrop {
    fn drop(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

fn spawn_pipe_reader(
    mut reader: Box<dyn Read + Send + 'static>,
    tx: mpsc::Sender<Result<String>>,
    stop: Arc<AtomicBool>,
    done_tx: oneshot::Sender<()>,
) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("pw-bridge-rx".to_string())
        .spawn(move || {
            let _signal = SignalOnDrop(Some(done_tx));
            let mut decoder = NulFrameDecoder::new(MAX_PIPE_FRAME_BYTES);
            let mut chunk = vec![0u8; PIPE_READ_CHUNK];
            loop {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                match reader.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        match decoder.push(&chunk[..n]) {
                            Ok(frames) => {
                                for frame in frames {
                                    if stop.load(Ordering::Acquire)
                                        || tx.blocking_send(Ok(frame)).is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                            Err(err) => {
                                let _ = tx.blocking_send(Err(err));
                                return;
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => break,
                    Err(err) => {
                        if !stop.load(Ordering::Acquire) {
                            let _ = tx.blocking_send(Err(anyhow!("pipe read failed: {err}")));
                        }
                        return;
                    }
                }
            }
        })
        .expect("spawn pw-bridge reader thread")
}

fn spawn_pipe_writer(
    mut writer: Box<dyn Write + Send + 'static>,
    mut rx: mpsc::Receiver<Vec<u8>>,
    done_tx: oneshot::Sender<()>,
) -> std::thread::JoinHandle<Result<()>> {
    std::thread::Builder::new()
        .name("pw-bridge-tx".to_string())
        .spawn(move || {
            let _signal = SignalOnDrop(Some(done_tx));
            while let Some(payload) = rx.blocking_recv() {
                writer
                    .write_all(&payload)
                    .context("pipe write payload failed")?;
                writer
                    .write_all(b"\0")
                    .context("pipe write NUL terminator failed")?;
                writer.flush().context("pipe flush failed")?;
            }
            Ok(())
        })
        .expect("spawn pw-bridge writer thread")
}

async fn wait_thread_exit<T>(
    handle: std::thread::JoinHandle<T>,
    mut done_rx: oneshot::Receiver<()>,
    cancel: Option<&(dyn Fn() + Send + Sync)>,
    total_timeout: Duration,
    tick: Duration,
) {
    let exited = if let Some(cancel_fn) = cancel {
        let deadline = tokio::time::Instant::now() + total_timeout;
        loop {
            cancel_fn();
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break false;
            }
            match tokio::time::timeout(rem.min(tick), &mut done_rx).await {
                Ok(_) => break true,
                Err(_) => continue,
            }
        }
    } else {
        tokio::time::timeout(total_timeout, &mut done_rx)
            .await
            .is_ok()
    };
    if exited {
        let _ = handle.join();
    }
    // If still blocked after timeout, detach the OS thread directly instead of
    // wrapping `join()` in `tokio::task::spawn_blocking`, which would stall
    // `Runtime::drop()` indefinitely on exit.
}

fn write_ready_line() -> Result<()> {
    let mut stderr = std::io::stderr().lock();
    stderr
        .write_all(READY_LINE.as_bytes())
        .context("failed to write ready banner to stderr")?;
    stderr.flush().context("failed to flush stderr")?;
    Ok(())
}

fn sanitize_connect_error(
    raw_msg: String,
    token: Option<&str>,
    target: &ValidatedTarget,
) -> String {
    let mut msg = raw_msg;
    if let Some(tok) = token {
        if !tok.is_empty() {
            msg = msg.replace(tok, "[REDACTED_TOKEN]");
        }
    }
    if let Some(q) = target.url.query() {
        if !q.is_empty() {
            msg = msg.replace(q, "[REDACTED]");
        }
    }
    msg
}

fn build_wss_client_config() -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|err| anyhow!("failed to configure TLS protocol versions: {err}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    // RFC 6455 WebSocket upgrade requires HTTP/1.1.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

async fn connect_wss_with_tls_config(
    target: &ValidatedTarget,
    ws_req: tokio_tungstenite::tungstenite::handshake::client::Request,
    ws_cfg: WebSocketConfig,
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>> {
    let host = target
        .url
        .host()
        .ok_or_else(|| anyhow!("WebSocket target URL missing host: {}", target.redacted))?;
    let port = target.url.port_or_known_default().unwrap_or(443);
    let server_name = match &host {
        Host::Ipv4(ip) => ServerName::IpAddress(IpAddr::V4(*ip).into()),
        Host::Ipv6(ip) => ServerName::IpAddress(IpAddr::V6(*ip).into()),
        Host::Domain(d) => {
            let trimmed = d.strip_suffix('.').unwrap_or(d);
            if trimmed.is_empty() || trimmed.ends_with('.') || trimmed.contains("..") {
                bail!("invalid TLS server name in {}", target.redacted);
            }
            ServerName::try_from(trimmed.to_owned())
                .map_err(|_| anyhow!("invalid TLS server name in {}", target.redacted))?
        }
    };
    let tcp = match host {
        Host::Ipv4(ip) => TcpStream::connect(SocketAddr::from((ip, port))).await,
        Host::Ipv6(ip) => TcpStream::connect(SocketAddr::from((ip, port))).await,
        Host::Domain(d) => TcpStream::connect((d, port)).await,
    }
    .map_err(|err| anyhow!("TCP connect failed: {err}"))?;
    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let tls_stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|err| anyhow!("TLS handshake failed: {err}"))?;
    let (ws_stream, _) =
        tokio_tungstenite::client_async_with_config(ws_req, tls_stream, Some(ws_cfg))
            .await
            .map_err(|err| anyhow!("WebSocket upgrade failed: {err}"))?;
    Ok(ws_stream)
}

/// Runs the Junglefox Playwright pipe bridge until Playwright closes FD 3,
/// intercepts `Browser.close` (under default `--keep-open`), or the WebSocket
/// closes.
pub async fn run_pw_bridge(args: &[String]) -> Result<()> {
    let cfg = parse_bridge_args(args)?;
    let target = validate_bridge_url(&cfg.ws_url, allow_remote_from_env())?;
    let token = load_bridge_token(cfg.token_file.as_deref(), std::env::var(API_TOKEN_ENV).ok())?;
    let ws_req = build_ws_request(&target, token.as_deref())?;

    let endpoints = open_pipe_endpoints(cfg.use_stdio)?;

    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(MAX_PIPE_FRAME_BYTES);
    ws_cfg.max_frame_size = Some(MAX_PIPE_FRAME_BYTES);

    if target.scheme == "wss" {
        let tls_cfg = build_wss_client_config()?;
        let ws_stream = tokio::time::timeout(
            WS_CONNECT_TIMEOUT,
            connect_wss_with_tls_config(&target, ws_req, ws_cfg, tls_cfg),
        )
        .await
        .map_err(|_| anyhow!("timed out connecting to WebSocket {}", target.redacted))?
        .map_err(|err| {
            let msg = sanitize_connect_error(err.to_string(), token.as_deref(), &target);
            anyhow!("failed to connect to {}: {msg}", target.redacted)
        })?;
        // Announce readiness immediately after HTTP 101 Switching Protocols.
        write_ready_line()?;
        pump_bridge(ws_stream, endpoints, cfg.keep_open).await
    } else {
        let (ws_stream, _) = tokio::time::timeout(
            WS_CONNECT_TIMEOUT,
            tokio_tungstenite::connect_async_with_config(ws_req, Some(ws_cfg), false),
        )
        .await
        .map_err(|_| anyhow!("timed out connecting to WebSocket {}", target.redacted))?
        .map_err(|err| {
            let msg = sanitize_connect_error(err.to_string(), token.as_deref(), &target);
            anyhow!("failed to connect to {}: {msg}", target.redacted)
        })?;
        // Announce readiness immediately after HTTP 101 Switching Protocols.
        write_ready_line()?;
        pump_bridge(ws_stream, endpoints, cfg.keep_open).await
    }
}

async fn pump_bridge<S>(
    ws_stream: S,
    endpoints: PipeEndpoints,
    keep_open: bool,
) -> Result<()>
where
    S: futures_util::Stream<
            Item = std::result::Result<TungMsg, tokio_tungstenite::tungstenite::Error>,
        > + futures_util::Sink<TungMsg, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    let PipeEndpoints {
        reader,
        writer,
        cancel_reader,
        cancel_writer,
    } = endpoints;

    let (pipe_in_tx, mut pipe_in_rx) = mpsc::channel::<Result<String>>(PIPE_CHANNEL_CAP);
    let (pipe_out_tx, pipe_out_rx) = mpsc::channel::<Vec<u8>>(PIPE_CHANNEL_CAP);
    let (reader_done_tx, reader_done_rx) = oneshot::channel::<()>();
    let (writer_done_tx, mut writer_done_rx) = oneshot::channel::<()>();
    let stop_reader = Arc::new(AtomicBool::new(false));

    let reader_handle =
        spawn_pipe_reader(reader, pipe_in_tx, stop_reader.clone(), reader_done_tx);
    let writer_handle = spawn_pipe_writer(writer, pipe_out_rx, writer_done_tx);

    let (mut ws_sink, mut ws_rx) = ws_stream.split();
    let mut pump_err: Option<anyhow::Error> = None;

    loop {
        tokio::select! {
            biased;
            maybe_in = pipe_in_rx.recv() => {
                match maybe_in {
                    Some(Ok(frame)) => {
                        match check_browser_close(&frame, keep_open) {
                            CloseAction::Intercept { reply } => {
                                if let Some(resp_json) = reply {
                                    let _ = pipe_out_tx.send(resp_json.into_bytes()).await;
                                }
                                let _ = ws_sink.close().await;
                                break;
                            }
                            CloseAction::Forward => {
                                if ws_sink.send(TungMsg::text(frame)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Some(Err(err)) => {
                        pump_err = Some(err);
                        let _ = ws_sink.close().await;
                        break;
                    }
                    None => {
                        // Pipe EOF from Playwright -> close WS cleanly and exit.
                        let _ = ws_sink.close().await;
                        break;
                    }
                }
            }
            maybe_ws = ws_rx.next() => {
                match maybe_ws {
                    Some(Ok(TungMsg::Text(text))) => {
                        let bytes = text.as_bytes();
                        if bytes.len() > MAX_PIPE_FRAME_BYTES {
                            pump_err = Some(anyhow!(
                                "WebSocket frame exceeded {} byte limit",
                                MAX_PIPE_FRAME_BYTES
                            ));
                            let _ = ws_sink.close().await;
                            break;
                        }
                        if bytes.contains(&0) {
                            pump_err = Some(anyhow!(
                                "refusing WebSocket frame containing embedded NUL byte"
                            ));
                            let _ = ws_sink.close().await;
                            break;
                        }
                        if pipe_out_tx.send(bytes.to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(TungMsg::Ping(payload))) => {
                        if ws_sink.send(TungMsg::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(TungMsg::Pong(_))) => {}
                    Some(Ok(TungMsg::Close(_))) | None => {
                        break;
                    }
                    Some(Ok(TungMsg::Binary(_))) => {
                        // Juggler/CDP pipe protocol is strictly UTF-8 JSON text frames.
                        pump_err = Some(anyhow!(
                            "unexpected binary WebSocket frame on JSON pipe bridge"
                        ));
                        let _ = ws_sink.close().await;
                        break;
                    }
                    Some(Ok(TungMsg::Frame(_))) => {}
                    Some(Err(err)) => {
                        pump_err = Some(anyhow!("WebSocket receive failed: {err}"));
                        break;
                    }
                }
            }
        }
    }

    // Drop pipe_out_tx first so the writer has a bounded grace window to flush
    // any pending `Browser.close` reply before optional `CancelIoEx` teardown.
    drop(pipe_out_tx);
    if tokio::time::timeout(PIPE_WRITER_FLUSH_TIMEOUT, &mut writer_done_rx)
        .await
        .is_ok()
    {
        let _ = writer_handle.join();
    } else if let Some(cancel) = cancel_writer.as_deref() {
        wait_thread_exit(
            writer_handle,
            writer_done_rx,
            Some(cancel),
            PIPE_CANCEL_TIMEOUT,
            PIPE_CANCEL_TICK,
        )
        .await;
    } else {
        drop(writer_handle);
    }

    // Signal stop before issuing `CancelIoEx` (retrying on short ticks closes any
    // preemption window between `stop.load()` and entering `ReadFile`).
    stop_reader.store(true, Ordering::Release);
    drop(pipe_in_rx);
    let reader_timeout = if cancel_reader.is_some() {
        PIPE_CANCEL_TIMEOUT
    } else {
        PIPE_STDIO_SHUTDOWN_TIMEOUT
    };
    wait_thread_exit(
        reader_handle,
        reader_done_rx,
        cancel_reader.as_deref(),
        reader_timeout,
        PIPE_CANCEL_TICK,
    )
    .await;

    match pump_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    fn build_reserved2(count: u32, flags: &[u8], handles: &[usize]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(flags);
        for &h in handles {
            out.extend_from_slice(&h.to_le_bytes());
        }
        out
    }

    #[test]
    fn scans_full_argv_after_playwright_firefox_prefix() {
        let args = sv(&[
            "kameleo-engine.exe",
            "-no-remote",
            "-wait-for-browser",
            "-foreground",
            "-profile",
            r"C:\Temp\playwright_firefoxdev_profile-abc",
            "-juggler-pipe",
            "--pw-bridge",
            "ws://127.0.0.1:5055/playwright/prof-123",
            "about:blank",
        ]);
        assert!(should_run_pw_bridge(&args));
        let cfg = parse_bridge_args(&args).expect("parse ok");
        assert_eq!(cfg.ws_url, "ws://127.0.0.1:5055/playwright/prof-123");
        assert!(cfg.keep_open);
        assert!(!cfg.use_stdio);
        assert!(cfg.token_file.is_none());
    }

    #[test]
    fn parses_equals_target_compat_and_flags() {
        let args_eq = sv(&[
            "kameleo-engine.exe",
            "-juggler-pipe",
            "--pw-bridge=ws://localhost:5055/cdp/abc_123",
            "--forward-close",
            "--stdio",
            "--token-file=C:\\tmp\\tok.txt",
        ]);
        assert!(should_run_pw_bridge(&args_eq));
        let cfg = parse_bridge_args(&args_eq).expect("parse equals ok");
        assert_eq!(cfg.ws_url, "ws://localhost:5055/cdp/abc_123");
        assert!(!cfg.keep_open);
        assert!(cfg.use_stdio);
        assert_eq!(cfg.token_file, Some(PathBuf::from(r"C:\tmp\tok.txt")));

        let args_compat = sv(&[
            "kameleo-engine.exe",
            "-pw-bridge",
            "-target",
            "ws://[::1]:5055/playwright/jf01",
            "--keep-open",
        ]);
        assert!(should_run_pw_bridge(&args_compat));
        let cfg2 = parse_bridge_args(&args_compat).expect("parse compat ok");
        assert_eq!(cfg2.ws_url, "ws://[::1]:5055/playwright/jf01");
        assert!(cfg2.keep_open);
    }

    #[test]
    fn ignores_normal_engine_args_and_rejects_raw_token_flag() {
        assert!(!should_run_pw_bridge(&sv(&[
            "kameleo-engine.exe",
            "--host",
            "127.0.0.1",
            "--port",
            "5055",
        ])));
        assert!(!should_run_pw_bridge(&sv(&["--pw-bridge"]))); // argv[0] ignored

        for bad in [
            sv(&["e", "--pw-bridge", "ws://127.0.0.1:5055/cdp/p1", "--token", "secret"]),
            sv(&["e", "--pw-bridge", "ws://127.0.0.1:5055/cdp/p1", "--token=secret"]),
            sv(&["e", "--pw-bridge", "ws://127.0.0.1:5055/cdp/p1", "--api-token", "secret"]),
        ] {
            let err = parse_bridge_args(&bad).unwrap_err().to_string();
            assert!(!err.contains("secret"), "error leaked token: {err}");
            assert!(err.contains("token-file"));
        }
    }

    #[test]
    fn loopback_url_guard_and_path_validation() {
        // Allowed loopback targets
        for ok_url in [
            "ws://127.0.0.1:5055/playwright/prof-1",
            "ws://127.0.0.2:5055/playwright/prof_2/",
            "ws://localhost:5055/cdp/ABCDEF-09",
            "ws://[::1]:5055/playwright/a1b2c3",
            "wss://127.0.0.1:8443/cdp/p1",
        ] {
            let v = validate_bridge_url(ok_url, false).expect(ok_url);
            assert!(!v.authority.is_empty());
        }

        // Rejected remote targets without allow_remote
        for bad_remote in [
            "ws://192.168.1.10:5055/playwright/p1",
            "ws://evil.example.com:5055/playwright/p1",
            "ws://0.0.0.0:5055/playwright/p1",
            "ws://[::]:5055/playwright/p1",
            "ws://127.0.0.1.evil.com:5055/playwright/p1",
        ] {
            assert!(validate_bridge_url(bad_remote, false).is_err(), "should reject {bad_remote}");
        }
        // Allowed when explicitly opted in
        assert!(validate_bridge_url("ws://192.168.1.10:5055/playwright/p1", true).is_ok());

        // Rejected schemes, credentials, traversal, extra path segments, fragments
        for bad in [
            "http://127.0.0.1:5055/playwright/p1",
            "https://127.0.0.1:5055/cdp/p1",
            "file:///etc/passwd",
            "ws://user:pass@127.0.0.1:5055/playwright/p1",
            "ws://127.0.0.1:5055/api/vault",
            "ws://127.0.0.1:5055/playwright/",
            "ws://127.0.0.1:5055/playwright/../api/vault",
            "ws://127.0.0.1:5055/playwright/p1%2f..%2fvault",
            "ws://127.0.0.1:5055/playwright/p1/extra",
            "ws://127.0.0.1:5055/playwright/p1#frag",
            "ws://127.0.0.1:5055/playwright/p1\r\nEvil: 1",
        ] {
            assert!(validate_bridge_url(bad, true).is_err(), "should reject {bad}");
        }

        // Error message never contains ?token=...
        let err = validate_bridge_url(
            "ws://evil.example:5055/playwright/p1?token=SUPER_SECRET_XYZ",
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(!err.contains("SUPER_SECRET_XYZ"), "token leaked: {err}");
        assert!(err.contains("?[REDACTED]"));
    }

    #[test]
    fn builds_ws_headers_for_auth_and_unauth_modes() {
        let target = validate_bridge_url("ws://127.0.0.1:5055/playwright/p1", false).unwrap();

        let req_auth = build_ws_request(&target, Some("tok-123")).unwrap();
        assert_eq!(req_auth.headers().get(HOST).unwrap(), "127.0.0.1:5055");
        assert_eq!(req_auth.headers().get("x-kameleo-token").unwrap(), "tok-123");
        assert_eq!(req_auth.headers().get(ORIGIN).unwrap(), "http://127.0.0.1:5055");

        let req_noauth = build_ws_request(&target, None).unwrap();
        assert_eq!(req_noauth.headers().get(HOST).unwrap(), "127.0.0.1:5055");
        assert!(req_noauth.headers().get("x-kameleo-token").is_none());
        assert!(req_noauth.headers().get(ORIGIN).is_none());

        let target_wss = validate_bridge_url("wss://[::1]:8443/cdp/p2", false).unwrap();
        let req_wss = build_ws_request(&target_wss, Some("tok-456")).unwrap();
        assert_eq!(req_wss.headers().get(HOST).unwrap(), "[::1]:8443");
        assert_eq!(req_wss.headers().get(ORIGIN).unwrap(), "https://[::1]:8443");
    }

    #[test]
    fn parses_msvc_crt_reserved2_table() {
        // Exact 5-entry table (49 bytes on x64).
        let buf5 = build_reserved2(5, &[0x41, 0x41, 0x41, 0x09, 0x09], &[10, 20, 30, 0x110, 0x220]);
        if std::mem::size_of::<usize>() == 8 {
            assert_eq!(buf5.len(), 49);
        }
        assert_eq!(parse_msvc_crt_reserved2(&buf5), Some((0x110, 0x220)));

        // Larger 7-entry table (as Node.js/libuv can produce).
        let buf7 = build_reserved2(
            7,
            &[0x41, 0x41, 0x41, 0x09, 0x09, 0x09, 0x00],
            &[10, 20, 30, 0x330, 0x440, 0x550, 0],
        );
        assert_eq!(parse_msvc_crt_reserved2(&buf7), Some((0x330, 0x440)));

        // Count < 5 rejected.
        let buf4 = build_reserved2(4, &[0x41, 0x41, 0x41, 0x09], &[1, 2, 3, 4]);
        assert_eq!(parse_msvc_crt_reserved2(&buf4), None);

        // Truncated buffer rejected.
        assert_eq!(parse_msvc_crt_reserved2(&buf5[..buf5.len() - 1]), None);

        // Missing FOPEN bit on FD 3 or FD 4 rejected.
        let no_fopen = build_reserved2(5, &[0x41, 0x41, 0x41, 0x08, 0x09], &[1, 2, 3, 0x10, 0x20]);
        assert_eq!(parse_msvc_crt_reserved2(&no_fopen), None);

        // NULL / INVALID_HANDLE_VALUE / duplicate handles rejected.
        let null_h = build_reserved2(5, &[0x41; 5], &[1, 2, 3, 0, 0x20]);
        assert_eq!(parse_msvc_crt_reserved2(&null_h), None);
        let inv_h = build_reserved2(5, &[0x41; 5], &[1, 2, 3, 0x10, usize::MAX]);
        assert_eq!(parse_msvc_crt_reserved2(&inv_h), None);
        let dup_h = build_reserved2(5, &[0x41; 5], &[1, 2, 3, 0x77, 0x77]);
        assert_eq!(parse_msvc_crt_reserved2(&dup_h), None);
    }

    #[test]
    fn nul_decoder_handles_chunks_and_frame_cap() {
        let mut dec = NulFrameDecoder::new(16);
        assert_eq!(dec.push(b"{\"id\":").unwrap(), Vec::<String>::new());
        assert_eq!(dec.buffered_len(), 6);
        assert_eq!(
            dec.push(b"1}\0\0{\"id\":2}\0").unwrap(),
            vec!["{\"id\":1}", "{\"id\":2}"]
        );
        assert_eq!(dec.buffered_len(), 0);

        // Exact cap accepted.
        let exact = "a".repeat(16);
        assert_eq!(dec.push(format!("{exact}\0").as_bytes()).unwrap(), vec![exact]);

        // Cap + 1 rejected (with or without terminator).
        assert!(dec.push(b"0123456789abcdefX\0").is_err());
        assert!(dec.push(b"0123456789abcdefX").is_err());

        // Invalid UTF-8 rejected.
        assert!(dec.push(&[0xff, 0xfe, 0x00]).is_err());
    }

    #[test]
    fn keep_open_intercepts_negative_id_browser_close() {
        let msg = r#"{"id":-9999,"method":"Browser.close"}"#;
        match check_browser_close(msg, true) {
            CloseAction::Intercept { reply: Some(r) } => {
                let v: Value = serde_json::from_str(&r).unwrap();
                assert_eq!(v["id"], -9999);
                assert_eq!(v["result"], serde_json::json!({}));
            }
            other => panic!("expected Intercept with reply, got {other:?}"),
        }

        // String ID preserved.
        let msg_str = r#"{"id":"close-1","method":"Browser.close"}"#;
        match check_browser_close(msg_str, true) {
            CloseAction::Intercept { reply: Some(r) } => {
                let v: Value = serde_json::from_str(&r).unwrap();
                assert_eq!(v["id"], "close-1");
            }
            other => panic!("expected Intercept, got {other:?}"),
        }

        // Notification swallowed without synthetic reply.
        assert_eq!(
            check_browser_close(r#"{"method":"Browser.close"}"#, true),
            CloseAction::Intercept { reply: None }
        );

        // `--forward-close` forwards untouched.
        assert_eq!(check_browser_close(msg, false), CloseAction::Forward);

        // Unrelated method forwarded untouched.
        assert_eq!(
            check_browser_close(r#"{"id":1,"method":"Browser.getInfo"}"#, true),
            CloseAction::Forward
        );
    }

    #[test]
    fn token_loader_reads_file_and_rejects_control_chars() {
        let dir = std::env::temp_dir().join(format!("pw_bridge_tok_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("tok.txt");
        std::fs::write(&good, "\u{feff}  abcDEF-123_456 \r\n").unwrap();
        assert_eq!(
            load_bridge_token(Some(&good), Some("env-ignored".into())).unwrap(),
            Some("abcDEF-123_456".into())
        );

        let bad_ctrl = dir.join("bad.txt");
        std::fs::write(&bad_ctrl, "tok\r\nX-Evil: 1").unwrap();
        assert!(load_bridge_token(Some(&bad_ctrl), None).is_err());

        let empty = dir.join("empty.txt");
        std::fs::write(&empty, "   \n").unwrap();
        assert!(load_bridge_token(Some(&empty), None).is_err());

        let huge = dir.join("huge.txt");
        std::fs::write(&huge, "x".repeat(MAX_TOKEN_FILE_BYTES + 10)).unwrap();
        assert!(load_bridge_token(Some(&huge), None).is_err());

        assert_eq!(
            load_bridge_token(None, Some("  env-tok  ".into())).unwrap(),
            Some("env-tok".into())
        );
        assert_eq!(load_bridge_token(None, Some("  ".into())).unwrap(), None);
        assert!(load_bridge_token(None, Some("bad\ntok".into())).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pump_bridge_forwards_and_intercepts_close_keep_open() {
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;

        struct SharedWriter(Arc<Mutex<Vec<u8>>>);
        impl Write for SharedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let saw_close_rpc = Arc::new(Mutex::new(false));
        let saw_close_srv = saw_close_rpc.clone();

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            while let Some(Ok(msg)) = ws.next().await {
                if let TungMsg::Text(t) = msg {
                    if t.contains("Browser.close") {
                        *saw_close_srv.lock().unwrap() = true;
                    }
                    if t.contains("Browser.getInfo") {
                        ws.send(TungMsg::text(r#"{"id":1,"result":{"version":"Firefox/158.0"}}"#))
                            .await
                            .unwrap();
                    }
                } else if matches!(msg, TungMsg::Close(_)) {
                    break;
                }
            }
        });

        let url = format!("ws://127.0.0.1:{port}/playwright/testprof");
        let target = validate_bridge_url(&url, false).unwrap();
        let req = build_ws_request(&target, Some("tok-test")).unwrap();
        let (ws_stream, _) = tokio_tungstenite::connect_async(req).await.unwrap();

        // Send Browser.getInfo, wait via OS pipe? Use simple duplex with delay so reply arrives first.
        let (tx_bytes, rx_bytes) = std::sync::mpsc::channel::<Vec<u8>>();
        struct ChanReader(std::sync::mpsc::Receiver<Vec<u8>>, Cursor<Vec<u8>>);
        impl Read for ChanReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.1.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                match self.0.recv() {
                    Ok(v) => {
                        self.1 = Cursor::new(v);
                        self.1.read(buf)
                    }
                    Err(_) => Ok(0),
                }
            }
        }

        let out_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let out_check = out_buf.clone();
        let endpoints = PipeEndpoints {
            reader: Box::new(ChanReader(rx_bytes, Cursor::new(Vec::new()))),
            writer: Box::new(SharedWriter(out_buf.clone())),
            cancel_reader: None,
            cancel_writer: None,
        };

        let feeder = tokio::spawn(async move {
            tx_bytes
                .send(b"{\"id\":1,\"method\":\"Browser.getInfo\"}\0".to_vec())
                .unwrap();
            for _ in 0..50 {
                if !out_check.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tx_bytes
                .send(b"{\"id\":-9999,\"method\":\"Browser.close\"}\0".to_vec())
                .unwrap();
            drop(tx_bytes);
        });

        pump_bridge(ws_stream, endpoints, true).await.unwrap();
        feeder.await.unwrap();
        let _ = srv.await;

        assert!(
            !*saw_close_rpc.lock().unwrap(),
            "Browser.close must NOT be forwarded in default --keep-open mode"
        );
        let raw = out_buf.lock().unwrap().clone();
        let frames: Vec<String> = raw
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8(s.to_vec()).unwrap())
            .collect();
        assert_eq!(frames.len(), 2, "frames: {frames:?}");
        assert!(frames[0].contains("Firefox/158.0"));
        let close_reply: Value = serde_json::from_str(&frames[1]).unwrap();
        assert_eq!(close_reply["id"], -9999);
        assert_eq!(close_reply["result"], serde_json::json!({}));
    }

    #[tokio::test]
    async fn pump_bridge_forward_close_and_rejects_embedded_nul() {
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;

        struct SharedWriter(Arc<Mutex<Vec<u8>>>);
        impl Write for SharedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        // 1. `--forward-close` forwards Browser.close to upstream server.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let saw_close = Arc::new(Mutex::new(false));
        let saw_close_srv = saw_close.clone();

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            while let Some(Ok(msg)) = ws.next().await {
                if let TungMsg::Text(t) = msg {
                    if t.contains("Browser.close") {
                        *saw_close_srv.lock().unwrap() = true;
                        ws.send(TungMsg::text(r#"{"id":-9999,"result":{"forwarded":true}}"#))
                            .await
                            .unwrap();
                        let _ = ws.close(None).await;
                        break;
                    }
                }
            }
        });

        let url = format!("ws://127.0.0.1:{port}/playwright/testprof");
        let (ws_stream, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let out_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        struct ChanReader(std::sync::mpsc::Receiver<Vec<u8>>, Cursor<Vec<u8>>);
        impl Read for ChanReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.1.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                match self.0.recv() {
                    Ok(v) => {
                        self.1 = Cursor::new(v);
                        self.1.read(buf)
                    }
                    Err(_) => Ok(0),
                }
            }
        }
        tx.send(b"{\"id\":-9999,\"method\":\"Browser.close\"}\0".to_vec())
            .unwrap();
        let endpoints = PipeEndpoints {
            reader: Box::new(ChanReader(rx, Cursor::new(Vec::new()))),
            writer: Box::new(SharedWriter(out_buf.clone())),
            cancel_reader: None,
            cancel_writer: None,
        };
        pump_bridge(ws_stream, endpoints, false).await.unwrap();
        drop(tx);
        let _ = srv.await;
        assert!(*saw_close.lock().unwrap(), "Browser.close must be forwarded under --forward-close");
        let text = String::from_utf8(out_buf.lock().unwrap().clone()).unwrap();
        assert!(text.contains("\"forwarded\":true"), "got: {text}");

        // 2. Embedded NUL byte from WS -> pipe is rejected before writing to pipe.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let srv2 = tokio::spawn(async move {
            let (tcp, _) = listener2.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            ws.send(TungMsg::text("{\"a\":1}\0{\"b\":2}")).await.unwrap();
        });
        let (ws2, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port2}/cdp/p1"))
            .await
            .unwrap();
        let out2 = Arc::new(Mutex::new(Vec::<u8>::new()));
        let (_tx2, rx2) = std::sync::mpsc::channel::<Vec<u8>>();
        let ep2 = PipeEndpoints {
            reader: Box::new(ChanReader(rx2, Cursor::new(Vec::new()))),
            writer: Box::new(SharedWriter(out2.clone())),
            cancel_reader: None,
            cancel_writer: None,
        };
        let err = pump_bridge(ws2, ep2, true).await.unwrap_err().to_string();
        let _ = srv2.await;
        assert!(err.contains("NUL"), "expected NUL error, got: {err}");
        assert!(out2.lock().unwrap().is_empty(), "must not write frame with embedded NUL");
    }

    #[cfg(windows)]
    #[test]
    fn windows_absent_fd34_returns_error_without_crt_abort() {
        // Under +crt-static (UCRT), probing closed FD 3/4 via `_get_osfhandle`
        // must NOT trigger invalid-parameter fastfail abort.
        let res = win_pipe::open_fd34_endpoints();
        assert!(res.is_err(), "expected error when FD 3/4 are not inherited");
    }

    #[test]
    fn token_file_rejects_unc_device_namespace_directory_and_reparse_point() {
        for bad in [
            r"\\127.0.0.1\c$\token.txt",
            r"\\evil.example\share\token.txt",
            "//evil.example/share/token.txt",
            r"\/evil.example/share/token.txt",
            r"/\evil.example/share/token.txt",
            r"\\.\pipe\kameleo_test",
            r"\\?\C:\Windows\win.ini",
            r"\??\C:\Windows\win.ini",
            "/??/C:/Windows/win.ini",
            "NUL",
            "nul.txt",
            "CON",
            "COM1",
            "LPT9.dat",
            "bad\ntok.txt",
            "",
        ] {
            assert!(
                load_bridge_token(Some(Path::new(bad)), None).is_err(),
                "must reject --token-file path: {bad:?}"
            );
        }

        // Directory rejected as non-regular file.
        let dir = std::env::temp_dir().join(format!("pw_bridge_dirchk_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load_bridge_token(Some(&dir), None).is_err());

        // Reparse point attribute helper check.
        assert!(is_reparse_point_attr(WIN_FILE_ATTRIBUTE_REPARSE_POINT));
        assert!(is_reparse_point_attr(0x0020 | WIN_FILE_ATTRIBUTE_REPARSE_POINT));
        assert!(!is_reparse_point_attr(0x0020));

        // Attempt live symlink rejection when OS privilege permits creating symlinks.
        let target = dir.join("real.txt");
        let link = dir.join("link.txt");
        std::fs::write(&target, "valid-tok").unwrap();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&target, &link).is_ok();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target, &link).is_ok();
        #[cfg(all(not(windows), not(unix)))]
        let linked = false;
        if linked {
            let err = load_bridge_token(Some(&link), None).unwrap_err().to_string();
            assert!(
                err.contains("symlink") || err.contains("reparse"),
                "unexpected symlink error: {err}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pump_bridge_and_runtime_drop_do_not_hang_on_blocked_stdio_or_writer() {
        use std::sync::mpsc as std_mpsc;
        use std::time::Instant;
        use tokio::net::TcpListener;

        // Reader that blocks until the test releases `unblock_tx` (simulating `--stdio`
        // where parent holds stdin open after Browser.close / WS close).
        struct BlockingReader(std_mpsc::Receiver<()>);
        impl Read for BlockingReader {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                let _ = self.0.recv();
                Ok(0)
            }
        }

        // Writer that blocks until `cancel_writer` signals `w_unblock_tx`.
        struct BlockingWriter(std_mpsc::Receiver<()>);
        impl Write for BlockingWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                let _ = self.0.recv();
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "cancelled",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let (r_tx, r_rx) = std_mpsc::channel::<()>();
        let (w_tx, w_rx) = std_mpsc::channel::<()>();
        let w_cancel_count = Arc::new(AtomicBool::new(false));
        let w_cancel_flag = w_cancel_count.clone();
        let w_tx_mutex = Arc::new(std::sync::Mutex::new(Some(w_tx)));

        let t0 = Instant::now();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let srv = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                // Push one message so BlockingWriter enters `write()`, then close WS.
                ws.send(TungMsg::text(r#"{"method":"Ping"}"#)).await.unwrap();
                let _ = ws.close(None).await;
            });
            let (ws_stream, _) =
                tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}/cdp/p1"))
                    .await
                    .unwrap();
            let endpoints = PipeEndpoints {
                reader: Box::new(BlockingReader(r_rx)),
                writer: Box::new(BlockingWriter(w_rx)),
                cancel_reader: None,
                cancel_writer: Some(Box::new(move || {
                    w_cancel_flag.store(true, Ordering::Release);
                    if let Ok(mut guard) = w_tx_mutex.lock() {
                        guard.take();
                    }
                })),
            };
            pump_bridge(ws_stream, endpoints, true).await.unwrap();
            let _ = srv.await;
        });
        // Runtime::drop() MUST NOT hang even though BlockingReader is still blocked!
        drop(rt);
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "pump_bridge + Runtime::drop() stalled for {elapsed:?}"
        );
        assert!(
            w_cancel_count.load(Ordering::Acquire),
            "cancel_writer must be invoked when writer stalls past flush timeout"
        );
        // Cleanly release the detached test reader thread now that Runtime::drop() completed.
        drop(r_tx);
    }

    #[test]
    fn reader_respects_stop_flag_before_reentering_read() {
        use std::sync::atomic::AtomicUsize;

        struct CountingReader(Arc<AtomicUsize>);
        impl Read for CountingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.fetch_add(1, Ordering::AcqRel);
                if n == 0 {
                    let msg = b"{\"id\":1}\0";
                    buf[..msg.len()].copy_from_slice(msg);
                    Ok(msg.len())
                } else {
                    std::thread::sleep(Duration::from_millis(5));
                    Ok(0)
                }
            }
        }

        let calls = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(true)); // already stopped before first read
        let (tx, _rx) = mpsc::channel(4);
        let (done_tx, mut done_rx) = oneshot::channel();
        let h = spawn_pipe_reader(Box::new(CountingReader(calls.clone())), tx, stop, done_tx);
        h.join().unwrap();
        assert!(done_rx.try_recv().is_ok());
        assert_eq!(calls.load(Ordering::Acquire), 0);
    }

    #[test]
    fn validate_bridge_url_rejects_token_query_params_with_redaction() {
        let secret = "SUPER_SECRET_QUERY_TOK_9981";
        for bad in [
            format!("ws://127.0.0.1:5055/playwright/p1?token={secret}"),
            format!("ws://127.0.0.1:5055/cdp/p1?TOKEN={secret}"),
            format!("ws://127.0.0.1:5055/playwright/p1?foo=1&token={secret}&bar=2"),
            format!("ws://127.0.0.1:5055/playwright/p1?%74oken={secret}"),
            format!("ws://127.0.0.1:5055/playwright/p1?%54OKEN={secret}"),
            format!("ws://127.0.0.1:5055/playwright/p1?a=1;token={secret}"),
            format!("ws://127.0.0.1:5055/playwright/p1?a=1;%74oken={secret}"),
            format!("ws://127.0.0.1:5055/playwright/p1?api_token={secret}"),
            format!("ws://127.0.0.1:5055/playwright/p1?api-token={secret}"),
            format!("ws://127.0.0.1:5055/playwright/p1?access_token={secret}"),
            format!("ws://127.0.0.1:5055/playwright/p1?access-token={secret}"),
            format!("ws://127.0.0.1:5055/playwright/p1?auth_token={secret}"),
            format!("ws://127.0.0.1:5055/playwright/p1?auth-token={secret}"),
            format!("ws://127.0.0.1:5055/playwright/p1?kameleo_token={secret}"),
            format!("ws://127.0.0.1:5055/playwright/p1?x-kameleo-token={secret}"),
            format!("wss://127.0.0.1:8443/playwright/p1?token={secret}"),
            "ws://127.0.0.1:5055/playwright/p1?token=".to_string(),
            "ws://127.0.0.1:5055/playwright/p1?token".to_string(),
        ] {
            let err = validate_bridge_url(&bad, true)
                .expect_err(&format!("must reject token query param in {bad}"))
                .to_string();
            assert!(!err.contains(secret), "error leaked query token: {err}");
            assert!(err.contains("?[REDACTED]"), "error must redact query: {err}");
            assert!(
                err.contains("token-file") && err.contains(API_TOKEN_ENV),
                "error should guide caller to safe token channels: {err}"
            );
        }

        // Duplicate target URLs and extra raw token CLI flag spellings must never bypass redaction/rejection.
        for bad_args in [
            sv(&[
                "e",
                "--pw-bridge",
                &format!("ws://127.0.0.1:5055/playwright/p1?token={secret}"),
                "--target",
                "ws://127.0.0.1:5055/playwright/p1",
            ]),
            sv(&[
                "e",
                "--pw-bridge",
                "ws://127.0.0.1:5055/playwright/p1",
                "--target",
                &format!("ws://127.0.0.1:5055/playwright/p1?token={secret}"),
            ]),
            sv(&[
                "e",
                "--pw-bridge",
                "ws://127.0.0.1:5055/playwright/p1",
                "--target",
                "ws://127.0.0.1:5055/playwright/p2",
            ]),
            sv(&[
                "e",
                "--pw-bridge",
                "ws://127.0.0.1:5055/playwright/p1",
                &format!("--api_token={secret}"),
            ]),
            sv(&[
                "e",
                "--pw-bridge",
                "ws://127.0.0.1:5055/playwright/p1",
                "--access-token",
                secret,
            ]),
            sv(&[
                "e",
                "--pw-bridge",
                "ws://127.0.0.1:5055/playwright/p1",
                &format!("--TOKEN={secret}"),
            ]),
        ] {
            let err = parse_bridge_args(&bad_args)
                .expect_err("must reject duplicate target URL or raw token CLI flag")
                .to_string();
            assert!(!err.contains(secret), "CLI parse error leaked secret: {err}");
        }

        // Fallback URL redaction on unparseable URLs with `@` and `/` inside userinfo must scrub up to the LAST `@`.
        let red = redact_ws_url(&format!(
            "ws://alice@corp:{secret}/with/slash@127.0.0.1:99999/playwright/p1?token={secret}"
        ));
        assert!(!red.contains(secret), "fallback redaction leaked secret: {red}");
        assert_eq!(red, "ws://127.0.0.1:99999/playwright/p1?[REDACTED]");

        // Harmless non-secret query params remain permitted.
        let ok = validate_bridge_url("ws://127.0.0.1:5055/playwright/p1?client=pw&v=1", false)
            .expect("non-token query params should pass");
        assert!(ok.redacted.ends_with("?[REDACTED]"));
    }

    #[tokio::test]
    async fn wss_connect_roundtrips_and_rejects_untrusted_cert() {
        use ed25519_dalek::{Signer, SigningKey};
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;

        fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = Vec::with_capacity(body.len() + 4);
            out.push(tag);
            let n = body.len();
            if n < 0x80 {
                out.push(n as u8);
            } else if n <= 0xFF {
                out.push(0x81);
                out.push(n as u8);
            } else {
                out.push(0x82);
                out.push((n >> 8) as u8);
                out.push((n & 0xFF) as u8);
            }
            out.extend_from_slice(body);
            out
        }
        fn der_cat(parts: &[Vec<u8>]) -> Vec<u8> {
            parts.iter().flat_map(|p| p.iter().copied()).collect()
        }
        fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
            der_tlv(0x30, &der_cat(parts))
        }
        fn der_bit_string(unused: u8, data: &[u8]) -> Vec<u8> {
            let mut b = Vec::with_capacity(data.len() + 1);
            b.push(unused);
            b.extend_from_slice(data);
            der_tlv(0x03, &b)
        }
        fn der_cn(cn: &str) -> Vec<u8> {
            let atv = der_seq(&[der_tlv(0x06, &[0x55, 0x04, 0x03]), der_tlv(0x0C, cn.as_bytes())]);
            der_seq(&[der_tlv(0x31, &atv)])
        }
        fn ed25519_alg() -> Vec<u8> {
            der_seq(&[der_tlv(0x06, &[0x2B, 0x65, 0x70])])
        }
        fn der_ext(oid: &[u8], critical: bool, value: Vec<u8>) -> Vec<u8> {
            let mut parts = vec![der_tlv(0x06, oid)];
            if critical {
                parts.push(der_tlv(0x01, &[0xFF]));
            }
            parts.push(der_tlv(0x04, &value));
            der_seq(&parts)
        }
        fn sign_cert(
            serial: u8,
            issuer_cn: &str,
            subject_cn: &str,
            subject_pub: &[u8; 32],
            issuer_key: &SigningKey,
            exts: Vec<Vec<u8>>,
        ) -> Vec<u8> {
            let tbs = der_seq(&[
                der_tlv(0xA0, &der_tlv(0x02, &[0x02])), // v3
                der_tlv(0x02, &[serial]),
                ed25519_alg(),
                der_cn(issuer_cn),
                der_seq(&[
                    der_tlv(0x17, b"200101000000Z"),
                    der_tlv(0x17, b"450101000000Z"),
                ]),
                der_cn(subject_cn),
                der_seq(&[ed25519_alg(), der_bit_string(0, subject_pub)]),
                der_tlv(0xA3, &der_seq(&exts)),
            ]);
            let sig = issuer_key.sign(&tbs).to_bytes();
            der_seq(&[tbs, ed25519_alg(), der_bit_string(0, &sig)])
        }

        let ca_seed = [0x11u8; 32];
        let leaf_seed = [0x22u8; 32];
        let ca_key = SigningKey::from_bytes(&ca_seed);
        let leaf_key = SigningKey::from_bytes(&leaf_seed);
        let ca_pub = ca_key.verifying_key().to_bytes();
        let leaf_pub = leaf_key.verifying_key().to_bytes();

        let ca_der = sign_cert(
            1,
            "Kameleo Test CA",
            "Kameleo Test CA",
            &ca_pub,
            &ca_key,
            vec![
                der_ext(&[0x55, 0x1D, 0x13], true, der_seq(&[der_tlv(0x01, &[0xFF])])),
                der_ext(&[0x55, 0x1D, 0x0F], true, der_bit_string(2, &[0x04])),
            ],
        );
        let leaf_der = sign_cert(
            2,
            "Kameleo Test CA",
            "localhost",
            &leaf_pub,
            &ca_key,
            vec![
                der_ext(&[0x55, 0x1D, 0x13], true, der_seq(&[])),
                der_ext(&[0x55, 0x1D, 0x0F], true, der_bit_string(7, &[0x80])),
                der_ext(
                    &[0x55, 0x1D, 0x25],
                    false,
                    der_seq(&[der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])]),
                ),
                der_ext(
                    &[0x55, 0x1D, 0x11],
                    false,
                    der_seq(&[
                        der_tlv(0x82, b"localhost"),
                        der_tlv(0x87, &[127, 0, 0, 1]),
                        der_tlv(0x87, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                    ]),
                ),
            ],
        );
        let leaf_pkcs8 = der_seq(&[
            der_tlv(0x02, &[0x00]),
            ed25519_alg(),
            der_tlv(0x04, &der_tlv(0x04, &leaf_seed)),
        ]);

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf_der), CertificateDer::from(ca_der.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_pkcs8)),
            )
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));
        let acceptor6 = acceptor.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen_headers = Arc::new(Mutex::new((String::new(), String::new())));
        let seen_hdrs_srv = seen_headers.clone();

        let srv = tokio::spawn(async move {
            // Connection 1: trusted client completes TLS + WS upgrade and echoes Browser.getInfo.
            let (tcp1, _) = listener.accept().await.unwrap();
            let tls1 = acceptor.accept(tcp1).await.unwrap();
            let mut ws1 = tokio_tungstenite::accept_hdr_async(
                tls1,
                move |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                      resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    let tok = req
                        .headers()
                        .get("x-kameleo-token")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let ori = req
                        .headers()
                        .get(ORIGIN)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    *seen_hdrs_srv.lock().unwrap() = (tok, ori);
                    Ok(resp)
                },
            )
            .await
            .unwrap();
            while let Some(Ok(msg)) = ws1.next().await {
                if let TungMsg::Text(t) = msg {
                    if t.contains("Browser.getInfo") {
                        ws1.send(TungMsg::text(r#"{"id":7,"result":{"tls":"ok"}}"#))
                            .await
                            .unwrap();
                    }
                } else if matches!(msg, TungMsg::Close(_)) {
                    break;
                }
            }

            // Connection 2: default webpki-roots client must fail TLS certificate verification.
            let (tcp2, _) = listener.accept().await.unwrap();
            let _ = acceptor.accept(tcp2).await;
        });

        let url = format!("wss://127.0.0.1:{port}/playwright/tlsprof");
        let target = validate_bridge_url(&url, false).unwrap();

        // 1. Trusted CA round-trip through connect_wss_with_tls_config + pump_bridge.
        let mut custom_roots = rustls::RootCertStore::empty();
        custom_roots.add(CertificateDer::from(ca_der)).unwrap();
        let mut custom_tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(custom_roots)
            .with_no_client_auth();
        custom_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let custom_tls = Arc::new(custom_tls);

        let req1 = build_ws_request(&target, Some("wss-secret-tok")).unwrap();
        let ws_stream = connect_wss_with_tls_config(
            &target,
            req1,
            WebSocketConfig::default(),
            custom_tls.clone(),
        )
        .await
        .expect("wss:// connect with trusted CA should succeed");

        struct SharedWriter(Arc<Mutex<Vec<u8>>>);
        impl Write for SharedWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct ChanReader(std::sync::mpsc::Receiver<Vec<u8>>, Cursor<Vec<u8>>);
        impl Read for ChanReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.1.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                match self.0.recv() {
                    Ok(v) => {
                        self.1 = Cursor::new(v);
                        self.1.read(buf)
                    }
                    Err(_) => Ok(0),
                }
            }
        }
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let out = Arc::new(Mutex::new(Vec::<u8>::new()));
        let out_chk = out.clone();
        let feeder = tokio::spawn(async move {
            tx.send(b"{\"id\":7,\"method\":\"Browser.getInfo\"}\0".to_vec())
                .unwrap();
            for _ in 0..50 {
                if !out_chk.lock().unwrap().is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tx.send(b"{\"id\":-1,\"method\":\"Browser.close\"}\0".to_vec())
                .unwrap();
            drop(tx);
        });
        let ep = PipeEndpoints {
            reader: Box::new(ChanReader(rx, Cursor::new(Vec::new()))),
            writer: Box::new(SharedWriter(out.clone())),
            cancel_reader: None,
            cancel_writer: None,
        };
        pump_bridge(ws_stream, ep, true).await.unwrap();
        feeder.await.unwrap();

        let (seen_tok, seen_ori) = seen_headers.lock().unwrap().clone();
        assert_eq!(seen_tok, "wss-secret-tok");
        assert_eq!(seen_ori, format!("https://127.0.0.1:{port}"));
        let reply_text = String::from_utf8(out.lock().unwrap().clone()).unwrap();
        assert!(reply_text.contains("\"tls\":\"ok\""), "got: {reply_text}");

        // 2. Default Mozilla webpki-roots config rejects self-signed CA with TLS error (not "not compiled in").
        let default_tls = build_wss_client_config().unwrap();
        let req2 = build_ws_request(&target, Some("wss-secret-tok")).unwrap();
        let err = connect_wss_with_tls_config(&target, req2, WebSocketConfig::default(), default_tls)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("TLS handshake failed"),
            "expected TLS verification error, got: {err}"
        );
        assert!(
            !err.to_ascii_lowercase().contains("not compiled in"),
            "TLS must be compiled in: {err}"
        );
        let _ = srv.await;

        // 3. IPv6 literal (`[::1]`) and trailing-dot FQDN (`localhost.`) TLS SNI/SAN verification.
        if let Ok(listener6) = TcpListener::bind("[::1]:0").await {
            let port6 = listener6.local_addr().unwrap().port();
            let srv6 = tokio::spawn(async move {
                for _ in 0..2 {
                    let (tcp, _) = listener6.accept().await.unwrap();
                    let tls = acceptor6.accept(tcp).await.unwrap();
                    let mut ws = tokio_tungstenite::accept_async(tls).await.unwrap();
                    if let Some(Ok(TungMsg::Text(t))) = ws.next().await {
                        ws.send(TungMsg::text(format!("echo:{t}"))).await.unwrap();
                    }
                    let _ = ws.close(None).await;
                }
            });

            for (url6, allow_remote) in [
                (format!("wss://[::1]:{port6}/playwright/tls6"), false),
                (format!("wss://localhost.:{port6}/playwright/tlsfqdn"), true),
            ] {
                let target6 = validate_bridge_url(&url6, allow_remote).expect(&url6);
                let req6 = build_ws_request(&target6, Some("wss-tok-6")).unwrap();
                let mut ws6 = connect_wss_with_tls_config(
                    &target6,
                    req6,
                    WebSocketConfig::default(),
                    custom_tls.clone(),
                )
                .await
                .unwrap_or_else(|e| panic!("wss:// connect failed for {url6}: {e:#}"));
                ws6.send(TungMsg::text("ping")).await.unwrap();
                let reply = ws6.next().await.unwrap().unwrap();
                assert_eq!(reply.into_text().unwrap(), "echo:ping");
                let _ = ws6.close(None).await;
            }
            let _ = srv6.await;

            // Double trailing dot yields an invalid TLS server name cleanly.
            let bad_fqdn = validate_bridge_url(
                &format!("wss://localhost..:{port6}/playwright/badfqdn"),
                true,
            )
            .unwrap();
            let bad_req = build_ws_request(&bad_fqdn, None).unwrap();
            let bad_err = connect_wss_with_tls_config(
                &bad_fqdn,
                bad_req,
                WebSocketConfig::default(),
                custom_tls,
            )
            .await
            .unwrap_err()
            .to_string();
            assert!(
                bad_err.contains("invalid TLS server name"),
                "unexpected error for double-dot FQDN: {bad_err}"
            );
        }
    }
}
