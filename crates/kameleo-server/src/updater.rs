//! Modular Online Updater (Kameleo v2.2.0 Stage 0).
//!
//! Fetches a static HTTP/HTTPS `manifest.json` (plus optional sibling RFC 8032 Ed25519 `.sig`),
//! verifies exact downloaded byte length and SHA-256 over the wire bytes before extraction,
//! enforces strict URL / redirect policies (`allowHttp`, no URL credentials, no `https -> http`
//! redirect downgrade, strip `Authorization` on cross-origin redirect), reuses the v2.1.4/v2.1.5
//! Windows system-proxy resolver (`proxy_refresh::system_proxy`), encrypts the optional Bearer
//! token with Windows DPAPI (`<data_dir>/updater_token.bin`, magic `KMUPDTOK`), and supports
//! atomic self-replace with `.old`/`.bak` rollback, `c.db` live cache invalidation + `c.db.ver`,
//! side-by-side `.7z`/`.zip` kernel installation, and safe restart delegation.
//!
//! Strictly offline by default (`manifestUrl == ""` makes zero outbound requests).
//! Every `/api/update/*` route requires `X-Kameleo-Token` (`security_guard`) and returns
//! `Cache-Control: no-store`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::error::Error as StdError;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::Engine;
use chrono::Utc;
use ed25519_dalek::{Signature, VerifyingKey};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_LENGTH, LOCATION};
use reqwest::{redirect, Url};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use uuid::Uuid;

use kameleo_core::config::EngineConfig;
use kameleo_core::crypto_ic::{
    cdb_version_path, invalidate_cdb_caches, read_cdb_version, validate_cdb_file, warm_cdb_caches,
    write_cdb_version,
};
use kameleo_core::kernel_mgr::{
    delete_installed_kernel, extract_single_file_from_7z, extract_single_file_from_zip,
    install_kernel_archive_with_format_cb, is_reparse_point_or_symlink,
    list_installed_kernels_fast, validate_kernel_id, validate_pe_header, DeleteKernelError,
    KernelEngine, KernelInfo,
};

use crate::proxy_refresh::system_proxy::{read_system_proxy, SystemProxyConfig};
use crate::proxy_refresh::{
    classify_ip, is_local_ip, is_localhost_name, prepare_system_proxy, static_route,
    target_bypassed, tunnel_failed, IpClass, PreparedProxy, RouteInfo, RouteNote, StaticRoute,
    PROBE_TIMEOUT,
};
use crate::vault::{
    dpapi_protect, dpapi_supported, dpapi_unprotect, no_store, rename_with_retry_io, wipe_bytes,
    VaultError,
};
use crate::{constant_time_eq, AppState};

/// Route-specific request body limit for `/api/update/*` control endpoints.
pub(crate) const CONTROL_BODY_LIMIT: usize = 64 * 1024;
/// Maximum `manifest.json` size (1 MiB, per contract #20).
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Maximum `.sig` size (256 bytes, per contract #20).
pub const MAX_SIG_BYTES: u64 = 256;
/// Maximum URL length.
pub const MAX_URL_LEN: usize = 2048;
/// Maximum Bearer token length in bytes.
pub const MAX_TOKEN_BYTES: usize = 4096;
/// Maximum manual HTTP redirects per request.
pub const MAX_REDIRECTS: usize = 5;
/// Maximum download size for `app`, `engine`, `cdb` (256 MiB).
pub const MAX_SMALL_COMPONENT_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum extracted size for `cdb` (512 MiB; compressed zip/7z can expand significantly).
pub const MAX_CDB_EXTRACTED_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum download size for `chroma`, `junglefox` (1536 MiB).
pub const MAX_KERNEL_COMPONENT_BYTES: u64 = 1536 * 1024 * 1024;

const CONFIG_FILE_NAME: &str = "updater.json";
const TOKEN_FILE_NAME: &str = "updater_token.bin";
const META_FILE_NAME: &str = "updater_meta.json";
const STAGING_DIR_NAME: &str = ".update_staging";
const TOKEN_ENV_VAR: &str = "KAMELEO_UPDATER_TOKEN";
const TOKEN_MAGIC: &[u8; 8] = b"KMUPDTOK";
const TOKEN_DPAPI_ENTROPY: &[u8] =
    b"kameleo-rs/updater-token/v1/9e41b8d2-5a7f-4c03-b816-0f2d3e9a7c14";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const META_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const USER_AGENT: &str = concat!("Kameleo-Updater/", env!("CARGO_PKG_VERSION"));

/// Whether the running process is the native Tauri desktop app or the standalone headless engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfMode {
    Desktop,
    Engine,
}

impl SelfMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SelfMode::Desktop => "desktop",
            SelfMode::Engine => "engine",
        }
    }
}

/// Callback invoked by `POST /api/update/restart` (after returning 202 and brief flush delay)
/// to cleanly release listeners / single-instance mutex and spawn the replacement executable.
pub type RestartHook = Arc<dyn Fn(PathBuf) + Send + Sync + 'static>;

/// Which logical component is being checked, applied, or rolled back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UpdateComponent {
    App,
    Engine,
    Cdb,
    Chroma,
    Junglefox,
}

impl UpdateComponent {
    pub const ALL: [UpdateComponent; 5] = [
        UpdateComponent::App,
        UpdateComponent::Engine,
        UpdateComponent::Cdb,
        UpdateComponent::Chroma,
        UpdateComponent::Junglefox,
    ];

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "app" => Some(Self::App),
            "engine" => Some(Self::Engine),
            "cdb" => Some(Self::Cdb),
            "chroma" => Some(Self::Chroma),
            "junglefox" => Some(Self::Junglefox),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Engine => "engine",
            Self::Cdb => "cdb",
            Self::Chroma => "chroma",
            Self::Junglefox => "junglefox",
        }
    }

    pub fn max_download_bytes(self) -> u64 {
        match self {
            Self::App | Self::Engine | Self::Cdb => MAX_SMALL_COMPONENT_BYTES,
            Self::Chroma | Self::Junglefox => MAX_KERNEL_COMPONENT_BYTES,
        }
    }

    pub fn format_allowed(self, fmt: &str) -> bool {
        match self {
            Self::App | Self::Engine => matches!(fmt, "raw" | "zip"),
            Self::Cdb => matches!(fmt, "raw" | "zip" | "7z"),
            Self::Chroma | Self::Junglefox => matches!(fmt, "7z" | "zip"),
        }
    }

    pub fn is_self_binary(self, self_mode: SelfMode) -> bool {
        matches!(
            (self, self_mode),
            (Self::App, SelfMode::Desktop) | (Self::Engine, SelfMode::Engine)
        )
    }

    pub fn requires_idle_profiles(self, self_mode: SelfMode) -> bool {
        match self {
            Self::Cdb => true,
            Self::App | Self::Engine => self.is_self_binary(self_mode),
            Self::Chroma | Self::Junglefox => false,
        }
    }

    pub fn is_kernel(self) -> bool {
        matches!(self, Self::Chroma | Self::Junglefox)
    }

    pub fn kernel_engine(self) -> Option<KernelEngine> {
        match self {
            Self::Chroma => Some(KernelEngine::Chroma),
            Self::Junglefox => Some(KernelEngine::Junglefox),
            _ => None,
        }
    }
}

/// Plaintext Bearer token wiped on drop and redacted in every `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SecretToken(Vec<u8>);

impl SecretToken {
    pub(crate) fn new(raw: String) -> Self {
        Self(raw.into_bytes())
    }

    #[cfg(test)]
    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }

    fn to_bearer_header(&self) -> Option<HeaderValue> {
        let mut buf = Vec::with_capacity(7 + self.0.len());
        buf.extend_from_slice(b"Bearer ");
        buf.extend_from_slice(&self.0);
        let parsed = HeaderValue::from_bytes(&buf).ok().map(|mut hv| {
            hv.set_sensitive(true);
            hv
        });
        wipe_bytes(&mut buf);
        parsed
    }
}

impl fmt::Debug for SecretToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Drop for SecretToken {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

/// Non-secret config persisted in `<data_dir>/updater.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct UpdaterConfig {
    #[serde(default)]
    pub manifest_url: String,
    #[serde(default = "default_route")]
    pub route: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub allow_http: bool,
    #[serde(default)]
    pub auto_check: bool,
}

fn default_route() -> String {
    "auto".to_string()
}

impl Default for UpdaterConfig {
    fn default() -> Self {
        Self {
            manifest_url: String::new(),
            route: "auto".to_string(),
            public_key: String::new(),
            allow_http: false,
            auto_check: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSource {
    Stored,
    Env,
    None,
}

impl TokenSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stored => "stored",
            Self::Env => "env",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct AppliedMetaEntry {
    version: String,
    archive_sha256: String,
    file_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AppliedMetaMap {
    #[serde(default)]
    components: BTreeMap<String, AppliedMetaEntry>,
}

/// Live snapshot of the most recent (or currently running) background update job.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateJob {
    pub job_id: String,
    pub component: String,
    pub phase: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: f64,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub latest_version: Option<String>,
    pub latest_id: Option<String>,
    pub latest_sha256: Option<String>,
    pub restart_required: bool,
    pub route: Option<String>,
    pub proxy: Option<String>,
    pub route_note: Option<String>,
    pub error_code: Option<String>,
    pub error: Option<String>,
}

impl UpdateJob {
    fn is_active(&self) -> bool {
        matches!(
            self.phase.as_str(),
            "starting" | "checking" | "downloading" | "verifying" | "extracting" | "applying"
        )
    }
}

struct JobSlot {
    job: Option<UpdateJob>,
    cancel_flag: Option<Arc<AtomicBool>>,
    cancel_notify: Option<Arc<Notify>>,
    pending_restart: BTreeSet<String>,
    /// True while a synchronous rollback swap is in flight (blocks concurrent apply/rollback/restart/starts).
    mutating_op: bool,
    /// True while `run_apply_job` is performing an atomic swap of an idle-required component.
    swap_blocking_starts: bool,
    /// True once `POST /api/update/restart` has committed to restarting this process.
    restart_pending: bool,
    /// Number of `handle_start_profile` calls currently in flight.
    in_flight_starts: usize,
}

/// RAII gate held by `handle_start_profile` so a profile cannot enter startup concurrently with
/// an updater file swap, rollback, or pending restart.
pub struct ProfileStartGate {
    updater: Arc<UpdaterState>,
}

impl Drop for ProfileStartGate {
    fn drop(&mut self) {
        let mut g = self.updater.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        g.in_flight_starts = g.in_flight_starts.saturating_sub(1);
    }
}

struct MutatingOpGuard {
    updater: Arc<UpdaterState>,
}

impl Drop for MutatingOpGuard {
    fn drop(&mut self) {
        let mut g = self.updater.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        g.mutating_op = false;
    }
}

struct SwapBlockGuard {
    updater: Arc<UpdaterState>,
}

impl Drop for SwapBlockGuard {
    fn drop(&mut self) {
        let mut g = self.updater.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        g.swap_blocking_starts = false;
    }
}

/// Shared updater state embedded in `AppState`.
pub struct UpdaterState {
    pub self_mode: SelfMode,
    /// Original executable path captured at startup BEFORE any in-place `.old` rename.
    pub startup_exe_path: PathBuf,
    /// SHA-256 of `startup_exe_path` captured at startup (best-effort; `None` if unreadable).
    pub startup_exe_sha256: Option<String>,
    config_lock: Mutex<()>,
    /// Serializes `DELETE /api/kernels/{id}` checks & renames so concurrent deletes cannot remove the last kernel.
    kernel_delete_lock: Mutex<()>,
    job_slot: Mutex<JobSlot>,
    restart_hook: Option<RestartHook>,
    restart_triggered: AtomicBool,
}

impl fmt::Debug for UpdaterState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdaterState")
            .field("self_mode", &self.self_mode)
            .field("startup_exe_path", &self.startup_exe_path)
            .field("has_restart_hook", &self.restart_hook.is_some())
            .finish()
    }
}

impl UpdaterState {
    pub fn new(self_mode: SelfMode, restart_hook: Option<RestartHook>) -> Arc<Self> {
        let startup_exe_path = std::env::current_exe().unwrap_or_else(|_| match self_mode {
            SelfMode::Desktop => PathBuf::from("Kameleo.exe"),
            SelfMode::Engine => PathBuf::from("kameleo-engine.exe"),
        });
        let startup_exe_sha256 = sha256_file(&startup_exe_path).ok();
        Arc::new(Self {
            self_mode,
            startup_exe_path,
            startup_exe_sha256,
            config_lock: Mutex::new(()),
            kernel_delete_lock: Mutex::new(()),
            job_slot: Mutex::new(JobSlot {
                job: None,
                cancel_flag: None,
                cancel_notify: None,
                pending_restart: BTreeSet::new(),
                mutating_op: false,
                swap_blocking_starts: false,
                restart_pending: false,
                in_flight_starts: 0,
            }),
            restart_hook,
            restart_triggered: AtomicBool::new(false),
        })
    }

    /// True while rollback, an idle-required file swap, or a pending engine restart blocks profile starts.
    #[cfg(test)]
    pub fn is_blocking_profile_start(&self) -> bool {
        let g = self.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        g.mutating_op
            || g.swap_blocking_starts
            || g.restart_pending
            || self.restart_triggered.load(Ordering::SeqCst)
    }

    /// Reserve an in-flight profile start slot; returns `None` when rollback, an idle-required
    /// swap, or restart is active (`handle_start_profile` answers 409 `update_busy`).
    pub fn try_begin_profile_start(self: &Arc<Self>) -> Option<ProfileStartGate> {
        let mut g = self.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        if g.mutating_op
            || g.swap_blocking_starts
            || g.restart_pending
            || self.restart_triggered.load(Ordering::SeqCst)
        {
            return None;
        }
        g.in_flight_starts += 1;
        Some(ProfileStartGate {
            updater: self.clone(),
        })
    }

    fn has_in_flight_profile_starts(&self) -> bool {
        let g = self.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        g.in_flight_starts > 0
    }

    fn try_begin_rollback(
        self: &Arc<Self>,
        active_profiles: impl FnOnce() -> usize,
    ) -> Result<MutatingOpGuard, (&'static str, &'static str)> {
        let mut g = self.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        if g.job.as_ref().is_some_and(UpdateJob::is_active)
            || g.mutating_op
            || g.restart_pending
            || self.restart_triggered.load(Ordering::SeqCst)
        {
            return Err((
                "update_busy",
                "Cannot rollback while an update, rollback, or restart is active",
            ));
        }
        if g.in_flight_starts > 0 || active_profiles() > 0 {
            return Err((
                "profiles_running",
                "Stop all running browser profiles before rolling back",
            ));
        }
        g.mutating_op = true;
        Ok(MutatingOpGuard {
            updater: self.clone(),
        })
    }

    fn try_begin_idle_swap(
        self: &Arc<Self>,
        active_profiles: impl FnOnce() -> usize,
    ) -> Result<SwapBlockGuard, &'static str> {
        let mut g = self.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        if g.in_flight_starts > 0 || active_profiles() > 0 {
            return Err("A browser profile started during download; aborting file swap");
        }
        g.swap_blocking_starts = true;
        Ok(SwapBlockGuard {
            updater: self.clone(),
        })
    }

    fn exe_dir(&self) -> PathBuf {
        self.startup_exe_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    fn has_active_kernel_job(&self) -> bool {
        let g = self.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        g.job.as_ref().is_some_and(|j| {
            j.is_active() && matches!(j.component.as_str(), "chroma" | "junglefox")
        })
    }

    fn update_job(&self, job_id: &str, f: impl FnOnce(&mut UpdateJob)) {
        let mut g = self.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ref mut j) = g.job {
            if j.job_id == job_id {
                f(j);
            }
        }
    }

    fn finish_job_cancelled(&self, job_id: &str) {
        let mut g = self.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ref mut j) = g.job {
            if j.job_id == job_id && j.is_active() {
                j.phase = "cancelled".into();
                j.finished_at = Some(now_rfc3339());
                j.error_code = Some("cancelled".into());
                j.error = Some("Update cancelled".into());
            }
        }
        g.cancel_flag = None;
        g.cancel_notify = None;
    }

    fn finish_job_failed(&self, job_id: &str, code: &str, msg: String, route: Option<&RouteInfo>) {
        let mut g = self.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ref mut j) = g.job {
            if j.job_id == job_id && j.is_active() {
                j.phase = "failed".into();
                j.finished_at = Some(now_rfc3339());
                j.error_code = Some(code.to_string());
                j.error = Some(msg);
                if let Some(r) = route {
                    j.route = Some(r.route.as_str().to_string());
                    j.proxy = r.proxy.clone();
                    j.route_note = r.note.map(|n| n.as_str().to_string());
                }
            }
        }
        g.cancel_flag = None;
        g.cancel_notify = None;
    }

    fn finish_job_done(&self, job_id: &str, component: UpdateComponent, restart_required: bool) {
        let mut g = self.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ref mut j) = g.job {
            if j.job_id == job_id {
                j.phase = "done".into();
                j.percent = 100.0;
                j.finished_at = Some(now_rfc3339());
                j.restart_required = restart_required;
                j.error_code = None;
                j.error = None;
            }
        }
        if restart_required {
            g.pending_restart.insert(component.as_str().to_string());
        }
        g.cancel_flag = None;
        g.cancel_notify = None;
    }
}

/// Axum router containing all Stage 0 updater routes and `DELETE /api/kernels/{id}`.
pub fn router() -> Router<Arc<AppState>> {
    let upd = Router::new()
        .route("/api/update/config", get(handle_get_config).put(handle_put_config))
        .route("/api/update/check", post(handle_check))
        .route("/api/update/apply", post(handle_apply))
        .route("/api/update/status", get(handle_status))
        .route("/api/update/cancel", post(handle_cancel))
        .route("/api/update/rollback", post(handle_rollback))
        .route("/api/update/restart", post(handle_restart))
        .layer(DefaultBodyLimit::max(CONTROL_BODY_LIMIT));
    upd.route("/api/kernels/{id}", delete(handle_delete_kernel))
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn decode_hex_exact(raw: &str, expected_bytes: usize) -> Option<Vec<u8>> {
    if raw.len() != expected_bytes * 2 {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(expected_bytes);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(t.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("path has no parent directory"))?;
    fs::create_dir_all(dir)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let tmp = dir.join(format!(".{name}.{}.tmp", Uuid::new_v4().simple()));
    let res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
        drop(f);
        rename_with_retry_io(&tmp, path)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn with_appended_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(suffix);
    path.with_file_name(name)
}

struct FileCleanupGuard(Option<PathBuf>);

impl Drop for FileCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Startup cleanup (preserves `.old` and `.bak` for post-restart rollback!)
// ------------------------------------------------------------------------------------------------

/// Best-effort startup removal of stale `.update_staging` files (`*.part`, `*.tmp`, orphaned temp
/// dirs) and orphaned kernel `.staging-*` / `.deleting-*` leftovers. NEVER deletes `.old` or `.bak`
/// rollback backups and NEVER traverses symlinks or NTFS junctions.
pub fn cleanup_staging_dirs(config: &EngineConfig, startup_exe_path: Option<&Path>) {
    let mut staging_roots = vec![config.data_dir.join(STAGING_DIR_NAME)];
    if let Some(exe_dir) = startup_exe_path.and_then(Path::parent) {
        staging_roots.push(exe_dir.join(STAGING_DIR_NAME));
    }
    let mut kernel_roots = vec![config.install_kernels_dir(), config.data_dir.join("kernels")];
    let mut seen_kroots = HashSet::new();
    for kroot in kernel_roots.drain(..) {
        let key = kroot.to_string_lossy().to_ascii_lowercase();
        if !seen_kroots.insert(key) || is_reparse_point_or_symlink(&kroot) {
            continue;
        }
        staging_roots.push(kroot.join(STAGING_DIR_NAME));
        if let Ok(rd) = fs::read_dir(&kroot) {
            for entry in rd.flatten() {
                let p = entry.path();
                if is_reparse_point_or_symlink(&p) {
                    continue;
                }
                let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if (name.starts_with(".staging-")
                    || name.starts_with(".deleting-")
                    || name.starts_with(".backup-"))
                    && p.is_dir()
                {
                    let _ = fs::remove_dir_all(&p);
                }
            }
        }
    }
    if let Some(ref cdb) = config.c_db_path {
        if let Some(parent) = cdb.parent() {
            let in_legacy = config
                .kameleo_install_dir
                .as_ref()
                .is_some_and(|ld| path_starts_with_ci(parent, ld));
            if !in_legacy && !is_reparse_point_or_symlink(parent) {
                staging_roots.push(parent.join(STAGING_DIR_NAME));
            }
        }
    }

    let mut seen = HashSet::new();
    for sdir in staging_roots {
        let key = sdir.to_string_lossy().to_ascii_lowercase();
        if !seen.insert(key) || !sdir.exists() || is_reparse_point_or_symlink(&sdir) {
            continue;
        }
        if let Ok(rd) = fs::read_dir(&sdir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if is_reparse_point_or_symlink(&p) {
                    continue;
                }
                let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if p.is_file() && (name.ends_with(".part") || name.ends_with(".tmp")) {
                    let _ = fs::remove_file(&p);
                } else if p.is_dir() && (name.starts_with(".extract") || name.starts_with(".staging-")) {
                    let _ = fs::remove_dir_all(&p);
                }
            }
        }
        // Remove staging dir itself only if empty (quiet no-op otherwise).
        let _ = fs::remove_dir(&sdir);
    }
}

fn path_starts_with_ci(path: &Path, base: &Path) -> bool {
    let p = path
        .canonicalize()
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .to_ascii_lowercase();
    let b = base
        .canonicalize()
        .unwrap_or_else(|_| base.to_path_buf())
        .to_string_lossy()
        .to_ascii_lowercase();
    let b_trim = b.trim_end_matches(['\\', '/']);
    p == b_trim || p.starts_with(&format!("{b_trim}\\")) || p.starts_with(&format!("{b_trim}/"))
}

// ------------------------------------------------------------------------------------------------
// Ed25519 key & signature parsing / verification (RFC 8032 strict)
// ------------------------------------------------------------------------------------------------

/// Parse an Ed25519 public key encoded as 64 ASCII hex chars OR standard Base64 decoding to 32 bytes.
/// Rejects malformed points and weak/small-order keys. Returns `(raw_bytes, normalized_lowercase_64_hex)`.
pub fn parse_public_key(raw: &str) -> Result<([u8; 32], String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Public key is empty".into());
    }
    let decoded = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        decode_hex_exact(trimmed, 32).ok_or_else(|| "Invalid hex public key".to_string())?
    } else {
        let b = base64::engine::general_purpose::STANDARD
            .decode(trimmed)
            .map_err(|_| "Public key must be 64 hex characters or standard Base64 (32 bytes)".to_string())?;
        if b.len() != 32 {
            return Err(format!(
                "Base64 public key decoded to {} bytes (expected 32)",
                b.len()
            ));
        }
        b
    };
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| "Public key must be exactly 32 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&arr)
        .map_err(|_| "Public key is not a valid Ed25519 curve point".to_string())?;
    if vk.is_weak() {
        return Err("Public key is a weak/small-order Ed25519 point".to_string());
    }
    Ok((arr, hex_lower(&arr)))
}

/// Parse an Ed25519 signature `.sig` file (max 256 bytes) in any of the 3 contract encodings:
/// 1. Raw 64 bytes
/// 2. 128 ASCII hex chars (with optional surrounding whitespace)
/// 3. Standard Base64 decoding to 64 bytes (with optional surrounding whitespace)
pub fn parse_signature(raw: &[u8]) -> Result<[u8; 64], String> {
    if raw.len() as u64 > MAX_SIG_BYTES {
        return Err(format!("Signature exceeds {MAX_SIG_BYTES}-byte limit"));
    }
    if raw.len() == 64 {
        let mut arr = [0u8; 64];
        arr.copy_from_slice(raw);
        return Ok(arr);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| "Signature must be raw 64 bytes, 128 hex chars, or standard Base64".to_string())?
        .trim();
    if text.len() == 128 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = decode_hex_exact(text, 64)
            .ok_or_else(|| "Invalid hex Ed25519 signature".to_string())?;
        let arr: [u8; 64] = bytes
            .try_into()
            .map_err(|_| "Invalid signature length".to_string())?;
        return Ok(arr);
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text)
        .map_err(|_| "Signature must be 128 hex chars, standard Base64 (64 bytes), or raw 64 bytes".to_string())?;
    if bytes.len() != 64 {
        return Err(format!(
            "Decoded signature is {} bytes (expected 64)",
            bytes.len()
        ));
    }
    let arr: [u8; 64] = bytes
        .try_into()
        .map_err(|_| "Invalid signature length".to_string())?;
    Ok(arr)
}

/// Strictly verify an RFC 8032 pure Ed25519 signature (`verify_strict`: rejects non-canonical
/// `R`, `s >= L`, and small-order key/signature malleability).
pub fn verify_manifest_signature(
    pub_key_bytes: &[u8; 32],
    manifest_bytes: &[u8],
    sig_raw: &[u8],
) -> Result<(), String> {
    let vk = VerifyingKey::from_bytes(pub_key_bytes)
        .map_err(|_| "Invalid configured Ed25519 public key".to_string())?;
    if vk.is_weak() {
        return Err("Configured Ed25519 public key is weak".to_string());
    }
    let sig_bytes = parse_signature(sig_raw)?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(manifest_bytes, &sig)
        .map_err(|_| "Ed25519 manifest signature verification failed".to_string())
}

/// Compute the sibling `.sig` URL for `manifest.json` (`path + ".sig"`, preserving query string).
pub fn compute_sig_url(manifest_url: &Url) -> Url {
    let mut u = manifest_url.clone();
    let new_path = format!("{}.sig", u.path());
    u.set_path(&new_path);
    u.set_fragment(None);
    u
}

// ------------------------------------------------------------------------------------------------
// URL & redirect security policy
// ------------------------------------------------------------------------------------------------

/// Exact same-origin check (scheme, host, effective port). Used to decide whether `Authorization`
/// may be sent on component fetches and redirects.
pub fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Validate an update URL (manifest, `.sig`, component URL, or redirect hop).
/// - Requires `https://`, or `http://` ONLY when `allow_http == true` (`http_not_allowed`).
/// - Rejects URL userinfo (`user:pass@host`), whitespace/control chars, > 2048 bytes, and non-HTTP schemes.
/// - Allows user self-hosted loopback/LAN/public hosts, while blocking forbidden IP classes
///   (unspecified `0.0.0.0`/`::`, multicast, broadcast/reserved, link-local, cloud metadata)
///   and the engine's own loopback port (prevents self-deadlock).
pub fn validate_update_url(
    raw: &str,
    allow_http: bool,
    blocked_loopback_port: Option<u16>,
) -> Result<Url, (&'static str, String)> {
    if raw.is_empty() {
        return Err(("invalid_url", "URL is empty".into()));
    }
    if raw.len() > MAX_URL_LEN {
        return Err(("invalid_url", format!("URL exceeds {MAX_URL_LEN} bytes")));
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err((
            "invalid_url",
            "URL must not contain whitespace or control characters".into(),
        ));
    }
    let url = Url::parse(raw).map_err(|_| ("invalid_url", "Invalid absolute URL".into()))?;
    validate_parsed_url(&url, allow_http, blocked_loopback_port)?;
    Ok(url)
}

fn validate_parsed_url(
    url: &Url,
    allow_http: bool,
    blocked_loopback_port: Option<u16>,
) -> Result<(), (&'static str, String)> {
    if url.as_str().len() > MAX_URL_LEN {
        return Err(("invalid_url", format!("URL exceeds {MAX_URL_LEN} bytes")));
    }
    match url.scheme() {
        "https" => {}
        "http" => {
            if !allow_http {
                return Err((
                    "http_not_allowed",
                    "Plain-text HTTP update URL requires allowHttp=true".into(),
                ));
            }
        }
        _ => {
            return Err((
                "invalid_url",
                "Update URL must use https:// (or http:// when allowHttp is enabled)".into(),
            ));
        }
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err((
            "invalid_url",
            "Credentials inside update URL are not allowed; configure the Bearer token instead".into(),
        ));
    }
    let Some(host) = url.host_str().filter(|h| !h.is_empty()) else {
        return Err(("invalid_url", "Update URL has no host".into()));
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        match classify_ip(ip) {
            IpClass::Forbidden => {
                return Err((
                    "blocked_address",
                    "Update URL targets a forbidden address range".into(),
                ));
            }
            IpClass::Loopback => {
                if let Some(ep) = blocked_loopback_port {
                    if url.port_or_known_default() == Some(ep) {
                        return Err((
                            "blocked_address",
                            "Update URL cannot target the engine's own listening port".into(),
                        ));
                    }
                }
            }
            IpClass::Other => {}
        }
    } else if is_localhost_name(bare) {
        if let Some(ep) = blocked_loopback_port {
            if url.port_or_known_default() == Some(ep) {
                return Err((
                    "blocked_address",
                    "Update URL cannot target the engine's own listening port".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Resolve a component `url` (relative or absolute) against `manifest_url` and validate it.
pub fn resolve_component_url(
    manifest_url: &Url,
    raw_comp_url: &str,
    allow_http: bool,
    blocked_loopback_port: Option<u16>,
) -> Result<Url, (&'static str, String)> {
    if raw_comp_url.is_empty() || raw_comp_url.len() > MAX_URL_LEN {
        return Err(("manifest_invalid", "Component url is empty or too long".into()));
    }
    if raw_comp_url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err((
            "manifest_invalid",
            "Component url must not contain whitespace or control characters".into(),
        ));
    }
    let resolved = manifest_url
        .join(raw_comp_url)
        .map_err(|_| ("manifest_invalid", "Component url could not be resolved".into()))?;
    validate_parsed_url(&resolved, allow_http, blocked_loopback_port)?;
    Ok(resolved)
}

/// Validate one manual redirect transition `current -> location_raw`.
/// Returns `(next_url, keep_authorization)`. Once `send_auth` becomes `false` on a cross-origin
/// hop, it stays `false` for all subsequent hops even if redirected back to `auth_origin`.
pub fn evaluate_redirect_hop(
    auth_origin: &Url,
    current: &Url,
    location_raw: &str,
    send_auth: bool,
    allow_http: bool,
    hop_index: usize,
    blocked_loopback_port: Option<u16>,
) -> Result<(Url, bool), (&'static str, String)> {
    if hop_index >= MAX_REDIRECTS {
        return Err((
            "too_many_redirects",
            format!("Exceeded maximum of {MAX_REDIRECTS} redirects"),
        ));
    }
    let loc = location_raw.trim();
    if loc.is_empty() || loc.len() > MAX_URL_LEN || loc.chars().any(char::is_control) {
        return Err(("redirect_blocked", "Invalid redirect Location header".into()));
    }
    let next = current
        .join(loc)
        .map_err(|_| ("redirect_blocked", "Malformed redirect target URL".into()))?;
    if current.scheme() == "https" && next.scheme() == "http" {
        return Err((
            "redirect_downgrade",
            "Blocked insecure https -> http redirect downgrade".into(),
        ));
    }
    validate_parsed_url(&next, allow_http, blocked_loopback_port)
        .map_err(|(code, msg)| {
            if code == "http_not_allowed" {
                (code, msg)
            } else {
                ("redirect_blocked", msg)
            }
        })?;
    let keep_auth = send_auth && same_origin(auth_origin, &next);
    Ok((next, keep_auth))
}

// ------------------------------------------------------------------------------------------------
// Manifest schema parsing & validation
// ------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ParsedComponent {
    pub component: UpdateComponent,
    pub id: Option<String>,
    pub version: String,
    pub url: Url,
    pub sha256: String,
    pub size: u64,
    pub format: String,
    pub min_app_version: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ParsedManifest {
    pub schema: u64,
    pub channel: String,
    pub published_at: String,
    pub notes: String,
    pub components: BTreeMap<UpdateComponent, ParsedComponent>,
}

pub fn parse_and_validate_manifest(
    raw: &[u8],
    manifest_url: &Url,
    allow_http: bool,
    blocked_loopback_port: Option<u16>,
) -> Result<ParsedManifest, (&'static str, String)> {
    if raw.len() as u64 > MAX_MANIFEST_BYTES {
        return Err((
            "manifest_too_large",
            format!("manifest.json exceeds {MAX_MANIFEST_BYTES}-byte limit"),
        ));
    }
    let val: Value = serde_json::from_slice(raw)
        .map_err(|e| ("manifest_invalid", format!("manifest.json is not valid UTF-8 JSON: {e}")))?;
    let Some(obj) = val.as_object() else {
        return Err(("manifest_invalid", "manifest.json root must be a JSON object".into()));
    };
    let schema = obj
        .get("schema")
        .and_then(Value::as_u64)
        .ok_or(("manifest_invalid", "manifest.json missing integer 'schema'".into()))?;
    if schema != 1 {
        return Err((
            "manifest_invalid",
            format!("Unsupported manifest schema version {schema} (expected 1)"),
        ));
    }
    let channel = match obj.get("channel") {
        None | Some(Value::Null) => "stable".to_string(),
        Some(Value::String(s)) if s.len() <= 64 && !s.chars().any(char::is_control) => s.clone(),
        _ => return Err(("manifest_invalid", "Invalid manifest 'channel'".into())),
    };
    let published_at = match obj.get("publishedAt") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) if s.len() <= 64 && !s.chars().any(char::is_control) => s.clone(),
        _ => return Err(("manifest_invalid", "Invalid manifest 'publishedAt'".into())),
    };
    let notes = match obj.get("notes") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) if s.len() <= 16_384 => s.clone(),
        _ => return Err(("manifest_invalid", "Invalid manifest 'notes' (max 16 KiB string)".into())),
    };
    let Some(comps_obj) = obj.get("components").and_then(Value::as_object) else {
        return Err(("manifest_invalid", "manifest.json missing 'components' object".into()));
    };

    let mut components = BTreeMap::new();
    for comp in UpdateComponent::ALL {
        let Some(entry_val) = comps_obj.get(comp.as_str()) else {
            continue;
        };
        if entry_val.is_null() {
            continue;
        }
        let Some(eobj) = entry_val.as_object() else {
            return Err((
                "manifest_invalid",
                format!("components.{} must be a JSON object", comp.as_str()),
            ));
        };
        let version = match eobj.get("version").and_then(Value::as_str) {
            Some(s) if !s.trim().is_empty() && s.len() <= 64 && !s.chars().any(char::is_control) => {
                s.trim().to_string()
            }
            _ => {
                return Err((
                    "manifest_invalid",
                    format!("components.{}.version must be a non-empty string", comp.as_str()),
                ));
            }
        };
        let raw_url = eobj
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                (
                    "manifest_invalid",
                    format!("components.{}.url is required", comp.as_str()),
                )
            })?;
        let resolved_url = resolve_component_url(manifest_url, raw_url, allow_http, blocked_loopback_port)
            .map_err(|(code, m)| (code, format!("components.{}.url: {m}", comp.as_str())))?;

        let raw_sha = eobj
            .get("sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                (
                    "manifest_invalid",
                    format!("components.{}.sha256 is required", comp.as_str()),
                )
            })?;
        let sha256 = normalize_sha256_hex(raw_sha).ok_or_else(|| {
            (
                "manifest_invalid",
                format!("components.{}.sha256 must be 64 hex characters", comp.as_str()),
            )
        })?;

        let size = eobj
            .get("size")
            .and_then(Value::as_u64)
            .filter(|&s| s > 0)
            .ok_or_else(|| {
                (
                    "manifest_invalid",
                    format!("components.{}.size must be a positive integer", comp.as_str()),
                )
            })?;
        let cap = comp.max_download_bytes();
        if size > cap {
            return Err((
                "manifest_invalid",
                format!(
                    "components.{}.size ({size} bytes) exceeds limit ({cap} bytes)",
                    comp.as_str()
                ),
            ));
        }

        let format = match eobj.get("format").and_then(Value::as_str) {
            Some(f) if comp.format_allowed(f) => f.to_string(),
            _ => {
                return Err((
                    "manifest_invalid",
                    format!("components.{}.format is missing or unsupported", comp.as_str()),
                ));
            }
        };

        let id = if let Some(eng) = comp.kernel_engine() {
            let raw_id = eobj
                .get("id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    (
                        "manifest_invalid",
                        format!("components.{}.id is required for kernel components", comp.as_str()),
                    )
                })?;
            validate_kernel_id(raw_id, Some(eng)).map_err(|e| {
                (
                    "manifest_invalid",
                    format!("components.{}.id invalid: {e}", comp.as_str()),
                )
            })?;
            Some(raw_id.to_string())
        } else {
            None
        };

        let min_app_version = match eobj.get("minAppVersion") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.trim().is_empty() => None,
            Some(Value::String(s)) => {
                let clean = s.trim();
                Version::parse(clean).map_err(|_| {
                    (
                        "manifest_invalid",
                        format!(
                            "components.{}.minAppVersion is not valid semver: {clean}",
                            comp.as_str()
                        ),
                    )
                })?;
                Some(clean.to_string())
            }
            _ => {
                return Err((
                    "manifest_invalid",
                    format!("components.{}.minAppVersion must be a string", comp.as_str()),
                ));
            }
        };

        let comp_notes = match eobj.get("notes") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.len() <= 4096 => Some(s.clone()),
            _ => {
                return Err((
                    "manifest_invalid",
                    format!("components.{}.notes must be a string (max 4 KiB)", comp.as_str()),
                ));
            }
        };

        components.insert(
            comp,
            ParsedComponent {
                component: comp,
                id,
                version,
                url: resolved_url,
                sha256,
                size,
                format,
                min_app_version,
                notes: comp_notes,
            },
        );
    }

    Ok(ParsedManifest {
        schema,
        channel,
        published_at,
        notes,
        components,
    })
}

/// True if `min_app_version` is strictly newer than `current_app_version` (using `semver`).
pub fn requires_newer_app(current_app_version: &str, min_app_version: Option<&str>) -> bool {
    let Some(min_raw) = min_app_version.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let (Ok(cur), Ok(min)) = (Version::parse(current_app_version), Version::parse(min_raw)) else {
        return false;
    };
    cur < min
}

/// Parse a dotted numeric version (`"159.0.8200.12"`) into a vector of integers.
fn parse_dotted_version(raw: &str) -> Option<Vec<u32>> {
    let t = raw.trim();
    if t.is_empty() || t.len() > 64 {
        return None;
    }
    let parts: Option<Vec<u32>> = t
        .split('.')
        .map(|seg| {
            if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
                None
            } else {
                seg.parse::<u32>().ok()
            }
        })
        .collect();
    parts.filter(|p| !p.is_empty())
}

fn compare_dotted_versions(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    let n = a.len().max(b.len());
    for i in 0..n {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

// ------------------------------------------------------------------------------------------------
// Config & DPAPI Bearer token persistence
// ------------------------------------------------------------------------------------------------

pub fn config_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CONFIG_FILE_NAME)
}

pub fn token_path(data_dir: &Path) -> PathBuf {
    data_dir.join(TOKEN_FILE_NAME)
}

fn meta_path(data_dir: &Path) -> PathBuf {
    data_dir.join(META_FILE_NAME)
}

pub fn load_config(data_dir: &Path) -> UpdaterConfig {
    let p = config_path(data_dir);
    let Ok(raw) = fs::read(p) else {
        return UpdaterConfig::default();
    };
    let Ok(mut cfg) = serde_json::from_slice::<UpdaterConfig>(&raw) else {
        return UpdaterConfig::default();
    };
    if cfg.route != "direct" {
        cfg.route = "auto".into();
    }
    if !cfg.public_key.is_empty() {
        if let Ok((_, norm)) = parse_public_key(&cfg.public_key) {
            cfg.public_key = norm;
        }
    }
    cfg
}

pub fn save_config(data_dir: &Path, cfg: &UpdaterConfig) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| std::io::Error::other(format!("serialize updater config: {e}")))?;
    atomic_write_bytes(&config_path(data_dir), &bytes)
}

fn load_applied_meta(data_dir: &Path) -> AppliedMetaMap {
    fs::read(meta_path(data_dir))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_applied_meta_entry(
    data_dir: &Path,
    component: UpdateComponent,
    entry: Option<AppliedMetaEntry>,
) {
    let mut map = load_applied_meta(data_dir);
    match entry {
        Some(e) => {
            map.components.insert(component.as_str().to_string(), e);
        }
        None => {
            map.components.remove(component.as_str());
        }
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&map) {
        let _ = atomic_write_bytes(&meta_path(data_dir), &bytes);
    }
}

/// Encrypt and atomically save the updater Bearer token to `<data_dir>/updater_token.bin`
/// using Windows DPAPI (`KMUPDTOK || DPAPI blob`). Plaintext bytes are wiped immediately.
pub(crate) fn save_dpapi_token(data_dir: &Path, token: &SecretToken) -> Result<(), String> {
    if !dpapi_supported() {
        return Err("DPAPI token storage is only supported on Windows".into());
    }
    let blob = dpapi_protect(&token.0, TOKEN_DPAPI_ENTROPY)
        .map_err(|_| "Failed to encrypt updater token with DPAPI".to_string())?;
    let mut out = Vec::with_capacity(TOKEN_MAGIC.len() + blob.len());
    out.extend_from_slice(TOKEN_MAGIC);
    out.extend_from_slice(&blob);
    atomic_write_bytes(&token_path(data_dir), &out)
        .map_err(|e| format!("Failed to persist updater token: {e}"))
}

pub(crate) fn clear_dpapi_token(data_dir: &Path) -> Result<(), String> {
    match fs::remove_file(token_path(data_dir)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("Failed to delete stored updater token: {e}")),
    }
}

fn read_env_token() -> Option<SecretToken> {
    let raw = std::env::var(TOKEN_ENV_VAR).ok()?;
    let clean = raw.trim().to_string();
    if clean.is_empty()
        || clean.len() > MAX_TOKEN_BYTES
        || clean.chars().any(char::is_control)
    {
        return None;
    }
    Some(SecretToken::new(clean))
}

/// Resolve the active Bearer token (`stored` DPAPI file wins over `KAMELEO_UPDATER_TOKEN` env).
/// Returns `Err` only if `updater_token.bin` exists on disk but is corrupt or undecryptable.
pub(crate) fn load_token(data_dir: &Path) -> Result<(Option<SecretToken>, TokenSource), String> {
    let p = token_path(data_dir);
    match fs::read(&p) {
        Ok(raw) => {
            if !dpapi_supported() {
                return Err("DPAPI is unavailable on this platform".into());
            }
            let Some(blob) = raw.strip_prefix(TOKEN_MAGIC.as_slice()) else {
                return Err("Stored updater_token.bin has an invalid file header".into());
            };
            let mut plain = dpapi_unprotect(blob, TOKEN_DPAPI_ENTROPY).map_err(|e| match e {
                VaultError::Decrypt(_) => {
                    "Stored updater_token.bin could not be decrypted for the current Windows user"
                        .to_string()
                }
                _ => "Stored updater_token.bin is unreadable or corrupt".to_string(),
            })?;
            let text_res = std::str::from_utf8(&plain).map(str::to_owned);
            wipe_bytes(&mut plain);
            let text = text_res
                .map_err(|_| "Stored updater_token.bin did not contain valid UTF-8".to_string())?;
            if text.is_empty() || text.len() > MAX_TOKEN_BYTES || text.chars().any(char::is_control)
            {
                let mut tmp = text.into_bytes();
                wipe_bytes(&mut tmp);
                return Err("Stored updater_token.bin contains an invalid token".into());
            }
            Ok((Some(SecretToken::new(text)), TokenSource::Stored))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(tok) = read_env_token() {
                Ok((Some(tok), TokenSource::Env))
            } else {
                Ok((None, TokenSource::None))
            }
        }
        Err(e) => Err(format!("Cannot read updater_token.bin: {e}")),
    }
}

fn masked_config_json(data_dir: &Path, cfg: &UpdaterConfig) -> Value {
    let (has_token, token_source) = match load_token(data_dir) {
        Ok((Some(_), src)) => (true, src),
        Ok((None, _)) => (false, TokenSource::None),
        Err(reason) => {
            // File exists on disk but cannot be decrypted; log sanitized warning, keep UI usable so user can clear/replace it.
            tracing::warn!("updater: {reason}");
            (true, TokenSource::Stored)
        }
    };
    json!({
        "manifestUrl": cfg.manifest_url,
        "route": cfg.route,
        "publicKey": cfg.public_key,
        "hasToken": has_token,
        "tokenSource": token_source.as_str(),
        "allowHttp": cfg.allow_http,
        "autoCheck": cfg.auto_check,
    })
}

// ------------------------------------------------------------------------------------------------
// Outbound HTTP with system-proxy route reuse + manual redirect + auth stripping
// ------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirectDnsErr {
    NotFound,
    Blocked,
}

impl fmt::Display for DirectDnsErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFound => "host name did not resolve",
            Self::Blocked => "host name resolved only to forbidden addresses",
        })
    }
}

impl StdError for DirectDnsErr {}

/// Direct resolver for self-hosted/public update URLs: allows loopback, LAN, and public IPs,
/// while refusing forbidden ranges (unspecified, multicast, broadcast, link-local, cloud metadata).
struct UpdaterDirectResolver;

impl Resolve for UpdaterDirectResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            if is_localhost_name(&host) {
                let addrs = vec![
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                    SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
                ];
                return Ok(Box::new(addrs.into_iter()) as Addrs);
            }
            let raw: Vec<SocketAddr> = match tokio::time::timeout(
                LOOKUP_TIMEOUT,
                tokio::net::lookup_host((host.as_str(), 0)),
            )
            .await
            {
                Ok(Ok(it)) => it.collect(),
                _ => return Err(Box::new(DirectDnsErr::NotFound) as Box<dyn StdError + Send + Sync>),
            };
            if raw.is_empty() {
                return Err(Box::new(DirectDnsErr::NotFound) as Box<dyn StdError + Send + Sync>);
            }
            let kept: Vec<SocketAddr> = raw
                .into_iter()
                .filter(|a| classify_ip(a.ip()) != IpClass::Forbidden)
                .collect();
            if kept.is_empty() {
                Err(Box::new(DirectDnsErr::Blocked) as Box<dyn StdError + Send + Sync>)
            } else {
                Ok(Box::new(kept.into_iter()) as Addrs)
            }
        })
    }
}

struct NoLocalResolver;

impl Resolve for NoLocalResolver {
    fn resolve(&self, _name: Name) -> Resolving {
        Box::pin(async {
            Err(Box::new(DirectDnsErr::Blocked) as Box<dyn StdError + Send + Sync>)
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RoutePref {
    Auto,
    Direct,
}

impl RoutePref {
    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "auto" => Some(Self::Auto),
            "direct" => Some(Self::Direct),
            _ => None,
        }
    }
}

async fn plan_route_for_url(
    pref: RoutePref,
    sys: &SystemProxyConfig,
    url: &Url,
    blocked_loopback_ports: &HashSet<u16>,
) -> Result<(RouteInfo, Option<PreparedProxy>), (&'static str, String)> {
    if pref == RoutePref::Direct {
        return Ok((RouteInfo::direct(None), None));
    }
    let (proxy, bypass) = match static_route(sys, url) {
        StaticRoute::Direct(note) => return Ok((RouteInfo::direct(Some(note)), None)),
        StaticRoute::Candidate { proxy, bypass } => (proxy, bypass),
    };
    if bypass {
        return Ok((RouteInfo::direct(Some(RouteNote::Bypassed)), None));
    }
    // For DNS names, locally check whether all resolved addresses are LAN/loopback (bypass proxy)
    // or forbidden (block before handing name to proxy). Unresolved DNS goes to the proxy (Clash case).
    if let Some(host) = url.host_str() {
        let bare = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        if bare.parse::<IpAddr>().is_err() && !is_localhost_name(bare) {
            let ips: Vec<IpAddr> = match tokio::time::timeout(
                Duration::from_millis(1200),
                tokio::net::lookup_host((bare, 0)),
            )
            .await
            {
                Ok(Ok(it)) => it.map(|a| a.ip()).collect(),
                _ => Vec::new(),
            };
            if !ips.is_empty() {
                if ips.iter().any(|ip| classify_ip(*ip) == IpClass::Forbidden) {
                    return Err((
                        "blocked_address",
                        "Update URL resolved to a forbidden address range".into(),
                    ));
                }
                if ips.iter().all(|ip| is_local_ip(*ip)) {
                    return Ok((RouteInfo::direct(Some(RouteNote::Bypassed)), None));
                }
            }
        }
    }
    match prepare_system_proxy(proxy, blocked_loopback_ports, PROBE_TIMEOUT).await {
        Ok(prepared) => Ok((RouteInfo::system_proxy(&prepared.endpoint), Some(prepared))),
        Err(note) => Ok((RouteInfo::direct(Some(note)), None)),
    }
}

fn build_direct_client(total_timeout: Option<Duration>) -> reqwest::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .referer(false)
        .redirect(redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .pool_max_idle_per_host(0)
        .user_agent(USER_AGENT)
        .dns_resolver(Arc::new(UpdaterDirectResolver));
    if let Some(t) = total_timeout {
        b = b.timeout(t);
    }
    b.build()
}

fn build_proxied_client(
    prepared: &PreparedProxy,
    total_timeout: Option<Duration>,
) -> reqwest::Result<reqwest::Client> {
    let mut p = reqwest::Proxy::all(format!("http://{}", prepared.addr))?;
    if let Some((user, pass)) = prepared.endpoint.credentials() {
        p = p.basic_auth(user, pass);
    }
    let mut b = reqwest::Client::builder()
        .no_proxy()
        .proxy(p)
        .referer(false)
        .redirect(redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .pool_max_idle_per_host(0)
        .user_agent(USER_AGENT)
        .dns_resolver(Arc::new(NoLocalResolver));
    if let Some(t) = total_timeout {
        b = b.timeout(t);
    }
    b.build()
}

fn classify_transport_error(
    e: &reqwest::Error,
    target: &Url,
    via_proxy: bool,
) -> (&'static str, String) {
    if e.is_timeout() {
        return ("timeout", "Update request timed out".into());
    }
    if via_proxy && (target.scheme() == "http" || tunnel_failed(e)) {
        return ("proxy_connect", "Could not connect through the system proxy".into());
    }
    let mut cur: Option<&(dyn StdError + 'static)> = Some(e);
    while let Some(err) = cur {
        if let Some(d) = err.downcast_ref::<DirectDnsErr>() {
            return match d {
                DirectDnsErr::NotFound => ("dns", "Update server host name did not resolve".into()),
                DirectDnsErr::Blocked => (
                    "blocked_address",
                    "Update server resolved only to forbidden addresses".into(),
                ),
            };
        }
        cur = err.source();
    }
    // Never format `reqwest::Error` directly so URLs/tokens/proxy auth can never leak.
    ("connect", "Could not connect to the update server".into())
}

struct FetchError {
    code: &'static str,
    message: String,
    http_status: Option<u16>,
    route: RouteInfo,
}

impl FetchError {
    fn http_response_status(&self) -> StatusCode {
        match self.code {
            "not_configured"
            | "http_not_allowed"
            | "invalid_url"
            | "invalid_route"
            | "invalid_body"
            | "invalid_public_key"
            | "invalid_token"
            | "blocked_address" => StatusCode::BAD_REQUEST,
            "manifest_too_large"
            | "manifest_invalid"
            | "signature_missing"
            | "signature_invalid" => StatusCode::UNPROCESSABLE_ENTITY,
            "token_decrypt_failed" => StatusCode::INTERNAL_SERVER_ERROR,
            _ => StatusCode::BAD_GATEWAY,
        }
    }
}

/// Race `fut` against cancellation without a `Notify::notify_waiters()` lost-wakeup window:
/// the waiter is pinned and enabled BEFORE reading `flag`.
async fn race_cancel<T, F: std::future::Future<Output = T>>(
    fut: F,
    flag: &AtomicBool,
    notify: &Notify,
) -> Option<T> {
    let notified = notify.notified();
    tokio::pin!(notified);
    notified.as_mut().enable();
    if flag.load(Ordering::SeqCst) {
        return None;
    }
    tokio::select! {
        biased;
        _ = &mut notified => None,
        res = fut => Some(res),
    }
}

/// Issue a `GET` request with manual redirect following (`<= MAX_REDIRECTS`), `https -> http`
/// downgrade blocking, cross-origin `Authorization` stripping, and system-proxy route planning.
#[allow(clippy::too_many_arguments)]
async fn send_get_following_redirects(
    initial_url: &Url,
    auth_origin: &Url,
    token: Option<&SecretToken>,
    allow_http: bool,
    pref: RoutePref,
    sys: &SystemProxyConfig,
    blocked_loopback_ports: &HashSet<u16>,
    engine_port: Option<u16>,
    total_timeout: Option<Duration>,
    cancel: Option<(&AtomicBool, &Notify)>,
) -> Result<(reqwest::Response, RouteInfo), FetchError> {
    let mut current = initial_url.clone();
    let mut send_auth = token.is_some() && same_origin(auth_origin, &current);

    let (first_route, first_proxy) =
        plan_route_for_url(pref, sys, &current, blocked_loopback_ports)
            .await
            .map_err(|(code, message)| FetchError {
                code,
                message,
                http_status: None,
                route: RouteInfo::direct(None),
            })?;

    let direct_client = build_direct_client(total_timeout).map_err(|_| FetchError {
        code: "connect",
        message: "Failed to initialize HTTP client".into(),
        http_status: None,
        route: first_route.clone(),
    })?;
    let mut first_proxy_opt = first_proxy;

    for hop in 0..=MAX_REDIRECTS {
        if let Some((flag, _)) = cancel {
            if flag.load(Ordering::SeqCst) {
                return Err(FetchError {
                    code: "cancelled",
                    message: "Update cancelled".into(),
                    http_status: None,
                    route: first_route,
                });
            }
        }

        let (hop_client, via_proxy) = if hop == 0 {
            if let Some(ref p) = first_proxy_opt {
                let pc = build_proxied_client(p, total_timeout).map_err(|_| FetchError {
                    code: "proxy_connect",
                    message: "Failed to initialize system proxy HTTP client".into(),
                    http_status: None,
                    route: first_route.clone(),
                })?;
                (pc, true)
            } else {
                (direct_client.clone(), false)
            }
        } else if pref == RoutePref::Auto && !target_bypassed(sys, &current) {
            match plan_route_for_url(pref, sys, &current, blocked_loopback_ports).await {
                Ok((_, Some(p))) => {
                    let pc = build_proxied_client(&p, total_timeout).map_err(|_| FetchError {
                        code: "proxy_connect",
                        message: "Failed to initialize system proxy HTTP client".into(),
                        http_status: None,
                        route: first_route.clone(),
                    })?;
                    first_proxy_opt = Some(p);
                    (pc, true)
                }
                Ok((_, None)) => (direct_client.clone(), false),
                Err((code, message)) => {
                    return Err(FetchError {
                        code: if code == "blocked_address" { "redirect_blocked" } else { code },
                        message,
                        http_status: None,
                        route: first_route,
                    });
                }
            }
        } else {
            (direct_client.clone(), false)
        };

        let mut req = hop_client
            .get(current.clone())
            .header(ACCEPT, HeaderValue::from_static("*/*"));
        if send_auth {
            if let Some(hv) = token.and_then(SecretToken::to_bearer_header) {
                req = req.header(AUTHORIZATION, hv);
            }
        }

        let send_fut = req.send();
        let resp_res = if let Some((flag, notify)) = cancel {
            match race_cancel(send_fut, flag, notify).await {
                Some(r) => r,
                None => {
                    return Err(FetchError {
                        code: "cancelled",
                        message: "Update cancelled".into(),
                        http_status: None,
                        route: first_route,
                    });
                }
            }
        } else {
            send_fut.await
        };

        let resp = match resp_res {
            Ok(r) => r,
            Err(e) => {
                if cancel.is_some_and(|(f, _)| f.load(Ordering::SeqCst)) {
                    return Err(FetchError {
                        code: "cancelled",
                        message: "Update cancelled".into(),
                        http_status: None,
                        route: first_route,
                    });
                }
                let (code, message) = classify_transport_error(&e, &current, via_proxy);
                return Err(FetchError {
                    code,
                    message,
                    http_status: None,
                    route: first_route,
                });
            }
        };

        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let Some(loc_hdr) = resp.headers().get(LOCATION) else {
                return Err(FetchError {
                    code: "redirect_blocked",
                    message: format!("HTTP {status} redirect missing Location header"),
                    http_status: Some(status),
                    route: first_route,
                });
            };
            let loc_str = std::str::from_utf8(loc_hdr.as_bytes()).map_err(|_| FetchError {
                code: "redirect_blocked",
                message: "Redirect Location header is not valid UTF-8".into(),
                http_status: Some(status),
                route: first_route.clone(),
            })?;
            let (next_url, keep_auth) = evaluate_redirect_hop(
                auth_origin,
                &current,
                loc_str,
                send_auth,
                allow_http,
                hop,
                engine_port,
            )
            .map_err(|(code, message)| FetchError {
                code,
                message,
                http_status: Some(status),
                route: first_route.clone(),
            })?;
            drop(resp);
            current = next_url;
            send_auth = keep_auth;
            continue;
        }

        if via_proxy && status == 407 {
            return Err(FetchError {
                code: "proxy_connect",
                message: "System proxy requires authentication (HTTP 407)".into(),
                http_status: Some(status),
                route: first_route,
            });
        }

        if !(200..300).contains(&status) {
            return Err(FetchError {
                code: "http_status",
                message: format!("Update server answered HTTP {status}"),
                http_status: Some(status),
                route: first_route,
            });
        }

        return Ok((resp, first_route));
    }

    Err(FetchError {
        code: "too_many_redirects",
        message: format!("Exceeded maximum of {MAX_REDIRECTS} redirects"),
        http_status: None,
        route: first_route,
    })
}

async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: u64,
    too_large_code: &'static str,
    route: &RouteInfo,
) -> Result<Vec<u8>, FetchError> {
    if let Some(cl) = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        if cl > max_bytes {
            return Err(FetchError {
                code: too_large_code,
                message: format!("Response exceeds {max_bytes}-byte limit"),
                http_status: Some(resp.status().as_u16()),
                route: route.clone(),
            });
        }
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| FetchError {
        code: if e.is_timeout() { "timeout" } else { "connect" },
        message: if e.is_timeout() {
            "Timed out reading response body".into()
        } else {
            "Connection dropped while reading response body".into()
        },
        http_status: Some(resp.status().as_u16()),
        route: route.clone(),
    })? {
        if (out.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
            return Err(FetchError {
                code: too_large_code,
                message: format!("Response exceeds {max_bytes}-byte limit"),
                http_status: Some(resp.status().as_u16()),
                route: route.clone(),
            });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

struct VerifiedManifestFetch {
    manifest: ParsedManifest,
    manifest_url: Url,
    signature_status: &'static str,
    route: RouteInfo,
}

fn blocked_ports_snapshot(st: &AppState) -> HashSet<u16> {
    let mut ports: HashSet<u16> = st.runtime.running_owned_ports().into_iter().collect();
    ports.insert(st.config.port);
    ports
}

async fn fetch_and_verify_manifest(
    st: &AppState,
    cfg: &UpdaterConfig,
    token: Option<&SecretToken>,
    pref: RoutePref,
    sys: &SystemProxyConfig,
    cancel: Option<(&AtomicBool, &Notify)>,
) -> Result<VerifiedManifestFetch, FetchError> {
    if cfg.manifest_url.trim().is_empty() {
        return Err(FetchError {
            code: "not_configured",
            message: "manifestUrl is not configured (updater is offline)".into(),
            http_status: None,
            route: RouteInfo::direct(None),
        });
    }
    let manifest_url =
        validate_update_url(cfg.manifest_url.trim(), cfg.allow_http, Some(st.config.port))
            .map_err(|(code, message)| FetchError {
                code,
                message,
                http_status: None,
                route: RouteInfo::direct(None),
            })?;

    let pub_key = if cfg.public_key.trim().is_empty() {
        None
    } else {
        let (bytes, _) = parse_public_key(&cfg.public_key).map_err(|m| FetchError {
            code: "invalid_public_key",
            message: m,
            http_status: None,
            route: RouteInfo::direct(None),
        })?;
        Some(bytes)
    };

    let blocked = blocked_ports_snapshot(st);
    let (resp, route) = send_get_following_redirects(
        &manifest_url,
        &manifest_url,
        token,
        cfg.allow_http,
        pref,
        sys,
        &blocked,
        Some(st.config.port),
        Some(META_REQUEST_TIMEOUT),
        cancel,
    )
    .await?;

    let manifest_bytes =
        read_bounded_bytes(resp, MAX_MANIFEST_BYTES, "manifest_too_large", &route).await?;

    let signature_status = if let Some(pk) = pub_key {
        let sig_url = compute_sig_url(&manifest_url);
        let (sig_resp, _) = send_get_following_redirects(
            &sig_url,
            &manifest_url,
            token,
            cfg.allow_http,
            pref,
            sys,
            &blocked,
            Some(st.config.port),
            Some(META_REQUEST_TIMEOUT),
            cancel,
        )
        .await
        .map_err(|mut err| {
            err.route = route.clone();
            if err.code == "http_status" {
                err.code = "signature_missing";
                err.message = format!(
                    "Failed to fetch manifest.json.sig (HTTP {})",
                    err.http_status.unwrap_or(0)
                );
            }
            err
        })?;
        let sig_bytes =
            read_bounded_bytes(sig_resp, MAX_SIG_BYTES, "signature_invalid", &route).await?;
        verify_manifest_signature(&pk, &manifest_bytes, &sig_bytes).map_err(|m| FetchError {
            code: "signature_invalid",
            message: m,
            http_status: None,
            route: route.clone(),
        })?;
        "verified"
    } else {
        "unconfigured"
    };

    let manifest = parse_and_validate_manifest(
        &manifest_bytes,
        &manifest_url,
        cfg.allow_http,
        Some(st.config.port),
    )
    .map_err(|(code, message)| FetchError {
        code,
        message,
        http_status: None,
        route: route.clone(),
    })?;

    Ok(VerifiedManifestFetch {
        manifest,
        manifest_url,
        signature_status,
        route,
    })
}

// ------------------------------------------------------------------------------------------------
// Target path discovery, writability probe, rollback inventory & component checks
// ------------------------------------------------------------------------------------------------

fn component_target_path(
    config: &EngineConfig,
    updater: &UpdaterState,
    comp: UpdateComponent,
) -> Option<PathBuf> {
    match comp {
        UpdateComponent::App => {
            if updater.self_mode == SelfMode::Desktop {
                Some(updater.startup_exe_path.clone())
            } else {
                Some(updater.exe_dir().join("Kameleo.exe"))
            }
        }
        UpdateComponent::Engine => {
            if updater.self_mode == SelfMode::Engine {
                Some(updater.startup_exe_path.clone())
            } else {
                Some(updater.exe_dir().join("kameleo-engine.exe"))
            }
        }
        UpdateComponent::Cdb => {
            if let Some(ref p) = config.c_db_path {
                let in_bundle = config
                    .embedded_bundle_dir
                    .as_ref()
                    .is_some_and(|b| path_starts_with_ci(p, b));
                let in_legacy = config
                    .kameleo_install_dir
                    .as_ref()
                    .is_some_and(|l| path_starts_with_ci(p, l));
                if !in_bundle && !in_legacy {
                    return Some(p.clone());
                }
                if config.is_embedded_bundle {
                    // Single-file AllInOne c.db lives in an ephemeral bundle cache unless overrides are on.
                    return None;
                }
            }
            if config.is_embedded_bundle {
                return None;
            }
            Some(updater.exe_dir().join("c.db"))
        }
        UpdateComponent::Chroma | UpdateComponent::Junglefox => None,
    }
}

fn component_backup_path(target: &Path, comp: UpdateComponent) -> PathBuf {
    match comp {
        UpdateComponent::App | UpdateComponent::Engine => with_appended_suffix(target, ".old"),
        UpdateComponent::Cdb => with_appended_suffix(target, ".bak"),
        UpdateComponent::Chroma | UpdateComponent::Junglefox => with_appended_suffix(target, ".old"),
    }
}

fn probe_dir_writable(dir: &Path) -> bool {
    if is_reparse_point_or_symlink(dir) {
        return false;
    }
    if !dir.exists() {
        // Check nearest existing ancestor without mutating the tree permanently.
        let mut cur = dir.parent();
        while let Some(p) = cur {
            if p.exists() {
                return probe_dir_writable(p);
            }
            cur = p.parent();
        }
        return false;
    }
    let probe = dir.join(format!(".km_probe_{}.tmp", Uuid::new_v4().simple()));
    match fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn file_target_writable(target: &Path) -> bool {
    if is_reparse_point_or_symlink(target) {
        return false;
    }
    if let Ok(m) = fs::symlink_metadata(target) {
        if m.permissions().readonly() || !m.is_file() {
            return false;
        }
    }
    target.parent().is_some_and(probe_dir_writable)
}

fn rollback_inventory(config: &EngineConfig, updater: &UpdaterState) -> Value {
    let has_bk = |comp: UpdateComponent| -> bool {
        let Some(t) = component_target_path(config, updater, comp) else {
            return false;
        };
        let bk = component_backup_path(&t, comp);
        bk.is_file() && !is_reparse_point_or_symlink(&bk)
    };
    json!({
        "app": has_bk(UpdateComponent::App),
        "engine": has_bk(UpdateComponent::Engine),
        "cdb": has_bk(UpdateComponent::Cdb),
    })
}

fn evaluate_component_check(
    config: &EngineConfig,
    updater: &UpdaterState,
    comp: UpdateComponent,
    entry: Option<&ParsedComponent>,
    kernels: &[KernelInfo],
    meta: &AppliedMetaMap,
    app_version: &str,
) -> Value {
    let meta_entry = meta.components.get(comp.as_str());
    match comp {
        UpdateComponent::App | UpdateComponent::Engine => {
            let target = component_target_path(config, updater, comp);
            let is_self = comp.is_self_binary(updater.self_mode);
            let exists = target.as_deref().is_some_and(Path::is_file);
            let current_sha = if exists {
                target.as_deref().and_then(|p| sha256_file(p).ok())
            } else {
                None
            };
            let current_version = if is_self {
                Some(app_version.to_string())
            } else if let (Some(ref sha), Some(m)) = (&current_sha, meta_entry) {
                if &m.file_sha256 == sha {
                    Some(m.version.clone())
                } else {
                    None
                }
            } else {
                None
            };
            let writable = target.as_deref().is_some_and(file_target_writable);
            let req_restart = is_self;
            let req_idle = is_self;

            let status = match entry {
                None => "not_in_manifest",
                Some(e) => {
                    if requires_newer_app(app_version, e.min_app_version.as_deref()) {
                        "requires_newer_app"
                    } else if !exists {
                        "not_installed"
                    } else if let Some(ref sha) = current_sha {
                        let meta_matches = meta_entry.is_some_and(|m| {
                            &m.file_sha256 == sha && m.archive_sha256 == e.sha256
                        });
                        if e.format == "raw" {
                            if sha == &e.sha256 {
                                "up_to_date"
                            } else if let (Some(ref cv), Ok(lv)) =
                                (&current_version, Version::parse(&e.version))
                            {
                                if let Ok(parsed_cv) = Version::parse(cv) {
                                    if lv < parsed_cv {
                                        "up_to_date"
                                    } else {
                                        "update_available"
                                    }
                                } else {
                                    "update_available"
                                }
                            } else {
                                "update_available"
                            }
                        } else if meta_matches {
                            "up_to_date"
                        } else if let (Some(ref cv), Ok(lv)) =
                            (&current_version, Version::parse(&e.version))
                        {
                            if let Ok(parsed_cv) = Version::parse(cv) {
                                if lv > parsed_cv {
                                    "update_available"
                                } else {
                                    "up_to_date"
                                }
                            } else {
                                "update_available"
                            }
                        } else {
                            "update_available"
                        }
                    } else {
                        "update_available"
                    }
                }
            };

            json!({
                "component": comp.as_str(),
                "status": status,
                "currentVersion": current_version,
                "currentId": Value::Null,
                "currentSha256": current_sha,
                "latestVersion": entry.map(|e| e.version.as_str()),
                "latestId": Value::Null,
                "latestSha256": entry.map(|e| e.sha256.as_str()),
                "size": entry.map(|e| e.size),
                "format": entry.map(|e| e.format.as_str()),
                "minAppVersion": entry.and_then(|e| e.min_app_version.as_deref()),
                "notes": entry.and_then(|e| e.notes.as_deref()),
                "requiresRestart": req_restart,
                "requiresIdleProfiles": req_idle,
                "writable": writable,
            })
        }
        UpdateComponent::Cdb => {
            let target = component_target_path(config, updater, comp);
            let exists = target.as_deref().is_some_and(Path::is_file);
            let current_sha = if exists {
                target.as_deref().and_then(|p| sha256_file(p).ok())
            } else {
                None
            };
            let current_version = target
                .as_deref()
                .and_then(read_cdb_version)
                .or_else(|| {
                    match (&current_sha, meta_entry) {
                        (Some(sha), Some(m)) if &m.file_sha256 == sha => Some(m.version.clone()),
                        _ => None,
                    }
                });
            let writable = target.as_deref().is_some_and(file_target_writable);
            let req_restart = target
                .as_deref()
                .is_some_and(|t| config.c_db_path.as_deref() != Some(t));

            let status = match entry {
                None => "not_in_manifest",
                Some(e) => {
                    if requires_newer_app(app_version, e.min_app_version.as_deref()) {
                        "requires_newer_app"
                    } else if !exists {
                        "not_installed"
                    } else if e.format == "raw" {
                        if current_sha.as_deref() == Some(e.sha256.as_str()) {
                            "up_to_date"
                        } else {
                            "update_available"
                        }
                    } else {
                        let meta_matches = current_sha.as_deref().is_some_and(|sha| {
                            meta_entry.is_some_and(|m| {
                                m.file_sha256 == sha && m.archive_sha256 == e.sha256
                            })
                        });
                        if meta_matches || current_version.as_deref() == Some(e.version.as_str()) {
                            "up_to_date"
                        } else {
                            "update_available"
                        }
                    }
                }
            };

            json!({
                "component": comp.as_str(),
                "status": status,
                "currentVersion": current_version,
                "currentId": Value::Null,
                "currentSha256": current_sha,
                "latestVersion": entry.map(|e| e.version.as_str()),
                "latestId": Value::Null,
                "latestSha256": entry.map(|e| e.sha256.as_str()),
                "size": entry.map(|e| e.size),
                "format": entry.map(|e| e.format.as_str()),
                "minAppVersion": entry.and_then(|e| e.min_app_version.as_deref()),
                "notes": entry.and_then(|e| e.notes.as_deref()),
                "requiresRestart": req_restart,
                "requiresIdleProfiles": true,
                "writable": writable,
            })
        }
        UpdateComponent::Chroma | UpdateComponent::Junglefox => {
            let eng_name = comp.as_str();
            let matching: Vec<&KernelInfo> =
                kernels.iter().filter(|k| k.engine == eng_name).collect();
            let newest = matching.first().copied();
            let current_version = newest
                .map(|k| k.full_version.clone())
                .filter(|v| !v.is_empty());
            let current_id = newest.map(|k| k.id.clone());
            let kdir = config.install_kernels_dir();
            let writable = probe_dir_writable(&kdir);

            let status = match entry {
                None => "not_in_manifest",
                Some(e) => {
                    if requires_newer_app(app_version, e.min_app_version.as_deref()) {
                        "requires_newer_app"
                    } else if matching.is_empty() {
                        "not_installed"
                    } else if e.id.as_deref().is_some_and(|lid| {
                        matching.iter().any(|k| k.id.eq_ignore_ascii_case(lid))
                    }) {
                        "up_to_date"
                    } else if let (Some(cv), Some(lv)) = (
                        current_version.as_deref().and_then(parse_dotted_version),
                        parse_dotted_version(&e.version),
                    ) {
                        if compare_dotted_versions(&lv, &cv) == std::cmp::Ordering::Greater {
                            "update_available"
                        } else {
                            "up_to_date"
                        }
                    } else {
                        "update_available"
                    }
                }
            };

            json!({
                "component": comp.as_str(),
                "status": status,
                "currentVersion": current_version,
                "currentId": current_id,
                "currentSha256": Value::Null,
                "latestVersion": entry.map(|e| e.version.as_str()),
                "latestId": entry.and_then(|e| e.id.as_deref()),
                "latestSha256": entry.map(|e| e.sha256.as_str()),
                "size": entry.map(|e| e.size),
                "format": entry.map(|e| e.format.as_str()),
                "minAppVersion": entry.and_then(|e| e.min_app_version.as_deref()),
                "notes": entry.and_then(|e| e.notes.as_deref()),
                "requiresRestart": false,
                "requiresIdleProfiles": false,
                "writable": writable,
            })
        }
    }
}

// ------------------------------------------------------------------------------------------------
// Atomic file swap & rollback (Windows running-exe safe!)
// ------------------------------------------------------------------------------------------------

/// Best-effort removal of stale non-reparse SQLite WAL/SHM sidecars (`c.db-wal`, `c.db-shm`)
/// immediately after swapping or rolling back `c.db`.
fn remove_stale_sqlite_sidecars(db_path: &Path) {
    for suffix in ["-wal", "-shm"] {
        let sidecar = with_appended_suffix(db_path, suffix);
        if sidecar.exists() && !is_reparse_point_or_symlink(&sidecar) && sidecar.is_file() {
            let _ = fs::remove_file(&sidecar);
        }
    }
}

/// Best-effort delete of a superseded `.exe` / backup file; if Windows keeps the running image
/// locked, moves it into `<parent>/.update_staging/stale_<uuid>.tmp` for next-startup cleanup.
fn remove_or_defer_stale(path: &Path, staging_dir: &Path) {
    if !path.exists() {
        return;
    }
    if fs::remove_file(path).is_ok() {
        return;
    }
    let _ = fs::create_dir_all(staging_dir);
    let deferred = staging_dir.join(format!("stale_{}.tmp", Uuid::new_v4().simple()));
    let _ = fs::rename(path, deferred);
}

/// Atomically replace `target` with `staged_new` (must live on the same volume as `target`),
/// preserving the previous `target` at `backup`. On rename failure, restores `target` (and any
/// pre-existing `backup`) before returning an error.
pub fn atomic_replace_with_backup(
    staged_new: &Path,
    target: &Path,
    backup: &Path,
    staging_dir: &Path,
) -> std::io::Result<()> {
    if is_reparse_point_or_symlink(target) || is_reparse_point_or_symlink(backup) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing to replace symlink or reparse point",
        ));
    }
    let parent = target
        .parent()
        .ok_or_else(|| std::io::Error::other("target has no parent directory"))?;
    fs::create_dir_all(parent)?;

    let prev_backup = if backup.exists() {
        let tmp_bk = parent.join(format!(".prev_bk_{}.tmp", Uuid::new_v4().simple()));
        rename_with_retry_io(backup, &tmp_bk)?;
        Some(tmp_bk)
    } else {
        None
    };

    let had_target = target.exists();
    if had_target {
        if let Err(e) = rename_with_retry_io(target, backup) {
            if let Some(ref pb) = prev_backup {
                let _ = rename_with_retry_io(pb, backup);
            }
            return Err(e);
        }
    }

    if let Err(e) = rename_with_retry_io(staged_new, target) {
        if had_target {
            let _ = rename_with_retry_io(backup, target);
        }
        if let Some(ref pb) = prev_backup {
            let _ = rename_with_retry_io(pb, backup);
        }
        return Err(e);
    }

    if let Some(pb) = prev_backup {
        remove_or_defer_stale(&pb, staging_dir);
    }
    Ok(())
}

/// Atomically swap `backup` back into `target` and remove (or defer to `.update_staging`) the
/// displaced current file so `rollback.<component>` cleanly clears after restore.
pub fn atomic_rollback_from_backup(
    target: &Path,
    backup: &Path,
    staging_dir: &Path,
) -> std::io::Result<()> {
    if is_reparse_point_or_symlink(target) || is_reparse_point_or_symlink(backup) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Refusing to rollback symlink or reparse point",
        ));
    }
    if !backup.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Backup file not found",
        ));
    }
    let parent = target
        .parent()
        .ok_or_else(|| std::io::Error::other("target has no parent directory"))?;

    let displaced = if target.exists() {
        let tmp_cur = parent.join(format!(".rollback_cur_{}.tmp", Uuid::new_v4().simple()));
        rename_with_retry_io(target, &tmp_cur)?;
        Some(tmp_cur)
    } else {
        None
    };

    if let Err(e) = rename_with_retry_io(backup, target) {
        if let Some(ref d) = displaced {
            let _ = rename_with_retry_io(d, target);
        }
        return Err(e);
    }

    if let Some(d) = displaced {
        remove_or_defer_stale(&d, staging_dir);
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------
// HTTP helper responses & body parsing
// ------------------------------------------------------------------------------------------------

fn err_resp(status: StatusCode, code: &str, msg: impl fmt::Display) -> Response {
    no_store(
        (
            status,
            Json(json!({
                "ok": false,
                "code": code,
                "error": msg.to_string(),
            })),
        )
            .into_response(),
    )
}

fn err_resp_with_route(status: StatusCode, code: &str, msg: impl fmt::Display, route: &RouteInfo) -> Response {
    no_store(
        (
            status,
            Json(json!({
                "ok": false,
                "code": code,
                "error": msg.to_string(),
                "route": route.route.as_str(),
                "proxy": route.proxy,
                "routeNote": route.note.map(RouteNote::as_str),
            })),
        )
            .into_response(),
    )
}

fn parse_optional_json_object(body: Result<Bytes, BytesRejection>) -> Result<serde_json::Map<String, Value>, Response> {
    let bytes = body.map_err(|rej| {
        err_resp(rej.status(), "invalid_body", format!("Failed to read request body: {}", rej.body_text()))
    })?;
    let trimmed = bytes.trim_ascii();
    if trimmed.is_empty() {
        return Ok(serde_json::Map::new());
    }
    let val: Value = serde_json::from_slice(trimmed)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, "invalid_body", format!("Invalid JSON body: {e}")))?;
    match val {
        Value::Object(m) => Ok(m),
        _ => Err(err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_body",
            "Request body must be a JSON object",
        )),
    }
}

// ------------------------------------------------------------------------------------------------
// Route handlers
// ------------------------------------------------------------------------------------------------

/// `GET /api/update/config`
async fn handle_get_config(State(st): State<Arc<AppState>>) -> Response {
    let data_dir = st.config.data_dir.clone();
    let updater = st.updater.clone();
    let res = tokio::task::spawn_blocking(move || {
        let _g = updater.config_lock.lock().unwrap_or_else(|p| p.into_inner());
        let cfg = load_config(&data_dir);
        masked_config_json(&data_dir, &cfg)
    })
    .await;
    match res {
        Ok(v) => no_store(Json(v).into_response()),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", e),
    }
}

/// `PUT /api/update/config`
async fn handle_put_config(
    State(st): State<Arc<AppState>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let obj = match parse_optional_json_object(body) {
        Ok(m) => m,
        Err(r) => return r,
    };

    const ALLOWED_KEYS: &[&str] = &[
        "manifestUrl",
        "route",
        "publicKey",
        "token",
        "allowHttp",
        "autoCheck",
    ];
    for k in obj.keys() {
        if !ALLOWED_KEYS.contains(&k.as_str()) {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                format!("Unknown config field: {k}"),
            );
        }
    }

    enum TokenPatch {
        Keep,
        Clear,
        Set(SecretToken),
    }

    let token_patch = match obj.get("token") {
        None => TokenPatch::Keep,
        Some(Value::Null) => TokenPatch::Clear,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                TokenPatch::Clear
            } else if trimmed.len() > MAX_TOKEN_BYTES {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_token",
                    format!("Bearer token exceeds {MAX_TOKEN_BYTES} bytes"),
                );
            } else if trimmed.chars().any(char::is_control) {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_token",
                    "Bearer token must not contain control characters",
                );
            } else {
                TokenPatch::Set(SecretToken::new(trimmed.to_string()))
            }
        }
        Some(_) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_token",
                "token must be a string or null",
            );
        }
    };

    let manifest_patch: Option<String> = match obj.get("manifestUrl") {
        None => None,
        Some(Value::Null) => Some(String::new()),
        Some(Value::String(s)) => Some(s.trim().to_string()),
        Some(_) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_url",
                "manifestUrl must be a string",
            );
        }
    };

    let route_patch: Option<String> = match obj.get("route") {
        None => None,
        Some(Value::String(s)) if matches!(s.as_str(), "auto" | "direct") => Some(s.clone()),
        Some(_) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_route",
                "route must be \"auto\" or \"direct\"",
            );
        }
    };

    let pubkey_patch: Option<String> = match obj.get("publicKey") {
        None => None,
        Some(Value::Null) => Some(String::new()),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Some(String::new())
            } else {
                match parse_public_key(t) {
                    Ok((_, norm)) => Some(norm),
                    Err(m) => {
                        return err_resp(StatusCode::BAD_REQUEST, "invalid_public_key", m);
                    }
                }
            }
        }
        Some(_) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_public_key",
                "publicKey must be a string",
            );
        }
    };

    let allow_http_patch: Option<bool> = match obj.get("allowHttp") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "allowHttp must be a boolean",
            );
        }
    };

    let auto_check_patch: Option<bool> = match obj.get("autoCheck") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "autoCheck must be a boolean",
            );
        }
    };

    let data_dir = st.config.data_dir.clone();
    let engine_port = st.config.port;
    let updater = st.updater.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<Value, (StatusCode, &'static str, String)> {
        let _g = updater.config_lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut cfg = load_config(&data_dir);
        if let Some(m) = manifest_patch {
            cfg.manifest_url = m;
        }
        if let Some(r) = route_patch {
            cfg.route = r;
        }
        if let Some(pk) = pubkey_patch {
            cfg.public_key = pk;
        }
        if let Some(ah) = allow_http_patch {
            cfg.allow_http = ah;
        }
        if let Some(ac) = auto_check_patch {
            cfg.auto_check = ac;
        }

        if !cfg.manifest_url.is_empty() {
            validate_update_url(&cfg.manifest_url, cfg.allow_http, Some(engine_port))
                .map_err(|(code, m)| (StatusCode::BAD_REQUEST, code, m))?;
        }

        match token_patch {
            TokenPatch::Keep => {}
            TokenPatch::Clear => {
                clear_dpapi_token(&data_dir)
                    .map_err(|m| (StatusCode::INTERNAL_SERVER_ERROR, "token_io", m))?;
            }
            TokenPatch::Set(tok) => {
                save_dpapi_token(&data_dir, &tok)
                    .map_err(|m| (StatusCode::INTERNAL_SERVER_ERROR, "token_io", m))?;
                drop(tok);
            }
        }

        save_config(&data_dir, &cfg)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, "config_io", format!("Cannot save updater.json: {e}")))?;

        Ok(masked_config_json(&data_dir, &cfg))
    })
    .await;

    match res {
        Ok(Ok(v)) => no_store(Json(v).into_response()),
        Ok(Err((status, code, msg))) => err_resp(status, code, msg),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", e),
    }
}

/// `POST /api/update/check`
async fn handle_check(
    State(st): State<Arc<AppState>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let obj = match parse_optional_json_object(body) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let route_override = match obj.get("route") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => match RoutePref::parse(s) {
            Some(p) => Some(p),
            None => {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_route",
                    "route must be \"auto\" or \"direct\"",
                );
            }
        },
        Some(_) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_route",
                "route must be \"auto\" or \"direct\"",
            );
        }
    };

    let (cfg, token_res) = {
        let _g = st.updater.config_lock.lock().unwrap_or_else(|p| p.into_inner());
        (load_config(&st.config.data_dir), load_token(&st.config.data_dir))
    };
    if cfg.manifest_url.trim().is_empty() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "not_configured",
            "manifestUrl is empty (updater is offline)",
        );
    }
    let token = match token_res {
        Ok((t, _)) => t,
        Err(m) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "token_decrypt_failed", m),
    };
    let pref = route_override.unwrap_or_else(|| RoutePref::parse(&cfg.route).unwrap_or(RoutePref::Auto));
    let sys = read_system_proxy();

    let fetched = match fetch_and_verify_manifest(&st, &cfg, token.as_ref(), pref, &sys, None).await {
        Ok(v) => v,
        Err(e) => {
            return err_resp_with_route(e.http_response_status(), e.code, &e.message, &e.route);
        }
    };
    drop(token);

    let cfg_clone = st.config.clone();
    let updater_clone = st.updater.clone();
    let running_profiles = st.runtime.active_profile_count();
    let manifest = fetched.manifest;
    let manifest_url_str = fetched.manifest_url.to_string();
    let sig_status = fetched.signature_status;
    let route = fetched.route;

    let payload = tokio::task::spawn_blocking(move || {
        let kernels = list_installed_kernels_fast(&cfg_clone, false);
        let meta = load_applied_meta(&cfg_clone.data_dir);
        let app_ver = env!("CARGO_PKG_VERSION");

        let mut comps = serde_json::Map::new();
        for comp in UpdateComponent::ALL {
            let v = evaluate_component_check(
                &cfg_clone,
                &updater_clone,
                comp,
                manifest.components.get(&comp),
                &kernels,
                &meta,
                app_ver,
            );
            comps.insert(comp.as_str().to_string(), v);
        }
        let rollback = rollback_inventory(&cfg_clone, &updater_clone);
        json!({
            "ok": true,
            "checkedAt": now_rfc3339(),
            "manifestUrl": manifest_url_str,
            "channel": manifest.channel,
            "publishedAt": manifest.published_at,
            "notes": manifest.notes,
            "signatureStatus": sig_status,
            "route": route.route.as_str(),
            "proxy": route.proxy,
            "routeNote": route.note.map(RouteNote::as_str),
            "selfMode": updater_clone.self_mode.as_str(),
            "appVersion": app_ver,
            "runningProfiles": running_profiles,
            "components": Value::Object(comps),
            "rollback": rollback,
        })
    })
    .await;

    match payload {
        Ok(v) => no_store(Json(v).into_response()),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", e),
    }
}

/// `POST /api/update/apply`
async fn handle_apply(
    State(st): State<Arc<AppState>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let obj = match parse_optional_json_object(body) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Some(comp_raw) = obj.get("component").and_then(Value::as_str) else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_component",
            "component is required (app|engine|cdb|chroma|junglefox)",
        );
    };
    let Some(comp) = UpdateComponent::parse(comp_raw) else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_component",
            "component must be one of app, engine, cdb, chroma, junglefox",
        );
    };
    let expected_sha256 = match obj.get("expectedSha256") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => match normalize_sha256_hex(s) {
            Some(norm) => Some(norm),
            None => {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_sha256",
                    "expectedSha256 must be 64 hex characters",
                );
            }
        },
        Some(_) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_sha256",
                "expectedSha256 must be a string",
            );
        }
    };
    let route_override = match obj.get("route") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => match RoutePref::parse(s) {
            Some(p) => Some(p),
            None => {
                return err_resp(
                    StatusCode::BAD_REQUEST,
                    "invalid_route",
                    "route must be \"auto\" or \"direct\"",
                );
            }
        },
        Some(_) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_route",
                "route must be \"auto\" or \"direct\"",
            );
        }
    };

    let (cfg, token_res) = {
        let _g = st.updater.config_lock.lock().unwrap_or_else(|p| p.into_inner());
        (load_config(&st.config.data_dir), load_token(&st.config.data_dir))
    };
    if cfg.manifest_url.trim().is_empty() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "not_configured",
            "manifestUrl is empty (updater is offline)",
        );
    }
    if let Err((code, msg)) =
        validate_update_url(cfg.manifest_url.trim(), cfg.allow_http, Some(st.config.port))
    {
        return err_resp(StatusCode::BAD_REQUEST, code, msg);
    }
    let token = match token_res {
        Ok((t, _)) => t,
        Err(m) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, "token_decrypt_failed", m),
    };
    let pref = route_override.unwrap_or_else(|| RoutePref::parse(&cfg.route).unwrap_or(RoutePref::Auto));

    let job_id = Uuid::new_v4().simple().to_string();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_notify = Arc::new(Notify::new());

    // Atomically reserve the single active job slot and verify idle profiles if required.
    {
        let mut g = st.updater.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        if g.job.as_ref().is_some_and(UpdateJob::is_active)
            || g.mutating_op
            || g.restart_pending
            || st.updater.restart_triggered.load(Ordering::SeqCst)
        {
            return err_resp(
                StatusCode::CONFLICT,
                "update_busy",
                "Another update, rollback, or restart is currently in progress",
            );
        }
        if comp.requires_idle_profiles(st.updater.self_mode)
            && (g.in_flight_starts > 0 || st.runtime.active_profile_count() > 0)
        {
            return err_resp(
                StatusCode::CONFLICT,
                "profiles_running",
                "Stop all running browser profiles before updating this component",
            );
        }
        g.job = Some(UpdateJob {
            job_id: job_id.clone(),
            component: comp.as_str().to_string(),
            phase: "starting".into(),
            downloaded_bytes: 0,
            total_bytes: 0,
            percent: 0.0,
            started_at: now_rfc3339(),
            finished_at: None,
            latest_version: None,
            latest_id: None,
            latest_sha256: expected_sha256.clone(),
            restart_required: false,
            route: None,
            proxy: None,
            route_note: None,
            error_code: None,
            error: None,
        });
        g.cancel_flag = Some(cancel_flag.clone());
        g.cancel_notify = Some(cancel_notify.clone());
    }

    let st_bg = st.clone();
    let job_id_bg = job_id.clone();
    tokio::spawn(async move {
        run_apply_job(
            st_bg,
            job_id_bg,
            comp,
            expected_sha256,
            cfg,
            token,
            pref,
            cancel_flag,
            cancel_notify,
        )
        .await;
    });

    no_store(
        (
            StatusCode::ACCEPTED,
            Json(json!({
                "jobId": job_id,
                "component": comp.as_str(),
                "phase": "starting",
            })),
        )
            .into_response(),
    )
}

struct JobPanicGuard {
    updater: Arc<UpdaterState>,
    job_id: String,
}

impl Drop for JobPanicGuard {
    fn drop(&mut self) {
        self.updater.finish_job_failed(
            &self.job_id,
            "internal_error",
            "Update task exited unexpectedly".into(),
            None,
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_apply_job(
    st: Arc<AppState>,
    job_id: String,
    comp: UpdateComponent,
    expected_sha256: Option<String>,
    cfg: UpdaterConfig,
    token: Option<SecretToken>,
    pref: RoutePref,
    cancel_flag: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
) {
    let _panic_guard = JobPanicGuard {
        updater: st.updater.clone(),
        job_id: job_id.clone(),
    };
    let is_cancelled = || cancel_flag.load(Ordering::SeqCst);

    if is_cancelled() {
        st.updater.finish_job_cancelled(&job_id);
        return;
    }

    st.updater.update_job(&job_id, |j| j.phase = "checking".into());
    let sys = read_system_proxy();
    let fetched = match fetch_and_verify_manifest(
        &st,
        &cfg,
        token.as_ref(),
        pref,
        &sys,
        Some((&cancel_flag, &cancel_notify)),
    )
    .await
    {
        Ok(v) => v,
        Err(e) if e.code == "cancelled" => {
            st.updater.finish_job_cancelled(&job_id);
            return;
        }
        Err(e) => {
            st.updater
                .finish_job_failed(&job_id, e.code, e.message, Some(&e.route));
            return;
        }
    };

    st.updater.update_job(&job_id, |j| {
        j.route = Some(fetched.route.route.as_str().to_string());
        j.proxy = fetched.route.proxy.clone();
        j.route_note = fetched.route.note.map(|n| n.as_str().to_string());
    });

    let Some(entry) = fetched.manifest.components.get(&comp).cloned() else {
        st.updater.finish_job_failed(
            &job_id,
            "not_in_manifest",
            format!("Component '{}' is not present in manifest.json", comp.as_str()),
            Some(&fetched.route),
        );
        return;
    };

    if let Some(ref want) = expected_sha256 {
        if !constant_time_eq(want, &entry.sha256) {
            st.updater.finish_job_failed(
                &job_id,
                "sha256_mismatch",
                "Manifest SHA-256 changed since check; re-check before updating".into(),
                Some(&fetched.route),
            );
            return;
        }
    }

    if requires_newer_app(env!("CARGO_PKG_VERSION"), entry.min_app_version.as_deref()) {
        st.updater.finish_job_failed(
            &job_id,
            "requires_newer_app",
            format!(
                "Component '{}' requires Kameleo {} or newer (current: {})",
                comp.as_str(),
                entry.min_app_version.as_deref().unwrap_or(""),
                env!("CARGO_PKG_VERSION")
            ),
            Some(&fetched.route),
        );
        return;
    }

    st.updater.update_job(&job_id, |j| {
        j.latest_version = Some(entry.version.clone());
        j.latest_id = entry.id.clone();
        j.latest_sha256 = Some(entry.sha256.clone());
        j.total_bytes = entry.size;
    });

    if comp.requires_idle_profiles(st.updater.self_mode) && st.runtime.active_profile_count() > 0 {
        st.updater.finish_job_failed(
            &job_id,
            "profiles_running",
            "Stop all running browser profiles before updating this component".into(),
            Some(&fetched.route),
        );
        return;
    }

    // Determine target & staging directory on the SAME volume for atomic rename.
    let staging_dir = if comp.is_kernel() {
        let kdir = st.config.install_kernels_dir();
        if !probe_dir_writable(&kdir) {
            st.updater.finish_job_failed(
                &job_id,
                "not_writable",
                "Kernels installation directory is not writable or is a symlink/junction".into(),
                Some(&fetched.route),
            );
            return;
        }
        kdir.join(STAGING_DIR_NAME)
    } else {
        let Some(target) = component_target_path(&st.config, &st.updater, comp) else {
            st.updater.finish_job_failed(
                &job_id,
                "not_writable",
                format!("Component '{}' cannot be updated in embedded AllInOne mode", comp.as_str()),
                Some(&fetched.route),
            );
            return;
        };
        if !file_target_writable(&target) {
            st.updater.finish_job_failed(
                &job_id,
                "not_writable",
                format!("Target path for '{}' is not writable", comp.as_str()),
                Some(&fetched.route),
            );
            return;
        }
        target
            .parent()
            .unwrap_or(&st.config.data_dir)
            .join(STAGING_DIR_NAME)
    };

    if is_reparse_point_or_symlink(&staging_dir) {
        st.updater.finish_job_failed(
            &job_id,
            "not_writable",
            "Staging directory is a symlink or junction".into(),
            Some(&fetched.route),
        );
        return;
    }
    if let Err(e) = fs::create_dir_all(&staging_dir) {
        st.updater.finish_job_failed(
            &job_id,
            "not_writable",
            format!("Cannot create staging directory: {e}"),
            Some(&fetched.route),
        );
        return;
    }

    let part_path = staging_dir.join(format!("{}_{}.part", comp.as_str(), job_id));
    let mut part_guard = FileCleanupGuard(Some(part_path.clone()));

    if is_cancelled() {
        st.updater.finish_job_cancelled(&job_id);
        return;
    }

    // Phase: downloading
    st.updater
        .update_job(&job_id, |j| j.phase = "downloading".into());
    let blocked = blocked_ports_snapshot(&st);
    let (mut resp, dl_route) = match send_get_following_redirects(
        &entry.url,
        &fetched.manifest_url,
        token.as_ref(),
        cfg.allow_http,
        pref,
        &sys,
        &blocked,
        Some(st.config.port),
        None,
        Some((&cancel_flag, &cancel_notify)),
    )
    .await
    {
        Ok(pair) => pair,
        Err(e) if e.code == "cancelled" => {
            st.updater.finish_job_cancelled(&job_id);
            return;
        }
        Err(e) => {
            st.updater
                .finish_job_failed(&job_id, e.code, e.message, Some(&e.route));
            return;
        }
    };
    drop(token);

    st.updater.update_job(&job_id, |j| {
        j.route = Some(dl_route.route.as_str().to_string());
        j.proxy = dl_route.proxy.clone();
        j.route_note = dl_route.note.map(|n| n.as_str().to_string());
    });

    if let Some(cl) = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        if cl != entry.size {
            st.updater.finish_job_failed(
                &job_id,
                "size_mismatch",
                format!("Server Content-Length ({cl}) does not match manifest size ({})", entry.size),
                Some(&dl_route),
            );
            return;
        }
    }

    let mut out_file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&part_path)
    {
        Ok(f) => f,
        Err(e) => {
            st.updater.finish_job_failed(
                &job_id,
                "apply_failed",
                format!("Cannot create staging file: {e}"),
                Some(&dl_route),
            );
            return;
        }
    };

    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;

    loop {
        let Some(next_chunk) = race_cancel(
            tokio::time::timeout(CHUNK_IDLE_TIMEOUT, resp.chunk()),
            &cancel_flag,
            &cancel_notify,
        )
        .await
        else {
            drop(out_file);
            st.updater.finish_job_cancelled(&job_id);
            return;
        };
        let chunk_opt = match next_chunk {
            Ok(Ok(opt)) => opt,
            Ok(Err(_)) => {
                drop(out_file);
                st.updater.finish_job_failed(
                    &job_id,
                    "connect",
                    "Download connection interrupted".into(),
                    Some(&dl_route),
                );
                return;
            }
            Err(_) => {
                drop(out_file);
                st.updater.finish_job_failed(
                    &job_id,
                    "timeout",
                    "Download timed out waiting for data".into(),
                    Some(&dl_route),
                );
                return;
            }
        };
        let Some(chunk) = chunk_opt else {
            break;
        };
        downloaded = downloaded.saturating_add(chunk.len() as u64);
        if downloaded > entry.size {
            drop(out_file);
            drop(resp);
            st.updater.finish_job_failed(
                &job_id,
                "size_mismatch",
                format!("Download exceeded manifest size ({} bytes); aborted", entry.size),
                Some(&dl_route),
            );
            return;
        }
        if let Err(e) = out_file.write_all(&chunk) {
            drop(out_file);
            st.updater.finish_job_failed(
                &job_id,
                "apply_failed",
                format!("Failed to write staging file: {e}"),
                Some(&dl_route),
            );
            return;
        }
        hasher.update(&chunk);
        let pct = if entry.size > 0 {
            (((downloaded as f64 / entry.size as f64) * 1000.0).round() / 10.0).min(100.0)
        } else {
            0.0
        };
        st.updater.update_job(&job_id, |j| {
            j.downloaded_bytes = downloaded;
            j.percent = pct;
        });
    }

    if let Err(e) = out_file.flush().and_then(|()| out_file.sync_all()) {
        drop(out_file);
        st.updater.finish_job_failed(
            &job_id,
            "apply_failed",
            format!("Failed to flush staging file: {e}"),
            Some(&dl_route),
        );
        return;
    }
    drop(out_file);
    drop(resp);

    if is_cancelled() {
        st.updater.finish_job_cancelled(&job_id);
        return;
    }

    if downloaded != entry.size {
        st.updater.finish_job_failed(
            &job_id,
            "size_mismatch",
            format!(
                "Downloaded size ({downloaded} bytes) does not match manifest size ({} bytes)",
                entry.size
            ),
            Some(&dl_route),
        );
        return;
    }

    // Phase: verifying SHA-256 over exact downloaded bytes
    st.updater
        .update_job(&job_id, |j| j.phase = "verifying".into());
    let actual_sha = hex_lower(&hasher.finalize());
    if !constant_time_eq(&actual_sha, &entry.sha256) {
        st.updater.finish_job_failed(
            &job_id,
            "sha256_mismatch",
            format!(
                "SHA-256 verification failed (expected {}, got {actual_sha})",
                entry.sha256
            ),
            Some(&dl_route),
        );
        return;
    }

    if is_cancelled() {
        st.updater.finish_job_cancelled(&job_id);
        return;
    }

    // Phase: extracting / validating & applying
    if comp.is_kernel() {
        st.updater
            .update_job(&job_id, |j| j.phase = "extracting".into());
        let cfg_clone = st.config.clone();
        let part_clone = part_path.clone();
        let fmt_clone = entry.format.clone();
        let expected_eng = comp.kernel_engine();
        let pref_id = entry.id.clone();
        let runtime_clone = st.runtime.clone();
        let cancel_clone = cancel_flag.clone();
        let updater_clone = st.updater.clone();
        let jid_clone = job_id.clone();

        let res = tokio::task::spawn_blocking(move || -> Result<(), (&'static str, String)> {
            if cancel_clone.load(Ordering::SeqCst) {
                return Err(("cancelled", "Update cancelled".into()));
            }
            install_kernel_archive_with_format_cb(
                &cfg_clone,
                &part_clone,
                &fmt_clone,
                expected_eng,
                pref_id.as_deref(),
                || {
                    if cancel_clone.load(Ordering::SeqCst) {
                        anyhow::bail!("cancelled: Update cancelled");
                    }
                    updater_clone.update_job(&jid_clone, |j| j.phase = "applying".into());
                    let running_paths = runtime_clone.running_kernel_paths();
                    let has_starting = runtime_clone.has_starting_or_stopping()
                        || updater_clone.has_in_flight_profile_starts();
                    Ok((running_paths, has_starting))
                },
            )
            .map(|_| ())
            .map_err(|e| {
                let s = format!("{e:#}");
                if s.starts_with("cancelled:") {
                    ("cancelled", "Update cancelled".into())
                } else if s.starts_with("kernel_in_use:") {
                    ("kernel_in_use", s)
                } else {
                    ("extract_failed", s)
                }
            })
        })
        .await;

        drop(part_guard);
        match res {
            Ok(Ok(())) => st.updater.finish_job_done(&job_id, comp, false),
            Ok(Err(("cancelled", _))) => st.updater.finish_job_cancelled(&job_id),
            Ok(Err((code, msg))) => st.updater.finish_job_failed(&job_id, code, msg, Some(&dl_route)),
            Err(e) => st.updater.finish_job_failed(
                &job_id,
                "extract_failed",
                format!("Kernel install task failed: {e}"),
                Some(&dl_route),
            ),
        }
        return;
    }

    // Single-file component: app, engine, cdb
    let target = match component_target_path(&st.config, &st.updater, comp) {
        Some(t) => t,
        None => {
            st.updater.finish_job_failed(
                &job_id,
                "not_writable",
                "Component target path unavailable".into(),
                Some(&dl_route),
            );
            return;
        }
    };
    let backup = component_backup_path(&target, comp);
    let extracted_path = if entry.format == "raw" {
        None
    } else {
        st.updater
            .update_job(&job_id, |j| j.phase = "extracting".into());
        Some(staging_dir.join(format!("{}_{}_payload.tmp", comp.as_str(), job_id)))
    };

    let part_clone = part_path.clone();
    let ext_clone = extracted_path.clone();
    let fmt_clone = entry.format.clone();
    let extract_res = tokio::task::spawn_blocking(move || -> Result<PathBuf, (&'static str, String)> {
        let payload = match (comp, fmt_clone.as_str(), ext_clone) {
            (_, "raw", _) => part_clone,
            (UpdateComponent::App, "zip", Some(out)) => {
                extract_single_file_from_zip(&part_clone, "kameleo.exe", &out, MAX_SMALL_COMPONENT_BYTES)
                    .map_err(|e| ("extract_failed", format!("{e:#}")))?;
                out
            }
            (UpdateComponent::Engine, "zip", Some(out)) => {
                extract_single_file_from_zip(&part_clone, "kameleo-engine.exe", &out, MAX_SMALL_COMPONENT_BYTES)
                    .map_err(|e| ("extract_failed", format!("{e:#}")))?;
                out
            }
            (UpdateComponent::Cdb, "zip", Some(out)) => {
                extract_single_file_from_zip(&part_clone, "c.db", &out, MAX_CDB_EXTRACTED_BYTES)
                    .map_err(|e| ("extract_failed", format!("{e:#}")))?;
                out
            }
            (UpdateComponent::Cdb, "7z", Some(out)) => {
                extract_single_file_from_7z(&part_clone, "c.db", &out, MAX_CDB_EXTRACTED_BYTES)
                    .map_err(|e| ("extract_failed", format!("{e:#}")))?;
                out
            }
            _ => return Err(("extract_failed", "Unsupported component/format combination".into())),
        };
        match comp {
            UpdateComponent::App | UpdateComponent::Engine => {
                validate_pe_header(&payload).map_err(|e| ("invalid_binary", format!("{e:#}")))?;
            }
            UpdateComponent::Cdb => {
                validate_cdb_file(&payload).map_err(|e| ("invalid_cdb", format!("{e:#}")))?;
            }
            _ => {}
        }
        Ok(payload)
    })
    .await;

    let mut extracted_guard = FileCleanupGuard(extracted_path.clone());
    let payload_path = match extract_res {
        Ok(Ok(p)) => p,
        Ok(Err((code, msg))) => {
            st.updater
                .finish_job_failed(&job_id, code, msg, Some(&dl_route));
            return;
        }
        Err(e) => {
            st.updater.finish_job_failed(
                &job_id,
                "extract_failed",
                format!("Extraction task failed: {e}"),
                Some(&dl_route),
            );
            return;
        }
    };

    if is_cancelled() {
        st.updater.finish_job_cancelled(&job_id);
        return;
    }

    // Atomically block new profile starts and re-check idle profiles immediately prior to file swap.
    let _swap_guard = if comp.requires_idle_profiles(st.updater.self_mode) {
        match st
            .updater
            .try_begin_idle_swap(|| st.runtime.active_profile_count())
        {
            Ok(guard) => Some(guard),
            Err(msg) => {
                st.updater
                    .finish_job_failed(&job_id, "profiles_running", msg.into(), Some(&dl_route));
                return;
            }
        }
    } else {
        None
    };

    st.updater
        .update_job(&job_id, |j| j.phase = "applying".into());
    let data_dir = st.config.data_dir.clone();
    let entry_ver = entry.version.clone();
    let entry_sha = entry.sha256.clone();
    let payload_is_part = payload_path == part_path;
    let stg_clone = staging_dir.clone();
    let target_clone = target.clone();
    let backup_clone = backup.clone();

    let apply_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let file_sha = sha256_file(&payload_path)
            .map_err(|e| format!("Failed to hash staged payload: {e}"))?;

        let prev_ver_bak = if comp == UpdateComponent::Cdb {
            // Preserve any prior c.db.ver.bak so a failed atomic replace never leaves it mismatched with c.db.bak.
            let ver_file = cdb_version_path(&target_clone);
            let ver_bak = with_appended_suffix(&ver_file, ".bak");
            let saved_prior = if ver_bak.is_file() && !is_reparse_point_or_symlink(&ver_bak) {
                let tmp_vb = stg_clone.join(format!("prev_cdb_ver_{}.tmp", Uuid::new_v4().simple()));
                if fs::rename(&ver_bak, &tmp_vb).is_ok() {
                    Some(tmp_vb)
                } else {
                    None
                }
            } else {
                None
            };
            if ver_file.is_file() && !is_reparse_point_or_symlink(&ver_file) {
                let _ = fs::copy(&ver_file, &ver_bak);
            }
            Some((ver_bak, saved_prior))
        } else {
            None
        };

        if let Err(e) =
            atomic_replace_with_backup(&payload_path, &target_clone, &backup_clone, &stg_clone)
        {
            if let Some((ver_bak, saved_prior)) = prev_ver_bak {
                let _ = fs::remove_file(&ver_bak);
                if let Some(prior) = saved_prior {
                    let _ = rename_with_retry_io(&prior, &ver_bak);
                }
            }
            return Err(format!("Atomic replace failed: {e}"));
        }

        if let Some((_, Some(prior))) = prev_ver_bak {
            let _ = fs::remove_file(prior);
        }

        if comp == UpdateComponent::Cdb {
            remove_stale_sqlite_sidecars(&target_clone);
            let _ = write_cdb_version(&target_clone, &entry_ver);
            invalidate_cdb_caches(Some(&target_clone));
            let (v, c) = warm_cdb_caches(&target_clone);
            tracing::info!("updater: reloaded c.db cache after update ({v} visitors, {c} canvases)");
        }

        save_applied_meta_entry(
            &data_dir,
            comp,
            Some(AppliedMetaEntry {
                version: entry_ver,
                archive_sha256: entry_sha,
                file_sha256: file_sha,
            }),
        );
        Ok(())
    })
    .await;

    match apply_res {
        Ok(Ok(())) => {
            if payload_is_part {
                part_guard.0 = None;
            } else {
                extracted_guard.0 = None;
            }
            let restart_required = match comp {
                UpdateComponent::App | UpdateComponent::Engine => {
                    comp.is_self_binary(st.updater.self_mode)
                }
                UpdateComponent::Cdb => st.config.c_db_path.as_deref() != Some(target.as_path()),
                _ => false,
            };
            st.updater.finish_job_done(&job_id, comp, restart_required);
        }
        Ok(Err(msg)) => {
            st.updater
                .finish_job_failed(&job_id, "apply_failed", msg, Some(&dl_route));
        }
        Err(e) => {
            st.updater.finish_job_failed(
                &job_id,
                "apply_failed",
                format!("Apply task failed: {e}"),
                Some(&dl_route),
            );
        }
    }
}

/// `GET /api/update/status`
async fn handle_status(State(st): State<Arc<AppState>>) -> Response {
    let (active, job, pending_restart_components) = {
        let g = st.updater.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        let active = g.job.as_ref().is_some_and(UpdateJob::is_active);
        let pending: Vec<String> = g.pending_restart.iter().cloned().collect();
        (active, g.job.clone(), pending)
    };
    let running_profiles = st.runtime.active_profile_count();
    let rollback = rollback_inventory(&st.config, &st.updater);
    no_store(
        Json(json!({
            "active": active,
            "job": job,
            "pendingRestart": !pending_restart_components.is_empty(),
            "pendingRestartComponents": pending_restart_components,
            "selfMode": st.updater.self_mode.as_str(),
            "runningProfiles": running_profiles,
            "rollback": rollback,
        }))
        .into_response(),
    )
}

/// `POST /api/update/cancel`
async fn handle_cancel(
    State(st): State<Arc<AppState>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let obj = match parse_optional_json_object(body) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let want_id = match obj.get("jobId") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(Value::String(_)) => None,
        Some(_) => {
            return err_resp(StatusCode::BAD_REQUEST, "invalid_body", "jobId must be a string");
        }
    };

    let (cancelled, job_id) = {
        let g = st.updater.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ref j) = g.job {
            if j.is_active() && want_id.as_deref().is_none_or(|w| w == j.job_id) {
                if let Some(ref f) = g.cancel_flag {
                    f.store(true, Ordering::SeqCst);
                }
                if let Some(ref n) = g.cancel_notify {
                    n.notify_waiters();
                }
                (true, Some(j.job_id.clone()))
            } else {
                (false, if j.is_active() { Some(j.job_id.clone()) } else { None })
            }
        } else {
            (false, None)
        }
    };

    no_store(Json(json!({ "cancelled": cancelled, "jobId": job_id })).into_response())
}

/// `POST /api/update/rollback`
async fn handle_rollback(
    State(st): State<Arc<AppState>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let obj = match parse_optional_json_object(body) {
        Ok(m) => m,
        Err(r) => return r,
    };
    let Some(comp_raw) = obj.get("component").and_then(Value::as_str) else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_component",
            "component is required (app|engine|cdb)",
        );
    };
    let comp = match UpdateComponent::parse(comp_raw) {
        Some(c @ (UpdateComponent::App | UpdateComponent::Engine | UpdateComponent::Cdb)) => c,
        _ => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_component",
                "Rollback only supports component 'app', 'engine', or 'cdb'",
            );
        }
    };

    let _rollback_guard = match st
        .updater
        .try_begin_rollback(|| st.runtime.active_profile_count())
    {
        Ok(g) => g,
        Err((code, msg)) => return err_resp(StatusCode::CONFLICT, code, msg),
    };

    let Some(target) = component_target_path(&st.config, &st.updater, comp) else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "not_writable",
            "Component rollback is unavailable in embedded AllInOne mode",
        );
    };
    let backup = component_backup_path(&target, comp);
    let staging_dir = target
        .parent()
        .unwrap_or(&st.config.data_dir)
        .join(STAGING_DIR_NAME);
    let data_dir = st.config.data_dir.clone();

    let res = tokio::task::spawn_blocking(move || -> Result<String, (StatusCode, &'static str, String)> {
        if is_reparse_point_or_symlink(&target) || is_reparse_point_or_symlink(&backup) {
            return Err((
                StatusCode::FORBIDDEN,
                "untrusted_path",
                "Refusing to rollback through a symlink or reparse point".into(),
            ));
        }
        if !backup.is_file() {
            return Err((
                StatusCode::NOT_FOUND,
                "no_backup",
                format!("No rollback backup exists for '{}'", comp.as_str()),
            ));
        }

        match comp {
            UpdateComponent::App | UpdateComponent::Engine => {
                validate_pe_header(&backup).map_err(|e| {
                    (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid_binary",
                        format!("Rollback backup failed PE validation: {e:#}"),
                    )
                })?;
            }
            UpdateComponent::Cdb => {
                validate_cdb_file(&backup).map_err(|e| {
                    (
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid_cdb",
                        format!("Rollback backup failed SQLite c.db validation: {e:#}"),
                    )
                })?;
            }
            _ => {}
        }

        atomic_rollback_from_backup(&target, &backup, &staging_dir).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "rollback_failed",
                format!("Failed to restore backup: {e}"),
            )
        })?;

        if comp == UpdateComponent::Cdb {
            remove_stale_sqlite_sidecars(&target);
            let ver_file = cdb_version_path(&target);
            let ver_bak = with_appended_suffix(&ver_file, ".bak");
            if ver_bak.is_file() && !is_reparse_point_or_symlink(&ver_bak) {
                let _ = rename_with_retry_io(&ver_bak, &ver_file);
            } else {
                let _ = fs::remove_file(&ver_file);
            }
            invalidate_cdb_caches(Some(&target));
            let (v, c) = warm_cdb_caches(&target);
            tracing::info!("updater: reloaded c.db cache after rollback ({v} visitors, {c} canvases)");
        }

        save_applied_meta_entry(&data_dir, comp, None);
        sha256_file(&target).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "rollback_failed",
                format!("Restored file could not be hashed: {e}"),
            )
        })
    })
    .await;

    match res {
        Ok(Ok(restored_sha)) => {
            let restart_required = if comp.is_self_binary(st.updater.self_mode) {
                let matches_running = st
                    .updater
                    .startup_exe_sha256
                    .as_deref()
                    .is_some_and(|s| s == restored_sha);
                let mut g = st.updater.job_slot.lock().unwrap_or_else(|p| p.into_inner());
                if matches_running {
                    g.pending_restart.remove(comp.as_str());
                    false
                } else {
                    g.pending_restart.insert(comp.as_str().to_string());
                    true
                }
            } else {
                false
            };
            no_store(
                Json(json!({
                    "ok": true,
                    "component": comp.as_str(),
                    "restoredSha256": restored_sha,
                    "restartRequired": restart_required,
                }))
                .into_response(),
            )
        }
        Ok(Err((status, code, msg))) => err_resp(status, code, msg),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", e),
    }
}

/// Spawn a replacement executable windowless (`CREATE_NO_WINDOW` on Windows) preserving CLI args.
pub fn spawn_replacement_exe(exe_path: &Path, args: &[String]) -> std::io::Result<std::process::Child> {
    let mut cmd = std::process::Command::new(exe_path);
    cmd.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd.spawn()
}

/// `POST /api/update/restart`
async fn handle_restart(
    State(st): State<Arc<AppState>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    if let Err(r) = parse_optional_json_object(body) {
        return r;
    }
    if !st.updater.startup_exe_path.is_file() {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "restart_failed",
            "Replacement executable not found on disk",
        );
    }
    let should_spawn = {
        let mut g = st.updater.job_slot.lock().unwrap_or_else(|p| p.into_inner());
        if g.job.as_ref().is_some_and(UpdateJob::is_active) || g.mutating_op {
            return err_resp(
                StatusCode::CONFLICT,
                "update_busy",
                "Cannot restart while an update or rollback is active",
            );
        }
        if g.in_flight_starts > 0 || st.runtime.active_profile_count() > 0 {
            return err_resp(
                StatusCode::CONFLICT,
                "profiles_running",
                "Stop all running browser profiles before restarting",
            );
        }
        g.restart_pending = true;
        !st.updater.restart_triggered.swap(true, Ordering::SeqCst)
    };
    if should_spawn {
        let exe = st.updater.startup_exe_path.clone();
        let hook = st.updater.restart_hook.clone();
        tokio::spawn(async move {
            // Allow the HTTP 202 response to flush cleanly before dropping listener / exiting.
            tokio::time::sleep(Duration::from_millis(160)).await;
            if let Some(cb) = hook {
                cb(exe);
            } else {
                let args: Vec<String> = std::env::args().skip(1).collect();
                let _ = spawn_replacement_exe(&exe, &args);
                std::process::exit(0);
            }
        });
    }
    no_store(
        (
            StatusCode::ACCEPTED,
            Json(json!({ "ok": true, "restarting": true })),
        )
            .into_response(),
    )
}

#[derive(Deserialize)]
struct DeleteKernelQuery {
    force: Option<String>,
}

/// `DELETE /api/kernels/{id}?force=true`
async fn handle_delete_kernel(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<DeleteKernelQuery>,
) -> Response {
    let force = match q.force.as_deref() {
        None | Some("") | Some("false") | Some("0") => false,
        Some("true") | Some("1") => true,
        Some(_) => {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_query",
                "force query parameter must be true or false",
            );
        }
    };
    let cfg = st.config.clone();
    let updater = st.updater.clone();
    let runtime = st.runtime.clone();
    let res = tokio::task::spawn_blocking(move || {
        // Serialize kernel deletions so two parallel non-forced deletes of the last two kernels
        // cannot both observe `same_engine_count == 2` and wipe out every kernel of that engine.
        let _del_lock = updater
            .kernel_delete_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if updater.has_active_kernel_job() {
            return Err(Err("Cannot delete a kernel while a kernel update job is running"));
        }
        let running_paths = runtime.running_kernel_paths();
        let has_starting =
            runtime.has_starting_or_stopping() || updater.has_in_flight_profile_starts();
        delete_installed_kernel(&cfg, &id, force, &running_paths, has_starting).map_err(Ok)
    })
    .await;

    match res {
        Ok(Ok(d)) => no_store(
            Json(json!({
                "ok": true,
                "id": d.id,
                "engine": d.engine,
                "freedBytes": d.freed_bytes,
            }))
            .into_response(),
        ),
        Ok(Err(Err(busy_msg))) => err_resp(StatusCode::CONFLICT, "update_busy", busy_msg),
        Ok(Err(Ok(DeleteKernelError::InvalidId(m)))) => {
            err_resp(StatusCode::BAD_REQUEST, "invalid_kernel_id", m)
        }
        Ok(Err(Ok(DeleteKernelError::NotFound(m)))) => {
            err_resp(StatusCode::NOT_FOUND, "kernel_not_found", m)
        }
        Ok(Err(Ok(DeleteKernelError::Untrusted(m)))) => {
            err_resp(StatusCode::FORBIDDEN, "kernel_untrusted", m)
        }
        Ok(Err(Ok(DeleteKernelError::InUse(m)))) => {
            err_resp(StatusCode::CONFLICT, "kernel_in_use", m)
        }
        Ok(Err(Ok(DeleteKernelError::LastKernel(m)))) => {
            err_resp(StatusCode::CONFLICT, "last_kernel", m)
        }
        Ok(Err(Ok(DeleteKernelError::Io(m)))) => {
            err_resp(StatusCode::INTERNAL_SERVER_ERROR, "kernel_delete_failed", m)
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", e),
    }
}

// ------------------------------------------------------------------------------------------------
// Unit tests
// ------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("km_upd_ut_{tag}_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// Official RFC 8032 §7.1 Ed25519 Test Vectors 1, 2, and 3 across all 3 `.sig` encodings
    /// (128-hex, base64, raw 64B) and both `publicKey` encodings (64-hex, base64).
    #[test]
    fn ed25519_rfc8032_vectors_and_encodings() {
        let b64 = base64::engine::general_purpose::STANDARD;
        let vectors: &[(&str, &[u8], &str)] = &[
            // TV1: empty message
            (
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                b"",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            // TV2: 1-byte message 0x72
            (
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                &[0x72],
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            // TV3: 2-byte message 0xaf82
            (
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                &[0xaf, 0x82],
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
                 18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];

        for (pk_hex, msg, sig_hex_raw) in vectors {
            let sig_hex: String = sig_hex_raw.chars().filter(|c| !c.is_whitespace()).collect();
            let (pk_bytes, norm_hex) = parse_public_key(&pk_hex.to_ascii_uppercase()).unwrap();
            assert_eq!(norm_hex, *pk_hex);

            // Base64 public key normalizes to identical lowercase 64-hex
            let pk_b64 = b64.encode(pk_bytes);
            let (pk_bytes2, norm_hex2) = parse_public_key(&pk_b64).unwrap();
            assert_eq!(pk_bytes2, pk_bytes);
            assert_eq!(norm_hex2, *pk_hex);

            // Encoding (a): 128 hex chars with surrounding whitespace + mixed case
            let sig_hex_ws = format!("  {}\n", sig_hex.to_ascii_uppercase());
            assert!(verify_manifest_signature(&pk_bytes, msg, sig_hex_ws.as_bytes()).is_ok());

            // Encoding (b): standard base64 with whitespace
            let sig_raw = decode_hex_exact(&sig_hex, 64).unwrap();
            let sig_b64_ws = format!("\t{}\r\n", b64.encode(&sig_raw));
            assert!(verify_manifest_signature(&pk_bytes, msg, sig_b64_ws.as_bytes()).is_ok());

            // Encoding (c): raw 64 bytes
            assert!(verify_manifest_signature(&pk_bytes, msg, &sig_raw).is_ok());

            // Tampered message fails
            let mut bad_msg = msg.to_vec();
            bad_msg.push(0x00);
            assert!(verify_manifest_signature(&pk_bytes, &bad_msg, &sig_raw).is_err());

            // Tampered signature byte fails
            let mut bad_sig = sig_raw.clone();
            bad_sig[0] ^= 0x01;
            assert!(verify_manifest_signature(&pk_bytes, msg, &bad_sig).is_err());
        }

        // Non-canonical s >= L rejected (TV1 with s = L = 2^252 + 27742317777372353535851937790883648493)
        let (pk1, _) = parse_public_key(vectors[0].0).unwrap();
        let mut bad_s = decode_hex_exact(
            &vectors[0].2.chars().filter(|c| !c.is_whitespace()).collect::<String>(),
            64,
        )
        .unwrap();
        bad_s[32..64].fill(0xff);
        assert!(verify_manifest_signature(&pk1, b"", &bad_s).is_err());

        // Oversized .sig (> 256 bytes) rejected
        assert!(parse_signature(&vec![b'a'; 257]).is_err());

        // Weak/identity public key rejected
        let identity_hex = "0100000000000000000000000000000000000000000000000000000000000000";
        assert!(parse_public_key(identity_hex).is_err());
        assert!(parse_public_key("not-a-key").is_err());
    }

    #[test]
    fn url_policy_and_sig_url_and_redirects() {
        // allowHttp enforcement
        let err = validate_update_url("http://127.0.0.1:9000/manifest.json", false, None).unwrap_err();
        assert_eq!(err.0, "http_not_allowed");
        assert!(validate_update_url("http://127.0.0.1:9000/manifest.json", true, Some(5055)).is_ok());
        assert!(validate_update_url("https://cdn.example.com/feed/manifest.json", false, None).is_ok());

        // Self engine port rejected
        assert_eq!(
            validate_update_url("http://127.0.0.1:5055/manifest.json", true, Some(5055))
                .unwrap_err()
                .0,
            "blocked_address"
        );
        assert_eq!(
            validate_update_url("http://localhost:5055/manifest.json", true, Some(5055))
                .unwrap_err()
                .0,
            "blocked_address"
        );

        // Userinfo, non-http schemes, forbidden IPs rejected
        for bad in [
            "https://user:pass@example.com/m.json",
            "https://user@example.com/m.json",
            "file:///C:/Windows/win.ini",
            "ftp://example.com/m.json",
            "https://0.0.0.0/m.json",
            "https://169.254.169.254/latest/meta-data",
            "https://100.100.100.200/latest/meta-data",
            "https://example.com/has space.json",
        ] {
            assert!(validate_update_url(bad, true, None).is_err(), "expected reject: {bad}");
        }

        // .sig sibling URL preserves query string and drops fragment
        let m = Url::parse("https://host.example/feed/manifest.json?sig=abc&v=2#top").unwrap();
        assert_eq!(
            compute_sig_url(&m).as_str(),
            "https://host.example/feed/manifest.json.sig?sig=abc&v=2"
        );

        // Redirect downgrade https -> http blocked EVEN when allowHttp=true
        let orig_https = Url::parse("https://auth.example.com/manifest.json").unwrap();
        let down = evaluate_redirect_hop(
            &orig_https,
            &orig_https,
            "http://auth.example.com/manifest.json",
            true,
            true,
            0,
            None,
        )
        .unwrap_err();
        assert_eq!(down.0, "redirect_downgrade");

        // Same-origin redirect keeps Authorization
        let (hop1, keep1) = evaluate_redirect_hop(
            &orig_https,
            &orig_https,
            "/v2/manifest.json",
            true,
            false,
            0,
            None,
        )
        .unwrap();
        assert_eq!(hop1.as_str(), "https://auth.example.com/v2/manifest.json");
        assert!(keep1);

        // Cross-origin redirect (different host or different port) strips Authorization permanently
        let (hop2, keep2) = evaluate_redirect_hop(
            &orig_https,
            &hop1,
            "https://cdn.other.com/file.bin",
            keep1,
            false,
            1,
            None,
        )
        .unwrap();
        assert!(!keep2);
        // Redirecting back to original origin must NOT re-attach Authorization!
        let (_, keep3) = evaluate_redirect_hop(
            &orig_https,
            &hop2,
            "https://auth.example.com/final.bin",
            keep2,
            false,
            2,
            None,
        )
        .unwrap();
        assert!(!keep3);

        // Different port on loopback is cross-origin
        let lo1 = Url::parse("http://127.0.0.1:8001/m.json").unwrap();
        let (_, keep_port) = evaluate_redirect_hop(
            &lo1,
            &lo1,
            "http://127.0.0.1:8002/blob.bin",
            true,
            true,
            0,
            None,
        )
        .unwrap();
        assert!(!keep_port);

        // Exceeding MAX_REDIRECTS fails
        let over = evaluate_redirect_hop(
            &orig_https,
            &orig_https,
            "/next",
            true,
            false,
            MAX_REDIRECTS,
            None,
        )
        .unwrap_err();
        assert_eq!(over.0, "too_many_redirects");
    }

    #[test]
    fn manifest_parsing_relative_urls_limits_and_min_app_version() {
        let base = Url::parse("https://updates.example.com/kameleo/stable/manifest.json").unwrap();
        let sha_upper = "A".repeat(64);
        let raw = serde_json::to_vec(&json!({
            "schema": 1,
            "channel": "stable",
            "publishedAt": "2026-12-09T00:00:00Z",
            "notes": "Stage 0 test",
            "components": {
                "app": {
                    "version": "2.2.1",
                    "url": "Kameleo.exe",
                    "sha256": sha_upper,
                    "size": 1024,
                    "format": "raw"
                },
                "chroma": {
                    "id": "chroma-159-win-x64",
                    "version": "159.0.8200.12",
                    "url": "kernels/chroma-159.7z",
                    "sha256": "0".repeat(64),
                    "size": 4096,
                    "format": "7z",
                    "minAppVersion": "2.3.0"
                }
            }
        }))
        .unwrap();
        let parsed = parse_and_validate_manifest(&raw, &base, false, None).unwrap();
        assert_eq!(parsed.schema, 1);
        assert_eq!(
            parsed.components[&UpdateComponent::App].url.as_str(),
            "https://updates.example.com/kameleo/stable/Kameleo.exe"
        );
        assert_eq!(
            parsed.components[&UpdateComponent::App].sha256,
            "a".repeat(64)
        );
        assert_eq!(
            parsed.components[&UpdateComponent::Chroma].url.as_str(),
            "https://updates.example.com/kameleo/stable/kernels/chroma-159.7z"
        );
        assert!(requires_newer_app(
            "2.2.0",
            parsed.components[&UpdateComponent::Chroma]
                .min_app_version
                .as_deref()
        ));
        assert!(!requires_newer_app("2.3.0", Some("2.3.0")));
        assert!(!requires_newer_app("2.4.0", Some("2.3.0")));

        // Wrong schema rejected
        let bad_schema = br#"{"schema":2,"components":{}}"#;
        assert!(parse_and_validate_manifest(bad_schema, &base, false, None).is_err());

        // Size > 256 MiB for app rejected
        let too_big = serde_json::to_vec(&json!({
            "schema": 1,
            "components": {
                "app": {
                    "version": "2.2.1",
                    "url": "a.exe",
                    "sha256": "0".repeat(64),
                    "size": MAX_SMALL_COMPONENT_BYTES + 1,
                    "format": "raw"
                }
            }
        }))
        .unwrap();
        assert!(parse_and_validate_manifest(&too_big, &base, false, None).is_err());

        // Invalid format for app ("7z") rejected
        let bad_fmt = serde_json::to_vec(&json!({
            "schema": 1,
            "components": {
                "app": {
                    "version": "2.2.1",
                    "url": "a.7z",
                    "sha256": "0".repeat(64),
                    "size": 100,
                    "format": "7z"
                }
            }
        }))
        .unwrap();
        assert!(parse_and_validate_manifest(&bad_fmt, &base, false, None).is_err());

        // Bad kernel id traversal rejected
        let bad_kid = serde_json::to_vec(&json!({
            "schema": 1,
            "components": {
                "chroma": {
                    "id": "../chroma-159",
                    "version": "159.0.0.1",
                    "url": "c.zip",
                    "sha256": "0".repeat(64),
                    "size": 100,
                    "format": "zip"
                }
            }
        }))
        .unwrap();
        assert!(parse_and_validate_manifest(&bad_kid, &base, false, None).is_err());

        // Manifest > 1 MiB rejected
        let huge = vec![b' '; (MAX_MANIFEST_BYTES as usize) + 1];
        assert_eq!(
            parse_and_validate_manifest(&huge, &base, false, None)
                .unwrap_err()
                .0,
            "manifest_too_large"
        );
    }

    #[test]
    fn dpapi_token_roundtrip_debug_redaction_and_corrupt_handling() {
        let dir = tmp_dir("dpapi");
        let secret = "super-secret-updater-token-987654321";
        let tok = SecretToken::new(secret.to_string());
        let dbg = format!("{tok:?}");
        assert_eq!(dbg, "<redacted>");
        assert!(!dbg.contains(secret));

        if dpapi_supported() {
            save_dpapi_token(&dir, &tok).unwrap();
            let raw = fs::read(token_path(&dir)).unwrap();
            assert!(raw.starts_with(TOKEN_MAGIC));
            // Raw DPAPI ciphertext must never contain the plaintext token
            assert!(!String::from_utf8_lossy(&raw).contains(secret));

            let (loaded, src) = load_token(&dir).unwrap();
            assert_eq!(src, TokenSource::Stored);
            assert_eq!(loaded.as_ref().unwrap().as_str(), secret);

            // Corrupt header fails closed without overwriting
            fs::write(token_path(&dir), b"BADMAGIC1234").unwrap();
            assert!(load_token(&dir).is_err());
            assert_eq!(fs::read(token_path(&dir)).unwrap(), b"BADMAGIC1234");

            // Clear removes the file cleanly
            clear_dpapi_token(&dir).unwrap();
            assert!(!token_path(&dir).exists());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_swap_rollback_and_staging_cleanup() {
        let dir = tmp_dir("swap");
        let stg = dir.join(STAGING_DIR_NAME);
        fs::create_dir_all(&stg).unwrap();

        let target = dir.join("kameleo-engine.exe");
        let backup = dir.join("kameleo-engine.exe.old");
        let v1 = [b"MZ".as_slice(), &vec![1u8; 126]].concat();
        let v2 = [b"MZ".as_slice(), &vec![2u8; 126]].concat();
        let v3 = [b"MZ".as_slice(), &vec![3u8; 126]].concat();
        fs::write(&target, &v1).unwrap();

        let staged_v2 = stg.join("v2.part");
        fs::write(&staged_v2, &v2).unwrap();
        atomic_replace_with_backup(&staged_v2, &target, &backup, &stg).unwrap();
        assert_eq!(fs::read(&target).unwrap(), v2);
        assert_eq!(fs::read(&backup).unwrap(), v1);

        // Second update overwrites previous .old with v2
        let staged_v3 = stg.join("v3.part");
        fs::write(&staged_v3, &v3).unwrap();
        atomic_replace_with_backup(&staged_v3, &target, &backup, &stg).unwrap();
        assert_eq!(fs::read(&target).unwrap(), v3);
        assert_eq!(fs::read(&backup).unwrap(), v2);

        // Startup cleanup removes *.part & *.tmp inside .update_staging, keeping .old intact!
        let leftover_part = stg.join("aborted.part");
        let leftover_tmp = stg.join("stale.tmp");
        fs::write(&leftover_part, b"partial").unwrap();
        fs::write(&leftover_tmp, b"temp").unwrap();
        let cfg = EngineConfig::discover(Some(dir.clone()), Some(dir.join("data")), None, None);
        cleanup_staging_dirs(&cfg, Some(&target));
        assert!(!leftover_part.exists());
        assert!(!leftover_tmp.exists());
        assert!(backup.exists(), ".old backup MUST be preserved on startup for rollback");

        // Rollback restores v2 and clears .old
        atomic_rollback_from_backup(&target, &backup, &stg).unwrap();
        assert_eq!(fs::read(&target).unwrap(), v2);
        assert!(!backup.exists());

        // Failed swap (missing staged source) preserves existing target & backup!
        fs::write(&backup, &v1).unwrap();
        assert!(atomic_replace_with_backup(&stg.join("missing.tmp"), &target, &backup, &stg).is_err());
        assert_eq!(fs::read(&target).unwrap(), v2);
        assert_eq!(fs::read(&backup).unwrap(), v1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dotted_version_ordering() {
        let cmp = |a: &str, b: &str| {
            compare_dotted_versions(
                &parse_dotted_version(a).unwrap(),
                &parse_dotted_version(b).unwrap(),
            )
        };
        assert_eq!(cmp("159.0.8200.12", "158.0.8127.37"), std::cmp::Ordering::Greater);
        assert_eq!(cmp("159.0", "159.0.0.0"), std::cmp::Ordering::Equal);
        assert_eq!(cmp("159.0.1", "159.0"), std::cmp::Ordering::Greater);
        assert_eq!(cmp("158.0.1", "159.0.0"), std::cmp::Ordering::Less);
    }

    #[tokio::test]
    async fn system_proxy_route_planning_semantics() {
        let pub_url = Url::parse("https://updates.example.com/manifest.json").unwrap();
        let lo_url = Url::parse("http://127.0.0.1:9123/manifest.json").unwrap();
        let blocked = HashSet::from([5055u16]);

        // Direct preference skips system proxy completely
        let on = SystemProxyConfig::from_env_value("http://user:pw@127.0.0.1:7890");
        let (ri, pp) = plan_route_for_url(RoutePref::Direct, &on, &pub_url, &blocked)
            .await
            .unwrap();
        assert_eq!(ri.route.as_str(), "direct");
        assert_eq!(ri.proxy, None);
        assert_eq!(ri.note, None);
        assert!(pp.is_none());

        // Off -> no_system_proxy
        let off = SystemProxyConfig::from_env_value("off");
        let (ri, _) = plan_route_for_url(RoutePref::Auto, &off, &pub_url, &blocked)
            .await
            .unwrap();
        assert_eq!(ri.note, Some(RouteNote::NoSystemProxy));

        // SOCKS -> system_proxy_unsupported
        let socks = SystemProxyConfig::from_env_value("socks5://127.0.0.1:7891");
        let (ri, _) = plan_route_for_url(RoutePref::Auto, &socks, &pub_url, &blocked)
            .await
            .unwrap();
        assert_eq!(ri.note, Some(RouteNote::Unsupported));

        // Loopback target -> bypassed before proxy probe
        let (ri, _) = plan_route_for_url(RoutePref::Auto, &on, &lo_url, &blocked)
            .await
            .unwrap();
        assert_eq!(ri.note, Some(RouteNote::Bypassed));

        // System proxy pointing at engine's own port -> system_proxy_refused
        let self_px = SystemProxyConfig::from_env_value("http://127.0.0.1:5055");
        let pub_ip = Url::parse("http://203.0.113.7:8080/manifest.json").unwrap();
        let (ri, _) = plan_route_for_url(RoutePref::Auto, &self_px, &pub_ip, &blocked)
            .await
            .unwrap();
        assert_eq!(ri.note, Some(RouteNote::Refused));
    }

    #[tokio::test]
    async fn concurrency_gates_race_cancel_cleanup_and_cdb_restart_flag() {
        let upd = UpdaterState::new(SelfMode::Engine, None);

        // 1. Rollback guard blocks concurrent rollback AND new profile starts until dropped.
        assert!(!upd.is_blocking_profile_start());
        let rb_guard = upd.try_begin_rollback(|| 0).unwrap();
        assert!(upd.is_blocking_profile_start());
        assert_eq!(upd.try_begin_rollback(|| 0).err().map(|e| e.0), Some("update_busy"));
        assert!(upd.try_begin_profile_start().is_none());
        drop(rb_guard);
        assert!(!upd.is_blocking_profile_start());

        // 2. Active ProfileStartGate blocks rollback AND idle swap until dropped.
        let start_gate = upd.try_begin_profile_start().unwrap();
        assert!(upd.has_in_flight_profile_starts());
        assert_eq!(upd.try_begin_rollback(|| 0).err().map(|e| e.0), Some("profiles_running"));
        assert!(upd.try_begin_idle_swap(|| 0).is_err());
        drop(start_gate);
        assert!(!upd.has_in_flight_profile_starts());

        // 3. Idle swap guard blocks new profile starts until dropped.
        let swap_guard = upd.try_begin_idle_swap(|| 0).unwrap();
        assert!(upd.is_blocking_profile_start());
        assert!(upd.try_begin_profile_start().is_none());
        drop(swap_guard);
        assert!(upd.try_begin_profile_start().is_some());

        // 4. race_cancel handles pre-set flag without waiting on Notify (no lost-wakeup).
        let flag = AtomicBool::new(true);
        let notify = Notify::new();
        let res = race_cancel(std::future::pending::<()>(), &flag, &notify).await;
        assert!(res.is_none());

        // 5. cleanup_staging_dirs removes .backup-* inside data_dir/kernels and preserves .bak;
        //    remove_stale_sqlite_sidecars removes -wal and -shm.
        let dir = tmp_dir("cleanup_extra");
        let data_k = dir.join("data").join("kernels");
        let orphan_bk = data_k.join(".backup-deadbeef");
        fs::create_dir_all(&orphan_bk).unwrap();
        fs::write(orphan_bk.join("x"), b"1").unwrap();
        let cdb = dir.join("c.db");
        fs::write(&cdb, b"db").unwrap();
        fs::write(dir.join("c.db.bak"), b"bak").unwrap();
        fs::write(dir.join("c.db-wal"), b"wal").unwrap();
        fs::write(dir.join("c.db-shm"), b"shm").unwrap();
        let mut cfg = EngineConfig::discover(Some(dir.clone()), Some(dir.join("data")), None, None);
        cleanup_staging_dirs(&cfg, Some(&dir.join("kameleo-engine.exe")));
        assert!(!orphan_bk.exists(), ".backup-* in data_dir/kernels must be cleaned");
        assert!(dir.join("c.db.bak").exists(), "c.db.bak must be preserved");
        remove_stale_sqlite_sidecars(&cdb);
        assert!(!dir.join("c.db-wal").exists() && !dir.join("c.db-shm").exists());
        assert!(cdb.exists());

        // 6. c.db requiresRestart is true when active c_db_path points to a legacy dir (different from target).
        let legacy_dir = dir.join("legacy_install");
        fs::create_dir_all(&legacy_dir).unwrap();
        let legacy_cdb = legacy_dir.join("c.db");
        fs::write(&legacy_cdb, b"legacy").unwrap();
        cfg.kameleo_install_dir = Some(legacy_dir);
        cfg.c_db_path = Some(legacy_cdb);
        let check_val = evaluate_component_check(
            &cfg,
            &upd,
            UpdateComponent::Cdb,
            None,
            &[],
            &AppliedMetaMap::default(),
            "2.2.0",
        );
        assert_eq!(check_val["requiresRestart"], json!(true));

        let _ = fs::remove_dir_all(&dir);
    }
}
