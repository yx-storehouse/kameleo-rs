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
use tokio::process::Command;
use tokio::sync::oneshot;
use tokio::time::sleep;
use tokio_tungstenite::tungstenite::Message;

use kameleo_proxy::{
    probe_socks5_udp_support, resolve_proxy_geoip, start_native_http_relay,
    start_native_https_relay, start_native_socks5_relay_with_udp, start_native_ssh_socks5_relay,
    start_webrtc_udp_blackhole_relay, ProxyGeoInfo, ProxyTunnelHandle,
};

use crate::config::{EngineConfig, KernelResolution, DEFAULT_CHROME_FLAGS};
use crate::cookies::{
    normalize_cookies_for_juggler, purge_session_cookies_offline,
    restore_pending_session_cookies_offline, take_pending_session_cookies_offline,
};
use crate::crypto_ic::{build_intelligent_canvas_dict, canvas_seed_for, xor_crypt};
#[cfg(windows)]
use crate::debug_pipe::{spawn_stdio_drain_and_scan, spawn_with_debug_pipes, PipeMode};
use crate::debug_pipe::{
    BrowserChannel, DebugPipeMux, DebugTransport, KillOnCloseJob, ManagedChild,
};
use crate::fingerprint::{
    build_chromium_brand_lists, build_default_languages, default_speech_voices_for,
    edge_full_version_for, infer_webgpu_from_webgl,
};
use crate::kernel_mgr::{
    is_unc_or_device_path, read_kernel_version_from_chrome_exe,
    read_kernel_version_from_firefox_exe,
};
use crate::store::ProfileStore;

static NEXT_INSTANCE_GEN: AtomicU64 = AtomicU64::new(1);

fn next_instance_gen() -> u64 {
    NEXT_INSTANCE_GEN.fetch_add(1, Ordering::Relaxed)
}

pub struct RunningInstance {
    pub profile_id: String,
    pub profile_dir: PathBuf,
    pub child: ManagedChild,
    pub cdp_port: u16,
    pub cdp_ws_url: String,
    pub automation_protocol: String,
    pub debug_transport: String,
    pub instance_gen: u64,
    pub kernel_path: String,
    pub started_at: f64,
    pub headless: bool,
    pub proxy_tunnel: Option<ProxyTunnelHandle>,
    pub webrtc_blackhole_tunnel: Option<ProxyTunnelHandle>,
    pub temp_kpp_dir: Option<PathBuf>,
    pub resolved_geo: Option<ProxyGeoInfo>,
    pub effective_webrtc: Value,
    pub effective_timezone: Option<String>,
    pub emulation_shutdown: Option<oneshot::Sender<()>>,
    /// Non-fatal launch warnings (GeoIP fallback, pinned kernel substituted, unsupported spoofing mode, ...).
    pub warnings: Vec<String>,
    pipe_mux: Option<Arc<DebugPipeMux>>,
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
        if let Some(mux) = self.pipe_mux.take() {
            mux.shutdown();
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

#[cfg(windows)]
fn try_win32_short_path(path: &Path) -> Option<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};

    #[link(name = "kernel32")]
    extern "system" {
        fn GetShortPathNameW(lpszLongPath: *const u16, lpszShortPath: *mut u16, cchBuffer: u32) -> u32;
    }

    // `GetShortPathNameW` only accepts paths >= MAX_PATH with the `\\?\` prefix.
    let raw = path.as_os_str().to_string_lossy();
    let query: std::ffi::OsString = if raw.len() >= 240 && !raw.starts_with(r"\\") {
        std::ffi::OsString::from(format!(r"\\?\{raw}"))
    } else {
        path.as_os_str().to_os_string()
    };
    let wide: Vec<u16> = query.encode_wide().chain(std::iter::once(0)).collect();
    let needed = unsafe { GetShortPathNameW(wide.as_ptr(), std::ptr::null_mut(), 0) };
    if needed == 0 {
        return None;
    }
    let mut buf = vec![0u16; needed as usize];
    let written = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if written == 0 || (written as usize) >= buf.len() {
        return None;
    }
    let os = std::ffi::OsString::from_wide(&buf[..written as usize]);
    let short = PathBuf::from(os);
    // Strip a verbatim local-drive prefix again (`\\?\C:\...` -> `C:\...`); never return `\\?\UNC\...`.
    let ss = short.to_string_lossy().into_owned();
    if let Some(stripped) = ss.strip_prefix(r"\\?\") {
        let b = stripped.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            return Some(PathBuf::from(stripped));
        }
        return None;
    }
    Some(short)
}

/// Longest `--kpp` directory (in characters) we hand to Chroma. Chroma opens `<kpp>\opts` / `<kpp>\ic`
/// with plain Win32 APIs, so `<kpp>\opts` must stay well below `MAX_PATH` (260) or the opts file is
/// silently ignored and the browser runs with the REAL fingerprint.
const MAX_KPP_DIR_CHARS: usize = 240;

/// A `--kpp` directory Chroma can actually read: pure ASCII (Chroma's switch reader mangles non-ASCII),
/// no commas (Firefox `read_path_whitelist` delimiter), absolute, not UNC/device, and short enough.
fn is_usable_kpp_dir_str(s: &str) -> bool {
    if s.is_empty()
        || !s.is_ascii()
        || s.contains(',')
        || s.len() > MAX_KPP_DIR_CHARS
        || s.chars().any(|c| c.is_control())
    {
        return false;
    }
    #[cfg(windows)]
    {
        let b = s.as_bytes();
        // Require a plain drive-absolute path (`C:\...`): rejects `\\?\`, `\\.\`, `\??\`, UNC and relative paths.
        if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || !(b[2] == b'\\' || b[2] == b'/') {
            return false;
        }
        if s[2..].contains(':') {
            return false;
        }
    }
    #[cfg(not(windows))]
    {
        if !s.starts_with('/') || s.starts_with("//") {
            return false;
        }
    }
    true
}

fn is_usable_kpp_dir(p: &Path) -> bool {
    p.to_str().map(is_usable_kpp_dir_str).unwrap_or(false)
}

/// Keep only `[A-Za-z0-9_-]` from a profile id so it can never inject path separators / non-ASCII.
fn sanitize_kpp_leaf(profile_id: &str) -> String {
    let mut leaf: String = profile_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    if leaf.is_empty() {
        leaf.push_str("profile");
    }
    leaf
}

/// Owner-only directory helpers (Windows ACLs): new directories are created with a PROTECTED DACL that
/// grants access to the current user and SYSTEM only; pre-existing directories are only trusted when
/// they are real directories (not junctions/symlinks) owned by the current user, Administrators or SYSTEM.
#[cfg(windows)]
mod kpp_acl {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    use anyhow::{anyhow, bail, Result};
    use sha2::{Digest, Sha256};

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: isize, access: u32, token: *mut isize) -> i32;
        fn GetTokenInformation(token: isize, class: u32, info: *mut c_void, len: u32, ret_len: *mut u32) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            sd: *mut *mut c_void,
            sd_len: *mut u32,
        ) -> i32;
        fn GetNamedSecurityInfoW(
            name: *const u16,
            object_type: u32,
            info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            sd: *mut *mut c_void,
        ) -> u32;
        fn SetFileSecurityW(name: *const u16, info: u32, sd: *mut c_void) -> i32;
        fn EqualSid(a: *mut c_void, b: *mut c_void) -> i32;
        fn IsWellKnownSid(sid: *mut c_void, well_known: u32) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn CloseHandle(h: isize) -> i32;
        fn LocalFree(p: *mut c_void) -> *mut c_void;
        fn CreateDirectoryW(path: *const u16, sa: *const SecurityAttributes) -> i32;
        fn GetLastError() -> u32;
    }

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x1;
    const DACL_SECURITY_INFORMATION: u32 = 0x4;
    const ERROR_ALREADY_EXISTS: u32 = 183;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const WIN_LOCAL_SYSTEM_SID: u32 = 22;
    const WIN_BUILTIN_ADMINISTRATORS_SID: u32 = 26;

    fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    fn wide_str(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Current process user as (TOKEN_USER buffer, string SID). The buffer owns the SID memory.
    fn current_user() -> Result<(Vec<u64>, String)> {
        unsafe {
            let mut tok: isize = 0;
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
                bail!("OpenProcessToken failed ({})", GetLastError());
            }
            let mut len: u32 = 0;
            GetTokenInformation(tok, TOKEN_USER_CLASS, std::ptr::null_mut(), 0, &mut len);
            if len == 0 || len > 4096 {
                CloseHandle(tok);
                bail!("GetTokenInformation size query failed");
            }
            let mut buf: Vec<u64> = vec![0u64; (len as usize).div_ceil(8)];
            let ok = GetTokenInformation(tok, TOKEN_USER_CLASS, buf.as_mut_ptr().cast(), len, &mut len);
            CloseHandle(tok);
            if ok == 0 {
                bail!("GetTokenInformation(TokenUser) failed");
            }
            let sid = *(buf.as_ptr() as *const *mut c_void);
            let mut sstr: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut sstr) == 0 || sstr.is_null() {
                bail!("ConvertSidToStringSidW failed");
            }
            let mut n = 0usize;
            while *sstr.add(n) != 0 {
                n += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(sstr, n));
            LocalFree(sstr.cast());
            if !s.starts_with("S-1-") || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                bail!("unexpected user SID format");
            }
            Ok((buf, s))
        }
    }

    pub fn current_user_sid_string() -> Result<String> {
        current_user().map(|(_, s)| s)
    }

    /// Stable, non-reversible per-user tag (first 16 hex chars of SHA-256 of the user SID).
    pub fn current_user_tag() -> Result<String> {
        let sid = current_user_sid_string()?;
        let h = Sha256::digest(sid.as_bytes());
        Ok(h.iter().take(8).map(|b| format!("{b:02x}")).collect())
    }

    struct OwnedSd(*mut c_void);
    impl Drop for OwnedSd {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    fn private_sd() -> Result<OwnedSd> {
        let sid = current_user_sid_string()?;
        // PROTECTED DACL (no inheritance from the parent): full access for the current user and SYSTEM only,
        // inherited by every child file/folder.
        let sddl = wide_str(&format!("D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)"));
        let mut sd: *mut c_void = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            bail!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed");
        }
        Ok(OwnedSd(sd))
    }

    /// Create a NEW directory with an owner-only DACL. Returns Ok(false) when it already exists.
    pub fn create_private_dir(path: &Path) -> Result<bool> {
        let sd = private_sd()?;
        let sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd.0,
            b_inherit_handle: 0,
        };
        let w = wide(path);
        if unsafe { CreateDirectoryW(w.as_ptr(), &sa) } != 0 {
            return Ok(true);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_ALREADY_EXISTS {
            return Ok(false);
        }
        Err(anyhow!("CreateDirectoryW({}) failed with error {err}", path.display()))
    }

    /// Verify a pre-existing directory is a real directory (not a junction/symlink) owned by the current user,
    /// BUILTIN\Administrators or SYSTEM; then re-apply the owner-only DACL (best effort).
    pub fn verify_private_dir(path: &Path) -> Result<()> {
        use std::os::windows::fs::MetadataExt;
        let md = std::fs::symlink_metadata(path)?;
        if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !md.is_dir() {
            bail!("{} is a reparse point or not a directory", path.display());
        }
        let (mut user_buf, _) = current_user()?;
        let user_sid = unsafe { *(user_buf.as_mut_ptr() as *const *mut c_void) };
        let w = wide(path);
        let mut owner: *mut c_void = std::ptr::null_mut();
        let mut sd: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                w.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        let _sd_guard = OwnedSd(sd);
        if rc != 0 || owner.is_null() {
            bail!("GetNamedSecurityInfoW({}) failed with error {rc}", path.display());
        }
        let trusted = unsafe {
            EqualSid(owner, user_sid) != 0
                || IsWellKnownSid(owner, WIN_BUILTIN_ADMINISTRATORS_SID) != 0
                || IsWellKnownSid(owner, WIN_LOCAL_SYSTEM_SID) != 0
        };
        if !trusted {
            bail!(
                "refusing to use {}: it is owned by another account (possible pre-created hijack directory)",
                path.display()
            );
        }
        if let Ok(psd) = private_sd() {
            unsafe {
                SetFileSecurityW(w.as_ptr(), DACL_SECURITY_INFORMATION, psd.0);
            }
        }
        Ok(())
    }
}

/// Create `dir` (and missing parents) for kpp staging; the final directory gets an owner-only DACL on Windows.
/// The staging ROOT (`%TEMP%\kameleo_kpp`, `<exe dir>\data\.kpp_tmp`) gets the same treatment: it is created
/// owner-only, or, when it already exists, refused if it is a junction / symlink or owned by another account
/// (whoever owns the parent could rename our random leaf and plant their own opts), and re-locked otherwise.
fn create_private_kpp_leaf(dir: &Path) -> Result<()> {
    if let Some(parent) = dir.parent() {
        #[cfg(windows)]
        {
            if let Some(grand) = parent.parent() {
                fs::create_dir_all(grand)?;
            }
            if !kpp_acl::create_private_dir(parent)? {
                kpp_acl::verify_private_dir(parent)?;
            }
        }
        #[cfg(not(windows))]
        fs::create_dir_all(parent)?;
    }
    #[cfg(windows)]
    {
        if !kpp_acl::create_private_dir(dir)? {
            kpp_acl::verify_private_dir(dir)?;
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::DirBuilderExt;
        match fs::DirBuilder::new().mode(0o700).create(dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

/// Secure last-resort ASCII location: `%SystemDrive%\KameleoKpp-<sha256(user SID)[..16]>\<profile id>`.
/// The per-user root sits directly under the drive root (where unprivileged users can create folders but
/// cannot delete/rename other users' folders), is created with an owner-only DACL, and is refused when it
/// pre-exists with a foreign owner or as a junction/symlink.
#[cfg(windows)]
fn secure_system_drive_kpp_dir(profile_leaf: &str) -> Result<PathBuf> {
    let drive = std::env::var("SystemDrive").unwrap_or_default();
    let db = drive.as_bytes();
    let drive = if db.len() == 2 && db[0].is_ascii_alphabetic() && db[1] == b':' {
        drive
    } else {
        "C:".to_string()
    };
    let root = PathBuf::from(format!(r"{drive}\KameleoKpp-{}", kpp_acl::current_user_tag()?));
    if !kpp_acl::create_private_dir(&root)? {
        kpp_acl::verify_private_dir(&root)?;
    }
    let leaf = root.join(profile_leaf);
    if !kpp_acl::create_private_dir(&leaf)? {
        kpp_acl::verify_private_dir(&leaf)?;
    }
    Ok(leaf)
}

/// Chroma's C++ `--kpp=` switch reader fails on non-ASCII (e.g., Chinese) Windows paths and on
/// `<kpp>\opts` paths >= MAX_PATH, and Firefox's Windows Content Sandbox `read_path_whitelist` requires a
/// clean absolute Win32 path without commas or `\\?\` prefixes.
///
/// Resolution order (first usable wins):
/// 1. the profile directory itself;
/// 2. its Win32 8.3 short path, used AS-IS (never canonicalized back to the long form);
/// 3. a random-suffixed private staging dir under `%TEMP%` (or its 8.3 short form) / `<exe dir>\data\.kpp_tmp`;
/// 4. `%SystemDrive%\KameleoKpp-<user tag>\<profile id>` with an owner-only DACL (see `secure_system_drive_kpp_dir`).
///
/// FAILS CLOSED: when no ASCII + short-enough location exists it returns an error instead of handing Chroma
/// a path it silently ignores (which would launch the browser with the real fingerprint and leak WebRTC).
/// Staging dirs are returned as the second tuple element so the caller removes them when the browser exits.
/// NEVER uses world-writable `C:\Users\Public` or `C:\ProgramData`.
fn resolve_ascii_kpp_dir_checked(profile_dir: &Path, profile_id: &str) -> Result<(PathBuf, Option<PathBuf>)> {
    let clean_profile_dir = to_clean_absolute_dir(profile_dir);
    if is_usable_kpp_dir(&clean_profile_dir) {
        return Ok((clean_profile_dir, None));
    }
    #[cfg(windows)]
    {
        if let Some(short) = try_win32_short_path(&clean_profile_dir) {
            if is_usable_kpp_dir(&short) && short.is_dir() {
                return Ok((short, None));
            }
        }
    }
    let leaf = sanitize_kpp_leaf(profile_id);
    let rand_leaf = format!("{leaf}_{}", uuid::Uuid::new_v4().simple());
    let mut candidates: Vec<PathBuf> = Vec::new();
    let td = to_clean_absolute_dir(&std::env::temp_dir());
    if is_usable_kpp_dir(&td) {
        candidates.push(td.join("kameleo_kpp").join(&rand_leaf));
    } else {
        #[cfg(windows)]
        if let Some(short_td) = try_win32_short_path(&td) {
            if is_usable_kpp_dir(&short_td) {
                candidates.push(short_td.join("kameleo_kpp").join(&rand_leaf));
            }
        }
    }
    // Portable installs (e.g. D:\Kameleo) often live on an ASCII path even when %USERPROFILE% is non-ASCII.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let p_clean = to_clean_absolute_dir(parent);
            if is_usable_kpp_dir(&p_clean) {
                candidates.push(p_clean.join("data").join(".kpp_tmp").join(&rand_leaf));
            }
        }
    }
    let mut errors: Vec<String> = Vec::new();
    for dir in candidates {
        if !is_usable_kpp_dir(&dir) {
            continue;
        }
        match create_private_kpp_leaf(&dir) {
            Ok(()) => return Ok((dir.clone(), Some(dir))),
            Err(e) => errors.push(format!("{}: {e}", dir.display())),
        }
    }
    #[cfg(windows)]
    {
        match secure_system_drive_kpp_dir(&leaf) {
            Ok(dir) if is_usable_kpp_dir(&dir) => return Ok((dir.clone(), Some(dir))),
            Ok(dir) => errors.push(format!("{}: path not usable", dir.display())),
            Err(e) => errors.push(format!("%SystemDrive%\\KameleoKpp-*: {e}")),
        }
    }
    bail!(
        "无法为 Chroma 准备纯 ASCII 且长度安全的 --kpp 目录（配置文件路径 {} 含非 ASCII 字符、逗号或过长），已拒绝启动以免指纹伪装失效 / No usable ASCII --kpp directory (profile path is non-ASCII, contains a comma or is too long); refusing to launch with an ignored fingerprint. Tried: [{}]",
        clean_profile_dir.display(),
        errors.join("; ")
    )
}

/// Legacy infallible wrapper (tests only). Launchers use `resolve_ascii_kpp_dir_checked` (fail-closed):
/// on error this logs and falls back to the profile dir, which Chroma may silently ignore.
#[cfg_attr(not(test), allow(dead_code))]
fn resolve_ascii_kpp_dir(profile_dir: &Path, profile_id: &str) -> (PathBuf, Option<PathBuf>) {
    match resolve_ascii_kpp_dir_checked(profile_dir, profile_id) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("resolve_ascii_kpp_dir: {e:#}");
            (to_clean_absolute_dir(profile_dir), None)
        }
    }
}

/// Chroma writes `debug.log` next to `chrome.exe` with base-logging defaults BEFORE `InitChromeLogging`
/// runs, so no switch (`--disable-logging`, `--log-file`, `--log-level`, `CHROME_LOG_FILE`) stops it; every
/// launch appends the profile UUID / data paths into the shared kernel directory. Replacing the file with an
/// empty DIRECTORY named `debug.log` makes those early writes fail harmlessly (verified on Chroma 158).
/// Only touches directories that look like a Chroma kernel (`chrome.dll` present). Returns true when the
/// kernel directory is (now) protected.
pub fn suppress_chroma_kernel_debug_log(chrome_exe: &Path) -> bool {
    let Some(dir) = chrome_exe.parent() else {
        return false;
    };
    if !dir.join("chrome.dll").is_file() {
        return false;
    }
    let log = dir.join("debug.log");
    match fs::symlink_metadata(&log) {
        Ok(md) if md.is_dir() => return true,
        Ok(_) => {
            if fs::remove_file(&log).is_err() {
                return false;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return false,
    }
    fs::create_dir(&log).is_ok() || log.is_dir()
}

/// Files Junglefox's session store restores a previous session from (clean-shutdown state in the profile
/// root, crash / upgrade / previous-session copies in `sessionstore-backups/`).
const JF_SESSION_RESTORE_FILES: &[&str] = &["sessionstore.jsonlz4", "sessionstore.js", "sessionstore.bak"];

/// round-3 T11: remove Junglefox's saved session before a launch (and after a stop). Despite the engine's
/// `browser.startup.page = 0` / `browser.sessionstore.resume_from_crash = false`, Junglefox 158 restores the
/// previous session's tabs from `sessionstore.jsonlz4` after every clean shutdown (measured: the last page
/// reloads from cache ~0.7 s after start, together with its SESSION cookies, which the engine purges from
/// `cookies.sqlite` precisely so they never survive a restart). That restore lands after the launch has
/// returned and silently replaces the start page / the first navigation an automation client sends (the
/// tests' `Kameleo.startPage` probe ended on the previous session's page). The engine wants a fresh session
/// (like Chroma, which never restores), so the saved session is deleted. Only regular files are removed;
/// a junction / symlink planted as `sessionstore-backups` is unlinked, never followed. Returns the number of
/// entries removed.
fn purge_junglefox_session_restore(browser_dir: &Path) -> usize {
    let mut removed = 0;
    for name in JF_SESSION_RESTORE_FILES {
        let p = browser_dir.join(name);
        if let Ok(md) = fs::symlink_metadata(&p) {
            if !md.is_dir() && fs::remove_file(&p).is_ok() {
                removed += 1;
            }
        }
    }
    let backups = browser_dir.join("sessionstore-backups");
    match fs::symlink_metadata(&backups) {
        Ok(md) if md.file_type().is_symlink() => {
            // A link: remove the link itself (a directory junction / symlink is removed with remove_dir).
            if fs::remove_dir(&backups).is_ok() || fs::remove_file(&backups).is_ok() {
                removed += 1;
            }
        }
        Ok(md) if md.is_dir() => {
            if let Ok(entries) = fs::read_dir(&backups) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    match fs::symlink_metadata(&p) {
                        Ok(m) if m.file_type().is_symlink() => {
                            if fs::remove_dir(&p).is_ok() || fs::remove_file(&p).is_ok() {
                                removed += 1;
                            }
                        }
                        Ok(m) if !m.is_dir() => {
                            if fs::remove_file(&p).is_ok() {
                                removed += 1;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(_) => {
            if fs::remove_file(&backups).is_ok() {
                removed += 1;
            }
        }
        Err(_) => {}
    }
    removed
}

impl RunningInstance {
    pub fn cdp_http_url(&self) -> String {
        if self.debug_transport == "pipe" || self.cdp_port == 0 {
            String::new()
        } else {
            format!("http://127.0.0.1:{}", self.cdp_port)
        }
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
    pub debug_transport: String,
    pub instance_gen: u64,
    pub kernel_path: String,
    pub started_at: f64,
    pub pid: Option<u32>,
    pub headless: bool,
    pub resolved_geo: Option<ProxyGeoInfo>,
    pub effective_webrtc: Value,
    pub effective_timezone: Option<String>,
    /// Non-fatal launch warnings recorded by the runtime (empty when everything was applied as configured).
    pub warnings: Vec<String>,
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
    if is_engine_owned_or_dangerous_chroma_flag(name) {
        return true;
    }
    matches!(
        name,
        "--user-agent"
            | "--gpu-launcher"
            | "--renderer-cmd-prefix"
            | "--utility-cmd-prefix"
            | "--zygote-cmd-prefix"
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
            | "--disable-kill-after-bad-ipc"
            | "--allow-file-access-from-files"
            | "--allow-universal-access-from-files"
            | "--allow-running-insecure-content"
            | "--allow-insecure-localhost"
            | "--unsafely-treat-insecure-origin-as-secure"
            | "--unsafely-disable-devtools-self-xss-warnings"
            | "--reduce-security-for-testing"
            | "--origin-trial-public-key"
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
            | "--load-component-extension"
            | "--load-apps"
            | "--pack-extension"
            | "--pack-extension-key"
            | "--disable-extensions-except"
            | "--disable-extensions-file-access-check"
            | "--enable-experimental-extension-apis"
            | "--silent-debugger-extension-api"
            | "--debug-packed-apps"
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
            | "--use-fake-ui-for-media-stream"
            | "--use-fake-device-for-media-stream"
            | "--allow-http-screen-capture"
            | "--auto-select-desktop-capture-source"
            | "--auto-select-tab-capture-source-by-title"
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
            | "--save-page-as-mhtml"
            | "--kiosk"
            | "--kiosk-printing"
            | "--enable-benchmarking"
            | "--enable-gpu-benchmarking"
            | "--test-type"
            | "--crash-dumps-dir"
            | "--disk-cache-dir"
            | "--media-cache-dir"
            | "--wait-for-debugger"
            | "--gpu-startup-dialog"
            | "--renderer-startup-dialog"
            | "--utility-startup-dialog"
            | "--auto-open-devtools-for-tabs"
            | "--enable-automation"
    )
}

/// Flag families that user / imported `browserSettings.arguments` must never carry (`name` is the lowercase
/// `--switch` without `=value`):
/// * engine-owned switches whose value the engine pins per profile (Chromium keeps the LAST duplicate, so a
///   user copy would silently override the spoofed DPR / window size / ANGLE backend / logging / WebRTC policy);
/// * switches that grant web content dangerous capabilities (Blink settings override = clipboard / local file
///   read, auto-granted camera + microphone, experimental web platform APIs);
/// * network / TLS fingerprint and routing overrides (SSL versions, cipher suites, QUIC, HTTP/2, proxy, host rules);
/// * DevTools / remote-debugging, process-type and launcher/command-prefix injection gadgets.
fn is_engine_owned_or_dangerous_chroma_flag(name: &str) -> bool {
    const EXACT: &[&str] = &[
        // Engine-owned fingerprint switches (values pinned in `build_opts_and_flags_with_webrtc`)
        "--window-size",
        "--force-device-scale-factor",
        "--device-scale-factor",
        "--high-dpi-support",
        "--start-maximized",
        "--start-fullscreen",
        "--headless",
        "--use-angle",
        "--use-gl",
        "--use-cmd-decoder",
        "--accept-lang",
        "--time-zone-for-testing",
        "--touch-events",
        // Web-content capability escalation
        "--blink-settings",
        "--auto-accept-camera-and-microphone-capture",
        "--auto-accept-this-tab-capture",
        "--auto-grant-captured-surface-control-prompt",
        "--enable-experimental-web-platform-features",
        "--enable-unsafe-webgpu",
        "--disable-webrtc-encryption",
        // Network / TLS fingerprint + routing
        "--cipher-suite-blacklist",
        "--cipher-suite-blocklist",
        "--disable-http2",
        "--unsafe-pac-url",
        "--winhttp-proxy-resolver",
        "--no-proxy-server",
        "--net-log-capture-mode",
        "--enable-net-benchmarking",
        // Process-type / IPC internals (would turn the browser into a child-process stub)
        "--type",
        "--field-trial-handle",
        "--service-sandbox-type",
        "--utility-sub-type",
        "--mojo-platform-channel-handle",
        "--metrics-shmem-handle",
        "--remote-debugging-targets",
    ];
    const PREFIXES: &[&str] = &[
        "--ssl-",
        "--tls-",
        "--tls13",
        "--quic-",
        "--proxy-",
        "--host-resolver-",
        "--host-rules",
        "--remote-debugging-",
        "--remote-allow-",
        "--webrtc-",
        "--force-webrtc-",
        "--enforce-webrtc-",
        "--trace-",
        "--enable-tracing",
        "--log-net-",
        "--user-data-",
        "--load-extension",
        "--disable-extensions-except",
        "--enable-blink-features",
        "--disable-blink-features",
        "--enable-features",
        "--disable-features",
        "--force-fieldtrial",
        "--unsafely-treat-insecure-origin",
        "--use-fake-ui-for-",
        "--use-fake-device-for-",
        "--use-file-for-fake-",
        "--auto-select-",
        "--allow-file-access",
        "--allow-universal-access",
        "--ignore-certificate-errors",
        "--disable-web-security",
        "--disable-site-isolation",
        "--js-flags",
        "--kpp",
    ];
    const SUFFIXES: &[&str] = &["-cmd-prefix", "-launcher", "-startup-dialog"];
    EXACT.contains(&name)
        || PREFIXES.iter().any(|p| name.starts_with(p))
        || SUFFIXES.iter().any(|s| name.ends_with(s))
}

/// Validate a local extension directory path (rejects UNC/SMB paths, device paths, flags, commas, and `..` traversal)
/// BEFORE touching the filesystem with `.exists()`.
fn is_safe_local_extension_path(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty()
        || s.starts_with('-')
        || s.contains(',')
        || s.chars().any(|c| c.is_control())
    {
        return false;
    }
    if !is_plain_local_absolute_path_str(s) {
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

/// Purely lexical check (NO filesystem access): accept only a plain drive-absolute Win32 path (`C:\dir\...`,
/// either slash). Rejects every NT / device / UNC spelling Win32 would route to the object manager or SMB:
/// `\\server\share`, `//server/share`, mixed `\/` / `/\`, `\\?\...`, `\\.\...`, `\??\...` (incl. `\??\UNC\...`),
/// `\GLOBAL??\...`, root-relative `\dir`, drive-relative `C:dir`, alternate data streams (`C:\a:b`) and
/// reserved DOS device names (`C:\x\NUL`, `COM1.txt`, `CONIN$`).
fn is_plain_local_absolute_path_str(s: &str) -> bool {
    #[cfg(windows)]
    {
        let norm = s.replace('/', "\\");
        let b = norm.as_bytes();
        if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
            return false;
        }
        let rest = &norm[3..];
        if rest.contains(':') || rest.contains('?') || rest.contains('*') || rest.contains('"') || rest.contains('<') || rest.contains('>') || rest.contains('|') {
            return false;
        }
        for comp in rest.split('\\').filter(|c| !c.is_empty()) {
            let stem = comp
                .split('.')
                .next()
                .unwrap_or("")
                .trim_end_matches(' ')
                .to_ascii_uppercase();
            let reserved = matches!(
                stem.as_str(),
                "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
            ) || ((stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.len() == 4
                && stem.as_bytes()[3].is_ascii_digit());
            if reserved {
                return false;
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        s.starts_with('/') && !s.starts_with("//")
    }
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

/// Same "usable proxy" rule `build_opts_and_flags_with_webrtc` applies (valid scheme, host, port, safe host).
fn profile_has_usable_proxy(px: &Value) -> bool {
    let raw = px
        .get("scheme")
        .and_then(Value::as_str)
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();
    let host = px.get("host").and_then(Value::as_str).unwrap_or("").trim();
    let port = px
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(0);
    is_valid_proxy_scheme(&raw) && raw != "none" && !host.is_empty() && port > 0 && is_safe_proxy_host(host)
}

/// The ONE authoritative timezone validator, used before ANY zone reaches `--kpp/opts` or Junglefox:
/// the canonical spelling from the bundled tzdata list (`store::canonical_iana_timezone`, the same list
/// profile create/update/import and `fingerprints/generate` validate against), matched case-insensitively,
/// or `None` for anything else (an unknown id makes Chroma report the impossible `Etc/Unknown`).
///
/// The host's `icu.dll` is deliberately NOT consulted: its tzdata is older than (and differs from) both
/// the bundled list and the kernels' own ICU (e.g. ICU 72.1 / tzdata 2022g rejected Asia/Urumqi and
/// America/Coyhaique, and accepted ICU-only ids such as `Factory` / `SystemV/EST5`), which made valid
/// zones fall back to the HOST timezone (a real-location leak) depending on the Windows build.
pub fn canonical_timezone_id(tz: &str) -> Option<&'static str> {
    let t = tz.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("Etc/Unknown") {
        return None;
    }
    crate::store::canonical_iana_timezone(t)
}

/// `true` when [`canonical_timezone_id`] knows `tz`.
pub fn is_known_timezone_id(tz: &str) -> bool {
    canonical_timezone_id(tz).is_some()
}

/// Host UI language (what a real, un-spoofed Chrome on this machine would use), e.g. `zh-CN`.
fn detect_host_ui_language() -> Option<String> {
    fn clean(tag: &str) -> Option<String> {
        let t = tag.trim().replace('_', "-");
        let t = t.split('.').next().unwrap_or("").to_string();
        if t.is_empty()
            || t.len() > 35
            || t.eq_ignore_ascii_case("C")
            || t.eq_ignore_ascii_case("POSIX")
            || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || !t.as_bytes()[0].is_ascii_alphabetic()
        {
            return None;
        }
        Some(t)
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetUserPreferredUILanguages(flags: u32, num: *mut u32, buf: *mut u16, len: *mut u32) -> i32;
            fn GetUserDefaultLocaleName(buf: *mut u16, len: i32) -> i32;
        }
        const MUI_LANGUAGE_NAME: u32 = 0x8;
        unsafe {
            let mut num: u32 = 0;
            let mut len: u32 = 0;
            if GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut num, std::ptr::null_mut(), &mut len) != 0
                && len > 1
                && len < 4096
            {
                let mut buf = vec![0u16; len as usize];
                if GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut num, buf.as_mut_ptr(), &mut len) != 0 {
                    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                    if let Some(t) = clean(&String::from_utf16_lossy(&buf[..end])) {
                        return Some(t);
                    }
                }
            }
            let mut buf = [0u16; 86];
            let n = GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32);
            if n > 1 {
                return clean(&String::from_utf16_lossy(&buf[..(n as usize - 1)]));
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        ["LC_ALL", "LC_MESSAGES", "LANG"]
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .find_map(|v| clean(&v))
    }
}

/// `spoofing.language == "automatic"` -> (language, languages, warning).
/// Fresh proxy GeoIP wins; with NO proxy the site sees the real IP, so follow the host UI language; with a
/// proxy whose GeoIP failed keep the stored fingerprint language and report a warning.
fn resolve_automatic_language(
    fp: &Value,
    resolved_geo: Option<&ProxyGeoInfo>,
    has_proxy: bool,
    host_language: impl FnOnce() -> Option<String>,
) -> (String, String, Option<String>) {
    if let Some(g) = resolved_geo.filter(|g| !g.language.trim().is_empty()) {
        let langs = if g.languages.trim().is_empty() {
            build_default_languages(&g.language)
        } else {
            g.languages.clone()
        };
        return (g.language.clone(), langs, None);
    }
    let stored = fp
        .get("language")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    if !has_proxy {
        if let Some(h) = host_language() {
            let langs = build_default_languages(&h);
            return (h, langs, None);
        }
        let l = stored.unwrap_or_else(|| "en-US".into());
        let langs = build_default_languages(&l);
        let w = format!("automatic language: host UI language unavailable, using stored language {l}");
        return (l, langs, Some(w));
    }
    let l = stored.unwrap_or_else(|| "en-US".into());
    let langs = build_default_languages(&l);
    let w = format!("automatic language: proxy GeoIP lookup failed, kept the stored language {l}");
    (l, langs, Some(w))
}

/// Effective `--kpp/opts.timezone` (None = no override, i.e. the host's real zone) plus an optional warning.
/// * `off` -> None.
/// * `automatic` -> fresh proxy GeoIP zone; without a proxy (direct = real IP) the host zone; with a proxy
///   whose GeoIP failed the stored profile/fingerprint zone (+warning). Never an invented America/New_York.
/// * `manual` -> the configured zone when it is a KNOWN IANA id; an invalid id is never passed to the browser
///   (it would surface as `Etc/Unknown`) and falls back to the automatic rule above (+warning).
fn resolve_effective_timezone(
    sp: &Value,
    fp: &Value,
    resolved_geo: Option<&ProxyGeoInfo>,
    has_proxy: bool,
) -> (Option<String>, Option<String>) {
    resolve_timezone_rule(sp, fp, resolved_geo.map(|g| g.timezone.as_str()), has_proxy)
}

/// The timezone rule shared by BOTH kernels ([`resolve_effective_timezone`] for Chroma,
/// [`jf_validated_timezone`] for Junglefox): same validator, same fallbacks, same launch warnings.
/// `geo_timezone` is the zone of a fresh proxy GeoIP answer (`None` = no answer / lookup failed).
fn resolve_timezone_rule(
    sp: &Value,
    fp: &Value,
    geo_timezone: Option<&str>,
    has_proxy: bool,
) -> (Option<String>, Option<String>) {
    let mode = sp
        .pointer("/timezone/mode")
        .and_then(Value::as_str)
        .unwrap_or("manual")
        .trim()
        .to_ascii_lowercase();
    if mode == "off" {
        return (None, None);
    }
    let sp_val = sp
        .pointer("/timezone/value")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let fp_val = fp
        .get("timezone")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let automatic = || -> (Option<String>, Option<String>) {
        if let Some(c) = geo_timezone.and_then(canonical_timezone_id) {
            return (Some(c.to_string()), None);
        }
        if !has_proxy {
            // Direct connection: the real IP is visible, so the host's real timezone is the consistent one.
            return (None, None);
        }
        let geo_note = match geo_timezone.map(str::trim).filter(|t| !t.is_empty()) {
            Some(bad) => format!("proxy GeoIP returned the unknown timezone {bad:?}"),
            None => "proxy GeoIP lookup failed".to_string(),
        };
        for cand in [sp_val, fp_val].into_iter().flatten() {
            if let Some(c) = canonical_timezone_id(cand) {
                return (
                    Some(c.to_string()),
                    Some(format!("automatic timezone: {geo_note}, kept the stored timezone {c}")),
                );
            }
        }
        (
            None,
            Some(format!(
                "automatic timezone: {geo_note} and no stored timezone; browser keeps the host timezone"
            )),
        )
    };
    if mode == "automatic" {
        return automatic();
    }
    match sp_val {
        Some(v) if is_known_timezone_id(v) => (canonical_timezone_id(v).map(String::from), None),
        Some(v) => {
            let (tz, inner) = automatic();
            let chosen = tz.clone().unwrap_or_else(|| "host timezone".into());
            let mut w = format!("manual timezone {v:?} is not a valid IANA zone and was ignored; using {chosen}");
            if let Some(i) = inner {
                w.push_str(" (");
                w.push_str(&i);
                w.push(')');
            }
            (tz, Some(w))
        }
        None => match fp_val {
            Some(f) if is_known_timezone_id(f) => (canonical_timezone_id(f).map(String::from), None),
            _ => automatic(),
        },
    }
}

/// Human-readable spoofing warnings for a Chroma launch (GeoIP failure fallbacks, ignored invalid manual
/// timezone, ...). Pure function of the profile + current GeoIP result so the launcher can attach them to the
/// start response / running status without changing `build_opts_and_flags*` signatures.
pub fn chroma_spoofing_warnings(prof: &Value, resolved_geo: Option<&ProxyGeoInfo>) -> Vec<String> {
    let sp = &prof["spoofing"];
    let fp = &prof["fingerprint"];
    let has_proxy = profile_has_usable_proxy(&prof["proxy"]);
    let mut out = Vec::new();
    let raw_sp_lang = sp.get("language").and_then(Value::as_str).unwrap_or("").trim();
    if raw_sp_lang.eq_ignore_ascii_case("automatic") {
        if let (_, _, Some(w)) = resolve_automatic_language(fp, resolved_geo, has_proxy, detect_host_ui_language) {
            out.push(w);
        }
    }
    if let (_, Some(w)) = resolve_effective_timezone(sp, fp, resolved_geo, has_proxy) {
        out.push(w);
    }
    let wr_mode = sp.pointer("/webrtc/mode").and_then(Value::as_str).unwrap_or("automatic");
    // Chroma uses any non-empty resolved exit IP (see `build_opts_and_flags*`).
    let exit_ip_resolved = resolved_geo.is_some_and(|g| !g.ip.trim().is_empty());
    if let Some(w) = automatic_webrtc_fail_closed_warning(wr_mode, has_proxy, exit_ip_resolved) {
        out.push(w);
    }
    if let Some(w) = unknown_audio_mode_warning(sp.get("audio")) {
        out.push(w);
    }
    if normalized_audio_mode(sp.get("audio")) == "block" {
        out.push(
            "audio block: Chroma cannot disable Web Audio; the audio fingerprint is protected with noise and audio output is muted instead"
                .into(),
        );
    }
    out
}

/// Launch warning when `automatic` WebRTC (any `spoofing.webrtc.mode` but off / block / manual) runs behind a
/// proxy whose exit IP could not be resolved (GeoIP lookup failed): the kernel then blocks WebRTC
/// (fail-closed). One condition and wording for Chroma ([`chroma_spoofing_warnings`]) and Junglefox
/// ([`jf_webrtc_fail_closed_warning`]).
fn automatic_webrtc_fail_closed_warning(wr_mode: &str, has_proxy: bool, exit_ip_resolved: bool) -> Option<String> {
    let automatic = !matches!(wr_mode.to_ascii_lowercase().as_str(), "off" | "block" | "manual");
    (has_proxy && automatic && !exit_ip_resolved)
        .then(|| "automatic WebRTC: proxy exit IP could not be resolved, WebRTC is blocked (fail-closed)".to_string())
}

/// `spoofing.audio` as one of `noise` / `off` / `block`: trimmed and case-insensitive; a missing value is
/// `noise` and any unknown value fails closed to `noise` (it used to silently turn the protection off).
pub fn normalized_audio_mode(v: Option<&Value>) -> &'static str {
    match v.and_then(Value::as_str).map(|a| a.trim().to_ascii_lowercase()).as_deref() {
        Some("off") => "off",
        Some("block") => "block",
        _ => "noise",
    }
}

/// Junglefox `audioNoise` for a [`normalized_audio_mode`] value: only an explicit `off` exposes the real
/// audio fingerprint (`block` merely mutes output there, so it keeps the noise like Chroma does).
fn jf_audio_noise_enabled(mode: &str) -> bool {
    mode != "off"
}

/// Launch warning for a present `spoofing.audio` value that is not noise/off/block (both kernels).
fn unknown_audio_mode_warning(v: Option<&Value>) -> Option<String> {
    if matches!(v, None | Some(Value::Null))
        || matches!(
            v.and_then(Value::as_str).map(|a| a.trim().to_ascii_lowercase()).as_deref(),
            Some("noise" | "off" | "block")
        )
    {
        return None;
    }
    Some(format!(
        "audio mode {} is not one of noise/off/block; the audio fingerprint is protected with noise",
        v.map(Value::to_string).unwrap_or_default()
    ))
}

/// Timezone id as handed to Chroma. Every UTC alias becomes `UTC`: Chroma reports a raw `GMT` override as
/// the impossible `Intl...timeZone === "+00:00"`, while a real Chrome on a UTC/GMT host reports `UTC`.
pub fn chroma_timezone_id(tz: &str) -> String {
    const UTC_ALIASES: &[&str] = &[
        "utc", "etc/utc", "gmt", "etc/gmt", "gmt0", "gmt+0", "gmt-0", "etc/gmt0", "etc/gmt+0", "etc/gmt-0",
        "greenwich", "etc/greenwich", "uct", "etc/uct", "universal", "etc/universal", "zulu", "etc/zulu",
    ];
    let t = tz.trim();
    if UTC_ALIASES.contains(&t.to_ascii_lowercase().as_str()) {
        "UTC".to_string()
    } else {
        t.to_string()
    }
}

/// `profileId` handed to the kernels (Chroma `--kpp` opts, Junglefox spoofing options).
///
/// Verified live on Chroma 158: the kernel derives its canvas noise from this value (two profiles with the
/// same fingerprint but different ids render different noise), and it ignores the WHOLE opts file unless the
/// value is GUID-shaped (an explicit id like `plainid` failed the kpp verification, fail-closed). So the
/// value is the persisted `canvasSeed` (kept across export/import, defaults to the profile id; core-misc#4)
/// when that is a GUID, else a deterministic GUID derived from it (SHA-256, RFC 4122 variant, version 5 bits).
/// Ordinary profiles (GUID id, no seed) keep `profileId == id`.
pub fn kernel_profile_id(prof: &Value, profile_id: &str) -> String {
    let seed = canvas_seed_for(prof, profile_id);
    if let Ok(u) = uuid::Uuid::parse_str(seed.trim()) {
        return u.hyphenated().to_string();
    }
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("kameleo-rs/kernel-profile-id/v1:{seed}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0F) | 0x50;
    b[8] = (b[8] & 0x3F) | 0x80;
    uuid::Uuid::from_bytes(b).hyphenated().to_string()
}

/// Launch warning when a pinned `browserSettings.kernelId` is not installed and another kernel was used
/// (UA / UA-CH are aligned to the kernel that actually runs).
fn kernel_pin_warning(res: &KernelResolution) -> Option<String> {
    if res.exact_pin_match {
        return None;
    }
    Some(format!(
        "pinned kernel {} is not installed; launched {} (version {}) instead and aligned the user agent to it",
        res.requested_kernel_id.as_deref().unwrap_or("?"),
        res.kernel_id,
        res.full_version.clone().unwrap_or_else(|| res.major.to_string())
    ))
}

/// True when the Chroma CLI built by `build_opts_and_flags*` force-disables non-proxied UDP for WebRTC
/// (recognizes the real `--webrtc-ip-handling-policy` switch and the legacy no-op spelling).
pub fn chroma_args_disable_non_proxied_udp(args: &[String]) -> bool {
    args.iter().any(|a| {
        a == "--webrtc-ip-handling-policy=disable_non_proxied_udp"
            || a == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"
    })
}

/// `navigator.hardwareConcurrency` a WebKit browser reports for a profile (fingerprint#8 / round-2 R9).
/// WebKit's `Navigator::hardwareConcurrency` only ever reports 4 (fewer than 8 logical cores) or 8, and every
/// iPhone has fewer than 8 cores, so an iPhone is always 4 whatever the stored / manual value says. iPad and
/// Mac follow the WebKit rule (M-series iPads / Macs report 8).
/// "iPhone" is decided by [`crate::fingerprint::is_iphone_fingerprint`] (platform, device name or an
/// `(iPhone;` UA), the classification the generator and store normalization use (round-2 O4 / round-3 T6):
/// an iPadOS profile with the desktop-class `Macintosh` UA (platform `MacIntel`) is an iPad, not an iPhone.
pub fn webkit_profile_hardware_concurrency(raw: u64, fp: &Value) -> u64 {
    u64::from(crate::fingerprint::webkit_hardware_concurrency_for_device(
        crate::fingerprint::is_iphone_fingerprint(fp),
        u32::try_from(raw).unwrap_or(u32::MAX),
    ))
}

/// navigator.deviceMemory bucket: Chrome reports a power of two; desktop Chrome 158 reports up to 32
/// (e.g. 32 on a 31.7 GB host), mobile stays capped at 8. Uses the generator's exact Chromium rounding
/// (nearest power of two, ties go down), so stored generator values pass through unchanged and a manual
/// value maps to the bucket real Chrome would report for that much RAM.
fn clamp_device_memory(raw: f64, is_mobile: bool) -> f64 {
    crate::fingerprint::approx_device_memory_gb(raw, if is_mobile { 8.0 } else { 32.0 })
}

/// ANGLE backend whose `WEBGL_debug_shaders.getTranslatedShaderSource` output matches the spoofed OS family:
/// the default Windows D3D11 backend emits HLSL (`// INITIAL HLSL BEGIN`), which no macOS / Linux / Android /
/// iOS browser can produce. `gl` -> desktop GLSL (`#version 4x0`), `gles` -> GLSL ES (Android/iOS GPUs).
/// Verified on Chroma 158: WebGL1/2 keep working and UNMASKED_VENDOR/RENDERER stay spoofed, but WebGPU
/// gets no adapter, so callers only use it when WebGPU is blocked or explicitly requested.
fn angle_backend_for_os(os_family: &str) -> Option<&'static str> {
    match os_family {
        "macos" | "mac" | "linux" | "chromeos" => Some("gl"),
        "android" | "ios" => Some("gles"),
        _ => None,
    }
}

/// Blink runtime features to switch off so Chromium-only APIs don't contradict the spoofed platform
/// (names verified against Chroma 158: each removes the corresponding interface/navigator property).
fn blink_features_to_disable(os_family: &str, is_webkit_mobile_or_safari: bool) -> Vec<&'static str> {
    if is_webkit_mobile_or_safari {
        // Safari / every iOS browser (WebKit): no WebHID, WebUSB, Web Serial, EyeDropper, local File System
        // Access pickers, Presentation API, WebXR, Compute Pressure or Chrome's Privacy Sandbox surface
        // (Topics, Protected Audience/FLEDGE, Fenced Frames + sharedStorage, Attribution Reporting).
        vec![
            "WebHID",
            "WebUSB",
            "Serial",
            "EyeDropperAPI",
            "FileSystemAccessLocal",
            "Presentation",
            "WebXR",
            "ComputePressure",
            "TopicsAPI",
            "Fledge",
            "AdInterestGroupAPI",
            "FencedFrames",
            "AttributionReporting",
            // Verified removable on Chroma 158 (each makes the interface undefined): Local Font Access
            // (`queryLocalFonts`), `navigator.getInstalledRelatedApps` and `launchQueue`.
            "FontAccess",
            "InstalledApp",
            "WebAppLaunchQueue",
            // Round 2, each verified on raw Chroma 158 to remove exactly its API and nothing Safari has:
            // documentPictureInPicture, document.hasPrivateToken, navigator.storageBuckets,
            // PeriodicSyncManager, BackgroundFetchManager, PaymentManager, FedCM (navigator.login +
            // IdentityCredential), CaptureController, CropTarget, RestrictionTarget, WebSocketStream,
            // FileSystemObserver, the built-in AI APIs (Translator, LanguageDetector, Summarizer,
            // LanguageModel), OTPCredential, window.viewport (segments) and navigator.install.
            // NOT listed: `FileSystem` (it also removes HTMLInputElement.webkitEntries, which Safari has).
            // Still not removable by flag in this kernel: navigator.ink / keyboard / virtualKeyboard /
            // scheduling / windowControlsOverlay / managed, IdleDetector, screen.isExtended, scheduler,
            // CloseWatcher, CSS.paintWorklet, LayoutShift / element / long-task timing, EditContext,
            // Observable, ImageCapture, MediaStreamTrackProcessor (kernel work).
            "DocumentPictureInPictureAPI",
            "PrivateStateTokens",
            "StorageBuckets",
            "PeriodicBackgroundSync",
            "BackgroundFetch",
            "PaymentApp",
            "FedCm",
            "CaptureController",
            "RegionCapture",
            "ElementCapture",
            "WebSocketStream",
            "FileSystemObserver",
            "TranslationAPI",
            "LanguageDetectionAPI",
            "AISummarizationAPI",
            "AIPromptAPI",
            "WebOTP",
            "ViewportSegments",
            "WebAppInstallation",
        ]
    } else if os_family == "android" {
        // Chrome for Android has no WebHID, Web Serial, EyeDropper or Local Font Access (WebUSB / Web
        // Bluetooth do exist there), and none of these desktop-only APIs (each verified removable on Chroma
        // 158): Document Picture-in-Picture, screen-capture CaptureController / CropTarget /
        // RestrictionTarget (no getDisplayMedia on Android), Compute Pressure, launchQueue and the built-in
        // AI APIs (Translator, LanguageDetector, Summarizer, LanguageModel are desktop-only).
        vec![
            "WebHID",
            "Serial",
            "EyeDropperAPI",
            "FontAccess",
            "DocumentPictureInPictureAPI",
            "CaptureController",
            "RegionCapture",
            "ElementCapture",
            "ComputePressure",
            "WebAppLaunchQueue",
            "TranslationAPI",
            "LanguageDetectionAPI",
            "AISummarizationAPI",
            "AIPromptAPI",
        ]
    } else {
        Vec::new()
    }
}

/// Replace the version after every `<prefix>` token of a UA string (`Chrome/158.0.1.2` -> `Chrome/<ver>`).
fn replace_ua_token_versions(ua: &str, tokens: &[(&str, &str)]) -> String {
    let mut out = ua.to_string();
    for (prefix, new_ver) in tokens {
        let mut rebuilt = String::with_capacity(out.len() + 16);
        let mut rest = out.as_str();
        while let Some(pos) = rest.find(prefix) {
            rebuilt.push_str(&rest[..pos + prefix.len()]);
            let after = &rest[pos + prefix.len()..];
            let tok_end = after
                .find(|c: char| !c.is_ascii_digit() && c != '.')
                .unwrap_or(after.len());
            if tok_end > 0 {
                rebuilt.push_str(new_ver);
                rest = &after[tok_end..];
            } else {
                rest = after;
            }
        }
        rebuilt.push_str(rest);
        out = rebuilt;
    }
    out
}

/// ALWAYS align `fingerprint.userAgent` to the Chromium kernel actually being launched: minor drift within a
/// major, a major upgrade/downgrade, a pinned `kernelId` of another major, or a pinned kernel that is missing
/// (the launcher then substitutes another installed kernel). Claiming a different version than the running
/// engine is detectable through feature probes and `Browser.getVersion`.
///
/// * `Chrome/` and `CriOS/` carry the Chromium build; `Edg/`, `EdgA/` and `EdgiOS/` carry the matching Edge
///   build (`edge_full_version_for`), and UA-CH `fullVersion` (uaFullVersion) is the product build
///   (runtime-chromium#5).
/// * Desktop / Android reduced UA strings use `<major>.0.0.0` for every product token (UA Reduction).
/// * iOS browsers are never reduced: `CriOS/` / `EdgiOS/` keep the full build in both strings (fingerprint#21).
fn align_chromium_user_agent(
    ua: &Value,
    os_family: &str,
    browser_product: &str,
    actual_major: u32,
    actual_full: &str,
) -> Value {
    let mut ua_obj = ua.clone();
    let is_ios = os_family == "ios";
    let product_full = if browser_product == "edge" {
        edge_full_version_for(actual_full)
    } else {
        actual_full.to_string()
    };
    let reduced_ver = format!("{actual_major}.0.0.0");
    let full_tokens: [(&str, &str); 5] = [
        ("Chrome/", actual_full),
        ("CriOS/", actual_full),
        ("Edg/", &product_full),
        ("EdgA/", &product_full),
        ("EdgiOS/", &product_full),
    ];
    let reduced_tokens: [(&str, &str); 5] = [
        ("Chrome/", &reduced_ver),
        ("CriOS/", &reduced_ver),
        ("Edg/", &reduced_ver),
        ("EdgA/", &reduced_ver),
        ("EdgiOS/", &reduced_ver),
    ];
    let mut changed = false;
    if let Some(full_s) = ua_obj.get("full").and_then(Value::as_str).map(String::from) {
        let new = replace_ua_token_versions(&full_s, &full_tokens);
        changed |= new != full_s;
        ua_obj["full"] = json!(new);
    }
    if let Some(red_s) = ua_obj.get("reduced").and_then(Value::as_str).map(String::from) {
        let new = if is_ios {
            replace_ua_token_versions(&red_s, &full_tokens)
        } else {
            replace_ua_token_versions(&red_s, &reduced_tokens)
        };
        changed |= new != red_s;
        ua_obj["reduced"] = json!(new);
    }
    if !is_ios {
        let cur_full = ua_obj
            .pointer("/metadata/fullVersion")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if changed || cur_full != product_full {
            let (b_short, b_full) = build_chromium_brand_lists(actual_major, actual_full, browser_product);
            if let Some(meta) = ua_obj.pointer_mut("/metadata").and_then(Value::as_object_mut) {
                meta.insert("fullVersion".into(), json!(product_full));
                meta.insert("brandVersionList".into(), b_short);
                meta.insert("brandFullVersionList".into(), b_full);
            }
        }
    }
    ua_obj
}

/// Outer window size (CSS px) Chroma reports for `--window-size=css` at device scale factor `dpr`: the
/// window is created with `ceil(css * dpr)` device pixels and reported back as `ceil(px / dpr)`.
fn chroma_reported_window_css(css: u64, dpr: f64) -> u64 {
    if !dpr.is_finite() || dpr <= 0.0 {
        return css;
    }
    let px = (css as f64 * dpr - 1e-6).ceil().max(0.0);
    (px / dpr - 1e-6).ceil().max(0.0) as u64
}

/// Largest `--window-size` component (CSS px) whose reported outer size stays within `avail` CSS px at
/// device scale factor `dpr` (fingerprint#20: `outerWidth/outerHeight` must never exceed
/// `availWidth/availHeight`, e.g. 1707 @ 1.5 -> 1706, 819 @ 1.25 -> 818, 1463 @ 1.75 -> 1462).
fn fit_window_css_size(avail: u64, dpr: f64) -> u64 {
    let mut c = avail;
    for _ in 0..8 {
        if c == 0 || chroma_reported_window_css(c, dpr) <= avail {
            return c;
        }
        c -= 1;
    }
    c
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

    // Direct connection (no usable proxy) == the site sees the REAL IP, so "automatic" geo-derived values
    // must follow the host (timezone/locale), never an invented America/New_York.
    let has_proxy_cfg = profile_has_usable_proxy(px);
    let raw_sp_lang = sp.get("language").and_then(Value::as_str).unwrap_or("").trim();
    let auto_lang: Option<(String, String, Option<String>)> = if raw_sp_lang.eq_ignore_ascii_case("automatic") {
        Some(resolve_automatic_language(fp, resolved_geo, has_proxy_cfg, detect_host_ui_language))
    } else {
        None
    };
    let raw_language: String = if let Some((ref l, _, _)) = auto_lang {
        l.clone()
    } else if !raw_sp_lang.is_empty() {
        raw_sp_lang.to_string()
    } else {
        fp.get("language")
            .and_then(Value::as_str)
            .unwrap_or("en-US")
            .to_string()
    };
    // One clean BCP 47 tag (also what `--lang` gets): `"es-419;q=1"` / `" de-DE "` -> `es-419` / `de-DE`.
    let language = primary_language_tag(&raw_language).unwrap_or_else(|| "en-US".to_string());
    let default_langs = build_default_languages(&language);
    let raw_languages: String = if let Some((_, ref ls, _)) = auto_lang {
        ls.clone()
    } else if !raw_sp_lang.is_empty() {
        // When an explicit manual language is configured, only keep `sp.languages` if non-empty
        // AND its leading language tag matches `language` EXACTLY (prevents stale `"en-US,en"`
        // from overriding `"en-GB"` or `"fr"`!).
        sp.get("languages")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .filter(|s| primary_language_tag(s).is_some_and(|first| first.eq_ignore_ascii_case(&language)))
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
    // `navigator.languages` is exactly this list (the kernel derives `Accept-Language` with its own q-weights
    // from it): never pass `;q=` weights, whitespace or duplicates through (`['es-419','es;q=0.9']` is a tell).
    let languages = chroma_navigator_languages(&raw_languages, &language);

    let (tz_val, tz_warning) = resolve_effective_timezone(sp, fp, resolved_geo, has_proxy_cfg);
    let tz_val = tz_val.map(|t| chroma_timezone_id(&t));
    for w in auto_lang
        .as_ref()
        .and_then(|(_, _, w)| w.as_ref())
        .into_iter()
        .chain(tz_warning.as_ref())
    {
        tracing::warn!("profile {}: {w}", prof["id"].as_str().unwrap_or(""));
    }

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
    // On iOS, ALL browsers (Safari, Chrome CriOS, Edge EdgiOS) run WebKit and lack Chromium-only APIs.
    let is_webkit_mobile_or_safari = is_safari || os_family == "ios";
    // Window Management (`getScreenDetails`) is desktop-only: never on Android or any WebKit browser.
    let has_screen_details = !is_webkit_mobile_or_safari
        && os_family != "android"
        && scr_fp
            .get("hasScreenDetails")
            .and_then(Value::as_bool)
            .unwrap_or(true)
        && !scr_off;

    let hw_val: Option<u64> = if sp.pointer("/hardwareConcurrency/mode").and_then(Value::as_str) == Some("off") {
        // `off` = the host's own value, but as the spoofed ENGINE would report it: WebKit can never expose
        // e.g. 24 cores, so a WebKit profile gets the host count through the WebKit rule instead.
        if is_webkit_mobile_or_safari {
            let host = std::thread::available_parallelism().map(|n| n.get() as u64).unwrap_or(8);
            Some(webkit_profile_hardware_concurrency(host, fp))
        } else {
            None
        }
    } else {
        let raw = sp
            .pointer("/hardwareConcurrency/value")
            .and_then(Value::as_u64)
            .or_else(|| fp.get("hardwareConcurrency").and_then(Value::as_u64))
            .unwrap_or(8);
        // WebKit (Safari, every iOS browser) only ever reports 4 or 8 (fingerprint#8), and an iPhone always 4:
        // clamp stored values of profiles created before the generator fix, imported profiles and manual values.
        Some(if is_webkit_mobile_or_safari {
            webkit_profile_hardware_concurrency(raw, fp)
        } else {
            raw
        })
    };
    let mem_val: Option<f64> = if is_webkit_mobile_or_safari
        || sp.pointer("/deviceMemory/mode").and_then(Value::as_str) == Some("off")
    {
        None
    } else {
        let raw = sp
            .pointer("/deviceMemory/value")
            .and_then(Value::as_f64)
            .or_else(|| fp.get("deviceMemory").and_then(Value::as_f64))
            .unwrap_or(8.0);
        // Power-of-two buckets like real Chrome: desktop up to 32, mobile capped at 8.
        Some(clamp_device_memory(
            raw,
            device_type == "mobile" || os_family == "android",
        ))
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
        // core-misc#4: seed from the persisted canvasSeed (kept across export/import) when present.
        Some(build_intelligent_canvas_dict(
            config.c_db_path.as_deref(),
            &canvas_seed_for(prof, prof["id"].as_str().unwrap_or("")),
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
    // UDP over SOCKS5 is only trusted through the local relay (which fails closed into a blackhole). A
    // direct Chroma -> upstream SOCKS5 connection would fall back to direct host UDP on any runtime UDP
    // failure (auth failure, REP!=0, domain BND, closed association), so it never counts as UDP-capable
    // and WebRTC then gets the blackhole sink / `disable_non_proxied_udp` (proxy#0).
    let can_use_socks5_udp = has_proxy
        && px_scheme == "socks5"
        && webrtc_socks5_udp_cfg
        && upstream_socks5_udp_ok
        && local_socks_port.is_some();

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
    // the FRESHLY resolved proxy exit IP; if GeoIP is unreachable, FAIL-CLOSED to "block" so real ISP IP never
    // leaks. A stored `publicIp` is ignored in automatic mode (it may belong to a previous proxy); without a
    // proxy the real IP is already visible over HTTP, so WebRTC is left un-spoofed to stay consistent.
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
            if has_proxy {
                match resolved_geo.map(|g| g.ip.trim()).filter(|ip| !ip.is_empty()) {
                    Some(ip) => json!(ip),
                    None => json!("block"),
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

    let has_px_auth = !px_user.is_empty() || !px_pass.is_empty();
    let mut proxy_auth = Value::Null;
    let mut socks5_proxy = Value::Null;
    if (px_scheme == "http" || px_scheme == "https") && has_px_auth && local_socks_port.is_none() {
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
            if has_px_auth {
                proxy_auth = json!({"username": px_user, "password": px_pass});
            }
        }
    }

    let audio_mode = normalized_audio_mode(sp.get("audio"));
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
    // Browser-aware inventory: Chrome = OS + Google voices, Edge = OS + Microsoft Online voices,
    // Safari / every iOS browser = Apple voices only (fingerprint#10).
    let voices = custom_voices
        .cloned()
        .unwrap_or_else(|| default_speech_voices_for(&os_family, &browser_product, &language));
    let nav_fp = fp.get("navigator");
    let battery_val = !is_webkit_mobile_or_safari
        && nav_fp.and_then(|n| n.get("hasGetBattery")).and_then(Value::as_bool).unwrap_or(true)
        && sp.get("battery").and_then(Value::as_bool).unwrap_or(true);
    let bluetooth_val = !is_webkit_mobile_or_safari
        && nav_fp.and_then(|n| n.get("bluetooth")).and_then(Value::as_str) != Some("no-api")
        && sp.get("bluetooth").and_then(Value::as_bool).unwrap_or(true);
    let net_info_val = !is_webkit_mobile_or_safari
        && nav_fp.and_then(|n| n.get("hasConnection")).and_then(Value::as_bool).unwrap_or(true)
        && sp.get("networkInformation").and_then(Value::as_bool).unwrap_or(true);
    let device_posture_val = !is_webkit_mobile_or_safari
        && nav_fp.and_then(|n| n.get("devicePosture")).and_then(Value::as_bool).unwrap_or(true)
        && sp.get("devicePosture").and_then(Value::as_bool).unwrap_or(true);

    // Dynamically align `userAgent.metadata` minor/major version & GREASE brand with the ACTUAL launched chrome.exe
    // manifest so profiles upgraded from Chroma 156 -> 158 (or minor `.48` vs `.36`) NEVER leak version drift!
    let mut ua_obj = fp.get("userAgent").cloned().unwrap_or(json!({}));
    let actual_chrome_ver = read_kernel_version_from_chrome_exe(chrome_exe);
    let actual_chrome_major = actual_chrome_ver.as_ref().map(|(m, _)| *m).unwrap_or(158);
    if !is_safari {
        if let Some((actual_major, ref actual_full)) = actual_chrome_ver {
            let aligned = align_chromium_user_agent(&ua_obj, &os_family, &browser_product, actual_major, actual_full);
            ua_obj = aligned;
        }
    } else if let Some(obj) = ua_obj.as_object_mut() {
        obj.insert("metadata".into(), Value::Null);
    }
    // WebKit UAs get the same launch-time normalization as Chromium ones (fingerprint#7): the iOS OS token
    // and Safari's `Version/` must be a combination a real device can send (old / imported profiles).
    if is_webkit_mobile_or_safari {
        if let Some(obj) = ua_obj.as_object_mut() {
            for field in ["full", "reduced"] {
                if let Some(s) = obj.get(field).and_then(Value::as_str) {
                    let fixed = crate::fingerprint::normalize_webkit_user_agent(s);
                    if fixed != s {
                        obj.insert(field.into(), json!(fixed));
                    }
                }
            }
        }
    }
    // Belt-and-suspenders: strip ASCII/Unicode control chars (CR/LF/NUL) from UA strings before writing `--kpp/opts`
    if let Some(obj) = ua_obj.as_object_mut() {
        for field in ["full", "reduced"] {
            if let Some(s) = obj.get(field).and_then(Value::as_str) {
                if s.chars().any(char::is_control) {
                    let clean: String = s.chars().filter(|c| !c.is_control()).collect();
                    obj.insert(field.into(), json!(clean));
                }
            }
        }
    }
    let has_ua_metadata = ua_obj.get("metadata").map(|v| !v.is_null()).unwrap_or(false);
    let ua_ch_val = !is_webkit_mobile_or_safari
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
        "profileId": kernel_profile_id(prof, prof["id"].as_str().unwrap_or("")),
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
        // Chroma 158 has no AudioContext "block" switch/opts key (only `audioNoise`) and no flag disables Web
        // Audio, so "block" protects the audio fingerprint exactly like "noise" (plus `--mute-audio` below).
        "audioNoise": audio_mode == "noise" || audio_mode == "block",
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
    // User / imported extra switches go FIRST: Chromium keeps the LAST value of a duplicated switch, so every
    // engine-owned switch emitted below wins even if some future switch slips past `is_blocked_extra_arg`.
    if let Some(extras) = bs.get("arguments").and_then(Value::as_array) {
        for extra in extras.iter().filter_map(Value::as_str) {
            if let Some(norm_arg) = normalize_extra_arg(extra) {
                args.push(norm_arg);
            }
        }
    }
    args.push(format!("--remote-debugging-port={cdp_port}"));
    args.push(format!("--user-data-dir={}", user_data_dir.to_string_lossy()));
    args.push(format!("--kpp={}", kpp_dir.to_string_lossy()));
    args.push(format!("--lang={language}"));
    if !scr_off {
        // Size the window from the AVAILABLE work area (screen minus taskbar/dock): a browser window is never
        // taller/wider than screen.availHeight/availWidth, so outerHeight > availHeight would be impossible.
        // Chroma rounds the window to whole device pixels and back (outer = ceil(ceil(css * dpr) / dpr)), so
        // at a fractional DPR the size is rounded DOWN until it fits (fingerprint#20), and the window is
        // pinned to the work-area origin (the default 10,10 offset pushed it past the available area).
        let avail_w = if s_aw > 0 { s_aw.min(s_w) } else { s_w };
        let avail_h = if s_ah > 0 { s_ah.min(s_h) } else { s_h };
        let win_w = fit_window_css_size(avail_w, dpr);
        let win_h = fit_window_css_size(avail_h, dpr);
        args.push(format!("--window-size={win_w},{win_h}"));
        args.push("--window-position=0,0".into());
        // Always pin `--force-device-scale-factor` (including `1`) so host 125%/150% DPI never leaks!
        args.push(format!("--force-device-scale-factor={}", format_dpr(dpr)));
    }
    let headless = bs.get("headless").and_then(Value::as_bool).unwrap_or(false);
    if headless {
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
    // `WEBGL_debug_shaders` output of the spoofed OS's shader-language family (GLSL / GLSL ES instead of the
    // Windows D3D11 backend's HLSL) needs a non-D3D11 ANGLE backend, but on Chroma 158 / Windows every
    // non-D3D11 backend makes `navigator.gpu.requestAdapter()` resolve to null (verified with
    // --enable-unsafe-webgpu, --use-webgpu-adapter, --enable-features=Vulkan, power preferences and
    // --disable-gpu-compositing), while the profile advertises `webGPUAdapterInfo` and real Chrome / Edge 158
    // on macOS, Android 12+ and iOS 26 return an adapter. A null adapter is far cheaper to detect than the
    // translated shader text (which the GL backend could not make right for macOS anyway: real Chrome there
    // emits Metal MSL), so the GL/GLES backend is only the DEFAULT when WebGPU is blocked for the profile.
    // `additionalOptions` `kameleo:matchShaderBackend=true` forces it (accepting the null adapter), `false`
    // disables it. Headless + a non-1 device scale factor loses every WebGL context on the GL/GLES backends
    // unless GPU compositing is off, so headless launches also get `--disable-gpu-compositing`.
    let match_shader_backend =
        get_additional_bool_option(bs, "kameleo:matchShaderBackend").unwrap_or(wgpu_block);
    if webgl_mode != "block" && match_shader_backend {
        if let Some(backend) = angle_backend_for_os(&os_family) {
            args.push(format!("--use-angle={backend}"));
            if headless {
                args.push("--disable-gpu-compositing".into());
            }
        }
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
    let disabled_blink = blink_features_to_disable(&os_family, is_webkit_mobile_or_safari);
    if !disabled_blink.is_empty() {
        args.push(format!("--disable-blink-features={}", disabled_blink.join(",")));
    }
    if chroma_touch_events_enabled(prof) {
        args.push("--touch-events=enabled".into());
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
    // NOTE: `--force-webrtc-ip-handling-policy` does not exist in Chroma 156/158 (no-op); the real switch is
    // `--webrtc-ip-handling-policy`, mapped by Chromium's CommandLinePrefStore onto `webrtc.ip_handling_policy`
    // (it outranks the Preferences file value the launcher also writes).
    if disable_non_proxied_udp {
        args.push("--webrtc-ip-handling-policy=disable_non_proxied_udp".into());
    }

    if let Some(exts) = bs.get("extensions").and_then(Value::as_array) {
        // Chromium overwrites duplicate `--load-extension=` flags with the last one;
        // multiple unpacked extensions MUST be passed as one comma-separated list!
        let mut valid_exts: Vec<String> = Vec::new();
        for ext in exts.iter().filter_map(Value::as_str) {
            let trimmed = ext.trim();
            if is_safe_local_extension_path(trimmed)
                && Path::new(trimmed).exists()
                && !valid_exts.iter().any(|e| e == trimmed)
            {
                valid_exts.push(trimmed.to_string());
            }
        }
        if !valid_exts.is_empty() {
            args.push(format!("--load-extension={}", valid_exts.join(",")));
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

#[cfg(test)]
mod rc_tests {
    use super::*;

    fn geo(ip: &str, tz: &str, lang: &str) -> ProxyGeoInfo {
        ProxyGeoInfo {
            ip: ip.into(),
            country: "Germany".into(),
            country_code: "DE".into(),
            region: String::new(),
            city: "Berlin".into(),
            timezone: tz.into(),
            latitude: 52.5,
            longitude: 13.4,
            isp: String::new(),
            language: lang.into(),
            languages: String::new(),
            latency_ms: 10.0,
        }
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("km_rc_{tag}_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn build(prof: &Value, geo: Option<&ProxyGeoInfo>) -> (Value, Vec<String>) {
        let tmp = scratch("opts");
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let exe = tmp.join("chrome.exe");
        let (opts, _, args) =
            build_opts_and_flags_with_webrtc(prof, &cfg, None, None, 9222, &exe, &tmp, &tmp, geo, false);
        let _ = fs::remove_dir_all(&tmp);
        (opts, args)
    }

    fn fp_for(os: &str, product: &str) -> Value {
        crate::fingerprint::generate_fingerprint(
            None,
            crate::fingerprint::GenerateFpParams {
                os_family: os.into(),
                browser_product: product.into(),
                ..Default::default()
            },
        )
    }

    fn idx(args: &[String], prefix: &str) -> usize {
        args.iter()
            .position(|a| a.starts_with(prefix))
            .unwrap_or_else(|| panic!("{prefix} missing from {args:?}"))
    }

    // runtime-chromium#1 / #2 / #9: dangerous + engine-owned switches are blocked in every spelling.
    #[test]
    fn rc_blocks_dangerous_and_engine_owned_flags() {
        for bad in [
            "--blink-settings=javaScriptCanAccessClipboard=true,DOMPasteAllowed=true",
            "--blink-settings=allowFileAccessFromFileURLs=true",
            "-Blink-Settings=x=y",
            "---blink-settings=x",
            "blink-settings=x",
            "--auto-accept-camera-and-microphone-capture",
            "--auto-accept-this-tab-capture",
            "--use-fake-ui-for-media-stream",
            "--use-fake-ui-for-fedcm",
            "--unsafely-treat-insecure-origin-as-secure=http://a",
            "--enable-blink-features=X",
            "--disable-blink-features=X",
            "--enable-experimental-web-platform-features",
            "--ssl-version-max=tls1.2",
            "--ssl-version-min=tls1.3",
            "--cipher-suite-blacklist=0x1301",
            "--cipher-suite-blocklist=0x1301",
            "--host-rules=MAP * 1.2.3.4",
            "--host-resolver-rules=MAP * 1.2.3.4",
            "--proxy-server=http://evil:1",
            "--proxy-pac-url=http://evil/pac",
            "--proxy-bypass-list=*",
            "--no-proxy-server",
            "--remote-debugging-port=9222",
            "--remote-debugging-address=0.0.0.0",
            "--remote-debugging-targets=x",
            "--user-data-dir=C:\\x",
            "--load-extension=C:\\x",
            "--disable-extensions-except=C:\\x",
            "--force-device-scale-factor=3",
            "--window-size=800,600",
            "--start-maximized",
            "--start-fullscreen",
            "--headless=old",
            "--use-angle=d3d11",
            "--use-gl=swiftshader",
            "--accept-lang=fr",
            "--time-zone-for-testing=Asia/Tokyo",
            "--touch-events=enabled",
            "--webrtc-ip-handling-policy=default",
            "--force-webrtc-ip-handling-policy=default",
            "--webrtc-event-logging=C:\\x",
            "--disable-webrtc-encryption",
            "--quic-version=h3-29",
            "--disable-http2",
            "--type=renderer",
            "--gpu-launcher=calc",
            "--renderer-cmd-prefix=calc",
            "--some-new-cmd-prefix=calc",
            "--trace-startup=*",
            "--js-flags=--allow-natives-syntax",
            "--kpp=C:\\x",
        ] {
            assert!(is_blocked_extra_arg(bad), "expected {bad} to be blocked");
            assert!(normalize_extra_arg(bad).is_none(), "normalize must drop {bad}");
        }
        for ok in [
            "--mute-audio",
            "--window-position=10,10",
            "--disable-gpu",
            "--force-dark-mode",
            "--disable-reading-from-canvas",
            "--no-pings",
        ] {
            assert!(!is_blocked_extra_arg(ok), "{ok} should stay allowed");
            assert!(normalize_extra_arg(ok).is_some());
        }
    }

    // runtime-chromium#9: user switches are emitted BEFORE every engine-owned switch.
    #[test]
    fn rc_user_args_precede_engine_flags() {
        let prof = json!({
            "id": "rc-order",
            "fingerprint": fp_for("windows", "chrome"),
            "spoofing": {"screen": {"mode": "automatic"}},
            "proxy": {"scheme": "http", "host": "127.0.0.1", "port": 8080},
            "browserSettings": {"headless": true, "arguments": [
                "--mute-audio", "--force-device-scale-factor=3", "--blink-settings=a=b", "--window-position=1,1"
            ]}
        });
        let (_, args) = build(&prof, None);
        let user = idx(&args, "--mute-audio").max(idx(&args, "--window-position="));
        for engine in [
            "--remote-debugging-port=",
            "--user-data-dir=",
            "--kpp=",
            "--lang=",
            "--window-size=",
            "--force-device-scale-factor=",
            "--headless=",
            "--proxy-server=",
            "--webrtc-ip-handling-policy=",
        ] {
            assert!(user < idx(&args, engine), "{engine} must come after user args: {args:?}");
        }
        assert_eq!(args.iter().filter(|a| a.starts_with("--force-device-scale-factor")).count(), 1);
        assert!(!args.iter().any(|a| a.starts_with("--blink-settings")));
    }

    // runtime-chromium#8: NT / device / UNC prefixes in every spelling are rejected lexically.
    #[test]
    fn rc_extension_path_rejects_nt_device_unc_prefixes() {
        for bad in [
            r"\??\UNC\attacker.example\share\ext",
            r"\??\C:\Windows",
            r"\\?\C:\ext",
            r"\\?\UNC\host\share",
            r"\\.\pipe\x",
            r"\\host\share\ext",
            "//host/share/ext",
            r"\/host/share/ext",
            r"/\host\share\ext",
            r"\GLOBAL??\C:\ext",
            r"\ext\root-relative",
            "C:ext",
            r"C:\ext:stream",
            r"C:\ext\NUL",
            r"C:\ext\com1.txt",
            r"C:\ext\CONIN$",
            r"C:\ok\..\escape",
            "relative\\ext",
            "-flag",
            r"C:\a,b",
        ] {
            #[cfg(windows)]
            assert!(!is_safe_local_extension_path(bad), "must reject {bad}");
            #[cfg(not(windows))]
            let _ = bad;
        }
        #[cfg(windows)]
        {
            assert!(is_safe_local_extension_path(r"C:\extensions\my_ext"));
            assert!(is_safe_local_extension_path("D:/ext/a"));
            assert!(is_safe_local_extension_path(r"C:\Users\x\com10\ext"));
        }
    }

    #[test]
    fn rc_kpp_dir_string_rules() {
        assert_eq!(sanitize_kpp_leaf(r"..\evil/x中"), "evilx");
        assert_eq!(sanitize_kpp_leaf("中文"), "profile");
        assert_eq!(sanitize_kpp_leaf("3e5cccb9-0001_a"), "3e5cccb9-0001_a");
        #[cfg(windows)]
        {
            assert!(is_usable_kpp_dir_str(r"C:\Users\a\kpp"));
            assert!(!is_usable_kpp_dir_str(r"\\?\C:\x"));
            assert!(!is_usable_kpp_dir_str(r"\\server\share\x"));
            assert!(!is_usable_kpp_dir_str(r"C:\中文\x"));
            assert!(!is_usable_kpp_dir_str(r"C:\a,b"));
            assert!(!is_usable_kpp_dir_str("kpp"));
            assert!(!is_usable_kpp_dir_str(r"C:\a:b"));
            let long = format!(r"C:\{}", "a".repeat(MAX_KPP_DIR_CHARS));
            assert!(!is_usable_kpp_dir_str(&long));
        }
    }

    // runtime-chromium#0: never hand Chroma a non-ASCII / over-long --kpp dir.
    #[test]
    fn rc_kpp_dir_checked_is_ascii_and_short() {
        let base = scratch("kpp");
        // ASCII + short: used as-is, nothing staged.
        let (d, staged) = resolve_ascii_kpp_dir_checked(&base, "p1").unwrap();
        assert!(staged.is_none());
        assert!(is_usable_kpp_dir(&d));
        // Non-ASCII profile dir -> usable ASCII dir that exists.
        let cn = base.join("中文目录_kpp");
        fs::create_dir_all(&cn).unwrap();
        let (d, staged) = resolve_ascii_kpp_dir_checked(&cn, "prof-nonascii").unwrap();
        assert!(d.to_string_lossy().is_ascii(), "{}", d.display());
        assert!(is_usable_kpp_dir(&d) && d.is_dir());
        let low = d.to_string_lossy().to_ascii_lowercase();
        assert!(!low.contains("\\users\\public\\") && !low.contains("\\programdata\\"));
        fs::write(d.join("opts"), b"x").unwrap();
        if let Some(s) = staged {
            remove_dir_all_retry(&s);
        }
        // Over-long ASCII profile dir (opts path would exceed MAX_PATH) -> relocated.
        let mut long = base.clone();
        while long.to_string_lossy().len() <= MAX_KPP_DIR_CHARS + 5 {
            long = long.join("abcdefghijklmnopqrstuvwxyz0123456789");
        }
        fs::create_dir_all(&long).unwrap();
        let (d, staged) = resolve_ascii_kpp_dir_checked(&long, "prof-long").unwrap();
        assert!(d.to_string_lossy().len() <= MAX_KPP_DIR_CHARS);
        assert_ne!(d, to_clean_absolute_dir(&long));
        if let Some(s) = staged {
            remove_dir_all_retry(&s);
        }
        // Legacy wrapper agrees with the checked resolver.
        let (d2, staged2) = resolve_ascii_kpp_dir(&cn, "prof-nonascii2");
        assert!(d2.to_string_lossy().is_ascii());
        if let Some(s) = staged2 {
            remove_dir_all_retry(&s);
        }
        remove_dir_all_retry(&base);
    }

    // runtime-chromium#0 (b): the %SystemDrive% fallback is owner-only and refuses hijacked directories.
    #[cfg(windows)]
    #[test]
    fn rc_system_drive_kpp_fallback_is_private() {
        let leaf = format!("rc-test-{}", uuid::Uuid::new_v4().simple());
        let d = secure_system_drive_kpp_dir(&leaf).expect("secure fallback must be creatable");
        let s = d.to_string_lossy().to_string();
        assert!(is_usable_kpp_dir(&d), "{s}");
        assert!(s.contains("KameleoKpp-"), "{s}");
        assert!(kpp_acl::verify_private_dir(&d).is_ok());
        assert!(kpp_acl::verify_private_dir(d.parent().unwrap()).is_ok());
        // Re-resolving reuses the verified directory.
        assert_eq!(secure_system_drive_kpp_dir(&leaf).unwrap(), d);
        remove_dir_all_retry(&d);

        let base = scratch("acl");
        // A plain file is not a directory.
        let f = base.join("file");
        fs::write(&f, b"x").unwrap();
        assert!(kpp_acl::verify_private_dir(&f).is_err());
        // A junction (reparse point) is refused even when its target is ours.
        let target = base.join("target");
        assert!(kpp_acl::create_private_dir(&target).unwrap());
        assert!(!kpp_acl::create_private_dir(&target).unwrap(), "second create reports AlreadyExists");
        let j = base.join("junction");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&j)
            .arg(&target)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if made {
            assert!(kpp_acl::verify_private_dir(&j).is_err(), "junctions must be refused");
            let _ = fs::remove_dir(&j);
        }
        // A directory owned by another account is refused (needs SeRestorePrivilege to set up; skipped otherwise).
        let foreign = base.join("foreign");
        fs::create_dir_all(&foreign).unwrap();
        let owned = std::process::Command::new("icacls")
            .arg(&foreign)
            .args(["/setowner", "*S-1-5-20"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if owned {
            assert!(kpp_acl::verify_private_dir(&foreign).is_err(), "foreign-owned dir must be refused");
        }
        remove_dir_all_retry(&base);
    }

    #[test]
    fn rc_suppress_kernel_debug_log() {
        let k = scratch("kernel");
        let exe = k.join("chrome.exe");
        // Not a Chroma kernel dir -> untouched.
        fs::write(k.join("debug.log"), b"old").unwrap();
        assert!(!suppress_chroma_kernel_debug_log(&exe));
        assert!(k.join("debug.log").is_file());
        // Kernel dir: existing log (with profile ids) removed and replaced by a directory, idempotent.
        fs::write(k.join("chrome.dll"), b"").unwrap();
        assert!(suppress_chroma_kernel_debug_log(&exe));
        assert!(k.join("debug.log").is_dir());
        assert!(suppress_chroma_kernel_debug_log(&exe));
        remove_dir_all_retry(&k);
    }

    // runtime-chromium#10 + fingerprint#13: timezone resolution never invents America/New_York and never
    // forwards an unknown zone.
    #[test]
    fn rc_timezone_resolution() {
        let fp = json!({"timezone": "Asia/Tokyo"});
        let fp_none = json!({});
        let g = geo("198.51.100.77", "Europe/Paris", "fr-FR");
        let tz = |sp: Value, fp: &Value, geo: Option<&ProxyGeoInfo>, proxy: bool| {
            resolve_effective_timezone(&sp, fp, geo, proxy)
        };
        assert!(is_known_timezone_id("Europe/Berlin"));
        assert!(!is_known_timezone_id("Mars/Phobos"));
        assert!(!is_known_timezone_id("Etc/Unknown"));
        assert!(!is_known_timezone_id(""));
        assert!(!is_known_timezone_id("America/Atlantis"));
        assert!(is_known_timezone_id("Japan"), "legacy IANA links stay valid");
        assert!(is_known_timezone_id("America/Argentina/Buenos_Aires"));
        // manual
        assert_eq!(tz(json!({"timezone": {"mode": "manual", "value": "Europe/Berlin"}}), &fp, None, true).0.as_deref(), Some("Europe/Berlin"));
        let (v, w) = tz(json!({"timezone": {"mode": "manual", "value": "Mars/Phobos"}}), &fp, None, false);
        assert_eq!(v, None, "invalid manual + direct connection -> host zone");
        assert!(w.unwrap().contains("Mars/Phobos"));
        let (v, w) = tz(json!({"timezone": {"mode": "manual", "value": "Mars/Phobos"}}), &fp, None, true);
        assert_eq!(v.as_deref(), Some("Asia/Tokyo"));
        assert!(w.is_some());
        let (v, _) = tz(json!({"timezone": {"mode": "manual", "value": "Mars/Phobos"}}), &fp, Some(&g), true);
        assert_eq!(v.as_deref(), Some("Europe/Paris"));
        assert_eq!(tz(json!({"timezone": {"mode": "manual", "value": ""}}), &fp, None, true).0.as_deref(), Some("Asia/Tokyo"));
        assert_eq!(tz(json!({"timezone": {"mode": "manual", "value": ""}}), &fp_none, None, false).0, None);
        // automatic
        let auto = json!({"timezone": {"mode": "automatic", "value": "America/New_York"}});
        assert_eq!(tz(auto.clone(), &fp, None, false), (None, None), "direct connection keeps the host zone");
        assert_eq!(tz(auto.clone(), &fp, Some(&g), true).0.as_deref(), Some("Europe/Paris"));
        let (v, w) = tz(auto, &fp, None, true);
        assert_eq!(v.as_deref(), Some("America/New_York"), "stored value kept when GeoIP fails");
        assert!(w.unwrap().contains("GeoIP"));
        let (v, w) = tz(json!({"timezone": {"mode": "automatic"}}), &fp_none, None, true);
        assert_eq!(v, None);
        assert!(w.is_some());
        let bad_geo = geo("198.51.100.77", "Mars/Phobos", "fr-FR");
        assert_eq!(tz(json!({"timezone": {"mode": "automatic"}}), &fp, Some(&bad_geo), true).0.as_deref(), Some("Asia/Tokyo"));
        assert_eq!(tz(json!({"timezone": {"mode": "off", "value": "Europe/Berlin"}}), &fp, Some(&g), true), (None, None));
        // Wired into opts.
        let prof = json!({"id": "tz", "fingerprint": fp_for("windows", "chrome"),
            "spoofing": {"timezone": {"mode": "manual", "value": "Mars/Phobos"}}, "proxy": {}, "browserSettings": {}});
        let (opts, _) = build(&prof, None);
        assert!(opts["timezone"].is_null());
    }

    // fingerprint#13 (language half)
    #[test]
    fn rc_automatic_language_resolution() {
        let fp = json!({"language": "en-US"});
        let g = geo("198.51.100.77", "Europe/Paris", "fr-FR");
        let (l, ls, w) = resolve_automatic_language(&fp, Some(&g), true, || Some("de-DE".into()));
        assert_eq!((l.as_str(), ls.as_str(), w), ("fr-FR", "fr-FR,fr", None));
        let (l, ls, w) = resolve_automatic_language(&fp, None, false, || Some("de-DE".into()));
        assert_eq!((l.as_str(), ls.as_str(), w), ("de-DE", "de-DE,de", None));
        let (l, _, w) = resolve_automatic_language(&fp, None, false, || None);
        assert_eq!(l, "en-US");
        assert!(w.is_some());
        let (l, _, w) = resolve_automatic_language(&fp, None, true, || Some("de-DE".into()));
        assert_eq!(l, "en-US", "proxy + failed GeoIP keeps the stored language, never the host one");
        assert!(w.unwrap().contains("GeoIP"));
    }

    // ui#1 (backend half): automatic WebRTC never reuses a stale stored publicIp.
    #[test]
    fn rc_automatic_webrtc_prefers_fresh_geo_ip() {
        let mut prof = json!({"id": "wr", "fingerprint": fp_for("windows", "chrome"),
            "spoofing": {"webrtc": {"mode": "automatic", "publicIp": "203.0.113.10"}},
            "proxy": {"scheme": "http", "host": "127.0.0.1", "port": 8080}, "browserSettings": {}});
        let g = geo("198.51.100.77", "Europe/Berlin", "de-DE");
        assert_eq!(build(&prof, Some(&g)).0["webRtc"], "198.51.100.77");
        let (opts, args) = build(&prof, None);
        assert_eq!(opts["webRtc"], "block");
        assert!(chroma_args_disable_non_proxied_udp(&args));
        assert!(args.contains(&"--webrtc-ip-handling-policy=disable_non_proxied_udp".to_string()));
        let empty_ip = geo("", "Europe/Berlin", "de-DE");
        assert_eq!(build(&prof, Some(&empty_ip)).0["webRtc"], "block");
        let warn = chroma_spoofing_warnings(&prof, None);
        assert!(warn.iter().any(|w| w.contains("WebRTC")), "{warn:?}");
        // Manual mode keeps the explicit IP.
        prof["spoofing"]["webrtc"]["mode"] = json!("manual");
        assert_eq!(build(&prof, None).0["webRtc"], "203.0.113.10");
        // No proxy: automatic leaves WebRTC un-spoofed (real IP is already visible over HTTP).
        prof["spoofing"]["webrtc"]["mode"] = json!("automatic");
        prof["proxy"] = json!({});
        assert!(build(&prof, None).0["webRtc"].is_null());
    }

    // fingerprint#18
    #[test]
    fn rc_device_memory_buckets() {
        // Same rounding as the generator (Chromium ApproximatedDeviceMemory: nearest power of two, ties down).
        assert_eq!(clamp_device_memory(32.0, false), 32.0);
        assert_eq!(clamp_device_memory(31.0, false), 32.0);
        assert_eq!(clamp_device_memory(24.0, false), 16.0);
        assert_eq!(clamp_device_memory(64.0, false), 32.0);
        assert_eq!(clamp_device_memory(16.0, false), 16.0);
        assert_eq!(clamp_device_memory(12.0, false), 8.0);
        assert_eq!(clamp_device_memory(13.0, false), 16.0);
        assert_eq!(clamp_device_memory(6.0, false), 4.0);
        assert_eq!(clamp_device_memory(0.5, false), 0.5);
        assert_eq!(clamp_device_memory(0.1, false), 0.25);
        assert_eq!(clamp_device_memory(f64::NAN, false), 8.0);
        assert_eq!(clamp_device_memory(12.0, true), 8.0);
        assert_eq!(clamp_device_memory(16.0, true), 8.0);
        for v in [0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0] {
            assert_eq!(clamp_device_memory(v, false), v, "generator buckets pass through unchanged");
        }
        let prof = json!({"id": "mem", "fingerprint": fp_for("windows", "chrome"),
            "spoofing": {"deviceMemory": {"mode": "manual", "value": 32}}, "proxy": {}, "browserSettings": {}});
        assert_eq!(build(&prof, None).0["deviceMemory"], 32.0);
    }

    // fingerprint#20
    #[test]
    fn rc_window_size_uses_available_area() {
        let mut fp = fp_for("windows", "chrome");
        fp["screen"] = json!({"width": 2560, "height": 1440, "availWidth": 2560, "availHeight": 1392,
            "colorDepth": 24, "devicePixelRatio": 1.0});
        let prof = json!({"id": "ws", "fingerprint": fp, "spoofing": {}, "proxy": {}, "browserSettings": {}});
        let (_, args) = build(&prof, None);
        assert!(args.contains(&"--window-size=2560,1392".to_string()), "{args:?}");
        assert!(args.contains(&"--window-position=0,0".to_string()), "{args:?}");
    }

    // runtime-chromium#4
    #[test]
    fn rc_audio_block_is_protected() {
        let mut prof = json!({"id": "au", "fingerprint": fp_for("windows", "chrome"),
            "spoofing": {"audio": "block"}, "proxy": {}, "browserSettings": {}});
        let (opts, args) = build(&prof, None);
        assert_eq!(opts["audioNoise"], true);
        assert!(args.contains(&"--mute-audio".to_string()));
        prof["spoofing"]["audio"] = json!("off");
        assert_eq!(build(&prof, None).0["audioNoise"], false);
    }

    // fingerprint#2 / #6 / #19
    #[test]
    fn rc_platform_specific_gpu_backend_and_blink_features() {
        let mk = |os: &str, product: &str, headless: bool| {
            json!({"id": "gx", "fingerprint": fp_for(os, product), "spoofing": {}, "proxy": {},
                "browserSettings": {"headless": headless}})
        };
        let (_, win) = build(&mk("windows", "chrome", true), None);
        assert!(!win.iter().any(|a| a.starts_with("--use-angle") || a.starts_with("--disable-blink-features")));
        assert!(!win.contains(&"--disable-gpu-compositing".to_string()));

        // WebGPU must keep its adapter (the GL/GLES backends null it on Chroma 158), so the shader backend
        // is opt-in unless WebGPU is blocked.
        let with_opt = |mut prof: Value, v: bool| {
            prof["browserSettings"]["additionalOptions"] = json!({"kameleo:matchShaderBackend": v});
            prof
        };
        let wgpu_blocked = |mut prof: Value| {
            prof["spoofing"]["webgpu"] = json!({"block": true});
            prof
        };
        for (os, product) in [("macos", "chrome"), ("linux", "chrome"), ("android", "chrome"), ("ios", "safari")] {
            let (_, a) = build(&mk(os, product, true), None);
            assert!(!a.iter().any(|x| x.starts_with("--use-angle")), "{os}: default keeps the WebGPU adapter: {a:?}");
            assert!(!a.contains(&"--disable-gpu-compositing".to_string()));
        }
        let (_, mac) = build(&with_opt(mk("macos", "chrome", false), true), None);
        assert!(mac.contains(&"--use-angle=gl".to_string()));
        assert!(!mac.contains(&"--disable-gpu-compositing".to_string()), "headed keeps GPU compositing");
        let (_, mac_hl) = build(&with_opt(mk("macos", "chrome", true), true), None);
        assert!(mac_hl.contains(&"--use-angle=gl".to_string()));
        assert!(mac_hl.contains(&"--disable-gpu-compositing".to_string()));
        let (_, mac_blocked) = build(&wgpu_blocked(mk("macos", "chrome", true)), None);
        assert!(mac_blocked.contains(&"--use-angle=gl".to_string()), "no adapter expected -> shader backend: {mac_blocked:?}");
        let (_, lin) = build(&wgpu_blocked(mk("linux", "chrome", true)), None);
        assert!(lin.contains(&"--use-angle=gl".to_string()));

        let (_, android) = build(&mk("android", "chrome", true), None);
        let (_, android_gles) = build(&with_opt(mk("android", "chrome", true), true), None);
        assert!(android_gles.contains(&"--use-angle=gles".to_string()));
        assert!(
            android.contains(
                &"--disable-blink-features=WebHID,Serial,EyeDropperAPI,FontAccess,DocumentPictureInPictureAPI,\
                  CaptureController,RegionCapture,ElementCapture,ComputePressure,WebAppLaunchQueue,TranslationAPI,\
                  LanguageDetectionAPI,AISummarizationAPI,AIPromptAPI"
                    .to_string()
            ),
            "{android:?}"
        );
        assert!(!android.iter().any(|a| a.contains("TopicsAPI")), "Chrome for Android keeps the Chrome-only APIs");
        let df = android.iter().find(|a| a.starts_with("--disable-features=")).expect("disable-features");
        assert!(df.contains("KameleoScreenDetails"), "Android never exposes getScreenDetails: {df}");

        for (os, product) in [("ios", "safari"), ("macos", "safari"), ("ios", "chrome")] {
            let (_, a) = build(&mk(os, product, true), None);
            let bf = a.iter().find(|x| x.starts_with("--disable-blink-features=")).expect("blink features");
            for f in [
                "WebHID",
                "WebUSB",
                "Serial",
                "EyeDropperAPI",
                "FileSystemAccessLocal",
                "Presentation",
                "WebXR",
                "ComputePressure",
                "TopicsAPI",
                "Fledge",
                "FencedFrames",
                "AttributionReporting",
                "FontAccess",
                "InstalledApp",
                "WebAppLaunchQueue",
                "DocumentPictureInPictureAPI",
                "PrivateStateTokens",
                "StorageBuckets",
                "PeriodicBackgroundSync",
                "BackgroundFetch",
                "PaymentApp",
                "FedCm",
                "CaptureController",
                "RegionCapture",
                "ElementCapture",
                "WebSocketStream",
                "FileSystemObserver",
                "TranslationAPI",
                "LanguageDetectionAPI",
                "AISummarizationAPI",
                "AIPromptAPI",
                "WebOTP",
                "ViewportSegments",
                "WebAppInstallation",
            ] {
                let items: Vec<&str> = bf.trim_start_matches("--disable-blink-features=").split(',').collect();
                assert!(items.contains(&f), "{os}/{product}: {f} missing from {bf}");
            }
            // `FileSystem` would also remove HTMLInputElement.webkitEntries, which Safari has.
            assert!(!bf.trim_start_matches("--disable-blink-features=").split(',').any(|x| x == "FileSystem"), "{bf}");
        }
        // Desktop Chrome keeps every Chromium API.
        let (_, win_chrome) = build(&mk("windows", "chrome", true), None);
        assert!(!win_chrome.iter().any(|a| a.starts_with("--disable-blink-features")), "{win_chrome:?}");
        let (_, ios) = build(&with_opt(mk("ios", "safari", true), true), None);
        assert!(ios.contains(&"--use-angle=gles".to_string()));

        // Opt-out and WebGL block keep Chroma's default backend (even when WebGPU is blocked).
        let opt_out = with_opt(wgpu_blocked(mk("macos", "chrome", true)), false);
        assert!(!build(&opt_out, None).1.iter().any(|a| a.starts_with("--use-angle")));
        let mut blocked = with_opt(mk("macos", "chrome", true), true);
        blocked["spoofing"]["webgl"] = json!("block");
        assert!(!build(&blocked, None).1.iter().any(|a| a.starts_with("--use-angle")));
    }

    // runtime-chromium#3 / fingerprint#12: UA always follows the launched kernel, pinned or not.
    #[test]
    fn rc_ua_aligned_to_actual_kernel_even_when_pinned() {
        let k = scratch("k156");
        fs::write(k.join("156.0.8078.36.manifest"), b"").unwrap();
        let exe = k.join("chrome.exe");
        let fp = fp_for("windows", "chrome");
        let cfg = EngineConfig::discover(Some(k.clone()), Some(k.join("data")), None, None);
        for pinned in [true, false] {
            let mut prof = json!({"id": "ua", "fingerprint": fp.clone(), "spoofing": {}, "proxy": {},
                "browserSettings": {}});
            if pinned {
                prof["browserSettings"]["kernelId"] = json!("chroma-158-win-x64-missing");
            }
            prof["fingerprint"]["userAgent"]["metadata"]["fullVersion"] = json!("158.0.8127.37");
            let (opts, _, _) =
                build_opts_and_flags_with_webrtc(&prof, &cfg, None, None, 9222, &exe, &k, &k, None, false);
            let ua = &opts["userAgent"];
            assert_eq!(ua["metadata"]["fullVersion"], "156.0.8078.36", "pinned={pinned}");
            assert!(ua["reduced"].as_str().unwrap().contains("Chrome/156.0.0.0"), "pinned={pinned}");
            let full_list = ua["metadata"]["brandFullVersionList"].to_string();
            assert!(full_list.contains("156.0.8078.36") && !full_list.contains("158."), "{full_list}");
        }
        remove_dir_all_retry(&k);
    }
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
            | "browserconsole"
            | "console"
            | "attach-console"
            | "safe-mode"
            | "reset-profile"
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
        || low.starts_with("network.file.")
        || low.starts_with("network.jar.")
        || low.starts_with("network.ftp.")
        || low.starts_with("network.captive-portal-service.")
        || low.starts_with("kameleo.")
        || low.starts_with("media.peerconnection.")
        || low.starts_with("media.navigator.permission.")
        || low.starts_with("media.navigator.streams.")
        || low.starts_with("media.gmp-")
        || low.starts_with("geo.")
        || low.starts_with("browser.download.")
        || low.starts_with("browser.startup.")
        || low.starts_with("browser.bookmarks.")
        || low.starts_with("browser.places.")
        || low.starts_with("browser.helperapps.")
        || low.starts_with("browser.shell.")
        || low.starts_with("browser.chrome.")
        || low.starts_with("signon.")
        || low.starts_with("xpinstall.")
        || low.starts_with("extensions.")
        || low.starts_with("devtools.")
        || low.starts_with("capability.policy.")
        || low.starts_with("marionette.")
        || low.starts_with("remote.")
        || low.starts_with("security.")
        || low.starts_with("permissions.default.")
        || low.starts_with("general.config.")
        // Engine-owned fingerprint identity prefs (always derived from the profile fingerprint)
        || low.starts_with("general.useragent.override")
        || low.starts_with("general.appversion.override")
        || low.starts_with("general.oscpu.override")
        || low.starts_with("general.platform.override")
        || low.starts_with("general.buildid.override")
        || low == "intl.accept_languages"
        || low == "layout.css.devpixelsperpx"
        || low.starts_with("media.webspeech.")
        // resistFingerprinting / fingerprintingProtection / baselineFingerprintingProtection (incl. `.overrides`,
        // `.granularOverrides`, `.pbmode`, `.letterboxing`) replace the spoofed identity with Firefox's own
        // uniform values (UTC zone, Windows appVersion, letterboxed window), re-opening fingerprint#4 and the
        // timezone spoofing. The engine always writes their values (`JF_ENGINE_FINGERPRINTING_PREFS`).
        || low.starts_with("privacy.resistfingerprinting")
        || low.starts_with("privacy.fingerprintingprotection")
        || low.starts_with("privacy.baselinefingerprintingprotection")
        // The ETP category / its feature lists: `browser.contentblocking.category = "strict"` makes
        // ContentBlockingPrefs switch `privacy.fingerprintingProtection` ON at startup (feature `fpp`).
        || low == "browser.contentblocking.category"
        || low.starts_with("browser.contentblocking.features.")
}

/// Fingerprinting-protection prefs the engine owns on Junglefox, written after any custom prefs on EVERY launch:
/// Firefox persists user.js values into prefs.js, so a value left by an earlier run (when the custom pref was
/// still allowed) or by an about:config toggle would otherwise survive. Values are the Junglefox 158 stock
/// defaults (verified: a user.js value equal to the default is not persisted), except that RFP and FPP stay
/// off. `browser.contentblocking.category = "custom"` keeps a persisted ETP "strict" choice from re-enabling
/// FPP at startup (Firefox re-matches the category to "standard" itself when the prefs are standard).
const JF_ENGINE_FINGERPRINTING_PREFS: &[(&str, JfPrefValue)] = &[
    ("privacy.resistFingerprinting", JfPrefValue::Bool(false)),
    ("privacy.resistFingerprinting.pbmode", JfPrefValue::Bool(false)),
    ("privacy.resistFingerprinting.letterboxing", JfPrefValue::Bool(false)),
    ("privacy.fingerprintingProtection", JfPrefValue::Bool(false)),
    ("privacy.fingerprintingProtection.pbmode", JfPrefValue::Bool(true)),
    ("privacy.fingerprintingProtection.overrides", JfPrefValue::Str("")),
    ("privacy.fingerprintingProtection.granularOverrides", JfPrefValue::Str("")),
    ("privacy.baselineFingerprintingProtection", JfPrefValue::Bool(true)),
    ("privacy.baselineFingerprintingProtection.overrides", JfPrefValue::Str("")),
    ("privacy.baselineFingerprintingProtection.granularOverrides", JfPrefValue::Str("")),
    ("browser.contentblocking.category", JfPrefValue::Str("custom")),
];

#[derive(Clone, Copy)]
enum JfPrefValue {
    Bool(bool),
    Str(&'static str),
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
        ("security.fileuri.strict_origin_policy", "true"),
        ("toolkit.networkmanager.disable", "true"),
        ("toolkit.telemetry.prompted", "2"),
        ("toolkit.telemetry.enabled", "false"),
        ("toolkit.telemetry.rejected", "true"),
        ("xpinstall.signatures.required", "true"),
        ("xpinstall.whitelist.required", "true"),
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

    // Authoritative engine security & spoofing prefs (re-asserted after custom_prefs)
    push_ff_pref(&mut out, "security.fileuri.strict_origin_policy", &json!(true));
    push_ff_pref(&mut out, "xpinstall.signatures.required", &json!(true));
    push_ff_pref(&mut out, "xpinstall.whitelist.required", &json!(true));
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
    // Junglefox has no voice-spoofing option (no `kameleo.opts.*` voice pref in xul.dll), so the
    // Web Speech synth would expose the HOST's SAPI voices (e.g. Microsoft Huihui/Kangkang - Chinese),
    // leaking host OS + region. Fail closed: disable the synth API entirely.
    push_ff_pref(&mut out, "media.webspeech.synth.enabled", &json!(false));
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

/// RFC 5646 (BCP 47) `langtag` well-formedness, checked syntactically (no registry lookup): a primary
/// language subtag of 2-3 letters (optionally followed by up to three 3-letter extlang subtags) or 5-8
/// letters, then an optional script (4 letters), an optional region (2 letters or 3 digits), variants
/// (5-8 alphanumerics, or a digit plus 3 alphanumerics), extensions (a singleton plus 2-8 alphanumerics)
/// and a private-use part (`x` plus 1-8 alphanumerics). Junk such as `x`, `123`, `*`, `e1`, a bare
/// private-use tag (`x-foo`) or a grandfathered `i-` tag is not a language a browser lists (round-3 T5).
pub fn is_well_formed_language_tag(tag: &str) -> bool {
    let parts: Vec<&str> = tag.split('-').collect();
    if parts
        .iter()
        .any(|p| p.is_empty() || p.len() > 8 || !p.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return false;
    }
    let alpha = |s: &str| s.bytes().all(|b| b.is_ascii_alphabetic());
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let lang = parts[0];
    if !alpha(lang) || !(matches!(lang.len(), 2 | 3) || (5..=8).contains(&lang.len())) {
        return false;
    }
    let mut i = 1;
    if lang.len() <= 3 {
        let mut extlangs = 0;
        while i < parts.len() && extlangs < 3 && parts[i].len() == 3 && alpha(parts[i]) {
            i += 1;
            extlangs += 1;
        }
    }
    if i < parts.len() && parts[i].len() == 4 && alpha(parts[i]) {
        i += 1; // script
    }
    if i < parts.len() && ((parts[i].len() == 2 && alpha(parts[i])) || (parts[i].len() == 3 && digits(parts[i]))) {
        i += 1; // region
    }
    while i < parts.len()
        && ((5..=8).contains(&parts[i].len()) || (parts[i].len() == 4 && parts[i].as_bytes()[0].is_ascii_digit()))
    {
        i += 1; // variants
    }
    while i < parts.len() && parts[i].len() == 1 && !parts[i].eq_ignore_ascii_case("x") {
        i += 1; // extension singleton
        let first = i;
        while i < parts.len() && parts[i].len() >= 2 {
            i += 1;
        }
        if i == first {
            return false;
        }
    }
    if i < parts.len() && parts[i].eq_ignore_ascii_case("x") {
        i += 1; // private use
        if i == parts.len() {
            return false;
        }
        i = parts.len();
    }
    i == parts.len()
}

/// Normalize a comma-separated language list (`"en-US, en;q=0.9,,fr"` -> `"en-US,en,fr"`):
/// trims tokens, strips any `;q=`/parameters, drops empties, tags that are not well-formed BCP 47
/// ([`is_well_formed_language_tag`]) and case-insensitive duplicates.
pub fn normalize_language_list(languages: &str) -> String {
    let mut seen: Vec<String> = Vec::new();
    let mut out: Vec<String> = Vec::new();
    for raw in languages.split(',') {
        let tag = raw.split(';').next().unwrap_or("").trim().replace('_', "-");
        if tag.is_empty() || tag.len() > 35 || !is_well_formed_language_tag(&tag) {
            continue;
        }
        let low = tag.to_ascii_lowercase();
        if seen.contains(&low) {
            continue;
        }
        seen.push(low);
        out.push(tag);
    }
    out.join(",")
}

/// First valid tag of a (possibly q-weighted) language value: `"es-419;q=1"` -> `es-419`.
pub fn primary_language_tag(raw: &str) -> Option<String> {
    normalize_language_list(raw)
        .split(',')
        .next()
        .filter(|t| !t.is_empty())
        .map(String::from)
}

/// The exact `navigator.languages` list handed to a kernel: weights / parameters / whitespace stripped,
/// invalid tags and case-insensitive duplicates dropped, never empty, and always starting with `language`
/// (`navigator.language === navigator.languages[0]` in every real browser).
pub fn chroma_navigator_languages(raw_languages: &str, language: &str) -> String {
    let mut list = normalize_language_list(raw_languages);
    if list.is_empty() {
        list = normalize_language_list(&build_default_languages(language));
    }
    match primary_language_tag(language) {
        Some(first) if !list.split(',').next().is_some_and(|t| t.eq_ignore_ascii_case(&first)) => {
            normalize_language_list(&format!("{first},{list}"))
        }
        _ => list,
    }
}

/// Firefox's canonical casing of a language tag inside `Accept-Language`
/// (`rust_prepare_accept_languages` / `canonicalize_language_tag`): lower-case everything,
/// upper-case 2-letter region subtags, title-case 4-letter script subtags, stop at singletons.
fn firefox_canonical_language_tag(tag: &str) -> String {
    let low = tag.replace('_', "-").to_ascii_lowercase();
    let mut parts: Vec<String> = Vec::new();
    let mut after_singleton = false;
    for (i, sub) in low.split('-').enumerate() {
        if i == 0 || after_singleton {
            parts.push(sub.to_string());
            continue;
        }
        if sub.len() == 1 {
            after_singleton = true;
            parts.push(sub.to_string());
        } else if sub.len() == 2 {
            parts.push(sub.to_ascii_uppercase());
        } else if sub.len() == 4 {
            let mut c = sub.chars();
            let first = c.next().map(|f| f.to_ascii_uppercase().to_string()).unwrap_or_default();
            parts.push(format!("{first}{}", c.as_str()));
        } else {
            parts.push(sub.to_string());
        }
    }
    parts.join("-")
}

/// Build the exact `Accept-Language` value real Firefox derives from `intl.accept_languages`
/// (port of `rust_prepare_accept_languages`): q-values are spread evenly over the list,
/// e.g. `"en-US,en"` -> `"en-US,en;q=0.5"`,
/// `"zh-CN,zh,zh-TW,zh-HK,en-US,en"` -> `"zh-CN,zh;q=0.8,zh-TW;q=0.7,zh-HK;q=0.5,en-US;q=0.3,en;q=0.2"`.
pub fn firefox_accept_language_header(languages: &str) -> String {
    let norm = normalize_language_list(languages);
    let tokens: Vec<&str> = norm.split(',').filter(|t| !t.is_empty()).collect();
    let n = tokens.len();
    let mut out = String::new();
    for (count_n, tok) in tokens.iter().enumerate() {
        if count_n != 0 {
            out.push(',');
        }
        out.push_str(&firefox_canonical_language_tag(tok));
        let q = 1.0f32 - count_n as f32 / n as f32;
        let u: u32 = ((q + 0.005) * 100.0) as u32;
        if u < 100 {
            if n < 10 || u % 10 == 0 {
                out.push_str(&format!(";q=0.{}", (u + 5) / 10));
            } else {
                out.push_str(&format!(";q=0.{u:02}"));
            }
        }
    }
    out
}

/// Native Firefox `navigator.appVersion` / `oscpu` / `platform` values for an OS family.
pub fn junglefox_os_identity(os_family: &str) -> (&'static str, &'static str, &'static str) {
    match os_family.to_ascii_lowercase().as_str() {
        "macos" | "mac" | "macintosh" | "osx" => ("5.0 (Macintosh)", "Intel Mac OS X 10.15", "MacIntel"),
        "linux" => ("5.0 (X11)", "Linux x86_64", "Linux x86_64"),
        "android" => ("5.0 (Android 10)", "Linux armv81", "Linux armv81"),
        _ => ("5.0 (Windows)", "Windows NT 10.0; Win64; x64", "Win32"),
    }
}

/// `layout.css.devPixelsPerPx` string value for a fingerprint device pixel ratio
/// (`None` for non-finite / out-of-range values so the host DPR is never replaced by garbage).
fn format_dev_pixels_per_px(dpr: f64) -> Option<String> {
    if !dpr.is_finite() || !(0.25..=8.0).contains(&dpr) {
        return None;
    }
    let mut s = format!("{dpr:.4}");
    while s.ends_with('0') && !s.ends_with(".0") {
        s.pop();
    }
    Some(s)
}

/// Engine-owned fingerprint identity prefs appended to Junglefox `user.js` AFTER any custom prefs,
/// so page AND worker contexts report one consistent identity:
/// `general.useragent/appversion/oscpu/platform.override`, `intl.accept_languages`
/// (Firefox then natively emits the q-weighted `Accept-Language`), and `layout.css.devPixelsPerPx`.
fn build_junglefox_fingerprint_prefs(
    os_family: &str,
    user_agent: &str,
    platform: &str,
    os_cpu: &str,
    languages: &str,
    device_pixel_ratio: Option<f64>,
) -> String {
    let mut out = String::with_capacity(1024);
    let (app_version, def_oscpu, def_platform) = junglefox_os_identity(os_family);
    let clean = |s: &str| -> String { s.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string() };
    let ua = clean(user_agent);
    if !ua.is_empty() {
        push_ff_pref(&mut out, "general.useragent.override", &json!(ua));
    }
    push_ff_pref(&mut out, "general.appversion.override", &json!(app_version));
    let cpu = clean(os_cpu);
    push_ff_pref(
        &mut out,
        "general.oscpu.override",
        &json!(if cpu.is_empty() { def_oscpu.to_string() } else { cpu }),
    );
    let plat = clean(platform);
    push_ff_pref(
        &mut out,
        "general.platform.override",
        &json!(if plat.is_empty() { def_platform.to_string() } else { plat }),
    );
    let langs = normalize_language_list(languages);
    if !langs.is_empty() {
        push_ff_pref(&mut out, "intl.accept_languages", &json!(langs));
    }
    // ALWAYS written: Firefox persists user.js values into prefs.js, so omitting the pref (screen spoofing
    // turned off, invalid DPR, opt-out) would keep the previous run's spoofed DPR forever. "-1.0" is
    // Firefox's own default ("use the system DPI").
    let px = device_pixel_ratio.and_then(format_dev_pixels_per_px).unwrap_or_else(|| "-1.0".to_string());
    push_ff_pref(&mut out, "layout.css.devPixelsPerPx", &json!(px));
    // RFP / FPP / baseline FPP are engine-owned and ALWAYS written, for the same reason (values persisted in
    // prefs.js by earlier runs or about:config must not survive; the custom-pref keys are blocked).
    for (k, v) in JF_ENGINE_FINGERPRINTING_PREFS {
        let val = match v {
            JfPrefValue::Bool(b) => json!(b),
            JfPrefValue::Str(s) => json!(s),
        };
        push_ff_pref(&mut out, k, &val);
    }
    out
}

/// Device-pixel size of the headless Firefox virtual screen for a spoofed screen: the AVAILABLE area times
/// the emulated DPR, rounded down so `outerWidth/outerHeight` never exceed `availWidth/availHeight`.
/// `None` when screen spoofing is off (the host defaults then apply).
fn jf_headless_screen_px(fp: &Value, sp: &Value, dpr: Option<f64>) -> Option<(u64, u64)> {
    let scr_sp = &sp["screen"];
    let scr_fp = &fp["screen"];
    let mode = scr_sp.get("mode").and_then(Value::as_str).unwrap_or("automatic").to_ascii_lowercase();
    if mode == "off" {
        return None;
    }
    // Same resolution as the `Kameleo.setSpoofingOptions` screen (manual: width / height fall back to the
    // fingerprint, the available area only to the manual values).
    let u = |v: &Value, key: &str| v.get(key).and_then(Value::as_u64);
    let (w, h, aw, ah) = if mode == "manual" {
        let w = u(scr_sp, "width").or_else(|| u(scr_fp, "width")).unwrap_or(1920);
        let h = u(scr_sp, "height").or_else(|| u(scr_fp, "height")).unwrap_or(1080);
        (w, h, u(scr_sp, "availWidth"), u(scr_sp, "availHeight"))
    } else {
        let w = u(scr_fp, "width").unwrap_or(1920);
        let h = u(scr_fp, "height").unwrap_or(1080);
        (w, h, u(scr_fp, "availWidth"), u(scr_fp, "availHeight"))
    };
    let aw = aw.filter(|v| *v > 0).unwrap_or(w).min(w);
    let ah = ah.filter(|v| *v > 0).unwrap_or(h.saturating_sub(40).max(400)).min(h);
    let d = dpr.filter(|d| d.is_finite() && (0.25..=8.0).contains(d)).unwrap_or(1.0);
    let px = |css: u64| -> u64 { ((css as f64) * d + 1e-6).floor().clamp(100.0, 16384.0) as u64 };
    Some((px(aw), px(ah)))
}

/// Junglefox effective WebRTC public-IP option (`"block"`, an IP literal, or `Null` = no override).
/// `automatic` NEVER trusts a stored `publicIp` (it may belong to a previous proxy): with a proxy it
/// uses the freshly resolved exit IP or fails closed to `"block"`; without a proxy the real exit is
/// the host itself, so no override is applied.
fn jf_effective_webrtc(
    mode: &str,
    stored_ip: &str,
    is_socks_transport: bool,
    has_proxy: bool,
    resolved_ip: Option<&str>,
) -> Value {
    let stored_ip = stored_ip.trim();
    match mode.to_ascii_lowercase().as_str() {
        "block" => json!("block"),
        "off" => Value::Null,
        "manual" => {
            if is_socks_transport {
                json!("block")
            } else if !stored_ip.is_empty() {
                json!(stored_ip)
            } else if has_proxy {
                json!("block")
            } else {
                Value::Null
            }
        }
        _ => {
            if is_socks_transport {
                json!("block")
            } else if has_proxy {
                match resolved_ip.map(str::trim).filter(|ip| ip.parse::<std::net::IpAddr>().is_ok()) {
                    Some(ip) => json!(ip),
                    None => json!("block"),
                }
            } else {
                Value::Null
            }
        }
    }
}

/// Junglefox launch warning for `automatic` WebRTC behind a proxy whose exit IP could not be resolved, where
/// [`jf_effective_webrtc`] fails closed to `block`: Chroma's condition and wording
/// ([`automatic_webrtc_fail_closed_warning`]). Junglefox only uses a resolved IP that parses as an address.
fn jf_webrtc_fail_closed_warning(wr_mode: &str, has_proxy: bool, resolved_ip: Option<&str>) -> Option<String> {
    let exit_ip_resolved = resolved_ip.is_some_and(|ip| ip.trim().parse::<std::net::IpAddr>().is_ok());
    automatic_webrtc_fail_closed_warning(wr_mode, has_proxy, exit_ip_resolved)
}

/// Junglefox timezone (runtime-chromium#10 for Junglefox): exactly Chroma's rule and warnings
/// ([`resolve_timezone_rule`], the single bundled-tzdata validator [`canonical_timezone_id`] shared with
/// the store): a zone outside the list is never handed to Firefox. An invalid manual / stored zone falls
/// back to the automatic rule (fresh GeoIP zone; with a proxy whose GeoIP failed or answered a zone that
/// is not on the list, the valid stored zone; host zone without a proxy), and every such fallback is
/// reported as a launch warning (round-3 T1: an unknown GeoIP zone used to keep the stored zone silently).
/// The returned id is canonical and UTC aliases become `UTC` (what Firefox itself reports for a GMT/UTC host).
fn jf_validated_timezone(
    sp: &Value,
    fp: &Value,
    has_proxy: bool,
    resolved_tz: Option<&str>,
) -> (Option<String>, Option<String>) {
    let (tz, warning) = resolve_timezone_rule(sp, fp, resolved_tz, has_proxy);
    (tz.map(|t| chroma_timezone_id(&t)), warning)
}

/// Junglefox launch warning for `spoofing.language == "automatic"` behind a proxy whose GeoIP gave no
/// language (same condition and wording as Chroma's [`resolve_automatic_language`]).
fn jf_automatic_language_warning(
    lang_is_auto: bool,
    has_proxy: bool,
    geo_language: Option<&str>,
    language: &str,
) -> Option<String> {
    if !lang_is_auto || !has_proxy || geo_language.is_some_and(|l| !l.trim().is_empty()) {
        return None;
    }
    Some(format!("automatic language: proxy GeoIP lookup failed, kept the stored language {language}"))
}

/// Junglefox effective `(language, languages)` pair.
/// `automatic`: fresh GeoIP -> proxy exit locale; no proxy -> host locale; proxy with failed GeoIP ->
/// stored fingerprint language (never silently switched to another region).
fn jf_effective_language(
    sp: &Value,
    fp: &Value,
    has_proxy: bool,
    resolved: Option<(&str, &str)>,
    host_locale: Option<&str>,
) -> (String, String) {
    let sp_lang = sp.get("language").and_then(Value::as_str).unwrap_or("").trim();
    let fp_lang = fp.get("language").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
    let stored_pair = |language: String| -> (String, String) {
        let list = fp
            .get("languages")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .filter(|s| s.split(',').next().unwrap_or("").trim().eq_ignore_ascii_case(&language))
            .map(String::from)
            .unwrap_or_else(|| build_default_languages(&language));
        (language, list)
    };
    if sp_lang.eq_ignore_ascii_case("automatic") {
        if let Some((lang, langs)) = resolved.filter(|(l, _)| !l.trim().is_empty()) {
            let lang = lang.trim().to_string();
            let list = if normalize_language_list(langs).is_empty() {
                build_default_languages(&lang)
            } else {
                langs.to_string()
            };
            return (lang, list);
        }
        if !has_proxy {
            if let Some(hl) = host_locale.map(str::trim).filter(|s| !s.is_empty()) {
                return (hl.to_string(), build_default_languages(hl));
            }
        }
        return stored_pair(fp_lang.unwrap_or("en-US").to_string());
    }
    let language = if !sp_lang.is_empty() {
        sp_lang.to_string()
    } else {
        fp_lang.unwrap_or("en-US").to_string()
    };
    let default_langs = build_default_languages(&language);
    let languages = if !sp_lang.is_empty() {
        // Chroma parity: only keep `spoofing.languages` if its leading tag matches manual `language`
        sp.get("languages")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .filter(|s| s.split(',').next().unwrap_or("").trim().eq_ignore_ascii_case(&language))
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
    (language, languages)
}

/// Validate a BCP-47-ish locale name (`zh-CN`, `sr-Latn-RS`); rejects Windows pseudo/custom names.
fn sanitize_locale_tag(raw: &str) -> Option<String> {
    let tag = raw.trim().replace('_', "-");
    let tag = tag.split(['.', '@']).next().unwrap_or("").to_string();
    let primary = tag.split('-').next().unwrap_or("");
    if tag.len() < 2
        || tag.len() > 35
        || !(2..=3).contains(&primary.len())
        || !primary.bytes().all(|b| b.is_ascii_alphabetic())
        || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        || tag.split('-').any(str::is_empty)
        || tag.eq_ignore_ascii_case("c")
    {
        return None;
    }
    Some(firefox_canonical_language_tag(&tag))
}

/// Host user locale (e.g. `zh-CN`) used for `language: automatic` when no proxy is configured.
#[cfg(windows)]
fn jf_host_locale() -> Option<String> {
    extern "system" {
        fn GetUserDefaultLocaleName(name: *mut u16, len: i32) -> i32;
    }
    let mut buf = [0u16; 85]; // LOCALE_NAME_MAX_LENGTH
    let n = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
    if n <= 1 || n as usize > buf.len() {
        return None;
    }
    let s = String::from_utf16(&buf[..n as usize - 1]).ok()?;
    sanitize_locale_tag(&s)
}

#[cfg(not(windows))]
fn jf_host_locale() -> Option<String> {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .find_map(|v| sanitize_locale_tag(&v))
}

/// Parse Junglefox's own announcement of the Juggler endpoint it bound (`-juggler 0`):
/// `Juggler listening on ws://127.0.0.1:<port>/<token>` (stdout) or the `DevTools listening on ...`
/// echo (stderr). Only accepted when it carries OUR per-launch secret token.
fn parse_juggler_announced_port(line: &str, token: &str) -> Option<u16> {
    if token.len() < 36 {
        return None;
    }
    const MARKERS: [&str; 2] = [
        "Juggler listening on ws://127.0.0.1:",
        "DevTools listening on ws://127.0.0.1:",
    ];
    let line = line.trim();
    for marker in MARKERS {
        let Some(rest) = line.strip_prefix(marker) else {
            continue;
        };
        let Some((port_s, tail)) = rest.split_once('/') else {
            continue;
        };
        if port_s.is_empty() || port_s.len() > 5 || !port_s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(port) = port_s.parse::<u16>() else {
            continue;
        };
        if port != 0 && tail == token {
            return Some(port);
        }
    }
    None
}

const JF_MAX_SCAN_LINE: usize = 2048;

/// Drain one Junglefox stdio pipe for the whole process lifetime (so Firefox never blocks on a full
/// pipe) and report the first Juggler endpoint announcement carrying our token.
async fn jf_scan_juggler_output<R>(mut rd: R, token: String, tx: tokio::sync::mpsc::Sender<u16>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut tx = Some(tx);
    let mut buf = vec![0u8; 8192];
    let mut line: Vec<u8> = Vec::with_capacity(256);
    loop {
        let n = match rd.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if tx.is_none() {
            continue;
        }
        for &b in &buf[..n] {
            if b == b'\n' {
                if let Some(port) = parse_juggler_announced_port(&String::from_utf8_lossy(&line), &token) {
                    if let Some(t) = tx.take() {
                        let _ = t.try_send(port);
                    }
                    line = Vec::new();
                    break;
                }
                line.clear();
            } else if line.len() < JF_MAX_SCAN_LINE {
                line.push(b);
            }
        }
    }
}

/// TCP listeners reachable through `127.0.0.1:<port>` (IPv4 `127.0.0.1`/`0.0.0.0`, IPv6 `::`/
/// `::ffff:127.0.0.1`/`::ffff:0.0.0.0`) as `(is_ipv4_entry, owning_pid)`, via `GetExtendedTcpTable`.
#[cfg(windows)]
fn jf_loopback_listeners(port: u16) -> std::io::Result<Vec<(bool, u32)>> {
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            table: *mut std::ffi::c_void,
            size: *mut u32,
            order: i32,
            af: u32,
            class: i32,
            reserved: u32,
        ) -> u32;
    }
    const TCP_TABLE_OWNER_PID_LISTENER: i32 = 3;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    let mut out = Vec::new();
    // (address family, sizeof(MIB_TCPROW_OWNER_PID) / sizeof(MIB_TCP6ROW_OWNER_PID))
    for (af, row) in [(2u32, 24usize), (23u32, 56usize)] {
        let mut buf: Vec<u32> = vec![0u32; 1024];
        let mut size: u32 = (buf.len() * 4) as u32;
        let mut ok = false;
        for _ in 0..8 {
            let ret = unsafe {
                GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, af, TCP_TABLE_OWNER_PID_LISTENER, 0)
            };
            if ret == 0 {
                ok = true;
                break;
            }
            if ret != ERROR_INSUFFICIENT_BUFFER {
                return Err(std::io::Error::from_raw_os_error(ret as i32));
            }
            buf = vec![0u32; (size as usize).div_ceil(4) + 1024];
            size = (buf.len() * 4) as u32;
        }
        if !ok {
            return Err(std::io::Error::other("GetExtendedTcpTable: table kept growing"));
        }
        let bytes: &[u8] = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len() * 4) };
        let rd_u32 = |off: usize| -> u32 {
            u32::from_ne_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
        };
        let entries = rd_u32(0) as usize;
        for i in 0..entries {
            let base = 4 + i * row;
            if base + row > bytes.len() {
                break;
            }
            if af == 2 {
                // dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort, dwOwningPid
                let addr = &bytes[base + 4..base + 8];
                let lport = u16::from_be_bytes([bytes[base + 8], bytes[base + 9]]);
                if lport == port && (addr == [127, 0, 0, 1] || addr == [0, 0, 0, 0]) {
                    out.push((true, rd_u32(base + 20)));
                }
            } else {
                // ucLocalAddr[16], dwLocalScopeId, dwLocalPort, ucRemoteAddr[16], dwRemoteScopeId,
                // dwRemotePort, dwState, dwOwningPid
                let addr = &bytes[base..base + 16];
                let lport = u16::from_be_bytes([bytes[base + 20], bytes[base + 21]]);
                let unspecified = addr.iter().all(|&b| b == 0);
                let mapped = addr[..10].iter().all(|&b| b == 0)
                    && addr[10] == 0xff
                    && addr[11] == 0xff
                    && (addr[12..] == [127, 0, 0, 1] || addr[12..] == [0, 0, 0, 0]);
                if lport == port && (unspecified || mapped) {
                    out.push((false, rd_u32(base + 52)));
                }
            }
        }
    }
    Ok(out)
}

/// Process creation time (FILETIME ticks) and parent PID lookups for owner verification.
#[cfg(windows)]
fn jf_process_creation_time(pid: u32) -> Option<u64> {
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn GetProcessTimes(h: isize, creation: *mut u64, exit: *mut u64, kernel: *mut u64, user: *mut u64) -> i32;
        fn CloseHandle(h: isize) -> i32;
    }
    unsafe {
        let h = OpenProcess(0x1000, 0, pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if h == 0 {
            return None;
        }
        let (mut c, mut e, mut k, mut u) = (0u64, 0u64, 0u64, 0u64);
        let ok = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u);
        CloseHandle(h);
        (ok != 0).then_some(c)
    }
}

#[cfg(windows)]
fn toolhelp_parent_pid_map() -> HashMap<u32, u32> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let mut map = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return map;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snap, &mut pe) != 0;
        while more {
            map.insert(pe.th32ProcessID, pe.th32ParentProcessID);
            more = Process32NextW(snap, &mut pe) != 0;
        }
        CloseHandle(snap);
    }
    map
}

#[cfg(any(windows, test))]
fn ancestor_matches_root_pid_with_times<F>(
    pid: u32,
    root_pid: u32,
    parents: &HashMap<u32, u32>,
    mut creation_time: F,
) -> bool
where
    F: FnMut(u32) -> Option<u64>,
{
    if pid == 0 || root_pid == 0 {
        return false;
    }
    if pid == root_pid {
        return true;
    }
    let mut cur = pid;
    let mut cur_ct = creation_time(cur);
    let mut seen = [0u32; 16];
    for i in 0..seen.len() {
        seen[i] = cur;
        let Some(&ppid) = parents.get(&cur) else {
            return false;
        };
        if ppid == 0 || ppid == cur {
            return false;
        }
        // Defend against intermediate PID reuse: a genuine child cannot predate its parent.
        let parent_ct = creation_time(ppid);
        if let (Some(c), Some(p)) = (cur_ct, parent_ct) {
            if c < p {
                return false;
            }
        }
        if ppid == root_pid {
            return true;
        }
        if seen[..=i].contains(&ppid) {
            return false;
        }
        cur = ppid;
        cur_ct = parent_ct;
    }
    false
}

#[cfg(windows)]
fn ancestor_matches_root_pid(pid: u32, root_pid: u32, parents: &HashMap<u32, u32>) -> bool {
    let mut cache: HashMap<u32, Option<u64>> = HashMap::new();
    ancestor_matches_root_pid_with_times(pid, root_pid, parents, |p| {
        *cache.entry(p).or_insert_with(|| jf_process_creation_time(p))
    })
}

#[cfg(all(not(windows), test))]
fn ancestor_matches_root_pid(pid: u32, root_pid: u32, parents: &HashMap<u32, u32>) -> bool {
    ancestor_matches_root_pid_with_times(pid, root_pid, parents, |_| None)
}

#[cfg(windows)]
fn jf_parent_pid(pid: u32) -> Option<u32> {
    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }
    extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> isize;
        fn Process32FirstW(snap: isize, pe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snap: isize, pe: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(h: isize) -> i32;
    }
    unsafe {
        let snap = CreateToolhelp32Snapshot(0x2, 0); // TH32CS_SNAPPROCESS
        if snap == -1 || snap == 0 {
            return None;
        }
        let mut pe: ProcessEntry32W = std::mem::zeroed();
        pe.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
        let mut found = None;
        let mut more = Process32FirstW(snap, &mut pe) != 0;
        while more {
            if pe.th32_process_id == pid {
                found = Some(pe.th32_parent_process_id);
                break;
            }
            more = Process32NextW(snap, &mut pe) != 0;
        }
        CloseHandle(snap);
        found
    }
}

#[cfg(windows)]
fn jf_pid_in_job(pid: u32, job: isize) -> bool {
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn IsProcessInJob(process: isize, job: isize, result: *mut i32) -> i32;
        fn CloseHandle(h: isize) -> i32;
    }
    if job == 0 {
        return false;
    }
    unsafe {
        let h = OpenProcess(0x1000, 0, pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if h == 0 {
            return false;
        }
        let mut in_job: i32 = 0;
        let ok = IsProcessInJob(h, job, &mut in_job);
        CloseHandle(h);
        ok != 0 && in_job != 0
    }
}

/// True when `pid` is our spawned Junglefox launcher, a process inside its per-instance Job Object,
/// or a direct child of the launcher created after it (creation-time check defeats PID reuse).
#[cfg(windows)]
fn jf_pid_in_our_tree(pid: u32, child_pid: Option<u32>, job: Option<isize>) -> bool {
    if pid == 0 || pid == 4 {
        return false;
    }
    if Some(pid) == child_pid {
        return true;
    }
    if let Some(j) = job {
        if jf_pid_in_job(pid, j) {
            return true;
        }
    }
    let Some(cp) = child_pid else {
        return false;
    };
    if jf_parent_pid(pid) != Some(cp) {
        return false;
    }
    match (jf_process_creation_time(pid), jf_process_creation_time(cp)) {
        (Some(c_owner), Some(c_launcher)) => c_owner >= c_launcher,
        _ => false,
    }
}

/// Verify the Juggler listener on `127.0.0.1:<port>` belongs to the spawned Junglefox process tree
/// BEFORE the juggler token, proxy credentials or spoofing options are sent to it.
/// `Ok(true)` = verified; `Ok(false)` = no listener yet; `Err` = foreign owner (start must fail).
#[cfg(windows)]
fn jf_check_juggler_listener(port: u16, child_pid: Option<u32>, job: Option<isize>) -> Result<bool> {
    let listeners = jf_loopback_listeners(port).map_err(|e| anyhow!("cannot enumerate TCP listeners: {e}"))?;
    let mut ours_v4 = false;
    for (is_v4, pid) in listeners {
        if !jf_pid_in_our_tree(pid, child_pid, job) {
            bail!("Juggler port {port} is held by foreign process PID {pid} (possible port hijack)");
        }
        ours_v4 |= is_v4;
    }
    Ok(ours_v4)
}

#[cfg(not(windows))]
fn jf_check_juggler_listener(_port: u16, _child_pid: Option<u32>, _job: Option<isize>) -> Result<bool> {
    // Port was bound by Junglefox itself (`-juggler 0`) and announced over our private stdout pipe.
    Ok(true)
}

#[cfg(test)]
mod jf_tests {
    use super::*;

    const TOKEN: &str = "31edc4cd-b111-4ef3-8f89-065895dd4c7d";

    #[test]
    fn jf_accept_language_matches_real_firefox() {
        assert_eq!(firefox_accept_language_header("en-US,en"), "en-US,en;q=0.5");
        assert_eq!(firefox_accept_language_header("en-US, en"), "en-US,en;q=0.5");
        assert_eq!(firefox_accept_language_header("en-US,en;q=0.9"), "en-US,en;q=0.5");
        assert_eq!(firefox_accept_language_header("fr-FR"), "fr-FR");
        assert_eq!(firefox_accept_language_header("de,en-US,en"), "de,en-US;q=0.7,en;q=0.3");
        assert_eq!(
            firefox_accept_language_header("zh-CN,zh,zh-TW,zh-HK,en-US,en"),
            "zh-CN,zh;q=0.8,zh-TW;q=0.7,zh-HK;q=0.5,en-US;q=0.3,en;q=0.2"
        );
        assert_eq!(firefox_accept_language_header("en-us,EN-gb"), "en-US,en-GB;q=0.5");
        assert_eq!(firefox_accept_language_header("zh-hant-tw,en"), "zh-Hant-TW,en;q=0.5");
        assert_eq!(firefox_accept_language_header("en-x-priv,en"), "en-x-priv,en;q=0.5");
        // >= 10 languages: two decimals unless the value is a multiple of 0.1
        let eleven = "a1,b1,c1,d1,e1,f1,g1,h1,i1,j1,k1".replace('1', "a");
        let hdr = firefox_accept_language_header(&eleven);
        assert!(hdr.starts_with("aa,ba;q=0.91,ca;q=0.82,"), "{hdr}");
        let ten = "aa,ba,ca,da,ea,fa,ga,ha,ia,ja";
        assert!(firefox_accept_language_header(ten).starts_with("aa,ba;q=0.9,ca;q=0.8,"));
        assert_eq!(firefox_accept_language_header(""), "");
        assert_eq!(firefox_accept_language_header(" , ;q=1"), "");
    }

    #[test]
    fn jf_normalize_language_list_cleans_tokens() {
        assert_eq!(normalize_language_list(" en-US , en;q=0.9,,EN, fr_FR "), "en-US,en,fr-FR");
        assert_eq!(normalize_language_list("en\"US,de"), "de");
        assert_eq!(normalize_language_list("-en,en-,en--US,ok"), "ok");
    }

    #[test]
    fn jf_identity_prefs_are_consistent_per_os() {
        let mac = build_junglefox_fingerprint_prefs(
            "macos",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:158.0) Gecko/20100101 Firefox/158.0",
            "MacIntel",
            "Intel Mac OS X 10.15",
            "en-US,en",
            Some(2.0),
        );
        assert!(mac.contains(r#"user_pref("general.appversion.override", "5.0 (Macintosh)");"#));
        assert!(mac.contains(r#"user_pref("general.oscpu.override", "Intel Mac OS X 10.15");"#));
        assert!(mac.contains(r#"user_pref("general.platform.override", "MacIntel");"#));
        assert!(mac.contains(r#"user_pref("general.useragent.override", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:158.0) Gecko/20100101 Firefox/158.0");"#));
        assert!(mac.contains(r#"user_pref("intl.accept_languages", "en-US,en");"#));
        assert!(mac.contains(r#"user_pref("layout.css.devPixelsPerPx", "2.0");"#));

        let linux = build_junglefox_fingerprint_prefs("linux", "UA", "", "", "de-DE,de", Some(1.0));
        assert!(linux.contains(r#"user_pref("general.appversion.override", "5.0 (X11)");"#));
        assert!(linux.contains(r#"user_pref("general.oscpu.override", "Linux x86_64");"#));
        assert!(linux.contains(r#"user_pref("general.platform.override", "Linux x86_64");"#));
        assert!(linux.contains(r#"user_pref("layout.css.devPixelsPerPx", "1.0");"#));

        let win = build_junglefox_fingerprint_prefs("windows", "UA\n", "Win32", "Windows NT 10.0; Win64; x64", "en-US", None);
        assert!(win.contains(r#"user_pref("general.appversion.override", "5.0 (Windows)");"#));
        assert!(win.contains(r#"user_pref("general.oscpu.override", "Windows NT 10.0; Win64; x64");"#));
        assert!(win.contains(r#"user_pref("general.platform.override", "Win32");"#));
        assert!(win.contains(r#"user_pref("general.useragent.override", "UA");"#));
        assert!(win.contains(r#"user_pref("layout.css.devPixelsPerPx", "-1.0");"#), "screen off resets the DPR");
        assert_eq!(junglefox_os_identity("Unknown").0, "5.0 (Windows)");
    }

    #[test]
    fn jf_dev_pixels_per_px_is_string_and_bounded() {
        assert_eq!(format_dev_pixels_per_px(2.0).as_deref(), Some("2.0"));
        assert_eq!(format_dev_pixels_per_px(1.0).as_deref(), Some("1.0"));
        assert_eq!(format_dev_pixels_per_px(1.25).as_deref(), Some("1.25"));
        assert_eq!(format_dev_pixels_per_px(2.625).as_deref(), Some("2.625"));
        assert_eq!(format_dev_pixels_per_px(4.0 / 3.0).as_deref(), Some("1.3333"));
        assert_eq!(format_dev_pixels_per_px(f64::NAN), None);
        assert_eq!(format_dev_pixels_per_px(0.0), None);
        assert_eq!(format_dev_pixels_per_px(-1.0), None);
        assert_eq!(format_dev_pixels_per_px(100.0), None);
        let prefs = build_junglefox_fingerprint_prefs("macos", "UA", "MacIntel", "x", "en", Some(f64::INFINITY));
        assert!(prefs.contains(r#"user_pref("layout.css.devPixelsPerPx", "-1.0");"#), "{prefs}");
    }

    #[test]
    fn jf_user_js_disables_host_speech_voices_and_blocks_identity_overrides() {
        let mut custom = serde_json::Map::new();
        custom.insert("media.webspeech.synth.enabled".into(), json!(true));
        custom.insert("general.appversion.override".into(), json!("5.0 (Windows)"));
        custom.insert("general.platform.override".into(), json!("Win32"));
        custom.insert("intl.accept_languages".into(), json!("zh-CN"));
        custom.insert("layout.css.devPixelsPerPx".into(), json!("1.0"));
        custom.insert("ui.prefersReducedMotion".into(), json!(1));
        let ujs = build_junglefox_user_js_with_audio(
            true, false, true, false, false, false, false, None, None, None, Some(&custom), None,
        );
        assert!(ujs.contains(r#"user_pref("media.webspeech.synth.enabled", false);"#));
        assert!(!ujs.contains(r#"user_pref("media.webspeech.synth.enabled", true);"#));
        assert!(!ujs.contains("general.appversion.override"));
        assert!(!ujs.contains("general.platform.override"));
        assert!(!ujs.contains("intl.accept_languages"));
        assert!(!ujs.contains("devPixelsPerPx"));
        assert!(ujs.contains(r#"user_pref("ui.prefersReducedMotion", 1);"#));
        for k in [
            "general.useragent.override",
            "General.AppVersion.Override",
            "general.oscpu.override",
            "general.buildID.override",
            "intl.accept_languages",
            "layout.css.devPixelsPerPx",
            "media.webspeech.synth.enabled",
        ] {
            assert!(is_blocked_firefox_pref(k), "{k} must be engine-owned");
        }
        assert!(!is_blocked_firefox_pref("general.smoothScroll"));
        assert!(!is_blocked_firefox_pref("intl.regional_prefs.use_os_locales"));
    }

    #[test]
    fn jf_webrtc_automatic_never_reuses_stale_public_ip() {
        let stale = "203.0.113.10";
        // proxy + fresh resolution -> fresh exit IP, NOT the stale stored one
        assert_eq!(jf_effective_webrtc("automatic", stale, false, true, Some("198.51.100.77")), json!("198.51.100.77"));
        // proxy + no fresh resolution -> fail closed (never the stored IP)
        assert_eq!(jf_effective_webrtc("automatic", stale, false, true, None), json!("block"));
        assert_eq!(jf_effective_webrtc("Automatic", stale, false, true, Some("not-an-ip")), json!("block"));
        // no proxy -> real exit is the host: no override, stale IP ignored
        assert_eq!(jf_effective_webrtc("automatic", stale, false, false, None), Value::Null);
        // SOCKS transport -> Firefox cannot do WebRTC over SOCKS: block
        assert_eq!(jf_effective_webrtc("automatic", stale, true, true, Some("198.51.100.77")), json!("block"));
        // manual / block / off keep their existing semantics
        assert_eq!(jf_effective_webrtc("manual", stale, false, true, Some("198.51.100.77")), json!(stale));
        assert_eq!(jf_effective_webrtc("manual", "", false, true, None), json!("block"));
        assert_eq!(jf_effective_webrtc("manual", "", false, false, None), Value::Null);
        assert_eq!(jf_effective_webrtc("manual", stale, true, true, None), json!("block"));
        assert_eq!(jf_effective_webrtc("block", "", false, false, None), json!("block"));
        assert_eq!(jf_effective_webrtc("off", stale, false, true, None), Value::Null);
    }

    #[test]
    fn jf_timezone_never_invents_new_york() {
        let fp = json!({"timezone": "Europe/Berlin"});
        let fp_none = json!({});
        let auto = json!({"timezone": {"mode": "automatic", "value": "America/Los_Angeles"}});
        let auto_empty = json!({"timezone": {"mode": "automatic"}});
        let tz = |sp: &Value, fp: &Value, proxy: bool, geo: Option<&str>| jf_validated_timezone(sp, fp, proxy, geo).0;
        // automatic + fresh GeoIP
        assert_eq!(tz(&auto, &fp, true, Some("Asia/Tokyo")).as_deref(), Some("Asia/Tokyo"));
        // automatic + no proxy -> host timezone (no override)
        assert_eq!(tz(&auto, &fp, false, None), None);
        // automatic + proxy GeoIP failed -> stored values
        assert_eq!(tz(&auto, &fp, true, None).as_deref(), Some("America/Los_Angeles"));
        assert_eq!(tz(&auto_empty, &fp, true, None).as_deref(), Some("Europe/Berlin"));
        assert_eq!(tz(&auto_empty, &fp_none, true, None), None);
        assert_eq!(tz(&auto_empty, &fp_none, true, Some("  ")), None);
        // manual
        let manual = json!({"timezone": {"mode": "manual", "value": "Asia/Shanghai"}});
        assert_eq!(tz(&manual, &fp, true, Some("Asia/Tokyo")).as_deref(), Some("Asia/Shanghai"));
        assert_eq!(tz(&json!({}), &fp, false, None).as_deref(), Some("Europe/Berlin"));
        assert_eq!(tz(&json!({}), &fp_none, false, None), None);
        // off
        assert_eq!(tz(&json!({"timezone": {"mode": "off"}}), &fp, true, Some("Asia/Tokyo")), None);
    }

    #[test]
    fn jf_language_automatic_follows_real_exit() {
        let fp = json!({"language": "en-GB", "languages": "en-GB,en"});
        let auto = json!({"language": "automatic"});
        assert_eq!(
            jf_effective_language(&auto, &fp, true, Some(("de-DE", "de-DE,de")), None),
            ("de-DE".to_string(), "de-DE,de".to_string())
        );
        assert_eq!(
            jf_effective_language(&auto, &fp, true, Some(("ja-JP", "")), None),
            ("ja-JP".to_string(), "ja-JP,ja".to_string())
        );
        // no proxy -> host locale
        assert_eq!(
            jf_effective_language(&auto, &fp, false, None, Some("zh-CN")),
            ("zh-CN".to_string(), "zh-CN,zh".to_string())
        );
        // no proxy, host locale unknown -> stored fingerprint language
        assert_eq!(
            jf_effective_language(&auto, &fp, false, None, None),
            ("en-GB".to_string(), "en-GB,en".to_string())
        );
        // proxy GeoIP failed -> stored fingerprint language (host locale ignored)
        assert_eq!(
            jf_effective_language(&auto, &fp, true, None, Some("zh-CN")),
            ("en-GB".to_string(), "en-GB,en".to_string())
        );
        // manual language keeps Chroma-parity languages filtering
        let manual = json!({"language": "fr-FR", "languages": "en-US,en"});
        assert_eq!(
            jf_effective_language(&manual, &fp, true, Some(("de-DE", "de-DE,de")), None),
            ("fr-FR".to_string(), "fr-FR,fr".to_string())
        );
        let manual_ok = json!({"language": "fr-FR", "languages": "fr-FR,fr,en"});
        assert_eq!(jf_effective_language(&manual_ok, &fp, false, None, None).1, "fr-FR,fr,en");
        assert_eq!(
            jf_effective_language(&json!({}), &fp, false, None, Some("zh-CN")),
            ("en-GB".to_string(), "en-GB,en".to_string())
        );
    }

    #[test]
    fn jf_locale_tag_sanitizer() {
        assert_eq!(sanitize_locale_tag("zh-CN").as_deref(), Some("zh-CN"));
        assert_eq!(sanitize_locale_tag("en_US.UTF-8").as_deref(), Some("en-US"));
        assert_eq!(sanitize_locale_tag("sr-latn-rs").as_deref(), Some("sr-Latn-RS"));
        assert_eq!(sanitize_locale_tag("C"), None);
        assert_eq!(sanitize_locale_tag("C.UTF-8"), None);
        assert_eq!(sanitize_locale_tag("x-IV"), None);
        assert_eq!(sanitize_locale_tag("en--US"), None);
        assert_eq!(sanitize_locale_tag("en US"), None);
        assert_eq!(sanitize_locale_tag(""), None);
        // Host lookup must never panic and, when present, yields a sane tag
        if let Some(hl) = jf_host_locale() {
            assert!(sanitize_locale_tag(&hl).is_some(), "{hl}");
        }
    }

    #[test]
    fn jf_parse_juggler_announcement_requires_our_token() {
        let ok = format!("Juggler listening on ws://127.0.0.1:59286/{TOKEN}");
        assert_eq!(parse_juggler_announced_port(&ok, TOKEN), Some(59286));
        assert_eq!(parse_juggler_announced_port(&format!("{ok}\r"), TOKEN), Some(59286));
        let dt = format!("DevTools listening on ws://127.0.0.1:61000/{TOKEN}");
        assert_eq!(parse_juggler_announced_port(&dt, TOKEN), Some(61000));
        let other = "Juggler listening on ws://127.0.0.1:59286/00000000-0000-0000-0000-000000000000";
        assert_eq!(parse_juggler_announced_port(other, TOKEN), None);
        assert_eq!(parse_juggler_announced_port(&format!("Juggler listening on ws://127.0.0.1:0/{TOKEN}"), TOKEN), None);
        assert_eq!(parse_juggler_announced_port(&format!("Juggler listening on ws://127.0.0.1:70000/{TOKEN}"), TOKEN), None);
        assert_eq!(parse_juggler_announced_port(&format!("Juggler listening on ws://127.0.0.1:+80/{TOKEN}"), TOKEN), None);
        assert_eq!(parse_juggler_announced_port(&format!("Juggler listening on ws://10.0.0.1:5000/{TOKEN}"), TOKEN), None);
        assert_eq!(parse_juggler_announced_port(&format!("x Juggler listening on ws://127.0.0.1:5000/{TOKEN}"), TOKEN), None);
        assert_eq!(parse_juggler_announced_port(&format!("{ok}/extra"), TOKEN), None);
        assert_eq!(parse_juggler_announced_port("Juggler listening on ws://127.0.0.1:5000/short", "short"), None);
    }

    #[tokio::test]
    async fn jf_scanner_reports_port_and_keeps_draining() {
        use tokio::io::AsyncWriteExt;
        let (mut wr, rd) = tokio::io::duplex(256);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<u16>(2);
        let task = tokio::spawn(jf_scan_juggler_output(rd, TOKEN.to_string(), tx));
        let writer = tokio::spawn(async move {
            wr.write_all(b"*** You are running in headless mode.\n").await.unwrap();
            wr.write_all(&vec![b'x'; 10_000]).await.unwrap(); // over-long junk line
            wr.write_all(b"\nJuggler listening on ws://127.0.0.1:5000/wrong-token-wrong-token-wrong-token-xx\n").await.unwrap();
            wr.write_all(format!("Juggler listening on ws://127.0.0.1:54321/{TOKEN}\r\n").as_bytes()).await.unwrap();
            // Firefox keeps writing after the announcement: the scanner must keep draining
            for _ in 0..200 {
                wr.write_all(&[b'y'; 1024]).await.unwrap();
            }
            wr.write_all(format!("\nJuggler listening on ws://127.0.0.1:6000/{TOKEN}\n").as_bytes()).await.unwrap();
        });
        let port = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.unwrap();
        assert_eq!(port, Some(54321));
        tokio::time::timeout(Duration::from_secs(5), writer).await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
        // Only the first announcement is reported
        assert_eq!(rx.recv().await, None);
    }

    #[cfg(windows)]
    #[test]
    fn jf_listener_owner_verification() {
        let me = std::process::id();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let listeners = jf_loopback_listeners(port).unwrap();
        assert!(listeners.contains(&(true, me)), "{listeners:?}");
        // Owned by the "spawned" process -> verified
        assert!(jf_check_juggler_listener(port, Some(me), None).unwrap());
        // Owned by somebody else (not the child, not in its job, not its child) -> hard failure
        let err = jf_check_juggler_listener(port, Some(u32::MAX - 3), None).unwrap_err();
        assert!(err.to_string().contains("foreign"), "{err}");
        drop(l);
        // Nothing listening -> "not yet"
        assert!(!jf_check_juggler_listener(port, Some(me), None).unwrap());

        // A direct child created after its parent counts as part of the tree; unrelated PIDs do not.
        let mut ch = std::process::Command::new("cmd.exe")
            .args(["/c", "ping", "-n", "6", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let cpid = ch.id();
        assert_eq!(jf_parent_pid(cpid), Some(me));
        assert!(jf_pid_in_our_tree(cpid, Some(me), None));
        assert!(!jf_pid_in_our_tree(me, Some(cpid), None));
        assert!(!jf_pid_in_our_tree(4, Some(me), None));
        assert!(!jf_pid_in_our_tree(0, Some(0), None));
        let _ = ch.kill();
        let _ = ch.wait();
    }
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

fn collect_existing_bookmark_urls_and_max_id(node: &Value, urls: &mut HashSet<String>, max_id: &mut u64) {
    if let Some(id_s) = node.get("id").and_then(Value::as_str) {
        if let Ok(n) = id_s.parse::<u64>() {
            if n > *max_id {
                *max_id = n;
            }
        }
    }
    if let Some(u) = node.get("url").and_then(Value::as_str) {
        let trimmed = u.trim();
        if !trimmed.is_empty() {
            urls.insert(trimmed.to_string());
        }
    }
    if let Some(children) = node.get("children").and_then(Value::as_array) {
        for ch in children {
            collect_existing_bookmark_urls_and_max_id(ch, urls, max_id);
        }
    }
}

fn sanitize_bookmarks_list(bookmarks: &[Value]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for bm in bookmarks {
        let Some(url) = bm
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| {
                let low = s.to_ascii_lowercase();
                (low.starts_with("http://") || low.starts_with("https://"))
                    && !s.chars().any(|c| c.is_control())
            })
        else {
            continue;
        };
        if !seen.insert(url.to_string()) {
            continue;
        }
        let name = bm
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(url);
        out.push((name.to_string(), url.to_string()));
    }
    out
}

fn write_chromium_bookmarks(default_dir: &Path, bookmarks: &[Value]) -> Result<()> {
    let clean = sanitize_bookmarks_list(bookmarks);
    if clean.is_empty() {
        return Ok(());
    }
    let bm_path = default_dir.join("Bookmarks");
    // Merge into existing Bookmarks file if present so user-added bookmarks are NEVER wiped on relaunch.
    if bm_path.is_file() {
        if let Ok(raw) = fs::read_to_string(&bm_path) {
            if let Ok(mut doc) = serde_json::from_str::<Value>(&raw) {
                if doc.pointer("/roots/bookmark_bar/children").and_then(Value::as_array).is_some() {
                    let mut existing_urls = HashSet::new();
                    let mut max_id = 10u64;
                    if let Some(roots) = doc.get("roots").and_then(Value::as_object) {
                        for (_, root_node) in roots {
                            collect_existing_bookmark_urls_and_max_id(root_node, &mut existing_urls, &mut max_id);
                        }
                    }
                    let mut added = false;
                    if let Some(bar_children) = doc
                        .pointer_mut("/roots/bookmark_bar/children")
                        .and_then(Value::as_array_mut)
                    {
                        for (name, url) in &clean {
                            if existing_urls.contains(url) {
                                continue;
                            }
                            max_id += 1;
                            bar_children.push(json!({
                                "date_added": "13350000000000000",
                                "id": max_id.to_string(),
                                "name": name,
                                "type": "url",
                                "url": url,
                            }));
                            existing_urls.insert(url.clone());
                            added = true;
                        }
                    }
                    if added {
                        if let Some(obj) = doc.as_object_mut() {
                            obj.insert("checksum".into(), json!(""));
                        }
                        fs::write(&bm_path, serde_json::to_string_pretty(&doc)?)?;
                    }
                    return Ok(());
                }
            }
        }
    }

    let children: Vec<Value> = clean
        .iter()
        .enumerate()
        .map(|(idx, (name, url))| {
            json!({
                "date_added": "13350000000000000",
                "id": (idx + 10).to_string(),
                "name": name,
                "type": "url",
                "url": url,
            })
        })
        .collect();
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
    fs::write(&bm_path, serde_json::to_string_pretty(&doc)?)?;
    Ok(())
}

fn escape_html_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Write Netscape-format `kameleo_bookmarks.html` inside Firefox's `browser/` directory when
/// `browserSettings.bookmarks` has changed since the last launch, returning `Some(path)` when
/// Firefox should run a one-time import (avoiding duplicate re-imports on unchanged restarts).
fn prepare_junglefox_bookmarks_html(pdir: &Path, browser_dir: &Path, bookmarks: &[Value]) -> Option<PathBuf> {
    let clean = sanitize_bookmarks_list(bookmarks);
    if clean.is_empty() {
        return None;
    }
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for (name, url) in &clean {
        hasher.update(name.as_bytes());
        hasher.update(b"\0");
        hasher.update(url.as_bytes());
        hasher.update(b"\n");
    }
    let digest = format!("{:x}", hasher.finalize());
    let marker = pdir.join(".ff_bookmarks.sha256");
    if fs::read_to_string(&marker).ok().as_deref().map(str::trim) == Some(digest.as_str()) {
        return None;
    }
    let mut html = String::from(
        "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n\
         <META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n\
         <TITLE>Bookmarks</TITLE>\n\
         <H1>Bookmarks Menu</H1>\n\
         <DL><p>\n\
         <DT><H3 PERSONAL_TOOLBAR_FOLDER=\"true\">Bookmarks Toolbar</H3>\n\
         <DL><p>\n",
    );
    for (name, url) in &clean {
        html.push_str(&format!(
            "<DT><A HREF=\"{}\">{}</A>\n",
            escape_html_text(url),
            escape_html_text(name)
        ));
    }
    html.push_str("</DL><p>\n</DL><p>\n");
    let bm_file = browser_dir.join("kameleo_bookmarks.html");
    if fs::write(&bm_file, html).is_ok() {
        let _ = fs::write(&marker, digest);
        return Some(to_clean_absolute_dir(&bm_file));
    }
    None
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
    child: Option<ManagedChild>,
    pipe_mux: Option<Arc<DebugPipeMux>>,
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
            pipe_mux: None,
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
        if let Some(mux) = self.pipe_mux.take() {
            mux.shutdown();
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

/// RAII guard preventing concurrent `start_profile` or overlapping offline store/filesystem mutations
/// (`PUT`, `DELETE`, `duplicate`, `export`, offline cookie writes) on the same profile ID (eliminates TOCTOU).
pub struct ProfileOpGuard {
    set: Arc<Mutex<HashSet<String>>>,
    id: String,
}

impl Drop for ProfileOpGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.set.lock() {
            g.remove(&self.id);
        }
    }
}

/// Typed "state conflict" error returned by `start_profile` when the profile is already starting,
/// stopping, being mutated, or when the in-flight start was cancelled by `stop_profile` / `stop_all`.
/// Callers map it to HTTP 409 via `err.downcast_ref::<StartConflict>()`; `Display` keeps the
/// historical (Chinese) user-facing messages so substring-based callers keep working.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartConflict(pub String);

impl std::fmt::Display for StartConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StartConflict {}

const START_CANCELLED_MSG: &str = "Profile start cancelled by stop request";

fn start_conflict(msg: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(StartConflict(msg.into()))
}

/// Ownership verdict for the loopback listener that is supposed to be the kernel's CDP endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
enum CdpListenerOwnership {
    /// At least one IPv4 loopback/wildcard listener on the port belongs to our browser process tree
    /// and no foreign process listens on an address that could capture `127.0.0.1:<port>`.
    Ours,
    /// Nothing listens on the port (yet).
    Missing,
    /// A process outside our browser tree listens on the port (possible port squatting / impersonation).
    Foreign(u32),
}

/// Pure classification used by the Windows TCP-table check (unit-testable).
#[cfg_attr(not(windows), allow(dead_code))]
/// `v4_pids`: owners of IPv4 listeners bound to `127.0.0.1` or `0.0.0.0` on the port.
/// `v6_pids`: owners of IPv6 listeners bound to `::` or `::ffff:127.0.0.1` on the port (dual-stack capture).
fn classify_cdp_listeners(v4_pids: &[u32], v6_pids: &[u32], is_ours: impl Fn(u32) -> bool) -> CdpListenerOwnership {
    if let Some(&foreign) = v4_pids.iter().chain(v6_pids.iter()).find(|&&p| !is_ours(p)) {
        return CdpListenerOwnership::Foreign(foreign);
    }
    if v4_pids.is_empty() {
        CdpListenerOwnership::Missing
    } else {
        CdpListenerOwnership::Ours
    }
}

/// Read the owning PIDs of every TCP listener on `port` that could accept a connection to
/// `127.0.0.1:<port>` (IPv4 loopback / IPv4 wildcard, IPv6 wildcard / v4-mapped loopback).
#[cfg(windows)]
fn read_loopback_listener_pids(port: u16) -> Result<(Vec<u32>, Vec<u32>)> {
    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            table: *mut std::ffi::c_void,
            size: *mut u32,
            order: i32,
            af: u32,
            class: i32,
            reserved: u32,
        ) -> u32;
    }
    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_LISTENER: i32 = 3;
    const NO_ERROR: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    fn fetch(af: u32) -> Result<Vec<u8>> {
        let mut size: u32 = 16 * 1024;
        for _ in 0..8 {
            // u32-backed buffer keeps the MIB rows 4-byte aligned.
            let mut buf: Vec<u32> = vec![0u32; (size as usize).div_ceil(4)];
            let mut len = (buf.len() * 4) as u32;
            let rc = unsafe {
                GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut len, 0, af, TCP_TABLE_OWNER_PID_LISTENER, 0)
            };
            if rc == NO_ERROR {
                let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_ne_bytes()).collect();
                return Ok(bytes[..(len as usize).min(bytes.len())].to_vec());
            }
            if rc != ERROR_INSUFFICIENT_BUFFER {
                bail!("GetExtendedTcpTable(af={af}) failed with error {rc}");
            }
            size = len.max(size.saturating_mul(2));
        }
        bail!("GetExtendedTcpTable(af={af}) kept growing; giving up")
    }
    fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
        b.get(off..off + 4).map(|s| u32::from_ne_bytes([s[0], s[1], s[2], s[3]]))
    }

    let mut v4 = Vec::new();
    let t4 = fetch(AF_INET)?;
    let n4 = rd_u32(&t4, 0).unwrap_or(0) as usize;
    // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, owningPid (6 x u32)
    for i in 0..n4 {
        let off = 4 + i * 24;
        let Some(row) = t4.get(off..off + 24) else { break };
        let addr = [row[4], row[5], row[6], row[7]];
        let lport = u16::from_be_bytes([row[8], row[9]]);
        let pid = u32::from_ne_bytes([row[20], row[21], row[22], row[23]]);
        if lport == port && (addr == [127, 0, 0, 1] || addr == [0, 0, 0, 0]) {
            v4.push(pid);
        }
    }
    let mut v6 = Vec::new();
    if let Ok(t6) = fetch(AF_INET6) {
        let n6 = rd_u32(&t6, 0).unwrap_or(0) as usize;
        // MIB_TCP6ROW_OWNER_PID: localAddr[16], scope, localPort, remoteAddr[16], scope, remotePort, state, pid
        for i in 0..n6 {
            let off = 4 + i * 56;
            let Some(row) = t6.get(off..off + 56) else { break };
            let addr = &row[0..16];
            let lport = u16::from_be_bytes([row[20], row[21]]);
            let pid = u32::from_ne_bytes([row[52], row[53], row[54], row[55]]);
            let wildcard = addr.iter().all(|&b| b == 0);
            let mapped_loopback = addr[..10].iter().all(|&b| b == 0)
                && addr[10] == 0xff
                && addr[11] == 0xff
                && addr[12..16] == [127, 0, 0, 1];
            if lport == port && (wildcard || mapped_loopback) {
                v6.push(pid);
            }
        }
    }
    Ok((v4, v6))
}

/// Verify that the CDP listener on `port` is owned by the spawned browser (`browser_pid`) or by a
/// process inside its per-instance Job Object. Errors only when the TCP table cannot be read.
#[cfg(windows)]
fn check_cdp_listener_owner(port: u16, browser_pid: u32, job: Option<&KillOnCloseJob>) -> Result<CdpListenerOwnership> {
    let (v4, v6) = read_loopback_listener_pids(port)?;
    Ok(classify_cdp_listeners(&v4, &v6, |pid| {
        pid != 0 && (pid == browser_pid || job.map(|j| j.contains_pid(pid)).unwrap_or(false))
    }))
}


#[derive(Clone)]
pub struct BrowserRuntimeManager {
    pub config: EngineConfig,
    pub store: ProfileStore,
    running: Arc<Mutex<HashMap<String, RunningInstance>>>,
    starting: Arc<Mutex<HashSet<String>>>,
    mutating: Arc<Mutex<HashSet<String>>>,
    /// Profiles with an in-flight metadata-only edit (name / notes / tags / folder), which is allowed while the
    /// profile runs. Excludes offline ops (and other metadata edits) but, unlike `mutating`, never blocks a start.
    meta_editing: Arc<Mutex<HashSet<String>>>,
    stopping: Arc<Mutex<HashSet<String>>>,
    cancel_starting: Arc<Mutex<HashSet<String>>>,
    stop_all_epoch: Arc<AtomicU64>,
    geo_cache: Arc<Mutex<HashMap<String, (Instant, ProxyGeoInfo)>>>,
    /// Bumped (under the `geo_cache` lock) by [`Self::clear_proxy_geo_cache`]. A GeoIP lookup records it
    /// BEFORE its network round trip and caches its answer only if it is unchanged, so a lookup that
    /// overlapped a proxy IP rotation can never repopulate the cache with the pre-rotation exit.
    geo_cache_epoch: Arc<AtomicU64>,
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
            mutating: Arc::new(Mutex::new(HashSet::new())),
            meta_editing: Arc::new(Mutex::new(HashSet::new())),
            stopping: Arc::new(Mutex::new(HashSet::new())),
            cancel_starting: Arc::new(Mutex::new(HashSet::new())),
            stop_all_epoch: Arc::new(AtomicU64::new(0)),
            geo_cache: Arc::new(Mutex::new(HashMap::new())),
            geo_cache_epoch: Arc::new(AtomicU64::new(0)),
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
        // Futures are lazy: the lookup starts only where `_with` awaits it, after the epoch read.
        self.resolve_cached_proxy_geo_with(cache_key, resolve_proxy_geoip(scheme, host, port, user, pass, 4))
            .await
    }

    /// [`Self::resolve_cached_proxy_geo`] with the network lookup injected (tests drive it across a
    /// [`Self::clear_proxy_geo_cache`]). `lookup` is polled only on a cache miss.
    async fn resolve_cached_proxy_geo_with<Fut>(&self, cache_key: &str, lookup: Fut) -> Option<ProxyGeoInfo>
    where
        Fut: std::future::Future<Output = Result<ProxyGeoInfo>>,
    {
        {
            let guard = self.geo_cache.lock().unwrap();
            if let Some((ts, info)) = guard.get(cache_key) {
                if ts.elapsed() < Duration::from_secs(60) {
                    return Some(info.clone());
                }
            }
        }
        // Recorded before the network round trip: if a proxy refresh clears the cache meanwhile, the
        // (possibly pre-rotation) answer is still returned to this caller but never cached.
        let epoch = self.geo_cache_epoch.load(Ordering::SeqCst);
        match lookup.await {
            Ok(info) => {
                self.insert_geo_if_current(cache_key, epoch, &info);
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

    /// Cache a resolved exit geo unless [`Self::clear_proxy_geo_cache`] ran since `epoch` was read (checked
    /// under the cache lock, which the clear holds while bumping). Returns whether it was inserted.
    fn insert_geo_if_current(&self, cache_key: &str, epoch: u64, info: &ProxyGeoInfo) -> bool {
        const MAX_GEO_CACHE_ENTRIES: usize = 512;
        let mut cache = self.geo_cache.lock().unwrap();
        if self.geo_cache_epoch.load(Ordering::SeqCst) != epoch {
            return false;
        }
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
        true
    }

    /// Forget every cached proxy exit geo and invalidate lookups still in flight (proxy IP refresh: the
    /// provider may have rotated the exit, so a start within the 60 s cache window must look it up again
    /// instead of spoofing WebRTC / timezone / geolocation for the old IP). `geo_cache` is a leaf lock.
    pub fn clear_proxy_geo_cache(&self) {
        let mut cache = self.geo_cache.lock().unwrap();
        cache.clear();
        self.geo_cache_epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// How many times [`Self::clear_proxy_geo_cache`] ran (diagnostics; lets the server's tests check that
    /// a refresh invalidates the cache when its window opens and again when it closes).
    pub fn proxy_geo_cache_epoch(&self) -> u64 {
        self.geo_cache_epoch.load(Ordering::SeqCst)
    }

    /// Loopback ports owned by running instances: each CDP / Juggler port plus the listen ports of its
    /// local relays (the proxy relay, which attaches the upstream credentials, and the WebRTC UDP sink).
    /// Snapshot under the `running` lock alone (last in the lock order), released before returning.
    pub fn running_owned_ports(&self) -> Vec<u16> {
        let (mut ports, dead) = {
            let mut map = self.running.lock().unwrap();
            let dead = Self::drain_dead_locked(&mut map);
            let mut ports = Vec::with_capacity(map.len() * 2);
            for inst in map.values() {
                ports.push(inst.cdp_port);
                ports.extend(inst.proxy_tunnel.as_ref().map(ProxyTunnelHandle::local_port));
                ports.extend(inst.webrtc_blackhole_tunnel.as_ref().map(ProxyTunnelHandle::local_port));
            }
            (ports, dead)
        };
        if !dead.is_empty() {
            Self::cleanup_dead_instances(dead);
        }
        ports.retain(|p| *p != 0);
        ports.sort_unstable();
        ports.dedup();
        ports
    }

    fn drain_dead_locked(map: &mut HashMap<String, RunningInstance>) -> Vec<RunningInstance> {
        let dead_ids: Vec<String> = map
            .iter_mut()
            .filter_map(|(k, v)| (!v.is_alive()).then_some(k.clone()))
            .collect();
        let mut dead = Vec::with_capacity(dead_ids.len());
        for k in dead_ids {
            if let Some(inst) = map.remove(&k) {
                dead.push(inst);
            }
        }
        dead
    }

    fn cleanup_dead_instances(dead: Vec<RunningInstance>) {
        for mut inst in dead {
            if let Some(ref mut t) = inst.proxy_tunnel {
                t.stop();
            }
            if let Some(ref mut t) = inst.webrtc_blackhole_tunnel {
                t.stop();
            }
            let pdir = inst.profile_dir.clone();
            if let Some(mux) = inst.pipe_mux.take() {
                mux.shutdown();
            }
            // Explicitly close KillOnCloseJob & drop instance outside mutex before opening SQLite
            #[cfg(windows)]
            {
                drop(inst.instance_job.take());
            }
            drop(inst);
            // External close via browser X button: purge stale non-persistent session rows
            // so offline GET /cookies and .kprofile.zip exports stay clean just like API stop!
            // The SQLite work runs on a dedicated thread with a hard wall-clock bound so a hostile
            // imported Cookies DB (recursive VIEW / trigger) can never pin a tokio worker forever.
            let purge = run_cookie_db_job_blocking(
                "purge session cookies (external close)",
                COOKIE_DB_JOB_TIMEOUT,
                move || purge_session_cookies_offline(&pdir),
            );
            if let Err(e) = purge {
                tracing::warn!("Session-cookie purge after external browser close skipped: {e}");
            }
        }
    }

    pub fn is_starting(&self, profile_id: &str) -> bool {
        self.starting.lock().unwrap().contains(profile_id)
    }

    pub fn is_stopping(&self, profile_id: &str) -> bool {
        self.stopping.lock().unwrap().contains(profile_id)
    }

    pub fn is_running(&self, profile_id: &str) -> bool {
        let (running, dead) = {
            let mut map = self.running.lock().unwrap();
            let dead = Self::drain_dead_locked(&mut map);
            (map.contains_key(profile_id), dead)
        };
        if !dead.is_empty() {
            Self::cleanup_dead_instances(dead);
        }
        running
    }

    pub fn is_busy(&self, profile_id: &str) -> bool {
        self.is_starting(profile_id) || self.is_stopping(profile_id) || self.is_running(profile_id)
    }

    /// Atomically acquire an exclusive offline-operation guard for `profile_id`.
    /// Returns `None` if the profile is currently starting, stopping, running, or undergoing another offline mutation
    /// or a metadata-only edit.
    /// Lock order is strictly `starting -> mutating -> meta_editing -> stopping -> running` everywhere to prevent
    /// deadlocks.
    pub fn try_lock_for_offline_op(&self, profile_id: &str) -> Option<ProfileOpGuard> {
        let (guard_opt, dead) = {
            let s = self.starting.lock().unwrap();
            let mut m = self.mutating.lock().unwrap();
            let me = self.meta_editing.lock().unwrap();
            let st = self.stopping.lock().unwrap();
            let mut r = self.running.lock().unwrap();
            let dead = Self::drain_dead_locked(&mut r);
            if s.contains(profile_id)
                || m.contains(profile_id)
                || me.contains(profile_id)
                || st.contains(profile_id)
                || r.contains_key(profile_id)
            {
                (None, dead)
            } else {
                m.insert(profile_id.to_string());
                (
                    Some(ProfileOpGuard {
                        set: self.mutating.clone(),
                        id: profile_id.to_string(),
                    }),
                    dead,
                )
            }
        };
        if !dead.is_empty() {
            Self::cleanup_dead_instances(dead);
        }
        guard_opt
    }

    /// Guard for a metadata-only edit (name / notes / tags / folder) that is allowed whatever the run state is.
    /// Returns `None` while an offline op (delete, recycle bin, full update, cookie import, ...) or another metadata
    /// edit of the same profile is in flight, so the edit can never race a delete and recreate its data dir, and two
    /// edits never lose each other's fields. It does not block `start_profile` (which only reads the profile and
    /// stamps the separate `last_opened_at` column, see [`ProfileStore::record_profile_opened`]).
    /// Lock order: `mutating -> meta_editing` (a prefix of the global order, see [`Self::try_lock_for_offline_op`]).
    pub fn try_lock_for_metadata_op(&self, profile_id: &str) -> Option<ProfileOpGuard> {
        let m = self.mutating.lock().unwrap();
        let mut me = self.meta_editing.lock().unwrap();
        if m.contains(profile_id) || me.contains(profile_id) {
            return None;
        }
        me.insert(profile_id.to_string());
        Some(ProfileOpGuard {
            set: self.meta_editing.clone(),
            id: profile_id.to_string(),
        })
    }

    pub fn has_active_or_starting(&self) -> bool {
        if !self.starting.lock().unwrap().is_empty() || !self.stopping.lock().unwrap().is_empty() {
            return true;
        }
        let (has_active, dead) = {
            let mut map = self.running.lock().unwrap();
            let dead = Self::drain_dead_locked(&mut map);
            (!map.is_empty(), dead)
        };
        if !dead.is_empty() {
            Self::cleanup_dead_instances(dead);
        }
        has_active
    }

    /// Count of distinct profiles currently `starting`, `stopping`, or alive in `running`
    /// (draining dead instances first). Used by the online updater safety guards.
    pub fn active_profile_count(&self) -> usize {
        let mut ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        {
            let st = self.starting.lock().unwrap();
            ids.extend(st.iter().cloned());
        }
        {
            let sp = self.stopping.lock().unwrap();
            ids.extend(sp.iter().cloned());
        }
        let dead = {
            let mut map = self.running.lock().unwrap();
            let dead = Self::drain_dead_locked(&mut map);
            ids.extend(map.keys().cloned());
            dead
        };
        if !dead.is_empty() {
            Self::cleanup_dead_instances(dead);
        }
        ids.len()
    }

    /// True if any profile is currently in the `starting` or `stopping` transition set.
    pub fn has_starting_or_stopping(&self) -> bool {
        !self.starting.lock().unwrap().is_empty() || !self.stopping.lock().unwrap().is_empty()
    }

    /// Kernel executable paths currently held by live running browser instances.
    pub fn running_kernel_paths(&self) -> Vec<PathBuf> {
        let (paths, dead) = {
            let mut map = self.running.lock().unwrap();
            let dead = Self::drain_dead_locked(&mut map);
            let paths = map
                .values()
                .map(|inst| PathBuf::from(&inst.kernel_path))
                .collect();
            (paths, dead)
        };
        if !dead.is_empty() {
            Self::cleanup_dead_instances(dead);
        }
        paths
    }

    fn snapshot_from_instance(inst: &RunningInstance) -> RunningStatusSnapshot {
        RunningStatusSnapshot {
            profile_id: inst.profile_id.clone(),
            cdp_port: inst.cdp_port,
            cdp_http_url: inst.cdp_http_url(),
            cdp_ws_url: inst.cdp_ws_url.clone(),
            automation_protocol: inst.automation_protocol.clone(),
            debug_transport: inst.debug_transport.clone(),
            instance_gen: inst.instance_gen,
            kernel_path: inst.kernel_path.clone(),
            started_at: inst.started_at,
            pid: inst.child.id(),
            headless: inst.headless,
            resolved_geo: inst.resolved_geo.clone(),
            effective_webrtc: inst.effective_webrtc.clone(),
            effective_timezone: inst.effective_timezone.clone(),
            warnings: inst.warnings.clone(),
        }
    }

    /// Effective engine default debug transport (`"pipe"` on Windows unless `KAMELEO_DEBUG_TRANSPORT=port`,
    /// `"port"` on non-Windows).
    pub fn default_debug_transport() -> &'static str {
        DebugTransport::default_effective().as_str()
    }

    pub fn get_running_snapshot(&self, profile_id: &str) -> Option<RunningStatusSnapshot> {
        let (snap, dead) = {
            let mut map = self.running.lock().unwrap();
            let dead = Self::drain_dead_locked(&mut map);
            let snap = map.get(profile_id).map(Self::snapshot_from_instance);
            (snap, dead)
        };
        if !dead.is_empty() {
            Self::cleanup_dead_instances(dead);
        }
        snap
    }

    /// Snapshot all currently live running browser instances (draining exited ones first),
    /// deterministically ordered by `(started_at, profile_id)`.
    pub fn list_running_snapshots(&self) -> Vec<RunningStatusSnapshot> {
        let (mut snaps, dead) = {
            let mut map = self.running.lock().unwrap();
            let dead = Self::drain_dead_locked(&mut map);
            let snaps: Vec<RunningStatusSnapshot> =
                map.values().map(Self::snapshot_from_instance).collect();
            (snaps, dead)
        };
        if !dead.is_empty() {
            Self::cleanup_dead_instances(dead);
        }
        snaps.sort_by(|a, b| {
            a.started_at
                .total_cmp(&b.started_at)
                .then_with(|| a.profile_id.cmp(&b.profile_id))
        });
        snaps
    }

    /// Return `true` when `pid` belongs to the live running browser process tree of `profile_id`
    /// (direct root PID, Windows `KillOnCloseJob` membership, or ToolHelp parent-PID walk fallback
    /// when no Job Object is attached). Releases the `running` lock before any ToolHelp snapshot.
    pub fn owns_process_pid(&self, profile_id: &str, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        let fallback_root: Option<u32> = {
            let map = self.running.lock().unwrap();
            let Some(inst) = map.get(profile_id) else {
                return false;
            };
            if inst.child.id() == Some(pid) {
                return true;
            }
            #[cfg(windows)]
            {
                if let Some(ref job) = inst.instance_job {
                    return job.contains_pid(pid);
                }
            }
            inst.child.id()
        };
        #[cfg(windows)]
        if let Some(root_pid) = fallback_root {
            let parents = toolhelp_parent_pid_map();
            return ancestor_matches_root_pid(pid, root_pid, &parents);
        }
        #[cfg(not(windows))]
        let _ = fallback_root;
        false
    }

    /// Map each candidate OS process ID in `candidate_pids` to the owning live `profile_id`
    /// using a single brief `running` lock acquisition (reusing each instance's `KillOnCloseJob`
    /// on Windows, with a single lock-free ToolHelp parent-PID snapshot fallback for any jobless
    /// instance).
    pub fn match_pids_to_profiles(&self, candidate_pids: &[u32]) -> HashMap<u32, String> {
        let mut unique: Vec<u32> = Vec::with_capacity(candidate_pids.len());
        let mut seen = HashSet::with_capacity(candidate_pids.len());
        for &pid in candidate_pids {
            if pid != 0 && seen.insert(pid) {
                unique.push(pid);
            }
        }
        if unique.is_empty() {
            return HashMap::new();
        }
        let mut matched: HashMap<u32, String> = HashMap::new();
        let mut jobless_roots: Vec<(u32, String)> = Vec::new();
        let dead = {
            let mut map = self.running.lock().unwrap();
            let dead = Self::drain_dead_locked(&mut map);
            for &pid in &unique {
                for inst in map.values() {
                    if inst.child.id() == Some(pid) {
                        matched.insert(pid, inst.profile_id.clone());
                        break;
                    }
                    #[cfg(windows)]
                    if let Some(ref job) = inst.instance_job {
                        if job.contains_pid(pid) {
                            matched.insert(pid, inst.profile_id.clone());
                            break;
                        }
                    }
                }
            }
            #[cfg(windows)]
            {
                for inst in map.values() {
                    if inst.instance_job.is_none() {
                        if let Some(root_pid) = inst.child.id() {
                            jobless_roots.push((root_pid, inst.profile_id.clone()));
                        }
                    }
                }
            }
            dead
        };
        if !dead.is_empty() {
            Self::cleanup_dead_instances(dead);
        }
        #[cfg(windows)]
        if !jobless_roots.is_empty() && matched.len() < unique.len() {
            let parents = toolhelp_parent_pid_map();
            for &pid in &unique {
                if matched.contains_key(&pid) {
                    continue;
                }
                for (root_pid, prof_id) in &jobless_roots {
                    if ancestor_matches_root_pid(pid, *root_pid, &parents) {
                        matched.insert(pid, prof_id.clone());
                        break;
                    }
                }
            }
        }
        #[cfg(not(windows))]
        let _ = jobless_roots;
        matched
    }

    pub fn list_status_map(&self) -> HashMap<String, Value> {
        let (out, dead) = {
            let mut map = self.running.lock().unwrap();
            let dead = Self::drain_dead_locked(&mut map);
            let out = map
                .iter()
                .map(|(pid, inst)| {
                    (
                        pid.clone(),
                        json!({
                            "state": "Running",
                            "lifetimeState": "running",
                            "automationProtocol": inst.automation_protocol,
                            "debugTransport": inst.debug_transport,
                            "kernelPath": inst.kernel_path,
                            "startedAt": inst.started_at,
                            "headless": inst.headless,
                            "resolvedGeo": inst.resolved_geo,
                            "effectiveWebRtc": inst.effective_webrtc,
                            "effectiveTimezone": inst.effective_timezone,
                            "warnings": inst.warnings,
                        }),
                    )
                })
                .collect();
            (out, dead)
        };
        if !dead.is_empty() {
            Self::cleanup_dead_instances(dead);
        }
        out
    }

    /// Record a successful launch as the profile's "last opened" time (one `UPDATE` of its own column on a
    /// blocking thread, see [`ProfileStore::record_profile_opened`]).
    ///
    /// Call only after the instance is committed to `running` and while the start's `StartingGuard` is still
    /// held: then every offline op (trash, restore, full update, delete, ...) is refused for this id, so the row
    /// cannot move or be re-normalized under the write. No runtime mutex may be held (the only wait is SQLite's
    /// writer lock, bounded by its busy timeout). Never fails the start: the browser is already up and owned by
    /// `running`, so an error is only logged. If the HTTP client disconnects, the spawned write still completes.
    async fn record_successful_open(&self, profile_id: &str) {
        let store = self.store.clone();
        let pid = profile_id.to_string();
        match tokio::task::spawn_blocking(move || store.record_profile_opened(&pid)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::warn!("profile {profile_id}: could not record the last-opened time: {e:#}"),
            Err(e) => tracing::warn!("profile {profile_id}: last-opened write aborted: {e}"),
        }
    }

    pub async fn start_profile(&self, profile_id: &str) -> Result<RunningStatusSnapshot> {
        // Atomically check running/starting/mutating/stopping under strict lock order:
        // `starting -> mutating -> stopping -> running` so a concurrent finish/stop/mutation can NEVER race!
        let start_epoch = self.stop_all_epoch.load(Ordering::SeqCst);
        let (existing_snap, dead_before_start, err_msg) = {
            let mut s = self.starting.lock().unwrap();
            let m = self.mutating.lock().unwrap();
            let st = self.stopping.lock().unwrap();
            let mut r = self.running.lock().unwrap();
            let dead = Self::drain_dead_locked(&mut r);
            if let Some(inst) = r.get(profile_id) {
                (
                    Some(Self::snapshot_from_instance(inst)),
                    dead,
                    None,
                )
            } else if st.contains(profile_id) {
                (None, dead, Some("窗口正在关闭清理中，请稍后再启动"))
            } else if m.contains(profile_id) {
                (None, dead, Some("窗口正在被修改/导出/删除中，请稍后再启动"))
            } else if !s.insert(profile_id.to_string()) {
                (None, dead, Some("窗口正在启动中，请勿重复点击"))
            } else {
                self.cancel_starting.lock().unwrap().remove(profile_id);
                (None, dead, None)
            }
        };
        if !dead_before_start.is_empty() {
            Self::cleanup_dead_instances(dead_before_start);
        }
        if let Some(snap) = existing_snap {
            return Ok(snap);
        }
        if let Some(msg) = err_msg {
            return Err(start_conflict(msg));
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
            let snap = self.start_junglefox_profile(profile_id, &prof, start_epoch).await?;
            self.record_successful_open(profile_id).await;
            return Ok(snap);
        }
        let kernel_id = prof.pointer("/browserSettings/kernelId").and_then(Value::as_str);
        // A missing pin prefers an installed kernel of the same major (from the id, else the fingerprint's
        // major); UA / UA-CH are always aligned to the kernel that actually runs and the substitution is
        // reported as a launch warning (runtime-chromium#3 / core-misc#5).
        let fp_major = prof
            .pointer("/fingerprint/browser/major")
            .and_then(Value::as_u64)
            .and_then(|m| u32::try_from(m).ok());
        let kernel_res = self
            .config
            .resolve_kernel_exe_with_major_hint("chroma-", "chrome.exe", kernel_id, fp_major)
            .ok_or_else(|| {
                anyhow!(
                    "未找到可用的 Chroma chrome.exe（当前扫描目录：{}）",
                    self.config.kernels_dir.display()
                )
            })?;
        let chrome_exe = kernel_res.path.clone();
        let mut launch_warnings: Vec<String> = Vec::new();
        if let Some(w) = kernel_pin_warning(&kernel_res) {
            tracing::warn!("profile {profile_id}: {w}");
            launch_warnings.push(w);
        }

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

        let has_px_auth = !px_user.is_empty() || !px_pass.is_empty();
        if has_proxy {
            if !is_safe_proxy_host(px_host) {
                bail!("Invalid proxy host (must be RFC 1123 hostname or IPv4/IPv6 literal)");
            }
            // Every SOCKS5 profile (with or without upstream auth) ALWAYS goes through the local relay, whatever
            // `useLocalTunnel` says: the relay answers UDP ASSOCIATE itself and fails closed into a loopback
            // blackhole when the upstream UDP association fails at runtime. Chroma connecting to the upstream
            // directly would fall back to direct host UDP STUN on any runtime UDP failure (proxy#0).
            if scheme == "socks5" {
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
            } else if scheme == "http" && has_px_auth && use_tunnel {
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
        // Automatic WebRTC spoofs only a FRESHLY resolved exit IP (a stored publicIp is ignored and the mode
        // fails closed to "block"), so only a fresh, non-empty GeoIP IP needs the UDP blackhole sink.
        let needs_standalone_udp_sink = has_proxy
            && !can_use_socks5_udp
            && local_socks_port.is_none()
            && match wr_mode_early.as_str() {
                "off" | "block" => false,
                "manual" => !wr_ip_early.is_empty(),
                _ => resolved_geo.as_ref().map(|g| !g.ip.trim().is_empty()).unwrap_or(false),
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

        let debug_transport = DebugTransport::resolve_for_profile(&prof);
        let instance_gen = next_instance_gen();
        let requested_cdp_port: u16 = 0;
        // Fail closed when no ASCII, short-enough `--kpp` directory exists: Chroma silently ignores an unreadable
        // kpp path and would launch with the REAL fingerprint (runtime-chromium#0).
        let (kpp_dir, temp_kpp_dir) = resolve_ascii_kpp_dir_checked(&pdir, profile_id)?;
        cleanup.temp_kpp_dir = temp_kpp_dir;
        let (opts, ic_dict, mut args) = build_opts_and_flags_with_webrtc(
            &prof,
            &self.config,
            local_socks_port,
            webrtc_udp_sink_port,
            requested_cdp_port,
            &chrome_exe,
            &pdir,
            &kpp_dir,
            resolved_geo.as_ref(),
            effective_udp_ok,
        );
        if debug_transport == DebugTransport::Pipe {
            force_remote_debugging_pipe(&mut args);
        } else {
            force_ephemeral_remote_debugging_port(&mut args);
        }
        let devtools_active_port_file = chromium_user_data_dir_from_args(&args)
            .unwrap_or_else(|| pdir.join("browser"))
            .join("DevToolsActivePort");
        let effective_webrtc = opts.get("webRtc").cloned().unwrap_or(Value::Null);
        let effective_timezone = opts.get("timezone").and_then(Value::as_str).map(String::from);
        for w in chroma_spoofing_warnings(&prof, resolved_geo.as_ref()) {
            if !launch_warnings.contains(&w) {
                launch_warnings.push(w);
            }
        }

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
        // Keep the Preferences layer in sync with the real `--webrtc-ip-handling-policy` switch.
        let disable_non_proxied_udp = chroma_args_disable_non_proxied_udp(&args);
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
        // core-misc#0: both jobs run on the blocking pool under a hard timeout so a hostile imported
        // Cookies DB (recursive VIEW / INSTEAD OF trigger) can never pin a tokio worker. A purge that
        // does not finish in time fails the start (Chrome must not open a DB we are still writing).
        {
            let pdir_job = pdir.clone();
            cleanup.pending_cookies = run_cookie_db_job("read staged session cookies", COOKIE_DB_JOB_TIMEOUT, move || {
                Ok(take_pending_session_cookies_offline(&pdir_job).unwrap_or_default())
            })
            .await
            .unwrap_or_else(|e| {
                tracing::warn!("Staged session cookies for {profile_id} unavailable: {e}");
                Vec::new()
            });
            let pdir_job = pdir.clone();
            run_cookie_db_job("purge stale session cookies", COOKIE_DB_JOB_TIMEOUT, move || {
                let _ = purge_session_cookies_offline(&pdir_job);
                Ok(())
            })
            .await
            .map_err(|e| anyhow!("{e}; the profile's Cookies database looks corrupt or hostile, refusing to launch (fail-closed)"))?;
        }

        // fingerprint#1 / runtime-chromium#0: Chroma always boots on `about:blank`. Every configured
        // http(s) start URL is opened only AFTER the CDP listener owner and the `--kpp` opts are verified,
        // pending cookies are injected, and the emulation keeper has prepared the first page, so the
        // very first real request/paint never runs with host values, missing cookies or no geolocation.
        let (kept_args, deferred_start_urls, engine_boot_blank) = split_deferred_start_urls(args);
        args = kept_args;

        if self.is_start_cancelled(profile_id, start_epoch) {
            return Err(start_conflict(START_CANCELLED_MSG));
        }

        // Never trust a DevToolsActivePort left behind by a previous (crashed) run.
        match fs::remove_file(&devtools_active_port_file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => bail!("Cannot remove stale DevToolsActivePort ({e}); refusing to launch (fail-closed)"),
        }

        // runtime-chromium#11: keep Chroma from appending profile UUIDs / data paths to <kernel>\debug.log.
        let _ = suppress_chroma_kernel_debug_log(&chrome_exe);

        let chroma_headless = prof
            .pointer("/browserSettings/headless")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            || args.iter().any(|a| {
                let low = a.to_ascii_lowercase();
                low == "--headless" || low.starts_with("--headless=")
            });

        let (cdp_port, ws_url, pipe_mux): (u16, String, Option<Arc<DebugPipeMux>>) =
            if debug_transport == DebugTransport::Pipe {
                #[cfg(windows)]
                {
                    let pj = KillOnCloseJob::create();
                    let spawned = spawn_with_debug_pipes(
                        &chrome_exe,
                        &args,
                        &[],
                        false,
                        chroma_headless,
                        self.job.as_deref(),
                        pj.as_ref(),
                    )?;
                    cleanup.instance_job = pj;
                    cleanup.child = Some(ManagedChild::Win32(spawned.child));
                    let mux = Arc::new(DebugPipeMux::from_win32_pipes(
                        PipeMode::Cdp,
                        spawned.parent_read,
                        spawned.parent_write,
                    )?);
                    cleanup.pipe_mux = Some(Arc::clone(&mux));

                    // Wait for Chroma's DevTools pipe handler to accept the initial browser session.
                    let mut probe_ch = {
                        let deadline = Instant::now() + Duration::from_secs(20);
                        let attach_fut = mux.open_browser_client_with_timeout(Duration::from_secs(20));
                        tokio::pin!(attach_fut);
                        let mut poll_tick = tokio::time::interval(Duration::from_millis(80));
                        loop {
                            tokio::select! {
                                res = &mut attach_fut => {
                                    match res {
                                        Ok(ch) => break ch,
                                        Err(e) => {
                                            if let Some(ref mut ch) = cleanup.child {
                                                if let Ok(Some(status)) = ch.try_wait() {
                                                    bail!("Chroma exited immediately with {status}");
                                                }
                                                let _ = ch.kill().await;
                                            }
                                            bail!("Timed out waiting for Chroma debug pipe endpoint: {e}");
                                        }
                                    }
                                }
                                _ = poll_tick.tick() => {
                                    if self.is_start_cancelled(profile_id, start_epoch) {
                                        if let Some(ref mut ch) = cleanup.child {
                                            let _ = ch.kill().await;
                                        }
                                        return Err(start_conflict(START_CANCELLED_MSG));
                                    }
                                    if let Some(ref mut ch) = cleanup.child {
                                        if let Ok(Some(status)) = ch.try_wait() {
                                            bail!("Chroma exited immediately with {status}");
                                        }
                                    }
                                    if Instant::now() >= deadline {
                                        if let Some(ref mut ch) = cleanup.child {
                                            let _ = ch.kill().await;
                                        }
                                        bail!("Timed out waiting for Chroma debug pipe endpoint");
                                    }
                                }
                            }
                        }
                    };
                    match cdp_call_raw(
                        &mut probe_ch,
                        1,
                        None,
                        "Browser.getVersion",
                        json!({}),
                        Duration::from_secs(5),
                    )
                    .await
                    {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => {
                            if let Some(ref mut ch) = cleanup.child {
                                let _ = ch.kill().await;
                            }
                            bail!("Chroma debug pipe Browser.getVersion failed: {e}");
                        }
                        Err(e) => {
                            if let Some(ref mut ch) = cleanup.child {
                                let _ = ch.kill().await;
                            }
                            bail!("Chroma debug pipe readiness check failed: {e}");
                        }
                    }

                    // runtime-chromium#0 backstop over pipe: verify `--kpp` opts loaded cleanly (fail-closed).
                    let kpp_res = verify_kpp_on_ws(&mut probe_ch, &opts, Duration::from_secs(10)).await;
                    let _ = probe_ch.close(None).await;
                    if let Err(e) = kpp_res {
                        if let Some(ref mut ch) = cleanup.child {
                            let _ = ch.kill().await;
                        }
                        tracing::error!("Chroma fingerprint verification failed for {profile_id}: {e}");
                        return Err(e);
                    }
                    (0u16, String::new(), Some(mux))
                }
                #[cfg(not(windows))]
                {
                    bail!("Debug pipe transport is only supported on Windows");
                }
            } else {
                let child = Command::new(&chrome_exe)
                    .args(&args)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?;

                #[cfg(windows)]
                {
                    if let (Some(ref job), Some(pid)) = (&self.job, child.id()) {
                        let _ = job.assign_pid(pid);
                    }
                    let pj = KillOnCloseJob::create();
                    if let (Some(ref job), Some(pid)) = (&pj, child.id()) {
                        let _ = job.assign_pid(pid);
                    }
                    cleanup.instance_job = pj;
                }
                let browser_pid = child.id().unwrap_or(0);
                cleanup.child = Some(ManagedChild::Tokio(child));

                // 1. Wait for Chroma to publish the port it actually bound.
                let deadline = Instant::now() + Duration::from_secs(20);
                let mut endpoint: Option<(u16, String)> = None;
                while Instant::now() < deadline {
                    if self.is_start_cancelled(profile_id, start_epoch) {
                        if let Some(ref mut ch) = cleanup.child {
                            let _ = ch.kill().await;
                        }
                        return Err(start_conflict(START_CANCELLED_MSG));
                    }
                    if let Some(ref mut ch) = cleanup.child {
                        if let Ok(Some(status)) = ch.try_wait() {
                            bail!("Chroma exited immediately with {status}");
                        }
                    }
                    if let Ok(raw) = fs::read_to_string(&devtools_active_port_file) {
                        if let Some(ep) = parse_devtools_active_port(&raw) {
                            endpoint = Some(ep);
                            break;
                        }
                    }
                    sleep(Duration::from_millis(80)).await;
                }
                let Some((cdp_port, browser_ws_path)) = endpoint else {
                    if let Some(ref mut ch) = cleanup.child {
                        let _ = ch.kill().await;
                    }
                    bail!("Timed out waiting for Chroma to publish its DevTools endpoint (DevToolsActivePort)");
                };

                // 2. The loopback listener MUST belong to the browser we just spawned (or its Job Object tree)
                //    before any cookie, proxy credential or spoofing command is sent to it.
                let owner_deadline = Instant::now() + Duration::from_secs(3);
                loop {
                    #[cfg(windows)]
                    let verdict = check_cdp_listener_owner(cdp_port, browser_pid, cleanup.instance_job.as_ref());
                    #[cfg(not(windows))]
                    let verdict: Result<CdpListenerOwnership> = {
                        let _ = browser_pid;
                        Ok(CdpListenerOwnership::Ours)
                    };
                    let fail = match verdict {
                        Ok(CdpListenerOwnership::Ours) => break,
                        Ok(CdpListenerOwnership::Missing) if Instant::now() < owner_deadline => {
                            sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                        Ok(CdpListenerOwnership::Missing) => {
                            format!("Chroma DevTools port {cdp_port} is not listening; refusing to continue (fail-closed)")
                        }
                        Ok(CdpListenerOwnership::Foreign(pid)) => format!(
                            "CDP port {cdp_port} is held by a process outside the launched browser (PID {pid}); refusing to send cookies or spoofing commands (fail-closed)"
                        ),
                        Err(e) => format!("Cannot verify the owner of CDP port {cdp_port}: {e} (fail-closed)"),
                    };
                    if let Some(ref mut ch) = cleanup.child {
                        let _ = ch.kill().await;
                    }
                    bail!("{fail}");
                }

                // 3. Readiness + consistency: `/json/version` on the verified port must report exactly the
                //    browser endpoint Chroma published (never adopt an arbitrary `webSocketDebuggerUrl`).
                let ws_url = format!("ws://127.0.0.1:{cdp_port}{browser_ws_path}");
                let ver_url = format!("http://127.0.0.1:{cdp_port}/json/version");
                let ready_deadline = deadline.max(Instant::now() + Duration::from_secs(5));
                let mut cdp_ready = false;
                while Instant::now() < ready_deadline {
                    if self.is_start_cancelled(profile_id, start_epoch) {
                        if let Some(ref mut ch) = cleanup.child {
                            let _ = ch.kill().await;
                        }
                        return Err(start_conflict(START_CANCELLED_MSG));
                    }
                    if let Ok(resp) = self.http.get(&ver_url).send().await {
                        if resp.status().is_success() {
                            if let Ok(data) = resp.json::<Value>().await {
                                match data.get("webSocketDebuggerUrl").and_then(Value::as_str) {
                                    Some(ws) if ws == ws_url => {
                                        cdp_ready = true;
                                        break;
                                    }
                                    Some(_) => {
                                        if let Some(ref mut ch) = cleanup.child {
                                            let _ = ch.kill().await;
                                        }
                                        bail!("CDP /json/version on port {cdp_port} reported an unexpected browser endpoint; refusing to continue (fail-closed)");
                                    }
                                    None => {}
                                }
                            }
                        }
                    }
                    sleep(Duration::from_millis(120)).await;
                }
                if !cdp_ready {
                    if let Some(ref mut ch) = cleanup.child {
                        let _ = ch.kill().await;
                    }
                    bail!("Timed out waiting for Chrome CDP endpoint on port {cdp_port}");
                }

                // 4. runtime-chromium#0 backstop: Chroma silently runs with the REAL fingerprint when it cannot
                //    read `--kpp` opts. Compare opts-controlled values on the boot page and fail closed.
                if let Err(e) = verify_chroma_kpp_applied(&ws_url, &opts).await {
                    if let Some(ref mut ch) = cleanup.child {
                        let _ = ch.kill().await;
                    }
                    tracing::error!("Chroma fingerprint verification failed for {profile_id}: {e}");
                    return Err(e);
                }
                (cdp_port, ws_url, None)
            };

        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        let cdp_http_url = if cdp_port == 0 {
            String::new()
        } else {
            format!("http://127.0.0.1:{cdp_port}")
        };
        let snap = RunningStatusSnapshot {
            profile_id: profile_id.to_string(),
            cdp_port,
            cdp_http_url,
            cdp_ws_url: ws_url.clone(),
            automation_protocol: "cdp".into(),
            debug_transport: debug_transport.as_str().into(),
            instance_gen,
            kernel_path: chrome_exe.to_string_lossy().into_owned(),
            started_at,
            pid: cleanup.child.as_ref().and_then(ManagedChild::id),
            headless: chroma_headless,
            resolved_geo: resolved_geo.clone(),
            effective_webrtc: effective_webrtc.clone(),
            effective_timezone: effective_timezone.clone(),
            warnings: launch_warnings.clone(),
        };
        if !cleanup.pending_cookies.is_empty() {
            // core-misc#3: one invalid cookie (e.g. a Puppeteer/Playwright string `partitionKey`) must not
            // sink the whole batch: retry one-by-one, drop only rejected cookies, keep session cookies.
            let pending = std::mem::take(&mut cleanup.pending_cookies);
            let outcome = inject_startup_cookies_with_mux(&snap.cdp_ws_url, pipe_mux.as_ref(), &pending).await;
            if outcome.per_cookie_retry {
                tracing::warn!(
                    "Storage.setCookies batch rejected on startup for {profile_id}; retried individually: {} injected, {} dropped as invalid",
                    outcome.injected,
                    outcome.dropped
                );
            }
            if !outcome.remaining.is_empty() {
                tracing::warn!(
                    "Storage.setCookies could not complete on startup for {profile_id}; restoring {} pending cookies",
                    outcome.remaining.len()
                );
                // SQLite work off the async workers, bounded like every other Cookies-DB job.
                let (pdir_job, remaining) = (pdir.clone(), outcome.remaining);
                if let Err(e) = run_cookie_db_job("restore pending session cookies", COOKIE_DB_JOB_TIMEOUT, move || {
                    restore_pending_session_cookies_offline(&pdir_job, &remaining)
                })
                .await
                {
                    tracing::warn!("Restoring pending session cookies for {profile_id} failed: {e}");
                }
            }
        }
        let (emulation_shutdown, keeper_opened_urls) = self
            .spawn_cdp_emulation_keeper_with_mux(
                &snap,
                &prof,
                &deferred_start_urls,
                engine_boot_blank,
                pipe_mux.as_ref(),
            )
            .await;

        if !deferred_start_urls.is_empty() && !keeper_opened_urls {
            if let Err(e) = navigate_deferred_start_urls(
                &snap.cdp_ws_url,
                pipe_mux.as_ref(),
                &deferred_start_urls,
                engine_boot_blank,
            )
            .await
            {
                tracing::warn!("Deferred start page navigation failed for {profile_id}: {e}");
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
                return Err(start_conflict(START_CANCELLED_MSG));
            }
            cleanup.armed = false;
            let inst = RunningInstance {
                profile_id: profile_id.to_string(),
                profile_dir: pdir.clone(),
                child: cleanup.child.take().unwrap(),
                cdp_port,
                cdp_ws_url: ws_url,
                automation_protocol: "cdp".into(),
                debug_transport: debug_transport.as_str().into(),
                instance_gen,
                kernel_path: snap.kernel_path.clone(),
                started_at,
                headless: chroma_headless,
                proxy_tunnel: cleanup.proxy_tunnel.take(),
                webrtc_blackhole_tunnel: cleanup.webrtc_blackhole_tunnel.take(),
                temp_kpp_dir: cleanup.temp_kpp_dir.take(),
                resolved_geo,
                effective_webrtc,
                effective_timezone,
                emulation_shutdown,
                warnings: launch_warnings,
                pipe_mux: cleanup.pipe_mux.take(),
                #[cfg(windows)]
                instance_job: cleanup.instance_job.take(),
            };
            map.insert(profile_id.to_string(), inst);
        }
        // After the `running` guard is released: committed launches only (a cancelled start returned above).
        self.record_successful_open(profile_id).await;

        Ok(snap)
    }

    /// Pure-Rust native Junglefox (custom Firefox) launcher & Juggler WebSocket controller:
    /// writes `user.js`, XOR-encrypted `ic` (via `IC_PATH`), injects `KAMELEO_WEBRTC_ADDR` / `TZ_`,
    /// spawns `firefox.exe -juggler 0 -juggler-token <uuid>` (port announced on stdout; listener ownership
    /// verified before the token is sent; zero `KameleoExtension.xpi` / `geckodriver`),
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
        let fp_major = prof
            .pointer("/fingerprint/browser/major")
            .and_then(Value::as_u64)
            .and_then(|m| u32::try_from(m).ok());
        let kernel_res = self
            .config
            .resolve_kernel_exe_with_major_hint("junglefox-", "firefox.exe", kernel_id, fp_major)
            .ok_or_else(|| {
                anyhow!(
                    "未找到可用的 Junglefox (Firefox) 内核 firefox.exe（当前扫描目录：{}）",
                    self.config.kernels_dir.display()
                )
            })?;
        let firefox_exe = kernel_res.path.clone();
        let mut launch_warnings: Vec<String> = Vec::new();
        if let Some(w) = kernel_pin_warning(&kernel_res) {
            tracing::warn!("profile {profile_id}: {w}");
            launch_warnings.push(w);
        }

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

        let has_px_auth = !px_user.is_empty() || !px_pass.is_empty();
        if has_proxy {
            if !is_safe_proxy_host(px_host) {
                bail!("Invalid proxy host (must be RFC 1123 hostname or IPv4/IPv6 literal)");
            }
            // Firefox/Junglefox has NO native SOCKS5 username/password auth pref, so authenticated
            // SOCKS5 MUST ALWAYS route through our local Rust SOCKS5 relay (even if `useLocalTunnel=false`).
            if scheme == "socks5" && has_px_auth {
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
            } else if scheme == "http" && has_px_auth && use_tunnel {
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

        // Language / timezone (fingerprint#13): `automatic` follows the REAL exit — proxy GeoIP when
        // resolved, the host itself when there is no proxy — and keeps the stored values (with a
        // warning) when a proxy's GeoIP lookup failed. Never invents `America/New_York`.
        let lang_is_auto = sp
            .get("language")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("automatic");
        let host_locale = if lang_is_auto && !has_proxy { jf_host_locale() } else { None };
        let (language, raw_languages) = jf_effective_language(
            sp,
            fp,
            has_proxy,
            resolved_geo.as_ref().map(|g| (g.language.as_str(), g.languages.as_str())),
            host_locale.as_deref(),
        );
        // Same clean tag / list rules as Chroma (no `;q=` weights, whitespace or duplicates in
        // navigator.language(s); `intl.accept_languages` makes Firefox derive the q-weighted header itself).
        let language = primary_language_tag(&language).unwrap_or_else(|| "en-US".to_string());
        let languages = chroma_navigator_languages(&raw_languages, &language);

        let tz_mode = sp.pointer("/timezone/mode").and_then(Value::as_str).unwrap_or("manual").to_ascii_lowercase();
        let (tz_val, tz_warning) = jf_validated_timezone(
            sp,
            fp,
            has_proxy,
            resolved_geo.as_ref().map(|g| g.timezone.as_str()),
        );
        if let Some(w) = tz_warning {
            tracing::warn!("Junglefox {profile_id}: {w}");
            launch_warnings.push(w);
        }
        // The timezone fallbacks are reported by `jf_validated_timezone` itself (Chroma's wording); the
        // language one separately, exactly like Chroma's `resolve_automatic_language`.
        if let Some(w) = jf_automatic_language_warning(
            lang_is_auto,
            has_proxy,
            resolved_geo.as_ref().map(|g| g.language.as_str()),
            &language,
        ) {
            tracing::warn!("Junglefox {profile_id}: {w}");
            launch_warnings.push(w);
        }
        if tz_val.is_none() && tz_mode == "manual" {
            tracing::warn!("Junglefox {profile_id}: manual timezone has no usable value; using the host timezone");
        }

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
        // `automatic` prefers the freshly resolved proxy exit IP and never reuses a (possibly stale)
        // stored `publicIp`; proxy without a fresh resolution fails closed to `block` (ui#1).
        let wr_opt: Value = jf_effective_webrtc(
            &wr_mode,
            wr_ip,
            is_socks_transport,
            has_proxy,
            resolved_geo.as_ref().map(|g| g.ip.as_str()),
        );
        let wr_is_block = wr_opt.as_str() == Some("block");
        // Same launch warning as Chroma when that `block` is the fail-closed answer to a failed GeoIP lookup.
        if let Some(w) =
            jf_webrtc_fail_closed_warning(&wr_mode, has_proxy, resolved_geo.as_ref().map(|g| g.ip.as_str()))
        {
            tracing::warn!("Junglefox {profile_id}: {w}");
            launch_warnings.push(w);
        }

        let canvas_mode = sp.get("canvas").and_then(Value::as_str).unwrap_or("intelligent").to_ascii_lowercase();
        let webgl_mode = sp.get("webgl").and_then(Value::as_str).unwrap_or("off").to_ascii_lowercase();
        // Same normalization as Chroma: trimmed, case-insensitive, unknown values fail closed to noise.
        let audio_mode = normalized_audio_mode(sp.get("audio"));
        if let Some(w) = unknown_audio_mode_warning(sp.get("audio")) {
            tracing::warn!("Junglefox {profile_id}: {w}");
            launch_warnings.push(w);
        }
        if audio_mode == "block" {
            launch_warnings.push(
                "audio block: Junglefox cannot disable Web Audio; the audio fingerprint is protected with noise and audio output is muted instead"
                    .into(),
            );
        }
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

        // Intelligent Canvas encrypted `ic` file (same XOR key as Chroma, passed via `IC_PATH`). Firefox's
        // content sandbox `read_path_whitelist` needs a clean ASCII path: when none exists Intelligent Canvas
        // is skipped (plain canvas noise stays on) and a launch warning is recorded.
        let wants_ic = canvas_mode == "intelligent" && self.config.has_cdb();
        let kpp_dir: Option<PathBuf> = if wants_ic {
            match resolve_ascii_kpp_dir_checked(&pdir, profile_id) {
                Ok((dir, temp)) => {
                    cleanup.temp_kpp_dir = temp;
                    Some(dir)
                }
                Err(e) => {
                    let w = format!("intelligent canvas disabled (canvas noise kept): {e}");
                    tracing::warn!("Junglefox {profile_id}: {w}");
                    launch_warnings.push(w);
                    None
                }
            }
        } else {
            None
        };
        let ic_dict = if let Some(ref _dir) = kpp_dir {
            Some(build_intelligent_canvas_dict(
                self.config.c_db_path.as_deref(),
                &canvas_seed_for(prof, profile_id),
                &os_family,
                "firefox",
                gl_vendor,
                gl_renderer,
            ))
        } else {
            None
        };
        let ic_file_path: Option<PathBuf> = if let (Some(ic), Some(kpp_dir)) = (ic_dict.as_ref(), kpp_dir.as_ref()) {
            let ic_enc = xor_crypt(serde_json::to_string(ic)?.as_bytes());
            fs::write(pdir.join("ic"), &ic_enc)?;
            let target = kpp_dir.join("ic");
            if *kpp_dir != pdir {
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
        // UA always follows the kernel that actually runs (also when a pinned kernel was substituted).
        let mut ua_full: String = fp
            .pointer("/userAgent/full")
            .and_then(Value::as_str)
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .collect();
        if ua_full.is_empty() {
            let ff_os_tok = match os_family.as_str() {
                "macos" => "Macintosh; Intel Mac OS X 10.15",
                "linux" => "X11; Linux x86_64",
                _ => "Windows NT 10.0; Win64; x64",
            };
            ua_full = format!("Mozilla/5.0 ({ff_os_tok}; rv:{actual_ff_major}.0) Gecko/20100101 Firefox/{actual_ff_major}.0");
        } else if let Some(old_m) = fp.pointer("/browser/major").and_then(Value::as_u64).map(|v| v as u32) {
            if old_m != actual_ff_major && old_m > 0 {
                ua_full = ua_full
                    .replace(&format!("rv:{old_m}.0"), &format!("rv:{actual_ff_major}.0"))
                    .replace(&format!("Firefox/{old_m}.0"), &format!("Firefox/{actual_ff_major}.0"));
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
        let mut user_js = build_junglefox_user_js_with_audio(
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
        // Fingerprint identity prefs (appended AFTER custom prefs so they always win): consistent
        // UA / appVersion / oscpu / platform in pages AND workers, native q-weighted Accept-Language
        // via `intl.accept_languages`, and the fingerprint devicePixelRatio (unless screen spoofing is off).
        let jf_dpr: Option<f64> = {
            let scr_mode = sp.pointer("/screen/mode").and_then(Value::as_str).unwrap_or("automatic").to_ascii_lowercase();
            // `layout.css.devPixelsPerPx` also scales the browser UI: headful users on a low-DPI monitor can
            // opt out per profile with additionalOptions `kameleo:emulateDevicePixelRatio=false` (the pref
            // is then reset to the system DPI, so devicePixelRatio becomes the host's).
            if scr_mode == "off" || get_additional_bool_option(bs, "kameleo:emulateDevicePixelRatio") == Some(false) {
                None
            } else {
                let fp_dpr = fp.pointer("/screen/devicePixelRatio").and_then(Value::as_f64);
                let v = if scr_mode == "manual" {
                    sp.pointer("/screen/devicePixelRatio").and_then(Value::as_f64).or(fp_dpr)
                } else {
                    fp_dpr
                };
                Some(v.unwrap_or(1.0))
            }
        };
        user_js.push_str(&build_junglefox_fingerprint_prefs(
            &os_family,
            &ua_full,
            platform_str,
            os_cpu,
            &languages,
            jf_dpr,
        ));
        // fingerprint#10: Junglefox cannot spoof Web Speech voices, so the synth stays disabled by default
        // (it would list the HOST's SAPI voices, e.g. Chinese voices on an en-US profile). Windows profiles
        // whose host voice set is acceptable can opt in with additionalOptions `kameleo:hostSpeechVoices=true`
        // (real Firefox exposes `speechSynthesis` with the OS voices); other OS families never get host voices.
        if os_family == "windows" && get_additional_bool_option(bs, "kameleo:hostSpeechVoices") == Some(true) {
            push_ff_pref(&mut user_js, "media.webspeech.synth.enabled", &json!(true));
        }
        if let Some(bms) = bs.get("bookmarks").and_then(Value::as_array) {
            if let Some(bm_html) = prepare_junglefox_bookmarks_html(&pdir, &browser_dir, bms) {
                push_ff_pref(
                    &mut user_js,
                    "browser.bookmarks.file",
                    &json!(bm_html.to_string_lossy().into_owned()),
                );
                push_ff_pref(&mut user_js, "browser.places.importBookmarksHTML", &json!(true));
                push_ff_pref(&mut user_js, "browser.toolbars.bookmarks.visibility", &json!("always"));
            }
        }
        fs::write(browser_dir.join("user.js"), user_js)?;
        // round-3 T11: no session restore (it raced with the start page / first automation navigation and
        // brought back the previous run's session cookies).
        let purged = purge_junglefox_session_restore(&browser_dir);
        if purged > 0 {
            tracing::debug!("Junglefox {profile_id}: removed {purged} saved-session file(s) before launch");
        }

        // 5. Consume pending offline cookies & purge stale Firefox session cookies before launch.
        //    core-misc#0: both run on the blocking pool under a hard timeout; a purge that does not finish
        //    fails the start (Firefox must not open a cookie DB we are still writing).
        {
            let pdir_job = pdir.clone();
            cleanup.pending_cookies = run_cookie_db_job("read staged session cookies", COOKIE_DB_JOB_TIMEOUT, move || {
                Ok(take_pending_session_cookies_offline(&pdir_job).unwrap_or_default())
            })
            .await
            .unwrap_or_else(|e| {
                tracing::warn!("Staged session cookies for {profile_id} unavailable: {e}");
                Vec::new()
            });
            let pdir_job = pdir.clone();
            run_cookie_db_job("purge stale session cookies", COOKIE_DB_JOB_TIMEOUT, move || {
                let _ = purge_session_cookies_offline(&pdir_job);
                Ok(())
            })
            .await
            .map_err(|e| anyhow!("{e}; the profile's cookie database looks corrupt or hostile, refusing to launch (fail-closed)"))?;
        }

        // 6. Launch `firefox.exe` with either portless `-juggler-pipe` (Windows default) or
        //    legacy ephemeral loopback `-juggler 0 -juggler-token <uuid>`.
        let debug_transport = DebugTransport::resolve_for_profile(prof);
        let is_pipe_mode = debug_transport == DebugTransport::Pipe;
        let instance_gen = next_instance_gen();
        let jf_headless = bs.get("headless").and_then(Value::as_bool).unwrap_or(false);

        let mut ff_args: Vec<String> = vec![
            "-no-remote".into(),
            "-wait-for-browser".into(),
            "-profile".into(),
            browser_dir.to_string_lossy().into_owned(),
            "-remote-debugging-off".into(),
        ];
        let juggler_token = if is_pipe_mode {
            ff_args.push("-juggler-pipe".into());
            String::new()
        } else {
            let tok = uuid::Uuid::new_v4().to_string(); // 36 chars (> 35 required by Juggler.js!)
            ff_args.push("-juggler".into());
            ff_args.push("0".into());
            ff_args.push("-juggler-token".into());
            ff_args.push(tok.clone());
            tok
        };
        if jf_headless {
            ff_args.push("-headless".into());
        }
        if let Some(extras) = bs.get("arguments").and_then(Value::as_array) {
            for extra in extras.iter().filter_map(Value::as_str) {
                if let Some(safe) = normalize_firefox_extra_arg(extra) {
                    ff_args.push(safe);
                }
            }
        }

        if self.is_start_cancelled(profile_id, start_epoch) {
            return Err(start_conflict(START_CANCELLED_MSG));
        }

        let (juggler_port, juggler_ws_url, mut ws, pipe_mux): (
            u16,
            String,
            BrowserChannel,
            Option<Arc<DebugPipeMux>>,
        ) = if is_pipe_mode {
            #[cfg(windows)]
            {
                let mut env_overrides: Vec<(String, String)> = vec![
                    ("MOZ_LAUNCHER_PROCESS".into(), "0".into()),
                    ("MOZ_NO_REMOTE".into(), "1".into()),
                    ("MOZ_REMOTE_SETTINGS_DEVTOOLS".into(), "1".into()),
                    ("MOZ_DISABLE_GPU_SANDBOX".into(), "1".into()),
                ];
                if let Some(ref icp) = ic_file_path {
                    env_overrides.push((
                        "IC_PATH".into(),
                        AsRef::<Path>::as_ref(icp).to_string_lossy().into_owned(),
                    ));
                }
                if let Some(wr_s) = wr_opt.as_str() {
                    env_overrides.push(("KAMELEO_WEBRTC_ADDR".into(), wr_s.to_string()));
                }
                if let Some(ref tz) = tz_val {
                    env_overrides.push(("TZ_".into(), tz.clone()));
                }
                if jf_headless {
                    if let Some((hw, hh)) = jf_headless_screen_px(fp, sp, jf_dpr) {
                        env_overrides.push(("MOZ_HEADLESS_WIDTH".into(), hw.to_string()));
                        env_overrides.push(("MOZ_HEADLESS_HEIGHT".into(), hh.to_string()));
                    }
                }
                let pj = KillOnCloseJob::create();
                let spawned = spawn_with_debug_pipes(
                    &firefox_exe,
                    &ff_args,
                    &env_overrides,
                    true,
                    jf_headless,
                    self.job.as_deref(),
                    pj.as_ref(),
                )?;
                cleanup.instance_job = pj;
                cleanup.child = Some(ManagedChild::Win32(spawned.child));
                let (ready_tx, mut ready_rx) = tokio::sync::mpsc::channel::<()>(2);
                if let Some(out_h) = spawned.stdout_read {
                    spawn_stdio_drain_and_scan(
                        out_h,
                        "Juggler listening to the pipe",
                        ready_tx.clone(),
                    );
                }
                if let Some(err_h) = spawned.stderr_read {
                    spawn_stdio_drain_and_scan(
                        err_h,
                        "Juggler listening to the pipe",
                        ready_tx.clone(),
                    );
                }
                drop(ready_tx);

                let mux = Arc::new(DebugPipeMux::from_win32_pipes(
                    PipeMode::Juggler,
                    spawned.parent_read,
                    spawned.parent_write,
                )?);
                cleanup.pipe_mux = Some(Arc::clone(&mux));

                let deadline = Instant::now() + Duration::from_secs(25);
                let mut announced = false;
                while Instant::now() < deadline {
                    if self.is_start_cancelled(profile_id, start_epoch) {
                        if let Some(ref mut ch) = cleanup.child {
                            let _ = ch.kill().await;
                        }
                        return Err(start_conflict(START_CANCELLED_MSG));
                    }
                    if let Some(ref mut ch) = cleanup.child {
                        if let Ok(Some(status)) = ch.try_wait() {
                            bail!("Junglefox exited immediately with {status}");
                        }
                    }
                    match tokio::time::timeout(Duration::from_millis(120), ready_rx.recv()).await {
                        Ok(Some(())) => {
                            announced = true;
                            break;
                        }
                        Ok(None) => sleep(Duration::from_millis(120)).await,
                        Err(_) => {}
                    }
                }
                if !announced {
                    if let Some(ref mut ch) = cleanup.child {
                        let _ = ch.kill().await;
                    }
                    bail!("Timed out waiting for Junglefox to announce 'Juggler listening to the pipe'");
                }
                let boot_client = mux.open_juggler_bootstrap_client().await?;
                (0u16, String::new(), BrowserChannel::Pipe(boot_client), Some(mux))
            }
            #[cfg(not(windows))]
            {
                bail!("Debug pipe transport is only supported on Windows");
            }
        } else {
            let mut cmd = Command::new(&firefox_exe);
            // Keep Firefox renderer Content Sandbox ENABLED (never set MOZ_DISABLE_CONTENT_SANDBOX=1);
            // keep MOZ_DISABLE_GPU_SANDBOX=1 only for GUI WebGL compatibility on elevated Windows hosts.
            cmd.args(&ff_args)
                .env("MOZ_NO_REMOTE", "1")
                .env("MOZ_REMOTE_SETTINGS_DEVTOOLS", "1")
                .env("MOZ_DISABLE_GPU_SANDBOX", "1")
                // Piped (and drained for the process lifetime) so we can read Junglefox's own
                // `Juggler listening on ws://127.0.0.1:<port>/<token>` announcement.
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if let Some(ref icp) = ic_file_path {
                cmd.env("IC_PATH", icp);
            }
            if let Some(wr_s) = wr_opt.as_str() {
                cmd.env("KAMELEO_WEBRTC_ADDR", wr_s);
            }
            if let Some(ref tz) = tz_val {
                cmd.env("TZ_", tz);
            }
            // Headless Firefox sizes its window to the virtual headless screen (default 1366x768 device px), so a
            // spoofed 1366x768 screen with a 720 px work area reported outerHeight 768 > availHeight 720. Size the
            // virtual screen to the spoofed AVAILABLE area in device pixels (rounded down) instead.
            if jf_headless {
                if let Some((hw, hh)) = jf_headless_screen_px(fp, sp, jf_dpr) {
                    cmd.env("MOZ_HEADLESS_WIDTH", hw.to_string());
                    cmd.env("MOZ_HEADLESS_HEIGHT", hh.to_string());
                }
            }

            let mut child = cmd.spawn()?;

            #[cfg(windows)]
            {
                if let (Some(ref job), Some(pid)) = (&self.job, child.id()) {
                    let _ = job.assign_pid(pid);
                }
                let pj = KillOnCloseJob::create();
                if let (Some(ref job), Some(pid)) = (&pj, child.id()) {
                    let _ = job.assign_pid(pid);
                }
                cleanup.instance_job = pj;
            }
            let (port_tx, mut port_rx) = tokio::sync::mpsc::channel::<u16>(2);
            if let Some(out) = child.stdout.take() {
                tokio::spawn(jf_scan_juggler_output(out, juggler_token.clone(), port_tx.clone()));
            }
            if let Some(err) = child.stderr.take() {
                tokio::spawn(jf_scan_juggler_output(err, juggler_token.clone(), port_tx.clone()));
            }
            drop(port_tx);
            let child_pid = child.id();
            cleanup.child = Some(ManagedChild::Tokio(child));

            // 7. Wait for Junglefox to announce the Juggler port it bound, verify the listening socket is
            //    owned by OUR spawned process tree (per-instance Job Object / launcher child), and only
            //    then connect with the secret token (`ws://127.0.0.1:{juggler_port}/{juggler_token}`).
            //    Fail closed: no token, proxy credentials or spoofing options go to an unverified endpoint.
            let deadline = Instant::now() + Duration::from_secs(25);
            let mut announced_port: Option<u16> = None;
            let mut owner_verified = false;
            let mut ws_opt = None;
            while Instant::now() < deadline {
                if self.is_start_cancelled(profile_id, start_epoch) {
                    if let Some(ref mut ch) = cleanup.child {
                        let _ = ch.kill().await;
                    }
                    return Err(start_conflict(START_CANCELLED_MSG));
                }
                if let Some(ref mut ch) = cleanup.child {
                    if let Ok(Some(status)) = ch.try_wait() {
                        bail!("Junglefox exited immediately with {status}");
                    }
                }
                let Some(port) = announced_port else {
                    match tokio::time::timeout(Duration::from_millis(150), port_rx.recv()).await {
                        Ok(Some(p)) => announced_port = Some(p),
                        Ok(None) => sleep(Duration::from_millis(150)).await,
                        Err(_) => {}
                    }
                    continue;
                };
                if !owner_verified {
                    #[cfg(windows)]
                    let job_handle: Option<isize> = cleanup.instance_job.as_ref().map(KillOnCloseJob::raw_handle);
                    #[cfg(not(windows))]
                    let job_handle: Option<isize> = None;
                    match jf_check_juggler_listener(port, child_pid, job_handle) {
                        Ok(true) => owner_verified = true,
                        Ok(false) => {
                            sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                        Err(err) => {
                            if let Some(ref mut ch) = cleanup.child {
                                let _ = ch.kill().await;
                            }
                            bail!("Refusing to connect to Junglefox Juggler endpoint: {err}");
                        }
                    }
                }
                let url = format!("ws://127.0.0.1:{port}/{juggler_token}");
                if let Ok(ws) = connect_cdp_ws(&url, Duration::from_millis(800)).await {
                    ws_opt = Some(ws);
                    break;
                }
                sleep(Duration::from_millis(150)).await;
            }

            let (Some(juggler_port), Some(ws)) = (announced_port, ws_opt) else {
                if let Some(ref mut ch) = cleanup.child {
                    let _ = ch.kill().await;
                }
                match announced_port {
                    None => bail!("Timed out waiting for Junglefox to announce its Juggler endpoint"),
                    Some(p) if !owner_verified => {
                        bail!("Timed out verifying ownership of the Junglefox Juggler listener on port {p}")
                    }
                    Some(p) => bail!("Timed out waiting for Junglefox Juggler endpoint on port {p}"),
                }
            };
            let juggler_ws_url = format!("ws://127.0.0.1:{juggler_port}/{juggler_token}");
            (juggler_port, juggler_ws_url, BrowserChannel::Ws(Box::new(ws)), None)
        };

        // 8. Apply full Juggler RPC spoofing sequence (matches `client-browser-interactor-junglefox.dll`)
        let mut rpc_id: u64 = 1;
        let mut next_rpc_id = || {
            let cur = rpc_id;
            rpc_id += 1;
            cur
        };

        // 8a. Enable browser domain:
        //     - In `"pipe"` mode: `attachToDefaultContext=true` once so `JugglerPipeMux` records the
        //       initial target/frame/context/`Page.ready` shadow state and replays it to every later client.
        //     - In `"port"` mode: `attachToDefaultContext=false` so external Juggler/Playwright clients
        //       can attach cleanly without hitting `double-register for namespace page`.
        //     Also enforce critical security prefs via `userPrefs` AFTER `playwright.cfg` AutoConfig runs
        //     (`playwright.cfg` sets `security.fileuri.strict_origin_policy=false` which overrides `user.js`!).
        //     It waits for the browser's startup to complete, so it gets a longer timeout than other RPCs.
        cdp_rpc_with_timeout(
            &mut ws,
            next_rpc_id(),
            "Browser.enable",
            json!({
                "attachToDefaultContext": is_pipe_mode,
                "userPrefs": [
                    {"name": "security.fileuri.strict_origin_policy", "value": true},
                    {"name": "xpinstall.signatures.required", "value": true},
                    {"name": "xpinstall.whitelist.required", "value": true}
                ]
            }),
            JUGGLER_BOOTSTRAP_ENABLE_TIMEOUT,
        )
        .await?;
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
            if !px_user.is_empty() || !px_pass.is_empty() {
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
            // Exactly what real Firefox derives from `intl.accept_languages` (q-weighted, fingerprint#14)
            json!({"headers": [{"name": "Accept-Language", "value": firefox_accept_language_header(&languages)}], "fromKameleo": true}),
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
        // `block` only mutes output on Junglefox (`media.volume_scale`), so it keeps the noise on as well.
        spoof_map.insert("audioNoise".into(), json!(jf_audio_noise_enabled(audio_mode)));
        spoof_map.insert("profileId".into(), json!(kernel_profile_id(prof, profile_id)));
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
                    let (pdir_job, pending) = (pdir.clone(), cleanup.pending_cookies.clone());
                    if let Err(e) = run_cookie_db_job("restore pending session cookies", COOKIE_DB_JOB_TIMEOUT, move || {
                        restore_pending_session_cookies_offline(&pdir_job, &pending)
                    })
                    .await
                    {
                        tracing::warn!("Restoring pending session cookies for {profile_id} failed: {e}");
                    }
                }
            }
            cleanup.pending_cookies.clear();
        }

        // 8e-2. Install safe local Firefox extensions (`.xpi` or unpacked extension dirs with manifest.json)
        if let Some(exts) = bs.get("extensions").and_then(Value::as_array) {
            let clean_browser_dir = to_clean_absolute_dir(&browser_dir)
                .to_string_lossy()
                .into_owned();
            for ext in exts.iter().filter_map(Value::as_str) {
                if !is_safe_local_extension_path(ext) {
                    continue;
                }
                let ep = Path::new(ext.trim());
                let valid_ff_ext = (ep.is_file()
                    && ep
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("xpi"))
                        .unwrap_or(false))
                    || (ep.is_dir() && ep.join("manifest.json").is_file());
                if !valid_ff_ext {
                    continue;
                }
                let abs_ext = to_clean_absolute_dir(ep).to_string_lossy().into_owned();
                if let Err(err) = cdp_rpc(
                    &mut ws,
                    next_rpc_id(),
                    "Kameleo.installExtensions",
                    json!({
                        "profileDirectory": clean_browser_dir,
                        "kameleoExtensionPath": abs_ext,
                        "extensions": []
                    }),
                )
                .await
                {
                    tracing::warn!("Junglefox Kameleo.installExtensions failed for '{abs_ext}': {err}");
                }
            }
        }

        // 8f. Invoke `Kameleo.startPage` on the non-attached bootstrap WS and close it cleanly FIRST
        //     (Juggler must not have two concurrent BrowserHandler WebSockets racing on startup).
        let explicit_start = bs
            .get("startPage")
            .and_then(Value::as_str)
            .and_then(normalize_startup_url);
        let mut extra_urls: Vec<String> = Vec::new();
        if let Some(surls) = bs.get("startupUrls").and_then(Value::as_array) {
            for u in surls.iter().filter_map(Value::as_str).filter_map(normalize_startup_url) {
                if !extra_urls.contains(&u) {
                    extra_urls.push(u);
                }
            }
        }
        let start_page = match explicit_start {
            Some(sp_url) => {
                extra_urls.retain(|u| u != &sp_url);
                sp_url
            }
            None if !extra_urls.is_empty() => extra_urls.remove(0),
            None => "about:blank".into(),
        };
        let _ = cdp_rpc(&mut ws, next_rpc_id(), "Kameleo.startPage", json!(start_page)).await;
        let _ = ws.close(None).await;

        // Open any additional `browserSettings.startupUrls` sequentially over a dedicated short-lived WS
        // AFTER bootstrap `ws` is closed, then close cleanly so all PageHandlers are unregistered.
        if !extra_urls.is_empty() {
            use tokio_tungstenite::tungstenite::Message as TungMsg;
            sleep(Duration::from_millis(80)).await;
            if let Ok(mut tab_ws) =
                open_bootstrap_channel(&juggler_ws_url, pipe_mux.as_ref(), Duration::from_secs(5)).await
            {
                let mut tid_seq: u64 = 1000;
                let mut next_tid = || {
                    let c = tid_seq;
                    tid_seq += 1;
                    c
                };
                if cdp_rpc(
                    &mut tab_ws,
                    next_tid(),
                    "Browser.enable",
                    json!({"attachToDefaultContext": true}),
                )
                .await
                .is_ok()
                {
                    for extra_url in &extra_urls {
                        let req_id = next_tid();
                        let _ = tab_ws
                            .send(TungMsg::Text(
                                json!({"id": req_id, "method": "Browser.newPage", "params": {}})
                                    .to_string()
                                    .into(),
                            ))
                            .await;
                        let mut new_target_id: Option<String> = None;
                        let mut target_to_session: HashMap<String, String> = HashMap::new();
                        let mut session_to_frame: HashMap<String, String> = HashMap::new();
                        let wait_dl = Instant::now() + Duration::from_secs(6);
                        while Instant::now() < wait_dl {
                            let rem = wait_dl.saturating_duration_since(Instant::now());
                            let Ok(Some(Ok(msg))) = tokio::time::timeout(rem, tab_ws.next()).await else {
                                break;
                            };
                            let TungMsg::Text(txt) = msg else { continue };
                            let Ok(val) = serde_json::from_str::<Value>(&txt) else { continue };
                            if val.get("id").and_then(Value::as_u64) == Some(req_id) {
                                new_target_id = val
                                    .pointer("/result/targetId")
                                    .and_then(Value::as_str)
                                    .map(String::from);
                            } else if val.get("method").and_then(Value::as_str) == Some("Browser.attachedToTarget") {
                                if let (Some(tid), Some(sid)) = (
                                    val.pointer("/params/targetInfo/targetId").and_then(Value::as_str),
                                    val.pointer("/params/sessionId").and_then(Value::as_str),
                                ) {
                                    target_to_session.insert(tid.to_string(), sid.to_string());
                                }
                            } else if val.get("method").and_then(Value::as_str) == Some("Page.frameAttached") {
                                let is_main = val
                                    .pointer("/params/parentFrameId")
                                    .map(Value::is_null)
                                    .unwrap_or(true);
                                if is_main {
                                    if let (Some(sid), Some(fid)) = (
                                        val.get("sessionId").and_then(Value::as_str),
                                        val.pointer("/params/frameId").and_then(Value::as_str),
                                    ) {
                                        session_to_frame.entry(sid.to_string()).or_insert_with(|| fid.to_string());
                                    }
                                }
                            }
                            if let Some(ref tid) = new_target_id {
                                if let Some(sid) = target_to_session.get(tid) {
                                    if let Some(fid) = session_to_frame.get(sid) {
                                        let nav_id = next_tid();
                                        let _ = tab_ws
                                            .send(TungMsg::Text(
                                                json!({
                                                    "id": nav_id,
                                                    "method": "Page.navigate",
                                                    "sessionId": sid,
                                                    "params": {"frameId": fid, "url": extra_url}
                                                })
                                                .to_string()
                                                .into(),
                                            ))
                                            .await;
                                        let ack_dl = Instant::now() + Duration::from_secs(3);
                                        while Instant::now() < ack_dl {
                                            let rem2 = ack_dl.saturating_duration_since(Instant::now());
                                            let Ok(Some(Ok(m2))) = tokio::time::timeout(rem2, tab_ws.next()).await else {
                                                break;
                                            };
                                            if let TungMsg::Text(t2) = m2 {
                                                if let Ok(v2) = serde_json::from_str::<Value>(&t2) {
                                                    if v2.get("id").and_then(Value::as_u64) == Some(nav_id) {
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                let _ = tab_ws.close(None).await;
                sleep(Duration::from_millis(80)).await;
            }
        }

        let started_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        let cdp_http_url = if juggler_port == 0 {
            String::new()
        } else {
            format!("http://127.0.0.1:{juggler_port}")
        };
        let snap = RunningStatusSnapshot {
            profile_id: profile_id.to_string(),
            cdp_port: juggler_port,
            cdp_http_url,
            cdp_ws_url: juggler_ws_url.clone(),
            automation_protocol: "juggler".into(),
            debug_transport: debug_transport.as_str().into(),
            instance_gen,
            kernel_path: firefox_exe.to_string_lossy().into_owned(),
            started_at,
            pid: cleanup.child.as_ref().and_then(ManagedChild::id),
            headless: jf_headless,
            resolved_geo: resolved_geo.clone(),
            effective_webrtc: wr_opt.clone(),
            effective_timezone: tz_val.clone(),
            warnings: launch_warnings.clone(),
        };
        {
            let mut map = self.running.lock().unwrap();
            if self.is_start_cancelled(profile_id, start_epoch) {
                drop(map);
                if let Some(ref mut ch) = cleanup.child {
                    let _ = ch.kill().await;
                }
                return Err(start_conflict(START_CANCELLED_MSG));
            }
            cleanup.armed = false;
            let inst = RunningInstance {
                profile_id: profile_id.to_string(),
                profile_dir: pdir,
                child: cleanup.child.take().unwrap(),
                cdp_port: juggler_port,
                cdp_ws_url: juggler_ws_url,
                automation_protocol: "juggler".into(),
                debug_transport: debug_transport.as_str().into(),
                instance_gen,
                kernel_path: snap.kernel_path.clone(),
                started_at,
                headless: jf_headless,
                proxy_tunnel: cleanup.proxy_tunnel.take(),
                webrtc_blackhole_tunnel: None,
                temp_kpp_dir: cleanup.temp_kpp_dir.take(),
                resolved_geo,
                effective_webrtc: wr_opt,
                effective_timezone: tz_val,
                emulation_shutdown: None,
                warnings: launch_warnings,
                pipe_mux: cleanup.pipe_mux.take(),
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
    #[cfg_attr(not(test), allow(dead_code))]
    async fn spawn_cdp_emulation_keeper(
        &self,
        snap: &RunningStatusSnapshot,
        prof: &Value,
        deferred_start_urls: &[String],
        engine_boot_blank: bool,
    ) -> (Option<oneshot::Sender<()>>, bool) {
        self.spawn_cdp_emulation_keeper_with_mux(snap, prof, deferred_start_urls, engine_boot_blank, None)
            .await
    }

    async fn spawn_cdp_emulation_keeper_with_mux(
        &self,
        snap: &RunningStatusSnapshot,
        prof: &Value,
        deferred_start_urls: &[String],
        engine_boot_blank: bool,
        pipe_mux: Option<&Arc<DebugPipeMux>>,
    ) -> (Option<oneshot::Sender<()>>, bool) {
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
        let is_mobile = profile_is_mobile_device(prof);
        if geo_coords.is_none() && !is_mobile {
            return (None, false);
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

        let Ok(mut ws) = open_bootstrap_channel(&snap.cdp_ws_url, pipe_mux, Duration::from_secs(5)).await else {
            return (None, false);
        };

        /// Mutable keeper state shared by the init phase and the background loop.
        struct KeeperState {
            next_id: u64,
            geo_coords: Option<(f64, f64, f64)>,
            mobile_cfg: Option<MobileEmulCfg>,
            /// Command ids still awaiting a reply (only waited on during the init phase).
            pending_ack_ids: HashSet<u64>,
            /// Prepared top-level pages: (targetId, sessionId, url at attach time).
            prepared_pages: Vec<(String, String, String)>,
            /// `Target.createTarget` command id -> deferred start URL for that new tab.
            create_cmds: HashMap<u64, String>,
            /// targetId -> deferred start URL when `createTarget` replied before the tab attached.
            nav_for_target: HashMap<String, String>,
            /// Preparation command id -> (session it was sent on, method).
            cmd_session: HashMap<u64, (String, &'static str)>,
            /// Session -> number of unacknowledged preparation commands.
            session_pending: HashMap<String, usize>,
            /// Sessions to navigate once their preparation is acknowledged: (url, queued at).
            nav_waiting: HashMap<String, (String, Instant)>,
            /// Engine-initiated `Page.navigate` command id -> session.
            nav_cmds: HashMap<u64, String>,
            /// Sessions whose boot `about:blank` history entry is still to be dropped: (attempts, since).
            reset_waiting: HashMap<String, (u32, Instant)>,
            /// `Page.resetNavigationHistory` command id -> session.
            reset_cmds: HashMap<u64, String>,
            /// While the start tabs are being opened: newly attached PAUSED pages are not resumed by
            /// `prepare_target`; `open_start_urls` resumes each one once its overrides are acknowledged.
            hold_page_resume: bool,
            /// Paused page sessions whose `Runtime.runIfWaitingForDebugger` is still held back.
            held_resumes: Vec<String>,
            /// Command ids whose full reply the init phase waits for, and the replies received.
            want_reply: HashSet<u64>,
            replies: HashMap<u64, Value>,
        }

        async fn send_cmd<S>(
            ws: &mut S,
            next_id: &mut u64,
            session_id: Option<&str>,
            method: &str,
            params: Value,
        ) -> Option<u64>
        where
            S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
        {
            let id = *next_id;
            *next_id += 1;
            let mut req = json!({ "id": id, "method": method, "params": params });
            if let Some(sid) = session_id {
                req["sessionId"] = json!(sid);
            }
            ws.send(Message::Text(req.to_string().into())).await.ok().map(|_| id)
        }

        /// Send a preparation command whose acknowledgement gates engine-initiated navigation of `sid`.
        async fn send_prep<S>(ws: &mut S, st: &mut KeeperState, sid: &str, method: &'static str, params: Value)
        where
            S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
        {
            if let Some(id) = send_cmd(ws, &mut st.next_id, Some(sid), method, params).await {
                st.pending_ack_ids.insert(id);
                st.cmd_session.insert(id, (sid.to_string(), method));
                *st.session_pending.entry(sid.to_string()).or_insert(0) += 1;
            }
        }

        /// Run the engine-initiated (deferred start URL) navigation of `sid` only once every
        /// preparation command on it is acknowledged: a cross-process navigation started earlier could
        /// commit into a new renderer that never received the touch overrides.
        async fn flush_session<S>(ws: &mut S, st: &mut KeeperState, sid: &str)
        where
            S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
        {
            if st.session_pending.get(sid).copied().unwrap_or(0) > 0 {
                return;
            }
            if let Some((url, _)) = st.nav_waiting.remove(sid) {
                // round-2 R2: the reply is NOT awaited by the launch (it only arrives once the response is
                // in: a slow start page must not delay the start or look like a failure), and an
                // `errorText` reply (unreachable host) is not a failure either: like a command-line start
                // URL, the tab shows that page / its error page, nothing is retried or opened twice.
                if let Some(id) = send_cmd(ws, &mut st.next_id, Some(sid), "Page.navigate", json!({ "url": url })).await {
                    st.nav_cmds.insert(id, sid.to_string());
                }
            }
        }

        /// Drop the `about:blank` boot entry from the history of tabs the engine navigated (otherwise the
        /// start page reports `history.length === 2` and Back leads to about:blank). `Page.navigate` replies
        /// before a cross-process navigation commits and the reset fails until then, so it is retried from
        /// the keeper tick (bounded: a tab that never commits is given up after ~10 s).
        async fn flush_history_resets<S>(ws: &mut S, st: &mut KeeperState)
        where
            S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
        {
            let due: Vec<String> = st
                .reset_waiting
                .iter()
                .filter(|(sid, (_, t))| t.elapsed() >= Duration::from_millis(200) && !st.reset_cmds.values().any(|s| s == *sid))
                .map(|(sid, _)| sid.clone())
                .collect();
            for sid in due {
                let attempts = st.reset_waiting.get(&sid).map(|(a, _)| *a).unwrap_or(0);
                if attempts >= KEEPER_HISTORY_RESET_ATTEMPTS {
                    st.reset_waiting.remove(&sid);
                    continue;
                }
                if let Some(id) = send_cmd(ws, &mut st.next_id, Some(&sid), "Page.resetNavigationHistory", json!({})).await {
                    st.reset_cmds.insert(id, sid.clone());
                }
                if let Some(e) = st.reset_waiting.get_mut(&sid) {
                    e.0 += 1;
                }
            }
        }

        /// Never let a missing acknowledgement block a deferred navigation forever.
        async fn flush_stale<S>(ws: &mut S, st: &mut KeeperState, max_age: Duration)
        where
            S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
        {
            let stale: Vec<String> = st
                .nav_waiting
                .iter()
                .filter(|(_, (_, t))| t.elapsed() >= max_age)
                .map(|(s, _)| s.clone())
                .collect();
            for sid in stale {
                let unacked: Vec<&str> = st
                    .cmd_session
                    .values()
                    .filter(|(s, _)| *s == sid)
                    .map(|(_, m)| *m)
                    .collect();
                tracing::warn!(
                    "CDP emulation keeper: preparation not acknowledged in time ({unacked:?}); navigating anyway"
                );
                st.session_pending.remove(&sid);
                flush_session(ws, st, &sid).await;
            }
        }

        /// Prepare one auto-attached target (page / OOPIF / worker / other).
        async fn prepare_target<S>(ws: &mut S, st: &mut KeeperState, params: &Value)
        where
            S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
        {
            let Some(sid) = params.get("sessionId").and_then(Value::as_str).map(String::from) else {
                return;
            };
            let ttype = params.pointer("/targetInfo/type").and_then(Value::as_str).unwrap_or("");
            let waiting = params.get("waitingForDebugger").and_then(Value::as_bool).unwrap_or(false);
            let plan = keeper_plan_for_target(ttype, st.mobile_cfg.is_some());
            let (touch_points, metrics) = st
                .mobile_cfg
                .map(|m| (m.touch_points, m.metrics))
                .unwrap_or((None, None));
            let cmds = if plan.page_emulation {
                keeper_emulation_commands(st.geo_coords, touch_points, metrics)
            } else if plan.frame_emulation {
                // fingerprint#0: cross-site iframes (OOPIF) run in their own renderer, and touch /
                // pointer / hover emulation is per renderer, so push it into every OOPIF session.
                // Device metrics are top-level only (Chrome rejects them on iframe targets) and
                // geolocation is WebContents-wide (re-sending it from a child session would clear it
                // when that child detaches), so both are inherited from the page session.
                keeper_emulation_commands(None, touch_points, None)
            } else {
                Vec::new()
            };
            for (method, p) in cmds {
                send_prep(ws, st, &sid, method, p).await;
            }
            if plan.recursive_attach {
                // Catch OOPIFs / dedicated workers of this target, paused at start, before it loads.
                send_prep(
                    ws,
                    st,
                    &sid,
                    "Target.setAutoAttach",
                    json!({"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true}),
                )
                .await;
            }
            if waiting {
                if ttype == "page" && st.hold_page_resume {
                    // A start tab being opened by `open_start_urls`: resumed there once its overrides
                    // are acknowledged (bounded), see `release_held_resume`.
                    st.held_resumes.push(sid.clone());
                } else {
                    // ALWAYS resume paused targets (incl. service/shared workers and unknown types). The
                    // resume is queued on the same session right after the overrides, and Chrome
                    // dispatches a session's commands in order, so the paused navigation only proceeds
                    // after them. (Do not wait for the replies here: renderer-side overrides of a tab
                    // whose renderer does not exist yet, e.g. a cross-site `noopener` popup, are only
                    // acknowledged after the resume.)
                    if let Some(id) =
                        send_cmd(ws, &mut st.next_id, Some(&sid), "Runtime.runIfWaitingForDebugger", json!({})).await
                    {
                        st.pending_ack_ids.insert(id);
                    }
                }
            }
            if ttype == "page" {
                let tid = params.pointer("/targetInfo/targetId").and_then(Value::as_str).unwrap_or("").to_string();
                let url = params.pointer("/targetInfo/url").and_then(Value::as_str).unwrap_or("").to_string();
                if let Some(u) = st.nav_for_target.remove(&tid) {
                    st.nav_waiting.insert(sid.clone(), (u, Instant::now()));
                }
                st.prepared_pages.push((tid, sid.clone(), url));
            }
            flush_session(ws, st, &sid).await;
        }

        async fn process_keeper_message<S>(ws: &mut S, st: &mut KeeperState, v: &Value)
        where
            S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
        {
            match v.get("method").and_then(Value::as_str) {
                Some("Target.attachedToTarget") => {
                    let params = v.get("params").cloned().unwrap_or(Value::Null);
                    prepare_target(ws, st, &params).await;
                }
                Some("Target.detachedFromTarget") => {
                    if let Some(sid) = v.pointer("/params/sessionId").and_then(Value::as_str) {
                        st.prepared_pages.retain(|(_, s, _)| s != sid);
                        st.session_pending.remove(sid);
                        st.nav_waiting.remove(sid);
                        st.cmd_session.retain(|_, (s, _)| s != sid);
                        st.reset_waiting.remove(sid);
                        st.nav_cmds.retain(|_, s| s != sid);
                        st.reset_cmds.retain(|_, s| s != sid);
                        st.held_resumes.retain(|s| s != sid);
                    }
                }
                Some(_) => {}
                None => {
                    let Some(ack_id) = v.get("id").and_then(Value::as_u64) else { return };
                    st.pending_ack_ids.remove(&ack_id);
                    if st.want_reply.remove(&ack_id) {
                        st.replies.insert(ack_id, v.clone());
                    }
                    if let Some(sid) = st.nav_cmds.remove(&ack_id) {
                        let failed = v.get("error").is_some()
                            || v.pointer("/result/errorText").and_then(Value::as_str).is_some_and(|e| !e.is_empty());
                        if !failed {
                            st.reset_waiting.insert(sid, (0, Instant::now()));
                        }
                    }
                    if let Some(sid) = st.reset_cmds.remove(&ack_id) {
                        // Success: done. Error ("Not attached to an active page" before the commit): retried.
                        if v.get("error").is_none() {
                            st.reset_waiting.remove(&sid);
                        }
                    }
                    if let Some((sid, _)) = st.cmd_session.remove(&ack_id) {
                        if let Some(c) = st.session_pending.get_mut(&sid) {
                            *c = c.saturating_sub(1);
                            if *c == 0 {
                                st.session_pending.remove(&sid);
                            }
                        }
                        flush_session(ws, st, &sid).await;
                    }
                    let Some(url) = st.create_cmds.remove(&ack_id) else { return };
                    let Some(tid) = v.pointer("/result/targetId").and_then(Value::as_str) else { return };
                    let attached = st
                        .prepared_pages
                        .iter()
                        .find(|(t, _, _)| t == tid)
                        .map(|(_, s, _)| s.clone());
                    match attached {
                        Some(sid) => {
                            st.nav_waiting.insert(sid.clone(), (url, Instant::now()));
                            flush_session(ws, st, &sid).await;
                        }
                        None => {
                            st.nav_for_target.insert(tid.to_string(), url);
                        }
                    }
                }
            }
        }

        /// Process keeper traffic until `done(st)` or the deadline.
        async fn pump_for<S, F>(ws: &mut S, st: &mut KeeperState, deadline: Instant, done: F)
        where
            S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
                + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
                + Unpin,
            F: Fn(&KeeperState) -> bool,
        {
            while Instant::now() < deadline && !done(st) {
                let rem = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(250));
                match tokio::time::timeout(rem, ws.next()).await {
                    Ok(Some(Ok(Message::Text(txt)))) => {
                        if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                            process_keeper_message(ws, st, &v).await;
                        }
                    }
                    Ok(Some(Ok(_))) => {}
                    Ok(_) => break,
                    Err(_) => flush_stale(ws, st, KEEPER_NAV_ACK_TIMEOUT).await,
                }
            }
        }

        async fn pump_until<S>(ws: &mut S, st: &mut KeeperState, deadline: Instant, need_page: bool)
        where
            S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
                + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
                + Unpin,
        {
            pump_for(ws, st, deadline, |st| {
                st.pending_ack_ids.is_empty() && (!need_page || !st.prepared_pages.is_empty())
            })
            .await;
        }

        /// Send one command and wait (still serving keeper traffic) for its reply message.
        async fn call_and_wait<S>(
            ws: &mut S,
            st: &mut KeeperState,
            session_id: Option<&str>,
            method: &str,
            params: Value,
            timeout_dur: Duration,
        ) -> Option<Value>
        where
            S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
                + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
                + Unpin,
        {
            let id = send_cmd(ws, &mut st.next_id, session_id, method, params).await?;
            st.want_reply.insert(id);
            pump_for(ws, st, Instant::now() + timeout_dur, |st| st.replies.contains_key(&id)).await;
            st.want_reply.remove(&id);
            st.replies.remove(&id)
        }

        /// Fallback start-URL opening (no start tab could be created): navigate `boot_sid` (when given)
        /// to the first URL and open the others in fresh `about:blank` tabs navigated once prepared; the
        /// extra `about:blank` history entry is dropped after the commit (`Page.resetNavigationHistory`).
        async fn open_by_navigation<S>(
            ws: &mut S,
            st: &mut KeeperState,
            boot_sid: Option<String>,
            urls: &[String],
            first_foreground: bool,
        ) -> bool
        where
            S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
        {
            let mut rest = urls.iter();
            if let Some(sid) = boot_sid {
                if let Some(first) = rest.next() {
                    st.nav_waiting.insert(sid.clone(), (first.clone(), Instant::now()));
                    flush_session(ws, st, &sid).await;
                }
            }
            let mut all_sent = true;
            for (i, u) in rest.enumerate() {
                let background = !(first_foreground && i == 0);
                match send_cmd(
                    ws,
                    &mut st.next_id,
                    None,
                    "Target.createTarget",
                    json!({ "url": "about:blank", "background": background }),
                )
                .await
                {
                    Some(id) => {
                        st.create_cmds.insert(id, u.clone());
                        st.pending_ack_ids.insert(id);
                    }
                    None => all_sent = false,
                }
            }
            all_sent
        }

        /// Resume a start tab whose `Runtime.runIfWaitingForDebugger` was held back by `prepare_target`.
        async fn release_held_resume<S>(ws: &mut S, st: &mut KeeperState, sid: &str)
        where
            S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
        {
            let before = st.held_resumes.len();
            st.held_resumes.retain(|s| s != sid);
            if st.held_resumes.len() != before {
                let _ = send_cmd(ws, &mut st.next_id, Some(sid), "Runtime.runIfWaitingForDebugger", json!({})).await;
            }
        }

        /// round-3 T2 (supersedes the round-2 R3 `window.open('')` start tabs): every deferred start URL is
        /// opened like a command-line URL, in its own new tab created WITH that URL
        /// (`Target.createTarget({url})`, the first one in the foreground unless the profile asked for an
        /// `about:blank` tab itself), one tab at a time:
        /// * the tab is auto-attached PAUSED before its first navigation; `prepare_target` pushes the
        ///   emulation / geolocation overrides but holds its resume, and the tab is only resumed once those
        ///   overrides are acknowledged (bounded by `KEEPER_START_TAB_PREP_TIMEOUT`). Measured on Chroma 158:
        ///   resuming together with the overrides (or creating the next tab before the previous one was
        ///   prepared) let a later tab's first document run without the metrics / pointer overrides;
        ///   acknowledged-then-resumed, one at a time, never did (touch itself comes from
        ///   `--touch-events=enabled`, see `chroma_touch_events_enabled`).
        /// * the tab's first document IS the start page: `history.length === 1` from the first script,
        ///   `window.opener === null`, a browser-initiated navigation (`Sec-Fetch-Site: none`);
        /// * the first navigation stays in the tab's initial renderer, so the tab answers renderer-bound
        ///   CDP commands of OTHER clients (`/cdp/{id}` automation) at once. A `window.open('')` popup that
        ///   is navigated afterwards does not: Chrome holds every session's renderer-bound commands
        ///   (`Runtime.evaluate`, `Page.getFrameTree`, ...) until that navigation commits, i.e. for the
        ///   start page's whole TTFB (forever for a server that never answers).
        /// The engine's `about:blank` boot tab is closed afterwards. Falls back to navigating the boot tab
        /// when no tab can be created. Returns false only if nothing could be sent.
        async fn open_start_urls<S>(ws: &mut S, st: &mut KeeperState, urls: &[String], engine_boot_blank: bool) -> bool
        where
            S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
                + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
                + Unpin,
        {
            let boot = st
                .prepared_pages
                .iter()
                .find(|(_, _, u)| u == "about:blank")
                .map(|(t, s, _)| (t.clone(), s.clone()));
            st.hold_page_resume = true;
            let mut first_opened = false;
            for (i, u) in urls.iter().enumerate() {
                // The start page is the active tab unless the profile's own `about:blank` comes first.
                let background = i > 0 || !engine_boot_blank;
                let tid = call_and_wait(
                    ws,
                    st,
                    None,
                    "Target.createTarget",
                    json!({ "url": u, "background": background }),
                    Duration::from_secs(3),
                )
                .await
                .and_then(|r| r.pointer("/result/targetId").and_then(Value::as_str).map(String::from));
                let Some(tid) = tid else {
                    tracing::warn!("CDP emulation keeper: opening start URL #{} in a new tab failed", i + 1);
                    if i == 0 {
                        break;
                    }
                    continue;
                };
                first_opened |= i == 0;
                // The attach event normally arrives before the createTarget reply.
                let attached = |st: &KeeperState| st.prepared_pages.iter().any(|(t, _, _)| *t == tid);
                pump_for(ws, st, Instant::now() + Duration::from_secs(2), attached).await;
                let sid = st
                    .prepared_pages
                    .iter()
                    .find(|(t, _, _)| *t == tid)
                    .map(|(_, s, _)| s.clone());
                if let Some(sid) = sid {
                    let prepared = |st: &KeeperState| !st.session_pending.contains_key(&sid);
                    pump_for(ws, st, Instant::now() + KEEPER_START_TAB_PREP_TIMEOUT, prepared).await;
                    if st.session_pending.contains_key(&sid) {
                        tracing::warn!("CDP emulation keeper: start tab overrides not acknowledged in time; resuming it anyway");
                    }
                    release_held_resume(ws, st, &sid).await;
                }
            }
            st.hold_page_resume = false;
            // Never leave a page paused (e.g. a tab that attached late or was opened by something else).
            for sid in std::mem::take(&mut st.held_resumes) {
                let _ = send_cmd(ws, &mut st.next_id, Some(&sid), "Runtime.runIfWaitingForDebugger", json!({})).await;
            }
            if first_opened {
                if let (true, Some((boot_tid, _))) = (engine_boot_blank, boot) {
                    let _ = call_and_wait(ws, st, None, "Target.closeTarget", json!({"targetId": boot_tid}), Duration::from_secs(2)).await;
                }
                return true;
            }
            tracing::warn!("CDP emulation keeper: cannot open start tabs; navigating the boot tab instead");
            let boot_sid = if engine_boot_blank { boot.map(|b| b.1) } else { None };
            let first_foreground = engine_boot_blank && boot_sid.is_none();
            open_by_navigation(ws, st, boot_sid, urls, first_foreground).await
        }

        let mut st = KeeperState {
            next_id: 1,
            geo_coords,
            mobile_cfg,
            pending_ack_ids: HashSet::new(),
            prepared_pages: Vec::new(),
            create_cmds: HashMap::new(),
            nav_for_target: HashMap::new(),
            cmd_session: HashMap::new(),
            session_pending: HashMap::new(),
            nav_waiting: HashMap::new(),
            nav_cmds: HashMap::new(),
            reset_waiting: HashMap::new(),
            reset_cmds: HashMap::new(),
            hold_page_resume: false,
            held_resumes: Vec::new(),
            want_reply: HashSet::new(),
            replies: HashMap::new(),
        };
        if geo_coords.is_some() {
            // Use `Browser.setPermission` (NOT `Browser.grantPermissions`, which force-denies ALL other
            // permissions like `notifications`, causing `Notification.permission === "denied"` leaks!)
            if let Some(id) = send_cmd(
                &mut ws,
                &mut st.next_id,
                None,
                "Browser.setPermission",
                json!({ "permission": { "name": "geolocation" }, "setting": "granted" }),
            )
            .await
            {
                st.pending_ack_ids.insert(id);
            }
        }
        // fingerprint#1: `waitForDebuggerOnStart: true` pauses every new tab / popup / worker until the
        // keeper has pushed its emulation + geolocation overrides and resumed it explicitly.
        if let Some(id) = send_cmd(
            &mut ws,
            &mut st.next_id,
            None,
            "Target.setAutoAttach",
            json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true }),
        )
        .await
        {
            st.pending_ack_ids.insert(id);
        }

        // Wait until Browser.setPermission, Target.setAutoAttach AND all emulation commands for the
        // pre-existing boot page are acknowledged (and at least one page is prepared).
        pump_until(&mut ws, &mut st, Instant::now() + Duration::from_millis(3000), true).await;
        if !st.pending_ack_ids.is_empty() || st.prepared_pages.is_empty() {
            tracing::warn!(
                "CDP emulation keeper init incomplete for {} ({} unacknowledged commands, {} pages prepared)",
                snap.profile_id,
                st.pending_ack_ids.len(),
                st.prepared_pages.len()
            );
        }

        // fingerprint#1 / round-3 T2: open the deferred start URLs from inside the keeper so each start
        // tab is prepared (paused, overrides acknowledged) before its first document runs, see
        // `open_start_urls`.
        let mut opened_urls = false;
        if !deferred_start_urls.is_empty() {
            opened_urls = open_start_urls(&mut ws, &mut st, deferred_start_urls, engine_boot_blank).await;
            pump_until(&mut ws, &mut st, Instant::now() + Duration::from_millis(2000), false).await;
        }

        let (tx, mut rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(500));
            loop {
                tokio::select! {
                    _ = &mut rx => {
                        let _ = ws.close(None).await;
                        break;
                    }
                    _ = tick.tick() => {
                        flush_stale(&mut ws, &mut st, KEEPER_NAV_ACK_TIMEOUT).await;
                        flush_history_resets(&mut ws, &mut st).await;
                    }
                    msg = ws.next() => {
                        match msg {
                            Some(Ok(Message::Text(txt))) => {
                                if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                                    process_keeper_message(&mut ws, &mut st, &v).await;
                                    // Replies are no longer awaited after init; keep the set bounded.
                                    st.pending_ack_ids.clear();
                                }
                            }
                            Some(Ok(_)) => {}
                            _ => break,
                        }
                    }
                }
            }
        });

        (Some(tx), opened_urls)
    }

    /// Verify that `snap` still refers to the exact live running instance (`instance_gen` +
    /// `debug_transport` + alive process). In `"pipe"` mode returns the active `DebugPipeMux`
    /// without scanning the TCP table; in `"port"` mode verifies Windows loopback listener ownership.
    fn verify_and_get_pipe_mux(&self, snap: &RunningStatusSnapshot) -> Result<Option<Arc<DebugPipeMux>>> {
        let mut map = self.running.lock().unwrap();
        let Some(inst) = map.get_mut(&snap.profile_id) else {
            bail!("Profile {} is no longer running", snap.profile_id);
        };
        if inst.instance_gen != snap.instance_gen {
            bail!("Stale snapshot for profile {} (instance restarted)", snap.profile_id);
        }
        if inst.debug_transport != snap.debug_transport {
            bail!("Stale debug transport for profile {}", snap.profile_id);
        }
        if !inst.is_alive() {
            bail!("Profile {} is no longer running", snap.profile_id);
        }
        if inst.debug_transport == "pipe" {
            let Some(ref mux) = inst.pipe_mux else {
                bail!("Debug pipe of profile {} is unavailable", snap.profile_id);
            };
            if !mux.is_alive() {
                bail!("Debug pipe of profile {} is no longer active", snap.profile_id);
            }
            return Ok(Some(Arc::clone(mux)));
        }
        if inst.cdp_port != snap.cdp_port || inst.cdp_ws_url != snap.cdp_ws_url {
            bail!("Stale CDP endpoint for profile {}", snap.profile_id);
        }
        #[cfg(windows)]
        {
            let pid = inst.child.id().unwrap_or(0);
            if snap.automation_protocol != "cdp" {
                // Juggler: same listener-ownership rule as at launch (launcher, its Job Object or its children).
                let job: Option<isize> = inst.instance_job.as_ref().map(KillOnCloseJob::raw_handle);
                return match jf_check_juggler_listener(snap.cdp_port, Some(pid), job) {
                    Ok(true) => Ok(None),
                    Ok(false) => bail!("Juggler endpoint of profile {} is no longer listening", snap.profile_id),
                    Err(e) => bail!(
                        "Juggler port {} of profile {}: {e}; refusing to send commands (fail-closed)",
                        snap.cdp_port,
                        snap.profile_id
                    ),
                };
            }
            match check_cdp_listener_owner(snap.cdp_port, pid, inst.instance_job.as_ref())? {
                CdpListenerOwnership::Ours => {}
                CdpListenerOwnership::Missing => {
                    bail!("CDP endpoint of profile {} is no longer listening", snap.profile_id)
                }
                CdpListenerOwnership::Foreign(other) => bail!(
                    "CDP port {} of profile {} is held by a foreign process (PID {other}); refusing to send commands (fail-closed)",
                    snap.cdp_port,
                    snap.profile_id
                ),
            }
        }
        Ok(None)
    }

    /// server-lifecycle#1: before any (cookie) command is sent to a running instance, re-check
    /// snapshot generation, process liveness, and debug pipe or loopback listener ownership.
    fn verify_running_cdp_owner(&self, snap: &RunningStatusSnapshot) -> Result<()> {
        self.verify_and_get_pipe_mux(snap).map(|_| ())
    }

    /// Public form of the endpoint check used before every runtime CDP/Juggler command: the instance is still
    /// alive, `instance_gen` matches, and its pipe or loopback listener belongs to the launched browser tree.
    pub fn verify_endpoint_owner(&self, snap: &RunningStatusSnapshot) -> Result<()> {
        self.verify_running_cdp_owner(snap)
    }

    /// Open a browser-level automation channel (`BrowserChannel::Pipe` in `"pipe"` mode,
    /// `BrowserChannel::Ws` in legacy `"port"` mode) after verifying snapshot ownership.
    pub async fn open_channel(&self, snap: &RunningStatusSnapshot) -> Result<BrowserChannel> {
        if let Some(mux) = self.verify_and_get_pipe_mux(snap)? {
            return Ok(BrowserChannel::Pipe(mux.open_browser_client().await?));
        }
        let ws = connect_cdp_ws(&snap.cdp_ws_url, Duration::from_secs(5)).await?;
        Ok(BrowserChannel::Ws(Box::new(ws)))
    }

    /// Open a target-level CDP automation channel (`kind` / `target_id`).
    /// Rejects Juggler instances and invalid path segments.
    pub async fn open_target_channel(
        &self,
        snap: &RunningStatusSnapshot,
        kind: &str,
        target_id: &str,
    ) -> Result<BrowserChannel> {
        if snap.automation_protocol != "cdp" {
            bail!(
                "Junglefox uses Juggler WebSocket RPC at /cdp/{} (CDP /devtools/* targets are unsupported)",
                snap.profile_id
            );
        }
        let is_safe_seg = |s: &str| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                && s != "."
                && s != ".."
        };
        if !is_safe_seg(kind) || !is_safe_seg(target_id) {
            bail!("Invalid CDP target descriptor");
        }
        if let Some(mux) = self.verify_and_get_pipe_mux(snap)? {
            return Ok(BrowserChannel::Pipe(mux.open_target_client(kind, target_id).await?));
        }
        let upstream_url = format!("ws://127.0.0.1:{}/devtools/{kind}/{target_id}", snap.cdp_port);
        let ws = connect_cdp_ws(&upstream_url, Duration::from_secs(5)).await?;
        Ok(BrowserChannel::Ws(Box::new(ws)))
    }

    /// Execute a browser-level CDP/Juggler command over pipe or WebSocket (e.g. `Storage.*`, `Browser.*`).
    pub async fn cdp_call_browser(&self, snap: &RunningStatusSnapshot, method: &str, params: Value) -> Result<Value> {
        let mut ch = self.open_channel(snap).await?;
        let res = cdp_rpc(&mut ch, 1, method, params).await;
        let _ = ch.close(None).await;
        res
    }

    pub async fn cdp_call_page(&self, snap: &RunningStatusSnapshot, method: &str, params: Value) -> Result<Value> {
        if snap.debug_transport == "pipe" {
            let targets = self.cdp_call_browser(snap, "Target.getTargets", json!({})).await?;
            let page_tid = targets
                .get("targetInfos")
                .and_then(Value::as_array)
                .and_then(|infos| {
                    infos
                        .iter()
                        .find(|t| t.get("type").and_then(Value::as_str) == Some("page"))
                        .and_then(|t| t.get("targetId").and_then(Value::as_str))
                        .map(str::to_string)
                });
            let mut ch = match page_tid {
                Some(ref tid) => self.open_target_channel(snap, "page", tid).await?,
                None => self.open_channel(snap).await?,
            };
            let res = cdp_rpc(&mut ch, 1, method, params).await;
            let _ = ch.close(None).await;
            return res;
        }
        self.verify_running_cdp_owner(snap)?;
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
        let mut ws = connect_cdp_ws(ws_url, Duration::from_secs(5)).await?;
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
        // Atomically transition `running -> stopping` under strict lock order (`stopping -> running`)
        // so concurrent `start_profile` / `PUT` / `DELETE` / `export` / offline cookie ops CANNOT race
        // with an exiting browser process still holding Windows SQLite or `SingletonLock` file handles!
        let (inst_opt, stop_guard, already_stopping) = {
            let mut st = self.stopping.lock().unwrap();
            let mut r = self.running.lock().unwrap();
            if let Some(inst) = r.remove(profile_id) {
                st.insert(profile_id.to_string());
                (
                    Some(inst),
                    Some(ProfileOpGuard {
                        set: self.stopping.clone(),
                        id: profile_id.to_string(),
                    }),
                    false,
                )
            } else {
                (None, None, st.contains(profile_id))
            }
        };
        if already_stopping {
            let wait_deadline = Instant::now() + Duration::from_secs(8);
            while self.is_stopping(profile_id) && Instant::now() < wait_deadline {
                sleep(Duration::from_millis(40)).await;
            }
            return true;
        }
        let Some(mut inst) = inst_opt else {
            return cancelled_in_flight;
        };
        let _stop_guard = stop_guard;
        // Stop background CDP emulation keeper cleanly BEFORE closing the browser
        if let Some(tx) = inst.emulation_shutdown.take() {
            let _ = tx.send(());
        }
        if inst.is_alive() {
            // Send graceful Browser.close over pipe or WS so Chromium/Junglefox flushes Cookies cleanly.
            if let Some(ref mux) = inst.pipe_mux {
                let _ = mux.send_browser_close().await;
            } else if let Ok(mut ws) = connect_cdp_ws(&inst.cdp_ws_url, Duration::from_millis(1500)).await {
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
        if let Some(mux) = inst.pipe_mux.take() {
            mux.shutdown();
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
        let is_juggler = inst.automation_protocol == "juggler";
        drop(inst);
        if is_juggler {
            // round-3 T11: the saved session (incl. its session cookies) must not stay on disk after close.
            if let Ok(pdir) = self.store.profile_dir(profile_id) {
                purge_junglefox_session_restore(&pdir.join("browser"));
            }
        }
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
            // core-misc#0: off the async workers, bounded; a hostile DB only costs one blocking thread.
            if let Err(e) = run_cookie_db_job("purge session cookies after stop", COOKIE_DB_JOB_TIMEOUT, move || {
                purge_session_cookies_offline(&pdir).map(|_| ())
            })
            .await
            {
                tracing::warn!("Session-cookie purge after stopping {profile_id} skipped: {e}");
            }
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
            let any_stopping = !self.stopping.lock().unwrap().is_empty();
            let any_running = !self.running.lock().unwrap().is_empty();
            if (!any_starting && !any_stopping && !any_running) || Instant::now() >= deadline {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Upper bound for synchronous SQLite / sidecar cookie maintenance done on behalf of the runtime
/// (core-misc#0). A hostile imported Cookies DB can make a query spin forever; it must never pin a
/// tokio worker or block a start/stop indefinitely.
const COOKIE_DB_JOB_TIMEOUT: Duration = Duration::from_secs(10);

/// Run a synchronous cookie-DB job on tokio's blocking pool with a hard timeout.
/// On timeout the job keeps running detached (SQLite cannot be cancelled from here) but the caller
/// regains control; the cookies module is expected to bound the query itself (progress handler).
async fn run_cookie_db_job<T, F>(label: &str, limit: Duration, f: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    match tokio::time::timeout(limit, tokio::task::spawn_blocking(f)).await {
        Ok(Ok(res)) => res,
        Ok(Err(join_err)) => Err(anyhow!("{label} aborted: {join_err}")),
        Err(_) => Err(anyhow!("{label} timed out after {}s", limit.as_secs())),
    }
}

/// Synchronous-context variant (used from non-async helpers such as `cleanup_dead_instances`):
/// runs the job on a dedicated thread and waits at most `limit`. When called on a multi-thread tokio
/// worker the wait is wrapped in `block_in_place` so other tasks migrate off this worker.
fn run_cookie_db_job_blocking<T, F>(label: &str, limit: Duration, f: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::sync_channel::<Result<T>>(1);
    std::thread::Builder::new()
        .name("kameleo-cookie-db".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .map_err(|e| anyhow!("{label}: cannot spawn worker thread: {e}"))?;
    let wait = move || rx.recv_timeout(limit);
    let res = match tokio::runtime::Handle::try_current() {
        Ok(h) if matches!(h.runtime_flavor(), tokio::runtime::RuntimeFlavor::MultiThread) => {
            tokio::task::block_in_place(wait)
        }
        _ => wait(),
    };
    match res {
        Ok(r) => r,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            Err(anyhow!("{label} timed out after {}s", limit.as_secs()))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(anyhow!("{label} aborted")),
    }
}

fn is_remote_debugging_transport_arg(arg: &str) -> bool {
    let l = arg.trim().trim_start_matches(['-', '/']).to_ascii_lowercase();
    l == "remote-debugging-port"
        || l.starts_with("remote-debugging-port=")
        || l.starts_with("remote-debugging-address")
        || l.starts_with("remote-debugging-pipe")
        || l.starts_with("remote-debugging-io-pipes")
}

/// server-lifecycle#1: make Chroma pick its own ephemeral CDP port (`--remote-debugging-port=0`).
/// Removes any other remote-debugging transport switch so exactly one loopback TCP endpoint exists.
fn force_ephemeral_remote_debugging_port(args: &mut Vec<String>) {
    let pos = args.iter().position(|a| is_remote_debugging_transport_arg(a));
    args.retain(|a| !is_remote_debugging_transport_arg(a));
    let idx = pos.unwrap_or(0).min(args.len());
    args.insert(idx, "--remote-debugging-port=0".into());
}

/// Replace any remote-debugging transport switch with portless `--remote-debugging-pipe`
/// so Chroma opens zero loopback TCP listeners and speaks NUL-delimited JSON on FD 3/4.
fn force_remote_debugging_pipe(args: &mut Vec<String>) {
    let pos = args.iter().position(|a| is_remote_debugging_transport_arg(a));
    args.retain(|a| !is_remote_debugging_transport_arg(a));
    let idx = pos.unwrap_or(0).min(args.len());
    args.insert(idx, "--remote-debugging-pipe".into());
}

/// Open a channel during startup (before the instance is committed to `self.running`).
async fn open_bootstrap_channel(
    ws_url: &str,
    pipe_mux: Option<&Arc<DebugPipeMux>>,
    timeout_dur: Duration,
) -> Result<BrowserChannel> {
    if let Some(mux) = pipe_mux {
        return Ok(BrowserChannel::Pipe(
            mux.open_browser_client_with_timeout(timeout_dur).await?,
        ));
    }
    let ws = connect_cdp_ws(ws_url, timeout_dur).await?;
    Ok(BrowserChannel::Ws(Box::new(ws)))
}

/// The (last) `--user-data-dir=` passed to Chroma; `DevToolsActivePort` is written there.
fn chromium_user_data_dir_from_args(args: &[String]) -> Option<PathBuf> {
    args.iter()
        .rev()
        .find_map(|a| a.strip_prefix("--user-data-dir="))
        .map(|s| s.trim().trim_matches('"'))
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// Parse Chrome's `DevToolsActivePort` file: `<port>\n/devtools/browser/<uuid>`.
/// Returns `None` for partial writes or anything that does not look exactly like that.
fn parse_devtools_active_port(raw: &str) -> Option<(u16, String)> {
    let mut lines = raw.lines();
    let port: u16 = lines.next()?.trim().parse().ok()?;
    if port == 0 {
        return None;
    }
    let path = lines.next()?.trim();
    let id = path.strip_prefix("/devtools/browser/")?;
    if id.is_empty() || id.len() > 128 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return None;
    }
    Some((port, path.to_string()))
}

/// fingerprint#1: move every http(s) start URL out of Chroma's argv (opened later over CDP) and make
/// sure the browser boots on `about:blank` instead. Returns (kept argv, deferred URLs in order without
/// repeats (like Junglefox), whether the boot `about:blank` was added by the engine: true = it is only a
/// placeholder the launch closes again; false = the profile asked for an `about:blank` tab itself).
fn split_deferred_start_urls(args: Vec<String>) -> (Vec<String>, Vec<String>, bool) {
    let mut kept = Vec::with_capacity(args.len() + 1);
    let mut deferred: Vec<String> = Vec::new();
    for a in args {
        if is_deferred_http_url(&a) {
            if !deferred.contains(&a) {
                deferred.push(a);
            }
        } else {
            kept.push(a);
        }
    }
    let engine_boot_blank = !deferred.is_empty() && !kept.iter().any(|a| a == "about:blank");
    if engine_boot_blank {
        kept.push("about:blank".into());
    }
    (kept, deferred, engine_boot_blank)
}

/// Which emulation the CDP keeper pushes into an auto-attached target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KeeperTargetPlan {
    /// Full page emulation (geolocation + touch + device metrics).
    page_emulation: bool,
    /// Per-renderer touch / pointer / hover emulation for cross-site iframes (OOPIF).
    frame_emulation: bool,
    /// Recursive `Target.setAutoAttach` (paused) on this session to catch OOPIFs / workers.
    recursive_attach: bool,
}

fn keeper_plan_for_target(target_type: &str, is_mobile: bool) -> KeeperTargetPlan {
    match target_type {
        "page" => KeeperTargetPlan {
            page_emulation: true,
            frame_emulation: false,
            recursive_attach: is_mobile,
        },
        "iframe" => KeeperTargetPlan {
            page_emulation: false,
            frame_emulation: is_mobile,
            recursive_attach: is_mobile,
        },
        _ => KeeperTargetPlan {
            page_emulation: false,
            frame_emulation: false,
            recursive_attach: false,
        },
    }
}

/// An engine-initiated start-URL navigation is issued anyway if the tab's emulation overrides are
/// not acknowledged within this time (never leave a start page unopened).
const KEEPER_NAV_ACK_TIMEOUT: Duration = Duration::from_secs(3);
/// A paused start tab is resumed anyway if its overrides are not acknowledged within this time (they
/// normally are within ~20 ms; never leave a start page unopened).
const KEEPER_START_TAB_PREP_TIMEOUT: Duration = Duration::from_millis(1500);

/// `fingerprint.device.type == "mobile"` (the profiles the CDP keeper emulates as touch devices).
fn profile_is_mobile_device(prof: &Value) -> bool {
    prof.pointer("/fingerprint/device/type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("mobile"))
}

/// round-3 T2: mobile Chroma profiles with touch emulation (`maxTouchPoints` not `off`) start with
/// `--touch-events=enabled`. Whether a document exposes `ontouchstart` / `TouchEvent` is decided by a
/// renderer-PROCESS-wide Blink feature when the document is created; CDP touch emulation flips that global
/// per renderer and restores it when another page's emulation in the same process goes away, so (measured
/// on Chroma 158) a start tab sharing a renderer with another tab could get its first document without
/// touch. Real touch devices always expose it; with the switch every document in every renderer does,
/// from the first script, whatever the CDP timing. Pointer/hover/metrics stay per page (CDP keeper) and
/// `navigator.maxTouchPoints` comes from kpp / the keeper. Same touch-point rule as the keeper: `off` or
/// an explicit 0 touch points means no touch at all.
fn chroma_touch_events_enabled(prof: &Value) -> bool {
    if !profile_is_mobile_device(prof) {
        return false;
    }
    let mode = prof.pointer("/spoofing/maxTouchPoints/mode").and_then(Value::as_str).unwrap_or("");
    if mode.trim().eq_ignore_ascii_case("off") {
        return false;
    }
    prof.pointer("/spoofing/maxTouchPoints/value")
        .and_then(Value::as_u64)
        .or_else(|| prof.pointer("/fingerprint/maxTouchPoints").and_then(Value::as_u64))
        .unwrap_or(5)
        > 0
}
/// `Page.resetNavigationHistory` attempts per engine-navigated tab (one per 500 ms keeper tick).
const KEEPER_HISTORY_RESET_ATTEMPTS: u32 = 20;

/// CDP emulation commands the keeper sends to one target session, in order.
fn keeper_emulation_commands(
    geo_coords: Option<(f64, f64, f64)>,
    touch_points: Option<u64>,
    metrics: Option<(u64, u64, f64)>,
) -> Vec<(&'static str, Value)> {
    let mut cmds: Vec<(&'static str, Value)> = Vec::new();
    if let Some((lat, lng, acc)) = geo_coords {
        cmds.push((
            "Emulation.setGeolocationOverride",
            json!({ "latitude": lat, "longitude": lng, "accuracy": acc }),
        ));
    }
    if let Some(tp) = touch_points {
        cmds.push((
            "Emulation.setTouchEmulationEnabled",
            json!({"enabled": true, "maxTouchPoints": tp}),
        ));
        cmds.push((
            "Emulation.setEmitTouchEventsForMouse",
            json!({"enabled": true, "configuration": "mobile"}),
        ));
    }
    if let Some((w, h, dpr)) = metrics {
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
    cmds
}

/// JS probe (a Promise of a JSON string; evaluate with `awaitPromise`) that reads opts-controlled values
/// (runtime-chromium#0). It normally runs in a SECURE context (hidden loopback probe page, see
/// `kpp_probe_secure`), where `navigator.deviceMemory` and UA-CH (`navigator.userAgentData`) exist; on the
/// non-secure boot page fallback those are simply absent and not compared.
fn build_kpp_probe_expression(opts: &Value) -> String {
    let tz_lit = opts
        .get("timezone")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::to_string(s).ok())
        .unwrap_or_else(|| "null".into());
    format!(
        r#"(async () => {{
  const o = {{}};
  const tzWant = {tz_lit};
  try {{ o.secure = window.isSecureContext === true; o.href = String(location.href); }} catch (e) {{}}
  try {{
    if (navigator.userAgentData) {{
      const h = await navigator.userAgentData.getHighEntropyValues(['platformVersion', 'architecture', 'model']);
      o.uach = {{ platform: h.platform, platformVersion: h.platformVersion, architecture: h.architecture,
                 model: h.model, mobile: h.mobile }};
    }}
  }} catch (e) {{}}
  try {{ o.ua = navigator.userAgent; }} catch (e) {{}}
  try {{ o.hc = navigator.hardwareConcurrency; }} catch (e) {{}}
  try {{ o.plat = navigator.platform; }} catch (e) {{}}
  try {{ o.sw = screen.width; o.sh = screen.height; }} catch (e) {{}}
  try {{ o.tz = Intl.DateTimeFormat().resolvedOptions().timeZone; }} catch (e) {{}}
  try {{ o.langs = Array.from(navigator.languages || []).join(','); }} catch (e) {{}}
  try {{ if (typeof navigator.deviceMemory === 'number') o.dm = navigator.deviceMemory; }} catch (e) {{}}
  try {{
    const g = document.createElement('canvas').getContext('webgl');
    const ext = g && g.getExtension('WEBGL_debug_renderer_info');
    if (ext) {{
      o.glv = String(g.getParameter(ext.UNMASKED_VENDOR_WEBGL));
      o.glr = String(g.getParameter(ext.UNMASKED_RENDERER_WEBGL));
    }}
    const lose = g && g.getExtension('WEBGL_lose_context');
    if (lose) lose.loseContext();
  }} catch (e) {{}}
  if (tzWant !== null) {{
    try {{
      o.tzWant = new Intl.DateTimeFormat('en-US', {{ timeZone: tzWant }}).resolvedOptions().timeZone;
      const off = (tz) => [Date.UTC(2026, 0, 15, 12), Date.UTC(2026, 6, 15, 12)]
        .map((t) => new Intl.DateTimeFormat('en-US', {{ timeZone: tz, timeZoneName: 'longOffset' }}).format(t))
        .join('|');
      o.tzOff = off(undefined);
      o.tzWantOff = off(tzWant);
    }} catch (e) {{}}
  }}
  return JSON.stringify(o);
}})()"#
    )
}

fn fmt_probe(v: Option<u64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "unavailable".into())
}

/// Compare the boot-page probe with the opts the engine wrote to `--kpp`. Any difference means
/// Chroma is running with (at least partially) REAL host values. Only values Chroma is known to
/// report verbatim are compared; zero/absent opts are skipped.
fn kpp_probe_mismatches(opts: &Value, probe: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let ua_expected: Vec<&str> = ["/userAgent/reduced", "/userAgent/full"]
        .iter()
        .filter_map(|p| opts.pointer(p).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(first) = ua_expected.first() {
        match probe.get("ua").and_then(Value::as_str) {
            Some(ua) if ua_expected.contains(&ua) => {}
            Some(ua) => out.push(format!("navigator.userAgent is {ua:?}, expected {first:?}")),
            None => out.push("navigator.userAgent unavailable".into()),
        }
    }
    if let Some(want) = opts.get("hardwareConcurrency").and_then(Value::as_u64).filter(|v| *v > 0) {
        let got = probe.get("hc").and_then(Value::as_u64);
        if got != Some(want) {
            out.push(format!("navigator.hardwareConcurrency is {}, expected {want}", fmt_probe(got)));
        }
    }
    if let Some(want) = opts.get("platform").and_then(Value::as_str).filter(|s| !s.trim().is_empty()) {
        let got = probe.get("plat").and_then(Value::as_str);
        if got != Some(want) {
            let got = got.map(|g| format!("{g:?}")).unwrap_or_else(|| "unavailable".into());
            out.push(format!("navigator.platform is {got}, expected {want:?}"));
        }
    }
    let sw = opts.pointer("/screen/width").and_then(Value::as_u64).filter(|v| *v > 0);
    let sh = opts.pointer("/screen/height").and_then(Value::as_u64).filter(|v| *v > 0);
    if let (Some(w), Some(h)) = (sw, sh) {
        let gw = probe.get("sw").and_then(Value::as_u64);
        let gh = probe.get("sh").and_then(Value::as_u64);
        if gw != Some(w) || gh != Some(h) {
            out.push(format!("screen is {}x{}, expected {w}x{h}", fmt_probe(gw), fmt_probe(gh)));
        }
    }
    if let Some(want) = opts.get("timezone").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        // `tzWant` is the configured zone canonicalized by the page's own ICU; when ICU rejects the
        // configured id there is nothing reliable to compare against, so skip.
        if let Some(canon) = probe.get("tzWant").and_then(Value::as_str) {
            let got = probe.get("tz").and_then(Value::as_str).unwrap_or("");
            let same_id = !got.is_empty() && (got.eq_ignore_ascii_case(canon) || got.eq_ignore_ascii_case(want));
            let same_offsets = matches!(
                (probe.get("tzOff").and_then(Value::as_str), probe.get("tzWantOff").and_then(Value::as_str)),
                (Some(a), Some(b)) if !a.is_empty() && a == b
            );
            if !same_id && !same_offsets {
                out.push(format!("timezone is {got:?}, expected {want:?}"));
            }
        }
    }
    // Values a host practically never shares with its fingerprint (the checks above can all match the host
    // in headful mode, e.g. a Windows Chrome profile with hc / screen / timezone off). Each is compared only
    // when both the opts value and the probe value exist (no WebGL, or the non-secure boot-page fallback
    // without deviceMemory / UA-CH, simply skips that check); every one of them CAN differ from the host:
    // * the spoofed WebGL UNMASKED vendor / renderer;
    for (key, probe_key, label) in [("37445", "glv", "UNMASKED_VENDOR_WEBGL"), ("37446", "glr", "UNMASKED_RENDERER_WEBGL")] {
        let want = opts.pointer(&format!("/webgl/{key}")).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        if let (Some(want), Some(got)) = (want, probe.get(probe_key).and_then(Value::as_str)) {
            if got.trim() != want {
                out.push(format!("WebGL {label} is {got:?}, expected {want:?}"));
            }
        }
    }
    // * the WHOLE navigator.languages list (`--lang` alone already makes the FIRST tag match, so comparing
    //   only that could never detect anything; without kpp the rest of the list is Chrome's own default);
    if let (Some(want), Some(got)) = (
        opts.get("languages").and_then(Value::as_str).map(normalized_language_tags).filter(|v| !v.is_empty()),
        probe.get("langs").and_then(Value::as_str).map(normalized_language_tags),
    ) {
        if got != want {
            out.push(format!("navigator.languages is {got:?}, expected {want:?}"));
        }
    }
    // * navigator.deviceMemory (secure contexts only: read on the hidden loopback probe page);
    if let (Some(want), Some(got)) = (
        opts.get("deviceMemory").and_then(Value::as_f64).filter(|v| *v > 0.0),
        probe.get("dm").and_then(Value::as_f64),
    ) {
        if (want - got).abs() > 1e-9 {
            out.push(format!("navigator.deviceMemory is {got}, expected {want}"));
        }
    }
    // * UA client hints (secure contexts only): the host's real platform version / model / architecture.
    if let (Some(meta), Some(uach)) = (
        opts.pointer("/userAgent/metadata").filter(|m| m.is_object()),
        probe.get("uach").filter(|u| u.is_object()),
    ) {
        for key in ["platform", "platformVersion", "model", "architecture"] {
            if let (Some(want), Some(got)) =
                (meta.get(key).and_then(Value::as_str), uach.get(key).and_then(Value::as_str))
            {
                if got != want {
                    out.push(format!("userAgentData.{key} is {got:?}, expected {want:?}"));
                }
            }
        }
        if let (Some(want), Some(got)) =
            (meta.get("mobile").and_then(Value::as_bool), uach.get("mobile").and_then(Value::as_bool))
        {
            if got != want {
                out.push(format!("userAgentData.mobile is {got}, expected {want}"));
            }
        }
    }
    out
}

/// `en-US,en;q=0.9, de` -> `["en-us", "en", "de"]` (q-weights dropped, lowercase, empty tags skipped).
fn normalized_language_tags(list: &str) -> Vec<String> {
    list.split(',')
        .map(|t| t.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Send one CDP command (optionally on a flattened session) and wait for its reply.
/// Outer `Err`: transport failure / timeout. Inner `Err`: the CDP `error` object.
async fn cdp_call_raw<S>(
    ws: &mut S,
    id: u64,
    session_id: Option<&str>,
    method: &str,
    params: Value,
    timeout_dur: Duration,
) -> Result<std::result::Result<Value, Value>>
where
    S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    let mut req = json!({"id": id, "method": method, "params": params});
    if let Some(sid) = session_id {
        req["sessionId"] = json!(sid);
    }
    ws.send(Message::Text(req.to_string().into())).await?;
    let deadline = Instant::now() + timeout_dur;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            bail!("CDP call {method} timed out");
        }
        match tokio::time::timeout(rem, ws.next()).await {
            Ok(Some(Ok(Message::Text(txt)))) => {
                let Ok(v) = serde_json::from_str::<Value>(&txt) else { continue };
                if v.get("id").and_then(Value::as_u64) != Some(id) {
                    continue;
                }
                if let Some(err) = v.get("error") {
                    return Ok(Err(err.clone()));
                }
                return Ok(Ok(v.get("result").cloned().unwrap_or(json!({}))));
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => bail!("CDP WebSocket closed during {method}"),
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(e))) => bail!("CDP WebSocket error during {method}: {e}"),
            Err(_) => bail!("CDP call {method} timed out"),
        }
    }
}

/// runtime-chromium#0 backstop: evaluate the opts probe on a page of the freshly launched Chroma and
/// fail closed when the values differ from the opts written to `--kpp`.
async fn verify_chroma_kpp_applied(ws_url: &str, opts: &Value) -> Result<()> {
    let mut ws = connect_cdp_ws(ws_url, Duration::from_secs(5)).await?;
    let res = verify_kpp_on_ws(&mut ws, opts, Duration::from_secs(10)).await;
    let _ = ws.close(None).await;
    res
}

/// Outcome of one secure-context kpp probe attempt.
enum SecureProbe {
    /// The probe ran on the hidden loopback page.
    Value(Value),
    /// The kernel cannot create hidden targets (e.g. an older Chroma): use the boot page instead.
    Unsupported,
    /// Something went wrong this round (reason); the caller falls back to the boot page.
    Failed(String),
}

/// Path prefix of the loopback URL the kpp probe page is served at (`Fetch`-fulfilled, never on the network).
const KPP_PROBE_URL_PREFIX: &str = "http://127.0.0.1/kameleo-kpp-probe-";

/// Send one command on `session_id` and wait for its reply while fulfilling every `Fetch.requestPaused`
/// of that session with `html` (the probe page; nothing else is intercepted).
async fn cdp_call_fulfilling<S>(
    ws: &mut S,
    next_id: &mut u64,
    session_id: &str,
    method: &str,
    params: Value,
    html: &str,
    timeout_dur: Duration,
) -> Result<std::result::Result<Value, Value>>
where
    S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    use base64::Engine as _;
    *next_id += 1;
    let id = *next_id;
    let req = json!({"id": id, "method": method, "params": params, "sessionId": session_id});
    ws.send(Message::Text(req.to_string().into())).await?;
    let deadline = Instant::now() + timeout_dur;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            bail!("CDP call {method} timed out");
        }
        match tokio::time::timeout(rem, ws.next()).await {
            Ok(Some(Ok(Message::Text(txt)))) => {
                let Ok(v) = serde_json::from_str::<Value>(&txt) else { continue };
                if v.get("method").and_then(Value::as_str) == Some("Fetch.requestPaused")
                    && v.get("sessionId").and_then(Value::as_str) == Some(session_id)
                {
                    if let Some(rid) = v.pointer("/params/requestId").and_then(Value::as_str) {
                        *next_id += 1;
                        let fulfil = json!({"id": *next_id, "sessionId": session_id, "method": "Fetch.fulfillRequest", "params": {
                            "requestId": rid,
                            "responseCode": 200,
                            "responseHeaders": [
                                {"name": "Content-Type", "value": "text/html; charset=utf-8"},
                                {"name": "Cache-Control", "value": "no-store"}
                            ],
                            "body": base64::engine::general_purpose::STANDARD.encode(html.as_bytes()),
                        }});
                        ws.send(Message::Text(fulfil.to_string().into())).await?;
                    }
                    continue;
                }
                if v.get("id").and_then(Value::as_u64) != Some(id) {
                    continue;
                }
                if let Some(err) = v.get("error") {
                    return Ok(Err(err.clone()));
                }
                return Ok(Ok(v.get("result").cloned().unwrap_or(json!({}))));
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => bail!("CDP WebSocket closed during {method}"),
            Ok(Some(Ok(_))) => continue,
            Ok(Some(Err(e))) => bail!("CDP WebSocket error during {method}: {e}"),
            Err(_) => bail!("CDP call {method} timed out"),
        }
    }
}

/// runtime-chromium#0 / round-2 R8: evaluate the kpp probe in a SECURE context, so the secure-only values
/// the kpp spoofs (navigator.deviceMemory, UA-CH) can be compared too: a HIDDEN target (no tab in the strip,
/// no history entry, not listed by `Target.getTargets`, gone with this session) navigated to a random
/// `http://127.0.0.1/...` URL that `Fetch` fulfils itself (a potentially trustworthy origin, no network).
async fn kpp_probe_secure<S>(ws: &mut S, expr: &str, next_id: &mut u64, step: Duration) -> Result<SecureProbe>
where
    S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    *next_id += 1;
    let tid = match cdp_call_raw(ws, *next_id, None, "Target.createTarget", json!({"url": "about:blank", "hidden": true}), step)
        .await?
    {
        Ok(r) => match r.get("targetId").and_then(Value::as_str) {
            Some(t) => t.to_string(),
            None => return Ok(SecureProbe::Unsupported),
        },
        Err(_) => return Ok(SecureProbe::Unsupported),
    };
    let res = kpp_probe_secure_on_target(ws, &tid, expr, next_id, step).await;
    *next_id += 1;
    let _ = cdp_call_raw(ws, *next_id, None, "Target.closeTarget", json!({"targetId": tid}), step).await;
    res
}

async fn kpp_probe_secure_on_target<S>(
    ws: &mut S,
    tid: &str,
    expr: &str,
    next_id: &mut u64,
    step: Duration,
) -> Result<SecureProbe>
where
    S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    const PROBE_HTML: &str = "<!doctype html><html><head><title></title></head><body></body></html>";
    *next_id += 1;
    let sid = match cdp_call_raw(ws, *next_id, None, "Target.attachToTarget", json!({"targetId": tid, "flatten": true}), step)
        .await?
    {
        Ok(r) => match r.get("sessionId").and_then(Value::as_str) {
            Some(s) => s.to_string(),
            None => return Ok(SecureProbe::Failed("cannot attach to the probe page".into())),
        },
        Err(e) => return Ok(SecureProbe::Failed(format!("cannot attach to the probe page: {e}"))),
    };
    let url = format!("{KPP_PROBE_URL_PREFIX}{}", uuid::Uuid::new_v4().simple());
    *next_id += 1;
    if let Err(e) = cdp_call_raw(
        ws,
        *next_id,
        Some(&sid),
        "Fetch.enable",
        json!({"patterns": [{"urlPattern": url, "requestStage": "Request"}]}),
        step,
    )
    .await?
    {
        return Ok(SecureProbe::Failed(format!("Fetch.enable failed: {e}")));
    }
    match cdp_call_fulfilling(ws, next_id, &sid, "Page.navigate", json!({"url": url}), PROBE_HTML, step).await? {
        Ok(r) if r.get("errorText").and_then(Value::as_str).map_or(true, str::is_empty) => {}
        Ok(r) => return Ok(SecureProbe::Failed(format!("probe page failed to load: {}", r["errorText"]))),
        Err(e) => return Ok(SecureProbe::Failed(format!("probe page navigation failed: {e}"))),
    }
    // `Page.navigate` replies at commit; give the renderer a few short rounds to run in the new document.
    for _ in 0..10 {
        let evaluated = cdp_call_fulfilling(
            ws,
            next_id,
            &sid,
            "Runtime.evaluate",
            json!({"expression": expr, "returnByValue": true, "awaitPromise": true}),
            PROBE_HTML,
            step,
        )
        .await?;
        let probe = evaluated
            .ok()
            .and_then(|r| r.pointer("/result/value").and_then(Value::as_str).map(String::from))
            .and_then(|s| serde_json::from_str::<Value>(&s).ok());
        if let Some(p) = probe {
            let on_probe_page = p.get("href").and_then(Value::as_str).is_some_and(|h| h.starts_with(KPP_PROBE_URL_PREFIX));
            if on_probe_page && p.get("secure").and_then(Value::as_bool) == Some(true) {
                return Ok(SecureProbe::Value(p));
            }
        }
        sleep(Duration::from_millis(100)).await;
    }
    Ok(SecureProbe::Failed("the probe page never became a secure context".into()))
}

/// One probe of the (non-secure) boot page: `Ok(Err(reason))` = nothing to evaluate this round (retry).
async fn kpp_probe_boot_page<S>(
    ws: &mut S,
    expr: &str,
    next_id: &mut u64,
    step: Duration,
    started: Instant,
    created_target: &mut Option<String>,
) -> Result<std::result::Result<Value, String>>
where
    S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    *next_id += 1;
    let targets = cdp_call_raw(ws, *next_id, None, "Target.getTargets", json!({}), step)
        .await?
        .map_err(|e| anyhow!("Target.getTargets failed: {e}"))?;
    let infos = targets.get("targetInfos").and_then(Value::as_array).cloned().unwrap_or_default();
    let pages: Vec<&Value> = infos
        .iter()
        .filter(|t| t.get("type").and_then(Value::as_str) == Some("page"))
        .collect();
    let pick = pages
        .iter()
        .find(|t| t.get("url").and_then(Value::as_str) == Some("about:blank"))
        .or_else(|| pages.first())
        .and_then(|t| t.get("targetId").and_then(Value::as_str))
        .map(String::from);
    let Some(target_id) = pick else {
        if created_target.is_none() && started.elapsed() > Duration::from_secs(2) {
            *next_id += 1;
            if let Ok(Ok(r)) = cdp_call_raw(
                ws,
                *next_id,
                None,
                "Target.createTarget",
                json!({"url": "about:blank", "background": true}),
                step,
            )
            .await
            {
                *created_target = r.get("targetId").and_then(Value::as_str).map(String::from);
            }
        }
        return Ok(Err("no page target became available".into()));
    };
    *next_id += 1;
    let attached = cdp_call_raw(ws, *next_id, None, "Target.attachToTarget", json!({"targetId": target_id, "flatten": true}), step)
        .await?;
    let Some(sid) = attached.ok().and_then(|r| r.get("sessionId").and_then(Value::as_str).map(String::from)) else {
        return Ok(Err("cannot attach to the boot page".into()));
    };
    *next_id += 1;
    let evaluated = cdp_call_raw(
        ws,
        *next_id,
        Some(&sid),
        "Runtime.evaluate",
        json!({"expression": expr, "returnByValue": true, "awaitPromise": true}),
        step,
    )
    .await;
    *next_id += 1;
    let _ = cdp_call_raw(ws, *next_id, None, "Target.detachFromTarget", json!({"sessionId": sid}), step).await;
    Ok(evaluated?
        .ok()
        .and_then(|r| r.pointer("/result/value").and_then(Value::as_str).map(String::from))
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .ok_or_else(|| "fingerprint probe evaluation failed".to_string()))
}

/// Combine the boot-page probe with the secure probe page: every value from the secure page (it also has
/// `navigator.deviceMemory` and UA-CH) EXCEPT `navigator.languages`, which Chroma takes from the profile's
/// accept-languages pref only in ordinary tabs (a hidden target reports just the `--lang` tag, with or
/// without kpp; measured on Chroma 158), so that one comes from the boot page.
fn merge_kpp_probes(boot: Option<Value>, secure: Option<Value>) -> Option<Value> {
    match (boot, secure) {
        (Some(mut b), Some(Value::Object(s))) => {
            for (k, v) in s {
                if k != "langs" {
                    b[k] = v;
                }
            }
            Some(b)
        }
        (Some(b), _) => Some(b),
        (None, Some(mut s)) => {
            if let Some(o) = s.as_object_mut() {
                o.remove("langs");
            }
            Some(s)
        }
        (None, None) => None,
    }
}

async fn verify_kpp_on_ws<S>(ws: &mut S, opts: &Value, budget: Duration) -> Result<()>
where
    S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    let expr = build_kpp_probe_expression(opts);
    let started = Instant::now();
    let deadline = started + budget;
    let step = Duration::from_secs(5);
    let mut next_id: u64 = 1;
    let mut created_target: Option<String> = None;
    let mut last_issue = String::from("no page target became available");
    let mut mismatch_rounds = 0u32;
    let mut verdict: Option<Result<()>> = None;
    // The secure hidden probe page while the kernel provides it; the boot page always (languages).
    let mut use_secure = true;
    // The secure page matched but no boot page ever showed up: the kpp demonstrably loaded (only the
    // language list stayed unchecked), so that is not a reason to fail the start.
    let mut secure_clean = false;
    while verdict.is_none() && Instant::now() < deadline {
        let secure = if use_secure {
            match kpp_probe_secure(ws, &expr, &mut next_id, step).await? {
                SecureProbe::Value(p) => Some(p),
                SecureProbe::Unsupported => {
                    use_secure = false;
                    None
                }
                SecureProbe::Failed(reason) => {
                    tracing::warn!("kpp probe: secure probe page unavailable ({reason}); probing the boot page only");
                    use_secure = false;
                    None
                }
            }
        } else {
            None
        };
        let boot = match kpp_probe_boot_page(ws, &expr, &mut next_id, step, started, &mut created_target).await? {
            Ok(p) => Some(p),
            Err(reason) => {
                last_issue = reason;
                None
            }
        };
        let had_boot = boot.is_some();
        match merge_kpp_probes(boot, secure) {
            Some(p) => {
                let mm = kpp_probe_mismatches(opts, &p);
                if mm.is_empty() && had_boot {
                    verdict = Some(Ok(()));
                } else if !mm.is_empty() {
                    last_issue = mm.join("; ");
                    mismatch_rounds += 1;
                    if mismatch_rounds >= 2 {
                        break;
                    }
                    sleep(Duration::from_millis(300)).await;
                } else {
                    // Secure page fine but no boot page yet: wait for it (languages are only readable there).
                    secure_clean = true;
                    sleep(Duration::from_millis(150)).await;
                }
            }
            None => sleep(Duration::from_millis(150)).await,
        }
    }
    if verdict.is_none() && secure_clean && mismatch_rounds == 0 {
        tracing::warn!("kpp probe: no boot page to check navigator.languages; the secure probe page matched");
        verdict = Some(Ok(()));
    }
    if let Some(tid) = created_target {
        next_id += 1;
        let _ = cdp_call_raw(ws, next_id, None, "Target.closeTarget", json!({"targetId": tid}), step).await;
    }
    verdict.unwrap_or_else(|| {
        Err(anyhow!(
            "Chroma did not apply the profile fingerprint (--kpp opts not loaded: {last_issue}). \
             The browser was stopped so the real fingerprint and IP are never exposed (fail-closed). \
             Make sure the data/profile directory path is ASCII-only and shorter than 260 characters."
        ))
    })
}

/// Result of the one-shot startup cookie injection (core-misc#3).
#[derive(Debug, Default)]
struct StartupCookieInjection {
    injected: usize,
    dropped: usize,
    /// Cookies that were never attempted because the CDP transport failed; restore them to the sidecar.
    remaining: Vec<Value>,
    per_cookie_retry: bool,
}

#[cfg_attr(not(test), allow(dead_code))]
async fn inject_startup_cookies(ws_url: &str, cookies: &[Value]) -> StartupCookieInjection {
    inject_startup_cookies_with_mux(ws_url, None, cookies).await
}

async fn inject_startup_cookies_with_mux(
    ws_url: &str,
    pipe_mux: Option<&Arc<DebugPipeMux>>,
    cookies: &[Value],
) -> StartupCookieInjection {
    let Ok(mut ws) = open_bootstrap_channel(ws_url, pipe_mux, Duration::from_secs(5)).await else {
        return StartupCookieInjection {
            remaining: cookies.to_vec(),
            ..Default::default()
        };
    };
    let out = inject_cookies_on_ws(&mut ws, cookies).await;
    let _ = ws.close(None).await;
    out
}

/// Inject the whole batch first; if Chrome rejects it, retry cookie by cookie and drop only the
/// rejected ones. Cookie names/values are never logged.
async fn inject_cookies_on_ws<S>(ws: &mut S, cookies: &[Value]) -> StartupCookieInjection
where
    S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    let mut out = StartupCookieInjection::default();
    if cookies.is_empty() {
        return out;
    }
    let step = Duration::from_secs(5);
    match cdp_call_raw(ws, 1, None, "Storage.setCookies", json!({ "cookies": cookies }), step).await {
        Ok(Ok(_)) => {
            out.injected = cookies.len();
            return out;
        }
        Ok(Err(_)) => {}
        Err(_) => {
            out.remaining = cookies.to_vec();
            return out;
        }
    }
    out.per_cookie_retry = true;
    for (i, c) in cookies.iter().enumerate() {
        match cdp_call_raw(ws, 2 + i as u64, None, "Storage.setCookies", json!({ "cookies": [c] }), step).await {
            Ok(Ok(_)) => out.injected += 1,
            Ok(Err(_)) => out.dropped += 1,
            Err(_) => {
                out.remaining = cookies[i..].to_vec();
                break;
            }
        }
    }
    out
}

/// Open the deferred start URLs when no emulation keeper runs (round-2 R2/R3): each URL in its own new tab
/// created directly with that URL, the first one in the foreground. `Target.createTarget` replies right
/// away (it does not wait for the response), so a slow start page neither delays the start nor looks like
/// a failure, and an unreachable one shows its error page in that tab, exactly like a command-line start
/// URL: nothing is retried or opened twice. The tab's first document is the start page itself, so
/// `history.length` is 1 from the first script. The `about:blank` boot tab the ENGINE added is closed
/// afterwards; an `about:blank` tab the profile asked for stays and stays active (Chrome activates its
/// first command-line tab), the start URLs then open behind it.
async fn navigate_deferred_start_urls(
    ws_url: &str,
    pipe_mux: Option<&Arc<DebugPipeMux>>,
    urls: &[String],
    engine_boot_blank: bool,
) -> Result<()> {
    if urls.is_empty() {
        return Ok(());
    }
    let mut ws = open_bootstrap_channel(ws_url, pipe_mux, Duration::from_secs(5)).await?;
    let sid = match open_deferred_start_urls_on_ws(&mut ws, urls, engine_boot_blank).await {
        Ok(Some(sid)) => sid,
        other => {
            let _ = ws.close(None).await;
            return other.map(|_| ());
        }
    };
    // Fallback path only: the boot tab was navigated; drop its `about:blank` entry once the start page has
    // committed (the reset fails until then), off the launch path.
    tokio::spawn(async move {
        let mut n: u64 = 1000;
        for _ in 0..KEEPER_HISTORY_RESET_ATTEMPTS {
            sleep(Duration::from_millis(250)).await;
            n += 1;
            match cdp_call_raw(&mut ws, n, Some(&sid), "Page.resetNavigationHistory", json!({}), Duration::from_secs(3)).await {
                Ok(Ok(_)) => break,
                Ok(Err(_)) => continue,
                Err(_) => break,
            }
        }
        n += 1;
        let _ = cdp_call_raw(&mut ws, n, None, "Target.detachFromTarget", json!({"sessionId": sid}), Duration::from_secs(3)).await;
        let _ = ws.close(None).await;
    });
    Ok(())
}

/// See `navigate_deferred_start_urls`. `Ok(Some(session))`: the fallback navigated the boot tab on that
/// session (its history entry still has to be reset).
async fn open_deferred_start_urls_on_ws<S>(ws: &mut S, urls: &[String], engine_boot_blank: bool) -> Result<Option<String>>
where
    S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    let step = Duration::from_secs(5);
    let mut next_id: u64 = 0;
    // The boot `about:blank` tab (closed afterwards when the engine added it).
    let mut boot: Option<String> = None;
    for attempt in 0..10 {
        next_id += 1;
        if let Ok(Ok(r)) = cdp_call_raw(ws, next_id, None, "Target.getTargets", json!({}), step).await {
            boot = r
                .get("targetInfos")
                .and_then(Value::as_array)
                .and_then(|infos| {
                    infos.iter().find(|t| {
                        t.get("type").and_then(Value::as_str) == Some("page")
                            && t.get("url").and_then(Value::as_str) == Some("about:blank")
                    })
                })
                .and_then(|t| t.get("targetId").and_then(Value::as_str))
                .map(String::from);
        }
        if boot.is_some() {
            break;
        }
        if attempt < 9 {
            sleep(Duration::from_millis(100)).await;
        }
    }
    let mut first_opened = false;
    for (i, u) in urls.iter().enumerate() {
        // The start page is the active tab unless the profile's own `about:blank` comes first.
        let background = i > 0 || !engine_boot_blank;
        next_id += 1;
        let created = cdp_call_raw(ws, next_id, None, "Target.createTarget", json!({ "url": u, "background": background }), step).await?;
        match created {
            Ok(r) if r.get("targetId").and_then(Value::as_str).is_some() => first_opened |= i == 0,
            other => {
                tracing::warn!("Opening start URL #{} in a new tab failed: {other:?}", i + 1);
                if i == 0 {
                    break;
                }
            }
        }
    }
    if first_opened {
        if let (true, Some(tid)) = (engine_boot_blank, boot) {
            next_id += 1;
            let _ = cdp_call_raw(ws, next_id, None, "Target.closeTarget", json!({ "targetId": tid }), step).await;
        }
        return Ok(None);
    }
    // Fallback (new tabs cannot be created): navigate the boot tab, the start page commits in it. The
    // `Page.navigate` reply is not a success signal (it only arrives with the response and carries the
    // error of an unreachable page that is shown in the tab anyway): never open the URL a second time.
    let Some(tid) = boot else {
        bail!("cannot open the start page: no tab available");
    };
    next_id += 1;
    let attached = cdp_call_raw(ws, next_id, None, "Target.attachToTarget", json!({"targetId": tid, "flatten": true}), step).await?;
    let Some(sid) = attached.ok().and_then(|r| r.get("sessionId").and_then(Value::as_str).map(String::from)) else {
        bail!("cannot open the start page: cannot attach to the boot tab");
    };
    next_id += 1;
    let _ = cdp_call_raw(ws, next_id, Some(&sid), "Page.navigate", json!({ "url": urls[0] }), Duration::from_millis(500)).await;
    for u in urls.iter().skip(1) {
        next_id += 1;
        let _ = cdp_call_raw(ws, next_id, None, "Target.createTarget", json!({ "url": u, "background": true }), step).await;
    }
    Ok(Some(sid))
}

/// v2.1.3 proxy IP refresh support: exit-geo cache invalidation (epoch) and the loopback ports owned by
/// running instances (refused as refresh targets by the server).
#[cfg(test)]
mod geo_cache_tests {
    use super::*;

    fn manager() -> (BrowserRuntimeManager, PathBuf) {
        let tmp = std::env::temp_dir().join(format!("km_geoc_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg.clone()).unwrap();
        (BrowserRuntimeManager::new(cfg, store), tmp)
    }

    fn geo(ip: &str) -> ProxyGeoInfo {
        ProxyGeoInfo {
            ip: ip.into(),
            country: "United States".into(),
            country_code: "US".into(),
            region: "NY".into(),
            city: "New York".into(),
            timezone: "America/New_York".into(),
            latitude: 40.7,
            longitude: -74.0,
            isp: "mock".into(),
            language: "en-US".into(),
            languages: "en-US,en".into(),
            latency_ms: 1.0,
        }
    }

    fn epoch(m: &BrowserRuntimeManager) -> u64 {
        m.geo_cache_epoch.load(Ordering::SeqCst)
    }

    #[test]
    fn geo_cache_clear_empties_the_cache_and_bumps_the_epoch() {
        let (m, tmp) = manager();
        let e0 = epoch(&m);
        assert!(m.insert_geo_if_current("p1|a", e0, &geo("203.0.113.1")));
        assert!(m.insert_geo_if_current("p2|b", e0, &geo("203.0.113.2")));
        assert_eq!(m.geo_cache.lock().unwrap().len(), 2);
        m.clear_proxy_geo_cache();
        assert!(m.geo_cache.lock().unwrap().is_empty());
        assert_eq!(epoch(&m), e0 + 1);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn geo_cache_insert_only_with_the_current_epoch() {
        let (m, tmp) = manager();
        let stale = epoch(&m);
        m.clear_proxy_geo_cache();
        assert!(!m.insert_geo_if_current("p1|a", stale, &geo("203.0.113.1")), "stale epoch: nothing cached");
        assert!(m.geo_cache.lock().unwrap().is_empty());
        let cur = epoch(&m);
        assert!(m.insert_geo_if_current("p1|a", cur, &geo("203.0.113.9")));
        assert_eq!(m.geo_cache.lock().unwrap().get("p1|a").map(|(_, g)| g.ip.clone()), Some("203.0.113.9".into()));
        let _ = fs::remove_dir_all(&tmp);
    }

    /// Critique #0: the refresh handler clears (bumps) when the provider call starts and again when it ends.
    /// A start whose lookup read the epoch INSIDE that window (e.g. during the settle sleep, while the
    /// provider may still be switching the exit) must not cache its answer either.
    #[test]
    fn geo_cache_epoch_read_inside_the_refresh_window_never_inserts() {
        let (m, tmp) = manager();
        let before = epoch(&m);
        m.clear_proxy_geo_cache(); // window begins
        let inside = epoch(&m);
        m.clear_proxy_geo_cache(); // window ends
        assert!(!m.insert_geo_if_current("p|k", before, &geo("203.0.113.1")));
        assert!(!m.insert_geo_if_current("p|k", inside, &geo("203.0.113.1")));
        assert!(m.geo_cache.lock().unwrap().is_empty());
        let after = epoch(&m);
        assert!(m.insert_geo_if_current("p|k", after, &geo("203.0.113.2")), "lookups after the window cache again");
        let _ = fs::remove_dir_all(&tmp);
    }

    /// Drives `resolve_cached_proxy_geo_with("p|k", ..)` with a lookup that signals when it is polled and
    /// then waits for a release; `between` runs while the lookup is in flight. Returns the call's answer.
    async fn resolve_with_lookup_in_flight(
        m: &BrowserRuntimeManager,
        between: impl FnOnce(&BrowserRuntimeManager),
    ) -> Option<ProxyGeoInfo> {
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let lookup = async move {
            let _ = started_tx.send(());
            let _ = release_rx.await;
            Ok(geo("203.0.113.1"))
        };
        let (got, ()) = tokio::join!(m.resolve_cached_proxy_geo_with("p|k", lookup), async {
            started_rx.await.expect("the lookup is polled on a cache miss");
            between(m);
            let _ = release_tx.send(());
        });
        got
    }

    /// Critique #0 end to end: the epoch is read BEFORE the lookup and the insert re-checks it, so a lookup
    /// in flight across a refresh's clear answers its caller but caches nothing.
    #[tokio::test]
    async fn geo_cache_lookup_in_flight_across_a_clear_is_not_cached() {
        let (m, tmp) = manager();
        let got = resolve_with_lookup_in_flight(&m, BrowserRuntimeManager::clear_proxy_geo_cache).await;
        assert_eq!(got.map(|g| g.ip), Some("203.0.113.1".to_string()));
        assert!(m.geo_cache.lock().unwrap().is_empty(), "pre-rotation answer must not be cached");
        let _ = fs::remove_dir_all(&tmp);
    }

    /// Control for the test above (same set-up minus the clear), plus the cache-hit early return.
    #[tokio::test]
    async fn geo_cache_lookup_without_a_clear_is_cached_and_reused() {
        let (m, tmp) = manager();
        let got = resolve_with_lookup_in_flight(&m, |_| {}).await;
        assert_eq!(got.map(|g| g.ip), Some("203.0.113.1".to_string()));
        assert_eq!(
            m.geo_cache.lock().unwrap().get("p|k").map(|(_, g)| g.ip.clone()),
            Some("203.0.113.1".to_string())
        );
        let hit = m
            .resolve_cached_proxy_geo_with("p|k", async { panic!("a cache hit never polls the lookup") })
            .await;
        assert_eq!(hit.map(|g| g.ip), Some("203.0.113.1".to_string()));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn geo_cache_running_owned_ports_lists_cdp_and_relay_ports() {
        let (m, tmp) = manager();
        assert!(m.running_owned_ports().is_empty(), "fresh manager: nothing running");

        // A live placeholder process stands in for the browser (is_alive() must stay true).
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("ping");
            c.args(["-n", "60", "127.0.0.1"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("60");
            c
        };
        // kill_on_drop: a failed assertion (instance still in the map) must not leave the placeholder running.
        let child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let sink = kameleo_proxy::start_webrtc_udp_blackhole_relay().await.unwrap();
        let sink_port = sink.local_port();
        // Stands in for the credentialed proxy relay (same ProxyTunnelHandle type): the port critique #4
        // most needs refused.
        let relay = kameleo_proxy::start_webrtc_udp_blackhole_relay().await.unwrap();
        let relay_port = relay.local_port();
        assert_ne!(relay_port, sink_port);
        let inst = RunningInstance {
            profile_id: "ports-1".into(),
            profile_dir: tmp.join("ports-1"),
            child: ManagedChild::Tokio(child),
            cdp_port: 45_678,
            cdp_ws_url: String::new(),
            automation_protocol: "cdp".into(),
            debug_transport: "port".into(),
            instance_gen: next_instance_gen(),
            kernel_path: String::new(),
            started_at: 0.0,
            headless: false,
            proxy_tunnel: Some(relay),
            webrtc_blackhole_tunnel: Some(sink),
            temp_kpp_dir: None,
            resolved_geo: None,
            effective_webrtc: Value::Null,
            effective_timezone: None,
            emulation_shutdown: None,
            warnings: Vec::new(),
            pipe_mux: None,
            #[cfg(windows)]
            instance_job: None,
        };
        m.running.lock().unwrap().insert("ports-1".into(), inst);
        let ports = m.running_owned_ports();
        let mut want = vec![45_678, relay_port, sink_port];
        want.sort_unstable();
        assert_eq!(ports, want);

        let mut inst = m.running.lock().unwrap().remove("ports-1").unwrap();
        let _ = inst.child.start_kill();
        let _ = inst.child.wait().await;
        drop(inst);
        assert!(m.running_owned_ports().is_empty());
        let _ = fs::remove_dir_all(&tmp);
    }
}

/// Repair round: window rounding, WebGPU-first shader backend, Junglefox DPR / RFP prefs, kpp backstop.
#[cfg(test)]
mod rt_repair_tests {
    use super::*;

    #[test]
    fn window_size_never_exceeds_available_area_at_fractional_dpr() {
        // Live Chroma 158 measurements (outer = ceil(ceil(css * dpr) / dpr)).
        assert_eq!(chroma_reported_window_css(819, 1.25), 820);
        assert_eq!(chroma_reported_window_css(1707, 1.5), 1708);
        assert_eq!(chroma_reported_window_css(1463, 1.75), 1464);
        assert_eq!(chroma_reported_window_css(775, 1.75), 776);
        assert_eq!(chroma_reported_window_css(1536, 1.25), 1536);
        assert_eq!(chroma_reported_window_css(912, 1.25), 912);
        assert_eq!(fit_window_css_size(1707, 1.5), 1706);
        assert_eq!(fit_window_css_size(913, 1.5), 912);
        assert_eq!(fit_window_css_size(819, 1.25), 818);
        assert_eq!(fit_window_css_size(1463, 1.75), 1462);
        assert_eq!(fit_window_css_size(1536, 1.25), 1536);
        assert_eq!(fit_window_css_size(1920, 1.0), 1920);
        for dpr in [1.0, 1.1, 1.25, 1.5, 1.75, 2.0, 2.25, 2.625, 3.0, 3.5] {
            for avail in 300..2600u64 {
                let c = fit_window_css_size(avail, dpr);
                assert!(chroma_reported_window_css(c, dpr) <= avail, "{avail} @ {dpr} -> {c}");
                assert!(avail - c <= 3, "{avail} @ {dpr} -> {c}: shrinks at most a few px");
            }
        }
    }

    #[test]
    fn socks5_udp_is_only_trusted_through_the_local_relay() {
        let fp = crate::fingerprint::generate_fingerprint(
            None,
            crate::fingerprint::GenerateFpParams {
                os_family: "windows".into(),
                browser_product: "chrome".into(),
                ..Default::default()
            },
        );
        let prof = json!({"id": "s5-direct", "fingerprint": fp, "spoofing": {"webrtc": {"mode": "block"}},
            "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": 1080, "useLocalTunnel": false},
            "browserSettings": {}});
        let tmp = std::env::temp_dir().join(format!("km_rt_rep_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let exe = tmp.join("chrome.exe");
        let is_policy = |a: &String| a.ends_with("webrtc-ip-handling-policy=disable_non_proxied_udp");
        // Chroma -> upstream directly (no relay port) with a UDP-capable upstream: still never trusted.
        let (opts, _, args) =
            build_opts_and_flags_with_webrtc(&prof, &cfg, None, None, 9222, &exe, &tmp, &tmp, None, true);
        assert_eq!(opts["webRtcSocks5UdpEnabled"], false, "{opts}");
        assert!(args.iter().any(is_policy), "{args:?}");
        // Through the local relay the UDP path is trusted (the relay fails closed itself).
        let (opts, _, args) =
            build_opts_and_flags_with_webrtc(&prof, &cfg, Some(40000), None, 9222, &exe, &tmp, &tmp, None, true);
        assert_eq!(opts["webRtcSocks5UdpEnabled"], true, "{opts}");
        assert!(!args.iter().any(is_policy), "{args:?}");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn audio_and_timezone_values_are_normalized() {
        assert_eq!(normalized_audio_mode(Some(&json!(" Block "))), "block");
        assert_eq!(normalized_audio_mode(Some(&json!("OFF"))), "off");
        assert_eq!(normalized_audio_mode(Some(&json!("loud"))), "noise");
        assert_eq!(normalized_audio_mode(Some(&json!(3))), "noise");
        assert_eq!(normalized_audio_mode(None), "noise");
        for tz in ["GMT", "Etc/GMT", "UTC", "Etc/UTC", "GMT0", "Zulu", "UCT", "Greenwich", " gmt "] {
            assert_eq!(chroma_timezone_id(tz), "UTC", "{tz}");
        }
        assert_eq!(chroma_timezone_id("Europe/London"), "Europe/London");
        assert_eq!(chroma_timezone_id("Etc/GMT+5"), "Etc/GMT+5");
    }

    #[test]
    fn junglefox_rfp_and_fpp_prefs_are_engine_owned() {
        for k in [
            "privacy.resistFingerprinting",
            "privacy.resistFingerprinting.pbmode",
            "privacy.resistFingerprinting.letterboxing",
            "privacy.fingerprintingProtection",
            "privacy.fingerprintingProtection.overrides",
            "privacy.fingerprintingProtection.pbmode",
        ] {
            assert!(is_blocked_firefox_pref(k), "{k}");
        }
        assert!(!is_blocked_firefox_pref("privacy.trackingprotection.enabled"));
        let mut custom = serde_json::Map::new();
        custom.insert("privacy.resistFingerprinting".into(), json!(true));
        custom.insert("privacy.fingerprintingProtection.overrides".into(), json!("+AllTargets"));
        let ujs = build_junglefox_user_js_with_audio(
            true, false, true, false, false, false, false, None, None, None, Some(&custom), None,
        );
        assert!(!ujs.contains("resistFingerprinting") && !ujs.contains("fingerprintingProtection"), "{ujs}");
    }

    #[test]
    fn junglefox_headless_screen_matches_available_area() {
        let fp = json!({"screen": {"width": 1366, "height": 768, "availWidth": 1366, "availHeight": 720}});
        assert_eq!(jf_headless_screen_px(&fp, &json!({}), Some(1.0)), Some((1366, 720)));
        assert_eq!(jf_headless_screen_px(&fp, &json!({}), None), Some((1366, 720)));
        let mac = json!({"screen": {"width": 1728, "height": 1117, "availWidth": 1728, "availHeight": 1079}});
        assert_eq!(jf_headless_screen_px(&mac, &json!({}), Some(2.0)), Some((3456, 2158)));
        assert_eq!(jf_headless_screen_px(&fp, &json!({}), Some(1.25)), Some((1707, 900)));
        assert_eq!(jf_headless_screen_px(&fp, &json!({"screen": {"mode": "off"}}), Some(1.0)), None);
        let manual = json!({"screen": {"mode": "manual", "width": 1280, "height": 800, "availHeight": 760}});
        assert_eq!(jf_headless_screen_px(&fp, &manual, Some(1.0)), Some((1280, 760)));
    }

    #[test]
    fn kpp_backstop_compares_values_the_host_never_shares() {
        let opts = json!({
            "userAgent": {"reduced": "UA"},
            "platform": "Win32",
            "languages": "de-DE,de;q=0.9,en",
            "deviceMemory": 16.0,
            "webgl": {"7936": "WebKit", "37445": "Google Inc. (NVIDIA)", "37446": "ANGLE (NVIDIA, GeForce GTX 1060)"},
        });
        let good = json!({"ua": "UA", "plat": "Win32", "langs": "de-DE,de,en", "dm": 16,
            "glv": "Google Inc. (NVIDIA)", "glr": "ANGLE (NVIDIA, GeForce GTX 1060)"});
        assert!(kpp_probe_mismatches(&opts, &good).is_empty(), "{:?}", kpp_probe_mismatches(&opts, &good));
        // A failed kpp load in headful mode: UA / platform match the host, the rest does not.
        let host = json!({"ua": "UA", "plat": "Win32", "langs": "zh-CN,zh", "dm": 8,
            "glv": "Google Inc. (Intel)", "glr": "ANGLE (Intel, Intel(R) UHD Graphics 770)"});
        let mm = kpp_probe_mismatches(&opts, &host);
        assert_eq!(mm.len(), 4, "{mm:?}");
        // Missing probe values (no WebGL in the boot page) are not mismatches.
        let sparse = json!({"ua": "UA", "plat": "Win32"});
        assert!(kpp_probe_mismatches(&opts, &sparse).is_empty());
        assert_eq!(normalized_language_tags("en-US, en;q=0.9,,DE"), vec!["en-us", "en", "de"]);
        // Round-2 R8: `--lang` makes the FIRST tag match even without kpp; the rest of Chrome's own list
        // (e.g. "de-DE,de" for --lang=de-DE) gives a failed load away.
        let lang_only = json!({"ua": "UA", "plat": "Win32", "langs": "de-DE,de"});
        let mm = kpp_probe_mismatches(&opts, &lang_only);
        assert!(mm.len() == 1 && mm[0].contains("navigator.languages"), "{mm:?}");
        // UA client hints (secure probe page): the real host platform version / architecture.
        let ch_opts = json!({"userAgent": {"reduced": "UA", "metadata": {"platform": "Windows", "platformVersion": "15.0.0",
            "architecture": "arm", "model": "", "mobile": false}}});
        let ch_ok = json!({"ua": "UA", "uach": {"platform": "Windows", "platformVersion": "15.0.0", "architecture": "arm", "model": "", "mobile": false}});
        assert!(kpp_probe_mismatches(&ch_opts, &ch_ok).is_empty());
        let ch_host = json!({"ua": "UA", "uach": {"platform": "Windows", "platformVersion": "19.0.0", "architecture": "x86", "model": "", "mobile": false}});
        let mm = kpp_probe_mismatches(&ch_opts, &ch_host);
        assert_eq!(mm.len(), 2, "{mm:?}");
        let mobile_host = json!({"ua": "UA", "uach": {"platform": "Android", "platformVersion": "15.0.0", "architecture": "arm", "model": "", "mobile": true}});
        assert_eq!(kpp_probe_mismatches(&ch_opts, &mobile_host).len(), 2);
        // The probe expression collects the new values and must be awaited.
        let expr = build_kpp_probe_expression(&opts);
        assert!(expr.contains("UNMASKED_RENDERER_WEBGL") && expr.contains("navigator.languages") && expr.contains("deviceMemory"));
        assert!(expr.starts_with("(async () =>") && expr.contains("getHighEntropyValues") && expr.contains("isSecureContext"));
    }
}

#[cfg(test)]
mod rl_tests {
    use super::*;

    /// Minimal CDP mock: accepts one WebSocket client and answers each request with `handler(req)`
    /// (`None` = close the connection). An unrelated event is sent before every reply.
    async fn spawn_mock_cdp<F>(handler: F) -> String
    where
        F: Fn(&Value) -> Option<Value> + Send + 'static,
    {
        let srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            let Ok((tcp, _)) = srv.accept().await else { return };
            let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else { return };
            while let Some(Ok(msg)) = ws.next().await {
                let Message::Text(txt) = msg else { continue };
                let req: Value = serde_json::from_str(&txt).unwrap();
                let _ = ws
                    .send(Message::Text(json!({"method": "Target.targetInfoChanged", "params": {}}).to_string().into()))
                    .await;
                match handler(&req) {
                    Some(mut reply) => {
                        reply["id"] = req["id"].clone();
                        if let Some(sid) = req.get("sessionId") {
                            reply["sessionId"] = sid.clone();
                        }
                        if ws.send(Message::Text(reply.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        let _ = ws.close(None).await;
                        break;
                    }
                }
            }
        });
        format!("ws://127.0.0.1:{port}/devtools/browser/mock")
    }

    fn sample_opts() -> Value {
        json!({
            "userAgent": {
                "full": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.8127.37 Safari/537.36",
                "reduced": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
            },
            "hardwareConcurrency": 4,
            "platform": "Win32",
            "screen": {"width": 2560, "height": 1440},
            "timezone": "Europe/Berlin"
        })
    }

    fn matching_probe() -> Value {
        json!({
            "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
            "hc": 4, "plat": "Win32", "sw": 2560, "sh": 1440,
            "tz": "Europe/Berlin", "tzWant": "Europe/Berlin",
            "tzOff": "GMT+01:00|GMT+02:00", "tzWantOff": "GMT+01:00|GMT+02:00"
        })
    }

    #[test]
    fn rl_start_conflict_is_typed_and_keeps_legacy_message() {
        let err = start_conflict("窗口正在启动中，请勿重复点击");
        assert!(err.downcast_ref::<StartConflict>().is_some());
        assert_eq!(err.to_string(), "窗口正在启动中，请勿重复点击");
        let cancelled = start_conflict(START_CANCELLED_MSG);
        assert_eq!(
            cancelled.downcast_ref::<StartConflict>(),
            Some(&StartConflict("Profile start cancelled by stop request".into()))
        );
        assert!(anyhow!("boom").downcast_ref::<StartConflict>().is_none());
    }

    #[tokio::test]
    async fn metadata_edit_guard_allowed_while_running_but_excludes_offline_ops() {
        let tmp = std::env::temp_dir().join(format!("km_meta_guard_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg.clone()).unwrap();
        let mgr = BrowserRuntimeManager::new(cfg, store);
        let pid = "meta-guard-prof";

        // Allowed whatever the run state is: starting / stopping (running is the same check: no run-state set
        // is consulted at all).
        for set in [mgr.starting.clone(), mgr.stopping.clone()] {
            set.lock().unwrap().insert(pid.to_string());
            assert!(mgr.try_lock_for_offline_op(pid).is_none(), "offline op must still be refused");
            let g = mgr.try_lock_for_metadata_op(pid).expect("metadata edit allowed while starting/stopping");
            drop(g);
            set.lock().unwrap().remove(pid);
        }

        // A metadata edit and an offline op (delete, recycle bin, full update...) exclude each other.
        let meta = mgr.try_lock_for_metadata_op(pid).unwrap();
        assert!(mgr.try_lock_for_offline_op(pid).is_none(), "offline op must wait for the metadata edit");
        assert!(mgr.try_lock_for_metadata_op(pid).is_none(), "two metadata edits of one profile must serialize");
        assert!(mgr.try_lock_for_metadata_op("other-prof").is_some(), "other profiles are unaffected");
        // ...but a start is never blocked by a metadata edit (it only reads the profile): the start fails later
        // for the missing profile, not with the busy StartConflict.
        let err = mgr.start_profile(pid).await.unwrap_err();
        assert!(err.downcast_ref::<StartConflict>().is_none(), "metadata edit must not block a start: {err}");
        drop(meta);
        assert!(mgr.meta_editing.lock().unwrap().is_empty(), "guard drop must release the mark");

        let off = mgr.try_lock_for_offline_op(pid).unwrap();
        assert!(mgr.try_lock_for_metadata_op(pid).is_none(), "metadata edit must wait for an offline op");
        drop(off);
        assert!(mgr.try_lock_for_metadata_op(pid).is_some());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn rl_start_profile_state_conflicts_downcast_to_start_conflict() {
        let tmp = std::env::temp_dir().join(format!("km_rl_conf_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg.clone()).unwrap();
        let mgr = BrowserRuntimeManager::new(cfg, store);
        for (set, needle) in [
            (mgr.stopping.clone(), "关闭"),
            (mgr.mutating.clone(), "正在被修改"),
            (mgr.starting.clone(), "正在启动中"),
        ] {
            let pid = "rl-conflict-prof";
            set.lock().unwrap().insert(pid.to_string());
            let err = mgr.start_profile(pid).await.unwrap_err();
            assert!(err.downcast_ref::<StartConflict>().is_some(), "must be typed StartConflict: {err}");
            assert!(err.to_string().contains(needle), "legacy text kept: {err}");
            set.lock().unwrap().remove(pid);
        }
        // A genuine failure (unknown profile) is NOT a conflict.
        let err = mgr.start_profile("rl-missing-prof").await.unwrap_err();
        assert!(err.downcast_ref::<StartConflict>().is_none());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rl_classify_cdp_listeners_requires_own_v4_listener_and_no_foreign_one() {
        let ours = |p: u32| p == 100 || p == 101;
        assert_eq!(classify_cdp_listeners(&[100], &[], ours), CdpListenerOwnership::Ours);
        assert_eq!(classify_cdp_listeners(&[101, 100], &[100], ours), CdpListenerOwnership::Ours);
        assert_eq!(classify_cdp_listeners(&[], &[], ours), CdpListenerOwnership::Missing);
        // IPv6-only listener of ours is not reachable via 127.0.0.1 -> still missing
        assert_eq!(classify_cdp_listeners(&[], &[100], ours), CdpListenerOwnership::Missing);
        assert_eq!(classify_cdp_listeners(&[666], &[], ours), CdpListenerOwnership::Foreign(666));
        assert_eq!(classify_cdp_listeners(&[100, 666], &[], ours), CdpListenerOwnership::Foreign(666));
        assert_eq!(classify_cdp_listeners(&[100], &[777], ours), CdpListenerOwnership::Foreign(777));
    }

    #[cfg(windows)]
    #[test]
    fn rl_tcp_table_owner_check_sees_own_and_foreign_listeners() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let me = std::process::id();
        assert_eq!(check_cdp_listener_owner(port, me, None).unwrap(), CdpListenerOwnership::Ours);
        // Same listener seen from the point of view of another "browser" PID -> foreign owner (us).
        assert_eq!(
            check_cdp_listener_owner(port, me.wrapping_add(1), None).unwrap(),
            CdpListenerOwnership::Foreign(me)
        );
        drop(l);
        assert_eq!(check_cdp_listener_owner(port, me, None).unwrap(), CdpListenerOwnership::Missing);
    }

    #[cfg(windows)]
    #[test]
    fn rl_kill_on_close_job_contains_pid() {
        let job = KillOnCloseJob::create().expect("job");
        let mut child = std::process::Command::new("cmd")
            .args(["/c", "ping -n 6 127.0.0.1 >nul"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        job.assign_pid(child.id());
        assert!(job.contains_pid(child.id()));
        assert!(!job.contains_pid(std::process::id()));
        assert!(!job.contains_pid(0));
        drop(job); // KILL_ON_JOB_CLOSE terminates the child
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn rl_force_ephemeral_remote_debugging_port() {
        let mut args: Vec<String> = vec![
            "--no-first-run".into(),
            "--remote-debugging-port=51234".into(),
            "--user-data-dir=C:\\p\\browser".into(),
            "--remote-debugging-address=0.0.0.0".into(),
            "-remote-debugging-pipe".into(),
            "about:blank".into(),
        ];
        force_ephemeral_remote_debugging_port(&mut args);
        assert_eq!(
            args,
            vec![
                "--no-first-run".to_string(),
                "--remote-debugging-port=0".into(),
                "--user-data-dir=C:\\p\\browser".into(),
                "about:blank".into(),
            ]
        );
        let mut none: Vec<String> = vec!["about:blank".into()];
        force_ephemeral_remote_debugging_port(&mut none);
        assert_eq!(none, vec!["--remote-debugging-port=0".to_string(), "about:blank".into()]);
        assert_eq!(
            chromium_user_data_dir_from_args(&args),
            Some(PathBuf::from("C:\\p\\browser"))
        );
        assert_eq!(chromium_user_data_dir_from_args(&none), None);
    }

    #[test]
    fn rl_parse_devtools_active_port() {
        assert_eq!(
            parse_devtools_active_port("53943\n/devtools/browser/3830070c-3fba-4f7f-b845-1d943a2cb583"),
            Some((53943, "/devtools/browser/3830070c-3fba-4f7f-b845-1d943a2cb583".into()))
        );
        assert_eq!(
            parse_devtools_active_port("53943\r\n/devtools/browser/abc-1\r\n"),
            Some((53943, "/devtools/browser/abc-1".into()))
        );
        assert_eq!(parse_devtools_active_port("53943\n"), None, "partial write");
        assert_eq!(parse_devtools_active_port(""), None);
        assert_eq!(parse_devtools_active_port("0\n/devtools/browser/x"), None);
        assert_eq!(parse_devtools_active_port("70000\n/devtools/browser/x"), None);
        assert_eq!(parse_devtools_active_port("123\n/devtools/page/x"), None);
        assert_eq!(parse_devtools_active_port("123\n/devtools/browser/x@evil.com:1/"), None);
        assert_eq!(parse_devtools_active_port("123\n/devtools/browser/"), None);
    }

    #[test]
    fn rl_split_deferred_start_urls_always_boots_on_blank() {
        let args: Vec<String> = vec![
            "--lang=en-US".into(),
            "https://a.example/login".into(),
            "HTTP://b.example".into(),
            "https://a.example/login".into(),
        ];
        let (kept, deferred, engine_blank) = split_deferred_start_urls(args);
        assert_eq!(kept, vec!["--lang=en-US".to_string(), "about:blank".into()]);
        assert_eq!(deferred, vec!["https://a.example/login".to_string(), "HTTP://b.example".into()], "in order, no repeats");
        assert!(engine_blank, "the boot about:blank is the engine's placeholder (closed after the start tabs open)");
        let (kept, deferred, engine_blank) = split_deferred_start_urls(vec!["about:blank".into(), "https://x.example".into()]);
        assert_eq!(kept, vec!["about:blank".to_string()]);
        assert_eq!(deferred.len(), 1);
        assert!(!engine_blank, "the profile's own about:blank tab stays");
        let (kept, deferred, engine_blank) = split_deferred_start_urls(vec!["--x".into()]);
        assert_eq!(kept, vec!["--x".to_string()]);
        assert!(deferred.is_empty(), "no URL -> no extra about:blank (keeps the NTP/session behaviour)");
        assert!(!engine_blank);
    }

    #[test]
    fn rl_keeper_plan_and_emulation_commands_cover_oopif() {
        let page = keeper_plan_for_target("page", true);
        assert!(page.page_emulation && page.recursive_attach && !page.frame_emulation);
        let frame = keeper_plan_for_target("iframe", true);
        assert!(frame.frame_emulation && frame.recursive_attach && !frame.page_emulation);
        let desktop_page = keeper_plan_for_target("page", false);
        assert!(desktop_page.page_emulation && !desktop_page.recursive_attach);
        for t in ["service_worker", "shared_worker", "worker", "browser_ui", "other", ""] {
            assert_eq!(
                keeper_plan_for_target(t, true),
                KeeperTargetPlan { page_emulation: false, frame_emulation: false, recursive_attach: false }
            );
        }

        let full = keeper_emulation_commands(Some((1.0, 2.0, 3.0)), Some(5), Some((393, 873, 2.75)));
        let methods: Vec<&str> = full.iter().map(|(m, _)| *m).collect();
        assert_eq!(
            methods,
            vec![
                "Emulation.setGeolocationOverride",
                "Emulation.setTouchEmulationEnabled",
                "Emulation.setEmitTouchEventsForMouse",
                "Emulation.setDeviceMetricsOverride"
            ]
        );
        assert_eq!(full[1].1["maxTouchPoints"], json!(5));
        assert_eq!(full[3].1["screenOrientation"]["type"], json!("portraitPrimary"));
        // OOPIF flavour: no geolocation (WebContents-wide) and no metrics (top-level only)
        let frame_cmds = keeper_emulation_commands(None, Some(5), None);
        let fm: Vec<&str> = frame_cmds.iter().map(|(m, _)| *m).collect();
        assert_eq!(fm, vec!["Emulation.setTouchEmulationEnabled", "Emulation.setEmitTouchEventsForMouse"]);
        assert!(keeper_emulation_commands(None, None, None).is_empty());
    }

    #[test]
    fn rl_kpp_probe_mismatches() {
        let opts = sample_opts();
        assert!(kpp_probe_mismatches(&opts, &matching_probe()).is_empty());

        let mut full_ua = matching_probe();
        full_ua["ua"] = opts["userAgent"]["full"].clone();
        assert!(kpp_probe_mismatches(&opts, &full_ua).is_empty(), "full UA is also a valid kpp UA");

        // Audit evidence: kpp not loaded in headless -> HeadlessChrome UA, real cores, 800x600, real tz
        let real = json!({
            "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/158.0.0.0 Safari/537.36",
            "hc": 24, "plat": "Win32", "sw": 800, "sh": 600,
            "tz": "Asia/Shanghai", "tzWant": "Europe/Berlin",
            "tzOff": "GMT+08:00|GMT+08:00", "tzWantOff": "GMT+01:00|GMT+02:00"
        });
        let mm = kpp_probe_mismatches(&opts, &real);
        assert_eq!(mm.len(), 4, "{mm:?}");
        assert!(mm.iter().any(|m| m.contains("hardwareConcurrency")));
        assert!(mm.iter().any(|m| m.contains("timezone")));

        // Headful real browser on a matching host still differs on hardwareConcurrency alone -> fail
        let mut only_hc = matching_probe();
        only_hc["hc"] = json!(24);
        assert_eq!(kpp_probe_mismatches(&opts, &only_hc).len(), 1);

        // Timezone aliases (configured legacy id) pass when the page canonicalizes / offsets agree
        let mut alias_opts = sample_opts();
        alias_opts["timezone"] = json!("Asia/Calcutta");
        let alias_probe = json!({
            "ua": matching_probe()["ua"], "hc": 4, "plat": "Win32", "sw": 2560, "sh": 1440,
            "tz": "Asia/Kolkata", "tzWant": "Asia/Calcutta",
            "tzOff": "GMT+05:30|GMT+05:30", "tzWantOff": "GMT+05:30|GMT+05:30"
        });
        assert!(kpp_probe_mismatches(&alias_opts, &alias_probe).is_empty());
        // ICU rejected the configured id (no tzWant) -> tz not compared
        let mut no_want = matching_probe();
        no_want["tz"] = json!("Asia/Shanghai");
        no_want.as_object_mut().unwrap().remove("tzWant");
        assert!(kpp_probe_mismatches(&opts, &no_want).is_empty());

        // Disabled / zero opts are skipped
        let sparse = json!({"userAgent": {}, "hardwareConcurrency": 0, "screen": null, "timezone": null});
        assert!(kpp_probe_mismatches(&sparse, &json!({})).is_empty());
        // Missing probe values for configured opts are mismatches (fail closed)
        assert!(!kpp_probe_mismatches(&opts, &json!({})).is_empty());
    }

    #[test]
    fn rl_kpp_probe_expression_escapes_timezone() {
        let expr = build_kpp_probe_expression(&json!({"timezone": "Europe/Berlin\"); alert(1); (\""}));
        assert!(expr.contains(r#"const tzWant = "Europe/Berlin\"); alert(1); (\"";"#), "{expr}");
        let none = build_kpp_probe_expression(&json!({"timezone": null}));
        assert!(none.contains("const tzWant = null;"));
        assert!(none.contains("navigator.hardwareConcurrency") && none.contains("screen.width"));
    }

    fn kpp_mock_handler(probe: Value) -> impl Fn(&Value) -> Option<Value> + Send + 'static {
        move |req: &Value| {
            let m = req["method"].as_str().unwrap_or("");
            Some(match m {
                "Target.getTargets" => json!({"result": {"targetInfos": [
                    {"type": "browser_ui", "url": "chrome://omnibox-popup.top-chrome/", "targetId": "UI"},
                    {"type": "page", "url": "about:blank", "targetId": "T1"}
                ]}}),
                "Target.attachToTarget" => {
                    assert_eq!(req["params"]["targetId"], json!("T1"));
                    json!({"result": {"sessionId": "S1"}})
                }
                "Runtime.evaluate" => {
                    assert_eq!(req["sessionId"], json!("S1"));
                    json!({"result": {"result": {"type": "string", "value": probe.to_string()}}})
                }
                _ => json!({"result": {}}),
            })
        }
    }

    #[tokio::test]
    async fn rl_verify_kpp_on_ws_passes_and_fails_closed() {
        let opts = sample_opts();
        let url = spawn_mock_cdp(kpp_mock_handler(matching_probe())).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        verify_kpp_on_ws(&mut ws, &opts, Duration::from_secs(3)).await.expect("matching probe passes");

        let mut bad = matching_probe();
        bad["hc"] = json!(24);
        let url = spawn_mock_cdp(kpp_mock_handler(bad)).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let err = verify_kpp_on_ws(&mut ws, &opts, Duration::from_secs(3)).await.unwrap_err().to_string();
        assert!(err.contains("fail-closed") && err.contains("hardwareConcurrency"), "{err}");

        // Transport loss during verification is an error too (never "assume loaded").
        let url = spawn_mock_cdp(|_req: &Value| None).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        assert!(verify_kpp_on_ws(&mut ws, &opts, Duration::from_secs(3)).await.is_err());
    }

    /// CDP mock that can also push events: `handler(req)` returns the messages to send for one request;
    /// a message with a `method` is sent verbatim (an event), any other one is the reply (gets the request
    /// id / session). `None` closes the connection.
    pub(super) async fn spawn_mock_cdp_events<F>(mut handler: F) -> String
    where
        F: FnMut(&Value) -> Option<Vec<Value>> + Send + 'static,
    {
        let srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            let Ok((tcp, _)) = srv.accept().await else { return };
            let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else { return };
            while let Some(Ok(msg)) = ws.next().await {
                let Message::Text(txt) = msg else { continue };
                let req: Value = serde_json::from_str(&txt).unwrap();
                let Some(msgs) = handler(&req) else {
                    let _ = ws.close(None).await;
                    break;
                };
                for mut m in msgs {
                    if m.get("method").is_none() {
                        m["id"] = req["id"].clone();
                        if let Some(sid) = req.get("sessionId") {
                            m["sessionId"] = sid.clone();
                        }
                    }
                    if ws.send(Message::Text(m.to_string().into())).await.is_err() {
                        return;
                    }
                }
            }
        });
        format!("ws://127.0.0.1:{port}/devtools/browser/mock")
    }

    /// Mock of a kernel that supports the hidden secure probe page; `log` records every method called.
    fn secure_kpp_mock(probe: Value, log: Arc<std::sync::Mutex<Vec<String>>>) -> impl FnMut(&Value) -> Option<Vec<Value>> + Send + 'static {
        let mut probe_url = String::new();
        move |req: &Value| {
            let m = req["method"].as_str().unwrap_or("").to_string();
            log.lock().unwrap().push(m.clone());
            Some(match m.as_str() {
                "Target.createTarget" => {
                    assert_eq!(req["params"], json!({"url": "about:blank", "hidden": true}));
                    vec![json!({"result": {"targetId": "H1"}})]
                }
                "Target.attachToTarget" if req["params"]["targetId"] == json!("T1") => {
                    vec![json!({"result": {"sessionId": "BS"}})]
                }
                "Target.attachToTarget" => {
                    assert_eq!(req["params"]["targetId"], json!("H1"));
                    vec![json!({"result": {"sessionId": "HS"}})]
                }
                // Boot-page fallback: the plain probe (no secure-page fields).
                "Runtime.evaluate" if req["sessionId"] == json!("BS") => {
                    assert_eq!(req["params"]["awaitPromise"], json!(true));
                    vec![json!({"result": {"result": {"type": "string", "value": probe.to_string()}}})]
                }
                "Fetch.enable" => {
                    assert_eq!(req["sessionId"], json!("HS"));
                    probe_url = req["params"]["patterns"][0]["urlPattern"].as_str().unwrap().to_string();
                    assert!(probe_url.starts_with(KPP_PROBE_URL_PREFIX) && probe_url.len() > KPP_PROBE_URL_PREFIX.len() + 16);
                    vec![json!({"result": {}})]
                }
                "Page.navigate" => {
                    assert_eq!(req["params"]["url"], json!(probe_url));
                    vec![
                        json!({"method": "Fetch.requestPaused", "sessionId": "HS",
                               "params": {"requestId": "interception-1", "request": {"url": probe_url}}}),
                        json!({"result": {"frameId": "F", "loaderId": "L"}}),
                    ]
                }
                "Fetch.fulfillRequest" => {
                    assert_eq!(req["params"]["requestId"], json!("interception-1"));
                    assert_eq!(req["params"]["responseCode"], json!(200));
                    assert!(req["params"]["body"].as_str().is_some_and(|b| !b.is_empty()));
                    vec![json!({"result": {}})]
                }
                "Runtime.evaluate" => {
                    assert_eq!(req["sessionId"], json!("HS"));
                    assert_eq!(req["params"]["awaitPromise"], json!(true));
                    let mut p = probe.clone();
                    if p.get("href").is_none() {
                        p["href"] = json!(probe_url);
                    }
                    vec![json!({"result": {"result": {"type": "string", "value": p.to_string()}}})]
                }
                "Target.closeTarget" => {
                    assert_eq!(req["params"]["targetId"], json!("H1"));
                    vec![json!({"result": {"success": true}})]
                }
                // The boot-page fallback (only reached when the secure page fails).
                "Target.getTargets" => vec![json!({"result": {"targetInfos": [
                    {"type": "page", "url": "about:blank", "targetId": "T1"}
                ]}})],
                _ => vec![json!({"result": {}})],
            })
        }
    }

    #[tokio::test]
    async fn rl_verify_kpp_uses_the_secure_hidden_probe_page() {
        let mut opts = sample_opts();
        opts["deviceMemory"] = json!(8);
        opts["userAgent"]["metadata"] = json!({"platform": "Windows", "platformVersion": "15.0.0", "architecture": "x86",
            "model": "", "mobile": false});
        let mut good = matching_probe();
        good["secure"] = json!(true);
        good["dm"] = json!(8);
        good["uach"] = json!({"platform": "Windows", "platformVersion": "15.0.0", "architecture": "x86", "model": "", "mobile": false});

        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let url = spawn_mock_cdp_events(secure_kpp_mock(good.clone(), log.clone())).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        verify_kpp_on_ws(&mut ws, &opts, Duration::from_secs(5)).await.expect("matching secure probe passes");
        let calls = log.lock().unwrap().clone();
        assert!(calls.contains(&"Fetch.fulfillRequest".to_string()), "{calls:?}");
        assert!(calls.contains(&"Target.closeTarget".to_string()), "the hidden probe page is closed: {calls:?}");
        assert!(calls.contains(&"Target.getTargets".to_string()), "navigator.languages comes from the boot page: {calls:?}");

        // navigator.languages is taken from the boot page, never from the hidden page (Chroma reports only the
        // `--lang` tag there): a wrong list on the hidden page alone passes, a wrong list on the boot page fails.
        let mut lang_opts = opts.clone();
        lang_opts["languages"] = json!("de-DE,de,en-US,en");
        let mut hidden_short = good.clone();
        hidden_short["langs"] = json!("de-DE");
        let boot_ok = json!("de-DE,de,en-US,en");
        assert_eq!(
            merge_kpp_probes(Some(json!({"langs": boot_ok, "hc": 1})), Some(hidden_short.clone())).unwrap()["langs"],
            boot_ok
        );
        assert_eq!(merge_kpp_probes(Some(json!({"hc": 1})), Some(hidden_short.clone())).unwrap()["hc"], json!(4));
        assert!(merge_kpp_probes(None, Some(hidden_short.clone())).unwrap().get("langs").is_none());
        assert!(merge_kpp_probes(None, None).is_none());
        let mut both = good.clone();
        both["langs"] = boot_ok.clone();
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let url = spawn_mock_cdp_events(secure_kpp_mock(both, log.clone())).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        verify_kpp_on_ws(&mut ws, &lang_opts, Duration::from_secs(5)).await.expect("full list on the boot page passes");
        let mut chrome_default = good.clone();
        chrome_default["langs"] = json!("de-DE,de");
        let url = spawn_mock_cdp_events(secure_kpp_mock(chrome_default, Arc::new(std::sync::Mutex::new(Vec::new())))).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let err = verify_kpp_on_ws(&mut ws, &lang_opts, Duration::from_secs(5)).await.unwrap_err().to_string();
        assert!(err.contains("navigator.languages"), "{err}");

        // A failed kpp load where UA / platform / hc / screen / tz happen to equal the host (headful, those
        // options off): only the secure-context values give it away -> fail closed.
        for (key, host_value, needle) in [
            ("dm", json!(32), "deviceMemory"),
            ("uach", json!({"platform": "Windows", "platformVersion": "19.0.0", "architecture": "x86", "model": "", "mobile": false}), "platformVersion"),
        ] {
            let mut host = good.clone();
            host[key] = host_value;
            let log = Arc::new(std::sync::Mutex::new(Vec::new()));
            let url = spawn_mock_cdp_events(secure_kpp_mock(host, log.clone())).await;
            let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
            let err = verify_kpp_on_ws(&mut ws, &opts, Duration::from_secs(5)).await.unwrap_err().to_string();
            assert!(err.contains("fail-closed") && err.contains(needle), "{err}");
            let closes = log.lock().unwrap().iter().filter(|m| *m == "Target.closeTarget").count();
            assert_eq!(closes, 2, "every probe page is closed again");
        }

        // The probe page never becomes a secure context -> boot-page fallback (deviceMemory not comparable there).
        let mut insecure = good.clone();
        insecure["secure"] = json!(false);
        insecure["dm"] = json!(32);
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let url = spawn_mock_cdp_events(secure_kpp_mock(insecure, log.clone())).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let res = verify_kpp_on_ws(&mut ws, &opts, Duration::from_secs(8)).await;
        let calls = log.lock().unwrap().clone();
        assert!(calls.contains(&"Target.getTargets".to_string()), "{calls:?}");
        // The mock's boot page returns the same probe (dm 32 vs 8) -> still a mismatch: fail closed.
        assert!(res.unwrap_err().to_string().contains("deviceMemory"));

        // Kernel without hidden targets (createTarget error) -> boot page, no hidden-page commands.
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log2 = log.clone();
        let probe = matching_probe();
        let url = spawn_mock_cdp_events(move |req: &Value| {
            let m = req["method"].as_str().unwrap_or("").to_string();
            log2.lock().unwrap().push(m.clone());
            Some(vec![match m.as_str() {
                "Target.createTarget" => json!({"error": {"code": -32602, "message": "Invalid parameters"}}),
                "Target.getTargets" => json!({"result": {"targetInfos": [{"type": "page", "url": "about:blank", "targetId": "T1"}]}}),
                "Target.attachToTarget" => json!({"result": {"sessionId": "S1"}}),
                "Runtime.evaluate" => json!({"result": {"result": {"type": "string", "value": probe.to_string()}}}),
                _ => json!({"result": {}}),
            }])
        })
        .await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        verify_kpp_on_ws(&mut ws, &opts, Duration::from_secs(5)).await.expect("boot-page fallback passes");
        let calls = log.lock().unwrap().clone();
        assert!(!calls.contains(&"Fetch.enable".to_string()) && calls.contains(&"Target.getTargets".to_string()), "{calls:?}");
    }

    /// Mock browser for the start-URL opener: one `about:blank` boot tab "B0"; `create_ok` decides whether
    /// `Target.createTarget` works. Every request is logged as (method, params).
    fn start_url_mock(
        create_ok: bool,
        log: Arc<std::sync::Mutex<Vec<(String, Value)>>>,
    ) -> impl FnMut(&Value) -> Option<Vec<Value>> + Send + 'static {
        let mut n = 0;
        move |req: &Value| {
            let m = req["method"].as_str().unwrap_or("").to_string();
            log.lock().unwrap().push((m.clone(), req["params"].clone()));
            Some(vec![match m.as_str() {
                "Target.getTargets" => json!({"result": {"targetInfos": [
                    {"type": "browser_ui", "url": "chrome://omnibox-popup.top-chrome/", "targetId": "UI"},
                    {"type": "page", "url": "about:blank", "targetId": "B0"}
                ]}}),
                "Target.createTarget" if create_ok => {
                    n += 1;
                    json!({"result": {"targetId": format!("N{n}")}})
                }
                "Target.createTarget" => json!({"error": {"code": -32000, "message": "Failed to open a new tab"}}),
                "Target.attachToTarget" => json!({"result": {"sessionId": "BS"}}),
                // An unreachable start page: the error page is shown in the tab, the reply carries errorText.
                "Page.navigate" => json!({"result": {"frameId": "F", "errorText": "net::ERR_NAME_NOT_RESOLVED"}}),
                _ => json!({"result": {}}),
            }])
        }
    }

    #[tokio::test]
    async fn rl_start_urls_open_once_in_new_tabs_and_close_the_engine_boot_tab() {
        let urls = vec!["http://127.0.0.1:9/slow".to_string(), "https://b.example/".into(), "https://c.example/".into()];
        let methods = |log: &Arc<std::sync::Mutex<Vec<(String, Value)>>>, m: &str| -> Vec<Value> {
            log.lock().unwrap().iter().filter(|(k, _)| k == m).map(|(_, p)| p.clone()).collect()
        };

        // Engine-added boot tab: start page in front, extras behind, boot placeholder closed, no navigation.
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let url = spawn_mock_cdp_events(start_url_mock(true, log.clone())).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let t0 = Instant::now();
        assert_eq!(open_deferred_start_urls_on_ws(&mut ws, &urls, true).await.unwrap(), None);
        assert!(t0.elapsed() < Duration::from_secs(2));
        let created = methods(&log, "Target.createTarget");
        assert_eq!(
            created,
            vec![
                json!({"url": urls[0], "background": false}),
                json!({"url": urls[1], "background": true}),
                json!({"url": urls[2], "background": true}),
            ]
        );
        assert_eq!(methods(&log, "Target.closeTarget"), vec![json!({"targetId": "B0"})]);
        assert!(methods(&log, "Page.navigate").is_empty());

        // The profile's own about:blank tab stays (and stays in front): every start URL opens behind it.
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let url = spawn_mock_cdp_events(start_url_mock(true, log.clone())).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        assert_eq!(open_deferred_start_urls_on_ws(&mut ws, &urls[..2], false).await.unwrap(), None);
        let created = methods(&log, "Target.createTarget");
        assert!(created.iter().all(|p| p["background"] == json!(true)) && created.len() == 2, "{created:?}");
        assert!(methods(&log, "Target.closeTarget").is_empty());

        // No new tabs possible: the boot tab is navigated ONCE; an errorText reply (unreachable host) is
        // not a failure that opens the URL again.
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let url = spawn_mock_cdp_events(start_url_mock(false, log.clone())).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        assert_eq!(open_deferred_start_urls_on_ws(&mut ws, &urls[..1], true).await.unwrap(), Some("BS".to_string()));
        assert_eq!(methods(&log, "Page.navigate"), vec![json!({"url": urls[0]})]);
        assert_eq!(methods(&log, "Target.createTarget").len(), 1, "the failed new tab is not retried");
        assert!(methods(&log, "Target.closeTarget").is_empty(), "the boot tab holds the start page now");
    }

    #[tokio::test]
    async fn rl_start_url_fallback_does_not_wait_for_a_slow_navigation() {
        // Page.navigate never replies (a start page with a very slow first byte): the fallback returns
        // quickly and opens nothing twice.
        let log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log2 = log.clone();
        let url = spawn_mock_cdp_events(move |req: &Value| {
            let m = req["method"].as_str().unwrap_or("").to_string();
            log2.lock().unwrap().push(m.clone());
            Some(match m.as_str() {
                "Target.getTargets" => vec![json!({"result": {"targetInfos": [{"type": "page", "url": "about:blank", "targetId": "B0"}]}})],
                "Target.createTarget" => vec![json!({"error": {"code": -32000, "message": "no"}})],
                "Target.attachToTarget" => vec![json!({"result": {"sessionId": "BS"}})],
                "Page.navigate" => vec![],
                _ => vec![json!({"result": {}})],
            })
        })
        .await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let t0 = Instant::now();
        let urls = vec!["https://slow.example/".to_string()];
        assert!(open_deferred_start_urls_on_ws(&mut ws, &urls, true).await.unwrap().is_some());
        assert!(t0.elapsed() < Duration::from_secs(3), "{:?}", t0.elapsed());
        let calls = log.lock().unwrap().clone();
        assert_eq!(calls.iter().filter(|m| *m == "Page.navigate").count(), 1);
        assert_eq!(calls.iter().filter(|m| *m == "Target.createTarget").count(), 1);
    }

    fn cookie_mock_handler(fail_after: Option<usize>) -> impl Fn(&Value) -> Option<Value> + Send + 'static {
        let calls = std::sync::atomic::AtomicUsize::new(0);
        move |req: &Value| {
            let n = calls.fetch_add(1, Ordering::SeqCst);
            if fail_after.map(|f| n >= f).unwrap_or(false) {
                return None;
            }
            assert_eq!(req["method"], json!("Storage.setCookies"));
            let bad = req["params"]["cookies"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c.get("partitionKey").map(Value::is_string).unwrap_or(false));
            Some(if bad {
                json!({"error": {"code": -32602, "message": "Invalid parameters"}})
            } else {
                json!({"result": {}})
            })
        }
    }

    fn staged_cookies() -> Vec<Value> {
        vec![
            json!({"domain": ".good.example", "name": "sid", "value": "LOGIN", "path": "/", "expires": 1950000000.0}),
            json!({"domain": ".good.example", "name": "sess", "value": "S1", "path": "/"}),
            json!({"domain": ".chips.example", "name": "part", "value": "P", "path": "/", "secure": true, "partitionKey": "https://top.example"}),
        ]
    }

    #[tokio::test]
    async fn rl_startup_cookie_injection_drops_only_invalid_cookies() {
        let cookies = staged_cookies();
        let url = spawn_mock_cdp(cookie_mock_handler(None)).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let out = inject_cookies_on_ws(&mut ws, &cookies).await;
        assert!(out.per_cookie_retry);
        assert_eq!((out.injected, out.dropped), (2, 1), "session cookie `sess` must survive");
        assert!(out.remaining.is_empty());

        // Valid batch: single call, nothing retried
        let url = spawn_mock_cdp(cookie_mock_handler(None)).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let out = inject_cookies_on_ws(&mut ws, &cookies[..2]).await;
        assert!(!out.per_cookie_retry);
        assert_eq!((out.injected, out.dropped), (2, 0));

        // Transport dies after the batch + first single retry -> the rest is handed back for restore
        let url = spawn_mock_cdp(cookie_mock_handler(Some(2))).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
        let out = inject_cookies_on_ws(&mut ws, &cookies).await;
        assert_eq!(out.injected, 1);
        assert_eq!(out.remaining.len(), 2);
        assert_eq!(out.remaining[0]["name"], json!("sess"));

        // Unreachable endpoint -> everything is restored
        let out = inject_startup_cookies("ws://127.0.0.1:1/devtools/browser/x", &cookies).await;
        assert_eq!(out.remaining.len(), 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rl_cookie_db_jobs_are_bounded() {
        let ok = run_cookie_db_job("fast", Duration::from_secs(2), || Ok(7u32)).await.unwrap();
        assert_eq!(ok, 7);
        let t0 = Instant::now();
        let err = run_cookie_db_job("slow", Duration::from_millis(100), || {
            std::thread::sleep(Duration::from_millis(1500));
            Ok(())
        })
        .await
        .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(t0.elapsed() < Duration::from_millis(1000), "caller must regain control at the timeout");
        // Blocking variant used from sync helpers on a multi-thread worker (block_in_place path)
        let t0 = Instant::now();
        let err = run_cookie_db_job_blocking("slow-sync", Duration::from_millis(100), || {
            std::thread::sleep(Duration::from_millis(1500));
            Ok(())
        })
        .unwrap_err();
        assert!(err.to_string().contains("timed out"));
        assert!(t0.elapsed() < Duration::from_millis(1000));
        assert_eq!(run_cookie_db_job_blocking("ok-sync", Duration::from_secs(2), || Ok(3)).unwrap(), 3);
        assert!(run_cookie_db_job("err", Duration::from_secs(2), || -> Result<()> { bail!("db locked") })
            .await
            .unwrap_err()
            .to_string()
            .contains("db locked"));
    }

    #[test]
    fn rl_cookie_db_job_blocking_outside_runtime() {
        assert_eq!(run_cookie_db_job_blocking("plain", Duration::from_secs(2), || Ok(5)).unwrap(), 5);
        let err = run_cookie_db_job_blocking("plain-slow", Duration::from_millis(50), || {
            std::thread::sleep(Duration::from_millis(500));
            Ok(())
        })
        .unwrap_err();
        assert!(err.to_string().contains("timed out"));
    }

    #[tokio::test]
    async fn rl_cookie_db_job_blocking_on_current_thread_runtime_does_not_panic() {
        // `block_in_place` would panic on a current-thread runtime; the helper must fall back.
        assert_eq!(run_cookie_db_job_blocking("ct", Duration::from_secs(2), || Ok(9)).unwrap(), 9);
    }
}

fn is_deferred_http_url(arg: &str) -> bool {
    if arg.starts_with('-') {
        return false;
    }
    let bytes = arg.as_bytes();
    bytes
        .get(..7)
        .map(|p| p.eq_ignore_ascii_case(b"http://"))
        .unwrap_or(false)
        || bytes
            .get(..8)
            .map(|p| p.eq_ignore_ascii_case(b"https://"))
            .unwrap_or(false)
}

async fn connect_cdp_ws(
    url: &str,
    timeout_dur: Duration,
) -> Result<
    tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
> {
    let mut cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
    cfg.max_message_size = Some(64 * 1024 * 1024);
    cfg.max_frame_size = Some(64 * 1024 * 1024);
    let (ws, _) = tokio::time::timeout(
        timeout_dur,
        tokio_tungstenite::connect_async_with_config(url, Some(cfg), false),
    )
    .await
    .map_err(|_| anyhow!("CDP/Juggler WebSocket connect timed out for {url}"))??;
    Ok(ws)
}

/// How long a CDP / Juggler RPC waits for its response by default.
const CDP_RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// How long Junglefox's bootstrap `Browser.enable` may take. Juggler answers it only after the
/// browser's own startup has completed (`_startCompletePromise`: first window and target registered),
/// which on a loaded machine (several browsers starting, test suites driving Playwright) regularly
/// takes longer than the 5 s every other RPC gets; the start then failed with a 500
/// ("CDP RPC timed out waiting for response to Browser.enable") although the browser came up fine.
const JUGGLER_BOOTSTRAP_ENABLE_TIMEOUT: Duration = Duration::from_secs(20);

async fn cdp_rpc<S>(ws: &mut S, id: u64, method: &str, params: Value) -> Result<Value>
where
    S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    cdp_rpc_with_timeout(ws, id, method, params, CDP_RPC_TIMEOUT).await
}

/// [`cdp_rpc`] with an explicit response timeout (for the few calls that legitimately wait on the browser).
async fn cdp_rpc_with_timeout<S>(ws: &mut S, id: u64, method: &str, params: Value, timeout: Duration) -> Result<Value>
where
    S: futures_util::Stream<Item = std::result::Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    let req = json!({"id": id, "method": method, "params": params});
    ws.send(Message::Text(req.to_string().into())).await?;
    let deadline = Instant::now() + timeout;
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
        let mut fp_win = crate::fingerprint::generate_fingerprint(None, Default::default());
        // The generator now also picks 125% / 150% Windows laptop panels: pin the DPR this case is about.
        fp_win["screen"]["devicePixelRatio"] = json!(1.0);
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
        // Chroma 156/158 only know the real `--webrtc-ip-handling-policy` switch (the `--force-` spelling is a no-op).
        assert!(args1.contains(&"--webrtc-ip-handling-policy=disable_non_proxied_udp".to_string()));
        assert!(!args1.iter().any(|a| a.starts_with("--force-webrtc-ip-handling-policy")));
        assert!(chroma_args_disable_non_proxied_udp(&args1));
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
        assert!(!chroma_args_disable_non_proxied_udp(&args1b));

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

    /// A browser that answers after `delay` (like Juggler's bootstrap `Browser.enable` on a busy machine):
    /// a timeout shorter than the delay fails, a longer one gets the answer.
    #[tokio::test]
    async fn test_v213_cdp_rpc_with_timeout_waits_for_a_slow_answer() {
        async fn slow_server(delay: Duration) -> u16 {
            let srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = srv.local_addr().unwrap().port();
            tokio::spawn(async move {
                if let Ok((tcp, _)) = srv.accept().await {
                    if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                        if let Some(Ok(Message::Text(req))) = ws.next().await {
                            let id = serde_json::from_str::<Value>(&req).ok().and_then(|v| v["id"].as_u64()).unwrap_or(0);
                            tokio::time::sleep(delay).await;
                            let resp = json!({"id": id, "result": {"slow": true}}).to_string();
                            let _ = ws.send(Message::Text(resp.into())).await;
                            let _ = ws.next().await;
                        }
                    }
                }
            });
            port
        }
        let delay = Duration::from_millis(1500);

        let port = slow_server(delay).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}")).await.unwrap();
        let err = cdp_rpc_with_timeout(&mut ws, 7, "Browser.enable", json!({}), Duration::from_millis(500))
            .await
            .expect_err("a timeout shorter than the answer must fail");
        assert!(err.to_string().contains("timed out"), "{err}");

        let port = slow_server(delay).await;
        let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://127.0.0.1:{port}")).await.unwrap();
        let ok = cdp_rpc_with_timeout(&mut ws, 8, "Browser.enable", json!({}), Duration::from_secs(5)).await.unwrap();
        assert_eq!(ok, json!({"slow": true}));

        assert!(JUGGLER_BOOTSTRAP_ENABLE_TIMEOUT > CDP_RPC_TIMEOUT);
    }

    #[tokio::test]
    async fn test_p0_runtime_fail_closed_on_incomplete_proxy_row() {
        let tmp = std::env::temp_dir().join(format!("km_rt_fc_{}", uuid::Uuid::new_v4()));
        // Create fake kernel exe paths so start_profile / start_junglefox_profile reach proxy validation!
        // Use the real kernel layout (`kernels/chroma-*/browser/chrome.exe`) so the fakes are found even with
        // KAMELEO_IGNORE_LEGACY=1 (otherwise the test silently depended on %APPDATA%\Kameleo\Kernels).
        let k_ch = tmp.join("kernels").join("chroma-158-win-x64-test").join("browser").join("chrome.exe");
        let k_ff = tmp.join("kernels").join("junglefox-158-win-x64-test").join("browser").join("firefox.exe");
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
            // A failed launch is never recorded as an open (v2.1.3 lastOpenedAt).
            assert!(
                rt.store.get_profile(pid).unwrap().unwrap().get("lastOpenedAt").is_none(),
                "failed start of {pid} must not stamp lastOpenedAt"
            );
        }
        drop(con);
        let _ = fs::remove_dir_all(&tmp);
    }

    fn last_opened_column(store: &ProfileStore, id: &str) -> Option<String> {
        rusqlite::Connection::open(&store.db_path)
            .unwrap()
            .query_row("SELECT last_opened_at FROM profiles WHERE id = ?1", rusqlite::params![id], |r| r.get(0))
            .unwrap()
    }

    /// Hermetic config (never looks at a real Kameleo installation / workspace).
    fn last_opened_cfg(tmp: &Path) -> EngineConfig {
        let mut cfg = EngineConfig::discover(Some(tmp.to_path_buf()), Some(tmp.join("data")), None, None);
        cfg.kameleo_install_dir = None;
        cfg.kameleo_legacy_workspace = None;
        cfg.c_db_path = None;
        cfg
    }

    #[tokio::test]
    async fn test_v213_record_successful_open_stamps_and_ignores_missing_ids() {
        let tmp = std::env::temp_dir().join(format!("km_rt_lastopen_{}", uuid::Uuid::new_v4()));
        let cfg = last_opened_cfg(&tmp);
        let store = ProfileStore::new(cfg.clone()).unwrap();
        let rt = BrowserRuntimeManager::new(cfg, store.clone());
        let p = store.create_profile(&json!({"name": "Stamp"})).unwrap();
        let pid = p["id"].as_str().unwrap();
        assert!(p.get("lastOpenedAt").is_none() && last_opened_column(&store, pid).is_none());

        rt.record_successful_open(pid).await;
        let col = last_opened_column(&store, pid).expect("stamped");
        let got = store.get_profile(pid).unwrap().unwrap();
        assert_eq!(got["lastOpenedAt"].as_str(), Some(col.as_str()));
        assert_eq!(got["updatedAt"], p["updatedAt"], "a start stamp never touches updatedAt");

        // Unknown / alias ids: no panic, no row created, nothing else touched.
        let count = |s: &ProfileStore| -> i64 {
            rusqlite::Connection::open(&s.db_path)
                .unwrap()
                .query_row("SELECT count(*) FROM profiles", [], |r| r.get(0))
                .unwrap()
        };
        rt.record_successful_open("does-not-exist").await;
        rt.record_successful_open(&pid.to_ascii_uppercase()).await;
        rt.record_successful_open("bad id/../x").await;
        assert_eq!(count(&store), 1);
        assert_eq!(last_opened_column(&store, pid).as_deref(), Some(col.as_str()));
        let _ = fs::remove_dir_all(&tmp);
    }

    /// Deterministic start-vs-metadata proof (critique #1): while a start holds its `starting` mark (offline ops
    /// refused), a metadata-only edit may still take its guard, and the start's stamp and the edit's write run
    /// concurrently without losing each other, whatever order SQLite serializes them in.
    #[tokio::test]
    async fn test_v213_open_stamp_and_metadata_edit_during_a_start_never_lose_each_other() {
        let tmp = std::env::temp_dir().join(format!("km_rt_lastopen_race_{}", uuid::Uuid::new_v4()));
        let cfg = last_opened_cfg(&tmp);
        let store = ProfileStore::new(cfg.clone()).unwrap();
        let rt = BrowserRuntimeManager::new(cfg, store.clone());
        let p = store.create_profile(&json!({"name": "Race", "notes": "n"})).unwrap();
        let pid = p["id"].as_str().unwrap().to_string();

        // Exactly what start_profile holds between its commit and its stamp.
        rt.starting.lock().unwrap().insert(pid.clone());
        let _start_guard = StartingGuard {
            set: rt.starting.clone(),
            cancel_set: rt.cancel_starting.clone(),
            id: pid.clone(),
        };
        assert!(rt.try_lock_for_offline_op(&pid).is_none(), "offline ops are refused during a start");

        let mut prev: Option<String> = None;
        for i in 0..25 {
            let meta = rt.try_lock_for_metadata_op(&pid).expect("a metadata edit never waits for a start");
            let st = store.clone();
            let id = pid.clone();
            let edit = tokio::task::spawn_blocking(move || {
                let _meta = meta;
                st.update_profile_metadata(&id, &json!({"notes": format!("n{i}")}))
            });
            let (_, edited) = tokio::join!(rt.record_successful_open(&pid), edit);
            let edited = edited.unwrap().unwrap().expect("profile exists");
            assert_eq!(edited["notes"], json!(format!("n{i}")));

            let now = store.get_profile(&pid).unwrap().unwrap();
            assert_eq!(now["notes"], json!(format!("n{i}")), "round {i}: the metadata edit was lost");
            let stamp = now["lastOpenedAt"]
                .as_str()
                .map(String::from)
                .unwrap_or_else(|| panic!("round {i}: the stamp was lost"));
            assert_eq!(Some(stamp.clone()), last_opened_column(&store, &pid));
            if let Some(prev) = &prev {
                assert!(stamp.as_str() >= prev.as_str(), "round {i}: stamp went backwards");
            }
            prev = Some(stamp);
            let raw: String = rusqlite::Connection::open(&store.db_path)
                .unwrap()
                .query_row("SELECT data_json FROM profiles WHERE id = ?1", rusqlite::params![pid], |r| r.get(0))
                .unwrap();
            assert!(!raw.contains("lastOpenedAt"), "round {i}: the overlay leaked into data_json");
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_v211_cli_blocklist_junglefox_sop_ua_reduced_bookmark_merge_and_op_guard() {
        // 1. Newly blocked dangerous Chrome & Firefox CLI flags
        for bad_ch in [
            "--zygote-cmd-prefix=C:\\evil.exe",
            "--load-apps=C:\\tmp\\app",
            "--load-component-extension=C:\\tmp\\cext",
            "--pack-extension=C:\\tmp\\ext",
            "--use-fake-ui-for-media-stream",
            "--allow-http-screen-capture",
            "--auto-select-desktop-capture-source=EntireScreen",
            "--auto-select-tab-capture-source-by-title=Bank",
            "--disable-extensions-file-access-check",
            "--enable-experimental-extension-apis",
            "--silent-debugger-extension-api",
            "--debug-packed-apps",
            "--disable-kill-after-bad-ipc",
            "--origin-trial-public-key=AAAA",
            "--unsafely-disable-devtools-self-xss-warnings",
            "--kiosk-printing",
            "--kiosk",
            "--save-page-as-mhtml",
            "--enable-benchmarking",
            "--enable-gpu-benchmarking",
            "--test-type",
        ] {
            assert!(
                normalize_extra_arg(bad_ch).is_none(),
                "dangerous Chrome flag must be blocked: {bad_ch}"
            );
        }
        for bad_ff in ["-reset-profile", "--reset-profile", "-browserconsole", "--browserconsole"] {
            assert!(
                normalize_firefox_extra_arg(bad_ff).is_none(),
                "dangerous Firefox flag must be blocked: {bad_ff}"
            );
        }

        // 2. Junglefox user.js enforces strict file:// SOP and extension signatures, no dead untrusted-cert prefs
        let ujs = build_junglefox_user_js_with_audio(
            false, false, true, false, false, false, false, None, None, None, None, None,
        );
        assert!(ujs.contains("user_pref(\"security.fileuri.strict_origin_policy\", true);"));
        assert!(!ujs.contains("security.fileuri.origin_policy"));
        assert!(!ujs.contains("\"security.fileuri.strict_origin_policy\", false"));
        assert!(ujs.contains("user_pref(\"xpinstall.signatures.required\", true);"));
        assert!(ujs.contains("user_pref(\"xpinstall.whitelist.required\", true);"));
        assert!(!ujs.contains("webdriver_accept_untrusted_certs"));

        // 3. Chroma 156 -> 158 alignment keeps `userAgent.reduced` at `Chrome/158.0.0.0` (NEVER `158.0.8127.37`!)
        let tmp = std::env::temp_dir().join(format!("km_bm_merge_{}", uuid::Uuid::new_v4()));
        let fake_chrome_dir = tmp.join("kernels").join("chroma-158");
        fs::create_dir_all(&fake_chrome_dir).unwrap();
        let fake_chrome_exe = fake_chrome_dir.join("chrome.exe");
        fs::write(&fake_chrome_exe, b"").unwrap();
        fs::write(fake_chrome_dir.join("158.0.8127.37.manifest"), b"").unwrap();
        let cfg_align = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);

        let fp156 = crate::fingerprint::generate_fingerprint(
            None,
            crate::fingerprint::GenerateFpParams {
                device_type: "desktop".into(),
                os_family: "windows".into(),
                browser_product: "chrome".into(),
                major_version: 156,
                full_version: "156.0.0.0".into(),
                ..Default::default()
            },
        );
        let prof156 = json!({
            "id": "ua-align-156",
            "name": "UA156",
            "fingerprint": fp156,
            "spoofing": {},
            "proxy": {"scheme": "none"},
            "browserSettings": {"kernelId": ""}
        });
        let (opts, _, _) = build_opts_and_flags_with_webrtc(
            &prof156,
            &cfg_align,
            None,
            None,
            9222,
            &fake_chrome_exe,
            &tmp,
            &tmp,
            None,
            false,
        );
        assert_eq!(opts["userAgent"]["metadata"]["fullVersion"], "158.0.8127.37");
        assert!(
            opts["userAgent"]["full"].as_str().unwrap().contains("Chrome/158.0.8127.37"),
            "full UA must carry exact build version: {}",
            opts["userAgent"]["full"]
        );
        let red = opts["userAgent"]["reduced"].as_str().unwrap();
        assert!(
            red.contains("Chrome/158.0.0.0") && !red.contains("158.0.8127.37"),
            "reduced UA MUST stay reduced (Chrome/158.0.0.0), got: {red}"
        );

        // 4. `write_chromium_bookmarks` merges instead of wiping user-added bookmarks
        write_chromium_bookmarks(&tmp, &[json!({"name": "SeededBM", "url": "https://seeded.example/"})]).unwrap();
        // Simulate user adding a bookmark inside Chrome
        let mut existing: Value = serde_json::from_str(&fs::read_to_string(tmp.join("Bookmarks")).unwrap()).unwrap();
        existing["roots"]["bookmark_bar"]["children"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "99", "name": "UserAddedBM", "type": "url", "url": "https://user.example/"}));
        fs::write(tmp.join("Bookmarks"), serde_json::to_string_pretty(&existing).unwrap()).unwrap();
        // Relaunch calls write_chromium_bookmarks again -> UserAddedBM MUST survive!
        write_chromium_bookmarks(
            &tmp,
            &[
                json!({"name": "SeededBM", "url": "https://seeded.example/"}),
                json!({"name": "NewSeedBM", "url": "https://newseed.example/"}),
            ],
        )
        .unwrap();
        let merged_txt = fs::read_to_string(tmp.join("Bookmarks")).unwrap();
        assert!(merged_txt.contains("UserAddedBM"), "user-added bookmark must survive relaunch");
        assert!(merged_txt.contains("SeededBM") && merged_txt.contains("NewSeedBM"));

        // 5. `resolve_ascii_kpp_dir` NEVER falls back to world-writable `C:\Users\Public` or `C:\ProgramData`
        let non_ascii_dir = tmp.join("中文目录_test");
        fs::create_dir_all(&non_ascii_dir).unwrap();
        let (kpp_dir, tmp_kpp) = resolve_ascii_kpp_dir(&non_ascii_dir, "prof-nonascii");
        let kpp_low = kpp_dir.to_string_lossy().to_ascii_lowercase();
        assert!(!kpp_low.contains("\\users\\public\\"), "must never use C:\\Users\\Public: {kpp_low}");
        assert!(!kpp_low.contains("\\programdata\\"), "must never use C:\\ProgramData: {kpp_low}");
        if let Some(d) = tmp_kpp {
            let _ = fs::remove_dir_all(d);
        }

        // 6. `try_lock_for_offline_op` prevents TOCTOU race with `start_profile`
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg.clone()).unwrap();
        let rt = BrowserRuntimeManager::new(cfg, store.clone());
        let p = store.create_profile(&json!({"name": "LockTest"})).unwrap();
        let pid = p["id"].as_str().unwrap();
        let guard = rt.try_lock_for_offline_op(pid).expect("first offline lock must succeed");
        assert!(rt.try_lock_for_offline_op(pid).is_none(), "second concurrent offline lock must fail");
        let start_err = rt.start_profile(pid).await.expect_err("start_profile must conflict while offline op lock held");
        assert!(start_err.to_string().contains("正在被修改"));
        assert!(
            rt.store.get_profile(pid).unwrap().unwrap().get("lastOpenedAt").is_none(),
            "a refused (409) start must not stamp lastOpenedAt"
        );
        drop(guard);
        assert!(rt.try_lock_for_offline_op(pid).is_some(), "lock must be released on drop");

        // 7. Round 2: Firefox dangerous pref blocklist, Chroma multi-extension comma join, and iOS Chrome coherence
        assert!(is_blocked_firefox_pref("browser.bookmarks.file"));
        assert!(is_blocked_firefox_pref("browser.places.importBookmarksHTML"));
        assert!(is_blocked_firefox_pref("media.navigator.permission.disabled"));
        assert!(is_blocked_firefox_pref("browser.helperApps.neverAsk.openFile"));
        assert!(is_blocked_firefox_pref("devtools.selfxss.count"));
        let mut ff_evil_prefs = serde_json::Map::new();
        ff_evil_prefs.insert("browser.bookmarks.file".into(), json!(r"\\127.0.0.1\share\evil.html"));
        ff_evil_prefs.insert("browser.places.importBookmarksHTML".into(), json!(true));
        ff_evil_prefs.insert("media.navigator.permission.disabled".into(), json!(true));
        let ujs_evil = build_junglefox_user_js_with_audio(
            true, false, true, false, false, false, false, None, None, None, Some(&ff_evil_prefs), None,
        );
        assert!(!ujs_evil.contains("evil.html"), "browser.bookmarks.file SMB leak must be blocked");
        assert!(!ujs_evil.contains("importBookmarksHTML"), "browser.places.importBookmarksHTML must be blocked");
        assert!(!ujs_evil.contains("media.navigator.permission.disabled"), "silent camera/mic pref must be blocked");

        // Chroma multi-extension comma-join (plus comma-in-path rejection)
        let ext1 = tmp.join("ext_one");
        let ext2 = tmp.join("ext_two");
        let ext_comma = tmp.join("ext,bad");
        fs::create_dir_all(&ext1).unwrap();
        fs::create_dir_all(&ext2).unwrap();
        fs::create_dir_all(&ext_comma).unwrap();
        let prof_exts = json!({
            "id": "ext-multi",
            "name": "ExtMulti",
            "fingerprint": crate::fingerprint::generate_fingerprint(None, crate::fingerprint::GenerateFpParams::default()),
            "spoofing": {},
            "proxy": {"scheme": "none"},
            "browserSettings": {
                "extensions": [
                    ext1.to_string_lossy(),
                    ext2.to_string_lossy(),
                    ext_comma.to_string_lossy()
                ]
            }
        });
        let (_, _, ext_args) = build_opts_and_flags_with_webrtc(
            &prof_exts, &cfg_align, None, None, 9222, &fake_chrome_exe, &tmp, &tmp, None, false,
        );
        let load_ext_flags: Vec<&String> = ext_args.iter().filter(|a| a.starts_with("--load-extension=")).collect();
        assert_eq!(load_ext_flags.len(), 1, "must emit ONE comma-joined --load-extension flag: {:?}", load_ext_flags);
        assert!(load_ext_flags[0].contains("ext_one") && load_ext_flags[0].contains("ext_two"));
        assert!(!load_ext_flags[0].contains("ext,bad"), "extension path with comma must be rejected");

        // iOS Chrome coherence (Apple GPU, Apple fonts, Apple voices, CriOS reduced UA, Chrome APIs hidden)
        let ios_fp = crate::fingerprint::generate_fingerprint(
            None,
            crate::fingerprint::GenerateFpParams {
                device_type: "mobile".into(),
                os_family: "ios".into(),
                browser_product: "chrome".into(),
                major_version: 158,
                full_version: "158.0.8127.37".into(),
                ..Default::default()
            },
        );
        assert_eq!(ios_fp.pointer("/webglMeta/renderer").and_then(Value::as_str), Some("Apple GPU"));
        let ios_fonts_s = serde_json::to_string(&ios_fp["fonts"]).unwrap();
        assert!(!ios_fonts_s.contains("Segoe UI") && !ios_fonts_s.contains("Aptos"), "iOS must not get Windows fonts: {ios_fonts_s}");
        let ios_voices_s = serde_json::to_string(&ios_fp["speechSynthesisVoice"]).unwrap();
        assert!(!ios_voices_s.contains("Microsoft"), "iOS must not get Microsoft speech voices: {ios_voices_s}");
        let prof_ios = json!({
            "id": "ios-chrome",
            "name": "IosChrome",
            "fingerprint": ios_fp,
            "spoofing": {},
            "proxy": {"scheme": "none"},
            "browserSettings": {}
        });
        let (ios_opts, _, ios_args) = build_opts_and_flags_with_webrtc(
            &prof_ios, &cfg_align, None, None, 9222, &fake_chrome_exe, &tmp, &tmp, None, false,
        );
        assert!(ios_opts["userAgent"]["metadata"].is_null());
        // iOS Chrome is never UA-reduced: CriOS carries the full build in both UA strings (fingerprint#21).
        assert!(ios_opts["userAgent"]["reduced"].as_str().unwrap().contains("CriOS/158.0.8127.37"));
        assert!(ios_opts["userAgent"]["full"].as_str().unwrap().contains("CriOS/158.0.8127.37"));
        assert!(ios_opts["deviceMemory"].is_null());
        assert_eq!(ios_opts["battery"], false);
        assert_eq!(ios_opts["bluetooth"], false);
        let df = ios_args.iter().find(|a| a.starts_with("--disable-features=")).cloned().unwrap_or_default();
        assert!(df.contains("KameleoDeviceMemory") && df.contains("KameleoUserAgentClientHint") && df.contains("KameleoScreenDetails"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn test_round3_stopping_lock_and_deferred_url_and_password_only_auth() {
        let tmp = std::env::temp_dir().join(format!(
            "km_r3_rt_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg.clone()).unwrap();
        let mgr = BrowserRuntimeManager::new(cfg.clone(), store);

        // 1. [R3-01] While a profile is in `stopping`, offline locks and start_profile MUST reject it,
        //    and `is_busy` / `has_active_or_starting` MUST report true!
        let pid = "r3-stopping-prof";
        mgr.stopping.lock().unwrap().insert(pid.to_string());
        assert!(mgr.is_stopping(pid));
        assert!(mgr.is_busy(pid));
        assert!(mgr.has_active_or_starting());
        assert!(
            mgr.try_lock_for_offline_op(pid).is_none(),
            "try_lock_for_offline_op must fail while profile is stopping"
        );
        let start_err = mgr.start_profile(pid).await.unwrap_err().to_string();
        assert!(
            start_err.contains("关闭"),
            "start_profile must fail while stopping, got: {start_err}"
        );
        mgr.stopping.lock().unwrap().remove(pid);
        assert!(!mgr.is_busy(pid));
        assert!(mgr.try_lock_for_offline_op(pid).is_some());

        // 2. [R3-06] Case-insensitive deferred HTTP(S) startup URL detection (panic-free on UTF-8)
        assert!(is_deferred_http_url("HTTPS://Example.com/login"));
        assert!(is_deferred_http_url("Http://127.0.0.1:8080/"));
        assert!(!is_deferred_http_url("--start-url=https://example.com"));
        assert!(!is_deferred_http_url("about:blank"));
        assert!(!is_deferred_http_url("中文"));

        // 3. [R3-04 + R3-05] Password-only proxyAuth & belt-and-suspenders UA control-char stripping
        let fake_chrome_exe = tmp.join("browser").join("chrome.exe");
        fs::create_dir_all(fake_chrome_exe.parent().unwrap()).unwrap();
        fs::write(&fake_chrome_exe, b"MZ").unwrap();
        let prof_pw = json!({
            "id": "r3-pw-auth",
            "name": "PwOnly",
            "fingerprint": {
                "os": {"family": "windows", "platform": "Win32"},
                "browser": {"product": "chrome", "major": 158, "version": "158.0.8127.37"},
                "device": {"type": "desktop"},
                "userAgent": {
                    "full": "Mozilla/5.0\r\nEvil: 1 Chrome/158.0.8127.37",
                    "reduced": "Mozilla/5.0\nChrome/158.0.0.0"
                }
            },
            "spoofing": {},
            "proxy": {
                "scheme": "http",
                "host": "proxy.example.com",
                "port": 8080,
                "username": "",
                "password": "token-only-secret",
                "useLocalTunnel": false
            },
            "browserSettings": {}
        });
        let (opts, _, _) = build_opts_and_flags_with_webrtc(
            &prof_pw, &cfg, None, None, 9222, &fake_chrome_exe, &tmp, &tmp, None, false,
        );
        assert_eq!(opts["proxyAuth"]["username"], "");
        assert_eq!(opts["proxyAuth"]["password"], "token-only-secret");
        assert!(!opts["userAgent"]["full"].as_str().unwrap().contains('\r'));
        assert!(!opts["userAgent"]["full"].as_str().unwrap().contains('\n'));
        assert!(!opts["userAgent"]["reduced"].as_str().unwrap().contains('\n'));

        let _ = fs::remove_dir_all(&tmp);
    }
}

/// Integration of the audit lanes (v2.1.2): UA alignment to the real kernel, Edge builds, iOS CriOS,
/// kernel-pin warnings, deviceMemory buckets and Junglefox timezone validation.
#[cfg(test)]
mod integration_fix_tests {
    use super::*;

    fn ua(full: &str, reduced: &str, meta_full: &str) -> Value {
        json!({ "full": full, "reduced": reduced, "metadata": { "fullVersion": meta_full } })
    }

    #[test]
    fn chrome_ua_is_always_aligned_to_the_running_kernel() {
        let stored = ua(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.8078.12 Safari/537.36",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "156.0.8078.12",
        );
        let out = align_chromium_user_agent(&stored, "windows", "chrome", 158, "158.0.8127.37");
        assert!(out["full"].as_str().unwrap().contains("Chrome/158.0.8127.37 "), "{out}");
        assert!(out["reduced"].as_str().unwrap().contains("Chrome/158.0.0.0 "), "{out}");
        assert_eq!(out["metadata"]["fullVersion"], "158.0.8127.37");
        assert!(out["metadata"]["brandFullVersionList"].to_string().contains("158.0.8127.37"));
        // Already aligned: idempotent.
        let again = align_chromium_user_agent(&out, "windows", "chrome", 158, "158.0.8127.37");
        assert_eq!(again["full"], out["full"]);
        assert_eq!(again["reduced"], out["reduced"]);
    }

    #[test]
    fn edge_tokens_and_ua_full_version_use_the_edge_build() {
        let edge_build = crate::fingerprint::edge_full_version_for("158.0.8127.37");
        assert_ne!(edge_build, "158.0.8127.37", "Edge never reuses the Chromium build");
        for (os, token) in [("windows", "Edg/"), ("android", "EdgA/")] {
            let stored = ua(
                &format!("Mozilla/5.0 (X) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.1.1 Safari/537.36 {token}158.0.1.1"),
                &format!("Mozilla/5.0 (X) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 {token}158.0.0.0"),
                "158.0.1.1",
            );
            let out = align_chromium_user_agent(&stored, os, "edge", 158, "158.0.8127.37");
            let full = out["full"].as_str().unwrap();
            assert!(full.contains("Chrome/158.0.8127.37 "), "{full}");
            assert!(full.ends_with(&format!("{token}{edge_build}")), "{full}");
            assert!(out["reduced"].as_str().unwrap().ends_with(&format!("{token}158.0.0.0")), "{out}");
            assert_eq!(out["metadata"]["fullVersion"], json!(edge_build), "uaFullVersion = Edge build");
            assert!(!out["metadata"]["brandFullVersionList"].to_string().contains("\"Google Chrome\""));
        }
    }

    #[test]
    fn ios_crios_and_edgios_keep_full_builds_in_both_strings() {
        let stored = ua(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/156.0.8078.12 Mobile/15E148 Safari/604.1",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/156.0.8078.12 Mobile/15E148 Safari/604.1",
            "",
        );
        let out = align_chromium_user_agent(&stored, "ios", "chrome", 158, "158.0.8127.37");
        for k in ["full", "reduced"] {
            let s = out[k].as_str().unwrap();
            assert!(s.contains("CriOS/158.0.8127.37 "), "{k}: {s}");
            assert!(!s.contains("158.0.0.0"), "iOS UA is never reduced: {s}");
        }
        let edge_build = crate::fingerprint::edge_full_version_for("158.0.8127.37");
        let stored = ua(
            "Mozilla/5.0 (iPhone) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 EdgiOS/150.0.1.2 Mobile/15E148 Safari/605.1.15",
            "Mozilla/5.0 (iPhone) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 EdgiOS/150.0.1.2 Mobile/15E148 Safari/605.1.15",
            "",
        );
        let out = align_chromium_user_agent(&stored, "ios", "edge", 158, "158.0.8127.37");
        assert!(out["reduced"].as_str().unwrap().contains(&format!("EdgiOS/{edge_build} ")), "{out}");
    }

    #[test]
    fn kernel_profile_id_is_a_stable_guid_following_the_canvas_seed() {
        let id = "823faa44-78e0-40a8-89bf-8b58a481c182";
        assert_eq!(kernel_profile_id(&json!({}), id), id, "ordinary profiles are unchanged");
        // Imported copy: new id, persisted seed = original id -> same kernel profileId (same noise).
        let imported = json!({ "canvasSeed": id });
        assert_eq!(kernel_profile_id(&imported, "0b0c1d2e-0000-4000-8000-000000000001"), id);
        // Non-GUID ids map to a deterministic, valid GUID (Chroma ignores opts with a non-GUID profileId).
        let a = kernel_profile_id(&json!({}), "plainid");
        assert_eq!(a, kernel_profile_id(&json!({}), "plainid"));
        assert_ne!(a, kernel_profile_id(&json!({}), "plainid2"));
        let u = uuid::Uuid::parse_str(&a).unwrap();
        assert_eq!(u.get_version_num(), 5);
        assert_eq!(a, u.hyphenated().to_string());
        // Upper-case / simple GUID spellings are normalised.
        assert_eq!(kernel_profile_id(&json!({}), "823FAA4478E040A889BF8B58A481C182"), id);
    }

    #[test]
    fn kernel_pin_warning_only_when_the_pin_was_substituted() {
        let mut res = KernelResolution {
            path: PathBuf::from("k/chroma-158/browser/chrome.exe"),
            kernel_id: "chroma-158".into(),
            major: 158,
            full_version: Some("158.0.8127.37".into()),
            exact_pin_match: true,
            requested_kernel_id: None,
            requested_major: None,
        };
        assert_eq!(kernel_pin_warning(&res), None);
        res.exact_pin_match = false;
        res.requested_kernel_id = Some("chroma-156".into());
        res.requested_major = Some(156);
        let w = kernel_pin_warning(&res).unwrap();
        assert!(w.contains("chroma-156") && w.contains("chroma-158") && w.contains("158.0.8127.37"), "{w}");
    }

    #[test]
    fn device_memory_clamp_matches_the_generator_buckets() {
        // Generator buckets pass through unchanged; desktop cap is 32, mobile 8.
        for v in [0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0] {
            assert_eq!(clamp_device_memory(v, false), v);
        }
        assert_eq!(clamp_device_memory(64.0, false), 32.0);
        assert_eq!(clamp_device_memory(16.0, true), 8.0);
        assert_eq!(clamp_device_memory(24.0, false), 16.0, "tie goes down like Chromium");
        assert_eq!(clamp_device_memory(f64::NAN, false), 8.0);
        assert_eq!(clamp_device_memory(-3.0, true), 8.0);
        assert_eq!(
            clamp_device_memory(31.7, false),
            crate::fingerprint::approx_device_memory_gb(31.7, 32.0)
        );
    }

    #[test]
    fn junglefox_invalid_manual_timezone_is_ignored_with_a_warning() {
        let fp = json!({ "timezone": "Europe/Berlin" });
        let bad = json!({ "timezone": { "mode": "manual", "value": "Mars/Phobos" } });
        let (tz, w) = jf_validated_timezone(&bad, &fp, true, Some("Asia/Tokyo"));
        assert_eq!(tz.as_deref(), Some("Asia/Tokyo"));
        assert!(w.unwrap().contains("Mars/Phobos"));
        let (tz, w) = jf_validated_timezone(&bad, &fp, false, None);
        assert_eq!(tz, None, "no proxy: host timezone");
        assert!(w.is_some());
        let good = json!({ "timezone": { "mode": "manual", "value": "Europe/Paris" } });
        let (tz, w) = jf_validated_timezone(&good, &fp, true, Some("Asia/Tokyo"));
        assert_eq!((tz.as_deref(), w), (Some("Europe/Paris"), None));
        // A bogus GeoIP zone is never used.
        let auto = json!({ "timezone": { "mode": "automatic" } });
        let (tz, _) = jf_validated_timezone(&auto, &fp, true, Some("Not/AZone"));
        assert_ne!(tz.as_deref(), Some("Not/AZone"));
    }

    #[test]
    fn launch_warnings_are_carried_by_the_status_snapshot() {
        // `warnings` is part of the public snapshot (start response / list_status_map).
        let s = RunningStatusSnapshot {
            profile_id: "p1".into(),
            cdp_port: 1,
            cdp_http_url: String::new(),
            cdp_ws_url: String::new(),
            automation_protocol: "cdp".into(),
            debug_transport: "port".into(),
            instance_gen: 1,
            kernel_path: String::new(),
            started_at: 0.0,
            pid: None,
            headless: false,
            resolved_geo: None,
            effective_webrtc: Value::Null,
            effective_timezone: None,
            warnings: vec!["w1".into()],
        };
        assert_eq!(s.warnings, vec!["w1".to_string()]);
    }
}

/// Round-2 repair tests (R1 timezone validator, R4 Junglefox audio, R6 Junglefox fingerprinting prefs,
/// R7 language lists, R9 WebKit hardwareConcurrency).
#[cfg(test)]
mod r2_tests {
    use super::*;

    fn geo_tz(tz: &str) -> ProxyGeoInfo {
        ProxyGeoInfo {
            ip: "203.0.113.7".into(),
            country: String::new(),
            country_code: String::new(),
            region: String::new(),
            city: String::new(),
            timezone: tz.into(),
            latitude: 43.8,
            longitude: 87.6,
            isp: String::new(),
            language: String::new(),
            languages: String::new(),
            latency_ms: 1.0,
        }
    }

    fn build(prof: &Value) -> (Value, Vec<String>) {
        let tmp = std::env::temp_dir().join(format!("km_r2_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let exe = tmp.join("chrome.exe");
        let (opts, _, args) = build_opts_and_flags_with_webrtc(prof, &cfg, None, None, 9222, &exe, &tmp, &tmp, None, false);
        let _ = fs::remove_dir_all(&tmp);
        (opts, args)
    }

    fn profile(os: &str, product: &str) -> Value {
        let fp = crate::fingerprint::generate_fingerprint(
            None,
            crate::fingerprint::GenerateFpParams { os_family: os.into(), browser_product: product.into(), ..Default::default() },
        );
        json!({"id": "00000000-0000-4000-8000-000000000001", "fingerprint": fp, "spoofing": {}, "proxy": {}, "browserSettings": {}})
    }

    #[test]
    fn r2_one_timezone_validator_everywhere() {
        // Zones the old host-ICU check rejected (or that only exist in newer tzdata) are accepted, in their
        // canonical spelling; ICU-only / removed / invented ids are rejected.
        for (input, canon) in [
            ("America/Ciudad_Juarez", "America/Ciudad_Juarez"),
            ("europe/kyiv", "Europe/Kyiv"),
            ("Pacific/Kanton", "Pacific/Kanton"),
            (" America/Nuuk ", "America/Nuuk"),
            ("Asia/Urumqi", "Asia/Urumqi"),
            ("America/Coyhaique", "America/Coyhaique"),
            ("Antarctica/Vostok", "Antarctica/Vostok"),
            ("ASIA/KASHGAR", "Asia/Kashgar"),
            ("Europe/Kiev", "Europe/Kiev"),
            ("Etc/GMT+5", "Etc/GMT+5"),
        ] {
            assert_eq!(canonical_timezone_id(input), Some(canon), "{input}");
            assert!(is_known_timezone_id(input), "{input}");
        }
        for bad in ["Factory", "SystemV/EST5", "BST", "US/Pacific-New", "Etc/Unknown", "Mars/Olympus_Mons", "", " ", "Europe/Berlin/x"] {
            assert_eq!(canonical_timezone_id(bad), None, "{bad:?}");
        }

        // Chroma: manual zones reach the opts in canonical spelling, UTC aliases become `UTC`.
        let sp = |v: &str| json!({"timezone": {"mode": "manual", "value": v}});
        let fp = json!({"timezone": "Europe/Berlin"});
        for (input, want) in [("america/nuuk", "America/Nuuk"), ("Pacific/Kanton", "Pacific/Kanton"), ("Etc/GMT", "Etc/GMT")] {
            let (tz, w) = resolve_effective_timezone(&sp(input), &fp, None, false);
            assert_eq!(tz.as_deref(), Some(want), "{input}");
            assert!(w.is_none());
        }
        assert_eq!(chroma_timezone_id("Etc/GMT"), "UTC");
        // Junk manual zone: ignored with a warning, automatic rule instead (no proxy -> host zone).
        let (tz, w) = resolve_effective_timezone(&sp("Factory"), &fp, None, false);
        assert_eq!(tz, None);
        assert!(w.unwrap().contains("not a valid IANA zone"));
        // Automatic: a GeoIP zone the bundled list knows is used; an unknown one keeps the stored zone.
        let auto = json!({"timezone": {"mode": "automatic"}});
        let (tz, w) = resolve_effective_timezone(&auto, &fp, Some(&geo_tz("Asia/Urumqi")), true);
        assert_eq!((tz.as_deref(), w), (Some("Asia/Urumqi"), None));
        let (tz, w) = resolve_effective_timezone(&auto, &fp, Some(&geo_tz("Mars/Base")), true);
        assert_eq!(tz.as_deref(), Some("Europe/Berlin"));
        assert!(w.unwrap().contains("unknown timezone \"Mars/Base\""));

        // Junglefox: the same validator and spelling (parity with Chroma).
        for (input, want) in [("america/ciudad_juarez", Some("America/Ciudad_Juarez")), ("Europe/Kyiv", Some("Europe/Kyiv")), ("GMT", Some("UTC"))] {
            let (tz, w) = jf_validated_timezone(&sp(input), &fp, false, None);
            assert_eq!(tz.as_deref(), want, "{input}");
            assert!(w.is_none());
        }
        let (tz, w) = jf_validated_timezone(&sp("SystemV/EST5"), &fp, true, None);
        assert_eq!(tz.as_deref(), Some("Europe/Berlin"), "proxy + invalid manual zone -> valid fingerprint zone");
        assert!(w.unwrap().contains("not a valid IANA zone"));
        let (tz, _) = jf_validated_timezone(&sp("SystemV/EST5"), &fp, false, None);
        assert_eq!(tz, None, "no proxy: the host zone");
        let (tz, w) = jf_validated_timezone(&auto, &fp, true, Some("Asia/Urumqi"));
        assert_eq!((tz.as_deref(), w), (Some("Asia/Urumqi"), None));
        let (tz, _) = jf_validated_timezone(&auto, &fp, true, Some("Mars/Base"));
        assert_eq!(tz.as_deref(), Some("Europe/Berlin"), "unknown GeoIP zone -> stored zone");

        // End to end through the Chroma opts builder.
        let mut prof = profile("windows", "chrome");
        prof["spoofing"]["timezone"] = json!({"mode": "manual", "value": "pacific/kanton"});
        assert_eq!(build(&prof).0["timezone"], json!("Pacific/Kanton"));
    }

    #[test]
    fn r2_junglefox_audio_mode_is_normalized() {
        for (raw, mode, noise, warn) in [
            (json!(" OFF "), "off", false, false),
            (json!("Block"), "block", true, false),
            (json!("noise"), "noise", true, false),
            (json!("mute"), "noise", true, true),
            (json!(7), "noise", true, true),
        ] {
            assert_eq!(normalized_audio_mode(Some(&raw)), mode, "{raw}");
            assert_eq!(jf_audio_noise_enabled(normalized_audio_mode(Some(&raw))), noise, "{raw}");
            assert_eq!(unknown_audio_mode_warning(Some(&raw)).is_some(), warn, "{raw}");
        }
        assert_eq!(normalized_audio_mode(None), "noise");
        assert!(unknown_audio_mode_warning(None).is_none() && unknown_audio_mode_warning(Some(&Value::Null)).is_none());
    }

    #[test]
    fn r2_junglefox_fingerprinting_prefs_cannot_be_reenabled() {
        for k in [
            "privacy.baselineFingerprintingProtection",
            "privacy.baselineFingerprintingProtection.overrides",
            "privacy.baselineFingerprintingProtection.granularOverrides",
            "privacy.fingerprintingProtection.granularOverrides",
            "privacy.fingerprintingProtection.remoteOverrides.enabled",
            " Privacy.ResistFingerprinting.Letterboxing ",
            "browser.contentblocking.category",
            "browser.contentblocking.features.strict",
            "browser.contentblocking.features.standard",
        ] {
            assert!(is_blocked_firefox_pref(k), "{k}");
        }
        assert!(!is_blocked_firefox_pref("browser.contentblocking.report.monitor.enabled"));
        assert!(!is_blocked_firefox_pref("privacy.trackingprotection.enabled"));

        let prefs = build_junglefox_fingerprint_prefs("windows", "UA", "Win32", "", "en-US,en", Some(1.0));
        for line in [
            r#"user_pref("privacy.resistFingerprinting", false);"#,
            r#"user_pref("privacy.resistFingerprinting.pbmode", false);"#,
            r#"user_pref("privacy.resistFingerprinting.letterboxing", false);"#,
            r#"user_pref("privacy.fingerprintingProtection", false);"#,
            r#"user_pref("privacy.fingerprintingProtection.overrides", "");"#,
            r#"user_pref("privacy.fingerprintingProtection.granularOverrides", "");"#,
            r#"user_pref("privacy.baselineFingerprintingProtection.overrides", "");"#,
            r#"user_pref("privacy.baselineFingerprintingProtection.granularOverrides", "");"#,
            r#"user_pref("browser.contentblocking.category", "custom");"#,
        ] {
            assert!(prefs.contains(line), "{line} missing:\n{prefs}");
        }
        // A user.js with hostile custom prefs: none of them is written, the engine values come last.
        let mut custom = serde_json::Map::new();
        custom.insert("privacy.baselineFingerprintingProtection.overrides".into(), json!("+AllTargets"));
        custom.insert("browser.contentblocking.category".into(), json!("strict"));
        custom.insert("browser.contentblocking.features.strict".into(), json!("fpp,fppPrivate"));
        custom.insert("privacy.resistFingerprinting".into(), json!(true));
        let mut ujs = build_junglefox_user_js_with_audio(true, false, true, false, false, false, false, None, None, None, Some(&custom), None);
        ujs.push_str(&prefs);
        assert!(!ujs.contains("+AllTargets") && !ujs.contains("\"strict\"") && !ujs.contains("fppPrivate"), "{ujs}");
        assert!(!ujs.contains(r#"user_pref("privacy.resistFingerprinting", true);"#));
    }

    #[test]
    fn r2_navigator_languages_are_clean_in_both_kernels() {
        assert_eq!(chroma_navigator_languages("es-419,es;q=0.9", "es-419"), "es-419,es");
        assert_eq!(chroma_navigator_languages(" de-DE , de;q=0.8, DE-de,en ;q=0.5", "de-DE"), "de-DE,de,en");
        assert_eq!(chroma_navigator_languages("", "fr-CA"), normalize_language_list(&build_default_languages("fr-CA")));
        assert_eq!(chroma_navigator_languages("en-US,en", "pt-BR"), "pt-BR,en-US,en", "navigator.language comes first");
        assert_eq!(primary_language_tag("es-419;q=1"), Some("es-419".to_string()));
        assert_eq!(primary_language_tag(" ;q=1"), None);

        // Chroma opts + --lang
        let mut prof = profile("windows", "chrome");
        prof["spoofing"]["language"] = json!("es-419;q=1");
        prof["spoofing"]["languages"] = json!("es-419, es;q=0.9,es-419,en;q=0.8");
        let (opts, args) = build(&prof);
        assert_eq!(opts["language"], json!("es-419"));
        assert_eq!(opts["languages"], json!("es-419,es,en"));
        assert!(args.contains(&"--lang=es-419".to_string()), "{args:?}");
        // Junglefox: intl.accept_languages gets the clean list, Firefox weights the header itself.
        let prefs = build_junglefox_fingerprint_prefs("windows", "UA", "Win32", "", &chroma_navigator_languages("es-419,es;q=0.9", "es-419"), None);
        assert!(prefs.contains(r#"user_pref("intl.accept_languages", "es-419,es");"#), "{prefs}");
        assert_eq!(firefox_accept_language_header("es-419,es"), "es-419,es;q=0.5");
    }

    #[test]
    fn r2_webkit_hardware_concurrency() {
        let iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1";
        let ipad = "Mozilla/5.0 (iPad; CPU OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1";
        let mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Safari/605.1.15";
        let ua_fp = |os: &str, platform: &str, device: &str, ua: &str| {
            json!({"os": {"family": os, "platform": platform}, "device": {"name": device}, "userAgent": {"full": ua}})
        };
        let iphone_fp = ua_fp("ios", "iPhone", "iPhone", iphone);
        let ipad_fp = ua_fp("ios", "iPad", "iPad", ipad);
        let mac_fp = ua_fp("macos", "MacIntel", "", mac);
        for raw in [1, 2, 4, 6, 8, 16, 64] {
            assert_eq!(webkit_profile_hardware_concurrency(raw, &iphone_fp), 4, "iPhone {raw}");
        }
        assert_eq!(webkit_profile_hardware_concurrency(16, &ipad_fp), 8);
        assert_eq!(webkit_profile_hardware_concurrency(6, &ipad_fp), 4);
        assert_eq!(webkit_profile_hardware_concurrency(10, &mac_fp), 8);
        assert_eq!(webkit_profile_hardware_concurrency(4, &mac_fp), 4);
        // One rule shared with the generator / store normalization (fingerprint::webkit_hardware_concurrency_for_device).
        for raw in [1u64, 4, 7, 8, 12, 64] {
            assert_eq!(
                webkit_profile_hardware_concurrency(raw, &iphone_fp),
                u64::from(crate::fingerprint::IPHONE_HARDWARE_CONCURRENCY)
            );
            assert_eq!(
                webkit_profile_hardware_concurrency(raw, &mac_fp),
                u64::from(crate::fingerprint::webkit_hardware_concurrency_for_device(false, raw as u32))
            );
        }

        // Through the opts builder: manual 16 on an iPhone profile -> 4; `off` on WebKit -> host via the WebKit rule.
        let mut prof = profile("ios", "safari");
        prof["fingerprint"]["userAgent"]["full"] = json!(iphone);
        prof["spoofing"]["hardwareConcurrency"] = json!({"mode": "manual", "value": 16});
        assert_eq!(build(&prof).0["hardwareConcurrency"], json!(4));
        prof["spoofing"]["hardwareConcurrency"] = json!({"mode": "off"});
        assert_eq!(build(&prof).0["hardwareConcurrency"], json!(4));
        let mut mac_prof = profile("macos", "safari");
        mac_prof["spoofing"]["hardwareConcurrency"] = json!({"mode": "manual", "value": 10});
        assert_eq!(build(&mac_prof).0["hardwareConcurrency"], json!(8));
        mac_prof["spoofing"]["hardwareConcurrency"] = json!({"mode": "off"});
        let host = std::thread::available_parallelism().map(|n| n.get() as u64).unwrap_or(8);
        assert_eq!(build(&mac_prof).0["hardwareConcurrency"], json!(if host >= 8 { 8 } else { 4 }));
        // Chrome profiles keep the host value with `off` (no override).
        let mut win = profile("windows", "chrome");
        win["spoofing"]["hardwareConcurrency"] = json!({"mode": "off"});
        assert!(build(&win).0["hardwareConcurrency"].is_null());
    }
}

/// Round-3 repairs: Junglefox timezone warning parity (T1), keeper start tabs (T2), BCP 47 language tags
/// (T5), iPadOS WebKit hardwareConcurrency (T6), Junglefox session restore (T11).
#[cfg(test)]
mod r3_tests {
    use super::*;

    fn geo(tz: &str, language: &str) -> ProxyGeoInfo {
        ProxyGeoInfo {
            ip: "203.0.113.9".into(),
            country: String::new(),
            country_code: String::new(),
            region: String::new(),
            city: String::new(),
            timezone: tz.into(),
            latitude: 47.5,
            longitude: 19.04,
            isp: String::new(),
            language: language.into(),
            languages: String::new(),
            latency_ms: 1.0,
        }
    }

    fn build(prof: &Value) -> (Value, Vec<String>) {
        let tmp = std::env::temp_dir().join(format!("km_r3b_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let exe = tmp.join("chrome.exe");
        let (opts, _, args) = build_opts_and_flags_with_webrtc(prof, &cfg, None, None, 9222, &exe, &tmp, &tmp, None, false);
        let _ = fs::remove_dir_all(&tmp);
        (opts, args)
    }

    fn profile(os: &str, product: &str) -> Value {
        let fp = crate::fingerprint::generate_fingerprint(
            None,
            crate::fingerprint::GenerateFpParams { os_family: os.into(), browser_product: product.into(), ..Default::default() },
        );
        json!({"id": "00000000-0000-4000-8000-000000000003", "fingerprint": fp, "spoofing": {}, "proxy": {}, "browserSettings": {}})
    }

    // ---------------------------------------------------------------- T1

    #[test]
    fn r3_junglefox_timezone_warnings_match_chroma() {
        let fp = json!({"timezone": "Europe/Berlin"});
        let no_stored = json!({});
        let auto = json!({"timezone": {"mode": "automatic"}});
        let manual_bad = json!({"timezone": {"mode": "manual", "value": "Factory"}});
        let manual_ok = json!({"timezone": {"mode": "manual", "value": "asia/tokyo"}});
        // (spoofing, fingerprint, has_proxy, GeoIP zone)
        let cases: Vec<(&Value, &Value, bool, Option<&str>)> = vec![
            (&auto, &fp, true, Some("Etc/Unknown")),
            (&auto, &fp, true, Some("Mars/Base")),
            (&auto, &fp, true, Some("  ")),
            (&auto, &fp, true, None),
            (&auto, &no_stored, true, Some("Mars/Base")),
            (&auto, &no_stored, true, None),
            (&auto, &fp, false, Some("Mars/Base")),
            (&auto, &fp, false, None),
            (&auto, &fp, true, Some("Europe/Budapest")),
            (&manual_bad, &fp, true, Some("Mars/Base")),
            (&manual_bad, &fp, true, Some("Asia/Urumqi")),
            (&manual_bad, &no_stored, true, None),
            (&manual_bad, &fp, false, None),
            (&manual_ok, &fp, true, Some("Mars/Base")),
        ];
        for (sp, f, proxy, geo_tz) in cases {
            let g = geo_tz.map(|t| geo(t, ""));
            let (c_tz, c_w) = resolve_effective_timezone(sp, f, g.as_ref(), proxy);
            let (j_tz, j_w) = jf_validated_timezone(sp, f, proxy, geo_tz);
            let label = format!("{sp} {f} proxy={proxy} geo={geo_tz:?}");
            assert_eq!(j_w, c_w, "same launch warning on both kernels: {label}");
            assert_eq!(j_tz, c_tz.as_deref().map(chroma_timezone_id), "same zone on both kernels: {label}");
        }

        // The case of the finding: GeoIP answered a zone that is not on the bundled list.
        for bad in ["Etc/Unknown", "Mars/Base"] {
            let (tz, w) = jf_validated_timezone(&auto, &fp, true, Some(bad));
            assert_eq!(tz.as_deref(), Some("Europe/Berlin"));
            assert_eq!(
                w.as_deref(),
                Some(format!("automatic timezone: proxy GeoIP returned the unknown timezone {bad:?}, kept the stored timezone Europe/Berlin").as_str())
            );
            let (tz, w) = jf_validated_timezone(&auto, &no_stored, true, Some(bad));
            assert_eq!(tz, None);
            assert!(w.unwrap().ends_with("and no stored timezone; browser keeps the host timezone"));
        }
        // A valid GeoIP zone, or a direct connection: no warning. UTC aliases are `UTC` on Junglefox.
        assert_eq!(jf_validated_timezone(&auto, &fp, true, Some("europe/budapest")), (Some("Europe/Budapest".to_string()), None));
        assert_eq!(jf_validated_timezone(&auto, &fp, true, Some("Etc/GMT")), (Some("UTC".to_string()), None));
        assert_eq!(jf_validated_timezone(&auto, &fp, false, Some("Mars/Base")), (None, None));
        assert_eq!(jf_validated_timezone(&auto, &fp, true, None).1.as_deref(),
                   Some("automatic timezone: proxy GeoIP lookup failed, kept the stored timezone Europe/Berlin"));
    }

    #[test]
    fn r3_junglefox_language_warning_matches_chroma() {
        let fp = json!({"language": "de-DE"});
        // Chroma's automatic-language warning for the same inputs.
        let chroma = |g: Option<&ProxyGeoInfo>, proxy: bool| resolve_automatic_language(&fp, g, proxy, || Some("en-GB".into())).2;
        let failed = Some("automatic language: proxy GeoIP lookup failed, kept the stored language de-DE".to_string());
        assert_eq!(chroma(None, true), failed);
        assert_eq!(jf_automatic_language_warning(true, true, None, "de-DE"), failed);
        let g = geo("Mars/Base", " ");
        assert_eq!(chroma(Some(&g), true), failed, "a GeoIP answer without a language is a failed lookup");
        assert_eq!(jf_automatic_language_warning(true, true, Some(" "), "de-DE"), failed);
        let g = geo("Europe/Budapest", "hu-HU");
        assert_eq!(chroma(Some(&g), true), None);
        assert_eq!(jf_automatic_language_warning(true, true, Some("hu-HU"), "hu-HU"), None);
        assert_eq!(jf_automatic_language_warning(true, false, None, "de-DE"), None, "direct connection");
        assert_eq!(jf_automatic_language_warning(false, true, None, "de-DE"), None, "manual language");
    }

    /// U3: when a proxy's GeoIP lookup fails, Junglefox blocks WebRTC (fail-closed) like Chroma and now also
    /// reports Chroma's launch warning. No warning when the exit IP is known, when WebRTC is not automatic
    /// or without a proxy; the warning appears exactly when Junglefox really fails closed for that reason.
    #[test]
    fn u3_junglefox_webrtc_fail_closed_warning_matches_chroma() {
        let expected = "automatic WebRTC: proxy exit IP could not be resolved, WebRTC is blocked (fail-closed)";
        let proxy = json!({"scheme": "http", "host": "127.0.0.1", "port": 8080});
        let resolved = geo("Europe/Budapest", "hu-HU");
        let mut no_ip = geo("Europe/Budapest", "hu-HU");
        no_ip.ip = " ".into();
        for mode in [None, Some("automatic"), Some("Automatic"), Some("off"), Some("block"), Some("manual")] {
            for has_proxy in [true, false] {
                for g in [None, Some(&resolved), Some(&no_ip)] {
                    let mut sp = json!({});
                    if let Some(m) = mode {
                        sp["webrtc"] = json!({"mode": m});
                    }
                    let prof = json!({"spoofing": sp, "fingerprint": {},
                        "proxy": if has_proxy { proxy.clone() } else { json!({}) }});
                    let chroma: Vec<String> = chroma_spoofing_warnings(&prof, g)
                        .into_iter()
                        .filter(|w| w.contains("WebRTC"))
                        .collect();
                    // As the Junglefox launcher reads it.
                    let wr_mode = mode.unwrap_or("automatic").to_ascii_lowercase();
                    let ip = g.map(|g| g.ip.as_str());
                    let jf = jf_webrtc_fail_closed_warning(&wr_mode, has_proxy, ip);
                    let label = format!("mode={mode:?} proxy={has_proxy} ip={ip:?}");
                    assert_eq!(jf.as_slice(), chroma.as_slice(), "same launch warning on both kernels: {label}");
                    let blocked = jf_effective_webrtc(&wr_mode, "", false, has_proxy, ip) == json!("block");
                    let automatic = !matches!(wr_mode.as_str(), "off" | "block" | "manual");
                    assert_eq!(jf.is_some(), blocked && automatic && has_proxy, "{label}");
                    if let Some(w) = jf {
                        assert_eq!(w, expected);
                    }
                }
            }
        }
        // The live case of the finding (mock GeoIP failed): automatic WebRTC behind a proxy, no geo at all.
        assert_eq!(jf_webrtc_fail_closed_warning("automatic", true, None).as_deref(), Some(expected));
        // Junglefox never uses a resolved "IP" that is not an address, so that is a failed lookup too.
        assert_eq!(jf_webrtc_fail_closed_warning("automatic", true, Some("not-an-ip")).as_deref(), Some(expected));
        assert_eq!(jf_webrtc_fail_closed_warning("automatic", true, Some(" 198.51.100.77 ")), None);
    }

    // ---------------------------------------------------------------- T5

    #[test]
    fn r3_language_tags_must_be_well_formed() {
        for ok in [
            "en", "EN", "en-US", "fil", "es-419", "zh-Hant-TW", "zh-cmn-Hans-CN", "zh-yue", "de-DE-1996",
            "sl-rozaj-biske", "de-DE-u-co-phonebk", "en-US-x-twain", "qaa-Qaaa-QM-x-southern", "sr-Latn-RS",
            "hy-Latn-IT-arevela", "en-a-bbb-x-a-ccc", "abcde",
        ] {
            assert!(is_well_formed_language_tag(ok), "{ok}");
        }
        for bad in [
            "", "x", "123", "*", "e1", "a", "x-foo", "i-klingon", "abcd", "abcdefghi", "en-", "-en", "en--US",
            "en-a", "en-1", "en-US-ab", "en-US-x", "en-US-x-", "en_US", "en US", "en-u", "en-Latn-US-a",
            "de-DE-u-co-phonebk-x", "en-US-123456789", "\u{e9}n", "en-\u{dc}S",
        ] {
            assert!(!is_well_formed_language_tag(bad), "{bad:?}");
        }
        assert_eq!(normalize_language_list("en-US,,;q=0.3, *, en ;q=0.2, x"), "en-US,en");
        assert_eq!(normalize_language_list("x,123,de-DE,e1, es_419 ;q=0.5,i-klingon,x-private,fr"), "de-DE,es-419,fr");
        assert_eq!(normalize_language_list("zh-Hant-TW,zh-hant-tw,sl-rozaj-biske"), "zh-Hant-TW,sl-rozaj-biske");
        assert_eq!(normalize_language_list("x,123,*"), "");
        assert_eq!(primary_language_tag("123, x ,pt-BR;q=1"), Some("pt-BR".into()));
        // navigator.languages never contains junk and still starts with navigator.language.
        assert_eq!(chroma_navigator_languages("x,123,fr-FR,fr", "fr-FR"), "fr-FR,fr");
        assert_eq!(chroma_navigator_languages("x,de", "fr-FR"), "fr-FR,de");
    }

    // ---------------------------------------------------------------- T6

    #[test]
    fn r3_ipados_desktop_class_ua_is_not_an_iphone() {
        let ipados_ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1";
        let ipados = json!({"os": {"family": "ios", "platform": "MacIntel"}, "device": {"name": "iPad", "type": "mobile"},
                            "userAgent": {"full": ipados_ua}});
        assert!(!crate::fingerprint::is_iphone_fingerprint(&ipados));
        assert_eq!(webkit_profile_hardware_concurrency(16, &ipados), 8, "M-series iPad: 8, not clamped to 4");
        assert_eq!(webkit_profile_hardware_concurrency(6, &ipados), 4);
        // An iPhone is recognised by any of platform / device name / UA, like the generator does.
        let by_platform = json!({"os": {"platform": "iPhone"}, "userAgent": {"full": ipados_ua}});
        let by_device = json!({"device": {"name": "iphone"}});
        let by_ua = json!({"userAgent": {"full": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X)"}});
        for fp in [&by_platform, &by_device, &by_ua] {
            assert_eq!(webkit_profile_hardware_concurrency(16, fp), 4, "{fp}");
        }

        // Through the opts builder: an iOS Safari profile with the iPadOS desktop-class UA keeps 8.
        let mut prof = profile("ios", "safari");
        prof["fingerprint"]["os"]["platform"] = json!("MacIntel");
        prof["fingerprint"]["device"]["name"] = json!("iPad");
        prof["fingerprint"]["userAgent"]["full"] = json!(ipados_ua);
        prof["spoofing"]["hardwareConcurrency"] = json!({"mode": "manual", "value": 16});
        assert_eq!(build(&prof).0["hardwareConcurrency"], json!(8));
        prof["fingerprint"]["os"]["platform"] = json!("iPhone");
        assert_eq!(build(&prof).0["hardwareConcurrency"], json!(4), "same UA, iPhone platform -> iPhone");
    }

    // ---------------------------------------------------------------- T2

    #[test]
    fn r3_mobile_chroma_profiles_start_with_touch_events_enabled() {
        let mobile = |extra: Value| {
            let mut p = json!({"fingerprint": {"device": {"type": "mobile"}, "maxTouchPoints": 5}, "spoofing": {}});
            if let Value::Object(m) = extra {
                for (k, v) in m {
                    p["spoofing"][k] = v;
                }
            }
            p
        };
        assert!(chroma_touch_events_enabled(&mobile(json!({}))));
        assert!(chroma_touch_events_enabled(&json!({"fingerprint": {"device": {"type": " Mobile "}}})));
        assert!(chroma_touch_events_enabled(&mobile(json!({"maxTouchPoints": {"mode": "manual", "value": 10}}))));
        assert!(!chroma_touch_events_enabled(&mobile(json!({"maxTouchPoints": {"mode": "off"}}))));
        assert!(!chroma_touch_events_enabled(&mobile(json!({"maxTouchPoints": {"mode": "OFF"}}))));
        assert!(!chroma_touch_events_enabled(&mobile(json!({"maxTouchPoints": {"mode": "manual", "value": 0}}))));
        assert!(!chroma_touch_events_enabled(&json!({"fingerprint": {"device": {"type": "desktop"}, "maxTouchPoints": 10}})));
        assert!(!chroma_touch_events_enabled(&json!({})));
        assert!(profile_is_mobile_device(&json!({"fingerprint": {"device": {"type": "MOBILE"}}})));

        let has_flag = |args: &[String]| args.iter().filter(|a| a.starts_with("--touch-events")).cloned().collect::<Vec<_>>();
        for (os, product) in [("android", "chrome"), ("ios", "safari")] {
            let mut prof = profile(os, product);
            prof["fingerprint"]["device"]["type"] = json!("mobile");
            assert_eq!(has_flag(&build(&prof).1), vec!["--touch-events=enabled".to_string()], "{os}");
            prof["spoofing"]["maxTouchPoints"] = json!({"mode": "off"});
            assert!(has_flag(&build(&prof).1).is_empty(), "{os} with touch off");
        }
        let win = profile("windows", "chrome");
        assert!(has_flag(&build(&win).1).is_empty(), "desktop profiles keep Chrome's default");
        // A user-supplied switch is still rejected (the engine decides).
        let mut prof = profile("windows", "chrome");
        prof["browserSettings"]["arguments"] = json!(["--touch-events=disabled"]);
        assert!(has_flag(&build(&prof).1).is_empty());
    }

    /// One recorded CDP request: (method, sessionId or "", params).
    type Rec = (String, String, Value);

    /// Chrome-like CDP mock for the keeper: the boot `about:blank` page (B0/BS0) attaches on the browser's
    /// `Target.setAutoAttach`; `Target.createTarget` attaches the new tab PAUSED (event before the reply,
    /// like Chrome); the first one also attaches an unrelated paused page (X1). `withhold` = a (method,
    /// session) that is never acknowledged; `fail_create` = createTarget is rejected.
    fn keeper_chrome_mock(
        log: Arc<Mutex<Vec<Rec>>>,
        withhold: Option<(&'static str, &'static str)>,
        fail_create: bool,
    ) -> impl FnMut(&Value) -> Option<Vec<Value>> + Send + 'static {
        let mut created = 0;
        move |req: &Value| {
            let m = req["method"].as_str().unwrap_or("").to_string();
            let sid = req.get("sessionId").and_then(Value::as_str).unwrap_or("").to_string();
            log.lock().unwrap().push((m.clone(), sid.clone(), req["params"].clone()));
            if withhold.is_some_and(|(wm, ws)| m == wm && sid == ws) {
                return Some(Vec::new());
            }
            let attach = |s: &str, t: &str, url: &Value, waiting: bool| {
                json!({"method": "Target.attachedToTarget", "params": {"sessionId": s, "waitingForDebugger": waiting,
                       "targetInfo": {"targetId": t, "type": "page", "url": url}}})
            };
            Some(match (m.as_str(), sid.as_str()) {
                ("Target.setAutoAttach", "") => vec![json!({"result": {}}), attach("BS0", "B0", &json!("about:blank"), false)],
                ("Target.createTarget", "") if fail_create => vec![json!({"error": {"code": -32000, "message": "Failed to open a new tab"}})],
                ("Target.createTarget", "") => {
                    created += 1;
                    let (s, t) = (format!("S{created}"), format!("T{created}"));
                    let mut out = vec![attach(&s, &t, &req["params"]["url"], true)];
                    if created == 1 {
                        out.push(attach("X1", "TX", &json!("about:blank#other"), true));
                    }
                    out.push(json!({"result": {"targetId": t}}));
                    out
                }
                ("Target.closeTarget", "") => vec![json!({"result": {"success": true}})],
                _ => vec![json!({"result": {}})],
            })
        }
    }

    fn manager() -> (BrowserRuntimeManager, PathBuf) {
        let tmp = std::env::temp_dir().join(format!("km_r3k_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg.clone()).unwrap();
        (BrowserRuntimeManager::new(cfg, store), tmp)
    }

    fn snapshot(ws_url: &str) -> RunningStatusSnapshot {
        RunningStatusSnapshot {
            profile_id: "00000000-0000-4000-8000-000000000003".into(),
            cdp_port: 0,
            cdp_http_url: String::new(),
            cdp_ws_url: ws_url.into(),
            automation_protocol: "cdp".into(),
            debug_transport: "port".into(),
            instance_gen: 1,
            kernel_path: String::new(),
            started_at: 0.0,
            pid: None,
            headless: false,
            resolved_geo: None,
            effective_webrtc: Value::Null,
            effective_timezone: None,
            warnings: Vec::new(),
        }
    }

    fn mobile_geo_profile() -> Value {
        json!({
            "fingerprint": {"device": {"type": "mobile"}, "maxTouchPoints": 5,
                            "screen": {"width": 412, "height": 915, "devicePixelRatio": 2.625}},
            "spoofing": {"geolocation": {"mode": "manual", "latitude": 47.5, "longitude": 19.04}},
        })
    }

    fn pos(log: &[Rec], method: &str, sid: &str) -> Vec<usize> {
        log.iter()
            .enumerate()
            .filter(|(_, (m, s, _))| m == method && s == sid)
            .map(|(i, _)| i)
            .collect()
    }

    #[tokio::test]
    async fn r3_keeper_opens_each_start_tab_with_its_url_prepared_then_resumed() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let ws_url = super::rl_tests::spawn_mock_cdp_events(keeper_chrome_mock(log.clone(), None, false)).await;
        let (mgr, tmp) = manager();
        let urls = vec!["https://a.example/slow".to_string(), "https://b.example/".to_string()];
        let t0 = Instant::now();
        let (tx, opened) = mgr.spawn_cdp_emulation_keeper(&snapshot(&ws_url), &mobile_geo_profile(), &urls, true).await;
        let took = t0.elapsed();
        assert!(opened);
        assert!(took < Duration::from_millis(1400), "nothing waited for a timeout: {took:?}");
        sleep(Duration::from_millis(100)).await;
        let log = log.lock().unwrap().clone();

        // Every start URL is the tab's OWN first navigation (createTarget with the URL, the first one in the
        // foreground): no window.open popup, no Page.navigate (whose navigation would hold every client's
        // renderer-bound commands until it commits).
        let creates: Vec<Value> = log.iter().filter(|(m, _, _)| m == "Target.createTarget").map(|(_, _, p)| p.clone()).collect();
        assert_eq!(creates, vec![json!({"url": urls[0], "background": false}), json!({"url": urls[1], "background": true})]);
        assert!(!log.iter().any(|(m, _, _)| m == "Page.navigate" || m == "Runtime.evaluate" || m == "Page.resetNavigationHistory"));

        let create_idx: Vec<usize> = log.iter().enumerate().filter(|(_, (m, _, _))| m == "Target.createTarget").map(|(i, _)| i).collect();
        for (n, s) in ["S1", "S2"].into_iter().enumerate() {
            let resume = pos(&log, "Runtime.runIfWaitingForDebugger", s);
            assert_eq!(resume.len(), 1, "{s} resumed exactly once");
            let prep: Vec<&str> = log
                .iter()
                .enumerate()
                .filter(|(i, (m, ls, _))| ls == s && *i < resume[0] && m != "Runtime.runIfWaitingForDebugger")
                .map(|(_, (m, _, _))| m.as_str())
                .collect();
            for want in [
                "Emulation.setGeolocationOverride",
                "Emulation.setTouchEmulationEnabled",
                "Emulation.setEmitTouchEventsForMouse",
                "Emulation.setDeviceMetricsOverride",
                "Target.setAutoAttach",
            ] {
                assert!(prep.contains(&want), "{s}: {want} sent before the resume ({prep:?})");
            }
            assert!(log.iter().skip(resume[0] + 1).all(|(_, ls, _)| ls != s), "{s}: nothing after its resume");
            // One tab at a time: the next tab is only created once this one was resumed.
            if let Some(next) = create_idx.get(n + 1) {
                assert!(resume[0] < *next, "{s} resumed before the next createTarget");
            }
        }
        // A page that attached paused meanwhile is never left paused.
        assert_eq!(pos(&log, "Runtime.runIfWaitingForDebugger", "X1").len(), 1);
        // The engine's about:blank boot tab is closed (and was never paused / resumed).
        let closes: Vec<Value> = log.iter().filter(|(m, _, _)| m == "Target.closeTarget").map(|(_, _, p)| p.clone()).collect();
        assert_eq!(closes, vec![json!({"targetId": "B0"})]);
        assert!(pos(&log, "Runtime.runIfWaitingForDebugger", "BS0").is_empty());

        let _ = tx.unwrap().send(());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn r3_keeper_resumes_a_start_tab_even_without_acknowledgements() {
        // The metrics override of the start tab is never acknowledged: the tab is still resumed (bounded),
        // and with a profile `about:blank` first (engine_boot_blank = false) it opens behind it, nothing closed.
        let log = Arc::new(Mutex::new(Vec::new()));
        let mock = keeper_chrome_mock(log.clone(), Some(("Emulation.setDeviceMetricsOverride", "S1")), false);
        let ws_url = super::rl_tests::spawn_mock_cdp_events(mock).await;
        let (mgr, tmp) = manager();
        let urls = vec!["https://a.example/".to_string()];
        let t0 = Instant::now();
        let (tx, opened) = mgr.spawn_cdp_emulation_keeper(&snapshot(&ws_url), &mobile_geo_profile(), &urls, false).await;
        let took = t0.elapsed();
        assert!(opened);
        assert!(took >= KEEPER_START_TAB_PREP_TIMEOUT && took < Duration::from_secs(6), "{took:?}");
        sleep(Duration::from_millis(100)).await;
        let log = log.lock().unwrap().clone();
        let resume = pos(&log, "Runtime.runIfWaitingForDebugger", "S1");
        assert_eq!(resume.len(), 1);
        assert!(pos(&log, "Emulation.setDeviceMetricsOverride", "S1")[0] < resume[0]);
        let creates: Vec<Value> = log.iter().filter(|(m, _, _)| m == "Target.createTarget").map(|(_, _, p)| p.clone()).collect();
        assert_eq!(creates, vec![json!({"url": urls[0], "background": true})]);
        assert!(!log.iter().any(|(m, _, _)| m == "Target.closeTarget" || m == "Page.navigate"));
        assert_eq!(pos(&log, "Runtime.runIfWaitingForDebugger", "X1").len(), 1);
        let _ = tx.unwrap().send(());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn r3_keeper_falls_back_to_the_boot_tab_when_no_tab_can_be_created() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let ws_url = super::rl_tests::spawn_mock_cdp_events(keeper_chrome_mock(log.clone(), None, true)).await;
        let (mgr, tmp) = manager();
        let urls = vec!["https://a.example/".to_string(), "https://b.example/".to_string()];
        let (tx, opened) = mgr.spawn_cdp_emulation_keeper(&snapshot(&ws_url), &mobile_geo_profile(), &urls, true).await;
        assert!(opened);
        sleep(Duration::from_millis(100)).await;
        let log = log.lock().unwrap().clone();
        let navs: Vec<Value> = log.iter().filter(|(m, s, _)| m == "Page.navigate" && s == "BS0").map(|(_, _, p)| p.clone()).collect();
        assert_eq!(navs, vec![json!({"url": urls[0]})], "first URL navigates the boot tab");
        let creates: Vec<Value> = log.iter().filter(|(m, _, _)| m == "Target.createTarget").map(|(_, _, p)| p.clone()).collect();
        assert_eq!(creates.first(), Some(&json!({"url": urls[0], "background": false})), "a start tab was tried first");
        assert!(creates.contains(&json!({"url": "about:blank", "background": true})), "then the rest as prepared blank tabs");
        assert!(!log.iter().any(|(m, _, _)| m == "Target.closeTarget"));
        let _ = tx.unwrap().send(());
        let _ = fs::remove_dir_all(&tmp);
    }

    // ---------------------------------------------------------------- T11

    #[test]
    fn r3_junglefox_saved_session_is_purged_without_following_links() {
        let tmp = std::env::temp_dir().join(format!("km_r3s_{}", uuid::Uuid::new_v4().simple()));
        let bdir = tmp.join("browser");
        let backups = bdir.join("sessionstore-backups");
        fs::create_dir_all(backups.join("sub")).unwrap();
        for f in ["sessionstore.jsonlz4", "sessionstore.js", "sessionstore.bak", "prefs.js", "cookies.sqlite", "sessionCheckpoints.json"] {
            fs::write(bdir.join(f), b"x").unwrap();
        }
        for f in ["recovery.jsonlz4", "recovery.baklz4", "previous.jsonlz4", "upgrade.jsonlz4-20260101"] {
            fs::write(backups.join(f), b"x").unwrap();
        }
        fs::write(backups.join("sub").join("keep.txt"), b"x").unwrap();
        assert_eq!(purge_junglefox_session_restore(&bdir), 7);
        for gone in ["sessionstore.jsonlz4", "sessionstore.js", "sessionstore.bak"] {
            assert!(!bdir.join(gone).exists(), "{gone}");
        }
        for kept in ["prefs.js", "cookies.sqlite", "sessionCheckpoints.json"] {
            assert!(bdir.join(kept).exists(), "{kept}");
        }
        assert!(backups.join("sub").join("keep.txt").exists(), "sub-directories are not recursed into");
        assert_eq!(fs::read_dir(&backups).unwrap().count(), 1);
        // Idempotent; a missing profile directory is fine.
        assert_eq!(purge_junglefox_session_restore(&bdir), 0);
        assert_eq!(purge_junglefox_session_restore(&tmp.join("missing")), 0);
        // A directory named like the session file is not touched.
        fs::create_dir_all(bdir.join("sessionstore.jsonlz4")).unwrap();
        assert_eq!(purge_junglefox_session_restore(&bdir), 0);
        assert!(bdir.join("sessionstore.jsonlz4").is_dir());

        // A junction planted as `sessionstore-backups` is unlinked, its target is left alone.
        #[cfg(windows)]
        {
            let outside = tmp.join("outside");
            fs::create_dir_all(&outside).unwrap();
            fs::write(outside.join("recovery.jsonlz4"), b"x").unwrap();
            fs::remove_dir_all(&backups).unwrap();
            let made = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&backups)
                .arg(&outside)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if made {
                assert_eq!(purge_junglefox_session_restore(&bdir), 1);
                assert!(fs::symlink_metadata(&backups).is_err(), "the junction itself is removed");
                assert!(outside.join("recovery.jsonlz4").exists(), "the junction target is never followed");
            }
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ancestor_matches_root_pid_walks_tree_and_guards_cycles() {
        let mut parents = HashMap::new();
        parents.insert(200, 100);
        parents.insert(300, 200);
        parents.insert(400, 300);
        let no_times = |_: u32| -> Option<u64> { None };
        // Direct match and multi-hop descendant
        assert!(ancestor_matches_root_pid_with_times(100, 100, &parents, no_times));
        assert!(ancestor_matches_root_pid_with_times(200, 100, &parents, no_times));
        assert!(ancestor_matches_root_pid_with_times(400, 100, &parents, no_times));
        // Unrelated & zero
        assert!(!ancestor_matches_root_pid_with_times(0, 100, &parents, no_times));
        assert!(!ancestor_matches_root_pid_with_times(100, 0, &parents, no_times));
        assert!(!ancestor_matches_root_pid_with_times(999, 100, &parents, no_times));
        assert!(!ancestor_matches_root_pid_with_times(100, 400, &parents, no_times));
        // Cycle guard (must terminate without looping)
        parents.insert(501, 502);
        parents.insert(502, 501);
        assert!(!ancestor_matches_root_pid_with_times(501, 100, &parents, no_times));
        // Self-parent guard
        parents.insert(600, 600);
        assert!(!ancestor_matches_root_pid_with_times(600, 100, &parents, no_times));
        // Depth > 16 guard
        for p in 1001..=1025 {
            parents.insert(p, p - 1);
        }
        assert!(ancestor_matches_root_pid_with_times(1016, 1000, &parents, no_times));
        assert!(!ancestor_matches_root_pid_with_times(1017, 1000, &parents, no_times));

        // Creation-time PID-reuse guard: child (t=50) cannot predate intermediate parent (t=100).
        let times_valid = |p: u32| match p {
            100 => Some(10),
            200 => Some(20),
            300 => Some(30),
            _ => None,
        };
        assert!(ancestor_matches_root_pid_with_times(300, 100, &parents, times_valid));
        let times_reused = |p: u32| match p {
            100 => Some(10),
            200 => Some(100), // recycled PID created AFTER child 300!
            300 => Some(50),
            _ => None,
        };
        assert!(!ancestor_matches_root_pid_with_times(300, 100, &parents, times_reused));
    }

    #[tokio::test]
    async fn running_snapshots_and_pid_ownership_include_headless_and_sort_order() {
        let tmp = std::env::temp_dir().join(format!("km_rt_snap_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg.clone()).unwrap();
        let m = BrowserRuntimeManager::new(cfg, store);
        let spawn_sleeper = || {
            #[cfg(windows)]
            let mut cmd = {
                let mut c = Command::new("cmd");
                c.args(["/C", "ping -n 30 127.0.0.1 > nul"]);
                c.creation_flags(0x0800_0000);
                c
            };
            #[cfg(not(windows))]
            let mut cmd = {
                let mut c = Command::new("sleep");
                c.arg("30");
                c
            };
            cmd.stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap()
        };
        let c_a = spawn_sleeper();
        let c_b = spawn_sleeper();
        let pid_a = c_a.id().expect("child a pid");
        let pid_b = c_b.id().expect("child b pid");

        {
            let mut map = m.running.lock().unwrap();
            map.insert(
                "prof-b".into(),
                RunningInstance {
                    profile_id: "prof-b".into(),
                    profile_dir: tmp.join("prof-b"),
                    child: ManagedChild::Tokio(c_b),
                    cdp_port: 41002,
                    cdp_ws_url: "ws://127.0.0.1:41002/b".into(),
                    automation_protocol: "juggler".into(),
                    debug_transport: "port".into(),
                    instance_gen: next_instance_gen(),
                    kernel_path: String::new(),
                    started_at: 20.0,
                    headless: true,
                    proxy_tunnel: None,
                    webrtc_blackhole_tunnel: None,
                    temp_kpp_dir: None,
                    resolved_geo: None,
                    effective_webrtc: Value::Null,
                    effective_timezone: None,
                    emulation_shutdown: None,
                    warnings: Vec::new(),
                    pipe_mux: None,
                    #[cfg(windows)]
                    instance_job: None,
                },
            );
            map.insert(
                "prof-a".into(),
                RunningInstance {
                    profile_id: "prof-a".into(),
                    profile_dir: tmp.join("prof-a"),
                    child: ManagedChild::Tokio(c_a),
                    cdp_port: 41001,
                    cdp_ws_url: "ws://127.0.0.1:41001/a".into(),
                    automation_protocol: "cdp".into(),
                    debug_transport: "port".into(),
                    instance_gen: next_instance_gen(),
                    kernel_path: String::new(),
                    started_at: 10.0,
                    headless: false,
                    proxy_tunnel: None,
                    webrtc_blackhole_tunnel: None,
                    temp_kpp_dir: None,
                    resolved_geo: None,
                    effective_webrtc: Value::Null,
                    effective_timezone: None,
                    emulation_shutdown: None,
                    warnings: Vec::new(),
                    pipe_mux: None,
                    #[cfg(windows)]
                    instance_job: None,
                },
            );
        }

        let snaps = m.list_running_snapshots();
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].profile_id, "prof-a");
        assert_eq!(snaps[0].pid, Some(pid_a));
        assert!(!snaps[0].headless);
        assert_eq!(snaps[1].profile_id, "prof-b");
        assert_eq!(snaps[1].pid, Some(pid_b));
        assert!(snaps[1].headless);

        let status_map = m.list_status_map();
        assert_eq!(status_map["prof-a"]["headless"], json!(false));
        assert_eq!(status_map["prof-b"]["headless"], json!(true));

        assert!(m.owns_process_pid("prof-a", pid_a));
        assert!(!m.owns_process_pid("prof-a", pid_b));
        assert!(!m.owns_process_pid("prof-a", 0));
        assert!(!m.owns_process_pid("missing", pid_a));

        let matched = m.match_pids_to_profiles(&[0, pid_b, pid_a, pid_a, u32::MAX - 1]);
        assert_eq!(matched.get(&pid_a).map(String::as_str), Some("prof-a"));
        assert_eq!(matched.get(&pid_b).map(String::as_str), Some("prof-b"));
        assert!(!matched.contains_key(&0));

        for id in ["prof-a", "prof-b"] {
            if let Some(mut inst) = m.running.lock().unwrap().remove(id) {
                let _ = inst.child.start_kill();
                let _ = inst.child.wait().await;
            }
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn force_remote_debugging_pipe_replaces_port_switches() {
        let mut args = vec![
            "--no-first-run".into(),
            "--remote-debugging-port=51234".into(),
            "--remote-debugging-address=127.0.0.1".into(),
            "--remote-debugging-io-pipes=3,4".into(),
            "about:blank".into(),
        ];
        force_remote_debugging_pipe(&mut args);
        assert_eq!(
            args,
            vec![
                "--no-first-run".to_string(),
                "--remote-debugging-pipe".into(),
                "about:blank".into(),
            ]
        );
    }

    #[tokio::test]
    async fn pipe_snapshot_status_map_and_stale_instance_gen_guard() {
        let tmp = std::env::temp_dir().join(format!("km_pipe_rt_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg.clone()).unwrap();
        let m = BrowserRuntimeManager::new(cfg, store);

        #[cfg(windows)]
        let child = {
            let mut c = Command::new("ping");
            c.args(["-n", "60", "127.0.0.1"])
                .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            c.spawn().unwrap()
        };
        #[cfg(not(windows))]
        let child = Command::new("sleep")
            .arg("60")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();

        let (_in_tx, in_rx) = tokio::sync::mpsc::channel::<String>(8);
        let (out_tx, _out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
        let mux = Arc::new(DebugPipeMux::from_channels(
            crate::debug_pipe::PipeMode::Juggler,
            in_rx,
            out_tx,
        ));
        let gen_id = next_instance_gen();
        let inst = RunningInstance {
            profile_id: "pipe-1".into(),
            profile_dir: tmp.join("pipe-1"),
            child: ManagedChild::Tokio(child),
            cdp_port: 0,
            cdp_ws_url: String::new(),
            automation_protocol: "juggler".into(),
            debug_transport: "pipe".into(),
            instance_gen: gen_id,
            kernel_path: String::new(),
            started_at: 1.0,
            headless: true,
            proxy_tunnel: None,
            webrtc_blackhole_tunnel: None,
            temp_kpp_dir: None,
            resolved_geo: None,
            effective_webrtc: Value::Null,
            effective_timezone: None,
            emulation_shutdown: None,
            warnings: Vec::new(),
            pipe_mux: Some(Arc::clone(&mux)),
            #[cfg(windows)]
            instance_job: None,
        };
        assert_eq!(inst.cdp_http_url(), "");
        m.running.lock().unwrap().insert("pipe-1".into(), inst);

        // Status map includes `debugTransport: "pipe"` and omits cdpPort/cdpHttpUrl/cdpWsUrl.
        let smap = m.list_status_map();
        let st = &smap["pipe-1"];
        assert_eq!(st["debugTransport"], "pipe");
        assert!(st.get("cdpPort").is_none());
        assert!(st.get("cdpHttpUrl").is_none());
        assert!(st.get("cdpWsUrl").is_none());
        assert!(m.running_owned_ports().is_empty());

        // Live snapshot passes ownership verification; stale instance_gen fails closed.
        let snap = m.get_running_snapshot("pipe-1").unwrap();
        assert_eq!(snap.debug_transport, "pipe");
        assert_eq!(snap.instance_gen, gen_id);
        assert_eq!(snap.cdp_http_url, "");
        assert!(m.verify_endpoint_owner(&snap).is_ok());

        let mut stale = snap.clone();
        stale.instance_gen = gen_id.wrapping_add(999);
        assert!(m.verify_endpoint_owner(&stale).is_err());

        // Target channel rejected for Juggler.
        assert!(m.open_target_channel(&snap, "page", "T1").await.is_err());

        // Pipe shutdown invalidates ownership check immediately.
        mux.shutdown();
        assert!(m.verify_endpoint_owner(&snap).is_err());

        if let Some(mut inst) = m.running.lock().unwrap().remove("pipe-1") {
            let _ = inst.child.start_kill();
            let _ = inst.child.wait().await;
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}
