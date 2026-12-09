//! Built-in Local Script Runner backend (`/api/scripts/*`, v2.4.0 Stage 2).
//!
//! Security & isolation contract (`stage2_spec.md` §5 & §9):
//! - All routes sit behind `security_guard` with `token_always_required = true` and strict
//!   `Host` / `Origin` / `Referer` / `Sec-Fetch-Site` enforcement.
//! - Every response (success and error alike) carries `Cache-Control: no-store`.
//! - Fails closed with `403 {"error":"...","code":"script_runner_disabled_remote"}` on all
//!   `/api/scripts/*` routes when `!enabled` (non-loopback bind without `--allow-remote-scripts`
//!   or `KAMELEO_ALLOW_REMOTE_SCRIPTS=1`).
//! - Child processes run with `CREATE_NO_WINDOW` (`0x08000000`), `stdin(null)`, inside an
//!   owner-only protected-DACL directory `data\.script_tmp\<runId>\`, bound to a per-target
//!   Win32 `KillOnCloseJob` so timeouts, `POST /stop`, engine shutdown, or crashes kill the
//!   entire descendant process tree.
//! - Secrets (`KAMELEO_API_TOKEN`) are passed strictly via environment variables (never CLI args).
//! - Chunk-boundary-safe [`TokenRedactor`] scrubs raw and percent-encoded `api_token` across
//!   consecutive stdout/stderr read chunks before buffering into bounded ring buffers
//!   (`512 KiB` per target, `2 MiB` combined per run, `16 KiB` max line segment).

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Notify;
use uuid::{Uuid, Variant, Version};

use kameleo_core::config::{fs_trust, EngineConfig, ALLOW_EXE_DIR_OVERRIDES_ENV};
use kameleo_core::store::{
    canonical_profile_id, is_valid_script_id, ScriptCreate, ScriptDoc, ScriptStoreError,
    ScriptUpdate, SCRIPT_MAX_CONCURRENCY, SCRIPT_MAX_TIMEOUT_SECS, SCRIPT_MIN_CONCURRENCY,
    SCRIPT_MIN_TIMEOUT_SECS, SCRIPT_ROUTE_MAX_BODY_BYTES,
};

use crate::vault::no_store;
use crate::AppState;

/// Environment variable allowing the script runner on non-loopback binds (`1` or `true`).
pub const ALLOW_REMOTE_SCRIPTS_ENV: &str = "KAMELEO_ALLOW_REMOTE_SCRIPTS";

/// Staging subdirectory inside `config.data_dir`.
pub const SCRIPT_TMP_DIR_NAME: &str = ".script_tmp";

/// Replacement placeholder emitted by [`TokenRedactor`].
pub const REDACTED_TOKEN_PLACEHOLDER: &str = "[REDACTED_TOKEN]";

/// Maximum profiles allowed in a single `POST /api/scripts/{id}/run` request.
pub const MAX_RUN_PROFILES: usize = 64;
/// Maximum simultaneously active (`running`) script runs.
pub const MAX_ACTIVE_RUNS: usize = 8;
/// Maximum retained completed/failed/cancelled runs in memory.
pub const MAX_RETAINED_FINISHED_RUNS: usize = 50;
/// Maximum retained UTF-8 log bytes per target inside a run (`512 KiB`).
pub const MAX_TARGET_LOG_BYTES: usize = 512 * 1024;
/// Maximum retained UTF-8 log bytes across all targets in a run (`2 MiB`).
pub const MAX_RUN_LOG_BYTES: usize = 2 * 1024 * 1024;
/// Maximum UTF-8 bytes per single stored log line segment (`16 KiB`).
pub const MAX_LOG_LINE_BYTES: usize = 16 * 1024;
/// Guard against empty-line flooding exhausting memory (`VecDeque` metadata).
const MAX_TARGET_LOG_ENTRIES: usize = 16_384;
const MAX_RUN_LOG_ENTRIES: usize = 65_536;

/// Default and maximum `?limit=` values on `GET /api/scripts/runs/{runId}`.
pub const DEFAULT_LOG_LIMIT: usize = 500;
pub const MAX_LOG_LIMIT: usize = 2000;

/// Timeout for runtime detection probes (`python --version`, `node --version`).
const RUNTIME_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
/// Maximum bytes read from a runtime `--version` probe stream.
const RUNTIME_PROBE_MAX_BYTES: usize = 4096;
/// Read chunk size for child process stdout/stderr pipes.
const CHILD_READ_CHUNK_BYTES: usize = 8192;
/// How long `POST /stop` waits for active tasks to finalize after terminating JobObjects.
const STOP_WAIT_TIMEOUT: Duration = Duration::from_millis(1500);
/// How long `stop_all()` waits for all active runs to finish teardown & remove `.script_tmp`.
const STOP_ALL_WAIT_TIMEOUT: Duration = Duration::from_secs(3);
/// Maximum recursion depth when removing a `.script_tmp/<runId>` tree without following links.
const MAX_CLEANUP_DEPTH: usize = 64;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn now_iso() -> String {
    Utc::now().to_rfc3339()
}

/// Returns `true` when `KAMELEO_ALLOW_REMOTE_SCRIPTS` is set to `1` or `true` (case-insensitive).
pub fn env_allows_remote_scripts() -> bool {
    std::env::var(ALLOW_REMOTE_SCRIPTS_ENV)
        .ok()
        .map(|v| {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

/// Resolves whether the built-in script runner should be enabled for `bind_host`.
///
/// Loopback binds (`127.0.0.0/8`, `localhost`, `::1`) are enabled by default; non-loopback binds
/// fail closed unless `--allow-remote-scripts` (`allow_remote_flag`) or
/// `KAMELEO_ALLOW_REMOTE_SCRIPTS=1` is set.
pub fn resolve_script_runner_enabled(bind_host: &str, allow_remote_flag: bool) -> bool {
    crate::is_loopback_bind_host(bind_host) || allow_remote_flag || env_allows_remote_scripts()
}

fn is_valid_run_id(raw: &str) -> bool {
    if raw.len() != 36 {
        return false;
    }
    let Ok(parsed) = Uuid::parse_str(raw) else {
        return false;
    };
    parsed.get_version() == Some(Version::Random)
        && parsed.get_variant() == Variant::RFC4122
        && parsed.hyphenated().to_string() == raw
}

fn is_unc_or_device_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    s.starts_with(r"\\") || s.starts_with("//") || s.starts_with(r"\??\")
}

fn is_link_or_reparse_meta(md: &fs::Metadata) -> bool {
    if md.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn is_reparse_or_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|md| is_link_or_reparse_meta(&md))
        .unwrap_or(false)
}

fn sanitize_env_single_line(raw: &str) -> String {
    raw.chars().filter(|c| !c.is_control()).collect()
}

fn local_gateway_host(bind_host: &str) -> String {
    let h = bind_host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        if ip.is_unspecified() {
            return if ip.is_ipv6() {
                "[::1]".to_string()
            } else {
                "127.0.0.1".to_string()
            };
        }
        if ip.is_ipv6() {
            return format!("[{ip}]");
        }
        return ip.to_string();
    }
    if h.is_empty() {
        "127.0.0.1".to_string()
    } else {
        h.to_string()
    }
}

// ---------------------------------------------------------------------------
// Self-contained Win32 KillOnCloseJob wrapper (zero compile dependency on W1)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::sync::Mutex;

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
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
    struct JobObjectExtendedLimitInformation {
        basic: JobObjectBasicLimitInformation,
        io: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attrs: *const c_void, name: *const u16) -> isize;
        fn SetInformationJobObject(
            job: isize,
            class: u32,
            info: *const c_void,
            len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: isize, process: isize) -> i32;
        fn TerminateJobObject(job: isize, exit_code: u32) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn CloseHandle(handle: isize) -> i32;
    }

    const JOB_OBJECT_EXTENDED_LIMIT_INFO: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
    const PROCESS_SET_QUOTA_AND_TERMINATE: u32 = 0x0101;

    /// Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub(super) struct KillOnCloseJob {
        handle: Mutex<isize>,
    }

    impl KillOnCloseJob {
        pub(super) fn create() -> Option<Self> {
            unsafe {
                let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if h == 0 {
                    return None;
                }
                let mut info: JobObjectExtendedLimitInformation = std::mem::zeroed();
                info.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    h,
                    JOB_OBJECT_EXTENDED_LIMIT_INFO,
                    (&info as *const JobObjectExtendedLimitInformation).cast(),
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                );
                if ok == 0 {
                    CloseHandle(h);
                    return None;
                }
                Some(Self {
                    handle: Mutex::new(h),
                })
            }
        }

        pub(super) fn assign_raw_handle(&self, proc_handle: isize) -> bool {
            if proc_handle == 0 || proc_handle == -1 {
                return false;
            }
            let guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
            if *guard == 0 {
                return false;
            }
            unsafe { AssignProcessToJobObject(*guard, proc_handle) != 0 }
        }

        pub(super) fn assign_pid(&self, pid: u32) -> bool {
            if pid == 0 {
                return false;
            }
            let guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
            if *guard == 0 {
                return false;
            }
            unsafe {
                let hp = OpenProcess(PROCESS_SET_QUOTA_AND_TERMINATE, 0, pid);
                if hp == 0 {
                    return false;
                }
                let ok = AssignProcessToJobObject(*guard, hp) != 0;
                CloseHandle(hp);
                ok
            }
        }

        pub(super) fn terminate(&self, exit_code: u32) -> bool {
            let guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
            if *guard == 0 {
                return false;
            }
            unsafe { TerminateJobObject(*guard, exit_code) != 0 }
        }
    }

    impl Drop for KillOnCloseJob {
        fn drop(&mut self) {
            let mut guard = self.handle.lock().unwrap_or_else(|e| e.into_inner());
            let h = *guard;
            *guard = 0;
            if h != 0 {
                unsafe {
                    CloseHandle(h);
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod win_job {
    pub(super) struct KillOnCloseJob;

    impl KillOnCloseJob {
        pub(super) fn create() -> Option<Self> {
            Some(Self)
        }

        pub(super) fn assign_pid(&self, _pid: u32) -> bool {
            true
        }

        pub(super) fn terminate(&self, _exit_code: u32) -> bool {
            false
        }
    }
}

use win_job::KillOnCloseJob;

// ---------------------------------------------------------------------------
// Owner-only protected DACL & reparse-point-safe `.script_tmp` staging
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win_acl {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct ByHandleFileInformation {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *const c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: isize,
        ) -> isize;
        fn GetFileInformationByHandle(
            file: isize,
            info: *mut ByHandleFileInformation,
        ) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_sd: *const u16,
            string_sd_revision: u32,
            sd: *mut *mut c_void,
            sd_size: *mut u32,
        ) -> i32;
        fn GetSecurityDescriptorDacl(
            sd: *mut c_void,
            dacl_present: *mut i32,
            dacl: *mut *mut c_void,
            dacl_defaulted: *mut i32,
        ) -> i32;
        fn SetSecurityInfo(
            handle: isize,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut c_void,
            psid_group: *mut c_void,
            pdacl: *mut c_void,
            psacl: *mut c_void,
        ) -> u32;
    }

    const INVALID_HANDLE_VALUE: isize = -1;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const FILE_SHARE_ALL: u32 = 0x0000_0007;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_INVALID_FUNCTION: u32 = 1;
    const ERROR_NOT_SUPPORTED: u32 = 50;

    fn is_safe_sid_literal(sid: &str) -> bool {
        sid.starts_with("S-")
            && sid.len() <= 128
            && sid.bytes().all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
    }

    /// Applies protected owner-only DACL `D:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)` directly on a
    /// handle opened with `FILE_FLAG_OPEN_REPARSE_POINT`, refusing symlinks/junctions atomically.
    pub(super) fn apply_owner_only_dir_dacl(dir: &Path, user_sid: &str) -> io::Result<()> {
        if !is_safe_sid_literal(user_sid) {
            return Err(io::Error::other("invalid current user SID format"));
        }
        let wide_path: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        let sddl_str = format!("D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)");
        let wide_sddl: Vec<u16> = sddl_str.encode_utf16().chain(Some(0)).collect();

        unsafe {
            let handle = CreateFileW(
                wide_path.as_ptr(),
                READ_CONTROL | WRITE_DAC,
                FILE_SHARE_ALL,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                0,
            );
            if handle == 0 || handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }

            let res = (|| -> io::Result<()> {
                let mut fi: ByHandleFileInformation = std::mem::zeroed();
                if GetFileInformationByHandle(handle, &mut fi) == 0 {
                    return Err(io::Error::last_os_error());
                }
                if (fi.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(io::Error::other(
                        "refusing symlink or reparse point in .script_tmp",
                    ));
                }
                if (fi.file_attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
                    return Err(io::Error::other(".script_tmp entry is not a directory"));
                }

                let mut sd: *mut c_void = ptr::null_mut();
                if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide_sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    ptr::null_mut(),
                ) == 0
                    || sd.is_null()
                {
                    return Err(io::Error::last_os_error());
                }

                let mut present: i32 = 0;
                let mut defaulted: i32 = 0;
                let mut dacl: *mut c_void = ptr::null_mut();
                let rc = if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted)
                    == 0
                    || present == 0
                    || dacl.is_null()
                {
                    LocalFree(sd);
                    return Err(io::Error::other("GetSecurityDescriptorDacl failed"));
                } else {
                    SetSecurityInfo(
                        handle,
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        dacl,
                        ptr::null_mut(),
                    )
                };
                LocalFree(sd);

                match rc {
                    ERROR_SUCCESS => Ok(()),
                    // ACL-less portable filesystems (FAT32 / exFAT) report unsupported.
                    ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED => {
                        tracing::debug!(
                            path = %dir.display(),
                            "script_runner: filesystem does not support NTFS DACLs (code {rc})"
                        );
                        Ok(())
                    }
                    other => Err(io::Error::from_raw_os_error(other as i32)),
                }
            })();

            CloseHandle(handle);
            res
        }
    }
}

fn ensure_private_dir_no_follow(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(md) => {
            if is_link_or_reparse_meta(&md) || !md.is_dir() {
                return Err(io::Error::other(format!(
                    "Refusing unsafe non-directory or symlink/reparse point: {}",
                    dir.display()
                )));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(dir) {
            Ok(()) => {}
            Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => {
                let md = fs::symlink_metadata(dir)?;
                if is_link_or_reparse_meta(&md) || !md.is_dir() {
                    return Err(io::Error::other(format!(
                        "Refusing unsafe non-directory or symlink/reparse point: {}",
                        dir.display()
                    )));
                }
            }
            Err(ce) => return Err(ce),
        },
        Err(e) => return Err(e),
    }

    #[cfg(windows)]
    {
        let sid = fs_trust::current_user_sid()
            .ok_or_else(|| io::Error::other("cannot resolve current user SID for .script_tmp ACL"))?;
        win_acl::apply_owner_only_dir_dacl(dir, &sid)?;
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn remove_file_or_link_no_follow(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(file_err) => {
            // Directory symlinks and NTFS junctions are unlinked via RemoveDirectory without traversal.
            if fs::remove_dir(path).is_ok() {
                return Ok(());
            }
            if let Ok(md) = fs::symlink_metadata(path) {
                if !is_link_or_reparse_meta(&md) {
                    let mut perm = md.permissions();
                    if perm.readonly() {
                        #[allow(clippy::permissions_set_readonly_false)]
                        perm.set_readonly(false);
                        if fs::set_permissions(path, perm).is_ok() && fs::remove_file(path).is_ok() {
                            return Ok(());
                        }
                    }
                }
            }
            Err(file_err)
        }
    }
}

/// Recursively deletes a directory tree without EVER following symlinks, junctions, or reparse points.
/// If a child inside `dir` is a symlink/junction, only the link entry itself is unlinked (target untouched).
/// If `dir` itself is a symlink/junction, refuses to traverse or follow it and returns an error.
fn remove_dir_tree_no_follow(dir: &Path, depth: usize) -> io::Result<()> {
    if depth > MAX_CLEANUP_DEPTH {
        return Err(io::Error::other("script temp cleanup exceeded max directory depth"));
    }
    let md = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if is_link_or_reparse_meta(&md) {
        return Err(io::Error::other(format!(
            "Refusing to traverse symlink/reparse point: {}",
            dir.display()
        )));
    }
    if !md.is_dir() {
        return remove_file_or_link_no_follow(dir);
    }
    let mut first_err: Option<io::Error> = None;
    for entry in fs::read_dir(dir)? {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                first_err.get_or_insert(e);
                continue;
            }
        };
        let p = entry.path();
        let child_md = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                first_err.get_or_insert(e);
                continue;
            }
        };
        let res = if is_link_or_reparse_meta(&child_md) || !child_md.is_dir() {
            // Unlink the symlink/junction/file entry without following into its target.
            remove_file_or_link_no_follow(&p)
        } else {
            remove_dir_tree_no_follow(&p, depth + 1)
        };
        if let Err(e) = res {
            if e.kind() != io::ErrorKind::NotFound {
                first_err.get_or_insert(e);
            }
        }
    }
    if let Some(e) = first_err {
        return Err(e);
    }
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn remove_dir_tree_no_follow_retry(dir: &Path) {
    for attempt in 0..8u64 {
        match remove_dir_tree_no_follow(dir, 0) {
            Ok(()) => return,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return,
            Err(e) => {
                if attempt == 7 {
                    tracing::warn!(
                        path = %dir.display(),
                        error = %e,
                        "script_runner: failed to remove staging directory"
                    );
                } else {
                    std::thread::sleep(Duration::from_millis(25 * (attempt + 1)));
                }
            }
        }
    }
}

/// Removes orphaned `<runId>` directories under `<data_dir>/.script_tmp` at startup.
///
/// Strictly refuses to follow symlinks, NTFS junctions, or any other reparse points.
/// Returns the number of stale top-level entries removed.
pub fn cleanup_stale_script_tmp(data_dir: &Path) -> usize {
    let root = data_dir.join(SCRIPT_TMP_DIR_NAME);
    let root_md = match fs::symlink_metadata(&root) {
        Ok(m) => m,
        Err(_) => return 0,
    };
    if is_link_or_reparse_meta(&root_md) || !root_md.is_dir() {
        tracing::warn!(
            path = %root.display(),
            "script_runner: refusing to sweep .script_tmp (not a plain directory or is a symlink/reparse point)"
        );
        return 0;
    }
    let Ok(rd) = fs::read_dir(&root) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(md) = fs::symlink_metadata(&p) else {
            continue;
        };
        if is_link_or_reparse_meta(&md) {
            tracing::warn!(
                path = %p.display(),
                "script_runner: skipping symlink/reparse point inside .script_tmp (never followed)"
            );
            continue;
        }
        let ok = if md.is_dir() {
            remove_dir_tree_no_follow(&p, 0).is_ok()
        } else {
            remove_file_or_link_no_follow(&p).is_ok()
        };
        if ok {
            removed += 1;
        }
    }
    removed
}

/// RAII staging directory `<data_dir>/.script_tmp/<runId>`.
struct ScriptStageDir {
    dir: PathBuf,
    script_file: PathBuf,
    cleaned: bool,
}

impl ScriptStageDir {
    fn create(data_dir: &Path, run_id: &str, language: &str, code: &str) -> io::Result<Self> {
        if !is_valid_run_id(run_id) {
            return Err(io::Error::other("invalid run_id for staging directory"));
        }
        let ext = match language {
            "python" => "py",
            "node" => "js",
            _ => return Err(io::Error::other("unsupported script language")),
        };
        let root = data_dir.join(SCRIPT_TMP_DIR_NAME);
        ensure_private_dir_no_follow(&root)?;

        let run_dir = root.join(run_id);
        if fs::symlink_metadata(&run_dir).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "staging run directory already exists",
            ));
        }
        fs::create_dir(&run_dir)?;
        if let Err(e) = ensure_private_dir_no_follow(&run_dir) {
            let _ = remove_dir_tree_no_follow(&run_dir, 0);
            return Err(e);
        }

        let script_file = run_dir.join(format!("script.{ext}"));
        let write_res = (|| -> io::Result<()> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&script_file)?;
            #[cfg(not(windows))]
            {
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            f.write_all(code.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = remove_dir_tree_no_follow(&run_dir, 0);
            return Err(e);
        }

        Ok(Self {
            dir: run_dir,
            script_file,
            cleaned: false,
        })
    }

    fn cleanup_now(&mut self) {
        if !self.cleaned {
            self.cleaned = true;
            remove_dir_tree_no_follow_retry(&self.dir);
        }
    }
}

impl Drop for ScriptStageDir {
    fn drop(&mut self) {
        self.cleanup_now();
    }
}

// ---------------------------------------------------------------------------
// Chunk-boundary-safe TokenRedactor (raw + RFC-3986 percent-encoded)
// ---------------------------------------------------------------------------

fn percent_encode_with_base(
    bytes: &[u8],
    safe_punct: &[u8],
    uppercase: bool,
    space_as_plus: bool,
) -> Vec<u8> {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let hex = if uppercase { HEX_UPPER } else { HEX_LOWER };
    let mut out = Vec::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        if b.is_ascii_alphanumeric() || safe_punct.contains(&b) {
            out.push(b);
        } else if space_as_plus && b == b' ' {
            out.push(b'+');
        } else {
            out.push(b'%');
            out.push(hex[(b >> 4) as usize]);
            out.push(hex[(b & 0x0F) as usize]);
        }
    }
    out
}

#[cfg(test)]
fn percent_encode_rfc3986(bytes: &[u8], uppercase: bool, space_as_plus: bool) -> Vec<u8> {
    percent_encode_with_base(bytes, b"-_.~", uppercase, space_as_plus)
}

/// Streaming, chunk-boundary-safe secret token scrubber.
///
/// Scrubs exact raw `api_token` plus common URL/percent-encoded representations:
/// - Strict RFC-3986 (`unreserved = A-Za-z0-9-_.~`), upper & lower `%XX`, plus `+` space variants
/// - Legacy RFC-2396 / tilde-escaped (`A-Za-z0-9-_.`, `~` -> `%7E`/`%7e`), upper & lower `%XX`, plus `+`
/// - WHATWG `application/x-www-form-urlencoded` / JS `URLSearchParams` / Java `URLEncoder`
///   (`A-Za-z0-9-_.*`, `~` -> `%7E`/`%7e`, space as `+` or `%20`), upper & lower `%XX`
/// - Python `urllib.parse.quote` default (`safe='/'`), upper & lower `%XX`, plus `+` space variants
/// - JavaScript `encodeURIComponent` (`-_.~!*'()` unencoded), upper & lower `%XX`, plus `+` space variants
/// - JavaScript `encodeURI` (`-_.~!*'();,/?:@&=+$#` unencoded), upper & lower `%XX`, plus `+` space variants
/// - Combined `safe="-_.~/!*'()"`, upper & lower `%XX`, plus `+` space variants
///
/// Holds back at most `max(needle.len()) - 1` trailing bytes ONLY when those bytes form a live
/// proper prefix of a needle, so ordinary log lines stream immediately with zero holdback delay
/// and split tokens across consecutive `ReadFile` chunks are always redacted.
#[derive(Clone)]
pub struct TokenRedactor {
    needles: Vec<Vec<u8>>,
    pending: Vec<u8>,
}

impl fmt::Debug for TokenRedactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRedactor")
            .field("needle_count", &self.needles.len())
            .field("pending_bytes", &self.pending.len())
            .finish()
    }
}

impl TokenRedactor {
    /// Builds a redactor for `api_token`. Empty tokens yield a no-op redactor.
    pub fn new(api_token: &str) -> Self {
        const SAFE_SETS: &[&[u8]] = &[
            b"-_.~",                  // RFC 3986 unreserved
            b"-_.",                   // RFC 2396 / tilde-escaped (~ -> %7E)
            b"-_.*",                  // WHATWG application/x-www-form-urlencoded / URLSearchParams
            b"-_.~/",                 // Python urllib.parse.quote default (safe='/')
            b"-_.~!*'()",             // JS encodeURIComponent
            b"-_.~!*'();,/?:@&=+$#",  // JS encodeURI
            b"-_.~/!*'()",            // Combined slash + encodeURIComponent
        ];

        let raw = api_token.as_bytes();
        let mut needles: Vec<Vec<u8>> = Vec::new();
        if !raw.is_empty() {
            needles.push(raw.to_vec());
            for safe in SAFE_SETS {
                for uppercase in [true, false] {
                    for space_as_plus in [false, true] {
                        let c = percent_encode_with_base(raw, safe, uppercase, space_as_plus);
                        if !c.is_empty() && !needles.contains(&c) {
                            needles.push(c);
                        }
                    }
                }
            }
            // Longest-first ensures overlapping prefix needles match maximally.
            needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        }
        Self {
            needles,
            pending: Vec::new(),
        }
    }

    /// Returns a fresh clone with an empty pending buffer (for spawning independent stdout/stderr pumps).
    pub fn fresh_stream(&self) -> Self {
        Self {
            needles: self.needles.clone(),
            pending: Vec::new(),
        }
    }

    /// Feeds the next raw byte chunk, appending confirmed safe/redacted bytes into `out`.
    pub fn push_chunk(&mut self, chunk: &[u8], out: &mut Vec<u8>) {
        if chunk.is_empty() {
            return;
        }
        if self.needles.is_empty() {
            out.extend_from_slice(chunk);
            return;
        }
        self.pending.extend_from_slice(chunk);
        self.drain(false, out);
    }

    /// Flushes any trailing held-back prefix bytes at EOF, performing final match checks first.
    pub fn finish(&mut self, out: &mut Vec<u8>) {
        if self.pending.is_empty() {
            return;
        }
        if self.needles.is_empty() {
            out.append(&mut self.pending);
            return;
        }
        self.drain(true, out);
    }

    /// One-shot convenience redactor for complete UTF-8 strings (e.g. error messages).
    pub fn redact_str(&self, input: &str) -> String {
        if self.needles.is_empty() || input.is_empty() {
            return input.to_string();
        }
        let mut s = self.fresh_stream();
        let mut out = Vec::with_capacity(input.len());
        s.push_chunk(input.as_bytes(), &mut out);
        s.finish(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    fn drain(&mut self, eof: bool, out: &mut Vec<u8>) {
        let replacement = REDACTED_TOKEN_PLACEHOLDER.as_bytes();
        let buf = &self.pending;
        let len = buf.len();
        let mut emit_from = 0usize;
        let mut i = 0usize;
        let mut hold_from: Option<usize> = None;

        'scan: while i < len {
            let rem = &buf[i..];
            for needle in &self.needles {
                if rem.len() >= needle.len() {
                    if rem.starts_with(needle) {
                        out.extend_from_slice(&buf[emit_from..i]);
                        out.extend_from_slice(replacement);
                        i += needle.len();
                        emit_from = i;
                        continue 'scan;
                    }
                } else if !eof && needle.starts_with(rem) {
                    // `rem` could still complete this (possibly longer) needle on the next chunk.
                    hold_from = Some(i);
                    break 'scan;
                }
            }
            i += 1;
        }

        match hold_from {
            Some(cut) => {
                out.extend_from_slice(&buf[emit_from..cut]);
                let remaining = buf[cut..].to_vec();
                self.pending = remaining;
            }
            None => {
                out.extend_from_slice(&buf[emit_from..]);
                self.pending.clear();
            }
        }
    }
}

/// Returns the largest byte offset `<= max.min(bytes.len())` that does not split a valid UTF-8
/// code point. Always returns `>= 1` when `bytes` is non-empty and `max >= 1`.
fn split_utf8_prefix(bytes: &[u8], max: usize) -> usize {
    let limit = max.min(bytes.len());
    if limit == 0 || limit == bytes.len() {
        return limit;
    }
    let mut i = limit;
    let floor = limit.saturating_sub(3);
    while i > floor && (bytes[i] & 0b1100_0000) == 0b1000_0000 {
        i -= 1;
    }
    if i == 0 {
        return limit;
    }
    match std::str::from_utf8(&bytes[i..limit]) {
        Ok(_) => limit,
        Err(e) if e.error_len().is_none() => i,
        Err(_) => limit,
    }
}

/// Splits redacted byte streams into newline-delimited UTF-8 segments capped at `max_line_bytes`
/// without corrupting multi-byte UTF-8 characters across read or segment boundaries.
struct StreamLineSplitter {
    buf: Vec<u8>,
    max_line_bytes: usize,
}

impl StreamLineSplitter {
    fn new(max_line_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_line_bytes: max_line_bytes.max(4),
        }
    }

    fn push(&mut self, data: &[u8], mut on_line: impl FnMut(String)) {
        if data.is_empty() {
            return;
        }
        self.buf.extend_from_slice(data);
        loop {
            if let Some(nl) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line_end = nl;
                if line_end > 0 && self.buf[line_end - 1] == b'\r' {
                    line_end -= 1;
                }
                let mut offset = 0usize;
                if line_end == 0 {
                    on_line(String::new());
                } else {
                    while offset < line_end {
                        let slice = &self.buf[offset..line_end];
                        let take = split_utf8_prefix(slice, self.max_line_bytes);
                        on_line(String::from_utf8_lossy(&slice[..take]).into_owned());
                        offset += take;
                    }
                }
                self.buf.drain(..=nl);
                continue;
            }
            if self.buf.len() > self.max_line_bytes {
                let take = split_utf8_prefix(&self.buf, self.max_line_bytes);
                let text = String::from_utf8_lossy(&self.buf[..take]).into_owned();
                on_line(text);
                self.buf.drain(..take);
                continue;
            }
            break;
        }
    }

    fn finish(&mut self, mut on_line: impl FnMut(String)) {
        if self.buf.is_empty() {
            return;
        }
        if self.buf.last() == Some(&b'\r') {
            self.buf.pop();
        }
        let mut offset = 0usize;
        while offset < self.buf.len() {
            let slice = &self.buf[offset..];
            let take = split_utf8_prefix(slice, self.max_line_bytes);
            on_line(String::from_utf8_lossy(&slice[..take]).into_owned());
            offset += take;
        }
        self.buf.clear();
    }
}

// ---------------------------------------------------------------------------
// Bounded Log Ring Buffer (512 KiB/target, 2 MiB/run, ?since=<seq> cursor)
// ---------------------------------------------------------------------------

/// Single timestamped log entry returned by `GET /api/scripts/runs/{runId}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptLogEntry {
    pub seq: u64,
    pub ts: String,
    pub profile_id: String,
    pub stream: &'static str,
    pub text: String,
}

#[derive(Debug, Default)]
struct TargetLogStats {
    retained_bytes: usize,
    retained_entries: usize,
    truncated: bool,
    highest_evicted_seq: u64,
}

#[derive(Debug)]
pub struct RunLogBuffer {
    entries: VecDeque<ScriptLogEntry>,
    next_seq: u64,
    total_bytes: usize,
    highest_evicted_seq: u64,
    per_target: HashMap<String, TargetLogStats>,
    max_target_bytes: usize,
    max_run_bytes: usize,
    max_line_bytes: usize,
}

impl RunLogBuffer {
    pub fn new(max_target_bytes: usize, max_run_bytes: usize, max_line_bytes: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            next_seq: 1,
            total_bytes: 0,
            highest_evicted_seq: 0,
            per_target: HashMap::new(),
            max_target_bytes: max_target_bytes.max(1),
            max_run_bytes: max_run_bytes.max(1),
            max_line_bytes: max_line_bytes.max(4),
        }
    }

    pub fn push(&mut self, profile_id: &str, stream: &'static str, text: &str) {
        let bytes = text.as_bytes();
        if bytes.is_empty() {
            self.push_segment(profile_id, stream, String::new());
            return;
        }
        let mut offset = 0usize;
        while offset < bytes.len() {
            let slice = &bytes[offset..];
            let take = split_utf8_prefix(slice, self.max_line_bytes);
            let seg = String::from_utf8_lossy(&slice[..take]).into_owned();
            self.push_segment(profile_id, stream, seg);
            offset += take;
        }
    }

    fn push_segment(&mut self, profile_id: &str, stream: &'static str, text: String) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let len = text.len();
        self.entries.push_back(ScriptLogEntry {
            seq,
            ts: now_iso(),
            profile_id: profile_id.to_string(),
            stream,
            text,
        });
        self.total_bytes = self.total_bytes.saturating_add(len);
        {
            let st = self.per_target.entry(profile_id.to_string()).or_default();
            st.retained_bytes = st.retained_bytes.saturating_add(len);
            st.retained_entries = st.retained_entries.saturating_add(1);
        }

        // Enforce per-target cap first (512 KiB / entry count cap).
        while self
            .per_target
            .get(profile_id)
            .is_some_and(|st| st.retained_bytes > self.max_target_bytes || st.retained_entries > MAX_TARGET_LOG_ENTRIES)
        {
            let Some(pos) = self.entries.iter().position(|e| e.profile_id == profile_id) else {
                break;
            };
            if let Some(removed) = self.entries.remove(pos) {
                self.record_eviction(removed);
            }
        }

        // Enforce combined run cap (2 MiB / entry count cap).
        while self.total_bytes > self.max_run_bytes || self.entries.len() > MAX_RUN_LOG_ENTRIES {
            let Some(removed) = self.entries.pop_front() else {
                break;
            };
            self.record_eviction(removed);
        }
    }

    fn record_eviction(&mut self, removed: ScriptLogEntry) {
        self.total_bytes = self.total_bytes.saturating_sub(removed.text.len());
        self.highest_evicted_seq = self.highest_evicted_seq.max(removed.seq);
        if let Some(st) = self.per_target.get_mut(&removed.profile_id) {
            st.retained_bytes = st.retained_bytes.saturating_sub(removed.text.len());
            st.retained_entries = st.retained_entries.saturating_sub(1);
            st.truncated = true;
            st.highest_evicted_seq = st.highest_evicted_seq.max(removed.seq);
        }
    }

    pub fn target_stats(&self, profile_id: &str) -> (usize, bool) {
        self.per_target
            .get(profile_id)
            .map(|st| (st.retained_bytes, st.truncated))
            .unwrap_or((0, false))
    }

    /// Returns `(logs, next_seq, truncated)`.
    ///
    /// Matches `stage2_spec.md` §5.3: `truncated` is `true` when eviction dropped any entry newer
    /// than `since` (equivalent to `since < oldest_retained_seq - 1` for contiguous eviction, and
    /// also accurate when per-target caps evict entries mid-stream).
    pub fn query(
        &self,
        since: u64,
        profile_id: Option<&str>,
        limit: usize,
    ) -> (Vec<ScriptLogEntry>, u64, bool) {
        let cap = limit.clamp(1, MAX_LOG_LIMIT);
        let truncated = match profile_id {
            Some(pid) => self
                .per_target
                .get(pid)
                .map(|st| st.highest_evicted_seq > since)
                .unwrap_or(false),
            None => self.highest_evicted_seq > since,
        };

        let mut logs = Vec::with_capacity(cap.min(self.entries.len()));
        let mut has_more = false;
        for entry in &self.entries {
            if entry.seq <= since {
                continue;
            }
            if let Some(pid) = profile_id {
                if entry.profile_id != pid {
                    continue;
                }
            }
            if logs.len() < cap {
                logs.push(entry.clone());
            } else {
                has_more = true;
                break;
            }
        }

        let latest_seq = self.next_seq.saturating_sub(1);
        let next_seq = if has_more {
            logs.last().map(|e| e.seq).unwrap_or(since)
        } else {
            latest_seq.max(since)
        };
        (logs, next_seq, truncated)
    }
}

// ---------------------------------------------------------------------------
// Runtime Detector (Python / Node) with WindowsApps stub filter
// ---------------------------------------------------------------------------

/// Detected Python runtime metadata (`GET /api/scripts/runtimes`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PythonRuntimeInfo {
    pub available: bool,
    pub command: Option<String>,
    pub args_prefix: Vec<String>,
    pub version: Option<String>,
    pub path: Option<String>,
}

/// Detected Node.js runtime metadata (`GET /api/scripts/runtimes`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeRuntimeInfo {
    pub available: bool,
    pub command: Option<String>,
    pub version: Option<String>,
    pub path: Option<String>,
}

/// Combined payload for `GET /api/scripts/runtimes`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimesResponse {
    pub enabled: bool,
    pub python: PythonRuntimeInfo,
    pub node: NodeRuntimeInfo,
    pub sdk_available: bool,
    pub sdk_dir: Option<String>,
    pub engine_exe: Option<String>,
}

#[derive(Debug, Clone)]
struct ResolvedExecutable {
    exec_path: PathBuf,
    command_label: String,
    args_prefix: Vec<String>,
    version: String,
}

/// Returns `true` when `path` points inside Microsoft Store's `WindowsApps` app-execution-alias
/// directory (whose `python.exe` / `python3.exe` stubs exit with "Python was not found").
pub fn is_windows_apps_stub_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    norm.contains("\\microsoft\\windowsapps\\") || norm.ends_with("\\microsoft\\windowsapps")
}

/// Returns `true` when probe output resembles the Windows Store Python redirect message.
pub fn is_windows_store_python_stub_output(output: &str) -> bool {
    let low = output.to_ascii_lowercase();
    low.contains("python was not found")
        || low.contains("run without arguments to install from the microsoft store")
        || low.contains("app execution aliases")
}

fn is_zero_byte_reparse_stub(path: &Path) -> bool {
    let Ok(md) = fs::symlink_metadata(path) else {
        return false;
    };
    is_link_or_reparse_meta(&md) && md.len() == 0
}

fn is_candidate_plain_exe(path: &Path) -> bool {
    if is_unc_or_device_path(path) || is_windows_apps_stub_path(path) || is_zero_byte_reparse_stub(path) {
        return false;
    }
    #[cfg(windows)]
    {
        fs::metadata(path).is_ok_and(|m| m.is_file() && m.len() > 0)
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
    }
}

fn find_in_path(exe_names: &[&str]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let Some(path_var) = std::env::var_os("PATH") else {
        return found;
    };
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() || is_unc_or_device_path(&dir) || is_windows_apps_stub_path(&dir) {
            continue;
        }
        for name in exe_names {
            let candidate = dir.join(name);
            if !is_candidate_plain_exe(&candidate) {
                continue;
            }
            let key = candidate.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                found.push(candidate);
            }
        }
    }
    found
}

fn probe_version_blocking(
    exec_path: &Path,
    args_prefix: &[&str],
) -> Option<String> {
    use std::io::Read as _;
    let mut cmd = std::process::Command::new(exec_path);
    cmd.args(args_prefix)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().ok()?;
    let job = KillOnCloseJob::create();
    if let Some(ref j) = job {
        let _ = j.assign_pid(child.id());
    }

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let t_out = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stdout {
            let _ = s.take(RUNTIME_PROBE_MAX_BYTES as u64).read_to_end(&mut buf);
        }
        buf
    });
    let t_err = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(s) = stderr {
            let _ = s.take(RUNTIME_PROBE_MAX_BYTES as u64).read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + RUNTIME_PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    if let Some(ref j) = job {
                        let _ = j.terminate(1);
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break None,
        }
    };

    let out_bytes = t_out.join().unwrap_or_default();
    let err_bytes = t_err.join().unwrap_or_default();
    let status = status?;
    if !status.success() {
        return None;
    }

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_bytes),
        String::from_utf8_lossy(&err_bytes)
    );
    if is_windows_store_python_stub_output(&combined) {
        return None;
    }
    combined
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(sanitize_env_single_line)
}

#[cfg(any(windows, test))]
fn is_allowed_windows_override_exe(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
}

fn env_override_exe(var: &str) -> Option<PathBuf> {
    let raw = std::env::var(var).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let p = PathBuf::from(trimmed);
    #[cfg(windows)]
    if !is_allowed_windows_override_exe(&p) {
        tracing::warn!(
            env = var,
            "script_runner: rejecting non-.exe runtime override path"
        );
        return None;
    }
    if !is_candidate_plain_exe(&p) {
        tracing::warn!(env = var, "script_runner: ignoring invalid runtime override path");
        return None;
    }
    Some(p)
}

fn is_valid_python_version_line(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("Python ") else {
        return false;
    };
    rest.as_bytes().first().is_some_and(u8::is_ascii_digit)
}

fn is_valid_node_version_line(line: &str) -> bool {
    let Some(rest) = line.strip_prefix('v') else {
        return false;
    };
    rest.as_bytes().first().is_some_and(u8::is_ascii_digit)
}

fn detect_python_blocking() -> Option<ResolvedExecutable> {
    // 1. Explicit KAMELEO_PYTHON override (must be existing plain file, not stub).
    if let Some(p) = env_override_exe("KAMELEO_PYTHON") {
        if let Some(ver) = probe_version_blocking(&p, &[]) {
            if is_valid_python_version_line(&ver) {
                return Some(ResolvedExecutable {
                    command_label: p.to_string_lossy().into_owned(),
                    exec_path: p,
                    args_prefix: Vec::new(),
                    version: ver,
                });
            }
        }
    }

    #[cfg(windows)]
    let python_names: &[&str] = &["python.exe"];
    #[cfg(not(windows))]
    let python_names: &[&str] = &["python"];

    // 2. `python --version`
    for cand in find_in_path(python_names) {
        if let Some(ver) = probe_version_blocking(&cand, &[]) {
            if is_valid_python_version_line(&ver) {
                return Some(ResolvedExecutable {
                    exec_path: cand,
                    command_label: "python".into(),
                    args_prefix: Vec::new(),
                    version: ver,
                });
            }
        }
    }

    // 3. `py -3 --version` (Windows Python Launcher)
    #[cfg(windows)]
    {
        let mut py_cands = find_in_path(&["py.exe"]);
        let win_py = PathBuf::from(r"C:\Windows\py.exe");
        if is_candidate_plain_exe(&win_py) && !py_cands.iter().any(|p| p.eq_ignore_ascii_case(&win_py)) {
            py_cands.push(win_py);
        }
        for cand in py_cands {
            if let Some(ver) = probe_version_blocking(&cand, &["-3"]) {
                if is_valid_python_version_line(&ver) {
                    return Some(ResolvedExecutable {
                        exec_path: cand,
                        command_label: "py".into(),
                        args_prefix: vec!["-3".into()],
                        version: ver,
                    });
                }
            }
        }
    }

    // 4. `python3 --version`
    #[cfg(windows)]
    let py3_names: &[&str] = &["python3.exe"];
    #[cfg(not(windows))]
    let py3_names: &[&str] = &["python3"];

    for cand in find_in_path(py3_names) {
        if let Some(ver) = probe_version_blocking(&cand, &[]) {
            if is_valid_python_version_line(&ver) {
                return Some(ResolvedExecutable {
                    exec_path: cand,
                    command_label: "python3".into(),
                    args_prefix: Vec::new(),
                    version: ver,
                });
            }
        }
    }

    None
}

#[cfg(windows)]
trait PathEqAscii {
    fn eq_ignore_ascii_case(&self, other: &Path) -> bool;
}

#[cfg(windows)]
impl PathEqAscii for PathBuf {
    fn eq_ignore_ascii_case(&self, other: &Path) -> bool {
        self.to_string_lossy()
            .eq_ignore_ascii_case(&other.to_string_lossy())
    }
}

fn detect_node_blocking() -> Option<ResolvedExecutable> {
    if let Some(p) = env_override_exe("KAMELEO_NODE") {
        if let Some(ver) = probe_version_blocking(&p, &[]) {
            if is_valid_node_version_line(&ver) {
                return Some(ResolvedExecutable {
                    command_label: p.to_string_lossy().into_owned(),
                    exec_path: p,
                    args_prefix: Vec::new(),
                    version: ver,
                });
            }
        }
    }

    #[cfg(windows)]
    let node_names: &[&str] = &["node.exe"];
    #[cfg(not(windows))]
    let node_names: &[&str] = &["node"];

    for cand in find_in_path(node_names) {
        if let Some(ver) = probe_version_blocking(&cand, &[]) {
            if is_valid_node_version_line(&ver) {
                return Some(ResolvedExecutable {
                    exec_path: cand,
                    command_label: "node".into(),
                    args_prefix: Vec::new(),
                    version: ver,
                });
            }
        }
    }
    None
}

fn resolve_engine_exe_with_trust<F>(
    is_embedded_bundle: bool,
    allow_exe_dir: bool,
    startup_exe: &Path,
    mut is_trusted: F,
) -> Option<PathBuf>
where
    F: FnMut(&Path, &str) -> bool,
{
    let base = if startup_exe.as_os_str().is_empty() {
        std::env::current_exe().ok()?
    } else {
        startup_exe.to_path_buf()
    };
    // Refuse relative paths (e.g. `UpdaterState` fallback `"Kameleo.exe"` when `current_exe()`
    // failed) so we never resolve `KAMELEO_ENGINE_EXE` from an untrusted working directory.
    if !base.is_absolute() || is_unc_or_device_path(&base) {
        return None;
    }
    if !is_embedded_bundle || allow_exe_dir {
        if let Some(parent) = base.parent() {
            if !parent.as_os_str().is_empty()
                && !is_unc_or_device_path(parent)
                && !is_reparse_or_symlink(parent)
            {
                #[cfg(windows)]
                let sibling = parent.join("kameleo-engine.exe");
                #[cfg(not(windows))]
                let sibling = parent.join("kameleo-engine");
                if !is_unc_or_device_path(&sibling) {
                    if let Ok(md) = fs::symlink_metadata(&sibling) {
                        if !is_link_or_reparse_meta(&md)
                            && md.is_file()
                            && is_trusted(parent, "engine executable directory")
                            && is_trusted(&sibling, "kameleo-engine executable")
                        {
                            return Some(sibling);
                        }
                    }
                }
            }
        }
    }
    if let Ok(md) = fs::symlink_metadata(&base) {
        if !is_link_or_reparse_meta(&md)
            && md.is_file()
            && is_trusted(&base, "startup executable")
        {
            return Some(base);
        }
    }
    None
}

fn resolve_engine_exe_inner(
    is_embedded_bundle: bool,
    allow_exe_dir: bool,
    startup_exe: &Path,
) -> Option<PathBuf> {
    resolve_engine_exe_with_trust(
        is_embedded_bundle,
        allow_exe_dir,
        startup_exe,
        |path, label| fs_trust::is_trusted_path(path, label, fs_trust::TrustScope::Portable),
    )
}

fn resolve_engine_exe(config: &EngineConfig, startup_exe: &Path) -> Option<PathBuf> {
    resolve_engine_exe_inner(config.is_embedded_bundle, allow_exe_dir_overrides(), startup_exe)
}

fn allow_exe_dir_overrides() -> bool {
    std::env::var(ALLOW_EXE_DIR_OVERRIDES_ENV)
        .ok()
        .map(|v| {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

fn resolve_sdk_dir(config: &EngineConfig, startup_exe: &Path) -> Option<PathBuf> {
    let mut candidates: Vec<(PathBuf, fs_trust::TrustScope)> = Vec::new();
    let exe_dir = startup_exe.parent().map(Path::to_path_buf);

    if !config.is_embedded_bundle || allow_exe_dir_overrides() {
        if let Some(ref ed) = exe_dir {
            candidates.push((ed.join("sdk"), fs_trust::TrustScope::Portable));
            candidates.push((ed.join("sdk").join("python"), fs_trust::TrustScope::Portable));
        }
    }
    if let Some(ref bd) = config.embedded_bundle_dir {
        candidates.push((bd.join("sdk"), fs_trust::TrustScope::Strict));
    }
    candidates.push((config.base_dir.join("sdk"), fs_trust::TrustScope::Portable));
    candidates.push((
        config.base_dir.join("sdk").join("python"),
        fs_trust::TrustScope::Portable,
    ));
    if !config.is_embedded_bundle {
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push((cwd.join("sdk").join("python"), fs_trust::TrustScope::Strict));
            candidates.push((cwd.join("sdk"), fs_trust::TrustScope::Strict));
        }
    }

    for (dir, scope) in candidates {
        if is_unc_or_device_path(&dir) || is_reparse_or_symlink(&dir) {
            continue;
        }
        let sdk_file = dir.join("kameleo_stealth.py");
        let Ok(md) = fs::symlink_metadata(&sdk_file) else {
            continue;
        };
        if is_link_or_reparse_meta(&md) || !md.is_file() {
            continue;
        }
        if !fs_trust::is_trusted_path(&dir, "SDK directory", scope)
            || !fs_trust::is_trusted_path(&sdk_file, "kameleo_stealth.py", scope)
        {
            continue;
        }
        return Some(dir);
    }
    None
}

// ---------------------------------------------------------------------------
// 5 Built-in Read-Only Starter Templates (`GET /api/scripts/templates`)
// ---------------------------------------------------------------------------

/// Built-in read-only starter template metadata & source code.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptTemplate {
    pub id: &'static str,
    pub name: &'static str,
    pub language: &'static str,
    pub description: &'static str,
    pub timeout_secs: u32,
    pub concurrency: u32,
    pub code: &'static str,
    pub tags: &'static [&'static str],
}

/// Returns the 5 built-in read-only starter templates specified in `stage2_spec.md` §5.3.
pub fn builtin_templates() -> Vec<ScriptTemplate> {
    vec![
        ScriptTemplate {
            id: "batch-title",
            name: "批量打开 URL 并采集标题",
            language: "python",
            description: "使用零依赖 kameleo_stealth SDK 并发连接已启动的 Chroma 窗口，批量访问 URL 并输出页面标题与最终地址（兼容无端口 Pipe 通道）。",
            timeout_secs: 180,
            concurrency: 2,
            tags: &["batch", "stealth", "cdp", "starter"],
            code: TPL_BATCH_TITLE,
        },
        ScriptTemplate {
            id: "stealth-isolated-world",
            name: "隔离世界 CDP 隐身检测（零 Runtime.enable）",
            language: "python",
            description: "通过 Page.createIsolatedWorld 在隔离世界执行脚本，验证未触发 Runtime.enable、Error.prepareStackTrace 未泄露且 navigator.webdriver 为 false。",
            timeout_secs: 120,
            concurrency: 1,
            tags: &["stealth", "isolated-world", "cdp", "audit"],
            code: TPL_STEALTH_ISOLATED_WORLD,
        },
        ScriptTemplate {
            id: "human-bezier-input",
            name: "拟人贝塞尔鼠标与打字示例",
            language: "python",
            description: "演示三次贝塞尔鼠标轨迹（human_move / human_click）、分段滚轮（human_scroll）以及 ASCII + 中文拟人输入（human_type），并校验 event.isTrusted === true。",
            timeout_secs: 120,
            concurrency: 1,
            tags: &["humanized", "bezier", "input", "stealth"],
            code: TPL_HUMAN_BEZIER_INPUT,
        },
        ScriptTemplate {
            id: "patchright-connect",
            name: "Patchright / rebrowser-playwright 连接示例",
            language: "python",
            description: "通过引擎鉴权网关 KAMELEO_CDP_HTTP_URL 与 X-Kameleo-Token 请求头接入 Patchright / rebrowser-playwright（支持无端口 Pipe 模式）。",
            timeout_secs: 180,
            concurrency: 2,
            tags: &["patchright", "playwright", "cdp"],
            code: TPL_PATCHRIGHT_CONNECT,
        },
        ScriptTemplate {
            id: "junglefox-pw-bridge",
            name: "Junglefox Playwright --pw-bridge 示例",
            language: "python",
            description: "通过内置 kameleo-engine.exe --pw-bridge 管道桥接 Playwright Firefox（launch_persistent_context + no_viewport=True + 默认 --keep-open 断开不关窗）。",
            timeout_secs: 180,
            concurrency: 1,
            tags: &["junglefox", "firefox", "playwright", "pw-bridge"],
            code: TPL_JUNGLEFOX_PW_BRIDGE,
        },
    ]
}

const TPL_BATCH_TITLE: &str = r#""""批量打开 URL 并采集标题（零依赖 kameleo_stealth）。"""
import os
import sys

from kameleo_stealth import KameleoClient

URLS = [
    "https://example.com/",
]


def main() -> int:
    profile_id = os.environ["KAMELEO_PROFILE_ID"]
    profile_name = os.environ.get("KAMELEO_PROFILE_NAME", profile_id)
    protocol = os.environ.get("KAMELEO_PROTOCOL", "cdp")
    transport = os.environ.get("KAMELEO_DEBUG_TRANSPORT", "pipe")

    if protocol != "cdp":
        print(f"[{profile_name}] 跳过：当前协议为 {protocol}（请使用 Junglefox 桥接模板）")
        return 0

    client = KameleoClient.from_env()
    print(f"[{profile_name}] 已连接配置 id={profile_id} transport={transport}")
    with client.connect_cdp(profile_id) as cdp:
        for url in URLS:
            cdp.navigate(url, wait_load=True, timeout=30.0)
            title = cdp.title()
            final_url = cdp.url()
            print(f"[{profile_name}] {final_url} -> {title!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
"#;

const TPL_STEALTH_ISOLATED_WORLD: &str = r#""""无 UtilityScript 泄露的隔离世界 CDP 隐身检测（零 Runtime.enable）。"""
import json
import os
import sys
import urllib.parse

from kameleo_stealth import KameleoClient

PROBE_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Stealth Probe</title></head>
<body>
<script>
window.__stackTrapFired = false;
Error.prepareStackTrace = function (err, stack) {
  window.__stackTrapFired = true;
  return err.message;
};
</script>
<h1>Stealth Isolated World Probe</h1>
</body></html>"""


def main() -> int:
    profile_id = os.environ["KAMELEO_PROFILE_ID"]
    profile_name = os.environ.get("KAMELEO_PROFILE_NAME", profile_id)
    if os.environ.get("KAMELEO_PROTOCOL", "cdp") != "cdp":
        print(f"[{profile_name}] 仅支持 Chroma (cdp) 窗口")
        return 1

    data_url = "data:text/html;charset=utf-8," + urllib.parse.quote(PROBE_HTML)
    client = KameleoClient.from_env()
    with client.connect_cdp(profile_id) as cdp:
        cdp.navigate(data_url, wait_load=True, timeout=20.0)
        isolated_report = cdp.eval_isolated(
            """(() => {
                const err = new Error("iso-check");
                const stack = String(err.stack || "");
                return {
                    webdriver: navigator.webdriver,
                    hasUtilityScript: stack.includes("UtilityScript"),
                    hasTrapGlobalInIsolated: typeof window.__stackTrapFired !== "undefined",
                    title: document.title,
                    userAgent: navigator.userAgent,
                };
            })()"""
        )
        print(f"[{profile_name}] 隔离世界检测结果:")
        print(json.dumps(isolated_report, ensure_ascii=False, indent=2))
        if isolated_report.get("webdriver") is not False:
            print(f"[{profile_name}] 警告: navigator.webdriver 不是 false")
            return 2
        if isolated_report.get("hasUtilityScript"):
            print(f"[{profile_name}] 警告: 堆栈中检测到 UtilityScript")
            return 2
    print(f"[{profile_name}] PASS: 零 Runtime.enable / 无 UtilityScript 泄露")
    return 0


if __name__ == "__main__":
    sys.exit(main())
"#;

const TPL_HUMAN_BEZIER_INPUT: &str = r##""""拟人三次贝塞尔鼠标轨迹、滚动与中英文打字示例（event.isTrusted === true）。"""
import json
import os
import sys
import urllib.parse

from kameleo_stealth import KameleoClient

DEMO_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Human Input Demo</title></head>
<body style="margin:0;padding:40px;font-family:sans-serif;height:1600px;">
  <button id="btn" style="padding:12px 24px;font-size:16px;">点击测试</button>
  <div style="margin-top:24px;">
    <input id="box" type="text" style="width:360px;padding:8px;font-size:15px;" />
  </div>
  <script>
    window.__events = [];
    for (const type of ["mousemove", "mousedown", "mouseup", "click", "wheel", "keydown", "input"]) {
      window.addEventListener(type, (ev) => {
        window.__events.push({ type: ev.type, trusted: ev.isTrusted });
      }, true);
    }
  </script>
</body></html>"""


def main() -> int:
    profile_id = os.environ["KAMELEO_PROFILE_ID"]
    profile_name = os.environ.get("KAMELEO_PROFILE_NAME", profile_id)
    if os.environ.get("KAMELEO_PROTOCOL", "cdp") != "cdp":
        print(f"[{profile_name}] 仅支持 Chroma (cdp) 窗口")
        return 1

    data_url = "data:text/html;charset=utf-8," + urllib.parse.quote(DEMO_HTML)
    client = KameleoClient.from_env()
    with client.connect_cdp(profile_id) as cdp:
        cdp.navigate(data_url, wait_load=True, timeout=20.0)
        cdp.human_move(60, 40)
        cdp.human_click(selector="#btn")
        cdp.human_type("Hello Kameleo 你好世界", selector="#box", min_delay=0.03, max_delay=0.09)
        cdp.human_scroll(delta_y=240, steps=6)

        value = cdp.eval_isolated("document.querySelector('#box').value")
        stats = cdp.eval_main_unsafe(
            """(() => {
                const evs = window.__events || [];
                const untrusted = evs.filter(e => !e.trusted).length;
                return { total: evs.length, untrusted };
            })()"""
        )
        print(f"[{profile_name}] input.value = {value!r}")
        print(f"[{profile_name}] events = {json.dumps(stats)}")
        if stats.get("total", 0) == 0 or stats.get("untrusted", 1) != 0:
            print(f"[{profile_name}] FAIL: 检测到非 isTrusted 事件")
            return 2
    print(f"[{profile_name}] PASS: 所有输入事件均为 isTrusted=true")
    return 0


if __name__ == "__main__":
    sys.exit(main())
"##;

const TPL_PATCHRIGHT_CONNECT: &str = r##""""Patchright / rebrowser-playwright 通过鉴权 CDP 网关连接示例。"""
import os
import sys

try:
    from patchright.sync_api import sync_playwright
    DRIVER = "patchright"
except ImportError:
    try:
        from rebrowser_playwright.sync_api import sync_playwright
        DRIVER = "rebrowser_playwright"
    except ImportError:
        from playwright.sync_api import sync_playwright
        DRIVER = "playwright"


def main() -> int:
    profile_id = os.environ["KAMELEO_PROFILE_ID"]
    profile_name = os.environ.get("KAMELEO_PROFILE_NAME", profile_id)
    base_url = os.environ["KAMELEO_BASE_URL"].rstrip("/")
    cdp_http = os.environ.get("KAMELEO_CDP_HTTP_URL") or f"{base_url}/cdp/{profile_id}"
    token = os.environ.get("KAMELEO_API_TOKEN", "")
    headers = {"X-Kameleo-Token": token} if token else {}

    if os.environ.get("KAMELEO_PROTOCOL", "cdp") != "cdp":
        print(f"[{profile_name}] 仅支持 Chroma (cdp) 窗口")
        return 1

    print(f"[{profile_name}] 使用 {DRIVER} 连接 {cdp_http}")
    with sync_playwright() as p:
        browser = p.chromium.connect_over_cdp(cdp_http, headers=headers)
        context = browser.contexts[0]
        page = context.pages[0] if context.pages else context.new_page()
        page.goto("https://example.com/", wait_until="domcontentloaded", timeout=30_000)
        print(f"[{profile_name}] title={page.title()!r} url={page.url}")
        browser.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
"##;

const TPL_JUNGLEFOX_PW_BRIDGE: &str = r##""""Junglefox Playwright --pw-bridge 桥接示例（launch_persistent_context + no_viewport=True）。"""
import os
import sys

from playwright.sync_api import sync_playwright

from kameleo_stealth import KameleoClient


def main() -> int:
    profile_id = os.environ["KAMELEO_PROFILE_ID"]
    profile_name = os.environ.get("KAMELEO_PROFILE_NAME", profile_id)
    protocol = os.environ.get("KAMELEO_PROTOCOL", "cdp")
    engine_exe = os.environ.get("KAMELEO_ENGINE_EXE") or None

    if protocol != "juggler":
        print(f"[{profile_name}] 跳过：当前协议为 {protocol}，本模板面向 Junglefox (juggler) 窗口")
        return 0

    client = KameleoClient.from_env()
    with sync_playwright() as p:
        # keep_open=True（默认）确保退出时仅断开桥接而不关闭运行中的 Junglefox 窗口；
        # no_viewport=True 防止 Playwright 覆盖 Kameleo 伪装视口。
        with client.connect_firefox_playwright(
            p,
            profile_id,
            engine_exe=engine_exe,
            keep_open=True,
            no_viewport=True,
        ) as context:
            page = context.pages[0] if context.pages else context.new_page()
            page.goto("https://example.com/", wait_until="domcontentloaded", timeout=30_000)
            ua = page.evaluate("navigator.userAgent")
            print(f"[{profile_name}] title={page.title()!r} url={page.url}")
            print(f"[{profile_name}] ua={ua}")
    print(f"[{profile_name}] 桥接已断开，Junglefox 窗口保持运行")
    return 0


if __name__ == "__main__":
    sys.exit(main())
"##;

// ---------------------------------------------------------------------------
// Run & Target State Models (`stage2_spec.md` §5.2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetState {
    Pending,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
}

impl TargetState {
    fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending | Self::Running)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunCounts {
    pub total: usize,
    pub pending: usize,
    pub running: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub timed_out: usize,
    pub cancelled: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetSummary {
    pub profile_id: String,
    pub profile_name: String,
    pub protocol: String,
    pub debug_transport: String,
    pub state: TargetState,
    pub exit_code: Option<i32>,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub duration_ms: Option<u64>,
    pub error: Option<String>,
    pub log_bytes: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunSummary {
    pub id: String,
    pub script_id: String,
    pub script_name: String,
    pub language: String,
    pub state: RunState,
    pub concurrency: u32,
    pub timeout_secs: u32,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub counts: RunCounts,
    pub targets: Vec<TargetSummary>,
}

struct TargetLaunchInfo {
    profile_id: String,
    profile_name: String,
    protocol: String,
    debug_transport: String,
}

struct TargetRecord {
    profile_id: String,
    profile_name: String,
    protocol: String,
    debug_transport: String,
    state: TargetState,
    exit_code: Option<i32>,
    started_at: Option<String>,
    finished_at: Option<String>,
    duration_ms: Option<u64>,
    error: Option<String>,
}

struct RunInner {
    state: RunState,
    finished_at: Option<String>,
    targets: Vec<TargetRecord>,
    logs: RunLogBuffer,
    active_jobs: HashMap<usize, Arc<KillOnCloseJob>>,
}

struct RunRecord {
    id: String,
    script_id: String,
    script_name: String,
    language: String,
    concurrency: u32,
    timeout_secs: u32,
    started_at: String,
    cancel_requested: AtomicBool,
    cancel_notify: Notify,
    done_notify: Notify,
    inner: StdMutex<RunInner>,
}

impl RunRecord {
    fn is_finished(&self) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.state != RunState::Running
    }

    fn summary(&self) -> RunSummary {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut counts = RunCounts {
            total: guard.targets.len(),
            pending: 0,
            running: 0,
            succeeded: 0,
            failed: 0,
            timed_out: 0,
            cancelled: 0,
        };
        let mut targets = Vec::with_capacity(guard.targets.len());
        for t in &guard.targets {
            match t.state {
                TargetState::Pending => counts.pending += 1,
                TargetState::Running => counts.running += 1,
                TargetState::Succeeded => counts.succeeded += 1,
                TargetState::Failed => counts.failed += 1,
                TargetState::TimedOut => counts.timed_out += 1,
                TargetState::Cancelled => counts.cancelled += 1,
            }
            let (log_bytes, truncated) = guard.logs.target_stats(&t.profile_id);
            targets.push(TargetSummary {
                profile_id: t.profile_id.clone(),
                profile_name: t.profile_name.clone(),
                protocol: t.protocol.clone(),
                debug_transport: t.debug_transport.clone(),
                state: t.state,
                exit_code: t.exit_code,
                started_at: t.started_at.clone(),
                finished_at: t.finished_at.clone(),
                duration_ms: t.duration_ms,
                error: t.error.clone(),
                log_bytes,
                truncated,
            });
        }
        RunSummary {
            id: self.id.clone(),
            script_id: self.script_id.clone(),
            script_name: self.script_name.clone(),
            language: self.language.clone(),
            state: guard.state,
            concurrency: self.concurrency,
            timeout_secs: self.timeout_secs,
            started_at: self.started_at.clone(),
            finished_at: guard.finished_at.clone(),
            counts,
            targets,
        }
    }

    fn request_cancel(&self, reason: &str) {
        self.cancel_requested.store(true, Ordering::SeqCst);
        let jobs_to_kill: Vec<Arc<KillOnCloseJob>> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let now = now_iso();
            for t in &mut guard.targets {
                if t.state == TargetState::Pending {
                    t.state = TargetState::Cancelled;
                    t.finished_at = Some(now.clone());
                    t.error = Some(reason.to_string());
                }
            }
            guard.active_jobs.values().cloned().collect()
        };
        for job in jobs_to_kill {
            let _ = job.terminate(1);
        }
        self.cancel_notify.notify_waiters();
    }

    fn append_log(&self, profile_id: &str, stream: &'static str, text: &str) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.logs.push(profile_id, stream, text);
    }

    async fn wait_finished(&self, timeout: Duration) {
        if self.is_finished() {
            return;
        }
        let notified = self.done_notify.notified();
        tokio::pin!(notified);
        let _ = notified.as_mut().enable();
        if self.is_finished() {
            return;
        }
        let _ = tokio::time::timeout(timeout, notified).await;
    }
}

// ---------------------------------------------------------------------------
// ScriptRunnerManager
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ManagerState {
    runs: HashMap<String, Arc<RunRecord>>,
    /// Insertion order (oldest first); `GET /api/scripts/runs` iterates in reverse (newest first).
    order: VecDeque<String>,
}

/// Coordinates local script runs, process-tree cancellation, and bounded history retention.
pub struct ScriptRunnerManager {
    enabled: bool,
    state: StdMutex<ManagerState>,
}

impl fmt::Debug for ScriptRunnerManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (active, total) = match self.state.lock() {
            Ok(g) => {
                let active = g.runs.values().filter(|r| !r.is_finished()).count();
                (active, g.runs.len())
            }
            Err(_) => (0, 0),
        };
        f.debug_struct("ScriptRunnerManager")
            .field("enabled", &self.enabled)
            .field("active_runs", &active)
            .field("retained_runs", &total)
            .finish()
    }
}

impl ScriptRunnerManager {
    /// Creates a new manager wrapped in `Arc`.
    pub fn new(enabled: bool) -> Arc<Self> {
        Arc::new(Self {
            enabled,
            state: StdMutex::new(ManagerState::default()),
        })
    }

    /// Returns `true` when `/api/scripts/*` execution & management are enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Cancels all active runs, kills their Win32 `KillOnCloseJob` process trees, and waits
    /// briefly for workers to clean up their `.script_tmp/<runId>` staging directories.
    pub async fn stop_all(&self) {
        let active: Vec<Arc<RunRecord>> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .runs
                .values()
                .filter(|r| !r.is_finished())
                .cloned()
                .collect()
        };
        if active.is_empty() {
            return;
        }
        for run in &active {
            run.request_cancel("Cancelled due to engine shutdown");
        }
        let deadline = Instant::now() + STOP_ALL_WAIT_TIMEOUT;
        for run in &active {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            run.wait_finished(rem).await;
        }
    }

    fn active_run_count(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.runs.values().filter(|r| !r.is_finished()).count()
    }

    fn insert_active_run(&self, run: Arc<RunRecord>) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let active = guard.runs.values().filter(|r| !r.is_finished()).count();
        if active >= MAX_ACTIVE_RUNS {
            return false;
        }
        let id = run.id.clone();
        guard.runs.insert(id.clone(), run);
        guard.order.push_back(id);
        true
    }

    fn prune_finished_runs(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut finished = guard.runs.values().filter(|r| r.is_finished()).count();
        if finished <= MAX_RETAINED_FINISHED_RUNS {
            return;
        }
        let mut to_remove = Vec::new();
        for id in &guard.order {
            if finished <= MAX_RETAINED_FINISHED_RUNS {
                break;
            }
            if guard.runs.get(id).is_some_and(|r| r.is_finished()) {
                to_remove.push(id.clone());
                finished -= 1;
            }
        }
        if !to_remove.is_empty() {
            let remove_set: HashSet<&str> = to_remove.iter().map(String::as_str).collect();
            guard.order.retain(|id| !remove_set.contains(id.as_str()));
            for id in to_remove {
                guard.runs.remove(&id);
            }
        }
    }

    fn list_runs(&self) -> Vec<RunSummary> {
        let ordered: Vec<Arc<RunRecord>> = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .order
                .iter()
                .rev()
                .filter_map(|id| guard.runs.get(id).cloned())
                .collect()
        };
        ordered.iter().map(|r| r.summary()).collect()
    }

    fn get_run(&self, run_id: &str) -> Option<Arc<RunRecord>> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.runs.get(run_id).cloned()
    }
}

/// Static execution environment shared by all targets of one run.
/// Deliberately implements custom `Debug` that NEVER prints `api_token`.
struct RunExecContext {
    runtime_exe: ResolvedExecutable,
    language: String,
    stage_dir: PathBuf,
    script_file: PathBuf,
    base_url: String,
    ws_base: String,
    api_token: String,
    all_profile_ids_csv: String,
    engine_exe: Option<PathBuf>,
    sdk_dir: Option<PathBuf>,
    redactor: TokenRedactor,
}

impl fmt::Debug for RunExecContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunExecContext")
            .field("language", &self.language)
            .field("base_url", &self.base_url)
            .field("api_token", &REDACTED_TOKEN_PLACEHOLDER)
            .field("redactor", &self.redactor)
            .finish()
    }
}

async fn run_orchestrator(
    manager: Arc<ScriptRunnerManager>,
    run: Arc<RunRecord>,
    ctx: Arc<RunExecContext>,
    targets: Arc<Vec<TargetLaunchInfo>>,
    mut stage_guard: ScriptStageDir,
) {
    let worker_count = (run.concurrency as usize).max(1).min(targets.len().max(1));
    let cursor = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(worker_count);

    for _ in 0..worker_count {
        let run_c = run.clone();
        let ctx_c = ctx.clone();
        let targets_c = targets.clone();
        let cursor_c = cursor.clone();
        handles.push(tokio::spawn(async move {
            loop {
                let idx = cursor_c.fetch_add(1, Ordering::SeqCst);
                if idx >= targets_c.len() {
                    break;
                }
                execute_single_target(&run_c, &ctx_c, idx, &targets_c[idx]).await;
            }
        }));
    }

    for h in handles {
        let _ = h.await;
    }

    // Remove `<data_dir>/.script_tmp/<runId>` BEFORE flipping run state to terminal so callers
    // observing a finished run immediately see a clean filesystem.
    let dir_to_clean = stage_guard.dir.clone();
    stage_guard.cleaned = true;
    let _ = tokio::task::spawn_blocking(move || remove_dir_tree_no_follow_retry(&dir_to_clean)).await;

    {
        let mut guard = run.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_iso();
        let mut any_cancelled = run.cancel_requested.load(Ordering::SeqCst);
        let mut any_failed = false;
        for t in &mut guard.targets {
            if !t.state.is_terminal() {
                t.state = if any_cancelled {
                    TargetState::Cancelled
                } else {
                    TargetState::Failed
                };
                t.finished_at = Some(now.clone());
            }
            match t.state {
                TargetState::Cancelled => any_cancelled = true,
                TargetState::Failed | TargetState::TimedOut => any_failed = true,
                _ => {}
            }
        }
        guard.active_jobs.clear();
        guard.state = if any_cancelled {
            RunState::Cancelled
        } else if any_failed {
            RunState::Failed
        } else {
            RunState::Completed
        };
        guard.finished_at = Some(now);
    }

    run.done_notify.notify_waiters();
    manager.prune_finished_runs();
}

async fn pump_redacted_stream<R>(
    mut reader: R,
    run: Arc<RunRecord>,
    profile_id: String,
    stream_name: &'static str,
    mut redactor: TokenRedactor,
) where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut raw_buf = vec![0u8; CHILD_READ_CHUNK_BYTES];
    let mut redacted_buf = Vec::with_capacity(CHILD_READ_CHUNK_BYTES);
    let mut splitter = StreamLineSplitter::new(MAX_LOG_LINE_BYTES);

    loop {
        match reader.read(&mut raw_buf).await {
            Ok(0) => break,
            Ok(n) => {
                redacted_buf.clear();
                redactor.push_chunk(&raw_buf[..n], &mut redacted_buf);
                splitter.push(&redacted_buf, |line| {
                    run.append_log(&profile_id, stream_name, &line);
                });
            }
            Err(_) => break,
        }
    }

    redacted_buf.clear();
    redactor.finish(&mut redacted_buf);
    if !redacted_buf.is_empty() {
        splitter.push(&redacted_buf, |line| {
            run.append_log(&profile_id, stream_name, &line);
        });
    }
    splitter.finish(|line| {
        run.append_log(&profile_id, stream_name, &line);
    });
}

fn build_pythonpath_value(sdk_dir: &Path) -> std::ffi::OsString {
    let mut paths = vec![sdk_dir.to_path_buf()];
    if let Some(existing) = std::env::var_os("PYTHONPATH") {
        for p in std::env::split_paths(&existing) {
            if !p.as_os_str().is_empty() {
                paths.push(p);
            }
        }
    }
    std::env::join_paths(paths).unwrap_or_else(|_| sdk_dir.as_os_str().to_os_string())
}

async fn execute_single_target(
    run: &Arc<RunRecord>,
    ctx: &RunExecContext,
    idx: usize,
    target: &TargetLaunchInfo,
) {
    let started_iso = now_iso();
    let started_mono = Instant::now();

    // Atomically claim target from Pending -> Running unless already cancelled.
    {
        let mut guard = run.inner.lock().unwrap_or_else(|e| e.into_inner());
        if run.cancel_requested.load(Ordering::SeqCst) || guard.targets[idx].state == TargetState::Cancelled {
            if guard.targets[idx].state == TargetState::Pending {
                guard.targets[idx].state = TargetState::Cancelled;
                guard.targets[idx].finished_at = Some(started_iso);
                guard.targets[idx].error = Some("Cancelled before start".into());
            }
            return;
        }
        guard.targets[idx].state = TargetState::Running;
        guard.targets[idx].started_at = Some(started_iso);
    }

    let cdp_http_url = format!("{}/cdp/{}", ctx.base_url, target.profile_id);
    let cdp_ws_url = format!("{}/cdp/{}", ctx.ws_base, target.profile_id);
    let safe_profile_name = sanitize_env_single_line(&target.profile_name);

    let mut cmd = Command::new(&ctx.runtime_exe.exec_path);
    // Secrets are NEVER passed as CLI arguments — only argsPrefix + staged script path.
    cmd.args(&ctx.runtime_exe.args_prefix)
        .arg(&ctx.script_file)
        .current_dir(&ctx.stage_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env("KAMELEO_BASE_URL", &ctx.base_url)
        .env("KAMELEO_API_TOKEN", &ctx.api_token)
        .env("KAMELEO_PROFILE_ID", &target.profile_id)
        .env("KAMELEO_PROFILE_NAME", &safe_profile_name)
        .env("KAMELEO_PROFILE_IDS", &ctx.all_profile_ids_csv)
        .env("KAMELEO_CDP_HTTP_URL", &cdp_http_url)
        .env("KAMELEO_CDP_WS_URL", &cdp_ws_url)
        .env("KAMELEO_PROTOCOL", &target.protocol)
        .env("KAMELEO_DEBUG_TRANSPORT", &target.debug_transport)
        .env("PYTHONIOENCODING", "utf-8")
        .env("PYTHONUTF8", "1")
        .env("PYTHONUNBUFFERED", "1");

    if let Some(ref exe) = ctx.engine_exe {
        cmd.env("KAMELEO_ENGINE_EXE", exe);
    }
    if let Some(ref sdk) = ctx.sdk_dir {
        cmd.env("KAMELEO_SDK_DIR", sdk);
        if ctx.language == "python" {
            cmd.env("PYTHONPATH", build_pythonpath_value(sdk));
        }
    }

    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let msg = ctx.redactor.redact_str(&format!("Failed to spawn runtime: {e}"));
            run.append_log(&target.profile_id, "system", &msg);
            let mut guard = run.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.targets[idx].state = TargetState::Failed;
            guard.targets[idx].finished_at = Some(now_iso());
            guard.targets[idx].duration_ms = Some(started_mono.elapsed().as_millis() as u64);
            guard.targets[idx].error = Some(msg);
            return;
        }
    };

    // Bind child process to its own per-target KillOnCloseJob immediately after spawn.
    let job = KillOnCloseJob::create().map(Arc::new);
    if let Some(ref j) = job {
        #[cfg(windows)]
        let assigned = child
            .raw_handle()
            .map(|h| j.assign_raw_handle(h as isize))
            .unwrap_or(false)
            || child.id().is_some_and(|pid| j.assign_pid(pid));
        #[cfg(not(windows))]
        let assigned = child.id().is_some_and(|pid| j.assign_pid(pid));
        if !assigned {
            tracing::warn!(
                run_id = %run.id,
                profile_id = %target.profile_id,
                "script_runner: could not assign child to KillOnCloseJob"
            );
        }
        let mut guard = run.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.active_jobs.insert(idx, j.clone());
    }

    // Spawn chunk-boundary-safe stdout/stderr log readers.
    let out_task = child.stdout.take().map(|stdout| {
        tokio::spawn(pump_redacted_stream(
            stdout,
            run.clone(),
            target.profile_id.clone(),
            "stdout",
            ctx.redactor.fresh_stream(),
        ))
    });
    let err_task = child.stderr.take().map(|stderr| {
        tokio::spawn(pump_redacted_stream(
            stderr,
            run.clone(),
            target.profile_id.clone(),
            "stderr",
            ctx.redactor.fresh_stream(),
        ))
    });

    enum Outcome {
        Exited(io::Result<std::process::ExitStatus>),
        TimedOut,
        Cancelled,
    }

    let timeout = Duration::from_secs(u64::from(run.timeout_secs));
    let cancel_fut = run.cancel_notify.notified();
    tokio::pin!(cancel_fut);
    let _ = cancel_fut.as_mut().enable();

    let outcome = if run.cancel_requested.load(Ordering::SeqCst) {
        Outcome::Cancelled
    } else {
        tokio::select! {
            biased;
            _ = &mut cancel_fut => Outcome::Cancelled,
            res = child.wait() => Outcome::Exited(res),
            _ = tokio::time::sleep(timeout) => Outcome::TimedOut,
        }
    };

    let (final_state, exit_code, error_msg, drain_budget) = match outcome {
        Outcome::Exited(Ok(status)) => {
            let code = status.code();
            if status.success() {
                (TargetState::Succeeded, code, None, Duration::from_secs(2))
            } else if run.cancel_requested.load(Ordering::SeqCst) {
                (
                    TargetState::Cancelled,
                    code,
                    Some("Cancelled by user".into()),
                    Duration::from_millis(300),
                )
            } else {
                let msg = match code {
                    Some(c) => format!("Process exited with code {c}"),
                    None => "Process terminated by signal".into(),
                };
                (TargetState::Failed, code, Some(msg), Duration::from_secs(2))
            }
        }
        Outcome::Exited(Err(e)) => {
            let msg = ctx.redactor.redact_str(&format!("Wait failed: {e}"));
            (TargetState::Failed, None, Some(msg), Duration::from_millis(300))
        }
        Outcome::TimedOut => {
            if let Some(ref j) = job {
                let _ = j.terminate(1);
            }
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
            let msg = format!(
                "Timed out after {}s; process tree terminated",
                run.timeout_secs
            );
            run.append_log(&target.profile_id, "system", &msg);
            (
                TargetState::TimedOut,
                None,
                Some(msg),
                Duration::from_millis(250),
            )
        }
        Outcome::Cancelled => {
            if let Some(ref j) = job {
                let _ = j.terminate(1);
            }
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
            let msg = "Cancelled; process tree terminated".to_string();
            run.append_log(&target.profile_id, "system", &msg);
            (
                TargetState::Cancelled,
                None,
                Some(msg),
                Duration::from_millis(250),
            )
        }
    };

    // Unregister and drop KillOnCloseJob so any stray descendant process is reaped.
    {
        let mut guard = run.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.active_jobs.remove(&idx);
    }
    if let Some(j) = job {
        let _ = j.terminate(1);
        drop(j);
    }

    // Drain stdout/stderr reader tasks (bounded so inherited handles never hang finalization).
    for task in [out_task, err_task].into_iter().flatten() {
        let abort_handle = task.abort_handle();
        if tokio::time::timeout(drain_budget, task).await.is_err() {
            abort_handle.abort();
        }
    }

    let mut guard = run.inner.lock().unwrap_or_else(|e| e.into_inner());
    guard.targets[idx].state = final_state;
    guard.targets[idx].exit_code = exit_code;
    guard.targets[idx].finished_at = Some(now_iso());
    guard.targets[idx].duration_ms = Some(started_mono.elapsed().as_millis() as u64);
    guard.targets[idx].error = error_msg;
}

// ---------------------------------------------------------------------------
// Strict Request Body Parsing & Response Helpers
// ---------------------------------------------------------------------------

fn err_json(status: StatusCode, code: &'static str, msg: impl Into<String>) -> Response {
    no_store((status, Json(json!({ "error": msg.into(), "code": code }))).into_response())
}

/// Fail-closed 403 returned on all `/api/scripts/*` routes when `!manager.is_enabled()`.
pub fn remote_disabled_response() -> Response {
    err_json(
        StatusCode::FORBIDDEN,
        "script_runner_disabled_remote",
        "Script runner is disabled on non-loopback bind (pass --allow-remote-scripts or set KAMELEO_ALLOW_REMOTE_SCRIPTS=1 to enable)",
    )
}

fn require_enabled(st: &AppState) -> Result<(), Response> {
    if st.scripts.is_enabled() {
        Ok(())
    } else {
        Err(remote_disabled_response())
    }
}

fn read_body_bytes(body: Result<Bytes, BytesRejection>) -> Result<Bytes, Response> {
    let bytes = match body {
        Ok(b) => b,
        Err(rej) => {
            if rej.status() == StatusCode::PAYLOAD_TOO_LARGE {
                return Err(err_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    "Request body exceeds 1 MiB limit",
                ));
            }
            return Err(err_json(
                rej.status(),
                "invalid_body",
                format!("Failed to read request body: {}", rej.body_text()),
            ));
        }
    };
    if bytes.len() > SCRIPT_ROUTE_MAX_BODY_BYTES {
        return Err(err_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "Request body exceeds 1 MiB limit",
        ));
    }
    Ok(bytes)
}

fn parse_json_object(raw: &[u8]) -> Result<Map<String, Value>, String> {
    let val: Value = serde_json::from_slice(raw).map_err(|e| {
        format!(
            "Invalid JSON body at line {} column {}",
            e.line(),
            e.column()
        )
    })?;
    match val {
        Value::Object(m) => Ok(m),
        _ => Err("Request body must be a JSON object".into()),
    }
}

fn parse_opt_u32_range(
    val: Value,
    field: &str,
    min: u32,
    max: u32,
    allow_null: bool,
) -> Result<Option<u32>, String> {
    match val {
        Value::Null if allow_null => Ok(None),
        v => {
            let n = v
                .as_u64()
                .and_then(|u| u32::try_from(u).ok())
                .ok_or_else(|| format!("{field} must be an integer between {min} and {max}"))?;
            if !(min..=max).contains(&n) {
                return Err(format!("{field} must be between {min} and {max}"));
            }
            Ok(Some(n))
        }
    }
}

fn parse_create_body(raw: &[u8]) -> Result<ScriptCreate, String> {
    let mut obj = parse_json_object(raw)?;
    let name = match obj.remove("name") {
        Some(Value::String(s)) => s,
        None | Some(Value::Null) => return Err("Missing required field 'name'".into()),
        Some(_) => return Err("'name' must be a string".into()),
    };
    let language = match obj.remove("language") {
        Some(Value::String(s)) => s,
        None | Some(Value::Null) => return Err("Missing required field 'language'".into()),
        Some(_) => return Err("'language' must be a string ('python' or 'node')".into()),
    };
    let description = match obj.remove("description") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s,
        Some(_) => return Err("'description' must be a string".into()),
    };
    let code = match obj.remove("code") {
        Some(Value::String(s)) => s,
        None | Some(Value::Null) => return Err("Missing required field 'code'".into()),
        Some(_) => return Err("'code' must be a string".into()),
    };
    let timeout_secs = match obj.remove("timeoutSecs") {
        None => None,
        Some(v) => parse_opt_u32_range(
            v,
            "timeoutSecs",
            SCRIPT_MIN_TIMEOUT_SECS,
            SCRIPT_MAX_TIMEOUT_SECS,
            true,
        )?,
    };
    let concurrency = match obj.remove("concurrency") {
        None => None,
        Some(v) => parse_opt_u32_range(
            v,
            "concurrency",
            SCRIPT_MIN_CONCURRENCY,
            SCRIPT_MAX_CONCURRENCY,
            true,
        )?,
    };
    if let Some(unknown) = obj.keys().next() {
        return Err(format!("Unknown field '{unknown}' in script body"));
    }
    Ok(ScriptCreate {
        name,
        language,
        description,
        code,
        timeout_secs,
        concurrency,
    })
}

fn parse_update_body(raw: &[u8]) -> Result<ScriptUpdate, String> {
    let mut obj = parse_json_object(raw)?;
    // Ignore read-only document metadata if the client sends back a full ScriptDoc.
    obj.remove("id");
    obj.remove("createdAt");
    obj.remove("updatedAt");

    let name = match obj.remove("name") {
        None => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err("'name' must be a string".into()),
    };
    let language = match obj.remove("language") {
        None => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err("'language' must be a string ('python' or 'node')".into()),
    };
    let description = match obj.remove("description") {
        None => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err("'description' must be a string".into()),
    };
    let code = match obj.remove("code") {
        None => None,
        Some(Value::String(s)) => Some(s),
        Some(_) => return Err("'code' must be a string".into()),
    };
    let timeout_secs = match obj.remove("timeoutSecs") {
        None => None,
        Some(v) => parse_opt_u32_range(
            v,
            "timeoutSecs",
            SCRIPT_MIN_TIMEOUT_SECS,
            SCRIPT_MAX_TIMEOUT_SECS,
            false,
        )?,
    };
    let concurrency = match obj.remove("concurrency") {
        None => None,
        Some(v) => parse_opt_u32_range(
            v,
            "concurrency",
            SCRIPT_MIN_CONCURRENCY,
            SCRIPT_MAX_CONCURRENCY,
            false,
        )?,
    };
    if let Some(unknown) = obj.keys().next() {
        return Err(format!("Unknown field '{unknown}' in script update body"));
    }
    Ok(ScriptUpdate {
        name,
        language,
        description,
        code,
        timeout_secs,
        concurrency,
    })
}

struct ParsedRunRequest {
    profile_ids: Vec<String>,
    concurrency: Option<u32>,
    timeout_secs: Option<u32>,
}

fn parse_run_body(raw: &[u8]) -> Result<ParsedRunRequest, String> {
    let mut obj = parse_json_object(raw)?;
    let arr = match obj.remove("profileIds") {
        Some(Value::Array(a)) => a,
        None | Some(Value::Null) => return Err("Missing required field 'profileIds'".into()),
        Some(_) => return Err("'profileIds' must be an array of profile ID strings".into()),
    };
    if arr.is_empty() || arr.len() > MAX_RUN_PROFILES {
        return Err(format!(
            "'profileIds' must contain between 1 and {MAX_RUN_PROFILES} profile IDs"
        ));
    }
    let mut seen = HashSet::with_capacity(arr.len());
    let mut profile_ids = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(raw_pid) = item.as_str() else {
            return Err("Every entry in 'profileIds' must be a string".into());
        };
        let Some(canon) = canonical_profile_id(raw_pid) else {
            return Err("Invalid profile ID in 'profileIds'".into());
        };
        if seen.insert(canon.clone()) {
            profile_ids.push(canon);
        }
    }
    let concurrency = match obj.remove("concurrency") {
        None => None,
        Some(v) => parse_opt_u32_range(
            v,
            "concurrency",
            SCRIPT_MIN_CONCURRENCY,
            SCRIPT_MAX_CONCURRENCY,
            true,
        )?,
    };
    let timeout_secs = match obj.remove("timeoutSecs") {
        None => None,
        Some(v) => parse_opt_u32_range(
            v,
            "timeoutSecs",
            SCRIPT_MIN_TIMEOUT_SECS,
            SCRIPT_MAX_TIMEOUT_SECS,
            true,
        )?,
    };
    if let Some(unknown) = obj.keys().next() {
        return Err(format!("Unknown field '{unknown}' in run request body"));
    }
    Ok(ParsedRunRequest {
        profile_ids,
        concurrency,
        timeout_secs,
    })
}

fn store_err_into_response(err: ScriptStoreError) -> Response {
    match err {
        ScriptStoreError::InvalidId(msg) => err_json(StatusCode::BAD_REQUEST, "script_invalid_id", msg),
        ScriptStoreError::Invalid(msg) => err_json(StatusCode::BAD_REQUEST, "script_invalid", msg),
        ScriptStoreError::CodeTooLarge { limit } => err_json(
            StatusCode::BAD_REQUEST,
            "script_code_too_large",
            format!("Script code exceeds {} KiB limit", limit / 1024),
        ),
        ScriptStoreError::LimitReached { limit } => err_json(
            StatusCode::BAD_REQUEST,
            "scripts_limit_reached",
            format!("Stored script limit reached (maximum {limit} scripts)"),
        ),
        ScriptStoreError::Io(detail) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "script_store_io",
            format!("Script store error: {detail}"),
        ),
    }
}

// ---------------------------------------------------------------------------
// Axum Router & Route Handlers (`stage2_spec.md` §5.2)
// ---------------------------------------------------------------------------

/// Routes merged into the main router by `build_router` (before the outer security layer).
pub(crate) fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/scripts/runtimes", get(handle_get_runtimes))
        .route("/api/scripts/templates", get(handle_get_templates))
        .route("/api/scripts/runs", get(handle_list_runs))
        .route("/api/scripts/runs/{runId}", get(handle_get_run))
        .route("/api/scripts/runs/{runId}/stop", post(handle_stop_run))
        .route(
            "/api/scripts",
            get(handle_list_scripts).post(handle_create_script),
        )
        .route(
            "/api/scripts/{id}",
            get(handle_get_script)
                .put(handle_update_script)
                .delete(handle_delete_script),
        )
        .route("/api/scripts/{id}/run", post(handle_run_script))
        .layer(DefaultBodyLimit::max(SCRIPT_ROUTE_MAX_BODY_BYTES))
        .layer(axum::middleware::map_response(|resp: Response| async move {
            no_store(resp)
        }))
}

async fn handle_get_runtimes(State(st): State<Arc<AppState>>) -> Response {
    if let Err(resp) = require_enabled(&st) {
        return resp;
    }
    let cfg = st.config.clone();
    let startup_exe = st.updater.startup_exe_path.clone();
    let enabled = st.scripts.is_enabled();
    match tokio::task::spawn_blocking(move || {
        let py = detect_python_blocking();
        let node = detect_node_blocking();
        let sdk_dir = resolve_sdk_dir(&cfg, &startup_exe);
        let engine_exe = resolve_engine_exe(&cfg, &startup_exe);
        RuntimesResponse {
            enabled,
            python: match py {
                Some(r) => PythonRuntimeInfo {
                    available: true,
                    command: Some(r.command_label),
                    args_prefix: r.args_prefix,
                    version: Some(r.version),
                    path: Some(r.exec_path.to_string_lossy().into_owned()),
                },
                None => PythonRuntimeInfo {
                    available: false,
                    command: None,
                    args_prefix: Vec::new(),
                    version: None,
                    path: None,
                },
            },
            node: match node {
                Some(r) => NodeRuntimeInfo {
                    available: true,
                    command: Some(r.command_label),
                    version: Some(r.version),
                    path: Some(r.exec_path.to_string_lossy().into_owned()),
                },
                None => NodeRuntimeInfo {
                    available: false,
                    command: None,
                    version: None,
                    path: None,
                },
            },
            sdk_available: sdk_dir.is_some(),
            sdk_dir: sdk_dir.map(|p| p.to_string_lossy().into_owned()),
            engine_exe: engine_exe.map(|p| p.to_string_lossy().into_owned()),
        }
    })
    .await
    {
        Ok(payload) => no_store(Json(payload).into_response()),
        Err(e) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "runtime_probe_failed",
            format!("Runtime detection failed: {e}"),
        ),
    }
}

async fn handle_get_templates(State(st): State<Arc<AppState>>) -> Response {
    if let Err(resp) = require_enabled(&st) {
        return resp;
    }
    no_store(Json(json!({ "templates": builtin_templates() })).into_response())
}

async fn handle_list_scripts(State(st): State<Arc<AppState>>) -> Response {
    if let Err(resp) = require_enabled(&st) {
        return resp;
    }
    let store = st.store.clone();
    match tokio::task::spawn_blocking(move || store.list_scripts()).await {
        Ok(Ok(scripts)) => no_store(Json(json!({ "scripts": scripts })).into_response()),
        Ok(Err(e)) => store_err_into_response(e),
        Err(e) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "script_store_io",
            format!("Script task failed: {e}"),
        ),
    }
}

async fn handle_create_script(
    State(st): State<Arc<AppState>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    if let Err(resp) = require_enabled(&st) {
        return resp;
    }
    let raw = match read_body_bytes(body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let create = match parse_create_body(&raw) {
        Ok(c) => c,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "script_invalid", msg),
    };
    drop(raw);

    let store = st.store.clone();
    match tokio::task::spawn_blocking(move || store.create_script(create)).await {
        Ok(Ok(doc)) => no_store((StatusCode::CREATED, Json(doc)).into_response()),
        Ok(Err(e)) => store_err_into_response(e),
        Err(e) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "script_store_io",
            format!("Script task failed: {e}"),
        ),
    }
}

async fn handle_get_script(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(resp) = require_enabled(&st) {
        return resp;
    }
    if !is_valid_script_id(&id) {
        return err_json(
            StatusCode::BAD_REQUEST,
            "script_invalid_id",
            "Invalid script ID: must be a canonical lowercase UUID v4",
        );
    }
    let store = st.store.clone();
    match tokio::task::spawn_blocking(move || store.get_script(&id)).await {
        Ok(Ok(Some(doc))) => no_store(Json(doc).into_response()),
        Ok(Ok(None)) => err_json(StatusCode::NOT_FOUND, "script_not_found", "Script not found"),
        Ok(Err(e)) => store_err_into_response(e),
        Err(e) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "script_store_io",
            format!("Script task failed: {e}"),
        ),
    }
}

async fn handle_update_script(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    if let Err(resp) = require_enabled(&st) {
        return resp;
    }
    if !is_valid_script_id(&id) {
        return err_json(
            StatusCode::BAD_REQUEST,
            "script_invalid_id",
            "Invalid script ID: must be a canonical lowercase UUID v4",
        );
    }
    let raw = match read_body_bytes(body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let patch = match parse_update_body(&raw) {
        Ok(p) => p,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "script_invalid", msg),
    };
    drop(raw);

    let store = st.store.clone();
    match tokio::task::spawn_blocking(move || store.update_script(&id, patch)).await {
        Ok(Ok(Some(doc))) => no_store(Json(doc).into_response()),
        Ok(Ok(None)) => err_json(StatusCode::NOT_FOUND, "script_not_found", "Script not found"),
        Ok(Err(e)) => store_err_into_response(e),
        Err(e) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "script_store_io",
            format!("Script task failed: {e}"),
        ),
    }
}

async fn handle_delete_script(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(resp) = require_enabled(&st) {
        return resp;
    }
    if !is_valid_script_id(&id) {
        return err_json(
            StatusCode::BAD_REQUEST,
            "script_invalid_id",
            "Invalid script ID: must be a canonical lowercase UUID v4",
        );
    }
    let store = st.store.clone();
    let id_ret = id.clone();
    match tokio::task::spawn_blocking(move || store.delete_script(&id)).await {
        Ok(Ok(true)) => no_store(Json(json!({ "deleted": true, "id": id_ret })).into_response()),
        Ok(Ok(false)) => err_json(StatusCode::NOT_FOUND, "script_not_found", "Script not found"),
        Ok(Err(e)) => store_err_into_response(e),
        Err(e) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "script_store_io",
            format!("Script task failed: {e}"),
        ),
    }
}

async fn handle_run_script(
    State(st): State<Arc<AppState>>,
    AxumPath(id): AxumPath<String>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    if let Err(resp) = require_enabled(&st) {
        return resp;
    }
    if !is_valid_script_id(&id) {
        return err_json(
            StatusCode::BAD_REQUEST,
            "script_invalid_id",
            "Invalid script ID: must be a canonical lowercase UUID v4",
        );
    }
    let raw = match read_body_bytes(body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req = match parse_run_body(&raw) {
        Ok(r) => r,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "invalid_run_request", msg),
    };
    drop(raw);

    // Fetch script + validate all referenced profiles exist in SQLite.
    let store = st.store.clone();
    let script_id_c = id.clone();
    let pids_c = req.profile_ids.clone();
    let loaded: Result<(Option<ScriptDoc>, Vec<(String, Option<String>)>), ScriptStoreError> =
        match tokio::task::spawn_blocking(move || {
            let script = store.get_script(&script_id_c)?;
            let mut profiles = Vec::with_capacity(pids_c.len());
            if script.is_some() {
                for pid in pids_c {
                    let prof = store
                        .get_profile(&pid)
                        .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
                    let name = prof.map(|v| {
                        v.get("name")
                            .and_then(Value::as_str)
                            .unwrap_or(&pid)
                            .to_string()
                    });
                    profiles.push((pid, name));
                }
            }
            Ok((script, profiles))
        })
        .await
        {
            Ok(res) => res,
            Err(e) => {
                return err_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "script_store_io",
                    format!("Script lookup task failed: {e}"),
                );
            }
        };

    let (script_opt, profile_names) = match loaded {
        Ok(pair) => pair,
        Err(e) => return store_err_into_response(e),
    };
    let Some(script) = script_opt else {
        return err_json(StatusCode::NOT_FOUND, "script_not_found", "Script not found");
    };

    // Verify every target profile exists and is currently running with a verified endpoint owner.
    let mut launch_targets = Vec::with_capacity(profile_names.len());
    for (pid, name_opt) in profile_names {
        let Some(profile_name) = name_opt else {
            return err_json(
                StatusCode::NOT_FOUND,
                "profile_not_found",
                format!("Profile not found: {pid}"),
            );
        };
        let Some(snap) = st.runtime.get_running_snapshot(&pid) else {
            return err_json(
                StatusCode::CONFLICT,
                "profile_not_running",
                format!("Profile is not running: {pid}"),
            );
        };
        if let Err(e) = st.runtime.verify_endpoint_owner(&snap) {
            return err_json(
                StatusCode::CONFLICT,
                "profile_not_running",
                format!("Profile endpoint unavailable for {pid}: {e}"),
            );
        }
        let debug_transport = if snap.debug_transport.is_empty() {
            if snap.cdp_port == 0 {
                "pipe".to_string()
            } else {
                "port".to_string()
            }
        } else {
            snap.debug_transport.clone()
        };
        launch_targets.push(TargetLaunchInfo {
            profile_id: pid,
            profile_name,
            protocol: snap.automation_protocol,
            debug_transport,
        });
    }

    // Fast-fail before spawning a runtime detection subprocess if already at capacity.
    if st.scripts.active_run_count() >= MAX_ACTIVE_RUNS {
        return err_json(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_runs",
            format!("Maximum concurrent active runs ({MAX_ACTIVE_RUNS}) reached"),
        );
    }

    let lang = script.language.clone();
    let cfg_c = st.config.clone();
    let startup_exe = st.updater.startup_exe_path.clone();
    let probe = tokio::task::spawn_blocking(move || {
        let exe = match lang.as_str() {
            "python" => detect_python_blocking(),
            "node" => detect_node_blocking(),
            _ => None,
        };
        let sdk_dir = resolve_sdk_dir(&cfg_c, &startup_exe);
        let engine_exe = resolve_engine_exe(&cfg_c, &startup_exe);
        (exe, sdk_dir, engine_exe)
    })
    .await;

    let (exe_opt, sdk_dir, engine_exe) = match probe {
        Ok(tuple) => tuple,
        Err(e) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "runtime_probe_failed",
                format!("Runtime detection failed: {e}"),
            );
        }
    };
    let Some(runtime_exe) = exe_opt else {
        return err_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            "runtime_unavailable",
            format!(
                "Required runtime '{}' was not found on this machine",
                script.language
            ),
        );
    };

    let run_id = Uuid::new_v4().hyphenated().to_string();
    let concurrency = req.concurrency.unwrap_or(script.concurrency);
    let timeout_secs = req.timeout_secs.unwrap_or(script.timeout_secs);

    let data_dir = st.config.data_dir.clone();
    let run_id_stage = run_id.clone();
    let lang_stage = script.language.clone();
    let code_stage = script.code.clone();
    let stage_guard = match tokio::task::spawn_blocking(move || {
        ScriptStageDir::create(&data_dir, &run_id_stage, &lang_stage, &code_stage)
    })
    .await
    {
        Ok(Ok(g)) => g,
        Ok(Err(e)) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "script_staging_failed",
                format!("Failed to stage script temp directory: {e}"),
            );
        }
        Err(e) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "script_staging_failed",
                format!("Staging task failed: {e}"),
            );
        }
    };

    let target_records: Vec<TargetRecord> = launch_targets
        .iter()
        .map(|t| TargetRecord {
            profile_id: t.profile_id.clone(),
            profile_name: t.profile_name.clone(),
            protocol: t.protocol.clone(),
            debug_transport: t.debug_transport.clone(),
            state: TargetState::Pending,
            exit_code: None,
            started_at: None,
            finished_at: None,
            duration_ms: None,
            error: None,
        })
        .collect();

    let run = Arc::new(RunRecord {
        id: run_id,
        script_id: script.id,
        script_name: script.name,
        language: script.language.clone(),
        concurrency,
        timeout_secs,
        started_at: now_iso(),
        cancel_requested: AtomicBool::new(false),
        cancel_notify: Notify::new(),
        done_notify: Notify::new(),
        inner: StdMutex::new(RunInner {
            state: RunState::Running,
            finished_at: None,
            targets: target_records,
            logs: RunLogBuffer::new(MAX_TARGET_LOG_BYTES, MAX_RUN_LOG_BYTES, MAX_LOG_LINE_BYTES),
            active_jobs: HashMap::new(),
        }),
    });

    // Atomically enforce max 8 active runs under lock (drop staging dir off async worker if full).
    if !st.scripts.insert_active_run(run.clone()) {
        let _ = tokio::task::spawn_blocking(move || drop(stage_guard)).await;
        return err_json(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_runs",
            format!("Maximum concurrent active runs ({MAX_ACTIVE_RUNS}) reached"),
        );
    }

    let summary = run.summary();
    let gw_host = local_gateway_host(&st.config.host);
    let base_url = format!("http://{gw_host}:{}", st.config.port);
    let ws_base = format!("ws://{gw_host}:{}", st.config.port);
    let all_profile_ids_csv = launch_targets
        .iter()
        .map(|t| t.profile_id.as_str())
        .collect::<Vec<_>>()
        .join(",");

    let ctx = Arc::new(RunExecContext {
        runtime_exe,
        language: script.language,
        stage_dir: stage_guard.dir.clone(),
        script_file: stage_guard.script_file.clone(),
        base_url,
        ws_base,
        redactor: TokenRedactor::new(&st.api_token),
        api_token: st.api_token.clone(),
        all_profile_ids_csv,
        engine_exe,
        sdk_dir,
    });

    tokio::spawn(run_orchestrator(
        st.scripts.clone(),
        run,
        ctx,
        Arc::new(launch_targets),
        stage_guard,
    ));

    no_store((StatusCode::CREATED, Json(summary)).into_response())
}

async fn handle_list_runs(State(st): State<Arc<AppState>>) -> Response {
    if let Err(resp) = require_enabled(&st) {
        return resp;
    }
    let runs = st.scripts.list_runs();
    no_store(Json(json!({ "runs": runs })).into_response())
}

#[derive(Deserialize, Default)]
struct RunLogsQuery {
    since: Option<String>,
    #[serde(rename = "profileId")]
    profile_id: Option<String>,
    limit: Option<String>,
}

async fn handle_get_run(
    State(st): State<Arc<AppState>>,
    AxumPath(run_id): AxumPath<String>,
    query: Result<Query<RunLogsQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    if let Err(resp) = require_enabled(&st) {
        return resp;
    }
    if !is_valid_run_id(&run_id) {
        return err_json(
            StatusCode::BAD_REQUEST,
            "invalid_run_id",
            "Invalid runId: must be a canonical lowercase UUID v4",
        );
    }
    let Query(q) = match query {
        Ok(parsed) => parsed,
        Err(_) => {
            return err_json(
                StatusCode::BAD_REQUEST,
                "invalid_query",
                "Invalid query parameters",
            );
        }
    };
    let since: u64 = match q.since.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => 0,
        Some(s) => match s.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                return err_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_query",
                    "'since' must be a non-negative integer",
                );
            }
        },
    };
    let limit: usize = match q.limit.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => DEFAULT_LOG_LIMIT,
        Some(s) => match s.parse::<usize>() {
            Ok(v) => v.clamp(1, MAX_LOG_LIMIT),
            Err(_) => {
                return err_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_query",
                    "'limit' must be a positive integer",
                );
            }
        },
    };
    let profile_filter: Option<String> = match q
        .profile_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match canonical_profile_id(raw) {
            Some(canon) => Some(canon),
            None => {
                return err_json(
                    StatusCode::BAD_REQUEST,
                    "invalid_query",
                    "Invalid 'profileId' filter",
                );
            }
        },
    };

    let Some(run) = st.scripts.get_run(&run_id) else {
        return err_json(StatusCode::NOT_FOUND, "run_not_found", "Script run not found");
    };

    let summary = run.summary();
    let (logs, next_seq, truncated) = {
        let guard = run.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.logs.query(since, profile_filter.as_deref(), limit)
    };

    no_store(
        Json(json!({
            "run": summary,
            "logs": logs,
            "nextSeq": next_seq,
            "truncated": truncated,
        }))
        .into_response(),
    )
}

async fn handle_stop_run(
    State(st): State<Arc<AppState>>,
    AxumPath(run_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = require_enabled(&st) {
        return resp;
    }
    if !is_valid_run_id(&run_id) {
        return err_json(
            StatusCode::BAD_REQUEST,
            "invalid_run_id",
            "Invalid runId: must be a canonical lowercase UUID v4",
        );
    }
    let Some(run) = st.scripts.get_run(&run_id) else {
        return err_json(StatusCode::NOT_FOUND, "run_not_found", "Script run not found");
    };

    if !run.is_finished() {
        run.request_cancel("Cancelled by user");
        run.wait_finished(STOP_WAIT_TIMEOUT).await;
    }
    no_store(Json(json!({ "stopped": true, "run": run.summary() })).into_response())
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_redactor_scrubs_raw_and_percent_encoded_across_arbitrary_splits() {
        let token = "sec+ret/tok=123&a b%9";
        let upper_enc = String::from_utf8(percent_encode_rfc3986(token.as_bytes(), true, false)).unwrap();
        let lower_enc = String::from_utf8(percent_encode_rfc3986(token.as_bytes(), false, false)).unwrap();
        let plus_enc = String::from_utf8(percent_encode_rfc3986(token.as_bytes(), true, true)).unwrap();

        let payload = format!(
            "head raw={token} mid upper={upper_enc} lower={lower_enc} plus={plus_enc} tail"
        );
        let expected =
            "head raw=[REDACTED_TOKEN] mid upper=[REDACTED_TOKEN] lower=[REDACTED_TOKEN] plus=[REDACTED_TOKEN] tail";

        // Verify every fixed chunk size from 1 byte (worst case) to full length.
        for chunk_size in [1usize, 2, 3, 5, 7, 13, 21, 64, payload.len()] {
            let mut r = TokenRedactor::new(token);
            let mut out = Vec::new();
            for chunk in payload.as_bytes().chunks(chunk_size) {
                r.push_chunk(chunk, &mut out);
            }
            r.finish(&mut out);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                expected,
                "failed for chunk_size={chunk_size}"
            );
        }

        // Verify two-chunk split right in the middle of raw and encoded token.
        for split in 0..=token.len() {
            let mut r = TokenRedactor::new(token);
            let mut out = Vec::new();
            r.push_chunk(b"prefix:", &mut out);
            r.push_chunk(&token.as_bytes()[..split], &mut out);
            r.push_chunk(&token.as_bytes()[split..], &mut out);
            r.push_chunk(b":suffix", &mut out);
            r.finish(&mut out);
            let text = String::from_utf8(out).unwrap();
            assert_eq!(text, "prefix:[REDACTED_TOKEN]:suffix", "split={split}");
            assert!(!text.contains(token));
        }

        // Verify partial prefix at EOF is flushed cleanly without data loss.
        let mut r = TokenRedactor::new("ABCDEF_SECRET");
        let mut out = Vec::new();
        r.push_chunk(b"hello ABC", &mut out);
        assert_eq!(out, b"hello ");
        r.finish(&mut out);
        assert_eq!(out, b"hello ABC");

        // Verify overlapping self-prefix across boundary (`ABAB` + `ABC` for needle `ABABC`).
        let mut r = TokenRedactor::new("ABABC");
        let mut out = Vec::new();
        r.push_chunk(b"ABAB", &mut out);
        r.push_chunk(b"ABC!", &mut out);
        r.finish(&mut out);
        assert_eq!(String::from_utf8(out).unwrap(), "AB[REDACTED_TOKEN]!");

        // Verify ordinary lines without matching prefix stream immediately (zero holdback delay).
        let mut r = TokenRedactor::new("TOPSECRET999");
        let mut out = Vec::new();
        r.push_chunk(b"normal log line\n", &mut out);
        assert_eq!(out, b"normal log line\n");

        // Verify custom Debug never leaks secret needle bytes.
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("TOPSECRET999"));
        assert!(dbg.contains("needle_count"));
    }

    #[test]
    fn token_redactor_handles_empty_token_and_long_newline_free_blob() {
        let mut noop = TokenRedactor::new("");
        let mut out = Vec::new();
        noop.push_chunk(b"unchanged", &mut out);
        noop.finish(&mut out);
        assert_eq!(out, b"unchanged");

        // Token crossing a 16 KiB segment boundary must be scrubbed BEFORE line splitting.
        let tok = "deadbeef0123456789abcdef01234567";
        let mut blob = "a".repeat(MAX_LOG_LINE_BYTES - 5);
        blob.push_str(tok);
        blob.push_str("zzzz");

        let mut r = TokenRedactor::new(tok);
        let mut redacted = Vec::new();
        for c in blob.as_bytes().chunks(4096) {
            r.push_chunk(c, &mut redacted);
        }
        r.finish(&mut redacted);

        let mut lines = Vec::new();
        let mut splitter = StreamLineSplitter::new(MAX_LOG_LINE_BYTES);
        splitter.push(&redacted, |l| lines.push(l));
        splitter.finish(|l| lines.push(l));

        let joined = lines.concat();
        assert!(!joined.contains(tok));
        assert!(joined.contains(REDACTED_TOKEN_PLACEHOLDER));
        assert!(lines.iter().all(|l| l.len() <= MAX_LOG_LINE_BYTES));
    }

    #[test]
    fn stream_line_splitter_preserves_multibyte_utf8_and_strips_crlf() {
        let mut splitter = StreamLineSplitter::new(10);
        let mut out = Vec::new();
        // Each Chinese char is 3 UTF-8 bytes (`中` = E4 B8 AD); 4 chars = 12 bytes > 10.
        let text = "中文测试\r\n第二行";
        for b in text.as_bytes().chunks(2) {
            splitter.push(b, |l| out.push(l));
        }
        splitter.finish(|l| out.push(l));
        assert_eq!(out, vec!["中文测", "试", "第二行"]);
    }

    #[test]
    fn ring_buffer_caps_per_target_per_run_and_since_cursor() {
        // Small bounds to verify exact eviction arithmetic.
        let mut buf = RunLogBuffer::new(20, 32, 16);
        // Empty buffer
        let (logs, next_seq, trunc) = buf.query(0, None, 500);
        assert!(logs.is_empty());
        assert_eq!(next_seq, 0);
        assert!(!trunc);

        // Push 4 lines of 8 bytes each for p1 (total 32 > 20 -> keeps latest 2 = 16 bytes, seq 3 & 4).
        for i in 1..=4 {
            buf.push("p1", "stdout", &format!("p1-ln00{i}"));
        }
        let (p1_bytes, p1_trunc) = buf.target_stats("p1");
        assert_eq!(p1_bytes, 16);
        assert!(p1_trunc);

        // oldest_retained_seq = 3, highest_evicted_seq = 2
        let (l0, n0, t0) = buf.query(0, None, 500);
        assert_eq!(l0.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![3, 4]);
        assert_eq!(n0, 4);
        assert!(t0, "since=0 < 3-1 must report truncated");

        let (l1, _, t1) = buf.query(1, None, 500);
        assert_eq!(l1.len(), 2);
        assert!(t1, "since=1 < 3-1 must report truncated");

        let (l2, n2, t2) = buf.query(2, None, 500);
        assert_eq!(l2.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![3, 4]);
        assert_eq!(n2, 4);
        assert!(!t2, "since=2 == 3-1 has not missed any entry");

        // Limit pagination never skips entries.
        let (lp, np, _) = buf.query(2, None, 1);
        assert_eq!(lp.len(), 1);
        assert_eq!(lp[0].seq, 3);
        assert_eq!(np, 3);

        // Now push 3 lines of 8 bytes for p2 (24 > 20 per target -> keeps 2 = 16; combined 16+16 = 32 <= 32).
        buf.push("p2", "stderr", "p2-ln005");
        buf.push("p2", "stderr", "p2-ln006");
        let (p2_only, p2_next, p2_t) = buf.query(0, Some("p2"), 500);
        assert_eq!(p2_only.len(), 2);
        assert!(!p2_t);
        assert_eq!(p2_next, 6);

        // Push 1 line for p3 (8 bytes): total 40 > 32 run cap -> pops oldest (p1 seq 3).
        buf.push("p3", "stdout", "p3-ln007");
        assert!(buf.total_bytes <= 32);
        let (all, _, trunc_all) = buf.query(2, None, 500);
        assert!(trunc_all);
        assert_eq!(all.first().unwrap().seq, 4);
    }

    #[test]
    fn builtin_templates_are_complete_unique_and_secret_free() {
        let tpls = builtin_templates();
        assert_eq!(tpls.len(), 5);
        let expected_ids = [
            "batch-title",
            "stealth-isolated-world",
            "human-bezier-input",
            "patchright-connect",
            "junglefox-pw-bridge",
        ];
        let got_ids: Vec<&str> = tpls.iter().map(|t| t.id).collect();
        assert_eq!(got_ids, expected_ids);
        for t in &tpls {
            assert_eq!(t.language, "python");
            assert!(!t.name.is_empty());
            assert!(!t.description.is_empty());
            assert!(!t.code.is_empty());
            assert!((SCRIPT_MIN_TIMEOUT_SECS..=SCRIPT_MAX_TIMEOUT_SECS).contains(&t.timeout_secs));
            assert!((SCRIPT_MIN_CONCURRENCY..=SCRIPT_MAX_CONCURRENCY).contains(&t.concurrency));
            assert!(!t.tags.is_empty());
            assert!(!t.code.contains("?token="));
            assert!(!t.code.contains("print(token"));
        }
    }

    #[test]
    fn windows_apps_stub_filter_catches_store_aliases_and_messages() {
        assert!(is_windows_apps_stub_path(Path::new(
            r"C:\Users\Alice\AppData\Local\Microsoft\WindowsApps\python.exe"
        )));
        assert!(is_windows_apps_stub_path(Path::new(
            "C:/Users/Alice/AppData/Local/Microsoft/WindowsApps/python3.exe"
        )));
        assert!(!is_windows_apps_stub_path(Path::new(
            r"C:\Python312\python.exe"
        )));
        assert!(!is_windows_apps_stub_path(Path::new(
            r"C:\Users\Alice\AppData\Local\Programs\Python\Python312\python.exe"
        )));
        assert!(is_windows_store_python_stub_output(
            "Python was not found; run without arguments to install from the Microsoft Store"
        ));
        assert!(!is_windows_store_python_stub_output("Python 3.12.4"));
        assert!(is_valid_python_version_line("Python 3.12.4"));
        assert!(!is_valid_python_version_line("not python"));
        assert!(is_valid_node_version_line("v20.11.1"));
        assert!(!is_valid_node_version_line("node error"));
    }

    #[tokio::test]
    async fn remote_disabled_response_is_403_no_store_with_exact_code() {
        let resp = remote_disabled_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let body = axum::body::to_bytes(resp.into_body(), 8192).await.unwrap();
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["code"], "script_runner_disabled_remote");
        assert!(v["error"].as_str().is_some_and(|s| !s.is_empty()));
    }

    #[test]
    fn request_body_parsers_validate_strictly() {
        assert!(parse_create_body(b"[]").is_err());
        assert!(parse_create_body(b"{}").is_err());
        assert!(parse_create_body(br#"{"name":"a","language":"python","code":"","extra":1}"#).is_err());
        assert!(parse_create_body(br#"{"name":"a","language":"python","code":"","timeoutSecs":0}"#).is_err());
        assert!(parse_create_body(br#"{"name":"a","language":"python","code":"","concurrency":17}"#).is_err());

        let c = parse_create_body(
            br#"{"name":"t","language":"python","description":null,"code":"pass","timeoutSecs":null}"#,
        )
        .unwrap();
        assert_eq!(c.name, "t");
        assert_eq!(c.description, "");
        assert_eq!(c.timeout_secs, None);

        // Full ScriptDoc sent back to PUT is accepted (read-only metadata ignored).
        let u = parse_update_body(
            br#"{"id":"x","createdAt":"2026-01-01T00:00:00Z","updatedAt":"2026-01-01T00:00:00Z","name":"renamed","timeoutSecs":60}"#,
        )
        .unwrap();
        assert_eq!(u.name.as_deref(), Some("renamed"));
        assert_eq!(u.timeout_secs, Some(60));
        assert!(parse_update_body(br#"{"timeoutSecs":null}"#).is_err());
        assert!(parse_update_body(br#"{"unknown":1}"#).is_err());

        // Run body parsing, deduplication & 64-profile cap.
        assert!(parse_run_body(br#"{"profileIds":[]}"#).is_err());
        assert!(parse_run_body(br#"{"profileIds":["bad!id"]}"#).is_err());
        let too_many: Vec<String> = (0..65).map(|i| format!("p{i}")).collect();
        let raw_many = serde_json::to_vec(&json!({ "profileIds": too_many })).unwrap();
        assert!(parse_run_body(&raw_many).is_err());

        let r = parse_run_body(br#"{"profileIds":["ProfA","profa","prof-b"],"concurrency":2,"timeoutSecs":30}"#)
            .unwrap();
        assert_eq!(r.profile_ids, vec!["profa", "prof-b"]);
        assert_eq!(r.concurrency, Some(2));
        assert_eq!(r.timeout_secs, Some(30));
    }

    #[test]
    fn stage_dir_and_stale_cleanup_work_and_do_not_follow_junctions() {
        let root = std::env::temp_dir()
            .join(format!("km_script_stage_test_{}", Uuid::new_v4().simple()));
        let data_dir = root.join("data");
        let outside = root.join("outside_secret");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let secret_file = outside.join("keep.txt");
        fs::write(&secret_file, "must survive").unwrap();

        let run_id = Uuid::new_v4().hyphenated().to_string();
        let staged_path = {
            let g = ScriptStageDir::create(&data_dir, &run_id, "python", "print('ok')").unwrap();
            assert!(g.script_file.is_file());
            g.dir.clone()
        };
        assert!(!staged_path.exists(), "RAII drop must remove staging dir");

        // Create an orphaned stale dir to verify startup cleanup.
        let orphan = data_dir
            .join(SCRIPT_TMP_DIR_NAME)
            .join(Uuid::new_v4().hyphenated().to_string());
        fs::create_dir_all(orphan.join("sub")).unwrap();
        fs::write(orphan.join("sub").join("a.txt"), "stale").unwrap();

        // On Windows, create an NTFS directory junction inside `.script_tmp` pointing to `outside`.
        #[cfg(windows)]
        let junction_path = {
            use std::os::windows::process::CommandExt;
            let jp = data_dir.join(SCRIPT_TMP_DIR_NAME).join("evil_junction");
            let _ = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&jp)
                .arg(&outside)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            jp
        };

        let removed = cleanup_stale_script_tmp(&data_dir);
        assert_eq!(removed, 1);
        assert!(!orphan.exists());
        assert_eq!(fs::read_to_string(&secret_file).unwrap(), "must survive");

        #[cfg(windows)]
        {
            if fs::symlink_metadata(&junction_path).is_ok() {
                let _ = fs::remove_dir(&junction_path);
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn manager_flags_debug_and_retention_pruning() {
        let mgr = ScriptRunnerManager::new(false);
        assert!(!mgr.is_enabled());
        let dbg = format!("{mgr:?}");
        assert!(dbg.contains("enabled: false"));
        assert!(dbg.contains("active_runs: 0"));

        let mgr_on = ScriptRunnerManager::new(true);
        assert!(mgr_on.is_enabled());
        // Insert 55 finished runs and verify pruning retains exactly MAX_RETAINED_FINISHED_RUNS (50) newest.
        for i in 0..55usize {
            let run = Arc::new(RunRecord {
                id: Uuid::new_v4().hyphenated().to_string(),
                script_id: Uuid::new_v4().hyphenated().to_string(),
                script_name: format!("s-{i}"),
                language: "python".into(),
                concurrency: 1,
                timeout_secs: 60,
                started_at: now_iso(),
                cancel_requested: AtomicBool::new(false),
                cancel_notify: Notify::new(),
                done_notify: Notify::new(),
                inner: StdMutex::new(RunInner {
                    state: RunState::Completed,
                    finished_at: Some(now_iso()),
                    targets: Vec::new(),
                    logs: RunLogBuffer::new(1024, 4096, 256),
                    active_jobs: HashMap::new(),
                }),
            });
            assert!(mgr_on.insert_active_run(run));
            mgr_on.prune_finished_runs();
        }
        let listed = mgr_on.list_runs();
        assert_eq!(listed.len(), MAX_RETAINED_FINISHED_RUNS);
        assert_eq!(listed[0].script_name, "s-54");
        assert_eq!(listed[MAX_RETAINED_FINISHED_RUNS - 1].script_name, "s-5");
    }

    #[test]
    fn resolve_enabled_respects_loopback_and_flag() {
        assert!(resolve_script_runner_enabled("127.0.0.1", false));
        assert!(resolve_script_runner_enabled("localhost", false));
        assert!(resolve_script_runner_enabled("::1", false));
        assert!(resolve_script_runner_enabled("[::1]", false));
        assert!(resolve_script_runner_enabled("0.0.0.0", true));
        if !env_allows_remote_scripts() {
            assert!(!resolve_script_runner_enabled("0.0.0.0", false));
            assert!(!resolve_script_runner_enabled("192.168.1.10", false));
        }
    }

    #[test]
    fn token_redactor_scrubs_python_default_quote_and_js_encode_uri_component() {
        // Base64-like token with `/`, `+`, `=`: Python `urllib.parse.quote(tok)` defaults to `safe='/'`.
        let b64_tok = "a+b/c==";
        let py_upper = "a%2Bb/c%3D%3D";
        let py_lower = "a%2bb/c%3d%3d";
        let payload = format!("raw={b64_tok} pyU={py_upper} pyL={py_lower}");
        for chunk_size in [1usize, 2, 3, 5, payload.len()] {
            let mut r = TokenRedactor::new(b64_tok);
            let mut out = Vec::new();
            for c in payload.as_bytes().chunks(chunk_size) {
                r.push_chunk(c, &mut out);
            }
            r.finish(&mut out);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "raw=[REDACTED_TOKEN] pyU=[REDACTED_TOKEN] pyL=[REDACTED_TOKEN]",
                "b64 chunk_size={chunk_size}"
            );
        }

        // Token containing JS `encodeURIComponent` unescaped chars `! ' ( ) *` plus `+`, `/`, `=`, ` `.
        let js_tok = "t!a'b(c)d*e+f/g=h i";
        let js_upper = "t!a'b(c)d*e%2Bf%2Fg%3Dh%20i";
        let js_lower = "t!a'b(c)d*e%2bf%2fg%3dh%20i";
        let combined = "t!a'b(c)d*e%2Bf/g%3Dh%20i";
        let js_payload = format!("u={js_upper} l={js_lower} c={combined}");
        for chunk_size in [1usize, 4, 9, js_payload.len()] {
            let mut r = TokenRedactor::new(js_tok);
            let mut out = Vec::new();
            for c in js_payload.as_bytes().chunks(chunk_size) {
                r.push_chunk(c, &mut out);
            }
            r.finish(&mut out);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "u=[REDACTED_TOKEN] l=[REDACTED_TOKEN] c=[REDACTED_TOKEN]",
                "js chunk_size={chunk_size}"
            );
        }
    }

    #[tokio::test]
    async fn wait_finished_registers_notify_without_lost_wakeup() {
        let run = Arc::new(RunRecord {
            id: Uuid::new_v4().hyphenated().to_string(),
            script_id: Uuid::new_v4().hyphenated().to_string(),
            script_name: "notify-race".into(),
            language: "python".into(),
            concurrency: 1,
            timeout_secs: 10,
            started_at: now_iso(),
            cancel_requested: AtomicBool::new(false),
            cancel_notify: Notify::new(),
            done_notify: Notify::new(),
            inner: StdMutex::new(RunInner {
                state: RunState::Running,
                finished_at: None,
                targets: Vec::new(),
                logs: RunLogBuffer::new(1024, 4096, 256),
                active_jobs: HashMap::new(),
            }),
        });
        let r2 = run.clone();
        let waiter = tokio::spawn(async move {
            let t0 = Instant::now();
            r2.wait_finished(Duration::from_secs(5)).await;
            t0.elapsed()
        });
        tokio::task::yield_now().await;
        {
            let mut g = run.inner.lock().unwrap();
            g.state = RunState::Completed;
            g.finished_at = Some(now_iso());
        }
        run.done_notify.notify_waiters();
        let elapsed = waiter.await.unwrap();
        assert!(
            elapsed < Duration::from_secs(1),
            "wait_finished stalled ({elapsed:?}) — possible lost wakeup"
        );
    }

    #[test]
    fn windows_override_rejects_batch_and_script_extensions() {
        assert!(is_allowed_windows_override_exe(Path::new(r"C:\Python312\python.exe")));
        assert!(is_allowed_windows_override_exe(Path::new(r"C:\Node\NODE.EXE")));
        assert!(!is_allowed_windows_override_exe(Path::new(r"C:\evil\python.bat")));
        assert!(!is_allowed_windows_override_exe(Path::new(r"C:\evil\node.cmd")));
        assert!(!is_allowed_windows_override_exe(Path::new(r"C:\evil\node.CMD")));
        assert!(!is_allowed_windows_override_exe(Path::new(r"C:\evil\python.ps1")));
        assert!(!is_allowed_windows_override_exe(Path::new(r"C:\evil\python")));
    }

    #[test]
    fn token_redactor_scrubs_form_urlencoded_tilde_and_js_encode_uri() {
        // WHATWG application/x-www-form-urlencoded / JS URLSearchParams:
        // `~` -> `%7E`/`%7e`, `*` unescaped, ` ` -> `+` (or `%20`), `! ' ( )` encoded.
        let tilde_tok = "my~secret~tok";
        let payload_tilde = "raw=my~secret~tok up=my%7Esecret%7Etok lo=my%7esecret%7etok";
        for chunk_size in [1usize, 2, 4, 7, payload_tilde.len()] {
            let mut r = TokenRedactor::new(tilde_tok);
            let mut out = Vec::new();
            for c in payload_tilde.as_bytes().chunks(chunk_size) {
                r.push_chunk(c, &mut out);
            }
            r.finish(&mut out);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "raw=[REDACTED_TOKEN] up=[REDACTED_TOKEN] lo=[REDACTED_TOKEN]",
                "tilde chunk_size={chunk_size}"
            );
        }

        let form_tok = "a~b*c!d'e(f)g h/i+j=k";
        let form_plus_up = "a%7Eb*c%21d%27e%28f%29g+h%2Fi%2Bj%3Dk";
        let form_plus_lo = "a%7eb*c%21d%27e%28f%29g+h%2fi%2bj%3dk";
        let form_pct20_up = "a%7Eb*c%21d%27e%28f%29g%20h%2Fi%2Bj%3Dk";
        let rfc2396_notilde = "a%7Eb%2Ac%21d%27e%28f%29g%20h%2Fi%2Bj%3Dk";
        let form_payload = format!(
            "fpU={form_plus_up} fpL={form_plus_lo} f20={form_pct20_up} r23={rfc2396_notilde}"
        );
        for chunk_size in [1usize, 3, 8, form_payload.len()] {
            let mut r = TokenRedactor::new(form_tok);
            let mut out = Vec::new();
            for c in form_payload.as_bytes().chunks(chunk_size) {
                r.push_chunk(c, &mut out);
            }
            r.finish(&mut out);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "fpU=[REDACTED_TOKEN] fpL=[REDACTED_TOKEN] f20=[REDACTED_TOKEN] r23=[REDACTED_TOKEN]",
                "form chunk_size={chunk_size}"
            );
        }

        // JS encodeURI(): leaves `;,/?:@&=+$#!'()*-_.~` unescaped, escapes `[`, `]`, `%`, ` `.
        let uri_tok = "k;1,2/3?4:5@6&7=8+9$0#!a'b(c)d*e~f [g]%h";
        let uri_up = "k;1,2/3?4:5@6&7=8+9$0#!a'b(c)d*e~f%20%5Bg%5D%25h";
        let uri_lo = "k;1,2/3?4:5@6&7=8+9$0#!a'b(c)d*e~f%20%5bg%5d%25h";
        let uri_plus = "k;1,2/3?4:5@6&7=8+9$0#!a'b(c)d*e~f+%5Bg%5D%25h";
        let uri_payload = format!("raw={uri_tok} u={uri_up} l={uri_lo} p={uri_plus}");
        for chunk_size in [1usize, 5, 11, uri_payload.len()] {
            let mut r = TokenRedactor::new(uri_tok);
            let mut out = Vec::new();
            for c in uri_payload.as_bytes().chunks(chunk_size) {
                r.push_chunk(c, &mut out);
            }
            r.finish(&mut out);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "raw=[REDACTED_TOKEN] u=[REDACTED_TOKEN] l=[REDACTED_TOKEN] p=[REDACTED_TOKEN]",
                "encodeURI chunk_size={chunk_size}"
            );
        }

        // Multi-byte UTF-8 token across raw, WHATWG URLSearchParams, and RFC 3986 forms.
        let utf8_tok = "秘~密 *!";
        let utf8_form = "%E7%A7%98%7E%E5%AF%86+*%21";
        let utf8_uri = "%E7%A7%98~%E5%AF%86%20*!";
        let utf8_payload = format!("r={utf8_tok} f={utf8_form} u={utf8_uri}");
        for chunk_size in [1usize, 2, 3, 5, utf8_payload.len()] {
            let mut r = TokenRedactor::new(utf8_tok);
            let mut out = Vec::new();
            for c in utf8_payload.as_bytes().chunks(chunk_size) {
                r.push_chunk(c, &mut out);
            }
            r.finish(&mut out);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                "r=[REDACTED_TOKEN] f=[REDACTED_TOKEN] u=[REDACTED_TOKEN]",
                "utf8 chunk_size={chunk_size}"
            );
        }

        // Proper-prefix overlap (`%25` raw is a prefix of `%2525` encoded): split right after `%25`.
        let mut r_ov = TokenRedactor::new("a%25");
        let mut out_ov = Vec::new();
        r_ov.push_chunk(b"x=a%25", &mut out_ov);
        r_ov.push_chunk(b"25 y=a%25", &mut out_ov);
        r_ov.finish(&mut out_ov);
        assert_eq!(
            String::from_utf8(out_ov).unwrap(),
            "x=[REDACTED_TOKEN] y=[REDACTED_TOKEN]"
        );

        // Long high-symbol token (encoded needle > 600 bytes) split across odd chunk boundaries.
        let long_tok = "~*!() ".repeat(40);
        let long_form = "%7E*%21%28%29+".repeat(40);
        let long_payload = format!("pre|{long_form}|post");
        let mut r_long = TokenRedactor::new(&long_tok);
        let mut out_long = Vec::new();
        for c in long_payload.as_bytes().chunks(17) {
            r_long.push_chunk(c, &mut out_long);
        }
        r_long.finish(&mut out_long);
        assert_eq!(
            String::from_utf8(out_long).unwrap(),
            "pre|[REDACTED_TOKEN]|post"
        );

        // Plain alphanumeric token collapses cleanly to a single needle.
        let simple = TokenRedactor::new("abc123XYZ");
        assert_eq!(simple.needles.len(), 1);
    }

    #[test]
    fn resolve_engine_exe_enforces_embedded_bundle_and_path_guards() {
        let root = std::env::temp_dir()
            .join(format!("km_resolve_exe_test_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&root).unwrap();

        #[cfg(windows)]
        let (app_name, sib_name) = ("Kameleo-AllInOne.exe", "kameleo-engine.exe");
        #[cfg(not(windows))]
        let (app_name, sib_name) = ("Kameleo-AllInOne", "kameleo-engine");

        let app_exe = root.join(app_name);
        let sibling_exe = root.join(sib_name);
        fs::write(&app_exe, b"app").unwrap();
        fs::write(&sibling_exe, b"sib").unwrap();

        // Portable (non-embedded): picks trusted sibling kameleo-engine.exe.
        assert_eq!(
            resolve_engine_exe_inner(false, false, &app_exe).as_deref(),
            Some(sibling_exe.as_path())
        );

        // Embedded AllInOne without override: MUST ignore sibling exe (core-misc#7) and use self.
        assert_eq!(
            resolve_engine_exe_inner(true, false, &app_exe).as_deref(),
            Some(app_exe.as_path())
        );

        // Embedded AllInOne with explicit KAMELEO_ALLOW_EXE_DIR_OVERRIDES=1: allows trusted sibling.
        assert_eq!(
            resolve_engine_exe_inner(true, true, &app_exe).as_deref(),
            Some(sibling_exe.as_path())
        );

        // Untrusted parent dir or untrusted sibling exe MUST refuse sibling and fall back to trusted self.
        assert_eq!(
            resolve_engine_exe_with_trust(false, false, &app_exe, |p, _| p != root.as_path())
                .as_deref(),
            Some(app_exe.as_path())
        );
        assert_eq!(
            resolve_engine_exe_with_trust(false, false, &app_exe, |p, _| p != sibling_exe.as_path())
                .as_deref(),
            Some(app_exe.as_path())
        );
        // Untrusted startup_exe itself returns None when sibling is also disallowed/untrusted.
        assert_eq!(
            resolve_engine_exe_with_trust(true, false, &app_exe, |p, _| p != app_exe.as_path()),
            None
        );

        // Directory junction as parent must reject sibling lookup (reparse guard).
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let junc_parent = root.join("junc_dir");
            let real_sub = root.join("real_sub");
            fs::create_dir_all(&real_sub).unwrap();
            fs::write(real_sub.join(app_name), b"app").unwrap();
            fs::write(real_sub.join(sib_name), b"sib").unwrap();
            let mk = std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .arg(&junc_parent)
                .arg(&real_sub)
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            if mk.as_ref().is_ok_and(|o| o.status.success()) {
                let via_junc_app = junc_parent.join(app_name);
                assert_eq!(
                    resolve_engine_exe_inner(false, false, &via_junc_app).as_deref(),
                    Some(via_junc_app.as_path()),
                    "junction parent must skip sibling kameleo-engine.exe lookup"
                );
                // Always unlink the junction before deleting `root`.
                let _ = fs::remove_dir(&junc_parent);
            }
        }

        // Relative startup_exe paths MUST be rejected (never resolved against CWD).
        assert_eq!(resolve_engine_exe_inner(false, false, Path::new(app_name)), None);
        assert_eq!(resolve_engine_exe_inner(true, false, Path::new(sib_name)), None);

        // Without sibling, falls back to trusted startup_exe.
        fs::remove_file(&sibling_exe).unwrap();
        assert_eq!(
            resolve_engine_exe_inner(false, false, &app_exe).as_deref(),
            Some(app_exe.as_path())
        );

        // Symlinked sibling (when OS privilege permits) is rejected and falls back to startup_exe.
        let target_real = root.join("outside.exe");
        fs::write(&target_real, b"real").unwrap();
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&target_real, &sibling_exe).is_ok();
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&target_real, &sibling_exe).is_ok();
        #[cfg(all(not(windows), not(unix)))]
        let linked = false;
        if linked {
            assert_eq!(
                resolve_engine_exe_inner(false, false, &app_exe).as_deref(),
                Some(app_exe.as_path())
            );
            let _ = fs::remove_file(&sibling_exe);
        }

        // Non-existent startup exe and UNC/device paths return None.
        assert_eq!(resolve_engine_exe_inner(false, false, &root.join("missing.exe")), None);
        #[cfg(windows)]
        {
            assert_eq!(
                resolve_engine_exe_inner(false, false, Path::new(r"\\127.0.0.1\c$\Kameleo.exe")),
                None
            );
            assert_eq!(
                resolve_engine_exe_inner(false, false, Path::new(r"\\.\pipe\kameleo")),
                None
            );
        }

        let _ = fs::remove_dir_all(&root);
    }
}
