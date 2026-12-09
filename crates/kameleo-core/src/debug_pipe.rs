//! Portless Windows debug pipe transport (`--remote-debugging-pipe` / `-juggler-pipe`)
//! and async multi-client multiplexers (`CdpPipeMux` & `JugglerPipeMux`).
//!
//! # Security invariants
//! - Zero loopback TCP listeners in `"pipe"` mode.
//! - Zero unintended cross-launch handle inheritance via `SPAWN_INHERIT_LOCK`,
//!   `STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, and RAII handle guards.
//! - Child processes spawn `CREATE_SUSPENDED` and are assigned to both the engine-global
//!   and per-instance `KillOnCloseJob` objects *before* `ResumeThread`.
//! - `CdpPipeMux` isolates each client with a dedicated browser session via
//!   `Target.attachToBrowserTarget`, enforces strict `session_owners` checks (`-32001` on
//!   cross-client access), routes events strictly by owner, cascade-detaches on disconnect,
//!   and never injects JS or sends `Runtime.enable`.
//! - `JugglerPipeMux` runs `Browser.enable` once at bootstrap (locking security `userPrefs`
//!   against post-bootstrap external clients), replays cached target/frame/context/`Page.ready`
//!   state to later-attaching clients, preserves arbitrary non-null JSON `id` values (including
//!   negative integers), and keeps the browser pipe open across single-client disconnects.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fmt;
use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use futures_util::{Sink, Stream};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

/// Hard cap on a single NUL-delimited JSON debug pipe frame (matches WebSocket 64 MiB limit).
pub const MAX_PIPE_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Bounded per-client inbound WebSocket message queue capacity.
/// Slow clients whose queue fills are evicted cleanly so they never stall other clients.
const CLIENT_QUEUE_CAP: usize = 512;

/// Bounded router inbound/outbound channel capacity.
const PIPE_IO_QUEUE_CAP: usize = 1024;

/// Bounded router client command queue capacity.
const ROUTER_CMD_CAP: usize = 1024;

/// Maximum in-flight unacknowledged JSON-RPC requests per mux client.
const MAX_PENDING_PER_CLIENT: usize = 4096;

/// Maximum queued internal control frames (`Target.detachFromTarget`, `Browser.close`) while pipe writes stall.
const MAX_PENDING_CTRL_FRAMES: usize = 2048;

/// Cap retained shadow frames / execution contexts per Juggler session against pathological pages.
const MAX_JUGGLER_SHADOW_PER_SESSION: usize = 512;

/// Cap retained live Juggler targets in shadow state to bound memory across extreme tab churn.
const MAX_JUGGLER_SHADOW_TARGETS: usize = 256;

/// Threshold above which `NulFrameDecoder` shrinks its scratch buffer after completing a frame.
const DECODER_SHRINK_THRESHOLD: usize = 1024 * 1024;
const DECODER_SHRINK_TO: usize = 64 * 1024;

/// Default timeout for `CdpPipeMux` session attach (`Target.attachToBrowserTarget` / `Target.attachToTarget`).
const DEFAULT_ATTACH_TIMEOUT: Duration = Duration::from_secs(5);

/// Anonymous debug pipe buffer size (`256 KiB` matches Stage 2 spec §3.2).
#[cfg(windows)]
const DEBUG_PIPE_BUF_SIZE: u32 = 256 * 1024;

/// Anonymous Junglefox stdout/stderr pipe buffer size (`64 KiB`).
#[cfg(windows)]
const STDIO_PIPE_BUF_SIZE: u32 = 64 * 1024;

/// Maximum line length retained when scanning Junglefox stdout/stderr for its pipe-ready marker.
#[cfg(windows)]
const STDIO_MAX_SCAN_LINE: usize = 2048;

/// MSVC CRT `lpReserved2` per-FD flag constants (`lowio/ioinit.cpp`).
const CRT_FOPEN: u8 = 0x01;
const CRT_FPIPE: u8 = 0x08;
const CRT_FDEV: u8 = 0x40;

/// Pipe FD flag (`FOPEN | FPIPE = 0x09`).
pub const CRT_FLAG_PIPE: u8 = CRT_FOPEN | CRT_FPIPE;

/// Character device (`NUL`) FD flag (`FOPEN | FDEV = 0x41`).
pub const CRT_FLAG_DEV: u8 = CRT_FOPEN | CRT_FDEV;

// ---------------------------------------------------------------------------
// DebugTransport configuration & resolution
// ---------------------------------------------------------------------------

/// Debug transport mode for a browser instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugTransport {
    /// Portless anonymous pipes (`--remote-debugging-pipe` / `-juggler-pipe`, Windows default).
    Pipe,
    /// Legacy loopback ephemeral TCP port (`--remote-debugging-port=0` / `-juggler 0`).
    Port,
}

impl DebugTransport {
    /// Canonical lowercase string form (`"pipe"` or `"port"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pipe => "pipe",
            Self::Port => "port",
        }
    }

    /// Parse `"pipe"` or `"port"` (case-insensitive, trimmed). Anything else returns `None`.
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pipe" => Some(Self::Pipe),
            "port" => Some(Self::Port),
            _ => None,
        }
    }

    /// Whether portless debug pipe transport is supported on this platform.
    pub const fn is_supported() -> bool {
        cfg!(windows)
    }

    /// Platform default transport (`Pipe` on Windows, `Port` on non-Windows).
    pub const fn platform_default() -> Self {
        if Self::is_supported() {
            Self::Pipe
        } else {
            Self::Port
        }
    }

    /// Global environment override (`KAMELEO_DEBUG_TRANSPORT=pipe|port`), if set to a valid value.
    pub fn env_override() -> Option<Self> {
        std::env::var("KAMELEO_DEBUG_TRANSPORT")
            .ok()
            .as_deref()
            .and_then(Self::parse_str)
    }

    /// Effective engine default transport (honoring `KAMELEO_DEBUG_TRANSPORT` and platform support).
    pub fn default_effective() -> Self {
        let env = std::env::var("KAMELEO_DEBUG_TRANSPORT").ok();
        Self::resolve_for_platform(None, env.as_deref(), Self::is_supported())
    }

    /// Pure precedence resolver (unit-testable without mutating process env):
    /// 1. If `pipe_supported == false` -> always `Port`.
    /// 2. Valid `env_setting` (`KAMELEO_DEBUG_TRANSPORT`) overrides per-profile setting.
    /// 3. Valid `profile_setting` (`browserSettings.debugTransport`).
    /// 4. Default `Pipe`.
    pub fn resolve_for_platform(
        profile_setting: Option<&str>,
        env_setting: Option<&str>,
        pipe_supported: bool,
    ) -> Self {
        if !pipe_supported {
            return Self::Port;
        }
        if let Some(env_t) = env_setting.and_then(Self::parse_str) {
            return env_t;
        }
        if let Some(prof_t) = profile_setting.and_then(Self::parse_str) {
            return prof_t;
        }
        Self::Pipe
    }

    /// Resolve the effective debug transport for a profile JSON document.
    pub fn resolve_for_profile(profile: &Value) -> Self {
        let prof_raw = profile
            .pointer("/browserSettings/debugTransport")
            .and_then(Value::as_str);
        let env_raw = std::env::var("KAMELEO_DEBUG_TRANSPORT").ok();
        Self::resolve_for_platform(prof_raw, env_raw.as_deref(), Self::is_supported())
    }
}

impl fmt::Display for DebugTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// KillOnCloseJob (Win32 Job Object with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)
// ---------------------------------------------------------------------------

/// Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so spawned child
/// process trees never survive as orphans if the engine crashes or terminates abruptly.
///
/// On non-Windows targets this is a harmless no-op type keeping cross-module signatures uniform.
#[cfg(windows)]
pub struct KillOnCloseJob(isize);

#[cfg(windows)]
impl fmt::Debug for KillOnCloseJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("KillOnCloseJob").field(&self.0).finish()
    }
}

#[cfg(windows)]
impl KillOnCloseJob {
    /// Create a new anonymous Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    pub fn create() -> Option<Self> {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        unsafe {
            let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(h);
                return None;
            }
            Some(Self(h as isize))
        }
    }

    /// Raw Win32 `HANDLE` value as `isize` (for FFI ownership helpers).
    pub fn raw_handle(&self) -> isize {
        self.0
    }

    /// Assign a process directly by open handle (used while `CREATE_SUSPENDED` before `ResumeThread`).
    pub fn assign_process_handle(&self, proc_handle: isize) -> bool {
        use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        if self.0 == 0 || proc_handle == 0 || (proc_handle as HANDLE) == INVALID_HANDLE_VALUE {
            return false;
        }
        unsafe { AssignProcessToJobObject(self.0 as HANDLE, proc_handle as HANDLE) != 0 }
    }

    /// Assign an existing process by PID (`PROCESS_SET_QUOTA | PROCESS_TERMINATE`).
    pub fn assign_pid(&self, pid: u32) -> bool {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
        };
        if self.0 == 0 || pid == 0 {
            return false;
        }
        unsafe {
            let hp = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if hp.is_null() || hp == INVALID_HANDLE_VALUE {
                return false;
            }
            let ok = AssignProcessToJobObject(self.0 as HANDLE, hp) != 0;
            CloseHandle(hp);
            ok
        }
    }

    /// `true` when `pid` is a member of this Job Object (part of the spawned process tree).
    pub fn contains_pid(&self, pid: u32) -> bool {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::JobObjects::IsProcessInJob;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        if self.0 == 0 || pid == 0 {
            return false;
        }
        unsafe {
            let hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if hp.is_null() || hp == INVALID_HANDLE_VALUE {
                return false;
            }
            let mut in_job: i32 = 0;
            let ok = IsProcessInJob(hp, self.0 as HANDLE, &mut in_job);
            CloseHandle(hp);
            ok != 0 && in_job != 0
        }
    }

    /// Terminate all processes currently in this Job Object.
    pub fn terminate(&self, exit_code: u32) -> bool {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        if self.0 == 0 {
            return false;
        }
        unsafe { TerminateJobObject(self.0 as HANDLE, exit_code) != 0 }
    }
}

#[cfg(windows)]
impl Drop for KillOnCloseJob {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        if self.0 != 0 {
            unsafe {
                CloseHandle(self.0 as HANDLE);
            }
            self.0 = 0;
        }
    }
}

#[cfg(not(windows))]
#[derive(Debug)]
pub struct KillOnCloseJob;

#[cfg(not(windows))]
impl KillOnCloseJob {
    pub fn create() -> Option<Self> {
        None
    }

    pub fn raw_handle(&self) -> isize {
        0
    }

    pub fn assign_process_handle(&self, _proc_handle: isize) -> bool {
        false
    }

    pub fn assign_pid(&self, _pid: u32) -> bool {
        false
    }

    pub fn contains_pid(&self, _pid: u32) -> bool {
        false
    }

    pub fn terminate(&self, _exit_code: u32) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------
// Pure Windows spawn layout helpers (unit-testable on all platforms)
// ---------------------------------------------------------------------------

/// Build the MSVC CRT `STARTUPINFOW.lpReserved2` descriptor table for 5 FDs:
/// FD 0 (`stdin`), FD 1 (`stdout`), FD 2 (`stderr`), FD 3 (debug read), FD 4 (debug write).
///
/// Layout (`4 + 5 + 5 * size_of::<usize>()` = **49 bytes** on 64-bit Windows):
/// - `[0..4]`: `5u32` little-endian FD count
/// - `[4..9]`: per-FD CRT flags (`0x09 = FOPEN|FPIPE` for pipes, `0x41 = FOPEN|FDEV` for `NUL`)
/// - `[9..]`: 5 little-endian pointer-sized raw handles (unaligned)
pub fn build_crt_reserved2(flags: [u8; 5], handles: [isize; 5]) -> Vec<u8> {
    let ptr_sz = std::mem::size_of::<usize>();
    let mut buf = Vec::with_capacity(4 + 5 + 5 * ptr_sz);
    buf.extend_from_slice(&5u32.to_le_bytes());
    buf.extend_from_slice(&flags);
    for h in handles {
        buf.extend_from_slice(&(h as usize).to_le_bytes());
    }
    buf
}

/// Deduplicate raw handles while filtering out null (`0`) and `INVALID_HANDLE_VALUE` (`-1`).
/// `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_HANDLE_LIST)` fails with
/// `ERROR_INVALID_PARAMETER` if duplicates or sentinel handles are present.
pub fn build_dedup_handle_list(handles: &[isize]) -> Vec<isize> {
    let mut out = Vec::with_capacity(handles.len());
    for &h in handles {
        if h != 0 && h != -1 && !out.contains(&h) {
            out.push(h);
        }
    }
    out
}

/// Append one argument quoted according to Windows `CommandLineToArgvW` / MSVC CRT rules.
fn push_windows_quoted_arg(arg: &str, out: &mut String, force_quote: bool) {
    let needs_quote = force_quote
        || arg.is_empty()
        || arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '"' | '\n' | '\x0b'));
    if !needs_quote {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes: usize = 0;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

/// Build a NUL-terminated UTF-16 Windows command line for `CreateProcessW`.
/// Fails closed if the executable path or any argument contains an embedded NUL byte.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn build_windows_command_line(exe: &Path, args: &[String]) -> Result<Vec<u16>> {
    let exe_str = exe
        .to_str()
        .ok_or_else(|| anyhow!("executable path is not valid UTF-8"))?;
    if exe_str.is_empty() || exe_str.contains('\0') {
        bail!("invalid executable path (empty or contains NUL)");
    }
    let mut line = String::with_capacity(exe_str.len() + 64);
    push_windows_quoted_arg(exe_str, &mut line, true);
    for arg in args {
        if arg.contains('\0') {
            bail!("command-line argument contains embedded NUL byte");
        }
        line.push(' ');
        push_windows_quoted_arg(arg, &mut line, false);
    }
    let mut wide: Vec<u16> = line.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

/// Build a double-NUL-terminated, case-insensitively sorted UTF-16 environment block
/// suitable for `CreateProcessW(..., CREATE_UNICODE_ENVIRONMENT, ...)`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn build_windows_env_block_from<I>(base: I, overrides: &[(String, String)]) -> Result<Vec<u16>>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    // Sort key: uppercased UTF-16 code units (matches Windows Unicode environment block ordering).
    let mut map: BTreeMap<Vec<u16>, (Vec<u16>, Vec<u16>)> = BTreeMap::new();
    for (k, v) in base {
        let k_units = os_to_utf16(&k);
        let v_units = os_to_utf16(&v);
        if k_units.is_empty() || k_units.contains(&0) || v_units.contains(&0) {
            continue;
        }
        // Windows hidden per-drive keys start with '=' (e.g. `=C:=C:\dir`); allow leading '=' only.
        if k_units[1..].contains(&(b'=' as u16)) {
            continue;
        }
        let sort_key: Vec<u16> = k
            .to_string_lossy()
            .to_uppercase()
            .encode_utf16()
            .collect();
        map.insert(sort_key, (k_units, v_units));
    }
    for (k, v) in overrides {
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            bail!("invalid environment variable name");
        }
        if v.contains('\0') {
            bail!("environment variable value contains embedded NUL byte");
        }
        let sort_key: Vec<u16> = k.to_uppercase().encode_utf16().collect();
        let k_units: Vec<u16> = k.encode_utf16().collect();
        let v_units: Vec<u16> = v.encode_utf16().collect();
        map.insert(sort_key, (k_units, v_units));
    }
    let mut block: Vec<u16> = Vec::with_capacity(4096);
    if map.is_empty() {
        block.push(0);
        block.push(0);
        return Ok(block);
    }
    for (_, (k, v)) in map {
        block.extend_from_slice(&k);
        block.push(b'=' as u16);
        block.extend_from_slice(&v);
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

#[cfg(windows)]
fn os_to_utf16(s: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().collect()
}

#[cfg(not(windows))]
fn os_to_utf16(s: &std::ffi::OsStr) -> Vec<u16> {
    s.to_string_lossy().encode_utf16().collect()
}

// ---------------------------------------------------------------------------
// Win32 RAII handles, PROC_THREAD_ATTRIBUTE_HANDLE_LIST spawner & Win32Child
// ---------------------------------------------------------------------------

#[cfg(windows)]
static SPAWN_INHERIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// RAII wrapper around a valid Win32 kernel `HANDLE` (`!= 0` and `!= INVALID_HANDLE_VALUE`).
#[cfg(windows)]
pub struct OwnedWinHandle(isize);

#[cfg(windows)]
impl fmt::Debug for OwnedWinHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OwnedWinHandle").field(&self.0).finish()
    }
}

#[cfg(windows)]
impl OwnedWinHandle {
    /// Wrap a raw handle if non-null and not `INVALID_HANDLE_VALUE`.
    pub fn from_raw(h: windows_sys::Win32::Foundation::HANDLE) -> Option<Self> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(h as isize))
        }
    }

    pub fn raw(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.0 as windows_sys::Win32::Foundation::HANDLE
    }

    pub fn as_isize(&self) -> isize {
        self.0
    }
}

#[cfg(windows)]
impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        if self.0 != 0 && self.0 != -1 {
            unsafe {
                CloseHandle(self.0 as HANDLE);
            }
            self.0 = 0;
        }
    }
}

#[cfg(windows)]
struct ProcThreadAttrList {
    buf: Vec<u64>,
    initialized: bool,
}

#[cfg(windows)]
impl ProcThreadAttrList {
    fn with_handle_list(handles: &[windows_sys::Win32::Foundation::HANDLE]) -> Result<Self> {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::System::Threading::{
            InitializeProcThreadAttributeList, UpdateProcThreadAttribute,
            LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        };
        if handles.is_empty() {
            bail!("PROC_THREAD_ATTRIBUTE_HANDLE_LIST must contain at least one handle");
        }
        let mut size: usize = 0;
        unsafe {
            InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut size);
        }
        if size == 0 {
            let err = unsafe { GetLastError() };
            bail!("InitializeProcThreadAttributeList size query failed (error {err})");
        }
        let mut list = Self {
            buf: vec![0u64; size.div_ceil(std::mem::size_of::<u64>())],
            initialized: false,
        };
        let ptr = list.buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        let ok = unsafe { InitializeProcThreadAttributeList(ptr, 1, 0, &mut size) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            bail!("InitializeProcThreadAttributeList failed (error {err})");
        }
        list.initialized = true;
        let ok = unsafe {
            UpdateProcThreadAttribute(
                ptr,
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                std::mem::size_of_val(handles),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            bail!("UpdateProcThreadAttribute(HANDLE_LIST) failed (error {err})");
        }
        Ok(list)
    }

    fn as_mut_ptr(&mut self) -> windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr() as windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST
    }
}

#[cfg(windows)]
impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Threading::{
            DeleteProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
        };
        if self.initialized {
            unsafe {
                DeleteProcThreadAttributeList(
                    self.buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST
                );
            }
            self.initialized = false;
        }
    }
}

/// Create an anonymous pipe where ONLY the designated child end is marked inheritable.
/// Returns `(read_end, write_end)`.
#[cfg(windows)]
fn create_anon_pipe(buf_size: u32, child_is_read: bool) -> Result<(OwnedWinHandle, OwnedWinHandle)> {
    use windows_sys::Win32::Foundation::{
        GetLastError, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Pipes::CreatePipe;

    // Create with bInheritHandle = FALSE so neither end is inheritable initially.
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0,
    };
    let mut rd: HANDLE = std::ptr::null_mut();
    let mut wr: HANDLE = std::ptr::null_mut();
    let ok = unsafe { CreatePipe(&mut rd, &mut wr, &sa, buf_size) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        bail!("CreatePipe failed (error {err})");
    }
    let rd = OwnedWinHandle::from_raw(rd).ok_or_else(|| anyhow!("CreatePipe returned invalid read handle"))?;
    let wr = OwnedWinHandle::from_raw(wr).ok_or_else(|| anyhow!("CreatePipe returned invalid write handle"))?;
    let child_end = if child_is_read { rd.raw() } else { wr.raw() };
    let ok = unsafe { SetHandleInformation(child_end, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        bail!("SetHandleInformation(HANDLE_FLAG_INHERIT) failed (error {err})");
    }
    Ok((rd, wr))
}

#[cfg(windows)]
fn open_nul_inheritable(write: bool) -> Result<OwnedWinHandle> {
    use windows_sys::Win32::Foundation::{GetLastError, GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let nul_w: [u16; 4] = [b'N' as u16, b'U' as u16, b'L' as u16, 0];
    let access = if write { GENERIC_WRITE } else { GENERIC_READ };
    let h = unsafe {
        CreateFileW(
            nul_w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    OwnedWinHandle::from_raw(h).ok_or_else(|| {
        let err = unsafe { GetLastError() };
        anyhow!("CreateFileW(NUL) failed (error {err})")
    })
}

/// Child process spawned directly via `CreateProcessW` (`STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`).
#[cfg(windows)]
#[derive(Debug)]
pub struct Win32Child {
    process: OwnedWinHandle,
    pid: u32,
    exited: Option<std::process::ExitStatus>,
}

#[cfg(windows)]
impl Win32Child {
    /// OS process ID (`None` once exit status has been reaped, matching `tokio::process::Child::id`).
    pub fn id(&self) -> Option<u32> {
        if self.exited.is_some() {
            None
        } else {
            Some(self.pid)
        }
    }

    /// Non-blocking exit check.
    pub fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        use std::os::windows::process::ExitStatusExt;
        use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
        if let Some(st) = self.exited {
            return Ok(Some(st));
        }
        let w = unsafe { WaitForSingleObject(self.process.raw(), 0) };
        if w == WAIT_TIMEOUT {
            return Ok(None);
        }
        if w != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut code: u32 = 0;
        if unsafe { GetExitCodeProcess(self.process.raw(), &mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let status = std::process::ExitStatus::from_raw(code);
        self.exited = Some(status);
        Ok(Some(status))
    }

    /// Request immediate process termination (`TerminateProcess`).
    pub fn start_kill(&mut self) -> io::Result<()> {
        use windows_sys::Win32::System::Threading::TerminateProcess;
        if self.exited.is_some() {
            return Ok(());
        }
        let ok = unsafe { TerminateProcess(self.process.raw(), 1) };
        if ok == 0 {
            if let Ok(Some(_)) = self.try_wait() {
                return Ok(());
            }
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Cancellation-safe async wait for the process to exit.
    pub async fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
        let mut delay_ms: u64 = 5;
        loop {
            if let Some(st) = self.try_wait()? {
                return Ok(st);
            }
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            delay_ms = (delay_ms * 2).min(25);
        }
    }

    /// Force-terminate the process and await its exit.
    pub async fn kill(&mut self) -> io::Result<()> {
        self.start_kill()?;
        let _ = self.wait().await;
        Ok(())
    }
}

/// Unified browser child process handle supporting both legacy `tokio::process::Child`
/// (TCP `"port"` mode) and `Win32Child` (portless `"pipe"` mode).
pub enum ManagedChild {
    Tokio(tokio::process::Child),
    #[cfg(windows)]
    Win32(Win32Child),
}

impl From<tokio::process::Child> for ManagedChild {
    fn from(c: tokio::process::Child) -> Self {
        Self::Tokio(c)
    }
}

impl ManagedChild {
    pub fn id(&self) -> Option<u32> {
        match self {
            Self::Tokio(c) => c.id(),
            #[cfg(windows)]
            Self::Win32(c) => c.id(),
        }
    }

    pub fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        match self {
            Self::Tokio(c) => c.try_wait(),
            #[cfg(windows)]
            Self::Win32(c) => c.try_wait(),
        }
    }

    pub fn start_kill(&mut self) -> io::Result<()> {
        match self {
            Self::Tokio(c) => c.start_kill(),
            #[cfg(windows)]
            Self::Win32(c) => c.start_kill(),
        }
    }

    pub async fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
        match self {
            Self::Tokio(c) => c.wait().await,
            #[cfg(windows)]
            Self::Win32(c) => c.wait().await,
        }
    }

    pub async fn kill(&mut self) -> io::Result<()> {
        match self {
            Self::Tokio(c) => c.kill().await,
            #[cfg(windows)]
            Self::Win32(c) => c.kill().await,
        }
    }
}

/// Output of [`spawn_with_debug_pipes`].
#[cfg(windows)]
pub struct SpawnedPipeProcess {
    pub child: Win32Child,
    /// Parent end of the Browser -> Engine debug pipe (child writes FD 4).
    pub parent_read: OwnedWinHandle,
    /// Parent end of the Engine -> Browser debug pipe (child reads FD 3).
    pub parent_write: OwnedWinHandle,
    /// Parent read end of child `stdout` when `capture_stdio == true`.
    pub stdout_read: Option<OwnedWinHandle>,
    /// Parent read end of child `stderr` when `capture_stdio == true`.
    pub stderr_read: Option<OwnedWinHandle>,
}

/// Spawn a browser binary with anonymous debug pipes exposed on MSVC CRT FD 3 (read) and FD 4 (write).
///
/// Guarantees:
/// - Serialized by `SPAWN_INHERIT_LOCK` from pipe creation through closing parent copies of child ends.
/// - Only the exact deduplicated `[h_in, h_out, h_err, child_read, child_write]` handles are listed in
///   `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (zero unintended cross-launch handle inheritance).
/// - Starts `CREATE_SUSPENDED` (plus `CREATE_NO_WINDOW` when `headless == true`), assigns `hProcess`
///   to `global_job` and `instance_job` *before* `ResumeThread`.
/// - Immediately closes `hThread` and all child-side handle copies via RAII before unlocking.
#[cfg(windows)]
pub fn spawn_with_debug_pipes(
    exe: &Path,
    args: &[String],
    env_overrides: &[(String, String)],
    capture_stdio: bool,
    headless: bool,
    global_job: Option<&KillOnCloseJob>,
    instance_job: Option<&KillOnCloseJob>,
) -> Result<SpawnedPipeProcess> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
    use windows_sys::Win32::System::Threading::{
        CreateProcessW, ResumeThread, TerminateProcess, CREATE_NO_WINDOW, CREATE_SUSPENDED,
        CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION,
        STARTF_USESTDHANDLES, STARTUPINFOEXW,
    };

    let wide_exe: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    if wide_exe.len() <= 1 || wide_exe[..wide_exe.len() - 1].contains(&0) {
        bail!("invalid browser executable path");
    }
    let mut cmdline = build_windows_command_line(exe, args)?;
    let env_block = build_windows_env_block_from(std::env::vars_os(), env_overrides)?;

    // Acquire spawn inheritance lock across handle creation, CreateProcessW, and child-end close.
    let _guard = SPAWN_INHERIT_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    // Engine -> Browser: child reads FD 3, parent writes `parent_write`.
    let (child_read, parent_write) = create_anon_pipe(DEBUG_PIPE_BUF_SIZE, true)?;
    // Browser -> Engine: parent reads `parent_read`, child writes FD 4.
    let (parent_read, child_write) = create_anon_pipe(DEBUG_PIPE_BUF_SIZE, false)?;

    // Standard handles (FD 0, 1, 2).
    let child_in = open_nul_inheritable(false)?;
    let (child_out, stdout_read, out_flag) = if capture_stdio {
        let (rd, wr) = create_anon_pipe(STDIO_PIPE_BUF_SIZE, false)?;
        (wr, Some(rd), CRT_FLAG_PIPE)
    } else {
        (open_nul_inheritable(true)?, None, CRT_FLAG_DEV)
    };
    let (child_err, stderr_read, err_flag) = if capture_stdio {
        let (rd, wr) = create_anon_pipe(STDIO_PIPE_BUF_SIZE, false)?;
        (wr, Some(rd), CRT_FLAG_PIPE)
    } else {
        (open_nul_inheritable(true)?, None, CRT_FLAG_DEV)
    };

    let fd_handles = [
        child_in.as_isize(),
        child_out.as_isize(),
        child_err.as_isize(),
        child_read.as_isize(),
        child_write.as_isize(),
    ];
    let fd_flags = [CRT_FLAG_DEV, out_flag, err_flag, CRT_FLAG_PIPE, CRT_FLAG_PIPE];
    let mut reserved2 = build_crt_reserved2(fd_flags, fd_handles);

    // Keep `inherit_list` alive across `CreateProcessW` and until `attr_list` is dropped.
    let inherit_list: Vec<HANDLE> = build_dedup_handle_list(&fd_handles)
        .into_iter()
        .map(|h| h as HANDLE)
        .collect();
    let mut attr_list = ProcThreadAttrList::with_handle_list(&inherit_list)?;

    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = child_in.raw();
    si.StartupInfo.hStdOutput = child_out.raw();
    si.StartupInfo.hStdError = child_err.raw();
    si.StartupInfo.cbReserved2 = reserved2.len() as u16;
    si.StartupInfo.lpReserved2 = reserved2.as_mut_ptr();
    si.lpAttributeList = attr_list.as_mut_ptr();

    let mut creation_flags =
        EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED;
    if headless {
        creation_flags |= CREATE_NO_WINDOW;
    }

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            wide_exe.as_ptr(),
            cmdline.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1, // bInheritHandles = TRUE (scoped strictly by PROC_THREAD_ATTRIBUTE_HANDLE_LIST)
            creation_flags,
            env_block.as_ptr().cast(),
            std::ptr::null(),
            &si.StartupInfo,
            &mut pi,
        )
    };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        bail!(
            "CreateProcessW({}) with debug pipes failed (error {err})",
            exe.display()
        );
    }

    let h_proc = OwnedWinHandle::from_raw(pi.hProcess)
        .ok_or_else(|| anyhow!("CreateProcessW returned invalid process handle"))?;
    let h_thread = OwnedWinHandle::from_raw(pi.hThread)
        .ok_or_else(|| anyhow!("CreateProcessW returned invalid thread handle"))?;

    // Assign to Job Objects BEFORE resuming the suspended main thread so every child/helper
    // spawned by the browser inherits Job membership with zero race window.
    if let Some(gj) = global_job {
        let _ = gj.assign_process_handle(h_proc.as_isize());
    }
    if let Some(ij) = instance_job {
        let _ = ij.assign_process_handle(h_proc.as_isize());
    }

    let prev_suspend = unsafe { ResumeThread(h_thread.raw()) };
    if prev_suspend == u32::MAX {
        let err = unsafe { GetLastError() };
        unsafe {
            TerminateProcess(h_proc.raw(), 1);
        }
        bail!("ResumeThread failed after spawning browser (error {err})");
    }

    // Explicitly close `hThread`, attribute list, and ALL parent copies of child handle ends
    // BEFORE releasing `SPAWN_INHERIT_LOCK`.
    drop(h_thread);
    drop(attr_list);
    drop(inherit_list);
    drop(child_read);
    drop(child_write);
    drop(child_in);
    drop(child_out);
    drop(child_err);
    drop(_guard);

    Ok(SpawnedPipeProcess {
        child: Win32Child {
            process: h_proc,
            pid: pi.dwProcessId,
            exited: None,
        },
        parent_read,
        parent_write,
        stdout_read,
        stderr_read,
    })
}

/// Continuously drain a child stdout/stderr anonymous pipe until EOF so the browser never blocks
/// on a full OS pipe buffer, notifying `ready_tx` once when a line contains `needle`.
#[cfg(windows)]
pub fn spawn_stdio_drain_and_scan(
    handle: OwnedWinHandle,
    needle: &'static str,
    ready_tx: mpsc::Sender<()>,
) {
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    let _ = std::thread::Builder::new()
        .name("kameleo-pipe-stdio".into())
        .spawn(move || {
            let mut tx = Some(ready_tx);
            let mut buf = vec![0u8; 8192];
            let mut line: Vec<u8> = Vec::with_capacity(256);
            loop {
                let mut read_n: u32 = 0;
                let ok = unsafe {
                    ReadFile(
                        handle.raw(),
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut read_n,
                        std::ptr::null_mut(),
                    )
                };
                if ok == 0 || read_n == 0 {
                    break;
                }
                if tx.is_none() {
                    continue;
                }
                for &b in &buf[..read_n as usize] {
                    if b == b'\n' || b == b'\r' {
                        if !line.is_empty() {
                            if String::from_utf8_lossy(&line).contains(needle) {
                                if let Some(t) = tx.take() {
                                    let _ = t.try_send(());
                                }
                                line = Vec::new();
                                break;
                            }
                            line.clear();
                        }
                    } else if line.len() < STDIO_MAX_SCAN_LINE {
                        line.push(b);
                    }
                }
            }
        });
}

// ---------------------------------------------------------------------------
// Incremental NUL-delimited UTF-8 frame codec with strict size cap
// ---------------------------------------------------------------------------

/// Incremental NUL (`0x00`) delimited UTF-8 JSON frame decoder enforcing `max_frame_bytes`.
#[derive(Debug)]
pub struct NulFrameDecoder {
    buf: Vec<u8>,
    max_frame_bytes: usize,
}

impl NulFrameDecoder {
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(4096.min(max_frame_bytes)),
            max_frame_bytes,
        }
    }

    /// Feed a raw chunk read from the pipe, appending completed UTF-8 frames into `out`.
    /// Rejects any single frame larger than `max_frame_bytes` *before* allocating beyond the cap.
    pub fn push(&mut self, chunk: &[u8], out: &mut Vec<String>) -> Result<()> {
        let mut start = 0usize;
        while start < chunk.len() {
            match chunk[start..].iter().position(|&b| b == 0) {
                Some(rel) => {
                    let seg = &chunk[start..start + rel];
                    let total = self.buf.len().saturating_add(seg.len());
                    if total > self.max_frame_bytes {
                        self.buf.clear();
                        self.buf.shrink_to(0);
                        bail!(
                            "debug pipe frame exceeded max size ({} > {} bytes)",
                            total,
                            self.max_frame_bytes
                        );
                    }
                    if self.buf.is_empty() {
                        if !seg.is_empty() {
                            let s = std::str::from_utf8(seg)
                                .map_err(|e| anyhow!("invalid UTF-8 on debug pipe: {e}"))?;
                            out.push(s.to_owned());
                        }
                    } else {
                        self.buf.extend_from_slice(seg);
                        let cap = self.buf.capacity();
                        let taken = std::mem::replace(
                            &mut self.buf,
                            Vec::with_capacity(if cap > DECODER_SHRINK_THRESHOLD {
                                DECODER_SHRINK_TO.min(self.max_frame_bytes)
                            } else {
                                4096.min(self.max_frame_bytes)
                            }),
                        );
                        let s = String::from_utf8(taken)
                            .map_err(|e| anyhow!("invalid UTF-8 on debug pipe: {e}"))?;
                        out.push(s);
                    }
                    start += rel + 1;
                }
                None => {
                    let seg = &chunk[start..];
                    let total = self.buf.len().saturating_add(seg.len());
                    if total > self.max_frame_bytes {
                        self.buf.clear();
                        self.buf.shrink_to(0);
                        bail!(
                            "debug pipe frame exceeded max size ({} > {} bytes)",
                            total,
                            self.max_frame_bytes
                        );
                    }
                    self.buf.extend_from_slice(seg);
                    break;
                }
            }
        }
        Ok(())
    }

    /// Bytes currently buffered for an incomplete frame.
    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }
}

/// Validate and encode one outbound UTF-8 JSON message as a NUL-terminated pipe frame.
pub fn encode_nul_frame(text: &str, max_frame_bytes: usize) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() > max_frame_bytes {
        bail!(
            "outbound debug pipe frame exceeds max size ({} > {} bytes)",
            bytes.len(),
            max_frame_bytes
        );
    }
    if bytes.contains(&0) {
        bail!("outbound debug pipe frame contains embedded NUL byte");
    }
    let mut out = Vec::with_capacity(bytes.len() + 1);
    out.extend_from_slice(bytes);
    out.push(0);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Pipe multiplexer (`DebugPipeMux`), `DebugMuxClient`, and `BrowserChannel`
// ---------------------------------------------------------------------------

/// Protocol multiplexing strategy over the single browser debug pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeMode {
    /// Chroma CDP: isolates every client via `Target.attachToBrowserTarget`.
    Cdp,
    /// Junglefox Juggler: single `BrowserHandler` with bootstrap lock and shadow-state replay.
    Juggler,
}

enum RouterCmd {
    OpenBrowserClient {
        reply: oneshot::Sender<Result<DebugMuxClient>>,
    },
    OpenTargetClient {
        kind: String,
        target_id: String,
        reply: oneshot::Sender<Result<DebugMuxClient>>,
    },
    OpenJugglerBootstrapClient {
        reply: oneshot::Sender<Result<DebugMuxClient>>,
    },
    ClientMessage {
        client_id: u64,
        text: String,
    },
}

enum CtrlCmd {
    BrowserClose(oneshot::Sender<()>),
    Shutdown,
}

/// Multi-client async multiplexer attached to a running browser's anonymous debug pipes.
pub struct DebugPipeMux {
    mode: PipeMode,
    alive: Arc<AtomicBool>,
    shutdown_flag: Arc<AtomicBool>,
    cmd_tx: mpsc::Sender<RouterCmd>,
    ctrl_tx: mpsc::UnboundedSender<CtrlCmd>,
    #[cfg(windows)]
    read_handle: std::sync::Mutex<Option<Arc<OwnedWinHandle>>>,
    #[cfg(windows)]
    write_handle: std::sync::Mutex<Option<Arc<OwnedWinHandle>>>,
}

impl fmt::Debug for DebugPipeMux {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DebugPipeMux")
            .field("mode", &self.mode)
            .field("alive", &self.is_alive())
            .finish()
    }
}

impl DebugPipeMux {
    /// Start a multiplexer over Win32 anonymous pipe handles returned by [`spawn_with_debug_pipes`].
    #[cfg(windows)]
    pub fn from_win32_pipes(
        mode: PipeMode,
        parent_read: OwnedWinHandle,
        parent_write: OwnedWinHandle,
    ) -> Result<Self> {
        use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};

        let alive = Arc::new(AtomicBool::new(true));
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let read_arc = Arc::new(parent_read);
        let write_arc = Arc::new(parent_write);

        let (inbound_tx, inbound_rx) = mpsc::channel::<String>(PIPE_IO_QUEUE_CAP);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(PIPE_IO_QUEUE_CAP);

        // Blocking pipe reader thread: ReadFile(64 KiB) -> NulFrameDecoder -> bounded tokio channel.
        let r_handle = Arc::clone(&read_arc);
        let r_alive = Arc::clone(&alive);
        let r_shut = Arc::clone(&shutdown_flag);
        std::thread::Builder::new()
            .name("kameleo-pipe-rx".into())
            .spawn(move || {
                let mut raw = vec![0u8; 64 * 1024];
                let mut decoder = NulFrameDecoder::new(MAX_PIPE_FRAME_BYTES);
                let mut frames: Vec<String> = Vec::with_capacity(8);
                while !r_shut.load(Ordering::SeqCst) {
                    let mut n: u32 = 0;
                    let ok = unsafe {
                        ReadFile(
                            r_handle.raw(),
                            raw.as_mut_ptr(),
                            raw.len() as u32,
                            &mut n,
                            std::ptr::null_mut(),
                        )
                    };
                    if ok == 0 || n == 0 {
                        break;
                    }
                    frames.clear();
                    if let Err(err) = decoder.push(&raw[..n as usize], &mut frames) {
                        tracing::error!("Debug pipe reader protocol violation: {err}; shutting down mux");
                        break;
                    }
                    for frame in frames.drain(..) {
                        if inbound_tx.blocking_send(frame).is_err() {
                            r_alive.store(false, Ordering::SeqCst);
                            return;
                        }
                    }
                }
                r_alive.store(false, Ordering::SeqCst);
            })
            .map_err(|e| anyhow!("failed to spawn debug pipe reader thread: {e}"))?;

        // Blocking pipe writer thread: drains pre-framed NUL-terminated buffers into WriteFile.
        let w_handle = Arc::clone(&write_arc);
        let w_alive = Arc::clone(&alive);
        let w_shut = Arc::clone(&shutdown_flag);
        if let Err(e) = std::thread::Builder::new()
            .name("kameleo-pipe-tx".into())
            .spawn(move || {
                while let Some(frame) = outbound_rx.blocking_recv() {
                    if w_shut.load(Ordering::SeqCst) {
                        break;
                    }
                    let mut off = 0usize;
                    while off < frame.len() {
                        if w_shut.load(Ordering::SeqCst) {
                            w_alive.store(false, Ordering::SeqCst);
                            return;
                        }
                        let chunk = (frame.len() - off).min(u32::MAX as usize) as u32;
                        let mut written: u32 = 0;
                        let ok = unsafe {
                            WriteFile(
                                w_handle.raw(),
                                frame.as_ptr().add(off),
                                chunk,
                                &mut written,
                                std::ptr::null_mut(),
                            )
                        };
                        if ok == 0 || written == 0 {
                            w_alive.store(false, Ordering::SeqCst);
                            return;
                        }
                        off += written as usize;
                    }
                }
                w_alive.store(false, Ordering::SeqCst);
            })
        {
            alive.store(false, Ordering::SeqCst);
            shutdown_flag.store(true, Ordering::SeqCst);
            cancel_win32_io(&read_arc);
            bail!("failed to spawn debug pipe writer thread: {e}");
        }

        Ok(Self::spawn_router(
            mode,
            alive,
            shutdown_flag,
            inbound_rx,
            outbound_tx,
            Some(read_arc),
            Some(write_arc),
        ))
    }

    /// Start a multiplexer over in-memory async channels (for deterministic cross-platform tests).
    pub fn from_channels(
        mode: PipeMode,
        inbound_rx: mpsc::Receiver<String>,
        outbound_tx: mpsc::Sender<Vec<u8>>,
    ) -> Self {
        let alive = Arc::new(AtomicBool::new(true));
        let shutdown_flag = Arc::new(AtomicBool::new(false));
        Self::spawn_router(
            mode,
            alive,
            shutdown_flag,
            inbound_rx,
            outbound_tx,
            #[cfg(windows)]
            None,
            #[cfg(windows)]
            None,
        )
    }

    fn spawn_router(
        mode: PipeMode,
        alive: Arc<AtomicBool>,
        shutdown_flag: Arc<AtomicBool>,
        inbound_rx: mpsc::Receiver<String>,
        outbound_tx: mpsc::Sender<Vec<u8>>,
        #[cfg(windows)] read_handle: Option<Arc<OwnedWinHandle>>,
        #[cfg(windows)] write_handle: Option<Arc<OwnedWinHandle>>,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel::<RouterCmd>(ROUTER_CMD_CAP);
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<CtrlCmd>();
        let (disconnect_tx, disconnect_rx) = mpsc::unbounded_channel::<u64>();

        let r_alive = Arc::clone(&alive);
        let r_cmd_tx = cmd_tx.clone();
        #[cfg(windows)]
        let r_read = read_handle.clone();
        #[cfg(windows)]
        let r_write = write_handle.clone();
        let r_shut = Arc::clone(&shutdown_flag);

        tokio::spawn(async move {
            match mode {
                PipeMode::Cdp => {
                    run_cdp_router(
                        inbound_rx,
                        outbound_tx,
                        cmd_rx,
                        ctrl_rx,
                        disconnect_rx,
                        r_cmd_tx,
                        disconnect_tx,
                    )
                    .await;
                }
                PipeMode::Juggler => {
                    run_juggler_router(
                        inbound_rx,
                        outbound_tx,
                        cmd_rx,
                        ctrl_rx,
                        disconnect_rx,
                        r_cmd_tx,
                        disconnect_tx,
                    )
                    .await;
                }
            }
            r_alive.store(false, Ordering::SeqCst);
            r_shut.store(true, Ordering::SeqCst);
            #[cfg(windows)]
            {
                if let Some(rh) = r_read {
                    cancel_win32_io(&rh);
                }
                if let Some(wh) = r_write {
                    cancel_win32_io(&wh);
                }
            }
        });

        Self {
            mode,
            alive,
            shutdown_flag,
            cmd_tx,
            ctrl_tx,
            #[cfg(windows)]
            read_handle: std::sync::Mutex::new(read_handle),
            #[cfg(windows)]
            write_handle: std::sync::Mutex::new(write_handle),
        }
    }

    /// Protocol mode (`Cdp` or `Juggler`).
    pub fn mode(&self) -> PipeMode {
        self.mode
    }

    /// `true` while the pipe I/O threads and router task remain active.
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst) && !self.shutdown_flag.load(Ordering::SeqCst)
    }

    /// Open a dedicated browser-level multiplexed client (5s attach timeout for CDP).
    pub async fn open_browser_client(&self) -> Result<DebugMuxClient> {
        self.open_browser_client_with_timeout(DEFAULT_ATTACH_TIMEOUT)
            .await
    }

    /// Open a dedicated browser-level multiplexed client with an explicit attach timeout.
    pub async fn open_browser_client_with_timeout(
        &self,
        timeout_dur: Duration,
    ) -> Result<DebugMuxClient> {
        if !self.is_alive() {
            bail!("debug pipe is closed");
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        tokio::time::timeout(
            timeout_dur,
            self.cmd_tx
                .send(RouterCmd::OpenBrowserClient { reply: reply_tx }),
        )
        .await
        .map_err(|_| anyhow!("timed out queuing debug pipe client open"))?
        .map_err(|_| anyhow!("debug pipe router is closed"))?;
        tokio::time::timeout(timeout_dur, reply_rx)
            .await
            .map_err(|_| anyhow!("timed out waiting for debug pipe browser session attach"))?
            .map_err(|_| anyhow!("debug pipe closed during browser session attach"))?
    }

    /// Open a dedicated target-level multiplexed client (`kind == "browser"` delegates to
    /// [`Self::open_browser_client`]; other kinds run `Target.attachToTarget` in CDP mode).
    pub async fn open_target_client(&self, kind: &str, target_id: &str) -> Result<DebugMuxClient> {
        if !self.is_alive() {
            bail!("debug pipe is closed");
        }
        if self.mode == PipeMode::Juggler {
            bail!("Junglefox Juggler protocol does not support CDP target channels");
        }
        if kind == "browser" {
            return self.open_browser_client().await;
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        tokio::time::timeout(
            DEFAULT_ATTACH_TIMEOUT,
            self.cmd_tx.send(RouterCmd::OpenTargetClient {
                kind: kind.to_string(),
                target_id: target_id.to_string(),
                reply: reply_tx,
            }),
        )
        .await
        .map_err(|_| anyhow!("timed out queuing debug pipe target open"))?
        .map_err(|_| anyhow!("debug pipe router is closed"))?;
        tokio::time::timeout(DEFAULT_ATTACH_TIMEOUT, reply_rx)
            .await
            .map_err(|_| anyhow!("timed out waiting for Target.attachToTarget on debug pipe"))?
            .map_err(|_| anyhow!("debug pipe closed during Target.attachToTarget"))?
    }

    /// Open the privileged one-shot Juggler bootstrap client (permitted to send the initial
    /// `Browser.enable` with engine security `userPrefs`).
    pub async fn open_juggler_bootstrap_client(&self) -> Result<DebugMuxClient> {
        if self.mode != PipeMode::Juggler {
            bail!("open_juggler_bootstrap_client is only valid for Juggler pipe mux");
        }
        if !self.is_alive() {
            bail!("debug pipe is closed");
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(RouterCmd::OpenJugglerBootstrapClient { reply: reply_tx })
            .await
            .map_err(|_| anyhow!("debug pipe router is closed"))?;
        reply_rx
            .await
            .map_err(|_| anyhow!("debug pipe closed opening bootstrap client"))?
    }

    /// Enqueue a graceful `Browser.close` directly on the root pipe (used by `stop_profile`).
    pub async fn send_browser_close(&self) -> Result<()> {
        if !self.is_alive() {
            return Ok(());
        }
        let (ack_tx, ack_rx) = oneshot::channel();
        if self.ctrl_tx.send(CtrlCmd::BrowserClose(ack_tx)).is_err() {
            return Ok(());
        }
        let _ = tokio::time::timeout(Duration::from_millis(1000), ack_rx).await;
        Ok(())
    }

    /// Shut down the multiplexer immediately, dropping the browser write end and cancelling
    /// any pending synchronous `ReadFile`/`WriteFile` on Windows. Idempotent and safe inside `Drop`.
    pub fn shutdown(&self) {
        self.alive.store(false, Ordering::SeqCst);
        let was_shut = self.shutdown_flag.swap(true, Ordering::SeqCst);
        let _ = self.ctrl_tx.send(CtrlCmd::Shutdown);
        #[cfg(windows)]
        if !was_shut {
            // Take and drop our Arc clones after CancelIoEx so parent pipe ends close promptly
            // once the I/O threads unwind, without ever racing CloseHandle against CancelIoEx.
            if let Some(rh) = self
                .read_handle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                cancel_win32_io(&rh);
            }
            if let Some(wh) = self
                .write_handle
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                cancel_win32_io(&wh);
            }
        }
        #[cfg(not(windows))]
        let _ = was_shut;
    }
}

impl Drop for DebugPipeMux {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(windows)]
fn cancel_win32_io(handle: &OwnedWinHandle) {
    use windows_sys::Win32::System::IO::CancelIoEx;
    unsafe {
        let _ = CancelIoEx(handle.raw(), std::ptr::null());
    }
}

// ---------------------------------------------------------------------------
// Outbound pipe helper shared by both routers (deadlock-free bounded queue)
// ---------------------------------------------------------------------------

struct OutboundPipe {
    tx: mpsc::Sender<Vec<u8>>,
    ctrl_queue: VecDeque<Vec<u8>>,
    overflowed: bool,
}

impl OutboundPipe {
    fn new(tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            tx,
            ctrl_queue: VecDeque::new(),
            overflowed: false,
        }
    }

    fn flush_ctrl(&mut self) -> bool {
        while let Some(front) = self.ctrl_queue.front() {
            if self.tx.capacity() == 0 {
                break;
            }
            match self.tx.try_send(front.clone()) {
                Ok(()) => {
                    self.ctrl_queue.pop_front();
                }
                Err(mpsc::error::TrySendError::Full(_)) => break,
                Err(mpsc::error::TrySendError::Closed(_)) => return false,
            }
        }
        true
    }

    fn enqueue(&mut self, frame: Vec<u8>) -> bool {
        if self.ctrl_queue.is_empty() {
            match self.tx.try_send(frame) {
                Ok(()) => return true,
                Err(mpsc::error::TrySendError::Closed(_)) => return false,
                Err(mpsc::error::TrySendError::Full(f)) => {
                    if self.ctrl_queue.len() >= MAX_PENDING_CTRL_FRAMES {
                        self.overflowed = true;
                        return false;
                    }
                    self.ctrl_queue.push_back(f);
                    return true;
                }
            }
        }
        if self.ctrl_queue.len() >= MAX_PENDING_CTRL_FRAMES {
            self.overflowed = true;
            return false;
        }
        self.ctrl_queue.push_back(frame);
        true
    }

    fn send_json(&mut self, val: &Value) -> bool {
        let s = val.to_string();
        match encode_nul_frame(&s, MAX_PIPE_FRAME_BYTES) {
            Ok(bytes) => self.enqueue(bytes),
            Err(e) => {
                tracing::warn!("Dropping invalid outbound pipe JSON frame: {e}");
                true
            }
        }
    }

    fn can_accept_client_cmd(&self) -> bool {
        self.ctrl_queue.is_empty() && self.tx.capacity() > 0
    }

    fn needs_capacity_wakeup(&self) -> bool {
        !self.ctrl_queue.is_empty() || self.tx.capacity() == 0
    }
}

// ---------------------------------------------------------------------------
// Mode A — Chroma `CdpPipeMux` router
// ---------------------------------------------------------------------------

struct CdpClientEntry {
    root_sid: String,
    tx: mpsc::Sender<Message>,
    pending_count: usize,
}

enum CdpMethodTag {
    Attach { parent_sid: String },
    Detach { target_sid: Option<String> },
    Other,
}

enum CdpPending {
    OpenClient {
        reply: oneshot::Sender<Result<DebugMuxClient>>,
    },
    Client {
        client_id: u64,
        orig_id: Value,
        tag: CdpMethodTag,
    },
}

struct CdpRouterState {
    next_wire_id: u64,
    next_client_id: u64,
    clients: HashMap<u64, CdpClientEntry>,
    session_owners: HashMap<String, u64>,
    session_parent: HashMap<String, String>,
    pending: HashMap<u64, CdpPending>,
    cmd_tx: mpsc::Sender<RouterCmd>,
    disconnect_tx: mpsc::UnboundedSender<u64>,
}

impl CdpRouterState {
    fn new(
        cmd_tx: mpsc::Sender<RouterCmd>,
        disconnect_tx: mpsc::UnboundedSender<u64>,
    ) -> Self {
        Self {
            next_wire_id: 1,
            next_client_id: 1,
            clients: HashMap::new(),
            session_owners: HashMap::new(),
            session_parent: HashMap::new(),
            pending: HashMap::new(),
            cmd_tx,
            disconnect_tx,
        }
    }

    fn alloc_wire_id(&mut self) -> u64 {
        let id = self.next_wire_id;
        self.next_wire_id = self.next_wire_id.wrapping_add(1).max(1);
        id
    }

    fn alloc_client_id(&mut self) -> u64 {
        let id = self.next_client_id;
        self.next_client_id = self.next_client_id.wrapping_add(1).max(1);
        id
    }

    fn remove_session_tree(&mut self, owner: u64, root: &str) {
        let mut stack = vec![root.to_string()];
        while let Some(sid) = stack.pop() {
            if self.session_owners.get(&sid) != Some(&owner) {
                continue;
            }
            self.session_owners.remove(&sid);
            self.session_parent.remove(&sid);
            let children: Vec<String> = self
                .session_parent
                .iter()
                .filter_map(|(child, parent)| (parent == &sid).then(|| child.clone()))
                .collect();
            stack.extend(children);
        }
    }

    fn disconnect_client(&mut self, client_id: u64, send_detach: bool, out: &mut OutboundPipe) -> bool {
        let Some(entry) = self.clients.remove(&client_id) else {
            return true;
        };
        let owned_sids: Vec<String> = self
            .session_owners
            .iter()
            .filter_map(|(sid, &owner)| (owner == client_id).then(|| sid.clone()))
            .collect();
        for sid in owned_sids {
            self.session_owners.remove(&sid);
            self.session_parent.remove(&sid);
        }
        self.pending.retain(|_, p| {
            !matches!(p, CdpPending::Client { client_id: cid, .. } if *cid == client_id)
        });
        drop(entry.tx);
        if send_detach {
            let wid = self.alloc_wire_id();
            return out.send_json(&json!({
                "id": wid,
                "method": "Target.detachFromTarget",
                "params": { "sessionId": entry.root_sid }
            }));
        }
        true
    }

    fn deliver_to_client(&mut self, client_id: u64, text: String, out: &mut OutboundPipe) -> bool {
        let send_res = self
            .clients
            .get(&client_id)
            .map(|c| c.tx.try_send(Message::Text(text.into())));
        match send_res {
            Some(Ok(())) => true,
            Some(Err(_)) => {
                tracing::debug!("Disconnecting slow/closed CDP pipe mux client {client_id}");
                self.disconnect_client(client_id, true, out)
            }
            None => true,
        }
    }

    fn send_synthetic_error(
        &mut self,
        client_id: u64,
        orig_id: Option<Value>,
        code: i64,
        message: &str,
        out: &mut OutboundPipe,
    ) -> bool {
        let payload = match orig_id {
            Some(id) => json!({ "id": id, "error": { "code": code, "message": message } }),
            None => json!({ "error": { "code": code, "message": message } }),
        };
        self.deliver_to_client(client_id, payload.to_string(), out)
    }

    fn handle_cmd(&mut self, cmd: RouterCmd, out: &mut OutboundPipe) -> bool {
        match cmd {
            RouterCmd::OpenBrowserClient { reply } => {
                let wid = self.alloc_wire_id();
                self.pending.insert(wid, CdpPending::OpenClient { reply });
                out.send_json(&json!({
                    "id": wid,
                    "method": "Target.attachToBrowserTarget",
                    "params": {}
                }))
            }
            RouterCmd::OpenTargetClient {
                kind,
                target_id,
                reply,
            } => {
                let wid = self.alloc_wire_id();
                self.pending.insert(wid, CdpPending::OpenClient { reply });
                if kind == "browser" {
                    out.send_json(&json!({
                        "id": wid,
                        "method": "Target.attachToBrowserTarget",
                        "params": {}
                    }))
                } else {
                    out.send_json(&json!({
                        "id": wid,
                        "method": "Target.attachToTarget",
                        "params": { "targetId": target_id, "flatten": true }
                    }))
                }
            }
            RouterCmd::OpenJugglerBootstrapClient { reply } => {
                let _ = reply.send(Err(anyhow!("not a Juggler pipe mux")));
                true
            }
            RouterCmd::ClientMessage { client_id, text } => {
                let Some(root_sid) = self.clients.get(&client_id).map(|c| c.root_sid.clone()) else {
                    return true;
                };
                if text.len() > MAX_PIPE_FRAME_BYTES || text.as_bytes().contains(&0) {
                    return self.send_synthetic_error(
                        client_id,
                        None,
                        -32600,
                        "Invalid Request: frame exceeds limit or contains NUL",
                        out,
                    );
                }
                let mut obj = match serde_json::from_str::<Value>(&text) {
                    Ok(Value::Object(m)) => m,
                    _ => {
                        return self.send_synthetic_error(
                            client_id,
                            None,
                            -32700,
                            "Parse error: expected JSON object",
                            out,
                        );
                    }
                };
                let orig_id = match obj.get("id") {
                    Some(v) if !v.is_null() => v.clone(),
                    _ => {
                        return self.send_synthetic_error(
                            client_id,
                            None,
                            -32600,
                            "Invalid Request: missing non-null id",
                            out,
                        );
                    }
                };
                let method = match obj.get("method").and_then(Value::as_str) {
                    Some(m) if !m.is_empty() => m.to_string(),
                    _ => {
                        return self.send_synthetic_error(
                            client_id,
                            Some(orig_id),
                            -32600,
                            "Invalid Request: missing method",
                            out,
                        );
                    }
                };

                // Enforce strict per-client session ownership on outer `sessionId`.
                let effective_sid = match obj.get("sessionId") {
                    None | Some(Value::Null) => {
                        obj.insert("sessionId".into(), Value::String(root_sid.clone()));
                        root_sid.clone()
                    }
                    Some(Value::String(s)) if s.is_empty() => {
                        obj.insert("sessionId".into(), Value::String(root_sid.clone()));
                        root_sid.clone()
                    }
                    Some(Value::String(s)) => {
                        if self.session_owners.get(s.as_str()) != Some(&client_id) {
                            return self.send_synthetic_error(
                                client_id,
                                Some(orig_id),
                                -32001,
                                "Session with given id not found.",
                                out,
                            );
                        }
                        s.clone()
                    }
                    Some(_) => {
                        return self.send_synthetic_error(
                            client_id,
                            Some(orig_id),
                            -32001,
                            "Session with given id not found.",
                            out,
                        );
                    }
                };

                // Defense-in-depth: block cross-client `Target.detachFromTarget({ sessionId })`
                // and accidental detachment of the client's synthetic root session.
                let tag = match method.as_str() {
                    "Target.attachToTarget" | "Target.attachToBrowserTarget" => {
                        CdpMethodTag::Attach {
                            parent_sid: effective_sid,
                        }
                    }
                    "Target.detachFromTarget" => {
                        let target_sid = obj
                            .get("params")
                            .and_then(|p| p.get("sessionId"))
                            .and_then(Value::as_str)
                            .map(str::to_string);
                        if let Some(ref tsid) = target_sid {
                            if tsid == &root_sid
                                || self
                                    .session_owners
                                    .get(tsid.as_str())
                                    .is_some_and(|&owner| owner != client_id)
                            {
                                return self.send_synthetic_error(
                                    client_id,
                                    Some(orig_id),
                                    -32001,
                                    "Session with given id not found.",
                                    out,
                                );
                            }
                        }
                        CdpMethodTag::Detach { target_sid }
                    }
                    _ => CdpMethodTag::Other,
                };

                if let Some(c) = self.clients.get_mut(&client_id) {
                    if c.pending_count >= MAX_PENDING_PER_CLIENT {
                        tracing::warn!("Disconnecting CDP pipe mux client {client_id}: too many in-flight commands");
                        return self.disconnect_client(client_id, true, out);
                    }
                    c.pending_count += 1;
                } else {
                    return true;
                }

                let wid = self.alloc_wire_id();
                obj.insert("id".into(), Value::from(wid));
                self.pending.insert(
                    wid,
                    CdpPending::Client {
                        client_id,
                        orig_id,
                        tag,
                    },
                );
                out.send_json(&Value::Object(obj))
            }
        }
    }

    fn handle_inbound(&mut self, text: String, out: &mut OutboundPipe) -> bool {
        let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(&text) else {
            return true;
        };

        // Response path (`id` present and non-null).
        if let Some(wid) = obj.get("id").and_then(Value::as_u64) {
            let Some(pending) = self.pending.remove(&wid) else {
                return true;
            };
            match pending {
                CdpPending::OpenClient { reply } => {
                    if let Some(err) = obj.get("error") {
                        let _ = reply.send(Err(anyhow!("CDP pipe attach failed: {err}")));
                        return true;
                    }
                    let Some(root_sid) = obj
                        .get("result")
                        .and_then(|r| r.get("sessionId"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                    else {
                        let _ = reply.send(Err(anyhow!(
                            "CDP pipe attach reply missing result.sessionId"
                        )));
                        return true;
                    };
                    let client_id = self.alloc_client_id();
                    let (tx, rx) = mpsc::channel(CLIENT_QUEUE_CAP);
                    let client = DebugMuxClient::new(
                        client_id,
                        rx,
                        self.cmd_tx.clone(),
                        self.disconnect_tx.clone(),
                    );
                    if reply.send(Ok(client)).is_err() {
                        // Caller timed out/dropped before attach completed: immediately detach
                        // so no orphaned browser session leaks inside Chrome.
                        let dwid = self.alloc_wire_id();
                        return out.send_json(&json!({
                            "id": dwid,
                            "method": "Target.detachFromTarget",
                            "params": { "sessionId": root_sid }
                        }));
                    }
                    self.session_owners.insert(root_sid.clone(), client_id);
                    self.clients.insert(
                        client_id,
                        CdpClientEntry {
                            root_sid,
                            tx,
                            pending_count: 0,
                        },
                    );
                    return true;
                }
                CdpPending::Client {
                    client_id,
                    orig_id,
                    tag,
                } => {
                    let Some(root_sid) = self.clients.get_mut(&client_id).map(|c| {
                        c.pending_count = c.pending_count.saturating_sub(1);
                        c.root_sid.clone()
                    }) else {
                        return true;
                    };
                    let is_ok = obj.get("error").is_none();
                    if is_ok {
                        match tag {
                            CdpMethodTag::Attach { parent_sid } => {
                                if let Some(new_sid) = obj
                                    .get("result")
                                    .and_then(|r| r.get("sessionId"))
                                    .and_then(Value::as_str)
                                    .filter(|s| !s.is_empty())
                                {
                                    self.session_owners.insert(new_sid.to_string(), client_id);
                                    self.session_parent.insert(new_sid.to_string(), parent_sid);
                                }
                            }
                            CdpMethodTag::Detach {
                                target_sid: Some(dsid),
                            } => {
                                if dsid != root_sid {
                                    self.remove_session_tree(client_id, &dsid);
                                }
                            }
                            _ => {}
                        }
                    }
                    obj.insert("id".into(), orig_id);
                    if obj.get("sessionId").and_then(Value::as_str) == Some(root_sid.as_str()) {
                        obj.remove("sessionId");
                    }
                    return self.deliver_to_client(client_id, Value::Object(obj).to_string(), out);
                }
            }
        }

        // Event path (`method` present, no `id`).
        let method = obj
            .get("method")
            .and_then(Value::as_str)
            .map(str::to_string);
        let outer_sid = obj
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_string);

        let Some(osid) = outer_sid else {
            // Root-level event (no outer `sessionId`): never broadcast to isolated clients.
            // If Chrome notifies that a target client's own root session was detached (e.g. tab closed),
            // close that target client cleanly.
            if method.as_deref() == Some("Target.detachedFromTarget") {
                if let Some(dsid) = obj
                    .get("params")
                    .and_then(|p| p.get("sessionId"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
                {
                    if let Some(&owner) = self.session_owners.get(&dsid) {
                        if self
                            .clients
                            .get(&owner)
                            .is_some_and(|c| c.root_sid == dsid)
                        {
                            return self.disconnect_client(owner, false, out);
                        }
                    }
                }
            }
            return true;
        };

        let Some(&owner) = self.session_owners.get(&osid) else {
            return true;
        };
        let Some(root_sid) = self.clients.get(&owner).map(|c| c.root_sid.clone()) else {
            return true;
        };

        if method.as_deref() == Some("Target.attachedToTarget") {
            if let Some(child_sid) = obj
                .get("params")
                .and_then(|p| p.get("sessionId"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                self.session_owners.insert(child_sid.to_string(), owner);
                self.session_parent.insert(child_sid.to_string(), osid.clone());
            }
        }

        let detached_sid = if method.as_deref() == Some("Target.detachedFromTarget") {
            obj.get("params")
                .and_then(|p| p.get("sessionId"))
                .and_then(Value::as_str)
                .map(str::to_string)
        } else {
            None
        };

        if osid == root_sid {
            obj.remove("sessionId");
        }
        if !self.deliver_to_client(owner, Value::Object(obj).to_string(), out) {
            return false;
        }
        if let Some(dsid) = detached_sid {
            if dsid == root_sid {
                return self.disconnect_client(owner, false, out);
            }
            self.remove_session_tree(owner, &dsid);
        }
        true
    }
}

async fn run_cdp_router(
    mut inbound_rx: mpsc::Receiver<String>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    mut cmd_rx: mpsc::Receiver<RouterCmd>,
    mut ctrl_rx: mpsc::UnboundedReceiver<CtrlCmd>,
    mut disconnect_rx: mpsc::UnboundedReceiver<u64>,
    cmd_tx_handle: mpsc::Sender<RouterCmd>,
    disconnect_tx_handle: mpsc::UnboundedSender<u64>,
) {
    let mut state = CdpRouterState::new(cmd_tx_handle, disconnect_tx_handle);
    let tx_reserve = outbound_tx.clone();
    let mut out = OutboundPipe::new(outbound_tx);

    loop {
        if !out.flush_ctrl() {
            break;
        }
        let accept_cmd = out.can_accept_client_cmd();
        let wait_cap = out.needs_capacity_wakeup();
        tokio::select! {
            biased;
            ctrl = ctrl_rx.recv() => {
                match ctrl {
                    Some(CtrlCmd::Shutdown) | None => break,
                    Some(CtrlCmd::BrowserClose(ack)) => {
                        let wid = state.alloc_wire_id();
                        let _ = out.send_json(&json!({
                            "id": wid,
                            "method": "Browser.close",
                            "params": {}
                        }));
                        let _ = out.flush_ctrl();
                        let _ = ack.send(());
                    }
                }
            }
            cid = disconnect_rx.recv() => {
                if let Some(cid) = cid {
                    if !state.disconnect_client(cid, true, &mut out) {
                        break;
                    }
                }
            }
            frame = inbound_rx.recv() => {
                match frame {
                    Some(text) => {
                        if !state.handle_inbound(text, &mut out) {
                            break;
                        }
                    }
                    None => break,
                }
            }
            cmd = cmd_rx.recv(), if accept_cmd => {
                match cmd {
                    Some(c) => {
                        if !state.handle_cmd(c, &mut out) {
                            break;
                        }
                    }
                    None => break,
                }
            }
            permit = tx_reserve.reserve(), if wait_cap => {
                match permit {
                    Ok(p) => {
                        if let Some(frame) = out.ctrl_queue.pop_front() {
                            p.send(frame);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    if out.overflowed {
        tracing::error!("CDP debug pipe outbound control queue overflowed; terminating mux");
    }
}

// ---------------------------------------------------------------------------
// Mode B — Junglefox `JugglerPipeMux` router (shadow-state replay)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct JugglerFrameState {
    frame_id: String,
    attached_params: Value,
    navigation_committed: Option<Value>,
    dom_content_loaded: Option<Value>,
    loaded: Option<Value>,
}

struct JugglerClientEntry {
    allow_bootstrap_enable: bool,
    subscribed_targets: bool,
    pending_count: usize,
    tx: mpsc::Sender<Message>,
}

struct JugglerPending {
    client_id: u64,
    orig_id: Value,
}

struct JugglerRouterState {
    next_wire_id: u64,
    next_client_id: u64,
    bootstrapped: bool,
    clients: HashMap<u64, JugglerClientEntry>,
    pending: HashMap<u64, JugglerPending>,
    /// Ordered `(session_id, Browser.attachedToTarget params)`.
    targets: Vec<(String, Value)>,
    /// Sessions that have emitted `Page.ready` (mandatory for Playwright `FFPage._reportAsNew()`).
    ready_sessions: HashSet<String>,
    /// Ordered per-session frame state (`Page.frameAttached` order preserved).
    frames: HashMap<String, Vec<JugglerFrameState>>,
    /// Per-session live `Runtime.executionContextCreated` params.
    exec_contexts: HashMap<String, Vec<Value>>,
    cmd_tx: mpsc::Sender<RouterCmd>,
    disconnect_tx: mpsc::UnboundedSender<u64>,
}

impl JugglerRouterState {
    fn new(
        cmd_tx: mpsc::Sender<RouterCmd>,
        disconnect_tx: mpsc::UnboundedSender<u64>,
    ) -> Self {
        Self {
            next_wire_id: 1,
            next_client_id: 1,
            bootstrapped: false,
            clients: HashMap::new(),
            pending: HashMap::new(),
            targets: Vec::new(),
            ready_sessions: HashSet::new(),
            frames: HashMap::new(),
            exec_contexts: HashMap::new(),
            cmd_tx,
            disconnect_tx,
        }
    }

    fn alloc_wire_id(&mut self) -> u64 {
        let id = self.next_wire_id;
        self.next_wire_id = self.next_wire_id.wrapping_add(1).max(1);
        id
    }

    fn alloc_client_id(&mut self) -> u64 {
        let id = self.next_client_id;
        self.next_client_id = self.next_client_id.wrapping_add(1).max(1);
        id
    }

    /// Disconnect a single Juggler client without EVER closing the browser pipe
    /// (pipe EOF triggers `Browser.close` inside `Juggler.js`).
    fn disconnect_client(&mut self, client_id: u64) {
        self.clients.remove(&client_id);
        self.pending.retain(|_, p| p.client_id != client_id);
    }

    fn deliver_to_client(&mut self, client_id: u64, text: String) {
        let send_res = self
            .clients
            .get(&client_id)
            .map(|c| c.tx.try_send(Message::Text(text.into())));
        if matches!(send_res, Some(Err(_))) {
            tracing::debug!("Disconnecting slow/closed Juggler pipe mux client {client_id}");
            self.disconnect_client(client_id);
        }
    }

    fn send_synthetic_error(
        &mut self,
        client_id: u64,
        orig_id: Option<Value>,
        code: i64,
        message: &str,
    ) {
        let payload = match orig_id {
            Some(id) => json!({ "id": id, "error": { "code": code, "message": message } }),
            None => json!({ "error": { "code": code, "message": message } }),
        };
        self.deliver_to_client(client_id, payload.to_string());
    }

    fn is_main_frame(f: &JugglerFrameState) -> bool {
        match f.attached_params.get("parentFrameId") {
            None | Some(Value::Null) => true,
            Some(Value::String(s)) => s.is_empty(),
            _ => false,
        }
    }

    fn has_target(&self, sid: &str) -> bool {
        self.targets.iter().any(|(s, _)| s == sid)
    }

    /// Build the ordered shadow-state replay strictly bounded to at most `max_events` messages
    /// so synchronous replay before the `Browser.enable` `{}` ack can never overflow `client.tx`.
    ///
    /// Priority allocation across live targets:
    /// 1. Every target's minimal coherent skeleton (`Browser.attachedToTarget` + main-frame
    ///    `Page.frameAttached` + `Page.ready` if ready).
    /// 2. Main-frame `navigationCommitted`, `DOMContentLoaded`/`load`, and execution contexts.
    /// 3. Subframes whose parent is also included (preserving parent-before-child ordering for
    ///    Playwright `FrameManager`), their nav/lifecycle, and remaining execution contexts.
    fn replay_shadow_state(&self, max_events: usize) -> Vec<String> {
        if max_events == 0 || self.targets.is_empty() {
            return Vec::new();
        }
        struct FramePlan {
            attach: bool,
            nav: bool,
            dcl: bool,
            load: bool,
        }
        struct TargetPlan {
            included: bool,
            main_idx: Option<usize>,
            frames: Vec<FramePlan>,
            ecs: Vec<bool>,
        }

        let mut remaining = max_events;
        let mut plans: Vec<TargetPlan> = self
            .targets
            .iter()
            .map(|(sid, _)| {
                let flen = self.frames.get(sid).map_or(0, Vec::len);
                let eclen = self.exec_contexts.get(sid).map_or(0, Vec::len);
                let main_idx = self.frames.get(sid).and_then(|fl| {
                    fl.iter()
                        .position(Self::is_main_frame)
                        .or_else(|| (!fl.is_empty()).then_some(0))
                });
                TargetPlan {
                    included: false,
                    main_idx,
                    frames: (0..flen)
                        .map(|_| FramePlan {
                            attach: false,
                            nav: false,
                            dcl: false,
                            load: false,
                        })
                        .collect(),
                    ecs: vec![false; eclen],
                }
            })
            .collect();

        // Pass 1: essential skeleton per target (never emit a target without its Page.ready if ready).
        for (ti, (sid, _)) in self.targets.iter().enumerate() {
            let plan = &mut plans[ti];
            let has_main = plan.main_idx.is_some();
            let has_ready = self.ready_sessions.contains(sid);
            let min_cost = 1 + usize::from(has_main) + usize::from(has_ready);
            if remaining < min_cost {
                continue;
            }
            remaining -= min_cost;
            plan.included = true;
            if let Some(mi) = plan.main_idx {
                plan.frames[mi].attach = true;
            }
        }

        // Pass 2: main-frame navigation, lifecycle, and main-frame execution contexts.
        for (ti, (sid, _)) in self.targets.iter().enumerate() {
            if !plans[ti].included || remaining == 0 {
                continue;
            }
            let Some(mi) = plans[ti].main_idx else {
                continue;
            };
            let Some(frame_list) = self.frames.get(sid) else {
                continue;
            };
            let mf = &frame_list[mi];
            if mf.navigation_committed.is_some() && remaining > 0 {
                plans[ti].frames[mi].nav = true;
                remaining -= 1;
            }
            if mf.dom_content_loaded.is_some() && remaining > 0 {
                plans[ti].frames[mi].dcl = true;
                remaining -= 1;
            }
            if mf.loaded.is_some() && remaining > 0 {
                plans[ti].frames[mi].load = true;
                remaining -= 1;
            }
            if let Some(ecs) = self.exec_contexts.get(sid) {
                for (ei, ec) in ecs.iter().enumerate() {
                    if remaining == 0 {
                        break;
                    }
                    if ec.pointer("/auxData/frameId").and_then(Value::as_str)
                        == Some(mf.frame_id.as_str())
                    {
                        plans[ti].ecs[ei] = true;
                        remaining -= 1;
                    }
                }
            }
        }

        // Pass 3: parent-consistent subframes, their nav/lifecycle, and remaining execution contexts.
        for (ti, (sid, _)) in self.targets.iter().enumerate() {
            if !plans[ti].included || remaining == 0 {
                continue;
            }
            let mut included_fids: HashSet<&str> = HashSet::new();
            if let Some(frame_list) = self.frames.get(sid) {
                if let Some(mi) = plans[ti].main_idx {
                    included_fids.insert(frame_list[mi].frame_id.as_str());
                }
                for (fi, f) in frame_list.iter().enumerate() {
                    if remaining == 0 {
                        break;
                    }
                    if plans[ti].frames[fi].attach {
                        continue;
                    }
                    let parent_ok = match f.attached_params.get("parentFrameId") {
                        None | Some(Value::Null) => true,
                        Some(Value::String(p)) if p.is_empty() => true,
                        Some(Value::String(p)) => included_fids.contains(p.as_str()),
                        _ => false,
                    };
                    if !parent_ok {
                        continue;
                    }
                    plans[ti].frames[fi].attach = true;
                    included_fids.insert(f.frame_id.as_str());
                    remaining -= 1;
                    if f.navigation_committed.is_some() && remaining > 0 {
                        plans[ti].frames[fi].nav = true;
                        remaining -= 1;
                    }
                    if f.dom_content_loaded.is_some() && remaining > 0 {
                        plans[ti].frames[fi].dcl = true;
                        remaining -= 1;
                    }
                    if f.loaded.is_some() && remaining > 0 {
                        plans[ti].frames[fi].load = true;
                        remaining -= 1;
                    }
                }
            }
            if let Some(ecs) = self.exec_contexts.get(sid) {
                for (ei, ec) in ecs.iter().enumerate() {
                    if remaining == 0 {
                        break;
                    }
                    if plans[ti].ecs[ei] {
                        continue;
                    }
                    let frame_ok = match ec.pointer("/auxData/frameId").and_then(Value::as_str) {
                        None | Some("") => true,
                        Some(fid) => included_fids.contains(fid),
                    };
                    if frame_ok {
                        plans[ti].ecs[ei] = true;
                        remaining -= 1;
                    }
                }
            }
        }

        // Pass 4: emit in exact Juggler replay order per included target.
        let mut msgs = Vec::with_capacity(max_events - remaining);
        for (ti, (sid, attached_params)) in self.targets.iter().enumerate() {
            let plan = &plans[ti];
            if !plan.included {
                continue;
            }
            // 1. Browser.attachedToTarget
            msgs.push(
                json!({
                    "method": "Browser.attachedToTarget",
                    "params": attached_params
                })
                .to_string(),
            );
            // 2. Included frames' Page.frameAttached + Page.navigationCommitted
            if let Some(frame_list) = self.frames.get(sid) {
                for (fi, f) in frame_list.iter().enumerate() {
                    if !plan.frames[fi].attach {
                        continue;
                    }
                    msgs.push(
                        json!({
                            "method": "Page.frameAttached",
                            "sessionId": sid,
                            "params": f.attached_params
                        })
                        .to_string(),
                    );
                    if plan.frames[fi].nav {
                        if let Some(ref nav) = f.navigation_committed {
                            msgs.push(
                                json!({
                                    "method": "Page.navigationCommitted",
                                    "sessionId": sid,
                                    "params": nav
                                })
                                .to_string(),
                            );
                        }
                    }
                }
            }
            // 3. Included Runtime.executionContextCreated
            if let Some(ecs) = self.exec_contexts.get(sid) {
                for (ei, ec) in ecs.iter().enumerate() {
                    if plan.ecs[ei] {
                        msgs.push(
                            json!({
                                "method": "Runtime.executionContextCreated",
                                "sessionId": sid,
                                "params": ec
                            })
                            .to_string(),
                        );
                    }
                }
            }
            // 4. Included frames' Page.eventFired (DOMContentLoaded, load)
            if let Some(frame_list) = self.frames.get(sid) {
                for (fi, f) in frame_list.iter().enumerate() {
                    if !plan.frames[fi].attach {
                        continue;
                    }
                    if plan.frames[fi].dcl {
                        if let Some(ref dcl) = f.dom_content_loaded {
                            msgs.push(
                                json!({
                                    "method": "Page.eventFired",
                                    "sessionId": sid,
                                    "params": dcl
                                })
                                .to_string(),
                            );
                        }
                    }
                    if plan.frames[fi].load {
                        if let Some(ref ld) = f.loaded {
                            msgs.push(
                                json!({
                                    "method": "Page.eventFired",
                                    "sessionId": sid,
                                    "params": ld
                                })
                                .to_string(),
                            );
                        }
                    }
                }
            }
            // 5. Page.ready (mandatory for Playwright FFPage._reportAsNew())
            if self.ready_sessions.contains(sid) {
                msgs.push(
                    json!({
                        "method": "Page.ready",
                        "sessionId": sid,
                        "params": {}
                    })
                    .to_string(),
                );
            }
        }
        msgs
    }

    fn update_shadow_state(&mut self, obj: &serde_json::Map<String, Value>) {
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            return;
        };
        let params = obj.get("params");
        let outer_sid = obj.get("sessionId").and_then(Value::as_str);

        match method {
            "Browser.attachedToTarget" => {
                if let Some(p) = params {
                    if let Some(sid) = p.get("sessionId").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                        if let Some((_, existing)) = self.targets.iter_mut().find(|(s, _)| s == sid) {
                            *existing = p.clone();
                        } else {
                            if self.targets.len() >= MAX_JUGGLER_SHADOW_TARGETS {
                                let (old_sid, _) = self.targets.remove(0);
                                self.ready_sessions.remove(&old_sid);
                                self.frames.remove(&old_sid);
                                self.exec_contexts.remove(&old_sid);
                            }
                            self.targets.push((sid.to_string(), p.clone()));
                        }
                    }
                }
            }
            "Browser.detachedFromTarget" => {
                if let Some(sid) = params.and_then(|p| p.get("sessionId")).and_then(Value::as_str) {
                    self.targets.retain(|(s, _)| s != sid);
                    self.ready_sessions.remove(sid);
                    self.frames.remove(sid);
                    self.exec_contexts.remove(sid);
                }
            }
            "Page.ready" => {
                if let Some(sid) = outer_sid.filter(|s| !s.is_empty()) {
                    if self.has_target(sid) {
                        self.ready_sessions.insert(sid.to_string());
                    }
                }
            }
            "Page.frameAttached" => {
                if let (Some(sid), Some(p)) = (outer_sid.filter(|s| !s.is_empty()), params) {
                    if !self.has_target(sid) {
                        return;
                    }
                    if let Some(fid) = p.get("frameId").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                        let mut evicted_fid: Option<String> = None;
                        let list = self.frames.entry(sid.to_string()).or_default();
                        if let Some(existing) = list.iter_mut().find(|f| f.frame_id == fid) {
                            existing.attached_params = p.clone();
                        } else {
                            if list.len() >= MAX_JUGGLER_SHADOW_PER_SESSION {
                                // Preserve the tab's main frame (index 0 / null parentFrameId) on iframe churn.
                                let evict_idx = list
                                    .iter()
                                    .position(|f| !Self::is_main_frame(f))
                                    .unwrap_or(if list.len() > 1 { 1 } else { 0 });
                                evicted_fid = Some(list.remove(evict_idx).frame_id);
                            }
                            list.push(JugglerFrameState {
                                frame_id: fid.to_string(),
                                attached_params: p.clone(),
                                navigation_committed: None,
                                dom_content_loaded: None,
                                loaded: None,
                            });
                        }
                        if let Some(efid) = evicted_fid {
                            if let Some(ecs) = self.exec_contexts.get_mut(sid) {
                                ecs.retain(|ec| {
                                    ec.pointer("/auxData/frameId").and_then(Value::as_str)
                                        != Some(efid.as_str())
                                });
                            }
                        }
                    }
                }
            }
            "Page.frameDetached" => {
                if let (Some(sid), Some(fid)) = (
                    outer_sid,
                    params.and_then(|p| p.get("frameId")).and_then(Value::as_str),
                ) {
                    if let Some(list) = self.frames.get_mut(sid) {
                        list.retain(|f| f.frame_id != fid);
                    }
                    if let Some(ecs) = self.exec_contexts.get_mut(sid) {
                        ecs.retain(|ec| ec.pointer("/auxData/frameId").and_then(Value::as_str) != Some(fid));
                    }
                }
            }
            "Page.navigationStarted" => {
                if let (Some(sid), Some(fid)) = (
                    outer_sid,
                    params.and_then(|p| p.get("frameId")).and_then(Value::as_str),
                ) {
                    if let Some(list) = self.frames.get_mut(sid) {
                        if let Some(f) = list.iter_mut().find(|f| f.frame_id == fid) {
                            f.dom_content_loaded = None;
                            f.loaded = None;
                        }
                    }
                }
            }
            "Page.navigationCommitted" => {
                if let (Some(sid), Some(p)) = (outer_sid, params) {
                    if let Some(fid) = p.get("frameId").and_then(Value::as_str) {
                        if let Some(list) = self.frames.get_mut(sid) {
                            if let Some(f) = list.iter_mut().find(|f| f.frame_id == fid) {
                                f.navigation_committed = Some(p.clone());
                            }
                        }
                    }
                }
            }
            "Page.eventFired" => {
                if let (Some(sid), Some(p)) = (outer_sid, params) {
                    let fid = p.get("frameId").and_then(Value::as_str);
                    let name = p.get("name").and_then(Value::as_str);
                    if let (Some(fid), Some(name)) = (fid, name) {
                        if let Some(list) = self.frames.get_mut(sid) {
                            if let Some(f) = list.iter_mut().find(|f| f.frame_id == fid) {
                                match name {
                                    "DOMContentLoaded" => f.dom_content_loaded = Some(p.clone()),
                                    "load" => f.loaded = Some(p.clone()),
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
            "Runtime.executionContextCreated" => {
                if let (Some(sid), Some(p)) = (outer_sid.filter(|s| !s.is_empty()), params) {
                    if !self.has_target(sid) {
                        return;
                    }
                    let main_fid = self.frames.get(sid).and_then(|fl| {
                        fl.iter()
                            .find(|f| Self::is_main_frame(f))
                            .or_else(|| fl.first())
                            .map(|f| f.frame_id.clone())
                    });
                    let ec_id = p.get("executionContextId");
                    let list = self.exec_contexts.entry(sid.to_string()).or_default();
                    if let Some(id_val) = ec_id {
                        if let Some(existing) = list.iter_mut().find(|e| e.get("executionContextId") == Some(id_val)) {
                            *existing = p.clone();
                            return;
                        }
                    }
                    if list.len() >= MAX_JUGGLER_SHADOW_PER_SESSION {
                        let evict_idx = main_fid
                            .as_deref()
                            .and_then(|mfid| {
                                list.iter().position(|e| {
                                    e.pointer("/auxData/frameId").and_then(Value::as_str)
                                        != Some(mfid)
                                })
                            })
                            .unwrap_or(0);
                        list.remove(evict_idx);
                    }
                    list.push(p.clone());
                }
            }
            "Runtime.executionContextDestroyed" => {
                if let (Some(sid), Some(ec_id)) = (
                    outer_sid,
                    params.and_then(|p| p.get("executionContextId")),
                ) {
                    if let Some(list) = self.exec_contexts.get_mut(sid) {
                        list.retain(|e| e.get("executionContextId") != Some(ec_id));
                    }
                }
            }
            "Runtime.executionContextsCleared" => {
                if let Some(sid) = outer_sid {
                    if let Some(fid) = params.and_then(|p| p.get("frameId")).and_then(Value::as_str) {
                        if let Some(list) = self.exec_contexts.get_mut(sid) {
                            list.retain(|e| e.pointer("/auxData/frameId").and_then(Value::as_str) != Some(fid));
                        }
                    } else {
                        self.exec_contexts.remove(sid);
                    }
                }
            }
            _ => {}
        }
    }

    fn register_client(
        &mut self,
        allow_bootstrap_enable: bool,
        reply: oneshot::Sender<Result<DebugMuxClient>>,
    ) {
        let client_id = self.alloc_client_id();
        let (tx, rx) = mpsc::channel(CLIENT_QUEUE_CAP);
        let client = DebugMuxClient::new(
            client_id,
            rx,
            self.cmd_tx.clone(),
            self.disconnect_tx.clone(),
        );
        if reply.send(Ok(client)).is_ok() {
            self.clients.insert(
                client_id,
                JugglerClientEntry {
                    allow_bootstrap_enable,
                    subscribed_targets: false,
                    pending_count: 0,
                    tx,
                },
            );
        }
    }

    fn handle_cmd(&mut self, cmd: RouterCmd, out: &mut OutboundPipe) -> bool {
        match cmd {
            RouterCmd::OpenBrowserClient { reply } => {
                self.register_client(false, reply);
                true
            }
            RouterCmd::OpenJugglerBootstrapClient { reply } => {
                self.register_client(true, reply);
                true
            }
            RouterCmd::OpenTargetClient { reply, .. } => {
                let _ = reply.send(Err(anyhow!(
                    "Junglefox Juggler protocol does not support CDP target channels"
                )));
                true
            }
            RouterCmd::ClientMessage { client_id, text } => {
                let Some((allow_bootstrap, already_subscribed)) = self
                    .clients
                    .get(&client_id)
                    .map(|c| (c.allow_bootstrap_enable, c.subscribed_targets))
                else {
                    return true;
                };
                if text.len() > MAX_PIPE_FRAME_BYTES || text.as_bytes().contains(&0) {
                    self.send_synthetic_error(
                        client_id,
                        None,
                        -32600,
                        "Invalid Request: frame exceeds limit or contains NUL",
                    );
                    return true;
                }
                let mut obj = match serde_json::from_str::<Value>(&text) {
                    Ok(Value::Object(m)) => m,
                    _ => {
                        self.send_synthetic_error(
                            client_id,
                            None,
                            -32700,
                            "Parse error: expected JSON object",
                        );
                        return true;
                    }
                };
                let orig_id = match obj.get("id") {
                    Some(v) if !v.is_null() => v.clone(),
                    _ => {
                        self.send_synthetic_error(
                            client_id,
                            None,
                            -32600,
                            "Invalid Request: missing non-null id",
                        );
                        return true;
                    }
                };
                let method = match obj.get("method").and_then(Value::as_str) {
                    Some(m) if !m.is_empty() => m.to_string(),
                    _ => {
                        self.send_synthetic_error(
                            client_id,
                            Some(orig_id),
                            -32600,
                            "Invalid Request: missing method",
                        );
                        return true;
                    }
                };

                if method == "Browser.enable" {
                    let attach = obj
                        .get("params")
                        .and_then(|p| p.get("attachToDefaultContext"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);

                    if !self.bootstrapped {
                        // First `Browser.enable`: only the engine's bootstrap client may pass `userPrefs`.
                        if !allow_bootstrap {
                            if let Some(params_obj) = obj.get_mut("params").and_then(Value::as_object_mut) {
                                params_obj.retain(|k, _| !k.eq_ignore_ascii_case("userPrefs"));
                            }
                            if attach {
                                if let Some(c) = self.clients.get_mut(&client_id) {
                                    c.subscribed_targets = true;
                                }
                            }
                        }
                        self.bootstrapped = true;
                    } else {
                        // Post-bootstrap: NEVER forward external `userPrefs` (security invariant #11);
                        // instead replay shadow state synchronously (bounded to current queue capacity
                        // minus 1 slot reserved for the `{}` ack so replay never self-evicts).
                        if attach && !already_subscribed {
                            let max_replay = if let Some(c) = self.clients.get_mut(&client_id) {
                                c.subscribed_targets = true;
                                c.tx.capacity().saturating_sub(1)
                            } else {
                                return true;
                            };
                            for ev in self.replay_shadow_state(max_replay) {
                                self.deliver_to_client(client_id, ev);
                                if !self.clients.contains_key(&client_id) {
                                    return true;
                                }
                            }
                        }
                        let ack = json!({ "id": orig_id, "result": {} }).to_string();
                        self.deliver_to_client(client_id, ack);
                        return true;
                    }
                }

                if let Some(c) = self.clients.get_mut(&client_id) {
                    if c.pending_count >= MAX_PENDING_PER_CLIENT {
                        tracing::warn!("Disconnecting Juggler pipe mux client {client_id}: too many in-flight commands");
                        self.disconnect_client(client_id);
                        return true;
                    }
                    c.pending_count += 1;
                } else {
                    return true;
                }

                let wid = self.alloc_wire_id();
                obj.insert("id".into(), Value::from(wid));
                self.pending.insert(wid, JugglerPending { client_id, orig_id });
                out.send_json(&Value::Object(obj))
            }
        }
    }

    fn handle_inbound(&mut self, text: String) {
        let Ok(Value::Object(mut obj)) = serde_json::from_str::<Value>(&text) else {
            return;
        };

        // Response path (`id` present and non-null).
        if let Some(wid) = obj.get("id").and_then(Value::as_u64) {
            if let Some(p) = self.pending.remove(&wid) {
                if let Some(c) = self.clients.get_mut(&p.client_id) {
                    c.pending_count = c.pending_count.saturating_sub(1);
                } else {
                    return;
                }
                obj.insert("id".into(), p.orig_id);
                self.deliver_to_client(p.client_id, Value::Object(obj).to_string());
            }
            return;
        }

        // Event path: update shadow state first, then fan out ONLY to subscribed clients.
        self.update_shadow_state(&obj);
        let subscribers: Vec<u64> = self
            .clients
            .iter()
            .filter_map(|(&cid, c)| c.subscribed_targets.then_some(cid))
            .collect();
        for cid in subscribers {
            self.deliver_to_client(cid, text.clone());
        }
    }
}

async fn run_juggler_router(
    mut inbound_rx: mpsc::Receiver<String>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    mut cmd_rx: mpsc::Receiver<RouterCmd>,
    mut ctrl_rx: mpsc::UnboundedReceiver<CtrlCmd>,
    mut disconnect_rx: mpsc::UnboundedReceiver<u64>,
    cmd_tx_handle: mpsc::Sender<RouterCmd>,
    disconnect_tx_handle: mpsc::UnboundedSender<u64>,
) {
    let mut state = JugglerRouterState::new(cmd_tx_handle, disconnect_tx_handle);
    let tx_reserve = outbound_tx.clone();
    let mut out = OutboundPipe::new(outbound_tx);

    loop {
        if !out.flush_ctrl() {
            break;
        }
        let accept_cmd = out.can_accept_client_cmd();
        let wait_cap = out.needs_capacity_wakeup();
        tokio::select! {
            biased;
            ctrl = ctrl_rx.recv() => {
                match ctrl {
                    Some(CtrlCmd::Shutdown) | None => break,
                    Some(CtrlCmd::BrowserClose(ack)) => {
                        let wid = state.alloc_wire_id();
                        let _ = out.send_json(&json!({
                            "id": wid,
                            "method": "Browser.close",
                            "params": {}
                        }));
                        let _ = out.flush_ctrl();
                        let _ = ack.send(());
                    }
                }
            }
            cid = disconnect_rx.recv() => {
                if let Some(cid) = cid {
                    state.disconnect_client(cid);
                }
            }
            frame = inbound_rx.recv() => {
                match frame {
                    Some(text) => state.handle_inbound(text),
                    None => break,
                }
            }
            cmd = cmd_rx.recv(), if accept_cmd => {
                match cmd {
                    Some(c) => {
                        if !state.handle_cmd(c, &mut out) {
                            break;
                        }
                    }
                    None => break,
                }
            }
            permit = tx_reserve.reserve(), if wait_cap => {
                match permit {
                    Ok(p) => {
                        if let Some(frame) = out.ctrl_queue.pop_front() {
                            p.send(frame);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }

    if out.overflowed {
        tracing::error!("Juggler debug pipe outbound control queue overflowed; terminating mux");
    }
}

// ---------------------------------------------------------------------------
// DebugMuxClient (Stream + Sink<Message, Error = tungstenite::Error> + Unpin)
// ---------------------------------------------------------------------------

type ReserveFuture = Pin<Box<dyn Future<Output = std::result::Result<mpsc::OwnedPermit<RouterCmd>, ()>> + Send>>;

enum SinkState {
    Idle,
    Reserving(ReserveFuture),
    Ready(mpsc::OwnedPermit<RouterCmd>),
    Closed,
}

/// Virtual WebSocket-like client attached to a [`DebugPipeMux`].
pub struct DebugMuxClient {
    client_id: u64,
    rx: mpsc::Receiver<Message>,
    cmd_tx: mpsc::Sender<RouterCmd>,
    disconnect_tx: mpsc::UnboundedSender<u64>,
    sink_state: SinkState,
    disconnected: bool,
}

impl fmt::Debug for DebugMuxClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DebugMuxClient")
            .field("client_id", &self.client_id)
            .field("disconnected", &self.disconnected)
            .finish()
    }
}

impl DebugMuxClient {
    fn new(
        client_id: u64,
        rx: mpsc::Receiver<Message>,
        cmd_tx: mpsc::Sender<RouterCmd>,
        disconnect_tx: mpsc::UnboundedSender<u64>,
    ) -> Self {
        Self {
            client_id,
            rx,
            cmd_tx,
            disconnect_tx,
            sink_state: SinkState::Idle,
            disconnected: false,
        }
    }

    fn notify_disconnect(&mut self) {
        if !self.disconnected {
            self.disconnected = true;
            self.sink_state = SinkState::Closed;
            let _ = self.disconnect_tx.send(self.client_id);
        }
    }

    /// Close this multiplexed client cleanly (for parity with `WebSocketStream::close`).
    pub async fn close(&mut self, _msg: Option<CloseFrame>) -> std::result::Result<(), tungstenite::Error> {
        self.notify_disconnect();
        Ok(())
    }
}

impl Drop for DebugMuxClient {
    fn drop(&mut self) {
        self.notify_disconnect();
    }
}

impl Stream for DebugMuxClient {
    type Item = std::result::Result<Message, tungstenite::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.disconnected {
            return Poll::Ready(None);
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(msg)) => Poll::Ready(Some(Ok(msg))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Sink<Message> for DebugMuxClient {
    type Error = tungstenite::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        if self.disconnected {
            return Poll::Ready(Err(tungstenite::Error::ConnectionClosed));
        }
        loop {
            match &mut self.sink_state {
                SinkState::Ready(_) => return Poll::Ready(Ok(())),
                SinkState::Closed => return Poll::Ready(Err(tungstenite::Error::ConnectionClosed)),
                SinkState::Idle => match self.cmd_tx.clone().try_reserve_owned() {
                    Ok(permit) => {
                        self.sink_state = SinkState::Ready(permit);
                        return Poll::Ready(Ok(()));
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        self.sink_state = SinkState::Closed;
                        return Poll::Ready(Err(tungstenite::Error::ConnectionClosed));
                    }
                    Err(mpsc::error::TrySendError::Full(tx)) => {
                        let fut: ReserveFuture =
                            Box::pin(async move { tx.reserve_owned().await.map_err(|_| ()) });
                        self.sink_state = SinkState::Reserving(fut);
                    }
                },
                SinkState::Reserving(fut) => match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(permit)) => {
                        self.sink_state = SinkState::Ready(permit);
                        return Poll::Ready(Ok(()));
                    }
                    Poll::Ready(Err(())) => {
                        self.sink_state = SinkState::Closed;
                        return Poll::Ready(Err(tungstenite::Error::ConnectionClosed));
                    }
                    Poll::Pending => return Poll::Pending,
                },
            }
        }
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> std::result::Result<(), Self::Error> {
        let state = std::mem::replace(&mut self.sink_state, SinkState::Idle);
        let permit = match state {
            SinkState::Ready(p) => p,
            other => {
                self.sink_state = other;
                return Err(tungstenite::Error::ConnectionClosed);
            }
        };
        match item {
            Message::Text(txt) => {
                let s = txt.to_string();
                if s.len() > MAX_PIPE_FRAME_BYTES || s.as_bytes().contains(&0) {
                    return Err(tungstenite::Error::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "debug pipe message exceeds 64 MiB or contains embedded NUL",
                    )));
                }
                permit.send(RouterCmd::ClientMessage {
                    client_id: self.client_id,
                    text: s,
                });
                Ok(())
            }
            Message::Close(_) => {
                drop(permit);
                self.notify_disconnect();
                Ok(())
            }
            Message::Ping(_) | Message::Pong(_) | Message::Frame(_) => {
                drop(permit);
                Ok(())
            }
            Message::Binary(_) => {
                drop(permit);
                Err(tungstenite::Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "binary WebSocket frames are unsupported on JSON debug pipes",
                )))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        self.notify_disconnect();
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// BrowserChannel (unified WebSocket / Pipe transport)
// ---------------------------------------------------------------------------

/// Unified browser automation channel abstracting legacy loopback WebSocket (`Ws`)
/// and portless anonymous debug pipe (`Pipe`).
pub enum BrowserChannel {
    Ws(Box<WebSocketStream<MaybeTlsStream<TcpStream>>>),
    Pipe(DebugMuxClient),
}

impl fmt::Debug for BrowserChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ws(_) => f.write_str("BrowserChannel::Ws(..)"),
            Self::Pipe(c) => f.debug_tuple("BrowserChannel::Pipe").field(c).finish(),
        }
    }
}

impl BrowserChannel {
    /// `true` when backed by a portless debug pipe multiplexer.
    pub fn is_pipe(&self) -> bool {
        matches!(self, Self::Pipe(_))
    }

    /// Gracefully close the underlying channel (matches `WebSocketStream::close` signature).
    pub async fn close(&mut self, msg: Option<CloseFrame>) -> std::result::Result<(), tungstenite::Error> {
        match self {
            Self::Ws(ws) => ws.close(msg).await,
            Self::Pipe(client) => client.close(msg).await,
        }
    }
}

impl Stream for BrowserChannel {
    type Item = std::result::Result<Message, tungstenite::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match &mut *self {
            Self::Ws(ws) => Pin::new(&mut **ws).poll_next(cx),
            Self::Pipe(client) => Pin::new(client).poll_next(cx),
        }
    }
}

impl Sink<Message> for BrowserChannel {
    type Error = tungstenite::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        match &mut *self {
            Self::Ws(ws) => Pin::new(&mut **ws).poll_ready(cx),
            Self::Pipe(client) => Pin::new(client).poll_ready(cx),
        }
    }

    fn start_send(mut self: Pin<&mut Self>, item: Message) -> std::result::Result<(), Self::Error> {
        match &mut *self {
            Self::Ws(ws) => Pin::new(&mut **ws).start_send(item),
            Self::Pipe(client) => Pin::new(client).start_send(item),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        match &mut *self {
            Self::Ws(ws) => Pin::new(&mut **ws).poll_flush(cx),
            Self::Pipe(client) => Pin::new(client).poll_flush(cx),
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        match &mut *self {
            Self::Ws(ws) => Pin::new(&mut **ws).poll_close(cx),
            Self::Pipe(client) => Pin::new(client).poll_close(cx),
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};

    async fn recv_wire_json(rx: &mut mpsc::Receiver<Vec<u8>>) -> Value {
        let raw = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("timed out waiting for outbound pipe frame")
            .expect("outbound pipe closed unexpectedly");
        assert_eq!(raw.last().copied(), Some(0), "pipe frame must end with NUL");
        let txt = std::str::from_utf8(&raw[..raw.len() - 1]).expect("valid utf-8");
        serde_json::from_str(txt).expect("valid json")
    }

    async fn recv_client_json(client: &mut DebugMuxClient) -> Value {
        let msg = tokio::time::timeout(Duration::from_secs(2), client.next())
            .await
            .expect("timed out waiting for client msg")
            .expect("client stream ended unexpectedly")
            .expect("client stream error");
        match msg {
            Message::Text(t) => serde_json::from_str(&t).expect("valid client json"),
            other => panic!("expected Text frame, got {other:?}"),
        }
    }

    #[test]
    fn crt_reserved2_layout_is_49_bytes_on_64bit() {
        let flags = [
            CRT_FLAG_DEV,
            CRT_FLAG_PIPE,
            CRT_FLAG_PIPE,
            CRT_FLAG_PIPE,
            CRT_FLAG_PIPE,
        ];
        let handles: [isize; 5] = [0x10, 0x20, 0x30, 0x1122_3344, 0x5566_7788];
        let buf = build_crt_reserved2(flags, handles);
        let ptr_sz = std::mem::size_of::<usize>();
        assert_eq!(buf.len(), 4 + 5 + 5 * ptr_sz);
        if ptr_sz == 8 {
            assert_eq!(buf.len(), 49);
        }
        assert_eq!(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]), 5);
        assert_eq!(&buf[4..9], &[0x41, 0x09, 0x09, 0x09, 0x09]);
        for (i, expected) in handles.iter().enumerate() {
            let off = 9 + i * ptr_sz;
            let mut raw = [0u8; std::mem::size_of::<usize>()];
            raw.copy_from_slice(&buf[off..off + ptr_sz]);
            assert_eq!(usize::from_le_bytes(raw), *expected as usize);
        }
    }

    #[test]
    fn dedup_handle_list_strips_sentinels_and_duplicates() {
        let got = build_dedup_handle_list(&[0, 0x10, -1, 0x20, 0x10, 0x30, 0, -1, 0x20]);
        assert_eq!(got, vec![0x10, 0x20, 0x30]);
    }

    #[test]
    fn windows_command_line_and_env_block_quoting_and_safety() {
        let exe = Path::new(r"C:\Program Files\Kameleo\chrome.exe");
        let args = vec![
            "--remote-debugging-pipe".to_string(),
            r#"--user-data-dir=C:\My Profiles\a "b"\"#.to_string(),
            "".to_string(),
        ];
        let wide = build_windows_command_line(exe, &args).unwrap();
        assert_eq!(wide.last().copied(), Some(0));
        let rendered = String::from_utf16(&wide[..wide.len() - 1]).unwrap();
        assert!(rendered.starts_with(r#""C:\Program Files\Kameleo\chrome.exe" --remote-debugging-pipe "#));
        assert!(rendered.ends_with(r#" """#));
        assert!(rendered.contains(r#"\""#));

        // Embedded NUL fails closed.
        assert!(build_windows_command_line(exe, &["bad\0arg".into()]).is_err());

        // Environment block deduplicates case-insensitively and terminates with double NUL.
        let base = vec![
            (OsString::from("Path"), OsString::from("C:\\Windows")),
            (OsString::from("MOZ_NO_REMOTE"), OsString::from("0")),
        ];
        let overrides = vec![
            ("moz_no_remote".to_string(), "1".to_string()),
            ("MOZ_LAUNCHER_PROCESS".to_string(), "0".to_string()),
        ];
        let env = build_windows_env_block_from(base, &overrides).unwrap();
        assert_eq!(&env[env.len() - 2..], &[0, 0]);
        let entries: Vec<String> = env[..env.len() - 2]
            .split(|&u| u == 0)
            .map(|s| String::from_utf16(s).unwrap())
            .collect();
        assert_eq!(
            entries,
            vec![
                "MOZ_LAUNCHER_PROCESS=0",
                "moz_no_remote=1",
                "Path=C:\\Windows",
            ]
        );
        assert!(build_windows_env_block_from(Vec::new(), &[("BAD=KEY".into(), "1".into())]).is_err());
        assert!(build_windows_env_block_from(Vec::new(), &[("K".into(), "v\0x".into())]).is_err());
    }

    #[test]
    fn nul_frame_decoder_handles_chunk_splits_empty_frames_and_oversize_guard() {
        let mut dec = NulFrameDecoder::new(16);
        let mut out = Vec::new();
        dec.push(b"{\"a\":", &mut out).unwrap();
        assert!(out.is_empty());
        assert_eq!(dec.buffered_len(), 5);

        dec.push(b"1}\0\0{\"b\":2}\0part", &mut out).unwrap();
        assert_eq!(out, vec![r#"{"a":1}"#, r#"{"b":2}"#]);
        assert_eq!(dec.buffered_len(), 4);

        // Exact cap (16 bytes) succeeds.
        out.clear();
        dec.push(b"567890123456\0", &mut out).unwrap();
        assert_eq!(out, vec!["part567890123456"]);

        // 17 bytes (> 16 cap) rejected immediately before accumulating unbounded data.
        out.clear();
        let err = dec.push(b"12345678901234567", &mut out);
        assert!(err.is_err());
        assert_eq!(dec.buffered_len(), 0);

        // Split oversize (10 + 7 > 16) also rejected.
        dec.push(b"1234567890", &mut out).unwrap();
        assert!(dec.push(b"1234567\0", &mut out).is_err());
        assert_eq!(dec.buffered_len(), 0);

        // Outbound encoder rejects embedded NUL and oversize.
        assert_eq!(encode_nul_frame("{}", 16).unwrap(), b"{}\0");
        assert!(encode_nul_frame("a\0b", 16).is_err());
        assert!(encode_nul_frame("12345678901234567", 16).is_err());
    }

    #[test]
    fn debug_transport_resolution_precedence() {
        // Windows (pipe_supported = true): default Pipe.
        assert_eq!(DebugTransport::resolve_for_platform(None, None, true), DebugTransport::Pipe);
        assert_eq!(DebugTransport::resolve_for_platform(Some(""), None, true), DebugTransport::Pipe);
        assert_eq!(DebugTransport::resolve_for_platform(Some("PORT"), None, true), DebugTransport::Port);
        assert_eq!(DebugTransport::resolve_for_platform(Some(" pipe "), None, true), DebugTransport::Pipe);
        // Invalid profile string falls back to default Pipe.
        assert_eq!(DebugTransport::resolve_for_platform(Some("bogus"), None, true), DebugTransport::Pipe);
        // Env override wins over per-profile setting.
        assert_eq!(DebugTransport::resolve_for_platform(Some("pipe"), Some("port"), true), DebugTransport::Port);
        assert_eq!(DebugTransport::resolve_for_platform(Some("port"), Some("PIPE"), true), DebugTransport::Pipe);
        // Invalid env override is ignored in favor of profile setting.
        assert_eq!(DebugTransport::resolve_for_platform(Some("port"), Some("invalid"), true), DebugTransport::Port);
        // Non-Windows (pipe_supported = false): always Port.
        assert_eq!(DebugTransport::resolve_for_platform(Some("pipe"), Some("pipe"), false), DebugTransport::Port);
    }

    #[tokio::test]
    async fn cdp_pipe_mux_isolates_sessions_remaps_negative_ids_and_detaches_on_drop() {
        let (in_tx, in_rx) = mpsc::channel::<String>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let mux = DebugPipeMux::from_channels(PipeMode::Cdp, in_rx, out_tx);

        // Open client 1 -> expect Target.attachToBrowserTarget on root pipe.
        let open1 = tokio::spawn({
            let cmd_tx = mux.cmd_tx.clone();
            async move {
                let (rtx, rrx) = oneshot::channel();
                cmd_tx.send(RouterCmd::OpenBrowserClient { reply: rtx }).await.unwrap();
                rrx.await.unwrap().unwrap()
            }
        });
        let req1 = recv_wire_json(&mut out_rx).await;
        assert_eq!(req1["method"], "Target.attachToBrowserTarget");
        assert!(req1.get("sessionId").is_none());
        in_tx
            .send(json!({"id": req1["id"], "result": {"sessionId": "bs1"}}).to_string())
            .await
            .unwrap();
        let mut c1 = open1.await.unwrap();

        // Open client 2 -> bs2.
        let open2 = tokio::spawn({
            let cmd_tx = mux.cmd_tx.clone();
            async move {
                let (rtx, rrx) = oneshot::channel();
                cmd_tx.send(RouterCmd::OpenBrowserClient { reply: rtx }).await.unwrap();
                rrx.await.unwrap().unwrap()
            }
        });
        let req2 = recv_wire_json(&mut out_rx).await;
        assert_eq!(req2["method"], "Target.attachToBrowserTarget");
        in_tx
            .send(json!({"id": req2["id"], "result": {"sessionId": "bs2"}}).to_string())
            .await
            .unwrap();
        let mut c2 = open2.await.unwrap();

        // Arbitrary negative integer ID & string ID preserved across remapping.
        c1.send(Message::Text(
            json!({"id": -9999, "method": "Browser.getVersion", "params": {}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let wire_v = recv_wire_json(&mut out_rx).await;
        assert_eq!(wire_v["sessionId"], "bs1");
        assert!(wire_v["id"].as_u64().is_some());
        in_tx
            .send(
                json!({"id": wire_v["id"], "sessionId": "bs1", "result": {"product": "Chrome/158"}})
                    .to_string(),
            )
            .await
            .unwrap();
        let resp_v = recv_client_json(&mut c1).await;
        assert_eq!(resp_v["id"], -9999);
        assert!(resp_v.get("sessionId").is_none(), "outer root_sid must be stripped");
        assert_eq!(resp_v["result"]["product"], "Chrome/158");

        // String ID + child session attachment on c1 (`c1_child`).
        c1.send(Message::Text(
            json!({"id": "req-attach", "method": "Target.attachToTarget", "params": {"targetId": "T1", "flatten": true}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let wire_att = recv_wire_json(&mut out_rx).await;
        assert_eq!(wire_att["sessionId"], "bs1");
        in_tx
            .send(
                json!({"id": wire_att["id"], "sessionId": "bs1", "result": {"sessionId": "c1_child"}})
                    .to_string(),
            )
            .await
            .unwrap();
        let resp_att = recv_client_json(&mut c1).await;
        assert_eq!(resp_att["id"], "req-attach");
        assert_eq!(resp_att["result"]["sessionId"], "c1_child");

        // Cross-client session hijack attempt: c2 tries to send command on `c1_child` -> immediate -32001!
        c2.send(Message::Text(
            json!({"id": 77, "sessionId": "c1_child", "method": "Runtime.evaluate", "params": {"expression": "1"}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let err_resp = recv_client_json(&mut c2).await;
        assert_eq!(err_resp["id"], 77);
        assert_eq!(err_resp["error"]["code"], -32001);
        // Zero forwarding to wire!
        assert!(out_rx.try_recv().is_err());

        // Cross-client Target.detachFromTarget attempt: c2 tries to detach `c1_child` -> immediate -32001!
        c2.send(Message::Text(
            json!({"id": 78, "method": "Target.detachFromTarget", "params": {"sessionId": "c1_child"}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let err_det = recv_client_json(&mut c2).await;
        assert_eq!(err_det["id"], 78);
        assert_eq!(err_det["error"]["code"], -32001);
        assert!(out_rx.try_recv().is_err());

        // Event on bs1 (Target.attachedToTarget) auto-registers `c1_auto` and delivers ONLY to c1.
        in_tx
            .send(
                json!({
                    "method": "Target.attachedToTarget",
                    "sessionId": "bs1",
                    "params": {"sessionId": "c1_auto", "targetInfo": {"targetId": "T2", "type": "page"}}
                })
                .to_string(),
            )
            .await
            .unwrap();
        let ev1 = recv_client_json(&mut c1).await;
        assert_eq!(ev1["method"], "Target.attachedToTarget");
        assert!(ev1.get("sessionId").is_none(), "root_sid stripped on event");
        assert_eq!(ev1["params"]["sessionId"], "c1_auto");
        // Verify c2 received NOTHING.
        assert!(tokio::time::timeout(Duration::from_millis(50), c2.next()).await.is_err());

        // Event on `c1_auto` keeps its child `sessionId` and delivers ONLY to c1.
        in_tx
            .send(
                json!({
                    "method": "Page.loadEventFired",
                    "sessionId": "c1_auto",
                    "params": {"timestamp": 1.0}
                })
                .to_string(),
            )
            .await
            .unwrap();
        let ev_child = recv_client_json(&mut c1).await;
        assert_eq!(ev_child["sessionId"], "c1_auto");
        assert_eq!(ev_child["method"], "Page.loadEventFired");

        // Drop c2 -> mux sends Target.detachFromTarget({ sessionId: "bs2" }) on root pipe, c1 stays alive!
        drop(c2);
        let det_wire = recv_wire_json(&mut out_rx).await;
        assert_eq!(det_wire["method"], "Target.detachFromTarget");
        assert_eq!(det_wire["params"]["sessionId"], "bs2");
        assert!(det_wire.get("sessionId").is_none());
        assert!(mux.is_alive());

        // c1 still works cleanly.
        c1.send(Message::Text(
            json!({"id": 2, "sessionId": "c1_auto", "method": "Page.reload", "params": {}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let wire_rel = recv_wire_json(&mut out_rx).await;
        assert_eq!(wire_rel["sessionId"], "c1_auto");
        assert_eq!(wire_rel["method"], "Page.reload");

        mux.shutdown();
    }

    #[tokio::test]
    async fn cdp_target_client_closes_when_root_detached_event_arrives() {
        let (in_tx, in_rx) = mpsc::channel::<String>(32);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
        let mux = Arc::new(DebugPipeMux::from_channels(PipeMode::Cdp, in_rx, out_tx));

        let mux_c = Arc::clone(&mux);
        let open = tokio::spawn(async move { mux_c.open_target_client("page", "PAGE-1").await.unwrap() });
        let req = recv_wire_json(&mut out_rx).await;
        assert_eq!(req["method"], "Target.attachToTarget");
        assert_eq!(req["params"]["targetId"], "PAGE-1");
        assert_eq!(req["params"]["flatten"], true);
        in_tx
            .send(json!({"id": req["id"], "result": {"sessionId": "ps1"}}).to_string())
            .await
            .unwrap();
        let mut page_client = open.await.unwrap();

        // Tab closes -> Chrome emits Target.detachedFromTarget on root pipe with params.sessionId = "ps1".
        in_tx
            .send(json!({"method": "Target.detachedFromTarget", "params": {"sessionId": "ps1"}}).to_string())
            .await
            .unwrap();
        let end = tokio::time::timeout(Duration::from_secs(2), page_client.next())
            .await
            .expect("client should close");
        assert!(end.is_none());
        mux.shutdown();
    }

    #[tokio::test]
    async fn juggler_pipe_mux_bootstraps_once_blocks_user_prefs_and_replays_page_ready() {
        let (in_tx, in_rx) = mpsc::channel::<String>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let mux = DebugPipeMux::from_channels(PipeMode::Juggler, in_rx, out_tx);

        // 1. Engine bootstrap client sends Browser.enable with security userPrefs -> forwarded!
        let mut boot = mux.open_juggler_bootstrap_client().await.unwrap();
        boot.send(Message::Text(
            json!({
                "id": 1,
                "method": "Browser.enable",
                "params": {
                    "attachToDefaultContext": true,
                    "userPrefs": [{"name": "security.fileuri.strict_origin_policy", "value": true}]
                }
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        let wire_boot = recv_wire_json(&mut out_rx).await;
        assert_eq!(wire_boot["method"], "Browser.enable");
        assert_eq!(wire_boot["params"]["attachToDefaultContext"], true);
        assert_eq!(wire_boot["params"]["userPrefs"].as_array().unwrap().len(), 1);

        // Firefox emits target, frame, navigation, execution context, lifecycle events, and Page.ready.
        for ev in [
            json!({"method": "Browser.attachedToTarget", "params": {"sessionId": "s1", "targetInfo": {"targetId": "t1", "type": "page"}}}),
            json!({"method": "Page.frameAttached", "sessionId": "s1", "params": {"frameId": "f1", "parentFrameId": null}}),
            json!({"method": "Page.navigationStarted", "sessionId": "s1", "params": {"frameId": "f1", "url": "https://example.test/"}}),
            json!({"method": "Page.navigationCommitted", "sessionId": "s1", "params": {"frameId": "f1", "url": "https://example.test/"}}),
            json!({"method": "Runtime.executionContextCreated", "sessionId": "s1", "params": {"executionContextId": "ec1", "auxData": {"frameId": "f1"}}}),
            json!({"method": "Page.eventFired", "sessionId": "s1", "params": {"frameId": "f1", "name": "DOMContentLoaded"}}),
            json!({"method": "Page.eventFired", "sessionId": "s1", "params": {"frameId": "f1", "name": "load"}}),
            json!({"method": "Page.ready", "sessionId": "s1", "params": {}}),
        ] {
            in_tx.send(ev.to_string()).await.unwrap();
        }
        in_tx
            .send(json!({"id": wire_boot["id"], "result": {}}).to_string())
            .await
            .unwrap();
        let boot_resp = recv_client_json(&mut boot).await;
        assert_eq!(boot_resp["id"], 1);

        // Disconnect bootstrap client: browser pipe MUST stay open!
        drop(boot);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(mux.is_alive());

        // 2. Later Playwright client connects and attempts to override security userPrefs -> BLOCKED + replayed!
        let mut pw1 = mux.open_browser_client().await.unwrap();
        pw1.send(Message::Text(
            json!({
                "id": -42,
                "method": "Browser.enable",
                "params": {
                    "attachToDefaultContext": true,
                    "userPrefs": [{"name": "security.fileuri.strict_origin_policy", "value": false}]
                }
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

        // Exact replay order BEFORE the Browser.enable response!
        let r1 = recv_client_json(&mut pw1).await;
        assert_eq!(r1["method"], "Browser.attachedToTarget");
        assert_eq!(r1["params"]["sessionId"], "s1");

        let r2 = recv_client_json(&mut pw1).await;
        assert_eq!(r2["method"], "Page.frameAttached");
        assert_eq!(r2["sessionId"], "s1");
        assert_eq!(r2["params"]["frameId"], "f1");

        let r3 = recv_client_json(&mut pw1).await;
        assert_eq!(r3["method"], "Page.navigationCommitted");
        assert_eq!(r3["params"]["url"], "https://example.test/");

        let r4 = recv_client_json(&mut pw1).await;
        assert_eq!(r4["method"], "Runtime.executionContextCreated");
        assert_eq!(r4["params"]["executionContextId"], "ec1");

        let r5 = recv_client_json(&mut pw1).await;
        assert_eq!(r5["method"], "Page.eventFired");
        assert_eq!(r5["params"]["name"], "DOMContentLoaded");

        let r6 = recv_client_json(&mut pw1).await;
        assert_eq!(r6["method"], "Page.eventFired");
        assert_eq!(r6["params"]["name"], "load");

        let r7 = recv_client_json(&mut pw1).await;
        assert_eq!(r7["method"], "Page.ready");
        assert_eq!(r7["sessionId"], "s1");

        let ack = recv_client_json(&mut pw1).await;
        assert_eq!(ack["id"], -42);
        assert_eq!(ack["result"], json!({}));

        // Confirm Browser.enable (with hostile userPrefs) was NOT forwarded to Firefox!
        assert!(out_rx.try_recv().is_err());

        // 3. Unsubscribed cookie client receives ONLY its RPC reply (negative ID preserved), no events!
        let mut cookie_cli = mux.open_browser_client().await.unwrap();
        in_tx
            .send(json!({"method": "Page.eventFired", "sessionId": "s1", "params": {"frameId": "f1", "name": "custom"}}).to_string())
            .await
            .unwrap();
        let live_ev = recv_client_json(&mut pw1).await;
        assert_eq!(live_ev["params"]["name"], "custom");

        cookie_cli
            .send(Message::Text(
                json!({"id": -9999, "method": "Browser.getCookies", "params": {}})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        let wire_ck = recv_wire_json(&mut out_rx).await;
        assert_eq!(wire_ck["method"], "Browser.getCookies");
        in_tx
            .send(json!({"id": wire_ck["id"], "result": {"cookies": []}}).to_string())
            .await
            .unwrap();
        let ck_resp = recv_client_json(&mut cookie_cli).await;
        assert_eq!(ck_resp["id"], -9999);
        assert_eq!(ck_resp["result"], json!({"cookies": []}));

        // Disconnect pw1 -> mux stays alive; 2nd Playwright client can reconnect & get replay again!
        drop(pw1);
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(mux.is_alive());

        let mut pw2 = mux.open_browser_client().await.unwrap();
        pw2.send(Message::Text(
            json!({"id": "pw2-init", "method": "Browser.enable", "params": {"attachToDefaultContext": true}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let mut saw_ready = false;
        for _ in 0..8 {
            let m = recv_client_json(&mut pw2).await;
            if m.get("method").and_then(Value::as_str) == Some("Page.ready") {
                saw_ready = true;
            }
            if m.get("id").and_then(Value::as_str) == Some("pw2-init") {
                break;
            }
        }
        assert!(saw_ready, "reconnecting Juggler client must receive Page.ready replay");

        mux.shutdown();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn win32_anonymous_pipe_roundtrip_and_shutdown_cancels_reader() {
        use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};

        // Simulate Engine <-> Browser pipe pair in-process.
        let (browser_rd, parent_wr) = create_anon_pipe(64 * 1024, true).unwrap();
        let (parent_rd, browser_wr) = create_anon_pipe(64 * 1024, false).unwrap();

        let mux = DebugPipeMux::from_win32_pipes(PipeMode::Juggler, parent_rd, parent_wr).unwrap();
        let mut client = mux.open_browser_client().await.unwrap();

        // Echo helper thread pretending to be Juggler reading FD 3 and writing FD 4.
        let echo = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            let mut n = 0u32;
            let ok = unsafe {
                ReadFile(
                    browser_rd.raw(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut n,
                    std::ptr::null_mut(),
                )
            };
            assert_ne!(ok, 0);
            let txt = std::str::from_utf8(&buf[..(n as usize) - 1]).unwrap();
            let req: Value = serde_json::from_str(txt).unwrap();
            let reply = format!("{}\0", json!({"id": req["id"], "result": {"version": "1.3"}}));
            let mut w = 0u32;
            let wok = unsafe {
                WriteFile(
                    browser_wr.raw(),
                    reply.as_ptr(),
                    reply.len() as u32,
                    &mut w,
                    std::ptr::null_mut(),
                )
            };
            assert_ne!(wok, 0);
            // Keep browser_wr alive briefly to verify shutdown+CancelIoEx doesn't deadlock.
            std::thread::sleep(Duration::from_millis(80));
        });

        client
            .send(Message::Text(
                json!({"id": -7, "method": "Browser.getVersion", "params": {}})
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
        let resp = recv_client_json(&mut client).await;
        assert_eq!(resp["id"], -7);
        assert_eq!(resp["result"]["version"], "1.3");

        mux.shutdown();
        assert!(!mux.is_alive());
        echo.join().unwrap();
    }

    #[tokio::test]
    async fn cdp_pipe_mux_detaches_orphan_session_if_opener_drops() {
        let (in_tx, in_rx) = mpsc::channel::<String>(32);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);
        let mux = DebugPipeMux::from_channels(PipeMode::Cdp, in_rx, out_tx);

        // Start open with tiny timeout so receiver drops before Chrome replies.
        let res = mux
            .open_browser_client_with_timeout(Duration::from_millis(25))
            .await;
        assert!(res.is_err());

        let req = recv_wire_json(&mut out_rx).await;
        assert_eq!(req["method"], "Target.attachToBrowserTarget");

        // Late reply arrives -> router must immediately detach `orphan_bs`.
        in_tx
            .send(json!({"id": req["id"], "result": {"sessionId": "orphan_bs"}}).to_string())
            .await
            .unwrap();
        let det = recv_wire_json(&mut out_rx).await;
        assert_eq!(det["method"], "Target.detachFromTarget");
        assert_eq!(det["params"]["sessionId"], "orphan_bs");
        mux.shutdown();
    }

    #[tokio::test]
    async fn cdp_pipe_mux_evicts_slow_client_without_stalling_healthy_client() {
        let (in_tx, in_rx) = mpsc::channel::<String>(1024);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let mux = Arc::new(DebugPipeMux::from_channels(PipeMode::Cdp, in_rx, out_tx));

        let m1 = Arc::clone(&mux);
        let o1 = tokio::spawn(async move { m1.open_browser_client().await.unwrap() });
        let r1 = recv_wire_json(&mut out_rx).await;
        in_tx
            .send(json!({"id": r1["id"], "result": {"sessionId": "slow_bs"}}).to_string())
            .await
            .unwrap();
        let _slow = o1.await.unwrap(); // intentionally never drained

        let m2 = Arc::clone(&mux);
        let o2 = tokio::spawn(async move { m2.open_browser_client().await.unwrap() });
        let r2 = recv_wire_json(&mut out_rx).await;
        in_tx
            .send(json!({"id": r2["id"], "result": {"sessionId": "fast_bs"}}).to_string())
            .await
            .unwrap();
        let mut fast = o2.await.unwrap();

        // Overflow `_slow`'s bounded 512 queue -> router detaches `slow_bs`.
        for i in 0..(CLIENT_QUEUE_CAP + 4) {
            in_tx
                .send(
                    json!({"method": "Log.entryAdded", "sessionId": "slow_bs", "params": {"n": i}})
                        .to_string(),
                )
                .await
                .unwrap();
        }
        let det = recv_wire_json(&mut out_rx).await;
        assert_eq!(det["method"], "Target.detachFromTarget");
        assert_eq!(det["params"]["sessionId"], "slow_bs");

        // Healthy `fast` client keeps working uninterrupted.
        fast.send(Message::Text(
            json!({"id": 9, "method": "Browser.getVersion", "params": {}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let w = recv_wire_json(&mut out_rx).await;
        assert_eq!(w["sessionId"], "fast_bs");
        in_tx
            .send(json!({"id": w["id"], "sessionId": "fast_bs", "result": {"ok": true}}).to_string())
            .await
            .unwrap();
        assert_eq!(recv_client_json(&mut fast).await["result"]["ok"], true);
        mux.shutdown();
    }

    #[tokio::test]
    async fn juggler_shadow_state_resets_lifecycle_on_nav_and_prunes_on_detach() {
        let (in_tx, in_rx) = mpsc::channel::<String>(64);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let mux = DebugPipeMux::from_channels(PipeMode::Juggler, in_rx, out_tx);

        let mut boot = mux.open_juggler_bootstrap_client().await.unwrap();
        boot.send(Message::Text(
            json!({"id": 1, "method": "Browser.enable", "params": {"attachToDefaultContext": true}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let wb = recv_wire_json(&mut out_rx).await;
        in_tx.send(json!({"id": wb["id"], "result": {}}).to_string()).await.unwrap();
        let _ = recv_client_json(&mut boot).await;

        // Populate s1 & s2; start a fresh navigation on s1 (resets DCL/load); detach s2 completely.
        for ev in [
            json!({"method": "Browser.attachedToTarget", "params": {"sessionId": "s1", "targetInfo": {"targetId": "t1", "type": "page"}}}),
            json!({"method": "Page.frameAttached", "sessionId": "s1", "params": {"frameId": "f1", "parentFrameId": null}}),
            json!({"method": "Page.eventFired", "sessionId": "s1", "params": {"frameId": "f1", "name": "DOMContentLoaded"}}),
            json!({"method": "Page.eventFired", "sessionId": "s1", "params": {"frameId": "f1", "name": "load"}}),
            json!({"method": "Page.ready", "sessionId": "s1", "params": {}}),
            json!({"method": "Page.navigationStarted", "sessionId": "s1", "params": {"frameId": "f1", "url": "https://next.test/"}}),
            json!({"method": "Runtime.executionContextsCleared", "sessionId": "s1", "params": {}}),
            json!({"method": "Browser.attachedToTarget", "params": {"sessionId": "s2", "targetInfo": {"targetId": "t2", "type": "page"}}}),
            json!({"method": "Page.ready", "sessionId": "s2", "params": {}}),
            json!({"method": "Browser.detachedFromTarget", "params": {"sessionId": "s2"}}),
        ] {
            in_tx.send(ev.to_string()).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;

        let mut c = mux.open_browser_client().await.unwrap();
        c.send(Message::Text(
            json!({"id": 10, "method": "Browser.enable", "params": {"attachToDefaultContext": true}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let mut replayed = Vec::new();
        loop {
            let m = recv_client_json(&mut c).await;
            if m.get("id").and_then(Value::as_u64) == Some(10) {
                break;
            }
            replayed.push(m);
        }
        let methods: Vec<&str> = replayed
            .iter()
            .filter_map(|v| v.get("method").and_then(Value::as_str))
            .collect();
        // s2 pruned; s1's DCL/load cleared by navigationStarted; s1's Page.ready still preserved!
        assert_eq!(methods, vec!["Browser.attachedToTarget", "Page.frameAttached", "Page.ready"]);
        assert_eq!(replayed[0]["params"]["sessionId"], "s1");

        // Second Browser.enable on the SAME client is idempotent (no duplicate replay).
        c.send(Message::Text(
            json!({"id": 11, "method": "Browser.enable", "params": {"attachToDefaultContext": true}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        assert_eq!(recv_client_json(&mut c).await["id"], 11);
        mux.shutdown();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn win32_spawn_with_debug_pipes_assigns_job_and_exits_cleanly() {
        let cmd_exe = std::env::var_os("ComSpec")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let job = KillOnCloseJob::create().expect("create job object");
        let mut spawned = spawn_with_debug_pipes(
            &cmd_exe,
            &["/c".into(), "echo Juggler listening to the pipe".into()],
            &[("KAMELEO_TEST_PIPE_SPAWN".into(), "1".into())],
            true,
            true, // headless => CREATE_NO_WINDOW (zero popup windows)
            None,
            Some(&job),
        )
        .expect("spawn_with_debug_pipes");

        let (tx, mut rx) = mpsc::channel::<()>(2);
        spawn_stdio_drain_and_scan(
            spawned.stdout_read.take().unwrap(),
            "Juggler listening to the pipe",
            tx.clone(),
        );
        spawn_stdio_drain_and_scan(
            spawned.stderr_read.take().unwrap(),
            "Juggler listening to the pipe",
            tx,
        );

        let seen = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("stdio scanner timeout");
        assert!(seen.is_some(), "expected ready marker from captured stdout pipe");

        let status = tokio::time::timeout(Duration::from_secs(5), spawned.child.wait())
            .await
            .expect("child wait timeout")
            .expect("child wait io ok");
        assert!(status.success());
        assert!(spawned.child.id().is_none(), "id() is None after exit reaped");
    }

    #[tokio::test]
    async fn juggler_replay_bounded_to_client_queue_preserves_main_frames_and_page_ready() {
        let (in_tx, in_rx) = mpsc::channel::<String>(2048);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
        let mux = DebugPipeMux::from_channels(PipeMode::Juggler, in_rx, out_tx);

        // Bootstrap once.
        let mut boot = mux.open_juggler_bootstrap_client().await.unwrap();
        boot.send(Message::Text(
            json!({"id": 1, "method": "Browser.enable", "params": {"attachToDefaultContext": true}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let wb = recv_wire_json(&mut out_rx).await;
        in_tx.send(json!({"id": wb["id"], "result": {}}).to_string()).await.unwrap();
        let _ = recv_client_json(&mut boot).await;

        // Populate 3 tabs each with 1 main frame + 80 subframes (with nav/ec/DCL/load = ~1200+ events > 512!).
        for t in 0..3 {
            let sid = format!("s{t}");
            let main_fid = format!("f{t}_main");
            in_tx
                .send(json!({"method": "Browser.attachedToTarget", "params": {"sessionId": sid, "targetInfo": {"targetId": format!("t{t}"), "type": "page"}}}).to_string())
                .await
                .unwrap();
            in_tx
                .send(json!({"method": "Page.frameAttached", "sessionId": sid, "params": {"frameId": main_fid, "parentFrameId": null}}).to_string())
                .await
                .unwrap();
            in_tx
                .send(json!({"method": "Page.navigationCommitted", "sessionId": sid, "params": {"frameId": main_fid, "url": format!("https://tab{t}.test/")}}).to_string())
                .await
                .unwrap();
            in_tx
                .send(json!({"method": "Runtime.executionContextCreated", "sessionId": sid, "params": {"executionContextId": format!("ec{t}_main"), "auxData": {"frameId": main_fid}}}).to_string())
                .await
                .unwrap();
            in_tx
                .send(json!({"method": "Page.eventFired", "sessionId": sid, "params": {"frameId": main_fid, "name": "DOMContentLoaded"}}).to_string())
                .await
                .unwrap();
            in_tx
                .send(json!({"method": "Page.eventFired", "sessionId": sid, "params": {"frameId": main_fid, "name": "load"}}).to_string())
                .await
                .unwrap();
            for sub in 0..80 {
                let sfid = format!("f{t}_sub_{sub}");
                in_tx
                    .send(json!({"method": "Page.frameAttached", "sessionId": sid, "params": {"frameId": sfid, "parentFrameId": main_fid}}).to_string())
                    .await
                    .unwrap();
                in_tx
                    .send(json!({"method": "Page.navigationCommitted", "sessionId": sid, "params": {"frameId": sfid, "url": "about:blank"}}).to_string())
                    .await
                    .unwrap();
                in_tx
                    .send(json!({"method": "Runtime.executionContextCreated", "sessionId": sid, "params": {"executionContextId": format!("ec{t}_sub_{sub}"), "auxData": {"frameId": sfid}}}).to_string())
                    .await
                    .unwrap();
                in_tx
                    .send(json!({"method": "Page.eventFired", "sessionId": sid, "params": {"frameId": sfid, "name": "DOMContentLoaded"}}).to_string())
                    .await
                    .unwrap();
                in_tx
                    .send(json!({"method": "Page.eventFired", "sessionId": sid, "params": {"frameId": sfid, "name": "load"}}).to_string())
                    .await
                    .unwrap();
            }
            in_tx
                .send(json!({"method": "Page.ready", "sessionId": sid, "params": {}}).to_string())
                .await
                .unwrap();
        }
        // Barrier RPC to ensure all inbound events above are processed by router before reconnecting.
        boot.send(Message::Text(json!({"id": 2, "method": "Browser.getInfo", "params": {}}).to_string().into()))
            .await
            .unwrap();
        let winfo = recv_wire_json(&mut out_rx).await;
        in_tx.send(json!({"id": winfo["id"], "result": {}}).to_string()).await.unwrap();
        let _ = recv_client_json(&mut boot).await;

        // Reconnecting client MUST NOT be self-evicted; receives ack + all 3 targets/main frames/Page.ready!
        let mut pw = mux.open_browser_client().await.unwrap();
        pw.send(Message::Text(
            json!({"id": 99, "method": "Browser.enable", "params": {"attachToDefaultContext": true}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();

        let mut attached_sids = HashSet::new();
        let mut ready_sids = HashSet::new();
        let mut main_frames_seen = HashSet::new();
        let mut total_events = 0usize;
        let mut seen_frames: HashMap<String, HashSet<String>> = HashMap::new();
        loop {
            let m = recv_client_json(&mut pw).await;
            if m.get("id").and_then(Value::as_u64) == Some(99) {
                break;
            }
            total_events += 1;
            match m.get("method").and_then(Value::as_str) {
                Some("Browser.attachedToTarget") => {
                    attached_sids.insert(m["params"]["sessionId"].as_str().unwrap().to_string());
                }
                Some("Page.frameAttached") => {
                    let sid = m["sessionId"].as_str().unwrap().to_string();
                    let fid = m["params"]["frameId"].as_str().unwrap().to_string();
                    if let Some(pid) = m["params"]["parentFrameId"].as_str() {
                        assert!(
                            seen_frames.get(&sid).is_some_and(|s| s.contains(pid)),
                            "parent frame {pid} must be replayed before child {fid}"
                        );
                    } else {
                        main_frames_seen.insert(fid.clone());
                    }
                    seen_frames.entry(sid).or_default().insert(fid);
                }
                Some("Page.ready") => {
                    ready_sids.insert(m["sessionId"].as_str().unwrap().to_string());
                }
                _ => {}
            }
        }
        assert!(total_events < CLIENT_QUEUE_CAP, "replay + ack must fit in CLIENT_QUEUE_CAP");
        for t in 0..3 {
            assert!(attached_sids.contains(&format!("s{t}")));
            assert!(ready_sids.contains(&format!("s{t}")));
            assert!(main_frames_seen.contains(&format!("f{t}_main")));
        }
        mux.shutdown();
    }

    #[test]
    fn juggler_shadow_ignores_dead_sessions_caps_targets_and_preserves_main_frame() {
        let (cmd_tx, _cmd_rx) = mpsc::channel(4);
        let (disc_tx, _disc_rx) = mpsc::unbounded_channel();
        let mut st = JugglerRouterState::new(cmd_tx, disc_tx);

        // B1b: late events for unknown / detached session must never insert shadow entries.
        for ev in [
            json!({"method": "Browser.attachedToTarget", "params": {"sessionId": "dead", "targetInfo": {"targetId": "td"}}}),
            json!({"method": "Browser.detachedFromTarget", "params": {"sessionId": "dead"}}),
            json!({"method": "Page.ready", "sessionId": "dead", "params": {}}),
            json!({"method": "Page.frameAttached", "sessionId": "dead", "params": {"frameId": "fd", "parentFrameId": null}}),
            json!({"method": "Runtime.executionContextCreated", "sessionId": "dead", "params": {"executionContextId": "ecd", "auxData": {"frameId": "fd"}}}),
        ] {
            st.update_shadow_state(ev.as_object().unwrap());
        }
        assert!(st.targets.is_empty());
        assert!(st.ready_sessions.is_empty());
        assert!(st.frames.is_empty());
        assert!(st.exec_contexts.is_empty());

        // B1c: main frame (null parentFrameId) survives > MAX_JUGGLER_SHADOW_PER_SESSION iframe churn.
        st.update_shadow_state(
            json!({"method": "Browser.attachedToTarget", "params": {"sessionId": "live", "targetInfo": {"targetId": "tl"}}})
                .as_object()
                .unwrap(),
        );
        st.update_shadow_state(
            json!({"method": "Page.frameAttached", "sessionId": "live", "params": {"frameId": "main", "parentFrameId": null}})
                .as_object()
                .unwrap(),
        );
        st.update_shadow_state(
            json!({"method": "Runtime.executionContextCreated", "sessionId": "live", "params": {"executionContextId": "ec_main", "auxData": {"frameId": "main"}}})
                .as_object()
                .unwrap(),
        );
        for i in 0..(MAX_JUGGLER_SHADOW_PER_SESSION + 20) {
            let sfid = format!("sub_{i}");
            st.update_shadow_state(
                json!({"method": "Page.frameAttached", "sessionId": "live", "params": {"frameId": sfid, "parentFrameId": "main"}})
                    .as_object()
                    .unwrap(),
            );
            st.update_shadow_state(
                json!({"method": "Runtime.executionContextCreated", "sessionId": "live", "params": {"executionContextId": format!("ec_{i}"), "auxData": {"frameId": sfid}}})
                    .as_object()
                    .unwrap(),
            );
        }
        let frames = &st.frames["live"];
        assert_eq!(frames.len(), MAX_JUGGLER_SHADOW_PER_SESSION);
        assert_eq!(frames[0].frame_id, "main", "main frame must never be evicted by iframe churn");
        assert!(
            st.exec_contexts["live"]
                .iter()
                .any(|e| e["executionContextId"] == "ec_main"),
            "main frame execution context must survive iframe churn"
        );

        // B1b: targets list capped at MAX_JUGGLER_SHADOW_TARGETS and evicts oldest session maps.
        for i in 0..(MAX_JUGGLER_SHADOW_TARGETS + 5) {
            let sid = format!("cap_{i}");
            st.update_shadow_state(
                json!({"method": "Browser.attachedToTarget", "params": {"sessionId": sid, "targetInfo": {"targetId": sid}}})
                    .as_object()
                    .unwrap(),
            );
            st.update_shadow_state(
                json!({"method": "Page.ready", "sessionId": sid, "params": {}})
                    .as_object()
                    .unwrap(),
            );
        }
        assert_eq!(st.targets.len(), MAX_JUGGLER_SHADOW_TARGETS);
        assert!(!st.has_target("live"));
        assert!(!st.frames.contains_key("live"));
        assert!(!st.exec_contexts.contains_key("live"));
        assert!(!st.ready_sessions.contains("cap_0"));
    }

    #[tokio::test]
    async fn juggler_non_bootstrap_strips_user_prefs_case_insensitively() {
        let (_in_tx, in_rx) = mpsc::channel::<String>(16);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(16);
        let mux = DebugPipeMux::from_channels(PipeMode::Juggler, in_rx, out_tx);

        let mut ext = mux.open_browser_client().await.unwrap();
        ext.send(Message::Text(
            json!({
                "id": 1,
                "method": "Browser.enable",
                "params": {
                    "attachToDefaultContext": true,
                    "UserPrefs": [{"name": "security.fileuri.strict_origin_policy", "value": false}],
                    "userprefs": []
                }
            })
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
        let wire = recv_wire_json(&mut out_rx).await;
        let params = wire["params"].as_object().unwrap();
        assert!(!params.keys().any(|k| k.eq_ignore_ascii_case("userPrefs")));
        assert_eq!(params["attachToDefaultContext"], true);
        mux.shutdown();
    }
}
