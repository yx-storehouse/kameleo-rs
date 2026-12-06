//! Local Chroma kernel discovery and 100% pure-Rust `.7z` archive extractor (zero external `7z.exe`).

use std::fs;
use std::path::{Component, Path, PathBuf, Prefix};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use walkdir::WalkDir;

use crate::config::{kernel_dir_is_trusted, kernel_dir_sort_key, EngineConfig};

/// DOS device names that Win32 maps to `\\.\<name>` devices (also with an extension, e.g. `NUL.txt`).
fn is_dos_device_name(stem_upper: &str) -> bool {
    matches!(
        stem_upper,
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || ((stem_upper.starts_with("COM") || stem_upper.starts_with("LPT"))
        && stem_upper.len() == 4
        && stem_upper.as_bytes()[3].is_ascii_digit())
}

/// `true` ONLY for a plain drive-letter absolute path (`C:\dir\file`, `C:/dir/file`) that Win32 cannot
/// reinterpret as a UNC / NT-namespace / device path. Purely lexical: no filesystem syscall is made.
///
/// Rejected: `\\server\share`, `//server/share`, `\\?\...` (incl. `\\?\C:\`, `\\?\UNC\`, `\\?\GLOBALROOT\`),
/// `\\.\...`, NT-namespace `\??\UNC\...` / `\??\C:\...` / `/??/...` (any case), `\Device\Mup\...`,
/// root-relative `\dir`, drive-relative `C:dir`, relative paths, leading whitespace, alternate data
/// streams (`file:stream`), wildcard / control characters and DOS device names (`CON`, `NUL.txt`, `COM1`).
pub fn is_plain_local_drive_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    if raw.contains('\u{FFFD}') {
        return false; // not representable losslessly (unpaired surrogates): refuse rather than guess
    }
    let s = raw.trim_end(); // Win32 strips trailing spaces; leading ones are NOT tolerated
    let b = s.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || !(b[2] == b'\\' || b[2] == b'/') {
        return false;
    }
    let rest = &s[3..];
    if rest
        .chars()
        .any(|c| c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return false;
    }
    for seg in rest.split(['\\', '/']) {
        let stem = seg
            .trim_end_matches(['.', ' '])
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end_matches(' ')
            .to_ascii_uppercase();
        if is_dos_device_name(&stem) {
            return false;
        }
    }
    // Belt and braces: Rust's own Windows path parser must agree this is a plain `C:` disk prefix.
    #[cfg(windows)]
    {
        matches!(
            path.components().next(),
            Some(Component::Prefix(p)) if matches!(p.kind(), Prefix::Disk(_))
        )
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Reject everything that is not a plain drive-letter absolute path BEFORE any filesystem syscall
/// (`exists`/`metadata`/`open`), so no UNC / NT-namespace / device form can make Windows reach out to SMB
/// (NTLM leak) or a device. `\??\UNC\host\share` used to slip through (audit core-misc#8 /
/// runtime-chromium#8). Returns `true` for paths that must be refused; see [`is_plain_local_drive_path`].
pub fn is_unc_or_device_path(path: &Path) -> bool {
    !is_plain_local_drive_path(path)
}

struct DirCleanupGuard(Option<PathBuf>);

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref dir) = self.0 {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

/// Turn an archive file stem / top-level folder name into a safe kernel id fragment. ASCII alphanumerics
/// and `-_.` are kept; every run of other characters becomes ONE `-` (so a browser-renamed `chroma-158 (1)`
/// becomes `chroma-158-1`, not `chroma-1581`); separators are trimmed from both ends; max 96 chars.
fn sanitize_kernel_stem(raw: &str) -> Result<String> {
    let mut out = String::new();
    let mut pending_sep = false;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
            if pending_sep && !out.is_empty() && !out.ends_with('-') {
                out.push('-');
            }
            pending_sep = false;
            out.push(c);
        } else {
            pending_sep = true;
        }
    }
    let trimmed: String = out
        .trim_matches(|c| c == '-' || c == '.')
        .chars()
        .take(96)
        .collect();
    let stem = trimmed.trim_end_matches(|c| c == '-' || c == '.').to_string();
    if stem.is_empty() || stem.contains("..") || stem.starts_with('.') {
        bail!("Unsafe kernel archive name: {raw}");
    }
    Ok(stem)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KernelEngine {
    Chroma,
    Junglefox,
}

fn ensure_kernel_id_prefix(raw_id: &str, engine: KernelEngine) -> String {
    let prefix = match engine {
        KernelEngine::Chroma => "chroma-",
        KernelEngine::Junglefox => "junglefox-",
    };
    if raw_id.starts_with(prefix) {
        raw_id.to_string()
    } else {
        format!("{prefix}{raw_id}")
    }
}

fn detect_dir_engine(dir: &Path) -> Option<KernelEngine> {
    let bdir = dir.join("browser");
    if bdir.join("chrome.exe").is_file() {
        Some(KernelEngine::Chroma)
    } else if bdir.join("firefox.exe").is_file() {
        Some(KernelEngine::Junglefox)
    } else {
        None
    }
}

/// Resolve the true kernel root inside a staging directory, unwrapping a top-level folder
/// when the `.7z` archive itself wraps `chroma-xxx/browser/chrome.exe` or `junglefox-xxx/browser/firefox.exe`
/// (preventing double nesting) and ensuring the installed folder ID starts with `chroma-` or `junglefox-`.
/// Strictly requires an actual `browser/chrome.exe` or `browser/firefox.exe` executable.
///
/// Naming (audit core-misc#11): a top-level folder that already is a kernel id (`chroma-157-x/`) names the
/// install; otherwise the sanitized archive file stem does; a non-ASCII archive name (`archive_stem = None`)
/// falls back to the folder name. Only when neither yields a usable name is the archive rejected.
fn unwrap_staged_kernel_root(staging_dir: &Path, archive_stem: Option<&str>) -> Result<(PathBuf, String)> {
    const NO_NAME: &str = "Cannot derive a kernel name: the archive file name has no usable ASCII characters \
         (A-Z, 0-9, '-', '_', '.') and the archive has no top-level kernel folder; rename the archive (e.g. chroma-158.7z)";
    if let Some(eng) = detect_dir_engine(staging_dir) {
        let stem = archive_stem.ok_or_else(|| anyhow::anyhow!(NO_NAME))?;
        return Ok((staging_dir.to_path_buf(), ensure_kernel_id_prefix(stem, eng)));
    }
    let dir_entries: Vec<PathBuf> = fs::read_dir(staging_dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    let kernel_dirs: Vec<(&PathBuf, KernelEngine)> = dir_entries
        .iter()
        .filter_map(|d| detect_dir_engine(d).map(|eng| (d, eng)))
        .collect();
    if kernel_dirs.len() == 1 {
        let (single_dir, eng) = kernel_dirs[0];
        let prefix = match eng {
            KernelEngine::Chroma => "chroma-",
            KernelEngine::Junglefox => "junglefox-",
        };
        let child_id = single_dir
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|n| sanitize_kernel_stem(n).ok());
        let final_id = match (child_id, archive_stem) {
            (Some(child), _) if child.starts_with(prefix) && child.len() > prefix.len() => child,
            (_, Some(stem)) => ensure_kernel_id_prefix(stem, eng),
            (Some(child), None) => ensure_kernel_id_prefix(&child, eng),
            (None, None) => bail!(NO_NAME),
        };
        return Ok((single_dir.clone(), final_id));
    }
    bail!(
        "Archive does not contain a valid Chroma or Junglefox kernel layout (missing browser/chrome.exe or browser/firefox.exe)"
    );
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelInfo {
    pub id: String,
    pub engine: String,
    pub platform: String,
    pub browser_product: String,
    pub major_version: u32,
    pub full_version: String,
    pub exe_path: String,
    pub size_mb: f64,
    pub is_installed: bool,
}

fn dir_size_mb(path: &Path) -> f64 {
    let total: u64 = WalkDir::new(path)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .filter_map(|e| e.metadata().ok().map(|m| m.len()))
        .sum();
    ((total as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0
}

/// Read the exact Chromium `(major, full_version)` from `browser/<ver>.manifest` next to `chrome.exe`.
/// Filters strictly to numeric dotted version manifests (ignoring arbitrary manifests like `app.manifest`
/// or `chrome.exe.manifest`) and picks the highest parsed version tuple.
pub fn read_kernel_version_from_chrome_exe(chrome_exe: &Path) -> Option<(u32, String)> {
    let browser_dir = chrome_exe.parent()?;
    let mut best: Option<(Vec<u32>, u32, String)> = None;
    for entry in fs::read_dir(browser_dir).ok()?.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let is_manifest = p
            .extension()
            .and_then(|s| s.to_str())
            .map(|e| e.eq_ignore_ascii_case("manifest"))
            .unwrap_or(false);
        if !is_manifest {
            continue;
        }
        let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let parts: Option<Vec<u32>> = stem.split('.').map(|tok| tok.parse::<u32>().ok()).collect();
        let Some(parts) = parts else {
            continue;
        };
        if parts.is_empty() || parts[0] == 0 {
            continue;
        }
        let major = parts[0];
        let take = match &best {
            None => true,
            Some((prev_parts, _, _)) => &parts > prev_parts,
        };
        if take {
            best = Some((parts, major, stem.to_string()));
        }
    }
    best.map(|(_, major, full_ver)| (major, full_ver))
}

/// Read the exact Junglefox (Firefox) `(major, full_version)` from `browser/application.ini` next to `firefox.exe`.
pub fn read_kernel_version_from_firefox_exe(firefox_exe: &Path) -> Option<(u32, String)> {
    let browser_dir = firefox_exe.parent()?;
    let ini = fs::read_to_string(browser_dir.join("application.ini")).ok()?;
    for line in ini.lines() {
        if let Some(ver) = line.trim().strip_prefix("Version=") {
            let clean = ver.trim();
            let major = clean.split('.').next()?.parse::<u32>().ok()?;
            if major > 0 {
                return Some((major, clean.to_string()));
            }
        }
    }
    None
}

/// Detect the active installed Chroma kernel's exact `(major, full_version)` from its manifest.
pub fn detect_active_kernel_version(config: &EngineConfig, kernel_id: Option<&str>) -> (u32, String) {
    if let Some(exe) = config.find_chrome_exe(kernel_id) {
        if let Some(ver) = read_kernel_version_from_chrome_exe(&exe) {
            return ver;
        }
    }
    (158, "158.0.8127.37".into())
}

/// Detect the active installed kernel version matching the requested browser product
/// (`firefox` -> Junglefox `application.ini`, `safari` -> Safari `27.0.1`, `chrome`/`edge` -> Chroma `.manifest`).
pub fn detect_active_kernel_version_for_product(
    config: &EngineConfig,
    browser_product: &str,
    kernel_id: Option<&str>,
) -> (u32, String) {
    match browser_product.trim().to_ascii_lowercase().as_str() {
        "firefox" => {
            if let Some(exe) = config.find_firefox_exe(kernel_id) {
                if let Some(ver) = read_kernel_version_from_firefox_exe(&exe) {
                    return ver;
                }
            }
            (158, "158.0".into())
        }
        "safari" => (27, "27.0.1".into()),
        _ => detect_active_kernel_version(config, kernel_id),
    }
}

pub fn list_installed_kernels(config: &EngineConfig) -> Vec<KernelInfo> {
    list_installed_kernels_fast(config, true)
}

/// Discover installed Chroma & Junglefox kernels. When `include_size` is false (e.g. `/api/health`),
/// skips the expensive recursive `WalkDir` size scan to keep health probes sub-millisecond.
pub fn list_installed_kernels_fast(config: &EngineConfig, include_size: bool) -> Vec<KernelInfo> {
    let mut chroma_dirs: Vec<PathBuf> = Vec::new();
    let mut junglefox_dirs: Vec<PathBuf> = Vec::new();
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();

    for root in config.kernel_search_roots() {
        if !root.exists() {
            continue;
        }
        for entry in fs::read_dir(root).into_iter().flatten().flatten() {
            let p = entry.path();
            if !p.is_dir() {
                continue;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // Kernels owned by another local account are never listed or auto-selected (audit core-misc#6).
            if name.starts_with("chroma-") && p.join("browser").join("chrome.exe").exists() {
                let trusted = kernel_dir_is_trusted(&p, "chrome.exe", config.trust_scope_for(&p));
                if trusted && seen_ids.insert(name.to_string()) {
                    chroma_dirs.push(p);
                }
            } else if name.starts_with("junglefox-") && p.join("browser").join("firefox.exe").exists() {
                let trusted = kernel_dir_is_trusted(&p, "firefox.exe", config.trust_scope_for(&p));
                if trusted && seen_ids.insert(name.to_string()) {
                    junglefox_dirs.push(p);
                }
            }
        }
    }

    // Sort each engine by real semantic version descending, with Chroma kernels listed first
    // so `kernels[0]` stays the active latest Chroma kernel for backward compatibility.
    chroma_dirs.sort_by_key(|d| kernel_dir_sort_key(d));
    chroma_dirs.reverse();
    junglefox_dirs.sort_by_key(|d| kernel_dir_sort_key(d));
    junglefox_dirs.reverse();

    let mut out = Vec::new();
    for kdir in chroma_dirs {
        let exe = kdir.join("browser").join("chrome.exe");
        let (major, full_ver) =
            read_kernel_version_from_chrome_exe(&exe).unwrap_or((0, String::new()));
        let id = kdir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("chroma")
            .to_string();
        out.push(KernelInfo {
            id,
            engine: "chroma".into(),
            platform: "windows".into(),
            browser_product: "chrome".into(),
            major_version: major,
            full_version: full_ver,
            exe_path: exe.to_string_lossy().into_owned(),
            size_mb: if include_size { dir_size_mb(&kdir) } else { 0.0 },
            is_installed: true,
        });
    }
    for kdir in junglefox_dirs {
        let exe = kdir.join("browser").join("firefox.exe");
        let (major, full_ver) =
            read_kernel_version_from_firefox_exe(&exe).unwrap_or((0, String::new()));
        let id = kdir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("junglefox")
            .to_string();
        out.push(KernelInfo {
            id,
            engine: "junglefox".into(),
            platform: "windows".into(),
            browser_product: "firefox".into(),
            major_version: major,
            full_version: full_ver,
            exe_path: exe.to_string_lossy().into_owned(),
            size_mb: if include_size { dir_size_mb(&kdir) } else { 0.0 },
            is_installed: true,
        });
    }
    out
}

/// Open the archive for reading while denying other writers (`FILE_SHARE_READ` only on Windows) so the bytes
/// validated by `sevenz_preflight` are exactly the bytes `sevenz-rust` extracts.
fn open_archive_for_install(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(0x0000_0001); // FILE_SHARE_READ
    }
    opts.open(path)
}

/// Pre-flight validation of `.7z` kernel packages BEFORE `sevenz-rust` 0.6.1 parses them (audit core-misc#1).
///
/// `sevenz-rust` sizes buffers straight from untrusted header fields (`vec![0; next_header_size]`,
/// `vec![..; num_files]`, `reserve_exact(num_folders)`, coder property buffers, LZMA/LZMA2 dictionaries of up
/// to 4 GiB, an encoded-header buffer of `unpack_size` bytes, ...). A failed allocation ends in
/// `handle_alloc_error`, which ABORTS the whole engine (and every running browser through the kill-on-close
/// job); neither `spawn_blocking` nor `catch_unwind` can intercept that. This module re-parses the signature
/// header and the (decoded) archive header with the same grammar as `sevenz-rust`, bounding every count by
/// fixed caps and by the bytes actually present, so only archives whose allocations are provably small are
/// handed over. It is deliberately stricter than `sevenz-rust` (encrypted / truncated archives are refused).
mod sevenz_preflight {
    use std::io::{Read, Seek, SeekFrom};
    use std::panic::{catch_unwind, AssertUnwindSafe};

    use anyhow::{anyhow, bail, Context, Result};

    const SIGNATURE: [u8; 6] = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];
    pub(super) const SIGNATURE_HEADER_SIZE: u64 = 32;
    /// Cap for both the raw and the decoded archive header (a 50k-entry kernel header is a few MiB).
    pub(super) const MAX_HEADER_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_CODERS_PER_FOLDER: u64 = 32; // sevenz-rust's own coder limit for multi-stream folders
    const MAX_STREAMS_PER_CODER: u64 = 32;
    const MAX_STREAMS_PER_FOLDER: u64 = 64;
    /// LZMA / LZMA2 dictionary memory one folder may make sevenz-rust allocate (7-Zip x64 GUI max: 1536 MiB).
    pub(super) const MAX_DICT_BYTES_PER_FOLDER: u64 = 1536 * 1024 * 1024;

    const K_END: u8 = 0x00;
    const K_HEADER: u8 = 0x01;
    const K_ARCHIVE_PROPERTIES: u8 = 0x02;
    const K_ADDITIONAL_STREAMS_INFO: u8 = 0x03;
    const K_MAIN_STREAMS_INFO: u8 = 0x04;
    const K_FILES_INFO: u8 = 0x05;
    const K_PACK_INFO: u8 = 0x06;
    const K_UNPACK_INFO: u8 = 0x07;
    const K_SUB_STREAMS_INFO: u8 = 0x08;
    const K_SIZE: u8 = 0x09;
    const K_CRC: u8 = 0x0A;
    const K_FOLDER: u8 = 0x0B;
    const K_CODERS_UNPACK_SIZE: u8 = 0x0C;
    const K_NUM_UNPACK_STREAM: u8 = 0x0D;
    const K_EMPTY_STREAM: u8 = 0x0E;
    const K_EMPTY_FILE: u8 = 0x0F;
    const K_ANTI: u8 = 0x10;
    const K_NAME: u8 = 0x11;
    const K_C_TIME: u8 = 0x12;
    const K_A_TIME: u8 = 0x13;
    const K_M_TIME: u8 = 0x14;
    const K_WIN_ATTRIBUTES: u8 = 0x15;
    const K_ENCODED_HEADER: u8 = 0x17;
    const K_START_POS: u8 = 0x18;

    const ID_COPY: &[u8] = &[0x00];
    const ID_LZMA: &[u8] = &[0x03, 0x01, 0x01];
    const ID_LZMA2: &[u8] = &[0x21];
    const ID_AES256SHA256: &[u8] = &[0x06, 0xF1, 0x07, 0x01];

    pub(super) struct Limits {
        /// Max files / folders / pack streams / sub-streams (the extractor's entry cap).
        pub max_items: u64,
        /// Max total declared unpacked size (the extractor's byte cap).
        pub max_unpacked_total: u64,
    }

    const CRC_TABLE: [u32; 256] = {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    };

    pub(super) fn crc32(data: &[u8]) -> u32 {
        let mut c = !0u32;
        for &b in data {
            c = CRC_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
        }
        !c
    }

    /// Byte cursor over an in-memory header; every read is bounds-checked.
    struct Cur<'a> {
        b: &'a [u8],
        p: usize,
    }

    impl<'a> Cur<'a> {
        fn new(b: &'a [u8]) -> Self {
            Self { b, p: 0 }
        }

        fn remaining(&self) -> u64 {
            (self.b.len() - self.p) as u64
        }

        fn take(&mut self, n: u64) -> Result<&'a [u8]> {
            if n > self.remaining() {
                bail!("Broken 7z archive: header truncated");
            }
            let s = &self.b[self.p..self.p + n as usize];
            self.p += n as usize;
            Ok(s)
        }

        fn u8(&mut self) -> Result<u8> {
            Ok(self.take(1)?[0])
        }

        fn u32le(&mut self) -> Result<u32> {
            let s = self.take(4)?;
            Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        }

        /// 7z variable-length number (same decoding as sevenz-rust `read_u64`).
        fn num(&mut self) -> Result<u64> {
            let first = self.u8()? as u64;
            let mut mask = 0x80u64;
            let mut value = 0u64;
            for i in 0..8 {
                if first & mask == 0 {
                    return Ok(value | ((first & (mask - 1)) << (8 * i)));
                }
                let b = self.u8()? as u64;
                value |= b << (8 * i);
                mask >>= 1;
            }
            Ok(value)
        }

        fn count(&mut self, what: &str, cap: u64) -> Result<u64> {
            let n = self.num()?;
            if n > cap {
                bail!("7z header declares {n} {what} (limit {cap}): refusing crafted or oversized archive");
            }
            Ok(n)
        }

        /// Bit vector of `n` entries; `n` is bounded by the bytes that must be present.
        fn bits(&mut self, n: u64) -> Result<Vec<bool>> {
            let bytes = self.take(n.div_ceil(8))?;
            Ok((0..n as usize)
                .map(|i| bytes[i / 8] & (0x80 >> (i % 8)) != 0)
                .collect())
        }

        /// `n` must already be capped by the caller (the "all defined" form consumes no bytes).
        fn all_or_bits(&mut self, n: u64) -> Result<Vec<bool>> {
            if self.u8()? != 0 {
                Ok(vec![true; n as usize])
            } else {
                self.bits(n)
            }
        }
    }

    #[derive(Default)]
    struct Coder {
        id: Vec<u8>,
        num_in: u64,
        num_out: u64,
        props: Vec<u8>,
    }

    #[derive(Default)]
    struct Folder {
        coders: Vec<Coder>,
        total_in: u64,
        total_out: u64,
        bind_pairs: Vec<(u64, u64)>,
        packed_streams: u64,
        unpack_sizes: Vec<u64>,
        has_crc: bool,
        crc: u32,
        num_unpack_sub_streams: u64,
    }

    impl Folder {
        /// Size of the folder's final (unbound) output stream, as sevenz-rust `get_unpack_size`.
        fn unpack_size(&self) -> u64 {
            for i in (0..self.total_out).rev() {
                if !self.bind_pairs.iter().any(|bp| bp.1 == i) {
                    return self.unpack_sizes.get(i as usize).copied().unwrap_or(0);
                }
            }
            0
        }
    }

    #[derive(Default)]
    struct StreamsInfo {
        pack_pos: u64,
        pack_sizes: Vec<u64>,
        folders: Vec<Folder>,
        has_sub_streams: bool,
        total_sub_streams: u64,
    }

    fn read_region<R: Read + Seek>(r: &mut R, start: u64, len: u64) -> Result<Vec<u8>> {
        let mut buf: Vec<u8> = Vec::new();
        buf.try_reserve_exact(len as usize)
            .map_err(|_| anyhow!("cannot allocate {len} bytes for the 7z header"))?;
        buf.resize(len as usize, 0);
        r.seek(SeekFrom::Start(start))?;
        r.read_exact(&mut buf).context("7z archive is truncated")?;
        Ok(buf)
    }

    fn lzma2_dict_size(props: &[u8]) -> Result<u64> {
        let bits = *props
            .first()
            .ok_or_else(|| anyhow!("Broken 7z archive: LZMA2 properties too short"))? as u32;
        if bits & !0x3F != 0 || bits > 40 {
            bail!("Broken 7z archive: unsupported LZMA2 dictionary bits {bits}");
        }
        Ok(if bits == 40 {
            u32::MAX as u64
        } else {
            ((2 | (bits & 1)) as u64) << (bits / 2 + 11)
        })
    }

    fn lzma_dict_size(props: &[u8]) -> Result<u32> {
        if props.len() < 5 {
            bail!("Broken 7z archive: LZMA properties too short");
        }
        Ok(u32::from_le_bytes([props[1], props[2], props[3], props[4]]))
    }

    /// Refuse encrypted folders and folders whose decoder dictionaries would need too much memory.
    fn check_folder_coders(f: &Folder) -> Result<()> {
        let mut dict_total: u64 = 0;
        for (i, coder) in f.coders.iter().enumerate() {
            let id = coder.id.as_slice();
            if id == ID_AES256SHA256 {
                bail!("Encrypted 7z kernel archives are not supported");
            } else if id == ID_LZMA {
                let dict = lzma_dict_size(&coder.props)? as u64;
                // sevenz-rust -> lzma-rust shrinks the LZMA window to the coder's unpack size
                let unpack = f.unpack_sizes.get(i).copied().unwrap_or(0);
                let eff = if unpack <= u64::MAX / 2 && dict > unpack {
                    unpack.max(4096)
                } else {
                    dict
                };
                dict_total = dict_total.saturating_add(eff);
            } else if id == ID_LZMA2 {
                dict_total = dict_total.saturating_add(lzma2_dict_size(&coder.props)?);
            }
        }
        if dict_total > MAX_DICT_BYTES_PER_FOLDER {
            bail!(
                "7z kernel archive needs {} MiB of decompression dictionary (limit {} MiB)",
                dict_total >> 20,
                MAX_DICT_BYTES_PER_FOLDER >> 20
            );
        }
        Ok(())
    }

    fn read_folder(c: &mut Cur) -> Result<Folder> {
        let mut f = Folder::default();
        let num_coders = c.count("coders in one folder", MAX_CODERS_PER_FOLDER)?;
        for _ in 0..num_coders {
            let bits = c.u8()?;
            let id_size = (bits & 0x0F) as u64;
            let is_simple = bits & 0x10 == 0;
            let has_attributes = bits & 0x20 != 0;
            if bits & 0x80 != 0 {
                bail!("Broken 7z archive: alternative coder methods are unsupported");
            }
            let id = c.take(id_size)?.to_vec();
            let (num_in, num_out) = if is_simple {
                (1, 1)
            } else {
                (
                    c.count("coder input streams", MAX_STREAMS_PER_CODER)?,
                    c.count("coder output streams", MAX_STREAMS_PER_CODER)?,
                )
            };
            f.total_in += num_in;
            f.total_out += num_out;
            let props = if has_attributes {
                let n = c.num()?;
                c.take(n)?.to_vec()
            } else {
                Vec::new()
            };
            f.coders.push(Coder {
                id,
                num_in,
                num_out,
                props,
            });
        }
        if f.total_in > MAX_STREAMS_PER_FOLDER || f.total_out > MAX_STREAMS_PER_FOLDER {
            bail!("7z folder declares too many coder streams");
        }
        if f.total_out == 0 {
            bail!("Broken 7z archive: folder without output streams");
        }
        for _ in 0..f.total_out - 1 {
            let in_index = c.num()?;
            let out_index = c.num()?;
            if in_index >= f.total_in || out_index >= f.total_out {
                bail!("Broken 7z archive: bind pair out of range");
            }
            f.bind_pairs.push((in_index, out_index));
        }
        let num_bind_pairs = f.total_out - 1;
        if f.total_in < num_bind_pairs {
            bail!("Broken 7z archive: fewer input streams than bind pairs");
        }
        let num_packed = f.total_in - num_bind_pairs;
        if num_packed == 1 {
            if !(0..f.total_in).any(|i| !f.bind_pairs.iter().any(|bp| bp.0 == i)) {
                bail!("Broken 7z archive: no unbound input stream");
            }
        } else {
            for _ in 0..num_packed {
                if c.num()? >= f.total_in {
                    bail!("Broken 7z archive: packed stream index out of range");
                }
            }
        }
        f.packed_streams = num_packed;
        Ok(f)
    }

    fn read_pack_info(c: &mut Cur, si: &mut StreamsInfo, lim: &Limits) -> Result<()> {
        si.pack_pos = c.num()?;
        let n = c.count("pack streams", lim.max_items)?;
        let mut nid = c.u8()?;
        if nid == K_SIZE {
            for _ in 0..n {
                si.pack_sizes.push(c.num()?);
            }
            nid = c.u8()?;
        }
        if nid == K_CRC {
            for defined in c.all_or_bits(n)? {
                if defined {
                    c.u32le()?;
                }
            }
            nid = c.u8()?;
        }
        if nid != K_END {
            bail!("Broken 7z archive: bad PackInfo terminator");
        }
        Ok(())
    }

    fn read_unpack_info(c: &mut Cur, si: &mut StreamsInfo, lim: &Limits) -> Result<()> {
        if c.u8()? != K_FOLDER {
            bail!("Broken 7z archive: expected kFolder");
        }
        let num_folders = c.count("folders", lim.max_items)?;
        if c.u8()? != 0 {
            bail!("External 7z folder data is unsupported");
        }
        for _ in 0..num_folders {
            si.folders.push(read_folder(c)?);
        }
        if c.u8()? != K_CODERS_UNPACK_SIZE {
            bail!("Broken 7z archive: expected kCodersUnpackSize");
        }
        for f in si.folders.iter_mut() {
            for _ in 0..f.total_out {
                f.unpack_sizes.push(c.num()?);
            }
        }
        let mut nid = c.u8()?;
        if nid == K_CRC {
            let defined = c.all_or_bits(num_folders)?;
            for (f, d) in si.folders.iter_mut().zip(defined) {
                f.has_crc = d;
                if d {
                    f.crc = c.u32le()?;
                }
            }
            nid = c.u8()?;
        }
        if nid != K_END {
            bail!("Broken 7z archive: bad UnpackInfo terminator");
        }
        Ok(())
    }

    fn read_sub_streams_info(c: &mut Cur, si: &mut StreamsInfo, lim: &Limits) -> Result<()> {
        for f in si.folders.iter_mut() {
            f.num_unpack_sub_streams = 1;
        }
        let mut total = si.folders.len() as u64;
        let mut nid = c.u8()?;
        if nid == K_NUM_UNPACK_STREAM {
            total = 0;
            for f in si.folders.iter_mut() {
                let n = c.count("sub-streams in one folder", lim.max_items)?;
                f.num_unpack_sub_streams = n;
                total += n;
                if total > lim.max_items {
                    bail!("7z header declares more than {} streams", lim.max_items);
                }
            }
            nid = c.u8()?;
        }
        for f in si.folders.iter() {
            if f.num_unpack_sub_streams == 0 {
                continue;
            }
            let mut sum: u64 = 0;
            if nid == K_SIZE {
                for _ in 0..f.num_unpack_sub_streams - 1 {
                    sum = sum
                        .checked_add(c.num()?)
                        .ok_or_else(|| anyhow!("Broken 7z archive: stream sizes overflow"))?;
                }
            }
            if sum > f.unpack_size() {
                bail!("Broken 7z archive: sum of stream sizes exceeds folder size");
            }
        }
        if nid == K_SIZE {
            nid = c.u8()?;
        }
        let num_digests: u64 = si
            .folders
            .iter()
            .filter(|f| f.num_unpack_sub_streams != 1 || !f.has_crc)
            .map(|f| f.num_unpack_sub_streams)
            .sum();
        if nid == K_CRC {
            for defined in c.all_or_bits(num_digests)? {
                if defined {
                    c.u32le()?;
                }
            }
            nid = c.u8()?;
        }
        if nid != K_END {
            bail!("Broken 7z archive: bad SubStreamsInfo terminator");
        }
        si.has_sub_streams = true;
        si.total_sub_streams = total;
        Ok(())
    }

    fn read_streams_info(c: &mut Cur, lim: &Limits) -> Result<StreamsInfo> {
        let mut si = StreamsInfo::default();
        let mut nid = c.u8()?;
        if nid == K_PACK_INFO {
            read_pack_info(c, &mut si, lim)?;
            nid = c.u8()?;
        }
        if nid == K_UNPACK_INFO {
            read_unpack_info(c, &mut si, lim)?;
            nid = c.u8()?;
        }
        if nid == K_SUB_STREAMS_INFO {
            read_sub_streams_info(c, &mut si, lim)?;
            nid = c.u8()?;
        }
        if nid != K_END {
            bail!("Broken 7z archive: bad StreamsInfo terminator");
        }
        Ok(si)
    }

    fn read_files_info(c: &mut Cur, si: &StreamsInfo, lim: &Limits) -> Result<()> {
        let num_files = c.count("files", lim.max_items)?;
        let mut empty_streams: Option<Vec<bool>> = None;
        loop {
            let prop = c.u8()?;
            if prop == K_END {
                break;
            }
            let size = c.num()?;
            match prop {
                K_EMPTY_STREAM => empty_streams = Some(c.bits(num_files)?),
                K_EMPTY_FILE | K_ANTI => {
                    let n = empty_streams
                        .as_ref()
                        .ok_or_else(|| anyhow!("Broken 7z archive: kEmptyStream must precede kEmptyFile/kAnti"))?
                        .iter()
                        .filter(|b| **b)
                        .count() as u64;
                    c.bits(n)?;
                }
                K_NAME => {
                    if c.u8()? != 0 {
                        bail!("External 7z file names are unsupported");
                    }
                    if size == 0 || (size - 1) % 2 != 0 {
                        bail!("Broken 7z archive: invalid file names length");
                    }
                    let names = c.take(size - 1)?;
                    let mut count = 0u64;
                    let mut i = 0usize;
                    while i < names.len() {
                        count += 1;
                        while i < names.len() {
                            let u = u16::from_le_bytes([names[i], names[i + 1]]);
                            i += 2;
                            if u == 0 {
                                break;
                            }
                        }
                    }
                    if count != num_files {
                        bail!("Broken 7z archive: {count} names for {num_files} files");
                    }
                }
                K_C_TIME | K_A_TIME | K_M_TIME | K_WIN_ATTRIBUTES => {
                    let defined = c.all_or_bits(num_files)?;
                    if c.u8()? != 0 {
                        bail!("External 7z file attributes are unsupported");
                    }
                    let width = if prop == K_WIN_ATTRIBUTES { 4 } else { 8 };
                    for d in defined {
                        if d {
                            c.take(width)?;
                        }
                    }
                }
                K_START_POS => bail!("Unsupported 7z kStartPos property"),
                _ => {
                    c.take(size)?;
                }
            }
        }
        let empty = empty_streams
            .map(|v| v.iter().filter(|b| **b).count() as u64)
            .unwrap_or(0);
        let with_stream = num_files - empty.min(num_files);
        if with_stream > 0 && !si.has_sub_streams {
            bail!("Broken 7z archive: files with data but no SubStreamsInfo");
        }
        if with_stream > si.total_sub_streams {
            bail!("Broken 7z archive: more files with data than streams");
        }
        Ok(())
    }

    /// `data_end` = start of the next header: all packed streams must lie between the signature header and it.
    fn check_streams(si: &StreamsInfo, data_end: u64, lim: &Limits) -> Result<()> {
        let mut end = SIGNATURE_HEADER_SIZE
            .checked_add(si.pack_pos)
            .ok_or_else(|| anyhow!("Broken 7z archive: pack position overflow"))?;
        for s in &si.pack_sizes {
            end = end
                .checked_add(*s)
                .ok_or_else(|| anyhow!("Broken 7z archive: pack sizes overflow"))?;
        }
        if end > data_end {
            bail!("7z packed data overlaps the header or lies outside the file (truncated or crafted archive)");
        }
        let needed: u64 = si.folders.iter().map(|f| f.packed_streams).sum();
        if needed > si.pack_sizes.len() as u64 {
            bail!("Broken 7z archive: folders reference missing packed streams");
        }
        let mut total: u64 = 0;
        for f in &si.folders {
            check_folder_coders(f)?;
            total = total.saturating_add(f.unpack_size());
        }
        if total > lim.max_unpacked_total {
            bail!(
                "7z kernel archive declares {} MiB of content (limit {} MiB)",
                total >> 20,
                lim.max_unpacked_total >> 20
            );
        }
        Ok(())
    }

    fn validate_header(c: &mut Cur, data_end: u64, lim: &Limits) -> Result<()> {
        let mut nid = c.u8()?;
        if nid == K_ARCHIVE_PROPERTIES {
            loop {
                if c.u8()? == K_END {
                    break;
                }
                let n = c.num()?;
                c.take(n)?;
            }
            nid = c.u8()?;
        }
        if nid == K_ADDITIONAL_STREAMS_INFO {
            bail!("7z additional streams are unsupported");
        }
        let mut si = StreamsInfo::default();
        if nid == K_MAIN_STREAMS_INFO {
            si = read_streams_info(c, lim)?;
            nid = c.u8()?;
        }
        if nid == K_FILES_INFO {
            read_files_info(c, &si, lim)?;
            nid = c.u8()?;
        }
        if nid != K_END {
            bail!("Broken 7z archive: bad header terminator");
        }
        check_streams(&si, data_end, lim)
    }

    fn decode_single_coder(coder: &Coder, packed: &[u8], unpack: u64) -> Result<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        out.try_reserve_exact(unpack as usize)
            .map_err(|_| anyhow!("cannot allocate the decoded 7z header"))?;
        out.resize(unpack as usize, 0);
        let id = coder.id.as_slice();
        if id == ID_COPY {
            if (packed.len() as u64) < unpack {
                bail!("Broken 7z archive: stored header is truncated");
            }
            out.copy_from_slice(&packed[..unpack as usize]);
        } else if id == ID_LZMA {
            let dict = lzma_dict_size(&coder.props)?;
            let mut rd =
                sevenz_rust::lzma::LZMAReader::new_with_props(packed, unpack, coder.props[0], dict, None)?;
            rd.read_exact(&mut out)
                .context("Broken 7z archive: cannot decode the LZMA header")?;
        } else if id == ID_LZMA2 {
            // A window as large as the whole output always suffices; never allocate the declared one.
            let dict = lzma2_dict_size(&coder.props)?.min(unpack.max(4096)) as u32;
            let mut rd = sevenz_rust::lzma::LZMA2Reader::new(packed, dict, None);
            rd.read_exact(&mut out)
                .context("Broken 7z archive: cannot decode the LZMA2 header")?;
        } else if id == ID_AES256SHA256 {
            bail!("Encrypted 7z kernel archives are not supported");
        } else {
            bail!("Unsupported 7z header compression method {id:02x?}");
        }
        Ok(out)
    }

    fn decode_encoded_header<R: Read + Seek>(
        r: &mut R,
        c: &mut Cur,
        data_end: u64,
        lim: &Limits,
    ) -> Result<Vec<u8>> {
        let si = read_streams_info(c, lim)?;
        let folder = si
            .folders
            .first()
            .ok_or_else(|| anyhow!("Broken 7z archive: encoded header without folder"))?;
        let pack_size = *si
            .pack_sizes
            .first()
            .ok_or_else(|| anyhow!("Broken 7z archive: encoded header without packed stream"))?;
        check_folder_coders(folder)?;
        let unpack = folder.unpack_size();
        if unpack == 0 || unpack > MAX_HEADER_BYTES || pack_size > MAX_HEADER_BYTES {
            bail!("7z encoded header size out of range (packed {pack_size}, unpacked {unpack})");
        }
        let start = SIGNATURE_HEADER_SIZE
            .checked_add(si.pack_pos)
            .ok_or_else(|| anyhow!("Broken 7z archive: header position overflow"))?;
        let end = start
            .checked_add(pack_size)
            .ok_or_else(|| anyhow!("Broken 7z archive: header position overflow"))?;
        if end > data_end {
            bail!("7z encoded header data overlaps the header or lies outside the file (truncated or crafted archive)");
        }
        if folder.coders.len() != 1 || folder.coders[0].num_in != 1 || folder.coders[0].num_out != 1 {
            bail!("Unsupported 7z header encoding (expected a single LZMA/LZMA2/Copy coder)");
        }
        let packed = read_region(r, start, pack_size)?;
        let coder = &folder.coders[0];
        let decoded = catch_unwind(AssertUnwindSafe(|| decode_single_coder(coder, &packed, unpack)))
            .map_err(|_| anyhow!("Broken 7z archive: header decoder failed"))??;
        if folder.has_crc && crc32(&decoded) != folder.crc {
            bail!("7z encoded header CRC mismatch");
        }
        Ok(decoded)
    }

    /// Validate signature header, header location / CRC and the full (decoded) header grammar.
    pub(super) fn validate<R: Read + Seek>(r: &mut R, lim: &Limits) -> Result<()> {
        let file_len = r.seek(SeekFrom::End(0))?;
        if file_len < SIGNATURE_HEADER_SIZE {
            bail!("Not a 7z archive (file too small)");
        }
        let mut sh = [0u8; SIGNATURE_HEADER_SIZE as usize];
        r.seek(SeekFrom::Start(0))?;
        r.read_exact(&mut sh)?;
        if sh[..6] != SIGNATURE {
            bail!("Not a 7z archive (bad signature)");
        }
        if sh[6] != 0 {
            bail!("Unsupported 7z format version {}.{}", sh[6], sh[7]);
        }
        let start_crc = u32::from_le_bytes([sh[8], sh[9], sh[10], sh[11]]);
        if crc32(&sh[12..32]) != start_crc {
            bail!("7z start header CRC mismatch (corrupt, incomplete or crafted archive)");
        }
        let next_off = u64::from_le_bytes(sh[12..20].try_into().unwrap());
        let next_size = u64::from_le_bytes(sh[20..28].try_into().unwrap());
        let next_crc = u32::from_le_bytes([sh[28], sh[29], sh[30], sh[31]]);
        if next_size == 0 {
            bail!("7z archive is empty or incomplete (no header)");
        }
        if next_size > MAX_HEADER_BYTES {
            bail!("7z header size {next_size} exceeds the {MAX_HEADER_BYTES}-byte limit: refusing crafted archive");
        }
        let header_end = SIGNATURE_HEADER_SIZE
            .checked_add(next_off)
            .and_then(|v| v.checked_add(next_size))
            .ok_or_else(|| anyhow!("7z header offset overflow: refusing crafted archive"))?;
        if header_end > file_len {
            bail!(
                "7z header (offset {next_off} + size {next_size} + 32) lies beyond the end of the {file_len}-byte file: truncated or crafted archive"
            );
        }
        let header = read_region(r, SIGNATURE_HEADER_SIZE + next_off, next_size)?;
        if crc32(&header) != next_crc {
            bail!("7z header CRC mismatch (corrupt or crafted archive)");
        }
        // Packed streams (incl. an encoded header's own stream) always precede the next header.
        let data_end = SIGNATURE_HEADER_SIZE + next_off;
        let mut c = Cur::new(&header);
        match c.u8()? {
            K_HEADER => validate_header(&mut c, data_end, lim),
            K_ENCODED_HEADER => {
                let decoded = decode_encoded_header(r, &mut c, data_end, lim)?;
                let mut c2 = Cur::new(&decoded);
                if c2.u8()? != K_HEADER {
                    bail!("Broken 7z archive: encoded header does not contain a header");
                }
                validate_header(&mut c2, data_end, lim)
            }
            nid => bail!("Broken 7z archive: unexpected header id {nid:#04x}"),
        }
    }
}

/// Extract a local Chroma `.7z` package completely in-process using pure-Rust `sevenz-rust`.
/// Enforces local-only (non-UNC) path, `.7z` extension, safe sanitized kernel folder name,
/// atomic staging directory cleanup on failure, single top-level folder unwrapping, Zip-Slip
/// path containment, and size budget.
pub fn install_kernel_archive(config: &EngineConfig, archive_path: &Path) -> Result<serde_json::Value> {
    if is_unc_or_device_path(archive_path) {
        bail!("UNC / network / device paths are not permitted for kernel installation");
    }
    if !archive_path.exists() || !archive_path.is_file() {
        bail!("Archive not found: {}", archive_path.display());
    }
    let ext_ok = archive_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("7z"))
        .unwrap_or(false);
    if !ext_ok {
        bail!("Only .7z Chroma kernel archives are supported");
    }
    // The file name is only a fallback for the kernel id: a non-ASCII name (`浏览器内核.7z`) is fine when the
    // archive carries a top-level kernel folder (audit core-misc#11), see `unwrap_staged_kernel_root`.
    let stem: Option<String> = archive_path
        .file_stem()
        .and_then(|s| s.to_str())
        .and_then(|raw| sanitize_kernel_stem(raw).ok());

    const MAX_KERNEL_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GB safety cap
    const MAX_KERNEL_ENTRIES: usize = 50_000;

    // Validate the 7z structure BEFORE sevenz-rust parses it: its header parser allocates straight from
    // untrusted sizes and an allocation failure aborts the whole engine (audit core-misc#1). The same
    // share-read handle is then handed to sevenz-rust, so the validated bytes cannot be swapped underneath.
    let mut archive_file = open_archive_for_install(archive_path)
        .with_context(|| format!("Cannot open kernel archive {}", archive_path.display()))?;
    sevenz_preflight::validate(
        &mut archive_file,
        &sevenz_preflight::Limits {
            max_items: MAX_KERNEL_ENTRIES as u64,
            max_unpacked_total: MAX_KERNEL_BYTES,
        },
    )
    // Single-line message: the HTTP layer only renders the outermost error, so keep the reason in it.
    .map_err(|e| anyhow::anyhow!("Rejected kernel archive {}: {e:#}", archive_path.display()))?;
    std::io::Seek::seek(&mut archive_file, std::io::SeekFrom::Start(0))?;

    let target_kernels_dir = config.install_kernels_dir();
    fs::create_dir_all(&target_kernels_dir)?;
    let staging = target_kernels_dir.join(format!(".staging-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&staging)?;
    let mut staging_guard = DirCleanupGuard(Some(staging.clone()));
    let canonical_staging = staging.canonicalize()?;

    let mut total_written: u64 = 0;
    let mut entry_count: usize = 0;

    sevenz_rust::decompress_with_extract_fn(
        archive_file,
        &canonical_staging,
        |entry, reader, dest| {
            entry_count += 1;
            if entry_count > MAX_KERNEL_ENTRIES {
                return Err(sevenz_rust::Error::Other(
                    format!("7z kernel archive exceeded {MAX_KERNEL_ENTRIES} entry count safety cap").into(),
                ));
            }
            if entry.is_anti_item {
                return Ok(true);
            }
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            let unix_mode = (entry.windows_attributes >> 16) & 0o170000;
            if entry.has_windows_attributes
                && ((entry.windows_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    || unix_mode == 0o120000)
            {
                return Err(sevenz_rust::Error::Other(
                    format!("Blocked symlink/reparse entry in 7z archive: {}", entry.name()).into(),
                ));
            }
            let rel_name = entry.name();
            let has_unsafe_comp = Path::new(rel_name).components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            });
            let has_illegal_win_seg = rel_name.split(['/', '\\']).any(|seg| {
                if seg.is_empty() {
                    return false;
                }
                if seg.ends_with('.')
                    || seg.ends_with(' ')
                    || seg.chars().any(|c| {
                        c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*')
                    })
                {
                    return true;
                }
                let stem = seg
                    .trim_end_matches(['.', ' '])
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(' ')
                    .to_ascii_uppercase();
                matches!(
                    stem.as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "CONIN$"
                        | "CONOUT$"
                        | "CLOCK$"
                        | "COM0"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT0"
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
            });
            if has_unsafe_comp
                || has_illegal_win_seg
                || rel_name.starts_with('/')
                || rel_name.starts_with('\\')
                || rel_name.contains(':')
            {
                return Err(sevenz_rust::Error::Other(
                    format!("Blocked unsafe 7z path: {rel_name}").into(),
                ));
            }
            if !dest.starts_with(&canonical_staging) {
                return Err(sevenz_rust::Error::Other(
                    format!("Blocked 7z path escape: {}", dest.display()).into(),
                ));
            }
            if entry.is_directory() {
                fs::create_dir_all(dest).map_err(|e| sevenz_rust::Error::io(e))?;
                return Ok(true);
            }
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| sevenz_rust::Error::io(e))?;
            }
            let mut out = fs::File::create(dest).map_err(|e| sevenz_rust::Error::io(e))?;
            let remaining = MAX_KERNEL_BYTES.saturating_sub(total_written);
            let mut limited = std::io::Read::take(reader, remaining + 1);
            let copied = std::io::copy(&mut limited, &mut out).map_err(|e| sevenz_rust::Error::io(e))?;
            if copied > remaining {
                return Err(sevenz_rust::Error::Other(
                    "7z kernel archive exceeded 2 GB decompressed size limit".into(),
                ));
            }
            total_written += copied;
            Ok(true)
        },
    )
    .with_context(|| format!("Pure-Rust 7z decompression failed for {}", archive_path.display()))?;

    let (source_root, final_id) = unwrap_staged_kernel_root(&canonical_staging, stem.as_deref())?;
    let final_target = target_kernels_dir.join(&final_id);
    // Atomic backup/swap when replacing an existing kernel so a failed rename never destroys it
    let backup_target = if final_target.exists() {
        let bk = target_kernels_dir.join(format!(".backup-{}", Uuid::new_v4().simple()));
        fs::rename(&final_target, &bk)?;
        Some(bk)
    } else {
        None
    };
    if let Err(err) = fs::rename(&source_root, &final_target) {
        if let Some(ref bk) = backup_target {
            let _ = fs::rename(bk, &final_target);
        }
        return Err(err.into());
    }
    if let Some(bk) = backup_target {
        let _ = fs::remove_dir_all(bk);
    }
    if source_root == canonical_staging {
        staging_guard.0 = None;
    }
    // If source_root was an unwrapped child dir, staging_guard drops and deletes the empty staging wrapper
    // runtime-chromium#11: a freshly installed Chroma kernel never collects profile UUIDs in debug.log.
    let _ = crate::runtime::suppress_chroma_kernel_debug_log(&final_target.join("browser").join("chrome.exe"));
    let canonical_final = final_target.canonicalize().unwrap_or(final_target);

    Ok(serde_json::json!({
        "id": final_id,
        "path": canonical_final.to_string_lossy(),
        "extractor": "pure-rust-sevenz"
    }))
}

/// Tests for the audit fixes owned by this file (core-misc#1 / #6 / #8 / #11, runtime-chromium#8).
#[cfg(test)]
mod audit_fix_tests {
    use super::*;
    use std::io::Cursor;

    const LIMITS: sevenz_preflight::Limits = sevenz_preflight::Limits {
        max_items: 50_000,
        max_unpacked_total: 2 * 1024 * 1024 * 1024,
    };

    fn tmp_root(tag: &str) -> PathBuf {
        let t = std::env::temp_dir().join(format!("km_kmfix_{tag}_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&t).unwrap();
        t
    }

    fn test_cfg(tmp: &Path) -> EngineConfig {
        let mut cfg = EngineConfig::discover(Some(tmp.to_path_buf()), Some(tmp.join("data")), None, None);
        cfg.kernels_dir = tmp.join("kernels");
        cfg.fallback_kernels_dir = None;
        fs::create_dir_all(&cfg.kernels_dir).unwrap();
        cfg
    }

    fn preflight(bytes: &[u8]) -> Result<()> {
        sevenz_preflight::validate(&mut Cursor::new(bytes.to_vec()), &LIMITS)
    }

    /// 7z variable-length number (always valid; small values use the 1-byte form).
    fn num(v: u64) -> Vec<u8> {
        if v < 0x80 {
            vec![v as u8]
        } else {
            let mut o = vec![0xFF];
            o.extend_from_slice(&v.to_le_bytes());
            o
        }
    }

    fn start_header(next_off: u64, next_size: u64, next_crc: u32) -> Vec<u8> {
        let mut tail = Vec::new();
        tail.extend_from_slice(&next_off.to_le_bytes());
        tail.extend_from_slice(&next_size.to_le_bytes());
        tail.extend_from_slice(&next_crc.to_le_bytes());
        let mut sh = vec![b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4];
        sh.extend_from_slice(&sevenz_preflight::crc32(&tail).to_le_bytes());
        sh.extend_from_slice(&tail);
        sh
    }

    /// Well-formed container (valid CRCs) around arbitrary packed bytes + header bytes.
    fn build_7z(packed: &[u8], header: &[u8]) -> Vec<u8> {
        let mut f = start_header(packed.len() as u64, header.len() as u64, sevenz_preflight::crc32(header));
        f.extend_from_slice(packed);
        f.extend_from_slice(header);
        f
    }

    fn cat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    fn header_kind(archive: &[u8]) -> u8 {
        let off = u64::from_le_bytes(archive[12..20].try_into().unwrap()) as usize;
        archive[32 + off]
    }

    #[test]
    fn nt_namespace_and_non_drive_paths_are_rejected_before_fs_access() {
        for bad in [
            r"\??\UNC\attacker.example\share\chroma.7z",
            r"\??\unc\attacker.example\share\chroma.7z",
            r"\??\C:\Windows",
            "/??/UNC/attacker.example/share/x.7z",
            r"\\?\UNC\attacker.example\share\a.7z",
            r"\\?\C:\Kernels\chroma-156.7z",
            r"\\?\GLOBALROOT\Device\Mup\attacker\share\x.7z",
            r"\\.\PhysicalDrive0",
            r"\\attacker.example\share\chroma.7z",
            "//attacker.example/share/chroma.7z",
            r"/\attacker.example\share",
            r"\Device\Mup\attacker\share\x.7z",
            r"\Windows\System32",
            r"C:relative\x.7z",
            r"kernels\chroma.7z",
            "chroma.7z",
            r" C:\Kernels\chroma.7z",
            r"C:\Kernels\chroma.7z:evil",
            r"C:\Kernels\CON",
            r"C:\Kernels\nul.7z",
            r"C:\Kernels\COM1.txt",
            r"C:\Kernels\a?b.7z",
            "C:\\Kernels\\a\u{1}b.7z",
            "",
        ] {
            assert!(is_unc_or_device_path(Path::new(bad)), "must reject {bad:?}");
            assert!(!is_plain_local_drive_path(Path::new(bad)), "must reject {bad:?}");
        }
        for good in [
            r"C:\Kernels\chroma-156.7z",
            r"d:\Program Files\Kameleo\kernels\chroma-158 (1).7z",
            "C:/Users/me/Downloads/chroma-158.7z",
            r"C:\Kernels\浏览器内核.7z",
            r"C:\Kernels\console\x.7z",
            r"C:\Kernels\chroma.7z  ",
        ] {
            assert!(!is_unc_or_device_path(Path::new(good)), "must accept {good:?}");
        }
    }

    #[test]
    fn kernel_stem_sanitizer_keeps_words_apart() {
        assert_eq!(sanitize_kernel_stem("chroma-158 (1)").unwrap(), "chroma-158-1");
        assert_eq!(sanitize_kernel_stem("chroma-158").unwrap(), "chroma-158");
        assert_eq!(sanitize_kernel_stem("内核158").unwrap(), "158");
        assert_eq!(sanitize_kernel_stem(".hidden").unwrap(), "hidden");
        assert!(sanitize_kernel_stem("浏览器内核").is_err());
        assert!(sanitize_kernel_stem("..").is_err());
        assert!(sanitize_kernel_stem("a..b").is_err());
        assert!(sanitize_kernel_stem(&"x".repeat(300)).unwrap().len() <= 96);
    }

    #[test]
    fn non_ascii_archive_name_uses_top_level_folder_name() {
        let tmp = tmp_root("naming");
        let staged = tmp.join("staged");
        let b = staged.join("chroma-157-userinstalled").join("browser");
        fs::create_dir_all(&b).unwrap();
        fs::write(b.join("chrome.exe"), b"MZ").unwrap();
        let (_, id) = unwrap_staged_kernel_root(&staged, None).unwrap();
        assert_eq!(id, "chroma-157-userinstalled");
        // Folder without the engine prefix + unusable file name: folder name gets the prefix.
        let staged2 = tmp.join("staged2");
        let b2 = staged2.join("custom wrap").join("browser");
        fs::create_dir_all(&b2).unwrap();
        fs::write(b2.join("chrome.exe"), b"MZ").unwrap();
        assert_eq!(unwrap_staged_kernel_root(&staged2, None).unwrap().1, "chroma-custom-wrap");
        // `browser/` at the archive root: only the file name can name it.
        let staged3 = tmp.join("staged3");
        fs::create_dir_all(staged3.join("browser")).unwrap();
        fs::write(staged3.join("browser").join("chrome.exe"), b"MZ").unwrap();
        assert!(unwrap_staged_kernel_root(&staged3, None).is_err());
        assert_eq!(
            unwrap_staged_kernel_root(&staged3, Some("chroma-158-1")).unwrap().1,
            "chroma-158-1"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn audit_32_byte_start_header_is_rejected_without_aborting() {
        // Exactly the audit trigger: NextHeaderOffset = 0, NextHeaderSize = 1 TiB, valid StartHeaderCRC.
        let evil = start_header(0, 0x100_0000_0000, 0);
        assert_eq!(evil.len(), 32);
        let err = preflight(&evil).unwrap_err().to_string();
        assert!(err.contains("exceeds"), "{err}");

        // Size under the cap but beyond the end of the file.
        let err = preflight(&start_header(0, 1024 * 1024, 0)).unwrap_err().to_string();
        assert!(err.contains("beyond the end"), "{err}");
        // Offset overflow.
        assert!(preflight(&start_header(u64::MAX - 8, 64, 0)).is_err());
        // All-zero start header ("incomplete archive" heuristics path in sevenz-rust) is refused.
        let mut zero = vec![b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4];
        zero.extend_from_slice(&[0u8; 24]);
        zero.extend_from_slice(&[0x01, 0x05, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0x40, 0x00, 0x00]);
        assert!(preflight(&zero).is_err());
        // Bad CRC / not a 7z.
        let mut bad_crc = evil.clone();
        bad_crc[8] ^= 0xFF;
        assert!(preflight(&bad_crc).unwrap_err().to_string().contains("CRC"));
        assert!(preflight(b"not a 7z archive at all, definitely not").is_err());

        // End to end through the installer: clean error, nothing left behind, engine still alive.
        let tmp = tmp_root("evil");
        let cfg = test_cfg(&tmp);
        let arc = tmp.join("chroma-999-evil.7z");
        fs::write(&arc, &evil).unwrap();
        let err = install_kernel_archive(&cfg, &arc).unwrap_err();
        assert!(format!("{err:#}").contains("Rejected kernel archive"), "{err:#}");
        assert_eq!(fs::read_dir(&cfg.kernels_dir).unwrap().count(), 0, "no .staging-* leftovers");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn crafted_header_counts_and_dictionaries_are_rejected() {
        // (a) 2^30 files -> sevenz-rust would `vec![entry; 2^30]` (~150 GiB) and abort.
        let h = cat(&[&[0x01, 0x05], &num(1 << 30), &[0x00, 0x00]]);
        let err = preflight(&build_7z(&[], &h)).unwrap_err().to_string();
        assert!(err.contains("files"), "{err}");

        // (b) 2^40 folders.
        let h = cat(&[&[0x01, 0x04, 0x07, 0x0B], &num(1 << 40), &[0x00]]);
        let err = preflight(&build_7z(&[], &h)).unwrap_err().to_string();
        assert!(err.contains("folders"), "{err}");

        // (c) coder property blob larger than the header (`vec![0u8; properties_size]`).
        let h = cat(&[
            &[0x01, 0x04, 0x06, 0x00, 0x01, 0x09, 0x01, 0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x21, 0x21],
            &num(1 << 40),
        ]);
        assert!(preflight(&build_7z(&[0], &h)).is_err());

        // (d) huge coder stream counts (`Vec::with_capacity(num_bind_pairs)`).
        let h = cat(&[
            &[0x01, 0x04, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x11, 0x00],
            &num(1 << 40),
            &num(1 << 40),
        ]);
        assert!(preflight(&build_7z(&[], &h)).is_err());

        // A one-folder main stream whose single coder is `coder` (id + props), unpacking `unpack` bytes.
        let main_with_coder = |coder: &[u8], unpack: u64| -> Vec<u8> {
            cat(&[
                &[0x01, 0x04],                               // kHeader, kMainStreamsInfo
                &[0x06, 0x00, 0x01, 0x09, 0x04, 0x00],       // PackInfo: pos 0, 1 stream, size 4, end
                &[0x07, 0x0B, 0x01, 0x00, 0x01],             // UnpackInfo: kFolder, 1 folder, inline, 1 coder
                coder,
                &[0x0C],                                     // kCodersUnpackSize
                &num(unpack),
                &[0x00],                                     // end UnpackInfo
                &[0x00],                                     // end StreamsInfo
                &[0x00],                                     // end Header
            ])
        };
        // (e) LZMA2 dictionary byte 40 -> 4 GiB window allocation.
        let err = preflight(&build_7z(&[0; 4], &main_with_coder(&[0x21, 0x21, 0x01, 40], 100)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("dictionary"), "{err}");
        // (f) LZMA with a 4 GiB dictionary over 3 GiB of output (window is not shrunk).
        let err = preflight(&build_7z(
            &[0; 4],
            &main_with_coder(&[0x23, 0x03, 0x01, 0x01, 0x05, 0x5D, 0xF0, 0xFF, 0xFF, 0xFF], 3 << 30),
        ))
        .unwrap_err()
        .to_string();
        assert!(err.contains("dictionary") || err.contains("content"), "{err}");
        // (g) AES-encrypted folders (empty password -> endless key derivation in other decoders).
        let err = preflight(&build_7z(&[0; 4], &main_with_coder(&[0x04, 0x06, 0xF1, 0x07, 0x01], 4)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("Encrypted"), "{err}");
        // (h) a sane LZMA2 folder is fine...
        assert!(preflight(&build_7z(&[0; 4], &main_with_coder(&[0x21, 0x21, 0x01, 24], 100))).is_ok());
        // ...but not if its packed bytes overlap the header / lie outside the file.
        assert!(preflight(&build_7z(&[0; 2], &main_with_coder(&[0x21, 0x21, 0x01, 24], 100))).is_err());
        // (i) more than 2 GiB of declared content.
        let err = preflight(&build_7z(&[0; 4], &main_with_coder(&[0x01, 0x00], 3 << 30)))
            .unwrap_err()
            .to_string();
        assert!(err.contains("content"), "{err}");

        // (j) encoded header announcing a 1 TiB decoded header (`buf.resize(unpack_size)`).
        let enc = cat(&[
            &[0x17],
            &[0x06, 0x00, 0x01, 0x09, 0x04, 0x00],
            &[0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C],
            &num(1 << 40),
            &[0x00, 0x00],
        ]);
        let err = preflight(&build_7z(&[0; 4], &enc)).unwrap_err().to_string();
        assert!(err.contains("out of range"), "{err}");
        // (k) encoded (stored) header whose decoded content declares 2^30 files.
        let inner = cat(&[&[0x01, 0x05], &num(1 << 30), &[0x00, 0x00]]);
        let enc = cat(&[
            &[0x17],
            &[0x06, 0x00, 0x01, 0x09],
            &num(inner.len() as u64),
            &[0x00],
            &[0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C],
            &num(inner.len() as u64),
            &[0x00, 0x00],
        ]);
        let err = preflight(&build_7z(&inner, &enc)).unwrap_err().to_string();
        assert!(err.contains("files"), "{err}");
    }

    fn make_kernel_tree(root: &Path, name: &str, extra_files: usize) -> PathBuf {
        let b = root.join(name).join("browser");
        fs::create_dir_all(b.join("locales")).unwrap();
        fs::write(b.join("chrome.exe"), b"MZ_FAKE_CHROME_EXE".repeat(64)).unwrap();
        fs::write(b.join("157.0.7000.10.manifest"), b"<assembly/>").unwrap();
        for i in 0..extra_files {
            fs::write(
                b.join("locales").join(format!("resource-file-number-{i:04}.pak")),
                format!("payload {i}").repeat(16),
            )
            .unwrap();
        }
        root.join(name)
    }

    #[test]
    fn real_archives_pass_preflight_and_install_with_non_ascii_names() {
        let tmp = tmp_root("real");
        let cfg = test_cfg(&tmp);

        // Many entries -> sevenz-rust writes an LZMA-encoded header.
        let src = tmp.join("src");
        let kroot = make_kernel_tree(&src, "chroma-157-userinstalled", 60);
        let arc = tmp.join("浏览器内核.7z");
        // (`compress_to_path(dir)` stores the dir's CONTENTS, so pass the parent to keep the top-level folder.)
        sevenz_rust::compress_to_path(&src, &arc).unwrap();
        let bytes = fs::read(&arc).unwrap();
        assert_eq!(header_kind(&bytes), 0x17, "expected an encoded header");
        preflight(&bytes).unwrap();
        let res = install_kernel_archive(&cfg, &arc).unwrap();
        assert_eq!(res["id"], "chroma-157-userinstalled");
        let listed = list_installed_kernels(&cfg);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].major_version, 157);

        // Root-level `browser/` layout named by a browser-renamed file (`chroma-158 (1).7z`).
        let src2 = tmp.join("src2");
        fs::create_dir_all(src2.join("browser")).unwrap();
        fs::write(src2.join("browser").join("chrome.exe"), b"MZ").unwrap();
        let arc2 = tmp.join("chroma-158 (1).7z");
        sevenz_rust::compress_to_path(&src2, &arc2).unwrap();
        preflight(&fs::read(&arc2).unwrap()).unwrap();
        let res2 = install_kernel_archive(&cfg, &arc2).unwrap();
        assert_eq!(res2["id"], "chroma-158-1");

        // Root-level `browser/` + non-ASCII file name: no usable name -> clean error, no leftovers.
        let arc3 = tmp.join("内核.7z");
        fs::copy(&arc2, &arc3).unwrap();
        let err = format!("{:#}", install_kernel_archive(&cfg, &arc3).unwrap_err());
        assert!(err.contains("Cannot derive a kernel name"), "{err}");
        let leftovers: Vec<_> = fs::read_dir(&cfg.kernels_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .collect();
        assert!(leftovers.is_empty());

        // Truncated copy of a valid archive is refused by the pre-flight.
        let cut = &bytes[..bytes.len() - 7];
        assert!(preflight(cut).is_err());

        // Archives produced by the real 7-Zip (BCJ2 multi-stream folders, raw / LZMA headers, LZMA2).
        let sevenz_exe = Path::new(r"D:\Program Files\Kameleo\7z.exe");
        if sevenz_exe.exists() {
            for (i, args) in [
                vec!["-mx=1"],
                vec!["-mx=9", "-mf=BCJ2"],
                vec!["-mhc=off"],
                vec!["-m0=LZMA", "-mx=5"],
                vec!["-ms=off", "-mmt=2"],
            ]
            .into_iter()
            .enumerate()
            {
                let out = tmp.join(format!("seven-{i}.7z"));
                let st = std::process::Command::new(sevenz_exe)
                    .arg("a")
                    .arg("-t7z")
                    .args(&args)
                    .arg(&out)
                    .arg(&kroot)
                    .output()
                    .unwrap();
                assert!(st.status.success(), "7z.exe {args:?} failed");
                let produced = fs::read(&out).unwrap();
                if args.contains(&"-mhc=off") {
                    assert_eq!(header_kind(&produced), 0x01, "expected a raw header");
                }
                preflight(&produced).unwrap_or_else(|e| panic!("7z.exe {args:?}: {e:#}"));
                let installed = install_kernel_archive(&cfg, &out).unwrap_or_else(|e| panic!("7z.exe {args:?}: {e:#}"));
                assert_eq!(installed["id"], "chroma-157-userinstalled");
            }
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    /// A 7z whose header passes the pre-flight but whose packed data is corrupt fails with an anyhow chain
    /// whose root cause is more than the outer "decompression failed for <path>" context; the HTTP handler
    /// (kameleo-server `install_error_message`) renders the whole chain (`{:#}`).
    #[test]
    fn corrupt_packed_data_error_keeps_its_cause_in_the_chain() {
        let tmp = tmp_root("chain");
        let cfg = test_cfg(&tmp);
        let src = tmp.join("src");
        make_kernel_tree(&src, "chroma-157-chain", 40);
        let arc = tmp.join("chroma-157-chain.7z");
        sevenz_rust::compress_to_path(&src, &arc).unwrap();
        let mut bytes = fs::read(&arc).unwrap();
        // The file data is the first packed stream right after the 32-byte start header; the (encoded)
        // header sits at the end and stays intact, so the pre-flight still passes.
        for b in &mut bytes[32 + 8..32 + 40] {
            *b ^= 0x5A;
        }
        fs::write(&arc, &bytes).unwrap();
        preflight(&bytes).unwrap();
        let err = install_kernel_archive(&cfg, &arc).unwrap_err();
        let outer = err.to_string();
        let full = format!("{err:#}");
        eprintln!("install error: {full}");
        assert!(outer.contains("decompression failed"), "{full}");
        assert!(err.chain().count() >= 2, "the cause must be kept in the chain: {full}");
        assert!(full.starts_with(&outer) && full.len() > outer.len() + 2, "{full}");
        let leftovers: Vec<_> = fs::read_dir(&cfg.kernels_dir).unwrap().flatten().collect();
        assert!(leftovers.is_empty(), "no staging leftovers: {leftovers:?}");
        let _ = fs::remove_dir_all(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unc_path_rejected_before_fs_access() {
        assert!(is_unc_or_device_path(Path::new(r"\\attacker.example\share\chroma-156.7z")));
        assert!(is_unc_or_device_path(Path::new("//attacker.example/share/chroma-156.7z")));
        assert!(is_unc_or_device_path(Path::new(r"\\?\UNC\attacker.example\share\a.7z")));
        assert!(is_unc_or_device_path(Path::new(r"\\.\PhysicalDrive0")));
        assert!(!is_unc_or_device_path(Path::new(r"C:\Kernels\chroma-156.7z")));
        // Intentional change (audit core-misc#8): verbatim `\\?\C:\` is refused too; only plain drive paths pass.
        assert!(is_unc_or_device_path(Path::new(r"\\?\C:\Kernels\chroma-156.7z")));
    }

    #[test]
    fn test_corrupt_7z_cleans_staging_and_single_folder_unwraps() {
        let tmp = std::env::temp_dir().join(format!("km_kmgr_{}", Uuid::new_v4()));
        let mut cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        cfg.kernels_dir = tmp.join("kernels");
        cfg.fallback_kernels_dir = None;
        fs::create_dir_all(&cfg.kernels_dir).unwrap();

        // 1. Corrupt .7z archive must fail cleanly and leave ZERO dirty dirs in kernels_dir
        let bad_7z = tmp.join("chroma-999.7z");
        fs::write(&bad_7z, b"not a valid 7z archive").unwrap();
        assert!(install_kernel_archive(&cfg, &bad_7z).is_err());
        let leftover: Vec<_> = fs::read_dir(&cfg.kernels_dir).unwrap().collect();
        assert!(leftover.is_empty(), "failed install must leave 0 dirty dirs");

        // 2. UNC path rejected cleanly
        assert!(install_kernel_archive(&cfg, Path::new(r"\\127.0.0.1\share\chroma-156.7z")).is_err());

        // 3. Nested top-level folder unwrapping prevents chroma-156/chroma-156/browser/chrome.exe
        let staged = tmp.join("staged_nested");
        let nested_browser = staged.join("chroma-156").join("browser");
        fs::create_dir_all(&nested_browser).unwrap();
        fs::write(nested_browser.join("chrome.exe"), b"MZ").unwrap();
        let (root, id) = unwrap_staged_kernel_root(&staged, Some("chroma-156")).unwrap();
        assert_eq!(root, staged.join("chroma-156"));
        assert_eq!(id, "chroma-156");
        assert!(root.join("browser").join("chrome.exe").exists());

        // 4. Custom non-chroma- archive stem still gets `chroma-` prefix so list_installed_kernels discovers it!
        let staged_custom = tmp.join("staged_custom");
        let custom_browser = staged_custom.join("custom-wrap").join("browser");
        fs::create_dir_all(&custom_browser).unwrap();
        fs::write(custom_browser.join("chrome.exe"), b"MZ").unwrap();
        fs::write(staged_custom.join("README.txt"), b"info").unwrap();
        let (root2, id2) = unwrap_staged_kernel_root(&staged_custom, Some("custom-pack")).unwrap();
        assert_eq!(root2, staged_custom.join("custom-wrap"));
        assert_eq!(id2, "chroma-custom-pack");

        // 5. Real .7z extraction test (if read-only 7z.exe is present on host): nested folder unwraps,
        //    non-chroma stem becomes discoverable by `list_installed_kernels`, and overwrite succeeds cleanly.
        let sevenz_exe = Path::new(r"D:\Program Files\Kameleo\7z.exe");
        if sevenz_exe.exists() {
            let src_wrap = tmp.join("real7z_src").join("nested-top").join("browser");
            fs::create_dir_all(&src_wrap).unwrap();
            fs::write(src_wrap.join("chrome.exe"), b"MZ_FAKE_CHROME").unwrap();
            fs::write(src_wrap.join("156.0.8078.36.manifest"), b"<assembly/>").unwrap();
            let arc = tmp.join("my-custom-156.7z");
            let status = std::process::Command::new(sevenz_exe)
                .args(["a", &arc.to_string_lossy(), &tmp.join("real7z_src").join("nested-top").to_string_lossy()])
                .output()
                .unwrap();
            assert!(status.status.success(), "7z archive creation failed");
            let res1 = install_kernel_archive(&cfg, &arc).unwrap();
            assert_eq!(res1["id"], "chroma-my-custom-156");
            let installed = list_installed_kernels(&cfg);
            assert_eq!(installed.len(), 1);
            assert_eq!(installed[0].id, "chroma-my-custom-156");
            assert_eq!(installed[0].major_version, 156);
            // Re-installing same archive exercises atomic backup/swap cleanly
            let res2 = install_kernel_archive(&cfg, &arc).unwrap();
            assert_eq!(res2["id"], "chroma-my-custom-156");
            assert_eq!(list_installed_kernels(&cfg).len(), 1);
        }

        // 4b. Empty `browser/` directory WITHOUT `chrome.exe` or `firefox.exe` MUST be rejected!
        let staged_empty = tmp.join("staged_empty");
        fs::create_dir_all(staged_empty.join("chroma-158").join("browser")).unwrap();
        assert!(
            unwrap_staged_kernel_root(&staged_empty, Some("chroma-158")).is_err(),
            "empty browser/ dir without chrome.exe or firefox.exe must be rejected"
        );
        let staged_root_empty = tmp.join("staged_root_empty");
        fs::create_dir_all(staged_root_empty.join("browser")).unwrap();
        assert!(
            unwrap_staged_kernel_root(&staged_root_empty, Some("chroma-158")).is_err(),
            "root browser/ dir without executable must be rejected"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_round3_manifest_version_filters_non_numeric() {
        let tmp = std::env::temp_dir().join(format!(
            "km_r3_manifest_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let browser = tmp.join("browser");
        fs::create_dir_all(&browser).unwrap();
        let chrome_exe = browser.join("chrome.exe");
        fs::write(&chrome_exe, b"MZ").unwrap();
        // Non-version manifests sorting alphabetically BEFORE numeric versions must be ignored!
        fs::write(browser.join("0.0.0.0.manifest"), b"<assembly/>").unwrap();
        fs::write(browser.join("app.manifest"), b"<assembly/>").unwrap();
        fs::write(browser.join("chrome.exe.manifest"), b"<assembly/>").unwrap();
        fs::write(browser.join("156.0.8078.36.manifest"), b"<assembly/>").unwrap();
        fs::write(browser.join("158.0.8127.37.manifest"), b"<assembly/>").unwrap();

        let ver = read_kernel_version_from_chrome_exe(&chrome_exe);
        assert_eq!(ver, Some((158, "158.0.8127.37".to_string())));

        let _ = fs::remove_dir_all(&tmp);
    }
}
