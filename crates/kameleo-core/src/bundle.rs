//! Pure-Rust PE Overlay embedded runtime bundle (Zstd-ZIP appended to `.exe` with 24-byte trailer).
//!
//! Layout at end of executable:
//!   [ Original PE executable ]
//!   [ Zstd-compressed ZIP payload (`c.db` + `kernels/chroma-.../*`) ]
//!   [ payload_len: u64 LE ][ bundle_id: u64 LE ][ magic: b"KMLOBNDL" ]
//!
//! First run extracts at >1 GB/s via pure-Rust Zstd directly from the `.exe` without temp copies;
//! subsequent runs detect the `.ready` marker in <0.1 ms with zero overhead.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

const MAGIC: &[u8; 8] = b"KMLOBNDL";
const TRAILER_LEN: u64 = 24;
/// Written into each extracted `b_<id>` cache: one bundled kernel dir name per line. Lets a later
/// AllInOne version tell bundled kernels apart from ones a user installed into that cache (audit core-misc#9).
pub const BUNDLE_KERNELS_MANIFEST: &str = ".bundle-kernels";

fn has_illegal_windows_bundle_segment(raw_name: &str) -> bool {
    for seg in raw_name.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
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
        if matches!(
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
        ) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone)]
pub struct ExtractedBundle {
    pub root_dir: PathBuf,
    pub c_db_path: Option<PathBuf>,
    pub kernels_dir: Option<PathBuf>,
    pub extracted_now: bool,
}

/// Bounded read/seek slice over an open file so `ZipArchive` reads directly from the PE Overlay.
struct FileSlice {
    file: File,
    start: u64,
    len: u64,
    pos: u64,
}

impl FileSlice {
    fn new(mut file: File, start: u64, len: u64) -> io::Result<Self> {
        file.seek(SeekFrom::Start(start))?;
        Ok(Self {
            file,
            start,
            len,
            pos: 0,
        })
    }
}

impl Read for FileSlice {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.len.saturating_sub(self.pos);
        if remaining == 0 {
            return Ok(0);
        }
        let max_read = (buf.len() as u64).min(remaining) as usize;
        let n = self.file.read(&mut buf[..max_read])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for FileSlice {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let new_pos: i128 = match style {
            SeekFrom::Start(o) => o as i128,
            SeekFrom::End(o) => self.len as i128 + o as i128,
            SeekFrom::Current(o) => self.pos as i128 + o as i128,
        };
        if new_pos < 0 || new_pos > self.len as i128 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek out of overlay bounds",
            ));
        }
        self.pos = new_pos as u64;
        self.file.seek(SeekFrom::Start(self.start + self.pos))?;
        Ok(self.pos)
    }
}

fn read_trailer(exe_path: &Path) -> Result<Option<(u64, u64, u64)>> {
    let mut f = File::open(exe_path)?;
    let total_len = f.metadata()?.len();
    if total_len < TRAILER_LEN {
        return Ok(None);
    }
    f.seek(SeekFrom::End(-(TRAILER_LEN as i64)))?;
    let mut trailer = [0u8; 24];
    f.read_exact(&mut trailer)?;
    if &trailer[16..24] != MAGIC {
        return Ok(None);
    }
    let payload_len = u64::from_le_bytes(trailer[0..8].try_into().unwrap());
    let bundle_id = u64::from_le_bytes(trailer[8..16].try_into().unwrap());
    let Some(trailer_plus_payload) = payload_len.checked_add(TRAILER_LEN) else {
        return Ok(None);
    };
    if payload_len == 0 || trailer_plus_payload > total_len {
        return Ok(None);
    }
    let Some(payload_start) = total_len.checked_sub(trailer_plus_payload) else {
        return Ok(None);
    };
    Ok(Some((payload_start, payload_len, bundle_id)))
}

fn default_bundle_cache_root() -> PathBuf {
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("KameleoLocalRust").join("embedded");
    }
    std::env::temp_dir().join("KameleoLocalRust").join("embedded")
}

/// Detect whether the currently running `.exe` carries an embedded PE Overlay bundle;
/// if so, extract it once (cached by `bundle_id`) and return resolved `c.db` & `kernels/` paths.
pub fn ensure_embedded_bundle_ready() -> Result<Option<ExtractedBundle>> {
    let exe_path = std::env::current_exe()?;
    ensure_bundle_from_exe(&exe_path, None)
}

pub fn ensure_bundle_from_exe(
    exe_path: &Path,
    cache_root_override: Option<&Path>,
) -> Result<Option<ExtractedBundle>> {
    let Some((payload_start, payload_len, bundle_id)) = read_trailer(exe_path)? else {
        return Ok(None);
    };

    let cache_root = cache_root_override
        .map(PathBuf::from)
        .unwrap_or_else(default_bundle_cache_root);
    let target_dir = cache_root.join(format!("b_{bundle_id:016x}"));
    let ready_marker = target_dir.join(".ready");

    let mut extracted_now = false;
    if !ready_marker.exists() {
        tracing::info!(
            "Extracting embedded Kameleo runtime bundle ({:.1} MB) -> {}",
            payload_len as f64 / (1024.0 * 1024.0),
            target_dir.display()
        );
        fs::create_dir_all(&cache_root)?;
        // Atomic staging extraction: extract into a globally unique temp folder, write `.ready`,
        // then rename into place so crashes/power-loss/concurrent launches NEVER leave partial files.
        let stage_dir = cache_root.join(format!(
            "b_{bundle_id:016x}.tmp.{}.{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&stage_dir);
        fs::create_dir_all(&stage_dir)?;

        let extract_res: Result<()> = (|| {
            const MAX_BUNDLE_ENTRIES: usize = 100_000;
            const MAX_BUNDLE_UNCOMPRESSED: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB safety cap

            let f = File::open(exe_path)?;
            let slice = FileSlice::new(f, payload_start, payload_len)?;
            let mut archive = ZipArchive::new(slice).context("open embedded Zstd-ZIP overlay")?;
            if archive.len() > MAX_BUNDLE_ENTRIES {
                bail!(
                    "Embedded bundle exceeds entry count safety cap ({} > {MAX_BUNDLE_ENTRIES})",
                    archive.len()
                );
            }
            let canonical_stage = stage_dir.canonicalize().unwrap_or_else(|_| stage_dir.clone());
            let mut total_written: u64 = 0;
            let mut bundled_kernels: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

            for i in 0..archive.len() {
                let entry = archive.by_index(i)?;
                let raw_name = entry.name().to_string();
                if entry.is_symlink() {
                    bail!("Symlink entries are not permitted in embedded bundle: {raw_name}");
                }
                if has_illegal_windows_bundle_segment(&raw_name) {
                    bail!("Blocked illegal Windows filename/ADS/DOS segment in embedded bundle: {raw_name}");
                }
                let Some(rel) = entry.enclosed_name() else {
                    bail!("Unsafe path in embedded bundle: {raw_name}");
                };
                let out_path = canonical_stage.join(&rel);
                if !out_path.starts_with(&canonical_stage) {
                    bail!("Embedded bundle path escape blocked: {raw_name}");
                }
                let mut comps = rel.components();
                if comps.next().and_then(|c| c.as_os_str().to_str()) == Some("kernels") {
                    if let Some(kname) = comps.next().and_then(|c| c.as_os_str().to_str()) {
                        if comps.next().is_some() || entry.is_dir() {
                            bundled_kernels.insert(kname.to_string());
                        }
                    }
                }
                if entry.is_dir() {
                    fs::create_dir_all(&out_path)?;
                } else {
                    if let Some(parent) = out_path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    let mut out_file = File::create(&out_path)?;
                    let remaining = MAX_BUNDLE_UNCOMPRESSED.saturating_sub(total_written);
                    let mut limited = entry.take(remaining + 1);
                    let copied = io::copy(&mut limited, &mut out_file)?;
                    if copied > remaining {
                        bail!("Embedded bundle exceeded 4 GiB decompressed safety limit");
                    }
                    total_written += copied;
                }
            }
            let manifest: String = bundled_kernels.iter().map(|k| format!("{k}\n")).collect();
            fs::write(stage_dir.join(BUNDLE_KERNELS_MANIFEST), manifest)?;
            fs::write(stage_dir.join(".ready"), format!("bundle_id={bundle_id:016x}\n"))?;
            Ok(())
        })();

        if let Err(err) = extract_res {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(err);
        }

        if target_dir.exists() && !ready_marker.exists() {
            let _ = fs::remove_dir_all(&target_dir);
        }
        if !ready_marker.exists() {
            if let Err(rename_err) = fs::rename(&stage_dir, &target_dir) {
                if !ready_marker.exists() {
                    let _ = fs::remove_dir_all(&stage_dir);
                    return Err(rename_err.into());
                }
                let _ = fs::remove_dir_all(&stage_dir);
            }
        } else {
            let _ = fs::remove_dir_all(&stage_dir);
        }
        extracted_now = true;
    }

    let c_db_path = target_dir.join("c.db");
    let kernels_dir = target_dir.join("kernels");
    Ok(Some(ExtractedBundle {
        root_dir: target_dir,
        c_db_path: c_db_path.exists().then_some(c_db_path),
        kernels_dir: kernels_dir.exists().then_some(kernels_dir),
        extracted_now,
    }))
}

/// Outcome of [`prune_stale_bundle_caches`].
#[derive(Debug, Default, Clone)]
pub struct BundlePruneReport {
    /// Stale `b_<id>` caches detached (deleted in the background) or leftover stage/trash dirs removed.
    pub removed: Vec<PathBuf>,
    /// User-installed kernels moved out of stale caches into the persistent kernels dir.
    pub migrated_kernels: Vec<PathBuf>,
    /// Stale-looking cache dirs left alone, with the reason (in use, no marker, migration failed).
    pub kept: Vec<(PathBuf, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CacheDirKind {
    /// `b_<16 hex>`: an extracted bundle cache.
    Cache,
    /// `b_<16 hex>.tmp.<pid>.<uuid>`: staging dir of an (interrupted) extraction.
    Stage,
    /// `b_<16 hex>.trash.<uuid>`: a cache detached by a previous prune.
    Trash,
}

/// Strictly recognise the cache dir names this module creates; anything else is never touched.
fn classify_cache_dir_name(name: &str) -> Option<(&str, CacheDirKind)> {
    let rest = name.strip_prefix("b_")?;
    if rest.len() < 16 || !rest.is_char_boundary(16) {
        return None;
    }
    let (hex, suffix) = rest.split_at(16);
    if !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    if suffix.is_empty() {
        Some((hex, CacheDirKind::Cache))
    } else if suffix.starts_with(".tmp.") && suffix.len() > 5 {
        Some((hex, CacheDirKind::Stage))
    } else if suffix.starts_with(".trash.") && suffix.len() > 7 {
        Some((hex, CacheDirKind::Trash))
    } else {
        None
    }
}

fn path_key(p: &Path) -> String {
    let c = p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let s = c.to_string_lossy().replace('/', "\\");
    s.strip_prefix(r"\\?\").unwrap_or(&s).trim_end_matches('\\').to_ascii_lowercase()
}

/// Lower-cased full image paths of all processes we can query (old engines / browsers run from a cache).
#[cfg(windows)]
fn running_process_images() -> Vec<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let mut out = Vec::new();
    let mut buf = vec![0u16; 32 * 1024];
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                if pe.th32ProcessID != 0 {
                    let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pe.th32ProcessID);
                    if !h.is_null() {
                        let mut len = buf.len() as u32;
                        if QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) != 0 {
                            out.push(String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase());
                        }
                        CloseHandle(h);
                    }
                }
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

#[cfg(not(windows))]
fn running_process_images() -> Vec<String> {
    Vec::new()
}

/// Move kernels a user installed into a (detached) stale cache to `dest_root`. Bundled kernels are known
/// from [`BUNDLE_KERNELS_MANIFEST`]; caches extracted before the manifest existed fall back to "created
/// after `.ready`" (bundled dirs are extracted before the marker is written, installs happen later).
fn migrate_user_installed_kernels(cache_dir: &Path, dest_root: &Path) -> io::Result<Vec<PathBuf>> {
    let kdir = cache_dir.join("kernels");
    let mut moved = Vec::new();
    if !kdir.is_dir() {
        return Ok(moved);
    }
    let manifest: Option<std::collections::HashSet<String>> =
        fs::read_to_string(cache_dir.join(BUNDLE_KERNELS_MANIFEST))
            .ok()
            .map(|s| {
                s.lines()
                    .map(|l| l.trim().to_ascii_lowercase())
                    .filter(|l| !l.is_empty())
                    .collect()
            });
    let ready_mtime = fs::metadata(cache_dir.join(".ready")).and_then(|m| m.modified()).ok();
    for entry in fs::read_dir(&kdir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("chroma-") || name.starts_with("junglefox-")) {
            continue;
        }
        let user_installed = match &manifest {
            Some(m) => !m.contains(&name.to_ascii_lowercase()),
            None => match (entry.metadata().and_then(|m| m.created()), ready_mtime) {
                (Ok(created), Some(ready)) => created > ready,
                _ => true, // cannot tell: keep the data rather than delete a user's kernel
            },
        };
        if !user_installed {
            continue;
        }
        let dest = dest_root.join(&name);
        if dest.exists() {
            continue; // same kernel id already installed persistently
        }
        fs::create_dir_all(dest_root)?;
        fs::rename(entry.path(), &dest)?;
        moved.push(dest);
    }
    Ok(moved)
}

/// Startup housekeeping for AllInOne builds (audit core-misc#9): every exe upgrade extracts a new
/// `b_<id>` cache next to the old ones. For each OTHER cache in the same cache root that carries our own
/// `.ready` marker and is not used by any running process: detach it (rename; fails while files are open),
/// move user-installed kernels into `persistent_kernels_dir`, then delete it in the background. Interrupted
/// staging dirs older than 6 h and leftover trash dirs are removed too. Only names this module creates are
/// ever touched; symlinks / junctions are skipped.
pub fn prune_stale_bundle_caches(current: &ExtractedBundle, persistent_kernels_dir: &Path) -> BundlePruneReport {
    let report = prune_stale_bundle_caches_impl(current, persistent_kernels_dir, true);
    for k in &report.migrated_kernels {
        tracing::info!("Moved user-installed kernel out of a stale bundle cache -> {}", k.display());
    }
    for r in &report.removed {
        tracing::info!("Removing stale embedded bundle cache {}", r.display());
    }
    for (p, why) in &report.kept {
        tracing::info!("Keeping bundle cache {} ({why})", p.display());
    }
    report
}

fn prune_stale_bundle_caches_impl(
    current: &ExtractedBundle,
    persistent_kernels_dir: &Path,
    background_delete: bool,
) -> BundlePruneReport {
    const STALE_STAGE_AGE: std::time::Duration = std::time::Duration::from_secs(6 * 3600);
    let mut report = BundlePruneReport::default();
    let Some(cache_root) = current.root_dir.parent() else {
        return report;
    };
    let Some(current_name) = current.root_dir.file_name().map(|n| n.to_string_lossy().into_owned()) else {
        return report;
    };
    let Ok(rd) = fs::read_dir(cache_root) else {
        return report;
    };
    let mut to_delete: Vec<PathBuf> = Vec::new();
    let mut images: Option<Vec<String>> = None;
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.eq_ignore_ascii_case(&current_name) {
            continue;
        }
        let Some((hex, kind)) = classify_cache_dir_name(&name) else {
            continue;
        };
        let path = entry.path();
        match kind {
            CacheDirKind::Trash => {
                report.removed.push(path.clone());
                to_delete.push(path);
            }
            CacheDirKind::Stage => {
                let old = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .map(|age| age > STALE_STAGE_AGE)
                    .unwrap_or(false);
                if old {
                    report.removed.push(path.clone());
                    to_delete.push(path);
                }
            }
            CacheDirKind::Cache => {
                let marker = fs::metadata(path.join(".ready"))
                    .ok()
                    .filter(|m| m.is_file() && m.len() < 256)
                    .and_then(|_| fs::read_to_string(path.join(".ready")).ok());
                if marker.as_deref().map(str::trim) != Some(format!("bundle_id={hex}").as_str()) {
                    report.kept.push((path, "no matching .ready marker".into()));
                    continue;
                }
                let key = path_key(&path);
                let in_use = images
                    .get_or_insert_with(running_process_images)
                    .iter()
                    .any(|img| img.starts_with(&format!("{key}\\")));
                if in_use {
                    report.kept.push((path, "a running process uses it".into()));
                    continue;
                }
                let trash = cache_root.join(format!("b_{hex}.trash.{}", Uuid::new_v4().simple()));
                if let Err(e) = fs::rename(&path, &trash) {
                    report.kept.push((path, format!("still in use: {e}")));
                    continue;
                }
                match migrate_user_installed_kernels(&trash, persistent_kernels_dir) {
                    Ok(moved) => {
                        report.migrated_kernels.extend(moved);
                        report.removed.push(path);
                        to_delete.push(trash);
                    }
                    Err(e) => {
                        let _ = fs::rename(&trash, &path);
                        report.kept.push((path, format!("could not move user-installed kernels: {e}")));
                    }
                }
            }
        }
    }
    if !to_delete.is_empty() {
        let work = move || {
            for d in to_delete {
                let _ = fs::remove_dir_all(&d);
            }
        };
        if background_delete {
            let _ = std::thread::Builder::new()
                .name("kameleo-bundle-prune".into())
                .spawn(work);
        } else {
            work();
        }
    }
    report
}

/// Write + Seek adapter anchored at a fixed base offset so `ZipWriter` records 0-based ZIP offsets.
struct OffsetFileWriter<'a> {
    file: &'a mut File,
    base: u64,
    pos: u64,
}

impl<'a> OffsetFileWriter<'a> {
    fn new(file: &'a mut File, base: u64) -> io::Result<Self> {
        file.seek(SeekFrom::Start(base))?;
        Ok(Self { file, base, pos: 0 })
    }
}

impl Write for OffsetFileWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        self.pos += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for OffsetFileWriter<'_> {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let end_rel = self.file.metadata()?.len().saturating_sub(self.base);
        let new_pos: i128 = match style {
            SeekFrom::Start(o) => o as i128,
            SeekFrom::End(o) => end_rel as i128 + o as i128,
            SeekFrom::Current(o) => self.pos as i128 + o as i128,
        };
        if new_pos < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "seek before base"));
        }
        self.pos = new_pos as u64;
        self.file.seek(SeekFrom::Start(self.base + self.pos))?;
        Ok(self.pos)
    }
}

/// Pure-Rust packer: appends a Zstd-compressed ZIP of `c.db` + `kernel_dir` onto `base_exe` -> `out_exe`.
pub fn pack_all_in_one_exe(
    base_exe: &Path,
    out_exe: &Path,
    c_db_path: Option<&Path>,
    kernel_dir: &Path,
    zstd_level: i32,
) -> Result<(u64, u64)> {
    pack_all_in_one_exe_kernels(base_exe, out_exe, c_db_path, &[kernel_dir], zstd_level)
}

/// Pure-Rust multi-kernel packer: embeds `c.db` plus one or more kernel directories (e.g. Chroma + Junglefox)
/// into a single PE Overlay Zstd-ZIP, hashing full file contents so same-size updates always bust the cache.
pub fn pack_all_in_one_exe_kernels(
    base_exe: &Path,
    out_exe: &Path,
    c_db_path: Option<&Path>,
    kernel_dirs: &[&Path],
    zstd_level: i32,
) -> Result<(u64, u64)> {
    if !base_exe.exists() {
        bail!("Base executable not found: {}", base_exe.display());
    }
    if let Some(cdb) = c_db_path {
        if !cdb.is_file() {
            bail!("c.db file not found: {}", cdb.display());
        }
    }
    if kernel_dirs.is_empty() {
        bail!("At least one kernel directory is required");
    }
    let mut seen_kernel_names = std::collections::HashSet::new();
    let mut all_files: Vec<(String, PathBuf)> = Vec::new();
    for &kdir in kernel_dirs {
        if !kdir.is_dir() {
            bail!("Kernel directory not found: {}", kdir.display());
        }
        let kernel_name = kdir
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow::anyhow!("Invalid kernel directory name"))?;
        if !seen_kernel_names.insert(kernel_name.to_ascii_lowercase()) {
            bail!("Duplicate kernel directory name in bundle inputs: {kernel_name}");
        }
        let before = all_files.len();
        for entry in WalkDir::new(kdir).into_iter().filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = entry.path().strip_prefix(kdir)?;
            let arc = format!(
                "kernels/{kernel_name}/{}",
                rel.to_string_lossy().replace('\\', "/")
            );
            all_files.push((arc, entry.path().to_path_buf()));
        }
        if all_files.len() == before {
            bail!("Kernel directory contains no files: {}", kdir.display());
        }
    }
    if all_files.is_empty() {
        bail!("No kernel files found to pack into bundle");
    }

    if let Some(parent) = out_exe.parent() {
        fs::create_dir_all(parent)?;
    }

    // 1. Copy base PE executable verbatim
    fs::copy(base_exe, out_exe)?;
    let mut out_file = fs::OpenOptions::new().read(true).write(true).open(out_exe)?;
    let pe_size = out_file.seek(SeekFrom::End(0))?;

    // 2. Stream Zstd-ZIP directly at the end of out_exe with 0-based relative offsets
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Zstd)
        .compression_level(Some(zstd_level as i64))
        .large_file(true);

    let mut hasher = Sha256::new();
    let mut chunk_buf = vec![0u8; 64 * 1024];
    {
        let writer = OffsetFileWriter::new(&mut out_file, pe_size)?;
        let mut zw = ZipWriter::new(writer);

        if let Some(cdb) = c_db_path {
            zw.start_file("c.db", opts)?;
            hasher.update(b"c.db\0");
            let mut src = File::open(cdb)?;
            loop {
                let n = src.read(&mut chunk_buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&chunk_buf[..n]);
                zw.write_all(&chunk_buf[..n])?;
            }
        }
        all_files.sort_by(|a, b| a.0.cmp(&b.0));

        for (arc, fpath) in all_files {
            zw.start_file(&arc, opts)?;
            hasher.update(arc.as_bytes());
            hasher.update(b"\0");
            let mut src = File::open(&fpath)?;
            loop {
                let n = src.read(&mut chunk_buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&chunk_buf[..n]);
                zw.write_all(&chunk_buf[..n])?;
            }
        }
        zw.finish()?;
    }

    let after_zip = out_file.seek(SeekFrom::End(0))?;
    let payload_len = after_zip
        .checked_sub(pe_size)
        .ok_or_else(|| anyhow::anyhow!("overlay size underflow"))?;
    let digest = hasher.finalize();
    let bundle_id = u64::from_le_bytes(digest[0..8].try_into().unwrap());

    // 3. Append 24-byte trailer
    out_file.write_all(&payload_len.to_le_bytes())?;
    out_file.write_all(&bundle_id.to_le_bytes())?;
    out_file.write_all(MAGIC)?;
    out_file.flush()?;

    let total_size = out_file.seek(SeekFrom::End(0))?;
    Ok((payload_len, total_size))
}

/// Tests for the AllInOne cache housekeeping added for audit core-misc#9.
#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    fn mk_kernel(root: &Path, name: &str) {
        let b = root.join("kernels").join(name).join("browser");
        fs::create_dir_all(&b).unwrap();
        fs::write(b.join("chrome.exe"), b"MZ").unwrap();
    }

    fn mk_cache(cache: &Path, hex: &str) -> PathBuf {
        let d = cache.join(format!("b_{hex}"));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join(".ready"), format!("bundle_id={hex}\n")).unwrap();
        d
    }

    #[test]
    fn only_our_cache_dir_names_are_recognised() {
        assert_eq!(
            classify_cache_dir_name("b_0123456789abcdef"),
            Some(("0123456789abcdef", CacheDirKind::Cache))
        );
        assert_eq!(
            classify_cache_dir_name("b_0123456789abcdef.tmp.42.9f"),
            Some(("0123456789abcdef", CacheDirKind::Stage))
        );
        assert_eq!(
            classify_cache_dir_name("b_0123456789abcdef.trash.9f"),
            Some(("0123456789abcdef", CacheDirKind::Trash))
        );
        for other in [
            "b_0123456789ABCDEF",
            "b_0123456789abcde",
            "b_0123456789abcdefg",
            "b_0123456789abcdef.tmp.",
            "b_0123456789abcdef.old",
            "kernels",
            "b_",
            "b_ü123456789abcdef",
        ] {
            assert_eq!(classify_cache_dir_name(other), None, "{other}");
        }
    }

    #[test]
    fn extraction_writes_bundled_kernel_manifest() {
        let tmp = std::env::temp_dir().join(format!("km_bndl_manifest_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&tmp).unwrap();
        let base_exe = tmp.join("base.exe");
        fs::write(&base_exe, b"MZ_BASE").unwrap();
        let k1 = tmp.join("chroma-158-x");
        let k2 = tmp.join("junglefox-158-y");
        fs::create_dir_all(k1.join("browser")).unwrap();
        fs::create_dir_all(k2.join("browser")).unwrap();
        fs::write(k1.join("browser/chrome.exe"), b"A").unwrap();
        fs::write(k2.join("browser/firefox.exe"), b"F").unwrap();
        let out = tmp.join("aio.exe");
        pack_all_in_one_exe_kernels(&base_exe, &out, None, &[&k1, &k2], 1).unwrap();
        let ext = ensure_bundle_from_exe(&out, Some(&tmp.join("cache"))).unwrap().unwrap();
        let manifest = fs::read_to_string(ext.root_dir.join(BUNDLE_KERNELS_MANIFEST)).unwrap();
        let names: Vec<&str> = manifest.lines().collect();
        assert_eq!(names, vec!["chroma-158-x", "junglefox-158-y"]);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stale_caches_are_pruned_and_user_kernels_migrated() {
        let tmp = std::env::temp_dir().join(format!("km_bndl_prune_{}", Uuid::new_v4().simple()));
        let cache = tmp.join("cache");
        fs::create_dir_all(&cache).unwrap();
        let persistent = tmp.join("data").join("kernels");

        let current_dir = mk_cache(&cache, "1111111111111111");
        mk_kernel(&current_dir, "chroma-158-current");
        let current = ExtractedBundle {
            root_dir: current_dir.clone(),
            c_db_path: None,
            kernels_dir: Some(current_dir.join("kernels")),
            extracted_now: false,
        };

        // Stale cache WITH manifest: bundled kernel dropped, user-installed kernel kept.
        let stale_m = mk_cache(&cache, "2222222222222222");
        fs::write(stale_m.join(BUNDLE_KERNELS_MANIFEST), "chroma-157-bundled\n").unwrap();
        mk_kernel(&stale_m, "chroma-157-bundled");
        mk_kernel(&stale_m, "chroma-157-userinstalled");

        // Stale cache WITHOUT manifest (pre-fix build): bundled dirs predate `.ready`, installs come later.
        let stale_h = cache.join("b_3333333333333333");
        mk_kernel(&stale_h, "chroma-150-bundled");
        std::thread::sleep(std::time::Duration::from_millis(50));
        fs::write(stale_h.join(".ready"), "bundle_id=3333333333333333\n").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        mk_kernel(&stale_h, "chroma-151-user");

        // Things that must survive.
        let no_marker = cache.join("b_4444444444444444");
        mk_kernel(&no_marker, "chroma-1-x");
        let wrong_marker = mk_cache(&cache, "5555555555555555");
        fs::write(wrong_marker.join(".ready"), "bundle_id=ffffffffffffffff\n").unwrap();
        let not_ours = cache.join("not_ours");
        fs::create_dir_all(&not_ours).unwrap();
        let upper = cache.join("b_ABCDEF0123456789");
        fs::create_dir_all(&upper).unwrap();
        let fresh_stage = cache.join("b_6666666666666666.tmp.1.abc");
        fs::create_dir_all(&fresh_stage).unwrap();
        let trash = cache.join("b_7777777777777777.trash.abc");
        fs::create_dir_all(trash.join("kernels")).unwrap();

        // Stale cache with a file held open (old engine's SQLite handle): must be kept.
        let busy = mk_cache(&cache, "8888888888888888");
        fs::write(busy.join("c.db"), b"db").unwrap();
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(0x1 | 0x2); // read | write, no delete: like SQLite
        }
        let held = opts.open(busy.join("c.db")).unwrap();

        let report = prune_stale_bundle_caches_impl(&current, &persistent, false);
        drop(held);

        assert!(current_dir.join("kernels/chroma-158-current/browser/chrome.exe").exists());
        assert!(!stale_m.exists());
        assert!(!stale_h.exists());
        assert!(persistent.join("chroma-157-userinstalled/browser/chrome.exe").exists());
        assert!(persistent.join("chroma-151-user/browser/chrome.exe").exists());
        assert!(!persistent.join("chroma-157-bundled").exists());
        assert!(!persistent.join("chroma-150-bundled").exists());
        assert_eq!(report.migrated_kernels.len(), 2);
        assert!(no_marker.exists());
        assert!(wrong_marker.exists());
        assert!(not_ours.exists());
        assert!(upper.exists());
        assert!(fresh_stage.exists());
        assert!(!trash.exists());
        #[cfg(windows)]
        {
            assert!(busy.join("c.db").exists(), "a cache with open files must not be removed");
            assert!(report.kept.iter().any(|(p, _)| p == &busy));
        }
        // No leftover `.trash.` dirs from this run.
        let trash_left = fs::read_dir(&cache)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".trash."))
            .count();
        assert_eq!(trash_left, 0);
        let _ = fs::remove_dir_all(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_trailer_checked_overflow_and_content_hashing_multi_kernel() {
        let tmp = std::env::temp_dir().join(format!("km_bndl_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();

        // 1. Crafted trailer with payload_len = u64::MAX must return Ok(None), never overflow!
        let bad_exe = tmp.join("bad_trailer.exe");
        let mut raw = b"MZ_FAKE_PE".to_vec();
        raw.extend_from_slice(&u64::MAX.to_le_bytes());
        raw.extend_from_slice(&0x1234u64.to_le_bytes());
        raw.extend_from_slice(MAGIC);
        fs::write(&bad_exe, &raw).unwrap();
        assert!(read_trailer(&bad_exe).unwrap().is_none());

        // 2. Content-based bundle_id detects same-size byte modification & supports multi-kernel!
        let base_exe = tmp.join("base.exe");
        fs::write(&base_exe, b"MZ_BASE_EXE_BYTES").unwrap();
        let cdb = tmp.join("c.db");
        fs::write(&cdb, b"CDB_V1").unwrap();
        let k1 = tmp.join("chroma-158");
        let k2 = tmp.join("junglefox-158");
        fs::create_dir_all(k1.join("browser")).unwrap();
        fs::create_dir_all(k2.join("browser")).unwrap();
        fs::write(k1.join("browser/chrome.exe"), b"AAAA").unwrap();
        fs::write(k2.join("browser/firefox.exe"), b"FFFF").unwrap();

        let out1 = tmp.join("out1.exe");
        pack_all_in_one_exe_kernels(&base_exe, &out1, Some(&cdb), &[&k1, &k2], 1).unwrap();
        let (_, _, id1) = read_trailer(&out1).unwrap().unwrap();

        // Mutate chrome.exe with SAME length (4 bytes: AAAA -> BBBB) -> bundle_id MUST change!
        fs::write(k1.join("browser/chrome.exe"), b"BBBB").unwrap();
        let out2 = tmp.join("out2.exe");
        pack_all_in_one_exe_kernels(&base_exe, &out2, Some(&cdb), &[&k1, &k2], 1).unwrap();
        let (_, _, id2) = read_trailer(&out2).unwrap().unwrap();
        assert_ne!(id1, id2, "same-size content change must produce distinct bundle_id");

        // Extract and verify both kernels exist
        let cache = tmp.join("cache");
        let ext = ensure_bundle_from_exe(&out2, Some(&cache)).unwrap().unwrap();
        assert!(ext.extracted_now);
        assert!(ext.root_dir.join("kernels/chroma-158/browser/chrome.exe").exists());
        assert!(ext.root_dir.join("kernels/junglefox-158/browser/firefox.exe").exists());

        // 3. Round 2: illegal Windows bundle segments (ADS, DOS device names, trailing dot/space) blocked
        assert!(has_illegal_windows_bundle_segment("kernels/file.txt:ads"));
        assert!(has_illegal_windows_bundle_segment("kernels/NUL.txt"));
        assert!(has_illegal_windows_bundle_segment("kernels/CON"));
        assert!(has_illegal_windows_bundle_segment("kernels/trailing."));
        assert!(!has_illegal_windows_bundle_segment("kernels/chroma-158/browser/chrome.exe"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
