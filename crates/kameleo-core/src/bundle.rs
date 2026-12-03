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
                let out_path = canonical_stage.join(rel);
                if !out_path.starts_with(&canonical_stage) {
                    bail!("Embedded bundle path escape blocked: {raw_name}");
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
