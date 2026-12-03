//! Local Chroma kernel discovery and 100% pure-Rust `.7z` archive extractor (zero external `7z.exe`).

use std::fs;
use std::path::{Component, Path, PathBuf, Prefix};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use walkdir::WalkDir;

use crate::config::{kernel_dir_sort_key, EngineConfig};

/// Reject UNC / network / device paths (`\\server\share`, `//server/share`, `\\?\UNC\...`, `\\.\...`)
/// BEFORE any filesystem syscall (`exists`/`metadata`/`open`) to prevent Windows SMB/NTLM leaks.
pub fn is_unc_or_device_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        // Allow verbatim local disk prefix `\\?\C:\...`, reject everything else (`\\server\...`, `\\?\UNC\...`, `\\.\...`)
        let upper = trimmed.to_ascii_uppercase();
        let is_verbatim_drive = upper.starts_with(r"\\?\")
            && upper.len() >= 6
            && upper.as_bytes()[4].is_ascii_alphabetic()
            && upper.as_bytes()[5] == b':';
        if !is_verbatim_drive {
            return true;
        }
    }
    for comp in path.components() {
        if let Component::Prefix(p) = comp {
            if matches!(
                p.kind(),
                Prefix::UNC(_, _) | Prefix::VerbatimUNC(_, _) | Prefix::DeviceNS(_)
            ) {
                return true;
            }
        }
    }
    false
}

struct DirCleanupGuard(Option<PathBuf>);

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref dir) = self.0 {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn sanitize_kernel_stem(raw: &str) -> Result<String> {
    let stem: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .collect();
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
fn unwrap_staged_kernel_root(staging_dir: &Path, archive_stem: &str) -> Result<(PathBuf, String)> {
    if let Some(eng) = detect_dir_engine(staging_dir) {
        return Ok((
            staging_dir.to_path_buf(),
            ensure_kernel_id_prefix(archive_stem, eng),
        ));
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
        let child_name = single_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(archive_stem);
        let prefix = match eng {
            KernelEngine::Chroma => "chroma-",
            KernelEngine::Junglefox => "junglefox-",
        };
        let final_id = if child_name.starts_with(prefix) {
            sanitize_kernel_stem(child_name)
                .unwrap_or_else(|_| ensure_kernel_id_prefix(archive_stem, eng))
        } else {
            ensure_kernel_id_prefix(archive_stem, eng)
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
            if name.starts_with("chroma-") && p.join("browser").join("chrome.exe").exists() {
                if seen_ids.insert(name.to_string()) {
                    chroma_dirs.push(p);
                }
            } else if name.starts_with("junglefox-") && p.join("browser").join("firefox.exe").exists() {
                if seen_ids.insert(name.to_string()) {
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
    let raw_stem = archive_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| anyhow::anyhow!("Invalid archive filename"))?;
    let stem = sanitize_kernel_stem(raw_stem)?;

    let target_kernels_dir = config.install_kernels_dir();
    fs::create_dir_all(&target_kernels_dir)?;
    let staging = target_kernels_dir.join(format!(".staging-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&staging)?;
    let mut staging_guard = DirCleanupGuard(Some(staging.clone()));
    let canonical_staging = staging.canonicalize()?;

    const MAX_KERNEL_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GB safety cap
    const MAX_KERNEL_ENTRIES: usize = 50_000;
    let mut total_written: u64 = 0;
    let mut entry_count: usize = 0;

    sevenz_rust::decompress_file_with_extract_fn(
        archive_path,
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

    let (source_root, final_id) = unwrap_staged_kernel_root(&canonical_staging, &stem)?;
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
    let canonical_final = final_target.canonicalize().unwrap_or(final_target);

    Ok(serde_json::json!({
        "id": final_id,
        "path": canonical_final.to_string_lossy(),
        "extractor": "pure-rust-sevenz"
    }))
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
        assert!(!is_unc_or_device_path(Path::new(r"\\?\C:\Kernels\chroma-156.7z")));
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
        let (root, id) = unwrap_staged_kernel_root(&staged, "chroma-156").unwrap();
        assert_eq!(root, staged.join("chroma-156"));
        assert_eq!(id, "chroma-156");
        assert!(root.join("browser").join("chrome.exe").exists());

        // 4. Custom non-chroma- archive stem still gets `chroma-` prefix so list_installed_kernels discovers it!
        let staged_custom = tmp.join("staged_custom");
        let custom_browser = staged_custom.join("custom-wrap").join("browser");
        fs::create_dir_all(&custom_browser).unwrap();
        fs::write(custom_browser.join("chrome.exe"), b"MZ").unwrap();
        fs::write(staged_custom.join("README.txt"), b"info").unwrap();
        let (root2, id2) = unwrap_staged_kernel_root(&staged_custom, "custom-pack").unwrap();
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
            unwrap_staged_kernel_root(&staged_empty, "chroma-158").is_err(),
            "empty browser/ dir without chrome.exe or firefox.exe must be rejected"
        );
        let staged_root_empty = tmp.join("staged_root_empty");
        fs::create_dir_all(staged_root_empty.join("browser")).unwrap();
        assert!(
            unwrap_staged_kernel_root(&staged_root_empty, "chroma-158").is_err(),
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
