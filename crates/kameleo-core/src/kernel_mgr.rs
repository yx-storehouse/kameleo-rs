//! Local Chroma kernel discovery and 100% pure-Rust `.7z` archive extractor (zero external `7z.exe`).

use std::fs;
use std::path::{Component, Path, PathBuf, Prefix};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use walkdir::WalkDir;

use crate::config::EngineConfig;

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

fn ensure_chroma_kernel_id(raw_id: &str) -> String {
    if raw_id.starts_with("chroma-") {
        raw_id.to_string()
    } else {
        format!("chroma-{raw_id}")
    }
}

/// Resolve the true kernel root inside a staging directory, unwrapping a top-level folder
/// when the `.7z` archive itself wraps `chroma-xxx/browser/chrome.exe` (preventing double nesting)
/// and ensuring the installed folder ID starts with `chroma-` so `list_installed_kernels` discovers it.
fn unwrap_staged_kernel_root(staging_dir: &Path, archive_stem: &str) -> Result<(PathBuf, String)> {
    if staging_dir.join("browser").join("chrome.exe").exists() {
        return Ok((staging_dir.to_path_buf(), ensure_chroma_kernel_id(archive_stem)));
    }
    let dir_entries: Vec<PathBuf> = fs::read_dir(staging_dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .collect();
    let kernel_dirs: Vec<&PathBuf> = dir_entries
        .iter()
        .filter(|d| d.join("browser").join("chrome.exe").exists() || d.join("browser").is_dir())
        .collect();
    if kernel_dirs.len() == 1 {
        let single_dir = kernel_dirs[0];
        let child_name = single_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(archive_stem);
        let final_id = if child_name.starts_with("chroma-") {
            sanitize_kernel_stem(child_name).unwrap_or_else(|_| ensure_chroma_kernel_id(archive_stem))
        } else {
            ensure_chroma_kernel_id(archive_stem)
        };
        return Ok((single_dir.clone(), final_id));
    }
    if staging_dir.join("browser").is_dir() {
        return Ok((staging_dir.to_path_buf(), ensure_chroma_kernel_id(archive_stem)));
    }
    bail!(
        "Archive does not contain a valid Chroma kernel layout (missing browser/chrome.exe)"
    );
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KernelInfo {
    pub id: String,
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
pub fn read_kernel_version_from_chrome_exe(chrome_exe: &Path) -> Option<(u32, String)> {
    let browser_dir = chrome_exe.parent()?;
    let full_ver = fs::read_dir(browser_dir)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("manifest"))
        .and_then(|p| p.file_stem().and_then(|s| s.to_str()).map(String::from))?;
    let major = full_ver.split('.').next()?.parse::<u32>().ok()?;
    if major == 0 {
        return None;
    }
    Some((major, full_ver))
}

/// Detect the active installed Chroma kernel's exact `(major, full_version)` from its manifest.
pub fn detect_active_kernel_version(config: &EngineConfig, kernel_id: Option<&str>) -> (u32, String) {
    if let Some(exe) = config.find_chrome_exe(kernel_id) {
        if let Some(ver) = read_kernel_version_from_chrome_exe(&exe) {
            return ver;
        }
    }
    (156, "156.0.8078.36".into())
}

pub fn list_installed_kernels(config: &EngineConfig) -> Vec<KernelInfo> {
    let mut out = Vec::new();
    if !config.kernels_dir.exists() {
        return out;
    }
    let mut dirs: Vec<_> = fs::read_dir(&config.kernels_dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("chroma-"))
                    .unwrap_or(false)
        })
        .collect();
    dirs.sort();
    dirs.reverse();

    for kdir in dirs {
        let browser_dir = kdir.join("browser");
        let exe = browser_dir.join("chrome.exe");
        if !exe.exists() {
            continue;
        }
        let full_ver = fs::read_dir(&browser_dir)
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("manifest"))
            .and_then(|p| p.file_stem().and_then(|s| s.to_str()).map(String::from))
            .unwrap_or_default();
        let major = full_ver
            .split('.')
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let id = kdir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("chroma")
            .to_string();
        out.push(KernelInfo {
            id,
            platform: "windows".into(),
            browser_product: "chrome".into(),
            major_version: major,
            full_version: full_ver,
            exe_path: exe.to_string_lossy().into_owned(),
            size_mb: dir_size_mb(&kdir),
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

    fs::create_dir_all(&config.kernels_dir)?;
    let staging = config
        .kernels_dir
        .join(format!(".staging-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&staging)?;
    let mut staging_guard = DirCleanupGuard(Some(staging.clone()));
    let canonical_staging = staging.canonicalize()?;

    const MAX_KERNEL_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GB safety cap
    let mut total_written: u64 = 0;

    sevenz_rust::decompress_file_with_extract_fn(
        archive_path,
        &canonical_staging,
        |entry, reader, dest| {
            let rel_name = entry.name();
            let has_unsafe_comp = Path::new(rel_name).components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            });
            if has_unsafe_comp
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
    let final_target = config.kernels_dir.join(&final_id);
    // Atomic backup/swap when replacing an existing kernel so a failed rename never destroys it
    let backup_target = if final_target.exists() {
        let bk = config
            .kernels_dir
            .join(format!(".backup-{}", Uuid::new_v4().simple()));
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

        let _ = fs::remove_dir_all(&tmp);
    }
}
