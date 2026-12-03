//! Engine configuration, portable/embedded path discovery, and cryptographic constants.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::bundle::ensure_embedded_bundle_ready;

pub const OPTS_XOR_KEY: &[u8; 32] = b"55PdENvBRNBStL3TH9AxnH9bMhqNg7CH";
pub const CDB_AES_KEY_B64: &str = "Wiar/MnXSaQSEL0TSgnHt5d5WcTQvDxmU0QDYT/F7ig=";
pub const CDB_AES_IV_B64: &str = "datM9TV5HjFGK/sHA1ZMqg==";

pub const DEFAULT_HOST: &str = "127.0.0.1";
pub const DEFAULT_PORT: u16 = 5055;

pub const DEFAULT_CHROME_FLAGS: &[&str] = &[
    "--disable-background-networking",
    "--disable-backgrounding-occluded-windows",
    "--disable-client-side-phishing-detection",
    "--disable-component-update",
    "--disable-default-apps",
    "--disable-hang-monitor",
    "--disable-popup-blocking",
    "--disable-prompt-on-repost",
    "--disable-sync",
    "--no-default-browser-check",
    "--no-first-run",
    "--no-service-autorun",
    "--enable-unsafe-swiftshader",
];

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub base_dir: PathBuf,
    pub data_dir: PathBuf,
    pub profiles_dir: PathBuf,
    pub kernels_dir: PathBuf,
    pub fallback_kernels_dir: Option<PathBuf>,
    pub kameleo_install_dir: Option<PathBuf>,
    pub kameleo_legacy_workspace: Option<PathBuf>,
    pub c_db_path: Option<PathBuf>,
    pub proxy_exe_path: Option<PathBuf>,
    pub seven_zip_path: Option<PathBuf>,
    pub pw_bridge_path: Option<PathBuf>,
    pub is_embedded_bundle: bool,
    pub host: String,
    pub port: u16,
}

fn dir_has_chroma_kernel(dir: &Path) -> bool {
    if !dir.exists() {
        return false;
    }
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .any(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("chroma-"))
                    .unwrap_or(false)
                && p.join("browser").join("chrome.exe").exists()
        })
}

fn dir_has_any_kernel(dir: &Path) -> bool {
    if !dir.exists() {
        return false;
    }
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .any(|p| {
            if !p.is_dir() {
                return false;
            }
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            (name.starts_with("chroma-") && p.join("browser").join("chrome.exe").exists())
                || (name.starts_with("junglefox-") && p.join("browser").join("firefox.exe").exists())
        })
}

/// Parse a 4-part numeric version tuple from strings like `"158.0.8127.37"` or `"158.0"`.
pub fn parse_version_tuple(ver: &str) -> (u32, u32, u32, u32) {
    let mut parts = ver
        .trim()
        .split('.')
        .map(|p| {
            let digits: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<u32>().unwrap_or(0)
        });
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

/// Extract numeric version + directory name sort key so kernels sort by real semantic version
/// (e.g., `158.0.8127.37` > `156.0.8078.36`, avoiding lexicographic `"99"` > `"100"` bugs).
pub fn kernel_dir_sort_key(dir: &Path) -> ((u32, u32, u32, u32), String) {
    let dir_name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    let browser_dir = dir.join("browser");
    if dir_name.starts_with("chroma-") {
        if let Ok(entries) = fs::read_dir(&browser_dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("manifest") {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        let vt = parse_version_tuple(stem);
                        if vt.0 > 0 {
                            return (vt, dir_name);
                        }
                    }
                }
            }
        }
    } else if dir_name.starts_with("junglefox-") {
        if let Ok(ini) = fs::read_to_string(browser_dir.join("application.ini")) {
            for line in ini.lines() {
                if let Some(v) = line.trim().strip_prefix("Version=") {
                    let vt = parse_version_tuple(v);
                    if vt.0 > 0 {
                        return (vt, dir_name);
                    }
                }
            }
        }
    }
    // Fallback: extract number after `chroma-` or `junglefox-`
    let after_prefix = dir_name
        .strip_prefix("chroma-")
        .or_else(|| dir_name.strip_prefix("junglefox-"))
        .unwrap_or(&dir_name);
    let major: u32 = after_prefix
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or(0);
    ((major, 0, 0, 0), dir_name)
}

fn to_clean_absolute_path(p: PathBuf) -> PathBuf {
    let abs = if p.is_absolute() {
        p
    } else if let Ok(cwd) = env::current_dir() {
        cwd.join(p)
    } else {
        p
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

impl EngineConfig {
    pub fn discover(
        base_dir: Option<PathBuf>,
        data_dir: Option<PathBuf>,
        host: Option<String>,
        port: Option<u16>,
    ) -> Self {
        let exe_dir = env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(PathBuf::from));
        let root = base_dir
            .or_else(|| exe_dir.clone())
            .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

        let raw_d_dir = data_dir.unwrap_or_else(|| root.join("data"));
        let _ = fs::create_dir_all(&raw_d_dir);
        let d_dir = to_clean_absolute_path(raw_d_dir);
        let p_dir = d_dir.join("profiles");
        let _ = fs::create_dir_all(&p_dir);

        // 1. Check if this executable itself embeds a self-contained PE Overlay bundle (c.db + Chroma)
        let embedded = match ensure_embedded_bundle_ready() {
            Ok(v) => v,
            Err(err) => {
                tracing::error!("Failed to extract embedded runtime bundle: {err:#}");
                None
            }
        };
        let is_embedded_bundle = embedded.is_some();

        let ignore_legacy = env::var("KAMELEO_IGNORE_LEGACY")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        let appdata = env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                env::var_os("USERPROFILE")
                    .map(|p| PathBuf::from(p).join("AppData").join("Roaming"))
                    .unwrap_or_else(|| PathBuf::from("."))
            });
        let own_appdata = appdata.join("KameleoLocalRust");
        let legacy_k_dir = appdata.join("Kameleo").join("Kernels");
        let legacy_ws = appdata.join("Kameleo").join("Workspace");

        let kameleo_dir = if ignore_legacy {
            None
        } else {
            let mut install_candidates = Vec::new();
            // Kameleo v5.5.0+ auto-updater installs to `%LOCALAPPDATA%\Programs\Kameleo`
            if let Some(local_app) = env::var_os("LOCALAPPDATA") {
                install_candidates.push(PathBuf::from(local_app).join("Programs").join("Kameleo"));
            }
            install_candidates.push(PathBuf::from(r"D:\Program Files\Kameleo"));
            if let Some(pf) = env::var_os("ProgramFiles") {
                install_candidates.push(PathBuf::from(pf).join("Kameleo"));
            }
            // Prefer the newest existing Kameleo installation (by Kameleo.Engine.exe or c.db mtime)
            install_candidates
                .into_iter()
                .filter(|p| p.exists())
                .max_by_key(|p| {
                    let probe = if p.join("Kameleo.Engine.exe").exists() {
                        p.join("Kameleo.Engine.exe")
                    } else {
                        p.join("c.db")
                    };
                    fs::metadata(&probe)
                        .and_then(|m| m.modified())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
                })
        };

        // Priority for `kernels_dir`:
        //   (a) Sibling `./kernels` next to exe (green portable folder)
        //   (b) Extracted embedded PE Overlay bundle (`%LOCALAPPDATA%\KameleoLocalRust\embedded\b_*\kernels`)
        //   (c) Own `%APPDATA%\KameleoLocalRust\kernels`
        //   (d) Legacy `%APPDATA%\Kameleo\Kernels` (unless KAMELEO_IGNORE_LEGACY=1)
        let mut kernel_candidates: Vec<PathBuf> = Vec::new();
        if let Some(ref ed) = exe_dir {
            kernel_candidates.push(ed.join("kernels"));
        }
        kernel_candidates.push(root.join("kernels"));
        kernel_candidates.push(d_dir.join("kernels"));
        if let Some(ref b) = embedded {
            if let Some(ref kd) = b.kernels_dir {
                kernel_candidates.push(kd.clone());
            }
        }
        kernel_candidates.push(own_appdata.join("kernels"));
        if !ignore_legacy {
            kernel_candidates.push(legacy_k_dir.clone());
        }

        let k_dir = kernel_candidates
            .iter()
            .find(|d| dir_has_chroma_kernel(d))
            .or_else(|| kernel_candidates.iter().find(|d| dir_has_any_kernel(d)))
            .cloned()
            .unwrap_or_else(|| {
                if let Some(ref b) = embedded {
                    if let Some(ref kd) = b.kernels_dir {
                        return kd.clone();
                    }
                }
                if !ignore_legacy && legacy_k_dir.exists() {
                    return legacy_k_dir.clone();
                }
                exe_dir
                    .as_ref()
                    .map(|ed| ed.join("kernels"))
                    .unwrap_or_else(|| own_appdata.join("kernels"))
            });
        let fallback_kernels_dir = if !ignore_legacy && legacy_k_dir.exists() && legacy_k_dir != k_dir {
            Some(legacy_k_dir)
        } else {
            None
        };

        // Priority for `c.db`:
        //   (a) Sibling `./c.db` or `./resources/c.db`
        //   (b) Extracted embedded bundle `c.db`
        //   (c) Own `%APPDATA%\KameleoLocalRust\c.db`
        //   (d) Legacy `D:\Program Files\Kameleo\c.db` (unless KAMELEO_IGNORE_LEGACY=1)
        let mut cdb_candidates: Vec<PathBuf> = Vec::new();
        if let Some(ref ed) = exe_dir {
            cdb_candidates.push(ed.join("c.db"));
            cdb_candidates.push(ed.join("resources").join("c.db"));
        }
        cdb_candidates.push(root.join("c.db"));
        if let Some(ref b) = embedded {
            if let Some(ref c) = b.c_db_path {
                cdb_candidates.push(c.clone());
            }
        }
        cdb_candidates.push(own_appdata.join("c.db"));
        if let Some(ref kd) = kameleo_dir {
            cdb_candidates.push(kd.join("c.db"));
        }
        let c_db_path = cdb_candidates.into_iter().find(|p| p.exists());

        let pick_legacy = |rel: &str| -> Option<PathBuf> {
            kameleo_dir
                .as_ref()
                .map(|d| d.join(rel))
                .filter(|p| p.exists())
        };

        Self {
            base_dir: root,
            data_dir: d_dir,
            profiles_dir: p_dir,
            kernels_dir: k_dir,
            fallback_kernels_dir,
            c_db_path,
            proxy_exe_path: pick_legacy("proxy.exe"),
            seven_zip_path: pick_legacy("7z.exe"),
            pw_bridge_path: pick_legacy("pw-bridge.exe"),
            kameleo_install_dir: kameleo_dir,
            kameleo_legacy_workspace: (!ignore_legacy && legacy_ws.exists()).then_some(legacy_ws),
            is_embedded_bundle,
            host: host.unwrap_or_else(|| DEFAULT_HOST.to_string()),
            port: port.unwrap_or(DEFAULT_PORT),
        }
    }

    /// Return the isolated writable directory for installing new `.7z` kernels.
    /// NEVER returns official Kameleo's `%APPDATA%\Kameleo\Kernels` directory so kernel installs
    /// never mutate or corrupt a third-party/official Kameleo installation!
    pub fn install_kernels_dir(&self) -> PathBuf {
        let legacy_k_dir = env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("AppData").join("Roaming"))
            })
            .map(|a| a.join("Kameleo").join("Kernels"));
        let is_legacy = legacy_k_dir
            .as_ref()
            .map(|lk| {
                let a = to_clean_absolute_path(self.kernels_dir.clone())
                    .to_string_lossy()
                    .to_ascii_lowercase();
                let b = to_clean_absolute_path(lk.clone())
                    .to_string_lossy()
                    .to_ascii_lowercase();
                a == b
            })
            .unwrap_or(false);
        if is_legacy {
            self.data_dir.join("kernels")
        } else {
            self.kernels_dir.clone()
        }
    }

    pub fn kernel_search_roots(&self) -> Vec<PathBuf> {
        let mut roots: Vec<PathBuf> = Vec::new();
        let mut push_unique = |p: PathBuf| {
            let norm = p.to_string_lossy().to_ascii_lowercase();
            if !roots
                .iter()
                .any(|existing| existing.to_string_lossy().to_ascii_lowercase() == norm)
            {
                roots.push(p);
            }
        };
        let local_install = self.data_dir.join("kernels");
        if local_install.exists() {
            push_unique(local_install);
        }
        push_unique(self.kernels_dir.clone());
        if let Some(ref fb) = self.fallback_kernels_dir {
            if fb.exists() {
                push_unique(fb.clone());
            }
        }
        roots
    }

    fn find_kernel_exe(&self, prefix: &str, exe_name: &str, kernel_id: Option<&str>) -> Option<PathBuf> {
        let mut dirs: Vec<PathBuf> = Vec::new();
        let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
        for root in self.kernel_search_roots() {
            if !root.exists() {
                continue;
            }
            if let Ok(rd) = fs::read_dir(root) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if !p.is_dir() {
                        continue;
                    }
                    let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if !name.starts_with(prefix) {
                        continue;
                    }
                    if !p.join("browser").join(exe_name).exists() {
                        continue;
                    }
                    if seen_names.insert(name.to_string()) {
                        dirs.push(p);
                    }
                }
            }
        }
        // Sort by real semantic version descending (with directory timestamp name tie-break)
        dirs.sort_by_key(|d| kernel_dir_sort_key(d));
        dirs.reverse();

        if let Some(kid) = kernel_id.filter(|s| !s.is_empty()) {
            for d in &dirs {
                let name = d.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name == kid || name.starts_with(&format!("{kid}-")) {
                    let exe = d.join("browser").join(exe_name);
                    if exe.exists() {
                        return Some(exe);
                    }
                }
            }
        }
        for d in &dirs {
            let exe = d.join("browser").join(exe_name);
            if exe.exists() {
                return Some(exe);
            }
        }
        None
    }

    pub fn find_chrome_exe(&self, kernel_id: Option<&str>) -> Option<PathBuf> {
        self.find_kernel_exe("chroma-", "chrome.exe", kernel_id)
    }

    pub fn find_firefox_exe(&self, kernel_id: Option<&str>) -> Option<PathBuf> {
        self.find_kernel_exe("junglefox-", "firefox.exe", kernel_id)
    }

    pub fn has_cdb(&self) -> bool {
        self.c_db_path.as_deref().map(Path::exists).unwrap_or(false)
    }

    pub fn has_proxy_exe(&self) -> bool {
        self.proxy_exe_path
            .as_deref()
            .map(Path::exists)
            .unwrap_or(false)
    }

    pub fn has_legacy_workspace(&self) -> bool {
        self.kameleo_legacy_workspace
            .as_deref()
            .map(Path::exists)
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_semantic_kernel_sorting_and_dual_engine_discovery() {
        let tmp = std::env::temp_dir().join(format!("km_cfg_sort_{}", uuid::Uuid::new_v4()));
        let kdir = tmp.join("kernels");
        // Deliberately include chroma-99, chroma-156, chroma-158, and junglefox-158
        for (name, exe, extra_file, extra_content) in [
            ("chroma-99-win-x64", "chrome.exe", "99.0.4844.51.manifest", "<assembly/>"),
            ("chroma-156-win-x64", "chrome.exe", "156.0.8078.36.manifest", "<assembly/>"),
            ("chroma-158-win-x64", "chrome.exe", "158.0.8127.37.manifest", "<assembly/>"),
            ("junglefox-158-win-x64", "firefox.exe", "application.ini", "[App]\nName=Firefox\nVersion=158.0\n"),
        ] {
            let bdir = kdir.join(name).join("browser");
            fs::create_dir_all(&bdir).unwrap();
            fs::write(bdir.join(exe), b"MZ").unwrap();
            fs::write(bdir.join(extra_file), extra_content).unwrap();
        }
        let mut cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        cfg.kernels_dir = kdir.clone();
        cfg.fallback_kernels_dir = None;

        // Alphabetical sorting would wrongly put chroma-99 ahead of chroma-158!
        let chrome = cfg.find_chrome_exe(None).unwrap();
        assert!(
            chrome.to_string_lossy().contains("chroma-158-win-x64"),
            "expected chroma-158 over chroma-99/156, got {}",
            chrome.display()
        );
        // Explicit kernel_id still works
        let chrome156 = cfg.find_chrome_exe(Some("chroma-156")).unwrap();
        assert!(chrome156.to_string_lossy().contains("chroma-156-win-x64"));

        // Junglefox discovery
        let ff = cfg.find_firefox_exe(None).unwrap();
        assert!(ff.to_string_lossy().contains("junglefox-158-win-x64"));

        // list_installed_kernels lists Chroma first then Junglefox, semantically sorted
        let listed = crate::kernel_mgr::list_installed_kernels(&cfg);
        assert_eq!(listed.len(), 4);
        assert_eq!(listed[0].id, "chroma-158-win-x64");
        assert_eq!(listed[0].engine, "chroma");
        assert_eq!(listed[0].major_version, 158);
        assert_eq!(listed[1].id, "chroma-156-win-x64");
        assert_eq!(listed[2].id, "chroma-99-win-x64");
        assert_eq!(listed[3].id, "junglefox-158-win-x64");
        assert_eq!(listed[3].engine, "junglefox");
        assert_eq!(listed[3].major_version, 158);

        // Round 2: install_kernels_dir NEVER returns official %APPDATA%\Kameleo\Kernels
        if let Some(appdata) = env::var_os("APPDATA") {
            let legacy = PathBuf::from(appdata).join("Kameleo").join("Kernels");
            let mut cfg_leg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
            cfg_leg.kernels_dir = legacy.clone();
            let inst_dir = cfg_leg.install_kernels_dir();
            assert_ne!(
                inst_dir.to_string_lossy().to_ascii_lowercase(),
                legacy.to_string_lossy().to_ascii_lowercase(),
                "install_kernels_dir must never write into official %APPDATA%\\Kameleo\\Kernels"
            );
            assert!(inst_dir.starts_with(&cfg_leg.data_dir));
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
