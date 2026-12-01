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

        let d_dir = data_dir.unwrap_or_else(|| root.join("data"));
        let p_dir = d_dir.join("profiles");
        let _ = fs::create_dir_all(&d_dir);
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
            let mut install_candidates = vec![PathBuf::from(r"D:\Program Files\Kameleo")];
            if let Some(pf) = env::var_os("ProgramFiles") {
                install_candidates.push(PathBuf::from(pf).join("Kameleo"));
            }
            install_candidates.into_iter().find(|p| p.exists())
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
            .cloned()
            .unwrap_or_else(|| {
                if let Some(ref b) = embedded {
                    if let Some(ref kd) = b.kernels_dir {
                        return kd.clone();
                    }
                }
                if !ignore_legacy && legacy_k_dir.exists() {
                    return legacy_k_dir;
                }
                exe_dir
                    .as_ref()
                    .map(|ed| ed.join("kernels"))
                    .unwrap_or_else(|| own_appdata.join("kernels"))
            });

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

    pub fn find_chrome_exe(&self, kernel_id: Option<&str>) -> Option<PathBuf> {
        if !self.kernels_dir.exists() {
            return None;
        }
        let mut dirs: Vec<PathBuf> = fs::read_dir(&self.kernels_dir)
            .ok()?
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

        if let Some(kid) = kernel_id.filter(|s| !s.is_empty()) {
            for d in &dirs {
                let name = d.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name == kid || name.starts_with(&format!("{kid}-")) {
                    let exe = d.join("browser").join("chrome.exe");
                    if exe.exists() {
                        return Some(exe);
                    }
                }
            }
        }
        for d in &dirs {
            let exe = d.join("browser").join("chrome.exe");
            if exe.exists() {
                return Some(exe);
            }
        }
        None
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
