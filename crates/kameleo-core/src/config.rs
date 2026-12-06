//! Engine configuration, portable/embedded path discovery, and cryptographic constants.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::bundle::{ensure_embedded_bundle_ready, ExtractedBundle};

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
    // NOTE: `--disable-popup-blocking` was removed on purpose (audit fingerprint#17): real Chrome blocks
    // `window.open` without a user gesture, so disabling the blocker is both detectable and unsafe.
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
    /// Extracted embedded-bundle cache dir (`%LOCALAPPDATA%\KameleoLocalRust\embedded\b_<id>`) for AllInOne builds.
    /// Versioned per exe build, so nothing user-owned (installed kernels) may live there (audit core-misc#9).
    pub embedded_bundle_dir: Option<PathBuf>,
    /// Where the portable owner-check exceptions (FAT/exFAT volumes, another computer's account) apply
    /// ([`fs_trust::TrustScope::Portable`]): the portable layout next to the running exe (`kernels/`, `c.db`,
    /// `resources/c.db`, the `data/` dir there) and the explicitly configured base / data dir. Everything
    /// else (legacy install candidates, `%APPDATA%` dirs, the bundle cache, ...) keeps the strict owner rule.
    pub owner_exception_roots: Vec<PathBuf>,
    pub host: String,
    pub port: u16,
}

/// Opt-in (`1`/`true`) that lets a single-file AllInOne build (embedded bundle) still prefer `c.db` /
/// `kernels/` placed next to the exe. Off by default: browsers silently save a `c.db` download into the
/// `Downloads` folder AllInOne exes are typically started from (audit core-misc#7).
pub const ALLOW_EXE_DIR_OVERRIDES_ENV: &str = "KAMELEO_ALLOW_EXE_DIR_OVERRIDES";

/// Which installed kernel a profile resolves to (see [`EngineConfig::resolve_kernel_exe`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelResolution {
    /// Kernel executable (`<kernel>/browser/chrome.exe` or `<kernel>/browser/firefox.exe`).
    pub path: PathBuf,
    /// Directory name (kernel id) of the kernel that was actually chosen.
    pub kernel_id: String,
    /// Major version of the chosen kernel (`0` when it could not be read).
    pub major: u32,
    /// Full version of the chosen kernel when it could be read (`158.0.8127.37`, `158.0`).
    pub full_version: Option<String>,
    /// `true` when no kernel was pinned (auto-latest) or the pinned `kernelId` was found.
    /// `false` when the pinned kernel is missing and a substitute was chosen: callers must surface a
    /// warning and align UA / UA-CH to `major` / `full_version` instead of the stored fingerprint.
    pub exact_pin_match: bool,
    /// The pinned `kernelId` (trimmed) that was requested, if any.
    pub requested_kernel_id: Option<String>,
    /// Major version wanted for the pin (parsed from the pinned id, else the caller's hint).
    pub requested_major: Option<u32>,
}

/// Windows ownership / DACL helpers: refuse kernels, `c.db` or legacy installs planted by another local
/// account, and keep the portable `data/` dir (plaintext cookies, `.api_token`, proxy credentials) private
/// to the current account (audit core-misc#6 / #10). All checks are a single `GetNamedSecurityInfoW` call.
pub mod fs_trust {
    use std::collections::HashSet;
    use std::path::Path;
    use std::sync::{Mutex, OnceLock};

    /// Opt-out (`1`/`true`) for the owner checks, e.g. kernels on FAT/exFAT media that record no owner.
    pub const SKIP_OWNER_CHECKS_ENV: &str = "KAMELEO_SKIP_OWNER_CHECKS";

    pub const SID_LOCAL_SYSTEM: &str = "S-1-5-18";
    pub const SID_BUILTIN_ADMINISTRATORS: &str = "S-1-5-32-544";
    pub const SID_TRUSTED_INSTALLER: &str =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    const SID_CREATOR_OWNER: &str = "S-1-3-0";
    const SID_OWNER_RIGHTS: &str = "S-1-3-4";

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum OwnerTrust {
        /// Owned by the current user, Administrators, SYSTEM or TrustedInstaller.
        Trusted,
        /// Owned by another principal (SID string).
        Untrusted(String),
        /// Owner could not be read (missing path, no ACL support, API error).
        Unknown(String),
    }

    pub fn owner_checks_disabled() -> bool {
        std::env::var(SKIP_OWNER_CHECKS_ENV)
            .map(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    }

    /// String SID of the user the engine process runs as (cached).
    pub fn current_user_sid() -> Option<String> {
        #[cfg(windows)]
        {
            win::current_user_sid().map(str::to_string)
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    pub fn is_trusted_owner_sid(sid: &str) -> bool {
        let sid = sid.trim();
        [SID_LOCAL_SYSTEM, SID_BUILTIN_ADMINISTRATORS, SID_TRUSTED_INSTALLER]
            .iter()
            .any(|t| t.eq_ignore_ascii_case(sid))
            || current_user_sid()
                .map(|u| u.eq_ignore_ascii_case(sid))
                .unwrap_or(false)
    }

    fn is_trusted_acl_sid(sid: &str) -> bool {
        is_trusted_owner_sid(sid)
            || sid.eq_ignore_ascii_case(SID_CREATOR_OWNER)
            || sid.eq_ignore_ascii_case(SID_OWNER_RIGHTS)
    }

    /// Owner SID string of `path` (`Ok(None)` when the file system records no owner).
    pub fn owner_sid(path: &Path) -> Result<Option<String>, String> {
        #[cfg(windows)]
        {
            win::owner_sid(path)
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            Ok(None)
        }
    }

    pub fn path_owner_trust(path: &Path) -> OwnerTrust {
        #[cfg(windows)]
        {
            match win::owner_sid(path) {
                Ok(Some(sid)) if is_trusted_owner_sid(&sid) => OwnerTrust::Trusted,
                Ok(Some(sid)) => OwnerTrust::Untrusted(sid),
                Ok(None) => OwnerTrust::Unknown("the file system does not record an owner".into()),
                Err(e) => OwnerTrust::Unknown(e),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            OwnerTrust::Trusted
        }
    }

    fn first_time(key: &str) -> bool {
        static SEEN: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
        let seen = SEEN.get_or_init(|| Mutex::new(HashSet::new()));
        seen.lock()
            .map(|mut s| s.insert(key.to_ascii_lowercase()))
            .unwrap_or(true)
    }

    /// Emit a warning only once per `key` (kernel discovery is polled by `/api/health`).
    pub fn warn_once(key: &str, msg: impl FnOnce() -> String) {
        if first_time(key) {
            tracing::warn!("{}", msg());
        }
    }

    /// Emit an info line only once per `key`.
    pub fn info_once(key: &str, msg: impl FnOnce() -> String) {
        if first_time(key) {
            tracing::info!("{}", msg());
        }
    }

    /// Verdict of the portable-mode owner check for one path ([`path_owner_kind`]).
    ///
    /// What the check exists for (audit core-misc#6): kernels, `c.db` or legacy installs planted by ANOTHER
    /// LOCAL ACCOUNT of this machine. Those are refused ([`OwnerKind::LocalPrincipal`]). Two portable setups
    /// cannot be such a plant and are accepted with a log line instead of hiding every kernel and the `c.db`:
    /// * a volume without ACL support (FAT32 / exFAT USB media): it records no owner, and any local account can
    ///   modify everything on it anyway, including the engine exe itself ([`OwnerKind::NoAclVolume`]);
    /// * files owned by an account of ANOTHER computer or domain that does not exist here, e.g. an NTFS drive
    ///   filled on another PC ([`OwnerKind::ForeignAccount`]). A standard local account cannot give a file
    ///   such an owner: setting an owner other than yourself needs SeRestorePrivilege (administrators only).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum OwnerKind {
        /// Owned by the current user, Administrators, SYSTEM or TrustedInstaller.
        Trusted,
        /// The volume (`root`, file system `fs`) does not support ACLs: no owner to check.
        NoAclVolume { fs: String, root: String },
        /// An account SID (`S-1-5-21-…` / `S-1-12-1-…`) of another computer or domain: not this machine's
        /// account domain, no user profile here, and it does not resolve on this machine.
        ForeignAccount(String),
        /// Another principal of this machine: a local account (even a deleted one), a builtin or well-known
        /// group (Users, Authenticated Users, Everyone, ...), or a domain account this machine knows.
        LocalPrincipal(String),
        /// The owner could not be read on a volume that has ACLs (missing path, API error, no owner).
        Unknown(String),
        /// The path would only qualify through one of the two exceptions above, but it is reached through a
        /// symlink / junction (`link`) whose OWN owner (`owner`) is a principal of this machine or unreadable:
        /// another local account could have linked its own FAT / foreign-NTFS media into the portable folder.
        UntrustedLink { link: String, owner: String },
    }

    /// Where a checked path was found, which decides whether the two portable exceptions of [`OwnerKind`] apply.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TrustScope {
        /// The portable layout next to the running exe (exe-dir `kernels/`, `c.db`, `resources/c.db` and the
        /// `data/` dir there) or a path the user configured explicitly (`--data-dir`, an explicit base dir):
        /// FAT/exFAT media and folders copied from another PC are expected there, so
        /// [`OwnerKind::NoAclVolume`] and [`OwnerKind::ForeignAccount`] are accepted.
        Portable,
        /// Every other, auto-discovered location: the hard-coded legacy install candidates (e.g.
        /// `D:\Program Files\Kameleo`, which on a FAT/exFAT data drive any local account could create), the
        /// `%APPDATA%` dirs, the legacy kernels dir, the bundle cache, a cwd fallback. Only
        /// [`OwnerKind::Trusted`] is accepted there.
        Strict,
    }

    impl OwnerKind {
        /// Whether a kernel / `c.db` / install dir with this owner may be used when found in `scope`.
        pub fn is_accepted_in(&self, scope: TrustScope) -> bool {
            match self {
                OwnerKind::Trusted => true,
                OwnerKind::NoAclVolume { .. } | OwnerKind::ForeignAccount(_) => scope == TrustScope::Portable,
                OwnerKind::LocalPrincipal(_) | OwnerKind::Unknown(_) | OwnerKind::UntrustedLink { .. } => false,
            }
        }
    }

    #[cfg(test)]
    thread_local! {
        /// Test-only replacement of the real owner facts of [`path_owner_kind`] (e.g. "every path is on an
        /// exFAT volume"), so the per-caller decision can be tested end to end without such media.
        pub static OWNER_KIND_OVERRIDE: std::cell::RefCell<Option<Box<dyn Fn(&Path) -> OwnerKind>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// The exceptions ([`OwnerKind::NoAclVolume`], [`OwnerKind::ForeignAccount`]) only hold for data that sits
    /// there by itself: `links` are the symlinks / junctions on the way to the path (with the owner of the link
    /// entry itself), and each must be owned by a trusted principal or by another computer's account.
    pub fn apply_link_rule(
        kind: OwnerKind,
        links: &[(String, Result<Option<String>, String>)],
        sid_origin: impl Fn(&str) -> SidOrigin,
    ) -> OwnerKind {
        if !matches!(kind, OwnerKind::NoAclVolume { .. } | OwnerKind::ForeignAccount(_)) {
            return kind;
        }
        for (link, owner) in links {
            let owner = match owner {
                Ok(Some(sid)) if sid_origin(sid) != SidOrigin::ThisMachine => continue,
                Ok(Some(sid)) => sid.clone(),
                Ok(None) => "no owner".to_string(),
                Err(e) => e.clone(),
            };
            return OwnerKind::UntrustedLink { link: link.clone(), owner };
        }
        kind
    }

    /// Symlinks / junctions among the components of `path` (outermost first). Components after a link are
    /// examined through it, so links on the target side are found as well.
    pub fn links_in_path(path: &Path) -> Vec<std::path::PathBuf> {
        let mut acc = std::path::PathBuf::new();
        let mut out = Vec::new();
        for comp in path.components() {
            acc.push(comp);
            if matches!(comp, std::path::Component::Normal(_))
                && std::fs::symlink_metadata(&acc).is_ok_and(|m| m.file_type().is_symlink())
            {
                out.push(acc.clone());
            }
        }
        out
    }

    /// Where an owner SID belongs (input of [`classify_owner`]).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SidOrigin {
        /// Current user, Administrators, SYSTEM or TrustedInstaller.
        Trusted,
        /// A principal of this machine (see [`OwnerKind::LocalPrincipal`]).
        ThisMachine,
        /// An account of another computer / domain that does not exist here.
        ForeignUnresolvable,
    }

    /// Outcome of resolving an account SID on this machine (`LookupAccountSidW`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SidLookup {
        /// The SID maps to an account this machine knows (local, domain, or cached).
        Resolved,
        /// `ERROR_NONE_MAPPED`: no account with this SID exists for this machine.
        NoneMapped,
        /// Any other failure (DC unreachable, API error): treated as "known here" (fail closed).
        Failed,
    }

    fn all_numeric(parts: &[&str]) -> bool {
        parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    }

    /// For an ACCOUNT SID (the only kind another computer can contribute): `Some(Some(domain))` for a
    /// machine/AD account `S-1-5-21-a-b-c-rid` (domain = `S-1-5-21-a-b-c`), `Some(None)` for an Entra ID
    /// account `S-1-12-1-a-b-c-d`, `None` for everything else (builtin / well-known / service SIDs, which
    /// always denote principals of this machine).
    pub fn account_sid_domain(sid: &str) -> Option<Option<String>> {
        let up = sid.trim().to_ascii_uppercase();
        let parts: Vec<&str> = up.split('-').collect();
        match parts.as_slice() {
            ["S", "1", "5", "21", rest @ ..] if rest.len() == 4 && all_numeric(rest) => {
                Some(Some(parts[..7].join("-")))
            }
            ["S", "1", "12", "1", rest @ ..] if rest.len() == 4 && all_numeric(rest) => Some(None),
            _ => None,
        }
    }

    /// Classify an owner SID. `machine_domain` is this computer's account domain SID (`S-1-5-21-a-b-c`);
    /// `has_local_profile` / `lookup` are only consulted for account SIDs of other domains.
    pub fn classify_sid(
        sid: &str,
        trusted: bool,
        machine_domain: Option<&str>,
        has_local_profile: impl FnOnce() -> bool,
        lookup: impl FnOnce() -> SidLookup,
    ) -> SidOrigin {
        if trusted {
            return SidOrigin::Trusted;
        }
        let Some(domain) = account_sid_domain(sid) else {
            return SidOrigin::ThisMachine;
        };
        if let (Some(d), Some(m)) = (domain.as_deref(), machine_domain) {
            if d.eq_ignore_ascii_case(m.trim()) {
                // A local account of this machine (also a deleted one, whose files may still be around).
                return SidOrigin::ThisMachine;
            }
        }
        if has_local_profile() {
            // The account has logged on to this machine (e.g. a domain user, also while the DC is offline).
            return SidOrigin::ThisMachine;
        }
        match lookup() {
            SidLookup::NoneMapped => SidOrigin::ForeignUnresolvable,
            SidLookup::Resolved | SidLookup::Failed => SidOrigin::ThisMachine,
        }
    }

    /// Pure decision of the owner check from injected facts: the owner SID (or why it could not be read),
    /// the volume's ACL support (`Some((has_acls, fs, root))`, `None` = unknown; only asked when the owner is
    /// not trusted) and the SID classification.
    pub fn classify_owner(
        owner: Result<Option<String>, String>,
        volume_acls: impl FnOnce() -> Option<(bool, String, String)>,
        sid_origin: impl Fn(&str) -> SidOrigin,
    ) -> OwnerKind {
        if let Ok(Some(sid)) = &owner {
            if sid_origin(sid) == SidOrigin::Trusted {
                return OwnerKind::Trusted;
            }
        }
        if let Some((false, fs, root)) = volume_acls() {
            return OwnerKind::NoAclVolume { fs, root };
        }
        match owner {
            Err(e) => OwnerKind::Unknown(e),
            Ok(None) => OwnerKind::Unknown("the file system does not record an owner".into()),
            Ok(Some(sid)) => match sid_origin(&sid) {
                SidOrigin::Trusted => OwnerKind::Trusted,
                SidOrigin::ForeignUnresolvable => OwnerKind::ForeignAccount(sid),
                SidOrigin::ThisMachine => OwnerKind::LocalPrincipal(sid),
            },
        }
    }

    /// Owner-check verdict for `path` on this machine (always [`OwnerKind::Trusted`] off Windows).
    pub fn path_owner_kind(path: &Path) -> OwnerKind {
        #[cfg(test)]
        if let Some(kind) = OWNER_KIND_OVERRIDE.with(|o| o.borrow().as_ref().map(|f| f(path))) {
            return kind;
        }
        #[cfg(windows)]
        {
            let kind = classify_owner(win::owner_sid(path), || win::volume_acl_support(path), win::sid_origin);
            if !matches!(kind, OwnerKind::NoAclVolume { .. } | OwnerKind::ForeignAccount(_)) {
                return kind;
            }
            let links: Vec<(String, Result<Option<String>, String>)> = links_in_path(path)
                .into_iter()
                .map(|l| {
                    let owner = win::link_owner_sid(&l);
                    (l.display().to_string(), owner)
                })
                .collect();
            apply_link_rule(kind, &links, win::sid_origin)
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            OwnerKind::Trusted
        }
    }

    /// Log line for a verdict (once per path; once per volume for ACL-less volumes); nothing for Trusted.
    fn log_owner_verdict(path: &Path, what: &str, kind: &OwnerKind, scope: TrustScope) {
        match kind {
            OwnerKind::Trusted => {}
            OwnerKind::NoAclVolume { fs, .. } if scope == TrustScope::Strict => {
                warn_once(&format!("owner:{}", path.display()), || {
                    format!(
                        "Refusing {what} {}: the {fs} volume does not support ACLs, so it records no owner and any local \
                         account could have created it. FAT/exFAT media are only accepted for the portable folder next \
                         to the engine and for explicitly configured paths. Set {SKIP_OWNER_CHECKS_ENV}=1 to override.",
                        path.display()
                    )
                })
            }
            OwnerKind::ForeignAccount(sid) if scope == TrustScope::Strict => {
                warn_once(&format!("owner:{}", path.display()), || {
                    format!(
                        "Refusing {what} {}: it is owned by {sid}, an account of another computer or domain. Such \
                         files are only accepted in the portable folder next to the engine and in explicitly \
                         configured paths. Set {SKIP_OWNER_CHECKS_ENV}=1 to override.",
                        path.display()
                    )
                })
            }
            OwnerKind::NoAclVolume { fs, root } => info_once(&format!("owner-noacl:{root}"), || {
                format!(
                    "Accepting {what} {} (and everything else on {root}) without an owner check: the {fs} volume \
                     does not support ACLs, so it records no owner (portable FAT/exFAT media)",
                    path.display()
                )
            }),
            OwnerKind::ForeignAccount(sid) => info_once(&format!("owner:{}", path.display()), || {
                format!(
                    "Accepting {what} {}: it is owned by {sid}, an account of another computer or domain that does \
                     not exist on this machine (e.g. a portable folder copied from another PC), so no local account \
                     can have planted it",
                    path.display()
                )
            }),
            OwnerKind::LocalPrincipal(sid) => warn_once(&format!("owner:{}", path.display()), || {
                format!(
                    "Refusing {what} {}: it is owned by {sid}, not by the current user, Administrators, SYSTEM or \
                     TrustedInstaller (it may have been planted by another local account). Set {SKIP_OWNER_CHECKS_ENV}=1 to override.",
                    path.display()
                )
            }),
            OwnerKind::Unknown(reason) => warn_once(&format!("owner:{}", path.display()), || {
                format!(
                    "Refusing {what} {}: cannot verify its owner ({reason}). Set {SKIP_OWNER_CHECKS_ENV}=1 to override.",
                    path.display()
                )
            }),
            OwnerKind::UntrustedLink { link, owner } => warn_once(&format!("owner:{}", path.display()), || {
                format!(
                    "Refusing {what} {}: it is reached through the link {link} owned by {owner}, which another local \
                     account may have created. Set {SKIP_OWNER_CHECKS_ENV}=1 to override.",
                    path.display()
                )
            }),
        }
    }

    /// `true` when `path`, found in `scope`, may be used as `what` (or checks are disabled): see [`OwnerKind`]
    /// and [`TrustScope`]. Refusals and accepted exceptions are logged once per path. Fail-closed on owners
    /// that cannot be read on ACL volumes.
    pub fn is_trusted_path(path: &Path, what: &str, scope: TrustScope) -> bool {
        if owner_checks_disabled() {
            return true;
        }
        let kind = path_owner_kind(path);
        log_owner_verdict(path, what, &kind, scope);
        kind.is_accepted_in(scope)
    }

    /// `true` when every ACE that grants access on `path` belongs to the current user, SYSTEM,
    /// Administrators, TrustedInstaller (or CREATOR OWNER / OWNER RIGHTS). A NULL DACL is not private.
    pub fn dir_is_private(path: &Path) -> std::io::Result<bool> {
        #[cfg(windows)]
        {
            win::dacl_only_grants(path, is_trusted_acl_sid).map_err(std::io::Error::other)
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = is_trusted_acl_sid;
            Ok(std::fs::metadata(path)?.permissions().mode() & 0o077 == 0)
        }
    }

    /// Give `path` an owner-only protected DACL (current user, SYSTEM, Administrators; inherited by all
    /// children) unless it already is private. Returns `Ok(true)` when the ACL was changed.
    pub fn harden_private_dir(path: &Path) -> std::io::Result<bool> {
        #[cfg(windows)]
        {
            let user = current_user_sid()
                .ok_or_else(|| std::io::Error::other("cannot determine the current user SID"))?;
            let owner_ok = matches!(path_owner_trust(path), OwnerTrust::Trusted);
            if owner_ok && dir_is_private(path).unwrap_or(false) {
                return Ok(false);
            }
            if !owner_ok {
                // A directory pre-created by another account keeps its owner's implicit WRITE_DAC: take it over.
                if let Err(e) = win::set_owner(path, &user) {
                    tracing::warn!(
                        "Data dir {} is not owned by the current user and ownership could not be taken: {e}",
                        path.display()
                    );
                }
            }
            win::set_private_dacl(path, &user).map_err(std::io::Error::other)?;
            Ok(true)
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            if dir_is_private(path)? {
                return Ok(false);
            }
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
            Ok(true)
        }
    }

    #[cfg(windows)]
    pub(crate) mod win {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;
        use std::path::Path;
        use std::ptr;
        use std::sync::OnceLock;

        use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE};
        use windows_sys::Win32::Security::Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            ConvertStringSidToSidW, GetNamedSecurityInfoW, SetNamedSecurityInfoW, SDDL_REVISION_1,
            SE_FILE_OBJECT,
        };
        use windows_sys::Win32::Security::{
            AclSizeInformation, GetAce, GetAclInformation, GetSecurityDescriptorDacl, GetTokenInformation,
            TokenUser, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
            OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
            TOKEN_QUERY, TOKEN_USER,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        // ACE types (winnt.h) that grant access.
        const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x0;
        const ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 0x5;
        const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 0x9;
        const ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE: u8 = 0xB;

        fn wide(p: &Path) -> Vec<u16> {
            p.as_os_str().encode_wide().chain(Some(0)).collect()
        }

        fn wide_str(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(Some(0)).collect()
        }

        unsafe fn sid_to_string(sid: PSID) -> Option<String> {
            if sid.is_null() {
                return None;
            }
            let mut out: *mut u16 = ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut out) == 0 || out.is_null() {
                return None;
            }
            let mut len = 0usize;
            while *out.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(out, len));
            LocalFree(out as *mut c_void);
            Some(s)
        }

        pub fn current_user_sid() -> Option<&'static str> {
            static SID: OnceLock<Option<String>> = OnceLock::new();
            SID.get_or_init(|| unsafe {
                let mut token: HANDLE = ptr::null_mut();
                if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                    return None;
                }
                let mut needed = 0u32;
                GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
                // u64 backing store keeps TOKEN_USER (pointer-sized fields) properly aligned.
                let mut buf: Vec<u64> = vec![0; (needed as usize).div_ceil(8).max(4)];
                let ok = GetTokenInformation(
                    token,
                    TokenUser,
                    buf.as_mut_ptr() as *mut c_void,
                    (buf.len() * 8) as u32,
                    &mut needed,
                );
                CloseHandle(token);
                if ok == 0 {
                    return None;
                }
                let tu = &*(buf.as_ptr() as *const TOKEN_USER);
                sid_to_string(tu.User.Sid)
            })
            .as_deref()
        }

        /// `FILE_PERSISTENT_ACLS` (winnt.h): the file system preserves and enforces ACLs.
        const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;

        fn from_wide(buf: &[u16]) -> String {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            String::from_utf16_lossy(&buf[..len])
        }

        /// `(supports ACLs, file system name, volume root)` of the volume holding `path`; cached per root.
        pub fn volume_acl_support(path: &Path) -> Option<(bool, String, String)> {
            use std::collections::HashMap;
            use std::sync::Mutex;
            use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};
            static CACHE: OnceLock<Mutex<HashMap<String, (bool, String)>>> = OnceLock::new();
            let w = wide(path);
            let mut root = vec![0u16; 1024];
            // SAFETY: valid NUL-terminated input and an output buffer of the stated length.
            if unsafe { GetVolumePathNameW(w.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
                return None;
            }
            let root_s = from_wide(&root);
            let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
            if let Some((acl, fs)) = cache.lock().ok().and_then(|c| c.get(&root_s.to_ascii_lowercase()).cloned()) {
                return Some((acl, fs, root_s));
            }
            let mut flags = 0u32;
            let mut fs = vec![0u16; 64];
            // SAFETY: `root` is NUL-terminated (written by GetVolumePathNameW); optional outputs are null.
            let ok = unsafe {
                GetVolumeInformationW(
                    root.as_ptr(),
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut flags,
                    fs.as_mut_ptr(),
                    fs.len() as u32,
                )
            };
            if ok == 0 {
                return None;
            }
            let acl = flags & FILE_PERSISTENT_ACLS != 0;
            let fs_s = from_wide(&fs);
            if let Ok(mut c) = cache.lock() {
                c.insert(root_s.to_ascii_lowercase(), (acl, fs_s.clone()));
            }
            Some((acl, fs_s, root_s))
        }

        /// This computer's account domain SID (`S-1-5-21-a-b-c`): the SID `LookupAccountNameW` returns for the
        /// computer name itself (`SidTypeDomain`). Cached.
        pub fn machine_domain_sid() -> Option<&'static str> {
            use windows_sys::Win32::Security::{LookupAccountNameW, SidTypeDomain, SID_NAME_USE};
            use windows_sys::Win32::System::WindowsProgramming::GetComputerNameW;
            static SID: OnceLock<Option<String>> = OnceLock::new();
            SID.get_or_init(|| unsafe {
                let mut name = vec![0u16; 64];
                let mut n = name.len() as u32;
                if GetComputerNameW(name.as_mut_ptr(), &mut n) == 0 {
                    return None;
                }
                let mut sid_buf = vec![0u64; 16]; // 128 bytes, aligned; SECURITY_MAX_SID_SIZE is 68
                let mut sid_len = (sid_buf.len() * 8) as u32;
                let mut dom = vec![0u16; 256];
                let mut dom_len = dom.len() as u32;
                let mut use_: SID_NAME_USE = 0;
                if LookupAccountNameW(
                    ptr::null(),
                    name.as_ptr(),
                    sid_buf.as_mut_ptr() as PSID,
                    &mut sid_len,
                    dom.as_mut_ptr(),
                    &mut dom_len,
                    &mut use_,
                ) == 0
                    || use_ != SidTypeDomain
                {
                    return None;
                }
                sid_to_string(sid_buf.as_mut_ptr() as PSID)
            })
            .as_deref()
        }

        /// Whether `sid` has a user profile on this machine (`ProfileList\<sid>`), i.e. has logged on here.
        pub fn has_local_profile(sid: &str) -> bool {
            use windows_sys::Win32::System::Registry::{RegCloseKey, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ};
            if sid.is_empty() || !sid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return false;
            }
            let key = wide_str(&format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}"));
            let mut hk: HKEY = ptr::null_mut();
            // SAFETY: NUL-terminated key path, valid out pointer; the handle is closed below.
            unsafe {
                if RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, KEY_READ, &mut hk) == ERROR_SUCCESS {
                    RegCloseKey(hk);
                    true
                } else {
                    false
                }
            }
        }

        /// Resolve `sid` with `LookupAccountSidW` on this machine.
        pub fn lookup_sid(sid: &str) -> super::SidLookup {
            use super::SidLookup;
            use windows_sys::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_NONE_MAPPED};
            use windows_sys::Win32::Security::{LookupAccountSidW, SID_NAME_USE};
            let wsid = wide_str(sid);
            unsafe {
                let mut psid: PSID = ptr::null_mut();
                if ConvertStringSidToSidW(wsid.as_ptr(), &mut psid) == 0 || psid.is_null() {
                    return SidLookup::Failed;
                }
                let mut name = vec![0u16; 256];
                let mut dom = vec![0u16; 256];
                let mut verdict = SidLookup::Failed;
                for _ in 0..2 {
                    let mut name_len = name.len() as u32;
                    let mut dom_len = dom.len() as u32;
                    let mut use_: SID_NAME_USE = 0;
                    let ok = LookupAccountSidW(
                        ptr::null(),
                        psid,
                        name.as_mut_ptr(),
                        &mut name_len,
                        dom.as_mut_ptr(),
                        &mut dom_len,
                        &mut use_,
                    );
                    if ok != 0 {
                        verdict = SidLookup::Resolved;
                        break;
                    }
                    match GetLastError() {
                        ERROR_NONE_MAPPED => {
                            verdict = SidLookup::NoneMapped;
                            break;
                        }
                        ERROR_INSUFFICIENT_BUFFER => {
                            name = vec![0u16; (name_len as usize).max(name.len()) + 1];
                            dom = vec![0u16; (dom_len as usize).max(dom.len()) + 1];
                        }
                        _ => break,
                    }
                }
                LocalFree(psid as *mut c_void);
                verdict
            }
        }

        /// [`super::classify_sid`] with this machine's facts; cached per SID (a lookup can be slow on a
        /// domain-joined machine whose DC is unreachable, and kernel discovery is polled).
        pub fn sid_origin(sid: &str) -> super::SidOrigin {
            use std::collections::HashMap;
            use std::sync::Mutex;
            if super::is_trusted_owner_sid(sid) {
                return super::SidOrigin::Trusted;
            }
            static CACHE: OnceLock<Mutex<HashMap<String, super::SidOrigin>>> = OnceLock::new();
            let key = sid.trim().to_ascii_uppercase();
            let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
            if let Some(v) = cache.lock().ok().and_then(|c| c.get(&key).copied()) {
                return v;
            }
            let v = super::classify_sid(
                &key,
                false,
                machine_domain_sid(),
                || has_local_profile(&key),
                || lookup_sid(&key),
            );
            if let Ok(mut c) = cache.lock() {
                c.insert(key, v);
            }
            v
        }

        /// Owner SID of the symlink / junction entry `path` ITSELF (not of its target).
        pub fn link_owner_sid(path: &Path) -> Result<Option<String>, String> {
            use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
            use windows_sys::Win32::Security::Authorization::GetSecurityInfo;
            use windows_sys::Win32::Storage::FileSystem::{
                CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
                FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, READ_CONTROL,
            };
            let w = wide(path);
            unsafe {
                let h = CreateFileW(
                    w.as_ptr(),
                    READ_CONTROL,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                    ptr::null_mut(),
                );
                if h == INVALID_HANDLE_VALUE || h.is_null() {
                    return Err(format!("cannot open the link: {}", std::io::Error::last_os_error()));
                }
                let mut owner: PSID = ptr::null_mut();
                let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
                let rc = GetSecurityInfo(
                    h,
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    &mut owner,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut sd,
                );
                CloseHandle(h);
                if rc != ERROR_SUCCESS {
                    return Err(format!("GetSecurityInfo error {rc}"));
                }
                let sid = sid_to_string(owner);
                if !sd.is_null() {
                    LocalFree(sd);
                }
                Ok(sid)
            }
        }

        pub fn owner_sid(path: &Path) -> Result<Option<String>, String> {
            let w = wide(path);
            unsafe {
                let mut owner: PSID = ptr::null_mut();
                let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
                let rc = GetNamedSecurityInfoW(
                    w.as_ptr(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    &mut owner,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut sd,
                );
                if rc != ERROR_SUCCESS {
                    return Err(format!("GetNamedSecurityInfoW error {rc}"));
                }
                let sid = sid_to_string(owner);
                if !sd.is_null() {
                    LocalFree(sd);
                }
                Ok(sid)
            }
        }

        /// `Ok(true)` when every access-granting ACE of `path`'s DACL names a SID accepted by `trusted`.
        pub fn dacl_only_grants(path: &Path, trusted: fn(&str) -> bool) -> Result<bool, String> {
            let w = wide(path);
            unsafe {
                let mut dacl: *mut ACL = ptr::null_mut();
                let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
                let rc = GetNamedSecurityInfoW(
                    w.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    &mut dacl,
                    ptr::null_mut(),
                    &mut sd,
                );
                if rc != ERROR_SUCCESS {
                    return Err(format!("GetNamedSecurityInfoW(DACL) error {rc}"));
                }
                let verdict = (|| -> Result<bool, String> {
                    if dacl.is_null() {
                        return Ok(false); // NULL DACL == everyone has full access
                    }
                    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
                    if GetAclInformation(
                        dacl,
                        &mut info as *mut ACL_SIZE_INFORMATION as *mut c_void,
                        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                        AclSizeInformation,
                    ) == 0
                    {
                        return Err("GetAclInformation failed".into());
                    }
                    for i in 0..info.AceCount {
                        let mut ace: *mut c_void = ptr::null_mut();
                        if GetAce(dacl, i, &mut ace) == 0 || ace.is_null() {
                            return Err("GetAce failed".into());
                        }
                        let hdr = &*(ace as *const ACE_HEADER);
                        match hdr.AceType {
                            ACCESS_ALLOWED_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_ACE_TYPE => {
                                // ACE_HEADER (4) + ACCESS_MASK (4) + SID
                                let mask = std::ptr::read_unaligned((ace as *const u8).add(4) as *const u32);
                                if mask == 0 {
                                    continue;
                                }
                                let sid = (ace as *mut u8).add(8) as PSID;
                                match sid_to_string(sid) {
                                    Some(s) if trusted(&s) => {}
                                    _ => return Ok(false),
                                }
                            }
                            ACCESS_ALLOWED_OBJECT_ACE_TYPE | ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE => {
                                return Ok(false);
                            }
                            _ => {} // deny / audit / label ACEs never grant access
                        }
                    }
                    Ok(true)
                })();
                if !sd.is_null() {
                    LocalFree(sd);
                }
                verdict
            }
        }

        pub fn set_private_dacl(path: &Path, user_sid: &str) -> Result<(), String> {
            let sddl = wide_str(&format!(
                "D:P(A;OICI;FA;;;{user_sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
            ));
            let w = wide(path);
            unsafe {
                let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
                if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut sd,
                    ptr::null_mut(),
                ) == 0
                {
                    return Err(format!(
                        "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let mut present = 0;
                let mut defaulted = 0;
                let mut dacl: *mut ACL = ptr::null_mut();
                let res = if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0
                    || present == 0
                    || dacl.is_null()
                {
                    Err("GetSecurityDescriptorDacl failed".to_string())
                } else {
                    let rc = SetNamedSecurityInfoW(
                        w.as_ptr(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        dacl,
                        ptr::null(),
                    );
                    if rc == ERROR_SUCCESS {
                        Ok(())
                    } else {
                        Err(format!("SetNamedSecurityInfoW(DACL) error {rc}"))
                    }
                };
                LocalFree(sd);
                res
            }
        }

        /// Tests only: set an ARBITRARY owner SID (e.g. one of another computer, which icacls refuses to map)
        /// with SeRestorePrivilege enabled just for this call. Errs when the privilege is unavailable.
        #[cfg(test)]
        pub fn set_owner_with_restore_privilege(path: &Path, sid: &str) -> Result<(), String> {
            use windows_sys::Win32::Foundation::{GetLastError, LUID};
            use windows_sys::Win32::Security::{
                AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
                TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
            };
            unsafe fn adjust(token: HANDLE, luid: LUID, attributes: u32) -> bool {
                let tp = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: attributes }],
                };
                AdjustTokenPrivileges(token, 0, &tp, 0, ptr::null_mut(), ptr::null_mut()) != 0 && GetLastError() == 0
            }
            unsafe {
                let mut token: HANDLE = ptr::null_mut();
                if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) == 0 {
                    return Err("OpenProcessToken failed".into());
                }
                let mut luid: LUID = std::mem::zeroed();
                let name = wide_str("SeRestorePrivilege");
                if LookupPrivilegeValueW(ptr::null(), name.as_ptr(), &mut luid) == 0 || !adjust(token, luid, SE_PRIVILEGE_ENABLED) {
                    CloseHandle(token);
                    return Err("SeRestorePrivilege is not available to this process".into());
                }
                let res = set_owner(path, sid);
                let _ = adjust(token, luid, 0);
                CloseHandle(token);
                res
            }
        }

        pub fn set_owner(path: &Path, sid: &str) -> Result<(), String> {
            let wsid = wide_str(sid);
            let w = wide(path);
            unsafe {
                let mut psid: PSID = ptr::null_mut();
                if ConvertStringSidToSidW(wsid.as_ptr(), &mut psid) == 0 || psid.is_null() {
                    return Err("ConvertStringSidToSidW failed".into());
                }
                let rc = SetNamedSecurityInfoW(
                    w.as_ptr(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    psid,
                    ptr::null_mut(),
                    ptr::null(),
                    ptr::null(),
                );
                LocalFree(psid);
                if rc == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(format!("SetNamedSecurityInfoW(OWNER) error {rc}"))
                }
            }
        }
    }
}

/// Kernel trust gate (audit core-misc#6): the kernel dir, its `browser/` dir and the browser executable
/// must all be owned by the current user / Administrators / SYSTEM / TrustedInstaller, so a kernel planted
/// by another local account (e.g. next to a portable exe on a drive granting Authenticated Users Modify)
/// is never auto-selected. Three cheap owner lookups; refusals are logged once per path. `scope` is where the
/// kernel was found ([`EngineConfig::trust_scope_for`]): the FAT/exFAT and other-computer exceptions only
/// apply to the portable folder and explicitly configured paths.
pub fn kernel_dir_is_trusted(dir: &Path, exe_name: &str, scope: fs_trust::TrustScope) -> bool {
    if fs_trust::owner_checks_disabled() {
        return true;
    }
    let browser = dir.join("browser");
    let exe = browser.join(exe_name);
    fs_trust::is_trusted_path(dir, "kernel directory", scope)
        && fs_trust::is_trusted_path(&browser, "kernel directory", scope)
        && fs_trust::is_trusted_path(&exe, "kernel executable", scope)
}

/// Lexical absolute form of `p` for containment tests: `\\?\` stripped, `.` / `..` folded, `/` -> `\`,
/// lowercase, no trailing separator. Links are NOT resolved (a path reached through a link inside a portable
/// root stays inside it; the link itself is vetted by [`fs_trust::apply_link_rule`]).
fn lexical_norm(p: &Path) -> String {
    use std::path::Component;
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        env::current_dir().map(|c| c.join(p)).unwrap_or_else(|_| p.to_path_buf())
    };
    let mut prefix = String::new();
    let mut parts: Vec<String> = Vec::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(px) => {
                let s = px.as_os_str().to_string_lossy().replace('/', "\\");
                prefix = s.strip_prefix(r"\\?\").unwrap_or(&s).to_string();
            }
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
        }
    }
    format!("{prefix}\\{}", parts.join("\\")).trim_end_matches('\\').to_ascii_lowercase()
}

/// Owner-check scope of `path` given the roots where the portable exceptions apply (see
/// [`EngineConfig::owner_exception_roots`]): `Portable` when `path` is one of them or below one, lexically
/// or after resolving links; `Strict` otherwise.
fn trust_scope_in(roots: &[PathBuf], path: &Path) -> fs_trust::TrustScope {
    let within = |p: &str, r: &str| p == r || p.starts_with(&format!("{r}\\"));
    // Resolved form, only for paths that exist (no lexical guessing through `..`).
    let resolved = |p: &Path| p.canonicalize().ok().map(|c| lexical_norm(&c));
    let p = lexical_norm(path);
    let p_resolved = resolved(path);
    let inside = roots.iter().any(|root| {
        within(&p, &lexical_norm(root))
            || matches!((&p_resolved, resolved(root)), (Some(pr), Some(rr)) if within(pr, &rr))
    });
    if inside {
        fs_trust::TrustScope::Portable
    } else {
        fs_trust::TrustScope::Strict
    }
}

fn env_flag(name: &str) -> bool {
    env::var(name)
        .map(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

/// Case-insensitive "`child` is `parent` or below it" on cleaned absolute paths.
fn path_is_within(child: &Path, parent: &Path) -> bool {
    let norm = |p: &Path| {
        to_clean_absolute_path(p.to_path_buf())
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let (c, p) = (norm(child), norm(parent));
    !p.is_empty() && (c == p || c.starts_with(&format!("{p}\\")))
}

/// Leading major number of a kernel id (`chroma-156-win-x64-...` -> 156). `None` for another engine's id.
fn kernel_id_major(kernel_id: &str, prefix: &str) -> Option<u32> {
    let rest = match kernel_id.strip_prefix(prefix) {
        Some(r) => r,
        None if kernel_id.starts_with("chroma-") || kernel_id.starts_with("junglefox-") => return None,
        None => kernel_id,
    };
    rest.chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse::<u32>()
        .ok()
        .filter(|m| *m > 0)
}

/// `(major, full_version)` of an installed kernel dir, preferring the real manifest / application.ini.
fn kernel_dir_version(dir: &Path, exe: &Path) -> (u32, Option<String>) {
    let read = if exe.file_name().and_then(|n| n.to_str()) == Some("firefox.exe") {
        crate::kernel_mgr::read_kernel_version_from_firefox_exe(exe)
    } else {
        crate::kernel_mgr::read_kernel_version_from_chrome_exe(exe)
    };
    match read {
        Some((major, full)) => (major, Some(full)),
        None => ((kernel_dir_sort_key(dir).0).0, None),
    }
}

/// `true` when `dir` holds at least one trusted kernel (`chroma_only` restricts to Chroma). `roots`: see
/// [`EngineConfig::owner_exception_roots`].
fn dir_has_trusted_kernel(dir: &Path, chroma_only: bool, roots: &[PathBuf]) -> bool {
    if !dir.is_dir() || !fs_trust::is_trusted_path(dir, "kernel search root", trust_scope_in(roots, dir)) {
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
            let exe = if name.starts_with("chroma-") {
                "chrome.exe"
            } else if !chroma_only && name.starts_with("junglefox-") {
                "firefox.exe"
            } else {
                return false;
            };
            p.join("browser").join(exe).exists() && kernel_dir_is_trusted(&p, exe, trust_scope_in(roots, &p))
        })
}

fn dir_has_chroma_kernel(dir: &Path, roots: &[PathBuf]) -> bool {
    dir_has_trusted_kernel(dir, true, roots)
}

fn dir_has_any_kernel(dir: &Path, roots: &[PathBuf]) -> bool {
    dir_has_trusted_kernel(dir, false, roots)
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

/// Inputs of path discovery that come from the process environment, split out so tests can inject them.
#[derive(Debug, Clone, Default)]
struct DiscoverEnv {
    exe_dir: Option<PathBuf>,
    embedded: Option<ExtractedBundle>,
    ignore_legacy: bool,
    allow_exe_dir_overrides: bool,
    appdata: PathBuf,
    legacy_install_candidates: Vec<PathBuf>,
    prune_stale_bundle_caches: bool,
    /// The `data_dir` argument was chosen by the app itself (the desktop's `%APPDATA%` default), not configured
    /// by the user: it only gets the portable owner-check exceptions when it lies in the exe-dir layout.
    data_dir_chosen_by_app: bool,
}

impl DiscoverEnv {
    fn from_process() -> Self {
        let exe_dir = env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(PathBuf::from));
        // Does this executable embed a self-contained PE Overlay bundle (c.db + kernels)?
        let embedded = match ensure_embedded_bundle_ready() {
            Ok(v) => v,
            Err(err) => {
                tracing::error!("Failed to extract embedded runtime bundle: {err:#}");
                None
            }
        };
        let appdata = env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                env::var_os("USERPROFILE")
                    .map(|p| PathBuf::from(p).join("AppData").join("Roaming"))
                    .unwrap_or_else(|| PathBuf::from("."))
            });
        Self {
            exe_dir,
            embedded,
            ignore_legacy: env_flag("KAMELEO_IGNORE_LEGACY"),
            allow_exe_dir_overrides: env_flag(ALLOW_EXE_DIR_OVERRIDES_ENV),
            appdata,
            legacy_install_candidates: default_legacy_install_candidates(),
            prune_stale_bundle_caches: true,
            data_dir_chosen_by_app: false,
        }
    }
}

/// Official Kameleo install dirs probed for `c.db` / `proxy.exe` / `7z.exe`, in FIXED priority order.
/// (Picking the newest mtime let any local user win with a planted dir + future timestamp: audit core-misc#10.)
fn default_legacy_install_candidates() -> Vec<PathBuf> {
    let mut v = Vec::new();
    // Kameleo v5.5.0+ auto-updater installs to the user-private `%LOCALAPPDATA%\Programs\Kameleo`
    if let Some(local_app) = env::var_os("LOCALAPPDATA") {
        v.push(PathBuf::from(local_app).join("Programs").join("Kameleo"));
    }
    if let Some(pf) = env::var_os("ProgramFiles") {
        v.push(PathBuf::from(pf).join("Kameleo"));
    }
    // Known custom install location; on data drives `D:\` usually grants Authenticated Users Modify,
    // so it is only accepted when its owner is trusted (checked in `pick_legacy_install_dir`).
    v.push(PathBuf::from(r"D:\Program Files\Kameleo"));
    v
}

/// First candidate that contains a Kameleo payload AND is owned by the current user / Administrators /
/// SYSTEM / TrustedInstaller. Always the STRICT owner rule ([`fs_trust::TrustScope::Strict`]): these are
/// fixed, cross-user locations, so neither an ACL-less (FAT/exFAT) volume nor another computer's account
/// is accepted for them.
fn pick_legacy_install_dir(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|p| {
            let has_payload = p.join("Kameleo.Engine.exe").is_file() || p.join("c.db").is_file();
            has_payload && fs_trust::is_trusted_path(p, "legacy Kameleo install dir", fs_trust::TrustScope::Strict)
        })
        .cloned()
}

/// Portable / freshly created data dirs get an owner-only DACL (audit core-misc#6): next to a portable exe on
/// a drive like `D:\` they would otherwise inherit `Authenticated Users: Modify`, exposing plaintext
/// cookies, `.api_token` and proxy credentials to every local account.
fn secure_data_dir(d_dir: &Path, existed_before: bool, exe_dir: Option<&Path>, root: &Path) {
    let portable = !existed_before
        || exe_dir.map(|e| path_is_within(d_dir, e)).unwrap_or(false)
        || path_is_within(d_dir, root);
    if !portable {
        return;
    }
    match fs_trust::harden_private_dir(d_dir) {
        Ok(true) => tracing::info!(
            "Restricted data dir {} to the current user, SYSTEM and Administrators",
            d_dir.display()
        ),
        Ok(false) => {}
        Err(e) => tracing::warn!(
            "Could not restrict the ACL of data dir {} to the current user: {e}",
            d_dir.display()
        ),
    }
}

impl EngineConfig {
    pub fn discover(
        base_dir: Option<PathBuf>,
        data_dir: Option<PathBuf>,
        host: Option<String>,
        port: Option<u16>,
    ) -> Self {
        Self::discover_with_env(base_dir, data_dir, host, port, DiscoverEnv::from_process())
    }

    /// [`Self::discover`] for a host app that picks the data dir itself (the desktop app: the portable
    /// `exe_dir/data` or `%APPDATA%\KameleoLocalRust\data`). Unlike a user's `--data-dir`, such a dir only gets
    /// the portable owner-check exceptions when it is the portable layout next to the exe.
    pub fn discover_with_app_data_dir(data_dir: PathBuf, host: Option<String>, port: Option<u16>) -> Self {
        let denv = DiscoverEnv { data_dir_chosen_by_app: true, ..DiscoverEnv::from_process() };
        Self::discover_with_env(None, Some(data_dir), host, port, denv)
    }

    fn discover_with_env(
        base_dir: Option<PathBuf>,
        data_dir: Option<PathBuf>,
        host: Option<String>,
        port: Option<u16>,
        denv: DiscoverEnv,
    ) -> Self {
        let exe_dir = denv.exe_dir.clone();
        let explicit_base = base_dir.is_some();
        let explicit_data = data_dir.is_some() && !denv.data_dir_chosen_by_app;
        let root = base_dir
            .or_else(|| exe_dir.clone())
            .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

        let raw_d_dir = data_dir.unwrap_or_else(|| root.join("data"));
        let data_existed = raw_d_dir.exists();
        let _ = fs::create_dir_all(&raw_d_dir);
        let d_dir = to_clean_absolute_path(raw_d_dir);
        secure_data_dir(&d_dir, data_existed, exe_dir.as_deref(), &root);
        let p_dir = d_dir.join("profiles");
        let _ = fs::create_dir_all(&p_dir);

        let embedded = denv.embedded.clone();
        let is_embedded_bundle = embedded.is_some();
        // Single-file AllInOne: the embedded bundle wins over loose `c.db` / `kernels/` next to the exe
        // (typically `Downloads`, where any web page can drop a `c.db`) unless explicitly opted in.
        let allow_exe_dir = !is_embedded_bundle || denv.allow_exe_dir_overrides;
        let allow_root = allow_exe_dir || explicit_base;
        if !allow_exe_dir {
            if let Some(ref ed) = exe_dir {
                for side in [ed.join("c.db"), ed.join("resources").join("c.db"), ed.join("kernels")] {
                    if side.exists() {
                        tracing::warn!(
                            "Ignoring {} next to the AllInOne exe: the embedded bundle takes priority (set {ALLOW_EXE_DIR_OVERRIDES_ENV}=1 to use it)",
                            side.display()
                        );
                    }
                }
            }
        }

        // Where the portable owner-check exceptions apply (U2): the portable layout next to the running exe and
        // the user's explicitly configured base / data dir. Every other candidate below (embedded bundle cache,
        // `%APPDATA%` dirs, legacy kernels dir, legacy install candidates, a cwd fallback) stays strict.
        let mut owner_exception_roots: Vec<PathBuf> = Vec::new();
        if let Some(ref ed) = exe_dir {
            if allow_exe_dir {
                owner_exception_roots.push(ed.join("kernels"));
                owner_exception_roots.push(ed.join("c.db"));
                owner_exception_roots.push(ed.join("resources").join("c.db"));
            }
            if path_is_within(&d_dir, ed) {
                owner_exception_roots.push(d_dir.clone());
            }
        }
        if explicit_base {
            owner_exception_roots.push(root.join("kernels"));
            owner_exception_roots.push(root.join("c.db"));
        }
        if explicit_data {
            owner_exception_roots.push(d_dir.clone());
        }
        let roots = owner_exception_roots.as_slice();

        let ignore_legacy = denv.ignore_legacy;
        let own_appdata = denv.appdata.join("KameleoLocalRust");
        let legacy_k_dir = denv.appdata.join("Kameleo").join("Kernels");
        let legacy_ws = denv.appdata.join("Kameleo").join("Workspace");

        let kameleo_dir = if ignore_legacy {
            None
        } else {
            pick_legacy_install_dir(&denv.legacy_install_candidates)
        };

        // Priority for `kernels_dir`:
        //   (a) Sibling `./kernels` next to exe (green portable folder; AllInOne only with explicit opt-in)
        //   (b) Extracted embedded PE Overlay bundle (`%LOCALAPPDATA%\KameleoLocalRust\embedded\b_*\kernels`)
        //   (c) Persistent `data_dir/kernels`, then own `%APPDATA%\KameleoLocalRust\kernels`
        //   (d) Legacy `%APPDATA%\Kameleo\Kernels` (unless KAMELEO_IGNORE_LEGACY=1)
        let mut kernel_candidates: Vec<PathBuf> = Vec::new();
        if allow_exe_dir {
            if let Some(ref ed) = exe_dir {
                kernel_candidates.push(ed.join("kernels"));
            }
        }
        if allow_root {
            kernel_candidates.push(root.join("kernels"));
        }
        if let Some(kd) = embedded.as_ref().and_then(|b| b.kernels_dir.clone()) {
            kernel_candidates.push(kd);
        }
        kernel_candidates.push(d_dir.join("kernels"));
        kernel_candidates.push(own_appdata.join("kernels"));
        if !ignore_legacy {
            kernel_candidates.push(legacy_k_dir.clone());
        }

        let k_dir = kernel_candidates
            .iter()
            .find(|d| dir_has_chroma_kernel(d, roots))
            .or_else(|| kernel_candidates.iter().find(|d| dir_has_any_kernel(d, roots)))
            .cloned()
            .unwrap_or_else(|| {
                if let Some(ref b) = embedded {
                    // Never fall back to the exe dir in AllInOne mode (it would become a search root).
                    return b.kernels_dir.clone().unwrap_or_else(|| d_dir.join("kernels"));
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
        //   (a) Sibling `./c.db` or `./resources/c.db` (AllInOne only with explicit opt-in)
        //   (b) Extracted embedded bundle `c.db`
        //   (c) Own `%APPDATA%\KameleoLocalRust\c.db`
        //   (d) Legacy official install `c.db` (unless KAMELEO_IGNORE_LEGACY=1)
        // Every candidate must also be owned by a trusted principal.
        let mut cdb_candidates: Vec<PathBuf> = Vec::new();
        if allow_exe_dir {
            if let Some(ref ed) = exe_dir {
                cdb_candidates.push(ed.join("c.db"));
                cdb_candidates.push(ed.join("resources").join("c.db"));
            }
        }
        if allow_root {
            cdb_candidates.push(root.join("c.db"));
        }
        if let Some(ref b) = embedded {
            if let Some(ref c) = b.c_db_path {
                cdb_candidates.push(c.clone());
            }
        }
        cdb_candidates.push(own_appdata.join("c.db"));
        if let Some(ref kd) = kameleo_dir {
            cdb_candidates.push(kd.join("c.db"));
        }
        let c_db_path = cdb_candidates
            .into_iter()
            .find(|p| p.is_file() && fs_trust::is_trusted_path(p, "c.db", trust_scope_in(roots, p)));

        let pick_legacy = |rel: &str| -> Option<PathBuf> {
            kameleo_dir
                .as_ref()
                .map(|d| d.join(rel))
                .filter(|p| p.exists())
        };

        // AllInOne upgrades extract a new `b_<id>` cache; move kernels users installed into older caches to the
        // persistent `data_dir/kernels` and prune caches no running process uses (audit core-misc#9).
        if denv.prune_stale_bundle_caches {
            if let Some(ref b) = embedded {
                crate::bundle::prune_stale_bundle_caches(b, &d_dir.join("kernels"));
            }
        }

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
            embedded_bundle_dir: embedded.map(|b| b.root_dir),
            owner_exception_roots,
            host: host.unwrap_or_else(|| DEFAULT_HOST.to_string()),
            port: port.unwrap_or(DEFAULT_PORT),
        }
    }

    /// Return the writable directory for installing new `.7z` kernels.
    /// NEVER returns official Kameleo's `%APPDATA%\Kameleo\Kernels` (installs must not mutate a third-party
    /// installation) nor the versioned AllInOne bundle cache `b_<id>\kernels` (replaced on every exe upgrade,
    /// audit core-misc#9): both cases use the persistent `data_dir/kernels`, which is always a search root.
    pub fn install_kernels_dir(&self) -> PathBuf {
        let in_bundle_cache = self.is_embedded_bundle
            || self
                .embedded_bundle_dir
                .as_ref()
                .map(|b| path_is_within(&self.kernels_dir, b))
                .unwrap_or(false);
        if in_bundle_cache {
            return self.data_dir.join("kernels");
        }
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

    /// Owner-check scope of `path` (a kernel / `c.db` / search root this config found): `Portable` inside
    /// [`Self::owner_exception_roots`], `Strict` everywhere else.
    pub fn trust_scope_for(&self, path: &Path) -> fs_trust::TrustScope {
        trust_scope_in(&self.owner_exception_roots, path)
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
        // Roots owned by another local account are skipped entirely (audit core-misc#6).
        let trusted_root = |p: &Path| fs_trust::is_trusted_path(p, "kernel search root", self.trust_scope_for(p));
        let local_install = self.data_dir.join("kernels");
        if local_install.exists() && trusted_root(&local_install) {
            push_unique(local_install);
        }
        if !self.kernels_dir.exists() || trusted_root(&self.kernels_dir) {
            push_unique(self.kernels_dir.clone());
        }
        if let Some(ref fb) = self.fallback_kernels_dir {
            if fb.exists() && trusted_root(fb) {
                push_unique(fb.clone());
            }
        }
        roots
    }

    /// Trusted installed kernel dirs for one engine, sorted by real semantic version (newest first).
    fn collect_kernel_dirs(&self, prefix: &str, exe_name: &str) -> Vec<PathBuf> {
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
                    if !kernel_dir_is_trusted(&p, exe_name, self.trust_scope_for(&p)) {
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
        dirs
    }

    /// Resolve the kernel a profile launches with and report whether its pinned `kernelId` was honoured.
    ///
    /// * No pin: newest trusted kernel, `exact_pin_match = true`.
    /// * Pin found (`name == kernelId` or `name` starts with `kernelId-`): that kernel, `exact_pin_match = true`.
    /// * Pin missing: newest kernel of the SAME engine and SAME major as the pin (major parsed from the id),
    ///   else the newest kernel; `exact_pin_match = false` (audit runtime-chromium#3 / core-misc#5 /
    ///   fingerprint#12) so callers can warn and re-align UA / UA-CH to the real kernel.
    pub fn resolve_kernel_exe(
        &self,
        prefix: &str,
        exe_name: &str,
        kernel_id: Option<&str>,
    ) -> Option<KernelResolution> {
        self.resolve_kernel_exe_with_major_hint(prefix, exe_name, kernel_id, None)
    }

    /// Like [`Self::resolve_kernel_exe`]; `major_hint` (e.g. the fingerprint's browser major) is used for the
    /// same-major fallback when the pinned id carries no parsable major or no kernel of that major exists.
    pub fn resolve_kernel_exe_with_major_hint(
        &self,
        prefix: &str,
        exe_name: &str,
        kernel_id: Option<&str>,
        major_hint: Option<u32>,
    ) -> Option<KernelResolution> {
        let dirs = self.collect_kernel_dirs(prefix, exe_name);
        if dirs.is_empty() {
            return None;
        }
        let requested = kernel_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let describe = |d: &PathBuf, exact: bool, requested_major: Option<u32>| -> KernelResolution {
            let exe = d.join("browser").join(exe_name);
            let (major, full_version) = kernel_dir_version(d, &exe);
            KernelResolution {
                kernel_id: d
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_string(),
                path: exe,
                major,
                full_version,
                exact_pin_match: exact,
                requested_kernel_id: requested.clone(),
                requested_major,
            }
        };
        let Some(kid) = requested.as_deref() else {
            return Some(describe(&dirs[0], true, None));
        };
        let pinned_major = kernel_id_major(kid, prefix);
        let pin_prefix = format!("{kid}-");
        if let Some(d) = dirs.iter().find(|d| {
            let name = d.file_name().and_then(|n| n.to_str()).unwrap_or("");
            name == kid || name.starts_with(&pin_prefix)
        }) {
            return Some(describe(d, true, pinned_major.or(major_hint)));
        }
        let dir_major = |d: &PathBuf| kernel_dir_version(d, &d.join("browser").join(exe_name)).0;
        let wanted: Vec<u32> = [pinned_major, major_hint].into_iter().flatten().collect();
        let chosen = wanted
            .iter()
            .find_map(|m| dirs.iter().find(|d| dir_major(d) == *m))
            .unwrap_or(&dirs[0]);
        let res = describe(chosen, false, wanted.first().copied());
        fs_trust::warn_once(&format!("pin:{prefix}{kid}->{}", res.kernel_id), || {
            format!(
                "Pinned kernel '{kid}' is not installed; using '{}' (major {}) instead{}",
                res.kernel_id,
                res.major,
                if wanted.contains(&res.major) {
                    " (same major)"
                } else {
                    " (DIFFERENT major: UA / UA-CH must follow the real kernel)"
                }
            )
        });
        Some(res)
    }

    pub fn resolve_chrome_exe(&self, kernel_id: Option<&str>) -> Option<KernelResolution> {
        self.resolve_kernel_exe("chroma-", "chrome.exe", kernel_id)
    }

    pub fn resolve_firefox_exe(&self, kernel_id: Option<&str>) -> Option<KernelResolution> {
        self.resolve_kernel_exe("junglefox-", "firefox.exe", kernel_id)
    }

    fn find_kernel_exe(&self, prefix: &str, exe_name: &str, kernel_id: Option<&str>) -> Option<PathBuf> {
        self.resolve_kernel_exe(prefix, exe_name, kernel_id)
            .map(|r| r.path)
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

/// Tests for the security / anti-detect audit fixes owned by this file (fingerprint#17, core-misc#5/#6/#7/#9/#10,
/// runtime-chromium#3, fingerprint#12).
#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    fn tmp_root(tag: &str) -> PathBuf {
        let t = std::env::temp_dir().join(format!("km_cfg_{tag}_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&t).unwrap();
        t
    }

    fn make_chroma(root: &Path, name: &str, version: &str) -> PathBuf {
        let b = root.join(name).join("browser");
        fs::create_dir_all(&b).unwrap();
        fs::write(b.join("chrome.exe"), b"MZ").unwrap();
        fs::write(b.join(format!("{version}.manifest")), b"<assembly/>").unwrap();
        root.join(name)
    }

    fn hermetic_env(tmp: &Path) -> DiscoverEnv {
        DiscoverEnv {
            exe_dir: Some(tmp.join("exe")),
            embedded: None,
            ignore_legacy: true,
            allow_exe_dir_overrides: false,
            appdata: tmp.join("appdata"),
            legacy_install_candidates: Vec::new(),
            prune_stale_bundle_caches: false,
            data_dir_chosen_by_app: false,
        }
    }

    /// Run `icacls` (Windows) and report whether it succeeded; tests that need it skip otherwise.
    #[cfg(windows)]
    fn icacls(path: &Path, args: &[&str]) -> bool {
        std::process::Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[test]
    fn popup_blocking_is_not_disabled_by_default() {
        assert!(
            !DEFAULT_CHROME_FLAGS.iter().any(|f| f.contains("popup")),
            "real Chrome blocks gesture-less window.open; --disable-popup-blocking must not be a default flag"
        );
    }

    #[test]
    fn missing_pinned_kernel_prefers_same_major_and_reports_mismatch() {
        let tmp = tmp_root("resolve");
        let kdir = tmp.join("kernels");
        make_chroma(&kdir, "chroma-156-win-x64-2026_09_01T00_00", "156.0.8078.20");
        make_chroma(&kdir, "chroma-156-win-x64-2026_10_01T00_00", "156.0.8078.36");
        make_chroma(&kdir, "chroma-158-win-x64-2026_11_20T12_31", "158.0.8127.37");
        let mut cfg = EngineConfig::discover_with_env(
            Some(tmp.clone()),
            Some(tmp.join("data")),
            None,
            None,
            hermetic_env(&tmp),
        );
        cfg.kernels_dir = kdir.clone();
        cfg.fallback_kernels_dir = None;

        // No pin: newest kernel, counts as an exact (auto-latest) match.
        let auto = cfg.resolve_chrome_exe(None).unwrap();
        assert_eq!(auto.kernel_id, "chroma-158-win-x64-2026_11_20T12_31");
        assert_eq!(auto.major, 158);
        assert_eq!(auto.full_version.as_deref(), Some("158.0.8127.37"));
        assert!(auto.exact_pin_match);
        assert_eq!(auto.requested_kernel_id, None);

        // Exact pin and prefix pin still win.
        let exact = cfg.resolve_chrome_exe(Some("chroma-158-win-x64-2026_11_20T12_31")).unwrap();
        assert!(exact.exact_pin_match);
        assert_eq!(exact.major, 158);
        let pref = cfg.resolve_chrome_exe(Some(" chroma-156 ")).unwrap();
        assert!(pref.exact_pin_match);
        assert_eq!(pref.kernel_id, "chroma-156-win-x64-2026_10_01T00_00");

        // Pinned build missing (imported profile / deleted kernel): same major (newest 156 build), NOT 158.
        let missing = cfg
            .resolve_chrome_exe(Some("chroma-156-win-x64-2026_10_21T09_40"))
            .unwrap();
        assert!(!missing.exact_pin_match);
        assert_eq!(missing.major, 156);
        assert_eq!(missing.kernel_id, "chroma-156-win-x64-2026_10_01T00_00");
        assert_eq!(missing.requested_major, Some(156));
        assert_eq!(
            missing.requested_kernel_id.as_deref(),
            Some("chroma-156-win-x64-2026_10_21T09_40")
        );
        // The legacy API follows the same preference.
        assert!(cfg
            .find_chrome_exe(Some("chroma-156-win-x64-2026_10_21T09_40"))
            .unwrap()
            .to_string_lossy()
            .contains("chroma-156-win-x64-2026_10_01T00_00"));

        // No installed kernel of the pinned major: newest, flagged as a mismatch.
        let other = cfg.resolve_chrome_exe(Some("chroma-157-win-x64-x")).unwrap();
        assert!(!other.exact_pin_match);
        assert_eq!(other.major, 158);
        assert_eq!(other.requested_major, Some(157));

        // An id without a parsable major uses the caller's hint (e.g. the fingerprint's major).
        let hinted = cfg
            .resolve_kernel_exe_with_major_hint("chroma-", "chrome.exe", Some("my-custom-kernel"), Some(156))
            .unwrap();
        assert!(!hinted.exact_pin_match);
        assert_eq!(hinted.major, 156);

        // A Junglefox id handed to Chroma resolution never matches and never borrows its major.
        assert_eq!(kernel_id_major("junglefox-156-x", "chroma-"), None);
        assert_eq!(kernel_id_major("chroma-156-win", "chroma-"), Some(156));
        assert_eq!(kernel_id_major("156-custom", "chroma-"), Some(156));
        assert_eq!(kernel_id_major("chroma-x", "chroma-"), None);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn embedded_bundle_beats_exe_dir_cdb_and_kernels_unless_opted_in() {
        let tmp = tmp_root("bundle_prio");
        let exe_dir = tmp.join("exe");
        fs::create_dir_all(&exe_dir).unwrap();
        // "Downloads"-style planted sidecars next to the AllInOne exe
        fs::write(exe_dir.join("c.db"), b"PLANTED").unwrap();
        make_chroma(&exe_dir.join("kernels"), "chroma-999-planted", "999.0.0.0");
        // Extracted bundle
        let broot = tmp.join("cache").join("b_0123456789abcdef");
        fs::create_dir_all(&broot).unwrap();
        fs::write(broot.join("c.db"), b"BUNDLED").unwrap();
        make_chroma(&broot.join("kernels"), "chroma-158-win-x64-bundled", "158.0.8127.37");
        let bundle = ExtractedBundle {
            root_dir: broot.clone(),
            c_db_path: Some(broot.join("c.db")),
            kernels_dir: Some(broot.join("kernels")),
            extracted_now: false,
        };
        let mut denv = hermetic_env(&tmp);
        denv.embedded = Some(bundle);

        let cfg = EngineConfig::discover_with_env(None, Some(tmp.join("data")), None, None, denv.clone());
        assert!(cfg.is_embedded_bundle);
        assert_eq!(cfg.c_db_path.as_deref(), Some(broot.join("c.db").as_path()));
        assert_eq!(cfg.kernels_dir, broot.join("kernels"));
        let chrome = cfg.find_chrome_exe(None).unwrap();
        assert!(chrome.to_string_lossy().contains("chroma-158-win-x64-bundled"), "{}", chrome.display());
        assert!(cfg
            .kernel_search_roots()
            .iter()
            .all(|r| !r.starts_with(&exe_dir)));
        // core-misc#9: installs go to the persistent data dir, never into the versioned bundle cache.
        assert_eq!(cfg.install_kernels_dir(), cfg.data_dir.join("kernels"));
        assert_eq!(cfg.embedded_bundle_dir.as_deref(), Some(broot.as_path()));

        // Explicit opt-in restores the old "sidecar wins" behaviour.
        denv.allow_exe_dir_overrides = true;
        let opted = EngineConfig::discover_with_env(None, Some(tmp.join("data")), None, None, denv);
        assert_eq!(opted.c_db_path.as_deref(), Some(exe_dir.join("c.db").as_path()));
        assert_eq!(opted.kernels_dir, exe_dir.join("kernels"));
        assert_eq!(opted.install_kernels_dir(), opted.data_dir.join("kernels"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn portable_layout_still_uses_exe_dir_cdb_and_kernels() {
        let tmp = tmp_root("portable");
        let exe_dir = tmp.join("exe");
        fs::create_dir_all(&exe_dir).unwrap();
        fs::write(exe_dir.join("c.db"), b"PORTABLE").unwrap();
        make_chroma(&exe_dir.join("kernels"), "chroma-158-win-x64-portable", "158.0.8127.37");
        let cfg = EngineConfig::discover_with_env(None, None, None, None, hermetic_env(&tmp));
        assert!(!cfg.is_embedded_bundle);
        assert_eq!(cfg.c_db_path.as_deref(), Some(exe_dir.join("c.db").as_path()));
        assert_eq!(cfg.kernels_dir, exe_dir.join("kernels"));
        assert_eq!(cfg.install_kernels_dir(), exe_dir.join("kernels"));
        assert!(cfg.data_dir.starts_with(to_clean_absolute_path(exe_dir.clone())));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn legacy_install_dir_uses_fixed_priority_not_mtime() {
        let tmp = tmp_root("legacy");
        let first_empty = tmp.join("a_empty");
        let second = tmp.join("b_with_cdb");
        let third = tmp.join("c_newer");
        fs::create_dir_all(&first_empty).unwrap();
        fs::create_dir_all(&second).unwrap();
        fs::create_dir_all(&third).unwrap();
        fs::write(second.join("c.db"), b"OLD").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(30));
        // Newer mtime used to win; it must not any more.
        fs::write(third.join("Kameleo.Engine.exe"), b"MZ").unwrap();
        fs::write(third.join("c.db"), b"NEW").unwrap();
        let cands = vec![first_empty.clone(), second.clone(), third.clone()];
        assert_eq!(pick_legacy_install_dir(&cands), Some(second.clone()));
        assert_eq!(
            pick_legacy_install_dir(&[third.clone(), second.clone()]),
            Some(third.clone())
        );
        let defaults = default_legacy_install_candidates();
        assert!(defaults
            .iter()
            .any(|p| p == Path::new(r"D:\Program Files\Kameleo")));

        // A candidate owned by another principal is refused (needs SeRestorePrivilege to set a foreign owner).
        #[cfg(windows)]
        {
            if icacls(&second, &["/setowner", "*S-1-5-32-545"]) {
                assert!(!fs_trust::is_trusted_path(&second, "test dir", fs_trust::TrustScope::Strict));
                assert_eq!(pick_legacy_install_dir(&cands), Some(third.clone()));
            }
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(windows)]
    #[test]
    fn owner_trust_classifies_well_known_principals() {
        let user = fs_trust::current_user_sid().expect("current user SID");
        assert!(user.starts_with("S-1-5-"));
        assert!(fs_trust::is_trusted_owner_sid(&user));
        assert!(fs_trust::is_trusted_owner_sid("S-1-5-18"));
        assert!(fs_trust::is_trusted_owner_sid("s-1-5-32-544"));
        assert!(fs_trust::is_trusted_owner_sid(fs_trust::SID_TRUSTED_INSTALLER));
        assert!(!fs_trust::is_trusted_owner_sid("S-1-5-11")); // Authenticated Users
        assert!(!fs_trust::is_trusted_owner_sid("S-1-5-32-545")); // Users
        assert!(!fs_trust::is_trusted_owner_sid("S-1-1-0")); // Everyone

        let tmp = tmp_root("owner");
        assert_eq!(fs_trust::path_owner_trust(&tmp), fs_trust::OwnerTrust::Trusted);
        let sysroot = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| "C:\\Windows".into());
        assert_eq!(
            fs_trust::path_owner_trust(&sysroot.join("System32").join("kernel32.dll")),
            fs_trust::OwnerTrust::Trusted
        );
        assert!(matches!(
            fs_trust::path_owner_trust(&tmp.join("does-not-exist")),
            fs_trust::OwnerTrust::Unknown(_)
        ));
        let _ = fs::remove_dir_all(&tmp);
    }

    const FOREIGN_SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    /// R3 (portable regression): the decision with injected owner kinds. Kept refusing: owners that are
    /// principals of THIS machine and owners that cannot be read on an ACL volume. Accepted with a log line:
    /// ACL-less volumes (FAT/exFAT) and accounts of other computers that do not exist here.
    #[test]
    fn owner_decision_with_injected_owner_kinds() {
        use fs_trust::{classify_owner, OwnerKind, SidOrigin};
        let ntfs = || Some((true, "NTFS".to_string(), "D:\\".to_string()));
        let fat = |fs: &str| Some((false, fs.to_string(), "E:\\".to_string()));
        let origin = |sid: &str| match sid {
            "S-1-5-18" => SidOrigin::Trusted,
            FOREIGN_SID => SidOrigin::ForeignUnresolvable,
            _ => SidOrigin::ThisMachine,
        };
        // Trusted owners never even ask for the volume.
        let asked = std::cell::Cell::new(false);
        let k = classify_owner(Ok(Some("S-1-5-18".into())), || { asked.set(true); ntfs() }, origin);
        assert_eq!(k, OwnerKind::Trusted);
        assert!(!asked.get());

        // FAT32 / exFAT: no owner (or an unreadable one, or whatever the driver reports) -> accepted.
        for (owner, fs) in [
            (Err("GetNamedSecurityInfoW error 1".to_string()), "FAT32"),
            (Ok(None), "exFAT"),
            (Ok(Some("S-1-1-0".to_string())), "FAT"),
            (Ok(Some("S-1-5-32-545".to_string())), "exFAT"),
        ] {
            let k = classify_owner(owner.clone(), || fat(fs), origin);
            assert_eq!(k, OwnerKind::NoAclVolume { fs: fs.into(), root: "E:\\".into() }, "{owner:?}");
            assert!(k.is_accepted_in(fs_trust::TrustScope::Portable));
        }
        // Another computer's account on NTFS -> accepted.
        let k = classify_owner(Ok(Some(FOREIGN_SID.into())), ntfs, origin);
        assert_eq!(k, OwnerKind::ForeignAccount(FOREIGN_SID.into()));
        assert!(k.is_accepted_in(fs_trust::TrustScope::Portable));
        // Principals of this machine on NTFS -> refused (the original finding).
        for sid in ["S-1-5-32-545", "S-1-5-11", "S-1-1-0", "S-1-5-21-9-9-9-1002"] {
            let k = classify_owner(Ok(Some(sid.into())), ntfs, origin);
            assert_eq!(k, OwnerKind::LocalPrincipal(sid.into()));
            assert!(!k.is_accepted_in(fs_trust::TrustScope::Portable), "{sid}");
        }
        // Unreadable owner on an ACL volume, or a volume that cannot be identified -> refused (fail closed).
        for (owner, vol) in [
            (Ok(None), ntfs()),
            (Err("GetNamedSecurityInfoW error 5".to_string()), ntfs()),
            (Err("GetNamedSecurityInfoW error 2".to_string()), None),
        ] {
            let k = classify_owner(owner.clone(), || vol.clone(), origin);
            assert!(matches!(k, OwnerKind::Unknown(_)), "{owner:?} {vol:?} -> {k:?}");
            assert!(!k.is_accepted_in(fs_trust::TrustScope::Portable));
        }
    }

    /// The exceptions never apply to data reached through a symlink / junction that a principal of this
    /// machine owns (another local account linking its own FAT / foreign-NTFS media into the portable folder).
    #[test]
    fn link_rule_with_injected_link_owners() {
        use fs_trust::{apply_link_rule, OwnerKind, SidOrigin};
        let origin = |sid: &str| match sid {
            "S-1-5-32-544" => SidOrigin::Trusted,
            FOREIGN_SID => SidOrigin::ForeignUnresolvable,
            _ => SidOrigin::ThisMachine,
        };
        let foreign = OwnerKind::ForeignAccount(FOREIGN_SID.into());
        let fat = OwnerKind::NoAclVolume { fs: "exFAT".into(), root: "E:\\".into() };
        let link = |owner: Result<Option<String>, String>| vec![("D:\\p\\kernels\\k".to_string(), owner)];
        for kind in [foreign.clone(), fat.clone()] {
            assert_eq!(apply_link_rule(kind.clone(), &[], origin), kind);
            assert_eq!(apply_link_rule(kind.clone(), &link(Ok(Some("S-1-5-32-544".into()))), origin), kind);
            assert_eq!(apply_link_rule(kind.clone(), &link(Ok(Some(FOREIGN_SID.into()))), origin), kind);
            for bad in [Ok(Some("S-1-5-21-9-9-9-1002".to_string())), Ok(Some("S-1-5-32-545".into())), Ok(None), Err("x".into())] {
                let k = apply_link_rule(kind.clone(), &link(bad.clone()), origin);
                assert!(matches!(k, OwnerKind::UntrustedLink { .. }), "{bad:?} -> {k:?}");
                assert!(!k.is_accepted_in(fs_trust::TrustScope::Portable));
            }
        }
        // Only the exceptions are affected.
        let local = OwnerKind::LocalPrincipal("S-1-5-32-545".into());
        assert_eq!(apply_link_rule(OwnerKind::Trusted, &link(Ok(None)), origin), OwnerKind::Trusted);
        assert_eq!(apply_link_rule(local.clone(), &link(Ok(None)), origin), local);
    }

    /// End to end with a real junction: foreign-owned media linked in by a trusted principal is accepted; the
    /// same junction owned by a principal of this machine (BUILTIN\Users) is refused.
    #[cfg(windows)]
    #[test]
    fn foreign_kernel_behind_a_local_users_junction_is_refused() {
        let tmp = tmp_root("foreignlink");
        let media = tmp.join("media");
        let target = make_chroma(&media, "chroma-158-win-x64-usb", "158.0.8127.37");
        let exe = target.join("browser").join("chrome.exe");
        for p in [&target, &target.join("browser"), &exe] {
            if let Err(e) = fs_trust::win::set_owner_with_restore_privilege(p, FOREIGN_SID) {
                eprintln!("skipping: cannot assign a foreign owner on this machine ({e})");
                let _ = fs::remove_dir_all(&tmp);
                return;
            }
        }
        let kdir = tmp.join("kernels");
        fs::create_dir_all(&kdir).unwrap();
        let link = kdir.join("chroma-158-win-x64-usb");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !made {
            eprintln!("skipping: mklink /J unavailable");
            let _ = fs::remove_dir_all(&tmp);
            return;
        }
        assert_eq!(fs_trust::links_in_path(&link.join("browser").join("chrome.exe")), vec![link.clone()]);
        let mut cfg = EngineConfig::discover_with_env(
            Some(tmp.clone()),
            Some(tmp.join("data")),
            None,
            None,
            hermetic_env(&tmp),
        );
        cfg.kernels_dir = kdir.clone();
        cfg.fallback_kernels_dir = None;
        // Junction created by us (trusted owner): the foreign kernel behind it is accepted.
        assert!(kernel_dir_is_trusted(&link, "chrome.exe", cfg.trust_scope_for(&link)));
        assert_eq!(cfg.resolve_chrome_exe(None).map(|r| r.kernel_id), Some("chroma-158-win-x64-usb".into()));
        // The junction itself handed to BUILTIN\Users (icacls /L acts on the link, not on its target).
        if icacls(&link, &["/setowner", "*S-1-5-32-545", "/L"]) {
            assert_eq!(fs_trust::win::link_owner_sid(&link).unwrap().as_deref(), Some("S-1-5-32-545"));
            assert_eq!(fs_trust::owner_sid(&target).unwrap().as_deref(), Some(FOREIGN_SID), "target untouched");
            assert!(matches!(
                fs_trust::path_owner_kind(&link.join("browser").join("chrome.exe")),
                fs_trust::OwnerKind::UntrustedLink { .. }
            ));
            assert!(!kernel_dir_is_trusted(&link, "chrome.exe", cfg.trust_scope_for(&link)));
            assert!(cfg.resolve_chrome_exe(None).is_none());
        } else {
            eprintln!("skipping the link-owner half: icacls /L unavailable");
        }
        let _ = fs::remove_dir(&link);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sid_classification_with_injected_lookups() {
        use fs_trust::{account_sid_domain, classify_sid, SidLookup, SidOrigin};
        let machine = Some("S-1-5-21-100-200-300");
        assert_eq!(account_sid_domain("S-1-5-21-100-200-300-1001"), Some(Some("S-1-5-21-100-200-300".into())));
        assert_eq!(account_sid_domain("s-1-5-21-100-200-300-500"), Some(Some("S-1-5-21-100-200-300".into())));
        assert_eq!(account_sid_domain("S-1-12-1-1-2-3-4"), Some(None));
        for not_account in ["S-1-5-32-545", "S-1-5-11", "S-1-1-0", "S-1-5-18", "S-1-5-21-1-2-3", "S-1-5-21-1-2-x-4", "", "garbage"] {
            assert_eq!(account_sid_domain(not_account), None, "{not_account}");
            // Builtin / well-known / malformed: always this machine, the lookups are never consulted.
            let v = classify_sid(not_account, false, machine, || panic!("profile"), || panic!("lookup"));
            assert_eq!(v, SidOrigin::ThisMachine, "{not_account}");
        }
        assert_eq!(classify_sid("S-1-5-18", true, machine, || false, || SidLookup::NoneMapped), SidOrigin::Trusted);
        // A (possibly deleted) local account of this machine stays refused even if it no longer resolves.
        let v = classify_sid("S-1-5-21-100-200-300-1005", false, machine, || false, || SidLookup::NoneMapped);
        assert_eq!(v, SidOrigin::ThisMachine);
        // Other domain: a profile here, a successful or failed lookup -> this machine (fail closed) ...
        let other = "S-1-5-21-7-8-9-1001";
        assert_eq!(classify_sid(other, false, machine, || true, || SidLookup::NoneMapped), SidOrigin::ThisMachine);
        assert_eq!(classify_sid(other, false, machine, || false, || SidLookup::Resolved), SidOrigin::ThisMachine);
        assert_eq!(classify_sid(other, false, machine, || false, || SidLookup::Failed), SidOrigin::ThisMachine);
        // ... only "no such account here" makes it foreign (also without a known machine domain, and for Entra ID).
        assert_eq!(classify_sid(other, false, machine, || false, || SidLookup::NoneMapped), SidOrigin::ForeignUnresolvable);
        assert_eq!(classify_sid(other, false, None, || false, || SidLookup::NoneMapped), SidOrigin::ForeignUnresolvable);
        assert_eq!(
            classify_sid("S-1-12-1-11-22-33-44", false, machine, || false, || SidLookup::NoneMapped),
            SidOrigin::ForeignUnresolvable
        );
    }

    /// The real Windows facts behind the decision on this machine.
    #[cfg(windows)]
    #[test]
    fn owner_kind_uses_real_machine_facts() {
        use fs_trust::{path_owner_kind, win, OwnerKind, SidOrigin};
        let tmp = tmp_root("ownerkind");
        assert_eq!(path_owner_kind(&tmp), OwnerKind::Trusted);
        let (acl, fs_name, root) = win::volume_acl_support(&tmp).expect("volume info of the temp dir");
        assert!(!root.is_empty());
        if fs_name.eq_ignore_ascii_case("NTFS") || fs_name.eq_ignore_ascii_case("ReFS") {
            assert!(acl, "{fs_name} has persistent ACLs");
        }
        assert!(matches!(path_owner_kind(&tmp.join("does-not-exist")), OwnerKind::Unknown(_)));
        let user = fs_trust::current_user_sid().unwrap();
        assert_eq!(win::sid_origin(&user), SidOrigin::Trusted);
        assert_eq!(win::sid_origin("S-1-5-32-545"), SidOrigin::ThisMachine);
        assert_eq!(win::sid_origin("S-1-5-11"), SidOrigin::ThisMachine);
        assert_eq!(win::lookup_sid("S-1-5-32-545"), fs_trust::SidLookup::Resolved);
        assert_eq!(win::lookup_sid(FOREIGN_SID), fs_trust::SidLookup::NoneMapped);
        assert!(!win::has_local_profile(FOREIGN_SID));
        assert!(!win::has_local_profile("S-1-5-21-1\\..\\x"), "never composes odd registry paths");
        assert_eq!(win::sid_origin(FOREIGN_SID), SidOrigin::ForeignUnresolvable);
        let machine = win::machine_domain_sid().expect("this computer's account domain SID");
        assert!(machine.starts_with("S-1-5-21-"), "{machine}");
        // A local account of this machine that does not exist (any more) is still this machine's.
        assert_eq!(win::sid_origin(&format!("{machine}-4242")), SidOrigin::ThisMachine);
        let _ = fs::remove_dir_all(&tmp);
    }

    /// End to end: a portable kernel copied from another PC (owner = an account of another computer) is
    /// listed again, while a kernel owned by a local principal stays refused.
    #[cfg(windows)]
    #[test]
    fn kernel_owned_by_another_computers_account_is_accepted() {
        let tmp = tmp_root("foreignown");
        let kdir = tmp.join("kernels");
        let foreign = make_chroma(&kdir, "chroma-158-win-x64-copied", "158.0.8127.37");
        let mut cfg = EngineConfig::discover_with_env(
            Some(tmp.clone()),
            Some(tmp.join("data")),
            None,
            None,
            hermetic_env(&tmp),
        );
        cfg.kernels_dir = kdir.clone();
        cfg.fallback_kernels_dir = None;
        let exe = foreign.join("browser").join("chrome.exe");
        for p in [&foreign, &foreign.join("browser"), &exe] {
            if let Err(e) = fs_trust::win::set_owner_with_restore_privilege(p, FOREIGN_SID) {
                eprintln!("skipping: cannot assign a foreign owner on this machine ({e})");
                let _ = fs::remove_dir_all(&tmp);
                return;
            }
        }
        assert_eq!(fs_trust::owner_sid(&exe).unwrap().as_deref(), Some(FOREIGN_SID));
        assert_eq!(fs_trust::path_owner_kind(&exe), fs_trust::OwnerKind::ForeignAccount(FOREIGN_SID.into()));
        assert!(kernel_dir_is_trusted(&foreign, "chrome.exe", cfg.trust_scope_for(&foreign)));
        let listed = crate::kernel_mgr::list_installed_kernels_fast(&cfg, false);
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(cfg.resolve_chrome_exe(None).unwrap().kernel_id, "chroma-158-win-x64-copied");
        // The same kernel owned by a principal of this machine is refused again.
        if icacls(&exe, &["/setowner", "*S-1-5-32-545"]) {
            assert!(!kernel_dir_is_trusted(&foreign, "chrome.exe", cfg.trust_scope_for(&foreign)));
            assert!(cfg.resolve_chrome_exe(None).is_none());
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(windows)]
    #[test]
    fn planted_kernel_owned_by_other_account_is_refused() {
        let tmp = tmp_root("planted");
        let kdir = tmp.join("kernels");
        make_chroma(&kdir, "chroma-158-win-x64-legit", "158.0.8127.37");
        let planted = make_chroma(&kdir, "chroma-999-planted", "999.0.0.0");
        let mut cfg = EngineConfig::discover_with_env(
            Some(tmp.clone()),
            Some(tmp.join("data")),
            None,
            None,
            hermetic_env(&tmp),
        );
        cfg.kernels_dir = kdir.clone();
        cfg.fallback_kernels_dir = None;
        assert!(kernel_dir_is_trusted(&planted, "chrome.exe", cfg.trust_scope_for(&planted)));
        // Simulate another standard user creating the directory (owner = BUILTIN\Users)
        if !icacls(&planted, &["/setowner", "*S-1-5-32-545"]) {
            eprintln!("skipping: cannot assign a foreign owner on this machine");
            let _ = fs::remove_dir_all(&tmp);
            return;
        }
        assert!(!kernel_dir_is_trusted(&planted, "chrome.exe", cfg.trust_scope_for(&planted)));
        let chosen = cfg.resolve_chrome_exe(None).unwrap();
        assert_eq!(chosen.kernel_id, "chroma-158-win-x64-legit");
        let listed = crate::kernel_mgr::list_installed_kernels_fast(&cfg, false);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "chroma-158-win-x64-legit");
        assert!(cfg.resolve_chrome_exe(Some("chroma-999-planted")).map(|r| !r.exact_pin_match).unwrap());

        // A planted executable inside an otherwise legit dir is refused too.
        let legit_exe = kdir.join("chroma-158-win-x64-legit").join("browser").join("chrome.exe");
        if icacls(&legit_exe, &["/setowner", "*S-1-5-11"]) {
            assert!(cfg.resolve_chrome_exe(None).is_none());
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(windows)]
    #[test]
    fn portable_data_dir_gets_owner_only_dacl() {
        let tmp = tmp_root("dacl");
        let exe_dir = tmp.join("exe");
        fs::create_dir_all(&exe_dir).unwrap();
        // Emulate a drive root granting everyone access through inheritance (like D:\ -> Authenticated Users).
        if !icacls(&exe_dir, &["/grant", "*S-1-1-0:(OI)(CI)(M)"]) {
            eprintln!("skipping: icacls unavailable");
            return;
        }
        assert!(!fs_trust::dir_is_private(&exe_dir).unwrap());
        let cfg = EngineConfig::discover_with_env(None, None, None, None, hermetic_env(&tmp));
        assert!(cfg.data_dir.ends_with("data"));
        assert!(fs_trust::dir_is_private(&cfg.data_dir).unwrap(), "portable data dir must be private");
        // Files created later inherit the private ACL.
        let f = cfg.data_dir.join(".api_token");
        fs::write(&f, b"secret").unwrap();
        assert!(fs_trust::dir_is_private(&f).unwrap());
        // Idempotent: already private -> no change.
        assert!(!fs_trust::harden_private_dir(&cfg.data_dir).unwrap());

        // An existing portable data dir that leaks is fixed on the next start, including its children.
        let leaky = exe_dir.join("data2");
        fs::create_dir_all(leaky.join("profiles")).unwrap();
        fs::write(leaky.join("profiles").join("Cookies"), b"x").unwrap();
        assert!(!fs_trust::dir_is_private(&leaky.join("profiles").join("Cookies")).unwrap());
        assert!(fs_trust::harden_private_dir(&leaky).unwrap());
        assert!(fs_trust::dir_is_private(&leaky.join("profiles").join("Cookies")).unwrap());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn path_is_within_is_case_insensitive_and_component_aware() {
        let tmp = tmp_root("within");
        let a = tmp.join("Exe");
        fs::create_dir_all(a.join("data")).unwrap();
        fs::create_dir_all(tmp.join("Exe2")).unwrap();
        assert!(path_is_within(&a.join("data"), &a));
        assert!(path_is_within(&a, &a));
        let upper = PathBuf::from(a.to_string_lossy().to_ascii_uppercase());
        assert!(path_is_within(&a.join("data"), &upper));
        assert!(!path_is_within(&tmp.join("Exe2"), &a));
        let _ = fs::remove_dir_all(&tmp);
    }

    /// Clears [`fs_trust::OWNER_KIND_OVERRIDE`] even when an assertion fails.
    struct OwnerOverride;
    impl OwnerOverride {
        fn set(kind: fs_trust::OwnerKind) -> Self {
            fs_trust::OWNER_KIND_OVERRIDE.with(|o| *o.borrow_mut() = Some(Box::new(move |_: &Path| kind.clone())));
            OwnerOverride
        }
    }
    impl Drop for OwnerOverride {
        fn drop(&mut self) {
            fs_trust::OWNER_KIND_OVERRIDE.with(|o| *o.borrow_mut() = None);
        }
    }

    fn kernel_ids(cfg: &EngineConfig) -> Vec<String> {
        let mut ids: Vec<String> =
            crate::kernel_mgr::list_installed_kernels_fast(cfg, false).into_iter().map(|k| k.id).collect();
        ids.sort();
        ids
    }

    /// U2: the pure decision. The two portable exceptions are accepted only in the portable scope; the
    /// strict scope accepts trusted owners only; refusals stay refusals everywhere.
    #[test]
    fn owner_exceptions_need_the_portable_scope() {
        use fs_trust::{OwnerKind, TrustScope};
        let fat = OwnerKind::NoAclVolume { fs: "exFAT".into(), root: "D:\\".into() };
        let foreign = OwnerKind::ForeignAccount(FOREIGN_SID.into());
        for k in [&fat, &foreign] {
            assert!(k.is_accepted_in(TrustScope::Portable), "{k:?}");
            assert!(!k.is_accepted_in(TrustScope::Strict), "{k:?}");
        }
        assert!(OwnerKind::Trusted.is_accepted_in(TrustScope::Strict));
        assert!(OwnerKind::Trusted.is_accepted_in(TrustScope::Portable));
        for k in [
            OwnerKind::LocalPrincipal("S-1-5-32-545".into()),
            OwnerKind::Unknown("x".into()),
            OwnerKind::UntrustedLink { link: "l".into(), owner: "S-1-5-11".into() },
        ] {
            assert!(!k.is_accepted_in(TrustScope::Portable) && !k.is_accepted_in(TrustScope::Strict), "{k:?}");
        }
        // Containment is lexical (a link inside a portable root stays inside; the link rule vets it),
        // case-insensitive and component-aware.
        let roots = vec![PathBuf::from(r"E:\Portable\kernels"), PathBuf::from(r"E:\Portable\c.db")];
        for (p, want) in [
            (r"E:\Portable\kernels", TrustScope::Portable),
            (r"e:\portable\KERNELS\chroma-158\browser\chrome.exe", TrustScope::Portable),
            (r"E:\Portable\c.db", TrustScope::Portable),
            (r"E:\Portable\kernels2\x", TrustScope::Strict),
            (r"E:\Portable\kernels\..\evil\c.db", TrustScope::Strict),
            (r"E:\Portable\other.db", TrustScope::Strict),
            (r"D:\Program Files\Kameleo\c.db", TrustScope::Strict),
        ] {
            assert_eq!(trust_scope_in(&roots, Path::new(p)), want, "{p}");
        }
        assert_eq!(trust_scope_in(&[], Path::new(r"E:\Portable\kernels")), TrustScope::Strict);
    }

    /// U2, per caller kind, end to end through discovery, kernel listing and the legacy install pick, with
    /// every path reporting an exFAT volume (no owner) or an owner from another computer:
    /// * accepted: exe-dir `kernels/` and `c.db`, kernels in the exe-dir `data/`, an explicit base dir's
    ///   `kernels/` / `c.db`, an explicitly configured data dir's `kernels/`;
    /// * refused (strict owner rule): the legacy install candidate (like `D:\Program Files\Kameleo`), the own
    ///   `%APPDATA%` `c.db` / `kernels/`, the legacy `%APPDATA%\Kameleo\Kernels`, a data dir the app chose
    ///   itself outside the exe dir.
    #[test]
    fn owner_exceptions_apply_per_caller_kind() {
        use fs_trust::{OwnerKind, TrustScope};
        for exception in [
            OwnerKind::NoAclVolume { fs: "exFAT".into(), root: "D:\\".into() },
            OwnerKind::ForeignAccount(FOREIGN_SID.into()),
        ] {
            let tmp = tmp_root("u2caller");
            let exe = tmp.join("exe");
            let legacy_install = tmp.join("Program Files").join("Kameleo");
            fs::create_dir_all(&legacy_install).unwrap();
            fs::write(legacy_install.join("c.db"), b"LEGACY").unwrap();
            fs::write(legacy_install.join("Kameleo.Engine.exe"), b"MZ").unwrap();
            let appdata = tmp.join("appdata");
            let own = appdata.join("KameleoLocalRust");
            make_chroma(&own.join("kernels"), "chroma-157-win-x64-own", "157.0.0.1");
            fs::write(own.join("c.db"), b"OWN").unwrap();
            make_chroma(&appdata.join("Kameleo").join("Kernels"), "chroma-156-win-x64-legacy", "156.0.0.1");
            let denv = DiscoverEnv {
                ignore_legacy: false,
                legacy_install_candidates: vec![legacy_install.clone()],
                ..hermetic_env(&tmp)
            };
            let _override = OwnerOverride::set(exception.clone());
            let what = format!("{exception:?}");

            // Auto-discovered locations only: nothing is accepted.
            let cfg = EngineConfig::discover_with_env(None, None, None, None, denv.clone());
            assert_eq!(pick_legacy_install_dir(&[legacy_install.clone()]), None, "{what}");
            assert_eq!(cfg.kameleo_install_dir, None, "{what}: legacy install candidate");
            assert_eq!(cfg.c_db_path, None, "{what}: %APPDATA% / legacy c.db");
            assert!(kernel_ids(&cfg).is_empty(), "{what}: {:?}", kernel_ids(&cfg));
            assert!(cfg.resolve_chrome_exe(None).is_none(), "{what}");
            let legacy_kernels = appdata.join("Kameleo").join("Kernels");
            for strict in [&legacy_install, &own.join("c.db"), &own.join("kernels"), &legacy_kernels] {
                assert_eq!(cfg.trust_scope_for(strict), TrustScope::Strict, "{}", strict.display());
            }

            // Portable layout next to the exe: exe-dir kernels/ and c.db, kernels in the exe-dir data/.
            make_chroma(&exe.join("kernels"), "chroma-158-win-x64-portable", "158.0.8127.37");
            fs::write(exe.join("c.db"), b"PORTABLE").unwrap();
            let cfg = EngineConfig::discover_with_env(None, None, None, None, denv.clone());
            assert_eq!(cfg.c_db_path.as_deref(), Some(exe.join("c.db").as_path()), "{what}");
            assert_eq!(cfg.kernels_dir, exe.join("kernels"), "{what}");
            make_chroma(&cfg.data_dir.join("kernels"), "chroma-155-win-x64-installed", "155.0.0.1");
            assert_eq!(
                kernel_ids(&cfg),
                vec!["chroma-155-win-x64-installed".to_string(), "chroma-158-win-x64-portable".to_string()],
                "{what}"
            );
            assert_eq!(cfg.kameleo_install_dir, None, "{what}: still strict next to a portable layout");
            assert_eq!(cfg.trust_scope_for(&exe.join("resources").join("c.db")), TrustScope::Portable);
            assert_eq!(cfg.trust_scope_for(&exe.join("other")), TrustScope::Strict, "only the portable layout");
            fs::remove_dir_all(exe.join("kernels")).unwrap();
            fs::remove_file(exe.join("c.db")).unwrap();
            fs::remove_dir_all(exe.join("data")).unwrap();

            // Explicitly configured base dir and data dir.
            let base = tmp.join("base");
            make_chroma(&base.join("kernels"), "chroma-158-win-x64-base", "158.0.8127.37");
            fs::write(base.join("c.db"), b"BASE").unwrap();
            let user_data = tmp.join("userdata");
            let cfg =
                EngineConfig::discover_with_env(Some(base.clone()), Some(user_data.clone()), None, None, denv.clone());
            assert_eq!(cfg.c_db_path.as_deref(), Some(base.join("c.db").as_path()), "{what}");
            assert_eq!(cfg.resolve_chrome_exe(None).map(|r| r.kernel_id), Some("chroma-158-win-x64-base".into()));
            make_chroma(&user_data.join("kernels"), "chroma-154-win-x64-userdata", "154.0.0.1");
            let cfg = EngineConfig::discover_with_env(None, Some(user_data.clone()), None, None, denv.clone());
            assert_eq!(kernel_ids(&cfg), vec!["chroma-154-win-x64-userdata".to_string()], "{what}");
            assert_eq!(cfg.c_db_path, None, "{what}: the explicit data dir does not widen the c.db candidates");

            // A data dir the app picked itself (desktop default under %APPDATA%) is not a user setting...
            let app_choice = DiscoverEnv { data_dir_chosen_by_app: true, ..denv.clone() };
            let app_data = own.join("data");
            make_chroma(&app_data.join("kernels"), "chroma-153-win-x64-appdata", "153.0.0.1");
            let cfg = EngineConfig::discover_with_env(None, Some(app_data.clone()), None, None, app_choice.clone());
            assert!(kernel_ids(&cfg).is_empty(), "{what}: {:?}", kernel_ids(&cfg));
            assert_eq!(cfg.trust_scope_for(&app_data.join("kernels")), TrustScope::Strict);
            // ...while its portable choice (exe_dir/data) is the portable layout.
            let cfg = EngineConfig::discover_with_env(None, Some(exe.join("data")), None, None, app_choice);
            assert_eq!(cfg.trust_scope_for(&cfg.data_dir.join("kernels")), TrustScope::Portable);

            // With trusted owners every location is usable again: only the exceptions were narrowed.
            drop(_override);
            let _trusted = OwnerOverride::set(OwnerKind::Trusted);
            assert_eq!(pick_legacy_install_dir(&[legacy_install.clone()]), Some(legacy_install.clone()));
            let cfg = EngineConfig::discover_with_env(None, None, None, None, denv);
            assert_eq!(cfg.kameleo_install_dir.as_deref(), Some(legacy_install.as_path()));
            assert_eq!(cfg.c_db_path.as_deref(), Some(own.join("c.db").as_path()));
            assert!(cfg.resolve_chrome_exe(None).is_some());
            drop(_trusted);
            let _ = fs::remove_dir_all(&tmp);
        }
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
