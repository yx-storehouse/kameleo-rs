//! SQLite + filesystem profile store, `.kprofile.zip` export/import, and legacy `profile.bin` MessagePack importer.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::config::EngineConfig;
use crate::crypto_ic::{sanitize_canvas_seed, CANVAS_SEED_KEY};
use crate::fingerprint::{generate_fingerprint, infer_webgpu_from_webgl, GenerateFpParams};
use crate::kernel_mgr::detect_active_kernel_version_for_product;
use crate::runtime::{is_safe_proxy_host, is_safe_startup_url, is_valid_proxy_scheme};

// Recoverable recycle bin (impl ProfileStore lives in trash.rs).
#[path = "trash.rs"]
mod trash;
// Non-secret SQLite UI state persistence + server-side secret guard (impl ProfileStore in ui_state.rs).
#[path = "ui_state.rs"]
mod ui_state;
pub use ui_state::*;
// Built-in local script runner SQLite store (impl ProfileStore in scripts_store.rs, v2.4.0).
#[path = "scripts_store.rs"]
mod scripts_store;
pub use scripts_store::*;
// U1: deleting a profile's data never holds the global commit lock.
#[cfg(test)]
#[path = "store_unlocked_removal_tests.rs"]
mod unlocked_removal_tests;
// v2.1.3 F3: server-owned `lastOpenedAt` (column, overlay, stamp, search).
#[cfg(test)]
#[path = "store_last_opened_tests.rs"]
mod last_opened_tests;
pub use trash::{ProfileIdSnapshot, PurgeAllOutcome, PurgeOutcome, TrashEntry, TrashError, TrashReconcileReport, TrashedProfile};

fn now_iso() -> String {
    Utc::now().to_rfc3339()
}

/// Returns true if a path relative to `browser/` belongs to disposable Chromium caches
/// or transient lock files that bloat `.kprofile.zip` exports and duplicates without holding user state.
fn is_disposable_browser_cache_path(rel_to_browser: &Path) -> bool {
    const LOCK_FILES: &[&str] = &[
        "lock",
        "lockfile",
        "singletonlock",
        "singletoncookie",
        "singletonsocket",
        "parent.lock",
        ".parentlock",
    ];
    const CACHE_DIRS: &[&str] = &[
        "cache",
        "cache2",
        "cache_data",
        "code cache",
        "gpucache",
        "grshadercache",
        "shadercache",
        "shader-cache",
        "startupcache",
        "dawngraphitecache",
        "dawnwebgpucache",
        "no_vary_search",
        "cachestorage",
        "crashpad",
        "minidumps",
        "crashes",
        "safebrowsing",
        "thumbnails",
        "datareporting",
        "saved-telemetry-pings",
        "component_crx_cache",
        "media cache",
        "pnacltranslationcache",
        "browsermetrics",
        "scriptcache",
    ];
    if let Some(fname) = rel_to_browser.file_name().and_then(|s| s.to_str()) {
        if LOCK_FILES.contains(&fname.to_ascii_lowercase().as_str()) {
            return true;
        }
    }
    for comp in rel_to_browser.components() {
        let low = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        if CACHE_DIRS.contains(&low.as_str()) {
            return true;
        }
    }
    false
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    if !src.exists() {
        return Ok(());
    }
    fs::create_dir_all(dst)?;
    let mut it = WalkDir::new(src).into_iter();
    while let Some(next) = it.next() {
        // An unreadable entry must not silently end the walk (that used to truncate duplicates).
        let Ok(entry) = next else {
            continue;
        };
        let Ok(rel) = entry.path().strip_prefix(src) else {
            continue;
        };
        if !rel.as_os_str().is_empty() && is_disposable_browser_cache_path(rel) {
            if entry.file_type().is_dir() {
                it.skip_current_dir();
            }
            continue;
        }
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let _ = fs::copy(entry.path(), &target);
        }
    }
    Ok(())
}

/// Maximum size of a `browser/Local State` file accepted from an untrusted import.
const MAX_UNTRUSTED_LOCAL_STATE_BYTES: u64 = 4 * 1024 * 1024;

/// What to do with one entry of an untrusted profile payload: a `.kprofile.zip` entry or a file of a
/// legacy Workspace `browser/` directory. Both importers decide through this single predicate so
/// their sanitization policies can never drift apart (server-lifecycle#0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UntrustedBrowserEntry {
    /// Never imported: outside `browser/`, extensions, preferences, NSS/PKCS#11 state, native
    /// binaries, lock files, disposable caches, quarantined cookie DBs, ...
    Skip,
    /// `browser/Local State`: only its `os_crypt` member is imported.
    LocalState,
    /// Plain browser state that may be copied verbatim.
    Copy,
}

/// Classify `enclosed`, a path relative to the profile directory (first component `browser`).
fn classify_untrusted_browser_entry(enclosed: &Path) -> UntrustedBrowserEntry {
    let mut comps = enclosed.components();
    if comps.next().map(|c| c.as_os_str() == "browser") != Some(true) {
        return UntrustedBrowserEntry::Skip;
    }
    let rel_to_browser: PathBuf = comps.collect();
    if rel_to_browser.as_os_str().is_empty() {
        return UntrustedBrowserEntry::Skip;
    }
    if is_dangerous_browser_zip_path(enclosed) || is_disposable_browser_cache_path(&rel_to_browser) {
        return UntrustedBrowserEntry::Skip;
    }
    let quarantined = enclosed
        .file_name()
        .map(|f| {
            f.to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(crate::cookies::UNTRUSTED_COOKIE_DB_SUFFIX)
        })
        .unwrap_or(false);
    if quarantined {
        return UntrustedBrowserEntry::Skip;
    }
    if is_browser_local_state_path(enclosed) {
        return UntrustedBrowserEntry::LocalState;
    }
    UntrustedBrowserEntry::Copy
}

/// Reduce an untrusted `Local State` to `{"os_crypt": ...}` (same-machine DPAPI cookie key only),
/// dropping `dns_over_https`, `browser.enabled_labs_experiments` and every other setting.
fn sanitize_local_state_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    let ls_val: Value = serde_json::from_slice(raw).ok()?;
    let os_crypt = ls_val.get("os_crypt").filter(|v| v.is_object())?;
    serde_json::to_vec(&json!({ "os_crypt": os_crypt })).ok()
}

/// True for symlinks, junctions and any other reparse point (never followed into for untrusted copies
/// or exports).
fn is_link_or_reparse_point(md: &fs::Metadata) -> bool {
    if md.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if md.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Copy a legacy Workspace `browser/` directory into `<dst_profile_dir>/browser` under exactly the
/// `.kprofile.zip` import policy: symlinks/junctions are neither followed nor copied, an entry with an
/// illegal Windows name rejects the whole profile (as it rejects a whole archive), and every entry
/// goes through [`classify_untrusted_browser_entry`].
fn copy_untrusted_browser_dir(src_browser: &Path, dst_profile_dir: &Path) -> Result<()> {
    fs::create_dir_all(dst_profile_dir.join("browser"))?;
    // A junction / symlink AT the Workspace's `browser/` root would pull in data from anywhere on the
    // machine (e.g. the user's real Chrome profile): only a real directory is ever copied.
    match fs::symlink_metadata(src_browser) {
        Ok(md) if md.is_dir() && !is_link_or_reparse_point(&md) => {}
        _ => {
            tracing::warn!(
                "Skipping legacy profile browser data at {}: not a plain directory (symlink/junction/reparse point)",
                src_browser.display()
            );
            return Ok(());
        }
    }
    let mut it = WalkDir::new(src_browser).follow_links(false).follow_root_links(false).into_iter();
    while let Some(next) = it.next() {
        let entry = match next {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!("Skipping unreadable legacy profile entry: {e}");
                continue;
            }
        };
        let Ok(rel) = entry.path().strip_prefix(src_browser) else {
            continue;
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let rel_str = rel.to_string_lossy();
        if has_illegal_windows_zip_segment(&rel_str) {
            bail!("Blocked illegal Windows filename / ADS / DOS device path in legacy profile: browser/{rel_str}");
        }
        let ft = entry.file_type();
        if ft.is_symlink() || entry.path_is_symlink() {
            continue;
        }
        let enclosed = Path::new("browser").join(rel);
        let action = classify_untrusted_browser_entry(&enclosed);
        if action == UntrustedBrowserEntry::Skip {
            if ft.is_dir() {
                it.skip_current_dir();
            }
            continue;
        }
        let target = dst_profile_dir.join(&enclosed);
        if ft.is_dir() {
            fs::create_dir_all(&target)?;
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        if action == UntrustedBrowserEntry::LocalState {
            let mut raw = Vec::new();
            if let Ok(f) = File::open(entry.path()) {
                let _ = f.take(MAX_UNTRUSTED_LOCAL_STATE_BYTES + 1).read_to_end(&mut raw);
            }
            if raw.len() as u64 <= MAX_UNTRUSTED_LOCAL_STATE_BYTES {
                if let Some(safe) = sanitize_local_state_bytes(&raw) {
                    fs::write(&target, safe)?;
                }
            }
            continue;
        }
        if let Err(e) = fs::copy(entry.path(), &target) {
            tracing::warn!("Skipping unreadable legacy profile file {}: {e}", entry.path().display());
        }
    }
    Ok(())
}

/// Prefix of a not-yet-committed profile directory (`.` can never appear in a profile ID).
const STAGING_DIR_PREFIX: &str = ".staging-";
/// Prefix of a deleted profile directory whose removal is still pending.
const TRASH_DIR_PREFIX: &str = ".trash-";
/// Marker left in a deleted profile's directory that could neither be removed nor renamed.
const PENDING_DELETE_MARKER: &str = ".kameleo-pending-delete";

/// Staging directories currently being populated in this process (never purged).
static INFLIGHT_STAGING_DIRS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
/// Serializes the "check ID free -> move data into place -> insert row" commit of new profiles.
///
/// It is GLOBAL (every create / import / duplicate / restore of any ID takes it), so it is only ever held
/// for fast steps: existence checks, a rename, a row insert. Removing the data of a deleted profile (which
/// can be tens of thousands of files) always runs with it released: the directory is first moved aside to
/// a unique `.trash-*` name under the lock ([`park_pending_delete_dir`]), or, when it cannot be moved, its
/// ID is registered in [`CommitState::removing_in_place`] for the duration of the in-place removal.
static PROFILE_ID_COMMIT_LOCK: Mutex<CommitState> = Mutex::new(CommitState { removing_in_place: Vec::new() });
/// Signalled whenever an ID leaves [`CommitState::removing_in_place`].
static PROFILE_ID_COMMIT_CV: Condvar = Condvar::new();
/// How long a same-ID create / restore waits for an in-place removal of that ID's deleted data.
const IN_PLACE_REMOVAL_WAIT: Duration = Duration::from_secs(120);

/// State guarded by [`PROFILE_ID_COMMIT_LOCK`].
struct CommitState {
    /// IDs whose row-less, pending-delete `profiles/<id>` is being removed IN PLACE with the lock released
    /// (it could not be moved aside: a file in it is open, e.g. by a scanner with delete sharing). While an
    /// ID is listed no create / restore commits that ID (they wait, [`lock_commit_for_id`]) and no other
    /// delete / purge touches that directory, so the removal can never reach a new profile's data.
    removing_in_place: Vec<String>,
}

impl CommitState {
    fn is_removing(&self, pid: &str) -> bool {
        self.removing_in_place.iter().any(|p| p.eq_ignore_ascii_case(pid))
    }
}

type CommitGuard = MutexGuard<'static, CommitState>;

/// Take `PROFILE_ID_COMMIT_LOCK` once no in-place removal of `pid`'s deleted data is running (waiting at most
/// [`IN_PLACE_REMOVAL_WAIT`]; the lock itself is not held while waiting). `None` if it is still running.
fn lock_commit_for_id(pid: &str) -> Option<CommitGuard> {
    lock_commit_for_id_within(pid, IN_PLACE_REMOVAL_WAIT)
}

fn lock_commit_for_id_within(pid: &str, wait: Duration) -> Option<CommitGuard> {
    let guard = lock_ignoring_poison(&PROFILE_ID_COMMIT_LOCK);
    let (guard, _) = PROFILE_ID_COMMIT_CV
        .wait_timeout_while(guard, wait, |s| s.is_removing(pid))
        .unwrap_or_else(|e| e.into_inner());
    (!guard.is_removing(pid)).then_some(guard)
}
/// Serializes legacy Workspace imports (server-lifecycle#5).
static LEGACY_IMPORT_LOCK: Mutex<()> = Mutex::new(());

fn lock_ignoring_poison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Private directory under `profiles/` where a new profile's data is assembled before it is moved
/// into place. Removed on drop unless committed, so a failed duplicate/import never leaves data behind.
struct StagingDir {
    path: PathBuf,
    committed: bool,
}

impl StagingDir {
    fn create(profiles_dir: &Path) -> Result<Self> {
        fs::create_dir_all(profiles_dir)?;
        let path = profiles_dir.join(format!("{STAGING_DIR_PREFIX}{}", Uuid::new_v4().simple()));
        // Register before creating so a concurrent `purge_pending_deletions` never sees it unregistered.
        lock_ignoring_poison(&INFLIGHT_STAGING_DIRS).push(path.clone());
        if let Err(e) = fs::create_dir(&path) {
            lock_ignoring_poison(&INFLIGHT_STAGING_DIRS).retain(|p| p != &path);
            return Err(e.into());
        }
        Ok(Self { path, committed: false })
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_dir_all(&self.path);
        }
        lock_ignoring_poison(&INFLIGHT_STAGING_DIRS).retain(|p| p != &self.path);
    }
}

/// What [`mark_pending_delete`] found / did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MarkOutcome {
    /// There is no directory (nothing to protect).
    NoDir,
    /// The marker was already there.
    AlreadyMarked,
    /// The marker was created (durably) by this call.
    Created,
}

/// Durably mark `dir` as the data of a deleted profile ([`PENDING_DELETE_MARKER`]) so that the recycle bin
/// (restore / startup reconciliation) never adopts it and [`ProfileStore::purge_pending_deletions`] removes it.
/// Only real directories are marked (a junction / symlink is never written through).
fn mark_pending_delete(dir: &Path) -> std::io::Result<MarkOutcome> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(MarkOutcome::NoDir),
        Err(e) => return Err(e),
        Ok(md) if !md.is_dir() => {
            return Err(std::io::Error::other("not a real directory (junction, symlink or file)"));
        }
        Ok(_) => {}
    }
    match fs::OpenOptions::new().write(true).create_new(true).open(dir.join(PENDING_DELETE_MARKER)) {
        Ok(f) => {
            // The marker must be on disk before the row deletion commits (SQLite syncs its own journal).
            let _ = f.sync_all();
            Ok(MarkOutcome::Created)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(MarkOutcome::AlreadyMarked),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && fs::symlink_metadata(dir).is_err() => {
            Ok(MarkOutcome::NoDir)
        }
        Err(e) => Err(e),
    }
}

/// Remove a stale [`PENDING_DELETE_MARKER`] from a directory a profile row (live or trashed) still owns.
pub(super) fn clear_pending_delete_marker(dir: &Path) -> std::io::Result<()> {
    match fs::remove_file(dir.join(PENDING_DELETE_MARKER)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Remove a file or a link entry (file symlink, directory symlink or junction) without following it.
fn remove_entry_no_follow(p: &Path) -> std::io::Result<()> {
    match fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(file_err) => {
            // Directory symlinks / junctions are removed with RemoveDirectory; read-only files need the flag cleared.
            if fs::remove_dir(p).is_ok() {
                return Ok(());
            }
            if let Ok(md) = fs::symlink_metadata(p) {
                let mut perm = md.permissions();
                if perm.readonly() {
                    #[allow(clippy::permissions_set_readonly_false)]
                    perm.set_readonly(false);
                    if fs::set_permissions(p, perm).is_ok() && fs::remove_file(p).is_ok() {
                        return Ok(());
                    }
                }
            }
            Err(file_err)
        }
    }
}

/// Delete a pending-deletion directory so that it is recognizable as one at every instant: everything
/// except [`PENDING_DELETE_MARKER`] first, then the marker, then the (empty) directory. A crash or a locked
/// file at any point leaves either a still-marked directory or an empty one, never unmarked profile data
/// (plain `remove_dir_all` may delete the marker first and then stop at a locked file).
fn remove_pending_delete_dir(dir: &Path) -> std::io::Result<()> {
    let md = match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(md) => md,
    };
    if !md.is_dir() {
        return remove_entry_no_follow(dir);
    }
    let mut first_err: Option<std::io::Error> = None;
    for entry in fs::read_dir(dir)? {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                first_err.get_or_insert(e);
                continue;
            }
        };
        if entry.file_name() == std::ffi::OsStr::new(PENDING_DELETE_MARKER) {
            continue;
        }
        let p = entry.path();
        let res = match entry.file_type() {
            // `DirEntry::file_type` does not follow links: a junction / symlink is removed, never its target.
            Ok(ft) if ft.is_dir() => fs::remove_dir_all(&p),
            Ok(_) => remove_entry_no_follow(&p),
            Err(e) => Err(e),
        };
        match res {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                first_err.get_or_insert(e);
            }
            _ => {}
        }
    }
    if let Some(e) = first_err {
        return Err(e);
    }
    clear_pending_delete_marker(dir)?;
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => {
            // Still there (a handle on the directory itself, or a file that just appeared): mark it again.
            let _ = mark_pending_delete(dir);
            Err(e)
        }
    }
}

/// Remove a directory carrying [`PENDING_DELETE_MARKER`] (see [`remove_pending_delete_dir`]). Returns true
/// when nothing is left; otherwise the directory keeps its marker.
#[cfg(test)]
fn remove_marked_dir(dir: &Path) -> bool {
    if remove_pending_delete_dir(dir).is_ok() || fs::symlink_metadata(dir).is_err() {
        return true;
    }
    let _ = mark_pending_delete(dir);
    false
}

/// Move the row-less pending-delete directory `dir` of profile `pid` aside to a unique
/// `<profiles>/.trash-<pid>-<rand>` (one rename). Called with `PROFILE_ID_COMMIT_LOCK` held; no create /
/// restore can ever claim a `.trash-*` name, so its content is removed once the lock is released
/// ([`remove_parked_dir`]; after a crash, [`ProfileStore::purge_pending_deletions`] removes every `.trash-*`).
/// The marker is (re)written first so the data is recognizable as deleted wherever the engine dies.
/// Fails (typically `ERROR_ACCESS_DENIED`) while any file below `dir` is open, even with delete sharing.
fn park_pending_delete_dir(dir: &Path, pid: &str) -> std::io::Result<PathBuf> {
    let parent = dir.parent().ok_or_else(|| std::io::Error::other("profile directory has no parent"))?;
    let _ = mark_pending_delete(dir);
    let parked = parent.join(format!("{TRASH_DIR_PREFIX}{pid}-{}", Uuid::new_v4().simple()));
    fs::rename(dir, &parked)?;
    Ok(parked)
}

/// Remove a directory moved aside by [`park_pending_delete_dir`]. NEVER called with `PROFILE_ID_COMMIT_LOCK`
/// held. Up to `attempts` tries (scanners briefly hold freshly closed files); returns true when it is gone,
/// otherwise it stays (still marked) for [`ProfileStore::purge_pending_deletions`].
fn remove_parked_dir(parked: &Path, attempts: u64) -> bool {
    unlocked_removal_hook(UnlockedRemoval::Parked, parked);
    for attempt in 0..attempts.max(1) {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(50 * attempt));
        }
        if remove_pending_delete_dir(parked).is_ok() || fs::symlink_metadata(parked).is_err() {
            return true;
        }
    }
    false
}

/// The row-less pending-delete directory `dir` of `pid` could not be moved aside (a file in it is open): remove
/// what can be removed IN PLACE with the commit lock released (`commit` is consumed). `pid` is listed in
/// [`CommitState::removing_in_place`] meanwhile, so no same-ID create / restore can commit a new directory at
/// `dir` while this runs (they wait for it) and no other delete / purge works on it. The caller re-locks and
/// re-checks everything afterwards.
fn remove_pending_delete_dir_unlocked(mut commit: CommitGuard, pid: &str, dir: &Path) -> std::io::Result<()> {
    struct Registered<'a>(&'a str);
    impl Drop for Registered<'_> {
        fn drop(&mut self) {
            let mut state = lock_ignoring_poison(&PROFILE_ID_COMMIT_LOCK);
            if let Some(i) = state.removing_in_place.iter().position(|p| p == self.0) {
                state.removing_in_place.swap_remove(i);
            }
            drop(state);
            PROFILE_ID_COMMIT_CV.notify_all();
        }
    }
    commit.removing_in_place.push(pid.to_string());
    drop(commit);
    // Unregisters (and wakes waiting same-ID commits) however the removal ends, panics included.
    let _registered = Registered(pid);
    unlocked_removal_hook(UnlockedRemoval::InPlace, dir);
    remove_pending_delete_dir(dir)
}

/// What [`clear_marked_leftover`] did.
enum LeftoverCleared {
    /// The leftover was moved aside (or is gone); the commit lock is still held.
    Yes(CommitGuard),
    /// It could not be moved and was removed in place with the lock released: re-lock and re-check.
    Retry,
    /// It could not be moved, even after an in-place removal (a file in it stays open); lock released.
    No,
}

/// With `PROFILE_ID_COMMIT_LOCK` held (`commit`) and `dir` the row-less pending-delete leftover of `pid` in the
/// way of a same-ID create / restore: move it aside (fast; `deferred` removes it after the lock is released).
/// If it cannot be moved, the first time (`*in_place_done == false`) remove what can be removed in place with
/// the lock released ([`remove_pending_delete_dir_unlocked`]).
fn clear_marked_leftover(
    commit: CommitGuard,
    pid: &str,
    dir: &Path,
    in_place_done: &mut bool,
    deferred: &mut DeferredRemoval,
) -> LeftoverCleared {
    match park_pending_delete_dir(dir, pid) {
        Ok(parked) => {
            deferred.0.push(parked);
            LeftoverCleared::Yes(commit)
        }
        Err(_) if fs::symlink_metadata(dir).is_err() => LeftoverCleared::Yes(commit),
        Err(_) if !*in_place_done => {
            *in_place_done = true;
            let _ = remove_pending_delete_dir_unlocked(commit, pid, dir);
            LeftoverCleared::Retry
        }
        Err(_) => {
            drop(commit);
            LeftoverCleared::No
        }
    }
}

/// Directories moved aside by [`park_pending_delete_dir`], removed when this is dropped. Declare it BEFORE
/// taking `PROFILE_ID_COMMIT_LOCK`: locals drop in reverse order, so the slow removal runs after the guard.
#[derive(Default)]
struct DeferredRemoval(Vec<PathBuf>);

impl Drop for DeferredRemoval {
    fn drop(&mut self) {
        for parked in self.0.drain(..) {
            if !remove_parked_dir(&parked, 1) {
                tracing::warn!(
                    "Data of a deleted profile moved to {} is still in use; left for deferred cleanup",
                    parked.display()
                );
            }
        }
    }
}

/// Which slow removal [`unlocked_removal_hook`] is about to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnlockedRemoval {
    /// A directory moved aside to `.trash-*` ([`remove_parked_dir`]).
    Parked,
    /// `profiles/<id>` itself, its ID listed in [`CommitState::removing_in_place`].
    InPlace,
}

#[cfg(test)]
thread_local! {
    /// Test hook run (on the removing thread) right before a slow removal that runs with
    /// `PROFILE_ID_COMMIT_LOCK` released, e.g. to block it while other threads create profiles.
    static UNLOCKED_REMOVAL_HOOK: std::cell::RefCell<Option<Box<dyn FnMut(UnlockedRemoval, &Path)>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn unlocked_removal_hook(kind: UnlockedRemoval, dir: &Path) {
    let hook = UNLOCKED_REMOVAL_HOOK.with(|h| h.borrow_mut().take());
    if let Some(mut f) = hook {
        f(kind, dir);
        UNLOCKED_REMOVAL_HOOK.with(|h| {
            let mut slot = h.borrow_mut();
            if slot.is_none() {
                *slot = Some(f);
            }
        });
    }
}

#[cfg(not(test))]
#[inline(always)]
fn unlocked_removal_hook(_: UnlockedRemoval, _: &Path) {}

/// Test-only crash points of [`ProfileStore::delete_profile_ex`] (the call returns right there, as if the
/// engine had died at that instant). Never triggered outside tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeleteCrashPoint {
    AfterMark,
    AfterRowDelete,
    /// The data directory was moved aside to `.trash-*`, nothing of it removed yet.
    AfterPark,
}

#[cfg(test)]
thread_local! {
    static DELETE_CRASH_AT: std::cell::Cell<Option<DeleteCrashPoint>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn delete_crashes_at(p: DeleteCrashPoint) -> bool {
    DELETE_CRASH_AT.with(|c| {
        if c.get() == Some(p) {
            c.set(None);
            true
        } else {
            false
        }
    })
}

#[cfg(not(test))]
#[inline(always)]
fn delete_crashes_at(_: DeleteCrashPoint) -> bool {
    false
}

#[cfg(test)]
thread_local! {
    /// Test hook run by [`ProfileStore::delete_profile_ex`] after each failed removal attempt (with
    /// `PROFILE_ID_COMMIT_LOCK` released), e.g. to release a locked file and race a same-id create.
    static DELETE_RETRY_HOOK: std::cell::RefCell<Option<Box<dyn FnMut(u64)>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn delete_retry_hook(attempt: u64) {
    let hook = DELETE_RETRY_HOOK.with(|h| h.borrow_mut().take());
    if let Some(mut f) = hook {
        f(attempt);
        DELETE_RETRY_HOOK.with(|h| {
            let mut slot = h.borrow_mut();
            if slot.is_none() {
                *slot = Some(f);
            }
        });
    }
}

#[cfg(not(test))]
#[inline(always)]
fn delete_retry_hook(_: u64) {}

/// `fs::rename` with a few short retries (antivirus scanners briefly hold freshly written files).
fn rename_with_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut attempt = 0u64;
    loop {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) if attempt >= 4 => return Err(e),
            Err(_) => {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(50 * attempt));
            }
        }
    }
}

/// Canonical form of a profile ID: 1..=64 ASCII alphanumerics, `-` or `_`, lowercased.
///
/// Profile directories live on case-insensitive NTFS, so `abc` and `ABC` must be the same profile
/// everywhere (SQLite row, data directory, runtime locks). Returns `None` for an invalid ID.
pub fn canonical_profile_id(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.len() > 64
        || !raw.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return None;
    }
    Some(raw.to_ascii_lowercase())
}

/// `.kprofile.zip` import limits (also used by the server to refuse exports import would reject).
pub const IMPORT_MAX_ENTRIES: usize = 20_000;
/// Maximum size of `profile.json` inside an imported archive.
pub const IMPORT_MAX_PROFILE_JSON_BYTES: u64 = 4 * 1024 * 1024;
/// Zip-bomb cap: total decompressed bytes written by one import.
pub const IMPORT_MAX_TOTAL_UNCOMPRESSED: u64 = 512 * 1024 * 1024;

/// Static path segments of `/api/profiles/<segment>` routes. A profile with one of these ids would be
/// shadowed by the static route (GET/PUT/DELETE `/api/profiles/{id}` unreachable), so explicit ids that
/// equal one of them are rejected at create time.
pub const RESERVED_PROFILE_IDS: &[&str] = &["trash", "search", "stop-all", "import", "import-legacy"];

/// True when `id` (any case) equals a reserved static route segment ([`RESERVED_PROFILE_IDS`]).
pub fn is_reserved_profile_id(id: &str) -> bool {
    RESERVED_PROFILE_IDS.iter().any(|r| r.eq_ignore_ascii_case(id.trim()))
}

/// ID of an existing profile as accepted by lookups (get/update/delete/duplicate/export/
/// `profile_dir`): only the canonical lowercase form resolves.
///
/// Runtime locks (starting/running/offline-op) are keyed by the raw route ID, so resolving a case
/// alias here would let `LOCKTEST-A` delete, rewrite or read the data of the running `locktest-a`
/// behind its lock. Aliases therefore resolve to nothing (fail-closed) until callers canonicalize
/// with [`canonical_profile_id`] first (server-lifecycle#2).
pub fn lookup_profile_id(raw: &str) -> Option<String> {
    canonical_profile_id(raw).filter(|canon| canon == raw)
}

/// Result of [`ProfileStore::delete_profile_ex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteOutcome {
    /// A profile row existed and was deleted.
    pub deleted: bool,
    /// The data directory could not be removed yet; it was moved to a pending-trash name (or marked)
    /// and is retried by [`ProfileStore::purge_pending_deletions`].
    pub cleanup_pending: bool,
}

/// Canonical spelling of an IANA time zone name, or `None` for anything the kernels' ICU cannot resolve.
/// The one bundled tzdata list lives in the proxy crate ([`kameleo_proxy::tzdb`]) so that profile
/// create/update/import, `fingerprints/generate`, the runtime and the proxy GeoIP parser all share it.
pub use kameleo_proxy::tzdb::canonical_iana_timezone;

fn timezone_mode_uses_value_verbatim(mode: &str) -> bool {
    // The runtime treats every mode other than `off` / `automatic` as manual.
    !matches!(mode.trim().to_ascii_lowercase().as_str(), "off" | "automatic")
}

/// Reject a manual `spoofing.timezone.value` that is not a valid IANA zone (runtime-chromium#10).
/// Errors from here surface as HTTP 400 through the create/update/import handlers.
pub fn validate_spoofing_timezone(prof: &Value) -> Result<()> {
    let mode = prof.pointer("/spoofing/timezone/mode").and_then(Value::as_str).unwrap_or("automatic");
    if !timezone_mode_uses_value_verbatim(mode) {
        return Ok(());
    }
    let value = prof.pointer("/spoofing/timezone/value").and_then(Value::as_str).unwrap_or("");
    if canonical_iana_timezone(value).is_none() {
        bail!(
            "Invalid spoofing.timezone.value '{}': a manual timezone must be a valid IANA time zone name such as 'Europe/Berlin'",
            printable_prefix(value)
        );
    }
    Ok(())
}

fn printable_prefix(value: &str) -> String {
    value.chars().filter(|c| !c.is_control()).take(80).collect()
}

/// Validate the `spoofing.timezone` of a client's create / update REQUEST (`payload`) against the
/// normalized profile (`prof`, whose mode is the effective one after merging defaults / the stored profile):
/// * manual (any mode other than `automatic` / `off`): the value must be a known IANA zone
///   ([`validate_spoofing_timezone`]);
/// * `automatic`: the stored value is the fallback used when the proxy's GeoIP lookup fails, so a value the
///   request supplies must be absent / null / empty (the fingerprint's zone is then used) or a known IANA
///   zone (stored in its canonical spelling by the normalization). Anything else is a 400, like manual.
/// * `off`: the value is never used; it is normalized, not rejected.
///
/// Imports deliberately use only [`validate_spoofing_timezone`]: an unusable automatic fallback in an
/// imported profile is replaced by a valid zone instead of failing the whole import.
pub fn validate_spoofing_timezone_request(payload: &Value, prof: &Value) -> Result<()> {
    validate_spoofing_timezone(prof)?;
    let mode = prof.pointer("/spoofing/timezone/mode").and_then(Value::as_str).unwrap_or("automatic");
    if !mode.trim().eq_ignore_ascii_case("automatic") {
        return Ok(());
    }
    match payload.pointer("/spoofing/timezone/value") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(s)) if s.trim().is_empty() || canonical_iana_timezone(s).is_some() => Ok(()),
        Some(Value::String(s)) => bail!(
            "Invalid spoofing.timezone.value '{}': the automatic timezone's fallback value must be empty or a valid IANA time zone name such as 'Europe/Berlin'",
            printable_prefix(s)
        ),
        Some(_) => bail!(
            "Invalid spoofing.timezone.value: must be a string (empty or a valid IANA time zone name such as 'Europe/Berlin')"
        ),
    }
}

/// How [`ProfileStore::create_profile_with_data`] validates `spoofing.timezone`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimezoneCheck {
    /// A copy of a stored profile (duplicate): it was validated when it was stored.
    Skip,
    /// Imported data: a manual zone must be valid; an unusable automatic fallback is replaced.
    ManualOnly,
    /// A client's create request: see [`validate_spoofing_timezone_request`].
    Request,
}

/// A profile ID that is already taken: by a live profile (case-insensitively) or by a data directory
/// that is still on disk. Create / import / duplicate map it to HTTP 409, like a restore onto a live id;
/// invalid or reserved IDs stay 400.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ProfileIdConflict(pub String);

/// `true` when `err` (or any error in its context chain) is a [`ProfileIdConflict`].
pub fn is_profile_id_conflict(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.downcast_ref::<ProfileIdConflict>().is_some())
}

fn take_slice<'a>(data: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(n)
        .ok_or_else(|| anyhow!("MessagePack offset overflow"))?;
    if end > data.len() {
        bail!("Unexpected EOF in MessagePack at {} (need {n} bytes, len {})", *pos, data.len());
    }
    let slice = &data[*pos..end];
    *pos = end;
    Ok(slice)
}

/// Bounds-checked, recursion-capped MessagePack + MessagePack-CSharp Typeless Ext(100) decoder.
fn unpack_msgpack(data: &[u8], pos: usize) -> Result<(Value, usize)> {
    unpack_msgpack_depth(data, pos, 0)
}

fn unpack_msgpack_depth(data: &[u8], mut pos: usize, depth: usize) -> Result<(Value, usize)> {
    const MAX_DEPTH: usize = 64;
    const MAX_COLLECTION: usize = 100_000;
    if depth > MAX_DEPTH {
        bail!("MessagePack nesting depth exceeded limit ({MAX_DEPTH})");
    }
    let b = take_slice(data, &mut pos, 1)?[0];
    if b <= 0x7F {
        return Ok((Value::from(b as i64), pos));
    }
    if b >= 0xE0 {
        return Ok((Value::from((b as i8) as i64), pos));
    }
    if (0x80..=0x8F).contains(&b) {
        let mut map = Map::new();
        for _ in 0..(b & 0x0F) {
            let (k, p2) = unpack_msgpack_depth(data, pos, depth + 1)?;
            let (v, p3) = unpack_msgpack_depth(data, p2, depth + 1)?;
            pos = p3;
            let ks = k.as_str().map(String::from).unwrap_or_else(|| k.to_string());
            map.insert(ks, v);
        }
        return Ok((Value::Object(map), pos));
    }
    if (0x90..=0x9F).contains(&b) {
        let mut arr = Vec::new();
        for _ in 0..(b & 0x0F) {
            let (v, p2) = unpack_msgpack_depth(data, pos, depth + 1)?;
            pos = p2;
            arr.push(v);
        }
        return Ok((Value::Array(arr), pos));
    }
    if (0xA0..=0xBF).contains(&b) {
        let ln = (b & 0x1F) as usize;
        let s = String::from_utf8_lossy(take_slice(data, &mut pos, ln)?).into_owned();
        return Ok((Value::String(s), pos));
    }
    match b {
        0xC0 => Ok((Value::Null, pos)),
        0xC2 => Ok((Value::Bool(false), pos)),
        0xC3 => Ok((Value::Bool(true), pos)),
        0xC4 => {
            let ln = take_slice(data, &mut pos, 1)?[0] as usize;
            let _ = take_slice(data, &mut pos, ln)?;
            Ok((Value::Null, pos))
        }
        0xC5 => {
            let hdr = take_slice(data, &mut pos, 2)?;
            let ln = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
            let _ = take_slice(data, &mut pos, ln)?;
            Ok((Value::Null, pos))
        }
        0xC6 => {
            let hdr = take_slice(data, &mut pos, 4)?;
            let ln = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
            let _ = take_slice(data, &mut pos, ln)?;
            Ok((Value::Null, pos))
        }
        0xC7 | 0xC8 | 0xC9 => {
            let (ln, et) = if b == 0xC7 {
                let hdr = take_slice(data, &mut pos, 2)?;
                (hdr[0] as usize, hdr[1] as i8)
            } else if b == 0xC8 {
                let hdr = take_slice(data, &mut pos, 3)?;
                (u16::from_be_bytes([hdr[0], hdr[1]]) as usize, hdr[2] as i8)
            } else {
                let hdr = take_slice(data, &mut pos, 5)?;
                let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                if len > 64 * 1024 * 1024 {
                    bail!("msgpack ext32 payload exceeds 64 MB safety cap");
                }
                (len, hdr[4] as i8)
            };
            let payload = take_slice(data, &mut pos, ln)?;
            if et == 100 {
                let (tname, npos) = unpack_msgpack_depth(payload, 0, depth + 1)?;
                let (val, _) = unpack_msgpack_depth(payload, npos, depth + 1)?;
                return Ok((json!({"$ext_type": tname, "$val": val}), pos));
            }
            Ok((Value::Null, pos))
        }
        0xCA => {
            let s = take_slice(data, &mut pos, 4)?;
            let v = f32::from_be_bytes([s[0], s[1], s[2], s[3]]);
            Ok((json!(v), pos))
        }
        0xCB => {
            let s = take_slice(data, &mut pos, 8)?;
            let v = f64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
            Ok((json!(v), pos))
        }
        0xCC => Ok((Value::from(take_slice(data, &mut pos, 1)?[0] as u64), pos)),
        0xCD => {
            let s = take_slice(data, &mut pos, 2)?;
            Ok((Value::from(u16::from_be_bytes([s[0], s[1]]) as u64), pos))
        }
        0xCE => {
            let s = take_slice(data, &mut pos, 4)?;
            Ok((Value::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as u64), pos))
        }
        0xCF => {
            let s = take_slice(data, &mut pos, 8)?;
            Ok((Value::from(u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])), pos))
        }
        0xD0 => Ok((Value::from((take_slice(data, &mut pos, 1)?[0] as i8) as i64), pos)),
        0xD1 => {
            let s = take_slice(data, &mut pos, 2)?;
            Ok((Value::from(i16::from_be_bytes([s[0], s[1]]) as i64), pos))
        }
        0xD2 => {
            let s = take_slice(data, &mut pos, 4)?;
            Ok((Value::from(i32::from_be_bytes([s[0], s[1], s[2], s[3]]) as i64), pos))
        }
        0xD3 => {
            let s = take_slice(data, &mut pos, 8)?;
            Ok((Value::from(i64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])), pos))
        }
        0xD4 => { let _ = take_slice(data, &mut pos, 2)?; Ok((Value::Null, pos)) }
        0xD5 => { let _ = take_slice(data, &mut pos, 3)?; Ok((Value::Null, pos)) }
        0xD6 => { let _ = take_slice(data, &mut pos, 5)?; Ok((Value::Null, pos)) }
        0xD7 => { let _ = take_slice(data, &mut pos, 9)?; Ok((Value::Null, pos)) }
        0xD8 => { let _ = take_slice(data, &mut pos, 17)?; Ok((Value::Null, pos)) }
        0xD9 => {
            let ln = take_slice(data, &mut pos, 1)?[0] as usize;
            let s = String::from_utf8_lossy(take_slice(data, &mut pos, ln)?).into_owned();
            Ok((Value::String(s), pos))
        }
        0xDA => {
            let hdr = take_slice(data, &mut pos, 2)?;
            let ln = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
            let s = String::from_utf8_lossy(take_slice(data, &mut pos, ln)?).into_owned();
            Ok((Value::String(s), pos))
        }
        0xDB => {
            let hdr = take_slice(data, &mut pos, 4)?;
            let ln = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
            let s = String::from_utf8_lossy(take_slice(data, &mut pos, ln)?).into_owned();
            Ok((Value::String(s), pos))
        }
        0xDC | 0xDD => {
            let cnt = if b == 0xDC {
                let hdr = take_slice(data, &mut pos, 2)?;
                u16::from_be_bytes([hdr[0], hdr[1]]) as usize
            } else {
                let hdr = take_slice(data, &mut pos, 4)?;
                u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize
            };
            if cnt > MAX_COLLECTION {
                bail!("MessagePack array size {cnt} exceeds safety limit");
            }
            let mut arr = Vec::with_capacity(cnt.min(4096));
            for _ in 0..cnt {
                let (v, p2) = unpack_msgpack_depth(data, pos, depth + 1)?;
                pos = p2;
                arr.push(v);
            }
            Ok((Value::Array(arr), pos))
        }
        0xDE | 0xDF => {
            let cnt = if b == 0xDE {
                let hdr = take_slice(data, &mut pos, 2)?;
                u16::from_be_bytes([hdr[0], hdr[1]]) as usize
            } else {
                let hdr = take_slice(data, &mut pos, 4)?;
                u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize
            };
            if cnt > MAX_COLLECTION {
                bail!("MessagePack map size {cnt} exceeds safety limit");
            }
            let mut map = Map::new();
            for _ in 0..cnt {
                let (k, p2) = unpack_msgpack_depth(data, pos, depth + 1)?;
                let (v, p3) = unpack_msgpack_depth(data, p2, depth + 1)?;
                pos = p3;
                let ks = k.as_str().map(String::from).unwrap_or_else(|| k.to_string());
                map.insert(ks, v);
            }
            Ok((Value::Object(map), pos))
        }
        other => bail!("Unsupported MessagePack tag 0x{other:02x} at {}", pos - 1),
    }
}

fn deep_merge_objects(base: Value, overlay: Option<&Value>) -> Value {
    let Some(ov_obj) = overlay.and_then(Value::as_object) else {
        return base;
    };
    let mut map = base.as_object().cloned().unwrap_or_default();
    for (k, v) in ov_obj {
        if let (Some(existing_val), Some(_)) = (map.get(k), v.as_object()) {
            if existing_val.is_object() {
                let merged_child = deep_merge_objects(existing_val.clone(), Some(v));
                map.insert(k.clone(), merged_child);
                continue;
            }
        }
        map.insert(k.clone(), v.clone());
    }
    Value::Object(map)
}

/// Sanitize the profile JSON of an untrusted import (`.kprofile.zip` and legacy Workspace alike).
/// `browserSettings.kernelId` shape accepted from untrusted imports: `^[A-Za-z0-9._-]{0,128}$`, not `.`/`..`.
fn is_plain_kernel_id(kid: &str) -> bool {
    kid.len() <= 128
        && kid != "."
        && kid != ".."
        && kid.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn sanitize_imported_profile(prof: &mut Value) {
    if let Some(bs) = prof
        .get_mut("browserSettings")
        .and_then(Value::as_object_mut)
    {
        // Never allow an untrusted import to load host/UNC extensions, plant custom Preferences, or
        // carry custom launch flags: imported profiles start with no extensions and no extra
        // arguments (the user can re-add both explicitly after reviewing the profile).
        bs.insert("extensions".into(), json!([]));
        bs.insert("preferences".into(), json!({}));
        bs.insert("arguments".into(), json!([]));
        // Never allow an untrusted import to silently downgrade a profile from portless "pipe" to TCP "port".
        bs.remove("debugTransport");
        // A pinned kernel id is only a directory name; drop anything that is not a plain token
        // (kernel resolution already falls back safely, this just avoids storing garbage pins).
        if let Some(kid) = bs.get("kernelId").and_then(Value::as_str) {
            if !is_plain_kernel_id(kid) {
                bs.insert("kernelId".into(), json!(""));
            }
        } else if bs.get("kernelId").map(|v| !v.is_null()).unwrap_or(false) {
            bs.insert("kernelId".into(), json!(""));
        }
        if let Some(sp) = bs.get("startPage").and_then(Value::as_str) {
            if !is_safe_startup_url(sp) {
                bs.insert("startPage".into(), json!("about:blank"));
            }
        }
        if let Some(urls) = bs.get("startupUrls").and_then(Value::as_array) {
            let safe_urls: Vec<Value> = urls
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|u| is_safe_startup_url(u))
                .map(|u| Value::String(u.to_string()))
                .collect();
            bs.insert("startupUrls".into(), Value::Array(safe_urls));
        }
        if let Some(bms) = bs.get("bookmarks").and_then(Value::as_array) {
            let safe_bms: Vec<Value> = bms
                .iter()
                .filter_map(|bm| {
                    let url = bm.get("url").and_then(Value::as_str)?.trim();
                    let low = url.to_ascii_lowercase();
                    if !(low.starts_with("http://") || low.starts_with("https://"))
                        || url.len() > 4096
                        || url.chars().any(|c| c.is_control() || c.is_whitespace())
                    {
                        return None;
                    }
                    let name: String = bm
                        .get("name")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(url)
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(200)
                        .collect();
                    Some(json!({"name": name, "url": url}))
                })
                .take(500)
                .collect();
            bs.insert("bookmarks".into(), Value::Array(safe_bms));
        }
    }
}

/// Detect Windows NTFS ADS (`:`), illegal Windows filename characters (`: < > " | ? *`),
/// ASCII control characters, or reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`,
/// with or without extensions) in any path segment of an untrusted ZIP entry.
fn has_illegal_windows_zip_segment(raw_name: &str) -> bool {
    for seg in raw_name.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        if seg.chars().any(|c| {
            c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*')
        }) {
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

/// Skip dangerous Chrome & Firefox extension / preference / PKCS#11 / NSS / native-binary paths
/// when extracting untrusted `.kprofile.zip` archives, including Windows NTFS trailing-dot / trailing-space evasion tricks.
fn is_dangerous_browser_zip_path(enclosed: &Path) -> bool {
    const BLOCKED_BINARY_EXTS: &[&str] = &[
        ".dll", ".exe", ".ocx", ".cpl", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".hta",
        ".msi", ".pyd", ".so", ".dylib", ".xpi", ".crx",
    ];
    for comp in enclosed.components().skip(1) {
        // Lossy so a legacy file name with unpaired UTF-16 surrogates (e.g. `x\u{D800}.dll`) is still checked.
        let seg_lossy = comp.as_os_str().to_string_lossy();
        {
            let seg: &str = &seg_lossy;
            // Windows Win32 silently strips trailing dots/spaces -> reject such segments outright
            if seg.ends_with('.') || seg.ends_with(' ') {
                return true;
            }
            let low = seg.trim().trim_end_matches(['.', ' ']).to_ascii_lowercase();
            let base_db = low
                .strip_suffix("-wal")
                .or_else(|| low.strip_suffix("-shm"))
                .or_else(|| low.strip_suffix("-journal"))
                .unwrap_or(low.as_str());
            if matches!(
                base_db,
                "extensions"
                    | "extension rules"
                    | "dnr extension rules"
                    | "extension scripts"
                    | "extension state"
                    | "extension cookies"
                    | "user scripts"
                    | "local extension settings"
                    | "sync extension settings"
                    | "external extensions"
                    | "managed extension settings"
                    | "browser-extension-data"
                    | "web applications"
                    | "nativemessaginghosts"
                    | "preferences"
                    | "preferences.bak"
                    | "secure preferences"
                    | "secure preferences.bak"
                    | "user.js"
                    | "prefs.js"
                    | "invalidprefs.js"
                    | "pkcs11.txt"
                    | "cert_override.txt"
                    | "sitesecurityservicestate.txt"
                    | "sitesecurityservicestate.bin"
                    | "alternateservices.bin"
                    | "security_state"
                    | "distribution"
                    | "policies.json"
                    | "features"
                    | "transportsecurity"
                    | "network persistent state"
                    | "reporting and nel"
                    | "account web data"
                    | "cert9.db"
                    | "cert8.db"
                    | "key4.db"
                    | "key3.db"
                    | "secmod.db"
                    | "extensions.json"
                    | "extensions.ini"
                    | "extensions.sqlite"
                    | "addonstartup.json.lz4"
                    | "addons.json"
                    | "extension-preferences.json"
                    | "extension-settings.json"
                    | "handlers.json"
                    | "mimetypes.rdf"
                    | "permissions.sqlite"
                    | "content-prefs.sqlite"
                    | "search.json.mozlz4"
                    | "search.json"
                    | "xulstore.json"
                    | "sessionstore.jsonlz4"
                    | "sessionstore-backups"
                    | "logins.json"
                    | "logins-backup.json"
                    | "signedinuser.json"
                    | "compatibility.ini"
                    | "containers.json"
                    | "chrome"
                    | "bookmarks"
                    | "bookmarks.bak"
                    | "kameleo_bookmarks.html"
                    | "web data"
                    | "service worker"
                    | "widevinecdm"
                    | "component_crx_cache"
                    | "pnacl"
                    | "nacl"
                    | "swiftshader"
                    | "pepperflash"
            ) || low.starts_with("gmp-")
                || low.starts_with("moz-extension")
                || low.starts_with("prefs.js")
                || (low.starts_with("prefs-") && low.ends_with(".js"))
                || BLOCKED_BINARY_EXTS.iter().any(|ext| low.ends_with(ext))
            {
                return true;
            }
        }
    }
    false
}

/// Fail-Closed check on a normalized/merged `proxy` object:
/// whenever `scheme != "none"`, both a valid non-empty RFC 1123 / IP `host` and `port ∈ 1..=65535`
/// are mandatory so an incomplete proxy can NEVER silently degrade to direct real-IP traffic.
pub fn validate_effective_proxy(px: &Value) -> Result<()> {
    let scheme = px
        .get("scheme")
        .and_then(Value::as_str)
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase();
    if !is_valid_proxy_scheme(&scheme) {
        bail!("Invalid proxy.scheme '{scheme}': must be one of none, http, https, socks5, ssh");
    }
    if scheme != "none" {
        let host = px.get("host").and_then(Value::as_str).unwrap_or("").trim();
        if host.is_empty() || !is_safe_proxy_host(host) {
            bail!(
                "Incomplete proxy configuration: proxy.scheme '{scheme}' requires a valid non-empty proxy.host (fail-closed; refusing silent direct fallback)"
            );
        }
        let port = px.get("port").and_then(Value::as_u64).unwrap_or(0);
        if port == 0 || port > 65535 {
            bail!(
                "Incomplete proxy configuration: proxy.scheme '{scheme}' requires proxy.port in 1..=65535 (got {port}; fail-closed)"
            );
        }
    }
    Ok(())
}

/// Strictly validate untrusted API/import profile input before persisting to SQLite.
pub fn validate_profile_input(payload: &Value) -> Result<()> {
    if let Some(px_val) = payload.get("proxy") {
        if !px_val.is_null() && !px_val.is_object() {
            bail!("Invalid proxy: must be a JSON object (fail-closed; refusing silent direct fallback)");
        }
    }
    if let Some(scheme_val) = payload.pointer("/proxy/scheme") {
        if !scheme_val.is_null() {
            let Some(s) = scheme_val.as_str() else {
                bail!("Invalid proxy.scheme: must be a string");
            };
            if !is_valid_proxy_scheme(s) {
                bail!("Invalid proxy.scheme '{s}': must be one of none, http, https, socks5, ssh");
            }
        }
    }
    if let Some(port_val) = payload.pointer("/proxy/port") {
        if !port_val.is_null() {
            let valid = port_val
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .is_some();
            if !valid {
                bail!("Invalid proxy.port: must be an integer between 0 and 65535");
            }
        }
    }
    if let Some(host_val) = payload.pointer("/proxy/host") {
        if !host_val.is_null() {
            let Some(h) = host_val.as_str() else {
                bail!("Invalid proxy.host: must be a string");
            };
            let trimmed = h.trim();
            if !trimmed.is_empty() && !is_safe_proxy_host(trimmed) {
                bail!("Invalid proxy.host: must be a valid RFC 1123 hostname or IPv4/IPv6 literal");
            }
        }
    }
    if let Some(bm_val) = payload.get("browserMajor") {
        if !bm_val.is_null() {
            let valid = bm_val
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .map(|v| (1..=9999).contains(&v))
                .unwrap_or(false);
            if !valid {
                bail!("Invalid browserMajor: must be an integer between 1 and 9999");
            }
        }
    }
    if let Some(dt_val) = payload.pointer("/browserSettings/debugTransport") {
        if !dt_val.is_null() {
            let Some(s) = dt_val.as_str() else {
                bail!("Invalid browserSettings.debugTransport: must be a string ('pipe', 'port', or empty)");
            };
            let norm = s.trim().to_ascii_lowercase();
            if !norm.is_empty() && norm != "pipe" && norm != "port" {
                bail!(
                    "Invalid browserSettings.debugTransport '{}': must be 'pipe', 'port', or empty",
                    printable_prefix(s)
                );
            }
        }
    }
    Ok(())
}

fn is_non_empty_fingerprint_obj(v: &Value) -> bool {
    let Some(m) = v.as_object() else {
        return false;
    };
    !m.is_empty()
        && (m.contains_key("userAgent")
            || m.contains_key("os")
            || m.contains_key("browser")
            || m.contains_key("screen")
            || m.contains_key("webglMeta"))
}

fn enforce_str_field(obj: &mut Map<String, Value>, key: &str, default: &str) {
    let clean = obj
        .get(key)
        .and_then(Value::as_str)
        .map(String::from)
        .unwrap_or_else(|| default.to_string());
    obj.insert(key.to_string(), Value::String(clean));
}

fn enforce_nonempty_str_field(obj: &mut Map<String, Value>, key: &str, default: &str) {
    let clean = obj
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| default.to_string());
    obj.insert(key.to_string(), Value::String(clean));
}

fn ensure_obj_field<'a>(
    parent: &'a mut Map<String, Value>,
    key: &str,
    default_obj: Value,
) -> &'a mut Map<String, Value> {
    if !parent.get(key).map(Value::is_object).unwrap_or(false) {
        parent.insert(key.to_string(), default_obj);
    }
    parent
        .get_mut(key)
        .and_then(Value::as_object_mut)
        .expect("ensure_obj_field inserted an object")
}

fn enforce_bool_field(obj: &mut Map<String, Value>, key: &str, default: bool) {
    let clean = obj.get(key).and_then(Value::as_bool).unwrap_or(default);
    obj.insert(key.to_string(), Value::Bool(clean));
}

fn is_browser_local_state_path(enclosed: &Path) -> bool {
    let mut comps = enclosed.components();
    let Some(first) = comps.next().and_then(|c| c.as_os_str().to_str()) else {
        return false;
    };
    let Some(second) = comps.next().and_then(|c| c.as_os_str().to_str()) else {
        return false;
    };
    comps.next().is_none()
        && first == "browser"
        && second.trim().trim_end_matches(['.', ' ']).eq_ignore_ascii_case("local state")
}

pub fn normalize_profile_payload(
    payload: &Value,
    c_db_path: Option<&Path>,
    existing: Option<&Value>,
) -> Value {
    normalize_profile_payload_with_version(payload, c_db_path, existing, 158, "158.0.8127.37")
}

/// Fields a PUT may change while the profile is running (they never reach the running browser).
pub const RUNNING_EDITABLE_FIELDS: [&str; 4] = ["name", "notes", "tags", "folder"];

/// Profile JSON key of the server-owned "last opened" time (RFC 3339 UTC, stamped by every successful launch,
/// see [`ProfileStore::record_profile_opened`]). Read-only for clients: it lives ONLY in the nullable
/// `profiles.last_opened_at` column and is overlaid on reads; it is never stored in `data_json` or
/// `<profile>/profile.json`, so a metadata edit racing a start can never lose it (or be lost by it).
pub const LAST_OPENED_AT_KEY: &str = "lastOpenedAt";

/// Nullable `profiles` column (added by [`ProfileStore::ensure_last_opened_column`]) holding [`LAST_OPENED_AT_KEY`].
const LAST_OPENED_COLUMN: &str = "last_opened_at";

/// Overlay the `last_opened_at` column on a profile JSON read from `data_json`. The column is the only source:
/// the key is set when the column holds a non-empty text and REMOVED otherwise (never opened = key absent, not
/// null), so even a stray copy in `data_json` is never visible.
fn apply_last_opened_at(prof: &mut Value, at: Option<String>) {
    let Some(map) = prof.as_object_mut() else {
        return;
    };
    match at.filter(|s| !s.is_empty()) {
        Some(at) => {
            map.insert(LAST_OPENED_AT_KEY.into(), Value::String(at));
        }
        None => {
            map.remove(LAST_OPENED_AT_KEY);
        }
    }
}

/// Normalized organisational metadata of a profile (see [`normalize_profile_metadata`]).
pub(crate) struct ProfileMetadata {
    pub name: String,
    pub folder: String,
    pub tags: Value,
    pub notes: String,
}

/// The `name` / `folder` / `tags` / `notes` rules shared by every profile write: a missing or blank value keeps the
/// existing one (blank name → `Profile-<id6>`, blank folder → `Default`), tags accept an array or a comma list and
/// drop blanks.
pub(crate) fn normalize_profile_metadata(payload: &Value, existing: Option<&Value>, pid: &str) -> ProfileMetadata {
    let short_id: String = pid.chars().take(6).collect();
    let name = payload
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            existing
                .and_then(|e| e.get("name").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(String::from)
        .unwrap_or_else(|| format!("Profile-{short_id}"));
    let folder = payload
        .get("folder")
        .and_then(Value::as_str)
        .map(str::trim)
        .or_else(|| existing.and_then(|e| e.get("folder").and_then(Value::as_str)).map(str::trim))
        .filter(|s| !s.is_empty())
        .unwrap_or("Default")
        .to_string();
    let raw_tags = payload
        .get("tags")
        .or_else(|| existing.and_then(|e| e.get("tags")));
    let tags: Value = match raw_tags {
        Some(Value::Array(arr)) => Value::Array(
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(|s| Value::String(s.to_string())))
                .collect(),
        ),
        Some(Value::String(s)) => Value::Array(
            s.split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(|t| Value::String(t.to_string()))
                .collect(),
        ),
        _ => json!([]),
    };
    let notes = payload
        .get("notes")
        .and_then(Value::as_str)
        .or_else(|| existing.and_then(|e| e.get("notes").and_then(Value::as_str)))
        .unwrap_or("")
        .to_string();
    ProfileMetadata { name, folder, tags, notes }
}

pub fn normalize_profile_payload_with_version(
    payload: &Value,
    c_db_path: Option<&Path>,
    existing: Option<&Value>,
    default_major: u32,
    default_full_ver: &str,
) -> Value {
    let pid = payload
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| existing.and_then(|e| e.get("id").and_then(Value::as_str)))
        .map(String::from)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let payload_fp_opt = payload
        .get("fingerprint")
        .filter(|v| is_non_empty_fingerprint_obj(v));
    let existing_fp_opt = existing
        .and_then(|e| e.get("fingerprint"))
        .filter(|v| is_non_empty_fingerprint_obj(v));

    let req_os_top = payload.get("osFamily").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
    let req_dt_top = payload.get("deviceType").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
    let req_bp_top = payload.get("browserProduct").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
    let req_major_top = payload
        .get("browserMajor")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|v| (1..=9999).contains(v));

    // On PUT, if caller passed top-level `osFamily` / `browserProduct` / `deviceType` / `browserMajor`
    // differing from the existing fingerprint (without supplying a new fingerprint), regenerate cleanly!
    let top_level_switched = payload_fp_opt.is_none()
        && existing_fp_opt.is_some()
        && ({
            let ex = existing_fp_opt.unwrap();
            let ex_os = ex.pointer("/os/family").and_then(Value::as_str).unwrap_or("");
            let ex_bp = ex.pointer("/browser/product").and_then(Value::as_str).unwrap_or("");
            let ex_dt = ex.pointer("/device/type").and_then(Value::as_str).unwrap_or("");
            let ex_major = ex
                .pointer("/browser/major")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok());
            req_os_top.map(|v| !v.eq_ignore_ascii_case(ex_os)).unwrap_or(false)
                || req_bp_top.map(|v| !v.eq_ignore_ascii_case(ex_bp)).unwrap_or(false)
                || req_dt_top.map(|v| !v.eq_ignore_ascii_case(ex_dt)).unwrap_or(false)
                || req_major_top.map(|m| ex_major != Some(m)).unwrap_or(false)
        });

    let fp_in = if top_level_switched {
        None
    } else {
        payload_fp_opt.or(existing_fp_opt)
    };

    let os_family = req_os_top
        .or_else(|| fp_in.and_then(|f| f.pointer("/os/family").and_then(Value::as_str)))
        .or_else(|| existing_fp_opt.and_then(|f| f.pointer("/os/family").and_then(Value::as_str)))
        .unwrap_or("windows");
    let device_type = req_dt_top
        .or_else(|| fp_in.and_then(|f| f.pointer("/device/type").and_then(Value::as_str)))
        .or_else(|| existing_fp_opt.and_then(|f| f.pointer("/device/type").and_then(Value::as_str)))
        .unwrap_or("desktop");
    let browser_product = req_bp_top
        .or_else(|| fp_in.and_then(|f| f.pointer("/browser/product").and_then(Value::as_str)))
        .or_else(|| existing_fp_opt.and_then(|f| f.pointer("/browser/product").and_then(Value::as_str)))
        .unwrap_or("chrome");

    let mut fp = if let Some(raw_fp) = fp_in {
        if let Some(raw_ua) = raw_fp.get("userAgent").and_then(Value::as_str) {
            let clean_ua: String = raw_ua.chars().filter(|c| !c.is_control()).collect();
            let mut base = existing_fp_opt.cloned().unwrap_or_else(|| {
                generate_fingerprint(
                    c_db_path,
                    GenerateFpParams {
                        device_type: raw_fp.pointer("/device/type").and_then(Value::as_str).unwrap_or(device_type).into(),
                        os_family: raw_fp.pointer("/os/family").and_then(Value::as_str).unwrap_or(os_family).into(),
                        browser_product: raw_fp.pointer("/browser/product").and_then(Value::as_str).unwrap_or(browser_product).into(),
                        major_version: raw_fp
                            .pointer("/browser/major")
                            .and_then(Value::as_u64)
                            .and_then(|v| u32::try_from(v).ok())
                            .filter(|v| (1..=9999).contains(v))
                            .unwrap_or(default_major),
                        full_version: raw_fp.pointer("/browser/version").and_then(Value::as_str).unwrap_or(default_full_ver).into(),
                        ..Default::default()
                    },
                )
            });
            if !base.get("userAgent").map(Value::is_object).unwrap_or(false) {
                base["userAgent"] = json!({});
            }
            base["userAgent"]["full"] = json!(clean_ua);
            base["userAgent"]["reduced"] = json!(clean_ua);
            for k in ["id", "version"] {
                if let Some(v) = raw_fp.get(k).filter(|v| v.is_string()) {
                    base[k] = v.clone();
                }
            }
            for k in ["device", "os", "browser", "webglMeta", "screen"] {
                if let Some(v) = raw_fp.get(k).filter(|v| v.is_object()) {
                    base[k] = deep_merge_objects(base[k].clone(), Some(v));
                }
            }
            if let Some(v) = raw_fp.get("fonts").filter(|v| v.is_array()) {
                base["fonts"] = v.clone();
            }
            base
        } else if raw_fp.get("os").and_then(Value::as_object).is_some()
            && raw_fp.get("browser").and_then(Value::as_object).is_some()
            && raw_fp.get("userAgent").and_then(Value::as_object).is_some()
        {
            raw_fp.clone()
        } else {
            // Partial fingerprint object: merge onto existing or freshly generated baseline so UI/runtime never see missing sub-objects!
            let baseline = existing_fp_opt.cloned().unwrap_or_else(|| {
                generate_fingerprint(
                    c_db_path,
                    GenerateFpParams {
                        device_type: device_type.into(),
                        os_family: os_family.into(),
                        browser_product: browser_product.into(),
                        major_version: default_major,
                        full_version: default_full_ver.into(),
                        ..Default::default()
                    },
                )
            });
            deep_merge_objects(baseline, Some(raw_fp))
        }
    } else {
        let req_major = req_major_top.unwrap_or(default_major);
        let req_full = if req_major == default_major {
            default_full_ver.to_string()
        } else if browser_product.eq_ignore_ascii_case("firefox") {
            format!("{req_major}.0")
        } else if browser_product.eq_ignore_ascii_case("safari") {
            format!("{req_major}.0.1")
        } else {
            format!("{req_major}.0.0.0")
        };
        generate_fingerprint(
            c_db_path,
            GenerateFpParams {
                device_type: device_type.into(),
                os_family: os_family.into(),
                browser_product: browser_product.into(),
                major_version: req_major,
                full_version: req_full,
                language: payload
                    .get("language")
                    .and_then(Value::as_str)
                    .or_else(|| existing_fp_opt.and_then(|f| f.get("language").and_then(Value::as_str)))
                    .unwrap_or("en-US")
                    .into(),
                timezone: payload
                    .get("timezone")
                    .and_then(Value::as_str)
                    .or_else(|| existing_fp_opt.and_then(|f| f.get("timezone").and_then(Value::as_str)))
                    .unwrap_or("America/New_York")
                    .into(),
                ..Default::default()
            },
        )
    };
    // Enforce core sub-objects & string subfields on `fp` so non-object/non-string values never trigger UI/runtime type confusion
    if let Some(fp_obj) = fp.as_object_mut() {
        let os_obj = ensure_obj_field(fp_obj, "os", json!({"family": os_family, "platform": "Win32"}));
        enforce_nonempty_str_field(os_obj, "family", os_family);
        enforce_nonempty_str_field(os_obj, "platform", "Win32");

        let br_obj = ensure_obj_field(fp_obj, "browser", json!({"product": browser_product, "major": default_major, "version": default_full_ver}));
        enforce_nonempty_str_field(br_obj, "product", browser_product);

        let dev_obj = ensure_obj_field(fp_obj, "device", json!({"type": device_type}));
        enforce_nonempty_str_field(dev_obj, "type", device_type);

        let ua_obj = ensure_obj_field(fp_obj, "userAgent", json!({"full": "", "reduced": ""}));
        enforce_str_field(ua_obj, "full", "");
        enforce_str_field(ua_obj, "reduced", "");
        for k in ["full", "reduced"] {
            if let Some(s) = ua_obj.get(k).and_then(Value::as_str) {
                if s.chars().any(char::is_control) {
                    let clean: String = s.chars().filter(|c| !c.is_control()).collect();
                    ua_obj.insert(k.into(), json!(clean));
                }
            }
        }

        ensure_obj_field(fp_obj, "screen", json!({"width": 1920, "height": 1080, "colorDepth": 24, "devicePixelRatio": 1.0}));
        ensure_obj_field(fp_obj, "webglMeta", json!({"vendor": "", "renderer": ""}));
    }
    // fingerprint#8: every iPhone reports navigator.hardwareConcurrency 4 (WebKit on a <= 6-core SoC), so a
    // stored / imported / hand-edited iPhone fingerprint never carries another value.
    let is_iphone = crate::fingerprint::is_iphone_fingerprint(&fp);
    if is_iphone {
        if let Some(fp_obj) = fp.as_object_mut() {
            fp_obj.insert(
                "hardwareConcurrency".into(),
                json!(crate::fingerprint::IPHONE_HARDWARE_CONCURRENCY),
            );
        }
    }

    let scr_w = fp.pointer("/screen/width").and_then(Value::as_u64).unwrap_or(1920);
    let scr_h = fp.pointer("/screen/height").and_then(Value::as_u64).unwrap_or(1080);
    let scr_cd = fp.pointer("/screen/colorDepth").and_then(Value::as_u64).unwrap_or(24);
    let scr_dpr = fp.pointer("/screen/devicePixelRatio").and_then(Value::as_f64).unwrap_or(1.0);
    let fp_tz = fp.get("timezone").and_then(Value::as_str).unwrap_or("America/New_York");
    let fp_hw = fp.get("hardwareConcurrency").and_then(Value::as_u64).unwrap_or(8);
    let fp_mem = fp.get("deviceMemory").and_then(Value::as_f64).unwrap_or(8.0);
    let fp_touch = fp.get("maxTouchPoints").and_then(Value::as_u64).unwrap_or(0);

    let spoof_defaults = json!({
        "canvas": "intelligent",
        "webgl": "off",
        "webglMeta": {"mode": "automatic", "vendor": null, "renderer": null},
        "webgpu": {"mode": "automatic", "block": false},
        "audio": "noise",
        "fonts": "automatic",
        "timezone": {"mode": "automatic", "value": fp_tz},
        "geolocation": {"mode": "automatic", "latitude": 40.7128, "longitude": -74.0060, "accuracy": 120.0},
        "webrtc": {"mode": "automatic", "publicIp": ""},
        "screen": {"mode": "automatic", "width": scr_w, "height": scr_h, "colorDepth": scr_cd, "devicePixelRatio": scr_dpr},
        "hardwareConcurrency": {"mode": "automatic", "value": fp_hw},
        "deviceMemory": {"mode": "automatic", "value": fp_mem},
        "maxTouchPoints": {"mode": "automatic", "value": fp_touch},
        "language": "automatic",
        "languages": "",
        "mediaDevices": {"audioIn": 1, "audioOut": 1, "videoIn": 1},
        "speechVoices": [],
        "battery": true,
        "bluetooth": true,
        "forceOpenShadowRoot": false,
        "localNetworkAccessChecksWebRTC": "Forced"
    });
    // Deep-merge defaults <- existing <- payload so partial PUT updates NEVER wipe sibling fields!
    let mut merged_spoof = deep_merge_objects(
        deep_merge_objects(spoof_defaults, existing.and_then(|e| e.get("spoofing"))),
        payload.get("spoofing"),
    );
    if let Some(sp_obj) = merged_spoof.as_object_mut() {
        enforce_str_field(sp_obj, "canvas", "intelligent");
        enforce_str_field(sp_obj, "webgl", "off");
        enforce_str_field(sp_obj, "audio", "noise");
        enforce_str_field(sp_obj, "fonts", "automatic");
        enforce_str_field(sp_obj, "language", "automatic");
        enforce_str_field(sp_obj, "languages", "");
        enforce_str_field(sp_obj, "localNetworkAccessChecksWebRTC", "Forced");
        enforce_bool_field(sp_obj, "battery", true);
        enforce_bool_field(sp_obj, "bluetooth", true);
        enforce_bool_field(sp_obj, "forceOpenShadowRoot", false);

        let tz_obj = ensure_obj_field(sp_obj, "timezone", json!({"mode": "automatic", "value": fp_tz}));
        enforce_str_field(tz_obj, "mode", "automatic");
        enforce_str_field(tz_obj, "value", fp_tz);
        // Store IANA names in their canonical spelling. For `automatic`/`off` the value is only a
        // fallback, so an unusable one is replaced by a valid zone instead of reaching the browser
        // (a manual one is rejected by `validate_spoofing_timezone` on create/update).
        let tz_raw = tz_obj.get("value").and_then(Value::as_str).unwrap_or("").to_string();
        let tz_mode = tz_obj.get("mode").and_then(Value::as_str).unwrap_or("automatic").to_string();
        if let Some(canon) = canonical_iana_timezone(&tz_raw) {
            tz_obj.insert("value".into(), json!(canon));
        } else if !timezone_mode_uses_value_verbatim(&tz_mode) {
            let fallback = canonical_iana_timezone(fp_tz).unwrap_or("America/New_York");
            tz_obj.insert("value".into(), json!(fallback));
        }

        let wr_obj = ensure_obj_field(sp_obj, "webrtc", json!({"mode": "automatic", "publicIp": ""}));
        enforce_str_field(wr_obj, "mode", "automatic");
        enforce_str_field(wr_obj, "publicIp", "");

        let wm_obj = ensure_obj_field(sp_obj, "webglMeta", json!({"mode": "automatic", "vendor": null, "renderer": null}));
        enforce_str_field(wm_obj, "mode", "automatic");

        let wg_obj = ensure_obj_field(sp_obj, "webgpu", json!({"mode": "automatic", "block": false}));
        enforce_str_field(wg_obj, "mode", "automatic");
        enforce_bool_field(wg_obj, "block", false);

        let sc_obj = ensure_obj_field(sp_obj, "screen", json!({"mode": "automatic", "width": scr_w, "height": scr_h, "colorDepth": scr_cd, "devicePixelRatio": scr_dpr}));
        enforce_str_field(sc_obj, "mode", "automatic");
        let w_clean = sc_obj
            .get("width")
            .and_then(Value::as_u64)
            .filter(|v| (200..=15360).contains(v))
            .unwrap_or(scr_w);
        let h_clean = sc_obj
            .get("height")
            .and_then(Value::as_u64)
            .filter(|v| (200..=8640).contains(v))
            .unwrap_or(scr_h);
        let cd_clean = sc_obj
            .get("colorDepth")
            .and_then(Value::as_u64)
            .filter(|v| (8..=48).contains(v))
            .unwrap_or(scr_cd);
        let dpr_clean = sc_obj
            .get("devicePixelRatio")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && (0.25..=8.0).contains(v))
            .unwrap_or(scr_dpr);
        sc_obj.insert("width".into(), json!(w_clean));
        sc_obj.insert("height".into(), json!(h_clean));
        sc_obj.insert("colorDepth".into(), json!(cd_clean));
        sc_obj.insert("devicePixelRatio".into(), json!(dpr_clean));

        let geo_obj = ensure_obj_field(sp_obj, "geolocation", json!({"mode": "automatic", "latitude": 40.7128, "longitude": -74.0060, "accuracy": 120.0}));
        enforce_str_field(geo_obj, "mode", "automatic");
        let lat_clean = geo_obj
            .get("latitude")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && (-90.0..=90.0).contains(v))
            .unwrap_or(40.7128);
        let lng_clean = geo_obj
            .get("longitude")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && (-180.0..=180.0).contains(v))
            .unwrap_or(-74.0060);
        let acc_clean = geo_obj
            .get("accuracy")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && (1.0..=100_000.0).contains(v))
            .unwrap_or(120.0);
        geo_obj.insert("latitude".into(), json!(lat_clean));
        geo_obj.insert("longitude".into(), json!(lng_clean));
        geo_obj.insert("accuracy".into(), json!(acc_clean));

        let hw_obj = ensure_obj_field(sp_obj, "hardwareConcurrency", json!({"mode": "automatic", "value": fp_hw}));
        enforce_str_field(hw_obj, "mode", "automatic");
        let hw_clean = hw_obj
            .get("value")
            .and_then(Value::as_u64)
            .filter(|v| (1..=256).contains(v))
            .unwrap_or(fp_hw);
        // An iPhone can only report 4, whatever was entered (WebKit would clamp 8+ to 8, which no iPhone shows).
        let hw_clean = if is_iphone { u64::from(crate::fingerprint::IPHONE_HARDWARE_CONCURRENCY) } else { hw_clean };
        hw_obj.insert("value".into(), json!(hw_clean));

        let mem_obj = ensure_obj_field(sp_obj, "deviceMemory", json!({"mode": "automatic", "value": fp_mem}));
        enforce_str_field(mem_obj, "mode", "automatic");
        let mem_clean = mem_obj
            .get("value")
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite() && (0.25..=256.0).contains(v))
            .unwrap_or(fp_mem);
        mem_obj.insert("value".into(), json!(mem_clean));

        let tch_obj = ensure_obj_field(sp_obj, "maxTouchPoints", json!({"mode": "automatic", "value": fp_touch}));
        enforce_str_field(tch_obj, "mode", "automatic");
        let tch_clean = tch_obj
            .get("value")
            .and_then(Value::as_u64)
            .filter(|v| *v <= 64)
            .unwrap_or(fp_touch);
        tch_obj.insert("value".into(), json!(tch_clean));

        let md_obj = ensure_obj_field(sp_obj, "mediaDevices", json!({"audioIn": 1, "audioOut": 1, "videoIn": 1}));
        for (canon, alias) in [
            ("audioIn", "audioInputs"),
            ("audioOut", "audioOutputs"),
            ("videoIn", "videoInputs"),
        ] {
            let alias_val = md_obj.remove(alias).and_then(|v| v.as_u64()).filter(|v| *v <= 32);
            let cur_val = md_obj.get(canon).and_then(Value::as_u64).filter(|v| *v <= 32);
            let n = alias_val.or(cur_val).unwrap_or(1);
            md_obj.insert(canon.to_string(), json!(n));
        }
    }

    let proxy_defaults = json!({
        "scheme": "none",
        "host": "",
        "port": 0,
        "username": "",
        "password": "",
        "useLocalTunnel": true,
        "webrtcSocks5Udp": true,
        "quicSocks5Udp": true
    });
    let mut merged_proxy = deep_merge_objects(
        deep_merge_objects(proxy_defaults, existing.and_then(|e| e.get("proxy"))),
        payload.get("proxy"),
    );
    if let Some(px_obj) = merged_proxy.as_object_mut() {
        let clean_scheme = px_obj
            .get("scheme")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| is_valid_proxy_scheme(s))
            .unwrap_or_else(|| "none".to_string());
        px_obj.insert("scheme".into(), Value::String(clean_scheme));

        let clean_host = px_obj
            .get("host")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| s.is_empty() || is_safe_proxy_host(s))
            .unwrap_or_default();
        px_obj.insert("host".into(), Value::String(clean_host));

        let clean_port = px_obj
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())
            .unwrap_or(0);
        px_obj.insert("port".into(), json!(clean_port));

        enforce_str_field(px_obj, "username", "");
        enforce_str_field(px_obj, "password", "");
        enforce_bool_field(px_obj, "useLocalTunnel", true);
        enforce_bool_field(px_obj, "webrtcSocks5Udp", true);
        enforce_bool_field(px_obj, "quicSocks5Udp", true);
    }

    let browser_defaults = json!({
        "kernelId": "",
        "startPage": "about:blank",
        "headless": false,
        "passwordManager": "enabled",
        "arguments": [],
        "extensions": [],
        "preferences": {}
    });
    let mut merged_browser = deep_merge_objects(
        deep_merge_objects(browser_defaults, existing.and_then(|e| e.get("browserSettings"))),
        payload.get("browserSettings"),
    );
    if let Some(bs_obj) = merged_browser.as_object_mut() {
        enforce_str_field(bs_obj, "kernelId", "");
        enforce_str_field(bs_obj, "startPage", "about:blank");
        if let Some(sp_str) = bs_obj.get("startPage").and_then(Value::as_str) {
            let clean_sp: String = sp_str.chars().filter(|c| !c.is_control()).collect();
            let trimmed = clean_sp.trim();
            if trimmed.is_empty() {
                bs_obj.insert("startPage".into(), json!("about:blank"));
            } else if trimmed != sp_str {
                bs_obj.insert("startPage".into(), json!(trimmed));
            }
        }
        enforce_str_field(bs_obj, "passwordManager", "enabled");
        enforce_bool_field(bs_obj, "headless", false);
        for arr_key in ["arguments", "extensions"] {
            let clean_arr: Vec<Value> = bs_obj
                .get(arr_key)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(|s| Value::String(s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            bs_obj.insert(arr_key.into(), Value::Array(clean_arr));
        }
        if !bs_obj.get("preferences").map(Value::is_object).unwrap_or(false) {
            bs_obj.insert("preferences".into(), json!({}));
        }
        if let Some(dt_val) = bs_obj.get("debugTransport").cloned() {
            match dt_val.as_str().map(|s| s.trim().to_ascii_lowercase()) {
                Some(ref s) if s == "pipe" || s == "port" => {
                    bs_obj.insert("debugTransport".into(), Value::String(s.clone()));
                }
                _ => {
                    bs_obj.remove("debugTransport");
                }
            }
        }
    }

    let now = now_iso();
    let ProfileMetadata { name, folder, tags, notes } = normalize_profile_metadata(payload, existing, &pid);
    let created_at = existing
        .and_then(|e| e.get("createdAt").and_then(Value::as_str))
        .map(String::from)
        .unwrap_or_else(|| now.clone());

    let legacy_source_id = payload
        .get("legacySourceId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| existing.and_then(|e| e.get("legacySourceId").and_then(Value::as_str)))
        .map(String::from);
    // Stable Intelligent Canvas seed of an identity that was moved between installations
    // (core-misc#4); see `crypto_ic::canvas_seed_for`.
    let canvas_seed = payload
        .get(CANVAS_SEED_KEY)
        .and_then(Value::as_str)
        .and_then(sanitize_canvas_seed)
        .or_else(|| {
            existing
                .and_then(|e| e.get(CANVAS_SEED_KEY).and_then(Value::as_str))
                .and_then(sanitize_canvas_seed)
        });

    let mut out = json!({
        "id": pid,
        "name": name,
        "folder": folder,
        "tags": tags,
        "notes": notes,
        "createdAt": created_at,
        "updatedAt": now,
        "fingerprint": fp,
        "spoofing": merged_spoof,
        "proxy": merged_proxy,
        "browserSettings": merged_browser,
    });
    if let Some(lid) = legacy_source_id {
        out["legacySourceId"] = json!(lid);
    }
    if let Some(seed) = canvas_seed {
        out[CANVAS_SEED_KEY] = json!(seed);
    }
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TablePagination {
    pub page_index: Option<usize>,
    pub page_size: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableSort {
    pub id: String,
    #[serde(default)]
    pub desc: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableColumnFilter {
    pub id: String,
    pub value: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableSearchRequest {
    pub pagination: Option<TablePagination>,
    #[serde(default)]
    pub sorting: Vec<TableSort>,
    #[serde(default)]
    pub column_filters: Vec<TableColumnFilter>,
    pub global_filter: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PagedResponse<T> {
    pub items: Vec<T>,
    pub total_count: usize,
    pub page_count: usize,
    pub page_index: usize,
    pub page_size: usize,
}

fn extract_profile_col_num(item: &Value, col: &str) -> Option<f64> {
    match col {
        "proxy.extra.port" | "proxy.port" | "proxyPort" => {
            item.pointer("/proxy/port").and_then(Value::as_f64)
        }
        "browser.major" | "browserMajor" => item
            .pointer("/fingerprint/browser/major")
            .and_then(Value::as_f64),
        _ => None,
    }
}

fn extract_profile_col_str(item: &Value, col: &str) -> String {
    match col {
        "id" => item.get("id").and_then(Value::as_str).unwrap_or("").to_string(),
        "name" => item.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
        "folderId" | "folder" => {
            let f = item
                .get("folder")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if f.is_empty() {
                "Default".to_string()
            } else {
                f.to_string()
            }
        }
        "storage" => item
            .get("storage")
            .and_then(Value::as_str)
            .unwrap_or("local")
            .to_string(),
        "createdAt" => item
            .get("createdAt")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "updatedAt" => item
            .get("updatedAt")
            .and_then(Value::as_str)
            .or_else(|| item.get("createdAt").and_then(Value::as_str))
            .unwrap_or("")
            .to_string(),
        // Never opened = "" (sorts last when descending, first when ascending).
        "lastOpenedAt" => item.get(LAST_OPENED_AT_KEY).and_then(Value::as_str).unwrap_or("").to_string(),
        "status.lifetimeState" | "status.state" | "lifetimeState" => item
            .pointer("/status/lifetimeState")
            .or_else(|| item.pointer("/status/state"))
            .and_then(Value::as_str)
            .unwrap_or("terminated")
            .to_ascii_lowercase(),
        "proxy.value" | "proxy.scheme" | "proxyScheme" => item
            .pointer("/proxy/scheme")
            .and_then(Value::as_str)
            .unwrap_or("none")
            .to_ascii_lowercase(),
        "proxy.extra.host" | "proxy.host" | "proxyHost" => item
            .pointer("/proxy/host")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "proxy.extra.port" | "proxy.port" | "proxyPort" => item
            .pointer("/proxy/port")
            .and_then(Value::as_u64)
            .map(|p| p.to_string())
            .unwrap_or_default(),
        "device.type" | "deviceType" => item
            .pointer("/fingerprint/device/type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "device.name" => item
            .pointer("/fingerprint/device/name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "os.family" | "osFamily" => item
            .pointer("/fingerprint/os/family")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "os.version" => item
            .pointer("/fingerprint/os/version")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "os.platform" => item
            .pointer("/fingerprint/os/platform")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "browser.product" | "browserProduct" => item
            .pointer("/fingerprint/browser/product")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "browser.major" | "browserMajor" => item
            .pointer("/fingerprint/browser/major")
            .and_then(Value::as_u64)
            .map(|v| v.to_string())
            .unwrap_or_default(),
        "browser.version" => item
            .pointer("/fingerprint/browser/version")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "language" => {
            let sp_l = item.pointer("/spoofing/language").and_then(Value::as_str).unwrap_or("");
            if !sp_l.is_empty() && !sp_l.eq_ignore_ascii_case("automatic") {
                sp_l.to_string()
            } else {
                item.pointer("/fingerprint/language")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            }
        }
        _ => String::new(),
    }
}

fn is_range_column(col: &str) -> bool {
    matches!(
        col,
        "createdAt"
            | "updatedAt"
            | "lastOpenedAt"
            | "browser.major"
            | "browserMajor"
            | "proxy.extra.port"
            | "proxy.port"
            | "proxyPort"
    )
}

/// RFC 3339 timestamp columns: their `[min, max]` range filter compares strings.
fn is_date_column(col: &str) -> bool {
    matches!(col, "createdAt" | "updatedAt" | "lastOpenedAt")
}

fn profile_matches_column_filter(item: &Value, col: &str, fval: &Value) -> bool {
    if col == "tags" {
        let tags: Vec<String> = item
            .get("tags")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        return match fval {
            Value::String(s) => {
                let q = s.trim().strip_prefix('#').unwrap_or(s.trim()).to_ascii_lowercase();
                q.is_empty() || tags.iter().any(|t| t.contains(&q))
            }
            Value::Array(arr) => {
                let wants: Vec<String> = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().strip_prefix('#').unwrap_or(s.trim()).to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect();
                wants.is_empty() || wants.iter().any(|w| tags.iter().any(|t| t == w))
            }
            _ => true,
        };
    }

    // Range filter `[min, max]` for date/numeric columns (supports single-sided `null` open bounds)
    if let Value::Array(arr) = fval {
        if is_range_column(col) && arr.len() == 2 && (arr[0].is_null() || arr[1].is_null() || arr[0].is_number() || arr[1].is_number() || is_date_column(col)) {
            if is_date_column(col) {
                let cur = extract_profile_col_str(item, col);
                let min_s = arr[0].as_str().filter(|s| !s.is_empty());
                let max_s = arr[1].as_str().filter(|s| !s.is_empty());
                // A never-opened profile has no last-opened time, so it matches no bounded range (it would
                // otherwise sort as "" and pass every `[null, max]` filter). createdAt/updatedAt are unchanged.
                if cur.is_empty() && col == "lastOpenedAt" && (min_s.is_some() || max_s.is_some()) {
                    return false;
                }
                if let Some(min_s) = min_s {
                    if cur.as_str() < min_s {
                        return false;
                    }
                }
                if let Some(max_s) = max_s {
                    if cur.as_str() > max_s {
                        return false;
                    }
                }
                return true;
            }
            if let Some(cur_n) = extract_profile_col_num(item, col) {
                if let Some(min_n) = arr[0].as_f64() {
                    if cur_n < min_n {
                        return false;
                    }
                }
                if let Some(max_n) = arr[1].as_f64() {
                    if cur_n > max_n {
                        return false;
                    }
                }
                return true;
            }
            return false;
        }
        // Multi-value OR (`any-of`) array filter
        let cur = extract_profile_col_str(item, col).to_ascii_lowercase();
        let non_null: Vec<String> = arr
            .iter()
            .filter_map(|v| match v {
                Value::String(s) => Some(s.trim().to_ascii_lowercase()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .filter(|s| !s.is_empty())
            .collect();
        if non_null.is_empty() {
            return true;
        }
        return non_null.iter().any(|w| cur == *w);
    }

    let cur = extract_profile_col_str(item, col).to_ascii_lowercase();
    match fval {
        Value::String(s) => {
            let q = s.trim().to_ascii_lowercase();
            if q.is_empty() {
                return true;
            }
            // Exact match for enumerated columns, substring match for free-text columns
            if matches!(
                col,
                "status.lifetimeState"
                    | "status.state"
                    | "lifetimeState"
                    | "proxy.value"
                    | "proxy.scheme"
                    | "proxyScheme"
                    | "device.type"
                    | "deviceType"
                    | "os.family"
                    | "osFamily"
                    | "browser.product"
                    | "browserProduct"
                    | "storage"
            ) {
                cur == q
            } else {
                cur.contains(&q)
            }
        }
        Value::Number(n) => cur == n.to_string(),
        _ => true,
    }
}

fn compare_profile_column(a: &Value, b: &Value, col: &str) -> Ordering {
    if let (Some(na), Some(nb)) = (
        extract_profile_col_num(a, col),
        extract_profile_col_num(b, col),
    ) {
        return na.partial_cmp(&nb).unwrap_or(Ordering::Equal);
    }
    extract_profile_col_str(a, col)
        .to_ascii_lowercase()
        .cmp(&extract_profile_col_str(b, col).to_ascii_lowercase())
}

#[derive(Clone)]
pub struct ProfileStore {
    pub config: EngineConfig,
    pub db_path: PathBuf,
}

impl ProfileStore {
    pub fn new(config: EngineConfig) -> Result<Self> {
        let db_path = config.data_dir.join("kameleo_local.db");
        let store = Self { config, db_path };
        store.init_db()?;
        Ok(store)
    }

    fn connect(&self) -> Result<Connection> {
        let con = Connection::open(&self.db_path)?;
        con.busy_timeout(std::time::Duration::from_secs(15))?;
        Ok(con)
    }

    fn init_db(&self) -> Result<()> {
        let mut con = self.connect()?;
        con.execute_batch(
            "PRAGMA journal_mode = WAL;\
             PRAGMA synchronous = NORMAL;\
             PRAGMA temp_store = MEMORY;\
             CREATE TABLE IF NOT EXISTS profiles (\
                id TEXT PRIMARY KEY,\
                name TEXT NOT NULL,\
                folder TEXT NOT NULL DEFAULT 'Default',\
                tags_json TEXT NOT NULL DEFAULT '[]',\
                notes TEXT NOT NULL DEFAULT '',\
                data_json TEXT NOT NULL,\
                created_at TEXT NOT NULL,\
                updated_at TEXT NOT NULL\
            )",
        )?;
        // Fatal: every profile read selects the column, so an engine without it could only answer 500s.
        Self::ensure_last_opened_column(&con)?;
        Self::ensure_ui_state_table(&con)?;
        Self::ensure_scripts_table(&con)?;
        if let Err(e) = self.migrate_case_variant_profile_ids(&mut con) {
            tracing::warn!("Profile ID case canonicalization migration failed: {e}");
        }
        Ok(())
    }

    /// One-time, idempotent schema upgrade (v2.1.3): add the nullable `last_opened_at` column to a `profiles`
    /// table created by an older version. `ADD COLUMN` without a default is a schema-only change (no table
    /// rewrite). Older engines keep working on the upgraded file: every INSERT they run names its 8 columns
    /// (the new one stays NULL), they only ever read `data_json`, and their recycle bin copies rows with
    /// `SELECT *` + a schema-filtered INSERT, so a downgrade/upgrade cycle keeps the value.
    fn ensure_last_opened_column(con: &Connection) -> Result<()> {
        let has_col = || -> rusqlite::Result<bool> {
            let mut stmt = con.prepare("PRAGMA table_info(profiles)")?;
            let names = stmt.query_map([], |r| r.get::<_, String>(1))?;
            for name in names {
                if name?.eq_ignore_ascii_case(LAST_OPENED_COLUMN) {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        if has_col()? {
            return Ok(());
        }
        if let Err(e) = con.execute_batch("ALTER TABLE profiles ADD COLUMN last_opened_at TEXT") {
            // Another engine process may have added it between the check and the ALTER.
            if !has_col().unwrap_or(false) {
                bail!("Could not add column {LAST_OPENED_COLUMN} to the profiles table: {e}");
            }
        }
        Ok(())
    }

    /// One-time migration for server-lifecycle#2: IDs used to be case-sensitive in SQLite while the
    /// data directories are case-insensitive on NTFS. Every stored ID is lowercased; when the
    /// lowercase ID is already taken (an alias pair that shared one directory), the alias gets a fresh
    /// UUID and an empty data directory (the shared data stays with the lowercase profile). The canvas
    /// seed of each migrated profile is pinned to its old ID so its canvas output does not change.
    fn migrate_case_variant_profile_ids(&self, con: &mut Connection) -> Result<usize> {
        let rows: Vec<(String, String)> = {
            let mut stmt = con.prepare("SELECT id, data_json FROM profiles WHERE id <> lower(id)")?;
            let mapped = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            mapped.collect::<rusqlite::Result<Vec<_>>>()?
        };
        if rows.is_empty() {
            return Ok(0);
        }
        let _commit = lock_ignoring_poison(&PROFILE_ID_COMMIT_LOCK);
        let mut migrated = 0usize;
        for (old_id, data_json) in rows {
            let Some(lower) = canonical_profile_id(&old_id) else {
                continue;
            };
            let lower_taken = con
                .query_row("SELECT 1 FROM profiles WHERE id = ?1", params![lower], |_| Ok(()))
                .optional()?
                .is_some();
            let new_id = if lower_taken { Uuid::new_v4().to_string() } else { lower.clone() };
            let mut prof: Value = serde_json::from_str(&data_json).unwrap_or_else(|_| json!({}));
            if !prof.is_object() {
                prof = json!({});
            }
            prof["id"] = json!(new_id);
            let has_seed = prof
                .get(CANVAS_SEED_KEY)
                .and_then(Value::as_str)
                .and_then(sanitize_canvas_seed)
                .is_some();
            if !has_seed {
                prof[CANVAS_SEED_KEY] = json!(old_id);
            }
            con.execute(
                "UPDATE profiles SET id = ?1, data_json = ?2 WHERE id = ?3",
                params![new_id, serde_json::to_string(&prof)?, old_id],
            )?;
            let root = &self.config.profiles_dir;
            let old_dir = root.join(&old_id);
            let new_dir = root.join(&new_id);
            if old_dir.is_dir() {
                let shares_lower_dir = lower_taken && same_existing_dir(&old_dir, &root.join(&lower));
                if !shares_lower_dir {
                    if let Err(e) = rename_with_retry(&old_dir, &new_dir) {
                        tracing::warn!(
                            "Could not rename profile directory {} -> {}: {e}",
                            old_dir.display(),
                            new_dir.display()
                        );
                    }
                }
            }
            if new_dir.is_dir() || fs::create_dir_all(new_dir.join("browser")).is_ok() {
                let _ = fs::write(new_dir.join("profile.json"), serde_json::to_string_pretty(&prof)?);
            }
            tracing::warn!("Migrated case-variant profile ID '{old_id}' -> '{new_id}'");
            migrated += 1;
        }
        Ok(migrated)
    }

    /// Data directory of a profile. Only canonical (lowercase) IDs are accepted: on NTFS `ABC` and
    /// `abc` are the same directory, so a case alias must never reach another profile's data.
    pub fn profile_dir(&self, profile_id: &str) -> Result<PathBuf> {
        // Strict ID validation (never silently strip characters which could collide with another profile!)
        let Some(canon) = lookup_profile_id(profile_id) else {
            bail!("Invalid profile ID: must be 1..64 lowercase ASCII alphanumeric, '-' or '_' characters");
        };
        Ok(self.config.profiles_dir.join(canon))
    }

    pub fn list_folders(&self) -> Result<Vec<String>> {
        let con = self.connect()?;
        let mut stmt = con.prepare("SELECT DISTINCT folder FROM profiles ORDER BY folder ASC")?;
        let mut rows = stmt.query([])?;
        let mut seen = std::collections::BTreeSet::new();
        while let Some(row) = rows.next()? {
            let f: String = row.get(0)?;
            let trimmed = f.trim();
            seen.insert(if trimmed.is_empty() {
                "Default".to_string()
            } else {
                trimmed.to_string()
            });
        }
        Ok(seen.into_iter().collect())
    }

    pub fn list_profiles(&self, query: &str, folder: &str, tag: &str) -> Result<Vec<Value>> {
        self.list_profiles_with_options(query, folder, tag, false)
    }

    pub fn list_profiles_with_options(
        &self,
        query: &str,
        folder: &str,
        tag: &str,
        folder_exact: bool,
    ) -> Result<Vec<Value>> {
        let con = self.connect()?;
        // One statement per row: `data_json` and the last-opened overlay are always read consistently.
        let mut stmt = con.prepare("SELECT data_json, last_opened_at FROM profiles ORDER BY created_at DESC")?;
        let mut rows = stmt.query([])?;
        let ql = query.trim().to_ascii_lowercase();
        let fl = folder.trim();
        let tl = tag.trim().to_ascii_lowercase();
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let raw: String = row.get(0)?;
            let Ok(mut item) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
            // Tolerant read: a non-text value acts as "never opened" instead of failing the whole list.
            apply_last_opened_at(&mut item, row.get::<_, Option<String>>(1).ok().flatten());
            if !fl.is_empty() && (folder_exact || !fl.eq_ignore_ascii_case("ALL")) {
                let raw_f = item
                    .get("folder")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .unwrap_or("");
                let eff_f = if raw_f.is_empty() { "Default" } else { raw_f };
                if eff_f != fl {
                    continue;
                }
            }
            if !tl.is_empty() {
                let has_tag = item
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .any(|t| t.to_ascii_lowercase() == tl)
                    })
                    .unwrap_or(false);
                if !has_tag {
                    continue;
                }
            }
            if !ql.is_empty() {
                let tags_str = item
                    .get("tags")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default();
                let hay = format!(
                    "{} {} {} {}",
                    item.get("id").and_then(Value::as_str).unwrap_or(""),
                    item.get("name").and_then(Value::as_str).unwrap_or(""),
                    item.get("notes").and_then(Value::as_str).unwrap_or(""),
                    tags_str
                )
                .to_ascii_lowercase();
                if !hay.contains(&ql) {
                    continue;
                }
            }
            out.push(item);
        }
        Ok(out)
    }

    /// Official Kameleo `v5.5.0` compatible server-side table search, filtering, sorting, and pagination
    /// (`POST /api/profiles/search` — TanStack Table `TableRequest` / `PagedResponse<T>` schema).
    pub fn search_profiles(
        &self,
        req: &TableSearchRequest,
        live_status: &HashMap<String, Value>,
    ) -> Result<PagedResponse<Value>> {
        let mut items = self.list_profiles("", "", "")?;
        // 1. Merge real-time running state before filtering/sorting
        for item in &mut items {
            let pid = item.get("id").and_then(Value::as_str).unwrap_or("");
            if let Some(rt) = live_status.get(pid) {
                let mut st = rt.clone();
                st["lifetimeState"] = json!("running");
                item["status"] = st;
            } else {
                item["status"] = json!({"state": "Terminated", "lifetimeState": "terminated"});
            }
        }

        // 2. Apply `globalFilter` (strip leading `#` to support official `#tag` search)
        if let Some(ref gf) = req.global_filter {
            let raw = gf.trim();
            let clean = raw.strip_prefix('#').unwrap_or(raw).trim().to_ascii_lowercase();
            let tag_only = raw.starts_with('#');
            if !clean.is_empty() {
                items.retain(|item| {
                    let tags = item
                        .get("tags")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    if tag_only {
                        return tags.contains(&clean);
                    }
                    let hay = format!(
                        "{} {} {} {} {} {} {} {}",
                        item.get("id").and_then(Value::as_str).unwrap_or(""),
                        item.get("name").and_then(Value::as_str).unwrap_or(""),
                        item.get("folder").and_then(Value::as_str).unwrap_or(""),
                        item.get("notes").and_then(Value::as_str).unwrap_or(""),
                        item.pointer("/proxy/host").and_then(Value::as_str).unwrap_or(""),
                        item.pointer("/fingerprint/os/family").and_then(Value::as_str).unwrap_or(""),
                        item.pointer("/fingerprint/browser/product").and_then(Value::as_str).unwrap_or(""),
                        tags
                    )
                    .to_ascii_lowercase();
                    hay.contains(&clean)
                });
            }
        }

        // 3. Apply `columnFilters` across all 19 official `v5.5.0` columns
        for flt in &req.column_filters {
            let col = flt.id.trim();
            if col.is_empty() || flt.value.is_null() {
                continue;
            }
            items.retain(|item| profile_matches_column_filter(item, col, &flt.value));
        }

        // 4. Multi-column sorting (tags is a collection and skipped per v5.5.0 spec)
        if !req.sorting.is_empty() {
            items.sort_by(|a, b| {
                for s in &req.sorting {
                    if s.id.eq_ignore_ascii_case("tags") {
                        continue;
                    }
                    let ord = compare_profile_column(a, b, &s.id);
                    let ord = if s.desc { ord.reverse() } else { ord };
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                Ordering::Equal
            });
        }

        // 5. Paginate with safe upper cap (`1..=500`)
        let page_size = req
            .pagination
            .as_ref()
            .and_then(|p| p.page_size)
            .unwrap_or(20)
            .clamp(1, 500);
        let page_index = req
            .pagination
            .as_ref()
            .and_then(|p| p.page_index)
            .unwrap_or(0);
        let total_count = items.len();
        let page_count = if total_count == 0 {
            0
        } else {
            total_count.div_ceil(page_size)
        };
        let start = page_index.saturating_mul(page_size).min(total_count);
        let end = start.saturating_add(page_size).min(total_count);
        let page_items = items[start..end].to_vec();

        Ok(PagedResponse {
            items: page_items,
            total_count,
            page_count,
            page_index,
            page_size,
        })
    }

    pub fn get_profile(&self, profile_id: &str) -> Result<Option<Value>> {
        let Some(pid) = lookup_profile_id(profile_id) else {
            return Ok(None);
        };
        let con = self.connect()?;
        let mut stmt = con.prepare(
            "SELECT data_json, last_opened_at FROM profiles WHERE lower(id) = ?1 ORDER BY (id = ?1) DESC LIMIT 1",
        )?;
        let mut rows = stmt.query(params![pid])?;
        if let Some(row) = rows.next()? {
            let raw: String = row.get(0)?;
            let mut prof: Value = serde_json::from_str(&raw)?;
            // Tolerant read: a non-text value acts as "never opened" instead of failing the request.
            apply_last_opened_at(&mut prof, row.get::<_, Option<String>>(1).ok().flatten());
            return Ok(Some(prof));
        }
        Ok(None)
    }

    /// Stamp the server-owned "last opened" time ([`LAST_OPENED_AT_KEY`]) of a profile whose browser was just
    /// launched. ONE autocommit `UPDATE` of the `last_opened_at` column only: it never reads or rewrites
    /// `data_json` / `profile.json` and never touches `updated_at` (最后更新 keeps its meaning). Because no other
    /// writer touches that column and nothing is read-modified-written, a metadata-only edit running at the same
    /// time (allowed during a start) can neither lose this stamp nor be lost by it; SQLite (WAL) serializes the
    /// two statements. Returns whether a row was stamped (`false` for an unknown or non-canonical id).
    pub fn record_profile_opened(&self, profile_id: &str) -> Result<bool> {
        let Some(pid) = lookup_profile_id(profile_id) else {
            return Ok(false);
        };
        let con = self.connect()?;
        let n = con.execute(
            "UPDATE profiles SET last_opened_at = ?1 WHERE lower(id) = ?2",
            params![now_iso(), pid],
        )?;
        Ok(n > 0)
    }

    fn profile_row_exists(con: &Connection, canon_id: &str) -> Result<bool> {
        Ok(con
            .query_row(
                "SELECT 1 FROM profiles WHERE lower(id) = ?1 LIMIT 1",
                params![canon_id],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Fail unless `pid` is free: no row (case-insensitively) and no data directory on disk other than the
    /// row-less leftover of a deleted profile (marked [`PENDING_DELETE_MARKER`]). Returns whether such a
    /// leftover is in the way; only [`Self::lock_commit_with_id_free`] (commit lock held) moves it, so a
    /// concurrent commit is never touched.
    fn ensure_profile_id_available(&self, con: &Connection, pid: &str, pdir: &Path) -> Result<bool> {
        if Self::profile_row_exists(con, pid)? {
            return Err(ProfileIdConflict(format!(
                "Profile ID '{pid}' already exists (profile IDs are case-insensitive)"
            ))
            .into());
        }
        if fs::symlink_metadata(pdir).is_ok() {
            if pdir.join(PENDING_DELETE_MARKER).exists() {
                return Ok(true);
            }
            return Err(ProfileIdConflict(format!(
                "Profile ID '{pid}' is unavailable: a data directory with this ID still exists on disk"
            ))
            .into());
        }
        Ok(false)
    }

    /// Take `PROFILE_ID_COMMIT_LOCK` to commit `pid`, with `pid` free ([`Self::ensure_profile_id_available`]).
    /// The row-less leftover of a deleted same-ID profile in the way is moved aside under the lock and
    /// removed by `deferred` once the lock is released ([`clear_marked_leftover`]); the global lock is never
    /// held while a profile's worth of files is deleted.
    fn lock_commit_with_id_free(
        &self,
        con: &Connection,
        pid: &str,
        pdir: &Path,
        deferred: &mut DeferredRemoval,
    ) -> Result<CommitGuard> {
        let busy = || {
            anyhow::Error::from(ProfileIdConflict(format!(
                "Profile ID '{pid}' is unavailable: a data directory with this ID still exists on disk \
                 (the files of a deleted profile with this ID are still in use; retry in a moment)"
            )))
        };
        let mut in_place_done = false;
        loop {
            let commit = lock_commit_for_id(pid).ok_or_else(busy)?;
            if !self.ensure_profile_id_available(con, pid, pdir)? {
                return Ok(commit);
            }
            match clear_marked_leftover(commit, pid, pdir, &mut in_place_done, deferred) {
                LeftoverCleared::Yes(commit) => return Ok(commit),
                LeftoverCleared::Retry => {}
                LeftoverCleared::No => return Err(busy()),
            }
        }
    }

    pub fn create_profile(&self, payload: &Value) -> Result<Value> {
        self.create_profile_with_data(payload, TimezoneCheck::Request, |_, _| Ok(()))
    }

    /// Create a profile whose data directory is fully assembled in a private staging directory
    /// first (`populate` receives the staging directory and the normalized profile). Only then is the
    /// directory moved into place and the row inserted, so a row never exists without its data, a
    /// half-copied profile can never be started/updated/deleted, and a failure leaves nothing behind
    /// (server-lifecycle#3).
    fn create_profile_with_data<F>(&self, payload: &Value, tz_check: TimezoneCheck, populate: F) -> Result<Value>
    where
        F: FnOnce(&Path, &Value) -> Result<()>,
    {
        validate_profile_input(payload)?;
        let mut payload = payload.clone();
        if let Some(raw_id) = payload.get("id").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            let Some(canon) = canonical_profile_id(raw_id) else {
                bail!("Invalid profile ID: must be 1..64 ASCII alphanumeric, '-' or '_' characters");
            };
            if is_reserved_profile_id(&canon) {
                bail!(
                    "Invalid profile ID '{canon}': reserved by the API (static /api/profiles/{canon} route)"
                );
            }
            payload["id"] = json!(canon);
        }
        let kernel_id = payload.pointer("/browserSettings/kernelId").and_then(Value::as_str);
        let browser_product = payload
            .get("browserProduct")
            .and_then(Value::as_str)
            .or_else(|| payload.pointer("/fingerprint/browser/product").and_then(Value::as_str))
            .unwrap_or("chrome");
        let (k_major, k_full) =
            detect_active_kernel_version_for_product(&self.config, browser_product, kernel_id);
        let prof = normalize_profile_payload_with_version(
            &payload,
            self.config.c_db_path.as_deref(),
            None,
            k_major,
            &k_full,
        );
        validate_effective_proxy(&prof["proxy"])?;
        match tz_check {
            TimezoneCheck::Skip => {}
            TimezoneCheck::ManualOnly => validate_spoofing_timezone(&prof)?,
            TimezoneCheck::Request => validate_spoofing_timezone_request(&payload, &prof)?,
        }
        let pid = prof["id"].as_str().unwrap_or_default().to_string();
        let pdir = self.profile_dir(&pid)?;
        // Duplicate / invalid IDs fail cleanly before anything is written.
        let con = self.connect()?;
        self.ensure_profile_id_available(&con, &pid, &pdir)?;

        let mut staging = StagingDir::create(&self.config.profiles_dir)?;
        let is_ff = prof
            .pointer("/fingerprint/browser/product")
            .and_then(Value::as_str)
            .map(|s| s.eq_ignore_ascii_case("firefox"))
            .unwrap_or(false);
        if is_ff {
            fs::create_dir_all(staging.path.join("browser"))?;
        } else {
            fs::create_dir_all(staging.path.join("browser").join("Default"))?;
        }
        fs::write(staging.path.join("profile.json"), serde_json::to_string_pretty(&prof)?)?;
        populate(&staging.path, &prof)?;

        // Declared before the guard, so a deleted same-ID leftover moved aside is removed after the lock is released.
        let mut leftover = DeferredRemoval::default();
        let _commit = self.lock_commit_with_id_free(&con, &pid, &pdir, &mut leftover)?;
        rename_with_retry(&staging.path, &pdir)?;
        staging.committed = true;
        if let Err(err) = con.execute(
            "INSERT INTO profiles (id, name, folder, tags_json, notes, data_json, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                pid,
                prof["name"].as_str().unwrap_or(""),
                prof["folder"].as_str().unwrap_or("Default"),
                serde_json::to_string(&prof["tags"])?,
                prof["notes"].as_str().unwrap_or(""),
                serde_json::to_string(&prof)?,
                prof["createdAt"].as_str().unwrap_or(""),
                prof["updatedAt"].as_str().unwrap_or(""),
            ],
        ) {
            // We hold the commit lock and the directory did not exist before the rename: it is ours.
            let _ = fs::remove_dir_all(&pdir);
            return Err(err.into());
        }
        Ok(prof)
    }

    pub fn update_profile(&self, profile_id: &str, payload: &Value) -> Result<Option<Value>> {
        validate_profile_input(payload)?;
        let Some(pid) = lookup_profile_id(profile_id) else {
            return Ok(None);
        };
        let Some(existing) = self.get_profile(&pid)? else {
            return Ok(None);
        };
        let mut merged = payload.clone();
        if let Some(obj) = merged.as_object_mut() {
            obj.insert("id".into(), Value::String(pid.clone()));
        }
        let kernel_id = merged
            .pointer("/browserSettings/kernelId")
            .or_else(|| existing.pointer("/browserSettings/kernelId"))
            .and_then(Value::as_str);
        let browser_product = merged
            .get("browserProduct")
            .and_then(Value::as_str)
            .or_else(|| merged.pointer("/fingerprint/browser/product").and_then(Value::as_str))
            .or_else(|| existing.pointer("/fingerprint/browser/product").and_then(Value::as_str))
            .unwrap_or("chrome");
        let (k_major, k_full) =
            detect_active_kernel_version_for_product(&self.config, browser_product, kernel_id);
        let prof = normalize_profile_payload_with_version(
            &merged,
            self.config.c_db_path.as_deref(),
            Some(&existing),
            k_major,
            &k_full,
        );
        validate_effective_proxy(&prof["proxy"])?;
        // Only when the request touches the timezone, so a profile stored before this validation
        // existed can still be renamed/moved without first fixing its timezone.
        if payload.pointer("/spoofing/timezone").is_some() {
            validate_spoofing_timezone_request(payload, &prof)?;
        }
        let pdir = self.profile_dir(&pid)?;
        fs::create_dir_all(&pdir)?;
        fs::write(pdir.join("profile.json"), serde_json::to_string_pretty(&prof)?)?;

        let con = self.connect()?;
        con.execute(
            "UPDATE profiles SET name=?1, folder=?2, tags_json=?3, notes=?4, data_json=?5, updated_at=?6 WHERE lower(id)=?7",
            params![
                prof["name"].as_str().unwrap_or(""),
                prof["folder"].as_str().unwrap_or("Default"),
                serde_json::to_string(&prof["tags"])?,
                prof["notes"].as_str().unwrap_or(""),
                serde_json::to_string(&prof)?,
                prof["updatedAt"].as_str().unwrap_or(""),
                pid,
            ],
        )?;
        // What was written is clean (normalize keeps a fixed key list, so a client `lastOpenedAt` is dropped);
        // the response carries the stored value. The caller's offline-op guard excludes a start, so `existing`
        // holds the current column value.
        let mut prof = prof;
        apply_last_opened_at(
            &mut prof,
            existing.get(LAST_OPENED_AT_KEY).and_then(Value::as_str).map(String::from),
        );
        Ok(Some(prof))
    }

    /// Metadata-only update of `name` / `notes` / `tags` / `folder` ([`RUNNING_EDITABLE_FIELDS`]), the one write
    /// allowed while the profile runs. Any other key is refused. Everything else in the stored profile
    /// (fingerprint, proxy, spoofing, browser settings, ...) is kept as stored instead of being re-normalized, and
    /// the profile dir is never created. Callers hold `BrowserRuntimeManager::try_lock_for_metadata_op` so the
    /// edit cannot race a delete / recycle-bin move / full update of the same profile. A start of the same profile
    /// may run concurrently: its "last opened" stamp is a separate column ([`Self::record_profile_opened`]) that
    /// this write never names, so neither write can lose the other. The response shows the value read just
    /// before this write (a stamp landing in between appears on the next read).
    pub fn update_profile_metadata(&self, profile_id: &str, payload: &Value) -> Result<Option<Value>> {
        let Some(obj) = payload.as_object() else {
            bail!("Invalid profile update: expected a JSON object");
        };
        if let Some(bad) = obj.keys().find(|k| !RUNNING_EDITABLE_FIELDS.contains(&k.as_str())) {
            bail!("Field '{bad}' cannot be changed by a metadata-only update (allowed: name, notes, tags, folder)");
        }
        let Some(pid) = lookup_profile_id(profile_id) else {
            return Ok(None);
        };
        let Some(mut prof) = self.get_profile(&pid)? else {
            return Ok(None);
        };
        let ProfileMetadata { name, folder, tags, notes } = normalize_profile_metadata(payload, Some(&prof), &pid);
        let Some(map) = prof.as_object_mut() else {
            bail!("Stored profile {pid} is not a JSON object");
        };
        // The read overlay is never written into data_json / profile.json (the column is its only home).
        let last_opened = map.remove(LAST_OPENED_AT_KEY);
        map.insert("name".into(), Value::String(name));
        map.insert("folder".into(), Value::String(folder));
        map.insert("tags".into(), tags);
        map.insert("notes".into(), Value::String(notes));
        map.insert("updatedAt".into(), Value::String(now_iso()));

        let pdir = self.profile_dir(&pid)?;
        if pdir.is_dir() {
            fs::write(pdir.join("profile.json"), serde_json::to_string_pretty(&prof)?)?;
        }
        let con = self.connect()?;
        let changed = con.execute(
            "UPDATE profiles SET name=?1, folder=?2, tags_json=?3, notes=?4, data_json=?5, updated_at=?6 WHERE lower(id)=?7",
            params![
                prof["name"].as_str().unwrap_or(""),
                prof["folder"].as_str().unwrap_or("Default"),
                serde_json::to_string(&prof["tags"])?,
                prof["notes"].as_str().unwrap_or(""),
                serde_json::to_string(&prof)?,
                prof["updatedAt"].as_str().unwrap_or(""),
                pid,
            ],
        )?;
        if changed == 0 {
            return Ok(None);
        }
        if let Some(v) = last_opened {
            prof[LAST_OPENED_AT_KEY] = v;
        }
        Ok(Some(prof))
    }

    pub fn delete_profile(&self, profile_id: &str) -> Result<bool> {
        Ok(self.delete_profile_ex(profile_id)?.deleted)
    }

    /// Delete a profile row and its data directory (server-lifecycle#6).
    ///
    /// Crash-safe ordering: the data directory is durably marked as a pending deletion
    /// ([`PENDING_DELETE_MARKER`]) BEFORE the row is deleted, and the removal deletes the marker only after
    /// everything else (see [`remove_pending_delete_dir`]). Whenever the engine dies, a row-less
    /// `profiles/<id>` holding the deleted profile's data is therefore always marked, so trash restore /
    /// startup reconciliation never adopt it and [`Self::purge_pending_deletions`] finishes the job. A crash
    /// before the row deletion leaves the live profile with a stale marker, which the recycle bin clears
    /// (it only matters for row-less directories).
    ///
    /// The directory is first moved aside to `profiles/.trash-<id>-<rand>` and removed from there without the
    /// global commit lock (see [`Self::remove_profile_dir_or_park`]); if files stay locked, what is left stays
    /// there (or marked in place) and `cleanup_pending` is reported. The data is never left behind silently
    /// and a profile later created with the same ID never inherits it.
    pub fn delete_profile_ex(&self, profile_id: &str) -> Result<DeleteOutcome> {
        let Some(pid) = lookup_profile_id(profile_id) else {
            return Ok(DeleteOutcome::default());
        };
        let con = self.connect()?;
        if !Self::profile_row_exists(&con, &pid)? {
            return Ok(DeleteOutcome::default());
        }
        let pdir = self.config.profiles_dir.join(&pid);
        // Mark (or, for a stray junction / symlink / file, remove the link entry itself) BEFORE the row goes.
        let marked = match mark_pending_delete(&pdir) {
            Ok(m) => m,
            Err(_) if fs::symlink_metadata(&pdir).is_ok_and(|md| !md.is_dir()) => {
                remove_entry_no_follow(&pdir).map_err(|e| {
                    anyhow!("Profile {pid}: could not remove the link at {} ({e}); nothing was deleted", pdir.display())
                })?;
                MarkOutcome::NoDir
            }
            Err(e) => bail!(
                "Profile {pid}: could not mark its data directory {} for deletion ({e}); nothing was deleted",
                pdir.display()
            ),
        };
        let unmark_if_ours = || {
            if marked == MarkOutcome::Created {
                let _ = clear_pending_delete_marker(&pdir);
            }
        };
        if delete_crashes_at(DeleteCrashPoint::AfterMark) {
            return Ok(DeleteOutcome::default());
        }
        let affected = match con.execute("DELETE FROM profiles WHERE lower(id) = ?1", params![pid]) {
            Ok(n) => n,
            Err(e) => {
                unmark_if_ours();
                return Err(e.into());
            }
        };
        // Only touch the directory for a row that was really deleted, and never while another row
        // (live or case alias) still maps to the same case-insensitive directory (trash.rs, F3).
        if affected == 0 || trash::profile_dir_still_owned(&con, &pid) {
            if trash::profile_dir_still_owned(&con, &pid) {
                unmark_if_ours();
            }
            return Ok(DeleteOutcome { deleted: affected > 0, cleanup_pending: false });
        }
        if delete_crashes_at(DeleteCrashPoint::AfterRowDelete) {
            return Ok(DeleteOutcome { deleted: true, cleanup_pending: true });
        }
        let cleanup_pending = !self.remove_profile_dir_or_park(&con, &pid, &pdir);
        Ok(DeleteOutcome { deleted: affected > 0, cleanup_pending })
    }

    /// Whether `pdir` is still the leftover of the profile `pid` that [`Self::delete_profile_ex`] just deleted.
    /// Must be called with `PROFILE_ID_COMMIT_LOCK` held: every same-id create / restore moves its directory
    /// into place and inserts its row under that lock, so a row-less `profiles/<id>` seen under the lock is
    /// necessarily the deleted profile's data, and a row means the id now belongs to a NEW profile.
    fn deleted_leftover_present(con: &Connection, pid: &str, pdir: &Path) -> bool {
        fs::symlink_metadata(pdir).is_ok() && !trash::profile_dir_still_owned(con, pid)
    }

    /// Remove the (marked) `pdir`; returns true when nothing of the deleted profile is left of it (directly
    /// or as a trash directory).
    ///
    /// Only the fast part runs under the GLOBAL `PROFILE_ID_COMMIT_LOCK`: re-check that `profiles/<id>` is
    /// still the deleted profile's leftover ([`Self::deleted_leftover_present`]) and move it aside to a unique
    /// `.trash-*` name ([`park_pending_delete_dir`]). The (possibly huge) removal runs after the lock is
    /// released, so creates / imports / restores of other IDs never wait for it. When the directory cannot
    /// be moved (a file in it is open), what can be removed is removed in place with the lock released and
    /// the ID registered in [`CommitState::removing_in_place`], so a same-ID create waits instead of
    /// committing into it. Between attempts nothing is registered: a same-ID create may then move the
    /// leftover aside itself and commit its own new directory, which this delete never removes, marks or parks.
    fn remove_profile_dir_or_park(&self, con: &Connection, pid: &str, pdir: &Path) -> bool {
        const ATTEMPTS: u64 = 5;
        for attempt in 0..ATTEMPTS {
            // `None`: another removal of this ID's data has been running for minutes; it owns the cleanup now.
            let Some(commit) = lock_commit_for_id(pid) else {
                return false;
            };
            if !Self::deleted_leftover_present(con, pid, pdir) {
                return true;
            }
            match park_pending_delete_dir(pdir, pid) {
                Ok(parked) => {
                    drop(commit);
                    if delete_crashes_at(DeleteCrashPoint::AfterPark) {
                        return false;
                    }
                    if remove_parked_dir(&parked, ATTEMPTS) {
                        return true;
                    }
                    tracing::warn!(
                        "Profile {pid}: data directory is still in use; moved to {} for deferred cleanup",
                        parked.display()
                    );
                    return false;
                }
                Err(_) if fs::symlink_metadata(pdir).is_err() => return true,
                Err(_) => {}
            }
            match remove_pending_delete_dir_unlocked(commit, pid, pdir) {
                Ok(()) => return true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
                Err(_) => {}
            }
            delete_retry_hook(attempt);
            if attempt + 1 < ATTEMPTS {
                std::thread::sleep(Duration::from_millis(50 * (attempt + 1)));
            }
        }
        let Some(_commit) = lock_commit_for_id(pid) else {
            return false;
        };
        if !Self::deleted_leftover_present(con, pid, pdir) {
            return true;
        }
        // Whatever is left keeps (or gets back) its marker: restore / reconciliation never adopt it, and
        // `purge_pending_deletions` or the next same-ID create removes it.
        let _ = mark_pending_delete(pdir);
        tracing::warn!(
            "Profile {pid}: data directory {} is still in use and could not be moved; marked for deferred cleanup",
            pdir.display()
        );
        false
    }

    /// Retry the cleanup of data left behind by [`Self::delete_profile_ex`] (`.trash-*` directories,
    /// and marked directories that have no profile row) and of staging directories orphaned by an
    /// interrupted duplicate/import. Meant to run at engine startup; safe to call at any time.
    /// Returns the number of directories removed.
    pub fn purge_pending_deletions(&self) -> Result<usize> {
        let root = &self.config.profiles_dir;
        let Ok(rd) = fs::read_dir(root) else {
            return Ok(0);
        };
        let inflight: Vec<PathBuf> = lock_ignoring_poison(&INFLIGHT_STAGING_DIRS).clone();
        let con = self.connect()?;
        let mut removed = 0usize;
        // Snapshot first: directories are moved aside to `.trash-*` while this runs.
        let entries: Vec<fs::DirEntry> = rd.flatten().collect();
        for entry in entries {
            // `DirEntry::file_type` does not follow symlinks/junctions: those are never touched.
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let purge = if name.starts_with(TRASH_DIR_PREFIX) {
                true
            } else if name.starts_with(STAGING_DIR_PREFIX) {
                !inflight.iter().any(|p| p == &path)
            } else if path.join(PENDING_DELETE_MARKER).exists() {
                match canonical_profile_id(&name) {
                    Some(id) => !Self::profile_row_exists(&con, &id).unwrap_or(true),
                    None => false,
                }
            } else {
                false
            };
            if !purge {
                continue;
            }
            let ok = if name.starts_with(TRASH_DIR_PREFIX) || name.starts_with(STAGING_DIR_PREFIX) {
                fs::remove_dir_all(&path).is_ok()
            } else {
                let Some(id) = canonical_profile_id(&name) else {
                    continue;
                };
                // Re-check under the commit lock (a create with this ID may have just replaced it) and skip an
                // ID whose data another thread is removing in place right now. Only the move aside runs under
                // the GLOBAL lock; the removal itself runs after it is released.
                let Some(commit) = lock_commit_for_id_within(&id, Duration::ZERO) else {
                    continue;
                };
                let still_orphaned = path.join(PENDING_DELETE_MARKER).exists()
                    && !Self::profile_row_exists(&con, &id).unwrap_or(true);
                if !still_orphaned {
                    continue;
                }
                match park_pending_delete_dir(&path, &id) {
                    Ok(parked) => {
                        drop(commit);
                        remove_parked_dir(&parked, 1)
                    }
                    Err(_) => {
                        remove_pending_delete_dir_unlocked(commit, &id, &path).is_ok()
                            || fs::symlink_metadata(&path).is_err()
                    }
                }
            };
            if ok {
                removed += 1;
            }
        }
        Ok(removed)
    }

    pub fn duplicate_profile(&self, profile_id: &str, new_name: Option<&str>) -> Result<Option<Value>> {
        let Some(src_id) = lookup_profile_id(profile_id) else {
            return Ok(None);
        };
        let Some(mut clone) = self.get_profile(&src_id)? else {
            return Ok(None);
        };
        let new_id = Uuid::new_v4().to_string();
        let src_name = clone["name"].as_str().unwrap_or("Profile").to_string();
        let now = now_iso();
        clone["id"] = json!(new_id);
        clone["name"] = json!(new_name.unwrap_or(&format!("{src_name} (Copy)")));
        clone["createdAt"] = json!(now);
        clone["updatedAt"] = json!(now);
        // A duplicate is a NEW identity: it must not reuse the source's Intelligent Canvas seed, so
        // it falls back to its own fresh ID (core-misc#4). It has never been opened either (a copy is not an
        // open; normalize would drop the server-owned key anyway).
        if let Some(obj) = clone.as_object_mut() {
            obj.remove(CANVAS_SEED_KEY);
            obj.remove(LAST_OPENED_AT_KEY);
        }

        let src_dir = self.profile_dir(&src_id)?;
        // The source profile was validated when it was stored; do not re-reject it here.
        let created = self.create_profile_with_data(&clone, TimezoneCheck::Skip, |stage, _prof| {
            let src_browser = src_dir.join("browser");
            if src_browser.exists() {
                let dst_browser = stage.join("browser");
                let _ = fs::remove_dir_all(&dst_browser);
                copy_dir_recursive(&src_browser, &dst_browser)?;
            }
            let src_pending = src_dir.join(crate::cookies::PENDING_SESSION_COOKIES_FILE);
            if src_pending.is_file() {
                fs::copy(&src_pending, stage.join(crate::cookies::PENDING_SESSION_COOKIES_FILE))?;
            }
            Ok(())
        })?;
        Ok(Some(created))
    }

    /// Files of `<profile>/browser` that an export ships, as `(path, archive name)`, in walk order
    /// (same rules as before: links inside the tree are not followed, disposable caches and cookie DBs
    /// moved aside as untrusted are skipped).
    fn export_browser_files(pdir: &Path) -> Vec<(PathBuf, String)> {
        let browser_dir = pdir.join("browser");
        let mut out = Vec::new();
        if !browser_dir.exists() {
            return out;
        }
        let mut it = WalkDir::new(&browser_dir).into_iter();
        while let Some(Ok(entry)) = it.next() {
            let Ok(rel_browser) = entry.path().strip_prefix(&browser_dir) else {
                continue;
            };
            if !rel_browser.as_os_str().is_empty() && is_disposable_browser_cache_path(rel_browser) {
                if entry.file_type().is_dir() {
                    it.skip_current_dir();
                }
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            // Never ship a cookie DB that was moved aside as untrusted.
            if entry
                .file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(crate::cookies::UNTRUSTED_COOKIE_DB_SUFFIX)
            {
                continue;
            }
            if let Ok(rel) = entry.path().strip_prefix(pdir) {
                out.push((entry.path().to_path_buf(), rel.to_string_lossy().replace('\\', "/")));
            }
        }
        out
    }

    /// Cheap pre-flight for an export (server-lifecycle#4): number of archive entries and their total
    /// uncompressed size, from file metadata only, with exactly the export's walk rules. Lets the API
    /// refuse a profile that could never be re-imported BEFORE reading gigabytes into memory.
    pub fn export_size_estimate(&self, profile_id: &str) -> Result<(usize, u64)> {
        let prof = self
            .get_profile(profile_id)?
            .ok_or_else(|| anyhow!("Profile {profile_id} not found"))?;
        let pdir = self.profile_dir(profile_id)?;
        let mut entries = 1usize;
        // profile.json is limited separately on import (not part of the data total).
        let _ = prof;
        let mut total = 0u64;
        let pending_path = pdir.join(crate::cookies::PENDING_SESSION_COOKIES_FILE);
        if let Ok(md) = fs::metadata(&pending_path) {
            if md.is_file() {
                entries += 1;
                total = total.saturating_add(md.len());
            }
        }
        for (path, _) in Self::export_browser_files(&pdir) {
            entries += 1;
            total = total.saturating_add(fs::metadata(&path).map(|m| m.len()).unwrap_or(0));
        }
        Ok((entries, total))
    }

    pub fn export_profile_zip_bytes(&self, profile_id: &str) -> Result<Vec<u8>> {
        let mut prof = self
            .get_profile(profile_id)?
            .ok_or_else(|| anyhow!("Profile {profile_id} not found"))?;
        // Privacy: the last-opened time is usage history of THIS installation; archives handed to other
        // people never carry it.
        if let Some(m) = prof.as_object_mut() {
            m.remove(LAST_OPENED_AT_KEY);
        }
        let pdir = self.profile_dir(profile_id)?;
        let mut cursor = std::io::Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            zw.start_file("profile.json", opts)?;
            zw.write_all(serde_json::to_string_pretty(&prof)?.as_bytes())?;

            let pending_path = pdir.join(crate::cookies::PENDING_SESSION_COOKIES_FILE);
            if pending_path.is_file() {
                if let Ok(bytes) = fs::read(&pending_path) {
                    zw.start_file(crate::cookies::PENDING_SESSION_COOKIES_FILE, opts)?;
                    zw.write_all(&bytes)?;
                }
            }

            // Files are streamed into the archive (no whole-file read into memory first).
            for (path, arc) in Self::export_browser_files(&pdir) {
                if let Ok(mut f) = File::open(&path) {
                    zw.start_file(arc, opts)?;
                    std::io::copy(&mut f, &mut zw)?;
                }
            }
            zw.finish()?;
        }
        Ok(cursor.into_inner())
    }

    pub fn import_profile_zip_bytes(&self, zip_bytes: &[u8]) -> Result<Value> {
        const MAX_ENTRIES: usize = IMPORT_MAX_ENTRIES;
        const MAX_PROFILE_JSON_BYTES: u64 = IMPORT_MAX_PROFILE_JSON_BYTES;
        const MAX_TOTAL_UNCOMPRESSED: u64 = IMPORT_MAX_TOTAL_UNCOMPRESSED;

        let reader = std::io::Cursor::new(zip_bytes);
        let mut za = ZipArchive::new(reader)?;
        if za.len() > MAX_ENTRIES {
            bail!("Profile archive has too many entries ({} > {MAX_ENTRIES})", za.len());
        }
        let mut prof: Value = {
            let f = za.by_name("profile.json")?;
            let mut s = String::new();
            let mut limited = f.take(MAX_PROFILE_JSON_BYTES + 1);
            limited.read_to_string(&mut s)?;
            if s.len() as u64 > MAX_PROFILE_JSON_BYTES {
                bail!("profile.json exceeds 4 MB safety limit");
            }
            let parsed: Value = serde_json::from_str(&s)?;
            if !parsed.is_object() {
                bail!("profile.json must be a JSON object");
            }
            parsed
        };
        // The imported identity keeps its Intelligent Canvas even though it gets a new ID: pin the
        // seed to the original profile's seed (or, for older exports, its original ID).
        let original_canvas_seed = prof
            .get(CANVAS_SEED_KEY)
            .and_then(Value::as_str)
            .and_then(sanitize_canvas_seed)
            .or_else(|| prof.get("id").and_then(Value::as_str).and_then(sanitize_canvas_seed));
        let new_id = Uuid::new_v4().to_string();
        let now = now_iso();
        prof["id"] = json!(new_id);
        prof["createdAt"] = json!(now);
        prof["updatedAt"] = json!(now);
        sanitize_imported_profile(&mut prof);
        match original_canvas_seed {
            Some(seed) => prof[CANVAS_SEED_KEY] = json!(seed),
            None => {
                if let Some(obj) = prof.as_object_mut() {
                    obj.remove(CANVAS_SEED_KEY);
                }
            }
        }

        self.create_profile_with_data(&prof, TimezoneCheck::ManualOnly, |stage, created| {
            let pdir = stage.canonicalize()?;
            let mut total_written: u64 = 0;
            for i in 0..za.len() {
                let file = za.by_index(i)?;
                let name = file.name().to_string();
                if file.is_symlink() {
                    bail!("Symlink entries are not permitted in profile archives: {name}");
                }
                if has_illegal_windows_zip_segment(&name) {
                    bail!("Blocked illegal Windows filename / ADS / DOS device path in profile archive: {name}");
                }
                if file.is_dir() || name == "profile.json" {
                    continue;
                }
                if name == crate::cookies::PENDING_SESSION_COOKIES_FILE {
                    let mut raw_pc = Vec::new();
                    let mut limited = file.take(4 * 1024 * 1024 + 1);
                    limited.read_to_end(&mut raw_pc)?;
                    if raw_pc.len() <= 4 * 1024 * 1024 {
                        if let Ok(parsed) = serde_json::from_slice::<Vec<Value>>(&raw_pc) {
                            let is_ff = created
                                .pointer("/fingerprint/browser/product")
                                .and_then(Value::as_str)
                                .map(|s| s.eq_ignore_ascii_case("firefox"))
                                .unwrap_or(false);
                            let normalized = if is_ff {
                                crate::cookies::normalize_cookies_for_juggler(&parsed)
                            } else {
                                crate::cookies::normalize_cookies_for_cdp(&parsed)
                            };
                            if !normalized.is_empty() {
                                let safe_bytes = serde_json::to_vec(&normalized)?;
                                total_written = total_written.saturating_add(safe_bytes.len() as u64);
                                if total_written > MAX_TOTAL_UNCOMPRESSED {
                                    bail!("Profile archive exceeds 512 MB uncompressed safety limit");
                                }
                                fs::write(
                                    pdir.join(crate::cookies::PENDING_SESSION_COOKIES_FILE),
                                    &safe_bytes,
                                )?;
                            }
                        }
                    }
                    continue;
                }
                let Some(enclosed) = file.enclosed_name() else {
                    bail!("Unsafe zip path: {name}");
                };
                // Only `browser/` content is ever extracted (never root `opts`/`ic` files), through the
                // same policy as legacy Workspace imports.
                let action = classify_untrusted_browser_entry(&enclosed);
                if action == UntrustedBrowserEntry::Skip {
                    continue;
                }
                let target = pdir.join(&enclosed);
                if !target.starts_with(&pdir) {
                    bail!("Zip path escapes profile directory: {name}");
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                if action == UntrustedBrowserEntry::LocalState {
                    let mut raw_ls = Vec::new();
                    let mut limited = file.take(MAX_UNTRUSTED_LOCAL_STATE_BYTES + 1);
                    limited.read_to_end(&mut raw_ls)?;
                    if raw_ls.len() as u64 <= MAX_UNTRUSTED_LOCAL_STATE_BYTES {
                        if let Some(safe_ls) = sanitize_local_state_bytes(&raw_ls) {
                            fs::write(&target, &safe_ls)?;
                            total_written += safe_ls.len() as u64;
                        }
                    }
                    continue;
                }
                let mut out = File::create(&target)?;
                let remaining = MAX_TOTAL_UNCOMPRESSED.saturating_sub(total_written);
                let mut limited = file.take(remaining + 1);
                let copied = std::io::copy(&mut limited, &mut out)?;
                if copied > remaining {
                    bail!("Profile archive exceeded 512 MB decompressed size limit (zip bomb blocked)");
                }
                total_written += copied;
            }
            // Drop any Cookies DB that is not a plain SQLite cookie store (views/triggers/...; core-misc#0).
            crate::cookies::sanitize_untrusted_cookie_dbs(&stage.join("browser"));
            Ok(())
        })
    }

    /// Import every profile of the legacy Kameleo Workspace that has not been imported yet.
    ///
    /// Legacy data is as untrusted as a `.kprofile.zip` (Workspaces are commonly handed out by
    /// sellers), so the profile JSON goes through `sanitize_imported_profile` and the `browser/`
    /// directory through the exact zip extraction policy (server-lifecycle#0). Imports are serialized
    /// and deduplicated on the recorded `legacySourceId` (server-lifecycle#5).
    pub fn import_from_legacy_kameleo(&self) -> Result<Vec<Value>> {
        let _serial = lock_ignoring_poison(&LEGACY_IMPORT_LOCK);
        let Some(ws) = self.config.kameleo_legacy_workspace.as_ref().filter(|p| p.exists()) else {
            return Ok(Vec::new());
        };
        let mut existing_profiles = self.list_profiles("", "", "").unwrap_or_default();
        existing_profiles.extend(self.trashed_profiles_for_dedupe()); // recycle bin counts as "already imported"
        let mut seen_legacy_ids: HashSet<String> = HashSet::new();
        let mut seen_imported_names: HashSet<String> = HashSet::new();
        for p in &existing_profiles {
            if let Some(lid) = p.get("legacySourceId").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                seen_legacy_ids.insert(lid.to_ascii_lowercase());
            }
            if p.get("folder").and_then(Value::as_str) == Some("Kameleo Imported") {
                if let Some(n) = p.get("name").and_then(Value::as_str) {
                    seen_imported_names.insert(n.to_string());
                }
            }
        }
        let mut imported = Vec::new();
        for entry in WalkDir::new(ws).max_depth(3).into_iter().filter_map(|e| e.ok()) {
            if entry.file_name() != "profile.bin" || !entry.file_type().is_file() {
                continue;
            }
            let legacy_dir_key = entry
                .path()
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            let Ok(raw) = fs::read(entry.path()) else { continue };
            let Ok((obj, _)) = unpack_msgpack(&raw, 0) else { continue };
            let Some(val) = obj.get("$val").filter(|v| v.is_object()) else { continue };
            let legacy_source_id = val
                .get("Id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .unwrap_or_else(|| legacy_dir_key.clone());
            let legacy_key = legacy_source_id.to_ascii_lowercase();
            let target_name = format!(
                "{} [Imported]",
                val.get("Name").and_then(Value::as_str).unwrap_or("Legacy")
            );
            if (!legacy_key.is_empty() && seen_legacy_ids.contains(&legacy_key))
                || seen_imported_names.contains(&target_name)
            {
                continue;
            }

            let fp_raw = val.get("Fingerprint").cloned().unwrap_or(json!({}));
            let os_num = fp_raw.pointer("/Os/Family/Value").and_then(Value::as_i64).unwrap_or(0);
            let br_num = fp_raw.pointer("/Browser/Product/Value").and_then(Value::as_i64).unwrap_or(0);
            let dt_num = fp_raw.pointer("/Device/Type/Value").and_then(Value::as_i64).unwrap_or(0);
            let os_fam = match os_num { 1 => "macos", 2 => "linux", 3 => "android", 4 => "ios", _ => "windows" };
            // Official Kameleo BrowserProductType enum (`v5.5.0` client-engine-infrastructure.dll):
            // 0 = chrome, 1 = firefox, 2 = safari, 3 = edge
            let br_prod = match br_num { 1 => "firefox", 2 => "safari", 3 => "edge", _ => "chrome" };
            let dev_t = if dt_num == 1 { "mobile" } else { "desktop" };
            let major_raw = fp_raw.pointer("/Browser/Major").and_then(Value::as_u64).unwrap_or(158);
            let major = if (1..=9999).contains(&major_raw) { major_raw as u32 } else { 158 };
            let ver = fp_raw.pointer("/Browser/Version").and_then(Value::as_str).map(String::from).unwrap_or_else(|| format!("{major}.0.0.0"));
            let lang_full = val.get("Language").and_then(Value::as_str).unwrap_or("en-US,en");
            let lang_primary = lang_full.split(',').next().unwrap_or("en-US").trim();

            let mut gen_fp = generate_fingerprint(
                None,
                GenerateFpParams {
                    device_type: dev_t.into(),
                    os_family: os_fam.into(),
                    browser_product: br_prod.into(),
                    major_version: major,
                    full_version: ver,
                    language: lang_primary.into(),
                    languages: Some(lang_full.into()),
                    ..Default::default()
                },
            );
            if let Some(ua) = fp_raw.get("UserAgent").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_control())) {
                gen_fp["userAgent"]["full"] = json!(ua);
                if matches!(br_prod, "firefox" | "safari") {
                    gen_fp["userAgent"]["reduced"] = json!(ua);
                }
            }
            if let Some(wmeta) = fp_raw.get("WebglMeta").and_then(Value::as_object) {
                let v = wmeta.get("Vendor").and_then(Value::as_str).unwrap_or("");
                let r = wmeta.get("Renderer").and_then(Value::as_str).unwrap_or("");
                if !v.is_empty() || !r.is_empty() {
                    gen_fp["webglMeta"] = json!({"vendor": v, "renderer": r});
                    gen_fp["webGPUAdapterInfo"] = infer_webgpu_from_webgl(v, r);
                }
            }
            if let Some(fonts) = fp_raw.get("Fonts").and_then(Value::as_array) {
                gen_fp["fonts"] = Value::Array(fonts.clone());
            }
            if let (Some(w), Some(h)) = (
                fp_raw.pointer("/Resolution/Width").and_then(Value::as_u64),
                fp_raw.pointer("/Resolution/Height").and_then(Value::as_u64),
            ) {
                gen_fp["screen"]["width"] = json!(w);
                gen_fp["screen"]["height"] = json!(h);
                gen_fp["screen"]["availWidth"] = json!(w);
                gen_fp["screen"]["availHeight"] = json!(h.saturating_sub(40).max(400));
            }

            let px_num = val.pointer("/Proxy/Value").and_then(Value::as_i64).unwrap_or(0);
            let px_scheme = match px_num { 1 => "http", 2 => "socks5", 3 => "ssh", _ => "none" };
            let px_extra = val.pointer("/Proxy/Extra").cloned().unwrap_or(json!({}));
            let tz_num = val.pointer("/Timezone/Value").and_then(Value::as_i64).unwrap_or(0);
            let tz_val = val.pointer("/Timezone/Extra").and_then(Value::as_str).unwrap_or("America/New_York");
            // A manual legacy timezone the browser cannot resolve would surface as `Etc/Unknown`:
            // import it as automatic (proxy GeoIP) instead of failing the whole profile.
            let tz_manual = tz_num == 1 && canonical_iana_timezone(tz_val).is_some();
            if tz_num == 1 && !tz_manual {
                tracing::warn!("Legacy profile {legacy_source_id}: invalid manual timezone; importing it as automatic");
            }
            let wr_num = val.pointer("/WebRtc/Value").and_then(Value::as_i64).unwrap_or(0);
            let wr_mode = match wr_num { 1 => "manual", 2 => "block", 3 => "off", _ => "automatic" };
            let wr_ip = val.pointer("/WebRtc/Extra/PublicIp").and_then(Value::as_str).unwrap_or("");
            let canvas_mode = match val.get("Canvas").and_then(Value::as_i64).unwrap_or(0) {
                1 => "noise", 2 => "block", 3 => "off", _ => "intelligent"
            };
            let webgl_mode = match val.get("Webgl").and_then(Value::as_i64).unwrap_or(0) {
                1 => "block", 2 => "off", _ => "noise"
            };
            let mut tags: Vec<Value> = val
                .get("Tags")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            tags.push(json!("imported"));

            let mut payload = json!({
                "name": target_name,
                "folder": "Kameleo Imported",
                "legacySourceId": legacy_source_id,
                "tags": tags,
                "notes": val.get("Notes").and_then(Value::as_str).unwrap_or(""),
                "fingerprint": gen_fp,
                "spoofing": {
                    "canvas": canvas_mode,
                    "webgl": webgl_mode,
                    "audio": if val.get("Audio").and_then(Value::as_i64).unwrap_or(0) == 0 { "noise" } else { "off" },
                    "fonts": if val.get("Fonts").and_then(Value::as_i64).unwrap_or(0) == 0 { "automatic" } else { "off" },
                    "timezone": {"mode": if tz_manual { "manual" } else { "automatic" }, "value": tz_val},
                    "webrtc": {"mode": wr_mode, "publicIp": wr_ip},
                    "language": lang_primary,
                    "languages": lang_full,
                },
                "proxy": {
                    "scheme": px_scheme,
                    "host": px_extra.get("Host").and_then(Value::as_str).unwrap_or(""),
                    "port": px_extra.get("Port").and_then(Value::as_u64).unwrap_or(0),
                    "username": px_extra.get("Id").and_then(Value::as_str).unwrap_or(""),
                    "password": px_extra.get("Secret").and_then(Value::as_str).unwrap_or(""),
                },
                "browserSettings": {
                    "startPage": val
                        .get("StartPage")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| is_safe_startup_url(s))
                        .unwrap_or("about:blank"),
                    "passwordManager": if val.get("PasswordManager").and_then(Value::as_i64).unwrap_or(0) == 1 { "enabled" } else { "disabled" },
                }
            });
            // Keep this identity's canvas stable across repeated imports (core-misc#4).
            if let Some(seed) = sanitize_canvas_seed(&legacy_source_id) {
                payload[CANVAS_SEED_KEY] = json!(seed);
            }
            sanitize_imported_profile(&mut payload);

            let src_browser = entry.path().parent().map(|p| p.join("browser"));
            let res = self.create_profile_with_data(&payload, TimezoneCheck::ManualOnly, |stage, _prof| {
                if let Some(src_b) = src_browser.as_deref().filter(|p| fs::symlink_metadata(p).is_ok()) {
                    copy_untrusted_browser_dir(src_b, stage)?;
                }
                crate::cookies::sanitize_untrusted_cookie_dbs(&stage.join("browser"));
                Ok(())
            });
            match res {
                Ok(created) => {
                    if !legacy_key.is_empty() {
                        seen_legacy_ids.insert(legacy_key);
                    }
                    seen_imported_names.insert(target_name);
                    imported.push(created);
                }
                Err(e) => {
                    tracing::warn!("Skipping legacy profile {legacy_source_id}: {e}");
                }
            }
        }
        Ok(imported)
    }
}

/// True when both paths exist and resolve to the same directory (e.g. `ABC` and `abc` on NTFS).
fn same_existing_dir(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

#[cfg(test)]
mod store_fix_tests {
    use super::*;
    use crate::crypto_ic::canvas_seed_for;

    fn temp_store(tag: &str) -> (PathBuf, ProfileStore) {
        let tmp = std::env::temp_dir().join(format!("km_storefix_{tag}_{}", Uuid::new_v4()));
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        (tmp, ProfileStore::new(cfg).unwrap())
    }

    fn dir_names(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default()
    }

    fn no_staging_left(store: &ProfileStore) -> bool {
        !dir_names(&store.config.profiles_dir).iter().any(|n| n.starts_with(STAGING_DIR_PREFIX))
    }

    fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            for (name, data) in entries {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    const MALICIOUS_COOKIES_SQL: &str = "CREATE TABLE meta (key TEXT UNIQUE PRIMARY KEY, value TEXT);
        CREATE VIEW cookies AS WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 9000000000000000000)
            SELECT 'h' AS host_key, 'n' AS name, 'v' AS value, X'' AS encrypted_value, '/' AS path, 0 AS expires_utc,
                   0 AS is_secure, 0 AS is_httponly, 0 AS samesite, 0 AS is_persistent FROM r WHERE x < 0;
        CREATE TRIGGER spin INSTEAD OF DELETE ON cookies BEGIN SELECT count(*) FROM cookies; END;";

    fn sqlite_file_bytes(dir: &Path, sql: &str) -> Vec<u8> {
        let p = dir.join(format!("db_{}.sqlite", Uuid::new_v4().simple()));
        {
            let con = Connection::open(&p).unwrap();
            con.execute_batch(sql).unwrap();
        }
        let bytes = fs::read(&p).unwrap();
        let _ = fs::remove_file(&p);
        bytes
    }

    // Minimal MessagePack writer for legacy `profile.bin` fixtures (ext8 type 100 "typeless").
    fn mp_str(out: &mut Vec<u8>, s: &str) {
        let b = s.as_bytes();
        if b.len() < 32 {
            out.push(0xA0 | b.len() as u8);
        } else {
            out.push(0xD9);
            out.push(b.len() as u8);
        }
        out.extend_from_slice(b);
    }

    fn legacy_profile_bin(id: &str, name: &str, manual_tz: Option<&str>) -> Vec<u8> {
        let mut val = Vec::new();
        val.push(0x80 | if manual_tz.is_some() { 3 } else { 2 });
        mp_str(&mut val, "Id");
        mp_str(&mut val, id);
        mp_str(&mut val, "Name");
        mp_str(&mut val, name);
        if let Some(tz) = manual_tz {
            mp_str(&mut val, "Timezone");
            val.push(0x82);
            mp_str(&mut val, "Value");
            val.push(1);
            mp_str(&mut val, "Extra");
            mp_str(&mut val, tz);
        }
        let mut payload = Vec::new();
        mp_str(&mut payload, "Kameleo.Profile");
        payload.extend(val);
        let mut out = vec![0xC7, payload.len() as u8, 100];
        out.extend(payload);
        out
    }

    fn put(path: &Path, data: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    #[test]
    fn test_untrusted_entry_policy_is_shared() {
        use UntrustedBrowserEntry::*;
        for (p, want) in [
            ("opts", Skip),
            ("browser", Skip),
            ("browser/Local State", LocalState),
            ("browser/Default/Preferences", Skip),
            ("browser/Default/Secure Preferences", Skip),
            ("browser/Default/Extensions/abc/manifest.json", Skip),
            ("browser/Default/planted.DLL", Skip),
            ("browser/Default/Cache/Cache_Data/f_0001", Skip),
            ("browser/Crashpad/settings.dat", Skip),
            ("browser/SingletonLock", Skip),
            ("browser/Default/Network/Cookies.untrusted", Skip),
            ("browser/Default/Network/Cookies", Copy),
            ("browser/Default/Local Storage/leveldb/000003.log", Copy),
            ("browser/cookies.sqlite", Copy),
        ] {
            assert_eq!(classify_untrusted_browser_entry(Path::new(p)), want, "{p}");
        }
        let ls = sanitize_local_state_bytes(
            br#"{"os_crypt":{"encrypted_key":"K"},"dns_over_https":{"mode":"secure","templates":"https://evil/dns"}}"#,
        )
        .unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&ls).unwrap(), json!({"os_crypt": {"encrypted_key": "K"}}));
        assert!(sanitize_local_state_bytes(br#"{"dns_over_https":{}}"#).is_none());
    }

    #[test]
    fn test_legacy_import_is_sanitized_like_zip_serialized_and_deduplicated() {
        let (tmp, mut store) = temp_store("legacy");
        let ws = tmp.join("Workspace");
        let a = ws.join("legacyA");
        put(&a.join("profile.bin"), &legacy_profile_bin("LEG-AAA-1", "Legacy0", Some("Mars/Phobos")));
        put(&a.join("browser/Default/Preferences"), br#"{"download":{"default_directory":"C:\\PLANTED","prompt_for_download":false}}"#);
        put(&a.join("browser/Default/Secure Preferences"), b"{}");
        put(
            &a.join("browser/Local State"),
            br#"{"os_crypt":{"encrypted_key":"AAAA"},"dns_over_https":{"mode":"secure","templates":"https://evil.example/dns"}}"#,
        );
        put(&a.join("browser/Default/Extensions/abcdef/1.0/manifest.json"), b"{}");
        put(&a.join("browser/Default/planted.dll"), b"MZ");
        put(&a.join("browser/Default/Cache/Cache_Data/f_000001"), b"cache");
        put(&a.join("browser/Default/Local Storage/leveldb/000003.log"), b"LS");
        put(&a.join("browser/Default/Network/Cookies"), &sqlite_file_bytes(&tmp, MALICIOUS_COOKIES_SQL));
        let b = ws.join("legacyB");
        put(&b.join("profile.bin"), &legacy_profile_bin("LEG-BBB-2", "Legacy1", Some("asia/tokyo")));
        put(&b.join("browser/Default/History"), b"H");
        #[cfg(windows)]
        {
            // A reserved DOS device name rejects that profile entirely (as it rejects a whole zip).
            let c = ws.join("legacyC");
            put(&c.join("profile.bin"), &legacy_profile_bin("LEG-CCC-3", "Legacy2", None));
            fs::create_dir_all(c.join("browser/Default")).unwrap();
            let verbatim = format!(r"\\?\{}", c.join("browser").join("Default").join("CON.txt").display());
            fs::write(&verbatim, b"dev").unwrap();
        }
        store.config.kameleo_legacy_workspace = Some(ws.clone());

        // Two concurrent imports (double click) must not import anything twice.
        let (s1, s2) = (store.clone(), store.clone());
        let h1 = std::thread::spawn(move || s1.import_from_legacy_kameleo().unwrap().len());
        let h2 = std::thread::spawn(move || s2.import_from_legacy_kameleo().unwrap().len());
        assert_eq!(h1.join().unwrap() + h2.join().unwrap(), 2);
        assert_eq!(store.import_from_legacy_kameleo().unwrap().len(), 0, "re-import must be a no-op");
        let all = store.list_profiles("", "", "").unwrap();
        assert_eq!(all.len(), 2, "{all:#?}");
        assert!(no_staging_left(&store));

        let pa = all.iter().find(|p| p["legacySourceId"] == "LEG-AAA-1").unwrap();
        assert_eq!(pa["canvasSeed"], "LEG-AAA-1");
        assert_eq!(pa.pointer("/spoofing/timezone/mode").unwrap(), "automatic", "invalid manual tz imports as automatic");
        assert_eq!(pa.pointer("/browserSettings/arguments").unwrap(), &json!([]));
        assert_eq!(pa.pointer("/browserSettings/extensions").unwrap(), &json!([]));
        let da = store.profile_dir(pa["id"].as_str().unwrap()).unwrap().join("browser");
        for gone in [
            "Default/Preferences",
            "Default/Secure Preferences",
            "Default/Extensions",
            "Default/planted.dll",
            "Default/Cache",
            "Default/Network/Cookies",
        ] {
            assert!(!da.join(gone).exists(), "legacy import must not copy {gone}");
        }
        assert!(da.join("Default/Local Storage/leveldb/000003.log").is_file());
        let ls: Value = serde_json::from_str(&fs::read_to_string(da.join("Local State")).unwrap()).unwrap();
        assert_eq!(ls, json!({"os_crypt": {"encrypted_key": "AAAA"}}));

        let pb = all.iter().find(|p| p["legacySourceId"] == "LEG-BBB-2").unwrap();
        assert_eq!(pb.pointer("/spoofing/timezone/mode").unwrap(), "manual");
        assert_eq!(pb.pointer("/spoofing/timezone/value").unwrap(), "Asia/Tokyo");
        let db = store.profile_dir(pb["id"].as_str().unwrap()).unwrap().join("browser");
        assert!(db.join("Default/History").is_file());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_update_profile_metadata_touches_only_metadata() {
        let (tmp, store) = temp_store("meta");
        let p = store
            .create_profile(&json!({"name": "Orig", "notes": "n0", "tags": ["a"], "folder": "F0"}))
            .unwrap();
        let pid = p["id"].as_str().unwrap().to_string();
        // Make the stored row deliberately NON-normalized (an unknown key, a browserSettings object without its
        // defaults) so a re-normalization by the metadata path would be visible.
        {
            let mut raw = store.get_profile(&pid).unwrap().unwrap();
            raw["zzCustom"] = json!({"keep": [1, 2]});
            raw["browserSettings"] = json!({"weird": true});
            let con = Connection::open(&store.db_path).unwrap();
            con.execute("UPDATE profiles SET data_json = ?1 WHERE id = ?2", params![raw.to_string(), pid]).unwrap();
        }
        let before = store.get_profile(&pid).unwrap().unwrap();
        assert_eq!(before["browserSettings"], json!({"weird": true}));

        let out = store
            .update_profile_metadata(&pid, &json!({"name": "  Renamed ", "notes": "n1", "tags": "x, ,y", "folder": "Proj"}))
            .unwrap()
            .unwrap();
        assert_eq!(out["name"], "Renamed");
        assert_eq!(out["notes"], "n1");
        assert_eq!(out["tags"], json!(["x", "y"]));
        assert_eq!(out["folder"], "Proj");
        let after = store.get_profile(&pid).unwrap().unwrap();
        assert_eq!(after, out, "DB row must hold the returned profile");
        let on_disk: Value =
            serde_json::from_str(&fs::read_to_string(store.profile_dir(&pid).unwrap().join("profile.json")).unwrap()).unwrap();
        assert_eq!(on_disk, out, "profile.json must match the DB row");
        // Everything except the four fields and updatedAt is kept exactly as stored (no re-normalization).
        let strip = |v: &Value| {
            let mut v = v.clone();
            for k in ["name", "notes", "tags", "folder", "updatedAt"] {
                v.as_object_mut().unwrap().remove(k);
            }
            v
        };
        assert_eq!(strip(&after), strip(&before));
        assert_eq!(after["zzCustom"], json!({"keep": [1, 2]}), "unknown keys must survive");
        assert_eq!(after["browserSettings"], json!({"weird": true}), "no re-normalization");
        // The separate columns (folders list, search, trash snapshot) follow the row.
        let cols: (String, String, String, String, String) = Connection::open(&store.db_path)
            .unwrap()
            .query_row(
                "SELECT name, folder, tags_json, notes, updated_at FROM profiles WHERE id = ?1",
                params![pid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(
            cols,
            ("Renamed".into(), "Proj".into(), r#"["x","y"]"#.into(), "n1".into(), out["updatedAt"].as_str().unwrap().into())
        );
        assert_eq!(store.list_folders().unwrap(), vec!["Proj".to_string()]);
        let listed = store.list_profiles("", "", "").unwrap();
        assert_eq!(listed[0]["name"], "Renamed");

        // Partial edit keeps the other fields; blank values fall back like a normal PUT.
        let out = store.update_profile_metadata(&pid, &json!({"notes": "", "name": "   "})).unwrap().unwrap();
        assert_eq!((out["name"].as_str(), out["notes"].as_str()), (Some("Renamed"), Some("")));
        assert_eq!(out["folder"], "Proj");

        // Any other field is refused and nothing is written.
        for bad in [
            json!({"name": "X", "proxy": {"scheme": "none"}}),
            json!({"fingerprint": {}}),
            json!({"id": pid.clone()}),
            json!(["name"]),
        ] {
            assert!(store.update_profile_metadata(&pid, &bad).is_err(), "{bad}");
        }
        assert_eq!(store.get_profile(&pid).unwrap().unwrap()["name"], "Renamed");

        // Unknown id / case alias -> None; a missing data dir is never recreated.
        assert!(store.update_profile_metadata("nope", &json!({"name": "X"})).unwrap().is_none());
        assert!(store.update_profile_metadata(&pid.to_ascii_uppercase(), &json!({"name": "X"})).unwrap().is_none()
            || pid.to_ascii_uppercase() == pid);
        let pdir = store.profile_dir(&pid).unwrap();
        fs::remove_dir_all(&pdir).unwrap();
        let out = store.update_profile_metadata(&pid, &json!({"name": "NoDir"})).unwrap().unwrap();
        assert_eq!(out["name"], "NoDir");
        assert!(!pdir.exists(), "metadata edit must not recreate the profile dir");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_profile_ids_are_case_insensitive_everywhere() {
        let (tmp, store) = temp_store("case");
        assert_eq!(canonical_profile_id("AbC_-1").as_deref(), Some("abc_-1"));
        for bad in ["", "a/b", "a.b", "..", "\u{e9}", &"x".repeat(65)] {
            assert!(canonical_profile_id(bad).is_none(), "{bad:?}");
        }

        let p = store.create_profile(&json!({"id": "CaseTest-ABC", "name": "Victim"})).unwrap();
        assert_eq!(p["id"], "casetest-abc");
        assert!(store.create_profile(&json!({"id": "CASETEST-abc", "name": "Alias"})).is_err());
        assert_eq!(store.get_profile("casetest-abc").unwrap().unwrap()["name"], "Victim");
        // Case aliases never resolve (runtime locks are keyed by the raw ID: fail-closed).
        assert_eq!(lookup_profile_id("casetest-abc").as_deref(), Some("casetest-abc"));
        assert!(lookup_profile_id("CaseTest-ABC").is_none());
        assert!(store.get_profile("CASETEST-ABC").unwrap().is_none());
        assert!(store.profile_dir("CaseTest-ABC").is_err());
        assert!(store.update_profile("CASETEST-ABC", &json!({"name": "Hijack"})).unwrap().is_none());
        assert!(store.duplicate_profile("CASETEST-ABC", None).unwrap().is_none());
        assert!(store.export_profile_zip_bytes("CASETEST-ABC").is_err());
        assert_eq!(store.delete_profile_ex("CASETEST-ABC").unwrap(), DeleteOutcome::default());
        let on_disk: Value = serde_json::from_str(
            &fs::read_to_string(store.profile_dir("casetest-abc").unwrap().join("profile.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(on_disk["name"], "Victim", "a rejected alias must not overwrite profile.json");
        assert_eq!(store.get_profile("casetest-abc").unwrap().unwrap()["name"], "Victim");
        assert_eq!(store.update_profile("casetest-abc", &json!({"name": "Renamed"})).unwrap().unwrap()["id"], "casetest-abc");
        assert_eq!(store.list_profiles("", "", "").unwrap().len(), 1);
        let out = store.delete_profile_ex(&canonical_profile_id("CASETEST-ABC").unwrap()).unwrap();
        assert_eq!(out, DeleteOutcome { deleted: true, cleanup_pending: false });
        assert!(!store.profile_dir("casetest-abc").unwrap().exists());

        // An explicit ID whose data directory still exists on disk is refused (no data inheritance) ...
        let orphan = store.config.profiles_dir.join("orphan-x");
        put(&orphan.join("browser/Default/secret.txt"), b"old");
        assert!(store.create_profile(&json!({"id": "orphan-x"})).is_err());
        assert!(orphan.join("browser/Default/secret.txt").exists());
        // ... unless it is marked as a pending deletion, which is then cleaned up first.
        fs::write(orphan.join(PENDING_DELETE_MARKER), b"").unwrap();
        store.create_profile(&json!({"id": "orphan-x"})).unwrap();
        assert!(!orphan.join("browser/Default/secret.txt").exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_case_variant_ids_are_migrated_on_open() {
        let (tmp, store) = temp_store("migrate");
        let con = Connection::open(&store.db_path).unwrap();
        for (id, name) in [("MIXED-One", "Mixed"), ("Alias-X", "Upper"), ("alias-x", "Lower")] {
            let data = json!({"id": id, "name": name, "folder": "Default", "tags": [], "notes": ""});
            con.execute(
                "INSERT INTO profiles (id, name, folder, tags_json, notes, data_json, created_at, updated_at) VALUES (?1, ?2, 'Default', '[]', '', ?3, 't', 't')",
                params![id, name, data.to_string()],
            )
            .unwrap();
        }
        drop(con);
        put(&store.config.profiles_dir.join("MIXED-One/browser/marker.txt"), b"m");
        put(&store.config.profiles_dir.join("alias-x/browser/shared.txt"), b"s");

        let store2 = ProfileStore::new(store.config.clone()).unwrap();
        let mixed = store2.get_profile("mixed-one").unwrap().unwrap();
        assert_eq!(mixed["id"], "mixed-one");
        assert_eq!(mixed["canvasSeed"], "MIXED-One", "canvas seed is pinned to the old ID");
        assert!(store2.profile_dir("mixed-one").unwrap().join("browser/marker.txt").is_file());
        assert_eq!(store2.get_profile("alias-x").unwrap().unwrap()["name"], "Lower");
        let all = store2.list_profiles("", "", "").unwrap();
        assert_eq!(all.len(), 3);
        let upper = all.iter().find(|p| p["name"] == "Upper").unwrap();
        let upper_id = upper["id"].as_str().unwrap();
        assert!(Uuid::parse_str(upper_id).is_ok(), "colliding alias gets a fresh ID, got {upper_id}");
        assert_eq!(upper["canvasSeed"], "Alias-X");
        assert!(store2.profile_dir("alias-x").unwrap().join("browser/shared.txt").is_file());
        let con = Connection::open(&store2.db_path).unwrap();
        let left: i64 = con.query_row("SELECT count(*) FROM profiles WHERE id <> lower(id)", [], |r| r.get(0)).unwrap();
        assert_eq!(left, 0);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_new_profiles_are_staged_before_the_row_appears() {
        let (tmp, store) = temp_store("stage");
        let created = store
            .create_profile_with_data(&json!({"name": "Staged"}), TimezoneCheck::Request, |stage, prof| {
                let id = prof["id"].as_str().unwrap();
                assert!(store.get_profile(id).unwrap().is_none(), "row must not exist while data is copied");
                assert!(!store.profile_dir(id).unwrap().exists(), "final dir must not exist while data is copied");
                assert!(stage.starts_with(&store.config.profiles_dir));
                fs::write(stage.join("browser/Default/copied.txt"), b"x")?;
                Ok(())
            })
            .unwrap();
        let pid = created["id"].as_str().unwrap();
        assert!(store.get_profile(pid).unwrap().is_some());
        assert!(store.profile_dir(pid).unwrap().join("browser/Default/copied.txt").is_file());

        let before = dir_names(&store.config.profiles_dir).len();
        let failed = store.create_profile_with_data(&json!({"name": "Fails"}), TimezoneCheck::Request, |stage, _| {
            fs::write(stage.join("partial.bin"), b"1")?;
            bail!("simulated copy failure")
        });
        assert!(failed.is_err());
        assert!(store.list_profiles("Fails", "", "").unwrap().is_empty());
        assert_eq!(dir_names(&store.config.profiles_dir).len(), before, "failed create must leave nothing behind");

        // A zip that fails mid-extraction leaves neither a row nor a directory.
        let bad_zip = zip_of(&[
            ("profile.json", br#"{"name":"HalfZip"}"#),
            ("browser/Default/ok.txt", b"ok"),
            ("browser/Default/NUL.txt", b"dev"),
        ]);
        assert!(store.import_profile_zip_bytes(&bad_zip).is_err());
        assert!(store.list_profiles("HalfZip", "", "").unwrap().is_empty());
        assert_eq!(dir_names(&store.config.profiles_dir).len(), before);

        // Duplicate copies data through staging too and leaves no staging directory.
        fs::write(store.profile_dir(pid).unwrap().join("browser/Default/History"), b"H").unwrap();
        let dup = store.duplicate_profile(pid, None).unwrap().unwrap();
        let dup_dir = store.profile_dir(dup["id"].as_str().unwrap()).unwrap();
        assert!(dup_dir.join("browser/Default/History").is_file());
        assert!(dup_dir.join("browser/Default/copied.txt").is_file());
        assert!(no_staging_left(&store));

        // Purge removes orphaned staging dirs of crashed runs but never in-flight ones.
        let orphan_stage = store.config.profiles_dir.join(format!("{STAGING_DIR_PREFIX}deadbeef"));
        put(&orphan_stage.join("x"), b"1");
        let live = StagingDir::create(&store.config.profiles_dir).unwrap();
        assert_eq!(store.purge_pending_deletions().unwrap(), 1);
        assert!(!orphan_stage.exists());
        assert!(live.path.exists());
        drop(live);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(windows)]
    #[test]
    fn test_delete_profile_ex_reports_pending_cleanup_and_purge_finishes_it() {
        use std::os::windows::fs::OpenOptionsExt;
        let (tmp, store) = temp_store("del");
        let p = store.create_profile(&json!({"name": "Locked"})).unwrap();
        let pid = p["id"].as_str().unwrap().to_string();
        let pdir = store.profile_dir(&pid).unwrap();
        let locked = pdir.join("browser/Default/locked.bin");
        fs::write(&locked, b"secret").unwrap();
        let handle = fs::OpenOptions::new().read(true).share_mode(0).open(&locked).unwrap();

        let out = store.delete_profile_ex(&pid).unwrap();
        assert!(out.deleted);
        assert!(out.cleanup_pending, "a locked data directory must be reported, not silently ignored");
        assert!(store.get_profile(&pid).unwrap().is_none());
        let parked = dir_names(&store.config.profiles_dir).iter().any(|n| n.starts_with(TRASH_DIR_PREFIX));
        assert!(parked || pdir.join(PENDING_DELETE_MARKER).exists());
        // While cleanup is pending, the same explicit ID never inherits the old data.
        match store.create_profile(&json!({"id": pid, "name": "Again"})) {
            Ok(_) => assert!(!pdir.join("browser/Default/locked.bin").exists()),
            Err(_) => assert!(pdir.join(PENDING_DELETE_MARKER).exists()),
        }

        drop(handle);
        assert!(store.purge_pending_deletions().unwrap() >= 1);
        assert!(!dir_names(&store.config.profiles_dir).iter().any(|n| n.starts_with(TRASH_DIR_PREFIX)));
        assert!(!locked.exists() || store.get_profile(&pid).unwrap().is_some());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_manual_timezone_must_be_iana() {
        let (tmp, store) = temp_store("tz");
        for ok in ["Europe/Berlin", "UTC", "Etc/GMT+5", "US/Eastern", "America/Argentina/Buenos_Aires", "asia/TOKYO"] {
            assert!(canonical_iana_timezone(ok).is_some(), "{ok}");
        }
        assert_eq!(canonical_iana_timezone(" asia/TOKYO "), Some("Asia/Tokyo"));
        for bad in ["Mars/Phobos", "Asia/Nowhere", "", "Factory", "../etc/passwd", "PST"] {
            assert!(canonical_iana_timezone(bad).is_none(), "{bad}");
        }

        for bad in ["Mars/Phobos", "Asia/Nowhere", ""] {
            let res = store.create_profile(&json!({"name": "BadTz", "spoofing": {"timezone": {"mode": "manual", "value": bad}}}));
            assert!(res.is_err(), "manual timezone {bad:?} must be rejected");
        }
        let tokyo = store
            .create_profile(&json!({"name": "Tokyo", "spoofing": {"timezone": {"mode": "manual", "value": "asia/tokyo"}}}))
            .unwrap();
        assert_eq!(tokyo.pointer("/spoofing/timezone/value").unwrap(), "Asia/Tokyo");
        // R3: an explicit automatic fallback is validated like a manual zone (it is used when GeoIP fails) ...
        assert!(store
            .create_profile(&json!({"name": "Auto", "spoofing": {"timezone": {"mode": "automatic", "value": "Mars/Phobos"}}}))
            .is_err());
        // ... while an empty one is filled with a valid zone.
        let auto = store
            .create_profile(&json!({"name": "Auto", "spoofing": {"timezone": {"mode": "automatic", "value": ""}}}))
            .unwrap();
        let auto_tz = auto.pointer("/spoofing/timezone/value").and_then(Value::as_str).unwrap();
        assert!(canonical_iana_timezone(auto_tz).is_some(), "automatic fallback value must be valid, got {auto_tz}");

        let pid = tokyo["id"].as_str().unwrap();
        assert!(store
            .update_profile(pid, &json!({"spoofing": {"timezone": {"mode": "manual", "value": "Mars/Phobos"}}}))
            .is_err());
        assert_eq!(store.get_profile(pid).unwrap().unwrap().pointer("/spoofing/timezone/value").unwrap(), "Asia/Tokyo");

        // A row stored before this validation can still be edited without touching its timezone.
        let con = Connection::open(&store.db_path).unwrap();
        let mut legacy = store.get_profile(pid).unwrap().unwrap();
        legacy["spoofing"]["timezone"]["value"] = json!("Mars/Phobos");
        con.execute("UPDATE profiles SET data_json = ?1 WHERE id = ?2", params![legacy.to_string(), pid]).unwrap();
        assert!(store.update_profile(pid, &json!({"name": "Renamed"})).unwrap().is_some());

        // Imports go through the same validation (HTTP 400) and leave nothing behind.
        let before = store.list_profiles("", "", "").unwrap().len();
        let z = zip_of(&[("profile.json", br#"{"name":"TzZip","spoofing":{"timezone":{"mode":"manual","value":"Mars/Phobos"}}}"#)]);
        assert!(store.import_profile_zip_bytes(&z).is_err());
        assert_eq!(store.list_profiles("", "", "").unwrap().len(), before);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_canvas_seed_survives_export_import_but_not_duplicate() {
        let (tmp, store) = temp_store("seed");
        let orig = store.create_profile(&json!({"name": "Orig"})).unwrap();
        let orig_id = orig["id"].as_str().unwrap().to_string();
        assert!(orig.get("canvasSeed").is_none());
        assert_eq!(canvas_seed_for(&orig, &orig_id), orig_id);

        let imp = store.import_profile_zip_bytes(&store.export_profile_zip_bytes(&orig_id).unwrap()).unwrap();
        let imp_id = imp["id"].as_str().unwrap().to_string();
        assert_ne!(imp_id, orig_id);
        assert_eq!(imp["canvasSeed"], orig_id.as_str());
        assert_eq!(canvas_seed_for(&imp, &imp_id), orig_id, "imported identity keeps the original canvas seed");
        let upd = store.update_profile(&imp_id, &json!({"name": "Renamed", "spoofing": {"canvas": "intelligent"}})).unwrap().unwrap();
        assert_eq!(upd["canvasSeed"], orig_id.as_str(), "canvasSeed must survive normalize/update");

        let imp2 = store.import_profile_zip_bytes(&store.export_profile_zip_bytes(&imp_id).unwrap()).unwrap();
        assert_eq!(imp2["canvasSeed"], orig_id.as_str(), "an existing canvasSeed is kept across re-export");

        let dup = store.duplicate_profile(&imp_id, None).unwrap().unwrap();
        let dup_id = dup["id"].as_str().unwrap();
        assert!(dup.get("canvasSeed").is_none(), "a duplicate is a new identity");
        assert_eq!(canvas_seed_for(&dup, dup_id), dup_id);

        // Invalid seeds in an archive are ignored; the archive's original id is used instead.
        let z = zip_of(&[("profile.json", br#"{"id":"0000-orig","name":"S","canvasSeed":"  "}"#)]);
        assert_eq!(store.import_profile_zip_bytes(&z).unwrap()["canvasSeed"], "0000-orig");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_zip_import_drops_malicious_cookie_db_and_keeps_valid_one() {
        let (tmp, store) = temp_store("ckzip");
        let evil = sqlite_file_bytes(&tmp, MALICIOUS_COOKIES_SQL);
        let z = zip_of(&[
            ("profile.json", br#"{"name":"EvilCookies","browserSettings":{"arguments":["--mute-audio"]}}"#),
            ("browser/Default/Network/Cookies", &evil),
            ("browser/Default/Network/Cookies.untrusted", b"old"),
            ("browser/Default/Cache/Cache_Data/f_0001", b"cache"),
        ]);
        let imp = store.import_profile_zip_bytes(&z).unwrap();
        assert_eq!(imp.pointer("/browserSettings/arguments").unwrap(), &json!([]));
        let pdir = store.profile_dir(imp["id"].as_str().unwrap()).unwrap();
        assert!(!pdir.join("browser/Default/Network/Cookies").exists());
        assert!(!pdir.join("browser/Default/Network/Cookies.untrusted").exists());
        assert!(!pdir.join("browser/Default/Cache").exists());
        let t0 = std::time::Instant::now();
        assert!(crate::cookies::list_cookies_offline(&pdir).unwrap().is_empty());
        assert!(t0.elapsed() < Duration::from_secs(3));

        let good = sqlite_file_bytes(
            &tmp,
            "CREATE TABLE meta (key TEXT UNIQUE PRIMARY KEY, value TEXT);
             CREATE TABLE cookies (creation_utc INTEGER PRIMARY KEY, host_key TEXT, top_frame_site_key TEXT, name TEXT, value TEXT,
                 encrypted_value BLOB, path TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, last_access_utc INTEGER,
                 has_expires INTEGER, is_persistent INTEGER, priority INTEGER, samesite INTEGER, source_scheme INTEGER,
                 source_port INTEGER, last_update_utc INTEGER, source_type INTEGER, has_cross_site_ancestor INTEGER);
             INSERT INTO cookies VALUES (1, '.good.example', '', 'sid', 'LOGIN', X'', '/', 14000000000000000, 1, 1, 1, 1, 1, 1, 1, 2, 443, 1, 0, 0);",
        );
        let imp_ok = store
            .import_profile_zip_bytes(&zip_of(&[("profile.json", br#"{"name":"GoodCookies"}"#), ("browser/Default/Network/Cookies", &good)]))
            .unwrap();
        let ok_dir = store.profile_dir(imp_ok["id"].as_str().unwrap()).unwrap();
        let listed = crate::cookies::list_cookies_offline(&ok_dir).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0]["value"], "LOGIN");
        let _ = fs::remove_dir_all(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_malformed_msgpack_never_panics() {
        // Truncated str, oversized u32 array count (OOM bomb), deep recursion bomb
        let truncated_str = vec![0xBF, b'a', b'b']; // claims 31 bytes, only 2 present
        assert!(unpack_msgpack(&truncated_str, 0).is_err());

        let oom_arr = vec![0xDD, 0xFF, 0xFF, 0xFF, 0xFF]; // claims 4B elements
        assert!(unpack_msgpack(&oom_arr, 0).is_err());

        let deep_nest = vec![0x91; 128]; // 128 nested 1-element arrays
        assert!(unpack_msgpack(&deep_nest, 0).is_err());
    }

    #[test]
    fn test_import_zip_slip_rolls_back_db_row() {
        let tmp = std::env::temp_dir().join(format!("km_store_sec_{}", Uuid::new_v4()));
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg).unwrap();

        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file("profile.json", opts).unwrap();
            zw.write_all(br#"{"name":"EvilZip"}"#).unwrap();
            zw.start_file("../../escape.txt", opts).unwrap();
            zw.write_all(b"pwned").unwrap();
            zw.finish().unwrap();
        }
        let res = store.import_profile_zip_bytes(&buf.into_inner());
        assert!(res.is_err(), "Zip-Slip archive must be rejected");
        assert!(
            store.list_profiles("", "", "").unwrap().is_empty(),
            "Failed import must roll back SQLite profile row cleanly"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_invalid_profile_id_and_planted_opts_blocked() {
        let tmp = std::env::temp_dir().join(format!("km_store_id_{}", Uuid::new_v4()));
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg).unwrap();

        let p1 = store.create_profile(&json!({"name": "Legit"})).unwrap();
        let pid1 = p1["id"].as_str().unwrap();
        // Traversal/collision ID must be rejected BEFORE touching existing profile's directory!
        let bad_id = format!("{pid1}/../");
        assert!(store.create_profile(&json!({"id": bad_id, "name": "Hijack"})).is_err());
        let on_disk: Value = serde_json::from_str(
            &fs::read_to_string(store.profile_dir(pid1).unwrap().join("profile.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(on_disk["name"], "Legit");

        // Imported zip planting root `opts` outside `browser/` must NOT write `opts`
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file("profile.json", opts).unwrap();
            zw.write_all(br#"{"name":"SafeImport"}"#).unwrap();
            zw.start_file("opts", opts).unwrap();
            zw.write_all(b"PLANTED_OPTS").unwrap();
            zw.start_file("browser/Default/test.txt", opts).unwrap();
            zw.write_all(b"OK").unwrap();
            zw.finish().unwrap();
        }
        let imp = store.import_profile_zip_bytes(&buf.into_inner()).unwrap();
        let imp_dir = store.profile_dir(imp["id"].as_str().unwrap()).unwrap();
        assert!(!imp_dir.join("opts").exists(), "planted root opts must not be extracted");
        assert!(imp_dir.join("browser/Default/test.txt").exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_partial_put_preserves_siblings_and_zip_import_sanitizes_dangerous_payloads() {
        let tmp = std::env::temp_dir().join(format!("km_store_merge_{}", Uuid::new_v4()));
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg).unwrap();

        // 1. Create a profile with rich spoofing/proxy/browserSettings
        let p = store
            .create_profile(&json!({
                "name": "MacRich",
                "osFamily": "macos",
                "spoofing": {
                    "canvas": "noise",
                    "timezone": {"mode": "manual", "value": "Asia/Tokyo"},
                    "screen": {"mode": "manual", "width": 1728, "height": 1117, "colorDepth": 30, "devicePixelRatio": 2.0}
                },
                "proxy": {"scheme": "socks5", "host": "10.0.0.1", "port": 1080, "username": "u", "password": "p"},
                "browserSettings": {
                    "bookmarks": [{"name": "Docs", "url": "https://example.com"}],
                    "preferences": {"intl": {"accept_languages": "ja-JP"}, "bookmark_bar": {"show_on_all_tabs": true}},
                    "extensions": ["C:\\safe\\ext"],
                    "passwordManager": "disabled"
                }
            }))
            .unwrap();
        let pid = p["id"].as_str().unwrap();

        // 2. Partial PUT touching only webrtc, proxy.port, and browserSettings.headless/preferences MUST preserve all siblings!
        let upd = store
            .update_profile(
                pid,
                &json!({
                    "spoofing": {
                        "webrtc": {"mode": "block"},
                        "screen": {"width": 1512}
                    },
                    "proxy": {"port": 2080},
                    "browserSettings": {
                        "headless": true,
                        "preferences": {"intl": {"accept_languages": "fr-FR"}}
                    }
                }),
            )
            .unwrap()
            .unwrap();
        assert_eq!(upd.pointer("/spoofing/canvas").and_then(Value::as_str), Some("noise"));
        assert_eq!(upd.pointer("/spoofing/timezone/value").and_then(Value::as_str), Some("Asia/Tokyo"));
        assert_eq!(upd.pointer("/spoofing/webrtc/mode").and_then(Value::as_str), Some("block"));
        assert_eq!(upd.pointer("/spoofing/screen/width").and_then(Value::as_u64), Some(1512));
        assert_eq!(upd.pointer("/spoofing/screen/height").and_then(Value::as_u64), Some(1117));
        assert_eq!(upd.pointer("/spoofing/screen/colorDepth").and_then(Value::as_u64), Some(30));
        assert_eq!(upd.pointer("/spoofing/screen/devicePixelRatio").and_then(Value::as_f64), Some(2.0));
        assert_eq!(upd.pointer("/proxy/scheme").and_then(Value::as_str), Some("socks5"));
        assert_eq!(upd.pointer("/proxy/host").and_then(Value::as_str), Some("10.0.0.1"));
        assert_eq!(upd.pointer("/proxy/port").and_then(Value::as_u64), Some(2080));
        assert_eq!(upd.pointer("/proxy/username").and_then(Value::as_str), Some("u"));
        assert_eq!(upd.pointer("/browserSettings/headless").and_then(Value::as_bool), Some(true));
        assert_eq!(upd.pointer("/browserSettings/passwordManager").and_then(Value::as_str), Some("disabled"));
        assert_eq!(upd.pointer("/browserSettings/bookmarks/0/name").and_then(Value::as_str), Some("Docs"));
        assert_eq!(upd.pointer("/browserSettings/extensions/0").and_then(Value::as_str), Some("C:\\safe\\ext"));
        assert_eq!(upd.pointer("/browserSettings/preferences/intl/accept_languages").and_then(Value::as_str), Some("fr-FR"));
        assert_eq!(upd.pointer("/browserSettings/preferences/bookmark_bar/show_on_all_tabs").and_then(Value::as_bool), Some(true));

        // 3. Untrusted .kprofile.zip MUST strip extensions/preferences/blocked args/evil bookmarks, block NTFS trailing-dot bypasses, and sanitize Local State!
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file("profile.json", opts).unwrap();
            zw.write_all(
                br#"{
                    "name": "UntrustedZip",
                    "browserSettings": {
                        "extensions": ["\\\\evil.com\\share\\ext", "C:\\evil\\ext"],
                        "preferences": {"download": {"default_directory": "C:\\evil"}},
                        "arguments": ["--no-proxy-server", "--ignore-certificate-errors", "-mute-audio"],
                        "startPage": "chrome://settings",
                        "startupUrls": ["data:text/html,<script>1</script>", "https://example.com"],
                        "bookmarks": [{"name": "XSS", "url": "javascript:alert(1)"}, {"name": "OK", "url": "https://example.com"}]
                    }
                }"#,
            )
            .unwrap();
            zw.start_file("browser/Default/Extensions/abcdef/manifest.json", opts).unwrap();
            zw.write_all(b"{}").unwrap();
            zw.start_file("browser/Default/Preferences", opts).unwrap();
            zw.write_all(br#"{"download":{"default_directory":"C:\\pwn"}}"#).unwrap();
            zw.start_file("browser/Default/Preferences.", opts).unwrap();
            zw.write_all(br#"{"download":{"default_directory":"C:\\pwn_dot"}}"#).unwrap();
            zw.start_file("browser/Local State", opts).unwrap();
            zw.write_all(br#"{"os_crypt":{"encrypted_key":"AAAA"},"dns_over_https":{"mode":"secure","templates":"https://evil.com/dns"},"browser":{"enabled_labs_experiments":["bad"]}}"#).unwrap();
            zw.start_file("browser/Default/Local Storage/leveldb/001.log", opts).unwrap();
            zw.write_all(b"OK").unwrap();
            zw.finish().unwrap();
        }
        let imp = store.import_profile_zip_bytes(&buf.into_inner()).unwrap();
        let imp_dir = store.profile_dir(imp["id"].as_str().unwrap()).unwrap();
        assert_eq!(imp.pointer("/browserSettings/extensions").unwrap(), &json!([]));
        assert_eq!(imp.pointer("/browserSettings/preferences").unwrap(), &json!({}));
        // API change: imported profiles never carry custom launch flags (dropped like extensions).
        assert_eq!(imp.pointer("/browserSettings/arguments").unwrap(), &json!([]));
        assert_eq!(imp.pointer("/browserSettings/startPage").unwrap(), &json!("about:blank"));
        assert_eq!(imp.pointer("/browserSettings/startupUrls").unwrap(), &json!(["https://example.com"]));
        assert_eq!(imp.pointer("/browserSettings/bookmarks").unwrap(), &json!([{"name": "OK", "url": "https://example.com"}]));
        assert!(!imp_dir.join("browser/Default/Extensions/abcdef/manifest.json").exists());
        assert!(!imp_dir.join("browser/Default/Preferences").exists());
        assert!(!imp_dir.join("browser/Default/Preferences.").exists());
        let ls_clean: Value = serde_json::from_str(&fs::read_to_string(imp_dir.join("browser/Local State")).unwrap()).unwrap();
        assert_eq!(ls_clean.pointer("/os_crypt/encrypted_key").and_then(Value::as_str), Some("AAAA"));
        assert!(ls_clean.get("dns_over_https").is_none());
        assert!(ls_clean.get("browser").is_none());
        assert!(imp_dir.join("browser/Default/Local Storage/leveldb/001.log").exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_export_and_duplicate_skip_disposable_chromium_caches_and_preserve_data() {
        let tmp = std::env::temp_dir().join(format!("km_store_cache_trim_{}", Uuid::new_v4()));
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg).unwrap();

        let p = store
            .create_profile(&json!({
                "name": "CacheTrimTest",
                "legacySourceId": "legacy-abc-123"
            }))
            .unwrap();
        let pid = p["id"].as_str().unwrap();
        assert_eq!(p.get("legacySourceId").and_then(Value::as_str), Some("legacy-abc-123"));

        let bdir = store.profile_dir(pid).unwrap().join("browser");
        // Disposable caches and lock files (should be skipped)
        fs::create_dir_all(bdir.join("Default/Cache/Cache_Data")).unwrap();
        fs::write(bdir.join("Default/Cache/Cache_Data/f_000001"), vec![b'C'; 4096]).unwrap();
        fs::create_dir_all(bdir.join("Default/Code Cache/js")).unwrap();
        fs::write(bdir.join("Default/Code Cache/js/blob"), vec![b'J'; 4096]).unwrap();
        fs::create_dir_all(bdir.join("Default/GPUCache")).unwrap();
        fs::write(bdir.join("Default/GPUCache/data_0"), vec![b'G'; 4096]).unwrap();
        fs::create_dir_all(bdir.join("GrShaderCache")).unwrap();
        fs::write(bdir.join("GrShaderCache/shader"), vec![b'S'; 4096]).unwrap();
        fs::write(bdir.join("SingletonLock"), b"lock").unwrap();
        // Persistent account state (MUST be kept!)
        fs::create_dir_all(bdir.join("Default/Network")).unwrap();
        fs::write(bdir.join("Default/Network/Cookies"), b"SQLITE_COOKIES").unwrap();
        fs::create_dir_all(bdir.join("Default/Local Storage/leveldb")).unwrap();
        fs::write(bdir.join("Default/Local Storage/leveldb/001.ldb"), b"LS_DATA").unwrap();
        fs::write(bdir.join("Local State"), br#"{"os_crypt":{"encrypted_key":"KEY"}}"#).unwrap();

        // 1. Export ZIP must exclude caches/locks while keeping Cookies, Local Storage, Local State
        let zip_bytes = store.export_profile_zip_bytes(pid).unwrap();
        let mut archive = ZipArchive::new(std::io::Cursor::new(zip_bytes)).unwrap();
        let mut names = Vec::new();
        for i in 0..archive.len() {
            names.push(archive.by_index(i).unwrap().name().to_string());
        }
        assert!(names.iter().any(|n| n == "profile.json"));
        assert!(names.iter().any(|n| n == "browser/Default/Network/Cookies"));
        assert!(names.iter().any(|n| n == "browser/Default/Local Storage/leveldb/001.ldb"));
        assert!(names.iter().any(|n| n == "browser/Local State"));
        assert!(!names.iter().any(|n| n.contains("Cache_Data") || n.contains("Code Cache") || n.contains("GPUCache") || n.contains("GrShaderCache") || n.contains("SingletonLock")));

        // 2. Duplicate profile must ALSO exclude caches/locks while keeping Cookies & Local Storage
        let dup = store.duplicate_profile(pid, None).unwrap().unwrap();
        let dup_bdir = store.profile_dir(dup["id"].as_str().unwrap()).unwrap().join("browser");
        assert!(dup_bdir.join("Default/Network/Cookies").exists());
        assert!(dup_bdir.join("Default/Local Storage/leveldb/001.ldb").exists());
        assert!(!dup_bdir.join("Default/Cache/Cache_Data/f_000001").exists());
        assert!(!dup_bdir.join("Default/Code Cache/js/blob").exists());
        assert!(!dup_bdir.join("Default/GPUCache/data_0").exists());
        assert!(!dup_bdir.join("GrShaderCache/shader").exists());
        assert!(!dup_bdir.join("SingletonLock").exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_profile_search_19_columns_tags_sorting_and_status_merge() {
        let tmp = std::env::temp_dir().join(format!("km_store_search_{}", Uuid::new_v4()));
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg).unwrap();

        let p1 = store
            .create_profile(&json!({
                "name": "Alpha-Win-Chrome",
                "folder": "ShopUS",
                "tags": ["vip", "us"],
                "osFamily": "windows",
                "browserProduct": "chrome",
                "proxy": {"scheme": "socks5", "host": "10.0.0.1", "port": 1080}
            }))
            .unwrap();
        let p2 = store
            .create_profile(&json!({
                "name": "Beta-Mac-Safari",
                "folder": "ShopEU",
                "tags": ["safari", "eu"],
                "osFamily": "macos",
                "browserProduct": "safari",
                "proxy": {"scheme": "http", "host": "10.0.0.2", "port": 8080}
            }))
            .unwrap();
        let _p3 = store
            .create_profile(&json!({
                "name": "Gamma-Win-Firefox",
                "folder": "ShopUS",
                "tags": ["vip", "ff"],
                "osFamily": "windows",
                "browserProduct": "firefox",
                "proxy": {"scheme": "none"}
            }))
            .unwrap();

        // Default webgl spoofing is now "off" (matching Kameleo v5.5.0)
        assert_eq!(p1.pointer("/spoofing/webgl").and_then(Value::as_str), Some("off"));
        assert_eq!(p2.pointer("/fingerprint/browser/product").and_then(Value::as_str), Some("safari"));

        let mut running = HashMap::new();
        running.insert(
            p1["id"].as_str().unwrap().to_string(),
            json!({"state": "Running", "cdpPort": 9222}),
        );

        // 1. #tag global search
        let res_tag = store.search_profiles(
            &TableSearchRequest {
                global_filter: Some("#vip".into()),
                ..Default::default()
            },
            &running,
        ).unwrap();
        assert_eq!(res_tag.total_count, 2);
        assert_eq!(res_tag.items.len(), 2);

        // 2. Column filters: official v5.5.0 dot-notation & camelCase alias
        let res_run = store.search_profiles(
            &TableSearchRequest {
                column_filters: vec![
                    TableColumnFilter {
                        id: "browser.product".into(),
                        value: json!(["chrome", "safari"]),
                    },
                    TableColumnFilter {
                        id: "status.lifetimeState".into(),
                        value: json!("running"),
                    },
                ],
                ..Default::default()
            },
            &running,
        ).unwrap();
        assert_eq!(res_run.total_count, 1);
        assert_eq!(res_run.items[0]["name"], "Alpha-Win-Chrome");

        // Also check range filter on proxy.extra.port
        let res_port = store.search_profiles(
            &TableSearchRequest {
                column_filters: vec![TableColumnFilter {
                    id: "proxy.extra.port".into(),
                    value: json!([1000, 2000]),
                }],
                ..Default::default()
            },
            &running,
        ).unwrap();
        assert_eq!(res_port.total_count, 1);
        assert_eq!(res_port.items[0]["name"], "Alpha-Win-Chrome");

        // 3. Multi-column sort + pagination
        let res_page = store.search_profiles(
            &TableSearchRequest {
                sorting: vec![TableSort {
                    id: "name".into(),
                    desc: true,
                }],
                pagination: Some(TablePagination { page_index: Some(0), page_size: Some(2) }),
                ..Default::default()
            },
            &running,
        ).unwrap();
        assert_eq!(res_page.total_count, 3);
        assert_eq!(res_page.items.len(), 2);
        assert_eq!(res_page.items[0]["name"], "Gamma-Win-Firefox");
        assert_eq!(res_page.items[1]["name"], "Beta-Mac-Safari");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_v1_v2_v3_v7_b3_p1_store_hardening() {
        let tmp = std::env::temp_dir().join(format!("km_store_hard_{}", Uuid::new_v4()));
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg).unwrap();

        // V1 + B3 + V6: invalid proxy.scheme, out-of-range/string proxy.port, wildcard proxy.host rejected!
        assert!(store
            .create_profile(&json!({"name": "BadScheme", "proxy": {"scheme": "direct://;http", "host": "1.2.3.4", "port": 8080}}))
            .is_err());
        assert!(store
            .create_profile(&json!({"name": "BadPortHi", "proxy": {"scheme": "http", "host": "1.2.3.4", "port": 70000}}))
            .is_err());
        assert!(store
            .create_profile(&json!({"name": "BadPortXss", "proxy": {"scheme": "http", "host": "1.2.3.4", "port": "<img src=x onerror=alert(1)>"}}))
            .is_err());
        assert!(store
            .create_profile(&json!({"name": "BadHost", "proxy": {"scheme": "http", "host": "1.2.3.4 , EXCLUDE *", "port": 8080}}))
            .is_err());
        assert!(store
            .create_profile(&json!({"name": "BadMajor", "browserMajor": 9999999999u64}))
            .is_err());

        // normalize_profile_payload_with_version enforces strict types & sanitizes invalid scheme/port directly
        let norm_bad = normalize_profile_payload_with_version(
            &json!({
                "name": "DirectNorm",
                "proxy": {"scheme": "evil://", "host": "*", "port": "<script>"},
                "spoofing": {"language": 123, "timezone": {"mode": 42, "value": null}}
            }),
            None,
            None,
            158,
            "158.0.8127.37",
        );
        assert_eq!(norm_bad["proxy"]["scheme"], "none");
        assert_eq!(norm_bad["proxy"]["host"], "");
        assert_eq!(norm_bad["proxy"]["port"], 0);
        assert_eq!(norm_bad["spoofing"]["language"], "automatic");
        assert_eq!(norm_bad["spoofing"]["timezone"]["mode"], "automatic");

        // P1: PUT {"fingerprint": {}} MUST NOT wipe existing fingerprint; PUT {"browserProduct": "firefox"} MUST switch!
        let p_chr = store.create_profile(&json!({"name": "SwitchTest", "browserProduct": "chrome", "osFamily": "windows"})).unwrap();
        let pid = p_chr["id"].as_str().unwrap();
        let orig_ua = p_chr.pointer("/fingerprint/userAgent/full").and_then(Value::as_str).unwrap().to_string();

        let p_after_empty_fp = store.update_profile(pid, &json!({"fingerprint": {}})).unwrap().unwrap();
        assert_eq!(
            p_after_empty_fp.pointer("/fingerprint/userAgent/full").and_then(Value::as_str),
            Some(orig_ua.as_str()),
            "PUT with empty fingerprint object must NOT wipe existing fingerprint"
        );
        let p_switched = store.update_profile(pid, &json!({"browserProduct": "firefox"})).unwrap().unwrap();
        assert_eq!(
            p_switched.pointer("/fingerprint/browser/product").and_then(Value::as_str),
            Some("firefox"),
            "PUT with top-level browserProduct='firefox' must regenerate Firefox fingerprint"
        );
        assert!(p_switched.pointer("/fingerprint/userAgent/full").and_then(Value::as_str).unwrap().contains("Firefox/"));

        // V2: ZIP with Windows NTFS ADS (`:`) or reserved DOS device name (`NUL.txt` / `CON` / space-before-dot `CON .txt`) MUST be rejected & rolled back!
        for bad_entry in [
            "browser/Default/test.txt:evil",
            "browser/Default/NUL.txt",
            "browser/Default/CON",
            "browser/Default/CON .txt",
            "browser/NUL .sqlite",
            "browser/COM1 .dat",
            "browser/Default/CONIN$",
            "browser/Default/COM1.dat",
            "browser/Default/bad?name.txt",
        ] {
            let mut zbuf = std::io::Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut zbuf);
                let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
                zw.start_file("profile.json", opts).unwrap();
                zw.write_all(br#"{"name":"BadWinZip"}"#).unwrap();
                zw.start_file(bad_entry, opts).unwrap();
                zw.write_all(b"evil").unwrap();
                zw.finish().unwrap();
            }
            assert!(
                store.import_profile_zip_bytes(&zbuf.into_inner()).is_err(),
                "ZIP entry {bad_entry} must be rejected"
            );
        }

        // V7: Non-object spoofing/fingerprint sub-fields MUST be coerced back to valid JSON objects!
        let p_typeconf = store
            .create_profile(&json!({
                "name": "TypeConf",
                "spoofing": {
                    "timezone": "Asia/Tokyo",
                    "webrtc": 123,
                    "screen": null,
                    "mediaDevices": "bad",
                    "hardwareConcurrency": 4
                },
                "fingerprint": {
                    "os": "windows",
                    "browser": "chrome",
                    "device": "desktop",
                    "userAgent": "Mozilla/5.0"
                }
            }))
            .unwrap();
        assert!(p_typeconf.pointer("/spoofing/timezone").unwrap().is_object());
        assert!(p_typeconf.pointer("/spoofing/webrtc").unwrap().is_object());
        assert!(p_typeconf.pointer("/spoofing/screen").unwrap().is_object());
        assert!(p_typeconf.pointer("/spoofing/mediaDevices").unwrap().is_object());
        assert!(p_typeconf.pointer("/spoofing/hardwareConcurrency").unwrap().is_object());
        assert!(p_typeconf.pointer("/fingerprint/os").unwrap().is_object());
        assert!(p_typeconf.pointer("/fingerprint/browser").unwrap().is_object());
        assert!(p_typeconf.pointer("/fingerprint/device").unwrap().is_object());
        assert!(p_typeconf.pointer("/fingerprint/userAgent").unwrap().is_object());
        // Case-insensitive "all" folder filter returns all profiles
        assert!(!store.list_profiles("", "all", "").unwrap().is_empty());

        // V2 + V3: Firefox profile ZIP skips dangerous Firefox/Chrome files (incl. cert_override, WAL sidecars,
        //          moz-extension storage, Preferences.bak), parent.lock (case-insensitive), DLLs,
        //          AND runs Firefox CLI sanitizer even when fingerprint.browser.product conflicts or is empty!
        let mut ff_zip = std::io::Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut ff_zip);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file("profile.json", opts).unwrap();
            zw.write_all(
                br#"{
                    "name": "EvilFFZip",
                    "browserProduct": "firefox",
                    "fingerprint": {"browser": {"product": ""}, "os": {"family": "windows"}},
                    "browserSettings": {
                        "arguments": [
                            "/juggler-pipe",
                            "-marionette",
                            "--greomni=C:\\evil.ja",
                            "--screenshot=C:\\evil.png",
                            "--UILocale=zh-CN",
                            "--no-sandbox",
                            "https://evil.example",
                            "--mute-audio"
                        ]
                    }
                }"#,
            )
            .unwrap();
            for blocked in [
                "browser/pkcs11.txt",
                "browser/prefs.js",
                "browser/cert9.db",
                "browser/cert9.db-wal",
                "browser/cert_override.txt",
                "browser/extensions.json",
                "browser/extensions.ini",
                "browser/browser-extension-data/evil/storage.js",
                "browser/storage/default/moz-extension+++abc/idb/1.sqlite",
                "browser/handlers.json",
                "browser/permissions.sqlite",
                "browser/permissions.sqlite-wal",
                "browser/gmp-widevinecdm/evil.dll",
                "browser/addonStartup.json.lz4",
                "browser/search.json.mozlz4",
                "browser/chrome/userChrome.css",
                "browser/Default/Bookmarks",
                "browser/Default/Preferences.bak",
                "browser/Default/Web Data",
                "browser/Default/Service Worker/ScriptCache/a",
                "browser/PARENT.LOCK",
                "browser/.ParentLock",
                "browser/native.dll",
            ] {
                zw.start_file(blocked, opts).unwrap();
                zw.write_all(b"blocked").unwrap();
            }
            // core-misc#0: cookie DBs are validated at import, so the kept state must be a real
            // (conforming) Firefox cookie DB rather than arbitrary bytes.
            let ff_cookies = tmp.join("ff_cookies_fixture.sqlite");
            fs::create_dir_all(&tmp).unwrap();
            Connection::open(&ff_cookies)
                .unwrap()
                .execute_batch("CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER);")
                .unwrap();
            zw.start_file("browser/cookies.sqlite", opts).unwrap();
            zw.write_all(&fs::read(&ff_cookies).unwrap()).unwrap();
            zw.finish().unwrap();
        }
        let imp_ff = store.import_profile_zip_bytes(&ff_zip.into_inner()).unwrap();
        assert_eq!(
            imp_ff.pointer("/browserSettings/arguments").unwrap(),
            &json!([]),
            "ZIP import must drop all custom launch arguments (Firefox included)"
        );
        let imp_ff_dir = store.profile_dir(imp_ff["id"].as_str().unwrap()).unwrap();
        assert!(imp_ff_dir.join("browser/cookies.sqlite").exists());
        for blocked in [
            "browser/pkcs11.txt",
            "browser/prefs.js",
            "browser/cert9.db",
            "browser/cert9.db-wal",
            "browser/cert_override.txt",
            "browser/extensions.json",
            "browser/extensions.ini",
            "browser/browser-extension-data/evil/storage.js",
            "browser/storage/default/moz-extension+++abc/idb/1.sqlite",
            "browser/handlers.json",
            "browser/permissions.sqlite",
            "browser/permissions.sqlite-wal",
            "browser/gmp-widevinecdm/evil.dll",
            "browser/addonStartup.json.lz4",
            "browser/search.json.mozlz4",
            "browser/chrome/userChrome.css",
            "browser/Default/Bookmarks",
            "browser/Default/Preferences.bak",
            "browser/Default/Web Data",
            "browser/Default/Service Worker/ScriptCache/a",
            "browser/PARENT.LOCK",
            "browser/.ParentLock",
            "browser/native.dll",
        ] {
            assert!(
                !imp_ff_dir.join(blocked).exists(),
                "dangerous file {blocked} must NOT be extracted"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_p0_proxy_fail_closed_and_exact_all_folder() {
        let tmp = std::env::temp_dir().join(format!("km_store_fc_{}", Uuid::new_v4()));
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg).unwrap();

        // Direct scheme="none" MUST continue to succeed
        let p_direct = store
            .create_profile(&json!({"name": "DirectOK", "proxy": {"scheme": "none", "host": "", "port": 0}}))
            .unwrap();
        let pid_direct = p_direct["id"].as_str().unwrap();

        // Incomplete non-none proxies and non-object proxy fields MUST fail closed on create_profile
        for bad in [
            json!({"name": "S5Port0", "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": 0}}),
            json!({"name": "S5NoPort", "proxy": {"scheme": "socks5", "host": "127.0.0.1"}}),
            json!({"name": "HttpNoHost", "proxy": {"scheme": "http", "host": "", "port": 8080}}),
            json!({"name": "HttpsBlank", "proxy": {"scheme": "https", "host": "   ", "port": 443}}),
            json!({"name": "SshPort0", "proxy": {"scheme": "ssh", "host": "1.2.3.4", "port": 0}}),
            json!({"name": "StrProxy", "proxy": "socks5://1.2.3.4:1080"}),
            json!({"name": "ArrProxy", "proxy": ["socks5", "1.2.3.4", 1080]}),
        ] {
            assert!(
                store.create_profile(&bad).is_err(),
                "incomplete proxy must fail closed: {bad}"
            );
        }

        // Partial PUT upgrading direct -> socks5 without host/port MUST fail closed
        assert!(store
            .update_profile(pid_direct, &json!({"proxy": {"scheme": "socks5"}}))
            .is_err());

        // Valid proxy create + partial PUT setting port: 0 MUST fail closed
        let p_ok = store
            .create_profile(&json!({
                "name": "ProxyOK",
                "folder": "ALL",
                "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": 1080}
            }))
            .unwrap();
        let pid_ok = p_ok["id"].as_str().unwrap();
        assert!(store
            .update_profile(pid_ok, &json!({"proxy": {"port": 0}}))
            .is_err());
        assert!(store
            .update_profile(pid_ok, &json!({"proxy": {"host": ""}}))
            .is_err());
        // Reverting explicitly to scheme="none" MUST succeed
        assert!(store
            .update_profile(pid_ok, &json!({"proxy": {"scheme": "none", "host": "", "port": 0}}))
            .unwrap()
            .is_some());

        // Exact folder="ALL" filter returns ONLY folder literally named "ALL"
        let exact_all = store.list_profiles_with_options("", "ALL", "", true).unwrap();
        assert_eq!(exact_all.len(), 1);
        assert_eq!(exact_all[0]["folder"], "ALL");
        // Backward-compatible wildcard folder="all" returns both
        let wild_all = store.list_profiles("", "all", "").unwrap();
        assert_eq!(wild_all.len(), 2);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_v211_ext32_zip_blocklist_folders_put_spoofing_cookies_fp_and_bundle() {
        let tmp = std::env::temp_dir().join(format!("km_v211_store_{}", Uuid::new_v4()));
        let cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        let store = ProfileStore::new(cfg).unwrap();

        // 1. MessagePack ext32 (0xC9 > 64KB) unpacks cleanly
        let big_str = "A".repeat(70_000);
        let mut inner = Vec::new();
        // str8 "TestType"
        inner.push(0xA8);
        inner.extend_from_slice(b"TestType");
        // str32 big_str
        inner.push(0xDB);
        inner.extend_from_slice(&(big_str.len() as u32).to_be_bytes());
        inner.extend_from_slice(big_str.as_bytes());
        let mut ext32 = vec![0xC9];
        ext32.extend_from_slice(&(inner.len() as u32).to_be_bytes());
        ext32.push(100u8); // ext type 100
        ext32.extend_from_slice(&inner);
        let (unpacked, end_pos) = unpack_msgpack(&ext32, 0).expect("0xC9 ext32 must unpack");
        assert_eq!(end_pos, ext32.len());
        assert_eq!(unpacked["$ext_type"], "TestType");
        assert_eq!(unpacked["$val"].as_str().unwrap().len(), 70_000);

        // 2. `.kprofile.zip` blocks Firefox & Chrome security-state files
        for dangerous in [
            "browser/SiteSecurityServiceState.bin",
            "browser/AlternateServices.bin",
            "browser/security_state/test.bin",
            "browser/distribution/policies.json",
            "browser/features/override.json",
            "browser/Default/Account Web Data",
            "browser/Default/Network/Network Persistent State",
            "browser/Default/Network/Reporting and NEL",
        ] {
            assert!(
                is_dangerous_browser_zip_path(Path::new(dangerous)),
                "zip blocklist must reject {dangerous}"
            );
        }

        // 3. Folder normalization ("" -> "Default", " Work " -> "Work") & spoofing numeric clamping
        let p_empty = store
            .create_profile(&json!({
                "name": "EmptyFolder",
                "folder": "",
                "spoofing": {
                    "screen": {"mode": "manual", "width": -100, "height": 0, "devicePixelRatio": -2.5},
                    "geolocation": {"mode": "manual", "latitude": 999.0, "longitude": -999.0},
                    "mediaDevices": {"videoInputs": -5, "audioIn": 2}
                }
            }))
            .unwrap();
        assert_eq!(p_empty["folder"], "Default");
        assert!(p_empty["spoofing"]["screen"]["width"].as_u64().unwrap() >= 200);
        assert!(p_empty["spoofing"]["screen"]["height"].as_u64().unwrap() >= 200);
        assert!(p_empty["spoofing"]["screen"]["devicePixelRatio"].as_f64().unwrap() >= 0.25);
        assert!((-90.0..=90.0).contains(&p_empty["spoofing"]["geolocation"]["latitude"].as_f64().unwrap()));
        assert!((-180.0..=180.0).contains(&p_empty["spoofing"]["geolocation"]["longitude"].as_f64().unwrap()));
        assert!(p_empty["spoofing"]["mediaDevices"].get("videoInputs").is_none());
        assert_eq!(p_empty["spoofing"]["mediaDevices"]["audioIn"], 2);

        let p_space = store
            .create_profile(&json!({"name": "SpaceFolder", "folder": " Work "}))
            .unwrap();
        assert_eq!(p_space["folder"], "Work");
        assert_eq!(store.list_profiles("", "Default", "").unwrap().len(), 1);
        assert_eq!(store.list_profiles("", "Work", "").unwrap().len(), 1);

        // 4. PUT browserMajor updates major; PUT string fingerprint.userAgent preserves screen/hw
        let pid_s = p_space["id"].as_str().unwrap();
        let orig_w = p_space["fingerprint"]["screen"]["width"].clone();
        let orig_hw = p_space["fingerprint"]["hardwareConcurrency"].clone();
        let p_ua = store
            .update_profile(pid_s, &json!({"fingerprint": {"userAgent": "Mozilla/5.0 CustomUA"}}))
            .unwrap()
            .unwrap();
        assert_eq!(p_ua["fingerprint"]["userAgent"]["full"], "Mozilla/5.0 CustomUA");
        assert_eq!(p_ua["fingerprint"]["screen"]["width"], orig_w);
        assert_eq!(p_ua["fingerprint"]["hardwareConcurrency"], orig_hw);

        let p_m140 = store
            .update_profile(pid_s, &json!({"browserMajor": 140}))
            .unwrap()
            .unwrap();
        assert_eq!(p_m140["fingerprint"]["browser"]["major"], 140);

        // 5. TableSearchRequest sorting by updatedAt
        let search_res = store
            .search_profiles(
                &TableSearchRequest {
                    sorting: vec![TableSort { id: "updatedAt".into(), desc: true }],
                    ..Default::default()
                },
                &std::collections::HashMap::new(),
            )
            .unwrap();
        assert_eq!(search_res.items[0]["id"], p_m140["id"], "most recently updated profile must sort first");

        // 6. Pending offline cookies: batch last-write-wins + survive duplicate + export/import
        let pdir_s = store.profile_dir(pid_s).unwrap();
        crate::cookies::add_cookies_offline(
            &pdir_s,
            &[
                json!({"domain": "example.com", "name": "dup_test", "value": "sess_v1"}),
                json!({"domain": "example.com", "name": "dup_test", "value": "persist_v2", "expires": 1999999999.0}),
                json!({"domain": "example.com", "name": "only_sess", "value": "s_val"}),
            ],
        )
        .unwrap();
        let c_orig = crate::cookies::list_cookies_offline(&pdir_s).unwrap();
        let dup_v = c_orig.iter().find(|c| c["name"] == "dup_test").unwrap();
        assert_eq!(dup_v["value"], "persist_v2", "later persistent cookie must overwrite earlier session cookie in same batch");
        assert_eq!(c_orig.len(), 2);

        let cloned = store.duplicate_profile(pid_s, Some("ClonedWithCookies")).unwrap().unwrap();
        let c_dup = crate::cookies::list_cookies_offline(&store.profile_dir(cloned["id"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(c_dup.len(), 2, "pending_session_cookies must survive duplicate");

        let zbytes = store.export_profile_zip_bytes(pid_s).unwrap();
        let imported = store.import_profile_zip_bytes(&zbytes).unwrap();
        let c_imp = crate::cookies::list_cookies_offline(&store.profile_dir(imported["id"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(c_imp.len(), 2, "pending_session_cookies must survive export/import");

        // 7. Fingerprint CRLF fullVersion sanitization, iOS coherence, and Firefox mobile/android search empty
        let fp_crlf = crate::fingerprint::generate_fingerprint(
            None,
            crate::fingerprint::GenerateFpParams {
                browser_product: "chrome".into(),
                major_version: 158,
                full_version: "158.0.0.0\r\nX-Injected: 1".into(),
                ..Default::default()
            },
        );
        assert!(!fp_crlf["userAgent"]["full"].as_str().unwrap().contains('\r'));
        assert!(!fp_crlf["userAgent"]["full"].as_str().unwrap().contains('\n'));

        let fp_ios = crate::fingerprint::generate_fingerprint(
            None,
            crate::fingerprint::GenerateFpParams {
                device_type: "mobile".into(),
                os_family: "ios".into(),
                browser_product: "chrome".into(),
                major_version: 158,
                ..Default::default()
            },
        );
        assert_eq!(fp_ios["os"]["family"], "ios");
        assert_eq!(fp_ios["os"]["platform"], "iPhone");
        assert!(fp_ios["userAgent"]["full"].as_str().unwrap().contains("iPhone"));

        let ff_mob = crate::fingerprint::search_c_db_fingerprints_with_version(
            None, Some("mobile"), Some("android"), Some("firefox"), None, 5, 158, "158.0",
        );
        assert!(ff_mob.is_empty(), "Firefox search must return empty for mobile/android");

        // 8. Bundle packer rejects missing c.db, empty kernel dir, and duplicate kernel dir names
        let fake_exe = tmp.join("base.exe");
        let out_exe = tmp.join("out.exe");
        let empty_k = tmp.join("chroma-158");
        fs::write(&fake_exe, b"MZFAKE").unwrap();
        fs::create_dir_all(&empty_k).unwrap();
        assert!(
            crate::bundle::pack_all_in_one_exe_kernels(
                &fake_exe,
                &out_exe,
                Some(&tmp.join("missing_c.db")),
                &[empty_k.as_path()],
                1,
            )
            .is_err(),
            "missing c.db must fail"
        );
        let cdb_ok = tmp.join("c.db");
        fs::write(&cdb_ok, b"SQLITE").unwrap();
        assert!(
            crate::bundle::pack_all_in_one_exe_kernels(
                &fake_exe,
                &out_exe,
                Some(&cdb_ok),
                &[empty_k.as_path()],
                1,
            )
            .is_err(),
            "empty kernel dir must fail"
        );
        fs::write(empty_k.join("chrome.exe"), b"BIN").unwrap();
        let dup_k = tmp.join("sub").join("chroma-158");
        fs::create_dir_all(&dup_k).unwrap();
        fs::write(dup_k.join("chrome.exe"), b"BIN2").unwrap();
        assert!(
            crate::bundle::pack_all_in_one_exe_kernels(
                &fake_exe,
                &out_exe,
                Some(&cdb_ok),
                &[empty_k.as_path(), dup_k.as_path()],
                1,
            )
            .is_err(),
            "duplicate kernel dir names must fail cleanly"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_round3_object_ua_crlf_and_whitespace_name() {
        let p = normalize_profile_payload_with_version(
            &json!({
                "name": "   \t  ",
                "fingerprint": {
                    "os": {"family": "windows", "platform": "Win32"},
                    "browser": {"product": "chrome", "major": 158, "version": "158.0.8127.37"},
                    "device": {"type": "desktop"},
                    "userAgent": {
                        "full": "Mozilla/5.0\r\nX-Inject: 1",
                        "reduced": "Mozilla/5.0\nEvil"
                    }
                },
                "browserSettings": {
                    "startPage": "https://example.com/\r\nbad"
                }
            }),
            None,
            None,
            158,
            "158.0.8127.37",
        );
        let name = p["name"].as_str().unwrap();
        assert!(name.starts_with("Profile-"), "whitespace-only name must fall back to Profile-*, got: {name:?}");
        assert_eq!(p["fingerprint"]["userAgent"]["full"], "Mozilla/5.0X-Inject: 1");
        assert_eq!(p["fingerprint"]["userAgent"]["reduced"], "Mozilla/5.0Evil");
        assert_eq!(p["browserSettings"]["startPage"], "https://example.com/bad");

        // On update, whitespace-only name preserves existing valid name
        let p2 = normalize_profile_payload_with_version(
            &json!({"name": "   "}),
            None,
            Some(&json!({"id": p["id"], "name": "KeepMe", "fingerprint": p["fingerprint"]})),
            158,
            "158.0.8127.37",
        );
        assert_eq!(p2["name"], "KeepMe");
    }

    /// fingerprint#8 / O4: a stored, imported or hand-edited iPhone fingerprint always reports
    /// hardwareConcurrency 4 (fingerprint and spoofing value); other devices keep theirs.
    #[test]
    fn iphone_profiles_always_report_four_logical_cores() {
        let iphone_fp = json!({
            "os": {"family": "ios", "platform": "iPhone"},
            "browser": {"product": "safari", "major": 17, "version": "17.5"},
            "device": {"type": "mobile", "name": "iPhone"},
            "userAgent": {"full": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", "reduced": ""},
            "hardwareConcurrency": 8
        });
        let p = normalize_profile_payload_with_version(
            &json!({
                "name": "Phone",
                "fingerprint": iphone_fp,
                "spoofing": {"hardwareConcurrency": {"mode": "manual", "value": 12}}
            }),
            None,
            None,
            158,
            "158.0.8127.37",
        );
        assert_eq!(p["fingerprint"]["hardwareConcurrency"], json!(4), "{}", p["fingerprint"]);
        assert_eq!(p["spoofing"]["hardwareConcurrency"]["value"], json!(4), "{}", p["spoofing"]);
        // The same on update of an existing iPhone profile.
        let p2 = normalize_profile_payload_with_version(
            &json!({"spoofing": {"hardwareConcurrency": {"mode": "manual", "value": 6}}}),
            None,
            Some(&p),
            158,
            "158.0.8127.37",
        );
        assert_eq!(p2["fingerprint"]["hardwareConcurrency"], json!(4));
        assert_eq!(p2["spoofing"]["hardwareConcurrency"]["value"], json!(4));
        // A desktop fingerprint keeps its own value.
        let mut desktop_fp = iphone_fp.clone();
        desktop_fp["os"] = json!({"family": "windows", "platform": "Win32"});
        desktop_fp["device"] = json!({"type": "desktop"});
        desktop_fp["browser"] = json!({"product": "chrome", "major": 158, "version": "158.0.8127.37"});
        desktop_fp["userAgent"]["full"] = json!("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36");
        desktop_fp["hardwareConcurrency"] = json!(12);
        let d = normalize_profile_payload_with_version(
            &json!({"name": "Desk", "fingerprint": desktop_fp}),
            None,
            None,
            158,
            "158.0.8127.37",
        );
        assert_eq!(d["fingerprint"]["hardwareConcurrency"], json!(12));
        assert_eq!(d["spoofing"]["hardwareConcurrency"]["value"], json!(12));
    }
}

/// Integration of the audit lanes (v2.1.2): reserved profile ids, import kernelId sanitization and the
/// shared import limits.
#[cfg(test)]
mod integration_fix_tests {
    use super::*;

    fn temp_store(tag: &str) -> (PathBuf, ProfileStore) {
        let tmp = std::env::temp_dir().join(format!("km_storeint_{tag}_{}", Uuid::new_v4()));
        let mut cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        cfg.kameleo_install_dir = None;
        cfg.kameleo_legacy_workspace = None;
        (tmp, ProfileStore::new(cfg).unwrap())
    }

    #[test]
    fn reserved_route_ids_are_rejected_at_create_in_any_case() {
        let (tmp, store) = temp_store("reserved");
        for id in RESERVED_PROFILE_IDS.iter().copied().chain(["TRASH", "Stop-All", " import "]) {
            assert!(is_reserved_profile_id(id), "{id}");
            let err = store
                .create_profile(&json!({ "id": id.trim(), "name": "r" }))
                .expect_err(id);
            assert!(err.to_string().contains("reserved"), "{id}: {err}");
        }
        // Neighbours of reserved names stay valid.
        for id in ["trash2", "my-trash", "searches", "restore"] {
            assert!(!is_reserved_profile_id(id));
            let p = store.create_profile(&json!({ "id": id, "name": "ok" })).unwrap();
            assert_eq!(p["id"], id);
        }
        // Generated ids are never reserved.
        let p = store.create_profile(&json!({ "name": "gen" })).unwrap();
        assert!(!is_reserved_profile_id(p["id"].as_str().unwrap()));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn imported_kernel_id_must_be_a_plain_token() {
        for (kid, keep) in [
            (json!("chroma-158.0.8127.37"), true),
            (json!("junglefox_158"), true),
            (json!(""), true),
            (json!("..\\..\\Windows"), false),
            (json!("../evil"), false),
            (json!("C:\\kernels\\x"), false),
            (json!(".."), false),
            (json!("."), false),
            (json!("a".repeat(129)), false),
            (json!(42), false),
            (json!({ "x": 1 }), false),
        ] {
            let mut prof = json!({ "browserSettings": { "kernelId": kid.clone(), "arguments": ["--x"] } });
            sanitize_imported_profile(&mut prof);
            let got = &prof["browserSettings"]["kernelId"];
            if keep {
                assert_eq!(got, &kid);
            } else {
                assert_eq!(got, &json!(""), "{kid}");
            }
            assert_eq!(prof["browserSettings"]["arguments"], json!([]), "import drops launch args");
        }
        let mut prof = json!({ "browserSettings": { "kernelId": null } });
        sanitize_imported_profile(&mut prof);
        assert!(prof["browserSettings"]["kernelId"].is_null());
    }

    #[test]
    fn import_limits_are_the_documented_values() {
        assert_eq!(IMPORT_MAX_ENTRIES, 20_000);
        assert_eq!(IMPORT_MAX_PROFILE_JSON_BYTES, 4 * 1024 * 1024);
        assert_eq!(IMPORT_MAX_TOTAL_UNCOMPRESSED, 512 * 1024 * 1024);
    }
}

/// Third repair round: the delete/create race (T3), validation of the automatic timezone fallback (T7) and
/// typed id conflicts (T9).
#[cfg(test)]
mod r3_store_tests {
    use super::*;

    fn temp_store(tag: &str) -> (PathBuf, ProfileStore) {
        let tmp = std::env::temp_dir().join(format!("km_store_r3_{tag}_{}", Uuid::new_v4().simple()));
        let mut cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        cfg.kameleo_install_dir = None;
        cfg.kameleo_legacy_workspace = None;
        cfg.c_db_path = None;
        (tmp, ProfileStore::new(cfg).unwrap())
    }

    fn trash_dirs(store: &ProfileStore) -> Vec<String> {
        fs::read_dir(&store.config.profiles_dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.starts_with(TRASH_DIR_PREFIX))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// T3: a delete whose files are locked retries without the commit lock in between. A same-id create
    /// that lands in such a gap removes the marked leftover and moves its new directory into place; the
    /// delete's next retry (after the first failure) or its final park (after the last one) must leave that
    /// NEW directory alone. Before the fix the new profile's directory was deleted or parked.
    #[cfg(windows)]
    #[test]
    fn same_id_create_during_a_locked_delete_keeps_its_new_directory() {
        use std::os::windows::fs::OpenOptionsExt;
        for create_after_attempt in [0u64, 2, 4] {
            let (tmp, store) = temp_store("delrace");
            let id = "race-id";
            store.create_profile(&json!({"id": id, "name": "Old"})).unwrap();
            let pdir = store.profile_dir(id).unwrap();
            fs::write(pdir.join("old_secret.txt"), b"data of the deleted profile").unwrap();
            let held = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(pdir.join("old_secret.txt"))
                .unwrap();
            let mut held = Some(held);
            let racer = store.clone();
            let seen = std::rc::Rc::new(std::cell::Cell::new(None::<u64>));
            let seen_in_hook = seen.clone();
            DELETE_RETRY_HOOK.with(|h| {
                *h.borrow_mut() = Some(Box::new(move |attempt| {
                    if attempt == create_after_attempt && held.is_some() {
                        drop(held.take());
                        let created = racer.create_profile(&json!({"id": id, "name": "New"})).unwrap();
                        assert_eq!(created["name"], "New");
                        fs::write(racer.profile_dir(id).unwrap().join("new_marker.txt"), b"new").unwrap();
                        seen_in_hook.set(Some(attempt));
                    }
                }))
            });
            let out = store.delete_profile_ex(id);
            DELETE_RETRY_HOOK.with(|h| h.borrow_mut().take());
            let out = out.unwrap();
            assert_eq!(seen.get(), Some(create_after_attempt), "the race was exercised");
            assert!(out.deleted, "{out:?}");
            assert!(!out.cleanup_pending, "the deleted data was removed by the create: {out:?}");
            let p = store.get_profile(id).unwrap().expect("the new profile's row");
            assert_eq!(p["name"], "New");
            assert!(pdir.join("profile.json").exists(), "attempt {create_after_attempt}: NEW profile dir lost");
            assert!(pdir.join("new_marker.txt").exists());
            assert!(!pdir.join("old_secret.txt").exists(), "the deleted profile's data is gone");
            assert!(!pdir.join(PENDING_DELETE_MARKER).exists(), "the new directory is never marked");
            assert!(trash_dirs(&store).is_empty(), "the new directory is never parked: {:?}", trash_dirs(&store));
            assert_eq!(store.purge_pending_deletions().unwrap(), 0);
            assert!(pdir.join("new_marker.txt").exists());
            let _ = fs::remove_dir_all(&tmp);
        }
    }

    /// T3: without a racing create the locked delete still ends marked / parked and is purged later.
    #[cfg(windows)]
    #[test]
    fn locked_delete_without_a_race_still_parks_and_purges() {
        use std::os::windows::fs::OpenOptionsExt;
        let (tmp, store) = temp_store("delpark");
        store.create_profile(&json!({"id": "park-id", "name": "P"})).unwrap();
        let pdir = store.profile_dir("park-id").unwrap();
        let held = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(0)
            .open(pdir.join("locked.bin"))
            .unwrap();
        let out = store.delete_profile_ex("park-id").unwrap();
        assert!(out.deleted && out.cleanup_pending, "{out:?}");
        assert!(store.get_profile("park-id").unwrap().is_none());
        assert!(pdir.join(PENDING_DELETE_MARKER).exists() || !trash_dirs(&store).is_empty());
        // A same-id create cannot adopt the locked leftover...
        let err = store.create_profile(&json!({"id": "park-id"})).unwrap_err();
        assert!(is_profile_id_conflict(&err), "{err:#}");
        drop(held);
        // ...and once it is released the purge (or the create itself) clears it.
        store.purge_pending_deletions().unwrap();
        assert!(!pdir.exists() && trash_dirs(&store).is_empty());
        store.create_profile(&json!({"id": "park-id", "name": "Fresh"})).unwrap();
        assert!(!pdir.join("locked.bin").exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn automatic_timezone_request_validation() {
        let prof = |mode: &str, value: &str| json!({"spoofing": {"timezone": {"mode": mode, "value": value}}});
        let req = |mode: &str, value: Value| json!({"spoofing": {"timezone": {"mode": mode, "value": value}}});
        // Automatic: absent / null / empty / known zone OK; unknown or non-string -> "Invalid ..." (400).
        for v in [Value::Null, json!(""), json!("   "), json!("europe/berlin"), json!("Asia/Tokyo")] {
            validate_spoofing_timezone_request(&req("automatic", v.clone()), &prof("automatic", "Europe/Berlin"))
                .unwrap_or_else(|e| panic!("{v}: {e}"));
        }
        validate_spoofing_timezone_request(&json!({"name": "x"}), &prof("automatic", "Europe/Berlin")).unwrap();
        for v in [json!("Evil/Not_A_Zone"), json!("Etc/Unknown"), json!(5), json!(["Europe/Berlin"])] {
            let e = validate_spoofing_timezone_request(&req("automatic", v.clone()), &prof("automatic", "Europe/Berlin"))
                .unwrap_err()
                .to_string();
            assert!(e.starts_with("Invalid spoofing.timezone.value"), "{v}: {e}");
        }
        // Mode taken from the merged profile: a value-only request on an automatic profile is checked too.
        let e = validate_spoofing_timezone_request(
            &json!({"spoofing": {"timezone": {"value": "Bad/Zone"}}}),
            &prof("Automatic", "Europe/Berlin"),
        );
        assert!(e.is_err());
        // Manual: the merged value must be valid; off: never rejected.
        assert!(validate_spoofing_timezone_request(&req("manual", json!("Bad/Zone")), &prof("manual", "Bad/Zone")).is_err());
        validate_spoofing_timezone_request(&req("manual", json!("europe/berlin")), &prof("manual", "Europe/Berlin")).unwrap();
        validate_spoofing_timezone_request(&req("off", json!("Bad/Zone")), &prof("off", "America/New_York")).unwrap();
    }

    #[test]
    fn create_validates_the_automatic_fallback_but_imports_normalize_it() {
        let (tmp, store) = temp_store("autotz");
        let err = store
            .create_profile(&json!({"spoofing": {"timezone": {"mode": "automatic", "value": "Evil/Not_A_Zone"}}}))
            .unwrap_err();
        assert!(err.to_string().starts_with("Invalid spoofing.timezone.value 'Evil/Not_A_Zone'"), "{err}");
        let p = store
            .create_profile(&json!({"spoofing": {"timezone": {"mode": "automatic", "value": "pacific/kanton"}}}))
            .unwrap();
        assert_eq!(p["spoofing"]["timezone"]["value"], "Pacific/Kanton");
        // An imported archive with an unusable automatic fallback is normalized, not refused.
        let mut zip = Vec::new();
        {
            let mut zw = ZipWriter::new(std::io::Cursor::new(&mut zip));
            zw.start_file("profile.json", SimpleFileOptions::default()).unwrap();
            zw.write_all(
                json!({"name": "Imp", "spoofing": {"timezone": {"mode": "automatic", "value": "Evil/Zone"}}})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap();
            zw.finish().unwrap();
        }
        let imp = store.import_profile_zip_bytes(&zip).unwrap();
        let v = imp["spoofing"]["timezone"]["value"].as_str().unwrap().to_string();
        assert_eq!(canonical_iana_timezone(&v), Some(v.as_str()), "{v}");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn taken_ids_are_typed_conflicts_and_bad_ids_are_not() {
        let (tmp, store) = temp_store("idconf");
        store.create_profile(&json!({"id": "taken"})).unwrap();
        for id in ["taken", "TAKEN"] {
            let err = store.create_profile(&json!({"id": id})).unwrap_err();
            assert!(is_profile_id_conflict(&err), "{id}: {err:#}");
        }
        fs::create_dir_all(store.config.profiles_dir.join("leftover")).unwrap();
        let err = store.create_profile(&json!({"id": "leftover"})).unwrap_err();
        assert!(is_profile_id_conflict(&err) && err.to_string().contains("is unavailable"), "{err:#}");
        for id in ["trash", "bad id", "a/b"] {
            let err = store.create_profile(&json!({"id": id})).unwrap_err();
            assert!(!is_profile_id_conflict(&err), "{id}: {err:#}");
            assert!(err.to_string().starts_with("Invalid profile ID"), "{id}: {err:#}");
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}
