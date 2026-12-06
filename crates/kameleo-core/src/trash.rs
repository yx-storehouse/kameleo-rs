//! Recoverable profile recycle bin (child module of `store`, so it can use the store's private helpers).
//!
//! Layout and invariants:
//! - A trashed profile's whole directory is moved (same-volume rename) from `<data_dir>/profiles/<id>` to
//!   `<data_dir>/trash/<id>`; nothing inside it (cookies, cache, extensions, ...) is touched.
//! - Its SQLite `profiles` row is moved, in ONE transaction, into the `trash` table (`profile_json` keeps the
//!   exact `data_json` string; `row_json` keeps every `profiles` column so a restore re-inserts the identical row).
//!   The listing therefore shows the stored `data_json` snapshot without server-owned overlays such as
//!   `lastOpenedAt` (column `last_opened_at`, kept in `row_json`; a restore brings it back).
//! - Trash = rename dir, then transaction; if the transaction fails the rename is rolled back. Restore is the
//!   mirror image. A failed rename leaves the profile exactly where it was (never a half state).
//! - Purge deletes the `trash` row first (and records a `trash_pending_purge` row in the same transaction), then
//!   moves the directory into `<data_dir>/trash/.purge/` and deletes it. Anything that cannot be deleted right
//!   now stays queued and is retried by [`ProfileStore::retry_pending_trash_purges`] (called at startup).
//! - Ids are matched exactly (like the `profiles` table), but conflicts are detected case-insensitively because
//!   Windows paths are case-insensitive: "ABC" can never be restored next to a live "abc".
//! - All trash/restore/purge mutations are serialised by a process-wide lock; callers additionally hold the
//!   runtime's per-profile offline-op guard so a profile can never be trashed while running/starting/stopping.
//! - Double faults (transaction AND rollback rename both fail) roll forward: the transaction is retried so the
//!   move completes instead of leaving data stranded; a later retry or startup reconciliation finishes it.

use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::anyhow;
use base64::Engine as _;
use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Map, Value};
use uuid::Uuid;
use walkdir::WalkDir;

use super::ProfileStore;

const TRASH_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS trash (\
        id TEXT PRIMARY KEY,\
        name TEXT NOT NULL DEFAULT '',\
        profile_json TEXT NOT NULL,\
        row_json TEXT,\
        deleted_at TEXT NOT NULL,\
        size_bytes INTEGER NOT NULL DEFAULT 0\
    );\
    CREATE TABLE IF NOT EXISTS trash_pending_purge (\
        dir_rel TEXT PRIMARY KEY,\
        queued_at TEXT NOT NULL\
    );";

/// Sub-directory of the trash dir holding directories queued for deletion (never a valid profile id).
const PURGE_SUBDIR: &str = ".purge";
const FS_RETRY_ATTEMPTS: u32 = 8;
const SIZE_WALK_MAX_ENTRIES: usize = 1_000_000;
const SIZE_WALK_MAX_TIME: Duration = Duration::from_secs(10);
const MAX_PROFILE_JSON_BYTES: u64 = 4 * 1024 * 1024;
/// Transaction retries after a failed rollback rename (roll forward instead of stranding the data).
const ROLL_FORWARD_ATTEMPTS: u32 = 5;
const STAGED_COOKIES_FILE: &str = crate::cookies::PENDING_SESSION_COOKIES_FILE;

static TRASH_LOCK: Mutex<()> = Mutex::new(());

fn trash_lock() -> MutexGuard<'static, ()> {
    TRASH_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Failure points unit tests can trigger (always off outside `cfg(test)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Fault {
    TrashTx,
    TrashRollbackRename,
    RestoreTx,
    RestoreRollbackRename,
}

#[cfg(not(test))]
#[inline(always)]
fn fault(_: Fault) -> bool {
    false
}

#[cfg(test)]
thread_local! {
    static FAULTS: std::cell::RefCell<std::collections::HashMap<Fault, u32>> = Default::default();
}

/// Test-only: the next `times` hits of `f` (on this thread) fail.
#[cfg(test)]
fn fault(f: Fault) -> bool {
    FAULTS.with(|m| match m.borrow_mut().get_mut(&f) {
        Some(n) if *n > 0 => {
            *n -= 1;
            true
        }
        _ => false,
    })
}

/// Rename back after a failed transaction (fault-injectable).
fn rollback_rename(src: &Path, dst: &Path, f: Fault) -> std::io::Result<()> {
    if fault(f) {
        return Err(std::io::Error::other("injected rollback rename failure"));
    }
    rename_retry(src, dst)
}

/// Used by `ProfileStore::delete_profile`: true while some `profiles` row (case-insensitively, like Windows
/// paths) still maps to `profiles/<id>`, so that directory must not be removed. Errs on the safe side.
pub(super) fn profile_dir_still_owned(con: &Connection, id: &str) -> bool {
    !matches!(nocase_row(con, "profiles", id), Ok(None))
}

fn is_older_than(deleted_at: &str, cutoff: DateTime<Utc>) -> bool {
    DateTime::parse_from_rfc3339(deleted_at)
        .map(|d| d.with_timezone(&Utc) < cutoff)
        .unwrap_or(false)
}

/// Bounded read of `<dir>/profile.json` (the copy the store keeps inside every profile dir).
fn read_profile_json(dir: &Path) -> Option<Value> {
    let f = fs::File::open(dir.join("profile.json")).ok()?;
    let mut s = String::new();
    f.take(MAX_PROFILE_JSON_BYTES + 1).read_to_string(&mut s).ok()?;
    if s.len() as u64 > MAX_PROFILE_JSON_BYTES {
        return None;
    }
    serde_json::from_str::<Value>(&s).ok().filter(Value::is_object)
}

/// `Some(cookies)` when `dir` is a real directory holding nothing but the `pending_session_cookies.json`
/// sidecar that `add_cookies_offline` stages for a profile without browser data (or nothing at all), e.g. the
/// leftover of a cookie write that raced a trash. `None` (= not ours to touch) for anything else.
fn read_staging_only_dir(dir: &Path) -> Option<Vec<Value>> {
    if !fs::symlink_metadata(dir).ok()?.is_dir() {
        return None;
    }
    let mut staged = Vec::new();
    for entry in fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        if entry.file_name().to_str() != Some(STAGED_COOKIES_FILE) || !entry.file_type().ok()?.is_file() {
            return None;
        }
        staged = serde_json::from_str::<Vec<Value>>(&fs::read_to_string(entry.path()).ok()?).ok()?;
    }
    Some(staged)
}

#[derive(Debug, thiserror::Error)]
pub enum TrashError {
    /// Profile (or trash entry) does not exist -> HTTP 404.
    #[error("{0}")]
    NotFound(String),
    /// Id conflict with a live profile / another trash entry / an occupied directory -> HTTP 409.
    #[error("{0}")]
    Conflict(String),
    /// The profile directory is locked by another process (Windows sharing violation) -> HTTP 409.
    #[error("{0}")]
    InUse(String),
    /// Anything else -> HTTP 500.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl TrashError {
    pub fn http_status(&self) -> u16 {
        match self {
            TrashError::NotFound(_) => 404,
            TrashError::Conflict(_) | TrashError::InUse(_) => 409,
            TrashError::Other(_) => 500,
        }
    }
}

impl From<rusqlite::Error> for TrashError {
    fn from(e: rusqlite::Error) -> Self {
        TrashError::Other(e.into())
    }
}

impl From<std::io::Error> for TrashError {
    fn from(e: std::io::Error) -> Self {
        TrashError::Other(e.into())
    }
}

/// Result of moving one profile into the trash.
#[derive(Debug, Clone)]
pub struct TrashedProfile {
    pub id: String,
    pub deleted_at: String,
    pub size_bytes: u64,
}

/// One entry of the recycle bin listing.
#[derive(Debug, Clone)]
pub struct TrashEntry {
    pub id: String,
    pub name: String,
    pub deleted_at: String,
    pub size_bytes: u64,
    /// The stored `data_json` snapshot: what `get_profile` returned before trashing WITHOUT server-owned overlays
    /// such as `lastOpenedAt` (that one lives in its own column, kept in `row_json` and back after a restore).
    pub profile: Value,
}

/// Ids of every live profile and every recycle-bin entry at one instant ([`ProfileStore::profile_id_snapshot`]).
/// Both lists are sorted ascending (byte order). An id may be in both lists (a same-id profile created while the
/// old one is in the bin), so a caller deciding "exists nowhere" must take the union.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileIdSnapshot {
    pub active: Vec<String>,
    pub trashed: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PurgeOutcome {
    /// True when (part of) the directory could not be removed right now and was queued for a later retry.
    pub cleanup_pending: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PurgeAllOutcome {
    pub purged: usize,
    pub failed: usize,
    pub cleanup_pending: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TrashReconcileReport {
    /// `trash/<id>` dirs without a row whose row was recreated from `trash/<id>/profile.json`.
    pub rows_recreated: Vec<String>,
    /// Interrupted trash operations rolled back (`trash/<id>` moved back to `profiles/<id>`).
    pub dirs_returned_to_profiles: Vec<String>,
    /// Interrupted restore operations rolled back (`profiles/<id>` moved back to `trash/<id>`).
    pub dirs_returned_to_trash: Vec<String>,
    /// Row-less `profiles/<id>` leftovers holding only staged cookies, merged into trashed profile `<id>`.
    pub leftovers_absorbed: Vec<String>,
    /// `"<old id> -> <new id>"`: data stranded in `trash/<id>` while live profile `<id>` already has a new
    /// directory, listed in the trash as a separate (restorable) profile.
    pub recovered_as_new: Vec<String>,
    /// Entries left untouched because they could not be safely reconciled (logged).
    pub orphans_left: Vec<String>,
}

impl TrashReconcileReport {
    pub fn is_empty(&self) -> bool {
        self.rows_recreated.is_empty()
            && self.dirs_returned_to_profiles.is_empty()
            && self.dirs_returned_to_trash.is_empty()
            && self.leftovers_absorbed.is_empty()
            && self.recovered_as_new.is_empty()
            && self.orphans_left.is_empty()
    }
}

fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn path_exists(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok()
}

fn is_transient_fs_error(e: &std::io::Error) -> bool {
    // 5 = ERROR_ACCESS_DENIED, 32 = ERROR_SHARING_VIOLATION, 33 = ERROR_LOCK_VIOLATION (AV scanners, indexers,
    // a just-exited browser still releasing handles...).
    e.kind() == std::io::ErrorKind::PermissionDenied || matches!(e.raw_os_error(), Some(5) | Some(32) | Some(33))
}

fn rename_retry(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut attempt = 0;
    loop {
        match fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(e) if is_transient_fs_error(&e) && attempt + 1 < FS_RETRY_ATTEMPTS => {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(50 * u64::from(attempt)));
            }
            Err(e) => return Err(e),
        }
    }
}

fn remove_dir_all_retry(dir: &Path) -> std::io::Result<()> {
    let mut attempt = 0;
    loop {
        let res = match fs::symlink_metadata(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Ok(md) if !md.is_dir() => fs::remove_file(dir),
            _ => fs::remove_dir_all(dir),
        };
        match res {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) if attempt + 1 < FS_RETRY_ATTEMPTS => {
                attempt += 1;
                std::thread::sleep(Duration::from_millis(50 * u64::from(attempt)));
            }
            Err(e) => return Err(e),
        }
    }
}

fn map_move_error(e: std::io::Error, what: &str) -> TrashError {
    if is_transient_fs_error(&e) {
        TrashError::InUse(format!(
            "{what}: profile files are in use by another process, retry in a moment ({e})"
        ))
    } else if is_target_exists_error(&e) {
        TrashError::Conflict(format!("{what}: the destination already exists ({e})"))
    } else {
        TrashError::Other(anyhow!("{what}: {e}"))
    }
}

/// The rename target appeared meanwhile (a concurrent create / restore won the race): 80 =
/// ERROR_FILE_EXISTS, 145 = ERROR_DIR_NOT_EMPTY, 183 = ERROR_ALREADY_EXISTS (and the portable kinds).
fn is_target_exists_error(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(80) | Some(145) | Some(183))
        || matches!(e.kind(), std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::DirectoryNotEmpty)
}

/// `profiles/<id>` (no live row) is the leftover of a profile the user permanently DELETEd whose cleanup
/// is still pending: never adopt it as trash data (it belongs to `purge_pending_deletions`).
fn is_pending_delete_leftover(dir: &Path) -> bool {
    fs::symlink_metadata(dir.join(super::PENDING_DELETE_MARKER)).is_ok()
}

/// A directory a profile row still owns (a live profile being trashed, or a trash entry being restored) is
/// never a pending deletion. A marker in it is stale: `delete_profile_ex` marks the directory before it
/// deletes the row, so an engine that died in between leaves the still-live profile marked. Clear it before
/// the directory moves, otherwise an interrupted restore of it would later look like deleted data.
fn clear_stale_pending_delete_marker(dir: &Path, id: &str) -> Result<(), TrashError> {
    if !is_pending_delete_leftover(dir) {
        return Ok(());
    }
    super::clear_pending_delete_marker(dir).map_err(|e| {
        TrashError::Conflict(format!(
            "Profile '{id}': could not clear the stale pending-delete marker in '{}' ({e}); retry in a moment",
            dir.display()
        ))
    })?;
    tracing::warn!("Recycle bin: cleared stale pending-delete marker of '{id}' (left by an interrupted delete)");
    Ok(())
}

/// Defense in depth for row-less leftovers that carry no marker (written by an engine version that deleted
/// the row before marking the directory, or by hand): a `profiles/<id>` whose own `profile.json` names a
/// different profile than trash entry `id` (another id, or the same id with another `createdAt`, i.e. a
/// deleted same-id profile) is never adopted as that entry's data. Missing / unreadable fields never block.
fn leftover_belongs_to_other_profile(con: &Connection, live_dir: &Path, id: &str) -> bool {
    let Some(on_disk) = read_profile_json(live_dir) else {
        return false;
    };
    let entry = con
        .query_row("SELECT profile_json FROM trash WHERE id = ?1", params![id], |r| r.get::<_, String>(0))
        .optional()
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let Some(entry) = entry else {
        return false;
    };
    let field = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    let ids_differ = matches!(
        (field(&on_disk, "id"), field(&entry, "id")),
        (Some(a), Some(b)) if !a.eq_ignore_ascii_case(&b)
    );
    let instant = |v: &Value| field(v, "createdAt").and_then(|s| DateTime::parse_from_rfc3339(&s).ok());
    let created_differ = matches!((instant(&on_disk), instant(&entry)), (Some(a), Some(b)) if a != b);
    ids_differ || created_differ
}

/// Bounded-effort recursive size of a directory (no symlink following; stops after 1M entries or 10s).
fn dir_size_bounded(dir: &Path) -> u64 {
    if !dir.is_dir() {
        return 0;
    }
    let started = Instant::now();
    let mut total: u64 = 0;
    for (i, entry) in WalkDir::new(dir).follow_links(false).into_iter().enumerate() {
        if i >= SIZE_WALK_MAX_ENTRIES || (i % 1024 == 0 && started.elapsed() > SIZE_WALK_MAX_TIME) {
            tracing::warn!("Recycle bin: size walk of {} stopped early (bounded effort)", dir.display());
            break;
        }
        let Ok(entry) = entry else { continue };
        if entry.file_type().is_file() {
            if let Ok(md) = entry.metadata() {
                total = total.saturating_add(md.len());
            }
        }
    }
    total
}

fn sql_to_json(v: SqlValue) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(i) => json!(i),
        SqlValue::Real(f) => json!(f),
        SqlValue::Text(s) => Value::String(s),
        SqlValue::Blob(b) => json!({ "$blob": base64::engine::general_purpose::STANDARD.encode(b) }),
    }
}

fn json_to_sql(v: &Value) -> SqlValue {
    match v {
        Value::Null => SqlValue::Null,
        Value::Bool(b) => SqlValue::Integer(i64::from(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqlValue::Integer(i)
            } else if let Some(u) = n.as_u64() {
                SqlValue::Integer(i64::try_from(u).unwrap_or(i64::MAX))
            } else {
                SqlValue::Real(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::String(s) => SqlValue::Text(s.clone()),
        Value::Object(o) if o.len() == 1 && o.get("$blob").map(Value::is_string).unwrap_or(false) => {
            let raw = o.get("$blob").and_then(Value::as_str).unwrap_or("");
            match base64::engine::general_purpose::STANDARD.decode(raw) {
                Ok(b) => SqlValue::Blob(b),
                Err(_) => SqlValue::Text(v.to_string()),
            }
        }
        other => SqlValue::Text(other.to_string()),
    }
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// Read the full `profiles` row (all columns, whatever the current schema is) by exact id.
fn read_profile_row(con: &Connection, id: &str) -> rusqlite::Result<Option<Map<String, Value>>> {
    let mut stmt = con.prepare("SELECT * FROM profiles WHERE id = ?1")?;
    let cols: Vec<String> = stmt.column_names().into_iter().map(String::from).collect();
    let mut rows = stmt.query(params![id])?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let mut map = Map::new();
    for (i, c) in cols.iter().enumerate() {
        let v: SqlValue = row.get(i)?;
        map.insert(c.clone(), sql_to_json(v));
    }
    Ok(Some(map))
}

/// Rebuild the `profiles` columns from a profile JSON the same way `create_profile` derives them
/// (used for trash rows recreated from `profile.json` that have no captured `row_json`). Such rows come back
/// without `last_opened_at` (NULL): `profile.json` intentionally never mirrors that server-owned value.
fn derive_profile_row(id: &str, data_json: &str) -> Map<String, Value> {
    let prof: Value = serde_json::from_str(data_json).unwrap_or_else(|_| json!({}));
    let now = now_rfc3339();
    let tags = prof.get("tags").filter(|t| t.is_array()).cloned().unwrap_or_else(|| json!([]));
    let mut m = Map::new();
    m.insert("id".into(), json!(id));
    m.insert("name".into(), json!(prof.get("name").and_then(Value::as_str).unwrap_or("")));
    m.insert("folder".into(), json!(prof.get("folder").and_then(Value::as_str).unwrap_or("Default")));
    m.insert("tags_json".into(), json!(serde_json::to_string(&tags).unwrap_or_else(|_| "[]".into())));
    m.insert("notes".into(), json!(prof.get("notes").and_then(Value::as_str).unwrap_or("")));
    m.insert("data_json".into(), json!(data_json));
    m.insert(
        "created_at".into(),
        json!(prof.get("createdAt").and_then(Value::as_str).unwrap_or(&now)),
    );
    m.insert(
        "updated_at".into(),
        json!(prof.get("updatedAt").and_then(Value::as_str).unwrap_or(&now)),
    );
    m
}

/// Insert a `profiles` row from a column map, restricted to columns that exist in the current schema.
fn insert_profile_row(con: &Connection, row: &Map<String, Value>) -> rusqlite::Result<()> {
    let mut existing = HashSet::new();
    {
        let mut stmt = con.prepare("PRAGMA table_info(profiles)")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let name: String = r.get(1)?;
            existing.insert(name);
        }
    }
    let cols: Vec<&String> = row.keys().filter(|k| existing.contains(k.as_str())).collect();
    let sql = format!(
        "INSERT INTO profiles ({}) VALUES ({})",
        cols.iter().map(|c| quote_ident(c)).collect::<Vec<_>>().join(", "),
        (1..=cols.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ")
    );
    let vals: Vec<SqlValue> = cols.iter().map(|c| json_to_sql(&row[c.as_str()])).collect();
    con.execute(&sql, rusqlite::params_from_iter(vals))?;
    Ok(())
}

fn exact_row_exists(con: &Connection, table: &str, id: &str) -> rusqlite::Result<bool> {
    con.query_row(&format!("SELECT 1 FROM {table} WHERE id = ?1"), params![id], |_| Ok(()))
        .optional()
        .map(|o| o.is_some())
}

fn nocase_row(con: &Connection, table: &str, id: &str) -> rusqlite::Result<Option<String>> {
    con.query_row(
        &format!("SELECT id FROM {table} WHERE id = ?1 COLLATE NOCASE ORDER BY (id = ?1) DESC LIMIT 1"),
        params![id],
        |r| r.get::<_, String>(0),
    )
    .optional()
}

/// The trash transaction: move the `profiles` row into `trash` (one transaction).
fn commit_trash_tx(con: &mut Connection, id: &str, deleted_at: &str, size_bytes: u64) -> Result<(), TrashError> {
    if fault(Fault::TrashTx) {
        return Err(TrashError::Other(anyhow!("injected trash transaction failure")));
    }
    let tx = con.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(row) = read_profile_row(&tx, id)? else {
        return Err(TrashError::NotFound("Profile not found".into()));
    };
    let data_json = row.get("data_json").and_then(Value::as_str).unwrap_or("{}").to_string();
    let name = row.get("name").and_then(Value::as_str).unwrap_or("").to_string();
    tx.execute(
        "INSERT INTO trash (id, name, profile_json, row_json, deleted_at, size_bytes) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            id,
            name,
            data_json,
            serde_json::to_string(&row).map_err(anyhow::Error::from)?,
            deleted_at,
            i64::try_from(size_bytes).unwrap_or(i64::MAX),
        ],
    )?;
    let n = tx.execute("DELETE FROM profiles WHERE id = ?1", params![id])?;
    if n != 1 {
        return Err(TrashError::Other(anyhow!("profiles row vanished during trash")));
    }
    tx.execute("DELETE FROM trash_pending_purge WHERE dir_rel = ?1 COLLATE NOCASE", params![id])?;
    tx.commit()?;
    Ok(())
}

/// The restore transaction: re-insert the identical `profiles` row and drop the `trash` row. Returns `data_json`.
fn commit_restore_tx(con: &mut Connection, id: &str) -> Result<String, TrashError> {
    if fault(Fault::RestoreTx) {
        return Err(TrashError::Other(anyhow!("injected restore transaction failure")));
    }
    let tx = con.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let found: Option<(String, Option<String>)> = tx
        .query_row(
            "SELECT profile_json, row_json FROM trash WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((profile_json, row_json)) = found else {
        return Err(TrashError::NotFound("Profile not found in trash".into()));
    };
    let mut row = row_json
        .as_deref()
        .and_then(|s| serde_json::from_str::<Map<String, Value>>(s).ok())
        .unwrap_or_else(|| derive_profile_row(id, &profile_json));
    row.insert("id".into(), json!(id));
    if !row.contains_key("data_json") {
        row.insert("data_json".into(), json!(profile_json));
    }
    insert_profile_row(&tx, &row)?;
    tx.execute("DELETE FROM trash WHERE id = ?1", params![id])?;
    tx.commit()?;
    Ok(row.get("data_json").and_then(Value::as_str).unwrap_or(&profile_json).to_string())
}

/// After a failed transaction whose rollback rename failed too, retry the transaction (with backoff) so the
/// directory move completes instead of leaving the data where no row points to it.
fn roll_forward<T>(first_err: &TrashError, mut commit: impl FnMut() -> Result<T, TrashError>) -> Option<T> {
    if matches!(first_err, TrashError::NotFound(_)) {
        return None; // nothing left to commit
    }
    for attempt in 1..=ROLL_FORWARD_ATTEMPTS {
        std::thread::sleep(Duration::from_millis(100 * u64::from(attempt)));
        match commit() {
            Ok(v) => return Some(v),
            Err(TrashError::NotFound(_)) => return None,
            Err(e) => tracing::warn!("Recycle bin: roll-forward attempt {attempt} failed: {e:#}"),
        }
    }
    None
}

enum Detached {
    /// Nothing left on disk.
    Gone,
    /// Moved into `.purge/`; caller deletes it outside the global lock.
    Moved(PathBuf),
    /// Could not be moved or deleted; still queued in `trash_pending_purge`.
    Stuck,
}

impl ProfileStore {
    /// `<data_dir>/trash` (same volume as `<data_dir>/profiles`, so moves are plain renames).
    pub fn trash_dir(&self) -> PathBuf {
        self.config.data_dir.join("trash")
    }

    fn trash_purge_dir(&self) -> PathBuf {
        self.trash_dir().join(PURGE_SUBDIR)
    }

    fn trash_connect(&self) -> anyhow::Result<Connection> {
        let con = self.connect()?;
        con.execute_batch(TRASH_SCHEMA)?;
        Ok(con)
    }

    /// True when `profile_id` (exact match) is currently in the recycle bin.
    pub fn is_in_trash(&self, profile_id: &str) -> anyhow::Result<bool> {
        let con = self.trash_connect()?;
        Ok(exact_row_exists(&con, "trash", profile_id)?)
    }

    /// Move a live profile (row + whole directory) into the recycle bin.
    /// The caller must hold the runtime's offline-op guard for `profile_id` (not running/starting/stopping).
    pub fn trash_profile(&self, profile_id: &str) -> Result<TrashedProfile, TrashError> {
        let Ok(live_dir) = self.profile_dir(profile_id) else {
            return Err(TrashError::NotFound("Profile not found".into()));
        };
        let trash_path = self.trash_dir().join(profile_id);
        let mut con = self.trash_connect()?;
        if !exact_row_exists(&con, "profiles", profile_id)? {
            return Err(TrashError::NotFound("Profile not found".into()));
        }
        // Bounded size walk outside the global lock (the per-profile offline-op guard keeps the dir stable).
        let size_bytes = dir_size_bounded(&live_dir);

        let _g = trash_lock();
        if let Some(other) = nocase_row(&con, "trash", profile_id)? {
            return Err(TrashError::Conflict(format!(
                "A profile with id '{other}' is already in the trash; restore or purge it first"
            )));
        }
        let alias: Option<String> = con
            .query_row(
                "SELECT id FROM profiles WHERE id = ?1 COLLATE NOCASE AND id <> ?1 LIMIT 1",
                params![profile_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(alias) = alias {
            return Err(TrashError::Conflict(format!(
                "Another live profile '{alias}' shares this profile's directory (case-insensitive id); refusing to move it"
            )));
        }
        let mut size_bytes = size_bytes;
        let mut already_moved = false;
        if path_exists(&trash_path) {
            // Leftover of an earlier purge that could not finish: finish it now if it is queued.
            let queued = con
                .query_row(
                    "SELECT 1 FROM trash_pending_purge WHERE dir_rel = ?1 COLLATE NOCASE",
                    params![profile_id],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if queued && remove_dir_all_retry(&trash_path).is_ok() {
                con.execute(
                    "DELETE FROM trash_pending_purge WHERE dir_rel = ?1 COLLATE NOCASE",
                    params![profile_id],
                )?;
            }
            if path_exists(&trash_path) {
                let own_data = !queued
                    && !path_exists(&live_dir)
                    && read_profile_json(&trash_path)
                        .and_then(|v| v.get("id").and_then(Value::as_str).map(String::from))
                        .as_deref()
                        == Some(profile_id);
                if !own_data {
                    return Err(TrashError::Conflict(if queued {
                        format!(
                            "Trash directory '{}' is still occupied (pending cleanup); retry later",
                            trash_path.display()
                        )
                    } else {
                        format!(
                            "Trash directory '{}' already holds data that no trash entry owns (left by an \
                             interrupted trash); restart the engine to list it in the trash as a recovered profile",
                            trash_path.display()
                        )
                    }));
                }
                // This profile's own data, stranded by an earlier trash whose transaction and rollback both
                // failed (same rule as startup reconciliation): finish that move now.
                tracing::warn!("Recycle bin: completing interrupted trash of {profile_id}");
                clear_stale_pending_delete_marker(&trash_path, profile_id)?;
                already_moved = true;
                size_bytes = dir_size_bounded(&trash_path);
            }
        }

        let moved = if already_moved {
            true
        } else if path_exists(&live_dir) {
            clear_stale_pending_delete_marker(&live_dir, profile_id)?;
            fs::create_dir_all(self.trash_dir())?;
            rename_retry(&live_dir, &trash_path)
                .map_err(|e| map_move_error(e, "Could not move profile directory to trash"))?;
            true
        } else {
            false
        };

        let deleted_at = now_rfc3339();
        let done = |deleted_at: String| TrashedProfile {
            id: profile_id.to_string(),
            deleted_at,
            size_bytes,
        };
        let Err(err) = commit_trash_tx(&mut con, profile_id, &deleted_at, size_bytes) else {
            return Ok(done(deleted_at));
        };
        if !moved {
            return Err(err);
        }
        let Err(rb_err) = rollback_rename(&trash_path, &live_dir, Fault::TrashRollbackRename) else {
            return Err(err); // fully back to live
        };
        // Double fault: the data sits in trash/<id> but the row is still live (a start would silently create a
        // fresh, empty profile dir). Roll forward so the profile ends up consistently in the trash.
        if roll_forward(&err, || commit_trash_tx(&mut con, profile_id, &deleted_at, size_bytes)).is_some() {
            tracing::warn!(
                "Recycle bin: trash of {profile_id} committed on retry after a failed rollback ({err:#}; rollback: {rb_err})"
            );
            return Ok(done(deleted_at));
        }
        tracing::error!(
            "Recycle bin: trash of {profile_id} failed ({err:#}) and its directory could not be moved back from {} \
             ({rb_err}); retrying the trash or restarting the engine completes or recovers it",
            trash_path.display()
        );
        Err(err)
    }

    /// All recycle bin entries, newest `deletedAt` first. No cap, no truncation.
    pub fn list_trash(&self) -> anyhow::Result<Vec<TrashEntry>> {
        let con = self.trash_connect()?;
        let mut stmt = con.prepare("SELECT id, name, profile_json, deleted_at, size_bytes FROM trash")?;
        let mut rows = stmt.query([])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let id: String = r.get(0)?;
            let name: String = r.get::<_, Option<String>>(1)?.unwrap_or_default();
            let raw: String = r.get(2)?;
            let deleted_at: String = r.get(3)?;
            let size: i64 = r.get::<_, Option<i64>>(4)?.unwrap_or(0);
            let profile = serde_json::from_str::<Value>(&raw)
                .ok()
                .filter(Value::is_object)
                .unwrap_or_else(|| json!({ "id": id, "name": name }));
            out.push(TrashEntry {
                id,
                name,
                deleted_at,
                size_bytes: u64::try_from(size).unwrap_or(0),
                profile,
            });
        }
        out.sort_by(|a, b| {
            let pa = DateTime::parse_from_rfc3339(&a.deleted_at).ok();
            let pb = DateTime::parse_from_rfc3339(&b.deleted_at).ok();
            pb.cmp(&pa)
                .then_with(|| b.deleted_at.cmp(&a.deleted_at))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(out)
    }

    /// Ids of all live profiles and all trash entries as ONE consistent read, for callers that must decide
    /// "this id exists nowhere" (the UI's vault cleanup) without racing create / trash / restore / purge / delete.
    ///
    /// Why one statement: in autocommit mode SQLite runs each statement in its own read transaction, which in
    /// WAL mode pins one snapshot (and in rollback-journal mode holds a SHARED lock) until the statement is
    /// done. Every move between the two tables is one transaction (trash, restore, purge) and create / delete
    /// are single statements, so an existing profile is always in at least one list. Two separate reads
    /// (`list_profiles` + `list_trash`) are two snapshots and can miss a profile moving between them.
    ///
    /// Only the `id` columns are read, so rows whose JSON does not parse (which `list_profiles` skips) are
    /// still listed: a missing id would look deleted. A NULL id (no route can address it) is skipped; a
    /// non-text id fails the call (fail-closed). Takes no Rust lock: the SQL atomicity is all it needs, so it
    /// never waits behind a trash rename / commit-lock backoff. `trash_connect` creates the trash tables if
    /// missing, so a DB that never had them yields an empty `trashed` list instead of "no such table".
    pub fn profile_id_snapshot(&self) -> anyhow::Result<ProfileIdSnapshot> {
        let con = self.trash_connect()?;
        let mut stmt = con.prepare("SELECT 0, id FROM profiles UNION ALL SELECT 1, id FROM trash ORDER BY 1, 2")?;
        let mut rows = stmt.query([])?;
        let mut snap = ProfileIdSnapshot::default();
        while let Some(r) = rows.next()? {
            let Some(id) = r.get::<_, Option<String>>(1)? else {
                continue;
            };
            if r.get::<_, i64>(0)? == 0 {
                snap.active.push(id);
            } else {
                snap.trashed.push(id);
            }
        }
        Ok(snap)
    }

    /// Profile JSON of every trashed profile (used by legacy-import dedupe so a re-import does not duplicate
    /// something sitting in the trash).
    pub fn trashed_profiles_for_dedupe(&self) -> Vec<Value> {
        match self.list_trash() {
            Ok(items) => items.into_iter().map(|e| e.profile).collect(),
            Err(e) => {
                tracing::warn!("Recycle bin: could not read trash for import dedupe: {e:#}");
                Vec::new()
            }
        }
    }

    /// Move a trashed profile back (directory + identical row). Returns the restored profile JSON.
    /// 409 if a live profile with the same id (case-insensitive) or a leftover `profiles/<id>` dir exists.
    pub fn restore_trashed_profile(&self, profile_id: &str) -> Result<Value, TrashError> {
        let Ok(live_dir) = self.profile_dir(profile_id) else {
            return Err(TrashError::NotFound("Profile not found in trash".into()));
        };
        let trash_path = self.trash_dir().join(profile_id);
        // Declared before the locks: a pending-delete leftover moved aside below is removed after they are released.
        let mut leftover = super::DeferredRemoval::default();
        let mut con = self.trash_connect()?;
        let _g = trash_lock();
        // Lock order: TRASH_LOCK, then PROFILE_ID_COMMIT_LOCK. Holding the commit lock makes the existence
        // checks + rename + row insert atomic with respect to a same-id create (which commits its staged
        // directory under that lock), so the rename can no longer fail half-way with "directory not empty".
        let busy = || {
            TrashError::Conflict(format!(
                "Profile directory '{}' belongs to a deleted profile whose files are still in use; retry in a moment",
                live_dir.display()
            ))
        };
        let mut in_place_done = false;
        let _commit = loop {
            let commit = super::lock_commit_for_id(profile_id).ok_or_else(busy)?;
            if !exact_row_exists(&con, "trash", profile_id)? {
                return Err(TrashError::NotFound("Profile not found in trash".into()));
            }
            if let Some(live) = nocase_row(&con, "profiles", profile_id)? {
                return Err(TrashError::Conflict(format!(
                    "A live profile with id '{live}' already exists"
                )));
            }
            // A row-less `profiles/<id>` marked as a pending deletion is data the user permanently deleted (a
            // same-id live profile deleted while its files were locked). It is never adopted: it is moved
            // aside under the commit lock (exactly like `create_profile_with_data`) and removed after the
            // locks are released, else a conflict is reported.
            if !(path_exists(&live_dir) && is_pending_delete_leftover(&live_dir)) {
                break commit;
            }
            match super::clear_marked_leftover(commit, profile_id, &live_dir, &mut in_place_done, &mut leftover) {
                super::LeftoverCleared::Yes(commit) => {
                    tracing::warn!(
                        "Recycle bin: moved pending-delete leftover {} aside before restoring",
                        live_dir.display()
                    );
                    break commit;
                }
                super::LeftoverCleared::Retry => {}
                super::LeftoverCleared::No => return Err(busy()),
            }
        };
        // `profiles/<id>` exists although no live row owns it.
        let mut adopted = false;
        if path_exists(&live_dir) {
            if !path_exists(&trash_path) {
                if leftover_belongs_to_other_profile(&con, &live_dir, profile_id) {
                    return Err(TrashError::Conflict(format!(
                        "Profile directory '{}' holds the data of another profile with this id (its profile.json \
                         does not match the trash entry); refusing to adopt it",
                        live_dir.display()
                    )));
                }
                // The entry has no directory of its own: this is its data, left by an interrupted restore
                // (same rule as startup reconciliation) -> finish the restore with it.
                tracing::warn!("Recycle bin: completing interrupted restore of {profile_id}");
                adopted = true;
            } else if !self.absorb_staged_leftover(&live_dir, &trash_path)? {
                return Err(TrashError::Conflict(format!(
                    "Profile directory '{}' already exists; refusing to overwrite it",
                    live_dir.display()
                )));
            }
        }
        let moved = if adopted {
            true
        } else if path_exists(&trash_path) {
            clear_stale_pending_delete_marker(&trash_path, profile_id)?;
            fs::create_dir_all(&self.config.profiles_dir)?;
            rename_retry(&trash_path, &live_dir)
                .map_err(|e| map_move_error(e, "Could not move profile directory out of trash"))?;
            true
        } else {
            false
        };

        let data_json = match commit_restore_tx(&mut con, profile_id) {
            Ok(s) => s,
            Err(err) if !moved => return Err(err),
            Err(err) => match rollback_rename(&live_dir, &trash_path, Fault::RestoreRollbackRename) {
                Ok(()) => return Err(err),
                Err(rb_err) => match roll_forward(&err, || commit_restore_tx(&mut con, profile_id)) {
                    // Double fault: roll forward rather than leave the data in profiles/<id> with no live row.
                    Some(s) => {
                        tracing::warn!(
                            "Recycle bin: restore of {profile_id} committed on retry after a failed rollback ({err:#}; rollback: {rb_err})"
                        );
                        s
                    }
                    None => {
                        tracing::error!(
                            "Recycle bin: restore of {profile_id} failed ({err:#}) and its directory could not be moved \
                             back to {} ({rb_err}); retrying the restore or restarting the engine completes or reverts it",
                            trash_path.display()
                        );
                        return Err(err);
                    }
                },
            },
        };
        // Same shape as `get_profile`: re-overlay the server-owned last-opened time restored with the row (the API
        // caller holds the offline-op guard, so the row is stable here).
        let mut prof = serde_json::from_str::<Value>(&data_json).unwrap_or_else(|_| json!({ "id": profile_id }));
        let opened: Option<String> = con
            .query_row(
                "SELECT last_opened_at FROM profiles WHERE id = ?1",
                params![profile_id],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
            .flatten();
        super::apply_last_opened_at(&mut prof, opened);
        Ok(prof)
    }

    /// `profiles/<id>` without a live row that holds nothing but cookies staged by `add_cookies_offline` (a cookie
    /// write that raced a trash): merge those cookies into the trashed profile at `trash_path` and remove the
    /// leftover, so it can never block the restore. Returns `Ok(false)` (nothing touched) for any other content.
    /// Caller holds the global trash lock (and, from the API, the profile's offline-op guard).
    fn absorb_staged_leftover(&self, live_dir: &Path, trash_path: &Path) -> Result<bool, TrashError> {
        let Some(staged) = read_staging_only_dir(live_dir) else {
            return Ok(false);
        };
        let sidecar = live_dir.join(STAGED_COOKIES_FILE);
        if !staged.is_empty() {
            if let Err(e) = crate::cookies::add_cookies_offline(trash_path, &staged) {
                // Keep the staged file verbatim for the next start rather than block the restore forever.
                let dst = trash_path.join(STAGED_COOKIES_FILE);
                if path_exists(&dst) {
                    return Err(TrashError::Other(anyhow!(
                        "Could not merge cookies left in '{}' into the trashed profile: {e:#}",
                        live_dir.display()
                    )));
                }
                rename_retry(&sidecar, &dst).map_err(|e| map_move_error(e, "Could not move leftover cookies"))?;
            }
        }
        if path_exists(&sidecar) {
            fs::remove_file(&sidecar).map_err(|e| map_move_error(e, "Could not remove leftover cookie file"))?;
        }
        // Not remove_dir_all: only an (now) empty directory is ever deleted here.
        fs::remove_dir(live_dir).map_err(|e| map_move_error(e, "Could not remove leftover profile directory"))?;
        tracing::warn!(
            "Recycle bin: merged {} cookie(s) staged in row-less {} into the trashed profile",
            staged.len(),
            live_dir.display()
        );
        Ok(true)
    }

    /// Under the global lock: detach `trash/<dir_rel>` for deletion (move into `.purge/`), or delete it in
    /// place when it cannot be moved. Keeps the `trash_pending_purge` row while anything is left.
    fn detach_trash_dir_locked(&self, con: &Connection, dir_rel: &str) -> anyhow::Result<Detached> {
        let src = self.trash_dir().join(dir_rel);
        if !path_exists(&src) {
            con.execute("DELETE FROM trash_pending_purge WHERE dir_rel = ?1", params![dir_rel])?;
            return Ok(Detached::Gone);
        }
        let purge_dir = self.trash_purge_dir();
        let dst = purge_dir.join(format!("{dir_rel}-{}", Uuid::new_v4().simple()));
        if fs::create_dir_all(&purge_dir).is_ok() && rename_retry(&src, &dst).is_ok() {
            con.execute("DELETE FROM trash_pending_purge WHERE dir_rel = ?1", params![dir_rel])?;
            return Ok(Detached::Moved(dst));
        }
        match remove_dir_all_retry(&src) {
            Ok(()) => {
                con.execute("DELETE FROM trash_pending_purge WHERE dir_rel = ?1", params![dir_rel])?;
                Ok(Detached::Gone)
            }
            Err(e) => {
                tracing::warn!(
                    "Recycle bin: could not remove {} right now ({e}); queued for retry",
                    src.display()
                );
                Ok(Detached::Stuck)
            }
        }
    }

    /// Permanently delete one trashed profile. The row is always removed; `cleanup_pending` is true when the
    /// directory could not be fully deleted now (it is retried by [`Self::retry_pending_trash_purges`]).
    pub fn purge_trashed_profile(&self, profile_id: &str) -> Result<PurgeOutcome, TrashError> {
        Ok(self.purge_trashed_profile_if(profile_id, None)?.unwrap_or_default())
    }

    /// Purge `profile_id`; with `snapshot = Some((deleted_at, cutoff))` only if the entry is still the one seen in
    /// that snapshot (same `deletedAt`, i.e. not restored and trashed again meanwhile) and still older than
    /// `cutoff`, checked inside the purge transaction. `Ok(None)` = skipped.
    fn purge_trashed_profile_if(
        &self,
        profile_id: &str,
        snapshot: Option<(&str, Option<DateTime<Utc>>)>,
    ) -> Result<Option<PurgeOutcome>, TrashError> {
        if self.profile_dir(profile_id).is_err() {
            return Err(TrashError::NotFound("Profile not found in trash".into()));
        }
        let mut con = self.trash_connect()?;
        let detached = {
            let _g = trash_lock();
            let tx = con.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let current: Option<String> = tx
                .query_row("SELECT deleted_at FROM trash WHERE id = ?1", params![profile_id], |r| r.get(0))
                .optional()?;
            let Some(current) = current else {
                return Err(TrashError::NotFound("Profile not found in trash".into()));
            };
            if let Some((seen, cutoff)) = snapshot {
                if current != seen || cutoff.is_some_and(|c| !is_older_than(&current, c)) {
                    return Ok(None); // tx dropped = rolled back, nothing touched
                }
            }
            let n = tx.execute("DELETE FROM trash WHERE id = ?1", params![profile_id])?;
            if n == 0 {
                return Err(TrashError::NotFound("Profile not found in trash".into()));
            }
            tx.execute(
                "INSERT OR REPLACE INTO trash_pending_purge (dir_rel, queued_at) VALUES (?1, ?2)",
                params![profile_id, now_rfc3339()],
            )?;
            tx.commit()?;
            self.detach_trash_dir_locked(&con, profile_id)?
        };
        let cleanup_pending = match detached {
            Detached::Gone => false,
            Detached::Stuck => true,
            Detached::Moved(p) => match remove_dir_all_retry(&p) {
                Ok(()) => false,
                Err(e) => {
                    tracing::warn!(
                        "Recycle bin: could not delete {} right now ({e}); will retry at startup",
                        p.display()
                    );
                    true
                }
            },
        };
        Ok(Some(PurgeOutcome { cleanup_pending }))
    }

    /// Purge every trashed profile, or only those trashed more than `older_than_days` days ago.
    /// Also retries any older pending cleanups; `cleanup_pending` reports whether anything is still left.
    pub fn purge_trash(&self, older_than_days: Option<u64>) -> anyhow::Result<PurgeAllOutcome> {
        let cutoff: Option<DateTime<Utc>> = match older_than_days {
            None => None,
            Some(days) => {
                let delta = i64::try_from(days).ok().and_then(chrono::Duration::try_days);
                match delta.and_then(|d| Utc::now().checked_sub_signed(d)) {
                    Some(c) => Some(c),
                    // Cut-off before the representable range: nothing can be that old.
                    None => return Ok(PurgeAllOutcome::default()),
                }
            }
        };
        let snapshot = self.trash_purge_candidates(cutoff)?;
        Ok(self.purge_trash_snapshot(&snapshot, cutoff))
    }

    /// `(id, deletedAt)` of every entry older than `cutoff` (all entries when `None`).
    fn trash_purge_candidates(&self, cutoff: Option<DateTime<Utc>>) -> anyhow::Result<Vec<(String, String)>> {
        Ok(self
            .list_trash()?
            .into_iter()
            .filter(|e| cutoff.map_or(true, |c| is_older_than(&e.deleted_at, c)))
            .map(|e| (e.id, e.deleted_at))
            .collect())
    }

    /// Purge exactly the snapshot entries. The batch can take a while, so each entry is re-checked inside its
    /// purge transaction: one that was restored (and maybe trashed again) meanwhile is skipped, never purged.
    fn purge_trash_snapshot(&self, snapshot: &[(String, String)], cutoff: Option<DateTime<Utc>>) -> PurgeAllOutcome {
        let mut out = PurgeAllOutcome::default();
        for (id, deleted_at) in snapshot {
            match self.purge_trashed_profile_if(id, Some((deleted_at, cutoff))) {
                Ok(Some(o)) => {
                    out.purged += 1;
                    out.cleanup_pending |= o.cleanup_pending;
                }
                Ok(None) | Err(TrashError::NotFound(_)) => {} // restored/re-trashed/purged concurrently
                Err(e) => {
                    out.failed += 1;
                    tracing::warn!("Recycle bin: failed to purge {id}: {e:#}");
                }
            }
        }
        if !out.cleanup_pending {
            // Also sweep cleanups queued by earlier purges, so "empty trash" really leaves nothing behind.
            // (When one of ours is already stuck, an immediate re-retry would only repeat the same waits.)
            match self.retry_pending_trash_purges() {
                Ok(left) => out.cleanup_pending = left > 0,
                Err(e) => tracing::warn!("Recycle bin: pending purge retry failed: {e:#}"),
            }
        }
        out
    }

    /// Retry deleting directories whose purge could not finish earlier. Returns how many are still left.
    pub fn retry_pending_trash_purges(&self) -> anyhow::Result<usize> {
        let con = self.trash_connect()?;
        let mut to_delete: Vec<PathBuf> = Vec::new();
        let mut stuck = 0usize;
        {
            let _g = trash_lock();
            let queued: Vec<String> = {
                let mut stmt = con.prepare("SELECT dir_rel FROM trash_pending_purge")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                rows.filter_map(Result::ok).collect()
            };
            for dir_rel in queued {
                // Never delete a directory that belongs to a live trash entry or is not a plain id.
                if self.profile_dir(&dir_rel).is_err() || exact_row_exists(&con, "trash", &dir_rel)? {
                    con.execute("DELETE FROM trash_pending_purge WHERE dir_rel = ?1", params![dir_rel])?;
                    continue;
                }
                match self.detach_trash_dir_locked(&con, &dir_rel)? {
                    Detached::Gone => {}
                    Detached::Moved(p) => to_delete.push(p),
                    Detached::Stuck => stuck += 1,
                }
            }
        }
        // Everything inside `.purge/` is garbage by construction (unique names, never referenced).
        if let Ok(rd) = fs::read_dir(self.trash_purge_dir()) {
            for e in rd.flatten() {
                let p = e.path();
                if !to_delete.contains(&p) {
                    to_delete.push(p);
                }
            }
        }
        for p in to_delete {
            if let Err(e) = remove_dir_all_retry(&p) {
                tracing::warn!("Recycle bin: still cannot delete {} ({e}); will retry later", p.display());
                stuck += 1;
            }
        }
        Ok(stuck)
    }

    /// Startup reconciliation between `trash/` on disk and the `trash` table (fast; no deletions):
    /// - `trash/<id>` without a row: if a live row exists and `profiles/<id>` is free it was an interrupted
    ///   trash -> moved back; otherwise the row is recreated from `trash/<id>/profile.json`, or left + logged.
    /// - a trash row whose dir is missing while `profiles/<id>` exists without a live row was an interrupted
    ///   restore -> moved back into the trash. A row whose dir is simply missing is kept (restores without data).
    pub fn reconcile_trash(&self) -> anyhow::Result<TrashReconcileReport> {
        let con = self.trash_connect()?;
        let _g = trash_lock();
        let mut rep = TrashReconcileReport::default();
        let tdir = self.trash_dir();

        // A. Interrupted restore: trash row present, its dir sits in profiles/ but no live row owns it.
        let trash_ids: Vec<String> = {
            let mut stmt = con.prepare("SELECT id FROM trash")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.filter_map(Result::ok).collect()
        };
        for id in &trash_ids {
            let Ok(live_dir) = self.profile_dir(id) else { continue };
            let tpath = tdir.join(id);
            if !path_exists(&live_dir) {
                continue;
            }
            if nocase_row(&con, "profiles", id)?.is_some() {
                continue; // the directory belongs to a live profile
            }
            if is_pending_delete_leftover(&live_dir) {
                // Data of a permanently deleted same-id profile: never moved into the trash entry;
                // `purge_pending_deletions` (run after this reconciliation) removes it.
                tracing::warn!(
                    "Recycle bin: '{}' is a pending deletion, not the data of trash entry '{id}'; left for cleanup",
                    live_dir.display()
                );
                continue;
            }
            if path_exists(&tpath) {
                // Both dirs exist: a row-less profiles/<id> next to the entry's own data (e.g. a cookie write that
                // raced the trash). Only cookies staged by the engine are merged; anything else is left alone.
                match self.absorb_staged_leftover(&live_dir, &tpath) {
                    Ok(true) => rep.leftovers_absorbed.push(id.clone()),
                    Ok(false) => {
                        tracing::warn!(
                            "Recycle bin: '{}' has no profile row but is not empty; restoring '{id}' stays blocked until it is removed",
                            live_dir.display()
                        );
                        rep.orphans_left.push(id.clone());
                    }
                    Err(e) => {
                        tracing::warn!("Recycle bin: could not merge leftover '{}': {e:#}", live_dir.display());
                        rep.orphans_left.push(id.clone());
                    }
                }
                continue;
            }
            if leftover_belongs_to_other_profile(&con, &live_dir, id) {
                tracing::warn!(
                    "Recycle bin: '{}' has no profile row and its profile.json names another profile than trash \
                     entry '{id}'; not adopted (left untouched)",
                    live_dir.display()
                );
                rep.orphans_left.push(id.clone());
                continue;
            }
            fs::create_dir_all(&tdir)?;
            match rename_retry(&live_dir, &tpath) {
                Ok(()) => {
                    tracing::warn!("Recycle bin: rolled back interrupted restore of {id}");
                    rep.dirs_returned_to_trash.push(id.clone());
                }
                Err(e) => {
                    tracing::error!("Recycle bin: could not roll back interrupted restore of {id}: {e}");
                    rep.orphans_left.push(id.clone());
                }
            }
        }

        // B. Directories in trash/ without a row.
        let pending: HashSet<String> = {
            let mut stmt = con.prepare("SELECT dir_rel FROM trash_pending_purge")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.filter_map(Result::ok).map(|s| s.to_ascii_lowercase()).collect()
        };
        let entries: Vec<fs::DirEntry> = match fs::read_dir(&tdir) {
            Ok(rd) => rd.flatten().collect(),
            Err(_) => Vec::new(),
        };
        for entry in entries {
            let Some(name) = entry.file_name().to_str().map(String::from) else {
                tracing::warn!("Recycle bin: ignoring non-UTF-8 entry {:?} in trash", entry.path());
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            if self.profile_dir(&name).is_err() {
                tracing::warn!("Recycle bin: leaving unexpected entry '{name}' in trash dir untouched");
                rep.orphans_left.push(name);
                continue;
            }
            if exact_row_exists(&con, "trash", &name)? || pending.contains(&name.to_ascii_lowercase()) {
                continue;
            }
            if nocase_row(&con, "trash", &name)?.is_some() {
                tracing::warn!("Recycle bin: trash dir '{name}' only matches a trash row case-insensitively; left untouched");
                rep.orphans_left.push(name);
                continue;
            }
            let src = entry.path();
            if exact_row_exists(&con, "profiles", &name)? {
                // Interrupted trash (dir moved, transaction never committed): give the dir back.
                let live_dir = self.profile_dir(&name)?;
                if !path_exists(&live_dir) {
                    match rename_retry(&src, &live_dir) {
                        Ok(()) => {
                            tracing::warn!("Recycle bin: rolled back interrupted trash of {name}");
                            rep.dirs_returned_to_profiles.push(name);
                        }
                        Err(e) => {
                            tracing::error!(
                                "Recycle bin: trash dir '{name}' belongs to a live profile but could not be moved back ({e}); left untouched"
                            );
                            rep.orphans_left.push(name);
                        }
                    }
                    continue;
                }
                // The live profile already has a new directory (it was started after a trash whose transaction
                // and rollback both failed). Two data dirs cannot be merged, so list the stranded one in the
                // trash as a separate profile instead of leaving it invisible.
                match self.recover_stranded_trash_dir(&con, &name, &src) {
                    Ok(new_id) => {
                        tracing::warn!(
                            "Recycle bin: data of '{name}' stranded in the trash dir is listed in the trash as '{new_id}'"
                        );
                        rep.recovered_as_new.push(format!("{name} -> {new_id}"));
                    }
                    Err(e) => {
                        tracing::error!("Recycle bin: could not recover stranded trash dir '{name}': {e:#}; left untouched");
                        rep.orphans_left.push(name);
                    }
                }
                continue;
            }
            // Recreate the row from the profile.json the store keeps inside every profile dir.
            match read_profile_json(&src) {
                Some(v) if v.get("id").and_then(Value::as_str) == Some(name.as_str()) => {
                    let pname = v.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                    let size = dir_size_bounded(&src);
                    con.execute(
                        "INSERT INTO trash (id, name, profile_json, row_json, deleted_at, size_bytes) VALUES (?1, ?2, ?3, NULL, ?4, ?5)",
                        params![
                            name,
                            pname,
                            serde_json::to_string(&v)?,
                            now_rfc3339(),
                            i64::try_from(size).unwrap_or(i64::MAX)
                        ],
                    )?;
                    tracing::warn!("Recycle bin: recreated missing trash row for '{name}' from profile.json");
                    rep.rows_recreated.push(name);
                }
                _ => {
                    tracing::warn!(
                        "Recycle bin: trash dir '{name}' has no row and no usable profile.json; left untouched"
                    );
                    rep.orphans_left.push(name);
                }
            }
        }
        Ok(rep)
    }

    /// Move `trash/<id>` (data of live profile `<id>`, which already has another `profiles/<id>`) to
    /// `trash/<new id>` and give it a trash row: same profile settings, new id, name suffixed "(recovered)".
    fn recover_stranded_trash_dir(&self, con: &Connection, id: &str, src: &Path) -> anyhow::Result<String> {
        let live_json: Option<String> = con
            .query_row("SELECT data_json FROM profiles WHERE id = ?1", params![id], |r| r.get(0))
            .optional()?;
        // Prefer the settings saved next to the stranded data (state at trash time), else the live row's.
        let mut prof = read_profile_json(src)
            .filter(|v| v.get("id").and_then(Value::as_str) == Some(id))
            .or_else(|| live_json.and_then(|s| serde_json::from_str::<Value>(&s).ok()).filter(Value::is_object))
            .unwrap_or_else(|| json!({}));
        let new_id = Uuid::new_v4().to_string();
        let name = format!("{} (recovered)", prof.get("name").and_then(Value::as_str).unwrap_or(id));
        if !prof.is_object() {
            prof = json!({});
        }
        // Same identity as the original (its cookies and fingerprint come along): pin the Intelligent Canvas
        // seed to the original id like the case-id migration does, so the canvas output does not change.
        let has_seed = prof
            .get(crate::crypto_ic::CANVAS_SEED_KEY)
            .and_then(Value::as_str)
            .and_then(crate::crypto_ic::sanitize_canvas_seed)
            .is_some();
        if !has_seed {
            prof[crate::crypto_ic::CANVAS_SEED_KEY] = json!(id);
        }
        prof["id"] = json!(new_id);
        prof["name"] = json!(name);
        let dst = self.trash_dir().join(&new_id);
        rename_retry(src, &dst)?;
        let size = dir_size_bounded(&dst);
        if let Err(e) = con.execute(
            "INSERT INTO trash (id, name, profile_json, row_json, deleted_at, size_bytes) VALUES (?1, ?2, ?3, NULL, ?4, ?5)",
            params![
                new_id,
                name,
                serde_json::to_string(&prof)?,
                now_rfc3339(),
                i64::try_from(size).unwrap_or(i64::MAX)
            ],
        ) {
            let _ = rename_retry(&dst, src);
            return Err(e.into());
        }
        // Keep the on-disk copy consistent with the new id (best effort; the row is authoritative).
        let _ = fs::write(dst.join("profile.json"), serde_json::to_string_pretty(&prof)?);
        Ok(new_id)
    }
}

/// Repair round: pending-delete leftovers are never adopted, restore is serialized with same-id creates,
/// target-exists rename errors are conflicts, recovered stranded data keeps its canvas identity.
#[cfg(test)]
mod trash_repair_tests {
    use super::*;
    use crate::config::EngineConfig;

    fn mk_store(tag: &str) -> (PathBuf, ProfileStore) {
        let tmp = std::env::temp_dir().join(format!("km_trash_rep_{tag}_{}", Uuid::new_v4().simple()));
        let mut cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        cfg.kameleo_install_dir = None;
        cfg.kameleo_legacy_workspace = None;
        cfg.c_db_path = None;
        (tmp, ProfileStore::new(cfg).unwrap())
    }

    /// Trash `id` (created with `marker` in its dir), then create a live same-id profile holding
    /// `deleted_secret.txt` and "delete" it the way a locked delete leaves it: row gone, dir marked.
    fn trashed_plus_marked_leftover(store: &ProfileStore, id: &str, keep_trash_dir: bool) -> PathBuf {
        store.create_profile(&json!({"id": id, "name": "Orig"})).unwrap();
        let live = store.profile_dir(id).unwrap();
        fs::write(live.join("orig_marker.txt"), b"orig").unwrap();
        if !keep_trash_dir {
            fs::remove_dir_all(&live).unwrap();
        }
        store.trash_profile(id).unwrap();
        assert_eq!(path_exists(&store.trash_dir().join(id)), keep_trash_dir);
        store.create_profile(&json!({"id": id, "name": "SameIdLive"})).unwrap();
        fs::write(live.join("deleted_secret.txt"), b"secret of the deleted profile").unwrap();
        fs::write(live.join(super::super::PENDING_DELETE_MARKER), b"").unwrap();
        store.connect().unwrap().execute("DELETE FROM profiles WHERE id = ?1", params![id]).unwrap();
        live
    }

    #[test]
    fn restore_never_adopts_a_pending_delete_leftover() {
        let (tmp, store) = mk_store("adopt");
        // (a) trash entry without its own dir: the marked leftover is removed, never adopted.
        let live = trashed_plus_marked_leftover(&store, "adopt-a", false);
        store.restore_trashed_profile("adopt-a").unwrap();
        assert!(!live.join("deleted_secret.txt").exists(), "deleted data must not be adopted");
        assert!(!live.join(super::super::PENDING_DELETE_MARKER).exists());
        // (b) trash entry WITH its dir: the leftover no longer blocks the restore (no restart needed).
        let live = trashed_plus_marked_leftover(&store, "adopt-b", true);
        store.restore_trashed_profile("adopt-b").unwrap();
        assert!(live.join("orig_marker.txt").exists(), "the trashed data is restored");
        assert!(!live.join("deleted_secret.txt").exists());
        assert!(!live.join(super::super::PENDING_DELETE_MARKER).exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(windows)]
    #[test]
    fn locked_pending_delete_leftover_is_a_conflict_until_released() {
        use std::os::windows::fs::OpenOptionsExt;
        let (tmp, store) = mk_store("adoptlock");
        let live = trashed_plus_marked_leftover(&store, "adopt-l", true);
        let held = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(live.join("deleted_secret.txt"))
            .unwrap();
        let err = store.restore_trashed_profile("adopt-l").unwrap_err();
        assert_eq!(err.http_status(), 409, "{err}");
        assert!(store.is_in_trash("adopt-l").unwrap(), "entry stays trashed");
        assert!(live.join(super::super::PENDING_DELETE_MARKER).exists(), "marker is kept while data remains");
        drop(held);
        store.restore_trashed_profile("adopt-l").unwrap();
        assert!(live.join("orig_marker.txt").exists());
        assert!(!live.join("deleted_secret.txt").exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn reconcile_leaves_pending_delete_leftover_for_cleanup() {
        let (tmp, store) = mk_store("reconcile");
        let live = trashed_plus_marked_leftover(&store, "adopt-r", false);
        let rep = store.reconcile_trash().unwrap();
        assert!(!rep.dirs_returned_to_trash.iter().any(|i| i == "adopt-r"), "{rep:?}");
        assert!(!path_exists(&store.trash_dir().join("adopt-r")), "deleted data must not enter the trash");
        assert!(live.join("deleted_secret.txt").exists(), "left in place for purge_pending_deletions");
        assert_eq!(store.purge_pending_deletions().unwrap(), 1);
        assert!(!path_exists(&live));
        // The trash entry still restores (without data), never with the deleted profile's files.
        store.restore_trashed_profile("adopt-r").unwrap();
        assert!(!live.join("deleted_secret.txt").exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    fn crash_delete_at(store: &ProfileStore, id: &str, at: super::super::DeleteCrashPoint) {
        super::super::DELETE_CRASH_AT.with(|c| c.set(Some(at)));
        let res = store.delete_profile_ex(id);
        super::super::DELETE_CRASH_AT.with(|c| c.set(None));
        res.unwrap();
    }

    /// A dir-less trash entry `id` (the case that adopts a row-less `profiles/<id>`) plus a same-id live
    /// profile holding `deleted_secret.txt`.
    fn dirless_entry_plus_live_same_id(store: &ProfileStore, id: &str) -> PathBuf {
        store.create_profile(&json!({"id": id, "name": "Orig"})).unwrap();
        let live = store.profile_dir(id).unwrap();
        fs::remove_dir_all(&live).unwrap();
        store.trash_profile(id).unwrap();
        assert!(!path_exists(&store.trash_dir().join(id)));
        store.create_profile(&json!({"id": id, "name": "SameIdLive"})).unwrap();
        fs::write(live.join("deleted_secret.txt"), b"secret of the deleted profile").unwrap();
        live
    }

    /// O3: the engine dies right after `delete_profile_ex` committed the row deletion, before a single file
    /// was removed. The directory was marked before the row went, so neither restore nor startup
    /// reconciliation adopts the deleted profile's data, and the pending purge removes it.
    #[test]
    fn delete_crash_after_row_delete_never_lets_the_trash_adopt_the_data() {
        use super::super::DeleteCrashPoint::AfterRowDelete;
        let marker = super::super::PENDING_DELETE_MARKER;
        let (tmp, store) = mk_store("crashdel");
        // (a) via restore
        let live = dirless_entry_plus_live_same_id(&store, "crash-a");
        crash_delete_at(&store, "crash-a", AfterRowDelete);
        assert!(store.get_profile("crash-a").unwrap().is_none(), "the row is gone");
        assert!(live.join("deleted_secret.txt").exists(), "no file was removed yet");
        assert!(live.join(marker).exists(), "marked BEFORE the row was deleted");
        store.restore_trashed_profile("crash-a").unwrap();
        assert!(!live.join("deleted_secret.txt").exists(), "deleted data must not be adopted");
        assert!(store.get_profile("crash-a").unwrap().is_some(), "the trash entry restores (without data)");
        // (b) via startup reconciliation, then the startup purge
        let live = dirless_entry_plus_live_same_id(&store, "crash-b");
        crash_delete_at(&store, "crash-b", AfterRowDelete);
        let rep = store.reconcile_trash().unwrap();
        assert!(!rep.dirs_returned_to_trash.iter().any(|i| i == "crash-b"), "{rep:?}");
        assert!(!path_exists(&store.trash_dir().join("crash-b")), "deleted data must not enter the trash");
        assert!(store.purge_pending_deletions().unwrap() >= 1);
        assert!(!path_exists(&live));
        store.restore_trashed_profile("crash-b").unwrap();
        assert!(!live.join("deleted_secret.txt").exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    /// The engine dies after the marker was written but before the row deletion: the profile is still live
    /// with a stale marker. Nothing removes it, a retried delete completes, and moving it through the recycle
    /// bin clears the marker so an interrupted restore of it is still recognized as the entry's own data.
    #[test]
    fn delete_crash_before_row_delete_leaves_a_live_profile_with_a_harmless_stale_marker() {
        use super::super::DeleteCrashPoint::AfterMark;
        let marker = super::super::PENDING_DELETE_MARKER;
        let (tmp, store) = mk_store("crashmark");
        // Retried delete.
        store.create_profile(&json!({"id": "stale-d", "name": "D"})).unwrap();
        let live_d = store.profile_dir("stale-d").unwrap();
        crash_delete_at(&store, "stale-d", AfterMark);
        assert!(store.get_profile("stale-d").unwrap().is_some(), "row survives");
        assert!(live_d.join(marker).exists());
        assert_eq!(store.purge_pending_deletions().unwrap(), 0, "a live profile is never purged");
        assert!(live_d.join("profile.json").exists());
        let out = store.delete_profile_ex("stale-d").unwrap();
        assert!(out.deleted && !out.cleanup_pending, "{out:?}");
        assert!(!path_exists(&live_d));
        // Trash / interrupted restore.
        store.create_profile(&json!({"id": "stale-t", "name": "T"})).unwrap();
        let live = store.profile_dir("stale-t").unwrap();
        fs::write(live.join("keep.txt"), b"user data").unwrap();
        crash_delete_at(&store, "stale-t", AfterMark);
        store.trash_profile("stale-t").unwrap();
        let tpath = store.trash_dir().join("stale-t");
        assert!(tpath.join("keep.txt").exists());
        assert!(!tpath.join(marker).exists(), "trash clears the stale marker");
        // Simulate a restore interrupted between its rename and its transaction.
        fs::rename(&tpath, &live).unwrap();
        let rep = store.reconcile_trash().unwrap();
        assert!(rep.dirs_returned_to_trash.iter().any(|i| i == "stale-t"), "{rep:?}");
        assert_eq!(store.purge_pending_deletions().unwrap(), 0);
        store.restore_trashed_profile("stale-t").unwrap();
        assert!(live.join("keep.txt").exists(), "the profile's own data survives");
        assert!(!live.join(marker).exists());
        // A stale marker inside a trash entry's directory (trashed by an older engine) is cleared on restore.
        store.trash_profile("stale-t").unwrap();
        fs::write(tpath.join(marker), b"").unwrap();
        store.restore_trashed_profile("stale-t").unwrap();
        assert!(live.join("keep.txt").exists());
        assert!(!live.join(marker).exists(), "restore clears it too");
        let _ = fs::remove_dir_all(&tmp);
    }

    /// Defense in depth for an UNMARKED row-less leftover (an engine that deleted the row first, then died):
    /// its profile.json names a different same-id profile (other createdAt), so it is never adopted.
    #[test]
    fn unmarked_leftover_of_another_same_id_profile_is_not_adopted() {
        let (tmp, store) = mk_store("identity");
        for id in ["ident-a", "ident-b"] {
            let live = dirless_entry_plus_live_same_id(&store, id);
            store.connect().unwrap().execute("DELETE FROM profiles WHERE id = ?1", params![id]).unwrap();
            assert!(!live.join(super::super::PENDING_DELETE_MARKER).exists());
            if id == "ident-a" {
                let err = store.restore_trashed_profile(id).unwrap_err();
                assert_eq!(err.http_status(), 409, "{err}");
                assert!(store.is_in_trash(id).unwrap(), "entry stays trashed");
            } else {
                let rep = store.reconcile_trash().unwrap();
                assert!(!rep.dirs_returned_to_trash.iter().any(|i| i == id), "{rep:?}");
                assert!(rep.orphans_left.iter().any(|i| i == id), "{rep:?}");
                assert!(!path_exists(&store.trash_dir().join(id)));
            }
            assert!(live.join("deleted_secret.txt").exists(), "left untouched");
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    /// The removal keeps the marker until everything else is gone: a locked file stops it with the
    /// directory still marked (never unmarked data), and it finishes once the file is released.
    #[cfg(windows)]
    #[test]
    fn pending_delete_removal_keeps_the_marker_until_the_end() {
        use std::os::windows::fs::OpenOptionsExt;
        let marker = super::super::PENDING_DELETE_MARKER;
        let tmp = std::env::temp_dir().join(format!("km_trash_rmdir_{}", Uuid::new_v4().simple()));
        let dir = tmp.join("p");
        fs::create_dir_all(dir.join("browser/Default")).unwrap();
        fs::write(dir.join("browser/Default/Cookies"), b"c").unwrap();
        fs::write(dir.join("a.txt"), b"a").unwrap();
        fs::write(dir.join("z_locked.txt"), b"z").unwrap();
        assert_eq!(super::super::mark_pending_delete(&dir).unwrap(), super::super::MarkOutcome::Created);
        assert_eq!(super::super::mark_pending_delete(&dir).unwrap(), super::super::MarkOutcome::AlreadyMarked);
        let held = fs::OpenOptions::new().read(true).share_mode(0).open(dir.join("z_locked.txt")).unwrap();
        assert!(super::super::remove_pending_delete_dir(&dir).is_err());
        assert!(dir.join(marker).exists(), "still marked while data remains");
        assert!(!dir.join("a.txt").exists() && !dir.join("browser").exists(), "the rest is gone");
        assert!(!super::super::remove_marked_dir(&dir));
        assert!(dir.join(marker).exists());
        drop(held);
        assert!(super::super::remove_marked_dir(&dir));
        assert!(!path_exists(&dir));
        assert_eq!(super::super::mark_pending_delete(&dir).unwrap(), super::super::MarkOutcome::NoDir);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rename_target_exists_errors_are_conflicts() {
        for code in [80, 145, 183] {
            let e = map_move_error(std::io::Error::from_raw_os_error(code), "move");
            assert_eq!(e.http_status(), 409, "os error {code}: {e}");
        }
        assert_eq!(map_move_error(std::io::Error::from_raw_os_error(32), "move").http_status(), 409);
        assert_eq!(map_move_error(std::io::Error::from_raw_os_error(3), "move").http_status(), 500);
    }

    #[test]
    fn recovered_stranded_data_keeps_the_original_canvas_seed() {
        let (tmp, store) = mk_store("strand");
        let p = store.create_profile(&json!({"id": "strand-1", "name": "Strand"})).unwrap();
        let id = p["id"].as_str().unwrap().to_string();
        // Stranded copy of the live profile's data in trash/<id> (double fault during an old trash).
        let src = store.trash_dir().join(&id);
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("profile.json"), serde_json::to_string(&p).unwrap()).unwrap();
        fs::write(src.join("cookie_marker.txt"), b"c").unwrap();
        let con = store.trash_connect().unwrap();
        let new_id = store.recover_stranded_trash_dir(&con, &id, &src).unwrap();
        let pj: String = con
            .query_row("SELECT profile_json FROM trash WHERE id = ?1", params![new_id], |r| r.get(0))
            .unwrap();
        let v: Value = serde_json::from_str(&pj).unwrap();
        assert_eq!(v["id"], json!(new_id));
        assert_eq!(v[crate::crypto_ic::CANVAS_SEED_KEY], json!(id), "canvas seed pinned to the original id");
        assert_eq!(
            crate::crypto_ic::canvas_seed_for(&v, &new_id),
            crate::crypto_ic::canvas_seed_for(&p, &id),
            "same Intelligent Canvas seed as the original profile"
        );
        // An existing seed is kept as is.
        let src2 = store.trash_dir().join(&id);
        fs::create_dir_all(&src2).unwrap();
        let mut p2 = p.clone();
        p2[crate::crypto_ic::CANVAS_SEED_KEY] = json!("seed-from-import");
        fs::write(src2.join("profile.json"), serde_json::to_string(&p2).unwrap()).unwrap();
        let new2 = store.recover_stranded_trash_dir(&con, &id, &src2).unwrap();
        let pj2: String = con
            .query_row("SELECT profile_json FROM trash WHERE id = ?1", params![new2], |r| r.get(0))
            .unwrap();
        let v2: Value = serde_json::from_str(&pj2).unwrap();
        assert_eq!(v2[crate::crypto_ic::CANVAS_SEED_KEY], json!("seed-from-import"));
        let _ = fs::remove_dir_all(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EngineConfig;

    fn mk_store(tag: &str) -> (PathBuf, ProfileStore) {
        let tmp = std::env::temp_dir().join(format!("km_trash_{tag}_{}", Uuid::new_v4().simple()));
        let mut cfg = EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), None, None);
        // Hermetic: never look at a real Kameleo installation / workspace.
        cfg.kameleo_install_dir = None;
        cfg.kameleo_legacy_workspace = None;
        cfg.c_db_path = None;
        (tmp, ProfileStore::new(cfg).unwrap())
    }

    fn raw_row(store: &ProfileStore, id: &str) -> Option<Map<String, Value>> {
        read_profile_row(&store.connect().unwrap(), id).unwrap()
    }

    fn write_fake_browser_data(store: &ProfileStore, id: &str) -> Vec<(PathBuf, Vec<u8>)> {
        let pdir = store.profile_dir(id).unwrap();
        let files = vec![
            (PathBuf::from("browser/Default/Network/Cookies"), b"SQLite format 3\0fake-cookie-db".to_vec()),
            (PathBuf::from("browser/Default/Extensions/abc/1.0/manifest.json"), br#"{"name":"ext"}"#.to_vec()),
            (PathBuf::from("browser/Default/Cache/Cache_Data/data_0"), vec![7u8; 4096]),
            (PathBuf::from(crate::cookies::PENDING_SESSION_COOKIES_FILE), br#"[{"name":"s","value":"1"}]"#.to_vec()),
        ];
        for (rel, bytes) in &files {
            let p = pdir.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, bytes).unwrap();
        }
        files
    }

    #[test]
    fn test_trash_list_restore_round_trip_preserves_json_row_and_files() {
        let (tmp, store) = mk_store("rt");
        let p = store.create_profile(&json!({"name": "RoundTrip", "tags": ["a", "b"], "notes": "n1"})).unwrap();
        let keep = store.create_profile(&json!({"name": "Keep"})).unwrap();
        let id = p["id"].as_str().unwrap().to_string();
        let files = write_fake_browser_data(&store, &id);
        let before_json = store.get_profile(&id).unwrap().unwrap();
        let before_row = raw_row(&store, &id).unwrap();

        let t = store.trash_profile(&id).unwrap();
        assert_eq!(t.id, id);
        assert!(DateTime::parse_from_rfc3339(&t.deleted_at).is_ok());
        assert!(t.size_bytes >= 4096, "size must include the fake cache file: {}", t.size_bytes);

        // Gone from live list / search / get, directory moved (not copied).
        assert!(store.get_profile(&id).unwrap().is_none());
        let live_ids: Vec<String> = store
            .list_profiles("", "", "")
            .unwrap()
            .iter()
            .map(|v| v["id"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(live_ids, vec![keep["id"].as_str().unwrap().to_string()]);
        let search = store
            .search_profiles(&crate::store::TableSearchRequest::default(), &Default::default())
            .unwrap();
        assert_eq!(search.total_count, 1);
        assert!(store.list_profiles("RoundTrip", "", "").unwrap().is_empty());
        assert!(!store.profile_dir(&id).unwrap().exists());
        let tdir = store.trash_dir().join(&id);
        for (rel, bytes) in &files {
            assert_eq!(&fs::read(tdir.join(rel)).unwrap(), bytes);
        }

        let items = store.list_trash().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, id);
        assert_eq!(items[0].name, "RoundTrip");
        assert_eq!(items[0].deleted_at, t.deleted_at);
        assert_eq!(items[0].size_bytes, t.size_bytes);
        assert_eq!(items[0].profile, before_json);
        assert!(store.is_in_trash(&id).unwrap());

        let restored = store.restore_trashed_profile(&id).unwrap();
        assert_eq!(restored, before_json);
        assert_eq!(store.get_profile(&id).unwrap().unwrap(), before_json);
        assert_eq!(raw_row(&store, &id).unwrap(), before_row, "every profiles column must be restored verbatim");
        for (rel, bytes) in &files {
            assert_eq!(&fs::read(store.profile_dir(&id).unwrap().join(rel)).unwrap(), bytes);
        }
        assert!(!tdir.exists());
        assert!(store.list_trash().unwrap().is_empty());
        assert!(!store.is_in_trash(&id).unwrap());
        assert_eq!(store.list_profiles("", "", "").unwrap().len(), 2);

        // Second round trip still works (no leftovers block it).
        store.trash_profile(&id).unwrap();
        store.restore_trashed_profile(&id).unwrap();
        assert_eq!(store.get_profile(&id).unwrap().unwrap(), before_json);
        let _ = fs::remove_dir_all(&tmp);
    }

    /// v2.1.3 F3: the server-owned `lastOpenedAt` survives trash + restore (column copied through `row_json`), the
    /// listing shows the stored `data_json` snapshot WITHOUT that overlay (pinned on purpose), and a trash row rebuilt
    /// from `profile.json` (no `row_json`) comes back as never opened.
    #[test]
    fn trash_restore_keeps_last_opened() {
        let (tmp, store) = mk_store("lastopen");
        let p = store.create_profile(&json!({"name": "Opened"})).unwrap();
        let id = p["id"].as_str().unwrap().to_string();
        assert!(store.record_profile_opened(&id).unwrap());
        let before = store.get_profile(&id).unwrap().unwrap();
        let stamp = before["lastOpenedAt"].as_str().expect("stamped").to_string();
        let before_row = raw_row(&store, &id).unwrap();
        assert_eq!(before_row["last_opened_at"], json!(stamp));
        let mut snapshot = before.clone();
        snapshot.as_object_mut().unwrap().remove("lastOpenedAt");

        for round in 0..2 {
            store.trash_profile(&id).unwrap();
            let items = store.list_trash().unwrap();
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].profile, snapshot, "round {round}: listing = stored snapshot without the overlay");
            assert!(items[0].profile.get("lastOpenedAt").is_none());
            let restored = store.restore_trashed_profile(&id).unwrap();
            assert_eq!(restored, before, "round {round}: restore returns the get_profile shape");
            assert_eq!(store.get_profile(&id).unwrap().unwrap(), before);
            assert_eq!(raw_row(&store, &id).unwrap(), before_row, "round {round}: column restored verbatim");
        }

        // Crash-recovery row without `row_json`: rebuilt from data_json, so it restores as never opened.
        store.trash_profile(&id).unwrap();
        store
            .connect()
            .unwrap()
            .execute("UPDATE trash SET row_json = NULL WHERE id = ?1", params![id])
            .unwrap();
        let restored = store.restore_trashed_profile(&id).unwrap();
        assert_eq!(restored, snapshot);
        assert!(store.get_profile(&id).unwrap().unwrap().get("lastOpenedAt").is_none());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_trash_profile_without_data_dir_and_not_found_cases() {
        let (tmp, store) = mk_store("nodir");
        let p = store.create_profile(&json!({"name": "NoDir"})).unwrap();
        let id = p["id"].as_str().unwrap().to_string();
        fs::remove_dir_all(store.profile_dir(&id).unwrap()).unwrap();
        let t = store.trash_profile(&id).unwrap();
        assert_eq!(t.size_bytes, 0);
        assert!(!store.trash_dir().join(&id).exists());
        let back = store.restore_trashed_profile(&id).unwrap();
        assert_eq!(back, p);
        assert!(!store.profile_dir(&id).unwrap().exists());

        assert!(matches!(store.trash_profile("does-not-exist"), Err(TrashError::NotFound(_))));
        assert!(matches!(store.trash_profile("../evil"), Err(TrashError::NotFound(_))));
        assert!(matches!(store.restore_trashed_profile("does-not-exist"), Err(TrashError::NotFound(_))));
        assert!(matches!(store.purge_trashed_profile("does-not-exist"), Err(TrashError::NotFound(_))));
        assert!(matches!(store.purge_trashed_profile("..\\x"), Err(TrashError::NotFound(_))));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_restore_conflicts_including_case_alias_and_leftover_dir() {
        let (tmp, store) = mk_store("conf");
        // 1. Same id live again -> 409 and nothing moves. (Explicit ids are canonicalized to lowercase.)
        let p = store.create_profile(&json!({"id": "SameId", "name": "Orig"})).unwrap();
        assert_eq!(p["id"], "sameid");
        write_fake_browser_data(&store, "sameid");
        store.trash_profile("sameid").unwrap();
        store.create_profile(&json!({"id": "SameId", "name": "Newcomer"})).unwrap();
        let err = store.restore_trashed_profile("sameid").unwrap_err();
        assert!(matches!(err, TrashError::Conflict(_)), "{err}");
        assert_eq!(err.http_status(), 409);
        assert!(store.trash_dir().join("sameid").join("browser").exists());
        assert_eq!(store.get_profile("sameid").unwrap().unwrap()["name"], "Newcomer");
        // A second trash of the same id while the first is in the bin -> 409, live profile untouched.
        assert!(matches!(store.trash_profile("sameid"), Err(TrashError::Conflict(_))));
        assert!(store.get_profile("sameid").unwrap().is_some());
        assert!(store.profile_dir("sameid").unwrap().exists());
        store.delete_profile("sameid").unwrap();
        assert_eq!(store.restore_trashed_profile("sameid").unwrap(), p);

        // 2. Case aliases (store canonical-id rules): "ABC" is stored as "abc"; a non-canonical spelling never
        //    resolves to the trashed or the live profile (no aliases between trash and live).
        let upper = store.create_profile(&json!({"id": "ABC", "name": "Upper"})).unwrap();
        assert_eq!(upper["id"], "abc");
        store.trash_profile("abc").unwrap();
        assert!(matches!(store.restore_trashed_profile("ABC"), Err(TrashError::NotFound(_))));
        assert!(matches!(store.purge_trashed_profile("ABC"), Err(TrashError::NotFound(_))));
        assert!(matches!(store.trash_profile("ABC"), Err(TrashError::NotFound(_))));
        store.create_profile(&json!({"id": "abc", "name": "Lower"})).unwrap();
        assert!(matches!(store.restore_trashed_profile("abc"), Err(TrashError::Conflict(_))));
        // Trashing the live "abc" while "abc" sits in the trash -> 409 as well.
        assert!(matches!(store.trash_profile("abc"), Err(TrashError::Conflict(_))));
        assert!(store.get_profile("abc").unwrap().is_some());
        store.delete_profile("abc").unwrap();
        store.restore_trashed_profile("abc").unwrap();
        assert_eq!(store.get_profile("abc").unwrap().unwrap()["name"], "Upper");

        // 3. Leftover profiles/<id> dir (no row) -> 409 rather than adopting foreign data.
        store.trash_profile("abc").unwrap();
        fs::create_dir_all(store.profile_dir("abc").unwrap().join("browser")).unwrap();
        assert!(matches!(store.restore_trashed_profile("abc"), Err(TrashError::Conflict(_))));
        assert!(store.is_in_trash("abc").unwrap());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_purge_single_all_and_older_than_days() {
        let (tmp, store) = mk_store("purge");
        let mut ids = Vec::new();
        for n in 0..4 {
            let p = store.create_profile(&json!({"name": format!("P{n}")})).unwrap();
            let id = p["id"].as_str().unwrap().to_string();
            write_fake_browser_data(&store, &id);
            store.trash_profile(&id).unwrap();
            ids.push(id);
        }
        // Backdate two entries.
        let con = store.connect().unwrap();
        let old = (Utc::now() - chrono::Duration::days(10)).to_rfc3339_opts(SecondsFormat::Millis, true);
        let older = (Utc::now() - chrono::Duration::days(40)).to_rfc3339_opts(SecondsFormat::Millis, true);
        con.execute("UPDATE trash SET deleted_at = ?1 WHERE id = ?2", params![old, ids[1]]).unwrap();
        con.execute("UPDATE trash SET deleted_at = ?1 WHERE id = ?2", params![older, ids[2]]).unwrap();
        // Listing is sorted newest first.
        let listed: Vec<String> = store.list_trash().unwrap().into_iter().map(|e| e.id).collect();
        assert_eq!(&listed[2..], &[ids[1].clone(), ids[2].clone()]);

        // Single purge.
        let o = store.purge_trashed_profile(&ids[0]).unwrap();
        assert!(!o.cleanup_pending);
        assert!(!store.trash_dir().join(&ids[0]).exists());
        assert!(matches!(store.purge_trashed_profile(&ids[0]), Err(TrashError::NotFound(_))));

        // olderThanDays = 30 -> only the 40-day-old one.
        let r = store.purge_trash(Some(30)).unwrap();
        assert_eq!((r.purged, r.cleanup_pending, r.failed), (1, false, 0));
        assert!(!store.trash_dir().join(&ids[2]).exists());
        // Absurdly large N purges nothing (no overflow panic).
        assert_eq!(store.purge_trash(Some(u64::MAX)).unwrap().purged, 0);
        // olderThanDays = 5 -> the 10-day-old one.
        assert_eq!(store.purge_trash(Some(5)).unwrap().purged, 1);
        // Purge all.
        let r = store.purge_trash(None).unwrap();
        assert_eq!(r.purged, 1);
        assert!(store.list_trash().unwrap().is_empty());
        let leftovers: Vec<_> = fs::read_dir(store.trash_dir())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .filter(|n| n != PURGE_SUBDIR)
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        assert_eq!(fs::read_dir(store.trash_purge_dir()).unwrap().count(), 0);
        // Live profiles are never touched by purge.
        assert!(store.list_profiles("", "", "").unwrap().is_empty());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(windows)]
    fn lock_exclusively(p: &Path) -> fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new().read(true).write(true).share_mode(0).open(p).unwrap()
    }

    #[cfg(windows)]
    #[test]
    fn test_locked_dir_trash_fails_cleanly_and_purge_reports_cleanup_pending() {
        let (tmp, store) = mk_store("lock");
        let p = store.create_profile(&json!({"name": "Locked"})).unwrap();
        let id = p["id"].as_str().unwrap().to_string();
        write_fake_browser_data(&store, &id);
        let cookie = store.profile_dir(&id).unwrap().join("browser/Default/Network/Cookies");

        // Trash while a file is held open exclusively -> InUse (409), profile fully live, nothing in trash.
        {
            let _h = lock_exclusively(&cookie);
            let err = store.trash_profile(&id).unwrap_err();
            assert!(matches!(err, TrashError::InUse(_)), "{err}");
            assert_eq!(err.http_status(), 409);
        }
        assert_eq!(store.get_profile(&id).unwrap().unwrap(), p);
        assert!(cookie.exists());
        assert!(store.list_trash().unwrap().is_empty());
        assert!(!store.trash_dir().join(&id).exists());

        // Now trash it, then purge while a file inside is locked -> purged + cleanupPending.
        store.trash_profile(&id).unwrap();
        let tcookie = store.trash_dir().join(&id).join("browser/Default/Network/Cookies");
        let h = lock_exclusively(&tcookie);
        let o = store.purge_trashed_profile(&id).unwrap();
        assert!(o.cleanup_pending);
        assert!(store.list_trash().unwrap().is_empty());
        // The stuck directory is NOT resurrected by reconciliation, and blocks nothing permanently.
        let rep = store.reconcile_trash().unwrap();
        assert!(rep.rows_recreated.is_empty(), "{rep:?}");
        assert!(store.list_trash().unwrap().is_empty());
        assert!(store.retry_pending_trash_purges().unwrap() >= 1);
        drop(h);
        assert_eq!(store.retry_pending_trash_purges().unwrap(), 0);
        assert!(!store.trash_dir().join(&id).exists());
        let pending: i64 = store
            .connect()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM trash_pending_purge", [], |r| r.get(0))
            .unwrap();
        assert_eq!(pending, 0);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_startup_reconciliation_of_orphan_dirs_rows_and_pending_purges() {
        let (tmp, store) = mk_store("recon");
        // (a) orphan trash dir with profile.json and no row -> row recreated, restorable.
        let a = store.create_profile(&json!({"name": "OrphanDir"})).unwrap();
        let a_id = a["id"].as_str().unwrap().to_string();
        write_fake_browser_data(&store, &a_id);
        store.trash_profile(&a_id).unwrap();
        store.connect().unwrap().execute("DELETE FROM trash WHERE id = ?1", params![a_id]).unwrap();
        // (b) orphan trash dir without profile.json -> left alone.
        let b_dir = store.trash_dir().join("junk-dir");
        fs::create_dir_all(b_dir.join("browser")).unwrap();
        // (c) trash row whose dir is missing -> kept.
        let c = store.create_profile(&json!({"name": "RowOnly"})).unwrap();
        let c_id = c["id"].as_str().unwrap().to_string();
        store.trash_profile(&c_id).unwrap();
        fs::remove_dir_all(store.trash_dir().join(&c_id)).unwrap();
        // (d) interrupted trash: dir already in trash/, live row still there.
        let d = store.create_profile(&json!({"name": "HalfTrashed"})).unwrap();
        let d_id = d["id"].as_str().unwrap().to_string();
        fs::rename(store.profile_dir(&d_id).unwrap(), store.trash_dir().join(&d_id)).unwrap();
        // (e) interrupted restore: dir already back in profiles/, trash row still there, no live row.
        let e = store.create_profile(&json!({"name": "HalfRestored"})).unwrap();
        let e_id = e["id"].as_str().unwrap().to_string();
        write_fake_browser_data(&store, &e_id);
        store.trash_profile(&e_id).unwrap();
        fs::rename(store.trash_dir().join(&e_id), store.profile_dir(&e_id).unwrap()).unwrap();
        // (f) leftover pending-purge dirs (in .purge/ and queued in place).
        let f1 = store.trash_purge_dir().join("zzz-leftover");
        fs::create_dir_all(f1.join("deep")).unwrap();
        fs::write(f1.join("deep/file.bin"), b"x").unwrap();
        let f2 = store.trash_dir().join("queued-in-place");
        fs::create_dir_all(&f2).unwrap();
        fs::write(f2.join("profile.json"), r#"{"id":"queued-in-place"}"#).unwrap();
        store
            .connect()
            .unwrap()
            .execute(
                "INSERT INTO trash_pending_purge (dir_rel, queued_at) VALUES ('queued-in-place', 'x')",
                [],
            )
            .unwrap();

        let rep = store.reconcile_trash().unwrap();
        assert_eq!(rep.rows_recreated, vec![a_id.clone()]);
        assert_eq!(rep.dirs_returned_to_profiles, vec![d_id.clone()]);
        assert_eq!(rep.dirs_returned_to_trash, vec![e_id.clone()]);
        assert_eq!(rep.orphans_left, vec!["junk-dir".to_string()]);
        assert!(b_dir.exists());
        // Reconciliation is idempotent.
        let rep2 = store.reconcile_trash().unwrap();
        assert!(rep2.rows_recreated.is_empty() && rep2.dirs_returned_to_profiles.is_empty());
        assert!(rep2.dirs_returned_to_trash.is_empty());

        // (a) recreated row restores the same profile JSON and the data.
        let ids: Vec<String> = store.list_trash().unwrap().into_iter().map(|e| e.id).collect();
        assert!(ids.contains(&a_id) && ids.contains(&c_id) && ids.contains(&e_id), "{ids:?}");
        assert_eq!(store.restore_trashed_profile(&a_id).unwrap(), a);
        assert_eq!(store.get_profile(&a_id).unwrap().unwrap(), a);
        assert!(store.profile_dir(&a_id).unwrap().join("browser/Default/Network/Cookies").exists());
        // (c) restore without data works.
        assert_eq!(store.restore_trashed_profile(&c_id).unwrap(), c);
        // (d) back to live with its dir.
        assert!(store.profile_dir(&d_id).unwrap().join("profile.json").exists());
        assert_eq!(store.get_profile(&d_id).unwrap().unwrap(), d);
        // (e) back in trash with its data.
        assert!(store.trash_dir().join(&e_id).join("browser/Default/Network/Cookies").exists());
        assert!(store.get_profile(&e_id).unwrap().is_none());
        // (f) pending purges retried.
        assert_eq!(store.retry_pending_trash_purges().unwrap(), 0);
        assert!(!f1.exists() && !f2.exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_legacy_import_dedupe_considers_trashed_profiles() {
        let (tmp, mut store) = mk_store("legacy");
        let ws = tmp.join("legacy_ws");
        let pdir = ws.join("LEGACY-1");
        fs::create_dir_all(&pdir).unwrap();
        // msgpack: {"$val": {"Id": "LEG1", "Name": "Legacy"}}
        let mut mp = vec![0x81, 0xA4];
        mp.extend_from_slice(b"$val");
        mp.extend_from_slice(&[0x82, 0xA2]);
        mp.extend_from_slice(b"Id");
        mp.push(0xA4);
        mp.extend_from_slice(b"LEG1");
        mp.push(0xA4);
        mp.extend_from_slice(b"Name");
        mp.push(0xA6);
        mp.extend_from_slice(b"Legacy");
        fs::write(pdir.join("profile.bin"), &mp).unwrap();
        store.config.kameleo_legacy_workspace = Some(ws);

        let first = store.import_from_legacy_kameleo().unwrap();
        assert_eq!(first.len(), 1);
        let id = first[0]["id"].as_str().unwrap().to_string();
        assert_eq!(store.import_from_legacy_kameleo().unwrap().len(), 0);
        store.trash_profile(&id).unwrap();
        assert_eq!(
            store.import_from_legacy_kameleo().unwrap().len(),
            0,
            "re-import must not duplicate a profile sitting in the trash"
        );
        assert!(store.list_profiles("", "", "").unwrap().is_empty());
        store.purge_trashed_profile(&id).unwrap();
        assert_eq!(store.import_from_legacy_kameleo().unwrap().len(), 1);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_sql_json_value_mapping_round_trips() {
        for v in [
            SqlValue::Null,
            SqlValue::Integer(-42),
            SqlValue::Real(1.5),
            SqlValue::Text("x\"y".into()),
            SqlValue::Blob(vec![0, 1, 255]),
        ] {
            assert_eq!(json_to_sql(&sql_to_json(v.clone())), v);
        }
    }

    fn inject(f: Fault, times: u32) {
        FAULTS.with(|m| {
            m.borrow_mut().insert(f, times);
        });
    }

    fn clear_faults() {
        FAULTS.with(|m| m.borrow_mut().clear());
    }

    fn backdate(store: &ProfileStore, id: &str, days: i64) -> String {
        let at = (Utc::now() - chrono::Duration::days(days)).to_rfc3339_opts(SecondsFormat::Millis, true);
        let n = store
            .connect()
            .unwrap()
            .execute("UPDATE trash SET deleted_at = ?1 WHERE id = ?2", params![at, id])
            .unwrap();
        assert_eq!(n, 1);
        at
    }

    fn cookie_names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = crate::cookies::list_cookies_offline(dir)
            .unwrap()
            .iter()
            .map(|c| c["name"].as_str().unwrap().to_string())
            .collect();
        v.sort();
        v
    }

    /// Review finding: an `olderThanDays` purge snapshot must not purge an entry restored (and trashed again,
    /// i.e. 0 days old) while the batch runs.
    #[test]
    fn test_purge_snapshot_skips_entries_restored_or_retrashed_meanwhile() {
        let (tmp, store) = mk_store("purgerace");
        let mut ids = Vec::new();
        for n in 0..4 {
            let p = store.create_profile(&json!({"name": format!("R{n}")})).unwrap();
            let id = p["id"].as_str().unwrap().to_string();
            write_fake_browser_data(&store, &id);
            store.trash_profile(&id).unwrap();
            backdate(&store, &id, 40);
            ids.push(id);
        }
        let cutoff = Some(Utc::now() - chrono::Duration::days(30));
        let snapshot = store.trash_purge_candidates(cutoff).unwrap();
        assert_eq!(snapshot.len(), 4);

        // While the batch "runs": [0] restored and trashed again (new deletedAt = now), [1] restored only,
        // [2] restored, trashed again and backdated to a different (still old) time.
        store.restore_trashed_profile(&ids[0]).unwrap();
        let again = store.trash_profile(&ids[0]).unwrap();
        store.restore_trashed_profile(&ids[1]).unwrap();
        store.restore_trashed_profile(&ids[2]).unwrap();
        store.trash_profile(&ids[2]).unwrap();
        backdate(&store, &ids[2], 50);

        let out = store.purge_trash_snapshot(&snapshot, cutoff);
        assert_eq!((out.purged, out.failed), (1, 0), "only the untouched entry is purged");
        let left: Vec<(String, String)> =
            store.list_trash().unwrap().into_iter().map(|e| (e.id, e.deleted_at)).collect();
        assert!(left.contains(&(ids[0].clone(), again.deleted_at.clone())), "{left:?}");
        assert!(left.iter().any(|(id, _)| id == &ids[2]), "{left:?}");
        assert!(!left.iter().any(|(id, _)| id == &ids[3]));
        assert!(store.trash_dir().join(&ids[0]).join("browser/Default/Network/Cookies").exists());
        assert!(store.get_profile(&ids[1]).unwrap().is_some());
        assert!(store.profile_dir(&ids[1]).unwrap().join("browser/Default/Network/Cookies").exists());

        // The cutoff is re-checked inside the purge transaction as well.
        let snap0 = again.deleted_at.as_str();
        assert!(store.purge_trashed_profile_if(&ids[0], Some((snap0, cutoff))).unwrap().is_none());
        assert!(store.is_in_trash(&ids[0]).unwrap());
        // Same snapshot without a cutoff ("empty trash") does purge it.
        assert!(store.purge_trashed_profile_if(&ids[0], Some((snap0, None))).unwrap().is_some());
        // Through the public API: a fresh entry survives olderThanDays=30.
        assert_eq!(store.purge_trash(Some(30)).unwrap().purged, 1);
        assert!(store.list_trash().unwrap().is_empty());
        let _ = fs::remove_dir_all(&tmp);
    }

    /// Review finding: `DELETE /api/profiles/<UPPERCASE id>` returned 404 but wiped the live lowercase profile's
    /// directory (Windows paths are case-insensitive).
    #[test]
    fn test_delete_profile_never_wipes_dir_of_case_alias() {
        let (tmp, store) = mk_store("delalias");
        let p = store.create_profile(&json!({"id": "d81f9dec-6180-4911-8a5a-0ad968d3677d", "name": "Low"})).unwrap();
        let id = p["id"].as_str().unwrap().to_string();
        let files = write_fake_browser_data(&store, &id);
        assert!(!store.delete_profile(&id.to_ascii_uppercase()).unwrap(), "no such row -> not found");
        assert_eq!(store.get_profile(&id).unwrap().unwrap(), p);
        for (rel, bytes) in &files {
            assert_eq!(&fs::read(store.profile_dir(&id).unwrap().join(rel)).unwrap(), bytes);
        }
        // Rows can no longer differ only in case (ids are canonical lowercase), so the shared-directory
        // situation cannot be created; a case-insensitive duplicate is rejected and leaves the data alone.
        store.create_profile(&json!({"id": "shared", "name": "A"})).unwrap();
        assert!(store.create_profile(&json!({"id": "Shared", "name": "B"})).is_err());
        write_fake_browser_data(&store, "shared");
        assert!(!store.delete_profile("SHARED").unwrap());
        assert!(store.profile_dir("shared").unwrap().join("browser/Default/Network/Cookies").exists());
        assert!(store.delete_profile("shared").unwrap());
        assert!(!store.profile_dir("shared").unwrap().exists());
        // Deleting an id that has no row never touches a same-named row-less directory.
        let stray = store.profile_dir("stray-dir").unwrap();
        fs::create_dir_all(stray.join("browser")).unwrap();
        assert!(!store.delete_profile("stray-dir").unwrap());
        assert!(stray.join("browser").exists());
        // Plain delete still removes the directory.
        assert!(store.delete_profile(&id).unwrap());
        assert!(!store.profile_dir(&id).unwrap().exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    /// Review finding: a cookie write that raced a trash left a row-less `profiles/<id>` holding only
    /// `pending_session_cookies.json`, and restore answered 409 forever (reconcile did not repair it either).
    #[test]
    fn test_restore_and_reconcile_absorb_cookies_staged_in_rowless_leftover() {
        let (tmp, store) = mk_store("leftover");
        let cookies = |tag: &str| {
            vec![
                json!({"name": format!("{tag}1"), "value": "v", "url": "https://a.example.com/"}),
                json!({"name": format!("{tag}2"), "value": "v", "domain": ".b.example.com", "path": "/"}),
            ]
        };
        // 1. Restore: the leftover's cookies are merged into the restored profile, its other data intact.
        let p = store.create_profile(&json!({"name": "Raced"})).unwrap();
        let id = p["id"].as_str().unwrap().to_string();
        let pdir = store.profile_dir(&id).unwrap();
        fs::write(pdir.join("browser/Default/marker"), b"keep").unwrap();
        store.trash_profile(&id).unwrap();
        crate::cookies::add_cookies_offline(&pdir, &cookies("race")).unwrap(); // the racing writer
        assert_eq!(
            fs::read_dir(&pdir).unwrap().map(|e| e.unwrap().file_name()).collect::<Vec<_>>(),
            vec![std::ffi::OsString::from(STAGED_COOKIES_FILE)]
        );
        assert_eq!(store.restore_trashed_profile(&id).unwrap(), p);
        assert_eq!(fs::read(pdir.join("browser/Default/marker")).unwrap(), b"keep");
        assert_eq!(cookie_names(&pdir), vec!["race1", "race2"]);
        assert!(!store.trash_dir().join(&id).exists());

        // 2. Anything but staged cookies is never adopted or deleted: still 409, nothing touched.
        store.trash_profile(&id).unwrap();
        fs::create_dir_all(&pdir).unwrap();
        fs::write(pdir.join("foreign.txt"), b"x").unwrap();
        fs::write(pdir.join(STAGED_COOKIES_FILE), b"[]").unwrap();
        assert!(matches!(store.restore_trashed_profile(&id), Err(TrashError::Conflict(_))));
        assert!(pdir.join("foreign.txt").exists() && pdir.join(STAGED_COOKIES_FILE).exists());
        assert!(store.trash_dir().join(&id).join("browser/Default/marker").exists());
        // ... and an unparsable sidecar is not ours to interpret either.
        fs::remove_file(pdir.join("foreign.txt")).unwrap();
        fs::write(pdir.join(STAGED_COOKIES_FILE), b"{not json").unwrap();
        assert!(matches!(store.restore_trashed_profile(&id), Err(TrashError::Conflict(_))));
        fs::remove_dir_all(&pdir).unwrap();

        // 3. Startup reconciliation merges such a leftover too (previously: no log line, restore still 409).
        crate::cookies::add_cookies_offline(&pdir, &cookies("boot")).unwrap();
        let rep = store.reconcile_trash().unwrap();
        assert_eq!(rep.leftovers_absorbed, vec![id.clone()], "{rep:?}");
        assert!(!pdir.exists());
        assert!(store.reconcile_trash().unwrap().is_empty());
        store.restore_trashed_profile(&id).unwrap();
        assert_eq!(cookie_names(&pdir), vec!["boot1", "boot2", "race1", "race2"]);

        // 4. Entry without a directory of its own (never started): the leftover simply becomes its directory.
        let q = store.create_profile(&json!({"name": "NoDir"})).unwrap();
        let qid = q["id"].as_str().unwrap().to_string();
        let qdir = store.profile_dir(&qid).unwrap();
        fs::remove_dir_all(&qdir).unwrap();
        store.trash_profile(&qid).unwrap();
        crate::cookies::add_cookies_offline(&qdir, &cookies("nodir")).unwrap();
        assert_eq!(store.restore_trashed_profile(&qid).unwrap(), q);
        assert_eq!(cookie_names(&qdir), vec!["nodir1", "nodir2"]);
        let _ = fs::remove_dir_all(&tmp);
    }

    fn assert_consistently_trashed(store: &ProfileStore, id: &str, marker: &str) {
        assert!(store.get_profile(id).unwrap().is_none());
        assert!(store.is_in_trash(id).unwrap());
        assert!(!store.profile_dir(id).unwrap().exists());
        assert!(store.trash_dir().join(id).join(marker).exists());
    }

    /// Review finding: trash transaction AND rollback rename both fail -> the data must not stay stranded in
    /// `trash/<id>` behind a live row. Same for restore.
    #[test]
    fn test_double_fault_rolls_forward_and_stranded_data_stays_recoverable() {
        let (tmp, store) = mk_store("dfault");
        let marker = "browser/Default/Network/Cookies";
        let p = store.create_profile(&json!({"name": "DF"})).unwrap();
        let id = p["id"].as_str().unwrap().to_string();
        write_fake_browser_data(&store, &id);

        // a. Transient transaction failure + failed rollback -> rolled forward: a normal, consistent trash.
        inject(Fault::TrashTx, 1);
        inject(Fault::TrashRollbackRename, 1);
        let t = store.trash_profile(&id).unwrap();
        assert_consistently_trashed(&store, &id, marker);
        assert_eq!(store.list_trash().unwrap()[0].deleted_at, t.deleted_at);

        // b. Same for restore.
        inject(Fault::RestoreTx, 1);
        inject(Fault::RestoreRollbackRename, 1);
        assert_eq!(store.restore_trashed_profile(&id).unwrap(), p);
        assert!(store.profile_dir(&id).unwrap().join(marker).exists());
        assert!(!store.is_in_trash(&id).unwrap());

        // c. Persistent transaction failure + failed rollback -> error, data stranded in trash/<id> with the
        //    live row. Retrying the trash completes the move (instead of 409 "still occupied").
        inject(Fault::TrashTx, 1 + ROLL_FORWARD_ATTEMPTS);
        inject(Fault::TrashRollbackRename, 1);
        assert!(store.trash_profile(&id).is_err());
        assert!(store.get_profile(&id).unwrap().is_some());
        assert!(store.trash_dir().join(&id).join(marker).exists());
        clear_faults();
        store.trash_profile(&id).unwrap();
        assert_consistently_trashed(&store, &id, marker);
        assert_eq!(store.list_trash().unwrap()[0].size_bytes, dir_size_bounded(&store.trash_dir().join(&id)));

        // d. Restore: persistent failure + failed rollback -> data in profiles/<id>, entry still in the trash;
        //    retrying the restore adopts it.
        inject(Fault::RestoreTx, 1 + ROLL_FORWARD_ATTEMPTS);
        inject(Fault::RestoreRollbackRename, 1);
        assert!(store.restore_trashed_profile(&id).is_err());
        assert!(store.is_in_trash(&id).unwrap() && store.get_profile(&id).unwrap().is_none());
        assert!(store.profile_dir(&id).unwrap().join(marker).exists());
        clear_faults();
        assert_eq!(store.restore_trashed_profile(&id).unwrap(), p);
        assert!(store.profile_dir(&id).unwrap().join(marker).exists());

        // e. Stranded again, and the profile was started meanwhile (fresh profiles/<id>): the two dirs cannot be
        //    merged; retry is a clean 409, and startup reconciliation lists the stranded data as a new entry.
        inject(Fault::TrashTx, 1 + ROLL_FORWARD_ATTEMPTS);
        inject(Fault::TrashRollbackRename, 1);
        assert!(store.trash_profile(&id).is_err());
        clear_faults();
        fs::create_dir_all(store.profile_dir(&id).unwrap().join("browser/Default")).unwrap();
        fs::write(store.profile_dir(&id).unwrap().join("browser/Default/fresh"), b"new").unwrap();
        assert!(matches!(store.trash_profile(&id), Err(TrashError::Conflict(_))));
        let rep = store.reconcile_trash().unwrap();
        assert_eq!(rep.recovered_as_new.len(), 1, "{rep:?}");
        assert!(rep.orphans_left.is_empty(), "{rep:?}");
        assert!(!store.trash_dir().join(&id).exists());
        let items = store.list_trash().unwrap();
        assert_eq!(items.len(), 1);
        let new_id = items[0].id.clone();
        assert_ne!(new_id, id);
        assert_eq!(items[0].name, "DF (recovered)");
        assert_eq!(items[0].profile["id"], new_id.as_str());
        assert_eq!(items[0].profile["fingerprint"], p["fingerprint"]);
        let rec = store.restore_trashed_profile(&new_id).unwrap();
        assert_eq!(rec["id"], new_id.as_str());
        assert_eq!(store.get_profile(&new_id).unwrap().unwrap(), rec);
        assert!(store.profile_dir(&new_id).unwrap().join(marker).exists());
        // The live profile and its new data are untouched.
        assert_eq!(store.get_profile(&id).unwrap().unwrap(), p);
        assert!(store.profile_dir(&id).unwrap().join("browser/Default/fresh").exists());
        assert!(!store.profile_dir(&id).unwrap().join(marker).exists());
        clear_faults();
        let _ = fs::remove_dir_all(&tmp);
    }

    fn id_of(p: &Value) -> String {
        p["id"].as_str().unwrap().to_string()
    }

    fn sorted(mut v: Vec<String>) -> Vec<String> {
        v.sort();
        v
    }

    fn table_exists(store: &ProfileStore, name: &str) -> bool {
        store
            .connect()
            .unwrap()
            .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", params![name], |_| Ok(()))
            .optional()
            .unwrap()
            .is_some()
    }

    fn live_ids(store: &ProfileStore) -> Vec<String> {
        sorted(store.list_profiles("", "", "").unwrap().iter().map(id_of).collect())
    }

    /// `GET /api/profile-ids` contents: live + trash ids, sorted; a same-id profile created while the old one is
    /// in the bin is in BOTH lists; purged and permanently deleted ids are in neither.
    #[test]
    fn test_profile_id_snapshot_contents() {
        let (tmp, store) = mk_store("idsnap");
        // A DB that never had the trash tables: empty lists, not "no such table".
        assert!(!table_exists(&store, "trash"));
        assert_eq!(store.profile_id_snapshot().unwrap(), ProfileIdSnapshot::default());
        assert!(table_exists(&store, "trash"));

        let a = id_of(&store.create_profile(&json!({"name": "A"})).unwrap());
        let b = id_of(&store.create_profile(&json!({"name": "B"})).unwrap());
        let c = id_of(&store.create_profile(&json!({"name": "C"})).unwrap());
        let dual = id_of(&store.create_profile(&json!({"id": "Dual", "name": "Dual old"})).unwrap());
        assert_eq!(dual, "dual");
        store.trash_profile(&b).unwrap();
        store.trash_profile(&dual).unwrap();
        // Explicit-id creates do not look at the trash table: "dual" is now live AND in the bin.
        store.create_profile(&json!({"id": "dual", "name": "Dual new"})).unwrap();
        store.trash_profile(&c).unwrap();
        store.purge_trashed_profile(&c).unwrap();
        assert!(store.delete_profile(&a).unwrap());
        let d = id_of(&store.create_profile(&json!({"name": "D"})).unwrap());

        let snap = store.profile_id_snapshot().unwrap();
        assert_eq!(
            snap,
            ProfileIdSnapshot {
                active: sorted(vec![d, dual.clone()]),
                trashed: sorted(vec![b, dual]),
            }
        );
        // Quiescent: the same sets as the two separate (racy under concurrency) listings.
        let bin = sorted(store.list_trash().unwrap().into_iter().map(|e| e.id).collect());
        assert_eq!((snap.active, snap.trashed), (live_ids(&store), bin));
        let _ = fs::remove_dir_all(&tmp);
    }

    /// `list_profiles` silently skips a row whose `data_json` does not parse, so a "missing from the listing"
    /// rule would treat that live profile as deleted. The snapshot reads only the id columns.
    #[test]
    fn test_profile_id_snapshot_lists_rows_with_corrupt_json() {
        let (tmp, store) = mk_store("idsnap_bad");
        let broken = id_of(&store.create_profile(&json!({"name": "Broken"})).unwrap());
        let fine = id_of(&store.create_profile(&json!({"name": "Fine"})).unwrap());
        let binned = id_of(&store.create_profile(&json!({"name": "Binned"})).unwrap());
        store.trash_profile(&binned).unwrap();
        let con = store.connect().unwrap();
        con.execute("UPDATE profiles SET data_json = '{not json' WHERE id = ?1", params![broken]).unwrap();
        con.execute("UPDATE trash SET profile_json = 'nope' WHERE id = ?1", params![binned]).unwrap();

        assert_eq!(live_ids(&store), vec![fine.clone()], "documents the hazard: the JSON listing drops the row");
        let snap = store.profile_id_snapshot().unwrap();
        assert_eq!(snap.active, sorted(vec![broken, fine]));
        assert_eq!(snap.trashed, vec![binned]);
        let _ = fs::remove_dir_all(&tmp);
    }

    /// A NULL id (SQLite lets a TEXT PRIMARY KEY of a rowid table hold NULL) addresses nothing and is skipped. A
    /// non-text id cannot be compared with anything, so the whole call fails (the caller aborts its prune)
    /// instead of silently leaving it out.
    #[test]
    fn test_profile_id_snapshot_skips_null_ids_and_fails_closed_on_non_text_ids() {
        let (tmp, store) = mk_store("idsnap_odd");
        let live = id_of(&store.create_profile(&json!({"name": "Live"})).unwrap());
        let con = store.trash_connect().unwrap();
        con.execute("INSERT INTO trash (id, name, profile_json, deleted_at) VALUES (NULL, 'n', '{}', 'x')", [])
            .unwrap();
        let expected = ProfileIdSnapshot { active: vec![live.clone()], trashed: vec![] };
        assert_eq!(store.profile_id_snapshot().unwrap(), expected);

        con.execute(
            "INSERT INTO profiles (id, name, data_json, created_at, updated_at) VALUES (X'0102', 'blob', '{}', 'x', 'x')",
            [],
        )
        .unwrap();
        assert!(store.profile_id_snapshot().is_err(), "a non-text id must fail closed");
        con.execute("DELETE FROM profiles WHERE typeof(id) = 'blob'", []).unwrap();
        assert_eq!(store.profile_id_snapshot().unwrap(), expected);
        let _ = fs::remove_dir_all(&tmp);
    }

    /// The guarantee the UI's vault prune relies on: while trash and restore commit concurrently, every snapshot
    /// has the profile in exactly one list (never neither, never both). Two separate reads could see neither.
    #[test]
    fn test_profile_id_snapshot_is_atomic_while_trash_and_restore_commit() {
        let (tmp, store) = mk_store("idsnap_race");
        let x = id_of(&store.create_profile(&json!({"name": "X"})).unwrap());
        write_fake_browser_data(&store, &x);
        let (mut snaps, mut seen_active, mut seen_trashed) = (0usize, 0usize, 0usize);
        std::thread::scope(|s| {
            let w = s.spawn(|| {
                for _ in 0..60 {
                    store.trash_profile(&x).unwrap();
                    store.restore_trashed_profile(&x).unwrap();
                }
            });
            while !w.is_finished() {
                let snap = store.profile_id_snapshot().unwrap();
                let (a, t) = (snap.active.contains(&x), snap.trashed.contains(&x));
                assert!(a ^ t, "{x} must be in exactly one list: {snap:?}");
                snaps += 1;
                if a {
                    seen_active += 1;
                } else {
                    seen_trashed += 1;
                }
            }
            w.join().unwrap();
        });
        assert!(snaps > 0, "no snapshot was taken while the writer ran");
        eprintln!("profile_id_snapshot vs trash/restore: {snaps} snapshots ({seen_active} active, {seen_trashed} trashed)");
        assert_eq!(store.profile_id_snapshot().unwrap(), ProfileIdSnapshot { active: vec![x], trashed: vec![] });
        let _ = fs::remove_dir_all(&tmp);
    }

    /// Committed before the snapshot implies listed: an id whose create returned before the read started is
    /// always in `active` (the UI writes a vault key for an id only after its create returned).
    #[test]
    fn test_profile_id_snapshot_sees_every_committed_create() {
        let (tmp, store) = mk_store("idsnap_create");
        let committed = Mutex::new(Vec::<String>::new());
        let mut snaps = 0usize;
        std::thread::scope(|s| {
            let w = s.spawn(|| {
                for n in 0..50 {
                    let p = store
                        .create_profile(&json!({"id": format!("snap-{n}"), "name": format!("S{n}")}))
                        .unwrap();
                    committed.lock().unwrap().push(id_of(&p));
                }
            });
            while !w.is_finished() {
                let before = committed.lock().unwrap().clone();
                let snap = store.profile_id_snapshot().unwrap();
                for id in &before {
                    assert!(snap.active.contains(id), "{id} was committed before the snapshot but is missing: {snap:?}");
                }
                assert!(snap.trashed.is_empty());
                snaps += 1;
            }
            w.join().unwrap();
        });
        assert!(snaps > 0, "no snapshot was taken while the writer ran");
        let all = committed.into_inner().unwrap();
        assert_eq!(all.len(), 50);
        assert_eq!(store.profile_id_snapshot().unwrap().active, sorted(all));
        let _ = fs::remove_dir_all(&tmp);
    }
}
