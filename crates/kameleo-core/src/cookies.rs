//! Offline Chrome Cookie SQLite manager with Windows DPAPI + AES-256-GCM (`v10` + Chromium v24 host hash).

use std::fs;
use std::ops::{Deref, DerefMut};
use std::os::raw::{c_int, c_void};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Result};
use base64::Engine;
#[cfg(test)]
use rand::RngCore;
use rusqlite::config::DbConfig;
use rusqlite::{ffi, params, Connection, ErrorCode, OpenFlags};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const EPOCH_DIFF_USEC: i64 = 11_644_473_600 * 1_000_000;
/// Cap cookie expiry at 9999-12-31T23:59:59Z so `* 1000` (Firefox ms) and `* 1_000_000 + EPOCH_DIFF_USEC` (Chrome) can never overflow `i64`.
const MAX_COOKIE_EXPIRY_SECS: f64 = 253_402_300_799.0;
pub const PENDING_SESSION_COOKIES_FILE: &str = "pending_session_cookies.json";

// ---------------------------------------------------------------------------------------------
// Hardened access to profile cookie databases (core-misc#0).
//
// A profile's `Cookies` / `cookies.sqlite` file can come from an untrusted `.kprofile.zip` or a
// legacy Workspace. SQLite executes schema objects (views, triggers, CTEs inside views) stored in
// the file itself, so a crafted DB can make a plain `SELECT ... FROM cookies` spin forever.
// Every engine-side open of a profile cookie DB therefore goes through `open_hardened_cookie_db`:
//   * SQLITE_DBCONFIG_DEFENSIVE on, triggers and views disabled, `trusted_schema = OFF`;
//   * `sqlite_master` must contain only tables and indexes (no views / triggers / virtual tables)
//     and, for Chromium, a real `cookies` table;
//   * a progress handler aborts any statement once a wall-clock deadline has passed, and
//     SQLITE_LIMIT_LENGTH caps the size of any string/blob the DB can make SQLite build.
// A DB that violates the schema rules is moved aside (`<name>.untrusted`) at runtime, or dropped
// at import time, and the browser recreates a clean one on its next start.
// ---------------------------------------------------------------------------------------------

/// Suffix of a cookie DB moved aside because it failed the safety checks.
pub const UNTRUSTED_COOKIE_DB_SUFFIX: &str = ".untrusted";
/// Wall-clock budget for one offline cookie operation (normal operations take milliseconds).
const COOKIE_DB_OP_TIMEOUT: Duration = Duration::from_secs(10);
/// Budget for validating a cookie DB of an untrusted import.
const COOKIE_DB_IMPORT_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound for any string/blob (and row) SQLite may materialize while working on a cookie DB.
/// Real cookies are capped at 4 KiB (name + value) by Chromium and Firefox; 1 MiB leaves ample room for
/// encrypted values and other columns while bounding what one crafted row can make the engine allocate.
const COOKIE_DB_MAX_LENGTH: c_int = 1024 * 1024;
/// Listing caps for one offline cookie listing: rows with ANY listed column above
/// `COOKIE_LIST_MAX_FIELD_BYTES` are skipped unread (Chromium and Firefox cap name + value at 4096 bytes and an
/// attribute at 1024; a v10 encrypted value adds < 100 bytes), at most `COOKIE_LIST_MAX_ROWS` rows (Chromium
/// keeps <= 3300, Firefox <= 3000) and `COOKIE_LIST_MAX_TOTAL_BYTES` (counting
/// `COOKIE_LIST_ROW_OVERHEAD_BYTES` per row for the JSON object) are returned. These caps also bound what a
/// crafted `ALTER TABLE ... ADD COLUMN ... DEFAULT '<large literal>'` column (materialized for every old row
/// at no disk cost) can make one listing allocate: <= 8 MiB of listed text per request.
const COOKIE_LIST_MAX_FIELD_BYTES: i64 = 8 * 1024;
const COOKIE_LIST_MAX_ROWS: i64 = 20_000;
const COOKIE_LIST_MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;
const COOKIE_LIST_ROW_OVERHEAD_BYTES: usize = 128;
/// Number of SQLite VM instructions between two deadline checks.
const COOKIE_DB_PROGRESS_OPS: c_int = 1000;
const SQLITE_SIDECAR_SUFFIXES: [&str; 3] = ["-journal", "-wal", "-shm"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CookieDbKind {
    Chromium,
    Firefox,
}

/// A cookie DB connection with the hardening above applied. Field order matters: `con` is dropped
/// (and the progress handler goes away with it) before the boxed deadline it points to.
struct HardenedCookieDb {
    con: Connection,
    _deadline: Box<Instant>,
}

impl Deref for HardenedCookieDb {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.con
    }
}

impl DerefMut for HardenedCookieDb {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.con
    }
}

enum CookieDbOpen {
    Trusted(HardenedCookieDb),
    Untrusted(String),
}

unsafe extern "C" fn cookie_db_deadline_progress(arg: *mut c_void) -> c_int {
    // SAFETY: `arg` points into the `Box<Instant>` owned by the `HardenedCookieDb` whose
    // connection registered this handler; the box is dropped only after the connection is closed.
    let deadline = unsafe { &*(arg as *const Instant) };
    c_int::from(Instant::now() >= *deadline)
}

/// Errors that prove the file itself is not a usable SQLite DB (as opposed to transient errors
/// such as `SQLITE_BUSY`, which must never cause data to be moved aside).
fn is_untrusted_db_error(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(ErrorCode::DatabaseCorrupt) | Some(ErrorCode::NotADatabase)
    )
}

/// `sql` with SQL comments removed and whitespace collapsed, lowercased (first `max` chars).
fn normalized_sql_head(sql: &str, max: usize) -> String {
    let mut out = String::new();
    let b = sql.as_bytes();
    let mut i = 0;
    let mut last_space = true;
    while i < b.len() && out.len() < max {
        if b[i] == b'-' && b.get(i + 1) == Some(&b'-') {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                i += 1;
            }
            i = (i + 2).min(b.len());
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        let c = b[i] as char;
        if c.is_ascii_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(c.to_ascii_lowercase());
            last_space = false;
        }
        i += 1;
    }
    out
}

fn is_transient_db_error(err: &rusqlite::Error) -> bool {
    matches!(
        err.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy) | Some(ErrorCode::DatabaseLocked)
    )
}

/// Inspect the schema; returns `Some(reason)` when it is not an acceptable cookie DB.
///
/// Decisions use SQLite's PARSED schema (`PRAGMA table_list`, `rootpage`, `PRAGMA table_xinfo`), never only
/// the stored `sql` text, which a crafted file can disguise (`CREATE /* c */ VIRTUAL TABLE ...` written via
/// `writable_schema`): only real b-tree tables and indexes, no views / triggers / virtual tables, and no
/// generated or hidden columns (a `GENERATED ALWAYS AS (hex(zeroblob(8000000))) VIRTUAL` value column cost
/// ~100 bytes on disk but 16 MB of engine memory per row read).
fn inspect_cookie_db_schema(con: &Connection, kind: CookieDbKind) -> rusqlite::Result<Option<String>> {
    let mut tables: Vec<String> = Vec::new();
    let mut has_cookies_table = false;
    {
        let mut stmt = con.prepare("SELECT type, name, COALESCE(sql, ''), COALESCE(rootpage, 0) FROM sqlite_master")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let ty = row.get::<_, Option<String>>(0)?.unwrap_or_default().to_ascii_lowercase();
            let name = row.get::<_, Option<String>>(1)?.unwrap_or_default();
            let sql = row.get::<_, Option<String>>(2)?.unwrap_or_default();
            let rootpage = row.get::<_, Option<i64>>(3)?.unwrap_or(0);
            match ty.as_str() {
                "table" => {
                    if normalized_sql_head(&sql, 64).starts_with("create virtual") || rootpage <= 0 {
                        return Ok(Some(format!("virtual table '{name}' is not allowed")));
                    }
                    if name.eq_ignore_ascii_case("cookies") {
                        has_cookies_table = true;
                    }
                    tables.push(name);
                }
                "index" => {}
                other => return Ok(Some(format!("schema object '{name}' of type '{other}' is not allowed"))),
            }
        }
    }
    // The parsed schema is authoritative (comment tricks in the stored SQL text do not fool it).
    match con.prepare("SELECT name, type FROM pragma_table_list WHERE schema = 'main'").and_then(|mut stmt| {
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                r.get::<_, Option<String>>(1)?.unwrap_or_default().to_ascii_lowercase(),
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()
    }) {
        Ok(list) => {
            for (name, ty) in list {
                if ty != "table" {
                    return Ok(Some(format!("schema object '{name}' of type '{ty}' is not allowed")));
                }
            }
        }
        Err(e) if is_transient_db_error(&e) => return Err(e),
        Err(e) => return Ok(Some(format!("schema could not be listed: {e}"))),
    }
    for t in &tables {
        let cols = con.prepare("SELECT name, hidden FROM pragma_table_xinfo(?1)").and_then(|mut stmt| {
            let rows = stmt.query_map([t], |r| {
                Ok((r.get::<_, Option<String>>(0)?.unwrap_or_default(), r.get::<_, Option<i64>>(1)?.unwrap_or(0)))
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
        });
        match cols {
            Ok(cols) => {
                if let Some((col, hidden)) = cols.into_iter().find(|(_, h)| *h != 0) {
                    return Ok(Some(format!(
                        "generated or hidden column '{col}' (hidden={hidden}) in table '{t}' is not allowed"
                    )));
                }
            }
            Err(e) if is_transient_db_error(&e) => return Err(e),
            Err(e) => return Ok(Some(format!("columns of table '{t}' could not be listed: {e}"))),
        }
    }
    if kind == CookieDbKind::Chromium && !has_cookies_table {
        return Ok(Some("missing 'cookies' table".into()));
    }
    Ok(None)
}

fn open_hardened_cookie_db(path: &Path, kind: CookieDbKind, timeout: Duration) -> Result<CookieDbOpen> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Ok(CookieDbOpen::Untrusted("not a regular file".into()));
    }
    let con = match Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(c) => c,
        Err(e) if is_untrusted_db_error(&e) => return Ok(CookieDbOpen::Untrusted(e.to_string())),
        Err(e) => return Err(e.into()),
    };
    con.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    con.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
    con.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)?;
    con.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    let deadline = Box::new(Instant::now() + timeout);
    // SAFETY: `con.handle()` is the live connection handle; the deadline pointer stays valid for the
    // connection's whole lifetime (see `HardenedCookieDb` field order).
    unsafe {
        let db = con.handle();
        ffi::sqlite3_limit(db, ffi::SQLITE_LIMIT_LENGTH, COOKIE_DB_MAX_LENGTH);
        ffi::sqlite3_progress_handler(
            db,
            COOKIE_DB_PROGRESS_OPS,
            Some(cookie_db_deadline_progress),
            &*deadline as *const Instant as *mut c_void,
        );
    }
    let db = HardenedCookieDb { con, _deadline: deadline };
    db.busy_timeout(Duration::from_secs(3))?;
    db.execute_batch("PRAGMA trusted_schema = OFF;")?;
    match inspect_cookie_db_schema(&db, kind) {
        Ok(None) => Ok(CookieDbOpen::Trusted(db)),
        Ok(Some(reason)) => Ok(CookieDbOpen::Untrusted(reason)),
        Err(e) if is_untrusted_db_error(&e) => Ok(CookieDbOpen::Untrusted(e.to_string())),
        Err(e) => Err(e.into()),
    }
}

fn remove_sqlite_sidecars(path: &Path) {
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let mut side = path.as_os_str().to_owned();
        side.push(suffix);
        let _ = fs::remove_file(PathBuf::from(side));
    }
}

/// Move an untrusted cookie DB aside as `<name>.untrusted` (replacing an older one) and drop its
/// journal/WAL sidecars so neither the engine nor the browser ever opens it again.
fn quarantine_untrusted_cookie_db(path: &Path, reason: &str) {
    tracing::warn!(
        "Untrusted cookie database {} ({reason}); moving it aside so a clean one is recreated",
        path.display()
    );
    let mut aside = path.as_os_str().to_owned();
    aside.push(UNTRUSTED_COOKIE_DB_SUFFIX);
    let aside = PathBuf::from(aside);
    let _ = fs::remove_file(&aside);
    if fs::rename(path, &aside).is_err() {
        let _ = fs::remove_file(path);
    }
    remove_sqlite_sidecars(path);
}

/// Open a profile cookie DB for an offline operation. `Ok(None)` means the DB was untrusted and has
/// been moved aside: callers continue as if the profile had no cookie DB yet.
fn open_cookie_db_for_op(path: &Path, kind: CookieDbKind) -> Result<Option<HardenedCookieDb>> {
    match open_hardened_cookie_db(path, kind, COOKIE_DB_OP_TIMEOUT)? {
        CookieDbOpen::Trusted(db) => Ok(Some(db)),
        CookieDbOpen::Untrusted(reason) => {
            quarantine_untrusted_cookie_db(path, &reason);
            Ok(None)
        }
    }
}

/// Validate the cookie databases inside the `browser/` directory of an untrusted, not yet committed
/// import (zip or legacy Workspace). Any DB that is not a conforming SQLite cookie store (wrong
/// schema, views/triggers/virtual tables, not a DB at all, or not checkable within the time budget)
/// is deleted together with its sidecars. Returns the paths that were dropped.
pub(crate) fn sanitize_untrusted_cookie_dbs(browser_dir: &Path) -> Vec<PathBuf> {
    let candidates = [
        (browser_dir.join("Default").join("Network").join("Cookies"), CookieDbKind::Chromium),
        (browser_dir.join("Default").join("Cookies"), CookieDbKind::Chromium),
        (browser_dir.join("cookies.sqlite"), CookieDbKind::Firefox),
    ];
    let mut dropped = Vec::new();
    for (path, kind) in candidates {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            let _ = fs::remove_dir_all(&path);
            dropped.push(path);
            continue;
        }
        let verdict = open_hardened_cookie_db(&path, kind, COOKIE_DB_IMPORT_CHECK_TIMEOUT);
        let reason = match verdict {
            Ok(CookieDbOpen::Trusted(db)) => {
                drop(db);
                continue;
            }
            Ok(CookieDbOpen::Untrusted(reason)) => reason,
            Err(e) => e.to_string(),
        };
        tracing::warn!("Dropping non-conforming imported cookie database {} ({reason})", path.display());
        if fs::remove_file(&path).is_err() {
            let _ = fs::remove_dir_all(&path);
        }
        remove_sqlite_sidecars(&path);
        dropped.push(path);
    }
    dropped
}

#[cfg(windows)]
fn dpapi_unprotect(raw: &[u8]) -> Result<Vec<u8>> {
    use std::ptr;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};

    let mut blob_in = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_ptr() as *mut u8,
    };
    let mut blob_out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &mut blob_in,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            &mut blob_out,
        )
    };
    if ok == 0 {
        bail!("CryptUnprotectData failed");
    }
    let slice = unsafe { std::slice::from_raw_parts(blob_out.pbData, blob_out.cbData as usize) };
    let out = slice.to_vec();
    unsafe {
        LocalFree(blob_out.pbData as _);
    }
    Ok(out)
}

#[cfg(not(windows))]
fn dpapi_unprotect(_raw: &[u8]) -> Result<Vec<u8>> {
    bail!("DPAPI is only supported on Windows")
}

fn read_existing_os_crypt_key(user_data_dir: &Path) -> Option<Vec<u8>> {
    let ls_path = user_data_dir.join("Local State");
    let text = fs::read_to_string(ls_path).ok()?;
    let ls: Value = serde_json::from_str(&text).ok()?;
    let enc_b64 = ls.get("os_crypt")?.get("encrypted_key")?.as_str()?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(enc_b64)
        .ok()?;
    if raw.starts_with(b"DPAPI") {
        dpapi_unprotect(&raw[5..]).ok()
    } else {
        None
    }
}

fn find_cookie_db(user_data_dir: &Path) -> Option<PathBuf> {
    for rel in ["Default/Network/Cookies", "Default/Cookies"] {
        let p = user_data_dir.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn find_firefox_cookie_db(user_data_dir: &Path) -> Option<PathBuf> {
    let p = user_data_dir.join("cookies.sqlite");
    if p.is_file() {
        Some(p)
    } else {
        None
    }
}

fn firefox_table_exists(con: &Connection, table: &str) -> bool {
    con.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
        params![table],
        |_| Ok(()),
    )
    .is_ok()
}

fn firefox_user_version(con: &Connection) -> i64 {
    con.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0)
}

/// Inspect `profile.json` to determine whether this profile belongs to Firefox (Junglefox) or Chromium (Chroma),
/// so switching a profile from Chrome -> Firefox never lets a stale Chromium `Cookies` DB shadow `cookies.sqlite`.
fn profile_prefers_firefox(profile_dir: &Path) -> Option<bool> {
    let raw = fs::read_to_string(profile_dir.join("profile.json")).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let prod = val
        .pointer("/fingerprint/browser/product")
        .and_then(Value::as_str)?
        .trim()
        .to_ascii_lowercase();
    if prod.is_empty() {
        None
    } else {
        Some(prod == "firefox")
    }
}

fn decrypt_v10(key: &[u8], enc: &[u8], host_key: &str) -> Result<String> {
    if enc.is_empty() {
        return Ok(String::new());
    }
    if enc.len() > 15 && (enc.starts_with(b"v10") || enc.starts_with(b"v11")) {
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| anyhow!("AES key: {e}"))?;
        let nonce = Nonce::from_slice(&enc[3..15]);
        let mut plain = cipher
            .decrypt(nonce, &enc[15..])
            .map_err(|e| anyhow!("AES-GCM decrypt failed: {e}"))?;
        let host_hash = Sha256::digest(host_key.as_bytes());
        if plain.len() >= 32 && plain[..32] == host_hash[..] {
            plain = plain[32..].to_vec();
        }
        return Ok(String::from_utf8_lossy(&plain).into_owned());
    }
    Ok(String::from_utf8_lossy(enc).into_owned())
}

/// Test-only: offline writes store plaintext like Chroma itself does (core-misc#2), but the
/// round-trip test keeps verifying that `decrypt_v10` reads v10 rows written by older versions.
#[cfg(test)]
fn encrypt_v10(key: &[u8], plain: &str, host_key: &str, db_version: i64) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| anyhow!("AES key: {e}"))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let mut payload = Vec::new();
    if db_version >= 24 {
        payload.extend_from_slice(&Sha256::digest(host_key.as_bytes()));
    }
    payload.extend_from_slice(plain.as_bytes());

    let ct = cipher
        .encrypt(nonce, payload.as_ref())
        .map_err(|e| anyhow!("AES-GCM encrypt failed: {e}"))?;
    let mut out = Vec::with_capacity(3 + 12 + ct.len());
    out.extend_from_slice(b"v10");
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn extract_host_from_url(raw_url: &str) -> Option<String> {
    let u = raw_url.trim();
    let rest = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"))
        .or_else(|| {
            let low = u.to_ascii_lowercase();
            if low.starts_with("https://") {
                Some(&u[8..])
            } else if low.starts_with("http://") {
                Some(&u[7..])
            } else {
                None
            }
        })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority).trim();
    if host_port.is_empty() {
        return None;
    }
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        host_port.split(':').next().unwrap_or("").to_string()
    };
    let clean = host.trim();
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

fn extract_cookie_domain(c: &Value) -> Option<String> {
    if let Some(d) = c
        .get("domain")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(|ch| ch.is_control() || ch.is_whitespace()))
    {
        return Some(d.to_string());
    }
    c.get("url")
        .and_then(Value::as_str)
        .filter(|u| !u.chars().any(|ch| ch.is_control()))
        .and_then(extract_host_from_url)
        .filter(|h| !h.chars().any(|ch| ch.is_control() || ch.is_whitespace()))
}

fn normalize_cookie_path(c: &Value) -> Result<&str> {
    let raw = c.get("path").and_then(Value::as_str).unwrap_or("/");
    if raw.chars().any(|ch| ch.is_control()) {
        bail!("cookie path contains invalid control characters");
    }
    let trimmed = raw.trim();
    Ok(if trimmed.is_empty() { "/" } else { trimmed })
}

/// Cookie rows an offline listing left out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SkippedCookieRows {
    /// Rows with a column above `COOKIE_LIST_MAX_FIELD_BYTES` (never read; counted up to `COOKIE_LIST_MAX_ROWS`).
    pub oversized: usize,
    /// Rows whose columns have unusable types (NULL host/name/path, text expiry, invalid UTF-8, ...).
    pub malformed: usize,
}

/// `WHERE` condition keeping only rows whose listed columns are all at most `?1` bytes.
///
/// `octet_length()` takes the size from the record header and never loads the value (SQLite >= 3.43),
/// whereas `length()` on TEXT must load it to count characters and fails the whole statement with
/// SQLITE_TOOBIG for a single value above SQLITE_LIMIT_LENGTH. Every listed column is checked, so no
/// selected value can exceed `COOKIE_LIST_MAX_FIELD_BYTES` either.
fn small_fields_filter(cols: &[&str]) -> String {
    cols.iter()
        .map(|c| format!("COALESCE(octet_length({c}), 0) <= ?1"))
        .collect::<Vec<_>>()
        .join(" AND ")
}

/// Number of rows of `table` that `filter` (see [`small_fields_filter`]) skips, without reading them.
fn count_oversized_cookie_rows(con: &Connection, table: &str, filter: &str) -> usize {
    con.query_row(
        &format!("SELECT count(*) FROM (SELECT 1 FROM {table} WHERE NOT ({filter}) LIMIT ?2)"),
        params![COOKIE_LIST_MAX_FIELD_BYTES, COOKIE_LIST_MAX_ROWS],
        |r| r.get::<_, i64>(0),
    )
    .map(|n| usize::try_from(n).unwrap_or(0))
    .unwrap_or(0)
}

pub fn list_cookies_offline(profile_dir: &Path) -> Result<Vec<Value>> {
    Ok(list_cookies_offline_ex(profile_dir)?.0)
}

/// [`list_cookies_offline`] plus the number of DB rows it had to leave out. A row with an oversized or
/// malformed field is skipped (and counted); it never fails the listing of the other cookies.
pub fn list_cookies_offline_ex(profile_dir: &Path) -> Result<(Vec<Value>, SkippedCookieRows)> {
    let user_data_dir = profile_dir.join("browser");
    let mut out = Vec::new();
    let mut seen: std::collections::HashSet<(String, String, String)> =
        std::collections::HashSet::new();

    let prefers_ff = profile_prefers_firefox(profile_dir);
    let use_chrome_db = match prefers_ff {
        Some(true) => None,
        Some(false) | None => find_cookie_db(&user_data_dir),
    };
    let use_ff_db = match prefers_ff {
        Some(true) => find_firefox_cookie_db(&user_data_dir),
        Some(false) => None,
        None if use_chrome_db.is_none() => find_firefox_cookie_db(&user_data_dir),
        None => None,
    };

    let chrome_con = match use_chrome_db {
        Some(p) => open_cookie_db_for_op(&p, CookieDbKind::Chromium)?,
        None => None,
    };
    let ff_con = match use_ff_db {
        Some(p) if chrome_con.is_none() => open_cookie_db_for_op(&p, CookieDbKind::Firefox)?,
        _ => None,
    };

    let mut skipped = SkippedCookieRows::default();
    if let Some(con) = chrome_con {
        let key = read_existing_os_crypt_key(&user_data_dir);
        const CHROME_COLS: &[&str] = &[
            "host_key", "name", "value", "encrypted_value", "path", "expires_utc", "is_secure", "is_httponly", "samesite",
        ];
        let filter = small_fields_filter(CHROME_COLS);
        let mut stmt = con.prepare(&format!(
            "SELECT {} FROM cookies WHERE {filter} LIMIT ?2",
            CHROME_COLS.join(", ")
        ))?;
        let mut rows = stmt.query(params![COOKIE_LIST_MAX_FIELD_BYTES, COOKIE_LIST_MAX_ROWS])?;
        let mut listed_bytes = 0usize;
        while let Some(row) = rows.next()? {
            // A row whose columns have unexpected types (a NULL host, a text expiry, invalid UTF-8, ...) is
            // skipped and counted instead of failing the whole listing.
            let parsed = (|| -> rusqlite::Result<_> {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    row.get::<_, Option<Vec<u8>>>(3)?.unwrap_or_default(),
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            })();
            let Ok((host, name, val, enc_val, path, exp_utc, sec, http_only, ss)) = parsed else {
                skipped.malformed += 1;
                continue;
            };

            let mut decoded_val = val;
            if decoded_val.is_empty() && !enc_val.is_empty() {
                if let Some(ref k) = key {
                    decoded_val = decrypt_v10(k, &enc_val, &host).unwrap_or_default();
                }
            }
            let exp_sec: Option<f64> = if exp_utc > 0 {
                Some(((exp_utc - EPOCH_DIFF_USEC) as f64) / 1_000_000.0)
            } else {
                None
            };
            let ss_str = match ss {
                -1 => "unspecified",
                0 => "no_restriction",
                1 => "lax",
                2 => "strict",
                _ => "lax",
            };
            let path = if path.trim().is_empty() { "/".to_string() } else { path };
            listed_bytes += host.len() + name.len() + decoded_val.len() + path.len() + COOKIE_LIST_ROW_OVERHEAD_BYTES;
            if listed_bytes > COOKIE_LIST_MAX_TOTAL_BYTES {
                tracing::warn!("Offline cookie listing truncated at {COOKIE_LIST_MAX_TOTAL_BYTES} bytes");
                break;
            }
            seen.insert((host.to_ascii_lowercase(), name.clone(), path.clone()));
            out.push(json!({
                "domain": host,
                "name": name,
                "value": decoded_val,
                "path": path,
                "expires": exp_sec,
                "secure": sec != 0,
                "httpOnly": http_only != 0,
                "sameSite": ss_str,
            }));
        }
        drop(rows);
        drop(stmt);
        skipped.oversized = count_oversized_cookie_rows(&con, "cookies", &filter);
    } else if let Some(con) = ff_con {
        if firefox_table_exists(&con, "moz_cookies") {
            let expiry_is_ms = firefox_user_version(&con) >= 16;
            const FF_COLS: &[&str] = &["host", "name", "value", "path", "expiry", "isSecure", "isHttpOnly", "sameSite"];
            let filter = small_fields_filter(FF_COLS);
            let mut stmt = con.prepare(&format!(
                "SELECT {} FROM moz_cookies WHERE {filter} LIMIT ?2",
                FF_COLS.join(", ")
            ))?;
            let mut rows = stmt.query(params![COOKIE_LIST_MAX_FIELD_BYTES, COOKIE_LIST_MAX_ROWS])?;
            let mut listed_bytes = 0usize;
            while let Some(row) = rows.next()? {
                let parsed = (|| -> rusqlite::Result<_> {
                    Ok((
                        row.get::<_, Option<String>>(0)?.unwrap_or_default(),
                        row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        row.get::<_, Option<String>>(3)?.filter(|s| !s.is_empty()).unwrap_or_else(|| "/".into()),
                        row.get::<_, Option<i64>>(4)?.unwrap_or(0),
                        row.get::<_, Option<i64>>(5)?.unwrap_or(0),
                        row.get::<_, Option<i64>>(6)?.unwrap_or(0),
                        row.get::<_, Option<i64>>(7)?.unwrap_or(3),
                    ))
                })();
                let Ok((host, name, val, path, expiry, sec, http_only, ss)) = parsed else {
                    skipped.malformed += 1;
                    continue;
                };
                let exp_sec: Option<f64> = if expiry > 0 {
                    if expiry_is_ms {
                        Some((expiry as f64) / 1000.0)
                    } else {
                        Some(expiry as f64)
                    }
                } else {
                    None
                };
                let ss_str = match ss {
                    0 => "no_restriction",
                    1 => "lax",
                    2 => "strict",
                    _ => "unspecified",
                };
                listed_bytes += host.len() + name.len() + val.len() + path.len() + COOKIE_LIST_ROW_OVERHEAD_BYTES;
                if listed_bytes > COOKIE_LIST_MAX_TOTAL_BYTES {
                    tracing::warn!("Offline cookie listing truncated at {COOKIE_LIST_MAX_TOTAL_BYTES} bytes");
                    break;
                }
                seen.insert((host.to_ascii_lowercase(), name.clone(), path.clone()));
                out.push(json!({
                    "domain": host,
                    "name": name,
                    "value": val,
                    "path": path,
                    "expires": exp_sec,
                    "secure": sec != 0,
                    "httpOnly": http_only != 0,
                    "sameSite": ss_str,
                }));
            }
            drop(rows);
            drop(stmt);
            skipped.oversized = count_oversized_cookie_rows(&con, "moz_cookies", &filter);
        }
    }
    if skipped.oversized + skipped.malformed > 0 {
        tracing::warn!(
            oversized = skipped.oversized,
            malformed = skipped.malformed,
            "Offline cookie listing of {}: skipped cookie rows with oversized (> {COOKIE_LIST_MAX_FIELD_BYTES} bytes) or malformed fields",
            profile_dir.display()
        );
    }

    // Merge any pending staged cookies (e.g., imported into a brand-new never-started profile)
    let sidecar = profile_dir.join(PENDING_SESSION_COOKIES_FILE);
    if let Ok(raw) = fs::read_to_string(&sidecar) {
        if let Ok(staged) = serde_json::from_str::<Vec<Value>>(&raw) {
            for ck in staged {
                let dom = extract_cookie_domain(&ck).unwrap_or_default();
                let name = ck.get("name").and_then(Value::as_str).unwrap_or("").to_string();
                let path = ck
                    .get("path")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/")
                    .to_string();
                if dom.is_empty() || name.is_empty() {
                    continue;
                }
                if seen.insert((dom.to_ascii_lowercase(), name.clone(), path.clone())) {
                    let ss_str = match ck
                        .get("sameSite")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .as_str()
                    {
                        "none" | "no_restriction" => "no_restriction",
                        "lax" => "lax",
                        "strict" => "strict",
                        _ => "unspecified",
                    };
                    let exp_val = ck
                        .get("expires")
                        .and_then(Value::as_f64)
                        .filter(|e| e.is_finite() && *e > 0.0);
                    out.push(json!({
                        "domain": dom,
                        "name": name,
                        "value": ck.get("value").and_then(Value::as_str).unwrap_or(""),
                        "path": path,
                        "expires": exp_val,
                        "secure": ck.get("secure").and_then(Value::as_bool).unwrap_or(false),
                        "httpOnly": ck.get("httpOnly").and_then(Value::as_bool).unwrap_or(false),
                        "sameSite": ss_str,
                    }));
                }
            }
        }
    }
    Ok((out, skipped))
}

pub fn add_cookies_offline(profile_dir: &Path, cookies: &[Value]) -> Result<usize> {
    let user_data_dir = profile_dir.join("browser");
    let prefers_ff = profile_prefers_firefox(profile_dir);
    let chrome_db = match prefers_ff {
        Some(true) => None,
        Some(false) | None => find_cookie_db(&user_data_dir),
    };
    // An untrusted DB is moved aside by `open_cookie_db_for_op`; the batch is then staged in the
    // pending sidecar exactly like for a never-started profile.
    let chrome_con = match chrome_db {
        Some(p) => open_cookie_db_for_op(&p, CookieDbKind::Chromium)?,
        None => None,
    };
    if chrome_con.is_none() && prefers_ff != Some(false) {
        if let Some(ff_db) = find_firefox_cookie_db(&user_data_dir) {
            if let Some(ff_con) = open_cookie_db_for_op(&ff_db, CookieDbKind::Firefox)? {
                return add_cookies_offline_firefox(profile_dir, ff_con, cookies);
            }
        }
    }
    let Some(mut con) = chrome_con else {
        // Brand-new profile (never started yet): stage validated cookies into the one-shot sidecar
        // with last-write-wins deduplication within the batch so `start_profile` / `start_junglefox_profile`
        // injects the exact final state via CDP/Juggler before navigating to `startPage`!
        let mut dedup_order: Vec<(String, String, String)> = Vec::with_capacity(cookies.len());
        let mut dedup_map: std::collections::HashMap<(String, String, String), Value> =
            std::collections::HashMap::new();
        let mut touched_keys: std::collections::HashSet<(String, String, String)> =
            std::collections::HashSet::new();
        for c in cookies {
            let host = extract_cookie_domain(c).ok_or_else(|| anyhow!("cookie missing domain"))?;
            let name = c
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.chars().any(|ch| ch.is_control()))
                .ok_or_else(|| anyhow!("cookie missing name"))?;
            let path = normalize_cookie_path(c)?;
            let mut copy = c.clone();
            if let Some(m) = copy.as_object_mut() {
                if !m
                    .get("domain")
                    .and_then(Value::as_str)
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false)
                {
                    m.insert("domain".into(), json!(host));
                }
                m.insert("path".into(), json!(path));
            }
            let key_tuple = (host.to_ascii_lowercase(), name.to_string(), path.to_string());
            if !dedup_map.contains_key(&key_tuple) {
                dedup_order.push(key_tuple.clone());
            }
            dedup_map.insert(key_tuple.clone(), copy);
            touched_keys.insert(key_tuple);
        }
        let staged_new: Vec<Value> = dedup_order
            .into_iter()
            .filter_map(|k| dedup_map.remove(&k))
            .collect();
        let normalized = if prefers_ff == Some(true) {
            normalize_cookies_for_juggler(&staged_new)
        } else {
            normalize_cookies_for_cdp(&staged_new)
        };
        let count = normalized.len();
        fs::create_dir_all(profile_dir)?;
        let sidecar = profile_dir.join(PENDING_SESSION_COOKIES_FILE);
        let mut merged: Vec<Value> = fs::read_to_string(&sidecar)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|existing| {
                let k = (
                    extract_cookie_domain(existing).unwrap_or_default().to_ascii_lowercase(),
                    existing.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                    existing.get("path").and_then(Value::as_str).unwrap_or("/").to_string(),
                );
                !touched_keys.contains(&k)
            })
            .collect();
        merged.extend(normalized);
        if merged.is_empty() {
            let _ = fs::remove_file(&sidecar);
        } else {
            fs::write(&sidecar, serde_json::to_string(&merged)?)?;
        }
        return Ok(count);
    };
    let now_usec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as i64
        + EPOCH_DIFF_USEC;
    // Chromium's `cookies.creation_utc` is a UNIQUE PRIMARY KEY: ensure strictly increasing values!
    let existing_max: i64 = con
        .query_row("SELECT COALESCE(MAX(creation_utc), 0) FROM cookies", [], |r| r.get(0))
        .unwrap_or(0);
    let mut next_creation_utc = now_usec.max(existing_max + 1);

    let tx = con.transaction()?;
    let mut count = 0usize;
    let mut imported_sessions: Vec<Value> = Vec::new();
    let mut touched_keys: std::collections::HashSet<(String, String, String)> =
        std::collections::HashSet::new();
    for c in cookies {
        let host_owned = extract_cookie_domain(c).ok_or_else(|| anyhow!("cookie missing domain"))?;
        let host = host_owned.as_str();
        let name = c
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.chars().any(|ch| ch.is_control()))
            .ok_or_else(|| anyhow!("cookie missing name"))?;
        let val = c.get("value").and_then(Value::as_str).unwrap_or("");
        let path = normalize_cookie_path(c)?;
        let exp = c
            .get("expires")
            .or_else(|| c.get("expirationDate"))
            .and_then(Value::as_f64);
        // CDP/Playwright exports session cookies with `expires: -1` or `0`; never turn them into 1969!
        // Clamp huge values to MAX_COOKIE_EXPIRY_SECS so `* 1_000_000 + EPOCH_DIFF_USEC` never overflows `i64`.
        let exp_utc = match exp {
            Some(e) if e.is_finite() && e > 0.0 => {
                let clamped = e.min(MAX_COOKIE_EXPIRY_SECS);
                ((clamped * 1_000_000.0) as i64).saturating_add(EPOCH_DIFF_USEC)
            }
            _ => 0,
        };
        let sec: i64 = if c.get("secure").and_then(Value::as_bool).unwrap_or(false) {
            1
        } else {
            0
        };
        let http_only: i64 = if c.get("httpOnly").and_then(Value::as_bool).unwrap_or(false) {
            1
        } else {
            0
        };
        let ss_raw = c
            .get("sameSite")
            .and_then(Value::as_str)
            .unwrap_or("unspecified")
            .to_ascii_lowercase();
        let ss: i64 = match ss_raw.as_str() {
            "no_restriction" | "none" => 0,
            "lax" => 1,
            "strict" => 2,
            _ => -1,
        };

        // Store plaintext with an empty `encrypted_value`, exactly like Chroma writes its own rows
        // (core-misc#2): a value encrypted with this machine's DPAPI-bound key would be lost as
        // soon as the profile is copied or exported to another PC. Reading still accepts v10/v11.
        let (plain_col, enc_val) = (val.to_string(), Vec::<u8>::new());

        let creation_utc = next_creation_utc;
        next_creation_utc += 1;

        tx.execute(
            "DELETE FROM cookies WHERE host_key=?1 AND name=?2 AND path=?3",
            params![host, name, path],
        )?;
        tx.execute(
            "INSERT INTO cookies (\
                creation_utc, host_key, top_frame_site_key, name, value, encrypted_value,\
                path, expires_utc, is_secure, is_httponly, last_access_utc, has_expires,\
                is_persistent, priority, samesite, source_scheme, source_port,\
                last_update_utc, source_type, has_cross_site_ancestor\
            ) VALUES (?1, ?2, '', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 1, ?13, ?14, ?15, ?16, 0, 0)",
            params![
                creation_utc,
                host,
                name,
                plain_col,
                enc_val,
                path,
                exp_utc,
                sec,
                http_only,
                now_usec,
                if exp_utc != 0 { 1i64 } else { 0i64 },
                if exp_utc != 0 { 1i64 } else { 0i64 },
                ss,
                if sec != 0 { 2i64 } else { 1i64 },
                if sec != 0 { 443i64 } else { 80i64 },
                now_usec,
            ],
        )?;
        let key_tuple = (host.to_ascii_lowercase(), name.to_string(), path.to_string());
        touched_keys.insert(key_tuple.clone());
        // Last-write-wins within batch: remove any earlier session entry for the same key
        // so a later persistent cookie in the same batch is NEVER shadowed by an earlier session cookie!
        imported_sessions.retain(|s| {
            let sk = (
                s.get("domain").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase(),
                s.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                s.get("path").and_then(Value::as_str).unwrap_or("/").to_string(),
            );
            sk != key_tuple
        });
        if exp_utc == 0 {
            let mut norm_src = json!({
                "domain": host,
                "name": name,
                "value": val,
                "path": path,
                "secure": sec != 0,
                "httpOnly": http_only != 0,
            });
            if ss >= 0 {
                let ss_name = match ss {
                    0 => "None",
                    1 => "Lax",
                    2 => "Strict",
                    _ => "",
                };
                if !ss_name.is_empty() {
                    norm_src["sameSite"] = json!(ss_name);
                }
            }
            imported_sessions.push(norm_src);
        }
        count += 1;
    }
    tx.commit()?;

    // Track offline-imported session cookies in a one-shot sidecar file so they are injected
    // ONCE on the very next browser start and NEVER resurrected across subsequent restarts.
    let sidecar = profile_dir.join(PENDING_SESSION_COOKIES_FILE);
    let mut merged: Vec<Value> = fs::read_to_string(&sidecar)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|existing| {
            let k = (
                existing.get("domain").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase(),
                existing.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                existing.get("path").and_then(Value::as_str).unwrap_or("/").to_string(),
            );
            !touched_keys.contains(&k)
        })
        .collect();
    merged.extend(normalize_cookies_for_cdp(&imported_sessions));
    if merged.is_empty() {
        let _ = fs::remove_file(&sidecar);
    } else {
        fs::write(&sidecar, serde_json::to_string(&merged)?)?;
    }
    Ok(count)
}

/// Normalize arbitrary offline-exported, Playwright, or extension cookies into strict CDP
/// `Network.CookieParam` / `Storage.setCookies` payloads:
/// - Omits `expires` when `null`, `<= 0`, or non-finite (session cookies)
/// - Maps `sameSite` to `"Strict" | "Lax" | "None"` or omits `"unspecified"` / invalid values
/// - Strips `null` fields and browser-extension aliases like `expirationDate`
pub fn normalize_cookies_for_cdp(cookies: &[Value]) -> Vec<Value> {
    let mut out = Vec::with_capacity(cookies.len());
    for c in cookies {
        let Some(src) = c.as_object() else {
            continue;
        };
        let Some(name) = src
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.chars().any(|ch| ch.is_control()))
        else {
            continue;
        };
        let clean_domain = src
            .get("domain")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.chars().any(|ch| ch.is_control() || ch.is_whitespace()));
        let clean_url = src
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| {
                !s.is_empty()
                    && !s.chars().any(|ch| ch.is_control())
                    && extract_host_from_url(s).is_some()
            });
        if clean_domain.is_none() && clean_url.is_none() {
            continue;
        }

        let mut obj = serde_json::Map::new();
        obj.insert("name".into(), json!(name));
        obj.insert(
            "value".into(),
            json!(src.get("value").and_then(Value::as_str).unwrap_or("")),
        );
        if let Some(d) = clean_domain {
            obj.insert("domain".into(), json!(d));
        }
        if let Some(u) = clean_url {
            obj.insert("url".into(), json!(u));
        }
        if let Some(p) = src
            .get("path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.chars().any(|ch| ch.is_control()))
        {
            obj.insert("path".into(), json!(p));
        } else {
            obj.insert("path".into(), json!("/"));
        }
        if let Some(sec) = src.get("secure").and_then(Value::as_bool) {
            obj.insert("secure".into(), json!(sec));
        }
        if let Some(ho) = src.get("httpOnly").and_then(Value::as_bool) {
            obj.insert("httpOnly".into(), json!(ho));
        }
        if let Some(exp) = src
            .get("expires")
            .or_else(|| src.get("expirationDate"))
            .and_then(Value::as_f64)
        {
            if exp.is_finite() && exp > 0.0 {
                obj.insert("expires".into(), json!(exp.min(MAX_COOKIE_EXPIRY_SECS)));
            }
        }
        if let Some(ss) = src.get("sameSite").and_then(Value::as_str) {
            match ss.trim().to_ascii_lowercase().as_str() {
                "strict" => {
                    obj.insert("sameSite".into(), json!("Strict"));
                }
                "lax" => {
                    obj.insert("sameSite".into(), json!("Lax"));
                }
                "none" | "no_restriction" => {
                    obj.insert("sameSite".into(), json!("None"));
                }
                _ => {}
            }
        }
        // Optional CDP-only fields: keep them only when they have the exact type/value CDP
        // accepts, so one exotic export never makes the whole `Storage.setCookies` batch fail.
        if let Some(p) = src.get("priority").and_then(Value::as_str).and_then(normalize_cdp_priority) {
            obj.insert("priority".into(), json!(p));
        }
        if let Some(sp) = src.get("sameParty").and_then(Value::as_bool) {
            obj.insert("sameParty".into(), json!(sp));
        }
        if let Some(s) = src
            .get("sourceScheme")
            .and_then(Value::as_str)
            .and_then(normalize_cdp_source_scheme)
        {
            obj.insert("sourceScheme".into(), json!(s));
        }
        if let Some(port) = src
            .get("sourcePort")
            .and_then(Value::as_i64)
            .filter(|p| *p == -1 || (1..=65535).contains(p))
        {
            obj.insert("sourcePort".into(), json!(port));
        }
        if let Some(pk) = src
            .get("partitionKey")
            .and_then(|pk| normalize_cdp_partition_key(pk, src.get("_crHasCrossSiteAncestor")))
        {
            obj.insert("partitionKey".into(), pk);
        }
        apply_cookie_prefix_rules(&mut obj, name);
        out.push(Value::Object(obj));
    }
    out
}

fn normalize_cdp_priority(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "low" => Some("Low"),
        "medium" => Some("Medium"),
        "high" => Some("High"),
        _ => None,
    }
}

fn normalize_cdp_source_scheme(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "unset" => Some("Unset"),
        "nonsecure" => Some("NonSecure"),
        "secure" => Some("Secure"),
        _ => None,
    }
}

/// Normalize a top-level site (`https://example.com`, possibly with path/port/trailing slash) to the
/// `scheme://host` form CDP's `CookiePartitionKey.topLevelSite` expects. `None` if it is unusable.
fn normalize_partition_top_level_site(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 2048 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let low = s.to_ascii_lowercase();
    let scheme = if low.starts_with("https://") {
        "https"
    } else if low.starts_with("http://") {
        "http"
    } else {
        return None;
    };
    let host = extract_host_from_url(s)?.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.starts_with('.') || host.contains("..") {
        return None;
    }
    Some(format!("{scheme}://{host}"))
}

/// CDP (Chrome >= 125) only accepts `partitionKey` as `{topLevelSite, hasCrossSiteAncestor}`.
/// Puppeteer/Playwright exports (and older CDP) use a bare top-level-site string; convert it, and
/// drop anything that cannot be converted instead of failing the whole injection batch.
fn normalize_cdp_partition_key(pk: &Value, cr_has_cross_site_ancestor: Option<&Value>) -> Option<Value> {
    let (site, ancestor) = match pk {
        Value::String(s) => (s.as_str(), cr_has_cross_site_ancestor.and_then(Value::as_bool)),
        Value::Object(m) => (
            m.get("topLevelSite").and_then(Value::as_str)?,
            m.get("hasCrossSiteAncestor")
                .and_then(Value::as_bool)
                .or_else(|| cr_has_cross_site_ancestor.and_then(Value::as_bool)),
        ),
        _ => return None,
    };
    let top_level_site = normalize_partition_top_level_site(site)?;
    Some(json!({
        "topLevelSite": top_level_site,
        "hasCrossSiteAncestor": ancestor.unwrap_or(false),
    }))
}

/// Enforce the cookie-name prefix rules Chrome checks on `Storage.setCookies`, which would
/// otherwise reject the whole batch: `__Secure-` requires `secure`, `__Host-` additionally
/// requires a host-only cookie (no `domain`, so it is addressed by `url`) with path `/`.
fn apply_cookie_prefix_rules(obj: &mut serde_json::Map<String, Value>, name: &str) {
    let low = name.to_ascii_lowercase();
    if low.starts_with("__secure-") {
        obj.insert("secure".into(), json!(true));
    } else if low.starts_with("__host-") {
        let host = obj
            .get("domain")
            .and_then(Value::as_str)
            .map(|d| d.trim_start_matches('.').to_string())
            .filter(|d| !d.is_empty())
            .or_else(|| obj.get("url").and_then(Value::as_str).and_then(extract_host_from_url));
        if let Some(h) = host {
            obj.remove("domain");
            obj.insert("url".into(), json!(format!("https://{h}/")));
        }
        obj.insert("secure".into(), json!(true));
        obj.insert("path".into(), json!("/"));
    }
}

/// Atomically consume pending offline-imported session cookies (one-shot) so `BrowserRuntimeManager`
/// injects them ONCE on the next browser start and NEVER resurrects them on subsequent restarts.
pub fn take_pending_session_cookies_offline(profile_dir: &Path) -> Result<Vec<Value>> {
    let sidecar = profile_dir.join(PENDING_SESSION_COOKIES_FILE);
    if !sidecar.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(&sidecar).unwrap_or_default();
    let _ = fs::remove_file(&sidecar);
    let parsed: Vec<Value> = serde_json::from_str(&raw).unwrap_or_default();
    Ok(normalize_cookies_for_cdp(&parsed))
}

/// Restore pending offline-imported session cookies if Chrome failed to launch before CDP injection.
pub fn restore_pending_session_cookies_offline(profile_dir: &Path, cookies: &[Value]) -> Result<()> {
    if cookies.is_empty() {
        return Ok(());
    }
    let sidecar = profile_dir.join(PENDING_SESSION_COOKIES_FILE);
    fs::write(&sidecar, serde_json::to_string(cookies)?)?;
    Ok(())
}

fn add_cookies_offline_firefox(
    profile_dir: &Path,
    mut con: HardenedCookieDb,
    cookies: &[Value],
) -> Result<usize> {
    if !firefox_table_exists(&con, "moz_cookies") {
        con.execute_batch(
            "CREATE TABLE IF NOT EXISTS moz_cookies (
                id INTEGER PRIMARY KEY,
                originAttributes TEXT NOT NULL DEFAULT '',
                name TEXT,
                value TEXT,
                host TEXT,
                path TEXT,
                expiry INTEGER,
                lastAccessed INTEGER,
                creationTime INTEGER,
                isSecure INTEGER,
                isHttpOnly INTEGER,
                inBrowserElement INTEGER DEFAULT 0,
                sameSite INTEGER DEFAULT 3,
                schemeMap INTEGER DEFAULT 0,
                isPartitionedAttributeSet INTEGER DEFAULT 0,
                updateTime INTEGER,
                CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes)
            );
            PRAGMA user_version = 17;",
        )?;
    }

    let expiry_is_ms = firefox_user_version(&con) >= 16;
    let now_usec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as i64;
    let mut next_creation = now_usec;

    let tx = con.transaction()?;
    let mut count = 0usize;
    let mut imported_sessions: Vec<Value> = Vec::new();
    let mut touched_keys: std::collections::HashSet<(String, String, String)> =
        std::collections::HashSet::new();

    for c in cookies {
        let host_owned = extract_cookie_domain(c).ok_or_else(|| anyhow!("cookie missing domain"))?;
        let host = host_owned.as_str();
        let name = c
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.chars().any(|ch| ch.is_control()))
            .ok_or_else(|| anyhow!("cookie missing name"))?;
        let val = c.get("value").and_then(Value::as_str).unwrap_or("");
        let path = normalize_cookie_path(c)?;
        let exp = c
            .get("expires")
            .or_else(|| c.get("expirationDate"))
            .and_then(Value::as_f64);
        let expiry_sec: i64 = match exp {
            Some(e) if e.is_finite() && e > 0.0 => e.min(MAX_COOKIE_EXPIRY_SECS).floor() as i64,
            _ => 0,
        };
        // Gecko schema v16+ (Firefox 129+/Junglefox 158) stores `moz_cookies.expiry` in milliseconds;
        // older schemas (< 16) store Unix seconds.
        let db_expiry: i64 = if expiry_sec > 0 && expiry_is_ms {
            expiry_sec.saturating_mul(1000)
        } else {
            expiry_sec
        };
        let sec: i64 = if c.get("secure").and_then(Value::as_bool).unwrap_or(false) {
            1
        } else {
            0
        };
        let http_only: i64 = if c.get("httpOnly").and_then(Value::as_bool).unwrap_or(false) {
            1
        } else {
            0
        };
        let ss_raw = c
            .get("sameSite")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase();
        let ss: i64 = match ss_raw.as_str() {
            "none" | "no_restriction" => 0,
            "lax" => 1,
            "strict" => 2,
            _ => 3, // Ci.nsICookie.SAMESITE_UNSET
        };
        let creation_time = next_creation;
        next_creation += 1;

        tx.execute(
            "DELETE FROM moz_cookies WHERE host=?1 AND name=?2 AND path=?3 AND originAttributes=''",
            params![host, name, path],
        )?;
        tx.execute(
            "INSERT INTO moz_cookies (\
                originAttributes, name, value, host, path, expiry,\
                lastAccessed, creationTime, isSecure, isHttpOnly, sameSite\
            ) VALUES ('', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                name,
                val,
                host,
                path,
                db_expiry,
                now_usec,
                creation_time,
                sec,
                http_only,
                ss,
            ],
        )?;
        let key_tuple = (host.to_ascii_lowercase(), name.to_string(), path.to_string());
        touched_keys.insert(key_tuple.clone());
        imported_sessions.retain(|s| {
            let sk = (
                s.get("domain").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase(),
                s.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                s.get("path").and_then(Value::as_str).unwrap_or("/").to_string(),
            );
            sk != key_tuple
        });
        if expiry_sec == 0 {
            let mut norm_src = json!({
                "domain": host,
                "name": name,
                "value": val,
                "path": path,
                "secure": sec != 0,
                "httpOnly": http_only != 0,
            });
            match ss {
                0 => {
                    norm_src["sameSite"] = json!("None");
                }
                1 => {
                    norm_src["sameSite"] = json!("Lax");
                }
                2 => {
                    norm_src["sameSite"] = json!("Strict");
                }
                _ => {} // Omit unset sameSite cleanly so Juggler receives SAMESITE_UNSET
            }
            imported_sessions.push(norm_src);
        }
        count += 1;
    }
    tx.commit()?;

    let sidecar = profile_dir.join(PENDING_SESSION_COOKIES_FILE);
    let mut merged: Vec<Value> = fs::read_to_string(&sidecar)
        .ok()
        .and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|existing| {
            let k = (
                existing.get("domain").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase(),
                existing.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
                existing.get("path").and_then(Value::as_str).unwrap_or("/").to_string(),
            );
            !touched_keys.contains(&k)
        })
        .collect();
    merged.extend(normalize_cookies_for_juggler(&imported_sessions));
    if merged.is_empty() {
        let _ = fs::remove_file(&sidecar);
    } else {
        fs::write(&sidecar, serde_json::to_string(&merged)?)?;
    }
    Ok(count)
}

/// Strict cookie serializer for Junglefox (Firefox Juggler) `Browser.setCookies`
/// matching `browserTypes.CookieOptions` in `omni.ja/chrome/juggler/content/protocol/Protocol.js`
/// (which rejects unknown Chromium-only fields like `priority`/`sameParty`/`sourceScheme`).
pub fn normalize_cookies_for_juggler(cookies: &[Value]) -> Vec<Value> {
    let mut out = Vec::with_capacity(cookies.len());
    for c in normalize_cookies_for_cdp(cookies) {
        let Some(src) = c.as_object() else {
            continue;
        };
        let mut obj = serde_json::Map::new();
        for key in [
            "name", "value", "url", "domain", "path", "secure", "httpOnly", "sameSite", "expires",
        ] {
            if let Some(v) = src.get(key) {
                if !v.is_null() {
                    obj.insert(key.into(), v.clone());
                }
            }
        }
        out.push(Value::Object(obj));
    }
    out
}

/// Remove offline non-persistent session rows (`is_persistent = 0` / `expires_utc = 0` for Chrome,
/// `expiry IS NULL OR expiry = 0` for Firefox) so stale session cookies NEVER resurrect across restarts.
pub fn purge_session_cookies_offline(profile_dir: &Path) -> Result<usize> {
    let user_data_dir = profile_dir.join("browser");
    let mut total = 0usize;
    if let Some(db_path) = find_cookie_db(&user_data_dir) {
        if let Some(con) = open_cookie_db_for_op(&db_path, CookieDbKind::Chromium)? {
            total += con.execute("DELETE FROM cookies WHERE is_persistent = 0 OR expires_utc = 0", [])?;
        }
    }
    if let Some(ff_db) = find_firefox_cookie_db(&user_data_dir) {
        if let Some(con) = open_cookie_db_for_op(&ff_db, CookieDbKind::Firefox)? {
            if firefox_table_exists(&con, "moz_cookies") {
                total += con.execute("DELETE FROM moz_cookies WHERE expiry IS NULL OR expiry = 0", [])?;
            }
        }
    }
    // Also strip non-persistent session cookies from the pending sidecar (while keeping any staged persistent cookies)
    let sidecar = profile_dir.join(PENDING_SESSION_COOKIES_FILE);
    if let Ok(raw) = fs::read_to_string(&sidecar) {
        if let Ok(staged) = serde_json::from_str::<Vec<Value>>(&raw) {
            let persistent: Vec<Value> = staged
                .into_iter()
                .filter(|c| {
                    c.get("expires")
                        .and_then(Value::as_f64)
                        .map(|e| e.is_finite() && e > 0.0)
                        .unwrap_or(false)
                })
                .collect();
            if persistent.is_empty() {
                let _ = fs::remove_file(&sidecar);
            } else {
                let _ = fs::write(&sidecar, serde_json::to_string(&persistent).unwrap_or_default());
            }
        }
    }
    Ok(total)
}

pub fn delete_cookies_offline(profile_dir: &Path) -> Result<()> {
    let _ = fs::remove_file(profile_dir.join(PENDING_SESSION_COOKIES_FILE));
    let user_data_dir = profile_dir.join("browser");
    if let Some(db_path) = find_cookie_db(&user_data_dir) {
        if let Some(con) = open_cookie_db_for_op(&db_path, CookieDbKind::Chromium)? {
            con.execute("DELETE FROM cookies", [])?;
        }
    }
    if let Some(ff_db) = find_firefox_cookie_db(&user_data_dir) {
        if let Some(con) = open_cookie_db_for_op(&ff_db, CookieDbKind::Firefox)? {
            if firefox_table_exists(&con, "moz_cookies") {
                con.execute("DELETE FROM moz_cookies", [])?;
            }
        }
    }
    Ok(())
}

/// Repair round of core-misc#0: generated columns, disguised virtual tables and oversized rows.
#[cfg(test)]
mod schema_bypass_tests {
    use super::*;

    const CHROME_COLS: &str = "creation_utc INTEGER PRIMARY KEY, host_key TEXT, top_frame_site_key TEXT, name TEXT, \
        {VALUE}, encrypted_value BLOB, path TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, \
        last_access_utc INTEGER, has_expires INTEGER, is_persistent INTEGER, priority INTEGER, samesite INTEGER, \
        source_scheme INTEGER, source_port INTEGER, last_update_utc INTEGER, source_type INTEGER, has_cross_site_ancestor INTEGER";

    fn profile(tag: &str) -> PathBuf {
        let tmp = std::env::temp_dir().join(format!("km_ck_rep_{tag}_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(tmp.join("browser").join("Default").join("Network")).unwrap();
        tmp
    }

    fn db_of(p: &Path) -> PathBuf {
        p.join("browser").join("Default").join("Network").join("Cookies")
    }

    fn insert_rows(con: &Connection, n: i64, value_sql: &str) {
        for i in 0..n {
            con.execute(
                &format!(
                    "INSERT INTO cookies (creation_utc, host_key, top_frame_site_key, name, {value_sql} encrypted_value, path, \
                     expires_utc, is_secure, is_httponly, last_access_utc, has_expires, is_persistent, priority, samesite, \
                     source_scheme, source_port, last_update_utc, source_type, has_cross_site_ancestor) \
                     VALUES (?1, '.ex.com', '', 'n' || ?1, {}X'', '/', 0, 0, 0, 0, 0, 0, 1, 1, 1, 443, 0, 0, 0)",
                    if value_sql.is_empty() { "" } else { "'v', " }
                ),
                params![i],
            )
            .unwrap();
        }
    }

    #[test]
    fn generated_value_column_is_untrusted_and_never_materialized() {
        for gen in [
            "value TEXT GENERATED ALWAYS AS (hex(zeroblob(8000000))) VIRTUAL",
            "value TEXT GENERATED ALWAYS AS (hex(zeroblob(8000000))) STORED",
        ] {
            let tmp = profile("gen");
            let db = db_of(&tmp);
            {
                let con = Connection::open(&db).unwrap();
                let stored = gen.ends_with("STORED");
                con.execute_batch(&format!("CREATE TABLE cookies ({});", CHROME_COLS.replace("{VALUE}", gen)))
                    .unwrap();
                if !stored {
                    insert_rows(&con, 40, "");
                }
            }
            let t0 = Instant::now();
            let listed = list_cookies_offline(&tmp).unwrap();
            assert!(listed.is_empty(), "{gen}: rows of a generated-column DB must never be read");
            assert!(t0.elapsed() < Duration::from_secs(3));
            assert!(!db.exists(), "{gen}: untrusted DB is moved aside");
            // Import validation drops it as well.
            let tmp2 = profile("gen-imp");
            {
                let con = Connection::open(db_of(&tmp2)).unwrap();
                con.execute_batch(&format!("CREATE TABLE cookies ({});", CHROME_COLS.replace("{VALUE}", gen)))
                    .unwrap();
            }
            let dropped = sanitize_untrusted_cookie_dbs(&tmp2.join("browser"));
            assert_eq!(dropped.len(), 1, "{gen}: {dropped:?}");
            let _ = fs::remove_dir_all(&tmp);
            let _ = fs::remove_dir_all(&tmp2);
        }
    }

    #[test]
    fn comment_disguised_virtual_table_is_untrusted() {
        let tmp = profile("fts");
        let db = db_of(&tmp);
        {
            let con = Connection::open(&db).unwrap();
            con.execute_batch(
                "CREATE VIRTUAL TABLE cookies USING fts5(host_key, name, value, encrypted_value, path, expires_utc, is_secure, is_httponly, samesite);
                 INSERT INTO cookies VALUES ('.ex.com', 'n', 'v', '', '/', 0, 0, 0, 1);
                 PRAGMA writable_schema = ON;
                 UPDATE sqlite_master SET sql = 'CREATE /* c */ VIRTUAL TABLE cookies USING fts5(host_key, name, value, encrypted_value, path, expires_utc, is_secure, is_httponly, samesite)' WHERE name = 'cookies';
                 PRAGMA writable_schema = OFF;",
            )
            .unwrap();
        }
        assert!(list_cookies_offline(&tmp).unwrap().is_empty(), "rows of a virtual table must never be listed");
        assert!(!db.exists());
        let tmp2 = profile("fts-imp");
        fs::copy(aside_of(&db), db_of(&tmp2)).unwrap();
        assert_eq!(sanitize_untrusted_cookie_dbs(&tmp2.join("browser")).len(), 1);
        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&tmp2);
    }

    fn aside_of(path: &Path) -> PathBuf {
        let mut s = path.as_os_str().to_owned();
        s.push(UNTRUSTED_COOKIE_DB_SUFFIX);
        PathBuf::from(s)
    }

    #[test]
    fn normalized_sql_head_strips_comments() {
        assert_eq!(normalized_sql_head("CREATE /* c */ VIRTUAL   TABLE x", 64), "create virtual table x");
        assert_eq!(normalized_sql_head("--x\nCREATE\tTABLE y(a)", 64), "create table y(a)");
        assert!(normalized_sql_head("CREATE/**/VIRTUAL TABLE z USING fts5(a)", 64).starts_with("create virtual"));
    }

    #[test]
    fn regular_cookie_db_is_accepted_and_oversized_rows_are_skipped() {
        let tmp = profile("ok");
        let db = db_of(&tmp);
        {
            let con = Connection::open(&db).unwrap();
            con.execute_batch(&format!("CREATE TABLE cookies ({});", CHROME_COLS.replace("{VALUE}", "value TEXT")))
                .unwrap();
            con.execute_batch("CREATE TABLE meta (key LONGVARCHAR NOT NULL UNIQUE PRIMARY KEY, value LONGVARCHAR);")
                .unwrap();
            insert_rows(&con, 3, "value,");
            // One row with a 100 KB value (stored on disk) is skipped by the listing, not loaded.
            con.execute(
                "UPDATE cookies SET value = hex(zeroblob(50000)) WHERE creation_utc = 2",
                [],
            )
            .unwrap();
        }
        let listed = list_cookies_offline(&tmp).unwrap();
        assert_eq!(listed.len(), 2, "{listed:?}");
        assert!(db.exists(), "a conforming DB is never moved aside");
        let _ = fs::remove_dir_all(&tmp);
    }

    /// Round 2: one TEXT field above SQLITE_LIMIT_LENGTH (1 MiB) in ANY listed column used to fail the whole
    /// listing with "string or blob too big"; such rows (and rows with unusable types) are skipped and counted.
    #[test]
    fn field_above_the_sqlite_length_limit_skips_only_its_row() {
        let tmp = profile("toobig");
        let db = db_of(&tmp);
        {
            let con = Connection::open(&db).unwrap();
            con.execute_batch(&format!("CREATE TABLE cookies ({});", CHROME_COLS.replace("{VALUE}", "value TEXT")))
                .unwrap();
            insert_rows(&con, 6, "value,");
            // 1.2 MB TEXT value / path / expiry (> COOKIE_DB_MAX_LENGTH), 1.2 MB BLOB, a NULL host, a text flag.
            for sql in [
                "UPDATE cookies SET value = hex(zeroblob(600000)) WHERE creation_utc = 1",
                "UPDATE cookies SET path = hex(zeroblob(600000)) WHERE creation_utc = 2",
                "UPDATE cookies SET expires_utc = 'x' || hex(zeroblob(600000)) WHERE creation_utc = 3",
                "UPDATE cookies SET encrypted_value = zeroblob(1200000) WHERE creation_utc = 4",
                "UPDATE cookies SET host_key = NULL WHERE creation_utc = 5",
            ] {
                con.execute(sql, []).unwrap();
            }
            con.execute("INSERT INTO cookies (creation_utc, host_key, name, value, encrypted_value, path, expires_utc, \
                         is_secure, is_httponly, samesite) VALUES (7, '.ex.com', 'flag', 'v', X'', '/', 0, 'yes', 0, 1)", [])
                .unwrap();
        }
        let t0 = Instant::now();
        let (listed, skipped) = list_cookies_offline_ex(&tmp).unwrap();
        assert!(t0.elapsed() < Duration::from_secs(5));
        let names: Vec<&str> = listed.iter().filter_map(|c| c["name"].as_str()).collect();
        assert_eq!(names, vec!["n0"], "{listed:?}");
        assert_eq!(skipped, SkippedCookieRows { oversized: 4, malformed: 2 });
        assert!(db.exists(), "a DB with one bad row is neither quarantined nor dropped");
        // The other offline operations keep working on it.
        assert_eq!(add_cookies_offline(&tmp, &[json!({"domain": ".ok.com", "name": "added", "value": "1"})]).unwrap(), 1);
        assert!(list_cookies_offline(&tmp).unwrap().iter().any(|c| c["name"] == "added"));
        let _ = fs::remove_dir_all(&tmp);

        // Firefox: same rule for moz_cookies.
        let ff = std::env::temp_dir().join(format!("km_ck_rep_fftoobig_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(ff.join("browser")).unwrap();
        {
            let con = Connection::open(ff.join("browser").join("cookies.sqlite")).unwrap();
            con.execute_batch(
                "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', name TEXT,
                   value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, creationTime INTEGER,
                   isSecure INTEGER, isHttpOnly INTEGER, sameSite INTEGER DEFAULT 0);
                 INSERT INTO moz_cookies (name, value, host, path, expiry, isSecure, isHttpOnly) VALUES ('ok', 'v', '.ex.com', '/', 0, 0, 0);
                 INSERT INTO moz_cookies (name, value, host, path, expiry, isSecure, isHttpOnly) VALUES ('big', hex(zeroblob(600000)), '.ex.com', '/', 0, 0, 0);
                 INSERT INTO moz_cookies (name, value, host, path, expiry, isSecure, isHttpOnly) VALUES ('bigname' || hex(zeroblob(600000)), 'v', '.ex.com', '/', 0, 0, 0);",
            )
            .unwrap();
        }
        let (listed, skipped) = list_cookies_offline_ex(&ff).unwrap();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0]["name"], "ok");
        assert_eq!(skipped, SkippedCookieRows { oversized: 2, malformed: 0 });
        let _ = fs::remove_dir_all(&ff);
    }

    /// Round 2: `ALTER TABLE ... ADD COLUMN value ... DEFAULT '<literal>'` materializes the literal for every
    /// old row at no disk cost. Above the per-field cap every such row is skipped unread; below it the listing
    /// stops at the total cap, so one request can never build more than ~8 MiB of cookie text.
    #[test]
    fn alter_table_default_literal_amplification_is_bounded() {
        for (literal_len, expect_listed) in [(COOKIE_LIST_MAX_FIELD_BYTES as usize + 1, false), (7_000, true)] {
            let tmp = profile("alterdefault");
            let db = db_of(&tmp);
            {
                let con = Connection::open(&db).unwrap();
                let cols_without_value = CHROME_COLS.replace("{VALUE}, ", "");
                con.execute_batch(&format!("CREATE TABLE cookies ({cols_without_value});")).unwrap();
                con.execute_batch("BEGIN;").unwrap();
                insert_rows(&con, 20_000, "");
                con.execute_batch("COMMIT;").unwrap();
                con.execute_batch(&format!(
                    "ALTER TABLE cookies ADD COLUMN value TEXT NOT NULL DEFAULT '{}';",
                    "x".repeat(literal_len)
                ))
                .unwrap();
            }
            let file_len = fs::metadata(&db).unwrap().len();
            assert!(file_len < 4 * 1024 * 1024, "the amplification costs almost no disk ({file_len} bytes)");
            let t0 = Instant::now();
            let (listed, skipped) = list_cookies_offline_ex(&tmp).unwrap();
            let took = t0.elapsed();
            assert!(took < Duration::from_secs(10), "{took:?}");
            let text: usize = listed
                .iter()
                .map(|c| ["domain", "name", "value", "path"].iter().map(|k| c[*k].as_str().map_or(0, str::len)).sum::<usize>())
                .sum();
            assert!(text <= COOKIE_LIST_MAX_TOTAL_BYTES, "{text} bytes listed");
            if expect_listed {
                assert!(!listed.is_empty() && listed.len() < 20_000, "truncated by the total cap: {}", listed.len());
                assert_eq!(skipped.oversized, 0);
            } else {
                assert!(listed.is_empty(), "rows whose default exceeds the field cap are never read");
                assert_eq!(skipped.oversized, 20_000);
            }
            assert!(db.exists());
            let _ = fs::remove_dir_all(&tmp);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_v24_cookie_aes_gcm_roundtrip() {
        let key = [0x42u8; 32];
        let enc = encrypt_v10(&key, "v10_encrypted_ok", "127.0.0.1", 24).unwrap();
        assert!(enc.starts_with(b"v10"));
        let dec = decrypt_v10(&key, &enc, "127.0.0.1").unwrap();
        assert_eq!(dec, "v10_encrypted_ok");
    }

    #[test]
    fn test_offline_batch_multi_cookie_insert_unique_primary_key() {
        let tmp = std::env::temp_dir().join(format!("km_ck_batch_{}", uuid::Uuid::new_v4()));
        let net_dir = tmp.join("browser").join("Default").join("Network");
        fs::create_dir_all(&net_dir).unwrap();
        let db_path = net_dir.join("Cookies");
        let con = Connection::open(&db_path).unwrap();
        con.execute_batch(
            "CREATE TABLE meta (key TEXT UNIQUE PRIMARY KEY, value TEXT);
             INSERT INTO meta VALUES ('version', '24');
             CREATE TABLE cookies (
                 creation_utc INTEGER NOT NULL UNIQUE PRIMARY KEY,
                 host_key TEXT NOT NULL,
                 top_frame_site_key TEXT NOT NULL,
                 name TEXT NOT NULL,
                 value TEXT NOT NULL,
                 encrypted_value BLOB NOT NULL,
                 path TEXT NOT NULL,
                 expires_utc INTEGER NOT NULL,
                 is_secure INTEGER NOT NULL,
                 is_httponly INTEGER NOT NULL,
                 last_access_utc INTEGER NOT NULL,
                 has_expires INTEGER NOT NULL,
                 is_persistent INTEGER NOT NULL,
                 priority INTEGER NOT NULL,
                 samesite INTEGER NOT NULL,
                 source_scheme INTEGER NOT NULL,
                 source_port INTEGER NOT NULL,
                 last_update_utc INTEGER NOT NULL,
                 source_type INTEGER NOT NULL,
                 has_cross_site_ancestor INTEGER NOT NULL
             );",
        )
        .unwrap();
        drop(con);

        let batch = vec![
            json!({"domain": ".example.com", "name": "c1", "value": "v1", "path": "/", "expires": 1900000000}),
            json!({"domain": ".example.com", "name": "c2", "value": "v2", "path": "/", "expires": -1}),
            json!({"domain": ".example.com", "name": "c3", "value": "v3", "path": "/", "expires": 0}),
            json!({"domain": ".example.com", "name": "c4", "value": "v4", "path": "/", "expires": 1900000000}),
            json!({"domain": ".example.com", "name": "c5", "value": "v5", "path": "/", "expires": 1900000000}),
        ];
        let added = add_cookies_offline(&tmp, &batch).unwrap();
        assert_eq!(added, 5);
        let listed = list_cookies_offline(&tmp).unwrap();
        assert_eq!(listed.len(), 5);
        // Session cookies imported with expires=-1 or 0 must stay session cookies (expires == null), NEVER 1969!
        let c2 = listed.iter().find(|c| c["name"] == "c2").unwrap();
        let c3 = listed.iter().find(|c| c["name"] == "c3").unwrap();
        assert!(c2["expires"].is_null(), "expires=-1 must stay session cookie: {c2}");
        assert!(c3["expires"].is_null(), "expires=0 must stay session cookie: {c3}");

        // Offline-exported cookies must normalize cleanly for CDP Storage.setCookies
        let cdp_ready = normalize_cookies_for_cdp(&listed);
        assert_eq!(cdp_ready.len(), 5);
        for ck in &cdp_ready {
            if let Some(ss) = ck.get("sameSite") {
                assert!(matches!(ss.as_str(), Some("Strict" | "Lax" | "None")));
            }
            if let Some(exp) = ck.get("expires") {
                assert!(exp.as_f64().unwrap_or(0.0) > 0.0);
            }
        }
        let c2_cdp = cdp_ready.iter().find(|c| c["name"] == "c2").unwrap();
        assert!(c2_cdp.get("expires").is_none());
        assert!(c2_cdp.get("sameSite").is_none());

        // One-shot pending session cookie queue: consumed ONCE, empty on second read!
        let pending1 = take_pending_session_cookies_offline(&tmp).unwrap();
        assert_eq!(pending1.len(), 2);
        assert!(pending1.iter().any(|c| c["name"] == "c2"));
        assert!(pending1.iter().any(|c| c["name"] == "c3"));
        let pending2 = take_pending_session_cookies_offline(&tmp).unwrap();
        assert!(pending2.is_empty());

        // Restore works on launch failure and is again consumed once
        restore_pending_session_cookies_offline(&tmp, &pending1).unwrap();
        assert_eq!(take_pending_session_cookies_offline(&tmp).unwrap().len(), 2);
        assert!(take_pending_session_cookies_offline(&tmp).unwrap().is_empty());

        // Purging session cookies removes only non-persistent rows, keeping persistent cookies intact
        let purged = purge_session_cookies_offline(&tmp).unwrap();
        assert_eq!(purged, 2);
        let remaining = list_cookies_offline(&tmp).unwrap();
        assert_eq!(remaining.len(), 3);
        assert!(remaining.iter().all(|c| !c["expires"].is_null()));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_brand_new_profile_offline_cookie_staging_and_url_only_domain() {
        let tmp = std::env::temp_dir().join(format!("km_ck_fresh_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        // No `browser/Default/Network/Cookies` DB exists yet!
        let batch = vec![
            json!({"domain": ".shop.example.com", "name": "persist_id", "value": "p123", "path": "/", "expires": 1950000000, "secure": true}),
            json!({"url": "https://app.example.org/dashboard", "name": "url_sess", "value": "s456", "httpOnly": true, "sameSite": "Lax"}),
        ];
        let added = add_cookies_offline(&tmp, &batch).unwrap();
        assert_eq!(added, 2);

        // Immediately visible via offline GET /cookies
        let listed = list_cookies_offline(&tmp).unwrap();
        assert_eq!(listed.len(), 2);
        let p_ck = listed.iter().find(|c| c["name"] == "persist_id").unwrap();
        assert_eq!(p_ck["domain"], ".shop.example.com");
        assert!(p_ck["expires"].as_f64().unwrap_or(0.0) > 1900000000.0);
        let u_ck = listed.iter().find(|c| c["name"] == "url_sess").unwrap();
        assert_eq!(u_ck["domain"], "app.example.org");
        assert!(u_ck["expires"].is_null());
        assert_eq!(u_ck["sameSite"], "lax");

        // Re-importing updated value replaces cleanly without duplicating
        let added2 = add_cookies_offline(
            &tmp,
            &[json!({"domain": ".shop.example.com", "name": "persist_id", "value": "p999", "path": "/", "expires": 1960000000})],
        )
        .unwrap();
        assert_eq!(added2, 1);
        let listed2 = list_cookies_offline(&tmp).unwrap();
        assert_eq!(listed2.len(), 2);
        assert_eq!(listed2.iter().find(|c| c["name"] == "persist_id").unwrap()["value"], "p999");

        // Consumed atomically on first browser launch
        let pending = take_pending_session_cookies_offline(&tmp).unwrap();
        assert_eq!(pending.len(), 2);
        assert!(list_cookies_offline(&tmp).unwrap().is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_firefox_moz_cookies_offline_and_juggler_normalization() {
        let tmp = std::env::temp_dir().join(format!("km_ck_ff_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(tmp.join("browser")).unwrap();
        // Create an empty Firefox cookies.sqlite to signal Firefox profile directory
        let ff_db = tmp.join("browser").join("cookies.sqlite");
        let con = Connection::open(&ff_db).unwrap();
        con.execute_batch(
            "CREATE TABLE moz_cookies (
                id INTEGER PRIMARY KEY,
                originAttributes TEXT NOT NULL DEFAULT '',
                name TEXT,
                value TEXT,
                host TEXT,
                path TEXT,
                expiry INTEGER,
                lastAccessed INTEGER,
                creationTime INTEGER,
                isSecure INTEGER,
                isHttpOnly INTEGER,
                sameSite INTEGER DEFAULT 0
            );",
        )
        .unwrap();
        drop(con);

        let batch = vec![
            json!({"domain": ".mozilla.org", "name": "persist_ff", "value": "p1", "path": "/", "expires": 1950000000, "secure": true, "httpOnly": true, "sameSite": "Lax", "priority": "High", "sameParty": true, "sourceScheme": "Secure"}),
            json!({"domain": "example.com", "name": "sess_ff", "value": "s1", "path": "/", "expires": -1, "sameSite": "Strict"}),
        ];
        assert_eq!(add_cookies_offline(&tmp, &batch).unwrap(), 2);
        let listed = list_cookies_offline(&tmp).unwrap();
        assert_eq!(listed.len(), 2);
        let p = listed.iter().find(|c| c["name"] == "persist_ff").unwrap();
        assert_eq!(p["domain"], ".mozilla.org");
        assert_eq!(p["sameSite"], "lax");
        assert_eq!(p["secure"], true);
        let s = listed.iter().find(|c| c["name"] == "sess_ff").unwrap();
        assert!(s["expires"].is_null());
        assert_eq!(s["sameSite"], "strict");

        // Juggler schema strips Chromium-only fields and formats sameSite strictly
        let jug = normalize_cookies_for_juggler(&batch);
        assert_eq!(jug.len(), 2);
        for c in &jug {
            assert!(c.get("priority").is_none());
            assert!(c.get("sameParty").is_none());
            assert!(c.get("sourceScheme").is_none());
        }
        assert_eq!(jug[0]["sameSite"], "Lax");
        assert!(jug[1].get("expires").is_none());

        // Purge session cookies leaves only persistent cookie
        assert_eq!(purge_session_cookies_offline(&tmp).unwrap(), 1);
        let after_purge = list_cookies_offline(&tmp).unwrap();
        assert_eq!(after_purge.len(), 1);
        assert_eq!(after_purge[0]["name"], "persist_ff");

        // Delete all clears moz_cookies cleanly
        delete_cookies_offline(&tmp).unwrap();
        assert!(list_cookies_offline(&tmp).unwrap().is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_b1_firefox_v17_ms_expiry_overflow_clamp_unset_samesite_and_browser_switch() {
        let tmp = std::env::temp_dir().join(format!("km_ck_ff17_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(tmp.join("browser/Default/Network")).unwrap();

        // Plant a stale Chromium Cookies DB AND a Firefox profile.json + empty cookies.sqlite:
        // switching Chrome -> Firefox MUST ignore the stale Chromium DB!
        fs::write(
            tmp.join("profile.json"),
            serde_json::to_string(&json!({"fingerprint": {"browser": {"product": "firefox"}}})).unwrap(),
        )
        .unwrap();
        let chrome_db = tmp.join("browser/Default/Network/Cookies");
        let ccon = Connection::open(&chrome_db).unwrap();
        ccon.execute_batch(
            "CREATE TABLE cookies (creation_utc INTEGER PRIMARY KEY, host_key TEXT, top_frame_site_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, path TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, last_access_utc INTEGER, has_expires INTEGER, is_persistent INTEGER, priority INTEGER, samesite INTEGER, source_scheme INTEGER, source_port INTEGER, last_update_utc INTEGER, source_type INTEGER, has_cross_site_ancestor INTEGER);
             INSERT INTO cookies VALUES (1, '.stale.com', '', 'stale_chrome', 'bad', X'', '/', 14000000000000000, 0, 0, 1, 1, 1, 1, 1, 1, 80, 1, 0, 0);",
        )
        .unwrap();
        drop(ccon);

        // Create empty Firefox cookies.sqlite (no moz_cookies table yet -> must auto-create with PRAGMA user_version = 17)
        let ff_db = tmp.join("browser/cookies.sqlite");
        drop(Connection::open(&ff_db).unwrap());

        let batch = vec![
            json!({"domain": ".mozilla.org", "name": "v17_ms", "value": "ok", "path": "/", "expires": 1950000000}),
            json!({"domain": ".mozilla.org", "name": "huge_exp", "value": "clamped", "path": "/", "expires": 1e30}),
            json!({"domain": ".mozilla.org", "name": "sess_unset", "value": "s", "path": "/", "expires": -1}),
        ];
        assert_eq!(add_cookies_offline(&tmp, &batch).unwrap(), 3);

        // Verify PRAGMA user_version == 17 and raw DB expiry is stored in milliseconds!
        let fcon = Connection::open(&ff_db).unwrap();
        assert_eq!(firefox_user_version(&fcon), 17);
        let raw_ms: i64 = fcon
            .query_row("SELECT expiry FROM moz_cookies WHERE name='v17_ms'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(raw_ms, 1_950_000_000_000i64, "v17 moz_cookies.expiry must be stored in ms");
        let raw_huge: i64 = fcon
            .query_row("SELECT expiry FROM moz_cookies WHERE name='huge_exp'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(raw_huge, (MAX_COOKIE_EXPIRY_SECS as i64) * 1000);
        let raw_ss: i64 = fcon
            .query_row("SELECT sameSite FROM moz_cookies WHERE name='v17_ms'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(raw_ss, 3, "unset sameSite must store SAMESITE_UNSET=3");
        drop(fcon);

        // Reading back via list_cookies_offline returns Unix seconds (NOT ms!) and ignores stale_chrome!
        let listed = list_cookies_offline(&tmp).unwrap();
        assert_eq!(listed.len(), 3);
        assert!(listed.iter().all(|c| c["name"] != "stale_chrome"), "stale Chromium DB must not shadow Firefox");
        let v17 = listed.iter().find(|c| c["name"] == "v17_ms").unwrap();
        assert!((v17["expires"].as_f64().unwrap() - 1_950_000_000.0).abs() < 1.0);
        assert_eq!(v17["sameSite"], "unspecified");

        // Pending session cookie should NOT force sameSite="None" when unset
        let pending = take_pending_session_cookies_offline(&tmp).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0]["name"], "sess_unset");
        assert!(pending[0].get("sameSite").is_none());

        // Staged/live CDP & Juggler normalizers MUST also clamp huge `expires` (e.g. 1e30) to MAX_COOKIE_EXPIRY_SECS
        let norm_huge = normalize_cookies_for_juggler(&[json!({
            "domain": ".example.com",
            "name": "staged_huge",
            "value": "v",
            "expires": 1e30
        })]);
        assert_eq!(norm_huge.len(), 1);
        assert_eq!(norm_huge[0]["expires"].as_f64(), Some(MAX_COOKIE_EXPIRY_SECS));

        // Round 2: empty path normalizes to "/" in SQLite, control chars in domain/name/path are rejected
        assert_eq!(
            add_cookies_offline(&tmp, &[json!({"domain": ".mozilla.org", "name": "empty_p", "value": "1", "path": ""})]).unwrap(),
            1
        );
        let listed2 = list_cookies_offline(&tmp).unwrap();
        let ep = listed2.iter().find(|c| c["name"] == "empty_p").unwrap();
        assert_eq!(ep["path"], "/");
        assert!(add_cookies_offline(&tmp, &[json!({"domain": "a.com\r\nb", "name": "x", "value": "1"})]).is_err());
        assert!(add_cookies_offline(&tmp, &[json!({"domain": "a.com", "name": "x\nb", "value": "1"})]).is_err());
        assert!(add_cookies_offline(&tmp, &[json!({"domain": "a.com", "name": "x", "value": "1", "path": "/\r\n"})]).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    const CHROME_COOKIES_SCHEMA: &str = "CREATE TABLE meta (key TEXT UNIQUE PRIMARY KEY, value TEXT);
         INSERT INTO meta VALUES ('version', '24');
         CREATE TABLE cookies (
             creation_utc INTEGER NOT NULL UNIQUE PRIMARY KEY,
             host_key TEXT NOT NULL,
             top_frame_site_key TEXT NOT NULL,
             name TEXT NOT NULL,
             value TEXT NOT NULL,
             encrypted_value BLOB NOT NULL,
             path TEXT NOT NULL,
             expires_utc INTEGER NOT NULL,
             is_secure INTEGER NOT NULL,
             is_httponly INTEGER NOT NULL,
             last_access_utc INTEGER NOT NULL,
             has_expires INTEGER NOT NULL,
             is_persistent INTEGER NOT NULL,
             priority INTEGER NOT NULL,
             samesite INTEGER NOT NULL,
             source_scheme INTEGER NOT NULL,
             source_port INTEGER NOT NULL,
             last_update_utc INTEGER NOT NULL,
             source_type INTEGER NOT NULL,
             has_cross_site_ancestor INTEGER NOT NULL
         );
         CREATE UNIQUE INDEX cookies_unique_index ON cookies(host_key, top_frame_site_key, has_cross_site_ancestor, name, path, source_scheme, source_port);";

    /// The audit's PoC: `cookies` is a VIEW over an (effectively) unbounded recursive CTE, plus an
    /// INSTEAD OF DELETE trigger that re-scans it.
    const MALICIOUS_VIEW_SCHEMA: &str = "CREATE TABLE meta (key TEXT UNIQUE PRIMARY KEY, value TEXT);
         INSERT INTO meta VALUES ('version', '24');
         CREATE VIEW cookies AS WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 9000000000000000000)
             SELECT 'h' AS host_key, 'n' AS name, 'v' AS value, X'' AS encrypted_value, '/' AS path,
                    0 AS expires_utc, 0 AS is_secure, 0 AS is_httponly, 0 AS samesite, 0 AS is_persistent,
                    0 AS creation_utc FROM r WHERE x < 0;
         CREATE TRIGGER spin INSTEAD OF DELETE ON cookies BEGIN SELECT count(*) FROM cookies; END;";

    fn temp_profile(tag: &str) -> PathBuf {
        let tmp = std::env::temp_dir().join(format!("km_ck_{tag}_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(tmp.join("browser").join("Default").join("Network")).unwrap();
        tmp
    }

    fn chrome_db_path(profile: &Path) -> PathBuf {
        profile.join("browser").join("Default").join("Network").join("Cookies")
    }

    fn write_db(path: &Path, schema: &str) {
        let con = Connection::open(path).unwrap();
        con.execute_batch(schema).unwrap();
    }

    fn aside(path: &Path) -> PathBuf {
        let mut s = path.as_os_str().to_owned();
        s.push(UNTRUSTED_COOKIE_DB_SUFFIX);
        PathBuf::from(s)
    }

    #[test]
    fn test_malicious_view_cookie_db_never_spins_and_is_moved_aside() {
        for op in ["list", "purge", "delete", "add"] {
            let tmp = temp_profile("view");
            let db = chrome_db_path(&tmp);
            write_db(&db, MALICIOUS_VIEW_SCHEMA);
            let t0 = Instant::now();
            match op {
                "list" => assert!(list_cookies_offline(&tmp).unwrap().is_empty()),
                "purge" => assert_eq!(purge_session_cookies_offline(&tmp).unwrap(), 0),
                "delete" => delete_cookies_offline(&tmp).unwrap(),
                _ => {
                    // The batch is staged for CDP injection instead of being written into the bad DB.
                    let added = add_cookies_offline(
                        &tmp,
                        &[json!({"domain": ".victim.example", "name": "sid", "value": "S", "expires": 1950000000})],
                    )
                    .unwrap();
                    assert_eq!(added, 1);
                    assert!(tmp.join(PENDING_SESSION_COOKIES_FILE).is_file());
                }
            }
            assert!(t0.elapsed() < Duration::from_secs(3), "{op} must not spin on a malicious DB ({:?})", t0.elapsed());
            assert!(!db.exists(), "{op}: untrusted DB must be moved away from the live path");
            assert!(aside(&db).is_file(), "{op}: untrusted DB must be kept aside as .untrusted");
            let _ = fs::remove_dir_all(&tmp);
        }
    }

    #[test]
    fn test_trigger_or_virtual_table_or_missing_table_is_untrusted() {
        let cases = [
            format!("{CHROME_COOKIES_SCHEMA} CREATE TRIGGER t AFTER DELETE ON cookies BEGIN SELECT 1; END;"),
            "CREATE TABLE meta (key TEXT, value TEXT); CREATE VIRTUAL TABLE cookies USING fts5(host_key, name);".to_string(),
            "CREATE TABLE meta (key TEXT, value TEXT);".to_string(),
        ];
        for schema in cases {
            let tmp = temp_profile("trig");
            let db = chrome_db_path(&tmp);
            write_db(&db, &schema);
            assert!(list_cookies_offline(&tmp).unwrap().is_empty());
            assert!(!db.exists() && aside(&db).is_file(), "schema must be rejected: {schema}");
            let _ = fs::remove_dir_all(&tmp);
        }
        // A file that is not a SQLite DB at all is untrusted too.
        let tmp = temp_profile("garbage");
        let db = chrome_db_path(&tmp);
        fs::write(&db, vec![0x41u8; 8192]).unwrap();
        assert!(list_cookies_offline(&tmp).unwrap().is_empty());
        assert!(!db.exists() && aside(&db).is_file());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_progress_handler_interrupts_runaway_statement() {
        let tmp = temp_profile("prog");
        let db = chrome_db_path(&tmp);
        write_db(&db, CHROME_COOKIES_SCHEMA);
        let CookieDbOpen::Trusted(con) =
            open_hardened_cookie_db(&db, CookieDbKind::Chromium, Duration::from_millis(300)).unwrap()
        else {
            panic!("valid Chromium cookie DB must be trusted");
        };
        let t0 = Instant::now();
        let res: rusqlite::Result<i64> = con.query_row(
            "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r) SELECT count(*) FROM r",
            [],
            |r| r.get(0),
        );
        assert!(res.is_err(), "runaway statement must be interrupted");
        assert_eq!(res.unwrap_err().sqlite_error_code(), Some(ErrorCode::OperationInterrupted));
        assert!(t0.elapsed() < Duration::from_secs(5));
        // Huge strings are capped by SQLITE_LIMIT_LENGTH.
        let big: rusqlite::Result<i64> =
            con.query_row("SELECT length(zeroblob(200000000))", [], |r| r.get(0));
        assert!(big.is_err());
        drop(con);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_sanitize_untrusted_cookie_dbs_drops_bad_keeps_good() {
        let tmp = temp_profile("imp");
        let browser = tmp.join("browser");
        write_db(&chrome_db_path(&tmp), MALICIOUS_VIEW_SCHEMA);
        fs::write(browser.join("Default").join("Cookies"), b"not a database at all, just bytes......").unwrap();
        fs::write(browser.join("Default").join("Cookies-journal"), b"junk").unwrap();
        write_db(
            &browser.join("cookies.sqlite"),
            "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER);",
        );
        let dropped = sanitize_untrusted_cookie_dbs(&browser);
        assert_eq!(dropped.len(), 2, "{dropped:?}");
        assert!(!chrome_db_path(&tmp).exists());
        assert!(!aside(&chrome_db_path(&tmp)).exists(), "import-time validation drops instead of keeping aside");
        assert!(!browser.join("Default").join("Cookies").exists());
        assert!(!browser.join("Default").join("Cookies-journal").exists());
        assert!(browser.join("cookies.sqlite").is_file(), "conforming Firefox DB must be kept");

        // A conforming Chromium DB is kept and stays usable.
        write_db(&chrome_db_path(&tmp), CHROME_COOKIES_SCHEMA);
        assert!(sanitize_untrusted_cookie_dbs(&browser).is_empty());
        assert!(chrome_db_path(&tmp).is_file());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(windows)]
    fn dpapi_protect(raw: &[u8]) -> Vec<u8> {
        use std::ptr;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB};
        let blob_in = CRYPT_INTEGER_BLOB { cbData: raw.len() as u32, pbData: raw.as_ptr() as *mut u8 };
        let mut blob_out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: ptr::null_mut() };
        let ok = unsafe {
            CryptProtectData(&blob_in, ptr::null(), ptr::null(), ptr::null(), ptr::null(), 0, &mut blob_out)
        };
        assert_ne!(ok, 0, "CryptProtectData failed");
        let out = unsafe { std::slice::from_raw_parts(blob_out.pbData, blob_out.cbData as usize) }.to_vec();
        unsafe {
            LocalFree(blob_out.pbData as _);
        }
        out
    }

    #[cfg(windows)]
    #[test]
    fn test_offline_add_stores_plaintext_like_chroma_and_still_reads_v10() {
        let tmp = temp_profile("plain");
        let db = chrome_db_path(&tmp);
        write_db(&db, CHROME_COOKIES_SCHEMA);
        // A real, machine-bound os_crypt key is present (profile has been started before).
        let key = [0x5Au8; 32];
        let mut wrapped = b"DPAPI".to_vec();
        wrapped.extend_from_slice(&dpapi_protect(&key));
        let b64 = base64::engine::general_purpose::STANDARD.encode(&wrapped);
        fs::write(
            tmp.join("browser").join("Local State"),
            serde_json::to_vec(&json!({"os_crypt": {"encrypted_key": b64}})).unwrap(),
        )
        .unwrap();
        assert_eq!(read_existing_os_crypt_key(&tmp.join("browser")).as_deref(), Some(&key[..]));

        add_cookies_offline(
            &tmp,
            &[json!({"domain": ".portable.example", "name": "auth", "value": "LOGIN_TOKEN", "expires": 1950000000})],
        )
        .unwrap();
        let con = Connection::open(&db).unwrap();
        let (val, enc): (String, Vec<u8>) = con
            .query_row("SELECT value, encrypted_value FROM cookies WHERE name='auth'", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(val, "LOGIN_TOKEN", "offline writes must be plaintext so the profile stays portable");
        assert!(enc.is_empty());

        // Rows written encrypted (v10, by older engine versions) are still readable.
        let enc_old = encrypt_v10(&key, "OLD_V10", ".old.example", 24).unwrap();
        con.execute(
            "INSERT INTO cookies VALUES (1, '.old.example', '', 'legacy', '', ?1, '/', 14000000000000000, 0, 0, 1, 1, 1, 1, 1, 1, 80, 1, 0, 0)",
            params![enc_old],
        )
        .unwrap();
        drop(con);
        let listed = list_cookies_offline(&tmp).unwrap();
        assert_eq!(listed.iter().find(|c| c["name"] == "auth").unwrap()["value"], "LOGIN_TOKEN");
        assert_eq!(listed.iter().find(|c| c["name"] == "legacy").unwrap()["value"], "OLD_V10");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_partition_key_and_typed_cdp_fields_never_break_the_batch() {
        let out = normalize_cookies_for_cdp(&[
            json!({"domain": ".good.example", "name": "sid", "value": "1", "expires": 1950000000}),
            json!({"domain": ".chips.example", "name": "part", "value": "P", "secure": true, "sameSite": "None", "partitionKey": "https://Top.Example/some/path"}),
            json!({"domain": ".chips.example", "name": "pw", "value": "P", "partitionKey": "https://top.example", "_crHasCrossSiteAncestor": true}),
            json!({"domain": ".chips.example", "name": "obj", "value": "P", "partitionKey": {"topLevelSite": "https://top.example:8443/"}}),
            json!({"domain": ".chips.example", "name": "badpk", "value": "P", "partitionKey": "javascript:alert(1)"}),
            json!({"domain": ".chips.example", "name": "numpk", "value": "P", "partitionKey": 42, "priority": 5, "sourcePort": 70000, "sourceScheme": "bogus", "sameParty": "yes"}),
            json!({"domain": ".typed.example", "name": "typed", "value": "T", "priority": "high", "sourcePort": 443, "sourceScheme": "secure", "sameParty": false}),
        ]);
        assert_eq!(out.len(), 7, "no cookie may be dropped because of an optional field");
        let by = |n: &str| out.iter().find(|c| c["name"] == n).unwrap().clone();
        assert!(by("sid").get("partitionKey").is_none());
        assert_eq!(by("part")["partitionKey"], json!({"topLevelSite": "https://top.example", "hasCrossSiteAncestor": false}));
        assert_eq!(by("pw")["partitionKey"], json!({"topLevelSite": "https://top.example", "hasCrossSiteAncestor": true}));
        assert_eq!(by("obj")["partitionKey"], json!({"topLevelSite": "https://top.example", "hasCrossSiteAncestor": false}));
        assert!(by("badpk").get("partitionKey").is_none());
        let numpk = by("numpk");
        for k in ["partitionKey", "priority", "sourcePort", "sourceScheme", "sameParty"] {
            assert!(numpk.get(k).is_none(), "invalid {k} must be dropped: {numpk}");
        }
        let typed = by("typed");
        assert_eq!(typed["priority"], "High");
        assert_eq!(typed["sourcePort"], 443);
        assert_eq!(typed["sourceScheme"], "Secure");
        assert_eq!(typed["sameParty"], false);

        // Juggler never receives the Chromium-only partitionKey.
        let jug = normalize_cookies_for_juggler(&[json!({"domain": "a.example", "name": "x", "value": "1", "partitionKey": "https://a.example"})]);
        assert!(jug[0].get("partitionKey").is_none());
    }

    #[test]
    fn test_cookie_prefix_rules_are_enforced_for_cdp() {
        let out = normalize_cookies_for_cdp(&[
            json!({"domain": "app.example", "name": "__Host-sid", "value": "H", "path": "/account"}),
            json!({"domain": ".app.example", "name": "__Secure-x", "value": "S"}),
            json!({"url": "https://app.example/x", "name": "__Host-u", "value": "U"}),
        ]);
        let host = &out[0];
        assert!(host.get("domain").is_none(), "__Host- cookies must be host-only: {host}");
        assert_eq!(host["url"], "https://app.example/");
        assert_eq!(host["path"], "/");
        assert_eq!(host["secure"], true);
        assert_eq!(out[1]["secure"], true);
        assert_eq!(out[1]["domain"], ".app.example");
        assert_eq!(out[2]["url"], "https://app.example/");
        assert!(out[2].get("domain").is_none());
    }

    #[test]
    fn test_pending_sidecar_with_string_partition_key_is_normalized_on_take() {
        let tmp = std::env::temp_dir().join(format!("km_ck_pk_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        // Sidecar written by an older engine (raw passthrough of a Playwright export).
        fs::write(
            tmp.join(PENDING_SESSION_COOKIES_FILE),
            serde_json::to_string(&json!([
                {"domain": ".good.example", "name": "sess", "value": "S1"},
                {"domain": ".chips.example", "name": "part", "value": "P", "secure": true, "partitionKey": "https://top.example"}
            ]))
            .unwrap(),
        )
        .unwrap();
        let pending = take_pending_session_cookies_offline(&tmp).unwrap();
        assert_eq!(pending.len(), 2);
        let part = pending.iter().find(|c| c["name"] == "part").unwrap();
        assert_eq!(part["partitionKey"]["topLevelSite"], "https://top.example");
        assert_eq!(part["partitionKey"]["hasCrossSiteAncestor"], false);
        let _ = fs::remove_dir_all(&tmp);
    }
}
