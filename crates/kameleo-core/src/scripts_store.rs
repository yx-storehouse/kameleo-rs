//! SQLite persistence for Built-in Local Script Runner (`/api/scripts/*`, v2.4.0).
//!
//! Child module of [`super`] (`store.rs`), sharing `ProfileStore::connect()` (`busy_timeout = 15s`,
//! WAL mode, `synchronous = NORMAL`). Enforces strict UUID v4 IDs (rejecting reserved static route
//! segments), exact language allowlist (`"python"` | `"node"`), 512 KiB code cap, 500-row cap, and
//! atomic `BEGIN IMMEDIATE` writes.

use std::fmt;

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use uuid::{Uuid, Variant, Version};

use super::{now_iso, ProfileStore};

/// Maximum number of stored scripts in SQLite (`501st` fails with `scripts_limit_reached`).
pub const SCRIPTS_MAX_COUNT: usize = 500;
/// Maximum character length of a script `name` (after trimming).
pub const SCRIPT_MAX_NAME_CHARS: usize = 120;
/// Maximum character length of a script `description`.
pub const SCRIPT_MAX_DESCRIPTION_CHARS: usize = 1000;
/// Maximum UTF-8 byte length of a script `code` body (512 KiB).
pub const SCRIPT_MAX_CODE_BYTES: usize = 524_288;
/// Minimum per-target execution timeout in seconds.
pub const SCRIPT_MIN_TIMEOUT_SECS: u32 = 1;
/// Maximum per-target execution timeout in seconds (1 hour).
pub const SCRIPT_MAX_TIMEOUT_SECS: u32 = 3600;
/// Default per-target execution timeout in seconds (5 minutes).
pub const SCRIPT_DEFAULT_TIMEOUT_SECS: u32 = 300;
/// Minimum target concurrency per run.
pub const SCRIPT_MIN_CONCURRENCY: u32 = 1;
/// Maximum target concurrency per run.
pub const SCRIPT_MAX_CONCURRENCY: u32 = 16;
/// Default target concurrency per run.
pub const SCRIPT_DEFAULT_CONCURRENCY: u32 = 1;
/// HTTP request body limit for `/api/scripts/*` routes (1 MiB).
pub const SCRIPT_ROUTE_MAX_BODY_BYTES: usize = 1_048_576;

/// Static path segments under `/api/scripts/<segment>` that can never be used as a script ID.
pub const RESERVED_SCRIPT_IDS: &[&str] = &["runtimes", "templates", "runs"];

const SCRIPTS_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS scripts (\
    id           TEXT PRIMARY KEY,\
    name         TEXT NOT NULL,\
    language     TEXT NOT NULL CHECK (language IN ('python', 'node')),\
    description  TEXT NOT NULL DEFAULT '',\
    code         TEXT NOT NULL,\
    timeout_secs INTEGER NOT NULL DEFAULT 300 CHECK (timeout_secs BETWEEN 1 AND 3600),\
    concurrency  INTEGER NOT NULL DEFAULT 1 CHECK (concurrency BETWEEN 1 AND 16),\
    created_at   TEXT NOT NULL,\
    updated_at   TEXT NOT NULL\
);";

/// Stored script record returned by `/api/scripts` endpoints (`camelCase` JSON).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptDoc {
    pub id: String,
    pub name: String,
    pub language: String,
    pub description: String,
    pub code: String,
    pub timeout_secs: u32,
    pub concurrency: u32,
    pub created_at: String,
    pub updated_at: String,
}

impl fmt::Debug for ScriptDoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptDoc")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("language", &self.language)
            .field("description_chars", &self.description.chars().count())
            .field("code_bytes", &self.code.len())
            .field("timeout_secs", &self.timeout_secs)
            .field("concurrency", &self.concurrency)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Input payload for [`ProfileStore::create_script`].
#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptCreate {
    pub name: String,
    pub language: String,
    #[serde(default)]
    pub description: String,
    pub code: String,
    pub timeout_secs: Option<u32>,
    pub concurrency: Option<u32>,
}

impl fmt::Debug for ScriptCreate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptCreate")
            .field("name", &self.name)
            .field("language", &self.language)
            .field("description_chars", &self.description.chars().count())
            .field("code_bytes", &self.code.len())
            .field("timeout_secs", &self.timeout_secs)
            .field("concurrency", &self.concurrency)
            .finish()
    }
}

/// Partial or full patch payload for [`ProfileStore::update_script`].
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptUpdate {
    pub name: Option<String>,
    pub language: Option<String>,
    pub description: Option<String>,
    pub code: Option<String>,
    pub timeout_secs: Option<u32>,
    pub concurrency: Option<u32>,
}

impl fmt::Debug for ScriptUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScriptUpdate")
            .field("name", &self.name)
            .field("language", &self.language)
            .field(
                "description_chars",
                &self.description.as_ref().map(|d| d.chars().count()),
            )
            .field("code_bytes", &self.code.as_ref().map(String::len))
            .field("timeout_secs", &self.timeout_secs)
            .field("concurrency", &self.concurrency)
            .finish()
    }
}

/// Error returned by [`ProfileStore`] script CRUD operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptStoreError {
    InvalidId(String),
    Invalid(String),
    CodeTooLarge { limit: usize },
    LimitReached { limit: usize },
    Io(String),
}

impl fmt::Display for ScriptStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScriptStoreError::InvalidId(msg) | ScriptStoreError::Invalid(msg) => f.write_str(msg),
            ScriptStoreError::CodeTooLarge { limit } => {
                write!(f, "Script code exceeds {} KiB limit", limit / 1024)
            }
            ScriptStoreError::LimitReached { limit } => {
                write!(f, "Stored script limit reached (maximum {limit} scripts)")
            }
            ScriptStoreError::Io(detail) => write!(f, "Script store error: {detail}"),
        }
    }
}

impl std::error::Error for ScriptStoreError {}

/// Returns `true` when `raw` (case-insensitively) matches a reserved `/api/scripts/*` route segment.
pub fn is_reserved_script_id(raw: &str) -> bool {
    let trimmed = raw.trim();
    RESERVED_SCRIPT_IDS
        .iter()
        .any(|r| r.eq_ignore_ascii_case(trimmed))
}

/// Returns `true` when `raw` is a canonical lowercase hyphenated RFC-4122 UUID v4
/// and is not a reserved route segment.
pub fn is_valid_script_id(raw: &str) -> bool {
    if raw.len() != 36 || is_reserved_script_id(raw) {
        return false;
    }
    let Ok(parsed) = Uuid::parse_str(raw) else {
        return false;
    };
    parsed.get_version() == Some(Version::Random)
        && parsed.get_variant() == Variant::RFC4122
        && parsed.hyphenated().to_string() == raw
}

fn validate_script_id(raw: &str) -> Result<(), ScriptStoreError> {
    if is_reserved_script_id(raw) {
        return Err(ScriptStoreError::InvalidId(
            "Invalid script ID: reserved route segment".into(),
        ));
    }
    if !is_valid_script_id(raw) {
        return Err(ScriptStoreError::InvalidId(
            "Invalid script ID: must be a canonical lowercase UUID v4".into(),
        ));
    }
    Ok(())
}

fn validate_name(raw: &str) -> Result<String, ScriptStoreError> {
    let trimmed = raw.trim();
    let count = trimmed.chars().count();
    if count == 0 || count > SCRIPT_MAX_NAME_CHARS {
        return Err(ScriptStoreError::Invalid(format!(
            "Script name must be 1..={SCRIPT_MAX_NAME_CHARS} characters"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ScriptStoreError::Invalid(
            "Script name must not contain control characters".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_language(raw: &str) -> Result<String, ScriptStoreError> {
    match raw {
        "python" | "node" => Ok(raw.to_string()),
        _ => Err(ScriptStoreError::Invalid(
            "Script language must be exactly 'python' or 'node'".into(),
        )),
    }
}

fn validate_description(raw: &str) -> Result<String, ScriptStoreError> {
    if raw.chars().count() > SCRIPT_MAX_DESCRIPTION_CHARS {
        return Err(ScriptStoreError::Invalid(format!(
            "Script description must be at most {SCRIPT_MAX_DESCRIPTION_CHARS} characters"
        )));
    }
    if raw.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(ScriptStoreError::Invalid(
            "Script description must not contain control characters except newline and tab".into(),
        ));
    }
    Ok(raw.to_string())
}

fn validate_code(raw: &str) -> Result<String, ScriptStoreError> {
    if raw.len() > SCRIPT_MAX_CODE_BYTES {
        return Err(ScriptStoreError::CodeTooLarge {
            limit: SCRIPT_MAX_CODE_BYTES,
        });
    }
    if raw.as_bytes().contains(&0) {
        return Err(ScriptStoreError::Invalid(
            "Script code must not contain NUL bytes".into(),
        ));
    }
    Ok(raw.to_string())
}

fn validate_timeout_secs(v: u32) -> Result<u32, ScriptStoreError> {
    if !(SCRIPT_MIN_TIMEOUT_SECS..=SCRIPT_MAX_TIMEOUT_SECS).contains(&v) {
        return Err(ScriptStoreError::Invalid(format!(
            "timeoutSecs must be between {SCRIPT_MIN_TIMEOUT_SECS} and {SCRIPT_MAX_TIMEOUT_SECS}"
        )));
    }
    Ok(v)
}

fn validate_concurrency(v: u32) -> Result<u32, ScriptStoreError> {
    if !(SCRIPT_MIN_CONCURRENCY..=SCRIPT_MAX_CONCURRENCY).contains(&v) {
        return Err(ScriptStoreError::Invalid(format!(
            "concurrency must be between {SCRIPT_MIN_CONCURRENCY} and {SCRIPT_MAX_CONCURRENCY}"
        )));
    }
    Ok(v)
}

fn has_scripts_table(con: &Connection) -> rusqlite::Result<bool> {
    con.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'scripts'",
        [],
        |_| Ok(()),
    )
    .optional()
    .map(|opt| opt.is_some())
}

fn ensure_scripts_table_lazy(con: &Connection) -> Result<(), ScriptStoreError> {
    if !has_scripts_table(con).map_err(|e| ScriptStoreError::Io(e.to_string()))? {
        ProfileStore::ensure_scripts_table(con)
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
    }
    Ok(())
}

fn row_to_script_doc(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScriptDoc> {
    let raw_timeout: i64 = row.get(5)?;
    let raw_conc: i64 = row.get(6)?;
    let timeout_secs = u32::try_from(raw_timeout)
        .unwrap_or(SCRIPT_DEFAULT_TIMEOUT_SECS)
        .clamp(SCRIPT_MIN_TIMEOUT_SECS, SCRIPT_MAX_TIMEOUT_SECS);
    let concurrency = u32::try_from(raw_conc)
        .unwrap_or(SCRIPT_DEFAULT_CONCURRENCY)
        .clamp(SCRIPT_MIN_CONCURRENCY, SCRIPT_MAX_CONCURRENCY);
    Ok(ScriptDoc {
        id: row.get(0)?,
        name: row.get(1)?,
        language: row.get(2)?,
        description: row.get(3)?,
        code: row.get(4)?,
        timeout_secs,
        concurrency,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
    })
}

impl ProfileStore {
    /// Creates the `scripts` table idempotently (called from `init_db` and lazily on access).
    pub(super) fn ensure_scripts_table(con: &Connection) -> anyhow::Result<()> {
        con.execute_batch(SCRIPTS_SCHEMA)?;
        Ok(())
    }

    /// Returns all stored scripts ordered by `updatedAt DESC` (tie-broken by `id ASC`).
    pub fn list_scripts(&self) -> Result<Vec<ScriptDoc>, ScriptStoreError> {
        let con = self
            .connect()
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        ensure_scripts_table_lazy(&con)?;
        let mut stmt = con
            .prepare(
                "SELECT id, name, language, description, code, timeout_secs, concurrency, created_at, updated_at \
                 FROM scripts ORDER BY updated_at DESC, id ASC",
            )
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        let rows = stmt
            .query_map([], row_to_script_doc)
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| ScriptStoreError::Io(e.to_string()))?);
        }
        Ok(out)
    }

    /// Returns a single script by lowercase UUID v4 `id`, or `Ok(None)` when absent.
    pub fn get_script(&self, id: &str) -> Result<Option<ScriptDoc>, ScriptStoreError> {
        validate_script_id(id)?;
        let con = self
            .connect()
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        ensure_scripts_table_lazy(&con)?;
        con.query_row(
            "SELECT id, name, language, description, code, timeout_secs, concurrency, created_at, updated_at \
             FROM scripts WHERE id = ?1",
            params![id],
            row_to_script_doc,
        )
        .optional()
        .map_err(|e| ScriptStoreError::Io(e.to_string()))
    }

    /// Validates and atomically inserts a new script row (`BEGIN IMMEDIATE`), enforcing [`SCRIPTS_MAX_COUNT`].
    pub fn create_script(&self, input: ScriptCreate) -> Result<ScriptDoc, ScriptStoreError> {
        let name = validate_name(&input.name)?;
        let language = validate_language(&input.language)?;
        let description = validate_description(&input.description)?;
        let code = validate_code(&input.code)?;
        let timeout_secs =
            validate_timeout_secs(input.timeout_secs.unwrap_or(SCRIPT_DEFAULT_TIMEOUT_SECS))?;
        let concurrency =
            validate_concurrency(input.concurrency.unwrap_or(SCRIPT_DEFAULT_CONCURRENCY))?;

        let mut con = self
            .connect()
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        ensure_scripts_table_lazy(&con)?;

        let tx = con
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        let count: i64 = tx
            .query_row("SELECT COUNT(*) FROM scripts", [], |r| r.get(0))
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        if count >= SCRIPTS_MAX_COUNT as i64 {
            return Err(ScriptStoreError::LimitReached {
                limit: SCRIPTS_MAX_COUNT,
            });
        }

        let id = Uuid::new_v4().hyphenated().to_string();
        let now = now_iso();
        tx.execute(
            "INSERT INTO scripts (id, name, language, description, code, timeout_secs, concurrency, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                id,
                name,
                language,
                description,
                code,
                i64::from(timeout_secs),
                i64::from(concurrency),
                now,
                now,
            ],
        )
        .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        tx.commit()
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;

        Ok(ScriptDoc {
            id,
            name,
            language,
            description,
            code,
            timeout_secs,
            concurrency,
            created_at: now.clone(),
            updated_at: now,
        })
    }

    /// Validates and atomically updates an existing script (`BEGIN IMMEDIATE`).
    /// Returns `Ok(None)` if `id` is a valid UUID v4 that does not exist.
    pub fn update_script(
        &self,
        id: &str,
        patch: ScriptUpdate,
    ) -> Result<Option<ScriptDoc>, ScriptStoreError> {
        validate_script_id(id)?;
        let next_name = patch.name.as_deref().map(validate_name).transpose()?;
        let next_lang = patch
            .language
            .as_deref()
            .map(validate_language)
            .transpose()?;
        let next_desc = patch
            .description
            .as_deref()
            .map(validate_description)
            .transpose()?;
        let next_code = patch.code.as_deref().map(validate_code).transpose()?;
        let next_timeout = patch.timeout_secs.map(validate_timeout_secs).transpose()?;
        let next_conc = patch.concurrency.map(validate_concurrency).transpose()?;

        let mut con = self
            .connect()
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        ensure_scripts_table_lazy(&con)?;

        let tx = con
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        let existing = tx
            .query_row(
                "SELECT id, name, language, description, code, timeout_secs, concurrency, created_at, updated_at \
                 FROM scripts WHERE id = ?1",
                params![id],
                row_to_script_doc,
            )
            .optional()
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        let Some(existing) = existing else {
            return Ok(None);
        };

        let updated = ScriptDoc {
            id: existing.id,
            name: next_name.unwrap_or(existing.name),
            language: next_lang.unwrap_or(existing.language),
            description: next_desc.unwrap_or(existing.description),
            code: next_code.unwrap_or(existing.code),
            timeout_secs: next_timeout.unwrap_or(existing.timeout_secs),
            concurrency: next_conc.unwrap_or(existing.concurrency),
            created_at: existing.created_at,
            updated_at: now_iso(),
        };

        tx.execute(
            "UPDATE scripts SET name = ?1, language = ?2, description = ?3, code = ?4, \
             timeout_secs = ?5, concurrency = ?6, updated_at = ?7 WHERE id = ?8",
            params![
                updated.name,
                updated.language,
                updated.description,
                updated.code,
                i64::from(updated.timeout_secs),
                i64::from(updated.concurrency),
                updated.updated_at,
                updated.id,
            ],
        )
        .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        tx.commit()
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;

        Ok(Some(updated))
    }

    /// Deletes a stored script by lowercase UUID v4 `id`. Returns `Ok(true)` if a row was removed.
    pub fn delete_script(&self, id: &str) -> Result<bool, ScriptStoreError> {
        validate_script_id(id)?;
        let con = self
            .connect()
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        ensure_scripts_table_lazy(&con)?;
        let n = con
            .execute("DELETE FROM scripts WHERE id = ?1", params![id])
            .map_err(|e| ScriptStoreError::Io(e.to_string()))?;
        Ok(n > 0)
    }
}

#[cfg(test)]
mod scripts_store_tests {
    use std::fs;
    use std::path::PathBuf;

    use crate::config::EngineConfig;
    use serde_json::json;

    use super::*;

    struct TempStore {
        root: PathBuf,
        store: ProfileStore,
    }

    impl TempStore {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir()
                .join(format!("km_scripts_store_{tag}_{}", Uuid::new_v4().simple()));
            fs::create_dir_all(root.join("data")).unwrap();
            let mut cfg = EngineConfig::discover(
                Some(root.clone()),
                Some(root.join("data")),
                Some("127.0.0.1".into()),
                Some(5055),
            );
            cfg.kameleo_install_dir = None;
            cfg.kameleo_legacy_workspace = None;
            cfg.c_db_path = None;
            let store = ProfileStore::new(cfg).unwrap();
            Self { root, store }
        }
    }

    impl Drop for TempStore {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn crud_lifecycle_defaults_and_ordering() {
        let ts = TempStore::new("crud");
        assert!(ts.store.list_scripts().unwrap().is_empty());

        let s1 = ts
            .store
            .create_script(ScriptCreate {
                name: "  First Script  ".into(),
                language: "python".into(),
                description: "Line 1\n\tLine 2".into(),
                code: "print('hi')".into(),
                timeout_secs: None,
                concurrency: None,
            })
            .unwrap();
        assert!(is_valid_script_id(&s1.id));
        assert_eq!(s1.name, "First Script");
        assert_eq!(s1.language, "python");
        assert_eq!(s1.timeout_secs, SCRIPT_DEFAULT_TIMEOUT_SECS);
        assert_eq!(s1.concurrency, SCRIPT_DEFAULT_CONCURRENCY);
        assert_eq!(s1.created_at, s1.updated_at);

        // Ensure strict monotonic timestamp even on coarse timer ticks.
        std::thread::sleep(std::time::Duration::from_millis(2));
        let s2 = ts
            .store
            .create_script(ScriptCreate {
                name: "Second Script".into(),
                language: "node".into(),
                description: String::new(),
                code: "console.log('ok')".into(),
                timeout_secs: Some(60),
                concurrency: Some(4),
            })
            .unwrap();
        assert_eq!(s2.timeout_secs, 60);
        assert_eq!(s2.concurrency, 4);

        let list = ts.store.list_scripts().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, s2.id);
        assert_eq!(list[1].id, s1.id);

        assert_eq!(ts.store.get_script(&s1.id).unwrap(), Some(s1.clone()));

        // Partial update keeps untouched fields & preserves created_at.
        std::thread::sleep(std::time::Duration::from_millis(2));
        let u1 = ts
            .store
            .update_script(
                &s1.id,
                ScriptUpdate {
                    name: Some("First Renamed".into()),
                    concurrency: Some(8),
                    ..Default::default()
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(u1.name, "First Renamed");
        assert_eq!(u1.language, "python");
        assert_eq!(u1.code, "print('hi')");
        assert_eq!(u1.timeout_secs, SCRIPT_DEFAULT_TIMEOUT_SECS);
        assert_eq!(u1.concurrency, 8);
        assert_eq!(u1.created_at, s1.created_at);
        assert_ne!(u1.updated_at, s1.updated_at);

        // Updated script moves to the top (`updatedAt DESC`).
        let list2 = ts.store.list_scripts().unwrap();
        assert_eq!(list2[0].id, s1.id);

        // camelCase serialization check
        let serialized = serde_json::to_value(&u1).unwrap();
        assert_eq!(serialized["timeoutSecs"], 300);
        assert_eq!(serialized["concurrency"], 8);
        assert!(serialized.get("createdAt").is_some());
        assert!(serialized.get("updatedAt").is_some());
        assert!(serialized.get("timeout_secs").is_none());

        // Custom Debug omits code payload
        let dbg = format!("{u1:?}");
        assert!(!dbg.contains("print('hi')"));
        assert!(dbg.contains("code_bytes: 11"));

        assert!(ts.store.delete_script(&s1.id).unwrap());
        assert!(!ts.store.delete_script(&s1.id).unwrap());
        assert_eq!(ts.store.get_script(&s1.id).unwrap(), None);
        assert_eq!(
            ts.store
                .update_script(&s1.id, ScriptUpdate::default())
                .unwrap(),
            None
        );
    }

    #[test]
    fn id_validation_rejects_reserved_and_non_uuid_v4() {
        let ts = TempStore::new("ids");
        for bad in [
            "",
            "runtimes",
            "templates",
            "runs",
            "RUNTIMES",
            "../etc/passwd",
            "not-a-uuid",
            "00000000-0000-0000-0000-000000000000", // nil UUID (not v4)
            "550E8400-E29B-41D4-A716-446655440000", // uppercase
            "550e8400e29b41d4a716446655440000",     // unhyphenated
            "550e8400-e29b-11d4-a716-446655440000", // v1, not v4
        ] {
            assert!(!is_valid_script_id(bad), "expected invalid id: {bad:?}");
            assert!(matches!(
                ts.store.get_script(bad),
                Err(ScriptStoreError::InvalidId(_))
            ));
            assert!(matches!(
                ts.store.delete_script(bad),
                Err(ScriptStoreError::InvalidId(_))
            ));
            assert!(matches!(
                ts.store.update_script(bad, ScriptUpdate::default()),
                Err(ScriptStoreError::InvalidId(_))
            ));
        }

        let valid_v4 = Uuid::new_v4().hyphenated().to_string();
        assert!(is_valid_script_id(&valid_v4));
        assert_eq!(ts.store.get_script(&valid_v4).unwrap(), None);
    }

    #[test]
    fn field_validation_and_code_512k_cap() {
        let ts = TempStore::new("validation");

        // Blank / too long / control-char name
        for bad_name in ["", "   ", &"a".repeat(121), "bad\nname", "bad\x00name"] {
            assert!(matches!(
                ts.store.create_script(ScriptCreate {
                    name: bad_name.into(),
                    language: "python".into(),
                    description: String::new(),
                    code: String::new(),
                    timeout_secs: None,
                    concurrency: None,
                }),
                Err(ScriptStoreError::Invalid(_))
            ));
        }

        // Exact language allowlist
        for bad_lang in ["", "Python", "NODE", "bash", "powershell", "python3", "js"] {
            assert!(matches!(
                ts.store.create_script(ScriptCreate {
                    name: "ok".into(),
                    language: bad_lang.into(),
                    description: String::new(),
                    code: String::new(),
                    timeout_secs: None,
                    concurrency: None,
                }),
                Err(ScriptStoreError::Invalid(_))
            ));
        }

        // Description length & C0 controls (except \n and \t)
        for bad_desc in [&"x".repeat(1001), "a\x00b", "a\rb", "a\x1bb", "a\x7fb"] {
            assert!(matches!(
                ts.store.create_script(ScriptCreate {
                    name: "ok".into(),
                    language: "python".into(),
                    description: bad_desc.into(),
                    code: String::new(),
                    timeout_secs: None,
                    concurrency: None,
                }),
                Err(ScriptStoreError::Invalid(_))
            ));
        }

        // NUL byte in code rejected
        assert!(matches!(
            ts.store.create_script(ScriptCreate {
                name: "ok".into(),
                language: "python".into(),
                description: String::new(),
                code: "print('a\0b')".into(),
                timeout_secs: None,
                concurrency: None,
            }),
            Err(ScriptStoreError::Invalid(_))
        ));

        // Exact 512 KiB accepted; 512 KiB + 1 rejected
        let exact = "x".repeat(SCRIPT_MAX_CODE_BYTES);
        let ok_doc = ts
            .store
            .create_script(ScriptCreate {
                name: "max-code".into(),
                language: "python".into(),
                description: String::new(),
                code: exact,
                timeout_secs: Some(1),
                concurrency: Some(16),
            })
            .unwrap();
        assert_eq!(ok_doc.code.len(), SCRIPT_MAX_CODE_BYTES);

        let too_big = "x".repeat(SCRIPT_MAX_CODE_BYTES + 1);
        assert_eq!(
            ts.store.create_script(ScriptCreate {
                name: "over-code".into(),
                language: "python".into(),
                description: String::new(),
                code: too_big.clone(),
                timeout_secs: None,
                concurrency: None,
            }),
            Err(ScriptStoreError::CodeTooLarge {
                limit: SCRIPT_MAX_CODE_BYTES
            })
        );
        assert_eq!(
            ts.store.update_script(
                &ok_doc.id,
                ScriptUpdate {
                    code: Some(too_big),
                    ..Default::default()
                }
            ),
            Err(ScriptStoreError::CodeTooLarge {
                limit: SCRIPT_MAX_CODE_BYTES
            })
        );

        // Timeout and concurrency bounds
        for bad_t in [0, 3601, u32::MAX] {
            assert!(matches!(
                ts.store.create_script(ScriptCreate {
                    name: "bad-t".into(),
                    language: "node".into(),
                    description: String::new(),
                    code: String::new(),
                    timeout_secs: Some(bad_t),
                    concurrency: None,
                }),
                Err(ScriptStoreError::Invalid(_))
            ));
        }
        for bad_c in [0, 17, 100] {
            assert!(matches!(
                ts.store.create_script(ScriptCreate {
                    name: "bad-c".into(),
                    language: "node".into(),
                    description: String::new(),
                    code: String::new(),
                    timeout_secs: None,
                    concurrency: Some(bad_c),
                }),
                Err(ScriptStoreError::Invalid(_))
            ));
        }
    }

    #[test]
    fn enforces_500_row_cap_and_lazy_migration() {
        let ts = TempStore::new("cap_and_lazy");

        // Drop table to verify lazy auto-migration against a pre-v2.4.0 DB.
        {
            let con = ts.store.connect().unwrap();
            con.execute_batch("DROP TABLE scripts;").unwrap();
            assert!(!has_scripts_table(&con).unwrap());
        }
        assert!(ts.store.list_scripts().unwrap().is_empty());

        // Seed 499 rows quickly in a single transaction, then test 500th succeeds & 501st fails.
        {
            let mut con = ts.store.connect().unwrap();
            let tx = con.transaction().unwrap();
            let now = now_iso();
            for i in 0..(SCRIPTS_MAX_COUNT - 1) {
                let id = Uuid::new_v4().hyphenated().to_string();
                tx.execute(
                    "INSERT INTO scripts (id, name, language, description, code, timeout_secs, concurrency, created_at, updated_at) \
                     VALUES (?1, ?2, 'python', '', '', 300, 1, ?3, ?3)",
                    params![id, format!("s-{i}"), now],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }

        let s500 = ts
            .store
            .create_script(ScriptCreate {
                name: "s-500".into(),
                language: "python".into(),
                description: String::new(),
                code: "pass".into(),
                timeout_secs: None,
                concurrency: None,
            })
            .unwrap();
        assert_eq!(ts.store.list_scripts().unwrap().len(), SCRIPTS_MAX_COUNT);

        assert_eq!(
            ts.store.create_script(ScriptCreate {
                name: "s-501".into(),
                language: "python".into(),
                description: String::new(),
                code: "pass".into(),
                timeout_secs: None,
                concurrency: None,
            }),
            Err(ScriptStoreError::LimitReached {
                limit: SCRIPTS_MAX_COUNT
            })
        );

        // Deleting one frees a slot.
        assert!(ts.store.delete_script(&s500.id).unwrap());
        ts.store
            .create_script(ScriptCreate {
                name: "s-500-replacement".into(),
                language: "node".into(),
                description: String::new(),
                code: String::new(),
                timeout_secs: None,
                concurrency: None,
            })
            .unwrap();
    }

    #[test]
    fn debug_transport_validation_normalization_and_import_strip() {
        let ts = TempStore::new("debug_transport");

        // Reject invalid values on create
        for bad in [json!("tcp"), json!("ws"), json!("pipes"), json!(123), json!(true), json!({})] {
            let err = ts
                .store
                .create_script_or_profile_invalid(&bad);
            assert!(err.is_err(), "expected debugTransport={bad} to fail");
        }

        // Case-insensitive trimmed "PIPE" -> "pipe"
        let p = ts
            .store
            .create_profile(&json!({
                "name": "dt-test",
                "browserSettings": { "debugTransport": "  PIPE " }
            }))
            .unwrap();
        let pid = p["id"].as_str().unwrap().to_string();
        assert_eq!(p["browserSettings"]["debugTransport"], json!("pipe"));

        // Update to "Port" -> "port"
        let p2 = ts
            .store
            .update_profile(
                &pid,
                &json!({ "browserSettings": { "debugTransport": "Port" } }),
            )
            .unwrap()
            .unwrap();
        assert_eq!(p2["browserSettings"]["debugTransport"], json!("port"));

        // Partial update omitting debugTransport preserves "port"
        let p3 = ts
            .store
            .update_profile(&pid, &json!({ "name": "dt-renamed" }))
            .unwrap()
            .unwrap();
        assert_eq!(p3["browserSettings"]["debugTransport"], json!("port"));

        // Invalid update fails with error
        assert!(ts
            .store
            .update_profile(
                &pid,
                &json!({ "browserSettings": { "debugTransport": "invalid" } }),
            )
            .is_err());

        // Empty string / null clears debugTransport back to omitted default
        let p4 = ts
            .store
            .update_profile(
                &pid,
                &json!({ "browserSettings": { "debugTransport": "" } }),
            )
            .unwrap()
            .unwrap();
        assert!(p4["browserSettings"].get("debugTransport").is_none());

        let p5 = ts
            .store
            .create_profile(&json!({
                "name": "dt-null",
                "browserSettings": { "debugTransport": null }
            }))
            .unwrap();
        assert!(p5["browserSettings"].get("debugTransport").is_none());

        // Untrusted import sanitization strips debugTransport so archives cannot downgrade to "port"
        let mut imported = json!({
            "browserSettings": {
                "debugTransport": "port",
                "arguments": ["--remote-debugging-port=9222"]
            }
        });
        super::super::sanitize_imported_profile(&mut imported);
        assert!(imported["browserSettings"].get("debugTransport").is_none());
        assert_eq!(imported["browserSettings"]["arguments"], json!([]));
    }

    impl ProfileStore {
        fn create_script_or_profile_invalid(&self, bad: &serde_json::Value) -> anyhow::Result<serde_json::Value> {
            self.create_profile(&json!({
                "name": "bad-dt",
                "browserSettings": { "debugTransport": bad }
            }))
        }
    }
}
