//! Encrypted UI vault: `GET /api/vault` and `PUT /api/vault`.
//!
//! The UI keeps its secrets (platform account passwords, 2FA seeds, proxy-pool credentials, ...)
//! here instead of plaintext `localStorage`. On disk the document `{"version": u64, "data": {..}}`
//! lives in `<data_dir>/vault.bin` as `VAULT_MAGIC || DPAPI blob`, where the blob is produced by
//! `CryptProtectData` (current-user scope, `CRYPTPROTECT_UI_FORBIDDEN`, app-specific optional
//! entropy).
//!
//! * Writes are atomic: temp file in the same directory, flushed + fsynced, then renamed over.
//! * Every read and read-modify-write is serialized by a process-wide mutex, and `PUT` uses
//!   optimistic concurrency (`baseVersion` must equal the stored version, otherwise 409).
//! * A vault that cannot be decrypted (e.g. copied from another Windows account or PC) or that
//!   is corrupt yields a 500 and is NEVER overwritten.
//! * Non-Windows builds answer 501 (no DPAPI).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Map, Value};

use crate::AppState;

/// File name of the encrypted vault inside the engine data directory.
pub const VAULT_FILE_NAME: &str = "vault.bin";
/// Route-specific request body limit for `PUT /api/vault`.
pub const VAULT_MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Plain-text header in front of the DPAPI blob (format/version marker, not a secret).
const VAULT_MAGIC: &[u8; 8] = b"KMVAULT1";
/// App-specific DPAPI optional entropy: other software running as the same user cannot decrypt
/// the blob with a bare `CryptUnprotectData` call.
const VAULT_DPAPI_ENTROPY: &[u8] = b"kameleo-rs/ui-vault/v1/3f9d6c2a-81e4-4b7f-a0c5-d27e94b1f608";

/// Serializes every vault read and read-modify-write in this process.
static VAULT_LOCK: Mutex<()> = Mutex::new(());

fn vault_lock() -> MutexGuard<'static, ()> {
    VAULT_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Decrypted vault document.
#[derive(Debug, Clone, PartialEq)]
pub struct VaultDoc {
    pub version: u64,
    pub data: Map<String, Value>,
}

impl VaultDoc {
    fn empty() -> Self {
        Self {
            version: 0,
            data: Map::new(),
        }
    }
}

#[derive(Debug)]
pub enum VaultError {
    /// No DPAPI on this platform.
    Unsupported,
    /// `baseVersion` does not match the stored version.
    Conflict { current: u64 },
    /// The stored blob could not be decrypted for the current Windows user.
    Decrypt(String),
    /// The stored file is not a vault this engine understands (bad header / bad JSON).
    Corrupt(String),
    /// Filesystem or DPAPI failure while reading/writing.
    Io(String),
}

impl VaultError {
    fn into_http(self) -> Response {
        let resp = match self {
            VaultError::Unsupported => (
                StatusCode::NOT_IMPLEMENTED,
                Json(json!({
                    "error": "Encrypted vault is only available on Windows (DPAPI)",
                    "code": "vault_unsupported",
                })),
            )
                .into_response(),
            VaultError::Conflict { current } => (
                StatusCode::CONFLICT,
                Json(json!({ "error": "vault version conflict", "version": current })),
            )
                .into_response(),
            VaultError::Decrypt(detail) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": format!(
                        "Vault decryption failed: {VAULT_FILE_NAME} was encrypted by a different Windows user account or on a different PC (DPAPI) and cannot be read here. The file was left untouched. ({detail})"
                    ),
                    "code": "vault_decrypt_failed",
                })),
            )
                .into_response(),
            VaultError::Corrupt(detail) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({
                    "error": format!("Vault file {VAULT_FILE_NAME} is unreadable or corrupt: {detail}. The file was left untouched."),
                    "code": "vault_corrupt",
                })),
            )
                .into_response(),
            VaultError::Io(detail) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Vault I/O error: {detail}"), "code": "vault_io" })),
            )
                .into_response(),
        };
        no_store(resp)
    }
}

/// Mark a response as never cacheable (`Cache-Control: no-store`). Shared with every route that returns
/// secrets or secret-derived data (`proxy_refresh`) and with `GET /api/profile-ids` (`trash_routes`).
pub(crate) fn no_store(mut resp: Response) -> Response {
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub fn vault_path(data_dir: &Path) -> PathBuf {
    data_dir.join(VAULT_FILE_NAME)
}

/// Best-effort wipe of a plaintext buffer before it is dropped / freed.
fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, exclusive reference into `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn parse_doc(plain: &[u8]) -> Result<VaultDoc, VaultError> {
    let value: Value = serde_json::from_slice(plain)
        .map_err(|e| VaultError::Corrupt(format!("decrypted payload is not valid JSON ({e})")))?;
    let Value::Object(mut obj) = value else {
        return Err(VaultError::Corrupt("decrypted payload is not a JSON object".into()));
    };
    let version = obj
        .get("version")
        .and_then(Value::as_u64)
        .ok_or_else(|| VaultError::Corrupt("decrypted payload has no valid \"version\"".into()))?;
    let data = match obj.remove("data") {
        Some(Value::Object(m)) => m,
        _ => {
            return Err(VaultError::Corrupt(
                "decrypted payload has no \"data\" object".into(),
            ))
        }
    };
    Ok(VaultDoc { version, data })
}

/// Reads and decrypts the vault. Caller must hold [`VAULT_LOCK`].
fn load_locked(path: &Path, entropy: &[u8]) -> Result<VaultDoc, VaultError> {
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(VaultDoc::empty()),
        Err(e) => return Err(VaultError::Io(format!("cannot read {}: {e}", path.display()))),
    };
    let Some(blob) = raw.strip_prefix(VAULT_MAGIC.as_slice()) else {
        return Err(VaultError::Corrupt("unknown file header".into()));
    };
    let mut plain = dpapi::unprotect(blob, entropy)?;
    let parsed = parse_doc(&plain);
    wipe(&mut plain);
    parsed
}

fn rename_with_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut last_err = None;
    for attempt in 0..10u64 {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(e),
            Err(e) => {
                // Transient sharing violations (AV scanners / indexers holding the target open).
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(20 * (attempt + 1)));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("rename failed")))
}

/// Writes `bytes` to `path` atomically: a temp file in the same directory is written, flushed and
/// fsynced, then renamed over `path`. On failure the temp file is removed and `path` is untouched.
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let dir = path
        .parent()
        .ok_or_else(|| VaultError::Io(format!("{} has no parent directory", path.display())))?;
    fs::create_dir_all(dir)
        .map_err(|e| VaultError::Io(format!("cannot create {}: {e}", dir.display())))?;
    let tmp = dir.join(format!(
        ".{VAULT_FILE_NAME}.{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    let res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
        drop(f);
        rename_with_retry(&tmp, path)
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(VaultError::Io(format!("cannot write {}: {e}", path.display())));
    }
    Ok(())
}

fn read_vault_with_entropy(data_dir: &Path, entropy: &[u8]) -> Result<VaultDoc, VaultError> {
    if !dpapi::SUPPORTED {
        return Err(VaultError::Unsupported);
    }
    let _guard = vault_lock();
    load_locked(&vault_path(data_dir), entropy)
}

fn write_vault_with_entropy(
    data_dir: &Path,
    base_version: u64,
    data: Map<String, Value>,
    entropy: &[u8],
) -> Result<u64, VaultError> {
    if !dpapi::SUPPORTED {
        return Err(VaultError::Unsupported);
    }
    let _guard = vault_lock();
    let path = vault_path(data_dir);
    // Decrypt failures / corruption propagate here, so an unreadable vault is never overwritten.
    let current = load_locked(&path, entropy)?;
    if base_version != current.version {
        return Err(VaultError::Conflict {
            current: current.version,
        });
    }
    drop(current);
    let new_version = base_version
        .checked_add(1)
        .ok_or_else(|| VaultError::Corrupt("vault version counter overflow".into()))?;
    let mut plain = serde_json::to_vec(&json!({ "version": new_version, "data": Value::Object(data) }))
        .map_err(|e| VaultError::Io(format!("cannot serialize vault: {e}")))?;
    let blob = dpapi::protect(&plain, entropy);
    wipe(&mut plain);
    let blob = blob?;
    let mut file_bytes = Vec::with_capacity(VAULT_MAGIC.len() + blob.len());
    file_bytes.extend_from_slice(VAULT_MAGIC);
    file_bytes.extend_from_slice(&blob);
    atomic_write(&path, &file_bytes)?;
    Ok(new_version)
}

/// Reads and decrypts `<data_dir>/vault.bin` (`{version: 0, data: {}}` when it does not exist yet).
pub fn read_vault(data_dir: &Path) -> Result<VaultDoc, VaultError> {
    read_vault_with_entropy(data_dir, VAULT_DPAPI_ENTROPY)
}

/// Replaces the vault contents if `base_version` matches the stored version; returns the new version.
pub fn write_vault(
    data_dir: &Path,
    base_version: u64,
    data: Map<String, Value>,
) -> Result<u64, VaultError> {
    write_vault_with_entropy(data_dir, base_version, data, VAULT_DPAPI_ENTROPY)
}

/// Parses a `PUT /api/vault` body: `{"baseVersion": <u64>, "data": <object>}`.
fn parse_put_body(raw: &[u8]) -> Result<(u64, Map<String, Value>), String> {
    let value: Value =
        serde_json::from_slice(raw).map_err(|e| format!("Invalid JSON body: {e}"))?;
    let Value::Object(mut obj) = value else {
        return Err(
            "Body must be a JSON object {\"baseVersion\": <integer>, \"data\": <object>}".into(),
        );
    };
    let base_version = match obj.get("baseVersion") {
        None | Some(Value::Null) => return Err("Missing baseVersion".into()),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| "baseVersion must be a non-negative integer".to_string())?,
    };
    let data = match obj.remove("data") {
        Some(Value::Object(m)) => m,
        None | Some(Value::Null) => return Err("Missing data (must be a JSON object)".into()),
        Some(_) => return Err("data must be a JSON object".into()),
    };
    Ok((base_version, data))
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(ct) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let mime = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    mime == "application/json" || (mime.starts_with("application/") && mime.ends_with("+json"))
}

fn err(status: StatusCode, msg: impl ToString) -> Response {
    no_store(crate::json_err(status, msg))
}

/// `GET /api/vault` -> `{"version": u64, "data": {...}}`.
pub async fn handle_vault_get(State(st): State<Arc<AppState>>) -> Response {
    let data_dir = st.config.data_dir.clone();
    match tokio::task::spawn_blocking(move || read_vault(&data_dir)).await {
        Ok(Ok(doc)) => no_store(
            Json(json!({ "version": doc.version, "data": Value::Object(doc.data) })).into_response(),
        ),
        Ok(Err(e)) => e.into_http(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, format!("vault task failed: {e}")),
    }
}

/// `PUT /api/vault` with `{"baseVersion": u64, "data": {...}}` -> `{"version": u64}`.
pub async fn handle_vault_put(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    if !dpapi::SUPPORTED {
        return VaultError::Unsupported.into_http();
    }
    let body = match body {
        Ok(b) => b,
        Err(rej) => {
            let status = rej.status();
            let msg = if status == StatusCode::PAYLOAD_TOO_LARGE {
                format!(
                    "Vault payload exceeds the {} MiB limit",
                    VAULT_MAX_BODY_BYTES / (1024 * 1024)
                )
            } else {
                format!("Failed to read vault payload: {}", rej.body_text())
            };
            return err(status, msg);
        }
    };
    if !is_json_content_type(&headers) {
        return err(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        );
    }
    let (base_version, data) = match parse_put_body(&body) {
        Ok(v) => v,
        Err(msg) => return err(StatusCode::BAD_REQUEST, msg),
    };
    drop(body);
    let data_dir = st.config.data_dir.clone();
    match tokio::task::spawn_blocking(move || write_vault(&data_dir, base_version, data)).await {
        Ok(Ok(version)) => no_store(Json(json!({ "version": version })).into_response()),
        Ok(Err(e)) => e.into_http(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, format!("vault task failed: {e}")),
    }
}

#[cfg(windows)]
mod dpapi {
    use std::ptr;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    use super::VaultError;

    pub const SUPPORTED: bool = true;

    fn in_blob(data: &[u8]) -> Option<CRYPT_INTEGER_BLOB> {
        Some(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(data.len()).ok()?,
            pbData: data.as_ptr() as *mut u8,
        })
    }

    /// Copies a DPAPI-allocated output blob, optionally wipes it, then releases it with `LocalFree`.
    ///
    /// # Safety
    /// `blob` must come from a successful `CryptProtectData`/`CryptUnprotectData` call.
    unsafe fn take_out(blob: CRYPT_INTEGER_BLOB, wipe_after: bool) -> Vec<u8> {
        if blob.pbData.is_null() {
            return Vec::new();
        }
        let slice = std::slice::from_raw_parts_mut(blob.pbData, blob.cbData as usize);
        let out = slice.to_vec();
        if wipe_after {
            super::wipe(slice);
        }
        LocalFree(blob.pbData as _);
        out
    }

    /// `CryptProtectData`, current-user scope, never shows UI.
    pub fn protect(plain: &[u8], entropy: &[u8]) -> Result<Vec<u8>, VaultError> {
        let (Some(input), Some(ent)) = (in_blob(plain), in_blob(entropy)) else {
            return Err(VaultError::Io("vault payload too large for DPAPI".into()));
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: all pointers reference live buffers for the duration of the call.
        let ok = unsafe {
            CryptProtectData(
                &input,
                ptr::null(),
                &ent,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            let os = std::io::Error::last_os_error();
            return Err(VaultError::Io(format!("CryptProtectData failed: {os}")));
        }
        // SAFETY: `out` was filled by a successful CryptProtectData call.
        Ok(unsafe { take_out(out, false) })
    }

    /// `CryptUnprotectData`; fails for blobs created by another user / machine or with other entropy.
    pub fn unprotect(blob: &[u8], entropy: &[u8]) -> Result<Vec<u8>, VaultError> {
        let (Some(input), Some(ent)) = (in_blob(blob), in_blob(entropy)) else {
            return Err(VaultError::Corrupt("vault file too large".into()));
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };
        // SAFETY: all pointers reference live buffers for the duration of the call.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                &ent,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            let os = std::io::Error::last_os_error();
            return Err(VaultError::Decrypt(format!("CryptUnprotectData failed: {os}")));
        }
        // SAFETY: `out` was filled by a successful CryptUnprotectData call.
        Ok(unsafe { take_out(out, true) })
    }
}

#[cfg(not(windows))]
mod dpapi {
    use super::VaultError;

    pub const SUPPORTED: bool = false;

    pub fn protect(_plain: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::Unsupported)
    }

    pub fn unprotect(_blob: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, VaultError> {
        Err(VaultError::Unsupported)
    }
}

#[cfg(test)]
mod vault_tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("km_vault_{tag}_{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap()
    }

    #[test]
    fn parse_put_body_validates_shape() {
        let (b, d) = parse_put_body(br#"{"baseVersion":3,"data":{"a":1}}"#).unwrap();
        assert_eq!(b, 3);
        assert_eq!(d.get("a"), Some(&json!(1)));
        assert!(parse_put_body(br#"{"baseVersion":0,"data":[1,2]}"#).is_err());
        assert!(parse_put_body(br#"{"baseVersion":0,"data":"x"}"#).is_err());
        assert!(parse_put_body(br#"{"baseVersion":0,"data":null}"#).is_err());
        assert!(parse_put_body(br#"{"baseVersion":0}"#).is_err());
        assert!(parse_put_body(br#"{"baseVersion":-1,"data":{}}"#).is_err());
        assert!(parse_put_body(br#"{"baseVersion":1.5,"data":{}}"#).is_err());
        assert!(parse_put_body(br#"{"baseVersion":"1","data":{}}"#).is_err());
        assert!(parse_put_body(br#"{"data":{}}"#).is_err());
        assert!(parse_put_body(br#"[]"#).is_err());
        assert!(parse_put_body(b"not json").is_err());
    }

    #[test]
    fn json_content_type_detection() {
        let mut h = HeaderMap::new();
        assert!(!is_json_content_type(&h));
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json; charset=utf-8"));
        assert!(is_json_content_type(&h));
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert!(!is_json_content_type(&h));
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/merge-patch+json"));
        assert!(is_json_content_type(&h));
    }

    #[test]
    fn parse_doc_rejects_malformed_payloads() {
        assert!(matches!(parse_doc(b"{}"), Err(VaultError::Corrupt(_))));
        assert!(matches!(parse_doc(br#"{"version":1}"#), Err(VaultError::Corrupt(_))));
        assert!(matches!(parse_doc(br#"{"version":1,"data":[]}"#), Err(VaultError::Corrupt(_))));
        assert!(matches!(parse_doc(br#"{"version":-1,"data":{}}"#), Err(VaultError::Corrupt(_))));
        let ok = parse_doc(br#"{"version":7,"data":{"k":"v"}}"#).unwrap();
        assert_eq!(ok.version, 7);
        assert_eq!(ok.data.get("k"), Some(&json!("v")));
    }

    #[cfg(windows)]
    #[test]
    fn storage_round_trip_and_version_conflict() {
        let dir = tmp_dir("rt");
        assert_eq!(read_vault(&dir).unwrap(), VaultDoc::empty());

        let secret = "s3cr3t-2fa-seed-JBSWY3DPEHPK3PXP";
        let v1 = write_vault(&dir, 0, obj(json!({ "accounts": [{ "password": secret }] }))).unwrap();
        assert_eq!(v1, 1);
        let doc = read_vault(&dir).unwrap();
        assert_eq!(doc.version, 1);
        assert_eq!(doc.data["accounts"][0]["password"], json!(secret));

        // On-disk file is magic + DPAPI blob: no plaintext secret, no plaintext JSON keys.
        let raw = fs::read(vault_path(&dir)).unwrap();
        assert!(raw.starts_with(VAULT_MAGIC));
        let raw_s = String::from_utf8_lossy(&raw);
        assert!(!raw_s.contains(secret));
        assert!(!raw_s.contains("accounts"));

        // Stale baseVersion -> conflict, contents unchanged.
        match write_vault(&dir, 0, obj(json!({ "x": 1 }))) {
            Err(VaultError::Conflict { current }) => assert_eq!(current, 1),
            other => panic!("expected conflict, got {other:?}"),
        }
        match write_vault(&dir, 5, obj(json!({ "x": 1 }))) {
            Err(VaultError::Conflict { current }) => assert_eq!(current, 1),
            other => panic!("expected conflict, got {other:?}"),
        }
        assert_eq!(fs::read(vault_path(&dir)).unwrap(), raw);

        let v2 = write_vault(&dir, 1, obj(json!({ "x": 2 }))).unwrap();
        assert_eq!(v2, 2);
        let doc2 = read_vault(&dir).unwrap();
        assert_eq!(doc2.version, 2);
        assert_eq!(doc2.data, obj(json!({ "x": 2 })));

        // Atomic write leaves no temp files behind.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != VAULT_FILE_NAME)
            .collect();
        assert!(leftovers.is_empty(), "unexpected leftovers: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn undecryptable_vault_is_reported_and_never_overwritten() {
        let dir = tmp_dir("foreign");
        // Simulate a vault from another user/PC: a valid DPAPI blob that our entropy cannot open.
        let foreign_blob =
            dpapi::protect(br#"{"version":4,"data":{"a":1}}"#, b"some-other-entropy").unwrap();
        let mut foreign = VAULT_MAGIC.to_vec();
        foreign.extend_from_slice(&foreign_blob);
        fs::write(vault_path(&dir), &foreign).unwrap();

        assert!(matches!(read_vault(&dir), Err(VaultError::Decrypt(_))));
        assert!(matches!(
            write_vault(&dir, 4, obj(json!({ "b": 2 }))),
            Err(VaultError::Decrypt(_))
        ));
        assert!(matches!(
            write_vault(&dir, 0, obj(json!({ "b": 2 }))),
            Err(VaultError::Decrypt(_))
        ));
        assert_eq!(fs::read(vault_path(&dir)).unwrap(), foreign, "foreign vault must not be overwritten");

        // Garbage / unknown header is reported as corrupt and also left untouched.
        fs::write(vault_path(&dir), b"not a vault at all").unwrap();
        assert!(matches!(read_vault(&dir), Err(VaultError::Corrupt(_))));
        assert!(matches!(write_vault(&dir, 0, Map::new()), Err(VaultError::Corrupt(_))));
        assert_eq!(fs::read(vault_path(&dir)).unwrap(), b"not a vault at all");

        // Error responses are 500 with a clear message.
        let resp = VaultError::Decrypt("x".into()).into_http();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn concurrent_writers_are_serialized() {
        let dir = tmp_dir("conc");
        let handles: Vec<_> = (0..8)
            .map(|i| {
                let d = dir.clone();
                std::thread::spawn(move || write_vault(&d, 0, obj(json!({ "writer": i }))))
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let ok = results.iter().filter(|r| matches!(r, Ok(1))).count();
        let conflicts = results
            .iter()
            .filter(|r| matches!(r, Err(VaultError::Conflict { current: 1 })))
            .count();
        assert_eq!(ok, 1, "exactly one writer wins: {results:?}");
        assert_eq!(conflicts, 7);
        assert_eq!(read_vault(&dir).unwrap().version, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(windows))]
    #[test]
    fn vault_unsupported_off_windows() {
        let dir = tmp_dir("nowin");
        assert!(matches!(read_vault(&dir), Err(VaultError::Unsupported)));
        assert!(matches!(write_vault(&dir, 0, Map::new()), Err(VaultError::Unsupported)));
        assert_eq!(VaultError::Unsupported.into_http().status(), StatusCode::NOT_IMPLEMENTED);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn http_vault_api_round_trip_conflict_validation_and_limits() {
        use kameleo_core::config::EngineConfig;

        let tmp = tmp_dir("http");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = EngineConfig::discover(
            Some(tmp.clone()),
            Some(tmp.join("data")),
            Some("127.0.0.1".into()),
            Some(port),
        );
        let mut st_inner = (*AppState::new(cfg).unwrap()).clone();
        st_inner.strict_token_all = false;
        st_inner.api_token = "vault-test-token-123".into();
        let token = st_inner.api_token.clone();
        let data_dir = st_inner.config.data_dir.clone();
        let app = crate::build_router(Arc::new(st_inner));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, crate::into_api_service(app)).await;
        });
        let base = format!("http://127.0.0.1:{port}/api/vault");
        let c = reqwest::Client::builder().no_proxy().build().unwrap();

        // Vault always requires the token, even in non-strict loopback mode for non-browser clients.
        let r = c.get(&base).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 401);
        let r = c
            .put(&base)
            .header("content-type", "application/json")
            .body(r#"{"baseVersion":0,"data":{}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 401);
        assert!(!vault_path(&data_dir).exists());

        let r = c.get(&base).header("X-Kameleo-Token", &token).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(
            r.headers().get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let v: Value = r.json().await.unwrap();
        assert_eq!(v, json!({ "version": 0, "data": {} }));

        let put = |body: String| {
            c.put(&base)
                .header("X-Kameleo-Token", &token)
                .header("content-type", "application/json")
                .body(body)
                .send()
        };

        let r = put(r#"{"baseVersion":0,"data":{"accounts":[{"password":"pw"}]}}"#.into()).await.unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(r.json::<Value>().await.unwrap(), json!({ "version": 1 }));

        let r = put(r#"{"baseVersion":0,"data":{"x":1}}"#.into()).await.unwrap();
        assert_eq!(r.status().as_u16(), 409);
        assert_eq!(
            r.json::<Value>().await.unwrap(),
            json!({ "error": "vault version conflict", "version": 1 })
        );

        for bad in [
            r#"{"baseVersion":1,"data":[1,2]}"#,
            r#"{"baseVersion":1,"data":"str"}"#,
            r#"{"baseVersion":1}"#,
            r#"{"baseVersion":"1","data":{}}"#,
            r#"[1]"#,
            "nope",
        ] {
            let r = put(bad.into()).await.unwrap();
            assert_eq!(r.status().as_u16(), 400, "body {bad}");
        }

        let r = c
            .put(&base)
            .header("X-Kameleo-Token", &token)
            .header("content-type", "text/plain")
            .body(r#"{"baseVersion":1,"data":{}}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 415);

        // > 8 MiB body -> 413 (route-specific limit), vault unchanged.
        let filler = "a".repeat(VAULT_MAX_BODY_BYTES);
        let big = format!(r#"{{"baseVersion":1,"data":{{"blob":"{filler}"}}}}"#);
        let r = put(big).await.unwrap();
        assert_eq!(r.status().as_u16(), 413);

        // A body just under the limit is accepted (proves the 8 MiB limit replaces nothing larger/smaller).
        let filler_ok = "b".repeat(VAULT_MAX_BODY_BYTES - 1024);
        let ok_body = format!(r#"{{"baseVersion":1,"data":{{"blob":"{filler_ok}"}}}}"#);
        let r = put(ok_body).await.unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert_eq!(r.json::<Value>().await.unwrap(), json!({ "version": 2 }));

        let r = c.get(&base).header("X-Kameleo-Token", &token).send().await.unwrap();
        let v: Value = r.json().await.unwrap();
        assert_eq!(v["version"], json!(2));
        assert_eq!(v["data"]["blob"].as_str().map(str::len), Some(VAULT_MAX_BODY_BYTES - 1024));

        // Foreign (undecryptable) vault -> 500 and untouched.
        let foreign_blob = dpapi::protect(br#"{"version":9,"data":{}}"#, b"other-entropy").unwrap();
        let mut foreign = VAULT_MAGIC.to_vec();
        foreign.extend_from_slice(&foreign_blob);
        fs::write(vault_path(&data_dir), &foreign).unwrap();
        let r = c.get(&base).header("X-Kameleo-Token", &token).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 500);
        let e: Value = r.json().await.unwrap();
        assert_eq!(e["code"], json!("vault_decrypt_failed"));
        let r = put(r#"{"baseVersion":9,"data":{}}"#.into()).await.unwrap();
        assert_eq!(r.status().as_u16(), 500);
        assert_eq!(fs::read(vault_path(&data_dir)).unwrap(), foreign);

        srv.abort();
        let _ = fs::remove_dir_all(&tmp);
    }
}
