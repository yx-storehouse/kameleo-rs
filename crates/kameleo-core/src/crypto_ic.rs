//! Cryptographic primitives, c.db visitor catalog, and Intelligent Canvas synthesizer.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use anyhow::{anyhow, Result};
use base64::Engine;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use rusqlite::{params_from_iter, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{CDB_AES_IV_B64, CDB_AES_KEY_B64, OPTS_XOR_KEY};

type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VisitorEntry {
    pub os_family: String,
    pub browser_product: String,
    pub gpu_vendor: String,
    pub gpu_renderer: String,
}

/// Symmetric 32-byte repeating XOR cipher used by Chroma for `--kpp/opts` and `--kpp/ic`.
pub fn xor_crypt(data: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ OPTS_XOR_KEY[i & 31])
        .collect()
}

/// Decrypt an AES-256-CBC PKCS#7 blob from `c.db` `Canvases.Key`.
pub fn aes256_cbc_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let mut buf = ciphertext.to_vec();
    let dec = Aes256CbcDec::new_from_slices(key, iv)
        .map_err(|e| anyhow!("invalid AES key/iv: {e}"))?;
    let plain = dec
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|e| anyhow!("AES-256-CBC decrypt failed: {e}"))?;
    Ok(plain.to_vec())
}

fn cdb_key_iv() -> Result<(Vec<u8>, Vec<u8>)> {
    let engine = base64::engine::general_purpose::STANDARD;
    Ok((engine.decode(CDB_AES_KEY_B64)?, engine.decode(CDB_AES_IV_B64)?))
}

static CANVAS_CACHE: OnceLock<Mutex<HashMap<String, HashMap<i64, String>>>> = OnceLock::new();
static VISITOR_CACHE: OnceLock<Mutex<HashMap<String, Vec<VisitorEntry>>>> = OnceLock::new();

fn to_sqlite_immutable_uri(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let escaped = raw
        .replace('%', "%25")
        .replace('?', "%3F")
        .replace('#', "%23");
    if escaped.starts_with('/') {
        format!("file:{escaped}?immutable=1")
    } else {
        format!("file:///{escaped}?immutable=1")
    }
}

fn open_ro(path: &Path) -> Result<Connection> {
    let uri = to_sqlite_immutable_uri(path);
    if let Ok(con) = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        return Ok(con);
    }
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?)
}

pub fn load_decrypted_canvases(c_db_path: &Path) -> Result<HashMap<i64, String>> {
    let key_str = c_db_path.to_string_lossy().to_string();
    let cache = CANVAS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(hit) = cache.lock().unwrap().get(&key_str) {
        return Ok(hit.clone());
    }

    let (aes_key, aes_iv) = cdb_key_iv()?;
    let con = open_ro(c_db_path)?;
    let mut stmt = con.prepare("SELECT Id, Key FROM Canvases")?;
    let mut out = HashMap::new();
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let cid: i64 = row.get(0)?;
        let enc: Vec<u8> = row.get(1)?;
        if let Ok(plain) = aes256_cbc_decrypt(&aes_key, &aes_iv, &enc) {
            out.insert(cid, String::from_utf8_lossy(&plain).into_owned());
        }
    }

    cache.lock().unwrap().insert(key_str, out.clone());
    Ok(out)
}

pub fn load_visitor_catalog(c_db_path: &Path) -> Vec<VisitorEntry> {
    if !c_db_path.exists() {
        return Vec::new();
    }
    let key_str = c_db_path.to_string_lossy().to_string();
    let cache = VISITOR_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(hit) = cache.lock().unwrap().get(&key_str) {
        return hit.clone();
    }

    let Ok(con) = open_ro(c_db_path) else {
        return Vec::new();
    };
    let sql = "SELECT DISTINCT OsFamily, BrowserProduct, GpuVendor, GpuRenderer \
               FROM Visitors WHERE GpuVendor IS NOT NULL AND GpuRenderer IS NOT NULL \
               ORDER BY OsFamily, BrowserProduct, GpuVendor, GpuRenderer";
    let Ok(mut stmt) = con.prepare(sql) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Ok(mut rows) = stmt.query([]) {
        while let Ok(Some(row)) = rows.next() {
            out.push(VisitorEntry {
                os_family: row.get::<_, Option<String>>(0).ok().flatten().unwrap_or_else(|| "windows".into()),
                browser_product: row.get::<_, Option<String>>(1).ok().flatten().unwrap_or_else(|| "chrome".into()),
                gpu_vendor: row.get::<_, Option<String>>(2).ok().flatten().unwrap_or_default(),
                gpu_renderer: row.get::<_, Option<String>>(3).ok().flatten().unwrap_or_default(),
            });
        }
    }

    cache.lock().unwrap().insert(key_str, out.clone());
    out
}

/// Pre-warm both `Visitors` and decrypted `Canvases` caches so first launch / search is instant.
pub fn warm_cdb_caches(c_db_path: &Path) -> (usize, usize) {
    if !c_db_path.exists() {
        return (0, 0);
    }
    let visitors = load_visitor_catalog(c_db_path).len();
    let canvases = load_decrypted_canvases(c_db_path).map(|m| m.len()).unwrap_or(0);
    (visitors, canvases)
}

/// Clear cached `c.db` `Visitors` and decrypted `Canvases` entries (call immediately after replacing
/// or rolling back `c.db` so subsequent searches and profile launches read the new file).
pub fn invalidate_cdb_caches(_c_db_path: Option<&Path>) {
    if let Some(cache) = CANVAS_CACHE.get() {
        cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }
    if let Some(cache) = VISITOR_CACHE.get() {
        cache.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }
}

/// Validate that `path` is a real, readable, uncorrupted Kameleo `c.db` SQLite database containing
/// the four required tables (`Canvases`, `Visitors`, `VisitorCanvases`, `ToDataUrls`).
/// Returns `(visitor_count, canvas_count)`.
pub fn validate_cdb_file(path: &Path) -> Result<(usize, usize)> {
    use std::io::Read;
    const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| anyhow!("Cannot stat c.db candidate: {e}"))?;
    if !meta.is_file() || crate::kernel_mgr::is_reparse_point_or_symlink(path) {
        anyhow::bail!("c.db candidate is not a regular local file");
    }
    if meta.len() < 100 {
        anyhow::bail!("c.db candidate is too small ({} bytes)", meta.len());
    }
    let mut header = [0u8; 16];
    let mut f = std::fs::File::open(path)
        .map_err(|e| anyhow!("Cannot open c.db candidate: {e}"))?;
    f.read_exact(&mut header)
        .map_err(|e| anyhow!("Cannot read c.db header: {e}"))?;
    drop(f);
    if &header != SQLITE_MAGIC {
        anyhow::bail!("c.db candidate does not have a valid SQLite 3 header");
    }

    let con = open_ro(path).map_err(|e| anyhow!("Cannot open c.db as SQLite: {e}"))?;
    let qc: String = con
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .map_err(|e| anyhow!("SQLite integrity check failed on c.db: {e}"))?;
    if !qc.eq_ignore_ascii_case("ok") {
        anyhow::bail!("SQLite integrity check failed on c.db: {qc}");
    }
    let canvas_count: i64 = con
        .query_row("SELECT COUNT(*) FROM Canvases", [], |r| r.get(0))
        .map_err(|e| anyhow!("c.db missing required table Canvases: {e}"))?;
    let _ = con
        .prepare("SELECT Id, Key FROM Canvases LIMIT 1")
        .map_err(|e| anyhow!("c.db Canvases schema invalid: {e}"))?;
    let visitor_count: i64 = con
        .query_row("SELECT COUNT(*) FROM Visitors", [], |r| r.get(0))
        .map_err(|e| anyhow!("c.db missing required table Visitors: {e}"))?;
    let _ = con
        .prepare("SELECT Id, OsFamily, BrowserProduct, GpuVendor, GpuRenderer FROM Visitors LIMIT 1")
        .map_err(|e| anyhow!("c.db Visitors schema invalid: {e}"))?;
    let _ = con
        .prepare("SELECT VisitorId, CanvasId, ToDataUrlId FROM VisitorCanvases LIMIT 1")
        .map_err(|e| anyhow!("c.db VisitorCanvases schema invalid: {e}"))?;
    let _ = con
        .prepare("SELECT Id, Value FROM ToDataUrls LIMIT 1")
        .map_err(|e| anyhow!("c.db ToDataUrls schema invalid: {e}"))?;

    Ok((visitor_count.max(0) as usize, canvas_count.max(0) as usize))
}

/// Sibling sidecar path storing the last-applied `c.db` version string (`c.db.ver`).
pub fn cdb_version_path(c_db_path: &Path) -> std::path::PathBuf {
    let mut name = c_db_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("c.db"));
    name.push(".ver");
    c_db_path.with_file_name(name)
}

/// Read the optional `c.db.ver` sidecar next to `c.db`. Returns `None` if missing or invalid.
pub fn read_cdb_version(c_db_path: &Path) -> Option<String> {
    use std::io::Read;
    let p = cdb_version_path(c_db_path);
    if crate::kernel_mgr::is_reparse_point_or_symlink(&p) {
        return None;
    }
    let f = std::fs::File::open(p).ok()?;
    let mut buf = Vec::with_capacity(129);
    f.take(129).read_to_end(&mut buf).ok()?;
    if buf.len() > 128 {
        return None;
    }
    let s = std::str::from_utf8(&buf).ok()?.trim();
    if s.is_empty() || s.len() > 64 || s.chars().any(char::is_control) {
        return None;
    }
    Some(s.to_string())
}

/// Atomically write the `c.db.ver` sidecar next to `c.db`.
pub fn write_cdb_version(c_db_path: &Path, version: &str) -> Result<()> {
    use std::io::Write;
    let clean = version.trim();
    if clean.is_empty() || clean.len() > 64 || clean.chars().any(char::is_control) {
        anyhow::bail!("Invalid c.db version string");
    }
    let target = cdb_version_path(c_db_path);
    let parent = target
        .parent()
        .ok_or_else(|| anyhow!("c.db path has no parent directory"))?;
    std::fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".cdb_ver_{}.tmp", uuid::Uuid::new_v4().simple()));
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(format!("{clean}\n").as_bytes())?;
        f.flush()?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &target)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// Profile JSON key holding the stable Intelligent Canvas seed of a profile identity.
pub const CANVAS_SEED_KEY: &str = "canvasSeed";

/// Validate a stored `canvasSeed`: non-empty after trimming, at most 128 bytes, no control characters.
/// Returns the trimmed seed, or `None` when the value must be ignored.
pub fn sanitize_canvas_seed(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 || s.chars().any(char::is_control) {
        return None;
    }
    Some(s.to_string())
}

/// Seed to feed into [`build_intelligent_canvas_dict`] for `profile`.
///
/// A profile carries a stored `canvasSeed` once it has been moved between installations
/// (`.kprofile.zip` import, legacy Workspace import, ID migration) so its canvas output stays
/// identical even though it received a new profile ID. Every other profile falls back to its
/// own `profile_id`, which keeps existing profiles' canvas output unchanged.
/// `duplicate` deliberately does NOT carry the seed over: a duplicate is a new identity.
pub fn canvas_seed_for(profile: &serde_json::Value, profile_id: &str) -> String {
    profile
        .get(CANVAS_SEED_KEY)
        .and_then(serde_json::Value::as_str)
        .and_then(sanitize_canvas_seed)
        .unwrap_or_else(|| profile_id.to_string())
}

/// Deterministically synthesize `{decrypted_canvas_key: "data:image/png;base64,..."}` via 5-tier fallback.
///
/// `profile_id` is the seed: callers should pass [`canvas_seed_for`]`(profile, id)`.
pub fn build_intelligent_canvas_dict(
    c_db_path: Option<&Path>,
    profile_id: &str,
    os_family: &str,
    browser_product: &str,
    gpu_vendor: &str,
    gpu_renderer: &str,
) -> HashMap<String, String> {
    let Some(path) = c_db_path.filter(|p| p.exists()) else {
        return HashMap::new();
    };
    let Ok(canvas_keys) = load_decrypted_canvases(path) else {
        return HashMap::new();
    };
    let Ok(con) = open_ro(path) else {
        return HashMap::new();
    };

    let mut tiers: Vec<(&str, Vec<String>)> = Vec::new();
    if !os_family.is_empty()
        && !browser_product.is_empty()
        && !gpu_vendor.is_empty()
        && !gpu_renderer.is_empty()
    {
        tiers.push((
            "v.OsFamily = ? AND v.BrowserProduct = ? AND v.GpuVendor = ? AND v.GpuRenderer = ?",
            vec![
                os_family.into(),
                browser_product.into(),
                gpu_vendor.into(),
                gpu_renderer.into(),
            ],
        ));
    }
    if !os_family.is_empty() && !browser_product.is_empty() && !gpu_vendor.is_empty() {
        tiers.push((
            "v.OsFamily = ? AND v.BrowserProduct = ? AND v.GpuVendor = ?",
            vec![os_family.into(), browser_product.into(), gpu_vendor.into()],
        ));
    }
    if !os_family.is_empty() && !browser_product.is_empty() {
        tiers.push((
            "v.OsFamily = ? AND v.BrowserProduct = ?",
            vec![os_family.into(), browser_product.into()],
        ));
    }
    if !os_family.is_empty() {
        tiers.push(("v.OsFamily = ?", vec![os_family.into()]));
    }
    if !browser_product.is_empty() {
        tiers.push(("v.BrowserProduct = ?", vec![browser_product.into()]));
    }
    tiers.push(("1=1", vec![]));

    let seed_hash = Sha256::digest(profile_id.as_bytes());
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_hash);
    let mut rng = StdRng::from_seed(seed);

    let mut selected: BTreeMap<i64, i64> = BTreeMap::new();
    for (where_sql, params) in tiers {
        let sql = format!(
            "SELECT vc.CanvasId, vc.ToDataUrlId \
             FROM VisitorCanvases vc \
             INNER JOIN Visitors v ON vc.VisitorId = v.Id \
             WHERE {where_sql} \
             GROUP BY vc.CanvasId, vc.ToDataUrlId"
        );
        if let Ok(mut stmt) = con.prepare(&sql) {
            // Use BTreeMap + sorted candidate IDs so seeded Intelligent Canvas is 100% deterministic
            // across process restarts (never affected by HashMap random SipHash iteration order!).
            let mut by_cid: BTreeMap<i64, Vec<i64>> = BTreeMap::new();
            if let Ok(mut rows) = stmt.query(params_from_iter(params.iter())) {
                while let Ok(Some(row)) = rows.next() {
                    if let (Ok(cid), Ok(tdid)) = (row.get::<_, i64>(0), row.get::<_, i64>(1)) {
                        if !selected.contains_key(&cid) {
                            by_cid.entry(cid).or_default().push(tdid);
                        }
                    }
                }
            }
            for (cid, mut tdids) in by_cid {
                if !tdids.is_empty() {
                    tdids.sort_unstable();
                    tdids.dedup();
                    let pick = tdids[rng.gen_range(0..tdids.len())];
                    selected.insert(cid, pick);
                }
            }
        }
        if selected.len() >= canvas_keys.len() {
            break;
        }
    }

    let mut url_ids: Vec<i64> = selected.values().copied().collect();
    url_ids.sort_unstable();
    url_ids.dedup();

    let mut data_urls: HashMap<i64, String> = HashMap::new();
    let b64 = base64::engine::general_purpose::STANDARD;
    for chunk in url_ids.chunks(500) {
        let ph = vec!["?"; chunk.len()].join(",");
        let sql = format!("SELECT Id, Value FROM ToDataUrls WHERE Id IN ({ph})");
        if let Ok(mut stmt) = con.prepare(&sql) {
            if let Ok(mut rows) = stmt.query(params_from_iter(chunk.iter())) {
                while let Ok(Some(row)) = rows.next() {
                    if let (Ok(tdid), Ok(val)) = (row.get::<_, i64>(0), row.get::<_, Vec<u8>>(1)) {
                        data_urls.insert(
                            tdid,
                            format!("data:image/png;base64,{}", b64.encode(&val)),
                        );
                    }
                }
            }
        }
    }

    let mut result = HashMap::with_capacity(selected.len());
    for (cid, tdid) in selected {
        if let (Some(k), Some(v)) = (canvas_keys.get(&cid), data_urls.get(&tdid)) {
            result.insert(k.clone(), v.clone());
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xor_roundtrip() {
        let msg = br#"{"osFamily":"macos","intelligentCanvas":true}"#;
        let enc = xor_crypt(msg);
        assert_ne!(enc, msg);
        assert_eq!(xor_crypt(&enc), msg);
    }

    #[test]
    fn test_real_cdb_if_present() {
        let path = Path::new(r"D:\Program Files\Kameleo\c.db");
        if path.exists() {
            let visitors = load_visitor_catalog(path);
            assert!(visitors.len() > 100, "expected visitors from c.db");
            let canvases = load_decrypted_canvases(path).unwrap();
            assert!(canvases.len() > 500, "expected decrypted canvas keys");
            let ic1 = build_intelligent_canvas_dict(
                Some(path),
                "00000000-0000-0000-0000-000000000001",
                "windows",
                "chrome",
                "",
                "",
            );
            let ic2 = build_intelligent_canvas_dict(
                Some(path),
                "00000000-0000-0000-0000-000000000001",
                "windows",
                "chrome",
                "",
                "",
            );
            assert!(ic1.len() > 500, "expected synthesized IC dictionary");
            assert_eq!(ic1, ic2, "Intelligent Canvas must be 100% deterministic across calls");
        }
    }
}

#[cfg(test)]
mod canvas_seed_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_canvas_seed_for_prefers_valid_stored_seed() {
        let id = "1b2efdca-0000-4000-8000-000000000000";
        // No stored seed: fall back to the profile id (existing profiles keep their canvas).
        assert_eq!(canvas_seed_for(&json!({"id": id}), id), id);
        // Valid stored seed wins (imported profile keeps the original identity's canvas).
        let orig = "6412d052-0000-4000-8000-000000000000";
        assert_eq!(canvas_seed_for(&json!({"id": id, "canvasSeed": orig}), id), orig);
        assert_eq!(canvas_seed_for(&json!({"canvasSeed": format!("  {orig} ")}), id), orig);
        // Invalid stored seeds are ignored.
        for bad in [json!(""), json!("   "), json!(42), json!(null), json!("a\u{0}b"), json!("x".repeat(129))] {
            assert_eq!(canvas_seed_for(&json!({"canvasSeed": bad}), id), id, "bad seed {bad} must be ignored");
        }
        assert_eq!(sanitize_canvas_seed(&"y".repeat(128)).as_deref(), Some("y".repeat(128).as_str()));
    }

    #[test]
    fn test_canvas_seed_drives_ic_determinism_if_cdb_present() {
        let path = Path::new(r"D:\Program Files\Kameleo\c.db");
        if !path.exists() {
            return;
        }
        let orig = json!({"id": "6412d052-aaaa-4000-8000-000000000000"});
        let imported = json!({"id": "1b2efdca-bbbb-4000-8000-000000000000", "canvasSeed": "6412d052-aaaa-4000-8000-000000000000"});
        let a = build_intelligent_canvas_dict(Some(path), &canvas_seed_for(&orig, "6412d052-aaaa-4000-8000-000000000000"), "windows", "chrome", "", "");
        let b = build_intelligent_canvas_dict(Some(path), &canvas_seed_for(&imported, "1b2efdca-bbbb-4000-8000-000000000000"), "windows", "chrome", "", "");
        assert_eq!(a, b, "imported profile with canvasSeed must reproduce the original canvas dictionary");
    }

    fn make_synthetic_cdb(path: &Path, gpu_renderer: &str) {
        let con = Connection::open(path).unwrap();
        con.execute_batch(
            "CREATE TABLE Canvases (Id INTEGER PRIMARY KEY, Key BLOB NOT NULL);
             CREATE TABLE Visitors (Id INTEGER PRIMARY KEY, OsFamily TEXT, BrowserProduct TEXT, GpuVendor TEXT, GpuRenderer TEXT);
             CREATE TABLE VisitorCanvases (VisitorId INTEGER, CanvasId INTEGER, ToDataUrlId INTEGER);
             CREATE TABLE ToDataUrls (Id INTEGER PRIMARY KEY, Value BLOB);",
        )
        .unwrap();
        con.execute(
            "INSERT INTO Visitors (Id, OsFamily, BrowserProduct, GpuVendor, GpuRenderer) VALUES (1, 'windows', 'chrome', 'NVIDIA', ?1)",
            [gpu_renderer],
        )
        .unwrap();
    }

    #[test]
    fn test_validate_cdb_and_cache_invalidation_and_ver_sidecar() {
        let tmp = std::env::temp_dir().join(format!("km_cdb_upd_{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        let cdb = tmp.join("c.db");

        // Garbage / non-SQLite rejected
        std::fs::write(&cdb, vec![b'X'; 512]).unwrap();
        assert!(validate_cdb_file(&cdb).is_err());

        // Too small rejected
        std::fs::write(&cdb, b"SQLite format 3\0").unwrap();
        assert!(validate_cdb_file(&cdb).is_err());

        // Valid SQLite lacking required c.db tables rejected
        let wrong_db = tmp.join("wrong.db");
        {
            let con = Connection::open(&wrong_db).unwrap();
            con.execute_batch("CREATE TABLE Dummy (Id INTEGER PRIMARY KEY);").unwrap();
        }
        assert!(validate_cdb_file(&wrong_db).is_err());

        // Valid c.db accepted + cache invalidates cleanly on swap
        let _ = std::fs::remove_file(&cdb);
        make_synthetic_cdb(&cdb, "RTX 4080");
        assert_eq!(validate_cdb_file(&cdb).unwrap(), (1, 0));
        let v1 = load_visitor_catalog(&cdb);
        assert_eq!(v1.len(), 1);
        assert_eq!(v1[0].gpu_renderer, "RTX 4080");

        let cdb_v2 = tmp.join("c_v2.db");
        make_synthetic_cdb(&cdb_v2, "RTX 5090");
        std::fs::rename(&cdb_v2, &cdb).unwrap();
        // Still cached before invalidate
        assert_eq!(load_visitor_catalog(&cdb)[0].gpu_renderer, "RTX 4080");
        invalidate_cdb_caches(Some(&cdb));
        assert_eq!(load_visitor_catalog(&cdb)[0].gpu_renderer, "RTX 5090");

        // c.db.ver round-trip & invalid rejection
        assert_eq!(read_cdb_version(&cdb), None);
        write_cdb_version(&cdb, "2026.12.09").unwrap();
        assert_eq!(read_cdb_version(&cdb).as_deref(), Some("2026.12.09"));
        assert!(write_cdb_version(&cdb, "").is_err());
        assert!(write_cdb_version(&cdb, "bad\nver").is_err());
        std::fs::write(cdb_version_path(&cdb), "x".repeat(200)).unwrap();
        assert_eq!(read_cdb_version(&cdb), None);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
