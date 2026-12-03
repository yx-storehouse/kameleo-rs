//! Offline Chrome Cookie SQLite manager with Windows DPAPI + AES-256-GCM (`v10` + Chromium v24 host hash).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, bail, Result};
use base64::Engine;
use rand::RngCore;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const EPOCH_DIFF_USEC: i64 = 11_644_473_600 * 1_000_000;
/// Cap cookie expiry at 9999-12-31T23:59:59Z so `* 1000` (Firefox ms) and `* 1_000_000 + EPOCH_DIFF_USEC` (Chrome) can never overflow `i64`.
const MAX_COOKIE_EXPIRY_SECS: f64 = 253_402_300_799.0;
pub const PENDING_SESSION_COOKIES_FILE: &str = "pending_session_cookies.json";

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
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn find_firefox_cookie_db(user_data_dir: &Path) -> Option<PathBuf> {
    let p = user_data_dir.join("cookies.sqlite");
    if p.exists() {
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

fn get_db_version(con: &Connection) -> i64 {
    con.query_row("SELECT value FROM meta WHERE key='version'", [], |r| {
        let s: String = r.get(0)?;
        Ok(s.parse::<i64>().unwrap_or(0))
    })
    .unwrap_or(0)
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

pub fn list_cookies_offline(profile_dir: &Path) -> Result<Vec<Value>> {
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

    if let Some(db_path) = use_chrome_db {
        let key = read_existing_os_crypt_key(&user_data_dir);
        let con = Connection::open(db_path)?;
        con.busy_timeout(std::time::Duration::from_secs(3))?;
        let mut stmt = con.prepare(
            "SELECT host_key, name, value, encrypted_value, path, expires_utc, \
             is_secure, is_httponly, samesite FROM cookies",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let host: String = row.get(0)?;
            let name: String = row.get(1)?;
            let val: String = row.get::<_, Option<String>>(2)?.unwrap_or_default();
            let enc_val: Vec<u8> = row.get::<_, Option<Vec<u8>>>(3)?.unwrap_or_default();
            let path: String = row.get(4)?;
            let exp_utc: i64 = row.get(5)?;
            let sec: i64 = row.get(6)?;
            let http_only: i64 = row.get(7)?;
            let ss: i64 = row.get(8)?;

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
    } else if let Some(ff_db) = use_ff_db {
        let con = Connection::open(ff_db)?;
        con.busy_timeout(std::time::Duration::from_secs(3))?;
        if firefox_table_exists(&con, "moz_cookies") {
            let expiry_is_ms = firefox_user_version(&con) >= 16;
            let mut stmt = con.prepare(
                "SELECT host, name, value, path, expiry, isSecure, isHttpOnly, sameSite \
                 FROM moz_cookies",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let host: String = row.get::<_, Option<String>>(0)?.unwrap_or_default();
                let name: String = row.get::<_, Option<String>>(1)?.unwrap_or_default();
                let val: String = row.get::<_, Option<String>>(2)?.unwrap_or_default();
                let path: String = row
                    .get::<_, Option<String>>(3)?
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "/".into());
                let expiry: i64 = row.get::<_, Option<i64>>(4)?.unwrap_or(0);
                let sec: i64 = row.get::<_, Option<i64>>(5)?.unwrap_or(0);
                let http_only: i64 = row.get::<_, Option<i64>>(6)?.unwrap_or(0);
                let ss: i64 = row.get::<_, Option<i64>>(7)?.unwrap_or(3);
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
        }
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
    Ok(out)
}

pub fn add_cookies_offline(profile_dir: &Path, cookies: &[Value]) -> Result<usize> {
    let user_data_dir = profile_dir.join("browser");
    let prefers_ff = profile_prefers_firefox(profile_dir);
    let chrome_db = match prefers_ff {
        Some(true) => None,
        Some(false) | None => find_cookie_db(&user_data_dir),
    };
    if chrome_db.is_none() && prefers_ff != Some(false) {
        if let Some(ff_db) = find_firefox_cookie_db(&user_data_dir) {
            return add_cookies_offline_firefox(profile_dir, &ff_db, cookies);
        }
    }
    let Some(db_path) = chrome_db else {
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
    let key = read_existing_os_crypt_key(&user_data_dir);
    let mut con = Connection::open(db_path)?;
    con.busy_timeout(std::time::Duration::from_secs(3))?;
    let db_version = get_db_version(&con);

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

        let (plain_col, enc_val) = if let Some(ref k) = key {
            (String::new(), encrypt_v10(k, val, host, db_version)?)
        } else {
            (val.to_string(), Vec::new())
        };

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
        for key in ["priority", "sameParty", "sourceScheme", "sourcePort", "partitionKey"] {
            if let Some(val) = src.get(key) {
                if !val.is_null() {
                    obj.insert(key.into(), val.clone());
                }
            }
        }
        out.push(Value::Object(obj));
    }
    out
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

fn add_cookies_offline_firefox(profile_dir: &Path, ff_db: &Path, cookies: &[Value]) -> Result<usize> {
    let mut con = Connection::open(ff_db)?;
    con.busy_timeout(std::time::Duration::from_secs(3))?;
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
        let con = Connection::open(db_path)?;
        con.busy_timeout(std::time::Duration::from_secs(3))?;
        total += con.execute("DELETE FROM cookies WHERE is_persistent = 0 OR expires_utc = 0", [])?;
    }
    if let Some(ff_db) = find_firefox_cookie_db(&user_data_dir) {
        let con = Connection::open(ff_db)?;
        con.busy_timeout(std::time::Duration::from_secs(3))?;
        if firefox_table_exists(&con, "moz_cookies") {
            total += con.execute("DELETE FROM moz_cookies WHERE expiry IS NULL OR expiry = 0", [])?;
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
        let con = Connection::open(db_path)?;
        con.busy_timeout(std::time::Duration::from_secs(3))?;
        con.execute("DELETE FROM cookies", [])?;
    }
    if let Some(ff_db) = find_firefox_cookie_db(&user_data_dir) {
        let con = Connection::open(ff_db)?;
        con.busy_timeout(std::time::Duration::from_secs(3))?;
        if firefox_table_exists(&con, "moz_cookies") {
            con.execute("DELETE FROM moz_cookies", [])?;
        }
    }
    Ok(())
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
