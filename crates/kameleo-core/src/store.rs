//! SQLite + filesystem profile store, `.kprofile.zip` export/import, and legacy `profile.bin` MessagePack importer.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Result};
use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::config::EngineConfig;
use crate::fingerprint::{generate_fingerprint, infer_webgpu_from_webgl, GenerateFpParams};
use crate::kernel_mgr::detect_active_kernel_version_for_product;
use crate::runtime::{
    is_blocked_extra_arg, is_safe_proxy_host, is_safe_startup_url, is_valid_proxy_scheme,
    normalize_extra_arg, normalize_firefox_extra_arg,
};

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
    while let Some(Ok(entry)) = it.next() {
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

fn sanitize_imported_profile(prof: &mut Value) {
    let top_bp = prof
        .get("browserProduct")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let fp_bp = prof
        .pointer("/fingerprint/browser/product")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    // Treat as Firefox whenever EITHER top-level `browserProduct` OR `fingerprint.browser.product`
    // specifies Firefox (prevents priority-mismatch bypasses in crafted profile.json!).
    let is_firefox = top_bp
        .map(|s| s.eq_ignore_ascii_case("firefox"))
        .unwrap_or(false)
        || fp_bp
            .map(|s| s.eq_ignore_ascii_case("firefox"))
            .unwrap_or(false);
    if let Some(bs) = prof
        .get_mut("browserSettings")
        .and_then(Value::as_object_mut)
    {
        // Never allow an untrusted .kprofile.zip to load host/UNC extensions or plant custom Preferences
        bs.insert("extensions".into(), json!([]));
        bs.insert("preferences".into(), json!({}));

        if let Some(args) = bs.get("arguments").and_then(Value::as_array) {
            let safe_args: Vec<Value> = args
                .iter()
                .filter_map(Value::as_str)
                .filter_map(|a| {
                    if is_firefox {
                        normalize_firefox_extra_arg(a).filter(|fa| !is_blocked_extra_arg(fa))
                    } else {
                        normalize_extra_arg(a)
                    }
                })
                .map(Value::String)
                .collect();
            bs.insert("arguments".into(), Value::Array(safe_args));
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
        if let Some(seg) = comp.as_os_str().to_str() {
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
    }

    let now = now_iso();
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
        "createdAt" | "updatedAt" | "browser.major" | "browserMajor" | "proxy.extra.port" | "proxy.port" | "proxyPort"
    )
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
        if is_range_column(col) && arr.len() == 2 && (arr[0].is_null() || arr[1].is_null() || arr[0].is_number() || arr[1].is_number() || col == "createdAt" || col == "updatedAt") {
            if col == "createdAt" || col == "updatedAt" {
                let cur = extract_profile_col_str(item, col);
                if let Some(min_s) = arr[0].as_str().filter(|s| !s.is_empty()) {
                    if cur.as_str() < min_s {
                        return false;
                    }
                }
                if let Some(max_s) = arr[1].as_str().filter(|s| !s.is_empty()) {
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
        let con = self.connect()?;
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
        Ok(())
    }

    pub fn profile_dir(&self, profile_id: &str) -> Result<PathBuf> {
        // Strict ID validation (never silently strip characters which could collide with another profile!)
        if profile_id.is_empty()
            || profile_id.len() > 64
            || !profile_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            bail!("Invalid profile ID: must be 1..64 ASCII alphanumeric, '-' or '_' characters");
        }
        Ok(self.config.profiles_dir.join(profile_id))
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
        let mut stmt = con.prepare("SELECT data_json FROM profiles ORDER BY created_at DESC")?;
        let mut rows = stmt.query([])?;
        let ql = query.trim().to_ascii_lowercase();
        let fl = folder.trim();
        let tl = tag.trim().to_ascii_lowercase();
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let raw: String = row.get(0)?;
            let Ok(item) = serde_json::from_str::<Value>(&raw) else {
                continue;
            };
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
        let con = self.connect()?;
        let mut stmt = con.prepare("SELECT data_json FROM profiles WHERE id = ?1")?;
        let mut rows = stmt.query(params![profile_id])?;
        if let Some(row) = rows.next()? {
            let raw: String = row.get(0)?;
            return Ok(Some(serde_json::from_str(&raw)?));
        }
        Ok(None)
    }

    pub fn create_profile(&self, payload: &Value) -> Result<Value> {
        validate_profile_input(payload)?;
        let kernel_id = payload.pointer("/browserSettings/kernelId").and_then(Value::as_str);
        let browser_product = payload
            .get("browserProduct")
            .and_then(Value::as_str)
            .or_else(|| payload.pointer("/fingerprint/browser/product").and_then(Value::as_str))
            .unwrap_or("chrome");
        let (k_major, k_full) =
            detect_active_kernel_version_for_product(&self.config, browser_product, kernel_id);
        let prof = normalize_profile_payload_with_version(
            payload,
            self.config.c_db_path.as_deref(),
            None,
            k_major,
            &k_full,
        );
        validate_effective_proxy(&prof["proxy"])?;
        let pid = prof["id"].as_str().unwrap();
        let pdir = self.profile_dir(pid)?;
        // Insert into SQLite FIRST so duplicate/invalid IDs fail cleanly before touching disk!
        let con = self.connect()?;
        con.execute(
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
        )?;
        let is_ff = prof
            .pointer("/fingerprint/browser/product")
            .and_then(Value::as_str)
            .map(|s| s.eq_ignore_ascii_case("firefox"))
            .unwrap_or(false);
        if let Err(err) = (|| -> Result<()> {
            if is_ff {
                fs::create_dir_all(pdir.join("browser"))?;
            } else {
                fs::create_dir_all(pdir.join("browser").join("Default"))?;
            }
            fs::write(pdir.join("profile.json"), serde_json::to_string_pretty(&prof)?)?;
            Ok(())
        })() {
            let _ = con.execute("DELETE FROM profiles WHERE id = ?1", params![pid]);
            return Err(err);
        }
        Ok(prof)
    }

    pub fn update_profile(&self, profile_id: &str, payload: &Value) -> Result<Option<Value>> {
        validate_profile_input(payload)?;
        let Some(existing) = self.get_profile(profile_id)? else {
            return Ok(None);
        };
        let mut merged = payload.clone();
        if let Some(obj) = merged.as_object_mut() {
            obj.insert("id".into(), Value::String(profile_id.into()));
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
        let pdir = self.profile_dir(profile_id)?;
        fs::create_dir_all(&pdir)?;
        fs::write(pdir.join("profile.json"), serde_json::to_string_pretty(&prof)?)?;

        let con = self.connect()?;
        con.execute(
            "UPDATE profiles SET name=?1, folder=?2, tags_json=?3, notes=?4, data_json=?5, updated_at=?6 WHERE id=?7",
            params![
                prof["name"].as_str().unwrap_or(""),
                prof["folder"].as_str().unwrap_or("Default"),
                serde_json::to_string(&prof["tags"])?,
                prof["notes"].as_str().unwrap_or(""),
                serde_json::to_string(&prof)?,
                prof["updatedAt"].as_str().unwrap_or(""),
                profile_id,
            ],
        )?;
        Ok(Some(prof))
    }

    pub fn delete_profile(&self, profile_id: &str) -> Result<bool> {
        let con = self.connect()?;
        let affected = con.execute("DELETE FROM profiles WHERE id = ?1", params![profile_id])?;
        if let Ok(pdir) = self.profile_dir(profile_id) {
            let _ = fs::remove_dir_all(pdir);
        }
        Ok(affected > 0)
    }

    pub fn duplicate_profile(&self, profile_id: &str, new_name: Option<&str>) -> Result<Option<Value>> {
        let Some(mut clone) = self.get_profile(profile_id)? else {
            return Ok(None);
        };
        let new_id = Uuid::new_v4().to_string();
        let src_name = clone["name"].as_str().unwrap_or("Profile").to_string();
        let now = now_iso();
        clone["id"] = json!(new_id);
        clone["name"] = json!(new_name.unwrap_or(&format!("{src_name} (Copy)")));
        clone["createdAt"] = json!(now);
        clone["updatedAt"] = json!(now);

        let created = self.create_profile(&clone)?;
        let src_dir = self.profile_dir(profile_id)?;
        let dst_dir = self.profile_dir(&new_id)?;
        let src_browser = src_dir.join("browser");
        let dst_browser = dst_dir.join("browser");
        if src_browser.exists() {
            let _ = fs::remove_dir_all(&dst_browser);
            copy_dir_recursive(&src_browser, &dst_browser)?;
        }
        let src_pending = src_dir.join(crate::cookies::PENDING_SESSION_COOKIES_FILE);
        if src_pending.is_file() {
            let _ = fs::create_dir_all(&dst_dir);
            let _ = fs::copy(&src_pending, dst_dir.join(crate::cookies::PENDING_SESSION_COOKIES_FILE));
        }
        Ok(Some(created))
    }

    pub fn export_profile_zip_bytes(&self, profile_id: &str) -> Result<Vec<u8>> {
        let prof = self
            .get_profile(profile_id)?
            .ok_or_else(|| anyhow!("Profile {profile_id} not found"))?;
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

            let browser_dir = pdir.join("browser");
            if browser_dir.exists() {
                let mut it = WalkDir::new(&browser_dir).into_iter();
                while let Some(Ok(entry)) = it.next() {
                    let Ok(rel_browser) = entry.path().strip_prefix(&browser_dir) else {
                        continue;
                    };
                    if !rel_browser.as_os_str().is_empty()
                        && is_disposable_browser_cache_path(rel_browser)
                    {
                        if entry.file_type().is_dir() {
                            it.skip_current_dir();
                        }
                        continue;
                    }
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    if let Ok(rel) = entry.path().strip_prefix(&pdir) {
                        let arc = rel.to_string_lossy().replace('\\', "/");
                        if let Ok(bytes) = fs::read(entry.path()) {
                            zw.start_file(arc, opts)?;
                            zw.write_all(&bytes)?;
                        }
                    }
                }
            }
            zw.finish()?;
        }
        Ok(cursor.into_inner())
    }

    pub fn import_profile_zip_bytes(&self, zip_bytes: &[u8]) -> Result<Value> {
        const MAX_ENTRIES: usize = 20_000;
        const MAX_PROFILE_JSON_BYTES: u64 = 4 * 1024 * 1024; // 4 MB
        const MAX_TOTAL_UNCOMPRESSED: u64 = 512 * 1024 * 1024; // 512 MB zip-bomb cap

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
        let new_id = Uuid::new_v4().to_string();
        let now = now_iso();
        prof["id"] = json!(new_id);
        prof["createdAt"] = json!(now);
        prof["updatedAt"] = json!(now);
        sanitize_imported_profile(&mut prof);

        let created = self.create_profile(&prof)?;
        let extract_res: Result<()> = (|| {
            let pdir = self.profile_dir(&new_id)?.canonicalize()?;
            let mut total_written: u64 = 0;
            let skip_files_low = [
                "lock",
                "lockfile",
                "singletonlock",
                "singletoncookie",
                "singletonsocket",
                "parent.lock",
                ".parentlock",
            ];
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
                // Only permit extraction under `browser/` so untrusted zips cannot plant `opts`/`ic` or arbitrary root files!
                let mut comps = enclosed.components();
                if comps.next().and_then(|c| c.as_os_str().to_str()) != Some("browser") {
                    continue;
                }
                if is_dangerous_browser_zip_path(&enclosed) {
                    continue;
                }
                if enclosed
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|f| skip_files_low.contains(&f.to_ascii_lowercase().as_str()))
                    .unwrap_or(false)
                {
                    continue;
                }
                let target = pdir.join(&enclosed);
                if !target.starts_with(&pdir) {
                    bail!("Zip path escapes profile directory: {name}");
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                // Sanitize `browser/Local State`: retain ONLY `os_crypt` (for same-machine DPAPI cookie
                // decryption) and strip dangerous settings like `dns_over_https` or `browser.enabled_labs_experiments`.
                if is_browser_local_state_path(&enclosed) {
                    let mut raw_ls = Vec::new();
                    let mut limited = file.take(4 * 1024 * 1024 + 1);
                    limited.read_to_end(&mut raw_ls)?;
                    if let Ok(ls_val) = serde_json::from_slice::<Value>(&raw_ls) {
                        if let Some(os_crypt) = ls_val.get("os_crypt").filter(|v| v.is_object()) {
                            let safe_ls = serde_json::to_vec(&json!({ "os_crypt": os_crypt }))?;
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
            Ok(())
        })();

        if let Err(err) = extract_res {
            let _ = self.delete_profile(&new_id);
            return Err(err);
        }
        Ok(created)
    }

    pub fn import_from_legacy_kameleo(&self) -> Result<Vec<Value>> {
        let Some(ws) = self.config.kameleo_legacy_workspace.as_ref().filter(|p| p.exists()) else {
            return Ok(Vec::new());
        };
        let existing_profiles = self.list_profiles("", "", "").unwrap_or_default();
        let mut seen_legacy_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut seen_imported_names: std::collections::HashSet<String> = std::collections::HashSet::new();
        for p in &existing_profiles {
            if let Some(lid) = p.get("legacySourceId").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                seen_legacy_ids.insert(lid.to_string());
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
            let target_name = format!(
                "{} [Imported]",
                val.get("Name").and_then(Value::as_str).unwrap_or("Legacy")
            );
            if (!legacy_source_id.is_empty() && seen_legacy_ids.contains(&legacy_source_id))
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

            let payload = json!({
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
                    "timezone": {"mode": if tz_num == 1 { "manual" } else { "automatic" }, "value": tz_val},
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

            if let Ok(created) = self.create_profile(&payload) {
                if let Some(parent) = entry.path().parent() {
                    let src_b = parent.join("browser");
                    if src_b.exists() {
                        if let Ok(dst_b) = self.profile_dir(created["id"].as_str().unwrap()) {
                            let dst_browser = dst_b.join("browser");
                            let _ = fs::remove_dir_all(&dst_browser);
                            let _ = copy_dir_recursive(&src_b, &dst_browser);
                        }
                    }
                }
                if !legacy_source_id.is_empty() {
                    seen_legacy_ids.insert(legacy_source_id);
                }
                seen_imported_names.insert(target_name);
                imported.push(created);
            }
        }
        Ok(imported)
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
        assert_eq!(imp.pointer("/browserSettings/arguments").unwrap(), &json!(["--mute-audio"]));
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
            zw.start_file("browser/cookies.sqlite", opts).unwrap();
            zw.write_all(b"SAFE_STATE").unwrap();
            zw.finish().unwrap();
        }
        let imp_ff = store.import_profile_zip_bytes(&ff_zip.into_inner()).unwrap();
        assert_eq!(
            imp_ff.pointer("/browserSettings/arguments").unwrap(),
            &json!(["--mute-audio"]),
            "Firefox ZIP import must use Firefox CLI sanitizer"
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
}
