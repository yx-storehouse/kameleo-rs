//! SQLite + filesystem profile store, `.kprofile.zip` export/import, and legacy `profile.bin` MessagePack importer.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Result};
use chrono::Utc;
use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};
use uuid::Uuid;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::config::EngineConfig;
use crate::fingerprint::{generate_fingerprint, infer_webgpu_from_webgl, GenerateFpParams};
use crate::kernel_mgr::detect_active_kernel_version;
use crate::runtime::{is_safe_startup_url, normalize_extra_arg};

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
    ];
    const CACHE_DIRS: &[&str] = &[
        "cache",
        "cache_data",
        "code cache",
        "gpucache",
        "grshadercache",
        "shadercache",
        "dawngraphitecache",
        "dawnwebgpucache",
        "no_vary_search",
        "cachestorage",
        "crashpad",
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
        0xC7 | 0xC8 => {
            let (ln, et) = if b == 0xC7 {
                let hdr = take_slice(data, &mut pos, 2)?;
                (hdr[0] as usize, hdr[1] as i8)
            } else {
                let hdr = take_slice(data, &mut pos, 3)?;
                (u16::from_be_bytes([hdr[0], hdr[1]]) as usize, hdr[2] as i8)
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
                .filter_map(normalize_extra_arg)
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
                .filter(|bm| {
                    bm.get("url")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .map(|u| {
                            let low = u.to_ascii_lowercase();
                            low.starts_with("http://") || low.starts_with("https://")
                        })
                        .unwrap_or(false)
                })
                .cloned()
                .collect();
            bs.insert("bookmarks".into(), Value::Array(safe_bms));
        }
    }
}

/// Skip dangerous Chrome extension / preference paths when extracting untrusted `.kprofile.zip` archives,
/// including Windows NTFS trailing-dot / trailing-space evasion tricks (`Preferences.`, `Extensions.`).
fn is_dangerous_browser_zip_path(enclosed: &Path) -> bool {
    for comp in enclosed.components().skip(1) {
        if let Some(seg) = comp.as_os_str().to_str() {
            // Windows Win32 silently strips trailing dots/spaces -> reject such segments outright
            if seg.ends_with('.') || seg.ends_with(' ') {
                return true;
            }
            let low = seg.trim().trim_end_matches(['.', ' ']).to_ascii_lowercase();
            if matches!(
                low.as_str(),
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
                    | "web applications"
                    | "nativemessaginghosts"
                    | "preferences"
                    | "secure preferences"
            ) {
                return true;
            }
        }
    }
    false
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
    normalize_profile_payload_with_version(payload, c_db_path, existing, 156, "156.0.8078.36")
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

    let fp_in = payload
        .get("fingerprint")
        .filter(|v| v.is_object())
        .or_else(|| existing.and_then(|e| e.get("fingerprint")));

    let os_family = payload
        .get("osFamily")
        .and_then(Value::as_str)
        .or_else(|| fp_in.and_then(|f| f.pointer("/os/family").and_then(Value::as_str)))
        .unwrap_or("windows");
    let device_type = payload
        .get("deviceType")
        .and_then(Value::as_str)
        .or_else(|| fp_in.and_then(|f| f.pointer("/device/type").and_then(Value::as_str)))
        .unwrap_or("desktop");
    let browser_product = payload
        .get("browserProduct")
        .and_then(Value::as_str)
        .or_else(|| fp_in.and_then(|f| f.pointer("/browser/product").and_then(Value::as_str)))
        .unwrap_or("chrome");

    let fp = if let Some(raw_fp) = fp_in {
        if let Some(raw_ua) = raw_fp.get("userAgent").and_then(Value::as_str) {
            let mut gen = generate_fingerprint(
                None,
                GenerateFpParams {
                    device_type: raw_fp.pointer("/device/type").and_then(Value::as_str).unwrap_or(device_type).into(),
                    os_family: raw_fp.pointer("/os/family").and_then(Value::as_str).unwrap_or(os_family).into(),
                    browser_product: raw_fp.pointer("/browser/product").and_then(Value::as_str).unwrap_or(browser_product).into(),
                    major_version: raw_fp.pointer("/browser/major").and_then(Value::as_u64).unwrap_or(default_major as u64) as u32,
                    full_version: raw_fp.pointer("/browser/version").and_then(Value::as_str).unwrap_or(default_full_ver).into(),
                    ..Default::default()
                },
            );
            gen["userAgent"]["full"] = json!(raw_ua);
            gen["userAgent"]["reduced"] = json!(raw_ua);
            for k in ["id", "version", "device", "os", "browser", "webglMeta", "fonts"] {
                if let Some(v) = raw_fp.get(k) {
                    gen[k] = v.clone();
                }
            }
            gen
        } else {
            raw_fp.clone()
        }
    } else {
        let req_major = payload
            .get("browserMajor")
            .and_then(Value::as_u64)
            .map(|v| v as u32)
            .unwrap_or(default_major);
        let req_full = if req_major == default_major {
            default_full_ver.to_string()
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
                language: payload.get("language").and_then(Value::as_str).unwrap_or("en-US").into(),
                timezone: payload.get("timezone").and_then(Value::as_str).unwrap_or("America/New_York").into(),
                ..Default::default()
            },
        )
    };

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
        "webgl": "noise",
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
    let merged_spoof = deep_merge_objects(
        deep_merge_objects(spoof_defaults, existing.and_then(|e| e.get("spoofing"))),
        payload.get("spoofing"),
    );

    let proxy_defaults = json!({
        "scheme": "none",
        "host": "",
        "port": 0,
        "username": "",
        "password": "",
        "useLocalTunnel": true,
        "webrtcSocks5Udp": true
    });
    let merged_proxy = deep_merge_objects(
        deep_merge_objects(proxy_defaults, existing.and_then(|e| e.get("proxy"))),
        payload.get("proxy"),
    );

    let browser_defaults = json!({
        "kernelId": "",
        "startPage": "about:blank",
        "headless": false,
        "passwordManager": "enabled",
        "arguments": [],
        "extensions": [],
        "preferences": {}
    });
    let merged_browser = deep_merge_objects(
        deep_merge_objects(browser_defaults, existing.and_then(|e| e.get("browserSettings"))),
        payload.get("browserSettings"),
    );

    let now = now_iso();
    let short_id: String = pid.chars().take(6).collect();
    let name = payload
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| existing.and_then(|e| e.get("name").and_then(Value::as_str)))
        .map(String::from)
        .unwrap_or_else(|| format!("Profile-{short_id}"));
    let folder = payload
        .get("folder")
        .and_then(Value::as_str)
        .or_else(|| existing.and_then(|e| e.get("folder").and_then(Value::as_str)))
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

    pub fn list_profiles(&self, query: &str, folder: &str, tag: &str) -> Result<Vec<Value>> {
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
            if !fl.is_empty() && fl != "ALL" {
                if item.get("folder").and_then(Value::as_str).unwrap_or("Default") != fl {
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
        let kernel_id = payload.pointer("/browserSettings/kernelId").and_then(Value::as_str);
        let (k_major, k_full) = detect_active_kernel_version(&self.config, kernel_id);
        let prof = normalize_profile_payload_with_version(
            payload,
            self.config.c_db_path.as_deref(),
            None,
            k_major,
            &k_full,
        );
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
        if let Err(err) = (|| -> Result<()> {
            fs::create_dir_all(pdir.join("browser").join("Default"))?;
            fs::write(pdir.join("profile.json"), serde_json::to_string_pretty(&prof)?)?;
            Ok(())
        })() {
            let _ = con.execute("DELETE FROM profiles WHERE id = ?1", params![pid]);
            return Err(err);
        }
        Ok(prof)
    }

    pub fn update_profile(&self, profile_id: &str, payload: &Value) -> Result<Option<Value>> {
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
        let (k_major, k_full) = detect_active_kernel_version(&self.config, kernel_id);
        let prof = normalize_profile_payload_with_version(
            &merged,
            self.config.c_db_path.as_deref(),
            Some(&existing),
            k_major,
            &k_full,
        );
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
        let src_browser = self.profile_dir(profile_id)?.join("browser");
        let dst_browser = self.profile_dir(&new_id)?.join("browser");
        if src_browser.exists() {
            let _ = fs::remove_dir_all(&dst_browser);
            copy_dir_recursive(&src_browser, &dst_browser)?;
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
                            let _ = zw.start_file(arc, opts);
                            let _ = zw.write_all(&bytes);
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
            serde_json::from_str(&s)?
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
            let skip_files = ["Lock", "lockfile", "SingletonLock", "SingletonCookie", "SingletonSocket"];
            for i in 0..za.len() {
                let file = za.by_index(i)?;
                let name = file.name().to_string();
                if file.is_symlink() {
                    bail!("Symlink entries are not permitted in profile archives: {name}");
                }
                if file.is_dir() || name == "profile.json" {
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
                    .map(|f| skip_files.contains(&f))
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
            let br_prod = match br_num { 1 => "firefox", 2 => "edge", 3 => "safari", _ => "chrome" };
            let dev_t = if dt_num == 1 { "mobile" } else { "desktop" };
            let major = fp_raw.pointer("/Browser/Major").and_then(Value::as_u64).unwrap_or(156) as u32;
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
            if let Some(ua) = fp_raw.get("UserAgent").and_then(Value::as_str) {
                gen_fp["userAgent"]["full"] = json!(ua);
                gen_fp["userAgent"]["reduced"] = json!(ua);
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
                    "startPage": val.get("StartPage").and_then(Value::as_str).unwrap_or("about:blank"),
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
}
