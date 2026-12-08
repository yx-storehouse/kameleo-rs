//! Non-secret SQLite UI state persistence (`ui_state` singleton row) and strict server-side secret guard.
//!
//! Child module of [`super`] (`store.rs`), sharing `ProfileStore::connect()` (`busy_timeout = 15s`,
//! WAL mode, `synchronous = NORMAL`). Secrets (passwords, 2FA seeds, proxy rotation URLs, API tokens,
//! `vault.bin` epoch, etc.) MUST live strictly in the DPAPI-encrypted vault (`/api/vault`) and are
//! hard-rejected here without ever echoing or logging the rejected value.

use std::fmt::{self, Write as _};
use std::net::Ipv6Addr;

use chrono::DateTime;
use reqwest::Url;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{now_iso, ProfileStore};

/// Maximum accepted raw request body and canonicalized `data_json` byte size (4 MiB).
pub const UI_STATE_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum JSON container (`Object` / `Array`) nesting depth inside `data` (root `data` = depth 1).
pub const UI_STATE_MAX_JSON_DEPTH: usize = 32;
/// Maximum character length of a stored `epoch` or wire `baseRev`.
pub const UI_STATE_ID_MAX_CHARS: usize = 128;

const UI_STATE_REV_HEX_LEN: usize = 32;
const UI_STATE_MAX_VAULT_MARKS: usize = 8192;
const UI_STATE_MAX_MARK_ID_BYTES: usize = 512;
const UI_STATE_MAX_MARK_JSON_BYTES: usize = 4096;

const REASON_SECRET_FIELD: &str = "secrets must be stored in /api/vault only";
const REASON_PROXY_PASSWORD: &str = "proxy password must be stored in /api/vault only";
const REASON_PROXY_REFRESH_URL: &str = "proxy refresh URL must be stored in /api/vault only";
const REASON_OTPAUTH: &str = "TOTP otpauth URI must be stored in /api/vault only";

const UI_STATE_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS ui_state (\
    id         INTEGER PRIMARY KEY CHECK (id = 1),\
    version    INTEGER NOT NULL CHECK (version >= 1),\
    epoch      TEXT    NOT NULL,\
    rev        TEXT    NOT NULL,\
    data_json  TEXT    NOT NULL,\
    updated_at TEXT    NOT NULL\
);";

/// Normalized (`_` and `-` stripped, lowercased) object keys forbidden anywhere inside `data`.
const SECRET_KEY_DENYLIST: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "proxypassword",
    "secret",
    "secret2fa",
    "totpsecret",
    "otpsecret",
    "refreshurl",
    "proxyrefreshurl",
    "rotationurl",
    "apikey",
    "apitoken",
    "accesstoken",
    "refreshtoken",
    "bearertoken",
    "updatetoken",
    "privatekey",
    "passphrase",
    "authorization",
    "authheader",
    "vaultepoch",
    "vaultdata",
    "vaulttombsfp",
];

const VALID_MARK_KINDS: &[&str] = &["acct", "pool", "pmeta", "qp", "snap"];
const VALID_MARK_FIELDS: &[&str] = &[
    "password",
    "secret2fa",
    "refreshUrl",
    "proxyPassword",
    "proxyRefreshUrl",
];

/// Persisted singleton UI state document returned by `GET /api/ui-state`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiStateDoc {
    pub version: u64,
    pub epoch: Option<String>,
    pub rev: Option<String>,
    pub data: Map<String, Value>,
    pub updated_at: Option<String>,
}

impl UiStateDoc {
    fn empty() -> Self {
        Self {
            version: 0,
            epoch: None,
            rev: None,
            data: Map::new(),
            updated_at: None,
        }
    }
}

/// Optional `baseRev` CAS precondition on `PUT /api/ui-state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiStateBaseRev {
    /// `baseRev` omitted -> check `baseVersion` only.
    Any,
    /// `baseRev: null` -> row must not exist (`version == 0`).
    Empty,
    /// `baseRev: "<32-hex>"` -> exact match required.
    Is(String),
}

impl UiStateBaseRev {
    fn matches(&self, current: Option<&str>) -> bool {
        match self {
            UiStateBaseRev::Any => true,
            UiStateBaseRev::Empty => current.is_none(),
            UiStateBaseRev::Is(want) => current == Some(want.as_str()),
        }
    }
}

/// Metadata returned on a successful `PUT /api/ui-state`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UiStateWrite {
    pub version: u64,
    pub epoch: String,
    pub rev: String,
    pub updated_at: String,
}

/// Error returned by [`ProfileStore::get_ui_state`], [`ProfileStore::put_ui_state`], and
/// [`sanitize_and_guard_ui_state`]. Never stores or prints rejected secret values.
#[derive(Debug)]
pub enum UiStateError {
    Conflict {
        current: u64,
        epoch: Option<String>,
        rev: Option<String>,
        updated_at: Option<String>,
    },
    /// Rejected secret field: NEVER stores the secret value!
    SecretRejected {
        path: String,
        reason: &'static str,
    },
    Invalid(String),
    TooLarge {
        limit: usize,
    },
    Corrupt(String),
    Io(String),
}

impl fmt::Display for UiStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UiStateError::Conflict { current, .. } => {
                write!(f, "ui state version conflict (current version {current})")
            }
            UiStateError::SecretRejected { path, reason } => {
                write!(f, "Secret field rejected at {path}: {reason}")
            }
            UiStateError::Invalid(msg) => f.write_str(msg),
            UiStateError::TooLarge { limit } => {
                write!(f, "UI state payload exceeds {} MiB limit", limit / (1024 * 1024))
            }
            UiStateError::Corrupt(detail) => write!(f, "UI state corrupt: {detail}"),
            UiStateError::Io(detail) => write!(f, "UI state I/O error: {detail}"),
        }
    }
}

impl std::error::Error for UiStateError {}

/// Returns `true` when `s` is exactly 32 lowercase ASCII hexadecimal characters.
pub fn is_valid_ui_state_rev(s: &str) -> bool {
    s.len() == UI_STATE_REV_HEX_LEN
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_stored_epoch(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= UI_STATE_ID_MAX_CHARS
        && !s.chars().any(char::is_control)
}

fn is_valid_stored_updated_at(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && DateTime::parse_from_rfc3339(s).is_ok()
}

fn compute_rev(data_json: &[u8]) -> String {
    let digest = Sha256::digest(data_json);
    let mut out = String::with_capacity(UI_STATE_REV_HEX_LEN);
    for b in &digest[..UI_STATE_REV_HEX_LEN / 2] {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn normalize_key(k: &str) -> String {
    k.chars()
        .filter(|c| *c != '_' && *c != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

fn is_denylisted_secret_key(k: &str) -> bool {
    let norm = normalize_key(k);
    SECRET_KEY_DENYLIST.contains(&norm.as_str())
}

fn contains_otpauth_uri(s: &str) -> bool {
    s.to_ascii_lowercase().contains("otpauth://")
}

fn is_empty_secret_placeholder(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.trim().is_empty(),
        _ => false,
    }
}

fn format_child_path(parent: &str, key: &str) -> String {
    if contains_otpauth_uri(key)
        || key.len() > 64
        || key.chars().any(char::is_control)
        || proxy_string_secret_reason(key).is_some()
    {
        return format!("{parent}.<redacted-key>");
    }
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        format!("{parent}.{key}")
    } else {
        let mut escaped = String::with_capacity(key.len());
        for ch in key.chars() {
            match ch {
                '\\' => escaped.push_str("\\\\"),
                '"' => escaped.push_str("\\\""),
                _ => escaped.push(ch),
            }
        }
        format!("{parent}[\"{escaped}\"]")
    }
}

fn contains_bracketed_refresh_url(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            if let Some(rel_end) = s[i + 1..].find(']') {
                let inner = s[i + 1..i + 1 + rel_end].trim();
                let low = inner.to_ascii_lowercase();
                if (low.starts_with("http://") && inner.len() > "http://".len())
                    || (low.starts_with("https://") && inner.len() > "https://".len())
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Strips a trailing Kameleo proxy note (` {note}`) only when `{` is preceded by ASCII whitespace.
fn strip_trailing_note(s: &str) -> &str {
    let trimmed = s.trim();
    if trimmed.ends_with('}') {
        if let Some(open) = trimmed.rfind('{') {
            if open > 0 && trimmed.as_bytes()[open - 1].is_ascii_whitespace() {
                let head = trimmed[..open].trim_end();
                if !head.is_empty() {
                    return head;
                }
            }
        }
    }
    trimmed
}

fn is_valid_port(p: &str) -> bool {
    !p.is_empty()
        && p.bytes().all(|b| b.is_ascii_digit())
        && p.parse::<u16>().is_ok_and(|n| n >= 1)
}

fn is_plausible_proxy_host(host: &str) -> bool {
    !host.is_empty()
        && !host
            .chars()
            .any(|c| c.is_ascii_whitespace() || matches!(c, '/' | '?' | '#' | '@' | ':'))
        && (host.contains('.') || host.eq_ignore_ascii_case("localhost"))
}

fn starts_with_host_port(s: &str) -> bool {
    let hostport = s
        .split(|c: char| matches!(c, '/' | '?' | '#') || c.is_ascii_whitespace())
        .next()
        .unwrap_or("");
    if let Some(after_open) = hostport.strip_prefix('[') {
        let Some(close) = after_open.find(']') else {
            return false;
        };
        let inside = &after_open[..close];
        let ip_part = inside.split_once('%').map(|(ip, _)| ip).unwrap_or(inside);
        if ip_part.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        return after_open[close + 1..]
            .strip_prefix(':')
            .is_some_and(is_valid_port);
    }
    let Some((host, port)) = hostport.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        && is_valid_port(port)
}

fn authority_has_nonempty_password(token: &str) -> bool {
    let after_scheme = match token.find("://") {
        Some(idx) => &token[idx + 3..],
        None => token,
    };
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    if let Some(at_pos) = authority.rfind('@') {
        let userinfo = &authority[..at_pos];
        if matches!(userinfo.split_once(':'), Some((_, pass)) if !pass.is_empty()) {
            return true;
        }
    }
    // Also catch unencoded `/`, `?`, or `#` inside passwords (e.g. `socks5://alice:p/ss@1.2.3.4:1080`)
    // by scanning `@` right-to-left where the suffix starts with a valid `host:port` or `[ipv6]:port`.
    for (at_pos, _) in after_scheme.rmatch_indices('@') {
        if starts_with_host_port(&after_scheme[at_pos + 1..]) {
            let userinfo = &after_scheme[..at_pos];
            if matches!(userinfo.split_once(':'), Some((_, pass)) if !pass.is_empty()) {
                return true;
            }
        }
    }
    false
}

fn url_has_nonempty_password(candidate: &str) -> bool {
    Url::parse(candidate)
        .ok()
        .and_then(|u| u.password().map(|p| !p.is_empty()))
        .unwrap_or(false)
}

/// Checks whether a proxy endpoint string embeds a password or `[http(s)://...]` refresh URL.
fn proxy_string_secret_reason(raw: &str) -> Option<&'static str> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if contains_bracketed_refresh_url(s) {
        return Some(REASON_PROXY_REFRESH_URL);
    }

    let core = strip_trailing_note(s);
    if url_has_nonempty_password(core) {
        return Some(REASON_PROXY_PASSWORD);
    }
    for tok in s.split_whitespace() {
        if tok.contains("://") && (url_has_nonempty_password(tok) || authority_has_nonempty_password(tok)) {
            return Some(REASON_PROXY_PASSWORD);
        }
    }

    if core.contains("://") || core.contains('@') {
        if authority_has_nonempty_password(core) {
            return Some(REASON_PROXY_PASSWORD);
        }
        for tok in core.split_whitespace() {
            if tok.contains('@') && authority_has_nonempty_password(tok) {
                return Some(REASON_PROXY_PASSWORD);
            }
        }
    }

    // Strip optional `scheme://` before colon-delimited checks so `socks5://host:port:user:pass`,
    // `socks4://[ipv6]:port:user:pass`, and `scheme://user:pass:host:port` are all caught.
    let body = match core.find("://") {
        Some(idx) => &core[idx + 3..],
        None => core,
    };
    let body = body.trim_end_matches('/');

    // `[ipv6]:port:user:pass` (with or without scheme).
    if let Some(after_open) = body.strip_prefix('[') {
        if let Some(close) = after_open.find(']') {
            if let Some(rest) = after_open[close + 1..].strip_prefix(':') {
                let mut parts = rest.splitn(3, ':');
                if let (Some(port), Some(_user), Some(pass)) =
                    (parts.next(), parts.next(), parts.next())
                {
                    if is_valid_port(port) && !pass.is_empty() {
                        return Some(REASON_PROXY_PASSWORD);
                    }
                }
            }
        }
        return None;
    }

    // `user:pass:[ipv6]:port` (with or without scheme).
    if let Some(open) = body.find(":[") {
        let creds = &body[..open];
        let after_open = &body[open + 2..];
        if let Some(close) = after_open.find(']') {
            if let Some(port) = after_open[close + 1..].strip_prefix(':') {
                if is_valid_port(port)
                    && matches!(creds.split_once(':'), Some((_, pass)) if !pass.is_empty())
                {
                    return Some(REASON_PROXY_PASSWORD);
                }
            }
        }
    }

    if body.parse::<Ipv6Addr>().is_ok() || DateTime::parse_from_rfc3339(body).is_ok() {
        return None;
    }

    // `host:port:user:pass` (with or without scheme; password may contain `:`).
    let mut parts = body.splitn(4, ':');
    if let (Some(host), Some(port), Some(_user), Some(pass)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    {
        if !host.is_empty()
            && !host.chars().any(char::is_whitespace)
            && is_valid_port(port)
            && !pass.is_empty()
        {
            return Some(REASON_PROXY_PASSWORD);
        }
    }

    // `user:pass:host:port` (with or without scheme; password may contain `:`).
    let mut rparts = body.rsplitn(3, ':');
    if let (Some(port), Some(host), Some(creds)) =
        (rparts.next(), rparts.next(), rparts.next())
    {
        if is_valid_port(port)
            && is_plausible_proxy_host(host)
            && !creds.contains('@')
            && !creds.starts_with("::")
            && matches!(
                creds.split_once(':'),
                Some((user, pass)) if !user.chars().any(char::is_whitespace) && !pass.is_empty()
            )
        {
            return Some(REASON_PROXY_PASSWORD);
        }
    }
    None
}

fn qp_slot_id_has_secret(id: &str) -> bool {
    if proxy_string_secret_reason(id).is_some() {
        return true;
    }
    if id.starts_with("qp-") {
        if let Some((_, endpoint)) = id.split_once(' ') {
            if proxy_string_secret_reason(endpoint).is_some() {
                return true;
            }
        }
    }
    false
}

fn sanitize_object(
    mut map: Map<String, Value>,
    path: &str,
    depth: usize,
) -> Result<Map<String, Value>, UiStateError> {
    if depth > UI_STATE_MAX_JSON_DEPTH {
        return Err(UiStateError::Invalid(format!(
            "UI state JSON nesting exceeds maximum depth of {UI_STATE_MAX_JSON_DEPTH}"
        )));
    }
    let mut keys: Vec<String> = map.keys().cloned().collect();
    keys.sort_unstable();

    let mut clean = Map::with_capacity(keys.len());
    for key in keys {
        let Some(val) = map.remove(&key) else {
            continue;
        };
        if contains_otpauth_uri(&key) {
            return Err(UiStateError::SecretRejected {
                path: format!("{path}.<redacted-key>"),
                reason: REASON_OTPAUTH,
            });
        }
        let child_path = format_child_path(path, &key);
        if is_denylisted_secret_key(&key) {
            if is_empty_secret_placeholder(&val) {
                continue;
            }
            return Err(UiStateError::SecretRejected {
                path: child_path,
                reason: REASON_SECRET_FIELD,
            });
        }
        let sanitized = sanitize_value(val, &child_path, depth)?;
        clean.insert(key, sanitized);
    }
    Ok(clean)
}

fn sanitize_array(
    arr: Vec<Value>,
    path: &str,
    depth: usize,
) -> Result<Vec<Value>, UiStateError> {
    if depth > UI_STATE_MAX_JSON_DEPTH {
        return Err(UiStateError::Invalid(format!(
            "UI state JSON nesting exceeds maximum depth of {UI_STATE_MAX_JSON_DEPTH}"
        )));
    }
    let mut clean = Vec::with_capacity(arr.len());
    for (idx, item) in arr.into_iter().enumerate() {
        let item_path = format!("{path}[{idx}]");
        clean.push(sanitize_value(item, &item_path, depth)?);
    }
    Ok(clean)
}

fn sanitize_value(val: Value, path: &str, parent_depth: usize) -> Result<Value, UiStateError> {
    match val {
        Value::Object(map) => Ok(Value::Object(sanitize_object(map, path, parent_depth + 1)?)),
        Value::Array(arr) => Ok(Value::Array(sanitize_array(arr, path, parent_depth + 1)?)),
        Value::String(s) => {
            if contains_otpauth_uri(&s) {
                return Err(UiStateError::SecretRejected {
                    path: path.to_owned(),
                    reason: REASON_OTPAUTH,
                });
            }
            Ok(Value::String(s))
        }
        other => Ok(other),
    }
}

fn check_proxy_str(val: &Value, path: String) -> Result<(), UiStateError> {
    if let Some(s) = val.as_str() {
        if let Some(reason) = proxy_string_secret_reason(s) {
            return Err(UiStateError::SecretRejected { path, reason });
        }
    }
    Ok(())
}

fn validate_proxy_fields(clean: &Map<String, Value>) -> Result<(), UiStateError> {
    if let Some(Value::Object(qp)) = clean.get("quickPrefs") {
        if let Some(px) = qp.get("proxy") {
            check_proxy_str(px, "data.quickPrefs.proxy".to_owned())?;
        }
    }

    if let Some(Value::Array(pool)) = clean.get("proxyPool") {
        for (i, item) in pool.iter().enumerate() {
            match item {
                Value::Object(obj) => {
                    for field in ["raw", "url", "endpoint", "proxy", "host"] {
                        if let Some(v) = obj.get(field) {
                            check_proxy_str(v, format!("data.proxyPool[{i}].{field}"))?;
                        }
                    }
                }
                Value::String(_) => {
                    check_proxy_str(item, format!("data.proxyPool[{i}]"))?;
                }
                _ => {}
            }
        }
    }

    if let Some(Value::Object(pmeta)) = clean.get("proxyMeta") {
        let mut pids: Vec<&str> = pmeta.keys().map(String::as_str).collect();
        pids.sort_unstable();
        for pid in pids {
            if let Some(reason) = proxy_string_secret_reason(pid) {
                return Err(UiStateError::SecretRejected {
                    path: "data.proxyMeta.<redacted-key>".to_owned(),
                    reason,
                });
            }
            let entry_path = format_child_path("data.proxyMeta", pid);
            match &pmeta[pid] {
                Value::Object(obj) => {
                    let mut fields: Vec<&str> = obj.keys().map(String::as_str).collect();
                    fields.sort_unstable();
                    for field in fields {
                        check_proxy_str(&obj[field], format_child_path(&entry_path, field))?;
                    }
                }
                Value::String(_) => {
                    check_proxy_str(&pmeta[pid], entry_path)?;
                }
                _ => {}
            }
        }
    }

    if let Some(Value::Array(cache)) = clean.get("liveRecycleCache") {
        for (i, snap) in cache.iter().enumerate() {
            if let Value::Object(obj) = snap {
                if let Some(proxy) = obj.get("proxy") {
                    match proxy {
                        Value::Object(pobj) => {
                            for field in ["raw", "url", "endpoint", "proxy", "host"] {
                                if let Some(v) = pobj.get(field) {
                                    check_proxy_str(
                                        v,
                                        format!("data.liveRecycleCache[{i}].proxy.{field}"),
                                    )?;
                                }
                            }
                        }
                        Value::String(_) => {
                            check_proxy_str(proxy, format!("data.liveRecycleCache[{i}].proxy"))?;
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    Ok(())
}

fn validate_vault_marks(clean: &Map<String, Value>) -> Result<(), UiStateError> {
    let Some(marks_val) = clean.get("vaultMarks") else {
        return Ok(());
    };
    let Some(arr) = marks_val.as_array() else {
        return Err(UiStateError::Invalid("vaultMarks entry invalid".into()));
    };
    if arr.len() > UI_STATE_MAX_VAULT_MARKS {
        return Err(UiStateError::Invalid(format!(
            "vaultMarks exceeds maximum of {UI_STATE_MAX_VAULT_MARKS} entries"
        )));
    }
    for item in arr {
        let Some(raw) = item.as_str() else {
            return Err(UiStateError::Invalid("vaultMarks entry invalid".into()));
        };
        if raw.len() > UI_STATE_MAX_MARK_JSON_BYTES {
            return Err(UiStateError::Invalid("vaultMarks entry invalid".into()));
        }
        let Ok(Value::Array(parts)) = serde_json::from_str::<Value>(raw) else {
            return Err(UiStateError::Invalid("vaultMarks entry invalid".into()));
        };
        if parts.len() != 3 {
            return Err(UiStateError::Invalid("vaultMarks entry invalid".into()));
        }
        let (Some(kind), Some(id), Some(field)) =
            (parts[0].as_str(), parts[1].as_str(), parts[2].as_str())
        else {
            return Err(UiStateError::Invalid("vaultMarks entry invalid".into()));
        };
        if !VALID_MARK_KINDS.contains(&kind)
            || !VALID_MARK_FIELDS.contains(&field)
            || id.is_empty()
            || id.len() > UI_STATE_MAX_MARK_ID_BYTES
        {
            return Err(UiStateError::Invalid("vaultMarks entry invalid".into()));
        }
        if kind == "qp" && qp_slot_id_has_secret(id) {
            return Err(UiStateError::Invalid("vaultMarks entry invalid".into()));
        }
    }
    Ok(())
}

/// Sanitizes and guards a `data` object before persistence:
/// 1. Strips local-only top-level `vaultTombs` and `vaultTombsFp`.
/// 2. Enforces max JSON nesting depth ([`UI_STATE_MAX_JSON_DEPTH`]).
/// 3. Strips `null` / blank-string denylisted secret placeholders; hard-rejects any non-empty value.
/// 4. Rejects `otpauth://` URIs anywhere in string values or object keys.
/// 5. Rejects embedded passwords or `[http(s)://...]` refresh URLs in proxy strings and `proxyMeta`.
/// 6. Strictly validates `vaultMarks` 3-string JSON tuples.
pub fn sanitize_and_guard_ui_state(
    mut data: Map<String, Value>,
) -> Result<Map<String, Value>, UiStateError> {
    data.remove("vaultTombs");
    data.remove("vaultTombsFp");

    let clean = sanitize_object(data, "data", 1)?;
    validate_proxy_fields(&clean)?;
    validate_vault_marks(&clean)?;
    Ok(clean)
}

fn write_canonical_value(v: &Value, out: &mut String) -> Result<(), UiStateError> {
    if out.len() > UI_STATE_MAX_BODY_BYTES {
        return Err(UiStateError::TooLarge {
            limit: UI_STATE_MAX_BODY_BYTES,
        });
    }
    match v {
        Value::Object(map) => write_canonical_map(map, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(']');
            Ok(())
        }
        _ => {
            let encoded = serde_json::to_string(v)
                .map_err(|e| UiStateError::Io(format!("cannot serialize ui_state value: {e}")))?;
            out.push_str(&encoded);
            if out.len() > UI_STATE_MAX_BODY_BYTES {
                return Err(UiStateError::TooLarge {
                    limit: UI_STATE_MAX_BODY_BYTES,
                });
            }
            Ok(())
        }
    }
}

fn write_canonical_map(map: &Map<String, Value>, out: &mut String) -> Result<(), UiStateError> {
    let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
    keys.sort_unstable();
    out.push('{');
    for (i, k) in keys.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let encoded_key = serde_json::to_string(k)
            .map_err(|e| UiStateError::Io(format!("cannot serialize ui_state key: {e}")))?;
        out.push_str(&encoded_key);
        out.push(':');
        write_canonical_value(&map[*k], out)?;
    }
    out.push('}');
    if out.len() > UI_STATE_MAX_BODY_BYTES {
        return Err(UiStateError::TooLarge {
            limit: UI_STATE_MAX_BODY_BYTES,
        });
    }
    Ok(())
}

/// Deterministic sorted-key UTF-8 JSON serialization enforcing [`UI_STATE_MAX_BODY_BYTES`].
fn canonical_json_bytes(map: &Map<String, Value>) -> Result<String, UiStateError> {
    let mut out = String::new();
    write_canonical_map(map, &mut out)?;
    Ok(out)
}

fn has_ui_state_table(con: &Connection) -> rusqlite::Result<bool> {
    con.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ui_state'",
        [],
        |_| Ok(()),
    )
    .optional()
    .map(|opt| opt.is_some())
}

struct StoredRow {
    version: u64,
    epoch: String,
    rev: String,
    data: Map<String, Value>,
    updated_at: String,
}

fn read_ui_state_row(con: &Connection) -> Result<Option<StoredRow>, UiStateError> {
    let raw: Option<(i64, String, String, String, String)> = con
        .query_row(
            "SELECT version, epoch, rev, data_json, updated_at FROM ui_state WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()
        .map_err(|e| match e {
            rusqlite::Error::InvalidColumnType(_, _, _) => {
                UiStateError::Corrupt("stored column has unexpected SQLite type".into())
            }
            other => UiStateError::Io(other.to_string()),
        })?;

    let Some((raw_ver, epoch, rev, data_json, updated_at)) = raw else {
        return Ok(None);
    };
    if raw_ver < 1 {
        return Err(UiStateError::Corrupt("stored version must be >= 1".into()));
    }
    let version = raw_ver as u64;
    if !is_valid_stored_epoch(&epoch) {
        return Err(UiStateError::Corrupt("stored epoch is invalid".into()));
    }
    if !is_valid_ui_state_rev(&rev) {
        return Err(UiStateError::Corrupt("stored rev is invalid".into()));
    }
    if !is_valid_stored_updated_at(&updated_at) {
        return Err(UiStateError::Corrupt("stored updated_at is invalid".into()));
    }
    if data_json.len() > UI_STATE_MAX_BODY_BYTES {
        return Err(UiStateError::Corrupt("stored data_json exceeds 4 MiB limit".into()));
    }
    let parsed: Value = serde_json::from_str(&data_json)
        .map_err(|_| UiStateError::Corrupt("stored data_json is not valid JSON".into()))?;
    let Value::Object(data) = parsed else {
        return Err(UiStateError::Corrupt("stored data_json must be a JSON object".into()));
    };

    Ok(Some(StoredRow {
        version,
        epoch,
        rev,
        data,
        updated_at,
    }))
}

impl ProfileStore {
    /// Creates the singleton `ui_state` table idempotently.
    pub(super) fn ensure_ui_state_table(con: &Connection) -> anyhow::Result<()> {
        con.execute_batch(UI_STATE_SCHEMA)?;
        Ok(())
    }

    /// Reads the persisted non-secret UI state singleton row (or `{version: 0, epoch: null, rev: null, data: {}, updatedAt: null}` if absent).
    ///
    /// Creates `ui_state` idempotently when opened against a pre-v2.3.0 DB lacking the table.
    /// A corrupt row returns [`UiStateError::Corrupt`] and is never modified.
    pub fn get_ui_state(&self) -> Result<UiStateDoc, UiStateError> {
        let con = self.connect().map_err(|e| UiStateError::Io(e.to_string()))?;
        if !has_ui_state_table(&con).map_err(|e| UiStateError::Io(e.to_string()))? {
            Self::ensure_ui_state_table(&con).map_err(|e| UiStateError::Io(e.to_string()))?;
        }
        match read_ui_state_row(&con)? {
            None => Ok(UiStateDoc::empty()),
            Some(row) => Ok(UiStateDoc {
                version: row.version,
                epoch: Some(row.epoch),
                rev: Some(row.rev),
                data: row.data,
                updated_at: Some(row.updated_at),
            }),
        }
    }

    /// Fast single-integer query for `/api/health` (`0` when table/row absent or on read error).
    pub fn get_ui_state_version(&self) -> u64 {
        let Ok(con) = self.connect() else {
            return 0;
        };
        con.query_row("SELECT version FROM ui_state WHERE id = 1", [], |r| {
            r.get::<_, i64>(0)
        })
        .optional()
        .ok()
        .flatten()
        .and_then(|v| u64::try_from(v).ok())
        .unwrap_or(0)
    }

    /// Atomically validates, sanitizes, and CAS-writes the singleton `ui_state` row using SQLite
    /// `BEGIN IMMEDIATE`. Preserves `epoch` across updates; creates a fresh UUID v4 simple hex
    /// `epoch` on `0 -> 1` insert. Never overwrites a corrupt existing row.
    pub fn put_ui_state(
        &self,
        base_version: u64,
        base_rev: &UiStateBaseRev,
        data: Map<String, Value>,
    ) -> Result<UiStateWrite, UiStateError> {
        if let UiStateBaseRev::Is(ref r) = base_rev {
            if !is_valid_ui_state_rev(r) {
                return Err(UiStateError::Invalid(
                    "baseRev must be 32 lowercase hex characters or null".into(),
                ));
            }
        }

        let clean = sanitize_and_guard_ui_state(data)?;
        let data_json = canonical_json_bytes(&clean)?;
        let new_rev = compute_rev(data_json.as_bytes());

        let mut con = self.connect().map_err(|e| UiStateError::Io(e.to_string()))?;
        let tx = con
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| UiStateError::Io(e.to_string()))?;
        if !has_ui_state_table(&tx).map_err(|e| UiStateError::Io(e.to_string()))? {
            Self::ensure_ui_state_table(&tx).map_err(|e| UiStateError::Io(e.to_string()))?;
        }

        let existing = read_ui_state_row(&tx)?;
        let (cur_ver, cur_epoch, cur_rev, cur_updated) = match existing {
            None => (0u64, None, None, None),
            Some(row) => (
                row.version,
                Some(row.epoch),
                Some(row.rev),
                Some(row.updated_at),
            ),
        };

        if base_version != cur_ver || !base_rev.matches(cur_rev.as_deref()) {
            return Err(UiStateError::Conflict {
                current: cur_ver,
                epoch: cur_epoch,
                rev: cur_rev,
                updated_at: cur_updated,
            });
        }

        let new_version = base_version
            .checked_add(1)
            .ok_or_else(|| UiStateError::Corrupt("ui_state version counter overflow".into()))?;
        let new_version_sql = i64::try_from(new_version)
            .map_err(|_| UiStateError::Corrupt("ui_state version counter overflow".into()))?;
        let epoch = cur_epoch.unwrap_or_else(|| Uuid::new_v4().simple().to_string());
        let updated_at = now_iso();

        if cur_ver == 0 {
            tx.execute(
                "INSERT INTO ui_state (id, version, epoch, rev, data_json, updated_at) \
                 VALUES (1, ?1, ?2, ?3, ?4, ?5)",
                params![new_version_sql, epoch, new_rev, data_json, updated_at],
            )
            .map_err(|e| UiStateError::Io(e.to_string()))?;
        } else {
            tx.execute(
                "UPDATE ui_state SET version = ?1, rev = ?2, data_json = ?3, updated_at = ?4 \
                 WHERE id = 1",
                params![new_version_sql, new_rev, data_json, updated_at],
            )
            .map_err(|e| UiStateError::Io(e.to_string()))?;
        }

        tx.commit().map_err(|e| UiStateError::Io(e.to_string()))?;

        Ok(UiStateWrite {
            version: new_version,
            epoch,
            rev: new_rev,
            updated_at,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Arc, Barrier};

    use serde_json::json;

    use super::*;
    use crate::config::EngineConfig;

    struct TempStore {
        dir: PathBuf,
        store: ProfileStore,
    }

    impl TempStore {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("km_ui_state_{tag}_{}", Uuid::new_v4().simple()));
            let data = dir.join("data");
            fs::create_dir_all(&data).unwrap();
            let mut cfg = EngineConfig::discover(Some(dir.clone()), Some(data), None, None);
            cfg.kameleo_install_dir = None;
            cfg.kameleo_legacy_workspace = None;
            cfg.c_db_path = None;
            let store = ProfileStore::new(cfg).unwrap();
            Self { dir, store }
        }
    }

    impl Drop for TempStore {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn obj(v: Value) -> Map<String, Value> {
        match v {
            Value::Object(m) => m,
            _ => panic!("expected JSON object"),
        }
    }

    fn assert_secret_rejected(data: Value, expected_path: &str, secret_needle: &str) {
        let err = sanitize_and_guard_ui_state(obj(data)).expect_err("expected SecretRejected");
        let disp = err.to_string();
        let dbg = format!("{err:?}");
        assert!(
            !disp.contains(secret_needle),
            "Display leaked secret: {disp}"
        );
        assert!(!dbg.contains(secret_needle), "Debug leaked secret: {dbg}");
        match err {
            UiStateError::SecretRejected { path, .. } => {
                assert_eq!(path, expected_path, "unexpected path in {dbg}");
            }
            other => panic!("expected SecretRejected, got {other:?}"),
        }
    }

    #[test]
    fn ui_state_empty_initial_read_and_version() {
        let t = TempStore::new("empty");
        assert_eq!(t.store.get_ui_state_version(), 0);
        let doc = t.store.get_ui_state().unwrap();
        assert_eq!(doc.version, 0);
        assert!(doc.epoch.is_none());
        assert!(doc.rev.is_none());
        assert!(doc.data.is_empty());
        assert!(doc.updated_at.is_none());
    }

    #[test]
    fn ui_state_legacy_migration_idempotent_and_downgrade_safe() {
        let dir = std::env::temp_dir().join(format!(
            "km_ui_state_legacy_{}",
            Uuid::new_v4().simple()
        ));
        let data = dir.join("data");
        fs::create_dir_all(&data).unwrap();
        let db_path = data.join("kameleo_local.db");

        // Seed a raw pre-v2.3.0 DB containing only the legacy `profiles` table.
        {
            let con = Connection::open(&db_path).unwrap();
            con.execute_batch(
                "CREATE TABLE profiles (\
                    id TEXT PRIMARY KEY,\
                    name TEXT NOT NULL,\
                    folder TEXT NOT NULL DEFAULT 'Default',\
                    tags_json TEXT NOT NULL DEFAULT '[]',\
                    notes TEXT NOT NULL DEFAULT '',\
                    data_json TEXT NOT NULL,\
                    created_at TEXT NOT NULL,\
                    updated_at TEXT NOT NULL\
                );\
                INSERT INTO profiles (id, name, folder, tags_json, notes, data_json, created_at, updated_at)\
                VALUES ('p1', 'Legacy', 'Default', '[]', '', '{\"id\":\"p1\",\"name\":\"Legacy\"}', '2025-01-01T00:00:00Z', '2025-01-01T00:00:00Z');",
            )
            .unwrap();
        }

        let mut cfg = EngineConfig::discover(Some(dir.clone()), Some(data), None, None);
        cfg.kameleo_install_dir = None;
        cfg.kameleo_legacy_workspace = None;
        cfg.c_db_path = None;
        // Construct ProfileStore without running init_db first to test lazy migration on get_ui_state.
        let raw_store = ProfileStore {
            config: cfg.clone(),
            db_path: db_path.clone(),
        };
        assert_eq!(raw_store.get_ui_state_version(), 0);
        let doc = raw_store.get_ui_state().unwrap();
        assert_eq!(doc.version, 0);

        // Full init_db is idempotent and leaves legacy profile row intact.
        let store = ProfileStore::new(cfg.clone()).unwrap();
        let _store2 = ProfileStore::new(cfg).unwrap();
        let w = store
            .put_ui_state(0, &UiStateBaseRev::Empty, obj(json!({ "theme": "dark" })))
            .unwrap();
        assert_eq!(w.version, 1);

        // Simulate an older (<= v2.2.0) engine querying only the original 8 `profiles` columns.
        let con = Connection::open(&db_path).unwrap();
        let legacy_name: String = con
            .query_row("SELECT name FROM profiles WHERE id = 'p1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(legacy_name, "Legacy");
        let _ = con;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ui_state_cas_lifecycle_epoch_rev_and_conflicts() {
        let t = TempStore::new("cas");

        // Wrong baseVersion on empty DB -> 409 with version 0 / nulls.
        match t
            .store
            .put_ui_state(1, &UiStateBaseRev::Any, obj(json!({ "theme": "dark" })))
        {
            Err(UiStateError::Conflict {
                current: 0,
                epoch: None,
                rev: None,
                updated_at: None,
            }) => {}
            other => panic!("expected empty conflict, got {other:?}"),
        }

        // Specific baseRev on empty DB -> 409.
        let dummy_rev = "0".repeat(32);
        assert!(matches!(
            t.store.put_ui_state(
                0,
                &UiStateBaseRev::Is(dummy_rev.clone()),
                obj(json!({ "theme": "dark" })),
            ),
            Err(UiStateError::Conflict { current: 0, .. })
        ));

        // Invalid baseRev format -> Invalid (400).
        for bad in ["short", &"A".repeat(32), &"g".repeat(32), &"0".repeat(33), &"0".repeat(129)] {
            assert!(
                matches!(
                    t.store.put_ui_state(0, &UiStateBaseRev::Is(bad.into()), obj(json!({}))),
                    Err(UiStateError::Invalid(_))
                ),
                "expected Invalid for baseRev={bad:?}"
            );
        }

        // 0 -> 1 with baseRev: null (Empty).
        let w1 = t
            .store
            .put_ui_state(
                0,
                &UiStateBaseRev::Empty,
                obj(json!({ "b": 2, "a": 1, "theme": "light" })),
            )
            .unwrap();
        assert_eq!(w1.version, 1);
        assert!(is_valid_ui_state_rev(&w1.epoch));
        assert!(is_valid_ui_state_rev(&w1.rev));
        assert_eq!(t.store.get_ui_state_version(), 1);

        // baseRev: null must fail when version >= 1.
        assert!(matches!(
            t.store.put_ui_state(1, &UiStateBaseRev::Empty, obj(json!({ "theme": "dark" }))),
            Err(UiStateError::Conflict { current: 1, .. })
        ));

        // Stale baseVersion -> 409 reporting live epoch/rev/updatedAt.
        match t
            .store
            .put_ui_state(0, &UiStateBaseRev::Any, obj(json!({ "theme": "dark" })))
        {
            Err(UiStateError::Conflict {
                current: 1,
                epoch,
                rev,
                updated_at,
            }) => {
                assert_eq!(epoch.as_deref(), Some(w1.epoch.as_str()));
                assert_eq!(rev.as_deref(), Some(w1.rev.as_str()));
                assert_eq!(updated_at.as_deref(), Some(w1.updated_at.as_str()));
            }
            other => panic!("expected v1 conflict, got {other:?}"),
        }

        // Mismatched valid 32-hex baseRev -> 409.
        assert!(matches!(
            t.store.put_ui_state(1, &UiStateBaseRev::Is(dummy_rev), obj(json!({}))),
            Err(UiStateError::Conflict { current: 1, .. })
        ));

        // Same content in different key order -> deterministic identical rev, same epoch, version 2.
        let w2 = t
            .store
            .put_ui_state(
                1,
                &UiStateBaseRev::Is(w1.rev.clone()),
                obj(json!({ "theme": "light", "a": 1, "b": 2 })),
            )
            .unwrap();
        assert_eq!(w2.version, 2);
        assert_eq!(w2.epoch, w1.epoch);
        assert_eq!(w2.rev, w1.rev);

        // Different content with baseRev omitted (Any) -> new rev, preserved epoch, version 3.
        let w3 = t
            .store
            .put_ui_state(2, &UiStateBaseRev::Any, obj(json!({ "theme": "dim", "pageSize": 50 })))
            .unwrap();
        assert_eq!(w3.version, 3);
        assert_eq!(w3.epoch, w1.epoch);
        assert_ne!(w3.rev, w2.rev);
        assert_eq!(t.store.get_ui_state_version(), 3);

        let doc = t.store.get_ui_state().unwrap();
        assert_eq!(doc.version, 3);
        assert_eq!(doc.epoch.as_deref(), Some(w1.epoch.as_str()));
        assert_eq!(doc.rev.as_deref(), Some(w3.rev.as_str()));
        assert_eq!(doc.data.get("theme"), Some(&json!("dim")));
        assert_eq!(doc.data.get("pageSize"), Some(&json!(50)));
    }

    #[test]
    fn ui_state_concurrent_cas_storm_begin_immediate() {
        let t = TempStore::new("storm");
        let store = Arc::new(t.store.clone());
        let threads = 8usize;
        let rounds = 6usize;

        for expected_base in 0..rounds as u64 {
            let barrier = Arc::new(Barrier::new(threads));
            let mut handles = Vec::with_capacity(threads);
            for tid in 0..threads {
                let st = Arc::clone(&store);
                let b = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    b.wait();
                    st.put_ui_state(
                        expected_base,
                        &UiStateBaseRev::Any,
                        obj(json!({ "winner": tid, "round": expected_base })),
                    )
                }));
            }
            let mut wins = 0usize;
            let mut conflicts = 0usize;
            for h in handles {
                match h.join().unwrap() {
                    Ok(w) => {
                        assert_eq!(w.version, expected_base + 1);
                        wins += 1;
                    }
                    Err(UiStateError::Conflict { current, .. }) => {
                        assert_eq!(current, expected_base + 1);
                        conflicts += 1;
                    }
                    Err(other) => panic!("unexpected error (no SQLITE_BUSY allowed): {other:?}"),
                }
            }
            assert_eq!(wins, 1, "round {expected_base} must have strictly 1 winner");
            assert_eq!(conflicts, threads - 1);
        }
        assert_eq!(t.store.get_ui_state_version(), rounds as u64);
    }

    #[test]
    fn ui_state_secret_guard_rejects_all_vectors_without_echo() {
        let s = "S3CR3T_VAL_NEVER_ECHO_9911";

        // Known schema paths
        assert_secret_rejected(
            json!({ "accounts": [{ "id": "ac-1", "password": s }] }),
            "data.accounts[0].password",
            s,
        );
        assert_secret_rejected(
            json!({ "accounts": [{ "id": "ac-1", "secret2fa": s }] }),
            "data.accounts[0].secret2fa",
            s,
        );
        assert_secret_rejected(
            json!({ "proxyPool": [{ "id": "px-1", "password": s }] }),
            "data.proxyPool[0].password",
            s,
        );
        assert_secret_rejected(
            json!({ "proxyPool": [{ "id": "px-1", "refreshUrl": format!("https://rot.example/{s}") }] }),
            "data.proxyPool[0].refreshUrl",
            s,
        );
        assert_secret_rejected(
            json!({ "proxyMeta": { "prof1": { "refreshUrl": format!("https://rot.example/{s}") } } }),
            "data.proxyMeta.prof1.refreshUrl",
            s,
        );
        assert_secret_rejected(
            json!({ "quickPrefs": { "proxyPassword": s } }),
            "data.quickPrefs.proxyPassword",
            s,
        );
        assert_secret_rejected(
            json!({ "quickPrefs": { "proxyRefreshUrl": format!("https://rot.example/{s}") } }),
            "data.quickPrefs.proxyRefreshUrl",
            s,
        );
        assert_secret_rejected(
            json!({ "liveRecycleCache": [{ "id": "p1", "proxy": { "password": s } }] }),
            "data.liveRecycleCache[0].proxy.password",
            s,
        );
        assert_secret_rejected(
            json!({ "liveRecycleCache": [{ "id": "p1", "proxy": { "refreshUrl": format!("https://rot.example/{s}") } }] }),
            "data.liveRecycleCache[0].proxy.refreshUrl",
            s,
        );

        // Recursive normalized denylist (including non-string values and vaultEpoch / nested vaultTombsFp)
        for key in [
            "password",
            "PASSWD",
            "pwd",
            "proxy_password",
            "secret",
            "secret-2fa",
            "totp_secret",
            "otpSecret",
            "refresh-url",
            "proxy_refresh_url",
            "rotationUrl",
            "API_KEY",
            "api-token",
            "access_token",
            "refreshToken",
            "Bearer-Token",
            "update_token",
            "private-key",
            "passphrase",
            "Authorization",
            "auth_header",
            "vaultEpoch",
            "vault_data",
            "vaultTombsFp",
        ] {
            assert_secret_rejected(
                json!({ "nested": { "deep": { key: s } } }),
                &format!("data.nested.deep.{key}"),
                s,
            );
        }
        // Non-string non-null values on denylisted keys are also rejected.
        for bad_val in [json!(0), json!(false), json!([]), json!({})] {
            assert!(matches!(
                sanitize_and_guard_ui_state(obj(json!({ "x": { "password": bad_val } }))),
                Err(UiStateError::SecretRejected { .. })
            ));
        }

        // otpauth:// URI anywhere (values & keys)
        let otp = format!("OTPAUTH://totp/Example:alice?secret={s}");
        assert_secret_rejected(
            json!({ "bookmarks": [{ "id": "b1", "title": "2fa", "url": otp }] }),
            "data.bookmarks[0].url",
            s,
        );
        assert_secret_rejected(
            json!({ format!("otpauth://totp/x?secret={s}"): "ok" }),
            "data.<redacted-key>",
            s,
        );

        // Proxy credential / refresh URL strings
        for bad_proxy in [
            format!("socks5://user:{s}@1.2.3.4:1080"),
            format!("http://user:{s}@proxy.example.com:8080 {{US}}"),
            format!("socks5://:only_{s}@1.2.3.4:1080"),
            format!("socks5://user:p@{s}@1.2.3.4:1080"),
            format!("user:{s}@1.2.3.4:1080"),
            format!("user:{s}@[2001:db8::1]:1080"),
            format!("1.2.3.4:8080:user:{s}"),
            format!("1.2.3.4:8080:user:{s} {{note}}"),
            format!("[2001:db8::1]:8080:user:{s}"),
            format!("socks5://1.2.3.4:1080:alice:{s}"),
            format!("socks4://1.2.3.4:1080:alice:{s}"),
            format!("socks5://[2001:db8::1]:1080:alice:{s}"),
            format!("socks4://[2001:db8::1]:1080:alice:{s}"),
            format!("alice:{s}:1.2.3.4:1080"),
            format!("socks5://alice:{s}:1.2.3.4:1080"),
            format!("socks4://alice:{s}:localhost:1080"),
            format!("alice:p:{s}:1.2.3.4:1080"),
            format!("alice:{s}:[2001:db8::1]:1080"),
            format!("socks5://alice:{s}:[2001:db8::1]:1080"),
            format!("socks5://alice:p/{s}@1.2.3.4:1080"),
            format!("socks5://alice:p?{s}#x@1.2.3.4:1080"),
            format!("socks4://alice:p/{s}@2@[2001:db8::1]:1080"),
            format!("alice:p/{s}@1.2.3.4:1080"),
            format!("http://1.2.3.4:8080[https://rot.example/{s}]"),
            format!("http://1.2.3.4:8080 [HTTP://rot.example/{s}]"),
            format!("http://1.2.3.4:8080 [ https://rot.example/{s} ]"),
        ] {
            assert_secret_rejected(
                json!({ "quickPrefs": { "proxy": bad_proxy } }),
                "data.quickPrefs.proxy",
                s,
            );
        }
        for field in ["raw", "url", "endpoint", "proxy", "host"] {
            assert_secret_rejected(
                json!({ "proxyPool": [{ "id": "px-1", field: format!("socks5://1.2.3.4:1080:u:{s}") }] }),
                &format!("data.proxyPool[0].{field}"),
                s,
            );
            assert_secret_rejected(
                json!({ "liveRecycleCache": [{ "id": "p1", "proxy": { field: format!("alice:{s}:1.2.3.4:1080") } }] }),
                &format!("data.liveRecycleCache[0].proxy.{field}"),
                s,
            );
        }
        assert_secret_rejected(
            json!({ "proxyMeta": { "prof1": { "endpoint": format!("https://u:{s}@1.2.3.4:8080") } } }),
            "data.proxyMeta.prof1.endpoint",
            s,
        );
        // Credentialed proxy string used as an object key must be redacted in `path`.
        assert_secret_rejected(
            json!({ "proxyMeta": { format!("socks5://u:{s}@1.2.3.4:1080"): { "ipVersion": "ipv4" } } }),
            "data.proxyMeta.<redacted-key>",
            s,
        );
        assert_secret_rejected(
            json!({ format!("socks5://u:{s}@1.2.3.4:1080"): { "password": s } }),
            "data.<redacted-key>.password",
            s,
        );
    }

    #[test]
    fn ui_state_strips_placeholders_and_local_only_tombs_and_accepts_safe_data() {
        let t = TempStore::new("strip");
        let input = json!({
            "theme": "dark",
            "density": "compact",
            "customFolders": ["TeamA", "ShopUS"],
            "refreshRoute": "direct",
            "vaultTombs": ["[\"acct\",\"ac-old\",\"password\"]"],
            "vaultTombsFp": [["[\"acct\",\"ac-old\",\"password\"]", "0123456789abcdef0123456789abcdef"]],
            "vaultMarks": [
                "[\"acct\",\"ac-1\",\"password\"]",
                "[\"acct\",\"ac-1\",\"secret2fa\"]",
                "[\"pool\",\"px-1\",\"refreshUrl\"]",
                "[\"pmeta\",\"prof-1\",\"refreshUrl\"]",
                "[\"qp\",\"qp-a1b2c3d4e5f6 socks5://user@1.2.3.4:1080\",\"proxyPassword\"]",
                "[\"qp\",\"qp-a1b2c3d4e5f6 socks5://user@[2001:db8::1]:1080 {US}\",\"proxyRefreshUrl\"]",
                "[\"snap\",\"prof-old\",\"password\"]"
            ],
            "quickPrefs": {
                "os": "windows",
                "browser": "chrome",
                "proxy": "socks5://user@[2001:db8::1]:1080 {US node:1}",
                "proxyPassword": "",
                "proxyRefreshUrl": "   ",
                "pwSlot": "qp-a1b2c3d4e5f67890"
            },
            "accounts": [
                { "id": "ac-1", "platform": "github", "username": "alice", "password": "", "secret2fa": null }
            ],
            "proxyPool": [
                { "id": "px-1", "scheme": "socks5", "host": "1.2.3.4", "port": 1080, "username": "u", "password": null, "refreshUrl": "" }
            ],
            "proxyMeta": {
                "prof-1": { "ipVersion": "ipv4", "refreshUrl": "", "checkedAt": "2026-12-09T03:15:20+08:00" }
            },
            "liveRecycleCache": [
                { "id": "old-1", "proxy": { "scheme": "http", "host": "5.6.7.8", "port": 8080, "password": "", "refreshUrl": null } }
            ]
        });

        let w = t
            .store
            .put_ui_state(0, &UiStateBaseRev::Empty, obj(input))
            .unwrap();
        assert_eq!(w.version, 1);

        let doc = t.store.get_ui_state().unwrap();
        assert!(!doc.data.contains_key("vaultTombs"));
        assert!(!doc.data.contains_key("vaultTombsFp"));
        assert_eq!(
            doc.data.get("quickPrefs").and_then(|v| v.get("pwSlot")),
            Some(&json!("qp-a1b2c3d4e5f67890"))
        );
        let qp = doc.data["quickPrefs"].as_object().unwrap();
        assert!(!qp.contains_key("proxyPassword"));
        assert!(!qp.contains_key("proxyRefreshUrl"));
        let acct = doc.data["accounts"][0].as_object().unwrap();
        assert!(!acct.contains_key("password"));
        assert!(!acct.contains_key("secret2fa"));
        let px = doc.data["proxyPool"][0].as_object().unwrap();
        assert!(!px.contains_key("password"));
        assert!(!px.contains_key("refreshUrl"));
        let pm = doc.data["proxyMeta"]["prof-1"].as_object().unwrap();
        assert!(!pm.contains_key("refreshUrl"));
        let snap_px = doc.data["liveRecycleCache"][0]["proxy"].as_object().unwrap();
        assert!(!snap_px.contains_key("password"));
        assert!(!snap_px.contains_key("refreshUrl"));
        assert_eq!(doc.data["vaultMarks"].as_array().unwrap().len(), 7);
    }

    #[test]
    fn ui_state_vault_marks_validation_rejects_bad_entries() {
        let secret = "QP_MARK_SECRET_7744";
        let bad_cases = vec![
            json!({ "vaultMarks": "not-array" }),
            json!({ "vaultMarks": null }),
            json!({ "vaultMarks": [123] }),
            json!({ "vaultMarks": ["not json"] }),
            json!({ "vaultMarks": ["[\"acct\",\"id\"]"] }),
            json!({ "vaultMarks": ["[\"acct\",\"id\",\"password\",\"extra\"]"] }),
            json!({ "vaultMarks": ["[\"acct\",123,\"password\"]"] }),
            json!({ "vaultMarks": ["[\"unknown\",\"id\",\"password\"]"] }),
            json!({ "vaultMarks": ["[\"acct\",\"id\",\"apiKey\"]"] }),
            json!({ "vaultMarks": ["[\"acct\",\"\",\"password\"]"] }),
            json!({ "vaultMarks": [format!("[\"acct\",\"{}\",\"password\"]", "x".repeat(513))] }),
            json!({ "vaultMarks": [format!("[\"qp\",\"qp-12345678 socks5://u:{secret}@1.2.3.4:1080\",\"proxyPassword\"]")] }),
            json!({ "vaultMarks": [format!("[\"qp\",\"qp-12345678 1.2.3.4:8080:u:{secret}\",\"proxyPassword\"]")] }),
            json!({ "vaultMarks": [format!("[\"qp\",\"qp-12345678 socks5://1.2.3.4:1080:u:{secret}\",\"proxyPassword\"]")] }),
            json!({ "vaultMarks": [format!("[\"qp\",\"qp-12345678 socks4://[2001:db8::1]:1080:u:{secret}\",\"proxyPassword\"]")] }),
            json!({ "vaultMarks": [format!("[\"qp\",\"qp-12345678 alice:{secret}:1.2.3.4:1080\",\"proxyPassword\"]")] }),
            json!({ "vaultMarks": [format!("[\"qp\",\"qp-12345678 socks5://alice:p/{secret}@1.2.3.4:1080\",\"proxyPassword\"]")] }),
            json!({ "vaultMarks": [format!("[\"qp\",\"qp-12345678 http://1.2.3.4:8080[https://rot.example/{secret}]\",\"proxyRefreshUrl\"]")] }),
        ];
        for case in bad_cases {
            let err = sanitize_and_guard_ui_state(obj(case.clone()))
                .expect_err(&format!("expected Invalid for {case}"));
            assert!(matches!(err, UiStateError::Invalid(_)), "got {err:?}");
            assert!(!err.to_string().contains(secret));
            assert!(!format!("{err:?}").contains(secret));
        }

        // > 8192 entries rejected.
        let huge: Vec<Value> = (0..=UI_STATE_MAX_VAULT_MARKS)
            .map(|i| Value::String(format!("[\"acct\",\"ac-{i}\",\"password\"]")))
            .collect();
        assert!(matches!(
            sanitize_and_guard_ui_state(obj(json!({ "vaultMarks": huge }))),
            Err(UiStateError::Invalid(_))
        ));
    }

    #[test]
    fn ui_state_depth_and_size_limits() {
        // Depth 32 passes (root data = 1, plus 31 nested objects = 32).
        let mut ok_val = json!("leaf");
        for _ in 0..31 {
            ok_val = json!({ "n": ok_val });
        }
        assert!(sanitize_and_guard_ui_state(obj(json!({ "n": ok_val }))).is_ok());

        // Depth 33 fails.
        let mut deep_val = json!("leaf");
        for _ in 0..32 {
            deep_val = json!({ "n": deep_val });
        }
        assert!(matches!(
            sanitize_and_guard_ui_state(obj(json!({ "n": deep_val }))),
            Err(UiStateError::Invalid(_))
        ));

        // > 4 MiB serialized data_json rejected with TooLarge.
        let t = TempStore::new("size");
        let big = "a".repeat(UI_STATE_MAX_BODY_BYTES);
        assert!(matches!(
            t.store.put_ui_state(0, &UiStateBaseRev::Empty, obj(json!({ "pad": big }))),
            Err(UiStateError::TooLarge { limit: UI_STATE_MAX_BODY_BYTES })
        ));
        assert_eq!(t.store.get_ui_state_version(), 0);
    }

    #[test]
    fn ui_state_corrupt_row_returns_corrupt_and_is_never_overwritten() {
        let t = TempStore::new("corrupt");
        let _ = t
            .store
            .put_ui_state(0, &UiStateBaseRev::Empty, obj(json!({ "theme": "light" })))
            .unwrap();

        let con = Connection::open(&t.store.db_path).unwrap();
        con.execute("UPDATE ui_state SET data_json = '{not-json' WHERE id = 1", [])
            .unwrap();
        drop(con);

        assert!(matches!(t.store.get_ui_state(), Err(UiStateError::Corrupt(_))));
        assert!(matches!(
            t.store.put_ui_state(1, &UiStateBaseRev::Any, obj(json!({ "theme": "dark" }))),
            Err(UiStateError::Corrupt(_))
        ));

        // Corrupt bytes remain untouched.
        let con = Connection::open(&t.store.db_path).unwrap();
        let raw: String = con
            .query_row("SELECT data_json FROM ui_state WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(raw, "{not-json");

        // Also validate non-object JSON and invalid metadata fields (epoch, rev, updated_at).
        for sql in [
            "UPDATE ui_state SET data_json = '[]' WHERE id = 1",
            "UPDATE ui_state SET data_json = '{}', rev = 'not-32-hex' WHERE id = 1",
            "UPDATE ui_state SET data_json = '{}', rev = '0123456789abcdef0123456789abcdef', epoch = '' WHERE id = 1",
            "UPDATE ui_state SET data_json = '{}', rev = '0123456789abcdef0123456789abcdef', epoch = 'ok', updated_at = 'bad-ts' WHERE id = 1",
        ] {
            con.execute(sql, []).unwrap();
            assert!(
                matches!(t.store.get_ui_state(), Err(UiStateError::Corrupt(_))),
                "expected Corrupt for: {sql}"
            );
        }
    }

    #[test]
    fn ui_state_safe_proxy_strings_and_zero_disk_leak_on_reject() {
        let t = TempStore::new("safe_proxy");
        for safe in [
            "",
            "1.2.3.4:8080",
            "1.2.3.4:8080:alice",
            "1.2.3.4:8080:alice:",
            "1.2.3.4:8080:alice {note:with:colon}",
            "user@1.2.3.4:1080",
            "user:@1.2.3.4:1080",
            "socks5://user@1.2.3.4:1080",
            "http://user:@1.2.3.4:8080/path:ok?q=a:b@c.com",
            "[2001:db8::1]:8080",
            "[2001:db8::1]:8080:alice",
            "[2001:db8::1]:8080:alice:",
            "2001:db8::1",
            "socks5://user@[2001:db8::1]:1080 {US node}",
            "socks5://1.2.3.4:1080:alice",
            "socks5://1.2.3.4:1080:alice:",
            "socks5://[2001:db8::1]:1080:alice",
            "alice::1.2.3.4:1080",
            "alice::[2001:db8::1]:1080",
            "socks5://alice@1.2.3.4:1080/path:ok",
        ] {
            let res = sanitize_and_guard_ui_state(obj(json!({ "quickPrefs": { "proxy": safe } })));
            assert!(res.is_ok(), "false-positive rejection on safe proxy {safe:?}: {res:?}");
        }

        // Rejected secret PUT must never write any secret bytes to DB or WAL.
        let secret = "NEVER_TOUCH_DISK_SECRET_554433";
        assert!(matches!(
            t.store.put_ui_state(
                0,
                &UiStateBaseRev::Empty,
                obj(json!({ "accounts": [{ "id": "a1", "password": secret }] })),
            ),
            Err(UiStateError::SecretRejected { .. })
        ));
        assert_eq!(t.store.get_ui_state_version(), 0);
        for suffix in ["", "-wal", "-shm"] {
            let p = PathBuf::from(format!("{}{suffix}", t.store.db_path.display()));
            if let Ok(bytes) = fs::read(&p) {
                assert!(
                    !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
                    "secret leaked into {}",
                    p.display()
                );
            }
        }
    }
}
