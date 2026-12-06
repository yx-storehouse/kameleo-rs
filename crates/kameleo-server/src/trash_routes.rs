//! HTTP API of the recoverable profile recycle bin (store side: `kameleo_core::store` `trash.rs`).
//!
//! - `POST   /api/profiles/{id}/trash`       move one profile to the trash (409 while running/starting/stopping/busy)
//! - `POST   /api/profiles/trash`            batch `{"ids":[...]}` (max 1000)
//! - `GET    /api/trash`                     list, newest `deletedAt` first
//! - `POST   /api/trash/{id}/restore`        restore one (409 if a live profile with the same id exists)
//! - `POST   /api/trash/restore`             batch restore `{"ids":[...]}`
//! - `DELETE /api/trash/{id}`                purge one permanently
//! - `DELETE /api/trash[?olderThanDays=N]`   purge all / older than N days
//! - `GET    /api/profile-ids`               `{"active":[ids],"trashed":[ids]}` from one read snapshot (an id may be in both)
//!
//! All routes sit behind the same `security_guard` layer as every other `/api` route.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

use kameleo_core::store::{canonical_profile_id, TrashError, TrashedProfile};

use crate::vault::no_store;
use crate::{enrich_profile, host_from_headers, json_err, AppState};

const MAX_BATCH_IDS: usize = 1000;

type ApiError = (StatusCode, String);

/// Routes merged into the main router by `build_router` (before the security/body-limit layers).
pub(crate) fn router() -> Router<Arc<AppState>> {
    Router::new()
        // Static `/api/profiles/trash` wins over `/api/profiles/{id}`, so the `{id}` methods are forwarded for a
        // legacy profile whose id is literally "trash" (create_profile now rejects the reserved ids, see
        // `kameleo_core::store::RESERVED_PROFILE_IDS`, but rows created by older builds stay reachable).
        .route(
            "/api/profiles/trash",
            post(handle_trash_batch)
                .get(handle_get_literal_trash)
                .put(handle_update_literal_trash)
                .delete(handle_delete_literal_trash),
        )
        .route("/api/profiles/{id}/trash", post(handle_trash_one))
        .route("/api/trash", get(handle_list_trash).delete(handle_purge_all))
        // Static `/api/trash/restore` would shadow `DELETE /api/trash/{id}` for a profile literally named
        // "restore", so that one method is routed here explicitly.
        .route(
            "/api/trash/restore",
            post(handle_restore_batch).delete(handle_purge_literal_restore),
        )
        .route("/api/trash/{id}", delete(handle_purge_one))
        .route("/api/trash/{id}/restore", post(handle_restore_one))
        // Outside `/api/profiles/{id}` and `/api/trash/{id}` on purpose: it shadows no profile id, so it needs no
        // RESERVED_PROFILE_IDS entry (a profile whose id is literally "profile-ids" stays reachable).
        .route("/api/profile-ids", get(handle_profile_ids))
}

/// Startup reconciliation of the recycle bin: fast disk/DB consistency pass now, then retry of pending
/// purges (possibly slow deletions) on a background thread.
pub fn startup_reconcile(state: &AppState) {
    match state.store.reconcile_trash() {
        Ok(rep) if !rep.is_empty() => tracing::info!("Recycle bin reconciled at startup: {rep:?}"),
        Ok(_) => {}
        Err(e) => tracing::warn!("Recycle bin startup reconciliation failed: {e:#}"),
    }
    let store = state.store.clone();
    let _ = std::thread::Builder::new()
        .name("trash-purge-retry".into())
        .spawn(move || match store.retry_pending_trash_purges() {
            Ok(0) => {}
            Ok(left) => tracing::warn!("Recycle bin: {left} pending cleanup(s) still could not be deleted"),
            Err(e) => tracing::warn!("Recycle bin: pending purge retry failed: {e:#}"),
        });
}

fn trash_err(e: TrashError) -> ApiError {
    let code = StatusCode::from_u16(e.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let msg = match &e {
        TrashError::Other(inner) => format!("{inner:#}"),
        other => other.to_string(),
    };
    (code, msg)
}

fn api_err((code, msg): ApiError) -> Response {
    json_err(code, msg)
}

fn parse_ids(body: &Bytes) -> Result<Vec<String>, Response> {
    let v: Value = serde_json::from_slice(body)
        .map_err(|e| json_err(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {e}")))?;
    let Some(arr) = v.get("ids").and_then(Value::as_array) else {
        return Err(json_err(StatusCode::BAD_REQUEST, "Body must be {\"ids\": [\"...\"]}"));
    };
    if arr.len() > MAX_BATCH_IDS {
        return Err(json_err(
            StatusCode::BAD_REQUEST,
            format!("Too many ids ({} > {MAX_BATCH_IDS})", arr.len()),
        ));
    }
    arr.iter()
        .map(|x| x.as_str().map(String::from))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| json_err(StatusCode::BAD_REQUEST, "ids must be an array of strings"))
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, ApiError> + Send + 'static) -> Result<T, ApiError> {
    match tokio::task::spawn_blocking(f).await {
        Ok(r) => r,
        Err(e) => Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

/// Same guards as `handle_delete_profile` / `handle_update_profile`: never move a profile that is running,
/// starting, stopping or undergoing another offline operation (the guard is held for the whole move).
fn trash_one_blocking(st: &AppState, raw_id: &str) -> Result<TrashedProfile, ApiError> {
    // Canonical (lowercase) id before any lock or lookup: `ABC` and `abc` are the same profile.
    let Some(canon) = canonical_profile_id(raw_id) else {
        return Err((StatusCode::NOT_FOUND, "Profile not found".into()));
    };
    let id = canon.as_str();
    if let Ok(None) = st.store.get_profile(id) {
        return Err((StatusCode::NOT_FOUND, "Profile not found".into()));
    }
    // Atomic check of running/starting/stopping/other-offline-op, then exclusive until the move is done.
    let Some(_op_guard) = st.runtime.try_lock_for_offline_op(id) else {
        return Err((
            StatusCode::CONFLICT,
            "Cannot move profile to trash while it is running, starting, stopping, or busy".into(),
        ));
    };
    st.store.trash_profile(id).map_err(trash_err)
}

fn restore_one_blocking(st: &AppState, raw_id: &str) -> Result<Value, ApiError> {
    let Some(canon) = canonical_profile_id(raw_id) else {
        return Err((StatusCode::NOT_FOUND, "Profile not found in trash".into()));
    };
    let id = canon.as_str();
    match st.store.is_in_trash(id) {
        Ok(true) => {}
        Ok(false) => return Err((StatusCode::NOT_FOUND, "Profile not found in trash".into())),
        Err(e) => return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"))),
    }
    let Some(_op_guard) = st.runtime.try_lock_for_offline_op(id) else {
        return Err((
            StatusCode::CONFLICT,
            "A profile with this id is running or busy; cannot restore".into(),
        ));
    };
    st.store.restore_trashed_profile(id).map_err(trash_err)
}

fn trashed_json(t: &TrashedProfile) -> Value {
    json!({ "trashed": true, "id": t.id, "deletedAt": t.deleted_at })
}

fn failed_item(id: &str, key: &str, (code, msg): ApiError) -> Value {
    json!({ "id": id, key: false, "status": code.as_u16(), "error": msg })
}

async fn handle_trash_one(State(st): State<Arc<AppState>>, AxumPath(id): AxumPath<String>) -> Response {
    let st2 = st.clone();
    match blocking(move || trash_one_blocking(&st2, &id)).await {
        Ok(t) => Json(trashed_json(&t)).into_response(),
        Err(e) => api_err(e),
    }
}

async fn handle_trash_batch(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let ids = match parse_ids(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let st2 = st.clone();
    let results = blocking(move || {
        Ok(ids
            .iter()
            .map(|id| match trash_one_blocking(&st2, id) {
                Ok(t) => trashed_json(&t),
                Err(e) => failed_item(id, "trashed", e),
            })
            .collect::<Vec<_>>())
    })
    .await;
    match results {
        Ok(results) => Json(json!({ "results": results })).into_response(),
        Err(e) => api_err(e),
    }
}

async fn handle_list_trash(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let store = st.store.clone();
    let items = match blocking(move || {
        store
            .list_trash()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))
    })
    .await
    {
        Ok(v) => v,
        Err(e) => return api_err(e),
    };
    // Trashed profiles are never running: always render the terminated status, even if a live profile
    // with the same id happens to be running.
    let no_status = HashMap::new();
    let host = host_from_headers(&headers, &st.config);
    let items: Vec<Value> = items
        .into_iter()
        .map(|e| {
            json!({
                "id": e.id,
                "name": e.name,
                "deletedAt": e.deleted_at,
                "sizeBytes": e.size_bytes,
                "profile": enrich_profile(e.profile, &no_status, &host),
            })
        })
        .collect();
    Json(json!({ "items": items })).into_response()
}

/// `GET /api/profile-ids`: ids of all live profiles and all trash entries from ONE SQLite read snapshot
/// ([`kameleo_core::store::ProfileStore::profile_id_snapshot`]), never paged or capped, for clients that must
/// decide "this id exists nowhere" (vault cleanup) without racing trash / restore / purge. Two separate reads of
/// `/api/profiles` and `/api/trash` can both miss a profile that moves between them. `no-store`: a stale cached
/// answer must never feed a deletion decision.
async fn handle_profile_ids(State(st): State<Arc<AppState>>) -> Response {
    let store = st.store.clone();
    let snap = blocking(move || {
        store
            .profile_id_snapshot()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))
    })
    .await;
    no_store(match snap {
        Ok(s) => Json(json!({ "active": s.active, "trashed": s.trashed })).into_response(),
        Err(e) => api_err(e),
    })
}

async fn handle_restore_one(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let st2 = st.clone();
    match blocking(move || restore_one_blocking(&st2, &id)).await {
        Ok(prof) => {
            let smap = st.runtime.list_status_map();
            let host = host_from_headers(&headers, &st.config);
            Json(json!({ "restored": true, "profile": enrich_profile(prof, &smap, &host) })).into_response()
        }
        Err(e) => api_err(e),
    }
}

async fn handle_restore_batch(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let ids = match parse_ids(&body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let st2 = st.clone();
    let results = blocking(move || {
        Ok(ids
            .iter()
            .map(|id| match restore_one_blocking(&st2, id) {
                Ok(_) => json!({ "id": id, "restored": true }),
                Err(e) => failed_item(id, "restored", e),
            })
            .collect::<Vec<_>>())
    })
    .await;
    match results {
        Ok(results) => Json(json!({ "results": results })).into_response(),
        Err(e) => api_err(e),
    }
}

async fn purge_one(st: Arc<AppState>, id: String) -> Response {
    let Some(id) = canonical_profile_id(&id) else {
        return json_err(StatusCode::NOT_FOUND, "Profile not found in trash");
    };
    let store = st.store.clone();
    match blocking(move || store.purge_trashed_profile(&id).map_err(trash_err)).await {
        Ok(o) => Json(json!({ "purged": true, "cleanupPending": o.cleanup_pending })).into_response(),
        Err(e) => api_err(e),
    }
}

async fn handle_purge_one(State(st): State<Arc<AppState>>, AxumPath(id): AxumPath<String>) -> Response {
    purge_one(st, id).await
}

async fn handle_purge_literal_restore(State(st): State<Arc<AppState>>) -> Response {
    purge_one(st, "restore".into()).await
}

const LITERAL_TRASH_ID: &str = "trash";

async fn handle_get_literal_trash(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    crate::handle_get_profile(State(st), headers, AxumPath(LITERAL_TRASH_ID.into())).await
}

async fn handle_update_literal_trash(
    State(st): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Json<Value>,
) -> Response {
    crate::handle_update_profile(State(st), headers, AxumPath(LITERAL_TRASH_ID.into()), body).await
}

async fn handle_delete_literal_trash(State(st): State<Arc<AppState>>) -> Response {
    crate::handle_delete_profile(State(st), AxumPath(LITERAL_TRASH_ID.into())).await
}

/// `DELETE /api/trash` is irreversible: accept no query key but `olderThanDays` (exactly once), so a misspelled
/// or differently cased filter is a 400 instead of silently emptying the whole recycle bin.
fn parse_purge_query(pairs: &[(String, String)]) -> Result<Option<u64>, Response> {
    let mut older_than_days = None;
    for (key, value) in pairs {
        if key != "olderThanDays" {
            return Err(json_err(
                StatusCode::BAD_REQUEST,
                format!("Unknown query parameter '{key}' (only olderThanDays is supported)"),
            ));
        }
        if older_than_days.is_some() {
            return Err(json_err(StatusCode::BAD_REQUEST, "olderThanDays given more than once"));
        }
        let s = value.trim();
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(json_err(
                StatusCode::BAD_REQUEST,
                "Invalid olderThanDays (must be an integer >= 0)",
            ));
        }
        // Absurdly large: nothing is that old.
        older_than_days = Some(s.parse::<u64>().unwrap_or(u64::MAX));
    }
    Ok(older_than_days)
}

/// `DELETE /api/trash` takes its filter ONLY from the query string. A filter sent in the request body
/// (`axios.delete(url, {data: {olderThanDays: 30}})`, a form body, ...) used to be ignored silently and the
/// WHOLE bin was purged; any body carrying content is now a 400. An empty body, `{}` and `null` carry no
/// filter and are accepted. A query string that is present but holds no parameter (`?&`) is a 400 too.
fn reject_purge_body_or_empty_query(raw_query: Option<&str>, body: &[u8]) -> Result<(), Response> {
    let trimmed = std::str::from_utf8(body).map(str::trim);
    let body_ok = match trimmed {
        Ok(t) => t.is_empty() || t == "{}" || t == "null",
        Err(_) => false,
    };
    if !body_ok {
        return Err(json_err(
            StatusCode::BAD_REQUEST,
            "DELETE /api/trash does not accept a request body: pass the filter as a query parameter (?olderThanDays=N)",
        ));
    }
    if let Some(q) = raw_query {
        if !q.is_empty() && q.split('&').all(|p| p.is_empty()) {
            return Err(json_err(
                StatusCode::BAD_REQUEST,
                "Empty query string: use ?olderThanDays=N or no query at all",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod purge_body_tests {
    use super::*;

    #[test]
    fn body_filters_and_empty_queries_are_rejected() {
        let ok = |q: Option<&str>, b: &[u8]| reject_purge_body_or_empty_query(q, b).is_ok();
        assert!(ok(None, b""));
        assert!(ok(None, b"  "));
        assert!(ok(None, b"{}"));
        assert!(ok(None, b"null"));
        assert!(ok(Some("olderThanDays=30"), b""));
        assert!(!ok(None, br#"{"olderThanDays":30}"#), "JSON body filter must not be ignored");
        assert!(!ok(None, b"olderThanDays=30"), "form body filter must not be ignored");
        assert!(!ok(None, b"[]"));
        assert!(!ok(None, &[0xff, 0xfe]));
        assert!(!ok(Some("&"), b""));
        assert!(!ok(Some("&&"), b""));
        assert!(ok(Some(""), b""), "a bare '?' is no filter at all");
    }
}

async fn handle_purge_all(
    State(st): State<Arc<AppState>>,
    Query(q): Query<Vec<(String, String)>>,
    axum::extract::RawQuery(raw_query): axum::extract::RawQuery,
    body: axum::body::Bytes,
) -> Response {
    if let Err(resp) = reject_purge_body_or_empty_query(raw_query.as_deref(), &body) {
        return resp;
    }
    let older_than_days = match parse_purge_query(&q) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let store = st.store.clone();
    match blocking(move || {
        store
            .purge_trash(older_than_days)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")))
    })
    .await
    {
        Ok(o) => {
            let mut body = json!({ "purged": o.purged, "cleanupPending": o.cleanup_pending });
            if o.failed > 0 {
                body["failed"] = json!(o.failed);
            }
            Json(body).into_response()
        }
        Err(e) => api_err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_router;
    use kameleo_core::config::EngineConfig;
    use std::path::PathBuf;
    use uuid::Uuid;

    struct Srv {
        st: Arc<AppState>,
        base: String,
        http: reqwest::Client,
        tmp: PathBuf,
        task: tokio::task::JoinHandle<()>,
    }

    impl Srv {
        async fn start(tag: &str) -> Self {
            let tmp = std::env::temp_dir().join(format!("km_trash_srv_{tag}_{}", Uuid::new_v4().simple()));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let mut cfg = EngineConfig::discover(
                Some(tmp.clone()),
                Some(tmp.join("data")),
                Some("127.0.0.1".into()),
                Some(port),
            );
            cfg.kameleo_install_dir = None;
            cfg.kameleo_legacy_workspace = None;
            cfg.c_db_path = None;
            let st = AppState::new(cfg).unwrap();
            startup_reconcile(&st);
            let app = build_router(st.clone());
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, crate::into_api_service(app)).await;
            });
            Srv {
                st,
                base: format!("http://127.0.0.1:{port}"),
                http: reqwest::Client::builder().no_proxy().build().unwrap(),
                tmp,
                task,
            }
        }

        async fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (u16, Value) {
            let mut rb = self
                .http
                .request(method, format!("{}{path}", self.base))
                .header("X-Kameleo-Token", &self.st.api_token);
            if let Some(b) = body {
                rb = rb.json(&b);
            }
            let resp = rb.send().await.unwrap();
            let code = resp.status().as_u16();
            let text = resp.text().await.unwrap();
            (code, serde_json::from_str(&text).unwrap_or(Value::String(text)))
        }

        async fn create(&self, body: Value) -> String {
            let (code, v) = self.call(reqwest::Method::POST, "/api/profiles", Some(body)).await;
            assert_eq!(code, 201, "{v}");
            v["id"].as_str().unwrap().to_string()
        }

        /// Re-key a profile created through the API to `to` directly in the DB and on disk: simulates a row
        /// created by an older build before the reserved ids (`trash`, `restore` ...) were rejected.
        fn rekey_as_legacy(&self, from: &str, to: &str) {
            let con = rusqlite::Connection::open(&self.st.store.db_path).unwrap();
            let raw: String = con
                .query_row("SELECT data_json FROM profiles WHERE id = ?1", [from], |r| r.get(0))
                .unwrap();
            let mut v: Value = serde_json::from_str(&raw).unwrap();
            v["id"] = json!(to);
            con.execute(
                "UPDATE profiles SET id = ?1, data_json = ?2 WHERE id = ?3",
                rusqlite::params![to, v.to_string(), from],
            )
            .unwrap();
            let src = self.st.store.profile_dir(from).unwrap();
            let dst = self.st.store.config.profiles_dir.join(to);
            std::fs::rename(&src, &dst).unwrap();
            std::fs::write(dst.join("profile.json"), serde_json::to_string_pretty(&v).unwrap()).unwrap();
        }

        fn stop(self) {
            self.task.abort();
            let _ = std::fs::remove_dir_all(&self.tmp);
        }
    }

    use reqwest::Method as M;

    #[tokio::test]
    async fn test_trash_list_restore_round_trip_and_trashed_profile_hidden_everywhere() {
        let s = Srv::start("rt").await;
        let id = s.create(json!({"name": "TrashMe", "tags": ["t1"], "browserSettings": {"headless": true}})).await;
        let other = s.create(json!({"name": "Stays"})).await;
        let pdir = s.st.store.profile_dir(&id).unwrap();
        let cookie_rel = "browser/Default/Network/Cookies";
        std::fs::create_dir_all(pdir.join("browser/Default/Network")).unwrap();
        std::fs::write(pdir.join(cookie_rel), b"SQLite format 3\0fake").unwrap();
        let (_, before) = s.call(M::GET, &format!("/api/profiles/{id}"), None).await;

        let (code, v) = s.call(M::POST, &format!("/api/profiles/{id}/trash"), None).await;
        assert_eq!(code, 200, "{v}");
        assert_eq!(v["trashed"], true);
        assert_eq!(v["id"], id.as_str());
        let deleted_at = v["deletedAt"].as_str().unwrap().to_string();
        // RFC3339 UTC, e.g. 2026-12-05T10:20:30.123Z
        let b = deleted_at.as_bytes();
        assert!(
            b.len() == 24 && b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && b[13] == b':' && b[19] == b'.' && b[23] == b'Z',
            "UTC RFC3339 expected: {deleted_at}"
        );
        assert!(!pdir.exists());
        assert!(s.st.store.trash_dir().join(&id).join(cookie_rel).exists());

        // Hidden from list, search, get, start, export, duplicate, cookies, update.
        let (_, list) = s.call(M::GET, "/api/profiles", None).await;
        let ids: Vec<&str> = list["profiles"].as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap()).collect();
        assert_eq!(ids, vec![other.as_str()]);
        let (_, list_q) = s.call(M::GET, "/api/profiles?q=TrashMe", None).await;
        assert!(list_q["profiles"].as_array().unwrap().is_empty());
        let (_, search) = s.call(M::POST, "/api/profiles/search", Some(json!({"globalFilter": "TrashMe"}))).await;
        assert_eq!(search["totalCount"], 0, "{search}");
        for (m, path) in [
            (M::GET, format!("/api/profiles/{id}")),
            (M::POST, format!("/api/profiles/{id}/start")),
            (M::GET, format!("/api/profiles/{id}/export")),
            (M::POST, format!("/api/profiles/{id}/duplicate")),
            (M::GET, format!("/api/profiles/{id}/cookies")),
            (M::POST, format!("/api/profiles/{id}/trash")),
        ] {
            let (code, v) = s.call(m.clone(), &path, None).await;
            assert_eq!(code, 404, "{m} {path}: {v}");
        }
        let (code, _) = s.call(M::PUT, &format!("/api/profiles/{id}"), Some(json!({"name": "x"}))).await;
        assert_eq!(code, 404);
        let cookies = json!({"cookies": [{"name": "c", "value": "v", "url": "https://x.example.com/"}]});
        let (code, v) = s.call(M::POST, &format!("/api/profiles/{id}/cookies"), Some(cookies)).await;
        assert_eq!(code, 404, "{v}");
        let (code, v) = s.call(M::DELETE, &format!("/api/profiles/{id}/cookies"), None).await;
        assert_eq!(code, 404, "{v}");
        assert!(!pdir.exists(), "no cookie call may recreate profiles/<id> of a trashed profile");

        // GET /api/trash
        let (code, t) = s.call(M::GET, "/api/trash", None).await;
        assert_eq!(code, 200);
        let items = t["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["id"], id.as_str());
        assert_eq!(items[0]["name"], "TrashMe");
        assert_eq!(items[0]["deletedAt"], deleted_at.as_str());
        assert!(items[0]["sizeBytes"].as_u64().unwrap() > 0);
        assert_eq!(items[0]["profile"], before, "trash item profile must have the GET /api/profiles/{{id}} shape");

        // Restore
        let (code, r) = s.call(M::POST, &format!("/api/trash/{id}/restore"), None).await;
        assert_eq!(code, 200, "{r}");
        assert_eq!(r["restored"], true);
        assert_eq!(r["profile"], before);
        let (_, after) = s.call(M::GET, &format!("/api/profiles/{id}"), None).await;
        assert_eq!(after, before);
        assert_eq!(std::fs::read(pdir.join(cookie_rel)).unwrap(), b"SQLite format 3\0fake");
        let (_, t) = s.call(M::GET, "/api/trash", None).await;
        assert!(t["items"].as_array().unwrap().is_empty());
        let (code, _) = s.call(M::POST, &format!("/api/trash/{id}/restore"), None).await;
        assert_eq!(code, 404);
        s.stop();
    }

    #[tokio::test]
    async fn test_trash_busy_409_and_batch_mixed_results() {
        let s = Srv::start("batch").await;
        let a = s.create(json!({"name": "A"})).await;
        let b = s.create(json!({"name": "B"})).await;
        let busy = s.create(json!({"name": "Busy"})).await;

        // Busy (another offline op holds the guard) -> 409 and profile untouched.
        let guard = s.st.runtime.try_lock_for_offline_op(&busy).unwrap();
        let (code, v) = s.call(M::POST, &format!("/api/profiles/{busy}/trash"), None).await;
        assert_eq!(code, 409, "{v}");
        assert!(s.st.store.get_profile(&busy).unwrap().is_some());
        let (code, _) = s.call(M::POST, "/api/profiles/nope/trash", None).await;
        assert_eq!(code, 404);

        let (code, v) = s
            .call(M::POST, "/api/profiles/trash", Some(json!({"ids": [a, "missing-id", busy, b]})))
            .await;
        assert_eq!(code, 200, "{v}");
        let r = v["results"].as_array().unwrap();
        assert_eq!(r.len(), 4);
        assert_eq!((r[0]["id"].as_str().unwrap(), &r[0]["trashed"]), (a.as_str(), &json!(true)));
        assert!(r[0]["deletedAt"].is_string());
        assert_eq!(r[1]["trashed"], false);
        assert_eq!(r[1]["status"], 404);
        assert!(r[1]["error"].is_string());
        assert_eq!(r[2]["trashed"], false);
        assert_eq!(r[2]["status"], 409);
        assert_eq!(r[3]["trashed"], true, "one failure must not stop the others");
        drop(guard);

        // Batch restore: a ok, unknown 404, b conflicts with a live profile of the same id (case alias).
        s.create(json!({"id": b.to_ascii_uppercase(), "name": "Alias"})).await;
        let (code, v) = s
            .call(M::POST, "/api/trash/restore", Some(json!({"ids": [a, "missing-id", b]})))
            .await;
        assert_eq!(code, 200, "{v}");
        let r = v["results"].as_array().unwrap();
        assert_eq!(r[0], json!({"id": a, "restored": true}));
        assert_eq!((r[1]["restored"].clone(), r[1]["status"].clone()), (json!(false), json!(404)));
        assert_eq!((r[2]["restored"].clone(), r[2]["status"].clone()), (json!(false), json!(409)));
        let (code, v) = s.call(M::POST, &format!("/api/trash/{b}/restore"), None).await;
        assert_eq!(code, 409, "{v}");

        // Body validation.
        let too_many: Vec<String> = (0..1001).map(|i| format!("id{i}")).collect();
        for body in [json!({"ids": too_many}), json!({"nope": 1}), json!({"ids": [1, 2]}), json!([])] {
            let (code, _) = s.call(M::POST, "/api/profiles/trash", Some(body.clone())).await;
            assert_eq!(code, 400, "{body}");
            let (code, _) = s.call(M::POST, "/api/trash/restore", Some(body.clone())).await;
            assert_eq!(code, 400, "{body}");
        }
        let resp = s
            .http
            .post(format!("{}/api/profiles/trash", s.base))
            .header("X-Kameleo-Token", &s.st.api_token)
            .body("{not json")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 400);
        let (code, v) = s.call(M::POST, "/api/profiles/trash", Some(json!({"ids": []}))).await;
        assert_eq!((code, v), (200, json!({"results": []})));
        s.stop();
    }

    #[tokio::test]
    async fn test_purge_single_all_older_than_days_and_validation() {
        let s = Srv::start("purge").await;
        let mut ids = Vec::new();
        for n in 0..3 {
            let id = s.create(json!({"name": format!("P{n}")})).await;
            let (code, _) = s.call(M::POST, &format!("/api/profiles/{id}/trash"), None).await;
            assert_eq!(code, 200);
            ids.push(id);
        }
        let (code, v) = s.call(M::DELETE, &format!("/api/trash/{}", ids[0]), None).await;
        assert_eq!((code, v), (200, json!({"purged": true, "cleanupPending": false})));
        assert!(!s.st.store.trash_dir().join(&ids[0]).exists());
        let (code, _) = s.call(M::DELETE, &format!("/api/trash/{}", ids[0]), None).await;
        assert_eq!(code, 404);

        for bad in ["-1", "abc", "1.5", ""] {
            let (code, v) = s.call(M::DELETE, &format!("/api/trash?olderThanDays={bad}"), None).await;
            assert_eq!(code, 400, "olderThanDays={bad}: {v}");
        }
        let (code, v) = s.call(M::DELETE, "/api/trash?olderThanDays=1", None).await;
        assert_eq!((code, v), (200, json!({"purged": 0, "cleanupPending": false})));
        let (code, v) = s.call(M::DELETE, "/api/trash?olderThanDays=99999999999999999999999", None).await;
        assert_eq!((code, v), (200, json!({"purged": 0, "cleanupPending": false})));
        let (code, v) = s.call(M::DELETE, "/api/trash?olderThanDays=0", None).await;
        assert_eq!((code, v), (200, json!({"purged": 2, "cleanupPending": false})));
        let (_, t) = s.call(M::GET, "/api/trash", None).await;
        assert!(t["items"].as_array().unwrap().is_empty());

        let id = s.create(json!({"name": "Last"})).await;
        s.call(M::POST, &format!("/api/profiles/{id}/trash"), None).await;
        let (code, v) = s.call(M::DELETE, "/api/trash", None).await;
        assert_eq!((code, v), (200, json!({"purged": 1, "cleanupPending": false})));
        let (code, v) = s.call(M::DELETE, "/api/trash", None).await;
        assert_eq!((code, v), (200, json!({"purged": 0, "cleanupPending": false})));
        s.stop();
    }

    /// Review finding: `DELETE /api/trash?olderthandays=30` (or any other unknown key) emptied the whole bin.
    #[tokio::test]
    async fn test_purge_all_rejects_unknown_or_repeated_query_keys() {
        let s = Srv::start("purgeq").await;
        for n in 0..2 {
            let id = s.create(json!({"name": format!("Q{n}")})).await;
            let (code, _) = s.call(M::POST, &format!("/api/profiles/{id}/trash"), None).await;
            assert_eq!(code, 200);
        }
        for q in [
            "olderthandays=30",
            "OlderThanDays=30",
            "older_than_days=30",
            "olderThan=30",
            "days=30",
            "all=true",
            "=30",
            "olderThanDays=30&olderThanDays=0",
            "olderThanDays=30&x=1",
            "x",
        ] {
            let (code, v) = s.call(M::DELETE, &format!("/api/trash?{q}"), None).await;
            assert_eq!(code, 400, "?{q}: {v}");
            assert!(v["error"].is_string(), "?{q}: {v}");
            let (_, t) = s.call(M::GET, "/api/trash", None).await;
            assert_eq!(t["items"].as_array().unwrap().len(), 2, "?{q} must not purge anything");
        }
        // The agreed forms keep working: ?olderThanDays=N and no query at all.
        let (code, v) = s.call(M::DELETE, "/api/trash?olderThanDays=1", None).await;
        assert_eq!((code, v), (200, json!({"purged": 0, "cleanupPending": false})));
        let (code, v) = s.call(M::DELETE, "/api/trash?", None).await;
        assert_eq!((code, v), (200, json!({"purged": 2, "cleanupPending": false})));
        s.stop();
    }

    /// Review finding: a cookie write racing a trash left a row-less `profiles/<id>` that blocked restore with a
    /// permanent 409. The handler now re-checks under the guard; restore also absorbs such a leftover.
    #[tokio::test]
    async fn test_restore_succeeds_despite_leftover_staged_cookie_dir() {
        let s = Srv::start("leftover").await;
        let id = s.create(json!({"name": "Raced", "browserSettings": {"headless": true}})).await;
        let pdir = s.st.store.profile_dir(&id).unwrap();
        let (code, _) = s.call(M::POST, &format!("/api/profiles/{id}/trash"), None).await;
        assert_eq!(code, 200);
        // What the racing offline cookie write used to leave behind.
        let staged = [json!({"name": "late", "value": "1", "url": "https://late.example.com/"})];
        kameleo_core::cookies::add_cookies_offline(&pdir, &staged).unwrap();
        assert!(pdir.join(kameleo_core::cookies::PENDING_SESSION_COOKIES_FILE).exists());

        let (code, r) = s.call(M::POST, &format!("/api/trash/{id}/restore"), None).await;
        assert_eq!(code, 200, "{r}");
        let (code, c) = s.call(M::GET, &format!("/api/profiles/{id}/cookies"), None).await;
        assert_eq!(code, 200);
        let names: Vec<&str> = c["cookies"].as_array().unwrap().iter().map(|c| c["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["late"], "{c}");
        assert!(pdir.join("profile.json").exists());
        s.stop();
    }

    #[tokio::test]
    async fn test_routes_do_not_collide_with_profile_id_routes() {
        let s = Srv::start("routes").await;
        // New profiles can no longer take an id that is a static route segment (integration (d)).
        for reserved in ["trash", "TRASH", "search", "stop-all", "import", "import-legacy"] {
            let (code, v) = s
                .call(M::POST, "/api/profiles", Some(json!({"id": reserved, "name": "Reserved"})))
                .await;
            assert_eq!(code, 400, "{reserved}: {v}");
        }
        // Rows created by older builds with such ids still work through their own routes (forwarders).
        let tmp_a = s.create(json!({"name": "NamedTrash"})).await;
        s.rekey_as_legacy(&tmp_a, "trash");
        let trash_named = "trash".to_string();
        let restore_named = s.create(json!({"id": "restore", "name": "NamedRestore"})).await;
        let plain = s.create(json!({"name": "Plain"})).await;

        // POST /api/profiles/trash is the batch endpoint (400 without a body), not a 405 from /{id}.
        let (code, _) = s.call(M::POST, "/api/profiles/trash", None).await;
        assert_eq!(code, 400);
        // /api/profiles/{id} GET/PUT/DELETE keep working for ordinary ids.
        let (code, _) = s.call(M::GET, &format!("/api/profiles/{plain}"), None).await;
        assert_eq!(code, 200);
        let (code, _) = s.call(M::PUT, &format!("/api/profiles/{plain}"), Some(json!({"name": "Plain2"}))).await;
        assert_eq!(code, 200);
        // /api/profiles/{id}/trash with id "trash" reaches the single-trash handler.
        let (code, v) = s.call(M::POST, &format!("/api/profiles/{trash_named}/trash"), None).await;
        assert_eq!(code, 200, "{v}");
        let (code, v) = s.call(M::POST, "/api/profiles/restore/trash", None).await;
        assert_eq!(code, 200, "{v}");
        // DELETE /api/trash/restore purges the profile literally named "restore".
        let (code, v) = s.call(M::DELETE, &format!("/api/trash/{restore_named}"), None).await;
        assert_eq!((code, v), (200, json!({"purged": true, "cleanupPending": false})));
        let (code, v) = s.call(M::POST, "/api/trash/trash/restore", None).await;
        assert_eq!(code, 200, "{v}");
        // GET/PUT/DELETE /api/profiles/trash still reach the profile whose id is literally "trash" (no 405).
        let (code, v) = s.call(M::GET, "/api/profiles/trash", None).await;
        assert_eq!((code, v["id"].clone(), v["name"].clone()), (200, json!("trash"), json!("NamedTrash")));
        let (code, v) = s.call(M::PUT, "/api/profiles/trash", Some(json!({"name": "NamedTrash2"}))).await;
        assert_eq!((code, v["name"].clone()), (200, json!("NamedTrash2")), "{v}");
        let resp = s
            .http
            .put(format!("{}/api/profiles/trash", s.base))
            .header("X-Kameleo-Token", &s.st.api_token)
            .header("Content-Type", "application/json")
            .body("{not json")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 400, "same body rejection as PUT /api/profiles/{{id}}");
        let (code, v) = s.call(M::DELETE, "/api/profiles/trash", None).await;
        assert_eq!((code, v), (200, json!({"deleted": true, "cleanupPending": false})));
        let (code, v) = s.call(M::GET, "/api/profiles/trash", None).await;
        assert_eq!((code, v), (404, json!({"error": "Profile not found"})));
        let (code, _) = s.call(M::DELETE, "/api/profiles/trash", None).await;
        assert_eq!(code, 404);
        assert!(s.st.store.list_trash().unwrap().iter().all(|e| e.id != "trash"));

        // DELETE /api/profiles/{id} stays a direct permanent delete (nothing lands in the trash).
        let pdir = s.st.store.profile_dir(&plain).unwrap();
        assert!(pdir.exists());
        let (code, v) = s.call(M::DELETE, &format!("/api/profiles/{plain}"), None).await;
        assert_eq!((code, v), (200, json!({"deleted": true, "cleanupPending": false})));
        assert!(!pdir.exists());
        let (_, t) = s.call(M::GET, "/api/trash", None).await;
        assert!(t["items"].as_array().unwrap().is_empty());
        assert!(!s.st.store.trash_dir().join(&plain).exists());

        // Same security guard as every /api route: cross-origin and tokenless browser requests are rejected.
        let resp = s
            .http
            .get(format!("{}/api/trash", s.base))
            .header("Origin", "http://evil.example")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        let resp = s
            .http
            .delete(format!("{}/api/trash", s.base))
            .header("Sec-Fetch-Site", "same-origin")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 401);
        s.stop();
    }

    #[tokio::test]
    async fn test_startup_reconcile_recreates_orphan_trash_dir() {
        let s = Srv::start("recon").await;
        let id = s.create(json!({"name": "Orphan"})).await;
        let (code, _) = s.call(M::POST, &format!("/api/profiles/{id}/trash"), None).await;
        assert_eq!(code, 200);
        // Simulate a crash that lost the row (dir + profile.json remain), plus a stale .purge leftover.
        s.st.store.purge_trashed_profile(&id).unwrap();
        let tdir = s.st.store.trash_dir().join(&id);
        std::fs::create_dir_all(tdir.join("browser")).unwrap();
        assert!(s.st.store.list_profiles("", "", "").unwrap().is_empty());
        std::fs::write(tdir.join("profile.json"), serde_json::to_string(&json!({"id": id, "name": "Orphan"})).unwrap()).unwrap();
        let leftover = s.st.store.trash_dir().join(".purge").join("old-leftover");
        std::fs::create_dir_all(&leftover).unwrap();

        startup_reconcile(&s.st);
        let (_, t) = s.call(M::GET, "/api/trash", None).await;
        assert_eq!(t["items"][0]["id"], id.as_str(), "{t}");
        assert_eq!(t["items"][0]["name"], "Orphan");
        for _ in 0..100 {
            if !leftover.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(!leftover.exists(), "pending purge leftovers are retried at startup");
        let (code, r) = s.call(M::POST, &format!("/api/trash/{id}/restore"), None).await;
        assert_eq!(code, 200, "{r}");
        assert_eq!(r["profile"]["name"], "Orphan");
        s.stop();
    }

    fn sorted(mut v: Vec<String>) -> Vec<String> {
        v.sort();
        v
    }

    fn ids_at(v: &Value, list_key: &str) -> Vec<String> {
        v[list_key]
            .as_array()
            .unwrap_or_else(|| panic!("no array {list_key:?} in {v}"))
            .iter()
            .map(|p| p["id"].as_str().unwrap().to_string())
            .collect()
    }

    fn header_str(h: &reqwest::header::HeaderMap, name: &str) -> String {
        h.get(name).and_then(|v| v.to_str().ok()).unwrap_or("").to_string()
    }

    /// One raw HTTP/1.1 request (reqwest always sends the real Host header).
    async fn raw_http(base: &str, req: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(base.trim_start_matches("http://")).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), s.read_to_end(&mut buf)).await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// `GET /api/profile-ids`: `{"active":[...],"trashed":[...]}`, sorted, both lists from one snapshot, an id
    /// may be in both; `Cache-Control: no-store`; query strings ignored; HEAD served; 500 + json_err on a DB error.
    #[tokio::test]
    async fn test_profile_ids_route_contract() {
        let s = Srv::start("ids").await;
        let url = format!("{}/api/profile-ids", s.base);
        let (code, v) = s.call(M::GET, "/api/profile-ids", None).await;
        assert_eq!((code, v), (200, json!({"active": [], "trashed": []})));
        let (_, health) = s.call(M::GET, "/api/health", None).await;
        assert_eq!(health["profileIdSnapshot"], true, "capability flag for UI feature detection: {health}");

        let a = s.create(json!({"name": "A"})).await;
        let b = s.create(json!({"name": "B"})).await;
        let (code, _) = s.call(M::POST, &format!("/api/profiles/{b}/trash"), None).await;
        assert_eq!(code, 200);
        let dual = s.create(json!({"id": "dual", "name": "Dual old"})).await;
        let (code, _) = s.call(M::POST, "/api/profiles/dual/trash", None).await;
        assert_eq!(code, 200);
        assert_eq!(s.create(json!({"id": "dual", "name": "Dual new"})).await, dual);

        let resp = s.http.get(&url).header("X-Kameleo-Token", &s.st.api_token).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let headers = resp.headers().clone();
        let body: Value = resp.json().await.unwrap();
        assert_eq!(header_str(&headers, "cache-control"), "no-store");
        assert!(header_str(&headers, "content-type").starts_with("application/json"), "{headers:?}");
        assert_eq!(header_str(&headers, "x-content-type-options"), "nosniff", "security_guard headers apply");
        assert!(headers.get("access-control-allow-origin").is_none(), "no CORS: a foreign page cannot read it");
        assert_eq!(
            body,
            json!({"active": sorted(vec![a.clone(), dual.clone()]), "trashed": sorted(vec![b.clone(), dual.clone()])})
        );

        // Quiescent: the same sets as GET /api/profiles and GET /api/trash.
        let (_, list) = s.call(M::GET, "/api/profiles", None).await;
        let (_, trash) = s.call(M::GET, "/api/trash", None).await;
        let as_strings = |v: &Value| -> Vec<String> {
            v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
        };
        assert_eq!(as_strings(&body["active"]), sorted(ids_at(&list, "profiles")));
        assert_eq!(as_strings(&body["trashed"]), sorted(ids_at(&trash, "items")));

        // Any query string is ignored (no paging, no filtering).
        let (code, v) = s.call(M::GET, "/api/profile-ids?limit=1&offset=1&q=A", None).await;
        assert_eq!((code, v), (200, body.clone()));
        // HEAD is served by the GET route (headers only).
        let resp = s.http.head(&url).header("X-Kameleo-Token", &s.st.api_token).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(header_str(resp.headers(), "cache-control"), "no-store");
        assert!(resp.bytes().await.unwrap().is_empty());

        // A DB error (here: a non-text id, which the snapshot refuses to drop) is a 500 in the json_err shape,
        // never a shortened list. The caller must abort its prune.
        let con = rusqlite::Connection::open(&s.st.store.db_path).unwrap();
        con.execute(
            "INSERT INTO profiles (id, name, data_json, created_at, updated_at) VALUES (X'00ff', 'b', '{}', 'x', 'x')",
            [],
        )
        .unwrap();
        let resp = s.http.get(&url).header("X-Kameleo-Token", &s.st.api_token).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 500);
        assert_eq!(header_str(resp.headers(), "cache-control"), "no-store");
        let err: Value = resp.json().await.unwrap();
        assert!(err["error"].as_str().is_some_and(|e| !e.is_empty()), "{err}");
        assert_eq!(err.as_object().unwrap().len(), 1, "{err}");
        con.execute("DELETE FROM profiles WHERE typeof(id) = 'blob'", []).unwrap();
        let (code, v) = s.call(M::GET, "/api/profile-ids", None).await;
        assert_eq!((code, v), (200, body));
        s.stop();
    }

    /// The new static path shadows no profile id, and it sits behind the same guard as every /api route.
    #[tokio::test]
    async fn test_profile_ids_route_does_not_shadow_and_is_guarded() {
        let s = Srv::start("idsguard").await;
        let url = format!("{}/api/profile-ids", s.base);
        // Not reserved: a profile whose id is literally "profile-ids" can be created and reached.
        assert_eq!(s.create(json!({"id": "profile-ids", "name": "Literal"})).await, "profile-ids");
        let (code, v) = s.call(M::GET, "/api/profiles/profile-ids", None).await;
        assert_eq!((code, v["id"].clone(), v["name"].clone()), (200, json!("profile-ids"), json!("Literal")));
        let (code, v) = s.call(M::GET, "/api/profile-ids", None).await;
        assert_eq!((code, v), (200, json!({"active": ["profile-ids"], "trashed": []})));
        let (code, v) = s.call(M::POST, "/api/profiles/profile-ids/trash", None).await;
        assert_eq!(code, 200, "{v}");
        let (code, v) = s.call(M::GET, "/api/profile-ids", None).await;
        assert_eq!((code, v), (200, json!({"active": [], "trashed": ["profile-ids"]})));
        let (code, v) = s.call(M::POST, "/api/trash/profile-ids/restore", None).await;
        assert_eq!(code, 200, "{v}");

        // Read-only: every other method is 405 (with the token, so the guard lets it through to routing).
        for m in [M::POST, M::PUT, M::DELETE, M::PATCH] {
            let (code, v) = s.call(m.clone(), "/api/profile-ids", Some(json!({"active": []}))).await;
            assert_eq!(code, 405, "{m}: {v}");
        }
        let (code, v) = s.call(M::GET, "/api/profile-ids", None).await;
        assert_eq!((code, v), (200, json!({"active": ["profile-ids"], "trashed": []})));

        // Foreign Origin (even with the token) and cross-site fetch metadata -> 403.
        let resp = s
            .http
            .get(&url)
            .header("X-Kameleo-Token", &s.st.api_token)
            .header("Origin", "http://evil.example")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        let resp = s
            .http
            .get(&url)
            .header("X-Kameleo-Token", &s.st.api_token)
            .header("Sec-Fetch-Site", "cross-site")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 403);
        // Browser-originated without the token -> 401.
        let resp = s.http.get(&url).header("Sec-Fetch-Site", "same-origin").send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 401);
        let v: Value = resp.json().await.unwrap();
        assert_eq!(v, json!({"error": "Unauthorized: missing or invalid X-Kameleo-Token"}));
        // DNS rebinding: a non-loopback Host header -> 403.
        let token = &s.st.api_token;
        let r = raw_http(
            &s.base,
            &format!("GET /api/profile-ids HTTP/1.1\r\nHost: evil.example\r\nX-Kameleo-Token: {token}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        assert!(!r.contains("profile-ids\"]"), "{r}");
        // Same-user policy as GET /api/profiles: a tokenless non-browser client of the engine's own OS user is served.
        let resp = s.http.get(&url).send().await.unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        s.stop();
    }
}
