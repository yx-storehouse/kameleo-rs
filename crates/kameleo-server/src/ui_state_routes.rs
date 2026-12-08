//! HTTP API for non-secret SQLite UI state persistence (`GET` / `PUT /api/ui-state`).
//!
//! Store implementation and server-side secret guard live in `kameleo_core::store` (`ui_state.rs`).
//! Both endpoints sit behind `security_guard` with `token_always_required = true`, enforce a
//! route-level 4 MiB body limit (`UI_STATE_MAX_BODY_BYTES`), and return `Cache-Control: no-store`.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Map, Value};

use kameleo_core::store::{
    is_valid_ui_state_rev, UiStateBaseRev, UiStateError, UI_STATE_ID_MAX_CHARS,
    UI_STATE_MAX_BODY_BYTES,
};

use crate::vault::no_store;
use crate::AppState;

/// Routes merged into the main router by `build_router` (before the outer security/body-limit layers).
pub(crate) fn router() -> Router<Arc<AppState>> {
    Router::new().route(
        "/api/ui-state",
        get(handle_ui_state_get)
            .put(handle_ui_state_put)
            .layer(DefaultBodyLimit::max(UI_STATE_MAX_BODY_BYTES)),
    )
}

/// Parsed `PUT /api/ui-state` envelope. Deliberately does NOT implement `Debug` so unvalidated
/// payloads containing accidentally supplied secrets can never be formatted into logs.
struct PutBody {
    base_version: u64,
    base_rev: UiStateBaseRev,
    data: Map<String, Value>,
}

fn parse_put_body(raw: &[u8]) -> Result<PutBody, String> {
    let value: Value = serde_json::from_slice(raw).map_err(|e| {
        format!(
            "Invalid JSON body at line {} column {}",
            e.line(),
            e.column()
        )
    })?;
    let Value::Object(mut obj) = value else {
        return Err(
            "Body must be a JSON object {\"baseVersion\": <integer>, \"data\": <object>}".into(),
        );
    };
    let base_version = match obj.remove("baseVersion") {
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
    let base_rev = match obj.remove("baseRev") {
        None => UiStateBaseRev::Any,
        Some(Value::Null) => UiStateBaseRev::Empty,
        Some(Value::String(s))
            if s.chars().count() <= UI_STATE_ID_MAX_CHARS && is_valid_ui_state_rev(&s) =>
        {
            UiStateBaseRev::Is(s)
        }
        Some(_) => return Err("baseRev must be 32 lowercase hex characters or null".into()),
    };
    if !obj.is_empty() {
        return Err("Unknown field in UI state PUT body".into());
    }
    Ok(PutBody {
        base_version,
        base_rev,
        data,
    })
}

fn err_json(status: StatusCode, code: &'static str, msg: impl Into<String>) -> Response {
    no_store((status, Json(json!({ "error": msg.into(), "code": code }))).into_response())
}

fn ui_state_err_into_response(err: UiStateError) -> Response {
    let resp = match err {
        UiStateError::Conflict {
            current,
            epoch,
            rev,
            updated_at,
        } => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "ui state version conflict",
                "code": "ui_state_conflict",
                "version": current,
                "epoch": epoch,
                "rev": rev,
                "updatedAt": updated_at,
            })),
        )
            .into_response(),
        UiStateError::SecretRejected { path, reason } => {
            // Never log the rejected value (UiStateError does not retain it).
            tracing::warn!(
                path = %path,
                reason = reason,
                "ui_state: rejected secret field in PUT /api/ui-state"
            );
            (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": format!("Secret field rejected at {path}: {reason}"),
                    "code": "ui_state_secret_rejected",
                    "path": path,
                })),
            )
                .into_response()
        }
        UiStateError::Invalid(msg) => {
            return err_json(StatusCode::BAD_REQUEST, "ui_state_invalid", msg);
        }
        UiStateError::TooLarge { limit } => {
            return err_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                "ui_state_too_large",
                format!(
                    "UI state payload exceeds {} MiB limit",
                    limit / (1024 * 1024)
                ),
            );
        }
        UiStateError::Corrupt(detail) => {
            tracing::error!(
                detail = %detail,
                "ui_state: stored SQLite row is corrupt; left untouched"
            );
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ui_state_corrupt",
                format!("UI state row is unreadable or corrupt: {detail}. The row was left untouched."),
            );
        }
        UiStateError::Io(detail) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "ui_state_io",
                format!("UI state I/O error: {detail}"),
            );
        }
    };
    no_store(resp)
}

/// `GET /api/ui-state` -> `{"version", "epoch", "rev", "data", "updatedAt"}`.
pub(crate) async fn handle_ui_state_get(State(st): State<Arc<AppState>>) -> Response {
    let store = st.store.clone();
    match tokio::task::spawn_blocking(move || store.get_ui_state()).await {
        Ok(Ok(doc)) => no_store(Json(doc).into_response()),
        Ok(Err(e)) => ui_state_err_into_response(e),
        Err(e) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "ui_state_io",
            format!("UI state task failed: {e}"),
        ),
    }
}

/// `PUT /api/ui-state` with `{"baseVersion": u64, "baseRev"?: string|null, "data": {...}}` ->
/// `{"version", "epoch", "rev", "updatedAt"}`.
pub(crate) async fn handle_ui_state_put(
    State(st): State<Arc<AppState>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match body {
        Ok(b) => b,
        Err(rej) => {
            let status = rej.status();
            if status == StatusCode::PAYLOAD_TOO_LARGE {
                return err_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "ui_state_too_large",
                    format!(
                        "UI state payload exceeds {} MiB limit",
                        UI_STATE_MAX_BODY_BYTES / (1024 * 1024)
                    ),
                );
            }
            return err_json(
                status,
                "ui_state_invalid",
                format!("Failed to read UI state payload: {}", rej.body_text()),
            );
        }
    };
    if body.len() > UI_STATE_MAX_BODY_BYTES {
        return err_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            "ui_state_too_large",
            format!(
                "UI state payload exceeds {} MiB limit",
                UI_STATE_MAX_BODY_BYTES / (1024 * 1024)
            ),
        );
    }

    let PutBody {
        base_version,
        base_rev,
        data,
    } = match parse_put_body(&body) {
        Ok(parsed) => parsed,
        Err(msg) => return err_json(StatusCode::BAD_REQUEST, "ui_state_invalid", msg),
    };
    drop(body);

    let store = st.store.clone();
    match tokio::task::spawn_blocking(move || store.put_ui_state(base_version, &base_rev, data))
        .await
    {
        Ok(Ok(written)) => no_store(Json(written).into_response()),
        Ok(Err(e)) => ui_state_err_into_response(e),
        Err(e) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "ui_state_io",
            format!("UI state task failed: {e}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use kameleo_core::config::EngineConfig;
    use uuid::Uuid;

    use super::*;

    struct RouteSrv {
        st: Arc<AppState>,
        base: String,
        http: reqwest::Client,
        tmp: PathBuf,
        task: tokio::task::JoinHandle<()>,
    }

    impl RouteSrv {
        async fn start(tag: &str) -> Self {
            let tmp = std::env::temp_dir()
                .join(format!("km_ui_state_srv_{tag}_{}", Uuid::new_v4().simple()));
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
            let app = router().with_state(st.clone());
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            Self {
                st,
                base: format!("http://127.0.0.1:{port}"),
                http: reqwest::Client::builder().no_proxy().build().unwrap(),
                tmp,
                task,
            }
        }
    }

    impl Drop for RouteSrv {
        fn drop(&mut self) {
            self.task.abort();
            let _ = std::fs::remove_dir_all(&self.tmp);
        }
    }

    #[test]
    fn parse_put_body_validates_envelope() {
        assert!(parse_put_body(b"[]").is_err());
        assert!(parse_put_body(b"{}").is_err());
        assert!(parse_put_body(b"{\"baseVersion\":-1,\"data\":{}}").is_err());
        assert!(parse_put_body(b"{\"baseVersion\":0,\"data\":[]}").is_err());
        assert!(parse_put_body(b"{\"baseVersion\":0,\"data\":{},\"baseRev\":\"bad\"}").is_err());
        assert!(parse_put_body(b"{\"baseVersion\":0,\"data\":{},\"extra\":1}").is_err());

        let parsed = parse_put_body(b"{\"baseVersion\":0,\"baseRev\":null,\"data\":{}}").unwrap();
        assert_eq!(parsed.base_version, 0);
        assert_eq!(parsed.base_rev, UiStateBaseRev::Empty);
        assert!(parsed.data.is_empty());

        let rev = "a".repeat(32);
        let raw = format!("{{\"baseVersion\":3,\"baseRev\":\"{rev}\",\"data\":{{\"theme\":\"dark\"}}}}");
        let parsed = parse_put_body(raw.as_bytes()).unwrap();
        assert_eq!(parsed.base_version, 3);
        assert_eq!(parsed.base_rev, UiStateBaseRev::Is(rev));
    }

    #[tokio::test]
    async fn ui_state_routes_lifecycle_guard_limit_and_corrupt() {
        let srv = RouteSrv::start("full").await;
        let url = format!("{}/api/ui-state", srv.base);

        // 1. Empty GET
        let r = srv.http.get(&url).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers().get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let doc: Value = r.json().await.unwrap();
        assert_eq!(
            doc,
            json!({ "version": 0, "epoch": null, "rev": null, "data": {}, "updatedAt": null })
        );

        // 2. CAS PUT 0 -> 1
        let r = srv
            .http
            .put(&url)
            .json(&json!({
                "baseVersion": 0,
                "baseRev": null,
                "data": { "theme": "dark", "customFolders": ["TeamA"] }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers().get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let w1: Value = r.json().await.unwrap();
        assert_eq!(w1["version"], 1);
        let epoch1 = w1["epoch"].as_str().unwrap().to_owned();
        let rev1 = w1["rev"].as_str().unwrap().to_owned();

        // 3. Stale PUT -> 409 ui_state_conflict
        let r = srv
            .http
            .put(&url)
            .json(&json!({ "baseVersion": 0, "data": { "theme": "light" } }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CONFLICT);
        assert_eq!(
            r.headers().get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let c: Value = r.json().await.unwrap();
        assert_eq!(c["code"], "ui_state_conflict");
        assert_eq!(c["version"], 1);
        assert_eq!(c["epoch"], epoch1);
        assert_eq!(c["rev"], rev1);

        // 4. Secret rejection -> 400 ui_state_secret_rejected with ZERO secret echo
        let secret = "ROUTE_SECRET_XYZ_9876";
        let r = srv
            .http
            .put(&url)
            .json(&json!({
                "baseVersion": 1,
                "baseRev": rev1,
                "data": { "accounts": [{ "id": "ac-1", "password": secret }] }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            r.headers().get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let raw_txt = r.text().await.unwrap();
        assert!(!raw_txt.contains(secret), "secret leaked in 400 body");
        let rej: Value = serde_json::from_str(&raw_txt).unwrap();
        assert_eq!(rej["code"], "ui_state_secret_rejected");
        assert_eq!(rej["path"], "data.accounts[0].password");

        // 5. > 4 MiB body -> 413 ui_state_too_large
        let oversized = vec![b'x'; UI_STATE_MAX_BODY_BYTES + 1];
        let r = srv
            .http
            .put(&url)
            .header("Content-Type", "application/json")
            .body(oversized)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            r.headers().get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let tl: Value = r.json().await.unwrap();
        assert_eq!(tl["code"], "ui_state_too_large");

        // 6. Corrupt DB row -> 500 ui_state_corrupt (never overwritten)
        {
            let con = rusqlite::Connection::open(&srv.st.store.db_path).unwrap();
            con.execute("UPDATE ui_state SET data_json = '[]' WHERE id = 1", [])
                .unwrap();
        }
        let r = srv.http.get(&url).send().await.unwrap();
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            r.headers().get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let cr: Value = r.json().await.unwrap();
        assert_eq!(cr["code"], "ui_state_corrupt");
    }
}
