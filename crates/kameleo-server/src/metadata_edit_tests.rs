//! PUT /api/profiles/{id} while the profile is running / busy: only `name` / `notes` / `tags` / `folder` may change,
//! and such an edit is mutually exclusive with offline ops (delete, recycle bin, full update) of the same profile.
//!
//! The run state itself is exercised end-to-end by `tests/test_v212_backend_fixes.py` (real headless kernels); here
//! the guards are held directly, which is what a concurrent request does.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::Method as M;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::trash_routes::startup_reconcile;
use crate::{build_router, is_metadata_only_update, AppState};
use kameleo_core::config::EngineConfig;

struct Srv {
    st: Arc<AppState>,
    base: String,
    http: reqwest::Client,
    tmp: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Srv {
    async fn start(tag: &str) -> Self {
        let tmp = std::env::temp_dir().join(format!("km_meta_srv_{tag}_{}", Uuid::new_v4().simple()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut cfg =
            EngineConfig::discover(Some(tmp.clone()), Some(tmp.join("data")), Some("127.0.0.1".into()), Some(port));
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

    async fn call(&self, method: M, path: &str, body: Option<Value>) -> (u16, Value) {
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
        let (code, v) = self.call(M::POST, "/api/profiles", Some(body)).await;
        assert_eq!(code, 201, "{v}");
        v["id"].as_str().unwrap().to_string()
    }

    fn stop(self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.tmp);
    }
}

#[test]
fn metadata_only_classification() {
    let id = "abc-123";
    for ok in [
        json!({"name": "x"}),
        json!({"notes": "", "tags": ["a"], "folder": "F"}),
        json!({"id": "abc-123", "name": "x"}),
        json!({"id": "ABC-123", "tags": "a,b"}),
    ] {
        assert!(is_metadata_only_update(&ok, id), "{ok}");
    }
    for bad in [
        json!({}),
        json!({"id": "abc-123"}),
        json!({"id": "other", "name": "x"}),
        json!({"id": 5, "name": "x"}),
        json!({"name": "x", "proxy": {"scheme": "none"}}),
        json!({"name": "x", "fingerprint": {}}),
        json!({"name": "x", "browserSettings": {"headless": true}}),
        json!({"name": "x", "spoofing": {}}),
        json!({"Name": "x"}),
        json!(["name"]),
        json!("name"),
        Value::Null,
    ] {
        assert!(!is_metadata_only_update(&bad, id), "{bad}");
    }
}

#[tokio::test]
async fn put_while_busy_only_metadata_and_never_races_offline_ops() {
    let s = Srv::start("busy").await;
    let id = s.create(json!({"name": "Orig", "notes": "n0", "tags": ["a"], "folder": "F0"})).await;
    let path = format!("/api/profiles/{id}");
    let (_, before) = s.call(M::GET, &path, None).await;

    // A metadata edit in flight (stands in for "running": both make the offline guard fail).
    let meta = s.st.runtime.try_lock_for_metadata_op(&id).unwrap();
    // Non-metadata PUT -> 409 at once, nothing written.
    let (code, v) = s.call(M::PUT, &path, Some(json!({"name": "X", "proxy": {"scheme": "none"}}))).await;
    assert_eq!(code, 409, "{v}");
    assert!(v.to_string().contains("only name, notes, tags and folder"), "{v}");
    // Delete / recycle bin -> 409 while a metadata edit holds the profile (cannot recreate a deleted dir).
    let (code, v) = s.call(M::DELETE, &path, None).await;
    assert_eq!(code, 409, "{v}");
    let (code, v) = s.call(M::POST, &format!("/api/profiles/{id}/trash"), None).await;
    assert_eq!(code, 409, "{v}");
    // A metadata PUT waits for the other edit instead of failing.
    let releaser = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(meta);
    });
    let t0 = Instant::now();
    let (code, v) = s
        .call(M::PUT, &path, Some(json!({"id": id.to_ascii_uppercase(), "name": "Renamed", "notes": "n1", "tags": ["x"], "folder": "Proj"})))
        .await;
    releaser.await.unwrap();
    assert_eq!(code, 200, "{v}");
    assert!(t0.elapsed() >= Duration::from_millis(250), "must have waited for the other edit");
    assert_eq!((v["name"].as_str(), v["notes"].as_str(), v["folder"].as_str()), (Some("Renamed"), Some("n1"), Some("Proj")));
    assert_eq!(v["tags"], json!(["x"]));
    assert_eq!(v["id"], json!(id));
    // Only the four fields (and updatedAt) changed.
    let (_, after) = s.call(M::GET, &path, None).await;
    for k in ["fingerprint", "proxy", "spoofing", "browserSettings", "createdAt"] {
        assert_eq!(after[k], before[k], "{k} must be untouched");
    }
    assert!(s.st.runtime.try_lock_for_offline_op(&id).is_some(), "metadata guard must be released");

    // An offline op in flight -> a metadata PUT waits (bounded) and then gives up with 409, nothing written.
    let off = s.st.runtime.try_lock_for_offline_op(&id).unwrap();
    let t0 = Instant::now();
    let (code, v) = s.call(M::PUT, &path, Some(json!({"name": "Late"}))).await;
    assert_eq!(code, 409, "{v}");
    assert!(t0.elapsed() < Duration::from_secs(10));
    drop(off);
    let (_, now) = s.call(M::GET, &path, None).await;
    assert_eq!(now["name"], "Renamed");

    // Not running and idle: the normal full update path is unchanged.
    let (code, v) = s.call(M::PUT, &path, Some(json!({"name": "Full", "browserSettings": {"headless": true}}))).await;
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["name"], "Full");
    // Unknown profile with a metadata body while "busy" is impossible (no guard) -> plain 404.
    let (code, _) = s.call(M::PUT, "/api/profiles/does-not-exist", Some(json!({"name": "x"}))).await;
    assert_eq!(code, 404);
    s.stop();
}

#[tokio::test]
async fn delete_waits_for_an_in_flight_metadata_edit() {
    let s = Srv::start("del").await;
    let id = s.create(json!({"name": "ToDelete"})).await;
    // A metadata edit (e.g. a notes autosave that arrived while DELETE was stopping the window) still holds the
    // profile: DELETE waits for it instead of returning 409 after having stopped the browser.
    let meta = s.st.runtime.try_lock_for_metadata_op(&id).unwrap();
    let releaser = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        drop(meta);
    });
    let (code, v) = s.call(M::DELETE, &format!("/api/profiles/{id}"), None).await;
    releaser.await.unwrap();
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["deleted"], true);
    let (code, _) = s.call(M::GET, &format!("/api/profiles/{id}"), None).await;
    assert_eq!(code, 404);
    // A profile held by a metadata edit for longer than the bounded wait -> 409, nothing deleted.
    let id2 = s.create(json!({"name": "Held"})).await;
    let held = s.st.runtime.try_lock_for_metadata_op(&id2).unwrap();
    let (code, v) = s.call(M::DELETE, &format!("/api/profiles/{id2}"), None).await;
    assert_eq!(code, 409, "{v}");
    drop(held);
    assert!(s.st.store.get_profile(&id2).unwrap().is_some());
    s.stop();
}
