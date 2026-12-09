//! HTTP status mapping for `POST /api/profiles/{id}/start` failures.
//!
//! State conflicts (already starting, being modified/exported/deleted, still stopping, or the
//! start was cancelled by a concurrent stop / stop-all) are "retry later" situations and must be
//! reported as 409, not as 500 server faults. kameleo-core currently reports them as plain
//! `anyhow` messages, so they are recognised by their (stable) message markers anywhere in the
//! error chain. Everything else stays 500.

use axum::http::StatusCode;
use kameleo_core::runtime::RunningStatusSnapshot;
use serde_json::{json, Value};

/// Message fragments produced by `BrowserRuntimeManager::start_profile` for state conflicts.
const START_CONFLICT_MARKERS: &[&str] = &[
    // "窗口正在启动中，请勿重复点击"
    "正在启动中",
    // "窗口正在被修改/导出/删除中，请稍后再启动"
    "正在被修改",
    // "窗口正在关闭清理中，请稍后再启动"
    "正在关闭",
];

/// Lower-cased English markers ("Profile start cancelled by stop request").
const START_CONFLICT_MARKERS_EN: &[&str] = &["start cancelled by stop", "start canceled by stop"];

fn is_start_conflict_message(msg: &str) -> bool {
    if START_CONFLICT_MARKERS.iter().any(|m| msg.contains(m)) {
        return true;
    }
    let low = msg.to_ascii_lowercase();
    START_CONFLICT_MARKERS_EN.iter().any(|m| low.contains(m))
}

/// 409 for start state conflicts / cancellations, 500 otherwise. The typed
/// `kameleo_core::runtime::StartConflict` is authoritative; message matching is only a fallback.
pub fn start_error_status(err: &anyhow::Error) -> StatusCode {
    if err
        .chain()
        .any(|cause| cause.downcast_ref::<kameleo_core::runtime::StartConflict>().is_some())
    {
        return StatusCode::CONFLICT;
    }
    if err.chain().any(|cause| is_start_conflict_message(&cause.to_string())) {
        StatusCode::CONFLICT
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

/// Returns the bound loopback CDP TCP port when it is safe to expose to authenticated local
/// clients: strictly Chroma (`cdp`), explicit `"port"` transport, non-zero bound port, and a
/// loopback engine bind. Always `None` for `"pipe"` mode, Juggler (V9), or non-loopback binds.
pub fn exposed_cdp_port(snap: &RunningStatusSnapshot, expose_cdp: bool) -> Option<u16> {
    if snap.automation_protocol == "cdp"
        && snap.debug_transport == "port"
        && snap.cdp_port != 0
        && expose_cdp
    {
        Some(snap.cdp_port)
    } else {
        None
    }
}

/// Attach `status.cdpPort` to a single-profile JSON payload (`GET /api/profiles/{id}`) only when
/// the profile is `"Running"` and [`exposed_cdp_port`] allows it. Never attaches `cdpHttpUrl` or
/// `cdpWsUrl`, and leaves `"pipe"`, Juggler, non-loopback, and terminated payloads untouched.
pub fn attach_status_cdp_port(prof: &mut Value, snap: &RunningStatusSnapshot, expose_cdp: bool) {
    if prof.pointer("/status/state").and_then(Value::as_str) != Some("Running") {
        return;
    }
    if let Some(port) = exposed_cdp_port(snap, expose_cdp) {
        if let Some(st_obj) = prof.get_mut("status").and_then(Value::as_object_mut) {
            st_obj.insert("cdpPort".into(), json!(port));
        }
    }
}

/// Body of a successful `POST /api/profiles/{id}/start`. It carries the same per-instance fields as the
/// profile's status JSON (`GET /api/profiles[/{id}]` -> `status`), so `warnings` is always present (`[]`
/// when the launch applied everything as configured) and so is `startedAt` (Unix seconds). Raw CDP
/// ports / URLs are only exposed on loopback binds (`expose_cdp`) and never for Juggler.
pub fn start_success_json(id: &str, snap: &RunningStatusSnapshot, host: &str, expose_cdp: bool) -> Value {
    let mut resp = json!({
        "id": id,
        "state": "Running",
        "lifetimeState": "running",
        "automationProtocol": snap.automation_protocol,
        "debugTransport": snap.debug_transport,
        "proxyWsEndpoint": format!("ws://{host}/cdp/{id}"),
        "kernelPath": snap.kernel_path,
        "startedAt": snap.started_at,
        "headless": snap.headless,
        "resolvedGeo": snap.resolved_geo,
        "effectiveWebRtc": snap.effective_webrtc,
        "effectiveTimezone": snap.effective_timezone,
        // Non-fatal launch notes (kernel pin mismatch, disabled spoofing feature, GeoIP fallback ...).
        "warnings": snap.warnings,
    });
    // Never expose the raw internal Juggler URL (it contains a secret token), bogus port 0 in
    // portless `"pipe"` mode, or raw CDP ports on non-loopback binds.
    if let Some(port) = exposed_cdp_port(snap, expose_cdp) {
        resp["cdpPort"] = json!(port);
        resp["cdpHttpUrl"] = json!(snap.cdp_http_url);
        resp["cdpWsUrl"] = json!(snap.cdp_ws_url);
    }
    resp
}

#[cfg(test)]
mod start_status_tests {
    use super::*;

    #[test]
    fn conflicts_map_to_409() {
        for msg in [
            "窗口正在启动中，请勿重复点击",
            "窗口正在被修改/导出/删除中，请稍后再启动",
            "窗口正在关闭清理中，请稍后再启动",
            "Profile start cancelled by stop request",
        ] {
            let e = anyhow::anyhow!("{msg}");
            assert_eq!(start_error_status(&e), StatusCode::CONFLICT, "{msg}");
        }
        // Wrapped in context: still found in the chain.
        let e = anyhow::anyhow!("Profile start cancelled by stop request").context("launch failed");
        assert_eq!(start_error_status(&e), StatusCode::CONFLICT);
    }

    #[test]
    fn typed_start_conflict_maps_to_409_whatever_its_text() {
        use kameleo_core::runtime::StartConflict;
        let e = anyhow::Error::new(StartConflict("some future conflict wording".into()));
        assert_eq!(start_error_status(&e), StatusCode::CONFLICT);
        let wrapped = anyhow::Error::new(StartConflict("x".into())).context("while starting");
        assert_eq!(start_error_status(&wrapped), StatusCode::CONFLICT);
    }

    fn snap(protocol: &str, warnings: Vec<String>) -> RunningStatusSnapshot {
        RunningStatusSnapshot {
            profile_id: "p1".into(),
            cdp_port: 9333,
            cdp_http_url: "http://127.0.0.1:9333".into(),
            cdp_ws_url: "ws://127.0.0.1:9333/devtools/browser/x".into(),
            automation_protocol: protocol.into(),
            debug_transport: "port".into(),
            instance_gen: 1,
            kernel_path: "C:\\k\\chrome.exe".into(),
            started_at: 1_765_000_000.25,
            pid: None,
            headless: false,
            resolved_geo: None,
            effective_webrtc: json!({"mode": "block"}),
            effective_timezone: Some("Europe/Berlin".into()),
            warnings,
        }
    }

    /// The start response always has `warnings` and `startedAt`, and every per-instance key of the status
    /// JSON (`list_status_map` + `enrich_profile`).
    #[test]
    fn start_response_matches_the_status_json() {
        let r = start_success_json("p1", &snap("cdp", vec![]), "127.0.0.1:5050", true);
        assert_eq!(r["warnings"], json!([]), "{r}");
        assert_eq!(r["startedAt"], json!(1_765_000_000.25));
        for key in [
            "state", "lifetimeState", "automationProtocol", "debugTransport", "kernelPath", "startedAt", "resolvedGeo",
            "effectiveWebRtc", "effectiveTimezone", "warnings", "proxyWsEndpoint",
        ] {
            assert!(r.get(key).is_some(), "start response lacks {key}: {r}");
        }
        assert_eq!(r["debugTransport"], "port");
        assert_eq!(r["proxyWsEndpoint"], "ws://127.0.0.1:5050/cdp/p1");
        assert_eq!(r["cdpPort"], 9333);

        let mut pipe_snap = snap("cdp", vec![]);
        pipe_snap.debug_transport = "pipe".into();
        pipe_snap.cdp_port = 0;
        pipe_snap.cdp_http_url.clear();
        pipe_snap.cdp_ws_url.clear();
        let p = start_success_json("p1", &pipe_snap, "127.0.0.1:5050", true);
        assert_eq!(p["debugTransport"], "pipe");
        assert!(
            p.get("cdpPort").is_none() && p.get("cdpHttpUrl").is_none() && p.get("cdpWsUrl").is_none(),
            "pipe mode must omit raw CDP fields: {p}"
        );

        let mut zero_port_snap = snap("cdp", vec![]);
        zero_port_snap.cdp_port = 0;
        let z = start_success_json("p1", &zero_port_snap, "127.0.0.1:5050", true);
        assert!(
            z.get("cdpPort").is_none() && z.get("cdpHttpUrl").is_none() && z.get("cdpWsUrl").is_none(),
            "cdp_port == 0 must omit raw CDP fields: {z}"
        );

        let w = start_success_json("p1", &snap("cdp", vec!["pinned kernel x".into()]), "h", false);
        assert_eq!(w["warnings"], json!(["pinned kernel x"]));
        assert!(w.get("cdpPort").is_none() && w.get("cdpWsUrl").is_none(), "no raw CDP on non-loopback binds");

        let j = start_success_json("p1", &snap("juggler", vec![]), "h", true);
        assert!(j.get("cdpWsUrl").is_none() && j.get("cdpHttpUrl").is_none(), "never the Juggler URL");
        assert_eq!(j["warnings"], json!([]));
    }

    #[test]
    fn attach_status_cdp_port_respects_transport_protocol_and_bind() {
        let port_snap = snap("cdp", vec![]);
        let mut running = json!({"id": "p1", "status": {"state": "Running", "debugTransport": "port"}});
        attach_status_cdp_port(&mut running, &port_snap, true);
        assert_eq!(running["status"]["cdpPort"], 9333);
        assert!(running["status"].get("cdpHttpUrl").is_none());
        assert!(running["status"].get("cdpWsUrl").is_none());

        // Non-loopback bind omits cdpPort.
        let mut remote = json!({"id": "p1", "status": {"state": "Running", "debugTransport": "port"}});
        attach_status_cdp_port(&mut remote, &port_snap, false);
        assert!(remote["status"].get("cdpPort").is_none());

        // Portless pipe mode omits cdpPort.
        let mut pipe_snap = snap("cdp", vec![]);
        pipe_snap.debug_transport = "pipe".into();
        pipe_snap.cdp_port = 0;
        let mut pipe_prof = json!({"id": "p1", "status": {"state": "Running", "debugTransport": "pipe"}});
        attach_status_cdp_port(&mut pipe_prof, &pipe_snap, true);
        assert!(pipe_prof["status"].get("cdpPort").is_none());

        // Zero port omits cdpPort even if debugTransport == "port".
        let mut zero_snap = snap("cdp", vec![]);
        zero_snap.cdp_port = 0;
        let mut zero_prof = json!({"id": "p1", "status": {"state": "Running", "debugTransport": "port"}});
        attach_status_cdp_port(&mut zero_prof, &zero_snap, true);
        assert!(zero_prof["status"].get("cdpPort").is_none());

        // Juggler (V9) never exposes cdpPort.
        let jf_snap = snap("juggler", vec![]);
        let mut jf_prof = json!({"id": "p1", "status": {"state": "Running", "debugTransport": "port"}});
        attach_status_cdp_port(&mut jf_prof, &jf_snap, true);
        assert!(jf_prof["status"].get("cdpPort").is_none());

        // Terminated status never gets a stale cdpPort attached.
        let mut term = json!({"id": "p1", "status": {"state": "Terminated"}});
        attach_status_cdp_port(&mut term, &port_snap, true);
        assert!(term["status"].get("cdpPort").is_none());
    }

    #[test]
    fn real_failures_stay_500() {
        for msg in [
            "Invalid proxy object in profile: refusing to start browser directly (fail-closed)",
            "Chroma kernel not found",
            "CDP endpoint did not come up",
            "",
        ] {
            let e = anyhow::anyhow!("{msg}");
            assert_eq!(start_error_status(&e), StatusCode::INTERNAL_SERVER_ERROR, "{msg}");
        }
    }
}
