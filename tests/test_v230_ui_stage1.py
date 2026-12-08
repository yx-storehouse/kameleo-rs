#!/usr/bin/env python3
"""
Headless Playwright live end-to-end suite for Kameleo v2.3.0 Stage 1 UI:
  1. SQLite non-secret UI state persistence (`remoteUiStateCopy` zero-secret request & raw DB scan)
  2. Cross-browser-context sync (empty `localStorage` inherits metadata, `vaultMarks`, `quickPrefs.pwSlot` + DPAPI secrets)
  3. Engine restart on a fallback port (`?portFallback=1`) preserving shared state + softened toast
  4. CAS 409 conflict three-way merge & automatic retry + live `uiStateVersion` poll refresh
  5. One-click window arrangement toolbar/controls (`#pv-sync`, `#batch-bar` `#btn-batch-arrange`, `#ctx-menu` `#ctx-focus-win`)
  6. Multi-window synchronizer (`#pv-sync`): master/slave selection, jitter/toggles, start/pause/stop,
     broadcast URL/text/tab, unsafe URL rejection, floating status bar (`#sync-float-bar`)
  7. XSS escaping on profile names & slave error strings
  8. 3-theme (`light`, `dim`, `dark`) x 2-viewport (`1280x800`, `1427x876`) zero horizontal overflow
  9. Preserved legacy `#pv-sync` selectors & `testProxies` toast contract
 10. Older v2.2.0 engine graceful degradation (mock `/api/health` without v2.3.0 flags)

All engine processes run windowless (`CREATE_NO_WINDOW = 0x08000000`) and Playwright runs strictly
headless (`headless=True`). Never modifies `D:\\Program Files\\Kameleo`, `%APPDATA%\\Kameleo`,
registry, or any unrelated process (including port 5177).

Prints `RESULT: <passed>/<total>` and exits 0 iff every check passes.
"""

import http.server
import json
import os
import pathlib
import shutil
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

PASS = 0
FAIL = 0
FAILURES = []


def check(tag: str, desc: str, cond: bool, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  [PASS] {tag}: {desc}", flush=True)
    else:
        FAIL += 1
        msg = f"{tag}: {desc}" + (f" ({detail})" if detail else "")
        FAILURES.append(msg)
        print(f"  [FAIL] {msg}", flush=True)


def find_engine() -> pathlib.Path:
    env = os.environ.get("KAMELEO_ENGINE")
    if env:
        return pathlib.Path(env)
    for prof in ("release", "debug"):
        p = ROOT / "target" / prof / "kameleo-engine.exe"
        if p.exists():
            return p
    return ROOT / "target" / "debug" / "kameleo-engine.exe"


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start_engine(engine: pathlib.Path, data_dir: pathlib.Path, port: int, log_path: pathlib.Path) -> tuple[subprocess.Popen, object, str]:
    cmd = [
        str(engine),
        "--host", "127.0.0.1",
        "--port", str(port),
        "--data-dir", str(data_dir),
        "--headless-server",
    ]
    env = os.environ.copy()
    env.pop("KAMELEO_API_TOKEN", None)
    log_f = open(log_path, "wb")
    proc = subprocess.Popen(
        cmd,
        cwd=str(ROOT),
        env=env,
        stdout=log_f,
        stderr=subprocess.STDOUT,
        creationflags=NO_WINDOW,
    )
    deadline = time.time() + 20.0
    base = f"http://127.0.0.1:{port}"
    tok_file = data_dir / ".api_token"
    while time.time() < deadline:
        if proc.poll() is not None:
            log_f.flush()
            out = log_path.read_text("utf-8", errors="replace")
            log_f.close()
            raise RuntimeError(f"kameleo-engine exited early ({proc.returncode}): {out[-800:]}")
        try:
            with urllib.request.urlopen(f"{base}/api/health", timeout=1.5) as resp:
                if resp.status == 200:
                    token = tok_file.read_text("utf-8").strip() if tok_file.exists() else ""
                    if token:
                        return proc, log_f, token
        except Exception:
            pass
        time.sleep(0.15)
    stop_engine(proc, log_f)
    raise RuntimeError(f"kameleo-engine failed to respond on port {port} within 20s")


def stop_engine(proc: subprocess.Popen, log_f=None) -> None:
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=6)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=4)
            except Exception:
                pass
    if log_f is not None:
        try:
            log_f.close()
        except Exception:
            pass


def api_json(base: str, token: str, method: str, path: str, body=None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"X-Kameleo-Token": token}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            raw = r.read().decode("utf-8", errors="replace")
            return r.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw) if raw else {}
        except Exception:
            return e.code, {"raw": raw}


def scan_db_bytes(data_dir: pathlib.Path) -> bytes:
    buf = bytearray()
    for name in ("kameleo_local.db", "kameleo_local.db-wal", "kameleo_local.db-shm"):
        p = data_dir / name
        if p.exists():
            buf.extend(p.read_bytes())
    return bytes(buf)


def start_fixture_http():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            html = (
                "<!doctype html><html><head><meta charset='utf-8'><title>SyncFixture</title></head>"
                "<body><input id='inp' autofocus /><button id='btn'>Go</button></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)

        def log_message(self, fmt, *args):
            pass

    srv = socketserver.TCPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}/"


def open_ui_page(context, url: str):
    page = context.new_page()
    page_errors = []
    console_errors = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(url, wait_until="domcontentloaded", timeout=20000)
    page.wait_for_function("() => window.RoxyAdapter && document.querySelector('#pv-windows')", timeout=15000)
    page.wait_for_timeout(450)
    return page, page_errors, console_errors


def main() -> None:
    engine = find_engine()
    if not engine.exists():
        print(f"ERROR: kameleo-engine.exe not found at {engine}", file=sys.stderr)
        sys.exit(2)

    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="km_v230_ui_"))
    data_dir = tmp_root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    port1 = find_free_port()
    base1 = f"http://127.0.0.1:{port1}"
    proc = None
    log_f = None
    fixture_srv, fixture_url = start_fixture_http()

    secret_needles = [
        "ACCT_PW_V230_SECRET_11",
        "JBSWY3DPEHPK3PXPV230",
        "POOL_PW_V230_SECRET_22",
        "https://rot.example/pool?tok=POOL_ROT_SECRET_33",
        "https://rot.example/win?tok=WIN_ROT_SECRET_44",
        "QP_PW_V230_SECRET_55",
        "https://rot.example/qp?tok=QP_ROT_SECRET_66",
    ]

    try:
        print(f"=== [1] Starting engine on {base1} ===", flush=True)
        proc, log_f, token = start_engine(engine, data_dir, port1, tmp_root / "engine1.log")
        st_h, health = api_json(base1, token, "GET", "/api/health")
        check("HLTH-01", "/api/health advertises v2.3.0 Stage 1 flags", (
            st_h == 200
            and health.get("uiState") is True
            and isinstance(health.get("uiStateVersion"), int)
            and health.get("windowArrange") is True
            and health.get("windowSync") is True
            and health.get("syncActive") is False
        ), f"status={st_h} health={health}")

        # Seed two profiles (one with XSS payload in name to validate escaping in #pv-sync & float bar)
        _, p1 = api_json(base1, token, "POST", "/api/profiles", {
            "name": '<img src=x onerror="window.__xss=1">Master',
            "osFamily": "windows",
            "folder": "Default",
        })
        _, p2 = api_json(base1, token, "POST", "/api/profiles", {
            "name": "Slave-Alpha",
            "osFamily": "windows",
            "folder": "Default",
        })
        _, p3 = api_json(base1, token, "POST", "/api/profiles", {
            "name": "BadProxy-Win",
            "osFamily": "windows",
            "folder": "Default",
            "proxy": {"scheme": "http", "host": "127.0.0.1", "port": 1, "username": "", "password": ""},
        })
        p1_id = p1["id"]
        p2_id = p2["id"]
        p3_id = p3["id"]
        shared_pw_slot = "qp-a1b2c3d4e5f60718"

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)

            # ------------------------------------------------------------------
            # 2. Browser Context A: populate UI state + secrets, assert 0 leaks
            # ------------------------------------------------------------------
            print("\n=== [2] Context A: UI state migration & zero-secret request/DB scan ===", flush=True)
            ctx_a = browser.new_context(viewport={"width": 1280, "height": 800})
            ui_put_bodies = []

            def on_req_a(req):
                if req.method == "PUT" and "/api/ui-state" in req.url:
                    ui_put_bodies.append(req.post_data or "")

            page_a, errs_a, cons_a = open_ui_page(ctx_a, f"{base1}/?token={token}")
            page_a.on("request", on_req_a)

            page_a.evaluate(
                """async ([p1Id, p2Id, pwSlot]) => {
                    const A = window.RoxyAdapter;
                    await A.ensureVault();
                    const ex = A.getExtras();
                    ex.theme = "dim";
                    ex.density = "compact";
                    ex.pageSize = 10;
                    ex.refreshRoute = "direct";
                    ex.customFolders = ["TeamSyncA"];
                    ex.favorites = [p1Id];
                    ex.windowColors[p1Id] = "#1dc94d";
                    ex.accounts = [{
                        id: "ac-v230-1",
                        platform: "GitHub",
                        short: "GH",
                        username: "alice_v230",
                        password: "ACCT_PW_V230_SECRET_11",
                        secret2fa: "JBSWY3DPEHPK3PXPV230",
                        profileId: p1Id,
                    }];
                    ex.proxyPool = [{
                        id: "px-v230-1",
                        scheme: "socks5",
                        host: "10.20.30.40",
                        port: 1080,
                        username: "pooluser",
                        password: "POOL_PW_V230_SECRET_22",
                        refreshUrl: "https://rot.example/pool?tok=POOL_ROT_SECRET_33",
                        note: "pool-note-v230",
                    }];
                    ex.proxyMeta[p1Id] = {
                        ipVersion: "ipv4",
                        refreshUrl: "https://rot.example/win?tok=WIN_ROT_SECRET_44",
                    };
                    ex.quickPrefs = {
                        os: "windows",
                        browser: "chrome",
                        folder: "TeamSyncA",
                        prefix: "Fast",
                        proxy: "http://qpuser@9.8.7.6:8080",
                        proxyPassword: "QP_PW_V230_SECRET_55",
                        proxyRefreshUrl: "https://rot.example/qp?tok=QP_ROT_SECRET_66",
                        autoOpen: false,
                        pwSlot,
                    };
                    ex.bookmarks = [{ id: "bm-v230", title: "V230Portal", url: "https://portal.example" }];
                    ex.extensions = [{ id: "ext-v230", name: "HelperExt", enabled: true, desc: "C:\\\\ext" }];
                    ex.sync = {
                        active: false,
                        masterId: p1Id,
                        selectedIds: [p1Id, p2Id],
                        arrange: { layout: "horizontal", cols: 2, gap: 12, padding: 6, monitorIndex: 0, monitorMode: "index", fillLastRow: false, restoreMinimized: true, bringToFront: false, compensateDwmBorder: true },
                        options: { mouseClick: true, mouseMove: true, mouseWheel: true, keyboard: true, navigation: false, jitterDelayMs: 45, jitterPx: 3, moveThrottleMs: 33 },
                    };
                    A.saveExtras();
                    await A.flushUiState();
                }""",
                [p1_id, p2_id, shared_pw_slot],
            )
            # Wait deterministically until DPAPI vault has persisted the new secrets
            v_deadline = time.time() + 10.0
            while time.time() < v_deadline:
                vs, vbody = api_json(base1, token, "GET", "/api/vault")
                if vs == 200 and int(vbody.get("version") or 0) >= 1:
                    entries = (vbody.get("data") or {}).get("kameleoUi", {}).get("entries", [])
                    if len(entries) >= 7:
                        break
                page_a.wait_for_timeout(150)

            check("UIST-01", "PUT /api/ui-state sent from Context A", len(ui_put_bodies) >= 1, f"count={len(ui_put_bodies)}")
            all_puts = "\n".join(ui_put_bodies)
            leaked_req = [s for s in secret_needles if s in all_puts]
            check("UIST-02", "Zero secret strings in PUT /api/ui-state requests", len(leaked_req) == 0, f"leaked={leaked_req}")
            check("UIST-03", "No vaultTombs / vaultTombsFp / vaultEpoch in PUT /api/ui-state", (
                "vaultTombs" not in all_puts and "vaultEpoch" not in all_puts
            ))

            # Raw SQLite + WAL scan
            raw_db = scan_db_bytes(data_dir)
            raw_txt = raw_db.decode("utf-8", errors="ignore")
            leaked_db = [s for s in secret_needles if s in raw_txt]
            check("UIST-04", "Raw kameleo_local.db (+WAL) contains ZERO secrets", len(leaked_db) == 0, f"leaked={leaked_db}")
            check("UIST-05", "SQLite persists non-secret metadata + pwSlot", all(
                k in raw_txt for k in ("alice_v230", "TeamSyncA", "10.20.30.40", "V230Portal", "HelperExt", shared_pw_slot)
            ))

            con = sqlite3.connect(str(data_dir / "kameleo_local.db"))
            row = con.execute("SELECT version, epoch, rev, data_json FROM ui_state WHERE id = 1").fetchone()
            con.close()
            check("UIST-06", "ui_state singleton row exists with valid version/epoch/rev", (
                row is not None and row[0] >= 1 and len(row[1]) == 32 and len(row[2]) == 32
            ))

            # ------------------------------------------------------------------
            # 3. CAS 409 conflict three-way merge & automatic retry
            # ------------------------------------------------------------------
            print("\n=== [3] CAS 409 conflict three-way merge ===", flush=True)
            _, cur_ui = api_json(base1, token, "GET", "/api/ui-state")
            bumped = json.loads(json.dumps(cur_ui["data"]))
            bumped.setdefault("customFolders", []).append("RemoteConflictTeam")
            bumped.setdefault("bookmarks", []).append({"id": "bm-remote-409", "title": "Remote409", "url": "https://r409.example"})
            st_bump, _ = api_json(base1, token, "PUT", "/api/ui-state", {
                "baseVersion": cur_ui["version"],
                "baseRev": cur_ui["rev"],
                "data": bumped,
            })
            check("UIST-07", "External concurrent PUT succeeded", st_bump == 200, f"status={st_bump}")

            merged_ok = page_a.evaluate("""async () => {
                const A = window.RoxyAdapter;
                const ex = A.getExtras();
                ex.customFolders.push("LocalConflictTeam");
                ex.bookmarks.push({ id: "bm-local-409", title: "Local409", url: "https://l409.example" });
                A.saveExtras(false);
                return await A.flushUiState();
            }""")
            _, after_409 = api_json(base1, token, "GET", "/api/ui-state")
            f_after = after_409.get("data", {}).get("customFolders", [])
            b_after = [b.get("id") for b in after_409.get("data", {}).get("bookmarks", [])]
            check("UIST-08", "409 conflict auto-merged both remote & local additions", (
                merged_ok is True
                and "RemoteConflictTeam" in f_after
                and "LocalConflictTeam" in f_after
                and "bm-remote-409" in b_after
                and "bm-local-409" in b_after
            ), f"folders={f_after} bms={b_after}")

            # ------------------------------------------------------------------
            # 4. Brand-new Browser Context B (empty localStorage) + live poll
            # ------------------------------------------------------------------
            print("\n=== [4] Context B: empty localStorage auto-hydrates state & vault secrets ===", flush=True)
            ctx_b = browser.new_context(viewport={"width": 1280, "height": 800})
            page_b, errs_b, cons_b = open_ui_page(ctx_b, f"{base1}/?token={token}")
            page_b.wait_for_function(
                "() => window.RoxyAdapter.getExtras().accounts?.length > 0 && window.RoxyAdapter.getExtras().accounts[0].password === 'ACCT_PW_V230_SECRET_11'",
                timeout=12000,
            )
            snap_b = page_b.evaluate("""([p1Id]) => {
                const ex = window.RoxyAdapter.getExtras();
                return {
                    theme: document.documentElement.getAttribute("data-theme"),
                    density: document.documentElement.getAttribute("data-density"),
                    pageSize: ex.pageSize,
                    refreshRoute: ex.refreshRoute,
                    folders: ex.customFolders,
                    acctUser: ex.accounts[0]?.username,
                    acctPw: ex.accounts[0]?.password,
                    acct2fa: ex.accounts[0]?.secret2fa,
                    poolPw: ex.proxyPool[0]?.password,
                    poolRf: ex.proxyPool[0]?.refreshUrl,
                    winRf: ex.proxyMeta[p1Id]?.refreshUrl,
                    qpSlot: ex.quickPrefs?.pwSlot,
                    qpPw: ex.quickPrefs?.proxyPassword,
                    qpRf: ex.quickPrefs?.proxyRefreshUrl,
                    arrLayout: ex.sync?.arrange?.layout,
                    jitterMs: ex.sync?.options?.jitterDelayMs,
                };
            }""", [p1_id])
            check("UIST-09", "Context B restored non-secret metadata + theme/density/pageSize/sync prefs", (
                snap_b["theme"] == "dim"
                and snap_b["density"] == "compact"
                and snap_b["pageSize"] == 10
                and snap_b["refreshRoute"] == "direct"
                and "TeamSyncA" in snap_b["folders"]
                and snap_b["acctUser"] == "alice_v230"
                and snap_b["arrLayout"] == "horizontal"
                and snap_b["jitterMs"] == 45
            ), f"snap={snap_b}")
            check("UIST-10", "Context B restored DPAPI vault secrets incl. quickPrefs.proxyPassword via pwSlot", (
                snap_b["acctPw"] == "ACCT_PW_V230_SECRET_11"
                and snap_b["acct2fa"] == "JBSWY3DPEHPK3PXPV230"
                and snap_b["poolPw"] == "POOL_PW_V230_SECRET_22"
                and snap_b["poolRf"] == "https://rot.example/pool?tok=POOL_ROT_SECRET_33"
                and snap_b["winRf"] == "https://rot.example/win?tok=WIN_ROT_SECRET_44"
                and snap_b["qpSlot"] == shared_pw_slot
                and snap_b["qpPw"] == "QP_PW_V230_SECRET_55"
                and snap_b["qpRf"] == "https://rot.example/qp?tok=QP_ROT_SECRET_66"
            ), f"snap={snap_b}")

            # Live uiStateVersion refresh in Context B without losing secrets
            _, cur2 = api_json(base1, token, "GET", "/api/ui-state")
            cur2_data = json.loads(json.dumps(cur2["data"]))
            cur2_data.setdefault("customFolders", []).append("LivePollTeam")
            api_json(base1, token, "PUT", "/api/ui-state", {
                "baseVersion": cur2["version"],
                "baseRev": cur2["rev"],
                "data": cur2_data,
            })
            page_b.evaluate("() => window.RoxyAdapter.getHealth()")
            page_b.wait_for_function(
                "() => (window.RoxyAdapter.getExtras().customFolders || []).includes('LivePollTeam')",
                timeout=8000,
            )
            pw_kept = page_b.evaluate("() => window.RoxyAdapter.getExtras().accounts[0]?.password")
            check("UIST-11", "Live health poll pulled LivePollTeam and kept in-memory password", pw_kept == "ACCT_PW_V230_SECRET_11")

            # ------------------------------------------------------------------
            # 5. #pv-sync Window Arrange, Sync Controls, Broadcast, Float Bar & XSS
            # ------------------------------------------------------------------
            print("\n=== [5] #pv-sync arrange, sync lifecycle, broadcast, float bar & XSS ===", flush=True)
            mock_state = {
                "active": False,
                "paused": False,
                "masterId": "",
                "slaves": [],
                "arrange_calls": [],
                "focus_calls": [],
                "patch_calls": [],
                "nav_calls": [],
                "text_calls": [],
                "tab_calls": [],
                "options": {
                    "mouseClick": True, "mouseMove": True, "mouseWheel": True,
                    "keyboard": True, "navigation": False, "jitterDelayMs": 45, "jitterPx": 3, "moveThrottleMs": 33,
                },
            }

            ctx_s = browser.new_context(viewport={"width": 1280, "height": 800})
            page_s = ctx_s.new_page()
            errs_s = []
            page_s.on("pageerror", lambda err: errs_s.append(str(err)))

            # Route-mock running state + windows/sync endpoints for deterministic desktop-free UI testing
            def route_handler(route):
                url = route.request.url
                method = route.request.method
                if url.endswith("/api/health") and method == "GET":
                    resp = route.fetch()
                    data = resp.json()
                    data["syncActive"] = mock_state["active"]
                    route.fulfill(status=200, content_type="application/json", body=json.dumps(data))
                    return
                if url.endswith("/api/profiles") and method == "GET":
                    resp = route.fetch()
                    data = resp.json()
                    for pr in data.get("profiles", []):
                        if pr["id"] == p1_id:
                            pr["status"] = {"state": "Running", "automationProtocol": "cdp", "headless": False, "proxyWsEndpoint": f"ws://127.0.0.1:{port1}/cdp/{p1_id}"}
                        elif pr["id"] == p2_id:
                            pr["status"] = {"state": "Running", "automationProtocol": "juggler", "headless": False, "proxyWsEndpoint": f"ws://127.0.0.1:{port1}/cdp/{p2_id}"}
                    route.fulfill(status=200, content_type="application/json", body=json.dumps(data))
                    return
                if url.endswith("/api/windows/monitors") and method == "GET":
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({
                        "monitors": [
                            {"index": 0, "isPrimary": True, "deviceName": "\\\\.\\DISPLAY1", "bounds": {"x": 0, "y": 0, "width": 1920, "height": 1080}, "workArea": {"x": 0, "y": 0, "width": 1920, "height": 1032}},
                            {"index": 1, "isPrimary": False, "deviceName": "\\\\.\\DISPLAY2", "bounds": {"x": 1920, "y": 0, "width": 2560, "height": 1440}, "workArea": {"x": 1920, "y": 0, "width": 2560, "height": 1400}},
                        ]
                    }))
                    return
                if url.endswith("/api/windows/arrange") and method == "POST":
                    body = json.loads(route.request.post_data or "{}")
                    mock_state["arrange_calls"].append(body)
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({
                        "ok": True, "layout": body.get("layout", "grid"), "monitorIndex": body.get("monitorIndex", 0),
                        "arrangedCount": 2, "skippedCount": 0, "warnings": [], "results": [],
                    }))
                    return
                if "/api/windows/" in url and url.endswith("/focus") and method == "POST":
                    mock_state["focus_calls"].append(url)
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": True, "profileId": p1_id, "focused": True, "restored": False}))
                    return
                if url.endswith("/api/sync/status") and method == "GET":
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({
                        "active": mock_state["active"], "paused": mock_state["paused"], "captureHooks": True, "hooksSupported": True,
                        "stopHotkey": "Ctrl+Alt+Shift+S", "pauseHotkey": "Ctrl+Alt+Shift+P",
                        "masterId": mock_state["masterId"], "options": mock_state["options"],
                        "stats": {"eventsCaptured": 14, "eventsDispatched": 14, "eventsDropped": 0},
                        "slaves": mock_state["slaves"],
                    }))
                    return
                if url.endswith("/api/sync/start") and method == "POST":
                    body = json.loads(route.request.post_data or "{}")
                    mock_state["active"] = True
                    mock_state["paused"] = False
                    mock_state["masterId"] = body["masterId"]
                    mock_state["options"] = body.get("options", mock_state["options"])
                    mock_state["slaves"] = [{
                        "profileId": p2_id, "protocol": "juggler", "state": "error",
                        "viewport": {"width": 956, "height": 940}, "dispatched": 5, "errors": 1,
                        "lastError": '"><img src=x onerror="window.__xss=2">',
                    }]
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({
                        "active": True, "paused": False, "captureHooks": True, "hooksSupported": True,
                        "stopHotkey": "Ctrl+Alt+Shift+S", "pauseHotkey": "Ctrl+Alt+Shift+P",
                        "masterId": mock_state["masterId"], "options": mock_state["options"],
                        "stats": {"eventsCaptured": 0, "eventsDispatched": 0, "eventsDropped": 0},
                        "slaves": mock_state["slaves"], "skippedSlaves": [],
                    }))
                    return
                if url.endswith("/api/sync/options") and method == "PATCH":
                    body = json.loads(route.request.post_data or "{}")
                    mock_state["patch_calls"].append(body)
                    if "options" in body:
                        mock_state["options"] = body["options"]
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({
                        "active": mock_state["active"], "paused": mock_state["paused"], "captureHooks": True, "hooksSupported": True,
                        "masterId": mock_state["masterId"], "options": mock_state["options"], "slaves": mock_state["slaves"],
                    }))
                    return
                if url.endswith("/api/sync/pause") and method == "POST":
                    body = json.loads(route.request.post_data or "{}")
                    mock_state["paused"] = bool(body.get("paused", not mock_state["paused"]))
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({
                        "active": True, "paused": mock_state["paused"], "captureHooks": True, "hooksSupported": True,
                        "masterId": mock_state["masterId"], "options": mock_state["options"], "slaves": mock_state["slaves"],
                    }))
                    return
                if url.endswith("/api/sync/stop") and method == "POST":
                    mock_state["active"] = False
                    mock_state["paused"] = False
                    mock_state["slaves"] = []
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({
                        "stopped": True, "wasActive": True, "status": {"active": False, "stopReason": "user", "slaves": []},
                    }))
                    return
                if url.endswith("/api/sync/navigate") and method == "POST":
                    body = json.loads(route.request.post_data or "{}")
                    mock_state["nav_calls"].append(body)
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": True, "url": body["url"], "results": [{"profileId": p1_id, "ok": True}, {"profileId": p2_id, "ok": True}]}))
                    return
                if url.endswith("/api/sync/text") and method == "POST":
                    body = json.loads(route.request.post_data or "{}")
                    mock_state["text_calls"].append(body)
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": True, "results": [{"profileId": p2_id, "ok": True}]}))
                    return
                if url.endswith("/api/sync/tab") and method == "POST":
                    body = json.loads(route.request.post_data or "{}")
                    mock_state["tab_calls"].append(body)
                    route.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": True, "action": body["action"], "results": [{"profileId": p2_id, "ok": True}]}))
                    return
                route.continue_()

            page_s.route("**/api/**", route_handler)
            page_s.goto(f"{base1}/?token={token}", wait_until="domcontentloaded", timeout=20000)
            page_s.wait_for_selector("#profiles-tbody tr[data-row-id]", timeout=15000)
            page_s.wait_for_timeout(400)

            # Resting #pv-windows checks
            check("REST-01", "#sync-float-bar is hidden at rest", not page_s.locator("#sync-float-bar").is_visible())
            check("REST-02", "#btn-batch-arrange has zero <svg> icons", page_s.locator("#btn-batch-arrange svg").count() == 0)

            # Select running row -> #btn-batch-arrange visible & functional
            page_s.locator(f'#profiles-tbody tr[data-row-id="{p1_id}"] input[type="checkbox"]').first.click()
            page_s.wait_for_selector("#batch-bar.open", timeout=5000)
            check("ARR-01", "#btn-batch-arrange visible when running non-headless selected", page_s.locator("#btn-batch-arrange").is_visible())
            page_s.click("#btn-batch-arrange")
            page_s.wait_for_timeout(250)
            check("ARR-02", "#batch-bar arrange invoked POST /api/windows/arrange", len(mock_state["arrange_calls"]) == 1)
            page_s.click("#btn-batch-clear")

            # Context menu: first .ctx-row stays 窗口操作 & #ctx-focus-win invokes focus
            page_s.locator(f'#profiles-tbody tr[data-row-id="{p1_id}"]').click(button="right")
            page_s.wait_for_selector("#ctx-menu.open", timeout=5000)
            first_row_txt = page_s.locator("#ctx-menu .ctx-row").first.inner_text()
            check("CTX-01", "First .ctx-row stays 窗口操作", "窗口操作" in first_row_txt, f"txt={first_row_txt!r}")
            page_s.locator("#ctx-menu .ctx-row").first.hover()
            page_s.wait_for_timeout(150)
            check("CTX-02", "#ctx-focus-win visible on running non-headless row", page_s.locator("#ctx-focus-win").is_visible())
            page_s.click("#ctx-focus-win")
            page_s.wait_for_timeout(200)
            check("CTX-03", "#ctx-focus-win called POST /api/windows/{id}/focus", len(mock_state["focus_calls"]) == 1)

            # Switch to #pv-sync
            page_s.click(".nav-item[data-nav='sync']")
            page_s.wait_for_selector("#pv-sync.active", timeout=5000)
            page_s.wait_for_timeout(300)

            # Arrange controls in #pv-sync
            mon_opts = page_s.locator("#sync-arr-monitor option").count()
            check("ARR-03", "Monitor dropdown populated from /api/windows/monitors", mon_opts >= 3, f"opts={mon_opts}")
            page_s.click("#btn-arr-layout-cascade")
            page_s.fill("#sync-arr-gap", "16")
            page_s.locator("#sync-arr-gap").dispatch_event("change")
            page_s.click("#btn-sync-arrange-apply")
            page_s.wait_for_timeout(250)
            last_arr = mock_state["arrange_calls"][-1]
            check("ARR-04", "#pv-sync arrange sent cascade + gap=16", last_arr.get("layout") == "cascade" and last_arr.get("gap") == 16, f"body={last_arr}")

            # Focus inline button
            page_s.click(f'[data-sync-focus="{p1_id}"]')
            page_s.wait_for_timeout(200)
            check("ARR-05", "Inline 聚焦 button called /focus", len(mock_state["focus_calls"]) == 2)

            # Start sync -> check live chip, slave health chip, XSS escaping, floating bar
            page_s.click("#btn-sync-start")
            page_s.wait_for_function("() => document.querySelector('#sync-float-bar')?.classList.contains('open')", timeout=5000)
            check("SYNC-01", "Sync started: live chip & slave chip visible", (
                "同步中" in page_s.locator("#sync-live-chip").inner_text()
                and page_s.locator("#sync-slaves-wrap").is_visible()
            ))
            xss_fired = page_s.evaluate("() => Boolean(window.__xss)")
            check("XSS-01", "Zero XSS execution from hostile profile name & slave lastError", not xss_fired)

            # Hot option toggle & jitter PATCH
            page_s.click("#sync-opt-move")
            page_s.wait_for_timeout(200)
            page_s.fill("#sync-opt-jitter-ms", "80")
            page_s.locator("#sync-opt-jitter-ms").dispatch_event("change")
            page_s.wait_for_timeout(350)
            check("SYNC-02", "Hot toggles & jitter called PATCH /api/sync/options", (
                len(mock_state["patch_calls"]) >= 2
                and mock_state["options"].get("mouseMove") is False
                and mock_state["options"].get("jitterDelayMs") == 80
            ), f"patches={mock_state['patch_calls']}")

            # Broadcast unsafe URL blocked + valid URL + tab + IME CJK text
            page_s.fill("#sync-bcast-url", "javascript:alert(1)")
            page_s.click("#btn-sync-bcast-nav")
            page_s.wait_for_timeout(150)
            check("SYNC-03", "Unsafe javascript: URL blocked client-side", len(mock_state["nav_calls"]) == 0)

            page_s.fill("#sync-bcast-url", fixture_url)
            page_s.click("#btn-sync-bcast-nav")
            page_s.wait_for_timeout(200)
            check("SYNC-04", "Valid URL broadcast sent", len(mock_state["nav_calls"]) == 1 and mock_state["nav_calls"][0]["url"] == fixture_url)

            page_s.click('#pv-sync [data-sync-tab="new"]')
            page_s.wait_for_timeout(150)
            page_s.click('#pv-sync [data-sync-tab="reload"]')
            page_s.wait_for_timeout(150)
            check("SYNC-05", "Tab broadcast new & reload sent", [c["action"] for c in mock_state["tab_calls"]] == ["new", "reload"])

            page_s.fill("#sync-bcast-text", "你好同步世界 IME")
            page_s.click("#btn-sync-bcast-text")
            page_s.wait_for_timeout(200)
            check("SYNC-06", "IME CJK text broadcast sent verbatim", len(mock_state["text_calls"]) == 1 and mock_state["text_calls"][0]["text"] == "你好同步世界 IME")

            # Floating status bar stays visible on #pv-windows, pauses & stops session
            page_s.click(".nav-item[data-nav='windows']")
            page_s.wait_for_selector("#pv-windows.active", timeout=5000)
            check("SYNC-07", "Floating status bar visible on #pv-windows while active", page_s.locator("#sync-float-bar").is_visible())
            page_s.click("#btn-sfb-pause")
            page_s.wait_for_timeout(200)
            check("SYNC-08", "Floating bar toggled pause -> 继续", "继续" in page_s.locator("#btn-sfb-pause").inner_text())
            page_s.click("#btn-sfb-stop")
            page_s.wait_for_function("() => !document.querySelector('#sync-float-bar')?.classList.contains('open')", timeout=5000)
            check("SYNC-09", "Floating bar stopped sync & hid cleanly", not page_s.locator("#sync-float-bar").is_visible())

            # 3-theme x 2-viewport zero horizontal overflow on #pv-sync
            page_s.click(".nav-item[data-nav='sync']")
            page_s.wait_for_selector("#pv-sync.active", timeout=5000)
            overflow_bad = []
            for vw, vh in ((1280, 800), (1427, 876)):
                page_s.set_viewport_size({"width": vw, "height": vh})
                for th in ("light", "dim", "dark"):
                    page_s.evaluate("(t) => document.documentElement.setAttribute('data-theme', t)", th)
                    page_s.wait_for_timeout(60)
                    ov = page_s.evaluate("""() => {
                        const docOv = document.documentElement.scrollWidth > document.documentElement.clientWidth + 1;
                        const body = document.querySelector('#pv-sync .subview-body');
                        const subOv = body ? body.scrollWidth > body.clientWidth + 1 : false;
                        return { docOv, subOv, dw: document.documentElement.scrollWidth, dc: document.documentElement.clientWidth, sw: body?.scrollWidth || 0, sc: body?.clientWidth || 0 };
                    }""")
                    if ov["docOv"] or ov["subOv"]:
                        overflow_bad.append((vw, vh, th, ov))
            check("LAY-01", "Zero horizontal overflow across 3 themes x (1280x800, 1427x876) on #pv-sync", len(overflow_bad) == 0, f"overflow={overflow_bad}")

            # Preserved #pv-sync testProxies contract
            page_s.evaluate(f"""() => {{
                const ex = window.RoxyAdapter.getExtras();
                ex.sync = {{ selectedIds: [{json.dumps(p3_id)}] }};
                window.RoxyAdapter.saveExtras(false);
            }}""")
            page_s.click(".nav-item[data-nav='windows']")
            page_s.click(".nav-item[data-nav='sync']")
            page_s.click('#pv-sync [data-sync-act="testProxies"]')
            page_s.wait_for_function("() => (document.querySelector('#toast')?.innerText || '').includes('选中窗口测活完成')", timeout=10000)
            toast_px = page_s.locator("#toast").inner_text()
            check("LEG-01", "Preserved testProxies exact toast copy", "选中窗口测活完成：0 连通 / 1 失败" in toast_px, f"toast={toast_px!r}")
            check("ERR-S", "Zero page errors in sync/arrange context", len(errs_s) == 0, f"errs={errs_s}")
            ctx_s.close()

            # ------------------------------------------------------------------
            # 6. Older v2.2.0 engine graceful degradation
            # ------------------------------------------------------------------
            print("\n=== [6] v2.2.0 older-engine graceful degradation ===", flush=True)
            ctx_old = browser.new_context(viewport={"width": 1280, "height": 800})
            page_old = ctx_old.new_page()
            errs_old = []
            v23_hits = []
            page_old.on("pageerror", lambda err: errs_old.append(str(err)))

            def old_route(route):
                url = route.request.url
                if any(seg in url for seg in ("/api/ui-state", "/api/windows", "/api/sync")):
                    v23_hits.append(url)
                    route.fulfill(status=404, content_type="application/json", body='{"error":"not found"}')
                    return
                if url.endswith("/api/health"):
                    resp = route.fetch()
                    d = resp.json()
                    for k in ("uiState", "uiStateVersion", "windowArrange", "windowSync", "syncActive"):
                        d.pop(k, None)
                    d["version"] = "2.2.0"
                    route.fulfill(status=200, content_type="application/json", body=json.dumps(d))
                    return
                route.continue_()

            page_old.route("**/api/**", old_route)
            page_old.goto(f"{base1}/?token={token}", wait_until="domcontentloaded", timeout=20000)
            page_old.wait_for_selector("#profiles-tbody", timeout=15000)
            page_old.click(".nav-item[data-nav='sync']")
            page_old.wait_for_selector("#pv-sync.active", timeout=5000)
            page_old.wait_for_timeout(300)
            page_old.evaluate("""() => {
                const ex = window.RoxyAdapter.getExtras();
                ex.customFolders.push("OldEngineLocal");
                window.RoxyAdapter.saveExtras();
            }""")
            page_old.wait_for_timeout(400)

            check("DEG-01", "Older v2.2.0 engine received ZERO v2.3.0 endpoint calls", len(v23_hits) == 0, f"hits={v23_hits}")
            check("DEG-02", "Degraded Chinese notices visible on arrange/sync/broadcast cards", (
                page_old.locator("#sync-arr-degraded").is_visible()
                and page_old.locator("#sync-ctrl-degraded").is_visible()
                and page_old.locator("#sync-bcast-degraded").is_visible()
            ))
            check("DEG-03", "Arrange/sync/broadcast primary buttons disabled on v2.2.0", (
                page_old.locator("#btn-sync-arrange-apply").is_disabled()
                and page_old.locator("#btn-sync-start").is_disabled()
                and page_old.locator("#btn-sync-bcast-nav").is_disabled()
            ))
            check("DEG-04", "Zero page errors on older v2.2.0 engine", len(errs_old) == 0, f"errs={errs_old}")
            ctx_old.close()

            check("ERR-AB", "Zero page errors in Context A & B", len(errs_a) == 0 and len(errs_b) == 0, f"a={errs_a} b={errs_b}")
            ctx_a.close()
            ctx_b.close()

            # ------------------------------------------------------------------
            # 7. Restart engine on fallback port & verify portability + toast
            # ------------------------------------------------------------------
            print("\n=== [7] Restart engine on fallback port & verify shared state ===", flush=True)
            stop_engine(proc, log_f)
            proc = None
            log_f = None
            port2 = find_free_port()
            base2 = f"http://127.0.0.1:{port2}"
            proc, log_f, token2 = start_engine(engine, data_dir, port2, tmp_root / "engine2.log")

            ctx_c = browser.new_context(viewport={"width": 1280, "height": 800})
            page_c, errs_c, _ = open_ui_page(ctx_c, f"{base2}/?token={token2}&portFallback=1&defaultPort=5055")
            page_c.wait_for_function(
                "() => window.RoxyAdapter.getExtras().quickPrefs?.proxyPassword === 'QP_PW_V230_SECRET_55'",
                timeout=12000,
            )
            toast_fb = page_c.locator("#toast").inner_text()
            fb_ok = page_c.evaluate("() => (window.RoxyAdapter.getExtras().customFolders || []).includes('TeamSyncA')")
            check("PORT-01", "Fallback port restored SQLite metadata + DPAPI quickPrefs password", fb_ok)
            check("PORT-02", "Fallback port toast notes shared engine data\\ storage", "data\\" in toast_fb or "共享" in toast_fb, f"toast={toast_fb!r}")
            check("PORT-03", "Zero page errors on fallback port context", len(errs_c) == 0, f"errs={errs_c}")
            ctx_c.close()

            browser.close()
    finally:
        stop_engine(proc, log_f)
        try:
            fixture_srv.shutdown()
            fixture_srv.server_close()
        except Exception:
            pass
        shutil.rmtree(tmp_root, ignore_errors=True)

    total = PASS + FAIL
    print(f"\nRESULT: {PASS}/{total}", flush=True)
    if FAILURES:
        for f in FAILURES:
            print(f"  FAIL: {f}", flush=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
