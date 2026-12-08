#!/usr/bin/env python3
"""
Headless live HTTP end-to-end suite for Kameleo v2.3.0 Stage 1:
- Win32 one-click window arrangement / monitor listing / focus (`/api/windows/*`)
- Hybrid anti-bot-safe multi-window mouse/keyboard/navigation synchronizer (`/api/sync/*`)

Runs real windowless `kameleo-engine.exe` (`CREATE_NO_WINDOW = 0x08000000`) and real headless
Chroma (+ headless Junglefox when installed) against a local loopback HTTP fixture page that
reports DOM events (`event.isTrusted`, coordinates, modifiers, wheel deltas, keys, IME CJK text,
and a classic `console.debug` getter trap proving `Runtime.enable` is NEVER invoked on slaves).

Zero popup windows; official installs, `%APPDATA%\\Kameleo`, registry, and unrelated PIDs are
never touched. Kills ONLY its own spawned engine PID tree.

Engine discovery: `KAMELEO_ENGINE` env var -> `CARGO_TARGET_DIR/{release,debug}` ->
`target/{release,debug}/kameleo-engine.exe`.

Prints `RESULT: <passed>/<total>` and exits 0 iff every check passes.
"""

import http.server
import json
import os
import pathlib
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

PASSED = 0
FAILED = 0


def check(name: str, cond: bool, detail: str = "") -> bool:
    global PASSED, FAILED
    if cond:
        PASSED += 1
        print(f"  [PASS] {name}")
        return True
    FAILED += 1
    msg = f"  [FAIL] {name}"
    if detail:
        msg += f" :: {detail}"
    print(msg)
    return False


def find_engine() -> pathlib.Path:
    env = os.environ.get("KAMELEO_ENGINE")
    if env:
        return pathlib.Path(env)
    candidates = []
    ctd = os.environ.get("CARGO_TARGET_DIR")
    if ctd:
        for prof in ("release", "debug"):
            candidates.append(pathlib.Path(ctd) / prof / "kameleo-engine.exe")
    for prof in ("release", "debug"):
        candidates.append(ROOT / "target" / prof / "kameleo-engine.exe")
    for p in candidates:
        if p.exists():
            return p
    return candidates[-1]


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def kill_pid_tree(pid: int) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=NO_WINDOW,
                timeout=10,
                check=False,
            )
        except Exception:
            pass
    else:
        try:
            os.kill(pid, 9)
        except Exception:
            pass


def http_req(
    base_url: str,
    method: str,
    path: str,
    body=None,
    token: str | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> tuple[int, dict[str, str], object]:
    url = base_url + path
    headers: dict[str, str] = {}
    data = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        else:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
    if token is not None:
        headers["X-Kameleo-Token"] = token
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else None
            except Exception:
                parsed = raw.decode("utf-8", "replace")
            return resp.status, hdrs, parsed
    except urllib.error.HTTPError as e:
        raw = e.read()
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else None
        except Exception:
            parsed = raw.decode("utf-8", "replace")
        return e.code, hdrs, parsed


# ---------------------------------------------------------------------------
# Local Loopback Fixture Page Server (reports real DOM isTrusted telemetry)
# ---------------------------------------------------------------------------

FIXTURE_HTML = """<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Sync Fixture __PAGE__</title>
<style>
  html, body { margin: 0; padding: 0; width: 100%; height: 100%; overflow: hidden; }
  #inp {
    position: fixed; inset: 0; width: 100vw; height: 100vh;
    border: 0; margin: 0; padding: 0; box-sizing: border-box; font-size: 16px;
  }
</style>
</head>
<body>
<input id="inp" type="text" autofocus autocomplete="off" />
<script>
(function() {
  const params = new URLSearchParams(location.search);
  const tag = params.get("tag") || "__PAGE__";
  const page = "__PAGE__";
  const inp = document.getElementById("inp");
  inp.focus();

  // Real-world anti-bot Runtime.enable detector: Chromium evaluates Error.stack getter on console.debug
  // when a DevTools client has called Runtime.enable (zero trigger when Runtime.enable is unused).
  let runtimeLeak = false;
  try {
    const probe = new Error("rt_probe");
    Object.defineProperty(probe, "stack", {
      configurable: true,
      get() { runtimeLeak = true; return ""; }
    });
    console.debug(probe);
  } catch (_) {}

  function send(payload) {
    payload.tag = tag;
    payload.page = page;
    payload.innerWidth = window.innerWidth;
    payload.innerHeight = window.innerHeight;
    payload.runtimeLeak = runtimeLeak;
    try {
      fetch("/report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        keepalive: true
      }).catch(() => {});
    } catch (_) {}
  }

  for (const evName of ["mousedown", "mouseup", "click", "mousemove"]) {
    inp.addEventListener(evName, (e) => {
      if (evName === "mousedown") { inp.focus(); }
      send({
        kind: evName,
        isTrusted: !!e.isTrusted,
        x: e.clientX,
        y: e.clientY,
        button: e.button,
        buttons: e.buttons,
        detail: e.detail,
        altKey: !!e.altKey,
        ctrlKey: !!e.ctrlKey,
        shiftKey: !!e.shiftKey,
        metaKey: !!e.metaKey
      });
    }, true);
  }

  inp.addEventListener("wheel", (e) => {
    send({
      kind: "wheel",
      isTrusted: !!e.isTrusted,
      x: e.clientX,
      y: e.clientY,
      deltaX: e.deltaX,
      deltaY: e.deltaY,
      altKey: !!e.altKey,
      ctrlKey: !!e.ctrlKey,
      shiftKey: !!e.shiftKey,
      metaKey: !!e.metaKey
    });
  }, { passive: true, capture: true });

  for (const evName of ["keydown", "keyup"]) {
    inp.addEventListener(evName, (e) => {
      send({
        kind: evName,
        isTrusted: !!e.isTrusted,
        key: e.key,
        code: e.code,
        keyCode: e.keyCode,
        repeat: !!e.repeat,
        altKey: !!e.altKey,
        ctrlKey: !!e.ctrlKey,
        shiftKey: !!e.shiftKey,
        metaKey: !!e.metaKey
      });
    }, true);
  }

  inp.addEventListener("input", (e) => {
    send({
      kind: "input",
      isTrusted: !!e.isTrusted,
      value: inp.value,
      data: e.data || ""
    });
  }, true);

  send({ kind: "ready", href: location.href });
})();
</script>
</body>
</html>
"""


class FixtureStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.events: list[dict] = []
        self.page_hits: list[str] = []

    def clear_events(self) -> None:
        with self.lock:
            self.events.clear()

    def clear_hits(self) -> None:
        with self.lock:
            self.page_hits.clear()

    def add_event(self, ev: dict) -> None:
        with self.lock:
            self.events.append(ev)

    def add_hit(self, path: str) -> None:
        with self.lock:
            self.page_hits.append(path)

    def wait_for(self, predicate, timeout: float = 8.0) -> list[dict]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                snap = list(self.events)
            if predicate(snap):
                return snap
            time.sleep(0.05)
        with self.lock:
            return list(self.events)

    def wait_hits(self, predicate, timeout: float = 8.0) -> list[str]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.lock:
                snap = list(self.page_hits)
            if predicate(snap):
                return snap
            time.sleep(0.05)
        with self.lock:
            return list(self.page_hits)


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def start_fixture_server() -> tuple[ThreadingHTTPServer, int, FixtureStore]:
    store = FixtureStore()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path in ("/page", "/page1", "/page2"):
                store.add_hit(self.path)
                page_name = parsed.path.lstrip("/")
                body = FIXTURE_HTML.replace("__PAGE__", page_name).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            if self.path == "/report":
                ln = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(ln) if ln > 0 else b"{}"
                try:
                    ev = json.loads(raw.decode("utf-8"))
                    if isinstance(ev, dict):
                        ev["_ua"] = self.headers.get("User-Agent", "")
                        store.add_event(ev)
                except Exception:
                    pass
                self.send_response(204)
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = int(srv.server_address[1])
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port, store


def create_headless_profile(
    base_url: str,
    token: str,
    name: str,
    browser_product: str = "chrome",
) -> str:
    st, _, fp_resp = http_req(
        base_url,
        "POST",
        "/api/fingerprints/generate",
        body={"browserProduct": browser_product, "osFamily": "windows", "deviceType": "desktop"},
        token=token,
    )
    if st != 200 or not isinstance(fp_resp, dict):
        raise RuntimeError(f"generate fingerprint failed ({browser_product}): {st} {fp_resp}")
    fp = fp_resp.get("fingerprint", fp_resp)
    body = {
        "name": name,
        "fingerprint": fp,
        "browserSettings": {
            "headless": True,
            "startPage": "about:blank",
        },
        "proxy": {"scheme": "none"},
    }
    st, _, prof = http_req(base_url, "POST", "/api/profiles", body=body, token=token)
    if st not in (200, 201) or not isinstance(prof, dict) or not prof.get("id"):
        raise RuntimeError(f"create profile failed ({name}): {st} {prof}")
    return str(prof["id"])


def main() -> int:
    engine_exe = find_engine()
    if not engine_exe.exists():
        print(f"ERROR: engine executable not found: {engine_exe}", file=sys.stderr)
        print("RESULT: 0/1")
        return 1

    tmp_dir = pathlib.Path(tempfile.mkdtemp(prefix="km_v230_ws_"))
    data_dir = tmp_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    port = find_free_port()
    base_url = f"http://127.0.0.1:{port}"
    log_path = tmp_dir / "engine.log"

    fixture_srv, fixture_port, fstore = start_fixture_server()
    fixture_base = f"http://127.0.0.1:{fixture_port}"

    env = os.environ.copy()
    env["KAMELEO_IGNORE_LEGACY"] = "1"
    env.pop("KAMELEO_API_TOKEN", None)

    proc = None
    log_fh = open(log_path, "wb")
    try:
        proc = subprocess.Popen(
            [
                str(engine_exe),
                "--headless-server",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--data-dir",
                str(data_dir),
            ],
            cwd=str(engine_exe.parent),
            env=env,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            creationflags=NO_WINDOW,
        )

        # Wait for health endpoint
        health = None
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            try:
                st, _, data = http_req(base_url, "GET", "/api/health", timeout=2.0)
                if st == 200 and isinstance(data, dict):
                    health = data
                    break
            except Exception:
                pass
            time.sleep(0.15)

        if not check("engine started and /api/health returned 200", health is not None):
            return 1

        token_file = data_dir / ".api_token"
        token = token_file.read_text(encoding="utf-8").strip() if token_file.exists() else ""
        check(".api_token generated", len(token) >= 32, f"len={len(token)}")

        # 1. Health capability flags
        check("health.windowArrange == True on Windows", health.get("windowArrange") is (os.name == "nt"), str(health.get("windowArrange")))
        check("health.windowSync == True", health.get("windowSync") is True, str(health.get("windowSync")))
        check("health.syncActive == False when idle", health.get("syncActive") is False, str(health.get("syncActive")))
        check("health.uiState == True", health.get("uiState") is True, str(health.get("uiState")))
        check("health.uiStateVersion is non-negative int", isinstance(health.get("uiStateVersion"), int) and health["uiStateVersion"] >= 0)

        # 2. Fail-closed 401 auth on every /api/windows/* and /api/sync/* route (even non-strict mode!)
        protected_routes = [
            ("GET", "/api/windows/monitors", None),
            ("GET", "/api/windows", None),
            ("POST", "/api/windows/arrange", {}),
            ("POST", "/api/windows/00000000-0000-4000-8000-000000000001/focus", None),
            ("GET", "/api/sync/status", None),
            ("POST", "/api/sync/start", {"masterId": "a", "slaveIds": ["b"]}),
            ("POST", "/api/sync/stop", None),
            ("POST", "/api/sync/pause", {}),
            ("PATCH", "/api/sync/options", {"options": {"mouseClick": False}}),
            ("POST", "/api/sync/config", {"options": {"mouseClick": False}}),
            ("POST", "/api/sync/dispatch", {"type": "insertText", "text": "x"}),
            ("POST", "/api/sync/text", {"text": "x"}),
            ("POST", "/api/sync/navigate", {"url": "https://example.com"}),
            ("POST", "/api/sync/tab", {"action": "reload"}),
        ]
        for method, path, body in protected_routes:
            st, _, _ = http_req(base_url, method, path, body=body, token=None)
            check(f"tokenless {method} {path} -> 401", st == 401, f"got {st}")
            st_bad, _, _ = http_req(base_url, method, path, body=body, token="wrong-token")
            check(f"bad-token {method} {path} -> 401", st_bad == 401, f"got {st_bad}")

        st_origin, _, _ = http_req(
            base_url,
            "GET",
            "/api/sync/status",
            token=token,
            extra_headers={"Origin": "https://evil.example"},
        )
        check("foreign Origin blocked -> 403", st_origin == 403, f"got {st_origin}")

        # 3. Idle /api/windows/* contracts + Cache-Control: no-store
        st, hdrs, mons = http_req(base_url, "GET", "/api/windows/monitors", token=token)
        check("GET /api/windows/monitors -> 200", st == 200, f"{st} {mons}")
        check("GET /api/windows/monitors Cache-Control: no-store", hdrs.get("cache-control") == "no-store", str(hdrs.get("cache-control")))
        mon_list = mons.get("monitors", []) if isinstance(mons, dict) else []
        check("monitors non-empty with index 0 primary", len(mon_list) >= 1 and mon_list[0].get("index") == 0 and mon_list[0].get("isPrimary") is True, str(mon_list[:1]))
        if mon_list:
            wa = mon_list[0].get("workArea", {})
            check("primary workArea positive dimensions", wa.get("width", 0) > 0 and wa.get("height", 0) > 0, str(wa))

        st, hdrs, wins = http_req(base_url, "GET", "/api/windows", token=token)
        check("GET /api/windows idle -> 200 empty", st == 200 and wins == {"windows": []}, f"{st} {wins}")
        check("GET /api/windows Cache-Control: no-store", hdrs.get("cache-control") == "no-store")

        st, hdrs, arr0 = http_req(base_url, "POST", "/api/windows/arrange", body={}, token=token)
        check("POST /api/windows/arrange {} idle -> 200 arrangedCount=0", st == 200 and arr0.get("ok") is True and arr0.get("arrangedCount") == 0, f"{st} {arr0}")
        check("POST /api/windows/arrange Cache-Control: no-store", hdrs.get("cache-control") == "no-store")

        st, hdrs, bad_mon = http_req(base_url, "POST", "/api/windows/arrange", body={"monitorIndex": 99}, token=token)
        check("arrange invalid monitorIndex 99 -> 400 invalid_monitor", st == 400 and bad_mon.get("code") == "invalid_monitor", f"{st} {bad_mon}")
        check("arrange 400 still sets no-store", hdrs.get("cache-control") == "no-store")

        st, _, bad_mode = http_req(base_url, "POST", "/api/windows/arrange", body={"monitorMode": "invalid"}, token=token)
        check("arrange invalid monitorMode -> 400", st == 400 and bad_mode.get("code") == "invalid_monitor_mode", f"{st} {bad_mode}")

        st, _, bad_id = http_req(base_url, "POST", "/api/windows/arrange", body={"profileIds": ["../escape"]}, token=token)
        check("arrange invalid profileId -> 400", st == 400 and bad_id.get("code") == "invalid_profile_id", f"{st} {bad_id}")

        st, _, foc_nr = http_req(base_url, "POST", "/api/windows/00000000-0000-4000-8000-000000000001/focus", token=token)
        check("focus non-running -> 409 not_running", st == 409 and foc_nr.get("code") == "not_running", f"{st} {foc_nr}")

        # 4. Idle /api/sync/* contracts + URL allowlist
        st, hdrs, s_stat = http_req(base_url, "GET", "/api/sync/status", token=token)
        check("GET /api/sync/status idle -> 200 active=False", st == 200 and s_stat.get("active") is False, f"{st} {s_stat}")
        check("GET /api/sync/status Cache-Control: no-store", hdrs.get("cache-control") == "no-store")
        check("sync hotkeys advertised", s_stat.get("stopHotkey") == "Ctrl+Alt+Shift+S" and s_stat.get("pauseHotkey") == "Ctrl+Alt+Shift+P")

        st, _, s_stop = http_req(base_url, "POST", "/api/sync/stop", token=token)
        check("POST /api/sync/stop idle idempotent -> wasActive=False", st == 200 and s_stop.get("stopped") is True and s_stop.get("wasActive") is False, f"{st} {s_stop}")

        for m, p, b in [
            ("POST", "/api/sync/pause", {}),
            ("PATCH", "/api/sync/options", {"options": {"mouseClick": False}}),
            ("POST", "/api/sync/config", {"options": {"mouseClick": False}}),
            ("POST", "/api/sync/dispatch", {"type": "mouseDown", "rx": 0.5, "ry": 0.5}),
        ]:
            st, _, r = http_req(base_url, m, p, body=b, token=token)
            check(f"idle {m} {p} -> 409 sync_not_active", st == 409 and r.get("code") == "sync_not_active", f"{st} {r}")

        st, _, r = http_req(base_url, "POST", "/api/sync/start", body={"masterId": "00000000-0000-4000-8000-000000000001", "slaveIds": ["00000000-0000-4000-8000-000000000001"]}, token=token)
        check("start with slaveIds == [masterId] -> 400 empty_slaves", st == 400 and r.get("code") == "empty_slaves", f"{st} {r}")

        st, _, r = http_req(base_url, "POST", "/api/sync/start", body={"masterId": "00000000-0000-4000-8000-000000000001", "slaveIds": ["00000000-0000-4000-8000-000000000002"], "captureHooks": False}, token=token)
        check("start non-running master -> 409 master_not_running", st == 409 and r.get("code") == "master_not_running", f"{st} {r}")

        bad_urls = [
            "javascript:alert(1)",
            "file:///C:/Windows/win.ini",
            "chrome://settings",
            "data:text/html,<h1>x</h1>",
            "--remote-debugging-port=9222",
            "vbscript:msgbox(1)",
        ]
        for bu in bad_urls:
            st, hdrs, r = http_req(base_url, "POST", "/api/sync/navigate", body={"url": bu}, token=token)
            check(f"navigate blocks {bu!r} -> 400 invalid_url", st == 400 and r.get("code") == "invalid_url", f"{st} {r}")
            st2, _, r2 = http_req(base_url, "POST", "/api/sync/tab", body={"action": "new", "url": bu}, token=token)
            check(f"tab new blocks {bu!r} -> 400 invalid_url", st2 == 400 and r2.get("code") == "invalid_url", f"{st2} {r2}")

        # 5. Live Headless Chroma (+ Junglefox if installed) End-to-End Tests
        chroma_cnt = int(health.get("chromaKernelCount", 0) or 0)
        jf_cnt = int(health.get("junglefoxKernelCount", 0) or 0)
        print(f"  [INFO] kernels: chroma={chroma_cnt}, junglefox={jf_cnt}")

        if chroma_cnt < 1:
            print("  [INFO] No Chroma kernel available; skipping live browser launch checks.")
            return 0 if FAILED == 0 else 1

        c_master = create_headless_profile(base_url, token, "v230-master-chroma", "chrome")
        c_slave1 = create_headless_profile(base_url, token, "v230-slave1-chroma", "chrome")
        jf_slave = create_headless_profile(base_url, token, "v230-slave-jf", "firefox") if jf_cnt >= 1 else None
        c_slave2 = None if jf_slave else create_headless_profile(base_url, token, "v230-slave2-chroma", "chrome")
        extra_slave = jf_slave or c_slave2

        started_ids = [c_master, c_slave1] + ([extra_slave] if extra_slave else [])
        for pid in started_ids:
            st, _, sres = http_req(base_url, "POST", f"/api/profiles/{pid}/start", token=token, timeout=60.0)
            check(f"started headless profile {pid[:8]}", st == 200, f"{st} {sres}")

        # Verify headless flag in /api/profiles and /api/windows
        st, _, plist = http_req(base_url, "GET", "/api/profiles", token=token)
        profs_by_id = {p["id"]: p for p in (plist.get("profiles", []) if isinstance(plist, dict) else [])}
        check("profile status reports headless=True", profs_by_id.get(c_master, {}).get("status", {}).get("headless") is True)

        st, _, wlist = http_req(base_url, "GET", "/api/windows", token=token)
        wmap = {w["profileId"]: w for w in (wlist.get("windows", []) if isinstance(wlist, dict) else [])}
        check(
            "GET /api/windows lists running headless profiles with hasWindow=False",
            len(wmap) == len(started_ids) and all(w["headless"] is True and w["hasWindow"] is False for w in wmap.values()),
            str(wmap),
        )

        # Arrange skips headless profiles cleanly
        st, _, arr = http_req(base_url, "POST", "/api/windows/arrange", body={}, token=token)
        check(
            "POST /api/windows/arrange skips all headless profiles",
            st == 200
            and arr.get("arrangedCount") == 0
            and arr.get("skippedCount") == len(started_ids)
            and all(r.get("status") == "skipped" and r.get("reason") == "headless" for r in arr.get("results", [])),
            f"{st} {arr}",
        )

        # Focus rejects headless profile with 409 headless
        st, _, foc = http_req(base_url, "POST", f"/api/windows/{c_master}/focus", token=token)
        check("POST /api/windows/{headless}/focus -> 409 headless", st == 409 and foc.get("code") == "headless", f"{st} {foc}")

        # Sync start with captureHooks=True on headless master -> 409 master_no_window
        st, _, s_hook = http_req(
            base_url,
            "POST",
            "/api/sync/start",
            body={"masterId": c_master, "slaveIds": [c_slave1], "captureHooks": True},
            token=token,
        )
        check("sync start captureHooks=True on headless master -> 409 master_no_window", st == 409 and s_hook.get("code") == "master_no_window", f"{st} {s_hook}")

        # Sync start with captureHooks=False (+ 1 non-running slave skipped)
        fake_stopped = "00000000-0000-4000-8000-00000000beef"
        slave_ids = [c_slave1] + ([extra_slave] if extra_slave else [])
        st, hdrs, s_live = http_req(
            base_url,
            "POST",
            "/api/sync/start",
            body={
                "masterId": c_master,
                "slaveIds": slave_ids + [fake_stopped],
                "captureHooks": False,
                "options": {
                    "mouseClick": True,
                    "mouseMove": True,
                    "mouseWheel": True,
                    "keyboard": True,
                    "navigation": False,
                    "jitterDelayMs": 0,
                    "jitterPx": 0,
                },
            },
            token=token,
            timeout=30.0,
        )
        check("sync start captureHooks=False -> 200 active=True", st == 200 and s_live.get("active") is True, f"{st} {s_live}")
        check("sync start Cache-Control: no-store", hdrs.get("cache-control") == "no-store")
        skipped = s_live.get("skippedSlaves", [])
        check("sync start skips non-running slave cleanly", len(skipped) == 1 and skipped[0].get("profileId") == fake_stopped and skipped[0].get("reason") == "not_running", str(skipped))
        live_slave_map = {sl["profileId"]: sl for sl in s_live.get("slaves", [])}
        check(
            "all live slaves connected",
            all(live_slave_map.get(sid, {}).get("state") == "connected" for sid in slave_ids),
            str(s_live.get("slaves")),
        )

        # /api/health now reports syncActive: True
        st, _, h2 = http_req(base_url, "GET", "/api/health")
        check("health.syncActive == True while active", st == 200 and h2.get("syncActive") is True, str(h2.get("syncActive")))

        # Navigate each slave individually (tagged URL so we identify per-slave DOM events unambiguously)
        fstore.clear_events()
        fstore.clear_hits()
        for sid in slave_ids:
            tag = "jf" if sid == jf_slave else ("c1" if sid == c_slave1 else "c2")
            st, _, nr = http_req(
                base_url,
                "POST",
                "/api/sync/navigate",
                body={"url": f"{fixture_base}/page1?tag={tag}", "profileIds": [sid]},
                token=token,
            )
            check(f"navigate slave {tag} -> 200 ok", st == 200 and all(r.get("ok") for r in nr.get("results", [])), f"{st} {nr}")

        expected_tags = ["c1", "jf"] if jf_slave else ["c1", "c2"]
        ready_evs = fstore.wait_for(
            lambda evs: all(any(e.get("kind") == "ready" and e.get("tag") == t for e in evs) for t in expected_tags),
            timeout=15.0,
        )
        for t in expected_tags:
            revs = [e for e in ready_evs if e.get("kind") == "ready" and e.get("tag") == t]
            check(f"slave {t} loaded fixture page", len(revs) >= 1, str(revs))
            if revs:
                check(f"slave {t} anti-bot Runtime.enable leak trap == False", revs[0].get("runtimeLeak") is False, str(revs[0]))

        # Dispatch click with CDP Shift modifier (8) -> Juggler must translate to Shift (4) so shiftKey===True, metaKey===False!
        fstore.clear_events()
        st_d, _, r_down = http_req(
            base_url,
            "POST",
            "/api/sync/dispatch",
            body={"type": "mouseDown", "rx": 0.5, "ry": 0.5, "button": "left", "buttons": 1, "clickCount": 1, "modifiers": 8, "wait": True},
            token=token,
        )
        st_u, _, r_up = http_req(
            base_url,
            "POST",
            "/api/sync/dispatch",
            body={"type": "mouseUp", "rx": 0.5, "ry": 0.5, "button": "left", "buttons": 0, "clickCount": 1, "modifiers": 8, "wait": True},
            token=token,
        )
        check("dispatch mouseDown/mouseUp (Shift) -> 200", st_d == 200 and st_u == 200 and r_down.get("dispatched") == len(slave_ids), f"{r_down} / {r_up}")

        evs = fstore.wait_for(
            lambda es: all(
                any(e.get("kind") == "mousedown" and e.get("tag") == t for e in es)
                and any(e.get("kind") == "mouseup" and e.get("tag") == t for e in es)
                for t in expected_tags
            ),
            timeout=8.0,
        )
        for t in expected_tags:
            md = next((e for e in evs if e.get("kind") == "mousedown" and e.get("tag") == t), None)
            mu = next((e for e in evs if e.get("kind") == "mouseup" and e.get("tag") == t), None)
            check(f"slave {t} mousedown isTrusted === True", md is not None and md.get("isTrusted") is True, str(md))
            check(f"slave {t} mouseup isTrusted === True", mu is not None and mu.get("isTrusted") is True, str(mu))
            if md:
                check(
                    f"slave {t} Shift modifier exact (shiftKey=True, metaKey=False)",
                    md.get("shiftKey") is True and md.get("metaKey") is False,
                    str(md),
                )
                if t != "jf":
                    exp_x = md["innerWidth"] * 0.5
                    exp_y = md["innerHeight"] * 0.5
                    check(
                        f"slave {t} click coords proportionally scaled",
                        abs(md["x"] - exp_x) <= 2.0 and abs(md["y"] - exp_y) <= 2.0,
                        f"got ({md['x']},{md['y']}) vs ({exp_x},{exp_y})",
                    )

        # Dispatch click with CDP Meta modifier (4) -> Juggler translates to Meta (8) so metaKey===True, shiftKey===False!
        fstore.clear_events()
        http_req(
            base_url,
            "POST",
            "/api/sync/dispatch",
            body={"type": "mouseDown", "rx": 0.4, "ry": 0.4, "button": "left", "buttons": 1, "clickCount": 1, "modifiers": 4, "wait": True},
            token=token,
        )
        http_req(
            base_url,
            "POST",
            "/api/sync/dispatch",
            body={"type": "mouseUp", "rx": 0.4, "ry": 0.4, "button": "left", "buttons": 0, "clickCount": 1, "modifiers": 4, "wait": True},
            token=token,
        )
        evs_meta = fstore.wait_for(
            lambda es: all(any(e.get("kind") == "mousedown" and e.get("tag") == t for e in es) for t in expected_tags),
            timeout=8.0,
        )
        for t in expected_tags:
            md = next((e for e in evs_meta if e.get("kind") == "mousedown" and e.get("tag") == t), None)
            check(
                f"slave {t} Meta modifier exact (metaKey=True, shiftKey=False)",
                md is not None and md.get("metaKey") is True and md.get("shiftKey") is False and md.get("isTrusted") is True,
                str(md),
            )

        # Dispatch mouseWheel
        fstore.clear_events()
        st_w, _, r_w = http_req(
            base_url,
            "POST",
            "/api/sync/dispatch",
            body={"type": "mouseWheel", "rx": 0.5, "ry": 0.5, "deltaX": 0, "deltaY": 120, "modifiers": 0, "wait": True},
            token=token,
        )
        check("dispatch mouseWheel -> 200", st_w == 200 and r_w.get("dispatched") == len(slave_ids), str(r_w))
        evs_w = fstore.wait_for(
            lambda es: all(any(e.get("kind") == "wheel" and e.get("tag") == t for e in es) for t in expected_tags),
            timeout=8.0,
        )
        for t in expected_tags:
            wh = next((e for e in evs_w if e.get("kind") == "wheel" and e.get("tag") == t), None)
            check(f"slave {t} wheel isTrusted === True & deltaY > 0", wh is not None and wh.get("isTrusted") is True and wh.get("deltaY", 0) > 0, str(wh))

        # Dispatch keyDown/keyUp + IME CJK insertText via /api/sync/text
        fstore.clear_events()
        http_req(
            base_url,
            "POST",
            "/api/sync/dispatch",
            body={"type": "keyDown", "key": "k", "code": "KeyK", "keyCode": 75, "text": "k", "modifiers": 0, "wait": True},
            token=token,
        )
        http_req(
            base_url,
            "POST",
            "/api/sync/dispatch",
            body={"type": "keyUp", "key": "k", "code": "KeyK", "keyCode": 75, "modifiers": 0, "wait": True},
            token=token,
        )
        st_t, _, r_t = http_req(
            base_url,
            "POST",
            "/api/sync/text",
            body={"text": "你好同步"},
            token=token,
        )
        check("POST /api/sync/text CJK -> 200", st_t == 200 and all(r.get("ok") for r in r_t.get("results", [])), f"{st_t} {r_t}")

        evs_k = fstore.wait_for(
            lambda es: all(
                any(e.get("kind") == "keydown" and e.get("key") == "k" and e.get("tag") == t for e in es)
                and any(e.get("kind") == "input" and "你好同步" in str(e.get("value", "")) and e.get("tag") == t for e in es)
                for t in expected_tags
            ),
            timeout=8.0,
        )
        for t in expected_tags:
            kd = next((e for e in evs_k if e.get("kind") == "keydown" and e.get("key") == "k" and e.get("tag") == t), None)
            inp = next((e for e in evs_k if e.get("kind") == "input" and "你好同步" in str(e.get("value", "")) and e.get("tag") == t), None)
            check(f"slave {t} keydown 'k' isTrusted === True", kd is not None and kd.get("isTrusted") is True, str(kd))
            check(f"slave {t} insertText '你好同步' verbatim + isTrusted === True", inp is not None and inp.get("isTrusted") is True, str(inp))

        # Paired mousedown/mouseup jitter verification (jitterPx=10, jitterDelayMs=15)
        st_o, _, r_o = http_req(
            base_url,
            "PATCH",
            "/api/sync/options",
            body={"options": {"jitterPx": 10, "jitterDelayMs": 15}},
            token=token,
        )
        check("PATCH /api/sync/options jitter -> 200", st_o == 200 and r_o.get("options", {}).get("jitterPx") == 10, f"{st_o} {r_o}")

        paired_ok = True
        bounds_ok = True
        saw_offset = False
        vp_c1 = live_slave_map[c_slave1]["viewport"]
        base_x = vp_c1["width"] * 0.5
        base_y = vp_c1["height"] * 0.5
        for _ in range(12):
            _, _, rd = http_req(
                base_url,
                "POST",
                "/api/sync/dispatch",
                body={"type": "mouseDown", "rx": 0.5, "ry": 0.5, "button": "left", "buttons": 1, "wait": True},
                token=token,
            )
            _, _, ru = http_req(
                base_url,
                "POST",
                "/api/sync/dispatch",
                body={"type": "mouseUp", "rx": 0.5, "ry": 0.5, "button": "left", "buttons": 0, "wait": True},
                token=token,
            )
            dmap = {r["profileId"]: r for r in rd.get("results", [])}
            umap = {r["profileId"]: r for r in ru.get("results", [])}
            for sid in slave_ids:
                dr, ur = dmap.get(sid, {}), umap.get(sid, {})
                if dr.get("x") != ur.get("x") or dr.get("y") != ur.get("y"):
                    paired_ok = False
                if not (0 <= dr.get("delayMs", -1) <= 15 and 0 <= ur.get("delayMs", -1) <= 15):
                    bounds_ok = False
            c1d = dmap.get(c_slave1, {})
            if abs(c1d.get("x", 0) - base_x) > 10.0 or abs(c1d.get("y", 0) - base_y) > 10.0:
                bounds_ok = False
            if c1d.get("x") != base_x or c1d.get("y") != base_y:
                saw_offset = True
        check("paired mousedown/mouseup jitter coordinates identical across all pairs", paired_ok)
        check("jitterPx <= 10 & jitterDelayMs <= 15 bounds respected", bounds_ok)
        check("jitterPx=10 produced nonzero offset", saw_offset)

        # Hot-toggle mouseClick=False suppresses click dispatch; POST /api/sync/config alias restores
        st_o, _, _ = http_req(
            base_url,
            "PATCH",
            "/api/sync/options",
            body={"options": {"mouseClick": False, "jitterPx": 0, "jitterDelayMs": 0}},
            token=token,
        )
        check("PATCH /api/sync/options mouseClick=False -> 200", st_o == 200)
        st_sup, _, r_sup = http_req(
            base_url,
            "POST",
            "/api/sync/dispatch",
            body={"type": "mouseDown", "rx": 0.5, "ry": 0.5, "button": "left", "wait": True},
            token=token,
        )
        check("mouseClick=False suppresses mouseDown dispatch", st_sup == 200 and r_sup.get("dispatched") == 0 and r_sup.get("suppressed") is True, str(r_sup))

        st_cfg, _, r_cfg = http_req(
            base_url,
            "POST",
            "/api/sync/config",
            body={"options": {"mouseClick": True}},
            token=token,
        )
        check("POST /api/sync/config alias re-enables mouseClick", st_cfg == 200 and r_cfg.get("options", {}).get("mouseClick") is True, f"{st_cfg} {r_cfg}")

        # Pause & resume toggle
        st_p, _, r_p = http_req(base_url, "POST", "/api/sync/pause", body={"paused": True}, token=token)
        check("POST /api/sync/pause true -> paused=True", st_p == 200 and r_p.get("paused") is True)
        _, _, r_pd = http_req(
            base_url,
            "POST",
            "/api/sync/dispatch",
            body={"type": "mouseDown", "rx": 0.5, "ry": 0.5, "wait": True},
            token=token,
        )
        check("paused session suppresses dispatch", r_pd.get("paused") is True and r_pd.get("dispatched") == 0, str(r_pd))
        st_p2, _, r_p2 = http_req(base_url, "POST", "/api/sync/pause", body={}, token=token)
        check("POST /api/sync/pause {} toggles back to paused=False", st_p2 == 200 and r_p2.get("paused") is False)

        # Tab operations (reload, navigate to page2, back, new, activate, close)
        st_n2, _, r_n2 = http_req(
            base_url,
            "POST",
            "/api/sync/navigate",
            body={"url": f"{fixture_base}/page2", "includeMaster": False},
            token=token,
        )
        check("broadcast navigate to /page2 -> 200 ok", st_n2 == 200 and all(r.get("ok") for r in r_n2.get("results", [])), str(r_n2))

        for act, extra in [
            ("reload", {"ignoreCache": True}),
            ("back", {}),
            ("new", {"url": f"{fixture_base}/page2"}),
            ("activate", {"index": 0}),
            ("close", {}),
        ]:
            payload = {"action": act, "includeMaster": False, **extra}
            st_tab, _, r_tab = http_req(base_url, "POST", "/api/sync/tab", body=payload, token=token, timeout=20.0)
            check(f"POST /api/sync/tab action={act} -> 200 ok", st_tab == 200 and all(r.get("ok") for r in r_tab.get("results", [])), f"{st_tab} {r_tab}")

        # Stopping one slave auto-detaches it without stopping master sync
        if extra_slave:
            st_ss, _, _ = http_req(base_url, "POST", f"/api/profiles/{extra_slave}/stop", token=token, timeout=20.0)
            check("stopped secondary slave profile", st_ss == 200)
            _, _, s_after_slave = http_req(base_url, "GET", "/api/sync/status", token=token)
            rem_ids = [sl["profileId"] for sl in s_after_slave.get("slaves", [])]
            check(
                "stopping slave auto-detaches only that slave while sync stays active",
                s_after_slave.get("active") is True and extra_slave not in rem_ids and c_slave1 in rem_ids,
                str(s_after_slave),
            )

        # Stopping master auto-stops the entire sync session
        st_sm, _, _ = http_req(base_url, "POST", f"/api/profiles/{c_master}/stop", token=token, timeout=20.0)
        check("stopped master profile", st_sm == 200)
        _, _, s_after_master = http_req(base_url, "GET", "/api/sync/status", token=token)
        check(
            "stopping master auto-stops sync session",
            s_after_master.get("active") is False and s_after_master.get("stopReason") == "master_stopped",
            str(s_after_master),
        )
        _, _, h3 = http_req(base_url, "GET", "/api/health")
        check("health.syncActive == False after master stop", h3.get("syncActive") is False)

        # Clean stop remaining profile + engine confidentiality log check (no keystrokes / text logged!)
        http_req(base_url, "POST", "/api/profiles/stop-all", token=token, timeout=20.0)
        log_fh.flush()
        log_text = log_path.read_text(encoding="utf-8", errors="replace")
        check("engine log never contains broadcasted CJK text", "你好同步" not in log_text)

    finally:
        try:
            if proc is not None and proc.poll() is None:
                try:
                    tf = data_dir / ".api_token"
                    tk = tf.read_text(encoding="utf-8").strip() if tf.exists() else None
                    http_req(base_url, "POST", "/api/sync/stop", token=tk, timeout=3.0)
                    http_req(base_url, "POST", "/api/profiles/stop-all", token=tk, timeout=5.0)
                except Exception:
                    pass
                kill_pid_tree(proc.pid)
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
        finally:
            log_fh.close()
            try:
                fixture_srv.shutdown()
                fixture_srv.server_close()
            except Exception:
                pass
            shutil.rmtree(tmp_dir, ignore_errors=True)

    total = PASSED + FAILED
    print(f"RESULT: {PASSED}/{total}")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
