#!/usr/bin/env python3
"""
Comprehensive live headless E2E verification suite for Kameleo v2.4.0 Stage 2:
  1. Chroma 158 default `"pipe"` transport: 0 listening TCP ports in process tree
     (IPv4 + IPv6 via `iphlpapi.dll` `GetExtendedTcpTable`), no `DevToolsActivePort`,
     status omits `cdpPort`/`cdpHttpUrl`/`cdpWsUrl`, `/cdp/{id}/json/version` & `/json/list`
     synthesis (+ `?token=` preservation), direct target WS RPC, Playwright `connect_over_cdp`,
     concurrent 2-client session isolation (`-32001` on cross-client session access),
     explicit `debugTransport: "port"` fallback, invalid `debugTransport` -> 400,
     untrusted `.kprofile.zip` import strips `debugTransport: "port"`, and
     `KAMELEO_DEBUG_TRANSPORT=port` env override.
  2. Junglefox 158 default `"pipe"` transport + `--pw-bridge`: 0 listening TCP ports
     in Firefox process tree, live Playwright `firefox.launch_persistent_context` via
     `kameleo-engine.exe --pw-bridge ws://127.0.0.1:<port>/playwright/{id}` (`no_viewport=True`,
     `KAMELEO_API_TOKEN` in env, `--keep-open` default leaves profile running), 2nd Playwright
     session reconnect gets `Page.ready` via `JugglerPipeMux` replay, `/playwright/{id}`
     security parity (`403` foreign Origin / cross-site Sec-Fetch, `401` tokenless),
     and `--pw-bridge` remote-host & raw `--token` CLI rejection + zero token stderr leak.
  3. Built-in Local Script Runner (`/api/scripts/*`): fail-closed `401` without token,
     `Cache-Control: no-store` (200/404/405), stale `.script_tmp` startup sweep,
     runtimes detection, 5 built-in starter templates, CRUD + validation (512 KiB cap,
     reserved IDs), live Python (+ Node) runs against running piped Chroma importing
     `kameleo_stealth.py`, `?since=<seq>` incremental log polling, raw (chunk-split) +
     URL-encoded `api_token` redaction, `.script_tmp/<runId>` cleanup, timeout & cancel
     killing grandchild trees, and non-loopback `0.0.0.0` `403 script_runner_disabled_remote`
     vs `--allow-remote-scripts` opt-in.
  4. `kameleo_stealth.py` live audit against piped Chroma via `/cdp/{id}`:
     `prepareStackTrace=false`, `mainWorldHook=false`, `utilityScript=false`,
     `allTrusted=true`, ASCII + CJK typing, wheel sum, PNG screenshot, 0 `Runtime.enable`.
  5. Headless UI smoke on `#pv-cdp` (0 console/page errors, `PIPE 无端口` badge,
     default `#cdp-snippet` compatibility, all 6 snippet tabs, Scripts sub-tab).

Zero popup windows (`CREATE_NO_WINDOW = 0x08000000`, `headless: true`, Playwright `headless=True`).
Cleans up every temp dir & spawned engine/browser process tree on exit.
Prints `RESULT: <passed>/<total>` and exits 0 iff every check passes.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import http.server
import io
import json
import os
import pathlib
import re
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SDK_DIR = ROOT / "sdk" / "python"
if str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

import kameleo_stealth as ks  # noqa: E402

NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

PASSED = 0
FAILED = 0
SPAWNED_PROCS: list[subprocess.Popen] = []
TEMP_DIRS: list[pathlib.Path] = []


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
    candidates: list[pathlib.Path] = []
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


def http_req(
    base: str,
    method: str,
    path: str,
    *,
    token: str | None = None,
    body: dict | list | bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 90.0,
) -> tuple[int, dict[str, str], bytes]:
    hdrs: dict[str, str] = {}
    if token is not None:
        hdrs["X-Kameleo-Token"] = token
    data: bytes | None = None
    if isinstance(body, (dict, list)):
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    elif isinstance(body, bytes):
        data = body
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=hdrs)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def http_json(
    base: str,
    method: str,
    path: str,
    *,
    token: str | None = None,
    body: dict | list | bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 90.0,
) -> tuple[int, dict[str, str], dict | list | str]:
    code, hdrs, raw = http_req(
        base, method, path, token=token, body=body, headers=headers, timeout=timeout
    )
    txt = raw.decode("utf-8", errors="replace")
    try:
        return code, hdrs, json.loads(txt)
    except Exception:
        return code, hdrs, txt


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        SYNCHRONIZE = 0x00100000
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, False, int(pid))
        if not h:
            return False
        try:
            code = wt.DWORD(0)
            if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
                return False
            return code.value == STILL_ACTIVE
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def wait_pid_dead(pid: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not pid_alive(pid):
            return True
        time.sleep(0.1)
    return not pid_alive(pid)


def query_process_tree_for_marker(exe_name: str, marker: str) -> list[tuple[int, str]]:
    """Return [(pid, cmdline)] for all Windows processes matching `marker` plus their descendants."""
    if os.name != "nt":
        return []
    ps = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "Get-CimInstance Win32_Process | "
        "Select-Object ProcessId, ParentProcessId, Name, CommandLine | "
        "ConvertTo-Json -Compress"
    )
    raw_out = subprocess.check_output(
        ["powershell", "-NoProfile", "-Command", ps],
        stderr=subprocess.DEVNULL,
        creationflags=NO_WINDOW,
    )
    out = raw_out.decode("utf-8", errors="replace").strip()
    if not out:
        return []
    rows = json.loads(out)
    if isinstance(rows, dict):
        rows = [rows]
    m_low = marker.lower()
    exe_low = exe_name.lower()
    children: dict[int, list[int]] = {}
    info: dict[int, tuple[str, str]] = {}
    seeds: set[int] = set()
    for r in rows:
        pid = int(r.get("ProcessId") or 0)
        ppid = int(r.get("ParentProcessId") or 0)
        name = str(r.get("Name") or "")
        cmd = str(r.get("CommandLine") or "")
        info[pid] = (name, cmd)
        children.setdefault(ppid, []).append(pid)
        if name.lower() == exe_low and m_low in cmd.lower():
            seeds.add(pid)
    visited: set[int] = set(seeds)
    stack = list(seeds)
    while stack:
        cur = stack.pop()
        for ch in children.get(cur, ()):
            if ch not in visited:
                visited.add(ch)
                stack.append(ch)
    return [(pid, info[pid][1]) for pid in sorted(visited) if pid in info]


def get_listening_tcp_ports(pids: set[int]) -> list[tuple[int, int, str]]:
    """Query Windows IPv4 + IPv6 TCP listeners owned by any PID in `pids` via GetExtendedTcpTable."""
    if not pids or os.name != "nt":
        return []
    iphlpapi = ctypes.windll.iphlpapi
    TCP_TABLE_OWNER_PID_LISTENER = 3
    ERROR_INSUFFICIENT_BUFFER = 122
    found: list[tuple[int, int, str]] = []
    # (address_family, label, row_bytes, local_port_offset, owning_pid_offset)
    specs = (
        (2, "ipv4", 24, 8, 20),
        (23, "ipv6", 56, 20, 52),
    )
    for af, label, row_sz, port_off, pid_off in specs:
        size = wt.DWORD(0)
        rc = iphlpapi.GetExtendedTcpTable(
            None, ctypes.byref(size), False, af, TCP_TABLE_OWNER_PID_LISTENER, 0
        )
        if rc not in (0, ERROR_INSUFFICIENT_BUFFER) or size.value < 4:
            continue
        buf = ctypes.create_string_buffer(size.value)
        rc = iphlpapi.GetExtendedTcpTable(
            buf, ctypes.byref(size), False, af, TCP_TABLE_OWNER_PID_LISTENER, 0
        )
        if rc != 0:
            continue
        raw = buf.raw[: size.value]
        count = struct.unpack_from("<I", raw, 0)[0]
        for i in range(count):
            off = 4 + i * row_sz
            if off + row_sz > len(raw):
                break
            port_net = struct.unpack_from("<I", raw, off + port_off)[0]
            owner_pid = struct.unpack_from("<I", raw, off + pid_off)[0]
            if owner_pid in pids:
                found.append((owner_pid, socket.ntohs(port_net & 0xFFFF), label))
    return found


def make_temp_dir(prefix: str) -> pathlib.Path:
    p = pathlib.Path(tempfile.mkdtemp(prefix=prefix))
    TEMP_DIRS.append(p)
    return p


def start_engine_proc(
    engine_exe: pathlib.Path,
    data_dir: pathlib.Path,
    *,
    host: str = "127.0.0.1",
    port: int | None = None,
    extra_args: list[str] | None = None,
    env_extra: dict[str, str | None] | None = None,
) -> tuple[subprocess.Popen, str, int, str]:
    if port is None:
        port = find_free_port()
    env = os.environ.copy()
    env["KAMELEO_IGNORE_LEGACY"] = "1"
    env.pop("KAMELEO_API_TOKEN", None)
    env.pop("KAMELEO_DEBUG_TRANSPORT", None)
    env.pop("KAMELEO_ALLOW_REMOTE_SCRIPTS", None)
    if env_extra:
        for k, v in env_extra.items():
            if v is None:
                env.pop(k, None)
            else:
                env[k] = v
    cmd = [
        str(engine_exe),
        "--headless-server",
        "--host",
        host,
        "--port",
        str(port),
        "--data-dir",
        str(data_dir),
    ]
    if extra_args:
        cmd.extend(extra_args)
    proc = subprocess.Popen(
        cmd,
        cwd=str(engine_exe.parent),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        creationflags=NO_WINDOW,
    )
    SPAWNED_PROCS.append(proc)
    base = f"http://127.0.0.1:{port}"
    token_file = data_dir / ".api_token"
    deadline = time.monotonic() + 25.0
    token = ""
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
            raise RuntimeError(f"Engine exited early ({proc.returncode}): {out[-1500:]}")
        if token_file.exists():
            t = token_file.read_text(encoding="utf-8", errors="replace").strip()
            if t:
                token = t
                try:
                    code, _, _ = http_req(base, "GET", "/api/health", token=token, timeout=2.0)
                    if code == 200:
                        return proc, base, port, token
                except Exception:
                    pass
        time.sleep(0.1)
    raise RuntimeError(f"Engine failed to start on {host}:{port} within timeout")


def stop_engine_proc(proc: subprocess.Popen, base: str | None = None, token: str | None = None) -> None:
    if base and token and proc.poll() is None:
        try:
            http_req(base, "POST", "/api/profiles/stop-all", token=token, body={}, timeout=10.0)
        except Exception:
            pass
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=5)
            except Exception:
                pass
    if proc.stdout:
        try:
            proc.stdout.close()
        except Exception:
            pass


STEALTH_HTML = """<!doctype html>
<html>
<head><meta charset="utf-8"><title>Stage2 Stealth Probe</title>
<style>
  body { margin: 0; padding: 24px; font-family: sans-serif; height: 2200px; }
  #btn { display: inline-block; width: 180px; height: 48px; font-size: 16px; }
  #inp { display: block; margin-top: 20px; width: 320px; height: 36px; font-size: 15px; }
</style>
</head>
<body>
  <h1>Stage2 Stealth Fixture</h1>
  <button id="btn" type="button">Click Me</button>
  <input id="inp" type="text" autocomplete="off" />
  <script>
    window.__probe = {
      prepareStackTrace: false,
      mainWorldHook: false,
      utilityScript: false,
      clicked: false,
      wheelTotal: 0,
      eventCount: 0,
      untrustedCount: 0,
      allTrusted: true,
    };
    function syncProbe() {
      document.documentElement.dataset.probe = JSON.stringify(window.__probe);
    }
    syncProbe();
    let inSelfCheck = false;
    const origPst = Error.prepareStackTrace;
    Error.prepareStackTrace = function(err, stack) {
      if (!inSelfCheck) {
        window.__probe.prepareStackTrace = true;
      }
      for (const f of stack || []) {
        const fn = String((f && f.getFileName && f.getFileName()) || "");
        if (fn.includes("UtilityScript") || fn.includes("__playwright")) {
          window.__probe.utilityScript = true;
        }
      }
      syncProbe();
      return origPst ? origPst(err, stack) : String(err);
    };
    const origDebug = console.debug;
    const trapObj = new Error("cdp-runtime-trap");
    Object.defineProperty(trapObj, "stack", {
      get() {
        window.__probe.prepareStackTrace = true;
        syncProbe();
        return "trap";
      }
    });
    console.debug(trapObj);
    console.debug = origDebug;

    const origEval = window.eval;
    window.eval = function(code) {
      window.__probe.mainWorldHook = true;
      syncProbe();
      return origEval.call(this, code);
    };

    function rec(ev) {
      window.__probe.eventCount++;
      if (!ev.isTrusted) {
        window.__probe.untrustedCount++;
        window.__probe.allTrusted = false;
      }
      inSelfCheck = true;
      try {
        const st = String(new Error().stack || "");
        if (st.includes("UtilityScript")) window.__probe.utilityScript = true;
      } finally {
        inSelfCheck = false;
      }
      syncProbe();
    }
    const btn = document.getElementById("btn");
    const inp = document.getElementById("inp");
    for (const t of ["mousemove", "mousedown", "mouseup", "click"]) {
      btn.addEventListener(t, rec);
    }
    btn.addEventListener("click", () => { window.__probe.clicked = true; syncProbe(); });
    window.addEventListener("wheel", (ev) => {
      window.__probe.wheelTotal += ev.deltaY;
      rec(ev);
    }, { passive: true });
    for (const t of ["keydown", "keyup", "input"]) {
      inp.addEventListener(t, rec);
    }
  </script>
</body>
</html>
"""


class FixtureServer:
    def __init__(self) -> None:
        html_bytes = STEALTH_HTML.encode("utf-8")

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/ping"):
                    body = b"<!doctype html><html><head><title>JF-Ping</title></head><body>ok-stage2</body></html>"
                else:
                    body = html_bytes
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt, *args):
                return

        self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.srv.server_address[1])
        self.url = f"http://127.0.0.1:{self.port}/"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        try:
            self.srv.shutdown()
            self.srv.server_close()
        except Exception:
            pass


def raw_ws_rpc(ws: ks.RawWebSocket, req_id: int, method: str, params: dict | None = None, session_id: str | None = None, timeout: float = 10.0) -> dict:
    msg: dict = {"id": req_id, "method": method, "params": params or {}}
    if session_id is not None:
        msg["sessionId"] = session_id
    ws.send_json(msg)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        raw = ws.recv_json(timeout=max(0.1, deadline - time.monotonic()))
        if isinstance(raw, dict) and raw.get("id") == req_id:
            return raw
    raise TimeoutError(f"Timed out waiting for id={req_id} method={method}")


def poll_script_run(base: str, token: str, run_id: str, timeout: float = 30.0) -> tuple[dict, list[dict]]:
    since = 0
    logs: list[dict] = []
    deadline = time.monotonic() + timeout
    last_run: dict = {}
    while time.monotonic() < deadline:
        code, hdrs, data = http_json(
            base, "GET", f"/api/scripts/runs/{run_id}?since={since}", token=token
        )
        assert code == 200 and isinstance(data, dict), f"poll failed: {code} {data}"
        assert "no-store" in hdrs.get("cache-control", "").lower(), f"missing no-store: {hdrs}"
        batch = data.get("logs") or []
        if batch:
            seqs = [int(e["seq"]) for e in batch]
            assert all(s > since for s in seqs), f"non-monotonic seqs {seqs} for since={since}"
            logs.extend(batch)
            since = int(data.get("nextSeq") or seqs[-1])
        last_run = data.get("run") or {}
        if last_run.get("state") in ("completed", "failed", "cancelled"):
            # One final drain for any tail lines
            c2, _, d2 = http_json(
                base, "GET", f"/api/scripts/runs/{run_id}?since={since}", token=token
            )
            if c2 == 200 and isinstance(d2, dict) and d2.get("logs"):
                logs.extend(d2["logs"])
                last_run = d2.get("run") or last_run
            return last_run, logs
        time.sleep(0.12)
    raise TimeoutError(f"Script run {run_id} did not reach terminal state: {last_run}")


def main() -> int:
    engine_exe = find_engine()
    if not engine_exe.exists():
        print(f"ERROR: kameleo-engine.exe not found at {engine_exe}")
        return 2
    print(f"Using engine: {engine_exe}")

    fixture = FixtureServer()
    data_main = make_temp_dir("km_v240_main_")
    # Pre-seed a stale .script_tmp/<uuid> folder to verify startup sweep
    stale_run_dir = data_main / ".script_tmp" / str(uuid.uuid4())
    stale_run_dir.mkdir(parents=True, exist_ok=True)
    (stale_run_dir / "script.py").write_text("print('stale')\n", encoding="utf-8")

    proc_main = None
    base_main = ""
    tok_main = ""

    try:
        from playwright.sync_api import sync_playwright

        # =====================================================================
        # 0. Engine startup, /api/health flags & stale .script_tmp sweep
        # =====================================================================
        print("\n[0] Startup & /api/health")
        proc_main, base_main, port_main, tok_main = start_engine_proc(engine_exe, data_main)
        c, _, health = http_json(base_main, "GET", "/api/health", token=tok_main)
        check(
            "health-v240-flags",
            c == 200
            and isinstance(health, dict)
            and health.get("version") == "2.4.1"
            and health.get("debugPipe") is (os.name == "nt")
            and health.get("defaultDebugTransport") == ("pipe" if os.name == "nt" else "port")
            and health.get("pwBridge") is True
            and health.get("scriptRunner") is True
            and health.get("scriptRunnerEnabled") is True,
            f"health={health}",
        )
        check("startup-sweep-script-tmp", not stale_run_dir.exists(), f"exists={stale_run_dir.exists()}")

        has_chroma = isinstance(health, dict) and int(health.get("chromaKernelCount") or 0) > 0
        has_jf = isinstance(health, dict) and int(health.get("junglefoxKernelCount") or 0) > 0
        check("kernels-available", has_chroma and has_jf, f"chroma={has_chroma}, junglefox={has_jf}")

        # =====================================================================
        # 1. Chroma 158 default "pipe" mode, synthesis, isolation & port fallback
        # =====================================================================
        print("\n[1] Pillar 1 — Chroma 158 Portless Debug Pipe")
        # Invalid debugTransport rejected with 400 on create & update
        c_bad, _, _ = http_json(
            base_main,
            "POST",
            "/api/profiles",
            token=tok_main,
            body={"name": "BadTransport", "browserSettings": {"debugTransport": "tcp"}},
        )
        check("chroma-invalid-transport-create-400", c_bad == 400, f"status={c_bad}")

        c_cp, _, prof_c = http_json(
            base_main,
            "POST",
            "/api/profiles",
            token=tok_main,
            body={"name": "V240-Chroma-Pipe", "browserSettings": {"headless": True}},
        )
        assert c_cp == 201 and isinstance(prof_c, dict), f"create failed: {c_cp} {prof_c}"
        cid = prof_c["id"]

        c_bad_put, _, _ = http_json(
            base_main,
            "PUT",
            f"/api/profiles/{cid}",
            token=tok_main,
            body={"browserSettings": {"debugTransport": "bogus"}},
        )
        check("chroma-invalid-transport-update-400", c_bad_put == 400, f"status={c_bad_put}")

        c_st, _, rt_c = http_json(base_main, "POST", f"/api/profiles/{cid}/start", token=tok_main, body={})
        assert c_st == 200 and isinstance(rt_c, dict), f"start chroma failed: {c_st} {rt_c}"
        _, _, got_c = http_json(base_main, "GET", f"/api/profiles/{cid}", token=tok_main)
        st_c = got_c["status"] if isinstance(got_c, dict) else {}
        check(
            "chroma-pipe-status-omits-raw-cdp",
            rt_c.get("debugTransport") == "pipe"
            and st_c.get("debugTransport") == "pipe"
            and all(k not in rt_c for k in ("cdpPort", "cdpHttpUrl", "cdpWsUrl"))
            and all(k not in st_c for k in ("cdpPort", "cdpHttpUrl", "cdpWsUrl")),
            f"rt={rt_c}, st={st_c}",
        )

        # Verify 0 listening TCP ports across entire Chrome process tree + absent DevToolsActivePort
        chrome_tree = query_process_tree_for_marker("chrome.exe", cid)
        chrome_pids = {pid for pid, _ in chrome_tree}
        chrome_listeners = get_listening_tcp_ports(chrome_pids)
        dap_path = data_main / "profiles" / cid / "browser" / "DevToolsActivePort"
        check(
            "chroma-zero-listening-tcp-ports",
            len(chrome_pids) >= 1 and len(chrome_listeners) == 0 and not dap_path.exists(),
            f"pids={sorted(chrome_pids)}, listeners={chrome_listeners}, dap={dap_path.exists()}",
        )
        check(
            "chroma-cmdline-uses-pipe",
            any("--remote-debugging-pipe" in cmd for _, cmd in chrome_tree)
            and not any("--remote-debugging-port" in cmd for _, cmd in chrome_tree),
            f"count={len(chrome_tree)}",
        )

        # Synthesized /cdp/{id}/json/version & /json/list (with ?token= preservation & Cache-Control: no-store)
        q_tok = urllib.parse.quote(tok_main, safe="")
        cv, hv, ver = http_json(base_main, "GET", f"/cdp/{cid}/json/version?token={q_tok}")
        expected_ws = f"ws://127.0.0.1:{port_main}/cdp/{cid}?token={q_tok}"
        check(
            "chroma-json-version-synthesis",
            cv == 200
            and "no-store" in hv.get("cache-control", "").lower()
            and isinstance(ver, dict)
            and "Chrome/" in str(ver.get("Browser", ""))
            and ver.get("Protocol-Version") == "1.3"
            and ver.get("automationProtocol") == "cdp"
            and ver.get("debugTransport") == "pipe"
            and ver.get("webSocketDebuggerUrl") == expected_ws,
            f"cv={cv} cc={hv.get('cache-control')} ver={ver}",
        )

        cl, hl, tlist = http_json(base_main, "GET", f"/cdp/{cid}/json/list?token={q_tok}")
        page_entry = next((t for t in (tlist if isinstance(tlist, list) else []) if t.get("type") == "page"), None)
        check(
            "chroma-json-list-synthesis",
            cl == 200
            and "no-store" in hl.get("cache-control", "").lower()
            and page_entry is not None
            and page_entry.get("webSocketDebuggerUrl", "").startswith(
                f"ws://127.0.0.1:{port_main}/cdp/{cid}/devtools/page/"
            )
            and page_entry.get("webSocketDebuggerUrl", "").endswith(f"?token={q_tok}"),
            f"cl={cl} cc={hl.get('cache-control')} page={page_entry}",
        )

        # Direct target-level WS RPC via /cdp/{id}/devtools/page/{targetId}
        tgt_ws_url = page_entry["webSocketDebuggerUrl"].split("?", 1)[0]
        with ks.RawWebSocket(tgt_ws_url, headers={"X-Kameleo-Token": tok_main}) as tws:
            r_eval = raw_ws_rpc(tws, 7, "Runtime.evaluate", {"expression": "21*2", "returnByValue": True})
        check(
            "chroma-target-ws-rpc",
            r_eval.get("result", {}).get("result", {}).get("value") == 42,
            f"resp={r_eval}",
        )

        # Playwright connect_over_cdp over portless pipe
        with sync_playwright() as p:
            br = p.chromium.connect_over_cdp(f"{base_main}/cdp/{cid}", headers={"X-Kameleo-Token": tok_main})
            pg = br.contexts[0].pages[0]
            pg.goto(fixture.url, wait_until="domcontentloaded")
            pw_title = pg.title()
            br.close()
        check("chroma-playwright-connect-over-cdp", pw_title == "Stage2 Stealth Probe", f"title={pw_title!r}")

        # Concurrent 2-client session isolation over single pipe (-32001 on cross-client hijack)
        ws_url = f"ws://127.0.0.1:{port_main}/cdp/{cid}"
        ws_a = ks.RawWebSocket(ws_url, headers={"X-Kameleo-Token": tok_main})
        ws_b = ks.RawWebSocket(ws_url, headers={"X-Kameleo-Token": tok_main})
        try:
            tgts_a = raw_ws_rpc(ws_a, 1, "Target.getTargets")
            page_tid = next(
                t["targetId"] for t in tgts_a["result"]["targetInfos"] if t.get("type") == "page"
            )
            att_a = raw_ws_rpc(ws_a, 2, "Target.attachToTarget", {"targetId": page_tid, "flatten": True})
            att_b = raw_ws_rpc(ws_b, 2, "Target.attachToTarget", {"targetId": page_tid, "flatten": True})
            sid_a = att_a["result"]["sessionId"]
            sid_b = att_b["result"]["sessionId"]
            # Client B tries to execute inside Client A's session -> must be rejected with -32001!
            hijack = raw_ws_rpc(
                ws_b, 3, "Runtime.evaluate", {"expression": "1+1"}, session_id=sid_a
            )
            hijack_code = (hijack.get("error") or {}).get("code")
            # Negative integer id preservation check (like Playwright kBrowserCloseMessageId3)
            neg_res = raw_ws_rpc(ws_a, -42, "Browser.getVersion")
            # Disconnect client B -> client A's session stays intact
            ws_b.close()
            time.sleep(0.15)
            after_b = raw_ws_rpc(
                ws_a, 4, "Runtime.evaluate", {"expression": "3*14", "returnByValue": True}, session_id=sid_a
            )
            check(
                "chroma-concurrent-2client-isolation",
                bool(sid_a)
                and bool(sid_b)
                and sid_a != sid_b
                and hijack_code == -32001
                and neg_res.get("id") == -42
                and "Chrome/" in str((neg_res.get("result") or {}).get("product", ""))
                and after_b.get("result", {}).get("result", {}).get("value") == 42,
                f"sid_a={sid_a}, sid_b={sid_b}, hijack={hijack}, neg={neg_res}, after_b={after_b}",
            )
        finally:
            try:
                ws_a.close()
            except Exception:
                pass
            try:
                ws_b.close()
            except Exception:
                pass

        # =====================================================================
        # 4. kameleo_stealth.py Live Audit against Piped Chroma via /cdp/{id}
        # =====================================================================
        print("\n[4] Pillar 4 — kameleo_stealth.py Live Audit (Piped Chroma)")
        client = ks.KameleoClient(base_main, tok_main)
        sent_methods: list[str] = []
        with client.connect_cdp(cid) as sess:
            orig_send = sess.send

            def traced_send(method: str, params=None, **kw):
                sent_methods.append(method)
                return orig_send(method, params, **kw)

            sess.send = traced_send  # type: ignore[method-assign]
            sess.navigate(fixture.url, wait_load=True)
            iso_sum = sess.eval_isolated("19 + 23")
            fn_res = sess.call_fn_isolated("function(a, b) { return a + ':' + b; }", "v", 240)
            sess.human_move(80, 60, duration=0.08)
            sess.human_click(selector="#btn", move_duration=0.08, hover_pause=(0.01, 0.02), hold_duration=(0.01, 0.02))
            sess.human_scroll(180, steps=6, min_delay=0.005, max_delay=0.01)
            sess.human_type("Hi 240 你好", selector="#inp", min_delay=0.01, max_delay=0.02)
            png = sess.screenshot(fmt="png")
            probe_res = sess.eval_isolated(
                "({ probe: JSON.parse(document.documentElement.dataset.probe || '{}'), "
                "isoWindowIsolated: (typeof window.__probe === 'undefined'), "
                "inputValue: document.getElementById('inp').value })"
            )
            # Also confirm calling Runtime.enable directly is blocked by StealthCdpSession
            blocked_rt = False
            try:
                orig_send("Runtime.enable")
            except ks.KameleoError:
                blocked_rt = True

        pr = probe_res["probe"] if isinstance(probe_res, dict) else {}
        check(
            "stealth-sdk-zero-runtime-enable",
            "Runtime.enable" not in sent_methods and blocked_rt and iso_sum == 42 and fn_res == "v:240",
            f"rt_in_sent={'Runtime.enable' in sent_methods}, blocked={blocked_rt}, iso={iso_sum}, fn={fn_res}",
        )
        check(
            "stealth-sdk-no-leak-and-trusted",
            probe_res.get("isoWindowIsolated") is True
            and pr.get("prepareStackTrace") is False
            and pr.get("mainWorldHook") is False
            and pr.get("utilityScript") is False
            and pr.get("allTrusted") is True
            and pr.get("clicked") is True
            and abs(float(pr.get("wheelTotal") or 0.0) - 180.0) <= 0.5
            and pr.get("eventCount", 0) >= 6
            and probe_res.get("inputValue") == "Hi 240 你好"
            and isinstance(png, (bytes, bytearray))
            and png[:8] == b"\x89PNG\r\n\x1a\n",
            f"probe={probe_res}, png_len={len(png) if png else 0}",
        )

        # =====================================================================
        # 5. Quick Headless UI Smoke on #pv-cdp (while piped Chroma is running)
        # =====================================================================
        print("\n[5] Pillar 4b — Headless UI Smoke (#pv-cdp)")
        ui_errors: list[str] = []
        with sync_playwright() as p:
            ubr = p.chromium.launch(headless=True)
            upg = ubr.new_page(viewport={"width": 1366, "height": 860})
            upg.on("pageerror", lambda e: ui_errors.append(f"pageerror: {e}"))
            upg.on("console", lambda m: ui_errors.append(f"console.error: {m.text}") if m.type == "error" else None)
            upg.goto(f"{base_main}/", wait_until="networkidle")
            upg.locator('[data-view="cdp"], [data-nav="cdp"], #nav-cdp').first.click()
            upg.wait_for_selector("#cdp-snippet", timeout=5000)
            upg.wait_for_timeout(400)
            live_text = upg.locator("#cdp-live-list").inner_text()
            default_snip = upg.locator("#cdp-snippet").inner_text()
            tab_count = upg.locator("#cdp-snippet-tabs button").count()
            # Click through all 6 snippet tabs
            tab_snips: list[str] = []
            for ti in range(tab_count):
                upg.locator("#cdp-snippet-tabs button").nth(ti).click()
                upg.wait_for_timeout(50)
                tab_snips.append(upg.locator("#cdp-snippet").inner_text())
            # Click scripts sub-tab
            upg.locator('#pv-cdp [data-cdp-tab="scripts"], #pv-cdp button:has-text("脚本运行器")').first.click()
            upg.wait_for_selector("#sr-template-select", timeout=5000)
            upg.wait_for_timeout(400)
            tpl_opts = upg.locator("#sr-template-select option").count()
            ubr.close()
        check(
            "ui-cdp-gateway-and-scripts-smoke",
            len(ui_errors) == 0
            and "PIPE" in live_text
            and "BASE =" in default_snip
            and "X-Kameleo-Token" in default_snip
            and "connect_over_cdp" in default_snip
            and "sdk.client" not in default_snip
            and tab_count == 6
            and any("--pw-bridge" in s for s in tab_snips)
            and tpl_opts >= 5,
            f"errors={ui_errors}, tab_count={tab_count}, tpl_opts={tpl_opts}, live={live_text[:120]!r}",
        )

        # =====================================================================
        # 3. Built-in Local Script Runner (/api/scripts/*)
        # =====================================================================
        print("\n[3] Pillar 3 — Built-in Local Script Runner")
        # Fail-closed 401 without token even on non-strict loopback engine
        unauth_codes = {
            ep: http_req(base_main, "GET", ep)[0]
            for ep in ("/api/scripts", "/api/scripts/runtimes", "/api/scripts/templates", "/api/scripts/runs")
        }
        check(
            "scripts-tokenless-401-all",
            all(v == 401 for v in unauth_codes.values()),
            f"codes={unauth_codes}",
        )

        # Cache-Control: no-store across 200, 404, 405
        c_rt, h_rt, runtimes = http_json(base_main, "GET", "/api/scripts/runtimes", token=tok_main)
        c_404, h_404, _ = http_json(base_main, "GET", f"/api/scripts/{uuid.uuid4()}", token=tok_main)
        c_405, h_405, _ = http_json(base_main, "DELETE", "/api/scripts/templates", token=tok_main)
        check(
            "scripts-cache-control-no-store",
            c_rt == 200
            and c_404 == 404
            and c_405 in (400, 404, 405)
            and all("no-store" in h.get("cache-control", "").lower() for h in (h_rt, h_404, h_405)),
            f"codes={(c_rt, c_404, c_405)}, cc={(h_rt.get('cache-control'), h_404.get('cache-control'), h_405.get('cache-control'))}",
        )
        py_ok = isinstance(runtimes, dict) and bool((runtimes.get("python") or {}).get("available"))
        node_ok = isinstance(runtimes, dict) and bool((runtimes.get("node") or {}).get("available"))
        check(
            "scripts-runtimes-detected",
            py_ok and bool(runtimes.get("sdkAvailable")) and bool(runtimes.get("enabled")),
            f"runtimes={runtimes}",
        )

        c_tpl, _, tpl_body = http_json(base_main, "GET", "/api/scripts/templates", token=tok_main)
        tpls = tpl_body.get("templates", []) if isinstance(tpl_body, dict) else []
        check(
            "scripts-5-templates",
            c_tpl == 200
            and len(tpls) == 5
            and {t["id"] for t in tpls}
            == {
                "batch-title",
                "stealth-isolated-world",
                "human-bezier-input",
                "patchright-connect",
                "junglefox-pw-bridge",
            },
            f"c={c_tpl} ids={[t.get('id') for t in tpls]}",
        )

        # Validation: empty name, invalid language, > 512 KiB code
        c_v1, _, _ = http_json(
            base_main, "POST", "/api/scripts", token=tok_main, body={"name": "  ", "language": "python", "code": "pass"}
        )
        c_v2, _, _ = http_json(
            base_main, "POST", "/api/scripts", token=tok_main, body={"name": "BadLang", "language": "ruby", "code": "puts 1"}
        )
        c_v3, _, _ = http_json(
            base_main,
            "POST",
            "/api/scripts",
            token=tok_main,
            body={"name": "TooBig", "language": "python", "code": "x" * (524_288 + 1)},
        )
        check("scripts-validation-400", c_v1 == 400 and c_v2 == 400 and c_v3 == 400, f"{(c_v1, c_v2, c_v3)}")

        # CRUD + live Python run importing kameleo_stealth + chunk-split & URL-encoded token redaction
        py_code = r"""
import os, sys, time, urllib.parse
import kameleo_stealth as ks

tok = os.environ["KAMELEO_API_TOKEN"]
half = len(tok) // 2
sys.stdout.write("SPLIT_START=" + tok[:half])
sys.stdout.flush()
time.sleep(0.08)
sys.stdout.write(tok[half:] + "=SPLIT_END\n")
sys.stdout.flush()

enc = urllib.parse.quote(tok, safe="")
print("ENC=" + enc, flush=True)
print("TRANSPORT=" + os.environ.get("KAMELEO_DEBUG_TRANSPORT", ""), flush=True)
print("PROTO=" + os.environ.get("KAMELEO_PROTOCOL", ""), flush=True)

with ks.StealthCdpSession.from_env() as s:
    val = s.eval_isolated("6 * 7")
    print(f"STEALTH_EVAL={val}", flush=True)
"""
        c_cr, _, sc = http_json(
            base_main,
            "POST",
            "/api/scripts",
            token=tok_main,
            body={"name": "PyStealthRedact", "language": "python", "description": "stage2 test", "code": py_code, "timeoutSecs": 30, "concurrency": 1},
        )
        assert c_cr == 201 and isinstance(sc, dict), f"create script failed: {c_cr} {sc}"
        sid = sc["id"]
        c_up, _, sc_up = http_json(
            base_main, "PUT", f"/api/scripts/{sid}", token=tok_main, body={"description": "updated"}
        )
        c_ls, _, sc_ls = http_json(base_main, "GET", "/api/scripts", token=tok_main)
        check(
            "scripts-crud-create-update-list",
            c_up == 200
            and isinstance(sc_up, dict)
            and sc_up.get("description") == "updated"
            and c_ls == 200
            and any(x.get("id") == sid for x in sc_ls.get("scripts", [])),
            f"up={c_up}, ls={c_ls}",
        )

        c_run, h_run, run_init = http_json(
            base_main, "POST", f"/api/scripts/{sid}/run", token=tok_main, body={"profileIds": [cid]}
        )
        assert c_run in (200, 201, 202) and isinstance(run_init, dict), f"run failed: {c_run} {run_init}"
        run_id = run_init["id"]
        run_done, run_logs = poll_script_run(base_main, tok_main, run_id, timeout=30.0)
        joined = "\n".join(str(e.get("text", "")) for e in run_logs)
        enc_tok = urllib.parse.quote(tok_main, safe="")
        stage_dir_py = data_main / ".script_tmp" / run_id
        check(
            "scripts-python-live-run-and-redaction",
            run_done.get("state") == "completed"
            and tok_main not in joined
            and enc_tok not in joined
            and "SPLIT_START=[REDACTED_TOKEN]=SPLIT_END" in joined
            and "ENC=[REDACTED_TOKEN]" in joined
            and "TRANSPORT=pipe" in joined
            and "PROTO=cdp" in joined
            and "STEALTH_EVAL=42" in joined
            and not stage_dir_py.exists(),
            f"state={run_done.get('state')}, stage_exists={stage_dir_py.exists()}, logs={joined!r}",
        )
        c_del, _, _ = http_json(base_main, "DELETE", f"/api/scripts/{sid}", token=tok_main)
        c_gone, _, _ = http_json(base_main, "GET", f"/api/scripts/{sid}", token=tok_main)
        check("scripts-crud-delete", c_del == 200 and c_gone == 404, f"del={c_del}, gone={c_gone}")

        # Live Node script run (if Node installed)
        if node_ok:
            js_code = (
                "const tok = process.env.KAMELEO_API_TOKEN;\n"
                "const h = Math.floor(tok.length / 2);\n"
                "process.stdout.write('JS=' + tok.slice(0, h));\n"
                "setTimeout(() => {\n"
                "  process.stdout.write(tok.slice(h) + '\\n');\n"
                "  console.log('JS_TRANS=' + process.env.KAMELEO_DEBUG_TRANSPORT);\n"
                "}, 60);\n"
            )
            c_nc, _, nsc = http_json(
                base_main, "POST", "/api/scripts", token=tok_main,
                body={"name": "NodeRedact", "language": "node", "code": js_code, "timeoutSecs": 20},
            )
            nsid = nsc["id"]
            _, _, nrun = http_json(base_main, "POST", f"/api/scripts/{nsid}/run", token=tok_main, body={"profileIds": [cid]})
            ndone, nlogs = poll_script_run(base_main, tok_main, nrun["id"], timeout=20.0)
            njoined = "\n".join(str(e.get("text", "")) for e in nlogs)
            check(
                "scripts-node-live-run-and-redaction",
                c_nc == 201
                and ndone.get("state") == "completed"
                and tok_main not in njoined
                and "JS=[REDACTED_TOKEN]" in njoined
                and "JS_TRANS=pipe" in njoined
                and not (data_main / ".script_tmp" / nrun["id"]).exists(),
                f"state={ndone.get('state')}, logs={njoined!r}",
            )
            http_json(base_main, "DELETE", f"/api/scripts/{nsid}", token=tok_main)

            # Verify UI SCRIPT_STARTER_CODE.node runs cleanly as CommonJS (Node 18/20 compat:
            # --no-experimental-detect-module forbids bare top-level await in script.js).
            node_starter_extract = (
                "const fs = require('fs');\n"
                "const src = fs.readFileSync(process.argv[1], 'utf8');\n"
                "const m = src.match(/const SCRIPT_STARTER_CODE = Object\\.freeze\\(\\{[\\s\\S]*?node:\\s*(`(?:\\\\.|[^`\\\\])*`)/);\n"
                "if (!m) process.exit(2);\n"
                "process.stdout.write(eval(m[1]));\n"
            )
            ext_r = subprocess.run(
                ["node", "-e", node_starter_extract, str(ROOT / "ui" / "app.js")],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=NO_WINDOW,
            )
            starter_dir = make_temp_dir("km_v240_nodestarter_")
            starter_js = starter_dir / "script.js"
            starter_js.write_text(ext_r.stdout, encoding="utf-8", newline="\n")
            starter_env = os.environ.copy()
            starter_env.update(
                {
                    "KAMELEO_BASE_URL": base_main,
                    "KAMELEO_API_TOKEN": tok_main,
                    "KAMELEO_PROFILE_ID": cid,
                    "KAMELEO_CDP_WS_URL": f"ws://127.0.0.1:{port_main}/cdp/{cid}",
                    "KAMELEO_PROTOCOL": "cdp",
                }
            )
            chk_r = subprocess.run(
                ["node", "--no-experimental-detect-module", "--check", str(starter_js)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=NO_WINDOW,
            )
            run_r = subprocess.run(
                ["node", "--no-experimental-detect-module", str(starter_js)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                env=starter_env,
                timeout=15,
                creationflags=NO_WINDOW,
            )
            check(
                "scripts-node-starter-cjs-compat",
                ext_r.returncode == 0
                and "(async () => {" in ext_r.stdout
                and chk_r.returncode == 0
                and run_r.returncode == 0
                and "Version:" in run_r.stdout
                and "webSocketDebuggerUrl" in run_r.stdout,
                f"ext={ext_r.returncode}, chk={chk_r.returncode} {chk_r.stderr[:120]!r}, run={run_r.returncode} {run_r.stdout[:120]!r} {run_r.stderr[:120]!r}",
            )
        else:
            print("  [INFO] Node runtime not present on host; skipping live Node check")

        # Timeout killing grandchild process tree
        grandchild_code = (
            "import subprocess, sys, time\n"
            "flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0x08000000)\n"
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], creationflags=flags)\n"
            "print(f'GCPID={p.pid}', flush=True)\n"
            "time.sleep(60)\n"
        )
        _, _, tsc = http_json(
            base_main, "POST", "/api/scripts", token=tok_main,
            body={"name": "TimeoutGC", "language": "python", "code": grandchild_code, "timeoutSecs": 1},
        )
        _, _, trun = http_json(base_main, "POST", f"/api/scripts/{tsc['id']}/run", token=tok_main, body={"profileIds": [cid], "timeoutSecs": 1})
        tdone, tlogs = poll_script_run(base_main, tok_main, trun["id"], timeout=15.0)
        tjoined = "\n".join(str(e.get("text", "")) for e in tlogs)
        m_t = re.search(r"GCPID=(\d+)", tjoined)
        gc_t_pid = int(m_t.group(1)) if m_t else 0
        gc_t_dead = wait_pid_dead(gc_t_pid, timeout=5.0) if gc_t_pid else False
        t_counts = tdone.get("counts") or {}
        check(
            "scripts-timeout-kills-grandchild",
            gc_t_pid > 0
            and gc_t_dead
            and int(t_counts.get("timedOut") or 0) == 1
            and not (data_main / ".script_tmp" / trun["id"]).exists(),
            f"pid={gc_t_pid}, dead={gc_t_dead}, state={tdone.get('state')}, counts={t_counts}",
        )

        # Cancel (POST /stop) killing grandchild process tree
        _, _, crun = http_json(base_main, "POST", f"/api/scripts/{tsc['id']}/run", token=tok_main, body={"profileIds": [cid], "timeoutSecs": 60})
        gc_c_pid = 0
        dl_c = time.monotonic() + 10.0
        while time.monotonic() < dl_c:
            _, _, cd = http_json(base_main, "GET", f"/api/scripts/runs/{crun['id']}?since=0", token=tok_main)
            cj = "\n".join(str(e.get("text", "")) for e in (cd.get("logs") or []))
            m_c = re.search(r"GCPID=(\d+)", cj)
            if m_c:
                gc_c_pid = int(m_c.group(1))
                break
            time.sleep(0.08)
        c_stop, _, _ = http_json(base_main, "POST", f"/api/scripts/runs/{crun['id']}/stop", token=tok_main, body={})
        cdone, _ = poll_script_run(base_main, tok_main, crun["id"], timeout=10.0)
        gc_c_dead = wait_pid_dead(gc_c_pid, timeout=5.0) if gc_c_pid else False
        check(
            "scripts-cancel-kills-grandchild",
            c_stop == 200
            and gc_c_pid > 0
            and gc_c_dead
            and cdone.get("state") == "cancelled"
            and not (data_main / ".script_tmp" / crun["id"]).exists(),
            f"stop={c_stop}, pid={gc_c_pid}, dead={gc_c_dead}, state={cdone.get('state')}",
        )
        http_json(base_main, "DELETE", f"/api/scripts/{tsc['id']}", token=tok_main)

        # Explicit port fallback + untrusted .kprofile.zip stripping debugTransport
        http_json(base_main, "POST", f"/api/profiles/{cid}/stop", token=tok_main, body={})
        http_json(base_main, "DELETE", f"/api/profiles/{cid}", token=tok_main)

        _, _, prof_p = http_json(
            base_main, "POST", "/api/profiles", token=tok_main,
            body={"name": "V240-Chroma-Port", "browserSettings": {"headless": True, "debugTransport": "port"}},
        )
        pid_p = prof_p["id"]
        _, _, rt_p = http_json(base_main, "POST", f"/api/profiles/{pid_p}/start", token=tok_main, body={})
        try:
            p_tree = query_process_tree_for_marker("chrome.exe", pid_p)
            p_listeners = get_listening_tcp_ports({pid for pid, _ in p_tree})
            _, _, get_p = http_json(base_main, "GET", f"/api/profiles/{pid_p}", token=tok_main)
            st_p = (get_p.get("status") or {}) if isinstance(get_p, dict) else {}
            check(
                "chroma-explicit-port-fallback",
                rt_p.get("debugTransport") == "port"
                and isinstance(rt_p.get("cdpPort"), int)
                and rt_p["cdpPort"] > 0
                and str(rt_p["cdpPort"]) in str(rt_p.get("cdpWsUrl", ""))
                and st_p.get("cdpPort") == rt_p["cdpPort"]
                and "cdpHttpUrl" not in st_p
                and "cdpWsUrl" not in st_p
                and any(port == rt_p["cdpPort"] for _, port, _ in p_listeners),
                f"rt_p={rt_p}, st_p={st_p}, listeners={p_listeners}",
            )
        finally:
            http_json(base_main, "POST", f"/api/profiles/{pid_p}/stop", token=tok_main, body={})
            http_json(base_main, "DELETE", f"/api/profiles/{pid_p}", token=tok_main)

        # Untrusted .kprofile.zip import strips debugTransport="port"
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "profile.json",
                json.dumps({
                    "name": "UntrustedDowngrade",
                    "browserSettings": {"headless": True, "debugTransport": "port"},
                }),
            )
        ci, _, imp = http_json(base_main, "POST", "/api/profiles/import", token=tok_main, body=zbuf.getvalue())
        imp_id = imp["id"] if isinstance(imp, dict) else ""
        try:
            _, _, imp_doc = http_json(base_main, "GET", f"/api/profiles/{imp_id}", token=tok_main)
            bs = (imp_doc.get("browserSettings") or {}) if isinstance(imp_doc, dict) else {}
            check(
                "untrusted-zip-strips-debug-transport",
                ci == 201 and "debugTransport" not in bs,
                f"ci={ci}, browserSettings={bs}",
            )
        finally:
            if imp_id:
                http_json(base_main, "DELETE", f"/api/profiles/{imp_id}", token=tok_main)

        # =====================================================================
        # 2. Junglefox 158 default "pipe" + --pw-bridge + strict token auth
        # =====================================================================
        print("\n[2] Pillar 2 — Junglefox 158 Pipe + --pw-bridge + /playwright/{id} Guard")
        stop_engine_proc(proc_main, base_main, tok_main)
        proc_main = None

        strict_token = f"kmtok_v240_{uuid.uuid4().hex}+special/val~*!()[];="
        data_jf = make_temp_dir("km_v240_jf_")
        proc_jf, base_jf, port_jf, _ = start_engine_proc(
            engine_exe, data_jf, env_extra={"KAMELEO_API_TOKEN": strict_token}
        )
        try:
            _, _, prof_j = http_json(
                base_jf, "POST", "/api/profiles", token=strict_token,
                body={
                    "name": "V240-Junglefox-Pipe",
                    "browserProduct": "firefox",
                    "browserSettings": {"headless": True},
                },
            )
            jid = prof_j["id"]
            c_js, _, rt_j = http_json(base_jf, "POST", f"/api/profiles/{jid}/start", token=strict_token, body={})
            assert c_js == 200 and isinstance(rt_j, dict), f"start jf failed: {c_js} {rt_j}"
            try:
                check(
                    "jf-pipe-status-omits-raw-cdp",
                    rt_j.get("automationProtocol") == "juggler"
                    and rt_j.get("debugTransport") == "pipe"
                    and all(k not in rt_j for k in ("cdpPort", "cdpHttpUrl", "cdpWsUrl")),
                    f"rt_j={rt_j}",
                )
                ff_tree = query_process_tree_for_marker("firefox.exe", jid)
                ff_pids = {pid for pid, _ in ff_tree}
                ff_listeners = get_listening_tcp_ports(ff_pids)
                check(
                    "jf-zero-listening-tcp-ports",
                    len(ff_pids) >= 1 and len(ff_listeners) == 0,
                    f"pids={sorted(ff_pids)}, listeners={ff_listeners}",
                )
                # /cdp/{id}/json/version & /json/list report debugTransport="pipe" & Cache-Control: no-store
                cjv, hjv, jver = http_json(base_jf, "GET", f"/cdp/{jid}/json/version", token=strict_token)
                cjl, hjl, jlst = http_json(base_jf, "GET", f"/cdp/{jid}/json/list", token=strict_token)
                cjt, _, _ = http_json(base_jf, "GET", f"/cdp/{jid}/devtools/page/abc", token=strict_token)
                check(
                    "jf-json-version-list-and-target-400",
                    cjv == 200
                    and "no-store" in hjv.get("cache-control", "").lower()
                    and jver.get("debugTransport") == "pipe"
                    and cjl == 200
                    and "no-store" in hjl.get("cache-control", "").lower()
                    and jlst[0].get("debugTransport") == "pipe"
                    and cjt == 400,
                    f"cjv={cjv} {jver}, cjl={cjl} {jlst}, cjt={cjt}",
                )
                # /playwright/{id} security checks: 403 foreign Origin, 403 cross-site, 401 tokenless
                s_for, _, _ = http_req(
                    base_jf, "GET", f"/playwright/{jid}", headers={"Origin": "https://evil.example"}
                )
                s_sfs, _, _ = http_req(
                    base_jf, "GET", f"/playwright/{jid}", headers={"Sec-Fetch-Site": "cross-site"}
                )
                s_notok, _, _ = http_req(base_jf, "GET", f"/playwright/{jid}")
                s_bnotok, _, _ = http_req(
                    base_jf, "GET", f"/playwright/{jid}", headers={"Origin": base_jf}
                )
                check(
                    "playwright-route-security-guard",
                    s_for == 403 and s_sfs == 403 and s_notok == 401 and s_bnotok == 401,
                    f"foreign={s_for}, sfs={s_sfs}, notok={s_notok}, browser_notok={s_bnotok}",
                )

                # Live Playwright session #1 via kameleo-engine.exe --pw-bridge (KAMELEO_API_TOKEN env, --keep-open)
                jf_client = ks.KameleoClient(base_jf, strict_token)
                with sync_playwright() as p:
                    with jf_client.connect_firefox_playwright(
                        p, jid, engine_exe=engine_exe, keep_open=True, no_viewport=True, headless=True
                    ) as ctx1:
                        pg1 = ctx1.pages[0] if ctx1.pages else ctx1.new_page()
                        pg1.goto(f"http://127.0.0.1:{fixture.port}/ping", wait_until="domcontentloaded")
                        t1 = pg1.title()
                        ua1 = pg1.evaluate("() => navigator.userAgent")
                check(
                    "jf-pw-bridge-session1-ok",
                    t1 == "JF-Ping" and "Firefox" in ua1,
                    f"title={t1!r}, ua={ua1!r}",
                )
                # Verify --keep-open left Junglefox profile running!
                time.sleep(0.3)
                _, _, j_after = http_json(base_jf, "GET", f"/api/profiles/{jid}", token=strict_token)
                check(
                    "jf-pw-bridge-keep-open-running",
                    (j_after.get("status") or {}).get("state") == "Running",
                    f"status={j_after.get('status')}",
                )
                # Live Playwright session #2 reconnect (proves JugglerPipeMux replays Page.ready!)
                with sync_playwright() as p:
                    with jf_client.connect_firefox_playwright(
                        p, jid, engine_exe=engine_exe, keep_open=True, no_viewport=True, headless=True
                    ) as ctx2:
                        replayed_pages = len(ctx2.pages)
                        pg2 = ctx2.pages[0] if ctx2.pages else ctx2.new_page()
                        t2_before = pg2.title()
                        val2 = pg2.evaluate("() => document.body.textContent.trim()")
                check(
                    "jf-pw-bridge-session2-reconnect-page-ready",
                    replayed_pages >= 1 and t2_before == "JF-Ping" and val2 == "ok-stage2",
                    f"pages={replayed_pages}, title={t2_before!r}, body={val2!r}",
                )
                # Also verify non-alphanumeric (+, /, =, ~, *, !, (), [], ;) URL-encoded & chunk-split
                # token redaction (RFC 3986, urllib.parse.quote, encodeURIComponent, WHATWG URLSearchParams,
                # and JS encodeURI) in Script Runner against a running Junglefox pipe profile!
                enc_script_code = (
                    "import os, re, sys, time, urllib.parse\n"
                    "t = os.environ['KAMELEO_API_TOKEN']\n"
                    "e_up = urllib.parse.quote(t, safe='')\n"
                    "e_slash = urllib.parse.quote(t)\n"
                    "e_js = urllib.parse.quote(t, safe=\"!'()*\")\n"
                    "e_form_up = urllib.parse.quote_plus(t, safe='*').replace('~', '%7E')\n"
                    "e_form_lo = re.sub(r'%[0-9A-F]{2}', lambda m: m.group(0).lower(), e_form_up)\n"
                    "e_uri = urllib.parse.quote(t, safe=\";,/?:@&=+$#!'()*~-._\")\n"
                    "h = len(e_up) // 2\n"
                    "hf = len(e_form_up) // 2\n"
                    "sys.stdout.write('RAW=' + t + '\\n')\n"
                    "sys.stdout.write('ENC_SPLIT=' + e_up[:h]); sys.stdout.flush()\n"
                    "time.sleep(0.06)\n"
                    "sys.stdout.write(e_up[h:] + '=END\\n'); sys.stdout.flush()\n"
                    "sys.stdout.write('FORM_SPLIT=' + e_form_up[:hf]); sys.stdout.flush()\n"
                    "time.sleep(0.06)\n"
                    "sys.stdout.write(e_form_up[hf:] + '=FEND\\n'); sys.stdout.flush()\n"
                    "print('ENC_SLASH=' + e_slash, flush=True)\n"
                    "print('ENC_JS=' + e_js, flush=True)\n"
                    "print('ENC_FORM_LO=' + e_form_lo, flush=True)\n"
                    "print('ENC_URI=' + e_uri, flush=True)\n"
                    "print('JF_PROTO=' + os.environ.get('KAMELEO_PROTOCOL', ''), flush=True)\n"
                    "print('JF_TRANS=' + os.environ.get('KAMELEO_DEBUG_TRANSPORT', ''), flush=True)\n"
                )
                _, _, jsc = http_json(
                    base_jf, "POST", "/api/scripts", token=strict_token,
                    body={"name": "JfEncRedact", "language": "python", "code": enc_script_code, "timeoutSecs": 20},
                )
                _, _, jrun = http_json(
                    base_jf, "POST", f"/api/scripts/{jsc['id']}/run", token=strict_token,
                    body={"profileIds": [jid]},
                )
                jdone, jlogs = poll_script_run(base_jf, strict_token, jrun["id"], timeout=20.0)
                jjoined = "\n".join(str(e.get("text", "")) for e in jlogs)
                strict_enc = urllib.parse.quote(strict_token, safe="")
                strict_slash = urllib.parse.quote(strict_token)
                strict_js = urllib.parse.quote(strict_token, safe="!'()*")
                strict_form_up = urllib.parse.quote_plus(strict_token, safe="*").replace("~", "%7E")
                strict_form_lo = re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), strict_form_up)
                strict_uri = urllib.parse.quote(strict_token, safe=";,/?:@&=+$#!'()*~-._")
                check(
                    "scripts-urlencoded-chunk-split-redaction",
                    len({strict_token, strict_enc, strict_slash, strict_js, strict_form_up, strict_form_lo, strict_uri}) == 7
                    and jdone.get("state") == "completed"
                    and all(v not in jjoined for v in (strict_token, strict_enc, strict_slash, strict_js, strict_form_up, strict_form_lo, strict_uri))
                    and "RAW=[REDACTED_TOKEN]" in jjoined
                    and "ENC_SPLIT=[REDACTED_TOKEN]=END" in jjoined
                    and "FORM_SPLIT=[REDACTED_TOKEN]=FEND" in jjoined
                    and "ENC_SLASH=[REDACTED_TOKEN]" in jjoined
                    and "ENC_JS=[REDACTED_TOKEN]" in jjoined
                    and "ENC_FORM_LO=[REDACTED_TOKEN]" in jjoined
                    and "ENC_URI=[REDACTED_TOKEN]" in jjoined
                    and "JF_PROTO=juggler" in jjoined
                    and "JF_TRANS=pipe" in jjoined
                    and not (data_jf / ".script_tmp" / jrun["id"]).exists(),
                    f"state={jdone.get('state')}, logs={jjoined!r}",
                )
                http_json(base_jf, "DELETE", f"/api/scripts/{jsc['id']}", token=strict_token)

                if node_ok:
                    js_enc_code = (
                        "const t = process.env.KAMELEO_API_TOKEN;\n"
                        "console.log('USP=' + new URLSearchParams({ token: t }).toString());\n"
                        "console.log('EURI=' + encodeURI(t));\n"
                        "console.log('EUIC=' + encodeURIComponent(t));\n"
                    )
                    _, _, jnsc = http_json(
                        base_jf, "POST", "/api/scripts", token=strict_token,
                        body={"name": "JfNodeEncRedact", "language": "node", "code": js_enc_code, "timeoutSecs": 20},
                    )
                    _, _, jnrun = http_json(
                        base_jf, "POST", f"/api/scripts/{jnsc['id']}/run", token=strict_token,
                        body={"profileIds": [jid]},
                    )
                    jndone, jnlogs = poll_script_run(base_jf, strict_token, jnrun["id"], timeout=20.0)
                    jnjoined = "\n".join(str(e.get("text", "")) for e in jnlogs)
                    check(
                        "scripts-node-urlsearchparams-encodeuri-redaction",
                        jndone.get("state") == "completed"
                        and all(v not in jnjoined for v in (strict_token, strict_form_up, strict_uri, strict_js))
                        and "USP=token=[REDACTED_TOKEN]" in jnjoined
                        and "EURI=[REDACTED_TOKEN]" in jnjoined
                        and "EUIC=[REDACTED_TOKEN]" in jnjoined,
                        f"state={jndone.get('state')}, logs={jnjoined!r}",
                    )
                    http_json(base_jf, "DELETE", f"/api/scripts/{jnsc['id']}", token=strict_token)

                # B3a: --pw-bridge --stdio bounded clean exit on Browser.close even while stdin stays open
                stdio_env = os.environ.copy()
                stdio_env["KAMELEO_API_TOKEN"] = strict_token
                sp = subprocess.Popen(
                    [str(engine_exe), "--pw-bridge", f"ws://127.0.0.1:{port_jf}/playwright/{jid}", "--stdio"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=stdio_env,
                    creationflags=NO_WINDOW,
                )
                try:
                    assert sp.stderr is not None and sp.stdin is not None and sp.stdout is not None
                    ready_line = sp.stderr.readline().decode("utf-8", errors="replace")
                    sp.stdin.write(b'{"id":-9999,"method":"Browser.close","params":{}}\x00')
                    sp.stdin.flush()
                    # Deliberately keep sp.stdin OPEN to prove Runtime::drop() does not hang on blocked reader
                    t_exit0 = time.monotonic()
                    rc_stdio = sp.wait(timeout=5.0)
                    exit_dt = time.monotonic() - t_exit0
                    reply_raw = sp.stdout.read()
                    reply_frame = reply_raw.split(b"\x00", 1)[0]
                    try:
                        reply_obj = json.loads(reply_frame.decode("utf-8"))
                    except Exception:
                        reply_obj = None
                    check(
                        "pw-bridge-stdio-bounded-clean-exit",
                        "Juggler listening to the pipe" in ready_line
                        and rc_stdio == 0
                        and exit_dt < 4.0
                        and b"\x00" in reply_raw
                        and isinstance(reply_obj, dict)
                        and reply_obj.get("id") == -9999
                        and reply_obj.get("result") == {},
                        f"ready={ready_line!r}, rc={rc_stdio}, dt={exit_dt:.2f}s, reply={reply_raw!r}",
                    )
                finally:
                    if sp.poll() is None:
                        sp.kill()
                        sp.wait(timeout=5)
                    for strm in (sp.stdin, sp.stdout, sp.stderr):
                        try:
                            if strm:
                                strm.close()
                        except Exception:
                            pass
                # Confirm Junglefox stayed running after --stdio --keep-open Browser.close
                _, _, j_after_stdio = http_json(base_jf, "GET", f"/api/profiles/{jid}", token=strict_token)
                check(
                    "jf-still-running-after-stdio-keep-open",
                    (j_after_stdio.get("status") or {}).get("state") == "Running",
                    f"status={j_after_stdio.get('status')}",
                )
            finally:
                http_json(base_jf, "POST", f"/api/profiles/{jid}/stop", token=strict_token, body={})
                http_json(base_jf, "DELETE", f"/api/profiles/{jid}", token=strict_token)

            # --pw-bridge CLI security checks: rejects remote host & raw --token arg, never prints secret
            r_rem = subprocess.run(
                [str(engine_exe), "--pw-bridge", f"ws://192.0.2.1:5055/playwright/abc?token={urllib.parse.quote(strict_token, safe='')}"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=NO_WINDOW,
            )
            r_rawtok = subprocess.run(
                [str(engine_exe), "--pw-bridge", f"ws://127.0.0.1:{port_jf}/playwright/abc", "--token", strict_token],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=NO_WINDOW,
            )
            combined_err = (r_rem.stdout + r_rem.stderr + r_rawtok.stdout + r_rawtok.stderr)
            check(
                "pw-bridge-rejects-remote-and-raw-token-no-leak",
                r_rem.returncode != 0
                and r_rawtok.returncode != 0
                and strict_token not in combined_err
                and urllib.parse.quote(strict_token, safe="") not in combined_err,
                f"rc_rem={r_rem.returncode}, rc_tok={r_rawtok.returncode}, err={combined_err[:300]!r}",
            )
            # --pw-bridge rejects ?token= (and case/percent-encoded variants) in CLI URL with redacted error
            qtok_results = {}
            qtok_err_all = ""
            qtok_val = urllib.parse.quote(strict_token, safe="")
            for qlabel, qurl in (
                ("token", f"ws://127.0.0.1:{port_jf}/playwright/abc?token={qtok_val}"),
                ("upper", f"ws://127.0.0.1:{port_jf}/playwright/abc?x=1&TOKEN={qtok_val}"),
                ("pct", f"ws://127.0.0.1:{port_jf}/playwright/abc?%74oken={qtok_val}"),
                ("access-hyphen", f"ws://127.0.0.1:{port_jf}/playwright/abc?access-token={qtok_val}"),
                ("x-kameleo", f"ws://127.0.0.1:{port_jf}/playwright/abc?x-kameleo-token={qtok_val}"),
            ):
                rq = subprocess.run(
                    [str(engine_exe), "--pw-bridge", qurl, "--stdio"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    creationflags=NO_WINDOW,
                )
                qout = rq.stdout + rq.stderr
                qtok_err_all += qout
                qtok_results[qlabel] = (rq.returncode, "?[REDACTED]" in qout)
            # Duplicate target URL where first URL carried ?token= must also be rejected without leak.
            rdup = subprocess.run(
                [
                    str(engine_exe),
                    "--pw-bridge",
                    f"ws://127.0.0.1:{port_jf}/playwright/abc?token={qtok_val}",
                    "--target",
                    f"ws://127.0.0.1:{port_jf}/playwright/abc",
                    "--stdio",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=NO_WINDOW,
            )
            dup_out = rdup.stdout + rdup.stderr
            qtok_err_all += dup_out
            qtok_results["dup-url"] = (rdup.returncode, "?[REDACTED]" in dup_out)
            # Fallback redaction on unparseable URL with `@` in userinfo must not leak password.
            rbad_at = subprocess.run(
                [
                    str(engine_exe),
                    "--pw-bridge",
                    f"ws://alice@corp:{strict_token}@127.0.0.1:99999/playwright/abc",
                    "--stdio",
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=NO_WINDOW,
            )
            bad_at_out = rbad_at.stdout + rbad_at.stderr
            qtok_err_all += bad_at_out
            qtok_results["double-at"] = (rbad_at.returncode, strict_token not in bad_at_out)
            check(
                "pw-bridge-rejects-query-token-no-leak",
                all(rc != 0 and has_red for rc, has_red in qtok_results.values())
                and strict_token not in qtok_err_all
                and qtok_val not in qtok_err_all,
                f"res={qtok_results}, err={qtok_err_all[:300]!r}",
            )
            # --pw-bridge wss:// attempts real rustls TLS handshake (never "TLS support not compiled in")
            plain_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            plain_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            plain_srv.bind(("127.0.0.1", 0))
            plain_srv.listen(2)
            plain_port = plain_srv.getsockname()[1]

            def _serve_plain_once() -> None:
                try:
                    plain_srv.settimeout(5.0)
                    c, _ = plain_srv.accept()
                    with c:
                        c.settimeout(2.0)
                        try:
                            c.recv(512)
                        except OSError:
                            pass
                        c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                except OSError:
                    pass

            t_plain = threading.Thread(target=_serve_plain_once, daemon=True)
            t_plain.start()
            try:
                wss_env = os.environ.copy()
                wss_env["KAMELEO_API_TOKEN"] = strict_token
                rwss = subprocess.run(
                    [str(engine_exe), "--pw-bridge", f"wss://127.0.0.1:{plain_port}/playwright/abc", "--stdio"],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    env=wss_env,
                    timeout=10,
                    creationflags=NO_WINDOW,
                )
                wss_err = rwss.stdout + rwss.stderr
            finally:
                plain_srv.close()
                t_plain.join(timeout=2.0)
            check(
                "pw-bridge-wss-tls-compiled-in",
                rwss.returncode != 0
                and "tls handshake failed" in wss_err.lower()
                and "not compiled in" not in wss_err.lower()
                and strict_token not in wss_err,
                f"rc={rwss.returncode}, err={wss_err[:300]!r}",
            )
            # B3b: --token-file rejects UNC, device, NT namespace, and directory paths
            bad_tf_rcs = {}
            for label, bad_path in (
                ("unc", r"\\127.0.0.1\c$\nonexistent_token.txt"),
                ("device", r"\\.\NUL"),
                ("nt_ns", r"\??\C:\Windows\win.ini"),
                ("dos_dev", "NUL"),
                ("dir", str(data_jf)),
            ):
                rr = subprocess.run(
                    [str(engine_exe), "--pw-bridge", f"ws://127.0.0.1:{port_jf}/playwright/abc", "--token-file", bad_path],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    creationflags=NO_WINDOW,
                )
                bad_tf_rcs[label] = rr.returncode
            check(
                "pw-bridge-token-file-rejects-unc-device-ns-dir",
                all(rc != 0 for rc in bad_tf_rcs.values()),
                f"rcs={bad_tf_rcs}",
            )
        finally:
            stop_engine_proc(proc_jf, base_jf, strict_token)

        # =====================================================================
        # 6. Env override KAMELEO_DEBUG_TRANSPORT=port & Remote non-loopback 0.0.0.0 policy
        # =====================================================================
        print("\n[6] Env Override & Non-Loopback Script Runner Policy")
        data_rem1 = make_temp_dir("km_v240_rem1_")
        proc_r1, base_r1, _, tok_r1 = start_engine_proc(
            engine_exe,
            data_rem1,
            host="0.0.0.0",
            env_extra={"KAMELEO_DEBUG_TRANSPORT": "port"},
        )
        try:
            _, _, hr1 = http_json(base_r1, "GET", "/api/health", token=tok_r1)
            cs1, hs1, bs1 = http_json(base_r1, "GET", "/api/scripts", token=tok_r1)
            cr1, _, br1 = http_json(base_r1, "GET", "/api/scripts/runtimes", token=tok_r1)
            cp1, _, bp1 = http_json(
                base_r1, "POST", "/api/scripts", token=tok_r1,
                body={"name": "Nope", "language": "python", "code": "pass"},
            )
            check(
                "remote-bind-disables-script-runner-403-and-env-port",
                hr1.get("defaultDebugTransport") == "port"
                and hr1.get("scriptRunner") is True
                and hr1.get("scriptRunnerEnabled") is False
                and cs1 == 403
                and bs1.get("code") == "script_runner_disabled_remote"
                and "no-store" in hs1.get("cache-control", "").lower()
                and cr1 == 403
                and br1.get("code") == "script_runner_disabled_remote"
                and cp1 == 403
                and bp1.get("code") == "script_runner_disabled_remote",
                f"health={hr1.get('scriptRunnerEnabled')}/{hr1.get('defaultDebugTransport')}, codes={(cs1, cr1, cp1)}, body={bs1}",
            )
        finally:
            stop_engine_proc(proc_r1, base_r1, tok_r1)

        data_rem2 = make_temp_dir("km_v240_rem2_")
        proc_r2, base_r2, _, tok_r2 = start_engine_proc(
            engine_exe,
            data_rem2,
            host="0.0.0.0",
            extra_args=["--allow-remote-scripts"],
        )
        try:
            _, _, hr2 = http_json(base_r2, "GET", "/api/health", token=tok_r2)
            cs2, _, bs2 = http_json(base_r2, "GET", "/api/scripts", token=tok_r2)
            check(
                "remote-bind-allow-remote-scripts-opt-in",
                hr2.get("scriptRunnerEnabled") is True
                and cs2 == 200
                and isinstance(bs2, dict)
                and bs2.get("scripts") == [],
                f"enabled={hr2.get('scriptRunnerEnabled')}, cs2={cs2}, bs2={bs2}",
            )
        finally:
            stop_engine_proc(proc_r2, base_r2, tok_r2)

    finally:
        if proc_main is not None:
            stop_engine_proc(proc_main, base_main, tok_main)
        for pr in SPAWNED_PROCS:
            if pr.poll() is None:
                stop_engine_proc(pr)
        fixture.close()
        time.sleep(0.25)
        for td in TEMP_DIRS:
            shutil.rmtree(td, ignore_errors=True)

    total = PASSED + FAILED
    print(f"\nRESULT: {PASSED}/{total}")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
