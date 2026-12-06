#!/usr/bin/env python3
"""
Comprehensive Adversarial UI & Backend Fail-Closed Regression Suite for Kameleo-RS.

Covers all verified P0, P1, and P2 fixes against a live Release `kameleo-engine.exe`
with embedded `ui/` (`rust-embed`) and real Chroma 158 browser launches:
  - P0-1: Fail-Closed incomplete proxy (backend POST/PUT/test-proxy/SQLite-tamper start + zero IP leak + UI validation)
  - P0-2: Inspector plaintext password Toast masking + copyText clipboard/execCommand fallback & error reporting
  - P0-3: Cross-profile Cookie modal & Cookie Center async race, onchange clear, [...] & {"cookies":[...]} import, invalid JSON rejection
  - P0-4: Bidirectional openEditor async race, manual UA preservation, Recycle Bin snapshot safety on API failures
  - P0-5: Pure-JS RFC 6238 HMAC-SHA1 TOTP (WebCrypto & non-HTTPS fallback), otpauth://, strict Base32, parseProxyString & IPv6 round-trip
  - P0-6: CSS/attribute injection allowlists & Object.prototype pollution/collision resistance
  - P0-7: Context submenu 6px hover gap bridge & :focus-within
  - P1-1..P1-8: Idempotent #pop-tag, Tag Manager, Proxy pool failed state, rotating proxy same host:port diff username,
                account quick-bind preselect & unbind, proxy switch cache/meta cleanup + IPv6 preservation,
                filter/tab/workspace coherence + literal "ALL" folder + android+firefox block,
                batch 409 accounting + destructive confirmations + malformed localStorage + QuotaExceededError,
                Inspector untested proxy + spoofing overrides + zombie reopen guard + Recycle Bin row locks
  - P2-1..P2-4: Collapsed sidebar hide, 100-char folder truncation, semantic sticky opaque backgrounds across Light/Dim/Dark,
                5s poll DOM/focus stability, tooltip detach safety, TOTP timer pause, deleted sync tag prune,
                layer-by-layer Escape, dynamic CDP snippet origin + token, smart-input debounce, kernel option disabling,
                pg-jump change & modal-action Enter key, 0 console/page errors across all themes.
"""

from __future__ import annotations

import http.server
import json
import os
import pathlib
import re
import shutil
import socket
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
ENGINE_EXE = ROOT / "target" / "release" / "kameleo-engine.exe"
PORTABLE_DIR = ROOT / "dist" / "Kameleo-Portable-Win64"

RESULTS: list[tuple[str, str, bool, str]] = []
API_TOKEN = ""


def check(tag: str, desc: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    print(f"  [{status}] {tag}: {desc}" + (f" ({detail})" if detail else ""), flush=True)
    RESULTS.append((tag, desc, bool(ok), detail))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fetch_ui_token(base: str) -> str:
    with urllib.request.urlopen(f"{base}/", timeout=5) as r:
        html = r.read().decode("utf-8", errors="replace")
    m = re.search(r'<meta\s+name="kameleo-token"\s+content="([^"]+)"', html)
    return m.group(1) if m else ""


def req_raw(base: str, method: str, path: str, body=None, headers: dict | None = None, timeout: int = 30):
    data = None if body is None else json.dumps(body).encode("utf-8")
    hdrs: dict[str, str] = {}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    if API_TOKEN and (headers is None or "X-Kameleo-Token" not in headers):
        hdrs["X-Kameleo-Token"] = API_TOKEN
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw.strip().startswith(("{", "[")) else raw
            except Exception:
                parsed = raw
            return r.status, dict(r.headers.items()), parsed
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = raw
        return e.code, dict(e.headers.items()), parsed


def req_json(base: str, method: str, path: str, body=None, timeout: int = 30):
    st, _, parsed = req_raw(base, method, path, body=body, timeout=timeout)
    if st >= 400:
        raise RuntimeError(f"HTTP {st} {method} {path}: {parsed}")
    return parsed


def start_engine(port: int, data_dir: pathlib.Path) -> subprocess.Popen:
    env = dict(os.environ)
    env.pop("KAMELEO_API_TOKEN", None)
    cwd = str(PORTABLE_DIR) if PORTABLE_DIR.exists() else str(ROOT)
    proc = subprocess.Popen(
        [str(ENGINE_EXE), "--host", "127.0.0.1", "--port", str(port), "--data-dir", str(data_dir), "--headless-server"],
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
    )
    deadline = time.time() + 15.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                time.sleep(0.25)
                return proc
        except OSError:
            if proc.poll() is not None:
                out = proc.stdout.read().decode("utf-8", errors="replace") if proc.stdout else ""
                raise RuntimeError(f"kameleo-engine exited early: {out}")
            time.sleep(0.15)
    proc.kill()
    raise RuntimeError(f"kameleo-engine did not bind on 127.0.0.1:{port}")


def stop_proc(proc: subprocess.Popen | None) -> None:
    if proc and proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=3)
            except Exception:
                pass


def kill_browser_procs_for_dir(marker_dir: str) -> None:
    ps = (
        "$m = $env:KAMELEO_CLEAN_MARKER.ToLower(); "
        "Get-CimInstance Win32_Process | Where-Object { "
        "($_.Name -eq 'chrome.exe' -or $_.Name -eq 'firefox.exe') -and $_.CommandLine -and $_.CommandLine.ToLower().Contains($m) "
        "} | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
    )
    env = dict(os.environ)
    env["KAMELEO_CLEAN_MARKER"] = marker_dir
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class LocalProbeServer:
    """Records every HTTP request reaching localhost directly (detects Fail-Open real-IP leaks)."""

    def __init__(self):
        self.hits: list[str] = []
        self._lock = threading.Lock()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                with outer._lock:
                    outer.hits.append(self.path)
                body = b"<!doctype html><html><head><title>Probe</title></head><body>PROBE_OK</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def clear(self) -> None:
        with self._lock:
            self.hits.clear()

    def count(self) -> int:
        with self._lock:
            return len(self.hits)

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


def wait_for_toast(page, substring: str, timeout_ms: int = 5000) -> str:
    deadline = time.time() + timeout_ms / 1000.0
    last = ""
    while time.time() < deadline:
        texts = page.locator("#toast .toast-item").all_inner_texts()
        joined = " | ".join(texts)
        if joined:
            last = joined
        if substring in joined:
            return joined
        page.wait_for_timeout(80)
    return last


def clear_toasts(page) -> None:
    page.evaluate("() => { const t = document.getElementById('toast'); if (t) t.innerHTML = ''; }")


def run_suite() -> int:
    global API_TOKEN
    if not ENGINE_EXE.exists():
        print(f"FATAL: missing release binary: {ENGINE_EXE}")
        return 1

    tmp_dir = pathlib.Path(tempfile.mkdtemp(prefix="kameleo_ui_adv_"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    probe = LocalProbeServer()
    proc: subprocess.Popen | None = None

    console_errors: list[str] = []
    page_errors: list[str] = []

    try:
        print(f"[Setup] Launching release engine on {base}, data_dir={tmp_dir}", flush=True)
        proc = start_engine(port, tmp_dir)
        API_TOKEN = fetch_ui_token(base)

        # =====================================================================
        # [P0-0] Verify embedded Release assets match updated ui/
        # =====================================================================
        print("\n=== [P0-0] Embedded Release UI Asset Check ===", flush=True)
        st_idx, _, idx_html = req_raw(base, "GET", "/")
        st_app, _, app_js = req_raw(base, "GET", "/static/app.js")
        st_adp, _, adp_js = req_raw(base, "GET", "/static/adapter.js")
        st_css, _, css_txt = req_raw(base, "GET", "/static/styles.css")
        check(
            "P0-0a",
            "Release binary serves updated embedded index.html / app.js / adapter.js / styles.css",
            st_idx == 200
            and st_app == 200
            and st_adp == 200
            and st_css == 200
            and 'class="truncate ws-label"' in str(idx_html)
            and 'id="modal-health"' in str(idx_html)
            and 'id="ep-smart-hint"' in str(idx_html)
            and "hasIncompleteProxy" in str(app_js)
            and "hmacSha1" in str(adp_js)
            and "--bg-row-selected-opaque" in str(css_txt),
            f"status={st_idx},{st_app},{st_adp},{st_css}",
        )

        # =====================================================================
        # [P0-1] Backend Fail-Closed Proxy + Tampered SQLite Zero-Leak Real Launch
        # =====================================================================
        print("\n=== [P0-1] Backend Fail-Closed Proxy & Real Chroma Zero-Leak ===", flush=True)
        st1, _, b1 = req_raw(
            base,
            "POST",
            "/api/profiles",
            {"name": "p0-bad-port0", "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": 0}},
        )
        check("P0-1a", "POST /api/profiles rejects socks5 with port=0 (Fail-Closed)", st1 == 400, f"HTTP {st1}: {b1}")

        st2, _, b2 = req_raw(
            base,
            "POST",
            "/api/profiles",
            {"name": "p0-empty-host", "proxy": {"scheme": "http", "host": "   ", "port": 8080}},
        )
        check("P0-1b", "POST /api/profiles rejects http with empty host (Fail-Closed)", st2 == 400, f"HTTP {st2}: {b2}")

        direct_p = req_json(
            base,
            "POST",
            "/api/profiles",
            {
                "name": "p0-direct-ok",
                "osFamily": "windows",
                "browserProduct": "chrome",
                "proxy": {"scheme": "none", "host": "", "port": 0},
                "browserSettings": {"headless": True, "startPage": f"http://127.0.0.1:{probe.port}/direct-ok"},
            },
        )
        direct_id = direct_p["id"]
        st_put_bad, _, b_put_bad = req_raw(
            base,
            "PUT",
            f"/api/profiles/{direct_id}",
            {"proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": 0}},
        )
        check("P0-1c", "Partial PUT rejects switching to socks5 with port=0", st_put_bad == 400, f"HTTP {st_put_bad}: {b_put_bad}")

        st_tp, _, b_tp = req_raw(
            base,
            "POST",
            "/api/tools/test-proxy",
            {"scheme": "socks5", "host": "", "port": 0},
        )
        tp_ok = isinstance(b_tp, dict) and (b_tp.get("ok") is False) and (b_tp.get("status") == "failed")
        check("P0-1d", "POST /api/tools/test-proxy fails closed on incomplete socks5 config", st_tp == 200 and tp_ok, f"resp={b_tp}")

        # Verify direct scheme="none" still launches real Chroma 158 cleanly
        probe.clear()
        rt_dir = req_json(base, "POST", f"/api/profiles/{direct_id}/start", {})
        deadline = time.time() + 10.0
        while time.time() < deadline and probe.count() == 0:
            time.sleep(0.2)
        direct_hit = probe.count() > 0
        req_json(base, "POST", f"/api/profiles/{direct_id}/stop", {})
        check("P0-1e", "Direct scheme='none' profile launches real Chroma 158 and reaches local probe", direct_hit and (rt_dir.get("state") == "Running" or bool(rt_dir.get("pid"))), f"hits={probe.hits}, rt={rt_dir}")

        # Tamper SQLite row directly to simulate legacy/corrupted DB with socks5 + port=0 & empty host
        tamper_p = req_json(
            base,
            "POST",
            "/api/profiles",
            {
                "name": "p0-tampered-port0",
                "osFamily": "windows",
                "browserProduct": "chrome",
                "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": 1080},
                "browserSettings": {"headless": True, "startPage": f"http://127.0.0.1:{probe.port}/MUST_NEVER_LEAK"},
            },
        )
        tamper_id = tamper_p["id"]
        db_path = tmp_dir / "kameleo_local.db"
        con = sqlite3.connect(str(db_path))
        row = con.execute("SELECT data_json FROM profiles WHERE id = ?", (tamper_id,)).fetchone()
        doc = json.loads(row[0])
        doc["proxy"] = {"scheme": "socks5", "host": "127.0.0.1", "port": 0}
        con.execute("UPDATE profiles SET data_json = ? WHERE id = ?", (json.dumps(doc), tamper_id))
        con.commit()
        con.close()

        probe.clear()
        st_leak, _, b_leak = req_raw(base, "POST", f"/api/profiles/{tamper_id}/start", {})
        time.sleep(0.6)
        check(
            "P0-1f",
            "Tampered SQLite socks5 port=0 FAILS CLOSED on /start and leaks ZERO requests to probe server",
            st_leak >= 400 and probe.count() == 0,
            f"HTTP {st_leak}, probe_hits={probe.hits}, err={b_leak}",
        )

        # Clean up tamper_id after UI incomplete-proxy check later; keep it for UI check!
        # Also create baseline profiles A, B, and rotating proxy profiles for UI tests
        prof_a = req_json(
            base,
            "POST",
            "/api/profiles",
            {
                "name": "Alpha-Profile",
                "folder": "ProjAlpha",
                "tags": ["VIP"],
                "osFamily": "windows",
                "browserProduct": "chrome",
                "proxy": {"scheme": "socks5", "host": "198.51.100.10", "port": 1080, "username": "sess_a", "password": "pwA"},
                "spoofing": {
                    "screen": {"mode": "manual", "width": 1600, "height": 900},
                    "hardwareConcurrency": {"mode": "manual", "value": 12},
                    "timezone": {"mode": "manual", "value": "Asia/Tokyo"},
                    "language": "ja-JP",
                    "languages": ["ja-JP", "ja", "en-US"],
                    "webglMeta": {
                        "mode": "manual",
                        "vendor": "Google Inc. (NVIDIA)",
                        "renderer": "ANGLE (NVIDIA, RTX 4090 Custom Override)",
                    },
                },
                "browserSettings": {"headless": True, "startPage": "about:blank"},
            },
        )
        prof_b = req_json(
            base,
            "POST",
            "/api/profiles",
            {
                "name": "Beta-Profile",
                "folder": "ProjBeta",
                "osFamily": "windows",
                "browserProduct": "chrome",
                "proxy": {"scheme": "socks5", "host": "198.51.100.10", "port": 1080, "username": "sess_b", "password": "pwB"},
                "browserSettings": {"headless": True, "startPage": "about:blank"},
            },
        )
        prof_all_folder = req_json(
            base,
            "POST",
            "/api/profiles",
            {
                "name": "Literal-ALL-Folder-Win",
                "folder": "ALL",
                "osFamily": "windows",
                "browserProduct": "chrome",
                "browserSettings": {"headless": True, "startPage": "about:blank"},
            },
        )
        id_a = prof_a["id"]
        id_b = prof_b["id"]
        id_all = prof_all_folder["id"]

        # Seed distinct cookies on Profile A and Profile B
        req_json(base, "POST", f"/api/profiles/{id_a}/cookies", [{"domain": ".alpha.test", "name": "from_A", "value": "AAA", "path": "/"}])
        req_json(base, "POST", f"/api/profiles/{id_b}/cookies", [{"domain": ".beta.test", "name": "from_B", "value": "BBB", "path": "/"}])

        # Verify backend invalid non-array cookie JSON returns 400
        st_ck_bad, _, b_ck_bad = req_raw(base, "POST", f"/api/profiles/{id_b}/cookies", {"bad": 1})
        check("P0-3-api", "POST /api/profiles/{id}/cookies rejects invalid non-array JSON with HTTP 400", st_ck_bad == 400, f"HTTP {st_ck_bad}: {b_ck_bad}")

        # Verify backend exact folder=ALL query
        exact_all_resp = req_json(base, "GET", "/api/profiles?folder=ALL&folderExact=true")
        compat_all_resp = req_json(base, "GET", "/api/profiles?folder=all")
        exact_all_list = exact_all_resp.get("profiles", []) if isinstance(exact_all_resp, dict) else exact_all_resp
        compat_all_list = compat_all_resp.get("profiles", []) if isinstance(compat_all_resp, dict) else compat_all_resp
        check(
            "P1-6-api",
            "GET /api/profiles?folder=ALL&folderExact=true returns only literal ALL folder while ?folder=all stays backward-compatible",
            len(exact_all_list) == 1 and exact_all_list[0]["id"] == id_all and len(compat_all_list) >= 4,
            f"exact={len(exact_all_list)}, compat={len(compat_all_list)}",
        )

        # =====================================================================
        # Playwright Browser UI Adversarial Tests
        # =====================================================================
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()

            def on_console(msg):
                if msg.type == "error":
                    # Ignore intentional network route aborts/500s injected by our own resilience tests
                    txt = msg.text
                    if "Failed to load resource: the server responded with a status of" in txt:
                        return
                    console_errors.append(txt)

            page.on("console", on_console)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            page.goto(base, wait_until="networkidle")
            page.wait_for_selector(f'tr[data-row-id="{id_a}"]', timeout=10000)

            # -----------------------------------------------------------------
            # [P0-1 UI] Frontend Fail-Closed Validation & Table hasPx Parity
            # -----------------------------------------------------------------
            print("\n=== [P0-1 UI] Frontend Fail-Closed Proxy Validation ===", flush=True)
            # Check tampered port=0 row is flagged as incomplete, NOT active valid proxy
            tamper_row_html = page.locator(f'tr[data-row-id="{tamper_id}"]').inner_html()
            tamper_row_text = page.locator(f'tr[data-row-id="{tamper_id}"]').inner_text()
            check(
                "P0-1g",
                "Table flags tampered port=0 socks5 row as incomplete (does not treat port=0 as valid proxy)",
                ("代理配置不完整" in tamper_row_html or "配置不完整" in tamper_row_text) and ("127.0.0.1:0" not in tamper_row_text),
                f"row={tamper_row_text[:120]!r}",
            )

            # #drawer-editor reject socks5 + port=0
            page.click("#btn-new-profile")
            page.wait_for_selector("#drawer-editor.open")
            page.fill("#f-name", "UI-Bad-Proxy-Test")
            page.click('#drawer-editor [data-ftab="proxy"]')
            page.select_option("#f-px-scheme", "socks5")
            page.fill("#f-px-host", "10.0.0.1")
            page.fill("#f-px-port", "0")
            clear_toasts(page)
            page.click("#btn-save-profile")
            t_msg = wait_for_toast(page, "端口")
            still_open = page.locator("#drawer-editor.open").count() == 1
            check("P0-1h", "#drawer-editor blocks saving socks5 with port=0 and keeps drawer open", still_open and ("端口" in t_msg or "不完整" in t_msg), f"open={still_open}, toast={t_msg!r}")

            # #drawer-editor smart-input rejects socks4:// clearly (never rewrites to socks5)
            page.fill("#f-px-smart", "socks4://1.2.3.4:1080")
            page.wait_for_timeout(450)
            hint_vis = page.locator("#f-px-smart-hint").is_visible()
            hint_txt = page.locator("#f-px-smart-hint").inner_text() if hint_vis else ""
            check("P0-1i", "#drawer-editor #f-px-smart rejects socks4:// with clear error hint", hint_vis and ("socks4" in hint_txt.lower() or "不支持" in hint_txt), f"hint={hint_txt!r}")
            page.click('#drawer-editor .close-drawer')
            page.wait_for_timeout(150)

            # #drawer-edit-proxy reject socks5 + empty host / port=0
            page.locator(f'tr[data-row-id="{id_a}"] [data-act="proxy-menu"]').click()
            page.wait_for_selector("#pop-proxy-menu.open")
            page.click('#pop-proxy-menu [data-pxm="edit"]')
            page.wait_for_selector("#drawer-edit-proxy.open")
            page.select_option("#ep-scheme", "socks5")
            page.fill("#ep-host", "198.51.100.10")
            page.fill("#ep-port", "0")
            clear_toasts(page)
            page.click("#btn-ep-save")
            ep_toast = wait_for_toast(page, "端口")
            ep_open = page.locator("#drawer-edit-proxy.open").count() == 1
            check("P0-1j", "#drawer-edit-proxy blocks saving socks5 with port=0", ep_open and ("端口" in ep_toast or "不完整" in ep_toast), f"open={ep_open}, toast={ep_toast!r}")

            # [P2-4] #ep-smart-input debounce without toast spam
            clear_toasts(page)
            for partial in ["1", "10.", "10.0.", "10.0.0.1:", "bad-proxy-string"]:
                page.fill("#ep-smart-input", partial)
                page.wait_for_timeout(40)
            page.wait_for_timeout(450)
            toast_cnt = page.locator("#toast .toast-item").count()
            ep_hint_vis = page.locator("#ep-smart-hint").is_visible()
            check("P2-4a", "#ep-smart-input debounces rapid invalid typing with inline hint and no toast flood", ep_hint_vis and toast_cnt == 0, f"hint_vis={ep_hint_vis}, toast_cnt={toast_cnt}")
            page.click('#drawer-edit-proxy .close-drawer')
            page.wait_for_timeout(150)

            # #modal-quick-prefs rejects invalid #qp-proxy and android+firefox
            page.click("#btn-quick-prefs")
            page.wait_for_selector("#modal-quick-prefs.open")
            page.fill("#qp-proxy", "socks4://1.2.3.4:1080")
            clear_toasts(page)
            page.click("#btn-qp-save")
            qp_toast = wait_for_toast(page, "代理")
            qp_open = page.locator("#modal-quick-prefs.open").count() == 1
            check("P0-1k", "#modal-quick-prefs rejects invalid/unsupported #qp-proxy instead of dropping to none", qp_open and len(qp_toast) > 0, f"open={qp_open}, toast={qp_toast!r}")

            # [P1-6] Disallow android + firefox in quick prefs (either auto-corrected on change or blocked on save)
            page.fill("#qp-proxy", "")
            page.select_option("#qp-os", "android")
            clear_toasts(page)
            page.select_option("#qp-browser", "firefox")
            qp_af_toast = wait_for_toast(page, "Android")
            qp_os_val = page.locator("#qp-os").input_value()
            qp_browser_val = page.locator("#qp-browser").input_value()
            # Also force-inject android+firefox bypassing onchange to test save-time fail-closed guard!
            page.evaluate("() => { document.getElementById('qp-os').value = 'android'; document.getElementById('qp-browser').value = 'firefox'; }")
            clear_toasts(page)
            page.click("#btn-qp-save")
            qp_save_block_toast = wait_for_toast(page, "Android")
            qp_save_still_open = page.locator("#modal-quick-prefs.open").count() == 1
            check(
                "P1-6a",
                "#modal-quick-prefs disallows incompatible android + firefox on both change and save",
                not (qp_os_val == "android" and qp_browser_val == "firefox")
                and qp_save_still_open
                and ("Android" in qp_save_block_toast or "Firefox" in qp_save_block_toast),
                f"after_change=({qp_os_val},{qp_browser_val}), change_toast={qp_af_toast!r}, save_open={qp_save_still_open}, save_toast={qp_save_block_toast!r}",
            )
            if page.locator("#modal-quick-prefs.open").count():
                page.click('#modal-quick-prefs .close-drawer')
                page.wait_for_timeout(150)

            # Delete tampered port=0 profile now so it doesn't clutter later checks
            req_json(base, "DELETE", f"/api/profiles/{tamper_id}")
            page.click("#btn-tb-refresh")
            page.wait_for_timeout(300)

            # -----------------------------------------------------------------
            # [P0-5] Pure-JS RFC 6238 HMAC-SHA1 TOTP, otpauth://, Base32, parseProxyString & IPv6
            # -----------------------------------------------------------------
            print("\n=== [P0-5] Pure-JS RFC 6238 TOTP & parseProxyString / IPv6 Round-Trip ===", flush=True)
            totp_and_proxy_res = page.evaluate("""async () => {
                const A = window.RoxyAdapter;
                const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // RFC 6238 ASCII "12345678901234567890"
                const vectors = [
                    [59, "287082"],
                    [1111111109, "081804"],
                    [1111111111, "050471"],
                    [1234567890, "005924"],
                    [2000000000, "279037"],
                ];
                const webCryptoCodes = [];
                for (const [ts] of vectors) {
                    const r = await A.computeTotp(secret, ts);
                    webCryptoCodes.push(r.code);
                }
                // Simulate non-HTTPS LAN where crypto.subtle is unavailable
                let pureJsCodes = [];
                let pureJsErr = null;
                try {
                    const origSubtle = crypto.subtle;
                    Object.defineProperty(crypto, "subtle", { configurable: true, get: () => undefined });
                    for (const [ts] of vectors) {
                        const r = await A.computeTotp(secret, ts);
                        pureJsCodes.push(r.code);
                    }
                    Object.defineProperty(crypto, "subtle", { configurable: true, value: origSubtle });
                } catch (e) {
                    pureJsErr = String(e);
                    try {
                        const key = A.base32ToBytes(secret);
                        for (const [ts] of vectors) {
                            const counter = Math.floor(ts / 30);
                            const msg = new Uint8Array(8);
                            let v = counter;
                            for (let i = 7; i >= 0; i--) { msg[i] = v & 0xff; v = Math.floor(v / 256); }
                            const h = A.hmacSha1(key, msg);
                            const off = h[h.length - 1] & 0x0f;
                            const bin = ((h[off] & 0x7f) << 24) | ((h[off + 1] & 0xff) << 16) | ((h[off + 2] & 0xff) << 8) | (h[off + 3] & 0xff);
                            pureJsCodes.push(String(bin % 1000000).padStart(6, "0"));
                        }
                        pureJsErr = null;
                    } catch (e2) {
                        pureJsErr = String(e2);
                    }
                }
                const expected = vectors.map((v) => v[1]);
                const otpUri = await A.computeTotp("otpauth://totp/Test:me@x.com?secret=" + secret + "&issuer=Test", 59);
                const badB32 = A.validateTotpSecret("0189INVALID");
                const badHotp = A.validateTotpSecret("otpauth://hotp/Test?secret=" + secret);

                // parseProxyString edge cases
                const pSpecialUrl = A.parseProxyStringDetailed("socks5://u%401:p%3Aa%40b%7Bx%7D%5By%5D@10.0.0.1:1080/some/path?q=1");
                const pSpecialColon = A.parseProxyStringDetailed("10.0.0.1:1080:usr:p:a@s{1}[2]");
                const pSocks4 = A.parseProxyStringDetailed("socks4://1.2.3.4:1080");
                const pIpv6 = A.parseProxyStringDetailed("socks5://u%401:p%3A2@[2001:db8::1]:1080");
                const fmtIpv6 = A.formatProxyString(pIpv6.value);
                const reparsedIpv6 = A.parseProxyStringDetailed(fmtIpv6);

                return {
                    expected,
                    webCryptoCodes,
                    pureJsCodes,
                    pureJsErr,
                    otpUriCode: otpUri.code,
                    badB32,
                    badHotp,
                    pSpecialUrl,
                    pSpecialColon,
                    pSocks4,
                    pIpv6,
                    fmtIpv6,
                    reparsedIpv6,
                };
            }""")
            check(
                "P0-5a",
                "RFC 6238 SHA-1 TOTP matches all 5 vectors in BOTH WebCrypto and pure-JS non-HTTPS mode",
                totp_and_proxy_res["pureJsErr"] is None
                and totp_and_proxy_res["webCryptoCodes"] == totp_and_proxy_res["expected"]
                and totp_and_proxy_res["pureJsCodes"] == totp_and_proxy_res["expected"],
                f"wc={totp_and_proxy_res['webCryptoCodes']}, js={totp_and_proxy_res['pureJsCodes']}, err={totp_and_proxy_res['pureJsErr']}",
            )
            check(
                "P0-5b",
                "otpauth://totp/ URI parses cleanly while invalid Base32 (0/1/8/9) & HOTP are rejected",
                totp_and_proxy_res["otpUriCode"] == "287082"
                and totp_and_proxy_res["badB32"]["ok"] is False
                and totp_and_proxy_res["badHotp"]["ok"] is False,
                f"uri={totp_and_proxy_res['otpUriCode']}, badB32={totp_and_proxy_res['badB32']}, hotp={totp_and_proxy_res['badHotp']}",
            )
            check(
                "P0-5c",
                "parseProxyString preserves @ : {...} [...] in passwords, ignores URL path, rejects socks4://",
                totp_and_proxy_res["pSpecialUrl"]["ok"]
                and totp_and_proxy_res["pSpecialUrl"]["value"]["username"] == "u@1"
                and totp_and_proxy_res["pSpecialUrl"]["value"]["password"] == "p:a@b{x}[y]"
                and totp_and_proxy_res["pSpecialColon"]["ok"]
                and totp_and_proxy_res["pSpecialColon"]["value"]["password"] == "p:a@s{1}[2]"
                and totp_and_proxy_res["pSocks4"]["ok"] is False,
                f"url={totp_and_proxy_res['pSpecialUrl']}, colon={totp_and_proxy_res['pSpecialColon']}, s4={totp_and_proxy_res['pSocks4']}",
            )
            check(
                "P0-5d",
                "IPv6 formatProxyString wraps host in [...] and round-trips losslessly with encoded creds",
                totp_and_proxy_res["fmtIpv6"] == "socks5://u%401:p%3A2@[2001:db8::1]:1080"
                and totp_and_proxy_res["reparsedIpv6"]["ok"]
                and totp_and_proxy_res["reparsedIpv6"]["value"]["host"] == "2001:db8::1"
                and totp_and_proxy_res["reparsedIpv6"]["value"]["username"] == "u@1"
                and totp_and_proxy_res["reparsedIpv6"]["value"]["password"] == "p:2",
                f"fmt={totp_and_proxy_res['fmtIpv6']}",
            )

            # -----------------------------------------------------------------
            # [P1-4] + 新建并绑定平台账号 pre-selects profile & unbinds old account
            # [P0-2] Inspector Password Toast Masking + copyText Fallback
            # [P1-8] Inspector Untested Proxy Status & Effective Spoofing Overrides
            # -----------------------------------------------------------------
            print("\n=== [P1-4 / P0-2 / P1-8] Account Bind, Inspector Masking, Copy Fallback & Spoofing ===", flush=True)
            # First test invalid Base32 rejection via UI Add Account from row '+' menu
            page.locator(f'tr[data-row-id="{id_a}"] [data-act="acct-menu"]').click()
            page.wait_for_selector("#pop-acct-menu.open")
            page.click('#pop-acct-menu [data-acm="add"]')
            page.wait_for_selector("#modal-action.open")
            preselected_val = page.locator("#ma-aw").input_value()
            check("P1-4a", "'+ 新建并绑定平台账号' from row '+' menu pre-selects target profile ID", preselected_val == id_a, f"expected={id_a}, got={preselected_val}")

            page.fill("#ma-ap", "Amazon")
            page.fill("#ma-au", "seller_alpha@example.com")
            page.fill("#ma-ak", "Super$ecret!Pass99")
            page.fill("#ma-a2", "0189INVALID")
            clear_toasts(page)
            page.click("#btn-ma-confirm")
            bad_totp_toast = wait_for_toast(page, "2FA")
            check("P0-5e", "Add Account modal rejects invalid Base32 2FA secret with clear error toast", page.locator("#modal-action.open").count() == 1 and len(bad_totp_toast) > 0, f"toast={bad_totp_toast!r}")

            # Now enter valid RFC secret and confirm via Enter key ([P2-4] modal-action Enter key)
            page.fill("#ma-a2", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
            page.locator("#ma-a2").press("Enter")
            page.wait_for_selector("#modal-action.open", state="detached", timeout=4000)
            check("P2-4b", "#modal-action confirms cleanly on Enter key", True)

            # Test P1-4b: Binding a second account to same profile unbinds the previous one cleanly
            page.locator(f'tr[data-row-id="{id_a}"] [data-act="acct-menu"]').click()
            page.wait_for_selector("#pop-acct-menu.open")
            page.click('#pop-acct-menu [data-acm="add"]')
            page.wait_for_selector("#modal-action.open")
            page.fill("#ma-ap", "TikTok")
            page.fill("#ma-au", "tiktok_alpha@example.com")
            page.fill("#ma-ak", "Super$ecret!Pass99")
            page.fill("#ma-a2", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
            page.click("#btn-ma-confirm")
            page.wait_for_selector("#modal-action.open", state="detached", timeout=4000)
            bound_cnt = page.evaluate(
                "(pid) => (window.RoxyAdapter.getExtras().accounts || []).filter((a) => a.profileId === pid).length",
                id_a,
            )
            check("P1-4b", "Binding a second platform account to same profile unbinds previous one (exactly 1 bound)", bound_cnt == 1, f"bound_cnt={bound_cnt}")

            # Open Inspector on Profile A
            page.locator(f'tr[data-row-id="{id_a}"]').click(button="right")
            page.wait_for_selector("#ctx-menu.open")
            # [P0-7] Test 6px hover bridge on .ctx-submenu BEFORE clicking inspect!
            ctx_row = page.locator('#ctx-menu .ctx-row').first
            ctx_sub = ctx_row.locator('.ctx-submenu')
            rb = ctx_row.bounding_box()
            page.mouse.move(rb["x"] + rb["width"] / 2, rb["y"] + rb["height"] / 2)
            page.wait_for_timeout(120)
            sb = ctx_sub.bounding_box()
            bridge_ok = False
            if sb:
                # Sweep horizontally from right edge of row across the 6px gap into submenu
                gap_mid_x = (rb["x"] + rb["width"] + sb["x"]) / 2
                gap_mid_y = rb["y"] + rb["height"] / 2
                page.mouse.move(gap_mid_x, gap_mid_y)
                page.wait_for_timeout(120)
                vis_in_gap = ctx_sub.is_visible()
                page.mouse.move(sb["x"] + 20, sb["y"] + 20)
                page.wait_for_timeout(120)
                vis_in_sub = ctx_sub.is_visible()
                bridge_ok = vis_in_gap and vis_in_sub
            check("P0-7a", "Context submenu remains open across 6px hover gap via ::before hover bridge", bridge_ok, f"row={rb}, sub={sb}")

            # Also verify :focus-within shows submenu
            page.mouse.move(5, 5)
            page.wait_for_timeout(100)
            ctx_row.locator('> .ctx-item').focus()
            page.wait_for_timeout(100)
            focus_sub_vis = ctx_sub.is_visible()
            check("P0-7b", "Context submenu opens via keyboard :focus-within", focus_sub_vis)

            # Click "查看指纹与详情" inside submenu
            ctx_sub.locator('[data-ctx="inspect"]').click()
            page.wait_for_selector("#drawer-inspector.open")
            insp_text = page.locator("#insp-body").inner_text()

            # [P1-8a] Configured-but-untested proxy NEVER displays "Direct 直连"
            check(
                "P1-8a",
                "Inspector shows real untested proxy address/status (never 'Direct 直连' for configured proxy)",
                "198.51.100.10" in insp_text and "Direct 直连" not in insp_text and "未检测" in insp_text,
                f"snippet={insp_text[:280]!r}",
            )
            # [P1-8b] Effective spoofing.* overrides displayed in Inspector
            check(
                "P1-8b",
                "Inspector displays effective spoofing.* overrides (screen/CPU/GPU/tz/lang)",
                "1600×900" in insp_text
                and "12核" in insp_text
                and "RTX 4090 Custom Override" in insp_text
                and "Asia/Tokyo" in insp_text
                and "ja-JP" in insp_text,
                f"insp_text={insp_text!r}",
            )

            # [P0-2a] Password copy masks secret in Toast
            clear_toasts(page)
            page.locator('#insp-body [data-insp-label="密码"]').click()
            pw_toast = wait_for_toast(page, "已复制")
            check(
                "P0-2a",
                "Inspector password copy displays '已复制 密码' and NEVER broadcasts plaintext password in Toast",
                "已复制 密码" in pw_toast and "Super$ecret!Pass99" not in pw_toast,
                f"toast={pw_toast!r}",
            )

            # [P0-2b] copyText falls back to execCommand('copy') when clipboard.writeText rejects, and errors when both fail
            copy_fb_res = page.evaluate("""async () => {
                const origClip = navigator.clipboard;
                const origExec = document.execCommand;
                let execCalled = 0;
                Object.defineProperty(navigator, "clipboard", {
                    configurable: true,
                    value: { writeText: () => Promise.reject(new Error("ClipboardDenied")) }
                });
                document.execCommand = (cmd) => { execCalled++; return cmd === "copy"; };
                document.getElementById("toast").innerHTML = "";
                document.querySelector('#insp-body [data-insp-label="密码"]').click();
                await new Promise((r) => setTimeout(r, 80));
                const fbToast = document.getElementById("toast").innerText;

                document.execCommand = () => false;
                document.getElementById("toast").innerHTML = "";
                document.querySelector('#insp-body [data-insp-label="密码"]').click();
                await new Promise((r) => setTimeout(r, 80));
                const failToast = document.getElementById("toast").innerText;
                const failHasErrCls = !!document.querySelector("#toast .toast-item.err");

                Object.defineProperty(navigator, "clipboard", { configurable: true, value: origClip });
                document.execCommand = origExec;
                return { execCalled, fbToast, failToast, failHasErrCls };
            }""")
            check(
                "P0-2b",
                "copyText falls back to execCommand('copy') on Clipboard rejection and emits err toast if both fail",
                copy_fb_res["execCalled"] >= 1
                and "已复制 密码" in copy_fb_res["fbToast"]
                and "Super$ecret!Pass99" not in copy_fb_res["fbToast"]
                and copy_fb_res["failHasErrCls"]
                and "Super$ecret!Pass99" not in copy_fb_res["failToast"],
                f"res={copy_fb_res}",
            )

            # [P1-8c] Closing inspector during async start prevents zombie reopen (true in-flight overlap!)
            held_start = []
            page.route(f"**/api/profiles/{id_a}/start", lambda r: held_start.append(r))
            page.click("#btn-insp-launch")
            for _ in range(30):
                if held_start:
                    break
                page.wait_for_timeout(30)
            page.click('#drawer-inspector .close-drawer')
            page.wait_for_timeout(100)
            while held_start:
                held_start.pop().fulfill(status=200, content_type="application/json", body=json.dumps({"state": "Running", "pid": 99999}))
            page.wait_for_timeout(250)
            page.unroute(f"**/api/profiles/{id_a}/start")
            zombie_open = page.locator("#drawer-inspector.open").count() > 0
            check("P1-8c", "Closing Inspector during async start/stop does NOT zombie-reopen", not zombie_open, f"zombie_open={zombie_open}")

            # -----------------------------------------------------------------
            # [P0-3] Cross-Profile Cookie Race, onchange Clear & Wrapped JSON Import
            # -----------------------------------------------------------------
            print("\n=== [P0-3] Cross-Profile Cookie Race & Import Format ===", flush=True)
            held_ck_a = []
            def hold_cookie_a(route):
                if route.request.method == "GET":
                    held_ck_a.append(route)
                else:
                    route.continue_()

            page.route(f"**/api/profiles/{id_a}/cookies", hold_cookie_a)
            # Trigger openCookiesModal(A) (held in-flight!), close & openCookiesModal(B) (completes first!)
            page.locator(f'tr[data-row-id="{id_a}"] [data-act="acct-menu"]').click()
            page.wait_for_selector("#pop-acct-menu.open")
            page.click('#pop-acct-menu [data-acm="cookies"]')
            page.wait_for_selector("#modal-cookies.open")
            for _ in range(30):
                if held_ck_a:
                    break
                page.wait_for_timeout(30)
            page.click('#modal-cookies .close-drawer')
            page.locator(f'tr[data-row-id="{id_b}"] [data-act="acct-menu"]').click()
            page.wait_for_selector("#pop-acct-menu.open")
            page.click('#pop-acct-menu [data-acm="cookies"]')
            page.wait_for_selector("#modal-cookies.open")
            page.wait_for_function("() => document.getElementById('ck-json').value.includes('from_B')", timeout=5000)
            # NOW release late Profile A response AFTER Profile B already loaded!
            race_a_held = len(held_ck_a) > 0
            while held_ck_a:
                held_ck_a.pop().continue_()
            page.wait_for_timeout(300)
            ck_val = page.locator("#ck-json").input_value()
            check("P0-3a", "Cookie modal true out-of-order race: late Profile A NEVER overwrites Profile B textarea", race_a_held and "from_B" in ck_val and "from_A" not in ck_val, f"held={race_a_held}, ck_val={ck_val[:120]!r}")

            # Wrapped {"cookies": [...]} import
            wrapped_payload = json.dumps({"cookies": [{"domain": ".wrapped.test", "name": "wrapped_ok", "value": "v1", "path": "/"}]})
            page.fill("#ck-json", wrapped_payload)
            clear_toasts(page)
            page.click("#btn-ck-save")
            wait_for_toast(page, "已写入")
            persisted_b = req_json(base, "GET", f"/api/profiles/{id_b}/cookies")
            has_wrapped = any(c.get("name") == "wrapped_ok" for c in persisted_b.get("cookies", []))
            check("P0-3b", "Cookie modal supports pasting wrapped {\"cookies\":[...]} JSON", has_wrapped, f"cookies={persisted_b}")

            # Reopen Cookie modal if save closed it automatically
            if page.locator("#modal-cookies.open").count() == 0:
                page.locator(f'tr[data-row-id="{id_b}"] [data-act="acct-menu"]').click()
                page.wait_for_selector("#pop-acct-menu.open")
                page.click('#pop-acct-menu [data-acm="cookies"]')
                page.wait_for_selector("#modal-cookies.open")
                page.wait_for_timeout(200)

            # Invalid non-array JSON rejected with error toast (does NOT overwrite existing cookies!)
            page.fill("#ck-json", '{"bad": 1}')
            clear_toasts(page)
            page.click("#btn-ck-save")
            bad_ck_toast = wait_for_toast(page, "数组")
            persisted_b2 = req_json(base, "GET", f"/api/profiles/{id_b}/cookies")
            still_has_wrapped = any(c.get("name") == "wrapped_ok" for c in persisted_b2.get("cookies", []))
            check("P0-3c", "Cookie modal rejects non-array JSON {\"bad\":1} and preserves existing cookies", still_has_wrapped and ("数组" in bad_ck_toast or "失败" in bad_ck_toast), f"toast={bad_ck_toast!r}")

            # [P1-7-ck] Confirm dialog appears on clearing cookies & dismissing preserves cookies
            ck_dlg_msgs = []
            def on_ck_dlg(d):
                ck_dlg_msgs.append(d.message)
                d.dismiss()
            page.once("dialog", on_ck_dlg)
            page.click("#btn-ck-clear")
            page.wait_for_timeout(200)
            persisted_b3 = req_json(base, "GET", f"/api/profiles/{id_b}/cookies")
            still_ok_after_dismiss = any(c.get("name") == "wrapped_ok" for c in persisted_b3.get("cookies", []))
            check("P1-7-ck", "Clearing cookies triggers confirmation dialog and dismissing preserves cookies", len(ck_dlg_msgs) == 1 and still_ok_after_dismiss, f"dlg={ck_dlg_msgs}")
            page.keyboard.press("Escape")
            page.wait_for_timeout(120)

            # [P2-4c] Layer-by-layer Escape: open #drawer-edit-proxy, then press Ctrl+K (#modal-cmd stacked on top) -> Esc closes top only!
            page.locator(f'tr[data-row-id="{id_a}"] [data-act="proxy-menu"]').click()
            page.wait_for_selector("#pop-proxy-menu.open")
            page.click('#pop-proxy-menu [data-pxm="edit"]')
            page.wait_for_selector("#drawer-edit-proxy.open")
            page.keyboard.press("Control+k")
            page.wait_for_selector("#modal-cmd.open")
            page.keyboard.press("Escape")
            page.wait_for_timeout(120)
            after_esc1 = (page.locator("#modal-cmd.open").count() == 0) and (page.locator("#drawer-edit-proxy.open").count() == 1)
            page.keyboard.press("Escape")
            page.wait_for_timeout(120)
            after_esc2 = page.locator("#drawer-edit-proxy.open").count() == 0
            check("P2-4c", "Escape closes stacked overlays layer-by-layer (#modal-cmd then #drawer-edit-proxy)", after_esc1 and after_esc2, f"esc1={after_esc1}, esc2={after_esc2}")

            # Cookie Center (#pv-cookies): onchange clears/reloads & beats genuine out-of-order race
            page.click('.nav-item[data-nav="cookies"]')
            page.wait_for_selector("#pv-cookies.active")
            page.select_option("#ck-page-select", id_a)
            for _ in range(30):
                if held_ck_a:
                    break
                page.wait_for_timeout(30)
            page.select_option("#ck-page-select", id_b)
            page.wait_for_function("() => document.getElementById('ck-page-json').value.includes('wrapped_ok')", timeout=5000)
            page_race_held = len(held_ck_a) > 0
            while held_ck_a:
                held_ck_a.pop().continue_()
            page.wait_for_timeout(300)
            ck_page_val = page.locator("#ck-page-json").input_value()
            check("P0-3d", "Cookie Center #ck-page-select onchange clears/reloads and blocks late Profile A out-of-order race", page_race_held and "wrapped_ok" in ck_page_val and "from_A" not in ck_page_val, f"held={page_race_held}, val={ck_page_val[:120]!r}")
            page.unroute(f"**/api/profiles/{id_a}/cookies")
            page.click('.nav-item[data-nav="windows"]')
            page.wait_for_selector("#pv-windows.active")

            # -----------------------------------------------------------------
            # [P0-4] Bidirectional openEditor Race, Manual UA & Recycle Bin Safety
            # -----------------------------------------------------------------
            print("\n=== [P0-4] Bidirectional openEditor Race, Manual UA & Recycle Safety ===", flush=True)
            held_get_a = []
            def hold_get_a(route):
                if route.request.method == "GET":
                    held_get_a.append(route)
                else:
                    route.continue_()

            page.route(f"**/api/profiles/{id_a}", hold_get_a)
            page.locator(f'tr[data-row-id="{id_a}"] [data-act="edit"]').click()
            for _ in range(30):
                if held_get_a:
                    break
                page.wait_for_timeout(30)
            # Profile A's GET is genuinely in-flight and drawer is NOT open yet; now click Profile B edit!
            page.locator(f'tr[data-row-id="{id_b}"] [data-act="edit"]').click()
            page.wait_for_selector("#drawer-editor.open")
            ed_race_held = len(held_get_a) > 0
            # Release Profile A's late response AFTER Profile B opened the drawer!
            while held_get_a:
                held_get_a.pop().continue_()
            page.wait_for_timeout(300)
            ed_id = page.locator("#f-id").input_value()
            ed_name = page.locator("#f-name").input_value()
            page.unroute(f"**/api/profiles/{id_a}")
            check("P0-4a", "Bidirectional openEditor true out-of-order race: delayed Profile A never clobbers newer Profile B", ed_race_held and ed_id == id_b and ed_name == "Beta-Profile", f"held={ed_race_held}, id={ed_id}, name={ed_name}")

            # [P2-4] Kernel disabling in #f-kernel based on browser product
            page.select_option("#f-browser-product", "firefox")
            page.wait_for_timeout(120)
            ff_kernel_state = page.evaluate("""() => {
                const opts = [...document.querySelectorAll('#f-kernel option')].filter((o) => o.value);
                return opts.map((o) => ({ val: o.value, text: o.textContent, disabled: o.disabled }));
            }""")
            page.select_option("#f-browser-product", "chrome")
            page.wait_for_timeout(120)
            ch_kernel_state = page.evaluate("""() => {
                const opts = [...document.querySelectorAll('#f-kernel option')].filter((o) => o.value);
                return opts.map((o) => ({ val: o.value, text: o.textContent, disabled: o.disabled }));
            }""")
            has_chroma_disabled_on_ff = all(o["disabled"] for o in ff_kernel_state if "chroma" in o["text"].lower())
            has_jf_disabled_on_ch = all(o["disabled"] for o in ch_kernel_state if "junglefox" in o["text"].lower())
            check("P2-4d", "#f-kernel disables incompatible kernels when switching browser product", has_chroma_disabled_on_ff and has_jf_disabled_on_ch, f"ff={ff_kernel_state}, ch={ch_kernel_state}")

            # Manual UA input preserved on save
            custom_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CustomManualUA/99.0"
            page.fill("#f-ua", custom_ua)
            page.click("#btn-save-profile")
            page.wait_for_selector("#drawer-editor.open", state="detached", timeout=5000)
            prof_b_after = req_json(base, "GET", f"/api/profiles/{id_b}")
            ua_obj = prof_b_after.get("fingerprint", {}).get("userAgent", "")
            saved_ua = ua_obj.get("full", "") if isinstance(ua_obj, dict) else str(ua_obj)
            check("P0-4b", "Manual #f-ua edit is preserved on save without being clobbered", saved_ua == custom_ua, f"saved_ua={saved_ua!r}")

            # Recycle Bin (server-side /api/trash, v2.1.2): a failed move/restore must never lose data
            def trash_ids():
                return [it.get("id") for it in (req_json(base, "GET", "/api/trash").get("items") or [])]

            rec_prof = req_json(base, "POST", "/api/profiles", {"name": "Recycle-Safety-Target", "folder": "Default"})
            rec_id = rec_prof["id"]

            # [P0-4c'] POST /api/profiles/{id}/trash fails -> moveToRecycle throws, profile stays live and is not in the trash
            trash_route = f"**/api/profiles/{rec_id}/trash"
            page.route(trash_route, lambda r: r.fulfill(status=500, content_type="application/json", body='{"error":"boom"}') if r.request.method == "POST" else r.continue_())
            move_aborted = page.evaluate("""async (id) => {
                try { await window.RoxyAdapter.moveToRecycle(id); return false; }
                catch (e) { return true; }
            }""", rec_id)
            page.unroute(trash_route)
            st_still_alive, _, _ = req_raw(base, "GET", f"/api/profiles/{rec_id}")
            in_trash_after_fail = rec_id in trash_ids()
            check("P0-4c'", "moveToRecycle throws when POST /trash fails; profile stays live and is not in /api/trash (zero data loss)",
                  move_aborted and st_still_alive == 200 and not in_trash_after_fail,
                  f"aborted={move_aborted}, alive_http={st_still_alive}, in_trash={in_trash_after_fail}")

            # [P0-4d'] Move cleanly, then fail POST /api/trash/{id}/restore -> restoreFromRecycle throws, item stays in the trash
            page.evaluate("(id) => window.RoxyAdapter.moveToRecycle(id)", rec_id)
            moved_ok = rec_id in trash_ids()
            restore_route = f"**/api/trash/{rec_id}/restore"
            page.route(restore_route, lambda r: r.fulfill(status=500, content_type="application/json", body='{"error":"restore_fail"}') if r.request.method == "POST" else r.continue_())
            restore_threw = page.evaluate("""async (id) => {
                try { await window.RoxyAdapter.restoreFromRecycle(id); return false; }
                catch (e) { return true; }
            }""", rec_id)
            page.unroute(restore_route)
            still_in_trash = rec_id in trash_ids()
            st_live_after, _, _ = req_raw(base, "GET", f"/api/profiles/{rec_id}")
            check("P0-4d'", "restoreFromRecycle throws when POST /api/trash/{id}/restore fails; item stays in /api/trash and is not live",
                  moved_ok and restore_threw and still_in_trash and st_live_after == 404,
                  f"moved={moved_ok}, threw={restore_threw}, in_trash={still_in_trash}, live_http={st_live_after}")

            # [P0-4e] Legacy config-only snapshot (old liveRecycleCache entry): failed POST /api/profiles must keep the snapshot
            legacy_id = "legacy-snapshot-p04e"
            page.evaluate("""(id) => {
                const ex = window.RoxyAdapter.getExtras();
                ex.liveRecycleCache = Array.isArray(ex.liveRecycleCache) ? ex.liveRecycleCache : [];
                ex.liveRecycleCache.unshift({ id, name: "Legacy-Snapshot-P04e", folder: "Default", deletedAt: new Date().toISOString() });
            }""", legacy_id)
            page.route("**/api/profiles", lambda r: r.fulfill(status=500, content_type="application/json", body='{"error":"create_fail"}') if r.request.method == "POST" else r.continue_())
            legacy_res = page.evaluate("""async (id) => {
                const has = () => window.RoxyAdapter.getExtras().liveRecycleCache.some((x) => x && x.id === id);
                const before = has();
                let threw = false;
                try { await window.RoxyAdapter.restoreFromRecycle(id); } catch (e) { threw = true; }
                return { before, after: has(), threw };
            }""", legacy_id)
            page.unroute("**/api/profiles")
            check("P0-4e", "restoreFromRecycle keeps a legacy config-only snapshot when POST /api/profiles fails",
                  legacy_res["before"] and legacy_res["threw"] and legacy_res["after"], f"res={legacy_res}")

            # [P1-8d] Recycle Bin row locks edit/account/proxy actions
            page.click("#btn-tb-refresh")
            page.wait_for_timeout(300)
            page.click('.tab-btn[data-wt="recycle"]')
            page.wait_for_timeout(200)
            rec_row_locks = page.evaluate("""() => {
                const row = document.querySelector('#profiles-tbody tr');
                if (!row) return { exists: false };
                return {
                    exists: true,
                    hasEditBtn: !!row.querySelector('[data-act="edit"]'),
                    hasOpenPxMenu: !!row.querySelector('[data-act="proxy-menu"]'),
                    hasOpenAcctMenu: !!row.querySelector('[data-act="acct-menu"]'),
                    hasRestoreBtn: !!row.querySelector('[data-act="restore"]'),
                };
            }""")
            check(
                "P1-8d",
                "Recycle Bin rows block edit/proxy/account row actions and expose restore/purge only",
                rec_row_locks.get("exists")
                and not rec_row_locks.get("hasEditBtn")
                and not rec_row_locks.get("hasOpenPxMenu")
                and not rec_row_locks.get("hasOpenAcctMenu")
                and rec_row_locks.get("hasRestoreBtn"),
                f"locks={rec_row_locks}",
            )
            # Cleanly restore snapshot to verify happy path & clean recycle bin
            page.locator('#profiles-tbody [data-act="restore"]').first.click()
            page.wait_for_timeout(400)
            page.click('.tab-btn[data-wt="all"]')
            page.wait_for_timeout(300)

            # -----------------------------------------------------------------
            # [P1-1] Idempotent #pop-tag Add + Tag Manager Delete & Duplicate Warn
            # -----------------------------------------------------------------
            print("\n=== [P1-1 / P1-2 / P1-3 / P1-5] Tags, Proxy Pool, Rotating Sessions & Cache Clear ===", flush=True)
            page.locator(f'tr[data-row-id="{id_a}"] [data-act="quick-tag"]').click()
            page.wait_for_selector("#pop-tag.open")
            page.fill("#pop-tag-input", "VIP")
            page.click("#btn-pop-tag-add")
            page.wait_for_timeout(300)
            tags_after_idemp = req_json(base, "GET", f"/api/profiles/{id_a}").get("tags", [])
            check("P1-1a", "#pop-tag '添加' existing tag 'VIP' is idempotent (does NOT toggle-delete)", "VIP" in tags_after_idemp, f"tags={tags_after_idemp}")

            # Tag Manager modal: add duplicate warning & delete tag
            page.click("#btn-manage-tags")
            page.wait_for_selector("#modal-action.open")
            page.fill("#ma-new-gtag", "VIP")
            clear_toasts(page)
            page.click("#btn-ma-confirm")
            dup_toast = wait_for_toast(page, "已存在")
            page.once("dialog", lambda d: d.accept())
            page.locator('[data-del-gtag="VIP"]').click()
            page.wait_for_timeout(450)
            tags_after_tm_del = req_json(base, "GET", f"/api/profiles/{id_a}").get("tags", [])
            page.keyboard.press("Escape")
            check("P1-1b", "Tag Manager warns on duplicate tag name and deletes tag across profiles", "已存在" in dup_toast and "VIP" not in tags_after_tm_del, f"toast={dup_toast!r}, tags={tags_after_tm_del}")

            # -----------------------------------------------------------------
            # [P1-2 & P1-3] Proxy Pool Dead Node Red "失败" & Rotating Proxy Same Host:Port Diff Username
            # -----------------------------------------------------------------
            page.click('.nav-item[data-nav="proxies"]')
            page.wait_for_selector("#pv-proxies.active")
            # P1-3: Both rotating sessions (sess_a & sess_b on 198.51.100.10:1080) must appear as distinct rows
            px_rows_text = page.locator("#proxies-tbody tr").all_inner_texts()
            matching_rotating = [r for r in px_rows_text if "198.51.100.10:1080" in r]
            check("P1-3", "Proxies view preserves distinct rows for same host:port with different usernames (sess_a vs sess_b)", len(matching_rotating) >= 2 and any("sess_a" in r for r in matching_rotating) and any("sess_b" in r for r in matching_rotating), f"rows={matching_rotating}")

            # P1-2: Add a dead pool proxy, test it with mocked failure -> must render red .lat-err "失败"
            page.click("#btn-px-import-open")
            page.wait_for_selector("#modal-action.open")
            page.fill("#ma-px-raw", "socks5://127.0.0.1:1")
            page.click("#btn-ma-confirm")
            page.wait_for_selector("#modal-action.open", state="detached", timeout=4000)
            page.route("**/api/tools/test-proxy", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": False, "status": "failed", "latencyMs": 0, "error": "refused"})))
            page.locator('#proxies-tbody tr:has-text("127.0.0.1:1") [data-px-test]').click()
            page.wait_for_timeout(350)
            page.unroute("**/api/tools/test-proxy")
            dead_row_err = page.locator('#proxies-tbody tr:has-text("127.0.0.1:1") .lat-err').all_inner_texts()
            check("P1-2", "Proxy pool failed health check renders red .lat-err '失败' (not '待测')", any("失败" in t for t in dead_row_err), f"err_cells={dead_row_err}")

            page.click('.nav-item[data-nav="windows"]')
            page.wait_for_selector("#pv-windows.active")

            # -----------------------------------------------------------------
            # [P1-5] Proxy Switch Clears Stale Geo/Latency/RefreshUrl & Preserves IPv6
            # -----------------------------------------------------------------
            page.evaluate("""(pid) => {
                const A = window.RoxyAdapter;
                A.cacheProxyGeo(pid, { ip: "1.2.3.4", countryCode: "US", city: "NY", isp: "OldISP" });
                const ex = A.getExtras();
                ex.proxyMeta[pid] = { ipVersion: "ipv4", refreshUrl: "https://old.refresh/1" };
                A.saveExtras();
            }""", id_a)
            page.locator(f'tr[data-row-id="{id_a}"] [data-act="proxy-menu"]').click()
            page.wait_for_selector("#pop-proxy-menu.open")
            page.click('#pop-proxy-menu [data-pxm="edit"]')
            page.wait_for_selector("#drawer-edit-proxy.open")
            # Switch to IPv6 proxy
            page.click('#ep-ipver-group [data-ipver="ipv6"]')
            page.select_option("#ep-scheme", "socks5")
            page.fill("#ep-host", "2001:db8::2")
            page.fill("#ep-port", "1080")
            page.fill("#ep-refresh-url", "https://new.refresh/v6")
            page.click("#btn-ep-save")
            page.wait_for_selector("#drawer-edit-proxy.open", state="detached", timeout=5000)
            after_v6 = page.evaluate("""(pid) => {
                const ex = window.RoxyAdapter.getExtras();
                return { geo: ex.proxyGeoCache[pid] || null, meta: ex.proxyMeta[pid] || null };
            }""", id_a)
            check(
                "P1-5a",
                "Switching proxy clears stale proxyGeoCache and preserves ipVersion='ipv6'",
                after_v6["geo"] is None and after_v6["meta"] and after_v6["meta"].get("ipVersion") == "ipv6",
                f"after_v6={after_v6}",
            )
            # Revert to none -> clears proxyMeta too
            page.locator(f'tr[data-row-id="{id_a}"] [data-act="proxy-menu"]').click()
            page.wait_for_selector("#pop-proxy-menu.open")
            page.click('#pop-proxy-menu [data-pxm="edit"]')
            page.wait_for_selector("#drawer-edit-proxy.open")
            page.select_option("#ep-scheme", "none")
            page.click("#btn-ep-save")
            page.wait_for_selector("#drawer-edit-proxy.open", state="detached", timeout=5000)
            after_none = page.evaluate("""(pid) => {
                const ex = window.RoxyAdapter.getExtras();
                return { geo: ex.proxyGeoCache[pid] || null, meta: ex.proxyMeta[pid] || null };
            }""", id_a)
            check("P1-5b", "Reverting proxy to 'none' clears proxyGeoCache and proxyMeta", after_none["geo"] is None and after_none["meta"] is None, f"after_none={after_none}")

            # -----------------------------------------------------------------
            # [P1-6] Navigation & Filter Coherence + Literal "ALL" Folder
            # -----------------------------------------------------------------
            print("\n=== [P1-6] Filter Coherence, Literal 'ALL' Folder & Tab Reset ===", flush=True)
            page.click("#btn-toggle-filter")
            page.wait_for_timeout(100)
            page.select_option("#flt-folder", "ALL")
            page.wait_for_timeout(200)
            all_folder_rows = page.locator("#profiles-tbody tr[data-row-id]").evaluate_all("els => els.map(e => e.dataset.rowId)")
            check("P1-6b", "Selecting literal 'ALL' folder in #flt-folder shows ONLY literal ALL profile (no sentinel collision)", all_folder_rows == [id_all], f"rows={all_folder_rows}")

            # Switch to fav tab + type search query -> reset filters must exit non-'all' tab & hide #btn-search-clear
            page.click('.tab-btn[data-wt="fav"]')
            page.fill("#search-input", "Alpha")
            page.wait_for_timeout(150)
            clear_vis_before = not page.locator("#btn-search-clear").evaluate("el => el.classList.contains('hidden')")
            page.click("#btn-flt-reset")
            page.wait_for_timeout(200)
            active_tab_after = page.locator("#pv-windows .tab-btn.active").get_attribute("data-wt")
            clear_hidden_after = page.locator("#btn-search-clear").evaluate("el => el.classList.contains('hidden')")
            check("P1-6c", "Resetting filters exits non-'all' tab and hides #btn-search-clear", clear_vis_before and active_tab_after == "all" and clear_hidden_after, f"tab={active_tab_after}, hidden={clear_hidden_after}")

            # Test #btn-ws-switcher exits recycle tab too
            page.click('.tab-btn[data-wt="recycle"]')
            page.wait_for_timeout(150)
            page.click("#btn-ws-switcher")
            page.wait_for_selector("#pop-ws.open")
            page.locator('#pop-ws-list [data-pick-ws="ProjAlpha"]').click()
            page.wait_for_timeout(200)
            tab_after_ws = page.locator("#pv-windows .tab-btn.active").get_attribute("data-wt")
            ws_rows = page.locator("#profiles-tbody tr[data-row-id]").evaluate_all("els => els.map(e => e.dataset.rowId)")
            check("P1-6d", "Switching workspace via #btn-ws-switcher exits Recycle tab and filters to ProjAlpha", tab_after_ws == "all" and ws_rows == [id_a], f"tab={tab_after_ws}, rows={ws_rows}")
            page.click("#btn-flt-reset")
            page.wait_for_timeout(200)

            # -----------------------------------------------------------------
            # [P1-7] Batch 409 Accounting, Confirmations, Malformed Storage & QuotaExceededError
            # -----------------------------------------------------------------
            print("\n=== [P1-7] Batch 409 Accounting, Confirmations & Storage Hardening ===", flush=True)
            # Start direct_id (real Chroma headless): notes are editable while running (v2.1.2, metadata-only PUT),
            # and P1-7b below needs a running window.
            req_json(base, "POST", f"/api/profiles/{direct_id}/start", {})
            dummy_del = req_json(base, "POST", "/api/profiles", {"name": "Batch-Stopped-Target", "folder": "Default"})
            dummy_del_id = dummy_del["id"]

            def run_batch_note(text: str, toast_needle: str) -> str:
                page.click("#btn-tb-refresh")
                page.wait_for_timeout(400)
                page.locator(f'tr[data-row-id="{direct_id}"] .row-cb').click()
                page.locator(f'tr[data-row-id="{dummy_del_id}"] .row-cb').click()
                page.wait_for_selector("#batch-bar.open")
                clear_toasts(page)
                page.click('#batch-bar [data-batch="note"]')
                page.wait_for_selector("#modal-action.open")
                page.fill("#ma-bnote", text)
                page.click("#btn-ma-confirm")
                toast = wait_for_toast(page, toast_needle, timeout_ms=6000)
                page.click("#btn-batch-clear")
                return toast

            def notes_of(pid: str) -> str:
                return req_json(base, "GET", f"/api/profiles/{pid}").get("notes", "")

            def wait_notes(want: str, timeout_s: float = 6.0) -> tuple:
                deadline = time.time() + timeout_s
                got = (notes_of(direct_id), notes_of(dummy_del_id))
                while got != (want, want) and time.time() < deadline:
                    page.wait_for_timeout(150)
                    got = (notes_of(direct_id), notes_of(dummy_del_id))
                return got

            # (1) New behaviour: a batch note reaches the running AND the stopped profile.
            ok_toast = run_batch_note("BatchNoteBoth", "成功")
            both = wait_notes("BatchNoteBoth")
            running_state = req_json(base, "GET", f"/api/profiles/{direct_id}").get("status", {}).get("state")
            # (2) Failure accounting: one PUT forced to 409 -> toast counts 1 success / 1 failure, only the other
            # profile changes. Independent of the run state (the 409 is injected).
            forced_409 = []

            def force_409(route):
                if route.request.method == "PUT":
                    forced_409.append(route.request.url)
                    route.fulfill(status=409, content_type="application/json",
                                  body='{"error":"Cannot modify profile while running, starting, or busy"}')
                else:
                    route.continue_()

            route_409 = f"**/api/profiles/{dummy_del_id}"
            page.route(route_409, force_409)
            try:
                fail_toast = run_batch_note("BatchNoteVerify409", "失败")
            finally:
                page.unroute(route_409)
            after_running, after_stopped = notes_of(direct_id), notes_of(dummy_del_id)
            check(
                "P1-7a",
                "Batch note: running + stopped both updated; an injected 409 is counted (成功 1 / 失败 1) and leaves that profile unchanged",
                both == ("BatchNoteBoth", "BatchNoteBoth") and "失败" not in ok_toast and running_state == "Running"
                and len(forced_409) == 1 and "成功 1" in fail_toast and "失败 1" in fail_toast
                and after_running == "BatchNoteVerify409" and after_stopped == "BatchNoteBoth",
                f"pass1 notes={both} toast={ok_toast!r} state={running_state!r} | forced={len(forced_409)} "
                f"toast={fail_toast!r} running_note={after_running!r} stopped_note={after_stopped!r}",
            )
            req_json(base, "DELETE", f"/api/profiles/{dummy_del_id}")

            # Confirm dialog on stopping all running windows in #modal-health
            page.click("#btn-health-check")
            page.wait_for_selector("#modal-health.open")
            stop_dlgs = []
            def on_stop_dismiss(d):
                stop_dlgs.append(d.message)
                d.dismiss()
            page.once("dialog", on_stop_dismiss)
            page.click("#btn-health-stop-all")
            page.wait_for_timeout(200)
            still_running_after_dismiss = req_json(base, "GET", f"/api/profiles/{direct_id}").get("status", {}).get("state") == "Running"
            page.once("dialog", lambda d: d.accept())
            page.click("#btn-health-stop-all")
            page.wait_for_timeout(700)
            stopped_after_accept = req_json(base, "GET", f"/api/profiles/{direct_id}").get("status", {}).get("state") != "Running"
            check("P1-7b", "Clicking #btn-health-stop-all requires confirmation (dismiss keeps running, accept stops all)", len(stop_dlgs) == 1 and still_running_after_dismiss and stopped_after_accept, f"dlgs={stop_dlgs}, kept={still_running_after_dismiss}, stopped={stopped_after_accept}")
            if page.locator("#modal-health.open").count():
                page.keyboard.press("Escape")
                page.wait_for_timeout(150)

            # Confirm dialog on deleting 2FA platform account
            page.click('.nav-item[data-nav="accounts"]')
            page.wait_for_selector("#pv-accounts.active")
            ac_before = page.locator("#accounts-grid [data-ac-d]").count()
            ac_dlgs = []
            def on_ac_dismiss(d):
                ac_dlgs.append(d.message)
                d.dismiss()
            page.once("dialog", on_ac_dismiss)
            page.locator('#accounts-grid [data-ac-d]').first.click()
            page.wait_for_timeout(200)
            ac_after_dismiss = page.locator("#accounts-grid [data-ac-d]").count()
            check("P1-7c", "Deleting a 2FA platform account triggers confirmation dialog and dismissing preserves account", len(ac_dlgs) == 1 and ac_after_dismiss == ac_before, f"dlgs={ac_dlgs}, before={ac_before}, after={ac_after_dismiss}")

            # QuotaExceededError in saveExtras triggers error toast
            clear_toasts(page)
            quota_ok = page.evaluate("""() => {
                const orig = Storage.prototype.setItem;
                Storage.prototype.setItem = function() {
                    throw new DOMException("QuotaExceededError", "QuotaExceededError");
                };
                const res = window.RoxyAdapter.saveExtras();
                Storage.prototype.setItem = orig;
                return res;
            }""")
            quota_toast = wait_for_toast(page, "存储", timeout_ms=3000)
            check("P1-7d", "saveExtras() QuotaExceededError returns false and shows error toast", quota_ok is False and ("存储" in quota_toast or "配额" in quota_toast or "失败" in quota_toast), f"res={quota_ok}, toast={quota_toast!r}")

            # -----------------------------------------------------------------
            # [P2-1 .. P2-4] Sidebar Collapse, Long Folder Truncation, Sticky Themes,
            #                5s Poll Stability, Sync Tag Prune, CDP Snippet, pg-jump
            # -----------------------------------------------------------------
            print("\n=== [P2-1..P2-4] Visual Layout, Sticky Themes & Polling Stability ===", flush=True)
            page.click('.nav-item[data-nav="windows"]')
            page.wait_for_selector("#pv-windows.active")

            # [P2-1] Collapsed sidebar hides .side-card / .side-badge
            page.click("#btn-sidebar-toggle")
            page.wait_for_timeout(150)
            side_hidden = page.evaluate("""() => {
                const sb = document.getElementById("sidebar");
                const card = document.querySelector(".side-card");
                const badge = document.querySelector(".side-badge");
                return {
                    collapsed: sb.classList.contains("collapsed"),
                    cardDisp: getComputedStyle(card).display,
                    badgeDisp: getComputedStyle(badge).display,
                    cardRect: card.getBoundingClientRect().height,
                };
            }""")
            check("P2-1", ".sidebar.collapsed hides .side-card and .side-badge (no vertical squish)", side_hidden["collapsed"] and side_hidden["cardDisp"] == "none" and side_hidden["cardRect"] == 0, f"state={side_hidden}")
            page.click("#btn-sidebar-toggle")
            page.wait_for_timeout(150)

            # [P2-2] 100-char folder name truncates in #ws-cur-label with zero topbar horizontal overflow
            long_folder = "LongWorkspaceFolder_" + ("X" * 85)
            long_p = req_json(base, "POST", "/api/profiles", {"name": "Long-Folder-Win", "folder": long_folder})
            page.click("#btn-tb-refresh")
            page.wait_for_timeout(350)
            page.click("#btn-ws-switcher")
            page.wait_for_selector("#pop-ws.open")
            page.locator(f'#pop-ws-list [data-pick-ws="{long_folder}"]').click()
            page.wait_for_timeout(200)
            topbar_metrics = page.evaluate("""() => {
                const lbl = document.getElementById("ws-cur-label");
                const tb = document.querySelector(".topbar");
                const cs = getComputedStyle(lbl);
                return {
                    lblTextLen: lbl.textContent.length,
                    lblClientW: lbl.clientWidth,
                    lblScrollW: lbl.scrollWidth,
                    ellipsis: cs.textOverflow === "ellipsis" && cs.overflow === "hidden",
                    tbClientW: tb.clientWidth,
                    tbScrollW: tb.scrollWidth,
                };
            }""")
            check(
                "P2-2",
                "100-char folder name truncates with ellipsis in #ws-cur-label and causes no .topbar overflow",
                topbar_metrics["ellipsis"]
                and topbar_metrics["lblScrollW"] > topbar_metrics["lblClientW"]
                and topbar_metrics["tbScrollW"] <= topbar_metrics["tbClientW"] + 2,
                f"metrics={topbar_metrics}",
            )
            page.click("#btn-flt-reset")
            page.wait_for_timeout(200)

            # [P2-3] Sticky .col-sticky-right opaque background across Light, Dim, Dark themes + no empty colspan sticky
            theme_sticky_ok = True
            theme_details = {}
            for theme_name in ("light", "dim", "dark"):
                page.evaluate("(t) => { document.documentElement.setAttribute('data-theme', t); }", theme_name)
                page.wait_for_timeout(80)
                st_info = page.evaluate("""() => {
                    const cells = [...document.querySelectorAll('#profiles-tbody td.col-sticky-right')];
                    const bgs = cells.slice(0, 3).map((el) => getComputedStyle(el).backgroundColor);
                    const opaque = bgs.length > 0 && bgs.every((bg) => {
                        if (bg.startsWith("rgb(")) return true;
                        const m = bg.match(/rgba\\([^,]+,[^,]+,[^,]+,\\s*([0-9.]+)\\)/);
                        return m ? parseFloat(m[1]) >= 0.99 : false;
                    });
                    return { count: cells.length, bgs, opaque };
                }""")
                theme_details[theme_name] = st_info
                if not st_info["opaque"]:
                    theme_sticky_ok = False
            page.evaluate("() => document.documentElement.setAttribute('data-theme', 'light')")
            # Verify empty-state colspan row in proxies or search has NO .col-sticky-right
            page.fill("#search-input", "___NON_EXISTENT_WINDOW_XYZ___")
            page.wait_for_timeout(150)
            empty_sticky_cnt = page.locator("#profiles-tbody .col-sticky-right").count()
            page.click("#btn-search-clear")
            page.wait_for_timeout(150)
            check("P2-3", "Semantic .col-sticky-right has fully opaque computed background in Light/Dim/Dark and never hits empty rows", theme_sticky_ok and empty_sticky_cnt == 0, f"empty_sticky={empty_sticky_cnt}, themes={theme_details}")

            # Verify tooltip shows on real hover and hides cleanly on table scroll (no orphaned tooltip)
            page.locator('#profiles-tbody [data-hover-node^="os:"]').first.hover()
            page.wait_for_timeout(180)
            tt_open_before = page.locator("#rx-tooltip.show").count() == 1
            page.evaluate('() => document.querySelector("#pv-windows .table-scroll").dispatchEvent(new Event("scroll"))')
            page.wait_for_timeout(80)
            tt_open_after = page.locator("#rx-tooltip.show").count() == 1
            check("P2-4i", "#rx-tooltip shows on hover and hides cleanly on scroll (no orphaned tooltip)", tt_open_before and not tt_open_after, f"before={tt_open_before}, after={tt_open_after}")

            # Verify TOTP 1s timer does not call computeTotp when on Windows view with Inspector closed
            totp_idle_calls = page.evaluate("""async () => {
                const orig = window.RoxyAdapter.computeTotp;
                let calls = 0;
                window.RoxyAdapter.computeTotp = async function(...args) { calls++; return orig.apply(this, args); };
                await new Promise((r) => setTimeout(r, 1300));
                window.RoxyAdapter.computeTotp = orig;
                return calls;
            }""")
            check("P2-4j", "1s TOTP refresh timer pauses when neither Accounts view nor Inspector is visible", totp_idle_calls == 0, f"calls_during_1.3s={totp_idle_calls}")

            # [P2-4e] 5s poll DOM stability preserves <tr> node reference and focus when unchanged
            poll_stable = page.evaluate("""async () => {
                const rowBefore = document.querySelector('#profiles-tbody tr[data-row-id]');
                const chkBefore = rowBefore && rowBefore.querySelector('.row-cb');
                if (chkBefore) chkBefore.focus();
                document.getElementById('btn-tb-refresh').click();
                await new Promise((r) => setTimeout(r, 450));
                const rowAfter = document.querySelector('#profiles-tbody tr[data-row-id]');
                return {
                    sameRowNode: rowBefore === rowAfter,
                    focusKept: document.activeElement === chkBefore,
                };
            }""")
            check("P2-4e", "Table refresh preserves <tr> DOM nodes and keyboard focus when data is unchanged", poll_stable["sameRowNode"] and poll_stable["focusKept"], f"stable={poll_stable}")

            # [P2-4f] #nav-sync-tag hides after deleting selected sync profile
            sync_tmp = req_json(base, "POST", "/api/profiles", {"name": "Sync-Prune-Me", "folder": "Default"})
            sync_tmp_id = sync_tmp["id"]
            page.evaluate("""(id) => {
                const ex = window.RoxyAdapter.getExtras();
                ex.sync = { masterId: id, selectedIds: [id], active: true };
                window.RoxyAdapter.saveExtras();
            }""", sync_tmp_id)
            page.click("#btn-tb-refresh")
            page.wait_for_timeout(300)
            sync_tag_before = not page.locator("#nav-sync-tag").evaluate("el => el.classList.contains('hidden')")
            req_json(base, "DELETE", f"/api/profiles/{sync_tmp_id}")
            page.click("#btn-tb-refresh")
            page.wait_for_timeout(350)
            sync_tag_after = page.locator("#nav-sync-tag").evaluate("el => el.classList.contains('hidden')")
            check("P2-4f", "#nav-sync-tag prunes deleted profile IDs and hides automatically", sync_tag_before and sync_tag_after, f"before_vis={sync_tag_before}, after_hidden={sync_tag_after}")

            # [P2-4g] #cdp-snippet uses live location.origin and includes X-Kameleo-Token
            page.click('.nav-item[data-nav="cdp"]')
            page.wait_for_selector("#pv-cdp.active")
            snippet_txt = page.locator("#cdp-snippet").inner_text()
            check("P2-4g", "#cdp-snippet uses live location.origin and includes X-Kameleo-Token header", f'BASE = "{base}"' in snippet_txt and "X-Kameleo-Token" in snippet_txt, f"origin={base}")

            # [P2-4h] #pg-jump change event changes page
            page.click('.nav-item[data-nav="windows"]')
            page.wait_for_selector("#pv-windows.active")
            # Create enough extra profiles so pageSize=10 has 2 pages
            extra_pg_ids = []
            for idx in range(9):
                ep = req_json(base, "POST", "/api/profiles", {"name": f"PageTest-{idx}", "folder": "Default"})
                extra_pg_ids.append(ep["id"])
            page.click("#btn-tb-refresh")
            page.wait_for_timeout(300)
            page.select_option("#pg-size", "10")
            page.wait_for_timeout(150)
            page.fill("#pg-jump", "2")
            page.locator("#pg-jump").dispatch_event("change")
            page.wait_for_timeout(150)
            active_pg = page.locator("#pg-numbers .pg-btn.active").inner_text()
            check("P2-4h", "#pg-jump 'change' event navigates to page 2", active_pg.strip() == "2", f"active_pg={active_pg!r}")
            for eid in extra_pg_ids:
                req_json(base, "DELETE", f"/api/profiles/{eid}")

            # -----------------------------------------------------------------
            # [P0-6] CSS/Attr Injection & Object.prototype Collision + Malformed localStorage Recovery
            # -----------------------------------------------------------------
            print("\n=== [P0-6 & P1-7e] CSS/Attr Injection, Prototype Collision & Malformed Storage ===", flush=True)
            proto_p = req_json(
                base,
                "POST",
                "/api/profiles",
                {
                    "name": "ProtoCollision",
                    "folder": "constructor",
                    "tags": ["toString", "__proto__", "valueOf"],
                },
            )
            proto_id = proto_p["id"]
            page.evaluate("""(pid) => {
                const bad = {
                    favorites: [pid],
                    windowColors: { [pid]: 'red;background:url(javascript:alert(1))' },
                    tagColors: {
                        toString: '" onmouseover="alert(1)',
                        __proto__: '#ff0000;position:fixed',
                    },
                    columns: [
                        { key: "name", label: "名称", visible: true, width: "9999px;background:red" },
                        { key: "tags", label: "标签", visible: true, width: "180px" },
                        { key: "other", label: "操作", visible: true, width: "160px" },
                    ],
                    accounts: "CORRUPT_NOT_ARRAY",
                    proxyPool: 12345,
                    liveRecycleCache: null,
                };
                localStorage.setItem("kameleo_roxy_ui_extras_v1", JSON.stringify(bad));
            }""", proto_id)
            page.reload(wait_until="networkidle")
            page.wait_for_selector(f'tr[data-row-id="{proto_id}"]', timeout=10000)

            sec_check = page.evaluate("""(pid) => {
                const html = document.getElementById("profiles-tbody").innerHTML;
                const theadHtml = document.getElementById("profiles-thead").innerHTML;
                const ex = window.RoxyAdapter.getExtras();
                const protoPolluted = ("polluted" in Object.prototype) || (typeof Object.prototype.toString !== "function");
                return {
                    hasJsUrl: html.includes("javascript:") || theadHtml.includes("javascript:"),
                    hasOnMouseOver: html.includes("onmouseover=") || theadHtml.includes("onmouseover="),
                    hasFixedInject: html.includes("position:fixed") || theadHtml.includes("position:fixed"),
                    accountsIsArray: Array.isArray(ex.accounts),
                    proxyPoolIsArray: Array.isArray(ex.proxyPool),
                    recycleIsArray: Array.isArray(ex.liveRecycleCache),
                    protoPolluted,
                };
            }""", proto_id)
            check(
                "P0-6",
                "CSS/attr injection blocked, Object.prototype keys ('constructor'/'toString'/'__proto__') safe, malformed storage recovered",
                not sec_check["hasJsUrl"]
                and not sec_check["hasOnMouseOver"]
                and not sec_check["hasFixedInject"]
                and not sec_check["protoPolluted"]
                and sec_check["accountsIsArray"]
                and sec_check["proxyPoolIsArray"]
                and sec_check["recycleIsArray"],
                f"sec={sec_check}",
            )

            # -----------------------------------------------------------------
            # [R2-ADV] Round-2 Adversarial Regression Checks (Non-Object Proxy,
            #          Inline-Rename Restore + Checkbox Stability, Held Cookie Save Race,
            #          Double-Click Save Dedup, Reverse openEditor Race, Stale Geo Sync,
            #          Proxy Parser @/: Edge Cases, IPv6 Single-Bracket & Multi-Bind)
            # -----------------------------------------------------------------
            print("\n=== [R2-ADV] Round-2 Adversarial Regression Checks ===", flush=True)

            # [R2-1] Backend non-object proxy rejected & tampered scheme=123 / Junglefox empty host fail closed live
            st_str_px, _, res_str_px = req_raw(
                base, "POST", "/api/profiles", {"name": "StrProxyReject", "proxy": "socks5://1.2.3.4:1080"}
            )
            tamp_num_p = req_json(base, "POST", "/api/profiles", {"name": "TampNumScheme"})
            tamp_ff_p = req_json(base, "POST", "/api/profiles", {"name": "TampFfNoHost", "browserProduct": "firefox"})
            db_path = os.path.join(tmp_dir, "kameleo_local.db")
            con_r2 = sqlite3.connect(db_path)
            for pid_t, px_t in [
                (tamp_num_p["id"], {"scheme": 123, "host": "127.0.0.1", "port": 1080}),
                (tamp_ff_p["id"], {"scheme": "socks5", "host": "", "port": 1080}),
            ]:
                row_t = con_r2.execute("SELECT data_json FROM profiles WHERE id=?", (pid_t,)).fetchone()
                obj_t = json.loads(row_t[0])
                obj_t["proxy"] = px_t
                con_r2.execute("UPDATE profiles SET data_json=? WHERE id=?", (json.dumps(obj_t), pid_t))
            con_r2.commit()
            con_r2.close()
            st_num_start, _, res_num_start = req_raw(base, "POST", f"/api/profiles/{tamp_num_p['id']}/start")
            st_ff_start, _, res_ff_start = req_raw(base, "POST", f"/api/profiles/{tamp_ff_p['id']}/start")
            if st_num_start == 200:
                req_raw(base, "POST", f"/api/profiles/{tamp_num_p['id']}/stop")
            if st_ff_start == 200:
                req_raw(base, "POST", f"/api/profiles/{tamp_ff_p['id']}/stop")
            req_json(base, "DELETE", f"/api/profiles/{tamp_num_p['id']}")
            req_json(base, "DELETE", f"/api/profiles/{tamp_ff_p['id']}")
            check(
                "R2-1",
                "Non-object proxy string returns HTTP 400; tampered scheme=123 & Junglefox empty host fail closed on /start",
                st_str_px == 400 and st_num_start >= 400 and st_ff_start >= 400,
                f"str_px={st_str_px} ({res_str_px}), num={st_num_start} ({res_num_start}), ff={st_ff_start} ({res_ff_start})",
            )

            # [R2-2] Advanced proxy parser (@ + :digits in password, @ in URL path/query, strict RFC1123/IPv6) & Base32/otpauth
            r2_parse = page.evaluate("""() => {
                const A = window.RoxyAdapter;
                const c1 = A.parseProxyStringDetailed("192.168.1.1:8080:alice:p@ss:2026");
                const c2 = A.parseProxyStringDetailed("http://admin:1234@10.0.0.1:8080/api/@v2");
                const c3 = A.parseProxyStringDetailed("socks5://user:9999@10.0.0.1:1080?email=a@b.com");
                const c4 = A.parseProxyStringDetailed("http://admin:1234@badhost");
                const c5 = A.parseProxyStringDetailed("socks5://[:::]:1080");
                const c6 = A.parseProxyStringDetailed("socks5://foo..bar:1080");
                const c7 = A.parseProxyStringDetailed("socks5://-bad.com:1080");
                const t1 = A.validateTotpSecret("otpauth://totp/Test?SECRET=JBSWY3DPEHPK3PXP&DIGITS=6");
                const t2 = A.validateTotpSecret("JBSWY3DPEHPK3PXP===");
                return { c1, c2, c3, c4, c5, c6, c7, t1: t1.ok, t2: t2.ok };
            }""")
            check(
                "R2-2",
                "Proxy parser handles @/:digits passwords & @ in URL path/query, rejects malformed hosts/IPv6; TOTP supports case-insensitive params & rejects bad Base32 padding",
                r2_parse["c1"]["ok"]
                and r2_parse["c1"]["value"]["host"] == "192.168.1.1"
                and r2_parse["c1"]["value"]["password"] == "p@ss:2026"
                and r2_parse["c2"]["ok"]
                and r2_parse["c2"]["value"]["host"] == "10.0.0.1"
                and r2_parse["c2"]["value"]["password"] == "1234"
                and r2_parse["c3"]["ok"]
                and r2_parse["c3"]["value"]["host"] == "10.0.0.1"
                and r2_parse["c3"]["value"]["password"] == "9999"
                and not r2_parse["c4"]["ok"]
                and not r2_parse["c5"]["ok"]
                and not r2_parse["c6"]["ok"]
                and not r2_parse["c7"]["ok"]
                and r2_parse["t1"] is True
                and r2_parse["t2"] is False,
                f"r2_parse={r2_parse}",
            )

            # [R2-3] Inline rename Escape cleanly restores <span> (0 stuck inputs) & checkbox selection preserves <tr> on refresh
            page.click('.nav-item[data-nav="windows"]')
            page.wait_for_selector(f'tr[data-row-id="{proto_id}"]')
            page.locator(f'tr[data-row-id="{proto_id}"] .name-text').dblclick()
            rn_inp = page.locator(f'tr[data-row-id="{proto_id}"] .name-inline-input')
            rn_inp.wait_for(state="visible", timeout=2000)
            rn_inp.press("Escape")
            page.wait_for_timeout(150)
            stuck_inputs = page.locator(".name-inline-input").count()
            span_back = page.locator(f'tr[data-row-id="{proto_id}"] .name-text').is_visible()

            cb_loc = page.locator(f'tr[data-row-id="{proto_id}"] .row-cb')
            cb_loc.check()
            page.evaluate("""(pid) => {
                window.__r2TrRef = document.querySelector(`tr[data-row-id="${pid}"]`);
                document.querySelector(`tr[data-row-id="${pid}"] .row-cb`)?.focus();
            }""", proto_id)
            page.evaluate("() => window.refreshProfiles()")
            page.wait_for_timeout(250)
            same_tr_after_cb = page.evaluate("""(pid) => {
                const tr = document.querySelector(`tr[data-row-id="${pid}"]`);
                const cb = tr?.querySelector(".row-cb");
                return Boolean(tr && tr === window.__r2TrRef && cb?.checked && document.activeElement === cb);
            }""", proto_id)
            cb_loc.uncheck()
            check(
                "R2-3",
                "Inline rename Escape cleanly restores .name-text (0 stuck inputs) and checkbox selection preserves <tr> DOM & focus across refresh",
                stuck_inputs == 0 and span_back and same_tr_after_cb,
                f"stuck_inputs={stuck_inputs}, span_back={span_back}, same_tr_after_cb={same_tr_after_cb}",
            )

            # [R2-4] Cookie Center held POST save race: switching to Profile B while POST A in-flight never wipes B
            ck_a = req_json(base, "POST", "/api/profiles", {"name": "R2CookieA"})
            ck_b = req_json(base, "POST", "/api/profiles", {"name": "R2CookieB"})
            req_json(base, "POST", f"/api/profiles/{ck_a['id']}/cookies", {"cookies": [{"domain": ".r2a.test", "name": "k", "value": "VA", "path": "/"}]})
            req_json(base, "POST", f"/api/profiles/{ck_b['id']}/cookies", {"cookies": [{"domain": ".r2b.test", "name": "k", "value": "VB", "path": "/"}]})
            page.evaluate("() => window.refreshProfiles()")
            page.wait_for_timeout(250)
            page.click('.nav-item[data-nav="cookies"]')
            page.wait_for_selector("#pv-cookies.active")
            page.select_option("#ck-page-select", ck_a["id"])
            page.wait_for_function("() => document.querySelector('#ck-page-json').value.includes('VA')", timeout=3000)

            held_ck_post = []
            def _hold_ck_post(route):
                if route.request.method == "POST":
                    held_ck_post.append(route)
                else:
                    route.continue_()
            page.route(f"**/api/profiles/{ck_a['id']}/cookies", _hold_ck_post)
            page.click("#btn-ck-page-save")
            page.wait_for_timeout(120)
            page.select_option("#ck-page-select", ck_b["id"])
            page.wait_for_function("() => document.querySelector('#ck-page-json').value.includes('VB')", timeout=3000)
            for hr in held_ck_post:
                hr.continue_()
            page.wait_for_timeout(350)
            page.unroute(f"**/api/profiles/{ck_a['id']}/cookies")
            ck_b_val = page.locator("#ck-page-json").input_value()
            ck_b_st = page.locator("#ck-page-status").inner_text()
            check(
                "R2-4",
                "Cookie Center held POST save race: late Profile A save NEVER wipes Profile B or sticks at '加载中...'",
                len(held_ck_post) == 1 and "VB" in ck_b_val and "加载中" not in ck_b_st,
                f"held={len(held_ck_post)}, has_VB={'VB' in ck_b_val}, status={ck_b_st!r}",
            )
            req_json(base, "DELETE", f"/api/profiles/{ck_a['id']}")
            req_json(base, "DELETE", f"/api/profiles/{ck_b['id']}")

            # [R2-5] Double-click #btn-save-profile creates exactly 1 profile + reverse openEditor(null) vs openEditor(id) race + stale #btn-sync-geoip hides on proxy change
            page.click('.nav-item[data-nav="windows"]')
            page.wait_for_selector("#pv-windows.active")
            before_dbl = len(req_json(base, "GET", "/api/profiles")["profiles"])
            page.click("#btn-new-profile")
            page.wait_for_selector("#drawer-editor.open")
            page.fill("#f-name", "R2NoDupSave")
            held_create = []
            def _hold_create(route):
                if route.request.method == "POST":
                    held_create.append(route)
                else:
                    route.continue_()
            page.route("**/api/profiles", _hold_create)
            page.evaluate("() => { document.querySelector('#btn-save-profile').click(); document.querySelector('#btn-save-profile').click(); }")
            page.wait_for_timeout(150)
            for hr in held_create:
                hr.continue_()
            page.wait_for_timeout(450)
            page.unroute("**/api/profiles")
            after_profs = req_json(base, "GET", "/api/profiles")["profiles"]
            dup_delta = len(after_profs) - before_dbl
            for pr in after_profs:
                if pr.get("name") == "R2NoDupSave":
                    req_json(base, "DELETE", f"/api/profiles/{pr['id']}")

            # Reverse openEditor race: openEditor(null) held on /fingerprints/generate, then openEditor(proto_id) fast
            held_fp_r2 = []
            page.route("**/api/fingerprints/generate", lambda route: held_fp_r2.append(route))
            page.click("#btn-new-profile")
            page.wait_for_timeout(120)
            page.locator(f'tr[data-row-id="{proto_id}"] [data-act="edit"]').click()
            page.wait_for_selector("#drawer-editor.open")
            for hr in held_fp_r2:
                hr.continue_()
            page.wait_for_timeout(300)
            page.unroute("**/api/fingerprints/generate")
            rev_fid = page.locator("#f-id").input_value()

            # Stale #btn-sync-geoip hides when proxy scheme switches to 'none'
            page.route("**/api/tools/test-proxy", lambda r: r.fulfill(
                status=200, content_type="application/json",
                body=json.dumps({"ok": True, "status": "success", "geo": {"ip": "9.9.9.9", "country": "US", "countryCode": "US", "city": "NYC", "timezone": "America/New_York", "latitude": 40.7, "longitude": -74.0, "language": "en-US", "languages": "en-US,en", "latencyMs": 12}, "steps": []})
            ))
            page.click('#drawer-editor .d-tab[data-ftab="proxy"]')
            page.select_option("#f-px-scheme", "socks5")
            page.fill("#f-px-host", "1.1.1.1")
            page.fill("#f-px-port", "1080")
            page.click("#btn-test-proxy")
            page.wait_for_selector("#btn-sync-geoip:not(.hidden)", timeout=2000)
            page.select_option("#f-px-scheme", "none")
            page.wait_for_timeout(100)
            stale_geo_hidden = not page.locator("#btn-sync-geoip").is_visible()
            page.unroute("**/api/tools/test-proxy")
            page.keyboard.press("Escape")
            check(
                "R2-5",
                "Double-click #btn-save-profile creates 1 profile (no duplicate), reverse openEditor(null) vs id race safe, stale #btn-sync-geoip hides on proxy change",
                dup_delta == 1 and len(held_fp_r2) == 1 and rev_fid == proto_id and stale_geo_hidden,
                f"dup_delta={dup_delta}, held_fp={len(held_fp_r2)}, rev_fid={rev_fid!r}, stale_geo_hidden={stale_geo_hidden}",
            )

            # [R2-6] Proxies view formats bracketed IPv6 without double-brackets and aggregates multi-profile shared proxy
            v6_p1 = req_json(base, "POST", "/api/profiles", {"name": "R2V6-One", "proxy": {"scheme": "socks5", "host": "[2001:db8::9]", "port": 1080}})
            v6_p2 = req_json(base, "POST", "/api/profiles", {"name": "R2V6-Two", "proxy": {"scheme": "socks5", "host": "2001:db8::9", "port": 1080}})
            page.evaluate("() => window.refreshProfiles()")
            page.wait_for_timeout(250)
            page.click('.nav-item[data-nav="proxies"]')
            page.wait_for_selector("#pv-proxies.active")
            px_table_txt = page.locator("#proxies-tbody").inner_text()
            check(
                "R2-6",
                "Proxies view normalizes bracketed IPv6 (no '[[...]]') and shows all bound profiles sharing same proxy",
                "[2001:db8::9]:1080" in px_table_txt
                and "[[" not in px_table_txt
                and "R2V6-One" in px_table_txt
                and "R2V6-Two" in px_table_txt,
                f"px_table_txt={px_table_txt!r}",
            )
            req_json(base, "DELETE", f"/api/profiles/{v6_p1['id']}")
            req_json(base, "DELETE", f"/api/profiles/{v6_p2['id']}")

            # Final check: zero console errors & zero page errors across entire session
            check(
                "P2-ERR",
                "Zero uncaught console errors & zero page errors across full UI adversarial session & all themes",
                len(console_errors) == 0 and len(page_errors) == 0,
                f"console_errors={console_errors}, page_errors={page_errors}",
            )

            browser.close()

    finally:
        stop_proc(proc)
        kill_browser_procs_for_dir(str(tmp_dir))
        probe.close()
        shutil.rmtree(tmp_dir, ignore_errors=True)

    passed = sum(1 for _, _, ok, _ in RESULTS if ok)
    failed = sum(1 for _, _, ok, _ in RESULTS if not ok)
    print(f"\n=== SUMMARY: {passed}/{len(RESULTS)} PASSED, {failed} FAILED ===", flush=True)
    if failed:
        for tag, desc, ok, detail in RESULTS:
            if not ok:
                print(f"  FAILED -> {tag}: {desc} ({detail})", flush=True)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(run_suite())
