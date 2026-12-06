#!/usr/bin/env python3
"""
Round 2 Relentless Adversarial Red-Team Suite for Kameleo Rust Edition.
Probes deeper edge cases not covered in Round 1:
  [1] Strict KAMELEO_API_TOKEN mode + URL-encoded special chars (+ / =) in ?token= export
  [2] Multi-tab / window.open popup Geolocation & Mobile emulation persistence + real ServiceWorker context
  [3] Live Edge 156 brands/UA/Client Hints, live WebGPU adapter.info, block modes (webgl/webgpu/canvas)
  [4] macOS Retina DPR=2.0 & colorDepth=30 verification
  [5] External chrome.exe crash/kill -> auto-recovery, proxy tunnel port release & clean restart
  [6] 10-thread SQLite WAL concurrent CRUD storm, malformed/deeply-nested JSON fuzz, Chinese+Emoji export/import
  [7] Full Roxy 01 Web UI interactive workflow (0 console/page/HTTP errors) + CORP/Referrer-Policy headers
"""

from __future__ import annotations

import concurrent.futures
import http.server
import json
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENGINE_EXE = ROOT / "target" / "release" / "kameleo-engine.exe"
PORTABLE_DIR = ROOT / "dist" / "Kameleo-Portable-Win64"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def raw_status(base: str, method: str, path: str, body: bytes | None = None, headers: dict | None = None, timeout: int = 20):
    req = urllib.request.Request(f"{base}{path}", data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def req_json(base: str, method: str, path: str, body=None, headers: dict | None = None, timeout: int = 30):
    data = None if body is None else json.dumps(body).encode("utf-8")
    hdrs = dict(headers or {})
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    st, _, raw = raw_status(base, method, path, body=data, headers=hdrs, timeout=timeout)
    if st >= 400:
        raise RuntimeError(f"HTTP {st} on {method} {path}: {raw.decode('utf-8', errors='ignore')}")
    return json.loads(raw.decode("utf-8"))


def list_chrome_pids_for_dir(marker_dir: str) -> list[int]:
    ps = (
        "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | "
        "Select-Object ProcessId, CommandLine | ConvertTo-Json -Compress"
    )
    out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps], text=True, stderr=subprocess.DEVNULL).strip()
    if not out:
        return []
    data = json.loads(out)
    if isinstance(data, dict):
        data = [data]
    m_low = marker_dir.lower()
    return [int(p["ProcessId"]) for p in data if p.get("CommandLine") and m_low in str(p["CommandLine"]).lower()]


def start_engine(port: int, data_dir: pathlib.Path, extra_env: dict | None = None) -> subprocess.Popen:
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    proc = subprocess.Popen(
        [str(ENGINE_EXE), "--host", "127.0.0.1", "--port", str(port), "--data-dir", str(data_dir), "--headless-server"],
        cwd=str(PORTABLE_DIR),
        env=env,
    )
    base = f"http://127.0.0.1:{port}"
    tok_hdr = {"X-Kameleo-Token": extra_env["KAMELEO_API_TOKEN"]} if extra_env and "KAMELEO_API_TOKEN" in extra_env else {}
    for _ in range(100):
        try:
            st, _, _ = raw_status(base, "GET", "/api/health", headers=tok_hdr, timeout=2)
            if st == 200:
                return proc
        except Exception:
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError("Engine failed to start")


def stop_proc(proc: subprocess.Popen):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()


class Round2HttpServer:
    def __init__(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/headers":
                    payload = json.dumps({k.lower(): v for k, v in self.headers.items()}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                elif self.path == "/service-worker.js":
                    js = b"""
                    self.addEventListener('install', () => self.skipWaiting());
                    self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
                    self.addEventListener('message', (e) => {
                      e.ports[0].postMessage({
                        ua: navigator.userAgent,
                        platform: navigator.platform,
                        langs: [...navigator.languages],
                        hc: navigator.hardwareConcurrency,
                        mem: navigator.deviceMemory,
                        tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
                      });
                    });
                    """
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.send_header("Service-Worker-Allowed", "/")
                    self.send_header("Content-Length", str(len(js)))
                    self.end_headers()
                    self.wfile.write(js)
                else:
                    html = b"<!doctype html><html><head><title>R2</title></head><body><h1>R2Probe</h1></body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(html)))
                    self.end_headers()
                    self.wfile.write(html)

            def log_message(self, *args):
                pass

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def run_round2():
    probe = Round2HttpServer()
    results = []

    def check(domain: str, name: str, ok: bool, detail: str):
        tag = "PASS" if ok else "FAIL/VULN"
        results.append((tag, domain, name, detail))
        print(f"  [{tag:9s}] [{domain:11s}] {name}: {detail}")

    # =========================================================================
    # TEST 1: Strict KAMELEO_API_TOKEN Mode with Special Base64 Chars (+ / =)
    # =========================================================================
    print("\n=== [1] Strict KAMELEO_API_TOKEN Mode & URL-Encoded Special-Char Token ===")
    tmp_tok = pathlib.Path(tempfile.mkdtemp(prefix="km_r2_tok_"))
    port_tok = free_port()
    base_tok = f"http://127.0.0.1:{port_tok}"
    special_token = "Kmlo+Sec/Tok=2026!"
    proc_tok = start_engine(port_tok, tmp_tok, extra_env={"KAMELEO_API_TOKEN": special_token})
    try:
        # Non-browser client WITHOUT token MUST get 401!
        st_no, h_no, _ = raw_status(base_tok, "GET", "/api/profiles")
        # Non-browser client WITH X-Kameleo-Token MUST get 200!
        st_hdr, h_hdr, _ = raw_status(base_tok, "GET", "/api/profiles", headers={"X-Kameleo-Token": special_token})
        # Bearer token MUST get 200!
        st_bearer, _, _ = raw_status(base_tok, "GET", "/api/profiles", headers={"Authorization": f"Bearer {special_token}"})
        # Create a profile and export using URL-encoded ?token=... (simulating ui/app.js encodeURIComponent!)
        p_t = req_json(base_tok, "POST", "/api/profiles", {"name": "小红书🔥主店"}, headers={"X-Kameleo-Token": special_token})
        enc_tok = urllib.parse.quote(special_token, safe="")
        st_exp, h_exp, _ = raw_status(
            base_tok, "GET", f"/api/profiles/{p_t['id']}/export?token={enc_tok}",
            headers={"Referer": f"{base_tok}/", "Sec-Fetch-Site": "same-origin"},
        )
        # Check CORP & Referrer-Policy security headers
        corp_ok = h_hdr.get("cross-origin-resource-policy") == "same-origin"
        refp_ok = h_hdr.get("referrer-policy") == "no-referrer"
        check("Strict-Tok", "Strict mode blocks no-token non-browser (401), accepts header/Bearer (200) & CORP/RefPolicy",
              st_no == 401 and st_hdr == 200 and st_bearer == 200 and corp_ok and refp_ok,
              f"no={st_no}, hdr={st_hdr}, bearer={st_bearer}, corp={h_hdr.get('cross-origin-resource-policy')!r}, refp={h_hdr.get('referrer-policy')!r}")
        check("Token-URL", "URL-encoded special-char ?token= (+ / = !) accepted on /export & RFC 5987 UTF-8 filename",
              st_exp == 200 and "_____" not in h_exp.get("content-disposition", "")
              and "filename*=UTF-8''" in h_exp.get("content-disposition", ""),
              f"export_status={st_exp}, disp={h_exp.get('content-disposition')!r}")

        # Verify strict-mode /cdp/{id}/json/version preserves ?token= AND Playwright works with token header!
        p_t2 = req_json(base_tok, "POST", "/api/profiles", {"name": "TokCDP", "browserSettings": {"headless": True}}, headers={"X-Kameleo-Token": special_token})
        req_json(base_tok, "POST", f"/api/profiles/{p_t2['id']}/start", {}, headers={"X-Kameleo-Token": special_token})
        try:
            ver_j = req_json(base_tok, "GET", f"/cdp/{p_t2['id']}/json/version?token={enc_tok}")
            st_cdp_notok, _, _ = raw_status(base_tok, "GET", f"/cdp/{p_t2['id']}/json/version")
            with sync_playwright() as p:
                b_tok = p.chromium.connect_over_cdp(f"{base_tok}/cdp/{p_t2['id']}", headers={"X-Kameleo-Token": special_token})
                pw_tok_ok = len(b_tok.contexts) > 0
                b_tok.close()
        finally:
            req_json(base_tok, "POST", f"/api/profiles/{p_t2['id']}/stop", {}, headers={"X-Kameleo-Token": special_token})
        check("Strict-CDP", "Strict mode blocks no-token /cdp (401), preserves ?token= in json/version, Playwright header works",
              st_cdp_notok == 401 and f"?token={enc_tok}" in str(ver_j.get("webSocketDebuggerUrl", "")) and pw_tok_ok,
              f"no_tok={st_cdp_notok}, ws={ver_j.get('webSocketDebuggerUrl')!r}, pw_ok={pw_tok_ok}")
    finally:
        stop_proc(proc_tok)
        shutil.rmtree(tmp_tok, ignore_errors=True)

    # =========================================================================
    # Main Round 2 Engine Instance
    # =========================================================================
    tmp_data = pathlib.Path(tempfile.mkdtemp(prefix="km_r2_main_"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    proc = start_engine(port, tmp_data)
    try:
        # =====================================================================
        # TEST 2: Multi-Tab / Popup Geolocation + Mobile Persistence & ServiceWorker Context
        # =====================================================================
        print("\n=== [2] Multi-Tab/Popup Persistence & Real ServiceWorker Cross-Context ===")
        p_mob = req_json(base, "POST", "/api/profiles", {
            "name": "R2-MobileSW",
            "deviceType": "mobile",
            "osFamily": "android",
            "spoofing": {
                "timezone": {"mode": "manual", "value": "Asia/Tokyo"},
                "language": "ja-JP",
                "languages": "ja-JP,ja,en-US",
                "geolocation": {"mode": "manual", "latitude": 35.6762, "longitude": 139.6503, "accuracy": 50},
            },
            "browserSettings": {"headless": True},
        })
        pid_mob = p_mob["id"]
        req_json(base, "POST", f"/api/profiles/{pid_mob}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_mob}")
                ctx = b.contexts[0]
                pg1 = ctx.pages[0]
                pg1.goto(f"http://127.0.0.1:{probe.port}/", wait_until="domcontentloaded")
                # Register real ServiceWorker and query its navigator & Intl
                sw_res = pg1.evaluate("""async () => {
                    const reg = await navigator.serviceWorker.register('/service-worker.js');
                    await navigator.serviceWorker.ready;
                    const active = reg.active || navigator.serviceWorker.controller;
                    if (!active) return { err: 'no active sw' };
                    return await new Promise((resolve) => {
                        const ch = new MessageChannel();
                        const tm = setTimeout(() => resolve({ timeout: true }), 3000);
                        ch.port1.onmessage = (ev) => { clearTimeout(tm); resolve(ev.data); };
                        active.postMessage('probe', [ch.port2]);
                    });
                }""")
                # Open a brand-new 2nd tab (tests persistent Target.setAutoAttach CDP keeper!)
                pg2 = ctx.new_page()
                pg2.goto(f"http://127.0.0.1:{probe.port}/", wait_until="domcontentloaded")
                pg2.wait_for_timeout(300)
                tab2_res = pg2.evaluate("""async () => {
                    const geo = await new Promise((resolve) => {
                        navigator.geolocation.getCurrentPosition(
                            (pos) => resolve({ lat: pos.coords.latitude, lng: pos.coords.longitude }),
                            (err) => resolve({ err: err.message }),
                            { timeout: 2000 }
                        );
                    });
                    return {
                        geo,
                        touch: navigator.maxTouchPoints,
                        coarse: window.matchMedia('(pointer: coarse)').matches,
                        plat: navigator.platform,
                    };
                }""")
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_mob}/stop", {})
            req_json(base, "DELETE", f"/api/profiles/{pid_mob}")

        check("ServiceWkr", "Real ServiceWorker inherits Android UA, Linux armv8l, ja-JP, Asia/Tokyo",
              sw_res.get("platform") == "Linux armv8l"
              and sw_res.get("tz") == "Asia/Tokyo"
              and "Android 10; K)" in str(sw_res.get("ua", ""))
              and sw_res.get("langs", [None])[0] == "ja-JP",
              f"sw={sw_res}")
        check("Multi-Tab", "Newly opened 2nd tab inherits spoofed Tokyo Geolocation (35.68,139.65) + mobile touch",
              abs((tab2_res.get("geo") or {}).get("lat", 0) - 35.6762) < 0.01
              and abs((tab2_res.get("geo") or {}).get("lng", 0) - 139.6503) < 0.01
              and tab2_res.get("coarse") is True and tab2_res.get("touch", 0) >= 5,
              f"tab2={tab2_res}")

        # =====================================================================
        # TEST 3: Live Edge 156 Brands/UA + Live WebGPU adapter.info + Block Modes
        # =====================================================================
        print("\n=== [3] Live Edge 156 Brands/UA, Live WebGPU adapter.info & Block Modes ===")
        p_edge = req_json(base, "POST", "/api/profiles", {
            "name": "R2-EdgeWin",
            "osFamily": "windows",
            "browserProduct": "edge",
            "browserSettings": {"headless": True},
        })
        pid_edge = p_edge["id"]
        req_json(base, "POST", f"/api/profiles/{pid_edge}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_edge}")
                pg = b.contexts[0].pages[0]
                pg.goto(f"http://127.0.0.1:{probe.port}/", wait_until="domcontentloaded")
                hdrs_e = pg.evaluate(f"() => fetch('http://127.0.0.1:{probe.port}/headers').then(r => r.json())")
                d_edge = pg.evaluate("""async () => {
                    const hi = await navigator.userAgentData.getHighEntropyValues(['brands', 'fullVersionList', 'uaFullVersion', 'platform']);
                    let wgpu = null;
                    if (navigator.gpu && navigator.gpu.requestAdapter) {
                        try {
                            const a = await navigator.gpu.requestAdapter();
                            wgpu = a && a.info ? { vendor: a.info.vendor, arch: a.info.architecture, dev: a.info.device, desc: a.info.description } : { nullAdapter: true };
                        } catch (e) { wgpu = { err: String(e) }; }
                    }
                    return { ua: navigator.userAgent, brands: navigator.userAgentData.brands, hi, wgpu };
                }""")
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_edge}/stop", {})
            req_json(base, "DELETE", f"/api/profiles/{pid_edge}")

        expected_wgpu = p_edge["fingerprint"]["webGPUAdapterInfo"]
        kernels_resp = req_json(base, "GET", "/api/kernels")["kernels"]
        active_chroma = next((k for k in kernels_resp if k.get("engine", "chroma") != "junglefox"), kernels_resp[0])
        exp_major = int(active_chroma["majorVersion"])
        exp_full = str(active_chroma["fullVersion"])
        greasy_chars = [' ', '(', ':', '-', '.', '/', ')', ';', '=', '?', '_']
        greased_vers = ['8', '99', '24']
        exp_grease = {
            "brand": f"Not{greasy_chars[exp_major % len(greasy_chars)]}A{greasy_chars[(exp_major + 1) % len(greasy_chars)]}Brand",
            "version": greased_vers[exp_major % len(greased_vers)],
        }
        edge_brand_ok = (
            f"Edg/{exp_major}.0.0.0" in d_edge["ua"]
            and hdrs_e.get("user-agent") == d_edge["ua"]
            and {"brand": "Microsoft Edge", "version": str(exp_major)} in d_edge["brands"]
            and exp_grease in d_edge["brands"]
            # v2.1.2: Edge reports its own build (e.g. 158.0.4370.x), never the Chromium build of the kernel.
            and d_edge["hi"]["uaFullVersion"].startswith(f"{exp_major}.0.")
            and d_edge["hi"]["uaFullVersion"] != exp_full
        )
        wgpu_actual = d_edge.get("wgpu") or {}
        wgpu_ok = (
            wgpu_actual.get("nullAdapter") is True
            or (
                wgpu_actual.get("vendor") == expected_wgpu["vendor"]
                and wgpu_actual.get("dev") == expected_wgpu["device"]
            )
        )
        check(f"Edge-{exp_major}", f"Live Edge {exp_major} UA + HTTP header + Microsoft Edge Client Hints + GREASE exact",
              edge_brand_ok, f"ua={d_edge['ua']!r}, brands={d_edge['brands']}, full={d_edge['hi']['uaFullVersion']!r}")
        check("WebGPU-Live", "Live WebGPU adapter.info matches profile PCI device & vendor (or headless null)",
              wgpu_ok, f"actual={wgpu_actual}, expected={{'vendor':{expected_wgpu['vendor']!r}, 'device':{expected_wgpu['device']!r}}}")

        # Block modes: webgl=block + webgpu=block
        p_blk = req_json(base, "POST", "/api/profiles", {
            "name": "R2-BlockModes",
            "spoofing": {"webgl": "block", "webgpu": {"mode": "block", "block": True}, "canvas": "block"},
            "browserSettings": {"headless": True},
        })
        pid_blk = p_blk["id"]
        req_json(base, "POST", f"/api/profiles/{pid_blk}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_blk}")
                pg = b.contexts[0].pages[0]
                pg.goto(f"http://127.0.0.1:{probe.port}/", wait_until="domcontentloaded")
                d_blk = pg.evaluate("""async () => {
                    const c = document.createElement('canvas');
                    const gl1 = c.getContext('webgl');
                    const gl2 = c.getContext('webgl2');
                    let wgpuNull = true;
                    if (navigator.gpu && navigator.gpu.requestAdapter) {
                        try { const a = await navigator.gpu.requestAdapter(); wgpuNull = (a === null); } catch { wgpuNull = true; }
                    }
                    let canvasBlocked = false;
                    try {
                        const c2 = document.createElement('canvas'); c2.width=16; c2.height=16;
                        const x = c2.getContext('2d'); x.fillStyle='#f00'; x.fillRect(0,0,16,16);
                        const px = x.getImageData(0,0,1,1).data;
                        canvasBlocked = (px[0] === 0 && px[1] === 0 && px[2] === 0 && px[3] === 0);
                    } catch { canvasBlocked = true; }
                    return { gl1Null: gl1 === null, gl2Null: gl2 === null, wgpuNull, canvasBlocked };
                }""")
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_blk}/stop", {})
            req_json(base, "DELETE", f"/api/profiles/{pid_blk}")
        check("Block-Modes", "webgl=block -> null gl1/gl2, webgpu=block -> null adapter, canvas=block -> blocked",
              d_blk["gl1Null"] and d_blk["gl2Null"] and d_blk["wgpuNull"] and d_blk["canvasBlocked"],
              f"res={d_blk}")

        # =====================================================================
        # TEST 4: macOS Retina DPR=2.0 & colorDepth=30 Verification
        # =====================================================================
        print("\n=== [4] macOS Retina DPR=2.0 & colorDepth=30 Verification ===")
        p_ret = req_json(base, "POST", "/api/profiles", {
            "name": "R2-MacRetina",
            "osFamily": "macos",
            "spoofing": {
                "screen": {"mode": "manual", "width": 1728, "height": 1117, "colorDepth": 30, "devicePixelRatio": 2.0},
            },
            "browserSettings": {"headless": True},
        })
        pid_ret = p_ret["id"]
        req_json(base, "POST", f"/api/profiles/{pid_ret}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_ret}")
                pg = b.contexts[0].pages[0]
                pg.goto(f"http://127.0.0.1:{probe.port}/", wait_until="domcontentloaded")
                d_ret = pg.evaluate("""() => ({
                    dpr: window.devicePixelRatio,
                    dppx2: window.matchMedia('(resolution: 2dppx)').matches,
                    w: screen.width, h: screen.height, cd: screen.colorDepth
                })""")
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_ret}/stop", {})
            req_json(base, "DELETE", f"/api/profiles/{pid_ret}")
        check("Mac-Retina", "Retina DPR=2.0, matchMedia(2dppx)=true, 1728x1117, colorDepth=30",
              d_ret["dpr"] == 2 and d_ret["dppx2"] is True and d_ret["w"] == 1728 and d_ret["h"] == 1117 and d_ret["cd"] == 30,
              f"retina={d_ret}")

        # =====================================================================
        # TEST 5: External chrome.exe Crash -> Auto-Recovery, Proxy Port Release & Restart
        # =====================================================================
        print("\n=== [5] External chrome.exe Crash Recovery & Proxy Tunnel Port Release ===")
        # Start a dummy local TCP server as upstream socks5 so local relay binds a local port
        dummy_up = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        dummy_up.bind(("127.0.0.1", 0))
        dummy_up.listen(4)
        p_cr = req_json(base, "POST", "/api/profiles", {
            "name": "R2-CrashRecover",
            "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": dummy_up.getsockname()[1], "username": "u", "password": "p", "useLocalTunnel": True},
            "browserSettings": {"headless": True},
        })
        pid_cr = p_cr["id"]
        req_json(base, "POST", f"/api/profiles/{pid_cr}/start", {})
        # Find local relay port from opts
        opts_cr = json.loads(bytes(b ^ b"55PdENvBRNBStL3TH9AxnH9bMhqNg7CH"[i & 31] for i, b in enumerate((tmp_data / "profiles" / pid_cr / "opts").read_bytes())).decode())
        relay_port = opts_cr["socks5Proxy"]["port"]
        # Externally kill ALL chrome.exe processes for this profile!
        for pid_num in list_chrome_pids_for_dir(pid_cr):
            subprocess.run(["taskkill", "/F", "/PID", str(pid_num)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.6)
        # Query profile status -> must auto-detect Terminated & drop proxy tunnel!
        st_after_crash = req_json(base, "GET", f"/api/profiles/{pid_cr}")["status"]["state"]
        time.sleep(0.3)
        relay_still_open = False
        try:
            with socket.create_connection(("127.0.0.1", relay_port), timeout=0.5):
                relay_still_open = True
        except OSError:
            relay_still_open = False
        # Clean restart of the same profile MUST succeed immediately!
        rt_re = req_json(base, "POST", f"/api/profiles/{pid_cr}/start", {})
        req_json(base, "POST", f"/api/profiles/{pid_cr}/stop", {})
        req_json(base, "DELETE", f"/api/profiles/{pid_cr}")
        dummy_up.close()
        check("Crash-Recov", "External chrome kill -> Terminated, local proxy relay port released, instant clean restart",
              st_after_crash == "Terminated" and not relay_still_open and rt_re.get("state") == "Running",
              f"state={st_after_crash}, relay_open={relay_still_open}, restart={rt_re.get('state')}")

        # =====================================================================
        # TEST 6: 10-Thread SQLite WAL Concurrent Storm + Malformed JSON Fuzz + Unicode Export/Import
        # =====================================================================
        print("\n=== [6] 10-Thread SQLite WAL Storm, Malformed/Deep JSON Fuzz & Unicode Roundtrip ===")
        storm_errs = []
        def _worker(idx: int):
            try:
                p = req_json(base, "POST", "/api/profiles", {"name": f"Storm-{idx}", "folder": f"Grp-{idx % 3}"})
                pid = p["id"]
                req_json(base, "GET", "/api/profiles")
                req_json(base, "PUT", f"/api/profiles/{pid}", {"name": f"Storm-{idx}-upd", "notes": "并发写入"})
                dup = req_json(base, "POST", f"/api/profiles/{pid}/duplicate", {})
                req_json(base, "DELETE", f"/api/profiles/{dup['id']}")
                req_json(base, "DELETE", f"/api/profiles/{pid}")
            except Exception as e:
                storm_errs.append(str(e))
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            list(pool.map(_worker, range(20)))

        # Malformed / deeply nested JSON fuzz + non-array tags coercion + Symlink ZIP rejection
        st_bad_json, _, _ = raw_status(base, "POST", "/api/profiles", body=b"{not valid json", headers={"Content-Type": "application/json"})
        deep_json = ('{"a":' * 160 + '1' + '}' * 160).encode()
        st_deep_json, _, _ = raw_status(base, "POST", "/api/profiles", body=deep_json, headers={"Content-Type": "application/json"})
        p_strtag = req_json(base, "POST", "/api/profiles", {"name": "StrTagTest", "tags": "vip, main"})
        tags_coerced = p_strtag.get("tags") == ["vip", "main"]
        req_json(base, "DELETE", f"/api/profiles/{p_strtag['id']}")
        import io, zipfile
        sym_buf = io.BytesIO()
        with zipfile.ZipFile(sym_buf, "w") as zf:
            zf.writestr("profile.json", '{"name":"SymZip"}')
            zi = zipfile.ZipInfo("browser/Default/evil_link")
            zi.create_system = 3  # Unix
            zi.external_attr = 0o120777 << 16  # S_IFLNK symlink!
            zf.writestr(zi, r"C:\Windows\win.ini")
        st_sym, _, _ = raw_status(base, "POST", "/api/profiles/import", body=sym_buf.getvalue())
        st_health_after, _, _ = raw_status(base, "GET", "/api/health")

        # Chinese + Emoji export -> delete -> import roundtrip
        p_uni = req_json(base, "POST", "/api/profiles", {"name": "小红书🔥旗舰店 (O'Brien)", "folder": "跨境/中文组", "tags": ["主店", "VIP"], "notes": "备注🎉"})
        st_uexp, h_uexp, uzip = raw_status(base, "GET", f"/api/profiles/{p_uni['id']}/export")
        req_json(base, "DELETE", f"/api/profiles/{p_uni['id']}")
        st_uimp, _, uimp_raw = raw_status(base, "POST", "/api/profiles/import", body=uzip)
        uimp = json.loads(uimp_raw.decode())
        req_json(base, "DELETE", f"/api/profiles/{uimp['id']}")

        check("WAL-Storm", "10-thread 20x CRUD storm (120 SQLite ops) completes with ZERO busy/500 errors",
              len(storm_errs) == 0, f"errors={storm_errs[:3]}")
        check("JSON-Fuzz", "Malformed JSON (400), 160-deep JSON, string tags coerced, symlink ZIP rejected (400)",
              st_bad_json == 400 and st_deep_json in (400, 422) and tags_coerced and st_sym == 400 and st_health_after == 200,
              f"bad={st_bad_json}, deep={st_deep_json}, tags_ok={tags_coerced}, symlink_zip={st_sym}, health={st_health_after}")
        check("Unicode-Zip", "Chinese+Emoji profile export->import preserves exact name/folder/tags/notes",
              st_uexp == 200 and st_uimp == 201 and uimp["name"] == "小红书🔥旗舰店 (O'Brien)"
              and uimp["folder"] == "跨境/中文组" and uimp["notes"] == "备注🎉",
              f"exp={st_uexp}, imp={st_uimp}, disp={h_uexp.get('content-disposition')!r}, name={uimp.get('name')!r}")

        # =====================================================================
        # TEST 7: Full Roxy 01 Web UI Interactive Regression (0 Console/Page/HTTP Errors)
        # =====================================================================
        print("\n=== [7] Full Roxy 01 Web UI Interactive Workflow Regression ===")
        console_errs = []
        page_errs = []
        http_errs = []
        with sync_playwright() as p:
            b_ui = p.chromium.launch(headless=True)
            pg = b_ui.new_page(viewport={"width": 1400, "height": 860})
            pg.on("console", lambda m: console_errs.append(m.text) if m.type == "error" else None)
            pg.on("pageerror", lambda e: page_errs.append(str(e)))
            pg.on("response", lambda r: http_errs.append(f"{r.status} {r.url}") if r.status >= 400 else None)
            pg.goto(f"{base}/", wait_until="networkidle")
            # 1. Quick create
            pg.click("#btn-quick-create")
            pg.wait_for_selector("#profiles-tbody tr")
            # 2. Open New Profile Drawer -> Reroll FP -> Save
            pg.click("#btn-new-profile")
            pg.wait_for_selector("#drawer-editor.open")
            pg.fill("#f-name", "UI-Created-Test")
            pg.click("#btn-reroll-fp")
            pg.wait_for_timeout(200)
            pg.click("#btn-save-profile")
            pg.wait_for_timeout(300)
            # 3. Switch to Fingerprints tab & click "用此指纹创建窗口"
            pg.click('.nav-item[data-nav="fingerprints"]')
            pg.wait_for_selector("#fp-grid [data-fp-idx]")
            pg.click("#fp-grid [data-fp-idx]")
            pg.wait_for_selector("#drawer-editor.open")
            pg.click('#drawer-editor .close-drawer')
            # 4. Kernels tab & Health diagnostics & Dark mode toggle
            pg.click('.nav-item[data-nav="kernels"]')
            pg.wait_for_selector("#kernels-grid .s-card")
            pg.click("#btn-health-check")
            pg.wait_for_selector("#modal-health.open")
            pg.click('#modal-health .close-drawer')
            pg.click("#btn-theme-toggle")
            theme_mid = pg.evaluate("() => document.documentElement.getAttribute('data-theme')")
            pg.click("#btn-theme-toggle")
            theme_val = pg.evaluate("() => document.documentElement.getAttribute('data-theme')")
            # 5. Back to windows -> click Edit button via delegated data-act
            pg.click('.nav-item[data-nav="windows"]')
            pg.wait_for_selector('#profiles-tbody [data-act="edit"]')
            pg.click('#profiles-tbody [data-act="edit"]')
            pg.wait_for_selector("#drawer-editor.open")
            b_ui.close()

        check("UI-E2E", "Full Roxy 01 UI flow (create/quick/reroll/fp-lib/kernels/health/dim/dark/edit) -> 0 errors",
              not console_errs and not page_errs and not http_errs and theme_mid == "dim" and theme_val == "dark",
              f"theme_mid={theme_mid!r}, theme={theme_val!r}, console_errs={console_errs}, page_errs={page_errs}, http_errs={http_errs}")

        passed = sum(1 for t, *_ in results if t == "PASS")
        failed = sum(1 for t, *_ in results if t != "PASS")
        print(f"\n================ ROUND 2 SUMMARY: {passed} PASS / {failed} FAIL-OR-VULN ================")
        if failed > 0:
            for t, dom, name, det in results:
                if t != "PASS":
                    print(f"  !! [{dom}] {name}: {det}")
            raise SystemExit(1)
        print("ALL ROUND 2 DEEP ADVERSARIAL CHECKS PASSED 100%!")
    finally:
        stop_proc(proc)
        probe.close()
        shutil.rmtree(tmp_data, ignore_errors=True)


if __name__ == "__main__":
    run_round2()
