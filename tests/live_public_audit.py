#!/usr/bin/env python3
"""
Real-Internet Passive Fingerprint & Anti-Bot Audit for Kameleo Local Rust Edition.
Uses REAL VISIBLE HEADED Chroma windows (`headless: false`) and raw minimal CDP WebSocket
WITHOUT sending `Runtime.enable` (so zero Playwright/Puppeteer CDP artifacts pollute scores).
Never solves/bypasses any CAPTCHA or Turnstile gate (logs & skips immediately if encountered).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENGINE_EXE = ROOT / "target" / "release" / "kameleo-engine.exe"
PORTABLE_DIR = ROOT / "dist" / "Kameleo-Portable-Win64"
OUT_DIR = pathlib.Path(tempfile.gettempdir()) / "kameleo_public_audit"
OUT_DIR.mkdir(parents=True, exist_ok=True)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def req_json(base: str, method: str, path: str, body=None, timeout: int = 30):
    data = None if body is None else json.dumps(body).encode("utf-8")
    hdrs = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


class RawCdpWs:
    """Minimal RFC 6455 WebSocket client for stealth CDP calls WITHOUT calling Runtime.enable."""
    def __init__(self, ws_url: str, timeout: float = 20.0):
        assert ws_url.startswith("ws://")
        rest = ws_url[5:]
        host_port, _, path = rest.partition("/")
        path = "/" + path
        host, _, port_s = host_port.partition(":")
        port = int(port_s or 80)
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        hs = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode()
        self.sock.sendall(hs)
        buf = b""
        while b"\r\n\r\n" not in buf:
            ch = self.sock.recv(4096)
            if not ch:
                raise EOFError("WS handshake closed")
            buf += ch
        hdr, _, self._extra = buf.partition(b"\r\n\r\n")
        if b" 101 " not in hdr.split(b"\r\n", 1)[0]:
            raise RuntimeError(f"WS upgrade failed: {hdr[:200]!r}")
        self._id = 0

    def _rx_exact(self, n: int) -> bytes:
        out = bytearray()
        if self._extra:
            take = min(n, len(self._extra))
            out.extend(self._extra[:take])
            self._extra = self._extra[take:]
        while len(out) < n:
            ch = self.sock.recv(n - len(out))
            if not ch:
                raise EOFError("WS EOF")
            out.extend(ch)
        return bytes(out)

    def send_text(self, text: str):
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        ln = len(payload)
        if ln < 126:
            header.append(0x80 | ln)
        elif ln < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", ln))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", ln))
        header.extend(mask)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv_frame(self) -> tuple[int, bytes]:
        b1, b2 = self._rx_exact(2)
        opcode = b1 & 0x0F
        masked = (b2 & 0x80) != 0
        ln = b2 & 0x7F
        if ln == 126:
            ln = struct.unpack("!H", self._rx_exact(2))[0]
        elif ln == 127:
            ln = struct.unpack("!Q", self._rx_exact(8))[0]
        mkey = self._rx_exact(4) if masked else b""
        data = self._rx_exact(ln)
        if masked:
            data = bytes(b ^ mkey[i & 3] for i, b in enumerate(data))
        return opcode, data

    def call(self, method: str, params: dict | None = None, session_id: str | None = None, timeout: float = 25.0):
        self._id += 1
        req_id = self._id
        msg = {"id": req_id, "method": method, "params": params or {}}
        if session_id:
            msg["sessionId"] = session_id
        self.send_text(json.dumps(msg))
        deadline = time.time() + timeout
        self.sock.settimeout(timeout)
        while time.time() < deadline:
            op, data = self.recv_frame()
            if op == 8:
                raise EOFError("WS closed")
            if op == 9:  # ping -> pong
                continue
            if op != 1:
                continue
            obj = json.loads(data.decode("utf-8", errors="ignore"))
            if obj.get("id") == req_id:
                if "error" in obj:
                    raise RuntimeError(f"CDP error on {method}: {obj['error']}")
                return obj.get("result", {})
        raise TimeoutError(f"CDP timeout on {method}")

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


def eval_on_page(cdp_http: str, url: str, wait_secs: float, extract_js: str, shot_name: str | None = None):
    """Open URL in a fresh tab via raw CDP WITHOUT Runtime.enable, wait for passive scoring, then extract once."""
    targets = json.loads(urllib.request.urlopen(f"{cdp_http}/json/list", timeout=10).read())
    page_target = next((t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")), None)
    if not page_target:
        raise RuntimeError("No page target found")
    ws = RawCdpWs(page_target["webSocketDebuggerUrl"], timeout=35.0)
    try:
        # Navigate cleanly WITHOUT calling Runtime.enable!
        ws.call("Page.navigate", {"url": url})
        time.sleep(wait_secs)
        # Check title/body first for CAPTCHA/Turnstile gate (NEVER bypass/click!)
        gate = ws.call("Runtime.evaluate", {
            "expression": """(() => {
                const t = (document.title || '').toLowerCase();
                const b = (document.body ? document.body.innerText : '').toLowerCase();
                const hasTurnstile = !!document.querySelector('iframe[src*="challenges.cloudflare.com"], .cf-turnstile, #challenge-running');
                return {
                    title: document.title,
                    gated: hasTurnstile || t.includes('just a moment') || b.includes('verify you are human') || b.includes('checking your browser'),
                    url: location.href,
                };
            })()""",
            "returnByValue": True,
        })
        gval = gate.get("result", {}).get("value") or {}
        if gval.get("gated"):
            return {"status": "CAPTCHA_GATED_SKIPPED", "meta": gval}

        res = ws.call("Runtime.evaluate", {
            "expression": extract_js,
            "awaitPromise": True,
            "returnByValue": True,
        }, timeout=30.0)
        val = res.get("result", {}).get("value")
        if shot_name:
            try:
                shot = ws.call("Page.captureScreenshot", {"format": "png"}, timeout=15.0)
                if shot.get("data"):
                    (OUT_DIR / shot_name).write_bytes(base64.b64decode(shot["data"]))
            except Exception:
                pass
        return {"status": "OK", "url": gval.get("url"), "title": gval.get("title"), "data": val}
    finally:
        ws.close()


CREEPJS_EXTRACT = r"""(async () => {
    // Wait up to 18s for CreepJS to finish computing fp-id & lies
    const start = Date.now();
    while (Date.now() - start < 18000) {
        const txt = document.body ? document.body.innerText : '';
        if (txt.includes('FP ID:') && !txt.includes('Computing...')) break;
        await new Promise(r => setTimeout(r, 500));
    }
    const txt = document.body ? document.body.innerText : '';
    const lines = txt.split('\n').map(l => l.trim()).filter(Boolean);
    const pick = (prefix) => lines.find(l => l.toLowerCase().includes(prefix.toLowerCase())) || '';
    const liesEl = document.querySelector('#fingerprint-data .lies-count, .lies');
    const lieItems = Array.from(document.querySelectorAll('.lies-list, .lie, [class*="lie"]')).map(e => e.innerText.trim()).filter(Boolean).slice(0, 20);
    const redItems = Array.from(document.querySelectorAll('.blocked, .trash, .lies, .alert, .warning, .fail')).map(e => e.innerText.trim().slice(0, 140)).filter(Boolean).slice(0, 30);
    return {
        headerSnippet: lines.slice(0, 45),
        liesLine: pick('lies'),
        headlessLine: pick('headless'),
        stealthLine: pick('stealth'),
        crowdLine: pick('crowd'),
        workerLine: pick('worker'),
        webglLine: pick('webgl'),
        canvasLine: pick('canvas'),
        audioLine: pick('audio'),
        fontsLine: pick('fonts'),
        tzLine: pick('timezone'),
        redItems,
    };
})()"""

SANNYSOFT_EXTRACT = r"""(async () => {
    await new Promise(r => setTimeout(r, 1500));
    const rows = Array.from(document.querySelectorAll('table tr')).map(tr => {
        const tds = Array.from(tr.querySelectorAll('td'));
        if (tds.length < 2) return null;
        return {
            test: tds[0].innerText.trim(),
            result: tds[1].innerText.trim().slice(0, 140),
            cls: tds[1].className || '',
        };
    }).filter(Boolean);
    const failed = rows.filter(r => r.cls.includes('failed') || r.cls.includes('warn'));
    return { total: rows.length, failedCount: failed.length, failed, allRows: rows };
})()"""

BROWSERLEAKS_WEBGL_EXTRACT = r"""(async () => {
    await new Promise(r => setTimeout(r, 1500));
    const kv = {};
    document.querySelectorAll('table tr').forEach(tr => {
        const tds = tr.querySelectorAll('td, th');
        if (tds.length >= 2) {
            const k = tds[0].innerText.trim();
            const v = tds[1].innerText.trim();
            if (k && v && Object.keys(kv).length < 40) kv[k] = v.slice(0, 160);
        }
    });
    return kv;
})()"""

BROWSERLEAKS_WEBRTC_EXTRACT = r"""(async () => {
    await new Promise(r => setTimeout(r, 3000));
    const txt = document.body ? document.body.innerText : '';
    const lines = txt.split('\n').map(l => l.trim()).filter(Boolean);
    return { snippet: lines.slice(0, 50) };
})()"""

IPHEY_EXTRACT = r"""(async () => {
    const start = Date.now();
    while (Date.now() - start < 15000) {
        const txt = (document.body ? document.body.innerText : '').toLowerCase();
        if (txt.includes('trustworthy') || txt.includes('unreliable') || txt.includes('suspicious')) break;
        await new Promise(r => setTimeout(r, 500));
    }
    const lines = (document.body ? document.body.innerText : '').split('\n').map(l => l.trim()).filter(Boolean);
    return { snippet: lines.slice(0, 65) };
})()"""

DEVICEINFO_EXTRACT = r"""(async () => {
    const start = Date.now();
    while (Date.now() - start < 12000) {
        const txt = (document.body ? document.body.innerText : '');
        if (txt.includes('isBot') || txt.includes('human') || txt.includes('bot') && txt.length > 400) break;
        await new Promise(r => setTimeout(r, 500));
    }
    const lines = (document.body ? document.body.innerText : '').split('\n').map(l => l.trim()).filter(Boolean);
    return { snippet: lines.slice(0, 60) };
})()"""

PIXELSCAN_EXTRACT = r"""(async () => {
    const start = Date.now();
    while (Date.now() - start < 18000) {
        const txt = (document.body ? document.body.innerText : '').toLowerCase();
        if (txt.includes('consistent') || txt.includes('inconsistent') || txt.includes('masking') || txt.includes('browser fingerprint')) {
            if (!txt.includes('checking...')) break;
        }
        await new Promise(r => setTimeout(r, 600));
    }
    const lines = (document.body ? document.body.innerText : '').split('\n').map(l => l.trim()).filter(Boolean);
    return { snippet: lines.slice(0, 70) };
})()"""


def run_public_audit():
    # 1. Fetch real egress IP/TZ/Geo so test profiles match egress IP cleanly
    egress = json.loads(urllib.request.urlopen(
        "http://ip-api.com/json/?fields=status,country,countryCode,city,lat,lon,timezone,query", timeout=10
    ).read().decode())
    print(f"Egress IP: {egress['query']} | {egress['countryCode']} {egress['city']} | TZ: {egress['timezone']} ({egress['lat']}, {egress['lon']})")

    tmp_data = pathlib.Path(tempfile.mkdtemp(prefix="km_pub_audit_"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [str(ENGINE_EXE), "--host", "127.0.0.1", "--port", str(port), "--data-dir", str(tmp_data), "--headless-server"],
        cwd=str(PORTABLE_DIR),
    )
    for _ in range(100):
        try:
            if urllib.request.urlopen(f"{base}/api/health", timeout=1).status == 200:
                break
        except Exception:
            time.sleep(0.1)

    report = {"egress": egress, "profiles": {}}
    try:
        for label, os_fam in [("windows_headed", "windows"), ("macos_cross_os_headed", "macos")]:
            print(f"\n==================== LIVE PUBLIC AUDIT: {label} ====================")
            prof = req_json(base, "POST", "/api/profiles", {
                "name": f"LivePub-{label}",
                "osFamily": os_fam,
                "spoofing": {
                    "canvas": "intelligent",
                    "webgl": "noise",
                    "audio": "noise",
                    "fonts": "automatic",
                    "timezone": {"mode": "manual", "value": egress["timezone"]},
                    "language": "en-US",
                    "languages": "en-US,en",
                    "webrtc": {"mode": "manual", "publicIp": egress["query"]},
                    "geolocation": {"mode": "manual", "latitude": egress["lat"], "longitude": egress["lon"], "accuracy": 80},
                },
                "browserSettings": {"headless": False},
            })
            pid = prof["id"]
            print(f"  Profile GPU: {prof['fingerprint']['webglMeta']['renderer']}")
            print(f"  Profile WebGPU: {prof['fingerprint']['webGPUAdapterInfo']}")
            rt = req_json(base, "POST", f"/api/profiles/{pid}/start", {})
            cdp_http = rt["cdpHttpUrl"]
            prof_res = {"fingerprint": prof["fingerprint"]["webglMeta"], "sites": {}}
            try:
                sites = [
                    ("tls_browserleaks", "https://tls.browserleaks.com/json", 3.0, "JSON.parse(document.body.innerText)", None),
                    ("sannysoft", "https://bot.sannysoft.com/", 3.5, SANNYSOFT_EXTRACT, f"{label}_sannysoft.png"),
                    ("creepjs", "https://abrahamjuliot.github.io/creepjs/", 8.0, CREEPJS_EXTRACT, f"{label}_creepjs.png"),
                    ("browserleaks_webgl", "https://browserleaks.com/webgl", 4.0, BROWSERLEAKS_WEBGL_EXTRACT, None),
                    ("browserleaks_webrtc", "https://browserleaks.com/webrtc", 4.5, BROWSERLEAKS_WEBRTC_EXTRACT, None),
                    ("iphey", "https://iphey.com/", 7.0, IPHEY_EXTRACT, f"{label}_iphey.png"),
                    ("deviceinfo", "https://deviceandbrowserinfo.com/are_you_a_bot", 5.0, DEVICEINFO_EXTRACT, f"{label}_deviceinfo.png"),
                    ("pixelscan", "https://pixelscan.net/fingerprint-check", 7.0, PIXELSCAN_EXTRACT, f"{label}_pixelscan.png"),
                ]
                for sname, surl, wsec, js, shot in sites:
                    print(f"  -> Visiting {sname} ({surl})...")
                    try:
                        res = eval_on_page(cdp_http, surl, wsec, js, shot)
                        prof_res["sites"][sname] = res
                        st = res.get("status")
                        if st != "OK":
                            print(f"     [{st}] {res.get('meta')}")
                        elif sname == "sannysoft":
                            d = res["data"]
                            print(f"     Sannysoft: {d['total'] - d['failedCount']}/{d['total']} PASS | failed={d['failed']}")
                        elif sname == "creepjs":
                            d = res["data"]
                            print(f"     CreepJS head: {d['headerSnippet'][:18]}")
                            print(f"     CreepJS redItems ({len(d['redItems'])}): {d['redItems'][:8]}")
                        elif sname == "tls_browserleaks":
                            d = res["data"] or {}
                            print(f"     TLS: ja4={d.get('ja4')} | akamai={d.get('akamai_text')[:60] if d.get('akamai_text') else None} | ua={d.get('user_agent')}")
                        elif sname == "iphey":
                            print(f"     IPhey: {res['data']['snippet'][:25]}")
                        elif sname == "deviceinfo":
                            print(f"     DeviceInfo: {res['data']['snippet'][:25]}")
                        elif sname == "pixelscan":
                            print(f"     Pixelscan: {res['data']['snippet'][:25]}")
                        elif sname == "browserleaks_webgl":
                            d = res["data"] or {}
                            print(f"     BL-WebGL: Vendor={d.get('Unmasked Vendor')} | Renderer={d.get('Unmasked Renderer')}")
                        elif sname == "browserleaks_webrtc":
                            print(f"     BL-WebRTC: {res['data']['snippet'][:22]}")
                    except Exception as e:
                        print(f"     [ERROR] {sname}: {e}")
                        prof_res["sites"][sname] = {"status": "ERROR", "error": str(e)}
            finally:
                req_json(base, "POST", f"/api/profiles/{pid}/stop", {})
            report["profiles"][label] = prof_res

        out_json = OUT_DIR / "live_public_audit_report.json"
        out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nSaved full live public audit report -> {out_json}")
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()
        shutil.rmtree(tmp_data, ignore_errors=True)


if __name__ == "__main__":
    run_public_audit()
