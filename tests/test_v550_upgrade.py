#!/usr/bin/env python3
"""
Comprehensive end-to-end verification suite for Kameleo-RS v2.1.0 (Kameleo v5.5.0 parity):
  1. Unspoofed Chroma 158 GREASE brand formula check (secure origin http://127.0.0.1)
  2. Engine health & dual-engine kernel discovery (Chroma 158 + Junglefox 158)
  3. Chrome 158 + Edge 158 + cross-major 156->158 auto-alignment + default webgl='off' + QUIC SOCKS5 UDP
  4. Safari 27 (macOS on Chroma 158) live JS verification (all 7 Chrome-only APIs hidden + Apple GPU)
  5. Junglefox 158 (Firefox) full real-browser verification:
     - Pure-Rust Juggler bootstrap (zero KameleoExtension.xpi / geckodriver.exe)
     - HTTP headers (User-Agent, Accept-Language, Cookie) + JS navigator/screen/timezone/WebGL/Canvas/webdriver
     - Pre-start staged cookies -> live Juggler cookie CRUD -> graceful Browser.close -> moz_cookies offline persistence & session purge
     - Authenticated SOCKS5 proxy remote DNS + zero WebRTC UDP STUN leak
  6. Server-side paginated search API: POST /api/profiles/search & POST /profiles/search
     (>=25 profiles, #tag, scalar/OR/range filters, live lifetimeState, multi-sort, pagination, cross-origin 403)
  7. Roxy 01 UI Playwright smoke test (0 console/page errors, Safari->macOS auto-sync, Firefox SOCKS5 warning, WebGL default off, QUIC toggle)
"""

import base64
import hashlib
import http.server
import json
import os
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
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
ENGINE_EXE = ROOT / "target" / "release" / "kameleo-engine.exe"


def workspace_version() -> str:
    """The engine version the build reports: `[workspace.package] version` of the workspace Cargo.toml."""
    import tomllib

    with open(ROOT / "Cargo.toml", "rb") as f:
        return tomllib.load(f)["workspace"]["package"]["version"]


EXPECTED_VERSION = workspace_version()
API_TOKEN = ""


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fetch_ui_token(base: str) -> str:
    with urllib.request.urlopen(f"{base}/", timeout=5) as r:
        html = r.read().decode("utf-8", errors="replace")
    m = re.search(r'<meta\s+name="kameleo-token"\s+content="([^"]+)"', html)
    return m.group(1) if m else ""


def req_raw(base: str, method: str, path: str, body=None, extra_headers=None, timeout=45):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    if API_TOKEN:
        hdrs["X-Kameleo-Token"] = API_TOKEN
    if extra_headers:
        hdrs.update(extra_headers)
    req = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", errors="replace")
            return r.status, json.loads(raw) if raw.strip().startswith(("{", "[")) else raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = raw
        return e.code, parsed


def req_json(base: str, method: str, path: str, body=None, timeout=45):
    code, parsed = req_raw(base, method, path, body=body, timeout=timeout)
    if code >= 400:
        raise RuntimeError(f"HTTP {code} {method} {path}: {parsed}")
    return parsed


# ---------------------------------------------------------------------------
# Minimal RFC 6455 stdlib WebSocket client (for Juggler WS RPC verification)
# ---------------------------------------------------------------------------
class SimpleWs:
    def __init__(self, url: str, headers=None, timeout: float = 10.0):
        m = re.match(r"^ws://([^/:]+):(\d+)(/.*)$", url)
        if not m:
            raise ValueError(f"Unsupported WS URL: {url}")
        host, port, path = m.group(1), int(m.group(2)), m.group(3)
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host}:{port}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        for k, v in (headers or {}).items():
            req_lines.append(f"{k}: {v}")
        req_lines.append("")
        req_lines.append("")
        self.sock.sendall("\r\n".join(req_lines).encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WS handshake closed")
            buf += chunk
        status_line = buf.split(b"\r\n", 1)[0].decode("ascii", "replace")
        if "101" not in status_line:
            raise RuntimeError(f"WS handshake failed: {status_line}")
        self._extra = buf.split(b"\r\n\r\n", 1)[1]

    def _recv_exact(self, n: int) -> bytes:
        out = bytearray()
        if self._extra:
            take = min(n, len(self._extra))
            out.extend(self._extra[:take])
            self._extra = self._extra[take:]
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise EOFError("WS closed")
            out.extend(chunk)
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
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def recv_text(self) -> str:
        while True:
            b1, b2 = self._recv_exact(2)
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            ln = b2 & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", self._recv_exact(2))[0]
            elif ln == 127:
                ln = struct.unpack("!Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if masked else b""
            data = self._recv_exact(ln)
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                raise EOFError("WS close frame")
            if opcode == 0x9:  # ping -> pong
                self.sock.sendall(bytes([0x8A, 0x80]) + b"\x00\x00\x00\x00")
                continue
            if opcode == 0x1:
                return data.decode("utf-8", "replace")

    def rpc(self, call_id: int, method: str, params=None, timeout: float = 10.0):
        self.sock.settimeout(timeout)
        msg = {"id": call_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send_text(json.dumps(msg))
        deadline = time.time() + timeout
        while time.time() < deadline:
            raw = self.recv_text()
            obj = json.loads(raw)
            if obj.get("id") == call_id:
                return obj
        raise TimeoutError(f"Timeout waiting for RPC {method}")

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Local HTTP Probe Server (records headers & collects JS probe beacons)
# ---------------------------------------------------------------------------
PROBE_JS_HTML = r"""<!doctype html>
<html><head><meta charset="utf-8"><title>Probe</title></head>
<body>
<div id="out">probing...</div>
<script>
(async () => {
  const res = {
    ua: navigator.userAgent,
    platform: navigator.platform,
    oscpu: navigator.oscpu ?? null,
    language: navigator.language,
    languages: Array.from(navigator.languages || []),
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    screen: { w: screen.width, h: screen.height, aw: screen.availWidth, ah: screen.availHeight, cd: screen.colorDepth, dpr: window.devicePixelRatio },
    hw: navigator.hardwareConcurrency,
    mem: ('deviceMemory' in navigator) ? navigator.deviceMemory : '__UNDEFINED__',
    touch: navigator.maxTouchPoints,
    webdriver: navigator.webdriver,
    cookieDoc: document.cookie,
    hasUaData: ('userAgentData' in navigator) && navigator.userAgentData !== undefined,
    hasConnection: ('connection' in navigator) && navigator.connection !== undefined,
    hasBattery: ('getBattery' in navigator) && navigator.getBattery !== undefined,
    hasBluetooth: ('bluetooth' in navigator) && navigator.bluetooth !== undefined,
    hasDevicePosture: ('devicePosture' in navigator) && navigator.devicePosture !== undefined,
    hasScreenDetails: ('getScreenDetails' in window) && window.getScreenDetails !== undefined,
    hasRtc: typeof RTCPeerConnection !== 'undefined',
    rtcBlocked: false,
    webgl: null,
    canvas1: null,
    canvas2: null,
    uaDataBrands: null,
    uaDataFull: null,
  };
  try {
    if (navigator.userAgentData) {
      res.uaDataBrands = navigator.userAgentData.brands;
      const hi = await navigator.userAgentData.getHighEntropyValues(['uaFullVersion', 'fullVersionList', 'platform', 'platformVersion', 'architecture']);
      res.uaDataFull = hi;
    }
  } catch (e) { res.uaDataErr = String(e); }

  try {
    const c = document.createElement('canvas');
    const gl = c.getContext('webgl') || c.getContext('experimental-webgl');
    if (gl) {
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      res.webgl = {
        v7936: gl.getParameter(7936),
        r7937: gl.getParameter(7937),
        uVendor: dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : null,
        uRenderer: dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : null,
      };
    }
  } catch (e) { res.webglErr = String(e); }

  function drawCanvas() {
    const c = document.createElement('canvas');
    c.width = 240; c.height = 60;
    const ctx = c.getContext('2d');
    ctx.fillStyle = '#f60';
    ctx.fillRect(10, 10, 120, 30);
    ctx.fillStyle = '#069';
    ctx.font = '14px Arial';
    ctx.fillText('Kameleo-Junglefox-IC-Test', 14, 30);
    return c.toDataURL();
  }
  try {
    res.canvas1 = drawCanvas();
    res.canvas2 = drawCanvas();
  } catch (e) { res.canvasErr = String(e); }

  // Attempt WebRTC STUN ICE gathering to test leak protection if requested via ?stun=port
  const sp = new URLSearchParams(location.search);
  const stunPort = sp.get('stun');
  if (stunPort) {
    if (typeof RTCPeerConnection === 'undefined') {
      res.rtcBlocked = true;
    } else {
      try {
        const pc = new RTCPeerConnection({ iceServers: [{ urls: `stun:127.0.0.1:${stunPort}` }] });
        pc.createDataChannel('t');
        const offer = await pc.createOffer();
        await pc.setLocalDescription(offer);
        await new Promise((r) => setTimeout(r, 800));
        pc.close();
      } catch (e) {
        res.rtcBlocked = true;
        res.rtcErr = String(e);
      }
    }
  }

  window.__PROBE__ = res;
  const tag = sp.get('tag') || 'default';
  try {
    await fetch('/report?tag=' + encodeURIComponent(tag), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(res),
    });
  } catch (e) {}
  document.getElementById('out').textContent = 'DONE:' + tag;
})();
</script>
</body></html>
"""


class ProbeServer:
    def __init__(self):
        self.port = free_port()
        self.headers_by_tag = {}
        self.reports_by_tag = {}
        self.events = {}
        self.lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                tag = "default"
                if "tag=" in self.path:
                    tag = self.path.split("tag=", 1)[1].split("&", 1)[0]
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with parent.lock:
                    parent.headers_by_tag[tag] = hdrs
                if self.path.startswith("/headers"):
                    body = json.dumps(hdrs).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = PROBE_JS_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                tag = "default"
                if "tag=" in self.path:
                    tag = self.path.split("tag=", 1)[1].split("&", 1)[0]
                ln = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(ln) if ln > 0 else b"{}"
                data = json.loads(raw.decode("utf-8", "replace"))
                with parent.lock:
                    parent.reports_by_tag[tag] = data
                    ev = parent.events.get(tag)
                    if ev:
                        ev.set()
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        class ThreadingHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self.srv = ThreadingHTTP(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def prepare(self, tag: str) -> threading.Event:
        with self.lock:
            self.reports_by_tag.pop(tag, None)
            self.headers_by_tag.pop(tag, None)
            ev = threading.Event()
            self.events[tag] = ev
            return ev

    def wait_report(self, tag: str, timeout: float = 20.0):
        with self.lock:
            if tag in self.reports_by_tag:
                return self.reports_by_tag[tag], self.headers_by_tag.get(tag, {})
            ev = self.events.setdefault(tag, threading.Event())
        ev.wait(timeout)
        with self.lock:
            return self.reports_by_tag.get(tag), self.headers_by_tag.get(tag, {})

    def close(self):
        try:
            self.srv.shutdown()
            self.srv.server_close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Local Authenticated SOCKS5 Proxy (supports domain redirect for remote DNS test)
# ---------------------------------------------------------------------------
class LocalAuthSocks5:
    def __init__(self, username: str, password: str, domain_redirect_port: int):
        self.port = free_port()
        self.username = username
        self.password = password
        self.domain_redirect_port = domain_redirect_port
        self.seen_domains = []
        self.stop_ev = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.listen(32)
        self.sock.settimeout(0.5)
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def _accept_loop(self):
        while not self.stop_ev.is_set():
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _recv_exact(self, c: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = c.recv(n - len(buf))
            if not chunk:
                raise EOFError()
            buf.extend(chunk)
        return bytes(buf)

    def _handle(self, c: socket.socket):
        up = None
        try:
            c.settimeout(10)
            ver, nmethods = self._recv_exact(c, 2)
            methods = self._recv_exact(c, nmethods)
            if ver != 5 or 2 not in methods:
                c.sendall(b"\x05\xff")
                return
            c.sendall(b"\x05\x02")
            aver, ulen = self._recv_exact(c, 2)
            user = self._recv_exact(c, ulen).decode("utf-8", "replace")
            plen = self._recv_exact(c, 1)[0]
            pwd = self._recv_exact(c, plen).decode("utf-8", "replace")
            if user != self.username or pwd != self.password:
                c.sendall(b"\x01\x01")
                return
            c.sendall(b"\x01\x00")

            ver, cmd, _, atyp = self._recv_exact(c, 4)
            if atyp == 1:
                host = socket.inet_ntoa(self._recv_exact(c, 4))
            elif atyp == 3:
                dlen = self._recv_exact(c, 1)[0]
                host = self._recv_exact(c, dlen).decode("utf-8", "replace")
                self.seen_domains.append(host)
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._recv_exact(c, 16))
            else:
                c.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            dst_port = struct.unpack("!H", self._recv_exact(c, 2))[0]

            if cmd != 1:
                c.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return

            target_host = "127.0.0.1" if host.endswith(".invalid") else host
            target_port = self.domain_redirect_port if host.endswith(".invalid") else dst_port
            up = socket.create_connection((target_host, target_port), timeout=5)
            c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", target_port))

            def pump(src, dst):
                try:
                    while True:
                        d = src.recv(16384)
                        if not d:
                            break
                        dst.sendall(d)
                except Exception:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except Exception:
                        pass

            t1 = threading.Thread(target=pump, args=(c, up), daemon=True)
            t2 = threading.Thread(target=pump, args=(up, c), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=15)
            t2.join(timeout=15)
        except Exception:
            pass
        finally:
            for s in (c, up):
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass

    def close(self):
        self.stop_ev.set()
        try:
            self.sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Local UDP STUN leak trap
# ---------------------------------------------------------------------------
class UdpLeakTrap:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.3)
        self.packets = []
        self.stop_ev = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while not self.stop_ev.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
                self.packets.append((addr, len(data)))
            except socket.timeout:
                continue
            except OSError:
                break

    def close(self):
        self.stop_ev.set()
        try:
            self.sock.close()
        except Exception:
            pass


def expected_grease(major: int):
    greasy_chars = [' ', '(', ':', '-', '.', '/', ')', ';', '=', '?', '_']
    greased_vers = ['8', '99', '24']
    return {
        "brand": f"Not{greasy_chars[major % len(greasy_chars)]}A{greasy_chars[(major + 1) % len(greasy_chars)]}Brand",
        "version": greased_vers[major % len(greased_vers)],
    }


def main():
    global API_TOKEN
    if not ENGINE_EXE.exists():
        print(f"ERROR: {ENGINE_EXE} not found")
        sys.exit(1)

    probe = ProbeServer()
    socks5 = LocalAuthSocks5("ffuser", "ffpass", probe.port)
    udp_trap = UdpLeakTrap()
    tmp_data = Path(tempfile.mkdtemp(prefix="km_v550_upgrade_"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"

    proc = subprocess.Popen(
        [str(ENGINE_EXE), "--host", "127.0.0.1", "--port", str(port), "--data-dir", str(tmp_data), "--headless-server"],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )

    results = []

    def check(cat: str, name: str, ok: bool, detail: str):
        tag = "PASS" if ok else "FAIL"
        results.append((tag, cat, name, detail))
        print(f"  [{tag:4s}] [{cat:12s}] {name}: {detail}")

    try:
        for _ in range(120):
            try:
                with urllib.request.urlopen(f"{base}/api/health", timeout=1) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.1)
        API_TOKEN = fetch_ui_token(base)

        # =====================================================================
        # 1. Health & Dual-Engine Kernel Discovery
        # =====================================================================
        print("\n=== [1] Health & Dual-Engine Kernel Discovery ===")
        health = req_json(base, "GET", "/api/health")
        kernels = req_json(base, "GET", "/api/kernels")["kernels"]
        chroma_k = next((k for k in kernels if k.get("engine") == "chroma"), None)
        jf_k = next((k for k in kernels if k.get("engine") == "junglefox"), None)
        check("Health", f"Version {EXPECTED_VERSION} (workspace Cargo.toml) + dualEngine + quicSocks5Udp",
              health.get("version") == EXPECTED_VERSION and health.get("dualEngine") is True and health.get("quicSocks5Udp") is True,
              f"ver={health.get('version')} (expected {EXPECTED_VERSION}), chroma={health.get('activeChromaVersion')}, jf={health.get('activeJunglefoxVersion')}")
        check("Kernels", "Chroma 158 + Junglefox 158 discovered & sorted semantically",
              chroma_k is not None and chroma_k["majorVersion"] >= 158 and jf_k is not None and jf_k["majorVersion"] >= 158,
              f"chroma={chroma_k and chroma_k['id']}, jf={jf_k and jf_k['id']}")

        # =====================================================================
        # 2. Unspoofed Chroma 158 GREASE check (real binary vs our formula)
        # =====================================================================
        print("\n=== [2] Unspoofed Chroma 158 GREASE Formula Parity ===")
        raw_chrome_exe = chroma_k["exePath"]
        raw_udd = tmp_data / "raw_chroma158"
        raw_cdp = free_port()
        ev_raw = probe.prepare("raw158")
        raw_proc = subprocess.Popen([
            raw_chrome_exe,
            "--headless=new",
            "--no-first-run",
            "--no-default-browser-check",
            f"--remote-debugging-port={raw_cdp}",
            f"--user-data-dir={raw_udd}",
            f"http://127.0.0.1:{probe.port}/?tag=raw158",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            raw_rep, _ = probe.wait_report("raw158", timeout=15)
        finally:
            raw_proc.terminate()
            try:
                raw_proc.wait(timeout=5)
            except Exception:
                raw_proc.kill()
        exp_g158 = expected_grease(chroma_k["majorVersion"])
        raw_brands = (raw_rep or {}).get("uaDataBrands") or []
        check("GREASE-158", f"Unspoofed Chroma {chroma_k['majorVersion']} real GREASE matches formula",
              exp_g158 in raw_brands,
              f"actual={raw_brands}, expected_grease={exp_g158}")

        # =====================================================================
        # 3. Chrome 158 + Cross-Major 156->158 Auto-Alignment + Edge 158 + Defaults
        # =====================================================================
        print("\n=== [3] Chrome 158, Cross-Major 156->158 Alignment & Edge 158 ===")
        p_def = req_json(base, "POST", "/api/profiles", {"name": "DefaultCheck", "osFamily": "windows"})
        check("Defaults", "New profile defaults webgl='off' & proxy.quicSocks5Udp=true",
              p_def["spoofing"]["webgl"] == "off" and p_def["proxy"]["quicSocks5Udp"] is True,
              f"webgl={p_def['spoofing']['webgl']}, quic={p_def['proxy']['quicSocks5Udp']}")

        # Simulate a legacy saved Chroma 156 profile launching on Chroma 158
        legacy_fp = dict(p_def["fingerprint"])
        legacy_fp["browser"] = {"product": "chrome", "major": 156, "version": "156.0.8078.36"}
        legacy_fp["userAgent"] = {
            "full": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.8078.36 Safari/537.36",
            "reduced": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
            "metadata": {
                **p_def["fingerprint"]["userAgent"]["metadata"],
                "fullVersion": "156.0.8078.36",
                "brandVersionList": [{"brand": "Not:A-Brand", "version": "8"}, {"brand": "Chromium", "version": "156"}, {"brand": "Google Chrome", "version": "156"}],
            },
        }
        p_xmajor = req_json(base, "POST", "/api/profiles", {
            "name": "CrossMajor156to158",
            "fingerprint": legacy_fp,
            "browserSettings": {"headless": True, "startPage": f"http://127.0.0.1:{probe.port}/?tag=xmajor"},
        })
        probe.prepare("xmajor")
        req_json(base, "POST", f"/api/profiles/{p_xmajor['id']}/start", {})
        try:
            xm_rep, xm_hdrs = probe.wait_report("xmajor", timeout=20)
        finally:
            req_json(base, "POST", f"/api/profiles/{p_xmajor['id']}/stop", {})
        xm_hi = (xm_rep or {}).get("uaDataFull") or {}
        check("CrossMajor", "Saved 156 profile auto-aligned to Chroma 158 UA + uaFullVersion + GREASE",
              xm_rep is not None
              and f"Chrome/{chroma_k['majorVersion']}.0.0.0" in xm_rep["ua"]
              and xm_hi.get("uaFullVersion") == chroma_k["fullVersion"]
              and exp_g158 in (xm_rep.get("uaDataBrands") or []),
              f"ua={xm_rep and xm_rep['ua']!r}, full={xm_hi.get('uaFullVersion')}, brands={xm_rep and xm_rep.get('uaDataBrands')}")

        # Edge 158
        p_edge = req_json(base, "POST", "/api/profiles", {
            "name": "Edge158Live",
            "osFamily": "windows",
            "browserProduct": "edge",
            "browserSettings": {"headless": True, "startPage": f"http://127.0.0.1:{probe.port}/?tag=edge158"},
        })
        probe.prepare("edge158")
        req_json(base, "POST", f"/api/profiles/{p_edge['id']}/start", {})
        try:
            ed_rep, ed_hdrs = probe.wait_report("edge158", timeout=20)
        finally:
            req_json(base, "POST", f"/api/profiles/{p_edge['id']}/stop", {})
        # Real Edge reports its OWN build (Chromium 158.0.8127.x ships as Edge 158.0.4370.x, runtime-chromium#5):
        # uaFullVersion and the "Microsoft Edge" fullVersionList entry carry the Edge build of the kernel's major,
        # while the "Chromium" entry keeps the kernel's Chromium build.
        ed_hi = (ed_rep or {}).get("uaDataFull") or {}
        ed_full = ed_hi.get("uaFullVersion") or ""
        ed_fvl = {b.get("brand"): b.get("version") for b in (ed_hi.get("fullVersionList") or [])}
        check("Edge-158", "Edge 158 live UA + Microsoft Edge brand + Edge-build uaFullVersion (Chromium build on the Chromium brand)",
              ed_rep is not None
              and f"Edg/{chroma_k['majorVersion']}.0.0.0" in ed_rep["ua"]
              and {"brand": "Microsoft Edge", "version": str(chroma_k["majorVersion"])} in (ed_rep.get("uaDataBrands") or [])
              and ed_full.startswith(f"{chroma_k['majorVersion']}.0.")
              and ed_full != chroma_k["fullVersion"]
              and ed_fvl.get("Microsoft Edge") == ed_full
              and ed_fvl.get("Chromium") == chroma_k["fullVersion"],
              f"ua={ed_rep and ed_rep['ua']!r}, brands={ed_rep and ed_rep.get('uaDataBrands')}, "
              f"uaFullVersion={ed_full}, fullVersionList={ed_fvl}, chromium={chroma_k['fullVersion']}")

        # =====================================================================
        # 4. Safari 27 (macOS on Chroma 158) Live JS Verification
        # =====================================================================
        print("\n=== [4] Safari 27 (macOS on Chroma 158) Live JS Verification ===")
        p_saf = req_json(base, "POST", "/api/profiles", {
            "name": "Safari27Live",
            "osFamily": "macos",
            "browserProduct": "safari",
            "browserSettings": {"headless": True, "startPage": f"http://127.0.0.1:{probe.port}/?tag=safari27"},
        })
        probe.prepare("safari27")
        req_json(base, "POST", f"/api/profiles/{p_saf['id']}/start", {})
        try:
            saf_rep, saf_hdrs = probe.wait_report("safari27", timeout=20)
        finally:
            req_json(base, "POST", f"/api/profiles/{p_saf['id']}/stop", {})
        saf_ok = (
            saf_rep is not None
            and "Version/27.0.1 Safari/605.1.15" in saf_rep["ua"]
            and "Chrome/" not in saf_rep["ua"]
            and saf_hdrs.get("user-agent") == saf_rep["ua"]
            and saf_rep["platform"] == "MacIntel"
            and saf_rep["hasUaData"] is False
            and saf_rep["mem"] == "__UNDEFINED__"
            and saf_rep["hasConnection"] is False
            and saf_rep["hasBattery"] is False
            and saf_rep["hasBluetooth"] is False
            and saf_rep["hasDevicePosture"] is False
            and saf_rep["hasScreenDetails"] is False
            and (saf_rep.get("webgl") or {}).get("uVendor") == "Apple Inc."
            and (saf_rep.get("webgl") or {}).get("uRenderer") == "Apple GPU"
        )
        check("Safari-27", "Safari 27 UA/MacIntel/Apple GPU + all 7 Chrome-only APIs hidden",
              saf_ok,
              f"ua={saf_rep and saf_rep['ua']!r}, flags={{uaData:{saf_rep and saf_rep['hasUaData']}, mem:{saf_rep and saf_rep['mem']}, conn:{saf_rep and saf_rep['hasConnection']}, bat:{saf_rep and saf_rep['hasBattery']}, bt:{saf_rep and saf_rep['hasBluetooth']}, posture:{saf_rep and saf_rep['hasDevicePosture']}, scrDet:{saf_rep and saf_rep['hasScreenDetails']}}}, gl={saf_rep and saf_rep.get('webgl')}")

        # =====================================================================
        # 5. Junglefox 158 (Firefox) Full Real Browser + Cookies + SOCKS5 Anti-Leak
        # =====================================================================
        print("\n=== [5] Junglefox 158 (Firefox) Live Real-Browser + Juggler + Cookies + SOCKS5 ===")
        p_ff = req_json(base, "POST", "/api/profiles", {
            "name": "Junglefox158Live",
            "osFamily": "windows",
            "browserProduct": "firefox",
            "spoofing": {
                "canvas": "intelligent",
                "timezone": {"mode": "manual", "value": "Europe/Berlin"},
                "language": "de-DE",
                "languages": "de-DE,de,en-US",
                "screen": {"mode": "manual", "width": 1440, "height": 900, "colorDepth": 24, "devicePixelRatio": 1.0},
                "hardwareConcurrency": {"mode": "manual", "value": 6},
            },
            "browserSettings": {
                "headless": True,
                "startPage": f"http://127.0.0.1:{probe.port}/?tag=jf158",
            },
        })
        pid_ff = p_ff["id"]
        # Stage pre-start cookies (both persistent & session) on brand-new Firefox profile!
        staged_res = req_json(base, "POST", f"/api/profiles/{pid_ff}/cookies", {
            "cookies": [
                {"domain": "127.0.0.1", "name": "ff_persist", "value": "p_val_1", "path": "/", "expires": 1950000000, "sameSite": "Lax", "priority": "High"},
                {"domain": "127.0.0.1", "name": "ff_sess", "value": "s_val_1", "path": "/", "expires": -1},
            ]
        })
        check("JF-Cookies", "Pre-start brand-new Firefox cookie staging succeeds",
              staged_res.get("added") == 2, f"res={staged_res}")

        probe.prepare("jf158")
        rt_ff = req_json(base, "POST", f"/api/profiles/{pid_ff}/start", {})
        try:
            check("JF-Start", "Junglefox starts with automationProtocol='juggler'",
                  rt_ff.get("automationProtocol") == "juggler", f"rt={rt_ff}")

            # Verify /cdp/{id}/json/version & /json/list + Juggler WS RPC via reverse proxy
            ver_j = req_json(base, "GET", f"/cdp/{pid_ff}/json/version")
            list_j = req_json(base, "GET", f"/cdp/{pid_ff}/json/list")
            ws = SimpleWs(
                f"ws://127.0.0.1:{port}/cdp/{pid_ff}?token={API_TOKEN}",
                headers={"X-Kameleo-Token": API_TOKEN},
            )
            try:
                rpc_ver = ws.rpc(1, "Browser.getVersion", {})
            finally:
                ws.close()
            check("JF-Juggler", "Juggler WS proxy + /json/version + /json/list operational",
                  ver_j.get("automationProtocol") == "juggler"
                  and isinstance(list_j, list) and len(list_j) >= 1
                  and "Firefox" in str((rpc_ver.get("result") or {}).get("product", "")),
                  f"ver={ver_j}, rpc={rpc_ver}")

            ff_rep, ff_hdrs = probe.wait_report("jf158", timeout=25)
            check("JF-Probe", "Junglefox live page loaded & reported telemetry",
                  ff_rep is not None, f"hdrs_ua={ff_hdrs.get('user-agent')!r}")

            if ff_rep:
                exp_gpu = p_ff["fingerprint"]["webglMeta"]
                check("JF-Identity", "Firefox UA/HTTP-UA/platform/oscpu/webdriver exact",
                      "Firefox/" in ff_rep["ua"]
                      and "Gecko/20100101" in ff_rep["ua"]
                      and ff_hdrs.get("user-agent") == ff_rep["ua"]
                      and ff_rep["platform"] == "Win32"
                      and "Windows NT 10.0" in str(ff_rep.get("oscpu", ""))
                      and ff_rep["webdriver"] is False,
                      f"ua={ff_rep['ua']!r}, oscpu={ff_rep.get('oscpu')!r}, wd={ff_rep['webdriver']}")
                check("JF-LocaleTZ", "Firefox Accept-Language, navigator.languages, TZ, screen, hwConcurrency exact",
                      ff_rep["timezone"] == "Europe/Berlin"
                      and (ff_rep["languages"] or [None])[0] == "de-DE"
                      and str(ff_hdrs.get("accept-language", "")).startswith("de-DE")
                      and ff_rep["screen"]["w"] == 1440 and ff_rep["screen"]["h"] == 900
                      and ff_rep["hw"] == 6,
                      f"tz={ff_rep['timezone']}, langs={ff_rep['languages']}, hdr_lang={ff_hdrs.get('accept-language')!r}, scr={ff_rep['screen']}, hw={ff_rep['hw']}")
                gl_ff = ff_rep.get("webgl") or {}
                check("JF-WebGL-IC", "Firefox WebGL unmasked GPU spoofed & Canvas deterministic (IC_PATH)",
                      gl_ff.get("uVendor") == exp_gpu["vendor"]
                      and gl_ff.get("uRenderer") == exp_gpu["renderer"]
                      and bool(ff_rep.get("canvas1")) and ff_rep["canvas1"] == ff_rep["canvas2"],
                      f"gl={gl_ff}, expected_gpu={exp_gpu}, canvas_len={len(ff_rep.get('canvas1') or '')}")
                check("JF-PreCookies", "Pre-start staged cookies arrived in HTTP Cookie header before startPage",
                      "ff_persist=p_val_1" in str(ff_hdrs.get("cookie", ""))
                      and "ff_sess=s_val_1" in str(ff_hdrs.get("cookie", "")),
                      f"cookie_hdr={ff_hdrs.get('cookie')!r}")

            # Online Juggler cookie GET / POST
            live_cks = req_json(base, "GET", f"/api/profiles/{pid_ff}/cookies")["cookies"]
            req_json(base, "POST", f"/api/profiles/{pid_ff}/cookies", {
                "cookies": [{"domain": "example.com", "name": "jf_live", "value": "ok99", "path": "/", "expires": 1960000000}]
            })
            live_cks2 = req_json(base, "GET", f"/api/profiles/{pid_ff}/cookies")["cookies"]
            check("JF-LiveCookies", "Live Juggler Browser.getCookies & Browser.setCookies round-trip",
                  any(c["name"] == "ff_persist" for c in live_cks)
                  and any(c["name"] == "jf_live" and c["value"] == "ok99" for c in live_cks2),
                  f"before={len(live_cks)}, after={len(live_cks2)}")
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_ff}/stop", {})

        # Offline Firefox moz_cookies persistence & session cookie purge check
        off_cks = req_json(base, "GET", f"/api/profiles/{pid_ff}/cookies")["cookies"]
        off_names = {c["name"] for c in off_cks}
        check("JF-OfflineCk", "After stop: persistent cookies survive in moz_cookies & session cookie purged",
              "ff_persist" in off_names and "jf_live" in off_names and "ff_sess" not in off_names,
              f"offline_names={sorted(off_names)}")

        # Junglefox + Authenticated SOCKS5 proxy (Remote DNS + WebRTC auto-blocked + 0 UDP STUN leak)
        p_ff_px = req_json(base, "POST", "/api/profiles", {
            "name": "JunglefoxSocks5",
            "osFamily": "windows",
            "browserProduct": "firefox",
            "spoofing": {"webrtc": {"mode": "automatic"}},
            "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": socks5.port, "username": "ffuser", "password": "ffpass"},
            "browserSettings": {
                "headless": True,
                "startPage": f"http://ff-socks-test.invalid/?tag=jf_socks&stun={udp_trap.port}",
            },
        })
        pid_ff_px = p_ff_px["id"]
        probe.prepare("jf_socks")
        udp_trap.packets.clear()
        socks5.seen_domains.clear()
        req_json(base, "POST", f"/api/profiles/{pid_ff_px}/start", {})
        try:
            ff_px_rep, _ = probe.wait_report("jf_socks", timeout=25)
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_ff_px}/stop", {})
        check("JF-SOCKS5", "Junglefox auth SOCKS5 remote DNS + auto-block WebRTC + 0 UDP STUN leak",
              ff_px_rep is not None
              and "ff-socks-test.invalid" in socks5.seen_domains
              and ff_px_rep.get("rtcBlocked") is True
              and len(udp_trap.packets) == 0,
              f"rep_ok={ff_px_rep is not None}, domains={socks5.seen_domains}, rtcBlocked={ff_px_rep and ff_px_rep.get('rtcBlocked')}, udp_leaks={len(udp_trap.packets)}")

        # =====================================================================
        # 6. Server-Side Paginated Search API (POST /api/profiles/search & /profiles/search)
        # =====================================================================
        print("\n=== [6] Server-Side Paginated Search API (v5.5.0 TableRequest) ===")
        for i in range(25):
            bp = ["chrome", "edge", "firefox", "safari"][i % 4]
            osf = "macos" if bp == "safari" else ("windows" if i % 2 == 0 else "linux")
            req_json(base, "POST", "/api/profiles", {
                "name": f"SearchRow-{i:02d}-{bp}",
                "folder": f"Grp{i % 3}",
                "tags": ["batch", f"tier{i % 5}"],
                "osFamily": osf,
                "browserProduct": bp,
                "proxy": {"scheme": "socks5" if i % 2 == 0 else "http", "host": "10.0.0.1", "port": 1000 + i * 100},
            })
        # Start 1 profile so lifetimeState == running filter is verified live
        req_json(base, "POST", f"/api/profiles/{p_def['id']}/start", {})
        try:
            s_tag = req_json(base, "POST", "/api/profiles/search", {
                "globalFilter": "#tier0",
                "pagination": {"pageIndex": 0, "pageSize": 10},
            })
            s_col = req_json(base, "POST", "/profiles/search", {
                "columnFilters": [
                    {"id": "browser.product", "value": ["safari", "firefox"]},
                    {"id": "proxy.extra.port", "value": [1200, 2200]},
                ],
                "sorting": [{"id": "name", "desc": True}],
                "pagination": {"pageIndex": 0, "pageSize": 3},
            })
            s_run = req_json(base, "POST", "/api/profiles/search", {
                "columnFilters": [{"id": "status.lifetimeState", "value": "running"}],
            })
            # Cross-origin guard on /profiles/search must return 403!
            xo_code, _ = req_raw(
                base, "POST", "/profiles/search", body={},
                extra_headers={"Origin": "https://evil.example"},
            )
            check("Search-API", "#tag search, multi-col/range filters, sorting, pagination & live running state",
                  s_tag["totalCount"] == 5
                  and s_col["totalCount"] >= 3
                  and len(s_col["items"]) == 3
                  and s_col["items"][0]["name"] > s_col["items"][1]["name"]
                  and s_run["totalCount"] == 1
                  and s_run["items"][0]["id"] == p_def["id"],
                  f"tag={s_tag['totalCount']}, col={s_col['totalCount']}, run={s_run['totalCount']}")
            check("Search-Sec", "Cross-origin POST /profiles/search rejected with HTTP 403",
                  xo_code == 403, f"status={xo_code}")
        finally:
            req_json(base, "POST", f"/api/profiles/{p_def['id']}/stop", {})

        # =====================================================================
        # 7. Roxy 01 UI Playwright Smoke Test
        # =====================================================================
        print("\n=== [7] Roxy 01 UI Playwright Smoke Test ===")
        ui_errs = []
        with sync_playwright() as p:
            b = p.chromium.launch(headless=True)
            pg = b.new_page(viewport={"width": 1366, "height": 840})
            pg.on("console", lambda m: ui_errs.append(f"console.{m.type}: {m.text}") if m.type == "error" else None)
            pg.on("pageerror", lambda e: ui_errs.append(f"pageerror: {e}"))
            pg.goto(f"{base}/", wait_until="networkidle")
            pg.wait_for_selector("#hdr-kernel-summary")
            hdr_sum = pg.locator("#hdr-kernel-summary").inner_text()
            pg.click("#btn-new-profile")
            pg.wait_for_selector("#drawer-editor.open")
            def_webgl = pg.locator("#f-webgl").input_value()
            def_quic = pg.locator("#f-px-quic-udp").is_checked()
            # Switching to Safari auto-sets OS to macOS
            pg.select_option("#f-browser-product", "safari")
            saf_os = pg.locator("#f-os").input_value()
            # Switching to Firefox + SOCKS5 shows #ff-socks-warn
            pg.select_option("#f-browser-product", "firefox")
            pg.click('[data-ftab="proxy"]')
            pg.select_option("#f-px-scheme", "socks5")
            warn_vis = pg.locator("#ff-socks-warn").is_visible()
            b.close()
        check("UI-Roxy01", "0 console/page errors, dual-kernel header, WebGL=off, QUIC=on, Safari->macOS, FF+SOCKS5 warn",
              len(ui_errs) == 0
              and "Chroma" in hdr_sum and "Junglefox" in hdr_sum
              and def_webgl == "off"
              and def_quic is True
              and saf_os == "macos"
              and warn_vis is True,
              f"errs={ui_errs}, hdr={hdr_sum!r}, webgl={def_webgl}, quic={def_quic}, saf_os={saf_os}, warn={warn_vis}")

    finally:
        try:
            req_raw(base, "POST", "/api/profiles/stop-all", body={})
        except Exception:
            pass
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except Exception:
            proc.kill()
        probe.close()
        socks5.close()
        udp_trap.close()
        shutil.rmtree(tmp_data, ignore_errors=True)

    failed = [r for r in results if r[0] != "PASS"]
    print(f"\n=== SUMMARY: {len(results) - len(failed)}/{len(results)} PASSED ===")
    if failed:
        for f in failed:
            print("  FAILED:", f)
        sys.exit(1)


if __name__ == "__main__":
    main()
