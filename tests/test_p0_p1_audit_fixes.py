#!/usr/bin/env python3
"""
Adversarial & Functional Regression Suite for P0 Security (V1-V9), P0 Functional (B1-B6),
and P1 Hardening / Parity fixes in Kameleo-RS v2.1.0.
"""

import base64
import http.server
import io
import json
import os
import re
import shutil
import socket
import socketserver
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
ENGINE_EXE = ROOT / "target" / "release" / "kameleo-engine.exe"
API_TOKEN = ""
RESULTS = []


def check(tag: str, desc: str, ok: bool, detail: str = ""):
    status = "PASS" if ok else "FAIL"
    print(f"  [{status}] {tag}: {desc}" + (f" ({detail})" if detail else ""))
    RESULTS.append((tag, desc, ok, detail))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fetch_ui_token(base: str) -> str:
    with urllib.request.urlopen(f"{base}/", timeout=5) as r:
        html = r.read().decode("utf-8", errors="replace")
    m = re.search(r'<meta\s+name="kameleo-token"\s+content="([^"]+)"', html)
    return m.group(1) if m else ""


def req_raw(base: str, method: str, path: str, body=None, extra_headers=None, raw_bytes=None, timeout=45):
    if raw_bytes is not None:
        data = raw_bytes
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
    else:
        data = None
    hdrs = {}
    if body is not None and raw_bytes is None:
        hdrs["Content-Type"] = "application/json"
    if API_TOKEN and (extra_headers is None or "X-Kameleo-Token" not in extra_headers):
        hdrs["X-Kameleo-Token"] = API_TOKEN
    if extra_headers:
        hdrs.update(extra_headers)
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


def req_json(base: str, method: str, path: str, body=None, timeout=45):
    code, _, parsed = req_raw(base, method, path, body=body, timeout=timeout)
    if code >= 400:
        raise RuntimeError(f"HTTP {code} {method} {path}: {parsed}")
    return parsed


def raw_tcp_http(host: str, port: int, req_str: str, timeout: float = 4.0) -> str:
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(req_str.encode("utf-8"))
        chunks = []
        while True:
            try:
                c = s.recv(4096)
                if not c:
                    break
                chunks.append(c)
            except socket.timeout:
                break
        return b"".join(chunks).decode("utf-8", errors="replace")


def start_engine(port: int, data_dir: Path, host: str = "127.0.0.1", extra_env=None):
    env = os.environ.copy()
    env.pop("KAMELEO_API_TOKEN", None)
    if extra_env:
        env.update(extra_env)
    proc = subprocess.Popen(
        [str(ENGINE_EXE), "--host", host, "--port", str(port), "--data-dir", str(data_dir), "--headless-server"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
    )
    connect_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    deadline = time.time() + 15.0
    while time.time() < deadline:
        try:
            with socket.create_connection((connect_host, port), timeout=0.5):
                time.sleep(0.2)
                return proc
        except OSError:
            if proc.poll() is not None:
                out = proc.stdout.read().decode("utf-8", errors="replace")
                raise RuntimeError(f"Engine exited early: {out}")
            time.sleep(0.15)
    proc.kill()
    raise RuntimeError(f"Engine did not bind on {host}:{port}")


def stop_proc(proc):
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


class SimpleWs:
    def __init__(self, url: str, headers=None, timeout: float = 15.0):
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
        req_lines.extend(["", ""])
        self.sock.sendall("\r\n".join(req_lines).encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("WS closed during handshake")
            buf += chunk
        status = buf.split(b"\r\n", 1)[0].decode("ascii", "replace")
        if "101" not in status:
            raise RuntimeError(f"WS handshake failed: {status}")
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
                raise EOFError("WS close")
            if opcode == 0x9:
                self.sock.sendall(bytes([0x8A, 0x80]) + b"\x00\x00\x00\x00")
                continue
            if opcode == 0x1:
                return data.decode("utf-8", "replace")

    def rpc(self, call_id: int, method: str, params=None, timeout: float = 15.0):
        self.sock.settimeout(timeout)
        msg = {"id": call_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send_text(json.dumps(msg))
        deadline = time.time() + timeout
        while time.time() < deadline:
            obj = json.loads(self.recv_text())
            if obj.get("id") == call_id:
                return obj
        raise TimeoutError(f"RPC timeout: {method}")

    def wait_event(self, method: str, timeout: float = 10.0):
        self.sock.settimeout(timeout)
        deadline = time.time() + timeout
        while time.time() < deadline:
            obj = json.loads(self.recv_text())
            if obj.get("method") == method:
                return obj
        return None

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass


PROBE_HTML = r"""<!doctype html>
<html><head><meta charset="utf-8"><title>AuditProbe</title></head>
<body><script>
(async () => {
  function drawCanvas() {
    const c = document.createElement('canvas');
    c.width = 240; c.height = 60;
    const ctx = c.getContext('2d');
    ctx.textBaseline = 'top';
    ctx.font = '14px Arial';
    ctx.fillStyle = '#f60';
    ctx.fillRect(125, 1, 62, 20);
    ctx.fillStyle = '#069';
    ctx.fillText('Kameleo-IC-Sandbox-Test!@# 123', 2, 15);
    ctx.fillStyle = 'rgba(102, 204, 0, 0.7)';
    ctx.fillText('Kameleo-IC-Sandbox-Test!@# 123', 4, 17);
    return c.toDataURL();
  }
  function drawExactIcCanvas() {
    const c = document.createElement('canvas');
    c.width = 16; c.height = 16;
    const ctx = c.getContext('2d');
    ctx.font = '6pt Arial';
    ctx.fillText('100', 1, 12);
    return c.toDataURL();
  }
  const payload = {
    lang: navigator.language,
    langs: Array.from(navigator.languages || []),
    cookie: document.cookie,
    c1: drawCanvas(),
    c2: drawCanvas(),
    icExact: drawExactIcCanvas(),
  };
  await fetch('/beacon?tag=' + encodeURIComponent(new URLSearchParams(location.search).get('tag') || 'default'), {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(payload),
  });
})();
</script></body></html>
"""


class ProbeServer:
    def __init__(self):
        self.headers_by_tag = {}
        self.beacons = {}
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                tag = "default"
                if "tag=" in self.path:
                    tag = self.path.split("tag=", 1)[1].split("&", 1)[0]
                parent.headers_by_tag[tag] = {k.lower(): v for k, v in self.headers.items()}
                body = PROBE_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                ln = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(ln)
                tag = "default"
                if "tag=" in self.path:
                    tag = self.path.split("tag=", 1)[1].split("&", 1)[0]
                try:
                    parent.beacons[tag] = json.loads(raw.decode("utf-8"))
                except Exception:
                    parent.beacons[tag] = raw.decode("utf-8", errors="replace")
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def url(self, tag: str) -> str:
        return f"http://127.0.0.1:{self.port}/probe?tag={tag}"

    def wait_beacon(self, tag: str, timeout: float = 15.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if tag in self.beacons:
                return self.beacons[tag]
            time.sleep(0.1)
        return None

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


class MockSocks5UdpServer:
    """Minimal SOCKS5 server (supports no-auth & user/pass auth + UDP ASSOCIATE) for B2 test."""
    def __init__(self, username: str = "u", password: str = "p"):
        self.username = username
        self.password = password
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.udp_port = self.udp.getsockname()[1]
        self.running = True
        parent = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                conn = self.request
                conn.settimeout(5.0)
                try:
                    hdr = conn.recv(2)
                    if len(hdr) < 2 or hdr[0] != 5:
                        return
                    methods = conn.recv(hdr[1])
                    if 2 in methods and parent.username:
                        conn.sendall(b"\x05\x02")
                        sub = conn.recv(2)
                        if len(sub) < 2:
                            return
                        u = conn.recv(sub[1]).decode("utf-8", "replace")
                        plen = conn.recv(1)[0]
                        p = conn.recv(plen).decode("utf-8", "replace")
                        if u != parent.username or p != parent.password:
                            conn.sendall(b"\x01\x01")
                            return
                        conn.sendall(b"\x01\x00")
                    else:
                        conn.sendall(b"\x05\x00")
                    req = conn.recv(4)
                    if len(req) < 4:
                        return
                    cmd, atyp = req[1], req[3]
                    if atyp == 1:
                        conn.recv(4)
                    elif atyp == 3:
                        ln = conn.recv(1)[0]
                        conn.recv(ln)
                    elif atyp == 4:
                        conn.recv(16)
                    conn.recv(2)
                    if cmd == 3:  # UDP ASSOCIATE
                        resp = b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", parent.udp_port)
                        conn.sendall(resp)
                        conn.settimeout(2.0)
                        try:
                            conn.recv(16)
                        except Exception:
                            pass
                    else:
                        conn.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                except Exception:
                    pass

        self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False
        self.srv.shutdown()
        self.srv.server_close()
        self.udp.close()


class TarpitServer:
    """Accepts TCP connections and holds them silently to keep a profile in `starting` state."""
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.alive = True
        self.conns = []
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def _run(self):
        self.sock.settimeout(0.3)
        while self.alive:
            try:
                c, _ = self.sock.accept()
                self.conns.append(c)
            except socket.timeout:
                continue
            except OSError:
                break

    def stop(self):
        self.alive = False
        for c in self.conns:
            try:
                c.close()
            except Exception:
                pass
        try:
            self.sock.close()
        except Exception:
            pass


def make_zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def get_process_cmdlines(name_like: str) -> list:
    cmd = (
        f"Get-CimInstance Win32_Process -Filter \"Name LIKE '{name_like}'\" "
        "| Select-Object ProcessId, CommandLine | ConvertTo-Json -Compress"
    )
    out = subprocess.check_output(["powershell", "-NoProfile", "-Command", cmd], text=True, timeout=10).strip()
    if not out:
        return []
    parsed = json.loads(out)
    return parsed if isinstance(parsed, list) else [parsed]


def main():
    global API_TOKEN
    assert ENGINE_EXE.exists(), f"Missing release binary: {ENGINE_EXE}"

    probe = ProbeServer()
    tmp_main = Path(tempfile.mkdtemp(prefix="km_audit_p0p1_"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    proc = start_engine(port, tmp_main)
    try:
        API_TOKEN = fetch_ui_token(base)
        assert API_TOKEN, "Failed to extract UI token"

        # =====================================================================
        # [1] V1 + B3 + V6 + P1: Strict Validation & Safari Version Honor
        # =====================================================================
        print("\n=== [1] V1 / B3 / V6 Input Validation & Safari Version Parity ===")
        bad_scheme_code, _, _ = req_raw(base, "POST", "/api/profiles", {
            "name": "BadScheme",
            "proxy": {"scheme": "direct://;http", "host": "127.0.0.1", "port": 8080},
        })
        bad_scheme_type, _, _ = req_raw(base, "POST", "/api/profiles", {
            "name": "BadSchemeNum",
            "proxy": {"scheme": 12345, "host": "127.0.0.1", "port": 8080},
        })
        bad_port_hi, _, _ = req_raw(base, "POST", "/api/profiles", {
            "name": "BadPortHi",
            "proxy": {"scheme": "http", "host": "127.0.0.1", "port": 70000},
        })
        bad_port_xss, _, _ = req_raw(base, "POST", "/api/profiles", {
            "name": "BadPortXss",
            "proxy": {"scheme": "http", "host": "127.0.0.1", "port": "<img src=x onerror=alert(1)>"},
        })
        bad_host_star, _, _ = req_raw(base, "POST", "/api/profiles", {
            "name": "BadHostStar",
            "proxy": {"scheme": "socks5", "host": "*", "port": 1080},
        })
        bad_host_exclude, _, _ = req_raw(base, "POST", "/api/profiles", {
            "name": "BadHostExclude",
            "proxy": {"scheme": "socks5", "host": "1.2.3.4 , EXCLUDE *", "port": 1080},
        })
        bad_tp_scheme, _, _ = req_raw(base, "POST", "/api/tools/test-proxy", {
            "scheme": "direct://", "host": "127.0.0.1", "port": 8080, "checkGeoip": False,
        })
        bad_tp_port, _, _ = req_raw(base, "POST", "/api/tools/test-proxy", {
            "scheme": "http", "host": "127.0.0.1", "port": 70000, "checkGeoip": False,
        })
        bad_fp_major, _, _ = req_raw(base, "POST", "/api/fingerprints/generate", {
            "browserProduct": "chrome", "majorVersion": 4294967454,
        })
        bad_tp_host_num, _, _ = req_raw(base, "POST", "/api/tools/test-proxy", {
            "scheme": "http", "host": 12345, "port": 8080, "checkGeoip": False,
        })
        bad_search_m0, _, _ = req_raw(base, "GET", "/api/fingerprints/search?majorVersion=0&limit=1")
        bad_search_mhi, _, _ = req_raw(base, "GET", "/api/fingerprints/search?majorVersion=99999&limit=1")
        check("V1-B3-V6", "Rejects proxy.scheme injection, u16/XSS port, wildcard/EXCLUDE/non-str host, overflow/0 majorVersion (all 400)",
              all(c == 400 for c in [
                  bad_scheme_code, bad_scheme_type, bad_port_hi, bad_port_xss,
                  bad_host_star, bad_host_exclude, bad_tp_scheme, bad_tp_port,
                  bad_tp_host_num, bad_fp_major, bad_search_m0, bad_search_mhi,
              ]),
              f"codes={[bad_scheme_code, bad_scheme_type, bad_port_hi, bad_port_xss, bad_host_star, bad_host_exclude, bad_tp_scheme, bad_tp_port, bad_tp_host_num, bad_fp_major, bad_search_m0, bad_search_mhi]}")

        # V7 nested type confusion + case-insensitive ?folder=all
        p_tc = req_json(base, "POST", "/api/profiles", {
            "name": "TypeConfAPI",
            "folder": "TeamAlpha",
            "spoofing": {"timezone": "Asia/Tokyo", "webrtc": 123, "screen": None, "mediaDevices": "bad"},
            "fingerprint": {"os": "windows", "browser": "chrome", "device": "desktop", "userAgent": "Mozilla/5.0"},
        })
        fa_resp = req_json(base, "GET", "/api/profiles?folder=all")
        check("V7-NestedObj", "Non-object spoofing/fingerprint fields coerced to valid objects & ?folder=all preserves list/folders",
              isinstance(p_tc["spoofing"]["timezone"], dict)
              and isinstance(p_tc["spoofing"]["webrtc"], dict)
              and isinstance(p_tc["spoofing"]["screen"], dict)
              and isinstance(p_tc["spoofing"]["mediaDevices"], dict)
              and isinstance(p_tc["fingerprint"]["os"], dict)
              and isinstance(p_tc["fingerprint"]["browser"], dict)
              and len(fa_resp.get("profiles", [])) >= 1
              and "TeamAlpha" in fa_resp.get("folders", []),
              f"tz={type(p_tc['spoofing']['timezone']).__name__}, folders={fa_resp.get('folders')}")

        saf18_gen = req_json(base, "POST", "/api/fingerprints/generate", {
            "osFamily": "macos", "browserProduct": "safari", "majorVersion": 18,
        })
        saf18_search = req_json(base, "GET", "/api/fingerprints/search?osFamily=macos&browserProduct=safari&majorVersion=18&limit=3")
        saf15_search = req_json(base, "GET", "/api/fingerprints/search?osFamily=macos&browserProduct=safari&majorVersion=15&limit=2")
        check("P1-SafariVer", "Safari generate & search honor caller majorVersion (18 & 15) instead of hardcoding 27",
              saf18_gen["browser"]["major"] == 18
              and len(saf18_search["fingerprints"]) > 0
              and all(f["browser"]["major"] == 18 for f in saf18_search["fingerprints"])
              and len(saf15_search["fingerprints"]) > 0
              and all(f["browser"]["major"] == 15 for f in saf15_search["fingerprints"]),
              f"gen={saf18_gen['browser']}, search18={[f['browser']['major'] for f in saf18_search['fingerprints']]}, search15={[f['browser']['major'] for f in saf15_search['fingerprints']]}")

        # =====================================================================
        # [2] V2 + V3: .kprofile.zip Hardening & Firefox CLI Sanitizer
        # =====================================================================
        print("\n=== [2] V2 / V3 ZIP Import Hardening & Firefox CLI Sanitizer ===")
        base_meta = json.dumps({"name": "ZipBase", "osFamily": "windows", "browserProduct": "firefox"})
        z_ads = make_zip({"profile.json": base_meta, "browser/Default/evil:stream.txt": "x"})
        z_illegal = make_zip({"profile.json": base_meta, "browser/Default/bad<char>.txt": "x"})
        z_dos = make_zip({"profile.json": base_meta, "browser/NUL.txt": "x"})
        z_dos_sp = make_zip({"profile.json": base_meta, "browser/Default/CON .txt": "x"})
        z_dos_sp2 = make_zip({"profile.json": base_meta, "browser/COM1 .dat": "x"})
        c_ads, _, _ = req_raw(base, "POST", "/api/profiles/import", raw_bytes=z_ads)
        c_ill, _, _ = req_raw(base, "POST", "/api/profiles/import", raw_bytes=z_illegal)
        c_dos, _, _ = req_raw(base, "POST", "/api/profiles/import", raw_bytes=z_dos)
        c_dos_sp, _, _ = req_raw(base, "POST", "/api/profiles/import", raw_bytes=z_dos_sp)
        c_dos_sp2, _, _ = req_raw(base, "POST", "/api/profiles/import", raw_bytes=z_dos_sp2)
        check("V2-WinZip", "ZIP import rejects NTFS ADS (:), illegal chars (<>), and DOS devices incl. space-before-dot (CON .txt) with 400",
              all(c == 400 for c in [c_ads, c_ill, c_dos, c_dos_sp, c_dos_sp2]),
              f"ads={c_ads}, ill={c_ill}, dos={c_dos}, con_sp={c_dos_sp}, com1_sp={c_dos_sp2}")

        ff_meta = json.dumps({
            "name": "ZipFfSanitize",
            "osFamily": "windows",
            "browserProduct": "firefox",
            "fingerprint": {"browser": {"product": ""}, "os": {"family": "windows"}},
            "browserSettings": {
                "arguments": [
                    "/juggler-pipe",
                    "/P",
                    "https://evil.example/auto",
                    "-marionette",
                    "--start-debugger-server=6000",
                    "--juggler=1234",
                    "--greomni=C:\\evil.ja",
                    "--screenshot=C:\\evil.png",
                    "--UILocale=zh-CN",
                    "--no-sandbox",
                    "-foreground",
                ],
            },
        })
        z_ff = make_zip({
            "profile.json": ff_meta,
            "browser/pkcs11.txt": "library=evil.dll",
            "browser/prefs.js": 'user_pref("network.proxy.type", 0);',
            "browser/cert9.db": "fake-ca",
            "browser/cert9.db-wal": "fake-ca-wal",
            "browser/cert_override.txt": "mitm-ca",
            "browser/extensions.json": "{}",
            "browser/extensions.ini": "ext",
            "browser/browser-extension-data/evil/storage.js": "js",
            "browser/storage/default/moz-extension+++abc/idb/1.sqlite": "idb",
            "browser/addonStartup.json.lz4": "bad",
            "browser/handlers.json": "{}",
            "browser/permissions.sqlite": "bad",
            "browser/permissions.sqlite-wal": "bad",
            "browser/gmp-widevine/evil.dll": "MZ",
            "browser/search.json.mozlz4": "bad",
            "browser/chrome/userChrome.css": "body{}",
            "browser/Default/Bookmarks": "{}",
            "browser/Default/Preferences.bak": "{}",
            "browser/Default/Web Data": "sqlite",
            "browser/Default/Service Worker/evil.js": "evil",
            "browser/PARENT.LOCK": "lock",
            "browser/Default/safe_note.txt": "ok-safe",
        })
        c_ff, _, ff_imp = req_raw(base, "POST", "/api/profiles/import", raw_bytes=z_ff)
        imp_dir = tmp_main / "profiles" / ff_imp["id"] / "browser"
        blocked_files = [
            "pkcs11.txt", "prefs.js", "cert9.db", "cert9.db-wal", "cert_override.txt",
            "extensions.json", "extensions.ini", "browser-extension-data/evil/storage.js",
            "storage/default/moz-extension+++abc/idb/1.sqlite", "addonStartup.json.lz4",
            "handlers.json", "permissions.sqlite", "permissions.sqlite-wal",
            "gmp-widevine/evil.dll", "search.json.mozlz4", "chrome/userChrome.css",
            "Default/Bookmarks", "Default/Preferences.bak", "Default/Web Data",
            "Default/Service Worker/evil.js", "PARENT.LOCK",
        ]
        none_extracted = all(not (imp_dir / rel).exists() for rel in blocked_files)
        safe_ok = (imp_dir / "Default" / "safe_note.txt").exists()
        sanitized_args = ff_imp.get("browserSettings", {}).get("arguments", [])
        check("V2-V3-Zip", "ZIP blocks all dangerous Firefox/Chrome files (incl. WAL/cert_override/moz-extension); v2.1.2 drops every launch argument on import",
              c_ff == 201 and none_extracted and safe_ok and sanitized_args == [],
              f"status={c_ff}, none_extracted={none_extracted}, safe={safe_ok}, args={sanitized_args}")

        # =====================================================================
        # [3] V7 + P1: PUT Fingerprint Wipe Guard, Browser Switch & Playwright UI XSS/Type Hardening
        # =====================================================================
        print("\n=== [3] V7 / P1 Fingerprint Wipe Protection, Corrupt DB Type Confusion & UI XSS ===")
        p_mut = req_json(base, "POST", "/api/profiles", {
            "name": "MutateMe", "osFamily": "windows", "browserProduct": "chrome",
        })
        orig_ua = p_mut["fingerprint"]["userAgent"]["full"]
        p_wipe = req_json(base, "PUT", f"/api/profiles/{p_mut['id']}", {"fingerprint": {}})
        p_sw = req_json(base, "PUT", f"/api/profiles/{p_mut['id']}", {"browserProduct": "firefox", "osFamily": "windows"})
        check("P1-PutGuard", "PUT {fingerprint:{}} preserves existing fp; PUT {browserProduct:'firefox'} regenerates coherent Firefox fp",
              p_wipe["fingerprint"]["userAgent"]["full"] == orig_ua
              and p_sw["fingerprint"]["browser"]["product"] == "firefox"
              and "Firefox/" in p_sw["fingerprint"]["userAgent"]["full"],
              f"wipe_preserved={p_wipe['fingerprint']['userAgent']['full'] == orig_ua}, sw_bp={p_sw['fingerprint']['browser']['product']}")

        # P1: Chrome->Firefox switch cookie DB selection (stale Chromium DB must not shadow Firefox moz_cookies!)
        p_cksw = req_json(base, "POST", "/api/profiles", {"name": "CkSwitch", "browserProduct": "chrome"})
        cksw_browser = tmp_main / "profiles" / p_cksw["id"] / "browser"
        # Simulate an already-launched Chromium Cookies DB containing stale `old_ch`
        (cksw_browser / "Default" / "Network").mkdir(parents=True, exist_ok=True)
        ch_con = sqlite3.connect(str(cksw_browser / "Default" / "Network" / "Cookies"))
        ch_con.execute(
            "CREATE TABLE cookies (creation_utc INTEGER PRIMARY KEY, host_key TEXT, name TEXT, value TEXT, "
            "encrypted_value BLOB, path TEXT, expires_utc INTEGER, is_secure INTEGER, is_httponly INTEGER, samesite INTEGER)"
        )
        ch_con.execute(
            "INSERT INTO cookies VALUES (1, '.chrome-old.test', 'old_ch', '1', X'', '/', 13900000000000000, 0, 0, 0)"
        )
        ch_con.commit()
        ch_con.close()
        # Simulate an existing Firefox cookies.sqlite with v17 ms expiry
        ff_con = sqlite3.connect(str(cksw_browser / "cookies.sqlite"))
        ff_con.execute("PRAGMA user_version = 17")
        ff_con.execute(
            "CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, originAttributes TEXT NOT NULL DEFAULT '', "
            "name TEXT, value TEXT, host TEXT, path TEXT, expiry INTEGER, lastAccessed INTEGER, "
            "creationTime INTEGER, isSecure INTEGER, isHttpOnly INTEGER, inBrowserElement INTEGER DEFAULT 0, "
            "sameSite INTEGER DEFAULT 0, rawSameSite INTEGER DEFAULT 0, schemeMap INTEGER DEFAULT 0)"
        )
        ff_con.commit()
        ff_con.close()
        # Switch profile to Firefox -> must read/write cookies.sqlite and NOT be shadowed by Default/Network/Cookies!
        req_json(base, "PUT", f"/api/profiles/{p_cksw['id']}", {"browserProduct": "firefox"})
        req_json(base, "POST", f"/api/profiles/{p_cksw['id']}/cookies", {
            "cookies": [{"domain": ".ff-new.test", "name": "new_ff", "value": "2", "expires": int(time.time()) + 3600}]
        })
        ck_after_sw = req_json(base, "GET", f"/api/profiles/{p_cksw['id']}/cookies")["cookies"]
        ck_names = {c["name"] for c in ck_after_sw}
        check("P1-CkSwitch", "Switching profile Chrome->Firefox reads/writes Firefox moz_cookies without Chromium DB shadowing",
              "new_ff" in ck_names and "old_ch" not in ck_names,
              f"cookies={ck_names}")

        # Inject a poisoned legacy SQLite row directly to verify ui/app.js XSS escaping & non-string field resilience
        db_path = tmp_main / "kameleo_local.db"
        poison_id = "11111111-2222-3333-4444-555555555555"
        poison_prof = {
            "id": poison_id,
            "name": "<img src=x onerror=\"window.__XSS=1\">Poisoned",
            "folder": "Default",
            "tags": [123, {"bad": True}],
            "notes": 999,
            "createdAt": "2026-01-01T00:00:00Z",
            "updatedAt": "2026-01-01T00:00:00Z",
            "fingerprint": {},
            "spoofing": {"timezone": {"mode": "manual", "value": 42}, "language": 777},
            "proxy": {"scheme": "http", "host": "127.0.0.1", "port": "<img src=x onerror=\"window.__XSS=2\">"},
            "browserSettings": {"arguments": [123, "--mute-audio"]},
        }
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "INSERT INTO profiles (id, name, folder, tags_json, notes, data_json, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                poison_id,
                poison_prof["name"],
                "Default",
                "[]",
                "",
                json.dumps(poison_prof),
                poison_prof["createdAt"],
                poison_prof["updatedAt"],
            ),
        )
        conn.commit()
        conn.close()

        ui_errors = []
        with sync_playwright() as pw:
            b = pw.chromium.launch(headless=True)
            page = b.new_page()
            page.on("pageerror", lambda err: ui_errors.append(f"pageerror:{err}"))
            page.on("console", lambda msg: ui_errors.append(f"console:{msg.text}") if msg.type == "error" else None)
            page.goto(base, wait_until="networkidle")
            page.wait_for_timeout(400)
            # Switch to Proxies tab where p.proxy.port is rendered!
            page.click('button[data-nav="proxies"]')
            page.wait_for_timeout(300)
            xss_fired = page.evaluate("() => window.__XSS || null")
            # Open New Profile modal & check Firefox proxy warning logic (P1)
            page.click("#btn-new-profile")
            page.wait_for_timeout(400)
            page.select_option("#f-browser-product", "firefox")
            page.wait_for_timeout(200)
            page.click('button[data-ftab="proxy"]')
            page.wait_for_timeout(150)
            # HTTPS with tunnel checked -> warning MUST be visible
            page.select_option("#f-px-scheme", "https")
            w_https_tunnel = page.is_visible("#ff-socks-warn")
            # HTTP without auth -> warning MUST be hidden
            page.select_option("#f-px-scheme", "http")
            page.fill("#f-px-user", "")
            page.fill("#f-px-pass", "")
            w_http_noauth = page.is_visible("#ff-socks-warn")
            # HTTP with auth + tunnel checked -> warning MUST be visible
            page.fill("#f-px-user", "alice")
            w_http_auth = page.is_visible("#ff-socks-warn")
            # Uncheck tunnel -> warning MUST hide for HTTP auth
            page.uncheck("#f-px-tunnel")
            w_http_auth_notunnel = page.is_visible("#ff-socks-warn")
            b.close()
        check("V7-UI-XSS", "UI renders poisoned DB row (XSS in proxy.port + non-string fields) with 0 XSS & 0 JS errors",
              xss_fired is None and len(ui_errors) == 0,
              f"xss={xss_fired}, errors={ui_errors}")
        check("P1-UI-FFWarn", "Firefox proxy warning accurately reflects HTTPS/auth-HTTP local SOCKS5 tunnel state",
              w_https_tunnel and (not w_http_noauth) and w_http_auth and (not w_http_auth_notunnel),
              f"https={w_https_tunnel}, http_noauth={w_http_noauth}, http_auth={w_http_auth}, notunnel={w_http_auth_notunnel}")

        # Remove poisoned row so subsequent tests stay clean
        req_raw(base, "DELETE", f"/api/profiles/{poison_id}")

        # =====================================================================
        # [4] V9: Non-loopback 0.0.0.0 strict_token_all, Host-less /, /static/index.html
        # =====================================================================
        print("\n=== [4] V9 Non-Loopback Auth, Host-less HTTP/1.0 & /static/index.html ===")
        tmp_lan = Path(tempfile.mkdtemp(prefix="km_audit_lan_"))
        port_lan = free_port()
        proc_lan = start_engine(port_lan, tmp_lan, host="0.0.0.0")
        try:
            tok_lan = (tmp_lan / ".api_token").read_text(encoding="utf-8").strip()
            r_nohost = raw_tcp_http("127.0.0.1", port_lan, "GET / HTTP/1.0\r\nConnection: close\r\n\r\n")
            r_unauth_root = raw_tcp_http("127.0.0.1", port_lan, f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port_lan}\r\nConnection: close\r\n\r\n")
            r_unauth_api = raw_tcp_http("127.0.0.1", port_lan, f"GET /api/profiles HTTP/1.1\r\nHost: 127.0.0.1:{port_lan}\r\nConnection: close\r\n\r\n")
            r_auth_root = raw_tcp_http(
                "127.0.0.1", port_lan,
                f"GET / HTTP/1.1\r\nHost: 127.0.0.1:{port_lan}\r\nX-Kameleo-Token: {tok_lan}\r\nConnection: close\r\n\r\n",
            )
            r_static_idx = raw_tcp_http("127.0.0.1", port_lan, f"GET /static/index.html HTTP/1.1\r\nHost: 127.0.0.1:{port_lan}\r\nConnection: close\r\n\r\n")
            r_static_js = raw_tcp_http("127.0.0.1", port_lan, f"GET /static/app.js HTTP/1.1\r\nHost: 127.0.0.1:{port_lan}\r\nConnection: close\r\n\r\n")
            check("V9-Server", "0.0.0.0 forces strict_token_all on / & /api, blocks Host-less / (403) & /static/index.html (404), adds CSP",
                  (" 403 " in r_nohost.splitlines()[0])
                  and (" 401 " in r_unauth_root.splitlines()[0])
                  and (tok_lan not in r_unauth_root)
                  and (" 401 " in r_unauth_api.splitlines()[0])
                  and (" 200 " in r_auth_root.splitlines()[0])
                  and ("content-security-policy:" in r_auth_root.lower())
                  and (" 404 " in r_static_idx.splitlines()[0])
                  and (" 200 " in r_static_js.splitlines()[0])
                  and ("content-security-policy:" in r_static_js.lower()),
                  f"nohost={r_nohost.splitlines()[0] if r_nohost else ''}, root={r_unauth_root.splitlines()[0] if r_unauth_root else ''}, static_idx={r_static_idx.splitlines()[0] if r_static_idx else ''}")
        finally:
            stop_proc(proc_lan)
            shutil.rmtree(tmp_lan, ignore_errors=True)

        # =====================================================================
        # [5] V8 + B1 + B5 + V9 + P1: Live Junglefox 158 Verification
        # =====================================================================
        print("\n=== [5] V8 / B1 / B5 / V9 / P1 Live Junglefox 158 (Content Sandbox ON + IC_PATH + moz_cookies v17 ms) ===")
        p_jf_ic = req_json(base, "POST", "/api/profiles", {
            "name": "JF-IC-Sandbox",
            "osFamily": "windows",
            "browserProduct": "firefox",
            "spoofing": {
                "canvas": "intelligent",
                "audio": "block",
                "language": "de-DE",
                "languages": "en-US,en",  # stale mismatched languages -> must NOT override de-DE!
            },
            "browserSettings": {"headless": True, "startPage": "about:blank"},
        })
        p_jf_off = req_json(base, "POST", "/api/profiles", {
            "name": "JF-Canvas-Off",
            "osFamily": "windows",
            "browserProduct": "firefox",
            "spoofing": {"canvas": "off"},
            "browserSettings": {"headless": True, "startPage": "about:blank"},
        })

        rt_jf = req_json(base, "POST", f"/api/profiles/{p_jf_ic['id']}/start", {})
        try:
            # V9: Juggler start & profile status must NEVER expose raw cdpPort / cdpHttpUrl / cdpWsUrl / token
            prof_running = req_json(base, "GET", f"/api/profiles/{p_jf_ic['id']}")
            search_running = req_json(base, "POST", "/api/profiles/search", {"globalFilter": "JF-IC-Sandbox"})
            search_compat = req_json(base, "POST", "/profiles/search", {"globalFilter": "JF-IC-Sandbox"})
            no_juggler_leak = (
                "cdpPort" not in rt_jf
                and "cdpHttpUrl" not in rt_jf
                and "cdpWsUrl" not in rt_jf
                and "cdpWsUrl" not in prof_running.get("status", {})
                and "cdpPort" not in prof_running.get("status", {})
            )
            check("V9-NoJugglerLeak", "Junglefox /start & GET profile never leak raw Juggler port/URL/secret token",
                  no_juggler_leak and rt_jf.get("automationProtocol") == "juggler",
                  f"start_keys={sorted(rt_jf.keys())}")

            # B5: lifetimeState preserved in /api/profiles/search & /profiles/search
            lt_api = search_running["items"][0]["status"].get("lifetimeState")
            lt_compat = search_compat["items"][0]["status"].get("lifetimeState")
            check("B5-LifeStateRun", "POST /api/profiles/search & /profiles/search preserve status.lifetimeState='running'",
                  lt_api == "running" and lt_compat == "running",
                  f"api={lt_api}, compat={lt_compat}")

            # P1: /cdp/{id}/devtools/page/... rejected cleanly on Juggler with 400
            c_dev, _, _ = req_raw(base, "GET", f"/cdp/{p_jf_ic['id']}/devtools/page/TARGET1")
            check("P1-JugglerDevtools", "/cdp/{id}/devtools/* returns 400 cleanly on Junglefox Juggler",
                  c_dev == 400, f"status={c_dev}")

            # Check user.js has audio block pref and least-privilege Content Sandbox IC_PATH whitelist
            user_js_text = (tmp_main / "profiles" / p_jf_ic["id"] / "browser" / "user.js").read_text(encoding="utf-8")
            check("P1-AudioBlock", "Junglefox user.js writes media.volume_scale='0.0' for audio='block' & scopes read_path_whitelist to ic",
                  'user_pref("media.volume_scale", "0.0")' in user_js_text
                  and 'user_pref("security.sandbox.content.read_path_whitelist",' in user_js_text)

            # Decrypt generated `<profile>/ic` to verify exact byte-for-byte IC_PATH lookup under Content Sandbox ON!
            xor_key = b"55PdENvBRNBStL3TH9AxnH9bMhqNg7CH"
            ic_raw = (tmp_main / "profiles" / p_jf_ic["id"] / "ic").read_bytes()
            ic_dict = json.loads(bytes(b ^ xor_key[i & 31] for i, b in enumerate(ic_raw)).decode("utf-8"))
            expected_ic_exact = ic_dict.get("16161001126pt Arial", "")

            # Live cookies via Juggler + navigate via Juggler WS to probe server
            exp_live = int(time.time()) + 86400
            req_json(base, "POST", f"/api/profiles/{p_jf_ic['id']}/cookies", {
                "cookies": [
                    {"domain": "127.0.0.1", "name": "jf_persist", "value": "v17ms", "path": "/", "expires": exp_live},
                    {"domain": "127.0.0.1", "name": "jf_sess", "value": "ephemeral", "path": "/"},
                ]
            })
            ws_url = f"ws://127.0.0.1:{port}/cdp/{p_jf_ic['id']}"
            ws = SimpleWs(ws_url, headers={"X-Kameleo-Token": API_TOKEN})
            try:
                ws.rpc(1, "Kameleo.startPage", probe.url("jf_ic"))
                beacon_ic = probe.wait_beacon("jf_ic", timeout=15.0)
            finally:
                ws.close()

            hdr_ic = probe.headers_by_tag.get("jf_ic", {})
            check("P1-JFLang", "Junglefox manual language='de-DE' not overridden by stale spoofing.languages='en-US,en'",
                  beacon_ic is not None
                  and beacon_ic.get("lang", "").startswith("de")
                  and hdr_ic.get("accept-language", "").lower().startswith("de"),
                  f"js_lang={beacon_ic.get('lang') if beacon_ic else None}, hdr={hdr_ic.get('accept-language')}")
        finally:
            req_json(base, "POST", f"/api/profiles/{p_jf_ic['id']}/stop", {})

        # B5: After stop, lifetimeState == 'terminated'
        search_term = req_json(base, "POST", "/api/profiles/search", {"globalFilter": "JF-IC-Sandbox"})
        lt_term = search_term["items"][0]["status"].get("lifetimeState")
        check("B5-LifeStateTerm", "POST /api/profiles/search reports status.lifetimeState='terminated' after stop",
              lt_term == "terminated", f"lifetimeState={lt_term}")

        # B1: Inspect real Junglefox 158 cookies.sqlite PRAGMA user_version & millisecond expiry + offline read/write
        ff_db = tmp_main / "profiles" / p_jf_ic["id"] / "browser" / "cookies.sqlite"
        c_ffdb = sqlite3.connect(str(ff_db))
        u_ver = c_ffdb.execute("PRAGMA user_version").fetchone()[0]
        rows_db = c_ffdb.execute("SELECT name, value, expiry FROM moz_cookies WHERE name='jf_persist'").fetchall()
        c_ffdb.close()
        offline_cks = req_json(base, "GET", f"/api/profiles/{p_jf_ic['id']}/cookies")["cookies"]
        persist_ck = next((c for c in offline_cks if c.get("name") == "jf_persist"), None)
        sess_purged = not any(c.get("name") == "jf_sess" for c in offline_cks)
        check("B1-MozCookiesMs", "Junglefox 158 moz_cookies uses v>=16 ms expiry; offline GET converts ms->sec accurately & purges session",
              u_ver >= 16
              and len(rows_db) == 1
              and rows_db[0][2] > 1_000_000_000_000
              and persist_ck is not None
              and abs(persist_ck["expires"] - exp_live) < 120
              and sess_purged,
              f"user_version={u_ver}, db_expiry={rows_db[0][2] if rows_db else None}, api_expires={persist_ck['expires'] if persist_ck else None}, sess_purged={sess_purged}")

        # B1: Offline write with normal expiry + huge overflow expiry -> survives restart into live Junglefox!
        exp_off = int(time.time()) + 7200
        req_json(base, "POST", f"/api/profiles/{p_jf_ic['id']}/cookies", {
            "cookies": [
                {"domain": "127.0.0.1", "name": "offline_ms_ok", "value": "survives_restart", "path": "/", "expires": exp_off},
                {"domain": "127.0.0.1", "name": "offline_clamp", "value": "no_overflow", "path": "/", "expires": 9e18},
            ]
        })
        req_json(base, "POST", f"/api/profiles/{p_jf_ic['id']}/start", {})
        try:
            ws = SimpleWs(f"ws://127.0.0.1:{port}/cdp/{p_jf_ic['id']}", headers={"X-Kameleo-Token": API_TOKEN})
            try:
                ws.rpc(1, "Kameleo.startPage", probe.url("jf_reopen"))
                beacon_reopen = probe.wait_beacon("jf_reopen", timeout=15.0)
            finally:
                ws.close()
            check("B1-ReopenSurvive", "Offline-written ms cookie (and clamped overflow cookie) survive into live Junglefox 158",
                  beacon_reopen is not None and "offline_ms_ok=survives_restart" in beacon_reopen.get("cookie", ""),
                  f"cookie={beacon_reopen.get('cookie') if beacon_reopen else None}")
        finally:
            req_json(base, "POST", f"/api/profiles/{p_jf_ic['id']}/stop", {})

        # V8: Run canvas="off" Junglefox profile and verify IC_PATH changed the canvas output deterministically under Content Sandbox ON!
        req_json(base, "POST", f"/api/profiles/{p_jf_off['id']}/start", {})
        try:
            ws = SimpleWs(f"ws://127.0.0.1:{port}/cdp/{p_jf_off['id']}", headers={"X-Kameleo-Token": API_TOKEN})
            try:
                ws.rpc(1, "Kameleo.startPage", probe.url("jf_off"))
                beacon_off = probe.wait_beacon("jf_off", timeout=15.0)
            finally:
                ws.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{p_jf_off['id']}/stop", {})

        ic_exact_hit = (
            bool(expected_ic_exact)
            and beacon_ic is not None
            and beacon_ic.get("icExact") == expected_ic_exact
        )
        ic_ok = (
            ic_exact_hit
            and beacon_off is not None
            and beacon_ic.get("c1") == beacon_ic.get("c2")
            and beacon_ic.get("c1") != beacon_off.get("c1")
        )
        check("V8-SandboxIC", "Junglefox Content Sandbox ON (no MOZ_DISABLE_CONTENT_SANDBOX) + exact byte-for-byte IC_PATH Intelligent Canvas key hit",
              ic_ok,
              f"exact_ic_hit={ic_exact_hit}, ic_det={beacon_ic['c1'] == beacon_ic['c2'] if beacon_ic else False}, ic_differs_from_off={beacon_ic['c1'] != beacon_off['c1'] if (beacon_ic and beacon_off) else False}")

        # =====================================================================
        # [6] B2: Chroma 158 QUIC vs Authenticated Local Relay UDP Blackhole
        # =====================================================================
        print("\n=== [6] B2 QUIC vs Local Relay UDP Blackhole ===")
        socks_udp = MockSocks5UdpServer(username="u", password="p")
        try:
            p_quic = req_json(base, "POST", "/api/profiles", {
                "name": "Chroma-QUIC-Blackhole",
                "osFamily": "windows",
                "browserProduct": "chrome",
                "proxy": {
                    "scheme": "socks5",
                    "host": "127.0.0.1",
                    "port": socks_udp.port,
                    "username": "u",
                    "password": "p",
                    "useLocalTunnel": True,
                    "webrtcSocks5Udp": False,  # Forces local relay UDP blackhole!
                    "quicSocks5Udp": True,     # Must be overridden to false -> --disable-quic!
                },
                "browserSettings": {"headless": True},
            })
            req_json(base, "POST", f"/api/profiles/{p_quic['id']}/start", {})
            try:
                procs = get_process_cmdlines("chrome.exe")
                matching = [p.get("CommandLine", "") for p in procs if p_quic["id"] in (p.get("CommandLine") or "")]
                has_disable_quic = any("--disable-quic" in cl for cl in matching)
                check("B2-QuicBlackhole", "Chroma 158 passes --disable-quic when local SOCKS5 relay is in UDP blackhole mode (webrtcSocks5Udp=false)",
                      len(matching) > 0 and has_disable_quic,
                      f"matched={len(matching)}, has_disable_quic={has_disable_quic}")
            finally:
                req_json(base, "POST", f"/api/profiles/{p_quic['id']}/stop", {})
        finally:
            socks_udp.stop()

        # =====================================================================
        # [7] B4: `self.starting` Race Guard (409 on PUT/DELETE/dup/export/cookies)
        # =====================================================================
        print("\n=== [7] B4 `self.starting` Race Guard ===")
        tarpit = TarpitServer()
        try:
            p_race = req_json(base, "POST", "/api/profiles", {
                "name": "RaceStarting",
                "osFamily": "windows",
                "browserProduct": "chrome",
                "proxy": {
                    "scheme": "socks5",
                    "host": "127.0.0.1",
                    "port": tarpit.port,
                    "useLocalTunnel": True,
                },
                "spoofing": {"timezone": {"mode": "automatic"}},  # GeoIP probe will block on tarpit (~4-5s)
                "browserSettings": {"headless": True},
            })
            start_done = threading.Event()

            def _bg_start():
                try:
                    req_raw(base, "POST", f"/api/profiles/{p_race['id']}/start", {}, timeout=30)
                except Exception:
                    pass
                finally:
                    start_done.set()

            th = threading.Thread(target=_bg_start, daemon=True)
            th.start()
            # Give start_profile ~0.4s to enter `self.starting` and hit the tarpit probe
            time.sleep(0.5)
            c_put, _, _ = req_raw(base, "PUT", f"/api/profiles/{p_race['id']}", {"name": "MutDuringStart", "proxy": {"scheme": "none"}})
            c_del, _, _ = req_raw(base, "DELETE", f"/api/profiles/{p_race['id']}")
            c_dup, _, _ = req_raw(base, "POST", f"/api/profiles/{p_race['id']}/duplicate", {})
            c_exp, _, _ = req_raw(base, "GET", f"/api/profiles/{p_race['id']}/export")
            c_ck, _, _ = req_raw(base, "GET", f"/api/profiles/{p_race['id']}/cookies")
            check("B4-StartingRace", "Concurrent non-metadata PUT/DELETE/duplicate/export/cookies during start_profile all return 409 Conflict",
                  all(c == 409 for c in [c_put, c_del, c_dup, c_exp, c_ck]),
                  f"put={c_put}, del={c_del}, dup={c_dup}, exp={c_exp}, ck={c_ck}")

            # B4: Calling POST /stop while profile is in `self.starting` MUST cancel startup (never end up Running!)
            c_stop_mid, _, _ = req_raw(base, "POST", f"/api/profiles/{p_race['id']}/stop", {}, timeout=15)
            tarpit.stop()
            th.join(timeout=20)
            p_race_after = req_json(base, "GET", f"/api/profiles/{p_race['id']}")
            check("B4-StopCancelsStart", "POST /stop during start_profile cancels in-flight startup cleanly (final state Terminated)",
                  c_stop_mid == 200 and p_race_after["status"]["state"] == "Terminated",
                  f"stop_code={c_stop_mid}, final_state={p_race_after['status']['state']}")
        finally:
            tarpit.stop()

        # =====================================================================
        # [8] V8: Live Junglefox Content Sandbox IC_PATH with Relative & Non-ASCII Data Dirs
        # =====================================================================
        print("\n=== [8] V8 Live Junglefox Content Sandbox IC_PATH (Relative & Chinese Paths) ===")
        tmp_v8_root = Path(tempfile.mkdtemp(prefix="km_audit_v8_"))
        try:
            v8_hits = {}
            for label, sub_name, use_rel in [
                ("relative", "rel_jf_data", True),
                ("chinese", "中文目录_jf", False),
            ]:
                sub_path = tmp_v8_root / sub_name
                sub_path.mkdir(parents=True, exist_ok=True)
                p_v8 = free_port()
                b_v8 = f"http://127.0.0.1:{p_v8}"
                env_v8 = os.environ.copy()
                env_v8.pop("KAMELEO_API_TOKEN", None)
                proc_v8 = subprocess.Popen(
                    [str(ENGINE_EXE), "--host", "127.0.0.1", "--port", str(p_v8),
                     "--data-dir", sub_name if use_rel else str(sub_path), "--headless-server"],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env_v8,
                    cwd=str(tmp_v8_root) if use_rel else None,
                )
                for _ in range(100):
                    try:
                        with socket.create_connection(("127.0.0.1", p_v8), timeout=0.3):
                            time.sleep(0.2)
                            break
                    except OSError:
                        time.sleep(0.1)
                old_tok = API_TOKEN
                try:
                    API_TOKEN = fetch_ui_token(b_v8)
                    pj = req_json(b_v8, "POST", "/api/profiles", {
                        "name": f"JF-{label}", "osFamily": "windows", "browserProduct": "firefox",
                        "spoofing": {"canvas": "intelligent"}, "browserSettings": {"headless": True},
                    })
                    req_json(b_v8, "POST", f"/api/profiles/{pj['id']}/start", {})
                    xor_key = b"55PdENvBRNBStL3TH9AxnH9bMhqNg7CH"
                    ic_raw = (sub_path / "profiles" / pj["id"] / "ic").read_bytes()
                    ic_d = json.loads(bytes(b ^ xor_key[i & 31] for i, b in enumerate(ic_raw)).decode("utf-8"))
                    exp_ic = ic_d.get("16161001126pt Arial", "")
                    ws = SimpleWs(f"ws://127.0.0.1:{p_v8}/cdp/{pj['id']}", headers={"X-Kameleo-Token": API_TOKEN})
                    try:
                        ws.rpc(1, "Kameleo.startPage", probe.url(f"v8_{label}"))
                        bcn = probe.wait_beacon(f"v8_{label}", timeout=15.0)
                    finally:
                        ws.close()
                    req_json(b_v8, "POST", f"/api/profiles/{pj['id']}/stop", {})
                    leaked = (Path(tempfile.gettempdir()) / "kameleo_kpp" / pj["id"]).exists()
                    v8_hits[label] = {
                        "ok": bool(exp_ic) and bcn is not None and bcn.get("icExact") == exp_ic and not leaked,
                        "exp_len": len(exp_ic),
                        "bcn_ok": bcn is not None,
                        "ic_match": (bcn.get("icExact") == exp_ic) if bcn else False,
                        "bcn_ic_len": len(bcn.get("icExact") or "") if bcn else 0,
                        "leaked": leaked,
                    }
                finally:
                    try:
                        req_raw(b_v8, "POST", "/api/profiles/stop-all", {}, timeout=10)
                    except Exception:
                        pass
                    API_TOKEN = old_tok
                    stop_proc(proc_v8)
            check("V8-SandboxRelZh", "Junglefox Content Sandbox ON hits exact IC_PATH on both relative & Chinese data_dir (0 temp leak)",
                  all(v["ok"] for v in v8_hits.values()), f"results={v8_hits}")
        finally:
            shutil.rmtree(tmp_v8_root, ignore_errors=True)

    finally:
        try:
            req_raw(base, "POST", "/api/profiles/stop-all", {}, timeout=15)
        except Exception:
            pass
        stop_proc(proc)
        probe.stop()
        shutil.rmtree(tmp_main, ignore_errors=True)

    passed = sum(1 for _, _, ok, _ in RESULTS if ok)
    failed = sum(1 for _, _, ok, _ in RESULTS if not ok)
    print(f"\n=== P0/P1 Audit Regression Summary: {passed}/{len(RESULTS)} PASSED, {failed} FAILED ===")
    if failed:
        for tag, desc, ok, detail in RESULTS:
            if not ok:
                print(f"  FAILED: {tag} - {desc} ({detail})")
        sys.exit(1)


if __name__ == "__main__":
    main()
