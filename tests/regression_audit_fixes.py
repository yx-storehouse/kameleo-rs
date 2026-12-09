#!/usr/bin/env python3
"""Comprehensive regression test suite covering all P0/P1/Low audit fixes against live kameleo-engine + Chroma 156."""

from __future__ import annotations

import base64
import http.server
import io
import json
import os
import pathlib
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENGINE_EXE = ROOT / "target" / "release" / "kameleo-engine.exe"
PORTABLE_DIR = ROOT / "dist" / "Kameleo-Portable-Win64"
# Working directory of the engine processes: the portable dist when it was built, else the exe's own dir
# (a source checkout / worktree has no dist/; kernels and c.db are discovered next to the exe anyway).
ENGINE_CWD = PORTABLE_DIR if PORTABLE_DIR.is_dir() else ENGINE_EXE.parent
OPTS_XOR_KEY = b"55PdENvBRNBStL3TH9AxnH9bMhqNg7CH"
GEOIP_DOMAIN = "geoip-reg.kameleo-test.invalid"
CANARY_DOMAIN = "canary-reg.kameleo-test.invalid"


def xor_crypt(data: bytes) -> bytes:
    return bytes(b ^ OPTS_XOR_KEY[i & 31] for i, b in enumerate(data))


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


def get_chrome_cmdlines_for_dir(marker_dir: str) -> list[str]:
    ps = (
        "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | "
        "Select-Object CommandLine | ConvertTo-Json -Compress"
    )
    out = subprocess.check_output(["powershell", "-NoProfile", "-Command", ps], text=True, stderr=subprocess.DEVNULL).strip()
    if not out:
        return []
    data = json.loads(out)
    if isinstance(data, dict):
        data = [data]
    m_low = marker_dir.lower()
    return [str(p["CommandLine"]) for p in data if p.get("CommandLine") and m_low in str(p["CommandLine"]).lower()]


class ProbeHttpServer:
    def __init__(self):
        self.cookie_requests = []
        parent = self
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/geoip"):
                    body = json.dumps({
                        "status": "success",
                        "query": "198.51.100.55",
                        "country": "Germany",
                        "countryCode": "DE",
                        "regionName": "Hesse",
                        "city": "Frankfurt",
                        "lat": 50.1109,
                        "lon": 8.6821,
                        "timezone": "Europe/Berlin",
                        "isp": "Hetzner",
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path.startswith("/canary"):
                    body = b"SQUID_OK_CANARY"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path.startswith("/cookie-echo"):
                    ck_hdr = self.headers.get("Cookie", "")
                    parent.cookie_requests.append(ck_hdr)
                    body = f"<!doctype html><html><head><title>CookieEcho</title></head><body><pre id='ck'>{ck_hdr}</pre></body></html>".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    body = b"<!doctype html><html><head><meta name='viewport' content='width=device-width, initial-scale=1'><title>RegProbe</title></head><body><h1>OK</h1></body></html>"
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

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class LocalStunResponder:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.packets_seen = 0
        self._stop = False
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while not self._stop:
            try:
                data, addr = self.sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) >= 20:
                msg_type, _, magic = struct.unpack("!HHI", data[:8])
                txid = data[8:20]
                if msg_type == 0x0001 and magic == 0x2112A442:
                    self.packets_seen += 1
                    xport = 54321 ^ 0x2112
                    ip_int = struct.unpack("!I", socket.inet_aton("192.0.2.99"))[0] ^ 0x2112A442
                    attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 1, xport, ip_int)
                    resp = struct.pack("!HHI", 0x0101, len(attr), 0x2112A442) + txid + attr
                    try:
                        self.sock.sendto(resp, addr)
                    except OSError:
                        pass

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


class SquidStrictHttpProxy:
    """Rejects CONNECT *:80 with 403 Forbidden (exact Squid !SSL_ports policy), supports GET http://... & CONNECT :443."""
    def __init__(self, target_port: int, user: str = "sq_u", pwd: str = "sq_p"):
        self.target_port = target_port
        self.expected_auth = "Basic " + base64.b64encode(f"{user}:{pwd}".encode()).decode()
        self.connect80_rejected = 0
        self.abs_uri_served = 0
        self._stop = False
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(32)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        self.srv.settimeout(0.25)
        while not self._stop:
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c: socket.socket):
        u = None
        try:
            c.settimeout(8)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 16384:
                ch = c.recv(4096)
                if not ch:
                    return
                buf += ch
            head = buf.decode("latin1")
            lines = head.split("\r\n")
            parts = lines[0].split()
            if len(parts) < 3:
                return
            method, target, ver = parts[0].upper(), parts[1], parts[2]
            auth_ok = any(l.lower().startswith("proxy-authorization:") and self.expected_auth in l for l in lines[1:])
            if not auth_ok:
                c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                return
            if method == "CONNECT":
                host, _, ps = target.rpartition(":")
                port = int(ps or 443)
                if port == 80:
                    self.connect80_rejected += 1
                    c.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    return
                c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                return
            m = re.match(r"http://([^/:]+)(?::(\d+))?(/.*)?", target)
            if m:
                host = m.group(1)
                path = m.group(3) or "/"
                if host in (CANARY_DOMAIN, GEOIP_DOMAIN, "127.0.0.1"):
                    self.abs_uri_served += 1
                    u = socket.create_connection(("127.0.0.1", self.target_port), timeout=5)
                    fwd_hdrs = [l for l in lines[1:] if l and not l.lower().startswith("proxy-")]
                    fwd = f"{method} {path} {ver}\r\n" + "\r\n".join(fwd_hdrs) + "\r\n\r\n"
                    u.sendall(fwd.encode("latin1"))
                    while True:
                        d = u.recv(16384)
                        if not d:
                            break
                        c.sendall(d)
                    return
            c.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        except Exception:
            pass
        finally:
            for s in (c, u):
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass

    def close(self):
        self._stop = True
        try:
            self.srv.close()
        except OSError:
            pass


class TcpOnlySocks5Server:
    """SOCKS5 server that rejects CMD=0x03 UDP ASSOCIATE with REP=0x07 and optionally blocks GeoIP."""
    def __init__(self, target_port: int, allow_geoip: bool = True):
        self.target_port = target_port
        self.allow_geoip = allow_geoip
        self.udp_rejects = 0
        self._stop = False
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(32)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    @staticmethod
    def _rx(c: socket.socket, n: int) -> bytes:
        b = bytearray()
        while len(b) < n:
            ch = c.recv(n - len(b))
            if not ch:
                raise EOFError
            b.extend(ch)
        return bytes(b)

    def _serve(self):
        self.srv.settimeout(0.25)
        while not self._stop:
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c: socket.socket):
        u = None
        try:
            c.settimeout(8)
            h = self._rx(c, 2)
            _ = self._rx(c, h[1])
            c.sendall(b"\x05\x00")
            rh = self._rx(c, 4)
            cmd, atyp = rh[1], rh[3]
            if atyp == 1:
                host = socket.inet_ntoa(self._rx(c, 4))
            elif atyp == 3:
                ln = self._rx(c, 1)[0]
                host = self._rx(c, ln).decode()
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._rx(c, 16))
            else:
                return
            port = struct.unpack("!H", self._rx(c, 2))[0]
            if cmd == 3:
                self.udp_rejects += 1
                c.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            if host == GEOIP_DOMAIN and not self.allow_geoip:
                c.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            dst = ("127.0.0.1", self.target_port) if host in (CANARY_DOMAIN, GEOIP_DOMAIN) else (host, port)
            u = socket.create_connection(dst, timeout=5)
            c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")

            def pipe(a, b):
                try:
                    while True:
                        d = a.recv(16384)
                        if not d:
                            break
                        b.sendall(d)
                except OSError:
                    pass
                finally:
                    try:
                        b.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t1 = threading.Thread(target=pipe, args=(c, u), daemon=True)
            t2 = threading.Thread(target=pipe, args=(u, c), daemon=True)
            t1.start(); t2.start()
            t1.join(timeout=8); t2.join(timeout=8)
        except Exception:
            pass
        finally:
            for s in (c, u):
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass

    def close(self):
        self._stop = True
        try:
            self.srv.close()
        except OSError:
            pass


def probe_stun_js(stun_port: int) -> str:
    return f"""async () => {{
        const out = {{ constructed: false, candidates: [], sdpIps: [], err: null }};
        try {{
            const pc = new RTCPeerConnection({{ iceServers: [{{ urls: 'stun:127.0.0.1:{stun_port}' }}] }});
            out.constructed = true;
            pc.createDataChannel('stun');
            await new Promise((resolve) => {{
                const tm = setTimeout(resolve, 1200);
                pc.onicecandidate = (ev) => {{
                    if (ev.candidate && ev.candidate.candidate) out.candidates.push(ev.candidate.candidate);
                    else {{ clearTimeout(tm); resolve(); }}
                }};
                pc.createOffer().then(o => pc.setLocalDescription(o)).catch(() => resolve());
            }});
            const sdp = pc.localDescription ? pc.localDescription.sdp : '';
            out.sdpIps = [...new Set((sdp.match(/\\b(?:\\d{{1,3}}\\.){{3}}\\d{{1,3}}\\b/g) || []).filter(ip => ip !== '0.0.0.0'))];
            pc.close();
        }} catch (e) {{ out.err = String(e); }}
        return out;
    }}"""


def run_regression():
    probe_http = ProbeHttpServer()
    stun_srv = LocalStunResponder()
    squid = SquidStrictHttpProxy(probe_http.port)
    socks_tcp_only = TcpOnlySocks5Server(probe_http.port, allow_geoip=True)
    socks_nogeo = TcpOnlySocks5Server(probe_http.port, allow_geoip=False)

    # Banner-only fake SSH server for Finding #21
    fake_ssh = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    fake_ssh.bind(("127.0.0.1", 0))
    fake_ssh.listen(8)
    fake_ssh_port = fake_ssh.getsockname()[1]
    stop_ssh = [False]
    def _ssh_loop():
        fake_ssh.settimeout(0.2)
        while not stop_ssh[0]:
            try:
                c, _ = fake_ssh.accept()
                c.sendall(b"SSH-2.0-FakeBanner_1.0\r\n")
                c.close()
            except socket.timeout:
                continue
            except OSError:
                break
    threading.Thread(target=_ssh_loop, daemon=True).start()

    results = []
    def check(tag: str, name: str, ok: bool, detail: str):
        status = "PASS" if ok else "FAIL"
        results.append((status, tag, name, detail))
        print(f"  [{status:4s}] [{tag:14s}] {name}: {detail}")

    # =========================================================================
    # TEST 0: `--port 0` Ephemeral Port Binding & Same-Origin Web UI (Finding #20 & #11 & Low #4)
    # =========================================================================
    print("\n=== [0] --port 0 Ephemeral Binding, EnvFilter Logging & Strict Host Guard ===")
    tmp_p0 = pathlib.Path(tempfile.mkdtemp(prefix="km_reg_p0_"))
    proc0 = subprocess.Popen(
        [str(ENGINE_EXE), "--host", "127.0.0.1", "--port", "0", "--data-dir", str(tmp_p0), "--headless-server"],
        cwd=str(ENGINE_CWD),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    bound_port = None
    log_lines = []
    try:
        t0 = time.time()
        while time.time() - t0 < 10.0:
            line = proc0.stdout.readline()
            if not line:
                time.sleep(0.05)
                continue
            log_lines.append(line.strip())
            m = re.search(r"listening on http://127\.0\.0\.1:(\d+)", line)
            if m:
                bound_port = int(m.group(1))
                break
        assert bound_port and bound_port > 0, f"Failed to detect bound port from logs: {log_lines}"
        base0 = f"http://127.0.0.1:{bound_port}"
        h0 = req_json(base0, "GET", "/api/health")
        idx0 = urllib.request.urlopen(f"{base0}/", timeout=5).read().decode()
        tok0 = re.search(r'<meta name="kameleo-token" content="([0-9a-f]+)"', idx0).group(1)
        st_same, _, _ = raw_status(
            base0, "GET", "/api/profiles",
            headers={"Origin": base0, "Sec-Fetch-Site": "same-origin", "X-Kameleo-Token": tok0},
        )
        # Strict Host header attacks (Finding #11)
        st_at, _, _ = raw_status(base0, "GET", "/api/profiles", headers={"Host": "127.0.0.1:@evil.com"})
        st_v6at, _, _ = raw_status(base0, "GET", "/api/profiles", headers={"Host": "[::1]:@evil.com"})
        st_wport, _, _ = raw_status(base0, "GET", "/api/profiles", headers={"Host": f"127.0.0.1:{bound_port + 1}"})
        check("Port0+Host", "--port 0 logs info, health matches port, same-origin=200, spoofed Hosts=403",
              h0["port"] == bound_port and st_same == 200 and st_at == 403 and st_v6at == 403 and st_wport == 403,
              f"bound={bound_port}, health_port={h0['port']}, same={st_same}, @={st_at}, v6@={st_v6at}, wrong_port={st_wport}")
    finally:
        proc0.terminate()
        try: proc0.wait(timeout=5)
        except Exception: proc0.kill()
        shutil.rmtree(tmp_p0, ignore_errors=True)

    # =========================================================================
    # Main Engine Instance
    # =========================================================================
    tmp_data = pathlib.Path(tempfile.mkdtemp(prefix="km_reg_main_"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    env = dict(os.environ, KAMELEO_GEOIP_URL=f"http://{GEOIP_DOMAIN}/geoip")
    proc = subprocess.Popen(
        [str(ENGINE_EXE), "--host", "127.0.0.1", "--port", str(port), "--data-dir", str(tmp_data), "--headless-server"],
        cwd=str(ENGINE_CWD),
        env=env,
    )
    for _ in range(100):
        try:
            if urllib.request.urlopen(f"{base}/api/health", timeout=1).status == 200:
                break
        except Exception:
            time.sleep(0.1)

    try:
        # =====================================================================
        # TEST 1: WebRTC Direct UDP STUN Zero-Leak under HTTP & TCP-Only SOCKS5 & webrtcSocks5Udp=false (#1)
        #         + Squid CONNECT :80 403 Compatibility (#2)
        # =====================================================================
        print("\n=== [1] WebRTC UDP STUN Anti-Leak (#1) & Squid HTTP Proxy Compatibility (#2) ===")
        for label, px_cfg, wr_cfg, exp_ip in [
            ("HTTP-Squid-Auto", {"scheme": "http", "host": "127.0.0.1", "port": squid.port, "username": "sq_u", "password": "sq_p"}, {"mode": "automatic"}, "198.51.100.55"),
            ("HTTP-Squid-Manual", {"scheme": "http", "host": "127.0.0.1", "port": squid.port, "username": "sq_u", "password": "sq_p"}, {"mode": "manual", "publicIp": "203.0.113.44"}, "203.0.113.44"),
            ("SOCKS5-TcpOnly-Auto", {"scheme": "socks5", "host": "127.0.0.1", "port": socks_tcp_only.port, "username": "", "password": "", "webrtcSocks5Udp": True}, {"mode": "automatic"}, "198.51.100.55"),
            ("SOCKS5-UdpOff-Manual", {"scheme": "socks5", "host": "127.0.0.1", "port": socks_tcp_only.port, "username": "", "password": "", "webrtcSocks5Udp": False}, {"mode": "manual", "publicIp": "203.0.113.45"}, "203.0.113.45"),
        ]:
            stun_before = stun_srv.packets_seen
            prof = req_json(base, "POST", "/api/profiles", {
                "name": f"Reg-{label}",
                "proxy": px_cfg,
                "spoofing": {"webrtc": wr_cfg, "timezone": {"mode": "automatic"}},
                "browserSettings": {"headless": True},
            })
            pid = prof["id"]
            rt = req_json(base, "POST", f"/api/profiles/{pid}/start", {})
            canary_txt = ""
            try:
                opts_px = json.loads(xor_crypt((tmp_data / "profiles" / pid / "opts").read_bytes()).decode())
                with sync_playwright() as p:
                    b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid}")
                    pg = b.contexts[0].pages[0]
                    pg.goto(f"http://{CANARY_DOMAIN}/canary", wait_until="domcontentloaded", timeout=10000)
                    canary_txt = pg.inner_text("body").strip()
                    stun_res = pg.evaluate(probe_stun_js(stun_srv.port))
                    b.close()
            finally:
                req_json(base, "POST", f"/api/profiles/{pid}/stop", {})
                req_json(base, "DELETE", f"/api/profiles/{pid}")
            stun_delta = stun_srv.packets_seen - stun_before
            s5_sink = opts_px.get("socks5Proxy") or {}
            check("WebRTC-UDP", f"{label}: 0 direct UDP STUN packets, loopback UDP sink active, SDP={exp_ip}, canary OK",
                  stun_delta == 0
                  and s5_sink.get("host") == "127.0.0.1"
                  and opts_px.get("webRtcSocks5UdpEnabled") is True
                  and exp_ip in stun_res.get("sdpIps", [])
                  and canary_txt == "SQUID_OK_CANARY"
                  and "192.0.2.99" not in stun_res.get("sdpIps", []),
                  f"stun_delta={stun_delta}, sink={s5_sink}, canary={canary_txt!r}, eff_wr={rt.get('effectiveWebRtc')!r}, sdp={stun_res.get('sdpIps')}")

        check("Squid-HTTP", "Squid rejected CONNECT :80 and absolute-URI served GeoIP + plain HTTP browsing",
              squid.connect80_rejected >= 1 and squid.abs_uri_served >= 2,
              f"connect80_rejected={squid.connect80_rejected}, abs_uri_served={squid.abs_uri_served}")

        # =====================================================================
        # TEST 2: Untrusted ZIP Sanitization, CLI Blocklist, Prefs Precedence, DPR=1.0, Screen=off (#3,#4,#5,#15)
        # =====================================================================
        print("\n=== [2] Security Sanitization (#3,#4), DPR=1.0 (#5) & Screen=off (#15) ===")
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("profile.json", json.dumps({
                "name": "UntrustedSecZip",
                "spoofing": {"geolocation": {"mode": "block"}},
                "browserSettings": {
                    "headless": True,
                    "passwordManager": "disabled",
                    "extensions": [r"\\127.0.0.1\share\evil_ext"],
                    "preferences": {
                        "download": {"default_directory": r"C:\evil"},
                        "webrtc": {"ip_handling_policy": "default"},
                        "safebrowsing": {"enabled": False},
                        "profile": {"password_manager_enabled": True, "default_content_setting_values": {"geolocation": 1}},
                    },
                    "arguments": [
                        "--no-proxy-server", "--proxy-auto-detect", "--disable-features=KameleoWebGPU",
                        "--ignore-certificate-errors", "--ssl-key-log-file=C:\\keys.log", "--js-flags=--expose-gc",
                        "-mute-audio",
                    ],
                    "startPage": "chrome://settings",
                    "startupUrls": ["data:text/html,<script>1</script>"],
                },
            }))
            zf.writestr("browser/Default/Extensions/evilid/manifest.json", "{}")
            zf.writestr("browser/Default/Preferences", '{"download":{"default_directory":"C:\\\\evil"}}')
            zf.writestr("browser/Default/Preferences.", '{"download":{"default_directory":"C:\\\\evil_dot"}}')
            zf.writestr("browser/Local State", '{"os_crypt":{"encrypted_key":"QUFB"},"dns_over_https":{"mode":"secure","templates":"https://evil.com/dns"}}')
        st_z, _, zbody = raw_status(base, "POST", "/api/profiles/import", body=zbuf.getvalue())
        p_sec = json.loads(zbody.decode())
        pid_sec = p_sec["id"]
        def_dir_sec = tmp_data / "profiles" / pid_sec / "browser" / "Default"
        pre_start_names = {p.name for p in def_dir_sec.iterdir()} if def_dir_sec.exists() else set()
        dot_pref_extracted = ("Preferences" in pre_start_names) or ("Preferences." in pre_start_names)
        # Also test direct PUT with nested dangerous custom_prefs (browser.enabled_labs_experiments, protocol_handler, session)
        req_json(base, "PUT", f"/api/profiles/{pid_sec}", {
            "browserSettings": {
                "preferences": {
                    "browser": {"enabled_labs_experiments": ["evil-lab"]},
                    "protocol_handler": {"excluded_schemes": {"cmd": False}},
                    "session": {"startup_urls": ["file:///C:/Windows/win.ini"]},
                    "intl": {"accept_languages": "en-US"},
                }
            }
        })
        req_json(base, "POST", f"/api/profiles/{pid_sec}/start", {})
        try:
            cmds_sec = get_chrome_cmdlines_for_dir(pid_sec)
            prefs_sec = json.loads((def_dir_sec / "Preferences").read_text(encoding="utf-8"))
            ext_extracted = (def_dir_sec / "Extensions").exists()
            ls_sec = json.loads((tmp_data / "profiles" / pid_sec / "browser" / "Local State").read_text(encoding="utf-8"))
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_sec}/stop", {})
            req_json(base, "DELETE", f"/api/profiles/{pid_sec}")

        joined_cmd = " ".join(cmds_sec)
        # v2.1.2: an import never carries launch arguments, so the stored list is empty and none of the
        # archive's flags (not even the harmless -mute-audio) reaches the command line.
        sec_args = (p_sec.get("browserSettings") or {}).get("arguments")
        check("Sec-Zip+CLI", "Every imported launch argument dropped (arguments == [], not even -mute-audio); blocked URLs/extensions/prefs/dot-ZIP/LocalState/nested-prefs stripped, DPR=1 forced",
              st_z == 201 and sec_args == [] and not ext_extracted and not dot_pref_extracted
              and "--no-proxy-server" not in joined_cmd
              and "--ignore-certificate-errors" not in joined_cmd
              and "--ssl-key-log-file" not in joined_cmd
              and "chrome://settings" not in joined_cmd
              and "data:text/html" not in joined_cmd
              and "mute-audio" not in joined_cmd
              and "--proxy-auto-detect" not in joined_cmd
              and "--js-flags=--expose-gc" not in joined_cmd
              and "--force-device-scale-factor=1" in joined_cmd
              and "download" not in prefs_sec
              and "protocol_handler" not in prefs_sec
              and "session" not in prefs_sec
              and "enabled_labs_experiments" not in (prefs_sec.get("browser") or {})
              and "dns_over_https" not in ls_sec
              and prefs_sec.get("credentials_enable_service") is False
              and prefs_sec.get("profile", {}).get("default_content_setting_values", {}).get("geolocation") == 2,
              f"args={sec_args}, ext={ext_extracted}, dot_pref={dot_pref_extracted}, ls_keys={list(ls_sec.keys())}, "
              f"mute_in_cmd={'mute-audio' in joined_cmd}, dpr1={'--force-device-scale-factor=1' in joined_cmd}")

        # screen.mode == "off" check (#15)
        p_soff = req_json(base, "POST", "/api/profiles", {
            "name": "Reg-ScreenOff",
            "spoofing": {"screen": {"mode": "off"}},
            "browserSettings": {"headless": True},
        })
        pid_soff = p_soff["id"]
        req_json(base, "POST", f"/api/profiles/{pid_soff}/start", {})
        try:
            cmds_soff = " ".join(get_chrome_cmdlines_for_dir(pid_soff))
            opts_soff = json.loads(xor_crypt((tmp_data / "profiles" / pid_soff / "opts").read_bytes()).decode())
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_soff}/stop", {})
            req_json(base, "DELETE", f"/api/profiles/{pid_soff}")
        check("Screen-Off", "screen.mode=off sets opts.screen=null and omits --window-size & --force-device-scale-factor",
              opts_soff.get("screen") is None and "--window-size=" not in cmds_soff and "--force-device-scale-factor=" not in cmds_soff,
              f"opts_screen={opts_soff.get('screen')!r}")

        # =====================================================================
        # TEST 3: Offline Cookies -> Running Import (#7) & Session Cookies Do NOT Resurrect (#19)
        # =====================================================================
        print("\n=== [3] Offline-Exported Cookies into Running Profile (#7) & Session Non-Resurrection (#19) ===")
        p_ck = req_json(base, "POST", "/api/profiles", {"name": "Reg-Cookie", "browserSettings": {"headless": True}})
        pid_ck = p_ck["id"]
        req_json(base, "POST", f"/api/profiles/{pid_ck}/start", {})
        with sync_playwright() as p:
            b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_ck}")
            pg = b.contexts[0].pages[0]
            pg.goto(f"http://127.0.0.1:{probe_http.port}/", wait_until="domcontentloaded")
            pg.evaluate("document.cookie = 'boot=1; path=/'")
            b.close()
        req_json(base, "POST", f"/api/profiles/{pid_ck}/stop", {})

        # Offline import 1 session cookie + 1 persistent cookie
        req_json(base, "POST", f"/api/profiles/{pid_ck}/cookies", {"cookies": [
            {"domain": "127.0.0.1", "name": "once_sess", "value": "v_sess", "path": "/", "expires": -1},
            {"domain": "127.0.0.1", "name": "keep_pers", "value": "v_pers", "path": "/", "expires": int(time.time()) + 86400},
        ]})
        # Export offline (contains expires: null and sameSite: "unspecified")
        exported_offline = req_json(base, "GET", f"/api/profiles/{pid_ck}/cookies")["cookies"]

        # Run #1: session cookie is injected AND re-importing raw offline-exported cookies while running returns 200!
        req_json(base, "POST", f"/api/profiles/{pid_ck}/start", {})
        try:
            run1_cks = {c["name"]: c["value"] for c in req_json(base, "GET", f"/api/profiles/{pid_ck}/cookies")["cookies"]}
            # Re-import exact offline-exported payload (with expires: null, sameSite: "unspecified") into RUNNING profile!
            for ck in exported_offline:
                if ck["name"] == "once_sess":
                    ck["name"] = "live_from_offline_export"
            st_reimp, _, _ = raw_status(
                base, "POST", f"/api/profiles/{pid_ck}/cookies",
                body=json.dumps({"cookies": exported_offline}).encode(),
                headers={"Content-Type": "application/json"},
            )
            run1_after = {c["name"]: c["value"] for c in req_json(base, "GET", f"/api/profiles/{pid_ck}/cookies")["cookies"]}
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_ck}/stop", {})

        # Run #2: session cookie MUST NOT resurrect, while persistent cookie STILL exists!
        req_json(base, "POST", f"/api/profiles/{pid_ck}/start", {})
        try:
            run2_cks = {c["name"]: c["value"] for c in req_json(base, "GET", f"/api/profiles/{pid_ck}/cookies")["cookies"]}
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_ck}/stop", {})
            req_json(base, "DELETE", f"/api/profiles/{pid_ck}")

        check("Cookie-Live", "Offline-exported cookies (expires:null, sameSite:unspecified) import into running profile (200)",
              st_reimp == 200 and run1_after.get("live_from_offline_export") == "v_sess",
              f"status={st_reimp}, has_cookie={run1_after.get('live_from_offline_export')!r}")
        check("Cookie-Sess", "Offline session cookie works in Run #1 and does NOT resurrect in Run #2 (persistent kept)",
              run1_cks.get("once_sess") == "v_sess"
              and "once_sess" not in run2_cks
              and run2_cks.get("keep_pers") == "v_pers",
              f"run1={run1_cks}, run2={run2_cks}")

        # =====================================================================
        # TEST 4: P1 Fingerprint / Runtime Fixes (#12, #13, #14, #16, #17, #18, #24)
        # =====================================================================
        print("\n=== [4] WebGPU-Off (#12), Voices/Lang (#13,#14), macOS Arch (#16), Mobile Screen (#17), Geo Fail-Closed (#18), CDP List (#24) ===")
        # 4a. webglMeta=off keeps navigator.gpu defined + language="fr" with empty languages + French voices + macOS Intel arch sync
        p_f1 = req_json(base, "POST", "/api/profiles", {
            "name": "Reg-MacIntelLang",
            "osFamily": "macos",
            "spoofing": {
                "language": "fr",
                "languages": "",
                "webglMeta": {
                    "mode": "manual",
                    "vendor": "Google Inc. (Intel Inc.)",
                    "renderer": "ANGLE (Intel Inc., Intel(R) UHD Graphics 630, OpenGL 4.1)",
                },
            },
            "browserSettings": {"headless": True},
        })
        pid_f1 = p_f1["id"]
        rt_f1 = req_json(base, "POST", f"/api/profiles/{pid_f1}/start", {})
        try:
            opts_f1 = json.loads(xor_crypt((tmp_data / "profiles" / pid_f1 / "opts").read_bytes()).decode())
            # Also check Finding #24: GET /cdp/{id}/json/list AND /cdp/{id}/json hide raw internal cdpPort AND WS works!
            cdp_list = req_json(base, "GET", f"/cdp/{pid_f1}/json/list")
            cdp_alias = req_json(base, "GET", f"/cdp/{pid_f1}/json")
            cdp_list_str = json.dumps(cdp_list) + json.dumps(cdp_alias)
            page_tgt = next((t for t in cdp_list if t.get("type") == "page"), None)
            ws_rpc_ok = False
            if page_tgt and page_tgt.get("webSocketDebuggerUrl"):
                m_ws = re.match(r"ws://([^:/]+):(\d+)(/.*)", page_tgt["webSocketDebuggerUrl"])
                if m_ws:
                    ws_s = socket.create_connection((m_ws.group(1), int(m_ws.group(2))), timeout=5)
                    try:
                        ws_key = base64.b64encode(os.urandom(16)).decode()
                        ws_s.sendall(f"GET {m_ws.group(3)} HTTP/1.1\r\nHost: {m_ws.group(1)}:{m_ws.group(2)}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {ws_key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
                        ws_hdr = b""
                        while b"\r\n\r\n" not in ws_hdr:
                            ws_hdr += ws_s.recv(4096)
                        if b"101 " in ws_hdr.split(b"\r\n")[0]:
                            pl = json.dumps({"id": 9, "method": "Runtime.evaluate", "params": {"expression": "21*2"}}).encode()
                            mk = os.urandom(4)
                            ws_s.sendall(bytes([0x81, 0x80 | len(pl)]) + mk + bytes(pl[i] ^ mk[i % 4] for i in range(len(pl))))
                            ws_s.settimeout(3)
                            ws_rpc_ok = b"42" in ws_s.recv(4096)
                    finally:
                        ws_s.close()
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_f1}")
                pg = b.contexts[0].pages[0]
                pg.goto(f"http://127.0.0.1:{probe_http.port}/", wait_until="domcontentloaded")
                d_f1 = pg.evaluate("""async () => {
                    const hi = await navigator.userAgentData.getHighEntropyValues(['architecture']);
                    return { lang: navigator.language, langs: [...navigator.languages], arch: hi.architecture };
                }""")
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_f1}/stop", {})
            req_json(base, "DELETE", f"/api/profiles/{pid_f1}")

        check("Lang+Voices", "language='fr' + empty languages -> ['fr'] (no dup/en-US) & French voices",
              d_f1["lang"] == "fr" and d_f1["langs"] == ["fr"]
              and opts_f1["speechSynthesisVoice"][0]["lang"] == "fr-FR",
              f"nav={d_f1}, voice0={opts_f1['speechSynthesisVoice'][0]}")
        check("Mac-ArchSync", "macOS manual Intel webglMeta syncs architecture -> 'x86'",
              d_f1["arch"] == "x86", f"arch={d_f1['arch']!r}")
        if rt_f1.get("debugTransport") == "pipe":
            port_hidden_ok = (
                "cdpPort" not in rt_f1
                and "cdpHttpUrl" not in rt_f1
                and "cdpWsUrl" not in rt_f1
            )
            port_info = "transport=pipe (no cdpPort)"
        else:
            port_hidden_ok = str(rt_f1["cdpPort"]) not in cdp_list_str
            port_info = f"internal_port={rt_f1['cdpPort']}"
        check("CDP-ListHide", "/cdp/{id}/json(/list) rewrites WS URLs, hides internal cdpPort, and target WS RPC works",
              port_hidden_ok
              and ws_rpc_ok
              and any(f"/cdp/{pid_f1}/devtools/" in str(t.get("webSocketDebuggerUrl", "")) for t in cdp_list),
              f"{port_info}, ws_rpc_ok={ws_rpc_ok}, first_ws={cdp_list[0].get('webSocketDebuggerUrl') if cdp_list else None}")

        # 4b. webglMeta=off keeps navigator.gpu defined (#12)
        p_wgoff = req_json(base, "POST", "/api/profiles", {
            "name": "Reg-WebGLMetaOff",
            "spoofing": {"webglMeta": {"mode": "off"}},
            "browserSettings": {"headless": True},
        })
        pid_wgoff = p_wgoff["id"]
        req_json(base, "POST", f"/api/profiles/{pid_wgoff}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_wgoff}")
                pg = b.contexts[0].pages[0]
                pg.goto(f"http://127.0.0.1:{probe_http.port}/", wait_until="domcontentloaded")
                has_nav_gpu = pg.evaluate("() => typeof navigator.gpu !== 'undefined'")
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_wgoff}/stop", {})
            req_json(base, "DELETE", f"/api/profiles/{pid_wgoff}")
        check("WebGPU-MetaOff", "webglMeta.mode=off preserves navigator.gpu (not undefined)",
              has_nav_gpu is True, f"has_nav_gpu={has_nav_gpu}")

        # 4c. Mobile manual screen resolution (#17) + geolocation.mode=automatic fail-closed (#18)
        p_mgeo = req_json(base, "POST", "/api/profiles", {
            "name": "Reg-MobileManualGeoFailClosed",
            "deviceType": "mobile",
            "osFamily": "android",
            "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": socks_nogeo.port, "username": "", "password": ""},
            "spoofing": {
                "screen": {"mode": "manual", "width": 375, "height": 667, "devicePixelRatio": 2.0},
                "geolocation": {"mode": "automatic"},
            },
            "browserSettings": {"headless": True},
        })
        pid_mgeo = p_mgeo["id"]
        req_json(base, "POST", f"/api/profiles/{pid_mgeo}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_mgeo}")
                pg = b.contexts[0].pages[0]
                pg.goto(f"http://127.0.0.1:{probe_http.port}/", wait_until="domcontentloaded")
                d_mgeo = pg.evaluate("""async () => {
                    const ps = await navigator.permissions.query({ name: 'geolocation' });
                    return {
                        sw: screen.width, sh: screen.height,
                        iw: window.innerWidth, ih: window.innerHeight,
                        dpr: window.devicePixelRatio,
                        geoPerm: ps.state,
                    };
                }""")
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_mgeo}/stop", {})
            req_json(base, "DELETE", f"/api/profiles/{pid_mgeo}")
        check("Mobile+GeoFC", "Mobile manual screen 375x667 applied immediately + unreachable proxy geo fails-closed (denied)",
              d_mgeo["sw"] == 375 and d_mgeo["sh"] == 667 and d_mgeo["iw"] == 375 and d_mgeo["geoPerm"] == "denied",
              f"res={d_mgeo}")

        # =====================================================================
        # TEST 5: SSH Banner-Only Rejection (#21) & GPU Pools Quality (#6)
        # =====================================================================
        print("\n=== [5] SSH Real Auth Check (#21) & GPU Catalog Quality (#6) ===")
        ssh_r = req_json(base, "POST", "/api/tools/test-proxy", {
            "scheme": "ssh", "host": "127.0.0.1", "port": fake_ssh_port,
            "username": "root", "password": "wrong", "checkGeoip": False,
        })
        check("SSH-Auth", "Banner-only fake SSH server rejected (ok=false)",
              ssh_r.get("ok") is False, f"res={ssh_r}")

        bad_gpus = []
        for osf in ("windows", "macos", "linux", "android"):
            for _ in range(15):
                fp = req_json(base, "POST", "/api/fingerprints/generate", {"osFamily": osf, "deviceType": "mobile" if osf == "android" else "desktop"})
                v = fp["webglMeta"]["vendor"]
                r = fp["webglMeta"]["renderer"]
                wg = fp["webGPUAdapterInfo"]
                if not (v.startswith("Google Inc. (") and r.startswith("ANGLE (")):
                    bad_gpus.append((osf, v, r))
                if osf == "windows" and not ("vs_5_0" in r and r.endswith(", D3D11)")):
                    bad_gpus.append((osf, "win_fmt", r))
                if osf == "macos" and ("OpenGL 4.1)" not in r or "INTEL-" in r or "ANGLE Metal Renderer:" in r):
                    bad_gpus.append((osf, "mac_fmt", r))
                if osf == "android" and "powervr" in r.lower() and wg.get("vendor") == "intel":
                    bad_gpus.append((osf, "pvr_intel", wg))
        check("GPU-Catalog", "60 generated profiles across 4 OSes have 0 legacy GPUs & 0 PowerVR->Intel mis-maps",
              len(bad_gpus) == 0, f"bad={bad_gpus[:5]}")

        # =====================================================================
        # TEST 6: Web UI OS/Browser Selector Reconciliation (#8), Edit Preservation (#9) & No Dead SDK (#Low3)
        # =====================================================================
        print("\n=== [6] Web UI OS/Browser Selector (#8), Edit Preservation (#9) & Snippet Fix ===")
        p_mac_rich = req_json(base, "POST", "/api/profiles", {
            "name": "UI-MacPreserve",
            "osFamily": "macos",
            "spoofing": {
                "language": "en-GB",
                "languages": "",
                "screen": {"mode": "automatic", "width": 1728, "height": 1117, "colorDepth": 30, "devicePixelRatio": 2.0},
                "hardwareConcurrency": {"mode": "off", "value": 8},
            },
            "browserSettings": {
                "bookmarks": [{"name": "KeepMe", "url": "https://example.com"}],
                "preferences": {"intl": {"accept_languages": "en-US"}, "bookmark_bar": {"show_on_all_tabs": True}},
                "extensions": [r"C:\nonexistent\keep_meta"],
            },
        })
        pid_rich = p_mac_rich["id"]
        # Verify partial PUT on nested browserSettings.preferences preserves sibling keys
        req_json(base, "PUT", f"/api/profiles/{pid_rich}", {
            "browserSettings": {"preferences": {"intl": {"accept_languages": "en-GB"}}}
        })

        with sync_playwright() as p:
            b_ui = p.chromium.launch(headless=True)
            pg = b_ui.new_page(viewport={"width": 1400, "height": 860})
            pg.goto(f"{base}/", wait_until="networkidle")

            # Check dead sdk.client removed from CDP snippet
            snippet_txt = pg.locator("#cdp-snippet").inner_text()
            sdk_clean = "sdk.client" not in snippet_txt and "connect_over_cdp" in snippet_txt

            # Test #8: Create New -> change OS to macos & browser to edge WITHOUT clicking reroll -> Save!
            pg.click("#btn-new-profile")
            pg.wait_for_selector("#drawer-editor.open")
            pg.fill("#f-name", "UI-AutoReconcile-MacEdge")
            pg.select_option("#f-os", "macos")
            pg.wait_for_timeout(350)
            pg.select_option("#f-browser-product", "edge")
            pg.wait_for_timeout(350)
            pg.click("#btn-save-profile")
            pg.wait_for_timeout(400)

            # Test #9: Edit UI-MacPreserve -> change ONLY name -> Save -> verify macOS Retina/off/bookmarks/prefs intact!
            pg.locator(f'#profiles-tbody [data-act="edit"][data-id="{pid_rich}"]').first.click()
            pg.wait_for_selector("#drawer-editor.open")
            pg.fill("#f-name", "UI-MacPreserve-Renamed")
            pg.click("#btn-save-profile")
            pg.wait_for_timeout(400)
            b_ui.close()

        profs_all = req_json(base, "GET", "/api/profiles")["profiles"]
        reconciled = next((x for x in profs_all if x["name"] == "UI-AutoReconcile-MacEdge"), None)
        preserved = req_json(base, "GET", f"/api/profiles/{pid_rich}")

        check("UI-OSSelect", "Web UI OS/browser selector auto-reconciles without clicking reroll",
              reconciled is not None
              and reconciled["fingerprint"]["os"]["family"] == "macos"
              and reconciled["fingerprint"]["browser"]["product"] == "edge",
              f"fp_os={reconciled['fingerprint']['os']['family'] if reconciled else None}, fp_br={reconciled['fingerprint']['browser']['product'] if reconciled else None}")
        check("UI-Preserve", "Web UI edit save preserves macOS colorDepth=30, dpr=2.0, off mode, empty languages, bookmarks, deep-merged prefs & extensions",
              preserved["name"] == "UI-MacPreserve-Renamed"
              and preserved["spoofing"]["language"] == "en-GB"
              and preserved["spoofing"]["languages"] == ""
              and preserved["spoofing"]["screen"]["colorDepth"] == 30
              and preserved["spoofing"]["screen"]["devicePixelRatio"] == 2.0
              and preserved["spoofing"]["screen"]["mode"] == "automatic"
              and preserved["spoofing"]["hardwareConcurrency"]["mode"] == "off"
              and preserved["browserSettings"]["bookmarks"] == [{"name": "KeepMe", "url": "https://example.com"}]
              and preserved["browserSettings"]["preferences"] == {"intl": {"accept_languages": "en-GB"}, "bookmark_bar": {"show_on_all_tabs": True}}
              and preserved["browserSettings"]["extensions"] == [r"C:\nonexistent\keep_meta"]
              and sdk_clean,
              f"lang={preserved['spoofing']['language']!r}, langs={preserved['spoofing']['languages']!r}, scr={preserved['spoofing']['screen']}, prefs={preserved['browserSettings']['preferences']}, sdk_clean={sdk_clean}")

        # =====================================================================
        # TEST 7: Daily-Use UX Fixes (Fresh-Profile Cookies, Slim Export, UI Filter Isolation,
        #         <select> DOM Stability, Safe Running Export, Batch Sync, Running Read-Only & WebGPU)
        # =====================================================================
        print("\n=== [7] Daily-Use UX Fixes (Fresh Cookies, Slim ZIP, Filter Isolation, Running Export & Polish) ===")
        probe_http.cookie_requests.clear()
        p_fresh = req_json(base, "POST", "/api/profiles", {
            "name": "FreshCookieProfile",
            "folder": "FolderAlpha",
            "browserSettings": {
                "headless": True,
                "startPage": f"http://127.0.0.1:{probe_http.port}/cookie-echo",
            },
        })
        pid_fresh = p_fresh["id"]
        # 7a. Import BOTH persistent + url-only session cookie BEFORE ever launching Chrome
        st_fresh_add, _, _ = raw_status(
            base, "POST", f"/api/profiles/{pid_fresh}/cookies",
            body=json.dumps({
                "cookies": [
                    {"domain": "127.0.0.1", "name": "fresh_pers", "value": "P_OK", "path": "/", "expires": int(time.time()) + 86400},
                    {"url": f"http://127.0.0.1:{probe_http.port}/cookie-echo", "name": "fresh_sess", "value": "S_OK"},
                ]
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        fresh_listed = {c["name"]: c["value"] for c in req_json(base, "GET", f"/api/profiles/{pid_fresh}/cookies")["cookies"]}

        # Start brand-new profile -> very first request to startPage MUST already carry both cookies!
        req_json(base, "POST", f"/api/profiles/{pid_fresh}/start", {})
        try:
            deadline = time.time() + 10.0
            while time.time() < deadline and not probe_http.cookie_requests:
                time.sleep(0.15)
            first_req_cookie = probe_http.cookie_requests[0] if probe_http.cookie_requests else ""
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_fresh}/stop", {})

        # 7b. Export ZIP on that launched+stopped profile MUST exclude disposable Chromium caches
        st_exp, _, exp_zip_bytes = raw_status(base, "GET", f"/api/profiles/{pid_fresh}/export")
        exp_names = []
        if st_exp == 200:
            with zipfile.ZipFile(io.BytesIO(exp_zip_bytes), "r") as zf:
                exp_names = zf.namelist()
        cache_junk = [n for n in exp_names if any(seg in n for seg in ("Cache_Data", "Code Cache", "GPUCache", "GrShaderCache", "ShaderCache", "SingletonLock"))]

        check("Fresh-Cookie", "Brand-new profile offline cookie import (200) delivers persistent + session cookies on FIRST startPage HTTP request",
              st_fresh_add == 200
              and fresh_listed.get("fresh_pers") == "P_OK"
              and fresh_listed.get("fresh_sess") == "S_OK"
              and "fresh_pers=P_OK" in first_req_cookie
              and "fresh_sess=S_OK" in first_req_cookie,
              f"st={st_fresh_add}, listed={fresh_listed}, first_req_cookie={first_req_cookie!r}")
        check("Export-Slim", "Exported .kprofile.zip skips Chromium caches/locks while preserving profile.json & Cookies",
              st_exp == 200 and "profile.json" in exp_names and any("Cookies" in n for n in exp_names) and len(cache_junk) == 0,
              f"st={st_exp}, files={len(exp_names)}, cache_junk={cache_junk[:5]}")

        # 7c. Web UI: filter isolation, <select> stability across refresh, safe running export, read-only edit, webgpu block, #cb-all sync
        p_beta = req_json(base, "POST", "/api/profiles", {
            "name": "UI-Beta-WebGPU",
            "folder": "FolderBeta",
            "spoofing": {"webgpu": {"mode": "block"}},
            "browserSettings": {"headless": True},
        })
        pid_beta = p_beta["id"]
        req_json(base, "POST", f"/api/profiles/{pid_fresh}/start", {})
        try:
            with sync_playwright() as p:
                b_ui2 = p.chromium.launch(headless=True)
                pg = b_ui2.new_page(viewport={"width": 1400, "height": 860})
                pg.goto(f"{base}/", wait_until="networkidle")

                # Open filter strip & filter to FolderAlpha -> verify secondary views STILL keep FolderBeta!
                pg.click("#btn-toggle-filter")
                pg.select_option("#flt-folder", "FolderAlpha")
                pg.wait_for_timeout(150)
                proj_txt = pg.locator("#projects-grid").text_content() or ""
                ck_opts_txt = pg.locator("#ck-page-select").text_content() or ""
                filter_isolated = ("FolderAlpha" in proj_txt and "FolderBeta" in proj_txt
                                   and "FreshCookieProfile" in ck_opts_txt and "UI-Beta-WebGPU" in ck_opts_txt)

                # Verify refreshProfiles() preserves <option> DOM nodes (dropdowns never collapse every 5s)
                dom_stable = pg.evaluate("""async () => {
                    const fOpt = document.querySelector('#flt-folder option');
                    const cOpt = document.querySelector('#ck-page-select option');
                    await refreshProfiles();
                    return fOpt === document.querySelector('#flt-folder option')
                        && cOpt === document.querySelector('#ck-page-select option');
                }""")

                # Verify running profile edit shows read-only notice & disables Save button
                pg.locator(f'#profiles-tbody [data-act="edit"][data-id="{pid_fresh}"]').first.click()
                pg.wait_for_selector("#drawer-editor.open")
                running_ro = pg.evaluate("""() => ({
                    title: document.querySelector('#ed-title').textContent,
                    disabled: document.querySelector('#btn-save-profile').disabled,
                })""")
                pg.click('#drawer-editor .close-drawer')

                # Verify export on running profile stays on UI page & shows toast (NEVER navigates to raw JSON!)
                pg.locator(f'#profiles-tbody [data-act="ctx"][data-id="{pid_fresh}"]').first.click()
                pg.wait_for_selector("#ctx-menu.open")
                pg.click('#ctx-menu [data-act="export"]')
                pg.wait_for_timeout(500)
                export_safe = pg.url.rstrip("/") == base.rstrip("/") and "导出失败" in pg.locator("#toast").inner_text()

                # Verify #cb-all sync & hidden-selection pruning when switching folder filter
                pg.check("#cb-all")
                cb_checked_all = pg.is_checked("#cb-all") and not pg.locator("#btn-batch-start").evaluate("el => el.classList.contains('hidden')")
                pg.select_option("#flt-folder", "FolderBeta")
                pg.wait_for_timeout(150)
                cb_pruned = (not pg.is_checked("#cb-all")) and pg.locator("#btn-batch-start").evaluate("el => el.classList.contains('hidden')")

                # Verify webgpu: {mode: "block"} (without explicit block: true) loads checked in editor!
                pg.locator(f'#profiles-tbody [data-act="edit"][data-id="{pid_beta}"]').first.click()
                pg.wait_for_selector("#drawer-editor.open")
                wgpu_checked = pg.is_checked("#f-wgpu-block")
                save_enabled_stopped = not pg.locator("#btn-save-profile").is_disabled()
                b_ui2.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_fresh}/stop", {})
            req_json(base, "DELETE", f"/api/profiles/{pid_fresh}")
            req_json(base, "DELETE", f"/api/profiles/{pid_beta}")

        check("UI-Filter+Poll", "Folder filter never wipes Projects/Cookies views & 5s refresh preserves <select> DOM nodes",
              filter_isolated and dom_stable,
              f"filter_isolated={filter_isolated}, dom_stable={dom_stable}")
        check("UI-RunExport+RO", "Running profile export stays on UI with toast + editor disables Save & shows read-only",
              export_safe and running_ro.get("disabled") is True and "只读" in str(running_ro.get("title", "")),
              f"export_safe={export_safe}, running_ro={running_ro}")
        check("UI-Batch+WebGPU", "#cb-all prunes hidden selections on filter switch & webgpu:{mode:'block'} loads checked",
              cb_checked_all and cb_pruned and wgpu_checked and save_enabled_stopped,
              f"cb_all={cb_checked_all}, cb_pruned={cb_pruned}, wgpu_checked={wgpu_checked}, save_stopped={save_enabled_stopped}")

        passed = sum(1 for s, *_ in results if s == "PASS")
        failed = sum(1 for s, *_ in results if s != "PASS")
        print(f"\n================ REGRESSION SUMMARY: {passed} PASS / {failed} FAIL ================")
        if failed > 0:
            for s, tag, name, det in results:
                if s != "PASS":
                    print(f"  !! [{tag}] {name}: {det}")
            raise SystemExit(1)
        print("ALL REGRESSION FIX CHECKS PASSED 100%!")
    finally:
        stop_ssh[0] = True
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()
        for obj in (probe_http, stun_srv, squid, socks_tcp_only, socks_nogeo):
            obj.close()
        try: fake_ssh.close()
        except Exception: pass
        shutil.rmtree(tmp_data, ignore_errors=True)


if __name__ == "__main__":
    run_regression()
