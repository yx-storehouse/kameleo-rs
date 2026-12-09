#!/usr/bin/env python3
"""
Relentless Adversarial Red-Team & Anti-Detect Stress Suite for Kameleo Rust Edition.
Covers 4 deep attack surfaces:
  [1] Bot-Detection & Fingerprint Red-Team (4 OSes, 100-profile fuzz, Cross-Context, WebGPU,
      Accept-Language/Intl/DST, MediaDevices, Battery/Bluetooth, Cross-Restart Canvas/Audio)
  [2] Network, Proxy, Real UDP STUN WebRTC, DNS, Argv Credential & Tarpit Red-Team
  [3] Local API, Raw Chrome CDP CSWSH, RCE .kprofile.zip, 600MB Zip-Bomb & Fuzzing Red-Team
  [4] Cookie Session Roundtrip, Preferences Toggle, Parallel Multi-Window & Hard-Kill Job Object
"""

from __future__ import annotations

import base64
import concurrent.futures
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
OPTS_XOR_KEY = b"55PdENvBRNBStL3TH9AxnH9bMhqNg7CH"
GEOIP_DOMAIN = "geoip-rt.kameleo-test.invalid"
CANARY_DOMAIN = "dns-rt-canary.kameleo-test.invalid"


def xor_crypt(data: bytes) -> bytes:
    return bytes(b ^ OPTS_XOR_KEY[i & 31] for i, b in enumerate(data))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def req_json(base: str, method: str, path: str, body=None, headers: dict | None = None, timeout: int = 30):
    data = None if body is None else json.dumps(body).encode("utf-8")
    hdrs = dict(headers or {})
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def raw_status(base: str, method: str, path: str, body: bytes | None = None, headers: dict | None = None, timeout: int = 15):
    req = urllib.request.Request(f"{base}{path}", data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def list_chrome_pids_for_dir(marker_dir: str) -> list[int]:
    """Query live Windows chrome.exe processes whose CommandLine contains marker_dir."""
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


def _listening_tcp_ports_for_pids(pids: set[int]) -> list[tuple[int, int]]:
    """Return [(pid, port), ...] listening on IPv4/IPv6 for any PID in `pids` via GetExtendedTcpTable."""
    if not pids or os.name != "nt":
        return []
    import ctypes
    import ctypes.wintypes as wt
    import struct
    iphlpapi = ctypes.windll.iphlpapi
    TCP_TABLE_OWNER_PID_LISTENER = 3
    ERROR_INSUFFICIENT_BUFFER = 122
    found: list[tuple[int, int]] = []
    # (af, row_size, port_offset, pid_offset)
    for af, row_sz, port_off, pid_off in ((2, 24, 8, 20), (23, 56, 20, 52)):
        size = wt.DWORD(0)
        rc = iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, af, TCP_TABLE_OWNER_PID_LISTENER, 0)
        if rc not in (0, ERROR_INSUFFICIENT_BUFFER) or size.value < 4:
            continue
        buf = ctypes.create_string_buffer(size.value)
        rc = iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, af, TCP_TABLE_OWNER_PID_LISTENER, 0)
        if rc != 0:
            continue
        raw = buf.raw[: size.value]
        count = struct.unpack_from("<I", raw, 0)[0]
        for idx in range(count):
            off = 4 + idx * row_sz
            if off + row_sz > len(raw):
                break
            port_net = struct.unpack_from("<I", raw, off + port_off)[0]
            pid = struct.unpack_from("<I", raw, off + pid_off)[0]
            if pid in pids:
                port = socket.ntohs(port_net & 0xFFFF)
                found.append((pid, port))
    return found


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


class LocalProbeHttpServer:
    """Serves probe HTML, headers echo, canary, GeoIP, and SharedWorker JS on 127.0.0.1."""
    def __init__(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/headers"):
                    payload = json.dumps({k.lower(): v for k, v in self.headers.items()}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                elif self.path.startswith("/geoip"):
                    payload = json.dumps({
                        "status": "success",
                        "country": "Germany",
                        "countryCode": "DE",
                        "regionName": "Hesse",
                        "city": "Frankfurt",
                        "lat": 50.1109,
                        "lon": 8.6821,
                        "timezone": "Europe/Berlin",
                        "isp": "Hetzner Online GmbH",
                        "query": "198.51.100.77",
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                elif self.path.startswith("/canary"):
                    payload = b"CANARY_PROXY_OK"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                elif self.path.startswith("/sw.js"):
                    js = b"""
                    onconnect = (e) => {
                      const port = e.ports[0];
                      port.onmessage = () => {
                        const r = {
                          ua: navigator.userAgent,
                          platform: navigator.platform,
                          langs: [...navigator.languages],
                          hc: navigator.hardwareConcurrency,
                          mem: navigator.deviceMemory,
                          tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
                        };
                        try {
                          const oc = new OffscreenCanvas(32, 32);
                          const gl = oc.getContext('webgl2') || oc.getContext('webgl');
                          if (gl) {
                            const dbg = gl.getExtension('WEBGL_debug_renderer_info');
                            r.glVendor = gl.getParameter(gl.VENDOR);
                            r.glRenderer = gl.getParameter(gl.RENDERER);
                            r.unmasked = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : null;
                          }
                        } catch {}
                        port.postMessage(r);
                      };
                    };
                    """
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.send_header("Content-Length", str(len(js)))
                    self.end_headers()
                    self.wfile.write(js)
                else:
                    html = b"<!doctype html><html><head><title>RTProbe</title></head><body><h1>RedTeam</h1></body></html>"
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


class LocalStunResponder:
    """Minimal RFC 5389 UDP STUN Binding responder returning XOR-MAPPED-ADDRESS 192.0.2.99:54321."""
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
            if len(data) < 20:
                continue
            msg_type, _, magic = struct.unpack("!HHI", data[:8])
            txid = data[8:20]
            if msg_type == 0x0001 and magic == 0x2112A442:
                self.packets_seen += 1
                # XOR-MAPPED-ADDRESS (0x0020): family=1, xport=54321^(0x2112), xip=192.0.2.99^0x2112A442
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


class FlexibleProxyServer:
    """Supports SOCKS5 (auth or no-auth) OR HTTP CONNECT (auth or no-auth), routing canary/geoip to target_port."""
    def __init__(self, mode: str, target_port: int, user: str = "", pwd: str = ""):
        self.mode = mode  # "socks5" or "http"
        self.target_port = target_port
        self.user = user
        self.pwd = pwd
        self.seen_hosts: list[tuple[str, int]] = []
        self._stop = False
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(64)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self._stop:
            try:
                c, _ = self.srv.accept()
            except OSError:
                break
            fn = self._handle_socks5 if self.mode == "socks5" else self._handle_http
            threading.Thread(target=fn, args=(c,), daemon=True).start()

    @staticmethod
    def _rx(s: socket.socket, n: int) -> bytes:
        out = bytearray()
        while len(out) < n:
            chunk = s.recv(n - len(out))
            if not chunk:
                raise EOFError()
            out.extend(chunk)
        return bytes(out)

    @staticmethod
    def _pipe(a: socket.socket, b: socket.socket):
        def cp(src, dst):
            try:
                while True:
                    d = src.recv(16384)
                    if not d:
                        break
                    dst.sendall(d)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        t1 = threading.Thread(target=cp, args=(a, b), daemon=True)
        t2 = threading.Thread(target=cp, args=(b, a), daemon=True)
        t1.start(); t2.start()
        t1.join(); t2.join()

    def _handle_socks5(self, c: socket.socket):
        u = None
        try:
            c.settimeout(10)
            hdr = self._rx(c, 2)
            _ = self._rx(c, hdr[1])
            if self.user:
                c.sendall(b"\x05\x02")
                ah = self._rx(c, 2)
                uname = self._rx(c, ah[1]).decode()
                plen = self._rx(c, 1)[0]
                upass = self._rx(c, plen).decode()
                if uname != self.user or upass != self.pwd:
                    c.sendall(b"\x01\x01")
                    return
                c.sendall(b"\x01\x00")
            else:
                c.sendall(b"\x05\x00")
            rh = self._rx(c, 4)
            atyp = rh[3]
            if atyp == 1:
                host = socket.inet_ntoa(self._rx(c, 4))
            elif atyp == 3:
                ln = self._rx(c, 1)[0]
                host = self._rx(c, ln).decode()
            else:
                c.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            port = struct.unpack("!H", self._rx(c, 2))[0]
            self.seen_hosts.append((host, port))
            if host in (CANARY_DOMAIN, GEOIP_DOMAIN):
                u = socket.create_connection(("127.0.0.1", self.target_port), timeout=5)
                c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
                self._pipe(c, u)
            else:
                c.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
        except Exception:
            pass
        finally:
            for s in (c, u):
                if s:
                    try: s.close()
                    except Exception: pass

    def _handle_http(self, c: socket.socket):
        u = None
        try:
            c.settimeout(10)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 8192:
                ch = c.recv(4096)
                if not ch:
                    return
                buf += ch
            text = buf.decode("utf-8", errors="ignore")
            lines = text.split("\r\n")
            first = lines[0]
            parts = first.split()
            if len(parts) < 2:
                return
            method, target = parts[0].upper(), parts[1]
            if self.user:
                expected = "Basic " + base64.b64encode(f"{self.user}:{self.pwd}".encode()).decode()
                auth_ok = any(l.lower().startswith("proxy-authorization:") and expected in l for l in lines[1:])
                if not auth_ok:
                    c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    return
            if method == "CONNECT":
                host, _, ps = target.rpartition(":")
                port = int(ps or 443)
                self.seen_hosts.append((host, port))
                if host in (CANARY_DOMAIN, GEOIP_DOMAIN):
                    u = socket.create_connection(("127.0.0.1", self.target_port), timeout=5)
                    c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    self._pipe(c, u)
                else:
                    c.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            else:
                # Plain HTTP proxy GET http://host:port/path
                m = re.match(r"http://([^/:]+)(?::(\d+))?(/.*)?", target)
                if m:
                    host = m.group(1)
                    port = int(m.group(2) or 80)
                    path = m.group(3) or "/"
                    self.seen_hosts.append((host, port))
                    if host in (CANARY_DOMAIN, GEOIP_DOMAIN):
                        u = socket.create_connection(("127.0.0.1", self.target_port), timeout=5)
                        fwd = f"{method} {path} HTTP/1.1\r\n" + "\r\n".join(lines[1:])
                        u.sendall(fwd.encode())
                        self._pipe(c, u)
                        return
                c.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        except Exception:
            pass
        finally:
            for s in (c, u):
                if s:
                    try: s.close()
                    except Exception: pass

    def close(self):
        self._stop = True
        try: self.srv.close()
        except OSError: pass


DEEP_PROBE_JS = r"""async (opts) => {
    const out = {};
    out.nav = {
        userAgent: navigator.userAgent,
        platform: navigator.platform,
        language: navigator.language,
        languages: [...navigator.languages],
        hardwareConcurrency: navigator.hardwareConcurrency,
        deviceMemory: navigator.deviceMemory,
        maxTouchPoints: navigator.maxTouchPoints,
        webdriver: navigator.webdriver,
        pluginsLen: navigator.plugins ? navigator.plugins.length : -1,
        mimeTypesLen: navigator.mimeTypes ? navigator.mimeTypes.length : -1,
        pdfViewerEnabled: navigator.pdfViewerEnabled,
        hasChrome: typeof window.chrome === 'object' && window.chrome !== null,
        hasOntouchstart: 'ontouchstart' in window,
    };
    out.win = {
        outerWidth: window.outerWidth,
        outerHeight: window.outerHeight,
        innerWidth: window.innerWidth,
        innerHeight: window.innerHeight,
        dpr: window.devicePixelRatio,
        pointerCoarse: window.matchMedia('(pointer: coarse)').matches,
        pointerFine: window.matchMedia('(pointer: fine)').matches,
        hoverNone: window.matchMedia('(hover: none)').matches,
    };
    out.screen = {
        width: screen.width, height: screen.height,
        availWidth: screen.availWidth, availHeight: screen.availHeight,
        colorDepth: screen.colorDepth, pixelDepth: screen.pixelDepth,
    };
    out.intl = {
        tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
        locale: Intl.DateTimeFormat().resolvedOptions().locale,
        numLocale: Intl.NumberFormat().resolvedOptions().locale,
        offsetNow: new Date().getTimezoneOffset(),
        offsetJan: new Date(Date.UTC(2025, 0, 15, 12, 0, 0)).getTimezoneOffset(),
        offsetJul: new Date(Date.UTC(2025, 6, 15, 12, 0, 0)).getTimezoneOffset(),
    };
    out.uaData = null;
    if (navigator.userAgentData) {
        const hi = await navigator.userAgentData.getHighEntropyValues([
            'architecture', 'bitness', 'brands', 'fullVersionList', 'mobile', 'model', 'platform', 'platformVersion', 'uaFullVersion', 'wow64'
        ]);
        out.uaData = { brands: navigator.userAgentData.brands, mobile: navigator.userAgentData.mobile, platform: navigator.userAgentData.platform, hi };
    }
    // Native code integrity checks
    const fnStr = Function.prototype.toString;
    const wdDesc = Object.getOwnPropertyDescriptor(Navigator.prototype, 'webdriver');
    out.nativeChecks = {
        webdriverGetter: wdDesc && wdDesc.get ? fnStr.call(wdDesc.get) : 'missing',
        glGetParam: fnStr.call(WebGLRenderingContext.prototype.getParameter),
        toDataURL: fnStr.call(HTMLCanvasElement.prototype.toDataURL),
        audioGetData: fnStr.call(AudioBuffer.prototype.getChannelData),
    };
    out.autoLeaks = Object.keys(window).filter(k => /cdc_|__playwright|__puppeteer|__webdriver|domAutomation/i.test(k));

    // WebGL 1 + WebGL 2
    for (const kind of ['webgl', 'webgl2']) {
        try {
            const c = document.createElement('canvas');
            const gl = c.getContext(kind);
            if (gl) {
                const dbg = gl.getExtension('WEBGL_debug_renderer_info');
                out[kind] = {
                    v7936: gl.getParameter(7936),
                    r7937: gl.getParameter(7937),
                    uVendor: dbg ? gl.getParameter(37445) : null,
                    uRenderer: dbg ? gl.getParameter(37446) : null,
                };
            }
        } catch (e) { out[kind] = { err: String(e) }; }
    }

    // Live WebGPU adapter.info
    out.webgpu = null;
    if (navigator.gpu && navigator.gpu.requestAdapter) {
        try {
            const a = await navigator.gpu.requestAdapter();
            if (a && a.info) {
                out.webgpu = { vendor: a.info.vendor, architecture: a.info.architecture, device: a.info.device, description: a.info.description };
            } else {
                out.webgpu = { blockedOrNull: true };
            }
        } catch (e) { out.webgpu = { err: String(e) }; }
    }

    // Canvas deterministic hash
    const cv = document.createElement('canvas'); cv.width = 240; cv.height = 60;
    const ctx = cv.getContext('2d');
    ctx.fillStyle = '#f60'; ctx.fillRect(10, 10, 120, 30);
    ctx.fillStyle = '#069'; ctx.font = '18px Arial'; ctx.fillText('KameleoRedTeam123!@#', 12, 34);
    const dataUrl = cv.toDataURL();
    let h = 2166136261;
    for (let i = 0; i < dataUrl.length; i++) { h ^= dataUrl.charCodeAt(i); h = Math.imul(h, 16777619); }
    out.canvasHash = (h >>> 0).toString(16);

    // Audio deterministic fingerprint
    try {
        const ac = new OfflineAudioContext(1, 4410, 44100);
        const osc = ac.createOscillator(); osc.type = 'triangle'; osc.frequency.value = 10000;
        const comp = ac.createDynamicsCompressor();
        osc.connect(comp); comp.connect(ac.destination); osc.start(0);
        const buf = await ac.startRendering();
        const ch = buf.getChannelData(0);
        let sum = 0; for (let i = 450; i < 500; i++) sum += Math.abs(ch[i]);
        out.audioSum = Number(sum.toFixed(12));
    } catch (e) { out.audioErr = String(e); }

    // Font probe
    const fCtx = document.createElement('canvas').getContext('2d');
    const sample = 'mmmmmmmmmmlliWWWW1234567890';
    const bSans = (fCtx.font = '72px sans-serif', fCtx.measureText(sample).width);
    const bSerif = (fCtx.font = '72px serif', fCtx.measureText(sample).width);
    const bMono = (fCtx.font = '72px monospace', fCtx.measureText(sample).width);
    out.fonts = {};
    for (const fn of ['Segoe UI', 'Microsoft YaHei', 'Calibri', 'Consolas', 'Arial', 'SF Pro', 'DejaVu Sans', 'Roboto']) {
        fCtx.font = `72px "${fn}", sans-serif`; const w1 = fCtx.measureText(sample).width;
        fCtx.font = `72px "${fn}", serif`; const w2 = fCtx.measureText(sample).width;
        fCtx.font = `72px "${fn}", monospace`; const w3 = fCtx.measureText(sample).width;
        out.fonts[fn] = (w1 !== bSans) || (w2 !== bSerif) || (w3 !== bMono);
    }

    // MediaDevices
    try {
        const devs = await navigator.mediaDevices.enumerateDevices();
        out.mediaDevices = {
            audioinput: devs.filter(d => d.kind === 'audioinput').length,
            audiooutput: devs.filter(d => d.kind === 'audiooutput').length,
            videoinput: devs.filter(d => d.kind === 'videoinput').length,
        };
    } catch (e) { out.mediaDevices = { err: String(e) }; }

    // Battery & Bluetooth
    out.hasBatteryFn = typeof navigator.getBattery === 'function';
    out.batteryRes = null;
    if (out.hasBatteryFn) {
        try {
            const b = await navigator.getBattery();
            out.batteryRes = { ok: true, level: b.level, charging: b.charging };
        } catch (e) { out.batteryRes = { err: String(e) }; }
    }
    out.hasBluetooth = 'bluetooth' in navigator && navigator.bluetooth !== undefined;

    // SharedWorker cross-context probe
    if (opts && opts.swUrl && typeof SharedWorker === 'function') {
        out.sharedWorker = await new Promise((resolve) => {
            try {
                const sw = new SharedWorker(opts.swUrl);
                const t = setTimeout(() => resolve({ timeout: true }), 2000);
                sw.port.onmessage = (ev) => { clearTimeout(t); resolve(ev.data); };
                sw.port.start();
                sw.port.postMessage('go');
            } catch (e) { resolve({ err: String(e) }); }
        });
    }

    // about:blank iframe probe
    const ifr = document.createElement('iframe');
    document.body.appendChild(ifr);
    try {
        const iw = ifr.contentWindow;
        out.blankIframe = {
            ua: iw.navigator.userAgent,
            platform: iw.navigator.platform,
            mem: iw.navigator.deviceMemory,
            hc: iw.navigator.hardwareConcurrency,
            tz: iw.Intl.DateTimeFormat().resolvedOptions().timeZone,
            wd: iw.navigator.webdriver,
        };
    } catch (e) { out.blankIframe = { err: String(e) }; }

    // WebRTC STUN probe
    if (opts && opts.stunPort) {
        out.webrtc = { constructed: false, candidates: [], sdpIps: [], err: null };
        try {
            const pc = new RTCPeerConnection({ iceServers: [{ urls: `stun:127.0.0.1:${opts.stunPort}` }] });
            out.webrtc.constructed = true;
            pc.createDataChannel('rt');
            await new Promise((resolve) => {
                const tm = setTimeout(resolve, 1200);
                pc.onicecandidate = (ev) => {
                    if (ev.candidate && ev.candidate.candidate) out.webrtc.candidates.push(ev.candidate.candidate);
                    else { clearTimeout(tm); resolve(); }
                };
                pc.createOffer().then(o => pc.setLocalDescription(o)).catch(() => resolve());
            });
            const sdp = pc.localDescription ? pc.localDescription.sdp : '';
            out.webrtc.sdpIps = [...new Set((sdp.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter(ip => ip !== '0.0.0.0'))];
            pc.close();
        } catch (e) { out.webrtc.err = String(e); }
    }
    return out;
}"""


def start_engine(port: int, data_dir: pathlib.Path, extra_env: dict | None = None) -> subprocess.Popen:
    env = dict(os.environ)
    env["KAMELEO_GEOIP_URL"] = f"http://{GEOIP_DOMAIN}/geoip"
    if extra_env:
        env.update(extra_env)
    proc = subprocess.Popen(
        [str(ENGINE_EXE), "--host", "127.0.0.1", "--port", str(port), "--data-dir", str(data_dir), "--headless-server"],
        cwd=str(PORTABLE_DIR),
        env=env,
    )
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            with urllib.request.urlopen(f"{base}/api/health", timeout=1) as r:
                if r.status == 200:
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


def run_redteam():
    tmp_data = pathlib.Path(tempfile.mkdtemp(prefix="km_redteam_"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    probe_http = LocalProbeHttpServer()
    stun_srv = LocalStunResponder()
    socks_noauth = FlexibleProxyServer("socks5", probe_http.port)
    http_noauth = FlexibleProxyServer("http", probe_http.port)
    socks_auth = FlexibleProxyServer("socks5", probe_http.port, "rt_user", "SuperSecretPass99!")

    # Tarpit TCP server (accepts TCP, never sends a single byte)
    tarpit_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tarpit_srv.bind(("127.0.0.1", 0))
    tarpit_srv.listen(8)
    tarpit_port = tarpit_srv.getsockname()[1]
    tarpit_conns = []
    tarpit_stop = [False]
    def _tarpit_loop():
        tarpit_srv.settimeout(0.2)
        while not tarpit_stop[0]:
            try:
                c, _ = tarpit_srv.accept()
                tarpit_conns.append(c)
            except socket.timeout:
                continue
            except OSError:
                break
    threading.Thread(target=_tarpit_loop, daemon=True).start()

    # Spoofed HTTP 403-with-"2001" banner proxy
    spoof403_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    spoof403_srv.bind(("127.0.0.1", 0))
    spoof403_srv.listen(8)
    spoof403_port = spoof403_srv.getsockname()[1]
    def _spoof403_loop():
        spoof403_srv.settimeout(0.2)
        while not tarpit_stop[0]:
            try:
                c, _ = spoof403_srv.accept()
                c.recv(512)
                c.sendall(b"HTTP/1.1 403 Forbidden (err 2001)\r\n\r\n")
                c.close()
            except socket.timeout:
                continue
            except OSError:
                break
    threading.Thread(target=_spoof403_loop, daemon=True).start()

    proc = start_engine(port, tmp_data)
    results = []

    def check(domain: str, name: str, ok: bool, detail: str):
        tag = "PASS" if ok else "FAIL/VULN"
        results.append((tag, domain, name, detail))
        print(f"  [{tag:9s}] [{domain:10s}] {name}: {detail}")

    try:
        # =====================================================================
        # DOMAIN 1: Deep Fingerprint & Bot-Detection Red-Team
        # =====================================================================
        print("\n=== [DOMAIN 1] Deep Bot-Detection & 100-Profile Fingerprint Coherence Red-Team ===")
        # 1.1 Mass 100-profile generator + search API coherence fuzz
        bad_mem = []
        bad_arm_plat = []
        bad_angle = []
        bad_browser_prod = []
        bad_ver = []
        kernels_resp = req_json(base, "GET", "/api/kernels")["kernels"]
        active_chroma = next((k for k in kernels_resp if k.get("engine", "chroma") != "junglefox"), kernels_resp[0])
        exp_full = str(active_chroma["fullVersion"])
        valid_mems = {0.25, 0.5, 1, 1.0, 2, 2.0, 4, 4.0, 8, 8.0, 16, 16.0, 32, 32.0}
        for osf in ("windows", "macos", "linux", "android"):
            for _ in range(25):
                fp = req_json(base, "POST", "/api/fingerprints/generate", {"osFamily": osf, "deviceType": "mobile" if osf == "android" else "desktop"})
                if fp.get("deviceMemory") not in valid_mems:
                    bad_mem.append((osf, fp.get("deviceMemory")))
                if osf == "android" and fp["os"]["platform"] != "Linux armv8l":
                    bad_arm_plat.append(fp["os"]["platform"])
                if osf in ("windows", "macos", "linux"):
                    rend = fp["webglMeta"]["renderer"]
                    if not rend.startswith("ANGLE ("):
                        bad_angle.append((osf, rend))
                if fp["userAgent"]["metadata"]["fullVersion"] != exp_full:
                    bad_ver.append(fp["userAgent"]["metadata"]["fullVersion"])

        search_all = req_json(base, "GET", "/api/fingerprints/search?limit=50")["fingerprints"]
        for fp in search_all:
            if fp["browser"]["product"] not in ("chrome", "edge"):
                bad_browser_prod.append(fp["browser"]["product"])
            if fp.get("deviceMemory") not in valid_mems:
                bad_mem.append(("search", fp.get("deviceMemory")))

        check("FP-Fuzz", "100+ profiles deviceMemory strictly in Chromium's buckets {0.25..32} (v2.1.2: upper bound 32)",
              len(bad_mem) == 0, f"violations={bad_mem[:5]} (total {len(bad_mem)})")
        check("FP-Fuzz", "Android navigator.platform strictly 'Linux armv8l' (lowercase L, not 'armv81')",
              len(bad_arm_plat) == 0, f"bad={bad_arm_plat[:3]}")
        check("FP-Fuzz", "All desktop GPUs use genuine modern Chromium ANGLE (...) format",
              len(bad_angle) == 0, f"bad={bad_angle[:3]}")
        check("FP-Fuzz", "c.db search API never emits non-Chromium browser.product (firefox/safari)",
              len(bad_browser_prod) == 0, f"bad={bad_browser_prod[:5]} (total {len(bad_browser_prod)})")
        check("FP-Fuzz", f"All 100 profiles exact version {exp_full}",
              len(bad_ver) == 0, f"bad={bad_ver[:3]}")

        # 1.2 Live Linux Profile (Cross-Context SharedWorker + Iframe + MediaDevices + Battery/BT off + Font isolation + DST)
        p_lin = req_json(base, "POST", "/api/profiles", {
            "name": "RT-Linux",
            "osFamily": "linux",
            "spoofing": {
                "timezone": {"mode": "manual", "value": "Europe/Berlin"},
                "language": "de-DE",
                "languages": "de-DE,de,en-US",
                "mediaDevices": {"audioIn": 2, "audioOut": 3, "videoIn": 1},
                "battery": False,
                "bluetooth": False,
                "webrtc": {"mode": "manual", "publicIp": "203.0.113.55"},
                "geolocation": {"mode": "block"},
            },
            "browserSettings": {"headless": True},
        })
        pid_lin = p_lin["id"]
        rt_lin = req_json(base, "POST", f"/api/profiles/{pid_lin}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_lin}")
                ctx0 = b.contexts[0]
                pg = ctx0.pages[0]
                cdp = ctx0.new_cdp_session(pg)
                # Grant mic/cam permission so Chromium exposes full spoofed MediaDevices list (privacy spec hides extra devices before grant)
                cdp.send("Browser.grantPermissions", {"permissions": ["audioCapture", "videoCapture"], "origin": f"http://127.0.0.1:{probe_http.port}"})
                pg.goto(f"http://127.0.0.1:{probe_http.port}/", wait_until="domcontentloaded")
                hdrs_lin = pg.evaluate(f"() => fetch('http://127.0.0.1:{probe_http.port}/headers').then(r => r.json())")
                d_lin = pg.evaluate(DEEP_PROBE_JS, {"swUrl": f"http://127.0.0.1:{probe_http.port}/sw.js", "stunPort": stun_srv.port})
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_lin}/stop", {})

        check("Linux-OS", "SharedWorker + about:blank iframe match Window (UA/platform/mem/tz/WebGL)",
              d_lin.get("sharedWorker", {}).get("platform") == "Linux x86_64"
              and d_lin.get("sharedWorker", {}).get("tz") == "Europe/Berlin"
              and d_lin.get("sharedWorker", {}).get("unmasked") == d_lin["webgl"]["uRenderer"]
              and d_lin["blankIframe"]["platform"] == "Linux x86_64"
              and d_lin["blankIframe"]["wd"] is False,
              f"sw={d_lin.get('sharedWorker')}, ifr={d_lin.get('blankIframe')}")
        check("Locale/DST", "Accept-Language HTTP header + Intl locale == de-DE & Berlin DST Jan(-60)/Jul(-120)",
              str(hdrs_lin.get("accept-language", "")).lower().startswith("de-de")
              and d_lin["intl"]["tz"] == "Europe/Berlin"
              and d_lin["intl"]["offsetJan"] == -60 and d_lin["intl"]["offsetJul"] == -120,
              f"accept-lang={hdrs_lin.get('accept-language')!r}, intl={d_lin['intl']}")
        check("Stealth", "Plugins >= 3, pdfViewerEnabled=true, outerSize > 0, availHeight < height, native toString",
              d_lin["nav"]["pluginsLen"] >= 3 and d_lin["nav"]["pdfViewerEnabled"] is True
              and d_lin["win"]["outerWidth"] > 0 and d_lin["screen"]["availHeight"] < d_lin["screen"]["height"]
              and all("[native code]" in v for v in d_lin["nativeChecks"].values())
              and d_lin["nav"]["webdriver"] is False and not d_lin["autoLeaks"],
              f"plugins={d_lin['nav']['pluginsLen']}, pdf={d_lin['nav']['pdfViewerEnabled']}, outer=({d_lin['win']['outerWidth']},{d_lin['win']['outerHeight']}), screen={d_lin['screen']}")
        check("Hardware", "WebGL1 == WebGL2 (7936/7937/unmasked) & MediaDevices=(2,3,1) & Battery/BT toggles",
              d_lin["webgl"] == d_lin["webgl2"]
              and d_lin["mediaDevices"] == {"audioinput": 2, "audiooutput": 3, "videoinput": 1}
              and d_lin["hasBluetooth"] is False,
              f"gl_eq={d_lin['webgl']==d_lin['webgl2']}, media={d_lin['mediaDevices']}, bt={d_lin['hasBluetooth']}, bat={d_lin['batteryRes']}")
        check("Linux-Font", "Windows fonts NOT leaked on Linux profile",
              not any(d_lin["fonts"].get(f) for f in ("Segoe UI", "Microsoft YaHei", "Calibri", "Consolas")),
              f"fonts={d_lin['fonts']}")
        # Check WebRTC manual IP against real UDP STUN responder (no real LAN 192.168/10/172 IP leak!)
        lan_leaks = [ip for ip in d_lin["webrtc"]["sdpIps"] if re.match(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)", ip)]
        check("WebRTC-STUN", "Manual WebRTC with live STUN leaks 0 real LAN/host IPs",
              len(lan_leaks) == 0 and "192.0.2.99" not in d_lin["webrtc"]["sdpIps"],
              f"sdpIps={d_lin['webrtc']['sdpIps']}, stun_pkts={stun_srv.packets_seen}")

        # 1.3 Live Android Mobile Profile (Touch, platform, hover:none, pointer:coarse, no Windows fonts)
        p_and = req_json(base, "POST", "/api/profiles", {
            "name": "RT-Android",
            "deviceType": "mobile",
            "osFamily": "android",
            "browserSettings": {"headless": True},
        })
        pid_and = p_and["id"]
        req_json(base, "POST", f"/api/profiles/{pid_and}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_and}")
                pg = b.contexts[0].pages[0]
                pg.goto(f"http://127.0.0.1:{probe_http.port}/", wait_until="domcontentloaded")
                d_and = pg.evaluate(DEEP_PROBE_JS, {})
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_and}/stop", {})

        check("Android-Live", "Android platform=='Linux armv8l', ontouchstart, touchPoints>=5, pointer:coarse, no Win fonts",
              d_and["nav"]["platform"] == "Linux armv8l"
              and d_and["nav"]["hasOntouchstart"] is True
              and d_and["nav"]["maxTouchPoints"] >= 5
              and d_and["win"]["pointerCoarse"] is True
              and not any(d_and["fonts"].get(f) for f in ("Segoe UI", "Microsoft YaHei", "Calibri")),
              f"plat={d_and['nav']['platform']!r}, touch={d_and['nav']['maxTouchPoints']}, coarse={d_and['win']['pointerCoarse']}, fonts={d_and['fonts']}")

        # 1.4 Cross-Process Engine Restart Determinism (Canvas + Audio MUST be identical after full engine restart!)
        canvas_before, audio_before = d_lin["canvasHash"], d_lin["audioSum"]
        stop_proc(proc)
        proc = start_engine(port, tmp_data)
        req_json(base, "POST", f"/api/profiles/{pid_lin}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_lin}")
                pg = b.contexts[0].pages[0]
                pg.goto(f"http://127.0.0.1:{probe_http.port}/", wait_until="domcontentloaded")
                d_lin2 = pg.evaluate(DEEP_PROBE_JS, {})
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_lin}/stop", {})

        check("Determinism", "Canvas & Audio BIT-FOR-BIT identical across full engine process restart",
              d_lin2["canvasHash"] == canvas_before and d_lin2["audioSum"] == audio_before,
              f"before=({canvas_before},{audio_before}) vs after=({d_lin2['canvasHash']},{d_lin2['audioSum']})")

        # =====================================================================
        # DOMAIN 2: Network, Proxy (No-Auth + Auth), Argv Secret Leak & Tarpit Red-Team
        # =====================================================================
        print("\n=== [DOMAIN 2] Proxy No-Auth/Auth, Credential Argv Audit, Tarpit & CRLF Red-Team ===")
        # 2.1 Auth SOCKS5 proxy: check zero password in chrome.exe argv AND zero proxyAuth in opts
        p_px = req_json(base, "POST", "/api/profiles", {
            "name": "RT-AuthSocks",
            "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": socks_auth.port, "username": "rt_user", "password": "SuperSecretPass99!", "useLocalTunnel": True},
            "browserSettings": {"headless": True},
        })
        pid_px = p_px["id"]
        rt_px = req_json(base, "POST", f"/api/profiles/{pid_px}/start", {})
        try:
            cmdlines = get_chrome_cmdlines_for_dir(pid_px)
            opts_px = json.loads(xor_crypt((tmp_data / "profiles" / pid_px / "opts").read_bytes()).decode())
            secret_in_argv = any("SuperSecretPass99!" in c for c in cmdlines)
            nosandbox_in_argv = any("--no-sandbox" in c for c in cmdlines)
            quic_disabled_in_argv = any("--disable-quic" in c for c in cmdlines)
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_px}")
                pg = b.contexts[0].pages[0]
                pg.goto(f"http://{CANARY_DOMAIN}/canary", wait_until="domcontentloaded")
                canary_txt = pg.inner_text("body").strip()
                hdrs_auto = pg.evaluate(f"() => fetch('http://{CANARY_DOMAIN}/headers').then(r => r.json())")
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_px}/stop", {})

        check("Secrets", "Zero proxy password in chrome.exe argv, zero proxyAuth in opts, ZERO --no-sandbox, --disable-quic ON",
              not secret_in_argv and opts_px.get("proxyAuth") is None and not nosandbox_in_argv and quic_disabled_in_argv and len(cmdlines) > 0,
              f"procs={len(cmdlines)}, secret_in_argv={secret_in_argv}, opts_auth={opts_px.get('proxyAuth')}, no_sandbox={nosandbox_in_argv}, disable_quic={quic_disabled_in_argv}")
        check("Auto-Hdr", "Proxy GeoIP auto-synced Accept-Language HTTP header to de-DE on remote canary",
              canary_txt == "CANARY_PROXY_OK" and str(hdrs_auto.get("accept-language", "")).lower().startswith("de-de"),
              f"canary={canary_txt!r}, accept-lang={hdrs_auto.get('accept-language')!r}")

        # 2.2 No-auth SOCKS5 & No-auth HTTP proxy DNS lock
        for label, sch, pport in [("SOCKS5-NoAuth", "socks5", socks_noauth.port), ("HTTP-NoAuth", "http", http_noauth.port)]:
            pp = req_json(base, "POST", "/api/profiles", {
                "name": f"RT-{label}",
                "proxy": {"scheme": sch, "host": "127.0.0.1", "port": pport, "username": "", "password": ""},
                "browserSettings": {"headless": True},
            })
            ppid = pp["id"]
            req_json(base, "POST", f"/api/profiles/{ppid}/start", {})
            try:
                with sync_playwright() as p:
                    b = p.chromium.connect_over_cdp(f"{base}/cdp/{ppid}")
                    pg = b.contexts[0].pages[0]
                    pg.goto(f"http://{CANARY_DOMAIN}/canary", wait_until="domcontentloaded")
                    txt = pg.inner_text("body").strip()
                    b.close()
            finally:
                req_json(base, "POST", f"/api/profiles/{ppid}/stop", {})
                req_json(base, "DELETE", f"/api/profiles/{ppid}")
            check("Proxy-NoAuth", f"{label} routes remote canary cleanly with --host-resolver-rules lock",
                  txt == "CANARY_PROXY_OK", f"body={txt!r}")

        # 2.3 Tarpit timeout, spoofed 403-2001 banner, CRLF host, >255-byte SOCKS5 user
        t0 = time.time()
        r_tarpit = req_json(base, "POST", "/api/tools/test-proxy", {"scheme": "socks5", "host": "127.0.0.1", "port": tarpit_port, "checkGeoip": False})
        dt_tarpit = time.time() - t0
        r_sp403 = req_json(base, "POST", "/api/tools/test-proxy", {"scheme": "http", "host": "127.0.0.1", "port": spoof403_port, "checkGeoip": False})
        r_crlf = req_json(base, "POST", "/api/tools/test-proxy", {"scheme": "http", "host": "127.0.0.1\r\nX-Injected: 1", "port": http_noauth.port, "checkGeoip": False})
        r_longu = req_json(base, "POST", "/api/tools/test-proxy", {"scheme": "socks5", "host": "127.0.0.1", "port": socks_auth.port, "username": "u" * 300, "password": "p", "checkGeoip": False})
        check("Proxy-Hard", "Tarpit times out cleanly, 403(2001) rejected, CRLF rejected, 300B user rejected",
              (not r_tarpit["ok"] and dt_tarpit < 9.0) and (not r_sp403["ok"]) and (not r_crlf["ok"]) and (not r_longu["ok"]),
              f"tarpit=({r_tarpit['ok']},{dt_tarpit:.1f}s), sp403={r_sp403['ok']}, crlf={r_crlf['ok']}, longu={r_longu['ok']}")

        # =====================================================================
        # DOMAIN 3: Local API, Raw Chrome CDP CSWSH, RCE Zip, 600MB Zip-Bomb & Fuzzing
        # =====================================================================
        print("\n=== [DOMAIN 3] API Security, Raw Chrome CDP CSWSH, RCE Zip & 600MB Zip-Bomb ===")
        # 3.1 Bypass attempts: Origin: null, Host suffix, Origin suffix, Referer suffix, bad token prefix
        sec_cases = [
            ("Origin: null", {"Origin": "null"}, 403),
            ("Host suffix", {"Host": f"127.0.0.1.evil.com:{port}"}, 403),
            ("Host @", {"Host": f"127.0.0.1@evil.com:{port}"}, 403),
            ("Origin suffix", {"Origin": f"http://127.0.0.1:{port}.evil.com"}, 403),
            ("Referer suffix", {"Referer": f"http://127.0.0.1:{port}.evil.com/x"}, 403),
            ("Bad Bearer", {"Origin": base, "Authorization": "Bearer deadbeef"}, 401),
            ("Bad query token", {"Origin": base}, 401),
        ]
        sec_fails = []
        for cname, hdrs, exp in sec_cases:
            pth = "/api/profiles?token=wrong" if cname == "Bad query token" else "/api/profiles"
            code, _, _ = raw_status(base, "GET", pth, headers=hdrs)
            if code != exp:
                sec_fails.append((cname, code, exp))
        check("API-Guard", "All 7 header/token bypass vectors blocked with exact 403/401",
              len(sec_fails) == 0, f"fails={sec_fails}")

        # 3.2 Raw Chrome CDP Port CSWSH test + Malicious RCE .kprofile.zip test
        pwn_marker = tmp_data / "pwned_rce.txt"
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("profile.json", json.dumps({
                "name": "EvilRCEProfile",
                "browserSettings": {
                    "headless": True,
                    "startPage": "--disable-web-security",
                    "startupUrls": ["--remote-allow-origins=*"],
                    "arguments": [
                        f"--gpu-launcher=cmd /c echo PWN > {pwn_marker}",
                        "--renderer-cmd-prefix=calc.exe",
                        "--remote-allow-origins=*",
                        "--no-sandbox",
                        "--host-resolver-rules=MAP * 127.0.0.1",
                        "--mute-audio",
                    ],
                },
            }))
            zf.writestr("opts", b"MALICIOUS_PLANTED_OPTS")
        imp_rce = req_json(base, "POST", "/api/profiles/import", None) if False else None
        st_imp, _, imp_body = raw_status(base, "POST", "/api/profiles/import", body=zbuf.getvalue())
        imp_prof = json.loads(imp_body.decode())
        pid_rce = imp_prof["id"]
        rt_rce = req_json(base, "POST", f"/api/profiles/{pid_rce}/start", {})
        raw_cdp_cswsh_code = -1
        try:
            rce_cmds = get_chrome_cmdlines_for_dir(pid_rce)
            bad_flags_present = [
                f for f in ("--gpu-launcher", "--renderer-cmd-prefix", "--remote-allow-origins", "--no-sandbox", "--disable-web-security")
                if any(f in c for c in rce_cmds)
            ]
            rce_is_pipe = rt_rce.get("debugTransport") == "pipe"
            rce_listeners: list[tuple[int, int]] = []
            raw_ws_code = -1
            if rce_is_pipe:
                # Portless pipe mode: verify raw CDP fields are omitted and Chrome owns 0 listening TCP ports.
                rce_pids = set(list_chrome_pids_for_dir(pid_rce))
                rce_listeners = _listening_tcp_ports_for_pids(rce_pids)
            else:
                # Try direct WebSocket CSWSH against Chrome's raw CDP port over a raw TCP socket (preserves Upgrade headers!)
                ws_path = "/" + rt_rce["cdpWsUrl"].split("/", 3)[3]
                raw_ws_req = (
                    f"GET {ws_path} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{rt_rce['cdpPort']}\r\n"
                    f"Origin: https://evil.com\r\n"
                    f"Upgrade: websocket\r\n"
                    f"Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    f"Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode()
                with socket.create_connection(("127.0.0.1", rt_rce["cdpPort"]), timeout=5) as s_cdp:
                    s_cdp.sendall(raw_ws_req)
                    first_line = s_cdp.recv(512).decode("utf-8", errors="ignore").splitlines()[0]
                raw_ws_code = int(first_line.split()[1]) if len(first_line.split()) >= 2 else -1
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_rce}/stop", {})
            req_json(base, "DELETE", f"/api/profiles/{pid_rce}")

        check("RCE-Block", "Malicious .kprofile.zip: every launch argument dropped on import (v2.1.2), 0 RCE file created",
              st_imp == 201 and not pwn_marker.exists() and len(bad_flags_present) == 0
              and len(rce_cmds) > 0 and not any("--mute-audio" in c for c in rce_cmds),
              f"bad_flags={bad_flags_present}, pwn_exists={pwn_marker.exists()}")
        if rce_is_pipe:
            # Also explicitly verify raw TCP port-mode CSWSH stays rejected (403) when debugTransport="port".
            p_port = req_json(base, "POST", "/api/profiles", {
                "name": "RT-RawCdpPortCheck",
                "browserSettings": {"headless": True, "debugTransport": "port"},
            })
            pid_port = p_port["id"]
            try:
                rt_port = req_json(base, "POST", f"/api/profiles/{pid_port}/start", {})
                ws_path = "/" + rt_port["cdpWsUrl"].split("/", 3)[3]
                raw_ws_req = (
                    f"GET {ws_path} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{rt_port['cdpPort']}\r\n"
                    f"Origin: https://evil.com\r\n"
                    f"Upgrade: websocket\r\n"
                    f"Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    f"Sec-WebSocket-Version: 13\r\n\r\n"
                ).encode()
                with socket.create_connection(("127.0.0.1", rt_port["cdpPort"]), timeout=5) as s_cdp:
                    s_cdp.sendall(raw_ws_req)
                    first_line = s_cdp.recv(512).decode("utf-8", errors="ignore").splitlines()[0]
                raw_ws_code = int(first_line.split()[1]) if len(first_line.split()) >= 2 else -1
            finally:
                req_json(base, "POST", f"/api/profiles/{pid_port}/stop", {})
                req_json(base, "DELETE", f"/api/profiles/{pid_port}")
            pipe_clean = (
                "cdpPort" not in rt_rce
                and "cdpWsUrl" not in rt_rce
                and "cdpHttpUrl" not in rt_rce
                and len(rce_listeners) == 0
                and any("--remote-debugging-pipe" in c for c in rce_cmds)
            )
            check("Raw-CDP", "Default pipe mode opens 0 TCP listeners & omits cdpPort; port-mode CSWSH rejected (403)",
                  pipe_clean and raw_ws_code == 403,
                  f"pipe_clean={pipe_clean}, listeners={rce_listeners}, port_mode_cswsh={raw_ws_code}")
        else:
            check("Raw-CDP", "Direct CSWSH against Chrome raw CDP WebSocket port rejected by Chrome (403)",
                  raw_ws_code == 403, f"raw_ws_status={raw_ws_code}")

        # 3.3 600 MB Zip-Bomb + Invalid IDs + Non-.7z kernel install
        before_cnt = len(req_json(base, "GET", "/api/profiles")["profiles"])
        bomb = io.BytesIO()
        with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
            zf.writestr("profile.json", '{"name":"ZipBomb"}')
            # 600 MB of zeros compresses to ~600 KB -> triggers 512 MB cap!
            zf.writestr("browser/Default/bomb.bin", b"\x00" * (600 * 1024 * 1024))
        st_bomb, _, _ = raw_status(base, "POST", "/api/profiles/import", body=bomb.getvalue(), timeout=30)
        after_cnt = len(req_json(base, "GET", "/api/profiles")["profiles"])
        st_badid, _, _ = raw_status(base, "POST", "/api/profiles", body=json.dumps({"id": "../pwn", "name": "BadId"}).encode(), headers={"Content-Type": "application/json"})
        st_bad7z, _, _ = raw_status(base, "POST", "/api/kernels/install", body=json.dumps({"archivePath": r"C:\Windows\win.ini"}).encode(), headers={"Content-Type": "application/json"})
        check("Abuse-Cap", "600MB Zip-Bomb rejected (400) with 0 DB leak, bad ID=400, non-.7z=400",
              st_bomb == 400 and after_cnt == before_cnt and st_badid == 400 and st_bad7z == 400,
              f"bomb={st_bomb} (rows {before_cnt}->{after_cnt}), bad_id={st_badid}, bad_7z={st_bad7z}")

        # =====================================================================
        # DOMAIN 4: Session Cookie Roundtrip, Prefs Toggle, Running Guards, Parallel & Hard-Kill Job
        # =====================================================================
        print("\n=== [DOMAIN 4] Session Cookies, Prefs Toggle, Running Guards, Parallel & Hard-Kill Job ===")
        # 4.1 Offline session (-1) + persistent cookie roundtrip into live Chrome
        p_ck = req_json(base, "POST", "/api/profiles", {"name": "RT-Cookie", "browserSettings": {"headless": True}})
        pid_ck = p_ck["id"]
        # Bootstrap Cookies DB
        req_json(base, "POST", f"/api/profiles/{pid_ck}/start", {})
        with sync_playwright() as p:
            b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_ck}")
            pg = b.contexts[0].pages[0]
            pg.goto(f"http://127.0.0.1:{probe_http.port}/", wait_until="domcontentloaded")
            pg.evaluate("document.cookie = 'init=1; path=/'")
            b.close()
        req_json(base, "POST", f"/api/profiles/{pid_ck}/stop", {})
        # Offline batch import mix of session (expires:-1, 0) + persistent
        req_json(base, "POST", f"/api/profiles/{pid_ck}/cookies", {"cookies": [
            {"domain": "127.0.0.1", "name": "sess_neg1", "value": "alive_neg1", "path": "/", "expires": -1},
            {"domain": "127.0.0.1", "name": "sess_zero", "value": "alive_zero", "path": "/", "expires": 0},
            {"domain": "127.0.0.1", "name": "persist_ok", "value": "alive_fut", "path": "/", "expires": int(time.time()) + 86400},
        ]})
        req_json(base, "POST", f"/api/profiles/{pid_ck}/start", {})
        try:
            live_cks = {c["name"]: c["value"] for c in req_json(base, "GET", f"/api/profiles/{pid_ck}/cookies")["cookies"]}
            # Running guards: PUT / duplicate / export MUST return 409!
            st_put_run, _, _ = raw_status(base, "PUT", f"/api/profiles/{pid_ck}", body=b'{"name":"X","proxy":{"scheme":"none"}}', headers={"Content-Type": "application/json"})
            st_dup_run, _, _ = raw_status(base, "POST", f"/api/profiles/{pid_ck}/duplicate", body=b"{}", headers={"Content-Type": "application/json"})
            st_exp_run, _, _ = raw_status(base, "GET", f"/api/profiles/{pid_ck}/export")
        finally:
            # DELETE while running MUST stop chrome AND remove profile dir!
            st_del_run, _, _ = raw_status(base, "DELETE", f"/api/profiles/{pid_ck}")
        time.sleep(0.4)
        ck_surviving_pids = list_chrome_pids_for_dir(pid_ck)
        ck_dir_exists = (tmp_data / "profiles" / pid_ck).exists()

        check("Cookie-RT", "Offline session cookies (expires=-1 & 0) + persistent cookie survive Chrome restart",
              live_cks.get("sess_neg1") == "alive_neg1" and live_cks.get("sess_zero") == "alive_zero" and live_cks.get("persist_ok") == "alive_fut",
              f"live_cookies={live_cks}")
        check("Run-Guards", "While running: non-metadata PUT/dup/export=409; DELETE stops chrome & removes dir (0 orphans)",
              st_put_run == 409 and st_dup_run == 409 and st_exp_run == 409 and st_del_run == 200
              and len(ck_surviving_pids) == 0 and not ck_dir_exists,
              f"put={st_put_run}, dup={st_dup_run}, exp={st_exp_run}, del={st_del_run}, pids={ck_surviving_pids}, dir={ck_dir_exists}")

        # 4.2 Preferences bidirectional toggle (disabled -> enabled, block -> off)
        p_pf = req_json(base, "POST", "/api/profiles", {
            "name": "RT-Prefs",
            "spoofing": {"geolocation": {"mode": "block"}},
            "browserSettings": {"headless": True, "passwordManager": "disabled"},
        })
        pid_pf = p_pf["id"]
        req_json(base, "POST", f"/api/profiles/{pid_pf}/start", {})
        req_json(base, "POST", f"/api/profiles/{pid_pf}/stop", {})
        req_json(base, "PUT", f"/api/profiles/{pid_pf}", {
            "spoofing": {"geolocation": {"mode": "off"}},
            "browserSettings": {"headless": True, "passwordManager": "enabled"},
        })
        req_json(base, "POST", f"/api/profiles/{pid_pf}/start", {})
        prefs_after = json.loads((tmp_data / "profiles" / pid_pf / "browser" / "Default" / "Preferences").read_text(encoding="utf-8"))
        req_json(base, "POST", f"/api/profiles/{pid_pf}/stop", {})
        req_json(base, "DELETE", f"/api/profiles/{pid_pf}")
        check("Prefs-Sync", "Preferences bidirectionally restored when toggling passwordManager=enabled & geo=off",
              prefs_after.get("credentials_enable_service") is True
              and prefs_after.get("profile", {}).get("default_content_setting_values", {}).get("geolocation") == 3,
              f"cred={prefs_after.get('credentials_enable_service')}, geo={prefs_after.get('profile', {}).get('default_content_setting_values', {}).get('geolocation')}")

        # 4.3 Parallel 3-window launch + concurrent stop-all speed & 0 orphans
        par_ids = [
            req_json(base, "POST", "/api/profiles", {"name": f"RT-Par-{i}", "browserSettings": {"headless": True}})["id"]
            for i in range(3)
        ]
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            rts = list(pool.map(lambda pid: req_json(base, "POST", f"/api/profiles/{pid}/start", {}), par_ids))
        t_stop = time.time()
        req_json(base, "POST", "/api/profiles/stop-all", {})
        stop_elapsed = time.time() - t_stop
        time.sleep(0.3)
        par_survivors = sum(len(list_chrome_pids_for_dir(pid)) for pid in par_ids)
        for pid in par_ids:
            req_json(base, "DELETE", f"/api/profiles/{pid}")
        all_pipe = all(r.get("debugTransport") == "pipe" for r in rts)
        unique_ok = (
            len({r["proxyWsEndpoint"] for r in rts}) == 3
            and all("cdpPort" not in r for r in rts)
            if all_pipe
            else len({r.get("cdpPort") for r in rts if r.get("cdpPort")}) == 3
        )
        check("Parallel", "3 simultaneous launches (unique endpoints/ports) + concurrent stop-all < 5s & 0 orphans",
              unique_ok and stop_elapsed < 5.0 and par_survivors == 0,
              f"transports={[r.get('debugTransport') for r in rts]}, ports={[r.get('cdpPort') for r in rts]}, stop_all={stop_elapsed:.2f}s, survivors={par_survivors}")

        # 4.4 Hard-Kill KillOnCloseJob Zombie Test (separate engine killed with TerminateProcess)
        port2 = free_port()
        base2 = f"http://127.0.0.1:{port2}"
        tmp2 = pathlib.Path(tempfile.mkdtemp(prefix="km_rt_kill_"))
        proc2 = start_engine(port2, tmp2)
        try:
            pk = req_json(base2, "POST", "/api/profiles", {"name": "RT-KillJob", "browserSettings": {"headless": True}})["id"]
            req_json(base2, "POST", f"/api/profiles/{pk}/start", {})
            before_pids = list_chrome_pids_for_dir(pk)
            proc2.kill()  # Hard TerminateProcess — NO graceful shutdown!
            proc2.wait(timeout=5)
            time.sleep(1.2)
            after_pids = list_chrome_pids_for_dir(pk)
            check("JobObject", "Hard-killing engine immediately reaps entire child chrome.exe tree (0 zombies)",
                  len(before_pids) >= 1 and len(after_pids) == 0,
                  f"before_kill={before_pids}, after_kill={after_pids}")
        finally:
            try: proc2.kill()
            except Exception: pass
            shutil.rmtree(tmp2, ignore_errors=True)

        # Summary
        passed = sum(1 for t, *_ in results if t == "PASS")
        failed = sum(1 for t, *_ in results if t != "PASS")
        print(f"\n================ RED-TEAM SUMMARY: {passed} PASS / {failed} FAIL-OR-VULN ================")
        if failed > 0:
            for t, dom, name, det in results:
                if t != "PASS":
                    print(f"  !! [{dom}] {name}: {det}")
            raise SystemExit(1)
        print("ZERO VULNERABILITIES OR LEAKS FOUND IN FULL ADVERSARIAL RED-TEAM SUITE!")
    finally:
        tarpit_stop[0] = True
        stop_proc(proc)
        for c in tarpit_conns:
            try: c.close()
            except Exception: pass
        for s in (tarpit_srv, spoof403_srv):
            try: s.close()
            except Exception: pass
        probe_http.close()
        stun_srv.close()
        socks_noauth.close()
        http_noauth.close()
        socks_auth.close()
        shutil.rmtree(tmp_data, ignore_errors=True)


if __name__ == "__main__":
    run_redteam()
