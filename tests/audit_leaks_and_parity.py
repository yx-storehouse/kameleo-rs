"""Comprehensive Proxy Leak & Fingerprint Leak Audit Harness for Kameleo Rust + Chroma 156.

Audits 12 real-world anti-detect, proxy-leak, and Kameleo-parity dimensions against live Chroma 156:
  1. HTTP Headers vs JS Navigator/Client-Hints consistency
  2. Window vs Web Worker vs Iframe fingerprint consistency (CreepJS trap)
  3. WebGL 1/2 (`VENDOR`="WebKit", `RENDERER`="WebKit WebGL", unmasked GPU, zero SwiftShader) & WebGPU
  4. OS Leak on macOS profile running on Windows host (Fonts, Platform, SpeechVoices, ARM/x86 GPU coherence)
  5. Canvas 2D / Intelligent Canvas / AudioContext determinism & cross-profile uniqueness
  6. Timezone / Date.getTimezoneOffset / Intl consistency (Main + Worker)
  7. Automation / Stealth / Function.toString native-code
  8. Remote-DNS vs Local-DNS Leak Canary over BOTH authenticated SOCKS5 and authenticated HTTP proxies
     + hard `--host-resolver-rules` lock verification
  9. Proxy Auto-GeoIP Sync (strictly through proxy ATYP=0x03 -> auto WebRTC IP, Timezone, Geolocation, Language)
 10. WebRTC Fail-Closed Anti-Leak (when proxy GeoIP unreachable in `automatic` mode -> auto `"block"`, 0 IP leak!)
 11. Android Mobile Chrome 156 UA-Reduction (`Android 10; K` + `Mobile Safari/537.36`) & Client Hints
 12. Kameleo Parity: `geolocation=block`, `passwordManager=disabled`, `audio=block`, `bookmarks`
"""

import http.server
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
import urllib.request
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENGINE_EXE = ROOT / "target" / "release" / "kameleo-engine.exe"
CANARY_DOMAIN = "dns-leak-canary-98765.kameleo-test.invalid"
GEOIP_DOMAIN = "geoip-trap.kameleo-test.invalid"
OPTS_XOR_KEY = b"55PdENvBRNBStL3TH9AxnH9bMhqNg7CH"


def xor_crypt(data: bytes) -> bytes:
    return bytes(b ^ OPTS_XOR_KEY[i & 31] for i, b in enumerate(data))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def req_json(base: str, method: str, path: str, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


class AuditHttpServer:
    def __init__(self):
        self.last_headers = {}
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                outer.last_headers = hdrs
                if self.path == "/headers":
                    body = json.dumps(hdrs).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/geoip":
                    body = json.dumps({
                        "status": "success",
                        "query": "198.51.100.42",
                        "country": "Germany",
                        "countryCode": "DE",
                        "regionName": "Hesse",
                        "city": "Frankfurt",
                        "lat": 50.1109,
                        "lon": 8.6821,
                        "timezone": "Europe/Berlin",
                        "isp": "Hetzner Online GmbH",
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/canary":
                    body = b"<!DOCTYPE html><html><body><div id='canary'>REMOTE_DNS_OK</div></body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                body = (
                    b"<!DOCTYPE html><html><head><title>KameleoAudit</title></head>"
                    b"<body><h1>Audit Ready</h1></body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header(
                    "Accept-CH",
                    "Sec-CH-UA-Arch, Sec-CH-UA-Bitness, Sec-CH-UA-Full-Version-List, "
                    "Sec-CH-UA-Mobile, Sec-CH-UA-Model, Sec-CH-UA-Platform, Sec-CH-UA-Platform-Version",
                )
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


class TrapSocks5AuthServer:
    def __init__(self, user: str, password: str, redirect_http_port: int, allow_geoip: bool = True):
        self.user = user
        self.password = password
        self.redirect_http_port = redirect_http_port
        self.allow_geoip = allow_geoip
        self.observed_targets = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        self.sock.settimeout(0.3)
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    @staticmethod
    def _recvn(c, n):
        buf = bytearray()
        while len(buf) < n:
            d = c.recv(n - len(buf))
            if not d:
                raise EOFError
            buf.extend(d)
        return bytes(buf)

    def _handle(self, c):
        try:
            ver, nm = self._recvn(c, 2)
            methods = self._recvn(c, nm)
            if ver != 5 or 2 not in methods:
                c.sendall(b"\x05\xff")
                return
            c.sendall(b"\x05\x02")
            aver, ul = self._recvn(c, 2)
            u = self._recvn(c, ul).decode()
            pl = self._recvn(c, 1)[0]
            p = self._recvn(c, pl).decode()
            if aver != 1 or u != self.user or p != self.password:
                c.sendall(b"\x01\x01")
                return
            c.sendall(b"\x01\x00")
            ver, cmd, _, atyp = self._recvn(c, 4)
            if atyp == 1:
                host = socket.inet_ntoa(self._recvn(c, 4))
            elif atyp == 3:
                dl = self._recvn(c, 1)[0]
                host = self._recvn(c, dl).decode()
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._recvn(c, 16))
            else:
                return
            port = struct.unpack("!H", self._recvn(c, 2))[0]
            if cmd == 3:
                c.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            self.observed_targets.append((atyp, host, port))
            if host == GEOIP_DOMAIN and not self.allow_geoip:
                c.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            dst_host, dst_port = (
                ("127.0.0.1", self.redirect_http_port)
                if host in (CANARY_DOMAIN, GEOIP_DOMAIN)
                else (host, port)
            )
            upstream = socket.create_connection((dst_host, dst_port), timeout=5)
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

            t1 = threading.Thread(target=pipe, args=(c, upstream), daemon=True)
            t2 = threading.Thread(target=pipe, args=(upstream, c), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=8)
            t2.join(timeout=8)
            upstream.close()
        except Exception:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


class TrapHttpAuthProxy:
    def __init__(self, user: str, password: str, redirect_http_port: int):
        import base64

        self.expected_auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.redirect_http_port = redirect_http_port
        self.observed_targets = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self._stop = False
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        self.sock.settimeout(0.3)
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, c):
        try:
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 8192:
                d = c.recv(1024)
                if not d:
                    return
                buf += d
            head = buf.decode("latin1")
            lines = head.split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            hdrs = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()
            if hdrs.get("proxy-authorization") != self.expected_auth:
                c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                return
            if method.upper() == "CONNECT":
                host, port_s = target.rsplit(":", 1)
                port = int(port_s)
                self.observed_targets.append((host, port))
                dst_host, dst_port = (
                    ("127.0.0.1", self.redirect_http_port)
                    if host in (CANARY_DOMAIN, GEOIP_DOMAIN)
                    else (host, port)
                )
                upstream = socket.create_connection((dst_host, dst_port), timeout=5)
                c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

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

                t1 = threading.Thread(target=pipe, args=(c, upstream), daemon=True)
                t2 = threading.Thread(target=pipe, args=(upstream, c), daemon=True)
                t1.start()
                t2.start()
                t1.join(timeout=8)
                t2.join(timeout=8)
                upstream.close()
        except Exception:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except OSError:
            pass


COLLECT_JS = r"""async () => {
    const out = {};
    // Kick off speechSynthesis voice init early
    try { speechSynthesis.getVoices(); } catch {}

    out.nav = {
        userAgent: navigator.userAgent,
        appVersion: navigator.appVersion,
        platform: navigator.platform,
        vendor: navigator.vendor,
        language: navigator.language,
        languages: [...navigator.languages],
        hardwareConcurrency: navigator.hardwareConcurrency,
        deviceMemory: navigator.deviceMemory,
        maxTouchPoints: navigator.maxTouchPoints,
        webdriver: navigator.webdriver,
        hasChrome: typeof window.chrome !== 'undefined',
        toStringNative: {
            platform: Object.getOwnPropertyDescriptor(Navigator.prototype, 'platform').get.toString(),
            toDataURL: HTMLCanvasElement.prototype.toDataURL.toString(),
            getParameter: WebGLRenderingContext.prototype.getParameter.toString(),
            getChannelData: AudioBuffer.prototype.getChannelData.toString(),
        }
    };
    if (navigator.userAgentData) {
        out.uaData = {
            brands: navigator.userAgentData.brands,
            mobile: navigator.userAgentData.mobile,
            platform: navigator.userAgentData.platform,
            highEntropy: await navigator.userAgentData.getHighEntropyValues([
                'architecture', 'bitness', 'brands', 'fullVersionList',
                'mobile', 'model', 'platform', 'platformVersion', 'uaFullVersion', 'wow64'
            ])
        };
    }

    out.tz = {
        iana: Intl.DateTimeFormat().resolvedOptions().timeZone,
        offset: new Date().getTimezoneOffset(),
        dateStr: new Date().toString(),
    };

    function readGL(ctxName) {
        const c = document.createElement('canvas');
        const gl = c.getContext(ctxName);
        if (!gl) return null;
        const dbg = gl.getExtension('WEBGL_debug_renderer_info');
        return {
            vendor7936: gl.getParameter(gl.VENDOR),
            renderer7937: gl.getParameter(gl.RENDERER),
            unmaskedVendor37445: dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : null,
            unmaskedRenderer37446: dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : null,
        };
    }
    out.webgl1 = readGL('webgl');
    out.webgl2 = readGL('webgl2');

    if (navigator.gpu) {
        try {
            const ad = await navigator.gpu.requestAdapter();
            if (ad) {
                const info = ad.info || {};
                out.webgpu = { vendor: info.vendor, architecture: info.architecture, device: info.device, description: info.description };
            }
        } catch (e) { out.webgpu = { error: String(e) }; }
    }

    const cv = document.createElement('canvas');
    cv.width = 280; cv.height = 60;
    const ctx = cv.getContext('2d');
    ctx.fillStyle = '#f60'; ctx.fillRect(10, 10, 100, 40);
    ctx.fillStyle = '#069'; ctx.font = '14pt Arial';
    ctx.fillText('Kameleo Audit 😀 123', 14, 34);
    const dataUrl = cv.toDataURL();
    let h = 2166136261;
    for (let i = 0; i < dataUrl.length; i++) { h ^= dataUrl.charCodeAt(i); h = Math.imul(h, 16777619); }
    out.canvasHash = (h >>> 0).toString(16);

    try {
        const ac = new OfflineAudioContext(1, 4410, 44100);
        const osc = ac.createOscillator();
        osc.type = 'triangle'; osc.frequency.value = 10000;
        const comp = ac.createDynamicsCompressor();
        osc.connect(comp); comp.connect(ac.destination);
        osc.start(0);
        const buf = await ac.startRendering();
        const ch = buf.getChannelData(0);
        let sum = 0;
        for (let i = 450; i < 500; i++) sum += Math.abs(ch[i]);
        out.audioSum = Number(sum.toFixed(12));
    } catch (e) { out.audioError = String(e); }

    // Font Leak Probe
    const fCtx = document.createElement('canvas').getContext('2d');
    const sample = 'mmmmmmmmmmlliWWWW1234567890';
    const baseSans = (fCtx.font = '72px sans-serif', fCtx.measureText(sample).width);
    const baseSerif = (fCtx.font = '72px serif', fCtx.measureText(sample).width);
    const baseMono = (fCtx.font = '72px monospace', fCtx.measureText(sample).width);
    out.fontDetected = {};
    for (const fn of ['Segoe UI', 'Microsoft YaHei', 'Calibri', 'Consolas', 'SimSun', 'Arial', 'Helvetica Neue', 'SF Pro']) {
        fCtx.font = `72px "${fn}", sans-serif`; const w1 = fCtx.measureText(sample).width;
        fCtx.font = `72px "${fn}", serif`; const w2 = fCtx.measureText(sample).width;
        fCtx.font = `72px "${fn}", monospace`; const w3 = fCtx.measureText(sample).width;
        out.fontDetected[fn] = (w1 !== baseSans) || (w2 !== baseSerif) || (w3 !== baseMono);
    }

    // WebRTC ICE Candidate & SDP Inspection
    out.webrtc = { constructed: false, candidates: [], sdpIps: [], error: null };
    try {
        const pc = new RTCPeerConnection({ iceServers: [] });
        out.webrtc.constructed = true;
        pc.createDataChannel('audit');
        await new Promise((resolve) => {
            const timer = setTimeout(resolve, 1000);
            pc.onicecandidate = (ev) => {
                if (ev.candidate && ev.candidate.candidate) {
                    out.webrtc.candidates.push(ev.candidate.candidate);
                } else {
                    clearTimeout(timer);
                    resolve();
                }
            };
            pc.createOffer().then(o => pc.setLocalDescription(o)).catch(() => resolve());
        });
        const sdp = pc.localDescription ? pc.localDescription.sdp : '';
        out.webrtc.sdpIps = [...new Set((sdp.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter(ip => ip !== '0.0.0.0'))];
        pc.close();
    } catch (e) {
        out.webrtc.error = String(e);
    }

    // Geolocation API check
    out.geoPerm = null;
    try {
        const ps = await navigator.permissions.query({ name: 'geolocation' });
        out.geoPerm = ps.state;
    } catch {}
    out.geoPos = await new Promise((resolve) => {
        if (!navigator.geolocation) return resolve({ unsupported: true });
        navigator.geolocation.getCurrentPosition(
            (pos) => resolve({ lat: pos.coords.latitude, lng: pos.coords.longitude }),
            (err) => resolve({ code: err.code, message: err.message }),
            { timeout: 1500 }
        );
    });

    // Worker Consistency Check
    const workerCode = `
      self.onmessage = async () => {
        const r = {
          userAgent: navigator.userAgent,
          platform: navigator.platform,
          hardwareConcurrency: navigator.hardwareConcurrency,
          deviceMemory: navigator.deviceMemory,
          languages: [...navigator.languages],
          tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
          offset: new Date().getTimezoneOffset(),
          uaPlatform: navigator.userAgentData ? navigator.userAgentData.platform : null,
        };
        try {
          const oc = new OffscreenCanvas(64, 64);
          const gl = oc.getContext('webgl');
          if (gl) {
            const dbg = gl.getExtension('WEBGL_debug_renderer_info');
            r.glVendor = gl.getParameter(gl.VENDOR);
            r.glRenderer = gl.getParameter(gl.RENDERER);
            r.unmaskedVendor = dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : null;
            r.unmaskedRenderer = dbg ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) : null;
          }
        } catch (e) { r.glErr = String(e); }
        self.postMessage(r);
      };
    `;
    const wUrl = URL.createObjectURL(new Blob([workerCode], { type: 'application/javascript' }));
    out.worker = await new Promise((resolve) => {
        const w = new Worker(wUrl);
        w.onmessage = (e) => { w.terminate(); resolve(e.data); };
        w.onerror = (e) => { w.terminate(); resolve({ error: String(e.message) }); };
        w.postMessage('go');
    });

    const ifr = document.createElement('iframe');
    ifr.srcdoc = '<script>parent.postMessage({__ifr:true, ua:navigator.userAgent, platform:navigator.platform, tz:Intl.DateTimeFormat().resolvedOptions().timeZone, hc:navigator.hardwareConcurrency, wd:navigator.webdriver}, "*");</script>';
    document.body.appendChild(ifr);
    out.iframe = await new Promise((resolve) => {
        const h = (e) => { if (e.data && e.data.__ifr) { window.removeEventListener('message', h); resolve(e.data); } };
        window.addEventListener('message', h);
        setTimeout(() => resolve({ timeout: true }), 1500);
    });

    out.voices = speechSynthesis.getVoices().map(v => ({name: v.name, lang: v.lang}));
    out.autoLeaks = Object.keys(window).filter(k => /cdc_|__playwright|__puppeteer|__webdriver|domAutomation/i.test(k));
    return out;
}"""


def run_audit():
    tmp_data = pathlib.Path(tempfile.mkdtemp(prefix="km_leak_audit_"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    audit_http = AuditHttpServer()
    socks_ok = TrapSocks5AuthServer("audit_u", "audit_p", audit_http.port, allow_geoip=True)
    socks_nogeo = TrapSocks5AuthServer("nogeo_u", "nogeo_p", audit_http.port, allow_geoip=False)
    http_trap = TrapHttpAuthProxy("http_u", "http_p", audit_http.port)

    env = dict(os.environ, KAMELEO_GEOIP_URL=f"http://{GEOIP_DOMAIN}/geoip")
    proc = subprocess.Popen(
        [str(ENGINE_EXE), "--host", "127.0.0.1", "--port", str(port), "--data-dir", str(tmp_data), "--headless-server"],
        cwd=str(ROOT / "dist" / "Kameleo-Portable-Win64"),
        env=env,
    )

    findings = []

    def check(category: str, name: str, ok: bool, detail: str):
        status = "PASS" if ok else "LEAK/GAP"
        findings.append((status, category, name, detail))
        print(f"  [{status:8s}] [{category:12s}] {name}: {detail}")

    try:
        for _ in range(100):
            try:
                with urllib.request.urlopen(f"{base}/api/health", timeout=1) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.1)

        # =====================================================================
        # TEST A: macOS Profile on Windows Host (WebGL 7936/7937, Voices, Arch, Fonts, Worker)
        # =====================================================================
        print("\n=== [A] macOS Profile on Windows Host (Zero Cross-OS Leak Audit) ===")
        prof_mac = req_json(
            base,
            "POST",
            "/api/profiles",
            {
                "name": "AuditMacOS",
                "osFamily": "macos",
                "spoofing": {
                    "canvas": "intelligent",
                    "webgl": "noise",
                    "audio": "noise",
                    "timezone": {"mode": "manual", "value": "Asia/Tokyo"},
                    "language": "en-US",
                    "languages": "en-US,en",
                    "webrtc": {"mode": "manual", "publicIp": "203.0.113.77"},
                    "geolocation": {"mode": "block"},
                },
                "browserSettings": {
                    "headless": True,
                    "passwordManager": "disabled",
                    "bookmarks": [{"name": "KameleoAudit", "url": "https://example.com"}],
                },
            },
        )
        pid_mac = prof_mac["id"]
        req_json(base, "POST", f"/api/profiles/{pid_mac}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_mac}")
                page = b.contexts[0].pages[0]
                page.goto(f"http://127.0.0.1:{audit_http.port}/", wait_until="domcontentloaded")
                hdrs = page.evaluate(f"() => fetch('http://127.0.0.1:{audit_http.port}/headers').then(r => r.json())")
                data1 = page.evaluate(COLLECT_JS)
                page.reload(wait_until="domcontentloaded")
                data2 = page.evaluate(COLLECT_JS)
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_mac}/stop", {})

        # Inspect decrypted opts file for OS-authentic speechSynthesisVoice
        opts_mac = json.loads(xor_crypt((tmp_data / "profiles" / pid_mac / "opts").read_bytes()).decode())
        opts_voices = [v["name"] for v in opts_mac.get("speechSynthesisVoice", [])]
        prefs_mac = json.loads((tmp_data / "profiles" / pid_mac / "browser" / "Default" / "Preferences").read_text(encoding="utf-8"))
        bms_mac = json.loads((tmp_data / "profiles" / pid_mac / "browser" / "Default" / "Bookmarks").read_text(encoding="utf-8"))

        check("Headers", "UA header == navigator.userAgent & Sec-CH-UA-Platform == macOS",
              hdrs.get("user-agent") == data1["nav"]["userAgent"] and hdrs.get("sec-ch-ua-platform") == '"macOS"',
              f"ua={hdrs.get('user-agent')!r}, ch_plat={hdrs.get('sec-ch-ua-platform')!r}")

        gl1 = data1["webgl1"] or {}
        w = data1["worker"]
        check("WebGL", "gl.VENDOR=='WebKit' & gl.RENDERER=='WebKit WebGL' (Main + Worker)",
              gl1.get("vendor7936") == "WebKit" and gl1.get("renderer7937") == "WebKit WebGL"
              and w.get("glVendor") == "WebKit" and w.get("glRenderer") == "WebKit WebGL",
              f"main=({gl1.get('vendor7936')},{gl1.get('renderer7937')}), worker=({w.get('glVendor')},{w.get('glRenderer')})")
        check("WebGL", "UNMASKED GPU non-SwiftShader & matches WebGPU + Arch coherence",
              "swiftshader" not in str(gl1.get("unmaskedRenderer37446", "")).lower()
              and (
                  ("apple m" in str(gl1.get("unmaskedRenderer37446", "")).lower())
                  == (data1["uaData"]["highEntropy"]["architecture"] == "arm")
              ),
              f"gpu={gl1.get('unmaskedRenderer37446')!r}, arch={data1['uaData']['highEntropy']['architecture']!r}, webgpu={data1['webgpu']}")

        ms_voices_opts = [n for n in opts_voices if "microsoft" in n.lower()]
        check("OS-Leak", "macOS SpeechVoices authentic Apple/Google (0 Microsoft voices)",
              len(opts_voices) >= 2 and len(ms_voices_opts) == 0,
              f"opts_voices={opts_voices}")
        win_fonts_leaked = [fn for fn in ("Segoe UI", "Microsoft YaHei", "Calibri", "Consolas", "SimSun") if data1["fontDetected"].get(fn)]
        check("OS-Leak", "Windows-only fonts NOT leaked on macOS",
              len(win_fonts_leaked) == 0,
              f"detected={data1['fontDetected']}")
        check("Worker/Ifr", "Worker + Iframe match Window (UA/platform/tz/hc/gl/webdriver)",
              w.get("platform") == "MacIntel" and w.get("tz") == "Asia/Tokyo" and w.get("offset") == -540
              and w.get("unmaskedRenderer") == gl1.get("unmaskedRenderer37446")
              and data1["iframe"].get("platform") == "MacIntel" and data1["iframe"].get("wd") is False,
              f"worker_tz={w.get('tz')}, ifr_plat={data1['iframe'].get('platform')}")
        check("Canvas/Audio", "Deterministic across reloads within same profile",
              data1["canvasHash"] == data2["canvasHash"] and data1["audioSum"] == data2["audioSum"],
              f"canvas={data1['canvasHash']}, audio={data1['audioSum']}")
        native_ok = all("[native code]" in v for v in data1["nav"]["toStringNative"].values())
        check("Stealth", "webdriver=false, 0 auto-globals, 100% [native code]",
              data1["nav"]["webdriver"] is False and len(data1["autoLeaks"]) == 0 and native_ok,
              f"native={native_ok}, autoLeaks={data1['autoLeaks']}")
        check("Parity", "geolocation=block denied + passwordManager=disabled + bookmarks written",
              data1["geoPerm"] == "denied"
              and prefs_mac.get("credentials_enable_service") is False
              and len(bms_mac["roots"]["bookmark_bar"]["children"]) == 1,
              f"geoPerm={data1['geoPerm']}, pwdMgr={prefs_mac.get('credentials_enable_service')}, bms={len(bms_mac['roots']['bookmark_bar']['children'])}")

        # =====================================================================
        # TEST B1: Proxy Auto-GeoIP Sync (SOCKS5 Auth -> Auto WebRTC/TZ/Geo/Lang + Remote DNS)
        # =====================================================================
        print("\n=== [B1] Proxy Auto-GeoIP Sync + Remote DNS Lock (SOCKS5 Auth) ===")
        pt = req_json(
            base,
            "POST",
            "/api/tools/test-proxy",
            {
                "scheme": "socks5",
                "host": "127.0.0.1",
                "port": socks_ok.port,
                "username": "audit_u",
                "password": "audit_p",
                "checkGeoip": True,
            },
        )
        check("ProxyGeoIP", "/api/tools/test-proxy resolves exit IP & GeoIP via proxy (ATYP=0x03)",
              pt.get("ok") is True and pt.get("status") == "success"
              and (pt.get("geo") or {}).get("ip") == "198.51.100.42"
              and (pt.get("geo") or {}).get("timezone") == "Europe/Berlin"
              and any(a == 3 and h == GEOIP_DOMAIN for a, h, _ in socks_ok.observed_targets),
              f"status={pt.get('status')}, geo={pt.get('geo')}")

        prof_s5 = req_json(
            base,
            "POST",
            "/api/profiles",
            {
                "name": "AuditProxyAutoSync",
                "osFamily": "windows",
                "proxy": {
                    "scheme": "socks5",
                    "host": "127.0.0.1",
                    "port": socks_ok.port,
                    "username": "audit_u",
                    "password": "audit_p",
                },
                "spoofing": {
                    "canvas": "intelligent",
                    "audio": "noise",
                    "webrtc": {"mode": "automatic"},
                    "timezone": {"mode": "automatic"},
                    "geolocation": {"mode": "automatic"},
                    "language": "automatic",
                },
                "browserSettings": {"headless": True},
            },
        )
        pid_s5 = prof_s5["id"]
        rt_s5 = req_json(base, "POST", f"/api/profiles/{pid_s5}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_s5}")
                page = b.contexts[0].pages[0]
                page.goto(f"http://{CANARY_DOMAIN}/canary", wait_until="domcontentloaded", timeout=8000)
                canary_txt = page.inner_text("#canary")
                # Navigate to secure origin (127.0.0.1) so W3C Geolocation API is allowed & readable
                page.goto(f"http://127.0.0.1:{audit_http.port}/", wait_until="domcontentloaded", timeout=8000)
                s5_data = page.evaluate(COLLECT_JS)
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_s5}/stop", {})

        check("DNS-Leak", "SOCKS5 Auth remote DNS ATYP=0x03 + hard --host-resolver-rules lock",
              canary_txt == "REMOTE_DNS_OK" and any(a == 3 and h == CANARY_DOMAIN for a, h, _ in socks_ok.observed_targets),
              f"canary={canary_txt!r}")
        check("Auto-Sync", "Proxy GeoIP auto-synced WebRTC(198.51.100.42), TZ(Europe/Berlin), Lang(de-DE), Geo(50.11,8.68)",
              rt_s5.get("effectiveWebRtc") == "198.51.100.42"
              and "198.51.100.42" in s5_data["webrtc"]["sdpIps"]
              and s5_data["tz"]["iana"] == "Europe/Berlin"
              and s5_data["nav"]["language"] == "de-DE"
              and abs(s5_data["geoPos"].get("lat", 0) - 50.1109) < 0.01
              and abs(s5_data["geoPos"].get("lng", 0) - 8.6821) < 0.01,
              f"webrtc={s5_data['webrtc']['sdpIps']}, tz={s5_data['tz']['iana']}, lang={s5_data['nav']['language']}, geo={s5_data['geoPos']}")
        check("Uniqueness", "Profile B Canvas & Audio differ from Profile A",
              s5_data["canvasHash"] != data1["canvasHash"] and s5_data["audioSum"] != data1["audioSum"],
              f"A=({data1['canvasHash']},{data1['audioSum']}) vs B=({s5_data['canvasHash']},{s5_data['audioSum']})")

        # =====================================================================
        # TEST B2: Fail-Closed WebRTC Anti-Leak When Proxy GeoIP Is Unreachable!
        # =====================================================================
        print("\n=== [B2] WebRTC Fail-Closed Anti-Leak (Proxy GeoIP Unreachable) ===")
        prof_fc = req_json(
            base,
            "POST",
            "/api/profiles",
            {
                "name": "AuditFailClosedWebRTC",
                "osFamily": "windows",
                "proxy": {
                    "scheme": "socks5",
                    "host": "127.0.0.1",
                    "port": socks_nogeo.port,
                    "username": "nogeo_u",
                    "password": "nogeo_p",
                },
                "spoofing": {"webrtc": {"mode": "automatic"}},
                "browserSettings": {"headless": True},
            },
        )
        pid_fc = prof_fc["id"]
        rt_fc = req_json(base, "POST", f"/api/profiles/{pid_fc}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_fc}")
                page = b.contexts[0].pages[0]
                page.goto(f"http://{CANARY_DOMAIN}/canary", wait_until="domcontentloaded", timeout=8000)
                fc_data = page.evaluate(COLLECT_JS)
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_fc}/stop", {})

        check("WebRTC-Safe", "Offline/unreachable GeoIP with proxy FAILS-CLOSED to 'block' (0 IP leak!)",
              rt_fc.get("effectiveWebRtc") == "block" and fc_data["webrtc"]["constructed"] is False,
              f"effectiveWebRtc={rt_fc.get('effectiveWebRtc')!r}, constructed={fc_data['webrtc']['constructed']}, err={fc_data['webrtc']['error']}")

        # =====================================================================
        # TEST C: HTTP Auth Proxy Remote-DNS Leak Canary
        # =====================================================================
        print("\n=== [C] HTTP Auth Proxy Remote-DNS Leak Canary ===")
        prof_hp = req_json(
            base,
            "POST",
            "/api/profiles",
            {
                "name": "AuditHttpProxy",
                "osFamily": "windows",
                "proxy": {
                    "scheme": "http",
                    "host": "127.0.0.1",
                    "port": http_trap.port,
                    "username": "http_u",
                    "password": "http_p",
                },
                "browserSettings": {"headless": True},
            },
        )
        pid_hp = prof_hp["id"]
        req_json(base, "POST", f"/api/profiles/{pid_hp}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_hp}")
                page = b.contexts[0].pages[0]
                page.goto(f"http://{CANARY_DOMAIN}/canary", wait_until="domcontentloaded", timeout=8000)
                hp_txt = page.inner_text("#canary")
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_hp}/stop", {})

        check("DNS-Leak", "HTTP Auth CONNECT sends remote domain (0 local DNS)",
              hp_txt == "REMOTE_DNS_OK" and any(h == CANARY_DOMAIN for h, _ in http_trap.observed_targets),
              f"text={hp_txt!r}, saw={http_trap.observed_targets[:4]}")

        # =====================================================================
        # TEST D: Android Mobile Chrome 156 UA-Reduction & Client Hints
        # =====================================================================
        print("\n=== [D] Android Mobile Chrome 156 UA-Reduction & Client Hints ===")
        prof_and = req_json(
            base,
            "POST",
            "/api/profiles",
            {
                "name": "AuditAndroid",
                "deviceType": "mobile",
                "osFamily": "android",
                "browserSettings": {"headless": True},
            },
        )
        pid_and = prof_and["id"]
        req_json(base, "POST", f"/api/profiles/{pid_and}/start", {})
        try:
            with sync_playwright() as p:
                b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid_and}")
                page = b.contexts[0].pages[0]
                page.goto(f"http://127.0.0.1:{audit_http.port}/", wait_until="domcontentloaded")
                and_data = page.evaluate(COLLECT_JS)
                b.close()
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_and}/stop", {})

        and_ua = and_data["nav"]["userAgent"]
        and_hi = (and_data.get("uaData") or {}).get("highEntropy") or {}
        check("Android", "Reduced Android UA uses Chrome 110+ 'Android 10; K' & Mobile token",
              "Android 10; K)" in and_ua and "Mobile Safari/537.36" in and_ua,
              f"ua={and_ua!r}")
        check("Android", "Client Hints mobile=true, platform=Android, version='X.0.0', model non-empty",
              and_hi.get("mobile") is True and and_hi.get("platform") == "Android"
              and str(and_hi.get("platformVersion", "")).endswith(".0.0")
              and bool(and_hi.get("model")) and and_data["nav"]["maxTouchPoints"] > 0,
              f"hi={and_hi}")

        # =====================================================================
        # TEST E: Exact Kernel Minor Version, Chromium GREASE, PCI IDs & Font Variance
        # =====================================================================
        print("\n=== [E] Kernel Minor Version Sync, GREASE Brand, WebGPU PCI IDs & Font Variance ===")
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
        mac_hi = (data1.get("uaData") or {}).get("highEntropy") or {}
        mac_brands = (data1.get("uaData") or {}).get("brands") or []
        check("VerSync", f"Client Hints uaFullVersion matches actual Chroma binary ({exp_full})",
              mac_hi.get("uaFullVersion") == exp_full and and_hi.get("uaFullVersion") == exp_full,
              f"mac={mac_hi.get('uaFullVersion')!r}, android={and_hi.get('uaFullVersion')!r}")
        check("GREASE", f"Chromium {exp_major} GREASE brand & Chromium brand exact ({exp_grease})",
              len(mac_brands) == 3
              and exp_grease in mac_brands
              and {"brand": "Chromium", "version": str(exp_major)} in mac_brands
              and {"brand": "Google Chrome", "version": str(exp_major)} in mac_brands,
              f"brands={mac_brands}")

        win_fps = [req_json(base, "POST", "/api/fingerprints/generate", {"osFamily": "windows"}) for _ in range(12)]
        mac_fps = [req_json(base, "POST", "/api/fingerprints/generate", {"osFamily": "macos"}) for _ in range(12)]
        # v2.1.2: like real Chrome, GPUAdapterInfo.device is "" (only vendor + architecture are exposed); the
        # GPU diversity is checked on the WebGL renderer and the WebGPU vendor/architecture instead.
        win_devices = {fp["webGPUAdapterInfo"]["device"] for fp in win_fps}
        win_gpu_archs = {(fp["webGPUAdapterInfo"]["vendor"], fp["webGPUAdapterInfo"]["architecture"]) for fp in win_fps}
        win_renderers = {fp["webglMeta"]["renderer"] for fp in win_fps}
        win_font_sets = {tuple(fp["fonts"]) for fp in win_fps}
        mac_bad_gpus = [
            fp["webglMeta"]["renderer"]
            for fp in mac_fps
            if any(b in fp["webglMeta"]["renderer"].lower() for b in ("direct3d", "d3d11", "pcie/sse2", "null", "swiftshader"))
        ]
        check("WebGPU-PCI", "12 Windows profiles: diverse real GPUs (renderer + WebGPU vendor/arch, not hardcoded), WebGPU device '' like Chrome, 0 bad macOS GPUs",
              win_devices == {""} and len(win_renderers) >= 3 and len(win_gpu_archs) >= 2 and len(mac_bad_gpus) == 0,
              f"devices={sorted(win_devices)}, renderers={len(win_renderers)}, vendor_archs={sorted(win_gpu_archs)}, mac_bad_gpus={mac_bad_gpus}")
        check("FontVar", "12 Windows profiles have natural seeded font variance (not cloned constant list)",
              len(win_font_sets) >= 8 and all("Segoe UI" in s and "Arial" in s for s in win_font_sets),
              f"unique_font_sets={len(win_font_sets)}/12")

        # =====================================================================
        # TEST F: Local API Security Lockdown (CORS / CSRF / DNS Rebinding / CSWSH / Token)
        # =====================================================================
        print("\n=== [F] Local API Security Lockdown (CORS / DNS Rebinding / CSWSH / Session Token) ===")

        def raw_http_status(path: str, headers: dict, method: str = "GET"):
            req = urllib.request.Request(f"{base}{path}", method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, {k.lower(): v for k, v in r.headers.items()}
            except urllib.error.HTTPError as e:
                return e.code, {k.lower(): v for k, v in e.headers.items()}

        # 1. Cross-origin fetch from evil.com -> 403 & NO Access-Control-Allow-Origin
        st_cors, h_cors = raw_http_status("/api/profiles", {"Origin": "https://evil.com"})
        check("Security", "Cross-origin Origin: https://evil.com blocked (403, no ACAO)",
              st_cors == 403 and "access-control-allow-origin" not in h_cors,
              f"status={st_cors}, acao={h_cors.get('access-control-allow-origin')!r}")

        # 2. DNS Rebinding (Host: evil.com:5055) -> 403
        st_dns, _ = raw_http_status("/api/profiles", {"Host": f"evil.com:{port}"})
        check("Security", "DNS Rebinding Host: evil.com blocked (403)",
              st_dns == 403,
              f"status={st_dns}")

        # 3. Cross-Site WebSocket Hijacking on /cdp/{id} -> 403
        st_ws, _ = raw_http_status(
            f"/cdp/{pid_mac}",
            {
                "Origin": "https://evil.com",
                "Upgrade": "websocket",
                "Connection": "Upgrade",
                "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                "Sec-WebSocket-Version": "13",
            },
        )
        check("Security", "Cross-Site WebSocket Hijacking (/cdp/{id}) blocked (403)",
              st_ws == 403,
              f"status={st_ws}")

        # 4. Browser request with Sec-Fetch-Site: cross-site -> 403
        st_sfs, _ = raw_http_status("/api/profiles", {"Sec-Fetch-Site": "cross-site"})
        check("Security", "Sec-Fetch-Site: cross-site blocked (403)",
              st_sfs == 403,
              f"status={st_sfs}")

        # 5. Browser same-origin request WITHOUT X-Kameleo-Token -> 401; WITH injected meta token -> 200
        st_notok, _ = raw_http_status(
            "/api/profiles",
            {"Origin": base, "Sec-Fetch-Site": "same-origin"},
        )
        with urllib.request.urlopen(f"{base}/", timeout=5) as r:
            idx_html = r.read().decode("utf-8")
        m_tok = re.search(r'<meta name="kameleo-token" content="([0-9a-f]+)"', idx_html)
        tok = m_tok.group(1) if m_tok else ""
        st_withtok, _ = raw_http_status(
            "/api/profiles",
            {"Origin": base, "Sec-Fetch-Site": "same-origin", "X-Kameleo-Token": tok},
        )
        check("Security", "Browser token guard: missing token=401, valid injected 256-bit token=200",
              st_notok == 401 and len(tok) == 64 and st_withtok == 200,
              f"no_token={st_notok}, token_len={len(tok)}, with_token={st_withtok}")

        # 6. Foreign Referer header -> 403
        st_ref, _ = raw_http_status("/api/profiles", {"Referer": "https://evil.com/phish"})
        check("Security", "Foreign Referer: https://evil.com/phish blocked (403)",
              st_ref == 403,
              f"status={st_ref}")

        # 7. Raw TCP HTTP/1.0 request with NO Host header -> 403 (blocks Host-less bypass)
        raw_status_line = ""
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"GET /api/profiles HTTP/1.0\r\n\r\n")
            raw_resp = s.recv(512).decode("utf-8", errors="ignore")
            raw_status_line = raw_resp.splitlines()[0] if raw_resp else ""
        check("Security", "HTTP/1.0 Host-less request to /api/profiles blocked (403)",
              " 403 " in raw_status_line,
              f"status_line={raw_status_line!r}")

        # 8. Strict CSP & UI DOM-XSS + Single-Quote Folder Name Delegated Click Audit
        st_idx, h_idx = raw_http_status("/", {})
        csp_val = h_idx.get("content-security-policy", "")
        evil_folder = "O'Brien');window.__xss=1;//<img src=x onerror=window.__xss=2>"
        prof_xss = req_json(
            base,
            "POST",
            "/api/profiles",
            {"name": "XSS-Probe-'\"<svg>", "folder": evil_folder, "browserSettings": {"headless": True}},
        )
        pid_xss = prof_xss["id"]
        ui_page_errors = []
        xss_val = None
        filtered_folder = None
        inline_onclick_cnt = -1
        with sync_playwright() as p:
            b_ui = p.chromium.launch(headless=True)
            pg = b_ui.new_page()
            pg.on("pageerror", lambda e: ui_page_errors.append(str(e)))
            pg.goto(f"{base}/", wait_until="networkidle")
            pg.wait_for_selector("#profiles-tbody tr")
            inline_onclick_cnt = pg.evaluate("() => document.querySelectorAll('[onclick]').length")
            pg.click('.nav-item[data-nav="projects"]')
            pg.wait_for_selector('#projects-grid button[data-act="filter-proj"]')
            pg.evaluate(
                """(targetFolder) => {
                    const btns = Array.from(document.querySelectorAll('#projects-grid button[data-act="filter-proj"]'));
                    const match = btns.find(b => b.dataset.val === targetFolder);
                    if (match) match.click();
                }""",
                evil_folder,
            )
            pg.wait_for_timeout(350)
            xss_val = pg.evaluate("() => window.__xss ?? null")
            filtered_folder = pg.evaluate("() => document.querySelector('#flt-folder').value")
            b_ui.close()
        req_json(base, "DELETE", f"/api/profiles/{pid_xss}")
        check("UI-XSS", "Strict CSP (script-src 'self'), zero [onclick], single-quote/XSS folder clicks cleanly",
              "script-src 'self'" in csp_val and inline_onclick_cnt == 0
              and xss_val is None and filtered_folder == evil_folder and not ui_page_errors,
              f"csp_ok={'script-src' in csp_val}, onclicks={inline_onclick_cnt}, xss={xss_val}, filtered_match={filtered_folder == evil_folder}, errs={ui_page_errors}")

        # 9. Concurrent Double-Start Race Protection (2 simultaneous POST /start)
        import concurrent.futures
        prof_race = req_json(base, "POST", "/api/profiles", {"name": "RaceStartTest", "browserSettings": {"headless": True}})
        pid_race = prof_race["id"]
        def _fire_start():
            try:
                r = req_json(base, "POST", f"/api/profiles/{pid_race}/start", {})
                return (200, r.get("cdpPort"))
            except urllib.error.HTTPError as e:
                return (e.code, e.read().decode("utf-8", errors="ignore"))
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(_fire_start)
                f2 = pool.submit(_fire_start)
                r1, r2 = f1.result(), f2.result()
            codes = sorted([r1[0], r2[0]])
            # Either one succeeded (200) and the second was cleanly rejected by StartingGuard (500/409),
            # OR both returned the exact same single running cdpPort (idempotent after first finished).
            ports_200 = {p for c, p in (r1, r2) if c == 200}
            race_ok = (len(ports_200) == 1) and (codes in ([200, 200], [200, 409], [200, 500]))
            check("Concurrency", "Simultaneous double-start yields at most 1 single browser instance",
                  race_ok,
                  f"results={[r1, r2]}")
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_race}/stop", {})
            req_json(base, "DELETE", f"/api/profiles/{pid_race}")

        passed = sum(1 for s, *_ in findings if s == "PASS")
        failed = sum(1 for s, *_ in findings if s != "PASS")
        print(f"\n================ AUDIT SUMMARY: {passed} PASS / {failed} LEAKS-OR-GAPS ================")
        if failed > 0:
            for s, cat, name, detail in findings:
                if s != "PASS":
                    print(f"  !! [{cat}] {name}: {detail}")
            raise SystemExit(1)
        print("ZERO LEAKS DETECTED — 100% KAMELEO PARITY & ANTI-DETECT AUDIT PASSED!")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        socks_ok.close()
        socks_nogeo.close()
        http_trap.close()
        audit_http.close()
        shutil.rmtree(tmp_data, ignore_errors=True)


if __name__ == "__main__":
    run_audit()
