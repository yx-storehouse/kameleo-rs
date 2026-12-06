"""Cross-language E2E test suite verifying the Rust `kameleo-engine.exe` server against real Chroma-156 & Playwright."""

from __future__ import annotations

import http.server
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
LOCAL_SDK_ROOT = ROOT.parent / "kameleo-local"
sys.path.insert(0, str(LOCAL_SDK_ROOT))

from playwright.sync_api import sync_playwright
from sdk.client import KameleoLocalClient


class _ProbeHandler(http.server.BaseHTTPRequestHandler):
    last_headers: dict[str, str] = {}

    def do_GET(self):
        type(self).last_headers = {k.lower(): v for k, v in self.headers.items()}
        html = b"<!DOCTYPE html><html><head><title>KameleoRustProbe</title></head><body><h1>RUST OK</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)

    def log_message(self, format, *args):
        pass


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _start_mock_socks5_auth_server(expected_user: str, expected_pass: str):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]

    def worker():
        srv.settimeout(5.0)
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            try:
                hdr = conn.recv(16)
                if len(hdr) >= 2 and hdr[0] == 5:
                    conn.sendall(b"\x05\x02")
                    auth = conn.recv(256)
                    ulen = auth[1]
                    u = auth[2 : 2 + ulen].decode()
                    plen = auth[2 + ulen]
                    p = auth[3 + ulen : 3 + ulen + plen].decode()
                    ok = u == expected_user and p == expected_pass
                    conn.sendall(b"\x01\x00" if ok else b"\x01\x01")
            except OSError:
                pass
            finally:
                conn.close()

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    return srv, port, t


class KameleoRustServerE2ETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp_dir = Path(tempfile.mkdtemp(prefix="kameleo_rs_e2e_"))
        cls.port = _find_free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"

        exe_candidates = [
            ROOT / "target" / "release" / "kameleo-engine.exe",
            ROOT / "target" / "debug" / "kameleo-engine.exe",
        ]
        exe = next((p for p in exe_candidates if p.exists()), None)
        assert exe is not None, "kameleo-engine.exe not built yet"

        cls.proc = subprocess.Popen(
            [str(exe), "--host", "127.0.0.1", "--port", str(cls.port), "--data-dir", str(cls.tmp_dir), "--headless-server"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )

        deadline = time.monotonic() + 15.0
        ready = False
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"{cls.base_url}/api/health", timeout=1) as r:
                    if r.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.15)
        assert ready, "Rust kameleo-engine failed to start"
        cls.client = KameleoLocalClient(cls.base_url)

        cls.http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _ProbeHandler)
        cls.probe_url = f"http://127.0.0.1:{cls.http_srv.server_address[1]}/"
        threading.Thread(target=cls.http_srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.http_srv.shutdown()
        cls.http_srv.server_close()
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
        shutil.rmtree(cls.tmp_dir, ignore_errors=True)

    def test_01_ui_health_and_kernels(self):
        h = self.client.health()
        self.assertEqual(h["status"], "ok")
        self.assertIn("Rust", h["name"])
        self.assertTrue(h["hasCdb"])
        self.assertGreaterEqual(h["kernelCount"], 1)

        for path in ("/", "/static/styles.css", "/static/app.js"):
            with urllib.request.urlopen(f"{self.base_url}{path}", timeout=5) as r:
                self.assertEqual(r.status, 200)
                self.assertGreater(len(r.read()), 200)

        with urllib.request.urlopen(f"{self.base_url}/api/kernels", timeout=5) as r:
            k = json.loads(r.read().decode())
            self.assertGreaterEqual(len(k["kernels"]), 1)

    def test_02_fingerprint_search_and_generation(self):
        mac_fps = self.client.search_fingerprints(os_family="macos", limit=5)
        self.assertGreaterEqual(len(mac_fps), 1)
        self.assertEqual(mac_fps[0]["os"]["family"], "macos")
        self.assertEqual(mac_fps[0]["os"]["platform"], "MacIntel")

        mob_fps = self.client.search_fingerprints(device_type="mobile", limit=3)
        self.assertGreaterEqual(len(mob_fps), 1)
        self.assertEqual(mob_fps[0]["device"]["type"], "mobile")
        self.assertTrue(mob_fps[0]["userAgent"]["metadata"]["mobile"])

    def test_03_profile_crud_duplicate_export_import_legacy(self):
        created = self.client.create_profile({"name": "RustCrud", "tags": ["t1"], "notes": "hello"})
        pid = created["id"]
        self.assertEqual(created["name"], "RustCrud")

        updated = self.client.update_profile(pid, {"name": "RustEdited", "folder": "Work"})
        self.assertEqual(updated["name"], "RustEdited")
        self.assertEqual(updated["folder"], "Work")

        listed = self.client.list_profiles(query="RustEdited", folder="Work")
        self.assertEqual(len(listed), 1)

        req_dup = urllib.request.Request(
            f"{self.base_url}/api/profiles/{pid}/duplicate",
            data=b"{}",
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req_dup) as r:
            cloned = json.loads(r.read().decode())
        self.assertNotEqual(cloned["id"], pid)

        zip_path = self.tmp_dir / "export_test.zip"
        self.client.export_zip(pid, zip_path)
        self.assertTrue(zip_path.exists() and zip_path.stat().st_size > 100)

        req_imp = urllib.request.Request(
            f"{self.base_url}/api/profiles/import", data=zip_path.read_bytes(), method="POST"
        )
        with urllib.request.urlopen(req_imp) as r:
            reimported = json.loads(r.read().decode())
        self.assertEqual(reimported["name"], "RustEdited")
        self.assertNotEqual(reimported["id"], pid)

        self.client.delete_profile(pid)
        self.client.delete_profile(cloned["id"])
        self.client.delete_profile(reimported["id"])

    def test_04_proxy_diagnostics_api_mock_socks5_auth(self):
        srv, port, _ = _start_mock_socks5_auth_server("alice", "s3cr3t")
        try:
            def call_test(pw):
                req = urllib.request.Request(
                    f"{self.base_url}/api/tools/test-proxy",
                    data=json.dumps({"scheme": "socks5", "host": "127.0.0.1", "port": port, "username": "alice", "password": pw}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    return json.loads(r.read().decode())

            self.assertTrue(call_test("s3cr3t")["ok"])
            self.assertFalse(call_test("wrong")["ok"])
        finally:
            srv.close()

    def test_05_live_browser_spoofing_cdp_proxy_playwright_and_cookies(self):
        fps = self.client.search_fingerprints(os_family="macos", query="Apple", limit=1)
        prof = self.client.create_profile({
            "name": "RustLiveE2E",
            "fingerprint": fps[0],
            "spoofing": {
                "canvas": "intelligent",
                "webgl": "noise",
                "webglMeta": {
                    "mode": "manual",
                    "vendor": "Google Inc. (Apple)",
                    "renderer": "ANGLE (Apple, Apple M3 Max, OpenGL 4.1)",
                },
                "audio": "noise",
                "timezone": {"mode": "manual", "value": "Asia/Tokyo"},
                "language": "ja-JP",
                "languages": "ja-JP,ja,en-US",
                "hardwareConcurrency": {"mode": "manual", "value": 16},
                "deviceMemory": {"mode": "manual", "value": 32},
                "webrtc": {"mode": "block"},
                "mediaDevices": {"audioIn": 2, "audioOut": 2, "videoIn": 1},
            },
            "browserSettings": {"headless": True, "startPage": self.probe_url},
        })
        pid = prof["id"]
        rt = self.client.start_profile(pid)
        self.assertEqual(rt["state"], "Running")

        try:
            # Running PUT of a non-metadata field should return 409 (name/notes/tags/folder are editable)
            req409 = urllib.request.Request(
                f"{self.base_url}/api/profiles/{pid}",
                data=b'{"name":"Nope","proxy":{"scheme":"none"}}',
                method="PUT",
                headers={"Content-Type": "application/json"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req409, timeout=5)
            self.assertEqual(ctx.exception.code, 409)

            # Playwright connects through Rust Axum CDP reverse proxy!
            with sync_playwright() as p:
                browser = p.chromium.connect_over_cdp(f"{self.base_url}/cdp/{pid}")
                page = browser.contexts[0].pages[0]
                page.goto(self.probe_url, wait_until="domcontentloaded")
                vals = page.evaluate("""async () => {
                    const g = document.createElement('canvas').getContext('webgl');
                    const d = g.getExtension('WEBGL_debug_renderer_info');
                    const hi = await navigator.userAgentData.getHighEntropyValues(['platform', 'architecture']);
                    let webrtcBlocked = false;
                    try { new RTCPeerConnection(); } catch { webrtcBlocked = true; }
                    return {
                        platform: navigator.platform,
                        webdriver: navigator.webdriver,
                        tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
                        lang: navigator.language,
                        hc: navigator.hardwareConcurrency,
                        mem: navigator.deviceMemory,
                        gpu: g.getParameter(d.UNMASKED_RENDERER_WEBGL),
                        chPlatform: hi.platform,
                        webrtcBlocked,
                    };
                }""")
                self.assertEqual(vals["platform"], "MacIntel")
                self.assertFalse(vals["webdriver"])
                self.assertEqual(vals["tz"], "Asia/Tokyo")
                self.assertEqual(vals["lang"], "ja-JP")
                self.assertEqual(vals["hc"], 16)
                # W3C Device Memory spec in Chromium caps navigator.deviceMemory at 8 GB even when profile specifies 32
                self.assertEqual(vals["mem"], 8)
                self.assertIn("Apple M3 Max", vals["gpu"])
                self.assertEqual(vals["chPlatform"], "macOS")
                self.assertTrue(vals["webrtcBlocked"])
                self.assertEqual(_ProbeHandler.last_headers.get("sec-ch-ua-platform"), '"macOS"')

                added = self.client.add_cookies(pid, [{
                    "domain": "127.0.0.1", "name": "kameleo_rust_ck", "value": "hello_rust",
                    "path": "/", "url": self.probe_url, "expires": int(time.time()) + 3600
                }])
                self.assertEqual(added, 1)
                online_cks = self.client.get_cookies(pid)
                self.assertTrue(any(c["name"] == "kameleo_rust_ck" and c["value"] == "hello_rust" for c in online_cks))
                browser.close()
        finally:
            self.client.stop_profile(pid)

        # Offline DPAPI + AES-256-GCM (v24 host hash) cookie persistence check!
        offline_cks = self.client.get_cookies(pid)
        self.assertTrue(any(c["name"] == "kameleo_rust_ck" and c["value"] == "hello_rust" for c in offline_cks))
        self.client.add_cookies(pid, [{
            "domain": "127.0.0.1", "name": "rust_offline_v24", "value": "v10_rust_ok",
            "path": "/", "expires": int(time.time()) + 3600
        }])
        offline_cks2 = self.client.get_cookies(pid)
        self.assertTrue(any(c["name"] == "rust_offline_v24" and c["value"] == "v10_rust_ok" for c in offline_cks2))

        rt2 = self.client.start_profile(pid)
        try:
            with sync_playwright() as p:
                browser2 = p.chromium.connect_over_cdp(f"{self.base_url}/cdp/{pid}")
                loaded_cks = browser2.contexts[0].cookies([self.probe_url])
                self.assertTrue(any(c["name"] == "rust_offline_v24" and c["value"] == "v10_rust_ok" for c in loaded_cks))
                browser2.close()
        finally:
            self.client.stop_profile(pid)

        self.client.delete_profile(pid)


if __name__ == "__main__":
    unittest.main()
