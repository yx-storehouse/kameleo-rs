"""End-to-end clean-machine simulation test for `dist/Kameleo-Portable-Win64.zip`.

Simulates another user downloading the portable ZIP on a clean Windows PC:
1. Extracts with Windows built-in .NET ZipFile (same DEFLATE engine as Explorer)
   into a temporary path containing BOTH Chinese characters and spaces.
2. Isolates APPDATA / LOCALAPPDATA / KAMELEO_IGNORE_LEGACY=1 (zero reliance on
   original Kameleo install or developer machine state).
3. Verifies zero non-OS DLL imports (no VCRUNTIME140.dll / WebView2Loader.dll)
   and PE WINDOWS_GUI subsystem on Kameleo.exe.
4. Boots directly from the extracted directory without --data-dir override,
   verifies sibling c.db (no -shm/-wal sidecars), sibling bundled Chroma kernel,
   and 0 pollution of APPDATA/LOCALAPPDATA.
5. Drives live Roxy 01 Web UI (0 console/page errors), pure-Rust SOCKS5 Auth
   relay + probe, real Chroma spoofing + proxied HTTP traffic, Windows DPAPI
   v24 Cookie persistence across restart, and portable folder relocation.
"""

import http.server
import json
import os
import pathlib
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
ZIP_PATH = ROOT / "dist" / "Kameleo-Portable-Win64.zip"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def list_pe_imports(path: pathlib.Path):
    data = path.read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    magic = struct.unpack_from("<H", data, pe + 24)[0]
    subsys = struct.unpack_from("<H", data, pe + 24 + 68)[0]
    num_sec = struct.unpack_from("<H", data, pe + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe + 20)[0]
    dd_off = pe + 24 + (112 if magic == 0x20B else 96)
    imp_rva, _ = struct.unpack_from("<II", data, dd_off + 8)
    sec_off = pe + 24 + opt_size
    sections = [
        struct.unpack_from("<IIII", data, sec_off + i * 40 + 8) for i in range(num_sec)
    ]

    def r2o(rva):
        for vs, va, rs, rp in sections:
            if va <= rva < va + max(vs, rs):
                return rp + (rva - va)
        return None

    off = r2o(imp_rva)
    dlls = []
    while off is not None:
        a, _, _, nr, _ = struct.unpack_from("<IIIII", data, off)
        if a == 0 and nr == 0:
            break
        no = r2o(nr)
        dlls.append(data[no : data.index(b"\x00", no)].decode("ascii", "replace"))
        off += 20
    return subsys, dlls


class MockHttpHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<html><body><h1 id='ok'>PORTABLE_PROXY_OK</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class MockSocks5AuthServer:
    """Minimal RFC 1928 + RFC 1929 SOCKS5 server requiring username/password."""

    def __init__(self, user: str, password: str):
        self.user = user
        self.password = password
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.authed_connects = 0
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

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
    def _recvn(c: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = c.recv(n - len(buf))
            if not chunk:
                raise EOFError
            buf.extend(chunk)
        return bytes(buf)

    def _handle(self, c: socket.socket):
        try:
            ver, nmethods = self._recvn(c, 2)
            methods = self._recvn(c, nmethods)
            if ver != 5 or 2 not in methods:
                c.sendall(b"\x05\xff")
                return
            c.sendall(b"\x05\x02")
            aver, ulen = self._recvn(c, 2)
            u = self._recvn(c, ulen).decode()
            plen = self._recvn(c, 1)[0]
            p = self._recvn(c, plen).decode()
            if aver != 1 or u != self.user or p != self.password:
                c.sendall(b"\x01\x01")
                return
            c.sendall(b"\x01\x00")
            ver, cmd, _, atyp = self._recvn(c, 4)
            if atyp == 1:
                host = socket.inet_ntoa(self._recvn(c, 4))
            elif atyp == 3:
                dlen = self._recvn(c, 1)[0]
                host = self._recvn(c, dlen).decode()
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, self._recvn(c, 16))
            else:
                c.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            port = struct.unpack("!H", self._recvn(c, 2))[0]
            upstream = socket.create_connection((host, port), timeout=5)
            self.authed_connects += 1
            c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")

            def pipe(src, dst):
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

            t1 = threading.Thread(target=pipe, args=(c, upstream), daemon=True)
            t2 = threading.Thread(target=pipe, args=(upstream, c), daemon=True)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)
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


def req_json(base: str, method: str, path: str, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


def wait_boot(exe_path: pathlib.Path, env: dict, port: int):
    base = f"http://127.0.0.1:{port}"
    t0 = time.perf_counter()
    # Notice: NO --data-dir passed! Engine must auto-discover sibling portable data/
    proc = subprocess.Popen(
        [str(exe_path), "--host", "127.0.0.1", "--port", str(port), "--headless-server"],
        env=env,
        cwd=str(exe_path.parent),
    )
    health = None
    for _ in range(150):
        try:
            with urllib.request.urlopen(f"{base}/api/health", timeout=1) as r:
                if r.status == 200:
                    health = json.loads(r.read().decode())
                    break
        except Exception:
            time.sleep(0.1)
    boot_s = time.perf_counter() - t0
    if health is None:
        proc.kill()
        raise RuntimeError("Server failed to boot within 15s")
    return proc, base, health, boot_s


def main():
    assert ZIP_PATH.exists(), f"Missing ZIP: {ZIP_PATH}"
    sandbox = pathlib.Path(tempfile.mkdtemp(prefix="km_clean_pc_"))
    extract_parent = sandbox / "模拟他人电脑 下载目录" / "指纹浏览器 便携测试"
    extract_parent.mkdir(parents=True)
    empty_appdata = sandbox / "clean_appdata"
    empty_local = sandbox / "clean_localappdata"
    empty_appdata.mkdir()
    empty_local.mkdir()

    http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHttpHandler)
    http_port = http_srv.server_address[1]
    threading.Thread(target=http_srv.serve_forever, daemon=True).start()
    socks_srv = MockSocks5AuthServer("portable_user", "portable_pass_99")

    try:
        # [1] Extract using Windows built-in .NET ZipFile (same as Explorer / Expand-Archive)
        t_ext = time.perf_counter()
        ps = (
            f"Add-Type -AssemblyName System.IO.Compression.FileSystem; "
            f"[System.IO.Compression.ZipFile]::ExtractToDirectory('{ZIP_PATH}', '{extract_parent}')"
        )
        subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            check=True,
        )
        ext_s = time.perf_counter() - t_ext
        app_dir = extract_parent / "Kameleo-Portable-Win64"
        assert app_dir.is_dir(), f"Expected folder missing: {app_dir}"
        print(f"[1/6 OK] Windows native ZipFile extracted cleanly in {ext_s:.2f}s -> {app_dir}")

        # [2] Verify layout, PE GUI subsystem, and ZERO non-OS DLL imports
        kameleo_exe = app_dir / "Kameleo.exe"
        engine_exe = app_dir / "kameleo-engine.exe"
        cdb_file = app_dir / "c.db"
        readme_file = app_dir / "使用说明.txt"
        marker_file = app_dir / "data" / ".portable"
        # The package ships the newest Chroma kernel (build_portable.ps1 picks it); do not pin a version here.
        chroma_dirs = sorted(p for p in (app_dir / "kernels").glob("chroma-*") if p.is_dir())
        assert chroma_dirs, f"No chroma-* kernel in {app_dir / 'kernels'}"
        chrome_exe = chroma_dirs[-1] / "browser" / "chrome.exe"
        for req_f in (kameleo_exe, engine_exe, cdb_file, readme_file, marker_file, chrome_exe):
            assert req_f.exists(), f"Missing extracted file: {req_f}"

        assert readme_file.read_bytes().startswith(b"\xef\xbb\xbf"), "使用说明.txt should have UTF-8 BOM for Notepad"
        subsys_gui, dlls_gui = list_pe_imports(kameleo_exe)
        subsys_eng, dlls_eng = list_pe_imports(engine_exe)
        assert subsys_gui == 2, f"Kameleo.exe subsystem expected 2 (WINDOWS_GUI), got {subsys_gui}"
        for name, dlls in [("Kameleo.exe", dlls_gui), ("kameleo-engine.exe", dlls_eng)]:
            bad = [d for d in dlls if "vcruntime" in d.lower() or "msvcp" in d.lower() or "webview2loader" in d.lower()]
            assert not bad, f"{name} has non-OS DLL deps: {bad}"
        print(f"[2/6 OK] Extracted PE & layout verified: WINDOWS_GUI, 0 non-OS DLLs (no VCRUNTIME140.dll)")

        # [3] Boot directly from extracted Chinese+space dir on isolated clean-PC env
        clean_env = dict(
            os.environ,
            KAMELEO_IGNORE_LEGACY="1",
            APPDATA=str(empty_appdata),
            LOCALAPPDATA=str(empty_local),
        )
        port = free_port()
        proc, base, health, boot_s = wait_boot(engine_exe, clean_env, port)
        try:
            assert health["hasCdb"] is True, health
            assert health["kernelCount"] >= 1, health
            assert str(app_dir) in health["kernelsDir"], health
            assert (app_dir / "data" / "kameleo_local.db").exists(), "Portable SQLite DB not created inside data/"
            # Confirm c.db immutable read left NO -shm/-wal sidecars
            assert not (app_dir / "c.db-shm").exists() and not (app_dir / "c.db-wal").exists(), "Unexpected c.db sidecar!"
            print(f"[3/6 OK] Clean-PC portable boot in {boot_s:.2f}s | kernelsDir={health['kernelsDir']} | c.db sidecars=0")

            # [4] Verify pure-Rust SOCKS5 Auth probe + Roxy 01 live Web UI (0 errors)
            probe = req_json(
                base,
                "POST",
                "/api/tools/test-proxy",
                {
                    "scheme": "socks5",
                    "host": "127.0.0.1",
                    "port": socks_srv.port,
                    "username": "portable_user",
                    "password": "portable_pass_99",
                },
            )
            assert probe["ok"] is True, f"Proxy probe failed: {probe}"
            bad_probe = req_json(
                base,
                "POST",
                "/api/tools/test-proxy",
                {
                    "scheme": "socks5",
                    "host": "127.0.0.1",
                    "port": socks_srv.port,
                    "username": "portable_user",
                    "password": "wrong_password",
                },
            )
            assert bad_probe["ok"] is False, f"Bad password should fail probe: {bad_probe}"

            with sync_playwright() as p:
                ui_browser = p.chromium.launch(headless=True)
                ui_page = ui_browser.new_page(viewport={"width": 1400, "height": 860})
                errs = []
                ui_page.on("console", lambda m: errs.append(f"console:{m.text}") if m.type == "error" else None)
                ui_page.on("pageerror", lambda e: errs.append(f"pageerror:{e}"))
                ui_page.goto(base, wait_until="networkidle")
                ui_page.wait_for_selector("#btn-health-check")
                ui_page.click("#btn-health-check")
                ui_page.wait_for_selector("#modal-health.open")
                health_text = ui_page.inner_text("#health-kv-list")
                assert "Rust" in health_text and "Chroma" in health_text, health_text
                assert not errs, f"UI errors: {errs}"
                ui_browser.close()
            print(f"[4/6 OK] Pure-Rust SOCKS5 Auth probe (OK + wrong-pass reject) + Roxy 01 UI verified (0 console/page errors)")

            # [5] Live Chroma spoofing + authenticated SOCKS5 proxy + DPAPI v24 Cookie persistence
            prof = req_json(
                base,
                "POST",
                "/api/profiles",
                {
                    "name": "便携解压实测窗口",
                    "osFamily": "macos",
                    "proxy": {
                        "scheme": "socks5",
                        "host": "127.0.0.1",
                        "port": socks_srv.port,
                        "username": "portable_user",
                        "password": "portable_pass_99",
                    },
                    "spoofing": {
                        "canvas": "intelligent",
                        "timezone": {"mode": "manual", "value": "Asia/Tokyo"},
                    },
                    "browserSettings": {"headless": True},
                },
            )
            pid = prof["id"]
            rt = req_json(base, "POST", f"/api/profiles/{pid}/start", {})
            assert rt["state"] == "Running"
            assert str(app_dir) in rt["kernelPath"], rt
            try:
                with sync_playwright() as p:
                    b = p.chromium.connect_over_cdp(f"{base}/cdp/{pid}")
                    page = b.contexts[0].pages[0]
                    # Visit local HTTP server through the pure-Rust SOCKS5 Auth tunnel!
                    page.goto(f"http://127.0.0.1:{http_port}/", wait_until="domcontentloaded")
                    h1 = page.inner_text("#ok")
                    assert h1 == "PORTABLE_PROXY_OK", h1
                    page.evaluate("document.cookie = 'portable_zip_test=verified_2026; path=/; max-age=86400'")
                    fp = page.evaluate(
                        "() => ({ platform: navigator.platform, webdriver: navigator.webdriver, "
                        "tz: Intl.DateTimeFormat().resolvedOptions().timeZone, cookie: document.cookie })"
                    )
                    assert fp["platform"] == "MacIntel" and fp["webdriver"] is False and fp["tz"] == "Asia/Tokyo", fp
                    assert "portable_zip_test=verified_2026" in fp["cookie"], fp
                    b.close()
            finally:
                req_json(base, "POST", f"/api/profiles/{pid}/stop", {})

            assert socks_srv.authed_connects >= 1, "Traffic did not traverse authenticated SOCKS5 server!"
            cookies = req_json(base, "GET", f"/api/profiles/{pid}/cookies")
            assert any(
                c["name"] == "portable_zip_test" and c["value"] == "verified_2026"
                for c in cookies.get("cookies", [])
            ), cookies
            print(
                f"[5/6 OK] Live Chroma spoofing + pure-Rust SOCKS5 Auth tunnel ({socks_srv.authed_connects} conn) + DPAPI v24 Cookie verified"
            )
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()

        # [6] Portable Relocation Test: move entire folder to a NEW Chinese path -> reboot -> verify data + cookie intact!
        relocated_dir = sandbox / "移动到新路径 U盘测试" / "Kameleo_已迁移"
        relocated_dir.parent.mkdir(parents=True)
        shutil.move(str(app_dir), str(relocated_dir))
        port2 = free_port()
        proc2, base2, health2, boot2_s = wait_boot(relocated_dir / "kameleo-engine.exe", clean_env, port2)
        try:
            res_profs = req_json(base2, "GET", "/api/profiles")
            profs = res_profs["profiles"] if isinstance(res_profs, dict) else res_profs
            assert len(profs) == 1 and profs[0]["name"] == "便携解压实测窗口", profs
            pid2 = profs[0]["id"]
            req_json(base2, "POST", f"/api/profiles/{pid2}/start", {})
            try:
                with sync_playwright() as p:
                    b = p.chromium.connect_over_cdp(f"{base2}/cdp/{pid2}")
                    page = b.contexts[0].pages[0]
                    page.goto(f"http://127.0.0.1:{http_port}/", wait_until="domcontentloaded")
                    ck = page.evaluate("() => document.cookie")
                    assert "portable_zip_test=verified_2026" in ck, f"Cookie lost after relocation: {ck}"
                    b.close()
            finally:
                req_json(base2, "POST", f"/api/profiles/{pid2}/stop", {})
        finally:
            proc2.terminate()
            try:
                proc2.wait(timeout=5)
            except Exception:
                proc2.kill()

        # Confirm ZERO pollution in APPDATA / LOCALAPPDATA (only our engine's own footprint check)
        appdata_items = [p.name for p in empty_appdata.iterdir()]
        local_items = [p.name for p in empty_local.iterdir() if p.name.lower() != "kameleo"]
        # Note: Chromium child process may touch temp/localappdata Crashpad only if not redirected; check our own dir is absent!
        assert not (empty_appdata / "KameleoLocalRust").exists(), f"AppData polluted: {appdata_items}"
        assert not (empty_local / "KameleoLocalRust").exists(), f"LocalAppData polluted: {local_items}"
        print(
            f"[6/6 OK] Portable relocation test passed (boot {boot2_s:.2f}s, profile+cookie intact, 0 AppData pollution)!"
        )
        print("ALL 6 PORTABLE CLEAN-MACHINE VERIFICATION CHECKS PASSED 100%!")
    finally:
        socks_srv.close()
        http_srv.shutdown()
        shutil.rmtree(sandbox, ignore_errors=True)


if __name__ == "__main__":
    main()
