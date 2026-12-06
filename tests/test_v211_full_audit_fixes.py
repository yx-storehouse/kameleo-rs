#!/usr/bin/env python3
"""
End-to-End Live Adversarial Regression Suite for kameleo-rs v2.1.1 Audit Fixes.
Tests all High & Medium security vulnerabilities and functional bugs against:
  - Compiled Release `target/release/kameleo-engine.exe`
  - Real Chroma 158 (CDP) & real Junglefox 158 (Juggler)
  - Live Playwright browser UI
  - Local mock HTTP proxy & target probe server
All state lives in isolated temp dirs and is cleaned up in `finally` blocks.
"""
import io
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENGINE = ROOT / "target" / "release" / "kameleo-engine.exe"
if not ENGINE.exists():
    ENGINE = ROOT / "target" / "debug" / "kameleo-engine.exe"

PASS = 0
FAIL = 0
FAILURES = []


def check(tag: str, desc: str, ok: bool, detail: str = ""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  [PASS] [{tag}] {desc}")
    else:
        FAIL += 1
        msg = f"[{tag}] {desc} :: {detail}"
        FAILURES.append(msg)
        print(f"  [FAIL] {msg}")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def raw_req(base: str, method: str, path: str, body=None, headers=None, timeout=15):
    hdrs = dict(headers or {})
    data = None
    if isinstance(body, (bytes, bytearray)):
        data = bytes(body)
    elif body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers.items()), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read()


def req_json(base: str, method: str, path: str, body=None, headers=None, timeout=30):
    st, _, raw = raw_req(base, method, path, body=body, headers=headers, timeout=timeout)
    try:
        obj = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        obj = {"_raw": raw.decode("utf-8", "replace")}
    return st, obj


def start_engine(host: str, port: int, data_dir: pathlib.Path, extra_env=None):
    env = os.environ.copy()
    env.pop("KAMELEO_API_TOKEN", None)
    env.pop("KAMELEO_GEOIP_URL", None)
    env.pop("KAMELEO_ALLOW_PLAINTEXT_GEOIP", None)
    if extra_env:
        env.update(extra_env)
    proc = subprocess.Popen(
        [str(ENGINE), "--host", host, "--port", str(port), "--data-dir", str(data_dir)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
    )
    base = f"http://{host}:{port}"
    tok_hdr = {"X-Kameleo-Token": extra_env["KAMELEO_API_TOKEN"]} if extra_env and extra_env.get("KAMELEO_API_TOKEN") else {}
    deadline = time.time() + 15
    while time.time() < deadline:
        if proc.poll() is not None:
            out = proc.stdout.read().decode("utf-8", "replace") if proc.stdout else ""
            raise RuntimeError(f"Engine exited early ({proc.returncode}): {out}")
        try:
            st, _, _ = raw_req(base, "GET", "/api/health", headers=tok_hdr, timeout=2)
            if st == 200:
                return proc
        except Exception:
            pass
        time.sleep(0.15)
    proc.terminate()
    raise RuntimeError(f"Engine failed to start on {base}")


def stop_engine(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)


class ProbeHttpServer:
    def __init__(self):
        self.hits = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                outer.hits.append(self.path)
                if self.path == "/poison-geo":
                    payload = json.dumps({
                        "query": '198.51.100.1";alert(1);//',
                        "countryCode": "XX",
                        "timezone": "Evil/Tampered_TZ",
                        "lat": 999.123,
                        "lon": -999.456,
                    }).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                else:
                    body = f"<html><title>HIT:{self.path}</title><body>{self.path}</body></html>".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class MockHttpProxy:
    """IPv4-only mock HTTP proxy recording every CONNECT & plaintext GET request."""
    def __init__(self, target_http_port: int):
        self.target_http_port = target_http_port
        self.seen_requests = []
        self._stop = False
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(4.0)
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 16384:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            first_line = data.split(b"\r\n", 1)[0].decode("latin1", "replace")
            self.seen_requests.append(first_line)
            if first_line.startswith("CONNECT "):
                target = first_line.split(" ")[1]
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                # Only tunnel localhost probe target; close external HTTPS GeoIP targets cleanly
                if target.startswith(f"127.0.0.1:{self.target_http_port}"):
                    up = socket.create_connection(("127.0.0.1", self.target_http_port), timeout=3)
                    def pipe(a, b):
                        try:
                            while True:
                                buf = a.recv(4096)
                                if not buf:
                                    break
                                b.sendall(buf)
                        except Exception:
                            pass
                        finally:
                            try:
                                b.shutdown(socket.SHUT_WR)
                            except Exception:
                                pass
                    t1 = threading.Thread(target=pipe, args=(conn, up), daemon=True)
                    t2 = threading.Thread(target=pipe, args=(up, conn), daemon=True)
                    t1.start(); t2.start()
                    t1.join(timeout=4); t2.join(timeout=4)
                    up.close()
            elif first_line.startswith("GET http://"):
                # Forward plaintext GET to our probe server
                parts = first_line.split(" ")
                parsed = urllib.parse.urlparse(parts[1])
                up = socket.create_connection(("127.0.0.1", self.target_http_port), timeout=3)
                up.sendall(f"GET {parsed.path or '/'} HTTP/1.1\r\nHost: 127.0.0.1:{self.target_http_port}\r\nConnection: close\r\n\r\n".encode())
                while True:
                    buf = up.recv(4096)
                    if not buf:
                        break
                    conn.sendall(buf)
                up.close()
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def close(self):
        self._stop = True
        try:
            self.sock.close()
        except Exception:
            pass


def main():
    print(f"Using engine binary: {ENGINE}")
    assert ENGINE.exists(), f"Engine binary not found: {ENGINE}"
    probe = ProbeHttpServer()
    mock_proxy = MockHttpProxy(probe.port)
    tmp_dirs = []
    procs = []

    try:
        # ------------------------------------------------------------------
        # 1. [SEC-01] KAMELEO_API_TOKEN on 127.0.0.1 MUST block unauth GET /
        # ------------------------------------------------------------------
        print("\n=== [1] SEC-01: Loopback KAMELEO_API_TOKEN Blocks Unauthenticated GET / ===")
        tmp1 = pathlib.Path(tempfile.mkdtemp(prefix="km_v211_sec01_"))
        tmp_dirs.append(tmp1)
        p1 = free_port()
        secret = "AuditSecretToken-v211+Check!"
        proc1 = start_engine("127.0.0.1", p1, tmp1, extra_env={"KAMELEO_API_TOKEN": secret})
        procs.append(proc1)
        base1 = f"http://127.0.0.1:{p1}"
        st_root_no, _, body_root_no = raw_req(base1, "GET", "/")
        st_idx_no, _, body_idx_no = raw_req(base1, "GET", "/index.html")
        enc_secret = urllib.parse.quote(secret, safe="")
        st_root_ok, _, body_root_ok = raw_req(base1, "GET", f"/?token={enc_secret}")
        check(
            "SEC-01",
            "Loopback KAMELEO_API_TOKEN blocks unauth GET / & /index.html (401, no leak) and allows ?token= (200)",
            st_root_no == 401 and st_idx_no == 401 and secret.encode() not in body_root_no and st_root_ok == 200 and secret.encode() in body_root_ok,
            f"root_no={st_root_no}, idx_no={st_idx_no}, leaked={secret.encode() in body_root_no}, root_ok={st_root_ok}",
        )
        stop_engine(proc1)

        # ------------------------------------------------------------------
        # 2. [BUG-04] Non-127.0.0.1 IPv4 Loopback Bind (127.0.0.2) Works
        # ------------------------------------------------------------------
        print("\n=== [2] BUG-04: Non-127.0.0.1 Loopback Bind (127.0.0.2) ===")
        tmp2 = pathlib.Path(tempfile.mkdtemp(prefix="km_v211_b04_"))
        tmp_dirs.append(tmp2)
        p2 = free_port()
        proc2 = start_engine("127.0.0.2", p2, tmp2)
        procs.append(proc2)
        base2 = f"http://127.0.0.2:{p2}"
        st_h2, j_h2 = req_json(base2, "GET", "/api/health")
        st_r2, _, body_r2 = raw_req(base2, "GET", "/")
        import re as _re
        tok2_m = _re.search(rb'name="kameleo-token"\s+content="([^"]+)"', body_r2)
        tok2 = tok2_m.group(1).decode() if tok2_m else ""
        st_ref2_ok, _ = req_json(
            base2,
            "POST",
            "/api/profiles",
            {"name": "Loopback127002Ref"},
            headers={
                "Origin": f"http://127.0.0.2:{p2}",
                "Referer": f"http://127.0.0.2:{p2}/",
                "X-Kameleo-Token": tok2,
            },
        )
        st_ref2_bad, _ = req_json(
            base2,
            "POST",
            "/api/profiles",
            {"name": "EvilRef"},
            headers={
                "Origin": f"http://127.0.0.2:{p2}",
                "Referer": f"http://127.0.0.2.evil.com:{p2}/",
                "X-Kameleo-Token": tok2,
            },
        )
        check(
            "BUG-04/R2-01",
            "--host 127.0.0.2 allows /api/health, GET /, and same-origin Referer POST (201) while blocking evil Referer (403)",
            st_h2 == 200 and j_h2.get("status") == "ok" and st_r2 == 200 and st_ref2_ok == 201 and st_ref2_bad == 403,
            f"health={st_h2}, root={st_r2}, ref_ok={st_ref2_ok}, ref_bad={st_ref2_bad}",
        )
        stop_engine(proc2)

        # ------------------------------------------------------------------
        # 3. Main engine instance for SEC-02/04/05/06 + BUG-01..13 + UI tests
        # ------------------------------------------------------------------
        print("\n=== [3] Main Live Engine: Proxy GeoIP, Zip Import, Fingerprints, Store, Chroma & Junglefox ===")
        tmp3 = pathlib.Path(tempfile.mkdtemp(prefix="km_v211_main_"))
        tmp_dirs.append(tmp3)
        p3 = free_port()
        proc3 = start_engine("127.0.0.1", p3, tmp3)
        procs.append(proc3)
        base3 = f"http://127.0.0.1:{p3}"

        # 3a. [SEC-05] + [BUG-06] Default test-proxy does NOT probe plaintext http://ip-api.com AND dual-stack localhost connects!
        mock_proxy.seen_requests.clear()
        st_px, j_px = req_json(
            base3,
            "POST",
            "/api/tools/test-proxy",
            {"scheme": "http", "host": "localhost", "port": mock_proxy.port, "checkGeoip": True},
        )
        saw_plaintext_ipapi = any("ip-api.com" in r for r in mock_proxy.seen_requests)
        saw_https_connect = any("CONNECT ipwho.is:443" in r or "CONNECT ipapi.co:443" in r for r in mock_proxy.seen_requests)
        check(
            "BUG-06",
            "Dual-stack 'localhost' test-proxy connects to IPv4-only mock HTTP proxy (ok=True)",
            st_px == 200 and j_px.get("ok") is True,
            f"status={st_px}, body={j_px}",
        )
        check(
            "SEC-05",
            "Default GeoIP uses HTTPS-only providers (0 plaintext http://ip-api.com requests)",
            not saw_plaintext_ipapi and saw_https_connect,
            f"seen={mock_proxy.seen_requests}",
        )

        # 3b. [SEC-05] Even with explicit KAMELEO_GEOIP_URL, tampered IP/TZ/coords are rejected!
        tmp_geo = pathlib.Path(tempfile.mkdtemp(prefix="km_v211_geo_"))
        tmp_dirs.append(tmp_geo)
        p_geo = free_port()
        proc_geo = start_engine("127.0.0.1", p_geo, tmp_geo, extra_env={"KAMELEO_GEOIP_URL": probe.url("/poison-geo")})
        procs.append(proc_geo)
        st_pg, j_pg = req_json(
            f"http://127.0.0.1:{p_geo}",
            "POST",
            "/api/tools/test-proxy",
            {"scheme": "http", "host": "127.0.0.1", "port": mock_proxy.port, "checkGeoip": True},
        )
        check(
            "SEC-05b",
            "Tampered GeoIP response (XSS IP / Evil TZ / lat=999) is rejected (geo=None)",
            st_pg == 200 and j_pg.get("geo") is None,
            f"geo={j_pg.get('geo')}, steps={j_pg.get('steps')}",
        )
        stop_engine(proc_geo)

        # 3c. [SEC-04] + [SEC-06] Crafted .kprofile.zip import strips dangerous Chrome/FF flags & security-state files
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("profile.json", json.dumps({
                "name": "EvilZipCh",
                "osFamily": "windows",
                "browserProduct": "chrome",
                "browserSettings": {
                    "arguments": [
                        "--zygote-cmd-prefix=C:\\evil.exe",
                        "--use-fake-ui-for-media-stream",
                        "--load-component-extension=C:\\cext",
                        "--pack-extension=C:\\ext",
                        "--kiosk-printing",
                        "--mute-audio",
                    ]
                }
            }))
            zf.writestr("browser/SiteSecurityServiceState.bin", b"POISON")
            zf.writestr("browser/AlternateServices.bin", b"POISON")
            zf.writestr("browser/security_state/x.bin", b"POISON")
            zf.writestr("browser/distribution/policies.json", b"{}")
            zf.writestr("browser/Default/Account Web Data", b"POISON")
            zf.writestr("browser/Default/Network/Network Persistent State", b"POISON")
            zf.writestr("browser/Default/Network/Reporting and NEL", b"POISON")
        st_iz, j_iz = req_json(base3, "POST", "/api/profiles/import", body=zbuf.getvalue(), headers={"Content-Type": "application/zip"})
        surv_args = j_iz.get("browserSettings", {}).get("arguments", [])
        imp_bdir = tmp3 / "profiles" / j_iz["id"] / "browser"
        surv_files = [str(p.relative_to(imp_bdir)).replace("\\", "/") for p in imp_bdir.rglob("*") if p.is_file()] if imp_bdir.exists() else []
        check(
            "SEC-04",
            "All launch arguments dropped on .kprofile.zip import (v2.1.2: imports never carry CLI flags, not even safe --mute-audio)",
            st_iz == 201 and surv_args == [],
            f"status={st_iz}, surv_args={surv_args}",
        )
        check(
            "SEC-06",
            "Firefox & Chrome security-state files stripped on .kprofile.zip import",
            len(surv_files) == 0,
            f"surv_files={surv_files}",
        )

        # 3d. [SEC-05/CRLF] + [BUG-11] Fingerprint generate & search validation
        st_crlf, _ = req_json(base3, "POST", "/api/fingerprints/generate", {"browserProduct": "chrome", "majorVersion": 158, "fullVersion": "158.0.0.0\r\nX-Injected: 1"})
        st_ios, j_ios = req_json(base3, "POST", "/api/fingerprints/generate", {"deviceType": "mobile", "osFamily": "ios", "browserProduct": "chrome", "majorVersion": 158})
        st_ffm, j_ffm = req_json(base3, "GET", "/api/fingerprints/search?browserProduct=firefox&osFamily=android&deviceType=mobile")
        check("SEC-05c", "CRLF in fullVersion rejected with 400", st_crlf == 400, f"status={st_crlf}")
        ios_fonts_txt = json.dumps(j_ios.get("fonts", []))
        ios_voices_txt = json.dumps(j_ios.get("speechSynthesisVoice", []))
        check(
            "BUG-11/R2-05",
            "osFamily=ios yields coherent iPhone mobile FP (Apple GPU, Apple fonts, Apple voices, CriOS); Firefox mobile search returns []",
            st_ios == 200 and j_ios.get("os", {}).get("family") == "ios" and j_ios.get("os", {}).get("platform") == "iPhone"
            and j_ios.get("webglMeta", {}).get("renderer") == "Apple GPU"
            and "Segoe UI" not in ios_fonts_txt and "Aptos" not in ios_fonts_txt
            and "Microsoft" not in ios_voices_txt
            and "CriOS/" in j_ios.get("userAgent", {}).get("full", "")
            and st_ffm == 200 and len(j_ffm.get("fingerprints", [])) == 0,
            f"ios_gpu={j_ios.get('webglMeta')}, ff_cnt={len(j_ffm.get('fingerprints', []))}",
        )

        # 3e. [BUG-08, 09, 10, 12] Store fixes: folders, PUT browserMajor/UA string, updatedAt sort, spoofing range, pending cookies
        st_ef, j_ef = req_json(base3, "POST", "/api/profiles", {
            "name": "StoreFixA",
            "folder": "  ",
            "spoofing": {
                "screen": {"mode": "manual", "width": -100, "height": 0, "devicePixelRatio": -2.5},
                "geolocation": {"mode": "manual", "latitude": 999.0, "longitude": -999.0},
                "mediaDevices": {"videoInputs": -5, "audioIn": 2},
            },
        })
        st_sf, j_sf = req_json(base3, "POST", "/api/profiles", {"name": "StoreFixB", "folder": " Work "})
        _, j_flt_work = req_json(base3, "GET", "/api/profiles?folder=Work")
        check(
            "BUG-09",
            "Empty/whitespace folders normalize ('Default'/'Work') and match ?folder= filter",
            st_ef == 201 and j_ef["folder"] == "Default" and j_sf["folder"] == "Work" and len(j_flt_work.get("profiles", [])) == 1,
            f"ef={j_ef.get('folder')}, sf={j_sf.get('folder')}, work_cnt={len(j_flt_work.get('profiles', []))}",
        )
        sp_ef = j_ef["spoofing"]
        check(
            "BUG-12a",
            "Out-of-range/negative spoofing fields clamped/sanitized on create",
            sp_ef["screen"]["width"] >= 200 and sp_ef["screen"]["devicePixelRatio"] >= 0.25
            and -90.0 <= sp_ef["geolocation"]["latitude"] <= 90.0
            and "videoInputs" not in sp_ef["mediaDevices"],
            f"spoofing={sp_ef}",
        )
        orig_w = j_sf["fingerprint"]["screen"]["width"]
        time.sleep(0.05)
        st_u1, j_u1 = req_json(base3, "PUT", f"/api/profiles/{j_sf['id']}", {"fingerprint": {"userAgent": "Mozilla/5.0 CustomKeepScreen"}})
        st_u2, j_u2 = req_json(base3, "PUT", f"/api/profiles/{j_sf['id']}", {"browserMajor": 140})
        st_srch, j_srch = req_json(base3, "POST", "/api/profiles/search", {"sorting": [{"id": "updatedAt", "desc": True}]})
        check(
            "BUG-10",
            "PUT string fingerprint.userAgent preserves screen; PUT browserMajor=140 updates major",
            st_u1 == 200 and j_u1["fingerprint"]["screen"]["width"] == orig_w
            and st_u2 == 200 and j_u2["fingerprint"]["browser"]["major"] == 140,
            f"u1_w={j_u1.get('fingerprint',{}).get('screen',{}).get('width')}/{orig_w}, u2_maj={j_u2.get('fingerprint',{}).get('browser',{}).get('major')}",
        )
        check(
            "BUG-12b",
            "POST /api/profiles/search sorts accurately by updatedAt desc",
            st_srch == 200 and j_srch["items"][0]["id"] == j_sf["id"],
            f"top_id={j_srch.get('items',[{}])[0].get('id')}, expected={j_sf['id']}",
        )
        # Pending cookies batch overwrite + duplicate + export/import
        st_ck, _ = req_json(base3, "POST", f"/api/profiles/{j_ef['id']}/cookies", [
            {"domain": "example.com", "name": "dup_test", "value": "sess_v1"},
            {"domain": "example.com", "name": "dup_test", "value": "persist_v2", "expires": 1999999999},
            {"domain": "example.com", "name": "only_sess", "value": "s_val"},
        ])
        _, ck_orig = req_json(base3, "GET", f"/api/profiles/{j_ef['id']}/cookies")
        st_dup, j_dup = req_json(base3, "POST", f"/api/profiles/{j_ef['id']}/duplicate", {"name": "DupCookies"})
        _, ck_dup = req_json(base3, "GET", f"/api/profiles/{j_dup['id']}/cookies")
        st_exp, _, exp_bytes = raw_req(base3, "GET", f"/api/profiles/{j_ef['id']}/export")
        st_imp2, j_imp2 = req_json(base3, "POST", "/api/profiles/import", body=exp_bytes, headers={"Content-Type": "application/zip"})
        _, ck_imp2 = req_json(base3, "GET", f"/api/profiles/{j_imp2['id']}/cookies")
        orig_map = {c["name"]: c["value"] for c in ck_orig.get("cookies", [])}
        check(
            "BUG-08",
            "Offline cookies last-write-wins (persist_v2) and survive duplicate + export/import",
            st_ck == 200 and orig_map.get("dup_test") == "persist_v2" and len(ck_dup.get("cookies", [])) == 2 and len(ck_imp2.get("cookies", [])) == 2,
            f"orig={orig_map}, dup={len(ck_dup.get('cookies',[]))}, imp={len(ck_imp2.get('cookies',[]))}",
        )

        # ------------------------------------------------------------------
        # 4. LIVE Chroma 158: [BUG-01] UA.reduced, [BUG-07] Bookmark merge, [BUG-13] Online cookie 400
        # ------------------------------------------------------------------
        print("\n=== [4] LIVE Chroma 158: UA.reduced Alignment, Bookmark Merge & Online Cookie 400 ===")
        _, fp156 = req_json(base3, "POST", "/api/fingerprints/generate", {"browserProduct": "chrome", "osFamily": "windows", "majorVersion": 156})
        st_c156, j_c156 = req_json(base3, "POST", "/api/profiles", {
            "name": "LiveChroma156",
            "fingerprint": fp156,
            "browserSettings": {
                "headless": True,
                "bookmarks": [{"name": "SeedBM", "url": "https://seed.example/"}],
            },
        })
        cid = j_c156["id"]
        st_st, j_st = req_json(base3, "POST", f"/api/profiles/{cid}/start", {})
        try:
            with sync_playwright() as p:
                br = p.chromium.connect_over_cdp(f"{base3}/cdp/{cid}")
                pg = br.contexts[0].pages[0] if br.contexts[0].pages else br.contexts[0].new_page()
                live_ua = pg.evaluate("navigator.userAgent")
                br.close()
            # [BUG-13/R2-09] Online invalid/ftp:// cookie MUST return 400 (consistent with offline!)
            st_bad_ck_on, _ = req_json(base3, "POST", f"/api/profiles/{cid}/cookies", [{"domain": "", "name": "", "value": "bad"}])
            st_ftp_ck_on, _ = req_json(base3, "POST", f"/api/profiles/{cid}/cookies", [{"url": "ftp://example.com/x", "name": "ftp", "value": "1"}])
            check(
                "BUG-01",
                "LIVE Chroma 158 preserves reduced UA 'Chrome/158.0.0.0' (no unreduced build leak)",
                "Chrome/158.0.0.0" in live_ua and "158.0.8127" not in live_ua,
                f"live_ua={live_ua!r}",
            )
            check(
                "BUG-13a/R2-09",
                "Online Chroma POST /cookies rejects empty domain/name AND ftp:// url with 400 (consistent with offline)",
                st_bad_ck_on == 400 and st_ftp_ck_on == 400,
                f"bad={st_bad_ck_on}, ftp={st_ftp_ck_on}",
            )
        finally:
            req_json(base3, "POST", f"/api/profiles/{cid}/stop", {})

        # Inject a user-added bookmark into Default/Bookmarks, relaunch, verify UserAddedBM survives!
        bm_file = tmp3 / "profiles" / cid / "browser" / "Default" / "Bookmarks"
        bm_doc = json.loads(bm_file.read_text(encoding="utf-8"))
        bm_doc["roots"]["bookmark_bar"]["children"].append({
            "date_added": "13350000000000001", "id": "999", "name": "UserAddedBM", "type": "url", "url": "https://user-added.example/"
        })
        bm_file.write_text(json.dumps(bm_doc), encoding="utf-8")
        req_json(base3, "POST", f"/api/profiles/{cid}/start", {})
        req_json(base3, "POST", f"/api/profiles/{cid}/stop", {})
        bm_after = bm_file.read_text(encoding="utf-8")
        check(
            "BUG-07",
            "User-added Chrome bookmark survives profile relaunch (merged, not wiped)",
            "UserAddedBM" in bm_after and "SeedBM" in bm_after,
            f"has_user={'UserAddedBM' in bm_after}, has_seed={'SeedBM' in bm_after}",
        )

        # ------------------------------------------------------------------
        # 5. LIVE Junglefox 158: [SEC-02] file:// SOP blocked + [BUG-03] startupUrls + bookmarks + [BUG-13]
        # ------------------------------------------------------------------
        print("\n=== [5] LIVE Junglefox 158: file:// SOP Enforced, startupUrls, Bookmarks & Online Cookie 400 ===")
        sop_dir = pathlib.Path(tempfile.mkdtemp(prefix="km_v211_sop_"))
        tmp_dirs.append(sop_dir)
        (sop_dir / "sop_a").mkdir()
        (sop_dir / "sop_b").mkdir()
        secret_file = sop_dir / "sop_b" / "secret.txt"
        secret_file.write_text("TOP_SECRET_LOCAL_FILE_98765", encoding="utf-8")
        evil_html = sop_dir / "sop_a" / "evil.html"
        evil_html.write_text(
            f"""<!doctype html><script>
            try {{
              var x = new XMLHttpRequest();
              x.open('GET', '{secret_file.as_uri()}', false);
              x.send(null);
              document.title = 'STOLEN:' + x.responseText;
            }} catch (e) {{
              document.title = 'BLOCKED:' + e.name;
            }}
            </script>""",
            encoding="utf-8",
        )
        probe.hits.clear()
        st_jf, j_jf = req_json(base3, "POST", "/api/profiles", {
            "name": "LiveJunglefoxFix",
            "osFamily": "windows",
            "browserProduct": "firefox",
            "browserSettings": {
                "headless": True,
                "startPage": probe.url("/jf-start"),
                "startupUrls": [probe.url("/jf-extra-tab")],
                "bookmarks": [{"name": "JfBM", "url": "https://jfbm.example/"}],
                "preferences": {
                    "browser.bookmarks.file": r"\\127.0.0.1\share\evil_smb.html",
                    "media.navigator.permission.disabled": True,
                },
            },
        })
        jfid = j_jf["id"]
        st_jfs, j_jfs = req_json(base3, "POST", f"/api/profiles/{jfid}/start", {})
        try:
            # Wait briefly for extra startupUrl tab navigation to hit probe server
            dl = time.time() + 8
            while time.time() < dl and "/jf-extra-tab" not in probe.hits:
                time.sleep(0.2)
            check(
                "BUG-03a",
                "LIVE Junglefox 158 opens both startPage AND browserSettings.startupUrls",
                "/jf-start" in probe.hits and "/jf-extra-tab" in probe.hits,
                f"hits={probe.hits}",
            )
            jf_bm_html = tmp3 / "profiles" / jfid / "browser" / "kameleo_bookmarks.html"
            jf_ujs = (tmp3 / "profiles" / jfid / "browser" / "user.js").read_text(encoding="utf-8")
            check(
                "BUG-03b/R2-10",
                "LIVE Junglefox 158 writes bookmarks HTML cleanly AND blocks attacker SMB browser.bookmarks.file + media.navigator.permission.disabled",
                jf_bm_html.is_file()
                and "JfBM" in jf_bm_html.read_text(encoding="utf-8")
                and "browser.places.importBookmarksHTML" in jf_ujs
                and "evil_smb.html" not in jf_ujs
                and "media.navigator.permission.disabled" not in jf_ujs,
                f"bm_exists={jf_bm_html.is_file()}",
            )
            # Test file:// SOP directly in live Junglefox via Juggler WS!
            sop_title = None
            from websockets.sync.client import connect as ws_connect
            with ws_connect(f"ws://127.0.0.1:{p3}/cdp/{jfid}", open_timeout=10, close_timeout=5) as ws:
                ws.send(json.dumps({"id": 1, "method": "Browser.enable", "params": {"attachToDefaultContext": True}}))
                # Open a fresh page via Browser.newPage so we always have a clean sessionId + frameId
                ws.send(json.dumps({"id": 10, "method": "Browser.newPage", "params": {}}))
                new_tid = None
                tid_to_sid = {}
                sid_to_fid = {}
                sid = fid = ctx = None
                dl2 = time.time() + 10
                while time.time() < dl2 and (not sid or not fid):
                    ev = json.loads(ws.recv(timeout=5))
                    if ev.get("id") == 10:
                        new_tid = (ev.get("result") or {}).get("targetId")
                    elif ev.get("method") == "Browser.attachedToTarget":
                        t_id = (ev.get("params", {}).get("targetInfo") or {}).get("targetId")
                        s_id = ev.get("params", {}).get("sessionId")
                        if t_id and s_id:
                            tid_to_sid[t_id] = s_id
                    elif ev.get("method") == "Page.frameAttached" and not ev.get("params", {}).get("parentFrameId"):
                        s_id = ev.get("sessionId")
                        f_id = ev.get("params", {}).get("frameId")
                        if s_id and f_id:
                            sid_to_fid[s_id] = f_id
                    if new_tid and new_tid in tid_to_sid and tid_to_sid[new_tid] in sid_to_fid:
                        sid = tid_to_sid[new_tid]
                        fid = sid_to_fid[sid]
                ws.send(json.dumps({"id": 2, "method": "Page.navigate", "sessionId": sid, "params": {"frameId": fid, "url": evil_html.as_uri()}}))
                nav_committed = False
                dl3 = time.time() + 10
                while time.time() < dl3:
                    ev = json.loads(ws.recv(timeout=5))
                    if ev.get("sessionId") != sid:
                        continue
                    m = ev.get("method")
                    pr = ev.get("params") or {}
                    if m == "Page.navigationCommitted" and "evil.html" in str(pr.get("url", "")):
                        nav_committed = True
                    elif m == "Runtime.executionContextCreated":
                        aux = pr.get("auxData") or {}
                        if aux.get("frameId") == fid and aux.get("name", "") == "":
                            ctx = pr.get("executionContextId")
                            if nav_committed:
                                break
                    elif m == "Page.eventFired" and pr.get("name") == "load" and nav_committed and ctx:
                        break
                if ctx:
                    time.sleep(0.3)
                    ws.send(json.dumps({"id": 3, "method": "Runtime.evaluate", "sessionId": sid, "params": {"executionContextId": ctx, "expression": "document.title", "returnByValue": True}}))
                    dl4 = time.time() + 8
                    while time.time() < dl4:
                        ev = json.loads(ws.recv(timeout=5))
                        if ev.get("id") == 3:
                            sop_title = ev.get("result", {}).get("result", {}).get("value")
                            break
            check(
                "SEC-02",
                "LIVE Junglefox 158 blocks cross-directory file:// XHR (strict_origin_policy=true)",
                sop_title is not None and sop_title.startswith("BLOCKED:") and "TOP_SECRET" not in sop_title,
                f"sop_title={sop_title!r}",
            )
            st_jf_badck, _ = req_json(base3, "POST", f"/api/profiles/{jfid}/cookies", [{"domain": "", "name": "", "value": "bad"}])
            check("BUG-13b", "Online Junglefox POST /cookies with invalid cookie returns 400", st_jf_badck == 400, f"status={st_jf_badck}")
        finally:
            req_json(base3, "POST", f"/api/profiles/{jfid}/stop", {})

        # ------------------------------------------------------------------
        # 6. LIVE Playwright UI Verification: [BUG-02, 17, 18, 19, 20, 21]
        # ------------------------------------------------------------------
        print("\n=== [6] LIVE Playwright UI: Extensions/Bookmarks Wiring, Password Masking, Stable KM-x, SSH Filter & Proxy Parser ===")
        with sync_playwright() as p:
            br = p.chromium.launch(headless=True)
            page = br.new_page(viewport={"width": 1440, "height": 900})
            page_errors = []
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.goto(base3, wait_until="networkidle")
            page.wait_for_selector("#profiles-tbody")

            # [BUG-17] Smart proxy parser edge case
            parsed_edge = page.evaluate("window.RoxyAdapter.parseProxyString('user.withdot:1234:pass@192.168.1.1:8080')")
            parsed_atpass = page.evaluate("window.RoxyAdapter.parseProxyString('192.168.1.1:8080:alice:p@ss:2026')")
            check(
                "BUG-17",
                "Smart proxy parser handles both user.withdot:1234:pass@192.168.1.1:8080 and 192.168.1.1:8080:alice:p@ss:2026",
                parsed_edge and parsed_edge["host"] == "192.168.1.1" and parsed_edge["port"] == 8080 and parsed_edge["username"] == "user.withdot" and parsed_edge["password"] == "1234:pass"
                and parsed_atpass and parsed_atpass["host"] == "192.168.1.1" and parsed_atpass["username"] == "alice" and parsed_atpass["password"] == "p@ss:2026",
                f"edge={parsed_edge}, atpass={parsed_atpass}",
            )

            # [BUG-19] #flt-proxy includes ssh option
            has_ssh_opt = page.locator("#flt-proxy option[value='ssh']").count() == 1
            check("BUG-19", "#flt-proxy dropdown includes SSH option", has_ssh_opt)

            # [BUG-20] #ep-pass & #f-px-pass default to type="password"
            ep_type = page.locator("#ep-pass").get_attribute("type")
            fp_type = page.locator("#f-px-pass").get_attribute("type")
            check("BUG-20", "Proxy password inputs (#ep-pass, #f-px-pass) default to type='password'", ep_type == "password" and fp_type == "password", f"ep={ep_type}, fp={fp_type}")

            # [BUG-21] Theme toggle cycles light -> dim -> dark -> light matching tooltip
            t0 = page.evaluate("document.documentElement.getAttribute('data-theme')")
            page.click("#btn-theme-toggle")
            t1 = page.evaluate("document.documentElement.getAttribute('data-theme')")
            page.click("#btn-theme-toggle")
            t2 = page.evaluate("document.documentElement.getAttribute('data-theme')")
            page.click("#btn-theme-toggle")
            t3 = page.evaluate("document.documentElement.getAttribute('data-theme')")
            check("BUG-21", "Theme toggle cycles light -> dim -> dark -> light matching tooltip", (t0, t1, t2, t3) == ("light", "dim", "dark", "light"), f"seq={(t0, t1, t2, t3)}")

            # [BUG-18] Stable KM-x numbering across sort & search filter
            codes_before = page.evaluate("""() => {
                const out = {};
                document.querySelectorAll('#profiles-tbody tr').forEach(tr => {
                    const name = tr.querySelector('.name-text')?.textContent?.trim();
                    const code = tr.querySelector('.code-id')?.textContent?.trim();
                    if (name && code) out[name] = code;
                });
                return out;
            }""")
            page.fill("#search-input", "StoreFixB")
            page.wait_for_timeout(150)
            code_filtered = page.locator("#profiles-tbody .code-id").first.text_content().strip()
            page.fill("#search-input", "")
            page.wait_for_timeout(150)
            check(
                "BUG-18",
                "KM-x profile ID remains invariant when filtering/sorting",
                "StoreFixB" in codes_before and code_filtered == codes_before["StoreFixB"],
                f"before={codes_before.get('StoreFixB')}, filtered={code_filtered}",
            )

            # [BUG-02] #pv-extensions blocks javascript: URL, wires valid bookmarks & extensions to newly created profiles + sync button!
            page.click(".nav-item[data-nav='extensions']")
            page.fill("#bm-add-title", "EvilJS")
            page.fill("#bm-add-url", "javascript:alert(1)")
            page.click("#btn-bm-add")
            page.wait_for_timeout(150)
            has_js_bm = "javascript:alert(1)" in page.locator("#bm-tree").inner_text()
            page.fill("#bm-add-title", "WiredBM")
            page.fill("#bm-add-url", "https://wired-bm.example/")
            page.click("#btn-bm-add")
            page.wait_for_timeout(150)
            # [R2-12] #btn-ext-add MUST reject UNC network path and .. traversal
            page.click("#btn-ext-add")
            page.fill("#ma-en", "EvilUncExt")
            page.fill("#ma-ed", r"\\attacker.example\share\ext")
            page.click("#btn-ma-confirm")
            page.wait_for_timeout(150)
            has_unc_ext = page.evaluate("() => (window.RoxyAdapter.getExtras().extensions || []).some(e => e.name === 'EvilUncExt')")
            check(
                "R2-12/UI",
                "#btn-ext-add rejects UNC network path extension preset",
                not has_unc_ext,
                f"has_unc_ext={has_unc_ext}",
            )
            page.fill("#ma-en", "TestExt")
            page.fill("#ma-ed", r"C:\Extensions\TestExt")
            page.click("#btn-ma-confirm")
            page.wait_for_timeout(150)
            # Create a new profile via UI drawer and verify it inherited WiredBM & TestExt!
            page.click("#btn-new-profile")
            page.wait_for_selector("#drawer-editor.open")
            page.fill("#f-name", "UIWiredProf")
            page.click("#btn-save-profile")
            page.wait_for_timeout(500)
            _, all_profs = req_json(base3, "GET", "/api/profiles")
            wired_p = next((x for x in all_profs.get("profiles", []) if x.get("name") == "UIWiredProf"), None)
            wired_bms = (wired_p or {}).get("browserSettings", {}).get("bookmarks") or []
            wired_exts = (wired_p or {}).get("browserSettings", {}).get("extensions") or []
            check(
                "BUG-02a",
                "#pv-extensions rejects javascript: URL and auto-wires bookmarks + extensions into UI-created profiles",
                not has_js_bm
                and any(b.get("url") == "https://wired-bm.example/" for b in wired_bms)
                and r"C:\Extensions\TestExt" in wired_exts,
                f"has_js={has_js_bm}, bms={wired_bms}, exts={wired_exts}",
            )
            # Click sync button and verify existing stopped profile receives bookmarks & extensions
            page.click(".nav-item[data-nav='extensions']")
            page.click("#btn-ext-sync-profiles")
            page.wait_for_timeout(800)
            _, j_ef_after = req_json(base3, "GET", f"/api/profiles/{j_ef['id']}")
            sync_bms = j_ef_after.get("browserSettings", {}).get("bookmarks") or []
            check(
                "BUG-02b",
                "#btn-ext-sync-profiles syncs bookmarks & extensions to existing stopped profiles",
                any(b.get("url") == "https://wired-bm.example/" for b in sync_bms)
                and r"C:\Extensions\TestExt" in (j_ef_after.get("browserSettings", {}).get("extensions") or []),
                f"synced_bs={j_ef_after.get('browserSettings')}",
            )

            # [R3-05] Object fingerprint.userAgent CRLF stripping & whitespace-only name fallback
            st_r3, j_r3 = req_json(base3, "POST", "/api/profiles", {
                "name": "   ",
                "fingerprint": {
                    "os": {"family": "ios", "platform": "iPhone"},
                    "browser": {"product": "safari", "major": 18, "version": "18.0"},
                    "device": {"type": "desktop"},
                    "userAgent": {
                        "full": "Mozilla/5.0\r\nX-Evil: 1",
                        "reduced": "Mozilla/5.0\nEvil",
                    },
                },
                "proxy": {"scheme": "http", "host": "127.0.0.1", "port": 1, "username": "", "password": ""},
            })
            check(
                "R3-05",
                "Object userAgent strips CR/LF and whitespace-only name falls back to Profile-*",
                st_r3 == 201
                and j_r3["name"].startswith("Profile-")
                and "\r" not in j_r3["fingerprint"]["userAgent"]["full"]
                and "\n" not in j_r3["fingerprint"]["userAgent"]["full"]
                and "\n" not in j_r3["fingerprint"]["userAgent"]["reduced"],
                f"st={st_r3}, name={j_r3.get('name')!r}, ua={j_r3.get('fingerprint', {}).get('userAgent')}",
            )

            # [R3-08] #t-mobile tab counter counts iOS profiles matching getFilteredRows()
            page.click(".nav-item[data-nav='windows']")
            page.click("#btn-tb-refresh")
            page.wait_for_timeout(400)
            mob_badge = page.locator("#t-mobile").text_content().strip()
            page.click(".tab-btn[data-wt='mobile']")
            page.wait_for_timeout(200)
            mob_rows = page.locator("#profiles-tbody tr").count()
            check(
                "R3-08",
                "#t-mobile badge matches rendered mobile rows including iOS profiles",
                mob_badge == str(mob_rows) and mob_rows >= 1,
                f"badge={mob_badge!r}, rows={mob_rows}",
            )
            page.click(".tab-btn[data-wt='all']")
            page.wait_for_timeout(150)

            # [R3-02] #pv-sync testProxies counts failed proxy as failure (not truthy object success!)
            page.click(".nav-item[data-nav='sync']")
            page.wait_for_timeout(200)
            page.evaluate(f"""() => {{
                const ex = window.RoxyAdapter.getExtras();
                ex.sync = {{ selectedIds: [{json.dumps(j_r3['id'])}] }};
                window.RoxyAdapter.saveExtras();
            }}""")
            page.click(".nav-item[data-nav='windows']")
            page.click(".nav-item[data-nav='sync']")
            page.wait_for_timeout(200)
            page.click('#pv-sync [data-sync-act="testProxies"]')
            page.wait_for_function(
                "() => (document.querySelector('#toast')?.innerText || '').includes('测活完成')",
                timeout=8000,
            )
            toast_txt = page.locator("#toast").inner_text()
            check(
                "R3-02",
                "#pv-sync testProxies reports unreachable proxy as '0 连通 / 1 失败' (not false success)",
                "0 连通 / 1 失败" in toast_txt,
                f"toast={toast_txt!r}",
            )
            check("UI-ERR", "Zero uncaught page errors during full Playwright UI checks", len(page_errors) == 0, f"errors={page_errors}")
            br.close()

        stop_engine(proc3)

        # ------------------------------------------------------------------
        # 7. CLI Validation: --pack-bundle fail-fast & invalid --port fail-fast
        # ------------------------------------------------------------------
        print("\n=== [7] CLI Fail-Fast: --pack-bundle & --port ===")
        tmp_cli = pathlib.Path(tempfile.mkdtemp(prefix="km_v211_cli_"))
        tmp_dirs.append(tmp_cli)
        empty_kdir = tmp_cli / "chroma-158"
        empty_kdir.mkdir()
        r_pack = subprocess.run(
            [str(ENGINE), "--pack-bundle", str(ENGINE), str(tmp_cli / "out.exe"), str(tmp_cli / "missing_c.db"), str(empty_kdir), "1"],
            capture_output=True, text=True, timeout=10,
        )
        r_port = subprocess.run([str(ENGINE), "--port", "not_a_port"], capture_output=True, text=True, timeout=10)
        check("BUG-06/CLI", "--pack-bundle rejects missing c.db / empty kernel dir with non-zero rc", r_pack.returncode != 0, f"rc={r_pack.returncode}, out={r_pack.stdout}{r_pack.stderr}")
        check("BUG-21/CLI", "Invalid --port exits non-zero instead of silently falling back to 5055", r_port.returncode != 0, f"rc={r_port.returncode}")

    finally:
        for pr in procs:
            stop_engine(pr)
        mock_proxy.close()
        probe.close()
        for td in tmp_dirs:
            shutil.rmtree(td, ignore_errors=True)

    print(f"\n=== SUMMARY: {PASS} PASSED, {FAIL} FAILED ===")
    if FAILURES:
        for f in FAILURES:
            print("  FAIL:", f)
        sys.exit(1)


if __name__ == "__main__":
    main()
