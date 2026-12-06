#!/usr/bin/env python3
"""
Live end-to-end suite for the kameleo-rs v2.1.3 proxy IP refresh (F2): `POST /api/tools/refresh-proxy`.

Runs against the compiled `target/release/kameleo-engine.exe` (falls back to `target/debug`). Nothing leaves
the machine: the "provider" (rotation link), the HTTP proxy and the GeoIP answer are local mocks bound to
127.0.0.1. `KAMELEO_GEOIP_URL` points at a local URL that only the mock proxy answers (absolute-form GET), so
a GeoIP lookup that bypassed the proxy would fail. The exit IP the mock proxy reports is
`203.0.113.<rotations + 1>`: it changes only when the provider's `/rotate` link was called.

Engines AND mocks use ports 6200-6299. Every engine started here is stopped by PID (`taskkill /PID <pid> /T /F`
after `stop-all`); all state lives under `target/v213_f2_tmp/`, removed at the end.

Covered:
  F2-1 auth: tokenless 401 (test-proxy stays tokenless), foreign Origin 403, GET 405, health flag
  F2-2 rotation through the mock proxy: new exit IP, test-proxy result shape, exactly one provider call
  F2-3 secrecy: no response / header / engine log (RUST_LOG=debug) contains the link's secret; no-store
  F2-4 address policy: engine port 400, decimal-IP spelling 400, redirect to the engine, redirect loop,
       closed port, HTTP 500, JSON failure answer
  F2-5 concurrency: the same link twice at once -> {200, 409 refresh_in_progress}
  F2-6 stored proxy via profileId (credentials used, never echoed), unknown id / trashed profile 404
  F2-7 (optional, needs a Chroma kernel): running flag, CDP port refused, and a restart within 60 s
       re-resolves the exit geo (runtime geo-cache invalidation)
  F2-8 compatibility of /api/profiles, /api/tools/test-proxy, /api/health
"""
import base64
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENGINE = ROOT / "target" / "release" / "kameleo-engine.exe"
if not ENGINE.exists():
    ENGINE = ROOT / "target" / "debug" / "kameleo-engine.exe"
RUN_ROOT = ROOT / "target" / "v213_f2_tmp" / f"run-{uuid.uuid4().hex[:8]}"
PORT_LO, PORT_HI = 6200, 6299
ROUTE = "/api/tools/refresh-proxy"

PASS = 0
FAIL = 0
FAILURES = []
# Every (status, headers, body) the engine sent back for a refresh / test-proxy call: checked for the secret.
SEEN = []


def check(tag, desc, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  [PASS] [{tag}] {desc}")
    else:
        FAIL += 1
        msg = f"[{tag}] {desc} :: {detail}"
        FAILURES.append(msg)
        print(f"  [FAIL] {msg}")


def info(msg):
    print(f"  [INFO] {msg}")


def section(title):
    print(f"\n=== {title} ===")


def port_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


_USED_PORTS = set()


def pick_port(lo=PORT_LO, hi=PORT_HI):
    for p in range(lo, hi + 1):
        if p not in _USED_PORTS and port_free(p):
            _USED_PORTS.add(p)
            return p
    raise RuntimeError(f"no free port in {lo}-{hi}")


def raw_req(base, method, path, body=None, headers=None, timeout=60):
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


def parse_json(raw):
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return {"_raw": raw.decode("utf-8", "replace")}


class Engine:
    def __init__(self, name, data_dir, extra_env=None):
        self.name = name
        self.port = pick_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.data_dir = pathlib.Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        for k in ("KAMELEO_API_TOKEN", "KAMELEO_GEOIP_URL", "KAMELEO_ALLOW_PLAINTEXT_GEOIP", "RUST_LOG"):
            env.pop(k, None)
        env["KAMELEO_IGNORE_LEGACY"] = "1"
        env.update(extra_env or {})
        self.log_path = RUN_ROOT / f"engine-{name}.log"
        self.log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [str(ENGINE), "--host", "127.0.0.1", "--port", str(self.port), "--data-dir", str(self.data_dir)],
            stdout=self.log,
            stderr=subprocess.STDOUT,
            env=env,
        )
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"engine {name} exited early ({self.proc.returncode}); see {self.log_path}")
            try:
                st, _, _ = raw_req(self.base, "GET", "/api/health", timeout=2)
                if st == 200:
                    break
            except Exception:
                pass
            time.sleep(0.2)
        else:
            self.stop()
            raise RuntimeError(f"engine {name} did not come up on {self.base}")
        tok_file = self.data_dir / ".api_token"
        self.token = tok_file.read_text(encoding="utf-8").strip() if tok_file.exists() else ""
        self.auth = {"X-Kameleo-Token": self.token}

    def raw(self, method, path, body=None, token=True, headers=None, timeout=90):
        h = dict(self.auth) if token else {}
        h.update(headers or {})
        return raw_req(self.base, method, path, body=body, headers=h, timeout=timeout)

    def j(self, method, path, body=None, token=True, headers=None, timeout=90):
        st, hdrs, raw = self.raw(method, path, body=body, token=token, headers=headers, timeout=timeout)
        return st, parse_json(raw)

    def refresh(self, body, token=True, headers=None, timeout=120):
        """POST the refresh route; every answer is recorded for the secrecy checks."""
        st, hdrs, raw = self.raw("POST", ROUTE, body=body, token=token, headers=headers, timeout=timeout)
        SEEN.append((st, hdrs, raw))
        return st, hdrs, parse_json(raw)

    def stop(self):
        if self.proc.poll() is None:
            try:
                self.j("POST", "/api/profiles/stop-all", {}, timeout=60)
            except Exception:
                pass
            subprocess.run(
                ["taskkill", "/PID", str(self.proc.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=60,
            )
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                pass
        try:
            self.log.close()
        except Exception:
            pass


class Provider:
    """Mock rotation-link provider. `/rotate` switches the mock proxy's exit IP; every answer echoes `?key=`."""

    def __init__(self):
        self.rotations = 0
        self.hits = []
        self.engine_port = 0
        self.lock = threading.Lock()
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body, ctype="application/json", extra=None):
                data = body if isinstance(body, bytes) else body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                u = urllib.parse.urlsplit(self.path)
                q = dict(urllib.parse.parse_qsl(u.query))
                key = q.get("key", "")
                with outer.lock:
                    outer.hits.append(u.path)
                if u.path == "/rotate":
                    with outer.lock:
                        outer.rotations += 1
                    self._send(200, json.dumps({"success": True, "msg": f"rotated, key {key}"}))
                elif u.path == "/fail":
                    self._send(500, f"internal error for key {key}", "text/plain")
                elif u.path == "/falsy":
                    self._send(200, json.dumps({"success": False, "msg": f"key {key} invalid"}))
                elif u.path == "/slow":
                    time.sleep(int(q.get("ms", "1500")) / 1000.0)
                    self._send(200, json.dumps({"success": True}))
                elif u.path == "/redir-engine":
                    self._send(302, "", "text/plain",
                               {"Location": f"http://127.0.0.1:{outer.engine_port}/api/profiles?key={key}"})
                elif u.path == "/loop":
                    self._send(302, "", "text/plain", {"Location": f"/loop?{u.query}"})
                else:
                    self._send(404, "not found", "text/plain")

        self.port = pick_port()
        self.srv = ThreadingHTTPServer(("127.0.0.1", self.port), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def url(self, path, key, extra=""):
        return f"http://127.0.0.1:{self.port}{path}?key={key}{extra}"

    def count(self, path):
        with self.lock:
            return sum(1 for h in self.hits if h == path)

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class MockProxy:
    """Raw-socket HTTP proxy: CONNECT -> 200 then close (handshake check); absolute-form GET of the GeoIP URL
    -> ip-api-shaped JSON whose `query` is 203.0.113.<provider rotations + 1>."""

    def __init__(self, provider):
        self.provider = provider
        self.auth_seen = []
        self.geo_hits = 0
        self.lock = threading.Lock()
        self.port = pick_port()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.listen(64)
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def current_ip(self):
        with self.provider.lock:
            return f"203.0.113.{self.provider.rotations + 1}"

    def _accept_loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        try:
            c.settimeout(10)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                chunk = c.recv(4096)
                if not chunk:
                    break
                buf += chunk
            head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            lines = head.split("\r\n")
            parts = lines[0].split(" ")
            method, target = (parts[0], parts[1]) if len(parts) >= 2 else ("", "")
            for line in lines[1:]:
                if line.lower().startswith("proxy-authorization:"):
                    with self.lock:
                        self.auth_seen.append(line.split(":", 1)[1].strip())
            if method == "CONNECT":
                c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            elif method == "GET" and target.startswith("http://"):
                with self.lock:
                    self.geo_hits += 1
                body = json.dumps({
                    "status": "success", "query": self.current_ip(), "countryCode": "US",
                    "country": "United States", "regionName": "NY", "city": "New York", "lat": 40.7,
                    "lon": -74.0, "timezone": "America/New_York", "isp": "mock",
                }).encode()
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                          + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            else:
                c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError:
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def proxy_obj(px, **kw):
    d = {"scheme": "http", "host": "127.0.0.1", "port": px.port}
    d.update(kw)
    return d


def new_key():
    return f"SEKRIT-{uuid.uuid4().hex}"


def create(eng, body):
    st, p = eng.j("POST", "/api/profiles", body)
    assert st == 201, f"create {body.get('name')}: {st} {p}"
    return p["id"]


# ---------------------------------------------------------------------------------------------------------------------


def test_auth(eng, prov):
    section("F2-1 auth / routing")
    body = {"refreshUrl": prov.url("/rotate", new_key()), "checkIp": False, "settleMs": 0}
    st_nt, _, j_nt = eng.refresh(body, token=False)
    check("F2-1", "tokenless POST is 401 (token always required)", st_nt == 401 and "Unauthorized" in json.dumps(j_nt),
          f"{st_nt} {j_nt}")
    st_o, _, j_o = eng.refresh(body, headers={"Origin": "http://evil.example"})
    check("F2-1", "token + foreign Origin is 403", st_o == 403, f"{st_o} {j_o}")
    st_g, _, _ = eng.raw("GET", ROUTE)
    check("F2-1", "GET with the token is 405", st_g == 405, f"{st_g}")
    st_tp, tp = eng.j("POST", "/api/tools/test-proxy", {"scheme": "none"}, token=False)
    check("F2-1", "tokenless same-user /api/tools/test-proxy still works (200)", st_tp == 200 and tp.get("ok") is True,
          f"{st_tp} {tp}")
    st_h, h = eng.j("GET", "/api/health")
    check("F2-1", "/api/health advertises proxyRefresh: true", st_h == 200 and h.get("proxyRefresh") is True, f"{h}")
    check("F2-1", "refused requests never reached the provider", prov.count("/rotate") == 0, f"hits={prov.hits}")


def test_rotation(eng, prov, px):
    section("F2-2 rotation through the mock proxy")
    st_b, base = eng.j("POST", "/api/tools/test-proxy", proxy_obj(px))
    SEEN.append((st_b, {}, json.dumps(base).encode()))
    base_ip = (base.get("geo") or {}).get("ip")
    check("F2-2", "baseline test-proxy through the mock proxy reports 203.0.113.1",
          st_b == 200 and base.get("ok") is True and base_ip == "203.0.113.1", f"{st_b} {base}")
    before = prov.count("/rotate")
    key = new_key()
    st, hdrs, j = eng.refresh({"refreshUrl": prov.url("/rotate", key), "proxy": proxy_obj(px), "settleMs": 0})
    test = j.get("test") or {}
    check("F2-2", "refresh: 200, ok, refresh.httpStatus 200",
          st == 200 and j.get("ok") is True and (j.get("refresh") or {}).get("httpStatus") == 200
          and (j.get("refresh") or {}).get("ok") is True, f"{st} {j}")
    check("F2-2", "test.geo.ip is the new exit 203.0.113.2", (test.get("geo") or {}).get("ip") == "203.0.113.2",
          f"test={test}")
    check("F2-2", "test has exactly the /api/tools/test-proxy result keys",
          set(test.keys()) == set(base.keys()) and set((test.get("geo") or {}).keys()) == set((base.get("geo") or {}).keys()),
          f"{sorted(test.keys())} vs {sorted(base.keys())}")
    check("F2-2", "the provider was called exactly once", prov.count("/rotate") - before == 1,
          f"rotate hits={prov.count('/rotate') - before}")
    check("F2-2", "response envelope: testSkipped null, profileId null, running/starting false",
          j.get("testSkipped") is None and j.get("profileId") is None and j.get("running") is False
          and j.get("starting") is False, f"{j}")
    snippet = (j.get("refresh") or {}).get("body") or ""
    check("F2-2", "provider answer snippet is returned with the key redacted", "***" in snippet and key not in snippet,
          f"body={snippet!r}")


def test_policy(eng, prov):
    section("F2-4 address policy and failure codes")
    key = new_key()
    st, _, j = eng.refresh({"refreshUrl": f"http://127.0.0.1:{eng.port}/api/profiles?key={key}"})
    check("F2-4", "refreshUrl on the engine port is 400 blocked_address", st == 400 and j.get("code") == "blocked_address",
          f"{st} {j}")
    st, _, j = eng.refresh({"refreshUrl": f"http://2130706433:{eng.port}/?key={key}"})
    check("F2-4", "decimal-IP spelling of the engine (2130706433) is 400 blocked_address",
          st == 400 and j.get("code") == "blocked_address", f"{st} {j}")
    st, _, j = eng.refresh({"refreshUrl": f"http://localhost:{eng.port}/?key={key}"})
    check("F2-4", "localhost:<engine port> is 400 blocked_address", st == 400 and j.get("code") == "blocked_address",
          f"{st} {j}")
    st, _, j = eng.refresh({"refreshUrl": f"http://169.254.169.254/latest/meta-data?key={key}"})
    check("F2-4", "link-local metadata address is 400 blocked_address", st == 400 and j.get("code") == "blocked_address",
          f"{st} {j}")
    st, _, j = eng.refresh({"refreshUrl": f"ftp://127.0.0.1/?key={key}"})
    check("F2-4", "ftp:// is 400 invalid_url", st == 400 and j.get("code") == "invalid_url", f"{st} {j}")
    st, _, j = eng.refresh({"refreshUrl": prov.url("/rotate", key), "proxy": "socks5://127.0.0.1:1"})
    check("F2-4", "non-object proxy is 400 invalid_proxy", st == 400 and j.get("code") == "invalid_proxy", f"{st} {j}")

    n0 = len(prov.hits)
    st, _, j = eng.refresh({"refreshUrl": prov.url("/redir-engine", key), "settleMs": 0})
    r = j.get("refresh") or {}
    check("F2-4", "302 to the engine port: 200 with refresh.code redirect_blocked",
          st == 200 and r.get("code") == "redirect_blocked" and j.get("testSkipped") == "refresh_failed", f"{st} {j}")
    n1 = len(prov.hits)
    st, _, j = eng.refresh({"refreshUrl": prov.url("/loop", key), "settleMs": 0})
    r = j.get("refresh") or {}
    loops = len(prov.hits) - n1
    check("F2-4", "redirect loop: redirect_blocked after at most 4 provider hits",
          st == 200 and r.get("code") == "redirect_blocked" and 1 <= loops <= 4, f"{st} {j} hits={loops}")
    check("F2-4", "redirect to the engine reached the provider once (the hop itself was refused)", n1 - n0 == 1,
          f"hits={n1 - n0}")

    closed = pick_port()
    st, _, j = eng.refresh({"refreshUrl": f"http://127.0.0.1:{closed}/rotate?key={key}", "settleMs": 0})
    r = j.get("refresh") or {}
    check("F2-4", "closed port: refresh.code connect, test null, testSkipped refresh_failed",
          st == 200 and r.get("code") == "connect" and j.get("test") is None
          and j.get("testSkipped") == "refresh_failed" and j.get("ok") is False, f"{st} {j}")
    st, _, j = eng.refresh({"refreshUrl": prov.url("/fail", key), "settleMs": 0})
    r = j.get("refresh") or {}
    check("F2-4", "HTTP 500: code http_status, httpStatus 500, body redacted",
          st == 200 and r.get("code") == "http_status" and r.get("httpStatus") == 500
          and r.get("error") == "Provider answered HTTP 500" and r.get("body") == "internal error for key ***",
          f"{st} {j}")
    st, _, j = eng.refresh({"refreshUrl": prov.url("/falsy", key), "settleMs": 0})
    r = j.get("refresh") or {}
    check("F2-4", "200 {success:false}: code provider_failed, body redacted",
          st == 200 and r.get("code") == "provider_failed" and "key *** invalid" in (r.get("body") or ""), f"{st} {j}")


def test_concurrency(eng, prov):
    section("F2-5 single flight per link")
    url = prov.url("/slow", new_key(), "&ms=1500")
    results = []

    def go():
        results.append(eng.refresh({"refreshUrl": url, "checkIp": False, "settleMs": 0}))

    th = [threading.Thread(target=go) for _ in range(2)]
    for t in th:
        t.start()
    for t in th:
        t.join(60)
    codes = sorted(r[0] for r in results)
    conflict = [r[2] for r in results if r[0] == 409]
    check("F2-5", "two concurrent refreshes of the same link: {200, 409}", codes == [200, 409], f"codes={codes}")
    check("F2-5", "the 409 carries code refresh_in_progress",
          len(conflict) == 1 and conflict[0].get("code") == "refresh_in_progress", f"{conflict}")
    st, _, j = eng.refresh({"refreshUrl": url, "checkIp": False, "settleMs": 0})
    check("F2-5", "the same link works again afterwards", st == 200 and j.get("ok") is True, f"{st} {j}")


def test_stored_proxy(eng, prov, px):
    section("F2-6 stored proxy via profileId")
    pw = f"pw-{new_key()}"
    pid = create(eng, {"name": "RefreshStored", "proxy": proxy_obj(px, username="u1", password=pw)})
    ip_before = px.current_ip()
    n_auth = len(px.auth_seen)
    st, _, j = eng.refresh({"refreshUrl": prov.url("/rotate", new_key()), "profileId": pid.upper(), "settleMs": 0})
    geo_ip = ((j.get("test") or {}).get("geo") or {}).get("ip")
    want = px.current_ip()
    check("F2-6", "profileId only: the stored proxy is tested and the exit IP advanced",
          st == 200 and j.get("ok") is True and geo_ip == want and want != ip_before, f"{st} {j} before={ip_before}")
    check("F2-6", "profileId echoed canonical (lowercase); running/starting false",
          j.get("profileId") == pid.lower() and j.get("running") is False and j.get("starting") is False, f"{j}")
    expect_auth = "Basic " + base64.b64encode(f"u1:{pw}".encode()).decode()
    check("F2-6", "the stored credentials were used against the proxy", expect_auth in px.auth_seen[n_auth:],
          f"auth={px.auth_seen[n_auth:]}")
    check("F2-6", "the stored proxy password is never in the response", pw not in json.dumps(j), "")
    st, _, j = eng.refresh({"refreshUrl": prov.url("/rotate", new_key()), "profileId": "no-such-profile-x"})
    check("F2-6", "unknown profileId without proxy is 404", st == 404 and j.get("error") == "Profile not found", f"{st} {j}")
    st_t, jt = eng.j("POST", f"/api/profiles/{pid}/trash", {})
    st, _, j = eng.refresh({"refreshUrl": prov.url("/rotate", new_key()), "profileId": pid})
    check("F2-6", "trashed profile is 404", st_t == 200 and st == 404, f"trash={st_t} {jt} refresh={st} {j}")
    eng.j("DELETE", f"/api/trash/{pid}")


def chroma_kernel_present():
    kdir = ENGINE.parent / "kernels"
    return kdir.is_dir() and any(p.name.startswith("chroma-") for p in kdir.iterdir())


def test_live_chroma(eng, prov, px):
    section("F2-7 (optional) live Chroma: running flag, CDP port refused, geo cache invalidated")
    if not chroma_kernel_present():
        info("no Chroma kernel next to the engine: skipped")
        return
    st_fp, fp = eng.j("POST", "/api/fingerprints/generate", {"browserProduct": "chrome", "osFamily": "windows"})
    if st_fp != 200:
        info(f"fingerprint generation unavailable ({st_fp}): skipped")
        return
    pid = create(eng, {"name": "RefreshLive", "fingerprint": fp, "browserSettings": {"headless": True},
                       "proxy": proxy_obj(px)})
    try:
        st1, s1 = eng.j("POST", f"/api/profiles/{pid}/start", {}, timeout=180)
        if st1 != 200:
            info(f"start failed ({st1} {s1}): skipped")
            return
        ip1 = (s1.get("resolvedGeo") or {}).get("ip")
        check("F2-7", "first start resolves the current exit", ip1 == px.current_ip(), f"resolvedGeo={s1.get('resolvedGeo')}")
        cdp = s1.get("cdpPort")
        if cdp:
            st_c, _, j_c = eng.refresh({"refreshUrl": f"http://127.0.0.1:{cdp}/json/version", "settleMs": 0})
            check("F2-7", "the running profile's CDP port is refused (400 blocked_address)",
                  st_c == 400 and j_c.get("code") == "blocked_address", f"{st_c} {j_c}")
        st, _, j = eng.refresh({"refreshUrl": prov.url("/rotate", new_key()), "profileId": pid, "settleMs": 0})
        check("F2-7", "refresh while running: ok, running true, new exit reported",
              st == 200 and j.get("ok") is True and j.get("running") is True
              and ((j.get("test") or {}).get("geo") or {}).get("ip") == px.current_ip(), f"{st} {j}")
        _, prof = eng.j("GET", f"/api/profiles/{pid}")
        check("F2-7", "the running window's resolvedGeo is NOT rewritten (still the launch exit)",
              ((prof.get("status") or {}).get("resolvedGeo") or {}).get("ip") == ip1, f"{prof.get('status')}")
        eng.j("POST", f"/api/profiles/{pid}/stop", {})
        time.sleep(1.0)
        st2, s2 = eng.j("POST", f"/api/profiles/{pid}/start", {}, timeout=180)
        ip2 = (s2.get("resolvedGeo") or {}).get("ip")
        check("F2-7", "restart within 60 s re-resolves the exit (geo cache invalidated by the refresh)",
              st2 == 200 and ip2 == px.current_ip() and ip2 != ip1, f"start={st2} ip1={ip1} ip2={ip2}")
    finally:
        eng.j("POST", f"/api/profiles/{pid}/stop", {})
        time.sleep(1.0)
        eng.j("DELETE", f"/api/profiles/{pid}")


def test_compat(eng, px):
    section("F2-8 compatibility")
    st_l, lst = eng.j("GET", "/api/profiles")
    check("F2-8", "GET /api/profiles keeps its shape {profiles, folders}",
          st_l == 200 and isinstance(lst.get("profiles"), list) and isinstance(lst.get("folders"), list),
          f"{st_l} {str(lst)[:200]}")
    st_t, t = eng.j("POST", "/api/tools/test-proxy", proxy_obj(px))
    check("F2-8", "POST /api/tools/test-proxy keeps its shape {ok,status,scheme,geo,steps}",
          st_t == 200 and set(t.keys()) == {"ok", "status", "scheme", "geo", "steps"}, f"{st_t} {t}")
    st_b, b = eng.j("POST", "/api/tools/test-proxy", {"scheme": "http", "port": 70000})
    check("F2-8", "test-proxy 400 message unchanged",
          st_b == 400 and b == {"error": "Invalid proxy.port (must be integer 0..=65535)"}, f"{st_b} {b}")
    st_h, h = eng.j("GET", "/api/health")
    check("F2-8", "/api/health still reports status ok", st_h == 200 and h.get("status") == "ok", f"{st_h}")


def test_secrecy(eng_log_path):
    section("F2-3 secrecy")
    leaks = []
    no_store_missing = []
    for st, hdrs, raw in SEEN:
        blob = raw.decode("utf-8", "replace") + json.dumps(hdrs)
        if "SEKRIT" in blob:
            leaks.append((st, blob[:300]))
    refresh_answers = [x for x in SEEN if x[0] not in (401, 403) and x[1]]
    for st, hdrs, raw in refresh_answers:
        cc = {k.lower(): v for k, v in hdrs.items()}.get("cache-control")
        if cc != "no-store":
            no_store_missing.append((st, cc))
    check("F2-3", f"no response body or header contains the secret ({len(SEEN)} answers)", not leaks, f"{leaks[:3]}")
    check("F2-3", f"every refresh answer (incl. 400/404/409) has Cache-Control: no-store ({len(refresh_answers)})",
          not no_store_missing and len(refresh_answers) > 10, f"{no_store_missing[:5]}")
    log = eng_log_path.read_bytes().decode("utf-8", "replace") if eng_log_path.exists() else ""
    hit = log.find("SEKRIT")
    check("F2-3", "the engine log (RUST_LOG=debug) never contains the secret", bool(log) and hit < 0,
          f"log chars={len(log)} context={log[max(0, hit - 200): hit + 50] if hit >= 0 else ''!r}")
    check("F2-3", "the engine logged the refresh outcomes without the link",
          "Proxy refresh ok: HTTP 200" in log and "Proxy refresh failed: redirect_blocked" in log, "")


def main():
    print(f"Using engine binary: {ENGINE}")
    if not ENGINE.exists():
        print("engine binary missing")
        return 2
    RUN_ROOT.mkdir(parents=True, exist_ok=True)
    prov = Provider()
    px = MockProxy(prov)
    geo_port = pick_port()  # never listened on: only the mock proxy answers this URL
    eng = None
    try:
        eng = Engine("f2", RUN_ROOT / "data_f2", extra_env={
            "KAMELEO_GEOIP_URL": f"http://127.0.0.1:{geo_port}/geo",
            "RUST_LOG": "debug",
        })
        prov.engine_port = eng.port
        for fn, args in [
            (test_auth, (eng, prov)),
            (test_rotation, (eng, prov, px)),
            (test_policy, (eng, prov)),
            (test_concurrency, (eng, prov)),
            (test_stored_proxy, (eng, prov, px)),
            (test_live_chroma, (eng, prov, px)),
            (test_compat, (eng, px)),
        ]:
            try:
                fn(*args)
            except Exception as e:  # keep going: report the section as failed
                check(fn.__name__, "section raised", False, repr(e))
    finally:
        if eng is not None:
            eng.stop()
        prov.close()
        px.close()
    try:
        if eng is not None:
            test_secrecy(eng.log_path)
    except Exception as e:
        check("test_secrecy", "section raised", False, repr(e))
    time.sleep(1.0)
    shutil.rmtree(RUN_ROOT, ignore_errors=True)
    print(f"\nRESULT: {PASS} passed, {FAIL} failed")
    for f in FAILURES:
        print(f"  - {f}")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
