#!/usr/bin/env python3
"""
Live end-to-end suite for kameleo-rs v2.1.4 lane SP: `POST /api/tools/refresh-proxy` may follow the system proxy
(`route: "auto"`, the default) and `GET /api/tools/system-proxy` reports it.

Runs against the compiled `target/release/kameleo-engine.exe` (falls back to `target/debug`). Nothing leaves the
machine and the real registry is never consulted: every engine is started with `KAMELEO_SYSTEM_PROXY` set (an env
override that wins over the registry). The "provider" and the HTTP proxy are local mocks bound to 127.0.0.1:
  * links through the proxy name the TEST-NET-3 address 203.0.113.7 (classified public, so the engine routes it
    through the system proxy). Only the mock proxy ever sees that name: it maps 203.0.113.7:<provider port> to
    the mock provider on 127.0.0.1 (adding `X-Via-Mock-Proxy: 1`) and answers anything else with 502. A
    `CONNECT` is always answered 502 (there is no TLS provider), which is the `proxy_connect` case. A link to
    203.0.113.7 is never sent with `route: "direct"` or to an engine whose proxy is unreachable (that would
    be a real outbound connection attempt).
  * a DNS name that resolves to 127.0.0.1 cannot be constructed here without network DNS: `localhost` names are
    recognised by the engine without any lookup (covered below: bypassed, never proxied); a real DNS name that
    pre-resolves to loopback is covered by the Rust unit test
    `pre_resolution_refuses_loopback_names_before_anything_is_sent` (injectable resolver), including a name with
    a public AND a loopback address (refused: the proxy would resolve it again). LAN (RFC 1918 / CGNAT / ULA)
    targets are covered by the Rust unit tests as well (a live direct request would leave the machine).
  * local links (loopback literal / `localhost` names) are decided BEFORE the proxy is looked at: they are
    `bypassed` with no probe, whatever state the proxy is in. The `system_proxy_unreachable` /
    `system_proxy_refused` fallbacks therefore need a NON-local link that a direct request can still reach
    without network, which only an injectable resolver provides: covered by the Rust tests
    `unreachable_system_proxy_falls_back_to_direct_once` (provider called exactly once) and
    `refresh_reports_the_route_on_success_and_failure` (HTTP level). Here SP-8 / SP-10 show that a dead or
    refused proxy neither delays nor relabels a local link.

Engines AND mocks use ports 6400-6499. Every engine started here is stopped by PID (`taskkill /PID <pid> /T /F`
after `stop-all`); all state lives under `target/v214_sp_tmp/`, removed at the end.

Covered:
  SP-1 /api/health flag, GET /api/tools/system-proxy shape (env on / off / unreachable / unsupported; the exact
       shape includes the v2.1.5 `schemes` field), normal auth, no-store, credentials never echoed
  SP-2 auto through the proxy: the provider sees the request through the proxy, Proxy-Authorization sent,
       refresh.route / proxy / routeNote, snippet redacted, exactly one provider call
  SP-3 route:"direct" (proxy not even probed), invalid route -> 400 invalid_body
  SP-4 loopback literal / localhost names bypass the proxy without probing it
  SP-5 redirects through the proxy (followed manually, no Referer), redirect to the engine, redirect loop
  SP-6 failures through the proxy: http_status with route fields, CONNECT refused -> proxy_connect, no retry
  SP-7 KAMELEO_SYSTEM_PROXY=off -> no_system_proxy
  SP-8 unreachable proxy (Clash closed, flag left on): a local link is bypassed at once (no probe delay), the
       provider called exactly once
  SP-9 socks5:// proxy -> system_proxy_unsupported (never contacted)
  SP-10 proxy on the engine's own port: a local link is bypassed (never relabelled system_proxy_refused)
  SP-11 secrecy: no response / header / engine log (RUST_LOG=debug) contains a link secret or the proxy password
"""
import base64
import http.client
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
RUN_ROOT = ROOT / "target" / "v214_sp_tmp" / f"run-{uuid.uuid4().hex[:8]}"
PORT_LO, PORT_HI = 6400, 6499
ROUTE = "/api/tools/refresh-proxy"
STATUS = "/api/tools/system-proxy"
FAKE_HOST = "203.0.113.7"
PROXY_USER = "kmuser"
PROXY_PW = f"PXPW-{uuid.uuid4().hex}"
PROXY_BASIC = "Basic " + base64.b64encode(f"{PROXY_USER}:{PROXY_PW}".encode()).decode()
REFRESH_KEYS = {"ok", "httpStatus", "elapsedMs", "code", "error", "body", "route", "proxy", "routeNote"}
# Every subprocess (engines, taskkill) is started without a console window on the user's desktop.
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
ROUTE_ERROR = 'Invalid route (must be "auto" or "direct")'

PASS = 0
FAIL = 0
FAILURES = []
# Every (status, headers, body) the engines sent back for refresh / status calls: checked for secrets.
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


def no_store(hdrs):
    return {k.lower(): v for k, v in hdrs.items()}.get("cache-control") == "no-store"


ENGINES = []


class Engine:
    """`system_proxy(port)` returns the KAMELEO_SYSTEM_PROXY value (it may name the engine's own port)."""

    def __init__(self, name, system_proxy, debug_log=False):
        self.name = name
        self.port = pick_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.data_dir = RUN_ROOT / f"data_{name}"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        for k in ("KAMELEO_API_TOKEN", "KAMELEO_GEOIP_URL", "KAMELEO_ALLOW_PLAINTEXT_GEOIP", "RUST_LOG",
                  "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            env.pop(k, None)
        env["KAMELEO_IGNORE_LEGACY"] = "1"
        env["KAMELEO_SYSTEM_PROXY"] = system_proxy(self.port)
        if debug_log:
            env["RUST_LOG"] = "debug"
        self.log_path = RUN_ROOT / f"engine-{name}.log"
        self.log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [str(ENGINE), "--host", "127.0.0.1", "--port", str(self.port), "--data-dir", str(self.data_dir)],
            stdout=self.log,
            stderr=subprocess.STDOUT,
            env=env,
            creationflags=NO_WINDOW,
        )
        ENGINES.append(self)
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

    def refresh(self, body, headers=None, timeout=120):
        """POST the refresh route; every answer is recorded for the secrecy checks."""
        st, hdrs, raw = self.raw("POST", ROUTE, body=body, headers=headers, timeout=timeout)
        SEEN.append((st, hdrs, raw))
        return st, hdrs, parse_json(raw)

    def status(self, token=True, headers=None):
        st, hdrs, raw = self.raw("GET", STATUS, token=token, headers=headers)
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
                creationflags=NO_WINDOW,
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
    """Mock rotation-link provider on 127.0.0.1. Records every hit with whether it came through the mock proxy."""

    def __init__(self):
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
                    outer.hits.append({"path": u.path, "via": self.headers.get("X-Via-Mock-Proxy") == "1",
                                       "referer": self.headers.get("Referer")})
                if u.path in ("/rotate", "/ok"):
                    self._send(200, json.dumps({"success": True, "msg": f"rotated, key {key}"}))
                elif u.path == "/fail":
                    self._send(500, f"internal error for key {key}", "text/plain")
                elif u.path == "/to-ok":
                    self._send(302, "", "text/plain", {"Location": f"/ok?{u.query}"})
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

    def local(self, path, key):
        return f"http://127.0.0.1:{self.port}{path}?key={key}"

    def via_proxy(self, path, key, scheme="http"):
        """The same link under the address only the mock proxy maps to this provider."""
        return f"{scheme}://{FAKE_HOST}:{self.port}{path}?key={key}"

    def snapshot(self):
        with self.lock:
            return list(self.hits)

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class MockProxy:
    """Raw-socket HTTP proxy on 127.0.0.1. Counts accepted connections (the engine's reachability probe included)
    and requests. Absolute-form GET of http://203.0.113.7:<provider port>/... is forwarded to the mock provider on
    127.0.0.1; any other target, and every CONNECT, is answered 502 (never forwarded). With `require_auth` a request
    without exactly that Proxy-Authorization gets 407."""

    def __init__(self, provider, require_auth=None):
        self.provider = provider
        self.require_auth = require_auth
        self.connections = 0
        self.requests = []
        self.lock = threading.Lock()
        self.port = pick_port()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.listen(64)
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def snapshot(self):
        with self.lock:
            return self.connections, list(self.requests)

    def _accept_loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            with self.lock:
                self.connections += 1
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    @staticmethod
    def _reply(c, status, body=b"", headers=None):
        head = f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n"
        for k, v in (headers or {}).items():
            head += f"{k}: {v}\r\n"
        c.sendall(head.encode("latin-1") + b"\r\n" + body)

    def _handle(self, c):
        try:
            c.settimeout(15)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                chunk = c.recv(4096)
                if not chunk:
                    break
                buf += chunk
            if b"\r\n\r\n" not in buf:
                return  # the engine's reachability probe: connect + close, no request
            head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1")
            lines = head.split("\r\n")
            parts = lines[0].split(" ")
            method, target = (parts[0], parts[1]) if len(parts) >= 2 else ("", "")
            hdrs = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()
            with self.lock:
                self.requests.append({"method": method, "target": target,
                                      "auth": hdrs.get("proxy-authorization"), "referer": hdrs.get("referer")})
            if self.require_auth is not None and hdrs.get("proxy-authorization") != self.require_auth:
                self._reply(c, "407 Proxy Authentication Required", b"proxy auth required",
                            {"Proxy-Authenticate": 'Basic realm="mock"'})
                return
            if method == "CONNECT":
                self._reply(c, "502 Bad Gateway")
                return
            u = urllib.parse.urlsplit(target)
            if method != "GET" or u.scheme != "http" or u.hostname != FAKE_HOST or u.port != self.provider.port:
                self._reply(c, "502 Bad Gateway")
                return
            fwd = {k: v for k, v in hdrs.items() if not k.startswith("proxy-") and k not in ("connection", "host")}
            fwd["X-Via-Mock-Proxy"] = "1"
            conn = http.client.HTTPConnection("127.0.0.1", self.provider.port, timeout=10)
            try:
                conn.request("GET", u.path + (f"?{u.query}" if u.query else ""), headers=fwd)
                resp = conn.getresponse()
                body = resp.read()
                extra = {}
                for k in ("Content-Type", "Location"):
                    if resp.getheader(k) is not None:
                        extra[k] = resp.getheader(k)
                self._reply(c, f"{resp.status} {resp.reason}", body, extra)
            finally:
                conn.close()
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


def new_key():
    return f"SEKRIT-{uuid.uuid4().hex}"


def rf(j):
    return j.get("refresh") or {}


def route_of(j):
    r = rf(j)
    return r.get("route"), r.get("proxy"), r.get("routeNote")


# ---------------------------------------------------------------------------------------------------------------------


def test_status(e_px, e_off, e_unreach, e_socks, px, closed):
    section("SP-1 health flag and GET /api/tools/system-proxy")
    st_h, h = e_px.j("GET", "/api/health")
    check("SP-1", "/api/health advertises proxyRefreshSystemProxy: true (and still proxyRefresh: true)",
          st_h == 200 and h.get("proxyRefreshSystemProxy") is True and h.get("proxyRefresh") is True, f"{st_h} {h}")
    st, hdrs, j = e_px.status()
    want = {"source": "env", "enabled": True, "server": f"127.0.0.1:{px.port}", "pac": False, "supported": True,
            "bypass": [], "schemes": {"http": f"127.0.0.1:{px.port}", "https": f"127.0.0.1:{px.port}"}}
    check("SP-1", "env proxy: exact shape, server host:port", st == 200 and j == want, f"{st} {j}")
    check("SP-1", "status answer is Cache-Control: no-store", no_store(hdrs), f"{hdrs}")
    blob = json.dumps(j)
    check("SP-1", "status never contains the proxy user or password", PROXY_PW not in blob and PROXY_USER not in blob,
          blob)
    st_nt, _, j_nt = e_px.status(token=False)
    check("SP-1", "normal /api auth: a tokenless same-user client may read it (200)", st_nt == 200 and j_nt == want,
          f"{st_nt} {j_nt}")
    st_o, _, _ = e_px.status(headers={"Origin": "http://evil.example"})
    check("SP-1", "foreign Origin is 403", st_o == 403, f"{st_o}")
    st_p, _, _ = e_px.raw("POST", STATUS, body={})
    check("SP-1", "POST is 405", st_p == 405, f"{st_p}")
    st, _, j = e_off.status()
    check("SP-1", "KAMELEO_SYSTEM_PROXY=off: enabled false, no server, unsupported",
          st == 200 and j == {"source": "env", "enabled": False, "server": None, "pac": False, "supported": False,
                              "bypass": [], "schemes": {"http": None, "https": None}}, f"{st} {j}")
    st, _, j = e_unreach.status()
    check("SP-1", "a configured but closed proxy is still reported (reachability is checked per refresh)",
          st == 200 and j.get("server") == f"127.0.0.1:{closed}" and j.get("supported") is True, f"{st} {j}")
    st, _, j = e_socks.status()
    check("SP-1", "socks5:// proxy: enabled but unsupported, no server",
          st == 200 and j.get("enabled") is True and j.get("supported") is False and j.get("server") is None,
          f"{st} {j}")


def test_auto_via_proxy(eng, prov, px):
    section("SP-2 auto: through the system proxy")
    key = new_key()
    n_hits = len(prov.snapshot())
    conns0, reqs0 = px.snapshot()
    st, hdrs, j = eng.refresh({"refreshUrl": prov.via_proxy("/rotate", key), "checkIp": False, "settleMs": 0})
    r = rf(j)
    check("SP-2", "200, ok, refresh.ok, httpStatus 200",
          st == 200 and j.get("ok") is True and r.get("ok") is True and r.get("httpStatus") == 200, f"{st} {j}")
    check("SP-2", "refresh.route system_proxy, proxy 127.0.0.1:<mock>, routeNote null",
          route_of(j) == ("system_proxy", f"127.0.0.1:{px.port}", None), f"{route_of(j)}")
    check("SP-2", "refresh object has exactly the v2.1.3 keys plus route / proxy / routeNote",
          set(r.keys()) == REFRESH_KEYS, f"{sorted(r.keys())}")
    hits = prov.snapshot()[n_hits:]
    check("SP-2", "the provider was called exactly once, through the proxy",
          len(hits) == 1 and hits[0]["path"] == "/rotate" and hits[0]["via"] is True, f"{hits}")
    _, reqs = px.snapshot()
    new = reqs[len(reqs0):]
    check("SP-2", "the proxy got one absolute-form GET of the link",
          len(new) == 1 and new[0]["method"] == "GET" and new[0]["target"] == prov.via_proxy("/rotate", key), f"{new}")
    check("SP-2", "the proxy credentials were sent as Proxy-Authorization",
          len(new) == 1 and new[0]["auth"] == PROXY_BASIC, f"{[x['auth'] for x in new]}")
    check("SP-2", "no Referer was sent", all(x["referer"] is None for x in new), f"{new}")
    conns1, _ = px.snapshot()
    check("SP-2", "the proxy saw the probe connection plus the request (2 connections)", conns1 - conns0 == 2,
          f"{conns1 - conns0}")
    snippet = r.get("body") or ""
    check("SP-2", "snippet returned with the key redacted", "***" in snippet and key not in snippet, f"{snippet!r}")


def test_direct_and_invalid(eng, prov, px):
    section("SP-3 route:\"direct\" and invalid route values")
    key = new_key()
    conns0, reqs0 = px.snapshot()
    n_hits = len(prov.snapshot())
    st, _, j = eng.refresh({"refreshUrl": prov.local("/rotate", key), "checkIp": False, "settleMs": 0,
                            "route": "direct"})
    check("SP-3", "route:\"direct\": ok, refresh.route direct, proxy null, routeNote null",
          st == 200 and j.get("ok") is True and route_of(j) == ("direct", None, None), f"{st} {j}")
    hits = prov.snapshot()[n_hits:]
    check("SP-3", "route:\"direct\": the provider got one direct call", len(hits) == 1 and hits[0]["via"] is False,
          f"{hits}")
    conns1, reqs1 = px.snapshot()
    check("SP-3", "route:\"direct\": the system proxy was not even probed", conns1 == conns0 and reqs1 == reqs0,
          f"conns {conns0}->{conns1}")
    n_hits = len(prov.snapshot())
    for bad in ["AUTO", "proxy", "", 1, True, [], {}]:
        st, hdrs, j = eng.refresh({"refreshUrl": prov.via_proxy("/rotate", key), "route": bad})
        check("SP-3", f"route={json.dumps(bad)} is 400 invalid_body with the fixed message",
              st == 400 and j.get("code") == "invalid_body" and j.get("error") == ROUTE_ERROR and no_store(hdrs),
              f"{st} {j}")
    conns2, _ = px.snapshot()
    check("SP-3", "invalid routes contacted neither the proxy nor the provider",
          conns2 == conns1 and len(prov.snapshot()) == n_hits, f"conns {conns1}->{conns2}")
    st, _, j = eng.refresh({"refreshUrl": prov.via_proxy("/rotate", key), "checkIp": False, "settleMs": 0,
                            "route": None})
    check("SP-3", "route:null means auto (through the proxy)", st == 200 and route_of(j)[0] == "system_proxy",
          f"{st} {j}")


def test_bypass(eng, prov, px):
    section("SP-4 local links bypass the proxy")
    for host in ["127.0.0.1", "localhost", "LOCALHOST.", "kmtest.localhost"]:
        key = new_key()
        conns0, reqs0 = px.snapshot()
        n_hits = len(prov.snapshot())
        st, _, j = eng.refresh({"refreshUrl": f"http://{host}:{prov.port}/rotate?key={key}", "checkIp": False,
                                "settleMs": 0})
        hits = prov.snapshot()[n_hits:]
        time.sleep(0.2)  # let the mock's accept loop count a probe connection, had there been one
        conns1, reqs1 = px.snapshot()
        check("SP-4", f"{host}: ok, route direct, routeNote bypassed, proxy null",
              st == 200 and j.get("ok") is True and route_of(j) == ("direct", None, "bypassed"), f"{st} {j}")
        check("SP-4", f"{host}: one direct provider call, nothing sent through the proxy",
              len(hits) == 1 and hits[0]["via"] is False and len(reqs1) == len(reqs0), f"{hits}")
        check("SP-4", f"{host}: the proxy was not even probed (bypass is decided first)", conns1 == conns0,
              f"conns {conns0}->{conns1}")


def test_redirects(eng, prov, px):
    section("SP-5 redirects through the proxy")
    key = new_key()
    n_hits = len(prov.snapshot())
    _, reqs0 = px.snapshot()
    st, _, j = eng.refresh({"refreshUrl": prov.via_proxy("/to-ok", key), "checkIp": False, "settleMs": 0})
    hits = prov.snapshot()[n_hits:]
    _, reqs1 = px.snapshot()
    new = reqs1[len(reqs0):]
    check("SP-5", "302 -> /ok followed: ok, route system_proxy",
          st == 200 and j.get("ok") is True and route_of(j)[0] == "system_proxy", f"{st} {j}")
    check("SP-5", "both requests went through the proxy (manual redirect)",
          [h["path"] for h in hits] == ["/to-ok", "/ok"] and all(h["via"] for h in hits)
          and [x["target"] for x in new] == [prov.via_proxy("/to-ok", key), prov.via_proxy("/ok", key)], f"{hits} {new}")
    check("SP-5", "the hop carried no Referer", all(h["referer"] is None for h in hits)
          and all(x["referer"] is None for x in new), f"{hits}")
    check("SP-5", "snippet of the final answer is redacted", key not in json.dumps(j) and "***" in (rf(j).get("body") or ""),
          f"{rf(j).get('body')!r}")
    n_hits = len(prov.snapshot())
    _, reqs0 = px.snapshot()
    st, _, j = eng.refresh({"refreshUrl": prov.via_proxy("/redir-engine", key), "settleMs": 0})
    hits = prov.snapshot()[n_hits:]
    _, reqs1 = px.snapshot()
    new = reqs1[len(reqs0):]
    # The hop names the engine's port on loopback: had it been allowed it would have gone direct (a loopback
    # literal bypasses the proxy) and the outcome would be the engine's answer, not redirect_blocked.
    check("SP-5", "302 to the engine port: redirect_blocked, route system_proxy",
          st == 200 and rf(j).get("code") == "redirect_blocked" and route_of(j)[0] == "system_proxy", f"{st} {j}")
    check("SP-5", "302 to the engine port: the proxy got only the original request, the provider one hit",
          [x["target"] for x in new] == [prov.via_proxy("/redir-engine", key)] and len(hits) == 1,
          f"{new} hits={hits}")
    n_hits = len(prov.snapshot())
    st, _, j = eng.refresh({"refreshUrl": prov.via_proxy("/loop", key), "settleMs": 0})
    hits = prov.snapshot()[n_hits:]
    check("SP-5", "redirect loop: redirect_blocked after exactly 4 requests through the proxy",
          st == 200 and rf(j).get("code") == "redirect_blocked" and len(hits) == 4 and all(h["via"] for h in hits),
          f"{st} {j} hits={len(hits)}")


def test_failures(eng, prov, px):
    section("SP-6 failures through the proxy")
    key = new_key()
    st, _, j = eng.refresh({"refreshUrl": prov.via_proxy("/fail", key), "settleMs": 0})
    r = rf(j)
    check("SP-6", "HTTP 500 through the proxy: http_status, body redacted, route fields present",
          st == 200 and r.get("code") == "http_status" and r.get("httpStatus") == 500
          and r.get("body") == "internal error for key ***"
          and route_of(j) == ("system_proxy", f"127.0.0.1:{px.port}", None) and j.get("testSkipped") == "refresh_failed",
          f"{st} {j}")
    conns0, reqs0 = px.snapshot()
    st, _, j = eng.refresh({"refreshUrl": prov.via_proxy("/rotate", key, scheme="https"), "settleMs": 0})
    r = rf(j)
    time.sleep(0.2)  # let the mock's accept loop count every connection
    conns1, reqs1 = px.snapshot()
    new = reqs1[len(reqs0):]
    check("SP-6", "https link, CONNECT answered 502: code proxy_connect, fixed error, route system_proxy",
          st == 200 and r.get("code") == "proxy_connect" and r.get("error") == "Could not connect through the system proxy"
          and r.get("httpStatus") is None and route_of(j) == ("system_proxy", f"127.0.0.1:{px.port}", None), f"{st} {j}")
    check("SP-6", "the CONNECT named the link's host:port and carried the proxy credentials",
          len(new) == 1 and new[0]["method"] == "CONNECT" and new[0]["target"] == f"{FAKE_HOST}:{prov.port}"
          and new[0]["auth"] == PROXY_BASIC, f"{new}")
    # A direct fallback (to 203.0.113.7) cannot be observed locally; its outcome would carry the direct path's
    # code (connect / timeout), so the proxy_connect check above is what excludes it. Here: no retry through the
    # proxy either (the probe plus the one CONNECT).
    check("SP-6", "no retry: the proxy saw exactly the probe and the one CONNECT connection", conns1 - conns0 == 2,
          f"{conns1 - conns0}")


def test_env_variants(e_off, e_unreach, e_socks, e_self, prov, px):
    section("SP-7..SP-10 env variants (all with a loopback provider link)")
    key = new_key()
    st, _, j = e_off.refresh({"refreshUrl": prov.local("/rotate", key), "checkIp": False, "settleMs": 0})
    check("SP-7", "KAMELEO_SYSTEM_PROXY=off: ok, route direct, routeNote no_system_proxy",
          st == 200 and j.get("ok") is True and route_of(j) == ("direct", None, "no_system_proxy"), f"{st} {j}")

    # Clash closed with its flag left on. A connect to a closed loopback port takes ~2 s on Windows, so a probe
    # would cost the full 1.5 s budget: a local link must not wait for it nor be labelled by it.
    for host in ["127.0.0.1", "localhost"]:
        n_hits = len(prov.snapshot())
        t0 = time.time()
        st, _, j = e_unreach.refresh({"refreshUrl": f"http://{host}:{prov.port}/rotate?key={key}", "checkIp": False,
                                      "settleMs": 0})
        took = time.time() - t0
        hits = prov.snapshot()[n_hits:]
        check("SP-8", f"unreachable proxy, {host} link: ok, route direct, routeNote bypassed (not unreachable)",
              st == 200 and j.get("ok") is True and route_of(j) == ("direct", None, "bypassed"), f"{st} {j}")
        check("SP-8", f"unreachable proxy, {host} link: the provider was called exactly once (direct)",
              len(hits) == 1 and hits[0]["via"] is False, f"{hits}")
        check("SP-8", f"unreachable proxy, {host} link: no probe delay (< 1.4 s, the probe budget is 1.5 s)",
              took < 1.4, f"{took:.2f}s")

    conns0, _ = px.snapshot()
    st, _, j = e_socks.refresh({"refreshUrl": prov.local("/rotate", key), "checkIp": False, "settleMs": 0})
    conns1, _ = px.snapshot()
    check("SP-9", "socks5:// proxy: ok, route direct, routeNote system_proxy_unsupported",
          st == 200 and j.get("ok") is True and route_of(j) == ("direct", None, "system_proxy_unsupported"), f"{st} {j}")
    check("SP-9", "an unsupported proxy is never contacted", conns1 == conns0, f"{conns0}->{conns1}")

    n_hits = len(prov.snapshot())
    st, _, j = e_self.refresh({"refreshUrl": prov.local("/rotate", key), "checkIp": False, "settleMs": 0})
    hits = prov.snapshot()[n_hits:]
    check("SP-10", "proxy on the engine's own port, loopback link: ok, route direct, routeNote bypassed",
          st == 200 and j.get("ok") is True and route_of(j) == ("direct", None, "bypassed"), f"{st} {j}")
    check("SP-10", "proxy on the engine's own port: the provider was called exactly once (direct)",
          len(hits) == 1 and hits[0]["via"] is False, f"{hits}")
    st, _, j = e_self.status()
    check("SP-10", "the status endpoint still reports that proxy (refusal is decided per refresh)",
          st == 200 and j.get("server") == f"127.0.0.1:{e_self.port}" and j.get("supported") is True, f"{st} {j}")


def test_secrecy(engines, px_log_engine):
    section("SP-11 secrecy")
    secrets = ["SEKRIT", PROXY_PW, PROXY_BASIC.split(" ", 1)[1]]
    leaks = []
    for st, hdrs, raw in SEEN:
        blob = raw.decode("utf-8", "replace") + json.dumps(hdrs)
        for s in secrets:
            if s in blob:
                leaks.append((st, s[:12], blob[:300]))
    check("SP-11", f"no response body or header contains a link secret or the proxy credentials ({len(SEEN)} answers)",
          not leaks, f"{leaks[:3]}")
    answers = [x for x in SEEN if x[0] not in (401, 403, 405)]
    missing = [(st, hdrs.get("Cache-Control")) for st, hdrs, _ in answers if not no_store(hdrs)]
    check("SP-11", f"every refresh / status answer (incl. 400) is Cache-Control: no-store ({len(answers)})",
          not missing and len(answers) > 20, f"{missing[:5]}")
    for eng in engines:
        log = eng.log_path.read_bytes().decode("utf-8", "replace") if eng.log_path.exists() else ""
        hit = [s[:12] for s in secrets if s in log]
        check("SP-11", f"engine log {eng.name} contains no link secret / proxy credentials", bool(log) and not hit,
              f"chars={len(log)} found={hit}")
    log = px_log_engine.log_path.read_bytes().decode("utf-8", "replace") if px_log_engine.log_path.exists() else ""
    check("SP-11", "the debug-logged engine logged the outcomes and the route without the link",
          "Proxy refresh ok: HTTP 200" in log and "via the system proxy" in log
          and "Proxy refresh failed: proxy_connect" in log and "direct (bypassed)" in log, "")


def main():
    print(f"Using engine binary: {ENGINE}")
    if not ENGINE.exists():
        print("engine binary missing")
        return 2
    RUN_ROOT.mkdir(parents=True, exist_ok=True)
    prov = Provider()
    px = MockProxy(prov, require_auth=PROXY_BASIC)
    closed = pick_port()  # reserved, never listened on
    e_px = e_off = e_unreach = e_socks = e_self = None
    try:
        e_px = Engine("proxy", lambda _p: f"http://{PROXY_USER}:{PROXY_PW}@127.0.0.1:{px.port}", debug_log=True)
        prov.engine_port = e_px.port
        e_off = Engine("off", lambda _p: "off")
        e_unreach = Engine("unreachable", lambda _p: f"http://127.0.0.1:{closed}")
        e_socks = Engine("socks", lambda _p: f"socks5://127.0.0.1:{px.port}")
        e_self = Engine("self", lambda own: f"127.0.0.1:{own}")
        for fn, args in [
            (test_status, (e_px, e_off, e_unreach, e_socks, px, closed)),
            (test_auto_via_proxy, (e_px, prov, px)),
            (test_direct_and_invalid, (e_px, prov, px)),
            (test_bypass, (e_px, prov, px)),
            (test_redirects, (e_px, prov, px)),
            (test_failures, (e_px, prov, px)),
            (test_env_variants, (e_off, e_unreach, e_socks, e_self, prov, px)),
        ]:
            try:
                fn(*args)
            except Exception as e:  # keep going: report the section as failed
                check(fn.__name__, "section raised", False, repr(e))
    except Exception as e:
        check("setup", "engines started", False, repr(e))
    finally:
        for eng in ENGINES:
            eng.stop()
        prov.close()
        px.close()
    try:
        if e_px is not None:
            test_secrecy(ENGINES, e_px)
    except Exception as e:
        check("test_secrecy", "section raised", False, repr(e))
    alive = [e.name for e in ENGINES if e.proc.poll() is None]
    check("cleanup", "every engine started here was stopped by PID", not alive, f"{alive}")
    time.sleep(1.0)
    shutil.rmtree(RUN_ROOT, ignore_errors=True)
    print(f"\nRESULT: {PASS} passed, {FAIL} failed")
    for f in FAILURES:
        print(f"  - {f}")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
