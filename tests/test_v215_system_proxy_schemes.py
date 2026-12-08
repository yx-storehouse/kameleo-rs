#!/usr/bin/env python3
"""
Live end-to-end suite for kameleo-rs v2.1.5 lane B: `GET /api/tools/system-proxy` reports, per link scheme, the
system proxy the refresh would use: `schemes: {"http": "<host:port>" | null, "https": "<host:port>" | null}`, next to
the unchanged v2.1.4 fields (`source`, `enabled`, `server`, `pac`, `supported`, `bypass`).

Runs against the engine in env `KAMELEO_ENGINE` if set, else the compiled `target/release/kameleo-engine.exe`, else
`target/debug/kameleo-engine.exe` (the path used is printed first). Every engine is started
WINDOWLESS (`CREATE_NO_WINDOW`) with `KAMELEO_SYSTEM_PROXY` set: an env override that wins over the registry, so the
registry is never consulted (and never written). The env override is always ONE plain entry, so both schemes are
covered or neither; the per-protocol `ProxyServer` forms (`http=` only, `https=` only, two different proxies, SOCKS
next to an http entry) exist only in the registry and are covered by the Rust unit tests `status_schemes_*` in
`crates/kameleo-server/src/proxy_refresh/system_proxy.rs`.

Nothing leaves the machine: the only proxy that is ever contacted is a raw-socket mock on 127.0.0.1. It answers an
absolute-form `GET http://203.0.113.7:<port>/...` itself (200, never forwarded) and every `CONNECT` with 502 (the
`proxy_connect` case). A link to 203.0.113.7 (TEST-NET-3) is only ever sent to the engine whose system proxy is that
live mock.

Engines and the mock use ports 6550-6599. Every engine started here is stopped by PID (`taskkill /PID <pid> /T /F`,
windowless); all state lives under `target/v215_sp_schemes_tmp/`, removed at the end.

Covered:
  SC-1 exact status shape for each env value (every v2.1.4 field unchanged plus `schemes`), no-store, normal auth,
       health still advertises the system-proxy refresh
  SC-2 consistency on every engine: `server` == `schemes.https` or else `schemes.http`, `supported` == server set,
       `schemes` has exactly the keys http / https
  SC-3 `schemes` is what the refresh really uses: through the live mock an http link and an https link report
       `refresh.proxy` == `schemes.http` / `schemes.https`; with `schemes` null (off / socks5:// / per-protocol
       syntax) a link gets no proxy (route direct, the matching routeNote) and the mock is never contacted
  SC-4 secrecy: no status / refresh answer or engine log contains the proxy user or password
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
import urllib.request
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent


def find_engine():
    """Like the older suites: env KAMELEO_ENGINE (if set) first, then target/release, then target/debug."""
    env = os.environ.get("KAMELEO_ENGINE")
    if env:
        return pathlib.Path(env), "KAMELEO_ENGINE"
    for build in ("release", "debug"):
        p = ROOT / "target" / build / "kameleo-engine.exe"
        if p.exists():
            return p, f"target/{build}"
    return ROOT / "target" / "debug" / "kameleo-engine.exe", "target/debug (missing)"


ENGINE, ENGINE_SOURCE = find_engine()
RUN_ROOT = ROOT / "target" / "v215_sp_schemes_tmp" / f"run-{uuid.uuid4().hex[:8]}"
PORT_LO, PORT_HI = 6550, 6599
STATUS = "/api/tools/system-proxy"
ROUTE = "/api/tools/refresh-proxy"
FAKE_HOST = "203.0.113.7"
PROXY_USER = "kmuser"
PROXY_PW = f"PXPW-{uuid.uuid4().hex}"
PROXY_BASIC = "Basic " + base64.b64encode(f"{PROXY_USER}:{PROXY_PW}".encode()).decode()
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
V214_KEYS = {"source", "enabled", "server", "pac", "supported", "bypass"}

PASS = 0
FAIL = 0
FAILURES = []
# Every (status, headers, body) an engine sent back for status / refresh calls: checked for secrets.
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


def pick_port():
    for p in range(PORT_LO, PORT_HI + 1):
        if p not in _USED_PORTS and port_free(p):
            _USED_PORTS.add(p)
            return p
    raise RuntimeError(f"no free port in {PORT_LO}-{PORT_HI}")


def raw_req(base, method, path, body=None, headers=None, timeout=60):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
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
    def __init__(self, name, system_proxy):
        self.name = name
        self.system_proxy = system_proxy
        self.port = pick_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.data_dir = RUN_ROOT / f"data_{name}"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        for k in ("KAMELEO_API_TOKEN", "KAMELEO_GEOIP_URL", "KAMELEO_ALLOW_PLAINTEXT_GEOIP", "RUST_LOG",
                  "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            env.pop(k, None)
        env["KAMELEO_IGNORE_LEGACY"] = "1"
        env["KAMELEO_SYSTEM_PROXY"] = system_proxy
        env["RUST_LOG"] = "debug"
        self.log_path = RUN_ROOT / f"engine-{name}.log"
        self.log = open(self.log_path, "wb")
        try:
            self.proc = subprocess.Popen(
                [str(ENGINE), "--host", "127.0.0.1", "--port", str(self.port), "--data-dir", str(self.data_dir)],
                stdin=subprocess.DEVNULL,
                stdout=self.log,
                stderr=subprocess.STDOUT,
                env=env,
                creationflags=NO_WINDOW,
            )
        except Exception:
            self.log.close()  # never started: do not leak the handle (the run dir is removed at the end)
            raise
        ENGINES.append(self)
        deadline = time.time() + 60
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self.log.close()  # the engine is gone: do not leak the handle (the run dir is removed at the end)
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
        st, _, raw = self.raw(method, path, body=body, token=token, headers=headers, timeout=timeout)
        return st, parse_json(raw)

    def status(self, token=True):
        st, hdrs, raw = self.raw("GET", STATUS, token=token)
        SEEN.append((st, hdrs, raw))
        return st, hdrs, parse_json(raw)

    def refresh(self, body, timeout=120):
        st, hdrs, raw = self.raw("POST", ROUTE, body=body, timeout=timeout)
        SEEN.append((st, hdrs, raw))
        return st, parse_json(raw)

    def stop(self):
        if self.proc.poll() is None:
            try:
                self.j("POST", "/api/profiles/stop-all", {}, timeout=60)
            except Exception:
                pass
            subprocess.run(
                ["taskkill", "/PID", str(self.proc.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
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


class MockProxy:
    """Raw-socket HTTP proxy on 127.0.0.1. Counts accepted connections (the engine's reachability probe included)
    and records requests. An absolute-form GET of http://203.0.113.7:<any port>/... and an origin-form GET (a
    direct call to the mock itself) are answered 200 by the mock (never forwarded); every CONNECT and anything else
    is answered 502."""

    def __init__(self):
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
    def _reply(c, status, body=b"", ctype="application/json"):
        head = f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n"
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
                self.requests.append({"method": method, "target": target, "auth": hdrs.get("proxy-authorization")})
            proxied_get = method == "GET" and target.startswith(f"http://{FAKE_HOST}:")
            direct_get = method == "GET" and target.startswith("/")
            if proxied_get or direct_get:
                self._reply(c, "200 OK", json.dumps({"success": True, "msg": "rotated"}).encode("utf-8"))
            else:
                self._reply(c, "502 Bad Gateway")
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


def status_want(enabled, shown, source="env"):
    """The exact status of an env override: `shown` is the proxy of both schemes (or None)."""
    return {"source": source, "enabled": enabled, "server": shown, "pac": False, "supported": shown is not None,
            "bypass": [], "schemes": {"http": shown, "https": shown}}


def rf(j):
    return j.get("refresh") or {}


def route_of(j):
    r = rf(j)
    return r.get("route"), r.get("proxy"), r.get("routeNote")


# ---------------------------------------------------------------------------------------------------------------------


def test_shapes(cases):
    section("SC-1 exact status shape per KAMELEO_SYSTEM_PROXY value")
    for eng, want in cases:
        st, hdrs, j = eng.status()
        shown_env = eng.system_proxy.replace(PROXY_PW, "***")
        check("SC-1", f"{eng.name} ({shown_env!r}): 200 and exactly {json.dumps(want['schemes'])}",
              st == 200 and j == want, f"{st} {j}")
        check("SC-1", f"{eng.name}: Cache-Control: no-store", no_store(hdrs), f"{hdrs}")
        check("SC-1", f"{eng.name}: every v2.1.4 field still present, plus schemes only",
              set(j.keys()) == V214_KEYS | {"schemes"}, f"{sorted(j.keys())}")
    eng = cases[0][0]
    st, _, j = eng.status(token=False)
    check("SC-1", "normal /api auth: a tokenless same-user client may read it (200, same body)",
          st == 200 and j == cases[0][1], f"{st} {j}")
    st, h = eng.j("GET", "/api/health")
    check("SC-1", "/api/health still advertises proxyRefresh and proxyRefreshSystemProxy",
          st == 200 and h.get("proxyRefresh") is True and h.get("proxyRefreshSystemProxy") is True, f"{st} {h}")


def test_consistency(engines):
    section("SC-2 schemes vs server / supported on every engine")
    for eng in engines:
        st, _, j = eng.status()
        sc = j.get("schemes")
        ok_keys = isinstance(sc, dict) and set(sc.keys()) == {"http", "https"}
        check("SC-2", f"{eng.name}: schemes is an object with exactly http / https", st == 200 and ok_keys, f"{j}")
        if not ok_keys:
            continue
        values_ok = all(v is None or (isinstance(v, str) and v) for v in sc.values())
        server = sc["https"] if sc["https"] is not None else sc["http"]
        check("SC-2", f"{eng.name}: server is schemes.https, else schemes.http; supported == server set",
              values_ok and j.get("server") == server and j.get("supported") is (server is not None), f"{j}")
        check("SC-2", f"{eng.name}: a switched-off proxy has no scheme",
              j.get("enabled") is True or (sc["http"] is None and sc["https"] is None), f"{j}")


def test_routes(e_live, e_nulls, px):
    section("SC-3 schemes is what the refresh really uses")
    st, _, s = e_live.status()
    sc = s.get("schemes") or {}
    check("SC-3", "live mock engine: both schemes name the mock proxy",
          st == 200 and sc == {"http": f"127.0.0.1:{px.port}", "https": f"127.0.0.1:{px.port}"}, f"{s}")

    _, reqs0 = px.snapshot()
    st, j = e_live.refresh({"refreshUrl": f"http://{FAKE_HOST}:{px.port}/rotate?key=k1", "checkIp": False,
                            "settleMs": 0})
    check("SC-3", "http link: ok through the system proxy, refresh.proxy == schemes.http",
          st == 200 and j.get("ok") is True and route_of(j) == ("system_proxy", sc.get("http"), None), f"{st} {j}")
    _, reqs1 = px.snapshot()
    new = reqs1[len(reqs0):]
    check("SC-3", "http link: the mock got one absolute-form GET with the proxy credentials",
          len(new) == 1 and new[0]["method"] == "GET" and new[0]["target"].startswith(f"http://{FAKE_HOST}:")
          and new[0]["auth"] == PROXY_BASIC, f"{[(x['method'], x['target']) for x in new]}")

    st, j = e_live.refresh({"refreshUrl": f"https://{FAKE_HOST}:{px.port}/rotate?key=k2", "settleMs": 0})
    check("SC-3", "https link: CONNECT refused -> proxy_connect, refresh.proxy == schemes.https",
          st == 200 and rf(j).get("code") == "proxy_connect"
          and route_of(j) == ("system_proxy", sc.get("https"), None), f"{st} {j}")
    _, reqs2 = px.snapshot()
    new = reqs2[len(reqs1):]
    check("SC-3", "https link: the mock got one CONNECT to the link's host:port",
          len(new) == 1 and new[0]["method"] == "CONNECT" and new[0]["target"] == f"{FAKE_HOST}:{px.port}",
          f"{[(x['method'], x['target']) for x in new]}")

    # schemes null: no proxy for any link. A loopback link (the mock answers its origin-form GET directly) shows the
    # route the refresh took; the mock sees exactly that one direct request (never a probe or a proxied request).
    for eng, note in e_nulls:
        st, _, s = eng.status()
        check("SC-3", f"{eng.name}: schemes both null",
              st == 200 and s.get("schemes") == {"http": None, "https": None}, f"{s}")
        conns0, reqs0 = px.snapshot()
        st, j = eng.refresh({"refreshUrl": f"http://127.0.0.1:{px.port}/rotate?key=k3", "checkIp": False,
                             "settleMs": 0})
        time.sleep(0.2)  # let the mock's accept loop count every connection
        conns1, reqs1 = px.snapshot()
        new = reqs1[len(reqs0):]
        check("SC-3", f"{eng.name}: ok, route direct, proxy null, routeNote {note}",
              st == 200 and j.get("ok") is True and route_of(j) == ("direct", None, note), f"{st} {j}")
        check("SC-3", f"{eng.name}: one direct origin-form request, nothing else",
              conns1 - conns0 == 1 and len(new) == 1 and new[0]["target"].startswith("/rotate")
              and new[0]["auth"] is None, f"conns {conns1 - conns0} {new}")


def test_secrecy(engines):
    section("SC-4 secrecy")
    secrets = [PROXY_PW, PROXY_BASIC.split(" ", 1)[1], f"{PROXY_USER}:"]
    leaks = []
    for st, hdrs, raw in SEEN:
        blob = raw.decode("utf-8", "replace") + json.dumps(hdrs)
        for s in secrets:
            if s in blob:
                leaks.append((st, s[:8], blob[:300]))
    check("SC-4", f"no status / refresh answer contains the proxy credentials ({len(SEEN)} answers)",
          not leaks and len(SEEN) > 10, f"{leaks[:3]}")
    for eng in engines:
        log = eng.log_path.read_bytes().decode("utf-8", "replace") if eng.log_path.exists() else ""
        hit = [s[:8] for s in secrets if s in log]
        check("SC-4", f"engine log {eng.name} contains no proxy credentials", bool(log) and not hit,
              f"chars={len(log)} found={hit}")


def main():
    print(f"Using engine binary: {ENGINE} (from {ENGINE_SOURCE})")
    if not ENGINE.exists():
        print("engine binary missing")
        print("\nRESULT: 0/1")
        return 2
    RUN_ROOT.mkdir(parents=True, exist_ok=True)
    px = MockProxy()
    live = f"127.0.0.1:{px.port}"
    try:
        e_live = Engine("live", f"http://{PROXY_USER}:{PROXY_PW}@{live}")
        e_plain = Engine("plain", "127.0.0.1:7890")
        e_url = Engine("url", "HTTP://127.0.0.1:7891/")
        e_v6 = Engine("ipv6", "[::1]:7892")
        e_dom = Engine("domain", "Proxy.Example:8080")
        e_off = Engine("off", "off")
        e_none = Engine("none", " NONE ")
        e_socks = Engine("socks", f"socks5://{live}")
        e_proto = Engine("perproto", f"http={live}")
        e_garbage = Engine("garbage", "garbage")
        cases = [
            (e_live, status_want(True, live)),
            (e_plain, status_want(True, "127.0.0.1:7890")),
            (e_url, status_want(True, "127.0.0.1:7891")),
            (e_v6, status_want(True, "[::1]:7892")),
            (e_dom, status_want(True, "proxy.example:8080")),
            (e_off, status_want(False, None)),
            (e_none, status_want(False, None)),
            (e_socks, status_want(True, None)),
            (e_proto, status_want(True, None)),
            (e_garbage, status_want(True, None)),
        ]
        for fn, args in [
            (test_shapes, (cases,)),
            (test_consistency, (list(ENGINES),)),
            (test_routes, (e_live, [(e_off, "no_system_proxy"), (e_socks, "system_proxy_unsupported"),
                                    (e_proto, "system_proxy_unsupported")], px)),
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
        px.close()
    try:
        test_secrecy(ENGINES)
    except Exception as e:
        check("test_secrecy", "section raised", False, repr(e))
    alive = [e.name for e in ENGINES if e.proc.poll() is None]
    check("cleanup", "every engine started here was stopped by PID", not alive, f"{alive}")
    time.sleep(1.0)
    shutil.rmtree(RUN_ROOT, ignore_errors=True)
    try:
        RUN_ROOT.parent.rmdir()  # only when empty (another run may still use it)
    except OSError:
        pass
    total = PASS + FAIL
    print(f"\n{PASS} passed, {FAIL} failed")
    for f in FAILURES:
        print(f"  - {f}")
    print(f"RESULT: {PASS}/{total}")
    return 0 if FAIL == 0 and total > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
