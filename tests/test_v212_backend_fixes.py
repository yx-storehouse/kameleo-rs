#!/usr/bin/env python3
"""
Live end-to-end suite for the kameleo-rs v2.1.2 backend fixes (integration of the security and
anti-detect audit lanes).

Runs against the compiled `target/release/kameleo-engine.exe` (falls back to `target/debug`), the real
Chroma 158/156 and Junglefox 158 kernels found next to that engine (`target/<profile>/kernels`) and the
`c.db` next to it. Only headless profiles are started; the only web servers contacted are local
`http.server` probes bound to 127.0.0.1. Engines listen on 5600-5699, probes on 5700-5799.

Every engine started here is stopped by PID (`taskkill /PID <pid> /T /F` after `stop-all`), and all
state lives under `target/v212_tmp/` which is removed at the end.

Covered:
  * blocked launch arguments (live command line), zip import drops arguments, legacy import sanitization
  * profile id case aliasing / reserved ids
  * encrypted vault round trip, 409 conflict, 413 oversize
  * strict-mode UI cookie
  * 409 start-conflict mapping, timezone 400
  * cookie partitionKey string injection (offline staged + online), Cookies-DB VIEW rejection
  * kpp with a non-ASCII (Chinese) data dir
  * deviceMemory bucket, Edge UA / UA-CH builds, browser-aware speech voices, kernel pin warning
  * recycle bin round trip (trash/list/restore keeps id + cookies, 409 while running, batch, purge, 400)
  * same-user tokenless access still works for the engine's own OS user
"""
import json
import os
import pathlib
import re
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
import io
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENGINE = ROOT / "target" / "release" / "kameleo-engine.exe"
if not ENGINE.exists():
    ENGINE = ROOT / "target" / "debug" / "kameleo-engine.exe"
RUN_ROOT = ROOT / "target" / "v212_tmp" / f"run-{uuid.uuid4().hex[:8]}"

PASS = 0
FAIL = 0
FAILURES = []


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


def port_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


_USED_PORTS = set()


def pick_port(lo, hi):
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


def req_json(base, method, path, body=None, headers=None, timeout=60):
    st, _, raw = raw_req(base, method, path, body=body, headers=headers, timeout=timeout)
    try:
        obj = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        obj = {"_raw": raw.decode("utf-8", "replace")}
    return st, obj


class Engine:
    def __init__(self, name, data_dir, extra_env=None, drop_ignore_legacy=False):
        self.name = name
        self.port = pick_port(5600, 5699)
        self.base = f"http://127.0.0.1:{self.port}"
        self.data_dir = pathlib.Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        for k in ("KAMELEO_API_TOKEN", "KAMELEO_GEOIP_URL", "KAMELEO_ALLOW_PLAINTEXT_GEOIP"):
            env.pop(k, None)
        env["KAMELEO_IGNORE_LEGACY"] = "1"
        if drop_ignore_legacy:
            env.pop("KAMELEO_IGNORE_LEGACY", None)
        env.update(extra_env or {})
        self.token_env = (extra_env or {}).get("KAMELEO_API_TOKEN")
        self.log_path = RUN_ROOT / f"engine-{name}.log"
        self.log = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [str(ENGINE), "--host", "127.0.0.1", "--port", str(self.port), "--data-dir", str(self.data_dir)],
            stdout=self.log,
            stderr=subprocess.STDOUT,
            env=env,
        )
        hdr = {"X-Kameleo-Token": self.token_env} if self.token_env else {}
        deadline = time.time() + 30
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"engine {name} exited early ({self.proc.returncode}); see {self.log_path}")
            try:
                st, _, _ = raw_req(self.base, "GET", "/api/health", headers=hdr, timeout=2)
                if st == 200:
                    break
            except Exception:
                pass
            time.sleep(0.2)
        else:
            self.stop()
            raise RuntimeError(f"engine {name} did not come up on {self.base}")
        tok_file = self.data_dir / ".api_token"
        self.token = self.token_env or (tok_file.read_text(encoding="utf-8").strip() if tok_file.exists() else "")
        self.auth = {"X-Kameleo-Token": self.token}

    def j(self, method, path, body=None, token=True, headers=None, timeout=90):
        h = dict(self.auth) if token else {}
        h.update(headers or {})
        return req_json(self.base, method, path, body=body, headers=h, timeout=timeout)

    def raw(self, method, path, body=None, token=True, headers=None, timeout=90):
        h = dict(self.auth) if token else {}
        h.update(headers or {})
        return raw_req(self.base, method, path, body=body, headers=h, timeout=timeout)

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


class Probe:
    """Local page server: `/page` (HTML), `/data` (text, no CORS headers)."""

    def __init__(self):
        self.hits = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.hits.append(self.path)
                if self.path.startswith("/data"):
                    body, ct = b"CROSS_ORIGIN_SECRET_42", "text/plain"
                else:
                    body, ct = b"<!doctype html><html><head><title>probe</title></head><body>probe</body></html>", "text/html"
                self.send_response(200)
                self.send_header("Content-Type", ct)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.port = pick_port(5700, 5799)
        self.srv = ThreadingHTTPServer(("127.0.0.1", self.port), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def url(self, path, host="127.0.0.1"):
        return f"http://{host}:{self.port}{path}"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def with_page(eng, pid, fn, goto=None):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        br = p.chromium.connect_over_cdp(f"{eng.base}/cdp/{pid}", timeout=45000)
        try:
            ctx = br.contexts[0]
            pg = ctx.pages[0] if ctx.pages else ctx.new_page()
            if goto:
                pg.goto(goto, wait_until="load", timeout=30000)
            return fn(pg)
        finally:
            br.close()


VOICES_JS = """() => new Promise(resolve => {
  const done = () => resolve(speechSynthesis.getVoices().map(v => v.name + '|' + v.voiceURI));
  if (speechSynthesis.getVoices().length) return done();
  speechSynthesis.onvoiceschanged = done;
  setTimeout(done, 4000);
})"""

FETCH_JS = """async (u) => {
  try { const r = await fetch(u); const t = await r.text(); return 'READ:' + t.slice(0, 40); }
  catch (e) { return 'BLOCKED:' + e.name; }
}"""

UACH_JS = """async () => {
  if (!navigator.userAgentData) return null;
  const h = await navigator.userAgentData.getHighEntropyValues(['uaFullVersion', 'fullVersionList']);
  return { brands: navigator.userAgentData.brands, uaFullVersion: h.uaFullVersion, fullVersionList: h.fullVersionList };
}"""


def chrome_cmdlines(marker):
    ps = "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | ForEach-Object { $_.CommandLine }"
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=90
        ).stdout
    except Exception as e:
        return [f"<powershell failed: {e}>"]
    return [l for l in out.splitlines() if marker.lower() in l.lower()]


def make_cookie_db_with_view(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    con = sqlite3.connect(str(path))
    con.executescript(
        "CREATE TABLE meta(key TEXT, value TEXT);"
        "CREATE VIEW cookies AS WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r) "
        "SELECT n AS host_key, n AS name, n AS value FROM r;"
    )
    con.commit()
    con.close()


def msgpack(o):
    if o is None:
        return b"\xc0"
    if o is True:
        return b"\xc3"
    if o is False:
        return b"\xc2"
    if isinstance(o, int):
        if 0 <= o < 128:
            return bytes([o])
        if 0 <= o < 2 ** 16:
            return b"\xcd" + struct.pack(">H", o)
        if 0 <= o < 2 ** 32:
            return b"\xce" + struct.pack(">I", o)
        if -32 <= o < 0:
            return struct.pack("b", o)
        return b"\xd3" + struct.pack(">q", o)
    if isinstance(o, str):
        b = o.encode("utf-8")
        n = len(b)
        if n < 32:
            return bytes([0xA0 | n]) + b
        if n < 256:
            return b"\xd9" + bytes([n]) + b
        return b"\xda" + struct.pack(">H", n) + b
    if isinstance(o, (list, tuple)):
        n = len(o)
        head = bytes([0x90 | n]) if n < 16 else b"\xdc" + struct.pack(">H", n)
        return head + b"".join(msgpack(x) for x in o)
    if isinstance(o, dict):
        n = len(o)
        head = bytes([0x80 | n]) if n < 16 else b"\xde" + struct.pack(">H", n)
        return head + b"".join(msgpack(k) + msgpack(v) for k, v in o.items())
    raise TypeError(type(o))


def wait_listening(port, want, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.5)
            up = s.connect_ex(("127.0.0.1", port)) == 0
        if up == want:
            return True
        time.sleep(0.2)
    return False


def generate_fp(eng, **kw):
    st, fp = eng.j("POST", "/api/fingerprints/generate", kw)
    assert st == 200, f"generate {kw}: {st} {fp}"
    return fp


def create(eng, body):
    st, p = eng.j("POST", "/api/profiles", body)
    assert st == 201, f"create {body.get('name')}: {st} {p}"
    return p["id"]


def section(title):
    print(f"\n=== {title} ===")


# ---------------------------------------------------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------------------------------------------------


def test_same_user_and_vault(eng):
    section("[1] Same-user tokenless access + encrypted vault")
    st, _ = eng.j("GET", "/api/profiles", token=False)
    st_ui, _, body_ui = eng.raw("GET", "/", token=False)
    check("SAMEUSER", "tokenless loopback client of the engine's own OS user keeps working (/api, UI)",
          st == 200 and st_ui == 200 and b"kameleo-token" in body_ui, f"api={st} ui={st_ui}")

    st0, v0 = eng.j("GET", "/api/vault")
    st_nt, _ = eng.j("GET", "/api/vault", token=False)
    secret = "S3cret-" + uuid.uuid4().hex
    st1, v1 = eng.j("PUT", "/api/vault", {"baseVersion": v0.get("version", 0), "data": {"accounts": [{"password": secret}]}})
    st2, v2 = eng.j("GET", "/api/vault")
    st_conf, v_conf = eng.j("PUT", "/api/vault", {"baseVersion": v0.get("version", 0), "data": {"x": 1}})
    big = {"baseVersion": v1.get("version", 0), "data": {"blob": "A" * (9 * 1024 * 1024)}}
    st_big, _ = eng.j("PUT", "/api/vault", big)
    st3, v3 = eng.j("GET", "/api/vault")
    on_disk = (eng.data_dir / "vault.bin").read_bytes() if (eng.data_dir / "vault.bin").exists() else b""
    check("VAULT-RT", "vault GET/PUT round trip with token; tokenless GET is 401",
          st0 == 200 and st_nt == 401 and st1 == 200 and st2 == 200
          and v2.get("data", {}).get("accounts", [{}])[0].get("password") == secret
          and v2.get("version") == v1.get("version"),
          f"st0={st0} nt={st_nt} st1={st1} v1={v1} st2={st2}")
    check("VAULT-409", "stale baseVersion is rejected with 409 and does not overwrite",
          st_conf == 409 and v3.get("data", {}).get("accounts", [{}])[0].get("password") == secret,
          f"conf={st_conf} {v_conf}")
    check("VAULT-413", "oversize vault PUT (> 8 MiB) is 413 and the stored vault is unchanged",
          st_big == 413 and st3 == 200 and v3.get("version") == v1.get("version"), f"big={st_big} v3={v3.get('version')}")
    check("VAULT-DISK", "vault.bin on disk is encrypted (no plaintext secret)",
          len(on_disk) > 0 and secret.encode() not in on_disk, f"len={len(on_disk)}")


def test_ids_and_validation(eng):
    section("[2] Profile id case aliasing, reserved ids, timezone 400")
    st, p = eng.j("POST", "/api/profiles", {"id": "mixcase-v212", "name": "MixCase"})
    st_alias, p_alias = eng.j("GET", "/api/profiles/MIXCASE-V212")
    st_dup, j_dup = eng.j("POST", "/api/profiles", {"id": "MIXCASE-V212", "name": "Dup"})
    st_put, p_put = eng.j("PUT", "/api/profiles/MixCase-V212", {"name": "MixCase2"})
    # A case alias of an existing id is an id conflict: 409 like any taken id (reserved/invalid ids stay 400).
    check("ID-ALIAS", "mixed-case route ids resolve to the canonical lowercase profile; a case alias cannot be created (409)",
          st == 201 and p.get("id") == "mixcase-v212" and st_alias == 200 and p_alias.get("id") == "mixcase-v212"
          and st_dup == 409 and "already exists" in str((j_dup or {}).get("error", ""))
          and st_put == 200 and p_put.get("name") == "MixCase2",
          f"create={st} alias={st_alias} dup={st_dup} put={st_put}")
    reserved = {}
    for rid in ["trash", "TRASH", "search", "stop-all", "import", "import-legacy"]:
        reserved[rid], _ = eng.j("POST", "/api/profiles", {"id": rid, "name": "Reserved"})
    check("ID-RESERVED", "ids equal to static route segments are rejected at create (400)",
          all(v == 400 for v in reserved.values()), f"{reserved}")
    st_bad, _ = eng.j("GET", "/api/profiles/bad%20id")
    st_cdp_bad, _ = eng.j("GET", "/cdp/bad%20id/json/version")
    check("ID-INVALID", "syntactically invalid ids are 404 on profile and CDP routes",
          st_bad == 404 and st_cdp_bad == 404, f"profile={st_bad} cdp={st_cdp_bad}")
    st_del, j_del = eng.j("DELETE", "/api/profiles/MIXCASE-V212")
    st_gone, _ = eng.j("GET", "/api/profiles/mixcase-v212")
    check("DELETE-EX", "DELETE through an alias returns {deleted:true, cleanupPending:false} and removes the profile",
          st_del == 200 and j_del == {"deleted": True, "cleanupPending": False} and st_gone == 404, f"{st_del} {j_del} gone={st_gone}")

    tz_bad = {"mode": "manual", "value": "Mars/Phobos"}
    st_c, j_c = eng.j("POST", "/api/profiles", {"name": "TzBad", "spoofing": {"timezone": tz_bad}})
    pid = create(eng, {"name": "TzGood", "spoofing": {"timezone": {"mode": "manual", "value": "europe/berlin"}}})
    _, good = eng.j("GET", f"/api/profiles/{pid}")
    st_u, _ = eng.j("PUT", f"/api/profiles/{pid}", {"spoofing": {"timezone": tz_bad}})
    st_g, _ = eng.j("POST", "/api/fingerprints/generate", {"timezone": "Mars/Phobos"})
    st_g2, g2 = eng.j("POST", "/api/fingerprints/generate", {"timezone": "asia/tokyo"})
    check("TZ-400", "invalid IANA timezone is 400 on create, update and fingerprint generate; valid ones are canonicalised",
          st_c == 400 and st_u == 400 and st_g == 400 and st_g2 == 200 and "Asia/Tokyo" in json.dumps(g2)
          and good.get("spoofing", {}).get("timezone", {}).get("value") == "Europe/Berlin",
          f"create={st_c} update={st_u} gen={st_g} gen2={st_g2} stored={good.get('spoofing', {}).get('timezone')}")


def test_blocked_args_and_import(eng, probe):
    section("[3] Blocked launch arguments (live), import drops arguments")
    rdp_port = pick_port(5800, 5899)
    evil_udd = RUN_ROOT / "evil_user_data_dir"
    fp = generate_fp(eng, browserProduct="chrome", osFamily="windows")
    pid = create(eng, {
        "name": "BlockedArgs",
        "fingerprint": fp,
        "browserSettings": {
            "headless": True,
            "arguments": [
                f"--remote-debugging-port={rdp_port}",
                "--remote-allow-origins=*",
                f"--user-data-dir={evil_udd}",
                "--disable-web-security",
                "--no-sandbox",
                "--lang=fr",
                "--proxy-server=http://127.0.0.1:1",
                "--mute-audio",
            ],
        },
    })
    st, js = eng.j("POST", f"/api/profiles/{pid}/start", {})
    try:
        lines = chrome_cmdlines(pid)
        main = " ".join(lines)
        check("ARGS-LIVE", "blocked user args never reach Chroma's command line; harmless ones do",
              st == 200 and lines and f"--remote-debugging-port={rdp_port}" not in main
              and "--disable-web-security" not in main and "--no-sandbox" not in main
              and "evil_user_data_dir" not in main and "--remote-allow-origins=*" not in main
              and "--proxy-server=http://127.0.0.1:1" not in main and "--lang=fr" not in main
              and "--mute-audio" in main,
              f"start={st} {js if st != 200 else ''} cmdlines={len(lines)}")
        check("ARGS-PORT", "no debugging listener on the user-requested port, no user-data-dir created",
              not wait_listening(rdp_port, True, timeout=2.0) and not evil_udd.exists(), f"port={rdp_port}")
        if st == 200:
            res = with_page(eng, pid, lambda pg: {
                "fetch": pg.evaluate(FETCH_JS, probe.url("/data", host="localhost")),
                "lang": pg.evaluate("navigator.language"),
            }, goto=probe.url("/page"))
            check("ARGS-SOP", "--disable-web-security is ineffective: cross-origin read is still blocked; --lang ignored",
                  res["fetch"].startswith("BLOCKED") and not res["lang"].lower().startswith("fr"), f"{res}")
    finally:
        eng.j("POST", f"/api/profiles/{pid}/stop", {})

    st_e, _, z = eng.raw("GET", f"/api/profiles/{pid}/export")
    st_i, imp = eng.j("POST", "/api/profiles/import", body=z, headers={"Content-Type": "application/zip"}) if st_e == 200 else (st_e, {})
    bs = imp.get("browserSettings", {}) if isinstance(imp, dict) else {}
    check("IMPORT-ARGS", "zip import drops launch arguments, extensions and preferences",
          st_e == 200 and st_i == 201 and bs.get("arguments") == [] and bs.get("extensions") == [] and bs.get("preferences") == {},
          f"export={st_e} import={st_i} bs={bs}")
    return pid


def test_legacy_import(run_root):
    section("[4] Legacy Workspace import sanitization (fake %APPDATA%)")
    appdata = run_root / "appdata"
    ws = appdata / "Kameleo" / "Workspace" / "legacy-ws-1"
    browser = ws / "browser"
    (browser / "Default" / "Network").mkdir(parents=True, exist_ok=True)
    secret_dir = run_root / "legacy_secret_target"
    secret_dir.mkdir(parents=True, exist_ok=True)
    (secret_dir / "secret.txt").write_text("LEGACY_JUNCTION_SECRET", encoding="utf-8")
    subprocess.run(["cmd", "/c", "mklink", "/J", str(browser / "linkdir"), str(secret_dir)],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    (browser / "Local State").write_text(json.dumps({
        "os_crypt": {"encrypted_key": "RFBBUEk="},
        "browser": {"enabled_labs_experiments": ["evil-flag@1"]},
        "dns_over_https": {"mode": "secure", "templates": "https://evil.example/dns"},
    }), encoding="utf-8")
    make_cookie_db_with_view(browser / "Default" / "Network" / "Cookies")
    legacy_id = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
    doc = {"$val": {
        "Id": legacy_id,
        "Name": "LegacyEvil",
        "StartPage": "javascript:alert(1)",
        "Language": "en-US,en",
        "Timezone": {"Value": 1, "Extra": "Mars/Phobos"},
        "Fingerprint": {"Os": {"Family": {"Value": 0}}, "Browser": {"Product": {"Value": 0}, "Major": 158,
                                                                     "Version": "158.0.8127.37"}},
    }}
    (ws / "profile.bin").write_bytes(msgpack(doc))

    eng = Engine("legacy", run_root / "data_legacy", extra_env={"APPDATA": str(appdata)}, drop_ignore_legacy=True)
    try:
        st, res = eng.j("POST", "/api/profiles/import-legacy", {}, timeout=180)
        profs = res.get("profiles", []) if isinstance(res, dict) else []
        p = profs[0] if profs else {}
        pid = p.get("id", "")
        pdir = eng.data_dir / "profiles" / pid
        ls_path = pdir / "browser" / "Local State"
        ls = json.loads(ls_path.read_text(encoding="utf-8")) if ls_path.exists() else {}
        check("LEGACY-IMPORT", "legacy profile imported with unsafe startPage, invalid manual timezone and args neutralised",
              st == 200 and len(profs) == 1 and p.get("browserSettings", {}).get("startPage") == "about:blank"
              and p.get("spoofing", {}).get("timezone", {}).get("mode") == "automatic"
              and p.get("browserSettings", {}).get("arguments") == [] and p.get("legacySourceId") == legacy_id,
              f"st={st} res={json.dumps(res)[:400]}")
        check("LEGACY-FILES", "legacy browser dir copy: junction not followed, Local State reduced to os_crypt, VIEW cookie DB dropped",
              pid != "" and not (pdir / "browser" / "linkdir").exists()
              and not any(pdir.rglob("secret.txt")) and list(ls.keys()) == ["os_crypt"]
              and not (pdir / "browser" / "Default" / "Network" / "Cookies").exists(),
              f"ls_keys={list(ls.keys())} cookies_exists={(pdir / 'browser' / 'Default' / 'Network' / 'Cookies').exists()}")
        t0 = time.time()
        st_ck, ck = eng.j("GET", f"/api/profiles/{pid}/cookies")
        check("LEGACY-COOKIES", "cookies of the imported legacy profile are readable quickly (empty)",
              st_ck == 200 and ck.get("cookies") == [] and time.time() - t0 < 10, f"{st_ck} {ck}")
        st2, res2 = eng.j("POST", "/api/profiles/import-legacy", {}, timeout=180)
        st_t, _ = eng.j("POST", f"/api/profiles/{pid}/trash", {})
        st3, res3 = eng.j("POST", "/api/profiles/import-legacy", {}, timeout=180)
        check("LEGACY-DEDUPE", "re-import is deduplicated, also while the imported copy sits in the recycle bin",
              st2 == 200 and res2.get("count") == 0 and st_t == 200 and st3 == 200 and res3.get("count") == 0,
              f"again={st2}/{res2.get('count')} trash={st_t} again2={st3}/{res3.get('count')}")
    finally:
        eng.stop()


def test_strict_ui_cookie(run_root):
    section("[5] Strict-mode UI cookie")
    secret = "V212-Strict-" + uuid.uuid4().hex
    eng = Engine("strict", run_root / "data_strict", extra_env={"KAMELEO_API_TOKEN": secret})
    try:
        st_no, _, body_no = raw_req(eng.base, "GET", "/")
        st_ok, hdr_ok, body_ok = raw_req(eng.base, "GET", f"/?token={urllib.parse.quote(secret, safe='')}")
        set_cookie = hdr_ok.get("Set-Cookie", "") or hdr_ok.get("set-cookie", "")
        # The cookie is per engine port and bound to (token, client IP, port): it never carries the token.
        m = re.match(r"\s*(kameleo_ui(?:_\d+)?)=([^;]+)", set_cookie)
        cookie = f"{m.group(1)}={m.group(2)}" if m else ""
        st_ck, _, body_ck = raw_req(eng.base, "GET", "/", headers={"Cookie": cookie})
        st_idx, _, _ = raw_req(eng.base, "GET", "/index.html", headers={"Cookie": cookie})
        st_api, _ = req_json(eng.base, "GET", "/api/profiles", headers={"Cookie": cookie})
        st_api_tok, _ = req_json(eng.base, "GET", "/api/profiles", headers={"X-Kameleo-Token": secret})
        check("UI-COOKIE", "strict mode: / needs the token, sets an HttpOnly SameSite=Strict kameleo_ui cookie that only the UI index accepts",
              st_no == 401 and secret.encode() not in body_no and st_ok == 200 and "HttpOnly" in set_cookie
              and "SameSite=Strict" in set_cookie and secret not in set_cookie and st_ck == 200 and st_idx == 200 and st_api == 401 and st_api_tok == 200,
              f"no={st_no} ok={st_ok} cookie={set_cookie!r} with_cookie={st_ck}/{st_idx} api_cookie={st_api} api_tok={st_api_tok}")
    finally:
        eng.stop()


def test_live_chroma(eng, probe):
    section("[6] Live Chroma: 409 mapping, partitionKey cookies, deviceMemory, Edge, voices, pin warning")
    # ---- 409 mapping + partitionKey string cookies staged offline ----
    fp = generate_fp(eng, browserProduct="chrome", osFamily="windows")
    pid = create(eng, {"name": "Live409", "fingerprint": fp, "browserSettings": {"headless": True},
                       "spoofing": {"deviceMemory": {"mode": "manual", "value": 24}}})
    st_ck, j_ck = eng.j("POST", f"/api/profiles/{pid}/cookies", [
        {"domain": ".chips.example", "name": "part", "value": "P", "secure": True, "sameSite": "None",
         "partitionKey": "https://top.example"},
        {"domain": "example.com", "name": "plain", "value": "1"},
    ])
    results = []

    def start():
        results.append(eng.j("POST", f"/api/profiles/{pid}/start", {}))

    th = [threading.Thread(target=start) for _ in range(3)]
    for t in th:
        t.start()
    for t in th:
        t.join(120)
    codes = sorted(r[0] for r in results)
    check("START-409", "concurrent starts: one 200, the others 409 (never 500)",
          codes.count(200) >= 1 and all(c in (200, 409) for c in codes) and 409 in codes,
          f"codes={codes} bodies={[r[1] for r in results if r[0] != 200]}")
    try:
        st_put, _ = eng.j("PUT", f"/api/profiles/{pid}", {"name": "x", "proxy": {"scheme": "none"}})
        st_tr, _ = eng.j("POST", f"/api/profiles/{pid}/trash", {})
        check("RUNNING-409", "non-metadata update and trash of a running profile are 409", st_put == 409 and st_tr == 409,
              f"put={st_put} trash={st_tr}")
        st_live, live = eng.j("GET", f"/api/profiles/{pid}/cookies")
        names = {c.get("name") for c in live.get("cookies", [])}
        st_on, _ = eng.j("POST", f"/api/profiles/{pid}/cookies", [
            {"domain": ".chips2.example", "name": "part2", "value": "Q", "secure": True, "sameSite": "None",
             "partitionKey": "https://top2.example"}])
        _, live2 = eng.j("GET", f"/api/profiles/{pid}/cookies")
        names2 = {c.get("name") for c in live2.get("cookies", [])}
        check("COOKIE-PK", "string partitionKey cookies (staged offline + online) are accepted; the startup batch is not lost",
              st_ck == 200 and {"part", "plain"} <= names and st_on == 200 and "part2" in names2,
              f"stage={st_ck}/{j_ck} live={sorted(names)} online={st_on} live2={sorted(names2)}")
        dm = with_page(eng, pid, lambda pg: pg.evaluate("navigator.deviceMemory"), goto=probe.url("/page"))
        check("DEVICE-MEMORY", "manual deviceMemory 24 is reported as Chromium's bucket 16", dm == 16, f"deviceMemory={dm}")
        voices = with_page(eng, pid, lambda pg: pg.evaluate(VOICES_JS))
        check("VOICES-CHROME", "Chrome/Windows exposes Google network voices",
              any(v.startswith("Google") for v in voices), f"voices={voices[:6]}")
    finally:
        eng.j("POST", f"/api/profiles/{pid}/stop", {})

    # ---- Cookies DB VIEW rejection (offline, stopped profile) ----
    db = eng.data_dir / "profiles" / pid / "browser" / "Default" / "Network" / "Cookies"
    make_cookie_db_with_view(db)
    t0 = time.time()
    st_v, j_v = eng.j("GET", f"/api/profiles/{pid}/cookies", timeout=60)
    dt = time.time() - t0
    aside = db.with_name(db.name + ".untrusted")
    rejected = (st_v != 200) or (j_v.get("cookies") == [] and aside.exists() and not db.exists())
    check("COOKIE-VIEW", "a Cookies DB whose 'cookies' is a recursive VIEW is never queried: quarantined (or refused) quickly",
          rejected and dt < 10, f"st={st_v} dt={dt:.1f}s {j_v} aside={aside.exists()} db={db.exists()}")
    for f in (db, aside):
        if f.exists():
            f.unlink()

    # ---- Edge ----
    fp_e = generate_fp(eng, browserProduct="edge", osFamily="windows")
    eid = create(eng, {"name": "LiveEdge", "fingerprint": fp_e, "browserSettings": {"headless": True}})
    st_e, _ = eng.j("POST", f"/api/profiles/{eid}/start", {})
    try:
        res = with_page(eng, eid, lambda pg: {"ua": pg.evaluate("navigator.userAgent"), "ch": pg.evaluate(UACH_JS),
                                              "voices": pg.evaluate(VOICES_JS)}, goto=probe.url("/page")) if st_e == 200 else {}
        ua = res.get("ua", "")
        ch = res.get("ch") or {}
        fvl = {b.get("brand"): b.get("version") for b in ch.get("fullVersionList", [])}
        edge_full = fvl.get("Microsoft Edge", "")
        check("EDGE-UA", "Edge: reduced UA carries Edg/<major>.0.0.0, uaFullVersion = Edge build (not the Chromium build)",
              st_e == 200 and re.search(r"Edg/158\.0\.0\.0", ua) is not None and edge_full.startswith("158.0.")
              and ".8127." not in edge_full and ch.get("uaFullVersion") == edge_full
              and fvl.get("Chromium", "").startswith("158.0.8127."),
              f"start={st_e} ua={ua!r} ch={ch}")
        voices = res.get("voices", [])
        check("VOICES-EDGE", "Edge never exposes Google voices (Microsoft voices instead)",
              st_e == 200 and not any(v.startswith("Google") for v in voices) and any("Microsoft" in v for v in voices),
              f"voices={voices[:6]}")
    finally:
        eng.j("POST", f"/api/profiles/{eid}/stop", {})

    # ---- Kernel pin mismatch: warning + UA aligned to the kernel that actually runs ----
    fp156 = generate_fp(eng, browserProduct="chrome", osFamily="windows", majorVersion=156)
    kid = create(eng, {"name": "PinMissing", "fingerprint": fp156,
                       "browserSettings": {"headless": True, "kernelId": "chroma-157-win-x64-missing"}})
    st_k, jk = eng.j("POST", f"/api/profiles/{kid}/start", {})
    try:
        kpath = jk.get("kernelPath", "")
        m = re.search(r"chroma-(\d+)", kpath)
        kmajor = m.group(1) if m else "?"
        ua = with_page(eng, kid, lambda pg: pg.evaluate("navigator.userAgent")) if st_k == 200 else ""
        warnings = jk.get("warnings", [])
        check("PIN-WARN", "missing pinned kernel: start succeeds with a 'warnings' entry and the UA follows the running kernel",
              st_k == 200 and any("pinned kernel" in w for w in warnings) and f"Chrome/{kmajor}.0.0.0" in ua,
              f"start={st_k} kernel={kpath} warnings={warnings} ua={ua!r}")
    finally:
        eng.j("POST", f"/api/profiles/{kid}/stop", {})
    return pid


def test_canvas_seed_survives_import(eng, probe):
    section("[7] Canvas noise survives export/import; non-GUID explicit ids launch")
    fp = generate_fp(eng, browserProduct="chrome", osFamily="windows")
    pid = create(eng, {"name": "CanvasSeed", "fingerprint": fp, "browserSettings": {"headless": True},
                       "spoofing": {"canvas": "noise"}})
    js = """() => { const c = document.createElement('canvas'); c.width = 240; c.height = 60;
      const x = c.getContext('2d'); x.fillStyle = '#f60'; x.fillRect(10, 10, 100, 30);
      x.fillStyle = '#069'; x.font = '18px Arial'; x.fillText('kameleo v212 \\u263a', 4, 40);
      return c.toDataURL(); }"""

    def canvas(profile_id):
        st, _ = eng.j("POST", f"/api/profiles/{profile_id}/start", {})
        try:
            return with_page(eng, profile_id, lambda pg: pg.evaluate(js), goto=probe.url("/page")) if st == 200 else f"start={st}"
        finally:
            eng.j("POST", f"/api/profiles/{profile_id}/stop", {})

    a = canvas(pid)
    st_e, _, z = eng.raw("GET", f"/api/profiles/{pid}/export")
    st_i, imp = eng.j("POST", "/api/profiles/import", body=z, headers={"Content-Type": "application/zip"})
    b = canvas(imp.get("id")) if st_i == 201 else "import failed"
    other = create(eng, {"name": "CanvasOther", "fingerprint": fp, "browserSettings": {"headless": True},
                         "spoofing": {"canvas": "noise"}})
    c = canvas(other)
    check("CANVAS-SEED", "imported copy renders the same canvas noise as the original (kernel profileId = canvasSeed); another profile differs",
          a.startswith("data:image") and a == b and c.startswith("data:image") and c != a and imp.get("id") != pid,
          f"export={st_e} import={st_i} seed={imp.get('canvasSeed')!r} same={a == b} other_differs={c != a} a={a[:40]!r}")
    plain = create(eng, {"id": "plain_explicit_id", "name": "PlainId", "fingerprint": fp, "browserSettings": {"headless": True}})
    st_p, j_p = eng.j("POST", f"/api/profiles/{plain}/start", {})
    eng.j("POST", f"/api/profiles/{plain}/stop", {})
    check("KPP-PLAINID", "a profile with an explicit non-GUID id launches with its fingerprint applied (kpp verified)",
          st_p == 200, f"start={st_p} {j_p if st_p != 200 else ''}")


def test_kpp_chinese_dir(run_root, probe):
    section("[8] kpp with a Chinese (non-ASCII) data dir")
    eng = Engine("cjk", run_root / "数据目录_中文" / "data")
    try:
        fp = generate_fp(eng, browserProduct="chrome", osFamily="macos")
        pid = create(eng, {"name": "中文配置", "fingerprint": fp, "browserSettings": {"headless": True}})
        st, js = eng.j("POST", f"/api/profiles/{pid}/start", {})
        try:
            plat = with_page(eng, pid, lambda pg: pg.evaluate("navigator.platform"), goto=probe.url("/page")) if st == 200 else None
            check("KPP-CJK", "Chroma starts from a Chinese data dir and the kpp spoofing is applied (macOS platform)",
                  st == 200 and plat == "MacIntel", f"start={st} {js if st != 200 else ''} platform={plat!r}")
        finally:
            eng.j("POST", f"/api/profiles/{pid}/stop", {})
    finally:
        eng.stop()


def test_trash(eng):
    section("[9] Recycle bin round trip")
    pid = create(eng, {"name": "TrashRT", "tags": ["t"], "browserSettings": {"headless": True}})
    eng.j("POST", f"/api/profiles/{pid}/cookies", [{"domain": "trash.example", "name": "keep", "value": "me"}])
    _, before = eng.j("GET", f"/api/profiles/{pid}")
    st_t, jt = eng.j("POST", f"/api/profiles/{pid.upper()}/trash", {})
    st_g, _ = eng.j("GET", f"/api/profiles/{pid}")
    _, lst = eng.j("GET", "/api/profiles")
    listed = any(p.get("id") == pid for p in (lst if isinstance(lst, list) else lst.get("items", lst.get("profiles", []))))
    st_l, tl = eng.j("GET", "/api/trash")
    item = next((i for i in tl.get("items", []) if i.get("id") == pid), {})
    check("TRASH-MOVE", "trash through an id alias: hidden from profiles, listed in /api/trash with the GET-profile serialization",
          st_t == 200 and jt.get("id") == pid and st_g == 404 and not listed and st_l == 200
          and item.get("profile") == before and item.get("deletedAt"),
          f"trash={st_t}/{jt} get={st_g} listed={listed} same={item.get('profile') == before}")
    st_r, jr = eng.j("POST", f"/api/trash/{pid}/restore", {})
    _, ck = eng.j("GET", f"/api/profiles/{pid}/cookies")
    check("TRASH-RESTORE", "restore keeps the id and the cookies",
          st_r == 200 and jr.get("profile", {}).get("id") == pid
          and any(c.get("name") == "keep" and c.get("value") == "me" for c in ck.get("cookies", [])),
          f"restore={st_r} cookies={ck}")
    # 409 while running
    st_s, _ = eng.j("POST", f"/api/profiles/{pid}/start", {})
    try:
        st_busy, _ = eng.j("POST", f"/api/profiles/{pid}/trash", {})
        st_bb, jb = eng.j("POST", "/api/profiles/trash", {"ids": [pid]})
    finally:
        eng.j("POST", f"/api/profiles/{pid}/stop", {})
    check("TRASH-409", "trash of a running profile is 409 (single and batch item)",
          st_s == 200 and st_busy == 409 and st_bb == 200 and jb.get("results", [{}])[0].get("status") == 409,
          f"start={st_s} busy={st_busy} batch={jb}")
    # batch + purge
    a = create(eng, {"name": "BatchA"})
    b = create(eng, {"name": "BatchB"})
    st_bt, jbt = eng.j("POST", "/api/profiles/trash", {"ids": [a, b, "does-not-exist"]})
    res = {r.get("id"): r for r in jbt.get("results", [])}
    st_rb, jrb = eng.j("POST", "/api/trash/restore", {"ids": [a]})
    st_p1, jp1 = eng.j("DELETE", f"/api/trash/{b}")
    st_t2, _ = eng.j("POST", f"/api/profiles/{a}/trash", {})
    st_bad1, _ = eng.j("DELETE", "/api/trash?olderthandays=1")
    st_bad2, _ = eng.j("DELETE", "/api/trash?olderThanDays=abc")
    st_bad3, _ = eng.j("POST", "/api/profiles/trash", {"ids": "nope"})
    _, tl_mid = eng.j("GET", "/api/trash")
    st_keep, jkeep = eng.j("DELETE", "/api/trash?olderThanDays=30")
    st_pa, jpa = eng.j("DELETE", "/api/trash")
    _, tl_end = eng.j("GET", "/api/trash")
    check("TRASH-BATCH", "batch trash reports per-item results (404 for unknown); batch restore works",
          st_bt == 200 and res.get(a, {}).get("trashed") is True and res.get(b, {}).get("trashed") is True
          and res.get("does-not-exist", {}).get("status") == 404 and st_rb == 200
          and jrb.get("results", [{}])[0].get("restored") is True, f"batch={jbt} restore={jrb}")
    check("TRASH-PURGE", "purge one / older-than / all; unknown or malformed query is 400 and purges nothing",
          st_p1 == 200 and jp1.get("purged") is True and st_t2 == 200 and st_bad1 == 400 and st_bad2 == 400
          and st_bad3 == 400 and any(i.get("id") == a for i in tl_mid.get("items", []))
          and st_keep == 200 and jkeep.get("purged") == 0 and st_pa == 200 and jpa.get("purged", 0) >= 1
          and tl_end.get("items") == [],
          f"p1={st_p1}/{jp1} bad={st_bad1},{st_bad2},{st_bad3} keep={jkeep} all={jpa} end={tl_end}")


def test_running_metadata_edit(eng):
    section("[10] Running profile: only name / notes / tags / folder are editable")
    for product in ("chrome", "firefox"):
        tag = f"META-RUN-{product.upper()}"
        pid = create(eng, {"name": f"MetaRun-{product}", "notes": "n0", "tags": ["a"], "folder": "F0",
                           "browserProduct": product, "browserSettings": {"headless": True}})
        _, before = eng.j("GET", f"/api/profiles/{pid}")
        st_s, js = eng.j("POST", f"/api/profiles/{pid}/start", {})
        try:
            st_m, jm = eng.j("PUT", f"/api/profiles/{pid}",
                             {"id": pid, "name": "Renamed", "notes": "n1", "tags": ["x", "y"], "folder": "Proj"})
            st_px, jpx = eng.j("PUT", f"/api/profiles/{pid}", {"name": "X", "proxy": {"scheme": "none"}})
            st_fp, _ = eng.j("PUT", f"/api/profiles/{pid}", {"fingerprint": {}})
            st_tr, _ = eng.j("POST", f"/api/profiles/{pid}/trash", {})
            _, mid = eng.j("GET", f"/api/profiles/{pid}")
        finally:
            eng.j("POST", f"/api/profiles/{pid}/stop", {})
        time.sleep(1.0)
        _, after = eng.j("GET", f"/api/profiles/{pid}")
        st_full, jfull = eng.j("PUT", f"/api/profiles/{pid}", {"notes": "after-stop", "browserSettings": {"headless": True}})
        same_rest = all(after.get(k) == before.get(k) for k in ("fingerprint", "proxy", "spoofing", "browserSettings", "createdAt"))
        check(tag, f"{product}: headless profile started", st_s == 200, f"start={st_s} {js}")
        check(tag + "-PUT", f"{product}: metadata-only PUT while running is applied",
              st_s == 200 and st_m == 200 and jm.get("name") == "Renamed" and jm.get("notes") == "n1"
              and jm.get("tags") == ["x", "y"] and jm.get("folder") == "Proj" and mid.get("name") == "Renamed",
              f"start={st_s} put={st_m} {jm}")
        check(tag + "-409", f"{product}: proxy / fingerprint PUT and trash are still 409 while running",
              st_px == 409 and st_fp == 409 and st_tr == 409 and mid.get("proxy") == before.get("proxy"),
              f"proxy={st_px} {jpx} fp={st_fp} trash={st_tr}")
        check(tag + "-KEEP", f"{product}: the edit survives the window closing; nothing else changed",
              after.get("name") == "Renamed" and after.get("notes") == "n1" and after.get("tags") == ["x", "y"]
              and after.get("folder") == "Proj" and same_rest and st_full == 200 and jfull.get("notes") == "after-stop"
              and jfull.get("name") == "Renamed",
              f"after={ {k: after.get(k) for k in ('name', 'notes', 'tags', 'folder')} } same_rest={same_rest} full={st_full}")
        eng.j("DELETE", f"/api/profiles/{pid}")


def main():
    print(f"Using engine binary: {ENGINE}")
    if not ENGINE.exists():
        print("engine binary missing")
        return 2
    RUN_ROOT.mkdir(parents=True, exist_ok=True)
    probe = Probe()
    engines = []
    try:
        main_eng = Engine("main", RUN_ROOT / "data_main")
        engines.append(main_eng)
        for fn, args in [
            (test_same_user_and_vault, (main_eng,)),
            (test_ids_and_validation, (main_eng,)),
            (test_blocked_args_and_import, (main_eng, probe)),
            (test_live_chroma, (main_eng, probe)),
            (test_trash, (main_eng,)),
            (test_running_metadata_edit, (main_eng,)),
            (test_canvas_seed_survives_import, (main_eng, probe)),
            (test_legacy_import, (RUN_ROOT,)),
            (test_strict_ui_cookie, (RUN_ROOT,)),
            (test_kpp_chinese_dir, (RUN_ROOT, probe)),
        ]:
            try:
                fn(*args)
            except Exception as e:  # keep going: report the section as failed
                check(fn.__name__, "section raised", False, repr(e))
    finally:
        for e in engines:
            e.stop()
        probe.close()
        time.sleep(1.0)
        shutil.rmtree(RUN_ROOT, ignore_errors=True)
    print(f"\nRESULT: {PASS} passed, {FAIL} failed")
    for f in FAILURES:
        print(f"  - {f}")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
