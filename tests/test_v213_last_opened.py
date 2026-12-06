#!/usr/bin/env python3
"""
Live end-to-end suite for kameleo-rs v2.1.3 F3: the server-owned "last opened" time (`lastOpenedAt`).

Runs against the compiled `target/release/kameleo-engine.exe` (falls back to `target/debug`), the real Chroma and
Junglefox kernels next to that engine (`target/<profile>/kernels`) and the `c.db` next to it. Only headless profiles
without a proxy and with a manual timezone are started (no GeoIP lookup is needed; KAMELEO_GEOIP_URL points at a
local mock anyway). Nothing outside 127.0.0.1 is contacted by this suite. Engines and the mock listen on 6300-6399.
Five real launches in total.

Every engine started here is stopped by PID (`taskkill /PID <pid> /T /F` after `stop-all`), and all state lives under
`target/v213_tmp/` which is removed at the end.

Covered:
  * MIGRATION: a v2.1.2 database (8-column `profiles` table) gains the nullable `last_opened_at` column on open; the
    old row reads without `lastOpenedAt`, a launch stamps it, a restart keeps it and logs no migration error
  * START STAMP (Chroma + Junglefox): RFC 3339 `+00:00` value inside the request window and next to `startedAt`;
    `updatedAt` untouched; a repeated start of a running profile does not re-stamp; a relaunch stamps a later value
  * NO STAMP ON FAILURE: a tampered row (socks5 port 0) fails with 500 and is not stamped; 404 for unknown ids
  * METADATA WHILE RUNNING: PUT {name} keeps/returns the value, writes data_json / profile.json without it and
    changes updated_at; a body carrying lastOpenedAt is 409 while running; deterministic start-vs-metadata race
    (start retried on 409, sequential PUTs while it is in flight, assertions only on what returned 200)
  * OTHER PATHS: stopped full PUT ignores a client value; duplicate / export / import (also a crafted archive) never
    carry it; trash keeps it out of the listing and restore brings it back
  * SEARCH (sort + range + substring filter), /api/health feature flag, Origin-bearing tokenless request still refused
"""
import datetime
import io
import json
import os
import pathlib
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENGINE = ROOT / "target" / "release" / "kameleo-engine.exe"
if not ENGINE.exists():
    ENGINE = ROOT / "target" / "debug" / "kameleo-engine.exe"
RUN_ROOT = ROOT / "target" / "v213_tmp" / f"lastopened-{uuid.uuid4().hex[:8]}"
PORT_LO, PORT_HI = 6300, 6399

KEY = "lastOpenedAt"
FORGED = "2000-01-01T00:00:00+00:00"
RFC3339_UTC = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?\+00:00$")
V212_SCHEMA = (
    "CREATE TABLE profiles (id TEXT PRIMARY KEY, name TEXT NOT NULL, folder TEXT NOT NULL DEFAULT 'Default', "
    "tags_json TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '', data_json TEXT NOT NULL, "
    "created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
)
V212_INSERT = (
    "INSERT INTO profiles (id, name, folder, tags_json, notes, data_json, created_at, updated_at) "
    "VALUES (?, ?, 'Default', '[]', '', ?, ?, ?)"
)
TZ_MANUAL = {"timezone": {"mode": "manual", "value": "Europe/Berlin"}}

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


def req_json(base, method, path, body=None, headers=None, timeout=60):
    st, _, raw = raw_req(base, method, path, body=body, headers=headers, timeout=timeout)
    try:
        obj = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        obj = {"_raw": raw.decode("utf-8", "replace")}
    return st, obj


class GeoMock:
    """Local stand-in for a GeoIP provider (KAMELEO_GEOIP_URL). No-proxy profiles never need it; hits are reported."""

    def __init__(self):
        self.hits = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.hits.append(self.path)
                body = json.dumps({"success": True, "ip": "127.0.0.1", "country_code": "DE", "latitude": 52.52,
                                   "longitude": 13.405, "timezone": {"id": "Europe/Berlin"}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.port = pick_port()
        self.srv = ThreadingHTTPServer(("127.0.0.1", self.port), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.port}/geo"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


class Engine:
    def __init__(self, name, data_dir, extra_env=None):
        self.name = name
        self.port = pick_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.data_dir = pathlib.Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        for k in ("KAMELEO_API_TOKEN", "KAMELEO_GEOIP_URL", "KAMELEO_ALLOW_PLAINTEXT_GEOIP"):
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
        self.db_path = self.data_dir / "kameleo_local.db"

    def j(self, method, path, body=None, token=True, headers=None, timeout=90):
        h = dict(self.auth) if token else {}
        h.update(headers or {})
        return req_json(self.base, method, path, body=body, headers=h, timeout=timeout)

    def raw(self, method, path, body=None, token=True, headers=None, timeout=90):
        h = dict(self.auth) if token else {}
        h.update(headers or {})
        return raw_req(self.base, method, path, body=body, headers=h, timeout=timeout)

    def log_text(self):
        try:
            self.log.flush()
        except Exception:
            pass
        return self.log_path.read_bytes().decode("utf-8", "replace")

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


# ---------------------------------------------------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------------------------------------------------


def parse_ts(s):
    """RFC 3339 UTC -> Unix seconds. The fraction is cut to 6 digits (fromisoformat rejects 7-9 digits)."""
    m = re.match(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?([+-]\d\d:\d\d)$", s or "")
    if not m:
        raise ValueError(f"not an RFC 3339 timestamp: {s!r}")
    frac = (m.group(2) or "")[:6].ljust(6, "0")
    return datetime.datetime.fromisoformat(f"{m.group(1)}.{frac}{m.group(3)}").timestamp()


def iso_utc(ts):
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).isoformat()


def db_row(eng, pid):
    """(data_json, last_opened_at, updated_at) read directly (concurrent read under WAL while the engine runs)."""
    con = sqlite3.connect(str(eng.db_path), timeout=15)
    try:
        return con.execute("SELECT data_json, last_opened_at, updated_at FROM profiles WHERE id = ?", (pid,)).fetchone()
    finally:
        con.close()


def profile_json_file(eng, pid):
    p = eng.data_dir / "profiles" / pid / "profile.json"
    return p.read_text(encoding="utf-8") if p.exists() else ""


def create(eng, body):
    st, p = eng.j("POST", "/api/profiles", body)
    assert st == 201, f"create {body.get('name')}: {st} {p}"
    return p


def headless(name, product, **extra):
    body = {"name": name, "browserProduct": product, "browserSettings": {"headless": True},
            "proxy": {"scheme": "none"}, "spoofing": dict(TZ_MANUAL)}
    body.update(extra)
    return body


def get(eng, pid):
    st, p = eng.j("GET", f"/api/profiles/{pid}")
    return p if st == 200 else {}


def start_retrying(eng, pid, deadline_s=90):
    """POST start, retried while it is 409 (an offline write such as a full PUT holds the profile briefly)."""
    end = time.time() + deadline_s
    retries = 0
    while True:
        t0 = time.time()
        st, js = eng.j("POST", f"/api/profiles/{pid}/start", {}, timeout=120)
        t1 = time.time()
        if st != 409 or time.time() > end:
            return st, js, t0, t1, retries
        retries += 1
        time.sleep(0.1)


def stop(eng, pid):
    st, _ = eng.j("POST", f"/api/profiles/{pid}/stop", {}, timeout=60)
    return st


def zip_bytes(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def check_stamp(tag, eng, pid, js, t0, t1, updated0):
    """The value of a launch that just returned 200: format, request window, next to startedAt, updatedAt untouched,
    stored only in the column."""
    p = get(eng, pid)
    lo = p.get(KEY)
    ok_fmt = isinstance(lo, str) and RFC3339_UTC.match(lo) is not None
    check(tag + "-FMT", "lastOpenedAt is an RFC 3339 UTC string with a +00:00 offset", ok_fmt, f"value={lo!r}")
    if not ok_fmt:
        return None
    ts = parse_ts(lo)
    started = js.get("startedAt")
    check(tag + "-WINDOW", "stamped inside the start request window and next to status.startedAt",
          t0 - 1 <= ts <= t1 + 1 and isinstance(started, (int, float)) and abs(ts - started) < 5,
          f"t0={t0:.3f} value={ts:.3f} t1={t1:.3f} startedAt={started}")
    row = db_row(eng, pid)
    check(tag + "-ONLY-COLUMN", "the start writes only last_opened_at: updatedAt unchanged, data_json and profile.json "
                                "never contain the key",
          p.get("updatedAt") == updated0 and row is not None and row[1] == lo and KEY not in row[0]
          and KEY not in profile_json_file(eng, pid),
          f"updatedAt {updated0} -> {p.get('updatedAt')} column={row[1] if row else None}")
    return lo


# ---------------------------------------------------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------------------------------------------------


def test_migration(main, extra_env):
    section("[1] MIGRATION: a v2.1.2 database gains last_opened_at; launch stamps it; restart keeps it")
    # A valid headless profile as v2.1.2 stored it (data_json from the engine's own normalization).
    tmpl = create(main, headless("Legacy212", "chrome"))
    st_d, _ = main.j("DELETE", f"/api/profiles/{tmpl['id']}")
    pid = "legacy-v212-row"
    prof = {k: v for k, v in tmpl.items() if k not in ("status", KEY)}
    prof["id"] = pid
    data = RUN_ROOT / "data_mig"
    (data / "profiles" / pid / "browser" / "Default").mkdir(parents=True, exist_ok=True)
    (data / "profiles" / pid / "profile.json").write_text(json.dumps(prof, indent=2), encoding="utf-8")
    con = sqlite3.connect(str(data / "kameleo_local.db"))
    con.execute(V212_SCHEMA)
    con.execute(V212_INSERT, (pid, prof["name"], json.dumps(prof), prof["createdAt"], prof["updatedAt"]))
    con.commit()
    con.close()

    mig = Engine("mig", data, extra_env)
    try:
        st_l, lst = mig.j("GET", "/api/profiles")
        item = next((p for p in lst.get("profiles", []) if p.get("id") == pid), None)
        p_one = get(mig, pid)
        con = sqlite3.connect(str(mig.db_path), timeout=15)
        cols = {r[1]: r for r in con.execute("PRAGMA table_info(profiles)").fetchall()}
        con.close()
        col = cols.get("last_opened_at")
        check("MIG-COLUMN", "engine start adds the nullable TEXT column last_opened_at (no default) to the v2.1.2 table",
              st_d == 200 and col is not None and col[2] == "TEXT" and col[3] == 0 and col[4] is None and len(cols) == 9,
              f"delete={st_d} cols={list(cols)} col={col}")
        check("MIG-READ", "the v2.1.2 row is listed and read without a lastOpenedAt key (never opened, no backfill)",
              st_l == 200 and item is not None and KEY not in item and p_one.get("id") == pid and KEY not in p_one,
              f"list={st_l} item={None if item is None else sorted(item)}")
        updated0 = p_one.get("updatedAt")
        st_s, js, t0, t1, _ = start_retrying(mig, pid)
        check("MIG-START", "the migrated headless profile launches (200)", st_s == 200, f"start={st_s} {js}")
        lo = check_stamp("MIG-STAMP", mig, pid, js, t0, t1, updated0) if st_s == 200 else None
        stop(mig, pid)
    finally:
        mig.stop()
    time.sleep(1.0)
    mig2 = Engine("mig2", data, extra_env)
    try:
        st_h, h = mig2.j("GET", "/api/health")
        p_after = get(mig2, pid)
        log = mig.log_path.read_bytes().decode("utf-8", "replace") + mig2.log_text()
        check("MIG-RESTART", "restart on the upgraded data dir: health ok + flag, no migration error, value persisted",
              st_h == 200 and h.get("status") == "ok" and h.get("profileLastOpenedAt") is True
              and "Could not add column" not in log and lo is not None and p_after.get(KEY) == lo,
              f"health={st_h} flag={h.get('profileLastOpenedAt')} value={p_after.get(KEY)} expected={lo}")
    finally:
        mig2.stop()


def test_chroma(eng):
    section("[2] START STAMP + METADATA WHILE RUNNING + race (Chroma, 3 launches)")
    p = create(eng, headless("LastOpenChroma", "chrome", notes="n0"))
    pid = p["id"]
    p0 = get(eng, pid)
    row0 = db_row(eng, pid)
    check("CH-NEW", "create response and GET have no lastOpenedAt; the column is NULL",
          KEY not in p and KEY not in p0 and row0 is not None and row0[1] is None, f"row={row0[1] if row0 else None}")
    st_s, js, t0, t1, _ = start_retrying(eng, pid)
    check("CH-START", "headless Chroma launches (200)", st_s == 200, f"start={st_s} {js}")
    if st_s != 200:
        return pid
    lo1 = check_stamp("CH-STAMP", eng, pid, js, t0, t1, p0.get("updatedAt"))
    try:
        st_again, js_again = eng.j("POST", f"/api/profiles/{pid}/start", {})
        check("CH-NO-RESTAMP", "a start of the already running profile returns 200 and does not re-stamp",
              st_again == 200 and get(eng, pid).get(KEY) == lo1 and js_again.get("startedAt") == js.get("startedAt"),
              f"start={st_again} value={get(eng, pid).get(KEY)} vs {lo1}")

        # ---- METADATA WHILE RUNNING ----
        upd_before = db_row(eng, pid)[2]
        time.sleep(0.02)
        st_m, jm = eng.j("PUT", f"/api/profiles/{pid}", {"name": "renamed"})
        row = db_row(eng, pid)
        check("CH-META-PUT", "metadata-only PUT while running: 200, the response carries the same lastOpenedAt",
              st_m == 200 and jm.get("name") == "renamed" and jm.get(KEY) == lo1, f"put={st_m} {jm.get(KEY)} vs {lo1}")
        check("CH-META-STORE", "after it: data_json and profile.json lack the key, last_opened_at unchanged, "
                               "updated_at changed",
              row is not None and KEY not in row[0] and row[1] == lo1 and row[2] != upd_before
              and KEY not in profile_json_file(eng, pid) and '"renamed"' in profile_json_file(eng, pid),
              f"column={row[1] if row else None} updated {upd_before} -> {row[2] if row else None}")
        st_x, jx = eng.j("PUT", f"/api/profiles/{pid}", {"name": "x", KEY: FORGED})
        after_x = get(eng, pid)
        check("CH-META-409", "a body carrying lastOpenedAt is not metadata-only: 409 while running, nothing written",
              st_x == 409 and after_x.get("name") == "renamed" and after_x.get(KEY) == lo1, f"put={st_x} {jx}")
    finally:
        stop(eng, pid)

    # ---- relaunch + deterministic start-vs-metadata race (critique #1) ----
    prev = lo1
    for cycle in range(2):
        time.sleep(1.1)
        before = get(eng, pid).get(KEY)
        out = {}

        def do_start():
            out["start"] = start_retrying(eng, pid)

        th = threading.Thread(target=do_start)
        th.start()
        time.sleep(0.05)
        last_ok = None
        codes = []
        put_done = []
        for i in range(20):
            notes = f"race-{cycle}-{i}"
            st_p, jp = eng.j("PUT", f"/api/profiles/{pid}", {"notes": notes})
            put_done.append(time.time())
            codes.append(st_p)
            if st_p == 200:
                last_ok = notes
        th.join(150)
        st_s, js, t0, t1, retries = out.get("start", (None, {}, 0, 0, 0))
        after = get(eng, pid)
        lo = after.get(KEY)
        overlapped = sum(1 for t in put_done if t < t1)
        info(f"cycle {cycle}: start={st_s} after {retries} 409-retries, PUT codes={sorted(set(codes))}, "
             f"{overlapped}/20 PUTs completed while the start request was in flight")
        check(f"CH-RACE{cycle}-META", "every metadata PUT that returned 200 survived the concurrent start "
                                      "(notes == last 200 PUT)",
              last_ok is not None and after.get("notes") == last_ok and all(c in (200, 409) for c in codes),
              f"notes={after.get('notes')} last_ok={last_ok} codes={codes}")
        if st_s == 200:
            check(f"CH-RACE{cycle}-STAMP", "the relaunch stamped a strictly later lastOpenedAt (no lost stamp)",
                  isinstance(lo, str) and before is not None and parse_ts(lo) > parse_ts(before)
                  and t0 - 1 <= parse_ts(lo) <= t1 + 1, f"before={before} after={lo}")
            row = db_row(eng, pid)
            check(f"CH-RACE{cycle}-CLEAN", "data_json / profile.json still never contain the key",
                  row is not None and KEY not in row[0] and row[1] == lo and KEY not in profile_json_file(eng, pid),
                  f"column={row[1] if row else None}")
            prev = lo
        else:
            check(f"CH-RACE{cycle}-START", "the start eventually returned 200", False, f"start={st_s} {js}")
        stop(eng, pid)
    check("CH-RELAUNCH", "stop + relaunch stamps a strictly greater value than the first launch",
          isinstance(prev, str) and prev != lo1 and parse_ts(prev) > parse_ts(lo1), f"first={lo1} last={prev}")
    return pid


def test_junglefox(eng):
    section("[3] START STAMP (Junglefox, 1 launch)")
    p = create(eng, headless("LastOpenFox", "firefox"))
    pid = p["id"]
    p0 = get(eng, pid)
    check("JF-NEW", "create response and GET have no lastOpenedAt", KEY not in p and KEY not in p0)
    st_s, js, t0, t1, _ = start_retrying(eng, pid)
    check("JF-START", "headless Junglefox launches (200)", st_s == 200, f"start={st_s} {js}")
    if st_s != 200:
        return pid
    try:
        lo = check_stamp("JF-STAMP", eng, pid, js, t0, t1, p0.get("updatedAt"))
        st_again, _ = eng.j("POST", f"/api/profiles/{pid}/start", {})
        check("JF-NO-RESTAMP", "a start of the already running profile does not re-stamp",
              st_again == 200 and get(eng, pid).get(KEY) == lo, f"start={st_again}")
        st_m, jm = eng.j("PUT", f"/api/profiles/{pid}", {"name": "fox-renamed"})
        row = db_row(eng, pid)
        check("JF-META-PUT", "metadata-only PUT while running keeps/returns the value and stores no copy",
              st_m == 200 and jm.get(KEY) == lo and row is not None and row[1] == lo and KEY not in row[0],
              f"put={st_m} {jm.get(KEY)} vs {lo}")
    finally:
        stop(eng, pid)
    return pid


def test_no_stamp_on_failure(eng):
    section("[4] NO STAMP ON FAILURE")
    pid = "lo-tampered-port0"
    prof = {"id": pid, "name": pid, "folder": "Default", "tags": [], "notes": "",
            "createdAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-01-01T00:00:00Z",
            "fingerprint": {"os": {"family": "windows", "platform": "Win32"},
                            "browser": {"product": "chrome", "major": 158}, "device": {"type": "desktop"},
                            "userAgent": {"full": "UA", "reduced": "UA"}},
            "spoofing": {}, "proxy": {"scheme": "socks5", "host": "127.0.0.1", "port": 0, "username": "", "password": ""},
            "browserSettings": {"headless": True}}
    con = sqlite3.connect(str(eng.db_path), timeout=15)
    con.execute(V212_INSERT, (pid, pid, json.dumps(prof), prof["createdAt"], prof["updatedAt"]))
    con.commit()
    con.close()
    st, js = eng.j("POST", f"/api/profiles/{pid}/start", {})
    p = get(eng, pid)
    row = db_row(eng, pid)
    check("FAIL-500", "a launch that fails closed (socks5 port 0) is 500 and is never stamped",
          st == 500 and p.get("id") == pid and KEY not in p and row is not None and row[1] is None,
          f"start={st} {js} column={row[1] if row else None}")
    st_404, _ = eng.j("POST", "/api/profiles/does-not-exist-lo/start", {})
    check("FAIL-404", "an unknown id is 404 and creates nothing", st_404 == 404 and db_row(eng, "does-not-exist-lo") is None,
          f"start={st_404}")
    eng.j("DELETE", f"/api/profiles/{pid}")


def test_other_paths(eng, pid):
    section("[5] OTHER PATHS: full PUT, duplicate, export/import, trash/restore")
    lo = get(eng, pid).get(KEY)
    if not isinstance(lo, str):
        check("PATHS", "an opened profile is available", False, f"value={lo!r}")
        return
    st_f, jf = eng.j("PUT", f"/api/profiles/{pid}", {"name": "FullPut", KEY: FORGED})
    row = db_row(eng, pid)
    check("FULL-PUT", "stopped full PUT ignores a client lastOpenedAt and returns the stored value",
          st_f == 200 and jf.get("name") == "FullPut" and jf.get(KEY) == lo and get(eng, pid).get(KEY) == lo
          and row is not None and row[1] == lo and KEY not in row[0] and KEY not in profile_json_file(eng, pid),
          f"put={st_f} {jf.get(KEY)} vs {lo}")

    st_d, dup = eng.j("POST", f"/api/profiles/{pid}/duplicate", {})
    dup_get = get(eng, dup.get("id", "")) if st_d == 201 else {}
    check("DUPLICATE", "a duplicate has never been opened (no key); the source keeps its value",
          st_d == 201 and KEY not in dup and dup_get.get("id") and KEY not in dup_get and get(eng, pid).get(KEY) == lo,
          f"dup={st_d} keys={sorted(dup)[:5]}")

    st_e, _, zb = eng.raw("GET", f"/api/profiles/{pid}/export", timeout=120)
    pj = ""
    try:
        with zipfile.ZipFile(io.BytesIO(zb)) as z:
            pj = z.read("profile.json").decode("utf-8")
    except Exception as e:
        pj = f"<bad zip: {e!r}>"
    check("EXPORT", "the exported profile.json never contains lastOpenedAt (no usage history in archives)",
          st_e == 200 and '"FullPut"' in pj and KEY not in pj, f"export={st_e} len={len(zb)}")
    st_i, ji = eng.j("POST", "/api/profiles/import", zb, headers={"Content-Type": "application/zip"}, timeout=120)
    crafted = json.loads(pj) if pj.startswith("{") else {"name": "Crafted"}
    crafted[KEY] = FORGED
    crafted["name"] = "CraftedImport"
    st_c, jc = eng.j("POST", "/api/profiles/import", zip_bytes({"profile.json": json.dumps(crafted)}),
                     headers={"Content-Type": "application/zip"}, timeout=120)
    jc_get = get(eng, jc.get("id", "")) if st_c in (200, 201) else {}
    check("IMPORT", "importing the export or a crafted archive carrying lastOpenedAt yields no key",
          st_i in (200, 201) and KEY not in ji and st_c in (200, 201) and KEY not in jc
          and jc_get.get("name") == "CraftedImport" and KEY not in jc_get
          and db_row(eng, jc.get("id", ""))[1] is None,
          f"import={st_i} crafted={st_c} {jc.get(KEY)}")

    st_t, _ = eng.j("POST", f"/api/profiles/{pid}/trash", {})
    _, tl = eng.j("GET", "/api/trash")
    item = next((i for i in tl.get("items", []) if i.get("id") == pid), {})
    st_r, jr = eng.j("POST", f"/api/trash/{pid}/restore", {})
    check("TRASH-RESTORE", "the bin listing shows the stored snapshot without lastOpenedAt; restore brings it back",
          st_t == 200 and item.get("profile", {}).get("id") == pid and KEY not in item.get("profile", {})
          and st_r == 200 and jr.get("profile", {}).get(KEY) == lo and get(eng, pid).get(KEY) == lo,
          f"trash={st_t} listed_key={KEY in item.get('profile', {})} restore={st_r} {jr.get('profile', {}).get(KEY)}")


def test_search_health_security(eng, opened):
    section("[6] SEARCH, HEALTH flag, Origin regression")
    values = {pid: get(eng, pid).get(KEY) for pid in opened}
    st, page = eng.j("POST", "/api/profiles/search", {"sorting": [{"id": KEY, "desc": True}], "pagination": {"pageSize": 500}})
    items = page.get("items", [])
    seq = [i.get(KEY) for i in items]
    n_opened = sum(1 for v in seq if v)
    opened_part = seq[:n_opened]
    check("SEARCH-DESC", "sort lastOpenedAt desc: opened profiles in descending order, never-opened last",
          st == 200 and len(items) >= 3 and n_opened >= len(opened) and all(opened_part)
          and not any(seq[n_opened:]) and [parse_ts(v) for v in opened_part] == sorted((parse_ts(v) for v in opened_part), reverse=True),
          f"st={st} seq={seq}")
    st, page = eng.j("POST", "/api/profiles/search", {"sorting": [{"id": KEY, "desc": False}], "pagination": {"pageSize": 500}})
    seq_asc = [i.get(KEY) for i in page.get("items", [])]
    n_never = sum(1 for v in seq_asc if not v)
    check("SEARCH-ASC", "sort lastOpenedAt asc: never-opened first",
          st == 200 and n_never >= 1 and not any(seq_asc[:n_never]) and all(seq_asc[n_never:]), f"seq={seq_asc}")
    vals = sorted(v for v in values.values() if v)
    if len(vals) >= 2:
        mid = iso_utc((parse_ts(vals[0]) + parse_ts(vals[-1])) / 2)
        st, page = eng.j("POST", "/api/profiles/search", {"columnFilters": [{"id": KEY, "value": [mid, None]}],
                                                          "pagination": {"pageSize": 500}})
        got = [i.get(KEY) for i in page.get("items", [])]
        check("SEARCH-RANGE", "columnFilters [mid, null] returns only profiles opened after mid (never-opened excluded)",
              st == 200 and got and all(v and v > mid for v in got) and vals[-1] in got and vals[0] not in got,
              f"mid={mid} got={got}")
        prefix = vals[-1][:16]
        st, page = eng.j("POST", "/api/profiles/search", {"columnFilters": [{"id": KEY, "value": prefix}],
                                                          "pagination": {"pageSize": 500}})
        got = [i.get(KEY) for i in page.get("items", [])]
        check("SEARCH-SUBSTR", "a plain string value is a substring match", st == 200 and got and all(prefix in v for v in got),
              f"prefix={prefix} got={got}")
    else:
        check("SEARCH-RANGE", "at least two opened profiles to filter", False, f"values={values}")
    st_h, h = eng.j("GET", "/api/health")
    check("HEALTH", "GET /api/health advertises profileLastOpenedAt: true", st_h == 200 and h.get("profileLastOpenedAt") is True,
          f"health={st_h} flag={h.get('profileLastOpenedAt')}")
    st_same, _ = eng.j("GET", "/api/profiles", token=False, headers={"Origin": eng.base})
    st_foreign, _ = eng.j("GET", "/api/profiles", token=False, headers={"Origin": "http://evil.example"})
    st_ok, _ = eng.j("GET", "/api/profiles", headers={"Origin": eng.base})
    check("ORIGIN", "Origin-bearing tokenless GET /api/profiles is still refused (same-origin 401, foreign 403); "
                    "with the token it works", st_same == 401 and st_foreign == 403 and st_ok == 200,
          f"same={st_same} foreign={st_foreign} token={st_ok}")


def main():
    print(f"Using engine binary: {ENGINE}")
    if not ENGINE.exists():
        print("engine binary missing")
        return 2
    RUN_ROOT.mkdir(parents=True, exist_ok=True)
    geo = GeoMock()
    extra_env = {"KAMELEO_GEOIP_URL": geo.url}
    engines = []
    try:
        main_eng = Engine("main", RUN_ROOT / "data_main", extra_env)
        engines.append(main_eng)
        opened = []
        for fn, args, collect in [
            (test_migration, (main_eng, extra_env), False),
            (test_chroma, (main_eng,), True),
            (test_junglefox, (main_eng,), True),
            (test_no_stamp_on_failure, (main_eng,), False),
        ]:
            try:
                r = fn(*args)
                if collect and r:
                    opened.append(r)
            except Exception as e:  # keep going: report the section as failed
                check(fn.__name__, "section raised", False, repr(e))
        for fn, args in [
            (test_other_paths, (main_eng, opened[0] if opened else "")),
            (test_search_health_security, (main_eng, opened)),
        ]:
            try:
                fn(*args)
            except Exception as e:
                check(fn.__name__, "section raised", False, repr(e))
        info(f"GeoIP mock hits: {len(geo.hits)} (no-proxy profiles never need GeoIP)")
    finally:
        for e in engines:
            e.stop()
        geo.close()
        time.sleep(1.0)
        shutil.rmtree(RUN_ROOT, ignore_errors=True)
    print(f"\nRESULT: {PASS} passed, {FAIL} failed")
    for f in FAILURES:
        print(f"  - {f}")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
