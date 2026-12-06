#!/usr/bin/env python3
"""
Live end-to-end suite for kameleo-rs v2.1.3 F1: the ids snapshot `GET /api/profile-ids`.

`GET /api/profile-ids` returns `{"active":[ids],"trashed":[ids]}`: the ids of every live profile and every
recycle-bin entry, read as ONE SQLite snapshot (sorted, never paged, an id may be in both lists), with
`Cache-Control: no-store`. The UI's vault cleanup uses it to decide "this id exists nowhere" without racing
create / trash / restore / purge / delete.

Runs against the compiled `target/release/kameleo-engine.exe` (falls back to `target/debug`). No profile is
started and no web server is contacted (no network at all besides the engines on 127.0.0.1). Engines listen on
6100-6199. Every engine started here is stopped by PID (`taskkill /PID <pid> /T /F` after `stop-all`), and all
state lives under `target/v213_ids_tmp/` which is removed at the end.

Covered:
  * HEALTH-FLAG     /api/health advertises profileIdSnapshot: true
  * IDS-SHAPE       200, application/json, no-store, {active, trashed} lists of non-empty sorted strings, HEAD
  * IDS-MATCH       quiescent sets equal GET /api/profiles and GET /api/trash ids
  * IDS-TRANSITIONS create / trash / restore / purge / delete / same-id re-create (in both lists)
  * IDS-CORRUPT     a row with unparseable data_json is omitted by /api/profiles but still listed here
  * IDS-FAILCLOSED  a non-text id makes the call 500 (json_err shape), never a shortened list
  * IDS-RACE        while trash/restore loop over HTTP, every snapshot has the id in exactly one list
                    (the old two-call pattern is measured for information only)
  * IDS-SEC         401 / 403 / 405 / tokenless same-user 200, DNS-rebinding Host 403, strict-mode engine
  * IDS-ROUTE       an explicit id "profile-ids" is not shadowed
  * IDS-COMPAT      GET /api/profiles and GET /api/trash shapes are unchanged
"""
import json
import os
import pathlib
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

ROOT = pathlib.Path(__file__).resolve().parent.parent
ENGINE = ROOT / "target" / "release" / "kameleo-engine.exe"
if not ENGINE.exists():
    ENGINE = ROOT / "target" / "debug" / "kameleo-engine.exe"
RUN_ROOT = ROOT / "target" / "v213_ids_tmp" / f"run-{uuid.uuid4().hex[:8]}"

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


def hget(hdrs, name):
    """Case-insensitive header lookup on the dict returned by raw_req."""
    for k, v in (hdrs or {}).items():
        if k.lower() == name.lower():
            return v
    return ""


class Engine:
    def __init__(self, name, data_dir, extra_env=None, drop_ignore_legacy=False):
        self.name = name
        self.port = pick_port(6100, 6199)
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


def create(eng, body):
    st, p = eng.j("POST", "/api/profiles", body)
    assert st == 201, f"create {body.get('name')}: {st} {p}"
    return p["id"]


def section(title):
    print(f"\n=== {title} ===")


def snapshot(eng):
    """GET /api/profile-ids -> (status, {"active": set, "trashed": set}, raw json)."""
    st, obj = eng.j("GET", "/api/profile-ids")
    if st != 200 or not isinstance(obj, dict):
        return st, None, obj
    return st, {"active": set(obj.get("active") or []), "trashed": set(obj.get("trashed") or [])}, obj


def where(snap, pid):
    """Which lists hold `pid`: a tuple of "active" / "trashed"."""
    if snap is None:
        return ("<error>",)
    return tuple(k for k in ("active", "trashed") if pid in snap[k])


def live_ids(eng):
    st, lst = eng.j("GET", "/api/profiles")
    return st, {p.get("id") for p in (lst.get("profiles") or [])} if isinstance(lst, dict) else set()


def trash_ids(eng):
    st, t = eng.j("GET", "/api/trash")
    return st, {i.get("id") for i in (t.get("items") or [])} if isinstance(t, dict) else set()


def well_formed(obj):
    """{active, trashed} only, each a sorted list of non-empty strings."""
    if not isinstance(obj, dict) or set(obj.keys()) != {"active", "trashed"}:
        return False
    for k in ("active", "trashed"):
        lst = obj[k]
        if not isinstance(lst, list) or not all(isinstance(x, str) and x for x in lst):
            return False
        # Ids are ASCII ([A-Za-z0-9_-]), so code-point order == the engine's byte order.
        if lst != sorted(lst):
            return False
    return True


# ---------------------------------------------------------------------------------------------------------------------
# Sections
# ---------------------------------------------------------------------------------------------------------------------


def test_health_and_shape(eng):
    section("[F1-1] Capability flag + response shape")
    st_h, h = eng.j("GET", "/api/health")
    check("HEALTH-FLAG", "/api/health advertises profileIdSnapshot: true (UI feature detection)",
          st_h == 200 and h.get("profileIdSnapshot") is True, f"health={st_h} flag={h.get('profileIdSnapshot')!r}")

    st0, _, raw0 = eng.raw("GET", "/api/profile-ids")
    try:
        empty = json.loads(raw0)
    except Exception:
        empty = None
    check("IDS-EMPTY", "fresh engine: 200 with both lists present and empty",
          st0 == 200 and empty == {"active": [], "trashed": []}, f"{st0} {raw0[:200]!r}")

    ids = [create(eng, {"name": f"Shape{n}"}) for n in range(4)]
    for pid in ids[2:]:
        eng.j("POST", f"/api/profiles/{pid}/trash", {})
    st, hdrs, raw = eng.raw("GET", "/api/profile-ids")
    try:
        obj = json.loads(raw)
    except Exception:
        obj = None
    ctype = hget(hdrs, "Content-Type")
    cache = hget(hdrs, "Cache-Control")
    check("IDS-SHAPE", "200, application/json, Cache-Control no-store, {active, trashed} sorted lists of non-empty strings",
          st == 200 and ctype.startswith("application/json") and cache == "no-store" and well_formed(obj)
          and set(ids[:2]) <= set(obj["active"]) and set(ids[2:]) <= set(obj["trashed"]),
          f"st={st} ctype={ctype!r} cache={cache!r} body={raw[:300]!r}")
    check("IDS-HEADERS", "security_guard headers apply; no CORS header is emitted",
          hget(hdrs, "X-Content-Type-Options") == "nosniff" and hget(hdrs, "X-Frame-Options") == "DENY"
          and hget(hdrs, "Access-Control-Allow-Origin") == "", f"{hdrs}")
    st_q, obj_q = eng.j("GET", "/api/profile-ids?limit=1&offset=1&q=Shape0")
    check("IDS-QUERY", "any query string is ignored (no paging, no filtering)", st_q == 200 and obj_q == obj,
          f"st={st_q} {obj_q}")
    st_head, hdr_head, raw_head = eng.raw("HEAD", "/api/profile-ids")
    check("IDS-HEAD", "HEAD is served by the GET route: 200, no body, no-store",
          st_head == 200 and raw_head == b"" and hget(hdr_head, "Cache-Control") == "no-store",
          f"st={st_head} body={raw_head[:80]!r}")


def test_match(eng):
    section("[F1-2] Quiescent sets equal the two listings")
    create(eng, {"name": "MatchLive"})
    t = create(eng, {"name": "MatchBinned"})
    eng.j("POST", f"/api/profiles/{t}/trash", {})
    st, snap, obj = snapshot(eng)
    st_l, live = live_ids(eng)
    st_t, binned = trash_ids(eng)
    check("IDS-MATCH", "set(active) == ids of GET /api/profiles and set(trashed) == ids of GET /api/trash",
          st == 200 and st_l == 200 and st_t == 200 and snap["active"] == live and snap["trashed"] == binned
          and len(obj["active"]) == len(live) and len(obj["trashed"]) == len(binned),
          f"snap={obj} live={sorted(live)} trash={sorted(binned)}")


def test_transitions(eng):
    section("[F1-3] Every transition moves the id between the lists")
    steps = []
    pid = create(eng, {"name": "Trans"})
    steps.append(("create", where(snapshot(eng)[1], pid), ("active",)))
    st_t, _ = eng.j("POST", f"/api/profiles/{pid}/trash", {})
    steps.append((f"trash({st_t})", where(snapshot(eng)[1], pid), ("trashed",)))
    st_r, _ = eng.j("POST", f"/api/trash/{pid}/restore", {})
    steps.append((f"restore({st_r})", where(snapshot(eng)[1], pid), ("active",)))
    st_t2, _ = eng.j("POST", f"/api/profiles/{pid}/trash", {})
    st_p, _ = eng.j("DELETE", f"/api/trash/{pid}")
    steps.append((f"trash({st_t2})+purge({st_p})", where(snapshot(eng)[1], pid), ()))
    pid2 = create(eng, {"name": "TransDel"})
    st_d, _ = eng.j("DELETE", f"/api/profiles/{pid2}")
    steps.append((f"delete({st_d})", where(snapshot(eng)[1], pid2), ()))
    dual = f"ids-dual-{uuid.uuid4().hex[:8]}"
    create(eng, {"id": dual, "name": "DualOld"})
    st_t3, _ = eng.j("POST", f"/api/profiles/{dual}/trash", {})
    st_c, _ = eng.j("POST", "/api/profiles", {"id": dual, "name": "DualNew"})
    steps.append((f"trash({st_t3})+same-id create({st_c})", where(snapshot(eng)[1], dual), ("active", "trashed")))
    bad = [(name, got, want) for name, got, want in steps if got != want]
    check("IDS-TRANSITIONS",
          "create->active; trash->trashed; restore->active; purge/delete->neither; same-id re-create->both",
          not bad, f"mismatches={bad}")
    # The UI must take the union: the id exists although it is in both lists.
    st_rc, _ = eng.j("POST", f"/api/trash/{dual}/restore", {})
    check("IDS-BOTH-409", "restore of the binned twin is 409 while the live one exists (both lists stay valid)",
          st_rc == 409 and where(snapshot(eng)[1], dual) == ("active", "trashed"), f"restore={st_rc}")


def test_corrupt(eng):
    section("[F1-4] Unparseable row JSON is still listed")
    pid = create(eng, {"name": "Corrupt"})
    db = eng.data_dir / "kameleo_local.db"
    con = sqlite3.connect(str(db), timeout=15)
    orig = None
    try:
        orig = con.execute("SELECT data_json FROM profiles WHERE id = ?", (pid,)).fetchone()[0]
        con.execute("UPDATE profiles SET data_json = '{bad' WHERE id = ?", (pid,))
        con.commit()
        st_l, live = live_ids(eng)
        st, snap, _ = snapshot(eng)
        check("IDS-CORRUPT", "GET /api/profiles omits the row, /api/profile-ids still lists it in active",
              st_l == 200 and pid not in live and st == 200 and where(snap, pid) == ("active",),
              f"listed={pid in live} where={where(snap, pid)}")
    finally:
        if orig is not None:
            con.execute("UPDATE profiles SET data_json = ? WHERE id = ?", (orig, pid))
            con.commit()
        con.close()
    _, live = live_ids(eng)
    check("IDS-CORRUPT-RESTORED", "valid JSON restored: the profile is listed again", pid in live, f"{sorted(live)}")


def test_fail_closed(eng):
    section("[F1-5] A DB error is a 500, never a shortened list")
    db = eng.data_dir / "kameleo_local.db"
    con = sqlite3.connect(str(db), timeout=15)
    try:
        con.execute("INSERT INTO profiles (id, name, data_json, created_at, updated_at) "
                    "VALUES (X'00ff', 'blob', '{}', 'x', 'x')")
        con.commit()
        st, hdrs, raw = eng.raw("GET", "/api/profile-ids")
        try:
            obj = json.loads(raw)
        except Exception:
            obj = None
        check("IDS-FAILCLOSED", "a non-text id fails the call: 500 {\"error\": ...}, no-store, no id lists",
              st == 500 and isinstance(obj, dict) and list(obj.keys()) == ["error"] and obj["error"]
              and hget(hdrs, "Cache-Control") == "no-store", f"st={st} body={raw[:200]!r}")
    finally:
        con.execute("DELETE FROM profiles WHERE typeof(id) = 'blob'")
        con.commit()
        con.close()
    st2, _, obj2 = snapshot(eng)
    check("IDS-FAILCLOSED-RECOVER", "after the bad row is gone the endpoint answers 200 again",
          st2 == 200 and well_formed(obj2), f"st={st2}")


def test_race(eng):
    section("[F1-6] Snapshot vs concurrent trash/restore")
    x = create(eng, {"name": "Racer"})
    stats = {"snaps": 0, "both": 0, "neither": 0, "bad_status": [], "active": 0, "trashed": 0,
             "two_call": 0, "two_call_missing": 0, "two_call_both": 0, "writer_errors": []}
    lock = threading.Lock()
    done = threading.Event()

    def writer():
        try:
            for i in range(40):
                st_t, jt = eng.j("POST", f"/api/profiles/{x}/trash", {})
                st_r, jr = eng.j("POST", f"/api/trash/{x}/restore", {})
                if st_t != 200 or st_r != 200:
                    stats["writer_errors"].append((i, st_t, jt, st_r, jr))
        except Exception as e:
            stats["writer_errors"].append(repr(e))
        finally:
            done.set()

    def reader():
        while not done.is_set():
            try:
                st, snap, obj = snapshot(eng)
            except Exception as e:
                with lock:
                    stats["bad_status"].append(repr(e))
                continue
            with lock:
                stats["snaps"] += 1
                if st != 200:
                    stats["bad_status"].append((st, obj))
                    continue
                w = where(snap, x)
                if w == ("active",):
                    stats["active"] += 1
                elif w == ("trashed",):
                    stats["trashed"] += 1
                elif w == ():
                    stats["neither"] += 1
                else:
                    stats["both"] += 1

    def two_call():
        # The old pattern: two requests = two snapshots. Information only.
        while not done.is_set():
            try:
                _, live = live_ids(eng)
                _, binned = trash_ids(eng)
            except Exception:
                continue
            with lock:
                stats["two_call"] += 1
                if x not in live and x not in binned:
                    stats["two_call_missing"] += 1
                if x in live and x in binned:
                    stats["two_call_both"] += 1

    threads = [threading.Thread(target=f, daemon=True) for f in (writer, reader, reader, two_call)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=600)
    alive = [t for t in threads if t.is_alive()]
    st_end, snap_end, _ = snapshot(eng)
    info(f"snapshots={stats['snaps']} (active={stats['active']} trashed={stats['trashed']}) "
         f"two-call reads={stats['two_call']} missing-from-both={stats['two_call_missing']} "
         f"in-both={stats['two_call_both']}")
    check("IDS-RACE-WRITER", "40 trash/restore cycles over HTTP all succeeded", not stats["writer_errors"] and not alive,
          f"errors={stats['writer_errors'][:3]} alive={len(alive)}")
    check("IDS-RACE", "every snapshot taken during the cycles has the id in exactly one list",
          stats["snaps"] >= 1 and stats["neither"] == 0 and stats["both"] == 0 and not stats["bad_status"],
          f"snaps={stats['snaps']} neither={stats['neither']} both={stats['both']} bad={stats['bad_status'][:3]}")
    check("IDS-RACE-END", "after the cycles the id is active only", st_end == 200 and where(snap_end, x) == ("active",),
          f"where={where(snap_end, x)}")


def test_security(eng):
    section("[F1-7] Security guard + read-only")
    st_401, j_401 = eng.j("GET", "/api/profile-ids", token=False, headers={"Sec-Fetch-Site": "same-origin"})
    st_ref, _ = eng.j("GET", "/api/profile-ids", token=False, headers={"Referer": f"{eng.base}/"})
    st_org, _ = eng.j("GET", "/api/profile-ids", headers={"Origin": "http://evil.example"})
    st_xs, _ = eng.j("GET", "/api/profile-ids", headers={"Sec-Fetch-Site": "cross-site"})
    st_host, _ = eng.j("GET", "/api/profile-ids", headers={"Host": "evil.example"})
    methods = {m: eng.j(m, "/api/profile-ids", {"active": []})[0] for m in ("POST", "PUT", "DELETE", "PATCH")}
    st_nt, obj_nt = eng.j("GET", "/api/profile-ids", token=False)
    check("IDS-SEC", "browser request without token 401; foreign Origin / cross-site 403 even with token; "
          "other methods 405; tokenless same-user client 200",
          st_401 == 401 and j_401.get("error") == "Unauthorized: missing or invalid X-Kameleo-Token"
          and st_ref == 401 and st_org == 403 and st_xs == 403
          and all(v == 405 for v in methods.values()) and st_nt == 200 and well_formed(obj_nt),
          f"nosend={st_401} referer={st_ref} origin={st_org} xsite={st_xs} methods={methods} tokenless={st_nt}")
    check("IDS-SEC-HOST", "DNS rebinding: a non-loopback Host header is 403", st_host == 403, f"host={st_host}")


def test_strict(run_root):
    section("[F1-8] Strict-mode engine (KAMELEO_API_TOKEN set)")
    secret = "V213-Ids-" + uuid.uuid4().hex
    eng = Engine("strict", run_root / "data_strict", extra_env={"KAMELEO_API_TOKEN": secret})
    try:
        st_no, _ = req_json(eng.base, "GET", "/api/profile-ids")
        st_bad, _ = req_json(eng.base, "GET", "/api/profile-ids", headers={"X-Kameleo-Token": "wrong"})
        st_ok, obj = req_json(eng.base, "GET", "/api/profile-ids", headers={"X-Kameleo-Token": secret})
        check("IDS-STRICT", "strict mode: tokenless / wrong token 401, valid token 200",
              st_no == 401 and st_bad == 401 and st_ok == 200 and obj == {"active": [], "trashed": []},
              f"no={st_no} bad={st_bad} ok={st_ok} {obj}")
    finally:
        eng.stop()


def test_route(eng):
    section("[F1-9] No shadowing of a profile id literally named profile-ids")
    st_c, p = eng.j("POST", "/api/profiles", {"id": "profile-ids", "name": "Literal"})
    st_g, g = eng.j("GET", "/api/profiles/profile-ids")
    st_s, snap, _ = snapshot(eng)
    check("IDS-ROUTE", "explicit id 'profile-ids' is created (201), readable at /api/profiles/profile-ids, and listed",
          st_c == 201 and p.get("id") == "profile-ids" and st_g == 200 and g.get("id") == "profile-ids"
          and g.get("name") == "Literal" and where(snap, "profile-ids") == ("active",),
          f"create={st_c} get={st_g} where={where(snap, 'profile-ids')}")
    st_t, _ = eng.j("POST", "/api/profiles/profile-ids/trash", {})
    _, snap_t, _ = snapshot(eng)
    st_r, _ = eng.j("POST", "/api/trash/profile-ids/restore", {})
    st_d, _ = eng.j("DELETE", "/api/profiles/profile-ids")
    _, snap_d, _ = snapshot(eng)
    check("IDS-ROUTE-OPS", "trash / restore / delete of that profile work and are reflected",
          st_t == 200 and where(snap_t, "profile-ids") == ("trashed",) and st_r == 200 and st_d == 200
          and where(snap_d, "profile-ids") == (), f"trash={st_t} restore={st_r} delete={st_d}")


def test_compat(eng):
    section("[F1-10] Existing listings unchanged")
    st_l, lst = eng.j("GET", "/api/profiles")
    st_t, tl = eng.j("GET", "/api/trash")
    check("IDS-COMPAT", "GET /api/profiles keeps {profiles, folders}; GET /api/trash keeps {items}",
          st_l == 200 and isinstance(lst.get("profiles"), list) and isinstance(lst.get("folders"), list)
          and st_t == 200 and isinstance(tl.get("items"), list)
          and all({"id", "name", "deletedAt", "sizeBytes", "profile"} <= set(i) for i in tl["items"]),
          f"profiles={st_l} keys={sorted(lst) if isinstance(lst, dict) else lst} trash={st_t}")


def main():
    print(f"Using engine binary: {ENGINE}")
    if not ENGINE.exists():
        print("engine binary missing")
        return 2
    RUN_ROOT.mkdir(parents=True, exist_ok=True)
    engines = []
    try:
        main_eng = Engine("main", RUN_ROOT / "data_main")
        engines.append(main_eng)
        for fn, args in [
            (test_health_and_shape, (main_eng,)),
            (test_match, (main_eng,)),
            (test_transitions, (main_eng,)),
            (test_corrupt, (main_eng,)),
            (test_fail_closed, (main_eng,)),
            (test_race, (main_eng,)),
            (test_security, (main_eng,)),
            (test_route, (main_eng,)),
            (test_compat, (main_eng,)),
            (test_strict, (RUN_ROOT,)),
        ]:
            try:
                fn(*args)
            except Exception as e:  # keep going: report the section as failed
                check(fn.__name__, "section raised", False, repr(e))
    finally:
        for e in engines:
            e.stop()
        time.sleep(1.0)
        shutil.rmtree(RUN_ROOT, ignore_errors=True)
    print(f"\nRESULT: {PASS} passed, {FAIL} failed")
    for f in FAILURES:
        print(f"  - {f}")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
