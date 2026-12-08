#!/usr/bin/env python3
"""
Live HTTP regression suite for Kameleo v2.3.0 Stage 1: SQLite non-secret UI state persistence
(`GET` / `PUT /api/ui-state`) and strict server-side secret guard.

Runs real windowless `kameleo-engine.exe` instances against isolated temp `--data-dir` directories
under `target/v230_ui_state_tmp/`. No browsers, no kernels, no popup windows (`CREATE_NO_WINDOW`).

Engine lookup matches existing suites: `KAMELEO_ENGINE` env var -> `target/release/kameleo-engine.exe`
-> `target/debug/kameleo-engine.exe`.

Prints a final `RESULT: <passed>/<total>` line; exits 0 only when every check passes.
"""
import concurrent.futures
import http.client
import json
import os
import pathlib
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
CREATE_NO_WINDOW = 0x08000000
MAX_BODY_BYTES = 4 * 1024 * 1024
PORT_LO, PORT_HI = 6550, 6599
HEX32 = re.compile(r"^[0-9a-f]{32}$")

TMP_ROOT = ROOT / "target" / "v230_ui_state_tmp"
RUN_ROOT = TMP_ROOT / f"run-{uuid.uuid4().hex[:8]}"

PASS = 0
FAIL = 0
FAILURES = []
_USED_PORTS = set()
# Track every secret string submitted to rejected endpoints so we can scan every log & DB file.
REJECTED_SECRETS = []
STRIPPED_TOKENS = []


def find_engine():
    """Check KAMELEO_ENGINE env var first, then target/release, then target/debug."""
    env = os.environ.get("KAMELEO_ENGINE")
    if env:
        return pathlib.Path(env), "KAMELEO_ENGINE"
    for build in ("release", "debug"):
        p = ROOT / "target" / build / "kameleo-engine.exe"
        if p.exists():
            return p, f"target/{build}"
    return ROOT / "target" / "debug" / "kameleo-engine.exe", "target/debug (missing)"


ENGINE, ENGINE_SOURCE = find_engine()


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
    print(f"\n{title}")


def info(msg):
    print(f"  [INFO] {msg}")


def is_hex32(val):
    return isinstance(val, str) and HEX32.match(val) is not None


def has_no_store(headers):
    cc = headers.get("cache-control", "")
    return "no-store" in cc.lower()


def port_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def pick_port(exclude=None):
    for p in range(PORT_LO, PORT_HI + 1):
        if p == exclude:
            continue
        if p not in _USED_PORTS and port_free(p):
            _USED_PORTS.add(p)
            return p
    raise RuntimeError(f"no free port in {PORT_LO}-{PORT_HI}")


def raw_req(base, method, path, body=None, headers=None, timeout=30):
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
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def http_conn_req(port, method, path, body=None, headers=None, timeout=30):
    """Low-level HTTP/1.1 request that preserves an explicit Host header (for DNS-rebinding tests)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.putrequest(method, path, skip_host=("Host" in (headers or {})))
        payload = body if isinstance(body, (bytes, bytearray)) else (
            json.dumps(body).encode("utf-8") if body is not None else None
        )
        for k, v in (headers or {}).items():
            conn.putheader(k, v)
        if payload is not None:
            conn.putheader("Content-Length", str(len(payload)))
        conn.endheaders()
        if payload is not None:
            try:
                conn.send(payload)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                pass
        resp = conn.getresponse()
        raw = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, raw
    finally:
        conn.close()


def parse_json(raw):
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return {"_raw": raw.decode("utf-8", "replace")[:300]}


def mint_secret(label):
    tok = f"KMSECRET_{label}_{uuid.uuid4().hex[:12]}"
    REJECTED_SECRETS.append(tok)
    return tok


class Engine:
    def __init__(self, name, data_dir, exclude_port=None):
        self.name = name
        self.port = pick_port(exclude=exclude_port)
        self.base = f"http://127.0.0.1:{self.port}"
        self.data_dir = pathlib.Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        for k in ("KAMELEO_API_TOKEN", "KAMELEO_GEOIP_URL", "KAMELEO_ALLOW_PLAINTEXT_GEOIP"):
            env.pop(k, None)
        env["KAMELEO_IGNORE_LEGACY"] = "1"
        env["RUST_LOG"] = "kameleo_server=trace,kameleo_engine=trace,kameleo_core=debug"
        self.log_path = RUN_ROOT / f"engine-{name}.log"
        self.log = open(self.log_path, "wb")
        self.proc = None
        try:
            self.proc = subprocess.Popen(
                [
                    str(ENGINE),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(self.port),
                    "--data-dir",
                    str(self.data_dir),
                ],
                stdin=subprocess.DEVNULL,
                stdout=self.log,
                stderr=subprocess.STDOUT,
                env=env,
                creationflags=CREATE_NO_WINDOW,
            )
        except Exception:
            self.log.close()
            raise
        info(f"engine {name}: pid={self.proc.pid} url={self.base} data={self.data_dir}")
        deadline = time.time() + 60
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self.log.close()
                raise RuntimeError(f"engine {name} exited early ({self.proc.returncode}); log={self.log_path}")
            try:
                st, _, _ = raw_req(self.base, "GET", "/api/health", timeout=2)
                if st == 200:
                    break
            except Exception:
                pass
            time.sleep(0.15)
        else:
            self.stop()
            raise RuntimeError(f"engine {name} did not become ready on {self.base}")
        tok_file = self.data_dir / ".api_token"
        self.token = tok_file.read_text(encoding="utf-8").strip() if tok_file.exists() else ""
        self.auth = {"X-Kameleo-Token": self.token}

    def health(self):
        st, hd, raw = raw_req(self.base, "GET", "/api/health", headers=self.auth)
        return st, hd, parse_json(raw), raw

    def get_state(self, headers=None):
        hdrs = dict(self.auth) if headers is None else headers
        st, hd, raw = raw_req(self.base, "GET", "/api/ui-state", headers=hdrs)
        return st, hd, parse_json(raw), raw

    def put_state(self, body, headers=None):
        hdrs = dict(self.auth) if headers is None else headers
        st, hd, raw = raw_req(self.base, "PUT", "/api/ui-state", body=body, headers=hdrs)
        return st, hd, parse_json(raw), raw

    def stop(self):
        if self.proc is not None and self.proc.poll() is None:
            try:
                subprocess.run(
                    ["taskkill", "/PID", str(self.proc.pid), "/T", "/F"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=15,
                    creationflags=CREATE_NO_WINDOW,
                )
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            try:
                self.proc.wait(timeout=10)
            except Exception:
                pass
        try:
            self.log.flush()
            self.log.close()
        except Exception:
            pass


def run_suite():
    print(f"Engine: {ENGINE} ({ENGINE_SOURCE})")
    if not ENGINE.exists():
        print(f"ERROR: engine binary not found at {ENGINE}", file=sys.stderr)
        return 2

    RUN_ROOT.mkdir(parents=True, exist_ok=True)
    data_dir = RUN_ROOT / "data"
    engines = []
    log_paths = []
    vault_epoch = None

    try:
        eng_a = Engine("a", data_dir)
        engines.append(eng_a)
        log_paths.append(eng_a.log_path)

        # ------------------------------------------------------------------ 1. Health & initial empty v0
        section("1. Health flags & empty v0 read")
        st, _, h, _ = eng_a.health()
        check("H1", "GET /api/health returns 200", st == 200, f"got {st}")
        check("H2", "health.uiState is True", h.get("uiState") is True, f"got {h.get('uiState')!r}")
        check("H3", "health.uiStateVersion starts at 0", h.get("uiStateVersion") == 0, f"got {h.get('uiStateVersion')!r}")

        st, hd, doc, _ = eng_a.get_state()
        check("E1", "initial GET /api/ui-state returns 200", st == 200, f"got {st} {doc}")
        check("E2", "initial GET has Cache-Control: no-store", has_no_store(hd), f"hdrs={hd}")
        check(
            "E3",
            "initial GET returns empty v0 doc",
            doc == {"version": 0, "epoch": None, "rev": None, "data": {}, "updatedAt": None},
            f"got {doc}",
        )

        # ------------------------------------------------------------------ 2. Auth fail-closed & CSRF guard
        section("2. Auth fail-closed (401) & cross-origin guard (403)")
        st, _, _, _ = eng_a.get_state(headers={})
        check("A1", "GET without X-Kameleo-Token -> 401", st == 401, f"got {st}")

        st, _, _, _ = eng_a.put_state({"baseVersion": 0, "data": {"theme": "dark"}}, headers={})
        check("A2", "PUT without X-Kameleo-Token -> 401", st == 401, f"got {st}")

        st, _, _, _ = eng_a.get_state(headers={"X-Kameleo-Token": "0" * 64})
        check("A3", "GET with wrong X-Kameleo-Token -> 401", st == 401, f"got {st}")

        st, _, _, _ = eng_a.put_state(
            {"baseVersion": 0, "data": {}},
            headers={"X-Kameleo-Token": "bad-token"},
        )
        check("A4", "PUT with wrong X-Kameleo-Token -> 401", st == 401, f"got {st}")

        bad_origin = dict(eng_a.auth, Origin="https://evil.example")
        st, _, _, _ = eng_a.get_state(headers=bad_origin)
        check("A5", "GET with foreign Origin -> 403", st == 403, f"got {st}")

        bad_sfs = dict(eng_a.auth, **{"Sec-Fetch-Site": "cross-site"})
        st, _, _, _ = eng_a.put_state({"baseVersion": 0, "data": {}}, headers=bad_sfs)
        check("A6", "PUT with Sec-Fetch-Site: cross-site -> 403", st == 403, f"got {st}")

        bad_host = dict(eng_a.auth, Host=f"evil.example:{eng_a.port}")
        st, _, _ = http_conn_req(eng_a.port, "GET", "/api/ui-state", headers=bad_host)
        check("A7", "GET with foreign Host -> 403", st == 403, f"got {st}")

        # ------------------------------------------------------------------ 3. Envelope validation
        section("3. Envelope validation & JSON nesting depth limit")
        bad_envelopes = [
            ("malformed json", b"{not-json"),
            ("array body", b"[]"),
            ("primitive body", b"\"hello\""),
            ("missing baseVersion", {"data": {}}),
            ("null baseVersion", {"baseVersion": None, "data": {}}),
            ("negative baseVersion", {"baseVersion": -1, "data": {}}),
            ("float baseVersion", {"baseVersion": 1.5, "data": {}}),
            ("string baseVersion", {"baseVersion": "0", "data": {}}),
            ("missing data", {"baseVersion": 0}),
            ("null data", {"baseVersion": 0, "data": None}),
            ("array data", {"baseVersion": 0, "data": []}),
            ("scalar data", {"baseVersion": 0, "data": 42}),
            ("short baseRev", {"baseVersion": 0, "baseRev": "abc", "data": {}}),
            ("uppercase baseRev", {"baseVersion": 0, "baseRev": "A" * 32, "data": {}}),
            ("non-hex baseRev", {"baseVersion": 0, "baseRev": "g" * 32, "data": {}}),
            ("33-char baseRev", {"baseVersion": 0, "baseRev": "0" * 33, "data": {}}),
            ("129-char baseRev", {"baseVersion": 0, "baseRev": "0" * 129, "data": {}}),
            ("int baseRev", {"baseVersion": 0, "baseRev": 123, "data": {}}),
            ("unknown wrapper field", {"baseVersion": 0, "data": {}, "unexpected": 1}),
        ]
        for label, payload in bad_envelopes:
            hdrs = dict(eng_a.auth)
            if isinstance(payload, bytes):
                hdrs["Content-Type"] = "application/json"
            st, hd, body, _ = eng_a.put_state(payload, headers=hdrs)
            check(
                "V",
                f"invalid envelope ({label}) -> 400 ui_state_invalid + no-store",
                st == 400 and body.get("code") == "ui_state_invalid" and has_no_store(hd),
                f"st={st} body={body} cc={hd.get('cache-control')!r}",
            )

        deep = "leaf"
        for _ in range(32):
            deep = {"n": deep}
        st, hd, body, _ = eng_a.put_state({"baseVersion": 0, "data": {"n": deep}})
        check(
            "V-DEPTH",
            "nesting depth 33 rejected with 400 ui_state_invalid",
            st == 400 and body.get("code") == "ui_state_invalid" and has_no_store(hd),
            f"st={st} body={body}",
        )

        # ------------------------------------------------------------------ 4. CAS lifecycle & invariance
        section("4. CAS lifecycle, baseVersion/baseRev 409 conflicts, epoch & rev invariance")
        st, hd, c0, _ = eng_a.put_state({"baseVersion": 1, "data": {"theme": "dark"}})
        check(
            "C1",
            "baseVersion 1 on empty DB -> 409 ui_state_conflict (v0, nulls)",
            st == 409
            and has_no_store(hd)
            and c0.get("code") == "ui_state_conflict"
            and c0.get("version") == 0
            and c0.get("epoch") is None
            and c0.get("rev") is None
            and c0.get("updatedAt") is None,
            f"st={st} body={c0}",
        )

        st, _, c0_rev, _ = eng_a.put_state(
            {"baseVersion": 0, "baseRev": "0" * 32, "data": {"theme": "dark"}}
        )
        check(
            "C2",
            "non-null baseRev on empty DB -> 409 ui_state_conflict",
            st == 409 and c0_rev.get("code") == "ui_state_conflict" and c0_rev.get("version") == 0,
            f"st={st} body={c0_rev}",
        )

        # 0 -> 1 with baseRev: null
        st, hd, w1, _ = eng_a.put_state(
            {
                "baseVersion": 0,
                "baseRev": None,
                "data": {"zKey": 2, "aKey": 1, "theme": "dark", "customFolders": ["TeamA"]},
            }
        )
        check("C3", "PUT 0->1 with baseRev:null -> 200 + no-store", st == 200 and has_no_store(hd), f"st={st} {w1}")
        check("C4", "PUT 0->1 returns v1, 32-hex epoch & rev, updatedAt",
              w1.get("version") == 1 and is_hex32(w1.get("epoch")) and is_hex32(w1.get("rev")) and bool(w1.get("updatedAt")),
              f"w1={w1}")
        epoch1 = w1["epoch"]
        rev1 = w1["rev"]

        _, _, h1, _ = eng_a.health()
        check("C5", "health.uiStateVersion increments to 1", h1.get("uiStateVersion") == 1, f"got {h1.get('uiStateVersion')!r}")

        # baseRev: null must conflict when version >= 1
        st, hd, c1_null, _ = eng_a.put_state({"baseVersion": 1, "baseRev": None, "data": {"theme": "light"}})
        check(
            "C6",
            "baseRev:null on v1 -> 409 returning current epoch/rev/updatedAt",
            st == 409
            and has_no_store(hd)
            and c1_null.get("code") == "ui_state_conflict"
            and c1_null.get("version") == 1
            and c1_null.get("epoch") == epoch1
            and c1_null.get("rev") == rev1
            and c1_null.get("updatedAt") == w1["updatedAt"],
            f"st={st} body={c1_null}",
        )

        # Stale baseVersion -> 409
        st, _, c1_ver, _ = eng_a.put_state({"baseVersion": 0, "data": {"theme": "light"}})
        check(
            "C7",
            "stale baseVersion 0 on v1 -> 409",
            st == 409 and c1_ver.get("code") == "ui_state_conflict" and c1_ver.get("version") == 1,
            f"st={st} body={c1_ver}",
        )

        # Mismatched valid 32-hex baseRev -> 409
        wrong_rev = ("1" if rev1[0] == "0" else "0") + rev1[1:]
        st, _, c1_rev, _ = eng_a.put_state({"baseVersion": 1, "baseRev": wrong_rev, "data": {"theme": "light"}})
        check(
            "C8",
            "mismatched baseRev on v1 -> 409",
            st == 409 and c1_rev.get("code") == "ui_state_conflict" and c1_rev.get("rev") == rev1,
            f"st={st} body={c1_rev}",
        )

        # 1 -> 2 same semantic object, different key order -> same epoch AND identical deterministic rev
        raw_reordered = json.dumps(
            {
                "baseVersion": 1,
                "baseRev": rev1,
                "data": {"theme": "dark", "customFolders": ["TeamA"], "aKey": 1, "zKey": 2},
            }
        ).encode("utf-8")
        st, _, w2, _ = eng_a.put_state(
            raw_reordered, headers=dict(eng_a.auth, **{"Content-Type": "application/json"})
        )
        check(
            "C9",
            "PUT 1->2 preserves epoch and produces identical canonical rev for reordered keys",
            st == 200 and w2.get("version") == 2 and w2.get("epoch") == epoch1 and w2.get("rev") == rev1,
            f"st={st} w2={w2} expected epoch={epoch1} rev={rev1}",
        )

        # 2 -> 3 omitted baseRev (Any) with changed data -> same epoch, new rev
        st, _, w3, _ = eng_a.put_state(
            {"baseVersion": 2, "data": {"theme": "dim", "pageSize": 50, "refreshRoute": "direct"}}
        )
        check(
            "C10",
            "PUT 2->3 (omitted baseRev) preserves epoch and updates rev",
            st == 200 and w3.get("version") == 3 and w3.get("epoch") == epoch1 and is_hex32(w3.get("rev")) and w3.get("rev") != rev1,
            f"st={st} w3={w3}",
        )
        _, _, h3, _ = eng_a.health()
        check("C11", "health.uiStateVersion increments to 3", h3.get("uiStateVersion") == 3, f"got {h3.get('uiStateVersion')!r}")

        # Concurrent HTTP CAS storm (8 threads on baseVersion=3)
        def race_put(idx):
            s, _, b, _ = eng_a.put_state({"baseVersion": 3, "baseRev": w3["rev"], "data": {"winner": idx}})
            return s, b

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            race_res = list(pool.map(race_put, range(8)))
        wins = [b for s, b in race_res if s == 200]
        conflicts = [b for s, b in race_res if s == 409]
        check(
            "C12",
            "8-way concurrent CAS storm: strictly 1 win (v4) and 7 conflicts",
            len(wins) == 1 and len(conflicts) == 7 and wins[0].get("version") == 4 and wins[0].get("epoch") == epoch1,
            f"wins={len(wins)} conflicts={len(conflicts)} res={race_res}",
        )
        cur_ver = wins[0]["version"]
        cur_rev = wins[0]["rev"]

        # ------------------------------------------------------------------ 5. 4 MiB payload cap (413)
        section("5. 4 MiB payload limit (413 ui_state_too_large)")
        oversized_raw = b"x" * (MAX_BODY_BYTES + 1)
        st, hd, raw_413 = http_conn_req(
            eng_a.port,
            "PUT",
            "/api/ui-state",
            body=oversized_raw,
            headers=dict(eng_a.auth, **{"Content-Type": "application/json"}),
        )
        b_413 = parse_json(raw_413)
        check(
            "L1",
            "raw body 4 MiB + 1 byte -> 413 ui_state_too_large + no-store",
            st == 413 and b_413.get("code") == "ui_state_too_large" and has_no_store(hd),
            f"st={st} body={b_413} cc={hd.get('cache-control')!r}",
        )

        big_json = (
            f'{{"baseVersion":{cur_ver},"baseRev":"{cur_rev}","data":{{"pad":"'
            + ("a" * MAX_BODY_BYTES)
            + '"}}'
        ).encode("utf-8")
        st, hd, raw_413_j = http_conn_req(
            eng_a.port,
            "PUT",
            "/api/ui-state",
            body=big_json,
            headers=dict(eng_a.auth, **{"Content-Type": "application/json"}),
        )
        b_413_j = parse_json(raw_413_j)
        check(
            "L2",
            "JSON body > 4 MiB -> 413 ui_state_too_large + no-store",
            st == 413 and b_413_j.get("code") == "ui_state_too_large" and has_no_store(hd),
            f"st={st} body={b_413_j}",
        )
        _, _, h_after_413, _ = eng_a.health()
        check("L3", "version unchanged after 413", h_after_413.get("uiStateVersion") == cur_ver, f"got {h_after_413.get('uiStateVersion')}")

        # ------------------------------------------------------------------ 6. Exhaustive secret-guard matrix
        section("6. Server-side secret guard (400 ui_state_secret_rejected, zero echo)")

        def assert_rejected(tag, data_obj, secret_str, expected_path=None):
            st_r, hd_r, body_r, raw_r = eng_a.put_state(
                {"baseVersion": cur_ver, "baseRev": cur_rev, "data": data_obj}
            )
            txt = raw_r.decode("utf-8", "replace")
            ok = (
                st_r == 400
                and body_r.get("code") == "ui_state_secret_rejected"
                and isinstance(body_r.get("path"), str)
                and len(body_r.get("path")) > 0
                and has_no_store(hd_r)
                and (secret_str not in txt)
                and (expected_path is None or body_r.get("path") == expected_path)
            )
            check(
                tag,
                f"rejects secret at {expected_path or body_r.get('path')} without echo",
                ok,
                f"st={st_r} code={body_r.get('code')!r} path={body_r.get('path')!r} leaked={secret_str in txt}",
            )

        # Known schema paths
        s = mint_secret("acct_pw")
        assert_rejected("S-ACCT-PW", {"accounts": [{"id": "ac-1", "password": s}]}, s, "data.accounts[0].password")
        s = mint_secret("acct_2fa")
        assert_rejected("S-ACCT-2FA", {"accounts": [{"id": "ac-1", "secret2fa": s}]}, s, "data.accounts[0].secret2fa")
        s = mint_secret("pool_pw")
        assert_rejected("S-POOL-PW", {"proxyPool": [{"id": "px-1", "password": s}]}, s, "data.proxyPool[0].password")
        s = mint_secret("pool_ref")
        assert_rejected("S-POOL-REF", {"proxyPool": [{"id": "px-1", "refreshUrl": f"https://rot.example/{s}"}]}, s, "data.proxyPool[0].refreshUrl")
        s = mint_secret("pmeta_ref")
        assert_rejected("S-PMETA-REF", {"proxyMeta": {"prof1": {"refreshUrl": f"https://rot.example/{s}"}}}, s, "data.proxyMeta.prof1.refreshUrl")
        s = mint_secret("qp_pw")
        assert_rejected("S-QP-PW", {"quickPrefs": {"proxyPassword": s}}, s, "data.quickPrefs.proxyPassword")
        s = mint_secret("qp_ref")
        assert_rejected("S-QP-REF", {"quickPrefs": {"proxyRefreshUrl": f"https://rot.example/{s}"}}, s, "data.quickPrefs.proxyRefreshUrl")
        s = mint_secret("snap_pw")
        assert_rejected("S-SNAP-PW", {"liveRecycleCache": [{"id": "p1", "proxy": {"password": s}}]}, s, "data.liveRecycleCache[0].proxy.password")
        s = mint_secret("snap_ref")
        assert_rejected("S-SNAP-REF", {"liveRecycleCache": [{"id": "p1", "proxy": {"refreshUrl": f"https://rot.example/{s}"}}]}, s, "data.liveRecycleCache[0].proxy.refreshUrl")

        # Recursive normalized denylist (all 24 keys across case / `_` / `-` variations, incl. vaultEpoch & nested vaultTombsFp)
        denylist_variants = [
            "password", "PASSWD", "pwd", "proxy_password",
            "secret", "secret-2fa", "totp_secret", "otpSecret",
            "refresh-url", "proxy_refresh_url", "rotationUrl",
            "API_KEY", "api-token", "access_token", "refreshToken",
            "Bearer-Token", "update_token", "private-key", "passphrase",
            "Authorization", "auth_header", "vaultEpoch", "vault_data",
            "vaultTombsFp",
        ]
        for key in denylist_variants:
            s = mint_secret(f"deny_{key}")
            assert_rejected(
                f"S-DENY-{key}",
                {"deep": {"nest": [{key: s}]}},
                s,
                f"data.deep.nest[0].{key}",
            )

        # Non-string non-null values on denylisted key
        for lbl, val in [("int", 0), ("bool", False), ("empty_arr", []), ("empty_obj", {})]:
            st_r, _, body_r, _ = eng_a.put_state(
                {"baseVersion": cur_ver, "baseRev": cur_rev, "data": {"x": {"apiKey": val}}}
            )
            check(
                f"S-TYPE-{lbl}",
                f"denylisted key with {lbl} value rejected as ui_state_secret_rejected",
                st_r == 400 and body_r.get("code") == "ui_state_secret_rejected",
                f"st={st_r} body={body_r}",
            )

        # Credentialed proxy strings & [refreshUrl] proxy strings
        proxy_vectors = [
            ("socks5_user_pass", lambda t: f"socks5://user:{t}@1.2.3.4:1080"),
            ("http_user_pass_note", lambda t: f"http://user:{t}@proxy.example:8080 {{US}}"),
            ("empty_user_pass", lambda t: f"socks5://:{t}@1.2.3.4:1080"),
            ("pass_with_at", lambda t: f"socks5://user:a@{t}@1.2.3.4:1080"),
            ("bare_user_pass", lambda t: f"user:{t}@1.2.3.4:1080"),
            ("ipv6_user_pass", lambda t: f"user:{t}@[2001:db8::1]:1080"),
            ("colon4_ipv4", lambda t: f"1.2.3.4:8080:user:{t}"),
            ("colon4_note", lambda t: f"1.2.3.4:8080:user:{t} {{JP}}"),
            ("colon4_ipv6", lambda t: f"[2001:db8::1]:8080:user:{t}"),
            ("scheme_colon4_socks5", lambda t: f"socks5://1.2.3.4:1080:alice:{t}"),
            ("scheme_colon4_socks4", lambda t: f"socks4://1.2.3.4:1080:alice:{t}"),
            ("scheme_colon4_ipv6", lambda t: f"socks5://[2001:db8::1]:1080:alice:{t}"),
            ("user_pass_host_port", lambda t: f"alice:{t}:1.2.3.4:1080"),
            ("scheme_uphp_localhost", lambda t: f"socks4://alice:{t}:localhost:1080"),
            ("uphp_ipv6", lambda t: f"alice:{t}:[2001:db8::1]:1080"),
            ("pass_with_slash", lambda t: f"socks5://alice:p/{t}@1.2.3.4:1080"),
            ("pass_with_query_hash", lambda t: f"socks5://alice:p?{t}#x@1.2.3.4:1080"),
            ("bracket_https", lambda t: f"http://1.2.3.4:8080[https://rot.example/{t}]"),
            ("bracket_http_upper", lambda t: f"http://1.2.3.4:8080 [HTTP://rot.example/{t}]"),
            ("bracket_spaced", lambda t: f"http://1.2.3.4:8080 [ https://rot.example/{t} ]"),
        ]
        for lbl, fmt in proxy_vectors:
            s = mint_secret(f"px_{lbl}")
            assert_rejected(f"S-PX-{lbl}", {"quickPrefs": {"proxy": fmt(s)}}, s, "data.quickPrefs.proxy")

        s = mint_secret("pool_raw")
        assert_rejected("S-PX-POOL-RAW", {"proxyPool": [{"id": "px-1", "raw": f"1.2.3.4:8080:u:{s}"}]}, s, "data.proxyPool[0].raw")
        s = mint_secret("pool_url")
        assert_rejected("S-PX-POOL-URL", {"proxyPool": [{"id": "px-1", "url": f"socks5://u:{s}@1.2.3.4:1080"}]}, s, "data.proxyPool[0].url")
        s = mint_secret("pool_ep")
        assert_rejected("S-PX-POOL-EP", {"proxyPool": [{"id": "px-1", "endpoint": f"socks5://1.2.3.4:1080:u:{s}"}]}, s, "data.proxyPool[0].endpoint")
        s = mint_secret("pool_host")
        assert_rejected("S-PX-POOL-HOST", {"proxyPool": [{"id": "px-1", "host": f"alice:{s}:1.2.3.4:1080"}]}, s, "data.proxyPool[0].host")
        s = mint_secret("pmeta_str")
        assert_rejected("S-PX-PMETA", {"proxyMeta": {"prof1": {"endpoint": f"http://u:{s}@1.2.3.4:8080"}}}, s, "data.proxyMeta.prof1.endpoint")
        s = mint_secret("pmeta_key")
        assert_rejected("S-PX-PMETA-KEY", {"proxyMeta": {f"socks5://u:{s}@1.2.3.4:1080": {"ipVersion": "ipv4"}}}, s, "data.proxyMeta.<redacted-key>")
        s = mint_secret("snap_raw")
        assert_rejected("S-PX-SNAP-RAW", {"liveRecycleCache": [{"id": "p1", "proxy": {"raw": f"http://1.2.3.4:8080[https://rot.example/{s}]"}}]}, s, "data.liveRecycleCache[0].proxy.raw")

        # otpauth:// anywhere (values, uppercase, vaultMarks, and object keys)
        s = mint_secret("otp_bm")
        assert_rejected("S-OTP-BM", {"bookmarks": [{"id": "b1", "title": "2fa", "url": f"otpauth://totp/Ac:u?secret={s}"}]}, s, "data.bookmarks[0].url")
        s = mint_secret("otp_upper")
        assert_rejected("S-OTP-UP", {"notes": {"extra": [f"see OTPAUTH://hotp/X?secret={s}"]}}, s, "data.notes.extra[0]")
        s = mint_secret("otp_key")
        assert_rejected("S-OTP-KEY", {f"otpauth://totp/X?secret={s}": "v"}, s, "data.<redacted-key>")

        _, _, h_after_rej, _ = eng_a.health()
        check("S-INV", "version unchanged after all secret rejections", h_after_rej.get("uiStateVersion") == cur_ver, f"got {h_after_rej.get('uiStateVersion')}")

        # ------------------------------------------------------------------ 7. Stripping, vaultMarks & pwSlot
        section("7. Empty placeholder stripping, vaultTombs/vaultTombsFp stripping, vaultMarks & pwSlot")
        tomb_fp = "deadbeefcafebabe0123456789abcdef"
        tomb_key_marker = f"tomb_only_{uuid.uuid4().hex[:10]}"
        STRIPPED_TOKENS.extend([tomb_fp, tomb_key_marker])

        valid_marks = [
            json.dumps(["acct", "ac-1", "password"]),
            json.dumps(["acct", "ac-1", "secret2fa"]),
            json.dumps(["pool", "px-1", "password"]),
            json.dumps(["pool", "px-1", "refreshUrl"]),
            json.dumps(["pmeta", "prof-1", "refreshUrl"]),
            json.dumps(["qp", "qp-a1b2c3d4e5f6 socks5://user@1.2.3.4:1080", "proxyPassword"]),
            json.dumps(["qp", "qp-a1b2c3d4e5f6 socks5://user@[2001:db8::1]:1080 {US}", "proxyRefreshUrl"]),
            json.dumps(["snap", "prof-old", "password"]),
        ]
        # Invalid vaultMarks matrix
        qp_bad_secret = mint_secret("qp_mark")
        bad_marks = [
            ("not_array", "oops"),
            ("null", None),
            ("int_item", [123]),
            ("bad_json", ["not-json"]),
            ("len_2", [json.dumps(["acct", "ac-1"])]),
            ("len_4", [json.dumps(["acct", "ac-1", "password", "x"])]),
            ("non_str_id", [json.dumps(["acct", 99, "password"])]),
            ("bad_kind", [json.dumps(["other", "ac-1", "password"])]),
            ("bad_field", [json.dumps(["acct", "ac-1", "apiKey"])]),
            ("empty_id", [json.dumps(["acct", "", "password"])]),
            ("long_id", [json.dumps(["acct", "x" * 513, "password"])]),
            ("qp_url_pw", [json.dumps(["qp", f"qp-12345678 socks5://u:{qp_bad_secret}@1.2.3.4:1080", "proxyPassword"])]),
            ("qp_colon4_pw", [json.dumps(["qp", f"qp-12345678 1.2.3.4:8080:u:{qp_bad_secret}", "proxyPassword"])]),
            ("qp_scheme_colon4", [json.dumps(["qp", f"qp-12345678 socks5://1.2.3.4:1080:u:{qp_bad_secret}", "proxyPassword"])]),
            ("qp_uphp", [json.dumps(["qp", f"qp-12345678 alice:{qp_bad_secret}:1.2.3.4:1080", "proxyPassword"])]),
            ("qp_slash_pw", [json.dumps(["qp", f"qp-12345678 socks5://alice:p/{qp_bad_secret}@1.2.3.4:1080", "proxyPassword"])]),
            ("qp_refresh", [json.dumps(["qp", f"qp-12345678 http://1.2.3.4:8080[https://rot.example/{qp_bad_secret}]", "proxyRefreshUrl"])]),
        ]
        for lbl, vm in bad_marks:
            st_r, hd_r, b_r, raw_r = eng_a.put_state(
                {"baseVersion": cur_ver, "baseRev": cur_rev, "data": {"vaultMarks": vm}}
            )
            txt = raw_r.decode("utf-8", "replace")
            check(
                f"M-BAD-{lbl}",
                f"invalid vaultMarks ({lbl}) -> 400 ui_state_invalid without secret echo",
                st_r == 400 and b_r.get("code") == "ui_state_invalid" and has_no_store(hd_r) and qp_bad_secret not in txt,
                f"st={st_r} body={b_r}",
            )

        pw_slot = "qp-a1b2c3d4e5f67890"
        rich_payload = {
            "theme": "dark",
            "density": "compact",
            "sidebarCollapsed": True,
            "showNotes": False,
            "skipRecycleConfirm": True,
            "favorites": ["prof-1"],
            "windowColors": {"prof-1": "#3b82f6"},
            "tagColors": {"vip": "#f59e0b"},
            "customFolders": ["TeamA", "ShopUS"],
            "pageSize": 50,
            "refreshRoute": "direct",
            "bookmarks": [{"id": "bm-1", "title": "IPhey", "url": "https://iphey.com"}],
            "extensions": [{"id": "ext-1", "name": "Demo", "enabled": True, "desc": "test"}],
            "sync": {"active": False, "masterId": "prof-1", "selectedIds": ["prof-2"]},
            "quickPrefs": {
                "os": "windows",
                "browser": "chrome",
                "folder": "TeamA",
                "prefix": "Quick",
                "proxy": "socks5://user@[2001:db8::1]:1080 {US node:1}",
                "proxyPassword": "",
                "proxyRefreshUrl": "   ",
                "autoOpen": False,
                "pwSlot": pw_slot,
            },
            "accounts": [
                {"id": "ac-1", "platform": "github", "short": "GH", "username": "alice", "profileId": "prof-1", "password": "", "secret2fa": None}
            ],
            "proxyPool": [
                {"id": "px-1", "scheme": "socks5", "host": "1.2.3.4", "port": 1080, "username": "u", "password": None, "refreshUrl": "  "}
            ],
            "proxyMeta": {
                "prof-1": {"ipVersion": "ipv4", "refreshUrl": "", "checkedAt": "2026-12-09T03:15:20+08:00"}
            },
            "liveRecycleCache": [
                {"id": "prof-old", "proxy": {"scheme": "http", "host": "5.6.7.8", "port": 8080, "password": "", "refreshUrl": None}}
            ],
            "vaultMarks": valid_marks,
            "vaultTombs": [json.dumps(["acct", tomb_key_marker, "password"])],
            "vaultTombsFp": [[json.dumps(["acct", tomb_key_marker, "password"]), tomb_fp]],
        }
        st, hd, w_rich, _ = eng_a.put_state({"baseVersion": cur_ver, "baseRev": cur_rev, "data": rich_payload})
        check("P1", "rich payload with empty placeholders + tombs + valid vaultMarks -> 200", st == 200 and has_no_store(hd), f"st={st} {w_rich}")
        cur_ver = w_rich["version"]
        cur_rev = w_rich["rev"]

        st, _, got, _ = eng_a.get_state()
        gd = got.get("data", {})
        check("P2", "vaultTombs stripped", "vaultTombs" not in gd, f"keys={list(gd.keys())}")
        check("P3", "vaultTombsFp stripped", "vaultTombsFp" not in gd, f"keys={list(gd.keys())}")
        check(
            "P4",
            "empty/null secret placeholders stripped across all schema paths",
            "proxyPassword" not in gd["quickPrefs"]
            and "proxyRefreshUrl" not in gd["quickPrefs"]
            and "password" not in gd["accounts"][0]
            and "secret2fa" not in gd["accounts"][0]
            and "password" not in gd["proxyPool"][0]
            and "refreshUrl" not in gd["proxyPool"][0]
            and "refreshUrl" not in gd["proxyMeta"]["prof-1"]
            and "password" not in gd["liveRecycleCache"][0]["proxy"]
            and "refreshUrl" not in gd["liveRecycleCache"][0]["proxy"],
            f"gd={gd}",
        )
        check("P5", "quickPrefs.pwSlot persisted verbatim", gd["quickPrefs"].get("pwSlot") == pw_slot, f"got {gd['quickPrefs'].get('pwSlot')!r}")
        check("P6", "vaultMarks persisted verbatim (8 tuples)", gd.get("vaultMarks") == valid_marks, f"got {gd.get('vaultMarks')}")

        # Depth 32 (exact boundary) succeeds
        ok_deep = "leaf"
        for _ in range(31):
            ok_deep = {"n": ok_deep}
        st, _, w_d32, _ = eng_a.put_state({"baseVersion": cur_ver, "baseRev": cur_rev, "data": {"n": ok_deep}})
        check("P7", "nesting depth 32 (exact max) accepted", st == 200, f"st={st} {w_d32}")
        cur_ver = w_d32["version"]
        cur_rev = w_d32["rev"]

        # Restore rich_payload for restart persistence check
        st, _, w_final, _ = eng_a.put_state({"baseVersion": cur_ver, "baseRev": cur_rev, "data": rich_payload})
        check("P8", "restore rich payload before restart -> 200", st == 200 and w_final["epoch"] == epoch1, f"st={st} {w_final}")
        final_doc_meta = (w_final["version"], w_final["epoch"], w_final["rev"], w_final["updatedAt"])

        # ------------------------------------------------------------------ 8. Vault epoch independence
        section("8. Vault epoch independence & isolation")
        vst, _, vraw = raw_req(
            eng_a.base,
            "PUT",
            "/api/vault",
            body={"baseVersion": 0, "data": {"kameleoUi": {"probe": "val"}}},
            headers=eng_a.auth,
        )
        vbody = parse_json(vraw)
        if vst == 200 and isinstance(vbody.get("epoch"), str):
            vault_epoch = vbody["epoch"]
            check("I1", "ui_state.epoch != vault.epoch", epoch1 != vault_epoch, f"both={epoch1}")
            _, _, _, h_raw = eng_a.health()
            check("I2", "vault.epoch absent from /api/health", vault_epoch.encode() not in h_raw)
            _, _, _, ui_raw = eng_a.get_state()
            check("I3", "vault.epoch absent from /api/ui-state", vault_epoch.encode() not in ui_raw)
        else:
            info(f"vault PUT returned {vst} (skipping DPAPI epoch comparison on non-DPAPI env)")

        # ------------------------------------------------------------------ 9. Restart portability on different port
        section("9. Engine restart persistence on a different port")
        port_a = eng_a.port
        eng_a.stop()

        eng_b = Engine("b", data_dir, exclude_port=port_a)
        engines.append(eng_b)
        log_paths.append(eng_b.log_path)
        check("R1", "engine B runs on a different port", eng_b.port != port_a, f"a={port_a} b={eng_b.port}")

        st, _, hb, _ = eng_b.health()
        check("R2", "health.uiStateVersion persists across restart", st == 200 and hb.get("uiStateVersion") == final_doc_meta[0], f"got {hb.get('uiStateVersion')} want {final_doc_meta[0]}")

        st, hd, doc_b, _ = eng_b.get_state()
        check(
            "R3",
            "GET /api/ui-state returns identical version/epoch/rev/updatedAt after restart",
            st == 200
            and has_no_store(hd)
            and (doc_b.get("version"), doc_b.get("epoch"), doc_b.get("rev"), doc_b.get("updatedAt")) == final_doc_meta,
            f"got={doc_b} want={final_doc_meta}",
        )
        check(
            "R4",
            "non-secret data, pwSlot, and vaultMarks survive restart",
            doc_b["data"].get("customFolders") == ["TeamA", "ShopUS"]
            and doc_b["data"]["quickPrefs"].get("pwSlot") == pw_slot
            and doc_b["data"].get("vaultMarks") == valid_marks
            and "vaultTombs" not in doc_b["data"]
            and "vaultTombsFp" not in doc_b["data"],
            f"data={doc_b.get('data')}",
        )
        eng_b.stop()

        # ------------------------------------------------------------------ 10. Raw DB & log secret leak scan
        section("10. Raw SQLite DB (+ WAL/SHM) & trace-level engine log secret scan")
        scan_files = [
            data_dir / "kameleo_local.db",
            data_dir / "kameleo_local.db-wal",
            data_dir / "kameleo_local.db-shm",
        ]
        db_leaks = []
        for f in scan_files:
            if not f.exists():
                continue
            blob = f.read_bytes()
            for needle in REJECTED_SECRETS + STRIPPED_TOKENS + ([vault_epoch] if vault_epoch else []):
                if needle.encode("utf-8") in blob:
                    db_leaks.append((f.name, needle[:24]))
        check("D1", f"zero rejected secrets / stripped tombs / vault.epoch in SQLite files ({len(REJECTED_SECRETS)} secrets)", not db_leaks, f"leaks={db_leaks}")

        log_leaks = []
        for lp in log_paths:
            if not lp.exists():
                continue
            blob = lp.read_bytes()
            for needle in REJECTED_SECRETS + ([vault_epoch] if vault_epoch else []):
                if needle.encode("utf-8") in blob:
                    log_leaks.append((lp.name, needle[:24]))
        check("D2", "zero rejected secrets / vault.epoch in trace-level engine logs", not log_leaks, f"leaks={log_leaks}")

        # ------------------------------------------------------------------ 11. Corrupt row protection (500)
        section("11. Corrupt row returns 500 ui_state_corrupt and is never overwritten")
        con = sqlite3.connect(str(data_dir / "kameleo_local.db"))
        try:
            con.execute("UPDATE ui_state SET data_json = '{corrupt' WHERE id = 1")
            con.commit()
        finally:
            con.close()

        eng_c = Engine("c", data_dir)
        engines.append(eng_c)
        log_paths.append(eng_c.log_path)

        st, hd, b_get, _ = eng_c.get_state()
        check(
            "X1",
            "corrupt GET -> 500 ui_state_corrupt + no-store",
            st == 500 and b_get.get("code") == "ui_state_corrupt" and has_no_store(hd),
            f"st={st} body={b_get}",
        )
        st, hd, b_put, _ = eng_c.put_state({"baseVersion": final_doc_meta[0], "data": {"theme": "light"}})
        check(
            "X2",
            "corrupt PUT -> 500 ui_state_corrupt + no-store",
            st == 500 and b_put.get("code") == "ui_state_corrupt" and has_no_store(hd),
            f"st={st} body={b_put}",
        )
        eng_c.stop()

        con = sqlite3.connect(str(data_dir / "kameleo_local.db"))
        try:
            stored = con.execute("SELECT data_json FROM ui_state WHERE id = 1").fetchone()[0]
        finally:
            con.close()
        check("X3", "corrupt data_json left untouched on disk", stored == "{corrupt", f"got {stored!r}")

    finally:
        for eng in engines:
            eng.stop()
        shutil.rmtree(RUN_ROOT, ignore_errors=True)
        try:
            if TMP_ROOT.exists() and not any(TMP_ROOT.iterdir()):
                TMP_ROOT.rmdir()
        except OSError:
            pass

    total = PASS + FAIL
    print(f"\nRESULT: {PASS}/{total}")
    if FAILURES:
        print("FAILURES:")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(run_suite())
