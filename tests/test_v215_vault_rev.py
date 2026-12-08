#!/usr/bin/env python3
"""
Live suite for kameleo-rs v2.1.5 item A: engine-side vault revision (`rev`) and claimed lineage (`epoch`).

Runs real windowless engines against a real `vault.bin` (DPAPI, current Windows user). The engine binary is
found like the older suites do it: env KAMELEO_ENGINE (if set), else `target/release/kameleo-engine.exe`, else
`target/debug/kameleo-engine.exe`; the path used is printed first. Engines listen on 127.0.0.1:6500-6549, are
started with CREATE_NO_WINDOW and stopped by PID (`taskkill /PID <pid> /T /F`). No browser, no kernel, no
network beyond loopback. All state lives under `target/v215_vault_tmp/`, which is removed at the end; every
read-only attribute the suite sets is cleared again in a `finally`.

The v2.1.4 engine used to produce a real legacy vault (`D:\\kameleo-fix\\pkg-v2.1.4b\\...\\kameleo-engine.exe`,
override with KAMELEO_V214_ENGINE) is only READ: it is copied into the run dir and the copy runs windowless on
its own port and data dir. Without it that section is skipped with a note.

Contract checked (additive; pre-v2.1.5 UIs keep working unchanged):
  * GET /api/vault -> {"version", "data", "rev", "epoch"}; rev = first 32 hex of SHA-256 over the exact bytes
    on disk (after a claim: the claimed bytes), null without a file; epoch = lineage id inside the encrypted
    payload, null without a file OR when the file is "unclaimed" (see below)
  * PUT {"baseVersion", "data", "baseRev"?}: absent -> version-only check; string -> must equal the current
    rev; null -> file must not exist; other type / > 128 chars -> 400; success -> {"version", "rev",
    "epoch"}; 409 -> {"error": "vault version conflict", "version", "rev", "epoch"} (without a file:
    {version 0, rev null, epoch null})
  * epoch = CLAIMED lineage: every vault.bin the engine did not write itself (swapped / restored copy,
    missing or stale sidecar `vault.rev`, legacy payload without epoch, both files restored while running)
    gets a NEW epoch on the first GET, with the same version and data; files the engine (or a second
    engine process on the same data dir) wrote are never re-epoched
  * PUT on such a FOREIGN file is not claimed before the compare: (baseVersion, baseRev) are checked against
    the bytes on disk; a match writes the new content with a NEW epoch (the write is the claim, also with
    no GET before it and for old-UI version-only clients; logged at info level like a GET's claim, without
    the epoch), a mismatch claims the file when possible and the 409 describes the result
  * catch-up after a delete and same-number ABA are rejected for rev-aware clients
  * the UI counterexample end to end: a stale page's reread after an older copy was swapped in and
    rewritten up to the same version sees a DIFFERENT epoch
  * write failures: sidecar first, then vault.bin; a failed PUT -> 500 vault_io, never a success or an epoch
    that is not on disk; the next read claims after a half-done write
  * "unclaimed" (epoch null + non-null rev): a claim that cannot be done (read-only vault.bin / vault.rev,
    a claim write that fails) -> GET 200 with version, data, the rev of the bytes on disk and epoch null.
    A PUT on it gets the normal check first: stale -> 409 (epoch null while it still cannot be claimed),
    matching -> written with a NEW epoch, or 500 vault_io while it cannot be written (read-only). Once
    writable the next GET claims, except within the claim backoff below
  * claim backoff: after a claim WRITE failed, GETs of the same on-disk bytes serve them unclaimed for 30 s
    without a new attempt (fast, no sidecar rewrite, one warning); other bytes are tried at once; PUT is not
    affected
  * vault.lock (cross-process lock): two engines on ONE data dir with concurrent CAS writers (rev-aware and
    old-UI style) and readers never lose an acknowledged write, never re-issue a version, never re-epoch;
    a vault.lock with the read-only attribute is still locked (through a read handle) and claims still happen;
    vault.lock held open by another program with DELETE access (the engine's handle does not share delete, so
    its open is a sharing violation) is waited out like a held lock: GET and PUT proceed once it is closed
  * corrupt / undecryptable files: 500, never overwritten (also with a matching baseRev)
  * /api/health advertises "vaultRev": true; the epoch never appears in /api/health, the engine log, the
    sidecar, any other file in the data dir or any error body

Not covered here (documented known limits, see vault.rs): vault.bin + vault.rev restored together while the
engine was stopped; a forward fork (the data dir copied to a second install, both advancing the same epoch);
no-write mode (vault.lock cannot be opened, e.g. a read-only data dir); a v2.1.4 engine running concurrently.

Prints a final `RESULT: <passed>/<total>` line; exit code 0 only when every check passed.
"""
import ctypes
import hashlib
import json
import os
import pathlib
import random
import re
import shutil
import socket
import stat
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
V214_ENGINE_SRC = pathlib.Path(
    os.environ.get("KAMELEO_V214_ENGINE")
    or r"D:\kameleo-fix\pkg-v2.1.4b\Kameleo-Portable-Win64\kameleo-engine.exe"
)
TMP_ROOT = ROOT / "target" / "v215_vault_tmp"
RUN_ROOT = TMP_ROOT / f"run-{uuid.uuid4().hex[:8]}"

CREATE_NO_WINDOW = 0x08000000
PORT_LO, PORT_HI = 6500, 6549
# Must match vault.rs (VAULT_MAGIC / VAULT_DPAPI_ENTROPY): used to seal legacy and corrupt payloads exactly like
# the engine does, and to look inside files the engine wrote.
VAULT_MAGIC = b"KMVAULT1"
VAULT_DPAPI_ENTROPY = b"kameleo-rs/ui-vault/v1/3f9d6c2a-81e4-4b7f-a0c5-d27e94b1f608"
HEX32 = re.compile(r"^[0-9a-f]{32}$")
BAD_BASEREV_MSG = "baseRev must be a string or null"
CONFLICT_MSG = "vault version conflict"
CLAIM_LOG_TEXT = "claimed it as a new lineage"

PASS = 0
FAIL = 0
SKIPPED = []
FAILURES = []
# Every epoch any /api/vault response reported, and the raw body of every error response (status >= 400 except
# 409): the epoch must never leak anywhere else.
SEEN_EPOCHS = set()
ERROR_BODIES = []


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


def skip(tag, why):
    SKIPPED.append(f"[{tag}] {why}")
    print(f"  [SKIP] [{tag}] {why}")


def info(msg):
    print(f"  [INFO] {msg}")


def section(title):
    print(f"\n{title}")


def is_epoch(e):
    return isinstance(e, str) and HEX32.match(e) is not None


# ---------------------------------------------------------------------------------------------- DPAPI


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _in_blob(data):
    buf = (ctypes.c_ubyte * max(len(data), 1)).from_buffer_copy(data if data else b"\0")
    return _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))), buf


def _dpapi(fn_name, data, entropy):
    from ctypes import wintypes

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    fn = getattr(crypt32, fn_name)
    pblob = ctypes.POINTER(_Blob)
    descr = wintypes.LPCWSTR if fn_name == "CryptProtectData" else ctypes.c_void_p
    fn.argtypes = [pblob, descr, pblob, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, pblob]
    fn.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    inb, keep_in = _in_blob(data)
    ent, keep_ent = _in_blob(entropy)
    out = _Blob()
    CRYPTPROTECT_UI_FORBIDDEN = 0x1
    if not fn(ctypes.byref(inb), None, ctypes.byref(ent), None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out)):
        raise ctypes.WinError(ctypes.get_last_error())
    addr = ctypes.cast(out.pbData, ctypes.c_void_p).value
    try:
        return ctypes.string_at(addr, out.cbData)
    finally:
        kernel32.LocalFree(addr)


def seal(payload_bytes):
    """A vault.bin image exactly like the engine writes it (magic + DPAPI blob, app entropy)."""
    return VAULT_MAGIC + _dpapi("CryptProtectData", payload_bytes, VAULT_DPAPI_ENTROPY)


def unseal(file_bytes):
    if not file_bytes or not file_bytes.startswith(VAULT_MAGIC):
        return None
    return json.loads(_dpapi("CryptUnprotectData", file_bytes[len(VAULT_MAGIC):], VAULT_DPAPI_ENTROPY))


def file_rev(file_bytes):
    return hashlib.sha256(file_bytes).hexdigest()[:32]


# ---------------------------------------------------------------------------------------------- files


def read_bytes(p):
    return p.read_bytes() if p.exists() else None


def read_text(p):
    return p.read_text(encoding="utf-8", errors="replace") if p.exists() else None


def set_readonly(p, readonly):
    os.chmod(p, stat.S_IREAD if readonly else (stat.S_IREAD | stat.S_IWRITE))


def hold_open(p):
    """Opens `p` for reading the way CPython does on Windows (share read/write, NO share-delete): the engine
    can still read the file, but a rename over it fails, like an antivirus scanner holding it. A real write
    failure that the engine's read-only pre-check does not catch. Close the handle in a `finally`."""
    return open(p, "rb")


def open_with_delete_access(p):
    """Opens `p` the way Explorer or a sync tool working on the folder may: GENERIC_READ | DELETE access, sharing read,
    write and delete. The engine's own handle on vault.lock does not share delete, so its open of the file is a
    sharing violation (os error 32) while this handle lives. Returns an idempotent close(); call it in a `finally`."""
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                     wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = wintypes.BOOL
    generic_read, delete, share_all, open_existing = 0x80000000, 0x00010000, 0x7, 3
    h = kernel32.CreateFileW(str(p), generic_read | delete, share_all, None, open_existing, 0, None)
    if h is None or h == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    guard = threading.Lock()
    state = {"open": True}

    def close():
        with guard:
            if state["open"]:
                state["open"] = False
                kernel32.CloseHandle(h)

    return close


def temp_files(d):
    return sorted(p.name for p in pathlib.Path(d).iterdir() if p.name.endswith(".tmp"))


def make_tree_writable(root):
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            try:
                os.chmod(os.path.join(dirpath, f), stat.S_IREAD | stat.S_IWRITE)
            except OSError:
                pass


# ---------------------------------------------------------------------------------------------- HTTP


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


def parse_json(raw):
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return {"_raw": raw.decode("utf-8", "replace")[:300]}


def _record(st, raw, body):
    if isinstance(body, dict) and isinstance(body.get("epoch"), str):
        SEEN_EPOCHS.add(body["epoch"])
    if st >= 400 and st != 409:
        ERROR_BODIES.append(raw.decode("utf-8", "replace"))


class Engine:
    def __init__(self, name, data_dir, exe=None):
        self.name = name
        self.exe = pathlib.Path(exe or ENGINE)
        self.port = pick_port()
        self.base = f"http://127.0.0.1:{self.port}"
        self.data_dir = pathlib.Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        for k in ("KAMELEO_API_TOKEN", "KAMELEO_GEOIP_URL", "KAMELEO_ALLOW_PLAINTEXT_GEOIP"):
            env.pop(k, None)
        env["KAMELEO_IGNORE_LEGACY"] = "1"
        # Most verbose engine logging: the epoch must not appear in any log line, at any level.
        env["RUST_LOG"] = "kameleo_server=trace,kameleo_engine=trace,kameleo_core=debug"
        self.log_path = RUN_ROOT / f"engine-{name}.log"
        self.log = open(self.log_path, "wb")
        try:
            self.proc = subprocess.Popen(
                [str(self.exe), "--host", "127.0.0.1", "--port", str(self.port), "--data-dir", str(self.data_dir)],
                stdin=subprocess.DEVNULL,
                stdout=self.log,
                stderr=subprocess.STDOUT,
                env=env,
                creationflags=CREATE_NO_WINDOW,
            )
        except Exception:
            self.log.close()
            raise
        info(f"engine {name}: pid {self.proc.pid}, {self.base}, data {self.data_dir}")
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

    @property
    def vault(self):
        return self.data_dir / "vault.bin"

    @property
    def sidecar(self):
        return self.data_dir / "vault.rev"

    def j(self, method, path, body=None, token=True, timeout=60):
        st, _, raw = raw_req(self.base, method, path, body=body, headers=dict(self.auth) if token else {}, timeout=timeout)
        return st, parse_json(raw)

    def health_text(self):
        st, _, raw = raw_req(self.base, "GET", "/api/health", headers=self.auth)
        return st, raw.decode("utf-8", "replace")

    def vget(self):
        """-> (status, headers, body)"""
        st, hd, raw = raw_req(self.base, "GET", "/api/vault", headers=self.auth)
        body = parse_json(raw)
        _record(st, raw, body)
        return st, hd, body

    def vput(self, body):
        """-> (status, headers, body); `body` is sent as JSON exactly as given (absent keys stay absent)."""
        st, hd, raw = raw_req(self.base, "PUT", "/api/vault", body=body, headers=self.auth)
        parsed = parse_json(raw)
        _record(st, raw, parsed)
        return st, hd, parsed

    def reset_vault(self):
        if self.vault.exists():
            set_readonly(self.vault, False)
            self.vault.unlink()

    def write_chain(self, n, data, start_version=0, start_rev=None):
        """Writes n versions like a rev-aware UI page: each PUT carries the previous version + rev."""
        out = []
        ver, rev = start_version, start_rev
        for i in range(n):
            st, _, w = self.vput({"baseVersion": ver, "baseRev": rev, "data": dict(data, step=ver + 1)})
            if st != 200:
                raise RuntimeError(f"chain write {i} (base {ver}/{rev}) failed: {st} {w}")
            out.append(w)
            ver, rev = w["version"], w["rev"]
        return out

    def stop(self):
        if self.proc.poll() is None:
            subprocess.run(
                ["taskkill", "/PID", str(self.proc.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=60,
                creationflags=CREATE_NO_WINDOW,
            )
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                pass
        try:
            self.log.close()
        except Exception:
            pass


def conflict(version, rev, epoch):
    return {"error": CONFLICT_MSG, "version": version, "rev": rev, "epoch": epoch}


def short(d, keys=("version", "rev", "epoch")):
    return {k: d.get(k) for k in keys} if isinstance(d, dict) else d


def claimed_ok(eng, g, version, page, not_epochs, not_revs):
    """GET body `g` is a claim of the file now on disk: same version + data, fresh epoch, rev of the new bytes,
    sidecar naming those bytes, epoch inside the payload."""
    disk = read_bytes(eng.vault)
    payload = unseal(disk) if disk else None
    return (
        isinstance(g, dict) and g.get("version") == version and (g.get("data") or {}).get("page") == page
        and is_epoch(g.get("epoch")) and g.get("epoch") not in not_epochs
        and isinstance(g.get("rev"), str) and g.get("rev") not in not_revs
        and disk is not None and g.get("rev") == file_rev(disk)
        and read_text(eng.sidecar) == g.get("rev")
        and isinstance(payload, dict) and payload.get("epoch") == g.get("epoch") and payload.get("version") == version
    )


# ---------------------------------------------------------------------------------------------- sections


def test_health(eng):
    section("[1] Capability flag")
    st, h = eng.j("GET", "/api/health")
    check("HEALTH", "/api/health advertises vaultRev: true (and keeps the v2.1.4 flags)",
          st == 200 and h.get("vaultRev") is True and h.get("proxyRefreshSystemProxy") is True
          and h.get("profileIdSnapshot") is True,
          f"{st} vaultRev={h.get('vaultRev')!r}")


def test_basic(eng):
    section("[2] GET without a file, create, sidecar, rev on every write, conflicts, 400, legacy client")
    eng.reset_vault()
    vp = eng.vault
    st, hd, g0 = eng.vget()
    check("GET-NOFILE", "GET without vault.bin -> {version 0, data {}, rev null, epoch null}, no-store, nothing written",
          st == 200 and g0 == {"version": 0, "data": {}, "rev": None, "epoch": None}
          and hd.get("cache-control") == "no-store" and not vp.exists() and not eng.sidecar.exists(),
          f"{st} {g0} cc={hd.get('cache-control')} sidecar={eng.sidecar.exists()}")

    secret = "S3cret-" + uuid.uuid4().hex
    data = {"accounts": [{"password": secret}]}
    st, hd, w1 = eng.vput({"baseVersion": 0, "baseRev": None, "data": data})
    disk1 = read_bytes(vp)
    epoch = w1.get("epoch") if isinstance(w1, dict) else None
    check("PUT-CREATE", "PUT baseRev null on no file -> 200 {version 1, rev = sha256(file)[:32], epoch = new 32-hex id}",
          st == 200 and set(w1) == {"version", "rev", "epoch"} and w1["version"] == 1
          and isinstance(w1["rev"], str) and HEX32.match(w1["rev"]) is not None
          and disk1 is not None and w1["rev"] == file_rev(disk1) and is_epoch(epoch)
          and hd.get("cache-control") == "no-store",
          f"{st} {w1} disk_rev={file_rev(disk1) if disk1 else None}")
    side = read_text(eng.sidecar)
    check("SIDECAR", "vault.rev holds exactly the rev of the bytes written (32 hex, nothing else, no epoch)",
          side == w1.get("rev") and (epoch or "x") not in (side or ""), f"sidecar={side!r} rev={w1.get('rev')}")

    st, _, g1 = eng.vget()
    check("GET-REV", "GET reports the rev and epoch of the vault just written (plus version + data); no claim",
          st == 200 and g1 == {"version": 1, "data": data, "rev": w1.get("rev"), "epoch": epoch}
          and read_bytes(vp) == disk1, f"{st} {g1}")

    payload = unseal(disk1) if disk1 else None
    check("EPOCH-INSIDE", "epoch is stored INSIDE the encrypted payload ({version, epoch, data}); no plaintext on disk",
          payload == {"version": 1, "epoch": epoch, "data": data}
          and secret.encode() not in disk1 and (epoch or "x").encode() not in disk1 and b"epoch" not in disk1,
          f"payload keys={sorted(payload) if isinstance(payload, dict) else payload}")

    # Identical data, matching rev: DPAPI output is randomized -> a new rev; the epoch is kept.
    st, _, w2 = eng.vput({"baseVersion": 1, "baseRev": w1["rev"], "data": data})
    disk2 = read_bytes(vp)
    _, _, g2a = eng.vget()
    _, _, g2b = eng.vget()
    check("REV-CHANGES", "every write yields a new rev (identical data too), epoch unchanged; reads do not change it",
          st == 200 and w2.get("version") == 2 and w2.get("rev") != w1["rev"] and w2.get("epoch") == epoch
          and disk2 is not None and w2.get("rev") == file_rev(disk2) and read_text(eng.sidecar) == w2.get("rev")
          and g2a.get("rev") == g2b.get("rev") == w2.get("rev") and read_bytes(vp) == disk2,
          f"{st} w1={w1['rev']} w2={w2} g={g2a.get('rev')}/{g2b.get('rev')}")

    want = conflict(2, w2.get("rev"), epoch)
    st_a, hd_a, c_a = eng.vput({"baseVersion": 2, "baseRev": w1["rev"], "data": {"x": 1}})
    st_b, _, c_b = eng.vput({"baseVersion": 2, "baseRev": None, "data": {"x": 1}})
    st_c, _, c_c = eng.vput({"baseVersion": 1, "baseRev": w2.get("rev"), "data": {"x": 1}})
    st_d, _, c_d = eng.vput({"baseVersion": 2, "baseRev": (w2.get("rev") or "").upper(), "data": {"x": 1}})
    st_e, _, c_e = eng.vput({"baseVersion": 2, "baseRev": "", "data": {"x": 1}})
    st_f, _, c_f = eng.vput({"baseVersion": 2, "baseRev": "f" * 128, "data": {"x": 1}})
    res = [(st_a, c_a), (st_b, c_b), (st_c, c_c), (st_d, c_d), (st_e, c_e), (st_f, c_f)]
    check("REV-409", "stale rev / null with a file / stale version with the right rev / case-changed / empty / 128-char rev "
          "-> 409 {error, version, rev, epoch} of the current file, nothing written",
          all(s == 409 and c == want for s, c in res) and hd_a.get("cache-control") == "no-store"
          and read_bytes(vp) == disk2 and read_text(eng.sidecar) == w2.get("rev"),
          f"want={want} got={res}")

    bad_res = []
    for bad in [3, 1.5, True, ["x"], {"rev": "x"}, "f" * 129]:
        s, _, c = eng.vput({"baseVersion": 2, "baseRev": bad, "data": {"x": 1}})
        bad_res.append((repr(bad)[:20], s, c))
    check("REV-400", "baseRev of another type or longer than 128 chars -> 400 'baseRev must be a string or null'",
          all(s == 400 and c == {"error": BAD_BASEREV_MSG} for _, s, c in bad_res) and read_bytes(vp) == disk2,
          f"{bad_res}")
    st_v, _, c_v = eng.vput({"baseRev": w2.get("rev"), "data": {"x": 1}})
    check("VERSION-REQUIRED", "baseVersion stays required when baseRev is given (400), nothing written",
          st_v == 400 and read_bytes(vp) == disk2, f"{st_v} {c_v}")

    # A pre-v2.1.5 UI sends no baseRev: version-only check, exactly as before.
    st, _, w3 = eng.vput({"baseVersion": 2, "data": {"legacy": True}})
    st_s, _, c_s = eng.vput({"baseVersion": 2, "data": {"stale": True}})
    _, _, g3 = eng.vget()
    check("LEGACY-CLIENT", "client without baseRev: matching version writes (epoch kept), stale version -> 409 with error + version",
          st == 200 and w3.get("version") == 3 and w3.get("epoch") == epoch
          and st_s == 409 and c_s.get("error") == CONFLICT_MSG and c_s.get("version") == 3
          and c_s == conflict(3, w3.get("rev"), epoch) and g3.get("data") == {"legacy": True},
          f"{st} {w3} stale={st_s} {c_s}")


def test_catch_up(eng):
    section("[3] Catch-up after a delete: a stale page is rejected")
    eng.reset_vault()
    vp = eng.vault
    a = eng.write_chain(3, {"page": "A"})
    stale_version, stale_rev, epoch_a = a[-1]["version"], a[-1]["rev"], a[-1]["epoch"]
    vp.unlink()
    st, _, g = eng.vget()
    check("CATCHUP-RESTART", "after deleting vault.bin GET is back to version 0, rev null, epoch null; sidecar left as is",
          st == 200 and g == {"version": 0, "data": {}, "rev": None, "epoch": None}
          and read_text(eng.sidecar) == stale_rev and not vp.exists(), f"{st} {g}")
    st_n1, hd_n1, c_n1 = eng.vput({"baseVersion": stale_version, "baseRev": stale_rev, "data": {"page": "A", "stale": True}})
    st_n2, _, c_n2 = eng.vput({"baseVersion": stale_version, "data": {"page": "A", "stale": True}})
    check("NOFILE-409", "while there is no file a stale PUT (rev-aware or version-only) -> 409 {error, version 0, rev null, "
          "epoch null}, no-store, nothing created",
          st_n1 == 409 and c_n1 == conflict(0, None, None) and st_n2 == 409 and c_n2 == conflict(0, None, None)
          and hd_n1.get("cache-control") == "no-store" and not vp.exists() and read_text(eng.sidecar) == stale_rev,
          f"{st_n1} {c_n1} | {st_n2} {c_n2}")
    b = eng.write_chain(3, {"page": "B"})
    rev_b, epoch_b = b[-1]["rev"], b[-1]["epoch"]
    disk_b = read_bytes(vp)
    check("CATCHUP-NEW-EPOCH", "the re-created vault is a new lineage (new epoch) and caught up to the same version",
          b[-1]["version"] == stale_version and epoch_b != epoch_a and is_epoch(epoch_b) and rev_b != stale_rev,
          f"A={stale_version}/{epoch_a} B={b[-1]}")
    st, _, c = eng.vput({"baseVersion": stale_version, "baseRev": stale_rev, "data": {"page": "A", "stale": True}})
    _, _, g = eng.vget()
    check("CATCHUP-REJECTED", "stale page (same version number, old rev) -> 409 with the new rev + epoch; B's data kept",
          st == 409 and c == conflict(3, rev_b, epoch_b) and read_bytes(vp) == disk_b
          and g.get("data", {}).get("page") == "B",
          f"{st} {c}")


def test_aba(eng, ctx):
    section("[4] Same-number ABA: a copy with the same version but other contents is claimed and rejected")
    eng.reset_vault()
    vp = eng.vault
    b = eng.write_chain(3, {"page": "B"})
    ctx["b3"] = (read_bytes(vp), b[-1])
    b4 = eng.write_chain(1, {"page": "B4"}, start_version=3, start_rev=b[-1]["rev"])[0]
    copy_b4 = read_bytes(vp)
    ctx["b4"] = b4
    vp.unlink()
    c = eng.write_chain(4, {"page": "C"})
    c4 = c[-1]
    # A page holds C's (4, rev). B's version-4 copy is put back by hand.
    vp.write_bytes(copy_b4)
    st_g, _, g = eng.vget()
    check("ABA-CLAIMED", "first GET of the copy: same version 4 and B4's data, a NEW epoch (neither B's nor C's), new rev",
          st_g == 200 and claimed_ok(eng, g, 4, "B4", {b4["epoch"], c4["epoch"]}, {b4["rev"], c4["rev"], file_rev(copy_b4)}),
          f"{st_g} get={short(g)} b4={short(b4)} c4={short(c4)}")
    ctx["aba_epoch"] = g.get("epoch")
    disk = read_bytes(vp)
    st, _, body = eng.vput({"baseVersion": 4, "baseRev": c4["rev"], "data": {"page": "C5"}})
    check("ABA-REJECTED", "page holding (4, C rev) -> 409 describing the claimed copy (version 4, claimed rev + epoch), nothing written",
          st == 409 and body == conflict(4, g.get("rev"), g.get("epoch")) and read_bytes(vp) == disk, f"{st} {body}")


def test_older_copy(eng, ctx):
    section("[5] Older copy of the same vault restored by hand -> NEW epoch on the first GET")
    vp = eng.vault
    copy_b3, b3 = ctx["b3"]
    b4 = ctx["b4"]
    vp.write_bytes(copy_b3)
    st, _, g = eng.vget()
    check("OLDER-CLAIMED", "restored older copy -> first GET returns its version 3 and data with a NEW epoch and rev",
          st == 200 and claimed_ok(eng, g, 3, "B", {b3["epoch"], ctx.get("aba_epoch")}, {b3["rev"], b4["rev"], file_rev(copy_b3)}),
          f"{st} {short(g)} b3={short(b3)}")
    _, _, g2 = eng.vget()
    check("OLDER-CLAIMED-ONCE", "a second GET returns the same epoch and rev (claimed once)", g2 == g, f"{short(g2)} vs {short(g)}")
    st, _, body = eng.vput({"baseVersion": 4, "baseRev": b4["rev"], "data": {"page": "B5"}})
    check("OLDER-409", "page still holding (4, rev4) -> 409 {version 3, claimed rev, claimed epoch}",
          st == 409 and body == conflict(3, g.get("rev"), g.get("epoch")), f"{st} {body}")
    st, _, w = eng.vput({"baseVersion": 3, "baseRev": g.get("rev"), "data": {"page": "B4-again"}})
    check("OLDER-CONTINUE", "after reloading the page continues the claimed lineage (version 4, same epoch, new rev)",
          st == 200 and w.get("version") == 4 and w.get("epoch") == g.get("epoch") and w.get("rev") != g.get("rev")
          and w.get("rev") == file_rev(read_bytes(vp) or b""),
          f"{st} {w}")


def test_ui_counterexample(eng):
    section("[6] UI counterexample end to end: A's stale reread sees a DIFFERENT epoch")
    eng.reset_vault()
    vp = eng.vault
    first = eng.write_chain(5, {"page": "E"})
    copy_v5 = read_bytes(vp)
    rest = eng.write_chain(2, {"page": "E"}, start_version=5, start_rev=first[-1]["rev"])
    # Pages A and B both read (E, v7, R7).
    _, _, a_seen = eng.vget()
    _, _, b_seen = eng.vget()
    e, r7 = a_seen.get("epoch"), a_seen.get("rev")
    check("UICX-SETUP", "pages A and B both read (E, v7, R7)",
          a_seen == b_seen and a_seen.get("version") == 7 and r7 == rest[-1]["rev"] and e == first[0]["epoch"],
          f"{short(a_seen)}")
    # The user swaps in the older copy of the same lineage (E, v5).
    vp.write_bytes(copy_v5)
    st, _, b409 = eng.vput({"baseVersion": 7, "baseRev": r7, "data": {"page": "B", "pw": "b"}})
    check("UICX-B-409", "B's PUT (7, R7) -> 409; the read inside PUT claimed the copy: version 5, NEW epoch, new rev",
          st == 409 and b409.get("version") == 5 and is_epoch(b409.get("epoch")) and b409.get("epoch") != e
          and b409.get("rev") not in (None, r7, file_rev(copy_v5)) and b409.get("error") == CONFLICT_MSG,
          f"{st} {b409} E={e}")
    e2 = b409.get("epoch")
    _, _, b_re = eng.vget()
    check("UICX-B-REREAD", "B's reread: (E', v5, the 409's rev) with the copy's data (no second claim)",
          b_re.get("version") == 5 and b_re.get("epoch") == e2 and b_re.get("rev") == b409.get("rev")
          and (b_re.get("data") or {}).get("step") == 5,
          f"{short(b_re)} data={b_re.get('data')}")
    st6, _, w6 = eng.vput({"baseVersion": 5, "baseRev": b_re.get("rev"), "data": {"page": "B", "step": 6}})
    st7, _, w7 = eng.vput({"baseVersion": 6, "baseRev": w6.get("rev"), "data": {"page": "B", "step": 7}})
    check("UICX-B-REWRITE", "B rewrites twice: (E', v6) -> (E', v7, R7')",
          st6 == 200 and st7 == 200 and w6.get("epoch") == e2 and w7.get("epoch") == e2 and w7.get("version") == 7
          and w7.get("rev") != r7,
          f"{st6} {w6} {st7} {w7}")
    st, _, a409 = eng.vput({"baseVersion": 7, "baseRev": r7, "data": {"page": "A", "pw": "a-added-in-v6-v7"}})
    _, _, a_re = eng.vget()
    check("UICX-A-SEES-NEW-EPOCH", "A's PUT (7, R7) -> 409 {7, R7', E'}; A's reread has A's version number but a DIFFERENT "
          "epoch (new vault: no three-way merge that would drop A's passwords)",
          st == 409 and a409 == conflict(7, w7.get("rev"), e2) and a_re.get("version") == a_seen.get("version")
          and a_re.get("epoch") == e2 and a_re.get("epoch") != e,
          f"{st} {a409} reread={short(a_re)} E={e}")


def test_missing_sidecar(eng):
    section("[7] Missing or malformed sidecar -> claimed")
    eng.reset_vault()
    w = eng.write_chain(2, {"page": "S"})
    eng.sidecar.unlink()
    st, _, g = eng.vget()
    check("SIDECAR-MISSING-CLAIM", "vault.rev deleted -> the next GET claims: version 2, same data, new epoch, sidecar re-created",
          st == 200 and claimed_ok(eng, g, 2, "S", {w[-1]["epoch"]}, {w[-1]["rev"]}), f"{st} {short(g)}")
    eng.sidecar.write_text("this is not a rev", encoding="utf-8")
    st, _, g2 = eng.vget()
    _, _, g3 = eng.vget()
    check("SIDECAR-MALFORMED-CLAIM", "malformed vault.rev -> claimed again (another new epoch), then stable",
          st == 200 and claimed_ok(eng, g2, 2, "S", {w[-1]["epoch"], g.get("epoch")}, {g.get("rev")}) and g3 == g2,
          f"{st} {short(g2)} then {short(g3)}")


def test_both_restored(eng):
    section("[8] vault.bin + vault.rev restored together while the engine runs -> claimed (in-memory mark)")
    eng.reset_vault()
    vp = eng.vault
    w = eng.write_chain(2, {"page": "R"})
    bin2, side2 = read_bytes(vp), read_bytes(eng.sidecar)
    w3 = eng.write_chain(1, {"page": "R"}, start_version=2, start_rev=w[-1]["rev"])[0]
    vp.write_bytes(bin2)
    eng.sidecar.write_bytes(side2)
    st, _, g = eng.vget()
    check("BOTH-RESTORED-CLAIM", "sidecar matches but this engine already saw version 3 of the epoch -> claimed: version 2, new epoch",
          st == 200 and claimed_ok(eng, g, 2, "R", {w3["epoch"]}, {w[-1]["rev"], w3["rev"]}), f"{st} {short(g)} w3={short(w3)}")
    _, _, g2 = eng.vget()
    check("BOTH-RESTORED-ONCE", "claimed once (the next GET is identical)", g2 == g, f"{short(g2)}")


def test_put_without_get(eng):
    section("[8b] PUT with NO prior GET on a swapped-in copy that HAS an epoch -> 200 with a NEW epoch, never the file's "
            "old one (old-UI version-only and rev-aware with the on-disk rev); each such claim is logged")
    vp, sp = eng.vault, eng.sidecar
    seen = set()
    log_off = log_size(eng)

    def put_new(page, base_version, disk_bytes, rev_aware):
        body = {"baseVersion": base_version, "data": {"page": page}}
        if rev_aware:
            body["baseRev"] = file_rev(disk_bytes)
        st, _, w = eng.vput(body)
        disk = read_bytes(vp)
        payload = unseal(disk) if disk else None
        st_g, _, g = eng.vget()
        ok = (st == 200 and w.get("version") == base_version + 1 and is_epoch(w.get("epoch"))
              and w.get("epoch") not in seen and disk is not None and w.get("rev") == file_rev(disk)
              and read_text(sp) == w.get("rev")
              and payload == {"version": base_version + 1, "epoch": w.get("epoch"), "data": {"page": page}}
              and st_g == 200 and g.get("epoch") == w.get("epoch") and g.get("rev") == w.get("rev"))
        if isinstance(w, dict) and is_epoch(w.get("epoch")):
            seen.add(w["epoch"])
        return ok, f"put={st} {short(w)} get={st_g} {short(g)}"

    for rev_aware in (False, True):
        mode, tag = ("rev-aware (baseRev = on-disk rev)", "REV") if rev_aware else ("old-UI (version only)", "OLDUI")
        eng.reset_vault()
        o = eng.write_chain(2, {"page": "O"})
        older = read_bytes(vp)
        eng.write_chain(1, {"page": "O"}, start_version=2, start_rev=o[-1]["rev"])
        seen.add(o[0]["epoch"])
        vp.write_bytes(older)
        ok, d = put_new(f"older-{tag}", 2, older, rev_aware)
        check(f"NOGET-OLDER-{tag}", f"{mode} PUT on an older copy of the same lineage -> version 3 with a NEW epoch", ok, d)

        eng.reset_vault()
        b = eng.write_chain(2, {"page": "B"})
        copy_b = read_bytes(vp)
        vp.unlink()
        c = eng.write_chain(2, {"page": "C"})
        seen.update({b[0]["epoch"], c[0]["epoch"]})
        vp.write_bytes(copy_b)
        ok, d = put_new(f"aba-{tag}", 2, copy_b, rev_aware)
        check(f"NOGET-ABA-{tag}", f"{mode} PUT on an ABA copy (B's version 2 over C's) -> version 3 with a NEW epoch", ok, d)

        own = read_bytes(vp)
        sp.unlink()
        ok, d = put_new(f"nosidecar-{tag}", 3, own, rev_aware)
        check(f"NOGET-NO-SIDECAR-{tag}", f"{mode} PUT on an own file whose vault.rev was deleted -> version 4 with a NEW epoch",
              ok, d)

        eng.reset_vault()
        r = eng.write_chain(2, {"page": "R"})
        bin2, side2 = read_bytes(vp), read_bytes(sp)
        eng.write_chain(1, {"page": "R"}, start_version=2, start_rev=r[-1]["rev"])
        seen.add(r[0]["epoch"])
        vp.write_bytes(bin2)
        sp.write_bytes(side2)
        ok, d = put_new(f"both-{tag}", 2, bin2, rev_aware)
        check(f"NOGET-BOTH-RESTORED-{tag}", f"{mode} PUT on vault.bin + vault.rev restored behind the in-memory mark -> "
              "version 3 with a NEW epoch", ok, d)

    # Every one of the 8 PUTs above claimed by writing (no GET claimed anything here: each GET read an own file).
    # The engine log is colored: strip the ANSI escapes before matching `reason=`.
    plain = re.sub(r"\x1b\[[0-9;]*m", "", log_since(eng, log_off))
    claims = [ln for ln in plain.splitlines() if CLAIM_LOG_TEXT in ln]
    by_put = [ln for ln in claims if "by writing this PUT over it" in ln and "INFO" in ln and "reason=" in ln]
    check("NOGET-CLAIM-LOGGED", "each of the 8 PUTs that wrote over a foreign file is logged as a claim (info level, with the "
          "reason, marked as the PUT's write); nothing else in this section claimed",
          len(claims) == 8 and len(by_put) == 8, f"claim lines={len(claims)} by PUT={len(by_put)}")


def test_restart_and_second_process(eng_old, data_dir, engines):
    section("[9] Restart keeps rev + epoch (sidecar); a second engine process on the same data dir never re-epochs")
    st, _, before = eng_old.vget()
    disk_before, side_before = read_bytes(eng_old.vault), read_bytes(eng_old.sidecar)
    eng_old.stop()
    eng = Engine("second", data_dir)
    engines.append(eng)
    st, _, g = eng.vget()
    check("RESTART-STABLE", "a restarted engine reports the same version, data, rev and epoch; nothing rewritten",
          st == 200 and is_epoch(before.get("epoch")) and g == before
          and read_bytes(eng.vault) == disk_before and read_bytes(eng.sidecar) == side_before,
          f"{st} after={short(g)} before={short(before)}")
    peer = Engine("peer", data_dir)
    engines.append(peer)
    try:
        st_p, _, gp = peer.vget()
        st_w, _, wp = peer.vput({"baseVersion": gp.get("version"), "baseRev": gp.get("rev"), "data": {"page": "peer"}})
        disk_p = read_bytes(eng.vault)
        st_m, _, gm = eng.vget()
        st_w2, _, wm = eng.vput({"baseVersion": gm.get("version"), "baseRev": gm.get("rev"), "data": {"page": "main"}})
        st_p2, _, gp2 = peer.vget()
        check("TWO-PROCESSES-NO-PINGPONG", "peer engine reads and writes the same lineage; main reads the peer's write without a "
              "claim (file untouched) and writes on; the peer reads that without a claim",
              st_p == 200 and gp == g and st_w == 200 and wp.get("epoch") == g.get("epoch")
              and st_m == 200 and gm.get("epoch") == g.get("epoch") and gm.get("rev") == wp.get("rev")
              and read_bytes(eng.vault) is not None and disk_p is not None and file_rev(disk_p) == wp.get("rev")
              and st_w2 == 200 and wm.get("epoch") == g.get("epoch")
              and st_p2 == 200 and gp2.get("epoch") == g.get("epoch") and gp2.get("rev") == wm.get("rev"),
              f"peer={short(gp)} w={short(wp)} main={short(gm)} wm={short(wm)} peer2={short(gp2)}")
    finally:
        peer.stop()
    return eng


def test_legacy_python(eng):
    section("[10] Pre-v2.1.5 payload (no epoch) sealed like v2.1.4 did -> epoch on the first GET")
    vp = eng.vault
    legacy = seal(json.dumps({"version": 7, "data": {"page": "L", "old": True}}).encode())
    vp.write_bytes(legacy)
    st, _, g = eng.vget()
    check("LEGACY-CLAIM", "v2.1.4 payload -> version 7 and its data, a new epoch and rev on the FIRST GET; payload now has the epoch",
          st == 200 and claimed_ok(eng, g, 7, "L", set(), {file_rev(legacy)}) and g.get("data") == {"page": "L", "old": True},
          f"{st} {short(g)}")
    legacy2 = seal(json.dumps({"version": 9, "data": {"page": "L2"}}).encode())
    vp.write_bytes(legacy2)
    eng.sidecar.write_text(file_rev(legacy2), encoding="utf-8")
    st, _, g2 = eng.vget()
    check("LEGACY-CLAIM-SIDECAR-MATCH", "a payload without epoch is claimed even when the sidecar matches its bytes (rule 2)",
          st == 200 and claimed_ok(eng, g2, 9, "L2", {g.get("epoch")}, {file_rev(legacy2)}), f"{st} {short(g2)}")
    legacy3 = seal(json.dumps({"version": 3, "data": {"page": "L3"}}).encode())
    vp.write_bytes(legacy3)
    st, _, w = eng.vput({"baseVersion": 3, "data": {"page": "L3", "edited": True}})
    payload = unseal(read_bytes(vp))
    check("LEGACY-CLIENT-ON-LEGACY-FILE", "client without baseRev on a legacy file: the claim keeps version 3, so the write "
          "succeeds as version 4 in the claimed lineage",
          st == 200 and w.get("version") == 4 and is_epoch(w.get("epoch")) and w.get("epoch") not in (g.get("epoch"), g2.get("epoch"))
          and payload == {"version": 4, "epoch": w.get("epoch"), "data": {"page": "L3", "edited": True}},
          f"{st} {w} payload={payload}")
    legacy4 = seal(json.dumps({"version": 5, "data": {"page": "L4"}}).encode())
    vp.write_bytes(legacy4)
    st, _, w4 = eng.vput({"baseVersion": 5, "baseRev": file_rev(legacy4), "data": {"page": "L4", "edited": True}})
    payload4 = unseal(read_bytes(vp))
    check("LEGACY-REV-AWARE-WRITE", "rev-aware client holding exactly the legacy bytes (no GET first) -> 200 version 6 with "
          "a NEW epoch (the write is the claim; no claim before the compare)",
          st == 200 and w4.get("version") == 6 and is_epoch(w4.get("epoch"))
          and w4.get("epoch") not in (g.get("epoch"), g2.get("epoch"), w.get("epoch"))
          and payload4 == {"version": 6, "epoch": w4.get("epoch"), "data": {"page": "L4", "edited": True}},
          f"{st} {w4} payload={payload4}")
    vp.write_bytes(legacy4)
    st, _, c = eng.vput({"baseVersion": 5, "baseRev": w4.get("rev"), "data": {}})
    _, _, g4 = eng.vget()
    check("LEGACY-REV-AWARE-409", "rev-aware client holding other bytes -> 409 describing the file that PUT claimed (same "
          "version and data, new epoch and rev)",
          st == 409 and c == conflict(5, g4.get("rev"), g4.get("epoch")) and is_epoch(g4.get("epoch"))
          and g4.get("epoch") != w4.get("epoch")
          and g4.get("rev") != file_rev(legacy4) and (g4.get("data") or {}).get("page") == "L4",
          f"{st} {c} get={short(g4)}")


def test_write_failures(eng):
    section("[11] Write failures: sidecar first, then vault.bin; 500 vault_io, never a success; the next read claims")
    eng.reset_vault()
    vp, sp = eng.vault, eng.sidecar
    w1 = eng.write_chain(1, {"page": "W"})[0]
    bin1 = read_bytes(vp)
    st = side_after = disk_held = None
    e1 = {}
    held = hold_open(vp)
    try:
        st, _, e1 = eng.vput({"baseVersion": 1, "baseRev": w1["rev"], "data": {"page": "W2"}})
        side_after = read_text(sp)
        disk_held = read_bytes(vp)
    finally:
        held.close()
    check("BIN-WRITE-FAILS", "vault.bin held open (rename over it fails): PUT -> 500 vault_io, the sidecar was already "
          "written, vault.bin untouched",
          st == 500 and e1.get("code") == "vault_io" and "epoch" not in e1 and disk_held == bin1
          and isinstance(side_after, str) and HEX32.match(side_after) is not None and side_after != w1["rev"],
          f"put={st} {e1} sidecar={side_after}")
    st, _, g = eng.vget()
    check("BIN-WRITE-NEXT-READ-CLAIMS", "once writable, the next GET claims (sidecar named bytes not on disk): version 1, "
          "same data, new epoch",
          st == 200 and claimed_ok(eng, g, 1, "W", {w1["epoch"]}, {w1["rev"]}), f"{st} {short(g)}")
    side_before, bin_before = read_bytes(sp), read_bytes(vp)
    st, e3, nothing = None, {}, False
    held = hold_open(sp)
    try:
        st, _, e3 = eng.vput({"baseVersion": 1, "baseRev": g.get("rev"), "data": {"page": "W3"}})
        nothing = read_bytes(sp) == side_before and read_bytes(vp) == bin_before
    finally:
        held.close()
    check("SIDECAR-WRITE-FAILS", "vault.rev held open: PUT -> 500 vault_io and nothing changed",
          st == 500 and e3.get("code") == "vault_io" and nothing, f"{st} {e3}")
    st_r, e4, nothing_r, dt, st_rg, g_r = None, {}, False, 99.0, None, {}
    set_readonly(sp, True)
    try:
        t0 = time.time()
        st_r, _, e4 = eng.vput({"baseVersion": 1, "baseRev": g.get("rev"), "data": {"page": "W3"}})
        dt = time.time() - t0
        nothing_r = read_bytes(sp) == side_before and read_bytes(vp) == bin_before and not temp_files(eng.data_dir)
        st_rg, _, g_r = eng.vget()
    finally:
        set_readonly(sp, False)
    check("SIDECAR-READONLY", "vault.rev read-only: PUT -> 500 vault_io before anything is written (fast, no rename "
          "retries, no temp files); GET of the own file is unchanged",
          st_r == 500 and e4.get("code") == "vault_io" and nothing_r and dt < 1.0 and st_rg == 200 and g_r == g,
          f"{st_r} {e4} {dt:.2f}s get={st_rg} {short(g_r)}")
    st, _, w = eng.vput({"baseVersion": 1, "baseRev": g.get("rev"), "data": {"page": "W3"}})
    check("WRITE-RECOVERS", "after the failures the same PUT succeeds in the same lineage",
          st == 200 and w.get("version") == 2 and w.get("epoch") == g.get("epoch") and read_text(sp) == w.get("rev"),
          f"{st} {w}")


def log_since(eng, offset):
    """Engine log text written after byte `offset` (the engine writes its log synchronously)."""
    try:
        with open(eng.log_path, "rb") as f:
            f.seek(offset)
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def log_size(eng):
    try:
        return eng.log_path.stat().st_size
    except OSError:
        return 0


def test_claim_backoff(eng):
    section("[11a] A claim WRITE that fails -> unclaimed; for 30 s GETs of the same bytes skip the claim (fast, no sidecar "
            "rewrite, one warning); other bytes are tried at once; PUT is not affected")
    vp, sp = eng.vault, eng.sidecar
    legacy = seal(json.dumps({"version": 4, "data": {"page": "BO"}}).encode())
    lrev = file_rev(legacy)
    want = {"version": 4, "data": {"page": "BO"}, "rev": lrev, "epoch": None}
    vp.write_bytes(legacy)
    off = log_size(eng)
    r = {}
    held = hold_open(vp)
    try:
        r["get1"] = eng.vget()
        r["side1"] = read_bytes(sp)
        t0 = time.time()
        r["get2"] = eng.vget()
        r["get3"] = eng.vget()
        r["dt"] = time.time() - t0
        r["side2"] = read_bytes(sp)
        r["temps"] = temp_files(eng.data_dir)
    finally:
        held.close()
    r["get4"] = eng.vget()
    r["side4"] = read_bytes(sp)
    r["disk4"] = read_bytes(vp)
    log = log_since(eng, off)
    warns = [ln for ln in log.splitlines() if "could not claim" in ln]
    skips = [ln for ln in log.splitlines() if "failed recently; served them unclaimed" in ln]
    check("CLAIM-WRITE-FAILS-UNCLAIMED", "foreign vault.bin held open: the claim write fails -> GET 200 unclaimed {version 4, "
          "data, rev = rev of the bytes on disk, epoch null}, never an epoch that is not on disk",
          r["get1"][0] == 200 and r["get1"][2] == want, f"{r['get1'][0]} {r['get1'][2]}")
    check("CLAIM-BACKOFF-SAME-BYTES", "within the backoff: GETs of the same bytes (still held, then released) are served "
          "unclaimed without a new attempt: fast (no rename retries), no sidecar rewrite, no temp files, vault.bin untouched",
          all(r[k][0] == 200 and r[k][2] == want for k in ("get2", "get3", "get4")) and r["dt"] < 1.0
          and r["side2"] == r["side1"] and r["side4"] == r["side1"] and not r["temps"] and r["disk4"] == legacy,
          f"{[(k, r[k][0], short(r[k][2])) for k in ('get2', 'get3', 'get4')]} two GETs {r['dt']:.2f}s temps={r['temps']}")
    check("CLAIM-BACKOFF-ONE-WARNING", "the failed claim is logged as ONE warning for the window; each skipped attempt "
          "only at debug level (the suite runs the engine at trace level)",
          len(warns) == 1 and "WARN" in warns[0] and len(skips) == 3 and all("DEBUG" in ln for ln in skips),
          f"warnings={len(warns)} debug skip lines={len(skips)}")

    legacy2 = seal(json.dumps({"version": 7, "data": {"page": "BO2"}}).encode())
    vp.write_bytes(legacy2)
    st, _, g2 = eng.vget()
    check("CLAIM-BACKOFF-OTHER-BYTES", "other bytes on disk during the window are tried at once (and claimed)",
          st == 200 and claimed_ok(eng, g2, 7, "BO2", set(), {file_rev(legacy2)}), f"{st} {short(g2)}")

    vp.write_bytes(legacy)
    held = hold_open(vp)
    try:
        st_g, _, g3 = eng.vget()
    finally:
        held.close()
    st_g4, _, g4 = eng.vget()
    st, _, w = eng.vput({"baseVersion": 4, "baseRev": lrev, "data": {"page": "BO3"}})
    disk = read_bytes(vp)
    payload = unseal(disk) if disk else None
    st_g5, _, g5 = eng.vget()
    check("CLAIM-BACKOFF-PUT-NOT-AFFECTED", "a new failed claim starts a backoff (GET still unclaimed after the release), but "
          "a PUT matching the on-disk bytes writes at once: 200 version 5 with a NEW epoch; then an own file",
          st_g == 200 and g3 == want and st_g4 == 200 and g4 == want
          and st == 200 and w.get("version") == 5 and is_epoch(w.get("epoch")) and w.get("epoch") != g2.get("epoch")
          and payload == {"version": 5, "epoch": w.get("epoch"), "data": {"page": "BO3"}} and read_text(sp) == w.get("rev")
          and st_g5 == 200 and g5.get("epoch") == w.get("epoch") and g5.get("rev") == w.get("rev"),
          f"get={st_g} {short(g3)} after={st_g4} {short(g4)} put={st} {w} then={st_g5} {short(g5)}")


def test_readonly_lock_file(eng):
    section("[11d] vault.lock with the read-only attribute: locked through a read handle; GET, PUT and claims still work")
    vp, lp = eng.vault, eng.data_dir / "vault.lock"
    eng.reset_vault()
    w1 = eng.write_chain(1, {"page": "LK"})[0]
    r = {}
    set_readonly(lp, True)
    try:
        r["ro"] = not os.access(lp, os.W_OK)
        r["get_own"] = eng.vget()
        r["put_own"] = eng.vput({"baseVersion": 1, "baseRev": w1["rev"], "data": {"page": "LK"}})
        legacy = seal(json.dumps({"version": 5, "data": {"page": "LK-L"}}).encode())
        vp.write_bytes(legacy)
        r["get_claim"] = eng.vget()
        r["claim_ok"] = claimed_ok(eng, r["get_claim"][2], 5, "LK-L", {w1["epoch"]}, {file_rev(legacy)})
        g = r["get_claim"][2]
        r["put_claimed"] = eng.vput({"baseVersion": 5, "baseRev": g.get("rev"), "data": {"page": "LK-L2"}})
        legacy2 = seal(json.dumps({"version": 8, "data": {"page": "LK-M"}}).encode())
        vp.write_bytes(legacy2)
        r["put_foreign"] = eng.vput({"baseVersion": 8, "baseRev": file_rev(legacy2), "data": {"page": "LK-M2"}})
        r["still_ro"] = not os.access(lp, os.W_OK)
        r["lock_bytes"] = read_bytes(lp)
    finally:
        set_readonly(lp, False)
    g, pc, pf = r["get_claim"][2], r["put_claimed"][2], r["put_foreign"][2]
    check("RO-LOCKFILE", "read-only vault.lock: own GET/PUT work, a foreign file is claimed by GET and written on in its "
          "lineage, a matching PUT on another foreign file writes a NEW epoch; the attribute is left as it was, the file empty",
          r["ro"] and r["get_own"][0] == 200 and r["get_own"][2].get("epoch") == w1["epoch"]
          and r["put_own"][0] == 200 and r["put_own"][2].get("epoch") == w1["epoch"]
          and r["get_claim"][0] == 200 and r["claim_ok"]
          and r["put_claimed"][0] == 200 and pc.get("version") == 6 and pc.get("epoch") == g.get("epoch")
          and r["put_foreign"][0] == 200 and pf.get("version") == 9 and is_epoch(pf.get("epoch"))
          and pf.get("epoch") not in (w1["epoch"], g.get("epoch"))
          and r["still_ro"] and r["lock_bytes"] == b"",
          f"ro={r['ro']} own={r['get_own'][0]}/{r['put_own'][0]} claim={r['get_claim'][0]} {short(g)} ok={r['claim_ok']} "
          f"put_claimed={r['put_claimed'][0]} {short(pc)} put_foreign={r['put_foreign'][0]} {short(pf)}")


def test_lock_file_delete_handle(eng):
    section("[11e] vault.lock held open by another program with DELETE access (Explorer / a sync tool): the engine's open "
            "is a sharing violation, waited out like a held lock; GET and PUT proceed once the handle is closed")
    vp, lp = eng.vault, eng.data_dir / "vault.lock"
    eng.reset_vault()
    w1 = eng.write_chain(1, {"page": "SV"})[0]
    hold_s = 1.5
    r = {"put": (None, {}, {}), "get": (None, {}, {}), "dt_put": 0.0, "dt_get": 0.0}
    for what in ("put", "get"):
        if what == "get":
            legacy = seal(json.dumps({"version": 4, "data": {"page": "SV-L"}}).encode())
            vp.write_bytes(legacy)
            r["legacy"] = legacy
        close = open_with_delete_access(lp)
        timer = threading.Timer(hold_s, close)
        timer.daemon = True
        try:
            timer.start()
            t0 = time.time()
            if what == "put":
                r["put"] = eng.vput({"baseVersion": 1, "baseRev": w1["rev"], "data": {"page": "SV2"}})
            else:
                r["get"] = eng.vget()
            r[f"dt_{what}"] = time.time() - t0
        finally:
            timer.cancel()
            close()
    st, _, w = r["put"]
    check("SHARED-DELETE-PUT", f"PUT while vault.lock is open elsewhere with DELETE access for {hold_s}s: waits for the handle "
          "(no 500 at once), then 200 version 2 in the same lineage",
          st == 200 and w.get("version") == 2 and w.get("epoch") == w1["epoch"] and hold_s - 0.4 <= r["dt_put"] < 9.0,
          f"{st} {short(w)} after {r['dt_put']:.2f}s")
    st, _, g = r["get"]
    legacy = r.get("legacy") or b""
    check("SHARED-DELETE-GET", "GET of a foreign file while vault.lock is open elsewhere with DELETE access: waits for the "
          "handle (not served unclaimed at once), then claims it (version 4, its data, a NEW epoch)",
          st == 200 and claimed_ok(eng, g, 4, "SV-L", {w1["epoch"], w.get("epoch")}, {file_rev(legacy)})
          and hold_s - 0.4 <= r["dt_get"] < 9.0,
          f"{st} {short(g)} after {r['dt_get']:.2f}s")


def test_readonly(eng):
    section("[11b] Read-only vault.bin (e.g. restored from a backup): own file served, foreign file served UNCLAIMED "
            "(epoch null); PUTs refused before writing; claimed once writable")
    eng.reset_vault()
    vp, sp = eng.vault, eng.sidecar
    w1 = eng.write_chain(1, {"page": "RO"})[0]
    side1 = read_bytes(sp)
    st = st_p = None
    g_own, p_own, dt_p, side_after = {}, {}, 99.0, None
    set_readonly(vp, True)
    try:
        st, _, g_own = eng.vget()
        t0 = time.time()
        st_p, _, p_own = eng.vput({"baseVersion": 1, "baseRev": w1["rev"], "data": {"page": "RO2"}})
        dt_p = time.time() - t0
        side_after = read_bytes(sp)
    finally:
        set_readonly(vp, False)
    st2, _, g_own2 = eng.vget()
    check("RO-OWN-FILE", "own vault.bin read-only: GET serves it with its epoch; PUT -> 500 vault_io before anything is "
          "written (fast, sidecar untouched), so it is not re-epoched once writable again",
          st == 200 and g_own.get("epoch") == w1["epoch"] and g_own.get("rev") == w1["rev"]
          and st_p == 500 and p_own.get("code") == "vault_io" and "epoch" not in p_own and dt_p < 1.0
          and side_after == side1 and st2 == 200 and g_own2 == g_own,
          f"get={st} {short(g_own)} put={st_p} {p_own} {dt_p:.2f}s after={st2} {short(g_own2)}")

    legacy = seal(json.dumps({"version": 6, "data": {"page": "RO-L"}}).encode())
    lrev = file_rev(legacy)
    vp.write_bytes(legacy)
    want = {"version": 6, "data": {"page": "RO-L"}, "rev": lrev, "epoch": None}
    r = {}
    set_readonly(vp, True)
    try:
        t0 = time.time()
        r["get1"] = eng.vget()
        r["dt"] = time.time() - t0
        r["get2"] = eng.vget()
        r["side"] = read_bytes(sp)
        r["temps"] = temp_files(eng.data_dir)
        r["stale_rev"] = eng.vput({"baseVersion": 6, "baseRev": w1["rev"], "data": {"x": 1}})
        r["stale_ver"] = eng.vput({"baseVersion": 5, "data": {"x": 1}})
        t0 = time.time()
        r["match_rev"] = eng.vput({"baseVersion": 6, "baseRev": lrev, "data": {"x": 1}})
        r["match_ver"] = eng.vput({"baseVersion": 6, "data": {"x": 1}})
        r["dt_put"] = time.time() - t0
        r["disk"] = read_bytes(vp)
        r["side2"] = read_bytes(sp)
    finally:
        set_readonly(vp, False)
    g1, g2 = r["get1"], r["get2"]
    check("RO-GET-UNCLAIMED", "foreign read-only vault.bin -> GET 200 {version 6, data, rev = rev of the bytes on disk, "
          "epoch null}: fast, no sidecar write, no temp files, no-store, stable",
          g1[0] == 200 and g1[2] == want and g1[1].get("cache-control") == "no-store" and r["dt"] < 1.0
          and g2[0] == 200 and g2[2] == want and r["side"] == side1 and not r["temps"],
          f"get={g1[0]} {g1[2]} {r['dt']:.2f}s again={g2[0]} {short(g2[2])} temps={r['temps']}")
    unclaimed_409 = conflict(6, lrev, None)
    check("RO-PUT", "PUT against the unclaimed file: stale rev / stale version -> 409 {version 6, rev on disk, epoch null}; "
          "matching rev or version-only -> 500 vault_io (fast); vault.bin and sidecar untouched",
          r["stale_rev"][0] == 409 and r["stale_rev"][2] == unclaimed_409
          and r["stale_ver"][0] == 409 and r["stale_ver"][2] == unclaimed_409
          and r["match_rev"][0] == 500 and r["match_rev"][2].get("code") == "vault_io"
          and r["match_ver"][0] == 500 and r["match_ver"][2].get("code") == "vault_io" and r["dt_put"] < 2.0
          and r["disk"] == legacy and r["side2"] == side1,
          f"{[(k, r[k][0], r[k][2]) for k in ('stale_rev', 'stale_ver', 'match_rev', 'match_ver')]} {r['dt_put']:.2f}s")
    st, _, g = eng.vget()
    check("RO-CLEARED-CLAIMS", "attribute cleared -> the next GET claims: version 6, same data, a new epoch and rev",
          st == 200 and claimed_ok(eng, g, 6, "RO-L", {w1["epoch"]}, {lrev}), f"{st} {short(g)}")
    st, _, w = eng.vput({"baseVersion": 6, "baseRev": g.get("rev"), "data": {"page": "RO-L2"}})
    check("RO-CONTINUES", "then writes continue the claimed lineage",
          st == 200 and w.get("version") == 7 and w.get("epoch") == g.get("epoch"), f"{st} {w}")


def test_unclaimed_then_put(eng):
    section("[11c] A page served the UNCLAIMED state PUTs the rev it was served once the file is claimable -> 200 with a "
            "NEW epoch (the write is the claim), no spurious 409")
    vp, sp = eng.vault, eng.sidecar
    eng.reset_vault()
    w0 = eng.write_chain(1, {"page": "U"})[0]

    legacy = seal(json.dumps({"version": 6, "data": {"page": "U-L"}}).encode())
    vp.write_bytes(legacy)
    st_g, g = None, {}
    set_readonly(vp, True)
    try:
        st_g, _, g = eng.vget()
    finally:
        set_readonly(vp, False)
    st, _, w = eng.vput({"baseVersion": 6, "baseRev": g.get("rev"), "data": {"page": "U-L2"}})
    disk = read_bytes(vp)
    payload = unseal(disk) if disk else None
    check("UNCLAIMED-PUT-RO-CLEARED", "read-only foreign file served unclaimed; attribute cleared; PUT with the served rev "
          "-> 200 version 7, a NEW epoch, persisted (payload, sidecar)",
          st_g == 200 and g.get("epoch") is None and g.get("rev") == file_rev(legacy)
          and st == 200 and w.get("version") == 7 and is_epoch(w.get("epoch")) and w.get("epoch") != w0["epoch"]
          and disk is not None and w.get("rev") == file_rev(disk) and read_text(sp) == w.get("rev")
          and payload == {"version": 7, "epoch": w.get("epoch"), "data": {"page": "U-L2"}},
          f"get={st_g} {short(g)} put={st} {w}")

    legacy2 = seal(json.dumps({"version": 9, "data": {"page": "U-M"}}).encode())
    vp.write_bytes(legacy2)
    st_g2, g2 = None, {}
    held = hold_open(vp)
    try:
        st_g2, _, g2 = eng.vget()
    finally:
        held.close()
    st2, _, w2 = eng.vput({"baseVersion": 9, "baseRev": g2.get("rev"), "data": {"page": "U-M2"}})
    disk2 = read_bytes(vp)
    payload2 = unseal(disk2) if disk2 else None
    check("UNCLAIMED-PUT-AFTER-CLAIM-FAILURE", "claim write failed (vault.bin held) -> served unclaimed; released; PUT with "
          "the served rev (no GET in between) -> 200 version 10, a NEW epoch",
          st_g2 == 200 and g2.get("epoch") is None and g2.get("rev") == file_rev(legacy2)
          and st2 == 200 and w2.get("version") == 10 and is_epoch(w2.get("epoch"))
          and w2.get("epoch") not in (w0["epoch"], w.get("epoch"))
          and disk2 is not None and w2.get("rev") == file_rev(disk2) and read_text(sp) == w2.get("rev")
          and payload2 == {"version": 10, "epoch": w2.get("epoch"), "data": {"page": "U-M2"}},
          f"get={st_g2} {short(g2)} put={st2} {w2}")


def test_two_engines(engines):
    section("[13b] Two engines on ONE data dir (vault.lock): concurrent CAS writers (rev-aware and old-UI style) on both, "
            "GET-only readers; no acknowledged write lost")
    data = RUN_ROOT / "shared"
    a = Engine("shared-a", data)
    engines.append(a)
    b = Engine("shared-b", data)
    engines.append(b)
    per_writer = 20
    writers = [("a-rev0", a, True), ("a-rev1", a, True), ("a-rev2", a, True), ("b-rev0", b, True), ("b-rev1", b, True),
               ("a-old", a, False), ("b-old", b, False)]
    readers = [("b-get0", b), ("b-get1", b), ("a-get0", a)]
    acks = []  # (writer, epoch, version, key)
    bad = []  # anything other than 200 / 409, or a writer giving up
    reads = {}
    ops = {"n": 0}
    stop = threading.Event()
    deadline = time.time() + 300

    def count():
        ops["n"] += 1  # approximate under threads; only reported

    def writer(name, eng, rev_aware):
        rnd = random.Random(name)
        for i in range(per_writer):
            key = f"{name}-{i}"
            done = False
            while not done and time.time() < deadline:
                st, _, g = eng.vget()
                count()
                if st != 200:
                    bad.append((name, "GET", st, g))
                    time.sleep(0.05)
                    continue
                body = {"baseVersion": g.get("version"), "data": dict(g.get("data") or {}, **{key: i})}
                if rev_aware:
                    body["baseRev"] = g.get("rev")
                st, _, w = eng.vput(body)
                count()
                if st == 200:
                    acks.append((name, w.get("epoch"), w.get("version"), key))
                    done = True
                elif st == 409:
                    time.sleep(rnd.uniform(0, 0.02))
                else:
                    bad.append((name, "PUT", st, w))
                    time.sleep(0.05)
            if not done:
                bad.append((name, "gave up", key, None))
                return

    def reader(name, eng):
        seq = []
        while not stop.is_set() and time.time() < deadline:
            st, _, g = eng.vget()
            count()
            if st != 200:
                bad.append((name, "GET", st, g))
            else:
                seq.append((g.get("epoch"), g.get("version")))
            time.sleep(0.01)
        reads[name] = seq

    final_a = final_b = {}
    epoch0 = None
    t_start = time.time()
    try:
        st, _, w0 = a.vput({"baseVersion": 0, "baseRev": None, "data": {"seed": True}})
        if st != 200:
            check("TWO-ENGINES-SETUP", "the shared vault is created", False, f"{st} {w0}")
            return
        epoch0 = w0.get("epoch")
        wt = [threading.Thread(target=writer, args=x, daemon=True) for x in writers]
        rt = [threading.Thread(target=reader, args=x, daemon=True) for x in readers]
        for t in rt + wt:
            t.start()
        for t in wt:
            t.join(timeout=max(1, deadline - time.time()))
        stop.set()
        for t in rt:
            t.join(timeout=30)
        _, _, final_a = a.vget()
        _, _, final_b = b.vget()
    finally:
        a.stop()
        b.stop()
    elapsed = time.time() - t_start
    info(f"two engines: {ops['n']} vault operations in {elapsed:.1f}s, {len(acks)} acknowledged writes")
    check("TWO-ENGINES-NO-5XX", "no response other than 200 / 409 on either engine, no writer gave up",
          not bad, f"{len(bad)} bad, first: {bad[:3]}")
    keys = (final_a.get("data") or {}) if isinstance(final_a, dict) else {}
    lost = [k for (_n, _e, _v, k) in acks if k not in keys]
    check("TWO-ENGINES-NO-LOST-WRITE", f"every key whose PUT returned 200 ({len(acks)} of {len(writers) * per_writer}) is in "
          "the final vault, both engines read the same final file, and the final version counts every acknowledged write",
          len(acks) == len(writers) * per_writer and not lost and final_a == final_b
          and final_a.get("version") == 1 + len(acks) and keys.get("seed") is True,
          f"{len(lost)} lost, e.g. {lost[:5]}; acks={len(acks)} final version a={final_a.get('version')} "
          f"b={final_b.get('version')} same_file={final_a == final_b}")
    by_epoch = {}
    for (_n, e, v, _k) in acks:
        by_epoch.setdefault(e, []).append(v)
    # Reported per lineage by index, never by epoch value.
    dup = {i: sorted(v for v in vs if vs.count(v) > 1)
           for i, vs in enumerate(by_epoch.values()) if len(set(vs)) != len(vs)}
    per_writer_ok = all(
        all(x < y for x, y in zip(vs, vs[1:]))
        for vs in ([v for (n, e, v, _k) in acks if n == name] for (name, _eng, _r) in writers)
    )
    check("TWO-ENGINES-VERSIONS", "acknowledged versions are never re-issued within a lineage (strictly increasing, no "
          "duplicates) and strictly increase per writer",
          not dup and per_writer_ok and all(sorted(vs) == list(range(2, 2 + len(vs))) for vs in by_epoch.values()),
          f"dup={dup} per_writer_ok={per_writer_ok}")
    epochs = {e for (_n, e, _v, _k) in acks} | {e for seq in reads.values() for (e, _v) in seq}
    monotonic = all(all(x[1] <= y[1] for x, y in zip(seq, seq[1:])) for seq in reads.values())
    claims = sum(read_text(e.log_path).count(CLAIM_LOG_TEXT) for e in (a, b))
    check("TWO-ENGINES-ONE-LINEAGE", "no claim on either engine: every acknowledged write and every read is in the one "
          "lineage created at the start; each reader sees non-decreasing versions",
          epochs == {epoch0} and final_a.get("epoch") == epoch0 and monotonic and claims == 0
          and all(reads.get(n) for n, _ in readers),
          f"epochs={len(epochs)} monotonic={monotonic} claims_logged={claims} reads={ {n: len(s) for n, s in reads.items()} }")
    old_acks = {name: sum(1 for (n, *_rest) in acks if n == name) for (name, _e, rev) in writers if not rev}
    check("TWO-ENGINES-OLD-UI-CLIENT", "old-UI style writers (no baseRev, version-only CAS) on both engines complete all "
          "their writes throughout",
          all(c == per_writer for c in old_acks.values()), f"{old_acks}")
    lock_file = data / "vault.lock"
    check("TWO-ENGINES-LOCK-FILE", "vault.lock exists in the shared data dir and stays empty",
          lock_file.is_file() and lock_file.read_bytes() == b"", f"exists={lock_file.exists()}")


def test_corrupt(eng):
    section("[12] Corrupt / undecryptable vault: 500, never overwritten (also with a matching baseRev)")
    vp = eng.vault
    side = read_bytes(eng.sidecar)
    cases = [
        ("empty-epoch", seal(b'{"version":2,"epoch":"","data":{}}'), "vault_corrupt"),
        ("null-epoch", seal(b'{"version":2,"epoch":null,"data":{}}'), "vault_corrupt"),
        ("number-epoch", seal(b'{"version":2,"epoch":7,"data":{}}'), "vault_corrupt"),
        ("long-epoch", seal(json.dumps({"version": 2, "epoch": "SECRETVALUE" + "e" * 129, "data": {}}).encode()), "vault_corrupt"),
        ("garbage", b"not a vault at all", "vault_corrupt"),
        ("foreign", VAULT_MAGIC + _dpapi("CryptProtectData", b'{"version":2,"data":{}}', b"other-entropy"),
         "vault_decrypt_failed"),
    ]
    out = []
    for name, content, code in cases:
        vp.write_bytes(content)
        s_g, _, g = eng.vget()
        s_p1, _, p1 = eng.vput({"baseVersion": 2, "data": {"x": 1}})
        s_p2, _, p2 = eng.vput({"baseVersion": 2, "baseRev": file_rev(content), "data": {"x": 1}})
        s_p3, _, p3 = eng.vput({"baseVersion": 0, "baseRev": None, "data": {"x": 1}})
        ok = (s_g == 500 and g.get("code") == code and s_p1 == 500 and s_p2 == 500 and s_p3 == 500
              and p2.get("code") == code and read_bytes(vp) == content and read_bytes(eng.sidecar) == side
              and "SECRETVALUE" not in json.dumps([g, p1, p2, p3]))
        out.append((name, ok, s_g, g.get("code"), s_p1, s_p2, s_p3))
    check("CORRUPT-UNTOUCHED", "invalid epoch / garbage / foreign DPAPI -> GET and every PUT are 500, file and sidecar untouched, "
          "the bad epoch value is never echoed",
          all(o[1] for o in out), f"{[o for o in out if not o[1]]}")
    eng.reset_vault()
    st, _, g = eng.vget()
    check("CORRUPT-RECOVER", "once the bad file is removed GET reports no file again",
          st == 200 and g == {"version": 0, "data": {}, "rev": None, "epoch": None}, f"{st} {g}")


def test_v214_engine(engines):
    section("[13] A real v2.1.4 engine: its vault is claimed on the first v2.1.5 GET; restart keeps the epoch; "
            "a later v2.1.4 write is claimed again")
    if not V214_ENGINE_SRC.exists():
        skip("V214", f"v2.1.4 engine not found at {V214_ENGINE_SRC}; legacy payloads are covered by [10]")
        return
    exe_dir = RUN_ROOT / "v214-engine"
    exe_dir.mkdir(parents=True, exist_ok=True)
    exe = exe_dir / "kameleo-engine.exe"
    shutil.copy2(V214_ENGINE_SRC, exe)  # the package dir is only read; the copy runs from the run dir
    data = RUN_ROOT / "upgrade-data"
    try:
        old = Engine("v214", data, exe=exe)
    except Exception as e:
        skip("V214", f"v2.1.4 engine copy did not start ({e!r}); legacy payloads are covered by [10]")
        return
    engines.append(old)
    secret = "v214-" + uuid.uuid4().hex
    try:
        st_h, h = old.j("GET", "/api/health")
        st1, _, w1 = old.vput({"baseVersion": 0, "data": {"page": "V214", "pw": secret}})
        st2, _, w2 = old.vput({"baseVersion": 1, "data": {"page": "V214", "pw": secret, "n": 2}})
        st_g, _, g_old = old.vget()
    finally:
        old.stop()
    legacy = read_bytes(data / "vault.bin")
    payload = unseal(legacy)
    check("V214-WRITES-LEGACY", "the v2.1.4 engine (no vaultRev) writes a vault without epoch and no sidecar",
          st_h == 200 and "vaultRev" not in h and st1 == 200 and st2 == 200 and w2.get("version") == 2
          and st_g == 200 and "epoch" not in g_old and isinstance(payload, dict) and "epoch" not in payload
          and payload.get("version") == 2 and not (data / "vault.rev").exists(),
          f"health={st_h} w={w1}/{w2} get={g_old} payload_keys={sorted(payload) if isinstance(payload, dict) else payload}")

    new = Engine("upgrade", data)
    engines.append(new)
    try:
        st, _, g = new.vget()
        _, _, g_again = new.vget()
    finally:
        new.stop()
    check("V214-UPGRADE-CLAIM", "first v2.1.5 GET on the v2.1.4 vault: same version 2 and data, a new epoch and rev, sidecar written",
          st == 200 and claimed_ok(new, g, 2, "V214", set(), {file_rev(legacy)})
          and g.get("data") == {"page": "V214", "pw": secret, "n": 2} and g_again == g,
          f"{st} {short(g)}")
    disk = read_bytes(data / "vault.bin")
    new2 = Engine("upgrade-restart", data)
    engines.append(new2)
    try:
        st, _, g2 = new2.vget()
    finally:
        new2.stop()
    check("V214-RESTART-KEEPS-EPOCH", "restarted v2.1.5 engine: same epoch and rev (sidecar), file not rewritten",
          st == 200 and g2 == g and read_bytes(data / "vault.bin") == disk, f"{st} {short(g2)} vs {short(g)}")

    old2 = Engine("v214-again", data, exe=exe)
    engines.append(old2)
    try:
        st_r, _, g_r = old2.vget()
        st_w, _, w3 = old2.vput({"baseVersion": 2, "data": {"page": "V214", "pw": secret, "n": 3}})
    finally:
        old2.stop()
    p3 = unseal(read_bytes(data / "vault.bin"))
    new3 = Engine("after-downgrade", data)
    engines.append(new3)
    try:
        st, _, g3 = new3.vget()
    finally:
        new3.stop()
    check("V214-WRITE-RECLAIMED", "v2.1.4 reads the v2.1.5 vault and writes version 3 (dropping the epoch); the next v2.1.5 GET "
          "claims it again with another new epoch",
          st_r == 200 and g_r.get("version") == 2 and st_w == 200 and w3.get("version") == 3
          and isinstance(p3, dict) and "epoch" not in p3
          and st == 200 and g3.get("version") == 3 and is_epoch(g3.get("epoch")) and g3.get("epoch") != g.get("epoch")
          and (g3.get("data") or {}).get("n") == 3,
          f"v214 get={st_r} {short(g_r)} put={st_w} {w3} | v215 {st} {short(g3)}")


def test_secrecy_live(eng):
    section("[14] The epoch never appears in /api/health or in error bodies")
    st, text = eng.health_text()
    leaked = [e for e in SEEN_EPOCHS if e in text]
    check("EPOCH-NOT-IN-HEALTH", f"/api/health contains none of the {len(SEEN_EPOCHS)} epochs seen",
          st == 200 and SEEN_EPOCHS and not leaked, f"{st} leaked={leaked}")
    leaked = [b for b in ERROR_BODIES if any(e in b for e in SEEN_EPOCHS)]
    check("EPOCH-NOT-IN-ERRORS", f"none of the {len(ERROR_BODIES)} error bodies contains an epoch", not leaked, f"{leaked[:3]}")


def test_secrecy_files(data_dirs):
    section("[15] The epoch never appears in the engine logs, the sidecar or any file in the data dirs")
    logs = sorted(RUN_ROOT.glob("engine-*.log"))
    texts = {p.name: p.read_bytes() for p in logs}
    leaked = [(n, e) for n, t in texts.items() for e in SEEN_EPOCHS if e.encode() in t]
    claims_logged = sum(t.count(CLAIM_LOG_TEXT.encode()) for t in texts.values())
    check("EPOCH-NOT-IN-LOGS", f"{len(logs)} engine logs (RUST_LOG=trace for the engine crates) contain none of the "
          f"{len(SEEN_EPOCHS)} epochs; claims are logged ({claims_logged} lines) without it",
          logs and not leaked and claims_logged > 0, f"leaked={leaked[:3]} claims_logged={claims_logged}")
    leaked_files = []
    sidecars = []
    for d in data_dirs:
        for p in pathlib.Path(d).rglob("*"):
            if not p.is_file():
                continue
            try:
                b = p.read_bytes()
            except OSError:
                continue
            if p.name == "vault.rev":
                sidecars.append((str(p), b))
            for e in SEEN_EPOCHS:
                if e.encode() in b or e.encode("utf-16-le") in b:
                    leaked_files.append((str(p), e))
    bad_sidecars = [(p, b) for p, b in sidecars if HEX32.match(b.decode("ascii", "replace")) is None]
    check("EPOCH-NOT-IN-FILES", f"no file in the data dirs (incl. {len(sidecars)} sidecars) contains an epoch; every sidecar "
          "is just a 32-hex rev",
          sidecars and not leaked_files and not bad_sidecars, f"leaked={leaked_files[:3]} bad_sidecars={bad_sidecars[:3]}")


def dump_log_tail(eng, lines=25):
    try:
        text = eng.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        print(f"  --- last {lines} lines of {eng.log_path.name} ---")
        for ln in text[-lines:]:
            print(f"  | {ln}")
    except Exception:
        pass


def main():
    print(f"Using engine binary: {ENGINE} (from {ENGINE_SOURCE})")
    if not ENGINE.exists():
        print("engine binary missing")
        print("\nRESULT: 0/1")
        return 2
    if os.name != "nt":
        print("DPAPI vault is Windows-only")
        print("\nRESULT: 0/1")
        return 2
    RUN_ROOT.mkdir(parents=True, exist_ok=True)
    data_dir = RUN_ROOT / "data"
    engines = []
    ctx = {}
    try:
        try:
            eng = Engine("main", data_dir)
            engines.append(eng)
        except Exception as e:
            check("ENGINE-START", "windowless engine starts", False, repr(e))
            eng = None
        if eng is not None:
            for fn, args in [
                (test_health, (eng,)),
                (test_basic, (eng,)),
                (test_catch_up, (eng,)),
                (test_aba, (eng, ctx)),
                (test_older_copy, (eng, ctx)),
                (test_ui_counterexample, (eng,)),
                (test_missing_sidecar, (eng,)),
                (test_both_restored, (eng,)),
                (test_put_without_get, (eng,)),
            ]:
                try:
                    fn(*args)
                except Exception as e:  # keep going: report the section as failed
                    check(fn.__name__, "section raised", False, repr(e))
            try:
                eng = test_restart_and_second_process(eng, data_dir, engines)
            except Exception as e:
                check("test_restart_and_second_process", "section raised", False, repr(e))
                eng = None
            if eng is not None:
                for fn in (test_legacy_python, test_write_failures, test_claim_backoff, test_readonly,
                           test_unclaimed_then_put, test_readonly_lock_file, test_lock_file_delete_handle, test_corrupt):
                    try:
                        fn(eng)
                    except Exception as e:
                        check(fn.__name__, "section raised", False, repr(e))
            try:
                test_v214_engine(engines)
            except Exception as e:
                check("test_v214_engine", "section raised", False, repr(e))
            try:
                test_two_engines(engines)
            except Exception as e:
                check("test_two_engines", "section raised", False, repr(e))
            if eng is not None:
                try:
                    test_secrecy_live(eng)
                except Exception as e:
                    check("test_secrecy_live", "section raised", False, repr(e))
        for e in engines:
            e.stop()
        try:
            test_secrecy_files([data_dir, RUN_ROOT / "upgrade-data", RUN_ROOT / "shared"])
        except Exception as e:
            check("test_secrecy_files", "section raised", False, repr(e))
    finally:
        if FAIL:
            for e in engines:
                dump_log_tail(e)
        for e in engines:
            e.stop()
        time.sleep(0.5)
        make_tree_writable(RUN_ROOT)
        shutil.rmtree(RUN_ROOT, ignore_errors=True)
        try:
            TMP_ROOT.rmdir()  # only when empty (another run may still be using it)
        except OSError:
            pass
    total = PASS + FAIL
    print(f"\n{PASS} passed, {FAIL} failed, {len(SKIPPED)} skipped")
    for s in SKIPPED:
        print(f"  ~ {s}")
    for f in FAILURES:
        print(f"  - {f}")
    print(f"RESULT: {PASS}/{total}")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
