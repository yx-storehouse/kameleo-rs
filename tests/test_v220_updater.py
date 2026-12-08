#!/usr/bin/env python3
"""
Comprehensive live HTTP end-to-end suite for Kameleo v2.2.0 Stage 0 (Modular Online Updater).

Runs real windowless `kameleo-engine.exe` processes (`CREATE_NO_WINDOW`) against local loopback
mock HTTP feed & proxy servers. Nothing leaves the machine; official installs, `%APPDATA%\\Kameleo`,
registry, and unrelated PIDs are never touched.

Engine discovery: `KAMELEO_ENGINE` env var -> `target/release/kameleo-engine.exe` ->
`target/debug/kameleo-engine.exe`.

Prints `RESULT: <passed>/<total>` and exits 0 iff every check passes.
"""

import base64
import hashlib
import http.server
import io
import json
import os
import pathlib
import re
import shutil
import socket
import socketserver
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
import zlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def workspace_version() -> str:
    with open(ROOT / "Cargo.toml", "rb") as f:
        return tomllib.load(f)["workspace"]["package"]["version"]


EXPECTED_VERSION = workspace_version()


def find_engine() -> pathlib.Path:
    env = os.environ.get("KAMELEO_ENGINE")
    if env:
        return pathlib.Path(env)
    for prof in ("release", "debug"):
        p = ROOT / "target" / prof / "kameleo-engine.exe"
        if p.exists():
            return p
    return ROOT / "target" / "debug" / "kameleo-engine.exe"


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 signer (stdlib only, self-checked on §7.1 TV1-3)
# ---------------------------------------------------------------------------
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _ed_recover_x(y: int, sign: int) -> int:
    x2 = ((y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _ed_recover_x(_BY, 0)
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_ID = (0, 1, 1, 0)


def _pt_add(p1, p2):
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * t1 * t2 * _D) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _pt_mul(pt, k: int):
    acc = _ID
    addend = pt
    while k > 0:
        if k & 1:
            acc = _pt_add(acc, addend)
        addend = _pt_add(addend, addend)
        k >>= 1
    return acc


def _pt_enc(pt) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    val = y | ((x & 1) << 255)
    return val.to_bytes(32, "little")


def _ed_clamp(h_low: bytes) -> int:
    a = bytearray(h_low)
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little")


def ed25519_pubkey(seed32: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a = _ed_clamp(h[:32])
    return _pt_enc(_pt_mul(_B, a))


def ed25519_sign(seed32: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a = _ed_clamp(h[:32])
    prefix = h[32:]
    pub = _pt_enc(_pt_mul(_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _L
    R = _pt_enc(_pt_mul(_B, r))
    k = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little") % _L
    s = (r + k * a) % _L
    return R + s.to_bytes(32, "little")


# ---------------------------------------------------------------------------
# Minimal pure-Python uncompressed (Copy coder 0x00) .7z archive builder
# ---------------------------------------------------------------------------
def _sz_num(v: int) -> bytes:
    if v < 0x80:
        return bytes([v])
    return b"\xff" + struct.pack("<Q", v)


def build_copy_7z(entries: list[tuple[str, bytes]]) -> bytes:
    """Build a valid 7z archive storing files with Copy (0x00) coder."""
    packed = b"".join(data for _, data in entries)
    non_empty = [(name, data) for name, data in entries if len(data) > 0]

    hdr = bytearray()
    hdr.append(0x01)  # kHeader
    if non_empty:
        hdr.append(0x04)  # kMainStreamsInfo
        # kPackInfo
        hdr.append(0x06)
        hdr.extend(_sz_num(0))  # pack_pos
        hdr.extend(_sz_num(1))  # 1 solid pack stream
        hdr.append(0x09)  # kSize
        hdr.extend(_sz_num(len(packed)))
        hdr.append(0x00)  # kEnd PackInfo
        # kUnpackInfo
        hdr.append(0x07)
        hdr.append(0x0B)  # kFolder
        hdr.extend(_sz_num(1))  # 1 folder
        hdr.append(0x00)  # external = 0
        hdr.extend(_sz_num(1))  # 1 coder
        hdr.append(0x01)  # simple coder, id_size=1, no props
        hdr.append(0x00)  # ID_COPY
        hdr.append(0x0C)  # kCodersUnpackSize
        hdr.extend(_sz_num(len(packed)))
        hdr.append(0x00)  # kEnd UnpackInfo
        # kSubStreamsInfo
        hdr.append(0x08)
        hdr.append(0x0D)  # kNumUnpackStream
        hdr.extend(_sz_num(len(non_empty)))
        if len(non_empty) > 1:
            hdr.append(0x09)  # kSize
            for _, data in non_empty[:-1]:
                hdr.extend(_sz_num(len(data)))
        hdr.append(0x0A)  # kCRC
        hdr.append(0x01)  # all defined
        for _, data in non_empty:
            hdr.extend(struct.pack("<I", zlib.crc32(data) & 0xFFFFFFFF))
        hdr.append(0x00)  # kEnd SubStreamsInfo
        hdr.append(0x00)  # kEnd MainStreamsInfo

    # kFilesInfo
    hdr.append(0x05)
    hdr.extend(_sz_num(len(entries)))
    # kName
    name_blob = bytearray([0x00])  # external = 0
    for name, _ in entries:
        name_blob.extend(name.encode("utf-16-le") + b"\x00\x00")
    hdr.append(0x11)
    hdr.extend(_sz_num(len(name_blob)))
    hdr.extend(name_blob)
    hdr.append(0x00)  # kEnd FilesInfo
    hdr.append(0x00)  # kEnd Header

    hdr_bytes = bytes(hdr)
    next_off = len(packed)
    next_size = len(hdr_bytes)
    next_crc = zlib.crc32(hdr_bytes) & 0xFFFFFFFF
    tail = struct.pack("<QQI", next_off, next_size, next_crc)
    start_crc = zlib.crc32(tail) & 0xFFFFFFFF
    sig = b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", start_crc) + tail
    return sig + packed + hdr_bytes


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_file(p: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def make_fake_pe(tag: bytes, size: int = 256) -> bytes:
    body = b"MZ" + b"\x90\x00" + tag
    if len(body) < size:
        body += b"\x00" * (size - len(body))
    return body


def make_zip_bytes(items: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in items:
            zf.writestr(name, data)
    return buf.getvalue()


def make_synthetic_cdb(path: pathlib.Path, gpu_renderer: str):
    if path.exists():
        path.unlink()
    con = sqlite3.connect(str(path))
    try:
        con.executescript(
            """
            CREATE TABLE Canvases (Id INTEGER PRIMARY KEY, Key BLOB NOT NULL);
            CREATE TABLE Visitors (
                Id INTEGER PRIMARY KEY,
                OsFamily TEXT,
                BrowserProduct TEXT,
                GpuVendor TEXT,
                GpuRenderer TEXT
            );
            CREATE TABLE VisitorCanvases (VisitorId INTEGER, CanvasId INTEGER, ToDataUrlId INTEGER);
            CREATE TABLE ToDataUrls (Id INTEGER PRIMARY KEY, Value BLOB);
            """
        )
        con.execute(
            "INSERT INTO Visitors (Id, OsFamily, BrowserProduct, GpuVendor, GpuRenderer) "
            "VALUES (1, 'windows', 'chrome', 'Google Inc. (NVIDIA)', ?)",
            (gpu_renderer,),
        )
        con.commit()
    finally:
        con.close()


def write_fake_kernel(root: pathlib.Path, kid: str, engine: str, ver: str, extra: bytes = b"payload"):
    bdir = root / kid / "browser"
    bdir.mkdir(parents=True, exist_ok=True)
    if engine == "chroma":
        (bdir / "chrome.exe").write_bytes(make_fake_pe(kid.encode(), 512))
        (bdir / f"{ver}.manifest").write_bytes(b"<assembly/>")
    else:
        (bdir / "firefox.exe").write_bytes(make_fake_pe(kid.encode(), 512))
        (bdir / "application.ini").write_text(f"[App]\nVersion={ver}\n", encoding="utf-8")
    (bdir / "data.bin").write_bytes(extra)


def kill_pid_tree(pid: int):
    if not pid or pid <= 0:
        return
    try:
        subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=NO_WINDOW,
            timeout=10,
        )
    except Exception:
        pass


def listening_pid_on_port(port: int) -> int | None:
    try:
        out = subprocess.check_output(
            ["netstat", "-ano", "-p", "TCP"],
            creationflags=NO_WINDOW,
            timeout=5,
        ).decode("ascii", "replace")
        needle = f"127.0.0.1:{port}"
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 5 and parts[1] == needle and parts[3].upper() == "LISTENING":
                return int(parts[4])
    except Exception:
        pass
    return None


class MockFeedServer:
    def __init__(self):
        self.port = free_port()
        self.routes = {}  # path -> callable(handler) or (status, bytes, headers_dict)
        self.requests = []  # list of (path, headers_lower)
        self.lock = threading.Lock()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with parent.lock:
                    parent.requests.append((self.path, hdrs))
                    entry = parent.routes.get(self.path)
                    if entry is None and "?" in self.path:
                        entry = parent.routes.get(self.path.split("?", 1)[0])
                if entry is None:
                    body = b"not found"
                    self.send_response(404)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if callable(entry):
                    entry(self, hdrs)
                    return
                status, body, extra_hdrs = entry
                self.send_response(status)
                for k, v in (extra_hdrs or {}).items():
                    self.send_header(k, v)
                if "Content-Length" not in (extra_hdrs or {}) and status not in (301, 302, 303, 307, 308):
                    self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if body:
                    self.wfile.write(body)

        class TServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self.srv = TServer(("127.0.0.1", self.port), Handler)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def set(self, path: str, body: bytes, status: int = 200, headers=None):
        with self.lock:
            self.routes[path] = (status, body, headers or {})

    def set_fn(self, path: str, fn):
        with self.lock:
            self.routes[path] = fn

    def clear_requests(self):
        with self.lock:
            self.requests.clear()

    def get_requests(self):
        with self.lock:
            return list(self.requests)

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def close(self):
        try:
            self.srv.shutdown()
            self.srv.server_close()
        except Exception:
            pass


class MockHttpProxy:
    """Raw-socket HTTP proxy returning a canned manifest for absolute-form GET to TEST-NET-3."""

    def __init__(self, expected_proxy_auth: str, manifest_bytes: bytes):
        self.port = free_port()
        self.expected_auth = expected_proxy_auth
        self.manifest_bytes = manifest_bytes
        self.seen_requests = []
        self.stop_ev = threading.Event()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", self.port))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket):
        try:
            conn.settimeout(3.0)
            raw = b""
            while b"\r\n\r\n" not in raw:
                chunk = conn.recv(4096)
                if not chunk:
                    return  # TCP reachability probe closes immediately
                raw += chunk
            head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1", "replace")
            lines = head.split("\r\n")
            req_line = lines[0]
            hdrs = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()
            self.seen_requests.append((req_line, hdrs))
            if hdrs.get("proxy-authorization") != self.expected_auth:
                resp = b"HTTP/1.1 407 Proxy Auth Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                conn.sendall(resp)
                return
            body = self.manifest_bytes
            resp = (
                f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            ).encode("ascii") + body
            conn.sendall(resp)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def close(self):
        self.stop_ev.set()
        try:
            self.sock.close()
        except Exception:
            pass


class ManagedEngine:
    def __init__(self, exe: pathlib.Path, data_dir: pathlib.Path, log_path: pathlib.Path, extra_env=None, port=None):
        self.exe = exe
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = log_path
        self.port = port or free_port()
        self.base = f"http://127.0.0.1:{self.port}"
        env = os.environ.copy()
        env["KAMELEO_IGNORE_LEGACY"] = "1"
        env.pop("KAMELEO_UPDATER_TOKEN", None)
        env["KAMELEO_SYSTEM_PROXY"] = "off"
        if extra_env:
            for k, v in extra_env.items():
                if v is None:
                    env.pop(k, None)
                else:
                    env[k] = v
        self._log_file = open(log_path, "wb")
        self.proc = subprocess.Popen(
            [
                str(exe),
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--data-dir",
                str(data_dir),
                "--headless-server",
            ],
            cwd=str(exe.parent),
            env=env,
            stdout=self._log_file,
            stderr=subprocess.STDOUT,
            creationflags=NO_WINDOW,
        )
        self.pid = self.proc.pid
        self.token = ""
        self._wait_ready()

    def _wait_ready(self, timeout: float = 15.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self._log_file.flush()
                txt = self.log_path.read_text("utf-8", "replace")
                raise RuntimeError(f"Engine exited early ({self.proc.returncode}): {txt[-600:]}")
            try:
                with urllib.request.urlopen(f"{self.base}/api/health", timeout=1.0) as r:
                    if r.status == 200:
                        tok_file = self.data_dir / ".api_token"
                        if tok_file.exists():
                            self.token = tok_file.read_text("utf-8").strip()
                        return
            except Exception:
                time.sleep(0.08)
        raise TimeoutError(f"Engine did not become ready on port {self.port}")

    def stop(self):
        kill_pid_tree(self.pid)
        try:
            self.proc.wait(timeout=5)
        except Exception:
            pass
        try:
            self._log_file.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Main Suite
# ---------------------------------------------------------------------------
def main():
    src_engine = find_engine()
    if not src_engine.exists():
        print(f"ERROR: engine binary not found at {src_engine}")
        sys.exit(1)
    print(f"Using engine: {src_engine} (expected version {EXPECTED_VERSION})")

    run_root = pathlib.Path(tempfile.mkdtemp(prefix="km_v220_upd_"))
    started_engines: list[ManagedEngine] = []
    extra_pids: list[int] = []
    servers = []
    seen_http: list[tuple[int, dict, str]] = []
    secrets_to_audit: list[str] = []
    junctions_to_remove: list[pathlib.Path] = []

    passed = 0
    failed = 0

    def check(tag: str, name: str, ok: bool, detail: str = ""):
        nonlocal passed, failed
        if ok:
            passed += 1
            print(f"  [PASS] [{tag}] {name}" + (f": {detail}" if detail else ""))
        else:
            failed += 1
            print(f"  [FAIL] [{tag}] {name}" + (f": {detail}" if detail else ""))

    def http_call(base: str, method: str, path: str, token: str | None = "", body=None, timeout: float = 20.0):
        data = None
        hdrs = {}
        if body is not None:
            data = json.dumps(body).encode("utf-8") if not isinstance(body, (bytes, bytearray)) else bytes(body)
            hdrs["Content-Type"] = "application/json"
        if token:
            hdrs["X-Kameleo-Token"] = token
        req = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read().decode("utf-8", "replace")
                rh = {k.lower(): v for k, v in r.headers.items()}
                seen_http.append((r.status, rh, raw))
                return r.status, rh, json.loads(raw) if raw.strip().startswith(("{", "[")) else raw
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", "replace")
            rh = {k.lower(): v for k, v in e.headers.items()}
            seen_http.append((e.code, rh, raw))
            try:
                parsed = json.loads(raw)
            except Exception:
                parsed = raw
            return e.code, rh, parsed

    def wait_job_done(base: str, token: str, timeout: float = 20.0):
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            _, _, st = http_call(base, "GET", "/api/update/status", token)
            last = st
            if not st.get("active"):
                return st
            time.sleep(0.05)
        raise TimeoutError(f"Update job timed out: {last}")

    try:
        # -----------------------------------------------------------------
        # 0. Self-check pure-Python RFC 8032 Ed25519 signer against §7.1 TV1-3
        # -----------------------------------------------------------------
        tvs = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                b"",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                b"\x72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                b"\xaf\x82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ]
        tv_ok = all(
            ed25519_pubkey(bytes.fromhex(sk)).hex() == pk
            and ed25519_sign(bytes.fromhex(sk), msg).hex() == sig
            for sk, pk, msg, sig in tvs
        )
        check("RFC8032", "Test signer matches official RFC 8032 §7.1 TV1/TV2/TV3", tv_ok)

        ed_seed = bytes.fromhex(tvs[0][0])
        ed_pub = ed25519_pubkey(ed_seed)
        ed_pub_hex = ed_pub.hex()
        ed_pub_b64 = base64.b64encode(ed_pub).decode("ascii")

        # -----------------------------------------------------------------
        # Stage primary isolated engine dir (copied exe, synthetic c.db, real kernels/)
        # -----------------------------------------------------------------
        eng_dir = run_root / "eng1"
        eng_dir.mkdir(parents=True)
        eng_exe = eng_dir / "kameleo-engine.exe"
        shutil.copy2(src_engine, eng_exe)
        orig_eng_sha = sha256_file(eng_exe)
        cdb_path = eng_dir / "c.db"
        make_synthetic_cdb(cdb_path, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4080 TESTV1 Direct3D11 vs_5_0 ps_5_0, D3D11)")
        cdb_v1_sha = sha256_file(cdb_path)
        kdir = eng_dir / "kernels"
        kdir.mkdir()
        write_fake_kernel(kdir, "chroma-158-win-x64-base", "chroma", "158.0.8127.37", b"base-158-data")

        # Plant stale .update_staging files AND a valid .old backup before launch to test startup cleanup
        stg_dir = eng_dir / ".update_staging"
        stg_dir.mkdir()
        stale_part = stg_dir / "aborted.part"
        stale_tmp = stg_dir / "leftover.tmp"
        stale_part.write_bytes(b"half")
        stale_tmp.write_bytes(b"tmp")
        sentinel_old = eng_dir / "Kameleo.exe.old"
        sentinel_old.write_bytes(make_fake_pe(b"KEEP_ME", 128))

        data_dir = eng_dir / "data"
        eng1 = ManagedEngine(eng_exe, data_dir, run_root / "eng1.log")
        started_engines.append(eng1)

        feed_a = MockFeedServer()
        feed_b = MockFeedServer()
        servers.extend([feed_a, feed_b])

        # -----------------------------------------------------------------
        # 1. Startup cleanup, /api/health, auth guard, default offline config
        # -----------------------------------------------------------------
        print("\n=== [1] Health, Auth Guard, Startup Cleanup & Default Offline Config ===")
        check("Startup", "Stale .update_staging *.part & *.tmp cleaned; .old preserved",
              (not stale_part.exists()) and (not stale_tmp.exists()) and sentinel_old.exists())
        sentinel_old.unlink()

        code, _, h = http_call(eng1.base, "GET", "/api/health", eng1.token)
        check("Health", f"version={EXPECTED_VERSION} and updater=true",
              code == 200 and h.get("version") == EXPECTED_VERSION and h.get("updater") is True,
              f"ver={h.get('version')}, updater={h.get('updater')}")

        code_no_tok, _, _ = http_call(eng1.base, "GET", "/api/update/config", token=None)
        check("Auth", "Tokenless GET /api/update/config rejected with 401", code_no_tok == 401, f"code={code_no_tok}")

        code, rh, cfg0 = http_call(eng1.base, "GET", "/api/update/config", eng1.token)
        check("Config", "Default config is offline with Cache-Control: no-store",
              code == 200
              and rh.get("cache-control") == "no-store"
              and cfg0 == {
                  "manifestUrl": "",
                  "route": "auto",
                  "publicKey": "",
                  "hasToken": False,
                  "tokenSource": "none",
                  "allowHttp": False,
                  "autoCheck": False,
              },
              f"cfg={cfg0}")

        code, rh, chk_empty = http_call(eng1.base, "POST", "/api/update/check", eng1.token, {})
        check("Offline", "Check with empty manifestUrl -> 400 not_configured (no-store)",
              code == 400 and chk_empty.get("code") == "not_configured" and rh.get("cache-control") == "no-store",
              f"code={code}, body={chk_empty}")

        # -----------------------------------------------------------------
        # 2. Config validation & DPAPI Bearer token secrecy
        # -----------------------------------------------------------------
        print("\n=== [2] Config Validation & DPAPI Token Persistence ===")
        c_http, _, b_http = http_call(eng1.base, "PUT", "/api/update/config", eng1.token, {
            "manifestUrl": feed_a.url("/manifest.json"),
            "allowHttp": False,
        })
        check("URL-Policy", "Rejects http:// when allowHttp=false (http_not_allowed)",
              c_http == 400 and b_http.get("code") == "http_not_allowed", f"{c_http} {b_http}")

        for label, bad_patch in [
            ("userinfo", {"manifestUrl": "https://user:pass@example.com/m.json"}),
            ("file-scheme", {"manifestUrl": "file:///C:/Windows/win.ini"}),
            ("self-port", {"manifestUrl": f"http://127.0.0.1:{eng1.port}/m.json", "allowHttp": True}),
            ("bad-route", {"route": "tor"}),
            ("bad-pubkey", {"publicKey": "not-valid-key"}),
            ("weak-pubkey", {"publicKey": "01" + "00" * 31}),
            ("unknown-key", {"bogus": 1}),
            ("ctrl-token", {"token": "abc\r\nX-Evil: 1"}),
        ]:
            sc, _, bd = http_call(eng1.base, "PUT", "/api/update/config", eng1.token, bad_patch)
            check("Config-Val", f"Rejects {label} with 400", sc == 400, f"{sc} {bd}")

        tok1 = f"KM_UPD_SECRET_TOKEN_{uuid.uuid4().hex}"
        secrets_to_audit.append(tok1)
        code, rh, saved = http_call(eng1.base, "PUT", "/api/update/config", eng1.token, {
            "manifestUrl": feed_a.url("/manifest.json"),
            "allowHttp": True,
            "route": "auto",
            "publicKey": ed_pub_b64,
            "token": tok1,
            "autoCheck": True,
        })
        tok_bin = (data_dir / "updater_token.bin").read_bytes()
        upd_json_txt = (data_dir / "updater.json").read_text("utf-8")
        check("DPAPI", "Base64 pubkey normalized to 64-hex; token encrypted with KMUPDTOK header & masked",
              code == 200
              and rh.get("cache-control") == "no-store"
              and saved["publicKey"] == ed_pub_hex
              and saved["hasToken"] is True
              and saved["tokenSource"] == "stored"
              and saved["autoCheck"] is True
              and tok_bin.startswith(b"KMUPDTOK")
              and tok1.encode() not in tok_bin
              and tok1 not in upd_json_txt
              and tok1 not in json.dumps(saved))

        # PUT omitting token preserves stored token
        code, _, kept = http_call(eng1.base, "PUT", "/api/update/config", eng1.token, {"autoCheck": False})
        check("DPAPI", "PUT omitting token keeps existing stored token",
              code == 200 and kept["hasToken"] is True and kept["tokenSource"] == "stored" and kept["autoCheck"] is False)

        # PUT with token="" clears stored token
        code, _, cleared = http_call(eng1.base, "PUT", "/api/update/config", eng1.token, {"token": ""})
        check("DPAPI", "PUT token='' removes updater_token.bin",
              code == 200 and cleared["hasToken"] is False and cleared["tokenSource"] == "none"
              and not (data_dir / "updater_token.bin").exists())

        # Env token fallback + stored override
        env_tok = f"KM_ENV_SECRET_{uuid.uuid4().hex}"
        secrets_to_audit.append(env_tok)
        eng_env = ManagedEngine(eng_exe, run_root / "data_env", run_root / "eng_env.log",
                                extra_env={"KAMELEO_UPDATER_TOKEN": env_tok})
        started_engines.append(eng_env)
        _, _, ce = http_call(eng_env.base, "GET", "/api/update/config", eng_env.token)
        check("EnvToken", "KAMELEO_UPDATER_TOKEN reported as tokenSource='env'",
              ce["hasToken"] is True and ce["tokenSource"] == "env", f"{ce}")
        eng_env.stop()

        # Re-save tok1 on eng1 for authenticated feed tests
        http_call(eng1.base, "PUT", "/api/update/config", eng1.token, {"token": tok1})

        # -----------------------------------------------------------------
        # 3. Ed25519 signature verification (all 3 encodings + tampered + missing + query preserve)
        # -----------------------------------------------------------------
        print("\n=== [3] Ed25519 Signature Verification & Manifest Status Matrix ===")
        manifest_obj = {
            "schema": 1,
            "channel": "stable",
            "publishedAt": "2026-12-09T00:00:00Z",
            "notes": "v2.2.0 test release",
            "components": {
                "engine": {
                    "version": EXPECTED_VERSION,
                    "url": "kameleo-engine.exe",
                    "sha256": orig_eng_sha,
                    "size": eng_exe.stat().st_size,
                    "format": "raw",
                },
                "cdb": {
                    "version": "2026.12.01",
                    "url": "c.db",
                    "sha256": cdb_v1_sha,
                    "size": cdb_path.stat().st_size,
                    "format": "raw",
                },
                "chroma": {
                    "id": "chroma-160-win-x64-future",
                    "version": "160.0.9000.1",
                    "url": "chroma-160.zip",
                    "sha256": "b" * 64,
                    "size": 1024,
                    "format": "zip",
                    "minAppVersion": "9.9.9",
                    "notes": "needs future app",
                },
                "app": {
                    "version": "2.2.1",
                    "url": "Kameleo.exe",
                    "sha256": "c" * 64,
                    "size": 512,
                    "format": "raw",
                },
            },
        }
        m_bytes = json.dumps(manifest_obj, separators=(",", ":")).encode("utf-8")
        m_sig_raw = ed25519_sign(ed_seed, m_bytes)

        feed_a.set("/manifest.json", m_bytes)
        for enc_name, sig_payload in [
            ("128-hex", (m_sig_raw.hex() + "\n").encode("ascii")),
            ("base64", (base64.b64encode(m_sig_raw).decode("ascii") + "\r\n").encode("ascii")),
            ("raw-64B", m_sig_raw),
        ]:
            feed_a.set("/manifest.json.sig", sig_payload)
            feed_a.clear_requests()
            sc, _, chk = http_call(eng1.base, "POST", "/api/update/check", eng1.token, {})
            reqs = feed_a.get_requests()
            auth_ok = all(h.get("authorization") == f"Bearer {tok1}" for _, h in reqs)
            check("Ed25519", f"Verified .sig encoding {enc_name} + Bearer sent",
                  sc == 200 and chk.get("signatureStatus") == "verified" and auth_ok,
                  f"sc={sc}, sig={chk.get('signatureStatus')}, reqs={len(reqs)}")

        # Status matrix assertions on last check
        comps = chk["components"]
        check("StatusMatrix", "up_to_date / not_installed / requires_newer_app / not_in_manifest",
              comps["engine"]["status"] == "up_to_date"
              and comps["cdb"]["status"] == "up_to_date"
              and comps["app"]["status"] == "not_installed"
              and comps["chroma"]["status"] == "requires_newer_app"
              and comps["junglefox"]["status"] == "not_in_manifest"
              and chk["selfMode"] == "engine"
              and chk["appVersion"] == EXPECTED_VERSION,
              str({k: v["status"] for k, v in comps.items()}))

        # Direct apply on requires_newer_app fails with requires_newer_app
        sc, _, ap_req = http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "chroma"})
        st_req = wait_job_done(eng1.base, eng1.token)
        check("MinAppVer", "Apply rejects requires_newer_app",
              sc == 202 and st_req["job"]["phase"] == "failed" and st_req["job"]["errorCode"] == "requires_newer_app",
              f"{st_req['job'].get('errorCode')}")

        # Query string preserved when fetching .sig
        http_call(eng1.base, "PUT", "/api/update/config", eng1.token, {
            "manifestUrl": feed_a.url("/manifest.json?tokenHint=42"),
        })
        feed_a.clear_requests()
        sc, _, _ = http_call(eng1.base, "POST", "/api/update/check", eng1.token, {})
        paths_seen = [p for p, _ in feed_a.get_requests()]
        check("SigQuery", "Sibling .sig preserves query string",
              sc == 200 and "/manifest.json.sig?tokenHint=42" in paths_seen, f"paths={paths_seen}")
        http_call(eng1.base, "PUT", "/api/update/config", eng1.token, {
            "manifestUrl": feed_a.url("/manifest.json"),
        })

        # Tampered manifest byte -> 422 signature_invalid
        feed_a.set("/manifest.json", m_bytes + b" ")
        sc, _, bad = http_call(eng1.base, "POST", "/api/update/check", eng1.token, {})
        check("Ed25519", "Tampered manifest byte rejected (422 signature_invalid)",
              sc == 422 and bad.get("code") == "signature_invalid", f"{sc} {bad}")
        feed_a.set("/manifest.json", m_bytes)

        # Tampered .sig byte -> 422 signature_invalid
        bad_sig = bytearray(m_sig_raw)
        bad_sig[10] ^= 0xFF
        feed_a.set("/manifest.json.sig", bytes(bad_sig).hex().encode("ascii"))
        sc, _, bad = http_call(eng1.base, "POST", "/api/update/check", eng1.token, {})
        check("Ed25519", "Tampered .sig byte rejected (422 signature_invalid)",
              sc == 422 and bad.get("code") == "signature_invalid", f"{sc} {bad}")

        # Oversized .sig (> 256 bytes) -> 422 signature_invalid
        feed_a.set("/manifest.json.sig", b"a" * 300)
        sc, _, bad = http_call(eng1.base, "POST", "/api/update/check", eng1.token, {})
        check("Ed25519", "Oversized .sig (>256B) rejected (422 signature_invalid)",
              sc == 422 and bad.get("code") == "signature_invalid", f"{sc} {bad}")

        # Missing .sig (404) -> 422 signature_missing
        feed_a.routes.pop("/manifest.json.sig", None)
        sc, _, bad = http_call(eng1.base, "POST", "/api/update/check", eng1.token, {})
        check("Ed25519", "Missing .sig rejected (422 signature_missing)",
              sc == 422 and bad.get("code") == "signature_missing", f"{sc} {bad}")

        # Unconfigured publicKey skips .sig fetch
        http_call(eng1.base, "PUT", "/api/update/config", eng1.token, {"publicKey": ""})
        feed_a.clear_requests()
        sc, _, chk_u = http_call(eng1.base, "POST", "/api/update/check", eng1.token, {})
        check("Ed25519", "Empty publicKey -> signatureStatus='unconfigured', .sig not fetched",
              sc == 200 and chk_u.get("signatureStatus") == "unconfigured"
              and all(not p.endswith(".sig") for p, _ in feed_a.get_requests()))

        # -----------------------------------------------------------------
        # 4. Cross-origin redirect strips Authorization (never re-attached!)
        # -----------------------------------------------------------------
        print("\n=== [4] Redirect Policy & Cross-Origin Authorization Stripping ===")
        app_v1 = make_fake_pe(b"KAMELEO_APP_V1", 1024)
        app_v1_sha = sha256_bytes(app_v1)
        feed_a.set("/same-m", b"", status=302, headers={"Location": "/manifest-redir.json"})
        feed_a.set("/manifest-redir.json", json.dumps({
            "schema": 1,
            "channel": "stable",
            "publishedAt": "2026-12-09T00:00:00Z",
            "notes": "redir test",
            "components": {
                "app": {
                    "version": "2.2.0",
                    "url": "/hop1-xorigin",
                    "sha256": app_v1_sha,
                    "size": len(app_v1),
                    "format": "raw",
                }
            },
        }).encode("utf-8"))
        # Hop 1: A -> B (cross-origin port!)
        feed_a.set("/hop1-xorigin", b"", status=302, headers={"Location": feed_b.url("/hop2-back")})
        # Hop 2: B -> A (bounce back: auth must stay stripped!)
        feed_b.set("/hop2-back", b"", status=302, headers={"Location": feed_a.url("/final-app.exe")})
        feed_a.set("/final-app.exe", app_v1)

        http_call(eng1.base, "PUT", "/api/update/config", eng1.token, {
            "manifestUrl": feed_a.url("/same-m"),
        })
        feed_a.clear_requests()
        feed_b.clear_requests()
        sc, _, _ = http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {
            "component": "app",
            "expectedSha256": app_v1_sha,
        })
        st = wait_job_done(eng1.base, eng1.token)
        a_reqs = {p: h for p, h in feed_a.get_requests()}
        b_reqs = {p: h for p, h in feed_b.get_requests()}
        check("Redirect-Auth", "Same-origin redirect keeps Bearer; cross-origin strips permanently (even on bounce-back)",
              sc == 202 and st["job"]["phase"] == "done"
              and a_reqs.get("/same-m", {}).get("authorization") == f"Bearer {tok1}"
              and a_reqs.get("/manifest-redir.json", {}).get("authorization") == f"Bearer {tok1}"
              and a_reqs.get("/hop1-xorigin", {}).get("authorization") == f"Bearer {tok1}"
              and "authorization" not in b_reqs.get("/hop2-back", {})
              and "authorization" not in a_reqs.get("/final-app.exe", {})
              and (eng_dir / "Kameleo.exe").read_bytes() == app_v1,
              f"phase={st['job']['phase']}, b_auth={b_reqs.get('/hop2-back', {}).get('authorization')}, "
              f"final_auth={a_reqs.get('/final-app.exe', {}).get('authorization')}")

        # Redirect loop (>5 hops) rejected
        feed_a.set("/loop", b"", status=302, headers={"Location": "/loop"})
        http_call(eng1.base, "PUT", "/api/update/config", eng1.token, {"manifestUrl": feed_a.url("/loop")})
        sc, _, bd = http_call(eng1.base, "POST", "/api/update/check", eng1.token, {})
        check("Redirect-Loop", ">5 redirects rejected with 502 too_many_redirects",
              sc == 502 and bd.get("code") == "too_many_redirects", f"{sc} {bd}")

        # -----------------------------------------------------------------
        # 5. System proxy route semantics (auto / direct / bypassed / off / unsupported / refused / unreachable)
        # -----------------------------------------------------------------
        print("\n=== [5] System Proxy Route Semantics ===")
        px_user = "kmupduser"
        px_pass = f"PXSECRET_{uuid.uuid4().hex}"
        secrets_to_audit.append(px_pass)
        px_auth = "Basic " + base64.b64encode(f"{px_user}:{px_pass}".encode()).decode("ascii")
        canned_m = json.dumps({"schema": 1, "channel": "stable", "publishedAt": "", "notes": "via proxy", "components": {}}).encode()
        mock_px = MockHttpProxy(px_auth, canned_m)
        servers.append(mock_px)

        eng_px = ManagedEngine(
            eng_exe,
            run_root / "data_px",
            run_root / "eng_px.log",
            extra_env={"KAMELEO_SYSTEM_PROXY": f"http://{px_user}:{px_pass}@127.0.0.1:{mock_px.port}"},
        )
        started_engines.append(eng_px)
        http_call(eng_px.base, "PUT", "/api/update/config", eng_px.token, {
            "manifestUrl": "http://203.0.113.7:8080/manifest.json",
            "allowHttp": True,
            "route": "auto",
        })
        sc, _, rpx = http_call(eng_px.base, "POST", "/api/update/check", eng_px.token, {})
        check("SysProxy", "route=auto reaches public IP via mock system proxy with auth & masked proxy host:port",
              sc == 200
              and rpx.get("route") == "system_proxy"
              and rpx.get("proxy") == f"127.0.0.1:{mock_px.port}"
              and rpx.get("routeNote") is None
              and rpx.get("notes") == "via proxy"
              and len(mock_px.seen_requests) >= 1,
              f"{sc} route={rpx.get('route')} proxy={rpx.get('proxy')} note={rpx.get('routeNote')}")

        # Loopback target bypassed even when system proxy is enabled
        http_call(eng_px.base, "PUT", "/api/update/config", eng_px.token, {
            "manifestUrl": feed_a.url("/manifest.json"),
            "allowHttp": True,
        })
        sc, _, rbyp = http_call(eng_px.base, "POST", "/api/update/check", eng_px.token, {})
        check("SysProxy", "Loopback target reports route=direct, routeNote=bypassed",
              sc == 200 and rbyp.get("route") == "direct" and rbyp.get("proxy") is None and rbyp.get("routeNote") == "bypassed",
              f"{rbyp.get('route')} {rbyp.get('routeNote')}")

        # Explicit route=direct override -> routeNote=null
        sc, _, rdir = http_call(eng_px.base, "POST", "/api/update/check", eng_px.token, {"route": "direct"})
        check("SysProxy", "Explicit route=direct reports routeNote=null",
              sc == 200 and rdir.get("route") == "direct" and rdir.get("routeNote") is None)
        eng_px.stop()

        # Off -> no_system_proxy; SOCKS -> system_proxy_unsupported
        http_call(eng1.base, "PUT", "/api/update/config", eng1.token, {"manifestUrl": feed_a.url("/manifest.json")})
        sc, _, roff = http_call(eng1.base, "POST", "/api/update/check", eng1.token, {"route": "auto"})
        check("SysProxy", "KAMELEO_SYSTEM_PROXY=off -> routeNote=no_system_proxy",
              sc == 200 and roff.get("route") == "direct" and roff.get("routeNote") == "no_system_proxy")

        eng_socks = ManagedEngine(
            eng_exe,
            run_root / "data_socks",
            run_root / "eng_socks.log",
            extra_env={"KAMELEO_SYSTEM_PROXY": "socks5://127.0.0.1:7891"},
        )
        started_engines.append(eng_socks)
        http_call(eng_socks.base, "PUT", "/api/update/config", eng_socks.token, {
            "manifestUrl": feed_a.url("/manifest.json"),
            "allowHttp": True,
        })
        sc, _, rsocks = http_call(eng_socks.base, "POST", "/api/update/check", eng_socks.token, {})
        check("SysProxy", "SOCKS system proxy -> routeNote=system_proxy_unsupported",
              sc == 200 and rsocks.get("routeNote") == "system_proxy_unsupported")
        eng_socks.stop()

        # System proxy pointing at engine's own port -> system_proxy_refused (checked on TEST-NET-3 with short timeout)
        self_px_port = free_port()
        eng_ref = ManagedEngine(
            eng_exe,
            run_root / "data_ref",
            run_root / "eng_ref.log",
            extra_env={"KAMELEO_SYSTEM_PROXY": f"http://127.0.0.1:{self_px_port}"},
            port=self_px_port,
        )
        started_engines.append(eng_ref)
        http_call(eng_ref.base, "PUT", "/api/update/config", eng_ref.token, {
            "manifestUrl": "http://203.0.113.7:8080/manifest.json",
            "allowHttp": True,
        })
        sc_ref, _, rref = http_call(eng_ref.base, "POST", "/api/update/check", eng_ref.token, {}, timeout=15.0)
        check("SysProxy", "Proxy targeting engine's own port -> routeNote=system_proxy_refused",
              sc_ref == 502 and rref.get("route") == "direct" and rref.get("routeNote") == "system_proxy_refused",
              f"{sc_ref} {rref}")
        eng_ref.stop()

        # Real cross-tool interop with scripts/make_update_feed.py if present in repo
        feed_cli = ROOT / "scripts" / "make_update_feed.py"
        if feed_cli.is_file():
            interop_dir = run_root / "interop"
            rt_dir = interop_dir / "rt"
            out_dir = interop_dir / "feed"
            rt_dir.mkdir(parents=True)
            (rt_dir / "Kameleo.exe").write_bytes(make_fake_pe(b"INTEROP_APP_221", 512))
            priv_p = interop_dir / "priv.key"
            pub_p = interop_dir / "pub.key"
            r_kg = subprocess.run(
                [sys.executable, "-I", str(feed_cli), "keygen", "--out-priv", str(priv_p), "--out-pub", str(pub_p)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=NO_WINDOW, timeout=15,
            )
            r_bd = subprocess.run(
                [
                    sys.executable, "-I", str(feed_cli), "build",
                    "--out", str(out_dir),
                    "--app", str(rt_dir / "Kameleo.exe"),
                    "--app-version", "2.2.1",
                    "--only", "app",
                    "--priv", str(priv_p),
                ],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=NO_WINDOW, timeout=15,
            )
            if r_kg.returncode == 0 and r_bd.returncode == 0:
                io_pub = pub_p.read_text("utf-8").strip()
                feed_a.set("/interop/manifest.json", (out_dir / "manifest.json").read_bytes())
                feed_a.set("/interop/manifest.json.sig", (out_dir / "manifest.json.sig").read_bytes())
                http_call(eng1.base, "PUT", "/api/update/config", eng1.token, {
                    "manifestUrl": feed_a.url("/interop/manifest.json"),
                    "publicKey": io_pub,
                    "allowHttp": True,
                })
                sc_io, _, chk_io = http_call(eng1.base, "POST", "/api/update/check", eng1.token, {})
                check("FeedInterop", "Rust ed25519-dalek verifies manifest.json.sig produced by make_update_feed.py",
                      sc_io == 200 and chk_io.get("signatureStatus") == "verified"
                      and chk_io["components"]["app"]["latestVersion"] == "2.2.1",
                      f"sc={sc_io} sig={chk_io.get('signatureStatus')}")
                # Restore eng1 config back to unsigned /manifest.json for following sections
                http_call(eng1.base, "PUT", "/api/update/config", eng1.token, {
                    "manifestUrl": feed_a.url("/manifest.json"),
                    "publicKey": "",
                })
            else:
                check("FeedInterop", "make_update_feed.py keygen/build succeeded", False,
                      f"kg={r_kg.returncode} bd={r_bd.returncode} {r_bd.stdout.decode('utf-8','replace')[-200:]}")

        # -----------------------------------------------------------------
        # 6. Streaming progress, 409 update_busy, and POST /api/update/cancel
        # -----------------------------------------------------------------
        print("\n=== [6] Streaming Progress, 409 update_busy & Cancellation ===")
        slow_total = 256 * 1024
        slow_gate = threading.Event()
        slow_started = threading.Event()

        def serve_slow(handler, _hdrs):
            handler.send_response(200)
            handler.send_header("Content-Length", str(slow_total))
            handler.send_header("Connection", "close")
            handler.end_headers()
            try:
                chunk = b"MZ" + b"S" * 16382
                handler.wfile.write(chunk)
                handler.wfile.flush()
                slow_started.set()
                for _ in range(15):
                    if slow_gate.wait(timeout=0.4):
                        break
                    handler.wfile.write(b"S" * 16384)
                    handler.wfile.flush()
            except Exception:
                pass

        feed_a.set_fn("/slow.exe", serve_slow)
        feed_a.set("/manifest.json", json.dumps({
            "schema": 1,
            "components": {
                "app": {
                    "version": "2.2.9",
                    "url": "slow.exe",
                    "sha256": "d" * 64,
                    "size": slow_total,
                    "format": "raw",
                }
            },
        }).encode())

        sc, _, ap = http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "app"})
        jid = ap.get("jobId")
        slow_started.wait(timeout=5.0)
        time.sleep(0.15)
        _, _, st_mid = http_call(eng1.base, "GET", "/api/update/status", eng1.token)
        sc_busy, _, b_busy = http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "app"})
        _, _, c_wrong = http_call(eng1.base, "POST", "/api/update/cancel", eng1.token, {"jobId": "wrong-id"})
        _, _, c_ok = http_call(eng1.base, "POST", "/api/update/cancel", eng1.token, {"jobId": jid})
        slow_gate.set()
        st_end = wait_job_done(eng1.base, eng1.token)
        leftover_parts = list((eng_dir / ".update_staging").glob("*.part")) if (eng_dir / ".update_staging").exists() else []
        check("Progress", "Live streaming progress reported + 409 update_busy + cancel cleans .part",
              sc == 202
              and st_mid.get("active") is True
              and st_mid["job"]["phase"] == "downloading"
              and st_mid["job"]["downloadedBytes"] > 0
              and st_mid["job"]["totalBytes"] == slow_total
              and st_mid["job"]["percent"] > 0
              and sc_busy == 409 and b_busy.get("code") == "update_busy"
              and c_wrong.get("cancelled") is False
              and c_ok.get("cancelled") is True
              and st_end["job"]["phase"] == "cancelled"
              and len(leftover_parts) == 0,
              f"mid_bytes={st_mid['job']['downloadedBytes']}, busy={sc_busy}, end={st_end['job']['phase']}, parts={len(leftover_parts)}")

        # -----------------------------------------------------------------
        # 7. SHA-256 mismatch, size mismatch (Content-Length & chunked), invalid binary/cdb
        # -----------------------------------------------------------------
        print("\n=== [7] Integrity Checks (SHA-256, Size, PE MZ, SQLite c.db) ===")
        bad_payload = make_fake_pe(b"BAD_HASH", 256)
        feed_a.set("/bad.exe", bad_payload)
        feed_a.set("/manifest.json", json.dumps({
            "schema": 1,
            "components": {
                "app": {
                    "version": "2.2.2",
                    "url": "bad.exe",
                    "sha256": "0" * 64,
                    "size": len(bad_payload),
                    "format": "raw",
                }
            },
        }).encode())
        http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "app"})
        st = wait_job_done(eng1.base, eng1.token)
        check("Integrity", "SHA-256 mismatch rejected and original Kameleo.exe untouched",
              st["job"]["phase"] == "failed" and st["job"]["errorCode"] == "sha256_mismatch"
              and (eng_dir / "Kameleo.exe").read_bytes() == app_v1)

        # expectedSha256 mismatch
        feed_a.set("/manifest.json", json.dumps({
            "schema": 1,
            "components": {
                "app": {
                    "version": "2.2.2",
                    "url": "bad.exe",
                    "sha256": sha256_bytes(bad_payload),
                    "size": len(bad_payload),
                    "format": "raw",
                }
            },
        }).encode())
        http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {
            "component": "app",
            "expectedSha256": "f" * 64,
        })
        st = wait_job_done(eng1.base, eng1.token)
        check("Integrity", "Stale expectedSha256 rejected with sha256_mismatch",
              st["job"]["phase"] == "failed" and st["job"]["errorCode"] == "sha256_mismatch")

        # Size mismatch (Content-Length)
        feed_a.set("/manifest.json", json.dumps({
            "schema": 1,
            "components": {
                "app": {
                    "version": "2.2.2",
                    "url": "bad.exe",
                    "sha256": sha256_bytes(bad_payload),
                    "size": len(bad_payload) + 10,
                    "format": "raw",
                }
            },
        }).encode())
        http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "app"})
        st = wait_job_done(eng1.base, eng1.token)
        check("Integrity", "Content-Length mismatch rejected with size_mismatch",
              st["job"]["phase"] == "failed" and st["job"]["errorCode"] == "size_mismatch")

        # Size mismatch (chunked stream exceeding declared size)
        def serve_oversized_chunked(handler, _hdrs):
            handler.send_response(200)
            handler.send_header("Transfer-Encoding", "chunked")
            handler.send_header("Connection", "close")
            handler.end_headers()
            try:
                data = b"X" * 1024
                handler.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n0\r\n\r\n")
                handler.wfile.flush()
            except Exception:
                pass

        feed_a.set_fn("/over.exe", serve_oversized_chunked)
        feed_a.set("/manifest.json", json.dumps({
            "schema": 1,
            "components": {
                "app": {
                    "version": "2.2.2",
                    "url": "over.exe",
                    "sha256": sha256_bytes(b"X" * 1024),
                    "size": 128,
                    "format": "raw",
                }
            },
        }).encode())
        http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "app"})
        st = wait_job_done(eng1.base, eng1.token)
        check("Integrity", "Chunked download exceeding manifest size aborted (size_mismatch)",
              st["job"]["phase"] == "failed" and st["job"]["errorCode"] == "size_mismatch")

        # Non-MZ binary rejected
        not_pe = b"<html>error page not a pe executable!</html>" + b" " * 80
        feed_a.set("/notpe.exe", not_pe)
        feed_a.set("/manifest.json", json.dumps({
            "schema": 1,
            "components": {
                "app": {
                    "version": "2.2.2",
                    "url": "notpe.exe",
                    "sha256": sha256_bytes(not_pe),
                    "size": len(not_pe),
                    "format": "raw",
                }
            },
        }).encode())
        http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "app"})
        st = wait_job_done(eng1.base, eng1.token)
        check("Integrity", "Non-MZ binary rejected with invalid_binary",
              st["job"]["phase"] == "failed" and st["job"]["errorCode"] == "invalid_binary")

        # Wrong-schema SQLite rejected for c.db
        wrong_sqlite = run_root / "wrong.db"
        con = sqlite3.connect(str(wrong_sqlite))
        con.execute("CREATE TABLE NotCdb (Id INTEGER)")
        con.commit()
        con.close()
        wrong_bytes = wrong_sqlite.read_bytes()
        feed_a.set("/wrong.db", wrong_bytes)
        feed_a.set("/manifest.json", json.dumps({
            "schema": 1,
            "components": {
                "cdb": {
                    "version": "2026.12.99",
                    "url": "wrong.db",
                    "sha256": sha256_bytes(wrong_bytes),
                    "size": len(wrong_bytes),
                    "format": "raw",
                }
            },
        }).encode())
        http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "cdb"})
        st = wait_job_done(eng1.base, eng1.token)
        check("Integrity", "SQLite DB missing c.db tables rejected (invalid_cdb)",
              st["job"]["phase"] == "failed" and st["job"]["errorCode"] == "invalid_cdb"
              and sha256_file(cdb_path) == cdb_v1_sha)

        # -----------------------------------------------------------------
        # 8. Sibling app .zip update + .old rollback
        # -----------------------------------------------------------------
        print("\n=== [8] Sibling app (.zip) Update & Rollback ===")
        app_v2 = make_fake_pe(b"KAMELEO_APP_V2_ZIPPED", 1536)
        app_v2_zip = make_zip_bytes([("Kameleo.exe", app_v2)])
        feed_a.set("/app-v2.zip", app_v2_zip)
        feed_a.set("/manifest.json", json.dumps({
            "schema": 1,
            "components": {
                "app": {
                    "version": "2.2.5",
                    "url": "app-v2.zip",
                    "sha256": sha256_bytes(app_v2_zip),
                    "size": len(app_v2_zip),
                    "format": "zip",
                }
            },
        }).encode())
        http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "app"})
        st = wait_job_done(eng1.base, eng1.token)
        _, _, chk_after_app = http_call(eng1.base, "POST", "/api/update/check", eng1.token, {})
        check("App-Zip", "Sibling app .zip extracted, .old created, check reports up_to_date",
              st["job"]["phase"] == "done"
              and st["job"]["restartRequired"] is False
              and (eng_dir / "Kameleo.exe").read_bytes() == app_v2
              and (eng_dir / "Kameleo.exe.old").read_bytes() == app_v1
              and st["rollback"]["app"] is True
              and chk_after_app["components"]["app"]["status"] == "up_to_date")

        sc, _, rb_app = http_call(eng1.base, "POST", "/api/update/rollback", eng1.token, {"component": "app"})
        check("App-Rollback", "Sibling app rollback restores v1 & clears .old",
              sc == 200 and rb_app["ok"] is True and rb_app["restoredSha256"] == app_v1_sha
              and (eng_dir / "Kameleo.exe").read_bytes() == app_v1
              and not (eng_dir / "Kameleo.exe.old").exists())

        sc_no, _, bd_no = http_call(eng1.base, "POST", "/api/update/rollback", eng1.token, {"component": "app"})
        check("App-Rollback", "Second rollback with no .old returns 404 no_backup",
              sc_no == 404 and bd_no.get("code") == "no_backup")

        # -----------------------------------------------------------------
        # 9. c.db replace (.zip AND .7z) + c.db.ver + live cache invalidation + .bak rollback
        # -----------------------------------------------------------------
        print("\n=== [9] c.db Replace (.zip & .7z), c.db.ver, Live Cache Reload & Rollback ===")
        cdb_v2_file = run_root / "cdb_v2.db"
        make_synthetic_cdb(cdb_v2_file, "ANGLE (NVIDIA, NVIDIA GeForce RTX 5090 TESTV2 Direct3D11 vs_5_0 ps_5_0, D3D11)")
        cdb_v2_bytes = cdb_v2_file.read_bytes()
        cdb_v2_sha = sha256_bytes(cdb_v2_bytes)
        cdb_v2_zip = make_zip_bytes([("c.db", cdb_v2_bytes)])
        feed_a.set("/c.db.zip", cdb_v2_zip)
        feed_a.set("/manifest.json", json.dumps({
            "schema": 1,
            "components": {
                "cdb": {
                    "version": "2026.12.09",
                    "url": "c.db.zip",
                    "sha256": sha256_bytes(cdb_v2_zip),
                    "size": len(cdb_v2_zip),
                    "format": "zip",
                }
            },
        }).encode())
        # Prime cache with v1
        _, _, fp1 = http_call(eng1.base, "GET", "/api/fingerprints/search?osFamily=windows&browserProduct=chrome&limit=5", eng1.token)
        http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "cdb"})
        st_cdb = wait_job_done(eng1.base, eng1.token)
        ver_txt = (eng_dir / "c.db.ver").read_text("utf-8").strip() if (eng_dir / "c.db.ver").exists() else ""
        _, _, fp2 = http_call(eng1.base, "GET", "/api/fingerprints/search?osFamily=windows&browserProduct=chrome&limit=5", eng1.token)
        _, _, chk_cdb = http_call(eng1.base, "POST", "/api/update/check", eng1.token, {})
        check("CDB-Zip", "c.db .zip replaced, c.db.bak created, c.db.ver stamped, cache invalidated live",
              st_cdb["job"]["phase"] == "done"
              and st_cdb["job"]["restartRequired"] is False
              and sha256_file(cdb_path) == cdb_v2_sha
              and (eng_dir / "c.db.bak").exists()
              and ver_txt == "2026.12.09"
              and chk_cdb["components"]["cdb"]["status"] == "up_to_date"
              and "TESTV1" in json.dumps(fp1)
              and "TESTV2" in json.dumps(fp2),
              f"ver={ver_txt}, status={chk_cdb['components']['cdb']['status']}")

        # Update again via pure-Rust .7z (Copy coder) -> v3, then rollback -> v2 (checking c.db.ver restored!)
        cdb_v3_file = run_root / "cdb_v3.db"
        make_synthetic_cdb(cdb_v3_file, "ANGLE (NVIDIA, NVIDIA GeForce RTX 6090 TESTV3 Direct3D11 vs_5_0 ps_5_0, D3D11)")
        cdb_v3_bytes = cdb_v3_file.read_bytes()
        cdb_v3_7z = build_copy_7z([("c.db", cdb_v3_bytes)])
        feed_a.set("/c.db.7z", cdb_v3_7z)
        feed_a.set("/manifest.json", json.dumps({
            "schema": 1,
            "components": {
                "cdb": {
                    "version": "2026.12.10",
                    "url": "c.db.7z",
                    "sha256": sha256_bytes(cdb_v3_7z),
                    "size": len(cdb_v3_7z),
                    "format": "7z",
                }
            },
        }).encode())
        http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "cdb"})
        st_cdb7z = wait_job_done(eng1.base, eng1.token)
        _, _, fp3 = http_call(eng1.base, "GET", "/api/fingerprints/search?osFamily=windows&browserProduct=chrome&limit=5", eng1.token)
        check("CDB-7z", "c.db .7z pure-Rust extract & live cache reload succeeded",
              st_cdb7z["job"]["phase"] == "done"
              and (eng_dir / "c.db.ver").read_text("utf-8").strip() == "2026.12.10"
              and "TESTV3" in json.dumps(fp3),
              f"phase={st_cdb7z['job']['phase']} err={st_cdb7z['job'].get('error')}")

        sc, _, rb_cdb = http_call(eng1.base, "POST", "/api/update/rollback", eng1.token, {"component": "cdb"})
        _, _, fp_rb = http_call(eng1.base, "GET", "/api/fingerprints/search?osFamily=windows&browserProduct=chrome&limit=5", eng1.token)
        check("CDB-Rollback", "Rollback c.db restores v2 bytes, c.db.ver='2026.12.09', and reloads cache",
              sc == 200 and rb_cdb["ok"] is True and rb_cdb["restoredSha256"] == cdb_v2_sha
              and rb_cdb["restartRequired"] is False
              and (eng_dir / "c.db.ver").read_text("utf-8").strip() == "2026.12.09"
              and not (eng_dir / "c.db.bak").exists()
              and "TESTV2" in json.dumps(fp_rb))

        # -----------------------------------------------------------------
        # 10. chroma & junglefox side-by-side install (.zip & .7z) + DELETE /api/kernels/{id} guards
        # -----------------------------------------------------------------
        print("\n=== [10] Kernel Side-by-Side Install (.zip & .7z) & DELETE Guards ===")
        chroma_159_zip = make_zip_bytes([
            ("chroma-159/browser/chrome.exe", make_fake_pe(b"CHROMA159", 512)),
            ("chroma-159/browser/159.0.8200.12.manifest", b"<assembly/>"),
        ])
        jf_159_7z = build_copy_7z([
            ("junglefox-159/browser/firefox.exe", make_fake_pe(b"JF159", 512)),
            ("junglefox-159/browser/application.ini", b"[App]\nVersion=159.0.1\n"),
        ])
        feed_a.set("/chroma-159.zip", chroma_159_zip)
        feed_a.set("/junglefox-159.7z", jf_159_7z)
        feed_a.set("/manifest.json", json.dumps({
            "schema": 1,
            "components": {
                "chroma": {
                    "id": "chroma-159-win-x64-new",
                    "version": "159.0.8200.12",
                    "url": "chroma-159.zip",
                    "sha256": sha256_bytes(chroma_159_zip),
                    "size": len(chroma_159_zip),
                    "format": "zip",
                    "minAppVersion": "2.2.0",
                },
                "junglefox": {
                    "id": "junglefox-159-win-x64-new",
                    "version": "159.0.1",
                    "url": "junglefox-159.7z",
                    "sha256": sha256_bytes(jf_159_7z),
                    "size": len(jf_159_7z),
                    "format": "7z",
                    "minAppVersion": "2.2.0",
                },
            },
        }).encode())

        http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "chroma"})
        stc = wait_job_done(eng1.base, eng1.token)
        http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "junglefox"})
        stj = wait_job_done(eng1.base, eng1.token)
        _, _, klist = http_call(eng1.base, "GET", "/api/kernels", eng1.token)
        kids = [k["id"] for k in klist["kernels"]]
        check("Kernel-Install", "chroma (.zip) and junglefox (.7z) installed side-by-side",
              stc["job"]["phase"] == "done" and stj["job"]["phase"] == "done"
              and "chroma-159-win-x64-new" in kids
              and "chroma-158-win-x64-base" in kids
              and "junglefox-159-win-x64-new" in kids,
              f"kids={kids}, c_err={stc['job'].get('error')}, j_err={stj['job'].get('error')}")

        # Zip Slip kernel rejected
        slip_k = make_zip_bytes([("../escaped_k.txt", b"evil"), ("chroma-161/browser/chrome.exe", make_fake_pe(b"X", 128))])
        feed_a.set("/slip-k.zip", slip_k)
        feed_a.set("/manifest.json", json.dumps({
            "schema": 1,
            "components": {
                "chroma": {
                    "id": "chroma-161-slip",
                    "version": "161.0.0.1",
                    "url": "slip-k.zip",
                    "sha256": sha256_bytes(slip_k),
                    "size": len(slip_k),
                    "format": "zip",
                }
            },
        }).encode())
        http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "chroma"})
        st_slip = wait_job_done(eng1.base, eng1.token)
        check("Kernel-ZipSlip", "Zip Slip kernel archive rejected",
              st_slip["job"]["phase"] == "failed" and st_slip["job"]["errorCode"] == "extract_failed"
              and not (kdir / "escaped_k.txt").exists() and not (eng_dir / "escaped_k.txt").exists())

        # DELETE /api/kernels/{id} guards
        sc_t, rh_t, bd_t = http_call(eng1.base, "DELETE", "/api/kernels/..%2Fescape", eng1.token)
        check("Kernel-Del", "Traversal id rejected (400 invalid_kernel_id, no-store)",
              sc_t == 400 and bd_t.get("code") == "invalid_kernel_id" and rh_t.get("cache-control") == "no-store")

        sc_nf, _, bd_nf = http_call(eng1.base, "DELETE", "/api/kernels/chroma-missing-999", eng1.token)
        check("Kernel-Del", "Missing kernel returns 404 kernel_not_found",
              sc_nf == 404 and bd_nf.get("code") == "kernel_not_found")

        sc_last, _, bd_last = http_call(eng1.base, "DELETE", "/api/kernels/junglefox-159-win-x64-new", eng1.token)
        check("Kernel-Del", "Last junglefox kernel rejected (409 last_kernel)",
              sc_last == 409 and bd_last.get("code") == "last_kernel")

        # Junction inside kernels/ must be rejected (403 kernel_untrusted) and target preserved
        outside_k = run_root / "outside_precious"
        write_fake_kernel(outside_k, "real", "chroma", "158.0.0.1", b"DO_NOT_DELETE")
        junc_k = kdir / "chroma-999-junc"
        mk = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junc_k), str(outside_k / "real")],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=NO_WINDOW,
        )
        if mk.returncode == 0:
            junctions_to_remove.append(junc_k)
            sc_j, _, bd_j = http_call(eng1.base, "DELETE", "/api/kernels/chroma-999-junc?force=true", eng1.token)
            check("Kernel-Del", "NTFS junction kernel rejected (403 kernel_untrusted) & target untouched",
                  sc_j == 403 and bd_j.get("code") == "kernel_untrusted"
                  and (outside_k / "real" / "browser" / "data.bin").exists(),
                  f"{sc_j} {bd_j}")
            try:
                junc_k.rmdir()
                junctions_to_remove.remove(junc_k)
            except Exception:
                pass

        # Locked file inside chroma-158-win-x64-base -> 409 kernel_in_use
        lock_fh = open(kdir / "chroma-158-win-x64-base" / "browser" / "chrome.exe", "rb")
        try:
            sc_lk, _, bd_lk = http_call(eng1.base, "DELETE", "/api/kernels/chroma-158-win-x64-base", eng1.token)
            check("Kernel-Del", "Locked kernel file returns 409 kernel_in_use (dir stays intact)",
                  sc_lk == 409 and bd_lk.get("code") == "kernel_in_use"
                  and (kdir / "chroma-158-win-x64-base" / "browser" / "chrome.exe").exists(),
                  f"{sc_lk} {bd_lk}")
        finally:
            lock_fh.close()

        # Normal delete of older chroma succeeds — test concurrent delete race on the last 2 chroma kernels first!
        barrier = threading.Barrier(2)
        race_results = []
        race_lock = threading.Lock()

        def race_del(kid_to_del: str):
            barrier.wait(timeout=5.0)
            sc_r, rh_r, bd_r = http_call(eng1.base, "DELETE", f"/api/kernels/{kid_to_del}", eng1.token)
            with race_lock:
                race_results.append((kid_to_del, sc_r, rh_r, bd_r))

        t_a = threading.Thread(target=race_del, args=("chroma-158-win-x64-base",))
        t_b = threading.Thread(target=race_del, args=("chroma-159-win-x64-new",))
        t_a.start()
        t_b.start()
        t_a.join(timeout=10.0)
        t_b.join(timeout=10.0)
        codes_sorted = sorted(r[1] for r in race_results)
        winner = next((r for r in race_results if r[1] == 200), None)
        loser = next((r for r in race_results if r[1] == 409), None)
        _, _, klist_after = http_call(eng1.base, "GET", "/api/kernels", eng1.token)
        rem_chroma = [k["id"] for k in klist_after["kernels"] if k["engine"] == "chroma"]
        check("Kernel-Del", "Concurrent non-forced delete of last 2 chroma kernels keeps strictly 1 (200 + 409 last_kernel)",
              codes_sorted == [200, 409]
              and winner is not None and winner[2].get("cache-control") == "no-store"
              and winner[3].get("ok") is True and winner[3].get("engine") == "chroma"
              and winner[3].get("freedBytes", 0) >= 512
              and loser is not None and loser[3].get("code") == "last_kernel"
              and len(rem_chroma) == 1 and rem_chroma[0] == loser[0],
              f"codes={codes_sorted} rem={rem_chroma} loser={loser and loser[3]}")

        # Force delete last junglefox kernel succeeds
        sc_f, _, bd_f = http_call(eng1.base, "DELETE", "/api/kernels/junglefox-159-win-x64-new?force=true", eng1.token)
        check("Kernel-Del", "force=true deletes last junglefox kernel",
              sc_f == 200 and bd_f.get("ok") is True and not (kdir / "junglefox-159-win-x64-new").exists())

        # -----------------------------------------------------------------
        # 11. Real running headless profile -> 409 profiles_running + junction kernels root -> 403
        # -----------------------------------------------------------------
        shared_kernels = pathlib.Path(r"D:\kameleo-fix\kernels")
        if shared_kernels.is_dir() and any(p.name.startswith("chroma-") for p in shared_kernels.iterdir()):
            print("\n=== [11] Real Running Headless Profile (409 profiles_running) & Junction Root ===")
            rp_dir = run_root / "eng_rp"
            rp_dir.mkdir()
            rp_exe = rp_dir / "kameleo-engine.exe"
            shutil.copy2(src_engine, rp_exe)
            make_synthetic_cdb(rp_dir / "c.db", "ANGLE (NVIDIA, NVIDIA GeForce RTX 4080, D3D11)")
            rp_kjunc = rp_dir / "kernels"
            mk_r = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(rp_kjunc), str(shared_kernels)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=NO_WINDOW,
            )
            if mk_r.returncode == 0:
                junctions_to_remove.append(rp_kjunc)
                eng_rp = ManagedEngine(rp_exe, rp_dir / "data", run_root / "eng_rp.log")
                started_engines.append(eng_rp)
                try:
                    # Junction root MUST refuse delete even with force=true
                    _, _, rkl = http_call(eng_rp.base, "GET", "/api/kernels", eng_rp.token)
                    first_kid = rkl["kernels"][0]["id"]
                    sc_jr, _, bd_jr = http_call(
                        eng_rp.base, "DELETE", f"/api/kernels/{urllib.parse.quote(first_kid)}?force=true", eng_rp.token
                    )
                    check("JunctionRoot", "DELETE refused through junction kernels root (403 kernel_untrusted)",
                          sc_jr == 403 and bd_jr.get("code") == "kernel_untrusted", f"{sc_jr} {bd_jr}")

                    http_call(eng_rp.base, "PUT", "/api/update/config", eng_rp.token, {
                        "manifestUrl": feed_a.url("/manifest.json"),
                        "allowHttp": True,
                    })
                    _, _, prof = http_call(eng_rp.base, "POST", "/api/profiles", eng_rp.token, {
                        "name": "UpdaterBusyGuard",
                        "osFamily": "windows",
                        "browserProduct": "chrome",
                        "browserSettings": {"headless": True, "startPage": "about:blank"},
                    })
                    pid = prof["id"]
                    sc_start, _, _ = http_call(eng_rp.base, "POST", f"/api/profiles/{pid}/start", eng_rp.token, {})
                    if sc_start == 200:
                        try:
                            s1, _, b1 = http_call(eng_rp.base, "POST", "/api/update/apply", eng_rp.token, {"component": "cdb"})
                            s2, _, b2 = http_call(eng_rp.base, "POST", "/api/update/apply", eng_rp.token, {"component": "engine"})
                            s3, _, b3 = http_call(eng_rp.base, "POST", "/api/update/rollback", eng_rp.token, {"component": "cdb"})
                            s4, _, b4 = http_call(eng_rp.base, "POST", "/api/update/restart", eng_rp.token, {})
                            _, _, st_rp = http_call(eng_rp.base, "GET", "/api/update/status", eng_rp.token)
                            check("RunningGuard", "apply(cdb/engine), rollback(cdb), restart return 409 profiles_running",
                                  (s1, b1.get("code")) == (409, "profiles_running")
                                  and (s2, b2.get("code")) == (409, "profiles_running")
                                  and (s3, b3.get("code")) == (409, "profiles_running")
                                  and (s4, b4.get("code")) == (409, "profiles_running")
                                  and st_rp.get("runningProfiles", 0) >= 1,
                                  f"codes={(s1, s2, s3, s4)} rp={st_rp.get('runningProfiles')}")
                        finally:
                            http_call(eng_rp.base, "POST", f"/api/profiles/{pid}/stop", eng_rp.token, {})
                    else:
                        check("RunningGuard", "Started headless Chroma profile", False, f"sc={sc_start}")
                finally:
                    eng_rp.stop()
                    try:
                        rp_kjunc.rmdir()
                        junctions_to_remove.remove(rp_kjunc)
                    except Exception:
                        pass

        # -----------------------------------------------------------------
        # 12. Live engine self-replace (.old), pre-restart rollback, re-apply, live restart & post-restart rollback
        # -----------------------------------------------------------------
        print("\n=== [12] Engine Self-Replace (.old), Live Restart & Post-Restart Rollback ===")
        eng_v2_bytes = src_engine.read_bytes() + b"\n#KM_V220_LIVE_SELF_UPDATE_MARKER_0123456789\n"
        eng_v2_sha = sha256_bytes(eng_v2_bytes)
        feed_a.set("/kameleo-engine-v2.exe", eng_v2_bytes)
        feed_a.set("/manifest.json", json.dumps({
            "schema": 1,
            "components": {
                "engine": {
                    "version": "2.2.1",
                    "url": "kameleo-engine-v2.exe",
                    "sha256": eng_v2_sha,
                    "size": len(eng_v2_bytes),
                    "format": "raw",
                }
            },
        }).encode())

        sc, _, _ = http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {
            "component": "engine",
            "expectedSha256": eng_v2_sha,
        })
        st_self = wait_job_done(eng1.base, eng1.token, timeout=30.0)
        check("SelfReplace", "Running engine self-replaced atomically; .old keeps v1; pendingRestart=true",
              sc == 202 and st_self["job"]["phase"] == "done"
              and st_self["job"]["restartRequired"] is True
              and st_self["pendingRestart"] is True
              and "engine" in st_self["pendingRestartComponents"]
              and st_self["rollback"]["engine"] is True
              and sha256_file(eng_exe) == eng_v2_sha
              and sha256_file(eng_dir / "kameleo-engine.exe.old") == orig_eng_sha,
              f"phase={st_self['job']['phase']} err={st_self['job'].get('error')}")

        # Pre-restart rollback restores exact running image -> restartRequired=false, pendingRestart=false
        sc, _, rb_pre = http_call(eng1.base, "POST", "/api/update/rollback", eng1.token, {"component": "engine"})
        _, _, st_pre = http_call(eng1.base, "GET", "/api/update/status", eng1.token)
        check("SelfRollback", "Pre-restart rollback restores v1, clears .old & pendingRestart",
              sc == 200 and rb_pre["restoredSha256"] == orig_eng_sha
              and rb_pre["restartRequired"] is False
              and st_pre["pendingRestart"] is False
              and st_pre["rollback"]["engine"] is False
              and sha256_file(eng_exe) == orig_eng_sha)

        # Re-apply v2 and trigger LIVE restart!
        http_call(eng1.base, "POST", "/api/update/apply", eng1.token, {"component": "engine"})
        st_self2 = wait_job_done(eng1.base, eng1.token, timeout=30.0)
        old_pid = eng1.pid
        sc_rst, rh_rst, bd_rst = http_call(eng1.base, "POST", "/api/update/restart", eng1.token, {})
        check("Restart", "POST /api/update/restart returns 202 restarting=true (no-store)",
              st_self2["job"]["phase"] == "done"
              and sc_rst == 202 and bd_rst == {"ok": True, "restarting": True}
              and rh_rst.get("cache-control") == "no-store")

        # Wait for old process to exit and new engine to bind the same port
        try:
            eng1.proc.wait(timeout=10)
            old_exited = True
        except subprocess.TimeoutExpired:
            old_exited = False

        new_pid = None
        new_token = ""
        restarted_ok = False
        deadline = time.time() + 15.0
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"{eng1.base}/api/health", timeout=1.0) as r:
                    if r.status == 200:
                        np = listening_pid_on_port(eng1.port)
                        if np and np != old_pid:
                            new_pid = np
                            extra_pids.append(new_pid)
                            tok_file = data_dir / ".api_token"
                            if tok_file.exists():
                                new_token = tok_file.read_text("utf-8").strip()
                            restarted_ok = True
                            break
            except Exception:
                pass
            time.sleep(0.12)

        check("Restart", "Old engine exited & new replacement PID re-bound same port",
              old_exited and restarted_ok and new_pid is not None and new_pid != old_pid,
              f"old_pid={old_pid} exited={old_exited} new_pid={new_pid}")

        if restarted_ok and new_token:
            _, _, st_post = http_call(eng1.base, "GET", "/api/update/status", new_token)
            check("PostRestart", ".old rollback backup preserved after restart into v2",
                  st_post["pendingRestart"] is False and st_post["rollback"]["engine"] is True)
            sc_prb, _, prb = http_call(eng1.base, "POST", "/api/update/rollback", new_token, {"component": "engine"})
            check("PostRestart", "Post-restart rollback restores v1 & sets restartRequired=true",
                  sc_prb == 200 and prb["restoredSha256"] == orig_eng_sha and prb["restartRequired"] is True
                  and sha256_file(eng_exe) == orig_eng_sha)
            # Cleanly kill restarted engine PID
            kill_pid_tree(new_pid)
            extra_pids.remove(new_pid)
            time.sleep(0.2)

        # -----------------------------------------------------------------
        # 13. Zero secret leakage audit across all HTTP responses, logs & disk files
        # -----------------------------------------------------------------
        print("\n=== [13] Zero Secret Leakage Audit ===")
        leaks = []
        for secret in secrets_to_audit:
            for sc, rh, body_txt in seen_http:
                if secret in body_txt or any(secret in v for v in rh.values()):
                    leaks.append(f"http({sc})")
            for p in run_root.rglob("*"):
                if p.is_file() and p.name != "kameleo-engine.exe" and p.stat().st_size < 4 * 1024 * 1024:
                    raw = p.read_bytes()
                    if secret.encode("utf-8") in raw:
                        leaks.append(f"file({p.name})")
        check("Secrecy", "Zero Bearer token or proxy password leaks in HTTP, logs, config or DPAPI blobs",
              len(leaks) == 0, f"leaks={leaks[:5]}")

    finally:
        for srv in servers:
            srv.close()
        for eng in started_engines:
            eng.stop()
        for pid in list(extra_pids):
            kill_pid_tree(pid)
        for j in list(junctions_to_remove):
            try:
                if j.exists():
                    j.rmdir()  # NEVER rmtree a junction!
            except Exception:
                pass
        # Clean temp run directory
        for _ in range(5):
            try:
                shutil.rmtree(run_root)
                break
            except Exception:
                time.sleep(0.2)

    total = passed + failed
    print(f"\nRESULT: {passed}/{total}")
    sys.exit(0 if failed == 0 else 1)


if __name__ == "__main__":
    main()
