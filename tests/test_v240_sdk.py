#!/usr/bin/env python3
"""Standalone stdlib verification suite for ``sdk/python/kameleo_stealth.py``.

Run cleanly with isolated stdlib mode:
    python -I tests/test_v240_sdk.py

Zero third-party packages required. Covers:
1. Stdlib-only AST import audit, LF-only (CR=0) encoding, dual-path import
   (``sdk/python/kameleo_stealth.py`` and portable ``sdk/kameleo_stealth.py``).
2. RFC 6455 ``RawWebSocket`` handshake, headers, client masking, 7/16/64-bit
   payloads (> 65 KiB), fragmented continuations with interleaved Ping/Pong,
   pipelined post-101 frames, Close handshake, and oversized frame rejection.
3. Mock CDP server proving ZERO ``Runtime.enable`` is ever sent, hard local
   blocking of ``Runtime.enable``, ``Page.createIsolatedWorld`` with exact
   ``grantUniveralAccess=True``, ``Runtime.evaluate(contextId=...)``, stale
   ``-32000`` context retry, ``Runtime.callFunctionOn`` + ``releaseObject``,
   ``human_type`` ASCII (``dispatchKeyEvent``) vs CJK/emoji (``insertText``),
   ``human_scroll`` delta conservation, and ``human_click(selector=...)``.
4. Cubic Bezier trajectory properties (endpoints, delay sum, monotonicity,
   overshoot + correction, bounding envelope, jitter, seeding, zero distance).
5. ``KameleoClient`` REST routes, token redaction in ``repr``, profile ID
   traversal guard, and ``connect_firefox_playwright`` (sync & async, env &
   ``--token-file``, temp dir cleanup, never leaking token in CLI args).
6. Live headless Chroma 158 probe (``CREATE_NO_WINDOW`` + ``--headless=new``)
   verifying ``prepareStackTrace === false``, ``mainWorldHook === false``,
   ``UtilityScript`` absent, ``isTrusted === true`` for all mouse/wheel/key/
   input events, ASCII + CJK typing, and PNG screenshot capture.
"""

from __future__ import annotations

import ast
import asyncio
import base64
import ctypes
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import math
import os
from pathlib import Path
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
SDK_PATH = REPO_ROOT / "sdk" / "python" / "kameleo_stealth.py"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
CREATE_NO_WINDOW = 0x08000000

sys.path.insert(0, str(SDK_PATH.parent))
import kameleo_stealth as ks  # noqa: E402


# ---------------------------------------------------------------------------
# Minimal RFC 6455 Test Server (pure stdlib)
# ---------------------------------------------------------------------------


def _ws_read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF from WS client")
        buf.extend(chunk)
    return bytes(buf)


def _ws_recv_client_frame(sock: socket.socket) -> tuple[bool, int, bool, bytes, bytes]:
    b0, b1 = _ws_read_exact(sock, 2)
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", _ws_read_exact(sock, 2))
    elif length == 127:
        (length,) = struct.unpack("!Q", _ws_read_exact(sock, 8))
    mask = _ws_read_exact(sock, 4) if masked else b""
    payload = _ws_read_exact(sock, length)
    if masked and payload:
        full_mask = (mask * ((length + 3) // 4))[:length]
        payload = (
            int.from_bytes(payload, "little") ^ int.from_bytes(full_mask, "little")
        ).to_bytes(length, "little")
    return fin, opcode, masked, mask, payload


def _ws_build_server_frame(
    opcode: int, payload: bytes, *, fin: bool = True, masked: bool = False
) -> bytes:
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    n = len(payload)
    mask_bit = 0x80 if masked else 0x00
    if n <= 125:
        hdr = struct.pack("!BB", b0, mask_bit | n)
    elif n <= 0xFFFF:
        hdr = struct.pack("!BBH", b0, mask_bit | 126, n)
    else:
        hdr = struct.pack("!BBQ", b0, mask_bit | 127, n)
    if masked:
        mk = b"\x12\x34\x56\x78"
        full = (mk * ((n + 3) // 4))[:n]
        payload = (
            int.from_bytes(payload, "little") ^ int.from_bytes(full, "little")
        ).to_bytes(n, "little")
        return hdr + mk + payload
    return hdr + payload


class _OneShotWsServer:
    """Tiny local TCP server speaking RFC 6455 for deterministic framing tests."""

    def __init__(
        self,
        handler: Callable[[socket.socket, str, dict[str, str]], None],
        *,
        bad_accept: bool = False,
        pipelined_bytes: bytes = b"",
    ) -> None:
        self._handler = handler
        self._bad_accept = bad_accept
        self._pipelined = pipelined_bytes
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(4)
        self._srv.settimeout(5.0)
        self.port: int = self._srv.getsockname()[1]
        self.error: BaseException | None = None
        self.request_path: str = ""
        self.request_headers: dict[str, str] = {}
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    @property
    def url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/cdp/test-prof"

    def __enter__(self) -> _OneShotWsServer:
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=3.0)

    def _run(self) -> None:
        try:
            conn, _ = self._srv.accept()
            with conn:
                conn.settimeout(5.0)
                buf = bytearray()
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf.extend(chunk)
                idx = buf.index(b"\r\n\r\n")
                head = buf[:idx].decode("iso-8859-1").split("\r\n")
                self.request_path = head[0].split(" ", 2)[1]
                hdrs: dict[str, str] = {}
                for line in head[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                self.request_headers = hdrs
                key = hdrs["sec-websocket-key"]
                accept = (
                    "INVALID_ACCEPT_VALUE=="
                    if self._bad_accept
                    else base64.b64encode(
                        hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
                    ).decode("ascii")
                )
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n"
                    "\r\n"
                ).encode("ascii") + self._pipelined
                conn.sendall(resp)
                if not self._bad_accept:
                    self._handler(conn, self.request_path, hdrs)
        except BaseException as exc:  # noqa: BLE001
            if not self._stop.is_set():
                self.error = exc


# ---------------------------------------------------------------------------
# Win32 Kill-On-Close Job Object helper (reaps ONLY our test Chrome tree)
# ---------------------------------------------------------------------------


class _Win32KillOnCloseJob:
    def __init__(self) -> None:
        self._handle: int | None = None
        if os.name != "nt":
            return
        k32 = ctypes.windll.kernel32
        k32.CreateJobObjectW.restype = ctypes.c_void_p
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        job = k32.CreateJobObjectW(None, None)
        if not job:
            return

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [(f"f{i}", ctypes.c_uint64) for i in range(6)]

        class _BASIC_LIMIT(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", ctypes.c_uint32),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", ctypes.c_uint32),
                ("SchedulingClass", ctypes.c_uint32),
            ]

        class _EXT_LIMIT(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _BASIC_LIMIT),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = _EXT_LIMIT()
        info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        k32.SetInformationJobObject.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
        self._handle = int(job)

    def assign_pid(self, pid: int) -> None:
        if self._handle is None or os.name != "nt":
            return
        k32 = ctypes.windll.kernel32
        k32.OpenProcess.restype = ctypes.c_void_p
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        ph = k32.OpenProcess(0x001F0FFF, 0, int(pid))
        if ph:
            try:
                k32.AssignProcessToJobObject(ctypes.c_void_p(self._handle), ph)
            finally:
                k32.CloseHandle(ph)

    def close(self) -> None:
        if self._handle is not None and os.name == "nt":
            k32 = ctypes.windll.kernel32
            k32.TerminateJobObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            try:
                k32.TerminateJobObject(ctypes.c_void_p(self._handle), 0)
            finally:
                k32.CloseHandle(ctypes.c_void_p(self._handle))
                self._handle = None


def _find_chroma_158() -> Path | None:
    env_p = os.environ.get("KAMELEO_CHROME_EXE", "").strip()
    if env_p and Path(env_p).is_file():
        return Path(env_p)
    roots = [
        REPO_ROOT / "dist" / "Kameleo-Portable-Win64" / "kernels",
        REPO_ROOT / "dist" / "KameleoLocal" / "kernels",
        Path(r"D:\kameleo-fix\kernels"),
    ]
    for root in roots:
        if not root.is_dir():
            continue
        cands = sorted(root.glob("chroma-158-*/browser/chrome.exe"), reverse=True)
        if cands:
            return cands[0]
    return None


# ---------------------------------------------------------------------------
# Test Cases
# ---------------------------------------------------------------------------


class TestSdkPackagingAndPurity(unittest.TestCase):
    def test_lf_only_no_bom_and_stdlib_only_imports(self) -> None:
        raw = SDK_PATH.read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "SDK must not have UTF-8 BOM")
        self.assertEqual(raw.count(b"\r"), 0, "SDK must be LF-only (CR=0)")

        tree = ast.parse(raw.decode("utf-8"), filename=str(SDK_PATH))
        stdlib = sys.stdlib_module_names
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    imported.add(node.module.split(".")[0])
        non_stdlib = sorted(m for m in imported if m not in stdlib)
        self.assertEqual(non_stdlib, [], f"Non-stdlib imports found: {non_stdlib}")

    def test_portable_sdk_layout_importable_and_resolves_engine(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="kameleo_sdk_layout_"))
        try:
            sdk_dir = tmp / "sdk"
            sdk_dir.mkdir()
            copied = sdk_dir / "kameleo_stealth.py"
            shutil.copy2(SDK_PATH, copied)
            fake_engine = tmp / "kameleo-engine.exe"
            fake_engine.write_bytes(b"MZ")

            spec = importlib.util.spec_from_file_location("kameleo_stealth_portable", copied)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            self.assertEqual(mod.__version__, "2.4.2")

            old = os.environ.pop("KAMELEO_ENGINE_EXE", None)
            try:
                resolved = mod.resolve_engine_exe()
                self.assertEqual(resolved.resolve(), fake_engine.resolve())
            finally:
                if old is not None:
                    os.environ["KAMELEO_ENGINE_EXE"] = old
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestRawWebSocketRfc6455(unittest.TestCase):
    def test_masking_headers_and_extended_lengths_over_65kb(self) -> None:
        sizes = [0, 1, 3, 125, 126, 127, 1024, 65535, 65536, 131072]
        seen_masks: list[bytes] = []

        def srv_handler(conn: socket.socket, path: str, hdrs: dict[str, str]) -> None:
            for _ in sizes:
                fin, op, masked, mk, payload = _ws_recv_client_frame(conn)
                assert fin and op == 0x01 and masked and len(mk) == 4
                seen_masks.append(mk)
                conn.sendall(_ws_build_server_frame(0x01, payload, fin=True))
            # Receive client close frame cleanly.
            try:
                _ws_recv_client_frame(conn)
            except EOFError:
                pass

        with _OneShotWsServer(srv_handler) as srv:
            token = "tok_secret_987654"
            with ks.RawWebSocket(
                srv.url,
                api_token=token,
                origin=f"http://127.0.0.1:{srv.port}",
                headers={"X-Custom": "ok"},
                timeout=5.0,
            ) as ws:
                self.assertNotIn(token, repr(ws))
                for sz in sizes:
                    msg = ("A" * sz) if sz <= 128 else ("AbCdEfGh" * ((sz // 8) + 1))[:sz]
                    ws.send_text(msg)
                    echoed = ws.recv_text()
                    self.assertEqual(len(echoed), sz)
                    self.assertEqual(echoed, msg)

        self.assertIsNone(srv.error)
        self.assertEqual(srv.request_headers.get("x-kameleo-token"), "tok_secret_987654")
        self.assertEqual(srv.request_headers.get("origin"), f"http://127.0.0.1:{srv.port}")
        self.assertEqual(srv.request_headers.get("x-custom"), "ok")
        self.assertGreater(len(set(seen_masks)), 5, "client mask keys must be fresh CSPRNG")

    def test_fragmentation_with_interleaved_ping_pong_and_close(self) -> None:
        pong_payloads: list[bytes] = []
        close_received: list[bytes] = []
        full_text = "你好，Kameleo 分片测试 🚀 — " + ("xyz" * 40)
        raw_utf8 = full_text.encode("utf-8")
        # Intentionally split inside a multi-byte UTF-8 sequence!
        p1, p2, p3 = raw_utf8[:5], raw_utf8[5:22], raw_utf8[22:]

        def srv_handler(conn: socket.socket, _path: str, _hdrs: dict[str, str]) -> None:
            conn.sendall(_ws_build_server_frame(0x01, p1, fin=False))
            conn.sendall(_ws_build_server_frame(0x09, b"ping-mid-frag", fin=True))
            conn.sendall(_ws_build_server_frame(0x00, p2, fin=False))
            conn.sendall(_ws_build_server_frame(0x00, p3, fin=True))
            # Expect client's auto-replied Pong.
            fin, op, masked, _mk, pl = _ws_recv_client_frame(conn)
            assert fin and op == 0x0A and masked
            pong_payloads.append(pl)
            # Now initiate Close(1000, "bye").
            conn.sendall(_ws_build_server_frame(0x08, struct.pack("!H", 1000) + b"bye", fin=True))
            fin, op, masked, _mk, cpl = _ws_recv_client_frame(conn)
            assert fin and op == 0x08 and masked
            close_received.append(cpl)

        with _OneShotWsServer(srv_handler) as srv:
            ws = ks.RawWebSocket(srv.url, timeout=5.0)
            self.assertEqual(ws.recv_text(), full_text)
            with self.assertRaises(ks.WebSocketClosedError) as ctx:
                ws.recv_text()
            self.assertEqual(ctx.exception.code, 1000)
            self.assertEqual(ctx.exception.reason, "bye")
            self.assertTrue(ws.closed)

        self.assertIsNone(srv.error)
        self.assertEqual(pong_payloads, [b"ping-mid-frag"])
        self.assertEqual(close_received, [struct.pack("!H", 1000)])

    def test_pipelined_frame_bad_accept_header_injection_and_size_cap(self) -> None:
        # 1. Pipelined frame concatenated right after HTTP 101 CRLFCRLF
        pipelined = _ws_build_server_frame(0x01, b"hello-pipelined", fin=True)
        with _OneShotWsServer(lambda *_a: None, pipelined_bytes=pipelined) as srv:
            with ks.RawWebSocket(srv.url, timeout=5.0) as ws:
                self.assertEqual(ws.recv_text(), "hello-pipelined")

        # 2. Invalid Sec-WebSocket-Accept rejected
        with _OneShotWsServer(lambda *_a: None, bad_accept=True) as srv:
            with self.assertRaises(ks.WebSocketError):
                ks.RawWebSocket(srv.url, timeout=5.0)

        # 3. Header injection rejected before connecting
        with self.assertRaises(ks.WebSocketError):
            ks.RawWebSocket("ws://127.0.0.1:9/cdp/p1", api_token="abc\r\nEvil: 1")
        with self.assertRaises(ks.WebSocketError):
            ks.RawWebSocket("ws://127.0.0.1:9/cdp/p1\r\nX: 1")

        # 4. Oversized server frame rejected before full allocation
        def send_big(conn: socket.socket, *_a: Any) -> None:
            conn.sendall(_ws_build_server_frame(0x01, b"x" * 2048, fin=True))

        with _OneShotWsServer(send_big) as srv:
            with ks.RawWebSocket(srv.url, max_message_size=1024, timeout=5.0) as ws:
                with self.assertRaises(ks.WebSocketError):
                    ws.recv_text()

        # 5. Server-masked frame rejected per RFC 6455 §5.1
        def send_masked(conn: socket.socket, *_a: Any) -> None:
            conn.sendall(_ws_build_server_frame(0x01, b"bad", fin=True, masked=True))

        with _OneShotWsServer(send_masked) as srv:
            with ks.RawWebSocket(srv.url, timeout=5.0) as ws:
                with self.assertRaises(ks.WebSocketError):
                    ws.recv_text()

        # 6. Close reason > 123 UTF-8 bytes truncates on a valid codepoint boundary
        for reason, expected in [
            ("é" * 62, "é" * 61),           # 2-byte boundary (124 -> 122)
            ("a" + "你" * 42, "a" + "你" * 40),  # 3-byte boundary (127 -> 121)
            ("🚀" * 31, "🚀" * 30),         # 4-byte boundary (124 -> 120)
            ("aaa" + "🚀" * 31, "aaa" + "🚀" * 30),  # exact 123-byte boundary
        ]:
            got_close: list[bytes] = []

            def recv_close(conn: socket.socket, *_a: Any, _out: list[bytes] = got_close) -> None:
                fin, op, masked, _mk, pl = _ws_recv_client_frame(conn)
                assert fin and op == 0x08 and masked
                _out.append(pl)

            with _OneShotWsServer(recv_close) as srv:
                ws = ks.RawWebSocket(srv.url, timeout=5.0)
                ws.close(1000, reason)
            self.assertIsNone(srv.error)
            self.assertEqual(len(got_close), 1)
            self.assertLessEqual(len(got_close[0]), 125)
            self.assertEqual(struct.unpack("!H", got_close[0][:2])[0], 1000)
            self.assertEqual(got_close[0][2:].decode("utf-8"), expected)


class TestMockCdpStealthSession(unittest.TestCase):
    def test_zero_runtime_enable_isolated_world_and_human_inputs(self) -> None:
        recorded: list[dict[str, Any]] = []
        ctx_counter = [10]
        stale_injected = [False]

        def cdp_server(conn: socket.socket, _path: str, _hdrs: dict[str, str]) -> None:
            while True:
                try:
                    _fin, op, masked, _mk, payload = _ws_recv_client_frame(conn)
                except EOFError:
                    break
                if op == 0x08:
                    conn.sendall(_ws_build_server_frame(0x08, struct.pack("!H", 1000)))
                    break
                assert op == 0x01 and masked
                req = json.loads(payload.decode("utf-8"))
                recorded.append(req)
                rid = req["id"]
                method = req["method"]
                params = req.get("params") or {}
                sid = req.get("sessionId")

                resp: dict[str, Any] = {"id": rid}
                if sid:
                    resp["sessionId"] = sid

                if method == "Target.getTargets":
                    resp["result"] = {
                        "targetInfos": [
                            {"targetId": "dev-1", "type": "page", "url": "devtools://devtools/"},
                            {"targetId": "page-42", "type": "page", "url": "https://example.test/"},
                        ]
                    }
                elif method == "Target.attachToTarget":
                    assert params == {"targetId": "page-42", "flatten": True}
                    resp["result"] = {"sessionId": "sess-99"}
                elif method == "Page.getFrameTree":
                    resp["result"] = {
                        "frameTree": {"frame": {"id": "frame-main", "loaderId": "ldr-2"}}
                    }
                elif method == "Page.createIsolatedWorld":
                    # Must use Chromium's exact historic spelling `grantUniveralAccess`!
                    assert params.get("grantUniveralAccess") is True
                    assert "grantUniversalAccess" not in params
                    ctx_counter[0] += 1
                    resp["result"] = {"executionContextId": ctx_counter[0]}
                elif method == "Runtime.evaluate":
                    expr = params.get("expression", "")
                    if expr == "STALE_ONCE" and not stale_injected[0]:
                        stale_injected[0] = True
                        resp["error"] = {
                            "code": -32000,
                            "message": "Cannot find context with specified id",
                        }
                    elif expr == "({})":
                        resp["result"] = {"result": {"type": "object", "objectId": "obj-anchor-1"}}
                    elif expr == "document.readyState":
                        resp["result"] = {"result": {"type": "string", "value": "complete"}}
                    else:
                        resp["result"] = {
                            "result": {
                                "type": "object",
                                "value": {"ctx": params.get("contextId"), "expr": expr},
                            }
                        }
                elif method == "Runtime.callFunctionOn":
                    args = params.get("arguments") or []
                    if args and args[0].get("value") == "#box":
                        resp["result"] = {
                            "result": {
                                "type": "object",
                                "value": {
                                    "x": 100.0,
                                    "y": 200.0,
                                    "width": 120.0,
                                    "height": 40.0,
                                    "left": 100.0,
                                    "top": 200.0,
                                    "right": 220.0,
                                    "bottom": 240.0,
                                    "cx": 160.0,
                                    "cy": 220.0,
                                },
                            }
                        }
                    else:
                        resp["result"] = {"result": {"type": "number", "value": 77}}
                elif method == "Runtime.releaseObject":
                    resp["result"] = {}
                elif method == "Page.navigate":
                    resp["result"] = {"frameId": "frame-main", "loaderId": "ldr-2"}
                elif method in ("Input.dispatchMouseEvent", "Input.dispatchKeyEvent", "Input.insertText"):
                    resp["result"] = {}
                else:
                    resp["error"] = {"code": -32601, "message": f"unexpected {method}"}

                conn.sendall(
                    _ws_build_server_frame(0x01, json.dumps(resp).encode("utf-8"), fin=True)
                )

        with _OneShotWsServer(cdp_server) as srv:
            with ks.StealthCdpSession.connect(srv.url, timeout=5.0) as cdp:
                self.assertEqual(cdp.session_id, "sess-99")

                # Hard block Runtime.enable locally (never hits wire).
                with self.assertRaises(ks.CdpError):
                    cdp.send("Runtime.enable")

                # 1st eval creates isolated world ctx 11; 2nd reuses cached ctx 11.
                r1 = cdp.eval_isolated("1+1")
                r2 = cdp.eval_isolated("2+2")
                self.assertEqual(r1["ctx"], 11)
                self.assertEqual(r2["ctx"], 11)

                # Stale context -32000 invalidates cache and retries with ctx 12.
                r3 = cdp.eval_isolated("STALE_ONCE")
                self.assertEqual(r3["ctx"], 12)

                # call_fn_isolated uses Runtime.callFunctionOn + releases anchor.
                val = cdp.call_fn_isolated("function(a){return a;}", 77)
                self.assertEqual(val, 77)

                # navigate invalidates cached context -> next eval gets fresh ctx.
                cdp.navigate("https://example.test/next", wait_load=True)
                r4 = cdp.eval_isolated("3+3")
                self.assertGreater(r4["ctx"], 12)

                # human_click inside #box (100..220, 200..240)
                cx, cy = cdp.human_click(
                    selector="#box",
                    move_duration=0.0,
                    hover_pause=(0.0, 0.0),
                    hold_duration=(0.0, 0.0),
                )
                self.assertTrue(100.0 < cx < 220.0, f"cx out of box: {cx}")
                self.assertTrue(200.0 < cy < 240.0, f"cy out of box: {cy}")

                # human_scroll conserves total deltaX/deltaY.
                cdp.human_scroll(delta_y=360.0, delta_x=-45.0, steps=6, min_delay=0.0, max_delay=0.0)

                # human_type splits ASCII/control vs CJK/emoji.
                cdp.human_type("Ab1!\n\t你好🚀", min_delay=0.0, max_delay=0.0)

        self.assertIsNone(srv.error)
        methods = [r["method"] for r in recorded]
        self.assertNotIn("Runtime.enable", methods, "Runtime.enable MUST NEVER be sent!")
        self.assertIn("Page.createIsolatedWorld", methods)
        self.assertIn("Runtime.callFunctionOn", methods)
        self.assertIn("Runtime.releaseObject", methods)

        # Verify ASCII used dispatchKeyEvent, CJK + emoji used insertText.
        key_downs = [
            r["params"]
            for r in recorded
            if r["method"] == "Input.dispatchKeyEvent"
            and r["params"]["type"] in ("keyDown", "rawKeyDown")
        ]
        self.assertEqual([p["key"] for p in key_downs], ["A", "b", "1", "!", "Enter", "Tab"])
        self.assertEqual(key_downs[0]["modifiers"], 8)  # Shift for 'A'
        self.assertEqual(key_downs[1]["modifiers"], 0)  # lowercase 'b'
        self.assertEqual(key_downs[3]["modifiers"], 8)  # Shift for '!'

        inserted = [
            r["params"]["text"] for r in recorded if r["method"] == "Input.insertText"
        ]
        self.assertEqual(inserted, ["你", "好", "🚀"])

        # Verify wheel delta conservation.
        wheels = [
            r["params"]
            for r in recorded
            if r["method"] == "Input.dispatchMouseEvent" and r["params"]["type"] == "mouseWheel"
        ]
        self.assertEqual(len(wheels), 6)
        self.assertAlmostEqual(sum(w["deltaY"] for w in wheels), 360.0, places=2)
        self.assertAlmostEqual(sum(w["deltaX"] for w in wheels), -45.0, places=2)

    def test_navigate_handles_client_side_redirects(self) -> None:
        """Verify navigate(wait_load=True) handles JS/<meta refresh> loaderId transitions."""
        scenarios: list[tuple[str, list[str | Exception], str, list[str], int]] = [
            # (name, getFrameTree sequence [pre, poll1, ...], target_loader, readyState sequence, min_polls)
            (
                "slow-commit-waits-past-prev-loader",
                ["ldr-1", "ldr-1", "ldr-1", "ldr-2", "ldr-2", "ldr-2"],
                "ldr-2",
                ["loading", "complete"],
                5,
            ),
            (
                "redirect-after-target-committed",
                ["ldr-1", "ldr-2", "ldr-3", "ldr-3", "ldr-3"],
                "ldr-2",
                ["interactive", "loading", "complete"],
                5,
            ),
            (
                "instant-redirect-skips-target-loader",
                ["ldr-1", "ldr-3", "ldr-3", "ldr-3"],
                "ldr-2",
                ["loading", "complete"],
                4,
            ),
            (
                "mid-eval-loader-swap-retries",
                ["ldr-1", "ldr-2", "ldr-3", "ldr-3", "ldr-3"],
                "ldr-2",
                ["complete", "complete"],
                5,
            ),
            (
                "pre-tree-error-fallback-detects-transition",
                [RuntimeError("transient"), "ldr-1", "ldr-3", "ldr-3"],
                "ldr-2",
                ["complete"],
                4,
            ),
            (
                "transient-empty-loader-during-swap-does-not-exit-early",
                ["ldr-1", "", "ldr-2", "ldr-2", "ldr-2"],
                "ldr-2",
                ["loading", "complete"],
                5,
            ),
            (
                "empty-loader-on-stability-recheck-retries",
                ["ldr-1", "ldr-2", "", "ldr-3", "ldr-3"],
                "ldr-2",
                ["complete", "complete"],
                5,
            ),
        ]

        for name, tree_seq, target_loader, state_seq, min_tree_calls in scenarios:
            with self.subTest(scenario=name):
                tree_idx = [0]
                state_idx = [0]
                ctx_seq = [100]

                def make_handler(
                    t_seq: list[str | Exception] = tree_seq,
                    t_ldr: str = target_loader,
                    s_seq: list[str] = state_seq,
                    t_i: list[int] = tree_idx,
                    s_i: list[int] = state_idx,
                    c_i: list[int] = ctx_seq,
                ) -> Callable[[socket.socket, str, dict[str, str]], None]:
                    def handler(conn: socket.socket, _path: str, _hdrs: dict[str, str]) -> None:
                        while True:
                            try:
                                _fin, op, _m, _mk, payload = _ws_recv_client_frame(conn)
                            except EOFError:
                                break
                            if op == 0x08:
                                conn.sendall(_ws_build_server_frame(0x08, struct.pack("!H", 1000)))
                                break
                            req = json.loads(payload.decode("utf-8"))
                            resp: dict[str, Any] = {"id": req["id"]}
                            if req.get("sessionId"):
                                resp["sessionId"] = req["sessionId"]
                            m = req["method"]
                            if m == "Target.getTargets":
                                resp["result"] = {
                                    "targetInfos": [
                                        {"targetId": "page-1", "type": "page", "url": "about:blank"}
                                    ]
                                }
                            elif m == "Target.attachToTarget":
                                resp["result"] = {"sessionId": "sess-1"}
                            elif m == "Page.navigate":
                                resp["result"] = {"frameId": "f-main", "loaderId": t_ldr}
                            elif m == "Page.getFrameTree":
                                pos = min(t_i[0], len(t_seq) - 1)
                                t_i[0] += 1
                                entry = t_seq[pos]
                                if isinstance(entry, Exception):
                                    resp["error"] = {"code": -32000, "message": str(entry)}
                                else:
                                    resp["result"] = {
                                        "frameTree": {"frame": {"id": "f-main", "loaderId": entry}}
                                    }
                            elif m == "Page.createIsolatedWorld":
                                c_i[0] += 1
                                resp["result"] = {"executionContextId": c_i[0]}
                            elif m == "Runtime.evaluate":
                                pos = min(s_i[0], len(s_seq) - 1)
                                s_i[0] += 1
                                resp["result"] = {
                                    "result": {"type": "string", "value": s_seq[pos]}
                                }
                            else:
                                resp["error"] = {"code": -32601, "message": f"unexpected {m}"}
                            conn.sendall(
                                _ws_build_server_frame(0x01, json.dumps(resp).encode("utf-8"), fin=True)
                            )

                    return handler

                with _OneShotWsServer(make_handler()) as srv:
                    with ks.StealthCdpSession.connect(srv.url, timeout=5.0) as cdp:
                        out = cdp.navigate("https://example.test/start", wait_load=True, timeout=3.0)
                        self.assertEqual(out.get("loaderId"), target_loader)
                self.assertIsNone(srv.error)
                self.assertGreaterEqual(tree_idx[0], min_tree_calls)
                self.assertEqual(state_idx[0], len(state_seq))

        # Regression: pre_tree error after a prior navigation still uses cached `_last_loader_id`
        # so an instant redirect (skipping target_loader before poll 1) commits instead of timing out.
        seq_tree: list[str | Exception] = [
            "ldr-0", "ldr-1", "ldr-1",  # 1st navigate: completes on ldr-1
            RuntimeError("transient"), "ldr-3", "ldr-3",  # 2nd navigate: pre_tree fails, already on ldr-3
        ]
        seq_nav = ["ldr-1", "ldr-2"]
        t_pos, n_pos, c_pos = [0], [0], [200]

        def cached_prev_handler(conn: socket.socket, _path: str, _hdrs: dict[str, str]) -> None:
            while True:
                try:
                    _fin, op, _m, _mk, payload = _ws_recv_client_frame(conn)
                except EOFError:
                    break
                if op == 0x08:
                    conn.sendall(_ws_build_server_frame(0x08, struct.pack("!H", 1000)))
                    break
                req = json.loads(payload.decode("utf-8"))
                resp: dict[str, Any] = {"id": req["id"]}
                if req.get("sessionId"):
                    resp["sessionId"] = req["sessionId"]
                m = req["method"]
                if m == "Target.getTargets":
                    resp["result"] = {
                        "targetInfos": [{"targetId": "page-1", "type": "page", "url": "about:blank"}]
                    }
                elif m == "Target.attachToTarget":
                    resp["result"] = {"sessionId": "sess-1"}
                elif m == "Page.navigate":
                    idx = min(n_pos[0], len(seq_nav) - 1)
                    n_pos[0] += 1
                    resp["result"] = {"frameId": "f-main", "loaderId": seq_nav[idx]}
                elif m == "Page.getFrameTree":
                    idx = min(t_pos[0], len(seq_tree) - 1)
                    t_pos[0] += 1
                    ent = seq_tree[idx]
                    if isinstance(ent, Exception):
                        resp["error"] = {"code": -32000, "message": str(ent)}
                    else:
                        resp["result"] = {"frameTree": {"frame": {"id": "f-main", "loaderId": ent}}}
                elif m == "Page.createIsolatedWorld":
                    c_pos[0] += 1
                    resp["result"] = {"executionContextId": c_pos[0]}
                elif m == "Runtime.evaluate":
                    resp["result"] = {"result": {"type": "string", "value": "complete"}}
                conn.sendall(
                    _ws_build_server_frame(0x01, json.dumps(resp).encode("utf-8"), fin=True)
                )

        with _OneShotWsServer(cached_prev_handler) as srv:
            with ks.StealthCdpSession.connect(srv.url, timeout=5.0) as cdp:
                cdp.navigate("https://example.test/one", wait_load=True, timeout=2.0)
                cdp.navigate("https://example.test/two", wait_load=True, timeout=2.0)
        self.assertIsNone(srv.error)

        # Regression: navigate(timeout=...) must propagate timeout into Page.createIsolatedWorld.
        stop_iso = threading.Event()

        def slow_iso_handler(conn: socket.socket, _path: str, _hdrs: dict[str, str]) -> None:
            while not stop_iso.is_set():
                try:
                    _fin, op, _m, _mk, payload = _ws_recv_client_frame(conn)
                except (EOFError, OSError):
                    break
                if op == 0x08:
                    try:
                        conn.sendall(_ws_build_server_frame(0x08, struct.pack("!H", 1000)))
                    except OSError:
                        pass
                    break
                req = json.loads(payload.decode("utf-8"))
                resp: dict[str, Any] = {"id": req["id"]}
                if req.get("sessionId"):
                    resp["sessionId"] = req["sessionId"]
                m = req["method"]
                if m == "Target.getTargets":
                    resp["result"] = {
                        "targetInfos": [{"targetId": "page-1", "type": "page", "url": "about:blank"}]
                    }
                elif m == "Target.attachToTarget":
                    resp["result"] = {"sessionId": "sess-1"}
                elif m == "Page.navigate":
                    resp["result"] = {"frameId": "f-main", "loaderId": "ldr-2"}
                elif m == "Page.getFrameTree":
                    resp["result"] = {"frameTree": {"frame": {"id": "f-main", "loaderId": "ldr-2"}}}
                elif m == "Page.createIsolatedWorld":
                    stop_iso.wait(2.0)
                    resp["result"] = {"executionContextId": 99}
                try:
                    conn.sendall(
                        _ws_build_server_frame(0x01, json.dumps(resp).encode("utf-8"), fin=True)
                    )
                except OSError:
                    break

        try:
            with _OneShotWsServer(slow_iso_handler) as srv:
                t0 = time.monotonic()
                with ks.StealthCdpSession.connect(srv.url, timeout=5.0) as cdp:
                    with self.assertRaises(TimeoutError):
                        cdp.navigate("https://example.test/slow-iso", wait_load=True, timeout=0.35)
                elapsed = time.monotonic() - t0
                stop_iso.set()
                self.assertLess(elapsed, 1.2, f"navigate ignored timeout in createIsolatedWorld ({elapsed:.2f}s)")
        finally:
            stop_iso.set()


class TestBezierTrajectory(unittest.TestCase):
    def test_monotonicity_bounds_overshoot_jitter_and_seeding(self) -> None:
        start = (50.0, 100.0)
        end = (650.0, 400.0)
        dx, dy = end[0] - start[0], end[1] - start[1]
        dist = math.hypot(dx, dy)

        # No-overshoot, zero-jitter path: projection along start->end is strictly non-decreasing.
        smooth = ks.generate_bezier_path(
            start, end, steps=30, overshoot=False, jitter=0.0, rng=random.Random(42)
        )
        self.assertEqual(len(smooth), 30)
        self.assertEqual((smooth[-1][0], smooth[-1][1]), end)
        self.assertAlmostEqual(sum(p[2] for p in smooth), 1.0, places=9)
        self.assertTrue(all(p[2] > 0 for p in smooth))
        projs = [((x - start[0]) * dx + (y - start[1]) * dy) / (dist * dist) for x, y, _ in smooth]
        for a, b in zip(projs, projs[1:]):
            self.assertGreaterEqual(b, a - 1e-9, f"non-monotonic projection: {a} -> {b}")
        # Must curve (not a degenerate straight line).
        max_perp = max(
            abs((x - start[0]) * (-dy) + (y - start[1]) * dx) / dist for x, y, _ in smooth
        )
        self.assertGreater(max_perp, 5.0)
        self.assertLess(max_perp, 160.0)

        # Overshoot + jitter path lands exactly on end, stays within tight envelope, is reproducible.
        p_a = ks.generate_bezier_path(
            start, end, steps=32, overshoot=True, jitter=1.0, rng=random.Random(99)
        )
        p_b = ks.generate_bezier_path(
            start, end, steps=32, overshoot=True, jitter=1.0, rng=random.Random(99)
        )
        p_c = ks.generate_bezier_path(
            start, end, steps=32, overshoot=True, jitter=1.0, rng=random.Random(100)
        )
        self.assertEqual(p_a, p_b)
        self.assertNotEqual(p_a, p_c)
        self.assertEqual((p_a[-1][0], p_a[-1][1]), end)
        self.assertAlmostEqual(sum(p[2] for p in p_a), 1.0, places=9)
        xs = [p[0] for p in p_a]
        ys = [p[1] for p in p_a]
        self.assertGreater(min(xs), start[0] - 180.0)
        self.assertLess(max(xs), end[0] + 180.0)
        self.assertGreater(min(ys), start[1] - 180.0)
        self.assertLess(max(ys), end[1] + 180.0)
        over_projs = [
            ((x - start[0]) * dx + (y - start[1]) * dy) / (dist * dist) for x, y, _ in p_a
        ]
        self.assertGreater(max(over_projs), 1.0, "expected mild overshoot > 1.0")
        self.assertLess(max(over_projs), 1.15, "overshoot must stay modest")

        # Zero-distance move does not divide by zero.
        zero = ks.generate_bezier_path((12.5, 34.5), (12.5, 34.5))
        self.assertEqual(zero, [(12.5, 34.5, 1.0)])


class TestKameleoClientAndPlaywrightHelper(unittest.TestCase):
    def test_rest_client_token_redaction_and_id_validation(self) -> None:
        calls: list[tuple[str, str, str | None, Any]] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                pass

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b""
                body = json.loads(raw.decode("utf-8")) if raw else None
                calls.append((self.command, self.path, self.headers.get("X-Kameleo-Token"), body))

                if self.path == "/api/health":
                    out = {"status": "ok", "debugPipe": True}
                elif self.path.startswith("/api/profiles") and self.command == "GET" and "/cookies" not in self.path:
                    out = {"profiles": [{"id": "p-1", "name": "Demo"}]}
                elif self.path == "/api/profiles" and self.command == "POST":
                    out = {"id": "p-2", "name": body["name"]}
                elif self.path == "/api/profiles/p-2/start":
                    out = {"id": "p-2", "debugTransport": "pipe"}
                elif self.path == "/api/profiles/p-2/stop":
                    out = {"id": "p-2", "state": "Terminated"}
                elif self.path == "/api/profiles/p-2/cookies" and self.command == "GET":
                    out = {"cookies": [{"name": "sid", "value": "1", "domain": "example.com"}]}
                elif self.path == "/api/profiles/p-2/cookies" and self.command == "POST":
                    out = {"added": len(body["cookies"])}
                elif self.path == "/api/profiles/p-2/cookies" and self.command == "DELETE":
                    out = {"cleared": True}
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                enc = json.dumps(out).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(enc)))
                self.end_headers()
                self.wfile.write(enc)

            do_GET = _handle
            do_POST = _handle
            do_PUT = _handle
            do_DELETE = _handle

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            secret = "kameleo_secret_token_xyz"
            client = ks.KameleoClient(
                base_url=f"http://127.0.0.1:{srv.server_port}",
                api_token=secret,
            )
            self.assertNotIn(secret, repr(client))
            self.assertTrue(client.health()["debugPipe"])
            self.assertEqual(client.list_profiles()[0]["id"], "p-1")
            self.assertEqual(client.create_profile({"name": "New"})["id"], "p-2")
            self.assertEqual(client.start_profile("p-2")["debugTransport"], "pipe")
            self.assertEqual(client.add_cookies("p-2", [{"name": "a", "domain": "x.com"}])["added"], 1)
            self.assertEqual(client.get_cookies("p-2")[0]["name"], "sid")
            self.assertTrue(client.delete_cookies("p-2")["cleared"])
            self.assertEqual(client.stop_profile("p-2")["state"], "Terminated")
            self.assertTrue(all(tok == secret for _, _, tok, _ in calls))

            for bad_id in ["../vault", "a/b", "id with space", "", "x" * 65]:
                with self.assertRaises(ValueError):
                    client.get_profile(bad_id)

            # Case-insensitive http/https scheme normalization in _ws_base()
            c_https = ks.KameleoClient(base_url="HTTPS://127.0.0.1:5050")
            self.assertEqual(c_https.cdp_ws_url("p-1"), "wss://127.0.0.1:5050/cdp/p-1")
            self.assertEqual(c_https.playwright_ws_url("p-1"), "wss://127.0.0.1:5050/playwright/p-1")
            c_http = ks.KameleoClient(base_url="Http://127.0.0.1:5050/")
            self.assertEqual(c_http.cdp_ws_url("p-1"), "ws://127.0.0.1:5050/cdp/p-1")
            c_mixed = ks.KameleoClient(base_url="hTtPs://Example.COM:8443/Api/")
            self.assertEqual(c_mixed.cdp_ws_url("p-1"), "wss://Example.COM:8443/Api/cdp/p-1")
            c_bad = ks.KameleoClient(base_url="http://127.0.0.1:5050")
            c_bad.base_url = "ftp://127.0.0.1:5050"
            with self.assertRaises(ValueError):
                c_bad.cdp_ws_url("p-1")
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2.0)

    def test_connect_firefox_playwright_sync_and_async_cleanup(self) -> None:
        fake_exe_dir = Path(tempfile.mkdtemp(prefix="kameleo_fake_exe_"))
        try:
            fake_exe = fake_exe_dir / "kameleo-engine.exe"
            fake_exe.write_bytes(b"MZ")
            launched: list[dict[str, Any]] = []

            class FakeCtx:
                def __init__(self) -> None:
                    self.pages = ["page0"]
                    self.closed = False

                def close(self) -> None:
                    self.closed = True

            class FakeFirefox:
                def launch_persistent_context(self, user_data_dir: str, **kw: Any) -> FakeCtx:
                    c = FakeCtx()
                    launched.append({"dir": Path(user_data_dir), "kw": kw, "ctx": c})
                    return c

            class FakePw:
                firefox = FakeFirefox()

            secret = "jf_super_secret_42"
            client = ks.KameleoClient("http://127.0.0.1:5055", api_token=secret)

            # Mode 1: env token + context manager
            with client.connect_firefox_playwright(FakePw(), "jf-1", engine_exe=fake_exe) as ctx:
                self.assertEqual(ctx.pages, ["page0"])
                rec = launched[-1]
                self.assertTrue(rec["dir"].is_dir())
                self.assertEqual(rec["kw"]["executable_path"], str(fake_exe))
                self.assertTrue(rec["kw"]["no_viewport"])
                self.assertEqual(
                    rec["kw"]["args"],
                    ["--pw-bridge", "ws://127.0.0.1:5055/playwright/jf-1", "--keep-open"],
                )
                self.assertEqual(rec["kw"]["env"]["KAMELEO_API_TOKEN"], secret)
                self.assertFalse(any(secret in a for a in rec["kw"]["args"]))
            self.assertTrue(launched[-1]["ctx"].closed)
            self.assertFalse(launched[-1]["dir"].exists(), "temp profile dir must be removed")

            # Mode 2: --token-file + direct .close() + --forward-close
            ctx2 = ks.connect_firefox_playwright(
                FakePw(),
                "jf-2",
                base_url="http://127.0.0.1:5055",
                api_token=secret,
                engine_exe=fake_exe,
                keep_open=False,
                use_token_file=True,
            )
            rec2 = launched[-1]
            self.assertIn("--forward-close", rec2["kw"]["args"])
            self.assertIn("--token-file", rec2["kw"]["args"])
            tf_idx = rec2["kw"]["args"].index("--token-file")
            tf_path = Path(rec2["kw"]["args"][tf_idx + 1])
            self.assertEqual(tf_path.read_text(encoding="utf-8"), secret)
            self.assertNotIn("KAMELEO_API_TOKEN", rec2["kw"]["env"])
            self.assertFalse(any(secret in a for a in rec2["kw"]["args"]))
            ctx2.close()
            self.assertFalse(tf_path.exists())
            self.assertFalse(rec2["dir"].exists())

            # Mode 3: async variant supporting `async with`
            class FakeAsyncCtx:
                def __init__(self) -> None:
                    self.closed = False

                async def close(self) -> None:
                    self.closed = True

            class FakeAsyncFirefox:
                async def launch_persistent_context(self, user_data_dir: str, **kw: Any) -> FakeAsyncCtx:
                    c = FakeAsyncCtx()
                    launched.append({"dir": Path(user_data_dir), "kw": kw, "ctx": c})
                    return c

            class FakeAsyncPw:
                firefox = FakeAsyncFirefox()

            async def _run_async() -> None:
                async with client.connect_firefox_playwright_async(
                    FakeAsyncPw(), "jf-3", engine_exe=fake_exe
                ) as actx:
                    self.assertFalse(actx.closed)
                self.assertTrue(launched[-1]["ctx"].closed)
                self.assertFalse(launched[-1]["dir"].exists())

            asyncio.run(_run_async())
        finally:
            shutil.rmtree(fake_exe_dir, ignore_errors=True)


class TestLiveChroma158StealthProbe(unittest.TestCase):
    def test_headless_chroma_158_stealth_and_trusted_input(self) -> None:
        chrome_exe = _find_chroma_158()
        if chrome_exe is None:
            self.skipTest("Chroma 158 binary not found on this machine")

        probe_html = r"""<!doctype html>
<html>
<head><meta charset="utf-8"><title>Kameleo Stealth Probe</title>
<style>
  body { margin: 0; padding: 24px; height: 2200px; font-family: sans-serif; }
  #btn { width: 160px; height: 48px; margin-bottom: 16px; display: block; }
  #inp { width: 320px; height: 36px; font-size: 16px; display: block; }
</style>
<script>
(() => {
  let prepareStackTraceTriggered = false;
  let mainWorldHookTriggered = false;
  let utilityScriptFound = false;

  // Trap 1: Error.prepareStackTrace side-channel triggered by Runtime.enable + console inspection
  const trapErr = new Error("cdp-probe");
  Object.defineProperty(trapErr, "stack", {
    configurable: true,
    get() {
      prepareStackTraceTriggered = true;
      return "";
    }
  });
  const origPrepare = Error.prepareStackTrace;
  Error.prepareStackTrace = function(err, stack) {
    prepareStackTraceTriggered = true;
    const text = String(stack || "");
    if (text.includes("UtilityScript") || text.includes("__playwright")) {
      utilityScriptFound = true;
    }
    return origPrepare ? origPrepare(err, stack) : "";
  };
  console.debug(trapErr);

  // Trap 2: Main-world DOM mutation & global probe trap
  for (const key of ["__playwright__binding__", "__pwInitScripts", "cdc_adoQpoasnfa76pfcZLmcfl_Array"]) {
    if (key in window) mainWorldHookTriggered = true;
  }
  const origDefine = Object.defineProperty;
  const checkUtility = () => {
    const own = Object.getOwnPropertyNames(window);
    if (own.some(k => k.includes("UtilityScript") || k.includes("__playwright") || k.includes("__puppeteer"))) {
      utilityScriptFound = true;
    }
    try {
      const s = String(new Error("check").stack || "");
      if (s.includes("UtilityScript")) utilityScriptFound = true;
    } catch (_) {}
  };

  window.addEventListener("DOMContentLoaded", () => {
    const mo = new MutationObserver((muts) => {
      for (const m of muts) {
        if (m.type === "childList" && (m.addedNodes.length > 0 || m.removedNodes.length > 0)) {
          mainWorldHookTriggered = true;
        }
      }
    });
    mo.observe(document.documentElement, { childList: true, subtree: true });

    const events = [];
    let clicked = false;
    let wheelTotal = 0;

    const publish = () => {
      // Do NOT trigger Error.prepareStackTrace during publish!
      const own = Object.getOwnPropertyNames(window);
      if (own.some(k => k.includes("UtilityScript") || k.includes("__playwright") || k.includes("__puppeteer"))) {
        utilityScriptFound = true;
      }
      const inp = document.getElementById("inp");
      const allTrusted = events.length > 0 && events.every(e => e.trusted === true);
      document.documentElement.dataset.probe = JSON.stringify({
        prepareStackTrace: prepareStackTraceTriggered,
        mainWorldHook: mainWorldHookTriggered,
        utilityScript: utilityScriptFound,
        clicked,
        wheelTotal,
        inputValue: inp.value,
        eventCount: events.length,
        eventTypes: Array.from(new Set(events.map(e => e.type))).sort(),
        allTrusted,
      });
    };

    const rec = (e) => {
      events.push({ type: e.type, trusted: e.isTrusted === true });
      publish();
    };
    const btn = document.getElementById("btn");
    const inp = document.getElementById("inp");
    window.addEventListener("mousemove", rec);
    btn.addEventListener("mousedown", rec);
    btn.addEventListener("mouseup", rec);
    btn.addEventListener("click", (e) => { clicked = true; rec(e); });
    window.addEventListener("wheel", (e) => { wheelTotal += e.deltaY; rec(e); }, { passive: true });
    inp.addEventListener("keydown", rec);
    inp.addEventListener("input", rec);

    // Note: restore origPrepare right before any voluntary check is NOT needed; keep trap armed!
    void origDefine;
    void checkUtility;
    publish();
  });
})();
</script>
</head>
<body>
  <button id="btn" type="button">Click Target</button>
  <input id="inp" type="text" autocomplete="off" />
</body>
</html>
""".encode("utf-8")

        redir_js_html = (
            "<!doctype html><html><head><meta charset='utf-8'><title>JS Redirect</title>"
            "<script>location.replace('/redir-dest?via=js');</script></head>"
            "<body><img src='/slow-res'></body></html>"
        ).encode("utf-8")
        redir_meta_html = (
            "<!doctype html><html><head><meta charset='utf-8'><title>Meta Redirect</title>"
            "<meta http-equiv='refresh' content='0;url=/redir-dest?via=meta'></head>"
            "<body><img src='/slow-res'></body></html>"
        ).encode("utf-8")
        redir_dest_html = (
            "<!doctype html><html><head><meta charset='utf-8'><title>Redirect Destination</title></head>"
            "<body><h1 id='done'>REDIRECT_OK</h1></body></html>"
        ).encode("utf-8")
        stop_slow = threading.Event()

        class ProbeHandler(BaseHTTPRequestHandler):
            def log_message(self, *_args: Any) -> None:
                pass

            def do_GET(self) -> None:
                if self.path == "/redir-js":
                    body = redir_js_html
                elif self.path == "/redir-meta":
                    body = redir_meta_html
                elif self.path.startswith("/redir-dest"):
                    body = redir_dest_html
                elif self.path == "/slow-res":
                    # Hold initial page before window `load` so client-side redirect commits mid-load.
                    stop_slow.wait(timeout=2.5)
                    body = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"
                    try:
                        self.send_response(200)
                        self.send_header("Content-Type", "image/gif")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    except OSError:
                        pass
                    return
                else:
                    body = probe_html
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except OSError:
                    pass

        http_srv = ThreadingHTTPServer(("127.0.0.1", 0), ProbeHandler)
        http_thread = threading.Thread(target=http_srv.serve_forever, daemon=True)
        http_thread.start()
        page_url = f"http://127.0.0.1:{http_srv.server_port}/probe"
        redir_js_url = f"http://127.0.0.1:{http_srv.server_port}/redir-js"
        redir_meta_url = f"http://127.0.0.1:{http_srv.server_port}/redir-meta"

        user_data_dir = Path(tempfile.mkdtemp(prefix="kameleo_v240_c158_"))
        job = _Win32KillOnCloseJob()
        proc: subprocess.Popen[bytes] | None = None
        ws_url_holder: list[str] = []
        ws_ready = threading.Event()
        stderr_lines: list[str] = []

        try:
            cmd = [
                str(chrome_exe),
                "--headless=new",
                "--remote-debugging-port=0",
                f"--user-data-dir={user_data_dir}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-gpu",
                "--disable-background-networking",
                "--disable-sync",
                "--window-size=1024,768",
                "about:blank",
            ]
            popen_kw: dict[str, Any] = {
                "stdin": subprocess.DEVNULL,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.PIPE,
            }
            if os.name == "nt":
                popen_kw["creationflags"] = CREATE_NO_WINDOW
            proc = subprocess.Popen(cmd, **popen_kw)
            job.assign_pid(proc.pid)

            def _drain_stderr() -> None:
                assert proc is not None and proc.stderr is not None
                pat = re.compile(r"DevTools listening on (ws://\S+)")
                for raw_line in proc.stderr:
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if len(stderr_lines) < 40:
                        stderr_lines.append(line)
                    m = pat.search(line)
                    if m and not ws_ready.is_set():
                        ws_url_holder.append(m.group(1))
                        ws_ready.set()

            t_err = threading.Thread(target=_drain_stderr, daemon=True)
            t_err.start()

            self.assertTrue(
                ws_ready.wait(timeout=15.0),
                f"Chroma 158 did not emit DevTools WS URL; stderr={stderr_lines[:10]}",
            )
            ws_url = ws_url_holder[0]

            with ks.StealthCdpSession.connect(ws_url, timeout=15.0) as cdp:
                cdp.navigate(page_url, wait_load=True, timeout=15.0)
                self.assertEqual(cdp.title(), "Kameleo Stealth Probe")

                # Execute JS strictly inside isolated world.
                iso_check = cdp.call_fn_isolated(
                    "function(tag) { return { hasBtn: !!document.querySelector(tag), inIso: true }; }",
                    "#btn",
                )
                self.assertEqual(iso_check, {"hasBtn": True, "inIso": True})

                # Also verify Runtime.enable stays blocked.
                with self.assertRaises(ks.CdpError):
                    cdp.send("Runtime.enable")

                # Perform humanized trusted interactions (ASCII + CJK).
                cdp.human_move(80, 60, steps=8, duration=0.05)
                cdp.human_click(
                    selector="#btn",
                    move_duration=0.06,
                    hover_pause=(0.01, 0.02),
                    hold_duration=(0.01, 0.02),
                )
                cdp.human_scroll(180, steps=4, min_delay=0.005, max_delay=0.01)
                cdp.human_type("Hello 123 你好", selector="#inp", min_delay=0.005, max_delay=0.015)

                # Brief settle for DOM event queue.
                time.sleep(0.08)

                # Read probe report written by page's own listener via DOM dataset (zero main-world eval!).
                report_raw = cdp.eval_isolated("document.documentElement.dataset.probe")
                self.assertIsInstance(report_raw, str)
                report = json.loads(report_raw)

                self.assertFalse(
                    report["prepareStackTrace"],
                    f"Error.prepareStackTrace was triggered! report={report}",
                )
                self.assertFalse(
                    report["mainWorldHook"],
                    f"Main-world DOM/global hook triggered! report={report}",
                )
                self.assertFalse(
                    report["utilityScript"],
                    f"UtilityScript leaked! report={report}",
                )
                self.assertTrue(report["clicked"], f"Button click missed! report={report}")
                self.assertTrue(
                    report["allTrusted"],
                    f"Non-trusted event detected! report={report}",
                )
                self.assertGreaterEqual(report["eventCount"], 10)
                for expected_ev in ("mousemove", "mousedown", "mouseup", "click", "wheel", "keydown", "input"):
                    self.assertIn(expected_ev, report["eventTypes"], f"Missing {expected_ev}: {report}")
                self.assertGreater(report["wheelTotal"], 0)
                self.assertEqual(report["inputValue"], "Hello 123 你好")

                png = cdp.screenshot(fmt="png")
                self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
                self.assertGreater(len(png), 200)

                # Regression: client-side JS location.replace() and <meta refresh> before load,
                # plus same-document #hash navigation (no loaderId) and about:blank.
                cdp.navigate(redir_js_url, wait_load=True, timeout=10.0)
                self.assertEqual(cdp.title(), "Redirect Destination")
                self.assertIn("via=js", cdp.url())

                cdp.navigate(f"{cdp.url()}#done", wait_load=True, timeout=5.0)
                self.assertTrue(cdp.url().endswith("#done"))

                cdp.navigate(redir_meta_url, wait_load=True, timeout=10.0)
                self.assertEqual(cdp.title(), "Redirect Destination")
                self.assertIn("via=meta", cdp.url())

                cdp.navigate("about:blank", wait_load=True, timeout=5.0)
                self.assertEqual(cdp.url(), "about:blank")

                self.assertNotIn("Runtime.enable", cdp.sent_methods)

                # Ask Chrome to exit cleanly before terminating our spawned PID.
                try:
                    cdp.send("Browser.close", browser_level=True, timeout=3.0)
                except Exception:
                    pass
        finally:
            if proc is not None:
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=3.0)
            job.close()
            stop_slow.set()
            http_srv.shutdown()
            http_srv.server_close()
            http_thread.join(timeout=2.0)
            for attempt in range(8):
                if not user_data_dir.exists():
                    break
                try:
                    shutil.rmtree(user_data_dir)
                except OSError:
                    time.sleep(0.1 * (attempt + 1))
            shutil.rmtree(user_data_dir, ignore_errors=True)
            self.assertFalse(
                user_data_dir.exists(), f"Failed to delete temp Chrome dir: {user_data_dir}"
            )


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
