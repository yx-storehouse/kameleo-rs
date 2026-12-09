"""Kameleo Local Rust Edition — Zero-Dependency Stealth CDP Python SDK.

Requires Python 3.10+ standard library only (zero third-party packages).
Cleanly importable from both ``sdk/python/kameleo_stealth.py`` (source repo)
and ``sdk/kameleo_stealth.py`` (portable ZIP bundle).

Key stealth invariants:
- ``StealthCdpSession`` **never** invokes ``Runtime.enable`` (hard-blocked in
  ``send()``), avoiding ``Error.prepareStackTrace`` side-channel traps and
  ``UtilityScript`` leaks into the page's main execution world.
- Evaluates scripts inside an isolated world created via
  ``Page.createIsolatedWorld(..., grantUniveralAccess=True)`` (using Chromium's
  exact historical CDP parameter spelling).
- Dispatches genuine browser-level input events (``event.isTrusted === true``)
  using cubic Bezier mouse trajectories with micro-jitter/overshoot, Gaussian
  click offsets, segmented wheel scrolling, and ASCII/Unicode split typing.
"""

from __future__ import annotations

import base64
from collections import deque
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import random
import re
import shutil
import socket
import ssl
import stat
import struct
import tempfile
import time
from typing import Any, Callable, Coroutine, Iterator, Sequence
import urllib.error
import urllib.parse
import urllib.request

__version__ = "2.4.2"

__all__ = [
    "__version__",
    "DEFAULT_BASE_URL",
    "DEFAULT_MAX_WS_MESSAGE_BYTES",
    "KameleoError",
    "KameleoApiError",
    "WebSocketError",
    "WebSocketClosedError",
    "CdpError",
    "RawWebSocket",
    "StealthCdpSession",
    "JugglerSession",
    "KameleoClient",
    "generate_bezier_path",
    "resolve_engine_exe",
    "connect_firefox_playwright",
    "connect_firefox_playwright_async",
]

DEFAULT_BASE_URL = "http://127.0.0.1:5055"
DEFAULT_MAX_WS_MESSAGE_BYTES = 64 * 1024 * 1024  # 64 MiB
_MAX_HTTP_HEADER_BYTES = 64 * 1024
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_PROFILE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SENSITIVE_HEADERS = frozenset({"x-kameleo-token", "authorization", "cookie", "proxy-authorization"})

# Printable ASCII punctuation -> (DOM code, Windows VK, unmodified char, shift)
_ASCII_PUNCT: dict[str, tuple[str, int, str, bool]] = {
    "`": ("Backquote", 0xC0, "`", False),
    "~": ("Backquote", 0xC0, "`", True),
    "!": ("Digit1", 0x31, "1", True),
    "@": ("Digit2", 0x32, "2", True),
    "#": ("Digit3", 0x33, "3", True),
    "$": ("Digit4", 0x34, "4", True),
    "%": ("Digit5", 0x35, "5", True),
    "^": ("Digit6", 0x36, "6", True),
    "&": ("Digit7", 0x37, "7", True),
    "*": ("Digit8", 0x38, "8", True),
    "(": ("Digit9", 0x39, "9", True),
    ")": ("Digit0", 0x30, "0", True),
    "-": ("Minus", 0xBD, "-", False),
    "_": ("Minus", 0xBD, "-", True),
    "=": ("Equal", 0xBB, "=", False),
    "+": ("Equal", 0xBB, "=", True),
    "[": ("BracketLeft", 0xDB, "[", False),
    "{": ("BracketLeft", 0xDB, "[", True),
    "]": ("BracketRight", 0xDD, "]", False),
    "}": ("BracketRight", 0xDD, "]", True),
    "\\": ("Backslash", 0xDC, "\\", False),
    "|": ("Backslash", 0xDC, "\\", True),
    ";": ("Semicolon", 0xBA, ";", False),
    ":": ("Semicolon", 0xBA, ";", True),
    "'": ("Quote", 0xDE, "'", False),
    '"': ("Quote", 0xDE, "'", True),
    ",": ("Comma", 0xBC, ",", False),
    "<": ("Comma", 0xBC, ",", True),
    ".": ("Period", 0xBE, ".", False),
    ">": ("Period", 0xBE, ".", True),
    "/": ("Slash", 0xBF, "/", False),
    "?": ("Slash", 0xBF, "/", True),
}

_SPECIAL_KEYS: dict[str, tuple[str, str, int, str]] = {
    "\n": ("Enter", "Enter", 13, "\r"),
    "\r": ("Enter", "Enter", 13, "\r"),
    "\t": ("Tab", "Tab", 9, ""),
    "\b": ("Backspace", "Backspace", 8, ""),
    "\x1b": ("Escape", "Escape", 27, ""),
    "\x7f": ("Delete", "Delete", 46, ""),
}

_BUTTON_MASK: dict[str, int] = {
    "none": 0,
    "left": 1,
    "right": 2,
    "middle": 4,
    "back": 8,
    "forward": 16,
}


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class KameleoError(RuntimeError):
    """Base exception for all Kameleo stealth SDK errors."""


class KameleoApiError(KameleoError):
    """Raised when the Kameleo REST API returns a non-2xx response."""

    def __init__(self, status: int, message: str, *, body: str = "", data: Any = None) -> None:
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.body = body
        self.data = data


class WebSocketError(KameleoError):
    """Raised on RFC 6455 handshake, framing, or transport errors."""


class WebSocketClosedError(WebSocketError):
    """Raised when the WebSocket connection is closed."""

    def __init__(self, code: int | None = None, reason: str = "") -> None:
        detail = f"code={code}" if code is not None else "no status code"
        if reason:
            detail += f", reason={reason!r}"
        super().__init__(f"WebSocket closed ({detail})")
        self.code = code
        self.reason = reason


class CdpError(KameleoError):
    """Raised on Chrome DevTools Protocol / Juggler RPC errors or JS exceptions."""

    def __init__(
        self,
        code: int | None,
        message: str,
        *,
        method: str | None = None,
        data: Any = None,
    ) -> None:
        prefix = f"{method}: " if method else ""
        code_part = f"[{code}] " if code is not None else ""
        super().__init__(f"{prefix}{code_part}{message}")
        self.code = code
        self.message = message
        self.method = method
        self.data = data


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _redact_url(url: str) -> str:
    """Strip query strings, fragments, and userinfo for safe repr/logs."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return "<invalid-url>"
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
    suffix = "?[REDACTED]" if parsed.query else ""
    return f"{parsed.scheme}://{netloc}{parsed.path}{suffix}"


def _check_header_safe(name: str, value: str) -> None:
    if not name or any(ord(c) <= 0x20 or c in ":\r\n\x00" for c in name):
        raise WebSocketError(f"Invalid HTTP header name: {name!r}")
    if any(c in "\r\n\x00" for c in value):
        label = name if name.lower() in _SENSITIVE_HEADERS else repr(value)
        raise WebSocketError(f"HTTP header contains forbidden CR/LF/NUL ({label})")


def _validate_profile_id(profile_id: str) -> str:
    if not isinstance(profile_id, str) or not _PROFILE_ID_RE.match(profile_id):
        raise ValueError(
            "Invalid profile_id: expected 1..=64 ASCII alphanumeric, '-' or '_' characters"
        )
    return profile_id


def _is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    low = hostname.strip().lower().strip("[]")
    if low == "localhost":
        return True
    try:
        return ipaddress.ip_address(low).is_loopback
    except ValueError:
        return False


def _format_authority(hostname: str, port: int, default_port: int, explicit_port: int | None) -> str:
    host_fmt = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    if explicit_port is not None:
        return f"{host_fmt}:{explicit_port}"
    if port != default_port:
        return f"{host_fmt}:{port}"
    return host_fmt


def _xor_mask(data: bytes, mask: bytes) -> bytes:
    """Fast RFC 6455 4-byte XOR masking implemented purely in Python stdlib."""
    n = len(data)
    if n == 0:
        return b""
    full_mask = (mask * ((n + 3) // 4))[:n]
    return (
        int.from_bytes(data, "little") ^ int.from_bytes(full_mask, "little")
    ).to_bytes(n, "little")


def _encode_call_arg(value: Any) -> dict[str, Any]:
    if isinstance(value, float):
        if math.isnan(value):
            return {"unserializableValue": "NaN"}
        if math.isinf(value):
            return {"unserializableValue": "Infinity" if value > 0 else "-Infinity"}
        if value == 0.0 and math.copysign(1.0, value) < 0:
            return {"unserializableValue": "-0"}
    return {"value": value}


def _decode_remote_object(obj: dict[str, Any], return_by_value: bool) -> Any:
    if not return_by_value:
        return obj
    if "value" in obj:
        return obj["value"]
    if "unserializableValue" in obj:
        raw = obj["unserializableValue"]
        if raw == "NaN":
            return float("nan")
        if raw == "Infinity":
            return float("inf")
        if raw == "-Infinity":
            return float("-inf")
        if raw == "-0":
            return -0.0
        if raw == "undefined":
            return None
        return raw
    if obj.get("type") == "undefined":
        return None
    if obj.get("subtype") == "null":
        return None
    return obj


def _format_exception_details(details: dict[str, Any]) -> str:
    exc = details.get("exception")
    if isinstance(exc, dict):
        desc = exc.get("description") or exc.get("value")
        if desc:
            return str(desc)
    return str(details.get("text") or "JavaScript exception")


def _is_stale_context_error(err: CdpError) -> bool:
    if err.code == -32000:
        msg = (err.message or "").lower()
        return (
            "cannot find context" in msg
            or "execution context was destroyed" in msg
            or "context with specified id" in msg
            or "unique context id not found" in msg
        )
    return False


def _remove_tree_best_effort(path: Path) -> None:
    """Remove temporary Playwright profile directory with short Windows retries."""
    for attempt in range(6):
        if not path.exists():
            return
        try:
            shutil.rmtree(path)
            return
        except OSError:
            if attempt < 5:
                time.sleep(0.05 * (attempt + 1))
    shutil.rmtree(path, ignore_errors=True)


# ---------------------------------------------------------------------------
# Pure RFC 6455 WebSocket Client (stdlib only)
# ---------------------------------------------------------------------------


class RawWebSocket:
    """Minimal, RFC 6455 compliant synchronous WebSocket client using stdlib only.

    Supports ``ws://`` and ``wss://``, IPv4/IPv6, CSPRNG 4-byte client masking,
    7/16/64-bit extended payload lengths, fragmented continuation frames,
    interleaved control frames, automatic Ping -> Pong replies, Close
    handshakes, socket timeouts, and custom headers (e.g. ``X-Kameleo-Token``
    and optional ``Origin``).
    """

    def __init__(
        self,
        url: str,
        *,
        api_token: str | None = None,
        origin: str | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 30.0,
        max_message_size: int = DEFAULT_MAX_WS_MESSAGE_BYTES,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        if any(c in "\r\n\x00" for c in url):
            raise WebSocketError("WebSocket URL contains forbidden CR/LF/NUL characters")
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("ws", "wss"):
            raise WebSocketError(f"Unsupported WebSocket scheme: {scheme!r}")
        if not parsed.hostname:
            raise WebSocketError(f"WebSocket URL missing host: {_redact_url(url)}")
        if parsed.fragment:
            raise WebSocketError("WebSocket URL must not contain a fragment")

        # Validate caller-supplied headers up front before opening any TCP socket.
        if origin is not None:
            _check_header_safe("Origin", origin)
        if api_token:
            _check_header_safe("X-Kameleo-Token", api_token.strip())
        if headers:
            for hk, hv in headers.items():
                _check_header_safe(hk, hv)

        self._url_redacted = _redact_url(url)
        self._timeout = float(timeout)
        self._max_message_size = int(max_message_size)
        self._rx_buf = bytearray()
        self._closed = False
        self._close_sent = False
        self._sock: socket.socket | None = None
        self.response_headers: dict[str, str] = {}

        default_port = 443 if scheme == "wss" else 80
        port = parsed.port if parsed.port is not None else default_port
        authority = _format_authority(parsed.hostname, port, default_port, parsed.port)
        target_path = parsed.path or "/"
        if parsed.query:
            target_path = f"{target_path}?{parsed.query}"

        raw_sock = socket.create_connection((parsed.hostname, port), timeout=self._timeout)
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

        try:
            if scheme == "wss":
                ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
                sock: socket.socket = ctx.wrap_socket(raw_sock, server_hostname=parsed.hostname)
            else:
                sock = raw_sock
            sock.settimeout(self._timeout)
            self._sock = sock
            self._handshake(
                target_path=target_path,
                authority=authority,
                api_token=api_token,
                origin=origin,
                headers=headers,
            )
        except Exception:
            self._force_close_socket()
            raise

    def __repr__(self) -> str:
        state = "closed" if self._closed else "open"
        return f"<RawWebSocket {self._url_redacted} ({state})>"

    def __enter__(self) -> RawWebSocket:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    @property
    def closed(self) -> bool:
        return self._closed

    def _force_close_socket(self) -> None:
        sock = self._sock
        self._sock = None
        self._closed = True
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def _handshake(
        self,
        *,
        target_path: str,
        authority: str,
        api_token: str | None,
        origin: str | None,
        headers: dict[str, str] | None,
    ) -> None:
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")

        hdrs: list[tuple[str, str]] = [
            ("Host", authority),
            ("Upgrade", "websocket"),
            ("Connection", "Upgrade"),
            ("Sec-WebSocket-Key", ws_key),
            ("Sec-WebSocket-Version", "13"),
        ]
        seen_lower = {k.lower() for k, _ in hdrs}

        if origin is not None:
            _check_header_safe("Origin", origin)
            hdrs.append(("Origin", origin))
            seen_lower.add("origin")

        if api_token:
            tok = api_token.strip()
            _check_header_safe("X-Kameleo-Token", tok)
            hdrs.append(("X-Kameleo-Token", tok))
            seen_lower.add("x-kameleo-token")

        if headers:
            for k, v in headers.items():
                _check_header_safe(k, v)
                low = k.lower()
                if low in seen_lower:
                    hdrs = [(ek, ev) for ek, ev in hdrs if ek.lower() != low]
                hdrs.append((k, v))
                seen_lower.add(low)

        lines = [f"GET {target_path} HTTP/1.1"]
        lines.extend(f"{k}: {v}" for k, v in hdrs)
        lines.append("")
        lines.append("")
        req_bytes = "\r\n".join(lines).encode("latin-1")
        assert self._sock is not None
        self._sock.sendall(req_bytes)

        buf = bytearray()
        deadline = time.monotonic() + self._timeout
        marker_idx = -1
        while marker_idx < 0:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"WebSocket handshake timed out ({self._url_redacted})")
            self._sock.settimeout(remaining)
            chunk = self._sock.recv(4096)
            if not chunk:
                raise WebSocketError("Server closed connection during WebSocket handshake")
            buf.extend(chunk)
            marker_idx = buf.find(b"\r\n\r\n")
            if marker_idx < 0 and len(buf) > _MAX_HTTP_HEADER_BYTES:
                raise WebSocketError("WebSocket handshake response header exceeded 64 KiB")

        header_raw = bytes(buf[:marker_idx])
        trailing = bytes(buf[marker_idx + 4 :])
        if trailing:
            # Preserve any WebSocket frame bytes sent immediately after HTTP 101.
            self._rx_buf.extend(trailing)

        header_lines = header_raw.decode("iso-8859-1").split("\r\n")
        if not header_lines:
            raise WebSocketError("Empty HTTP handshake response")
        status_parts = header_lines[0].split(" ", 2)
        if len(status_parts) < 2 or not status_parts[0].upper().startswith("HTTP/1."):
            raise WebSocketError(f"Malformed HTTP status line: {header_lines[0]!r}")
        try:
            status_code = int(status_parts[1])
        except ValueError as exc:
            raise WebSocketError(f"Invalid HTTP status code: {header_lines[0]!r}") from exc
        if status_code != 101:
            reason = status_parts[2] if len(status_parts) >= 3 else ""
            raise WebSocketError(
                f"WebSocket upgrade rejected: HTTP {status_code} {reason} ({self._url_redacted})"
            )

        resp_hdrs: dict[str, str] = {}
        for line in header_lines[1:]:
            if ":" not in line:
                continue
            k, v = line.split(":", 1)
            key = k.strip().lower()
            val = v.strip()
            resp_hdrs[key] = f"{resp_hdrs[key]}, {val}" if key in resp_hdrs else val
        self.response_headers = resp_hdrs

        if resp_hdrs.get("upgrade", "").lower() != "websocket":
            raise WebSocketError("Missing or invalid Upgrade header in 101 response")
        conn_tokens = {t.strip().lower() for t in resp_hdrs.get("connection", "").split(",")}
        if "upgrade" not in conn_tokens:
            raise WebSocketError("Missing Upgrade token in Connection header")
        accept_val = resp_hdrs.get("sec-websocket-accept", "")
        if accept_val != expected_accept:
            raise WebSocketError("Invalid Sec-WebSocket-Accept header in 101 response")

    def _read_exact(self, n: int, deadline: float | None) -> bytes:
        if n == 0:
            return b""
        sock = self._sock
        if sock is None:
            raise WebSocketClosedError(None, "socket already closed")
        while len(self._rx_buf) < n:
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("Timed out reading WebSocket frame")
                sock.settimeout(rem)
            else:
                sock.settimeout(None)
            need = n - len(self._rx_buf)
            try:
                chunk = sock.recv(max(4096, min(need, 262_144)))
            except (socket.timeout, TimeoutError) as exc:
                raise TimeoutError("Timed out reading WebSocket frame") from exc
            if not chunk:
                self._force_close_socket()
                raise WebSocketClosedError(1006, "unexpected EOF")
            self._rx_buf.extend(chunk)
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes, *, fin: bool = True) -> None:
        if self._closed or self._sock is None:
            raise WebSocketClosedError(None, "cannot send on closed WebSocket")
        n = len(payload)
        if opcode >= 0x08 and n > 125:
            raise WebSocketError("Control frame payload must be <= 125 bytes")
        if n > self._max_message_size:
            raise WebSocketError(
                f"Outbound WebSocket payload ({n} bytes) exceeds limit ({self._max_message_size})"
            )

        b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
        mask_key = os.urandom(4)
        if n <= 125:
            header = struct.pack("!BB", b0, 0x80 | n)
        elif n <= 0xFFFF:
            header = struct.pack("!BBH", b0, 0x80 | 126, n)
        else:
            header = struct.pack("!BBQ", b0, 0x80 | 127, n)

        masked = _xor_mask(payload, mask_key)
        self._sock.settimeout(self._timeout)
        try:
            self._sock.sendall(header + mask_key + masked)
        except OSError as exc:
            self._force_close_socket()
            raise WebSocketError(f"WebSocket send failed: {exc}") from exc

    def _read_frame(self, deadline: float | None) -> tuple[bool, int, bytes]:
        b0, b1 = self._read_exact(2, deadline)
        if b0 & 0x70:
            raise WebSocketError(f"Unexpected non-zero WebSocket RSV bits: 0x{b0 & 0x70:02x}")
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        masked = bool(b1 & 0x80)
        if masked:
            # RFC 6455 Section 5.1: server-to-client frames MUST NOT be masked.
            raise WebSocketError("Protocol error: server sent masked WebSocket frame")

        length = b1 & 0x7F
        if length == 126:
            (length,) = struct.unpack("!H", self._read_exact(2, deadline))
        elif length == 127:
            (length,) = struct.unpack("!Q", self._read_exact(8, deadline))
            if length & (1 << 63):
                raise WebSocketError("Protocol error: MSB set in 64-bit payload length")

        if opcode >= 0x08:
            if not fin:
                raise WebSocketError("Protocol error: fragmented control frame")
            if length > 125:
                raise WebSocketError("Protocol error: control frame payload > 125 bytes")

        if length > self._max_message_size:
            self._force_close_socket()
            raise WebSocketError(
                f"Inbound WebSocket frame ({length} bytes) exceeds limit ({self._max_message_size})"
            )

        payload = self._read_exact(length, deadline)
        return fin, opcode, payload

    def send_text(self, text: str) -> None:
        self._send_frame(0x01, text.encode("utf-8"), fin=True)

    def send_bytes(self, data: bytes) -> None:
        self._send_frame(0x02, bytes(data), fin=True)

    def send_json(self, obj: Any) -> None:
        self.send_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))

    def ping(self, payload: bytes = b"") -> None:
        self._send_frame(0x09, bytes(payload), fin=True)

    def recv(self, timeout: float | None = None) -> str | bytes:
        """Receive one complete Text (``str``) or Binary (``bytes``) message.

        Transparently handles fragmented continuation frames and interleaved
        control frames (auto-replying ``Pong`` to ``Ping``).
        """
        eff_timeout = self._timeout if timeout is None else timeout
        deadline = None if eff_timeout is None else (time.monotonic() + float(eff_timeout))

        msg_opcode: int | None = None
        chunks: list[bytes] = []
        total_len = 0

        while True:
            fin, opcode, payload = self._read_frame(deadline)

            if opcode == 0x09:  # Ping
                if not self._closed:
                    try:
                        self._send_frame(0x0A, payload, fin=True)
                    except WebSocketError:
                        pass
                continue

            if opcode == 0x0A:  # Pong
                continue

            if opcode == 0x08:  # Close
                code: int | None = None
                reason = ""
                if len(payload) == 1:
                    self._force_close_socket()
                    raise WebSocketError("Protocol error: 1-byte close frame payload")
                if len(payload) >= 2:
                    (code,) = struct.unpack("!H", payload[:2])
                    reason = payload[2:].decode("utf-8", errors="replace")
                if not self._close_sent and self._sock is not None:
                    self._close_sent = True
                    reply = struct.pack("!H", code) if code is not None else b""
                    try:
                        self._send_frame(0x08, reply, fin=True)
                    except WebSocketError:
                        pass
                self._force_close_socket()
                raise WebSocketClosedError(code, reason)

            if opcode in (0x01, 0x02):
                if msg_opcode is not None:
                    raise WebSocketError("Protocol error: new data frame while expecting continuation")
                if fin:
                    return payload.decode("utf-8") if opcode == 0x01 else payload
                msg_opcode = opcode
                chunks = [payload]
                total_len = len(payload)
                continue

            if opcode == 0x00:  # Continuation
                if msg_opcode is None:
                    raise WebSocketError("Protocol error: unexpected continuation frame")
                total_len += len(payload)
                if total_len > self._max_message_size:
                    self._force_close_socket()
                    raise WebSocketError(
                        f"Fragmented WebSocket message ({total_len} bytes) exceeds limit "
                        f"({self._max_message_size})"
                    )
                chunks.append(payload)
                if fin:
                    joined = b"".join(chunks)
                    return joined.decode("utf-8") if msg_opcode == 0x01 else joined
                continue

            raise WebSocketError(f"Unsupported WebSocket opcode: 0x{opcode:x}")

    def recv_text(self, timeout: float | None = None) -> str:
        msg = self.recv(timeout=timeout)
        if isinstance(msg, bytes):
            return msg.decode("utf-8")
        return msg

    def recv_json(self, timeout: float | None = None) -> Any:
        return json.loads(self.recv_text(timeout=timeout))

    def close(self, code: int = 1000, reason: str = "") -> None:
        if self._closed:
            return
        if not self._close_sent and self._sock is not None:
            self._close_sent = True
            raw_reason = reason.encode("utf-8")
            if len(raw_reason) > 123:
                end = 123
                while end > 0 and (raw_reason[end] & 0xC0) == 0x80:
                    end -= 1
                reason_bytes = raw_reason[:end]
            else:
                reason_bytes = raw_reason
            payload = struct.pack("!H", int(code)) + reason_bytes
            try:
                self._send_frame(0x08, payload, fin=True)
            except WebSocketError:
                pass
        self._force_close_socket()


# ---------------------------------------------------------------------------
# Humanized Cubic Bezier Trajectory Generator
# ---------------------------------------------------------------------------


def generate_bezier_path(
    start: tuple[float, float],
    end: tuple[float, float],
    *,
    steps: int | None = None,
    overshoot: bool = True,
    jitter: float = 0.8,
    rng: random.Random | None = None,
) -> list[tuple[float, float, float]]:
    """Generate a humanized cubic Bezier mouse path from ``start`` to ``end``.

    Returns a list of ``(x, y, delay_fraction)`` tuples where all
    ``delay_fraction`` values are strictly positive and sum to ``1.0``, and the
    final point lands exactly at ``end``.

    Uses a minimum-jerk (5th-order smoothstep) speed profile with randomized
    cubic control points, optional slight overshoot + correction for longer
    moves (> 40 px), and sine-windowed Gaussian micro-jitter that tapers to
    zero at both endpoints.
    """
    gen = rng if rng is not None else random.Random()
    x0, y0 = float(start[0]), float(start[1])
    x1, y1 = float(end[0]), float(end[1])
    dx = x1 - x0
    dy = y1 - y0
    dist = math.hypot(dx, dy)

    if dist < 1e-6:
        return [(x1, y1, 1.0)]

    if steps is None:
        main_steps = max(12, min(64, int(10 + dist / 18.0) + gen.randint(-2, 4)))
    else:
        main_steps = max(2, int(steps))

    do_overshoot = bool(overshoot and dist > 40.0 and main_steps >= 6)
    ux, uy = dx / dist, dy / dist
    px, py = -uy, ux  # perpendicular unit vector

    def _cubic_segment(
        ax: float,
        ay: float,
        bx: float,
        by: float,
        n_pts: int,
        curve_scale: float,
        jitter_amp: float,
    ) -> list[tuple[float, float, float]]:
        sdx, sdy = bx - ax, by - ay
        sdist = math.hypot(sdx, sdy)
        if sdist < 1e-6:
            return [(bx, by, 1.0)]
        spx, spy = -sdy / sdist, sdx / sdist
        arc_dir = gen.choice((-1.0, 1.0))
        spread = min(sdist * curve_scale, 140.0)
        off1 = arc_dir * gen.uniform(0.25, 1.0) * spread
        # Second control point usually stays on the same side with mild S-curve variation.
        off2 = arc_dir * gen.uniform(-0.35, 0.9) * spread

        t1 = gen.uniform(0.22, 0.38)
        t2 = gen.uniform(0.62, 0.82)
        c1x = ax + sdx * t1 + spx * off1
        c1y = ay + sdy * t1 + spy * off1
        c2x = ax + sdx * t2 + spx * off2
        c2y = ay + sdy * t2 + spy * off2

        pts: list[tuple[float, float, float]] = []
        for i in range(1, n_pts + 1):
            s = i / n_pts
            # Minimum-jerk easing: slow start, fast mid-flight, slow settle.
            u = s * s * s * (10.0 + s * (-15.0 + 6.0 * s))
            om = 1.0 - u
            x = (
                (om * om * om) * ax
                + 3.0 * (om * om) * u * c1x
                + 3.0 * om * (u * u) * c2x
                + (u * u * u) * bx
            )
            y = (
                (om * om * om) * ay
                + 3.0 * (om * om) * u * c1y
                + 3.0 * om * (u * u) * c2y
                + (u * u * u) * by
            )
            if i == n_pts:
                x, y = bx, by
            elif jitter_amp > 0.0:
                env = math.sin(math.pi * s)
                x += gen.gauss(0.0, jitter_amp * env)
                y += gen.gauss(0.0, jitter_amp * env)
            # Slightly longer intervals near start and end (human deceleration).
            edge_weight = 1.0 + 0.55 * (1.0 - math.sin(math.pi * s))
            w = max(0.15, edge_weight * gen.uniform(0.8, 1.25))
            pts.append((x, y, w))
        return pts

    if do_overshoot:
        corr_steps = max(3, min(8, main_steps // 5))
        primary_steps = max(4, main_steps - corr_steps)
        over_dist = min(18.0, dist * gen.uniform(0.02, 0.06))
        lat_drift = gen.uniform(-over_dist * 0.35, over_dist * 0.35)
        ox = x1 + ux * over_dist + px * lat_drift
        oy = y1 + uy * over_dist + py * lat_drift
        raw_pts = _cubic_segment(
            x0, y0, ox, oy, primary_steps, curve_scale=0.18, jitter_amp=max(0.0, jitter)
        )
        raw_pts.extend(
            _cubic_segment(
                ox, oy, x1, y1, corr_steps, curve_scale=0.08, jitter_amp=max(0.0, jitter) * 0.35
            )
        )
    else:
        raw_pts = _cubic_segment(
            x0, y0, x1, y1, main_steps, curve_scale=0.16, jitter_amp=max(0.0, jitter)
        )

    total_w = sum(w for _, _, w in raw_pts)
    norm_pts = [(x, y, w / total_w) for x, y, w in raw_pts]
    # Guarantee exact final landing coordinate.
    last_w = norm_pts[-1][2]
    norm_pts[-1] = (x1, y1, last_w)
    return norm_pts


def _ascii_key_params(ch: str) -> tuple[str, str, int, str, int]:
    """Return ``(key, code, vk, unmodified_text, modifiers)`` for printable ASCII."""
    if ch == " ":
        return (" ", "Space", 0x20, " ", 0)
    if "a" <= ch <= "z":
        up = ch.upper()
        return (ch, f"Key{up}", ord(up), ch, 0)
    if "A" <= ch <= "Z":
        return (ch, f"Key{ch}", ord(ch), ch.lower(), 8)
    if "0" <= ch <= "9":
        return (ch, f"Digit{ch}", ord(ch), ch, 0)
    if ch in _ASCII_PUNCT:
        code, vk, unmod, shift = _ASCII_PUNCT[ch]
        return (ch, code, vk, unmod, 8 if shift else 0)
    return (ch, "", ord(ch), ch, 0)


# ---------------------------------------------------------------------------
# Stealth CDP Session (ZERO Runtime.enable!)
# ---------------------------------------------------------------------------


class StealthCdpSession:
    """Chrome DevTools Protocol session that **never** calls ``Runtime.enable``.

    Evaluates JavaScript inside an isolated V8 world obtained via
    ``Page.createIsolatedWorld(..., grantUniveralAccess=True)`` and executes
    trusted browser-level input via ``Input.dispatchMouseEvent``,
    ``Input.dispatchKeyEvent``, and ``Input.insertText``.
    """

    def __init__(
        self,
        ws: RawWebSocket,
        *,
        session_id: str | None = None,
        world_name: str = "",
        timeout: float = 30.0,
        owns_ws: bool = True,
        auto_attach: bool = False,
        target_id: str | None = None,
        rng: random.Random | None = None,
    ) -> None:
        self.ws = ws
        self.session_id: str | None = session_id
        self.target_id: str | None = target_id
        self.world_name = world_name
        self.timeout = float(timeout)
        self._owns_ws = owns_ws
        self._next_id = 1
        self._events: deque[dict[str, Any]] = deque(maxlen=2048)
        self._main_frame_id: str | None = None
        self._last_loader_id: str | None = None
        self._isolated_contexts: dict[str, int] = {}
        self._mouse_x = 0.0
        self._mouse_y = 0.0
        self._rng = rng if rng is not None else random.Random()
        self.sent_methods: list[str] = []

        if auto_attach and self.session_id is None:
            self.attach_page(target_id=target_id)

    def __enter__(self) -> StealthCdpSession:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    @classmethod
    def connect(
        cls,
        ws_url: str,
        *,
        api_token: str | None = None,
        headers: dict[str, str] | None = None,
        origin: str | None = None,
        target_id: str | None = None,
        world_name: str = "",
        timeout: float = 30.0,
        auto_attach: bool | None = None,
        max_message_size: int = DEFAULT_MAX_WS_MESSAGE_BYTES,
    ) -> StealthCdpSession:
        """Connect to a Kameleo gateway ``/cdp/{id}`` or Chromium DevTools WS URL."""
        path = urllib.parse.urlsplit(ws_url).path
        is_target_socket = "/devtools/page/" in path or "/devtools/worker/" in path
        should_attach = (not is_target_socket) if auto_attach is None else bool(auto_attach)
        ws = RawWebSocket(
            ws_url,
            api_token=api_token,
            origin=origin,
            headers=headers,
            timeout=timeout,
            max_message_size=max_message_size,
        )
        try:
            return cls(
                ws,
                world_name=world_name,
                timeout=timeout,
                owns_ws=True,
                auto_attach=should_attach,
                target_id=target_id,
            )
        except Exception:
            ws.close()
            raise

    @classmethod
    def from_env(
        cls,
        *,
        target_id: str | None = None,
        world_name: str = "",
        timeout: float = 30.0,
    ) -> StealthCdpSession:
        """Connect using ``KAMELEO_CDP_WS_URL`` and ``KAMELEO_API_TOKEN`` env vars."""
        ws_url = os.environ.get("KAMELEO_CDP_WS_URL", "").strip()
        if not ws_url:
            base = os.environ.get("KAMELEO_BASE_URL", DEFAULT_BASE_URL).strip()
            pid = os.environ.get("KAMELEO_PROFILE_ID", "").strip()
            if not pid:
                raise KameleoError(
                    "Set KAMELEO_CDP_WS_URL (or KAMELEO_BASE_URL + KAMELEO_PROFILE_ID)"
                )
            ws_url = KameleoClient(base_url=base).cdp_ws_url(pid)
        token = os.environ.get("KAMELEO_API_TOKEN") or None
        return cls.connect(
            ws_url,
            api_token=token,
            target_id=target_id,
            world_name=world_name,
            timeout=timeout,
        )

    def close(self) -> None:
        self._isolated_contexts.clear()
        self._main_frame_id = None
        self._last_loader_id = None
        if self._owns_ws:
            self.ws.close()

    def invalidate_isolated_world(self, frame_id: str | None = None) -> None:
        if frame_id is None:
            self._isolated_contexts.clear()
            self._main_frame_id = None
        else:
            self._isolated_contexts.pop(frame_id, None)

    def _record_event(self, msg: dict[str, Any]) -> None:
        self._events.append(msg)
        ev_session = msg.get("sessionId")
        if self.session_id is not None and ev_session not in (None, self.session_id):
            return
        method = msg.get("method")
        params = msg.get("params") or {}
        if method == "Page.frameNavigated":
            frame = params.get("frame") or {}
            fid = frame.get("id")
            if not frame.get("parentId"):
                self._isolated_contexts.clear()
                if isinstance(fid, str) and fid:
                    self._main_frame_id = fid
                lid = frame.get("loaderId")
                if isinstance(lid, str) and lid:
                    self._last_loader_id = lid
            elif isinstance(fid, str):
                self._isolated_contexts.pop(fid, None)
        elif method in ("Page.documentOpened", "Page.frameDetached"):
            fid = (params.get("frame") or {}).get("id") or params.get("frameId")
            if isinstance(fid, str):
                self._isolated_contexts.pop(fid, None)
        elif method == "Target.detachedFromTarget":
            if params.get("sessionId") == self.session_id:
                self.session_id = None
                self._last_loader_id = None
                self.invalidate_isolated_world()

    def send(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        session_id: str | None = None,
        browser_level: bool = False,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Send a CDP command and await its matching response.

        Hard-blocks ``Runtime.enable`` to preserve the zero-leak stealth invariant.
        """
        if method == "Runtime.enable":
            raise CdpError(
                None,
                "Runtime.enable is blocked by StealthCdpSession to avoid "
                "Error.prepareStackTrace and execution-context leak detection",
                method=method,
            )

        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"id": req_id, "method": method}
        if params:
            payload["params"] = params

        if not browser_level:
            eff_sid = self.session_id if session_id is None else session_id
            if eff_sid:
                payload["sessionId"] = eff_sid

        self.sent_methods.append(method)
        self.ws.send_json(payload)

        eff_timeout = self.timeout if timeout is None else float(timeout)
        deadline = time.monotonic() + eff_timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"Timed out waiting for CDP response to {method} (id={req_id})")
            msg = self.ws.recv_json(timeout=rem)
            if not isinstance(msg, dict):
                continue
            if "id" in msg and msg["id"] == req_id:
                if "error" in msg and msg["error"] is not None:
                    err = msg["error"]
                    raise CdpError(
                        err.get("code"),
                        str(err.get("message", "Unknown CDP error")),
                        method=method,
                        data=err.get("data"),
                    )
                res = msg.get("result")
                return res if isinstance(res, dict) else {}
            if "method" in msg:
                self._record_event(msg)

    def drain_events(self) -> list[dict[str, Any]]:
        out = list(self._events)
        self._events.clear()
        return out

    def wait_for_event(
        self,
        method: str,
        *,
        predicate: Callable[[dict[str, Any]], bool] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        for idx, ev in enumerate(self._events):
            if ev.get("method") == method and (predicate is None or predicate(ev)):
                del self._events[idx]
                return ev

        eff_timeout = self.timeout if timeout is None else float(timeout)
        deadline = time.monotonic() + eff_timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"Timed out waiting for CDP event {method}")
            msg = self.ws.recv_json(timeout=rem)
            if not isinstance(msg, dict) or "method" not in msg:
                continue
            if msg.get("method") == method and (predicate is None or predicate(msg)):
                # Still apply invalidation side-effects without leaving duplicate in queue.
                self._record_event(msg)
                if self._events and self._events[-1] is msg:
                    self._events.pop()
                return msg
            self._record_event(msg)

    def get_targets(self) -> list[dict[str, Any]]:
        res = self.send("Target.getTargets", browser_level=True)
        infos = res.get("targetInfos")
        return list(infos) if isinstance(infos, list) else []

    def attach_page(self, target_id: str | None = None, *, create_if_missing: bool = True) -> str:
        """Attach to a ``page`` target using flattened CDP sessions."""
        chosen = target_id
        if chosen is None:
            targets = self.get_targets()
            pages = [t for t in targets if t.get("type") == "page" and t.get("targetId")]
            # Prefer a regular non-devtools page target when multiple exist.
            preferred = [
                t for t in pages if not str(t.get("url", "")).startswith("devtools://")
            ]
            pool = preferred or pages
            if pool:
                chosen = str(pool[0]["targetId"])
            elif create_if_missing:
                created = self.send(
                    "Target.createTarget", {"url": "about:blank"}, browser_level=True
                )
                chosen = str(created["targetId"])
            else:
                raise KameleoError("No attachable page target found")

        attached = self.send(
            "Target.attachToTarget",
            {"targetId": chosen, "flatten": True},
            browser_level=True,
        )
        sid = attached.get("sessionId")
        if not isinstance(sid, str) or not sid:
            raise KameleoError("Target.attachToTarget did not return a sessionId")
        self.target_id = chosen
        self.session_id = sid
        self._last_loader_id = None
        self.invalidate_isolated_world()
        return sid

    def get_main_frame_id(
        self, *, refresh: bool = False, timeout: float | None = None
    ) -> str:
        if not refresh and self._main_frame_id:
            return self._main_frame_id
        tree = self.send("Page.getFrameTree", timeout=timeout)
        frame = (tree.get("frameTree") or {}).get("frame") or {}
        fid = frame.get("id")
        if not isinstance(fid, str) or not fid:
            raise KameleoError("Page.getFrameTree returned no main frame id")
        self._main_frame_id = fid
        lid = frame.get("loaderId")
        if isinstance(lid, str) and lid:
            self._last_loader_id = lid
        return fid

    def ensure_isolated_world(
        self,
        frame_id: str | None = None,
        *,
        refresh: bool = False,
        timeout: float | None = None,
    ) -> int:
        """Return (or create) an isolated V8 executionContextId for ``frame_id``.

        Uses Chromium's exact historical parameter spelling
        ``grantUniveralAccess=True`` (without the ``s``).
        """
        deadline = None if timeout is None else time.monotonic() + float(timeout)

        def _rem() -> float | None:
            if deadline is None:
                return None
            r = deadline - time.monotonic()
            if r <= 0:
                raise TimeoutError("Timed out creating isolated execution world")
            return r

        fid = frame_id or self.get_main_frame_id(refresh=refresh, timeout=_rem())
        if not refresh and fid in self._isolated_contexts:
            return self._isolated_contexts[fid]
        res = self.send(
            "Page.createIsolatedWorld",
            {
                "frameId": fid,
                "worldName": self.world_name,
                "grantUniveralAccess": True,
            },
            timeout=_rem(),
        )
        ctx_id = res.get("executionContextId")
        if not isinstance(ctx_id, int):
            raise KameleoError("Page.createIsolatedWorld did not return executionContextId")
        self._isolated_contexts[fid] = ctx_id
        return ctx_id

    def eval_isolated(
        self,
        expression: str,
        *,
        await_promise: bool = True,
        return_by_value: bool = True,
        frame_id: str | None = None,
        timeout: float | None = None,
    ) -> Any:
        """Evaluate ``expression`` inside an isolated world (zero ``Runtime.enable``)."""
        deadline = None if timeout is None else time.monotonic() + float(timeout)

        def _rem() -> float | None:
            if deadline is None:
                return None
            r = deadline - time.monotonic()
            if r <= 0:
                raise TimeoutError("Timed out evaluating isolated expression")
            return r

        for attempt in range(2):
            ctx_id = self.ensure_isolated_world(
                frame_id=frame_id, refresh=(attempt > 0), timeout=_rem()
            )
            try:
                res = self.send(
                    "Runtime.evaluate",
                    {
                        "expression": expression,
                        "contextId": ctx_id,
                        "awaitPromise": bool(await_promise),
                        "returnByValue": bool(return_by_value),
                    },
                    timeout=_rem(),
                )
            except CdpError as exc:
                if attempt == 0 and _is_stale_context_error(exc):
                    self.invalidate_isolated_world(frame_id)
                    continue
                raise
            if "exceptionDetails" in res and res["exceptionDetails"]:
                raise CdpError(
                    None,
                    _format_exception_details(res["exceptionDetails"]),
                    method="Runtime.evaluate",
                    data=res["exceptionDetails"],
                )
            return _decode_remote_object(res.get("result") or {}, return_by_value)
        raise KameleoError("Unreachable isolated evaluation retry failure")

    def call_fn_isolated(
        self,
        fn_decl: str,
        *args: Any,
        await_promise: bool = True,
        return_by_value: bool = True,
        frame_id: str | None = None,
        timeout: float | None = None,
    ) -> Any:
        """Invoke a JS function declaration in the isolated world with safe JSON args."""
        encoded_args = [_encode_call_arg(a) for a in args]
        deadline = None if timeout is None else time.monotonic() + float(timeout)

        def _rem() -> float | None:
            if deadline is None:
                return None
            r = deadline - time.monotonic()
            if r <= 0:
                raise TimeoutError("Timed out invoking isolated function")
            return r

        for attempt in range(2):
            ctx_id = self.ensure_isolated_world(
                frame_id=frame_id, refresh=(attempt > 0), timeout=_rem()
            )
            object_id: str | None = None
            try:
                anchor = self.send(
                    "Runtime.evaluate",
                    {
                        "expression": "({})",
                        "contextId": ctx_id,
                        "returnByValue": False,
                    },
                    timeout=_rem(),
                )
                object_id = (anchor.get("result") or {}).get("objectId")
                if not isinstance(object_id, str) or not object_id:
                    raise KameleoError("Failed to allocate isolated anchor object")
                res = self.send(
                    "Runtime.callFunctionOn",
                    {
                        "functionDeclaration": fn_decl,
                        "objectId": object_id,
                        "arguments": encoded_args,
                        "awaitPromise": bool(await_promise),
                        "returnByValue": bool(return_by_value),
                    },
                    timeout=_rem(),
                )
            except CdpError as exc:
                if attempt == 0 and _is_stale_context_error(exc):
                    self.invalidate_isolated_world(frame_id)
                    continue
                raise
            finally:
                if object_id is not None:
                    try:
                        self.send("Runtime.releaseObject", {"objectId": object_id}, timeout=2.0)
                    except (CdpError, WebSocketError, TimeoutError):
                        pass

            if "exceptionDetails" in res and res["exceptionDetails"]:
                raise CdpError(
                    None,
                    _format_exception_details(res["exceptionDetails"]),
                    method="Runtime.callFunctionOn",
                    data=res["exceptionDetails"],
                )
            return _decode_remote_object(res.get("result") or {}, return_by_value)
        raise KameleoError("Unreachable isolated callFunctionOn retry failure")

    def eval_main_unsafe(
        self,
        expression: str,
        *,
        await_promise: bool = True,
        return_by_value: bool = True,
        timeout: float | None = None,
    ) -> Any:
        """Explicit opt-in evaluation in the page's main world (still no ``Runtime.enable``)."""
        res = self.send(
            "Runtime.evaluate",
            {
                "expression": expression,
                "awaitPromise": bool(await_promise),
                "returnByValue": bool(return_by_value),
            },
            timeout=timeout,
        )
        if "exceptionDetails" in res and res["exceptionDetails"]:
            raise CdpError(
                None,
                _format_exception_details(res["exceptionDetails"]),
                method="Runtime.evaluate",
                data=res["exceptionDetails"],
            )
        return _decode_remote_object(res.get("result") or {}, return_by_value)

    def navigate(
        self,
        url: str,
        *,
        wait_load: bool = True,
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        """Navigate the attached page target and invalidate cached isolated worlds."""
        deadline = time.monotonic() + float(timeout)
        self.invalidate_isolated_world()

        prev_loader: str | None = self._last_loader_id
        if wait_load:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"Timed out waiting for page load: {_redact_url(url)}")
            try:
                pre_tree = self.send("Page.getFrameTree", timeout=rem)
                pre_frame = (pre_tree.get("frameTree") or {}).get("frame") or {}
                raw_prev = pre_frame.get("loaderId")
                if isinstance(raw_prev, str) and raw_prev:
                    prev_loader = raw_prev
                    self._last_loader_id = raw_prev
                elif prev_loader is None:
                    prev_loader = ""
            except CdpError:
                # Keep previously observed `_last_loader_id` (or None if never observed).
                pass
            except TimeoutError as exc:
                raise TimeoutError(f"Timed out waiting for page load: {_redact_url(url)}") from exc

        nav_rem = deadline - time.monotonic()
        if nav_rem <= 0:
            raise TimeoutError(f"Timed out waiting for page load: {_redact_url(url)}")
        try:
            res = self.send("Page.navigate", {"url": url}, timeout=nav_rem)
        except TimeoutError as exc:
            raise TimeoutError(f"Timed out waiting for page load: {_redact_url(url)}") from exc
        err_text = res.get("errorText")
        if err_text:
            raise CdpError(None, f"Navigation failed: {err_text}", method="Page.navigate")

        target_loader = res.get("loaderId")
        has_target_loader = isinstance(target_loader, str) and bool(target_loader)
        nav_frame = res.get("frameId")
        if isinstance(nav_frame, str) and nav_frame:
            self._main_frame_id = nav_frame

        if not wait_load:
            self._last_loader_id = None
            return res

        committed = not has_target_loader
        last_loader: str | None = None
        first_other_loader: str | None = None
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"Timed out waiting for page load: {_redact_url(url)}")
            try:
                cur_loader: str | None = None
                if has_target_loader:
                    tree = self.send("Page.getFrameTree", timeout=rem)
                    frame = (tree.get("frameTree") or {}).get("frame") or {}
                    raw_cur = frame.get("loaderId")
                    if isinstance(raw_cur, str) and raw_cur:
                        cur_loader = raw_cur
                        self._last_loader_id = cur_loader
                    if not cur_loader:
                        # Transient empty loaderId during frame/process swap: keep polling.
                        time.sleep(0.03)
                        continue
                    if cur_loader == target_loader:
                        committed = True
                    elif prev_loader is not None and cur_loader != prev_loader:
                        # Client-side redirect (location.replace / <meta refresh>) replaced
                        # target_loader with a fresh document loader distinct from prev_loader.
                        committed = True
                    elif prev_loader is None and not committed:
                        if first_other_loader is None:
                            first_other_loader = cur_loader
                        elif cur_loader != first_other_loader:
                            committed = True
                    if not committed:
                        # Wait for the new document loader to commit.
                        time.sleep(0.03)
                        continue
                    if last_loader is not None and cur_loader != last_loader:
                        self.invalidate_isolated_world()
                    last_loader = cur_loader
                # Evaluate readiness in isolated world (invalidated on loader transition).
                rem_eval = deadline - time.monotonic()
                if rem_eval <= 0:
                    raise TimeoutError(f"Timed out waiting for page load: {_redact_url(url)}")
                state = self.eval_isolated(
                    "document.readyState",
                    await_promise=False,
                    timeout=rem_eval,
                )
                if state == "complete":
                    if has_target_loader and cur_loader:
                        rem_chk = deadline - time.monotonic()
                        if rem_chk > 0:
                            tree2 = self.send("Page.getFrameTree", timeout=rem_chk)
                            frame2 = (tree2.get("frameTree") or {}).get("frame") or {}
                            cur_loader2 = frame2.get("loaderId")
                            if not isinstance(cur_loader2, str) or not cur_loader2:
                                self.invalidate_isolated_world()
                                time.sleep(0.03)
                                continue
                            self._last_loader_id = cur_loader2
                            if cur_loader2 != cur_loader:
                                last_loader = cur_loader2
                                self.invalidate_isolated_world()
                                time.sleep(0.03)
                                continue
                    self.invalidate_isolated_world()
                    break
            except TimeoutError as exc:
                raise TimeoutError(f"Timed out waiting for page load: {_redact_url(url)}") from exc
            except CdpError:
                self.invalidate_isolated_world()
            time.sleep(0.04)
        return res

    def title(self) -> str:
        val = self.eval_isolated("document.title", await_promise=False)
        return "" if val is None else str(val)

    def url(self) -> str:
        val = self.eval_isolated("location.href", await_promise=False)
        return "" if val is None else str(val)

    def html(self) -> str:
        val = self.eval_isolated(
            "document.documentElement ? document.documentElement.outerHTML : ''",
            await_promise=False,
        )
        return "" if val is None else str(val)

    def query_rect(self, selector: str, *, scroll_into_view: bool = False) -> dict[str, float] | None:
        """Return viewport bounding box of ``selector`` via isolated ``callFunctionOn``."""
        fn = (
            "function(sel, doScroll) {"
            "  const el = document.querySelector(sel);"
            "  if (!el) return null;"
            "  const box = () => {"
            "    const r = el.getBoundingClientRect();"
            "    if (!r || (r.width <= 0 && r.height <= 0)) return null;"
            "    return {"
            "      x: r.x, y: r.y, width: r.width, height: r.height,"
            "      left: r.left, top: r.top, right: r.right, bottom: r.bottom,"
            "      cx: r.left + r.width / 2, cy: r.top + r.height / 2"
            "    };"
            "  };"
            "  if (doScroll && el.scrollIntoView) {"
            "    const prevX = window.scrollX, prevY = window.scrollY;"
            "    el.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'});"
            "    if ((window.scrollX !== prevX || window.scrollY !== prevY) && typeof requestAnimationFrame === 'function') {"
            "      return new Promise(res => requestAnimationFrame(() => requestAnimationFrame(() => res(box()))));"
            "    }"
            "  }"
            "  return box();"
            "}"
        )
        res = self.call_fn_isolated(
            fn, selector, bool(scroll_into_view), await_promise=bool(scroll_into_view)
        )
        return res if isinstance(res, dict) else None

    def screenshot(
        self,
        fmt: str = "png",
        *,
        quality: int | None = None,
        full_page: bool = False,
        clip: dict[str, Any] | None = None,
        from_surface: bool = True,
    ) -> bytes:
        """Capture a screenshot via ``Page.captureScreenshot`` and return raw bytes."""
        fmt_low = fmt.lower()
        if fmt_low not in ("png", "jpeg", "webp"):
            raise ValueError(f"Unsupported screenshot format: {fmt!r}")
        params: dict[str, Any] = {
            "format": fmt_low,
            "fromSurface": bool(from_surface),
        }
        if quality is not None and fmt_low in ("jpeg", "webp"):
            params["quality"] = max(0, min(100, int(quality)))
        if clip is not None:
            params["clip"] = clip
        if full_page:
            params["captureBeyondViewport"] = True
            if clip is None:
                metrics = self.send("Page.getLayoutMetrics")
                content = metrics.get("cssContentSize") or metrics.get("contentSize") or {}
                w = float(content.get("width", 0))
                h = float(content.get("height", 0))
                if w > 0 and h > 0:
                    params["clip"] = {"x": 0, "y": 0, "width": w, "height": h, "scale": 1}
        res = self.send("Page.captureScreenshot", params)
        data_b64 = res.get("data")
        if not isinstance(data_b64, str):
            raise KameleoError("Page.captureScreenshot returned no image data")
        return base64.b64decode(data_b64)

    # -- Humanized browser-level CDP input (event.isTrusted === true) --------

    def human_move(
        self,
        x: float,
        y: float,
        *,
        steps: int | None = None,
        duration: float | None = None,
        overshoot: bool = True,
        jitter: float = 0.8,
    ) -> list[tuple[float, float]]:
        """Move the mouse along a humanized cubic Bezier trajectory."""
        tx, ty = float(x), float(y)
        dist = math.hypot(tx - self._mouse_x, ty - self._mouse_y)
        if duration is None:
            total_dur = max(0.08, min(0.85, 0.10 + dist / 1400.0)) if dist > 1e-6 else 0.0
        else:
            total_dur = max(0.0, float(duration))

        path = generate_bezier_path(
            (self._mouse_x, self._mouse_y),
            (tx, ty),
            steps=steps,
            overshoot=overshoot,
            jitter=jitter,
            rng=self._rng,
        )
        visited: list[tuple[float, float]] = []
        for px, py, frac in path:
            self.send(
                "Input.dispatchMouseEvent",
                {
                    "type": "mouseMoved",
                    "x": round(px, 2),
                    "y": round(py, 2),
                    "pointerType": "mouse",
                },
            )
            visited.append((px, py))
            if total_dur > 0.0:
                time.sleep(total_dur * frac)
        self._mouse_x = tx
        self._mouse_y = ty
        return visited

    def human_click(
        self,
        x: float | None = None,
        y: float | None = None,
        *,
        selector: str | None = None,
        button: str = "left",
        click_count: int = 1,
        move_duration: float | None = None,
        hover_pause: tuple[float, float] = (0.03, 0.10),
        hold_duration: tuple[float, float] = (0.035, 0.11),
    ) -> tuple[float, float]:
        """Move to ``selector`` (Gaussian interior offset) or ``(x, y)`` and click."""
        if selector is not None:
            rect = self.query_rect(selector, scroll_into_view=True)
            if rect is None:
                raise KameleoError(f"Element not found or has zero bounding box: {selector!r}")
            w = float(rect["width"])
            h = float(rect["height"])
            left = float(rect["left"])
            top = float(rect["top"])
            rx = self._rng.gauss(0.5, 0.16)
            ry = self._rng.gauss(0.5, 0.16)
            rx = max(0.15, min(0.85, rx))
            ry = max(0.15, min(0.85, ry))
            tx = left + w * rx
            ty = top + h * ry
        elif x is not None and y is not None:
            tx, ty = float(x), float(y)
        else:
            raise ValueError("Provide either selector=... or both x and y coordinates")

        btn_low = button.lower()
        if btn_low not in _BUTTON_MASK:
            raise ValueError(f"Unsupported mouse button: {button!r}")
        mask = _BUTTON_MASK[btn_low]

        self.human_move(tx, ty, duration=move_duration)
        if hover_pause[1] > 0:
            time.sleep(self._rng.uniform(max(0.0, hover_pause[0]), hover_pause[1]))

        rx_out, ry_out = round(tx, 2), round(ty, 2)
        for n in range(1, max(1, int(click_count)) + 1):
            self.send(
                "Input.dispatchMouseEvent",
                {
                    "type": "mousePressed",
                    "x": rx_out,
                    "y": ry_out,
                    "button": btn_low,
                    "buttons": mask,
                    "clickCount": n,
                    "pointerType": "mouse",
                },
            )
            if hold_duration[1] > 0:
                time.sleep(self._rng.uniform(max(0.0, hold_duration[0]), hold_duration[1]))
            self.send(
                "Input.dispatchMouseEvent",
                {
                    "type": "mouseReleased",
                    "x": rx_out,
                    "y": ry_out,
                    "button": btn_low,
                    "buttons": 0,
                    "clickCount": n,
                    "pointerType": "mouse",
                },
            )
            if n < click_count and hold_duration[1] > 0:
                time.sleep(self._rng.uniform(0.03, 0.09))
        return (rx_out, ry_out)

    def human_scroll(
        self,
        delta_y: float,
        delta_x: float = 0.0,
        *,
        steps: int = 8,
        x: float | None = None,
        y: float | None = None,
        min_delay: float = 0.015,
        max_delay: float = 0.045,
    ) -> None:
        """Scroll smoothly via segmented ``Input.dispatchMouseEvent(mouseWheel)``."""
        n = max(1, int(steps))
        sx = self._mouse_x if x is None else float(x)
        sy = self._mouse_y if y is None else float(y)
        weights = [
            max(0.1, math.sin(math.pi * (i + 0.5) / n) * self._rng.uniform(0.8, 1.25))
            for i in range(n)
        ]
        w_sum = sum(weights)
        rem_x = float(delta_x)
        rem_y = float(delta_y)
        for i, w in enumerate(weights):
            if i == n - 1:
                step_x, step_y = rem_x, rem_y
            else:
                step_x = round(float(delta_x) * (w / w_sum), 2)
                step_y = round(float(delta_y) * (w / w_sum), 2)
                rem_x -= step_x
                rem_y -= step_y
            self.send(
                "Input.dispatchMouseEvent",
                {
                    "type": "mouseWheel",
                    "x": round(sx, 2),
                    "y": round(sy, 2),
                    "deltaX": round(step_x, 4),
                    "deltaY": round(step_y, 4),
                    "pointerType": "mouse",
                },
            )
            if i < n - 1 and max_delay > 0:
                time.sleep(self._rng.uniform(max(0.0, min_delay), max_delay))

    def human_type(
        self,
        text: str,
        *,
        selector: str | None = None,
        min_delay: float = 0.04,
        max_delay: float = 0.14,
    ) -> None:
        """Type ``text`` with humanized cadence.

        - Printable ASCII and control keys (Enter/Tab/Backspace/Escape/Delete)
          use ``Input.dispatchKeyEvent`` (``keyDown`` / ``keyUp``).
        - Non-ASCII Unicode / CJK / emoji characters use ``Input.insertText``.
        All generated DOM input events carry ``event.isTrusted === true``.
        """
        if selector is not None:
            self.human_click(selector=selector)

        lo = max(0.0, float(min_delay))
        hi = max(lo, float(max_delay))
        normalized = text.replace("\r\n", "\n")

        for idx, ch in enumerate(normalized):
            codepoint = ord(ch)
            if ch in _SPECIAL_KEYS:
                key, code, vk, key_text = _SPECIAL_KEYS[ch]
                down_params: dict[str, Any] = {
                    "type": "keyDown" if key_text else "rawKeyDown",
                    "key": key,
                    "code": code,
                    "windowsVirtualKeyCode": vk,
                    "nativeVirtualKeyCode": vk,
                }
                if key_text:
                    down_params["text"] = key_text
                    down_params["unmodifiedText"] = key_text
                self.send("Input.dispatchKeyEvent", down_params)
                if hi > 0:
                    time.sleep(self._rng.uniform(0.0, min(0.03, hi * 0.35)))
                self.send(
                    "Input.dispatchKeyEvent",
                    {
                        "type": "keyUp",
                        "key": key,
                        "code": code,
                        "windowsVirtualKeyCode": vk,
                        "nativeVirtualKeyCode": vk,
                    },
                )
            elif 0x20 <= codepoint <= 0x7E:
                key, code, vk, unmod, mods = _ascii_key_params(ch)
                down_params = {
                    "type": "keyDown",
                    "key": key,
                    "text": ch,
                    "unmodifiedText": unmod,
                    "windowsVirtualKeyCode": vk,
                    "nativeVirtualKeyCode": vk,
                    "modifiers": mods,
                }
                if code:
                    down_params["code"] = code
                self.send("Input.dispatchKeyEvent", down_params)
                if hi > 0:
                    time.sleep(self._rng.uniform(0.0, min(0.028, hi * 0.3)))
                up_params: dict[str, Any] = {
                    "type": "keyUp",
                    "key": key,
                    "windowsVirtualKeyCode": vk,
                    "nativeVirtualKeyCode": vk,
                    "modifiers": mods,
                }
                if code:
                    up_params["code"] = code
                self.send("Input.dispatchKeyEvent", up_params)
            else:
                # Non-ASCII Unicode / CJK / emoji -> trusted Input.insertText.
                self.send("Input.insertText", {"text": ch})

            if idx + 1 < len(normalized) and hi > 0:
                delay = self._rng.uniform(lo, hi)
                if ch in " .,;!?，。；！？\n":
                    delay += self._rng.uniform(0.0, min(0.08, hi * 0.5))
                time.sleep(delay)


# ---------------------------------------------------------------------------
# Minimal Juggler (Junglefox) JSON-RPC Session
# ---------------------------------------------------------------------------


class JugglerSession:
    """Lightweight synchronous JSON-RPC session for Junglefox Juggler gateways."""

    def __init__(self, ws: RawWebSocket, *, timeout: float = 30.0) -> None:
        self.ws = ws
        self.timeout = float(timeout)
        self._next_id = 1
        self._events: deque[dict[str, Any]] = deque(maxlen=2048)

    def __enter__(self) -> JugglerSession:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def close(self) -> None:
        self.ws.close()

    def send(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        session_id: str | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        if session_id:
            payload["sessionId"] = session_id
        self.ws.send_json(payload)

        eff_timeout = self.timeout if timeout is None else float(timeout)
        deadline = time.monotonic() + eff_timeout
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"Timed out waiting for Juggler response to {method}")
            msg = self.ws.recv_json(timeout=rem)
            if not isinstance(msg, dict):
                continue
            if "id" in msg and msg["id"] == req_id:
                if "error" in msg and msg["error"] is not None:
                    err = msg["error"]
                    raise CdpError(
                        err.get("code"),
                        str(err.get("message", "Unknown Juggler error")),
                        method=method,
                        data=err.get("data"),
                    )
                res = msg.get("result")
                return res if isinstance(res, dict) else {}
            if "method" in msg:
                self._events.append(msg)

    def get_info(self) -> dict[str, Any]:
        return self.send("Browser.getInfo")

    def drain_events(self) -> list[dict[str, Any]]:
        out = list(self._events)
        self._events.clear()
        return out


# ---------------------------------------------------------------------------
# Junglefox Playwright `--pw-bridge` Context Wrappers
# ---------------------------------------------------------------------------


def resolve_engine_exe(engine_exe: str | os.PathLike[str] | None = None) -> Path:
    """Locate ``kameleo-engine.exe`` across explicit path, env, portable layout, and PATH."""
    if engine_exe is not None:
        p = Path(engine_exe)
        if not p.is_file():
            raise FileNotFoundError(f"Specified engine_exe not found: {p}")
        return p

    env_exe = os.environ.get("KAMELEO_ENGINE_EXE", "").strip()
    if env_exe:
        p = Path(env_exe)
        if p.is_file():
            return p

    here = Path(__file__).resolve().parent
    names = ("kameleo-engine.exe", "kameleo-engine")
    candidates: list[Path] = []
    # Portable layout: <root>/sdk/kameleo_stealth.py -> <root>/kameleo-engine.exe
    for n in names:
        candidates.append(here.parent / n)
    # Repo layout: <repo>/sdk/python/kameleo_stealth.py -> <repo>/target/release|dist/...
    repo_root = here.parent.parent
    for sub in ("dist", "dist/Kameleo-Portable-Win64", "target/release", "target/debug"):
        for n in names:
            candidates.append(repo_root / sub / n)

    for cand in candidates:
        if cand.is_file():
            return cand

    for n in names:
        found = shutil.which(n)
        if found:
            return Path(found)

    raise FileNotFoundError(
        "Could not locate kameleo-engine executable; pass engine_exe=... or set KAMELEO_ENGINE_EXE"
    )


def _prepare_bridge_launch(
    ws_url: str,
    api_token: str | None,
    *,
    engine_exe: str | os.PathLike[str] | None,
    keep_open: bool,
    use_token_file: bool,
    extra_args: Sequence[str] | None,
    user_env: dict[str, str] | None,
) -> tuple[Path, Path, list[str], dict[str, str]]:
    exe = resolve_engine_exe(engine_exe)
    tmp_dir = Path(tempfile.mkdtemp(prefix="kameleo_pw_jf_"))
    try:
        args = [
            "--pw-bridge",
            ws_url,
            "--keep-open" if keep_open else "--forward-close",
        ]
        env = dict(os.environ)
        if user_env:
            env.update(user_env)

        tok = api_token.strip() if api_token else ""
        if tok:
            if any(ord(c) < 0x20 or ord(c) == 0x7F for c in tok):
                raise ValueError("api_token contains invalid control characters")
            if use_token_file:
                tok_file = tmp_dir / ".bridge_token"
                tok_file.write_text(tok, encoding="utf-8")
                try:
                    os.chmod(tok_file, stat.S_IRUSR | stat.S_IWUSR)
                except OSError:
                    pass
                args.extend(["--token-file", str(tok_file)])
                env.pop("KAMELEO_API_TOKEN", None)
            else:
                env["KAMELEO_API_TOKEN"] = tok

        if extra_args:
            args.extend(str(a) for a in extra_args)
        return exe, tmp_dir, args, env
    except Exception:
        _remove_tree_best_effort(tmp_dir)
        raise


class _ManagedBrowserContext:
    """Transparent Playwright BrowserContext proxy that cleans up its temp dir on close.

    Works identically whether used with ``with connect_firefox_playwright(...) as ctx:``
    or ``ctx = connect_firefox_playwright(...); ...; ctx.close()``.
    """

    def __init__(self, inner: Any, tmp_dir: Path) -> None:
        self._inner = inner
        self._tmp_dir = tmp_dir
        self._cleaned = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    def __enter__(self) -> _ManagedBrowserContext:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def close(self, *args: Any, **kwargs: Any) -> Any:
        try:
            return self._inner.close(*args, **kwargs)
        finally:
            if not self._cleaned:
                self._cleaned = True
                _remove_tree_best_effort(self._tmp_dir)


class _AsyncManagedBrowserContext:
    """Async counterpart to :class:`_ManagedBrowserContext`."""

    def __init__(self, inner: Any, tmp_dir: Path) -> None:
        self._inner = inner
        self._tmp_dir = tmp_dir
        self._cleaned = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def __aenter__(self) -> _AsyncManagedBrowserContext:
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.close()

    async def close(self, *args: Any, **kwargs: Any) -> Any:
        try:
            return await self._inner.close(*args, **kwargs)
        finally:
            if not self._cleaned:
                self._cleaned = True
                _remove_tree_best_effort(self._tmp_dir)


class _AsyncBridgeLauncher:
    """Supports both ``await connect_firefox_playwright_async(...)`` and ``async with ...``."""

    def __init__(self, factory: Callable[[], Coroutine[Any, Any, _AsyncManagedBrowserContext]]) -> None:
        self._factory = factory
        self._ctx: _AsyncManagedBrowserContext | None = None

    def __await__(self) -> Iterator[Any]:
        return self._factory().__await__()

    async def __aenter__(self) -> _AsyncManagedBrowserContext:
        self._ctx = await self._factory()
        return self._ctx

    async def __aexit__(self, *_exc: Any) -> None:
        if self._ctx is not None:
            await self._ctx.close()


# ---------------------------------------------------------------------------
# Kameleo Local REST API Client
# ---------------------------------------------------------------------------


class KameleoClient:
    """Zero-dependency REST & gateway client for Kameleo Local Rust Edition."""

    def __init__(
        self,
        base_url: str | None = None,
        api_token: str | None = None,
        *,
        timeout: float = 30.0,
    ) -> None:
        raw_base = (
            base_url
            if base_url is not None
            else os.environ.get("KAMELEO_BASE_URL", DEFAULT_BASE_URL)
        )
        self.base_url = raw_base.strip().rstrip("/") or DEFAULT_BASE_URL
        raw_tok = api_token if api_token is not None else os.environ.get("KAMELEO_API_TOKEN", "")
        self._api_token: str | None = raw_tok.strip() or None
        self.timeout = float(timeout)

        parsed = urllib.parse.urlsplit(self.base_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Invalid Kameleo base_url: {_redact_url(self.base_url)}")
        self._is_loopback = _is_loopback_host(parsed.hostname)
        # Never let a system HTTP proxy hijack localhost engine traffic.
        self._opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if self._is_loopback
            else urllib.request.build_opener()
        )

    def __repr__(self) -> str:
        tok_state = "'***'" if self._api_token else "None"
        return f"KameleoClient(base_url={self.base_url!r}, api_token={tok_state})"

    @classmethod
    def from_env(cls, *, timeout: float = 30.0) -> KameleoClient:
        return cls(
            base_url=os.environ.get("KAMELEO_BASE_URL", DEFAULT_BASE_URL),
            api_token=os.environ.get("KAMELEO_API_TOKEN", ""),
            timeout=timeout,
        )

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        query: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        if query:
            qs = urllib.parse.urlencode({k: v for k, v in query.items() if v != ""})
            if qs:
                url = f"{url}?{qs}"

        hdrs = {"Accept": "application/json"}
        if self._api_token:
            hdrs["X-Kameleo-Token"] = self._api_token

        data: bytes | None = None
        if json_body is not None:
            data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            hdrs["Content-Type"] = "application/json; charset=utf-8"

        req = urllib.request.Request(url, data=data, headers=hdrs, method=method.upper())
        eff_timeout = self.timeout if timeout is None else float(timeout)
        try:
            with self._opener.open(req, timeout=eff_timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            body_text = exc.read().decode("utf-8", errors="replace")
            parsed_err: Any = None
            msg = exc.reason or body_text
            try:
                parsed_err = json.loads(body_text)
                if isinstance(parsed_err, dict) and parsed_err.get("error"):
                    msg = str(parsed_err["error"])
            except ValueError:
                pass
            raise KameleoApiError(exc.code, str(msg), body=body_text, data=parsed_err) from exc
        except urllib.error.URLError as exc:
            raise KameleoError(f"Request {method} {path} failed: {exc.reason}") from exc

    def _ws_base(self) -> str:
        low = self.base_url.lower()
        if low.startswith("https://"):
            return "wss://" + self.base_url[len("https://") :]
        if low.startswith("http://"):
            return "ws://" + self.base_url[len("http://") :]
        raise ValueError(f"Invalid Kameleo base_url scheme: {_redact_url(self.base_url)}")

    # -- Endpoint builders ---------------------------------------------------

    def cdp_ws_url(self, profile_id: str) -> str:
        pid = _validate_profile_id(profile_id)
        return f"{self._ws_base()}/cdp/{pid}"

    def playwright_ws_url(self, profile_id: str) -> str:
        pid = _validate_profile_id(profile_id)
        return f"{self._ws_base()}/playwright/{pid}"

    # -- REST API wrappers ---------------------------------------------------

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/api/health")

    def list_profiles(
        self,
        *,
        q: str = "",
        folder: str = "",
        tag: str = "",
        folder_exact: bool = False,
    ) -> list[dict[str, Any]]:
        query: dict[str, str] = {}
        if q:
            query["q"] = q
        if folder:
            query["folder"] = folder
        if tag:
            query["tag"] = tag
        if folder_exact:
            query["folderExact"] = "true"
        res = self._request("GET", "/api/profiles", query=query or None)
        if isinstance(res, dict) and isinstance(res.get("profiles"), list):
            return res["profiles"]
        return list(res) if isinstance(res, list) else []

    def get_profile(self, profile_id: str) -> dict[str, Any]:
        pid = _validate_profile_id(profile_id)
        return self._request("GET", f"/api/profiles/{pid}")

    def create_profile(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/profiles", json_body=payload)

    def update_profile(self, profile_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        pid = _validate_profile_id(profile_id)
        return self._request("PUT", f"/api/profiles/{pid}", json_body=payload)

    def delete_profile(self, profile_id: str) -> dict[str, Any]:
        pid = _validate_profile_id(profile_id)
        return self._request("DELETE", f"/api/profiles/{pid}")

    def start_profile(self, profile_id: str, *, timeout: float = 90.0) -> dict[str, Any]:
        pid = _validate_profile_id(profile_id)
        return self._request("POST", f"/api/profiles/{pid}/start", timeout=timeout)

    def stop_profile(self, profile_id: str) -> dict[str, Any]:
        pid = _validate_profile_id(profile_id)
        return self._request("POST", f"/api/profiles/{pid}/stop")

    def stop_all(self) -> dict[str, Any]:
        return self._request("POST", "/api/profiles/stop-all")

    def get_cookies(self, profile_id: str) -> list[dict[str, Any]]:
        pid = _validate_profile_id(profile_id)
        res = self._request("GET", f"/api/profiles/{pid}/cookies")
        if isinstance(res, dict) and isinstance(res.get("cookies"), list):
            return res["cookies"]
        return list(res) if isinstance(res, list) else []

    def add_cookies(
        self, profile_id: str, cookies: Sequence[dict[str, Any]]
    ) -> dict[str, Any]:
        pid = _validate_profile_id(profile_id)
        return self._request(
            "POST", f"/api/profiles/{pid}/cookies", json_body={"cookies": list(cookies)}
        )

    def delete_cookies(self, profile_id: str) -> dict[str, Any]:
        pid = _validate_profile_id(profile_id)
        return self._request("DELETE", f"/api/profiles/{pid}/cookies")

    def cdp_version(self, profile_id: str) -> dict[str, Any]:
        pid = _validate_profile_id(profile_id)
        return self._request("GET", f"/cdp/{pid}/json/version")

    def cdp_targets(self, profile_id: str) -> list[dict[str, Any]]:
        pid = _validate_profile_id(profile_id)
        res = self._request("GET", f"/cdp/{pid}/json/list")
        return list(res) if isinstance(res, list) else []

    # -- Automation connections ----------------------------------------------

    def connect_cdp(
        self,
        profile_id: str,
        *,
        target_id: str | None = None,
        world_name: str = "",
        timeout: float | None = None,
        auto_attach: bool = True,
    ) -> StealthCdpSession:
        """Open a zero-``Runtime.enable`` :class:`StealthCdpSession` via ``/cdp/{id}``."""
        ws_url = self.cdp_ws_url(profile_id)
        eff_timeout = self.timeout if timeout is None else float(timeout)
        origin = self.base_url if self._api_token else None
        return StealthCdpSession.connect(
            ws_url,
            api_token=self._api_token,
            origin=origin,
            target_id=target_id,
            world_name=world_name,
            timeout=eff_timeout,
            auto_attach=auto_attach,
        )

    def connect_juggler(
        self,
        profile_id: str,
        *,
        timeout: float | None = None,
    ) -> JugglerSession:
        """Open a direct Juggler JSON-RPC session via ``/playwright/{id}``."""
        ws_url = self.playwright_ws_url(profile_id)
        eff_timeout = self.timeout if timeout is None else float(timeout)
        origin = self.base_url if self._api_token else None
        ws = RawWebSocket(
            ws_url,
            api_token=self._api_token,
            origin=origin,
            timeout=eff_timeout,
        )
        return JugglerSession(ws, timeout=eff_timeout)

    def connect_firefox_playwright(
        self,
        playwright: Any,
        profile_id: str,
        *,
        engine_exe: str | os.PathLike[str] | None = None,
        keep_open: bool = True,
        no_viewport: bool = True,
        use_token_file: bool = False,
        extra_args: Sequence[str] | None = None,
        **kwargs: Any,
    ) -> _ManagedBrowserContext:
        """Attach synchronous Playwright Firefox to a running Junglefox profile.

        Uses ``playwright.firefox.launch_persistent_context`` pointing at
        ``kameleo-engine.exe --pw-bridge ws://.../playwright/{id}`` so no
        external ``pw-bridge.exe`` is needed.

        Note on Windows console windows: Playwright launches the bridge process
        internally via Node.js ``child_process.spawn`` with ``windowsHide: true``
        (equivalent to ``CREATE_NO_WINDOW`` / ``0x08000000``). If you spawn
        ``kameleo-engine.exe --pw-bridge`` manually via ``subprocess``, pass
        ``creationflags=0x08000000``.
        """
        ws_url = self.playwright_ws_url(profile_id)
        user_env = kwargs.pop("env", None)
        exe, tmp_dir, args, env = _prepare_bridge_launch(
            ws_url,
            self._api_token,
            engine_exe=engine_exe,
            keep_open=keep_open,
            use_token_file=use_token_file,
            extra_args=extra_args,
            user_env=user_env,
        )
        try:
            ctx = playwright.firefox.launch_persistent_context(
                str(tmp_dir),
                executable_path=str(exe),
                args=args,
                env=env,
                no_viewport=no_viewport,
                **kwargs,
            )
        except Exception:
            _remove_tree_best_effort(tmp_dir)
            raise
        return _ManagedBrowserContext(ctx, tmp_dir)

    def connect_firefox_playwright_async(
        self,
        playwright: Any,
        profile_id: str,
        *,
        engine_exe: str | os.PathLike[str] | None = None,
        keep_open: bool = True,
        no_viewport: bool = True,
        use_token_file: bool = False,
        extra_args: Sequence[str] | None = None,
        **kwargs: Any,
    ) -> _AsyncBridgeLauncher:
        """Attach asynchronous Playwright Firefox to a running Junglefox profile."""
        ws_url = self.playwright_ws_url(profile_id)
        user_env = kwargs.pop("env", None)

        async def _launch() -> _AsyncManagedBrowserContext:
            exe, tmp_dir, args, env = _prepare_bridge_launch(
                ws_url,
                self._api_token,
                engine_exe=engine_exe,
                keep_open=keep_open,
                use_token_file=use_token_file,
                extra_args=extra_args,
                user_env=user_env,
            )
            try:
                ctx = await playwright.firefox.launch_persistent_context(
                    str(tmp_dir),
                    executable_path=str(exe),
                    args=args,
                    env=env,
                    no_viewport=no_viewport,
                    **kwargs,
                )
            except Exception:
                _remove_tree_best_effort(tmp_dir)
                raise
            return _AsyncManagedBrowserContext(ctx, tmp_dir)

        return _AsyncBridgeLauncher(_launch)


def connect_firefox_playwright(
    playwright: Any,
    profile_id: str,
    *,
    base_url: str | None = None,
    api_token: str | None = None,
    engine_exe: str | os.PathLike[str] | None = None,
    keep_open: bool = True,
    no_viewport: bool = True,
    use_token_file: bool = False,
    extra_args: Sequence[str] | None = None,
    **kwargs: Any,
) -> _ManagedBrowserContext:
    """Module-level convenience wrapper around :meth:`KameleoClient.connect_firefox_playwright`."""
    client = KameleoClient(base_url=base_url, api_token=api_token)
    return client.connect_firefox_playwright(
        playwright,
        profile_id,
        engine_exe=engine_exe,
        keep_open=keep_open,
        no_viewport=no_viewport,
        use_token_file=use_token_file,
        extra_args=extra_args,
        **kwargs,
    )


def connect_firefox_playwright_async(
    playwright: Any,
    profile_id: str,
    *,
    base_url: str | None = None,
    api_token: str | None = None,
    engine_exe: str | os.PathLike[str] | None = None,
    keep_open: bool = True,
    no_viewport: bool = True,
    use_token_file: bool = False,
    extra_args: Sequence[str] | None = None,
    **kwargs: Any,
) -> _AsyncBridgeLauncher:
    """Module-level convenience wrapper around :meth:`KameleoClient.connect_firefox_playwright_async`."""
    client = KameleoClient(base_url=base_url, api_token=api_token)
    return client.connect_firefox_playwright_async(
        playwright,
        profile_id,
        engine_exe=engine_exe,
        keep_open=keep_open,
        no_viewport=no_viewport,
        use_token_file=use_token_file,
        extra_args=extra_args,
        **kwargs,
    )
