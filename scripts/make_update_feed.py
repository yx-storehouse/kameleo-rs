#!/usr/bin/env python3
"""Kameleo v2.2.0 modular online-update feed packager & RFC 8032 Ed25519 CLI.

Standalone Python 3.10+ zero-external-dependency tool (stdlib only).

Subcommands:
  keygen  Generate an Ed25519 signing keypair (64 lowercase hex seed + pub).
  sign    Sign raw manifest.json bytes using strict RFC 8032 Ed25519.
  verify  Strictly verify manifest.json.sig, manifest schema, and optional files.
  build   Package selected components into a static HTTP/HTTPS update feed dir.
"""

from __future__ import annotations

import argparse
import base64
import copy
import datetime
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import zipfile
from pathlib import Path
from typing import Any

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]

# ---------------------------------------------------------------------------
# Contract constants (Kameleo v2.2.0 manifest schema v1)
# ---------------------------------------------------------------------------

SCHEMA_VERSION = 1
MAX_MANIFEST_BYTES = 1 * 1024 * 1024  # 1 MiB
MAX_SIG_BYTES = 256
MIB = 1024 * 1024
STREAM_CHUNK_BYTES = 1024 * 1024

COMPONENT_ORDER: tuple[str, ...] = ("app", "engine", "cdb", "chroma", "junglefox")
KERNEL_COMPONENTS: frozenset[str] = frozenset({"chroma", "junglefox"})

ALLOWED_FORMATS: dict[str, frozenset[str]] = {
    "app": frozenset({"raw", "zip"}),
    "engine": frozenset({"raw", "zip"}),
    "cdb": frozenset({"raw", "zip", "7z"}),
    "chroma": frozenset({"7z", "zip"}),
    "junglefox": frozenset({"7z", "zip"}),
}

MAX_COMPONENT_SIZE: dict[str, int] = {
    "app": 256 * MIB,
    "engine": 256 * MIB,
    "cdb": 256 * MIB,
    "chroma": 1536 * MIB,
    "junglefox": 1536 * MIB,
}

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:\d{2})$"
)
SEMVER_2_RE = re.compile(
    r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
KERNEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")
NUMERIC_MANIFEST_RE = re.compile(r"^[1-9]\d*(?:\.\d+)*$")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")

# Cache / temporary directories & files excluded when packing kernel folders.
SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        "__pycache__",
        "blob_storage",
        "cache",
        "cache2",
        "code cache",
        "crash reports",
        "crashpad",
        "dawncache",
        "dawngraphitecache",
        "dawnwebgpucache",
        "gpucache",
        "grshadercache",
        "minidumps",
        "service worker",
        "shadercache",
        "temp",
        "tmp",
    }
)
SKIP_FILE_NAMES: frozenset[str] = frozenset(
    {
        ".ds_store",
        "desktop.ini",
        "thumbs.db",
    }
)
SKIP_FILE_SUFFIXES: tuple[str, ...] = (
    ".log",
    ".dmp",
    ".tmp",
    ".part",
    ".bak",
)
LOG_ROTATED_RE = re.compile(r"\.log\.\d+$", re.IGNORECASE)

CREATE_NO_WINDOW: int = (
    getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if os.name == "nt" else 0
)

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 (strict canonical rules matching ed25519-dalek)
# ---------------------------------------------------------------------------

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_D2 = (2 * _D) % _P
_I = pow(2, (_P - 1) // 4, _P)  # sqrt(-1) mod p

_Point = tuple[int, int, int, int]  # Extended coordinates (X, Y, Z, T)
_IDENT: _Point = (0, 1, 1, 0)


def _recover_x(y: int, sign: int) -> int:
    """Recover canonical x coordinate from y and LSB sign bit (RFC 8032 §5.1.3)."""
    if y < 0 or y >= _P:
        raise ValueError("non-canonical Ed25519 y coordinate (>= p)")
    y2 = (y * y) % _P
    u = (y2 - 1) % _P
    v = (_D * y2 + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    vx2 = (v * x * x) % _P
    if vx2 != u:
        if vx2 == (-u) % _P:
            x = (x * _I) % _P
        else:
            raise ValueError("Ed25519 point does not lie on curve")
    if x == 0 and sign == 1:
        raise ValueError("non-canonical Ed25519 encoding (negative zero x)")
    if (x & 1) != sign:
        x = _P - x
    return x


def _point_add(p1: _Point, p2: _Point) -> _Point:
    """Complete unified point addition on Edwards25519 (RFC 8032 §5.1.4)."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * _D2 * t2) % _P
    d = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return (e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P


def _point_double(pt: _Point) -> _Point:
    """Dedicated point doubling on Edwards25519 (RFC 8032 §5.1.4)."""
    x1, y1, z1, _ = pt
    a = (x1 * x1) % _P
    b = (y1 * y1) % _P
    c = (2 * z1 * z1) % _P
    h = (a + b) % _P
    xy = (x1 + y1) % _P
    e = (h - xy * xy) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return (e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P


def _scalar_mul(scalar: int, pt: _Point) -> _Point:
    """Scalar multiplication [scalar] * pt on Edwards25519."""
    if scalar < 0:
        raise ValueError("scalar must be non-negative")
    acc = _IDENT
    addend = pt
    k = scalar
    while k:
        if k & 1:
            acc = _point_add(acc, addend)
        k >>= 1
        if k:
            addend = _point_double(addend)
    return acc


def _point_equal(p1: _Point, p2: _Point) -> bool:
    """Projective equality check (X1*Z2 == X2*Z1 and Y1*Z2 == Y2*Z1 mod p)."""
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _is_small_order(pt: _Point) -> bool:
    """Return True if pt is in the 8-torsion subgroup ([8]pt == identity)."""
    t = _point_double(_point_double(_point_double(pt)))
    return _point_equal(t, _IDENT)


def _point_encode(pt: _Point) -> bytes:
    """Encode extended point into 32 canonical little-endian bytes."""
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    ax = (x * zi) % _P
    ay = (y * zi) % _P
    out = bytearray(ay.to_bytes(32, "little"))
    out[31] |= (ax & 1) << 7
    return bytes(out)


def _point_decode(data: bytes) -> _Point:
    """Strictly decode 32-byte canonical Edwards25519 point (RFC 8032 §5.1.3)."""
    if len(data) != 32:
        raise ValueError(f"expected 32-byte Ed25519 point, got {len(data)}")
    sign = (data[31] >> 7) & 1
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    return x, y, 1, (x * y) % _P


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
_BASE: _Point = (_BX, _BY, 1, (_BX * _BY) % _P)


def _expand_seed(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError(f"Ed25519 private seed must be 32 bytes, got {len(seed)}")
    digest = hashlib.sha512(seed).digest()
    clamped = bytearray(digest[:32])
    clamped[0] &= 248
    clamped[31] &= 127
    clamped[31] |= 64
    return int.from_bytes(clamped, "little"), digest[32:]


def ed25519_public_key(seed: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed."""
    a, _ = _expand_seed(seed)
    return _point_encode(_scalar_mul(a, _BASE))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign raw message bytes using pure RFC 8032 Ed25519 (no prehash)."""
    a, prefix = _expand_seed(seed)
    pub = _point_encode(_scalar_mul(a, _BASE))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_bytes = _point_encode(_scalar_mul(r, _BASE))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Strict RFC 8032 Ed25519 verification matching ed25519-dalek::verify_strict.

    Enforces:
    - 32-byte canonical public key A (not small-order)
    - 64-byte signature (R || s) with canonical R (not small-order) and 0 <= s < L
    - Exact cofactorless equation [s]B == R + [k]A
    """
    if len(public_key) != 32 or len(signature) != 64:
        return False
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    try:
        a_pt = _point_decode(public_key)
        r_pt = _point_decode(r_bytes)
    except ValueError:
        return False
    if _is_small_order(a_pt) or _is_small_order(r_pt):
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + public_key + message).digest(), "little") % _L
    lhs = _scalar_mul(s, _BASE)
    rhs = _point_add(r_pt, _scalar_mul(k, a_pt))
    return _point_equal(lhs, rhs)


# ---------------------------------------------------------------------------
# Key & signature encoding parsers
# ---------------------------------------------------------------------------


def _strict_b64_decode(text: str) -> bytes | None:
    if not text or not text.isascii():
        return None
    if len(text) % 4 != 0:
        return None
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except ValueError:
        return None


def parse_private_key(raw: bytes) -> bytes:
    """Parse Ed25519 private key (64-hex, 128-hex seed+pub, or standard base64 32/64B)."""
    if len(raw) > 512:
        raise ValueError("private key file is too large (max 512 bytes)")
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ValueError(
            "private key must be ASCII hex (64 or 128 chars) or standard base64 (32 or 64 bytes)"
        ) from exc

    key_bytes: bytes | None = None
    if len(text) in (64, 128) and HEX_RE.fullmatch(text):
        key_bytes = bytes.fromhex(text)
    else:
        decoded = _strict_b64_decode(text)
        if decoded is not None and len(decoded) in (32, 64):
            key_bytes = decoded

    if key_bytes is None:
        raise ValueError(
            "invalid private key encoding: expected 64-hex (32B seed), 128-hex (64B seed+pub), "
            "or standard base64 decoding to 32/64 bytes"
        )

    seed = key_bytes[:32]
    if len(key_bytes) == 64:
        embedded_pub = key_bytes[32:]
        derived_pub = ed25519_public_key(seed)
        if embedded_pub != derived_pub:
            raise ValueError("64-byte private key has mismatched embedded public key")
    return seed


def parse_public_key(text: str) -> bytes:
    """Parse Ed25519 public key (64-hex or standard base64 decoding to 32 bytes)."""
    cleaned = text.strip()
    if len(cleaned) == 64 and HEX_RE.fullmatch(cleaned):
        return bytes.fromhex(cleaned)
    decoded = _strict_b64_decode(cleaned)
    if decoded is not None and len(decoded) == 32:
        return decoded
    raise ValueError(
        "invalid public key encoding: expected 64 hex chars or standard base64 decoding to 32 bytes"
    )


def parse_signature(raw: bytes) -> bytes:
    """Parse .sig payload: 128-hex, standard base64 (64B), or raw 64 bytes (max 256B)."""
    if len(raw) > MAX_SIG_BYTES:
        raise ValueError(f"signature exceeds {MAX_SIG_BYTES}-byte limit (got {len(raw)} bytes)")
    # Disjoint lengths: raw=64B, base64(64B)=88 ASCII chars, hex(64B)=128 ASCII chars.
    if len(raw) == 64:
        return raw
    try:
        text = raw.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ValueError(
            "invalid signature: expected 128 hex chars, standard base64 (64B), or raw 64 bytes"
        ) from exc
    if len(text) == 128 and HEX_RE.fullmatch(text):
        return bytes.fromhex(text)
    decoded = _strict_b64_decode(text)
    if decoded is not None and len(decoded) == 64:
        return decoded
    raise ValueError(
        "invalid signature: expected 128 hex chars, standard base64 (64B), or raw 64 bytes"
    )


# ---------------------------------------------------------------------------
# Filesystem, hashing, and atomic write helpers
# ---------------------------------------------------------------------------


def sha256_file(path: Path) -> tuple[str, int]:
    """Return (lowercase_sha256_hex, exact_byte_size) via streaming reads."""
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def atomic_write_bytes(dest: Path, data: bytes, *, private: bool = False) -> None:
    """Atomically write bytes to dest using a sibling temp file + os.replace."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_name = f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    tmp_path = dest.parent / tmp_name
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_BINARY"):
            flags |= os.O_BINARY
        mode = 0o600 if private else 0o644
        fd = os.open(str(tmp_path), flags, mode)
        fh = None
        try:
            fh = os.fdopen(fd, "wb")
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        finally:
            if fh is not None:
                fh.close()
            elif fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if private and os.name != "nt":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, dest)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def atomic_copy_file(src: Path, dest: Path) -> tuple[str, int]:
    """Atomically copy src to dest while computing (sha256_hex, size)."""
    if dest.exists():
        try:
            if src.resolve(strict=True) == dest.resolve(strict=True):
                return sha256_file(dest)
        except OSError:
            pass
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    h = hashlib.sha256()
    total = 0
    try:
        with src.open("rb") as fin, tmp_path.open("wb") as fout:
            while True:
                chunk = fin.read(STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                h.update(chunk)
                fout.write(chunk)
                total += len(chunk)
            fout.flush()
            os.fsync(fout.fileno())
        os.replace(tmp_path, dest)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return h.hexdigest(), total


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path is a symlink or Windows reparse point (junction)."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(file_attrs & reparse_flag)


def format_size_mb(size_bytes: int) -> str:
    mb = size_bytes / MIB
    if mb >= 0.1:
        return f"{mb:.2f} MB"
    kb = size_bytes / 1024.0
    if kb >= 1.0:
        return f"{kb:.1f} KB"
    return f"{size_bytes} B"


# ---------------------------------------------------------------------------
# Manifest validation
# ---------------------------------------------------------------------------


def _parse_rfc3339(value: str) -> None:
    if not RFC3339_RE.fullmatch(value):
        raise ValueError(f"publishedAt is not valid RFC 3339: {value!r}")
    normalized = value[:-1] + "+00:00" if value[-1] in ("Z", "z") else value
    # Python 3.10 fromisoformat only accepts up to 6 fractional digits.
    frac_match = re.match(r"^(\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2})\.(\d+)([+-]\d{2}:\d{2})$", normalized)
    if frac_match:
        frac = frac_match.group(2)[:6].ljust(6, "0")
        normalized = f"{frac_match.group(1)}.{frac}{frac_match.group(3)}"
    datetime.datetime.fromisoformat(normalized)


def is_absolute_http_url(url: str) -> bool:
    lower = url.lower()
    return lower.startswith("https://") or lower.startswith("http://")


def validate_component_url(comp: str, url: str) -> None:
    if not isinstance(url, str) or not url or url != url.strip():
        raise ValueError(f"components.{comp}.url must be a non-empty trimmed string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in url):
        raise ValueError(f"components.{comp}.url must not contain whitespace or control characters")
    if "\\" in url:
        raise ValueError(f"components.{comp}.url must use '/' separators, not '\\\\'")

    if is_absolute_http_url(url):
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme.lower() not in ("https", "http"):
            raise ValueError(f"components.{comp}.url scheme not allowed: {parsed.scheme!r}")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError(f"components.{comp}.url must not contain credentials")
        if not parsed.hostname:
            raise ValueError(f"components.{comp}.url missing hostname")
        return

    if SCHEME_RE.match(url):
        raise ValueError(f"components.{comp}.url uses disallowed scheme: {url!r}")
    if url.startswith("/") or DRIVE_PREFIX_RE.match(url):
        raise ValueError(f"components.{comp}.url relative path must not be rooted: {url!r}")
    path_part = urllib.parse.urlsplit(url).path
    if not path_part or path_part.endswith("/"):
        raise ValueError(f"components.{comp}.url must point to a file: {url!r}")
    segments = path_part.split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        raise ValueError(f"components.{comp}.url contains invalid path segment: {url!r}")


def validate_kernel_id(comp: str, kernel_id: str) -> None:
    if not isinstance(kernel_id, str) or not kernel_id:
        raise ValueError(f"components.{comp}.id is required and must be a non-empty string")
    prefix = f"{comp}-"
    if not kernel_id.startswith(prefix) or len(kernel_id) <= len(prefix):
        raise ValueError(f"components.{comp}.id must start with {prefix!r}: {kernel_id!r}")
    if (
        not KERNEL_ID_RE.fullmatch(kernel_id)
        or ".." in kernel_id
        or kernel_id.endswith(("-", "."))
    ):
        raise ValueError(f"components.{comp}.id contains unsafe characters: {kernel_id!r}")


def validate_manifest_bytes(raw: bytes) -> dict[str, Any]:
    """Parse and strictly validate raw manifest.json bytes against contract v1."""
    if len(raw) == 0:
        raise ValueError("manifest.json is empty")
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ValueError(
            f"manifest.json exceeds {MAX_MANIFEST_BYTES} bytes limit (got {len(raw)} bytes)"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"manifest.json is not valid UTF-8: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"manifest.json is not valid JSON: {exc}") from exc
    return validate_manifest_obj(data)


def validate_manifest_obj(data: Any) -> dict[str, Any]:
    """Strictly validate a parsed manifest JSON object against contract v1."""
    if not isinstance(data, dict):
        raise ValueError("manifest root must be a JSON object")

    schema = data.get("schema")
    if type(schema) is not int or schema != SCHEMA_VERSION:
        raise ValueError(f"manifest.schema must be integer {SCHEMA_VERSION}, got {schema!r}")

    if "channel" in data:
        channel = data["channel"]
        if not isinstance(channel, str) or not channel.strip():
            raise ValueError("manifest.channel must be a non-empty string")

    if "publishedAt" in data:
        published_at = data["publishedAt"]
        if not isinstance(published_at, str):
            raise ValueError("manifest.publishedAt must be a string")
        _parse_rfc3339(published_at)

    if "notes" in data and not isinstance(data["notes"], str):
        raise ValueError("manifest.notes must be a string")

    components = data.get("components")
    if not isinstance(components, dict):
        raise ValueError("manifest.components must be a JSON object")

    for comp, entry in components.items():
        if comp not in ALLOWED_FORMATS:
            raise ValueError(
                f"unknown component {comp!r} (allowed: {', '.join(COMPONENT_ORDER)})"
            )
        if not isinstance(entry, dict):
            raise ValueError(f"components.{comp} must be a JSON object")

        version = entry.get("version")
        if not isinstance(version, str) or not version.strip():
            raise ValueError(f"components.{comp}.version must be a non-empty string")

        url = entry.get("url")
        validate_component_url(comp, url)  # type: ignore[arg-type]

        sha = entry.get("sha256")
        if not isinstance(sha, str) or not SHA256_RE.fullmatch(sha):
            raise ValueError(f"components.{comp}.sha256 must be exactly 64 hex chars")

        size = entry.get("size")
        max_size = MAX_COMPONENT_SIZE[comp]
        if type(size) is not int or size <= 0 or size > max_size:
            raise ValueError(
                f"components.{comp}.size must be an integer in 1..{max_size}, got {size!r}"
            )

        fmt = entry.get("format")
        allowed = ALLOWED_FORMATS[comp]
        if not isinstance(fmt, str) or fmt not in allowed:
            raise ValueError(
                f"components.{comp}.format must be one of {sorted(allowed)}, got {fmt!r}"
            )

        if comp in KERNEL_COMPONENTS:
            validate_kernel_id(comp, entry.get("id"))  # type: ignore[arg-type]
        elif "id" in entry and entry["id"] is not None:
            if not isinstance(entry["id"], str) or not entry["id"].strip():
                raise ValueError(f"components.{comp}.id must be a non-empty string when present")

        if "minAppVersion" in entry and entry["minAppVersion"] is not None:
            min_ver = entry["minAppVersion"]
            if not isinstance(min_ver, str) or not SEMVER_2_RE.fullmatch(min_ver.strip()):
                raise ValueError(
                    f"components.{comp}.minAppVersion must be a valid SemVer 2.0.0 string "
                    f"(MAJOR.MINOR.PATCH), got {min_ver!r}"
                )

        if "notes" in entry and entry["notes"] is not None and not isinstance(entry["notes"], str):
            raise ValueError(f"components.{comp}.notes must be a string")

    return data


def resolve_relative_feed_file(feed_dir: Path, rel_url: str) -> Path:
    """Resolve a validated relative URL strictly inside feed_dir (no escape/symlinks)."""
    path_part = urllib.parse.unquote(urllib.parse.urlsplit(rel_url).path)
    if "\\" in path_part or path_part.startswith("/") or DRIVE_PREFIX_RE.match(path_part):
        raise ValueError(f"unsafe relative URL path: {rel_url!r}")
    segments = path_part.split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        raise ValueError(f"unsafe relative URL path segments: {rel_url!r}")

    root_resolved = feed_dir.resolve(strict=True)
    cur = feed_dir
    for seg in segments:
        cur = cur / seg
        if is_reparse_or_symlink(cur):
            raise ValueError(f"refusing symlink/junction in feed dir: {cur}")
    target_resolved = cur.resolve(strict=True)
    if not target_resolved.is_relative_to(root_resolved):
        raise ValueError(f"relative URL escapes feed directory: {rel_url!r}")
    if not target_resolved.is_file():
        raise ValueError(f"feed artifact is not a regular file: {cur}")
    return target_resolved


# ---------------------------------------------------------------------------
# Version detection & kernel helpers
# ---------------------------------------------------------------------------


def sanitize_kernel_stem(raw: str) -> str:
    """Mirror crates/kameleo-core/src/kernel_mgr.rs::sanitize_kernel_stem."""
    out: list[str] = []
    pending_sep = False
    for ch in raw:
        if ch.isascii() and (ch.isalnum() or ch in "-_."):
            if pending_sep and out and out[-1] != "-":
                out.append("-")
            pending_sep = False
            out.append(ch)
        else:
            pending_sep = True
    stem = "".join(out).strip("-.")[:96].rstrip("-.")
    if not stem or ".." in stem or stem.startswith("."):
        raise ValueError(f"unsafe kernel name: {raw!r}")
    return stem


def ensure_kernel_id_prefix(raw_id: str, engine: str) -> str:
    prefix = f"{engine}-"
    return raw_id if raw_id.startswith(prefix) else f"{prefix}{raw_id}"


def _version_tuple(ver: str) -> tuple[int, ...]:
    nums: list[int] = []
    for tok in ver.strip().split("."):
        m = re.match(r"^(\d+)", tok)
        if not m:
            break
        nums.append(int(m.group(1)))
    while len(nums) < 4:
        nums.append(0)
    return tuple(nums)


def read_cargo_version(cargo_toml: Path) -> str:
    """Read workspace.package.version or package.version from Cargo.toml."""
    raw = cargo_toml.read_bytes()
    if tomllib is not None:
        parsed = tomllib.loads(raw.decode("utf-8"))
        ws_ver = parsed.get("workspace", {}).get("package", {}).get("version")
        if isinstance(ws_ver, str) and ws_ver.strip():
            return ws_ver.strip()
        pkg_ver = parsed.get("package", {}).get("version")
        if isinstance(pkg_ver, str) and pkg_ver.strip():
            return pkg_ver.strip()
        raise ValueError(f"no version found in {cargo_toml}")

    # Python 3.10 fallback parser
    text = raw.decode("utf-8")
    section = ""
    ws_ver_s: str | None = None
    pkg_ver_s: str | None = None
    for line in text.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip()
            continue
        m = re.match(r'^version\s*=\s*"([^"]+)"\s*$', stripped)
        if m:
            if section == "workspace.package" and ws_ver_s is None:
                ws_ver_s = m.group(1).strip()
            elif section == "package" and pkg_ver_s is None:
                pkg_ver_s = m.group(1).strip()
    found = ws_ver_s or pkg_ver_s
    if not found:
        raise ValueError(f"no version found in {cargo_toml}")
    return found


def read_chroma_version(kernel_dir: Path) -> str | None:
    """Read highest numeric dotted version from browser/<ver>.manifest."""
    browser_dir = kernel_dir / "browser"
    if not browser_dir.is_dir():
        return None
    best: tuple[tuple[int, ...], str] | None = None
    for entry in browser_dir.iterdir():
        if not entry.is_file():
            continue
        if entry.suffix.lower() != ".manifest":
            continue
        stem = entry.stem
        if not NUMERIC_MANIFEST_RE.fullmatch(stem):
            continue
        parts = tuple(int(p) for p in stem.split("."))
        if not parts or parts[0] <= 0:
            continue
        if best is None or parts > best[0]:
            best = (parts, stem)
    return best[1] if best is not None else None


def read_junglefox_version(kernel_dir: Path) -> str | None:
    """Read Version=... from browser/application.ini (fallback: application.ini)."""
    for ini_path in (kernel_dir / "browser" / "application.ini", kernel_dir / "application.ini"):
        if not ini_path.is_file():
            continue
        text = ini_path.read_text(encoding="utf-8", errors="replace")
        ver = _parse_application_ini_version(text)
        if ver:
            return ver
    return None


def _parse_application_ini_version(text: str) -> str | None:
    in_app = False
    fallback: str | None = None
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith((";", "#")):
            continue
        if s.startswith("[") and s.endswith("]"):
            in_app = s[1:-1].strip().lower() == "app"
            continue
        if s.startswith("Version="):
            val = s[len("Version=") :].strip()
            m = re.match(r"^([1-9]\d*(?:\.\d+)*)", val)
            if m:
                if in_app:
                    return val
                if fallback is None:
                    fallback = val
    return fallback


def inspect_kernel_zip(archive_path: Path, engine: str) -> tuple[str | None, str | None]:
    """Best-effort (kernel_id, version) inspection inside a .zip kernel archive."""
    expected_exe = "chrome.exe" if engine == "chroma" else "firefox.exe"
    prefix = f"{engine}-"
    detected_id: str | None = None
    best_chroma: tuple[tuple[int, ...], str] | None = None
    jf_version: str | None = None

    with zipfile.ZipFile(archive_path, "r") as zf:
        names = [info.filename.replace("\\", "/") for info in zf.infolist() if not info.is_dir()]
        roots: set[str] = set()
        for name in names:
            parts = [p for p in name.split("/") if p]
            if len(parts) == 2 and parts[0].lower() == "browser" and parts[1].lower() == expected_exe:
                roots.add("")
            elif (
                len(parts) == 3
                and parts[1].lower() == "browser"
                and parts[2].lower() == expected_exe
            ):
                roots.add(parts[0])
        if len(roots) == 1:
            root = next(iter(roots))
            if root:
                try:
                    san = sanitize_kernel_stem(root)
                    if san.startswith(prefix) and len(san) > len(prefix):
                        detected_id = san
                except ValueError:
                    pass
            browser_prefix = f"{root}/browser/" if root else "browser/"
            for info in zf.infolist():
                if info.is_dir():
                    continue
                norm = info.filename.replace("\\", "/")
                if not norm.lower().startswith(browser_prefix.lower()):
                    continue
                rel = norm[len(browser_prefix) :]
                if "/" in rel:
                    continue
                if engine == "chroma" and rel.lower().endswith(".manifest"):
                    stem = rel[: -len(".manifest")]
                    if NUMERIC_MANIFEST_RE.fullmatch(stem):
                        vt = tuple(int(p) for p in stem.split("."))
                        if best_chroma is None or vt > best_chroma[0]:
                            best_chroma = (vt, stem)
                elif engine == "junglefox" and rel.lower() == "application.ini":
                    if info.file_size <= 256 * 1024:
                        jf_version = _parse_application_ini_version(
                            zf.read(info).decode("utf-8", errors="replace")
                        )

    version = best_chroma[1] if engine == "chroma" and best_chroma else jf_version
    return detected_id, version


def kernel_dir_sort_key(kernel_dir: Path, engine: str) -> tuple[tuple[int, ...], str]:
    name = kernel_dir.name
    ver = (
        read_chroma_version(kernel_dir)
        if engine == "chroma"
        else read_junglefox_version(kernel_dir)
    )
    if ver:
        return _version_tuple(ver), name
    after = name[len(engine) + 1 :] if name.startswith(f"{engine}-") else name
    m = re.match(r"^(\d+(?:\.\d+)*)", after)
    if m:
        return _version_tuple(m.group(1)), name
    return (0, 0, 0, 0), name


def find_highest_kernel_dir(kernels_root: Path, engine: str) -> Path | None:
    """Find highest-version kernels/chroma-* or kernels/junglefox-* directory."""
    if not kernels_root.is_dir():
        return None
    prefix = f"{engine}-"
    exe_name = "chrome.exe" if engine == "chroma" else "firefox.exe"
    candidates: list[Path] = []
    for entry in kernels_root.iterdir():
        if is_reparse_or_symlink(entry) or not entry.is_dir():
            continue
        if not entry.name.startswith(prefix):
            continue
        if (entry / "browser" / exe_name).is_file():
            candidates.append(entry)
    if not candidates:
        return None
    candidates.sort(key=lambda d: kernel_dir_sort_key(d, engine), reverse=True)
    return candidates[0]


def _should_skip_dir(name: str) -> bool:
    return name.lower() in SKIP_DIR_NAMES


def _should_skip_file(name: str) -> bool:
    low = name.lower()
    if low in SKIP_FILE_NAMES:
        return True
    if low.endswith(SKIP_FILE_SUFFIXES):
        return True
    if LOG_ROTATED_RE.search(low):
        return True
    return False


def collect_kernel_files(kernel_dir: Path) -> tuple[list[tuple[Path, str]], int]:
    """Walk kernel_dir deterministically, skipping symlinks/junctions, logs & caches.

    Returns (list of (abs_file_path, rel_posix_path), skipped_count).
    """
    files: list[tuple[Path, str]] = []
    skipped = 0
    for root, dirs, filenames in os.walk(kernel_dir, topdown=True, followlinks=False):
        root_path = Path(root)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            dp = root_path / d
            if _should_skip_dir(d) or is_reparse_or_symlink(dp):
                skipped += 1
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for fn in sorted(filenames):
            fp = root_path / fn
            if _should_skip_file(fn) or is_reparse_or_symlink(fp):
                skipped += 1
                continue
            rel = fp.relative_to(kernel_dir).as_posix()
            files.append((fp, rel))
    files.sort(key=lambda item: item[1])
    return files, skipped


# ---------------------------------------------------------------------------
# Archive builders (zero-dependency zip + optional 7z with CREATE_NO_WINDOW)
# ---------------------------------------------------------------------------


def find_sevenz(explicit: str | None) -> str | None:
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return str(p)
        found = shutil.which(explicit)
        if found:
            return found
        raise FileNotFoundError(f"7z executable not found: {explicit}")
    found = shutil.which("7z") or shutil.which("7za")
    if found:
        return found
    if os.name == "nt":
        for candidate in (
            Path(r"C:\Program Files\7-Zip\7z.exe"),
            Path(r"C:\Program Files (x86)\7-Zip\7z.exe"),
        ):
            if candidate.is_file():
                return str(candidate)
    return None


def _run_sevenz(sevenz_bin: str, args: list[str], cwd: Path) -> None:
    kwargs: dict[str, Any] = {
        "cwd": str(cwd),
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name == "nt":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    proc = subprocess.run([sevenz_bin, *args], **kwargs)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"7z failed (exit {proc.returncode}): {detail[:600]}")


def pack_single_file_zip(
    src: Path, arcname: str, dest: Path, *, compresslevel: int = 6
) -> tuple[str, int]:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    try:
        with zipfile.ZipFile(
            tmp_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=compresslevel
        ) as zf:
            zf.write(src, arcname=arcname)
        os.replace(tmp_path, dest)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return sha256_file(dest)


def pack_single_file_7z(
    src: Path, dest: Path, sevenz_bin: str, *, arcname: str | None = None
) -> tuple[str, int]:
    src = src.resolve()
    dest = dest.resolve()
    target_name = arcname if arcname is not None else src.name
    if (
        not target_name
        or "/" in target_name
        or "\\" in target_name
        or target_name in (".", "..")
    ):
        raise ValueError(f"unsafe 7z archive entry name: {target_name!r}")

    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = (
        dest.parent / f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}.7z"
    ).resolve()
    try:
        if src.name != target_name:
            with tempfile.TemporaryDirectory(prefix="kameleo_7z_stage_") as stage_dir:
                stage_root = Path(stage_dir).resolve()
                shutil.copy2(src, stage_root / target_name)
                _run_sevenz(
                    sevenz_bin,
                    [
                        "a",
                        "-t7z",
                        "-mx=5",
                        "-m0=lzma2",
                        "-bd",
                        "-y",
                        "--",
                        str(tmp_path),
                        target_name,
                    ],
                    cwd=stage_root,
                )
        else:
            _run_sevenz(
                sevenz_bin,
                [
                    "a",
                    "-t7z",
                    "-mx=5",
                    "-m0=lzma2",
                    "-bd",
                    "-y",
                    "--",
                    str(tmp_path),
                    src.name,
                ],
                cwd=src.parent,
            )
        os.replace(tmp_path, dest)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return sha256_file(dest)


def pack_kernel_zip(
    kernel_dir: Path,
    kernel_id: str,
    dest: Path,
    *,
    compresslevel: int = 6,
) -> tuple[str, int, int, int]:
    """Pack kernel_dir under top-level `<kernel_id>/` into a deterministic .zip."""
    files, skipped = collect_kernel_files(kernel_dir)
    if not files:
        raise ValueError(f"kernel directory contains no packable files: {kernel_dir}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    try:
        with zipfile.ZipFile(
            tmp_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=compresslevel
        ) as zf:
            for abs_path, rel_posix in files:
                zf.write(abs_path, arcname=f"{kernel_id}/{rel_posix}")
        os.replace(tmp_path, dest)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    digest, size = sha256_file(dest)
    return digest, size, len(files), skipped


def pack_kernel_7z(
    kernel_dir: Path,
    kernel_id: str,
    dest: Path,
    sevenz_bin: str,
) -> tuple[str, int, int, int]:
    """Pack kernel_dir filtered list into a .7z archive (unencrypted LZMA2)."""
    kernel_dir = kernel_dir.resolve()
    dest = dest.resolve()
    files, skipped = collect_kernel_files(kernel_dir)
    if not files:
        raise ValueError(f"kernel directory contains no packable files: {kernel_dir}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = (
        dest.parent / f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}.7z"
    ).resolve()
    list_fd, list_name = tempfile.mkstemp(prefix="kameleo_7z_list_", suffix=".txt")
    list_path = Path(list_name).resolve()
    try:
        # When kernel_dir.name == kernel_id, run from kernel_dir.parent so entries live under
        # `<kernel_id>/...`; otherwise run inside kernel_dir so entries start at `browser/...`
        # (and archive stem is `<kernel_id>.7z`, unwrapped identically by kernel_mgr.rs).
        if kernel_dir.name == kernel_id:
            cwd = kernel_dir.parent
            lines = [f"{kernel_id}/{rel}" for _, rel in files]
        else:
            cwd = kernel_dir
            lines = [rel for _, rel in files]
        with os.fdopen(list_fd, "w", encoding="utf-8", newline="\n") as lfh:
            lfh.write("\n".join(lines) + "\n")
        _run_sevenz(
            sevenz_bin,
            [
                "a",
                "-t7z",
                "-mx=5",
                "-m0=lzma2",
                "-ms=on",
                "-bd",
                "-y",
                "-scsUTF-8",
                str(tmp_path),
                f"@{list_path}",
            ],
            cwd=cwd,
        )
        os.replace(tmp_path, dest)
    finally:
        if list_path.exists():
            try:
                list_path.unlink()
            except OSError:
                pass
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    digest, size = sha256_file(dest)
    return digest, size, len(files), skipped


def _validate_pe_exe(path: Path, label: str) -> None:
    if not path.is_file():
        raise FileNotFoundError(f"{label} not found: {path}")
    size = path.stat().st_size
    if size < 64:
        raise ValueError(f"{label} is empty or too small (< 64 bytes): {path}")
    with path.open("rb") as fh:
        magic = fh.read(2)
    if magic != b"MZ":
        raise ValueError(f"{label} does not start with PE 'MZ' header: {path}")


def _join_base_url(base_url: str | None, filename: str) -> str:
    if not base_url:
        return filename
    return f"{base_url.rstrip('/')}/{filename}"


def _validate_base_url(base_url: str) -> str:
    cleaned = base_url.strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in cleaned):
        raise ValueError("--base-url must not contain whitespace or control characters")
    if not is_absolute_http_url(cleaned):
        raise ValueError("--base-url must start with https:// or http://")
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("--base-url must not contain embedded credentials")
    if not parsed.hostname:
        raise ValueError("--base-url missing hostname")
    if parsed.query or parsed.fragment:
        raise ValueError("--base-url must not contain query string or fragment")
    return cleaned.rstrip("/")


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------


def cmd_keygen(args: argparse.Namespace) -> int:
    priv_path = Path(args.out_priv)
    pub_path = Path(args.out_pub)
    if not args.force:
        for p in (priv_path, pub_path):
            if p.exists():
                print(
                    f"[error] refusing to overwrite existing file: {p} (pass --force to overwrite)",
                    file=sys.stderr,
                )
                return 1
    if priv_path.resolve(strict=False) == pub_path.resolve(strict=False):
        print("[error] --out-priv and --out-pub must be different paths", file=sys.stderr)
        return 1

    seed = secrets.token_bytes(32)
    pub = ed25519_public_key(seed)
    atomic_write_bytes(priv_path, (seed.hex() + "\n").encode("ascii"), private=True)
    atomic_write_bytes(pub_path, (pub.hex() + "\n").encode("ascii"))

    print(f"[ok] Generated Ed25519 keypair:")
    print(f"  private key : {priv_path} (64 hex, 32-byte seed)")
    print(f"  public key  : {pub_path} (64 hex)")
    print(f"  public hex  : {pub.hex()}")
    print(
        "[WARNING] NEVER commit, upload, or share the private key file! "
        "Store it offline in a safe location and only distribute the public key."
    )
    return 0


def cmd_sign(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    priv_path = Path(args.priv)
    sig_path = Path(args.out) if args.out else Path(f"{manifest_path}.sig")

    if not manifest_path.is_file():
        print(f"[error] manifest file not found: {manifest_path}", file=sys.stderr)
        return 1
    if not priv_path.is_file():
        print(f"[error] private key file not found: {priv_path}", file=sys.stderr)
        return 1

    raw_manifest = manifest_path.read_bytes()
    if not args.raw:
        validate_manifest_bytes(raw_manifest)
    seed = parse_private_key(priv_path.read_bytes())
    pub = ed25519_public_key(seed)
    sig = ed25519_sign(seed, raw_manifest)

    if not ed25519_verify(pub, raw_manifest, sig):
        raise RuntimeError("internal error: generated Ed25519 signature failed self-verification")

    atomic_write_bytes(sig_path, (sig.hex() + "\n").encode("ascii"))
    print(f"[ok] Signed {manifest_path} ({len(raw_manifest)} bytes) -> {sig_path}")
    print(f"  public key : {pub.hex()}")
    print(f"  signature  : {sig.hex()}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    if not manifest_path.is_file():
        print(f"[error] manifest file not found: {manifest_path}", file=sys.stderr)
        return 1

    raw_manifest = manifest_path.read_bytes()
    sig_checked = False
    pub_hex = ""

    if not args.no_sig:
        if not args.pub and not args.pub_hex:
            print(
                "[error] provide --pub <pub.key> or --pub-hex <hex|b64> "
                "(or pass --no-sig to validate schema/files only)",
                file=sys.stderr,
            )
            return 1
        if args.pub:
            pub_path = Path(args.pub)
            if not pub_path.is_file():
                print(f"[error] public key file not found: {pub_path}", file=sys.stderr)
                return 1
            pub_bytes = parse_public_key(pub_path.read_text(encoding="ascii"))
        else:
            pub_bytes = parse_public_key(args.pub_hex)

        sig_path = Path(args.sig) if args.sig else Path(f"{manifest_path}.sig")
        if not sig_path.is_file():
            print(f"[error] signature file not found: {sig_path}", file=sys.stderr)
            return 1
        sig_bytes = parse_signature(sig_path.read_bytes())
        if not ed25519_verify(pub_bytes, raw_manifest, sig_bytes):
            print(f"[error] Ed25519 signature verification FAILED for {manifest_path}", file=sys.stderr)
            return 1
        sig_checked = True
        pub_hex = pub_bytes.hex()

    manifest = validate_manifest_bytes(raw_manifest)
    components: dict[str, dict[str, Any]] = manifest["components"]

    checked_files = 0
    skipped_remote = 0
    if args.check_files:
        feed_dir = Path(args.feed_dir) if args.feed_dir else manifest_path.parent
        for comp in COMPONENT_ORDER:
            entry = components.get(comp)
            if entry is None:
                continue
            url = entry["url"]
            if is_absolute_http_url(url):
                print(f"  [skip remote] {comp}: {url}")
                skipped_remote += 1
                continue
            file_path = resolve_relative_feed_file(feed_dir, url)
            actual_sha, actual_size = sha256_file(file_path)
            expected_size = entry["size"]
            expected_sha = entry["sha256"].lower()
            if actual_size != expected_size:
                print(
                    f"[error] {comp} ({url}) size mismatch: expected {expected_size}, got {actual_size}",
                    file=sys.stderr,
                )
                return 1
            if actual_sha != expected_sha:
                print(
                    f"[error] {comp} ({url}) sha256 mismatch: expected {expected_sha}, got {actual_sha}",
                    file=sys.stderr,
                )
                return 1
            checked_files += 1
            print(f"  [file ok] {comp}: {url} ({format_size_mb(actual_size)}, sha256={actual_sha[:16]}...)")

    sig_note = f"Ed25519 verified (pub={pub_hex[:16]}...)" if sig_checked else "signature skipped (--no-sig)"
    files_note = (
        f", {checked_files} local file(s) verified"
        + (f", {skipped_remote} remote skipped" if skipped_remote else "")
        if args.check_files
        else ""
    )
    print(
        f"[ok] {manifest_path}: schema v{manifest['schema']}, "
        f"{len(components)} component(s), {sig_note}{files_note}"
    )
    return 0


def _parse_only_list(values: list[str] | None) -> set[str] | None:
    if not values:
        return None
    selected: set[str] = set()
    for raw in values:
        for tok in raw.split(","):
            name = tok.strip().lower()
            if not name:
                continue
            if name not in ALLOWED_FORMATS:
                raise ValueError(
                    f"unknown component in --only: {name!r} (allowed: {', '.join(COMPONENT_ORDER)})"
                )
            selected.add(name)
    if not selected:
        raise ValueError("--only did not specify any valid component")
    return selected


def _resolve_published_at(raw: str | None) -> str:
    if raw:
        _parse_rfc3339(raw)
        return raw
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _resolve_notes(args: argparse.Namespace) -> str:
    if args.notes_file:
        return Path(args.notes_file).read_text(encoding="utf-8").strip()
    return args.notes if args.notes is not None else ""


def _resolve_cdb_version(cdb_path: Path, explicit: str | None) -> str:
    if explicit:
        return explicit.strip()
    ver_file = Path(f"{cdb_path}.ver")
    if ver_file.is_file():
        content = ver_file.read_text(encoding="utf-8", errors="replace").strip()
        if content:
            return content
    mtime = datetime.datetime.fromtimestamp(cdb_path.stat().st_mtime, tz=datetime.timezone.utc)
    return mtime.strftime("%Y.%m.%d")


def _build_exe_component(
    *,
    comp: str,
    exe_name: str,
    src_path: Path,
    version: str,
    fmt: str,
    out_dir: Path,
    base_url: str | None,
    zip_level: int,
    notes: str | None,
) -> tuple[dict[str, Any], str]:
    _validate_pe_exe(src_path, comp)
    if fmt == "raw":
        filename = exe_name
        sha, size = atomic_copy_file(src_path, out_dir / filename)
    elif fmt == "zip":
        filename = f"{exe_name}.zip"
        sha, size = pack_single_file_zip(src_path, exe_name, out_dir / filename, compresslevel=zip_level)
    else:
        raise ValueError(f"unsupported format {fmt!r} for {comp}")
    if size > MAX_COMPONENT_SIZE[comp]:
        raise ValueError(f"{comp} artifact {filename} exceeds max size {MAX_COMPONENT_SIZE[comp]} bytes")
    entry: dict[str, Any] = {
        "version": version,
        "url": _join_base_url(base_url, filename),
        "sha256": sha,
        "size": size,
        "format": fmt,
    }
    if notes:
        entry["notes"] = notes
    return entry, filename


def _build_cdb_component(
    *,
    src_path: Path,
    version: str,
    fmt: str,
    out_dir: Path,
    base_url: str | None,
    zip_level: int,
    sevenz_bin: str | None,
    notes: str | None,
) -> tuple[dict[str, Any], str]:
    if not src_path.is_file():
        raise FileNotFoundError(f"c.db not found: {src_path}")
    if src_path.stat().st_size <= 0:
        raise ValueError(f"c.db is empty: {src_path}")
    if fmt == "raw":
        filename = "c.db"
        sha, size = atomic_copy_file(src_path, out_dir / filename)
    elif fmt == "zip":
        filename = "c.db.zip"
        sha, size = pack_single_file_zip(src_path, "c.db", out_dir / filename, compresslevel=zip_level)
    elif fmt == "7z":
        if not sevenz_bin:
            raise RuntimeError(
                "--cdb-format 7z requested, but 7z CLI was not found (install 7-Zip, "
                "pass --sevenz <path>, or use --cdb-format zip)"
            )
        filename = "c.db.7z"
        sha, size = pack_single_file_7z(src_path, out_dir / filename, sevenz_bin, arcname="c.db")
    else:
        raise ValueError(f"unsupported cdb format: {fmt!r}")
    if size > MAX_COMPONENT_SIZE["cdb"]:
        raise ValueError(f"cdb artifact {filename} exceeds max size {MAX_COMPONENT_SIZE['cdb']} bytes")
    entry: dict[str, Any] = {
        "version": version,
        "url": _join_base_url(base_url, filename),
        "sha256": sha,
        "size": size,
        "format": fmt,
    }
    if notes:
        entry["notes"] = notes
    return entry, filename


def _build_kernel_component(
    *,
    engine: str,
    src_dir: Path | None,
    src_archive: Path | None,
    explicit_id: str | None,
    explicit_version: str | None,
    min_app_version: str | None,
    kernel_format: str,
    out_dir: Path,
    base_url: str | None,
    zip_level: int,
    sevenz_bin: str | None,
    notes: str | None,
) -> tuple[dict[str, Any], str, str]:
    expected_exe = "chrome.exe" if engine == "chroma" else "firefox.exe"
    extra_info = ""

    if src_archive is not None:
        if not src_archive.is_file():
            raise FileNotFoundError(f"{engine} archive not found: {src_archive}")
        ext = src_archive.suffix.lower()
        if ext == ".zip":
            fmt = "zip"
            zip_id, zip_ver = inspect_kernel_zip(src_archive, engine)
        elif ext == ".7z":
            fmt = "7z"
            zip_id, zip_ver = None, None
        else:
            raise ValueError(f"{engine} archive must end with .zip or .7z: {src_archive}")

        raw_id = explicit_id or zip_id or sanitize_kernel_stem(src_archive.stem)
        kernel_id = ensure_kernel_id_prefix(sanitize_kernel_stem(raw_id), engine)
        validate_kernel_id(engine, kernel_id)

        version = explicit_version or zip_ver
        if not version:
            raise ValueError(
                f"could not auto-detect {engine} version from {src_archive}; pass --{engine}-version"
            )
        filename = f"{kernel_id}.{fmt}"
        sha, size = atomic_copy_file(src_archive, out_dir / filename)
        extra_info = f"copied archive ({fmt})"
    elif src_dir is not None:
        if not src_dir.is_dir():
            raise FileNotFoundError(f"{engine} directory not found: {src_dir}")
        if is_reparse_or_symlink(src_dir):
            raise ValueError(f"refusing symlink/junction kernel dir: {src_dir}")
        if not (src_dir / "browser" / expected_exe).is_file():
            raise ValueError(
                f"invalid {engine} kernel dir (missing browser/{expected_exe}): {src_dir}"
            )
        raw_id = explicit_id or sanitize_kernel_stem(src_dir.name)
        kernel_id = ensure_kernel_id_prefix(sanitize_kernel_stem(raw_id), engine)
        validate_kernel_id(engine, kernel_id)

        auto_ver = (
            read_chroma_version(src_dir)
            if engine == "chroma"
            else read_junglefox_version(src_dir)
        )
        version = explicit_version or auto_ver
        if not version:
            hint = "browser/<ver>.manifest" if engine == "chroma" else "browser/application.ini"
            raise ValueError(
                f"could not read {engine} version from {src_dir}/{hint}; pass --{engine}-version"
            )

        if kernel_format == "auto":
            fmt = "7z" if sevenz_bin else "zip"
        else:
            fmt = kernel_format

        filename = f"{kernel_id}.{fmt}"
        if fmt == "zip":
            sha, size, packed_n, skipped_n = pack_kernel_zip(
                src_dir, kernel_id, out_dir / filename, compresslevel=zip_level
            )
        elif fmt == "7z":
            if not sevenz_bin:
                raise RuntimeError(
                    f"--kernel-format 7z requested for {engine}, but 7z CLI was not found "
                    "(install 7-Zip, pass --sevenz <path>, or use --kernel-format zip)"
                )
            sha, size, packed_n, skipped_n = pack_kernel_7z(
                src_dir, kernel_id, out_dir / filename, sevenz_bin
            )
        else:
            raise ValueError(f"unsupported kernel format: {fmt!r}")
        extra_info = f"{packed_n} files packed, {skipped_n} skipped"
    else:
        raise ValueError(f"no source provided for {engine}")

    if size > MAX_COMPONENT_SIZE[engine]:
        raise ValueError(
            f"{engine} artifact {filename} exceeds max size {MAX_COMPONENT_SIZE[engine]} bytes"
        )

    entry: dict[str, Any] = {
        "id": kernel_id,
        "version": version.strip(),
        "url": _join_base_url(base_url, filename),
        "sha256": sha,
        "size": size,
        "format": fmt,
    }
    if min_app_version:
        entry["minAppVersion"] = min_app_version.strip()
    if notes:
        entry["notes"] = notes
    return entry, filename, extra_info


def cmd_build(args: argparse.Namespace) -> int:
    channel = args.channel.strip()
    if not channel:
        raise ValueError("--channel must be non-empty")
    published_at = _resolve_published_at(args.published_at)
    notes = _resolve_notes(args)
    base_url = _validate_base_url(args.base_url) if args.base_url else None
    only = _parse_only_list(args.only)

    if args.zip_level < 0 or args.zip_level > 9:
        raise ValueError("--zip-level must be between 0 and 9")

    for flag, raw_mv in (
        ("--min-app-version", args.min_app_version),
        ("--chroma-min-app-version", args.chroma_min_app_version),
        ("--junglefox-min-app-version", args.junglefox_min_app_version),
    ):
        if raw_mv is not None and not SEMVER_2_RE.fullmatch(raw_mv.strip()):
            raise ValueError(
                f"{flag} must be a valid SemVer 2.0.0 string (MAJOR.MINOR.PATCH), got {raw_mv!r}"
            )

    # Pre-load & validate signing key before mutating out_dir or manifest.json.
    signing_seed: bytes | None = None
    signing_pub: bytes | None = None
    if args.priv:
        priv_path = Path(args.priv)
        if not priv_path.is_file():
            raise FileNotFoundError(f"private key file not found: {priv_path}")
        signing_seed = parse_private_key(priv_path.read_bytes())
        signing_pub = ed25519_public_key(signing_seed)

    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # Resolve app/engine version
    cargo_version: str | None = None
    if args.cargo_toml:
        cargo_version = read_cargo_version(Path(args.cargo_toml))
    app_version = args.app_version.strip() if args.app_version else cargo_version
    engine_version = args.engine_version.strip() if args.engine_version else app_version

    # Load existing manifest if merging
    merged_components: dict[str, dict[str, Any]] = {}
    if args.merge_existing:
        old_path = Path(args.merge_existing)
        if not old_path.is_file():
            raise FileNotFoundError(f"--merge-existing file not found: {old_path}")
        old_manifest = validate_manifest_bytes(old_path.read_bytes())
        merged_components = copy.deepcopy(old_manifest["components"])

    # Discover candidate inputs from --runtime-dir + explicit overrides
    runtime_dir = Path(args.runtime_dir) if args.runtime_dir else None
    if runtime_dir is not None and not runtime_dir.is_dir():
        raise FileNotFoundError(f"--runtime-dir not found: {runtime_dir}")

    def _want(comp: str, has_explicit: bool, has_auto: bool) -> bool:
        if only is not None:
            return comp in only
        return has_explicit or has_auto

    app_src = Path(args.app) if args.app else (
        runtime_dir / "Kameleo.exe"
        if runtime_dir and (runtime_dir / "Kameleo.exe").is_file()
        else None
    )
    engine_src = Path(args.engine) if args.engine else (
        runtime_dir / "kameleo-engine.exe"
        if runtime_dir and (runtime_dir / "kameleo-engine.exe").is_file()
        else None
    )
    cdb_src = Path(args.cdb) if args.cdb else (
        runtime_dir / "c.db"
        if runtime_dir and (runtime_dir / "c.db").is_file()
        else None
    )
    kernels_root = runtime_dir / "kernels" if runtime_dir else None

    chroma_archive = Path(args.chroma_archive) if args.chroma_archive else None
    chroma_dir = (
        Path(args.chroma_dir)
        if args.chroma_dir
        else (
            None
            if chroma_archive is not None
            else (find_highest_kernel_dir(kernels_root, "chroma") if kernels_root else None)
        )
    )
    jf_archive = Path(args.junglefox_archive) if args.junglefox_archive else None
    jf_dir = (
        Path(args.junglefox_dir)
        if args.junglefox_dir
        else (
            None
            if jf_archive is not None
            else (find_highest_kernel_dir(kernels_root, "junglefox") if kernels_root else None)
        )
    )

    need_7z = (
        args.cdb_format == "7z"
        or args.kernel_format in ("7z", "auto")
        or args.sevenz is not None
    )
    sevenz_bin = find_sevenz(args.sevenz) if need_7z else None

    built_files: list[tuple[str, str, int, str, str]] = []  # (label, rel_name, size, sha, note)
    built_set: set[str] = set()

    if _want("app", args.app is not None, app_src is not None):
        if app_src is None:
            raise FileNotFoundError("component 'app' requested, but Kameleo.exe was not found (pass --app or --runtime-dir)")
        if not app_version:
            raise ValueError("component 'app' requires --app-version (or --cargo-toml)")
        entry, fname = _build_exe_component(
            comp="app",
            exe_name="Kameleo.exe",
            src_path=app_src,
            version=app_version,
            fmt=args.compress_exe,
            out_dir=out_dir,
            base_url=base_url,
            zip_level=args.zip_level,
            notes=args.app_notes,
        )
        merged_components["app"] = entry
        built_set.add("app")
        built_files.append(("app", fname, entry["size"], entry["sha256"], f"v{entry['version']} ({entry['format']})"))

    if _want("engine", args.engine is not None, engine_src is not None):
        if engine_src is None:
            raise FileNotFoundError(
                "component 'engine' requested, but kameleo-engine.exe was not found (pass --engine or --runtime-dir)"
            )
        if not engine_version:
            raise ValueError("component 'engine' requires --app-version / --engine-version (or --cargo-toml)")
        entry, fname = _build_exe_component(
            comp="engine",
            exe_name="kameleo-engine.exe",
            src_path=engine_src,
            version=engine_version,
            fmt=args.compress_exe,
            out_dir=out_dir,
            base_url=base_url,
            zip_level=args.zip_level,
            notes=args.engine_notes,
        )
        merged_components["engine"] = entry
        built_set.add("engine")
        built_files.append(("engine", fname, entry["size"], entry["sha256"], f"v{entry['version']} ({entry['format']})"))

    if _want("cdb", args.cdb is not None, cdb_src is not None):
        if cdb_src is None:
            raise FileNotFoundError("component 'cdb' requested, but c.db was not found (pass --cdb or --runtime-dir)")
        cdb_ver = _resolve_cdb_version(cdb_src, args.cdb_version)
        entry, fname = _build_cdb_component(
            src_path=cdb_src,
            version=cdb_ver,
            fmt=args.cdb_format,
            out_dir=out_dir,
            base_url=base_url,
            zip_level=args.zip_level,
            sevenz_bin=sevenz_bin,
            notes=args.cdb_notes,
        )
        merged_components["cdb"] = entry
        built_set.add("cdb")
        built_files.append(("cdb", fname, entry["size"], entry["sha256"], f"v{entry['version']} ({entry['format']})"))

    if _want("chroma", (args.chroma_dir is not None or args.chroma_archive is not None), (chroma_dir is not None)):
        if chroma_dir is None and chroma_archive is None:
            raise FileNotFoundError(
                "component 'chroma' requested, but no kernels/chroma-* dir was found "
                "(pass --chroma-dir, --chroma-archive, or --runtime-dir)"
            )
        entry, fname, extra = _build_kernel_component(
            engine="chroma",
            src_dir=chroma_dir,
            src_archive=chroma_archive,
            explicit_id=args.chroma_id,
            explicit_version=args.chroma_version,
            min_app_version=args.chroma_min_app_version or args.min_app_version,
            kernel_format=args.kernel_format,
            out_dir=out_dir,
            base_url=base_url,
            zip_level=args.zip_level,
            sevenz_bin=sevenz_bin,
            notes=args.chroma_notes,
        )
        merged_components["chroma"] = entry
        built_set.add("chroma")
        built_files.append(("chroma", fname, entry["size"], entry["sha256"], f"{entry['id']} v{entry['version']} ({extra})"))

    if _want("junglefox", (args.junglefox_dir is not None or args.junglefox_archive is not None), (jf_dir is not None)):
        if jf_dir is None and jf_archive is None:
            raise FileNotFoundError(
                "component 'junglefox' requested, but no kernels/junglefox-* dir was found "
                "(pass --junglefox-dir, --junglefox-archive, or --runtime-dir)"
            )
        entry, fname, extra = _build_kernel_component(
            engine="junglefox",
            src_dir=jf_dir,
            src_archive=jf_archive,
            explicit_id=args.junglefox_id,
            explicit_version=args.junglefox_version,
            min_app_version=args.junglefox_min_app_version or args.min_app_version,
            kernel_format=args.kernel_format,
            out_dir=out_dir,
            base_url=base_url,
            zip_level=args.zip_level,
            sevenz_bin=sevenz_bin,
            notes=args.junglefox_notes,
        )
        merged_components["junglefox"] = entry
        built_set.add("junglefox")
        built_files.append(("junglefox", fname, entry["size"], entry["sha256"], f"{entry['id']} v{entry['version']} ({extra})"))

    if not merged_components:
        raise ValueError(
            "no components selected or detected; pass --runtime-dir, explicit component flags "
            "(--app/--engine/--cdb/--chroma-dir/--junglefox-dir), or --merge-existing"
        )

    ordered_components = {
        comp: merged_components[comp]
        for comp in COMPONENT_ORDER
        if comp in merged_components
    }

    manifest: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "channel": channel,
        "publishedAt": published_at,
        "notes": notes,
        "components": ordered_components,
    }
    manifest_text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    manifest_bytes = manifest_text.encode("utf-8")
    validate_manifest_bytes(manifest_bytes)

    manifest_path = out_dir / "manifest.json"
    atomic_write_bytes(manifest_path, manifest_bytes)
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

    sig_path: Path | None = None
    sig_bytes: bytes | None = None
    pub_hex: str | None = None
    if signing_seed is not None and signing_pub is not None:
        sig = ed25519_sign(signing_seed, manifest_bytes)
        if not ed25519_verify(signing_pub, manifest_bytes, sig):
            raise RuntimeError("internal error: generated Ed25519 signature failed self-verification")
        sig_bytes = (sig.hex() + "\n").encode("ascii")
        sig_path = out_dir / "manifest.json.sig"
        atomic_write_bytes(sig_path, sig_bytes)
        pub_hex = signing_pub.hex()

    # Concise upload checklist
    print(f"[ok] Built update feed in: {out_dir}")
    print(f"  channel     : {channel}")
    print(f"  publishedAt : {published_at}")
    if base_url:
        print(f"  baseUrl     : {base_url}")
    if pub_hex:
        print(f"  signed      : yes (Ed25519 pub={pub_hex})")
    else:
        print("  signed      : no (pass --priv <priv.key> to generate manifest.json.sig)")

    print("\nUpload checklist (upload binary artifacts first, manifest.json & .sig last):")
    for label, fname, size, sha, info in built_files:
        print(f"  [NEW ] {fname:<46} {format_size_mb(size):>10}  sha256={sha}  # {label}: {info}")
    for comp in COMPONENT_ORDER:
        if comp in ordered_components and comp not in built_set:
            entry = ordered_components[comp]
            url = entry["url"]
            exists_tag = "present" if (not is_absolute_http_url(url) and (out_dir / url).is_file()) else (
                "remote" if is_absolute_http_url(url) else "not in --out (keep on server)"
            )
            print(
                f"  [KEPT] {url:<46} {format_size_mb(entry['size']):>10}  "
                f"sha256={entry['sha256']}  # {comp}: v{entry['version']} [{exists_tag}]"
            )
    if sig_path is not None and sig_bytes is not None:
        sig_sha = hashlib.sha256(sig_bytes).hexdigest()
        print(f"  [META] {'manifest.json.sig':<46} {format_size_mb(len(sig_bytes)):>10}  sha256={sig_sha}")
    print(f"  [META] {'manifest.json':<46} {format_size_mb(len(manifest_bytes)):>10}  sha256={manifest_sha}")
    return 0


# ---------------------------------------------------------------------------
# Argument parser & entrypoint
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="make_update_feed.py",
        description="Kameleo v2.2.0 modular online-update feed packager & Ed25519 CLI (stdlib only).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # keygen
    p_key = sub.add_parser("keygen", help="Generate a new RFC 8032 Ed25519 keypair.")
    p_key.add_argument("--out-priv", required=True, help="Output path for private key (64 hex seed).")
    p_key.add_argument("--out-pub", required=True, help="Output path for public key (64 hex).")
    p_key.add_argument("--force", action="store_true", help="Overwrite existing key files.")
    p_key.set_defaults(func=cmd_keygen)

    # sign
    p_sign = sub.add_parser("sign", help="Sign manifest.json exact raw bytes with Ed25519.")
    p_sign.add_argument("--manifest", required=True, help="Path to manifest.json.")
    p_sign.add_argument(
        "--priv",
        required=True,
        help="Path to private key (64-hex seed, 128-hex seed+pub, or base64 32/64B).",
    )
    p_sign.add_argument("--out", default=None, help="Output .sig path (default: <manifest>.sig).")
    p_sign.add_argument(
        "--raw",
        action="store_true",
        help="Skip manifest JSON schema validation and sign arbitrary raw bytes.",
    )
    p_sign.set_defaults(func=cmd_sign)

    # verify
    p_ver = sub.add_parser("verify", help="Verify manifest.json.sig, manifest schema, and files.")
    p_ver.add_argument("--manifest", required=True, help="Path to manifest.json.")
    pub_grp = p_ver.add_mutually_exclusive_group()
    pub_grp.add_argument("--pub", default=None, help="Path to public key file (64-hex or base64 32B).")
    pub_grp.add_argument("--pub-hex", default=None, help="Inline public key (64-hex or base64 32B).")
    pub_grp.add_argument(
        "--no-sig",
        action="store_true",
        help="Skip Ed25519 signature check and only validate schema (and --check-files if set).",
    )
    p_ver.add_argument("--sig", default=None, help="Path to .sig file (default: <manifest>.sig).")
    p_ver.add_argument(
        "--check-files",
        action="store_true",
        help="Verify every relative component file exists in feed dir with matching size and SHA-256.",
    )
    p_ver.add_argument(
        "--feed-dir",
        default=None,
        help="Override base directory used by --check-files (default: manifest directory).",
    )
    p_ver.set_defaults(func=cmd_verify)

    # build
    p_bld = sub.add_parser("build", help="Package components and generate manifest.json.")
    p_bld.add_argument("--out", required=True, help="Output feed directory.")
    p_bld.add_argument("--channel", default="stable", help="Release channel name (default: stable).")
    notes_grp = p_bld.add_mutually_exclusive_group()
    notes_grp.add_argument("--notes", default=None, help="Release notes text.")
    notes_grp.add_argument("--notes-file", default=None, help="UTF-8 file containing release notes.")
    p_bld.add_argument(
        "--published-at",
        default=None,
        help="RFC 3339 timestamp (default: current UTC time, e.g. 2026-12-09T00:00:00Z).",
    )
    p_bld.add_argument(
        "--runtime-dir",
        default=None,
        help="Portable runtime directory to auto-detect Kameleo.exe, kameleo-engine.exe, c.db, kernels/*.",
    )
    p_bld.add_argument(
        "--only",
        action="append",
        default=None,
        help="Comma-separated subset of components to build: app,engine,cdb,chroma,junglefox.",
    )
    p_bld.add_argument(
        "--merge-existing",
        default=None,
        help="Path to an older manifest.json whose unchanged component entries should be preserved.",
    )

    p_bld.add_argument("--app", default=None, help="Explicit path to Kameleo.exe.")
    p_bld.add_argument("--engine", default=None, help="Explicit path to kameleo-engine.exe.")
    p_bld.add_argument("--cdb", default=None, help="Explicit path to c.db.")

    ch_grp = p_bld.add_mutually_exclusive_group()
    ch_grp.add_argument("--chroma-dir", default=None, help="Explicit Chroma kernel directory.")
    ch_grp.add_argument("--chroma-archive", default=None, help="Pre-packed Chroma .7z or .zip archive.")

    jf_grp = p_bld.add_mutually_exclusive_group()
    jf_grp.add_argument("--junglefox-dir", default=None, help="Explicit Junglefox kernel directory.")
    jf_grp.add_argument("--junglefox-archive", default=None, help="Pre-packed Junglefox .7z or .zip archive.")

    p_bld.add_argument("--cargo-toml", default=None, help="Read default app/engine version from Cargo.toml.")
    p_bld.add_argument("--app-version", default=None, help="Version string for app (and default for engine).")
    p_bld.add_argument("--engine-version", default=None, help="Override version string for engine.")
    p_bld.add_argument("--cdb-version", default=None, help="Version string for c.db (default: c.db.ver or mtime date).")
    p_bld.add_argument("--chroma-id", default=None, help="Override Chroma kernel id.")
    p_bld.add_argument("--chroma-version", default=None, help="Override Chroma version (auto: browser/<ver>.manifest).")
    p_bld.add_argument("--junglefox-id", default=None, help="Override Junglefox kernel id.")
    p_bld.add_argument("--junglefox-version", default=None, help="Override Junglefox version (auto: application.ini).")
    p_bld.add_argument(
        "--min-app-version",
        default=None,
        help="Set minAppVersion on newly built chroma/junglefox entries.",
    )
    p_bld.add_argument("--chroma-min-app-version", default=None, help="Override minAppVersion for chroma.")
    p_bld.add_argument("--junglefox-min-app-version", default=None, help="Override minAppVersion for junglefox.")

    p_bld.add_argument("--app-notes", default=None, help="Optional release note for app component.")
    p_bld.add_argument("--engine-notes", default=None, help="Optional release note for engine component.")
    p_bld.add_argument("--cdb-notes", default=None, help="Optional release note for cdb component.")
    p_bld.add_argument("--chroma-notes", default=None, help="Optional release note for chroma component.")
    p_bld.add_argument("--junglefox-notes", default=None, help="Optional release note for junglefox component.")

    p_bld.add_argument(
        "--compress-exe",
        choices=("raw", "zip"),
        default="raw",
        help="Output format for app/engine executables (default: raw).",
    )
    p_bld.add_argument(
        "--cdb-format",
        choices=("zip", "raw", "7z"),
        default="zip",
        help="Output format for c.db (default: zip, DEFLATE).",
    )
    p_bld.add_argument(
        "--kernel-format",
        choices=("zip", "7z", "auto"),
        default="zip",
        help="Archive format when packing kernel dirs (default: zip; 'auto' uses 7z if available else zip).",
    )
    p_bld.add_argument("--sevenz", default=None, help="Path to 7z executable (used for 7z format).")
    p_bld.add_argument("--zip-level", type=int, default=6, help="ZIP DEFLATE compression level 0-9 (default: 6).")
    p_bld.add_argument(
        "--base-url",
        default=None,
        help="Optional https:// or http:// URL prefix (default emits portable relative filenames).",
    )
    p_bld.add_argument(
        "--priv",
        default=None,
        help="Optional Ed25519 private key file to auto-sign manifest.json -> manifest.json.sig.",
    )
    p_bld.set_defaults(func=cmd_build)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ValueError, FileNotFoundError, RuntimeError, OSError) as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
