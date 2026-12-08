#!/usr/bin/env python3
"""Unit & end-to-end tests for scripts/make_update_feed.py (Kameleo v2.2.0 Stage 0).

Runnable directly under isolated mode:
    python -I tests/test_v220_feed_tool.py
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_PATH = REPO_ROOT / "scripts" / "make_update_feed.py"


def _load_tool_module():
    spec = importlib.util.spec_from_file_location("make_update_feed", str(TOOL_PATH))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load {TOOL_PATH}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tool = _load_tool_module()

# Official RFC 8032 §7.1 Ed25519 test vectors (TV1 empty, TV2 1-byte, TV3 2-byte, TV5 SHA(abc))
RFC8032_VECTORS = [
    (
        "TEST 1 (empty)",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        b"",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "TEST 2 (1-byte 0x72)",
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        bytes.fromhex("72"),
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "TEST 3 (2-byte 0xaf82)",
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        bytes.fromhex("af82"),
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
    (
        "TEST SHA(abc)",
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        bytes.fromhex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        ),
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
        "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
    ),
]


def run_cli(*args: str) -> tuple[int, str, str]:
    """Invoke tool.main() in-process while capturing stdout/stderr."""
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            rc = tool.main(list(args))
        except SystemExit as exc:
            rc = int(exc.code) if isinstance(exc.code, int) else 1
    return rc, out.getvalue(), err.getvalue()


def make_minimal_manifest(sha: str = "a" * 64, size: int = 128) -> bytes:
    obj = {
        "schema": 1,
        "channel": "stable",
        "publishedAt": "2026-12-09T00:00:00Z",
        "notes": "test manifest",
        "components": {
            "app": {
                "version": "2.2.0",
                "url": "Kameleo.exe",
                "sha256": sha,
                "size": size,
                "format": "raw",
            }
        },
    }
    return (json.dumps(obj, indent=2) + "\n").encode("utf-8")


def build_synthetic_runtime(root: Path) -> Path:
    rt = root / "runtime"
    rt.mkdir(parents=True, exist_ok=True)

    # Fake PE executables with MZ magic
    (rt / "Kameleo.exe").write_bytes(b"MZ" + b"\x90" * 4094 + b"KAMELEO-APP-2.2.0")
    (rt / "kameleo-engine.exe").write_bytes(b"MZ" + b"\xcc" * 2046 + b"KAMELEO-ENGINE-2.2.0")

    # Fake c.db (non-empty binary payload)
    (rt / "c.db").write_bytes(b"SQLite format 3\x00" + b"FAKE-CDB-DATA-" * 64)

    # Older Chroma kernel (should NOT be auto-selected over 159)
    ch_old = rt / "kernels" / "chroma-156-old" / "browser"
    ch_old.mkdir(parents=True)
    (ch_old / "chrome.exe").write_bytes(b"MZ" + b"old-chrome")
    (ch_old / "156.0.7000.1.manifest").write_text("<assembly/>", encoding="utf-8")

    # Newer Chroma kernel + ignored .log / .dmp / cache dirs
    ch_new = rt / "kernels" / "chroma-159-test"
    (ch_new / "browser").mkdir(parents=True)
    (ch_new / "browser" / "chrome.exe").write_bytes(b"MZ" + b"chrome-159-binary" * 32)
    (ch_new / "browser" / "159.0.8200.12.manifest").write_text("<assembly/>", encoding="utf-8")
    (ch_new / "browser" / "chrome.exe.manifest").write_text("<assembly/>", encoding="utf-8")
    (ch_new / "browser" / "icudtl.dat").write_bytes(b"ICU-DATA" * 16)
    (ch_new / "client-browser-interactor-chroma.dll").write_bytes(b"MZ" + b"interactor")
    # Ignored logs, rotated logs, dumps, temp files, cache dirs
    (ch_new / "debug.log").write_text("should be skipped\n", encoding="utf-8")
    (ch_new / "browser" / "CHROME.LOG").write_text("uppercase log skipped\n", encoding="utf-8")
    (ch_new / "browser" / "trace.log.1").write_text("rotated log skipped\n", encoding="utf-8")
    (ch_new / "browser" / "crash.dmp").write_bytes(b"MDMP")
    (ch_new / "browser" / "scratch.tmp").write_bytes(b"TMP")
    (ch_new / "browser" / "Thumbs.db").write_bytes(b"THUMBS")
    (ch_new / "browser" / "GPUCache").mkdir()
    (ch_new / "browser" / "GPUCache" / "data_0").write_bytes(b"gpu-cache")
    (ch_new / "Cache").mkdir()
    (ch_new / "Cache" / "entry").write_bytes(b"cache-entry")

    # Junglefox kernel + ignored log/cache2
    jf_new = rt / "kernels" / "junglefox-159-test"
    (jf_new / "browser").mkdir(parents=True)
    (jf_new / "browser" / "firefox.exe").write_bytes(b"MZ" + b"firefox-159-binary" * 24)
    (jf_new / "browser" / "application.ini").write_text(
        "[App]\nVendor=Mozilla\nName=Firefox\nCodeName=Junglefox\nVersion=159.0.1\n\n"
        "[Gecko]\nMinVersion=159.0.1\nMaxVersion=159.0.1\n",
        encoding="utf-8",
    )
    (jf_new / "browser" / "omni.ja").write_bytes(b"PK" + b"omni" * 16)
    (jf_new / "browser" / "updater.log").write_text("skip me\n", encoding="utf-8")
    (jf_new / "cache2").mkdir()
    (jf_new / "cache2" / "index").write_bytes(b"skip-cache2")

    return rt


class TestEd25519Rfc8032(unittest.TestCase):
    def test_official_rfc8032_vectors(self):
        for label, sk_hex, pk_hex, msg, sig_hex in RFC8032_VECTORS:
            with self.subTest(vector=label):
                seed = bytes.fromhex(sk_hex)
                expected_pk = bytes.fromhex(pk_hex)
                expected_sig = bytes.fromhex(sig_hex)

                derived_pk = tool.ed25519_public_key(seed)
                self.assertEqual(derived_pk.hex(), expected_pk.hex(), f"{label} pubkey mismatch")

                sig = tool.ed25519_sign(seed, msg)
                self.assertEqual(sig.hex(), expected_sig.hex(), f"{label} signature mismatch")

                self.assertTrue(
                    tool.ed25519_verify(expected_pk, msg, expected_sig),
                    f"{label} valid signature rejected",
                )

    def test_rfc8032_tv4_1023_bytes_roundtrip(self):
        # Verify deterministic signing & verification on RFC 8032 §7.1 TV4-style large payload
        seed = bytes.fromhex("f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5")
        expected_pk = "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e"
        self.assertEqual(tool.ed25519_public_key(seed).hex(), expected_pk)
        msg = bytes(range(256)) * 4  # 1024 bytes
        sig = tool.ed25519_sign(seed, msg)
        self.assertEqual(len(sig), 64)
        self.assertTrue(tool.ed25519_verify(bytes.fromhex(expected_pk), msg, sig))
        self.assertFalse(tool.ed25519_verify(bytes.fromhex(expected_pk), msg + b"\x00", sig))

    def test_tampered_message_sig_and_wrong_pubkey(self):
        seed = bytes.fromhex(RFC8032_VECTORS[2][1])
        pk = bytes.fromhex(RFC8032_VECTORS[2][2])
        other_pk = bytes.fromhex(RFC8032_VECTORS[0][2])
        msg = make_minimal_manifest()
        sig = tool.ed25519_sign(seed, msg)

        self.assertTrue(tool.ed25519_verify(pk, msg, sig))

        # Flip 1 bit in message
        tampered_msg = bytearray(msg)
        tampered_msg[10] ^= 0x01
        self.assertFalse(tool.ed25519_verify(pk, bytes(tampered_msg), sig))

        # CRLF change alters raw bytes -> must fail
        self.assertFalse(tool.ed25519_verify(pk, msg.replace(b"\n", b"\r\n"), sig))

        # Flip 1 bit in R half of sig
        tampered_r = bytearray(sig)
        tampered_r[0] ^= 0x80
        self.assertFalse(tool.ed25519_verify(pk, msg, bytes(tampered_r)))

        # Flip 1 bit in s half of sig
        tampered_s = bytearray(sig)
        tampered_s[32] ^= 0x01
        self.assertFalse(tool.ed25519_verify(pk, msg, bytes(tampered_s)))

        # Wrong public key
        self.assertFalse(tool.ed25519_verify(other_pk, msg, sig))

    def test_non_canonical_s_and_points_rejected(self):
        seed = bytes.fromhex(RFC8032_VECTORS[0][1])
        pk = bytes.fromhex(RFC8032_VECTORS[0][2])
        msg = b"canonical-check"
        sig = tool.ed25519_sign(seed, msg)
        r_bytes = sig[:32]
        s_val = int.from_bytes(sig[32:], "little")

        # s == L rejected
        self.assertFalse(tool.ed25519_verify(pk, msg, r_bytes + tool._L.to_bytes(32, "little")))

        # Malleated s' = s + L (fits in 256 bits) MUST be rejected
        malleated_s = s_val + tool._L
        self.assertLess(malleated_s, 1 << 256)
        self.assertFalse(tool.ed25519_verify(pk, msg, r_bytes + malleated_s.to_bytes(32, "little")))

        # Non-canonical y == p in R and in public key
        non_canon_y = tool._P.to_bytes(32, "little")
        self.assertFalse(tool.ed25519_verify(non_canon_y, msg, sig))
        self.assertFalse(tool.ed25519_verify(pk, msg, non_canon_y + sig[32:]))

        # Non-canonical negative zero x (y = 1, sign bit = 1)
        neg_zero = bytearray((1).to_bytes(32, "little"))
        neg_zero[31] |= 0x80
        self.assertFalse(tool.ed25519_verify(bytes(neg_zero), msg, sig))
        self.assertFalse(tool.ed25519_verify(pk, msg, bytes(neg_zero) + sig[32:]))

        # Small-order points (identity y=1, order-2 y=p-1) rejected even for matching trivial eq
        ident_enc = (1).to_bytes(32, "little")
        zero_s = (0).to_bytes(32, "little")
        self.assertFalse(tool.ed25519_verify(ident_enc, msg, ident_enc + zero_s))
        order2_enc = (tool._P - 1).to_bytes(32, "little")
        self.assertFalse(tool.ed25519_verify(order2_enc, msg, ident_enc + zero_s))
        self.assertFalse(tool.ed25519_verify(pk, msg, ident_enc + sig[32:]))

    def test_key_and_signature_encodings(self):
        seed = bytes.fromhex(RFC8032_VECTORS[1][1])
        pk = bytes.fromhex(RFC8032_VECTORS[1][2])
        msg = make_minimal_manifest()
        sig = tool.ed25519_sign(seed, msg)

        # Private key: 64-hex, 128-hex (seed+pub), base64 32B, base64 64B
        self.assertEqual(tool.parse_private_key((seed.hex() + "\n").encode("ascii")), seed)
        self.assertEqual(tool.parse_private_key(seed.hex().upper().encode("ascii")), seed)
        self.assertEqual(tool.parse_private_key(((seed + pk).hex() + "\r\n").encode("ascii")), seed)
        self.assertEqual(tool.parse_private_key(base64.b64encode(seed) + b"\n"), seed)
        self.assertEqual(tool.parse_private_key(base64.b64encode(seed + pk)), seed)

        # Mismatched embedded pub in 64B private key must fail
        bad_pub = bytes([pk[0] ^ 1]) + pk[1:]
        with self.assertRaises(ValueError):
            tool.parse_private_key((seed + bad_pub).hex().encode("ascii"))
        with self.assertRaises(ValueError):
            tool.parse_private_key(base64.b64encode(seed + bad_pub))

        # Garbage 32 bytes must fail
        with self.assertRaises(ValueError):
            tool.parse_private_key(b"not-a-valid-key-of-length-32!!!!")

        # Public key: 64-hex and base64 32B
        self.assertEqual(tool.parse_public_key(f"  {pk.hex().upper()}\n"), pk)
        self.assertEqual(tool.parse_public_key(base64.b64encode(pk).decode("ascii") + "\n"), pk)
        with self.assertRaises(ValueError):
            tool.parse_public_key("abcd")

        # Signature: 128-hex, base64 64B, raw 64B (incl. boundary whitespace byte!)
        self.assertEqual(tool.parse_signature((sig.hex() + "\n").encode("ascii")), sig)
        self.assertEqual(tool.parse_signature(f"  {sig.hex().upper()}\r\n".encode("ascii")), sig)
        self.assertEqual(tool.parse_signature(base64.b64encode(sig) + b"\n"), sig)
        self.assertEqual(tool.parse_signature(sig), sig)
        ws_raw = b"\n" + b"\x42" * 62 + b" "
        self.assertEqual(tool.parse_signature(ws_raw), ws_raw)

        # Oversized (>256B) signature rejected
        with self.assertRaises(ValueError):
            tool.parse_signature(b" " * 200 + sig.hex().encode("ascii"))


class TestSchemaValidation(unittest.TestCase):
    def test_reject_invalid_manifests(self):
        base = json.loads(make_minimal_manifest().decode("utf-8"))

        # Valid baseline
        tool.validate_manifest_obj(base)

        def assert_bad(mutator, label):
            obj = json.loads(json.dumps(base))
            mutator(obj)
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    tool.validate_manifest_obj(obj)

        assert_bad(lambda o: o.update(schema=2), "schema=2")
        assert_bad(lambda o: o.update(schema=True), "schema=bool")
        assert_bad(lambda o: o.update(publishedAt="not-a-date"), "bad publishedAt")
        assert_bad(lambda o: o["components"].update(bogus=o["components"]["app"]), "unknown comp")
        assert_bad(lambda o: o["components"]["app"].update(sha256="abc"), "short sha256")
        assert_bad(lambda o: o["components"]["app"].update(sha256="g" * 64), "non-hex sha256")
        assert_bad(lambda o: o["components"]["app"].update(size=0), "size=0")
        assert_bad(lambda o: o["components"]["app"].update(size=True), "size=bool")
        assert_bad(
            lambda o: o["components"]["app"].update(size=256 * 1024 * 1024 + 1),
            "app size over cap",
        )
        assert_bad(lambda o: o["components"]["app"].update(format="7z"), "app format 7z")
        assert_bad(
            lambda o: o["components"]["app"].update(url="file:///C:/evil.exe"),
            "file scheme url",
        )
        assert_bad(
            lambda o: o["components"]["app"].update(url="https://user:pass@host/a.exe"),
            "url credentials",
        )
        assert_bad(lambda o: o["components"]["app"].update(url="../escape.exe"), "url traversal")
        assert_bad(lambda o: o["components"]["app"].update(url="sub\\Kameleo.exe"), "url backslash")
        assert_bad(lambda o: o["components"]["app"].update(url="/Kameleo.exe"), "rooted url")
        assert_bad(
            lambda o: o["components"].update(
                chroma={
                    "version": "159.0.0.1",
                    "url": "chroma.zip",
                    "sha256": "b" * 64,
                    "size": 100,
                    "format": "zip",
                }
            ),
            "chroma missing id",
        )
        assert_bad(
            lambda o: o["components"].update(
                chroma={
                    "id": "wrong-159",
                    "version": "159.0.0.1",
                    "url": "chroma.zip",
                    "sha256": "b" * 64,
                    "size": 100,
                    "format": "zip",
                }
            ),
            "chroma bad id prefix",
        )
        assert_bad(
            lambda o: o["components"].update(
                chroma={
                    "id": "chroma-159",
                    "version": "159.0.0.1",
                    "url": "chroma.zip",
                    "sha256": "b" * 64,
                    "size": 100,
                    "format": "raw",
                }
            ),
            "chroma format raw",
        )
        assert_bad(
            lambda o: o["components"].update(
                chroma={
                    "id": "chroma-159",
                    "version": "159.0.0.1",
                    "url": "chroma.zip",
                    "sha256": "b" * 64,
                    "size": 1536 * 1024 * 1024 + 1,
                    "format": "zip",
                }
            ),
            "chroma size over cap",
        )
        assert_bad(
            lambda o: o["components"]["app"].update(minAppVersion="badver"),
            "bad minAppVersion",
        )

        # > 1 MiB manifest rejected
        with self.assertRaises(ValueError):
            tool.validate_manifest_bytes(b" " * (1024 * 1024 + 1))

    def test_rfc3339_variants(self):
        for ts in (
            "2026-12-09T00:00:00Z",
            "2026-12-09T08:30:15+08:00",
            "2026-12-09T00:00:00.123456789Z",
        ):
            tool._parse_rfc3339(ts)


class TestCliEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="kameleo_feed_test_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=False)

    def test_keygen_and_sign_verify_all_encodings(self):
        priv = self.tmp / "keys" / "release.priv"
        pub = self.tmp / "keys" / "release.pub"

        rc, out, err = run_cli("keygen", "--out-priv", str(priv), "--out-pub", str(pub))
        self.assertEqual(rc, 0, err)
        self.assertIn("NEVER commit", out)
        priv_raw = priv.read_bytes()
        pub_raw = pub.read_bytes()
        self.assertTrue(priv_raw.endswith(b"\n"))
        self.assertTrue(pub_raw.endswith(b"\n"))
        self.assertNotIn(b"\r", priv_raw)
        self.assertEqual(len(priv_raw.strip()), 64)
        self.assertEqual(len(pub_raw.strip()), 64)
        self.assertEqual(priv_raw.decode("ascii").strip(), priv_raw.decode("ascii").strip().lower())
        self.assertEqual(pub_raw.decode("ascii").strip(), pub_raw.decode("ascii").strip().lower())

        # Refuse overwrite without --force
        rc, _, err = run_cli("keygen", "--out-priv", str(priv), "--out-pub", str(pub))
        self.assertNotEqual(rc, 0)
        self.assertIn("--force", err)

        # Overwrite succeeds with --force
        rc, _, err = run_cli("keygen", "--out-priv", str(priv), "--out-pub", str(pub), "--force")
        self.assertEqual(rc, 0, err)

        # Reject identical paths
        rc, _, _ = run_cli("keygen", "--out-priv", str(priv), "--out-pub", str(priv), "--force")
        self.assertNotEqual(rc, 0)

        # Sign manifest with 64-hex key
        manifest = self.tmp / "manifest.json"
        manifest.write_bytes(make_minimal_manifest())
        rc, _, err = run_cli("sign", "--manifest", str(manifest), "--priv", str(priv))
        self.assertEqual(rc, 0, err)

        sig_hex_path = Path(f"{manifest}.sig")
        sig_hex_raw = sig_hex_path.read_bytes()
        self.assertEqual(len(sig_hex_raw), 129)  # 128 lowercase hex + \n
        self.assertTrue(sig_hex_raw.endswith(b"\n"))
        sig_hex_str = sig_hex_raw[:-1].decode("ascii")
        self.assertEqual(sig_hex_str, sig_hex_str.lower())
        sig_bytes = bytes.fromhex(sig_hex_str)

        # Re-sign using 128-hex (seed+pub), base64 32B, base64 64B -> identical deterministic sig
        seed = bytes.fromhex(priv.read_text(encoding="ascii").strip())
        pub_bytes = bytes.fromhex(pub.read_text(encoding="ascii").strip())
        for name, content in (
            ("priv128.hex", ((seed + pub_bytes).hex() + "\n").encode("ascii")),
            ("priv32.b64", base64.b64encode(seed) + b"\n"),
            ("priv64.b64", base64.b64encode(seed + pub_bytes) + b"\n"),
        ):
            kp = self.tmp / name
            kp.write_bytes(content)
            out_sig = self.tmp / f"{name}.sig"
            rc, _, err = run_cli(
                "sign", "--manifest", str(manifest), "--priv", str(kp), "--out", str(out_sig)
            )
            self.assertEqual(rc, 0, err)
            self.assertEqual(out_sig.read_bytes(), sig_hex_raw)

        # Verify all 3 .sig encodings (128-hex, base64, raw 64B) x both pub encodings (64-hex, base64)
        pub_b64 = self.tmp / "release.pub.b64"
        pub_b64.write_text(base64.b64encode(pub_bytes).decode("ascii") + "\n", encoding="ascii")

        sig_b64 = self.tmp / "manifest.b64.sig"
        sig_b64.write_text(base64.b64encode(sig_bytes).decode("ascii") + "\n", encoding="ascii")

        sig_raw = self.tmp / "manifest.raw.sig"
        sig_raw.write_bytes(sig_bytes)

        for sp in (sig_hex_path, sig_b64, sig_raw):
            for pub_flag, pub_val in (
                ("--pub", str(pub)),
                ("--pub", str(pub_b64)),
                ("--pub-hex", pub_bytes.hex()),
                ("--pub-hex", base64.b64encode(pub_bytes).decode("ascii")),
            ):
                with self.subTest(sig=sp.name, pub=pub_flag + ":" + pub_val[:12]):
                    rc, _, err = run_cli(
                        "verify", "--manifest", str(manifest), pub_flag, pub_val, "--sig", str(sp)
                    )
                    self.assertEqual(rc, 0, err)

        # Tampered sig byte fails CLI verify
        bad_sig = self.tmp / "bad.sig"
        bad_bytes = bytearray(sig_bytes)
        bad_bytes[63] ^= 0x01
        bad_sig.write_text(bad_bytes.hex() + "\n", encoding="ascii")
        rc, _, _ = run_cli("verify", "--manifest", str(manifest), "--pub", str(pub), "--sig", str(bad_sig))
        self.assertNotEqual(rc, 0)

        # Tampered manifest byte fails CLI verify
        orig_bytes = manifest.read_bytes()
        manifest.write_bytes(orig_bytes.replace(b"2.2.0", b"2.2.1"))
        rc, _, _ = run_cli("verify", "--manifest", str(manifest), "--pub", str(pub))
        self.assertNotEqual(rc, 0)

        # Wrong public key fails CLI verify
        manifest.write_bytes(orig_bytes)
        rc, _, _ = run_cli("verify", "--manifest", str(manifest), "--pub-hex", RFC8032_VECTORS[0][2])
        self.assertNotEqual(rc, 0)

    def test_build_full_synthetic_runtime_and_merge_existing(self):
        rt = build_synthetic_runtime(self.tmp)
        priv = self.tmp / "priv.key"
        pub = self.tmp / "pub.key"
        rc, _, err = run_cli("keygen", "--out-priv", str(priv), "--out-pub", str(pub))
        self.assertEqual(rc, 0, err)

        cargo_toml = self.tmp / "Cargo.toml"
        cargo_toml.write_text(
            '[workspace]\nmembers = []\n\n[workspace.package]\nversion = "2.2.0"\n',
            encoding="utf-8",
        )
        notes_file = self.tmp / "notes.txt"
        notes_file.write_text("初始全量测试发布 v2.2.0\n", encoding="utf-8")

        feed = self.tmp / "feed"
        rc, out, err = run_cli(
            "build",
            "--out",
            str(feed),
            "--runtime-dir",
            str(rt),
            "--cargo-toml",
            str(cargo_toml),
            "--cdb-version",
            "2026.12.09",
            "--min-app-version",
            "2.2.0",
            "--notes-file",
            str(notes_file),
            "--published-at",
            "2026-12-09T01:30:00Z",
            "--priv",
            str(priv),
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("Upload checklist", out)

        manifest_path = feed / "manifest.json"
        sig_path = feed / "manifest.json.sig"
        self.assertTrue(manifest_path.is_file())
        self.assertTrue(sig_path.is_file())

        # LF-only UTF-8 manifest
        raw_manifest = manifest_path.read_bytes()
        self.assertNotIn(b"\r", raw_manifest)
        self.assertTrue(raw_manifest.endswith(b"\n"))

        m = json.loads(raw_manifest.decode("utf-8"))
        self.assertEqual(m["schema"], 1)
        self.assertEqual(m["channel"], "stable")
        self.assertEqual(m["publishedAt"], "2026-12-09T01:30:00Z")
        self.assertEqual(m["notes"], "初始全量测试发布 v2.2.0")

        comps = m["components"]
        self.assertEqual(list(comps.keys()), ["app", "engine", "cdb", "chroma", "junglefox"])

        # Relative URLs & formats
        self.assertEqual(comps["app"]["url"], "Kameleo.exe")
        self.assertEqual(comps["app"]["format"], "raw")
        self.assertEqual(comps["app"]["version"], "2.2.0")
        self.assertEqual(comps["engine"]["url"], "kameleo-engine.exe")
        self.assertEqual(comps["engine"]["format"], "raw")
        self.assertEqual(comps["cdb"]["url"], "c.db.zip")
        self.assertEqual(comps["cdb"]["format"], "zip")
        self.assertEqual(comps["cdb"]["version"], "2026.12.09")

        # Auto-picked highest chroma (159 over 156) & junglefox (159)
        self.assertEqual(comps["chroma"]["id"], "chroma-159-test")
        self.assertEqual(comps["chroma"]["version"], "159.0.8200.12")
        self.assertEqual(comps["chroma"]["url"], "chroma-159-test.zip")
        self.assertEqual(comps["chroma"]["format"], "zip")
        self.assertEqual(comps["chroma"]["minAppVersion"], "2.2.0")

        self.assertEqual(comps["junglefox"]["id"], "junglefox-159-test")
        self.assertEqual(comps["junglefox"]["version"], "159.0.1")
        self.assertEqual(comps["junglefox"]["url"], "junglefox-159-test.zip")
        self.assertEqual(comps["junglefox"]["format"], "zip")
        self.assertEqual(comps["junglefox"]["minAppVersion"], "2.2.0")

        # Verify exact zip contents and excluded .log / .dmp / cache entries
        with zipfile.ZipFile(feed / "chroma-159-test.zip", "r") as zf:
            names = set(zf.namelist())
            self.assertIn("chroma-159-test/browser/chrome.exe", names)
            self.assertIn("chroma-159-test/browser/159.0.8200.12.manifest", names)
            self.assertIn("chroma-159-test/browser/icudtl.dat", names)
            self.assertIn("chroma-159-test/client-browser-interactor-chroma.dll", names)
            for n in names:
                low = n.lower()
                self.assertFalse(low.endswith(".log"), f"log leaked into zip: {n}")
                self.assertFalse(low.endswith(".log.1"), f"rotated log leaked into zip: {n}")
                self.assertFalse(low.endswith(".dmp"), f"dmp leaked into zip: {n}")
                self.assertFalse(low.endswith(".tmp"), f"tmp leaked into zip: {n}")
                self.assertNotIn("gpucache", low, f"GPUCache leaked: {n}")
                self.assertNotIn("/cache/", low, f"Cache leaked: {n}")
                self.assertNotIn("thumbs.db", low, f"Thumbs.db leaked: {n}")

        with zipfile.ZipFile(feed / "junglefox-159-test.zip", "r") as zf:
            names = set(zf.namelist())
            self.assertIn("junglefox-159-test/browser/firefox.exe", names)
            self.assertIn("junglefox-159-test/browser/application.ini", names)
            self.assertIn("junglefox-159-test/browser/omni.ja", names)
            for n in names:
                self.assertFalse(n.lower().endswith(".log"), f"jf log leaked: {n}")
                self.assertNotIn("cache2", n.lower(), f"jf cache2 leaked: {n}")

        with zipfile.ZipFile(feed / "c.db.zip", "r") as zf:
            self.assertEqual(zf.namelist(), ["c.db"])
            self.assertEqual(zf.read("c.db"), (rt / "c.db").read_bytes())

        # Exact byte sizes and SHA-256 check via direct read + CLI --check-files
        for comp, entry in comps.items():
            fp = feed / entry["url"]
            data = fp.read_bytes()
            self.assertEqual(len(data), entry["size"], f"{comp} size mismatch")
            self.assertEqual(hashlib.sha256(data).hexdigest(), entry["sha256"], f"{comp} sha mismatch")

        rc, out, err = run_cli(
            "verify", "--manifest", str(manifest_path), "--pub", str(pub), "--check-files"
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("5 local file(s) verified", out)

        # Ensure zero leftover temp files in feed dir
        leftovers = [p.name for p in feed.iterdir() if ".tmp." in p.name]
        self.assertEqual(leftovers, [])

        # Incremental update: --only app --merge-existing (in-place!)
        new_app = self.tmp / "Kameleo_221.exe"
        new_app.write_bytes(b"MZ" + b"\x41" * 5120 + b"KAMELEO-APP-2.2.1")
        rc, out, err = run_cli(
            "build",
            "--out",
            str(feed),
            "--only",
            "app",
            "--app",
            str(new_app),
            "--app-version",
            "2.2.1",
            "--notes",
            "仅修复桌面端热更新",
            "--merge-existing",
            str(manifest_path),
            "--priv",
            str(priv),
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("[NEW ]", out)
        self.assertIn("[KEPT]", out)

        m2 = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(m2["components"]["app"]["version"], "2.2.1")
        self.assertEqual(
            m2["components"]["app"]["sha256"],
            hashlib.sha256(new_app.read_bytes()).hexdigest(),
        )
        for unchanged in ("engine", "cdb", "chroma", "junglefox"):
            self.assertEqual(m2["components"][unchanged], comps[unchanged])

        rc, out, err = run_cli(
            "verify", "--manifest", str(manifest_path), "--pub", str(pub), "--check-files"
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("5 local file(s) verified", out)

        # Tamper artifact with same size -> --check-files fails on sha256
        exe_path = feed / "Kameleo.exe"
        orig_exe = exe_path.read_bytes()
        flipped = bytearray(orig_exe)
        flipped[-1] ^= 0xFF
        exe_path.write_bytes(bytes(flipped))
        rc, _, err = run_cli(
            "verify", "--manifest", str(manifest_path), "--pub", str(pub), "--check-files"
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("sha256 mismatch", err)

        # Tamper artifact with different size -> --check-files fails on size
        exe_path.write_bytes(orig_exe + b"X")
        rc, _, err = run_cli(
            "verify", "--manifest", str(manifest_path), "--pub", str(pub), "--check-files"
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("size mismatch", err)

    def test_build_zip_exe_base_url_and_prebuilt_archive(self):
        rt = build_synthetic_runtime(self.tmp)
        (rt / "c.db.ver").write_text("2026.12.10\n", encoding="utf-8")

        # First pack a prebuilt chroma zip archive
        prebuilt = self.tmp / "chroma-159-prebuilt.zip"
        tool.pack_kernel_zip(rt / "kernels" / "chroma-159-test", "chroma-159-test", prebuilt)

        feed2 = self.tmp / "feed2"
        rc, _, err = run_cli(
            "build",
            "--out",
            str(feed2),
            "--app",
            str(rt / "Kameleo.exe"),
            "--app-version",
            "2.2.0",
            "--compress-exe",
            "zip",
            "--cdb",
            str(rt / "c.db"),
            "--cdb-format",
            "raw",
            "--chroma-archive",
            str(prebuilt),
            "--base-url",
            "https://cdn.example.com/kameleo/",
        )
        self.assertEqual(rc, 0, err)

        m = json.loads((feed2 / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(m["components"]["app"]["format"], "zip")
        self.assertEqual(m["components"]["app"]["url"], "https://cdn.example.com/kameleo/Kameleo.exe.zip")
        self.assertEqual(m["components"]["cdb"]["format"], "raw")
        self.assertEqual(m["components"]["cdb"]["version"], "2026.12.10")
        self.assertEqual(m["components"]["cdb"]["url"], "https://cdn.example.com/kameleo/c.db")
        self.assertEqual(m["components"]["chroma"]["id"], "chroma-159-test")
        self.assertEqual(m["components"]["chroma"]["version"], "159.0.8200.12")
        self.assertEqual(
            m["components"]["chroma"]["url"],
            "https://cdn.example.com/kameleo/chroma-159-test.zip",
        )

        # verify --no-sig --check-files skips remote absolute URLs cleanly
        rc, out, err = run_cli(
            "verify", "--manifest", str(feed2 / "manifest.json"), "--no-sig", "--check-files"
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("3 remote skipped", out)

    def test_build_error_guards(self):
        bad_exe = self.tmp / "bad.exe"
        bad_exe.write_bytes(b"NOT_A_PE_BINARY" * 10)
        rc, _, err = run_cli(
            "build", "--out", str(self.tmp / "f"), "--app", str(bad_exe), "--app-version", "2.2.0"
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("MZ", err)

        # Tiny (< 64 bytes) MZ executable rejected (aligned with Rust validate_pe_header)
        tiny_exe = self.tmp / "tiny.exe"
        tiny_exe.write_bytes(b"MZ" + b"\x00" * 61)  # 63 bytes
        rc, _, err = run_cli(
            "build", "--out", str(self.tmp / "f"), "--app", str(tiny_exe), "--app-version", "2.2.0"
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("64", err)

        # Exact 64-byte MZ executable accepted
        min_exe = self.tmp / "min64.exe"
        min_exe.write_bytes(b"MZ" + b"\x00" * 62)
        rc, _, err = run_cli(
            "build", "--out", str(self.tmp / "f_min"), "--app", str(min_exe), "--app-version", "2.2.0"
        )
        self.assertEqual(rc, 0, err)

        # Invalid --min-app-version fails early before creating/mutating --out
        untouched_out = self.tmp / "never_created"
        rc, _, err = run_cli(
            "build",
            "--out",
            str(untouched_out),
            "--app",
            str(min_exe),
            "--app-version",
            "2.2.0",
            "--min-app-version",
            "2.2",
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("SemVer 2.0.0", err)
        self.assertFalse(untouched_out.exists())

        # --base-url with internal whitespace rejected
        rc, _, err = run_cli(
            "build",
            "--out",
            str(untouched_out),
            "--app",
            str(min_exe),
            "--app-version",
            "2.2.0",
            "--base-url",
            "https://cdn.example.com/my feed",
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("whitespace", err)

        # Missing component requested via --only
        rc, _, err = run_cli(
            "build", "--out", str(self.tmp / "f"), "--only", "engine", "--app-version", "2.2.0"
        )
        self.assertNotEqual(rc, 0)
        self.assertIn("engine", err)

        # Standalone subprocess invocation check with CREATE_NO_WINDOW
        kwargs = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "stdin": subprocess.DEVNULL,
        }
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        proc = subprocess.run([sys.executable, "-I", str(TOOL_PATH), "--help"], **kwargs)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("keygen", proc.stdout)
        self.assertIn("build", proc.stdout)

    def test_strict_semver2_and_url_whitespace_validation(self):
        base = json.loads(make_minimal_manifest().decode("utf-8"))

        for good_ver in (
            "2.2.0",
            "0.0.1",
            "2.2.0-rc.1",
            "2.2.0-0",
            "2.2.0-0a.beta-1+build.01",
            "10.20.30+20261209",
        ):
            with self.subTest(good_semver=good_ver):
                obj = json.loads(json.dumps(base))
                obj["components"]["app"]["minAppVersion"] = good_ver
                tool.validate_manifest_obj(obj)

        for bad_ver in (
            "2.2",
            "2.2.0.1",
            "02.2.0",
            "2.02.0",
            "2.2.00",
            "2.2.0-01",
            "2.2.0-",
            "2.2.0+",
            "2.2.0-alpha..1",
            "v2.2.0",
            "",
            "   ",
        ):
            with self.subTest(bad_semver=bad_ver):
                obj = json.loads(json.dumps(base))
                obj["components"]["app"]["minAppVersion"] = bad_ver
                with self.assertRaises(ValueError):
                    tool.validate_manifest_obj(obj)

        for bad_url in (
            "Kameleo 2.exe",
            "sub dir/Kameleo.exe",
            "Kameleo\t.exe",
            "Kameleo\u00a0.exe",
            "https://cdn.example.com/my feed/Kameleo.exe",
        ):
            with self.subTest(bad_url=bad_url):
                obj = json.loads(json.dumps(base))
                obj["components"]["app"]["url"] = bad_url
                with self.assertRaises(ValueError):
                    tool.validate_manifest_obj(obj)

    def test_bad_priv_fails_before_mutating_inplace_feed(self):
        rt = build_synthetic_runtime(self.tmp)
        priv = self.tmp / "ok.priv"
        pub = self.tmp / "ok.pub"
        rc, _, err = run_cli("keygen", "--out-priv", str(priv), "--out-pub", str(pub))
        self.assertEqual(rc, 0, err)

        feed = self.tmp / "inplace_feed"
        rc, _, err = run_cli(
            "build",
            "--out",
            str(feed),
            "--app",
            str(rt / "Kameleo.exe"),
            "--app-version",
            "2.2.0",
            "--priv",
            str(priv),
        )
        self.assertEqual(rc, 0, err)

        orig_manifest = (feed / "manifest.json").read_bytes()
        orig_sig = (feed / "manifest.json.sig").read_bytes()
        orig_exe = (feed / "Kameleo.exe").read_bytes()

        new_exe = self.tmp / "Kameleo_new.exe"
        new_exe.write_bytes(b"MZ" + b"\x55" * 128)
        bad_priv = self.tmp / "corrupt.priv"
        bad_priv.write_text("not-valid-hex\n", encoding="utf-8")

        for priv_arg in (str(self.tmp / "missing.priv"), str(bad_priv)):
            rc, _, _ = run_cli(
                "build",
                "--out",
                str(feed),
                "--only",
                "app",
                "--app",
                str(new_exe),
                "--app-version",
                "2.2.1",
                "--merge-existing",
                str(feed / "manifest.json"),
                "--priv",
                priv_arg,
            )
            self.assertNotEqual(rc, 0)
            self.assertEqual((feed / "manifest.json").read_bytes(), orig_manifest)
            self.assertEqual((feed / "manifest.json.sig").read_bytes(), orig_sig)
            self.assertEqual((feed / "Kameleo.exe").read_bytes(), orig_exe)

    def test_7z_relative_out_and_custom_cdb_filename(self):
        rt = build_synthetic_runtime(self.tmp)
        custom_cdb = self.tmp / "-custom_cdb.db"
        cdb_payload = b"SQLite format 3\x00" + b"CUSTOM-CDB-" * 16
        custom_cdb.write_bytes(cdb_payload)
        fake_7z = self.tmp / "fake_7z.exe"
        fake_7z.write_bytes(b"MZ")

        calls: list[tuple[list[str], Path]] = []
        stage_dirs_seen: list[Path] = []

        def fake_run_sevenz(sevenz_bin: str, args: list[str], cwd: Path) -> None:
            calls.append((list(args), cwd))
            if "--" in args:
                sep_idx = args.index("--")
                archive_arg = Path(args[sep_idx + 1])
                entry_arg = args[sep_idx + 2]
                # Archive path MUST be absolute even when caller passed relative --out!
                self.assertTrue(archive_arg.is_absolute(), f"expected absolute tmp path: {archive_arg}")
                self.assertEqual(entry_arg, "c.db")
                staged_file = cwd / "c.db"
                self.assertTrue(staged_file.is_file(), "custom cdb was not staged as c.db")
                self.assertEqual(staged_file.read_bytes(), cdb_payload)
                stage_dirs_seen.append(cwd)
                archive_arg.write_bytes(b"7z\xbc\xaf\x27\x1cFAKE-CDB-7Z")
            else:
                archive_arg = Path(args[-2])
                list_arg = args[-1]
                self.assertTrue(archive_arg.is_absolute(), f"expected absolute tmp path: {archive_arg}")
                self.assertTrue(list_arg.startswith("@"))
                list_file = Path(list_arg[1:])
                self.assertTrue(list_file.is_absolute(), f"expected absolute list path: {list_file}")
                entries = list_file.read_text(encoding="utf-8").splitlines()
                self.assertIn("chroma-159-test/browser/chrome.exe", entries)
                self.assertFalse(any(e.lower().endswith(".log") for e in entries))
                archive_arg.write_bytes(b"7z\xbc\xaf\x27\x1cFAKE-CHROMA-7Z")

        old_cwd = os.getcwd()
        os.chdir(self.tmp)
        try:
            with mock.patch.object(tool, "_run_sevenz", side_effect=fake_run_sevenz):
                rc, _, err = run_cli(
                    "build",
                    "--out",
                    "rel_feed",
                    "--only",
                    "cdb,chroma",
                    "--cdb",
                    str(custom_cdb),
                    "--cdb-version",
                    "2026.12.09",
                    "--cdb-format",
                    "7z",
                    "--chroma-dir",
                    str(rt / "kernels" / "chroma-159-test"),
                    "--kernel-format",
                    "7z",
                    "--sevenz",
                    str(fake_7z),
                )
        finally:
            os.chdir(old_cwd)

        self.assertEqual(rc, 0, err)
        self.assertEqual(len(calls), 2)
        feed_dir = self.tmp / "rel_feed"
        self.assertTrue((feed_dir / "c.db.7z").is_file())
        self.assertTrue((feed_dir / "chroma-159-test.7z").is_file())
        # Staging temp dir cleaned up
        for sd in stage_dirs_seen:
            self.assertFalse(sd.exists(), f"staging dir leaked: {sd}")
        # Source directory has no stray .tmp.7z files
        self.assertEqual(list(self.tmp.glob("*.tmp.*.7z")), [])
        self.assertEqual(list(self.tmp.glob(".*.tmp.*.7z")), [])
        self.assertEqual(list((rt / "kernels").glob(".*.tmp.*.7z")), [])

        rc, out, err = run_cli(
            "verify", "--manifest", str(feed_dir / "manifest.json"), "--no-sig", "--check-files"
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("2 local file(s) verified", out)


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
