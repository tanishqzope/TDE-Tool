"""Unit tests for JWT decoding, string escape/unescape, UUIDs, timestamps, and secrets."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
import unittest
import uuid

from tde.jwt_tool import decode_jwt
from tde.secrets_gen import (
    _BUILTIN_WORDS,
    generate_passphrase,
    generate_password,
    generate_token,
)
from tde.strings import (
    ESCAPE_TYPES,
    convert_timestamp,
    escape_text,
    generate_uuids,
    inspect_uuid,
    unescape_text,
)
from tde.ui import TdeError


def _make_hs256_jwt(header: dict, payload: dict, secret: bytes) -> str:
    h_b64 = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
    p_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    signing = f"{h_b64}.{p_b64}".encode("ascii")
    sig = base64.urlsafe_b64encode(hmac.new(secret, signing, hashlib.sha256).digest()).rstrip(b"=").decode()
    return f"{h_b64}.{p_b64}.{sig}"


class TestJwt(unittest.TestCase):
    def test_decode_and_verify_hs256(self) -> None:
        now = 1_700_000_000
        tok = _make_hs256_jwt(
            {"alg": "HS256", "typ": "JWT"},
            {"sub": "42", "iat": now - 60, "exp": now + 3600},
            b"supersecret",
        )
        res = decode_jwt(f"Bearer {tok}", secret=b"supersecret", now_ts=now)
        self.assertEqual(res["payload"]["sub"], "42")
        self.assertEqual(res["status"], "active")
        self.assertTrue(res["verified"])
        self.assertIn("exp", res["time_claims"])

        bad = decode_jwt(tok, secret=b"wrong", now_ts=now)
        self.assertFalse(bad["verified"])

        expired = decode_jwt(tok, now_ts=now + 7200)
        self.assertEqual(expired["status"], "expired")

    def test_alg_none_warning_and_invalid_jwt(self) -> None:
        h = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode()
        p = base64.urlsafe_b64encode(b'{"user":"test"}').rstrip(b"=").decode()
        res = decode_jwt(f"{h}.{p}.", secret=b"k")
        self.assertFalse(res["verified"])
        self.assertTrue(res["warnings"])

        with self.assertRaises(TdeError):
            decode_jwt("not.a.valid.jwt")


class TestStringsUuidTimeSecrets(unittest.TestCase):
    def test_escape_unescape_round_trips(self) -> None:
        sample = 'Hello <World> & "TDE" 100%\n\t🚀'
        for kind in ESCAPE_TYPES:
            if kind == "regex":
                esc = escape_text("a.b[0]?", kind="regex")
                self.assertEqual(unescape_text(esc, kind="regex"), "a.b[0]?")
            elif kind == "shell":
                esc = escape_text("hello world 'quoted'", kind="shell")
                self.assertEqual(unescape_text(esc, kind="shell"), "hello world 'quoted'")
            else:
                esc = escape_text(sample, kind=kind)
                self.assertEqual(unescape_text(esc, kind=kind), sample, f"Failed for {kind}")

    def test_uuid_versions_and_inspect(self) -> None:
        u4 = generate_uuids(version="v4", count=2)
        self.assertEqual(len(u4), 2)
        self.assertEqual(uuid.UUID(u4[0]).version, 4)

        u5 = generate_uuids(version="v5", namespace="dns", name="example.com")
        self.assertEqual(u5[0], str(uuid.uuid5(uuid.NAMESPACE_DNS, "example.com")))

        u7_list = generate_uuids(version="v7", count=2)
        parsed = inspect_uuid(u7_list[0])
        self.assertEqual(parsed["version"], 7)
        self.assertIn("timestamp_utc", parsed)

        u_urn = generate_uuids(version="v4", urn=True, uppercase=True)[0]
        self.assertTrue(u_urn.startswith("urn:uuid:"))

        with self.assertRaises(TdeError):
            generate_uuids(version="v5", namespace="dns")  # missing --name

    def test_timestamp_conversions(self) -> None:
        sec_res = convert_timestamp("1700000000", tz_name="UTC")
        self.assertEqual(sec_res["detected_input"], "s")
        self.assertEqual(sec_res["unix_s"], 1700000000)
        self.assertEqual(sec_res["unix_ms"], 1700000000000)

        ms_res = convert_timestamp("1700000000000", tz_name="+05:30")
        self.assertEqual(ms_res["detected_input"], "ms")
        self.assertIn("+05:30", ms_res["iso_target"])

        iso_res = convert_timestamp("2023-11-14T22:13:20Z", tz_name="UTC", out_format="unix")
        self.assertEqual(iso_res["formatted"], "1700000000")

        now_res = convert_timestamp("now")
        self.assertAlmostEqual(now_res["unix_s"], int(time.time()), delta=5)

    def test_secrets_generator(self) -> None:
        self.assertEqual(len(_BUILTIN_WORDS), len(set(_BUILTIN_WORDS)), "Wordlist has duplicates")

        pw = generate_password(length=24, exclude_ambiguous=True, count=3)
        self.assertEqual(len(pw["secrets"]), 3)
        for item in pw["secrets"]:
            self.assertEqual(len(item), 24)
            self.assertFalse(set(item) & set("0O1lI|`'\""))
        self.assertGreater(pw["entropy_bits"], 100)

        phrase = generate_passphrase(words=5, separator="_", capitalize=True)
        parts = phrase["secrets"][0].split("_")
        self.assertEqual(len(parts), 5)
        self.assertTrue(all(p[0].isupper() for p in parts))

        tok = generate_token(token_type="hex", num_bytes=16, prefix="tde_")
        self.assertTrue(tok["secrets"][0].startswith("tde_"))
        self.assertEqual(len(tok["secrets"][0]), 4 + 32)


if __name__ == "__main__":
    unittest.main()
