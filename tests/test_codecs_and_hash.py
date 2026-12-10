"""Unit tests for codecs, auto-detection, and streaming hashing."""

from __future__ import annotations

import base64
import io
import unittest

from tde.codecs import (
    decode_bytes,
    detect_encoding,
    encode_bytes,
)
from tde.hashing import (
    CRYPTO_HASH_ALGOS,
    hash_all_stream,
    hash_bytes,
    hash_stream,
    verify_digest,
)
from tde.ui import TdeError


class TestCodecs(unittest.TestCase):
    def test_all_formats_round_trip(self) -> None:
        sample = b"Hello, TDE 2.0! \xf0\x9f\x94\x90 \x00\xff"
        for fmt in ("base64", "base64url", "hex", "base32", "base85", "ascii85", "binary"):
            enc = encode_bytes(sample, fmt=fmt)
            dec = decode_bytes(enc, fmt=fmt)
            self.assertEqual(dec, sample, f"Round-trip failed for {fmt}")

    def test_empty_payload_round_trip(self) -> None:
        for fmt in ("base64", "base64url", "hex", "base32", "base85", "ascii85", "binary"):
            enc = encode_bytes(b"", fmt=fmt)
            self.assertEqual(decode_bytes(enc, fmt=fmt), b"")

    def test_base64_url_flag(self) -> None:
        raw = b"\xfb\xff\xef"
        enc = encode_bytes(raw, fmt="base64", url_safe=True)
        self.assertNotIn(b"+", enc)
        self.assertNotIn(b"/", enc)
        self.assertNotIn(b"=", enc)
        self.assertEqual(decode_bytes(enc, fmt="base64", url_safe=True), raw)

    def test_strict_rejects_non_ascii_and_bad_chars(self) -> None:
        with self.assertRaises(TdeError):
            decode_bytes("aGVsbG8é".encode("utf-8"), fmt="base64", strict=True)
        with self.assertRaises(TdeError):
            decode_bytes(b"aGVs!G8=", fmt="base64", strict=True)
        with self.assertRaises(TdeError):
            decode_bytes(b"6865ZZ", fmt="hex", strict=True)
        with self.assertRaises(TdeError):
            decode_bytes(b"Xk~0{Z/v", fmt="base85", strict=True)

    def test_lowercase_base32_strict_and_ignore_garbage(self) -> None:
        enc = encode_bytes(b"hello world", fmt="base32").lower()
        self.assertEqual(decode_bytes(enc, fmt="base32", strict=True), b"hello world")
        messy = b"nbsw y3dp!eb3w 64tm mq======"
        self.assertEqual(decode_bytes(messy, fmt="base32", ignore_garbage=True), b"hello world")

    def test_base85_ignore_garbage_and_strict(self) -> None:
        enc = encode_bytes(b"hello world", fmt="base85")
        messy = b"  " + enc[:3] + b"\x00 " + enc[3:] + b"\n"
        self.assertEqual(decode_bytes(messy, fmt="base85", ignore_garbage=True), b"hello world")

    def test_strict_and_ignore_garbage_mutually_exclusive(self) -> None:
        with self.assertRaises(TdeError):
            decode_bytes(b"aGVsbG8=", strict=True, ignore_garbage=True)

    def test_auto_detect_candidates(self) -> None:
        b64 = base64.b64encode(b'{"hello": "world"}')
        cands = detect_encoding(b64)
        self.assertTrue(cands)
        self.assertEqual(cands[0].format_name, "base64")
        self.assertEqual(decode_bytes(b64, fmt="auto"), b'{"hello": "world"}')

        hex_msg = b"68656c6c6f20776f726c64"
        hex_cands = detect_encoding(hex_msg)
        self.assertEqual(hex_cands[0].format_name, "hex")

        sha256_hex = hash_bytes(b"hello world", algo="sha256").encode("ascii")
        hash_cands = detect_encoding(sha256_hex)
        self.assertEqual(hash_cands[0].format_name, "hash-digest")

        jwt_tok = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.sig"
        jwt_cands = detect_encoding(jwt_tok)
        self.assertEqual(jwt_cands[0].format_name, "jwt")


class TestHashing(unittest.TestCase):
    def test_known_digests(self) -> None:
        self.assertEqual(
            hash_bytes(b"hello world", algo="sha256"),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
        )
        self.assertEqual(
            hash_bytes(b"hello world", algo="md5"),
            "5eb63bbbe01eeed093cb22bb8f5acdc3",
        )
        self.assertEqual(len(hash_bytes(b"abc", algo="shake_256", digest_len=16)), 32)
        self.assertEqual(len(hash_bytes(b"abc", algo="crc32")), 8)
        self.assertEqual(len(hash_bytes(b"abc", algo="adler32")), 8)

    def test_streaming_equals_bytes(self) -> None:
        payload = b"stream-data-" * 10000
        for algo in ("md5", "sha256", "blake2b", "crc32", "adler32"):
            expected = hash_bytes(payload, algo=algo)
            actual = hash_stream(io.BytesIO(payload), algo=algo, chunk_size=1024)
            self.assertEqual(actual, expected)

    def test_hmac_and_verify(self) -> None:
        mac = hash_bytes(b"important", algo="sha256", hmac_key=b"secret")
        self.assertTrue(verify_digest(mac, mac.upper()))
        self.assertFalse(verify_digest(mac, "0" * 64))

        with self.assertRaises(TdeError):
            hash_bytes(b"data", algo="crc32", hmac_key=b"secret")

    def test_hash_all_stream(self) -> None:
        res = hash_all_stream(None, b"hello")
        for algo in CRYPTO_HASH_ALGOS:
            self.assertIn(algo, res)
        self.assertIn("crc32", res)
        self.assertIn("adler32", res)


if __name__ == "__main__":
    unittest.main()
