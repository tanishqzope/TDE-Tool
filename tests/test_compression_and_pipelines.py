"""Unit tests for compression, chain transforms, batching, and recursive directory ops."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from tde.compression import COMPRESS_ALGOS, compress_bytes, decompress_bytes
from tde.pipeline import (
    format_batch_records,
    generate_manifest,
    run_batch_files,
    run_batch_lines,
    run_chain,
    transform_directory,
    verify_manifest,
)
from tde.ui import TdeError


class TestCompression(unittest.TestCase):
    def test_all_compression_algos_round_trip(self) -> None:
        payload = (b"TDE compression payload test line!\n" * 50)
        for algo in COMPRESS_ALGOS:
            comp = compress_bytes(payload, algo=algo, level=6)
            self.assertLess(len(comp), len(payload))
            self.assertEqual(decompress_bytes(comp, algo=algo), payload)
            if algo != "deflate":
                self.assertEqual(decompress_bytes(comp, algo="auto"), payload)

    def test_decompression_bomb_protection(self) -> None:
        huge = b"A" * (512 * 1024)
        for algo in ("gzip", "zlib", "bz2", "lzma"):
            comp = compress_bytes(huge, algo=algo)
            with self.assertRaises(TdeError):
                decompress_bytes(comp, algo=algo, max_size=4096)


class TestPipelines(unittest.TestCase):
    def test_chain_transform_and_trace(self) -> None:
        raw = b"Hello Chain World!"
        out, trace = run_chain(
            raw,
            ["compress:gzip | encode:base64 --url | escape:url"],
        )
        self.assertEqual(len(trace), 3)
        back, _ = run_chain(
            out,
            ["unescape:url", "decode:base64 --url", "decompress:gzip"],
        )
        self.assertEqual(back, raw)

    def test_chain_alias_expansion(self) -> None:
        import hashlib
        out, trace = run_chain(
            b"abc",
            ["@prep | hash:md5"],
            alias_resolver=lambda name: "upper | encode:hex" if name == "prep" else None,
        )
        self.assertEqual(len(trace), 3)
        self.assertEqual(out.decode("ascii"), hashlib.md5(b"414243").hexdigest())

    def test_batch_lines_and_formats(self) -> None:
        raw = b"alpha\n\nbeta\n"
        records = run_batch_lines(raw, lambda b: b.decode().upper())
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["output"], "ALPHA")
        self.assertEqual(records[1]["output"], "BETA")

        as_json = json.loads(format_batch_records(records, fmt="json"))
        self.assertEqual(len(as_json), 2)
        as_csv = format_batch_records(records, fmt="csv")
        self.assertIn("ALPHA", as_csv)

    def test_batch_lines_continue_on_error(self) -> None:
        from tde.codecs import decode_bytes
        raw = b"aGVsbG8=\nnot!valid\nd29ybGQ=\n"
        records = run_batch_lines(
            raw,
            lambda b: decode_bytes(b, strict=True).decode("utf-8"),
            continue_on_error=True,
        )
        self.assertTrue(records[0]["ok"])
        self.assertFalse(records[1]["ok"])
        self.assertTrue(records[2]["ok"])

    def test_recursive_directory_transform_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "src")
            sub = os.path.join(src, "nested")
            dst = os.path.join(tmp, "enc")
            restored = os.path.join(tmp, "restored")
            os.makedirs(sub)
            with open(os.path.join(src, "a.txt"), "wb") as f1:
                f1.write(b"alpha content")
            with open(os.path.join(sub, "b.txt"), "wb") as f2:
                f2.write(b"beta content")

            # Dry run creates no output files
            dry = transform_directory(src, dst, "encode", fmt="base64", ext=".b64", dry_run=True)
            self.assertEqual(len(dry), 2)
            self.assertFalse(os.path.exists(dst))

            # Real encode + decode round-trip
            transform_directory(src, dst, "encode", fmt="base64", ext=".b64")
            self.assertTrue(os.path.isfile(os.path.join(dst, "nested", "b.txt.b64")))

            # Overwrite guard
            with self.assertRaises(TdeError):
                transform_directory(src, dst, "encode", fmt="base64", ext=".b64", overwrite=False)

            transform_directory(dst, restored, "decode", fmt="base64", ext=".b64")
            with open(os.path.join(restored, "nested", "b.txt"), "rb") as rf:
                self.assertEqual(rf.read(), b"beta content")

            # Manifest generate & verify
            entries = generate_manifest(src, algo="sha256")
            self.assertEqual(len(entries), 2)
            manifest_path = os.path.join(tmp, "SHA256SUMS")
            with open(manifest_path, "w", encoding="utf-8") as mf:
                for digest, rel in entries:
                    mf.write(f"{digest}  {rel}\n")

            ok_res = verify_manifest(manifest_path, root_dir=src)
            self.assertTrue(ok_res["all_passed"])

            # Mutate file -> verify detects failure
            with open(os.path.join(src, "a.txt"), "wb") as f1:
                f1.write(b"tampered!")
            bad_res = verify_manifest(manifest_path, root_dir=src)
            self.assertFalse(bad_res["all_passed"])
            self.assertEqual(bad_res["failed"], 1)

            # Batch files with glob
            batch = run_batch_files([os.path.join(src, "*.txt")], lambda p: os.path.basename(p))
            self.assertEqual(len(batch), 1)


if __name__ == "__main__":
    unittest.main()
