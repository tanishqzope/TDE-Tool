"""Unit tests for inspect, diff, benchmark, REPL, config protection, plugins, and completions."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from tde.analysis import diff_data, inspect_data, run_benchmark
from tde.codecs import decode_bytes, encode_bytes, unregister_custom_codecs
from tde.completions import SHELLS, generate_completion
from tde.config import (
    audit_tde_security,
    load_config,
    redact_config,
    save_config,
    seal_config_file,
    transform_config_locks,
    verify_config_seal,
)
from tde.hashing import unregister_custom_hashers
from tde.plugins import (
    add_alias,
    export_aliases_json,
    import_aliases_json,
    install_plugin_file,
    list_plugins,
    load_active_plugins,
    remove_alias,
    trust_plugin,
)
from tde.repl import TdeRepl
from tde.ui import TdeError


class TestAnalysisAndRepl(unittest.TestCase):
    def test_inspect_data_text_and_magic(self) -> None:
        rep = inspect_data(b"Hello TDE inspect!\nLine 2", hexdump=True)
        self.assertEqual(rep["charset"], "ASCII text")
        self.assertEqual(rep["line_count"], 2)
        self.assertGreater(rep["shannon_entropy"], 0.0)
        self.assertIn("hexdump", rep)

        png_rep = inspect_data(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
        self.assertEqual(png_rep["magic"], "PNG image")

    def test_diff_modes(self) -> None:
        t_same = diff_data(b"a\nb\n", b"a\nb\n", mode="text")
        self.assertTrue(t_same["identical"])

        t_diff = diff_data(b"a\nb\n", b"a\nc\n", mode="text")
        self.assertFalse(t_diff["identical"])
        self.assertIn("-b", t_diff["diff_text"])
        self.assertIn("+c", t_diff["diff_text"])

        j_diff = diff_data(
            b'{"a":1,"b":{"x":10}}',
            b'{"b":{"x":20},"a":1,"c":3}',
            mode="json",
        )
        self.assertFalse(j_diff["identical"])
        self.assertEqual(len(j_diff["changes"]), 2)

        h_diff = diff_data(b"\x01\x02", b"\x01\xff", mode="hex")
        self.assertFalse(h_diff["identical"])
        self.assertEqual(h_diff["differing_bytes"], 1)

        # Decode-before-diff & digest check
        b64_a = encode_bytes(b"secret1")
        b64_b = encode_bytes(b"secret1")
        self.assertTrue(diff_data(b64_a, b64_b, decode_fmt="base64")["identical"])

        digest_ok = diff_data(
            b"hello world",
            b"b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
            hash_algo="sha256",
            compare_digest=True,
        )
        self.assertTrue(digest_ok["identical"])

    def test_benchmark_smoke(self) -> None:
        res = run_benchmark(size_bytes=4096, iterations=2, category="codecs", filter_name="base64")
        ops = {r["operation"] for r in res["results"]}
        self.assertEqual(ops, {"encode:base64", "decode:base64", "encode:base64url", "decode:base64url"})
        self.assertGreater(res["results"][0]["mb_per_s"], 0.0)

    def test_repl_session_chaining(self) -> None:
        import hashlib
        repl = TdeRepl()
        buf = io.StringIO()
        with redirect_stdout(buf):
            repl.onecmd('encode "hello"')
            self.assertEqual(repl.last_output, "aGVsbG8=")
            repl.onecmd("decode $_")
            self.assertEqual(repl.last_output, "hello")
            repl.onecmd("encode $_ | hash -a md5")
        self.assertEqual(repl.last_output, hashlib.md5(b"aGVsbG8=").hexdigest())


class TestConfigPluginsCompletions(unittest.TestCase):
    def setUp(self) -> None:
        self._old_env = os.environ.get("TDE_CONFIG_DIR")
        self._tmp = tempfile.TemporaryDirectory()
        os.environ["TDE_CONFIG_DIR"] = self._tmp.name
        unregister_custom_codecs()
        unregister_custom_hashers()

    def tearDown(self) -> None:
        unregister_custom_codecs()
        unregister_custom_hashers()
        if self._old_env is None:
            os.environ.pop("TDE_CONFIG_DIR", None)
        else:
            os.environ["TDE_CONFIG_DIR"] = self._old_env
        self._tmp.cleanup()

    def test_config_persistence_and_audit(self) -> None:
        cfg = load_config()
        cfg["defaults"]["format"] = "hex"
        path = save_config(cfg)
        self.assertTrue(os.path.isfile(path))
        reloaded = load_config()
        self.assertEqual(reloaded["defaults"]["format"], "hex")
        audit = audit_tde_security()
        self.assertTrue(audit["secure"])

    def test_protect_redact_lock_and_seal(self) -> None:
        env_text = (
            "APP_ENV=production\n"
            "API_KEY=sk_live_1234567890abcdef\n"
            "DB_PASSWORD='my-secret-password'\n"
        )
        redacted, cnt = redact_config(env_text)
        self.assertEqual(cnt, 2)
        self.assertIn("APP_ENV=production", redacted)
        self.assertNotIn("my-secret-password", redacted)

        locked, l_cnt = transform_config_locks(env_text, passphrase="vault-pass", unlock=False)
        self.assertEqual(l_cnt, 2)
        self.assertIn("ENC[tde-v1:", locked)
        unlocked, u_cnt = transform_config_locks(locked, passphrase="vault-pass", unlock=True)
        self.assertEqual(u_cnt, 2)
        self.assertEqual(unlocked, env_text)

        with self.assertRaises(TdeError):
            transform_config_locks(locked, passphrase="wrong-pass", unlock=True)

        cfg_file = os.path.join(self._tmp.name, "prod.env")
        with open(cfg_file, "w", encoding="utf-8") as fh:
            fh.write(env_text)
        seal = seal_config_file(cfg_file, key=b"hmac-key")
        self.assertTrue(os.path.isfile(seal["sig_path"]))
        self.assertTrue(verify_config_seal(cfg_file, key=b"hmac-key")["verified"])

        with open(cfg_file, "a", encoding="utf-8") as fh:
            fh.write("EXTRA=1\n")
        self.assertFalse(verify_config_seal(cfg_file, key=b"hmac-key")["verified"])

    def test_aliases_and_trust_pinned_plugins(self) -> None:
        add_alias("b64u", "encode --format base64 --url")
        exported = export_aliases_json()
        remove_alias("b64u")
        self.assertEqual(import_aliases_json(exported), 1)

        with self.assertRaises(TdeError):
            add_alias("encode", "decode")  # reserved command

        plugin_src = os.path.join(self._tmp.name, "rev_plugin.py")
        with open(plugin_src, "w", encoding="utf-8") as fh:
            fh.write(
                "def register(reg):\n"
                "    reg.add_format('rev', lambda b: b[::-1], lambda b: b[::-1])\n"
            )
        installed = install_plugin_file(plugin_src, trust=False)
        self.assertEqual(list_plugins()[0]["status"], "untrusted")

        # Untrusted plugin is NOT loaded
        load_active_plugins(quiet=True)
        with self.assertRaises(TdeError):
            encode_bytes(b"abc", fmt="rev")

        # Trust plugin -> loads cleanly
        trust_plugin("rev_plugin")
        load_active_plugins(quiet=True)
        self.assertEqual(encode_bytes(b"abc", fmt="rev"), b"cba")
        self.assertEqual(decode_bytes(b"cba", fmt="rev"), b"abc")

        # Tamper with plugin on disk -> blocked
        with open(installed["path"], "a", encoding="utf-8") as fh:
            fh.write("# tampered\n")
        unregister_custom_codecs()
        load_active_plugins(quiet=True)
        with self.assertRaises(TdeError):
            encode_bytes(b"abc", fmt="rev")
        self.assertEqual(list_plugins()[0]["status"], "modified-blocked")

    def test_shell_completions(self) -> None:
        for shell in SHELLS:
            script = generate_completion(shell, aliases=("b64u",))
            self.assertIn("encode", script)
            self.assertIn("jwt", script)
            self.assertIn("b64u", script)

    def test_clipboard_io_flags_mocked(self) -> None:
        import argparse
        from unittest import mock
        from tde.io_utils import acquire_input, emit_bytes

        store = {"text": "clipboard hello"}
        with mock.patch("tde.io_utils.paste_text", side_effect=lambda: store["text"]):
            args = argparse.Namespace(input=None, paste=True, data=None)
            self.assertEqual(acquire_input(args), b"clipboard hello")

        captured = {}
        with mock.patch("tde.io_utils.copy_text", side_effect=lambda t: captured.setdefault("v", t)):
            with tempfile.TemporaryDirectory() as tmp:
                out_file = os.path.join(tmp, "out.txt")
                args = argparse.Namespace(copy=True, output=out_file, raw=False, quiet=True)
                emit_bytes(b"encoded!", args)
                self.assertEqual(captured["v"], "encoded!")
                with open(out_file, "rb") as fh:
                    self.assertEqual(fh.read(), b"encoded!")


if __name__ == "__main__":
    unittest.main()
