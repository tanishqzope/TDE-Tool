"""End-to-end CLI integration tests via subprocess."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest


def _run_tde(args, *, stdin_data=None, env=None):
    merged_env = os.environ.copy()
    merged_env["NO_COLOR"] = "1"
    if env:
        merged_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "tde"] + list(args),
        input=stdin_data,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=merged_env,
    )


class TestCliIntegration(unittest.TestCase):
    def test_v1_backwards_compatible_commands(self) -> None:
        r1 = _run_tde(["encode", "hello world"])
        self.assertEqual(r1.returncode, 0)
        self.assertEqual(r1.stdout.strip(), "aGVsbG8gd29ybGQ=")

        r2 = _run_tde(["decode", "aGVsbG8gd29ybGQ="])
        self.assertEqual(r2.returncode, 0)
        self.assertEqual(r2.stdout.strip(), "hello world")

        r3 = _run_tde(["hash", "hello world", "--algo", "md5"])
        self.assertEqual(r3.returncode, 0)
        self.assertEqual(r3.stdout.strip(), "5eb63bbbe01eeed093cb22bb8f5acdc3")

        # Empty string input works cleanly now
        r_empty = _run_tde(["encode", ""])
        self.assertEqual(r_empty.returncode, 0)
        self.assertEqual(r_empty.stdout.strip(), "")

    def test_stdin_piping_and_file_io(self) -> None:
        p = _run_tde(["encode", "-f", "hex"], stdin_data="abc")
        self.assertEqual(p.returncode, 0)
        self.assertEqual(p.stdout.strip(), "616263")

        with tempfile.TemporaryDirectory() as tmp:
            in_p = os.path.join(tmp, "in.txt")
            out_p = os.path.join(tmp, "out.txt")
            with open(in_p, "w", encoding="utf-8") as fh:
                fh.write("secret payload")
            r_enc = _run_tde(["encode", "-i", in_p, "-o", out_p])
            self.assertEqual(r_enc.returncode, 0)
            r_dec = _run_tde(["decode", "-i", out_p])
            self.assertEqual(r_dec.returncode, 0)
            self.assertEqual(r_dec.stdout.strip(), "secret payload")

    def test_json_commands_and_exit_codes(self) -> None:
        # Hash --check mismatch returns exit code 3
        bad_chk = _run_tde(["hash", "hello", "--check", "0" * 64])
        self.assertEqual(bad_chk.returncode, 3)

        # JWT --json
        tok = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.invalid"
        jwt_res = _run_tde(["jwt", tok, "--secret", "wrong", "--json"])
        self.assertEqual(jwt_res.returncode, 3)
        parsed = json.loads(jwt_res.stdout)
        self.assertEqual(parsed["payload"]["sub"], "123")
        self.assertFalse(parsed["verified"])

        # UUID + Time + Genpass + Detect + Inspect + Chain
        uuid_res = _run_tde(["uuid", "-V", "v7", "-n", "2", "--json"])
        self.assertEqual(uuid_res.returncode, 0)
        self.assertEqual(len(json.loads(uuid_res.stdout)["uuids"]), 2)

        time_res = _run_tde(["time", "1700000000", "--tz", "UTC", "-F", "unix"])
        self.assertEqual(time_res.returncode, 0)
        self.assertEqual(time_res.stdout.strip(), "1700000000")

        gp_res = _run_tde(["genpass", "--length", "16", "--json"])
        self.assertEqual(gp_res.returncode, 0)
        self.assertEqual(len(json.loads(gp_res.stdout)["secrets"][0]), 16)

        chain_res = _run_tde(["chain", "hello", "-s", "compress:gzip | encode:base64 --url", "--json"])
        self.assertEqual(chain_res.returncode, 0)
        self.assertEqual(len(json.loads(chain_res.stdout)["trace"]), 2)

        ins_res = _run_tde(["inspect", "hello world", "--json"])
        self.assertEqual(ins_res.returncode, 0)
        self.assertEqual(json.loads(ins_res.stdout)["size_bytes"], 11)

        diff_res = _run_tde(["diff", "abc", "xyz"])
        self.assertEqual(diff_res.returncode, 3)

    def test_alias_protect_and_repl_via_cli(self) -> None:
        with tempfile.TemporaryDirectory() as cfg_dir:
            env = {"TDE_CONFIG_DIR": cfg_dir}
            r_add = _run_tde(["alias", "add", "myhex", "encode -f hex"], env=env)
            self.assertEqual(r_add.returncode, 0)
            r_use = _run_tde(["myhex", "hi"], env=env)
            self.assertEqual(r_use.returncode, 0)
            self.assertEqual(r_use.stdout.strip(), "6869")

            r_red = _run_tde(["protect", "redact", "TOKEN=abcd12345678"], env=env)
            self.assertEqual(r_red.returncode, 0)
            self.assertIn("TOKEN=ab****78", r_red.stdout)

            r_comp = _run_tde(["completions", "powershell"], env=env)
            self.assertEqual(r_comp.returncode, 0)
            self.assertIn("Register-ArgumentCompleter", r_comp.stdout)

            r_repl = _run_tde(["repl"], stdin_data="encode hi\nexit\n", env=env)
            self.assertEqual(r_repl.returncode, 0)
            self.assertIn("aGk=", r_repl.stdout)

            # Simulate default Windows cp1252 pipe environment to ensure UTF-8 stdio stays safe
            cp_env = dict(env)
            cp_env["PYTHONIOENCODING"] = "cp1252"
            cp_env["PYTHONUTF8"] = "0"
            r_repl_cp = _run_tde(["repl"], stdin_data="encode hi\nexit\n", env=cp_env)
            self.assertEqual(r_repl_cp.returncode, 0)
            self.assertIn("aGk=", r_repl_cp.stdout)

    def test_batch_recursive_protect_plugin_and_bench_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_dir = os.path.join(tmp, "cfg")
            env = {"TDE_CONFIG_DIR": cfg_dir}

            # Batch lines JSON output
            b_res = _run_tde(["encode", "-f", "hex", "--batch", "--format-out", "json"], stdin_data="hi\nbye\n", env=env)
            self.assertEqual(b_res.returncode, 0)
            b_rows = json.loads(b_res.stdout)
            self.assertEqual([r["output"] for r in b_rows], ["6869", "627965"])

            # Escape / unescape CLI
            esc = _run_tde(["escape", "-t", "url", "a b&c"], env=env)
            self.assertEqual(esc.returncode, 0)
            self.assertEqual(esc.stdout.strip(), "a%20b%26c")

            # Compress -> encode & decode -> decompress
            comp = _run_tde(["encode", "hello hello hello hello", "-z", "gzip"], env=env)
            self.assertEqual(comp.returncode, 0)
            dec = _run_tde(["decode", comp.stdout.strip(), "--decompress", "gzip"], env=env)
            self.assertEqual(dec.returncode, 0)
            self.assertEqual(dec.stdout.strip(), "hello hello hello hello")

            # Recursive directory hash manifest & verify via CLI
            tree = os.path.join(tmp, "tree")
            os.makedirs(tree)
            with open(os.path.join(tree, "one.txt"), "w", encoding="utf-8") as fh:
                fh.write("file one")
            man_file = os.path.join(tmp, "SUMS.txt")
            m_res = _run_tde(["hash", "-r", tree, "-o", man_file], env=env)
            self.assertEqual(m_res.returncode, 0)
            v_res = _run_tde(["hash", "--verify", man_file, "-i", tree], env=env)
            self.assertEqual(v_res.returncode, 0)

            # Protect lock/unlock/seal/verify/audit via CLI
            env_file = os.path.join(tmp, ".env")
            locked_file = os.path.join(tmp, ".env.locked")
            with open(env_file, "w", encoding="utf-8") as fh:
                fh.write("API_KEY=secret12345\n")
            lk = _run_tde(["protect", "lock", "-i", env_file, "-o", locked_file, "--passphrase", "pw"], env=env)
            self.assertEqual(lk.returncode, 0)
            ulk = _run_tde(["protect", "unlock", "-i", locked_file, "--passphrase", "pw"], env=env)
            self.assertEqual(ulk.returncode, 0)
            self.assertIn("API_KEY=secret12345", ulk.stdout)
            sl = _run_tde(["protect", "seal", env_file, "--key", "k123"], env=env)
            self.assertEqual(sl.returncode, 0)
            vf = _run_tde(["protect", "verify", env_file, "--key", "k123"], env=env)
            self.assertEqual(vf.returncode, 0)
            aud = _run_tde(["protect", "audit"], env=env)
            self.assertEqual(aud.returncode, 0)

            # Plugin install --trust -> custom format available in CLI
            plug = os.path.join(tmp, "upper_hex.py")
            with open(plug, "w", encoding="utf-8") as fh:
                fh.write(
                    "def register(reg):\n"
                    "    reg.add_format('uhex', lambda b: b.hex().upper().encode(), lambda b: bytes.fromhex(b.decode()))\n"
                )
            p_ins = _run_tde(["plugin", "install", plug, "--trust"], env=env)
            self.assertEqual(p_ins.returncode, 0)
            p_use = _run_tde(["encode", "hello", "-f", "uhex"], env=env)
            self.assertEqual(p_use.returncode, 0)
            self.assertEqual(p_use.stdout.strip(), "68656C6C6F")

            # Bench CLI smoke
            bn = _run_tde(["bench", "--size", "4KB", "-n", "2", "--category", "hash", "--filter", "sha256", "--json"], env=env)
            self.assertEqual(bn.returncode, 0)
            self.assertEqual(json.loads(bn.stdout)["results"][0]["operation"], "hash:sha256")


if __name__ == "__main__":
    unittest.main()
