"""Interactive REPL mode for TDE."""

from __future__ import annotations

import cmd
import os
import shlex
import sys
from typing import Callable, List, Optional

from tde import __version__
from tde.clipboard import copy_text, paste_text
from tde.codecs import available_formats, decode_bytes, detect_encoding, encode_bytes
from tde.compression import compress_bytes, decompress_bytes
from tde.hashing import available_hash_algos, hash_bytes
from tde.jwt_tool import decode_jwt, format_jwt_report
from tde.pipeline import run_chain, _split_outside_quotes
from tde.secrets_gen import generate_passphrase, generate_password, generate_token
from tde.strings import convert_timestamp, escape_text, generate_uuids, unescape_text
from tde.analysis import format_inspect_report, inspect_data
from tde.ui import TdeError, bold, cyan, dim, ensure_utf8_stdio, green, red, yellow


class TdeRepl(cmd.Cmd):
    """Stateful interactive Read-Eval-Print Loop for TDE operations."""

    intro = (
        f"\n{bold(cyan('TDE — Tanishq Decoder & Encoder (REPL)'))} {dim(f'v{__version__}')}\n"
        f"Type {green('help')} for commands, use {yellow('$_')} for last output, "
        f"pipe with {yellow('|')}, or {green('exit')} to quit.\n"
    )

    def __init__(self, *, alias_resolver: Optional[Callable[[str], Optional[str]]] = None) -> None:
        super().__init__()
        self.default_format: str = "base64"
        self.default_algo: str = "sha256"
        self.last_output: Optional[str] = None
        self.history_log: List[str] = []
        self.alias_resolver = alias_resolver
        self._update_prompt()

    def _update_prompt(self) -> None:
        self.prompt = f"{cyan('tde')}{dim(f'[{self.default_format}/{self.default_algo}]')}> "

    def _substitute_last(self, tokens: List[str]) -> List[str]:
        if self.last_output is None:
            return tokens
        out: List[str] = []
        for tok in tokens:
            if tok in ("$_", "$last"):
                out.append(self.last_output)
            else:
                out.append(tok)
        return out

    def _split_arg_and_flags(self, raw_arg: str) -> List[str]:
        tokens = shlex.split(raw_arg)
        return self._substitute_last(tokens)

    def _record_result(self, text: str, *, display: bool = True) -> None:
        self.last_output = text
        if display:
            print(text)

    def _get_payload_or_last(self, positional: List[str]) -> bytes:
        if positional:
            return " ".join(positional).encode("utf-8")
        if self.last_output is not None:
            return self.last_output.encode("utf-8")
        raise TdeError("Provide input data or ensure $_ has a previous output.")

    def precmd(self, line: str) -> str:
        stripped = line.strip()
        if stripped and not stripped.startswith(("history", "exit", "quit")):
            self.history_log.append(stripped)
        return line

    def onecmd(self, line: str) -> bool:
        stripped = line.strip()
        if not stripped:
            return False

        # Support inline pipeline: e.g., `decode SGVsbG8= | hash -a md5`
        segments = _split_outside_quotes(stripped, ("|",))
        if len(segments) > 1:
            try:
                first_res = self._exec_single(segments[0].strip(), print_output=False)
                if first_res is None:
                    return False
                result_bytes, _ = run_chain(
                    first_res.encode("utf-8"),
                    segments[1:],
                    alias_resolver=self.alias_resolver,
                )
                self._record_result(result_bytes.decode("utf-8", errors="replace"))
            except TdeError as exc:
                print(red(f"Error: {exc.message}"))
            return False

        try:
            return super().onecmd(line)
        except TdeError as exc:
            print(red(f"Error: {exc.message}"))
            return False
        except ValueError as exc:
            print(red(f"Syntax error: {exc}"))
            return False

    def _exec_single(self, cmd_line: str, *, print_output: bool = True) -> Optional[str]:
        prev = self.last_output
        # Suppress print by temporarily capturing output via return value
        tokens = shlex.split(cmd_line)
        if not tokens:
            return None
        head, rest = tokens[0], " ".join(shlex.quote(t) for t in tokens[1:])
        handler = getattr(self, f"do_{head}", None)
        if handler is None:
            raise TdeError(f"Unknown command in pipeline: '{head}'")
        if print_output:
            handler(rest)
            return self.last_output

        # Temporarily suppress stdout for intermediate pipeline steps
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with redirect_stdout(buf):
            handler(rest)
        return self.last_output if self.last_output != prev else buf.getvalue().strip()

    # ── REPL Commands ──────────────────────────────────────────────────────

    def do_encode(self, arg: str) -> None:
        """encode [-f FMT] [--url] <text|$last>"""
        tokens = self._split_arg_and_flags(arg)
        fmt = self.default_format
        url_safe = False
        pos: List[str] = []
        i = 0
        while i < len(tokens):
            t = tokens[i]
            if t in ("-f", "--format") and i + 1 < len(tokens):
                fmt = tokens[i + 1]
                i += 2
            elif t == "--url":
                url_safe = True
                i += 1
            else:
                pos.append(t)
                i += 1
        data = self._get_payload_or_last(pos)
        out = encode_bytes(data, fmt=fmt, url_safe=url_safe).decode("ascii", errors="replace")
        self._record_result(out)

    def do_decode(self, arg: str) -> None:
        """decode [-f FMT|auto] [--url] [--strict] [--ignore-garbage] <text|$last>"""
        tokens = self._split_arg_and_flags(arg)
        fmt = self.default_format
        url_safe = False
        strict = False
        ig = False
        pos: List[str] = []
        i = 0
        while i < len(tokens):
            t = tokens[i]
            if t in ("-f", "--format") and i + 1 < len(tokens):
                fmt = tokens[i + 1]
                i += 2
            elif t == "--url":
                url_safe = True
                i += 1
            elif t == "--strict":
                strict = True
                i += 1
            elif t == "--ignore-garbage":
                ig = True
                i += 1
            else:
                pos.append(t)
                i += 1
        data = self._get_payload_or_last(pos)
        out = decode_bytes(data, fmt=fmt, url_safe=url_safe, strict=strict, ignore_garbage=ig)
        self._record_result(out.decode("utf-8", errors="replace"))

    def do_hash(self, arg: str) -> None:
        """hash [-a ALGO] [--hmac KEY] <text|$last>"""
        tokens = self._split_arg_and_flags(arg)
        algo = self.default_algo
        hmac_key: Optional[bytes] = None
        pos: List[str] = []
        i = 0
        while i < len(tokens):
            t = tokens[i]
            if t in ("-a", "--algo") and i + 1 < len(tokens):
                algo = tokens[i + 1]
                i += 2
            elif t == "--hmac" and i + 1 < len(tokens):
                hmac_key = tokens[i + 1].encode("utf-8")
                i += 2
            else:
                pos.append(t)
                i += 1
        data = self._get_payload_or_last(pos)
        self._record_result(hash_bytes(data, algo=algo, hmac_key=hmac_key))

    def do_jwt(self, arg: str) -> None:
        """jwt [--secret KEY] <token|$last>"""
        tokens = self._split_arg_and_flags(arg)
        secret: Optional[bytes] = None
        pos: List[str] = []
        i = 0
        while i < len(tokens):
            if tokens[i] == "--secret" and i + 1 < len(tokens):
                secret = tokens[i + 1].encode("utf-8")
                i += 2
            else:
                pos.append(tokens[i])
                i += 1
        tok = self._get_payload_or_last(pos).decode("utf-8")
        info = decode_jwt(tok, secret=secret)
        print(format_jwt_report(info))
        import json
        self.last_output = json.dumps(info["payload"], ensure_ascii=False)

    def do_escape(self, arg: str) -> None:
        """escape [-t TYPE] <text|$last>"""
        tokens = self._split_arg_and_flags(arg)
        kind = "url"
        pos: List[str] = []
        i = 0
        while i < len(tokens):
            if tokens[i] in ("-t", "--type") and i + 1 < len(tokens):
                kind = tokens[i + 1]
                i += 2
            else:
                pos.append(tokens[i])
                i += 1
        txt = self._get_payload_or_last(pos).decode("utf-8")
        self._record_result(escape_text(txt, kind=kind))

    def do_unescape(self, arg: str) -> None:
        """unescape [-t TYPE] <text|$last>"""
        tokens = self._split_arg_and_flags(arg)
        kind = "url"
        pos: List[str] = []
        i = 0
        while i < len(tokens):
            if tokens[i] in ("-t", "--type") and i + 1 < len(tokens):
                kind = tokens[i + 1]
                i += 2
            else:
                pos.append(tokens[i])
                i += 1
        txt = self._get_payload_or_last(pos).decode("utf-8")
        self._record_result(unescape_text(txt, kind=kind))

    def do_uuid(self, arg: str) -> None:
        """uuid [-V v4|v7|v1] [-n COUNT]"""
        tokens = self._split_arg_and_flags(arg)
        ver = "v4"
        count = 1
        i = 0
        while i < len(tokens):
            if tokens[i] in ("-V", "--ver") and i + 1 < len(tokens):
                ver = tokens[i + 1]
                i += 2
            elif tokens[i] in ("-n", "--count") and i + 1 < len(tokens):
                count = int(tokens[i + 1])
                i += 2
            else:
                i += 1
        vals = generate_uuids(version=ver, count=count)
        self._record_result("\n".join(vals))

    def do_time(self, arg: str) -> None:
        """time [now|epoch|ISO] [--tz ZONE]"""
        tokens = self._split_arg_and_flags(arg)
        tz = None
        pos: List[str] = []
        i = 0
        while i < len(tokens):
            if tokens[i] == "--tz" and i + 1 < len(tokens):
                tz = tokens[i + 1]
                i += 2
            else:
                pos.append(tokens[i])
                i += 1
        res = convert_timestamp(" ".join(pos) if pos else "now", tz_name=tz)
        out = f"{res['iso_target']}  (unix={res['unix_s']}, ms={res['unix_ms']}, {res['relative']})"
        self._record_result(out)

    def do_detect(self, arg: str) -> None:
        """detect <text|$last>"""
        tokens = self._split_arg_and_flags(arg)
        data = self._get_payload_or_last(tokens)
        matches = detect_encoding(data)
        if not matches:
            print("No structured encoding detected.")
            return
        for m in matches[:5]:
            print(f"  {m.format_name:<14} {int(m.confidence * 100):>3}%  {m.reason}  -> {m.preview}")

    def do_compress(self, arg: str) -> None:
        """compress [-a gzip|zlib|bz2|lzma] <text|$last> (outputs base64)"""
        tokens = self._split_arg_and_flags(arg)
        algo = "gzip"
        pos: List[str] = []
        i = 0
        while i < len(tokens):
            if tokens[i] in ("-a", "--algo") and i + 1 < len(tokens):
                algo = tokens[i + 1]
                i += 2
            else:
                pos.append(tokens[i])
                i += 1
        raw = self._get_payload_or_last(pos)
        b64 = encode_bytes(compress_bytes(raw, algo=algo), fmt="base64").decode("ascii")
        self._record_result(b64)

    def do_decompress(self, arg: str) -> None:
        """decompress [-a auto|gzip|zlib|bz2|lzma] <base64|$last>"""
        tokens = self._split_arg_and_flags(arg)
        algo = "auto"
        pos: List[str] = []
        i = 0
        while i < len(tokens):
            if tokens[i] in ("-a", "--algo") and i + 1 < len(tokens):
                algo = tokens[i + 1]
                i += 2
            else:
                pos.append(tokens[i])
                i += 1
        b64 = self._get_payload_or_last(pos)
        raw = decode_bytes(b64, fmt="base64")
        out = decompress_bytes(raw, algo=algo).decode("utf-8", errors="replace")
        self._record_result(out)

    def do_genpass(self, arg: str) -> None:
        """genpass [--length N] [--words N]"""
        tokens = self._split_arg_and_flags(arg)
        length = 20
        words = None
        i = 0
        while i < len(tokens):
            if tokens[i] in ("-l", "--length") and i + 1 < len(tokens):
                length = int(tokens[i + 1])
                i += 2
            elif tokens[i] in ("-w", "--words") and i + 1 < len(tokens):
                words = int(tokens[i + 1])
                i += 2
            else:
                i += 1
        if words is not None:
            res = generate_passphrase(words=words)
        else:
            res = generate_password(length=length)
        self._record_result(res["secrets"][0])
        print(dim(f"  entropy: {res['entropy_bits']} bits ({res['strength']})"))

    def do_inspect(self, arg: str) -> None:
        """inspect <text|$last>"""
        tokens = self._split_arg_and_flags(arg)
        data = self._get_payload_or_last(tokens)
        print(format_inspect_report(inspect_data(data, hexdump=True)))

    def do_chain(self, arg: str) -> None:
        """chain "<steps>" <text|$last>"""
        tokens = self._split_arg_and_flags(arg)
        if not tokens:
            raise TdeError("Usage: chain \"encode:hex | hash:sha256\" <text>")
        steps = tokens[0]
        data = self._get_payload_or_last(tokens[1:])
        res, _ = run_chain(data, [steps], alias_resolver=self.alias_resolver)
        self._record_result(res.decode("utf-8", errors="replace"))

    def do_set(self, arg: str) -> None:
        """set format <FMT> | set algo <ALGO>"""
        tokens = shlex.split(arg)
        if len(tokens) != 2:
            raise TdeError("Usage: set format <fmt>  OR  set algo <algo>")
        key, val = tokens[0].lower(), tokens[1].lower()
        if key == "format":
            if val not in available_formats():
                raise TdeError(f"Unknown format: {val}")
            self.default_format = val
        elif key == "algo":
            if val not in available_hash_algos():
                raise TdeError(f"Unknown algorithm: {val}")
            self.default_algo = val
        else:
            raise TdeError("Configurable keys: format, algo")
        self._update_prompt()
        print(green(f"Updated {key} = {val}"))

    def do_show(self, _arg: str) -> None:
        """Show current REPL settings and $_ value."""
        print(f"format = {self.default_format}")
        print(f"algo   = {self.default_algo}")
        print(f"$_     = {self.last_output!r}")

    def do_copy(self, arg: str) -> None:
        """Copy text or $_ to clipboard."""
        text = arg if arg.strip() else self.last_output
        if text is None:
            raise TdeError("Nothing to copy ($_ is empty).")
        copy_text(text)
        print(green("Copied to clipboard."))

    def do_paste(self, _arg: str) -> None:
        """Load clipboard text into $_."""
        txt = paste_text()
        self._record_result(txt)

    def do_history(self, _arg: str) -> None:
        """Show REPL command history."""
        for idx, entry in enumerate(self.history_log, start=1):
            print(f"{idx:>3}  {entry}")

    def do_clear(self, _arg: str) -> None:
        """Clear the terminal screen."""
        os.system("cls" if os.name == "nt" else "clear")

    def do_exit(self, _arg: str) -> bool:
        """Exit the REPL."""
        return True

    def do_quit(self, _arg: str) -> bool:
        """Exit the REPL."""
        return True

    def do_EOF(self, _arg: str) -> bool:
        print()
        return True


def run_repl(*, alias_resolver: Optional[Callable[[str], Optional[str]]] = None) -> None:
    """Launch the TDE interactive REPL."""
    ensure_utf8_stdio()
    repl = TdeRepl(alias_resolver=alias_resolver)
    repl.cmdloop()
