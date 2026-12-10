"""TDE CLI entrypoint, subcommand routing, and backwards-compatible dispatch."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import shlex
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence

from tde import __version__
from tde.analysis import (
    diff_data,
    format_benchmark_report,
    format_inspect_report,
    inspect_data,
    run_benchmark,
)
from tde.codecs import (
    available_formats,
    decode_bytes,
    detect_encoding,
    encode_bytes,
    unregister_custom_codecs,
)
from tde.completions import SHELLS, generate_completion, install_completion_script
from tde.compression import (
    COMPRESS_ALGOS,
    DEFAULT_MAX_DECOMPRESSED_BYTES,
    compress_bytes,
    decompress_bytes,
)
from tde.config import (
    audit_tde_security,
    redact_config,
    seal_config_file,
    transform_config_locks,
    verify_config_seal,
)
from tde.hashing import (
    available_hash_algos,
    hash_all_stream,
    hash_bytes,
    hash_stream,
    unregister_custom_hashers,
    verify_digest,
)
from tde.io_utils import (
    acquire_input,
    acquire_text,
    emit_bytes,
    emit_json,
    emit_text,
    open_input_stream,
)
from tde.jwt_tool import decode_jwt, format_jwt_report
from tde.pipeline import (
    DEFAULT_EXCLUDES,
    format_batch_records,
    generate_manifest,
    run_batch_files,
    run_batch_lines,
    run_chain,
    transform_directory,
    verify_manifest,
)
from tde.plugins import (
    PluginRegistry,
    add_alias,
    export_aliases_json,
    get_alias,
    import_aliases_json,
    list_aliases,
    list_plugins,
    load_active_plugins,
    remove_alias,
    trust_plugin,
    untrust_plugin,
    install_plugin_file,
)
from tde.repl import run_repl
from tde.secrets_gen import generate_passphrase, generate_password, generate_token
from tde.strings import (
    ESCAPE_TYPES,
    UUID_VERSIONS,
    convert_timestamp,
    escape_text,
    generate_uuids,
    inspect_uuid,
    unescape_text,
)
from tde.ui import (
    EXIT_MISMATCH,
    EXIT_OK,
    TdeError,
    bold,
    cyan,
    die,
    dim,
    ensure_utf8_stdio,
    format_bytes,
    green,
    info,
    parse_size,
    red,
    render_table,
    stderr,
    warn,
    yellow,
)


def _banner() -> str:
    s = sys.stdout
    return (
        f"\n  {cyan('+=============================================+', stream=s)}\n"
        f"  {cyan('|', stream=s)}  {bold('TDE', stream=s)} -- {green('Tanishq Decoder & Encoder', stream=s)}           {cyan('|', stream=s)}\n"
        f"  {cyan('|', stream=s)}  {dim(f'v{__version__}  |  Zero-Dependency Dev Crypto CLI', stream=s)}  {cyan('|', stream=s)}\n"
        f"  {cyan('+=============================================+', stream=s)}\n"
    )


def _epilog() -> str:
    s = sys.stdout
    return (
        f"\n{bold('Examples:', stream=s)}\n"
        f"  {green('Encode / decode:', stream=s)}      tde encode \"hello\" -f hex | tde decode -f hex\n"
        f"  {green('Hash / HMAC / verify:', stream=s)} tde hash -i file.bin -a sha256 --check <hex>\n"
        f"  {green('Decode JWT:', stream=s)}           tde jwt \"eyJ...\" --secret mykey\n"
        f"  {green('Auto-detect:', stream=s)}          tde detect \"aGVsbG8gd29ybGQ=\"\n"
        f"  {green('Chain transforms:', stream=s)}     tde chain \"hello\" -s \"compress:gzip | encode:base64 --url\"\n"
        f"  {green('Generate password:', stream=s)}    tde genpass --length 24 --exclude-ambiguous\n"
        f"  {green('Interactive REPL:', stream=s)}     tde repl\n"
    )


class _Formatter(argparse.RawDescriptionHelpFormatter):
    def __init__(self, prog: str, **kwargs: Any) -> None:
        kwargs.setdefault("max_help_position", 30)
        kwargs.setdefault("width", 92)
        super().__init__(prog, **kwargs)


def _make_io_parent(*, multi_input: bool = False) -> argparse.ArgumentParser:
    parent = argparse.ArgumentParser(add_help=False)
    io_grp = parent.add_argument_group("I/O options")
    io_grp.add_argument(
        "-i", "--input",
        nargs="+" if multi_input else None,
        metavar="FILE",
        help="Read payload from FILE (or '-' for stdin).",
    )
    io_grp.add_argument("-o", "--output", metavar="FILE", help="Write result to FILE instead of stdout.")
    io_grp.add_argument("-C", "--copy", action="store_true", help="Copy output to the system clipboard.")
    io_grp.add_argument("-P", "--paste", action="store_true", help="Read input from the system clipboard.")
    io_grp.add_argument("--json", action="store_true", help="Emit structured JSON output.")
    io_grp.add_argument("--raw", action="store_true", help="Omit trailing newline on stdout.")
    io_grp.add_argument("-q", "--quiet", action="store_true", help="Suppress informational stderr notices.")
    return parent


def _add_batch_args(parser: argparse.ArgumentParser) -> None:
    grp = parser.add_argument_group("Batch options")
    grp.add_argument("--batch", "--lines", dest="batch", action="store_true", help="Process input line by line.")
    grp.add_argument(
        "--format-out",
        choices=("text", "json", "jsonl", "csv"),
        default="text",
        help="Batch output formatting (default: text).",
    )
    grp.add_argument("--continue-on-error", action="store_true", help="Continue batch execution when an item fails.")
    grp.add_argument("--workers", type=int, default=1, help="Parallel worker threads for multi-file batch mode.")


def _add_recursive_args(parser: argparse.ArgumentParser) -> None:
    grp = parser.add_argument_group("Recursive directory options")
    grp.add_argument("-r", "--recursive", action="store_true", help="Process directory tree recursively.")
    grp.add_argument("--include", action="append", default=[], metavar="GLOB", help="Include files matching glob.")
    grp.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="Exclude files matching glob.")
    grp.add_argument("--ext", metavar="EXT", help="Append (encode) or strip (decode) file extension.")
    grp.add_argument("--overwrite", action="store_true", help="Overwrite existing destination files.")
    grp.add_argument("--dry-run", action="store_true", help="Preview recursive actions without modifying files.")
    grp.add_argument("--follow-symlinks", action="store_true", help="Follow directory/file symlinks.")


def _read_file_bytes_safe(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def _is_multi_or_glob_input(inputs: Optional[List[str]]) -> bool:
    if not inputs:
        return False
    if len(inputs) > 1:
        return True
    first = inputs[0]
    return any(ch in first for ch in ("*", "?", "[")) and not os.path.exists(first)


def _read_secret_or_key(value: Optional[str], file_path: Optional[str], env_name: str, prompt_label: str) -> bytes:
    if value is not None:
        return value.encode("utf-8")
    if file_path:
        path = os.path.expanduser(file_path)
        if not os.path.isfile(path):
            raise TdeError(f"Key file not found: {path}")
        with open(path, "rb") as fh:
            return fh.read().rstrip(b"\r\n")
    env_val = os.environ.get(env_name)
    if env_val is not None:
        return env_val.encode("utf-8")
    if sys.stdin.isatty():
        entered = getpass.getpass(f"{prompt_label}: ")
        return entered.encode("utf-8")
    raise TdeError(f"Missing secret/key. Provide CLI flag, key file, or {env_name}.")


# ── Command Handlers ────────────────────────────────────────────────────────

def _handle_encode(args: argparse.Namespace) -> int:
    if args.url and args.format not in ("base64", "base64url"):
        raise TdeError(f"--url is only valid with --format base64 (current: {args.format}).")

    if args.recursive:
        src_dir = args.input[0] if (args.input and len(args.input) == 1) else args.data
        if not src_dir:
            raise TdeError("Recursive mode requires a source directory via -i <src_dir> or positional arg.")
        if not args.output:
            raise TdeError("Recursive encode requires destination directory via -o <dst_dir>.")
        excludes = tuple(DEFAULT_EXCLUDES) + tuple(args.exclude)
        actions = transform_directory(
            src_dir,
            args.output,
            "encode",
            fmt=args.format,
            url_safe=args.url,
            ext=args.ext,
            overwrite=args.overwrite,
            dry_run=args.dry_run,
            include=args.include,
            exclude=excludes,
            follow_symlinks=args.follow_symlinks,
        )
        if args.json:
            emit_text(json.dumps(actions, indent=2), argparse.Namespace(output=None, copy=args.copy, raw=False, quiet=args.quiet))
        else:
            for item in actions:
                info(f"{item['status']}: {item['source']} -> {item['destination']}", quiet=args.quiet)
        return EXIT_OK

    def _xform(raw: bytes) -> bytes:
        data = compress_bytes(raw, algo=args.compress) if args.compress else raw
        return encode_bytes(data, fmt=args.format, url_safe=args.url)

    if _is_multi_or_glob_input(args.input):
        records = run_batch_files(
            args.input,
            lambda p: _xform(_read_file_bytes_safe(p)).decode("ascii", errors="replace"),
            continue_on_error=args.continue_on_error,
            workers=args.workers,
        )
        fmt_out = "json" if args.json else args.format_out
        emit_text(format_batch_records(records, fmt=fmt_out), args)
        return EXIT_OK if all(r["ok"] for r in records) else 1

    if args.batch:
        raw = acquire_input(args, required=True)
        assert raw is not None
        records = run_batch_lines(
            raw,
            lambda b: _xform(b).decode("ascii", errors="replace"),
            continue_on_error=args.continue_on_error,
        )
        fmt_out = "json" if args.json else args.format_out
        emit_text(format_batch_records(records, fmt=fmt_out), args)
        return EXIT_OK if all(r["ok"] for r in records) else 1

    payload = acquire_input(args, required=True)
    assert payload is not None
    result = _xform(payload)
    if args.json:
        emit_json({"format": args.format, "encoded": result.decode("ascii", errors="replace"), "bytes": len(result)}, args)
    else:
        emit_bytes(result, args)
    return EXIT_OK


def _handle_decode(args: argparse.Namespace) -> int:
    if args.url and args.format not in ("base64", "base64url", "auto"):
        raise TdeError(f"--url is only valid with --format base64 (current: {args.format}).")

    if args.recursive:
        src_dir = args.input[0] if (args.input and len(args.input) == 1) else args.data
        if not src_dir:
            raise TdeError("Recursive mode requires a source directory via -i <src_dir> or positional arg.")
        if not args.output:
            raise TdeError("Recursive decode requires destination directory via -o <dst_dir>.")
        excludes = tuple(DEFAULT_EXCLUDES) + tuple(args.exclude)
        actions = transform_directory(
            src_dir,
            args.output,
            "decode",
            fmt=args.format,
            url_safe=args.url,
            strict=args.strict,
            ignore_garbage=args.ignore_garbage,
            ext=args.ext,
            overwrite=args.overwrite,
            dry_run=args.dry_run,
            include=args.include,
            exclude=excludes,
            follow_symlinks=args.follow_symlinks,
        )
        if args.json:
            emit_text(json.dumps(actions, indent=2), argparse.Namespace(output=None, copy=args.copy, raw=False, quiet=args.quiet))
        else:
            for item in actions:
                info(f"{item['status']}: {item['source']} -> {item['destination']}", quiet=args.quiet)
        return EXIT_OK

    def _xform(raw: bytes) -> bytes:
        decoded = decode_bytes(
            raw,
            fmt=args.format,
            url_safe=args.url,
            strict=args.strict,
            ignore_garbage=args.ignore_garbage,
        )
        if args.decompress:
            return decompress_bytes(decoded, algo=args.decompress)
        return decoded

    if _is_multi_or_glob_input(args.input):
        records = run_batch_files(
            args.input,
            lambda p: _xform(_read_file_bytes_safe(p)).decode("utf-8", errors="replace"),
            continue_on_error=args.continue_on_error,
            workers=args.workers,
        )
        fmt_out = "json" if args.json else args.format_out
        emit_text(format_batch_records(records, fmt=fmt_out), args)
        return EXIT_OK if all(r["ok"] for r in records) else 1

    if args.batch:
        raw = acquire_input(args, required=True)
        assert raw is not None
        records = run_batch_lines(
            raw,
            lambda b: _xform(b).decode("utf-8", errors="replace"),
            continue_on_error=args.continue_on_error,
        )
        fmt_out = "json" if args.json else args.format_out
        emit_text(format_batch_records(records, fmt=fmt_out), args)
        return EXIT_OK if all(r["ok"] for r in records) else 1

    payload = acquire_input(args, required=True)
    assert payload is not None
    result = _xform(payload)
    if args.json:
        try:
            dec_text: Any = result.decode("utf-8")
        except UnicodeDecodeError:
            dec_text = result.hex()
        emit_json({"format": args.format, "decoded": dec_text, "bytes": len(result)}, args)
    else:
        emit_bytes(result, args)
    return EXIT_OK


def _handle_hash(args: argparse.Namespace) -> int:
    hmac_key: Optional[bytes] = None
    if args.hmac is not None or args.key_file:
        hmac_key = _read_secret_or_key(args.hmac, args.key_file, "TDE_HMAC_KEY", "HMAC key")

    if args.verify:
        root_dir = args.input[0] if (args.input and len(args.input) == 1) else (args.data or ".")
        summary = verify_manifest(args.verify, root_dir=root_dir, algo=args.algo if args.algo_explicit else None)
        if args.json:
            emit_json(summary, args)
        else:
            for entry in summary["entries"]:
                tag = green("OK") if entry["ok"] else red(entry["status"])
                stderr(f"{tag}: {entry['path']}")
            info(
                f"Verified {summary['total']} files: {summary['ok']} ok, {summary['failed']} failed.",
                quiet=args.quiet,
            )
        return EXIT_OK if summary["all_passed"] else EXIT_MISMATCH

    if args.recursive:
        src_dir = args.input[0] if (args.input and len(args.input) == 1) else args.data
        if not src_dir:
            raise TdeError("Recursive hashing requires a directory via -i <dir> or positional arg.")
        excludes = tuple(DEFAULT_EXCLUDES) + tuple(args.exclude)
        entries = generate_manifest(
            src_dir,
            algo=args.algo,
            include=args.include,
            exclude=excludes,
            follow_symlinks=args.follow_symlinks,
        )
        if args.json:
            emit_json([{"path": p, "algo": args.algo, "digest": d} for d, p in entries], args)
        else:
            text = "\n".join(f"{digest}  {rel_path}" for digest, rel_path in entries)
            emit_text(text, args)
        return EXIT_OK

    if _is_multi_or_glob_input(args.input):
        def _hash_one_file(path: str) -> str:
            with open(path, "rb") as fh:
                return hash_stream(fh, algo=args.algo, hmac_key=hmac_key, digest_len=args.digest_len)

        records = run_batch_files(
            args.input,
            _hash_one_file,
            continue_on_error=args.continue_on_error,
            workers=args.workers,
        )
        fmt_out = "json" if args.json else args.format_out
        emit_text(format_batch_records(records, fmt=fmt_out), args)
        return EXIT_OK if all(r["ok"] for r in records) else 1

    if args.batch:
        raw = acquire_input(args, required=True)
        assert raw is not None
        records = run_batch_lines(
            raw,
            lambda b: hash_bytes(b, algo=args.algo, hmac_key=hmac_key, digest_len=args.digest_len),
            continue_on_error=args.continue_on_error,
        )
        fmt_out = "json" if args.json else args.format_out
        emit_text(format_batch_records(records, fmt=fmt_out), args)
        return EXIT_OK if all(r["ok"] for r in records) else 1

    if args.all:
        with open_input_stream(args) as (stream, raw_bytes):
            all_digests = hash_all_stream(stream, raw_bytes, hmac_key=hmac_key)
        if args.json:
            emit_json(all_digests, args)
        else:
            table = render_table(("Algorithm", "Digest"), all_digests.items(), stream=sys.stdout)
            emit_text(table, args)
        return EXIT_OK

    with open_input_stream(args) as (stream, raw_bytes):
        if stream is not None:
            digest = hash_stream(stream, algo=args.algo, hmac_key=hmac_key, digest_len=args.digest_len)
        else:
            digest = hash_bytes(raw_bytes or b"", algo=args.algo, hmac_key=hmac_key, digest_len=args.digest_len)

    if args.check:
        matched = verify_digest(digest, args.check)
        if args.json:
            emit_json({"algo": args.algo, "digest": digest, "expected": args.check, "match": matched}, args)
        elif matched:
            info(f"{args.algo.upper()} digest verified.", quiet=args.quiet)
            emit_text(digest, args)
        else:
            warn(f"{args.algo.upper()} mismatch! Expected {args.check}, got {digest}.", quiet=args.quiet)
        return EXIT_OK if matched else EXIT_MISMATCH

    if args.json:
        emit_json({"algo": args.algo, "hmac": hmac_key is not None, "digest": digest}, args)
    else:
        emit_text(digest, args)
    return EXIT_OK


def _handle_jwt(args: argparse.Namespace) -> int:
    secret: Optional[bytes] = None
    if args.secret is not None or args.secret_file:
        secret = _read_secret_or_key(args.secret, args.secret_file, "TDE_JWT_SECRET", "JWT secret")

    if args.batch:
        raw = acquire_input(args, required=True)
        assert raw is not None
        records = run_batch_lines(
            raw,
            lambda b: json.dumps(decode_jwt(b.decode("utf-8"), secret=secret), ensure_ascii=False),
            continue_on_error=args.continue_on_error,
        )
        fmt_out = "json" if args.json else args.format_out
        emit_text(format_batch_records(records, fmt=fmt_out), args)
        return EXIT_OK if all(r["ok"] for r in records) else 1

    tok = acquire_text(args, required=True, strip_trailing_nl=True)
    assert tok is not None
    report = decode_jwt(tok, secret=secret)
    if args.json:
        emit_json(report, args)
    else:
        emit_text(format_jwt_report(report), args)

    if report["verified"] is False:
        return EXIT_MISMATCH
    return EXIT_OK


def _handle_escape(args: argparse.Namespace, *, unescape: bool) -> int:
    fn = unescape_text if unescape else escape_text
    if args.batch:
        raw = acquire_input(args, required=True)
        assert raw is not None
        records = run_batch_lines(
            raw,
            lambda b: fn(b.decode("utf-8"), kind=args.type, plus=args.plus),
            continue_on_error=args.continue_on_error,
        )
        fmt_out = "json" if args.json else args.format_out
        emit_text(format_batch_records(records, fmt=fmt_out), args)
        return EXIT_OK if all(r["ok"] for r in records) else 1

    text = acquire_text(args, required=True)
    assert text is not None
    out = fn(text, kind=args.type, plus=args.plus)
    if args.json:
        emit_json({"type": args.type, "operation": "unescape" if unescape else "escape", "result": out}, args)
    else:
        emit_text(out, args)
    return EXIT_OK


def _handle_uuid(args: argparse.Namespace) -> int:
    if args.inspect:
        target = args.inspect if args.inspect != "-" else acquire_text(args, required=True, strip_trailing_nl=True)
        assert target is not None
        details = inspect_uuid(target)
        if args.json:
            emit_json(details, args)
        else:
            rows = [(k, v) for k, v in details.items()]
            emit_text(render_table(("Field", "Value"), rows, stream=sys.stdout), args)
        return EXIT_OK

    vals = generate_uuids(
        version=args.ver,
        count=args.count,
        namespace=args.namespace,
        name=args.name,
        uppercase=args.upper,
        compact=args.compact,
        urn=args.urn,
        braces=args.braces,
    )
    if args.json:
        emit_json({"version": args.ver, "uuids": vals}, args)
    else:
        emit_text("\n".join(vals), args)
    return EXIT_OK


def _handle_time(args: argparse.Namespace) -> int:
    if args.batch:
        raw = acquire_input(args, required=True)
        assert raw is not None
        records = run_batch_lines(
            raw,
            lambda b: convert_timestamp(
                b.decode("utf-8"), unit=args.unit, tz_name=args.tz, out_format=args.format_time
            ).get("formatted")
            or convert_timestamp(b.decode("utf-8"), unit=args.unit, tz_name=args.tz)["iso_target"],
            continue_on_error=args.continue_on_error,
        )
        fmt_out = "json" if args.json else args.format_out
        emit_text(format_batch_records(records, fmt=fmt_out), args)
        return EXIT_OK if all(r["ok"] for r in records) else 1

    val = acquire_text(args, required=False, strip_trailing_nl=True)
    res = convert_timestamp(val, unit=args.unit, tz_name=args.tz, out_format=args.format_time)
    if args.json:
        emit_json(res, args)
    elif res.get("formatted") is not None:
        emit_text(res["formatted"], args)
    else:
        rows = [
            ("Input", f"{res['input']} ({res['detected_input']})"),
            ("ISO Target", f"{res['iso_target']} ({res['timezone']})"),
            ("ISO UTC", res["iso_utc"]),
            ("RFC 2822", res["rfc2822"]),
            ("Unix (s)", res["unix_s"]),
            ("Unix (ms)", res["unix_ms"]),
            ("Unix (us)", res["unix_us"]),
            ("Unix (ns)", res["unix_ns"]),
            ("Relative", res["relative"]),
        ]
        emit_text(render_table(("Field", "Value"), rows, stream=sys.stdout), args)
    return EXIT_OK


def _handle_detect(args: argparse.Namespace) -> int:
    if args.batch:
        raw = acquire_input(args, required=True)
        assert raw is not None

        def _top_detect(b: bytes) -> str:
            cands = detect_encoding(b)
            return f"{cands[0].format_name} ({int(cands[0].confidence * 100)}%): {cands[0].preview}" if cands else "unknown"

        records = run_batch_lines(raw, _top_detect, continue_on_error=args.continue_on_error)
        fmt_out = "json" if args.json else args.format_out
        emit_text(format_batch_records(records, fmt=fmt_out), args)
        return EXIT_OK if all(r["ok"] for r in records) else 1

    payload = acquire_input(args, required=True)
    assert payload is not None
    matches = detect_encoding(payload)
    if args.json:
        emit_json(
            [
                {
                    "format": m.format_name,
                    "confidence": round(m.confidence, 3),
                    "reversible": m.reversible,
                    "reason": m.reason,
                    "preview": m.preview,
                }
                for m in matches
            ],
            args,
        )
        return EXIT_OK

    if not matches:
        emit_text("No structured encoding detected (appears to be plain or raw data).", args)
        return EXIT_OK

    rows = [
        (m.format_name, f"{int(m.confidence * 100)}%", "yes" if m.reversible else "no", m.reason, m.preview)
        for m in matches
    ]
    emit_text(render_table(("Format", "Score", "Decode", "Evidence", "Preview"), rows, stream=sys.stdout), args)
    return EXIT_OK


def _handle_genpass(args: argparse.Namespace) -> int:
    if args.words is not None:
        res = generate_passphrase(
            words=args.words,
            separator=args.separator,
            capitalize=args.capitalize,
            wordlist_path=args.wordlist,
            count=args.count,
        )
    elif args.token:
        res = generate_token(
            token_type=args.token,
            num_bytes=args.bytes,
            prefix=args.prefix,
            count=args.count,
        )
    else:
        res = generate_password(
            length=args.length,
            use_upper=not args.no_upper,
            use_lower=not args.no_lower,
            use_digits=not args.no_digits,
            use_symbols=not args.no_symbols,
            exclude_ambiguous=args.exclude_ambiguous,
            custom_charset=args.charset,
            count=args.count,
        )

    if args.json:
        emit_json(res, args)
    else:
        emit_text("\n".join(res["secrets"]), args)
        info(f"Entropy: {res['entropy_bits']} bits ({res['strength']})", quiet=args.quiet)
    return EXIT_OK


def _handle_compress(args: argparse.Namespace, *, decompress: bool) -> int:
    payload = acquire_input(args, required=True)
    assert payload is not None
    if decompress:
        max_bytes = parse_size(args.max_size)
        out = decompress_bytes(payload, algo=args.algo, max_size=max_bytes)
        if args.json:
            emit_json({"algo": args.algo, "in_bytes": len(payload), "out_bytes": len(out)}, args)
        else:
            info(f"Decompressed {format_bytes(len(payload))} -> {format_bytes(len(out))}", quiet=args.quiet)
            emit_bytes(out, args)
        return EXIT_OK

    out = compress_bytes(payload, algo=args.algo, level=args.level)
    ratio = (1.0 - (len(out) / len(payload))) * 100.0 if payload else 0.0
    if args.json:
        emit_json(
            {
                "algo": args.algo,
                "in_bytes": len(payload),
                "out_bytes": len(out),
                "savings_pct": round(ratio, 2),
                "base64": encode_bytes(out, fmt="base64").decode("ascii"),
            },
            args,
        )
    else:
        info(
            f"Compressed ({args.algo}): {format_bytes(len(payload))} -> {format_bytes(len(out))} ({ratio:.1f}% saved)",
            quiet=args.quiet,
        )
        emit_bytes(out, args)
    return EXIT_OK


def _handle_chain(args: argparse.Namespace) -> int:
    payload = acquire_input(args, required=True)
    assert payload is not None
    if not args.steps:
        raise TdeError("Provide at least one transform step with -s/--steps.")
    result, trace = run_chain(payload, args.steps, alias_resolver=get_alias)

    if args.trace:
        for step in trace:
            idx_tag = f"[{step['index']}]"
            stderr(
                f"  {cyan(idx_tag, stream=sys.stderr)} {bold(step['step'], stream=sys.stderr)} "
                f"({step['in_bytes']} B -> {step['out_bytes']} B): {step['preview']}"
            )

    if args.json:
        try:
            final_val: Any = result.decode("utf-8")
        except UnicodeDecodeError:
            final_val = result.hex()
        emit_json({"result": final_val, "bytes": len(result), "trace": trace}, args)
    else:
        emit_bytes(result, args)
    return EXIT_OK


def _handle_inspect(args: argparse.Namespace) -> int:
    payload = acquire_input(args, required=True)
    assert payload is not None
    report = inspect_data(payload, hexdump=args.hexdump, head=args.head)
    if args.json:
        emit_json(report, args)
    else:
        emit_text(format_inspect_report(report), args)
    return EXIT_OK


def _handle_diff(args: argparse.Namespace) -> int:
    if args.left_file and args.right_file:
        with open(os.path.expanduser(args.left_file), "rb") as lf:
            left_bytes = lf.read()
        with open(os.path.expanduser(args.right_file), "rb") as rf:
            right_bytes = rf.read()
        label_l, label_r = args.left_file, args.right_file
    elif args.input and len(args.input) == 2:
        with open(os.path.expanduser(args.input[0]), "rb") as lf:
            left_bytes = lf.read()
        with open(os.path.expanduser(args.input[1]), "rb") as rf:
            right_bytes = rf.read()
        label_l, label_r = args.input[0], args.input[1]
    elif args.left is not None and args.right is not None:
        left_bytes = args.left.encode("utf-8")
        right_bytes = args.right.encode("utf-8")
        label_l, label_r = "left", "right"
    else:
        raise TdeError("Provide two inputs: `tde diff <left> <right>`, `--left-file/--right-file`, or `-i f1 f2`.")

    res = diff_data(
        left_bytes,
        right_bytes,
        mode=args.mode,
        decode_fmt=args.decode,
        hash_algo=args.algo,
        compare_digest=args.check_digest,
        label_left=label_l,
        label_right=label_r,
    )
    if args.json:
        emit_json(res, args)
    else:
        emit_text(res["diff_text"], args)
    return EXIT_OK if res["identical"] else EXIT_MISMATCH


def _handle_bench(args: argparse.Namespace) -> int:
    size_bytes = parse_size(args.size)
    bench = run_benchmark(
        size_bytes=size_bytes,
        iterations=args.iterations,
        category=args.category,
        filter_name=args.filter,
    )
    if args.json:
        emit_json(bench, args)
    else:
        emit_text(format_benchmark_report(bench), args)
    return EXIT_OK


def _handle_protect(args: argparse.Namespace) -> int:
    action = args.protect_cmd
    if action == "audit":
        summary = audit_tde_security()
        if args.json:
            emit_json(summary, args)
        else:
            emit_text(
                f"Config dir : {summary['config_dir']}\n"
                f"Plugins dir: {summary['plugins_dir']}\n"
                f"Status     : {'SECURE' if summary['secure'] else 'ISSUES FOUND'}",
                args,
            )
            for item in summary["findings"]:
                warn(f"{item['target']}: {item['issue']}", quiet=args.quiet)
        return EXIT_OK if summary["secure"] else EXIT_MISMATCH

    if action == "redact":
        text = acquire_text(args, required=True)
        assert text is not None
        redacted, count = redact_config(text, fmt=args.format)
        if args.json:
            emit_json({"redacted_count": count, "content": redacted}, args)
        else:
            info(f"Redacted {count} sensitive value(s).", quiet=args.quiet)
            emit_text(redacted, args)
        return EXIT_OK

    if action in ("lock", "unlock"):
        text = acquire_text(args, required=True)
        assert text is not None
        passphrase = _read_secret_or_key(
            args.passphrase, None, "TDE_PROTECT_PASSPHRASE", "Config passphrase"
        ).decode("utf-8")
        out_text, changed = transform_config_locks(
            text,
            passphrase=passphrase,
            unlock=(action == "unlock"),
            fmt=args.format,
            all_values=args.all_values,
        )
        if args.json:
            emit_json({"action": action, "changed_count": changed, "content": out_text}, args)
        else:
            info(f"{action.capitalize()}ed {changed} value(s).", quiet=args.quiet)
            emit_text(out_text, args)
        return EXIT_OK

    if action == "seal":
        key = _read_secret_or_key(args.key, args.key_file, "TDE_SEAL_KEY", "Seal HMAC key")
        res = seal_config_file(args.file, key=key, sig_path=args.sig)
        if args.json:
            emit_json(res, args)
        else:
            info(f"Integrity seal created: {res['sig_path']}", quiet=args.quiet)
        return EXIT_OK

    if action == "verify":
        key = _read_secret_or_key(args.key, args.key_file, "TDE_SEAL_KEY", "Seal HMAC key")
        res = verify_config_seal(args.file, key=key, sig_path=args.sig)
        if args.json:
            emit_json(res, args)
        elif res["verified"]:
            info(f"Config seal VALID ({res['file']})", quiet=args.quiet)
        else:
            warn(f"Config seal INVALID! Tampering or wrong key ({res['file']})", quiet=args.quiet)
        return EXIT_OK if res["verified"] else EXIT_MISMATCH

    raise TdeError(f"Unknown protect subcommand: {action}")


def _handle_alias(args: argparse.Namespace) -> int:
    sub = args.alias_cmd
    if sub == "list":
        aliases = list_aliases()
        if args.json:
            emit_json(aliases, args)
        elif not aliases:
            emit_text("No aliases defined. Add one with: tde alias add <name> \"<command>\"", args)
        else:
            emit_text(render_table(("Alias", "Definition"), aliases.items(), stream=sys.stdout), args)
        return EXIT_OK
    if sub == "add":
        add_alias(args.name, args.definition, overwrite=args.overwrite)
        info(f"Saved alias '{args.name}'.", quiet=args.quiet)
        return EXIT_OK
    if sub == "remove":
        remove_alias(args.name)
        info(f"Removed alias '{args.name}'.", quiet=args.quiet)
        return EXIT_OK
    if sub == "export":
        emit_text(export_aliases_json(), args)
        return EXIT_OK
    if sub == "import":
        raw = acquire_text(args, required=True)
        assert raw is not None
        count = import_aliases_json(raw, overwrite=args.overwrite)
        info(f"Imported {count} alias(es).", quiet=args.quiet)
        return EXIT_OK
    raise TdeError(f"Unknown alias subcommand: {sub}")


def _handle_plugin(args: argparse.Namespace) -> int:
    sub = args.plugin_cmd
    if sub == "list":
        items = list_plugins()
        if args.json:
            emit_json(items, args)
        elif not items:
            emit_text("No plugins found.", args)
        else:
            rows = [(i["name"], i["source"], i["status"], i["path"]) for i in items]
            emit_text(render_table(("Name", "Source", "Status", "Path"), rows, stream=sys.stdout), args)
        return EXIT_OK
    if sub == "install":
        res = install_plugin_file(args.path, trust=args.trust)
        info(f"Installed plugin '{res['name']}' at {res['path']}", quiet=args.quiet)
        return EXIT_OK
    if sub == "trust":
        res = trust_plugin(args.target)
        info(f"Trusted plugin '{res['name']}' (sha256={res['sha256'][:16]}...)", quiet=args.quiet)
        return EXIT_OK
    if sub == "untrust":
        untrust_plugin(args.name)
        info(f"Untrusted plugin '{args.name}'.", quiet=args.quiet)
        return EXIT_OK
    raise TdeError(f"Unknown plugin subcommand: {sub}")


def _handle_completions(args: argparse.Namespace) -> int:
    aliases = tuple(list_aliases().keys())
    script = generate_completion(args.shell, aliases=aliases)
    if args.install:
        dest = install_completion_script(args.shell, script)
        info(f"Installed {args.shell} completions to {dest}", quiet=args.quiet)
        return EXIT_OK
    emit_text(script, args)
    return EXIT_OK


# ── Parser Builder ──────────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    fmts = available_formats()
    algos = available_hash_algos()

    parser = argparse.ArgumentParser(
        prog="tde",
        description=_banner(),
        epilog=_epilog(),
        formatter_class=_Formatter,
    )
    parser.add_argument("-v", "--version", action="version", version=f"TDE v{__version__}")

    sub = parser.add_subparsers(dest="command", metavar="<command>")
    io_single = _make_io_parent(multi_input=False)
    io_multi = _make_io_parent(multi_input=True)

    # 1. encode
    p_enc = sub.add_parser("encode", parents=[io_multi], help="Encode input data.", formatter_class=_Formatter)
    p_enc.add_argument("data", nargs="?", default=None, help="Inline payload string (or '-').")
    p_enc.add_argument("-f", "--format", choices=fmts, default="base64", help="Target encoding (default: base64).")
    p_enc.add_argument("--url", action="store_true", help="Use URL-safe Base64 without padding.")
    p_enc.add_argument("-z", "--compress", choices=COMPRESS_ALGOS, default=None, help="Compress before encoding.")
    _add_batch_args(p_enc)
    _add_recursive_args(p_enc)
    p_enc.set_defaults(handler=_handle_encode)

    # 2. decode
    p_dec = sub.add_parser("decode", parents=[io_multi], help="Decode encoded data.", formatter_class=_Formatter)
    p_dec.add_argument("data", nargs="?", default=None, help="Inline encoded payload (or '-').")
    p_dec.add_argument("-f", "--format", choices=fmts + ("auto",), default="base64", help="Source format or 'auto'.")
    p_dec.add_argument("--url", action="store_true", help="Use URL-safe Base64 alphabet.")
    p_dec.add_argument("--strict", action="store_true", help="Error on any invalid character.")
    p_dec.add_argument("--ignore-garbage", action="store_true", help="Strip invalid characters before decoding.")
    p_dec.add_argument("--decompress", choices=("auto",) + COMPRESS_ALGOS, default=None, help="Decompress after decoding.")
    _add_batch_args(p_dec)
    _add_recursive_args(p_dec)
    p_dec.set_defaults(handler=_handle_decode)

    # 3. hash
    p_hash = sub.add_parser("hash", parents=[io_multi], help="Generate or verify hashes & HMACs.", formatter_class=_Formatter)
    p_hash.add_argument("data", nargs="?", default=None, help="Inline payload string (or '-').")
    p_hash.add_argument("-a", "--algo", choices=algos, default=None, help="Hash algorithm (default: sha256).")
    p_hash.add_argument("--hmac", default=None, metavar="KEY", help="Compute keyed HMAC digest using KEY.")
    p_hash.add_argument("--key-file", default=None, metavar="FILE", help="Read HMAC key from FILE.")
    p_hash.add_argument("--digest-len", type=int, default=32, help="Output byte length for shake_128/shake_256.")
    p_hash.add_argument("--all", action="store_true", help="Compute all standard digests in one pass.")
    p_hash.add_argument("--check", default=None, metavar="HEX", help="Verify digest equals HEX (exit 3 on mismatch).")
    p_hash.add_argument("--manifest", action="store_true", help="Alias for recursive checksum manifest output.")
    p_hash.add_argument("--verify", default=None, metavar="MANIFEST", help="Verify files against checksum manifest.")
    _add_batch_args(p_hash)
    _add_recursive_args(p_hash)
    p_hash.set_defaults(handler=_handle_hash)

    # 4. jwt
    p_jwt = sub.add_parser("jwt", parents=[io_single], help="Decode and verify JWT tokens.", formatter_class=_Formatter)
    p_jwt.add_argument("data", nargs="?", default=None, help="JWT string (optional 'Bearer ' prefix stripped).")
    p_jwt.add_argument("--secret", default=None, help="HMAC secret key to verify HS256/HS384/HS512 signature.")
    p_jwt.add_argument("--secret-file", default=None, metavar="FILE", help="Read JWT verification secret from FILE.")
    _add_batch_args(p_jwt)
    p_jwt.set_defaults(handler=_handle_jwt)

    # 5 & 6. escape / unescape
    for name, unesc in (("escape", False), ("unescape", True)):
        p_esc = sub.add_parser(name, parents=[io_single], help=f"{name.capitalize()} strings.", formatter_class=_Formatter)
        p_esc.add_argument("data", nargs="?", default=None, help="Inline text payload.")
        p_esc.add_argument("-t", "--type", choices=ESCAPE_TYPES, default="url", help="Escape style (default: url).")
        p_esc.add_argument("--plus", action="store_true", help="Use '+' for spaces in URL mode.")
        _add_batch_args(p_esc)
        p_esc.set_defaults(handler=lambda a, u=unesc: _handle_escape(a, unescape=u))

    # 7. uuid
    p_uuid = sub.add_parser("uuid", parents=[io_single], help="Generate or inspect UUIDs.", formatter_class=_Formatter)
    p_uuid.add_argument("-V", "--ver", "--uuid-version", dest="ver", choices=UUID_VERSIONS, default="v4", help="UUID version (default: v4).")
    p_uuid.add_argument("-n", "--count", type=int, default=1, help="Number of UUIDs to generate.")
    p_uuid.add_argument("--namespace", default=None, help="Namespace for v3/v5 (dns, url, oid, x500, or UUID).")
    p_uuid.add_argument("--name", default=None, help="Name string for v3/v5 UUIDs.")
    p_uuid.add_argument("--upper", action="store_true", help="Uppercase output.")
    p_uuid.add_argument("--compact", action="store_true", help="Omit hyphens.")
    p_uuid.add_argument("--urn", action="store_true", help="Output as urn:uuid:... URI.")
    p_uuid.add_argument("--braces", action="store_true", help="Wrap UUID in curly braces {...}.")
    p_uuid.add_argument("--inspect", default=None, metavar="UUID", help="Inspect an existing UUID (use '-' for stdin/arg).")
    p_uuid.set_defaults(handler=_handle_uuid)

    # 8. time / ts
    p_time = sub.add_parser("time", aliases=["ts"], parents=[io_single], help="Convert timestamps and timezones.", formatter_class=_Formatter)
    p_time.add_argument("data", nargs="?", default=None, help="'now', Unix epoch, ISO-8601, or date string.")
    p_time.add_argument("--unit", choices=("auto", "s", "ms", "us", "ns"), default="auto", help="Numeric epoch unit.")
    p_time.add_argument("--tz", default=None, help="Target timezone (e.g. UTC, local, +05:30, Asia/Kolkata).")
    p_time.add_argument("-F", "--format-time", default="table", help="Output format: table, iso, utc, unix, ms, us, ns, rfc2822, or strftime.")
    _add_batch_args(p_time)
    p_time.set_defaults(handler=_handle_time)

    # 9. detect
    p_det = sub.add_parser("detect", parents=[io_single], help="Auto-detect encoding or data format.", formatter_class=_Formatter)
    p_det.add_argument("data", nargs="?", default=None, help="Payload to inspect.")
    _add_batch_args(p_det)
    p_det.set_defaults(handler=_handle_detect)

    # 10. repl
    p_repl = sub.add_parser("repl", aliases=["interactive"], help="Launch interactive TDE REPL.", formatter_class=_Formatter)
    p_repl.set_defaults(handler=lambda _a: (run_repl(alias_resolver=get_alias), EXIT_OK)[1])

    # 11. genpass / secret
    p_gp = sub.add_parser("genpass", aliases=["secret"], parents=[io_single], help="Generate passwords, passphrases, or API tokens.", formatter_class=_Formatter)
    p_gp.add_argument("-l", "--length", type=int, default=20, help="Password length (default: 20).")
    p_gp.add_argument("-n", "--count", type=int, default=1, help="Number of secrets to generate.")
    p_gp.add_argument("--no-upper", action="store_true", help="Exclude uppercase letters.")
    p_gp.add_argument("--no-lower", action="store_true", help="Exclude lowercase letters.")
    p_gp.add_argument("--no-digits", action="store_true", help="Exclude digits.")
    p_gp.add_argument("--no-symbols", action="store_true", help="Exclude symbols.")
    p_gp.add_argument("--exclude-ambiguous", action="store_true", help="Exclude ambiguous characters (0O1lI).")
    p_gp.add_argument("--charset", default=None, help="Explicit custom character pool.")
    p_gp.add_argument("-w", "--words", type=int, default=None, help="Generate a passphrase with N words.")
    p_gp.add_argument("--separator", default="-", help="Passphrase word separator (default: '-').")
    p_gp.add_argument("--capitalize", action="store_true", help="Capitalize passphrase words.")
    p_gp.add_argument("--wordlist", default=None, metavar="FILE", help="Custom wordlist file for passphrases.")
    p_gp.add_argument("--token", choices=("urlsafe", "hex", "base64", "alnum"), default=None, help="Generate an API token.")
    p_gp.add_argument("--bytes", type=int, default=32, help="Random byte count for API tokens (default: 32).")
    p_gp.add_argument("--prefix", default="", help="Prefix for generated API tokens (e.g. sk_live_).")
    p_gp.set_defaults(handler=_handle_genpass)

    # 12 & 13. compress / decompress
    p_comp = sub.add_parser("compress", parents=[io_single], help="Compress data.", formatter_class=_Formatter)
    p_comp.add_argument("data", nargs="?", default=None, help="Inline payload.")
    p_comp.add_argument("-a", "--algo", choices=COMPRESS_ALGOS, default="gzip", help="Compression algorithm (default: gzip).")
    p_comp.add_argument("--level", type=int, default=6, help="Compression level 1-9 (default: 6).")
    p_comp.set_defaults(handler=lambda a: _handle_compress(a, decompress=False))

    p_decomp = sub.add_parser("decompress", parents=[io_single], help="Decompress data safely.", formatter_class=_Formatter)
    p_decomp.add_argument("data", nargs="?", default=None, help="Inline compressed bytes.")
    p_decomp.add_argument("-a", "--algo", choices=("auto",) + COMPRESS_ALGOS, default="auto", help="Compression algorithm (default: auto).")
    p_decomp.add_argument("--max-size", default=str(DEFAULT_MAX_DECOMPRESSED_BYTES), help="Max output limit (e.g. 100MB).")
    p_decomp.set_defaults(handler=lambda a: _handle_compress(a, decompress=True))

    # 14. chain
    p_chain = sub.add_parser("chain", parents=[io_single], help="Execute a multi-step transform pipeline.", formatter_class=_Formatter)
    p_chain.add_argument("data", nargs="?", default=None, help="Initial payload.")
    p_chain.add_argument("-s", "--steps", action="append", default=[], help="Transform steps (e.g. 'compress:gzip | encode:base64 --url').")
    p_chain.add_argument("-t", "--trace", action="store_true", help="Print intermediate step results to stderr.")
    p_chain.set_defaults(handler=_handle_chain)

    # 15. inspect
    p_ins = sub.add_parser("inspect", parents=[io_single], help="Inspect entropy, charset, magic bytes, and hex dump.", formatter_class=_Formatter)
    p_ins.add_argument("data", nargs="?", default=None, help="Payload to inspect.")
    p_ins.add_argument("--hexdump", action="store_true", help="Include offset/hex/ASCII dump.")
    p_ins.add_argument("--head", type=int, default=256, help="Max bytes for hex dump (0 = unlimited).")
    p_ins.set_defaults(handler=_handle_inspect)

    # 16. diff
    p_diff = sub.add_parser("diff", parents=[io_multi], help="Compare text, hex, JSON, or hashes.", formatter_class=_Formatter)
    p_diff.add_argument("left", nargs="?", default=None, help="Left inline string.")
    p_diff.add_argument("right", nargs="?", default=None, help="Right inline string.")
    p_diff.add_argument("--left-file", default=None, metavar="FILE", help="Left input file.")
    p_diff.add_argument("--right-file", default=None, metavar="FILE", help="Right input file.")
    p_diff.add_argument("--mode", choices=("auto", "text", "hex", "json"), default="auto", help="Comparison mode.")
    p_diff.add_argument("--decode", choices=fmts + ("auto",), default=None, help="Decode both inputs before diffing.")
    p_diff.add_argument("-a", "--algo", choices=algos, default=None, help="Compare cryptographic hashes using ALGO.")
    p_diff.add_argument("--check-digest", action="store_true", help="Treat right input as expected hex digest of left.")
    p_diff.set_defaults(handler=_handle_diff)

    # 17. bench
    p_bench = sub.add_parser("bench", aliases=["benchmark"], parents=[io_single], help="Benchmark codecs, hashes, and compression.", formatter_class=_Formatter)
    p_bench.add_argument("--size", default="256KB", help="Benchmark buffer size (e.g. 64KB, 1MB).")
    p_bench.add_argument("-n", "--iterations", type=int, default=10, help="Iterations per operation (default: 10).")
    p_bench.add_argument("--category", choices=("all", "codecs", "hash", "compress"), default="all", help="Operations to benchmark.")
    p_bench.add_argument("--filter", default=None, help="Substring filter for operation names.")
    p_bench.set_defaults(handler=_handle_bench)

    # 18. protect
    p_prot = sub.add_parser("protect", help="Protect config/.env files and audit TDE store.", formatter_class=_Formatter)
    prot_sub = p_prot.add_subparsers(dest="protect_cmd", required=True)

    p_pr_red = prot_sub.add_parser("redact", parents=[io_single], help="Redact sensitive values in .env/INI/JSON.")
    p_pr_red.add_argument("data", nargs="?", default=None)
    p_pr_red.add_argument("-f", "--format", choices=("auto", "env", "ini", "json"), default="auto")
    p_pr_red.set_defaults(handler=_handle_protect)

    for act in ("lock", "unlock"):
        p_pr_lk = prot_sub.add_parser(act, parents=[io_single], help=f"{act.capitalize()} sensitive config values with a passphrase.")
        p_pr_lk.add_argument("data", nargs="?", default=None)
        p_pr_lk.add_argument("-f", "--format", choices=("auto", "env", "ini", "json"), default="auto")
        p_pr_lk.add_argument("--passphrase", default=None, help="Passphrase (or set TDE_PROTECT_PASSPHRASE).")
        p_pr_lk.add_argument("--all-values", action="store_true", help="Lock all values, not just sensitive key names.")
        p_pr_lk.set_defaults(handler=_handle_protect)

    for act in ("seal", "verify"):
        p_pr_sv = prot_sub.add_parser(act, parents=[io_single], help=f"{act.capitalize()} HMAC-SHA256 config file seal.")
        p_pr_sv.add_argument("file", help="Target config file path.")
        p_pr_sv.add_argument("--key", default=None, help="HMAC seal key (or set TDE_SEAL_KEY).")
        p_pr_sv.add_argument("--key-file", default=None, help="Read HMAC seal key from file.")
        p_pr_sv.add_argument("--sig", default=None, help="Custom .tde.sig path.")
        p_pr_sv.set_defaults(handler=_handle_protect)

    p_pr_aud = prot_sub.add_parser("audit", parents=[io_single], help="Audit ~/.config/tde permissions and trusted plugins.")
    p_pr_aud.set_defaults(handler=_handle_protect)

    # 19. alias
    p_al = sub.add_parser("alias", help="Manage reusable command & pipeline aliases.", formatter_class=_Formatter)
    al_sub = p_al.add_subparsers(dest="alias_cmd", required=True)
    al_sub.add_parser("list", parents=[io_single], help="List saved aliases.").set_defaults(handler=_handle_alias)
    p_al_add = al_sub.add_parser("add", parents=[io_single], help="Add or update an alias.")
    p_al_add.add_argument("name", help="Alias name.")
    p_al_add.add_argument("definition", help="Command/flags or chain definition.")
    p_al_add.add_argument("--overwrite", action="store_true", help="Overwrite existing alias.")
    p_al_add.set_defaults(handler=_handle_alias)
    p_al_rm = al_sub.add_parser("remove", parents=[io_single], help="Remove an alias.")
    p_al_rm.add_argument("name", help="Alias name to delete.")
    p_al_rm.set_defaults(handler=_handle_alias)
    al_sub.add_parser("export", parents=[io_single], help="Export aliases as JSON.").set_defaults(handler=_handle_alias)
    p_al_imp = al_sub.add_parser("import", parents=[io_single], help="Import aliases from JSON.")
    p_al_imp.add_argument("data", nargs="?", default=None)
    p_al_imp.add_argument("--overwrite", action="store_true")
    p_al_imp.set_defaults(handler=_handle_alias)

    # 20. plugin
    p_pl = sub.add_parser("plugin", help="Manage and trust local or packaged TDE plugins.", formatter_class=_Formatter)
    pl_sub = p_pl.add_subparsers(dest="plugin_cmd", required=True)
    pl_sub.add_parser("list", parents=[io_single], help="List discovered plugins and trust status.").set_defaults(handler=_handle_plugin)
    p_pl_in = pl_sub.add_parser("install", parents=[io_single], help="Install a .py plugin into TDE's plugin directory.")
    p_pl_in.add_argument("path", help="Source .py file.")
    p_pl_in.add_argument("--trust", action="store_true", help="Immediately pin SHA-256 trust for this plugin.")
    p_pl_in.set_defaults(handler=_handle_plugin)
    p_pl_tr = pl_sub.add_parser("trust", parents=[io_single], help="Trust a plugin by pinning its SHA-256 hash.")
    p_pl_tr.add_argument("target", help="Plugin name or .py path.")
    p_pl_tr.set_defaults(handler=_handle_plugin)
    p_pl_ut = pl_sub.add_parser("untrust", parents=[io_single], help="Revoke trust for a local plugin.")
    p_pl_ut.add_argument("name", help="Plugin name.")
    p_pl_ut.set_defaults(handler=_handle_plugin)

    # 21. completions
    p_cmp = sub.add_parser("completions", parents=[io_single], help="Generate shell completion scripts.", formatter_class=_Formatter)
    p_cmp.add_argument("shell", choices=SHELLS, help="Target shell (bash, zsh, fish, powershell).")
    p_cmp.add_argument("--install", action="store_true", help="Write script directly to user's completion path.")
    p_cmp.set_defaults(handler=_handle_completions)

    return parser


def _expand_alias_argv(argv: List[str]) -> List[str]:
    if not argv or argv[0].startswith("-"):
        return argv
    alias_def = get_alias(argv[0])
    if not alias_def:
        return argv
    # If the alias defines a chain pipeline (`|` or `op:arg`), route via `chain`
    if "|" in alias_def or ":" in alias_def.split()[0]:
        return ["chain", "-s", alias_def] + argv[1:]
    try:
        expanded = shlex.split(alias_def)
    except ValueError as exc:
        raise TdeError(f"Malformed alias '{argv[0]}': {exc}")
    return expanded + argv[1:]


def main(argv: Optional[Sequence[str]] = None) -> None:
    ensure_utf8_stdio()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    quiet = "-q" in raw_argv or "--quiet" in raw_argv

    try:
        unregister_custom_codecs()
        unregister_custom_hashers()
        registry: PluginRegistry = load_active_plugins(quiet=quiet)
        expanded_argv = _expand_alias_argv(raw_argv)

        # Plugin-registered custom top-level commands
        if expanded_argv and not expanded_argv[0].startswith("-") and expanded_argv[0].lower() in registry.commands:
            handler, _ = registry.commands[expanded_argv[0].lower()]
            code = handler(expanded_argv[1:])
            sys.exit(int(code) if code is not None else EXIT_OK)

        parser = _build_parser()
        if not expanded_argv:
            parser.print_help()
            sys.exit(EXIT_OK)

        args = parser.parse_args(expanded_argv)
        if getattr(args, "command", None) == "hash":
            args.algo_explicit = args.algo is not None
            if args.algo is None:
                args.algo = "sha256"
            if getattr(args, "manifest", False):
                args.recursive = True

        handler = getattr(args, "handler", None)
        if handler is None:
            parser.print_help()
            sys.exit(EXIT_OK)

        exit_code = handler(args)
        if exit_code:
            sys.exit(exit_code)

    except TdeError as exc:
        die(exc.message, code=exc.exit_code)
    except KeyboardInterrupt:
        stderr("\nInterrupted.")
        sys.exit(130)


if __name__ == "__main__":
    main()
