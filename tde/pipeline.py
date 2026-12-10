"""Transform chaining, batch processing, and recursive directory operations."""

from __future__ import annotations

import concurrent.futures
import csv
import fnmatch
import glob
import io
import json
import os
import shlex
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from tde.codecs import decode_bytes, encode_bytes
from tde.compression import compress_bytes, decompress_bytes
from tde.hashing import hash_bytes, hash_stream, verify_digest
from tde.jwt_tool import decode_jwt
from tde.strings import escape_text, unescape_text
from tde.ui import TdeError


DEFAULT_EXCLUDES = (".git", ".git/*", "__pycache__", "__pycache__/*", "*.pyc", ".venv", "venv")


# ── Chain Transforms ────────────────────────────────────────────────────────

def split_chain_steps(raw_steps: Sequence[str]) -> List[str]:
    """Split step specs passed via ``--steps 'a | b'`` or repeated ``-s`` flags."""
    steps: List[str] = []
    for item in raw_steps:
        # Split on top-level '|' outside quotes
        parts = _split_outside_quotes(item, ("|",))
        for part in parts:
            stripped = part.strip()
            if stripped:
                steps.append(stripped)
    if not steps:
        raise TdeError("No pipeline steps provided.")
    return steps


def _split_outside_quotes(text: str, delimiters: Tuple[str, ...]) -> List[str]:
    parts: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None
    escape = False
    for ch in text:
        if escape:
            buf.append(ch)
            escape = False
            continue
        if ch == "\\":
            buf.append(ch)
            escape = True
            continue
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ("'", '"'):
            buf.append(ch)
            quote = ch
            continue
        if ch in delimiters:
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    parts.append("".join(buf))
    return parts


def _parse_step_tokens(step_str: str) -> Tuple[str, List[str]]:
    try:
        tokens = shlex.split(step_str)
    except ValueError as exc:
        raise TdeError(f"Invalid step syntax '{step_str}': {exc}")
    if not tokens:
        raise TdeError("Empty transform step.")
    head = tokens[0]
    rest = tokens[1:]
    if ":" in head and not head.startswith("@"):
        op, arg = head.split(":", 1)
        if arg:
            rest = [arg] + rest
        head = op
    return head.lower(), rest


def _preview_step(data: bytes, limit: int = 72) -> str:
    try:
        txt = data.decode("utf-8")
        if all(c.isprintable() or c in "\r\n\t" for c in txt):
            clean = txt.replace("\n", "\\n").replace("\r", "\\r")
            return clean[:limit] + ("..." if len(clean) > limit else "")
    except UnicodeDecodeError:
        pass
    return f"<binary {len(data)} B: {data[:16].hex()}>"


def execute_step(data: bytes, step_str: str) -> bytes:
    """Execute a single pipeline step against *data*."""
    op, args = _parse_step_tokens(step_str)

    if op in ("encode", "enc"):
        fmt = "base64"
        url_safe = False
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if tok in ("-f", "--format") and idx + 1 < len(args):
                fmt = args[idx + 1]
                idx += 2
            elif tok == "--url":
                url_safe = True
                idx += 1
            elif not tok.startswith("-"):
                fmt = tok
                idx += 1
            else:
                raise TdeError(f"Unknown encode option in chain: '{tok}'")
        return encode_bytes(data, fmt=fmt, url_safe=url_safe)

    if op in ("decode", "dec"):
        fmt = "base64"
        url_safe = False
        strict = False
        ignore_garbage = False
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if tok in ("-f", "--format") and idx + 1 < len(args):
                fmt = args[idx + 1]
                idx += 2
            elif tok == "--url":
                url_safe = True
                idx += 1
            elif tok == "--strict":
                strict = True
                idx += 1
            elif tok == "--ignore-garbage":
                ignore_garbage = True
                idx += 1
            elif not tok.startswith("-"):
                fmt = tok
                idx += 1
            else:
                raise TdeError(f"Unknown decode option in chain: '{tok}'")
        return decode_bytes(
            data, fmt=fmt, url_safe=url_safe, strict=strict, ignore_garbage=ignore_garbage
        )

    if op == "hash":
        algo = "sha256"
        hmac_key: Optional[bytes] = None
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if tok in ("-a", "--algo") and idx + 1 < len(args):
                algo = args[idx + 1]
                idx += 2
            elif tok == "--hmac" and idx + 1 < len(args):
                hmac_key = args[idx + 1].encode("utf-8")
                idx += 2
            elif not tok.startswith("-"):
                algo = tok
                idx += 1
            else:
                raise TdeError(f"Unknown hash option in chain: '{tok}'")
        return hash_bytes(data, algo=algo, hmac_key=hmac_key).encode("ascii")

    if op in ("compress", "zip"):
        algo = "gzip"
        level = 6
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if tok in ("-a", "--algo") and idx + 1 < len(args):
                algo = args[idx + 1]
                idx += 2
            elif tok == "--level" and idx + 1 < len(args):
                level = int(args[idx + 1])
                idx += 2
            elif not tok.startswith("-"):
                algo = tok
                idx += 1
            else:
                raise TdeError(f"Unknown compress option in chain: '{tok}'")
        return compress_bytes(data, algo=algo, level=level)

    if op in ("decompress", "unzip"):
        algo = "auto"
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if tok in ("-a", "--algo") and idx + 1 < len(args):
                algo = args[idx + 1]
                idx += 2
            elif not tok.startswith("-"):
                algo = tok
                idx += 1
            else:
                raise TdeError(f"Unknown decompress option in chain: '{tok}'")
        return decompress_bytes(data, algo=algo)

    if op == "escape":
        kind = args[0] if args else "url"
        return escape_text(data.decode("utf-8"), kind=kind).encode("utf-8")

    if op == "unescape":
        kind = args[0] if args else "url"
        return unescape_text(data.decode("utf-8"), kind=kind).encode("utf-8")

    if op == "jwt":
        secret = args[0].encode("utf-8") if args else None
        info = decode_jwt(data.decode("utf-8"), secret=secret)
        return json.dumps(info["payload"], indent=2, ensure_ascii=False).encode("utf-8")

    if op == "upper":
        return data.decode("utf-8").upper().encode("utf-8")
    if op == "lower":
        return data.decode("utf-8").lower().encode("utf-8")
    if op in ("strip", "trim"):
        return data.strip()
    if op == "reverse":
        return data[::-1]
    if op == "slice":
        if not args:
            raise TdeError("slice step requires start[:end], e.g. 'slice:0:16'")
        bounds = args[0].split(":")
        start = int(bounds[0]) if bounds[0] else None
        end = int(bounds[1]) if len(bounds) > 1 and bounds[1] else None
        return data[start:end]

    raise TdeError(f"Unknown chain operation: '{op}'")


def run_chain(
    payload: bytes,
    raw_steps: Sequence[str],
    *,
    alias_resolver: Optional[Callable[[str], Optional[str]]] = None,
) -> Tuple[bytes, List[Dict[str, Any]]]:
    """Run a sequence of transform steps on *payload* and return ``(result, trace)``."""
    steps = split_chain_steps(raw_steps)
    expanded: List[str] = []
    seen_aliases = set()
    for step in steps:
        if step.startswith("@") and alias_resolver is not None:
            name = step[1:].strip()
            if name in seen_aliases:
                raise TdeError(f"Circular alias reference in chain: '@{name}'")
            resolved = alias_resolver(name)
            if not resolved:
                raise TdeError(f"Unknown alias in chain: '@{name}'")
            seen_aliases.add(name)
            expanded.extend(split_chain_steps([resolved]))
        else:
            expanded.append(step)

    current = payload
    trace: List[Dict[str, Any]] = []
    for idx, step in enumerate(expanded, start=1):
        in_len = len(current)
        current = execute_step(current, step)
        trace.append(
            {
                "index": idx,
                "step": step,
                "in_bytes": in_len,
                "out_bytes": len(current),
                "preview": _preview_step(current),
            }
        )
    return current, trace


# ── Batch Processing ────────────────────────────────────────────────────────

def expand_input_globs(paths: Sequence[str]) -> List[str]:
    """Expand file paths and wildcard globs (essential on Windows CMD/PowerShell)."""
    resolved: List[str] = []
    for raw in paths:
        expanded = os.path.expanduser(raw)
        if any(ch in expanded for ch in ("*", "?", "[")) and not os.path.exists(expanded):
            matches = sorted(glob.glob(expanded, recursive=True))
            if not matches:
                raise TdeError(f"No files matched pattern: {raw}")
            resolved.extend(m for m in matches if os.path.isfile(m))
        else:
            if not os.path.isfile(expanded):
                raise TdeError(f"Input file not found: {expanded}")
            resolved.append(expanded)
    if not resolved:
        raise TdeError("No input files resolved.")
    return resolved


def run_batch_lines(
    raw_bytes: bytes,
    transform_fn: Callable[[bytes], str],
    *,
    skip_empty: bool = True,
    continue_on_error: bool = False,
) -> List[Dict[str, Any]]:
    """Process line-delimited items from *raw_bytes*."""
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TdeError(f"Line batch mode requires UTF-8 text input: {exc}")

    records: List[Dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        if skip_empty and not line.strip():
            continue
        try:
            out = transform_fn(line.encode("utf-8"))
            records.append({"line": idx, "input": line, "output": out, "ok": True, "error": None})
        except TdeError as exc:
            if not continue_on_error:
                raise TdeError(f"Line {idx}: {exc.message}", exc.exit_code)
            records.append({"line": idx, "input": line, "output": None, "ok": False, "error": exc.message})
    return records


def run_batch_files(
    paths: Sequence[str],
    transform_file_fn: Callable[[str], str],
    *,
    continue_on_error: bool = False,
    workers: int = 1,
) -> List[Dict[str, Any]]:
    """Process multiple files sequentially or with a thread pool."""
    files = expand_input_globs(paths)
    if workers <= 1 or len(files) == 1:
        records: List[Dict[str, Any]] = []
        for path in files:
            try:
                out = transform_file_fn(path)
                records.append({"file": path, "output": out, "ok": True, "error": None})
            except TdeError as exc:
                if not continue_on_error:
                    raise TdeError(f"{path}: {exc.message}", exc.exit_code)
                records.append({"file": path, "output": None, "ok": False, "error": exc.message})
        return records

    def _task(path: str) -> Dict[str, Any]:
        try:
            return {"file": path, "output": transform_file_fn(path), "ok": True, "error": None}
        except TdeError as exc:
            return {"file": path, "output": None, "ok": False, "error": exc.message}

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(_task, files))

    if not continue_on_error:
        for rec in results:
            if not rec["ok"]:
                raise TdeError(f"{rec['file']}: {rec['error']}")
    return results


def format_batch_records(records: List[Dict[str, Any]], *, fmt: str = "text") -> str:
    """Render batch records in text, json, jsonl, or csv format."""
    kind = fmt.lower()
    if kind == "json":
        return json.dumps(records, indent=2, ensure_ascii=False)
    if kind == "jsonl":
        return "\n".join(json.dumps(r, ensure_ascii=False) for r in records)
    if kind == "csv":
        buf = io.StringIO()
        keys = list(records[0].keys()) if records else ["input", "output", "ok", "error"]
        writer = csv.DictWriter(buf, fieldnames=keys)
        writer.writeheader()
        writer.writerows(records)
        return buf.getvalue().rstrip("\r\n")

    # Plain text output
    lines: List[str] = []
    for rec in records:
        key = rec.get("file") or rec.get("input") or f"line {rec.get('line')}"
        if rec["ok"]:
            if "file" in rec:
                lines.append(f"{rec['output']}  {rec['file']}")
            else:
                lines.append(str(rec["output"]))
        else:
            lines.append(f"[ERROR] {key}: {rec['error']}")
    return "\n".join(lines)


# ── Recursive Directory Operations ──────────────────────────────────────────

def _matches_any(rel_posix: str, name: str, patterns: Sequence[str]) -> bool:
    return any(fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(name, pat) for pat in patterns)


def collect_directory_files(
    root_dir: str,
    *,
    include: Sequence[str] = (),
    exclude: Sequence[str] = DEFAULT_EXCLUDES,
    follow_symlinks: bool = False,
) -> List[Tuple[str, str]]:
    """Collect ``(abs_path, rel_posix_path)`` pairs deterministically under *root_dir*."""
    root = os.path.abspath(os.path.expanduser(root_dir))
    if not os.path.isdir(root):
        raise TdeError(f"Directory not found: {root_dir}")

    collected: List[Tuple[str, str]] = []
    visited_dirs = set()

    for dirpath, dirnames, filenames in os.walk(root, followlinks=follow_symlinks):
        if follow_symlinks:
            try:
                st = os.stat(dirpath)
                ident = (st.st_dev, st.st_ino)
                if ident in visited_dirs:
                    dirnames[:] = []
                    continue
                visited_dirs.add(ident)
            except OSError:
                continue

        rel_dir = os.path.relpath(dirpath, root).replace(os.sep, "/")
        if rel_dir == ".":
            rel_dir = ""

        # Prune excluded directories early
        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            sub_rel = f"{rel_dir}/{d}" if rel_dir else d
            if exclude and _matches_any(sub_rel, d, exclude):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            rel_posix = f"{rel_dir}/{fname}" if rel_dir else fname
            abs_path = os.path.join(dirpath, fname)
            if not follow_symlinks and os.path.islink(abs_path):
                continue
            if exclude and _matches_any(rel_posix, fname, exclude):
                continue
            if include and not _matches_any(rel_posix, fname, include):
                continue
            collected.append((abs_path, rel_posix))

    return collected


def transform_directory(
    src_dir: str,
    dst_dir: str,
    mode: str,
    *,
    fmt: str = "base64",
    url_safe: bool = False,
    strict: bool = False,
    ignore_garbage: bool = False,
    ext: Optional[str] = None,
    overwrite: bool = False,
    dry_run: bool = False,
    include: Sequence[str] = (),
    exclude: Sequence[str] = DEFAULT_EXCLUDES,
    follow_symlinks: bool = False,
) -> List[Dict[str, str]]:
    """Recursively encode or decode all matched files from *src_dir* into *dst_dir*."""
    src_abs = os.path.abspath(os.path.expanduser(src_dir))
    dst_abs = os.path.abspath(os.path.expanduser(dst_dir))
    if dst_abs == src_abs or dst_abs.startswith(src_abs + os.sep):
        raise TdeError("Destination directory cannot be inside the source directory.")

    files = collect_directory_files(
        src_abs, include=include, exclude=exclude, follow_symlinks=follow_symlinks
    )
    if not files:
        raise TdeError(f"No matching files found in '{src_dir}'.")

    suffix = f".{ext.lstrip('.')}" if ext else ""
    actions: List[Dict[str, str]] = []

    for abs_src, rel_posix in files:
        rel_out = rel_posix
        if suffix:
            if mode == "encode":
                rel_out = rel_posix + suffix
            elif mode == "decode" and rel_posix.endswith(suffix):
                rel_out = rel_posix[: -len(suffix)]
        abs_dst = os.path.join(dst_abs, *rel_out.split("/"))

        if os.path.exists(abs_dst) and not overwrite and not dry_run:
            raise TdeError(f"Destination exists (pass --overwrite to replace): {abs_dst}")

        if not dry_run:
            parent = os.path.dirname(abs_dst)
            if parent and not os.path.isdir(parent):
                os.makedirs(parent, exist_ok=True)
            with open(abs_src, "rb") as fh:
                raw = fh.read()
            if mode == "encode":
                transformed = encode_bytes(raw, fmt=fmt, url_safe=url_safe)
            else:
                transformed = decode_bytes(
                    raw, fmt=fmt, url_safe=url_safe, strict=strict, ignore_garbage=ignore_garbage
                )
            with open(abs_dst, "wb") as out_fh:
                out_fh.write(transformed)

        actions.append({"source": rel_posix, "destination": rel_out, "status": "planned" if dry_run else "done"})

    return actions


def generate_manifest(
    root_dir: str,
    *,
    algo: str = "sha256",
    include: Sequence[str] = (),
    exclude: Sequence[str] = DEFAULT_EXCLUDES,
    follow_symlinks: bool = False,
) -> List[Tuple[str, str]]:
    """Compute ``(digest, rel_posix)`` pairs for all files under *root_dir*."""
    files = collect_directory_files(
        root_dir, include=include, exclude=exclude, follow_symlinks=follow_symlinks
    )
    entries: List[Tuple[str, str]] = []
    for abs_path, rel_posix in files:
        with open(abs_path, "rb") as fh:
            digest = hash_stream(fh, algo=algo)
        entries.append((digest, rel_posix))
    return entries


def verify_manifest(
    manifest_path: str,
    *,
    root_dir: str = ".",
    algo: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify files under *root_dir* against a ``<digest>  <path>`` checksum manifest."""
    m_path = os.path.expanduser(manifest_path)
    if not os.path.isfile(m_path):
        raise TdeError(f"Manifest file not found: {m_path}")

    root_abs = os.path.abspath(os.path.expanduser(root_dir))
    len_to_algo = {8: "crc32", 32: "md5", 40: "sha1", 56: "sha224", 64: "sha256", 96: "sha384", 128: "sha512"}

    results: List[Dict[str, Any]] = []
    ok_count = 0
    fail_count = 0

    with open(m_path, "r", encoding="utf-8") as fh:
        lines = fh.readlines()

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            raise TdeError(f"Malformed manifest line {line_no}: {stripped}")
        expected_hex, rel_path = parts[0], parts[1].lstrip("*").strip()

        # Prevent directory traversal outside root_abs
        target_abs = os.path.abspath(os.path.join(root_abs, rel_path))
        if not (target_abs == root_abs or target_abs.startswith(root_abs + os.sep)):
            raise TdeError(f"Unsafe path in manifest line {line_no}: '{rel_path}'")

        use_algo = algo or len_to_algo.get(len(expected_hex))
        if not use_algo:
            raise TdeError(
                f"Cannot infer algorithm for digest length {len(expected_hex)} on line {line_no}; pass --algo."
            )

        if not os.path.isfile(target_abs):
            fail_count += 1
            results.append({"path": rel_path, "status": "MISSING", "ok": False})
            continue

        with open(target_abs, "rb") as target_fh:
            actual_hex = hash_stream(target_fh, algo=use_algo)
        matched = verify_digest(actual_hex, expected_hex)
        if matched:
            ok_count += 1
            results.append({"path": rel_path, "status": "OK", "ok": True})
        else:
            fail_count += 1
            results.append({"path": rel_path, "status": "FAILED", "ok": False})

    if not results:
        raise TdeError("Manifest contains no entries.")

    return {
        "total": len(results),
        "ok": ok_count,
        "failed": fail_count,
        "all_passed": fail_count == 0,
        "entries": results,
    }
