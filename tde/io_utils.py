"""Unified input acquisition and output routing helpers."""

from __future__ import annotations

import json
import os
import sys
from contextlib import contextmanager
from typing import Any, BinaryIO, Iterator, Optional, Tuple

from tde.clipboard import copy_text, paste_text
from tde.ui import TdeError, bold, info, warn


def _read_file_bytes(path_str: str) -> bytes:
    path = os.path.expanduser(path_str)
    if not os.path.isfile(path):
        raise TdeError(f"Input file not found: {path}")
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as exc:
        raise TdeError(f"Cannot read file '{path}': {exc}")


def acquire_input(args: Any, *, required: bool = True) -> Optional[bytes]:
    """Acquire input payload bytes in unambiguous priority order.

    Priority:
      1. ``-i / --input`` file (or ``-`` for explicit stdin)
      2. ``-P / --paste`` clipboard text
      3. Inline ``data`` positional argument (``-`` reads stdin; ``""`` is valid)
      4. Piped ``stdin`` (when ``stdin`` is not a TTY and no inline arg was given)
    """
    input_path = getattr(args, "input", None)
    if input_path:
        if isinstance(input_path, (list, tuple)):
            if len(input_path) != 1:
                raise TdeError("Multiple input files require --batch mode.")
            input_path = input_path[0]
        if input_path == "-":
            return sys.stdin.buffer.read()
        return _read_file_bytes(input_path)

    if getattr(args, "paste", False):
        return paste_text().encode("utf-8")

    data = getattr(args, "data", None)
    if data is not None:
        if data == "-":
            return sys.stdin.buffer.read()
        return data.encode("utf-8")

    if not sys.stdin.isatty():
        piped = sys.stdin.buffer.read()
        if piped or not required:
            return piped

    if required:
        raise TdeError(
            "No input provided. Supply a string, use -i <file>, -P/--paste, or pipe data via stdin."
        )
    return None


def acquire_text(args: Any, *, required: bool = True, strip_trailing_nl: bool = False) -> Optional[str]:
    """Acquire input decoded as UTF-8 text."""
    raw = acquire_input(args, required=required)
    if raw is None:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TdeError(f"Input is not valid UTF-8 text: {exc}")
    if strip_trailing_nl and text.endswith(("\n", "\r")):
        text = text.rstrip("\r\n")
    return text


@contextmanager
def open_input_stream(args: Any) -> Iterator[Tuple[Optional[BinaryIO], Optional[bytes]]]:
    """Yield ``(file_handle, None)`` for streaming file reads or ``(None, bytes)`` otherwise."""
    input_path = getattr(args, "input", None)
    if input_path:
        if isinstance(input_path, (list, tuple)):
            if len(input_path) != 1:
                raise TdeError("Multiple input files require --batch mode.")
            input_path = input_path[0]
        if input_path == "-":
            yield sys.stdin.buffer, None
            return
        path = os.path.expanduser(input_path)
        if not os.path.isfile(path):
            raise TdeError(f"Input file not found: {path}")
        try:
            with open(path, "rb") as fh:
                yield fh, None
                return
        except OSError as exc:
            raise TdeError(f"Cannot read file '{path}': {exc}")

    yield None, acquire_input(args, required=True)


def emit_bytes(result: bytes, args: Any, *, trailing_newline: bool = True) -> None:
    """Deliver *result* bytes to clipboard, output file, and/or stdout."""
    quiet = bool(getattr(args, "quiet", False))
    no_newline = bool(getattr(args, "raw", False))

    if getattr(args, "copy", False):
        try:
            text_for_clip = result.decode("utf-8")
        except UnicodeDecodeError:
            warn("Binary output cannot be copied directly to clipboard as UTF-8; copying hex representation.", quiet=quiet)
            text_for_clip = result.hex()
        copy_text(text_for_clip)
        info("Copied output to clipboard.", quiet=quiet)

    output_path = getattr(args, "output", None)
    if output_path:
        path = os.path.expanduser(output_path)
        parent = os.path.dirname(path)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        try:
            with open(path, "wb") as fh:
                fh.write(result)
            info(f"Output written to {bold(path, stream=sys.stderr)}", quiet=quiet)
        except OSError as exc:
            raise TdeError(f"Cannot write to '{path}': {exc}")
        return

    sys.stdout.buffer.write(result)
    if trailing_newline and not no_newline:
        sys.stdout.buffer.write(b"\n")
    sys.stdout.buffer.flush()


def emit_text(text: str, args: Any, *, trailing_newline: bool = True) -> None:
    """Deliver UTF-8 *text* to clipboard, output file, and/or stdout."""
    emit_bytes(text.encode("utf-8"), args, trailing_newline=trailing_newline)


def emit_json(payload: Any, args: Any) -> None:
    """Serialize *payload* as formatted JSON and emit via standard output routing."""
    rendered = json.dumps(payload, indent=2, ensure_ascii=False, default=str)
    emit_text(rendered, args, trailing_newline=True)
