"""Terminal UI helpers: ANSI colors, structured errors, tables, and formatting."""

from __future__ import annotations

import os
import sys
from typing import Iterable, List, Optional, Sequence


EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_MISMATCH = 3


class TdeError(Exception):
    """Structured application error carrying a CLI exit code."""

    def __init__(self, message: str, exit_code: int = EXIT_ERROR) -> None:
        super().__init__(message)
        self.message = message
        self.exit_code = exit_code


def supports_colour(stream: Optional[object] = None) -> bool:
    """Return True if ANSI color escapes should be emitted to *stream*."""
    if os.getenv("NO_COLOR"):
        return False
    if os.getenv("TERM") == "dumb":
        return False
    if os.getenv("FORCE_COLOR"):
        return True
    target = stream if stream is not None else sys.stdout
    return hasattr(target, "isatty") and bool(target.isatty())


def _c(code: str, text: str, *, stream: Optional[object] = None) -> str:
    if supports_colour(stream):
        return f"\033[{code}m{text}\033[0m"
    return text


def bold(t: str, *, stream: Optional[object] = None) -> str:
    return _c("1", t, stream=stream)


def dim(t: str, *, stream: Optional[object] = None) -> str:
    return _c("2", t, stream=stream)


def red(t: str, *, stream: Optional[object] = None) -> str:
    return _c("31", t, stream=stream)


def green(t: str, *, stream: Optional[object] = None) -> str:
    return _c("32", t, stream=stream)


def yellow(t: str, *, stream: Optional[object] = None) -> str:
    return _c("33", t, stream=stream)


def blue(t: str, *, stream: Optional[object] = None) -> str:
    return _c("34", t, stream=stream)


def magenta(t: str, *, stream: Optional[object] = None) -> str:
    return _c("35", t, stream=stream)


def cyan(t: str, *, stream: Optional[object] = None) -> str:
    return _c("36", t, stream=stream)


def ensure_utf8_stdio() -> None:
    """Reconfigure stdio streams to UTF-8 so non-ASCII text works on Windows cp1252."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def stderr(msg: str) -> None:
    """Write a line safely to stderr even on non-UTF-8 Windows consoles."""
    try:
        sys.stderr.write(msg + "\n")
        sys.stderr.flush()
    except UnicodeEncodeError:
        sys.stderr.buffer.write(msg.encode("utf-8", errors="replace") + b"\n")
        sys.stderr.buffer.flush()


def stdout_text(text: str) -> None:
    """Write text safely to stdout as UTF-8."""
    data = text.encode("utf-8")
    sys.stdout.buffer.write(data)
    if not text.endswith("\n"):
        sys.stdout.buffer.write(b"\n")
    sys.stdout.buffer.flush()


def info(msg: str, *, quiet: bool = False) -> None:
    if not quiet:
        tag = green("[OK]", stream=sys.stderr)
        stderr(f"{tag} {msg}")


def warn(msg: str, *, quiet: bool = False) -> None:
    if not quiet:
        tag = yellow("[WARN]", stream=sys.stderr)
        stderr(f"{tag} {msg}")


def die(msg: str, code: int = EXIT_ERROR) -> None:
    label = red("Error:", stream=sys.stderr)
    stderr(f"\n{label} {msg}")
    sys.exit(code)


def format_bytes(size: int) -> str:
    """Format a byte count into human-readable units."""
    if size < 1024:
        return f"{size} B"
    units = ("KiB", "MiB", "GiB", "TiB")
    value = float(size)
    for unit in units:
        value /= 1024.0
        if value < 1024.0 or unit == units[-1]:
            return f"{value:.2f} {unit}"
    return f"{size} B"


def parse_size(spec: str) -> int:
    """Parse human size strings like '64KB', '10MB', '1048576' into bytes."""
    raw = spec.strip().upper()
    if not raw:
        raise TdeError("Size specification cannot be empty.")
    multipliers = {
        "B": 1,
        "K": 1024,
        "KB": 1024,
        "KIB": 1024,
        "M": 1024 ** 2,
        "MB": 1024 ** 2,
        "MIB": 1024 ** 2,
        "G": 1024 ** 3,
        "GB": 1024 ** 3,
        "GIB": 1024 ** 3,
    }
    for suffix in sorted(multipliers, key=len, reverse=True):
        if raw.endswith(suffix):
            num_part = raw[: -len(suffix)].strip()
            try:
                val = float(num_part)
            except ValueError:
                raise TdeError(f"Invalid size specification: '{spec}'")
            if val < 0:
                raise TdeError(f"Size cannot be negative: '{spec}'")
            return int(val * multipliers[suffix])
    try:
        val_int = int(raw)
    except ValueError:
        raise TdeError(f"Invalid size specification: '{spec}'")
    if val_int < 0:
        raise TdeError(f"Size cannot be negative: '{spec}'")
    return val_int


def render_table(
    headers: Sequence[str],
    rows: Iterable[Sequence[object]],
    *,
    stream: Optional[object] = None,
) -> str:
    """Render an aligned plain-text/ANSI table."""
    str_rows: List[List[str]] = [[str(cell) for cell in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in str_rows:
        for idx, cell in enumerate(row):
            if idx < len(widths):
                widths[idx] = max(widths[idx], len(cell))
            else:
                widths.append(len(cell))

    def fmt_row(vals: Sequence[str]) -> str:
        return "  ".join(val.ljust(widths[i]) for i, val in enumerate(vals))

    header_line = bold(fmt_row(headers), stream=stream)
    sep_line = dim("  ".join("-" * w for w in widths), stream=stream)
    lines = [header_line, sep_line]
    for row in str_rows:
        lines.append(fmt_row(row))
    return "\n".join(lines)
