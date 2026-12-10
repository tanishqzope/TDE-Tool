"""String escape/unescape utilities, UUID generator/inspector, and timestamp converter."""

from __future__ import annotations

import datetime
import email.utils
import html
import json
import os
import re
import shlex
import time
import urllib.parse
import uuid
import xml.sax.saxutils
from typing import Any, Dict, List, Optional, Tuple

from tde.ui import TdeError

try:
    from zoneinfo import ZoneInfo  # type: ignore
except ImportError:
    ZoneInfo = None  # type: ignore


ESCAPE_TYPES = ("url", "html", "xml", "json", "unicode", "c", "regex", "shell")
UUID_VERSIONS = ("v1", "v3", "v4", "v5", "v7")
_UUID_NAMESPACES = {
    "dns": uuid.NAMESPACE_DNS,
    "url": uuid.NAMESPACE_URL,
    "oid": uuid.NAMESPACE_OID,
    "x500": uuid.NAMESPACE_X500,
}


# ── Escape / Unescape ───────────────────────────────────────────────────────

_C_ESCAPE_MAP = {
    "\\": "\\\\",
    '"': '\\"',
    "'": "\\'",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
    "\b": "\\b",
    "\f": "\\f",
    "\a": "\\a",
    "\v": "\\v",
    "\0": "\\0",
}

_C_UNESCAPE_SIMPLE = {
    "\\": "\\",
    '"': '"',
    "'": "'",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
    "a": "\a",
    "v": "\v",
    "0": "\0",
}

_C_TOKEN_RE = re.compile(r'\\(U[0-9a-fA-F]{8}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[\\"\'nrtbfav0])')


def _escape_c_or_unicode(text: str, *, unicode_only: bool) -> str:
    out: List[str] = []
    for ch in text:
        if not unicode_only and ch in _C_ESCAPE_MAP:
            out.append(_C_ESCAPE_MAP[ch])
            continue
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            if unicode_only and ch == "\\":
                out.append("\\\\")
            else:
                out.append(ch)
        elif code < 0x100 and not unicode_only:
            out.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return "".join(out)


def _unescape_c_or_unicode(text: str) -> str:
    def _replace(match: re.Match) -> str:
        tok = match.group(1)
        if tok in _C_UNESCAPE_SIMPLE:
            return _C_UNESCAPE_SIMPLE[tok]
        if tok.startswith(("u", "U", "x")):
            return chr(int(tok[1:], 16))
        return match.group(0)

    return _C_TOKEN_RE.sub(_replace, text)


def escape_text(text: str, *, kind: str = "url", plus: bool = False) -> str:
    """Escape *text* according to *kind*."""
    if kind == "url":
        return urllib.parse.quote_plus(text) if plus else urllib.parse.quote(text, safe="")
    if kind == "html":
        return html.escape(text, quote=True)
    if kind == "xml":
        return xml.sax.saxutils.escape(text, {'"': "&quot;", "'": "&apos;"})
    if kind == "json":
        return json.dumps(text, ensure_ascii=False)[1:-1]
    if kind == "unicode":
        return _escape_c_or_unicode(text, unicode_only=True)
    if kind in ("c", "python"):
        return _escape_c_or_unicode(text, unicode_only=False)
    if kind == "regex":
        return re.escape(text)
    if kind == "shell":
        return shlex.quote(text)
    raise TdeError(f"Unknown escape type '{kind}'. Choose from: {', '.join(ESCAPE_TYPES)}")


def unescape_text(text: str, *, kind: str = "url", plus: bool = False) -> str:
    """Unescape *text* according to *kind*."""
    if kind == "url":
        return urllib.parse.unquote_plus(text) if plus else urllib.parse.unquote(text)
    if kind == "html":
        return html.unescape(text)
    if kind == "xml":
        return xml.sax.saxutils.unescape(text, {"&quot;": '"', "&apos;": "'"})
    if kind == "json":
        try:
            # Handle raw newlines or literal unescaped quotes gracefully if already wrapped
            return json.loads(f'"{text}"')
        except json.JSONDecodeError as exc:
            raise TdeError(f"Invalid JSON-escaped string: {exc}")
    if kind in ("unicode", "c", "python"):
        return _unescape_c_or_unicode(text)
    if kind == "regex":
        return re.sub(r"\\([\\^$.|?*+(){}\[\]\- #&\n\r\t])", r"\1", text)
    if kind == "shell":
        try:
            parts = shlex.split(text)
            return " ".join(parts)
        except ValueError as exc:
            raise TdeError(f"Invalid shell-quoted string: {exc}")
    raise TdeError(f"Unknown unescape type '{kind}'. Choose from: {', '.join(ESCAPE_TYPES)}")


# ── UUID Generator & Inspector ──────────────────────────────────────────────

def _generate_uuid_v7() -> uuid.UUID:
    """Generate an RFC 9562 time-ordered UUID v7 using CSPRNG bits."""
    ts_ms = time.time_ns() // 1_000_000
    rand_a = int.from_bytes(os.urandom(2), "big") & 0x0FFF
    ver_rand_a = 0x7000 | rand_a
    rand_b = bytearray(os.urandom(8))
    rand_b[0] = (rand_b[0] & 0x3F) | 0x80  # RFC 4122 / 9562 variant 10xx
    raw = ts_ms.to_bytes(6, "big") + ver_rand_a.to_bytes(2, "big") + bytes(rand_b)
    return uuid.UUID(bytes=raw)


def _resolve_namespace(ns: Optional[str]) -> uuid.UUID:
    if not ns:
        raise TdeError("UUID v3 and v5 require --namespace (dns, url, oid, x500, or a UUID).")
    key = ns.strip().lower()
    if key in _UUID_NAMESPACES:
        return _UUID_NAMESPACES[key]
    try:
        return uuid.UUID(ns)
    except ValueError as exc:
        raise TdeError(f"Invalid UUID namespace '{ns}': {exc}")


def format_uuid(
    u: uuid.UUID,
    *,
    uppercase: bool = False,
    compact: bool = False,
    urn: bool = False,
    braces: bool = False,
) -> str:
    """Format a UUID instance according to display options."""
    if urn and (compact or braces):
        raise TdeError("--urn cannot be combined with --compact or --braces.")
    s = u.hex if compact else str(u)
    if uppercase:
        s = s.upper()
    if urn:
        return f"urn:uuid:{s}"
    if braces:
        return f"{{{s}}}"
    return s


def generate_uuids(
    *,
    version: str = "v4",
    count: int = 1,
    namespace: Optional[str] = None,
    name: Optional[str] = None,
    uppercase: bool = False,
    compact: bool = False,
    urn: bool = False,
    braces: bool = False,
) -> List[str]:
    """Generate *count* formatted UUID strings."""
    if count <= 0:
        raise TdeError("--count must be a positive integer.")
    ver = version.lower()
    if not ver.startswith("v"):
        ver = f"v{ver}"
    if ver not in UUID_VERSIONS:
        raise TdeError(f"Unsupported UUID version '{version}'. Choose from: {', '.join(UUID_VERSIONS)}")

    if ver in ("v3", "v5"):
        ns_uuid = _resolve_namespace(namespace)
        if name is None:
            raise TdeError(f"UUID {ver} requires --name <string>.")
        gen = uuid.uuid3 if ver == "v3" else uuid.uuid5
        items = [gen(ns_uuid, name) for _ in range(count)]
    elif ver == "v1":
        items = [uuid.uuid1() for _ in range(count)]
    elif ver == "v7":
        items = [_generate_uuid_v7() for _ in range(count)]
    else:
        items = [uuid.uuid4() for _ in range(count)]

    return [
        format_uuid(u, uppercase=uppercase, compact=compact, urn=urn, braces=braces)
        for u in items
    ]


def inspect_uuid(raw: str) -> Dict[str, Any]:
    """Parse and inspect a UUID string."""
    cleaned = raw.strip()
    try:
        u = uuid.UUID(cleaned)
    except ValueError as exc:
        raise TdeError(f"Invalid UUID '{raw}': {exc}")

    # Determine version directly from bits in case Python < 3.12 doesn't tag v7 cleanly
    ver = u.version
    if ver is None:
        ver = (u.int >> 76) & 0xF

    info: Dict[str, Any] = {
        "canonical": str(u),
        "compact": u.hex,
        "urn": u.urn,
        "version": ver,
        "variant": str(u.variant),
        "int": str(u.int),
    }

    if ver == 1:
        # UUID v1 epoch: 1582-10-15T00:00:00Z in 100-ns intervals
        unix_s = (u.time - 0x01B21DD213814000) / 1e7
        dt = datetime.datetime.fromtimestamp(unix_s, tz=datetime.timezone.utc)
        info["timestamp_utc"] = dt.isoformat()
        node_hex = f"{u.node:012x}"
        info["node_mac"] = ":".join(node_hex[i : i + 2] for i in range(0, 12, 2))
        info["clock_seq"] = u.clock_seq
    elif ver == 7:
        ts_ms = (u.int >> 80) & ((1 << 48) - 1)
        dt = datetime.datetime.fromtimestamp(ts_ms / 1000.0, tz=datetime.timezone.utc)
        info["timestamp_ms"] = ts_ms
        info["timestamp_utc"] = dt.isoformat()

    return info


# ── Timestamp Converter ─────────────────────────────────────────────────────

def _parse_tz(tz_name: Optional[str]) -> datetime.tzinfo:
    if not tz_name or tz_name.strip().lower() == "local":
        local_tz = datetime.datetime.now().astimezone().tzinfo
        return local_tz or datetime.timezone.utc
    spec = tz_name.strip()
    if spec.upper() in ("UTC", "Z", "GMT"):
        return datetime.timezone.utc

    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", spec)
    if m:
        sign = 1 if m.group(1) == "+" else -1
        delta = datetime.timedelta(hours=int(m.group(2)), minutes=int(m.group(3)))
        return datetime.timezone(sign * delta)

    if ZoneInfo is not None:
        try:
            return ZoneInfo(spec)
        except Exception:
            pass

    raise TdeError(
        f"Unknown or unavailable timezone '{tz_name}'. Use 'UTC', 'local', '±HH:MM', or an IANA zone (e.g. 'Asia/Kolkata')."
    )


def _detect_epoch_scale(num: float, unit: str) -> Tuple[float, str]:
    if unit != "auto":
        scales = {"s": 1.0, "ms": 1e3, "us": 1e6, "ns": 1e9}
        if unit not in scales:
            raise TdeError(f"Unknown unit '{unit}'. Choose from: auto, s, ms, us, ns")
        return num / scales[unit], unit

    mag = abs(num)
    if mag >= 1e17:
        return num / 1e9, "ns"
    if mag >= 1e14:
        return num / 1e6, "us"
    if mag >= 1e11:
        return num / 1e3, "ms"
    return num, "s"


def _human_relative(delta_seconds: float) -> str:
    abs_s = int(abs(delta_seconds))
    if abs_s == 0:
        return "just now"
    units = (("y", 31536000), ("d", 86400), ("h", 3600), ("m", 60), ("s", 1))
    parts: List[str] = []
    rem = abs_s
    for label, length in units:
        qty, rem = divmod(rem, length)
        if qty:
            parts.append(f"{qty}{label}")
        if len(parts) == 2:
            break
    span = " ".join(parts)
    return f"in {span}" if delta_seconds > 0 else f"{span} ago"


def convert_timestamp(
    value: Optional[str] = None,
    *,
    unit: str = "auto",
    tz_name: Optional[str] = None,
    out_format: str = "table",
) -> Dict[str, Any]:
    """Parse *value* ('now', epoch, ISO-8601, RFC 2822, or common date) into multi-format output."""
    target_tz = _parse_tz(tz_name)
    now_dt = datetime.datetime.now(datetime.timezone.utc)

    detected_unit = "iso"
    if value is None or value.strip().lower() in ("", "now"):
        dt_utc = now_dt
        detected_unit = "now"
    else:
        raw = value.strip()
        if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", raw):
            try:
                num = float(raw)
                sec, detected_unit = _detect_epoch_scale(num, unit)
                dt_utc = datetime.datetime.fromtimestamp(sec, tz=datetime.timezone.utc)
            except (ValueError, OverflowError, OSError) as exc:
                raise TdeError(f"Numeric timestamp out of range '{raw}': {exc}")
        else:
            dt_parsed: Optional[datetime.datetime] = None
            iso_candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
            try:
                dt_parsed = datetime.datetime.fromisoformat(iso_candidate)
            except ValueError:
                pass

            if dt_parsed is None:
                for fmt in (
                    "%Y-%m-%d %H:%M:%S",
                    "%Y-%m-%d %H:%M",
                    "%Y-%m-%d",
                    "%Y/%m/%d %H:%M:%S",
                    "%Y/%m/%d",
                ):
                    try:
                        dt_parsed = datetime.datetime.strptime(raw, fmt)
                        break
                    except ValueError:
                        continue

            if dt_parsed is None:
                try:
                    dt_parsed = email.utils.parsedate_to_datetime(raw)
                except Exception:
                    dt_parsed = None

            if dt_parsed is None:
                raise TdeError(f"Could not parse timestamp '{value}'.")

            if dt_parsed.tzinfo is None:
                # Apply --tz when interpreting naive strings if explicitly requested, else UTC
                assume_tz = _parse_tz(tz_name) if tz_name else datetime.timezone.utc
                dt_parsed = dt_parsed.replace(tzinfo=assume_tz)
            dt_utc = dt_parsed.astimezone(datetime.timezone.utc)
            detected_unit = "datetime"

    dt_target = dt_utc.astimezone(target_tz)
    epoch_s = dt_utc.timestamp()

    result: Dict[str, Any] = {
        "input": value or "now",
        "detected_input": detected_unit,
        "unix_s": int(epoch_s),
        "unix_s_float": round(epoch_s, 6),
        "unix_ms": int(epoch_s * 1_000),
        "unix_us": int(epoch_s * 1_000_000),
        "unix_ns": int(epoch_s * 1_000_000_000),
        "iso_utc": dt_utc.isoformat(),
        "iso_target": dt_target.isoformat(),
        "timezone": str(target_tz),
        "rfc2822": email.utils.format_datetime(dt_target),
        "relative": _human_relative(epoch_s - now_dt.timestamp()),
    }

    if out_format == "iso":
        result["formatted"] = result["iso_target"]
    elif out_format == "utc":
        result["formatted"] = result["iso_utc"]
    elif out_format in ("unix", "s"):
        result["formatted"] = str(result["unix_s"])
    elif out_format == "ms":
        result["formatted"] = str(result["unix_ms"])
    elif out_format == "us":
        result["formatted"] = str(result["unix_us"])
    elif out_format == "ns":
        result["formatted"] = str(result["unix_ns"])
    elif out_format == "rfc2822":
        result["formatted"] = result["rfc2822"]
    elif out_format == "table":
        result["formatted"] = None
    else:
        # Custom strftime pattern
        result["formatted"] = dt_target.strftime(out_format)

    return result
