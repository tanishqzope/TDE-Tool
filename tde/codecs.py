"""Multi-format encoding, decoding, and auto-detection engines."""

from __future__ import annotations

import base64
import binascii
import datetime
import html
import json
import re
import urllib.parse
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from tde.ui import TdeError


BUILTIN_FORMATS = (
    "base64",
    "base64url",
    "hex",
    "base32",
    "base85",
    "ascii85",
    "binary",
)

# Backwards-compatible alias
FORMATS = BUILTIN_FORMATS

_CUSTOM_CODECS: Dict[str, Tuple[Callable[[bytes], bytes], Callable[[bytes], bytes]]] = {}

_B85_RE = r"[^0-9A-Za-z!#$%&()*+;<=>?@^_`{|}~\-\s]"
_B85_STRIP_RE = r"[^0-9A-Za-z!#$%&()*+;<=>?@^_`{|}~\-]"
_A85_RE = r"[^!-uzZy\s<~>]"
_A85_STRIP_RE = r"[^!-uzZy<~>]"

_MAGIC_SIGNATURES: Tuple[Tuple[bytes, str], ...] = (
    (b"\x1f\x8b\x08", "gzip compressed data"),
    (b"\x78\x9c", "zlib compressed data (default)"),
    (b"\x78\x01", "zlib compressed data (fast)"),
    (b"\x78\xda", "zlib compressed data (best)"),
    (b"BZh", "bzip2 compressed data"),
    (b"\xfd7zXZ\x00", "xz/lzma compressed data"),
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF87a", "GIF image (87a)"),
    (b"GIF89a", "GIF image (89a)"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"SQLite format 3\x00", "SQLite 3 database"),
    (b"\x7fELF", "ELF executable"),
    (b"MZ", "PE/DOS executable"),
)


@dataclass
class DetectionCandidate:
    """Represents one candidate encoding/format match."""

    format_name: str
    confidence: float
    reason: str
    reversible: bool
    preview: str = ""
    decoded: Optional[bytes] = None


def register_codec(
    name: str,
    encoder: Callable[[bytes], bytes],
    decoder: Callable[[bytes], bytes],
) -> None:
    """Register a custom encoding/decoding format (e.g., from a plugin)."""
    key = name.strip().lower()
    if not key:
        raise TdeError("Codec name cannot be empty.")
    _CUSTOM_CODECS[key] = (encoder, decoder)


def unregister_custom_codecs() -> None:
    """Clear dynamically registered custom codecs."""
    _CUSTOM_CODECS.clear()


def available_formats() -> Tuple[str, ...]:
    """Return all built-in and plugin-registered format names."""
    extras = tuple(sorted(k for k in _CUSTOM_CODECS if k not in BUILTIN_FORMATS))
    return BUILTIN_FORMATS + extras


def _prepare_ascii(
    payload: bytes,
    *,
    invalid_regex: str,
    strip_regex: str,
    fmt_label: str,
    strict: bool,
    ignore_garbage: bool,
    normalize: Optional[Callable[[str], str]] = None,
) -> str:
    """Validate/sanitize ASCII input consistently across text-based codecs."""
    if strict:
        try:
            text = payload.decode("ascii", errors="strict")
        except UnicodeDecodeError:
            bad_chars = sorted(set(payload.decode("utf-8", errors="replace")))
            non_ascii = [repr(c) for c in bad_chars if ord(c) > 127]
            sample = ", ".join(non_ascii[:8]) if non_ascii else "non-ASCII bytes"
            raise TdeError(
                f"Strict mode: invalid {fmt_label} input (non-ASCII character(s): {sample}).\n"
                f"  Hint: use --ignore-garbage to strip invalid characters automatically."
            )
        if normalize is not None:
            text = normalize(text)
        bad = re.findall(invalid_regex, text)
        if bad:
            unique = sorted(set(bad))
            raise TdeError(
                f"Strict mode: invalid {fmt_label} character(s) found: "
                f"{', '.join(repr(c) for c in unique[:10])}\n"
                f"  Hint: use --ignore-garbage to strip them automatically."
            )
        return re.sub(r"\s+", "", text)

    text = payload.decode("ascii", errors="ignore")
    if normalize is not None:
        text = normalize(text)
    if ignore_garbage:
        return re.sub(strip_regex, "", text)
    return re.sub(r"\s+", "", text)


def _encode_base64(payload: bytes, *, url_safe: bool) -> bytes:
    if url_safe:
        return base64.urlsafe_b64encode(payload).rstrip(b"=")
    return base64.b64encode(payload)


def _encode_hex(payload: bytes) -> bytes:
    return binascii.hexlify(payload)


def _encode_base32(payload: bytes) -> bytes:
    return base64.b32encode(payload)


def _encode_base85(payload: bytes) -> bytes:
    return base64.b85encode(payload)


def _encode_ascii85(payload: bytes) -> bytes:
    return base64.a85encode(payload)


def _encode_binary(payload: bytes) -> bytes:
    return " ".join(f"{b:08b}" for b in payload).encode("ascii")


def encode_bytes(payload: bytes, *, fmt: str = "base64", url_safe: bool = False) -> bytes:
    """Encode raw *payload* bytes into the requested format."""
    if fmt == "base64":
        return _encode_base64(payload, url_safe=url_safe)
    if fmt == "base64url":
        return _encode_base64(payload, url_safe=True)
    if fmt == "hex":
        return _encode_hex(payload)
    if fmt == "base32":
        return _encode_base32(payload)
    if fmt == "base85":
        return _encode_base85(payload)
    if fmt == "ascii85":
        return _encode_ascii85(payload)
    if fmt == "binary":
        return _encode_binary(payload)
    if fmt in _CUSTOM_CODECS:
        try:
            return _CUSTOM_CODECS[fmt][0](payload)
        except TdeError:
            raise
        except Exception as exc:
            raise TdeError(f"Plugin encoder '{fmt}' failed: {exc}")
    raise TdeError(f"Unknown format: {fmt}")


def _decode_base64(payload: bytes, *, url_safe: bool, strict: bool, ignore_garbage: bool) -> bytes:
    if url_safe:
        invalid_re = r"[^A-Za-z0-9\-_=\s]"
        strip_re = r"[^A-Za-z0-9\-_=]"
    else:
        invalid_re = r"[^A-Za-z0-9+/=\s]"
        strip_re = r"[^A-Za-z0-9+/=]"

    text = _prepare_ascii(
        payload,
        invalid_regex=invalid_re,
        strip_regex=strip_re,
        fmt_label="Base64URL" if url_safe else "Base64",
        strict=strict,
        ignore_garbage=ignore_garbage,
    )

    if url_safe:
        pad = (-len(text)) % 4
        text_padded = text + ("=" * pad)
        try:
            return base64.urlsafe_b64decode(text_padded)
        except Exception as exc:
            raise TdeError(f"Base64URL decoding failed: {exc}")

    # Allow unpadded Base64 when not in strict mode
    if not strict and len(text) % 4 in (2, 3):
        text += "=" * ((-len(text)) % 4)
    try:
        return base64.b64decode(text, validate=True)
    except Exception as exc:
        raise TdeError(f"Base64 decoding failed: {exc}")


def _decode_hex(payload: bytes, *, strict: bool, ignore_garbage: bool) -> bytes:
    raw_text = payload.decode("utf-8", errors="ignore").strip()
    if raw_text.startswith(("0x", "0X")) and not strict:
        payload = raw_text[2:].encode("ascii", errors="ignore")
    text = _prepare_ascii(
        payload,
        invalid_regex=r"[^0-9a-fA-F\s]",
        strip_regex=r"[^0-9a-fA-F]",
        fmt_label="hex",
        strict=strict,
        ignore_garbage=ignore_garbage,
    )
    try:
        return binascii.unhexlify(text)
    except Exception as exc:
        raise TdeError(f"Hex decoding failed: {exc}")


def _decode_base32(payload: bytes, *, strict: bool, ignore_garbage: bool) -> bytes:
    text = _prepare_ascii(
        payload,
        invalid_regex=r"[^A-Z2-7=\s]",
        strip_regex=r"[^A-Z2-7=]",
        fmt_label="Base32",
        strict=strict,
        ignore_garbage=ignore_garbage,
        normalize=str.upper,
    )
    if not strict and len(text) % 8 != 0:
        text += "=" * ((-len(text)) % 8)
    try:
        return base64.b32decode(text)
    except Exception as exc:
        raise TdeError(f"Base32 decoding failed: {exc}")


def _decode_base85(payload: bytes, *, strict: bool, ignore_garbage: bool) -> bytes:
    text = _prepare_ascii(
        payload,
        invalid_regex=_B85_RE,
        strip_regex=_B85_STRIP_RE,
        fmt_label="Base85",
        strict=strict,
        ignore_garbage=ignore_garbage,
    )
    try:
        return base64.b85decode(text)
    except Exception as exc:
        raise TdeError(f"Base85 decoding failed: {exc}")


def _decode_ascii85(payload: bytes, *, strict: bool, ignore_garbage: bool) -> bytes:
    text = _prepare_ascii(
        payload,
        invalid_regex=_A85_RE,
        strip_regex=_A85_STRIP_RE,
        fmt_label="Ascii85",
        strict=strict,
        ignore_garbage=ignore_garbage,
    )
    adobe = text.startswith("<~") and text.endswith("~>")
    try:
        return base64.a85decode(text, adobe=adobe)
    except Exception as exc:
        raise TdeError(f"Ascii85 decoding failed: {exc}")


def _decode_binary(payload: bytes, *, strict: bool, ignore_garbage: bool) -> bytes:
    text = _prepare_ascii(
        payload,
        invalid_regex=r"[^01\s]",
        strip_regex=r"[^01]",
        fmt_label="binary",
        strict=strict,
        ignore_garbage=ignore_garbage,
    )
    if not text:
        return b""
    if len(text) % 8 != 0:
        raise TdeError(
            f"Binary decoding failed: bit length ({len(text)}) must be a multiple of 8."
        )
    return bytes(int(text[i : i + 8], 2) for i in range(0, len(text), 8))


def decode_bytes(
    payload: bytes,
    *,
    fmt: str = "base64",
    url_safe: bool = False,
    strict: bool = False,
    ignore_garbage: bool = False,
) -> bytes:
    """Decode *payload* bytes using *fmt* (supports ``fmt='auto'``)."""
    if strict and ignore_garbage:
        raise TdeError(
            "--strict and --ignore-garbage are mutually exclusive.\n"
            "  --strict  demands perfect input.\n"
            "  --ignore-garbage silently discards bad characters.\n"
            "  Pick one."
        )

    if fmt == "auto":
        candidates = [c for c in detect_encoding(payload) if c.reversible and c.decoded is not None]
        if not candidates:
            raise TdeError("Auto-detect could not confidently decode the input.")
        return candidates[0].decoded  # type: ignore[return-value]

    if fmt == "base64":
        return _decode_base64(payload, url_safe=url_safe, strict=strict, ignore_garbage=ignore_garbage)
    if fmt == "base64url":
        return _decode_base64(payload, url_safe=True, strict=strict, ignore_garbage=ignore_garbage)
    if fmt == "hex":
        return _decode_hex(payload, strict=strict, ignore_garbage=ignore_garbage)
    if fmt == "base32":
        return _decode_base32(payload, strict=strict, ignore_garbage=ignore_garbage)
    if fmt == "base85":
        return _decode_base85(payload, strict=strict, ignore_garbage=ignore_garbage)
    if fmt == "ascii85":
        return _decode_ascii85(payload, strict=strict, ignore_garbage=ignore_garbage)
    if fmt == "binary":
        return _decode_binary(payload, strict=strict, ignore_garbage=ignore_garbage)
    if fmt in _CUSTOM_CODECS:
        try:
            return _CUSTOM_CODECS[fmt][1](payload)
        except TdeError:
            raise
        except Exception as exc:
            raise TdeError(f"Plugin decoder '{fmt}' failed: {exc}")
    raise TdeError(f"Unknown format: {fmt}")


def detect_magic(data: bytes) -> Optional[str]:
    """Return a magic-byte file signature description if *data* matches one."""
    for sig, desc in _MAGIC_SIGNATURES:
        if data.startswith(sig):
            return desc
    return None


def _preview_bytes(data: bytes, limit: int = 80) -> str:
    magic = detect_magic(data)
    if magic:
        return f"<{magic}, {len(data)} bytes>"
    try:
        text = data.decode("utf-8")
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
        if text and (printable / len(text)) >= 0.85:
            compact = text.replace("\n", "\\n").replace("\r", "\\r")
            return compact[:limit] + ("..." if len(compact) > limit else "")
    except UnicodeDecodeError:
        pass
    hex_preview = data[:24].hex()
    return f"<binary {len(data)} bytes: {hex_preview}{'...' if len(data) > 24 else ''}>"


def _score_decoded_payload(decoded: bytes) -> Tuple[float, str]:
    """Score how plausible *decoded* bytes look (0.0 to 0.45 bonus)."""
    if not decoded:
        return 0.0, "empty output"
    magic = detect_magic(decoded)
    if magic:
        return 0.42, f"decoded magic header ({magic})"
    try:
        text = decoded.decode("utf-8")
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
        ratio = printable / len(text)
        if ratio >= 0.95:
            stripped = text.strip()
            if (stripped.startswith("{") and stripped.endswith("}")) or (
                stripped.startswith("[") and stripped.endswith("]")
            ):
                try:
                    json.loads(stripped)
                    return 0.45, "decoded valid JSON"
                except Exception:
                    pass
            return 0.40, "decoded printable UTF-8"
        if ratio >= 0.75:
            return 0.22, "decoded mostly printable UTF-8"
        return 0.02, "decoded mostly non-printable bytes"
    except UnicodeDecodeError:
        return 0.0, "decoded non-UTF-8 binary bytes"


def detect_encoding(payload: bytes) -> List[DetectionCandidate]:
    """Inspect *payload* and return ranked encoding/format candidates."""
    candidates: List[DetectionCandidate] = []
    if not payload:
        return candidates

    raw_magic = detect_magic(payload)
    if raw_magic:
        candidates.append(
            DetectionCandidate(
                format_name="binary-magic",
                confidence=0.98,
                reason=f"Raw magic header: {raw_magic}",
                reversible=False,
                preview=f"<{raw_magic}, {len(payload)} bytes>",
            )
        )

    try:
        text = payload.decode("utf-8").strip()
    except UnicodeDecodeError:
        return candidates

    if not text:
        return candidates

    # 1. JWT check (header.payload.signature)
    jwt_target = text[7:].strip() if text.lower().startswith("bearer ") else text
    parts = jwt_target.split(".")
    if len(parts) == 3 and all(re.fullmatch(r"[A-Za-z0-9\-_]*", p) for p in parts[:2]) and parts[0] and parts[1]:
        try:
            h_raw = _decode_base64(parts[0].encode("ascii"), url_safe=True, strict=False, ignore_garbage=False)
            p_raw = _decode_base64(parts[1].encode("ascii"), url_safe=True, strict=False, ignore_garbage=False)
            h_obj = json.loads(h_raw.decode("utf-8"))
            p_obj = json.loads(p_raw.decode("utf-8"))
            if isinstance(h_obj, dict) and isinstance(p_obj, dict):
                candidates.append(
                    DetectionCandidate(
                        format_name="jwt",
                        confidence=0.99,
                        reason=f"3-part JWT (alg={h_obj.get('alg', '?')})",
                        reversible=False,
                        preview=_preview_bytes(p_raw),
                    )
                )
        except Exception:
            pass

    # 2. UUID check
    if re.fullmatch(
        r"(?:urn:uuid:)?\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\}?",
        text,
    ):
        candidates.append(
            DetectionCandidate(
                format_name="uuid",
                confidence=0.97,
                reason="Standard 8-4-4-4-12 UUID pattern",
                reversible=False,
                preview=text,
            )
        )

    # 3. Timestamp check (epoch or ISO-8601)
    if re.fullmatch(r"-?\d{10}|\d{13}|\d{16}|\d{19}", text):
        candidates.append(
            DetectionCandidate(
                format_name="timestamp",
                confidence=0.82,
                reason=f"{len(text.lstrip('-'))}-digit Unix epoch candidate",
                reversible=False,
                preview=text,
            )
        )
    elif re.fullmatch(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?", text):
        candidates.append(
            DetectionCandidate(
                format_name="timestamp-iso",
                confidence=0.90,
                reason="ISO-8601 timestamp string",
                reversible=False,
                preview=text,
            )
        )

    # 4. JSON / PEM / URL-encoded / HTML entities
    if (text.startswith("{") and text.endswith("}")) or (text.startswith("[") and text.endswith("]")):
        try:
            json.loads(text)
            candidates.append(
                DetectionCandidate(
                    format_name="json",
                    confidence=0.92,
                    reason="Valid JSON document",
                    reversible=False,
                    preview=text[:80],
                )
            )
        except Exception:
            pass

    if "-----BEGIN " in text and "-----END " in text:
        candidates.append(
            DetectionCandidate(
                format_name="pem",
                confidence=0.95,
                reason="PEM-armored cryptographic block",
                reversible=False,
                preview=text.splitlines()[0],
            )
        )

    if re.search(r"%[0-9a-fA-F]{2}", text):
        unq = urllib.parse.unquote(text)
        if unq != text:
            candidates.append(
                DetectionCandidate(
                    format_name="url-encoded",
                    confidence=0.86,
                    reason="Contains percent-encoded %XX sequences",
                    reversible=True,
                    preview=unq[:80],
                    decoded=unq.encode("utf-8"),
                )
            )

    if re.search(r"&(?:[a-zA-Z]+|#\d+|#x[0-9a-fA-F]+);", text):
        unesc = html.unescape(text)
        if unesc != text:
            candidates.append(
                DetectionCandidate(
                    format_name="html-entities",
                    confidence=0.85,
                    reason="Contains HTML character references",
                    reversible=True,
                    preview=unesc[:80],
                    decoded=unesc.encode("utf-8"),
                )
            )

    compact = re.sub(r"\s+", "", text)
    compact_bytes = compact.encode("utf-8")

    # 5. Binary (0/1 groups)
    if re.fullmatch(r"[01]+", compact) and len(compact) >= 8 and len(compact) % 8 == 0:
        try:
            dec = _decode_binary(compact_bytes, strict=True, ignore_garbage=False)
            bonus, note = _score_decoded_payload(dec)
            candidates.append(
                DetectionCandidate(
                    format_name="binary",
                    confidence=min(0.99, 0.54 + bonus),
                    reason=f"8-bit binary string ({note})",
                    reversible=True,
                    preview=_preview_bytes(dec),
                    decoded=dec,
                )
            )
        except TdeError:
            pass

    # 6. Hex vs Cryptographic Hash digest
    hex_body = compact[2:] if compact.lower().startswith("0x") else compact
    if re.fullmatch(r"[0-9a-fA-F]+", hex_body) and len(hex_body) >= 2 and len(hex_body) % 2 == 0:
        hash_lengths = {
            32: "MD5 (128-bit)",
            40: "SHA-1 (160-bit)",
            56: "SHA-224 / SHA3-224 (224-bit)",
            64: "SHA-256 / SHA3-256 / BLAKE2s (256-bit)",
            96: "SHA-384 / SHA3-384 (384-bit)",
            128: "SHA-512 / SHA3-512 / BLAKE2b (512-bit)",
        }
        try:
            dec = _decode_hex(hex_body.encode("ascii"), strict=True, ignore_garbage=False)
            bonus, note = _score_decoded_payload(dec)
            if len(hex_body) in hash_lengths and bonus < 0.20:
                candidates.append(
                    DetectionCandidate(
                        format_name="hash-digest",
                        confidence=0.90,
                        reason=f"Matches {hash_lengths[len(hex_body)]} hex digest length ({len(hex_body)} chars)",
                        reversible=False,
                        preview=hex_body.lower()[:80],
                    )
                )
            candidates.append(
                DetectionCandidate(
                    format_name="hex",
                    confidence=min(0.98, 0.52 + bonus),
                    reason=f"Even-length hex ({note})",
                    reversible=True,
                    preview=_preview_bytes(dec),
                    decoded=dec,
                )
            )
        except TdeError:
            pass

    # 7. Base32
    if re.fullmatch(r"[A-Za-z2-7=]+", compact) and len(compact) >= 4:
        try:
            dec = _decode_base32(compact_bytes, strict=False, ignore_garbage=False)
            if dec:
                bonus, note = _score_decoded_payload(dec)
                pad_boost = 0.08 if compact.endswith("=") else 0.0
                candidates.append(
                    DetectionCandidate(
                        format_name="base32",
                        confidence=min(0.97, 0.44 + pad_boost + bonus),
                        reason=f"Valid Base32 ({note})",
                        reversible=True,
                        preview=_preview_bytes(dec),
                        decoded=dec,
                    )
                )
        except TdeError:
            pass

    # 8. Base64 & Base64URL
    is_b64url_chars = ("-" in compact or "_" in compact)
    if re.fullmatch(r"[A-Za-z0-9+/=]+", compact) and len(compact) >= 4:
        try:
            dec = _decode_base64(compact_bytes, url_safe=False, strict=False, ignore_garbage=False)
            if dec:
                bonus, note = _score_decoded_payload(dec)
                pad_boost = 0.08 if compact.endswith("=") else 0.0
                # Slight penalty if purely alphanumeric lowercase words like "hello" unless %4==0 & readable
                alpha_only_penalty = -0.15 if re.fullmatch(r"[a-z]+", compact) else 0.0
                conf = max(0.10, min(0.98, 0.48 + pad_boost + bonus + alpha_only_penalty))
                candidates.append(
                    DetectionCandidate(
                        format_name="base64",
                        confidence=conf,
                        reason=f"Valid Base64 ({note})",
                        reversible=True,
                        preview=_preview_bytes(dec),
                        decoded=dec,
                    )
                )
        except TdeError:
            pass

    if is_b64url_chars and re.fullmatch(r"[A-Za-z0-9\-_=]+", compact) and len(compact) >= 4:
        try:
            dec = _decode_base64(compact_bytes, url_safe=True, strict=False, ignore_garbage=False)
            if dec:
                bonus, note = _score_decoded_payload(dec)
                candidates.append(
                    DetectionCandidate(
                        format_name="base64url",
                        confidence=min(0.98, 0.52 + bonus),
                        reason=f"Valid Base64URL ({note})",
                        reversible=True,
                        preview=_preview_bytes(dec),
                        decoded=dec,
                    )
                )
        except TdeError:
            pass

    # 9. Ascii85 & Base85 (require higher plausibility to avoid false positives on short words)
    if compact.startswith("<~") and compact.endswith("~>"):
        try:
            dec = _decode_ascii85(compact_bytes, strict=True, ignore_garbage=False)
            bonus, note = _score_decoded_payload(dec)
            candidates.append(
                DetectionCandidate(
                    format_name="ascii85",
                    confidence=min(0.97, 0.55 + bonus),
                    reason=f"Adobe Ascii85 <~...~> ({note})",
                    reversible=True,
                    preview=_preview_bytes(dec),
                    decoded=dec,
                )
            )
        except TdeError:
            pass

    if re.search(r"[!#$%&()*+;<=>?@^_`{|}~]", compact) and not re.search(_B85_STRIP_RE, compact):
        try:
            dec = _decode_base85(compact_bytes, strict=True, ignore_garbage=False)
            if dec:
                bonus, note = _score_decoded_payload(dec)
                candidates.append(
                    DetectionCandidate(
                        format_name="base85",
                        confidence=min(0.95, 0.40 + bonus),
                        reason=f"Valid RFC 1924 Base85 ({note})",
                        reversible=True,
                        preview=_preview_bytes(dec),
                        decoded=dec,
                    )
                )
        except TdeError:
            pass

    candidates.sort(key=lambda item: item.confidence, reverse=True)
    return candidates
