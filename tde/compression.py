"""Compression and decompression engines with decompression-bomb protection."""

from __future__ import annotations

import bz2
import gzip
import lzma
import zlib
from typing import Tuple

from tde.ui import TdeError


COMPRESS_ALGOS: Tuple[str, ...] = ("gzip", "zlib", "deflate", "bz2", "lzma")
DEFAULT_MAX_DECOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MiB


def compress_bytes(payload: bytes, *, algo: str = "gzip", level: int = 6) -> bytes:
    """Compress *payload* using *algo* and compression *level* (1-9)."""
    kind = algo.lower()
    if kind not in COMPRESS_ALGOS:
        raise TdeError(f"Unknown compression algorithm '{algo}'. Choose from: {', '.join(COMPRESS_ALGOS)}")
    if not (1 <= level <= 9):
        raise TdeError("Compression --level must be between 1 and 9.")

    if kind == "gzip":
        return gzip.compress(payload, compresslevel=level)
    if kind == "zlib":
        return zlib.compress(payload, level=level)
    if kind == "deflate":
        comp = zlib.compressobj(level=level, wbits=-zlib.MAX_WBITS)
        return comp.compress(payload) + comp.flush()
    if kind == "bz2":
        return bz2.compress(payload, compresslevel=level)
    # lzma preset 0..9
    return lzma.compress(payload, preset=level)


def _detect_compression_algo(payload: bytes) -> str:
    if payload.startswith(b"\x1f\x8b"):
        return "gzip"
    if payload.startswith(b"BZh"):
        return "bz2"
    if payload.startswith(b"\xfd7zXZ\x00"):
        return "lzma"
    if len(payload) >= 2 and (payload[0] & 0x0F) == 8 and ((payload[0] * 256 + payload[1]) % 31 == 0):
        return "zlib"
    raise TdeError("Could not auto-detect compression format from header bytes. Specify -a/--algo.")


def _streaming_decompress(decomp: object, payload: bytes, max_size: int, kind: str) -> bytes:
    """Decompress in bounded chunks while enforcing *max_size* ceiling."""
    chunks = []
    total = 0
    chunk_size = 65536
    pos = 0
    length = len(payload)

    while pos < length:
        remaining = max_size - total
        if remaining <= 0:
            raise TdeError(
                f"Decompressed {kind} output exceeds safety limit ({max_size} bytes). "
                f"Use --max-size to raise the limit if this payload is trusted."
            )
        piece = payload[pos : pos + chunk_size]
        pos += len(piece)
        out = decomp.decompress(piece, max_length=remaining)  # type: ignore[attr-defined]
        total += len(out)
        if out:
            chunks.append(out)
        # Drain unconsumed/buffered data if decompressor stopped due to max_length
        while getattr(decomp, "unconsumed_tail", b""):
            remaining = max_size - total
            if remaining <= 0:
                raise TdeError(
                    f"Decompressed {kind} output exceeds safety limit ({max_size} bytes). "
                    f"Use --max-size to raise the limit if this payload is trusted."
                )
            tail = decomp.unconsumed_tail  # type: ignore[attr-defined]
            out = decomp.decompress(tail, max_length=remaining)  # type: ignore[attr-defined]
            total += len(out)
            if out:
                chunks.append(out)
            if not out and getattr(decomp, "unconsumed_tail", b"") == tail:
                break
        if getattr(decomp, "needs_input", True) is False and getattr(decomp, "eof", False):
            break

    if hasattr(decomp, "flush"):
        remaining = max_size - total
        if remaining <= 0 and not getattr(decomp, "eof", False):
            raise TdeError(
                f"Decompressed {kind} output exceeds safety limit ({max_size} bytes)."
            )
        flushed = decomp.flush(max(1, remaining)) if kind in ("gzip", "zlib", "deflate") else b""  # type: ignore[attr-defined]
        if flushed:
            if total + len(flushed) > max_size:
                raise TdeError(
                    f"Decompressed {kind} output exceeds safety limit ({max_size} bytes)."
                )
            chunks.append(flushed)

    return b"".join(chunks)


def decompress_bytes(
    payload: bytes,
    *,
    algo: str = "gzip",
    max_size: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
) -> bytes:
    """Decompress *payload* using *algo* (or ``auto``) with a memory cap."""
    if max_size <= 0:
        raise TdeError("--max-size must be a positive byte count.")
    kind = _detect_compression_algo(payload) if algo.lower() == "auto" else algo.lower()
    if kind not in COMPRESS_ALGOS:
        raise TdeError(f"Unknown compression algorithm '{algo}'. Choose from: auto, {', '.join(COMPRESS_ALGOS)}")

    try:
        if kind == "gzip":
            decomp = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
        elif kind == "zlib":
            decomp = zlib.decompressobj(wbits=zlib.MAX_WBITS)
        elif kind == "deflate":
            decomp = zlib.decompressobj(wbits=-zlib.MAX_WBITS)
        elif kind == "bz2":
            decomp = bz2.BZ2Decompressor()
        else:
            decomp = lzma.LZMADecompressor()

        result = _streaming_decompress(decomp, payload, max_size, kind)
        # Verify stream properly terminated when applicable
        if hasattr(decomp, "eof") and not decomp.eof:
            raise TdeError(f"Truncated or incomplete {kind} stream.")
        return result
    except TdeError:
        raise
    except Exception as exc:
        raise TdeError(f"{kind} decompression failed: {exc}")
