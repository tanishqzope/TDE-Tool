"""Streaming cryptographic hashing, HMAC, multi-digest, and verification."""

from __future__ import annotations

import hashlib
import hmac
import zlib
from typing import BinaryIO, Callable, Dict, Optional, Tuple

from tde.ui import TdeError


CRYPTO_HASH_ALGOS: Tuple[str, ...] = (
    "md5",
    "sha1",
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha3_224",
    "sha3_256",
    "sha3_384",
    "sha3_512",
    "blake2b",
    "blake2s",
)

XOF_ALGOS: Tuple[str, ...] = ("shake_128", "shake_256")
CHECKSUM_ALGOS: Tuple[str, ...] = ("crc32", "adler32")

HASH_ALGOS: Tuple[str, ...] = CRYPTO_HASH_ALGOS + XOF_ALGOS + CHECKSUM_ALGOS

_CUSTOM_HASHERS: Dict[str, Callable[[bytes], str]] = {}


def register_hasher(name: str, fn: Callable[[bytes], str]) -> None:
    """Register a custom hash algorithm from a plugin."""
    key = name.strip().lower()
    if not key:
        raise TdeError("Hash algorithm name cannot be empty.")
    _CUSTOM_HASHERS[key] = fn


def unregister_custom_hashers() -> None:
    """Clear dynamically registered custom hashers."""
    _CUSTOM_HASHERS.clear()


def available_hash_algos() -> Tuple[str, ...]:
    """Return built-in plus plugin-registered hash algorithms."""
    extras = tuple(sorted(k for k in _CUSTOM_HASHERS if k not in HASH_ALGOS))
    return HASH_ALGOS + extras


def _make_hasher(algo: str, *, hmac_key: Optional[bytes] = None):
    if hmac_key is not None:
        if algo in CHECKSUM_ALGOS or algo in XOF_ALGOS or algo in _CUSTOM_HASHERS:
            raise TdeError(f"HMAC is not supported for algorithm '{algo}'. Use a standard digest like sha256.")
        return hmac.new(hmac_key, digestmod=algo)
    return hashlib.new(algo)


def hash_bytes(
    payload: bytes,
    algo: str = "sha256",
    *,
    hmac_key: Optional[bytes] = None,
    digest_len: int = 32,
) -> str:
    """Compute hex digest of *payload* bytes using *algo*."""
    if algo in _CUSTOM_HASHERS:
        if hmac_key is not None:
            raise TdeError(f"HMAC is not supported for plugin hash '{algo}'.")
        return _CUSTOM_HASHERS[algo](payload)

    if algo in CHECKSUM_ALGOS:
        if hmac_key is not None:
            raise TdeError(f"HMAC is not supported for checksum '{algo}'.")
        val = zlib.crc32(payload) if algo == "crc32" else zlib.adler32(payload)
        return f"{val & 0xFFFFFFFF:08x}"

    if algo not in CRYPTO_HASH_ALGOS and algo not in XOF_ALGOS:
        raise TdeError(f"Unknown hash algorithm: {algo}")

    if digest_len <= 0:
        raise TdeError("--digest-len must be a positive integer.")

    h = _make_hasher(algo, hmac_key=hmac_key)
    h.update(payload)
    if algo in XOF_ALGOS:
        return h.hexdigest(digest_len)
    return h.hexdigest()


def hash_stream(
    stream: BinaryIO,
    algo: str = "sha256",
    *,
    hmac_key: Optional[bytes] = None,
    digest_len: int = 32,
    chunk_size: int = 65536,
) -> str:
    """Stream *stream* in chunks so large files hash with constant memory."""
    if algo in _CUSTOM_HASHERS:
        return hash_bytes(stream.read(), algo, hmac_key=hmac_key, digest_len=digest_len)

    if algo in CHECKSUM_ALGOS:
        if hmac_key is not None:
            raise TdeError(f"HMAC is not supported for checksum '{algo}'.")
        fn = zlib.crc32 if algo == "crc32" else zlib.adler32
        running = 1 if algo == "adler32" else 0
        while True:
            chunk = stream.read(chunk_size)
            if not chunk:
                break
            running = fn(chunk, running)
        return f"{running & 0xFFFFFFFF:08x}"

    if algo not in CRYPTO_HASH_ALGOS and algo not in XOF_ALGOS:
        raise TdeError(f"Unknown hash algorithm: {algo}")

    if digest_len <= 0:
        raise TdeError("--digest-len must be a positive integer.")

    h = _make_hasher(algo, hmac_key=hmac_key)
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        h.update(chunk)
    if algo in XOF_ALGOS:
        return h.hexdigest(digest_len)
    return h.hexdigest()


def hash_all_stream(
    stream: Optional[BinaryIO],
    data: Optional[bytes],
    *,
    hmac_key: Optional[bytes] = None,
    chunk_size: int = 65536,
) -> Dict[str, str]:
    """Compute all cryptographic digests in a single pass."""
    hashers = {algo: _make_hasher(algo, hmac_key=hmac_key) for algo in CRYPTO_HASH_ALGOS}
    crc_val = 0
    adler_val = 1

    if stream is not None:
        while True:
            chunk = stream.read(chunk_size)
            if not chunk:
                break
            for h in hashers.values():
                h.update(chunk)
            if hmac_key is None:
                crc_val = zlib.crc32(chunk, crc_val)
                adler_val = zlib.adler32(chunk, adler_val)
    else:
        raw = data or b""
        for h in hashers.values():
            h.update(raw)
        if hmac_key is None:
            crc_val = zlib.crc32(raw)
            adler_val = zlib.adler32(raw)

    results: Dict[str, str] = {algo: h.hexdigest() for algo, h in hashers.items()}
    if hmac_key is None:
        results["crc32"] = f"{crc_val & 0xFFFFFFFF:08x}"
        results["adler32"] = f"{adler_val & 0xFFFFFFFF:08x}"
    return results


def verify_digest(actual_hex: str, expected_hex: str) -> bool:
    """Constant-time hex digest comparison."""
    a = actual_hex.strip().lower()
    b = expected_hex.strip().lower()
    if len(a) != len(b):
        return False
    return hmac.compare_digest(a, b)
