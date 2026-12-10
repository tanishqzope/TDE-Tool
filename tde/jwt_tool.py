"""JWT (JSON Web Token) decoder, claim analyzer, and HMAC verifier."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import sys
from typing import Any, Dict, List, Optional

from tde.ui import TdeError, bold, cyan, dim, green, red, yellow


_HMAC_MAP = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}

_TIME_CLAIMS = ("iat", "nbf", "exp", "auth_time", "updated_at")


def _b64url_decode(segment: str, label: str) -> bytes:
    pad = (-len(segment)) % 4
    try:
        return base64.urlsafe_b64decode(segment + ("=" * pad))
    except Exception as exc:
        raise TdeError(f"Invalid Base64URL in JWT {label}: {exc}")


def _human_delta(seconds: float) -> str:
    abs_s = int(abs(seconds))
    parts: List[str] = []
    for unit_name, unit_len in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        qty, abs_s = divmod(abs_s, unit_len)
        if qty:
            parts.append(f"{qty}{unit_name}")
        if len(parts) == 2:
            break
    span = " ".join(parts) if parts else "0s"
    return f"in {span}" if seconds >= 0 else f"{span} ago"


def decode_jwt(
    token: str,
    *,
    secret: Optional[bytes] = None,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """Decode a JWT string into structured header, payload, claims, and verification status."""
    cleaned = token.strip().strip('"').strip("'")
    if cleaned.lower().startswith("bearer "):
        cleaned = cleaned[7:].strip()

    segments = cleaned.split(".")
    if len(segments) != 3:
        raise TdeError(
            f"Invalid JWT format: expected 3 dot-separated segments (header.payload.signature), got {len(segments)}."
        )

    header_b64, payload_b64, sig_b64 = segments
    if not header_b64 or not payload_b64:
        raise TdeError("Invalid JWT: header and payload segments cannot be empty.")

    header_bytes = _b64url_decode(header_b64, "header")
    payload_bytes = _b64url_decode(payload_b64, "payload")
    sig_bytes = _b64url_decode(sig_b64, "signature") if sig_b64 else b""

    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except Exception as exc:
        raise TdeError(f"JWT header is not valid JSON: {exc}")

    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        raise TdeError(f"JWT payload is not valid JSON: {exc}")

    now = datetime.datetime.now(datetime.timezone.utc).timestamp() if now_ts is None else now_ts
    warnings: List[str] = []

    alg = str(header.get("alg", "")) if isinstance(header, dict) else ""
    if alg.lower() == "none":
        warnings.append("Token uses unsecured 'alg=none' (no signature protection).")

    time_analysis: Dict[str, Dict[str, Any]] = {}
    status = "active"
    if isinstance(payload, dict):
        for claim in _TIME_CLAIMS:
            raw_val = payload.get(claim)
            if isinstance(raw_val, (int, float)) and not isinstance(raw_val, bool):
                dt_utc = datetime.datetime.fromtimestamp(raw_val, tz=datetime.timezone.utc)
                dt_local = dt_utc.astimezone()
                delta = raw_val - now
                time_analysis[claim] = {
                    "epoch": raw_val,
                    "utc": dt_utc.isoformat(),
                    "local": dt_local.isoformat(),
                    "relative": _human_delta(delta),
                }
        exp = payload.get("exp")
        nbf = payload.get("nbf")
        if isinstance(exp, (int, float)) and now >= exp:
            status = "expired"
        elif isinstance(nbf, (int, float)) and now < nbf:
            status = "not_yet_valid"

    verified: Optional[bool] = None
    verification_note = "Signature not verified (no --secret supplied)."
    if secret is not None:
        if alg == "none" or not sig_b64:
            verified = False
            verification_note = "Cannot verify unsigned token (alg=none or empty signature)."
        elif alg in _HMAC_MAP:
            signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
            expected = hmac.new(secret, signing_input, _HMAC_MAP[alg]).digest()
            verified = hmac.compare_digest(expected, sig_bytes)
            verification_note = (
                f"Valid {alg} HMAC signature."
                if verified
                else f"Invalid {alg} HMAC signature."
            )
        else:
            verified = None
            verification_note = (
                f"Signature algorithm '{alg or 'unknown'}' is asymmetric or unsupported in zero-dependency mode; "
                f"structure and claims were decoded without cryptographic verification."
            )

    return {
        "header": header,
        "payload": payload,
        "signature": {
            "present": bool(sig_b64),
            "base64url": sig_b64,
            "hex": sig_bytes.hex(),
            "byte_length": len(sig_bytes),
        },
        "algorithm": alg,
        "status": status,
        "time_claims": time_analysis,
        "verified": verified,
        "verification_note": verification_note,
        "warnings": warnings,
    }


def format_jwt_report(info: Dict[str, Any], *, stream: Optional[object] = None) -> str:
    """Format decoded JWT information for human-readable terminal display."""
    target = stream if stream is not None else sys.stdout
    lines: List[str] = []

    lines.append(bold(cyan("=== JWT Header ===", stream=target), stream=target))
    lines.append(json.dumps(info["header"], indent=2, ensure_ascii=False))

    lines.append("")
    lines.append(bold(cyan("=== JWT Payload ===", stream=target), stream=target))
    lines.append(json.dumps(info["payload"], indent=2, ensure_ascii=False))

    lines.append("")
    lines.append(bold(cyan("=== Claims & Status ===", stream=target), stream=target))
    status = info["status"]
    if status == "active":
        status_str = green("ACTIVE", stream=target)
    elif status == "expired":
        status_str = red("EXPIRED", stream=target)
    else:
        status_str = yellow("NOT YET VALID", stream=target)
    lines.append(f"  Token Status : {status_str}")
    lines.append(f"  Algorithm    : {info['algorithm'] or '(unspecified)'}")

    for claim, detail in info["time_claims"].items():
        lines.append(
            f"  {claim:<12} : {detail['utc']}  ({detail['relative']})  "
            + dim(f"[local: {detail['local']}]", stream=target)
        )

    lines.append("")
    lines.append(bold(cyan("=== Signature ===", stream=target), stream=target))
    verified = info["verified"]
    if verified is True:
        ver_str = green("VALID", stream=target)
    elif verified is False:
        ver_str = red("INVALID", stream=target)
    else:
        ver_str = yellow("UNVERIFIED", stream=target)
    lines.append(f"  Verification : {ver_str} — {info['verification_note']}")
    sig = info["signature"]
    if sig["present"]:
        lines.append(f"  Signature    : {sig['base64url']} ({sig['byte_length']} bytes)")
    else:
        lines.append("  Signature    : (empty)")

    for warning in info.get("warnings", []):
        lines.append("")
        lines.append(yellow(f"Warning: {warning}", stream=target))

    return "\n".join(lines)
