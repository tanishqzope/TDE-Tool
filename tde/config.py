"""Protected TDE configuration storage and user .env/config protection utilities."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from tde.ui import TdeError, warn


_DEFAULT_CONFIG: Dict[str, Any] = {
    "version": 1,
    "defaults": {
        "format": "base64",
        "algo": "sha256",
    },
    "aliases": {},
    "trusted_plugins": {},
}

_SENSITIVE_KEY_RE = re.compile(
    r"(?:secret|token|api[_-]?key|access[_-]?key|private[_-]?key|password|passwd|pwd|auth|credential|dsn|cookie|bearer|jwt|signing[_-]?key|client[_-]?secret)",
    re.IGNORECASE,
)

_SENSITIVE_VAL_PATTERNS = (
    re.compile(r"^eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*$"),
    re.compile(r"^(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{10,}$"),
    re.compile(r"^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}$"),
    re.compile(r"^AKIA[0-9A-Z]{16}$"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)

_PBKDF2_ITERS = 200_000
_LOCK_PREFIX = "ENC[tde-v1:"
_LOCK_SUFFIX = "]"


# ── TDE Config Directory & Atomic Persistence ───────────────────────────────

def get_config_dir() -> str:
    """Return the protected TDE configuration directory path."""
    override = os.environ.get("TDE_CONFIG_DIR")
    if override:
        base = os.path.expanduser(override)
    elif sys.platform.startswith("win"):
        appdata = os.environ.get("APPDATA")
        base = os.path.join(appdata, "tde") if appdata else os.path.join(os.path.expanduser("~"), ".config", "tde")
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME")
        root = os.path.expanduser(xdg) if xdg else os.path.join(os.path.expanduser("~"), ".config")
        base = os.path.join(root, "tde")
    return os.path.abspath(base)


def ensure_secure_dir(path: str) -> str:
    """Create *path* with restrictive permissions (0700 on POSIX)."""
    if not os.path.isdir(path):
        os.makedirs(path, mode=0o700, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    return path


def _check_file_permissions(path: str) -> None:
    if os.name != "posix" or not os.path.exists(path):
        return
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode & (stat.S_IWGRP | stat.S_IWOTH | stat.S_IROTH):
            warn(
                f"Config file '{path}' has permissive permissions ({oct(mode)}). "
                f"Recommended: chmod 600 '{path}'."
            )
    except OSError:
        pass


def get_config_path() -> str:
    return os.path.join(get_config_dir(), "config.json")


def get_plugins_dir() -> str:
    return os.path.join(get_config_dir(), "plugins")


def _validate_config(data: Any) -> Dict[str, Any]:
    if not isinstance(data, dict):
        raise TdeError("TDE configuration must be a JSON object.")
    merged: Dict[str, Any] = {
        "version": int(data.get("version", 1)),
        "defaults": dict(_DEFAULT_CONFIG["defaults"]),
        "aliases": {},
        "trusted_plugins": {},
    }
    if isinstance(data.get("defaults"), dict):
        merged["defaults"].update(data["defaults"])
    if isinstance(data.get("aliases"), dict):
        for k, v in data["aliases"].items():
            if isinstance(k, str) and isinstance(v, str):
                merged["aliases"][k] = v
    if isinstance(data.get("trusted_plugins"), dict):
        for k, v in data["trusted_plugins"].items():
            if isinstance(k, str) and isinstance(v, dict):
                merged["trusted_plugins"][k] = v
    return merged


def load_config() -> Dict[str, Any]:
    """Load and validate TDE's config.json (returning defaults if absent)."""
    cfg_path = get_config_path()
    if not os.path.isfile(cfg_path):
        return _validate_config({})
    _check_file_permissions(cfg_path)
    try:
        with open(cfg_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except Exception as exc:
        raise TdeError(f"Failed to load TDE config '{cfg_path}': {exc}")
    return _validate_config(raw)


def atomic_write_text(path: str, content: str, *, mode: int = 0o600, backup: bool = True) -> None:
    """Write *content* atomically with restricted file permissions and optional .bak backup."""
    parent = os.path.dirname(os.path.abspath(path))
    ensure_secure_dir(parent)
    if backup and os.path.isfile(path):
        try:
            shutil.copy2(path, path + ".bak")
            if os.name == "posix":
                os.chmod(path + ".bak", mode)
        except OSError:
            pass

    fd, tmp_path = tempfile.mkstemp(prefix=".tde_", suffix=".tmp", dir=parent)
    try:
        if os.name == "posix":
            os.chmod(tmp_path, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def save_config(cfg: Dict[str, Any]) -> str:
    """Validate and atomically persist TDE's config.json."""
    validated = _validate_config(cfg)
    cfg_path = get_config_path()
    rendered = json.dumps(validated, indent=2, ensure_ascii=False) + "\n"
    atomic_write_text(cfg_path, rendered, mode=0o600, backup=True)
    return cfg_path


def audit_tde_security() -> Dict[str, Any]:
    """Check TDE config directory, config file, and plugins for permission or integrity issues."""
    cfg_dir = get_config_dir()
    cfg_path = get_config_path()
    plugins_dir = get_plugins_dir()
    findings: List[Dict[str, str]] = []

    if os.path.isdir(cfg_dir) and os.name == "posix":
        mode = stat.S_IMODE(os.stat(cfg_dir).st_mode)
        if mode & 0o077:
            findings.append({"target": cfg_dir, "issue": f"Directory mode {oct(mode)} should be 0o700"})
    if os.path.isfile(cfg_path) and os.name == "posix":
        mode = stat.S_IMODE(os.stat(cfg_path).st_mode)
        if mode & 0o077:
            findings.append({"target": cfg_path, "issue": f"File mode {oct(mode)} should be 0o600"})

    cfg = load_config()
    for name, entry in cfg.get("trusted_plugins", {}).items():
        p_path = entry.get("path", "")
        expected_hash = entry.get("sha256", "")
        if not p_path or not os.path.isfile(p_path):
            findings.append({"target": name, "issue": f"Trusted plugin missing: {p_path}"})
            continue
        actual = _sha256_file(p_path)
        if not hmac.compare_digest(actual, expected_hash):
            findings.append({"target": name, "issue": f"Plugin modified since trust pinning ({p_path})"})

    return {
        "config_dir": cfg_dir,
        "config_exists": os.path.isfile(cfg_path),
        "plugins_dir": plugins_dir,
        "findings": findings,
        "secure": len(findings) == 0,
    }


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ── User Config / .env Protection (`tde protect`) ───────────────────────────

def _mask_secret(value: str) -> str:
    if not value:
        return value
    if len(value) <= 6:
        return "****"
    if len(value) <= 12:
        return f"{value[:2]}****{value[-2:]}"
    return f"{value[:4]}****{value[-4:]}"


def _is_sensitive_entry(key: str, value: str) -> bool:
    if _SENSITIVE_KEY_RE.search(key):
        return True
    return any(pat.search(value.strip()) for pat in _SENSITIVE_VAL_PATTERNS)


def _detect_config_format(content: str, fmt: str) -> str:
    if fmt != "auto":
        return fmt.lower()
    stripped = content.lstrip()
    if stripped.startswith(("{", "[")):
        return "json"
    return "env"


def redact_config(content: str, *, fmt: str = "auto") -> Tuple[str, int]:
    """Redact sensitive values in .env, INI, or JSON configuration text."""
    kind = _detect_config_format(content, fmt)
    redacted_count = 0

    if kind == "json":
        try:
            obj = json.loads(content)
        except json.JSONDecodeError as exc:
            raise TdeError(f"Invalid JSON config: {exc}")

        def _walk(node: Any, parent_key: str = "") -> Any:
            nonlocal redacted_count
            if isinstance(node, dict):
                out = {}
                for k, v in node.items():
                    out[k] = _walk(v, str(k))
                return out
            if isinstance(node, list):
                return [_walk(item, parent_key) for item in node]
            if isinstance(node, str) and node and _is_sensitive_entry(parent_key, node):
                redacted_count += 1
                return _mask_secret(node)
            return node

        cleaned = _walk(obj)
        return json.dumps(cleaned, indent=2, ensure_ascii=False), redacted_count

    if kind in ("env", "ini"):
        lines_out: List[str] = []
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", ";", "[")) or "=" not in line:
                lines_out.append(line)
                continue
            prefix = ""
            body = line
            if body.lstrip().startswith("export "):
                idx = body.index("export ")
                prefix = body[: idx + 7]
                body = body[idx + 7 :]
            key_part, val_part = body.split("=", 1)
            key = key_part.strip()
            raw_val = val_part.strip()
            quote = ""
            unquoted = raw_val
            if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ('"', "'"):
                quote = raw_val[0]
                unquoted = raw_val[1:-1]
            if unquoted and _is_sensitive_entry(key, unquoted):
                redacted_count += 1
                masked = _mask_secret(unquoted)
                lines_out.append(f"{prefix}{key_part}={quote}{masked}{quote}")
            else:
                lines_out.append(line)
        trailing = "\n" if content.endswith("\n") else ""
        return "\n".join(lines_out) + trailing, redacted_count

    raise TdeError(f"Unsupported config format '{fmt}'. Choose from: auto, env, ini, json")


def _derive_keys(passphrase: str, salt: bytes) -> Tuple[bytes, bytes]:
    master = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, _PBKDF2_ITERS, dklen=64)
    return master[:32], master[32:]


def _keystream(enc_key: bytes, salt: bytes, length: int) -> bytes:
    blocks: List[bytes] = []
    counter = 0
    total = 0
    while total < length:
        block = hashlib.sha256(enc_key + salt + counter.to_bytes(4, "big")).digest()
        blocks.append(block)
        total += len(block)
        counter += 1
    return b"".join(blocks)[:length]


def lock_secret_value(plaintext: str, passphrase: str) -> str:
    """Lock a single string value using PBKDF2-HMAC-SHA256 + Encrypt-then-MAC stream."""
    salt = os.urandom(16)
    enc_key, mac_key = _derive_keys(passphrase, salt)
    pt_bytes = plaintext.encode("utf-8")
    stream = _keystream(enc_key, salt, len(pt_bytes))
    ciphertext = bytes(a ^ b for a, b in zip(pt_bytes, stream))
    tag = hmac.new(mac_key, salt + ciphertext, hashlib.sha256).digest()
    blob = base64.urlsafe_b64encode(salt + ciphertext + tag).decode("ascii").rstrip("=")
    return f"{_LOCK_PREFIX}{blob}{_LOCK_SUFFIX}"


def unlock_secret_value(token: str, passphrase: str) -> str:
    """Verify HMAC tag and unlock a value created by ``lock_secret_value``."""
    if not (token.startswith(_LOCK_PREFIX) and token.endswith(_LOCK_SUFFIX)):
        return token
    b64_part = token[len(_LOCK_PREFIX) : -len(_LOCK_SUFFIX)]
    pad = (-len(b64_part)) % 4
    try:
        raw = base64.urlsafe_b64decode(b64_part + ("=" * pad))
    except Exception as exc:
        raise TdeError(f"Corrupt locked value encoding: {exc}")
    if len(raw) < 48:
        raise TdeError("Corrupt locked value: payload too short.")
    salt = raw[:16]
    tag = raw[-32:]
    ciphertext = raw[16:-32]
    enc_key, mac_key = _derive_keys(passphrase, salt)
    expected_tag = hmac.new(mac_key, salt + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise TdeError("Unlock failed: wrong passphrase or tampered config value.", exit_code=3)
    stream = _keystream(enc_key, salt, len(ciphertext))
    pt_bytes = bytes(a ^ b for a, b in zip(ciphertext, stream))
    try:
        return pt_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TdeError(f"Unlock produced invalid UTF-8: {exc}")


def transform_config_locks(
    content: str,
    *,
    passphrase: str,
    unlock: bool = False,
    fmt: str = "auto",
    all_values: bool = False,
) -> Tuple[str, int]:
    """Lock or unlock sensitive values in .env, INI, or JSON config text."""
    kind = _detect_config_format(content, fmt)
    changed = 0

    if kind == "json":
        try:
            obj = json.loads(content)
        except json.JSONDecodeError as exc:
            raise TdeError(f"Invalid JSON config: {exc}")

        def _walk(node: Any, parent_key: str = "") -> Any:
            nonlocal changed
            if isinstance(node, dict):
                return {k: _walk(v, str(k)) for k, v in node.items()}
            if isinstance(node, list):
                return [_walk(item, parent_key) for item in node]
            if isinstance(node, str):
                if unlock and node.startswith(_LOCK_PREFIX) and node.endswith(_LOCK_SUFFIX):
                    changed += 1
                    return unlock_secret_value(node, passphrase)
                if not unlock and node and not node.startswith(_LOCK_PREFIX):
                    if all_values or _is_sensitive_entry(parent_key, node):
                        changed += 1
                        return lock_secret_value(node, passphrase)
            return node

        updated = _walk(obj)
        return json.dumps(updated, indent=2, ensure_ascii=False), changed

    if kind in ("env", "ini"):
        lines_out: List[str] = []
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", ";", "[")) or "=" not in line:
                lines_out.append(line)
                continue
            prefix = ""
            body = line
            if body.lstrip().startswith("export "):
                idx = body.index("export ")
                prefix = body[: idx + 7]
                body = body[idx + 7 :]
            key_part, val_part = body.split("=", 1)
            key = key_part.strip()
            raw_val = val_part.strip()
            quote = ""
            unquoted = raw_val
            if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ('"', "'"):
                quote = raw_val[0]
                unquoted = raw_val[1:-1]

            if unlock and unquoted.startswith(_LOCK_PREFIX) and unquoted.endswith(_LOCK_SUFFIX):
                changed += 1
                dec = unlock_secret_value(unquoted, passphrase)
                lines_out.append(f"{prefix}{key_part}={quote}{dec}{quote}")
            elif not unlock and unquoted and not unquoted.startswith(_LOCK_PREFIX):
                if all_values or _is_sensitive_entry(key, unquoted):
                    changed += 1
                    enc = lock_secret_value(unquoted, passphrase)
                    lines_out.append(f"{prefix}{key_part}={quote}{enc}{quote}")
                else:
                    lines_out.append(line)
            else:
                lines_out.append(line)
        trailing = "\n" if content.endswith("\n") else ""
        return "\n".join(lines_out) + trailing, changed

    raise TdeError(f"Unsupported config format '{fmt}'.")


def seal_config_file(path: str, *, key: bytes, sig_path: Optional[str] = None) -> Dict[str, Any]:
    """Generate a detached HMAC-SHA256 integrity seal (.tde.sig) for a config file."""
    target = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(target):
        raise TdeError(f"Config file not found: {target}")
    with open(target, "rb") as fh:
        raw = fh.read()
    sha = hashlib.sha256(raw).hexdigest()
    mac = hmac.new(key, raw, hashlib.sha256).hexdigest()
    out_sig = os.path.abspath(os.path.expanduser(sig_path)) if sig_path else (target + ".tde.sig")
    payload = {
        "version": 1,
        "file": os.path.basename(target),
        "size_bytes": len(raw),
        "sha256": sha,
        "hmac_sha256": mac,
        "sealed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
    atomic_write_text(out_sig, json.dumps(payload, indent=2) + "\n", mode=0o600, backup=False)
    payload["sig_path"] = out_sig
    return payload


def verify_config_seal(path: str, *, key: bytes, sig_path: Optional[str] = None) -> Dict[str, Any]:
    """Verify a config file against its detached HMAC-SHA256 integrity seal."""
    target = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(target):
        raise TdeError(f"Config file not found: {target}")
    in_sig = os.path.abspath(os.path.expanduser(sig_path)) if sig_path else (target + ".tde.sig")
    if not os.path.isfile(in_sig):
        raise TdeError(f"Signature seal not found: {in_sig}")

    try:
        with open(in_sig, "r", encoding="utf-8") as fh:
            sig_data = json.load(fh)
    except Exception as exc:
        raise TdeError(f"Invalid seal file '{in_sig}': {exc}")

    with open(target, "rb") as fh:
        raw = fh.read()

    actual_sha = hashlib.sha256(raw).hexdigest()
    actual_mac = hmac.new(key, raw, hashlib.sha256).hexdigest()
    sha_ok = hmac.compare_digest(actual_sha, str(sig_data.get("sha256", "")).lower())
    mac_ok = hmac.compare_digest(actual_mac, str(sig_data.get("hmac_sha256", "")).lower())
    verified = sha_ok and mac_ok

    return {
        "file": target,
        "sig_path": in_sig,
        "verified": verified,
        "sha256_match": sha_ok,
        "hmac_match": mac_ok,
        "sealed_at": sig_data.get("sealed_at"),
    }
