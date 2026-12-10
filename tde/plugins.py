"""User alias management and SHA-256 trust-pinned plugin loader."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from tde.codecs import register_codec
from tde.config import ensure_secure_dir, get_plugins_dir, load_config, save_config
from tde.hashing import register_hasher
from tde.ui import TdeError, warn


try:
    from importlib import metadata as importlib_metadata  # Python 3.8+
except ImportError:  # pragma: no cover
    importlib_metadata = None  # type: ignore


RESERVED_COMMANDS = frozenset(
    {
        "encode", "decode", "hash", "jwt", "escape", "unescape", "uuid",
        "time", "ts", "detect", "repl", "genpass", "secret", "compress",
        "decompress", "chain", "inspect", "diff", "bench", "benchmark",
        "protect", "alias", "plugin", "completions",
    }
)

_ALIAS_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}$")


# ── Aliases ─────────────────────────────────────────────────────────────────

def list_aliases() -> Dict[str, str]:
    cfg = load_config()
    return dict(sorted(cfg.get("aliases", {}).items()))


def get_alias(name: str) -> Optional[str]:
    cfg = load_config()
    return cfg.get("aliases", {}).get(name)


def add_alias(name: str, definition: str, *, overwrite: bool = False) -> Dict[str, str]:
    clean = name.strip()
    if not _ALIAS_NAME_RE.fullmatch(clean):
        raise TdeError(
            "Invalid alias name. Use 1-32 alphanumeric, '-' or '_' characters starting with a letter/digit."
        )
    if clean.lower() in RESERVED_COMMANDS:
        raise TdeError(f"Alias name '{clean}' conflicts with a built-in command.")
    body = definition.strip()
    if not body:
        raise TdeError("Alias definition cannot be empty.")

    cfg = load_config()
    aliases = cfg.setdefault("aliases", {})
    if clean in aliases and not overwrite:
        raise TdeError(f"Alias '{clean}' already exists. Pass --overwrite to replace it.")
    aliases[clean] = body
    save_config(cfg)
    return aliases


def remove_alias(name: str) -> bool:
    cfg = load_config()
    aliases = cfg.get("aliases", {})
    if name not in aliases:
        raise TdeError(f"Alias '{name}' not found.")
    del aliases[name]
    save_config(cfg)
    return True


def export_aliases_json() -> str:
    return json.dumps(list_aliases(), indent=2, ensure_ascii=False)


def import_aliases_json(raw_json: str, *, overwrite: bool = False) -> int:
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise TdeError(f"Invalid alias JSON: {exc}")
    if not isinstance(data, dict):
        raise TdeError("Alias import payload must be a JSON object mapping name -> definition.")
    cfg = load_config()
    aliases = cfg.setdefault("aliases", {})
    added = 0
    for k, v in data.items():
        if not isinstance(k, str) or not isinstance(v, str):
            raise TdeError("Each alias entry must map a string name to a string definition.")
        if not _ALIAS_NAME_RE.fullmatch(k) or k.lower() in RESERVED_COMMANDS:
            raise TdeError(f"Invalid or reserved alias name in import: '{k}'")
        if k in aliases and not overwrite:
            continue
        aliases[k] = v.strip()
        added += 1
    save_config(cfg)
    return added


# ── Plugins ─────────────────────────────────────────────────────────────────

class PluginRegistry:
    """Extension registry passed to plugins via ``register(registry)``."""

    def __init__(self) -> None:
        self.formats: List[str] = []
        self.hashes: List[str] = []
        self.commands: Dict[str, Tuple[Callable[[List[str]], int], str]] = {}

    def add_format(
        self,
        name: str,
        encoder: Callable[[bytes], bytes],
        decoder: Callable[[bytes], bytes],
    ) -> None:
        register_codec(name, encoder, decoder)
        self.formats.append(name.strip().lower())

    def add_hash(self, name: str, hasher: Callable[[bytes], str]) -> None:
        register_hasher(name, hasher)
        self.hashes.append(name.strip().lower())

    def add_command(
        self,
        name: str,
        handler: Callable[[List[str]], int],
        help_text: str = "Plugin command",
    ) -> None:
        key = name.strip().lower()
        if key in RESERVED_COMMANDS:
            raise TdeError(f"Plugin command '{key}' cannot override built-in command.")
        self.commands[key] = (handler, help_text)


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _resolve_local_plugin_path(name_or_path: str) -> Tuple[str, str]:
    candidate = os.path.expanduser(name_or_path)
    if os.path.isfile(candidate):
        abs_path = os.path.abspath(candidate)
        mod_name = os.path.splitext(os.path.basename(abs_path))[0]
        return mod_name, abs_path

    p_dir = get_plugins_dir()
    file_name = name_or_path if name_or_path.endswith(".py") else f"{name_or_path}.py"
    in_dir = os.path.join(p_dir, file_name)
    if os.path.isfile(in_dir):
        abs_path = os.path.abspath(in_dir)
        mod_name = os.path.splitext(os.path.basename(abs_path))[0]
        return mod_name, abs_path

    raise TdeError(f"Plugin not found: '{name_or_path}' (checked {p_dir}).")


def trust_plugin(name_or_path: str) -> Dict[str, str]:
    """Pin a local plugin file's SHA-256 hash so TDE permits loading it."""
    name, abs_path = _resolve_local_plugin_path(name_or_path)
    digest = _sha256_file(abs_path)
    cfg = load_config()
    trusted = cfg.setdefault("trusted_plugins", {})
    trusted[name] = {"path": abs_path, "sha256": digest}
    save_config(cfg)
    return {"name": name, "path": abs_path, "sha256": digest}


def untrust_plugin(name: str) -> None:
    cfg = load_config()
    trusted = cfg.get("trusted_plugins", {})
    if name not in trusted:
        raise TdeError(f"Plugin '{name}' is not in the trusted plugins list.")
    del trusted[name]
    save_config(cfg)


def install_plugin_file(src_path: str, *, trust: bool = False) -> Dict[str, str]:
    """Copy a Python plugin into ~/.config/tde/plugins/ (optionally trusting immediately)."""
    src = os.path.abspath(os.path.expanduser(src_path))
    if not os.path.isfile(src) or not src.endswith(".py"):
        raise TdeError(f"Plugin source must be an existing .py file: {src_path}")
    p_dir = ensure_secure_dir(get_plugins_dir())
    dst = os.path.join(p_dir, os.path.basename(src))
    with open(src, "rb") as rf:
        content = rf.read()
    with open(dst, "wb") as wf:
        wf.write(content)
    if os.name == "posix":
        os.chmod(dst, 0o600)
    name = os.path.splitext(os.path.basename(dst))[0]
    if trust:
        return trust_plugin(dst)
    return {"name": name, "path": dst, "sha256": _sha256_file(dst)}


def list_plugins() -> List[Dict[str, str]]:
    """List local plugins and their SHA-256 trust status."""
    p_dir = get_plugins_dir()
    cfg = load_config()
    trusted = cfg.get("trusted_plugins", {})
    entries: List[Dict[str, str]] = []

    if os.path.isdir(p_dir):
        for fname in sorted(os.listdir(p_dir)):
            if not fname.endswith(".py") or fname.startswith("_"):
                continue
            fpath = os.path.abspath(os.path.join(p_dir, fname))
            name = os.path.splitext(fname)[0]
            actual = _sha256_file(fpath)
            pin = trusted.get(name)
            if not pin:
                status = "untrusted"
            elif pin.get("sha256") != actual:
                status = "modified-blocked"
            else:
                status = "trusted"
            entries.append({"name": name, "source": "local", "status": status, "path": fpath})

    # Entry points installed via pip packages
    if importlib_metadata is not None:
        try:
            eps = importlib_metadata.entry_points()
            group_eps = eps.select(group="tde.plugins") if hasattr(eps, "select") else eps.get("tde.plugins", [])
            for ep in group_eps:
                entries.append(
                    {
                        "name": ep.name,
                        "source": "entry_point",
                        "status": "trusted-package",
                        "path": getattr(ep, "value", ""),
                    }
                )
        except Exception:
            pass

    return entries


def load_active_plugins(*, quiet: bool = False) -> PluginRegistry:
    """Load all verified-trusted local plugins and package entry-point plugins."""
    registry = PluginRegistry()
    cfg = load_config()
    trusted = cfg.get("trusted_plugins", {})
    p_dir = get_plugins_dir()

    if os.path.isdir(p_dir):
        for fname in sorted(os.listdir(p_dir)):
            if not fname.endswith(".py") or fname.startswith("_"):
                continue
            name = os.path.splitext(fname)[0]
            fpath = os.path.abspath(os.path.join(p_dir, fname))
            pin = trusted.get(name)
            if not pin:
                continue
            actual = _sha256_file(fpath)
            if pin.get("sha256") != actual:
                warn(
                    f"Blocked plugin '{name}': SHA-256 mismatch since trust pinning. "
                    f"Run 'tde plugin trust {name}' to re-approve.",
                    quiet=quiet,
                )
                continue
            spec = importlib.util.spec_from_file_location(f"tde_plugin_{name}", fpath)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)  # type: ignore[union-attr]
                reg_fn = getattr(mod, "register", None)
                if callable(reg_fn):
                    reg_fn(registry)

    if importlib_metadata is not None:
        try:
            eps = importlib_metadata.entry_points()
            group_eps = eps.select(group="tde.plugins") if hasattr(eps, "select") else eps.get("tde.plugins", [])
            for ep in group_eps:
                try:
                    reg_fn = ep.load()
                    if callable(reg_fn):
                        reg_fn(registry)
                except Exception as exc:
                    warn(f"Entry-point plugin '{ep.name}' failed to load: {exc}", quiet=quiet)
        except Exception:
            pass

    return registry
