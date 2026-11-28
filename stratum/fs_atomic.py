"""Atomic 0o600 file persistence and dynamic Stratum config/state directory resolution (L0 leaf)."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import uuid
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_USER_CONFIG_DIR = Path.home() / ".config" / "stratum"
DEFAULT_USER_STATE_DIR = Path.home() / ".local" / "state" / "stratum"


def resolve_config_dir(explicit: Path | str | None = None) -> Path:
    """Resolve Stratum user config directory dynamically (`explicit` > `STRATUM_CONFIG_DIR` > `~/.config/stratum`)."""
    if explicit is not None:
        return Path(explicit).expanduser().resolve()
    env_raw = (os.environ.get("STRATUM_CONFIG_DIR") or "").strip()
    if env_raw:
        return Path(env_raw).expanduser().resolve()
    return DEFAULT_USER_CONFIG_DIR.resolve()


def resolve_state_base_dir(explicit: Path | str | None = None) -> Path:
    """Resolve out-of-workspace base state dir (`explicit` > `STRATUM_STATE_DIR` > `~/.local/state/stratum`)."""
    if explicit is not None:
        return Path(explicit).expanduser().resolve()
    env_raw = (os.environ.get("STRATUM_STATE_DIR") or "").strip()
    if env_raw:
        return Path(env_raw).expanduser().resolve()
    return DEFAULT_USER_STATE_DIR.resolve()


def default_state_dir_for_workspace(workspace_root: Path | str) -> Path:
    """Return out-of-workspace state dir keyed by `sha256(realpath(workspace_root))[:16]`."""
    ws_real = os.path.realpath(str(Path(workspace_root).resolve()))
    ws_hash = hashlib.sha256(ws_real.encode("utf-8")).hexdigest()[:16]
    return resolve_state_base_dir() / ws_hash


def atomic_write_bytes(path: Path | str, data: bytes, *, mode: int = 0o600) -> Path:
    """Atomically write bytes via temp file + `os.replace`, enforcing `mode` (default `0o600`) and cleanup."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
        finally:
            os.close(fd)
        if os.name == "posix":
            os.chmod(tmp, mode)
        os.replace(tmp, target)
    except Exception:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError as exc:
                logger.debug("Ignoring temp file cleanup failure for %s: %s", tmp.name, exc)
        raise
    return target


def atomic_write_text(path: Path | str, text: str, *, mode: int = 0o600) -> Path:
    """Atomically write UTF-8 text via temp file + `os.replace`."""
    return atomic_write_bytes(path, (text or "").encode("utf-8"), mode=mode)


def atomic_write_json(
    path: Path | str,
    payload: Any,
    *,
    mode: int = 0o600,
    indent: int = 2,
    sort_keys: bool = False,
) -> Path:
    """Atomically serialize JSON with trailing newline via temp file + `os.replace`."""
    text = json.dumps(payload, indent=indent, sort_keys=sort_keys, ensure_ascii=False) + "\n"
    return atomic_write_text(path, text, mode=mode)


__all__ = [
    "DEFAULT_USER_CONFIG_DIR",
    "DEFAULT_USER_STATE_DIR",
    "atomic_write_bytes",
    "atomic_write_json",
    "atomic_write_text",
    "default_state_dir_for_workspace",
    "resolve_config_dir",
    "resolve_state_base_dir",
]
