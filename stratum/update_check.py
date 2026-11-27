"""Opt-out non-blocking PyPI update check for `stratum-ai` (0Hz calm, 0 telemetry, 0 redirects)."""
from __future__ import annotations

import json
import logging
import math
import os
import re
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

from stratum.security import is_within as _is_within

logger = logging.getLogger(__name__)

PYPI_UPDATE_URL = "https://pypi.org/pypi/stratum-ai/json"
UPDATE_CACHE_FILENAME = "update_check.json"
UPDATE_CACHE_TTL_S = 24 * 60 * 60
UPDATE_CACHE_MAX_BYTES = 16 * 1024
UPDATE_TIMEOUT_S = 2.0
UPDATE_MAX_BYTES = 512 * 1024
_OPT_OUT_TRUTHY = frozenset({"1", "true", "yes", "on"})
_STABLE_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


class _BlockRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect blocked: {msg}", headers, fp)


def is_update_check_disabled(*, offline: bool = False) -> bool:
    """Return True when offline mode or `STRATUM_NO_UPDATE_CHECK` disables PyPI checks."""
    if offline:
        return True
    raw = (os.environ.get("STRATUM_NO_UPDATE_CHECK") or "").strip().lower()
    return raw in _OPT_OUT_TRUTHY


def parse_stable_version(raw: str) -> tuple[int, int, int] | None:
    """Parse strict `X.Y.Z` release versions (ignoring pre-releases like a/b/rc/dev)."""
    m = _STABLE_SEMVER_RE.match((raw or "").strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def is_newer_version(latest: str, current: str) -> bool:
    """Return True iff `latest` and `current` are stable SemVer strings and `latest > current`."""
    lat_t = parse_stable_version(latest)
    cur_t = parse_stable_version(current)
    if lat_t is None or cur_t is None:
        return False
    return lat_t > cur_t


def _safe_cache_path(config_dir: Path | str | None, *, create_dir: bool = False) -> Path | None:
    if config_dir is None:
        return None
    cfg_dir = Path(config_dir).expanduser()
    try:
        if cfg_dir.is_symlink():
            return None
        if create_dir:
            cfg_dir.mkdir(parents=True, exist_ok=True)
            if cfg_dir.is_symlink():
                return None
            if os.name == "posix":
                os.chmod(cfg_dir, 0o700)
        if not cfg_dir.is_dir() or cfg_dir.is_symlink():
            return None
        target = cfg_dir / UPDATE_CACHE_FILENAME
        if target.is_symlink():
            return None
        cfg_real = Path(os.path.realpath(str(cfg_dir)))
        target_real = Path(os.path.realpath(str(target)))
    except OSError as exc:
        logger.debug("Skipping update cache path check: %s", exc)
        return None
    if not _is_within(target_real, cfg_real):
        return None
    return target


def _read_cached_latest(config_dir: Path | str | None, *, now: float | None = None) -> tuple[bool, str]:
    target = _safe_cache_path(config_dir, create_dir=False)
    if target is None or not target.is_file():
        return False, ""
    try:
        with target.open("rb") as fh:
            raw = fh.read(UPDATE_CACHE_MAX_BYTES + 1)
        if not raw or len(raw) > UPDATE_CACHE_MAX_BYTES:
            return False, ""
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        logger.debug("Ignoring unreadable update cache: %s", exc)
        return False, ""
    if not isinstance(data, dict):
        return False, ""
    raw_ts = data.get("checked_at")
    if isinstance(raw_ts, bool) or raw_ts is None:
        return False, ""
    try:
        checked_at = float(raw_ts)
        cur_ts = time.time() if now is None else float(now)
    except (ValueError, TypeError):
        return False, ""
    if not (math.isfinite(checked_at) and math.isfinite(cur_ts)):
        return False, ""
    if checked_at <= 0.0 or (cur_ts - checked_at) >= UPDATE_CACHE_TTL_S or (cur_ts - checked_at) < -60.0:
        return False, ""
    raw_latest = data.get("latest_version")
    latest = raw_latest.strip() if isinstance(raw_latest, str) else ""
    return True, latest


def _write_cached_latest(config_dir: Path | str | None, latest_version: str, *, now: float | None = None) -> None:
    target = _safe_cache_path(config_dir, create_dir=True)
    if target is None:
        return
    cur_ts = time.time() if now is None else float(now)
    payload = {"checked_at": round(cur_ts, 3), "latest_version": (latest_version or "").strip()}
    tmp = target.with_name(f".{target.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
    raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, raw)
        finally:
            os.close(fd)
        if os.name == "posix":
            os.chmod(tmp, 0o600)
        os.replace(tmp, target)
    except OSError as exc:
        logger.debug("Ignoring update cache write error: %s", exc)
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError as unlink_exc:
                logger.debug("Ignoring temp update cache cleanup error: %s", unlink_exc)


def _fetch_latest_pypi_version(current_version: str) -> str | None:
    req = urllib.request.Request(
        PYPI_UPDATE_URL,
        method="GET",
        headers={"Accept": "application/json", "User-Agent": f"stratum/{current_version or '1.0.0'}"},
    )
    opener = urllib.request.build_opener(_BlockRedirects())
    try:
        with opener.open(req, timeout=UPDATE_TIMEOUT_S) as resp:
            raw = resp.read(UPDATE_MAX_BYTES + 1)
    except (urllib.error.URLError, OSError, RuntimeError) as exc:
        logger.debug("PyPI update check skipped/failed silently: %s", exc)
        return None
    if not raw or len(raw) > UPDATE_MAX_BYTES:
        return None
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        logger.debug("Invalid PyPI JSON payload: %s", exc)
        return None
    info = data.get("info") if isinstance(data, dict) else None
    if not isinstance(info, dict):
        return None
    latest = str(info.get("version") or "").strip()
    return latest if parse_stable_version(latest) is not None else None


def check_for_update(
    *,
    current_version: str,
    config_dir: Path | str | None,
    offline: bool = False,
    now: float | None = None,
    fetcher: Callable[[str], str | None] | None = None,
) -> dict[str, str] | None:
    """Return update metadata dict iff a strictly newer stable `stratum-ai` release exists on PyPI."""
    if is_update_check_disabled(offline=offline):
        return None
    hit, cached_latest = _read_cached_latest(config_dir, now=now)
    if hit:
        latest = cached_latest
    else:
        fn = fetcher if fetcher is not None else _fetch_latest_pypi_version
        fetched = fn(current_version)
        if fetched is None:
            return None
        latest = fetched.strip()
        _write_cached_latest(config_dir, latest, now=now)
    if not latest or not is_newer_version(latest, current_version):
        return None
    return {
        "current_version": current_version,
        "latest_version": latest,
        "upgrade_command": "pip install -U stratum-ai",
    }
