"""Multi-workspace registry, scoped `extra_mounts`, and single-source Permanent Hard-Block wall."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from stratum.contracts import now_iso_utc
from stratum.security import is_within_casefold as _is_within_real, norm_case_path as _norm_case

logger = logging.getLogger(__name__)
_WORKSPACES_LOCK = threading.RLock()

WORKSPACES_FILENAME = "workspaces.json"
MAX_RECENT_WORKSPACES = 16
MAX_EXTRA_MOUNTS = 16
_ALIAS_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$")

_HOME_CREDENTIAL_RELPATHS: tuple[tuple[str, str], ...] = (
    (".ssh", "SSH keys (~/.ssh)"),
    (".aws", "AWS credentials (~/.aws)"),
    (".gnupg", "GPG keyring (~/.gnupg)"),
    (".kube", "Kubernetes config (~/.kube)"),
    (".azure", "Azure CLI credentials (~/.azure)"),
    (".config/gcloud", "Google Cloud credentials (~/.config/gcloud)"),
    (".npmrc", "npm auth token (~/.npmrc)"),
    (".pypirc", "PyPI credentials (~/.pypirc)"),
    (".netrc", "netrc credentials (~/.netrc)"),
    (".docker/config.json", "Docker auth config (~/.docker/config.json)"),
    ("Library/Keychains", "macOS Keychains"),
    (".local/share/keyrings", "Linux keyrings"),
    ("Library/Application Support/Google/Chrome", "Chrome browser profile"),
    ("Library/Safari", "Safari browser profile"),
    (".config/google-chrome", "Chrome browser profile"),
    (".config/chromium", "Chromium browser profile"),
    (".mozilla", "Firefox browser profile"),
)

_BLOCKED_SYSTEM_EXACT: frozenset[str] = frozenset({
    "/", "/var", "/private/var", "/users", "/home",
})

_BLOCKED_SYSTEM_SUBTREES: tuple[str, ...] = (
    "/etc", "/private/etc", "/System", "/usr", "/bin", "/sbin",
    "/Library", "/dev", "/proc", "/sys", "/var/root", "/private/var/root",
    "/var/db", "/private/var/db",
)

_BLOCKED_SEGMENTS: frozenset[str] = frozenset({
    ".git", ".stratum", ".stack-harness", ".thread_state",
})

_BLOCKED_BASENAMES: frozenset[str] = frozenset({
    "secrets.json", "secrets.dpapi.json", "onboarding.json",
    "workspaces.json", "permissions.json", "trusted_projects.json",
    "memory.sqlite", "memory.sqlite-wal", "memory.sqlite-shm",
    "search_index.sqlite", "search_index.sqlite-wal", "search_index.sqlite-shm",
})


def _is_within_norm(norm_child: str, norm_parent: str) -> bool:
    if norm_parent in ("/", "\\"):
        return True
    return norm_child == norm_parent or norm_child.startswith(norm_parent + os.sep)


def workspace_id_for_path(path: Path | str) -> str:
    """Return stable 16-char hex ID from canonical realpath of a workspace."""
    real = os.path.realpath(str(Path(path).expanduser()))
    return hashlib.sha256(real.encode("utf-8")).hexdigest()[:16]


def format_display_path(path: Path | str) -> str:
    """Return a safe `~`-abbreviated or basename display path with zero raw OS usernames."""
    resolved = Path(os.path.realpath(str(Path(path).expanduser())))
    home_real = Path(os.path.realpath(str(Path.home())))
    try:
        rel = resolved.relative_to(home_real).as_posix()
        return "~" if rel in ("", ".") else f"~/{rel}"
    except ValueError:
        raw = resolved.as_posix()
        if re.search(r"(?:^|/|[A-Za-z]:/)Users/|/home/", raw, re.IGNORECASE):
            return resolved.name or "workspace"
        return raw


def _default_harness_dirs() -> list[tuple[Path, str]]:
    out: list[tuple[Path, str]] = [
        (Path.home() / ".config" / "stratum", "Stratum config directory"),
        (Path.home() / ".local" / "state" / "stratum", "Stratum state directory"),
        (Path.home() / ".config" / "stack-harness", "Legacy harness config directory"),
        (Path.home() / ".local" / "state" / "stack-harness", "Legacy harness state directory"),
    ]
    for env_var, label in (
        ("STRATUM_CONFIG_DIR", "Stratum config directory"),
        ("STRATUM_STATE_DIR", "Stratum state directory"),
        ("STACK_HARNESS_CONFIG_DIR", "Legacy harness config directory"),
        ("STACK_HARNESS_STATE_DIR", "Legacy harness state directory"),
    ):
        raw = (os.environ.get(env_var) or "").strip()
        if raw:
            out.append((Path(raw).expanduser(), label))
    return out


def hard_blocked_subpaths_for_sandbox(
    *,
    config_dir: Path | None = None,
    state_base_dir: Path | None = None,
    extra_hard_blocks: tuple[Path, ...] = (),
) -> list[Path]:
    """Return canonical hard-blocked paths for OS sandbox read/write denial rules."""
    home = Path.home()
    seen: set[str] = set()
    result: list[Path] = []
    candidates: list[Path] = [home / rel for rel, _label in _HOME_CREDENTIAL_RELPATHS]
    candidates.extend(p for p, _label in _default_harness_dirs())
    if config_dir is not None:
        candidates.append(Path(config_dir).expanduser())
    if state_base_dir is not None:
        candidates.append(Path(state_base_dir).expanduser())
    for extra in extra_hard_blocks:
        candidates.append(Path(extra).expanduser())
    for cand in candidates:
        real = Path(os.path.realpath(str(cand)))
        key = _norm_case(real)
        if key not in seen:
            seen.add(key)
            result.append(real)
    return result


_HARD_BLOCK_PREFIX_CACHE: dict[
    tuple[str, str, str, str, str],
    tuple[str, tuple[tuple[str, str], ...], tuple[tuple[str, str], ...], tuple[tuple[str, str], ...]],
] = {}


def _cached_hard_block_prefixes() -> tuple[
    str,
    tuple[tuple[str, str], ...],
    tuple[tuple[str, str], ...],
    tuple[tuple[str, str], ...],
]:
    key = (
        str(Path.home()),
        (os.environ.get("STRATUM_CONFIG_DIR") or "").strip(),
        (os.environ.get("STRATUM_STATE_DIR") or "").strip(),
        (os.environ.get("STACK_HARNESS_CONFIG_DIR") or "").strip(),
        (os.environ.get("STACK_HARNESS_STATE_DIR") or "").strip(),
    )
    cached = _HARD_BLOCK_PREFIX_CACHE.get(key)
    if cached is not None:
        return cached
    home_real = Path(os.path.realpath(str(Path.home())))
    home_norm = _norm_case(home_real)
    sys_norms = tuple((_norm_case(Path(d)), d) for d in _BLOCKED_SYSTEM_SUBTREES)
    cred_norms = tuple((_norm_case(home_real / rel), label) for rel, label in _HOME_CREDENTIAL_RELPATHS)
    harness_norms = tuple((_norm_case(pdir), label) for pdir, label in _default_harness_dirs())
    val = (home_norm, sys_norms, cred_norms, harness_norms)
    if len(_HARD_BLOCK_PREFIX_CACHE) > 32:
        _HARD_BLOCK_PREFIX_CACHE.clear()
    _HARD_BLOCK_PREFIX_CACHE[key] = val
    return val


def is_hard_blocked_path(
    path: Path | str,
    *,
    extra_protected: tuple[Path, ...] = (),
    check_workspace_root: bool = False,
) -> tuple[bool, str]:
    """Single-source Permanent Hard-Block check at canonical `os.path.realpath()`."""
    raw = Path(path).expanduser()
    real = Path(os.path.realpath(str(raw)))
    casefold = os.name == "nt" or os.uname().sysname == "Darwin"
    norm = str(real).lower() if casefold else str(real)
    home_norm, sys_norms, cred_norms, harness_norms = _cached_hard_block_prefixes()

    if norm == home_norm:
        return True, "Bare home directory cannot be opened or mounted directly."
    if norm in _BLOCKED_SYSTEM_EXACT:
        return True, "System root directory is permanently blocked."
    for sys_norm, sys_dir in sys_norms:
        if _is_within_norm(norm, sys_norm):
            return True, f"System directory `{sys_dir}` is permanently blocked."

    if check_workspace_root or _is_within_norm(norm, home_norm):
        for target_norm, label in cred_norms:
            if _is_within_norm(norm, target_norm) or (check_workspace_root and _is_within_norm(target_norm, norm)):
                return True, f"Sensitive path `{label}` is permanently blocked."

    for pnorm, label in harness_norms:
        if _is_within_norm(norm, pnorm) or (check_workspace_root and _is_within_norm(pnorm, norm)):
            return True, f"{label} is permanently blocked."
    for pdir in extra_protected:
        pnorm = _norm_case(pdir)
        if _is_within_norm(norm, pnorm) or (check_workspace_root and _is_within_norm(pnorm, norm)):
            return True, "Protected harness directory is permanently blocked."

    lower_parts = [part.lower() for part in real.parts]
    if any(seg in _BLOCKED_SEGMENTS for seg in lower_parts):
        return True, "Protected harness or git metadata directory is permanently blocked."
    base = lower_parts[-1] if lower_parts else ""
    if base in _BLOCKED_BASENAMES or base.startswith(".env") or base.startswith("budget_ledger.json"):
        return True, f"Protected secret or config file `{real.name}` is permanently blocked."
    return False, ""


def sanitize_mount_alias(raw_alias: str, fallback: str) -> str:
    """Produce a safe URL/path-friendly mount alias."""
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "-", (raw_alias or "").strip()).strip("-.")
    if not cleaned:
        cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "-", (fallback or "mount").strip()).strip("-.") or "mount"
    cleaned = cleaned[:48]
    if not _ALIAS_RE.match(cleaned):
        cleaned = "m_" + cleaned[:45]
    return cleaned


@dataclass(frozen=True)
class ExtraMount:
    """Scoped extra folder mounted into a workspace with explicit read-only or read-write mode."""

    alias: str
    path: Path
    mode: Literal["ro", "rw"] = "ro"

    def to_storage_dict(self) -> dict[str, str]:
        return {
            "alias": self.alias,
            "path": os.path.realpath(str(self.path)),
            "mode": self.mode,
        }

    def to_public_dict(self) -> dict[str, str]:
        return {
            "alias": self.alias,
            "display_path": format_display_path(self.path),
            "mode": self.mode,
        }


@dataclass
class WorkspaceRecord:
    """Persisted recent workspace metadata with its scoped extra mounts."""

    workspace_id: str
    path: Path
    name: str
    last_opened: str
    extra_mounts: list[ExtraMount] = field(default_factory=list)

    def to_storage_dict(self) -> dict[str, Any]:
        return {
            "workspace_id": self.workspace_id,
            "path": os.path.realpath(str(self.path)),
            "name": self.name,
            "last_opened": self.last_opened,
            "extra_mounts": [m.to_storage_dict() for m in self.extra_mounts],
        }


def mounts_fingerprint(mounts: list[ExtraMount] | tuple[ExtraMount, ...]) -> str:
    """Deterministic SHA-256 prefix over sorted mounts for `StackPrefixCache.prefix_key`."""
    if not mounts:
        return "nomounts"
    blob = json.dumps(
        sorted((m.alias, os.path.realpath(str(m.path)), m.mode) for m in mounts),
        separators=(",", ":"),
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:12]


class WorkspaceRegistry:
    """Thread-safe out-of-workspace recent projects and extra-mounts registry."""

    def __init__(
        self,
        config_dir: Path | str,
        *,
        persist: bool = True,
        extra_protected: tuple[Path, ...] = (),
    ) -> None:
        self.config_dir = Path(config_dir).expanduser().resolve()
        self.registry_path = self.config_dir / WORKSPACES_FILENAME
        self.persist = bool(persist)
        self.extra_protected = tuple(Path(p).expanduser().resolve() for p in extra_protected)
        self._records: dict[str, WorkspaceRecord] = {}
        if self.persist:
            self._load()

    def _safe_registry_path(self, *, create_dir: bool = False) -> Path | None:
        if create_dir:
            self.config_dir.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                try:
                    os.chmod(self.config_dir, 0o700)
                except OSError as exc:
                    logger.warning("Failed enforcing 0700 on workspace config dir: %s", exc)
                    return None
        if not self.config_dir.is_dir():
            return None
        if self.registry_path.is_symlink():
            return None
        if not _is_within_real(self.registry_path, self.config_dir):
            return None
        return self.registry_path

    def _load(self) -> None:
        with _WORKSPACES_LOCK:
            target = self._safe_registry_path(create_dir=False)
            if target is None or not target.is_file():
                return
            try:
                raw = json.loads(target.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                logger.warning("Ignoring unreadable workspaces.json: %s", exc)
                return
            items = raw.get("workspaces") if isinstance(raw, dict) else None
            if not isinstance(items, list):
                return
            for entry in items:
                if not isinstance(entry, dict) or not entry.get("path"):
                    continue
                ws_path = Path(os.path.realpath(str(entry["path"])))
                blocked, _ = is_hard_blocked_path(ws_path, extra_protected=self.extra_protected, check_workspace_root=True)
                if blocked:
                    continue
                wid = workspace_id_for_path(ws_path)
                mounts = self._parse_mounts(entry.get("extra_mounts"), ws_path)
                self._records[wid] = WorkspaceRecord(
                    workspace_id=wid,
                    path=ws_path,
                    name=str(entry.get("name") or ws_path.name or "workspace"),
                    last_opened=str(entry.get("last_opened") or now_iso_utc()),
                    extra_mounts=mounts,
                )

    def _parse_mounts(self, raw_mounts: Any, ws_path: Path) -> list[ExtraMount]:
        out: list[ExtraMount] = []
        if not isinstance(raw_mounts, list):
            return out
        seen_aliases: set[str] = set()
        for item in raw_mounts[:MAX_EXTRA_MOUNTS]:
            if not isinstance(item, dict) or not item.get("path"):
                continue
            mpath = Path(os.path.realpath(str(item["path"])))
            blocked, _ = is_hard_blocked_path(mpath, extra_protected=self.extra_protected)
            if blocked or _is_within_real(mpath, ws_path) or _is_within_real(ws_path, mpath):
                continue
            mode: Literal["ro", "rw"] = "rw" if str(item.get("mode", "ro")).lower() == "rw" else "ro"
            alias = sanitize_mount_alias(str(item.get("alias") or ""), mpath.name)
            if alias in seen_aliases:
                continue
            seen_aliases.add(alias)
            out.append(ExtraMount(alias=alias, path=mpath, mode=mode))
        return out

    def _save(self) -> None:
        if not self.persist:
            return
        with _WORKSPACES_LOCK:
            target = self._safe_registry_path(create_dir=True)
            if target is None:
                return
            ordered = sorted(self._records.values(), key=lambda r: r.last_opened, reverse=True)[:MAX_RECENT_WORKSPACES]
            payload = {"version": 1, "workspaces": [r.to_storage_dict() for r in ordered]}
            tmp = target.with_name(f".{target.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
            raw = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
            try:
                fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    os.write(fd, raw)
                finally:
                    os.close(fd)
                if os.name == "posix":
                    os.chmod(tmp, 0o600)
                os.replace(tmp, target)
            except BaseException:
                if tmp.exists():
                    try:
                        tmp.unlink()
                    except OSError as exc:
                        logger.debug("Failed removing temp workspaces file: %s", exc)
                raise

    def validate_workspace_path(self, raw_path: Path | str, *, must_exist: bool = True) -> Path:
        """Resolve and validate a workspace directory against Permanent Hard-Blocks."""
        cleaned = str(raw_path or "").strip()
        if not cleaned:
            raise ValueError("Workspace folder path must not be empty.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise ValueError("Workspace path contains invalid control characters.")
        cand = Path(cleaned).expanduser()
        if not cand.is_absolute():
            raise ValueError("Workspace path must be absolute or start with `~`.")
        real = Path(os.path.realpath(str(cand)))
        blocked, reason = is_hard_blocked_path(real, extra_protected=self.extra_protected, check_workspace_root=True)
        if blocked:
            raise PermissionError(reason)
        if must_exist and not real.is_dir():
            raise FileNotFoundError(f"Workspace folder does not exist: {format_display_path(real)}")
        return real

    def create_workspace_dir(self, raw_path: Path | str) -> Path:
        """Create a new local workspace folder safely after hard-block validation."""
        real = self.validate_workspace_path(raw_path, must_exist=False)
        if real.exists() and not real.is_dir():
            raise ValueError("Target path exists and is a file, not a folder.")
        real.mkdir(parents=True, exist_ok=True)
        return Path(os.path.realpath(str(real)))

    def register_workspace(self, path: Path | str) -> WorkspaceRecord:
        """Record or touch a workspace in the recent list (respecting hard-blocks)."""
        real = Path(os.path.realpath(str(Path(path).expanduser())))
        wid = workspace_id_for_path(real)
        with _WORKSPACES_LOCK:
            existing = self._records.get(wid)
            rec = WorkspaceRecord(
                workspace_id=wid,
                path=real,
                name=real.name or "workspace",
                last_opened=now_iso_utc(),
                extra_mounts=list(existing.extra_mounts) if existing else [],
            )
            self._records[wid] = rec
            self._save()
            return rec

    def get_by_id(self, workspace_id: str) -> WorkspaceRecord | None:
        with _WORKSPACES_LOCK:
            return self._records.get((workspace_id or "").strip())

    def get_mounts(self, workspace_path: Path | str) -> list[ExtraMount]:
        wid = workspace_id_for_path(workspace_path)
        with _WORKSPACES_LOCK:
            rec = self._records.get(wid)
            return list(rec.extra_mounts) if rec else []

    def add_mount(
        self,
        workspace_path: Path | str,
        mount_path: Path | str,
        *,
        mode: str = "ro",
        alias: str = "",
    ) -> list[ExtraMount]:
        """Validate and attach a scoped read-only or read-write extra folder to a workspace."""
        ws_real = Path(os.path.realpath(str(Path(workspace_path).expanduser())))
        clean_mode: Literal["ro", "rw"] = "rw" if str(mode).strip().lower() == "rw" else "ro"
        if str(mode).strip().lower() not in ("ro", "rw", ""):
            raise ValueError("Mount mode must be `ro` or `rw`.")
        cleaned = str(mount_path or "").strip()
        if not cleaned:
            raise ValueError("Folder path must not be empty.")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
            raise ValueError("Folder path contains invalid control characters.")
        cand = Path(cleaned).expanduser()
        if not cand.is_absolute():
            cand = (ws_real / cand)
        mreal = Path(os.path.realpath(str(cand)))
        blocked, reason = is_hard_blocked_path(mreal, extra_protected=self.extra_protected, check_workspace_root=True)
        if blocked:
            raise PermissionError(reason)
        if not mreal.is_dir():
            raise FileNotFoundError(f"Folder does not exist: {format_display_path(mreal)}")
        if _is_within_real(mreal, ws_real) or _is_within_real(ws_real, mreal):
            raise ValueError("Extra folder must be distinct from the active workspace directory.")

        with _WORKSPACES_LOCK:
            rec = self.register_workspace(ws_real)
            norm_m = _norm_case(mreal)
            filtered = [m for m in rec.extra_mounts if _norm_case(m.path) != norm_m]
            if len(filtered) >= MAX_EXTRA_MOUNTS:
                raise ValueError(f"Maximum of {MAX_EXTRA_MOUNTS} extra folders reached.")
            base_alias = sanitize_mount_alias(alias, mreal.name)
            used_aliases = {m.alias for m in filtered}
            final_alias = base_alias
            suffix = 2
            while final_alias in used_aliases:
                final_alias = f"{base_alias[:42]}-{suffix}"
                suffix += 1
            filtered.append(ExtraMount(alias=final_alias, path=mreal, mode=clean_mode))
            rec.extra_mounts = filtered
            self._save()
            return list(rec.extra_mounts)

    def remove_mount(self, workspace_path: Path | str, alias: str) -> list[ExtraMount]:
        wid = workspace_id_for_path(workspace_path)
        target_alias = (alias or "").strip()
        with _WORKSPACES_LOCK:
            rec = self._records.get(wid)
            if rec is None:
                return []
            rec.extra_mounts = [m for m in rec.extra_mounts if m.alias != target_alias]
            self._save()
            return list(rec.extra_mounts)

    def snapshot(
        self,
        active_path: Path | str,
        *,
        sandbox_mode: str,
        sandbox_label: str,
    ) -> dict[str, Any]:
        """Return safe public workspace summary (zero raw OS usernames)."""
        active_real = Path(os.path.realpath(str(Path(active_path).expanduser())))
        active_id = workspace_id_for_path(active_real)
        with _WORKSPACES_LOCK:
            ordered = sorted(self._records.values(), key=lambda r: r.last_opened, reverse=True)
            recent_out: list[dict[str, Any]] = []
            for rec in ordered[:MAX_RECENT_WORKSPACES]:
                if not rec.path.is_dir():
                    continue
                recent_out.append({
                    "workspace_id": rec.workspace_id,
                    "name": rec.name,
                    "display_path": format_display_path(rec.path),
                    "last_opened": rec.last_opened,
                    "active": rec.workspace_id == active_id,
                })
            if not any(r["workspace_id"] == active_id for r in recent_out):
                recent_out.insert(0, {
                    "workspace_id": active_id,
                    "name": active_real.name or "workspace",
                    "display_path": format_display_path(active_real),
                    "last_opened": now_iso_utc(),
                    "active": True,
                })
            cur_mounts = list(self._records[active_id].extra_mounts) if active_id in self._records else []
        return {
            "name": active_real.name or "workspace",
            "display_path": format_display_path(active_real),
            "workspace_id": active_id,
            "recent": recent_out,
            "extra_mounts": [m.to_public_dict() for m in cur_mounts],
            "sandbox_mode": sandbox_mode,
            "sandbox_label": sandbox_label,
        }


__all__ = [
    "ExtraMount",
    "WORKSPACES_FILENAME",
    "WorkspaceRecord",
    "WorkspaceRegistry",
    "format_display_path",
    "hard_blocked_subpaths_for_sandbox",
    "is_hard_blocked_path",
    "mounts_fingerprint",
    "sanitize_mount_alias",
    "workspace_id_for_path",
]
