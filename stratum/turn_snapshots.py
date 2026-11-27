"""Per-turn flat content-hashed file snapshots, unified diffs, and OCC rollback."""
from __future__ import annotations

import difflib
import hashlib
import json
import logging
import os
import uuid
from pathlib import Path
from typing import Any

from stratum.contracts import now_iso_utc
from stratum.security import is_within_casefold
from stratum.workspaces import ExtraMount, is_hard_blocked_path

logger = logging.getLogger(__name__)
_MAX_DIFF_BYTES = 128 * 1024
_is_within_casefold = is_within_casefold
_IMMUTABLE_DIRS = frozenset({".git", ".stratum", ".stack-harness", ".thread_state", ".vscode"})
_IMMUTABLE_FILES = frozenset({
    "sitecustomize.py", "usercustomize.py", "conftest.py", ".mcp.json",
    "mcp_config.json", "scars.jsonl", "user_profile.json", "taste_profile.json",
    "mcp_manifest_lock.json", "secrets.json", "secrets.dpapi.json", "onboarding.json",
    "permissions.json",
})


class RollbackConflictError(RuntimeError):
    """Raised when one or more target files changed on disk since the turn snapshot."""

    def __init__(self, conflicts: list[dict[str, str]]) -> None:
        super().__init__("One or more files changed on disk after this turn.")
        self.conflicts = conflicts


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    if not path.is_file():
        return ""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
    try:
        if mode is not None:
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
            if os.name == "posix":
                os.chmod(tmp, mode)
        else:
            tmp.write_bytes(data)
        os.replace(tmp, path)
    except BaseException:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError as exc:
                logger.debug("Failed removing temp file %s: %s", tmp.name, exc)
        raise


def summarize_turn_manifest(manifest: dict[str, Any]) -> dict[str, Any]:
    """Return compact UI-safe summary of a turn's file changes."""
    files_raw = manifest.get("files") if isinstance(manifest.get("files"), list) else []
    files_summary: list[dict[str, Any]] = []
    total_add = 0
    total_rem = 0
    all_rb = bool(files_raw)
    for item in files_raw:
        if not isinstance(item, dict):
            continue
        add_n = int(item.get("added", 0))
        rem_n = int(item.get("removed", 0))
        rb = bool(item.get("rolled_back", False))
        total_add += add_n
        total_rem += rem_n
        if not rb:
            all_rb = False
        files_summary.append({
            "path": str(item.get("path") or ""),
            "status": str(item.get("status") or "modified"),
            "added": add_n,
            "removed": rem_n,
            "rolled_back": rb,
        })
    return {
        "turn_id": int(manifest.get("turn_id", 0)),
        "file_count": len(files_summary),
        "added": total_add,
        "removed": total_rem,
        "rolled_back": all_rb,
        "files": files_summary,
    }


def commit_turn_snapshot_manifest(
    thread_dir: Path,
    turn_id: int,
    raw_snapshots: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    """Persist per-turn flat content-hashed before-blobs and manifest.json under `<thread_dir>/snapshots/turn_<N>/`."""
    if not raw_snapshots:
        return None
    turn_dir = thread_dir / "snapshots" / f"turn_{int(turn_id)}"
    before_dir = turn_dir / "before"
    before_dir.mkdir(parents=True, exist_ok=True)
    files_list: list[dict[str, Any]] = []

    for rel in sorted(raw_snapshots.keys()):
        rec = raw_snapshots[rel]
        existed = bool(rec.get("existed_before", False))
        before_sha = str(rec.get("before_sha256") or "")
        before_blob = ""
        if existed:
            src_bytes: bytes | None = rec.get("before_bytes")
            src_path = rec.get("before_blob_path")
            if src_bytes is None and src_path and Path(src_path).is_file():
                src_bytes = Path(src_path).read_bytes()
            if src_bytes is not None:
                before_sha = before_sha or _sha256_bytes(src_bytes)
                before_blob = f"{before_sha[:16]}.blob"
                blob_dest = before_dir / before_blob
                if not blob_dest.exists():
                    _atomic_write_bytes(blob_dest, src_bytes, mode=0o600)
        files_list.append({
            "path": rel,
            "existed_before": existed,
            "before_sha256": before_sha,
            "before_blob": before_blob,
            "after_sha256": str(rec.get("after_sha256") or ""),
            "added": int(rec.get("added", 0)),
            "removed": int(rec.get("removed", 0)),
            "status": "modified" if existed else "created",
            "rolled_back": False,
        })

    manifest = {
        "version": 1,
        "turn_id": int(turn_id),
        "created_at": now_iso_utc(),
        "files": files_list,
    }
    _atomic_write_bytes(turn_dir / "manifest.json", (json.dumps(manifest, indent=2) + "\n").encode("utf-8"), mode=0o600)
    return summarize_turn_manifest(manifest)


def _resolve_snapshot_target(
    rel: str,
    workspace_root: Path,
    extra_mounts: tuple[ExtraMount, ...],
    *,
    require_rw_mount: bool,
) -> tuple[Path, Path]:
    ws_real = Path(os.path.realpath(str(workspace_root)))
    if rel.startswith("@mount/"):
        rest = rel[len("@mount/"):]
        parts = rest.split("/", 1)
        alias = parts[0]
        sub = parts[1] if len(parts) > 1 else ""
        if not sub or ".." in sub.split("/"):
            raise PermissionError(f"Invalid mounted path: {rel!r}")
        for m in extra_mounts:
            if m.alias == alias:
                if require_rw_mount and m.mode != "rw":
                    raise PermissionError(f"Mounted folder `{alias}` is currently read-only.")
                mroot = Path(os.path.realpath(str(m.path)))
                return mroot / sub, mroot
        raise PermissionError(f"Mounted folder `{alias}` is no longer attached.")
    if rel.startswith("/") or ".." in rel.split("/"):
        raise PermissionError(f"Invalid snapshot path: {rel!r}")
    return ws_real / rel, ws_real


def _assert_safe_rollback_target(raw_target: Path, owning_root: Path, rel: str) -> Path:
    cur = raw_target
    while True:
        if cur.exists() or cur.is_symlink():
            st = os.lstat(cur)
            if os.path.islink(cur):
                raise PermissionError(f"Refusing rollback through symlink: {rel!r}")
            if cur == raw_target and os.path.isfile(cur) and st.st_nlink > 1:
                raise PermissionError(f"Refusing rollback on hardlinked file: {rel!r}")
        if cur == owning_root or cur.parent == cur:
            break
        cur = cur.parent
    resolved = Path(os.path.realpath(str(raw_target)))
    if not _is_within_casefold(resolved, owning_root):
        raise PermissionError(f"Rollback target escapes allowed root: {rel!r}")
    blocked, reason = is_hard_blocked_path(resolved)
    if blocked:
        raise PermissionError(reason)
    rel_parts = [seg.lower() for seg in resolved.relative_to(owning_root).parts]
    base = rel_parts[-1] if rel_parts else ""
    if any(seg in _IMMUTABLE_DIRS for seg in rel_parts) or base in _IMMUTABLE_FILES or base.startswith(".env"):
        raise PermissionError(f"Protected file cannot be modified by rollback: {rel!r}")
    return resolved


def load_turn_diff(
    thread_dir: Path,
    turn_id: int,
    workspace_root: Path,
    *,
    thread_id: str = "main",
    extra_mounts: tuple[ExtraMount, ...] = (),
) -> dict[str, Any]:
    """Compute unified diffs for all files recorded in a turn's snapshot manifest (works in non-git dirs)."""
    turn_dir = thread_dir / "snapshots" / f"turn_{int(turn_id)}"
    manifest_path = turn_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"No file changes recorded for turn {turn_id}.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    before_dir = turn_dir / "before"
    files_out: list[dict[str, Any]] = []
    summary = summarize_turn_manifest(manifest)

    for entry in manifest.get("files", []):
        rel = str(entry.get("path") or "")
        existed = bool(entry.get("existed_before", False))
        blob_name = str(entry.get("before_blob") or "")
        before_text = ""
        if existed and blob_name and "/" not in blob_name and "\\" not in blob_name:
            blob_p = before_dir / blob_name
            if blob_p.is_file():
                before_text = blob_p.read_bytes()[:_MAX_DIFF_BYTES].decode("utf-8", errors="replace")
        after_text = ""
        try:
            raw_t, owning = _resolve_snapshot_target(rel, workspace_root, extra_mounts, require_rw_mount=False)
            if (
                not raw_t.is_symlink()
                and raw_t.is_file()
                and _is_within_casefold(raw_t, owning)
                and not is_hard_blocked_path(raw_t)[0]
            ):
                after_text = raw_t.read_bytes()[:_MAX_DIFF_BYTES].decode("utf-8", errors="replace")
        except (OSError, PermissionError) as exc:
            logger.debug("Unable to read live file for turn diff (%s): %s", rel, exc)

        diff_txt = "".join(difflib.unified_diff(
            before_text.splitlines(keepends=True),
            after_text.splitlines(keepends=True),
            fromfile=f"a/{rel}" if existed else "/dev/null",
            tofile=f"b/{rel}",
        ))
        if len(diff_txt.encode("utf-8")) > _MAX_DIFF_BYTES:
            diff_txt = diff_txt[:_MAX_DIFF_BYTES] + "\n... [diff truncated]\n"
        files_out.append({
            "path": rel,
            "status": str(entry.get("status") or "modified"),
            "added": int(entry.get("added", 0)),
            "removed": int(entry.get("removed", 0)),
            "rolled_back": bool(entry.get("rolled_back", False)),
            "diff": diff_txt,
        })
    return {**summary, "thread_id": thread_id, "files": files_out}


def rollback_turn_changes(
    thread_dir: Path,
    turn_id: int,
    workspace_root: Path,
    *,
    paths: list[str] | None = None,
    force: bool = False,
    extra_mounts: tuple[ExtraMount, ...] = (),
) -> dict[str, Any]:
    """Atomically pre-validate OCC + hard-blocks for all targets, then restore or delete turn files."""
    turn_dir = thread_dir / "snapshots" / f"turn_{int(turn_id)}"
    manifest_path = turn_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"No rollback snapshot found for turn {turn_id}.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = manifest.get("files") if isinstance(manifest.get("files"), list) else []
    wanted = {str(p).strip() for p in (paths or []) if str(p).strip()}
    if wanted:
        matched = [e for e in entries if str(e.get("path")) in wanted]
        if not matched:
            raise ValueError("No matching files found in this turn snapshot.")
        selected = [e for e in matched if force or not bool(e.get("rolled_back", False))]
    else:
        selected = [e for e in entries if force or not bool(e.get("rolled_back", False))]
    if not selected:
        return {
            "turn_id": int(turn_id),
            "restored": [],
            "deleted": [],
            "turn_changes": summarize_turn_manifest(manifest),
        }

    before_dir = turn_dir / "before"
    plan: list[tuple[dict[str, Any], Path, bytes | None]] = []
    conflicts: list[dict[str, str]] = []

    # Phase 1: Pre-validate ALL target paths and sha256 OCC BEFORE touching disk.
    for entry in selected:
        rel = str(entry.get("path") or "")
        raw_t, owning = _resolve_snapshot_target(rel, workspace_root, extra_mounts, require_rw_mount=True)
        resolved = _assert_safe_rollback_target(raw_t, owning, rel)
        expected_after = str(entry.get("after_sha256") or "")
        cur_sha = _sha256_file(resolved)
        if not force and expected_after and cur_sha != expected_after:
            conflicts.append({
                "path": rel,
                "reason": f"File was modified or deleted on disk after turn {turn_id}.",
            })
            continue
        blob_bytes: bytes | None = None
        if bool(entry.get("existed_before", False)):
            blob_name = str(entry.get("before_blob") or "")
            if not blob_name or "/" in blob_name or "\\" in blob_name:
                raise RuntimeError(f"Snapshot blob missing for {rel!r}.")
            blob_p = before_dir / blob_name
            if not blob_p.is_file():
                raise FileNotFoundError(f"Snapshot blob missing on disk for {rel!r}.")
            blob_bytes = blob_p.read_bytes()
        plan.append((entry, resolved, blob_bytes))

    if conflicts:
        raise RollbackConflictError(conflicts)

    # Phase 2: Apply validated restorations/deletions.
    restored: list[str] = []
    deleted: list[str] = []
    for entry, target_path, blob_bytes in plan:
        rel = str(entry.get("path") or "")
        if bool(entry.get("existed_before", False)) and blob_bytes is not None:
            _atomic_write_bytes(target_path, blob_bytes)
            restored.append(rel)
        else:
            if target_path.exists():
                target_path.unlink()
            deleted.append(rel)
        entry["rolled_back"] = True

    _atomic_write_bytes(manifest_path, (json.dumps(manifest, indent=2) + "\n").encode("utf-8"), mode=0o600)
    return {
        "turn_id": int(turn_id),
        "restored": restored,
        "deleted": deleted,
        "turn_changes": summarize_turn_manifest(manifest),
    }
