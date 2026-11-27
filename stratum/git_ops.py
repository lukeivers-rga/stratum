"""Git-native daily workflows: `.gitignore`-aware walks, safe human git status/diff/branch/commit."""
from __future__ import annotations

import difflib
import fnmatch
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from stratum.contracts import strip_bidi_and_control
from stratum.security import is_within_casefold
from stratum.turn_snapshots import (
    RollbackConflictError,
    _IMMUTABLE_DIRS,
    _IMMUTABLE_FILES,
    _atomic_write_bytes,
    _sha256_bytes,
    _sha256_file,
    commit_turn_snapshot_manifest,
    load_turn_diff,
    rollback_turn_changes,
    summarize_turn_manifest,
)
from stratum.workspaces import ExtraMount, is_hard_blocked_path

logger = logging.getLogger(__name__)
_is_within_casefold = is_within_casefold

_BRANCH_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,120}$")
_MAX_DIFF_BYTES = 64 * 1024
_MAX_UNTRACKED_COUNT_BYTES = 512 * 1024
_MAX_COMMIT_MSG_CHARS = 2000
_SCRUB_ENV_EXACT = frozenset({
    "GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
    "GITHUB_TOKEN", "GH_TOKEN", "STRATUM_CONFIG_DIR", "STRATUM_STATE_DIR",
    "STACK_HARNESS_CONFIG_DIR", "STACK_HARNESS_STATE_DIR",
})

class GitConflictError(RuntimeError):
    """Raised when a git branch switch or commit cannot proceed cleanly without clobbering changes."""


def _git_env(*, readonly: bool) -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if ku in _SCRUB_ENV_EXACT or ku.startswith(("AWS_", "GOOGLE_", "AZURE_", "GCP_", "STRATUM_", "STACK_HARNESS_")):
            continue
        if ku.endswith(("_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_CREDENTIAL")):
            continue
        env[k] = v
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
    if readonly:
        env["GIT_OPTIONAL_LOCKS"] = "0"
    return env


_READONLY_GIT_FLAGS = (
    "-c", "core.fsmonitor=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "diff.external=false",
    "-c", "credential.helper=",
)


def _run_git(
    args: list[str],
    *,
    cwd: Path,
    readonly: bool = True,
    timeout_s: int = 5,
    binary: bool = False,
) -> subprocess.CompletedProcess[Any] | None:
    if not shutil.which("git"):
        return None
    prefix = list(_READONLY_GIT_FLAGS) if readonly else ["-c", "core.fsmonitor=false"]
    try:
        return subprocess.run(
            ["git", *prefix, *args],
            cwd=str(cwd),
            env=_git_env(readonly=readonly),
            capture_output=True,
            text=(not binary),
            timeout=timeout_s,
            check=False,
            start_new_session=(os.name == "posix"),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("git %s failed or timed out: %s", args[:2], exc)
        return None


def _has_ancestor_git_marker(ws: Path) -> bool:
    cur = ws
    while True:
        if (cur / ".git").exists():
            return True
        if cur.parent == cur:
            return False
        cur = cur.parent


def find_git_toplevel(workspace_root: Path | str) -> Path | None:
    """Return canonical git repo toplevel if `workspace_root` is inside a git worktree, else None."""
    ws = Path(os.path.realpath(str(workspace_root)))
    if not ws.is_dir() or not _has_ancestor_git_marker(ws):
        return None
    proc = _run_git(["rev-parse", "--show-toplevel"], cwd=ws, readonly=True, timeout_s=3)
    if proc is None or proc.returncode != 0:
        return None
    raw = (proc.stdout or "").strip()
    if not raw:
        return None
    top = Path(os.path.realpath(raw))
    return top if _is_within_casefold(ws, top) else None


def _parse_gitignore_file(gitignore_path: Path) -> list[tuple[bool, bool, bool, str]]:
    """Parse `.gitignore` lines into `(negated, dir_only, anchored, pattern)` tuples."""
    rules: list[tuple[bool, bool, bool, str]] = []
    if not gitignore_path.is_file() or gitignore_path.is_symlink():
        return rules
    try:
        lines = gitignore_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as exc:
        logger.debug("Unable to read .gitignore (%s): %s", gitignore_path, exc)
        return rules
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:].strip()
        if not line:
            continue
        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        anchored = line.startswith("/") or ("/" in line)
        line = line.lstrip("/")
        if line:
            rules.append((negated, dir_only, anchored, line))
    return rules


def matches_gitignore_rules(
    rel_posix: str,
    *,
    is_dir: bool,
    rules: list[tuple[bool, bool, bool, str]],
) -> bool:
    """Evaluate parsed `.gitignore` rules (last matching rule wins)."""
    ignored = False
    clean = rel_posix.strip("/")
    base = clean.rsplit("/", 1)[-1]
    parts = clean.split("/")
    for negated, dir_only, anchored, pat in rules:
        if dir_only and not is_dir:
            # Also match files inside an ignored directory segment
            if not any(fnmatch.fnmatch(seg, pat) for seg in parts[:-1]):
                continue
            ignored = not negated
            continue
        if anchored:
            matched = fnmatch.fnmatch(clean, pat) or clean.startswith(pat + "/")
        else:
            matched = fnmatch.fnmatch(base, pat) or fnmatch.fnmatch(clean, pat)
        if matched:
            ignored = not negated
    return ignored


def load_stdlib_gitignore_rules(root_dir: Path | str) -> list[tuple[bool, bool, bool, str]]:
    """Load root `.gitignore` rules for fast stdlib fallback outside git repos."""
    return _parse_gitignore_file(Path(root_dir) / ".gitignore")


def list_git_visible_files(root_dir: Path | str) -> list[str] | None:
    """Return NUL-parsed relative POSIX paths via `git ls-files`, or None outside git repos."""
    root = Path(os.path.realpath(str(root_dir)))
    if not root.is_dir() or not _has_ancestor_git_marker(root):
        return None
    proc = _run_git(
        ["ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "."],
        cwd=root,
        readonly=True,
        timeout_s=5,
        binary=True,
    )
    if proc is None or proc.returncode != 0:
        return None
    raw_bytes: bytes = proc.stdout or b""
    out: list[str] = []
    for chunk in raw_bytes.split(b"\x00"):
        if not chunk:
            continue
        rel = chunk.decode("utf-8", errors="replace").lstrip("./")
        if rel:
            out.append(rel)
    return out


def _current_branch_name(ws: Path) -> str:
    proc = _run_git(["symbolic-ref", "--short", "HEAD"], cwd=ws, readonly=True)
    if proc is not None and proc.returncode == 0 and (proc.stdout or "").strip():
        return (proc.stdout or "").strip()
    proc2 = _run_git(["rev-parse", "--short", "HEAD"], cwd=ws, readonly=True)
    if proc2 is not None and proc2.returncode == 0 and (proc2.stdout or "").strip():
        return f"detached@{(proc2.stdout or '').strip()}"
    return "HEAD"


def _list_local_branches(ws: Path) -> list[str]:
    proc = _run_git(["for-each-ref", "--format=%(refname:short)", "refs/heads"], cwd=ws, readonly=True)
    if proc is None or proc.returncode != 0:
        return []
    return [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]


def _has_head_commit(ws: Path) -> bool:
    proc = _run_git(["rev-parse", "--verify", "HEAD"], cwd=ws, readonly=True)
    return proc is not None and proc.returncode == 0


def _collect_numstat_map(ws: Path, toplevel: Path) -> dict[str, tuple[int, int]]:
    stats: dict[str, tuple[int, int]] = {}
    cmds = [["diff", "--no-ext-diff", "--no-textconv", "--numstat", "-z", "HEAD", "--", "."]] if _has_head_commit(ws) else [
        ["diff", "--no-ext-diff", "--no-textconv", "--numstat", "-z", "--", "."],
        ["diff", "--no-ext-diff", "--no-textconv", "--cached", "--numstat", "-z", "--", "."],
    ]
    for cmd in cmds:
        proc = _run_git(cmd, cwd=ws, readonly=True, binary=True)
        if proc is None or proc.returncode != 0:
            continue
        parts = (proc.stdout or b"").split(b"\x00")
        idx = 0
        while idx < len(parts):
            rec = parts[idx].decode("utf-8", errors="replace")
            idx += 1
            if not rec or "\t" not in rec:
                continue
            cols = rec.split("\t", 2)
            if len(cols) < 3:
                continue
            add_s, del_s, git_rel = cols
            if git_rel == "" and idx + 1 < len(parts):
                idx += 1
                git_rel = parts[idx].decode("utf-8", errors="replace")
                idx += 1
            ws_rel = _git_rel_to_ws_rel(toplevel, ws, git_rel)
            if not ws_rel:
                continue
            a = int(add_s) if add_s.isdigit() else 0
            d = int(del_s) if del_s.isdigit() else 0
            prev_a, prev_d = stats.get(ws_rel, (0, 0))
            stats[ws_rel] = (prev_a + a, prev_d + d)
    return stats


def _git_rel_to_ws_rel(toplevel: Path, ws: Path, git_rel: str) -> str | None:
    if not git_rel:
        return None
    full = Path(os.path.realpath(str(toplevel / git_rel)))
    if not _is_within_casefold(full, ws):
        return None
    blocked, _ = is_hard_blocked_path(full)
    if blocked:
        return None
    rel = full.relative_to(ws).as_posix()
    return rel if rel and rel != "." else None


def _count_file_lines_safe(fp: Path) -> int:
    if not fp.is_file() or fp.is_symlink():
        return 0
    try:
        if fp.stat().st_size > _MAX_UNTRACKED_COUNT_BYTES:
            return 0
        raw = fp.read_bytes()
    except OSError as exc:
        logger.debug("Skipping untracked line count for %s: %s", fp.name, exc)
        return 0
    if b"\x00" in raw[:4096]:
        return 0
    return len(raw.decode("utf-8", errors="replace").splitlines())


def _classify_porcelain_xy(xy: str) -> tuple[str, bool, bool, bool]:
    if xy == "??":
        return "untracked", False, False, True
    x, y = xy[0], xy[1]
    staged = x not in (" ", "?")
    unstaged = y not in (" ", "?")
    if "D" in (x, y):
        return "deleted", staged, unstaged, False
    if "A" in (x, y):
        return "added", staged, unstaged, False
    if "R" in (x, y):
        return "renamed", staged, unstaged, False
    return "modified", staged, unstaged, False


def git_status_snapshot(workspace_root: Path | str) -> dict[str, Any]:
    """Return read-only git status scoped strictly inside `workspace_root` (200-safe for non-git dirs)."""
    ws = Path(os.path.realpath(str(workspace_root)))
    toplevel = find_git_toplevel(ws)
    if toplevel is None:
        return {
            "is_git_repo": False,
            "branch": "",
            "branches": [],
            "clean": True,
            "dirty_count": 0,
            "files": [],
        }
    branch = _current_branch_name(ws)
    branches = _list_local_branches(ws)
    if branch and branch not in branches and not branch.startswith("detached@"):
        branches.insert(0, branch)

    proc = _run_git(["status", "--porcelain=v1", "-z", "-uall", "--", "."], cwd=ws, readonly=True, binary=True)
    numstats = _collect_numstat_map(ws, toplevel)
    files_out: list[dict[str, Any]] = []
    if proc is not None and proc.returncode == 0:
        tokens = (proc.stdout or b"").split(b"\x00")
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            idx += 1
            if len(tok) < 4:
                continue
            entry = tok.decode("utf-8", errors="replace")
            xy = entry[:2]
            git_rel = entry[3:]
            if xy[0] in ("R", "C") or xy[1] in ("R", "C"):
                idx += 1
            ws_rel = _git_rel_to_ws_rel(toplevel, ws, git_rel)
            if not ws_rel:
                continue
            status, staged, unstaged, untracked = _classify_porcelain_xy(xy)
            added, removed = numstats.get(ws_rel, (0, 0))
            if untracked and added == 0:
                added = _count_file_lines_safe(ws / ws_rel)
            files_out.append({
                "path": ws_rel,
                "status": status,
                "staged": staged,
                "unstaged": unstaged,
                "untracked": untracked,
                "added": added,
                "removed": removed,
            })

    return {
        "is_git_repo": True,
        "branch": branch,
        "branches": branches,
        "clean": len(files_out) == 0,
        "dirty_count": len(files_out),
        "files": files_out,
    }


def _validate_ws_rel_path(
    workspace_root: Path,
    raw_rel: str,
    *,
    allow_agent_immutable: bool = False,
) -> tuple[str, Path]:
    cleaned = str(raw_rel or "").strip().replace("\\", "/")
    if not cleaned or cleaned.startswith("-") or cleaned.startswith("/") or ".." in cleaned.split("/"):
        raise ValueError(f"Invalid workspace path: {raw_rel!r}")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Path contains invalid control characters.")
    ws_real = Path(os.path.realpath(str(workspace_root)))
    candidate = ws_real / cleaned
    cur = candidate
    while True:
        if cur.is_symlink():
            link_real = Path(os.path.realpath(str(cur)))
            if not _is_within_casefold(link_real, ws_real):
                raise PermissionError(f"Symlink escapes workspace: {cleaned!r}")
        if cur == ws_real or cur.parent == cur:
            break
        cur = cur.parent
    resolved = Path(os.path.realpath(str(candidate)))
    if not _is_within_casefold(resolved, ws_real):
        raise PermissionError(f"Path escapes workspace: {cleaned!r}")
    blocked, reason = is_hard_blocked_path(resolved)
    if blocked:
        raise PermissionError(reason)
    rel_parts = [seg.lower() for seg in resolved.relative_to(ws_real).parts]
    base = rel_parts[-1] if rel_parts else ""
    if any(seg in _IMMUTABLE_DIRS for seg in rel_parts) or base.startswith(".env"):
        raise PermissionError(f"Protected path is blocked: {cleaned!r}")
    if not allow_agent_immutable and base in _IMMUTABLE_FILES:
        raise PermissionError(f"Protected path is blocked: {cleaned!r}")
    return resolved.relative_to(ws_real).as_posix(), resolved


def _render_untracked_diff(rel: str, fp: Path) -> str:
    if not fp.is_file() or fp.is_symlink():
        return ""
    try:
        raw = fp.read_bytes()[:_MAX_DIFF_BYTES]
    except OSError as exc:
        logger.debug("Unable to read untracked file for diff (%s): %s", rel, exc)
        return ""
    if b"\x00" in raw[:4096]:
        return f"Binary file {rel} added.\n"
    lines = raw.decode("utf-8", errors="replace").splitlines(keepends=True)
    return "".join(difflib.unified_diff([], lines, fromfile="/dev/null", tofile=f"b/{rel}"))


def git_diff_snapshot(workspace_root: Path | str, *, rel_path: str = "") -> dict[str, Any]:
    """Return unified diffs for dirty workspace files (lazily fetched on user click)."""
    ws = Path(os.path.realpath(str(workspace_root)))
    status_info = git_status_snapshot(ws)
    if not status_info["is_git_repo"]:
        return {"is_git_repo": False, "branch": "", "files": []}

    target_rel = ""
    if rel_path.strip():
        target_rel, _ = _validate_ws_rel_path(ws, rel_path, allow_agent_immutable=True)

    has_head = _has_head_commit(ws)
    files_out: list[dict[str, Any]] = []
    for item in status_info["files"]:
        rel = item["path"]
        if target_rel and rel != target_rel:
            continue
        if item["untracked"]:
            diff_txt = _render_untracked_diff(rel, ws / rel)
        else:
            diff_base = ["diff", "--no-ext-diff", "--no-textconv", "--no-color", "--relative"]
            diff_cmd = [*diff_base, "HEAD", "--", rel] if has_head else [*diff_base, "--", rel]
            proc = _run_git(diff_cmd, cwd=ws, readonly=True)
            diff_txt = (proc.stdout or "") if (proc is not None and proc.returncode == 0) else ""
            if not diff_txt and not has_head:
                proc_c = _run_git([*diff_base, "--cached", "--", rel], cwd=ws, readonly=True)
                diff_txt = (proc_c.stdout or "") if (proc_c is not None and proc_c.returncode == 0) else ""
        if len(diff_txt.encode("utf-8")) > _MAX_DIFF_BYTES:
            diff_txt = diff_txt[:_MAX_DIFF_BYTES] + "\n... [diff truncated]\n"
        files_out.append({
            "path": rel,
            "status": item["status"],
            "added": item["added"],
            "removed": item["removed"],
            "diff": diff_txt,
        })
    return {"is_git_repo": True, "branch": status_info["branch"], "files": files_out}


def validate_branch_name(name: str, *, ws: Path) -> str:
    """Validate branch ref name strictly against option injection and git ref rules."""
    cleaned = strip_bidi_and_control(name or "").strip()
    if not cleaned or not _BRANCH_NAME_RE.match(cleaned):
        raise ValueError("Invalid branch name. Use letters, digits, `/`, `.`, `_`, or `-`.")
    if ".." in cleaned or "@{" in cleaned or "//" in cleaned or cleaned.endswith(("/", ".", ".lock")):
        raise ValueError("Invalid git branch ref format.")
    proc = _run_git(["check-ref-format", "--branch", cleaned], cwd=ws, readonly=True)
    if proc is None or proc.returncode != 0:
        raise ValueError(f"Git rejected branch name: {cleaned!r}")
    return cleaned


def git_switch_or_create_branch(workspace_root: Path | str, *, name: str, create: bool = True) -> dict[str, Any]:
    """Safely create or switch a local git branch without `--force` or destructive resets."""
    ws = Path(os.path.realpath(str(workspace_root)))
    if find_git_toplevel(ws) is None:
        raise ValueError("Workspace is not a Git repository.")
    clean_name = validate_branch_name(name, ws=ws)
    cmd = ["-c", "core.hooksPath=/dev/null", "checkout", "-b", clean_name] if create else [
        "-c", "core.hooksPath=/dev/null", "checkout", clean_name,
    ]
    proc = _run_git(cmd, cwd=ws, readonly=False, timeout_s=10)
    if proc is None:
        raise RuntimeError("Git executable is not available.")
    if proc.returncode != 0:
        err = strip_bidi_and_control((proc.stderr or proc.stdout or "Branch switch failed.").strip())[:300]
        if "already exists" in err.lower() or "overwritten" in err.lower() or "commit your changes" in err.lower():
            raise GitConflictError(err)
        raise ValueError(err)
    return {"branch": _current_branch_name(ws), "git": git_status_snapshot(ws)}


def git_commit_paths(workspace_root: Path | str, *, message: str, paths: list[str]) -> dict[str, Any]:
    """Commit ONLY explicitly validated workspace-relative paths using `git commit --only -- <paths>`."""
    ws = Path(os.path.realpath(str(workspace_root)))
    if find_git_toplevel(ws) is None:
        raise ValueError("Workspace is not a Git repository.")
    if not isinstance(paths, list) or not paths:
        raise ValueError("Select at least one file to commit.")
    clean_msg = re.sub(r"\s*\u2014\s*", " - ", strip_bidi_and_control(message or "")).strip()
    if not clean_msg:
        raise ValueError("Commit message must not be empty.")
    if len(clean_msg) > _MAX_COMMIT_MSG_CHARS:
        raise ValueError(f"Commit message exceeds {_MAX_COMMIT_MSG_CHARS} characters.")

    validated_rels: list[str] = []
    for raw_p in paths:
        rel, _abs_p = _validate_ws_rel_path(ws, str(raw_p), allow_agent_immutable=True)
        if rel not in validated_rels:
            validated_rels.append(rel)

    add_proc = _run_git(["add", "--", *validated_rels], cwd=ws, readonly=False, timeout_s=10)
    if add_proc is None:
        raise RuntimeError("Git executable is not available.")
    if add_proc.returncode != 0:
        raise ValueError(strip_bidi_and_control((add_proc.stderr or "Failed staging selected files.").strip())[:300])

    commit_proc = _run_git(["commit", "--only", "-m", clean_msg, "--", *validated_rels], cwd=ws, readonly=False, timeout_s=15)
    if commit_proc is None:
        raise RuntimeError("Git executable is not available.")
    if commit_proc.returncode != 0:
        err = strip_bidi_and_control((commit_proc.stderr or commit_proc.stdout or "Commit failed.").strip())[:300]
        raise ValueError(err)

    sha_proc = _run_git(["rev-parse", "--short", "HEAD"], cwd=ws, readonly=True)
    commit_sha = (sha_proc.stdout or "").strip() if (sha_proc is not None and sha_proc.returncode == 0) else ""
    return {
        "commit_sha": commit_sha,
        "branch": _current_branch_name(ws),
        "committed_paths": validated_rels,
        "git": git_status_snapshot(ws),
    }


__all__ = [
    "GitConflictError",
    "RollbackConflictError",
    "commit_turn_snapshot_manifest",
    "find_git_toplevel",
    "git_commit_paths",
    "git_diff_snapshot",
    "git_status_snapshot",
    "git_switch_or_create_branch",
    "is_within_casefold",
    "list_git_visible_files",
    "load_stdlib_gitignore_rules",
    "load_turn_diff",
    "matches_gitignore_rules",
    "rollback_turn_changes",
    "summarize_turn_manifest",
    "validate_branch_name",
]
