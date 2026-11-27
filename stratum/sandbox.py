"""Native OS subprocess confinement for `run_command` and `run_tests`.

Supports:
  - macOS Seatbelt (`sandbox-exec` with last-matching-rule-wins profile ordering)
  - Linux Bubblewrap (`bwrap` with `--ro-bind / /`, `--unshare-net`, and `--tmpfs` masks)
  - Honest fallback (`app_only`) when neither kernel wrapper is present
"""
from __future__ import annotations

import logging
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from stratum.proc_guard import OwnedPgidRegistry, run_managed_subprocess
from stratum.workspaces import ExtraMount, hard_blocked_subpaths_for_sandbox

logger = logging.getLogger(__name__)

SANDBOX_LABELS: dict[str, str] = {
    "os_seatbelt": "OS sandbox: Seatbelt",
    "os_bwrap": "OS sandbox: Bubblewrap",
    "app_only": "App-layer jail",
}


def detect_sandbox_mode() -> tuple[str, str]:
    """Detect available OS subprocess confinement backend (`os_seatbelt | os_bwrap | app_only`)."""
    if sys.platform == "darwin" and shutil.which("sandbox-exec"):
        return "os_seatbelt", SANDBOX_LABELS["os_seatbelt"]
    if sys.platform.startswith("linux") and shutil.which("bwrap"):
        return "os_bwrap", SANDBOX_LABELS["os_bwrap"]
    return "app_only", SANDBOX_LABELS["app_only"]


def _canonical_safe_path(path: Path | str) -> str:
    real = os.path.realpath(str(Path(path).expanduser()))
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in real):
        raise ValueError("Sandbox path contains control characters.")
    return real


def _escape_sb_str(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def _safe_path_kind(path: Path) -> str:
    """Return `'file'`, `'dir'`, or `'other'` without crashing on macOS TCC `PermissionError`."""
    try:
        st = os.stat(path)
    except OSError as exc:
        logger.debug("Hard-block path stat inaccessible or missing (%s): %s", path.name, exc)
        return "other"
    if stat.S_ISREG(st.st_mode):
        return "file"
    if stat.S_ISDIR(st.st_mode):
        return "dir"
    return "other"


def build_seatbelt_profile(
    *,
    workspace_root: Path | str,
    tmpdir: Path | str,
    extra_mounts: list[ExtraMount] | tuple[ExtraMount, ...] = (),
    allow_workspace_write: bool = True,
    allow_network: bool = False,
    config_dir: Path | None = None,
    state_base_dir: Path | None = None,
    extra_hard_blocks: tuple[Path, ...] = (),
) -> str:
    """Compile a macOS Seatbelt `.sb` profile (note: Seatbelt evaluates last-matching-rule-wins)."""
    ws_real = _canonical_safe_path(workspace_root)
    tmp_real = _canonical_safe_path(tmpdir)
    hard_blocks = hard_blocked_subpaths_for_sandbox(
        config_dir=config_dir,
        state_base_dir=state_base_dir,
        extra_hard_blocks=extra_hard_blocks,
    )

    lines: list[str] = [
        "(version 1)",
        "(deny default)",
        "(allow process-exec process-fork signal sysctl-read mach-lookup ipc-posix-shm)",
        "(allow file-read*)",
    ]
    # Deny reads on Permanent Hard-Blocks AFTER `(allow file-read*)` (last rule wins).
    for hb in hard_blocks:
        hb_real = _canonical_safe_path(hb)
        if ws_real == hb_real or ws_real.startswith(hb_real + os.sep):
            continue
        hb_str = _escape_sb_str(hb_real)
        op = "literal" if _safe_path_kind(hb) == "file" else "subpath"
        lines.append(f'(deny file-read* ({op} "{hb_str}"))')

    # Allow writes strictly to null/tty, isolated per-run TMPDIR, workspace (if writable), and rw mounts.
    lines.append('(allow file-write* (literal "/dev/null") (literal "/dev/tty") (literal "/dev/dtracehelper"))')
    lines.append(f'(allow file-write* (subpath "{_escape_sb_str(tmp_real)}"))')
    writable_roots: list[str] = []
    if allow_workspace_write:
        lines.append(f'(allow file-write* (subpath "{_escape_sb_str(ws_real)}"))')
        writable_roots.append(ws_real)
    for mount in extra_mounts:
        if mount.mode == "rw":
            m_str = _canonical_safe_path(mount.path)
            lines.append(f'(allow file-write* (subpath "{_escape_sb_str(m_str)}"))')
            writable_roots.append(m_str)

    # Re-deny writes on protected metadata dirs and root permissions.json across workspace AND all rw mounts.
    for root_dir in writable_roots:
        for meta_sub in (".git", ".stratum", ".stack-harness", ".thread_state"):
            meta_path = _escape_sb_str(os.path.join(root_dir, meta_sub))
            lines.append(f'(deny file-write* (subpath "{meta_path}"))')
        perm_path = _escape_sb_str(os.path.join(root_dir, "permissions.json"))
        lines.append(f'(deny file-write* (literal "{perm_path}"))')
    for hb in hard_blocks:
        hb_real = _canonical_safe_path(hb)
        if ws_real == hb_real or ws_real.startswith(hb_real + os.sep):
            continue
        hb_str = _escape_sb_str(hb_real)
        op = "literal" if _safe_path_kind(hb) == "file" else "subpath"
        lines.append(f'(deny file-write* ({op} "{hb_str}"))')

    if allow_network:
        lines.append("(allow network*)")
    return "\n".join(lines) + "\n"


def build_bwrap_argv(
    target_argv: list[str],
    *,
    workspace_root: Path | str,
    cwd: Path | str,
    tmpdir: Path | str,
    extra_mounts: list[ExtraMount] | tuple[ExtraMount, ...] = (),
    allow_workspace_write: bool = True,
    allow_network: bool = False,
    config_dir: Path | None = None,
    state_base_dir: Path | None = None,
    extra_hard_blocks: tuple[Path, ...] = (),
) -> list[str]:
    """Build a Linux `bwrap` command line enforcing filesystem and network confinement."""
    ws_real = _canonical_safe_path(workspace_root)
    cwd_real = _canonical_safe_path(cwd)
    tmp_real = _canonical_safe_path(tmpdir)
    cmd: list[str] = [
        "bwrap", "--die-with-parent", "--new-session",
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--bind", tmp_real, "/tmp",
    ]
    if not allow_network:
        cmd.append("--unshare-net")
    writable_roots: list[str] = []
    if allow_workspace_write:
        cmd.extend(["--bind", ws_real, ws_real])
        writable_roots.append(ws_real)
    for mount in extra_mounts:
        if mount.mode == "rw":
            m_real = _canonical_safe_path(mount.path)
            cmd.extend(["--bind", m_real, m_real])
            writable_roots.append(m_real)

    # Keep protected metadata dirs and root permissions.json read-only inside bwrap across workspace and all rw mounts.
    for root_dir in writable_roots:
        for meta_sub in (".git", ".stratum", ".stack-harness", ".thread_state"):
            meta_path = Path(root_dir) / meta_sub
            if meta_path.is_dir():
                m_str = _canonical_safe_path(meta_path)
                cmd.extend(["--ro-bind", m_str, m_str])
        perm_file = Path(root_dir) / "permissions.json"
        if perm_file.is_file():
            p_str = _canonical_safe_path(perm_file)
            cmd.extend(["--ro-bind", p_str, p_str])

    # Mask existing credential and harness directories/files from reads and writes.
    for hb in hard_blocked_subpaths_for_sandbox(
        config_dir=config_dir, state_base_dir=state_base_dir, extra_hard_blocks=extra_hard_blocks,
    ):
        hb_real = _canonical_safe_path(hb)
        if ws_real == hb_real or ws_real.startswith(hb_real + os.sep):
            continue
        kind = _safe_path_kind(hb)
        if kind == "dir":
            cmd.extend(["--tmpfs", hb_real])
        elif kind == "file":
            cmd.extend(["--ro-bind", "/dev/null", hb_real])

    cmd.extend(["--chdir", cwd_real, "--", *target_argv])
    return cmd


def _run_seatbelt_proc(
    target_argv: list[str],
    *,
    profile_text: str,
    cwd_real: str,
    env: dict[str, str],
    timeout_s: int,
    cancel_token: Any = None,
    pgid_registry: OwnedPgidRegistry | None = None,
) -> subprocess.CompletedProcess[str]:
    with tempfile.NamedTemporaryFile("w", prefix="sh_sbx_", suffix=".sb", delete=False, encoding="utf-8") as fh:
        fh.write(profile_text)
        sb_path = fh.name
    try:
        return run_managed_subprocess(
            ["sandbox-exec", "-f", sb_path, *target_argv],
            cwd=cwd_real,
            env=env,
            timeout_s=timeout_s,
            cancel_token=cancel_token,
            pgid_registry=pgid_registry,
            label="seatbelt_cmd",
        )
    finally:
        try:
            os.unlink(sb_path)
        except OSError as exc:
            logger.debug("Failed removing temp seatbelt profile: %s", exc)


def run_sandboxed_subprocess(
    command_or_argv: str | list[str],
    *,
    workspace_root: Path | str,
    cwd: Path | str,
    env: dict[str, str],
    timeout_s: int,
    use_shell: bool = False,
    extra_mounts: list[ExtraMount] | tuple[ExtraMount, ...] = (),
    allow_workspace_write: bool = True,
    allow_network: bool = False,
    config_dir: Path | None = None,
    state_base_dir: Path | None = None,
    extra_hard_blocks: tuple[Path, ...] = (),
    force_mode: str | None = None,
    cancel_token: Any = None,
    pgid_registry: OwnedPgidRegistry | None = None,
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Run a command inside native OS confinement when available, returning `(proc, mode_used)`."""
    mode = force_mode or detect_sandbox_mode()[0]
    ws_real = _canonical_safe_path(workspace_root)
    cwd_real = _canonical_safe_path(cwd)
    target_argv = ["/bin/sh", "-c", str(command_or_argv)] if use_shell else [str(x) for x in command_or_argv]

    with tempfile.TemporaryDirectory(prefix="sh_sbx_") as run_tmp:
        tmp_real = _canonical_safe_path(run_tmp)
        isolated_env = {**env, "TMPDIR": tmp_real, "TEMP": tmp_real, "TMP": tmp_real}
        if mode == "os_seatbelt" and shutil.which("sandbox-exec"):
            profile = build_seatbelt_profile(
                workspace_root=ws_real, tmpdir=tmp_real, extra_mounts=extra_mounts,
                allow_workspace_write=allow_workspace_write, allow_network=allow_network,
                config_dir=config_dir, state_base_dir=state_base_dir,
                extra_hard_blocks=extra_hard_blocks,
            )
            return _run_seatbelt_proc(
                target_argv, profile_text=profile, cwd_real=cwd_real, env=isolated_env,
                timeout_s=timeout_s, cancel_token=cancel_token, pgid_registry=pgid_registry,
            ), "os_seatbelt"

        if mode == "os_bwrap" and shutil.which("bwrap"):
            bwrap_argv = build_bwrap_argv(
                target_argv, workspace_root=ws_real, cwd=cwd_real, tmpdir=tmp_real,
                extra_mounts=extra_mounts, allow_workspace_write=allow_workspace_write,
                allow_network=allow_network, config_dir=config_dir, state_base_dir=state_base_dir,
                extra_hard_blocks=extra_hard_blocks,
            )
            bwrap_env = {**env, "TMPDIR": "/tmp", "TEMP": "/tmp", "TMP": "/tmp"}
            proc = run_managed_subprocess(
                bwrap_argv, cwd=cwd_real, env=bwrap_env, timeout_s=timeout_s,
                cancel_token=cancel_token, pgid_registry=pgid_registry, label="bwrap_cmd",
            )
            return proc, "os_bwrap"

        proc = run_managed_subprocess(
            target_argv, cwd=cwd_real, env=isolated_env, timeout_s=timeout_s,
            cancel_token=cancel_token, pgid_registry=pgid_registry, label="app_cmd",
        )
        return proc, "app_only"


__all__ = [
    "SANDBOX_LABELS",
    "build_bwrap_argv",
    "build_seatbelt_profile",
    "detect_sandbox_mode",
    "run_sandboxed_subprocess",
]
