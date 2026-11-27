"""Process-group (`setpgid`) execution, cancel-aware teardown, and crash orphan PGID reaper."""
from __future__ import annotations

import json
import logging
import os
import signal
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def _pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError as exc:
        logger.debug("pid %s no longer exists: %s", pid, exc)
        return False
    except PermissionError:
        return True
    except OSError as exc:
        logger.debug("Ignoring pid_alive check error for pid %s: %s", pid, exc)
        return False


def _pgid_alive(pgid: int) -> bool:
    if os.name != "posix" or pgid <= 1:
        return False
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError as exc:
        logger.debug("pgid %s no longer exists: %s", pgid, exc)
        return False
    except PermissionError:
        return True
    except OSError as exc:
        logger.debug("Ignoring pgid_alive check error for pgid %s: %s", pgid, exc)
        return False


def kill_process_group(pgid: int, *, grace_s: float = 0.35) -> bool:
    """Terminate an owned POSIX process group cleanly (SIGTERM -> grace -> SIGKILL)."""
    if os.name != "posix" or pgid <= 1:
        return False
    try:
        own_pgid = os.getpgrp()
    except OSError as exc:
        logger.debug("Could not read own pgid: %s", exc)
        own_pgid = -1
    if pgid == own_pgid:
        return False
    try:
        os.killpg(pgid, signal.SIGTERM)
    except ProcessLookupError as exc:
        logger.debug("pgid %s exited before SIGTERM: %s", pgid, exc)
        return False
    except OSError as exc:
        logger.debug("SIGTERM failed for pgid %s: %s", pgid, exc)
        return False

    deadline = time.monotonic() + max(0.05, float(grace_s))
    while time.monotonic() < deadline:
        if not _pgid_alive(pgid):
            return True
        time.sleep(0.02)

    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError as exc:
        logger.debug("pgid %s exited before SIGKILL: %s", pgid, exc)
        return True
    except OSError as exc:
        logger.debug("SIGKILL failed for pgid %s: %s", pgid, exc)
    return True


def terminate_popen_group(proc: subprocess.Popen[Any], *, grace_s: float = 0.35) -> None:
    """Tear down a Popen process and its entire child process group cleanly."""
    if proc.poll() is not None:
        return
    if os.name == "posix":
        try:
            pgid = os.getpgid(proc.pid)
        except ProcessLookupError as exc:
            logger.debug("pid %s exited before getpgid: %s", proc.pid, exc)
            return
        except OSError as exc:
            logger.debug("getpgid failed for pid %s: %s", proc.pid, exc)
            pgid = proc.pid
        kill_process_group(pgid, grace_s=grace_s)
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired as exc:
            logger.debug("Process %s lingered after SIGKILL: %s", proc.pid, exc)
        return
    try:
        proc.terminate()
        proc.wait(timeout=grace_s)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=0.5)
    except OSError as exc:
        logger.debug("Windows process terminate error for %s: %s", proc.pid, exc)


class OwnedPgidRegistry:
    """Persistent `state_dir/owned_pgids.json` ledger for crash-safe orphan process-group reaping."""

    def __init__(self, state_dir: Path | str) -> None:
        self.path = Path(state_dir) / "owned_pgids.json"
        self._lock = threading.Lock()

    def _read_unlocked(self) -> list[dict[str, Any]]:
        if not self.path.is_file() or self.path.is_symlink():
            return []
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.debug("Ignoring unreadable owned_pgids.json: %s", exc)
            return []
        return [r for r in raw if isinstance(r, dict)] if isinstance(raw, list) else []

    def _write_unlocked(self, records: list[dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".owned_pgids.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
        data = (json.dumps(records, indent=2) + "\n").encode("utf-8")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)

    def register(self, pgid: int, *, pid: int, label: str = "subprocess") -> None:
        if pgid <= 1:
            return
        with self._lock:
            recs = [r for r in self._read_unlocked() if int(r.get("pgid") or 0) != int(pgid)]
            recs.append({
                "pgid": int(pgid),
                "pid": int(pid),
                "owner_pid": int(os.getpid()),
                "label": str(label)[:80],
                "started_at": round(time.time(), 3),
            })
            self._write_unlocked(recs)

    def unregister(self, pgid: int) -> None:
        if pgid <= 1:
            return
        with self._lock:
            recs = self._read_unlocked()
            kept = [r for r in recs if int(r.get("pgid") or 0) != int(pgid)]
            if len(kept) != len(recs):
                self._write_unlocked(kept)

    def reap_orphaned_pgids(self) -> list[int]:
        """Reap any persisted PGIDs whose owner server PID is no longer alive."""
        reaped: list[int] = []
        with self._lock:
            recs = self._read_unlocked()
            kept: list[dict[str, Any]] = []
            for rec in recs:
                pgid = int(rec.get("pgid") or 0)
                owner_pid = int(rec.get("owner_pid") or 0)
                if pgid <= 1 or not _pgid_alive(pgid):
                    continue
                if owner_pid and owner_pid != os.getpid() and _pid_alive(owner_pid):
                    kept.append(rec)
                    continue
                if kill_process_group(pgid, grace_s=0.25):
                    reaped.append(pgid)
            if len(kept) != len(recs):
                self._write_unlocked(kept)
        return reaped


def _drain_pipe(pipe: Any, chunks: list[str]) -> None:
    if pipe is None:
        return
    try:
        while True:
            data = pipe.read(8192)
            if not data:
                break
            chunks.append(data)
    except OSError as exc:
        logger.debug("Subprocess pipe read closed: %s", exc)
    finally:
        try:
            pipe.close()
        except OSError as exc:
            logger.debug("Subprocess pipe close error: %s", exc)


def run_managed_subprocess(
    argv: list[str],
    *,
    cwd: Path | str,
    env: dict[str, str] | None = None,
    timeout_s: float = 60.0,
    cancel_token: Any = None,
    pgid_registry: OwnedPgidRegistry | None = None,
    label: str = "cmd",
) -> subprocess.CompletedProcess[str]:
    """Run a subprocess in its own process group with concurrent pipe drain and cancel teardown."""
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=(os.name == "posix"),
    )
    pgid = proc.pid
    if os.name == "posix":
        try:
            pgid = os.getpgid(proc.pid)
        except OSError as exc:
            logger.debug("Fallback pgid=pid for %s: %s", proc.pid, exc)
            pgid = proc.pid
    if pgid_registry is not None:
        pgid_registry.register(pgid, pid=proc.pid, label=label)

    out_chunks: list[str] = []
    err_chunks: list[str] = []
    t_out = threading.Thread(target=_drain_pipe, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain_pipe, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    def _collect_pipes(wait_s: float = 1.0) -> tuple[str, str]:
        t_out.join(timeout=wait_s)
        t_err.join(timeout=wait_s)
        return "".join(out_chunks), "".join(err_chunks)

    deadline = time.monotonic() + max(0.5, float(timeout_s))
    try:
        while proc.poll() is None:
            if cancel_token is not None and cancel_token.is_cancelled():
                terminate_popen_group(proc)
                out, err = _collect_pipes(1.0)
                return subprocess.CompletedProcess(
                    argv, 130, out, f"{err}\nCANCELLED_BY_USER: Process group terminated.".strip(),
                )
            if time.monotonic() >= deadline:
                terminate_popen_group(proc)
                out, err = _collect_pipes(1.0)
                raise subprocess.TimeoutExpired(argv, timeout_s, output=out, stderr=err)
            time.sleep(0.03)
        out, err = _collect_pipes(2.0)
        return subprocess.CompletedProcess(argv, int(proc.returncode or 0), out, err)
    finally:
        if proc.poll() is None:
            terminate_popen_group(proc)
        t_out.join(timeout=0.5)
        t_err.join(timeout=0.5)
        if pgid_registry is not None:
            pgid_registry.unregister(pgid)


__all__ = [
    "OwnedPgidRegistry",
    "kill_process_group",
    "run_managed_subprocess",
    "terminate_popen_group",
]
