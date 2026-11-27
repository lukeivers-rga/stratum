"""Async ApprovalGate, SessionPermissionStore, and WorkspaceLeaseManager."""
from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from stratum.command_classifier import (
    BANNED_SESSION_INTERPRETERS,
    PATTERN_METACHARS,
    SAFE_PYTHON_MODULES,
    SENSITIVE_PATH_HINTS,
    SHELL_HAZARD_TOKENS,
    TAINT_ESCALATED_TEST_CMDS,
    TIER0_EXACT_CMDS,
    TIER0_GIT_SUBCMDS,
    TIER1_GIT_SUBCMDS,
    TIER1_MUTATING_CMDS,
    TIER2_GIT_SUBCMDS,
    TIER2_NETWORK_OR_DESTRUCTIVE,
    TIER3_EXECUTABLES,
    CommandClassification,
    CommandRiskClassifier,
    McpToolClassification,
    classify_mcp_tool,
    compute_command_capability_badges,
    compute_file_sha256,
)
from stratum.contracts import (
    ApprovalDecision,
    ApprovalRequest,
    CancellationToken,
    TrustTier,
    now_iso_utc,
)

logger = logging.getLogger(__name__)

def _normalize_pattern(pattern: str) -> str:
    cleaned = " ".join((pattern or "").strip().split())
    if not cleaned:
        raise ValueError("Allowlist pattern must not be empty.")
    if any(ch in cleaned for ch in PATTERN_METACHARS):
        raise ValueError("Allowlist pattern must not contain shell metacharacters.")
    parts = cleaned.split()
    first = Path(parts[0]).name.lower()
    if first in BANNED_SESSION_INTERPRETERS:
        raise ValueError(f"Broad interpreter session allowlist `{first}` is forbidden; use single-use approval.")
    if first == "npm" and len(parts) >= 2 and parts[1].lower() == "run":
        raise ValueError("Broad `npm run` session allowlist is forbidden; use single-use approval.")
    return cleaned


class SessionPermissionStore:
    """Thread-safe session allowlist for safe Tier-1 command prefix patterns."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._patterns: list[str] = []

    def add_pattern(self, pattern: str) -> str:
        norm = _normalize_pattern(pattern)
        with self._lock:
            if norm not in self._patterns:
                self._patterns.append(norm)
        return norm

    def matches(self, argv: tuple[str, ...] | list[str]) -> str | None:
        if not argv:
            return None
        cmd_norm = " ".join(argv)
        with self._lock:
            patterns = list(self._patterns)
        for pat in patterns:
            if pat.endswith(" *"):
                prefix = pat[:-2]
                if cmd_norm == prefix or cmd_norm.startswith(prefix + " "):
                    return pat
            elif cmd_norm == pat:
                return pat
        return None

    def revoke(self, pattern: str) -> bool:
        with self._lock:
            if pattern in self._patterns:
                self._patterns.remove(pattern)
                return True
            return False

    def clear(self) -> None:
        with self._lock:
            self._patterns.clear()

    def list_patterns(self) -> list[str]:
        with self._lock:
            return list(self._patterns)


@dataclass
class _PendingApprovalEntry:
    request: ApprovalRequest
    event: threading.Event
    decision: ApprovalDecision | None = None


class ApprovalGate:
    """Async thread-safe approval gate connecting worker tool calls to SSE/CLI decisions."""

    def __init__(
        self,
        *,
        permissions: SessionPermissionStore | None = None,
        auto_deny_headless: bool = False,
        interactive_prompt_fn: Callable[[ApprovalRequest], ApprovalDecision] | None = None,
    ) -> None:
        self.permissions = permissions or SessionPermissionStore()
        self.auto_deny_headless = auto_deny_headless
        self._interactive_prompt_fn = interactive_prompt_fn
        self._lock = threading.Lock()
        self._pending: dict[str, _PendingApprovalEntry] = {}

    def request_approval(
        self,
        req: ApprovalRequest,
        *,
        argv: tuple[str, ...] = (),
        on_event: Callable[[dict[str, Any]], None] | None = None,
        cancel_token: CancellationToken | None = None,
        timeout_s: float = 300.0,
    ) -> ApprovalDecision:
        tainted_external = int(req.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED)
        if req.risk_tier == 1 and argv and not tainted_external and req.allow_session_pattern_enabled:
            matched = self.permissions.matches(argv)
            if matched is not None:
                return ApprovalDecision(decision="allow_once", note=f"Matched session pattern: {matched}", pattern=matched)

        if self._interactive_prompt_fn is not None:
            dec = self._interactive_prompt_fn(req)
            if dec.decision == "allow_session_pattern" and req.risk_tier == 1 and not tainted_external and req.allow_session_pattern_enabled:
                pat = dec.pattern or req.suggested_pattern
                if pat:
                    self.permissions.add_pattern(pat)
            return dec

        if self.auto_deny_headless:
            return ApprovalDecision(decision="deny", note="Headless non-interactive mode declined gated action.")

        entry = _PendingApprovalEntry(request=req, event=threading.Event())
        with self._lock:
            self._pending[req.approval_id] = entry

        if on_event is not None:
            on_event({"type": "approval_required", **req.to_dict()})

        deadline = time.monotonic() + max(0.5, float(timeout_s))
        try:
            while time.monotonic() < deadline:
                if cancel_token is not None and cancel_token.is_cancelled():
                    return ApprovalDecision(decision="deny", note="Cancelled while awaiting approval.")
                if entry.event.wait(timeout=0.05):
                    decision = entry.decision or ApprovalDecision(decision="deny", note="No decision recorded.")
                    if on_event is not None:
                        safe_note = "[redacted]" if req.tool.startswith("mcp_elicitation:") else decision.note
                        on_event({
                            "type": "approval_resolved",
                            "approval_id": req.approval_id,
                            "run_id": req.run_id,
                            "node_id": req.node_id,
                            "decision": decision.decision,
                            "note": safe_note,
                        })
                    return decision
            timeout_dec = ApprovalDecision(
                decision="deny",
                note="Approval request timed out without a response.",
                timed_out=True,
            )
            if on_event is not None:
                on_event({
                    "type": "approval_resolved",
                    "approval_id": req.approval_id,
                    "run_id": req.run_id,
                    "node_id": req.node_id,
                    "decision": "timeout",
                    "timed_out": True,
                    "note": timeout_dec.note,
                })
            return timeout_dec
        finally:
            with self._lock:
                self._pending.pop(req.approval_id, None)

    def resolve(self, approval_id: str, decision: ApprovalDecision) -> bool:
        with self._lock:
            entry = self._pending.get(approval_id)
            if entry is None:
                return False
            req = entry.request
            if decision.approval_nonce and req.approval_nonce and decision.approval_nonce != req.approval_nonce:
                raise ValueError("Approval cryptographic nonce mismatch.")
            if decision.decision == "allow_session_pattern":
                if int(req.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED) or not req.allow_session_pattern_enabled:
                    raise ValueError("Session pattern allowlisting is disabled while external data is in context.")
                if req.risk_tier != 1:
                    raise ValueError("Session pattern allowlisting is permitted for Tier 1 commands only.")
                pat = decision.pattern or req.suggested_pattern
                if not pat:
                    raise ValueError("No valid session allowlist pattern supplied.")
                norm = self.permissions.add_pattern(pat)
                entry.decision = ApprovalDecision(decision="allow_session_pattern", note=decision.note, pattern=norm)
            else:
                entry.decision = decision
            entry.event.set()
            return True

    def list_pending(self) -> list[dict[str, Any]]:
        with self._lock:
            return [e.request.to_dict() for e in self._pending.values()]


def append_command_audit(audit_path: Path, record: dict[str, Any]) -> None:
    """Append a structured command execution audit record to `command_audit.jsonl`."""
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"timestamp": now_iso_utc(), **record}
    with audit_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


class WorkspaceLeaseManager:
    """Multi-reader / single-writer path lease and execution lease coordinator.

    Guarantees safe concurrent execution inside one workspace:
      - Unlimited parallel read-only tools (`read_file`, `list_files`, `grep`, `web_search`).
      - Exclusive per-path write leases + `sha256` OCC verification before writes.
      - Exclusive workspace exec lease for mutating commands and test suites.
    """

    def __init__(self) -> None:
        self._cond = threading.Condition(threading.Lock())
        self._write_leases: dict[str, dict[str, str]] = {}
        self._exec_holder: dict[str, str] | None = None

    def acquire_write_lease(
        self,
        rel_path: str,
        *,
        node_id: str,
        node_title: str = "",
        timeout_s: float = 2.0,
    ) -> tuple[bool, dict[str, str] | None]:
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        with self._cond:
            while True:
                holder = self._write_leases.get(rel_path)
                if holder is None or holder["node_id"] == node_id:
                    self._write_leases[rel_path] = {
                        "node_id": node_id,
                        "node_title": node_title or node_id,
                        "acquired_at": now_iso_utc(),
                    }
                    return True, None
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False, dict(holder)
                self._cond.wait(timeout=min(0.05, remaining))

    def release_write_lease(self, rel_path: str, *, node_id: str) -> None:
        with self._cond:
            holder = self._write_leases.get(rel_path)
            if holder is not None and holder["node_id"] == node_id:
                del self._write_leases[rel_path]
                self._cond.notify_all()

    def verify_occ(self, file_path: Path, *, expected_sha256: str | None) -> tuple[bool, str]:
        """Verify disk sha256 matches last read snapshot before writing."""
        current = compute_file_sha256(file_path)
        if expected_sha256 and current and expected_sha256 != current:
            return False, current
        return True, current

    def acquire_exec_lease(
        self,
        *,
        node_id: str,
        node_title: str = "",
        timeout_s: float = 5.0,
    ) -> tuple[bool, dict[str, str] | None]:
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        with self._cond:
            while True:
                if self._exec_holder is None or self._exec_holder["node_id"] == node_id:
                    self._exec_holder = {
                        "node_id": node_id,
                        "node_title": node_title or node_id,
                        "acquired_at": now_iso_utc(),
                    }
                    return True, None
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False, dict(self._exec_holder)
                self._cond.wait(timeout=min(0.05, remaining))

    def release_exec_lease(self, *, node_id: str) -> None:
        with self._cond:
            if self._exec_holder is not None and self._exec_holder["node_id"] == node_id:
                self._exec_holder = None
                self._cond.notify_all()

    def snapshot_leases(self) -> dict[str, Any]:
        with self._cond:
            return {
                "write_leases": {k: dict(v) for k, v in self._write_leases.items()},
                "exec_lease": dict(self._exec_holder) if self._exec_holder else None,
            }
