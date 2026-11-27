"""Runtime SSE, steering, approval, timing, review, and execution-plan contracts (leaf module)."""
from __future__ import annotations

import collections
import hashlib
import json
import logging
import queue
import secrets
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import IntEnum
from typing import Any, Literal

logger = logging.getLogger(__name__)


class TrustTier(IntEnum):
    """Monotonic 4-tier provenance & taint hierarchy for StackNode isolation."""

    T0_HARNESS = 0
    T1_HUMAN_DIRECT = 1
    T2_LOCAL_WORKSPACE = 2
    T3_EXTERNAL_UNTRUSTED = 3


def now_iso_utc(dt: datetime | None = None) -> str:
    """Return an ISO-8601 UTC timestamp string."""
    ref = (dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return ref.strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_approval_nonce(argv: tuple[str, ...] | list[str], cwd: str, diff_preview: str) -> str:
    """Compute a single-use cryptographic binding token over canonical argv + cwd + diff."""
    salt = secrets.token_hex(6)
    payload = json.dumps({"argv": list(argv), "cwd": cwd, "diff": diff_preview, "salt": salt}, sort_keys=True)
    return f"apn_{salt}_{hashlib.sha256(payload.encode('utf-8')).hexdigest()[:16]}"


@dataclass(frozen=True)
class HarnessEvent:
    """Versioned SSE event envelope shared across Stages 1 through 4."""

    type: str
    run_id: str
    seq: int
    ts: str = field(default_factory=now_iso_utc)
    stage_id: str = "stage_1"
    turn_id: int | None = None
    node_id: str = ""
    parent_node_id: str = ""
    node_title: str = ""
    payload: dict[str, Any] = field(default_factory=dict)

    def to_sse_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "type": self.type,
            "run_id": self.run_id,
            "stage_id": self.stage_id,
            "seq": self.seq,
            "ts": self.ts,
        }
        if self.turn_id is not None:
            out["turn_id"] = self.turn_id
        if self.node_id:
            out["node_id"] = self.node_id
            out.setdefault("topic_id", self.node_id)
        if self.parent_node_id:
            out["parent_node_id"] = self.parent_node_id
        if self.node_title:
            out["node_title"] = self.node_title
        out.update(self.payload)
        return out


# ---------------------------------------------------------------------------
# 3. Mid-Stream Steering & Cancellation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SteerMessage:
    """Single steering or lifecycle control signal sent to an active run."""

    steer_id: str
    kind: Literal["guidance", "pause", "resume", "abort"]
    text: str = ""
    preserve_partial: bool = True
    created_at: str = field(default_factory=now_iso_utc)


class CancellationToken:
    """Thread-safe cancellation flag checked at every LLM, tool, and approval seam."""

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._preserve_partial = True

    def cancel(self, *, preserve_partial: bool = True) -> None:
        with self._lock:
            self._preserve_partial = bool(preserve_partial)
            self._event.set()

    def is_cancelled(self) -> bool:
        return self._event.is_set()

    @property
    def preserve_partial(self) -> bool:
        with self._lock:
            return self._preserve_partial


class SteerQueue:
    """Thread-safe mid-stream steering and pause/abort channel checked at every loop seam."""

    def __init__(self, cancel_token: CancellationToken | None = None) -> None:
        self._lock = threading.Lock()
        self._guidance: list[SteerMessage] = []
        self._paused = False
        self._resume_event = threading.Event()
        self._resume_event.set()
        self.cancel_token = cancel_token or CancellationToken()

    def push(self, msg: SteerMessage) -> None:
        with self._lock:
            if msg.kind == "abort":
                self._paused = False
                self._resume_event.set()
                self.cancel_token.cancel(preserve_partial=msg.preserve_partial)
                return
            if msg.kind == "pause":
                self._paused = True
                self._resume_event.clear()
                return
            if msg.kind == "resume":
                self._paused = False
                self._resume_event.set()
                return
            if msg.text.strip():
                self._guidance.append(msg)

    def push_guidance(self, text: str) -> SteerMessage:
        msg = SteerMessage(steer_id=f"st_{uuid.uuid4().hex[:8]}", kind="guidance", text=text.strip())
        self.push(msg)
        return msg

    def drain_guidance(self) -> list[SteerMessage]:
        with self._lock:
            items = list(self._guidance)
            self._guidance.clear()
            return items

    def is_paused(self) -> bool:
        with self._lock:
            return self._paused

    def is_aborted(self) -> bool:
        return self.cancel_token.is_cancelled()

    def abort(self, *, preserve_partial: bool = True) -> None:
        self.push(SteerMessage(steer_id=f"ab_{uuid.uuid4().hex[:8]}", kind="abort", preserve_partial=preserve_partial))

    def wait_if_paused(self, poll_s: float = 0.05) -> bool:
        """Block while paused; return False if aborted while waiting, else True."""
        while self.is_paused():
            if self.is_aborted():
                return False
            self._resume_event.wait(timeout=poll_s)
        return not self.is_aborted()


# ---------------------------------------------------------------------------
# 4. Approval & Review Contracts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ApprovalRequest:
    """Interactive approval prompt metadata emitted over SSE or CLI."""

    approval_id: str
    run_id: str
    node_id: str
    node_title: str
    tool: str
    risk_tier: int
    risk_reasons: tuple[str, ...] = ()
    command: str = ""
    cwd: str = ""
    diff_preview: str = ""
    suggested_pattern: str = ""
    expires_in_s: int = 300
    argv: tuple[str, ...] = ()
    capability_badges: tuple[str, ...] = ()
    taint_level: int = int(TrustTier.T1_HUMAN_DIRECT)
    taint_sources: tuple[str, ...] = ()
    allow_session_pattern_enabled: bool = True
    is_external_elicitation: bool = False
    external_server: str = ""
    approval_nonce: str = ""
    thread_id: str = ""
    thread_title: str = ""

    def to_dict(self) -> dict[str, Any]:
        nonce = self.approval_nonce or compute_approval_nonce(self.argv or (self.command,), self.cwd, self.diff_preview)
        return {
            "approval_id": self.approval_id,
            "run_id": self.run_id,
            "node_id": self.node_id,
            "node_title": self.node_title,
            "thread_id": self.thread_id,
            "thread_title": self.thread_title,
            "tool": self.tool,
            "risk_tier": self.risk_tier,
            "risk_reasons": list(self.risk_reasons),
            "command": self.command,
            "cwd": self.cwd,
            "diff_preview": self.diff_preview,
            "suggested_pattern": self.suggested_pattern,
            "expires_in_s": self.expires_in_s,
            "argv": list(self.argv),
            "capability_badges": list(self.capability_badges),
            "taint_level": int(self.taint_level),
            "taint_sources": list(self.taint_sources),
            "allow_session_pattern_enabled": bool(self.allow_session_pattern_enabled),
            "is_external_elicitation": bool(self.is_external_elicitation),
            "external_server": self.external_server,
            "approval_nonce": nonce,
        }


@dataclass(frozen=True)
class ApprovalDecision:
    """User or policy response to an ApprovalRequest."""

    decision: Literal["allow_once", "allow_session_pattern", "deny"]
    note: str = ""
    pattern: str = ""
    approval_nonce: str = ""
    timed_out: bool = False


@dataclass(frozen=True)
class RouterDecision:
    """Front-door semantic topic + execution-tier (`fast` vs `work`) routing decision."""

    topic_action: Literal["continue", "new", "steer", "parallel_fork"]
    target_node_id: str
    execution_tier: Literal["fast", "work"] = "work"
    reason: str = ""
    used_llm: bool = False
    parent_node_id: str = ""
    domain_scope: str = "general"
    recall_concepts: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "topic_action": self.topic_action,
            "target_node_id": self.target_node_id,
            "parent_node_id": self.parent_node_id,
            "execution_tier": self.execution_tier,
            "reason": self.reason,
            "used_llm": self.used_llm,
            "domain_scope": self.domain_scope,
            "recall_concepts": list(self.recall_concepts),
        }


@dataclass(frozen=True)
class HopTiming:
    """Per-LLM-hop latency, token, cache, and USD timing record."""

    hop: int
    model: str
    ttft_ms: float | None = None
    llm_ms: float = 0.0
    input_tokens: int = 0
    cached_tokens: int = 0
    thought_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "hop": self.hop,
            "model": self.model,
            "ttft_ms": round(self.ttft_ms, 2) if self.ttft_ms is not None else None,
            "llm_ms": round(self.llm_ms, 2),
            "input_tokens": self.input_tokens,
            "cached_tokens": self.cached_tokens,
            "thought_tokens": self.thought_tokens,
            "output_tokens": self.output_tokens,
            "cost_usd": round(self.cost_usd, 6),
        }


@dataclass(frozen=True)
class ToolTiming:
    """Per-tool-call wall-clock timing record."""

    name: str
    elapsed_ms: float
    is_error: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "is_error": self.is_error,
        }


@dataclass(frozen=True)
class TurnTiming:
    """Complete per-turn waterfall persisted to `timings.jsonl` and emitted in SSE/API."""

    run_id: str
    turn_id: int
    node_id: str
    ts: str = field(default_factory=now_iso_utc)
    route_ms: float = 0.0
    router_decision: RouterDecision | None = None
    execution_tier: Literal["fast", "work"] = "work"
    model: str = ""
    hops: tuple[HopTiming, ...] = ()
    tools: tuple[ToolTiming, ...] = ()
    tool_ms: float = 0.0
    review_ms: float = 0.0
    total_ms: float = 0.0
    cache_hit_pct: float = 0.0
    cost_usd: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "turn_id": self.turn_id,
            "node_id": self.node_id,
            "ts": self.ts,
            "route_ms": round(self.route_ms, 2),
            "router_decision": self.router_decision.to_dict() if self.router_decision else None,
            "execution_tier": self.execution_tier,
            "model": self.model,
            "hops": [h.to_dict() for h in self.hops],
            "tools": [t.to_dict() for t in self.tools],
            "tool_ms": round(self.tool_ms, 2),
            "review_ms": round(self.review_ms, 2),
            "total_ms": round(self.total_ms, 2),
            "cache_hit_pct": round(self.cache_hit_pct, 2),
            "cost_usd": round(self.cost_usd, 6),
        }


@dataclass(frozen=True)
class ReviewIssue:
    """Single structural or blindside issue identified by an unanchored reviewer."""

    category: str
    severity: Literal["blocker", "polish"]
    detail: str
    surgical_fix: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "severity": self.severity,
            "detail": self.detail,
            "surgical_fix": self.surgical_fix,
        }


@dataclass(frozen=True)
class ReviewVerdict:
    """Structured result of an unanchored Recipient-Experience Review pass."""

    verdict: Literal["pass", "revise_presentation", "flag_blindside", "skipped"]
    recipient_friction_score: int = 0
    matched_traits: tuple[str, ...] = ()
    issues: tuple[ReviewIssue, ...] = ()
    revised_text: str = ""
    original_draft: str = ""
    cost_usd: float = 0.0
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "recipient_friction_score": self.recipient_friction_score,
            "matched_traits": list(self.matched_traits),
            "issues": [i.to_dict() for i in self.issues],
            "has_revision": bool(self.revised_text and self.revised_text != self.original_draft),
            "cost_usd": round(self.cost_usd, 6),
            "reason": self.reason,
        }


# ---------------------------------------------------------------------------
# 5. Active Run Registry (Concurrent Non-Blocking Control Plane)
# ---------------------------------------------------------------------------


@dataclass
class ActiveRunHandle:
    """Live handle for an in-flight turn supporting steer, cancel, and status inspection."""

    run_id: str
    node_id: str
    node_title: str
    steer_queue: SteerQueue
    cancel_token: CancellationToken
    started_at: str = field(default_factory=now_iso_utc)
    phase: str = "starting"
    turn_id: int | None = None
    execution_tier: str = "work"
    tool_count: int = 0
    last_snippet: str = ""
    thread_id: str = "main"

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "thread_id": self.thread_id,
            "node_id": self.node_id,
            "node_title": self.node_title,
            "started_at": self.started_at,
            "phase": self.phase,
            "turn_id": self.turn_id,
            "execution_tier": self.execution_tier,
            "tool_count": self.tool_count,
            "last_snippet": self.last_snippet,
            "paused": self.steer_queue.is_paused(),
            "aborted": self.cancel_token.is_cancelled(),
        }


class ActiveRunRegistry:
    """Thread-safe registry of concurrent in-flight runs keyed by run_id and node_id."""

    def __init__(self, *, max_concurrent_runs: int = 4) -> None:
        self._lock = threading.Lock()
        self._runs: dict[str, ActiveRunHandle] = {}
        self._event_buffers: dict[str, collections.deque[dict[str, Any]]] = {}
        self._recent_events: collections.deque[dict[str, Any]] = collections.deque(maxlen=400)
        self._event_seq = 0
        self._subscribers: set[queue.Queue[dict[str, Any] | None]] = set()
        self.max_concurrent_runs = int(max_concurrent_runs)

    def register(self, handle: ActiveRunHandle) -> ActiveRunHandle:
        with self._lock:
            if len(self._runs) >= self.max_concurrent_runs:
                raise RuntimeError(
                    f"Maximum concurrent runs ({self.max_concurrent_runs}) reached; wait for an active task to finish."
                )
            self._runs[handle.run_id] = handle
            self._event_buffers[handle.run_id] = collections.deque(maxlen=200)
            return handle

    def update_node(
        self,
        run_id: str,
        node_id: str,
        node_title: str,
        *,
        turn_id: int | None = None,
        execution_tier: str | None = None,
    ) -> None:
        with self._lock:
            h = self._runs.get(run_id)
            if h is not None:
                h.node_id = node_id
                h.node_title = node_title
                if turn_id is not None:
                    h.turn_id = turn_id
                if execution_tier in ("fast", "work"):
                    h.execution_tier = execution_tier

    def update_phase(self, run_id: str, phase: str) -> None:
        with self._lock:
            h = self._runs.get(run_id)
            if h is not None:
                h.phase = phase

    def record_tool(self, run_id: str, tool_name: str) -> None:
        with self._lock:
            h = self._runs.get(run_id)
            if h is not None:
                h.tool_count += 1
                h.phase = f"running {tool_name} ({h.tool_count} tool{'s' if h.tool_count != 1 else ''})"

    def update_snippet(self, run_id: str, snippet: str) -> None:
        clean = " ".join((snippet or "").split())[-140:]
        if not clean:
            return
        with self._lock:
            h = self._runs.get(run_id)
            if h is not None:
                h.last_snippet = clean

    def unregister(self, run_id: str) -> ActiveRunHandle | None:
        with self._lock:
            self._event_buffers.pop(run_id, None)
            return self._runs.pop(run_id, None)

    @staticmethod
    def _push_nonblocking(sub_q: queue.Queue[dict[str, Any] | None], item: dict[str, Any] | None) -> bool:
        try:
            sub_q.put_nowait(item)
            return True
        except queue.Full:
            try:
                sub_q.get_nowait()
                sub_q.put_nowait(item)
                return True
            except (queue.Empty, queue.Full) as exc:
                logger.debug("Observer subscriber queue saturated; dropping event: %s", exc)
                return False

    def publish_event(self, run_id: str, event: dict[str, Any]) -> dict[str, Any]:
        """Assign monotonic event_id, buffer for catch-up/post-completion replay, and fan out."""
        with self._lock:
            self._event_seq += 1
            payload = {**event, "event_id": self._event_seq}
            buf = self._event_buffers.get(run_id)
            if buf is not None:
                buf.append(payload)
            self._recent_events.append(payload)
            subs = list(self._subscribers)
        for sub_q in subs:
            self._push_nonblocking(sub_q, payload)
        return payload

    def subscribe(
        self,
        *,
        replay_active: bool = True,
        after_event_id: int = 0,
    ) -> tuple[queue.Queue[dict[str, Any] | None], list[dict[str, Any]]]:
        """Register an observer queue and atomically snapshot missed or active-run events."""
        sub_q: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=256)
        replay: list[dict[str, Any]] = []
        with self._lock:
            if after_event_id > 0:
                replay = [e for e in self._recent_events if int(e.get("event_id") or 0) > after_event_id]
            elif replay_active:
                for rid in self._runs:
                    replay.extend(self._event_buffers.get(rid, ()))
            self._subscribers.add(sub_q)
        return sub_q, replay

    def unsubscribe(self, sub_q: queue.Queue[dict[str, Any] | None]) -> None:
        with self._lock:
            self._subscribers.discard(sub_q)

    def close_subscribers(self) -> None:
        with self._lock:
            subs = list(self._subscribers)
            self._subscribers.clear()
        for sub_q in subs:
            self._push_nonblocking(sub_q, None)

    def get(self, run_id: str) -> ActiveRunHandle | None:
        with self._lock:
            return self._runs.get(run_id)

    def get_by_node(
        self, node_id: str, *, thread_id: str | None = None, exclude_run_id: str | None = None,
    ) -> ActiveRunHandle | None:
        with self._lock:
            for handle in self._runs.values():
                if handle.node_id != node_id:
                    continue
                if thread_id is not None and handle.thread_id != thread_id:
                    continue
                if exclude_run_id is not None and handle.run_id == exclude_run_id:
                    continue
                return handle
            return None

    def active_count_for_thread(self, thread_id: str) -> int:
        with self._lock:
            return sum(1 for h in self._runs.values() if h.thread_id == thread_id)

    def list_active(self) -> list[dict[str, Any]]:
        with self._lock:
            return [h.to_dict() for h in self._runs.values()]

    def active_count(self) -> int:
        with self._lock:
            return len(self._runs)


@dataclass(frozen=True)
class StageSpec:
    """Ordered typed execution stage within a StackExecutionPlan."""
    stage_id: str
    role: Literal["explorer", "worker", "verifier", "reviewer"]
    pack_slug: str
    skill_slugs: tuple[str, ...] = ()
    model: str = "gemini-4-neon"
    thinking_level: str = "medium"
    tools_mode: Literal["none", "readonly", "full"] = "full"
    unanchored: bool = False
    max_steps: int = 12
    budget_cap_usd: float = 0.50
    depends_on: tuple[str, ...] = ()


@dataclass(frozen=True)
class StackExecutionPlan:
    """Deterministic control-plane execution plan shared across Stages 2, 3, and 4."""
    plan_id: str
    run_id: str
    node_id: str
    turn_id: int
    total_budget_cap_usd: float
    stages: tuple[StageSpec, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id, "run_id": self.run_id, "node_id": self.node_id,
            "turn_id": self.turn_id, "total_budget_cap_usd": round(self.total_budget_cap_usd, 6),
            "stages": [
                {"stage_id": s.stage_id, "role": s.role, "pack_slug": s.pack_slug,
                 "skill_slugs": list(s.skill_slugs), "model": s.model,
                 "tools_mode": s.tools_mode, "unanchored": s.unanchored}
                for s in self.stages
            ],
        }
