"""Stage 3 Multi-Stage Composable Relay Engine (`explorer -> worker -> verifier -> reviewer`).

Design invariants:
  - Keeps byte-identical Tier-1 `system_instruction` AND `tools_mode="full"` across ALL stages so
    every stage hits 100% of the hot Tier-1 workspace KV cache from Hop 1.
  - Enforces mechanical per-stage tool allowlists inside `WorkspaceTools.execute()` so `explorer`,
    `verifier`, and `reviewer` cannot invoke disallowed mutating or exfiltration tools even while
    sharing the frozen `tools_mode="full"` schema.
  - Enforces 2-phase `BudgetLedger` cap bounds (`max_usd <= remaining_usd`), `WorkspaceLeaseManager`,
    live `SteerQueue` / `CancellationToken`, and monotonic `TrustTier` taint propagation with
    nonce-fenced `<archived_data>` handbacks between stages.
  - Persists each stage as `StackNode(relation="relay_stage", visibility="ephemeral")` (kept off
    the Left Index via `index_visible=False` until explicitly promoted via `Open in own thread`).
"""
from __future__ import annotations

import difflib
import math
import re
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable

from stratum.contracts import (
    CancellationToken,
    HopTiming,
    StackNode,
    SteerQueue,
    ToolTiming,
    TrustTier,
    TurnTiming,
    make_nonce_envelope,
    now_iso_utc,
)
from stratum.engine import (
    DEFAULT_MODEL,
    BudgetLedger,
    EventCallback,
    InteractionsBackend,
    emit_event,
    estimate_tokens,
    make_model_output_step,
    make_user_step,
)
from stratum.folding import AgentLoopRunner, PhaseFoldingController
from stratum.git_ops import commit_turn_snapshot_manifest
from stratum.permanent_thread import PermanentThreadEngine, TimelineEvent
from stratum.tools import WorkspaceTools

StageRole = str

_STAGE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
EXPLORER_ALLOWED_TOOLS: frozenset[str] = frozenset({"read_file", "list_files", "grep"})
VERIFIER_ALLOWED_TOOLS: frozenset[str] = frozenset({"read_file", "list_files", "grep", "run_tests"})


@dataclass(frozen=True)
class RelayStageSpec:
    """Composable definition of one Relay stage (preset or custom)."""

    role: StageRole
    label: str
    allowed_tools: frozenset[str] | None
    readonly: bool
    allow_writes: bool
    allow_commands: bool
    allow_tests: bool
    max_steps: int
    seed_brief: str


RELAY_STAGE_SPECS: dict[str, RelayStageSpec] = {
    "explorer": RelayStageSpec(
        role="explorer",
        label="Explore",
        allowed_tools=EXPLORER_ALLOWED_TOOLS,
        readonly=True,
        allow_writes=False,
        allow_commands=False,
        allow_tests=False,
        max_steps=24,
        seed_brief=(
            "Stage: Explorer / Frame (read-only). Map the exact seams using Zone B, grep, and focused read_file "
            "calls. Emit ONLY a compressed Frozen Spine (zero prose essays): (1) Target Files & Exact Lines, "
            "(2) Types, State Transitions & Single Choke Points, (3) Invariants & Security Boundaries, "
            "(4) Exact Test/Gate Commands, (5) Material Risks or UNVERIFIED:. Apply zero file edits."
        ),
    ),
    "worker": RelayStageSpec(
        role="worker",
        label="Build",
        allowed_tools=None,
        readonly=False,
        allow_writes=True,
        allow_commands=True,
        allow_tests=True,
        max_steps=40,
        seed_brief=(
            "Stage: Worker. Build strictly downhill from the Frozen Upstream Spine pinned above without "
            "bypassing its choke points or adding parallel abstractions. Inspect full target functions before "
            "editing, preserve unrelated code and test assertions, and report exact modified file:line ranges "
            "plus a 3-line summary."
        ),
    ),
    "verifier": RelayStageSpec(
        role="verifier",
        label="Verify",
        allowed_tools=VERIFIER_ALLOWED_TOOLS,
        readonly=False,
        allow_writes=False,
        allow_commands=False,
        allow_tests=True,
        max_steps=20,
        seed_brief=(
            "Stage: Verifier (no source edits). Run the exact test suite (run_tests) and applicable "
            "mechanical checks against the Worker's diff. Report verbatim pass/fail counts, exit codes, "
            "and exact file:line failure traces. Output Verdict: PASS or FAIL."
        ),
    ),
    "reviewer": RelayStageSpec(
        role="reviewer",
        label="Review",
        allowed_tools=EXPLORER_ALLOWED_TOOLS,
        readonly=True,
        allow_writes=False,
        allow_commands=False,
        allow_tests=False,
        max_steps=20,
        seed_brief=(
            "Stage: Reviewer (read-only). Audit the final diff and Verifier receipt for subtle edge cases, "
            "concurrency/security seams, scope creep, and unverified claims. Output Verdict (PASS | REVISE | "
            "BLOCK) followed by a concise 3 to 5 line handback receipt."
        ),
    ),
}

DEFAULT_RELAY_STAGES: tuple[str, ...] = ("explorer", "worker", "verifier", "reviewer")


def _custom_stage_from_dict(item: dict[str, Any]) -> RelayStageSpec:
    role = str(item.get("role") or "").strip().lower()
    if not _STAGE_SLUG_RE.match(role):
        raise ValueError(f"Invalid custom Relay stage role: {item.get('role')!r}")
    base = RELAY_STAGE_SPECS.get(role)
    raw_tools = item.get("allowed_tools")
    allowed = frozenset(str(t) for t in raw_tools) if isinstance(raw_tools, (list, tuple, set, frozenset)) else (base.allowed_tools if base else None)
    readonly = bool(item.get("readonly", base.readonly if base else False))
    return RelayStageSpec(
        role=role,
        label=str(item.get("label") or (base.label if base else role.replace("_", " ").title())),
        allowed_tools=allowed,
        readonly=readonly,
        allow_writes=bool(item.get("allow_writes", base.allow_writes if base else (not readonly))),
        allow_commands=bool(item.get("allow_commands", base.allow_commands if base else (not readonly))),
        allow_tests=bool(item.get("allow_tests", base.allow_tests if base else True)),
        max_steps=max(1, int(item.get("max_steps", base.max_steps if base else 24))),
        seed_brief=str(item.get("seed_brief") or (base.seed_brief if base else f"Stage: {role}. Execute your assigned stage concisely.")),
    )


def normalize_relay_stages(raw_stages: list[Any] | None) -> list[RelayStageSpec]:
    """Resolve composable Relay stage plans (preset role slugs, custom stage dicts, or RelayStageSpecs)."""
    if not raw_stages:
        return [RELAY_STAGE_SPECS[r] for r in DEFAULT_RELAY_STAGES]
    resolved: list[RelayStageSpec] = []
    for item in raw_stages:
        if isinstance(item, RelayStageSpec):
            resolved.append(item)
            continue
        if isinstance(item, dict):
            resolved.append(_custom_stage_from_dict(item))
            continue
        role = str(item or "").strip().lower()
        if role not in RELAY_STAGE_SPECS:
            raise ValueError(f"Unknown Relay stage role: {item!r}. Presets: {sorted(RELAY_STAGE_SPECS)} (or pass a custom stage dict).")
        resolved.append(RELAY_STAGE_SPECS[role])
    if not resolved:
        return [RELAY_STAGE_SPECS[r] for r in DEFAULT_RELAY_STAGES]
    return resolved


def validate_relay_budget_cap(max_usd: Any, ledger: BudgetLedger | None) -> float | None:
    """Validate optional user-supplied `max_usd` against finite bounds and ledger remaining headroom."""
    if max_usd is None or max_usd == "":
        return None
    try:
        val = float(max_usd)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid max_usd value: {max_usd!r}") from exc
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError("Relay max_usd must be a finite positive number.")
    if ledger is not None:
        rem = float(ledger.status().get("remaining_global_usd", 0.0))
        if val > rem + 1e-9:
            raise ValueError(f"Relay max_usd (${val:.4f}) exceeds remaining budget headroom (${rem:.4f}).")
    return val


def _summarize_1line(text: str, fallback: str) -> str:
    for raw in (text or "").splitlines():
        clean = raw.strip(" #*-`")
        if clean:
            return clean[:120]
    return fallback


def _build_stage_seed_prompt(
    spec: RelayStageSpec,
    task_message: str,
    prior_handbacks: list[tuple[str, str, TrustTier]],
) -> str:
    parts = [spec.seed_brief]
    for label, text, tier in prior_handbacks:
        snippet = text.strip()
        if int(tier) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED):
            snippet = make_nonce_envelope(
                "archived_data",
                snippet,
                attrs={"stage": label, "taint": f"T{int(tier)}"},
                prefix="r",
            )
        parts.append(f"[Frozen Upstream Spine - {label}]\n{snippet}")
    parts.append(f"Task:\n{task_message}")
    return "\n\n---\n\n".join(parts)


def _sync_stage_artifacts(
    *,
    stage_node: StackNode,
    parent: StackNode,
    ws_tools: WorkspaceTools | None,
    cur_taint: TrustTier,
    cur_sources: list[str],
    seed_prompt: str,
    st_text: str,
) -> tuple[TrustTier, list[str]]:
    next_taint = TrustTier(max(int(cur_taint), int(stage_node.taint_level)))
    next_sources = list(cur_sources)
    for s in stage_node.taint_sources:
        if s not in next_sources:
            next_sources.append(s)
    if ws_tools is not None:
        for rel, meta in ws_tools.read_ledger.items():
            stage_node.read_ledger[rel] = dict(meta)
            parent.read_ledger[rel] = dict(meta)
        for mod in sorted(ws_tools.edited_files):
            if mod not in stage_node.modified_files:
                stage_node.modified_files.append(mod)
            if mod not in parent.modified_files:
                parent.modified_files.append(mod)
    stage_node.steps = [make_user_step(seed_prompt), make_model_output_step(st_text or "(no output)")]
    stage_node.turn_count = 1
    stage_node.status = "active"
    stage_node.last_active_at = now_iso_utc()
    return next_taint, next_sources


def _execute_relay_stage(
    *,
    eng: PermanentThreadEngine,
    parent: StackNode,
    spec: RelayStageSpec,
    idx: int,
    total: int,
    rid: str,
    relay_id: str,
    message: str,
    prior_handbacks: list[tuple[str, str, TrustTier]],
    cur_taint: TrustTier,
    cur_sources: list[str],
    backend_factory: Callable[[], InteractionsBackend],
    tools_factory: Callable[[RelayStageSpec, StackNode, EventCallback | None], WorkspaceTools | None],
    system_instruction: str,
    model: str,
    thinking_level: str,
    steer_queue: SteerQueue | None,
    cancel_token: CancellationToken | None,
    on_event: EventCallback | None,
) -> tuple[dict[str, Any], str, Any, TrustTier, list[str]]:
    t_st0 = time.monotonic()
    stage_id = f"stage_{idx + 1}"
    stage_node_id = f"{parent.node_id}_{spec.role}_{uuid.uuid4().hex[:4]}"
    stage_node = StackNode(
        node_id=stage_node_id, title=f"{parent.title}: {spec.label}", parent_ids=(parent.node_id,),
        relation="relay_stage", visibility="ephemeral", role=spec.role, status="running",
        pack_slug=parent.pack_slug, tools_mode="full", taint_level=cur_taint, taint_sources=list(cur_sources),
        read_ledger={k: dict(v) for k, v in parent.read_ledger.items()},
    )
    eng.nodes[stage_node_id] = stage_node
    eng._save_topic(stage_node)
    emit_event(
        on_event, "relay_stage_started",
        run_id=rid, relay_id=relay_id, stage_id=stage_id, role=spec.role, label=spec.label,
        stage_node_id=stage_node_id, index=idx, total=total,
    )

    def _stage_tap(ev: dict[str, Any]) -> None:
        if on_event is not None:
            on_event({"run_id": rid, "relay_id": relay_id, "stage_id": stage_id, "stage_role": spec.role, "stage_node_id": stage_node_id, **ev})

    tap_cb = _stage_tap if on_event is not None else None
    controller = PhaseFoldingController(
        fold_token_threshold=eng.fold_tokens, distiller=eng.distiller, on_event=tap_cb, taint_level=cur_taint,
    )
    ws_tools = tools_factory(spec, stage_node, tap_cb)
    if ws_tools is not None:
        ws_tools.readonly, ws_tools.allow_writes = spec.readonly, spec.allow_writes
        ws_tools.allow_commands, ws_tools.allow_tests = spec.allow_commands, spec.allow_tests
        ws_tools.allowed_tool_names = spec.allowed_tools
        ws_tools.taint_level, ws_tools.taint_sources = cur_taint, list(cur_sources)

        def _on_stage_taint(tier: TrustTier, src: str) -> None:
            stage_node.escalate_taint(tier, src)
            controller.taint_level = stage_node.taint_level

        ws_tools.on_taint = _on_stage_taint

    seed_prompt = _build_stage_seed_prompt(spec, message, prior_handbacks)
    runner = AgentLoopRunner(
        backend=backend_factory(), tools=ws_tools, system_instruction=system_instruction,
        controller=controller, model=model, thinking_level=thinking_level, tools_mode="full",
        stream=True, max_steps=spec.max_steps, steer_queue=steer_queue, cancel_token=cancel_token,
        on_event=tap_cb, emit_done=False,
    )
    run_res = runner.run_turn([], make_user_step(seed_prompt), task_prompt=message, prior_read_ledger=stage_node.read_ledger, on_event=tap_cb)

    st_elapsed_ms = round((time.monotonic() - t_st0) * 1000.0, 2)
    st_text = (run_res.final_text or "").replace("\u2014", " - ").strip()
    st_in = run_res.total_input_tokens
    st_cache_pct = round((run_res.total_cached_tokens / st_in) * 100.0, 2) if st_in > 0 else 0.0
    next_taint, next_sources = _sync_stage_artifacts(
        stage_node=stage_node, parent=parent, ws_tools=ws_tools,
        cur_taint=cur_taint, cur_sources=cur_sources, seed_prompt=seed_prompt, st_text=st_text,
    )
    eng._save_topic(stage_node)

    st_summary = {
        "stage_id": stage_id, "role": spec.role, "label": spec.label, "stage_node_id": stage_node_id,
        "status": "completed" if run_res.halt_reason == "completed" else run_res.halt_reason,
        "elapsed_ms": st_elapsed_ms, "cost_usd": round(run_res.primary_cost_usd, 6),
        "cache_hit_pct": st_cache_pct, "tool_calls": run_res.tool_calls,
        "summary_1line": _summarize_1line(st_text, f"{spec.label} completed"), "handback_summary": st_text[:1200],
    }
    emit_event(on_event, "relay_stage_completed", run_id=rid, relay_id=relay_id, **st_summary)
    stage_snaps = dict(ws_tools.turn_snapshots) if ws_tools is not None else {}
    return st_summary, st_text, run_res, next_taint, next_sources, stage_snaps


def _finalize_relay_turn(
    *,
    eng: PermanentThreadEngine,
    parent: StackNode,
    rid: str,
    relay_id: str,
    thread_id: str,
    turn_id: int,
    message: str,
    final_reply: str,
    halted_reason: str,
    model: str,
    t_all0: float,
    total_cost: float,
    total_in: int,
    total_cached: int,
    all_hops: list[HopTiming],
    all_tools: list[ToolTiming],
    stage_receipts: list[dict[str, Any]],
    cur_taint: TrustTier,
    cur_sources: list[str],
    relay_snapshots: dict[str, dict[str, Any]],
    on_event: EventCallback | None,
) -> dict[str, Any]:
    parent.escalate_taint(cur_taint, "relay")
    for s in cur_sources:
        parent.escalate_taint(cur_taint, s)
    total_ms = round((time.monotonic() - t_all0) * 1000.0, 2)
    cache_pct = round((total_cached / total_in) * 100.0, 2) if total_in > 0 else 0.0
    relay_summary = {
        "relay_id": relay_id, "stage_count": len(stage_receipts), "total_ms": total_ms,
        "total_cost_usd": round(total_cost, 6), "cache_hit_pct": cache_pct, "stages": stage_receipts,
    }
    timing = TurnTiming(
        run_id=rid, turn_id=turn_id, node_id=parent.node_id, execution_tier="work", model=model,
        hops=tuple(all_hops), tools=tuple(all_tools), tool_ms=round(sum(t.elapsed_ms for t in all_tools), 2),
        total_ms=total_ms, cache_hit_pct=cache_pct, cost_usd=round(total_cost, 6),
    )
    eng._append_timing(timing)
    turn_changes = commit_turn_snapshot_manifest(eng.state_dir, turn_id, relay_snapshots) if relay_snapshots else None
    reply_clean = final_reply or "(Relay completed.)"
    parent.steps.append(make_user_step(message))
    parent.steps.append(make_model_output_step(reply_clean))
    parent.turn_count += 1
    parent.last_active_at = now_iso_utc()
    eng._save_topic(parent)

    eng._append_event(TimelineEvent(
        turn_id=turn_id, timestamp=now_iso_utc(), role="user", topic_id=parent.node_id, node_id=parent.node_id,
        run_id=rid, node_title=parent.title, text=message, est_tokens=estimate_tokens(message),
        execution_tier="work", provenance=int(TrustTier.T1_HUMAN_DIRECT),
    ))
    eng._append_event(TimelineEvent(
        turn_id=turn_id, timestamp=now_iso_utc(), role="assistant", topic_id=parent.node_id, node_id=parent.node_id,
        run_id=rid, node_title=parent.title, text=reply_clean, est_tokens=estimate_tokens(reply_clean),
        execution_tier="work", relay_summary=relay_summary, turn_changes=turn_changes, provenance=int(TrustTier.T1_HUMAN_DIRECT),
    ))
    node_summary = eng._compact_node_summary(parent, execution_tier="work")
    emit_event(
        on_event, "done",
        run_id=rid, relay_id=relay_id, thread_id=thread_id, turn_id=turn_id, topic_id=parent.node_id,
        node_id=parent.node_id, node_title=parent.title, reply_text=reply_clean, execution_tier="work",
        halt_reason=halted_reason, cost_usd=round(total_cost, 6), relay_summary=relay_summary,
        turn_changes=turn_changes, timings=timing.to_dict(), node_summary=node_summary,
    )
    return {
        "run_id": rid, "relay_id": relay_id, "turn_id": turn_id, "node_id": parent.node_id,
        "reply_text": reply_clean, "halt_reason": halted_reason,
        "relay_summary": relay_summary, "turn_changes": turn_changes, "timings": timing.to_dict(),
    }


def _merge_stage_snapshots(acc: dict[str, dict[str, Any]], stage_snaps: dict[str, dict[str, Any]]) -> None:
    for rel_k, rec_v in stage_snaps.items():
        if rel_k not in acc:
            acc[rel_k] = dict(rec_v)
            continue
        dst = acc[rel_k]
        dst["after_sha256"] = rec_v.get("after_sha256", "")
        after_bytes = rec_v.get("after_bytes")
        if isinstance(after_bytes, (bytes, bytearray)):
            dst["after_bytes"] = bytes(after_bytes)
            orig_bytes = dst.get("before_bytes") if dst.get("existed_before") else b""
            orig_text = bytes(orig_bytes or b"").decode("utf-8", errors="replace")
            cur_text = bytes(after_bytes).decode("utf-8", errors="replace")
            added, removed = 0, 0
            for line in difflib.unified_diff(orig_text.splitlines(), cur_text.splitlines(), n=0):
                if line.startswith(("+++", "---")):
                    continue
                if line.startswith("+"):
                    added += 1
                elif line.startswith("-"):
                    removed += 1
            dst["added"] = added
            dst["removed"] = removed
        else:
            dst["added"] = int(dst.get("added", 0)) + int(rec_v.get("added", 0))
            dst["removed"] = int(dst.get("removed", 0)) + int(rec_v.get("removed", 0))


def run_relay_pipeline(
    *,
    eng: PermanentThreadEngine,
    message: str,
    backend_factory: Callable[[], InteractionsBackend],
    tools_factory: Callable[[RelayStageSpec, StackNode, EventCallback | None], WorkspaceTools | None],
    system_instruction: str,
    model: str = DEFAULT_MODEL,
    thinking_level: str = "medium",
    explicit_topic: str | None = None,
    stages: list[str] | None = None,
    run_id: str | None = None,
    thread_id: str = "main",
    steer_queue: SteerQueue | None = None,
    cancel_token: CancellationToken | None = None,
    on_event: EventCallback | None = None,
) -> dict[str, Any]:
    """Execute a multi-stage composable Relay pipeline sharing the frozen Tier-1 workspace prefix."""
    t_all0 = time.monotonic()
    stage_specs = normalize_relay_stages(stages)
    rid = run_id or f"relay_{uuid.uuid4().hex[:10]}"
    relay_id = f"rel_{uuid.uuid4().hex[:8]}"

    topic_id = eng.route_topic(message, explicit_topic=explicit_topic)
    if not explicit_topic and (topic_id == "general" or eng.nodes[topic_id].status == "running"):
        topic_id = eng._spawn_fresh_topic(message)
    parent = eng.nodes[topic_id]
    if parent.unresolved_conflicts:
        from stratum.compose import MergeConflictPendingError
        raise MergeConflictPendingError(parent.node_id, list(parent.unresolved_conflicts))

    with eng._state_lock:
        eng.turn_counter += 1
        turn_id = eng.turn_counter

    stage_roster = [
        {"stage_id": f"stage_{idx + 1}", "role": sp.role, "label": sp.label, "status": "pending", "tools_mode": "full"}
        for idx, sp in enumerate(stage_specs)
    ]
    emit_event(on_event, "relay_started", run_id=rid, relay_id=relay_id, thread_id=thread_id, turn_id=turn_id, node_id=parent.node_id, topic_id=parent.node_id, node_title=parent.title, stages=stage_roster)

    prior_handbacks: list[tuple[str, str, TrustTier]] = []
    stage_receipts: list[dict[str, Any]] = []
    all_hops: list[HopTiming] = []
    all_tools: list[ToolTiming] = []
    relay_snapshots: dict[str, dict[str, Any]] = {}
    total_cost, total_in, total_cached = 0.0, 0, 0
    cur_taint, cur_sources = parent.taint_level, list(parent.taint_sources)
    final_reply, halted_reason = "", "completed"

    node_lock = eng._acquire_node_lock(rid=rid, turn_id=turn_id, topic=parent, on_event=on_event)
    parent.status = "running"
    try:
        for idx, spec in enumerate(stage_specs):
            if cancel_token is not None and cancel_token.is_cancelled():
                halted_reason = "cancelled_by_user"
                break
            st_summary, st_text, run_res, cur_taint, cur_sources, st_snaps = _execute_relay_stage(
                eng=eng, parent=parent, spec=spec, idx=idx, total=len(stage_specs), rid=rid, relay_id=relay_id,
                message=message, prior_handbacks=prior_handbacks, cur_taint=cur_taint, cur_sources=cur_sources,
                backend_factory=backend_factory, tools_factory=tools_factory, system_instruction=system_instruction,
                model=model, thinking_level=thinking_level, steer_queue=steer_queue, cancel_token=cancel_token, on_event=on_event,
            )
            _merge_stage_snapshots(relay_snapshots, st_snaps)
            total_cost += run_res.primary_cost_usd
            total_in += run_res.total_input_tokens
            total_cached += run_res.total_cached_tokens
            all_hops.extend(run_res.hop_timings)
            all_tools.extend(run_res.tool_timings)
            prior_handbacks.append((spec.label, st_text, cur_taint))
            final_reply = st_text or final_reply
            stage_receipts.append(st_summary)
            if run_res.halt_reason == "cancelled_by_user":
                halted_reason = "cancelled_by_user"
                break

        return _finalize_relay_turn(
            eng=eng, parent=parent, rid=rid, relay_id=relay_id, thread_id=thread_id, turn_id=turn_id,
            message=message, final_reply=final_reply, halted_reason=halted_reason, model=model,
            t_all0=t_all0, total_cost=total_cost, total_in=total_in, total_cached=total_cached,
            all_hops=all_hops, all_tools=all_tools, stage_receipts=stage_receipts,
            cur_taint=cur_taint, cur_sources=cur_sources, relay_snapshots=relay_snapshots, on_event=on_event,
        )
    finally:
        parent.status = "active"
        node_lock.release()
        eng._save_topic(parent)
