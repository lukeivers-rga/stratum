"""Infinite permanent conversation engine backed by composable event-projected `StackNode` contexts."""
from __future__ import annotations

import fcntl
import json
import logging
import os
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Literal

from stratum.contracts import (
    ActiveRunRegistry,
    CancellationToken,
    RouterDecision,
    StackNode,
    SteerQueue,
    TrustTier,
    now_iso_utc,
)
from stratum.engine import (
    DEFAULT_DISTILLER_MODEL,
    DEFAULT_MODEL,
    EventCallback,
    InteractionsBackend,
    calculate_cost_usd,
    estimate_tokens,
    extract_text_from_content,
    make_model_output_step,
    make_user_step,
)
from stratum.folding import DistillerFn
from stratum.media import load_media_blocks_for_notes
from stratum.profile_stack import UserProfileStack
from stratum.skills import SkillPack, SkillRegistry
from stratum.stack_notes import _resolve_safe_workspace_file
from stratum.taste import TasteProfile
from stratum.terrain import TerrainReport
from stratum.thread_projections import (
    ThreadTurnResult,
    TimelineEvent,
    _ThreadProjectionMixin,
    project_node_turn_counts,
    project_topic_summary,
    sync_node_projections,
)
from stratum.thread_router import (
    FRONT_DOOR_ROUTER_SYSTEM_PROMPT,
    _ANAPHORIC_FOLLOWUP_RE,
    _CONSTRAINT_CUES,
    _PARALLEL_CUE_RE,
    _PROJECT_MENTION_RE,
    _STEER_CUES,
    _STOPWORDS,
    _TOPIC_TAG_RE,
    _WORD_RE,
    _ThreadRouterMixin,
    _slugify,
    classify_execution_tier_offline,
    classify_running_overlap,
    extract_constraints,
)
from stratum.thread_turn_exec import _ThreadTurnExecMixin
from stratum.thread_turns import HEAVY_TOOL_TRACE_TOKENS, _ThreadTurnsCoreMixin, _build_turn_receipt
from stratum.tools import WorkspaceTools

TopicContextState = StackNode
TopicRouterFn = Callable[[str, list[str]], str | None]
logger = logging.getLogger(__name__)


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)


class PermanentThreadEngine(_ThreadProjectionMixin, _ThreadRouterMixin, _ThreadTurnsCoreMixin, _ThreadTurnExecMixin):
    """Infinite permanent conversation engine backed by composable `StackNode` contexts."""

    def __init__(
        self,
        state_dir: Path | str,
        *,
        fold_tokens: int | None = None,
        distiller: DistillerFn | None = None,
        topic_router: TopicRouterFn | None = None,
        bridge_recent_turns: int = 4,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.events_path = self.state_dir / "events.jsonl"
        self.timings_path = self.state_dir / "timings.jsonl"
        self.nodes_dir = self.state_dir / "nodes"
        self.topics_dir = self.state_dir / "topics"
        self.traces_dir = self.state_dir / "traces"
        self.graph_index_path = self.state_dir / "graph_index.json"
        self.fold_tokens: int | None = int(fold_tokens) if fold_tokens is not None else None
        self.distiller = distiller
        self.topic_router = topic_router
        self.bridge_recent_turns = int(bridge_recent_turns)

        self._state_lock = threading.RLock()
        self._node_locks: dict[str, threading.RLock] = {}
        self.lock_path = self.state_dir / ".state.lock"

        self.events: list[TimelineEvent] = []
        self.nodes: dict[str, StackNode] = {}
        self.topics: dict[str, StackNode] = self.nodes  # Backward-compatible Stage 1 alias
        self.pinned_constraints: list[dict[str, Any]] = []
        self.turn_counter: int = 0
        self.total_folds: int = 0
        self.peak_context_tokens: int = 0
        self.total_input_tokens: int = 0
        self.total_cost_usd: float = 0.0
        self.total_distill_cost_usd: float = 0.0
        self.context_tokens_by_turn: list[int] = []

        self._load_existing()

    def _lock_for_node(self, node_id: str) -> threading.RLock:
        with self._state_lock:
            lk = self._node_locks.get(node_id)
            if lk is None:
                lk = threading.RLock()
                self._node_locks[node_id] = lk
            return lk

    def _load_existing(self) -> None:
        if self.events_path.is_file():
            for line in self.events_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                ev = TimelineEvent.from_dict(json.loads(line))
                self.events.append(ev)
                self.turn_counter = max(self.turn_counter, ev.turn_id)
                for c in ev.constraints:
                    self.pinned_constraints.append({"turn_id": ev.turn_id, "topic_id": ev.topic_id, "text": c})
        # Load legacy topics/*.json first, then nodes/*.json (nodes/ takes precedence on upgrade).
        for directory in (self.topics_dir, self.nodes_dir):
            if not directory.is_dir():
                continue
            for fp in sorted(directory.glob("*.json")):
                st = StackNode.from_dict(json.loads(fp.read_text(encoding="utf-8")))
                self.nodes[st.node_id] = st
        sync_node_projections(self.events, self.nodes)
        self.total_folds = sum(n.fold_count for n in self.nodes.values())

    @contextmanager
    def _file_lock(self) -> Iterator[None]:
        """Acquire cross-process advisory flock around per-thread disk mutations."""
        self.state_dir.mkdir(parents=True, exist_ok=True)
        with self.lock_path.open("a+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def _append_event(self, event: TimelineEvent) -> None:
        with self._state_lock, self._file_lock():
            self.state_dir.mkdir(parents=True, exist_ok=True)
            with self.events_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")
            self.events.append(event)

    def _rewrite_events_atomic(self) -> None:
        with self._state_lock, self._file_lock():
            self.state_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.events_path.with_name(f".events.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
            body = "\n".join(json.dumps(ev.to_dict(), ensure_ascii=False) for ev in self.events)
            tmp.write_text((body + "\n") if body else "", encoding="utf-8")
            os.replace(tmp, self.events_path)

    def _save_graph_index(self) -> None:
        with self._state_lock:
            idx = {
                "schema_version": 1,
                "updated_at": now_iso_utc(),
                "nodes": [
                    {
                        "node_id": n.node_id,
                        "title": n.title,
                        "parent_ids": list(n.parent_ids),
                        "relation": n.relation,
                        "visibility": n.visibility,
                        "status": n.status,
                        "turn_count": n.turn_count,
                        "index_visible": n.index_visible,
                        "last_active_at": n.last_active_at,
                    }
                    for n in sorted(self.nodes.values(), key=lambda x: x.last_active_at, reverse=True)
                ],
            }
            _atomic_write_json(self.graph_index_path, idx)

    def _save_topic(self, topic: StackNode) -> None:
        with self._state_lock, self._file_lock():
            _atomic_write_json(self.nodes_dir / f"{topic.node_id}.json", topic.to_dict())
            self._save_graph_index()

    def _archive_trace(self, node_id: str, turn_id: int, entries: list[dict[str, Any]]) -> str:
        if not entries:
            return ""
        fp = self.traces_dir / node_id / f"turn_{turn_id}.jsonl"
        fp.parent.mkdir(parents=True, exist_ok=True)
        body = "\n".join(json.dumps(e, ensure_ascii=False) for e in entries) + "\n"
        tmp = fp.with_name(f".{fp.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
        tmp.write_text(body, encoding="utf-8")
        os.replace(tmp, fp)
        return fp.relative_to(self.state_dir).as_posix()

    def _append_timing(self, timing: TurnTiming) -> None:
        with self._state_lock, self._file_lock():
            self.state_dir.mkdir(parents=True, exist_ok=True)
            with self.timings_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(timing.to_dict(), ensure_ascii=False) + "\n")

    def load_recent_timings(self, *, limit: int = 50) -> list[dict[str, Any]]:
        if not self.timings_path.is_file():
            return []
        entries: list[dict[str, Any]] = []
        for raw_line in self.timings_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    entries.append(parsed)
            except json.JSONDecodeError as exc:
                logger.debug("Skipping malformed timings.jsonl line: %s", exc)
        return entries[-max(1, int(limit)) :]


    @staticmethod
    def _load_turn_media(
        memory_store: Any,
        attached_note_ids: list[str] | tuple[str, ...],
        workspace_root: Path | None,
        tools: WorkspaceTools | None,
    ) -> list[dict[str, Any]]:
        extra_mounts = tuple(getattr(tools, "extra_mounts", ())) if tools is not None else ()
        return load_media_blocks_for_notes(
            memory_store, attached_note_ids, workspace_root=workspace_root,
            extra_mounts=extra_mounts, workspace_resolver=_resolve_safe_workspace_file,
        )

    def send_turn(
        self,
        user_text: str,
        *,
        backend: InteractionsBackend,
        model: str = DEFAULT_MODEL,
        fast_model: str = DEFAULT_DISTILLER_MODEL,
        system_instruction: str = "",
        fast_system_instruction: str = "",
        explicit_topic: str | None = None,
        hint_topic: str | None = None,
        thinking_level: str = "medium",
        lens: str = "balanced",
        stream: bool = False,
        on_event: EventCallback | None = None,
        tools: WorkspaceTools | None = None,
        tools_mode: str | None = None,
        max_steps: int = 12,
        run_id: str | None = None,
        steer_queue: SteerQueue | None = None,
        cancel_token: CancellationToken | None = None,
        active_runs: ActiveRunRegistry | None = None,
        skill_registry: SkillRegistry | None = None,
        terrain: TerrainReport | None = None,
        taste_profile: TasteProfile | None = None,
        profile_stack: UserProfileStack | None = None,
        review_backend: InteractionsBackend | None = None,
        router_backend: InteractionsBackend | None = None,
        persona_register: str = "stakes_calibrated",
        provenance: TrustTier = TrustTier.T1_HUMAN_DIRECT,
        taint_source: str = "",
        thread_id: str = "main",
        memory_store: Any = None,
        workspace_root: Path | None = None,
        ephemeral: bool = False,
        attached_note_ids: list[str] | tuple[str, ...] = (),
        disable_web_search: bool = False,
    ) -> ThreadTurnResult:
        """Process one user turn through the front-door router, StackNode, and AgentLoopRunner pipeline."""
        t_turn0, rid = time.monotonic(), (run_id or f"run_{uuid.uuid4().hex[:10]}")
        eff_offline = bool(disable_web_search or (tools is not None and getattr(tools, "disable_web_search", False)))
        if ephemeral:
            eff_ep = tools_mode if tools_mode is not None else ("none" if tools is None else ("readonly" if tools.readonly else "full"))
            return self._run_ephemeral_turn(
                rid=rid, user_text=user_text, backend=backend, model=model, system_instruction=system_instruction,
                thinking_level=thinking_level, stream=stream, max_steps=max_steps, tools=tools, eff_mode=eff_ep,
                steer_queue=steer_queue, cancel_token=cancel_token, taste_profile=taste_profile,
                memory_store=memory_store, workspace_root=workspace_root, thread_id=thread_id, on_event=on_event, disable_web_search=eff_offline,
            )
        turn_id, topic, user_constraints, active_skills, eff_mode, router_dec, route_ms = self._route_and_plan_turn(
            rid=rid, user_text=user_text, explicit_topic=explicit_topic, hint_topic=hint_topic, skill_registry=skill_registry,
            terrain=terrain, tools=tools, tools_mode=tools_mode, model=model, thinking_level=thinking_level, lens=lens,
            max_steps=max_steps, router_backend=router_backend, fast_model=fast_model, provenance=provenance, taint_source_override=taint_source, on_event=on_event,
        )
        steered = self._try_inject_steer(
            rid=rid, turn_id=turn_id, topic=topic, user_text=user_text, router_dec=router_dec, active_runs=active_runs, provenance=provenance, thread_id=thread_id, on_event=on_event,
        )
        if steered is not None:
            return steered
        cfg = self._select_execution_config(
            router_dec=router_dec, model=model, fast_model=fast_model, system_instruction=system_instruction,
            fast_system_instruction=fast_system_instruction, thinking_level=thinking_level, eff_mode=eff_mode, lens=lens,
        )
        rec = self._compute_turn_recall(
            memory_store=memory_store, workspace_root=workspace_root, user_text=user_text, thread_id=thread_id,
            topic=topic, router_dec=router_dec, provenance=provenance, attached_note_ids=attached_note_ids,
            effective_tier=cfg[0], chosen_model=cfg[1], chosen_sys=cfg[2], chosen_thinking=cfg[3], chosen_tools_mode=cfg[4],
            work_model=model, work_sys=system_instruction, work_thinking=thinking_level, work_tools_mode=eff_mode,
        )
        media_blocks = self._load_turn_media(memory_store, attached_note_ids, workspace_root, tools)
        eff_tier, c_model, c_sys, c_think, c_tools = ("work", model, system_instruction, thinking_level, eff_mode) if (media_blocks and rec[1] == "fast") else (rec[1], rec[2], rec[3], rec[4], rec[5])
        node_lock = self._acquire_node_lock(rid=rid, turn_id=turn_id, topic=topic, on_event=on_event)
        try:
            topic.status = "running"
            self._bind_attached_notes_to_topic(topic, attached_note_ids, memory_store)
            return self._run_locked_turn_body(
                t_turn0=t_turn0, rid=rid, turn_id=turn_id, topic=topic, user_text=user_text, user_constraints=user_constraints,
                active_skills=active_skills, chosen_tools_mode=c_tools, effective_tier=eff_tier, backend=backend,
                chosen_model=c_model, fast_model=fast_model, chosen_sys=c_sys, chosen_thinking=c_think, stream=stream, max_steps=max_steps,
                tools=tools, steer_queue=steer_queue, cancel_token=cancel_token, skill_registry=skill_registry, taste_profile=taste_profile,
                profile_stack=profile_stack, review_backend=review_backend, persona_register=persona_register, provenance=provenance,
                taint_source=taint_source, on_event=on_event, recall_block=rec[0], memory_store=memory_store, thread_id=thread_id,
                route_ms=route_ms, router_dec=router_dec, disable_web_search=eff_offline, media_blocks=media_blocks,
            )
        finally:
            topic.status = "active"
            self._save_topic(topic)
            node_lock.release()

    def _run_locked_turn_body(
        self,
        *,
        t_turn0: float,
        rid: str,
        turn_id: int,
        topic: StackNode,
        user_text: str,
        user_constraints: list[str],
        active_skills: list[SkillPack],
        chosen_tools_mode: str,
        effective_tier: Literal["fast", "work"],
        backend: InteractionsBackend,
        chosen_model: str,
        fast_model: str,
        chosen_sys: str,
        chosen_thinking: str,
        stream: bool,
        max_steps: int,
        tools: WorkspaceTools | None,
        steer_queue: SteerQueue | None,
        cancel_token: CancellationToken | None,
        skill_registry: SkillRegistry | None,
        taste_profile: TasteProfile | None,
        profile_stack: UserProfileStack | None,
        review_backend: InteractionsBackend | None,
        persona_register: str,
        provenance: TrustTier,
        taint_source: str,
        on_event: EventCallback | None,
        recall_block: str,
        memory_store: Any,
        thread_id: str,
        route_ms: float,
        router_dec: RouterDecision,
        disable_web_search: bool = False,
        media_blocks: list[dict[str, Any]] | None = None,
    ) -> ThreadTurnResult:
        run_res, working_tokens, bridge_tokens, folded, distill_cost, seen_text = self._execute_node_loop(
            rid=rid, turn_id=turn_id, topic=topic, user_text=user_text, active_skills=active_skills,
            eff_mode=chosen_tools_mode, execution_tier=effective_tier, backend=backend, model=chosen_model,
            system_instruction=chosen_sys, thinking_level=chosen_thinking, stream=stream, max_steps=max_steps,
            tools=tools, steer_queue=steer_queue, cancel_token=cancel_token, taste_profile=taste_profile,
            provenance=provenance, taint_source=taint_source, on_event=on_event,
            recall_block=recall_block, memory_store=memory_store, thread_id=thread_id,
            disable_web_search=disable_web_search, media_blocks=media_blocks,
        )
        raw_reply = run_res.final_text or ("[Cancelled mid-run; partial work preserved.]" if run_res.halt_reason == "cancelled_by_user" else "")
        self._emit_turn_deltas_if_needed(on_event, seen_text, run_res.last_response_steps, raw_reply)
        trace_path = self._archive_trace(topic.node_id, turn_id, run_res.trace_entries)
        turn_receipt, receipt_cost = _build_turn_receipt(run_res, tools, self.distiller)
        reply_text, review_verdict, review_cost, review_ms = self._run_post_draft_checks(
            rid=rid, turn_id=turn_id, topic=topic, user_text=user_text, reply_text=raw_reply,
            turn_receipt=turn_receipt, run_res=run_res, active_skills=active_skills, skill_registry=skill_registry,
            profile_stack=profile_stack, review_backend=review_backend, review_model=fast_model,
            tools=tools, persona_register=persona_register, on_event=on_event,
        )
        folded, post_dcost, turn_changes = self._finalize_post_turn_state(
            rid=rid, turn_id=turn_id, topic=topic, user_text=user_text, user_constraints=user_constraints,
            reply_text=reply_text, raw_reply=raw_reply, turn_receipt=turn_receipt, trace_path=trace_path, review_verdict=review_verdict,
            tools=tools, profile_stack=profile_stack, provenance=provenance, folded=folded, execution_tier=effective_tier, on_event=on_event,
            memory_store=memory_store, thread_id=thread_id, run_res=run_res,
            model=chosen_model, provider=str(getattr(backend, "provider_id", "gemini") or "gemini"),
        )
        return self._record_turn_timing_and_result(
            t_turn0=t_turn0, rid=rid, turn_id=turn_id, topic=topic, reply_text=reply_text, raw_reply=raw_reply,
            working_tokens=working_tokens, bridge_tokens=bridge_tokens, folded=folded,
            distill_cost=distill_cost + run_res.distill_cost_usd + receipt_cost + post_dcost, review_cost=review_cost,
            review_ms=review_ms, route_ms=route_ms, router_dec=router_dec, effective_tier=effective_tier, chosen_model=chosen_model,
            run_res=run_res, active_skills=active_skills, review_verdict=review_verdict, trace_path=trace_path,
            on_event=on_event, turn_changes=turn_changes,
        )

    def metrics(self) -> dict[str, Any]:
        with self._state_lock:
            return {
                "total_turns": self.turn_counter,
                "timeline_events": len(self.events),
                "topic_count": len(self.nodes),
                "topics": sorted(self.nodes.keys()),
                "visible_topic_count": sum(1 for n in self.nodes.values() if n.index_visible),
                "total_folds": self.total_folds,
                "pinned_constraints": len(self.pinned_constraints),
                "peak_context_tokens": self.peak_context_tokens,
                "total_input_tokens": self.total_input_tokens,
                "total_cost_usd": round(self.total_cost_usd, 6),
                "total_distill_cost_usd": round(self.total_distill_cost_usd, 6),
                "context_tokens_by_turn": list(self.context_tokens_by_turn),
            }

