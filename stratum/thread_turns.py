"""Topic folding, working-request compilation, turn persistence, and completion emission."""
from __future__ import annotations

import json
import threading
import uuid
from pathlib import Path
from typing import Any, Literal

from stratum.contracts import (
    ActiveRunRegistry,
    RouterDecision,
    SteerMessage,
    ReviewVerdict,
    StackNode,
    TrustTier,
    make_nonce_envelope,
    now_iso_utc,
)
from stratum.engine import (
    DEFAULT_MODEL,
    EventCallback,
    emit_event,
    estimate_tokens,
    extract_text_from_content,
    make_model_output_step,
    make_user_step,
)
from stratum.fold_physics import should_fold_for_physics
from stratum.folding import AgentRunResult, DistillerFn, PhaseFoldingController
from stratum.git_ops import commit_turn_snapshot_manifest
from stratum.media import MEDIA_DATA_FRAMING_NOTICE, estimate_media_block_tokens
from stratum.server_preview import is_previewable_relpath
from stratum.thread_projections import ThreadTurnResult, TimelineEvent, sync_node_projections
from stratum.thread_router import _STOPWORDS, _WORD_RE
from stratum.tools import WorkspaceTools

HEAVY_TOOL_TRACE_TOKENS = 3500

def _build_turn_receipt(
    run_result: AgentRunResult,
    tools: WorkspaceTools | None,
    distiller: DistillerFn | None,
) -> tuple[str, float]:
    """Summarize turn tool activity into a compact receipt (distilling if > 3,500 est tokens)."""
    if run_result.tool_calls == 0:
        return "", 0.0
    tool_est_tokens = estimate_tokens(" " * run_result.folding_stats.get("total_tool_output_chars", 0))
    if (tool_est_tokens > HEAVY_TOOL_TRACE_TOKENS or run_result.folding_stats.get("phase_folds", 0) > 0) and distiller is not None:
        trace_blob = "\n".join(
            f"- {e['tool']}({json.dumps(e['arguments'], sort_keys=True)}) -> {'ERR' if e['is_error'] else 'OK'}: {e['result'][:1200]}"
            for e in run_result.trace_entries[-20:]
        )
        res = distiller("Turn tool trace receipt", "heavy_tool_trace", trace_blob)
        return f"[Turn Tool Receipt (distilled)]\n{res.summary_text.strip()}", res.cost_usd

    lines: list[str] = ["[Turn Receipt]"]
    if tools is not None and tools.read_ledger:
        lines.append("- Files read: " + ", ".join(f"`{p}`" for p in sorted(tools.read_ledger)[:12]))
    if tools is not None and tools.edited_files:
        lines.append("- Files modified: " + ", ".join(f"`{p}`" for p in sorted(tools.edited_files)))
    if tools is not None and tools.commands_executed:
        cmds = [f"`{c['command']}` (exit={c.get('exit_code')})" for c in tools.commands_executed[-6:]]
        lines.append("- Commands: " + "; ".join(cmds))
    if tools is not None and tools.urls_cited:
        lines.append("- URLs cited: " + ", ".join(tools.urls_cited[:6]))
    return ("\n".join(lines) if len(lines) > 1 else ""), 0.0




class _ThreadTurnsCoreMixin:
    """Topic folding, working request assembly, turn persistence, and SSE completion."""

    def _fold_topic_if_needed(
        self,
        topic: StackNode,
        *,
        memory_store: Any = None,
        thread_id: str = "main",
        model: str = DEFAULT_MODEL,
        provider: str = "gemini",
    ) -> tuple[bool, float]:
        if len(topic.steps) < 4:
            return False, 0.0
        working_tok = topic.est_active_tokens()
        dec = should_fold_for_physics(
            working_tokens=working_tok,
            model=model,
            provider=provider,
            at_natural_boundary=True,
            explicit_token_override=self.fold_tokens,
        )
        if not dec.should_fold:
            return False, 0.0

        controller = PhaseFoldingController(
            fold_token_threshold=self.fold_tokens,
            model=model,
            provider=provider,
            distiller=self.distiller,
            taint_level=topic.taint_level,
        )
        controller.start(f"Topic `{topic.node_id}` ongoing thread")
        for rel, meta in topic.read_ledger.items():
            controller.files_read[rel] = list(meta.get("ranges", []))
        controller.files_modified = list(topic.modified_files)
        for st in topic.steps:
            controller._phase_steps.append(st)  # noqa: SLF001
        res = controller.fold_now(
            new_phase="active_topic",
            reason=f"topic `{topic.node_id}` {dec.reason} ({working_tok} tok / {dec.context_window} window)",
        )
        if getattr(res, "aborted_inflation", False):
            return False, res.cost_usd
        topic.fold_count += 1
        topic.needs_refold = False
        with self._state_lock:
            self.total_folds += 1
            self.total_distill_cost_usd += res.cost_usd
        topic.checkpoints.append(res.summary_text)
        if memory_store is not None and not topic.ephemeral:
            memory_store.upsert_memory_item({
                "memory_id": f"ckpt_{thread_id}_{topic.node_id}_f{topic.fold_count}",
                "kind": "episode_checkpoint",
                "subject_key": f"checkpoint_{topic.node_id}",
                "scope": f"topic:{topic.node_id}",
                "transferable": 0,
                "source_thread_id": thread_id,
                "source_node_id": topic.node_id,
                "source_turn_id": self.turn_counter,
                "provenance": int(topic.taint_level),
                "text": res.summary_text[:3500],
            })
        recent_tail = topic.steps[-2:] if len(topic.steps) >= 2 else []
        tail_cap = max(2000, (self.fold_tokens or (dec.context_window // 10)) // 4)
        if recent_tail and estimate_tokens(json.dumps(recent_tail)) > tail_cap:
            recent_tail = []
        if int(topic.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED):
            body_block = make_nonce_envelope(
                "archived_data",
                res.summary_text,
                attrs={"taint": f"T{int(topic.taint_level)}", "node_id": topic.node_id, "fold": str(topic.fold_count)},
                prefix="a",
            )
            ckpt_text = f"[Lossless Topic Checkpoint #{topic.fold_count} for `{topic.node_id}` (Data-Only)]\n{body_block}"
        else:
            ckpt_text = f"[Lossless Topic Checkpoint #{topic.fold_count} for `{topic.node_id}`]\n{res.summary_text}"
        checkpoint_step = make_user_step(ckpt_text)
        topic.steps = [checkpoint_step, make_model_output_step("Topic checkpoint loaded."), *recent_tail]
        topic.last_active_at = now_iso_utc()
        self._save_topic(topic)
        return True, res.cost_usd

    def build_working_request(
        self,
        topic_id: str,
        user_text: str,
        *,
        active_skills_block: str = "",
        media_blocks: list[dict[str, Any]] | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any], int, int]:
        """Build `(base_prefix_steps, turn_entry_step, working_tokens, bridge_tokens)`."""
        node = self.nodes[topic_id]
        bridge_text = self.build_cross_topic_bridge(topic_id, user_text=user_text)
        bridge_tokens = estimate_tokens(bridge_text)
        media_notice = MEDIA_DATA_FRAMING_NOTICE if media_blocks else ""
        tail_parts = [p for p in (bridge_text, active_skills_block, media_notice, user_text) if p and p.strip()]
        text_body = "\n\n---\n\n".join(tail_parts)
        turn_entry_step = make_user_step(text_body, media_blocks=media_blocks)
        base_prefix_steps = [*node.seed_steps, *node.steps]
        media_tok = sum(estimate_media_block_tokens(b) for b in (media_blocks or []))
        working_tokens = estimate_tokens(json.dumps([*base_prefix_steps, make_user_step(text_body)])) + media_tok
        return base_prefix_steps, turn_entry_step, working_tokens, bridge_tokens

    @staticmethod
    def _compact_node_summary(node: StackNode, *, execution_tier: str) -> dict[str, Any]:
        return {
            "node_id": node.node_id,
            "topic_id": node.node_id,
            "parent_node_id": node.parent_ids[0] if node.parent_ids else "",
            "relation": node.relation,
            "title": node.title,
            "status": node.status,
            "execution_tier": execution_tier,
            "turn_count": node.turn_count,
            "index_visible": node.index_visible,
            "pinned_to_index": node.pinned_to_index,
            "taint_level": int(node.taint_level),
            "is_external_tainted": int(node.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED),
            "modified_files": list(node.modified_files),
            "last_updated": node.last_active_at,
        }

    @staticmethod
    def _extract_durable_artifacts(
        run_res: AgentRunResult | None,
        tools: WorkspaceTools | None,
        turn_changes: dict[str, Any] | None,
    ) -> tuple[str, list[dict[str, Any]], list[str]]:
        """Extract compact, reload-durable reasoning, workstream steps, and previewable file paths."""
        thoughts: list[str] = []
        ws_steps: list[dict[str, Any]] = []
        if run_res is not None:
            for st in (run_res.last_response_steps or []):
                if st.get("type") == "thought" and st.get("summary"):
                    t_txt = extract_text_from_content(st["summary"], separator="\n\n").strip()
                    if t_txt and t_txt not in thoughts:
                        thoughts.append(t_txt)
            for ent in (run_res.trace_entries or []):
                if not isinstance(ent, dict):
                    continue
                if ent.get("tool") or ent.get("kind") in ("tool", "tool_call", "tool_result"):
                    args = ent.get("arguments") if isinstance(ent.get("arguments"), dict) else {}
                    arg_hint = str(args.get("path") or args.get("command") or args.get("query") or ent.get("target") or ent.get("summary") or "")
                    is_err = bool(ent.get("is_error"))
                    ws_steps.append({
                        "kind": "tool",
                        "name": str(ent.get("tool") or ent.get("name") or "tool"),
                        "target": arg_hint[:200],
                        "summary": arg_hint[:200],
                        "is_error": is_err,
                        "status": "error" if is_err else "done",
                        "preview": str(ent.get("result") or ent.get("result_preview") or ent.get("output") or "")[:320],
                    })
                elif ent.get("kind") in ("thought", "reasoning"):
                    t_txt = str(ent.get("text") or "").strip()
                    if t_txt:
                        if t_txt not in thoughts:
                            thoughts.append(t_txt)
                        ws_steps.append({"kind": "reasoning", "text": t_txt[:600]})
                if len(ws_steps) >= 40:
                    break
        previewable: list[str] = []
        cand_paths: list[str] = []
        if isinstance(turn_changes, dict):
            for fitem in (turn_changes.get("files") or []):
                if isinstance(fitem, dict) and fitem.get("path"):
                    cand_paths.append(str(fitem["path"]).strip())
        if tools is not None:
            cand_paths.extend(sorted(tools.edited_files))
        for raw_p in cand_paths:
            clean = raw_p.replace("\\", "/").lstrip("./")
            if clean and is_previewable_relpath(clean) and clean not in previewable:
                previewable.append(clean)
        thought_blob = "\n\n".join(thoughts)[:4000]
        return thought_blob, ws_steps[:40], previewable[:20]

    def _persist_turn(
        self,
        *,
        turn_id: int,
        run_id: str,
        topic: StackNode,
        user_text: str,
        user_constraints: list[str],
        reply_text: str,
        turn_receipt: str,
        trace_path: str,
        original_draft: str,
        review_verdict: ReviewVerdict | None,
        tools: WorkspaceTools | None,
        execution_tier: str = "work",
        provenance: TrustTier = TrustTier.T1_HUMAN_DIRECT,
        run_res: AgentRunResult | None = None,
    ) -> dict[str, Any] | None:
        turn_changes = (
            commit_turn_snapshot_manifest(self.state_dir, turn_id, tools.turn_snapshots)
            if (tools is not None and tools.turn_snapshots)
            else None
        )
        thought_text, workstream_steps, previewable_files = self._extract_durable_artifacts(run_res, tools, turn_changes)
        parent_nid = topic.parent_ids[0] if topic.parent_ids else ""
        self._append_event(TimelineEvent(
            turn_id=turn_id,
            timestamp=now_iso_utc(),
            role="user",
            topic_id=topic.node_id,
            node_id=topic.node_id,
            parent_node_id=parent_nid,
            run_id=run_id,
            node_title=topic.title,
            text=user_text,
            constraints=user_constraints,
            est_tokens=estimate_tokens(user_text),
            execution_tier=execution_tier,
            provenance=int(provenance),
        ))
        self._append_event(TimelineEvent(
            turn_id=turn_id,
            timestamp=now_iso_utc(),
            role="assistant",
            topic_id=topic.node_id,
            node_id=topic.node_id,
            parent_node_id=parent_nid,
            run_id=run_id,
            node_title=topic.title,
            text=reply_text,
            constraints=[],
            est_tokens=estimate_tokens(reply_text),
            original_draft=original_draft if original_draft != reply_text else "",
            review_verdict=review_verdict.to_dict() if (review_verdict and review_verdict.verdict != "skipped") else None,
            trace_path=trace_path,
            execution_tier=execution_tier,
            turn_changes=turn_changes,
            provenance=int(provenance),
            thought_text=thought_text,
            workstream_steps=workstream_steps,
            previewable_files=previewable_files,
            truncated=bool(run_res.truncated) if run_res is not None else False,
        ))
        stored_reply = f"{turn_receipt}\n\n{reply_text}".strip() if turn_receipt else reply_text
        topic.steps.append(make_user_step(user_text))
        topic.steps.append(make_model_output_step(stored_reply))
        sync_node_projections(self.events, self.nodes)
        if tools is not None:
            for rel, meta in tools.read_ledger.items():
                topic.read_ledger[rel] = dict(meta)
            for mod in sorted(tools.edited_files):
                if mod not in topic.modified_files:
                    topic.modified_files.append(mod)
        for kw in _WORD_RE.findall(user_text.lower()):
            if kw not in _STOPWORDS and kw not in topic.keywords and len(topic.keywords) < 30:
                topic.keywords.append(kw)
        topic.last_active_at = now_iso_utc()
        self._save_topic(topic)
        return turn_changes


    def _emit_turn_deltas_if_needed(
        self,
        on_event: EventCallback | None,
        seen_text: bool,
        steps: list[dict[str, Any]],
        reply_text: str,
    ) -> None:
        if on_event is None or seen_text:
            return
        for idx, st in enumerate(steps):
            if st.get("type") == "thought" and st.get("summary"):
                summary_txt = extract_text_from_content(st["summary"], separator="\n\n")
                if summary_txt:
                    emit_event(on_event, "thought_delta", text=summary_txt, index=idx)
        if reply_text:
            emit_event(on_event, "text_delta", text=reply_text, index=0)

    def _emit_completion(
        self,
        on_event: EventCallback | None,
        result: ThreadTurnResult,
        run_res: AgentRunResult,
        distill_cost: float,
    ) -> None:
        in_tok = run_res.total_input_tokens or result.working_context_tokens
        cache_pct = round((run_res.total_cached_tokens / in_tok) * 100.0, 2) if in_tok > 0 else 0.0
        timings_dict = result.timings.to_dict() if result.timings is not None else None
        emit_event(
            on_event,
            "metrics",
            run_id=result.run_id,
            turn_id=result.turn_id,
            topic_id=result.topic_id,
            node_id=result.node_id,
            execution_tier=result.execution_tier,
            input_tokens=in_tok,
            cached_tokens=run_res.total_cached_tokens,
            output_tokens=run_res.total_output_tokens,
            thought_tokens=run_res.total_thought_tokens,
            cache_hit_pct=cache_pct,
            working_context_tokens=result.working_context_tokens,
            bridge_tokens=result.bridge_tokens,
            cost_usd=result.cost_usd,
            distill_cost_usd=round(distill_cost, 6),
            wall_ms=run_res.wall_ms,
            ttft_ms=run_res.last_ttft_ms,
            total_cost_usd=round(self.total_cost_usd, 6),
            peak_context_tokens=self.peak_context_tokens,
            tool_calls=result.tool_calls,
            timings=timings_dict,
        )
        node_obj = self.nodes.get(result.node_id)
        node_summary = self._compact_node_summary(node_obj, execution_tier=result.execution_tier) if node_obj is not None else None
        emit_event(
            on_event,
            "done",
            run_id=result.run_id,
            turn_id=result.turn_id,
            topic_id=result.topic_id,
            node_id=result.node_id,
            topic_title=node_obj.title if node_obj is not None else result.node_id,
            node_title=node_obj.title if node_obj is not None else result.node_id,
            execution_tier=result.execution_tier,
            reply_text=result.reply_text,
            original_draft=result.original_draft,
            halt_reason=result.halt_reason,
            truncated=bool(result.truncated),
            folded_this_turn=result.folded_this_turn,
            cost_usd=result.cost_usd,
            working_context_tokens=result.working_context_tokens,
            bridge_tokens=result.bridge_tokens,
            trace_path=result.trace_path,
            timings=timings_dict,
            node_summary=node_summary,
            turn_changes=result.turn_changes,
        )

    def _try_inject_steer(
        self,
        *,
        rid: str,
        turn_id: int,
        topic: StackNode,
        user_text: str,
        router_dec: RouterDecision,
        active_runs: ActiveRunRegistry | None,
        provenance: TrustTier,
        thread_id: str,
        on_event: EventCallback | None,
    ) -> ThreadTurnResult | None:
        if provenance != TrustTier.T1_HUMAN_DIRECT or router_dec.topic_action != "steer" or active_runs is None:
            return None
        running = active_runs.get_by_node(topic.node_id, thread_id=thread_id, exclude_run_id=rid)
        if running is None:
            return None
        msg = SteerMessage(steer_id=f"st_{uuid.uuid4().hex[:8]}", kind="guidance", text=user_text)
        running.steer_queue.push(msg)
        reply = f"Guidance sent to running `{topic.title}`."
        emit_event(
            on_event, "steer_injected", run_id=rid, target_run_id=running.run_id,
            turn_id=turn_id, topic_id=topic.node_id, node_id=topic.node_id,
            steer_id=msg.steer_id, text=user_text,
        )
        emit_event(
            on_event, "done", run_id=rid, turn_id=turn_id, topic_id=topic.node_id,
            node_id=topic.node_id, topic_title=topic.title, node_title=topic.title,
            execution_tier="fast", reply_text=reply, halt_reason="steered_active_run",
            cost_usd=0.0, working_context_tokens=0, bridge_tokens=0,
            node_summary=self._compact_node_summary(topic, execution_tier="work"),
        )
        return ThreadTurnResult(
            turn_id=turn_id, topic_id=topic.node_id, node_id=topic.node_id, run_id=rid,
            reply_text=reply, working_context_tokens=0, bridge_tokens=0,
            folded_this_turn=False, cost_usd=0.0, distill_cost_usd=0.0,
            halt_reason="steered_active_run", execution_tier="fast", router_decision=router_dec,
        )

    def _acquire_node_lock(
        self,
        *,
        rid: str,
        turn_id: int,
        topic: StackNode,
        on_event: EventCallback | None,
    ) -> threading.RLock:
        node_lock = self._lock_for_node(topic.node_id)
        if not node_lock.acquire(blocking=False):
            emit_event(
                on_event, "queued", run_id=rid, turn_id=turn_id, topic_id=topic.node_id,
                node_id=topic.node_id, node_title=topic.title, message=f"Waiting for {topic.title}...",
            )
            node_lock.acquire()
        return node_lock

    @staticmethod
    def _select_execution_config(
        *,
        router_dec: RouterDecision,
        model: str,
        fast_model: str,
        system_instruction: str,
        fast_system_instruction: str,
        thinking_level: str,
        eff_mode: str,
        lens: str = "balanced",
    ) -> tuple[Literal["fast", "work"], str, str, str, str]:
        norm_lens = (lens or "balanced").strip().lower()
        if norm_lens == "rigorous":
            return "work", model, system_instruction, "high", eff_mode
        use_fast = bool(router_dec.execution_tier == "fast" and fast_system_instruction.strip())
        if use_fast:
            return "fast", fast_model, fast_system_instruction, "minimal", eff_mode
        return "work", model, system_instruction, thinking_level, eff_mode
