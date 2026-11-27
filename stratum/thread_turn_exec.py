"""Turn execution lifecycle: planning, node-loop runner, post-draft review, recall, and ephemeral turns."""
from __future__ import annotations

import json
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Literal

from stratum.contracts import (
    ActiveRunRegistry,
    CancellationToken,
    ReviewVerdict,
    RouterDecision,
    StackExecutionPlan,
    StackNode,
    StageSpec,
    SteerMessage,
    SteerQueue,
    TrustTier,
    TurnTiming,
    classify_domain_scope_offline,
    make_nonce_envelope,
)
from stratum.engine import (
    DEFAULT_DISTILLER_MODEL,
    EventCallback,
    InteractionsBackend,
    emit_event,
    estimate_tokens,
    extract_text_from_content,
    make_model_output_step,
    make_user_step,
)
from stratum.folding import AgentLoopRunner, AgentRunResult, PhaseFoldingController
from stratum.media import MEDIA_DATA_FRAMING_NOTICE, estimate_media_block_tokens
from stratum.memory_consolidator import sync_commit_t1_turn
from stratum.memory_recall import MemoryRecallEngine
from stratum.profile_stack import ProfileObserver, UserProfileStack, run_recipient_experience_review
from stratum.skills import SkillPack, SkillRegistry, SkillRouter, render_active_skills_block
from stratum.taste import TasteProfile
from stratum.terrain import TerrainReport
from stratum.thread_projections import ThreadTurnResult
from stratum.thread_router import extract_constraints
from stratum.tools import WorkspaceTools


class _ThreadTurnExecMixin:
    """Turn planning, AgentLoopRunner invocation, post-draft review, recall, and off-the-record turns."""

    def _route_and_plan_turn(
        self,
        *,
        rid: str,
        user_text: str,
        explicit_topic: str | None,
        hint_topic: str | None,
        skill_registry: SkillRegistry | None,
        terrain: TerrainReport | None,
        tools: WorkspaceTools | None,
        tools_mode: str | None,
        model: str,
        thinking_level: str,
        lens: str,
        max_steps: int,
        router_backend: InteractionsBackend | None,
        fast_model: str,
        provenance: TrustTier,
        taint_source_override: str,
        on_event: EventCallback | None,
    ) -> tuple[int, StackNode, list[str], list[SkillPack], str, RouterDecision, float]:
        active_skills: list[SkillPack] = []
        if skill_registry is not None and provenance == TrustTier.T1_HUMAN_DIRECT:
            active_skills = SkillRouter(skill_registry).route(user_text, terrain=terrain)

        prior_topics = set(self.nodes.keys())
        router_dec, route_ms = self.front_door_route(
            user_text,
            explicit_topic=explicit_topic,
            hint_topic=hint_topic,
            lens=lens,
            router_backend=router_backend,
            router_model=fast_model,
            has_active_skills=bool(active_skills),
            provenance=provenance,
        )
        with self._state_lock:
            self.turn_counter += 1
            turn_id = self.turn_counter
            topic_id = router_dec.target_node_id
            topic = self.nodes[topic_id]
            if int(provenance) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED):
                topic.escalate_taint(TrustTier.T3_EXTERNAL_UNTRUSTED, taint_source_override or "external_input")
            for sk in active_skills:
                if sk.is_mcp_remote:
                    topic.escalate_taint(TrustTier.T3_EXTERNAL_UNTRUSTED, f"mcp_skill:{sk.slug}")

        user_constraints = extract_constraints(user_text, provenance=provenance)
        for c in user_constraints:
            self.pin_constraint(topic_id, c, turn_id=turn_id, provenance=provenance)
        emit_event(
            on_event, "route", run_id=rid, turn_id=turn_id, topic_id=topic_id, node_id=topic_id,
            parent_node_id=router_dec.parent_node_id or (topic.parent_ids[0] if topic.parent_ids else ""),
            topic_action=router_dec.topic_action,
            topic_title=topic.title, node_title=topic.title, is_new_topic=(topic_id not in prior_topics),
            constraints=user_constraints, total_topics=len(self.nodes),
            execution_tier=router_dec.execution_tier, route_ms=route_ms,
            router_decision=router_dec.to_dict(),
            node_summary=self._compact_node_summary(topic, execution_tier=router_dec.execution_tier),
        )
        if active_skills:
            emit_event(
                on_event, "skill_routed", run_id=rid, turn_id=turn_id, node_id=topic_id,
                skills=[{"slug": s.slug, "title": s.title, "gate": s.mechanical_gate.get("kind")} for s in active_skills],
            )
        eff_mode = tools_mode if tools_mode is not None else ("none" if tools is None else ("readonly" if tools.readonly else "full"))
        plan = StackExecutionPlan(
            plan_id=f"plan_{uuid.uuid4().hex[:8]}", run_id=rid, node_id=topic_id, turn_id=turn_id,
            total_budget_cap_usd=topic.budget_cap_usd,
            stages=(StageSpec(
                stage_id="stage_1", role="worker", pack_slug=topic.pack_slug,
                skill_slugs=tuple(s.slug for s in active_skills), model=model, thinking_level=thinking_level,
                tools_mode=eff_mode if eff_mode in ("none", "readonly", "full") else "full", max_steps=max_steps,
            ),),
        )
        emit_event(on_event, "plan_created", **plan.to_dict())
        return turn_id, topic, user_constraints, active_skills, eff_mode, router_dec, route_ms

    def _run_post_draft_checks(
        self,
        *,
        rid: str,
        turn_id: int,
        topic: StackNode,
        user_text: str,
        reply_text: str,
        turn_receipt: str,
        run_res: AgentRunResult,
        active_skills: list[SkillPack],
        skill_registry: SkillRegistry | None,
        profile_stack: UserProfileStack | None,
        review_backend: InteractionsBackend | None,
        review_model: str,
        tools: WorkspaceTools | None,
        persona_register: str,
        on_event: EventCallback | None,
    ) -> tuple[str, ReviewVerdict | None, float, float]:
        if skill_registry is not None and run_res.gate_results:
            for gr in run_res.gate_results:
                first_rule = gr.violations[0].rule if gr.violations else ""
                lesson = gr.violations[0].message if (gr.violations and gr.gate_kind != "command_check") else ""
                skill_registry.record_outcome(
                    gr.skill_slug,
                    passed=gr.passed,
                    scar_lesson=lesson,
                    rule_id=first_rule,
                    violation_count=len(gr.violations),
                )
            emit_event(on_event, "gate", run_id=rid, node_id=topic.node_id, passed=all(g.passed for g in run_res.gate_results), results=[g.to_dict() for g in run_res.gate_results])

        if profile_stack is None or run_res.halt_reason != "completed":
            return reply_text, None, 0.0, 0.0

        t_rev0 = time.monotonic()
        explicit_rev = any(s.slug == "recipient-experience-review" for s in active_skills)
        mod_files = sorted(tools.edited_files) if tools is not None else []
        changed_lines = tools.changed_lines_total if tools is not None else 0
        cmds_exec = list(tools.commands_executed) if tools is not None else []
        urls_cited = list(tools.urls_cited) if tools is not None else []
        verdict = run_recipient_experience_review(
            user_prompt=user_text, draft_text=reply_text, execution_receipt=turn_receipt,
            profile=profile_stack, scope="ui" if any(f.endswith((".html", ".css")) for f in mod_files) else "code",
            backend=review_backend, model=review_model, modified_files=mod_files,
            changed_lines=changed_lines, explicit_requested=explicit_rev, had_gate_repair=run_res.had_gate_repair,
            taint_level=int(topic.taint_level), taint_sources=list(topic.taint_sources),
            commands_executed=cmds_exec, urls_cited=urls_cited, persona_register=persona_register,
        )
        review_ms = round((time.monotonic() - t_rev0) * 1000.0, 2)
        if verdict.verdict != "skipped":
            emit_event(on_event, "review_verdict", run_id=rid, turn_id=turn_id, node_id=topic.node_id, **verdict.to_dict())
            if verdict.verdict == "revise_presentation" and verdict.revised_text:
                return verdict.revised_text, verdict, verdict.cost_usd, review_ms
        return reply_text, verdict, verdict.cost_usd, review_ms

    def _prepare_turn_request(
        self,
        *,
        topic: StackNode,
        turn_id: int,
        user_text: str,
        active_skills: list[SkillPack],
        execution_tier: Literal["fast", "work"],
        provenance: TrustTier,
        taint_source: str,
        recall_block: str = "",
        media_blocks: list[dict[str, Any]] | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any], int, int]:
        prompt_user_text = (
            make_nonce_envelope(
                "untrusted_mcp_app",
                user_text,
                attrs={"source": taint_source or "mcp_app", "taint": "T3"},
                prefix="u",
            )
            if provenance == TrustTier.T3_EXTERNAL_UNTRUSTED
            else user_text
        )
        skills_block = render_active_skills_block(active_skills, turn_id=turn_id)
        if execution_tier == "fast":
            base_prefix = [*topic.seed_steps, *topic.steps[-4:]]
            media_notice = MEDIA_DATA_FRAMING_NOTICE if media_blocks else ""
            fast_body = "\n\n".join(p for p in (recall_block, media_notice, prompt_user_text) if p and p.strip())
            turn_entry = make_user_step(fast_body, media_blocks=media_blocks)
            media_tok = sum(estimate_media_block_tokens(b) for b in (media_blocks or []))
            est_tok = estimate_tokens(json.dumps([*base_prefix, make_user_step(fast_body)])) + media_tok
            return base_prefix, turn_entry, est_tok, estimate_tokens(recall_block)
        combined_skills = "\n\n".join(p for p in (recall_block, skills_block) if p and p.strip())
        return self.build_working_request(
            topic.node_id, prompt_user_text, active_skills_block=combined_skills, media_blocks=media_blocks,
        )

    def _execute_node_loop(
        self,
        *,
        rid: str,
        turn_id: int,
        topic: StackNode,
        user_text: str,
        active_skills: list[SkillPack],
        eff_mode: str,
        execution_tier: Literal["fast", "work"],
        backend: InteractionsBackend,
        model: str,
        system_instruction: str,
        thinking_level: str,
        stream: bool,
        max_steps: int,
        tools: WorkspaceTools | None,
        steer_queue: SteerQueue | None,
        cancel_token: CancellationToken | None,
        taste_profile: TasteProfile | None,
        provenance: TrustTier,
        taint_source: str,
        on_event: EventCallback | None,
        recall_block: str = "",
        memory_store: Any = None,
        thread_id: str = "main",
        disable_web_search: bool = False,
        media_blocks: list[dict[str, Any]] | None = None,
    ) -> tuple[AgentRunResult, int, int, bool, float, bool]:
        prov_id = str(getattr(backend, "provider_id", "gemini") or "gemini")
        folded, distill_cost = self._fold_topic_if_needed(
            topic, memory_store=memory_store, thread_id=thread_id, model=model, provider=prov_id,
        )
        if folded:
            emit_event(on_event, "fold", run_id=rid, turn_id=turn_id, topic_id=topic.node_id, node_id=topic.node_id, when="pre", fold_count=topic.fold_count, distill_cost_usd=round(distill_cost, 6))

        base_prefix, turn_entry, working_tokens, bridge_tokens = self._prepare_turn_request(
            topic=topic, turn_id=turn_id, user_text=user_text, active_skills=active_skills,
            execution_tier=execution_tier, provenance=provenance, taint_source=taint_source,
            recall_block=recall_block, media_blocks=media_blocks,
        )
        sys_prompt = system_instruction or "You are a concise, precise assistant."
        emit_event(
            on_event, "stack", run_id=rid, turn_id=turn_id, topic_id=topic.node_id, node_id=topic.node_id,
            model=model, thinking_level=thinking_level, execution_tier=execution_tier,
            working_context_tokens=working_tokens, bridge_tokens=bridge_tokens, system_tokens=estimate_tokens(sys_prompt),
        )

        seen_text = False

        def _tap(ev: dict[str, Any]) -> None:
            nonlocal seen_text
            if ev.get("type") == "text_delta":
                seen_text = True
            if on_event is not None:
                on_event({"run_id": rid, "node_id": topic.node_id, "node_title": topic.title, **ev})

        controller = PhaseFoldingController(
            fold_token_threshold=self.fold_tokens,
            model=model,
            provider=prov_id,
            distiller=self.distiller,
            on_event=_tap if on_event is not None else None,
            taint_level=topic.taint_level,
        )

        def _on_tool_taint(tier: TrustTier, source: str) -> None:
            topic.escalate_taint(tier, source)
            controller.taint_level = topic.taint_level

        self._bind_tools_to_node(
            tools, topic=topic, rid=rid, tap=_tap if on_event is not None else None, on_taint=_on_tool_taint,
            memory_store=memory_store, user_text=user_text, cancel_token=cancel_token,
        )

        runner = AgentLoopRunner(
            backend=backend, tools=tools, system_instruction=sys_prompt, model=model,
            thinking_level=thinking_level, tools_mode=eff_mode, stream=stream, max_steps=max_steps,
            controller=controller, steer_queue=steer_queue, cancel_token=cancel_token,
            active_skills=active_skills, taste_profile=taste_profile,
            on_event=_tap if on_event is not None else None, emit_done=False,
            disable_web_search=disable_web_search,
        )
        emit_event(on_event, "stage_started", run_id=rid, stage_id="stage_1", node_id=topic.node_id, turn_id=turn_id)
        run_res = runner.run_turn(base_prefix, turn_entry, task_prompt=user_text, prior_read_ledger=topic.read_ledger, on_event=_tap if on_event is not None else None)
        emit_event(on_event, "stage_completed", run_id=rid, stage_id="stage_1", node_id=topic.node_id, halt_reason=run_res.halt_reason)
        return run_res, working_tokens, bridge_tokens, folded, distill_cost, seen_text

    @staticmethod
    def _bind_tools_to_node(
        tools: WorkspaceTools | None,
        *,
        topic: StackNode,
        rid: str,
        tap: EventCallback | None,
        on_taint: Callable[[TrustTier, str], None],
        memory_store: Any,
        user_text: str,
        cancel_token: CancellationToken | None,
    ) -> None:
        if tools is None:
            return
        tools.node_id, tools.node_title, tools.run_id, tools.on_event = topic.node_id, topic.title, rid, tap
        tools.taint_level, tools.taint_sources, tools.on_taint = topic.taint_level, list(topic.taint_sources), on_taint
        tools.memory_store, tools.unanchored = memory_store, bool(topic.unanchored)
        tools.attached_note_ids, tools.current_user_prompt = tuple(topic.attached_note_ids), user_text
        if cancel_token is not None:
            tools.cancel_token = cancel_token

    def _record_turn_timing_and_result(
        self,
        *,
        t_turn0: float,
        rid: str,
        turn_id: int,
        topic: StackNode,
        reply_text: str,
        raw_reply: str,
        working_tokens: int,
        bridge_tokens: int,
        folded: bool,
        distill_cost: float,
        review_cost: float,
        review_ms: float,
        route_ms: float,
        router_dec: RouterDecision,
        effective_tier: Literal["fast", "work"],
        chosen_model: str,
        run_res: AgentRunResult,
        active_skills: list[SkillPack],
        review_verdict: ReviewVerdict | None,
        trace_path: str,
        on_event: EventCallback | None,
        turn_changes: dict[str, Any] | None = None,
    ) -> ThreadTurnResult:
        total_turn_cost = round(run_res.primary_cost_usd + distill_cost + review_cost, 6)
        in_tok = run_res.total_input_tokens or working_tokens
        cache_pct = round((run_res.total_cached_tokens / in_tok) * 100.0, 2) if in_tok > 0 else 0.0
        timing = TurnTiming(
            run_id=rid,
            turn_id=turn_id,
            node_id=topic.node_id,
            route_ms=route_ms,
            router_decision=router_dec,
            execution_tier=effective_tier,
            model=chosen_model,
            hops=tuple(run_res.hop_timings),
            tools=tuple(run_res.tool_timings),
            tool_ms=round(sum(t.elapsed_ms for t in run_res.tool_timings), 2),
            review_ms=review_ms,
            total_ms=round((time.monotonic() - t_turn0) * 1000.0, 2),
            cache_hit_pct=cache_pct,
            cost_usd=total_turn_cost,
        )
        self._append_timing(timing)
        with self._state_lock:
            self.peak_context_tokens = max(self.peak_context_tokens, working_tokens)
            self.total_input_tokens += run_res.total_input_tokens or working_tokens
            self.total_cost_usd += total_turn_cost
            self.context_tokens_by_turn.append(working_tokens)
        result = ThreadTurnResult(
            turn_id=turn_id, topic_id=topic.node_id, node_id=topic.node_id, run_id=rid,
            reply_text=reply_text, working_context_tokens=working_tokens, bridge_tokens=bridge_tokens,
            folded_this_turn=folded, cost_usd=total_turn_cost, distill_cost_usd=round(distill_cost, 6),
            halt_reason=run_res.halt_reason, tool_calls=run_res.tool_calls,
            active_skills=[s.slug for s in active_skills], review_verdict=review_verdict,
            trace_path=trace_path, original_draft=raw_reply if raw_reply != reply_text else "",
            execution_tier=effective_tier, router_decision=router_dec, timings=timing,
            turn_changes=turn_changes, truncated=bool(run_res.truncated),
        )
        self._emit_completion(on_event, result, run_res, distill_cost)
        return result

    def _finalize_post_turn_state(
        self,
        *,
        rid: str,
        turn_id: int,
        topic: StackNode,
        user_text: str,
        user_constraints: list[str],
        reply_text: str,
        raw_reply: str,
        turn_receipt: str,
        trace_path: str,
        review_verdict: ReviewVerdict | None,
        tools: WorkspaceTools | None,
        profile_stack: UserProfileStack | None,
        provenance: TrustTier,
        folded: bool,
        execution_tier: str,
        on_event: EventCallback | None,
        memory_store: Any = None,
        thread_id: str = "main",
        run_res: AgentRunResult | None = None,
        model: str = "",
        provider: str = "gemini",
    ) -> tuple[bool, float, dict[str, Any] | None]:
        turn_changes = self._persist_turn(
            turn_id=turn_id, run_id=rid, topic=topic, user_text=user_text, user_constraints=user_constraints,
            reply_text=reply_text, turn_receipt=turn_receipt, trace_path=trace_path,
            original_draft=raw_reply, review_verdict=review_verdict, tools=tools,
            execution_tier=execution_tier, provenance=provenance, run_res=run_res,
        )
        if memory_store is not None and not topic.ephemeral:
            sync_commit_t1_turn(
                memory_store,
                thread_id=thread_id,
                node_id=topic.node_id,
                turn_id=turn_id,
                user_text=user_text,
                domain_scope=topic.domain_scope,
                provenance=provenance,
                constraints=user_constraints,
            )
        post_dcost = 0.0
        if not folded:
            post_folded, post_dcost = self._fold_topic_if_needed(
                topic, memory_store=memory_store, thread_id=thread_id,
                model=model or DEFAULT_DISTILLER_MODEL, provider=provider,
            )
            folded = post_folded
            if post_folded:
                emit_event(on_event, "fold", run_id=rid, turn_id=turn_id, topic_id=topic.node_id, node_id=topic.node_id, when="post", fold_count=topic.fold_count, distill_cost_usd=round(post_dcost, 6))
        if profile_stack is not None:
            observed = ProfileObserver().observe_turn(
                profile_stack, user_text=user_text, turn_id=turn_id,
                denied_notes=list(tools.denied_notes) if tools is not None else [], provenance=provenance,
            )
            if observed:
                emit_event(on_event, "profile_observed", run_id=rid, turn_id=turn_id, traits=[t.to_dict() for t in observed])
        return folded, post_dcost, turn_changes




    def _run_ephemeral_turn(
        self,
        *,
        rid: str,
        user_text: str,
        backend: InteractionsBackend,
        model: str,
        system_instruction: str,
        thinking_level: str,
        stream: bool,
        max_steps: int,
        tools: WorkspaceTools | None,
        eff_mode: str,
        steer_queue: SteerQueue | None,
        cancel_token: CancellationToken | None,
        taste_profile: TasteProfile | None,
        memory_store: Any,
        workspace_root: Path | None,
        thread_id: str,
        on_event: EventCallback | None,
        disable_web_search: bool = False,
    ) -> ThreadTurnResult:
        """Execute an Off-the-Record turn with ZERO persistent writes to disk, memory.sqlite, or profile."""
        recall_block = ""
        if memory_store is not None:
            rec = MemoryRecallEngine(memory_store, workspace_root=workspace_root).recall(
                user_text=user_text, thread_id=thread_id, node_id="ephemeral",
                domain_scope=classify_domain_scope_offline(user_text), execution_tier="work",
            )
            recall_block = rec.prompt_block
        body = f"{recall_block}\n\n{user_text}".strip() if recall_block else user_text
        turn_entry = make_user_step(body)
        seen_text = False

        def _tap(ev: dict[str, Any]) -> None:
            nonlocal seen_text
            if ev.get("type") == "text_delta":
                seen_text = True
            if on_event is not None:
                on_event({"run_id": rid, "node_id": "ephemeral", "node_title": "Off the record", "ephemeral": True, **ev})

        runner = AgentLoopRunner(
            backend=backend, tools=tools, system_instruction=system_instruction or "You are a concise, precise assistant.",
            model=model, thinking_level=thinking_level, tools_mode=eff_mode, stream=stream, max_steps=max_steps,
            steer_queue=steer_queue, cancel_token=cancel_token, taste_profile=taste_profile,
            on_event=_tap if on_event is not None else None, emit_done=False,
            disable_web_search=disable_web_search,
        )
        run_res = runner.run_turn([], turn_entry, task_prompt=user_text, on_event=_tap if on_event is not None else None)
        reply = run_res.final_text or ""
        self._emit_turn_deltas_if_needed(on_event, seen_text, run_res.last_response_steps, reply)
        emit_event(
            on_event, "done", run_id=rid, turn_id=0, topic_id="ephemeral", node_id="ephemeral",
            topic_title="Off the record", node_title="Off the record", execution_tier="work",
            reply_text=reply, halt_reason=run_res.halt_reason, truncated=bool(run_res.truncated),
            cost_usd=round(run_res.primary_cost_usd, 6), ephemeral=True,
        )
        return ThreadTurnResult(
            turn_id=0, topic_id="ephemeral", node_id="ephemeral", run_id=rid,
            reply_text=reply, working_context_tokens=estimate_tokens(body), bridge_tokens=estimate_tokens(recall_block),
            folded_this_turn=False, cost_usd=round(run_res.primary_cost_usd, 6), distill_cost_usd=0.0,
            halt_reason=run_res.halt_reason, tool_calls=run_res.tool_calls, execution_tier="work",
            truncated=bool(run_res.truncated),
        )

    def _bind_attached_notes_to_topic(
        self,
        topic: StackNode,
        attached_note_ids: list[str] | tuple[str, ...],
        memory_store: Any,
    ) -> None:
        if not attached_note_ids or memory_store is None:
            return
        seeded_blob = "\n".join(extract_text_from_content(st.get("content")) for st in topic.seed_steps)
        added_blocks: list[str] = []
        for raw_nid in dict.fromkeys(str(n or "").strip() for n in attached_note_ids if str(n or "").strip()):
            note = memory_store.get_note(raw_nid)
            if note is None:
                continue
            if raw_nid not in topic.attached_note_ids:
                topic.attached_note_ids.append(raw_nid)
            prov = int(note.get("provenance", int(TrustTier.T2_LOCAL_WORKSPACE)))
            if prov >= int(TrustTier.T3_EXTERNAL_UNTRUSTED):
                topic.escalate_taint(TrustTier(prov), f"attached_note:{raw_nid}")
                safe_title = re.sub(r"[^A-Za-z0-9 .:/_-]+", " ", str(note.get("title") or raw_nid)).strip()[:60] or raw_nid
                safe_uri = str(note.get("source_uri") or "")[:120]
                summary = f'<untrusted_pointer note_id="{raw_nid}" uri="{safe_uri}">{safe_title}</untrusted_pointer>'
            elif str(note.get("doc_type") or "") in ("image", "pdf"):
                topic.escalate_taint(TrustTier.T2_LOCAL_WORKSPACE, f"attached_media:{raw_nid}")
                summary = f"Media Attachment `{raw_nid}` ({note['title']}): {note['thesis']} (binary delivered JIT on attached turn; never stored in steps)"
            else:
                if prov >= int(TrustTier.T2_LOCAL_WORKSPACE):
                    topic.escalate_taint(TrustTier(prov), f"attached_note:{raw_nid}")
                summary = f"Stack-Note `{raw_nid}` ({note['title']}, {note['source_uri']}): {note['thesis']}\nInvariants: {note['invariants_md'][:400]}\nSections: {note['section_map_md'][:300]}"
            if raw_nid not in seeded_blob:
                added_blocks.append(summary)
                seeded_blob = f"{seeded_blob}\n{raw_nid}"
        if added_blocks:
            topic.seed_steps.append(make_user_step("[Attached Artifact Stack-Notes]\n" + "\n\n".join(added_blocks)))
            topic.seed_steps.append(make_model_output_step("Attached Stack-Notes loaded."))

    def _compute_turn_recall(
        self,
        *,
        memory_store: Any,
        workspace_root: Path | None,
        user_text: str,
        thread_id: str,
        topic: StackNode,
        router_dec: RouterDecision,
        provenance: TrustTier,
        attached_note_ids: list[str] | tuple[str, ...],
        effective_tier: Literal["fast", "work"],
        chosen_model: str,
        chosen_sys: str,
        chosen_thinking: str,
        chosen_tools_mode: str,
        work_model: str,
        work_sys: str,
        work_thinking: str,
        work_tools_mode: str,
    ) -> tuple[str, Literal["fast", "work"], str, str, str, str]:
        if memory_store is None:
            return "", effective_tier, chosen_model, chosen_sys, chosen_thinking, chosen_tools_mode
        combined_notes = list(dict.fromkeys([*topic.attached_note_ids, *(str(n) for n in attached_note_ids if n)]))
        concepts = router_dec.recall_concepts if provenance == TrustTier.T1_HUMAN_DIRECT else ()
        rec_eng = MemoryRecallEngine(memory_store, workspace_root=workspace_root)
        rec_res = rec_eng.recall(
            user_text=user_text, thread_id=thread_id, node_id=topic.node_id,
            domain_scope=topic.domain_scope, execution_tier=effective_tier,
            unanchored=topic.unanchored, lineage_ids=self._lineage_ancestors(topic.node_id),
            recall_concepts=concepts, attached_note_ids=combined_notes,
        )
        if effective_tier == "fast" and rec_res.escalate_to_work:
            effective_tier = "work"
            chosen_model, chosen_sys, chosen_thinking, chosen_tools_mode = work_model, work_sys, work_thinking, work_tools_mode
            rec_res = rec_eng.recall(
                user_text=user_text, thread_id=thread_id, node_id=topic.node_id,
                domain_scope=topic.domain_scope, execution_tier="work",
                unanchored=topic.unanchored, lineage_ids=self._lineage_ancestors(topic.node_id),
                recall_concepts=concepts, attached_note_ids=combined_notes,
            )
        return rec_res.prompt_block, effective_tier, chosen_model, chosen_sys, chosen_thinking, chosen_tools_mode
