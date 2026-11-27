"""Event-sourced TimelineEvent projections, cross-topic bridge, re-homing, and forget-scrubbing."""
from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

from stratum.contracts import (
    ConstraintRecord,
    HandbackReceipt,
    ReviewVerdict,
    RouterDecision,
    StackNode,
    TrustTier,
    TurnTiming,
    make_nonce_envelope,
    normalize_scope_slug,
    now_iso_utc,
)
from stratum.engine import (
    extract_text_from_content,
    make_model_output_step,
    make_user_step,
)

logger = logging.getLogger(__name__)


@dataclass
class TimelineEvent:
    turn_id: int
    timestamp: str
    role: str  # "user" | "assistant"
    topic_id: str
    text: str
    constraints: list[str] = field(default_factory=list)
    est_tokens: int = 0
    node_id: str = ""
    parent_node_id: str = ""
    run_id: str = ""
    node_title: str = ""
    original_draft: str = ""
    review_verdict: dict[str, Any] | None = None
    trace_path: str = ""
    execution_tier: str = "work"
    event_kind: str = ""
    relay_summary: dict[str, Any] | None = None
    turn_changes: dict[str, Any] | None = None
    provenance: int = int(TrustTier.T1_HUMAN_DIRECT)
    thought_text: str = ""
    workstream_steps: list[dict[str, Any]] = field(default_factory=list)
    previewable_files: list[str] = field(default_factory=list)
    truncated: bool = False

    def __post_init__(self) -> None:
        if not self.node_id:
            self.node_id = self.topic_id
        elif not self.topic_id:
            self.topic_id = self.node_id

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "turn_id": self.turn_id,
            "timestamp": self.timestamp,
            "role": self.role,
            "topic_id": self.topic_id,
            "node_id": self.node_id,
            "node_title": self.node_title or self.topic_id.replace("_", " ").title(),
            "parent_node_id": self.parent_node_id,
            "run_id": self.run_id,
            "text": self.text,
            "constraints": self.constraints,
            "est_tokens": self.est_tokens,
            "execution_tier": self.execution_tier,
            "provenance": int(self.provenance),
        }
        if self.original_draft:
            out["original_draft"] = self.original_draft
        if self.review_verdict:
            out["review_verdict"] = self.review_verdict
        if self.trace_path:
            out["trace_path"] = self.trace_path
        if self.event_kind:
            out["event_kind"] = self.event_kind
        if self.relay_summary:
            out["relay_summary"] = self.relay_summary
        if self.turn_changes:
            out["turn_changes"] = self.turn_changes
        if self.thought_text:
            out["thought_text"] = self.thought_text
        if self.workstream_steps:
            out["workstream_steps"] = self.workstream_steps
        if self.previewable_files:
            out["previewable_files"] = self.previewable_files
        if self.truncated:
            out["truncated"] = True
        return out

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TimelineEvent":
        tid = str(data.get("node_id") or data.get("topic_id") or "general")
        raw_ws = data.get("workstream_steps")
        raw_prev = data.get("previewable_files")
        return cls(
            turn_id=int(data["turn_id"]),
            timestamp=str(data.get("timestamp", "")),
            role=str(data["role"]),
            topic_id=tid,
            node_id=tid,
            parent_node_id=str(data.get("parent_node_id", "")),
            run_id=str(data.get("run_id", "")),
            node_title=str(data.get("node_title", "")),
            text=str(data["text"]),
            constraints=list(data.get("constraints", [])),
            est_tokens=int(data.get("est_tokens", 0)),
            original_draft=str(data.get("original_draft", "")),
            review_verdict=data.get("review_verdict"),
            trace_path=str(data.get("trace_path", "")),
            execution_tier=str(data.get("execution_tier") or "work"),
            event_kind=str(data.get("event_kind") or ""),
            relay_summary=data.get("relay_summary") if isinstance(data.get("relay_summary"), dict) else None,
            turn_changes=data.get("turn_changes") if isinstance(data.get("turn_changes"), dict) else None,
            provenance=int(data.get("provenance", int(TrustTier.T1_HUMAN_DIRECT))),
            thought_text=str(data.get("thought_text") or ""),
            workstream_steps=[dict(s) for s in raw_ws if isinstance(s, dict)] if isinstance(raw_ws, list) else [],
            previewable_files=[str(p) for p in raw_prev if isinstance(p, str) and p.strip()] if isinstance(raw_prev, list) else [],
            truncated=bool(data.get("truncated", False)),
        )


@dataclass
class ThreadTurnResult:
    turn_id: int
    topic_id: str
    reply_text: str
    working_context_tokens: int
    bridge_tokens: int
    folded_this_turn: bool
    cost_usd: float
    distill_cost_usd: float
    run_id: str = ""
    node_id: str = ""
    halt_reason: str = "completed"
    tool_calls: int = 0
    active_skills: list[str] = field(default_factory=list)
    review_verdict: ReviewVerdict | None = None
    trace_path: str = ""
    original_draft: str = ""
    execution_tier: Literal["fast", "work"] = "work"
    router_decision: RouterDecision | None = None
    timings: TurnTiming | None = None
    turn_changes: dict[str, Any] | None = None
    truncated: bool = False

    def __post_init__(self) -> None:
        if not self.node_id:
            self.node_id = self.topic_id




def project_node_turn_counts(events: list[TimelineEvent]) -> dict[str, int]:
    """Pure event-sourced projection of user turn counts per node_id from the append-only event log."""
    counts: dict[str, int] = {}
    for ev in events:
        if ev.role == "user":
            nid = ev.node_id or ev.topic_id
            if nid:
                counts[nid] = counts.get(nid, 0) + 1
    return counts


def sync_node_projections(events: list[TimelineEvent], nodes: dict[str, StackNode]) -> bool:
    """Reconcile mutable `StackNode.turn_count` from the append-only event log (preserving legacy seed-only nodes)."""
    if not events:
        return False
    projected = project_node_turn_counts(events)
    nodes_with_any_event = {ev.node_id or ev.topic_id for ev in events if (ev.node_id or ev.topic_id)}
    changed = False
    for nid, node in nodes.items():
        if nid in projected:
            if node.turn_count != projected[nid]:
                node.turn_count = projected[nid]
                changed = True
        elif nid in nodes_with_any_event or node.steps:
            if node.turn_count != 0:
                node.turn_count = 0
                changed = True
    return changed


def project_topic_summary(node: StackNode, events: list[TimelineEvent]) -> dict[str, Any]:
    """Pure read-only projection summarizing a StackNode against the append-only event log."""
    projected = project_node_turn_counts(events)
    tc = projected.get(node.node_id, node.turn_count) if events else node.turn_count
    return {
        "node_id": node.node_id,
        "title": node.title,
        "turn_count": tc,
        "index_visible": node.index_visible,
        "modified_files": list(node.modified_files),
    }


class _ThreadProjectionMixin:
    """Lineage, constraint pinning, merge/handback, re-home, cross-topic bridge, and forget scrubbing."""

    def _lineage_ancestors(self, node_id: str) -> set[str]:
        seen: set[str] = set()
        stack = [node_id]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            node = self.nodes.get(cur)
            if node is not None:
                for pid in node.parent_ids:
                    if pid not in seen:
                        stack.append(pid)
        return seen

    def pin_constraint(
        self,
        topic_id: str,
        constraint_text: str,
        *,
        turn_id: int | None = None,
        scope: str = "topic",
        provenance: TrustTier = TrustTier.T1_HUMAN_DIRECT,
    ) -> None:
        if provenance != TrustTier.T1_HUMAN_DIRECT:
            return
        clean = constraint_text.replace("\u2014", " - ").strip()
        if not clean:
            return
        with self._state_lock:
            tid = turn_id if turn_id is not None else self.turn_counter
            norm_scope = normalize_scope_slug(scope, fallback="topic")
            entry = {
                "turn_id": tid,
                "topic_id": topic_id,
                "text": clean,
                "scope": norm_scope,
                "status": "active",
                "provenance": int(provenance),
            }
            if not any(x["text"] == clean and x["topic_id"] == topic_id for x in self.pinned_constraints):
                self.pinned_constraints.append(entry)
            node = self.nodes.get(topic_id)
            if node is not None:
                if clean not in node.pinned_facts:
                    node.pinned_facts.append(clean)
                if not any(c.text == clean for c in node.pinned_constraints):
                    node.pinned_constraints.append(
                        ConstraintRecord(
                            constraint_id=f"c_{uuid.uuid4().hex[:8]}",
                            text=clean,
                            source_node_id=topic_id,
                            turn_id=tid,
                            scope=norm_scope,
                            status="active",
                            provenance=provenance,
                        )
                    )
                self._save_topic(node)

    def apply_handback_receipt(self, parent_node_id: str, receipt: HandbackReceipt) -> StackNode:
        """Fold a child HandbackReceipt into parent_node safely with anti-laundering quarantine."""
        with self._state_lock:
            parent = self._ensure_topic(parent_node_id, receipt.summary_5_section[:120])
            parent.escalate_taint(receipt.provenance, f"handback:{receipt.source_node_id}")
            if int(receipt.provenance) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED):
                summary_block = make_nonce_envelope(
                    "archived_data",
                    receipt.summary_5_section,
                    attrs={"taint": f"T{int(receipt.provenance)}", "source_node": receipt.source_node_id, "relation": receipt.relation},
                    prefix="h",
                )
            else:
                summary_block = receipt.summary_5_section
            parent.steps.append(make_user_step(f"[Handback from `{receipt.source_node_id}` ({receipt.status})]\n{summary_block}"))
            parent.steps.append(make_model_output_step("Handback receipt recorded."))
            for prop in receipt.proposed_constraints:
                if int(receipt.provenance) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED) or prop.provenance != TrustTier.T1_HUMAN_DIRECT:
                    quarantined = ConstraintRecord(
                        constraint_id=prop.constraint_id,
                        text=prop.text,
                        source_node_id=prop.source_node_id,
                        turn_id=prop.turn_id,
                        scope=prop.scope,
                        status="quarantined_untrusted",
                        provenance=receipt.provenance,
                    )
                    parent.pinned_constraints.append(quarantined)
                else:
                    self.pin_constraint(parent.node_id, prop.text, turn_id=prop.turn_id, scope=prop.scope, provenance=TrustTier.T1_HUMAN_DIRECT)
            parent.last_active_at = now_iso_utc()
            self._save_topic(parent)
            return parent

    def compile_merge_seed(self, parent_node_ids: list[str], *, title: str = "") -> dict[str, Any]:
        """Compile a taint-aware merged seed node combining multiple parent StackNodes safely."""
        with self._state_lock:
            parents = [self.nodes[pid] for pid in parent_node_ids if pid in self.nodes]
            if not parents:
                raise KeyError("No valid parent nodes provided for merge.")
            merged_taint = TrustTier(max(int(p.taint_level) for p in parents))
            has_t3 = any(int(p.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED) for p in parents)
            has_clean = any(int(p.taint_level) < int(TrustTier.T3_EXTERNAL_UNTRUSTED) for p in parents)
            taint_crossing_notice = ""
            if has_t3 and has_clean:
                t3_names = [p.node_id for p in parents if int(p.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED)]
                taint_crossing_notice = (
                    f"TAINT_CROSSING_NOTICE: Merging clean topic(s) with external-tainted topic(s) "
                    f"({', '.join(t3_names)}). Merged topic inherits T3_EXTERNAL_UNTRUSTED approval gates."
                )
            seed_steps: list[dict[str, Any]] = []
            merged_sources: list[str] = []
            merged_notes: list[str] = []
            for p in parents:
                for src in p.taint_sources:
                    if src not in merged_sources:
                        merged_sources.append(src)
                for nid in p.attached_note_ids:
                    if nid and nid not in merged_notes:
                        merged_notes.append(nid)
                ckpt = p.checkpoints[-1] if p.checkpoints else "\n".join(
                    extract_text_from_content(st.get("content"))[:400] for st in p.steps[-4:]
                )
                if not ckpt.strip():
                    continue
                if int(p.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED):
                    enveloped = make_nonce_envelope(
                        "archived_data",
                        ckpt,
                        attrs={"taint": f"T{int(p.taint_level)}", "source_node": p.node_id},
                        prefix="m",
                    )
                    seed_steps.append(make_user_step(f"[Merged external-tainted parent `{p.node_id}`]\n{enveloped}"))
                else:
                    seed_steps.append(make_user_step(f"[Merged parent `{p.node_id}`]\n{ckpt}"))
                seed_steps.append(make_model_output_step(f"Loaded merged context from `{p.node_id}`."))
            merged_id = f"merge_{'_'.join(p.node_id[:10] for p in parents[:2])}_{uuid.uuid4().hex[:4]}"
            merged = StackNode(
                node_id=merged_id,
                title=title or f"Merge: {', '.join(p.title for p in parents[:2])}",
                parent_ids=tuple(p.node_id for p in parents),
                relation="merge",
                taint_level=merged_taint,
                taint_sources=merged_sources,
                attached_note_ids=merged_notes,
                seed_steps=seed_steps,
            )
            self.nodes[merged_id] = merged
            self._save_topic(merged)
            return {
                "node": merged.to_dict(),
                "taint_crossing_notice": taint_crossing_notice,
                "seed_steps": seed_steps,
            }


    def rehome_turn(self, turn_id: int, target_node_id: str) -> dict[str, Any]:
        """$0.00 1-second JSON pointer move of a turn's step slice to another StackNode."""
        with self._state_lock:
            matching_events = [ev for ev in self.events if ev.turn_id == turn_id]
            if not matching_events:
                raise KeyError(f"Turn #{turn_id} not found.")
            source_id = matching_events[0].node_id
            if source_id == target_node_id:
                return {"moved": False, "turn_id": turn_id, "source_node_id": source_id, "target_node_id": target_node_id}

            target = self._ensure_topic(target_node_id, matching_events[0].text)
            source = self.nodes.get(source_id)
            if source is not None and int(source.taint_level) > int(target.taint_level):
                target.escalate_taint(source.taint_level, f"rehome_from:{source.node_id}")
            user_ev = next((e for e in matching_events if e.role == "user"), None)
            asst_ev = next((e for e in matching_events if e.role == "assistant"), None)

            moved_steps = False
            if source is not None and user_ev is not None:
                user_text = user_ev.text
                for i in range(len(source.steps) - 1, -1, -1):
                    st = source.steps[i]
                    if st.get("type") == "user_input" and extract_text_from_content(st.get("content")) == user_text:
                        end_i = i + 2 if (i + 1 < len(source.steps) and source.steps[i + 1].get("type") == "model_output") else i + 1
                        sliced = source.steps[i:end_i]
                        del source.steps[i:end_i]
                        target.steps.extend(sliced)
                        moved_steps = True
                        break
                source.turn_count = max(0, source.turn_count - 1)
                if not moved_steps and source.fold_count > 0:
                    source.needs_refold = True
                self._save_topic(source)

            if not moved_steps and user_ev is not None:
                target.steps.append(make_user_step(user_ev.text))
                if asst_ev is not None:
                    target.steps.append(make_model_output_step(asst_ev.text))

            target.turn_count += 1
            target.last_active_at = now_iso_utc()
            for ev in matching_events:
                ev.topic_id = target.node_id
                ev.node_id = target.node_id
                ev.node_title = target.title
            for c in self.pinned_constraints:
                if c.get("turn_id") == turn_id and c.get("topic_id") == source_id:
                    c["topic_id"] = target.node_id
            sync_node_projections(self.events, self.nodes)
            if source is not None:
                self._save_topic(source)
            self._rewrite_events_atomic()
            self._save_topic(target)
            return {
                "moved": True,
                "turn_id": turn_id,
                "source_node_id": source_id,
                "target_node_id": target.node_id,
                "pointer_move_only": moved_steps,
                "cost_usd": 0.0,
            }


    def build_cross_topic_bridge(self, active_topic_id: str, *, user_text: str = "") -> str:
        """Render the provenance-, status-, and lineage-filtered Cross-Topic Bridge."""
        with self._state_lock:
            node = self.nodes.get(active_topic_id)
            if node is not None and node.unanchored:
                return ""
            allowed_sources = self._lineage_ancestors(active_topic_id) | self._explicitly_referenced_topics(user_text)
            lines: list[str] = [
                f"## Cross-Topic Bridge (Active Topic: `{active_topic_id}` | Total Topics: {len(self.nodes)})",
                "### Recent Scoped Turns (T1 Lineage & Referenced Topics)",
            ]
            user_turns = [
                e for e in self.events
                if e.role == "user"
                and int(getattr(e, "provenance", int(TrustTier.T1_HUMAN_DIRECT))) <= int(TrustTier.T1_HUMAN_DIRECT)
                and (e.topic_id in allowed_sources or e.node_id in allowed_sources)
            ][-self.bridge_recent_turns :]
            if user_turns:
                for ev in user_turns:
                    snippet = " ".join(ev.text.split())[:140]
                    lines.append(f"- [Turn {ev.turn_id} | {ev.topic_id}] {snippet}")
            else:
                lines.append("- (No prior turns in this topic scope.)")

            lines.append("### Active Pinned Constraints & Decisions (Provenance & Scope Filtered)")
            eligible: list[dict[str, Any]] = []
            for item in self.pinned_constraints:
                prov = int(item.get("provenance", int(TrustTier.T1_HUMAN_DIRECT)))
                status = str(item.get("status", "active"))
                scope = str(item.get("scope", "topic"))
                src_tid = str(item.get("topic_id", ""))
                if prov != int(TrustTier.T1_HUMAN_DIRECT) or status != "active":
                    continue
                if scope == "global" or src_tid in allowed_sources:
                    eligible.append(item)
            if eligible:
                for item in eligible:
                    lines.append(f"- [Turn {item['turn_id']} | {item['topic_id']}] {item['text']}")
            else:
                lines.append("- (None recorded yet.)")

            if node is not None and node.read_ledger:
                files_list = ", ".join(f"`{p}`" for p in sorted(node.read_ledger)[:12])
                lines.append(f"### Files Already Verified in `{active_topic_id}`\n- {files_list}")

            lines.append("### Cross-Topic Index")
            for tid in sorted(self.nodes):
                t = self.nodes[tid]
                lines.append(f"- `{tid}`: {t.turn_count} turns, {t.fold_count} folds, {len(t.pinned_facts)} pinned facts")
            return "\n".join(lines).replace("\u2014", " - ")


    def _scrub_single_node(
        self,
        node: StackNode,
        *,
        turn_set: set[int],
        terms_low: list[str],
        note_id: str,
        hard_redact: bool = False,
    ) -> None:
        def _matches(txt: str) -> bool:
            low = (txt or "").lower()
            return any(t in low for t in terms_low)

        dirty = False
        if note_id and note_id in node.attached_note_ids:
            node.attached_note_ids = [n for n in node.attached_note_ids if n != note_id]
            dirty = True
        new_facts = [f for f in node.pinned_facts if not _matches(f)]
        if len(new_facts) != len(node.pinned_facts):
            node.pinned_facts = new_facts
            dirty = True
        new_cons = [c for c in node.pinned_constraints if not _matches(c.text) and c.turn_id not in turn_set]
        if len(new_cons) != len(node.pinned_constraints):
            node.pinned_constraints = new_cons
            dirty = True
        new_ckpts = ["[Forgotten by user]" if _matches(c) else c for c in node.checkpoints]
        if new_ckpts != node.checkpoints:
            node.checkpoints = new_ckpts
            node.needs_refold = True
            dirty = True
        if hard_redact and terms_low:
            joined_terms = " ".join(terms_low)
            new_kws = [k for k in node.keywords if len(k) < 4 or k.lower() not in joined_terms]
            if len(new_kws) != len(node.keywords):
                node.keywords = new_kws
                dirty = True
            t_low = (node.title or "").lower().rstrip(".")
            if _matches(node.title) or (len(t_low) >= 8 and t_low in joined_terms):
                node.title = "Redacted topic"
                dirty = True
        for step_list in (node.seed_steps, node.steps):
            for st in step_list:
                txt = extract_text_from_content(st.get("content"))
                if txt and (_matches(txt) or (note_id and note_id in txt)):
                    st["content"] = [{"type": "text", "text": "[Forgotten by user]"}]
                    node.needs_refold = True
                    dirty = True
        if dirty:
            self._save_topic(node)

    def _redact_single_event_trace(self, trace_path: str) -> None:
        if not trace_path:
            return
        tf = self.state_dir / trace_path
        if not tf.is_file():
            return
        try:
            tf.unlink()
        except OSError as exc:
            logger.debug("Failed removing redacted trace %s: %s", tf.name, exc)

    def scrub_forgotten_spans(
        self,
        *,
        affected_turns: list[tuple[str, int]] = (),
        scrub_terms: list[str] = (),
        thread_id: str = "main",
        hard_redact: bool = False,
        note_id: str = "",
    ) -> int:
        """Scrub forgotten spans from live StackNodes (and events.jsonl + traces/ when hard_redact=True)."""
        turn_set = {int(trn) for tid, trn in affected_turns if (not tid or tid == thread_id) and int(trn) > 0}
        terms_low = [t.lower().strip() for t in scrub_terms if len(t.strip()) >= 3]
        redacted_turns = 0

        def _matches(txt: str) -> bool:
            low = (txt or "").lower()
            return any(t in low for t in terms_low)

        def _event_matches_scrub(ev: TimelineEvent) -> bool:
            if ev.turn_id in turn_set or _matches(ev.text) or _matches(ev.thought_text):
                return True
            if any(_matches(p) for p in ev.previewable_files):
                return True
            return any(
                _matches(str(val))
                for step in ev.workstream_steps
                if isinstance(step, dict)
                for val in step.values()
                if isinstance(val, str)
            )

        with self._state_lock:
            for node in self.nodes.values():
                self._scrub_single_node(
                    node, turn_set=turn_set, terms_low=terms_low, note_id=note_id, hard_redact=hard_redact,
                )
            self.pinned_constraints = [
                c for c in self.pinned_constraints
                if not _matches(str(c.get("text") or "")) and int(c.get("turn_id") or 0) not in turn_set
            ]
            if not hard_redact:
                return 0
            ev_dirty = False
            for ev in self.events:
                if not _event_matches_scrub(ev):
                    continue
                ev.text = "[Redacted by user]"
                ev.original_draft = ""
                ev.constraints = []
                ev.thought_text = ""
                ev.workstream_steps = []
                ev.previewable_files = []
                self._redact_single_event_trace(ev.trace_path)
                ev.trace_path = ""
                ev_dirty = True
                redacted_turns += 1
            if ev_dirty:
                self._rewrite_events_atomic()
        return redacted_turns

    def update_event_turn_changes(self, turn_id: int, turn_changes: dict[str, Any]) -> None:
        """Persist updated `turn_changes` (e.g. after rollback) onto the matching assistant event."""
        with self._state_lock:
            changed = False
            for ev in self.events:
                if ev.turn_id == int(turn_id) and ev.role == "assistant":
                    ev.turn_changes = turn_changes
                    changed = True
            if changed:
                self._rewrite_events_atomic()
