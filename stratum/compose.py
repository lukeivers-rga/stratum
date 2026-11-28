"""Stage 3 Composable Topic Operations (Promote, Fold-Back, Combine, Split, Remember)."""
from __future__ import annotations

import copy
import re
import uuid
from typing import Any

from stratum.contracts import (
    ConstraintRecord,
    HandbackReceipt,
    StackNode,
    TrustTier,
    make_nonce_envelope,
    now_iso_utc,
    strip_bidi_and_control,
)
from stratum.engine import (
    estimate_tokens,
    extract_text_from_content,
    make_model_output_step,
    make_user_step,
)
from stratum.permanent_thread import PermanentThreadEngine, TimelineEvent
from stratum.profile_stack import ProfileTrait, UserProfileStack
from stratum.second_opinion import (
    LOCAL_READONLY_LENS_TOOLS,
    SECOND_OPINION_LENSES,
    SHARED_SECOND_OPINION_HEADER,
    SecondOpinionLens,
    fold_second_opinion_back,
    get_second_opinion_lens,
    list_second_opinion_lenses,
    run_second_opinion,
)
from stratum.counterweights import resolve_counterweight_lenses, run_counterweights
from stratum.threads import SuperThreadStore, sanitize_thread_title

ALLOWED_CONFLICT_CHOICES = frozenset({"keep_a", "keep_b", "keep_both_scoped"})
_WORD_TOK_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{1,}")
_NUM_RE = re.compile(r"\b\d+(?:\.\d+)?(?:\s*(?:ms|s|sec|min|m|h|hr|hours|d|days|kb|mb|gb|%|usd|\$))?\b", re.IGNORECASE)
_STOP_WORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "have", "must", "never", "always",
    "only", "not", "use", "using", "keep", "make", "sure", "all", "any", "into", "over",
    "rule", "constraint", "decision", "should", "will", "can", "are", "was", "were",
})
_NEG_POLARITY_RE = re.compile(r"\b(?:never|forbid|forbidden|ban|banned|zero|no\s+new|do\s+not|don't|disallow|block|disable|avoid|without)\b", re.IGNORECASE)
_POS_POLARITY_RE = re.compile(r"\b(?:must|always|require|required|add|enable|allow|use|install|include|enforce)\b", re.IGNORECASE)


class MergeConflictPendingError(RuntimeError):
    """Raised when attempting to run a turn on a merged node with unresolved constraint conflicts."""

    def __init__(self, node_id: str, conflicts: list[dict[str, Any]]) -> None:
        super().__init__(f"Resolve {len(conflicts)} rule conflict(s) before continuing in `{node_id}`.")
        self.node_id = node_id
        self.conflicts = conflicts



def _content_tokens(text: str) -> set[str]:
    return {w for w in _WORD_TOK_RE.findall((text or "").lower()) if w not in _STOP_WORDS}


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / float(len(a | b))


def _polarity_sign(text: str) -> int:
    has_neg = bool(_NEG_POLARITY_RE.search(text or ""))
    has_pos = bool(_POS_POLARITY_RE.search(text or ""))
    if has_neg and not has_pos:
        return -1
    if has_pos and not has_neg:
        return 1
    if has_neg:
        return -1
    return 0


def deduplicate_and_detect_conflicts(
    parents: list[StackNode],
) -> tuple[list[ConstraintRecord], list[dict[str, Any]], int]:
    """0-LLM Jaccard (>= 0.85) dedup + deterministic polarity & numeric conflict detection (<5ms)."""
    raw: list[tuple[StackNode, ConstraintRecord]] = []
    for node in parents:
        for rec in node.pinned_constraints:
            if rec.provenance != TrustTier.T1_HUMAN_DIRECT or rec.status != "active":
                continue
            raw.append((node, rec))
    raw.sort(key=lambda item: item[1].turn_id, reverse=True)

    kept: list[tuple[StackNode, ConstraintRecord, set[str]]] = []
    deduped = 0
    for node, rec in raw:
        toks = _content_tokens(rec.text)
        if any(_jaccard(toks, existing_toks) >= 0.85 for _, _, existing_toks in kept):
            deduped += 1
            continue
        kept.append((node, rec, toks))

    conflicts: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for i in range(len(kept)):
        node_a, rec_a, toks_a = kept[i]
        pol_a = _polarity_sign(rec_a.text)
        nums_a = set(_NUM_RE.findall(rec_a.text.lower()))
        for j in range(i + 1, len(kept)):
            node_b, rec_b, toks_b = kept[j]
            if node_a.node_id == node_b.node_id:
                continue
            shared = toks_a & toks_b
            if not shared:
                continue
            pol_b = _polarity_sign(rec_b.text)
            nums_b = set(_NUM_RE.findall(rec_b.text.lower()))
            reason = ""
            if pol_a != 0 and pol_b != 0 and pol_a != pol_b and len(shared) >= 1:
                reason = f"Opposing rules on {', '.join(sorted(shared)[:3])}"
            elif nums_a and nums_b and nums_a != nums_b and len(shared) >= 2:
                reason = f"Conflicting numeric bounds on {', '.join(sorted(shared)[:3])}"
            if reason:
                pair_key = tuple(sorted((rec_a.constraint_id, rec_b.constraint_id)))
                if pair_key in seen_pairs:
                    continue
                seen_pairs.add(pair_key)
                conflicts.append({
                    "conflict_id": f"cf_{uuid.uuid4().hex[:8]}",
                    "rule_a": rec_a.text,
                    "source_a": node_a.title,
                    "source_node_a": node_a.node_id,
                    "constraint_id_a": rec_a.constraint_id,
                    "rule_b": rec_b.text,
                    "source_b": node_b.title,
                    "source_node_b": node_b.node_id,
                    "constraint_id_b": rec_b.constraint_id,
                    "reason": reason,
                })

    conflict_ids = {c["constraint_id_a"] for c in conflicts} | {c["constraint_id_b"] for c in conflicts}
    active_rules = [rec for _, rec, _ in kept if rec.constraint_id not in conflict_ids]
    return active_rules, conflicts, deduped


def _pack_parent_checkpoint_seed(parent: StackNode, *, max_chars: int = 3600) -> list[dict[str, Any]]:
    """Build compact Step 0 seed steps for one parent node (nonce-fencing T2+ content)."""
    if parent.checkpoints:
        body = "\n\n".join(parent.checkpoints[-2:])
    else:
        snippets = [
            f"[{st.get('type', 'step')}]: {extract_text_from_content(st.get('content'))[:450]}"
            for st in parent.steps[-6:]
            if extract_text_from_content(st.get("content")).strip()
        ]
        body = "\n".join(snippets)
    body = body.strip()[:max_chars]
    if not body:
        return []
    if int(parent.taint_level) >= int(TrustTier.T2_LOCAL_WORKSPACE):
        body = make_nonce_envelope(
            "archived_data",
            body,
            attrs={"taint": f"T{int(parent.taint_level)}", "source_node": parent.node_id},
            prefix="m",
        )
    return [
        make_user_step(f"[Combined context from `{parent.title}`]\n{body}"),
        make_model_output_step(f"Loaded context from `{parent.title}`."),
    ]


def _union_safe_read_ledger(parents: list[StackNode]) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Union parent read_ledgers while evicting any path present in any parent's modified_files."""
    modified_union: set[str] = set()
    for p in parents:
        modified_union.update(p.modified_files)
    merged_ledger: dict[str, dict[str, Any]] = {}
    evicted: list[str] = []
    for p in parents:
        for rel, meta in p.read_ledger.items():
            if rel in modified_union:
                if rel not in evicted:
                    evicted.append(rel)
                continue
            merged_ledger[rel] = copy.deepcopy(meta)
    return merged_ledger, sorted(evicted)


def combine_topics_to_thread(
    thread_store: SuperThreadStore,
    *,
    node_ids: list[str],
    source_thread_id: str | None = None,
    title: str = "",
) -> dict[str, Any]:
    """Combine 2+ topics into a new Super-Thread (`$0.00`, parents untouched, stale files evicted)."""
    src_tid = thread_store.resolve_thread_id(source_thread_id, allow_archived=True)
    src_eng = thread_store.get_engine(src_tid)
    unique_ids = list(dict.fromkeys(str(n).strip() for n in node_ids if str(n).strip()))
    if len(unique_ids) < 2:
        raise ValueError("Select at least 2 distinct topics to combine.")
    parents: list[StackNode] = []
    for nid in unique_ids:
        node = src_eng.nodes.get(nid)
        if node is None:
            raise KeyError(f"Topic not found in thread `{src_tid}`: {nid!r}")
        parents.append(node)

    active_rules, conflicts, deduped_count = deduplicate_and_detect_conflicts(parents)
    merged_taint = TrustTier(max(int(p.taint_level) for p in parents))
    has_t3 = any(int(p.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED) for p in parents)
    has_clean = any(int(p.taint_level) < int(TrustTier.T3_EXTERNAL_UNTRUSTED) for p in parents)
    taint_notice = ""
    if has_t3 and has_clean:
        t3_titles = ", ".join(p.title for p in parents if int(p.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED))
        taint_notice = (
            f"Includes external data from {t3_titles}. "
            "Workspace edits and shell commands will ask for approval first."
        )

    merged_ledger, evicted = _union_safe_read_ledger(parents)
    seed_steps: list[dict[str, Any]] = []
    merged_sources: list[str] = []
    merged_note_ids: list[str] = []
    for p in parents:
        for src in p.taint_sources:
            if src not in merged_sources:
                merged_sources.append(src)
        for nid in getattr(p, "attached_note_ids", []):
            if nid and nid not in merged_note_ids:
                merged_note_ids.append(nid)
        seed_steps.extend(_pack_parent_checkpoint_seed(p, max_chars=max(1200, 12000 // len(parents))))

    parent_titles = [p.title for p in parents]
    clean_title = sanitize_thread_title(title, fallback=sanitize_thread_title(" + ".join(parent_titles[:3]), fallback="Combined thread"))
    new_meta = thread_store.create_thread(
        title=clean_title, origin="merged_topics", source_node_ids=unique_ids, parent_thread_id=src_tid, activate=True,
    )
    dst_eng = thread_store.get_engine(new_meta.thread_id)
    merged_node_id = f"combined_{'_'.join(p.node_id[:10] for p in parents[:2])}_{uuid.uuid4().hex[:4]}"
    merged_node = StackNode(
        node_id=merged_node_id, title=clean_title, parent_ids=tuple(unique_ids), relation="merge",
        visibility="thread", pinned_to_index=True, taint_level=merged_taint, taint_sources=merged_sources,
        seed_steps=seed_steps, read_ledger=merged_ledger, pinned_constraints=list(active_rules),
        unresolved_conflicts=list(conflicts),
        taint_crossing_notice=taint_notice, attached_note_ids=merged_note_ids,
    )
    dst_eng.nodes[merged_node_id] = merged_node
    for r in active_rules:
        dst_eng.pin_constraint(merged_node_id, r.text, turn_id=r.turn_id, scope=r.scope, provenance=TrustTier.T1_HUMAN_DIRECT)
    dst_eng.save_topic(merged_node)

    return {
        "thread": new_meta.to_dict(),
        "node_id": merged_node_id,
        "merge_summary": {
            "parent_titles": parent_titles,
            "files_remembered": len(merged_ledger),
            "evicted_modified_files": evicted,
            "deduped_count": deduped_count,
            "conflicts": conflicts,
            "taint_crossing_notice": taint_notice,
        },
    }


def resolve_merge_conflicts(
    thread_store: SuperThreadStore,
    *,
    resolutions: list[dict[str, Any]],
    thread_id: str | None = None,
    node_id: str | None = None,
) -> dict[str, Any]:
    """Apply explicit user conflict choices (`keep_a` | `keep_b` | `keep_both_scoped`), unlocking Turn 1."""
    tid = thread_store.resolve_thread_id(thread_id, allow_archived=False)
    eng = thread_store.get_engine(tid)
    target = eng.nodes.get(node_id) if node_id else next((n for n in eng.nodes.values() if n.unresolved_conflicts), None)
    if target is None:
        raise KeyError("No topic with unresolved conflicts found.")

    by_id = {str(c.get("conflict_id")): c for c in target.unresolved_conflicts}
    resolved_count = 0
    for item in resolutions:
        if not isinstance(item, dict):
            raise ValueError("Each resolution must be a JSON object.")
        cid = str(item.get("conflict_id") or "").strip()
        choice = str(item.get("choice") or "").strip()
        if choice not in ALLOWED_CONFLICT_CHOICES:
            raise ValueError(f"Invalid conflict choice {choice!r}. Allowed: {sorted(ALLOWED_CONFLICT_CHOICES)}")
        conflict = by_id.pop(cid, None)
        if conflict is None:
            continue
        if choice == "keep_a":
            eng.pin_constraint(target.node_id, str(conflict["rule_a"]), scope="topic", provenance=TrustTier.T1_HUMAN_DIRECT)
        elif choice == "keep_b":
            eng.pin_constraint(target.node_id, str(conflict["rule_b"]), scope="topic", provenance=TrustTier.T1_HUMAN_DIRECT)
        else:
            scoped_a = f"[Scoped to {conflict['source_a']}] {conflict['rule_a']}"
            scoped_b = f"[Scoped to {conflict['source_b']}] {conflict['rule_b']}"
            eng.pin_constraint(target.node_id, scoped_a, scope="topic", provenance=TrustTier.T1_HUMAN_DIRECT)
            eng.pin_constraint(target.node_id, scoped_b, scope="topic", provenance=TrustTier.T1_HUMAN_DIRECT)
        resolved_count += 1

    target.unresolved_conflicts = list(by_id.values())
    eng.save_topic(target)
    return {
        "node_id": target.node_id,
        "resolved_count": resolved_count,
        "remaining_conflicts": list(target.unresolved_conflicts),
    }


def promote_node_to_thread(
    thread_store: SuperThreadStore,
    *,
    node_id: str,
    source_thread_id: str | None = None,
    title: str = "",
) -> dict[str, Any]:
    """Promote any Topic or Relay stage pip into its own Super-Thread (`$0.00`, `<15ms`)."""
    src_tid = thread_store.resolve_thread_id(source_thread_id, allow_archived=True)
    src_eng = thread_store.get_engine(src_tid)
    src_node = src_eng.nodes.get(node_id)
    if src_node is None:
        raise KeyError(f"Topic not found: {node_id!r}")

    clean_title = sanitize_thread_title(title, fallback=src_node.title)
    new_meta = thread_store.create_thread(
        title=clean_title,
        origin="promoted_node",
        source_node_ids=[node_id],
        parent_thread_id=src_tid,
        activate=True,
    )
    dst_eng = thread_store.get_engine(new_meta.thread_id)
    promoted = StackNode.from_dict(src_node.to_dict())
    promoted.visibility = "thread"
    promoted.auto_fold_back = False
    promoted.pinned_to_index = True
    promoted.title = clean_title
    dst_eng.nodes[promoted.node_id] = promoted
    dst_eng.save_topic(promoted)

    for ev in src_eng.events:
        if ev.node_id == node_id:
            dst_eng.append_event(TimelineEvent.from_dict(ev.to_dict()))
            dst_eng.turn_counter = max(dst_eng.turn_counter, ev.turn_id)
    for c in promoted.pinned_constraints:
        if c.provenance == TrustTier.T1_HUMAN_DIRECT and c.status == "active":
            dst_eng.pin_constraint(promoted.node_id, c.text, turn_id=c.turn_id, scope=c.scope, provenance=TrustTier.T1_HUMAN_DIRECT)

    src_node.visibility = "thread"
    src_eng.save_topic(src_node)
    return {"thread": new_meta.to_dict(), "node_id": promoted.node_id}


def _build_deterministic_5_section_summary(child_title: str, child_eng: PermanentThreadEngine, note: str = "") -> tuple[str, list[str], list[ConstraintRecord], TrustTier, list[str]]:
    modified: list[str] = []
    proposed: list[ConstraintRecord] = []
    max_taint = TrustTier.T1_HUMAN_DIRECT
    sources: list[str] = []
    key_lines: list[str] = []
    for n in child_eng.nodes.values():
        if int(n.taint_level) > int(max_taint):
            max_taint = n.taint_level
        for s in n.taint_sources:
            if s not in sources:
                sources.append(s)
        for m in n.modified_files:
            if m not in modified:
                modified.append(m)
        for c in n.pinned_constraints:
            if c.status == "active":
                proposed.append(c)
        if n.checkpoints:
            key_lines.append(n.checkpoints[-1][:500])
    recent_asst = [e.text[:450] for e in child_eng.events if e.role == "assistant"][-2:]
    findings = "\n".join(key_lines + recent_asst).strip() or "(No assistant output recorded yet.)"
    if note.strip():
        findings = f"{strip_bidi_and_control(note).strip()}\n\n{findings}"
    summary = (
        f"### 1. Objective\nFolded summary from `{child_title}` ({len(child_eng.events) // 2} turns).\n\n"
        f"### 2. Key Findings\n{findings[:1800]}\n\n"
        f"### 3. Artifacts Modified\n" + (", ".join(f"`{m}`" for m in modified) if modified else "None.") + "\n\n"
        f"### 4. Proposed Rules\n" + ("\n".join(f"- {c.text}" for c in proposed[:6]) if proposed else "None.") + "\n\n"
        f"### 5. Status\nCompleted and archived cleanly for inspection."
    ).replace("\u2014", " - ")
    return summary, modified, proposed, max_taint, sources


def fold_thread_back_to_parent(
    thread_store: SuperThreadStore,
    *,
    child_thread_id: str,
    target_thread_id: str | None = None,
    target_node_id: str | None = None,
    note: str = "",
) -> dict[str, Any]:
    """Fold a promoted/merged child thread back into its parent thread via a safe HandbackReceipt."""
    child_tid = thread_store.resolve_thread_id(child_thread_id, allow_archived=True)
    child_meta = thread_store.get_meta(child_tid)
    parent_tid_raw = (target_thread_id or child_meta.parent_thread_id or "main").strip()
    parent_tid = thread_store.resolve_thread_id(parent_tid_raw, allow_archived=False)
    if parent_tid == child_tid:
        raise ValueError("Cannot fold a thread back into itself.")

    child_eng = thread_store.get_engine(child_tid)
    parent_eng = thread_store.get_engine(parent_tid)
    summary, modified, proposed, max_taint, sources = _build_deterministic_5_section_summary(child_meta.title, child_eng, note=note)

    dest_node_id = (target_node_id or (child_meta.source_node_ids[0] if child_meta.source_node_ids else "")).strip()
    if not dest_node_id or dest_node_id not in parent_eng.nodes:
        dest_node_id = next(iter(parent_eng.nodes.keys()), "general")

    # Child proposed rules NEVER auto-activate in parent; enter provisional or quarantined_untrusted!
    safe_proposed: list[ConstraintRecord] = []
    for c in proposed:
        safe_proposed.append(ConstraintRecord(
            constraint_id=f"hb_{uuid.uuid4().hex[:8]}",
            text=c.text,
            source_node_id=child_tid,
            turn_id=c.turn_id,
            scope=c.scope,
            status="quarantined_untrusted" if int(max_taint) >= int(TrustTier.T2_LOCAL_WORKSPACE) else "provisional",
            provenance=max_taint if int(max_taint) >= int(TrustTier.T2_LOCAL_WORKSPACE) else c.provenance,
        ))
    receipt = HandbackReceipt(
        source_node_id=child_tid,
        relation="fold_back",
        status="completed",
        summary_5_section=summary,
        artifacts_modified=tuple(modified),
        proposed_constraints=tuple(safe_proposed),
        provenance=max_taint,
    )
    parent_node = parent_eng.apply_handback_receipt(dest_node_id, receipt)
    for src in sources:
        parent_node.escalate_taint(max_taint, src)
    parent_eng.save_topic(parent_node)

    with parent_eng.state_lock:
        parent_eng.turn_counter += 1
        hb_turn_id = parent_eng.turn_counter
    parent_eng.append_event(TimelineEvent(
        turn_id=hb_turn_id,
        timestamp=now_iso_utc(),
        role="assistant",
        topic_id=parent_node.node_id,
        node_id=parent_node.node_id,
        parent_node_id=child_tid,
        node_title=parent_node.title,
        text=summary,
        est_tokens=estimate_tokens(summary),
        execution_tier="work",
        event_kind="handback_receipt",
        provenance=int(max_taint),
    ))
    thread_store.update_thread(child_tid, archived=True)
    thread_store.select_thread(parent_tid)
    thread_store.touch_thread(parent_tid)
    return {
        "receipt": receipt.to_dict(),
        "folded_thread_id": child_tid,
        "parent_thread_id": parent_tid,
        "target_node_id": parent_node.node_id,
    }


def split_topic_from_turn(
    thread_store: SuperThreadStore,
    *,
    turn_id: int,
    thread_id: str | None = None,
    title: str = "",
) -> dict[str, Any]:
    """$0.00 mid-history split moving `turn_id` and later turns in that topic to a new child StackNode."""
    tid = thread_store.resolve_thread_id(thread_id, allow_archived=False)
    eng = thread_store.get_engine(tid)
    with eng.state_lock:
        anchor = next((e for e in eng.events if e.turn_id == turn_id), None)
        if anchor is None:
            raise KeyError(f"Turn #{turn_id} not found.")
        source_id = anchor.node_id
        source = eng.nodes.get(source_id)
        if source is None:
            raise KeyError(f"Source topic not found: {source_id!r}")

        to_move = [e for e in eng.events if e.node_id == source_id and e.turn_id >= turn_id]
        moved_turn_ids = sorted({e.turn_id for e in to_move})
        new_id = eng.spawn_fresh_topic(title or anchor.text, base_hint=title or f"{source_id}_split")
        child = eng.nodes[new_id]
        child.title = sanitize_thread_title(title, fallback=f"{source.title} (Split)")
        child.parent_ids = (source_id,)
        child.relation = "fork"
        child.pack_slug = source.pack_slug
        child.taint_level = source.taint_level
        child.taint_sources = list(source.taint_sources)
        child.read_ledger = copy.deepcopy(source.read_ledger)

        moved_steps = False
        anchor_user = next((e for e in to_move if e.role == "user"), None)
        if anchor_user is not None:
            for idx, st in enumerate(source.steps):
                if st.get("type") == "user_input" and extract_text_from_content(st.get("content")) == anchor_user.text:
                    child.steps.extend(source.steps[idx:])
                    del source.steps[idx:]
                    moved_steps = True
                    break
        if not moved_steps:
            for ev in to_move:
                child.steps.append(make_user_step(ev.text) if ev.role == "user" else make_model_output_step(ev.text))
            if source.fold_count > 0:
                source.needs_refold = True

        for ev in to_move:
            ev.topic_id = new_id
            ev.node_id = new_id
            ev.parent_node_id = source_id
            ev.node_title = child.title
        moved_set = set(moved_turn_ids)
        kept_src_cons: list[ConstraintRecord] = []
        for c in source.pinned_constraints:
            if c.turn_id in moved_set:
                child.pinned_constraints.append(ConstraintRecord(
                    constraint_id=c.constraint_id, text=c.text, source_node_id=new_id,
                    turn_id=c.turn_id, scope=c.scope, status=c.status, provenance=c.provenance,
                    valid_from=c.valid_from, valid_to=c.valid_to, superseded_by=c.superseded_by, source_sha256=c.source_sha256,
                ))
            else:
                kept_src_cons.append(c)
        source.pinned_constraints = kept_src_cons

        child_user_turns = len({e.turn_id for e in eng.events if e.node_id == new_id and e.role == "user"})
        source_user_turns = len({e.turn_id for e in eng.events if e.node_id == source_id and e.role == "user"})
        child.turn_count = child_user_turns if child_user_turns > 0 else len(moved_turn_ids)
        child.pinned_to_index = True
        source.turn_count = source_user_turns
        if source.turn_count >= 1:
            source.pinned_to_index = True
        child.last_active_at = now_iso_utc()
        eng.rewrite_events_atomic()
        eng.save_topic(source)
        eng.save_topic(child)

    return {
        "split": True,
        "source_node_id": source_id,
        "new_node_id": new_id,
        "new_node_title": child.title,
        "moved_turns": moved_turn_ids,
        "needs_refold": source.needs_refold,
    }


def remember_turn_as_rule(
    thread_store: SuperThreadStore,
    profile_stack: UserProfileStack,
    *,
    turn_id: int,
    statement: str,
    scope: str = "global",
    polarity: str = "attractor",
    thread_id: str | None = None,
) -> dict[str, Any]:
    """Quiet `... -> Remember as rule`: T1_HUMAN_DIRECT turns only, guarded by `lint_profile_trait()`."""
    tid = thread_store.resolve_thread_id(thread_id, allow_archived=True)
    eng = thread_store.get_engine(tid)
    matching = [e for e in eng.events if e.turn_id == turn_id]
    if not matching:
        raise KeyError(f"Turn #{turn_id} not found.")
    if any(int(e.provenance) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED) for e in matching):
        raise PermissionError("External/MCP-app turns cannot mint persistent Working Preferences rules.")

    clean_stmt = strip_bidi_and_control(statement).strip()
    if not clean_stmt:
        raise ValueError("Rule statement must not be empty.")
    norm_scope = scope if scope in ("global", "code", "ui", "architecture", "writing") else "global"
    norm_pol = polarity if polarity in ("attractor", "repellor") else "attractor"
    trait = ProfileTrait(
        trait_id=f"turn_{turn_id}_{uuid.uuid4().hex[:6]}",
        dimension="communication_cadence",
        scope=norm_scope,
        polarity=norm_pol,
        statement=clean_stmt,
        status="confirmed",
        confidence=0.95,
        evidence_turn_ids=[turn_id],
        evidence_snippets=[clean_stmt[:120]],
        provenance=TrustTier.T1_HUMAN_DIRECT,
    )
    saved = profile_stack.add_or_reinforce(trait)
    return {"trait": saved.to_dict(), "profile": profile_stack.to_dict()}
