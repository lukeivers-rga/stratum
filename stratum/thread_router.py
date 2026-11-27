"""Front-door topic + fast/work tier routing, topic spawning, and zero-blocking parallel fork guard."""
from __future__ import annotations

import json
import logging
import re
import time
from typing import Any, Literal

from stratum.contracts import (
    DEFAULT_SCOPE_REGISTRY,
    RouterDecision,
    StackNode,
    TrustTier,
    classify_domain_scope_offline,
    make_nonce_envelope,
)
from stratum.engine import (
    DEFAULT_DISTILLER_MODEL,
    InteractionsBackend,
    extract_text_from_content,
    make_model_output_step,
    make_user_step,
)
from stratum.profile_stack import strip_fenced_and_quoted

logger = logging.getLogger(__name__)

TopicContextState = StackNode

_TOPIC_TAG_RE = re.compile(r"\[(?:topic|project)\s*:\s*([a-zA-Z0-9_-]{2,40})\]", re.IGNORECASE)
_PROJECT_MENTION_RE = re.compile(r"\bproject\s+([a-z0-9][a-z0-9_-]{0,24})\b", re.IGNORECASE)
_WORD_RE = re.compile(r"[a-z0-9][a-z0-9_-]{2,}")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "have", "what", "when", "where",
    "into", "about", "your", "please", "need", "want", "apply", "also", "then", "just",
    "make", "sure", "using", "turn", "constraint", "project", "topic", "update", "status",
})
_CONSTRAINT_CUES = (
    "constraint:", "rule:", "decision:", "approved:", "budget", "cap", "ceiling",
    "deadline", "must ", "never ", "always ", "do not ", "locked ", "limit ",
    "required", "no more than",
    "remember that", "remember:", "please remember", "from now on",
    "going forward", "i prefer", "my preference is", "no emojis", "no emoji",
    "always use", "never use",
)
_STEER_CUES = ("stop", "wait", "actually", "instead", "don't", "do not", "hold on", "change direction")
_PARALLEL_CUE_RE = re.compile(
    r"\b(?:while\s+that'?s|meanwhile|in\s+the\s+meantime|on\s+the\s+side|in\s+parallel|separately|unrelated|quick\s+side\s+question)\b",
    re.IGNORECASE,
)
_ANAPHORIC_FOLLOWUP_RE = re.compile(
    r"^(?:ok|okay|yes|yeah|yep|sure|go\s+ahead|do\s+(?:it|option|that)|apply|run|sounds\s+good|let'?s\s+do|ship|fix|what\s+about|and\s+what|why)\b",
    re.IGNORECASE,
)
_CASUAL_FAST_RE = re.compile(
    r"^(?:(?:hi|hello|hey|yo|ping|thanks|thank\s+you|good\s+(?:morning|afternoon|evening))[\s!?.]*$|"
    r".*\b(?:ping|weather|forecast|temperature|capital\s+of|joke|trivia)\b)",
    re.IGNORECASE,
)

FRONT_DOOR_ROUTER_SYSTEM_PROMPT = (
    "You are a fast semantic topic and execution-tier router for Stratum. "
    "Given an open-topic table (node_id | title | status | kind | last_turn), optional viewing hint_topic, and the latest user message, "
    'return ONLY compact JSON: {"topic_action":"continue|new|steer|parallel_fork","target_node_id":"<existing_id_or_slug>",'
    '"parent_node_id":"<running_id_if_parallel_fork_else_empty>","execution_tier":"fast|work",'
    '"domain_scope":"code|ui|writing|ops|research|finance|legal|medical|general","recall_concepts":["<0-6 normalized concepts>"],"reason":"<short>"}. '
    "Rules: "
    "(1) Keep `general` strictly for greetings and casual banter. For any substantive code, review, debugging, research, architecture, or multi-step task, set topic_action=\"new\" with a concise snake_case slug (e.g. `code_review`, `auth_fix`, `weather_check`). "
    "(2) Zero blocking on status=running nodes (3-way split): "
    "  - `steer`: ONLY when the message directly modifies, corrects, or adds criteria to the in-flight run itself (stop, wait, actually, instead, also check X in that run). "
    "  - `parallel_fork`: same domain as a running node, but an independent/side question needing its domain context without interrupting the run (set `parent_node_id` to the running node and `target_node_id` to a fresh short slug). "
    "  - `new`: unrelated domain, casual chat, or side lookup (`while that's happening...`, `meanwhile...`, weather, trivia) with a fresh slug. "
    "(3) A `Currently viewing topic` hint is soft context for natural follow-ups; ignore it whenever the message is unrelated or uses parallel phrasing. "
    "(4) Choose execution_tier=\"fast\" for greetings, casual opinions, brief definitions, or simple weather/web lookups needing zero workspace files, edits, tests, or MCP calls. Choose execution_tier=\"work\" for any code/repo/file/test/MCP/architecture/multi-step task or direct follow-up continuing an active work topic. "
    'Examples: '
    'Msg "hi" -> {"topic_action":"continue","target_node_id":"general","parent_node_id":"","execution_tier":"fast","reason":"greeting"}; '
    'Msg "do a quick review of your code" (only general open) -> {"topic_action":"new","target_node_id":"code_review","parent_node_id":"","execution_tier":"work","reason":"codebase review"}; '
    'Msg "also check for race conditions in that review" (code_review running) -> {"topic_action":"steer","target_node_id":"code_review","parent_node_id":"","execution_tier":"work","reason":"steer running review"}; '
    'Msg "what is the current release state of the harness?" (code_review running) -> {"topic_action":"parallel_fork","target_node_id":"harness_release_state","parent_node_id":"code_review","execution_tier":"work","reason":"same-domain parallel question"}; '
    'Msg "while that\'s happening, how\'s the weather?" (code_review running) -> {"topic_action":"new","target_node_id":"weather_check","parent_node_id":"","execution_tier":"fast","reason":"unrelated parallel weather lookup"}; '
    'Msg "ok do option A" (code_review idle) -> {"topic_action":"continue","target_node_id":"code_review","parent_node_id":"","execution_tier":"work","reason":"follow-up on code review"}.'
)

def _slugify(text: str) -> str:
    tokens = [w for w in _WORD_RE.findall(text.lower()) if w not in _STOPWORDS]
    if not tokens:
        return "general"
    return "_".join(tokens[:3])[:36]


def extract_constraints(
    text: str,
    *,
    provenance: TrustTier = TrustTier.T1_HUMAN_DIRECT,
) -> list[str]:
    """Extract durable constraint/decision sentences ONLY from direct human turns (fences/quotes stripped)."""
    if provenance != TrustTier.T1_HUMAN_DIRECT:
        return []
    stripped = strip_fenced_and_quoted(text)
    clean = stripped.replace("\u2014", " - ").strip()
    found: list[str] = []
    for raw_sent in re.split(r"(?<=[.!?])\s+|\n+", clean):
        sent = raw_sent.strip(" -*")
        if len(sent) < 10:
            continue
        low = sent.lower()
        if any(cue in low for cue in _CONSTRAINT_CUES) and sent not in found:
            found.append(sent[:280])
    return found


def classify_execution_tier_offline(
    user_text: str,
    *,
    lens: str = "balanced",
    target_node: StackNode | None = None,
    has_active_skills: bool = False,
    is_new_topic: bool = False,
) -> tuple[Literal["fast", "work"], str]:
    """Deterministic <1ms model-effort tier classifier (`fast` vs `work`); never strips workspace tools."""
    norm_lens = (lens or "balanced").strip().lower()
    if norm_lens == "rigorous":
        return "work", "rigorous_lens_forces_work"
    if has_active_skills:
        return "work", "active_skill_requires_work"
    text = (user_text or "").strip()
    if norm_lens == "fast":
        return "fast", "fast_lens_selected"
    if (
        not is_new_topic
        and target_node is not None
        and target_node.node_id != "general"
        and (
            target_node.modified_files
            or target_node.read_ledger
            or int(target_node.taint_level) >= int(TrustTier.T2_LOCAL_WORKSPACE)
        )
    ):
        return "work", "continuing_workspace_topic"
    if _CASUAL_FAST_RE.match(text) and "\n" not in text and len(text) <= 120 and "```" not in text:
        return "fast", "casual_or_greeting_fast_path"
    return "work", "default_work_tier"



def classify_running_overlap(user_text: str, running_node: StackNode) -> bool:
    """Return True only when user_text clearly intends to steer an already-running node."""
    low = (user_text or "").lower()
    if any(cue in low for cue in _STEER_CUES):
        return True
    q_words = {w for w in _WORD_RE.findall(low) if w not in _STOPWORDS}
    n_words = set(running_node.keywords) | set(_WORD_RE.findall(running_node.node_id.replace("_", " ")))
    return len(q_words & n_words) >= 2




class _ThreadRouterMixin:
    """Topic routing, parallel-fork spawning, and semantic front-door tier classification."""

    def _ensure_topic(self, topic_id: str, seed_text: str) -> StackNode:
        with self._state_lock:
            if topic_id in self.nodes:
                return self.nodes[topic_id]
            kws = sorted({w for w in _WORD_RE.findall(seed_text.lower()) if w not in _STOPWORDS})[:20]
            dom_scope: Any = classify_domain_scope_offline(f"{topic_id} {seed_text}")
            state = StackNode(
                node_id=topic_id,
                title=topic_id.replace("_", " ").title(),
                keywords=kws,
                domain_scope=dom_scope,
            )
            self.nodes[topic_id] = state
            self._save_topic(state)
            return state

    def route_topic(self, user_text: str, *, explicit_topic: str | None = None) -> str:
        """Route incoming message to an existing StackNode or spawn a clean one."""
        with self._state_lock:
            if explicit_topic:
                tid = re.sub(r"[^a-z0-9_-]+", "_", explicit_topic.lower()).strip("_") or "general"
                self._ensure_topic(tid, user_text)
                return tid

            tag_match = _TOPIC_TAG_RE.search(user_text)
            if tag_match:
                tid = re.sub(r"[^a-z0-9_-]+", "_", tag_match.group(1).lower()).strip("_")
                self._ensure_topic(tid, user_text)
                return tid

            proj_matches = _PROJECT_MENTION_RE.findall(user_text)
            if proj_matches:
                target_proj = f"project_{proj_matches[-1].lower()}"
                self._ensure_topic(target_proj, user_text)
                return target_proj

            if self.topic_router is not None and self.nodes:
                chosen = self.topic_router(user_text, sorted(self.nodes.keys()))
                if chosen:
                    tid = re.sub(r"[^a-z0-9_-]+", "_", chosen.lower()).strip("_")
                    self._ensure_topic(tid, user_text)
                    return tid

            q_words = {w for w in _WORD_RE.findall(user_text.lower()) if w not in _STOPWORDS}
            best_tid: str | None = None
            best_score = 0
            for tid, node in self.nodes.items():
                if node.status == "running" and not classify_running_overlap(user_text, node):
                    continue
                t_words = set(node.keywords) | set(_WORD_RE.findall(tid.replace("_", " ")))
                overlap = len(q_words & t_words)
                if overlap > best_score:
                    best_score = overlap
                    best_tid = tid

            if best_tid is not None and best_score >= 2:
                return best_tid

            base_slug = _slugify(user_text)
            tid = base_slug
            suffix = 2
            while tid in self.nodes:
                tid = f"{base_slug}_{suffix}"
                suffix += 1
            self._ensure_topic(tid, user_text)
            return tid


    def _build_compact_topic_table(self) -> str:
        with self._state_lock:
            ordered = sorted(self.nodes.values(), key=lambda x: x.last_active_at, reverse=True)[:8]
            if not ordered:
                return "(no open topics yet)"
            rows: list[str] = []
            for n in ordered:
                n_files = len(n.read_ledger) + len(n.modified_files)
                kind_lbl = f"work({n_files} files)" if (n.node_id != "general" and n_files > 0) else "chat"
                if int(n.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED):
                    last_line = "(external-tainted session)"
                elif n.steps:
                    last_line = " ".join(extract_text_from_content(n.steps[-1].get("content")).split())[:72]
                else:
                    last_line = "(empty)"
                rows.append(f"- {n.node_id} | {n.title[:32]} | {n.status} | {kind_lbl} | {last_line}")
            return "\n".join(rows)

    def _call_llm_front_door_router(
        self,
        user_text: str,
        *,
        norm_lens: str,
        hint_topic: str | None = None,
        router_backend: InteractionsBackend,
        router_model: str,
    ) -> dict[str, Any] | None:
        table = self._build_compact_topic_table()
        hint_line = f"Currently viewing topic (soft hint): {hint_topic}\n" if hint_topic else ""
        prompt = (
            f"Open topics:\n{table}\n\n"
            f"{hint_line}"
            f"Composer lens: {norm_lens}\n"
            f"User message: {user_text[:450]}\n"
            "Return compact JSON only."
        )
        try:
            resp = router_backend.create_interaction(
                model=router_model,
                system_instruction=FRONT_DOOR_ROUTER_SYSTEM_PROMPT,
                tools=[],
                input_steps=[make_user_step(prompt)],
                thinking_level="minimal",
                stream=False,
            )
            raw = "\n".join(extract_text_from_content(st.get("content")) for st in resp.steps if st.get("type") == "model_output").strip()
            if raw.startswith("```"):
                lines = raw.splitlines()
                if len(lines) >= 2 and lines[-1].strip() == "```":
                    raw = "\n".join(lines[1:-1]).strip()
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and parsed.get("topic_action") in ("continue", "new", "steer", "parallel_fork"):
                return parsed
        except Exception as exc:
            logger.debug("Front-door Flash-Lite router fell back to deterministic classifier: %s", exc)
        return None

    def _resolve_forced_topic(self, user_text: str, explicit_topic: str | None) -> str | None:
        if explicit_topic:
            return explicit_topic
        m_tag = _TOPIC_TAG_RE.search(user_text)
        if m_tag:
            return m_tag.group(1)
        proj = _PROJECT_MENTION_RE.findall(user_text)
        return f"project_{proj[-1].lower()}" if proj else None

    def _spawn_fresh_topic(self, user_text: str, *, base_hint: str = "") -> str:
        base = re.sub(r"[^a-z0-9_-]+", "_", base_hint.lower()).strip("_") if base_hint else _slugify(user_text)
        if not base or base == "general":
            base = _slugify(user_text)
        if base == "general":
            base = f"task_{len(self.nodes) + 1}"
        tid = base
        suffix = 2
        while tid in self.nodes:
            tid = f"{base}_{suffix}"
            suffix += 1
        self._ensure_topic(tid, user_text)
        return tid

    def _spawn_parallel_fork(self, parent: StackNode, user_text: str, *, base_hint: str = "") -> StackNode:
        """Spawn a non-blocking parallel child StackNode inheriting read-only context and monotonic taint."""
        tid = self._spawn_fresh_topic(user_text, base_hint=base_hint or f"{parent.node_id}_side")
        child = self.nodes[tid]
        child.parent_ids = (parent.node_id,)
        child.relation = "fork"
        child.pack_slug = parent.pack_slug
        child.taint_level = parent.taint_level
        child.taint_sources = list(parent.taint_sources)
        child.pinned_constraints = list(parent.pinned_constraints)
        child.pinned_facts = list(parent.pinned_facts)
        child.read_ledger = {k: dict(v) for k, v in parent.read_ledger.items()}
        child.checkpoints = list(parent.checkpoints[-3:])
        if parent.checkpoints:
            ckpt_blob = "\n\n".join(parent.checkpoints[-2:])
            if int(parent.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED):
                ckpt_blob = make_nonce_envelope(
                    "archived_data",
                    ckpt_blob,
                    attrs={"taint": f"T{int(parent.taint_level)}", "source_node": parent.node_id},
                    prefix="f",
                )
            child.seed_steps = [
                make_user_step(f"[Parallel fork context from running `{parent.title}`]\n{ckpt_blob}"),
                make_model_output_step("Fork context loaded."),
            ]
        self._save_topic(child)
        return child

    def _resolve_tier_decision(
        self,
        *,
        user_text: str,
        norm_lens: str,
        target_node: StackNode,
        action: Literal["continue", "new", "steer", "parallel_fork"],
        has_active_skills: bool,
        llm_choice: dict[str, Any] | None,
    ) -> tuple[Literal["fast", "work"], str]:
        off_tier, off_reason = classify_execution_tier_offline(
            user_text,
            lens=norm_lens,
            target_node=target_node,
            has_active_skills=has_active_skills,
            is_new_topic=(action in ("new", "parallel_fork")),
        )
        if llm_choice is None or llm_choice.get("execution_tier") not in ("fast", "work"):
            return off_tier, off_reason
        llm_tier: Literal["fast", "work"] = llm_choice["execution_tier"]
        reason = str(llm_choice.get("reason") or off_reason)[:120]
        if llm_tier == "work":
            return "work", reason
        text = (user_text or "").strip()
        is_anaphoric_cont = (
            action == "continue"
            and target_node.node_id != "general"
            and off_reason == "continuing_workspace_topic"
            and len(text) <= 80
            and bool(_ANAPHORIC_FOLLOWUP_RE.search(text))
        )
        force_work = (
            norm_lens == "rigorous"
            or off_reason == "active_skill_requires_work"
            or (norm_lens != "fast" and is_anaphoric_cont)
        )
        return ("work" if force_work else "fast"), reason

    def _apply_zero_blocking_running_guard(
        self,
        *,
        target_id: str,
        action: Literal["continue", "new", "steer", "parallel_fork"],
        parent_id: str,
        user_text: str,
        has_parallel_cue: bool,
        has_steer_cue: bool,
        provenance: TrustTier = TrustTier.T1_HUMAN_DIRECT,
    ) -> tuple[str, Literal["continue", "new", "steer", "parallel_fork"], str]:
        target_node = self.nodes[target_id]
        if provenance != TrustTier.T1_HUMAN_DIRECT:
            if action == "steer" or target_node.status == "running":
                return self._spawn_fresh_topic(user_text), "new", ""
            return target_id, action, parent_id
        if target_node.status != "running" or action == "steer":
            return target_id, action, parent_id
        if has_steer_cue:
            return target_id, "steer", ""
        if has_parallel_cue:
            return self._spawn_fresh_topic(user_text), "new", ""
        child = self._spawn_parallel_fork(target_node, user_text)
        return child.node_id, "parallel_fork", target_node.node_id

    def _resolve_router_domain_and_concepts(
        self,
        *,
        target_id: str,
        action: str,
        user_text: str,
        llm_choice: dict[str, Any] | None,
        provenance: TrustTier,
    ) -> tuple[str, tuple[str, ...]]:
        valid_scopes = DEFAULT_SCOPE_REGISTRY.valid_scopes()
        raw_scope = str((llm_choice or {}).get("domain_scope") or "").strip().lower()
        chosen_scope = raw_scope if raw_scope in valid_scopes else classify_domain_scope_offline(user_text)
        raw_concepts = (llm_choice or {}).get("recall_concepts")
        chosen_concepts: tuple[str, ...] = ()
        if provenance == TrustTier.T1_HUMAN_DIRECT and isinstance(raw_concepts, list):
            chosen_concepts = tuple(str(c).strip()[:48] for c in raw_concepts[:5] if str(c).strip())
        with self._state_lock:
            node_obj = self.nodes.get(target_id)
            if node_obj is not None and chosen_scope != "general" and (action in ("new", "parallel_fork") or node_obj.domain_scope == "general"):
                node_obj.domain_scope = chosen_scope
                self._save_topic(node_obj)
        return chosen_scope, chosen_concepts

    def _pick_initial_route_target(
        self,
        *,
        user_text: str,
        explicit_topic: str | None,
        forced_topic: str | None,
        has_parallel_cue: bool,
        has_steer_cue: bool,
        llm_choice: dict[str, Any] | None,
        provenance: TrustTier,
    ) -> tuple[str, Literal["continue", "new", "steer", "parallel_fork"], str]:
        prior_ids = set(self.nodes.keys())
        if llm_choice is not None:
            raw_action = str(llm_choice["topic_action"])
            raw_tid = re.sub(r"[^a-z0-9_-]+", "_", str(llm_choice.get("target_node_id") or "").lower()).strip("_")
            raw_parent = re.sub(r"[^a-z0-9_-]+", "_", str(llm_choice.get("parent_node_id") or "").lower()).strip("_")
            if raw_action == "parallel_fork" and provenance == TrustTier.T1_HUMAN_DIRECT:
                parent_node = self.nodes.get(raw_parent) or next((n for n in self.nodes.values() if n.status == "running"), None)
                if parent_node is not None:
                    child = self._spawn_parallel_fork(parent_node, user_text, base_hint=raw_tid)
                    return child.node_id, "parallel_fork", parent_node.node_id
                return self._spawn_fresh_topic(user_text, base_hint=raw_tid), "new", ""
            if raw_action in ("continue", "steer") and raw_tid in self.nodes:
                return raw_tid, ("steer" if raw_action == "steer" else "continue"), ""
            if raw_action == "new" and raw_tid:
                return self._spawn_fresh_topic(user_text, base_hint=raw_tid), "new", ""
            tid = self.route_topic(user_text, explicit_topic=explicit_topic)
            return tid, ("continue" if tid in prior_ids else "new"), ""
        if not forced_topic and has_parallel_cue and not has_steer_cue:
            return self._spawn_fresh_topic(user_text), "new", ""
        tid = self.route_topic(user_text, explicit_topic=explicit_topic)
        node_obj = self.nodes.get(tid)
        act: Literal["continue", "new", "steer", "parallel_fork"] = (
            "steer" if (tid in prior_ids and node_obj is not None and node_obj.status == "running" and has_steer_cue)
            else ("continue" if tid in prior_ids else "new")
        )
        return tid, act, ""

    def front_door_route(
        self,
        user_text: str,
        *,
        explicit_topic: str | None = None,
        hint_topic: str | None = None,
        lens: str = "balanced",
        router_backend: InteractionsBackend | None = None,
        router_model: str = DEFAULT_DISTILLER_MODEL,
        has_active_skills: bool = False,
        provenance: TrustTier = TrustTier.T1_HUMAN_DIRECT,
    ) -> tuple[RouterDecision, float]:
        """Semantic front-door topic + `fast`/`work` tier router (~250ms Flash-Lite with <1ms offline fallback)."""
        t0 = time.monotonic()
        norm_lens = (lens or "balanced").strip().lower()
        forced_topic = self._resolve_forced_topic(user_text, explicit_topic)
        has_parallel_cue = bool(_PARALLEL_CUE_RE.search(user_text or ""))
        has_steer_cue = provenance == TrustTier.T1_HUMAN_DIRECT and any(cue in (user_text or "").lower() for cue in _STEER_CUES)

        with self._state_lock:
            valid_hint = hint_topic if (hint_topic and hint_topic in self.nodes) else None
            if forced_topic and has_parallel_cue and not has_steer_cue:
                existing_forced = self.nodes.get(forced_topic)
                if existing_forced is not None and existing_forced.status == "running":
                    forced_topic, explicit_topic = None, None

        llm_choice = (
            self._call_llm_front_door_router(
                user_text, norm_lens=norm_lens, hint_topic=valid_hint,
                router_backend=router_backend, router_model=router_model,
            )
            if (router_backend is not None and not forced_topic)
            else None
        )
        with self._state_lock:
            target_id, action, parent_id = self._pick_initial_route_target(
                user_text=user_text, explicit_topic=explicit_topic, forced_topic=forced_topic,
                has_parallel_cue=has_parallel_cue, has_steer_cue=has_steer_cue,
                llm_choice=llm_choice, provenance=provenance,
            )
            target_id, action, parent_id = self._apply_zero_blocking_running_guard(
                target_id=target_id, action=action, parent_id=parent_id,
                user_text=user_text, has_parallel_cue=has_parallel_cue, has_steer_cue=has_steer_cue,
                provenance=provenance,
            )
            chosen_tier, reason = self._resolve_tier_decision(
                user_text=user_text, norm_lens=norm_lens, target_node=self.nodes[target_id],
                action=action, has_active_skills=has_active_skills, llm_choice=llm_choice,
            )
            if target_id == "general" and chosen_tier == "work" and not forced_topic:
                target_id, action = self._spawn_fresh_topic(user_text), "new"

        chosen_scope, chosen_concepts = self._resolve_router_domain_and_concepts(
            target_id=target_id, action=action, user_text=user_text, llm_choice=llm_choice, provenance=provenance,
        )
        return (
            RouterDecision(
                topic_action=action, target_node_id=target_id, parent_node_id=parent_id,
                execution_tier=chosen_tier, reason=reason, used_llm=(llm_choice is not None),
                domain_scope=chosen_scope, recall_concepts=chosen_concepts,
            ),
            round((time.monotonic() - t0) * 1000.0, 2),
        )

    def _explicitly_referenced_topics(self, user_text: str) -> set[str]:
        low = (user_text or "").lower()
        if not low:
            return set()
        refs: set[str] = set()
        for tid, node in self.nodes.items():
            tid_low = tid.lower()
            spaced = tid_low.replace("_", " ")
            title_low = node.title.lower()
            parts = [p for p in tid_low.split("_") if len(p) >= 3]
            if (
                tid_low in low
                or spaced in low
                or (len(title_low) >= 4 and title_low in low)
                or (len(parts) >= 2 and all(re.search(rf"\b{re.escape(p)}\b", low) for p in parts))
                or any(re.search(rf"\bproject\s+{re.escape(p)}\b", low) for p in parts)
            ):
                refs.add(tid)
        if any(
            p in low
            for p in ("all projects", "all topics", "across all", "every project", "cross-project", "cross-topic", "consolidated", "synthesis")
        ):
            refs.update(self.nodes.keys())
        return refs
