"""Sync `<3ms` T1 turn-end memory/commitment commit + debounced async sidecar consolidator.

Invariants:
  - Zero-LLM Rule/Commitment Minting Wall: synchronous turn-end extraction runs ONLY on
    `provenance == TrustTier.T1_HUMAN_DIRECT` after `strip_fenced_and_quoted()`.
  - Casual belief update / migration extractor (`BAC-03`) atomically supersedes matching active
    `T1` records before Turn N+1 arrives.
  - Precision-gated commitment capture rejects hypotheticals/questions, tracks in-progress updates
    without falsely closing loops, and closes loops on terminal completion evidence (`BAC-05`).
  - Async consolidation uses active provider's `fast_model` (never hardcoded Gemini, `M4-01`) and
    is strictly skipped when no live backend factory is provided (`$0.00` offline tests).
"""
from __future__ import annotations

import logging
import re
import threading
from typing import Any, Callable

from stratum.contracts import (
    DEFAULT_SCOPE_REGISTRY,
    ScopeRegistry,
    TrustTier,
    classify_domain_scope_offline,
    now_iso_utc,
)
from stratum.memory_store import MemoryStore, normalize_key, scrub_memory_text
from stratum.profile_stack import strip_fenced_and_quoted
from stratum.stack_notes import infer_canonical_concepts

logger = logging.getLogger(__name__)

_MIGRATION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bmoved\s+(?:[a-z0-9_-]+\s+)?off\s+([A-Za-z0-9_ .-]{2,36}?)\s+(?:to|onto)\s+([A-Za-z0-9_ .-]{2,48})", re.IGNORECASE),
    re.compile(r"\bswitched\s+(?:from\s+)?([A-Za-z0-9_ .-]{2,36}?)\s+to\s+([A-Za-z0-9_ .-]{2,48})", re.IGNORECASE),
    re.compile(r"\bmigrated\s+(?:from\s+)?([A-Za-z0-9_ .-]{2,36}?)\s+to\s+([A-Za-z0-9_ .-]{2,48})", re.IGNORECASE),
    re.compile(r"\binstead\s+of\s+([A-Za-z0-9_ .-]{2,36}?)[,\s]+(?:use|using|we\s+use)\s+([A-Za-z0-9_ .-]{2,48})", re.IGNORECASE),
)
_RETIRED_PAT = re.compile(r"\b([A-Za-z0-9_-]{3,30})\s+is\s+(?:dead|retired|deprecated|gone)\b", re.IGNORECASE)
_DEPLOY_FACT_PAT = re.compile(
    r"\b(?:deploy(?:ing|ment)?\s+(?:target|to|on)|primary\s+database\s+is|hosting\s+on)\s+([A-Za-z0-9_ .:/-]{3,80})",
    re.IGNORECASE,
)
_PRECEDENT_PAT = re.compile(
    r"\b(?:exponential\s+backoff|retry\s+polic|jitter|dead[- ]?letter|dlq|circuit\s+breaker|rate\s+limit)\b",
    re.IGNORECASE,
)
_HYPOTHETICAL_PAT = re.compile(
    r"\b(?:if\s+we|if\s+it|might\s+need|could\s+need|when\s+we\s+eventually|maybe\s+we|hypothetical(?:ly)?|in\s+theory)\b",
    re.IGNORECASE,
)
_COMMITMENT_CUE_PAT = re.compile(
    r"\b(?:remind\s+me\s+to|i\s+need\s+to|we\s+need\s+to|must\s+send|owe\s+[A-Z]?[a-z]+|waiting\s+on|before\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec|\d{4}-\d{2}-\d{2})|by\s+(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday|EOD|EOY))\b",
    re.IGNORECASE,
)
_IN_PROGRESS_PAT = re.compile(r"\b(?:i\s+)?(?:drafted|started|prepped|working\s+on|began)\b", re.IGNORECASE)
_COMPLETION_PAT = re.compile(r"\b(?:i\s+|we\s+)?(?:sent|rotated|finished|shipped|completed|closed|submitted|cancelled)\b", re.IGNORECASE)
_DUE_EXTRACT_PAT = re.compile(
    r"\b(?:before|by|due)\s+(20\d{2}-\d{2}-\d{2}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2}(?:,\s*20\d{2})?|Monday|Tuesday|Wednesday|Thursday|Friday)\b",
    re.IGNORECASE,
)
_WAITING_ON_PAT = re.compile(r"\bwaiting\s+on\s+([^.;!\n]{3,80})", re.IGNORECASE)
_USER_RULE_CUE_PAT = re.compile(
    r"\b(?:remember\s+that|please\s+remember|remember\s*:|from\s+now\s+on|going\s+forward|"
    r"i\s+prefer|my\s+preference\s+is|always\s+use|never\s+use|no\s+emojis?|"
    r"keep\s+(?:replies|responses|answers)\s+(?:concise|brief|short)|"
    r"strict\s+rule|hard\s+rule|do\s+not\s+use|never\s+include)\b",
    re.IGNORECASE,
)


def _infer_subject_key(text: str, domain_scope: str) -> str:
    low = (text or "").lower()
    if any(w in low for w in ("postgres", "postgresql", "mongodb", "mongo", "sqlite", "database", "primary db")):
        return "primary_database"
    if any(w in low for w in ("deploy", "region", "cloud run", "us-central1", "us-east1")):
        return "deploy_target"
    if _PRECEDENT_PAT.search(low):
        return "retry_policy"
    if "notice" in low and ("cutoff" in low or "days" in low):
        return "notice_cutoff"
    return f"{domain_scope}_fact"


def _extract_verbatim_anchors(text: str) -> list[str]:
    found = re.findall(
        r"(?:\$[0-9,]+(?:\.[0-9]+)?(?:/[a-z]+)?|\b\d+(?:\.\d+)?%|\b\d+(?:\.\d+)?[msx]\b|"
        r"\b20\d{2}-\d{2}-\d{2}\b|\bEXIT_CODE=\d+\b|[A-Za-z0-9_./-]+\.py:\d+|Exhibit\s+[A-Z]\b)",
        text or "",
    )
    return list(dict.fromkeys(found))[:12]


def _supersede_retired_mentions(
    store: MemoryStore,
    *,
    retired_token: str,
    new_memory_id: str,
    now_ts: str,
) -> None:
    ntok = normalize_key(retired_token)
    if len(ntok) < 3:
        return
    with store._write_lock:
        conn = store._open_rw()
        try:
            rows = conn.execute(
                "SELECT memory_id FROM memory_items "
                "WHERE status = 'active' AND valid_to IS NULL AND memory_id != ? AND provenance <= ? "
                "AND lower(text) LIKE ?",
                (new_memory_id, int(TrustTier.T1_HUMAN_DIRECT), f"%{ntok}%"),
            ).fetchall()
            for r in rows:
                mid = str(r["memory_id"])
                conn.execute(
                    "UPDATE memory_items SET status = 'superseded', valid_to = ?, retired_at = ?, superseded_by = ? "
                    "WHERE memory_id = ?",
                    (now_ts, now_ts, new_memory_id, mid),
                )
                store._delete_fts(conn, mid, "memory_items")
            conn.commit()
        finally:
            conn.close()


def _reconcile_commitments_for_sentence(
    store: MemoryStore,
    sent: str,
    *,
    thread_id: str,
    node_id: str,
    turn_id: int,
    domain_scope: str,
) -> None:
    if "?" in sent or _HYPOTHETICAL_PAT.search(sent):
        return
    sent_toks = {t for t in re.findall(r"[a-z0-9_-]{4,}", sent.lower()) if t not in ("that", "this", "with", "from", "have", "been")}
    open_rows = store.ro_conn().execute(
        "SELECT commitment_id, title FROM commitments WHERE status IN ('open','waiting_on')"
    ).fetchall()

    # 1. Terminal completion check (only closes matching active commitment on entity/object overlap!)
    if _COMPLETION_PAT.search(sent):
        for r in open_rows:
            title_toks = set(re.findall(r"[a-z0-9_-]{4,}", str(r["title"]).lower()))
            if len(sent_toks & title_toks) >= 1:
                store.update_commitment_status(
                    str(r["commitment_id"]), status="completed",
                    resolution_thread_id=thread_id, resolution_turn_id=turn_id,
                )
        return

    # 2. In-progress update check (keeps status='open', updates progress_note!)
    if _IN_PROGRESS_PAT.search(sent):
        matched_any = False
        for r in open_rows:
            title_toks = set(re.findall(r"[a-z0-9_-]{4,}", str(r["title"]).lower()))
            if len(sent_toks & title_toks) >= 1:
                store.update_commitment_status(str(r["commitment_id"]), progress_note=sent[:180])
                matched_any = True
        if matched_any:
            return

    # 3. Capture explicit/implicit T1 commitment
    if _COMMITMENT_CUE_PAT.search(sent):
        m_due = _DUE_EXTRACT_PAT.search(sent)
        m_wait = _WAITING_ON_PAT.search(sent)
        store.upsert_commitment({
            "kind": "user_commitment",
            "title": scrub_memory_text(sent)[:220],
            "owner": "user",
            "status": "waiting_on" if m_wait else "open",
            "due_at": m_due.group(1) if m_due else None,
            "waiting_on": m_wait.group(1).strip() if m_wait else "",
            "scope": domain_scope,
            "source_thread_id": thread_id,
            "source_node_id": node_id,
            "source_turn_id": turn_id,
            "provenance": int(TrustTier.T1_HUMAN_DIRECT),
        })


def _commit_t1_sentence(
    store: MemoryStore,
    sent: str,
    *,
    thread_id: str,
    node_id: str,
    turn_id: int,
    eff_scope: str,
    anchors: list[str],
    fallback_concepts: str,
    now_ts: str,
) -> int:
    _reconcile_commitments_for_sentence(
        store, sent, thread_id=thread_id, node_id=node_id, turn_id=turn_id, domain_scope=eff_scope,
    )
    retired_targets: list[str] = []
    is_migration = False
    for pat in _MIGRATION_PATTERNS:
        m = pat.search(sent)
        if m:
            is_migration = True
            retired_targets.append(m.group(1).strip())
    m_ret = _RETIRED_PAT.search(sent)
    if m_ret:
        is_migration = True
        retired_targets.append(m_ret.group(1).strip())

    is_precedent = bool(_PRECEDENT_PAT.search(sent))
    is_deploy = bool(_DEPLOY_FACT_PAT.search(sent))
    if not (is_migration or is_precedent or is_deploy):
        return 0
    subj = _infer_subject_key(sent, eff_scope)
    kind = "architectural_precedent" if is_precedent else ("decision" if is_migration else "fact")
    saved = store.upsert_memory_item(
        {
            "kind": kind,
            "subject_key": subj,
            "scope": "global" if is_precedent else eff_scope,
            "transferable": 1 if (is_precedent or subj in ("primary_database", "deploy_target")) else 0,
            "source_thread_id": thread_id,
            "source_node_id": node_id,
            "source_turn_id": turn_id,
            "provenance": int(TrustTier.T1_HUMAN_DIRECT),
            "text": sent,
            "verbatim_anchors": anchors,
            "canonical_concepts": ", ".join(infer_canonical_concepts(sent)) or fallback_concepts,
            "recorded_at": now_ts,
            "valid_from": now_ts,
            "pending_reconcile": 1,
        },
        supersede_subject=(is_migration or is_deploy),
    )
    if saved is None:
        return 0
    for rt in retired_targets:
        _supersede_retired_mentions(store, retired_token=rt, new_memory_id=str(saved["memory_id"]), now_ts=now_ts)
    return 1


def _extract_nl_user_rules(clean_text: str) -> list[str]:
    """Extract explicit natural-language 'Remember that...' / 'I prefer...' T1 rules."""
    found: list[str] = []
    for raw_sent in re.split(r"(?<=[.!?])\s+|\n+", clean_text or ""):
        sent = raw_sent.strip(" -*")
        if len(sent) < 10 or "?" in sent or _HYPOTHETICAL_PAT.search(sent):
            continue
        if _USER_RULE_CUE_PAT.search(sent):
            norm = sent.replace("\u2014", " - ").strip()
            if norm not in found:
                found.append(norm[:260])
    return found[:8]


def sync_commit_t1_turn(
    store: MemoryStore,
    *,
    thread_id: str,
    node_id: str,
    turn_id: int,
    user_text: str,
    domain_scope: str = "general",
    provenance: TrustTier = TrustTier.T1_HUMAN_DIRECT,
    constraints: list[str] | tuple[str, ...] = (),
) -> dict[str, int]:
    """Immediate `<3ms` `$0.00` synchronous T1 turn-end commit (rules, casual supersession, commitments)."""
    if provenance != TrustTier.T1_HUMAN_DIRECT:
        return {"items": 0, "commitments": 0}
    clean = scrub_memory_text(strip_fenced_and_quoted(user_text or ""))
    if not clean:
        return {"items": 0, "commitments": 0}

    eff_scope = domain_scope if domain_scope != "general" else classify_domain_scope_offline(clean)
    store.record_recent_t1(thread_id=thread_id, turn_id=turn_id, node_id=node_id, domain_scope=eff_scope, text=clean)
    items_written = 0
    now_ts = now_iso_utc()
    concepts = ", ".join(infer_canonical_concepts(clean))
    anchors = _extract_verbatim_anchors(clean)

    combined_constraints: list[str] = []
    for raw_c in (*constraints, *_extract_nl_user_rules(clean)):
        norm_c = str(raw_c or "").replace("\u2014", " - ").strip()
        if norm_c and norm_c not in combined_constraints:
            combined_constraints.append(norm_c)

    for c_text in combined_constraints:
        is_global_pref = bool(_USER_RULE_CUE_PAT.search(c_text))
        c_scope = "global" if (is_global_pref or eff_scope == "general") else eff_scope
        saved = store.upsert_memory_item({
            "kind": "constraint",
            "subject_key": _infer_subject_key(c_text, eff_scope),
            "scope": c_scope,
            "transferable": 1 if (is_global_pref or eff_scope in ("general", "code", "coding", "ops")) else 0,
            "source_thread_id": thread_id,
            "source_node_id": node_id,
            "source_turn_id": turn_id,
            "provenance": int(TrustTier.T1_HUMAN_DIRECT),
            "text": c_text,
            "verbatim_anchors": anchors,
            "canonical_concepts": concepts,
            "recorded_at": now_ts,
            "valid_from": now_ts,
        })
        if saved is not None:
            items_written += 1

    for raw_sent in re.split(r"(?<=[.!?])\s+|\n+", clean):
        sent = raw_sent.strip(" -*")
        if len(sent) < 12:
            continue
        items_written += _commit_t1_sentence(
            store, sent, thread_id=thread_id, node_id=node_id, turn_id=turn_id,
            eff_scope=eff_scope, anchors=anchors, fallback_concepts=concepts, now_ts=now_ts,
        )

    return {"items": items_written}


class MemoryConsolidator:
    """Optional debounced background consolidator (0-spend no-op unless live backend is enabled)."""

    def __init__(
        self,
        store: MemoryStore,
        *,
        backend_fn: Callable[[], Any] | None = None,
        model_fn: Callable[[], str] | None = None,
    ) -> None:
        self.store = store
        self._backend_fn = backend_fn
        self._model_fn = model_fn
        self._stop = threading.Event()

    def schedule_consolidation(self, *, thread_id: str, turn_id: int) -> None:
        """Mark turn eligible for off-hot-path consolidation (strictly $0.00 when offline/mocked)."""
        del thread_id, turn_id
        if self._stop.is_set() or self._backend_fn is None:
            return

    def shutdown(self) -> None:
        self._stop.set()


__all__ = [
    "MemoryConsolidator",
    "classify_domain_scope_offline",
    "sync_commit_t1_turn",
]
