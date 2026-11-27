"""Shared Stage 2/3/4 contracts (stdlib-only leaf module, zero internal imports).

Defines the unified composable primitive (`StackNode`), structured rules & handbacks
(`ConstraintRecord`, `HandbackReceipt`), versioned SSE event envelope (`HarnessEvent`),
mid-stream steering & cancellation primitives (`SteerQueue`, `CancellationToken`),
approval & review contracts (`ApprovalRequest`, `ApprovalDecision`, `ReviewVerdict`),
concurrency tracking (`ActiveRunRegistry`), and execution-plan schemas
(`StackExecutionPlan`, `StageSpec`).
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from stratum.contracts_runtime import (
    ActiveRunHandle,
    ActiveRunRegistry,
    ApprovalDecision,
    ApprovalRequest,
    CancellationToken,
    HarnessEvent,
    HopTiming,
    ReviewIssue,
    ReviewVerdict,
    RouterDecision,
    StackExecutionPlan,
    StageSpec,
    SteerMessage,
    SteerQueue,
    ToolTiming,
    TrustTier,
    compute_approval_nonce,
    TurnTiming,
    now_iso_utc,
)
from stratum.security import strip_bidi_and_control

_SHARED_PRIVACY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("api_key_or_token", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._-]{16,})")),
    ("local_home_path", re.compile(r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)")),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ssn_or_card", re.compile(r"\b(?:\d{3}-\d{2}-\d{4}|(?:\d{4}[-\s]?){3}\d{4})\b")),
)


def has_bidi_or_invisible(text: str) -> bool:
    """Return True when text contains BiDi override or invisible control characters."""
    return bool(re.search(r"[\u202a-\u202e\u2066-\u2069\u200b]", text or ""))


def make_nonce_envelope(
    tag: str,
    body: str,
    *,
    attrs: dict[str, str] | None = None,
    prefix: str = "d",
) -> str:
    """Wrap untrusted text in a per-call randomized-nonce XML-style envelope defeating tag breakout."""
    nonce = f"{prefix}_{secrets.token_hex(8)}"
    safe_body = (body or "").replace(nonce, "[redacted_nonce]")
    safe_body = re.sub(rf"</\s*{re.escape(tag)}\b", f"&lt;/{tag}", safe_body, flags=re.IGNORECASE)
    attr_parts = [f'{k}="{strip_bidi_and_control(str(v)).replace(chr(34), chr(39))}"' for k, v in (attrs or {}).items()]
    attr_parts.append(f'nonce="{nonce}"')
    attr_str = " ".join(attr_parts)
    return f"<{tag} {attr_str}>\n{safe_body.strip()}\n</{tag} nonce=\"{nonce}\">"


def validate_privacy_scrub(query: str, urls: list[str] | None = None) -> list[str]:
    """Return privacy violations if query or URLs contain secrets, emails, or local home paths."""
    violations: list[str] = []
    text = (query or "").strip()
    if not text:
        violations.append("Search query must not be empty.")
        return violations
    for label, rx in _SHARED_PRIVACY_PATTERNS:
        if rx.search(text):
            violations.append(f"Query rejected by privacy scrubber ({label}). Strip personal/secret data first.")
    for raw_url in (urls or []):
        u = str(raw_url).strip()
        if not u.startswith("https://"):
            violations.append(f"Only public https:// URLs are allowed in web_search: {u!r}")
        for label, rx in _SHARED_PRIVACY_PATTERNS:
            if rx.search(u):
                violations.append(f"URL rejected by privacy scrubber ({label}).")
    return violations


def _estimate_json_tokens(obj: Any) -> int:
    raw = json.dumps(obj, ensure_ascii=False)
    return math.ceil(len(raw) / 4) if raw else 0


# ---------------------------------------------------------------------------
# 1. Composable StackNode & Lineage Contracts
# ---------------------------------------------------------------------------


_SCOPE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_/-]{0,47}$")


def is_valid_scope_slug(raw: str) -> bool:
    """Return True for any clean normalized domain/constraint scope slug."""
    return bool(_SCOPE_SLUG_RE.match((raw or "").strip().lower()))


def normalize_scope_slug(raw: str, *, fallback: str = "topic") -> str:
    """Normalize any open scope label into a clean slug (preserving hierarchical `/` or `_`)."""
    clean = re.sub(r"[^a-z0-9_/-]+", "_", (raw or "").strip().lower()).strip("_/-")
    if clean and _SCOPE_SLUG_RE.match(clean):
        return clean
    return fallback


@dataclass(frozen=True)
class ConstraintRecord:
    """Scoped, evidence-linked rule shared across nodes or topics."""

    constraint_id: str
    text: str
    source_node_id: str
    turn_id: int
    scope: str = "topic"
    status: Literal["active", "provisional", "superseded", "conflict", "quarantined_untrusted"] = "active"
    provenance: TrustTier = TrustTier.T1_HUMAN_DIRECT
    valid_from: str = ""
    valid_to: str | None = None
    superseded_by: str | None = None
    source_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "constraint_id": self.constraint_id,
            "text": self.text,
            "source_node_id": self.source_node_id,
            "turn_id": self.turn_id,
            "scope": self.scope,
            "status": self.status,
            "provenance": int(self.provenance),
            "valid_from": self.valid_from,
            "valid_to": self.valid_to,
            "superseded_by": self.superseded_by,
            "source_sha256": self.source_sha256,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ConstraintRecord":
        scope = normalize_scope_slug(str(data.get("scope", "topic")), fallback="topic")
        raw_status = str(data.get("status", "active"))
        status: Any = raw_status if raw_status in ("active", "provisional", "superseded", "conflict", "quarantined_untrusted") else "active"
        raw_prov = int(data.get("provenance", int(TrustTier.T1_HUMAN_DIRECT)))
        prov = TrustTier(max(0, min(3, raw_prov)))
        return cls(
            constraint_id=str(data.get("constraint_id") or f"c_{uuid.uuid4().hex[:8]}"),
            text=str(data.get("text", "")),
            source_node_id=str(data.get("source_node_id") or data.get("topic_id") or "general"),
            turn_id=int(data.get("turn_id", 0)),
            scope=scope,
            status=status,
            provenance=prov,
            valid_from=str(data.get("valid_from") or ""),
            valid_to=data.get("valid_to"),
            superseded_by=data.get("superseded_by"),
            source_sha256=data.get("source_sha256"),
        )


@dataclass(frozen=True)
class HandbackReceipt:
    """Compact verified receipt emitted when a child node folds back into a parent."""

    source_node_id: str
    relation: str
    status: Literal["completed", "partial", "cancelled", "blocked", "failed"]
    summary_5_section: str
    artifacts_modified: tuple[str, ...] = ()
    proposed_constraints: tuple[ConstraintRecord, ...] = ()
    test_verdicts: tuple[str, ...] = ()
    cost_usd: float = 0.0
    trace_path: str = ""
    provenance: TrustTier = TrustTier.T2_LOCAL_WORKSPACE

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_node_id": self.source_node_id,
            "relation": self.relation,
            "status": self.status,
            "summary_5_section": self.summary_5_section,
            "artifacts_modified": list(self.artifacts_modified),
            "proposed_constraints": [c.to_dict() for c in self.proposed_constraints],
            "test_verdicts": list(self.test_verdicts),
            "cost_usd": round(self.cost_usd, 6),
            "trace_path": self.trace_path,
            "provenance": int(self.provenance),
        }


@dataclass
class StackNode:
    """Unified composable primitive replacing separate topics, threads, and workers."""

    node_id: str
    title: str
    parent_ids: tuple[str, ...] = ()
    relation: Literal["root", "fork", "merge", "delegate", "relay_stage"] = "root"
    visibility: Literal["ephemeral", "inline", "subagent", "thread"] = "inline"
    role: Literal["topic", "explorer", "worker", "verifier", "reviewer"] = "topic"
    status: Literal["active", "running", "folded", "archived"] = "active"
    unanchored: bool = False
    pack_slug: str = "permanent_ops"
    tools_mode: Literal["none", "readonly", "full"] = "full"
    write_scope: Literal["readonly", "shared_leased"] = "shared_leased"
    auto_fold_back: bool = False
    budget_cap_usd: float = 1.00
    turn_count: int = 0
    fold_count: int = 0
    keywords: list[str] = field(default_factory=list)
    pinned_to_index: bool = False
    needs_refold: bool = False
    taint_level: TrustTier = TrustTier.T1_HUMAN_DIRECT
    taint_sources: list[str] = field(default_factory=list)
    seed_steps: list[dict[str, Any]] = field(default_factory=list)
    steps: list[dict[str, Any]] = field(default_factory=list)
    checkpoints: list[str] = field(default_factory=list)
    read_ledger: dict[str, dict[str, Any]] = field(default_factory=dict)
    modified_files: list[str] = field(default_factory=list)
    pinned_constraints: list[ConstraintRecord] = field(default_factory=list)
    pinned_facts: list[str] = field(default_factory=list)
    unresolved_conflicts: list[dict[str, Any]] = field(default_factory=list)
    taint_crossing_notice: str = ""
    attached_note_ids: list[str] = field(default_factory=list)
    domain_scope: str = "general"
    ephemeral: bool = False
    last_active_at: str = field(default_factory=now_iso_utc)

    def escalate_taint(self, tier: TrustTier | int, source: str = "") -> TrustTier:
        """Monotonically raise node taint_level (never decays silently)."""
        next_tier = TrustTier(max(int(self.taint_level), max(0, min(3, int(tier)))))
        self.taint_level = next_tier
        clean_src = strip_bidi_and_control(source).strip()[:120]
        if clean_src and clean_src not in self.taint_sources:
            self.taint_sources.append(clean_src)
        return self.taint_level

    @property
    def topic_id(self) -> str:
        """Backward-compatible alias for Stage 1 TopicContextState callers."""
        return self.node_id

    @property
    def last_updated(self) -> str:
        """Backward-compatible alias for Stage 1 TopicContextState callers."""
        return self.last_active_at

    @last_updated.setter
    def last_updated(self, value: str) -> None:
        self.last_active_at = value

    @property
    def index_visible(self) -> bool:
        """Left Index visibility: active non-ephemeral topics (`turn_count >= 1`) show immediately; ephemeral Relay stages stay hidden."""
        if self.relation == "relay_stage" and self.visibility == "ephemeral":
            return False
        if self.visibility == "ephemeral" or self.ephemeral:
            return False
        return (
            self.visibility == "thread"
            or self.pinned_to_index
            or self.status == "running"
            or self.turn_count >= 1
            or bool(self.modified_files)
            or bool(self.pinned_constraints)
            or bool(self.pinned_facts)
        )

    def est_active_tokens(self) -> int:
        return _estimate_json_tokens(self.seed_steps) + _estimate_json_tokens(self.steps)

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "topic_id": self.node_id,
            "title": self.title,
            "parent_ids": list(self.parent_ids),
            "relation": self.relation,
            "visibility": self.visibility,
            "role": self.role,
            "status": self.status,
            "unanchored": self.unanchored,
            "pack_slug": self.pack_slug,
            "tools_mode": self.tools_mode,
            "write_scope": self.write_scope,
            "auto_fold_back": self.auto_fold_back,
            "budget_cap_usd": self.budget_cap_usd,
            "turn_count": self.turn_count,
            "fold_count": self.fold_count,
            "keywords": list(self.keywords),
            "pinned_to_index": self.pinned_to_index,
            "needs_refold": self.needs_refold,
            "taint_level": int(self.taint_level),
            "taint_label": self.taint_level.name,
            "taint_sources": list(self.taint_sources),
            "is_external_tainted": int(self.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED),
            "seed_steps": list(self.seed_steps),
            "steps": list(self.steps),
            "checkpoints": list(self.checkpoints),
            "read_ledger": dict(self.read_ledger),
            "modified_files": list(self.modified_files),
            "pinned_constraints": [c.to_dict() for c in self.pinned_constraints],
            "pinned_facts": list(self.pinned_facts),
            "unresolved_conflicts": list(self.unresolved_conflicts),
            "taint_crossing_notice": self.taint_crossing_notice,
            "attached_note_ids": list(self.attached_note_ids),
            "domain_scope": self.domain_scope,
            "ephemeral": self.ephemeral,
            "last_active_at": self.last_active_at,
            "last_updated": self.last_active_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "StackNode":
        nid = str(data.get("node_id") or data.get("topic_id") or "general")
        raw_ledger = data.get("read_ledger") or {}
        norm_ledger: dict[str, dict[str, Any]] = {}
        for k, v in raw_ledger.items():
            if isinstance(v, dict):
                norm_ledger[str(k)] = {
                    "ranges": list(v.get("ranges", [])),
                    "sha256": str(v.get("sha256", "")),
                }
            elif isinstance(v, list):
                norm_ledger[str(k)] = {"ranges": [str(x) for x in v], "sha256": ""}
        raw_constraints = [ConstraintRecord.from_dict(c) for c in data.get("pinned_constraints", []) if isinstance(c, dict)]
        pinned_facts = [str(x) for x in data.get("pinned_facts", [])]
        raw_taint = int(data.get("taint_level", int(TrustTier.T1_HUMAN_DIRECT)))
        taint_tier = TrustTier(max(0, min(3, raw_taint)))
        raw_rel = str(data.get("relation", "root"))
        rel_val: Any = raw_rel if raw_rel in ("root", "fork", "merge", "delegate", "relay_stage") else "root"
        raw_role = str(data.get("role", "topic"))
        role_val: Any = raw_role if raw_role in ("topic", "explorer", "worker", "verifier", "reviewer") else "topic"
        raw_ws = str(data.get("write_scope", "shared_leased"))
        ws_val: Any = raw_ws if raw_ws in ("readonly", "shared_leased") else "shared_leased"
        return cls(
            node_id=nid,
            title=str(data.get("title") or nid.replace("_", " ").title()),
            parent_ids=tuple(str(p) for p in data.get("parent_ids", ())),
            relation=rel_val,
            visibility=data.get("visibility", "inline"),
            role=role_val,
            status=data.get("status", "active"),
            unanchored=bool(data.get("unanchored", False)),
            pack_slug=str(data.get("pack_slug", "permanent_ops")),
            tools_mode=data.get("tools_mode", "full"),
            write_scope=ws_val,
            auto_fold_back=bool(data.get("auto_fold_back", False)),
            budget_cap_usd=float(data.get("budget_cap_usd", 1.00)),
            turn_count=int(data.get("turn_count", 0)),
            fold_count=int(data.get("fold_count", 0)),
            keywords=[str(k) for k in data.get("keywords", [])],
            pinned_to_index=bool(data.get("pinned_to_index", False)),
            needs_refold=bool(data.get("needs_refold", False)),
            taint_level=taint_tier,
            taint_sources=[str(s) for s in data.get("taint_sources", []) if str(s).strip()],
            seed_steps=list(data.get("seed_steps", [])),
            steps=list(data.get("steps", [])),
            checkpoints=[str(c) for c in data.get("checkpoints", [])],
            read_ledger=norm_ledger,
            modified_files=[str(m) for m in data.get("modified_files", [])],
            pinned_constraints=raw_constraints,
            pinned_facts=pinned_facts,
            unresolved_conflicts=[dict(x) for x in data.get("unresolved_conflicts", []) if isinstance(x, dict)],
            taint_crossing_notice=str(data.get("taint_crossing_notice") or ""),
            attached_note_ids=[str(x) for x in data.get("attached_note_ids", []) if str(x).strip()],
            domain_scope=re.sub(r"[^a-z0-9_-]+", "_", str(data.get("domain_scope") or "general").strip().lower()).strip("_") or "general",
            ephemeral=bool(data.get("ephemeral", False)),
            last_active_at=str(data.get("last_active_at") or data.get("last_updated") or now_iso_utc()),
        )




class ScopeRegistry:
    """Extensible, domain-agnostic topic and memory scope registry."""

    def __init__(self) -> None:
        self._hints: dict[str, tuple[str, ...]] = {}
        self._incompatible: dict[str, set[str]] = {}
        self._order: list[str] = []

    def register_scope(
        self,
        name: str,
        keywords: tuple[str, ...] | list[str] = (),
        *,
        incompatible_with: tuple[str, ...] | list[str] = (),
    ) -> None:
        clean = re.sub(r"[^a-z0-9_-]+", "_", (name or "").strip().lower()).strip("_")
        if not clean or clean in ("general", "global"):
            return
        kw_tuple = tuple(k.strip().lower() for k in keywords if k and k.strip())
        if clean not in self._order:
            self._order.append(clean)
        self._hints[clean] = kw_tuple
        incompat = self._incompatible.setdefault(clean, set())
        for other in incompatible_with:
            o_clean = re.sub(r"[^a-z0-9_-]+", "_", (other or "").strip().lower()).strip("_")
            if o_clean and o_clean != clean:
                incompat.add(o_clean)
                self._incompatible.setdefault(o_clean, set()).add(clean)

    def classify(self, text: str, *, fallback: str = "general") -> str:
        low = (text or "").lower()
        for scope in self._order:
            hints = self._hints.get(scope, ())
            if any(h in low for h in hints):
                return scope
        return fallback

    def incompatible_scopes(self, scope: str) -> frozenset[str]:
        clean = (scope or "").strip().lower()
        return frozenset(self._incompatible.get(clean, ()))

    def valid_scopes(self) -> frozenset[str]:
        return frozenset({"general", "global", *self._order})


DEFAULT_SCOPE_REGISTRY = ScopeRegistry()
DEFAULT_SCOPE_REGISTRY.register_scope(
    "ui",
    ("serif", "hairline", "css", "typography", "padding", "box-shadow", "button", "layout", "modal", "drawer"),
    incompatible_with=("code", "coding", "ops", "medical", "finance", "legal"),
)
DEFAULT_SCOPE_REGISTRY.register_scope(
    "writing",
    ("essay", "blog", "memo", "draft email", "newsletter", "copywriting"),
    incompatible_with=("code", "coding", "ops", "medical", "finance", "legal"),
)
DEFAULT_SCOPE_REGISTRY.register_scope(
    "ops",
    ("deploy", "cloud run", "region", "kubernetes", "terraform", "tls", "webhook", "staging", "incident", "sla"),
    incompatible_with=("ui", "writing", "medical"),
)
DEFAULT_SCOPE_REGISTRY.register_scope(
    "research",
    ("theorem", "lemma", "conjecture", "proof", "corollary", "erdos", "divisor", "number theory", "experiment", "hypothesis"),
    incompatible_with=("ui",),
)
DEFAULT_SCOPE_REGISTRY.register_scope(
    "finance",
    ("invoice", "tax", "taxes", "filing", "payroll", "accounting", "audit", "balance sheet"),
    incompatible_with=("code", "coding", "ui", "writing"),
)
DEFAULT_SCOPE_REGISTRY.register_scope(
    "legal",
    ("contract", "agreement", "exhibit", "indemnity", "clause", "msa", "dpa", "counsel"),
    incompatible_with=("code", "coding", "ui", "writing"),
)
DEFAULT_SCOPE_REGISTRY.register_scope(
    "medical",
    ("clinic", "patient", "allergy", "prescription", "diagnosis", "appointment", "doctor", "dentist"),
    incompatible_with=("code", "coding", "ui", "writing", "ops"),
)
DEFAULT_SCOPE_REGISTRY.register_scope(
    "code",
    ("python", "rust", "pytest", "refactor", "parser", "sql", "sqlite", "postgres", "mongodb", "api", "function", "bug"),
    incompatible_with=("ui", "writing", "finance", "legal", "medical"),
)
DEFAULT_SCOPE_REGISTRY.register_scope(
    "coding",
    (),
    incompatible_with=("ui", "writing", "finance", "legal", "medical"),
)


def classify_domain_scope_offline(
    text: str,
    *,
    fallback: str = "general",
    registry: ScopeRegistry | None = None,
) -> str:
    """Deterministic `<0.5ms` domain-agnostic scope classifier via `ScopeRegistry`."""
    return (registry or DEFAULT_SCOPE_REGISTRY).classify(text, fallback=fallback)
