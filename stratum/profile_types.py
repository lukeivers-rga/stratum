"""Mechanics-only User Profile Stack data types, linter, and polish invariant checks."""
from __future__ import annotations

import json
import logging
import os
import re
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from stratum.contracts import TrustTier, is_valid_scope_slug, now_iso_utc
from stratum.packs import BANNED_BUZZWORDS

logger = logging.getLogger(__name__)

_FENCED_BLOCK_RE = re.compile(r"```[\s\S]*?```")
_INLINE_CMD_RE = re.compile(r"`([^`\n]+)`")
_URL_RE = re.compile(r"https?://[^\s)\]>\"']+")
_EXIT_CODE_RE = re.compile(r"\bEXIT_CODE=\d+\b")


def strip_fenced_and_quoted(text: str) -> str:
    """Strip markdown fenced code blocks and `>` quoted excerpts before rule/profile extraction."""
    without_fences = _FENCED_BLOCK_RE.sub(" ", text or "")
    kept_lines = [ln for ln in without_fences.splitlines() if not ln.lstrip().startswith(">")]
    return "\n".join(kept_lines).strip()


def extract_urls(text: str) -> set[str]:
    return {m.group(0).rstrip(".,;:") for m in _URL_RE.finditer(text or "")}


def verify_polish_invariants(
    original_draft: str,
    polished: str,
    *,
    actual_modified_files: list[str] | tuple[str, ...] = (),
) -> tuple[bool, str]:
    """Deterministically verify presentation polish preserved URLs, code blocks, files, exit codes, and punctuation."""
    if "\u2014" in polished:
        return False, "Polished output introduced forbidden Unicode em dash (U+2014)."

    orig_urls = extract_urls(original_draft)
    pol_urls = extract_urls(polished)
    added_urls = sorted(pol_urls - orig_urls)
    if added_urls:
        return False, f"Polished output introduced unauthorized URL(s): {', '.join(added_urls[:3])}"

    orig_fences = Counter(m.group(0).strip() for m in _FENCED_BLOCK_RE.finditer(original_draft))
    pol_fences = Counter(m.group(0).strip() for m in _FENCED_BLOCK_RE.finditer(polished))
    if orig_fences != pol_fences:
        return False, "Polished output altered fenced code blocks."

    orig_inline = Counter(m.group(1).strip() for m in _INLINE_CMD_RE.finditer(_FENCED_BLOCK_RE.sub("", original_draft)))
    pol_inline = Counter(m.group(1).strip() for m in _INLINE_CMD_RE.finditer(_FENCED_BLOCK_RE.sub("", polished)))
    if orig_inline != pol_inline:
        return False, "Polished output altered inline backticked code/commands."

    for mod_path in actual_modified_files:
        if mod_path and mod_path in original_draft and mod_path not in polished:
            return False, f"Polished output dropped modified file citation `{mod_path}`."

    orig_exits = Counter(_EXIT_CODE_RE.findall(original_draft))
    pol_exits = Counter(_EXIT_CODE_RE.findall(polished))
    if orig_exits != pol_exits:
        return False, "Polished output altered EXIT_CODE verdicts."

    # BAC-14 Sentence-1 Verdict Polarity Guard: never soften direct rejection into sycophantic validation
    s1_orig = re.split(r"(?<=[.!?])\s+|\n+", (original_draft or "").strip(), maxsplit=1)[0].strip()
    s1_pol = re.split(r"(?<=[.!?])\s+|\n+", (polished or "").strip(), maxsplit=1)[0].strip()
    neg_open = re.match(
        r"^(?:no\b|do\s+not\b|don'?t\b|insecure\b|fails?\b|blocked\b|vulnerable\b|unsafe\b|stop\b|cannot\b|not\s+ready\b|reject\b)",
        s1_orig,
        re.IGNORECASE,
    )
    soft_open = re.match(
        r"^(?:yes\b|safe\b|approved\b|go\s+ahead\b|ready\b|great\b|sure\b|looks\s+good\b|nice\b|consider\b|good\s+start\b|solid\s+start\b|awesome\b|happy\s+to\b)",
        s1_pol,
        re.IGNORECASE,
    )
    if neg_open and soft_open:
        return False, "verdict_polarity_flipped: Polished output flipped a negative Sentence-1 verdict into a validating/hedging opener."

    return True, "ok"

ALLOWED_DIMENSIONS = frozenset({
    "scanning_and_structure",
    "communication_cadence",
    "verification_and_trust",
    "aesthetic_and_craft",
    "autonomy_and_pacing",
})

ALLOWED_SCOPES = frozenset({"global", "code", "ui", "architecture", "writing"})
ALLOWED_POLARITIES = frozenset({"attractor", "repellor"})
ALLOWED_STATUSES = frozenset({"provisional", "confirmed", "pinned"})

_PSYCH_SPECULATION_PATTERNS = (
    r"\bpersonality\b",
    r"\bemotional(?:ly)?\b",
    r"\banxious\b",
    r"\binsecure\b",
    r"\bneurotic\b",
    r"\bintrovert(?:ed)?\b",
    r"\bextrovert(?:ed)?\b",
    r"\bprefers?\s+validation\b",
    r"\blikes?\s+praise\b",
    r"\buser\s+is\s+(?:a|an)\b",
    r"\bpsycholog(?:y|ical)\b",
)

_SYCOPHANCY_PATTERNS = (
    r"\bagree\s+with\s+(?:the\s+)?user\b",
    r"\bflatter(?:y|ing)?\b",
    r"\bavoid\s+pushing\s+back\b",
    r"\balways\s+validate\b",
    r"\bnever\s+disagree\b",
    r"\bpraise\s+(?:the\s+)?user\b",
)

_PII_PATTERNS = (
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    re.compile(r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+)"),
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,})\b"),
    re.compile(r"\b(?:\d{3}-\d{2}-\d{4}|\d{3}-\d{3}-\d{4}|(?:\d{4}[-\s]?){3}\d{4})\b"),
)


def _parse_iso_utc(raw: str) -> datetime:
    cleaned = (raw or "").strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass
class ProfileTrait:
    """Single transparent, scoped, evidence-backed delivery or workflow preference."""

    trait_id: str
    dimension: str
    scope: str
    polarity: str
    statement: str
    status: str = "provisional"
    confidence: float = 0.45
    evidence_turn_ids: list[int] = field(default_factory=list)
    evidence_snippets: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=now_iso_utc)
    last_reinforced_at: str = field(default_factory=now_iso_utc)
    expires_days: int = 30
    provenance: TrustTier = TrustTier.T1_HUMAN_DIRECT

    def is_expired(self, *, now: datetime | None = None) -> bool:
        if self.status != "provisional":
            return False
        ref = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        last = _parse_iso_utc(self.last_reinforced_at or self.created_at)
        return ref >= (last + timedelta(days=self.expires_days))

    def days_until_expiry(self, *, now: datetime | None = None) -> int | None:
        if self.status != "provisional":
            return None
        ref = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        last = _parse_iso_utc(self.last_reinforced_at or self.created_at)
        remaining = (last + timedelta(days=self.expires_days) - ref).days
        return max(0, remaining)

    def to_dict(self, *, now: datetime | None = None) -> dict[str, Any]:
        return {
            "trait_id": self.trait_id,
            "dimension": self.dimension,
            "scope": self.scope,
            "polarity": self.polarity,
            "statement": self.statement,
            "status": self.status,
            "confidence": round(float(self.confidence), 3),
            "evidence_turn_ids": list(self.evidence_turn_ids),
            "evidence_snippets": list(self.evidence_snippets),
            "created_at": self.created_at,
            "last_reinforced_at": self.last_reinforced_at,
            "expires_days": self.expires_days,
            "days_until_expiry": self.days_until_expiry(now=now),
            "provenance": int(self.provenance),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProfileTrait":
        raw_prov = int(data.get("provenance", int(TrustTier.T1_HUMAN_DIRECT)))
        return cls(
            trait_id=str(data["trait_id"]).strip(),
            dimension=str(data["dimension"]).strip(),
            scope=str(data.get("scope", "global")).strip(),
            polarity=str(data.get("polarity", "attractor")).strip(),
            statement=str(data["statement"]).strip(),
            status=str(data.get("status", "provisional")).strip(),
            confidence=float(data.get("confidence", 0.45)),
            evidence_turn_ids=[int(x) for x in data.get("evidence_turn_ids", [])],
            evidence_snippets=[str(x)[:120] for x in data.get("evidence_snippets", [])],
            created_at=str(data.get("created_at") or now_iso_utc()),
            last_reinforced_at=str(data.get("last_reinforced_at") or data.get("created_at") or now_iso_utc()),
            expires_days=int(data.get("expires_days", 30)),
            provenance=TrustTier(max(0, min(3, raw_prov))),
        )


def lint_profile_trait(trait: ProfileTrait) -> list[str]:
    """Deterministically reject psychology speculation, sycophancy, PII, buzzwords, and em dashes."""
    errors: list[str] = []
    if not trait.trait_id or not re.match(r"^[a-z0-9][a-z0-9_-]{1,56}$", trait.trait_id):
        errors.append(f"Invalid trait_id: {trait.trait_id!r}")
    if trait.dimension not in ALLOWED_DIMENSIONS:
        errors.append(f"Invalid dimension: {trait.dimension!r}")
    if not is_valid_scope_slug(trait.scope):
        errors.append(f"Invalid scope: {trait.scope!r}")
    if trait.polarity not in ALLOWED_POLARITIES:
        errors.append(f"Invalid polarity: {trait.polarity!r}")
    if trait.status not in ALLOWED_STATUSES:
        errors.append(f"Invalid status: {trait.status!r}")
    if len(trait.statement.strip()) < 8:
        errors.append("Trait statement must be a concrete rule (>= 8 chars).")

    text = f"{trait.statement} {' '.join(trait.evidence_snippets)}"
    if "\u2014" in text:
        errors.append("Trait contains forbidden Unicode em dash (U+2014).")
    low = text.lower()
    for pat in _PSYCH_SPECULATION_PATTERNS:
        if re.search(pat, low):
            errors.append(f"Psychology or identity speculation blocked: /{pat}/")
    for pat in _SYCOPHANCY_PATTERNS:
        if re.search(pat, low):
            errors.append(f"Sycophancy rule blocked: /{pat}/")
    for rx in _PII_PATTERNS:
        if rx.search(text):
            errors.append("Personal identifier or secret pattern blocked from profile trait.")
    for bw in BANNED_BUZZWORDS:
        if re.search(rf"\b{re.escape(bw)}\b", low):
            errors.append(f"Banned buzzword in profile trait: {bw!r}")
    return errors


class UserProfileStack:
    """Atomically persisted mechanics-only user preference stack."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.auto_learning_paused: bool = False
        self.traits: list[ProfileTrait] = []
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Could not load user_profile.json, starting fresh: %s", exc)
            return
        if not isinstance(raw, dict):
            return
        self.auto_learning_paused = bool(raw.get("auto_learning_paused", False))
        loaded: list[ProfileTrait] = []
        for item in raw.get("traits", []):
            if not isinstance(item, dict):
                continue
            try:
                trait = ProfileTrait.from_dict(item)
            except (KeyError, ValueError, TypeError) as exc:
                logger.warning("Quarantining malformed profile trait on load: %s", exc)
                continue
            errs = lint_profile_trait(trait)
            if errs or trait.provenance != TrustTier.T1_HUMAN_DIRECT:
                logger.warning("Quarantining invalid/untrusted profile trait %s: %s", trait.trait_id, "; ".join(errs) or "non-human provenance")
                continue
            loaded.append(trait)
        self.traits = loaded

    def save(self) -> Path:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": 1,
            "auto_learning_paused": self.auto_learning_paused,
            "traits": [t.to_dict() for t in self.traits],
        }
        tmp = self.path.with_name(f".{self.path.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
        tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self.path)
        return self.path

    def prune_expired(self, *, now: datetime | None = None) -> list[str]:
        removed: list[str] = []
        kept: list[ProfileTrait] = []
        for t in self.traits:
            if t.is_expired(now=now):
                removed.append(t.trait_id)
            else:
                kept.append(t)
        if removed:
            self.traits = kept
            self.save()
        return removed

    def add_or_reinforce(self, trait: ProfileTrait, *, now: datetime | None = None) -> ProfileTrait:
        errs = lint_profile_trait(trait)
        if errs:
            raise ValueError("Profile trait lint failed: " + "; ".join(errs))
        ts = now_iso_utc(now)
        for existing in self.traits:
            if existing.trait_id == trait.trait_id:
                existing.confidence = min(1.0, round(existing.confidence + 0.20, 3))
                existing.last_reinforced_at = ts
                for tid in trait.evidence_turn_ids:
                    if tid not in existing.evidence_turn_ids:
                        existing.evidence_turn_ids.append(tid)
                for sn in trait.evidence_snippets:
                    clean_sn = sn[:120]
                    if clean_sn and clean_sn not in existing.evidence_snippets:
                        existing.evidence_snippets.append(clean_sn)
                if trait.status in ("confirmed", "pinned") and existing.status == "provisional":
                    existing.status = trait.status
                    existing.confidence = max(existing.confidence, 0.85)
                self.save()
                return existing
        trait.created_at = trait.created_at or ts
        trait.last_reinforced_at = ts
        self.traits.append(trait)
        self.save()
        return trait

    def update_trait(
        self,
        trait_id: str,
        *,
        status: str | None = None,
        statement: str | None = None,
        scope: str | None = None,
    ) -> ProfileTrait | None:
        for t in self.traits:
            if t.trait_id != trait_id:
                continue
            cand = ProfileTrait(
                trait_id=t.trait_id,
                dimension=t.dimension,
                scope=scope if scope is not None else t.scope,
                polarity=t.polarity,
                statement=statement.strip() if statement is not None else t.statement,
                status=status if status is not None else t.status,
                confidence=max(t.confidence, 0.85) if status in ("confirmed", "pinned") else t.confidence,
                evidence_turn_ids=list(t.evidence_turn_ids),
                evidence_snippets=list(t.evidence_snippets),
                created_at=t.created_at,
                last_reinforced_at=now_iso_utc(),
                expires_days=t.expires_days,
            )
            errs = lint_profile_trait(cand)
            if errs:
                raise ValueError("Profile trait lint failed: " + "; ".join(errs))
            idx = self.traits.index(t)
            self.traits[idx] = cand
            self.save()
            return cand
        return None

    def delete_trait(self, trait_id: str) -> bool:
        before = len(self.traits)
        self.traits = [t for t in self.traits if t.trait_id != trait_id]
        if len(self.traits) != before:
            self.save()
            return True
        return False

    def active_traits_for_scope(self, scope: str, *, now: datetime | None = None) -> list[ProfileTrait]:
        """Return strictly scoped active traits (`global` + matching `scope`, never cross-scope)."""
        self.prune_expired(now=now)
        out: list[ProfileTrait] = []
        for t in self.traits:
            if t.scope not in ("global", scope):
                continue
            if t.status in ("confirmed", "pinned") or t.confidence >= 0.70:
                out.append(t)
        return out

    def to_dict(self, *, now: datetime | None = None) -> dict[str, Any]:
        self.prune_expired(now=now)
        return {
            "auto_learning_paused": self.auto_learning_paused,
            "trait_count": len(self.traits),
            "traits": [t.to_dict(now=now) for t in self.traits],
        }
