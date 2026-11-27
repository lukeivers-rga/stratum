"""CraftPack registry, provisional JIT pack linting, and scope-local ScarStore."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from stratum.assets import PACKS_DIR as DEFAULT_PACKS_DIR
from stratum.contracts import TrustTier

DEFAULT_PROVISIONAL_EXPIRY_DAYS = 30
# Vague filler phrases banned by anti-buzzword lint inside craft packs.
BANNED_BUZZWORDS: tuple[str, ...] = (
    "best practices",
    "high quality",
    "world-class",
    "world class",
    "seamless",
    "seamlessly",
    "synergy",
    "holistic",
    "supercharge",
    "unlock the future",
    "game-changing",
    "cutting-edge",
    "next-generation",
    "robust solution",
    "clean code",
    "write good code",
    "be thorough",
)



def _parse_iso_utc(raw: str) -> datetime:
    cleaned = raw.strip().replace("Z", "+00:00")
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _now_iso_utc(now: datetime | None = None) -> str:
    dt = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class CraftPack:
    slug: str
    title: str
    domain: str
    status: str = "durable"  # "durable" | "provisional"
    keywords: list[str] = field(default_factory=list)
    attractors: list[str] = field(default_factory=list)
    repellors: list[str] = field(default_factory=list)
    triggers: list[str] = field(default_factory=list)
    failure_modes: list[str] = field(default_factory=list)
    verification: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=_now_iso_utc)
    last_used: str | None = None
    use_count: int = 0
    expires_days: int = DEFAULT_PROVISIONAL_EXPIRY_DAYS

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CraftPack":
        return cls(
            slug=str(data["slug"]).strip(),
            title=str(data["title"]).strip(),
            domain=str(data.get("domain", "general")).strip(),
            status=str(data.get("status", "durable")).strip(),
            keywords=[str(x).strip() for x in data.get("keywords", []) if str(x).strip()],
            attractors=[str(x).strip() for x in data.get("attractors", []) if str(x).strip()],
            repellors=[str(x).strip() for x in data.get("repellors", []) if str(x).strip()],
            triggers=[str(x).strip() for x in data.get("triggers", []) if str(x).strip()],
            failure_modes=[str(x).strip() for x in data.get("failure_modes", []) if str(x).strip()],
            verification=[str(x).strip() for x in data.get("verification", []) if str(x).strip()],
            created_at=str(data.get("created_at") or _now_iso_utc()),
            last_used=data.get("last_used"),
            use_count=int(data.get("use_count", 0) or 0),
            expires_days=int(data.get("expires_days", DEFAULT_PROVISIONAL_EXPIRY_DAYS) or DEFAULT_PROVISIONAL_EXPIRY_DAYS),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "slug": self.slug,
            "title": self.title,
            "domain": self.domain,
            "status": self.status,
            "keywords": self.keywords,
            "attractors": self.attractors,
            "repellors": self.repellors,
            "triggers": self.triggers,
            "failure_modes": self.failure_modes,
            "verification": self.verification,
            "created_at": self.created_at,
            "last_used": self.last_used,
            "use_count": self.use_count,
            "expires_days": self.expires_days,
        }

    def is_expired(self, now: datetime | None = None) -> bool:
        if self.status != "provisional":
            return False
        ref = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        created = _parse_iso_utc(self.created_at)
        return ref >= (created + timedelta(days=self.expires_days))


def lint_pack(pack: CraftPack) -> list[str]:
    """Validate pack structure, zero em dashes, and anti-buzzword discipline."""
    errors: list[str] = []
    if not pack.slug or not re.match(r"^[a-z0-9][a-z0-9_-]{1,48}$", pack.slug):
        errors.append(f"Invalid pack slug: {pack.slug!r}")
    if pack.status not in ("durable", "provisional"):
        errors.append(f"Invalid pack status: {pack.status!r} (expected 'durable' or 'provisional')")
    if not pack.triggers and not pack.failure_modes:
        errors.append("Pack must define concrete triggers or failure_modes.")
    if not pack.verification:
        errors.append("Pack must define at least one concrete verification check.")

    blob = json.dumps(pack.to_dict(), ensure_ascii=False)
    if "\u2014" in blob:
        errors.append("Pack contains forbidden Unicode em dash (U+2014).")

    lower_blob = blob.lower()
    for bw in BANNED_BUZZWORDS:
        if re.search(rf"\b{re.escape(bw)}\b", lower_blob):
            errors.append(f"Pack contains banned vague buzzword: {bw!r}")

    return errors


class PackRegistry:
    """Loads, matches, creates, expires, and promotes JSON craft packs."""

    def __init__(self, packs_dir: Path | str = DEFAULT_PACKS_DIR) -> None:
        self.packs_dir = Path(packs_dir)

    def list_packs(self, *, include_expired: bool = False, now: datetime | None = None) -> list[CraftPack]:
        if not self.packs_dir.is_dir():
            return []
        packs: list[CraftPack] = []
        for fp in sorted(self.packs_dir.glob("*.json")):
            data = json.loads(fp.read_text(encoding="utf-8"))
            pack = CraftPack.from_dict(data)
            if not include_expired and pack.is_expired(now=now):
                continue
            packs.append(pack)
        return packs

    def get(self, slug: str, *, now: datetime | None = None) -> CraftPack | None:
        fp = self.packs_dir / f"{slug}.json"
        if not fp.is_file():
            return None
        pack = CraftPack.from_dict(json.loads(fp.read_text(encoding="utf-8")))
        if pack.is_expired(now=now):
            return None
        return pack

    def save(self, pack: CraftPack, *, enforce_lint: bool = True) -> Path:
        if enforce_lint:
            errs = lint_pack(pack)
            if errs:
                raise ValueError("Craft pack lint failed: " + "; ".join(errs))
        self.packs_dir.mkdir(parents=True, exist_ok=True)
        fp = self.packs_dir / f"{pack.slug}.json"
        fp.write_text(json.dumps(pack.to_dict(), indent=2) + "\n", encoding="utf-8")
        return fp

    def create_provisional(
        self,
        *,
        slug: str,
        title: str,
        domain: str,
        keywords: list[str],
        attractors: list[str],
        repellors: list[str],
        triggers: list[str],
        failure_modes: list[str],
        verification: list[str],
        now: datetime | None = None,
        expires_days: int = DEFAULT_PROVISIONAL_EXPIRY_DAYS,
    ) -> CraftPack:
        pack = CraftPack(
            slug=slug,
            title=title,
            domain=domain,
            status="provisional",
            keywords=keywords,
            attractors=attractors,
            repellors=repellors,
            triggers=triggers,
            failure_modes=failure_modes,
            verification=verification,
            created_at=_now_iso_utc(now),
            last_used=None,
            use_count=0,
            expires_days=expires_days,
        )
        self.save(pack, enforce_lint=True)
        return pack

    def record_use(self, slug: str, *, now: datetime | None = None) -> CraftPack:
        pack = self.get(slug, now=now)
        if pack is None:
            raise FileNotFoundError(f"Active craft pack not found: {slug!r}")
        pack.use_count += 1
        pack.last_used = _now_iso_utc(now)
        self.save(pack, enforce_lint=False)
        return pack

    def promote(self, slug: str) -> CraftPack:
        fp = self.packs_dir / f"{slug}.json"
        if not fp.is_file():
            raise FileNotFoundError(f"Craft pack not found: {slug!r}")
        pack = CraftPack.from_dict(json.loads(fp.read_text(encoding="utf-8")))
        pack.status = "durable"
        self.save(pack, enforce_lint=True)
        return pack

    def prune_expired(self, *, now: datetime | None = None) -> list[str]:
        """Remove expired provisional packs (> expires_days old) and return pruned slugs."""
        if not self.packs_dir.is_dir():
            return []
        pruned: list[str] = []
        for fp in sorted(self.packs_dir.glob("*.json")):
            pack = CraftPack.from_dict(json.loads(fp.read_text(encoding="utf-8")))
            if pack.is_expired(now=now):
                fp.unlink()
                pruned.append(pack.slug)
        return pruned

    def match(self, query: str, *, now: datetime | None = None) -> CraftPack | None:
        """Select the highest-scoring active pack for a task/topic query."""
        q_low = query.lower()
        best_pack: CraftPack | None = None
        best_score = 0
        for pack in self.list_packs(include_expired=False, now=now):
            score = 0
            if pack.slug in q_low or pack.domain.lower() in q_low:
                score += 4
            for kw in pack.keywords:
                kw_low = kw.lower()
                if not kw_low:
                    continue
                left = r"\b" if kw_low[0].isalnum() else ""
                right = r"\b" if kw_low[-1].isalnum() else ""
                if re.search(rf"{left}{re.escape(kw_low)}{right}", q_low):
                    score += 2
            if score > best_score:
                best_score = score
                best_pack = pack
        return best_pack


@dataclass
class ScopeScar:
    scope: str
    trigger: str
    lesson: str
    source: str = "runtime"
    created_at: str = field(default_factory=_now_iso_utc)
    provenance: TrustTier = TrustTier.T1_HUMAN_DIRECT

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "trigger": self.trigger,
            "lesson": self.lesson,
            "source": self.source,
            "created_at": self.created_at,
            "provenance": int(self.provenance),
        }


class ScarStore:
    """Append-only scope-local scar registry (`scars.jsonl`) graduated into Zone C."""

    def __init__(self, path: Path | str = Path("scars.jsonl")) -> None:
        self.path = Path(path)

    def record_scar(
        self,
        *,
        scope: str,
        trigger: str,
        lesson: str,
        source: str = "runtime",
        provenance: TrustTier = TrustTier.T1_HUMAN_DIRECT,
    ) -> ScopeScar:
        clean_trigger = trigger.replace("\u2014", " - ").strip()
        clean_lesson = lesson.replace("\u2014", " - ").strip()
        scar = ScopeScar(
            scope=scope.strip(),
            trigger=clean_trigger,
            lesson=clean_lesson,
            source=source,
            provenance=provenance,
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(scar.to_dict()) + "\n")
        return scar

    def load_scars(self, scope: str | None = None) -> list[ScopeScar]:
        if not self.path.is_file():
            return []
        scars: list[ScopeScar] = []
        for raw_line in self.path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            data = json.loads(line)
            raw_prov = int(data.get("provenance", int(TrustTier.T1_HUMAN_DIRECT)))
            s = ScopeScar(
                scope=str(data.get("scope", "global")),
                trigger=str(data.get("trigger", "")),
                lesson=str(data.get("lesson", "")),
                source=str(data.get("source", "runtime")),
                created_at=str(data.get("created_at", "")),
                provenance=TrustTier(max(0, min(3, raw_prov))),
            )
            if scope is None or s.scope in (scope, "global", "*"):
                scars.append(s)
        return scars
