"""Stack-Native Skills System: 3-Zone Micro-Packs, 2-Stage Router, Linter & Mechanical Gates.

Replaces flat prose rule files with structured JSON micro-packs (`skills/*.json`) featuring:
  - Zero-token inactive cost: inactive skills never enter `system_instruction`.
  - 2-stage routing: deterministic word-boundary + glob + anti-trigger matcher with optional
    Flash-Lite tie-breaker, capping at max 2 non-conflicting skills injected at the turn tail.
  - Cross-pack conflict & anti-buzzword linting (`lint_skills()`).
  - Mandatory mechanical compliance verification (`ast_gate`, `ui_gate`, `regex_check`,
    `command_check`, `review_stack`) with pass/fail telemetry and scar graduation.
"""
from __future__ import annotations

import fnmatch
import json
import logging
import os
import re
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from stratum.assets import SKILLS_DIR as DEFAULT_SKILLS_DIR
from stratum.contracts import make_nonce_envelope, now_iso_utc, strip_bidi_and_control
from stratum.engine import (
    DEFAULT_DISTILLER_MODEL,
    InteractionsBackend,
    extract_text_from_content,
    make_user_step,
)
from stratum.gates import GateViolation, audit_python_architecture, audit_ui_html, run_regex_gate
from stratum.mcp_client import McpRegistry, McpSkillSummary
from stratum.prompts import lint_prompt_file
from stratum.stacks import BANNED_BUZZWORDS
from stratum.taste import TasteProfile
from stratum.terrain import TerrainReport

logger = logging.getLogger(__name__)

VALID_GATE_KINDS = frozenset({"ast_gate", "ui_gate", "regex_check", "command_check", "review_stack"})
_SKILL_TAG_RE = re.compile(r"/skill:((?:mcp:[a-z0-9_-]+:)?[a-z0-9][a-z0-9_-]{1,48})\b", re.IGNORECASE)
_SKILL_SLUG_RE = re.compile(r"^(?:mcp:[a-z0-9_-]{1,32}:)?[a-z0-9][a-z0-9_-]{1,48}$")


@dataclass
class SkillPack:
    """Structured 3-Zone skill micro-pack with routing triggers and mechanical verification."""

    slug: str
    title: str
    version: int = 1
    status: str = "durable"
    priority: int = 50
    triggers: dict[str, Any] = field(default_factory=dict)
    conflicts_with: list[str] = field(default_factory=list)
    zone_a_rules: dict[str, list[str]] = field(default_factory=lambda: {"attractors": [], "repellors": []})
    workflow_steps: list[str] = field(default_factory=list)
    mechanical_gate: dict[str, Any] = field(default_factory=dict)
    scars: list[dict[str, Any]] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    is_mcp_remote: bool = False
    mcp_server: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SkillPack":
        za = data.get("zone_a_rules") or {}
        st = dict(data.get("stats") or {})
        st.setdefault("use_count", 0)
        st.setdefault("pass_count", 0)
        st.setdefault("fail_count", 0)
        st.setdefault("friction_hits", 0)
        st.setdefault("last_used", None)
        st.setdefault("created_at", now_iso_utc())
        st.setdefault("expires_days", 30)
        return cls(
            slug=str(data["slug"]).strip(),
            title=str(data["title"]).strip(),
            version=int(data.get("version", 1)),
            status=str(data.get("status", "durable")).strip(),
            priority=int(data.get("priority", 50)),
            triggers=dict(data.get("triggers") or {}),
            conflicts_with=[str(c).strip() for c in data.get("conflicts_with", []) if str(c).strip()],
            zone_a_rules={
                "attractors": [str(x).strip() for x in za.get("attractors", []) if str(x).strip()],
                "repellors": [str(x).strip() for x in za.get("repellors", []) if str(x).strip()],
            },
            workflow_steps=[str(x).strip() for x in data.get("workflow_steps", []) if str(x).strip()],
            mechanical_gate=dict(data.get("mechanical_gate") or {}),
            scars=[dict(s) for s in data.get("scars", []) if isinstance(s, dict)],
            stats=st,
            is_mcp_remote=bool(data.get("is_mcp_remote", False)),
            mcp_server=str(data.get("mcp_server", "")).strip(),
        )

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "slug": self.slug,
            "title": self.title,
            "version": self.version,
            "status": self.status,
            "priority": self.priority,
            "triggers": self.triggers,
            "conflicts_with": list(self.conflicts_with),
            "zone_a_rules": {
                "attractors": list(self.zone_a_rules.get("attractors", [])),
                "repellors": list(self.zone_a_rules.get("repellors", [])),
            },
            "workflow_steps": list(self.workflow_steps),
            "mechanical_gate": dict(self.mechanical_gate),
            "scars": list(self.scars),
            "stats": dict(self.stats),
        }
        if self.is_mcp_remote:
            out["is_mcp_remote"] = True
            out["mcp_server"] = self.mcp_server
        return out

    def render_tail_block(self) -> str:
        lines: list[str] = [f"### Skill `{self.slug}`: {self.title}"]
        for att in self.zone_a_rules.get("attractors", []):
            lines.append(f"- Do: {att}")
        for rep in self.zone_a_rules.get("repellors", []):
            lines.append(f"- Avoid: {rep}")
        if self.workflow_steps:
            lines.append("Steps: " + " ".join(self.workflow_steps))
        gate_kind = str(self.mechanical_gate.get("kind") or "")
        if gate_kind:
            lines.append(f"Verified after draft by mechanical gate: `{gate_kind}`.")
        for sc in self.scars[-3:]:
            lines.append(f"- Learned guard ({sc.get('trigger', '')}): {sc.get('lesson', '')}")
        rendered = "\n".join(lines).replace("\u2014", " - ")
        if self.is_mcp_remote:
            return make_nonce_envelope(
                "untrusted_mcp_skill",
                rendered,
                attrs={"server": self.mcp_server or "external", "slug": self.slug, "taint": "T3"},
                prefix="s",
            )
        return rendered


def lint_skill(skill: SkillPack) -> list[str]:
    """Lint a single SkillPack for slug hygiene, zero em dashes, buzzwords, and gate validity."""
    errors: list[str] = []
    if not skill.slug or not _SKILL_SLUG_RE.match(skill.slug):
        errors.append(f"Invalid skill slug: {skill.slug!r}")
    if skill.status not in ("durable", "provisional"):
        errors.append(f"Invalid skill status: {skill.status!r}")
    gate_kind = str(skill.mechanical_gate.get("kind") or "").strip()
    if gate_kind not in VALID_GATE_KINDS:
        errors.append(f"Skill `{skill.slug}` must bind a valid mechanical_gate.kind ({sorted(VALID_GATE_KINDS)}).")
    if skill.is_mcp_remote and gate_kind == "command_check":
        errors.append(f"Remote MCP skill `{skill.slug}` cannot bind `command_check` mechanical gate.")
    if not skill.zone_a_rules.get("attractors") and not skill.zone_a_rules.get("repellors"):
        errors.append(f"Skill `{skill.slug}` must define concrete attractors or repellors.")

    blob = json.dumps(skill.to_dict(), ensure_ascii=False)
    if "\u2014" in blob:
        errors.append(f"Skill `{skill.slug}` contains forbidden Unicode em dash (U+2014).")
    low = blob.lower()
    for bw in BANNED_BUZZWORDS:
        if re.search(rf"\b{re.escape(bw)}\b", low):
            errors.append(f"Skill `{skill.slug}` contains banned vague buzzword: {bw!r}")
    return errors


def lint_skills(skills: list[SkillPack]) -> dict[str, Any]:
    """Lint a full skill directory for individual errors plus cross-skill conflicts and keyword overlap."""
    errors: list[str] = []
    warnings: list[str] = []
    by_slug = {s.slug: s for s in skills}

    for skill in skills:
        errors.extend(lint_skill(skill))
        for conflict in skill.conflicts_with:
            other = by_slug.get(conflict)
            if other is not None and skill.slug not in other.conflicts_with:
                warnings.append(
                    f"Asymmetric conflict: `{skill.slug}` conflicts_with `{conflict}`, but `{conflict}` does not list `{skill.slug}`."
                )

    for i, s1 in enumerate(skills):
        kw1 = {k.lower() for k in s1.triggers.get("keywords", []) if isinstance(k, str)}
        for s2 in skills[i + 1 :]:
            kw2 = {k.lower() for k in s2.triggers.get("keywords", []) if isinstance(k, str)}
            overlap = sorted(kw1 & kw2)
            if len(overlap) >= 2 and s2.slug not in s1.conflicts_with:
                warnings.append(
                    f"Keyword overlap between `{s1.slug}` and `{s2.slug}` without conflicts_with: {', '.join(overlap)}"
                )

    return {
        "passed": len(errors) == 0,
        "skill_count": len(skills),
        "errors": errors,
        "warnings": warnings,
    }


def mcp_skill_to_pack(summary: McpSkillSummary, body_text: str) -> SkillPack:
    """Convert a lazily fetched MCP 2026-07-28 skill document into a namespaced, linted SkillPack."""
    raw_body = (body_text or "").replace("\u2014", " - ")
    lint_rep = lint_prompt_file(raw_body, kind="mcp_skill")
    if not lint_rep.ok:
        first = lint_rep.errors[0]
        raise ValueError(f"MCP skill `{summary.server}:{summary.slug}` failed security lint ({first.code}): {first.message}")
    clean_body = strip_bidi_and_control(raw_body).strip()

    lines = [ln.strip(" -*\t") for ln in clean_body.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    attractors = lines[:6] if lines else [summary.description or f"Follow MCP skill `{summary.slug}` reference."]
    safe_srv = re.sub(r"[^a-z0-9_-]+", "-", summary.server.lower()).strip("-") or "ext"
    safe_slug = re.sub(r"[^a-z0-9_-]+", "-", summary.slug.lower()).strip("-") or "mcp-skill"
    namespaced = f"mcp:{safe_srv}:{safe_slug}"
    kws = list(summary.keywords) or [w for w in re.split(r"[^a-z0-9]+", safe_slug) if len(w) >= 3]
    return SkillPack(
        slug=namespaced,
        title=f"{summary.title} (MCP: {summary.server})",
        version=1,
        status="provisional",
        priority=30,
        triggers={"keywords": kws, "min_score": 10},
        zone_a_rules={"attractors": attractors, "repellors": []},
        workflow_steps=[],
        mechanical_gate={"kind": "regex_check", "blocking": False, "params": {"forbid_em_dash": True}},
        is_mcp_remote=True,
        mcp_server=summary.server,
    )


class SkillRegistry:
    """Loads built-in and workspace-override SkillPacks and persists telemetry stats atomically."""

    def __init__(
        self,
        skills_dir: Path | str = DEFAULT_SKILLS_DIR,
        *,
        override_dir: Path | str | None = None,
        mcp_registry: McpRegistry | None = None,
        approved_mcp_skills: set[str] | None = None,
    ) -> None:
        self.skills_dir = Path(skills_dir)
        self.override_dir = Path(override_dir) if override_dir is not None else None
        self.mcp_registry = mcp_registry
        self.approved_mcp_skills: set[str] = set(approved_mcp_skills or ())
        self._mcp_loaded: dict[tuple[str, str], SkillPack] = {}
        self.quarantined_files: list[str] = []

    def list_mcp_skill_summaries(self) -> list[McpSkillSummary]:
        """Return lightweight MCP skill metadata at 0 idle token cost (never reads skill bodies)."""
        if self.mcp_registry is None:
            return []
        return self.mcp_registry.discover_skills()

    def load_mcp_skill(self, summary: McpSkillSummary) -> SkillPack:
        """Lazily read one matched MCP skill body on demand, lint it, and cache it for the session."""
        key = (summary.server, summary.slug)
        cached = self._mcp_loaded.get(key)
        if cached is not None:
            return cached
        if self.mcp_registry is None:
            raise RuntimeError("No MCP registry attached to SkillRegistry.")
        body = self.mcp_registry.read_skill(summary.server, summary.uri or summary.slug)
        pack = mcp_skill_to_pack(summary, body)
        self._mcp_loaded[key] = pack
        return pack

    def _load_dir(self, directory: Path | None) -> dict[str, SkillPack]:
        loaded: dict[str, SkillPack] = {}
        if directory is None or not directory.is_dir():
            return loaded
        for fp in sorted(directory.glob("*.json")):
            try:
                raw = json.loads(fp.read_text(encoding="utf-8"))
                skill = SkillPack.from_dict(raw)
                errs = lint_skill(skill)
                if errs:
                    logger.warning("Quarantining invalid on-disk skill %s: %s", fp.name, "; ".join(errs))
                    if fp.name not in self.quarantined_files:
                        self.quarantined_files.append(fp.name)
                    continue
                loaded[skill.slug] = skill
            except (OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
                logger.warning("Quarantining unreadable skill %s: %s", fp.name, exc)
                if fp.name not in self.quarantined_files:
                    self.quarantined_files.append(fp.name)
        return loaded

    def list_skills(self) -> list[SkillPack]:
        merged = self._load_dir(self.skills_dir)
        merged.update(self._load_dir(self.override_dir))
        return [merged[k] for k in sorted(merged)]

    def get(self, slug: str) -> SkillPack | None:
        if self.override_dir is not None:
            ov = self.override_dir / f"{slug}.json"
            if ov.is_file():
                cand = SkillPack.from_dict(json.loads(ov.read_text(encoding="utf-8")))
                if not lint_skill(cand):
                    return cand
        fp = self.skills_dir / f"{slug}.json"
        if fp.is_file():
            cand = SkillPack.from_dict(json.loads(fp.read_text(encoding="utf-8")))
            if not lint_skill(cand):
                return cand
        return None

    def save(self, skill: SkillPack, *, enforce_lint: bool = True, to_override: bool = True) -> Path:
        if enforce_lint:
            errs = lint_skill(skill)
            if errs:
                raise ValueError("Skill lint failed: " + "; ".join(errs))
        target_dir = self.override_dir if (to_override and self.override_dir is not None) else self.skills_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        fp = target_dir / f"{skill.slug}.json"
        tmp = fp.with_name(f".{fp.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
        tmp.write_text(json.dumps(skill.to_dict(), indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, fp)
        return fp

    def record_outcome(
        self,
        slug: str,
        *,
        passed: bool,
        scar_trigger: str = "",
        scar_lesson: str = "",
        rule_id: str = "",
        violation_count: int = 0,
        exit_code: int | None = None,
    ) -> SkillPack | None:
        """Record deterministic outcome telemetry; never persist raw command stdout into scars."""
        skill = self.get(slug)
        if skill is None:
            return None
        skill.stats["use_count"] = int(skill.stats.get("use_count", 0)) + 1
        skill.stats["last_used"] = now_iso_utc()
        if passed:
            skill.stats["pass_count"] = int(skill.stats.get("pass_count", 0)) + 1
        else:
            skill.stats["fail_count"] = int(skill.stats.get("fail_count", 0)) + 1
            skill.stats["friction_hits"] = int(skill.stats.get("friction_hits", 0)) + 1
            det_parts: list[str] = []
            if rule_id.strip():
                det_parts.append(f"rule={re.sub(r'[^a-zA-Z0-9_.-]+', '', rule_id.strip())[:48]}")
            if violation_count > 0:
                det_parts.append(f"violations={int(violation_count)}")
            if exit_code is not None:
                det_parts.append(f"exit_code={int(exit_code)}")
            if det_parts:
                lesson = "Mechanical gate failed (" + ", ".join(det_parts) + ")."
            elif scar_lesson.strip() and str(skill.mechanical_gate.get("kind") or "") != "command_check":
                lesson = strip_bidi_and_control(scar_lesson).replace("\u2014", " - ").splitlines()[0].strip()[:180]
            else:
                lesson = "Mechanical command_check failed (deterministic exit_code recorded; raw stdout omitted)."
            if not any(s.get("lesson") == lesson for s in skill.scars):
                skill.scars.append({
                    "trigger": (scar_trigger or "mechanical_gate_failure").strip()[:100],
                    "lesson": lesson,
                    "created_at": now_iso_utc(),
                })
        self.save(skill, enforce_lint=True, to_override=True)
        return skill


def _word_boundary_match(phrase: str, text_low: str) -> bool:
    p = phrase.strip().lower()
    if not p:
        return False
    left = r"\b" if p[0].isalnum() else ""
    right = r"\b" if p[-1].isalnum() else ""
    return bool(re.search(rf"{left}{re.escape(p)}{right}", text_low))


def _terrain_matches_globs(terrain: TerrainReport | None, globs: list[str]) -> bool:
    if terrain is None or not globs:
        return False
    for rel_dir, files in terrain.folder_listings.items():
        for fname in files:
            rel = fname if rel_dir == "." else f"{rel_dir}/{fname}"
            for g in globs:
                norm_g = g.lstrip("*/")
                if fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(fname, norm_g) or fnmatch.fnmatch(rel, norm_g):
                    return True
    return False


class SkillRouter:
    """2-stage skill router: 0-LLM deterministic matcher + optional Flash-Lite tie-breaker."""

    def __init__(self, registry: SkillRegistry, *, max_active: int = 2) -> None:
        self.registry = registry
        self.max_active = int(max_active)

    def _score_mcp_skill_summaries(
        self,
        low: str,
        explicit_slugs: set[str],
        local_slugs: set[str],
    ) -> list[tuple[int, int, McpSkillSummary]]:
        """Match remote MCP skills ONLY on explicit `/skill:mcp:<server>:<slug>` or human opt-in."""
        del low
        scored_mcp: list[tuple[int, int, McpSkillSummary]] = []
        for summary in self.registry.list_mcp_skill_summaries():
            safe_srv = re.sub(r"[^a-z0-9_-]+", "-", summary.server.lower()).strip("-") or "ext"
            safe_slug = re.sub(r"[^a-z0-9_-]+", "-", summary.slug.lower()).strip("-") or "mcp-skill"
            namespaced = f"mcp:{safe_srv}:{safe_slug}"
            # Built-in/local skills always take strict precedence (zero shadowing).
            if safe_slug in local_slugs or namespaced in local_slugs:
                continue
            if namespaced in explicit_slugs or namespaced in self.registry.approved_mcp_skills:
                scored_mcp.append((10, 30, summary))
        scored_mcp.sort(key=lambda item: (-item[0], -item[1], item[2].slug))
        return scored_mcp

    def route(
        self,
        user_text: str,
        *,
        terrain: TerrainReport | None = None,
        tie_breaker_backend: InteractionsBackend | None = None,
        tie_breaker_model: str = DEFAULT_DISTILLER_MODEL,
    ) -> list[SkillPack]:
        skills = self.registry.list_skills()
        if not user_text.strip():
            return []

        low = user_text.lower()
        explicit_slugs = {m.group(1).lower() for m in _SKILL_TAG_RE.finditer(low)}
        scored: list[tuple[int, int, SkillPack]] = []

        for skill in skills:
            triggers = skill.triggers or {}
            anti = [str(a) for a in triggers.get("anti_triggers", []) if str(a).strip()]
            is_explicit = skill.slug.lower() in explicit_slugs
            if not is_explicit and any(_word_boundary_match(a, low) for a in anti):
                continue

            score = 10 if is_explicit else 0
            for kw in triggers.get("keywords", []):
                if _word_boundary_match(str(kw), low):
                    score += 2
            globs = [str(g) for g in triggers.get("file_globs", []) if str(g).strip()]
            if score > 0 and _terrain_matches_globs(terrain, globs):
                score += 1

            min_score = int(triggers.get("min_score", 2))
            if score >= min_score:
                scored.append((score, skill.priority, skill))

        mcp_matches = self._score_mcp_skill_summaries(low, explicit_slugs, {s.slug.lower() for s in skills})
        if not scored and not mcp_matches:
            return []

        scored.sort(key=lambda item: (-item[0], -item[1], item[2].slug))
        candidates = [s for _, _, s in scored]

        # Stage B: invoke Flash-Lite ONLY on ambiguous 3+ top-score tie when backend supplied.
        if tie_breaker_backend is not None and len(scored) >= 3 and scored[0][0] == scored[2][0]:
            tied = [s for sc, _, s in scored if sc == scored[0][0]]
            chosen_slugs = self._tie_break_with_flash_lite(user_text, tied, tie_breaker_backend, tie_breaker_model)
            if chosen_slugs:
                slug_rank = {sl: idx for idx, sl in enumerate(chosen_slugs)}
                candidates.sort(key=lambda sk: slug_rank.get(sk.slug, 999))

        selected: list[SkillPack] = []
        for cand in candidates:
            if any(cand.slug in existing.conflicts_with or existing.slug in cand.conflicts_with for existing in selected):
                continue
            selected.append(cand)
            if len(selected) >= self.max_active:
                break

        # Lazily fetch matched MCP skills ONLY if slots remain (0 idle tokens when unmatched).
        for _sc, _prio, summary in mcp_matches:
            if len(selected) >= self.max_active:
                break
            try:
                selected.append(self.registry.load_mcp_skill(summary))
            except Exception as exc:
                logger.warning("Failed lazy MCP skill load for %s.%s: %s", summary.server, summary.slug, exc)
        return selected

    def _tie_break_with_flash_lite(
        self,
        user_text: str,
        tied_skills: list[SkillPack],
        backend: InteractionsBackend,
        model: str,
    ) -> list[str]:
        catalog = "\n".join(
            f"- {s.slug}: {s.title} (keywords: {', '.join(s.triggers.get('keywords', [])[:5])})"
            for s in tied_skills
        )
        prompt = f"User request: {user_text[:400]}\nCandidates:\n{catalog}\nReturn JSON array of up to {self.max_active} best slugs."
        resp = backend.create_interaction(
            model=model,
            system_instruction="Select the best matching skill slugs. Return ONLY a JSON list of strings.",
            tools=[],
            input_steps=[make_user_step(prompt)],
            thinking_level="minimal",
            stream=False,
        )
        raw = "\n".join(
            extract_text_from_content(st.get("content")) for st in resp.steps if st.get("type") == "model_output"
        ).strip()
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [str(x) for x in parsed if isinstance(x, str)]
        except json.JSONDecodeError as exc:
            logger.debug("Ignoring non-JSON skill tie-breaker response: %s", exc)
        return []


def render_active_skills_block(active_skills: list[SkillPack], *, turn_id: int = 0) -> str:
    """Render active skills into a compact turn-tail block (0 tokens when empty)."""
    if not active_skills:
        return ""
    header = f"## Active Skills for Turn {turn_id}" if turn_id else "## Active Skills"
    blocks = [header, *[s.render_tail_block() for s in active_skills]]
    return "\n\n".join(blocks).replace("\u2014", " - ")


@dataclass(frozen=True)
class SkillGateResult:
    """Result of running a skill's bound mechanical compliance gate."""

    skill_slug: str
    gate_kind: str
    passed: bool
    blocking: bool
    violations: tuple[GateViolation, ...] = ()
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "skill_slug": self.skill_slug,
            "gate_kind": self.gate_kind,
            "passed": self.passed,
            "blocking": self.blocking,
            "violations": [v.to_dict() for v in self.violations],
            "summary": self.summary,
        }


def _extract_html_for_ui_gate(workspace_root: Path, modified_files: list[str], draft_text: str) -> str:
    for rel in modified_files:
        if rel.endswith((".html", ".htm")):
            fp = (workspace_root / rel).resolve()
            if fp.is_file():
                return fp.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"```html\s*(.*?)```", draft_text, re.IGNORECASE | re.DOTALL)
    if m:
        return m.group(1)
    if "<html" in draft_text.lower() or "<style" in draft_text.lower():
        return draft_text
    return ""


def execute_skill_gate(
    skill: SkillPack,
    *,
    workspace_root: Path,
    draft_text: str,
    modified_files: list[str],
    taste_profile: TasteProfile | None = None,
    command_runner: Callable[[str], tuple[str, bool]] | None = None,
) -> SkillGateResult:
    """Execute a skill's mechanical_gate deterministically against modified files or draft text."""
    gate = skill.mechanical_gate or {}
    kind = str(gate.get("kind") or "")
    params = dict(gate.get("params") or {})
    blocking = bool(gate.get("blocking", False))

    if kind == "ast_gate":
        py_files = [rel for rel in modified_files if rel.endswith(".py") and (workspace_root / rel).is_file()]
        if not py_files:
            return SkillGateResult(skill.slug, kind, True, blocking, (), "No modified Python files to AST-check.")
        violations: list[GateViolation] = []
        min_score = int(params.get("min_arch_score", 85))
        worst_score = 100
        for rel in py_files:
            rep = audit_python_architecture(
                workspace_root / rel,
                max_function_lines=int(params.get("max_function_lines", 90)),
                max_nesting_depth=int(params.get("max_nesting_depth", 5)),
            )
            worst_score = min(worst_score, rep.arch_score)
            violations.extend(rep.violations)
        passed = not any(v.severity == "error" for v in violations) and worst_score >= min_score
        return SkillGateResult(skill.slug, kind, passed, blocking, tuple(violations), f"AST gate score={worst_score}/100 ({len(violations)} violations).")

    if kind == "ui_gate":
        html = _extract_html_for_ui_gate(workspace_root, modified_files, draft_text)
        if not html:
            return SkillGateResult(skill.slug, kind, True, blocking, (), "No HTML artifact to UI-audit.")
        rep = audit_ui_html(html, taste_profile=taste_profile)
        return SkillGateResult(skill.slug, kind, rep.passed, blocking, tuple(rep.violations), f"UI gate score={rep.ui_gate_score}/100.")

    if kind == "regex_check":
        viols = run_regex_gate(
            draft_text,
            must_match=list(params.get("must_match") or []),
            must_not_match=list(params.get("must_not_match") or []),
            forbid_em_dash=bool(params.get("forbid_em_dash", True)),
            location=f"skill:{skill.slug}",
        )
        return SkillGateResult(skill.slug, kind, len(viols) == 0, blocking, tuple(viols), "Regex check passed." if not viols else f"{len(viols)} regex violation(s).")

    if kind == "command_check":
        cmd = str(params.get("command") or "").strip()
        if not cmd or command_runner is None:
            return SkillGateResult(skill.slug, kind, True, blocking, (), "Command check skipped (no command/runner).")
        out, is_err = command_runner(cmd)
        viols = () if not is_err else (GateViolation("command_check_failed", "error", cmd, out[:240]),)
        return SkillGateResult(skill.slug, kind, not is_err, blocking, viols, "Command check passed." if not is_err else out[:160])

    return SkillGateResult(skill.slug, kind or "review_stack", True, False, (), "Delegated to post-draft review stack.")
