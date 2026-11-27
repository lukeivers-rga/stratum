"""Live Dual-Pole Taste Compiler.

Maintains a structured `TasteProfile` combining BOTH poles:
  - Positive Attractors: exact typography, hex palette tokens, spacing/grid grammar,
    endorsed component DNA, and deterministic regex checks.
  - Structural Repellors: positive structural barriers (zero vague Pink-Elephant prose)
    paired with active mechanical rules enforced by `stratum.gates.audit_ui_html`.

`compile_editorial_feedback(profile, feedback_text)` deterministically compiles
plain-English editorial reactions into updated attractors, structural repellor barriers,
and active mechanical gate checks, with optional Flash-Lite refinement when a backend
is supplied.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from stratum.engine import (
    DEFAULT_DISTILLER_MODEL,
    InteractionsBackend,
    extract_text_from_content,
    make_user_step,
)

logger = logging.getLogger(__name__)

_NEG_CUES = (
    "hate",
    "dislike",
    "kill",
    "ban",
    "remove",
    "ditch",
    "drop",
    "no more",
    "avoid",
    "stop using",
    "never use",
    "get rid of",
    "too many",
    "too much",
    "lose the",
    "ugly",
    "generic",
    "cliche",
    "cliché",
)

_POS_CUES = (
    "love",
    "like",
    "keep",
    "want",
    "prefer",
    "great",
    "more",
    "use ",
    "add ",
    "embrace",
    "stick with",
    "lock ",
    "pin ",
    "enforce ",
    "restrict ",
)

_HEX_RE = re.compile(r"#[0-9a-fA-F]{6}\b")
_NAMED_HEX_RE = re.compile(
    r"(?:only\s+|one\s+|and\s+|a\s+)?([a-zA-Z][a-zA-Z0-9\s-]{1,28}?)\s*\(\s*(#[0-9a-fA-F]{6})\s*\)"
)
_TASK_DIRECTIVE_RE = re.compile(r"^\s*(?:now\s+)?(?:build|create|generate|design|make)\s+screen\b", re.IGNORECASE)
_LEFT_RAIL_RE = re.compile(r"\b(\d{2,3}px)\s+(?:fixed\s+|tight\s+)?left\s+rail\b", re.IGNORECASE)


def _now_iso_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class RepellorRule:
    rule_id: str
    barrier: str
    kind: str  # css_regex | text_regex | max_border_radius_px | max_box_shadows | forbid_purple_gradient | forbid_font
    pattern: str = ""
    threshold: int | None = None
    severity: str = "error"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "barrier": self.barrier,
            "kind": self.kind,
            "pattern": self.pattern,
            "threshold": self.threshold,
            "severity": self.severity,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "RepellorRule":
        return cls(
            rule_id=str(data["rule_id"]),
            barrier=str(data["barrier"]),
            kind=str(data["kind"]),
            pattern=str(data.get("pattern", "")),
            threshold=int(data["threshold"]) if data.get("threshold") is not None else None,
            severity=str(data.get("severity", "error")),
        )


@dataclass
class AttractorCheck:
    token_id: str
    category: str  # typography | palette | spacing_grid | component_dna
    description: str
    required_pattern: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "category": self.category,
            "description": self.description,
            "required_pattern": self.required_pattern,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AttractorCheck":
        return cls(
            token_id=str(data["token_id"]),
            category=str(data.get("category", "component_dna")),
            description=str(data["description"]),
            required_pattern=str(data["required_pattern"]),
        )


@dataclass
class TasteRevision:
    timestamp: str
    feedback: str
    added_attractors: list[str] = field(default_factory=list)
    added_repellors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "feedback": self.feedback,
            "added_attractors": self.added_attractors,
            "added_repellors": self.added_repellors,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TasteRevision":
        return cls(
            timestamp=str(data.get("timestamp", "")),
            feedback=str(data.get("feedback", "")),
            added_attractors=list(data.get("added_attractors", [])),
            added_repellors=list(data.get("added_repellors", [])),
        )


@dataclass
class TasteProfile:
    name: str = "default-editorial"
    typography: list[str] = field(default_factory=list)
    palette_tokens: dict[str, str] = field(default_factory=dict)
    spacing_grid_grammar: list[str] = field(default_factory=list)
    component_dna: list[str] = field(default_factory=list)
    attractor_checks: list[AttractorCheck] = field(default_factory=list)
    repellors: list[RepellorRule] = field(default_factory=list)
    revision_history: list[TasteRevision] = field(default_factory=list)

    def is_configured(self) -> bool:
        """Return True iff explicit taste attractors or repellors are configured."""
        return bool(
            self.typography
            or self.palette_tokens
            or self.spacing_grid_grammar
            or self.component_dna
            or self.attractor_checks
            or self.repellors
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "attractors": {
                "typography": self.typography,
                "palette_tokens": self.palette_tokens,
                "spacing_grid_grammar": self.spacing_grid_grammar,
                "component_dna": self.component_dna,
                "checks": [c.to_dict() for c in self.attractor_checks],
            },
            "repellors": [r.to_dict() for r in self.repellors],
            "revision_history": [rev.to_dict() for rev in self.revision_history],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TasteProfile":
        att = data.get("attractors") or {}
        return cls(
            name=str(data.get("name", "default-editorial")),
            typography=list(att.get("typography", [])),
            palette_tokens=dict(att.get("palette_tokens", {})),
            spacing_grid_grammar=list(att.get("spacing_grid_grammar", [])),
            component_dna=list(att.get("component_dna", [])),
            attractor_checks=[AttractorCheck.from_dict(c) for c in att.get("checks", [])],
            repellors=[RepellorRule.from_dict(r) for r in data.get("repellors", [])],
            revision_history=[TasteRevision.from_dict(rev) for rev in data.get("revision_history", [])],
        )

    def save(self, path: Path | str) -> Path:
        fp = Path(path)
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        return fp

    @classmethod
    def load(cls, path: Path | str) -> "TasteProfile":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def add_repellor(self, rule: RepellorRule) -> bool:
        existing_ids = {r.rule_id for r in self.repellors}
        if rule.rule_id in existing_ids:
            # Update threshold if tighter
            for idx, r in enumerate(self.repellors):
                if r.rule_id == rule.rule_id:
                    if rule.threshold is not None and (r.threshold is None or rule.threshold < r.threshold):
                        self.repellors[idx] = rule
                        return True
            return False
        self.repellors.append(rule)
        return True

    def add_attractor_check(self, check: AttractorCheck) -> bool:
        existing_ids = {c.token_id for c in self.attractor_checks}
        if check.token_id in existing_ids:
            return False
        self.attractor_checks.append(check)
        return True

    def render_zone_a_block(self) -> str:
        """Render the Dual-Pole Taste Profile into a Zone A stack block (zero em dashes)."""
        lines: list[str] = [
            f"### Live Dual-Pole Taste Profile (`{self.name}`)",
            "#### Positive Attractors (Concrete Tokens & Grammar)",
        ]
        if self.typography:
            lines.append("- Typography: " + "; ".join(self.typography))
        if self.palette_tokens:
            pal = ", ".join(f"`{k}: {v}`" for k, v in sorted(self.palette_tokens.items()))
            lines.append(f"- Palette tokens: {pal}")
        if self.spacing_grid_grammar:
            lines.append("- Spacing & grid grammar: " + "; ".join(self.spacing_grid_grammar))
        if self.component_dna:
            lines.append("- Endorsed component DNA: " + "; ".join(self.component_dna))
        if not (self.typography or self.palette_tokens or self.spacing_grid_grammar or self.component_dna):
            lines.append("- (No custom attractors compiled yet.)")

        lines.append("#### Positive Structural Repellors (Active Mechanical Gates)")
        if self.repellors:
            for r in self.repellors:
                detail = ""
                if r.threshold is not None:
                    detail = f" [gate: {r.kind} <= {r.threshold}]"
                elif r.pattern:
                    detail = f" [gate: {r.kind} /{r.pattern}/]"
                else:
                    detail = f" [gate: {r.kind}]"
                lines.append(f"- `{r.rule_id}`: {r.barrier}{detail}")
        else:
            lines.append("- (Default AI-slop mechanical gates active.)")

        return "\n".join(lines).replace("\u2014", " - ")


def _append_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def _split_editorial_clauses(feedback_text: str) -> list[tuple[str, str]]:
    """Split user editorial feedback into `(polarity, clause_text)` tuples."""
    clean = feedback_text.replace("\u2014", ", ").strip()
    raw_chunks = re.split(
        r"[;.\n]+|,\s*(?=(?:love|like|hate|dislike|kill|ban|remove|ditch|keep|want|prefer|no\s+more|avoid|but|lock|use|pin|enforce|restrict)\b)|\bbut\b",
        clean,
        flags=re.IGNORECASE,
    )
    results: list[tuple[str, str]] = []
    for chunk in raw_chunks:
        c = chunk.strip(" ,")
        if not c or _TASK_DIRECTIVE_RE.match(c):
            continue
        low = c.lower()
        neg_pos = min((low.find(cue) for cue in _NEG_CUES if cue in low), default=10**9)
        pos_pos = min((low.find(cue) for cue in _POS_CUES if cue in low), default=10**9)
        if neg_pos < pos_pos:
            results.append(("negative", c))
        elif pos_pos < neg_pos:
            results.append(("positive", c))
        else:
            # Neutral directive defaults to positive structural spec unless prefixed by "no "/"zero ".
            if re.search(r"\b(?:no|zero|without)\b", low):
                results.append(("negative", c))
            else:
                results.append(("positive", c))
    return results


def _compile_negative_clause(profile: TasteProfile, clause: str) -> list[str]:
    low = clause.lower()
    added: list[str] = []

    if any(k in low for k in ("rounded", "border-radius", "pill", "bubbly", "white card", "floating card", "box card", "cards")):
        strict_zero = any(k in low for k in ("completely", "zero", "strictly", "0px"))
        radius_cap = 2 if strict_zero else 4
        rule = RepellorRule(
            "repel_rounded_cards",
            f"Use crisp rectilinear architectural containers (border-radius <= {radius_cap}px) divided by 1px hairline rules instead of floating rounded cards.",
            "max_border_radius_px",
            threshold=radius_cap,
        )
        if profile.add_repellor(rule):
            added.append(rule.rule_id)
        if "white card" in low or "white cards" in low:
            wc_rule = RepellorRule("repel_floating_white_cards", "Render content directly on the warm paper canvas with hairline dividers rather than stark white (#ffffff) floating card boxes.", "css_regex", pattern=r"\.card[^{]*\{[^}]*(?:background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white))")
            if profile.add_repellor(wc_rule):
                added.append(wc_rule.rule_id)

    if any(k in low for k in ("shadow", "drop shadow", "drop-shadow", "box-shadow", "elevation")):
        rule = RepellorRule("repel_drop_shadows", "Establish hierarchy strictly through typography scale, spacing, and 1px hairline borders with zero CSS box-shadow declarations.", "max_box_shadows", threshold=0)
        if profile.add_repellor(rule):
            added.append(rule.rule_id)

    if any(k in low for k in ("purple", "indigo", "violet")):
        rule = RepellorRule("repel_purple_gradient", "Use flat solid editorial surfaces and disciplined single-hue accents with zero purple or indigo gradients.", "forbid_purple_gradient")
        if profile.add_repellor(rule):
            added.append(rule.rule_id)
    if "gradient" in low:
        grad_rule = RepellorRule(
            "repel_gradient_fills",
            "Use strictly flat solid archival paper and ink surfaces with zero CSS linear, radial, or conic gradient fills.",
            "css_regex",
            pattern=r"(?:linear|radial|conic)-gradient\s*\(",
        )
        if profile.add_repellor(grad_rule):
            added.append(grad_rule.rule_id)

    if any(k in low for k in ("inter", "roboto", "generic font", "system font", "default sans")):
        for font_name in ("Inter", "Roboto"):
            if font_name.lower() in low or "generic" in low or "default" in low:
                rule = RepellorRule(f"repel_font_{font_name.lower()}", f"Specify an intentional editorial serif or geometric display pairing with tabular monospace figures instead of {font_name}.", "forbid_font", pattern=font_name)
                if profile.add_repellor(rule):
                    added.append(rule.rule_id)

    if any(k in low for k in ("buzzword", "marketing", "slop", "fluff", "hype", "lorem")):
        rule = RepellorRule("repel_saas_buzzwords", "Write concise factual telemetry labels and domain-specific headings with zero generic SaaS hype copy.", "text_regex", pattern=r"\b(?:unlock the future|seamless|supercharge|revolutionize|elevate your|next-generation|lorem ipsum)\b")
        if profile.add_repellor(rule):
            added.append(rule.rule_id)

    if not added:
        cleaned = re.sub(r"^\s*(?:i\s+)?(?:really\s+)?(?:hate|dislike|kill|ban|remove|ditch|drop|avoid|no\s+more|stop\s+using|never\s+use|lose)\s+(?:the\s+)?", "", clause, flags=re.IGNORECASE).strip()
        if cleaned:
            slug = re.sub(r"[^a-z0-9]+", "_", cleaned.lower()).strip("_")[:32] or "custom_pattern"
            rule = RepellorRule(f"repel_{slug}", f"Replace {cleaned} with restrained, structurally aligned editorial layout primitives.", "css_regex", pattern=re.escape(cleaned[:40]), severity="warning")
            if profile.add_repellor(rule):
                added.append(rule.rule_id)
    return added


def _compile_positive_clause(profile: TasteProfile, clause: str) -> list[str]:
    low = clause.lower()
    added: list[str] = []

    if any(k in low for k in ("swiss", "hairline", "table", "grid", "ruled", "ledger")):
        _append_unique(profile.spacing_grid_grammar, "Tight Swiss grid with 1px solid hairline rules, collapsed table borders, and tabular numeric alignment.")
        _append_unique(profile.component_dna, "Swiss hairline data table (1px solid rules, compact row padding, uppercase tracked column headers).")
        if profile.add_attractor_check(AttractorCheck("attractor_swiss_hairline", "spacing_grid", "1px solid hairline borders present in CSS.", r"1px\s+solid")):
            added.append("attractor_swiss_hairline")
        if "table" in low and profile.add_attractor_check(AttractorCheck("attractor_hairline_table", "component_dna", "Semantic HTML <table> element used for structured data.", r"<table\b")):
            added.append("attractor_hairline_table")

    rail_match = _LEFT_RAIL_RE.search(clause)
    if rail_match:
        rail_px = rail_match.group(1).lower()
        _append_unique(profile.spacing_grid_grammar, f"Locked {rail_px} left navigation rail bounded by a crisp 1px solid hairline divider.")
        _append_unique(profile.component_dna, f"Fixed-width {rail_px} left rail navigation landmark (<aside> or <nav>) with flat active state markers.")
        tid = f"attractor_left_rail_{rail_px}"
        if profile.add_attractor_check(AttractorCheck(tid, "spacing_grid", f"Locked {rail_px} left rail width declared in CSS.", rf"\b{re.escape(rail_px)}\b")):
            added.append(tid)

    named_hexes: list[tuple[str, str]] = []
    for raw_label, hx in _NAMED_HEX_RE.findall(clause):
        slug = re.sub(r"[^a-z0-9]+", "_", raw_label.strip().lower()).strip("_")
        slug = re.sub(r"^(?:use_only|only|and|one|with)_", "", slug)
        if slug:
            named_hexes.append((slug[:28], hx.lower()))

    if any(k in low for k in ("cream", "warm paper", "warm-paper", "warm cream", "ivory", "parchment", "off-white")):
        if not named_hexes:
            profile.palette_tokens.setdefault("paper", "#f7f3ea")
            profile.palette_tokens.setdefault("ink", "#18181b")
            profile.palette_tokens.setdefault("rule", "#d6cfc2")
        if profile.add_attractor_check(AttractorCheck("attractor_warm_cream_paper", "palette", "Warm cream paper surface background token.", r"(?:#f[4-9a-f]f[0-9a-f][e-f][0-9a-f]|#faf7f0|#f7f5f0|#f7f3ea|#f5f1e6|#f6f2e9|#f8f5ee|cream|ivory)")):
            added.append("attractor_warm_cream_paper")

    if any(k in low for k in ("serif", "editorial", "georgia", "garamond", "newsreader", "playfair", "instrument serif")):
        _append_unique(profile.typography, "Editorial serif display headings (Newsreader, Georgia, or Instrument Serif)")
        if profile.add_attractor_check(AttractorCheck("attractor_editorial_serif", "typography", "Editorial serif typeface declared in CSS font-family.", r"(?:Newsreader|Instrument Serif|Playfair|Garamond|Georgia|(?<!sans-)\bserif\b)")):
            added.append("attractor_editorial_serif")

    if any(k in low for k in ("mono", "monospace", "tabular", "jetbrains", "ibm plex mono", "courier")):
        _append_unique(profile.typography, "Tabular monospace numerals and metadata (IBM Plex Mono, JetBrains Mono, monospace)")
        if profile.add_attractor_check(AttractorCheck("attractor_tabular_mono", "typography", "Monospace or tabular-nums styling present for figures and labels.", r"(?:monospace|IBM Plex Mono|JetBrains Mono|tabular-nums)")):
            added.append("attractor_tabular_mono")

    seen_hexes: set[str] = set()
    for token_name, hx_low in named_hexes:
        seen_hexes.add(hx_low)
        if token_name in ("warm_paper", "warm_cream", "paper"):
            profile.palette_tokens["paper"] = hx_low
        elif token_name in ("dark_ink", "ink"):
            profile.palette_tokens["ink"] = hx_low
        else:
            profile.palette_tokens[token_name] = hx_low
        tid = f"attractor_hex_{hx_low[1:]}"
        if profile.add_attractor_check(AttractorCheck(tid, "palette", f"User-specified {token_name} hex token {hx_low}.", re.escape(hx_low))):
            added.append(tid)

    for idx, hx in enumerate(_HEX_RE.findall(clause), start=1):
        hx_low = hx.lower()
        if hx_low in seen_hexes:
            continue
        if hx_low not in profile.palette_tokens.values():
            profile.palette_tokens[f"accent_{idx}"] = hx_low
        tid = f"attractor_hex_{hx_low[1:]}"
        if profile.add_attractor_check(AttractorCheck(tid, "palette", f"User-specified palette hex token {hx_low}.", re.escape(hx_low))):
            added.append(tid)

    if not added:
        cleaned = re.sub(r"^\s*(?:i\s+)?(?:really\s+)?(?:love|like|keep|want|prefer|use|add|embrace)\s+(?:the\s+)?", "", clause, flags=re.IGNORECASE).strip()
        if cleaned:
            _append_unique(profile.component_dna, cleaned)
            added.append(f"note:{cleaned[:32]}")
    return added


def compile_editorial_feedback(
    profile: TasteProfile,
    feedback_text: str,
    *,
    distiller_backend: InteractionsBackend | None = None,
    distiller_model: str = DEFAULT_DISTILLER_MODEL,
) -> TasteRevision:
    """Compile plain-English editorial reactions into Dual-Pole attractors and mechanical repellor gates."""
    added_attractors: list[str] = []
    added_repellors: list[str] = []

    for polarity, clause in _split_editorial_clauses(feedback_text):
        if polarity == "negative":
            added_repellors.extend(_compile_negative_clause(profile, clause))
        else:
            added_attractors.extend(_compile_positive_clause(profile, clause))

    # Optional Flash-Lite enrichment when a caller explicitly passes an InteractionsBackend.
    if distiller_backend is not None:
        prompt = (
            "Convert this UI editorial feedback into JSON with keys "
            "`component_dna` (list[str]) and `spacing_grid_grammar` (list[str]), "
            "using concrete positive tokens and zero em dashes:\n"
            f"{feedback_text}"
        )
        resp = distiller_backend.create_interaction(
            model=distiller_model,
            system_instruction="Return compact valid JSON only with concrete UI design tokens and zero em dashes.",
            tools=[],
            input_steps=[make_user_step(prompt)],
            thinking_level="minimal",
            stream=False,
        )
        raw_txt = "\n".join(
            extract_text_from_content(st.get("content"))
            for st in resp.steps
            if st.get("type") == "model_output"
        ).strip()
        try:
            parsed = json.loads(raw_txt)
            if isinstance(parsed, dict):
                for item in parsed.get("component_dna", []):
                    _append_unique(profile.component_dna, str(item).replace("\u2014", " - "))
                for item in parsed.get("spacing_grid_grammar", []):
                    _append_unique(profile.spacing_grid_grammar, str(item).replace("\u2014", " - "))
        except json.JSONDecodeError as exc:
            logger.warning("Ignoring non-JSON TasteProfile distiller enrichment: %s", exc)

    revision = TasteRevision(
        timestamp=_now_iso_utc(),
        feedback=feedback_text.replace("\u2014", " - ").strip(),
        added_attractors=added_attractors,
        added_repellors=added_repellors,
    )
    profile.revision_history.append(revision)
    return revision
