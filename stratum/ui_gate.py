"""UI Repellor Structural Gate & Regex Hygiene Gate (extracted from `gates.py`)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any

from stratum.taste import TasteProfile


@dataclass
class GateViolation:
    rule: str
    severity: str  # "error" | "warning"
    location: str  # "rel/path.py:42" or "html:line 12"
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "location": self.location,
            "message": self.message,
        }


_PURPLE_GRADIENT_PATTERNS = (
    re.compile(
        r"(?:linear|radial|conic)-gradient\([^)]*(?:#(?:6366f1|4f46e5|7c3aed|8b5cf6|9333ea|a855f7|c026d3|d946ef|6d28d9|5b21b6)|purple|indigo|violet|fuchsia|rgb\(\s*(?:99|124|139|147|168))",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:from|via|to)-(?:indigo|purple|violet|fuchsia)-\d{2,3}\b",
        re.IGNORECASE,
    ),
)
_SLOP_BUZZWORD_RE = re.compile(
    r"\b(?:lorem\s+ipsum|unlock\s+the\s+future|seamless(?:ly)?|supercharge|revolutionize|"
    r"elevate\s+your|next-generation|game-changing|all-in-one\s+platform)\b",
    re.IGNORECASE,
)
_BORDER_RADIUS_PX_RE = re.compile(r"border-radius\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*(px|rem|em)", re.IGNORECASE)
_TAILWIND_BIG_RADIUS_RE = re.compile(r"\brounded-(?:2xl|3xl|full)\b", re.IGNORECASE)
_BOX_SHADOW_RE = re.compile(r"box-shadow\s*:\s*([^;}\n]+)", re.IGNORECASE)
_FONT_FAMILY_RE = re.compile(r"font-family\s*:\s*([^;}\n]+)", re.IGNORECASE)
_DISTINCTIVE_FONT_HINT_RE = re.compile(
    r"(?:Newsreader|Instrument|Playfair|Garamond|Georgia|Merriweather|Fraunces|Lora|"
    r"IBM Plex|JetBrains|Space Grotesk|Space Mono|Editorial|Baskerville|Caslon|"
    r"(?<!sans-)\bserif\b|\bmonospace\b)",
    re.IGNORECASE,
)


class _SimpleHTMLInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.styles: list[str] = []
        self.inline_styles: list[str] = []
        self.classes: list[str] = []
        self.visible_text: list[str] = []
        self._in_style = False
        self._in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t == "style":
            self._in_style = True
        elif t == "script":
            self._in_script = True
        for k, v in attrs:
            if not v:
                continue
            kl = k.lower()
            if kl == "style":
                self.inline_styles.append(v)
            elif kl == "class":
                self.classes.append(v)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "style":
            self._in_style = False
        elif t == "script":
            self._in_script = False

    def handle_data(self, data: str) -> None:
        if self._in_style:
            self.styles.append(data)
        elif not self._in_script:
            txt = data.strip()
            if txt:
                self.visible_text.append(txt)


@dataclass
class UIAuditReport:
    passed: bool
    ui_gate_score: int
    violations: list[GateViolation] = field(default_factory=list)
    attractors_matched: list[str] = field(default_factory=list)
    attractors_missing: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "ui_gate_score": self.ui_gate_score,
            "violations": [v.to_dict() for v in self.violations],
            "attractors_matched": self.attractors_matched,
            "attractors_missing": self.attractors_missing,
            "metrics": self.metrics,
        }


def _eval_taste_profile_rules(
    taste_profile: TasteProfile,
    *,
    full_blob: str,
    css_blob: str,
    class_blob: str,
    font_blob: str,
    visible_blob: str,
) -> tuple[list[GateViolation], list[str], list[str]]:
    violations: list[GateViolation] = []
    matched: list[str] = []
    missing: list[str] = []

    for rule in taste_profile.repellors:
        if rule.kind == "forbid_font" and rule.pattern and re.search(rf"\b{re.escape(rule.pattern)}\b", font_blob, re.IGNORECASE):
            violations.append(GateViolation(rule.rule_id, rule.severity, "css:font-family", f"Forbidden font {rule.pattern!r} matched. Barrier: {rule.barrier}"))
        elif rule.kind == "css_regex" and rule.pattern and re.search(rule.pattern, css_blob + "\n" + class_blob, re.IGNORECASE | re.DOTALL):
            violations.append(GateViolation(rule.rule_id, rule.severity, "css", f"Taste repellor matched /{rule.pattern}/. Barrier: {rule.barrier}"))
        elif rule.kind == "text_regex" and rule.pattern and re.search(rule.pattern, visible_blob, re.IGNORECASE):
            violations.append(GateViolation(rule.rule_id, rule.severity, "html:text", f"Taste text repellor matched /{rule.pattern}/. Barrier: {rule.barrier}"))

    for chk in taste_profile.attractor_checks:
        if re.search(chk.required_pattern, full_blob, re.IGNORECASE):
            matched.append(chk.token_id)
        else:
            missing.append(chk.token_id)
            violations.append(GateViolation(f"missing_{chk.token_id}", "error", "html/css", f"Missing required Taste Attractor `{chk.token_id}`: {chk.description}"))

    return violations, matched, missing


def audit_ui_html(
    html_text: str,
    *,
    taste_profile: TasteProfile | None = None,
    default_max_box_shadows: int = 3,
    default_max_large_radius: int = 2,
) -> UIAuditReport:
    """Deterministically inspect HTML/CSS for AI-slop tells and Dual-Pole Taste Profile rules."""
    parser = _SimpleHTMLInspector()
    parser.feed(html_text or "")

    css_blob = "\n".join(parser.styles + parser.inline_styles)
    class_blob = " ".join(parser.classes)
    visible_blob = "\n".join(parser.visible_text)
    full_blob = html_text or ""
    violations: list[GateViolation] = []

    active_shadows = [m.group(1).strip() for m in _BOX_SHADOW_RE.finditer(css_blob) if m.group(1).strip().lower() != "none"]
    total_shadow_count = len(active_shadows) + len(re.findall(r"\bshadow-(?:md|lg|xl|2xl)\b", class_blob))
    radii_px = [
        float(m.group(1)) * (16.0 if m.group(2).lower() in ("rem", "em") else 1.0)
        for m in _BORDER_RADIUS_PX_RE.finditer(css_blob)
    ]
    big_radius_count = sum(1 for px in radii_px if px >= 16.0) + len(_TAILWIND_BIG_RADIUS_RE.findall(class_blob))
    max_radius_seen = max(radii_px) if radii_px else (24.0 if _TAILWIND_BIG_RADIUS_RE.search(class_blob) else 0.0)
    has_purple_gradient = any(rx.search(css_blob) or rx.search(class_blob) for rx in _PURPLE_GRADIENT_PATTERNS)

    if has_purple_gradient:
        violations.append(GateViolation("purple_indigo_gradient", "error", "html/css", "AI-slop purple/indigo gradient detected; use restrained solid surfaces."))

    font_blob = " ".join(m.group(1) for m in _FONT_FAMILY_RE.finditer(css_blob))
    if re.search(r"\b(?:Inter|Roboto)\b", font_blob, re.IGNORECASE) and not _DISTINCTIVE_FONT_HINT_RE.search(font_blob):
        violations.append(GateViolation("generic_font_fallback", "warning", "css:font-family", "Generic Inter/Roboto-only typography detected without an editorial/display or monospace pairing."))

    max_shadows_allowed = default_max_box_shadows
    max_radius_allowed_px: int | None = None
    if taste_profile is not None:
        for rule in taste_profile.repellors:
            if rule.kind == "max_box_shadows" and rule.threshold is not None:
                max_shadows_allowed = min(max_shadows_allowed, rule.threshold)
            elif rule.kind == "max_border_radius_px" and rule.threshold is not None:
                max_radius_allowed_px = rule.threshold if max_radius_allowed_px is None else min(max_radius_allowed_px, rule.threshold)

    if total_shadow_count > max_shadows_allowed:
        violations.append(GateViolation("excessive_box_shadow", "error" if max_shadows_allowed == 0 else "warning", "css:box-shadow", f"Found {total_shadow_count} drop-shadow declarations (ceiling {max_shadows_allowed})."))
    if max_radius_allowed_px is not None and max_radius_seen > max_radius_allowed_px:
        violations.append(GateViolation("repel_border_radius_ceiling", "error", "css:border-radius", f"Max border-radius {max_radius_seen:.0f}px exceeds Taste Profile ceiling ({max_radius_allowed_px}px)."))
    elif max_radius_allowed_px is None and big_radius_count > default_max_large_radius:
        violations.append(GateViolation("rounded_card_sprawl", "warning", "css:border-radius", f"Found {big_radius_count} large rounded containers (>= 16px / rounded-2xl+)."))

    buzz_matches = sorted({m.group(0) for m in _SLOP_BUZZWORD_RE.finditer(visible_blob)})
    if buzz_matches:
        violations.append(GateViolation("slop_copy_buzzwords", "error", "html:text", "Generic SaaS buzzwords or lorem placeholder copy detected: " + ", ".join(buzz_matches)))

    attractors_matched: list[str] = []
    attractors_missing: list[str] = []
    if taste_profile is not None:
        t_viol, attractors_matched, attractors_missing = _eval_taste_profile_rules(
            taste_profile,
            full_blob=full_blob,
            css_blob=css_blob,
            class_blob=class_blob,
            font_blob=font_blob,
            visible_blob=visible_blob,
        )
        violations.extend(t_viol)

    score = max(0, min(100, 100 - sum(18 if v.severity == "error" else 8 for v in violations)))
    error_count = sum(1 for v in violations if v.severity == "error")
    return UIAuditReport(
        passed=(error_count == 0 and score >= 70),
        ui_gate_score=score,
        violations=violations,
        attractors_matched=attractors_matched,
        attractors_missing=attractors_missing,
        metrics={
            "shadow_count": total_shadow_count,
            "max_border_radius_px": max_radius_seen,
            "large_radius_count": big_radius_count,
            "has_purple_gradient": has_purple_gradient,
            "buzzwords_found": buzz_matches,
        },
    )


def run_regex_gate(
    text: str,
    *,
    must_match: list[str] | None = None,
    must_not_match: list[str] | None = None,
    forbid_em_dash: bool = True,
    location: str = "output",
) -> list[GateViolation]:
    """Deterministically enforce required and forbidden regex patterns on output text."""
    violations: list[GateViolation] = []
    body = text or ""
    if forbid_em_dash and "\u2014" in body:
        violations.append(
            GateViolation(
                rule="forbid_em_dash",
                severity="error",
                location=location,
                message="Output contains forbidden Unicode em dash (U+2014); use ASCII hyphens or short sentences.",
            )
        )
    for pat in (must_match or []):
        if pat and not re.search(pat, body, re.IGNORECASE | re.MULTILINE):
            violations.append(
                GateViolation(
                    rule="regex_must_match",
                    severity="error",
                    location=location,
                    message=f"Required output pattern missing: /{pat}/",
                )
            )
    for pat in (must_not_match or []):
        if pat and re.search(pat, body, re.IGNORECASE | re.MULTILINE):
            violations.append(
                GateViolation(
                    rule="regex_must_not_match",
                    severity="error",
                    location=location,
                    message=f"Forbidden output pattern matched: /{pat}/",
                )
            )
    return violations
