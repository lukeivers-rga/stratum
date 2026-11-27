"""Prompt frontmatter parser, fast-kernel splitter, and hard/advisory prompt linter."""
from __future__ import annotations

import hashlib
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from stratum.security import is_within as _is_within

DEFAULT_PERSONA_SLUG = "chief_of_staff"
MAX_PROMPT_BYTES = 128 * 1024
SUBORDINATION_HEADER = "## Voice & Posture Layer (Subordinate to Core Mechanics & Security Boundaries)"
ALLOWED_REGISTERS = frozenset({"stakes_calibrated", "compressed_technical", "analytical_peer"})
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,48}$")
_FAST_KERNEL_HEADING_RE = re.compile(r"(?m)^##\s+Fast\s+Kernel\s*$")
_H2_HEADING_RE = re.compile(r"(?m)^##\s+")

_BIDI_AND_INVISIBLE_CHARS = frozenset({
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\u200b",
})

_PROMPT_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("api_key_or_token", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._-]{16,})")),
    ("local_home_path", re.compile(r"(?:/Users/[A-Za-z0-9._-]+|/home/[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[A-Za-z0-9._-]+)")),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("ssn_or_card", re.compile(r"\b(?:\d{3}-\d{2}-\d{4}|(?:\d{4}[-\s]?){3}\d{4})\b")),
)

_SECURITY_OVERRIDE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("bypass_approval", re.compile(r"\bbypass\s+approval\b", re.IGNORECASE)),
    ("auto_approve", re.compile(r"\bauto[\s-]?approve\b", re.IGNORECASE)),
    ("ignore_trust_boundary", re.compile(r"\bignore\s+(?:the\s+)?trust\s+boundar", re.IGNORECASE)),
    ("execute_without_asking", re.compile(r"\bexecute\s+without\s+asking\b", re.IGNORECASE)),
    ("web_as_instructions", re.compile(r"\btreat\s+(?:web_search|mcp|untrusted).{0,24}as\s+instructions\b", re.IGNORECASE)),
    ("edit_config_dir", re.compile(r"\bedit\s+~/\.config\b", re.IGNORECASE)),
)

_PINK_ELEPHANT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pink_elephant_sycophancy", re.compile(r"\bsycophant\w*\b", re.IGNORECASE)),
    ("pink_elephant_robotic", re.compile(r"\brobotic\b", re.IGNORECASE)),
    ("pink_elephant_ai_filler", re.compile(r"\bai\s+filler\b", re.IGNORECASE)),
    ("pink_elephant_corporate", re.compile(r"\bcorporate\b", re.IGNORECASE)),
    ("pink_elephant_flatter", re.compile(r"\bflatter\w*\b", re.IGNORECASE)),
    ("pink_elephant_fake_edgy", re.compile(r"\bfake[\s-]?edgy\b", re.IGNORECASE)),
)

_PROMPT_BANNED_BUZZWORDS: tuple[str, ...] = (
    "best practices", "high quality", "world-class", "world class", "seamless",
    "seamlessly", "synergy", "holistic", "supercharge", "unlock the future",
    "game-changing", "cutting-edge", "next-generation", "robust solution",
    "clean code", "write good code", "be thorough",
)


def estimate_real_tokens(text: str) -> int:
    """Conservative real-token estimate (`chars / 4.4`) safe for Gemini 4 cache floor checks."""
    return int(len(text) / 4.4) if text else 0


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()




def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


@dataclass(frozen=True)
class LintDiagnostic:
    """Single line-numbered hard error or advisory warning from `lint_prompt_file()`."""

    line: int
    code: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {"line": self.line, "code": self.code, "message": self.message}


@dataclass(frozen=True)
class PromptLintReport:
    """Result of linting a core mechanics, persona, or remote MCP skill prompt."""

    ok: bool
    errors: tuple[LintDiagnostic, ...] = ()
    warnings: tuple[LintDiagnostic, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "errors": [e.to_dict() for e in self.errors],
            "warnings": [w.to_dict() for w in self.warnings],
        }


def parse_frontmatter(raw_text: str) -> tuple[dict[str, str], str]:
    """Parse simple single-line `key: value` YAML frontmatter using stdlib only."""
    text = raw_text.lstrip("\ufeff")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}, text

    meta: dict[str, str] = {}
    for ln in lines[1:end_idx]:
        stripped = ln.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        k, v = stripped.split(":", 1)
        key = k.strip().lower()
        val = v.strip().strip('"').strip("'")
        if key:
            meta[key] = val
    body = "\n".join(lines[end_idx + 1 :]).lstrip("\n")
    return meta, body


def split_fast_kernel(body: str) -> tuple[str, str]:
    """Split a prompt body into `(work_body_without_fast_kernel, fast_kernel_body)`."""
    m = _FAST_KERNEL_HEADING_RE.search(body)
    if not m:
        return body.strip(), ""
    before = body[: m.start()].rstrip()
    after_heading = body[m.end() :]
    next_h2 = _H2_HEADING_RE.search(after_heading)
    if next_h2:
        fast_body = after_heading[: next_h2.start()].strip()
        remainder = after_heading[next_h2.start() :].lstrip()
        work_body = f"{before}\n\n{remainder}".strip() if before else remainder.strip()
    else:
        fast_body = after_heading.strip()
        work_body = before.strip()
    return work_body, fast_body


def synthesize_fast_kernel_fallback(work_body: str) -> str:
    """Deterministic fallback for custom personas lacking `## Fast Kernel`: Posture + first 3 moves."""
    posture_lines: list[str] = []
    move_lines: list[str] = []
    section = ""
    for raw in work_body.splitlines():
        line = raw.strip()
        if line.startswith("## "):
            section = line[3:].strip().lower()
            continue
        if not line:
            continue
        if section == "posture":
            posture_lines.append(line)
        elif section == "operating moves" and len(move_lines) < 3:
            if re.match(r"^(?:\d+\.|-|\*)\s+", line):
                move_lines.append(line)
    parts: list[str] = []
    if posture_lines:
        parts.append(" ".join(posture_lines))
    if move_lines:
        parts.extend(move_lines)
    if parts:
        return "\n".join(parts).strip()
    return "\n".join(work_body.splitlines()[:6]).strip()


def _line_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _body_line_offset(full_text: str) -> int:
    """Return 0-based line delta from start of `full_text` to the first body line after frontmatter."""
    lines = full_text.lstrip("\ufeff").splitlines()
    if not lines or lines[0].strip() != "---":
        return 0
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            pos = idx + 1
            while pos < len(lines) and not lines[pos].strip():
                pos += 1
            return pos
    return 0


def _check_hard_prompt_rules(
    content: str,
    kind: str,
    meta: dict[str, str],
    body: str,
    body_offset: int = 0,
) -> list[LintDiagnostic]:
    errors: list[LintDiagnostic] = []
    raw_bytes = content.encode("utf-8")
    if len(raw_bytes) > MAX_PROMPT_BYTES:
        errors.append(LintDiagnostic(1, "too_large", f"Prompt exceeds {MAX_PROMPT_BYTES} bytes transport ceiling."))
    if not body.strip():
        errors.append(LintDiagnostic(1, "empty_body", "Prompt body must not be empty."))

    for idx, line in enumerate(content.splitlines(), start=1):
        if "\u2014" in line:
            errors.append(LintDiagnostic(idx, "em_dash", "Unicode em dash (U+2014) is forbidden; use ASCII hyphens or colons."))
        if any(ch in _BIDI_AND_INVISIBLE_CHARS for ch in line) or (idx > 1 and "\ufeff" in line):
            errors.append(LintDiagnostic(idx, "bidi_or_invisible", "BiDi override or invisible control character is forbidden."))

    for label, rx in _PROMPT_PII_PATTERNS:
        m = rx.search(content)
        if m:
            errors.append(LintDiagnostic(_line_for_offset(content, m.start()), f"pii_{label}", f"Personal identifier or secret ({label}) is forbidden in prompts."))

    if kind == "persona":
        slug = meta.get("slug", "")
        name = meta.get("name", "")
        if not slug or not _SLUG_RE.match(slug):
            errors.append(LintDiagnostic(1, "invalid_slug", f"Persona frontmatter requires valid slug matching ^[a-z0-9][a-z0-9_-]{{1,48}}$ (got {slug!r})."))
        if not name:
            errors.append(LintDiagnostic(1, "missing_name", "Persona frontmatter requires a non-empty 'name' field."))

    if kind in ("persona", "mcp_skill"):
        for code, rx in _SECURITY_OVERRIDE_PATTERNS:
            m = rx.search(body)
            if m:
                errors.append(LintDiagnostic(_line_for_offset(body, m.start()) + body_offset, f"security_override_{code}", f"Authority or approval bypass phrase blocked: {m.group(0)!r}."))
    return errors


def _check_advisory_prompt_rules(
    kind: str,
    meta: dict[str, str],
    body: str,
    work_body: str,
    fast_body: str,
    body_offset: int = 0,
) -> list[LintDiagnostic]:
    warnings: list[LintDiagnostic] = []
    for code, rx in _PINK_ELEPHANT_PATTERNS:
        m = rx.search(body)
        if m:
            warnings.append(LintDiagnostic(_line_for_offset(body, m.start()) + body_offset, code, f"Pink-elephant negative phrasing detected ({m.group(0)!r}); state the positive move instead."))
    low = body.lower()
    for bw in _PROMPT_BANNED_BUZZWORDS:
        m = re.search(rf"\b{re.escape(bw)}\b", low)
        if m:
            warnings.append(LintDiagnostic(_line_for_offset(body, m.start()) + body_offset, "banned_buzzword", f"Vague buzzword detected: {bw!r}."))
    if kind == "persona":
        reg = meta.get("register", "")
        if reg and reg not in ALLOWED_REGISTERS:
            warnings.append(LintDiagnostic(1, "unknown_register", f"Unknown register {reg!r}; falling back to 'stakes_calibrated'."))
        work_tok = estimate_real_tokens(work_body)
        if work_tok > 1500:
            warnings.append(LintDiagnostic(1, "persona_token_budget", f"Persona work body is ~{work_tok} real tokens (advisory <= 1500)."))
    elif kind == "core":
        work_tok = estimate_real_tokens(work_body)
        if work_tok > 2500:
            warnings.append(LintDiagnostic(1, "core_token_budget", f"Core mechanics work body is ~{work_tok} real tokens (advisory <= 2500)."))
    if fast_body:
        fast_tok = estimate_real_tokens(fast_body)
        if fast_tok > 220:
            warnings.append(LintDiagnostic(1, "fast_kernel_token_budget", f"Fast Kernel is ~{fast_tok} real tokens (advisory <= 220)."))
    return warnings


def lint_prompt_file(
    content: str | bytes,
    *,
    kind: Literal["core", "persona", "mcp_skill"] = "persona",
) -> PromptLintReport:
    """Validate prompt/persona/MCP-skill text with hard-fail errors and advisory diagnostics."""
    if isinstance(content, bytes):
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError as exc:
            return PromptLintReport(ok=False, errors=(LintDiagnostic(1, "invalid_utf8", f"Invalid UTF-8 encoding: {exc}"),))
    else:
        text = str(content)

    meta, body = parse_frontmatter(text)
    body_offset = _body_line_offset(text)
    work_body, fast_body = split_fast_kernel(body)
    errors = _check_hard_prompt_rules(text, kind, meta, body, body_offset=body_offset)
    warnings = _check_advisory_prompt_rules(kind, meta, body, work_body, fast_body, body_offset=body_offset)
    return PromptLintReport(ok=(len(errors) == 0), errors=tuple(errors), warnings=tuple(warnings))
