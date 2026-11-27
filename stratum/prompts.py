"""Editable 2-Layer Core Identity Stack Loader and Dual-Tier Compiler."""
from __future__ import annotations

import json
import logging
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from stratum.assets import PROMPTS_DIR as PACKAGE_PROMPTS_DIR
from stratum.prompt_lint import (
    ALLOWED_REGISTERS,
    DEFAULT_PERSONA_SLUG,
    MAX_PROMPT_BYTES,
    SUBORDINATION_HEADER,
    LintDiagnostic,
    PromptLintReport,
    _BIDI_AND_INVISIBLE_CHARS,
    _FAST_KERNEL_HEADING_RE,
    _H2_HEADING_RE,
    _PINK_ELEPHANT_PATTERNS,
    _PROMPT_BANNED_BUZZWORDS,
    _PROMPT_PII_PATTERNS,
    _SECURITY_OVERRIDE_PATTERNS,
    _SLUG_RE,
    _atomic_write_text,
    _is_within,
    _sha256_text,
    estimate_real_tokens,
    lint_prompt_file,
    parse_frontmatter,
    split_fast_kernel,
    synthesize_fast_kernel_fallback,
)

logger = logging.getLogger(__name__)
PACKAGE_REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_USER_CONFIG_DIR = Path.home() / ".config" / "stratum"


def default_user_config_dir() -> Path:
    """Resolve Stratum user config directory dynamically (`STRATUM_CONFIG_DIR` or `~/.config/stratum`)."""
    env_raw = (os.environ.get("STRATUM_CONFIG_DIR") or "").strip()
    return Path(env_raw).expanduser().resolve() if env_raw else DEFAULT_USER_CONFIG_DIR.resolve()

@dataclass(frozen=True)
class LoadedPromptFile:
    """Single resolved prompt document with work/fast split, sha256, and lint report."""

    slug: str
    kind: Literal["core", "reference", "persona"]
    source: Literal["default", "override"]
    path: Path
    raw_content: str
    work_body: str
    fast_body: str
    work_sha256: str
    name: str = ""
    summary: str = ""
    register: str = "stakes_calibrated"
    lint: PromptLintReport = field(default_factory=lambda: PromptLintReport(ok=True))


@dataclass(frozen=True)
class CompiledPromptIdentity:
    """Compiled Layer 1a (+1b) + Layer 2 prompt identity for either `work` or `fast` tier."""

    tier: Literal["work", "fast"]
    system_block: str
    core_sha256: str
    ref_sha256: str
    persona_slug: str
    persona_name: str
    persona_register: str
    persona_body_sha256: str
    include_reference_manual: bool
    lint_warnings: tuple[str, ...] = ()


class PromptStackLoader:
    """Loads, validates, hot-reloads, and compiles the 2-layer Core Identity Stack.

    Resolution order: `<config_dir>/prompts/` -> `<package_prompts_dir>/`.
    Never reads prompt files from `workspace_root`.
    """

    def __init__(
        self,
        *,
        config_dir: Path | str | None = None,
        package_prompts_dir: Path | str | None = None,
        workspace_root: Path | str | None = None,
    ) -> None:
        self.config_dir = Path(config_dir).expanduser().resolve() if config_dir else default_user_config_dir()
        self.user_prompts_dir = self.config_dir / "prompts"
        self.package_prompts_dir = Path(package_prompts_dir).resolve() if package_prompts_dir else PACKAGE_PROMPTS_DIR.resolve()
        self.workspace_root = Path(workspace_root).resolve() if workspace_root else None
        self.active_config_path = self.user_prompts_dir / "active.json"
        self._stat_cache: dict[str, tuple[tuple[int, int], LoadedPromptFile]] = {}
        self._last_good: dict[str, LoadedPromptFile] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _add_warning(warnings: list[str] | None, msg: str) -> None:
        if warnings is not None and msg not in warnings:
            warnings.append(msg)

    def _is_safe_override_file(self, candidate: Path, warnings: list[str] | None = None) -> bool:
        if not candidate.exists() and not candidate.is_symlink():
            return False
        try:
            resolved = Path(os.path.realpath(candidate))
        except OSError as exc:
            logger.warning("Rejecting unreadable prompt override %s: %s", candidate, exc)
            return False
        user_root = Path(os.path.realpath(self.user_prompts_dir))
        if not _is_within(resolved, user_root):
            self._add_warning(warnings, f"Rejected symlink escape outside config prompts dir: {candidate.name}")
            return False
        if self.workspace_root is not None:
            ws_real = Path(os.path.realpath(self.workspace_root))
            if _is_within(resolved, ws_real):
                self._add_warning(warnings, f"Rejected prompt override pointing inside workspace: {candidate.name}")
                return False
        return resolved.is_file()

    def _read_active_config(self, warnings: list[str] | None = None) -> dict[str, Any]:
        default_cfg = {"persona": DEFAULT_PERSONA_SLUG, "include_reference_manual": True}
        if not self._is_safe_override_file(self.active_config_path, warnings=warnings):
            return default_cfg
        try:
            raw = json.loads(self.active_config_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return default_cfg
            slug = str(raw.get("persona") or DEFAULT_PERSONA_SLUG).strip()
            if not _SLUG_RE.match(slug):
                slug = DEFAULT_PERSONA_SLUG
            return {
                "persona": slug,
                "include_reference_manual": bool(raw.get("include_reference_manual", True)),
            }
        except (OSError, json.JSONDecodeError) as exc:
            self._add_warning(warnings, f"Invalid active.json ignored ({exc}); using default persona.")
            return default_cfg

    def active_persona_slug(self, warnings: list[str] | None = None) -> str:
        return str(self._read_active_config(warnings=warnings)["persona"])

    def include_reference_manual(self, warnings: list[str] | None = None) -> bool:
        return bool(self._read_active_config(warnings=warnings)["include_reference_manual"])

    def _parse_loaded_doc(
        self,
        *,
        path: Path,
        slug: str,
        kind: Literal["core", "reference", "persona"],
        source: Literal["default", "override"],
    ) -> LoadedPromptFile:
        raw_bytes = path.read_bytes()
        lint_kind: Literal["core", "persona"] = "persona" if kind == "persona" else "core"
        report = lint_prompt_file(raw_bytes, kind=lint_kind)
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        meta, body = parse_frontmatter(raw_text)
        work_body, fast_body = split_fast_kernel(body)
        if kind == "persona" and not fast_body:
            fast_body = synthesize_fast_kernel_fallback(work_body)
        reg = meta.get("register", "stakes_calibrated")
        if reg not in ALLOWED_REGISTERS:
            reg = "stakes_calibrated"
        return LoadedPromptFile(
            slug=meta.get("slug") or slug,
            kind=kind,
            source=source,
            path=path,
            raw_content=raw_text,
            work_body=work_body,
            fast_body=fast_body,
            work_sha256=_sha256_text(work_body),
            name=meta.get("name") or slug.replace("_", " ").title(),
            summary=meta.get("summary") or "",
            register=reg,
            lint=report,
        )

    def _load_with_stat_cache(
        self,
        *,
        cache_key: str,
        override_path: Path,
        default_path: Path,
        slug: str,
        kind: Literal["core", "reference", "persona"],
        warnings: list[str] | None = None,
    ) -> LoadedPromptFile:
        use_override = self._is_safe_override_file(override_path, warnings=warnings)
        chosen = override_path if use_override else default_path
        source: Literal["default", "override"] = "override" if use_override else "default"
        if not chosen.is_file():
            raise FileNotFoundError(f"Prompt artifact not found: {chosen.name}")

        st = chosen.stat()
        sig = (st.st_mtime_ns, st.st_size)
        with self._lock:
            cached = self._stat_cache.get(cache_key)
            if cached is not None and cached[0] == sig and cached[1].path == chosen:
                return cached[1]

        doc = self._parse_loaded_doc(path=chosen, slug=slug, kind=kind, source=source)
        with self._lock:
            if not doc.lint.ok and source == "override":
                self._add_warning(
                    warnings,
                    f"Override `{chosen.name}` failed lint ({doc.lint.errors[0].code}); falling back to safe default.",
                )
                fallback = self._last_good.get(cache_key)
                if fallback is not None and fallback.lint.ok:
                    return fallback
                if default_path.is_file():
                    doc = self._parse_loaded_doc(path=default_path, slug=slug, kind=kind, source="default")

            self._stat_cache[cache_key] = (sig, doc)
            if doc.lint.ok:
                self._last_good[cache_key] = doc
            return doc

    def load_core(self, warnings: list[str] | None = None) -> LoadedPromptFile:
        return self._load_with_stat_cache(
            cache_key="core_mechanics",
            override_path=self.user_prompts_dir / "core_mechanics.md",
            default_path=self.package_prompts_dir / "core_mechanics.md",
            slug="core_mechanics",
            kind="core",
            warnings=warnings,
        )

    def load_reference_manual(self, warnings: list[str] | None = None) -> LoadedPromptFile | None:
        ov = self.user_prompts_dir / "reference_manual.md"
        df = self.package_prompts_dir / "reference_manual.md"
        if not self._is_safe_override_file(ov, warnings=warnings) and not df.is_file():
            return None
        return self._load_with_stat_cache(
            cache_key="reference_manual",
            override_path=ov,
            default_path=df,
            slug="reference_manual",
            kind="reference",
            warnings=warnings,
        )

    def list_persona_slugs(self, warnings: list[str] | None = None) -> list[str]:
        slugs: set[str] = set()
        pkg_dir = self.package_prompts_dir / "personas"
        if pkg_dir.is_dir():
            for fp in sorted(pkg_dir.glob("*.md")):
                if _SLUG_RE.match(fp.stem):
                    slugs.add(fp.stem)
        usr_dir = self.user_prompts_dir / "personas"
        if usr_dir.is_dir():
            for fp in sorted(usr_dir.glob("*.md")):
                if _SLUG_RE.match(fp.stem) and self._is_safe_override_file(fp, warnings=warnings):
                    slugs.add(fp.stem)
        ordered = [s for s in ("chief_of_staff", "terse_engineer", "sparring_partner") if s in slugs]
        extras = sorted(slugs - set(ordered))
        return ordered + extras

    def load_persona(self, slug: str | None = None, warnings: list[str] | None = None) -> LoadedPromptFile:
        target = (slug or self.active_persona_slug(warnings=warnings)).strip()
        if not _SLUG_RE.match(target):
            target = DEFAULT_PERSONA_SLUG
        ov = self.user_prompts_dir / "personas" / f"{target}.md"
        df = self.package_prompts_dir / "personas" / f"{target}.md"
        if not self._is_safe_override_file(ov, warnings=warnings) and not df.is_file():
            target = DEFAULT_PERSONA_SLUG
            ov = self.user_prompts_dir / "personas" / f"{target}.md"
            df = self.package_prompts_dir / "personas" / f"{target}.md"
        return self._load_with_stat_cache(
            cache_key=f"persona:{target}",
            override_path=ov,
            default_path=df,
            slug=target,
            kind="persona",
            warnings=warnings,
        )

    def compile(
        self,
        *,
        tier: Literal["work", "fast"] = "work",
        persona_slug: str | None = None,
        include_reference_manual: bool | None = None,
    ) -> CompiledPromptIdentity:
        """Compile Layer 1a (+1b) + Layer 2 for `work` or `fast` tier (turn-boundary snapshot)."""
        warnings: list[str] = []
        core = self.load_core(warnings=warnings)
        persona = self.load_persona(persona_slug, warnings=warnings)
        inc_ref = self.include_reference_manual(warnings=warnings) if include_reference_manual is None else bool(include_reference_manual)
        ref_doc = self.load_reference_manual(warnings=warnings) if (tier == "work" and inc_ref) else None

        for doc in (core, persona):
            for w in doc.lint.warnings:
                warnings.append(f"[{doc.slug}:{w.line}] {w.message}")

        if tier == "fast":
            core_fast = core.fast_body or core.work_body[:600]
            pers_fast = persona.fast_body or synthesize_fast_kernel_fallback(persona.work_body)
            block = (
                f"{core_fast.strip()}\n\n"
                f"{SUBORDINATION_HEADER}\n\n"
                f"{pers_fast.strip()}\n"
            ).replace("\u2014", " - ")
            return CompiledPromptIdentity(
                tier="fast",
                system_block=block,
                core_sha256=_sha256_text(core_fast),
                ref_sha256="",
                persona_slug=persona.slug,
                persona_name=persona.name,
                persona_register=persona.register,
                persona_body_sha256=_sha256_text(pers_fast),
                include_reference_manual=False,
                lint_warnings=tuple(warnings),
            )

        sections: list[str] = [core.work_body.strip()]
        ref_sha = ""
        if ref_doc is not None and ref_doc.work_body.strip():
            sections.append(ref_doc.work_body.strip())
            ref_sha = ref_doc.work_sha256
        sections.append(f"{SUBORDINATION_HEADER}\n\n{persona.work_body.strip()}")
        block = "\n\n---\n\n".join(sections).replace("\u2014", " - ") + "\n"
        return CompiledPromptIdentity(
            tier="work",
            system_block=block,
            core_sha256=core.work_sha256,
            ref_sha256=ref_sha,
            persona_slug=persona.slug,
            persona_name=persona.name,
            persona_register=persona.register,
            persona_body_sha256=persona.work_sha256,
            include_reference_manual=bool(ref_doc is not None),
            lint_warnings=tuple(warnings),
        )

    def select_active(self, *, persona: str | None = None, include_reference_manual: bool | None = None) -> dict[str, Any]:
        with self._lock:
            cfg = self._read_active_config()
            if persona is not None:
                slug = persona.strip()
                if not _SLUG_RE.match(slug) or slug not in self.list_persona_slugs():
                    raise ValueError(f"Unknown or invalid persona slug: {persona!r}")
                cfg["persona"] = slug
            if include_reference_manual is not None:
                cfg["include_reference_manual"] = bool(include_reference_manual)
            _atomic_write_text(self.active_config_path, json.dumps(cfg, indent=2) + "\n")
            return cfg

    def save_persona(self, slug: str, content: str) -> PromptLintReport:
        clean_slug = (slug or "").strip()
        if not _SLUG_RE.match(clean_slug):
            return PromptLintReport(ok=False, errors=(LintDiagnostic(1, "invalid_slug", f"Invalid persona slug: {slug!r}"),))
        report = lint_prompt_file(content, kind="persona")
        if not report.ok:
            return report
        meta, _ = parse_frontmatter(content)
        if meta.get("slug") != clean_slug:
            return PromptLintReport(
                ok=False,
                errors=(LintDiagnostic(1, "slug_mismatch", f"Frontmatter slug {meta.get('slug')!r} must match target slug {clean_slug!r}."),),
                warnings=report.warnings,
            )
        target = self.user_prompts_dir / "personas" / f"{clean_slug}.md"
        with self._lock:
            _atomic_write_text(target, content.rstrip() + "\n")
            self._stat_cache.pop(f"persona:{clean_slug}", None)
        return report

    def reset_persona(self, slug: str) -> bool:
        clean_slug = (slug or "").strip()
        if not _SLUG_RE.match(clean_slug):
            return False
        target = self.user_prompts_dir / "personas" / f"{clean_slug}.md"
        with self._lock:
            if target.is_file() or target.is_symlink():
                target.unlink()
                self._stat_cache.pop(f"persona:{clean_slug}", None)
                self._last_good.pop(f"persona:{clean_slug}", None)
                return True
        return False

    def save_core(self, content: str) -> PromptLintReport:
        report = lint_prompt_file(content, kind="core")
        if not report.ok:
            return report
        target = self.user_prompts_dir / "core_mechanics.md"
        with self._lock:
            _atomic_write_text(target, content.rstrip() + "\n")
            self._stat_cache.pop("core_mechanics", None)
        return report

    def reset_core(self) -> bool:
        target = self.user_prompts_dir / "core_mechanics.md"
        with self._lock:
            if target.is_file() or target.is_symlink():
                target.unlink()
                self._stat_cache.pop("core_mechanics", None)
                self._last_good.pop("core_mechanics", None)
                return True
        return False

    def snapshot_prompts(self, *, include_content: bool = True) -> dict[str, Any]:
        """Serialize active prompt stack + persona catalog matching the Step 0 API contract."""
        warnings: list[str] = []
        active_slug = self.active_persona_slug(warnings=warnings)
        inc_ref = self.include_reference_manual(warnings=warnings)
        core = self.load_core(warnings=warnings)
        personas_out: list[dict[str, Any]] = []
        for slug in self.list_persona_slugs(warnings=warnings):
            doc = self.load_persona(slug, warnings=warnings)
            item: dict[str, Any] = {
                "slug": doc.slug,
                "name": doc.name,
                "summary": doc.summary,
                "register": doc.register,
                "source": doc.source,
                "is_active": doc.slug == active_slug,
                "sha256": doc.work_sha256,
                "est_work_tokens": estimate_real_tokens(doc.work_body),
                "est_fast_tokens": estimate_real_tokens(doc.fast_body),
                "lint": doc.lint.to_dict(),
            }
            if include_content:
                item["content"] = doc.raw_content
            personas_out.append(item)
            for w in doc.lint.warnings:
                warnings.append(f"[{doc.slug}:{w.line}] {w.message}")
        for w in core.lint.warnings:
            warnings.append(f"[core:{w.line}] {w.message}")

        core_out: dict[str, Any] = {
            "source": core.source,
            "sha256": core.work_sha256,
            "est_work_tokens": estimate_real_tokens(core.work_body),
            "est_fast_tokens": estimate_real_tokens(core.fast_body),
            "lint": core.lint.to_dict(),
        }
        if include_content:
            core_out["content"] = core.raw_content
        return {
            "active_persona": active_slug,
            "include_reference_manual": inc_ref,
            "core": core_out,
            "personas": personas_out,
            "lint_warnings": warnings,
        }
