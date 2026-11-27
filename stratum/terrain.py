"""Zero-LLM `<100ms` Zone B Terrain Compiler.

Inspects directory and filename metadata ONLY (never reads file contents, never leaks
content spoilers, costs $0.00) and outputs a deterministic structured terrain map:
  - Folder and file counts
  - File extension histogram
  - Date-tag extraction (`YYYY-MM-DD`, `YYYY-MM`, `20XX`) + automatic archive/stale flags
  - Detected project manifests (`package.json`, `pyproject.toml`, `Cargo.toml`, `*.tf`, etc.)
  - Top-level directory listing and bounded per-directory filename inventory
"""
from __future__ import annotations

import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from stratum.git_ops import (
    is_within_casefold,
    list_git_visible_files,
    load_stdlib_gitignore_rules,
    matches_gitignore_rules,
)
from stratum.workspaces import is_hard_blocked_path

SKIP_DIRS = frozenset({
    ".git",
    ".hg",
    ".svn",
    ".stratum",
    ".stack-harness",
    ".thread_state",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "target",
})

ARCHIVE_NAME_HINTS = (
    "archive",
    "legacy",
    "old",
    "deprecated",
    "obsolete",
    "noise",
    "backup",
    "bak",
    "scratch",
)

MANIFEST_EXACT_NAMES = frozenset({
    "package.json",
    "pyproject.toml",
    "requirements.txt",
    "setup.py",
    "setup.cfg",
    "Cargo.toml",
    "go.mod",
    "Gemfile",
    "pom.xml",
    "build.gradle",
    "Dockerfile",
    "Makefile",
})

_DATE_YMD_RE = re.compile(r"(?<!\d)(20\d{2}-\d{2}-\d{2})(?!\d)")
_DATE_YM_RE = re.compile(r"(?<!\d)(20\d{2}-\d{2})(?!\d)")
_DATE_YEAR_RE = re.compile(r"(?<!\d)(20\d{2})(?!\d)")
_TERRAIN_UNSAFE_CHARS_RE = re.compile(r"[\r\n\t\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069\u200b-\u200d\ufeff`<>[\]{}\u2014]")


def sanitize_terrain_label(raw: str, *, max_segment_len: int = 80) -> str:
    """Sanitize untrusted workspace filenames/paths before embedding in Tier-1 Zone B markdown."""
    parts = (raw or "").replace("\\", "/").split("/")
    cleaned_parts: list[str] = []
    for seg in parts:
        clean = _TERRAIN_UNSAFE_CHARS_RE.sub("_", seg).strip()
        if len(clean) > max_segment_len:
            clean = clean[: max_segment_len - 3] + "..."
        cleaned_parts.append(clean)
    return "/".join(cleaned_parts)


@dataclass
class TerrainReport:
    root_name: str
    total_dirs: int
    total_files: int
    elapsed_ms: float
    top_level_dirs: dict[str, int] = field(default_factory=dict)
    extension_counts: dict[str, int] = field(default_factory=dict)
    manifests: list[str] = field(default_factory=list)
    date_tags: list[str] = field(default_factory=list)
    dominant_latest_year: int | None = None
    flagged_archive_dirs: list[str] = field(default_factory=list)
    flagged_stale_files: list[str] = field(default_factory=list)
    folder_listings: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_name": self.root_name,
            "total_dirs": self.total_dirs,
            "total_files": self.total_files,
            "elapsed_ms": self.elapsed_ms,
            "top_level_dirs": self.top_level_dirs,
            "extension_counts": self.extension_counts,
            "manifests": self.manifests,
            "date_tags": self.date_tags,
            "dominant_latest_year": self.dominant_latest_year,
            "flagged_archive_dirs": self.flagged_archive_dirs,
            "flagged_stale_files": self.flagged_stale_files,
            "folder_listings": self.folder_listings,
        }

    def render_markdown(self, *, max_files_per_folder: int = 40) -> str:
        safe_root = sanitize_terrain_label(self.root_name)
        lines: list[str] = [
            f"## Zone B: Verified Terrain Map (`{safe_root}`, 0-LLM metadata scan in {self.elapsed_ms:.1f}ms)",
            f"- Scope summary: {self.total_files} files across {self.total_dirs} directories (filenames & metadata ONLY, zero file contents read).",
        ]

        if self.top_level_dirs:
            top_items = ", ".join(f"`{sanitize_terrain_label(k)}/` ({v})" for k, v in sorted(self.top_level_dirs.items()))
            lines.append(f"- Top-level directories: {top_items}")

        if self.extension_counts:
            ext_items = ", ".join(
                f"`{sanitize_terrain_label(ext)}` ({cnt})"
                for ext, cnt in sorted(self.extension_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
            )
            lines.append(f"- File extensions: {ext_items}")

        if self.manifests:
            lines.append(
                f"- Detected manifests & IaC configs ({len(self.manifests)}): "
                + ", ".join(f"`{sanitize_terrain_label(m)}`" for m in self.manifests[:25])
            )

        if self.dominant_latest_year is not None:
            lines.append(
                f"- Filename date tags detected ({len(self.date_tags)} unique; latest year `{self.dominant_latest_year}`): "
                + ", ".join(f"`{sanitize_terrain_label(t)}`" for t in self.date_tags[-10:])
            )

        if self.flagged_archive_dirs:
            lines.append(
                "- Quarantined archive/legacy directories (treat as untrusted until verified against newer primary files): "
                + ", ".join(f"`{sanitize_terrain_label(d)}/`" for d in self.flagged_archive_dirs)
            )

        if self.flagged_stale_files:
            preview = ", ".join(f"`{sanitize_terrain_label(f)}`" for f in self.flagged_stale_files[:15])
            extra = f" (+{len(self.flagged_stale_files) - 15} more)" if len(self.flagged_stale_files) > 15 else ""
            lines.append(f"- Stale/older-dated files flagged ({len(self.flagged_stale_files)}): {preview}{extra}")

        if self.folder_listings:
            lines.append("- Directory inventory:")
            for rel_dir in sorted(self.folder_listings):
                files = [sanitize_terrain_label(fn) for fn in self.folder_listings[rel_dir]]
                safe_dir = sanitize_terrain_label(rel_dir)
                label = f"{safe_dir}/" if rel_dir != "." else "./"
                tag = " [ARCHIVE/QUARANTINE]" if rel_dir in self.flagged_archive_dirs else ""
                if len(files) <= max_files_per_folder:
                    rendered = ", ".join(files)
                else:
                    shown = ", ".join(files[:max_files_per_folder])
                    rendered = f"{shown}, ... (+{len(files) - max_files_per_folder} more)"
                lines.append(f"  - `{label}` ({len(files)} files){tag}: {rendered}")

        return "\n".join(lines)


def _is_archive_segment(name: str) -> bool:
    low = name.lower()
    return any(low == h or low.startswith(f"{h}_") or low.startswith(f"{h}-") or low.endswith(f"_{h}") or low.endswith(f"-{h}") for h in ARCHIVE_NAME_HINTS)


def _is_manifest_file(fname: str) -> bool:
    if fname in MANIFEST_EXACT_NAMES:
        return True
    low = fname.lower()
    if low.endswith(".tf") or low.endswith(".tfvars"):
        return True
    if low.startswith("docker-compose") and low.endswith((".yml", ".yaml")):
        return True
    if "manifest" in low and low.endswith((".json", ".yaml", ".yml")):
        return True
    return False


def _extract_date_tag_and_year(text: str) -> tuple[str | None, int | None]:
    m = _DATE_YMD_RE.search(text)
    if m:
        tag = m.group(1)
        return tag, int(tag[:4])
    m = _DATE_YM_RE.search(text)
    if m:
        tag = m.group(1)
        return tag, int(tag[:4])
    m = _DATE_YEAR_RE.search(text)
    if m:
        tag = m.group(1)
        yr = int(tag)
        if 2000 <= yr <= 2099:
            return tag, yr
    return None, None


def _iter_safe_terrain_files(root: Path) -> tuple[list[tuple[str, str]], set[str]]:
    """Return `[(rel_dir, fname), ...]` and seen `rel_dirs` honoring `.gitignore`, `SKIP_DIRS`, and hard-blocks."""
    root_real = Path(os.path.realpath(str(root)))
    git_files = list_git_visible_files(root_real)
    pairs: list[tuple[str, str]] = []
    seen_dirs: set[str] = set()

    if git_files is not None:
        for rel in sorted(git_files):
            parts = rel.split("/")
            if any(seg in SKIP_DIRS or seg.endswith(".egg-info") for seg in parts[:-1]):
                continue
            cand = root_real / rel
            if cand.is_symlink() or not cand.is_file() or not is_within_casefold(cand, root_real):
                continue
            blocked, _ = is_hard_blocked_path(cand)
            if blocked:
                continue
            rel_dir = "/".join(parts[:-1]) if len(parts) > 1 else "."
            if rel_dir != ".":
                accum: list[str] = []
                for seg in parts[:-1]:
                    accum.append(seg)
                    seen_dirs.add("/".join(accum))
            pairs.append((rel_dir, parts[-1]))
        return pairs, seen_dirs

    rules = load_stdlib_gitignore_rules(root_real)
    for dirpath, dirnames, filenames in os.walk(root_real):
        rel_dir = Path(dirpath).relative_to(root_real).as_posix()
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS or d.endswith(".egg-info"):
                continue
            dpath = Path(dirpath) / d
            if dpath.is_symlink():
                continue
            d_rel = d if rel_dir == "." else f"{rel_dir}/{d}"
            if rules and matches_gitignore_rules(d_rel, is_dir=True, rules=rules):
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs
        if rel_dir != ".":
            seen_dirs.add(rel_dir)
        for fname in sorted(filenames):
            fp = Path(dirpath) / fname
            if fp.is_symlink():
                continue
            rel_file = fname if rel_dir == "." else f"{rel_dir}/{fname}"
            if rules and matches_gitignore_rules(rel_file, is_dir=False, rules=rules):
                continue
            blocked, _ = is_hard_blocked_path(fp)
            if blocked:
                continue
            pairs.append((rel_dir, fname))
    return pairs, seen_dirs


def compile_terrain_map(root_dir: Path | str) -> TerrainReport:
    """Scan `root_dir` using OS directory entries & `.gitignore` (0 file reads, <100ms)."""
    t0 = time.perf_counter()
    root = Path(root_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Terrain root directory not found: {root_dir}")

    pairs, seen_dirs = _iter_safe_terrain_files(root)
    top_counts: Counter[str] = Counter()
    ext_counts: Counter[str] = Counter()
    manifests: list[str] = []
    date_tag_set: set[str] = set()
    years_seen: list[int] = []
    file_year_records: list[tuple[str, int | None, bool]] = []
    flagged_archive_dirs: set[str] = {
        rd for rd in seen_dirs if any(_is_archive_segment(p) for p in rd.split("/"))
    }
    folder_listings: dict[str, list[str]] = {}

    for rel_dir, fname in pairs:
        folder_listings.setdefault(rel_dir, []).append(fname)
        rel_file = fname if rel_dir == "." else f"{rel_dir}/{fname}"
        top_bucket = rel_dir.split("/")[0] if rel_dir != "." else "."
        if top_bucket != ".":
            top_counts[top_bucket] += 1
        ext_counts[Path(fname).suffix.lower() or "(no_ext)"] += 1
        if _is_manifest_file(fname):
            manifests.append(rel_file)
        tag, yr = _extract_date_tag_and_year(fname)
        if tag is not None:
            date_tag_set.add(tag)
        if yr is not None:
            years_seen.append(yr)
        in_archive = rel_dir in flagged_archive_dirs or _is_archive_segment(Path(fname).stem)
        file_year_records.append((rel_file, yr, in_archive))

    dominant_latest_year = max(years_seen) if years_seen else None
    flagged_stale = [
        rel_file
        for rel_file, yr, in_archive in file_year_records
        if in_archive or (dominant_latest_year is not None and yr is not None and yr < dominant_latest_year)
    ]

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return TerrainReport(
        root_name=root.name,
        total_dirs=len(seen_dirs),
        total_files=len(pairs),
        elapsed_ms=elapsed_ms,
        top_level_dirs=dict(sorted(top_counts.items())),
        extension_counts=dict(sorted(ext_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        manifests=sorted(manifests),
        date_tags=sorted(date_tag_set),
        dominant_latest_year=dominant_latest_year,
        flagged_archive_dirs=sorted(flagged_archive_dirs),
        flagged_stale_files=sorted(flagged_stale),
        folder_listings=folder_listings,
    )
