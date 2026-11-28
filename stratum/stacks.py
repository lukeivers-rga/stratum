"""3-Zone Context Stack Compiler and KV-cache-pinned StackPrefixCache."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from stratum.engine import estimate_tokens
from stratum.packs import (
    BANNED_BUZZWORDS,
    DEFAULT_PACKS_DIR,
    DEFAULT_PROVISIONAL_EXPIRY_DAYS,
    CraftPack,
    PackRegistry,
    ScarStore,
    ScopeScar,
    _now_iso_utc,
    _parse_iso_utc,
    lint_pack,
)
from stratum.prompts import DEFAULT_PERSONA_SLUG, PromptStackLoader, estimate_real_tokens
from stratum.terrain import TerrainReport, compile_terrain_map
from stratum.tools import READONLY_TOOL_SCHEMAS, TOOL_SCHEMAS


def _sha12(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12] if text else ""


@dataclass
class CompiledStack:
    pack_slug: str
    system_instruction: str
    zone_a: str
    zone_b: str
    zone_c: str
    est_system_tokens: int
    est_total_prefix_tokens: int
    terrain: TerrainReport | None = None
    scars_included: int = 0
    tools_mode: str = "full"
    terrain_snapshot_id: str = ""
    prefix_key: tuple[str, ...] = ()
    est_real_prefix_tokens: int = 0
    active_persona: str = DEFAULT_PERSONA_SLUG
    persona_register: str = "stakes_calibrated"
    lint_warnings: tuple[str, ...] = ()


def render_zone_a(pack: CraftPack, *, extra_zone_a_block: str = "") -> str:
    lines: list[str] = [
        f"## Zone A: Craft Basin & Repellor Pack (`{pack.slug}` - {pack.title} [{pack.status}])",
    ]
    if pack.attractors:
        lines.append("### Positive Attractors")
        for item in pack.attractors:
            lines.append(f"- {item}")
    if pack.repellors:
        lines.append("### Structural Repellors")
        for item in pack.repellors:
            lines.append(f"- {item}")
    if pack.triggers:
        lines.append("### Practitioner Failure-Mode Triggers")
        for idx, item in enumerate(pack.triggers, start=1):
            lines.append(f"{idx}. {item}")
    if pack.failure_modes:
        lines.append("### Known Failure Modes to Prevent")
        for item in pack.failure_modes:
            lines.append(f"- {item}")
    if extra_zone_a_block.strip():
        lines.append("")
        lines.append(extra_zone_a_block.strip())
    return "\n".join(lines).replace("\u2014", " - ")


def render_zone_c(pack: CraftPack, scars: list[ScopeScar]) -> str:
    lines: list[str] = ["## Zone C: Verification Gate & Scope Scars"]
    for item in pack.verification:
        lines.append(f"- [ ] {item}")
    if scars:
        lines.append("")
        lines.append("### Graduated Scope Scars (Learned Invariants)")
        for sc in scars:
            lines.append(f"- [{sc.scope}] Trigger: {sc.trigger} -> Guard: {sc.lesson}")
    return "\n".join(lines).replace("\u2014", " - ")


def _schemas_json_for_mode(effective_mode: str) -> str:
    if effective_mode == "none":
        return "[]"
    if effective_mode == "readonly":
        return json.dumps(READONLY_TOOL_SCHEMAS)
    return json.dumps(TOOL_SCHEMAS)


def _resolve_identity_layer(
    *,
    foundation_text: str | None,
    prompt_loader: PromptStackLoader | None,
    workspace: Path | str | None,
    persona_slug: str | None,
) -> tuple[str, str, str, str, str, tuple[str, ...]]:
    if foundation_text is not None:
        identity_block = foundation_text.rstrip()
        return (
            identity_block,
            _sha12(identity_block),
            persona_slug or DEFAULT_PERSONA_SLUG,
            "stakes_calibrated",
            "",
            (),
        )
    loader = prompt_loader or PromptStackLoader(workspace_root=workspace)
    compiled_id = loader.compile(tier="work", persona_slug=persona_slug)
    return (
        compiled_id.system_block.rstrip(),
        compiled_id.core_sha256[:12],
        compiled_id.persona_slug,
        compiled_id.persona_register,
        compiled_id.persona_body_sha256[:12],
        compiled_id.lint_warnings,
    )


def compile_stack(
    *,
    pack: CraftPack,
    workspace: Path | str | None = None,
    terrain: TerrainReport | None = None,
    scar_store: ScarStore | None = None,
    scope: str | None = None,
    extra_zone_a_block: str = "",
    readonly_tools: bool = False,
    tools_mode: str | None = None,
    terrain_snapshot_id: str = "",
    foundation_text: str | None = None,
    prompt_loader: PromptStackLoader | None = None,
    persona_slug: str | None = None,
    mounts_key: str = "",
) -> CompiledStack:
    """Compile monotonic Tier-1 stack (`Core -> Persona -> Zone B -> Zone A -> Zone C`)."""
    resolved_terrain = terrain
    if resolved_terrain is None and workspace is not None and Path(workspace).is_dir():
        resolved_terrain = compile_terrain_map(Path(workspace))

    effective_mode = tools_mode or ("readonly" if readonly_tools else "full")
    zone_b = (
        resolved_terrain.render_markdown()
        if resolved_terrain is not None
        else "## Zone B: Verified Terrain Map\n- Workspace terrain not attached; inspect directories with `list_files` first."
    )
    zone_a = render_zone_a(pack, extra_zone_a_block=extra_zone_a_block)
    scars = scar_store.load_scars(scope=scope or pack.slug) if scar_store is not None else []
    zone_c = render_zone_c(pack, scars)

    identity_block, core_sha, active_persona, persona_register, persona_sha, lint_warnings = _resolve_identity_layer(
        foundation_text=foundation_text,
        prompt_loader=prompt_loader,
        workspace=workspace,
        persona_slug=persona_slug,
    )
    system_instruction = (
        f"{identity_block}\n\n---\n\n{zone_b.strip()}\n\n{zone_a.strip()}\n\n{zone_c.strip()}\n"
    ).replace("\u2014", " - ")

    tools_json = _schemas_json_for_mode(effective_mode)
    est_sys = estimate_tokens(system_instruction)
    est_tools = estimate_tokens(tools_json)
    est_real_total = estimate_real_tokens(system_instruction) + estimate_real_tokens(tools_json)
    snap_id = terrain_snapshot_id or (
        f"ter_{resolved_terrain.total_files}_{resolved_terrain.total_dirs}" if resolved_terrain is not None else "none"
    )
    scars_blob = json.dumps([s.to_dict() for s in scars], sort_keys=True) if scars else ""
    prefix_key = (
        core_sha, active_persona, persona_sha, snap_id,
        pack.slug, effective_mode, _sha12(extra_zone_a_block), _sha12(scars_blob),
    ) + ((mounts_key,) if mounts_key else ())
    return CompiledStack(
        pack_slug=pack.slug,
        system_instruction=system_instruction,
        zone_a=zone_a,
        zone_b=zone_b,
        zone_c=zone_c,
        est_system_tokens=est_sys,
        est_total_prefix_tokens=est_sys + est_tools,
        terrain=resolved_terrain,
        scars_included=len(scars),
        tools_mode=effective_mode,
        terrain_snapshot_id=snap_id,
        prefix_key=prefix_key,
        est_real_prefix_tokens=est_real_total,
        active_persona=active_persona,
        persona_register=persona_register,
        lint_warnings=lint_warnings,
    )


class StackPrefixCache:
    """Pins Zone B terrain and caches CompiledStack by deterministic SHA-256 `prefix_key`."""

    def __init__(
        self,
        workspace: Path | str,
        *,
        prompt_loader: PromptStackLoader | None = None,
    ) -> None:
        self.workspace = Path(workspace).resolve()
        self.prompt_loader = prompt_loader or PromptStackLoader(workspace_root=self.workspace)
        self._terrain: TerrainReport | None = None
        self._terrain_snapshot_id: str = ""
        self._cache: dict[tuple[str, ...], CompiledStack] = {}
        self._rev: int = 0

    @property
    def terrain_snapshot_id(self) -> str:
        if not self._terrain_snapshot_id:
            self.refresh_terrain()
        return self._terrain_snapshot_id

    @property
    def terrain(self) -> TerrainReport | None:
        if self._terrain is None and self.workspace.is_dir():
            self.refresh_terrain()
        return self._terrain

    def refresh_terrain(self) -> tuple[TerrainReport | None, str]:
        self._rev += 1
        if self.workspace.is_dir():
            self._terrain = compile_terrain_map(self.workspace)
            self._terrain_snapshot_id = f"snap_{self._rev}_{self._terrain.total_files}"
        else:
            self._terrain = None
            self._terrain_snapshot_id = f"snap_{self._rev}_empty"
        self._cache.clear()
        return self._terrain, self._terrain_snapshot_id

    def get_or_compile(
        self,
        *,
        pack: CraftPack,
        tools_mode: str = "full",
        scar_store: ScarStore | None = None,
        extra_zone_a_block: str = "",
        persona_slug: str | None = None,
        mounts_key: str = "",
    ) -> CompiledStack:
        snap_id = self.terrain_snapshot_id
        ident = self.prompt_loader.compile(tier="work", persona_slug=persona_slug)
        scars = scar_store.load_scars(scope=pack.slug) if scar_store is not None else []
        scars_blob = json.dumps([s.to_dict() for s in scars], sort_keys=True) if scars else ""
        key = (
            ident.core_sha256[:12],
            ident.persona_slug,
            ident.persona_body_sha256[:12],
            snap_id,
            pack.slug,
            tools_mode,
            _sha12(extra_zone_a_block),
            _sha12(scars_blob),
            mounts_key,
        )
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        compiled = compile_stack(
            pack=pack,
            terrain=self._terrain,
            scar_store=scar_store,
            extra_zone_a_block=extra_zone_a_block,
            tools_mode=tools_mode,
            terrain_snapshot_id=snap_id,
            prompt_loader=self.prompt_loader,
            persona_slug=persona_slug,
            mounts_key=mounts_key,
        )
        self._cache[key] = compiled
        return compiled
