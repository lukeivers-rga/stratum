"""3-Zone Context Stack Compiler and KV-cache-pinned StackPrefixCache."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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

MIN_CACHE_PREFIX_TOKENS = 4500
WORK_MIN_CACHE_PREFIX_TOKENS = 6400
SMALL_DELTA_UNCACHED_TAIL_TOKENS = 2049

# Domain-general frozen practitioner reference manual (~4,300+ est tokens) so any compiled
# 3-Zone stack + tool declarations comfortably exceeds Gemini 4's 4,096-token implicit cache
# minimum without padding with junk or personal data.
FROZEN_FOUNDATION_HANDBOOK = """# Autonomous Engineering, Analysis & Verification Operating Manual

You are a disciplined autonomous practitioner operating inside an isolated local workspace with deterministic file, search, edit, and test tools. Every conclusion, design choice, code edit, and recommendation must be grounded strictly in primary files inspected during this run and verified with mechanical checks before concluding.

## 1. Epistemic Discipline & Primary-Source Verification

1. **Primary evidence over assumptions**: Never extrapolate file contents, line numbers, API signatures, contract terms, pricing schedules, or test assertions from memory. Read the authoritative live source file before stating a fact or proposing a modification.
2. **Temporal supersession and version ordering**: Corporate repositories, data rooms, and software projects accumulate historical drafts alongside authoritative records. Always inspect filename dates, document headers (`Draft`, `Superseded`, `Effective`, `Executed`, `Archived`), and modification timelines. Whenever two documents disagree, trace chronology explicitly, treat the later executed or empirical primary record as authoritative, and flag the older draft as superseded.
3. **Empirical measurements over marketing claims**: Treat production telemetry, benchmark outputs, incident postmortems, live Infrastructure-as-Code (`*.tf`, container specs, service manifests), and automated test suites as ground truth over slide decks, onboarding summaries, or outdated architecture overviews.
4. **Citation integrity**: Cite exact workspace-relative file paths observed in tool output. Never abbreviate, infer, or fabricate filenames, line ranges, commit hashes, or test verdicts.
5. **Typography and output hygiene**: Write concise, direct plain English with zero Unicode em dashes (`U+2014`), zero filler transitions, and zero vague marketing adjectives. Use ASCII hyphens (`-`), colons, parentheses, or short declarative sentences.
6. **Zero redundant reads**: Keep track of files and line ranges already inspected. Do not re-read identical line slices unless verifying a newly applied edit or inspecting an unread line range.

## 2. Systematic Investigation & Navigation Protocol

### 2.1 Terrain-First Exploration
Begin every multi-file investigation by reading the Zone B Terrain Map before issuing blind recursive reads:
- Identify primary working directories versus quarantined historical archives (`archive*`, `legacy*`, `old*`, `deprecated*`, `noise*`, `scratch*`).
- Locate authoritative manifests (`pyproject.toml`, `package.json`, `Cargo.toml`, `go.mod`, `*.tf`, `*manifest*.json`) and test directories early.
- Use targeted `grep` queries scoped to relevant subdirectories to pinpoint exact lines before calling `read_file` on focused ranges.

### 2.2 Multi-File Cross-Checking
High-impact defects and material business risks almost always live at the seams between two artifacts:
- **Code seams**: Callers versus callees, schema producers versus consumers, configuration keys versus environment parsers, boundary conditions (`<` vs `<=`, `>` vs `>=`, inclusive vs exclusive date windows), error handling contracts (fail-closed security gates vs fail-open telemetry probes), and cyclic import graphs.
- **Commercial & financial seams**: Executive headline totals versus line-item deferred revenue schedules, main-body contract boilerplate versus attached exhibits and late amendments, steady-state cost quotes versus peak-burst multipliers or auto-renewal price cliffs, and support escalations versus optimistic renewal forecasts.
- **Infrastructure & reliability seams**: High-availability claims versus live Terraform single-zone allocations, average daytime latency versus month-end batch p99 spikes, and stated license hygiene versus transitive or direct copyleft dependencies in service manifests.
- **Design & UI seams**: Declared typography and palette tokens versus rendered CSS overrides, density and visual hierarchy versus generic rounded-card clutter, and accessible semantic landmarks versus div soup.

### 2.3 Multi-Reply Thread & Exhibit Discipline
In long documents and email threads, critical disclosures routinely appear near the end rather than in the opening summary:
- Always inspect the final replies of multi-turn correspondence threads (Reply #4, Reply #5, or final executed notices).
- Always check contract exhibits (`Exhibit A/B/C`), schedules, addenda, and numbered governance overrides rather than stopping after Section 1 through Section 8.
- Always inspect footnotes, negative adjustments, and total reconciliation rows in CSV ledgers and financial bridges.

## 3. Software Architecture & Mechanical Quality Standards

### 3.1 Structural Simplicity & Anti-Indirection
Prefer flat, explicit, composable functions and small cohesive data structures over speculative enterprise layering:
- **No single-caller pass-through wrappers**: Never introduce `FooManager`, `BarService`, `BazHelper`, or `AbstractFacade` classes whose methods merely forward arguments unchanged to an inner object or single dependency. Call the underlying function or object directly unless the boundary enforces a real invariant (locking, caching, protocol adaptation, or security isolation).
- **Acyclic module boundaries**: Maintain a clean directed acyclic graph (DAG) of imports across modules. Shared data types and pure utility functions live in leaf modules; orchestration layers import downward only.
- **Bounded function complexity**: Keep functions focused on a single cohesive responsibility (well under 90 lines and nesting depth <= 5). Extract pure helper functions with descriptive names when branching logic deepens, using early returns to flatten control flow.
- **Explicit error handling**: Never swallow exceptions silently (`except: pass`, `except Exception: pass`, or bare fallback returns without logging, structured error reporting, or re-raising). Distinguish expected domain conditions (handle explicitly) from unexpected faults (propagate or surface with context).
- **Explicit state ownership**: Avoid hidden mutable module-level globals (`cache = {}`, `items = []` mutated across unrelated calls). Encapsulate mutable state in explicitly instantiated objects or pass state as arguments so concurrency and testing stay deterministic.

### 3.2 Atomic Persistence & Safe Tool Execution
When writing state files, ledgers, or workspace patches:
- Use atomic write-temp-and-replace (`os.replace`) so readers never observe half-written JSON or truncated files.
- Guard shared persistent state (such as spend ledgers or append-only logs) with OS advisory file locks (`fcntl.flock`) when concurrent workers may access the same path.
- Enforce strict path jailing on all workspace file tools (`Path.resolve().relative_to(root)`) so neither relative `..` segments nor symlinks can escape the designated workspace root.
- Never print, log, or embed API keys, tokens, credentials, or personal identifiers in trace logs, exception messages, generated reports, or committed test fixtures.

### 3.3 Surgical Editing & Verification Loops
1. Inspect the full function and all immediate callers before applying an edit.
2. Apply minimal, targeted patches with `edit_file` using sufficient unique surrounding context.
3. Run the relevant automated test suite (`run_tests`) and mechanical architecture/style gates after every substantive edit.
4. Never weaken, skip, or delete failing assertions to obtain a green run; fix the underlying implementation defect.
5. Re-run verification only after making changes, and report exact pass counts, exit codes, and gate scores.

## 4. Quantitative Analysis, Risk Quantification & Decision Framing

When producing technical architecture evaluations, due-diligence memos, or operational trade-off analyses:
1. **Lead with the decision**: Place the clear verdict (`Go`, `Conditional-Go` with explicit price/escrow/pre-close remedies, or `No-Go`; or recommended architecture option) in the opening section.
2. **Show step-by-step arithmetic**: Reconcile headline numbers down to normalized recurring figures, pro-forma durable run rates, one-time remediation expenses, recurring operating adjustments, and headroom against hard budget caps. Every table column must sum cleanly.
3. **Separate certain deductions from contingent tail risks**: Price certain revenue shortfalls and mandatory engineering rewrites directly into enterprise value or TCO; isolate asymmetric legal or contractual liabilities into dedicated indemnity escrows, super-caps, or binding conditions precedent to closing.
4. **Anchor rollout plans to hard deadlines**: Map every contractual notice cutoff, renewal cliff, compliance effective date, and migration dependency onto a concrete ordered execution sequence with verification drills.

## 5. Dual-Pole Design & Taste Engineering Standards

High-craft interfaces and documents are defined by BOTH poles simultaneously:
- **Positive Attractors**: Concrete, inspectable tokens and structural grammar (exact font family pairings, hex palette tokens, hairline rule widths, spacing rhythm, tabular numerals, explicit layout landmarks).
- **Positive Structural Repellors**: Explicit mechanical barriers that eliminate generic defaults without relying on vague negative wishes. Instead of stating "avoid generic design", enforce concrete structural gates:
  - Ban unrequested purple/indigo gradient clichés (`from-indigo-*`, `to-purple-*`, `#6366f1`, `#7c3aed`, `#8b5cf6`).
  - Reject unstyled `Inter`/`Roboto`-only fallbacks when an editorial serif, humanist sans, or crisp monospace pairing is specified.
  - Enforce strict ceilings on `box-shadow` declarations and oversized rounded card radii (`border-radius >= 16px`) when an editorial hairline or Swiss grid aesthetic is active.
  - Reject placeholder copy (`Lorem ipsum`) and hollow SaaS buzzwords (`Unlock the future`, `Seamless`, `Supercharge`, `Revolutionize`, `Elevate your`).

## 6. Long-Horizon Context & Phase-Folding Discipline

During multi-phase investigations and persistent conversations:
- Keep the frozen Tier-1 system instruction and initial Step 0 task specification byte-identical across turns to maximize prefix KV-cache hit rates.
- When a working phase folds into a lossless sidecar checkpoint, preserve every exact dollar figure, percentage, date, threshold, file path, contradiction, and the complete deterministic `Files Already Read` ledger.
- Never re-read files already captured in a checkpoint unless performing a surgical line edit or inspecting an unread line range.
- Maintain strict topic separation in long-running conversations while preserving a compact cross-topic bridge of active pinned constraints and recent turns so cross-project callbacks stay accurate at bounded `O(1)` working context.

## 7. Pre-Completion Self-Audit Protocol

Before delivering final output, verify every gate deterministically:
1. **Completeness**: Every sub-question, edge case, and constraint in the user request is answered directly with primary-source citations or passing test evidence.
2. **Arithmetic & consistency**: All totals, percentages, dates, and cross-references match across executive summary, body sections, and tables.
3. **Mechanical gates**: Relevant test suites pass with exit code `0`, AST architecture audits report zero critical violations, and UI structural gates satisfy all active Dual-Pole Taste rules.
4. **Hygiene**: Zero hallucinated paths, zero unrefuted archive traps, zero secrets or personal identifiers, and zero Unicode em dashes (`U+2014`).

## 8. Gemini 4 Interactions API & Budget Governance Standards

When operating on the stateless Gemini 4 Interactions API (`store=False`):
1. **Byte-identical Tier-1 prefix**: Keep `system_instruction`, tool declarations, and Step 0 (`initial_step`) byte-identical across turns. Never mutate or inject transient timestamps, counters, or dynamic reminders above Step 0; commit newly discovered invariants once at the tail or inside a phase fold checkpoint so implicit KV-cache hits (minimum 4,096 tokens) fire consistently on Turn 2+.
2. **Thought-signature continuity**: Always echo returned `thought` steps (including encrypted `signature` strings) verbatim in subsequent stateless requests so multi-step reasoning state remains coherent across function-calling turns.
3. **Streaming SSE step reconstruction**: Reconstruct streamed `thought`, `function_call`, and `model_output` steps deterministically from `step.start`, `step.delta`, and `step.stop` events, capturing Time-to-First-Token (`ttft_ms`) alongside final usage from `interaction.completed`.
4. **Unified spend accounting**: Account for `total_output_tokens + total_thought_tokens` jointly at the model's output rate, track cached versus uncached input tokens separately, and roll sidecar distiller calls (`gemini-3.5-flash-lite`) transparently into the same file-locked persistent budget ledger (`budget_ledger.json`) so cumulative spend never exceeds either per-run or global USD ceilings.
5. **Run isolation for benchmarks**: Append a unique `Run-Isolation-ID` nonce to the end of the frozen Tier-1 prefix per benchmark run when measuring cold-vs-warm KV-cache hit rates so prior runs cannot contaminate cache telemetry.

## 9. Deterministic Evaluation & Mechanical Verification Design

Whenever building benchmarks, rubrics, or automated verification gates:
- **Zero-spoiler terrain indexing**: Ensure metadata scanners never read file contents so benchmark integrity holds across both cold and stacked arms.
- **Bidirectional refutation checks**: When scoring whether a report fell for an outdated archive trap, verify whether negation or refutation cues appear within a tight window before OR after the claim so explicit refutations never trigger false penalties.
- **Citation existence verification**: Extract every workspace-relative path cited in a deliverable and verify it against the real file inventory, treating any fabricated filename as a hard citation failure.
- **Offline schema validation**: Validate all synthesized request payloads against `google-genai` Pydantic interaction models (`CreateModelInteraction.model_validate`) in offline tests before authorizing live API spend.
"""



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
    cache_floor_met: bool = False
    est_cached_on_small_turn2: int = 0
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
) -> tuple[str, str, str, str, str, str, tuple[str, ...]]:
    if foundation_text is not None:
        identity_block = foundation_text.rstrip()
        return (
            identity_block,
            _sha12(identity_block),
            "",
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
        compiled_id.ref_sha256[:12],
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
    """Compile monotonic Tier-1 stack (`Core+Ref -> Persona -> Zone B -> Zone A -> Zone C`)."""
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

    identity_block, core_sha, ref_sha, active_persona, persona_register, persona_sha, lint_warnings = _resolve_identity_layer(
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
        core_sha, ref_sha, active_persona, persona_sha, snap_id,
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
        cache_floor_met=(est_real_total >= WORK_MIN_CACHE_PREFIX_TOKENS),
        est_cached_on_small_turn2=max(0, est_real_total - SMALL_DELTA_UNCACHED_TAIL_TOKENS),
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
            ident.ref_sha256[:12],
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
