"""Stage 2 Milestone 2C offline tests: Stack-Native Skills, 2-stage router, linting, and 1-step gate repair."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from stratum.engine import LLMCallResponse, TokenUsage, make_model_output_step
from stratum.folding import AgentLoopRunner
from stratum.permanent_thread import PermanentThreadEngine
from stratum.skills import (
    SkillPack,
    SkillRegistry,
    SkillRouter,
    lint_skill,
    lint_skills,
    render_active_skills_block,
)
from stratum.terrain import compile_terrain_map
from stratum.tools import WorkspaceTools


def test_builtin_skills_pass_lint_and_zero_token_when_inactive(tmp_path: Path) -> None:
    reg = SkillRegistry()
    skills = reg.list_skills()
    slugs = {s.slug for s in skills}
    assert {"python-safe-refactor", "diff-review-discipline", "recipient-experience-review"} <= slugs
    assert "ui-editorial-craft" not in slugs

    lint_rep = lint_skills(skills)
    assert lint_rep["passed"] is True
    assert lint_rep["errors"] == []

    router = SkillRouter(reg, max_active=2)
    inactive = router.route("What time does the train leave?")
    assert inactive == []
    assert render_active_skills_block(inactive, turn_id=1) == ""

    # Confirm inactive skills add 0 tokens to system_instruction inside PermanentThreadEngine!
    seen_sys: list[str] = []

    class _CapBackend:
        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            seen_sys.append(kwargs["system_instruction"])
            return LLMCallResponse(steps=[make_model_output_step("At 8:00.")], usage=TokenUsage(total_input_tokens=100, total_output_tokens=10), wall_ms=5.0)

    eng = PermanentThreadEngine(tmp_path / "st")
    eng.send_turn("What time does the train leave?", backend=_CapBackend(), system_instruction="FROZEN_SYS", skill_registry=reg)
    assert seen_sys[0] == "FROZEN_SYS"


def test_skill_router_anti_triggers_conflicts_and_lint_catches_bad_skills(tmp_path: Path) -> None:
    skills_dir = tmp_path / "skills"
    skills_dir.mkdir()
    reg = SkillRegistry(skills_dir)

    s_a = SkillPack(
        slug="alpha-refactor",
        title="Alpha Refactor",
        priority=80,
        triggers={"keywords": ["refactor", "decouple"], "anti_triggers": ["explain only"], "file_globs": ["**/*.py"], "min_score": 2},
        conflicts_with=["beta-prototype"],
        zone_a_rules={"attractors": ["Keep pure functions under 60 lines."], "repellors": ["Avoid wrapper classes."]},
        mechanical_gate={"kind": "ast_gate", "blocking": True},
    )
    s_b = SkillPack(
        slug="beta-prototype",
        title="Beta Prototype",
        priority=50,
        triggers={"keywords": ["refactor", "decouple"], "anti_triggers": [], "file_globs": [], "min_score": 2},
        conflicts_with=[],
        zone_a_rules={"attractors": ["Ship minimal vertical slice."], "repellors": ["Avoid premature abstraction."]},
        mechanical_gate={"kind": "regex_check", "blocking": False},
    )
    reg.save(s_a, to_override=False)
    reg.save(s_b, to_override=False)

    # Lint catches asymmetric conflict warning!
    rep = lint_skills(reg.list_skills())
    assert rep["passed"] is True
    assert any("Asymmetric conflict" in w for w in rep["warnings"])

    # Anti-trigger disqualifies alpha-refactor
    (tmp_path / "demo.py").write_text("x = 1\n", encoding="utf-8")
    ter = compile_terrain_map(tmp_path)
    router = SkillRouter(reg, max_active=2)
    matched_anti = router.route("Explain only how to refactor this module", terrain=ter)
    assert all(s.slug != "alpha-refactor" for s in matched_anti)

    # Conflict resolution picks higher-priority alpha-refactor and drops beta-prototype
    matched = router.route("Refactor and decouple demo.py", terrain=ter)
    assert [s.slug for s in matched] == ["alpha-refactor"]

    # Bad skill lint catches em dash, buzzword, and invalid gate
    bad = SkillPack(
        slug="bad-skill",
        title="Bad \u2014 Skill",
        zone_a_rules={"attractors": ["Use best practices for seamless synergy."], "repellors": []},
        mechanical_gate={"kind": "invalid_gate"},
    )
    errs = lint_skill(bad)
    assert any("em dash" in e.lower() for e in errs)
    assert any("buzzword" in e.lower() for e in errs)
    assert any("mechanical_gate" in e for e in errs)


def test_blocking_skill_gate_triggers_single_repair_step_and_updates_stats(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    reg = SkillRegistry(override_dir=tmp_path / "skill_overrides")
    skill = reg.get("diff-review-discipline")
    assert skill is not None

    calls: list[list[dict[str, Any]]] = []

    class _RepairBackend:
        def __init__(self) -> None:
            self.n = 0

        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            self.n += 1
            calls.append(kwargs["input_steps"])
            if self.n == 1:
                # Fails regex_check (contains TODO_PLACEHOLDER and forbidden em dash!)
                return LLMCallResponse(
                    steps=[make_model_output_step("Quick note \u2014 TODO_PLACEHOLDER")],
                    usage=TokenUsage(total_input_tokens=100, total_output_tokens=20),
                    wall_ms=5.0,
                )
            # Repaired output passes cleanly!
            return LLMCallResponse(
                steps=[make_model_output_step("Verdict: low risk. Files modified: app.py. Tests: 10 passed.")],
                usage=TokenUsage(total_input_tokens=150, total_output_tokens=25),
                wall_ms=5.0,
            )

    runner = AgentLoopRunner(
        backend=_RepairBackend(),
        tools=WorkspaceTools(ws, readonly=True),
        system_instruction="sys",
        active_skills=[skill],
        max_steps=5,
    )
    res = runner.run("Review diff and summarize")
    assert res.halt_reason == "completed"
    assert res.had_gate_repair is True
    assert len(calls) == 2
    assert "MECHANICAL_GATE_FAILED" in json.dumps(calls[1])
    assert all(g.passed for g in res.gate_results)

    # Record outcome persists stats into override dir without mutating repo skills/*.json
    updated = reg.record_outcome(skill.slug, passed=True)
    assert updated is not None and updated.stats["pass_count"] == 1
    assert (tmp_path / "skill_overrides" / "diff-review-discipline.json").is_file()
