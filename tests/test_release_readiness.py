"""Deterministic v1.0.0 release-readiness contract gate for Stratum ($0.00 live spend)."""
from __future__ import annotations

import json
import tomllib
from pathlib import Path

from stratum.engine import LLMCallResponse, TokenUsage, make_model_output_step
from stratum.gates import audit_python_tree
from stratum.server import HarnessServerState
from stratum.skills import SkillRegistry, lint_skills

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_zero_required_deps_and_optional_gemini_extra() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]
    assert project["dependencies"] == []
    extras = project["optional-dependencies"]
    assert "gemini" in extras
    assert any(dep.startswith("google-genai") for dep in extras["gemini"])


def test_fresh_state_snapshot_and_compiled_stack_are_clean_day1_contracts(tmp_path: Path) -> None:
    ws = tmp_path / "clean_ws"
    ws.mkdir()
    (ws / "app.py").write_text("VALUE = 42\n", encoding="utf-8")

    class _MiniBackend:
        def create_interaction(self, **_kwargs):
            return LLMCallResponse(
                steps=[make_model_output_step("Verified cleanly.")],
                usage=TokenUsage(total_input_tokens=120, total_output_tokens=12),
                wall_ms=3.0,
            )

    rt = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "st",
        ledger_path=tmp_path / "ledger.json",
        config_dir=tmp_path / "cfg",
        backend_factory=_MiniBackend,
    )
    rt.engine.send_turn("[topic:alpha] Verify schema.", backend=_MiniBackend(), system_instruction="SYS")

    snap = rt.snapshot_state()
    for forbidden_top in ("taste", "taste_zone_a"):
        assert forbidden_top not in snap
    for forbidden_stack in ("cache_floor_met", "include_reference_manual", "est_cached_on_small_turn2"):
        assert forbidden_stack not in snap["stack"]
    assert "include_reference_manual" not in snap["prompts"]
    assert "cache_floor_met" not in snap["prompts"]

    snap_blob = json.dumps(snap).lower()
    assert "editorial-studio" not in snap_blob

    assert len(snap["nodes"]) >= 1
    for node in snap["nodes"]:
        assert "node_id" in node
        assert "last_active_at" in node
        assert "topic_id" not in node
        assert "last_updated" not in node

    compiled = rt.compile_active_stack("permanent_ops")
    sys_txt = compiled["system_instruction"]
    for forbidden_pad in (
        "FROZEN_FOUNDATION_HANDBOOK",
        "M&A",
        "Terraform",
        "Live Dual-Pole Taste Profile",
    ):
        assert forbidden_pad not in sys_txt


def test_package_audit_code_100_and_skills_lint_pass() -> None:
    report = audit_python_tree(REPO_ROOT / "stratum")
    assert report.passed is True
    assert report.arch_score == 100, f"Violations: {report.violations}"
    assert report.violations == []
    assert report.import_cycles == []

    skills = SkillRegistry().list_skills()
    lint_rep = lint_skills(skills)
    assert lint_rep["passed"] is True
    assert lint_rep["errors"] == []
    assert lint_rep["warnings"] == []
