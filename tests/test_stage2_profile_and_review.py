"""Stage 2 Milestone 2D offline tests: UserProfileStack, anti-creep linter, 30-day decay, scope isolation, and unanchored Recipient Review."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from stratum.engine import LLMCallResponse, TokenUsage, make_model_output_step
from stratum.profile_stack import (
    ProfileObserver,
    ProfileTrait,
    UserProfileStack,
    lint_profile_trait,
    run_recipient_experience_review,
)
from stratum.taste import TasteProfile, compile_editorial_feedback


def test_profile_trait_linter_blocks_psych_sycophancy_pii_and_em_dash() -> None:
    psych = ProfileTrait("t1", "communication_cadence", "global", "attractor", "User has an anxious personality and likes praise.")
    assert any("Psychology" in e for e in lint_profile_trait(psych))

    syc = ProfileTrait("t2", "communication_cadence", "global", "attractor", "Always validate and avoid pushing back on user ideas.")
    assert any("Sycophancy" in e for e in lint_profile_trait(syc))

    pii_stmt = "Send summaries to user" + "@example.com" + " immediately."
    pii = ProfileTrait("t3", "verification_and_trust", "global", "attractor", pii_stmt)
    assert any("Personal identifier" in e for e in lint_profile_trait(pii))

    dash = ProfileTrait("t4", "scanning_and_structure", "global", "attractor", "Lead with verdict \u2014 always first.")
    assert any("em dash" in e.lower() for e in lint_profile_trait(dash))

    valid = ProfileTrait("scan_verdict_first", "scanning_and_structure", "global", "attractor", "Lead with the verdict and file paths in the first 3 lines.")
    assert lint_profile_trait(valid) == []


def test_profile_30_day_decay_scope_isolation_and_zero_llm_observer(tmp_path: Path) -> None:
    prof = UserProfileStack(tmp_path / "user_profile.json")
    t0 = datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc)

    # Provisional trait expires after 30 days; confirmed & pinned traits survive.
    prof.add_or_reinforce(
        ProfileTrait("prov_temp", "scanning_and_structure", "code", "attractor", "Keep tables compact and under 6 columns.", status="provisional", confidence=0.45),
        now=t0,
    )
    prof.add_or_reinforce(
        ProfileTrait("ui_only_rule", "aesthetic_and_craft", "ui", "repellor", "Never use rounded cards above 8px radius.", status="confirmed", confidence=0.90),
        now=t0,
    )
    prof.add_or_reinforce(
        ProfileTrait("global_rule", "communication_cadence", "global", "attractor", "Use concise plain English with zero filler.", status="pinned", confidence=1.0),
        now=t0,
    )

    # Scope isolation: `code` review sees `global_rule` ONLY (never `ui_only_rule`, never low-conf provisional).
    code_traits = {t.trait_id for t in prof.active_traits_for_scope("code", now=t0 + timedelta(days=5))}
    assert "global_rule" in code_traits
    assert "ui_only_rule" not in code_traits
    assert "prov_temp" not in code_traits

    # `ui` review sees BOTH `global_rule` and `ui_only_rule`.
    ui_traits = {t.trait_id for t in prof.active_traits_for_scope("ui", now=t0 + timedelta(days=5))}
    assert {"global_rule", "ui_only_rule"} <= ui_traits

    # After 31 days, provisional trait auto-prunes while confirmed and pinned persist.
    pruned = prof.prune_expired(now=t0 + timedelta(days=31))
    assert pruned == ["prov_temp"]
    remaining_ids = {t.trait_id for t in prof.traits}
    assert remaining_ids == {"ui_only_rule", "global_rule"}

    # 0-LLM ProfileObserver learns from conversational corrections, Deny-with-note, and Taste sync.
    obs = ProfileObserver()
    learned = obs.observe_turn(
        prof,
        user_text="Too verbose! Lead with the verdict first and tell me what files changed.",
        turn_id=7,
        denied_notes=["Never run npm install without explicit approval."],
        now=t0 + timedelta(days=32),
    )
    learned_ids = {t.trait_id for t in learned}
    assert "scan_verdict_first" in learned_ids
    assert "verify_show_receipts" in learned_ids
    assert any(tid.startswith("autonomy_") for tid in learned_ids)

    tp = TasteProfile(name="test-style")
    compile_editorial_feedback(tp, "Ban drop shadows and rounded cards.")
    synced = obs.sync_taste_profile(prof, tp, turn_id=8)
    assert any(t.scope == "ui" and t.status == "confirmed" for t in synced)

    # Pausing auto-learning blocks new observations completely.
    prof.auto_learning_paused = True
    assert obs.observe_turn(prof, user_text="Lead with verdict first please.", turn_id=9) == []


def test_unanchored_recipient_review_skips_simple_and_polishes_complex_without_thought_history(tmp_path: Path) -> None:
    prof = UserProfileStack(tmp_path / "profile.json")
    prof.add_or_reinforce(
        ProfileTrait("scan_verdict_first", "scanning_and_structure", "global", "attractor", "Lead with the verdict and modified file list first.", status="confirmed", confidence=0.95)
    )

    calls: list[dict[str, Any]] = []

    class _ReviewBackend:
        def __init__(self, responses: list[str]) -> None:
            self._responses = list(responses)

        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            calls.append(kwargs)
            txt = self._responses.pop(0)
            return LLMCallResponse(
                steps=[make_model_output_step(txt)],
                usage=TokenUsage(total_input_tokens=300, total_output_tokens=60),
                wall_ms=9.0,
            )

    # 1. Simple Q&A skips review completely ($0.00, 0 backend calls).
    skip_backend = _ReviewBackend([])
    v_skip = run_recipient_experience_review(
        user_prompt="What flag sorts ls by time?",
        draft_text="Use `ls -lt`.",
        execution_receipt="",
        profile=prof,
        backend=skip_backend,
    )
    assert v_skip.verdict == "skipped"
    assert v_skip.cost_usd == 0.0
    assert len(calls) == 0

    # 2. Complex multi-file edit triggers unanchored review + bounded presentation polish!
    review_json = json.dumps({
        "verdict": "revise_presentation",
        "recipient_friction_score": 68,
        "matched_traits": ["scan_verdict_first"],
        "issues": [{
            "category": "scannability",
            "severity": "polish",
            "detail": "Verdict is buried below implementation narrative.",
            "surgical_fix": "Move 2-line verdict and file list to top.",
        }],
    })
    polish_text = "Verdict: Done (2 files updated, 12 tests passed).\nFiles: a.py, b.py.\nDetails: Applied clean fix."
    rev_backend = _ReviewBackend([review_json, polish_text])

    orig_draft = "First I looked around. Then I changed a.py and b.py. Eventually all 12 tests passed."
    verdict = run_recipient_experience_review(
        user_prompt="Refactor a.py and b.py",
        draft_text=orig_draft,
        execution_receipt="Modified: a.py, b.py | pytest exit 0 (12 passed)",
        profile=prof,
        scope="code",
        backend=rev_backend,
        modified_files=["a.py", "b.py"],
    )
    assert verdict.verdict == "revise_presentation"
    assert verdict.revised_text == polish_text
    assert verdict.original_draft == orig_draft
    assert verdict.cost_usd > 0.0
    # Strictly unanchored: single fresh user_input step, zero generator thought steps, tools=[].
    assert len(calls) == 2
    assert calls[0]["tools"] == []
    assert len(calls[0]["input_steps"]) == 1
    assert not any(st.get("type") == "thought" for st in calls[0]["input_steps"])

    # 3. Blindside flag preserves draft and surfaces blocker issue cleanly.
    blind_json = json.dumps({
        "verdict": "flag_blindside",
        "recipient_friction_score": 85,
        "matched_traits": [],
        "issues": [{
            "category": "scope_creep",
            "severity": "blocker",
            "detail": "Edited unrelated config.toml outside user request.",
            "surgical_fix": "Revert unrelated config.toml change.",
        }],
    })
    blind_backend = _ReviewBackend([blind_json])
    v_blind = run_recipient_experience_review(
        user_prompt="Fix bug in a.py",
        draft_text="Fixed a.py and also reformatted config.toml.",
        execution_receipt="Modified: a.py, config.toml",
        profile=prof,
        backend=blind_backend,
        modified_files=["a.py", "config.toml"],
    )
    assert v_blind.verdict == "flag_blindside"
    assert v_blind.issues[0].category == "scope_creep"
