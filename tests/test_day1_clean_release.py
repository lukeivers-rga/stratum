"""Day-1 clean release regression tests: optional google-genai, dynamic output clamping, budget wrap-up, and SSOT invariants."""
from __future__ import annotations

import builtins
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest

from stratum.budget import BudgetExceededError, BudgetLedger, BudgetedBackend, LLMCallResponse, TokenUsage
from stratum.contracts import StackNode, TrustTier
from stratum.engine import GeminiInteractionsClient, make_model_output_step
from stratum.folding import AgentLoopRunner
from stratum.fs_atomic import atomic_write_json
from stratum.git_ops import _git_env
from stratum.permanent_thread import PermanentThreadEngine
from stratum.server import HarnessServerState
from stratum.server_preview import evaluate_turn_gate
from stratum.tools import WorkspaceTools


def test_optional_google_genai_raises_clear_install_hint_when_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def _blocking_import(name: str, globals_dict: Any = None, locals_dict: Any = None, fromlist: Any = (), level: int = 0) -> Any:
        if name == "google" or name.startswith("google.genai"):
            raise ImportError("No module named 'google.genai'")
        return real_import(name, globals_dict, locals_dict, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", _blocking_import)
    with pytest.raises(RuntimeError, match=r'pip install "stratum-harness\[gemini\]"'):
        GeminiInteractionsClient("dummy-key")


def test_dynamic_per_call_max_output_tokens_usd_clamping_and_signature_safety(tmp_path: Path) -> None:
    # 1. With $5.70 spent under a $6.00 cap ($0.30 remaining) at $15/1M output, high-thinking clamps <= 20,000 tokens
    ledger = BudgetLedger(tmp_path / "ledger.json", global_cap_usd=6.00)
    ledger.record_spend(
        run_id="run_clamp",
        model="gemini-4-neon",
        role="primary",
        usage=TokenUsage(total_input_tokens=1000, total_output_tokens=1000),
        cost_usd=5.70,
    )

    seen_kwargs: list[dict[str, Any]] = []

    class _CapAwareBackend:
        def create_interaction(
            self,
            *,
            model: str,
            system_instruction: str,
            tools: list[dict[str, Any]],
            input_steps: list[dict[str, Any]],
            thinking_level: str = "medium",
            stream: bool = False,
            on_event: Any = None,
            max_output_tokens: int | None = None,
        ) -> LLMCallResponse:
            seen_kwargs.append({"model": model, "thinking_level": thinking_level, "max_output_tokens": max_output_tokens})
            return LLMCallResponse(
                steps=[make_model_output_step("Clamped answer.")],
                usage=TokenUsage(total_input_tokens=400, total_output_tokens=50),
                wall_ms=4.0,
            )

    bb = BudgetedBackend(_CapAwareBackend(), ledger=ledger, run_id="run_clamp", run_max_usd=6.00, provider="gemini")
    bb.create_interaction(
        model="gemini-4-neon",
        system_instruction="Short system.",
        tools=[],
        input_steps=[{"type": "user", "content": "Solve."}],
        thinking_level="high",
    )
    clamped_val = seen_kwargs[-1]["max_output_tokens"]
    assert clamped_val is not None
    assert 512 <= clamped_val <= 20_000

    # 2. Strict mock backend without max_output_tokens parameter never receives it (zero TypeError)
    class _StrictMockBackend:
        def create_interaction(
            self,
            *,
            model: str,
            system_instruction: str,
            tools: list[dict[str, Any]],
            input_steps: list[dict[str, Any]],
            thinking_level: str = "medium",
            stream: bool = False,
        ) -> LLMCallResponse:
            del model, system_instruction, tools, input_steps, thinking_level, stream
            return LLMCallResponse(
                steps=[make_model_output_step("Strict ok.")],
                usage=TokenUsage(total_input_tokens=100, total_output_tokens=10),
                wall_ms=2.0,
            )

    bb_strict = BudgetedBackend(_StrictMockBackend(), ledger=ledger, run_id="run_clamp", run_max_usd=6.00, provider="gemini")
    res_strict = bb_strict.create_interaction(
        model="gemini-4-neon",
        system_instruction="Short.",
        tools=[],
        input_steps=[{"type": "user", "content": "Hi"}],
        thinking_level="high",
    )
    assert res_strict.status == "completed"

    # 3. Plenty of budget headroom ($10 remaining) leaves max_output_tokens unclamped (None)
    rich_ledger = BudgetLedger(tmp_path / "rich.json", global_cap_usd=20.00)
    bb_rich = BudgetedBackend(_CapAwareBackend(), ledger=rich_ledger, run_id="run_rich", run_max_usd=10.00, provider="gemini")
    bb_rich.create_interaction(
        model="gemini-4-neon",
        system_instruction="Short.",
        tools=[],
        input_steps=[{"type": "user", "content": "Hi"}],
        thinking_level="high",
    )
    assert seen_kwargs[-1]["max_output_tokens"] is None

    # 4. Local zero-cost provider (ollama) never clamps max_output_tokens
    bb_local = BudgetedBackend(_CapAwareBackend(), ledger=ledger, run_id="run_local", run_max_usd=0.05, provider="ollama")
    bb_local.create_interaction(
        model="qwen2.5-coder:14b",
        system_instruction="Short.",
        tools=[],
        input_steps=[{"type": "user", "content": "Hi"}],
        thinking_level="high",
    )
    assert seen_kwargs[-1]["max_output_tokens"] is None


def test_budget_85pct_wrapup_nudge_and_midloop_partial_persistence(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "note.txt").write_text("alpha=123\n", encoding="utf-8")

    # Scenario A: hop 1 pushes spend to 90% (>=85%), triggering 1 budget_warning + wrap-up nudge,
    # and hop 2 hits BudgetExceededError -> partial result persisted with halt_reason="budget_exceeded"
    ledger = BudgetLedger(tmp_path / "mid_ledger.json", global_cap_usd=1.00)

    class _TwoHopSpendBackend:
        def __init__(self) -> None:
            self.calls: list[list[dict[str, Any]]] = []

        def create_interaction(
            self,
            *,
            model: str,
            system_instruction: str,
            tools: list[dict[str, Any]],
            input_steps: list[dict[str, Any]],
            thinking_level: str = "medium",
            stream: bool = False,
            on_event: Any = None,
        ) -> LLMCallResponse:
            del model, system_instruction, tools, thinking_level, stream, on_event
            self.calls.append(list(input_steps))
            if len(self.calls) == 1:
                # 60,000 output tokens at $15/1M = $0.90 (90% of $1.00 cap) -> triggers 85% wrap-up nudge
                return LLMCallResponse(
                    steps=[
                        make_model_output_step("Partial verified finding: alpha=123."),
                        {"type": "function_call", "id": "fc_1", "name": "read_file", "arguments": {"path": "note.txt"}},
                    ],
                    usage=TokenUsage(total_input_tokens=100, total_output_tokens=60_000),
                    wall_ms=5.0,
                )
            # Hop 2: spend another $0.15 -> ledger already had $0.90; simulate hop-2 BudgetExceededError
            raise BudgetExceededError("Per-run USD cap reached on hop 2")

    raw_bk = _TwoHopSpendBackend()
    bb = BudgetedBackend(raw_bk, ledger=ledger, run_id="run_mid", run_max_usd=1.00, provider="gemini")
    events: list[dict[str, Any]] = []
    eng = PermanentThreadEngine(tmp_path / "state_mid")
    ws_tools = WorkspaceTools(ws, readonly=True)

    res = eng.send_turn(
        "[topic:alpha] Inspect note.txt and summarize.",
        backend=bb,
        tools=ws_tools,
        on_event=events.append,
    )
    assert res.halt_reason == "budget_exceeded"
    assert res.truncated is True
    assert "alpha=123" in res.reply_text
    assert len(eng.events) == 2
    assert eng.events[-1].truncated is True

    warn_events = [e for e in events if e.get("type") == "budget_warning"]
    assert len(warn_events) == 1
    assert warn_events[0]["pct"] >= 85.0
    assert any("[Budget notice:" in str(st.get("content", "")) for st in raw_bk.calls[1])

    done_evs = [e for e in events if e.get("type") == "done"]
    assert len(done_evs) == 1
    gate = evaluate_turn_gate(done_evs[0])
    assert gate["passed"] is False
    assert "budget_exceeded" in gate["checks"]

    # Scenario B: pre-flight hop 1 rejection ($0 spent) still raises BudgetExceededError
    exhausted_ledger = BudgetLedger(tmp_path / "exhausted.json", global_cap_usd=0.001)
    exhausted_ledger.record_spend(
        run_id="prev",
        model="gemini-4-neon",
        role="primary",
        usage=TokenUsage(total_input_tokens=1000, total_output_tokens=100),
        cost_usd=0.002,
    )
    bb_exhausted = BudgetedBackend(raw_bk, ledger=exhausted_ledger, run_id="run_zero", run_max_usd=1.00, provider="gemini")
    runner = AgentLoopRunner(backend=bb_exhausted, tools=ws_tools, system_instruction="SYS")
    with pytest.raises(BudgetExceededError):
        runner.run("Should fail before hop 1")


def test_h1_git_env_scrub_h2_atomic_0600_h3_single_source_pins_and_unclamped_max_steps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # H1: git_ops env scrubs PYTHONPATH, PYTHONSTARTUP, and API keys
    monkeypatch.setenv("PYTHONPATH", "/tmp/evil_py")
    monkeypatch.setenv("PYTHONSTARTUP", "/tmp/evil_boot.py")
    monkeypatch.setenv("GEMINI_API_KEY", "secret-val")
    genv = _git_env(readonly=True)
    assert genv["GIT_TERMINAL_PROMPT"] == "0"
    for forbidden in ("PYTHONPATH", "PYTHONSTARTUP", "GEMINI_API_KEY"):
        assert forbidden not in genv

    # H2: atomic_write_json creates 0o600 file cleanly
    out_p = tmp_path / "sub" / "secret_state.json"
    atomic_write_json(out_p, {"ok": True})
    if os.name == "posix":
        assert stat.S_IMODE(out_p.stat().st_mode) == 0o600

    # H3 + P4: pinned_facts is derived read-only from pinned_constraints; to_dict has canonical keys only
    node = StackNode(node_id="n1", title="Node One")
    node.add_pinned_constraint("Keep cap under $5.", turn_id=1, provenance=TrustTier.T1_HUMAN_DIRECT)
    assert node.pinned_facts == ["Keep cap under $5."]
    with pytest.raises(AttributeError):
        node.pinned_facts = ["mutated"]  # type: ignore[misc]
    d = node.to_dict()
    assert d["node_id"] == "n1" and "last_active_at" in d
    assert "topic_id" not in d and "last_updated" not in d

    # No arbitrary MAX_SERVER_MAX_STEPS=60 clamp
    rt = HarnessServerState(
        workspace_root=tmp_path,
        state_dir=tmp_path / "rt_st",
        config_dir=tmp_path / "rt_cfg",
        max_steps=80,
        backend_factory=lambda: None,  # type: ignore[arg-type]
    )
    assert rt.max_steps == 80


def test_tools_preserve_executable_mode_bits_and_secret_regex_ssot(tmp_path: Path) -> None:
    # 1. Existing 0o755 scripts keep +x across both edit_file and write_file overwrites; new files default 0o644
    ws = tmp_path / "exec_ws"
    ws.mkdir()
    script = ws / "run.sh"
    script.write_text("#!/bin/sh\necho v1\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(script, 0o755)
    wt = WorkspaceTools(ws, readonly=False, edit_policy="auto_workspace")
    wt.read_file("run.sh")
    _out_e, err_e = wt.edit_file("run.sh", "echo v1", "echo v2")
    assert err_e is False
    if os.name == "posix":
        assert stat.S_IMODE(script.stat().st_mode) == 0o755
    _out_w, err_w = wt.write_file("run.sh", "#!/bin/sh\necho v3\n", overwrite=True)
    assert err_w is False
    if os.name == "posix":
        assert stat.S_IMODE(script.stat().st_mode) == 0o755
    _out_new, err_new = wt.write_file("plain.txt", "hello\n")
    assert err_new is False
    if os.name == "posix":
        assert stat.S_IMODE((ws / "plain.txt").stat().st_mode) == 0o644

    # 2. H1 Secret regex SSOT: zero duplicate AIza[ / sk-ant- definitions outside stratum/security.py
    pkg_dir = Path(__file__).resolve().parent.parent / "stratum"
    for fp in sorted(pkg_dir.glob("*.py")):
        if fp.name == "security.py":
            continue
        src = fp.read_text(encoding="utf-8")
        assert "AIza[" not in src, f"Duplicate AIza secret regex in {fp.name}"
        assert "sk-ant-" not in src, f"Duplicate sk-ant secret regex in {fp.name}"
