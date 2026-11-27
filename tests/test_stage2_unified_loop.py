"""Stage 2 Milestone 2A offline tests: unified tool loop, KV-cache pinning, 2-phase budget, steer/cancel, Re-Home."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from stratum.contracts import CancellationToken, StackNode, SteerQueue
from stratum.engine import (
    BudgetExceededError,
    BudgetLedger,
    BudgetedBackend,
    LLMCallResponse,
    TokenUsage,
    make_model_output_step,
)
from stratum.folding import AgentLoopRunner, DistillResult, PhaseFoldingController, SpinCycleBreaker
from stratum.permanent_thread import PermanentThreadEngine
from stratum.stacks import PackRegistry, StackPrefixCache
from stratum.tools import WorkspaceTools


class _ScriptedBackend:
    def __init__(self, responses: list[LLMCallResponse], *, delay_s: float = 0.0) -> None:
        self._responses = list(responses)
        self.delay_s = delay_s
        self.calls: list[dict[str, Any]] = []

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
        del on_event
        if self.delay_s > 0:
            time.sleep(self.delay_s)
        self.calls.append({
            "model": model,
            "system_instruction": system_instruction,
            "tools": tools,
            "input_steps": input_steps,
            "thinking_level": thinking_level,
            "stream": stream,
        })
        if self._responses:
            return self._responses.pop(0)
        return LLMCallResponse(
            steps=[make_model_output_step(f"Done #{len(self.calls)}")],
            usage=TokenUsage(total_input_tokens=5000, total_cached_tokens=4500, total_output_tokens=40, total_thought_tokens=10),
            wall_ms=10.0,
        )


def test_prefix_cache_stays_pinned_across_file_edits_until_explicit_refresh(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    pack = PackRegistry().get("arch_exemplar")
    assert pack is not None

    cache = StackPrefixCache(tmp_path)
    c1 = cache.get_or_compile(pack=pack, tools_mode="full")
    snap1 = c1.terrain_snapshot_id

    # Creating a new file must NOT bust the cached Tier-1 prefix automatically.
    (tmp_path / "new_module.py").write_text("y = 2\n", encoding="utf-8")
    c2 = cache.get_or_compile(pack=pack, tools_mode="full")
    assert c2.system_instruction == c1.system_instruction
    assert c2.prefix_key == c1.prefix_key
    assert c2.terrain_snapshot_id == snap1

    # Explicit refresh updates snapshot id and picks up new_module.py.
    _rep, snap2 = cache.refresh_terrain()
    assert snap2 != snap1
    c3 = cache.get_or_compile(pack=pack, tools_mode="full")
    assert "new_module.py" in c3.zone_b
    assert c3.prefix_key != c1.prefix_key


def test_two_phase_budget_ledger_prevents_parallel_overspend_and_releases_on_error(tmp_path: Path) -> None:
    ledger = BudgetLedger(tmp_path / "budget.json", global_cap_usd=1.00)

    # Reserve $0.60 from run_1; concurrent run_2 requesting $0.60 MUST fail atomically!
    r1 = ledger.reserve_budget(run_id="run_1", node_id="n1", run_max_usd=1.00, reserve_usd=0.60)
    with pytest.raises(BudgetExceededError, match="Global USD cap"):
        ledger.reserve_budget(run_id="run_2", node_id="n2", run_max_usd=1.00, reserve_usd=0.60)

    # Enforce max_concurrent_runs = 2 cleanly.
    r2 = ledger.reserve_budget(run_id="run_2", node_id="n2", run_max_usd=1.00, reserve_usd=0.10, max_concurrent_runs=2)
    with pytest.raises(BudgetExceededError, match="Max concurrent"):
        ledger.reserve_budget(run_id="run_3", node_id="n3", run_max_usd=1.00, reserve_usd=0.05, max_concurrent_runs=2)

    ledger.settle_reservation(r1["reservation_id"], run_id="run_1", actual_cost_usd=0.25, record_entry=True)
    ledger.settle_reservation(r2["reservation_id"], run_id="run_2", actual_cost_usd=0.0, record_entry=False)
    st = ledger.status()
    assert st["reserved_usd"] == 0.0
    assert st["total_spent_usd"] == pytest.approx(0.25)

    # Verify BudgetedBackend releases reservation if backend raises.
    class _FailingBackend:
        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            del kwargs
            raise RuntimeError("boom")

    bb = BudgetedBackend(_FailingBackend(), ledger=ledger, run_id="run_err", run_max_usd=0.50)
    with pytest.raises(RuntimeError, match="boom"):
        bb.create_interaction(model="gemini-4-neon", system_instruction="sys", tools=[], input_steps=[])
    assert ledger.status()["reserved_usd"] == 0.0


def test_unified_loop_preserves_prefix_across_tools_folds_heavy_trace_and_archives(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    big_content = "\n".join(f"line {i}: verified metric value={i * 10}" for i in range(1, 320))
    (ws / "big1.txt").write_text(big_content, encoding="utf-8")
    (ws / "big2.txt").write_text(big_content, encoding="utf-8")
    (ws / "big3.txt").write_text(big_content, encoding="utf-8")

    distill_calls: list[str] = []

    def _mock_distiller(_t: str, reason: str, _tr: str) -> DistillResult:
        distill_calls.append(reason)
        return DistillResult(
            summary_text=(
                "## Verified Facts, Numbers & Dates\n- Verified big1, big2, big3 metrics.\n\n"
                "## Contradictions, Caveats & Decisions\n- None.\n\n"
                "## Files Already Read\n- `big1.txt`\n\n"
                "## Files Modified & Test Verdicts\n- None.\n\n"
                "## Remaining Work\n- Summarize cleanly."
            ),
            model="mock-flash-lite",
            cost_usd=0.0004,
        )

    engine = PermanentThreadEngine(tmp_path / "state", fold_tokens=30000, distiller=_mock_distiller)

    # Turn 1: establish base prefix on topic alpha.
    b1 = _ScriptedBackend([
        LLMCallResponse(steps=[make_model_output_step("Alpha initialized.")], usage=TokenUsage(total_input_tokens=5000, total_cached_tokens=4200, total_output_tokens=20), wall_ms=8.0)
    ])
    engine.send_turn("[topic:alpha] Start alpha work.", backend=b1, system_instruction="FROZEN_TIER_1_PREFIX")

    # Turn 2: multi-step tool loop reading big files (>3,500 est tokens tool output).
    b2 = _ScriptedBackend([
        LLMCallResponse(
            steps=[
                {"type": "function_call", "id": "c1", "name": "read_file", "arguments": {"path": "big1.txt", "start_line": 1, "end_line": 300}},
                {"type": "function_call", "id": "c2", "name": "read_file", "arguments": {"path": "big2.txt", "start_line": 1, "end_line": 300}},
                {"type": "function_call", "id": "c3", "name": "read_file", "arguments": {"path": "big3.txt", "start_line": 1, "end_line": 300}},
            ],
            usage=TokenUsage(total_input_tokens=5400, total_cached_tokens=4500, total_output_tokens=40),
            wall_ms=12.0,
        ),
        LLMCallResponse(
            steps=[make_model_output_step("Verified all three data files cleanly.")],
            usage=TokenUsage(total_input_tokens=6200, total_cached_tokens=5000, total_output_tokens=30),
            wall_ms=11.0,
        ),
    ])
    ws_tools = WorkspaceTools(ws, readonly=True)
    res2 = engine.send_turn("[topic:alpha] Inspect big1, big2, and big3.", backend=b2, system_instruction="FROZEN_TIER_1_PREFIX", tools=ws_tools)

    assert res2.tool_calls == 3
    assert res2.trace_path != ""
    trace_file = (tmp_path / "state" / res2.trace_path)
    assert trace_file.is_file()
    assert len(trace_file.read_text(encoding="utf-8").splitlines()) == 3

    # Verify Tier-1 system_instruction and base prefix steps remained byte-identical across tool hops!
    assert b2.calls[0]["system_instruction"] == b2.calls[1]["system_instruction"] == "FROZEN_TIER_1_PREFIX"
    assert b2.calls[0]["input_steps"][:3] == b2.calls[1]["input_steps"][:3]

    # Verify heavy tool trace (>3,500 est tokens) was distilled into compact receipt instead of raw dump in node.steps.
    assert "heavy_tool_trace" in distill_calls
    node = engine.nodes["alpha"]
    assert "big1.txt" in node.read_ledger
    assert node.read_ledger["big1.txt"]["sha256"] != ""
    assert len(json.dumps(node.steps)) < len(big_content)


def test_spin_cycle_breaker_and_midstream_steer_and_cancel(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    # 1. ProgressCircuitBreaker (SpinCycleBreaker alias) halts repeated identical calls at 3x.
    breaker = SpinCycleBreaker()
    h1, halt1 = breaker.record("read_file", {"path": "missing.py"}, "ERROR: File not found", is_error=True)
    assert h1 is None and not halt1
    h2, halt2 = breaker.record("read_file", {"path": "missing.py"}, "ERROR: File not found", is_error=True)
    assert h2 is not None and "CIRCUIT_BREAKER" in h2 and not halt2
    h3, halt3 = breaker.record("read_file", {"path": "missing.py"}, "ERROR: File not found", is_error=True)
    assert h3 is not None and "CIRCUIT_BREAKER" in h3 and halt3 is True

    # Loop-level halt verification
    loop_backend = _ScriptedBackend([
        LLMCallResponse(steps=[{"type": "function_call", "id": f"fc_{i}", "name": "read_file", "arguments": {"path": "nope.txt"}}], usage=TokenUsage(total_input_tokens=100, total_output_tokens=10), wall_ms=5.0)
        for i in range(6)
    ])
    runner = AgentLoopRunner(backend=loop_backend, tools=WorkspaceTools(ws, readonly=True), system_instruction="sys", max_steps=10)
    loop_res = runner.run("Read nope.txt")
    assert loop_res.halt_reason == "circuit_breaker"
    assert loop_res.steps == 3

    # 2. Mid-stream SteerQueue injection between tool call and next LLM hop.
    (ws / "info.txt").write_text("version=2\n", encoding="utf-8")
    steer_q = SteerQueue()
    events: list[dict[str, Any]] = []

    def _on_ev(ev: dict[str, Any]) -> None:
        events.append(ev)
        if ev.get("type") == "tool_result":
            steer_q.push_guidance("Focus only on version number.")

    steer_backend = _ScriptedBackend([
        LLMCallResponse(steps=[{"type": "function_call", "id": "c1", "name": "read_file", "arguments": {"path": "info.txt"}}], usage=TokenUsage(total_input_tokens=100, total_output_tokens=10), wall_ms=5.0),
        LLMCallResponse(steps=[make_model_output_step("Version is 2.")], usage=TokenUsage(total_input_tokens=140, total_output_tokens=10), wall_ms=5.0),
    ])
    steer_runner = AgentLoopRunner(backend=steer_backend, tools=WorkspaceTools(ws, readonly=True), system_instruction="sys", steer_queue=steer_q, on_event=_on_ev)
    s_res = steer_runner.run("Inspect info.txt")
    assert s_res.halt_reason == "completed"
    assert any(e["type"] == "steer_applied" for e in events)
    assert "Focus only on version number." in json.dumps(steer_backend.calls[1]["input_steps"])

    # 3. Partial-state-preserving cancel mid-loop.
    cancel_tok = CancellationToken()
    cancel_q = SteerQueue(cancel_token=cancel_tok)

    def _cancel_on_tool(ev: dict[str, Any]) -> None:
        if ev.get("type") == "tool_result":
            cancel_q.abort(preserve_partial=True)

    c_backend = _ScriptedBackend([
        LLMCallResponse(steps=[{"type": "function_call", "id": "c1", "name": "read_file", "arguments": {"path": "info.txt"}}], usage=TokenUsage(total_input_tokens=100, total_output_tokens=10), wall_ms=5.0),
        LLMCallResponse(steps=[make_model_output_step("Should never run.")], usage=TokenUsage(total_input_tokens=100, total_output_tokens=10), wall_ms=5.0),
    ])
    c_runner = AgentLoopRunner(backend=c_backend, tools=WorkspaceTools(ws, readonly=True), system_instruction="sys", steer_queue=cancel_q, on_event=_cancel_on_tool)
    c_res = c_runner.run("Read info.txt then summarize")
    assert c_res.halt_reason == "cancelled_by_user"
    assert c_res.tool_calls == 1
    assert len(c_backend.calls) == 1


def test_rehome_turn_pointer_move_index_visible_and_legacy_topics_upgrade(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    # Seed a legacy Stage 1 topics/legacy_proj.json to verify transparent upgrade loading.
    legacy_dir = state_dir / "topics"
    legacy_dir.mkdir(parents=True)
    (legacy_dir / "legacy_proj.json").write_text(
        json.dumps({"topic_id": "legacy_proj", "title": "Legacy Proj", "turn_count": 2, "steps": []}),
        encoding="utf-8",
    )

    eng = PermanentThreadEngine(state_dir)
    assert "legacy_proj" in eng.nodes
    assert eng.nodes["legacy_proj"].index_visible is True

    fake = _ScriptedBackend([])
    r1 = eng.send_turn("[topic:billing] Review invoice schema.", backend=fake)
    assert eng.nodes["billing"].index_visible is True  # active non-ephemeral topics appear immediately at turn_count >= 1
    r2 = eng.send_turn("[topic:stray] Use postgres instead.", backend=fake)
    assert eng.nodes["stray"].turn_count == 1
    assert eng.nodes["stray"].index_visible is True

    # $0.00 1-second Re-Home moves Turn 2 onto billing!
    move_res = eng.rehome_turn(r2.turn_id, "billing")
    assert move_res["moved"] is True
    assert move_res["cost_usd"] == 0.0
    assert move_res["pointer_move_only"] is True
    assert eng.nodes["billing"].turn_count == 2
    assert eng.nodes["billing"].index_visible is True
    assert eng.nodes["stray"].turn_count == 0
    assert eng.nodes["stray"].index_visible is False  # emptied topic leaves Left Index cleanly
    assert any(ev.turn_id == r2.turn_id and ev.node_id == "billing" for ev in eng.events)

    # Confirm StackNode persistence uses atomic nodes/<id>.json.
    assert (state_dir / "nodes" / "billing.json").is_file()
    assert (state_dir / "graph_index.json").is_file()
