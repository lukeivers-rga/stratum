"""Regression tests for the 4 live-test runtime bugs (Erdos Box Arm A sprint, $0.00 live spend)."""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from google.genai._gaos.types.interactions import CreateModelInteraction

from stratum.approvals import ApprovalGate
from stratum.command_classifier import CommandRiskClassifier
from stratum.engine import (
    DEFAULT_HIGH_THINKING_MAX_OUTPUT_TOKENS,
    LLMCallResponse,
    TokenUsage,
    _normalize_gemini_status,
    _prepare_gemini_wire_steps,
    accumulate_stream_events,
    build_create_kwargs,
    make_model_output_step,
    make_user_step,
    normalize_step,
)
from stratum.folding import AgentLoopRunner
from stratum.permissions import PermissionPolicyStore
from stratum.phase_folding import PhaseFoldingController
from stratum.sandbox import detect_sandbox_mode
from stratum.server import HarnessServerState
from stratum.server_preview import evaluate_turn_gate
from stratum.server_streams import _make_chat_event_handler
from stratum.taste import TasteProfile, compile_editorial_feedback
from stratum.tools import WorkspaceTools


def test_bug1_long_decode_max_output_tokens_multihop_continuation_recovery_and_honest_gate(
    tmp_path: Path,
) -> None:
    # 1. Rigorous / high & xhigh thinking default to max_output_tokens=262144 and validate against google-genai schema
    kw_high = build_create_kwargs(
        model="gemini-4-neon",
        system_instruction="You are Stratum.",
        tools=[],
        input_steps=[make_user_step("Solve problem")],
        thinking_level="high",
        stream=True,
    )
    assert kw_high["generation_config"]["max_output_tokens"] == DEFAULT_HIGH_THINKING_MAX_OUTPUT_TOKENS == 262144
    CreateModelInteraction.model_validate(kw_high)

    kw_xhigh = build_create_kwargs(
        model="gemini-4-neon",
        system_instruction="You are Stratum.",
        tools=[],
        input_steps=[make_user_step("Solve problem")],
        thinking_level="xhigh",
        stream=False,
    )
    assert kw_xhigh["generation_config"]["max_output_tokens"] == 262144
    CreateModelInteraction.model_validate(kw_xhigh)

    kw_med = build_create_kwargs(
        model="gemini-4-neon",
        system_instruction="You are Stratum.",
        tools=[],
        input_steps=[make_user_step("Quick check")],
        thinking_level="medium",
    )
    assert "max_output_tokens" not in kw_med["generation_config"]

    kw_custom = build_create_kwargs(
        model="gemini-4-neon",
        system_instruction="You are Stratum.",
        tools=[],
        input_steps=[make_user_step("Custom cap")],
        thinking_level="medium",
        max_output_tokens=131072,
    )
    assert kw_custom["generation_config"]["max_output_tokens"] == 131072
    CreateModelInteraction.model_validate(kw_custom)

    # 2. _normalize_gemini_status treats terminal requires_continuation as max_tokens (never completed)
    assert _normalize_gemini_status("requires_continuation") == "max_tokens"
    assert _normalize_gemini_status("max_tokens") == "max_tokens"
    assert _normalize_gemini_status("completed") == "completed"

    # 3. accumulate_stream_events preserves ALL hops and sums usage across multi-hop automatic_continuation
    multi_hop_stream = [
        {"event_type": "interaction.created"},
        {"event_type": "step.start", "index": 0, "step": {"type": "thought"}},
        {"event_type": "step.delta", "index": 0, "delta": {"type": "thought_summary", "content": {"type": "text", "text": "Hop 1 thinking"}}},
        {"event_type": "step.delta", "index": 0, "delta": {"type": "thought_signature", "signature": "sig_hop1"}},
        {
            "event_type": "interaction.completed",
            "interaction": {
                "status": "requires_continuation",
                "usage": {
                    "total_input_tokens": 1000,
                    "total_cached_tokens": 800,
                    "total_thought_tokens": 5000,
                    "total_output_tokens": 0,
                    "total_tokens": 6000,
                },
            },
        },
        {"event_type": "interaction.created"},
        {"event_type": "step.start", "index": 0, "step": {"type": "thought"}},
        {"event_type": "step.delta", "index": 0, "delta": {"type": "thought_signature", "signature": "sig_hop2"}},
        {"event_type": "step.start", "index": 1, "step": {"type": "model_output"}},
        {"event_type": "step.delta", "index": 1, "delta": {"type": "text", "text": "Final answer after continuation."}},
        {
            "event_type": "interaction.completed",
            "interaction": {
                "status": "completed",
                "usage": {
                    "total_input_tokens": 6000,
                    "total_cached_tokens": 5800,
                    "total_thought_tokens": 2000,
                    "total_output_tokens": 250,
                    "total_tokens": 8250,
                },
            },
        },
    ]
    multi_resp = accumulate_stream_events(multi_hop_stream)
    assert multi_resp.status == "completed"
    assert len(multi_resp.steps) == 3
    assert multi_resp.steps[0]["type"] == "thought" and multi_resp.steps[0]["signature"] == "sig_hop1"
    assert multi_resp.steps[1]["type"] == "thought" and multi_resp.steps[1]["signature"] == "sig_hop2"
    assert multi_resp.steps[2]["type"] == "model_output"
    assert "Final answer after continuation." in multi_resp.steps[2]["content"][0]["text"]
    assert multi_resp.usage.total_thought_tokens == 7000
    assert multi_resp.usage.total_output_tokens == 250
    assert multi_resp.usage.total_cached_tokens == 6600

    # Terminal requires_continuation with no subsequent hop normalizes to max_tokens
    aborted_cont = accumulate_stream_events(multi_hop_stream[:5])
    assert aborted_cont.status == "max_tokens"
    assert len(aborted_cont.steps) == 1 and aborted_cont.steps[0]["signature"] == "sig_hop1"

    # 4. AgentLoopRunner recovers from pure thinking-exhaustion max_tokens (0 text, 0 tool calls) up to 2 nudges
    class _RecoveringBackend:
        def __init__(self) -> None:
            self.calls: list[list[dict[str, Any]]] = []

        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            self.calls.append(copy.deepcopy(kwargs["input_steps"]))
            if len(self.calls) == 1:
                return LLMCallResponse(
                    steps=[{"type": "thought", "signature": "sig_exhausted_1", "summary": [{"type": "text", "text": "Deep math"}]}],
                    usage=TokenUsage(total_input_tokens=500, total_thought_tokens=65536, total_output_tokens=0),
                    wall_ms=10.0,
                    status="max_tokens",
                )
            return LLMCallResponse(
                steps=[make_model_output_step("Recovered proof complete.")],
                usage=TokenUsage(total_input_tokens=600, total_cached_tokens=500, total_output_tokens=40),
                wall_ms=5.0,
                status="completed",
            )

    rec_be = _RecoveringBackend()
    ctrl = PhaseFoldingController(fold_token_threshold=None, fold_chars_threshold=None)
    runner = AgentLoopRunner(
        backend=rec_be,
        controller=ctrl,
        system_instruction="sys",
        model="gemini-4-neon",
        tools=None,
        max_steps=6,
    )
    res_rec = runner.run("Prove theorem")
    assert len(rec_be.calls) == 2
    assert res_rec.halt_reason == "completed" and res_rec.truncated is False
    assert res_rec.final_text == "Recovered proof complete."
    # Thought signature from Call 1 was preserved in Call 2 input alongside continuation nudge
    assert any(st.get("type") == "thought" and st.get("signature") == "sig_exhausted_1" for st in rec_be.calls[1])
    assert any("[Continuation]:" in str(st) for st in rec_be.calls[1])

    # Exhausting both continuation nudges halts honestly with truncated=True, halt_reason="max_tokens"
    class _AlwaysMaxTokensBackend:
        def __init__(self) -> None:
            self.n = 0

        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            self.n += 1
            return LLMCallResponse(
                steps=[{"type": "thought", "signature": f"sig_{self.n}"}],
                usage=TokenUsage(total_input_tokens=400, total_thought_tokens=65536, total_output_tokens=0),
                wall_ms=5.0,
                status="max_tokens",
            )

    ex_be = _AlwaysMaxTokensBackend()
    runner_ex = AgentLoopRunner(
        backend=ex_be,
        controller=PhaseFoldingController(fold_token_threshold=None, fold_chars_threshold=None),
        system_instruction="sys",
        model="gemini-4-neon",
        tools=None,
        max_steps=6,
    )
    res_ex = runner_ex.run("Impossible decode")
    assert ex_be.n == 3  # initial call + 2 recovery nudges
    assert res_ex.truncated is True and res_ex.halt_reason == "max_tokens" and res_ex.final_text == ""

    # 5. Honest SSE gate NEVER reports passed=True / "Checks passed" on max_tokens or empty reply
    g_trunc = evaluate_turn_gate({"reply_text": "", "halt_reason": "max_tokens", "truncated": True})
    assert g_trunc["passed"] is False
    assert g_trunc["truncated_max_tokens"] is True
    assert "truncated_max_tokens" in g_trunc["checks"]
    assert "Checks passed" not in g_trunc["summary"]

    g_partial = evaluate_turn_gate({"reply_text": "Partial answer", "halt_reason": "max_tokens", "truncated": True})
    assert g_partial["passed"] is False and g_partial["truncated_max_tokens"] is True

    g_ok = evaluate_turn_gate({"reply_text": "Clean complete answer.", "halt_reason": "completed", "truncated": False})
    assert g_ok["passed"] is True and g_ok["truncated_max_tokens"] is False and g_ok["summary"] == "Checks passed"

    # Also verify live _make_chat_event_handler emits honest gate on done
    ws = tmp_path / "ws_gate"
    ws.mkdir()
    rt = HarnessServerState(workspace_root=ws, state_dir=tmp_path / "st_gate", config_dir=tmp_path / "cfg_gate", backend_factory=lambda: None)  # type: ignore[arg-type]
    emitted: list[dict[str, Any]] = []
    handler = _make_chat_event_handler(rt, "run_1", emitted.append, thread_id="t1", thread_title="Main")
    handler({"type": "done", "reply_text": "", "halt_reason": "max_tokens", "truncated": True})
    gate_ev = next(e for e in emitted if e.get("type") == "gate")
    assert gate_ev["passed"] is False and gate_ev["truncated_max_tokens"] is True


def test_bug2_prefix_kv_cache_byte_stability_and_thought_signature_echo(tmp_path: Path) -> None:
    ws = tmp_path / "ws_prefix"
    ws.mkdir()
    (ws / "notes.txt").write_text("alpha=1\nbeta=2\n", encoding="utf-8")

    # 1. normalize_step is strictly idempotent and _prepare_gemini_wire_steps echoes opaque signature without mutating input
    raw_thought = {"type": "thought", "signature": "opaque_sig_abc", "summary": [{"type": "text", "text": "Internal plan"}]}
    norm1 = normalize_step(raw_thought)
    norm2 = normalize_step(norm1)
    assert norm1 == norm2
    wire_steps = _prepare_gemini_wire_steps([make_user_step("hi"), norm1])
    assert wire_steps[1] == {"type": "thought", "signature": "opaque_sig_abc"}
    assert "summary" in norm1  # original stored step was NOT mutated!
    # Thought without signature keeps summary
    no_sig = {"type": "thought", "summary": [{"type": "text", "text": "Fallback thought"}]}
    assert _prepare_gemini_wire_steps([no_sig]) == [no_sig]

    # 2. Multi-step Call 1 -> Call 2 -> Call 3 produces byte-identical system_instruction, tools, and monotonic append-only input prefix
    captured_payloads: list[dict[str, Any]] = []

    class _ThreeCallBackend:
        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            wire_in = _prepare_gemini_wire_steps(kwargs["input_steps"])
            payload = build_create_kwargs(
                model=kwargs["model"],
                system_instruction=kwargs["system_instruction"],
                tools=kwargs["tools"],
                input_steps=wire_in,
                thinking_level=kwargs["thinking_level"],
                stream=kwargs["stream"],
            )
            CreateModelInteraction.model_validate(payload)
            captured_payloads.append(copy.deepcopy(payload))
            n = len(captured_payloads)
            if n == 1:
                return LLMCallResponse(
                    steps=[
                        {"type": "thought", "signature": "sig_call_1", "summary": [{"type": "text", "text": "Read notes"}]},
                        {"type": "function_call", "id": "fc_1", "name": "read_file", "arguments": {"path": "notes.txt"}},
                    ],
                    usage=TokenUsage(total_input_tokens=1000, total_output_tokens=30),
                    wall_ms=5.0,
                )
            if n == 2:
                return LLMCallResponse(
                    steps=[
                        {"type": "thought", "signature": "sig_call_2", "summary": [{"type": "text", "text": "List dir"}]},
                        {"type": "function_call", "id": "fc_2", "name": "list_dir", "arguments": {"path": "."}},
                    ],
                    usage=TokenUsage(total_input_tokens=1200, total_cached_tokens=1000, total_output_tokens=30),
                    wall_ms=5.0,
                )
            return LLMCallResponse(
                steps=[make_model_output_step("All 3 hops verified.")],
                usage=TokenUsage(total_input_tokens=1400, total_cached_tokens=1200, total_output_tokens=20),
                wall_ms=5.0,
            )

    tools = WorkspaceTools(ws, readonly=True)
    ctrl = PhaseFoldingController(fold_token_threshold=None, fold_chars_threshold=None)
    runner = AgentLoopRunner(
        backend=_ThreeCallBackend(),
        controller=ctrl,
        system_instruction="Stable System Prefix v1",
        model="gemini-4-neon",
        thinking_level="high",
        tools=tools,
        tools_mode="full",
        disable_web_search=True,
        max_steps=6,
    )
    res = runner.run("Inspect workspace files")
    assert res.halt_reason == "completed" and len(captured_payloads) == 3

    s0, s1, s2 = (json.dumps(p["system_instruction"]) for p in captured_payloads)
    t0, t1, t2 = (json.dumps(p["tools"], sort_keys=True) for p in captured_payloads)
    assert s0 == s1 == s2
    assert t0 == t1 == t2

    in1, in2, in3 = (p["input"] for p in captured_payloads)
    assert len(in1) < len(in2) < len(in3)
    assert json.dumps(in2[: len(in1)], sort_keys=True) == json.dumps(in1, sort_keys=True)
    assert json.dumps(in3[: len(in2)], sort_keys=True) == json.dumps(in2, sort_keys=True)
    assert in2[1] == {"type": "thought", "signature": "sig_call_1"}
    assert in3[4] == {"type": "thought", "signature": "sig_call_2"}


def test_bug3_offline_os_sandboxed_python_inline_and_honest_approval_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws_py"
    ws.mkdir()
    (ws / ".stratum").mkdir()
    (ws / ".stratum" / "permissions.json").write_text(
        json.dumps({"disable_web_search": True, "allow_sandboxed_python": True}),
        encoding="utf-8",
    )

    # 1. Classifier does NOT misparse python3 -c inline code containing /, ~, or .. as outside_workspace
    clf = CommandRiskClassifier(ws)
    math_cmd = "python3 -c 'import math; x = 3/4; y = ~0; print(x, y, \"../demo\")'"
    cls = clf.classify(math_cmd, cwd=ws)
    assert cls.tier == 2
    assert cls.outside_workspace is False
    assert cls.has_shell_operators is False

    # Still blocks Tier-3 sensitive path hints inside -c
    cls_secret = clf.classify("python3 -c 'print(open(\"/etc/passwd\").read())'", cwd=ws)
    assert cls_secret.tier == 3

    # NEVER skip -c arguments after -m or a script filename (regression against -c bypass!)
    for bypass_cmd in (
        "python3 -m pytest -c /etc/hosts",
        "python3 script.py -c /etc/hosts",
        "python3 -mpytest -c /etc/hosts",
        "python3 -- -c /etc/hosts",
    ):
        cls_bypass = clf.classify(bypass_cmd, cwd=ws)
        assert cls_bypass.outside_workspace is True, f"Expected outside_workspace=True for {bypass_cmd}"
        assert cls_bypass.tier == 3, f"Expected tier=3 for {bypass_cmd}, got {cls_bypass.tier}"

    # 2. ApprovalGate timeout sets timed_out=True and WorkspaceTools emits APPROVAL_TIMED_OUT (NOT APPROVAL_DENIED_BY_USER)
    ev_log: list[dict[str, Any]] = []
    gate = ApprovalGate(auto_deny_headless=False)
    tools_timeout = WorkspaceTools(ws, approval_gate=gate, on_event=ev_log.append)
    # Use a short timeout by monkeypatching request_approval default timeout via wrapper
    orig_req = gate.request_approval
    monkeypatch.setattr(gate, "request_approval", lambda req, **kw: orig_req(req, timeout_s=0.5, **{k: v for k, v in kw.items() if k != "timeout_s"}))
    t_out, t_err = tools_timeout.run_command("python3 -c 'print(1)'")
    assert t_err is True
    assert t_out.startswith("APPROVAL_TIMED_OUT:")
    assert "APPROVAL_DENIED_BY_USER" not in t_out
    assert tools_timeout.denied_notes == []
    assert tools_timeout.commands_executed[-1]["outcome"] == "approval_timed_out"
    assert any(e.get("type") == "approval_resolved" and e.get("decision") == "timeout" and e.get("timed_out") is True for e in ev_log)

    # 3. Trusted + offline + real kernel OS sandbox auto-runs python3 -c cleanly (no arbitrary length cap, no eval/math theater)
    store = PermissionPolicyStore(tmp_path / "cfg_py", persist=False)
    pol_untrusted = store.evaluate(ws)
    sha = pol_untrusted.pending_project_trust["policy_sha256"]
    store.record_project_trust(ws, decision="trust", policy_sha256=sha)
    pol_trusted = store.evaluate(ws)
    assert pol_trusted.allow_sandboxed_python is True and pol_trusted.project_trusted is True

    sbx_mode, _ = detect_sandbox_mode()
    if sbx_mode != "app_only":
        tools_ok = WorkspaceTools(ws, permission_policy=pol_trusted, disable_web_search=True)
        # Large (>4000 chars) multi-line inline math script with division, ~, and comment runs smoothly inside kernel OS sandbox
        big_pad = "# " + ("x" * 4200) + "\n"
        big_cmd = f"python3 -c '{big_pad}val = (6 / 2) + (~0)\nprint(int(val))'"
        out_big, err_big = tools_ok.run_command(big_cmd)
        assert err_big is False and "\n2" in out_big

        # Outside real kernel OS sandbox (app_only), python3 -c remains strictly Tier-2 gated
        monkeypatch.setattr("stratum.tools_exec.detect_sandbox_mode", lambda: ("app_only", "App-layer jail"))
        out_app, err_app = tools_ok.run_command("python3 -c 'print(2)'")
        assert err_app is True and "APPROVAL_DENIED_BY_USER" in out_app
        monkeypatch.setattr("stratum.tools_exec.detect_sandbox_mode", lambda: (sbx_mode, "OS sandbox"))

        # Without offline mode (disable_web_search=False), python3 -c remains strictly Tier-2 gated
        ws_net = tmp_path / "ws_net"
        ws_net.mkdir()
        (ws_net / ".stratum").mkdir()
        (ws_net / ".stratum" / "permissions.json").write_text(
            json.dumps({"disable_web_search": False, "allow_sandboxed_python": True}),
            encoding="utf-8",
        )
        p_net0 = store.evaluate(ws_net)
        store.record_project_trust(ws_net, decision="trust", policy_sha256=p_net0.pending_project_trust["policy_sha256"])
        tools_net = WorkspaceTools(ws_net, permission_policy=store.evaluate(ws_net), disable_web_search=False)
        out_net, err_net = tools_net.run_command("python3 -c 'print(3)'")
        assert err_net is True and "APPROVAL_DENIED_BY_USER" in out_net

        # Combined unknown short flags like -uc stay rejected
        out_uc, err_uc = tools_ok.run_command("python3 -uc 'print(4)'")
        assert err_uc is True and "APPROVAL_DENIED_BY_USER" in out_uc


def test_bug4_no_default_editorial_studio_taste_injection_in_unrelated_workspaces(tmp_path: Path) -> None:
    ws = tmp_path / "erdos_math_ws"
    ws.mkdir()
    rt = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "st_math",
        config_dir=tmp_path / "cfg_math",
        backend_factory=lambda: None,  # type: ignore[arg-type]
    )
    assert rt.taste_profile.is_configured() is False
    snap = rt.snapshot_state()
    assert snap["taste"]["name"] == "none"
    assert snap["taste"]["enabled"] is False
    assert snap["taste_zone_a"] == ""
    from stratum.http_routes import GET_EXACT_ROUTES
    get_taste = GET_EXACT_ROUTES["/api/taste"](rt, {})
    assert get_taste["taste"]["name"] == "none"
    assert get_taste["taste"]["enabled"] is False
    assert get_taste["zone_a_block"] == ""
    snap_blob = json.dumps(snap).lower()
    assert "editorial-studio" not in snap_blob
    assert "#f7f3ea" not in snap_blob
    assert "newsreader" not in snap_blob

    compiled_ops = rt.compile_active_stack("permanent_ops")
    ops_low = compiled_ops["system_instruction"].lower()
    assert "editorial-studio" not in ops_low
    assert "#f7f3ea" not in ops_low
    assert "newsreader" not in ops_low
    assert "live dual-pole taste profile" not in ops_low

    compiled_ui = rt.compile_active_stack("ui_repellor")
    ui_low = compiled_ui["system_instruction"].lower()
    assert "editorial-studio" not in ui_low
    assert "#f7f3ea" not in ui_low
    assert "live dual-pole taste profile" not in ui_low

    # Explicit user taste compilation still works cleanly and activates is_configured()
    prof = TasteProfile(name="custom-ui")
    compile_editorial_feedback(prof, "Ban drop shadows; love #b84a27 rust accent.")
    assert prof.is_configured() is True
    rt.taste_profile = prof
    rt.save_taste_profile()
    snap2 = rt.snapshot_state()
    assert snap2["taste"]["enabled"] is True
    assert "b84a27" in snap2["taste_zone_a"].lower()
