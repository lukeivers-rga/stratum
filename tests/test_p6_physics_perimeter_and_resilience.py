"""P6 Real-Physics Execution, Self-Healing Integrity, Perimeter Auth, Process Groups & Resilience tests.

Strictly $0.00 live LLM API spend: all tests run offline against local fakes and tmp_path state.
"""
from __future__ import annotations

import email.utils
import http.client
import io
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from stratum.contracts import (
    CancellationToken,
    ConstraintRecord,
    TrustTier,
)
from stratum.engine import (
    LLMCallResponse,
    TokenUsage,
    make_model_output_step,
)
from stratum.fold_physics import (
    ProgressCircuitBreaker,
    evaluate_boundary_breakeven,
    get_model_context_window,
    should_fold_for_physics,
)
from stratum.folding import AgentLoopRunner, PhaseFoldingController
from stratum.permanent_thread import PermanentThreadEngine
from stratum.proc_guard import OwnedPgidRegistry, _pid_alive, run_managed_subprocess
from stratum.profile_types import ProfileTrait, lint_profile_trait
from stratum.provider_anthropic import _parse_anthropic_non_stream
from stratum.provider_retry import (
    call_with_retry,
    parse_retry_after,
    timeout_profile_for_provider,
)
from stratum.providers import _parse_openai_non_stream
from stratum.relay import _build_stage_seed_prompt, normalize_relay_stages
from stratum.search_export import scrub_export_text
from stratum.server import HarnessServerState, create_server
from stratum.thread_projections import TimelineEvent
from stratum.tools import WorkspaceTools
from stratum.transcript_repair import (
    is_safety_rejection,
    normalize_steps_for_provider,
    repair_orphaned_tool_calls,
)


def _raw_http(
    port: int,
    path: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
    hdrs = dict(headers or {})
    raw_body = json.dumps(body).encode("utf-8") if body is not None else None
    if raw_body is not None and "Content-Type" not in hdrs:
        hdrs["Content-Type"] = "application/json"
    try:
        conn.request(method, path, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


def _parse_sse_with_ids(raw: bytes) -> list[tuple[str, str, dict[str, Any]]]:
    out: list[tuple[str, str, dict[str, Any]]] = []
    for block in raw.decode("utf-8", errors="replace").split("\n\n"):
        if not block.strip():
            continue
        ev_id, ev_name, data_lines = "", "message", []
        for line in block.splitlines():
            if line.startswith("id:"):
                ev_id = line[3:].strip()
            elif line.startswith("event:"):
                ev_name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
        if data_lines:
            out.append((ev_id, ev_name, json.loads("".join(data_lines))))
    return out


def test_p4_loopback_perimeter_get_auth_and_host_origin_walls(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "demo.py").write_text("print('ok')\n", encoding="utf-8")
    rt = HarnessServerState(workspace_root=ws, state_dir=tmp_path / "st", ledger_path=tmp_path / "ledger.json")
    srv = create_server(host="127.0.0.1", port=0, runtime=rt)
    port = int(srv.server_address[1])
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        # 1. All GET /api/* endpoints (except /api/health & /api/preview) require session token
        for ep in ("/api/state", "/api/events?once=1", "/api/memory", "/api/workspace/files", "/api/usage"):
            st_no, _h, _b = _raw_http(port, ep)
            assert st_no == 403, f"Unauthenticated GET {ep} must return 403"
            st_bad, _h, _b = _raw_http(port, ep, headers={"X-Stratum-Session-Token": "wrong_token"})
            assert st_bad == 403, f"Wrong token GET {ep} must return 403"

        # 2. Hostile Host and Origin rejected even with valid token, AND on static `/` token page
        st_root_bad, _h, body_root_bad = _raw_http(port, "/", headers={"Host": "evil.example:41960"})
        assert st_root_bad == 403 and rt.session_token.encode("utf-8") not in body_root_bad
        st_host, _h, _b = _raw_http(
            port, "/api/state",
            headers={"Host": "evil.example:41960", "X-Stratum-Session-Token": rt.session_token},
        )
        assert st_host == 403
        st_orig, _h, _b = _raw_http(
            port, "/api/state",
            headers={"Origin": "https://evil.example", "X-Stratum-Session-Token": rt.session_token},
        )
        assert st_orig == 403

        # 3. Valid token succeeds and exposes active model context_window
        st_ok, _h, raw_ok = _raw_http(port, "/api/state", headers={"X-Stratum-Session-Token": rt.session_token})
        assert st_ok == 200
        data = json.loads(raw_ok)
        assert data["context_window"] == 1_048_576

        # 4. /api/health allows Host-only liveness without token, rejects hostile Host
        st_hlth, _h, raw_hlth = _raw_http(port, "/api/health")
        assert st_hlth == 200 and json.loads(raw_hlth)["status"] == "ok"
        st_hlth_bad, _h, _b = _raw_http(port, "/api/health", headers={"Host": "evil.example"})
        assert st_hlth_bad == 403

        # 5. /api/preview uses dedicated read-only preview token
        st_prev_no, _h, _b = _raw_http(port, "/api/preview/demo.py")
        assert st_prev_no == 403
        st_prev_ok, h_prev, body_prev = _raw_http(port, f"/api/preview/demo.py?pt={rt.preview_token}")
        assert st_prev_ok == 200 and b"print('ok')" in body_prev
        assert h_prev["content-type"].startswith("text/")
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=3)


def test_p4_process_group_cancel_teardown_and_orphan_pgid_reaper(tmp_path: Path) -> None:
    # 0. Large stdout (>256KB) drains concurrently without POSIX pipe-buffer deadlock
    t0_big = time.monotonic()
    big_proc = run_managed_subprocess(
        [sys.executable, "-c", "print('A' * 262144)"],
        cwd=tmp_path,
        timeout_s=5.0,
        label="pipe_drain_test",
    )
    assert big_proc.returncode == 0
    assert len(big_proc.stdout.strip()) == 262144
    assert (time.monotonic() - t0_big) < 2.0

    # 1. Cancel kills entire process group including spawned grandchild
    pid_file = tmp_path / "grandchild.pid"
    cancel_tok = CancellationToken()
    pgid_reg = OwnedPgidRegistry(tmp_path / "st")
    script = (
        f"{sys.executable} -c 'import time; time.sleep(30)' & "
        f"echo $! > {str(pid_file)!r}; wait"
    )

    def _trigger_cancel() -> None:
        deadline = time.monotonic() + 3.0
        while not pid_file.is_file() and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.05)
        cancel_tok.cancel()

    t_cancel = threading.Thread(target=_trigger_cancel, daemon=True)
    t_cancel.start()
    proc = run_managed_subprocess(
        ["/bin/sh", "-c", script],
        cwd=tmp_path,
        timeout_s=10,
        cancel_token=cancel_tok,
        pgid_registry=pgid_reg,
        label="cancel_test",
    )
    t_cancel.join(timeout=3)
    assert proc.returncode == 130
    gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
    time.sleep(0.1)
    assert not _pid_alive(gc_pid), f"Grandchild PID {gc_pid} survived process-group cancel!"

    # 2. Startup orphan reaper kills process groups left by dead owner_pid
    orphan = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        start_new_session=True,
    )
    try:
        orphan_pgid = os.getpgid(orphan.pid)
        reg_path = tmp_path / "orphan_st" / "owned_pgids.json"
        reg_path.parent.mkdir(parents=True, exist_ok=True)
        reg_path.write_text(
            json.dumps([{"pgid": orphan_pgid, "pid": orphan.pid, "owner_pid": 99999999, "label": "crashed_cmd"}]),
            encoding="utf-8",
        )
        reaper = OwnedPgidRegistry(tmp_path / "orphan_st")
        reaped = reaper.reap_orphaned_pgids()
        assert orphan_pgid in reaped
        orphan.wait(timeout=3)
        assert not _pid_alive(orphan.pid)
    finally:
        if orphan.poll() is None:
            orphan.kill()
            orphan.wait(timeout=2)


def test_p6_real_physics_kv_cache_folding_and_progress_circuit_breaker() -> None:
    assert get_model_context_window("gemini-4-neon") == 1_048_576
    assert get_model_context_window("claude-sonnet-4-6", "anthropic") == 200_000

    # Warm mid-turn cache must NOT bust at legacy 35K tokens on 1M-window Gemini
    mid_35k = should_fold_for_physics(working_tokens=35_000, model="gemini-4-neon", at_natural_boundary=False)
    assert mid_35k.should_fold is False
    assert mid_35k.reason == "within_context_window"

    # Genuine >= 80% context-window pressure triggers mid-turn fold
    mid_high = should_fold_for_physics(working_tokens=850_000, model="gemini-4-neon", at_natural_boundary=False)
    assert mid_high.should_fold is True
    assert mid_high.reason == "context_pressure"

    # Natural-boundary breakeven math
    unprofitable = evaluate_boundary_breakeven(
        fold_tokens=5_000, est_summary_tokens=2_500, remaining_turns=1, model="gemini-4-neon",
    )
    assert unprofitable.should_fold is False
    assert unprofitable.reason == "cache_breakeven_negative"

    profitable = evaluate_boundary_breakeven(
        fold_tokens=200_000, est_summary_tokens=2_000, remaining_turns=5, model="gemini-4-neon",
    )
    assert profitable.should_fold is True
    assert profitable.reason == "cache_breakeven_positive"
    assert profitable.est_savings_usd > profitable.est_rewrite_cost_usd

    # ProgressCircuitBreaker halts identical SUCCEEDING calls (is_error=False!)
    b_ident = ProgressCircuitBreaker()
    assert b_ident.record("read_file", {"path": "a.py"}, "line1", is_error=False)[1] is False
    warn2, halt2 = b_ident.record("read_file", {"path": "a.py"}, "line1", is_error=False)
    assert halt2 is False and warn2 is not None and "CIRCUIT_BREAKER" in warn2
    msg3, halt3 = b_ident.record("read_file", {"path": "a.py"}, "line1", is_error=False)
    assert halt3 is True and msg3 is not None and "identical_loop" in msg3

    # Alternating A -> B -> A -> B ping-pong loop (even with is_error=False)
    b_ping = ProgressCircuitBreaker()
    assert b_ping.record("read_file", {"path": "a.py"}, "A", is_error=False)[1] is False
    assert b_ping.record("read_file", {"path": "b.py"}, "B", is_error=False)[1] is False
    assert b_ping.record("read_file", {"path": "a.py"}, "A", is_error=False)[1] is False
    msg_pp, halt_pp = b_ping.record("read_file", {"path": "b.py"}, "B", is_error=False)
    assert halt_pp is True and msg_pp is not None and "ping_pong_loop" in msg_pp

    # Compaction fold_aborted loop breaker
    b_fold = ProgressCircuitBreaker()
    assert b_fold.record_fold_aborted()[1] is False
    msg_f, halt_f = b_fold.record_fold_aborted()
    assert halt_f is True and msg_f is not None and "compaction_loop" in msg_f


def test_p6_transcript_repair_orphans_signatures_and_safety_isolation(tmp_path: Path) -> None:
    steps = [
        {"type": "user_input", "content": [{"type": "text", "text": "check"}]},
        {"type": "thought", "provider": "gemini", "signature": "gem_sig_123", "summary": [{"type": "text", "text": "Plan"}]},
        {"type": "function_call", "id": "fc_ok", "name": "read_file", "arguments": {"path": "a.py"}},
        {"type": "function_result", "call_id": "fc_ok", "name": "read_file", "result": [{"type": "text", "text": "ok"}]},
        {"type": "function_call", "id": "fc_orphan", "name": "run_tests", "arguments": {}},
        {"type": "user_input", "content": [{"type": "text", "text": "next turn"}]},
    ]
    repaired, count = repair_orphaned_tool_calls(steps)
    assert count == 1
    assert any(st.get("type") == "function_result" and st.get("call_id") == "fc_orphan" for st in repaired)

    norm_anth = normalize_steps_for_provider(repaired, target_provider="anthropic")
    thought_anth = next(st for st in norm_anth if st.get("type") == "thought")
    assert "signature" not in thought_anth and thought_anth.get("summary")

    assert is_safety_rejection("safety") is True
    assert is_safety_rejection("completed", finish_reason="content_filter") is True

    # Safety rejection isolated from controller history
    class _SafetyBackend:
        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            return LLMCallResponse(
                steps=[make_model_output_step("partial blocked text")],
                usage=TokenUsage(total_input_tokens=100, total_output_tokens=5),
                wall_ms=1.0,
                status="safety",
            )

    ctrl = PhaseFoldingController()
    runner = AgentLoopRunner(backend=_SafetyBackend(), tools=None, system_instruction="sys", controller=ctrl)
    res = runner.run("hello")
    assert res.halt_reason == "safety_rejected"
    assert all("partial blocked text" not in json.dumps(s) for s in ctrl._phase_steps)  # noqa: SLF001


def test_p6_provider_retry_after_timeout_profile_and_truncation_propagation(tmp_path: Path) -> None:
    assert parse_retry_after("1.5") == 1.5
    future_dt = datetime.now(timezone.utc) + timedelta(seconds=3)
    parsed_date = parse_retry_after(email.utils.format_datetime(future_dt, usegmt=True))
    assert parsed_date is not None and 0.0 <= parsed_date <= 6.0

    ol_prof = timeout_profile_for_provider("ollama")
    assert ol_prof.prefill_timeout_s >= 300.0 and ol_prof.stream_idle_timeout_s == 60.0

    # Retry recovers after transient 429 with Retry-After
    attempts = {"n": 0}
    slept: list[float] = []

    def _flaky() -> str:
        attempts["n"] += 1
        if attempts["n"] < 3:
            hdrs = http.client.HTTPMessage()
            hdrs["Retry-After"] = "0.25"
            raise urllib.error.HTTPError("https://api.example/v1", 429, "Too Many Requests", hdrs, io.BytesIO(b"rate"))
        return "recovered"

    assert call_with_retry(_flaky, max_retries=3, sleep_fn=slept.append) == "recovered"
    assert attempts["n"] == 3 and slept == [0.25, 0.25]

    # OpenAI finish_reason="length" & Anthropic stop_reason="max_tokens" -> status="max_tokens"
    oai_status: list[str] = []
    _parse_openai_non_stream(
        {"choices": [{"finish_reason": "length", "message": {"content": "cut off"}}], "usage": {}},
        status_out=oai_status,
    )
    assert oai_status == ["max_tokens"]

    anth_status: list[str] = []
    _parse_anthropic_non_stream(
        {"stop_reason": "max_tokens", "content": [{"type": "text", "text": "cut off"}], "usage": {}},
        status_out=anth_status,
    )
    assert anth_status == ["max_tokens"]

    # End-to-end truncation propagation on PermanentThreadEngine + TimelineEvent + SSE done
    class _TruncBackend:
        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            return LLMCallResponse(
                steps=[make_model_output_step("Partial answer cut off by output limit.")],
                usage=TokenUsage(total_input_tokens=300, total_output_tokens=100),
                wall_ms=3.0,
                status="max_tokens",
            )

    eng = PermanentThreadEngine(tmp_path / "trunc_st")
    seen_evs: list[dict[str, Any]] = []
    turn_res = eng.send_turn("Write a long guide", backend=_TruncBackend(), explicit_topic="guide", on_event=seen_evs.append)
    assert turn_res.truncated is True
    assert turn_res.halt_reason == "max_tokens"
    asst_ev = [e for e in eng.events if e.role == "assistant"][-1]
    assert asst_ev.truncated is True and asst_ev.to_dict().get("truncated") is True
    done_ev = next(e for e in seen_evs if e.get("type") == "done")
    assert done_ev["truncated"] is True and done_ev["halt_reason"] == "max_tokens"


def test_p2_monotonic_last_event_id_replay_and_detached_worker_survival(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    started = threading.Event()
    release = threading.Event()

    class _DetachBackend:
        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            started.set()
            release.wait(timeout=5.0)
            return LLMCallResponse(
                steps=[make_model_output_step("Detached worker finished safely.")],
                usage=TokenUsage(total_input_tokens=500, total_output_tokens=20),
                wall_ms=5.0,
            )

    rt = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "st",
        ledger_path=tmp_path / "ledger.json",
        backend_factory=_DetachBackend,
        offline_mode=True,
    )
    srv = create_server(host="127.0.0.1", port=0, runtime=rt)
    port = int(srv.server_address[1])
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        # Start POST /api/chat and abruptly close client socket mid-turn!
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/chat",
            body=json.dumps({"message": "Persist even if client drops", "topic": "detach"}).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Origin": f"http://127.0.0.1:{port}",
                "X-Stratum-Session-Token": rt.session_token,
            },
        )
        assert started.wait(timeout=5.0)
        conn.close()  # Simulate browser tab closing / network drop mid-turn

        # Capture first observer snapshot with monotonic id
        st1, _h1, raw1 = _raw_http(port, "/api/events?once=1", headers={"X-Stratum-Session-Token": rt.session_token})
        assert st1 == 200
        evs1 = _parse_sse_with_ids(raw1)
        seen_ids = [int(eid) for eid, _en, _p in evs1 if eid.isdigit()]
        assert seen_ids and seen_ids == sorted(seen_ids)
        last_seen = max(seen_ids)

        # Let detached worker finish
        release.set()
        deadline = time.monotonic() + 5.0
        while rt.active_runs.active_count() > 0 and time.monotonic() < deadline:
            time.sleep(0.03)
        time.sleep(0.05)

        # Turn MUST have persisted despite dropped HTTP client!
        asst_texts = [e.text for e in rt.engine.events if e.role == "assistant"]
        assert any("Detached worker finished safely." in t for t in asst_texts)

        # Reconnect to /api/events?once=1 with Last-Event-ID -> replays post-completion retained done frame!
        st2, _h2, raw2 = _raw_http(
            port,
            "/api/events?once=1",
            headers={"X-Stratum-Session-Token": rt.session_token, "Last-Event-ID": str(last_seen)},
        )
        assert st2 == 200
        evs2 = _parse_sse_with_ids(raw2)
        replayed_names = [en for _eid, en, _p in evs2]
        assert "done" in replayed_names
        replayed_ids = [int(eid) for eid, _en, _p in evs2 if eid.isdigit()]
        assert all(i > last_seen for i in replayed_ids)
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=3)


def test_p4_content_inspected_preview_and_canonical_realpath_occ(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "config.yaml").write_text("mode: production\n", encoding="utf-8")
    (ws / "utf8_boundary.log").write_bytes((b"x" * 8191) + "é_tail\n".encode("utf-8"))
    (ws / "blob.dat").write_bytes(b"\x00\x01\x02BINARY\x00")
    (ws / "credentials.json").write_text('{"secret":"nope"}\n', encoding="utf-8")
    target = ws / "target.py"
    target.write_text("X = 1\n", encoding="utf-8")
    (ws / "alias_target.py").symlink_to(target)

    # 1. Content-inspected preview accepts .yaml & 8191-byte UTF-8 boundary, blocks binary NUL & credentials.json
    rt = HarnessServerState(workspace_root=ws, state_dir=tmp_path / "st", ledger_path=tmp_path / "ledger.json")
    srv = create_server(host="127.0.0.1", port=0, runtime=rt)
    port = int(srv.server_address[1])
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        st_y, h_y, b_y = _raw_http(port, f"/api/preview/config.yaml?pt={rt.preview_token}")
        assert st_y == 200 and b"mode: production" in b_y and h_y["content-type"].startswith("text/plain")
        st_u, h_u, b_u = _raw_http(port, f"/api/preview/utf8_boundary.log?pt={rt.preview_token}")
        assert st_u == 200 and "é_tail".encode("utf-8") in b_u and h_u["content-type"].startswith("text/")
        st_bin, _h, _b = _raw_http(port, f"/api/preview/blob.dat?pt={rt.preview_token}")
        assert st_bin == 403
        st_sec, _h, _b = _raw_http(port, f"/api/preview/credentials.json?pt={rt.preview_token}")
        assert st_sec == 403
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=3)

    # 2. Canonical realpath OCC detects external edit even when read via symlink/alias!
    tools = WorkspaceTools(ws)
    _body, is_err, _rep = tools.read_file("alias_target.py")
    assert not is_err
    target.write_text("X = 999  # concurrent external edit\n", encoding="utf-8")
    msg_e, err_e = tools.edit_file("target.py", "X = 999", "X = 2")
    assert err_e is True and "STALE_FILE_CONTENT" in msg_e
    msg_w, err_w = tools.write_file("target.py", "X = 3\n", overwrite=True)
    assert err_w is True and "STALE_FILE_CONTENT" in msg_w


def test_p2_p6_fulltext_search_around_turn_lossless_export_scopes_relay_and_t3(tmp_path: Path) -> None:
    # 1. Full-text search indexes beyond 4000 chars + GET /api/timeline?around_turn=<N>
    ws = tmp_path / "ws_tl"
    ws.mkdir()
    rt = HarnessServerState(workspace_root=ws, state_dir=tmp_path / "st_tl", ledger_path=tmp_path / "l_tl.json")
    long_text = ("alpha " * 900) + "NEEDLE_BEYOND_5000_CHARS"
    rt.engine._append_event(TimelineEvent(turn_id=1, timestamp="2026-11-27T00:00:00Z", role="assistant", topic_id="main", text=long_text))
    search_res = rt.search_workspace("NEEDLE_BEYOND_5000_CHARS")
    assert len(search_res["hits"]) == 1 and search_res["hits"][0]["turn_id"] == 1

    # 2. Lossless export preserves thought_text, workstream_steps, previewable_files, truncated & fenced em-dash
    scrubbed = scrub_export_text("Prose \u2014 fixed.\n```python\nSEP = '\u2014'\n```\n")
    assert "Prose - fixed." in scrubbed and "SEP = '\u2014'" in scrubbed

    fake_key = "AIza" + "SyDummyLeakKey1234567890"
    fake_bearer = "secret_token_1234567890abcdef"
    rt.engine._append_event(TimelineEvent(
        turn_id=2, timestamp="2026-11-27T00:00:00Z", role="assistant", topic_id="t1", text="Final answer",
        thought_text="Deep reasoning", workstream_steps=[{
            "kind": "tool", "name": "read_file", "target": "a.py", "status": "done",
            "preview": f"Bearer {fake_bearer} and {fake_key}",
        }],
        previewable_files=["a.py"], truncated=True,
    ))
    raw_json, _ct_j, _fn_j = rt.export_thread("main", fmt="json")
    raw_json_str = raw_json.decode("utf-8")
    assert fake_bearer not in raw_json_str and fake_key not in raw_json_str
    payload = json.loads(raw_json_str)
    ev2 = next(e for e in payload["events"] if e["turn_id"] == 2)
    assert ev2["thought_text"] == "Deep reasoning"
    assert ev2["workstream_steps"][0]["name"] == "read_file"
    assert ev2["truncated"] is True
    raw_md, _ct_m, _fn_m = rt.export_thread("main", fmt="md")
    md = raw_md.decode("utf-8")
    assert fake_bearer not in md and fake_key not in md
    assert "Deep reasoning" in md and "read_file" in md and "a.py" in md and "truncated" in md.lower()

    # 3. GET /api/timeline?around_turn=<N> centers around target turn
    for tid in range(3, 15):
        rt.engine._append_event(TimelineEvent(turn_id=tid, timestamp="2026-11-27T00:00:00Z", role="user", topic_id="main", text=f"Turn {tid}"))
        rt.engine._append_event(TimelineEvent(turn_id=tid, timestamp="2026-11-27T00:00:01Z", role="assistant", topic_id="main", text=f"Reply {tid}"))
    page = rt.timeline_page(around_turn=6, limit=6)
    turn_ids = sorted({ev["turn_id"] for ev in page["events"]})
    assert 6 in turn_ids and len(page["events"]) <= 6

    # 4. Open normalized scopes accepted without closed 5-scope rejection
    cr = ConstraintRecord.from_dict({"text": "Pin firmware ABI", "scope": "hardware/firmware", "turn_id": 1})
    assert cr.scope == "hardware/firmware"
    tr = ProfileTrait(trait_id="fw_abi", dimension="verification_and_trust", scope="hardware/firmware", polarity="attractor", statement="Always verify firmware ABI checksums before flashing.")
    assert lint_profile_trait(tr) == []

    # 5. Composable Relay accepts custom stages & >6 stages; T3-sharp untrusted envelope boundary
    custom_plan = normalize_relay_stages([
        "explorer",
        {"role": "perf_audit", "label": "Perf Audit", "readonly": True, "max_steps": 10, "seed_brief": "Profile hotspots."},
        "worker", "verifier", "reviewer", "explorer", "reviewer",
    ])
    assert len(custom_plan) == 7 and custom_plan[1].role == "perf_audit"
    prompt_t2 = _build_stage_seed_prompt(custom_plan[2], "Do task", [("Explore", "Clean workspace notes", TrustTier.T2_LOCAL_WORKSPACE)])
    assert "<archived_data" not in prompt_t2
    prompt_t3 = _build_stage_seed_prompt(custom_plan[2], "Do task", [("Explore", "External web snippet", TrustTier.T3_EXTERNAL_UNTRUSTED)])
    assert "<archived_data" in prompt_t3

    # 6. Model/effort decoupled from tool availability: fast tier retains full tools_mode
    from stratum.contracts import RouterDecision

    tier, _m, _sys, _th, tools_m = rt.engine._select_execution_config(
        router_dec=RouterDecision(topic_action="continue", target_node_id="general", execution_tier="fast"),
        model="gemini-4-neon", fast_model="gemini-3.5-flash-lite",
        system_instruction="work sys", fast_system_instruction="fast sys",
        thinking_level="medium", eff_mode="full", lens="fast",
    )
    assert tier == "fast" and tools_m == "full"
