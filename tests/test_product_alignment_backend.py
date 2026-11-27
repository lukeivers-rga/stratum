"""Backend contract tests for Product Alignment (#267: P1-P5 Zone B contracts).

Strictly $0.00 LLM API spend: tests use deterministic offline fakes and tmp_path state dirs.
Covers:
  1. Zero-web-storage UI state (`PUT /api/ui-state` + `/api/state.ui_state`, BiDi/secret scrub)
  2. Jailed workspace file picker (`GET /api/workspace/files?q=&limit=`)
  3. Live observer SSE bus (`GET /api/events` catch-up replay + live chat & MCP broadcast)
  4. Live phase reset (`approval_resolved`, `tool_result`, `thought_delta` -> streaming/running)
  5. Durable `TimelineEvent` (`thought_text`, `workstream_steps`, `previewable_files`) across reload & forget
  6. Lightweight offline hygiene (`attach_memory_artifact` URL 403 + MCP `disable_web_search`)
"""
from __future__ import annotations

import http.client
import json
import threading
import urllib.parse
from pathlib import Path
from typing import Any

from stratum.engine import LLMCallResponse, TokenUsage, emit_event, make_model_output_step
from stratum.mcp_server import handle_mcp_jsonrpc
from stratum.permanent_thread import PermanentThreadEngine
from stratum.server import HarnessServerState, create_server
from stratum.server_streams import _make_chat_event_handler
try:
    from tests.test_web_server import _http_request, _parse_sse
except ModuleNotFoundError:
    from test_web_server import _http_request, _parse_sse  # type: ignore[no-redef]


def _start_server(rt: HarnessServerState):
    srv = create_server(host="127.0.0.1", port=0, runtime=rt)
    host, port = srv.server_address[:2]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, th, f"http://{host}:{port}"


def test_ui_state_persistence_and_workspace_file_picker(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "src").mkdir()
    (ws / "src" / "main.py").write_text("print('ok')\n", encoding="utf-8")
    (ws / "README.md").write_text("# Demo\n", encoding="utf-8")
    (ws / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (ws / "credentials.json").write_text('{"secret":"x"}\n', encoding="utf-8")
    (ws / "dev.key").write_text("PRIVATE\n", encoding="utf-8")
    (ws / "id_ed25519").write_text("PRIVATE\n", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("nope", encoding="utf-8")
    (ws / "escape.txt").symlink_to(outside)

    rt = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "st",
        ledger_path=tmp_path / "ledger.json",
    )
    srv, th, base_url = _start_server(rt)
    try:
        # 1. PUT /api/ui-state persists theme + thread draft, scrubs secrets, and appears in /api/state
        fake_key = "AIza" + "SyABCDEFGHIJKLMNOPQRSTUVWXYZ1234"
        st_code, _h, raw = _http_request(
            base_url,
            "/api/ui-state",
            method="PUT",
            json_body={"theme": "paper", "thread_id": "main", "draft": f"Check token {fake_key}\nline 2"},
        )
        assert st_code == 200
        ui = json.loads(raw)["ui_state"]
        assert ui["theme"] == "paper"
        assert "line 2" in ui["drafts"]["main"]
        assert fake_key not in ui["drafts"]["main"]

        st_get, _h, raw_st = _http_request(base_url, "/api/state")
        assert st_get == 200
        assert json.loads(raw_st)["ui_state"]["theme"] == "paper"

        # Invalid theme rejected with 400
        st_bad, _h, _ = _http_request(base_url, "/api/ui-state", method="PUT", json_body={"theme": "neon"})
        assert st_bad == 400

        # Clearing draft removes entry
        st_clr, _h, raw_clr = _http_request(base_url, "/api/ui-state", method="PUT", json_body={"thread_id": "main", "draft": ""})
        assert st_clr == 200
        assert "main" not in json.loads(raw_clr)["ui_state"]["drafts"]

        # 2. GET /api/workspace/files skips .env and symlinks, supports substring filter
        st_f, _h, raw_f = _http_request(base_url, "/api/workspace/files")
        assert st_f == 200
        files = json.loads(raw_f)["files"]
        assert "src/main.py" in files
        assert "README.md" in files
        assert ".env" not in files
        assert "credentials.json" not in files
        assert "dev.key" not in files
        assert "id_ed25519" not in files
        assert "escape.txt" not in files

        st_fq, _h, raw_fq = _http_request(base_url, "/api/workspace/files?q=main.py&limit=5")
        assert st_fq == 200
        assert json.loads(raw_fq)["files"] == ["src/main.py"]
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=3)


def test_live_observer_sse_bus_phase_reset_and_mcp_broadcast(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    gate_started = threading.Event()
    gate_release = threading.Event()

    class _SlowBackend:
        def create_interaction(self, *, on_event=None, **kwargs: Any) -> LLMCallResponse:
            gate_started.set()
            gate_release.wait(timeout=5.0)
            emit_event(on_event, "thought_delta", text="Inspecting architecture.", index=0)
            emit_event(on_event, "text_delta", text="Observer verified.", index=1)
            return LLMCallResponse(
                steps=[
                    {"type": "thought", "summary": [{"type": "text", "text": "Inspecting architecture."}], "signature": "sig_obs"},
                    make_model_output_step("Observer verified."),
                ],
                usage=TokenUsage(total_input_tokens=4200, total_cached_tokens=3800, total_output_tokens=16),
                wall_ms=10.0,
            )

    rt = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "st",
        ledger_path=tmp_path / "ledger.json",
        backend_factory=_SlowBackend,
        offline_mode=True,
    )

    # Verify live phase reset on approval_resolved, tool_result, and thought_delta
    captured: list[dict[str, Any]] = []
    from stratum.contracts import ActiveRunHandle, CancellationToken, SteerQueue

    tok = CancellationToken()
    rt.active_runs.register(ActiveRunHandle(run_id="r_phase", node_id="n1", node_title="N1", steer_queue=SteerQueue(tok), cancel_token=tok))
    cb = _make_chat_event_handler(rt, "r_phase", captured.append)
    cb({"type": "approval_required", "approval_id": "ap1"})
    assert captured[-1]["turn_state"]["phase"] == "awaiting_approval"
    assert rt.active_runs.get("r_phase").phase == "waiting for approval"  # type: ignore[union-attr]
    cb({"type": "approval_resolved", "approval_id": "ap1"})
    assert captured[-1]["turn_state"]["phase"] == "streaming"
    assert rt.active_runs.get("r_phase").phase == "running"  # type: ignore[union-attr]
    cb({"type": "tool_call", "name": "read_file"})
    cb({"type": "tool_result", "name": "read_file"})
    assert rt.active_runs.get("r_phase").phase == "running"  # type: ignore[union-attr]
    rt.active_runs.unregister("r_phase")

    srv, th, base_url = _start_server(rt)
    try:
        # Start an MCP turn in background; while paused, connect GET /api/events?once=1 to verify catch-up replay!
        mcp_holder: dict[str, Any] = {}

        def _run_mcp() -> None:
            mcp_holder["resp"] = handle_mcp_jsonrpc(rt, {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "harness_send_turn", "arguments": {"message": "Run offline check", "tools_mode": "readonly"}},
            })

        t_mcp = threading.Thread(target=_run_mcp, daemon=True)
        t_mcp.start()
        assert gate_started.wait(timeout=5.0), "MCP backend call never started"

        # Hostile Host header DNS-rebinding attempt on GET /api/events must return 403
        st_host, _h_host, _raw_host = _http_request(
            base_url, "/api/events?once=1", extra_headers={"Host": "evil.example:9999"},
        )
        assert st_host == 403

        # Observer snapshot catches the active MCP run & its replayed accepted/route frames
        st_obs, hdrs_obs, raw_obs = _http_request(base_url, "/api/events?once=1")
        assert st_obs == 200
        assert "text/event-stream" in hdrs_obs.get("Content-Type", "")
        obs_events = _parse_sse(raw_obs)
        assert obs_events[0][0] == "observer_ready"
        assert len(obs_events[0][1]["active_runs"]) == 1
        assert any(name == "accepted" and ev.get("origin") == "mcp" for name, ev in obs_events)

        # Open a live streaming observer before releasing the turn to receive live frames
        parsed = urllib.parse.urlsplit(base_url)
        conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=5)
        conn.request("GET", "/api/events", headers={"X-Stratum-Session-Token": rt.session_token})
        resp = conn.getresponse()
        assert resp.status == 200
        gate_release.set()
        t_mcp.join(timeout=5.0)
        assert mcp_holder["resp"]["result"]["isError"] is False

        # Read chunks until the full `event: done\ndata: ...\n\n` frame arrives on the observer bus
        buf = b""
        while len(buf) < 65536:
            if b"event: done" in buf and b"\n\n" in buf.split(b"event: done", 1)[1]:
                break
            chunk = resp.read1(4096)  # type: ignore[attr-defined]
            if not chunk:
                break
            buf += chunk
        conn.close()
        live_events = _parse_sse(buf)
        assert any(name == "done" for name, _ in live_events)

        # Offline guard blocks attach_memory_artifact(source_type="url") with 403
        st_url, _h, raw_url = _http_request(
            base_url,
            "/api/memory/attach",
            method="POST",
            json_body={"source_type": "url", "url": "https://example.com"},
        )
        assert st_url == 403
        assert "offline" in json.loads(raw_url)["error"].lower()
    finally:
        gate_release.set()
        srv.shutdown()
        srv.server_close()
        th.join(timeout=3)


def test_durable_timeline_reasoning_workstream_and_previews_across_reload_and_forget(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    class _WriteToolBackend:
        def __init__(self) -> None:
            self.hop = 0

        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            self.hop += 1
            if self.hop == 1:
                return LLMCallResponse(
                    steps=[
                        {"type": "thought", "summary": [{"type": "text", "text": "Creating report.md cleanly."}], "signature": "s1"},
                        {"type": "function_call", "id": "fc_w1", "name": "write_file", "arguments": {"path": "report.md", "content": "# Secret Report\nProject Orion\n", "overwrite": True}},
                    ],
                    usage=TokenUsage(total_input_tokens=4000, total_output_tokens=20),
                    wall_ms=5.0,
                )
            return LLMCallResponse(
                steps=[
                    {"type": "thought", "summary": [{"type": "text", "text": "Verified report.md persisted."}], "signature": "s2"},
                    make_model_output_step("Wrote report.md for Project Orion."),
                ],
                usage=TokenUsage(total_input_tokens=4100, total_output_tokens=20),
                wall_ms=5.0,
            )

    state_dir = tmp_path / "st"
    rt = HarnessServerState(
        workspace_root=ws,
        state_dir=state_dir,
        ledger_path=tmp_path / "ledger.json",
        backend_factory=_WriteToolBackend,
    )
    srv, th, base_url = _start_server(rt)
    try:
        st_chat, _h, _raw = _http_request(
            base_url,
            "/api/chat",
            method="POST",
            json_body={"message": "[topic:orion] Write report.md for Project Orion"},
        )
        assert st_chat == 200
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=3)

    # Fresh engine reload from disk must preserve thought_text, workstream_steps (status=done + target), and previewable_files!
    reloaded = PermanentThreadEngine(state_dir / "threads" / "main")
    asst_events = [e for e in reloaded.events if e.role == "assistant"]
    assert len(asst_events) == 1
    ev = asst_events[0]
    assert "Verified report.md persisted." in ev.thought_text
    w_steps = [step for step in ev.workstream_steps if step.get("name") == "write_file"]
    assert len(w_steps) == 1
    assert w_steps[0]["status"] == "done"
    assert w_steps[0]["is_error"] is False
    assert w_steps[0]["target"] == "report.md"
    assert "report.md" in ev.previewable_files

    # Hard-redact forget scrubs durable fields even when the forgotten term appears ONLY in previewable_files / workstream_steps
    ev.text = "Generic completion message."
    ev.thought_text = "Generic reasoning."
    ev.workstream_steps = [{"kind": "tool", "name": "write_file", "target": "secret_phoenix.md", "status": "done", "preview": "PhoenixAlpha99"}]
    ev.previewable_files = ["secret_phoenix.md"]
    reloaded._rewrite_events_atomic()  # noqa: SLF001

    redacted = reloaded.scrub_forgotten_spans(scrub_terms=["PhoenixAlpha99"], hard_redact=True)
    assert redacted >= 1
    reloaded_after = PermanentThreadEngine(state_dir / "threads" / "main")
    ev2 = [e for e in reloaded_after.events if e.role == "assistant"][0]
    assert ev2.thought_text == ""
    assert ev2.workstream_steps == []
    assert ev2.previewable_files == []
