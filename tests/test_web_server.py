"""Tests for SSE engine hooks, localhost HTTP/SSE server, zero-PII, zero-em-dash, and self-audits.

Strictly $0.00 LLM API spend: all chat/engine tests run against deterministic offline fakes
and isolated tmp_path ledgers so repository budget_ledger.json is never modified.
"""
from __future__ import annotations

import http.client
import json
import re
import threading
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from stratum.engine import (
    EventCallback,
    LLMCallResponse,
    TokenUsage,
    accumulate_stream_events,
    emit_event,
    make_model_output_step,
)
from stratum.folding import AgentLoopRunner, DistillResult, PhaseFoldingController
from stratum.gates import audit_python_tree, audit_ui_html
from stratum.permanent_thread import PermanentThreadEngine
from stratum.server import HarnessServerState, create_server
from stratum.tools import WorkspaceTools

REPO_ROOT = Path(__file__).resolve().parent.parent


class _StreamingFakeBackend:
    """Deterministic offline backend that records kwargs and emits live deltas."""

    def __init__(self, reply_chunks: list[str] | None = None, thought_text: str = "Checked active bridge.") -> None:
        self.reply_chunks = reply_chunks or ["Confirmed: ", "constraints recorded cleanly."]
        self.thought_text = thought_text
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
        on_event: EventCallback | None = None,
    ) -> LLMCallResponse:
        self.calls.append({
            "model": model,
            "thinking_level": thinking_level,
            "stream": stream,
            "system_len": len(system_instruction),
            "steps_count": len(input_steps),
        })
        emit_event(on_event, "thought_delta", text=self.thought_text, index=0)
        for chunk in self.reply_chunks:
            emit_event(on_event, "text_delta", text=chunk, index=1)
        full_reply = "".join(self.reply_chunks)
        return LLMCallResponse(
            steps=[
                {"type": "thought", "summary": [{"type": "text", "text": self.thought_text}], "signature": "sig_test"},
                make_model_output_step(full_reply),
            ],
            usage=TokenUsage(
                total_input_tokens=5000,
                total_cached_tokens=4200,
                total_output_tokens=48,
                total_thought_tokens=22,
                total_tokens=5070,
            ),
            wall_ms=18.5,
            ttft_ms=6.2,
            status="completed",
        )


def _http_request(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    json_body: dict[str, Any] | None = None,
    session_token: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    from stratum.ctl_client import load_session_token_for_url

    parsed = urllib.parse.urlsplit(base_url)
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=5)
    is_mutating = method.upper() in ("POST", "PUT", "PATCH", "DELETE")
    body_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else (b"{}" if is_mutating else None)
    headers: dict[str, str] = {}
    if body_bytes is not None:
        headers["Content-Type"] = "application/json"
    if is_mutating or (path.startswith("/api/") and not path.startswith(("/api/health", "/api/preview/"))):
        tok = session_token if session_token is not None else load_session_token_for_url(base_url)
        if tok:
            headers["X-Stratum-Session-Token"] = tok
    if is_mutating:
        headers["Origin"] = base_url.rstrip("/")
    if extra_headers:
        headers.update(extra_headers)
    try:
        conn.request(method, path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def _parse_sse(raw_bytes: bytes) -> list[tuple[str, dict[str, Any]]]:
    text = raw_bytes.decode("utf-8")
    events: list[tuple[str, dict[str, Any]]] = []
    for block in text.strip().split("\n\n"):
        if not block.strip():
            continue
        ev_name = "message"
        data_lines: list[str] = []
        for line in block.splitlines():
            if line.startswith("event:"):
                ev_name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
        if data_lines:
            events.append((ev_name, json.loads("".join(data_lines))))
    return events


@pytest.fixture()
def live_test_server(tmp_path: Path):
    fake_backend = _StreamingFakeBackend()
    runtime = HarnessServerState(
        workspace_root=REPO_ROOT,
        state_dir=tmp_path / "thread_state",
        ledger_path=tmp_path / "budget_ledger.json",
        backend_factory=lambda: fake_backend,
        distiller_factory=lambda: (
            lambda _task, _reason, _tr: DistillResult(
                summary_text="## Verified Facts, Numbers & Dates\n- Mock fold\n",
                model="mock-distiller",
            )
        ),
    )
    server = create_server(host="127.0.0.1", port=0, runtime=runtime)
    host, port = server.server_address[:2]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://{host}:{port}", runtime, fake_backend
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_engine_stream_and_agent_loop_event_hooks(tmp_path: Path) -> None:
    stream_events = [
        {"event_type": "step.start", "index": 0, "step": {"type": "thought"}},
        {"event_type": "step.delta", "index": 0, "delta": {"type": "thought_summary", "content": {"type": "text", "text": "Checking files."}}},
        {"event_type": "step.start", "index": 1, "step": {"type": "model_output"}},
        {"event_type": "step.delta", "index": 1, "delta": {"type": "text", "text": "Hello "}},
        {"event_type": "step.delta", "index": 1, "delta": {"type": "text", "text": "world."}},
        {"event_type": "interaction.completed", "interaction": {"status": "completed", "usage": {"total_input_tokens": 120, "total_output_tokens": 12}}},
    ]
    seen: list[dict[str, Any]] = []
    resp = accumulate_stream_events(stream_events, on_event=seen.append)
    assert resp.usage.total_input_tokens == 120
    assert [e["type"] for e in seen] == ["thought_delta", "text_delta", "text_delta"]
    assert seen[0]["text"] == "Checking files."
    assert "annotations=None" not in seen[0]["text"]
    assert "type='text'" not in seen[0]["text"]

    (tmp_path / "sample.txt").write_text("alpha\nbeta\n", encoding="utf-8")

    class _ToolFakeBackend:
        def __init__(self) -> None:
            self.turn = 0

        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            self.turn += 1
            if self.turn == 1:
                return LLMCallResponse(
                    steps=[{"type": "function_call", "id": "c1", "name": "read_file", "arguments": {"path": "sample.txt"}}],
                    usage=TokenUsage(total_input_tokens=100, total_output_tokens=10),
                    wall_ms=5.0,
                )
            return LLMCallResponse(
                steps=[make_model_output_step("Read complete.")],
                usage=TokenUsage(total_input_tokens=150, total_output_tokens=15),
                wall_ms=6.0,
            )

    loop_events: list[dict[str, Any]] = []
    ctrl = PhaseFoldingController(on_event=loop_events.append)
    runner = AgentLoopRunner(
        backend=_ToolFakeBackend(),
        tools=WorkspaceTools(tmp_path, readonly=True),
        system_instruction="Test system.",
        controller=ctrl,
        on_event=loop_events.append,
    )
    res = runner.run("Read sample.txt")
    assert res.final_text == "Read complete."
    event_types = [e["type"] for e in loop_events]
    assert "tool_call" in event_types
    assert "tool_result" in event_types
    assert "metrics" in event_types
    assert event_types[-1] == "done"


def test_permanent_thread_emits_fold_and_lifecycle_events(tmp_path: Path) -> None:
    engine = PermanentThreadEngine(
        tmp_path / "pt",
        fold_tokens=30,
        distiller=lambda _t, _r, _tr: DistillResult(summary_text="## Verified Facts, Numbers & Dates\n- Cap $500\n", model="mock"),
    )
    fake = _StreamingFakeBackend(reply_chunks=["Acknowledged ", "with details " * 12])
    events: list[dict[str, Any]] = []
    engine.send_turn("[topic:alpha] Constraint: Cap is $500.", backend=fake, on_event=events.append)
    engine.send_turn("[topic:alpha] Add more context " + ("data " * 40), backend=fake, on_event=events.append)
    types = [e["type"] for e in events]
    assert "route" in types
    assert "stack" in types
    assert "thought_delta" in types
    assert "text_delta" in types
    assert "fold" in types
    assert "metrics" in types
    assert "done" in types


def test_static_assets_and_health_and_state(live_test_server) -> None:
    base_url, _rt, _fake = live_test_server
    web_dir = REPO_ROOT / "stratum" / "web"
    js_entry = "/js/app.js" if (web_dir / "js" / "app.js").is_file() else "/app.js"
    for path, expected_ct in (
        ("/", "text/html"),
        ("/styles.css", "text/css"),
        (js_entry, "application/javascript"),
        ("/manifest.webmanifest", "application/manifest+json"),
    ):
        status, headers, body = _http_request(base_url, path)
        assert status == 200
        assert expected_ct in headers.get("Content-Type", "")
        assert len(body) > 50

    status, _h, body = _http_request(base_url, "/api/health")
    assert status == 200
    health = json.loads(body)
    assert health["status"] == "ok"
    assert health["api_key"]["configured"] is True

    status, _h, body = _http_request(base_url, "/api/state?pack=arch_exemplar")
    assert status == 200
    st = json.loads(body)
    assert st["stack"]["pack_slug"] == "arch_exemplar"
    assert st["stack"]["est_total_prefix_tokens"] >= 4500
    assert len(st["packs"]) >= 4
    assert st["budget"]["ledger_path"] == "budget_ledger.json"


def test_sse_chat_and_thread_reset(live_test_server) -> None:
    base_url, _rt, fake = live_test_server
    status, headers, raw = _http_request(
        base_url,
        "/api/chat",
        method="POST",
        json_body={
            "message": "[topic:alpha] Constraint: Budget cap must stay under $12.00.",
            "lens": "rigorous",
            "pack": "permanent_ops",
        },
    )
    assert status == 200
    assert "text/event-stream" in headers.get("Content-Type", "")
    sse_events = _parse_sse(raw)
    ev_names = [name for name, _ in sse_events]
    assert "route" in ev_names
    assert "stack" in ev_names
    assert "thought_delta" in ev_names
    assert "text_delta" in ev_names
    assert "metrics" in ev_names
    assert "gate" in ev_names
    assert ev_names[-1] == "done"
    assert fake.calls[-1]["thinking_level"] == "high"
    assert fake.calls[-1]["stream"] is True

    status, _h, st_raw = _http_request(base_url, "/api/state")
    assert status == 200
    st = json.loads(st_raw)
    assert st["metrics"]["total_turns"] == 1
    assert any(t["topic_id"] == "alpha" for t in st["topics"])
    assert len(st["pinned_constraints"]) >= 1

    status, _h, reset_raw = _http_request(base_url, "/api/thread/reset", method="POST", json_body={})
    assert status == 200
    assert json.loads(reset_raw)["metrics"]["total_turns"] == 0


def test_chat_missing_api_key_emits_clean_sse_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr("stratum.server.load_api_key", lambda: (_ for _ in ()).throw(RuntimeError("GEMINI_API_KEY missing")))
    runtime = HarnessServerState(
        workspace_root=REPO_ROOT,
        state_dir=tmp_path / "no_key_state",
        ledger_path=tmp_path / "no_key_ledger.json",
    )
    server = create_server(host="127.0.0.1", port=0, runtime=runtime)
    host, port = server.server_address[:2]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base_url = f"http://{host}:{port}"
        status, _h, raw = _http_request(base_url, "/api/chat", method="POST", json_body={"message": "Hello"})
        assert status == 200
        events = _parse_sse(raw)
        assert [name for name, _ in events] == ["accepted", "error", "done"]
        assert "GEMINI_API_KEY" in events[1][1]["message"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def test_terrain_audit_code_audit_ui_taste_and_demos(live_test_server, tmp_path: Path) -> None:
    base_url, _rt, _fake = live_test_server

    # Terrain + sandbox escape rejection
    status, _h, raw = _http_request(base_url, "/api/terrain", method="POST", json_body={"path": "."})
    assert status == 200
    ter = json.loads(raw)
    assert ter["report"]["total_files"] > 10

    status, _h, _raw = _http_request(base_url, "/api/terrain", method="POST", json_body={"path": "/etc"})
    assert status == 403

    # Audit Python tree
    status, _h, raw = _http_request(base_url, "/api/audit-code", method="POST", json_body={"path": "stratum"})
    assert status == 200
    code_rep = json.loads(raw)["report"]
    assert code_rep["passed"] is True
    assert code_rep["arch_score"] == 100
    assert code_rep["violations"] == []
    assert code_rep["import_cycles"] == []

    # Taste compile & UI audit
    status, _h, raw = _http_request(
        base_url,
        "/api/taste",
        method="POST",
        json_body={"action": "compile", "feedback": "Ban rounded cards and drop shadows; love #b84a27 rust accent."},
    )
    assert status == 200
    taste_data = json.loads(raw)
    assert "b84a27" in taste_data["zone_a_block"].lower()

    slop_html = "<style>.card{background:linear-gradient(90deg,#6366f1,#a855f7);border-radius:24px;box-shadow:0 8px 20px #000;}</style><div class='card'>Unlock the future seamlessly</div>"
    status, _h, raw = _http_request(base_url, "/api/audit-ui", method="POST", json_body={"html": slop_html, "use_taste_profile": True})
    assert status == 200
    ui_rep = json.loads(raw)["report"]
    assert ui_rep["passed"] is False
    assert len(ui_rep["violations"]) >= 2


def test_self_audits_zero_pii_and_zero_em_dash() -> None:
    # 1. Python AST audit: 100/100 across stratum/
    code_report = audit_python_tree(REPO_ROOT / "stratum")
    assert code_report.passed is True
    assert code_report.arch_score == 100, f"Violations: {code_report.violations}"
    assert code_report.violations == []
    assert code_report.import_cycles == []

    # 2. UI HTML/CSS audit on stratum/web/ + Subtract-First Plain-English surface check
    web_dir = REPO_ROOT / "stratum" / "web"
    index_html = (web_dir / "index.html").read_text(encoding="utf-8")
    styles_css = (web_dir / "styles.css").read_text(encoding="utf-8")
    combined_html = index_html.replace("</head>", f"<style>\n{styles_css}\n</style>\n</head>")

    rep_index = audit_ui_html(index_html)
    assert rep_index.passed is True
    assert rep_index.violations == []

    rep_combined = audit_ui_html(combined_html)
    assert rep_combined.passed is True
    assert rep_combined.ui_gate_score == 100, f"UI violations: {rep_combined.violations}"
    assert rep_combined.violations == []

    # Verify Subtract-First plain-English primary chrome (zero jargon outside Engine Internals)
    primary_chrome = index_html.split("internals-drawer", 1)[0]
    assert 'placeholder="Ask anything..."' in primary_chrome
    assert 'id="btn-inspect"' in primary_chrome
    for banned_jargon in ("Zone A", "Zone B", "Zone C", "proto-subagent", "KV-cache", "Cross-Topic Bridge", "Craft Basin", "Repellor", "[topic:alpha]", "0-LLM Tools"):
        assert banned_jargon not in primary_chrome, f"Jargon leaked into primary chrome: {banned_jargon!r}"

    # 3. Zero em dashes and zero personal PII across all package Python, prompt/skill assets, and web files
    files_to_check = [
        *sorted((REPO_ROOT / "stratum").glob("*.py")),
        *sorted((REPO_ROOT / "stratum" / "assets").rglob("*.py")),
        *sorted((REPO_ROOT / "stratum" / "assets").rglob("*.md")),
        *sorted((REPO_ROOT / "stratum" / "assets").rglob("*.json")),
        web_dir / "index.html",
        web_dir / "styles.css",
        *sorted(web_dir.rglob("*.js")),
        web_dir / "manifest.webmanifest",
    ]
    pii_patterns = (
        re.compile(r"/Users/[a-zA-Z0-9._-]+"),
        re.compile(r"/home/[a-zA-Z0-9._-]+"),
        re.compile(r"\b[A-Za-z0-9._%+-]+@gmail\.com\b", re.IGNORECASE),
        re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    )
    for fp in files_to_check:
        content = fp.read_text(encoding="utf-8")
        assert "\u2014" not in content, f"Forbidden em dash found in {fp.name}"
        for rx in pii_patterns:
            match = rx.search(content)
            assert match is None, f"Forbidden PII pattern {match.group(0)!r} found in {fp.name}"


def test_stage2_nonblocking_parallel_approval_rehome_skills_profile_and_refresh(tmp_path: Path) -> None:
    import time

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "hello.txt").write_text("hi\n", encoding="utf-8")

    class _GatedToolBackend:
        def __init__(self) -> None:
            self.calls = 0

        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            self.calls += 1
            body = json.dumps(kwargs["input_steps"])
            if "RUN_GATED_CMD" in body and "EXIT_CODE=0" not in body:
                return LLMCallResponse(
                    steps=[{"type": "function_call", "id": "fc_cmd", "name": "run_command", "arguments": {"command": "touch created_by_gate.txt"}}],
                    usage=TokenUsage(total_input_tokens=4500, total_cached_tokens=4000, total_output_tokens=20),
                    wall_ms=8.0,
                )
            return LLMCallResponse(
                steps=[make_model_output_step("Completed request cleanly.")],
                usage=TokenUsage(total_input_tokens=4600, total_cached_tokens=4100, total_output_tokens=20),
                wall_ms=8.0,
            )

    backend = _GatedToolBackend()
    runtime = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "st",
        ledger_path=tmp_path / "ledger.json",
        backend_factory=lambda: backend,
    )
    server = create_server(host="127.0.0.1", port=0, runtime=runtime)
    host, port = server.server_address[:2]
    t_srv = threading.Thread(target=server.serve_forever, daemon=True)
    t_srv.start()
    base_url = f"http://{host}:{port}"

    try:
        # 1. Start a gated tool turn on topic_a in a background thread.
        sse_holder: dict[str, Any] = {}

        def _run_gated_chat() -> None:
            st, _h, raw = _http_request(base_url, "/api/chat", method="POST", json_body={"message": "[topic:topic_a] RUN_GATED_CMD"})
            sse_holder["status"] = st
            sse_holder["events"] = _parse_sse(raw)

        t_chat = threading.Thread(target=_run_gated_chat, daemon=True)
        t_chat.start()

        # Wait for pending approval WITHOUT deadlocking GET /api/state!
        pending = []
        for _ in range(80):
            st_code, _h, raw_st = _http_request(base_url, "/api/state")
            assert st_code == 200
            st_json = json.loads(raw_st)
            if st_json.get("pending_approvals"):
                pending = st_json["pending_approvals"]
                break
            time.sleep(0.02)
        assert len(pending) == 1
        ap = pending[0]

        # 2. While topic_a is paused at approval, run a parallel turn on topic_b AND steer topic_a!
        st_b, _h, raw_b = _http_request(base_url, "/api/chat", method="POST", json_body={"message": "[topic:topic_b] Quick parallel question"})
        assert st_b == 200
        assert any(name == "done" for name, _ in _parse_sse(raw_b))

        st_steer, _h, _raw = _http_request(base_url, f"/api/runs/{ap['run_id']}/steer", method="POST", json_body={"kind": "guidance", "text": "Keep reply brief."})
        assert st_steer == 200

        # 3. Approve topic_a's gated command via POST /api/runs/<id>/approve.
        st_ap, _h, raw_ap = _http_request(
            base_url,
            f"/api/runs/{ap['run_id']}/approve",
            method="POST",
            json_body={"approval_id": ap["approval_id"], "decision": "allow_once"},
        )
        assert st_ap == 200 and json.loads(raw_ap)["status"] == "resolved"
        t_chat.join(timeout=5)
        assert sse_holder.get("status") == 200
        assert (ws / "created_by_gate.txt").is_file()

        # 4. 1-Second Re-Home + Terrain Refresh + Skills + Profile CRUD + Permissions endpoints.
        st_r, _h, raw_r = _http_request(base_url, "/api/turns/2/rehome", method="POST", json_body={"target_node_id": "topic_a"})
        assert st_r == 200 and json.loads(raw_r)["moved"] is True

        st_ref, _h, raw_ref = _http_request(base_url, "/api/terrain/refresh", method="POST", json_body={})
        assert st_ref == 200 and json.loads(raw_ref)["terrain_snapshot_id"]

        st_sk, _h, raw_sk = _http_request(base_url, "/api/skills")
        assert st_sk == 200 and len(json.loads(raw_sk)["skills"]) >= 4

        st_p1, _h, raw_p1 = _http_request(base_url, "/api/profile", method="POST", json_body={"trait_id": "test_verdict", "scope": "global", "statement": "Lead with verdict and file paths."})
        assert st_p1 == 200
        st_p2, _h, raw_p2 = _http_request(base_url, "/api/profile", method="PATCH", json_body={"trait_id": "test_verdict", "status": "pinned"})
        assert st_p2 == 200 and json.loads(raw_p2)["trait"]["status"] == "pinned"
        st_p3, _h, _raw = _http_request(base_url, "/api/profile?trait_id=test_verdict", method="DELETE")
        assert st_p3 == 200

        st_perm, _h, _raw = _http_request(base_url, "/api/permissions")
        assert st_perm == 200
    finally:
        server.shutdown()
        server.server_close()
        t_srv.join(timeout=3)
