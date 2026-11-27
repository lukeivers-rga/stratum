"""Offline Stage 2.7 tests: Compact Super-Thread Switcher, migration, isolation, and security walls."""
from __future__ import annotations

import http.client
import json
import threading
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from stratum.contracts import (
    ActiveRunHandle,
    ActiveRunRegistry,
    CancellationToken,
    SteerQueue,
)
from stratum.engine import LLMCallResponse, TokenUsage, emit_event, make_model_output_step
from stratum.permanent_thread import PermanentThreadEngine
from stratum.server import HarnessServerState, create_server
from stratum.threads import SuperThreadStore, sanitize_thread_title
from stratum.tools import ImmutablePathBlockedError, WorkspaceTools

REPO_ROOT = Path(__file__).resolve().parent.parent


def _http_call(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    parsed = urllib.parse.urlsplit(base_url)
    conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=10)
    hdrs: dict[str, str] = {}
    payload: bytes | None = None
    if body is not None:
        payload = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    if method.upper() == "GET" and path.startswith("/api/") and not path.startswith(("/api/health", "/api/preview/")) and "X-Stratum-Session-Token" not in hdrs:
        from stratum.ctl_client import load_session_token_for_url
        tok = load_session_token_for_url(base_url)
        if tok:
            hdrs["X-Stratum-Session-Token"] = tok
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    status = resp.status
    conn.close()
    return status, raw


def test_legacy_migration_symlink_rejection_and_title_sanitization(tmp_path: Path) -> None:
    state_dir = tmp_path / "legacy_state"
    legacy_eng = PermanentThreadEngine(state_dir)
    bk = type("B", (), {
        "create_interaction": lambda self, **kw: LLMCallResponse(
            steps=[make_model_output_step("Migrated reply.")],
            usage=TokenUsage(total_input_tokens=50, total_output_tokens=10),
            wall_ms=2.0,
        )
    })()
    legacy_eng.send_turn("Legacy message before upgrade", backend=bk, explicit_topic="alpha")
    assert (state_dir / "events.jsonl").is_file()

    # Plant a symlink inside legacy state root; migration must skip it safely
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("do not move", encoding="utf-8")
    if (state_dir / "timings.jsonl").exists():
        (state_dir / "timings.jsonl").unlink()
    (state_dir / "timings.jsonl").symlink_to(outside)

    store = SuperThreadStore(state_dir)
    assert store.active_thread_id == "main"
    assert (state_dir / "threads_index.json").is_file()
    assert (state_dir / "threads" / "main" / "events.jsonl").is_file()
    assert not (state_dir / "events.jsonl").exists()
    assert not (state_dir / "threads" / "main" / "timings.jsonl").exists()
    assert outside.read_text(encoding="utf-8") == "do not move"
    assert len(store.active_engine.events) == 2

    # Title sanitization: BiDi stripped, em dash neutralized, capped at 80 chars
    dirty = "Launch \u202e Plan \u2014 " + ("X" * 100)
    clean = sanitize_thread_title(dirty)
    assert "\u202e" not in clean
    assert "\u2014" not in clean
    assert len(clean) <= 80


def test_super_thread_api_lifecycle_auth_and_security_walls(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("STRATUM_STATE_DIR", str(tmp_path / "st_base"))
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("VALUE = 1\n", encoding="utf-8")

    class _MockBackend:
        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            txt = "Handled cleanly."
            emit_event(kwargs.get("on_event"), "text_delta", text=txt, index=0)
            return LLMCallResponse(
                steps=[make_model_output_step(txt)],
                usage=TokenUsage(total_input_tokens=120, total_output_tokens=12),
                wall_ms=3.0,
                ttft_ms=1.0,
            )

    rt = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "rt_state",
        ledger_path=tmp_path / "rt_ledger.json",
        config_dir=tmp_path / "rt_cfg",
        backend_factory=lambda: _MockBackend(),
    )
    server = create_server(host="127.0.0.1", port=0, runtime=rt)
    host, port = server.server_address[:2]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    base = f"http://{host}:{port}"
    auth = {"X-Stratum-Session-Token": rt.session_token, "Origin": base}

    try:
        # 1. Mutating thread routes require session token
        st_unauth, _ = _http_call(base, "/api/threads", method="POST", body={"title": "Rogue"})
        assert st_unauth == 403

        # 2. Send a turn in Main thread
        st_c1, raw_c1 = _http_call(base, "/api/chat", method="POST", body={"message": "Hello main"}, headers=auth)
        assert st_c1 == 200
        assert b'"thread_id": "main"' in raw_c1

        # 3. Create a second thread with Stage 3 forward-compatible origin + source_node_ids
        st_new, raw_new = _http_call(
            base, "/api/threads", method="POST",
            body={"title": "Release \u2014 Prep\u202e", "origin": "promoted_node", "source_node_ids": ["alpha"]},
            headers=auth,
        )
        assert st_new == 200
        new_data = json.loads(raw_new)
        t2_id = new_data["thread"]["thread_id"]
        assert new_data["active_thread_id"] == t2_id
        assert "\u2014" not in new_data["thread"]["title"]
        assert "\u202e" not in new_data["thread"]["title"]
        assert new_data["thread"]["origin"] == "promoted_node"
        assert new_data["thread"]["source_node_ids"] == ["alpha"]
        assert new_data["state"]["timeline"] == []

        # 4. Send a turn in thread 2; verify main thread stays intact on disk
        st_c2, _ = _http_call(base, "/api/chat", method="POST", body={"message": "Work in thread 2", "thread_id": t2_id}, headers=auth)
        assert st_c2 == 200
        st_sel, raw_sel = _http_call(base, "/api/threads/select", method="POST", body={"thread_id": "main"}, headers=auth)
        assert st_sel == 200
        sel_data = json.loads(raw_sel)
        assert sel_data["active_thread_id"] == "main"
        assert any("Hello main" in e["text"] for e in sel_data["state"]["timeline"])
        assert not any("Work in thread 2" in e["text"] for e in sel_data["state"]["timeline"])

        # 5. Rename + archive active thread auto-activates another live thread & rejects chat on archived thread
        st_ren, raw_ren = _http_call(base, f"/api/threads/{t2_id}", method="PATCH", body={"title": "Renamed Prep"}, headers=auth)
        assert st_ren == 200 and json.loads(raw_ren)["thread"]["title"] == "Renamed Prep"

        st_arch, raw_arch = _http_call(base, "/api/threads/main", method="PATCH", body={"archived": True}, headers=auth)
        assert st_arch == 200
        assert json.loads(raw_arch)["active_thread_id"] == t2_id

        st_arch_chat, _ = _http_call(base, "/api/chat", method="POST", body={"message": "Should reject", "thread_id": "main"}, headers=auth)
        assert st_arch_chat == 400
        st_arch_sel, _ = _http_call(base, "/api/threads/select", method="POST", body={"thread_id": "main"}, headers=auth)
        assert st_arch_sel == 400

        # 6. Restore main thread works cleanly
        st_rest, _ = _http_call(base, "/api/threads/main", method="PATCH", body={"archived": False}, headers=auth)
        assert st_rest == 200

        # 7. Path traversal / unknown thread_id rejected (never auto-creates directories)
        for bad_tid in ("../escape", "UPPER", "nonexistent_tid"):
            st_bad, _ = _http_call(base, "/api/chat", method="POST", body={"message": "hi", "thread_id": bad_tid}, headers=auth)
            assert st_bad in (400, 404)
            st_tr, _ = _http_call(base, f"/api/traces?path=traces/a.jsonl&thread={urllib.parse.quote(bad_tid)}")
            assert st_tr in (400, 404)
        assert not (rt.state_dir / "threads" / "nonexistent_tid").exists()

        # 8. Trace read jailed inside thread traces dir & rejects symlinks
        trace_file = rt.state_dir / "threads" / t2_id / "traces" / "sample" / "turn_1.jsonl"
        trace_file.parent.mkdir(parents=True, exist_ok=True)
        trace_file.write_text('{"ok": true}\n', encoding="utf-8")
        st_ok_tr, raw_tr = _http_call(base, f"/api/traces?path=traces/sample/turn_1.jsonl&thread={t2_id}")
        assert st_ok_tr == 200 and "ok" in raw_tr.decode("utf-8")

        st_esc_tr, _ = _http_call(base, f"/api/traces?path=../../threads_index.json&thread={t2_id}")
        assert st_esc_tr in (400, 404)

        # 9. Cross-thread steer isolation: get_by_node scoped by (thread_id, node_id)
        reg = ActiveRunRegistry()
        sq_a, sq_b = SteerQueue(), SteerQueue()
        reg.register(ActiveRunHandle(run_id="r_a", node_id="code_review", node_title="Code Review", steer_queue=sq_a, cancel_token=CancellationToken(), thread_id="main"))
        reg.register(ActiveRunHandle(run_id="r_b", node_id="code_review", node_title="Code Review", steer_queue=sq_b, cancel_token=CancellationToken(), thread_id=t2_id))
        assert reg.get_by_node("code_review", thread_id="main").run_id == "r_a"
        assert reg.get_by_node("code_review", thread_id=t2_id).run_id == "r_b"
        assert reg.active_count_for_thread("main") == 1
        assert reg.active_count_for_thread(t2_id) == 1

        # 10. state_dir/threads/** remains blocked by WorkspaceTools Immutable Path Wall
        wt = WorkspaceTools(ws, protected_paths=[rt.state_dir])
        with pytest.raises((PermissionError, ImmutablePathBlockedError)):
            wt.assert_writable_path(str(rt.state_dir / "threads_index.json"))
    finally:
        server.shutdown()
        server.server_close()
        th.join(timeout=3)
