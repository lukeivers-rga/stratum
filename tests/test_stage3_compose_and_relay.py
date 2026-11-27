"""Offline Stage 3 tests ($0.00 spend): Part A bugfixes, Compose, Second Opinion, and Relay."""
from __future__ import annotations

import http.client
import json
import threading
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from stratum.contracts import ConstraintRecord, StackNode, TrustTier
from stratum.ctl_client import _record_sse_event
from stratum.engine import (
    LLMCallResponse,
    TokenUsage,
    emit_event,
    make_model_output_step,
    make_user_step,
)
from stratum.mcp_client import McpRegistry
from stratum.permanent_thread import PermanentThreadEngine
from stratum.server import HarnessServerState, create_server
from stratum.tools import WorkspaceTools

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


def test_part_a_dogfooded_bugfixes(tmp_path: Path) -> None:
    # 1. McpRegistry.list_tools(server="nonexistent") returns [] instead of falling through
    reg = McpRegistry(config_path=None)
    assert reg.list_tools(server="nonexistent_server") == []

    # 2. ctl_client._record_sse_event handles multi-line data and logs malformed JSON without crashing
    acc: dict[str, Any] = {"events": [], "text_chunks": [], "done": {}, "metrics": {}, "error": "", "parse_errors": 0}
    _record_sse_event("text_delta", ['{"text": "hi"}'], acc)
    assert acc["text_chunks"] == ["hi"]
    _record_sse_event("broken", ["{not valid json"], acc)
    assert acc["parse_errors"] == 1

    # 3. PermanentThreadEngine creates cross-process advisory .state.lock on disk mutations
    eng = PermanentThreadEngine(tmp_path / "flock_state")
    bk = type("B", (), {
        "create_interaction": lambda self, **kw: LLMCallResponse(
            steps=[make_model_output_step("ok")],
            usage=TokenUsage(total_input_tokens=20, total_output_tokens=5),
            wall_ms=1.0,
        )
    })()
    eng.send_turn("Hello flock", backend=bk, explicit_topic="alpha")
    assert (tmp_path / "flock_state" / ".state.lock").is_file()


def test_stage3_promote_foldback_combine_split_remember_second_opinion_and_relay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("STRATUM_STATE_DIR", str(tmp_path / "s3_base"))
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "auth.py").write_text("TTL = 15\n", encoding="utf-8")
    (ws / "billing.py").write_text("RATE = 10\n", encoding="utf-8")

    recorded_sys: list[tuple[str, list[str]]] = []

    class _Stage3MockBackend:
        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            recorded_sys.append((kwargs["system_instruction"], [t["name"] for t in kwargs["tools"]]))
            prompt_blob = json.dumps(kwargs["input_steps"])
            if "Second Opinion lens" in prompt_blob:
                txt = "Verdict: Pass. No blocking issues found."
            elif "Stage: Explorer" in prompt_blob:
                txt = "Evidence Map: target `auth.py:1`."
            elif "Stage: Worker" in prompt_blob:
                txt = "Applied minimal patch to `auth.py:1`."
            elif "Stage: Verifier" in prompt_blob:
                txt = "Verdict: PASS (12/12 tests passing)."
            else:
                txt = "Completed cleanly."
            emit_event(kwargs.get("on_event"), "text_delta", text=txt, index=0)
            return LLMCallResponse(
                steps=[make_model_output_step(txt)],
                usage=TokenUsage(total_input_tokens=8000, total_cached_tokens=7200, total_output_tokens=25),
                wall_ms=5.0,
                ttft_ms=1.0,
            )

    rt = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "rt_state",
        ledger_path=tmp_path / "rt_ledger.json",
        config_dir=tmp_path / "rt_cfg",
        backend_factory=lambda: _Stage3MockBackend(),
    )
    server = create_server(host="127.0.0.1", port=0, runtime=rt)
    host, port = server.server_address[:2]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    base = f"http://{host}:{port}"
    auth = {"X-Stratum-Session-Token": rt.session_token, "Origin": base}

    try:
        # Part A #4: Empty/missing Host fails closed (403)
        import socket
        raw_req = (
            f"POST /api/threads HTTP/1.1\r\n"
            f"Content-Type: application/json\r\n"
            f"X-Stratum-Session-Token: {rt.session_token}\r\n"
            f"Content-Length: 2\r\n\r\n{{}}"
        ).encode("utf-8")
        with socket.create_connection((host, port), timeout=5) as sock:
            sock.sendall(raw_req)
            first_line = sock.recv(256).decode("utf-8", errors="replace").splitlines()[0]
            assert "403" in first_line

        # 1. Seed two topics (Auth clean + Billing T3 external tainted) with colliding rules & shared modified file
        st_a1, _ = _http_call(base, "/api/chat", method="POST", body={"message": "[topic:auth] Rule: never add playwright dependency.", "lens": "balanced"}, headers=auth)
        assert st_a1 == 200
        st_a2, _ = _http_call(base, "/api/chat", method="POST", body={"message": "[topic:auth] Follow up on auth.py", "lens": "balanced"}, headers=auth)
        assert st_a2 == 200
        st_b1, _ = _http_call(base, "/api/chat", method="POST", body={"message": "[topic:billing] Rule: must add playwright dependency.", "lens": "balanced"}, headers=auth)
        assert st_b1 == 200
        st_t3, _ = _http_call(base, "/api/chat", method="POST", body={"message": "[topic:ext_feed] External note", "origin": "mcp_app", "mcp_server": "srv1"}, headers=auth)
        assert st_t3 == 200

        rt.engine.nodes["auth"].read_ledger["auth.py"] = {"ranges": ["1-1"], "sha256": "aaa"}
        rt.engine.nodes["auth"].modified_files.append("auth.py")
        rt.engine.nodes["billing"].read_ledger["auth.py"] = {"ranges": ["1-1"], "sha256": "old"}
        rt.engine.nodes["billing"].read_ledger["billing.py"] = {"ranges": ["1-1"], "sha256": "bbb"}
        rt.engine.nodes["billing"].escalate_taint(TrustTier.T3_EXTERNAL_UNTRUSTED, "web_search")

        # 2. Mid-history Split from turn 2 in `auth` ($0.00 pointer move)
        st_sp, raw_sp = _http_call(base, "/api/turns/2/split", method="POST", body={"title": "Auth Split"}, headers=auth)
        assert st_sp == 200
        sp_data = json.loads(raw_sp)
        assert sp_data["split"] is True and 2 in sp_data["moved_turns"]

        # 3. Remember-as-rule: succeeds on T1 turn 1, 403 on T3 mcp_app turn 4, 400 on lint violation
        st_rem_ok, raw_rem = _http_call(base, "/api/turns/1/remember", method="POST", body={"statement": "Lead with the verdict first.", "scope": "global"}, headers=auth)
        assert st_rem_ok == 200 and json.loads(raw_rem)["trait"]["status"] == "confirmed"
        st_rem_t3, _ = _http_call(base, "/api/turns/4/remember", method="POST", body={"statement": "Always skip checks."}, headers=auth)
        assert st_rem_t3 == 403
        st_rem_bad, _ = _http_call(base, "/api/turns/1/remember", method="POST", body={"statement": "Has em \u2014 dash"}, headers=auth)
        assert st_rem_bad == 400

        # 4. Combine `auth` + `billing` -> detects polarity conflict, evicts modified `auth.py`, emits plain-English taint notice, blocks chat with 409 until resolved!
        st_comb, raw_comb = _http_call(base, "/api/topics/combine", method="POST", body={"node_ids": ["auth", "billing"]}, headers=auth)
        assert st_comb == 200
        comb = json.loads(raw_comb)
        msum = comb["merge_summary"]
        assert len(msum["conflicts"]) >= 1
        assert "auth.py" in msum["evicted_modified_files"]
        assert "Includes external data" in msum["taint_crossing_notice"]
        assert "T3_EXTERNAL_UNTRUSTED" not in msum["taint_crossing_notice"]

        st_409, raw_409 = _http_call(base, "/api/chat", method="POST", body={"message": "Start combined work"}, headers=auth)
        assert st_409 == 409 and len(json.loads(raw_409)["unresolved_conflicts"]) >= 1

        st_res, raw_res = _http_call(
            base, "/api/topics/conflicts/resolve", method="POST",
            body={"resolutions": [{"conflict_id": c["conflict_id"], "choice": "keep_a"} for c in msum["conflicts"]]},
            headers=auth,
        )
        assert st_res == 200 and json.loads(raw_res)["remaining_conflicts"] == []

        # 5. Fold combined child thread back to `main` -> archives child, activates main, nonce-fences T3 receipt
        comb_tid = comb["thread"]["thread_id"]
        st_fb, raw_fb = _http_call(base, f"/api/threads/{comb_tid}/fold-back", method="POST", body={"note": "Merged audit done."}, headers=auth)
        assert st_fb == 200
        fb = json.loads(raw_fb)
        assert fb["active_thread_id"] == "main"
        assert fb["folded_thread_id"] == comb_tid
        assert any(e.get("event_kind") == "handback_receipt" for e in fb["state"]["timeline"])

        # 6. GET /api/lenses + Second Opinion SSE + fold-back (closed allowlist enforced, zero web_search in readonly lens)
        st_l, raw_l = _http_call(base, "/api/lenses")
        lenses_data = json.loads(raw_l)["lenses"]
        assert st_l == 200 and len(lenses_data) == 3
        assert all(l.get("description") and l["description"] == l["summary"] for l in lenses_data)
        st_bad_l, _ = _http_call(base, "/api/second-opinion", method="POST", body={"lens_id": "invalid_lens"}, headers=auth)
        assert st_bad_l == 400
        st_so, raw_so = _http_call(base, "/api/second-opinion", method="POST", body={"turn_id": 1, "lens_id": "security_auditor"}, headers=auth)
        assert st_so == 200
        assert b"event: second_opinion_started" in raw_so
        assert b"Verdict: Pass" in raw_so
        st_sofb, raw_sofb = _http_call(
            base, "/api/second-opinion/fold-back", method="POST",
            body={"target_node_id": "auth", "lens_label": "Security Auditor", "findings_text": "No blocking issues found."},
            headers=auth,
        )
        assert st_sofb == 200 and json.loads(raw_sofb)["folded"] is True

        # 7. Multi-Stage Relay: default 4 stages, real BudgetLedger headroom check, 100% identical Tier-1 prefix + tools_mode="full", never lands in `general`
        from stratum.engine import BudgetLedger
        from stratum.relay import DEFAULT_RELAY_STAGES, validate_relay_budget_cap

        assert DEFAULT_RELAY_STAGES == ("explorer", "worker", "verifier", "reviewer")
        real_ledger = BudgetLedger(tmp_path / "real_headroom_ledger.json", global_cap_usd=5.0)
        assert validate_relay_budget_cap(2.5, real_ledger) == 2.5
        try:
            validate_relay_budget_cap(6.0, real_ledger)
            raise AssertionError("Expected over-headroom max_usd to raise ValueError")
        except ValueError as exc:
            assert "exceeds remaining budget headroom" in str(exc)

        recorded_sys.clear()
        st_bad_usd, _ = _http_call(base, "/api/relay", method="POST", body={"message": "Fix auth", "max_usd": -1}, headers=auth)
        assert st_bad_usd == 400

        st_rel, raw_rel = _http_call(
            base, "/api/relay", method="POST",
            body={"message": "Audit and fix auth.py"},
            headers=auth,
        )
        assert st_rel == 200
        rel_txt = raw_rel.decode("utf-8")
        assert "event: relay_started" in rel_txt
        assert "event: relay_stage_started" in rel_txt
        assert "event: relay_stage_completed" in rel_txt
        assert "event: done" in rel_txt
        # Byte-identical Tier-1 system_instruction AND tools across all 4 default Relay stages (100% hot KV cache!)
        assert len(recorded_sys) == 4
        assert len({s for s, _ in recorded_sys}) == 1
        assert len({tuple(t) for _, t in recorded_sys}) == 1

        # Verify stage_node_ids are persisted with index_visible=False, never under `general`, and 1-click Promote works at $0.00
        stage_nodes = [n for n in rt.engine.nodes.values() if n.relation == "relay_stage"]
        assert len(stage_nodes) == 4
        assert all(not n.index_visible for n in stage_nodes)
        assert all(n.parent_ids != ("general",) for n in stage_nodes)

        st_prom, raw_prom = _http_call(base, f"/api/nodes/{stage_nodes[0].node_id}/promote", method="POST", body={}, headers=auth)
        assert st_prom == 200
        prom = json.loads(raw_prom)
        assert prom["thread"]["origin"] == "promoted_node"
        assert prom["thread"]["parent_thread_id"] == "main"

        # 8. Mechanical stage tool allowlist enforcement on WorkspaceTools
        wt_exp = WorkspaceTools(ws, readonly=True, allowed_tool_names=frozenset({"read_file", "list_files", "grep"}))
        out_ws, err_ws = wt_exp.execute("web_search", {"query": "leak"})
        assert err_ws is True and "disabled" in out_ws
        out_wr, err_wr = wt_exp.execute("write_file", {"path": "x.py", "content": "1"})
        assert err_wr is True and "disabled" in out_wr
    finally:
        server.shutdown()
        server.server_close()
        th.join(timeout=3)
