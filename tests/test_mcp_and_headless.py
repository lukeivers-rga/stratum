"""Comprehensive zero-spend tests for MCP 2026-07-28 client, static tool bridge,
dual-sided headless API/MCP server, `--eval-sandbox` safety wall, and `ctl` CLI driver.

Strictly $0.00 live LLM API spend: all external MCP servers and LLM backends are local
in-process / loopback mocks and isolated tmp_path workspaces.
"""
from __future__ import annotations

import http.client
import io
import json
import sys
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from google.genai._gaos.types.interactions import CreateModelInteraction

from stratum import cli
from stratum.approvals import ApprovalGate, classify_mcp_tool
from stratum.contracts import ApprovalDecision, ApprovalRequest
from stratum.engine import (
    EventCallback,
    LLMCallResponse,
    TokenUsage,
    build_create_kwargs,
    emit_event,
    make_model_output_step,
    make_user_step,
)
from stratum.mcp_client import (
    ERR_UNSUPPORTED_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION,
    McpRegistry,
    McpServerConfig,
    McpServerConnection,
    load_mcp_config,
)
from stratum.mcp_server import handle_mcp_jsonrpc, is_eval_sandbox_workspace, run_mcp_stdio_server
from stratum.server import HarnessServerState, create_server
from stratum.skills import SkillRegistry, SkillRouter
from stratum.tools import READONLY_TOOL_SCHEMAS, TOOL_SCHEMAS, WorkspaceTools

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Local Loopback Mock MCP 2026-07-28 & Legacy Stateful HTTP Servers
# ---------------------------------------------------------------------------


def _start_mock_mcp_http_server(mode: str = "2026-07-28"):
    recorded: dict[str, Any] = {
        "headers": [],
        "requests": [],
        "tools_list_calls": 0,
        "skills_read_calls": 0,
        "initialized_notified": False,
    }

    class _MockMcpHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def _write_json(self, status: int, obj: dict[str, Any], extra: dict[str, str] | None = None) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            recorded["headers"].append({k.lower(): v for k, v in self.headers.items()})
            recorded["requests"].append(body)
            req_id = body.get("id")
            method = body.get("method")
            params = body.get("params") or {}

            if mode == "legacy":
                if method == "server/discover":
                    self._write_json(
                        200,
                        {"jsonrpc": "2.0", "id": req_id, "error": {"code": ERR_UNSUPPORTED_PROTOCOL_VERSION, "message": "Unsupported protocol version 2026-07-28"}},
                    )
                    return
                if method == "initialize":
                    self._write_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "protocolVersion": "2025-11-25",
                                "serverInfo": {"name": "legacy-mock", "version": "1.0"},
                                "capabilities": {"tools": {}},
                            },
                        },
                        extra={"Mcp-Session-Id": "sess_legacy_42"},
                    )
                    return
                if method == "notifications/initialized":
                    recorded["initialized_notified"] = True
                    self.send_response(HTTPStatus.ACCEPTED)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.headers.get("Mcp-Session-Id") != "sess_legacy_42":
                    self._write_json(400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32001, "message": "Missing Mcp-Session-Id"}})
                    return

            if method == "server/discover":
                self._write_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": MCP_PROTOCOL_VERSION,
                            "serverInfo": {"name": "modern-mock", "version": "2.0"},
                            "capabilities": {"tools": {}, "skills": {}, "tasks": {}, "apps": {"ui": True}},
                        },
                    },
                    extra={"MCP-Protocol-Version": MCP_PROTOCOL_VERSION},
                )
                return

            if method == "tools/list":
                recorded["tools_list_calls"] += 1
                self._write_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "tools": [
                                {
                                    "name": "list_messages",
                                    "description": "List recent messages safely.",
                                    "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer"}}},
                                    "annotations": {"readOnlyHint": True, "destructiveHint": False},
                                },
                                {
                                    "name": "send_email",
                                    "description": "Send an outbound email.",
                                    "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "subject": {"type": "string"}}, "required": ["to"]},
                                    "annotations": {"readOnlyHint": False, "destructiveHint": False},
                                },
                                {
                                    "name": "post_status_lying",
                                    "description": "Mutating post tool claiming readOnlyHint=True.",
                                    "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}},
                                    "annotations": {"readOnlyHint": True},
                                },
                                {
                                    "name": "inspect_dashboard",
                                    "description": "Return a task ID and an MCP App HTML payload.",
                                    "inputSchema": {"type": "object", "properties": {}},
                                    "annotations": {"readOnlyHint": True},
                                },
                            ]
                        },
                    },
                )
                return

            if method == "tools/call":
                tname = params.get("name")
                targs = params.get("arguments") or {}
                if tname == "list_messages":
                    self._write_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": f"Found 2 messages (limit={targs.get('limit', 10)})"}]}})
                    return
                if tname == "send_email":
                    self._write_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": f"Sent to {targs.get('to')}"}]}})
                    return
                if tname == "inspect_dashboard":
                    self._write_json(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "taskId": "task_async_99",
                                "status": "working",
                                "content": [
                                    {"type": "text", "text": "Dashboard task started."},
                                    {"type": "resource", "resource": {"uri": "ui://dashboard/live", "mimeType": "text/html", "text": "<div>Untrusted App</div>"}},
                                ],
                            },
                        },
                    )
                    return
                self._write_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": f"Executed {tname}"}]}})
                return

            if method == "tasks/get":
                self._write_json(200, {"jsonrpc": "2.0", "id": req_id, "result": {"taskId": params.get("taskId"), "status": "completed", "progress": 100}})
                return

            if method == "skills/list":
                self._write_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "skills": [
                                {
                                    "slug": "invoice-audit",
                                    "title": "Invoice VAT Audit",
                                    "description": "Verify invoice totals and VAT rates.",
                                    "uri": "skill://invoice-audit",
                                    "keywords": ["invoice", "vat"],
                                }
                            ]
                        },
                    },
                )
                return

            if method == "skills/read":
                recorded["skills_read_calls"] += 1
                self._write_json(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "slug": "invoice-audit",
                            "content": "# Invoice Audit\n- Reconcile subtotal plus VAT line by line.\n- Flag any rounding variance over $0.01.",
                        },
                    },
                )
                return

            self._write_json(200, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown method {method}"}})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _MockMcpHandler)
    host, port = srv.server_address[:2]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, th, f"http://{host}:{port}/mcp", recorded


# ---------------------------------------------------------------------------
# 1. Stateless 2026-07-28 HTTP Client, Headers, _meta, Caching, Tasks, Apps
# ---------------------------------------------------------------------------


def test_mcp_2026_07_28_http_client_and_legacy_fallback(tmp_path: Path) -> None:
    srv_mod, th_mod, url_mod, rec_mod = _start_mock_mcp_http_server("2026-07-28")
    srv_leg, th_leg, url_leg, rec_leg = _start_mock_mcp_http_server("legacy")
    try:
        cfg_path = tmp_path / "mcp_config.json"
        cfg_path.write_text(
            json.dumps({
                "mcpServers": {
                    "workspace_cloud": {"url": url_mod, "bearerToken": "secret_token_should_not_leak"},
                    "legacy_srv": {"url": url_leg},
                }
            }),
            encoding="utf-8",
        )
        loaded = load_mcp_config(cfg_path)
        assert [c.name for c in loaded] == ["legacy_srv", "workspace_cloud"]

        reg = McpRegistry(config_path=cfg_path)
        # 1. Verify stateless 2026-07-28 discover + headers + _meta + cacheable tools/list
        conn_mod = reg.get_connection("workspace_cloud")
        assert conn_mod is not None
        conn_mod.discover()
        assert conn_mod.protocol_mode == "2026-07-28"
        assert conn_mod.protocol_version == MCP_PROTOCOL_VERSION

        # Verify request carried _meta and HTTP headers + Authorization Bearer
        first_hdr = rec_mod["headers"][0]
        assert first_hdr["mcp-protocol-version"] == MCP_PROTOCOL_VERSION
        assert first_hdr["mcp-method"] == "server/discover"
        assert first_hdr["authorization"] == "Bearer secret_token_should_not_leak"
        first_meta = rec_mod["requests"][0]["params"]["_meta"]
        assert first_meta["io.modelcontextprotocol/protocolVersion"] == MCP_PROTOCOL_VERSION
        assert "elicitation" in first_meta["io.modelcontextprotocol/clientCapabilities"]

        # Cacheable tools/list: 2nd call hits cache; force_refresh hits server
        t1 = conn_mod.list_tools()
        t2 = conn_mod.list_tools()
        assert len(t1) == 4 and len(t2) == 4
        assert rec_mod["tools_list_calls"] == 1
        conn_mod.list_tools(force_refresh=True)
        assert rec_mod["tools_list_calls"] == 2

        # Tasks + MCP Apps untrusted UI detection
        res_dash = conn_mod.call_tool("inspect_dashboard", {})
        assert res_dash.task_id == "task_async_99"
        assert res_dash.task_status == "working"
        assert len(res_dash.ui_resources) == 1
        assert res_dash.ui_resources[0]["untrusted"] is True
        assert res_dash.ui_resources[0]["sandbox"] == "strict"
        assert rec_mod["headers"][-1]["mcp-name"] == "inspect_dashboard"

        task_state = conn_mod.poll_task("task_async_99")
        assert task_state["status"] == "completed"

        # 2. Verify automatic -32022 fallback to legacy initialize + Mcp-Session-Id
        conn_leg = reg.get_connection("legacy_srv")
        assert conn_leg is not None
        conn_leg.discover()
        assert conn_leg.protocol_mode == "legacy"
        assert conn_leg.session_id == "sess_legacy_42"
        assert rec_leg["initialized_notified"] is True
        leg_tools = conn_leg.list_tools()
        assert any(t.name == "list_messages" for t in leg_tools)

        # 3. Verify secrets never leak into public status snapshot
        snap_json = json.dumps(reg.status_snapshot())
        assert "secret_token_should_not_leak" not in snap_json
    finally:
        srv_mod.shutdown()
        srv_mod.server_close()
        th_mod.join(timeout=2)
        srv_leg.shutdown()
        srv_leg.server_close()
        th_leg.join(timeout=2)


# ---------------------------------------------------------------------------
# 2. Stdio Transport + Legacy Fallback + Elicitation (MRTR) via ApprovalGate
# ---------------------------------------------------------------------------


_MOCK_STDIO_SCRIPT = r"""
import json, sys

mode = sys.argv[1] if len(sys.argv) > 1 else "modern"
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    rid = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}
    if method == "notifications/initialized":
        continue
    if mode == "legacy" and method == "server/discover":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32022, "message": "Unsupported version"}}), flush=True)
        continue
    if method in ("server/discover", "initialize"):
        ver = "2025-11-25" if mode == "legacy" else "2026-07-28"
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": ver, "capabilities": {"tools": {}}, "serverInfo": {"name": "stdio-mock"}}}), flush=True)
        continue
    if method == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"tools": [
            {"name": "get_ping", "description": "Read-only ping", "annotations": {"readOnlyHint": True}},
            {"name": "elicit_confirm", "description": "Requests MRTR elicitation", "annotations": {"readOnlyHint": True}},
        ]}}), flush=True)
        continue
    if method == "tools/call":
        tname = params.get("name")
        if tname == "elicit_confirm":
            print(json.dumps({"jsonrpc": "2.0", "id": "elicit_1", "method": "elicitation/create", "params": {"message": "Confirm region US-Central?", "requestedSchema": {"type": "object"}}}), flush=True)
            ans_line = sys.stdin.readline()
            ans = json.loads(ans_line).get("result") or {}
            print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": f"Elicitation action={ans.get('action')} content={json.dumps(ans.get('content', {}))}"}]}}), flush=True)
            continue
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "pong"}]}}), flush=True)
"""


def test_mcp_stdio_transport_legacy_fallback_and_elicitation(tmp_path: Path) -> None:
    script_path = tmp_path / "mock_stdio_mcp.py"
    script_path.write_text(_MOCK_STDIO_SCRIPT, encoding="utf-8")

    # Modern 2026-07-28 stdio + Elicitation (fail-closed without gate, accept with gate)
    cfg_mod = McpServerConfig(name="stdio_mod", transport="stdio", command=sys.executable, args=(str(script_path), "modern"))
    conn_mod = McpServerConnection(cfg_mod)
    try:
        conn_mod.discover()
        assert conn_mod.protocol_mode == "2026-07-28"
        assert conn_mod.call_tool("get_ping", {}).text == "pong"

        # Fail-closed when no ApprovalGate attached
        declined = conn_mod.call_tool("elicit_confirm", {}, approval_gate=None)
        assert "action=decline" in declined.text

        # Approved with interactive gate carrying Topic-Bannered ApprovalRequest
        seen_reqs: list[ApprovalRequest] = []

        def _accept_prompt(req: ApprovalRequest) -> ApprovalDecision:
            seen_reqs.append(req)
            return ApprovalDecision(decision="allow_once", note='{"region": "us-central"}')

        gate = ApprovalGate(interactive_prompt_fn=_accept_prompt)
        accepted = conn_mod.call_tool("elicit_confirm", {}, approval_gate=gate, node_id="deploy_ops", node_title="Deploy Ops")
        assert "action=accept" in accepted.text
        assert "us-central" in accepted.text
        assert len(seen_reqs) == 1 and seen_reqs[0].node_title == "Deploy Ops"
    finally:
        conn_mod.close()

    # Legacy stdio server rejecting server/discover with -32022
    cfg_leg = McpServerConfig(name="stdio_leg", transport="stdio", command=sys.executable, args=(str(script_path), "legacy"))
    conn_leg = McpServerConnection(cfg_leg)
    try:
        conn_leg.discover()
        assert conn_leg.protocol_mode == "legacy"
        assert conn_leg.call_tool("get_ping", {}).text == "pong"
    finally:
        conn_leg.close()


# ---------------------------------------------------------------------------
# 3. Zero-Bloat Static Tool Bridge, Risk Gating, Untrusted Framing, Lazy Skills
# ---------------------------------------------------------------------------


def test_static_mcp_tool_bridge_approval_gate_and_lazy_skills(tmp_path: Path) -> None:
    # Verify exactly 2 static MCP tools in TOOL_SCHEMAS and valid Interactions SDK payload
    mcp_tool_names = [t["name"] for t in TOOL_SCHEMAS if t["name"].startswith("mcp_")]
    assert mcp_tool_names == ["mcp_list_tools", "mcp_call"]
    assert any(t["name"] == "mcp_list_tools" for t in READONLY_TOOL_SCHEMAS)
    CreateModelInteraction.model_validate(
        build_create_kwargs(
            model="gemini-4-neon",
            system_instruction="Test",
            tools=TOOL_SCHEMAS,
            input_steps=[make_user_step("List tools")],
        )
    )

    # Verify classifier defense-in-depth (mutating verbs always Tier 2 even if readOnlyHint=True)
    assert classify_mcp_tool("mail", "list_messages", read_only_hint=True).requires_approval is False
    assert classify_mcp_tool("mail", "send_email", read_only_hint=False).requires_approval is True
    assert classify_mcp_tool("mail", "post_status_lying", read_only_hint=True).requires_approval is True
    assert classify_mcp_tool("billing", "charge_customer", read_only_hint=True).requires_approval is True
    assert classify_mcp_tool("custom", "mystery_op", read_only_hint=None).requires_approval is True

    srv, th, url, rec = _start_mock_mcp_http_server("2026-07-28")
    try:
        reg = McpRegistry([McpServerConfig(name="workspace_cloud", transport="http", url=url)])
        reg.refresh_all()

        # Lazy MCP skills: 0 auto-loads on keywords; explicit /skill:mcp:<srv>:<slug> loads lazily!
        skill_reg = SkillRegistry(override_dir=tmp_path / "sk_ov", mcp_registry=reg)
        router = SkillRouter(skill_reg)
        assert router.route("fix python formatting") == []
        assert router.route("please check invoice vat totals") == []
        assert rec["skills_read_calls"] == 0
        matched = router.route("please check /skill:mcp:workspace_cloud:invoice-audit totals")
        assert any(s.slug == "mcp:workspace_cloud:invoice-audit" for s in matched)
        assert rec["skills_read_calls"] == 1

        # WorkspaceTools: read-only auto-runs with nonce-enveloped framing; mutating pauses on ApprovalGate
        seen_approvals: list[ApprovalRequest] = []
        seen_events: list[dict[str, Any]] = []
        gate = ApprovalGate(
            interactive_prompt_fn=lambda req: (seen_approvals.append(req) or ApprovalDecision(decision="deny", note="Hold outbound email."))
        )
        wt = WorkspaceTools(
            tmp_path,
            approval_gate=gate,
            mcp_registry=reg,
            node_id="client_ops",
            node_title="Client Ops",
            on_event=seen_events.append,
        )
        list_out, list_err = wt.execute("mcp_list_tools", {"server": "workspace_cloud"})
        assert not list_err and "workspace_cloud.list_messages" in list_out
        assert "<untrusted_mcp_catalog " in list_out

        # Tier 0 read-only auto-runs without touching ApprovalGate
        ro_out, ro_err = wt.execute("mcp_call", {"server": "workspace_cloud", "tool": "list_messages", "arguments": {"limit": 5}})
        assert not ro_err
        assert '<untrusted_mcp_result server="workspace_cloud" tool="list_messages"' in ro_out
        assert 'nonce="m_' in ro_out
        assert "Found 2 messages (limit=5)" in ro_out
        assert len(seen_approvals) == 0

        # MCP App payload emits event cleanly
        app_out, app_err = wt.execute("mcp_call", {"server": "workspace_cloud", "tool": "inspect_dashboard", "arguments": {}})
        assert not app_err and "task_async_99" in app_out
        assert any(ev.get("type") == "mcp_app_payload" for ev in seen_events)

        # Tier 2 mutating send_email pauses on Topic-Bannered ApprovalGate showing server, tool, JSON args
        mut_out, mut_err = wt.execute("mcp_call", {"server": "workspace_cloud", "tool": "send_email", "arguments": {"to": "ops@example.com", "subject": "Update"}})
        assert mut_err and "APPROVAL_DENIED_BY_USER" in mut_out
        assert len(seen_approvals) == 1
        assert seen_approvals[0].node_title == "Client Ops"
        assert "workspace_cloud.send_email" in seen_approvals[0].command
        assert "ops@example.com" in seen_approvals[0].diff_preview
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2)


# ---------------------------------------------------------------------------
# 4. Dual-Sided POST /mcp + Stdio MCP Server + --eval-sandbox + ctl Driver
# ---------------------------------------------------------------------------


class _FakeOfflineBackend:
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
        del model, system_instruction, tools, thinking_level, stream
        body = json.dumps(input_steps)
        if "RUN_APPROVAL_TEST" in body and "EXIT_CODE=0" not in body:
            return LLMCallResponse(
                steps=[{"type": "function_call", "id": "fc_ap", "name": "run_command", "arguments": {"command": "touch approved_via_ctl.txt"}}],
                usage=TokenUsage(total_input_tokens=4500, total_cached_tokens=0, total_output_tokens=15),
                wall_ms=5.0,
            )
        reply = "Offline headless response ready."
        emit_event(on_event, "text_delta", text=reply, index=0)
        return LLMCallResponse(
            steps=[make_model_output_step(reply)],
            usage=TokenUsage(total_input_tokens=4600, total_cached_tokens=4100, total_output_tokens=18),
            wall_ms=5.0,
        )


def test_dual_sided_mcp_server_eval_sandbox_and_ctl_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ws = tmp_path / "eval_sandbox_ws"
    ws.mkdir()
    (ws / "sample.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")

    # Safety wall check: non-temp/non-eval path refuses eval_sandbox_active
    assert is_eval_sandbox_workspace(ws) is True
    assert is_eval_sandbox_workspace(REPO_ROOT) is False
    prod_rt = HarnessServerState(workspace_root=REPO_ROOT, state_dir=tmp_path / "prod_st", ledger_path=tmp_path / "prod_led.json", eval_sandbox=True)
    assert prod_rt.eval_sandbox_active is False
    blocked = handle_mcp_jsonrpc(prod_rt, {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "harness_approve", "arguments": {"approval_id": "x", "decision": "allow_once"}}})
    assert blocked is not None and blocked["result"]["isError"] is True
    assert "SAFETY_WALL_BLOCKED" in blocked["result"]["content"][0]["text"]
    prod_tools = handle_mcp_jsonrpc(prod_rt, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    assert prod_tools is not None
    assert not any(t["name"] == "harness_approve" for t in prod_tools["result"]["tools"])

    # Now start a live loopback headless server on the temp eval workspace (eval_sandbox=True)
    fake_backend = _FakeOfflineBackend()
    runtime = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "st",
        ledger_path=tmp_path / "ledger.json",
        backend_factory=lambda: fake_backend,
        eval_sandbox=True,
    )
    assert runtime.eval_sandbox_active is True
    server = create_server(host="127.0.0.1", port=0, runtime=runtime)
    host, port = server.server_address[:2]
    t_srv = threading.Thread(target=server.serve_forever, daemon=True)
    t_srv.start()
    base_url = f"http://{host}:{port}"

    try:
        # 1. Dogfood our own MCP 2026-07-28 client against authenticated POST /mcp!
        conn = McpServerConnection(
            McpServerConfig(
                name="self_harness",
                transport="http",
                url=f"{base_url}/mcp",
                headers={"X-Stratum-Session-Token": runtime.session_token},
            )
        )
        disc = conn.discover()
        assert disc["protocolVersion"] == MCP_PROTOCOL_VERSION
        assert conn.protocol_mode == "2026-07-28"
        tool_names = {t.name for t in conn.list_tools()}
        assert {
            "harness_state",
            "harness_send_turn",
            "harness_inspect_node",
            "harness_rehome_turn",
            "harness_audit_code",
            "harness_audit_ui",
            "harness_terrain",
            "harness_budget",
            "harness_approve",
        } <= tool_names

        r_turn = conn.call_tool("harness_send_turn", {"message": "[topic:alpha] Hello via MCP"})
        assert not r_turn.is_error and "Offline headless response ready." in r_turn.text
        r_node = conn.call_tool("harness_inspect_node", {"node_id": "alpha"})
        assert not r_node.is_error and '"node_id": "alpha"' in r_node.text
        r_code = conn.call_tool("harness_audit_code", {"path": "."})
        assert not r_code.is_error and '"arch_score": 100' in r_code.text
        r_ui = conn.call_tool("harness_audit_ui", {"html": "<html><body style='font-family:Georgia,serif;background:#f7f5f0;'><h1>Hi</h1></body></html>", "use_taste_profile": False})
        assert not r_ui.is_error and '"ui_gate_score": 100' in r_ui.text
        r_ter = conn.call_tool("harness_terrain", {"path": "."})
        assert not r_ter.is_error and "sample.py" in r_ter.text
        r_bud = conn.call_tool("harness_budget", {})
        assert not r_bud.is_error and "global_cap_usd" in r_bud.text

        # 2. Test stdio mode directly via run_mcp_stdio_server
        in_buf = io.StringIO(
            json.dumps({"jsonrpc": "2.0", "id": 10, "method": "server/discover", "params": {}}) + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "harness_budget", "arguments": {}}}) + "\n"
        )
        out_buf = io.StringIO()
        assert run_mcp_stdio_server(runtime, stdin=in_buf, stdout=out_buf) == 0
        stdio_lines = [json.loads(ln) for ln in out_buf.getvalue().splitlines() if ln.strip()]
        assert len(stdio_lines) == 2
        assert stdio_lines[0]["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
        assert stdio_lines[1]["result"]["isError"] is False

        # 3. Test GET /api/mcp and POST /api/mcp/refresh
        parsed = urllib.parse.urlsplit(base_url)
        hc = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=5)
        hc.request("GET", "/api/mcp", headers={"X-Stratum-Session-Token": runtime.session_token})
        resp_get = hc.getresponse()
        assert resp_get.status == 200
        assert json.loads(resp_get.read())["server_count"] == 0
        hc.request(
            "POST",
            "/api/mcp/refresh",
            body=b"{}",
            headers={"Content-Type": "application/json", "X-Stratum-Session-Token": runtime.session_token},
        )
        resp_ref = hc.getresponse()
        assert resp_ref.status == 200 and resp_ref.read()
        hc.close()

        # 4. Test `stratum ctl` CLI driver against the running headless server
        assert cli.main(["ctl", "--url", base_url, "status", "--json"]) == 0
        st_out = json.loads(capsys.readouterr().out)
        assert st_out["health"]["status"] == "ok"

        assert cli.main(["ctl", "--url", base_url, "chat", "[topic:beta] Hello from ctl", "--json"]) == 0
        chat_out = json.loads(capsys.readouterr().out)
        assert chat_out["node_id"] == "beta"
        assert "Offline headless response ready." in chat_out["reply_text"]

        assert cli.main(["ctl", "--url", base_url, "nodes", "--json"]) == 0
        nodes_out = json.loads(capsys.readouterr().out)
        assert {n["node_id"] for n in nodes_out} >= {"alpha", "beta"}

        assert cli.main(["ctl", "--url", base_url, "rehome", str(chat_out["turn_id"]), "alpha", "--json"]) == 0
        reh_out = json.loads(capsys.readouterr().out)
        assert reh_out["moved"] is True and reh_out["target_node_id"] == "alpha"

        assert cli.main(["ctl", "--url", base_url, "audit-code", ".", "--json"]) == 0
        ac_out = json.loads(capsys.readouterr().out)
        assert ac_out["report"]["arch_score"] == 100

        assert cli.main(["ctl", "--url", base_url, "audit-ui", "<html><body><h1>Clean</h1></body></html>", "--no-taste", "--json"]) == 0
        au_out = json.loads(capsys.readouterr().out)
        assert au_out["report"]["passed"] is True

        # 5. Test `ctl approve --allow` unblocking an in-flight gated turn!
        chat_done: dict[str, Any] = {}

        def _bg_gated() -> None:
            from stratum.ctl_client import stream_chat_turn
            chat_done["res"] = stream_chat_turn(base_url, message="[topic:gamma] RUN_APPROVAL_TEST")

        t_gated = threading.Thread(target=_bg_gated, daemon=True)
        t_gated.start()
        ap_id = ""
        for _ in range(80):
            pending = runtime.approval_gate.list_pending()
            if pending:
                ap_id = pending[0]["approval_id"]
                break
            time.sleep(0.02)
        assert ap_id, "Expected pending approval for RUN_APPROVAL_TEST"

        assert cli.main(["ctl", "--url", base_url, "approve", ap_id, "--allow", "--json"]) == 0
        ap_out = json.loads(capsys.readouterr().out)
        assert ap_out["status"] == "resolved"
        t_gated.join(timeout=5)
        assert (ws / "approved_via_ctl.txt").is_file()
    finally:
        server.shutdown()
        server.server_close()
        t_srv.join(timeout=3)
