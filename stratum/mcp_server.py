"""Dual-Sided Stateless MCP 2026-07-28 Server (Streamable HTTP `POST /mcp` + Stdio Mode).

Exposes Stratum itself as a stateless MCP 2026-07-28 server supporting:
  - `server/discover`, `initialize` (legacy compatibility), `notifications/initialized`, `ping`
  - `tools/list`, `tools/call`
  - `skills/list`, `skills/read` (exposes local SkillRegistry via progressive disclosure)
  - Tools: `harness_state`, `harness_send_turn`, `harness_inspect_node`, `harness_rehome_turn`,
    `harness_audit_code`, `harness_audit_ui`, `harness_terrain`, `harness_budget`.
  - Safety wall: `harness_approve` is strictly disabled unless started with `--eval-sandbox`
    on a temp or eval workspace.
"""
from __future__ import annotations

import json
import logging
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

from stratum.contracts import (
    ActiveRunHandle,
    ApprovalDecision,
    CancellationToken,
    SteerQueue,
)
from stratum.engine import DEFAULT_DISTILLER_MODEL
from stratum.gates import audit_python_tree, audit_ui_html
from stratum.mcp_client import MCP_PROTOCOL_VERSION
from stratum.terrain import compile_terrain_map

logger = logging.getLogger(__name__)

SERVER_INFO: dict[str, str] = {"name": "stratum-mcp", "version": "1.0.0"}

_BASE_HARNESS_TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "harness_state",
        "description": "Return a snapshot of the Stratum runtime state, active topics, metrics, and MCP connections.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack": {"type": "string", "description": "Optional craft pack slug to compile in snapshot."},
            },
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "harness_send_turn",
        "description": "Send a user turn through PermanentThreadEngine and return the assistant reply and metrics.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "message": {"type": "string", "description": "User message to process."},
                "topic": {"type": "string", "description": "Optional explicit topic/node ID."},
                "lens": {"type": "string", "description": "Reasoning depth: fast, balanced, or rigorous."},
                "pack": {"type": "string", "description": "Optional craft pack slug."},
                "tools_mode": {"type": "string", "description": "Optional tools mode: none, readonly, or full."},
            },
            "required": ["message"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
    },
    {
        "name": "harness_inspect_node",
        "description": "Inspect one StackNode topic by node_id including memory, files read, and checkpoints.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string", "description": "Target topic/node identifier."},
            },
            "required": ["node_id"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "harness_rehome_turn",
        "description": "Move a turn slice to another StackNode at $0.00 cost.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "turn_id": {"type": "integer", "description": "Turn number to re-home."},
                "target_node_id": {"type": "string", "description": "Destination topic/node ID."},
            },
            "required": ["turn_id", "target_node_id"],
        },
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
    },
    {
        "name": "harness_audit_code",
        "description": "Run the deterministic Python AST architecture gate on a workspace path.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Workspace-relative file or directory (default 'stratum' or '.')."},
                "max_function_lines": {"type": "integer", "description": "Max allowed lines per function (default 90)."},
                "max_nesting_depth": {"type": "integer", "description": "Max allowed control-flow nesting depth (default 5)."},
            },
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "harness_audit_ui",
        "description": "Run the deterministic HTML/CSS UI repellor gate against raw HTML.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "html": {"type": "string", "description": "HTML/CSS document text to audit."},
                "use_taste_profile": {"type": "boolean", "description": "Apply saved TasteProfile rules (default true)."},
            },
            "required": ["html"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "harness_terrain",
        "description": "Compile a 0-LLM <100ms Zone B terrain map for a workspace directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Workspace-relative directory path (default '.')."},
            },
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "harness_budget",
        "description": "Return persistent global USD spend ledger status.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
)

_EVAL_APPROVE_TOOL: dict[str, Any] = {
    "name": "harness_approve",
    "description": "Resolve a pending ApprovalGate request (ONLY enabled in --eval-sandbox on temp/eval workspaces).",
    "inputSchema": {
        "type": "object",
        "properties": {
            "approval_id": {"type": "string", "description": "Pending approval ID."},
            "decision": {"type": "string", "description": "allow_once, allow_session_pattern, or deny."},
            "note": {"type": "string", "description": "Optional note."},
            "pattern": {"type": "string", "description": "Optional Tier-1 session pattern."},
        },
        "required": ["approval_id", "decision"],
    },
    "annotations": {"readOnlyHint": False, "destructiveHint": True},
}


def is_eval_sandbox_workspace(workspace_root: Path | str) -> bool:
    """Return True ONLY when `workspace_root` resides inside verified system temporary directories."""
    ws = Path(workspace_root).resolve()
    temp_roots = [Path(tempfile.gettempdir()).resolve(), Path("/tmp").resolve()]
    for tr in temp_roots:
        if ws == tr or tr in ws.parents:
            return True
    return False


def _rpc_ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_err(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": int(code), "message": str(message)}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _tool_result_payload(data: Any, *, is_error: bool = False) -> dict[str, Any]:
    text = data if isinstance(data, str) else json.dumps(data, indent=2, ensure_ascii=False)
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": data if isinstance(data, dict) else {"value": data},
        "isError": bool(is_error),
    }


def _make_mcp_observer_callback(
    runtime: Any,
    run_id: str,
    thread_id: str,
    explicit_topic: str | None,
) -> Any:
    seq_box = [0]

    def _on_mcp_event(ev: dict[str, Any]) -> None:
        seq_box[0] += 1
        etype = str(ev.get("type") or "")
        if etype == "route":
            runtime.active_runs.update_node(run_id, str(ev.get("node_id") or ""), str(ev.get("node_title") or ""), turn_id=ev.get("turn_id"))
            runtime.active_runs.update_phase(run_id, "running")
        elif etype == "tool_call":
            runtime.active_runs.record_tool(run_id, str(ev.get("name") or "tool"))
        elif etype in ("tool_result", "thought_delta", "approval_resolved"):
            runtime.active_runs.update_phase(run_id, "running")
        elif etype == "approval_required":
            runtime.active_runs.update_phase(run_id, "waiting for approval")
        elif etype == "text_delta":
            runtime.active_runs.update_snippet(run_id, str(ev.get("text") or ""))
        phase = "awaiting_approval" if etype == "approval_required" else ("completed" if etype == "done" else ("error" if etype == "error" else "streaming"))
        runtime.active_runs.publish_event(run_id, {
            "run_id": run_id, "thread_id": thread_id, "origin": "mcp", **ev,
            "turn_state": {"phase": phase, "seq": seq_box[0], "anchor_event_id": f"{run_id}:{seq_box[0]}", "topic_id": str(ev.get("node_id") or ev.get("topic_id") or explicit_topic or "")},
        })

    return _on_mcp_event


def _tool_send_turn(runtime: Any, args: dict[str, Any]) -> dict[str, Any]:
    message = str(args.get("message") or "").strip()
    if not message:
        return _tool_result_payload({"error": "Field 'message' must not be empty."}, is_error=True)
    explicit_topic = str(args.get("topic") or "").strip() or None
    pack_slug = str(args.get("pack") or runtime.active_pack_slug).strip() or "permanent_ops"
    lens = str(args.get("lens") or "balanced").strip().lower()
    thinking = {"fast": "low", "balanced": "medium", "rigorous": "high"}.get(lens, "medium")
    req_tools_mode = str(args.get("tools_mode") or ("full" if runtime.enable_tools_in_chat else "none")).strip()
    if req_tools_mode not in ("none", "readonly", "full"):
        req_tools_mode = "full"

    run_id = f"mcp_{uuid.uuid4().hex[:10]}"
    cancel_token = CancellationToken()
    steer_queue = SteerQueue(cancel_token=cancel_token)
    thread_id = getattr(runtime, "active_thread_id", "main")
    handle = ActiveRunHandle(
        run_id=run_id,
        node_id=explicit_topic or "",
        node_title=explicit_topic or "MCP Turn",
        steer_queue=steer_queue,
        cancel_token=cancel_token,
        thread_id=thread_id,
    )
    runtime.active_runs.register(handle)
    eff_offline = bool(runtime.effective_offline()) if hasattr(runtime, "effective_offline") else False
    runtime.active_runs.publish_event(run_id, {
        "type": "accepted", "run_id": run_id, "thread_id": thread_id,
        "phase": "routing", "topic_id": explicit_topic or "", "origin": "mcp",
        "turn_state": {"phase": "routing", "seq": 0, "anchor_event_id": f"{run_id}:0", "topic_id": explicit_topic or ""},
    })
    _on_mcp_event = _make_mcp_observer_callback(runtime, run_id, thread_id, explicit_topic)

    try:
        backend, distiller, search_fn, review_backend = runtime.build_live_backends(run_id=run_id)
        compiled = runtime.compile_active_stack(pack_slug=pack_slug, tools_mode=req_tools_mode)
        sys_prompt = compiled["system_instruction"] or "You are a concise, precise assistant."
        fast_sys = runtime.compile_fast_identity()["system_block"] if hasattr(runtime, "compile_fast_identity") else ""
        persona_reg = str(compiled.get("persona_register") or "stakes_calibrated")
        ws_tools = runtime.make_workspace_tools(
            tools_mode=req_tools_mode,
            search_fn=None if eff_offline else search_fn,
            run_id=run_id,
            cancel_token=cancel_token,
        )
        with runtime.state_lock:
            runtime.active_pack_slug = compiled["pack_slug"]
            runtime.engine.distiller = distiller
        router_backend = runtime.build_router_backend(run_id=run_id) if hasattr(runtime, "build_router_backend") else None
        fast_model = getattr(runtime, "fast_model", DEFAULT_DISTILLER_MODEL)
        res = runtime.engine.send_turn(
            message,
            backend=backend,
            model=runtime.model,
            fast_model=fast_model,
            system_instruction=sys_prompt,
            fast_system_instruction=fast_sys,
            explicit_topic=explicit_topic,
            thinking_level=thinking,
            lens=lens,
            stream=False,
            on_event=_on_mcp_event,
            tools=ws_tools,
            tools_mode=req_tools_mode,
            run_id=run_id,
            steer_queue=steer_queue,
            cancel_token=cancel_token,
            skill_registry=runtime.skill_registry,
            terrain=runtime.prefix_cache.terrain,
            taste_profile=runtime.taste_profile,
            profile_stack=runtime.profile_stack,
            review_backend=review_backend,
            router_backend=router_backend,
            persona_register=persona_reg,
            disable_web_search=eff_offline,
        )
        return _tool_result_payload({
            "run_id": res.run_id,
            "turn_id": res.turn_id,
            "node_id": res.node_id,
            "reply_text": res.reply_text,
            "working_context_tokens": res.working_context_tokens,
            "cost_usd": res.cost_usd,
            "halt_reason": res.halt_reason,
            "execution_tier": res.execution_tier,
            "timings": res.timings.to_dict() if res.timings is not None else None,
        })
    finally:
        runtime.active_runs.unregister(run_id)


def _tool_approve(runtime: Any, args: dict[str, Any]) -> dict[str, Any]:
    if not getattr(runtime, "eval_sandbox_active", False):
        return _tool_result_payload(
            {
                "error": (
                    "SAFETY_WALL_BLOCKED: harness_approve is strictly disabled unless started with "
                    "--eval-sandbox on a temp/eval workspace."
                )
            },
            is_error=True,
        )
    approval_id = str(args.get("approval_id") or "").strip()
    raw_dec = str(args.get("decision") or "deny").strip()
    if raw_dec not in ("allow_once", "allow_session_pattern", "deny"):
        return _tool_result_payload({"error": f"Invalid decision: {raw_dec!r}"}, is_error=True)
    dec_lit: Any = raw_dec
    ok = runtime.approval_gate.resolve(
        approval_id,
        ApprovalDecision(decision=dec_lit, note=str(args.get("note") or ""), pattern=str(args.get("pattern") or "")),
    )
    if not ok:
        return _tool_result_payload({"error": f"Pending approval not found: {approval_id!r}"}, is_error=True)
    return _tool_result_payload({"status": "resolved", "approval_id": approval_id, "decision": raw_dec})


def _dispatch_harness_tool(runtime: Any, name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "harness_state":
        return _tool_result_payload(runtime.snapshot_state(pack_slug=str(args.get("pack") or "") or None))
    if name == "harness_send_turn":
        return _tool_send_turn(runtime, args)
    if name == "harness_inspect_node":
        node_id = str(args.get("node_id") or "").strip()
        with runtime.state_lock:
            node = runtime.engine.nodes.get(node_id)
            if node is None:
                return _tool_result_payload({"error": f"Node not found: {node_id!r}"}, is_error=True)
            return _tool_result_payload(node.to_dict())
    if name == "harness_rehome_turn":
        turn_id = int(args["turn_id"])
        target = str(args.get("target_node_id") or "").strip()
        if not target:
            return _tool_result_payload({"error": "target_node_id is required."}, is_error=True)
        return _tool_result_payload(runtime.engine.rehome_turn(turn_id, target))
    if name == "harness_audit_code":
        raw_path = str(args.get("path") or ("stratum" if (runtime.workspace_root / "stratum").is_dir() else "."))
        target = runtime.resolve_safe_path(raw_path)
        rep = audit_python_tree(
            target,
            max_function_lines=int(args.get("max_function_lines") or 90),
            max_nesting_depth=int(args.get("max_nesting_depth") or 5),
        )
        return _tool_result_payload({"target": target.name, "report": rep.to_dict()})
    if name == "harness_audit_ui":
        html = str(args.get("html") or "")
        use_taste = bool(args.get("use_taste_profile", True))
        with runtime.state_lock:
            profile = runtime.taste_profile if use_taste else None
        rep = audit_ui_html(html, taste_profile=profile)
        return _tool_result_payload({"report": rep.to_dict()})
    if name == "harness_terrain":
        target = runtime.resolve_safe_path(str(args.get("path") or "."))
        rep = compile_terrain_map(target)
        return _tool_result_payload({"target": target.name, "report": rep.to_dict(), "markdown": rep.render_markdown()})
    if name == "harness_budget":
        st = runtime.snapshot_state()
        return _tool_result_payload(st["budget"])
    if name == "harness_approve":
        return _tool_approve(runtime, args)
    return _tool_result_payload({"error": f"Unknown harness MCP tool: {name!r}"}, is_error=True)


def _server_capabilities(runtime: Any) -> dict[str, Any]:
    return {
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "serverInfo": SERVER_INFO,
        "capabilities": {
            "tools": {"listChanged": False},
            "skills": {"listChanged": False},
            "stateless": True,
            "evalSandbox": bool(getattr(runtime, "eval_sandbox_active", False)),
        },
    }


def _list_harness_tools(runtime: Any) -> list[dict[str, Any]]:
    tools = list(_BASE_HARNESS_TOOLS)
    if getattr(runtime, "eval_sandbox_active", False):
        tools.append(_EVAL_APPROVE_TOOL)
    return tools


def handle_mcp_jsonrpc(runtime: Any, request_obj: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP 2026-07-28 request and return response dict (or None for notifications)."""
    if not isinstance(request_obj, dict):
        return _rpc_err(None, -32600, "Invalid Request: expected JSON object.")
    req_id = request_obj.get("id")
    method = str(request_obj.get("method") or "").strip()
    params = request_obj.get("params") if isinstance(request_obj.get("params"), dict) else {}

    if not method:
        return _rpc_err(req_id, -32600, "Invalid Request: missing 'method'.")
    if method == "notifications/initialized" or (method.startswith("notifications/") and "id" not in request_obj):
        return None
    if method == "ping":
        return _rpc_ok(req_id, {"status": "ok", "protocolVersion": MCP_PROTOCOL_VERSION})
    if method in ("server/discover", "initialize"):
        return _rpc_ok(req_id, _server_capabilities(runtime))
    if method == "tools/list":
        return _rpc_ok(req_id, {"tools": _list_harness_tools(runtime)})
    if method == "tools/call":
        tname = str(params.get("name") or "").strip()
        targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if not tname:
            return _rpc_err(req_id, -32602, "Invalid params: tools/call requires 'name'.")
        try:
            result = _dispatch_harness_tool(runtime, tname, targs)
            return _rpc_ok(req_id, result)
        except (KeyError, PermissionError, FileNotFoundError, ValueError, RuntimeError) as exc:
            return _rpc_ok(req_id, _tool_result_payload({"error": str(exc)}, is_error=True))
    if method == "skills/list":
        skills = runtime.skill_registry.list_skills()
        items = [
            {
                "slug": s.slug,
                "title": s.title,
                "uri": f"skill://{s.slug}",
                "keywords": list((s.triggers or {}).get("keywords", [])),
            }
            for s in skills
        ]
        return _rpc_ok(req_id, {"skills": items})
    if method == "skills/read":
        slug = str(params.get("slug") or params.get("uri") or "").replace("skill://", "").strip()
        sk = runtime.skill_registry.get(slug)
        if sk is None:
            return _rpc_err(req_id, -32602, f"Skill not found: {slug!r}")
        return _rpc_ok(req_id, {"slug": sk.slug, "title": sk.title, "content": sk.render_tail_block()})
    return _rpc_err(req_id, -32601, f"Method not found: {method!r}")


def run_mcp_stdio_server(runtime: Any, *, stdin: Any = None, stdout: Any = None) -> int:
    """Serve stateless MCP 2026-07-28 JSON-RPC 2.0 over newline-delimited stdio."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: dict[str, Any] | None = _rpc_err(None, -32700, f"Parse error: {exc}")
        else:
            resp = handle_mcp_jsonrpc(runtime, req)
        if resp is not None:
            out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out_stream.flush()
    return 0
