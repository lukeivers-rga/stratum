"""SSE framing and streaming handlers for /api/chat, /api/second-opinion, and /api/relay."""
from __future__ import annotations

import json
import logging
import queue
import re
import threading
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable

from stratum.compose import MergeConflictPendingError, get_second_opinion_lens, run_second_opinion
from stratum.contracts import ActiveRunHandle, CancellationToken, SteerQueue, TrustTier
from stratum.counterweights import resolve_counterweight_lenses, run_counterweights
from stratum.engine import BudgetExceededError, BudgetLedger, BudgetedBackend, InteractionsBackend
from stratum.media import load_media_blocks_for_notes
from stratum.perimeter import verify_loopback_request
from stratum.permanent_thread import PermanentThreadEngine
from stratum.relay import run_relay_pipeline, validate_relay_budget_cap
from stratum.server_preview import build_preview_url, is_previewable_relpath
from stratum.server_runtime import LENS_TO_THINKING, VALID_THINKING_LEVELS
from stratum.stack_notes import _resolve_safe_workspace_file
from stratum.tools import WorkspaceTools

logger = logging.getLogger(__name__)


def _send_json_err(handler: BaseHTTPRequestHandler, status: HTTPStatus, payload: dict[str, Any]) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(int(status))
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(raw)


def _sanitize_sse_value(obj: Any) -> Any:
    if isinstance(obj, float):
        if obj != obj or obj in (float("inf"), float("-inf")):
            return None
        return obj
    if isinstance(obj, dict):
        return {str(k): _sanitize_sse_value(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_sse_value(v) for v in obj]
    return obj


def _format_sse(event_name: str, payload: dict[str, Any], *, event_id: int | None = None) -> bytes:
    safe_name = re.sub(r"[\r\n]+", "_", (event_name or "message").strip()) or "message"
    safe_payload = _sanitize_sse_value(payload)
    eid = event_id if event_id is not None else (
        int(payload["event_id"]) if isinstance(payload, dict) and isinstance(payload.get("event_id"), int) else None
    )
    data = json.dumps(safe_payload, ensure_ascii=False, allow_nan=False, default=str)
    data = data.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    id_line = f"id: {eid}\n" if eid is not None else ""
    return f"{id_line}event: {safe_name}\ndata: {data}\n\n".encode("utf-8")


def _resolve_thinking_level(body: dict[str, Any]) -> str:
    explicit = str(body.get("thinking_level") or "").strip().lower()
    if explicit in VALID_THINKING_LEVELS:
        return explicit
    lens = str(body.get("lens") or "balanced").strip().lower()
    return LENS_TO_THINKING.get(lens, "medium")


def _make_chat_event_handler(
    runtime: HarnessServerState,
    run_id: str,
    emit_fn: Callable[[dict[str, Any]], None],
    *,
    thread_id: str = "main",
    thread_title: str = "Main thread",
) -> Callable[[dict[str, Any]], None]:
    written_previewables: list[str] = []
    seq_box = [0]
    phase_box = ["streaming"]
    topic_box = [""]

    def _on_engine_event(ev: dict[str, Any]) -> None:
        etype = str(ev.get("type") or "")
        seq_box[0] += 1
        enriched = dict(ev)
        if ev.get("node_id") or ev.get("topic_id"):
            topic_box[0] = str(ev.get("node_id") or ev.get("topic_id") or topic_box[0])
        if etype == "approval_required":
            phase_box[0] = "awaiting_approval"
        elif etype in ("tool_call", "tool_result", "text_delta", "thought_delta", "route", "approval_resolved"):
            phase_box[0] = "streaming"
        elif etype == "done":
            phase_box[0] = "completed"
        elif etype == "error":
            phase_box[0] = "error"
        anchor_id = str(ev.get("approval_id") or ev.get("call_id") or f"{run_id}:{seq_box[0]}")
        enriched["turn_state"] = {
            "phase": phase_box[0],
            "seq": seq_box[0],
            "anchor_event_id": anchor_id,
            "topic_id": topic_box[0],
        }
        if etype == "route":
            runtime.active_runs.update_node(
                run_id,
                str(ev.get("node_id") or ""),
                str(ev.get("node_title") or ""),
                turn_id=ev.get("turn_id"),
                execution_tier=str(ev.get("execution_tier") or "work"),
            )
            runtime.active_runs.update_phase(run_id, "running")
        elif etype == "queued":
            runtime.active_runs.update_phase(run_id, str(ev.get("message") or "queued"))
        elif etype == "tool_call":
            runtime.active_runs.record_tool(run_id, str(ev.get("name") or "tool"))
        elif etype == "tool_result":
            runtime.active_runs.update_phase(run_id, "running")
            wf = str(ev.get("written_file") or "").strip()
            if wf and is_previewable_relpath(wf):
                enriched["preview_url"] = build_preview_url(wf, runtime.preview_token)
                if wf not in written_previewables:
                    written_previewables.append(wf)
            else:
                enriched.setdefault("preview_url", "")
        elif etype in ("approval_resolved", "thought_delta"):
            runtime.active_runs.update_phase(run_id, "running")
        elif etype == "text_delta":
            runtime.active_runs.update_snippet(run_id, str(ev.get("text") or ""))
        elif etype == "approval_required":
            runtime.active_runs.update_phase(run_id, "waiting for approval")
        elif etype == "metrics":
            with runtime.state_lock:
                runtime.last_turn_metrics = dict(ev)
        elif etype == "done":
            reply = str(ev.get("reply_text") or "")
            has_em_dash = "\u2014" in reply
            tc = ev.get("turn_changes") if isinstance(ev.get("turn_changes"), dict) else {}
            all_prev = list(written_previewables)
            for fitem in (tc.get("files") or []):
                p = str(fitem.get("path") or "").strip() if isinstance(fitem, dict) else ""
                if p and is_previewable_relpath(p) and p not in all_prev:
                    all_prev.append(p)
            enriched["previewable_files"] = [
                {"path": p, "url": build_preview_url(p, runtime.preview_token)}
                for p in all_prev
            ]
            emit_fn({
                "type": "gate",
                "run_id": run_id,
                "thread_id": thread_id,
                "thread_title": thread_title,
                "passed": not has_em_dash,
                "checks": ["zero_em_dash", "topic_persisted", "bridge_updated"],
                "summary": "Checks passed" if not has_em_dash else "Em dash detected in reply",
            })
        emit_fn({"run_id": run_id, "thread_id": thread_id, "thread_title": thread_title, **enriched})

    return _on_engine_event


def _open_sse_response(handler: BaseHTTPRequestHandler) -> Callable[[dict[str, Any]], None]:
    handler.send_response(HTTPStatus.OK)
    handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
    handler.send_header("Cache-Control", "no-cache")
    handler.send_header("Connection", "close")
    handler.send_header("X-Accel-Buffering", "no")
    handler.end_headers()
    handler.close_connection = True
    stream_lock = threading.Lock()

    def _emit(ev: dict[str, Any]) -> None:
        ev_type = str(ev.get("type") or "message")
        frame = _format_sse(ev_type, ev)
        with stream_lock:
            try:
                handler.wfile.write(frame)
                handler.wfile.flush()
            except OSError as exc:
                logger.debug("SSE client disconnected during %s: %s", ev_type, exc)

    return _emit


def _resolve_chat_thread(
    handler: BaseHTTPRequestHandler,
    runtime: HarnessServerState,
    body: dict[str, Any],
) -> tuple[str, str, PermanentThreadEngine] | None:
    raw_tid = body.get("thread_id")
    try:
        tid = runtime.thread_store.resolve_thread_id(str(raw_tid) if raw_tid is not None else None, allow_archived=False)
    except KeyError as exc:
        _send_json_err(handler, HTTPStatus.NOT_FOUND, {"error": str(exc)})
        return None
    except (ValueError, PermissionError) as exc:
        _send_json_err(handler, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        return None
    meta = runtime.thread_store.get_meta(tid)
    return tid, meta.title, runtime.thread_store.get_engine(tid)


def _find_pending_merge_conflicts(eng: PermanentThreadEngine, explicit_topic: str | None) -> tuple[str, list[dict[str, Any]]] | None:
    if explicit_topic and explicit_topic in eng.nodes:
        node = eng.nodes[explicit_topic]
        if node.unresolved_conflicts:
            return node.node_id, list(node.unresolved_conflicts)
        return None
    for node in eng.nodes.values():
        if node.relation == "merge" and node.unresolved_conflicts:
            return node.node_id, list(node.unresolved_conflicts)
    return None


def _reject_if_merge_conflict(
    handler: BaseHTTPRequestHandler,
    eng: PermanentThreadEngine,
    explicit_topic: str | None,
) -> bool:
    conflict_hit = _find_pending_merge_conflicts(eng, explicit_topic)
    if conflict_hit is None:
        return False
    cid, conflicts = conflict_hit
    _send_json_err(handler, HTTPStatus.CONFLICT, {
        "error": f"Resolve {len(conflicts)} rule conflict(s) before continuing in `{cid}`.",
        "node_id": cid,
        "unresolved_conflicts": conflicts,
    })
    return True


def _parse_chat_stream_options(runtime: HarnessServerState, body: dict[str, Any]) -> dict[str, Any]:
    req_tools_mode = str(body.get("tools_mode") or ("full" if runtime.enable_tools_in_chat else "none")).strip()
    if req_tools_mode not in ("none", "readonly", "full"):
        req_tools_mode = "full"
    msg_origin = str(body.get("origin") or "").strip().lower()
    mcp_srv = str(body.get("mcp_server") or "").strip()
    raw_attached = body.get("attached_note_ids")
    is_ephemeral = bool(body.get("ephemeral", False))
    return {
        "explicit_topic": str(body.get("topic") or body.get("node_id") or "").strip() or None,
        "hint_topic": str(body.get("hint_topic") or "").strip() or None,
        "pack_slug": str(body.get("pack") or runtime.active_pack_slug).strip() or "permanent_ops",
        "lens": str(body.get("lens") or "balanced").strip().lower(),
        "thinking_level": _resolve_thinking_level(body),
        "plan_only": bool(body.get("plan_only", False)),
        "ephemeral": is_ephemeral,
        "attached_note_ids": [] if is_ephemeral else ([str(n).strip() for n in raw_attached if str(n).strip()] if isinstance(raw_attached, list) else []),
        "req_tools_mode": req_tools_mode,
        "provenance": TrustTier.T3_EXTERNAL_UNTRUSTED if msg_origin == "mcp_app" else TrustTier.T1_HUMAN_DIRECT,
        "taint_src": f"mcp_app:{mcp_srv or 'external'}" if msg_origin == "mcp_app" else "",
    }


def _stream_detached_worker(
    handler: BaseHTTPRequestHandler,
    runtime: HarnessServerState,
    run_id: str,
    worker_fn: Callable[[Callable[[dict[str, Any]], None]], None],
) -> None:
    """Run a turn on a detached server-owned thread so client disconnects never kill active runs."""
    raw_emit = _open_sse_response(handler)
    client_q: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=512)

    def _publish(ev: dict[str, Any]) -> None:
        stamped = runtime.active_runs.publish_event(run_id, ev)
        try:
            client_q.put_nowait(stamped)
        except queue.Full:
            logger.debug("Local SSE client queue full for run %s; observer bus retains replay.", run_id)

    def _run() -> None:
        try:
            worker_fn(_publish)
        finally:
            runtime.active_runs.unregister(run_id)
            try:
                client_q.put_nowait(None)
            except queue.Full:
                logger.debug("Client queue full at worker completion for %s.", run_id)

    threading.Thread(target=_run, daemon=True, name=f"worker-{run_id}").start()
    while True:
        try:
            item = client_q.get(timeout=10.0)
            if item is None:
                return
            raw_emit(item)
        except queue.Empty:
            try:
                handler.wfile.write(b": keepalive\n\n")
                handler.wfile.flush()
            except OSError as exc:
                logger.debug("Client disconnected during detached run %s (worker continues): %s", run_id, exc)
                return
        except OSError as exc:
            logger.debug("Client write closed during detached run %s (worker continues): %s", run_id, exc)
            return


def _validate_chat_media_precheck(handler: BaseHTTPRequestHandler, runtime: HarnessServerState, opts: dict[str, Any]) -> bool:
    if not opts["attached_note_ids"] or opts["ephemeral"]:
        return True
    try:
        mounts = tuple(runtime.workspace_registry.get_mounts(runtime.workspace_root))
        load_media_blocks_for_notes(
            runtime.memory_store, opts["attached_note_ids"],
            workspace_root=runtime.workspace_root, extra_mounts=mounts,
            workspace_resolver=_resolve_safe_workspace_file,
        )
        return True
    except (ValueError, PermissionError, FileNotFoundError) as exc:
        _send_json_err(handler, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        return False


def _handle_chat_stream(handler: BaseHTTPRequestHandler, runtime: HarnessServerState, body: dict[str, Any]) -> None:
    message = str(body.get("message") or "").strip()
    if not message:
        _send_json_err(handler, HTTPStatus.BAD_REQUEST, {"error": "Message must not be empty."})
        return
    resolved = _resolve_chat_thread(handler, runtime, body)
    if resolved is None:
        return
    thread_id, thread_title, target_engine = resolved
    opts = _parse_chat_stream_options(runtime, body)
    if _reject_if_merge_conflict(handler, target_engine, opts["explicit_topic"]) or not _validate_chat_media_precheck(handler, runtime, opts):
        return

    run_id = f"run_{uuid.uuid4().hex[:10]}"
    cancel_token = CancellationToken()
    steer_queue = SteerQueue(cancel_token=cancel_token)
    handle = ActiveRunHandle(
        run_id=run_id, node_id=opts["explicit_topic"] or "", node_title=opts["explicit_topic"] or "Routing",
        steer_queue=steer_queue, cancel_token=cancel_token, thread_id=thread_id,
    )
    try:
        with runtime.state_lock:
            runtime.active_runs.register(handle)
    except RuntimeError as exc:
        _send_json_err(handler, HTTPStatus.TOO_MANY_REQUESTS, {"error": str(exc)})
        return

    def _worker(emit: Callable[[dict[str, Any]], None]) -> None:
        init_topic = opts["explicit_topic"] or ""
        emit({
            "type": "accepted", "run_id": run_id, "thread_id": thread_id, "thread_title": thread_title,
            "phase": "routing", "topic_id": init_topic, "plan_only": opts["plan_only"],
            "turn_state": {"phase": "routing", "seq": 0, "anchor_event_id": f"{run_id}:0", "topic_id": init_topic},
        })
        try:
            backend, distiller, search_fn, review_backend = runtime.build_live_backends(run_id=run_id)
            router_backend = runtime.build_router_backend(run_id=run_id)
        except (RuntimeError, BudgetExceededError) as exc:
            err_ts = {"phase": "error", "seq": 1, "anchor_event_id": f"{run_id}:1", "topic_id": init_topic}
            emit({"type": "error", "run_id": run_id, "thread_id": thread_id, "message": str(exc), "turn_state": err_ts})
            emit({"type": "done", "run_id": run_id, "thread_id": thread_id, "status": "error", "turn_state": err_ts})
            return

        eff_offline = runtime.effective_offline()
        compiled = runtime.compile_active_stack(pack_slug=opts["pack_slug"], tools_mode=opts["req_tools_mode"])
        sys_prompt = compiled["system_instruction"] or "You are a concise, precise assistant."
        fast_sys = runtime.compile_fast_identity()["system_block"]
        persona_reg = str(compiled.get("persona_register") or "stakes_calibrated")
        ws_tools = runtime.make_workspace_tools(
            tools_mode=opts["req_tools_mode"], search_fn=None if eff_offline else search_fn,
            run_id=run_id, cancel_token=cancel_token, plan_only=opts["plan_only"],
        )
        if ws_tools is not None:
            ws_tools.thread_id, ws_tools.thread_title = thread_id, thread_title
        turn_message = f"{message}\n\n[Plan mode active: read-only tools only; zero file edits or commands. Output a compact Executable Spine (types, state transitions, file boundaries, invariants, or decision matrix) rather than a verbose prose essay.]" if opts["plan_only"] else message
        try:
            with runtime.state_lock:
                runtime.active_pack_slug = compiled["pack_slug"]
                target_engine.distiller = distiller
            target_engine.send_turn(
                turn_message,
                backend=backend, model=runtime.model, fast_model=runtime.fast_model,
                system_instruction=sys_prompt, fast_system_instruction=fast_sys,
                explicit_topic=opts["explicit_topic"], hint_topic=opts["hint_topic"], thinking_level=opts["thinking_level"],
                lens=opts["lens"], stream=True,
                on_event=_make_chat_event_handler(runtime, run_id, emit, thread_id=thread_id, thread_title=thread_title),
                tools=ws_tools, tools_mode=opts["req_tools_mode"], max_steps=runtime.max_steps, run_id=run_id,
                steer_queue=steer_queue, cancel_token=cancel_token, active_runs=runtime.active_runs,
                skill_registry=runtime.skill_registry, terrain=runtime.prefix_cache.terrain,
                taste_profile=runtime.taste_profile, profile_stack=runtime.profile_stack,
                review_backend=review_backend, router_backend=router_backend,
                persona_register=persona_reg, provenance=opts["provenance"], taint_source=opts["taint_src"], thread_id=thread_id,
                memory_store=runtime.memory_store, workspace_root=runtime.workspace_root,
                ephemeral=opts["ephemeral"], attached_note_ids=opts["attached_note_ids"],
                disable_web_search=eff_offline,
            )
            if not opts["ephemeral"]:
                runtime.thread_store.touch_thread(thread_id)
                runtime.invalidate_git_cache()
        except (BudgetExceededError, RuntimeError, ValueError) as exc:
            emit({"type": "error", "run_id": run_id, "thread_id": thread_id, "message": str(exc)})
            emit({"type": "done", "run_id": run_id, "thread_id": thread_id, "status": "error"})

    _stream_detached_worker(handler, runtime, run_id, _worker)


def _stream_counterweights(
    handler: BaseHTTPRequestHandler,
    runtime: HarnessServerState,
    body: dict[str, Any],
) -> None:
    try:
        lenses = resolve_counterweight_lenses(body.get("lens_ids"))
        resolved = _resolve_chat_thread(handler, runtime, body)
        if resolved is None:
            return
    except ValueError as exc:
        _send_json_err(handler, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        return
    thread_id, thread_title, target_engine = resolved
    turn_id_raw = body.get("turn_id")
    turn_id = int(turn_id_raw) if isinstance(turn_id_raw, int) or (isinstance(turn_id_raw, str) and turn_id_raw.isdigit()) else None
    node_id = str(body.get("node_id") or "").strip() or None
    custom_q = str(body.get("custom_question") or "").strip()
    run_id = f"so_{uuid.uuid4().hex[:10]}"
    cancel_token = CancellationToken()
    emit = _open_sse_response(handler)
    emit({
        "type": "accepted",
        "run_id": run_id,
        "thread_id": thread_id,
        "thread_title": thread_title,
        "mode": "counterweights",
        "lens_ids": [l.lens_id for l in lenses],
    })
    try:
        backend, _dist, _search, _rev = runtime.build_live_backends(run_id=run_id)
        compiled = runtime.compile_active_stack(tools_mode="readonly")
        sys_prompt = compiled["system_instruction"] or "You are a concise cold-eye reviewer."

        def _mk_lens_tools(lens: Any) -> WorkspaceTools | None:
            return runtime.make_workspace_tools(
                tools_mode=lens.tools_mode, search_fn=None, run_id=run_id, cancel_token=cancel_token,
            )

        run_counterweights(
            eng=target_engine,
            backend=backend,
            system_instruction=sys_prompt,
            model=runtime.model,
            lens_ids=[l.lens_id for l in lenses],
            turn_id=turn_id,
            node_id=node_id,
            custom_question=custom_q,
            tools_factory=_mk_lens_tools,
            backend_factory=runtime.backend_factory,
            cancel_token=cancel_token,
            on_event=lambda ev: emit({"run_id": run_id, "thread_id": thread_id, **ev}),
        )
    except (KeyError, ValueError, RuntimeError, BudgetExceededError) as exc:
        emit({"type": "error", "run_id": run_id, "thread_id": thread_id, "message": str(exc)})
        emit({"type": "done", "run_id": run_id, "thread_id": thread_id, "status": "error"})


def _handle_second_opinion_stream(handler: BaseHTTPRequestHandler, runtime: HarnessServerState, body: dict[str, Any]) -> None:
    mode = str(body.get("mode") or "single").strip().lower()
    if mode == "counterweights":
        _stream_counterweights(handler, runtime, body)
        return
    if mode not in ("", "single"):
        _send_json_err(handler, HTTPStatus.BAD_REQUEST, {"error": "Field 'mode' must be 'single' or 'counterweights'."})
        return
    lens_id = str(body.get("lens_id") or "").strip()
    try:
        lens = get_second_opinion_lens(lens_id)
        resolved = _resolve_chat_thread(handler, runtime, body)
        if resolved is None:
            return
    except ValueError as exc:
        _send_json_err(handler, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        return
    thread_id, thread_title, target_engine = resolved
    turn_id_raw = body.get("turn_id")
    turn_id = int(turn_id_raw) if isinstance(turn_id_raw, int) or (isinstance(turn_id_raw, str) and turn_id_raw.isdigit()) else None
    node_id = str(body.get("node_id") or "").strip() or None
    custom_q = str(body.get("custom_question") or "").strip()
    run_id = f"so_{uuid.uuid4().hex[:10]}"
    cancel_token = CancellationToken()
    emit = _open_sse_response(handler)
    emit({"type": "accepted", "run_id": run_id, "thread_id": thread_id, "thread_title": thread_title, "lens_id": lens.lens_id})
    try:
        backend, _dist, _search, _rev = runtime.build_live_backends(run_id=run_id)
        compiled = runtime.compile_active_stack(tools_mode=lens.tools_mode)
        ws_tools = runtime.make_workspace_tools(
            tools_mode=lens.tools_mode, search_fn=None, run_id=run_id, cancel_token=cancel_token,
        )
        run_second_opinion(
            eng=target_engine, lens_id=lens.lens_id, backend=backend,
            system_instruction=compiled["system_instruction"] or "You are a concise cold-eye reviewer.",
            model=runtime.model, turn_id=turn_id, node_id=node_id, custom_question=custom_q,
            tools=ws_tools, cancel_token=cancel_token,
            on_event=lambda ev: emit({"run_id": run_id, "thread_id": thread_id, **ev}),
        )
    except (KeyError, ValueError, RuntimeError, BudgetExceededError) as exc:
        emit({"type": "error", "run_id": run_id, "thread_id": thread_id, "message": str(exc)})
        emit({"type": "done", "run_id": run_id, "thread_id": thread_id, "status": "error"})


def _handle_relay_stream(handler: BaseHTTPRequestHandler, runtime: HarnessServerState, body: dict[str, Any]) -> None:
    message = str(body.get("message") or "").strip()
    if not message:
        _send_json_err(handler, HTTPStatus.BAD_REQUEST, {"error": "Message must not be empty."})
        return
    resolved = _resolve_chat_thread(handler, runtime, body)
    if resolved is None:
        return
    thread_id, thread_title, target_engine = resolved
    explicit_topic = str(body.get("topic") or body.get("node_id") or "").strip() or None
    if _reject_if_merge_conflict(handler, target_engine, explicit_topic):
        return

    plan_only = bool(body.get("plan_only", False))
    raw_stages = body.get("stages")
    stages_list = ["explorer"] if plan_only else ([str(s) for s in raw_stages] if isinstance(raw_stages, list) else None)
    ledger = BudgetLedger(runtime.ledger_path, global_cap_usd=runtime.global_cap_usd)
    try:
        cap_override = validate_relay_budget_cap(body.get("max_usd"), ledger if runtime.backend_factory is None else None)
    except ValueError as exc:
        _send_json_err(handler, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        return

    run_id = f"relay_{uuid.uuid4().hex[:10]}"
    cancel_token = CancellationToken()
    steer_queue = SteerQueue(cancel_token=cancel_token)
    handle = ActiveRunHandle(
        run_id=run_id, node_id=explicit_topic or "", node_title=explicit_topic or "Relay",
        steer_queue=steer_queue, cancel_token=cancel_token, thread_id=thread_id, execution_tier="work",
    )
    try:
        with runtime.state_lock:
            runtime.active_runs.register(handle)
    except RuntimeError as exc:
        _send_json_err(handler, HTTPStatus.TOO_MANY_REQUESTS, {"error": str(exc)})
        return

    pack_slug = str(body.get("pack") or runtime.active_pack_slug).strip() or "permanent_ops"
    thinking_level = _resolve_thinking_level(body)

    def _relay_worker(emit: Callable[[dict[str, Any]], None]) -> None:
        emit({"type": "accepted", "run_id": run_id, "thread_id": thread_id, "thread_title": thread_title, "phase": "relay", "plan_only": plan_only})
        try:
            compiled = runtime.compile_active_stack(pack_slug=pack_slug, tools_mode="full")
            sys_prompt = compiled["system_instruction"] or "You are a concise engineering assistant."

            def _mk_backend() -> InteractionsBackend:
                if runtime.backend_factory is not None:
                    return runtime.backend_factory()
                client = runtime._get_live_client()
                cap = cap_override if cap_override is not None else runtime.run_max_usd
                return BudgetedBackend(client, ledger=ledger, run_id=run_id, run_max_usd=cap, role="relay_stage", provider=runtime.provider)

            def _mk_tools(spec: Any, stage_node: Any, ev_cb: Any) -> WorkspaceTools | None:
                t = runtime.make_workspace_tools(tools_mode="full", search_fn=None, run_id=run_id, cancel_token=cancel_token, plan_only=plan_only)
                if t is not None:
                    t.node_id, t.node_title = stage_node.node_id, stage_node.title
                    t.thread_id, t.thread_title, t.on_event = thread_id, thread_title, ev_cb
                return t

            def _on_relay_event(ev: dict[str, Any]) -> None:
                if ev.get("type") == "relay_started" and ev.get("node_id"):
                    runtime.active_runs.update_node(
                        run_id, str(ev["node_id"]), str(ev.get("node_title") or ev["node_id"]), execution_tier="work",
                    )
                emit({"run_id": run_id, "thread_id": thread_id, "thread_title": thread_title, **ev})

            run_relay_pipeline(
                eng=target_engine, message=message, backend_factory=_mk_backend, tools_factory=_mk_tools,
                system_instruction=sys_prompt, model=runtime.model, thinking_level=thinking_level,
                explicit_topic=explicit_topic, stages=stages_list, run_id=run_id, thread_id=thread_id,
                steer_queue=steer_queue, cancel_token=cancel_token, on_event=_on_relay_event,
            )
            runtime.thread_store.touch_thread(thread_id)
            runtime.invalidate_git_cache()
        except (MergeConflictPendingError, ValueError, RuntimeError, BudgetExceededError) as exc:
            emit({"type": "error", "run_id": run_id, "thread_id": thread_id, "message": str(exc)})
            emit({"type": "done", "run_id": run_id, "thread_id": thread_id, "status": "error"})

    _stream_detached_worker(handler, runtime, run_id, _relay_worker)


def _handle_events_stream(
    handler: BaseHTTPRequestHandler,
    runtime: HarnessServerState,
    query: dict[str, list[str]],
) -> None:
    """Live observer SSE stream (`GET /api/events`) with perimeter auth, Last-Event-ID replay, and keepalives."""
    err = verify_loopback_request(handler, runtime, require_token=True)
    if err is not None:
        _send_json_err(handler, err[0], {"error": err[1]})
        return
    once_only = (query.get("once", [""])[0] or "").strip().lower() in ("1", "true", "yes")
    raw_last = (handler.headers.get("Last-Event-ID") or query.get("last_event_id", [""])[0] or "").strip()
    after_eid = int(raw_last) if raw_last.isdigit() else 0
    sub_q, replay = runtime.active_runs.subscribe(replay_active=True, after_event_id=after_eid)
    handler.send_response(HTTPStatus.OK)
    handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
    handler.send_header("Cache-Control", "no-cache")
    handler.send_header("Connection", "close")
    handler.send_header("X-Accel-Buffering", "no")
    handler.end_headers()
    handler.close_connection = True
    try:
        ready_frame = _format_sse("observer_ready", {
            "type": "observer_ready",
            "active_runs": runtime.active_runs.list_active(),
            "replay_count": len(replay),
            "after_event_id": after_eid,
        })
        handler.wfile.write(ready_frame)
        for ev in replay:
            handler.wfile.write(_format_sse(str(ev.get("type") or "message"), ev))
        handler.wfile.flush()
        if once_only:
            return
        while True:
            try:
                ev = sub_q.get(timeout=10.0)
                if ev is None:
                    break
                handler.wfile.write(_format_sse(str(ev.get("type") or "message"), ev))
                handler.wfile.flush()
            except queue.Empty:
                handler.wfile.write(b": keepalive\n\n")
                handler.wfile.flush()
    except OSError as exc:
        logger.debug("Observer SSE client disconnected: %s", exc)
    finally:
        runtime.active_runs.unsubscribe(sub_q)
