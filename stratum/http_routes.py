"""Declarative HTTP route table, shared auth/error middleware, and static asset serving."""
from __future__ import annotations

import json
import logging
import mimetypes
import re
import urllib.parse
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable

from stratum.compose import (
    combine_topics_to_thread,
    fold_second_opinion_back,
    fold_thread_back_to_parent,
    list_second_opinion_lenses,
    promote_node_to_thread,
    remember_turn_as_rule,
    resolve_merge_conflicts,
    split_topic_from_turn,
)
from stratum.contracts import ApprovalDecision, SteerMessage
from stratum.gates import audit_python_tree, audit_ui_html
from stratum.git_ops import GitConflictError, RollbackConflictError
from stratum.mcp_client import MCP_PROTOCOL_VERSION
from stratum.mcp_server import handle_mcp_jsonrpc
from stratum.media import MAX_MEDIA_BODY_BYTES, handle_media_artifact_get
from stratum.perimeter import verify_loopback_request
from stratum.profile_stack import ProfileTrait
from stratum.security import is_within as _is_within
from stratum.server_preview import _handle_preview_get, _send_json
from stratum.stack_notes import _resolve_safe_workspace_file
from stratum.server_runtime import (
    MAX_JSON_BODY_BYTES,
    STATIC_CONTENT_TYPES,
    WEB_DIR,
    _NODE_PIN_RE,
    _NODE_PROMOTE_RE,
    _RUN_ACTION_RE,
    _THREAD_EXPORT_RE,
    _THREAD_FOLDBACK_RE,
    _THREAD_PATCH_RE,
    _TURN_DIFF_RE,
    _TURN_REHOME_RE,
    _TURN_REMEMBER_RE,
    _TURN_ROLLBACK_RE,
    _TURN_SPLIT_RE,
    _package_version,
)
from stratum.server_streams import (
    _handle_chat_stream,
    _handle_events_stream,
    _handle_relay_stream,
    _handle_second_opinion_stream,
)
from stratum.skills import SkillPack, lint_skills
from stratum.taste import TasteProfile, compile_editorial_feedback
from stratum.terrain import compile_terrain_map

logger = logging.getLogger(__name__)


def _read_json_body(handler: BaseHTTPRequestHandler, *, max_bytes: int = MAX_JSON_BODY_BYTES) -> dict[str, Any]:
    raw_len = handler.headers.get("Content-Length") or "0"
    length = int(raw_len)
    if length < 0 or length > max_bytes:
        raise ValueError("Request body exceeds maximum allowed size.")
    if length == 0:
        return {}
    raw = handler.rfile.read(length)
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("JSON body must be an object.")
    return parsed


def _verify_mutating_request(handler: BaseHTTPRequestHandler, runtime: Any) -> tuple[HTTPStatus, str] | None:
    return verify_loopback_request(handler, runtime, require_token=True, require_json_ct=True)


def _inject_session_token_meta(html_bytes: bytes, session_token: str) -> bytes:
    html_text = html_bytes.decode("utf-8", errors="replace")
    meta_tag = f'  <meta name="stratum-session-token" content="{session_token}">\n'
    if "</head>" in html_text:
        return html_text.replace("</head>", meta_tag + "</head>", 1).encode("utf-8")
    return (meta_tag + html_text).encode("utf-8")


def _serve_static_asset(handler: BaseHTTPRequestHandler, url_path: str, session_token: str = "") -> None:
    rel = "index.html" if url_path in ("/", "") else url_path.lstrip("/")
    if rel.startswith("web/"):
        rel = rel[4:]
    target = (WEB_DIR / rel).resolve()
    if not _is_within(target, WEB_DIR.resolve()) or not target.is_file():
        _send_json(handler, HTTPStatus.NOT_FOUND, {"error": f"Asset not found: {url_path}"})
        return
    ctype = STATIC_CONTENT_TYPES.get(target.suffix.lower()) or (mimetypes.guess_type(target.name)[0] or "application/octet-stream")
    data = target.read_bytes()
    if target.name == "index.html" and session_token:
        data = _inject_session_token_meta(data, session_token)
    handler.send_response(HTTPStatus.OK)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("Cache-Control", "no-store" if target.name == "index.html" else "no-cache")
    handler.end_headers()
    handler.wfile.write(data)


def _run_json_route(handler: BaseHTTPRequestHandler, fn: Callable[[], Any]) -> None:
    """Unified exception-to-HTTP-status middleware for JSON API endpoints."""
    try:
        result = fn()
        if isinstance(result, tuple) and len(result) == 2 and isinstance(result[0], HTTPStatus):
            _send_json(handler, result[0], result[1])
        else:
            _send_json(handler, HTTPStatus.OK, result)
    except RollbackConflictError as exc:
        _send_json(handler, HTTPStatus.CONFLICT, {"error": str(exc), "conflicts": exc.conflicts})
    except GitConflictError as exc:
        _send_json(handler, HTTPStatus.CONFLICT, {"error": str(exc)})
    except (KeyError, FileNotFoundError) as exc:
        _send_json(handler, HTTPStatus.NOT_FOUND, {"error": str(exc)})
    except PermissionError as exc:
        _send_json(handler, HTTPStatus.FORBIDDEN, {"error": str(exc)})
    except ValueError as exc:
        _send_json(handler, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
    except RuntimeError as exc:
        msg = str(exc)
        st = HTTPStatus.CONFLICT if msg.startswith("ACTIVE_RUNS_CONFLICT:") else HTTPStatus.INTERNAL_SERVER_ERROR
        _send_json(handler, st, {"error": msg})
    except OSError as exc:
        _send_json(handler, HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})


def _qstr(query: dict[str, list[str]], key: str, default: str = "") -> str:
    return (query.get(key, [default])[0] or default).strip()


def _qint(query: dict[str, list[str]], key: str, default: int) -> int:
    raw = _qstr(query, key)
    return int(raw) if raw.isdigit() else default


def _qbool(query: dict[str, list[str]], key: str) -> bool:
    return _qstr(query, key).lower() in ("1", "true", "yes")


def _get_state(rt: HarnessServerState, q: dict[str, list[str]]) -> dict[str, Any]:
    return rt.snapshot_state(
        pack_slug=_qstr(q, "pack") or None,
        thread_id=_qstr(q, "thread") or None,
        timeline_limit=_qint(q, "timeline_limit", 80),
    )


def _get_timings(rt: HarnessServerState, q: dict[str, list[str]]) -> dict[str, Any]:
    tid = rt.thread_store.resolve_thread_id(_qstr(q, "thread") or None, allow_archived=True)
    entries = rt.thread_store.get_engine(tid).load_recent_timings(limit=_qint(q, "limit", 50))
    return {"thread_id": tid, "entries": entries, "latest": entries[-1] if entries else None}


def _get_traces(rt: HarnessServerState, q: dict[str, list[str]]) -> dict[str, Any]:
    rel = _qstr(q, "path")
    if not rel:
        raise ValueError("Query param 'path' is required.")
    target = rt.thread_store.resolve_trace_path(rel, _qstr(q, "thread") or None)
    return {"path": rel, "content": target.read_text(encoding="utf-8")}


def _handle_taste_post(runtime: HarnessServerState, body: dict[str, Any]) -> dict[str, Any]:
    action = str(body.get("action") or "compile").strip().lower()
    with runtime.state_lock:
        revision_dict: dict[str, Any] | None = None
        if action == "reset":
            runtime.taste_profile = TasteProfile(name="none")
            if runtime.taste_path.is_file():
                runtime.taste_path.unlink()
        elif action == "remove_repellor":
            rid = str(body.get("rule_id") or "").strip()
            runtime.taste_profile.repellors = [r for r in runtime.taste_profile.repellors if r.rule_id != rid]
            runtime.save_taste_profile()
        elif action == "remove_attractor":
            tid = str(body.get("token_id") or "").strip()
            runtime.taste_profile.attractor_checks = [c for c in runtime.taste_profile.attractor_checks if c.token_id != tid]
            runtime.save_taste_profile()
        else:
            feedback = str(body.get("feedback") or "").strip()
            if not feedback:
                raise ValueError("Field 'feedback' is required to compile editorial taste.")
            rev = compile_editorial_feedback(runtime.taste_profile, feedback)
            runtime.save_taste_profile()
            revision_dict = rev.to_dict()
        enabled = runtime.taste_profile.is_configured()
        return {
            "taste": {**runtime.taste_profile.to_dict(), "enabled": enabled},
            "zone_a_block": runtime.taste_profile.render_zone_a_block() if enabled else "",
            "revision": revision_dict,
        }


def _handle_run_control(runtime: HarnessServerState, run_id: str, action: str, body: dict[str, Any]) -> tuple[HTTPStatus, dict[str, Any]]:
    if action == "approve":
        approval_id = str(body.get("approval_id") or "").strip()
        raw_dec = str(body.get("decision") or "deny").strip()
        if raw_dec not in ("allow_once", "allow_session_pattern", "deny"):
            raise ValueError(f"Invalid approval decision: {raw_dec!r}")
        ok = runtime.approval_gate.resolve(
            approval_id,
            ApprovalDecision(
                decision=raw_dec,  # type: ignore[arg-type]
                note=str(body.get("note") or ""),
                pattern=str(body.get("pattern") or ""),
                approval_nonce=str(body.get("approval_nonce") or ""),
            ),
        )
        if not ok:
            raise KeyError(f"Pending approval not found: {approval_id!r}")
        return HTTPStatus.OK, {"status": "resolved", "approval_id": approval_id, "decision": raw_dec}

    handle = runtime.active_runs.get(run_id)
    if handle is None:
        raise KeyError(f"Active run not found: {run_id!r}")
    if action == "cancel":
        preserve = bool(body.get("preserve_partial", True))
        handle.steer_queue.abort(preserve_partial=preserve)
        return HTTPStatus.OK, {"status": "cancelling", "run_id": run_id, "preserve_partial": preserve}

    kind = str(body.get("kind") or "guidance").strip()
    if kind not in ("guidance", "pause", "resume", "abort"):
        raise ValueError(f"Invalid steer kind: {kind!r}")
    msg = SteerMessage(steer_id=f"st_{uuid.uuid4().hex[:8]}", kind=kind, text=str(body.get("text") or "").strip())  # type: ignore[arg-type]
    handle.steer_queue.push(msg)
    return HTTPStatus.OK, {"status": "queued", "run_id": run_id, "steer_id": msg.steer_id, "kind": kind}


def _handle_profile_mutation(runtime: HarnessServerState, method: str, body: dict[str, Any]) -> dict[str, Any]:
    with runtime.state_lock:
        if method == "POST":
            if "auto_learning_paused" in body and "statement" not in body:
                runtime.profile_stack.auto_learning_paused = bool(body["auto_learning_paused"])
                runtime.profile_stack.save()
                return {"profile": runtime.profile_stack.to_dict()}
            trait = ProfileTrait(
                trait_id=str(body.get("trait_id") or f"pref_{uuid.uuid4().hex[:8]}").strip(),
                dimension=str(body.get("dimension") or "communication_cadence"),
                scope=str(body.get("scope") or "global"),
                polarity=str(body.get("polarity") or "attractor"),
                statement=str(body.get("statement") or "").strip(),
                status=str(body.get("status") or "confirmed"),
                confidence=0.90,
            )
            saved = runtime.profile_stack.add_or_reinforce(trait)
            return {"trait": saved.to_dict(), "profile": runtime.profile_stack.to_dict()}

        trait_id = str(body.get("trait_id") or "").strip()
        if not trait_id:
            raise ValueError("Field 'trait_id' is required.")
        if method == "PATCH":
            updated = runtime.profile_stack.update_trait(
                trait_id, status=body.get("status"), statement=body.get("statement"), scope=body.get("scope"),
            )
            if updated is None:
                raise KeyError(f"Preference not found: {trait_id!r}")
            return {"trait": updated.to_dict(), "profile": runtime.profile_stack.to_dict()}

        if not runtime.profile_stack.delete_trait(trait_id):
            raise KeyError(f"Preference not found: {trait_id!r}")
        return {"deleted": trait_id, "profile": runtime.profile_stack.to_dict()}


def _handle_prompts_mutation(runtime: HarnessServerState, path: str, body: dict[str, Any]) -> tuple[HTTPStatus, dict[str, Any]]:
    action = str(body.get("action") or "").strip().lower()
    with runtime.state_lock:
        if path == "/api/prompts/select":
            persona = body.get("persona")
            inc_ref = body.get("include_reference_manual")
            runtime.prompt_loader.select_active(
                persona=str(persona) if persona is not None else None,
                include_reference_manual=bool(inc_ref) if inc_ref is not None else None,
            )
            payload = runtime.snapshot_prompts_payload(include_content=True)
            payload["status"] = "selected"
            return HTTPStatus.OK, payload
        is_persona = path == "/api/prompts/persona"
        slug = str(body.get("slug") or runtime.prompt_loader.active_persona_slug()).strip() if is_persona else "core_mechanics"
        if action == "reset":
            runtime.prompt_loader.reset_persona(slug) if is_persona else runtime.prompt_loader.reset_core()
            payload = runtime.snapshot_prompts_payload(include_content=True)
            payload["reset"] = slug
            return HTTPStatus.OK, payload
        content = str(body.get("content") or "")
        report = runtime.prompt_loader.save_persona(slug, content) if is_persona else runtime.prompt_loader.save_core(content)
        if not report.ok:
            fallback = "Persona validation failed." if is_persona else "Core mechanics validation failed."
            return HTTPStatus.BAD_REQUEST, {"error": report.errors[0].message if report.errors else fallback, "lint": report.to_dict()}
        payload = runtime.snapshot_prompts_payload(include_content=True)
        payload["saved"] = slug
        payload["lint"] = report.to_dict()
        return HTTPStatus.OK, payload


def _handle_rehome(rt: HarnessServerState, turn_id: int, body: dict[str, Any]) -> dict[str, Any]:
    tid = rt.thread_store.resolve_thread_id(str(body.get("thread_id") or "").strip() or None, allow_archived=False)
    eng = rt.thread_store.get_engine(tid)
    target_id = str(body.get("target_node_id") or "").strip()
    if not target_id and body.get("action") == "attach_previous":
        with rt.state_lock:
            prev = [e.node_id for e in eng.events if e.role == "user" and e.turn_id < turn_id]
            target_id = prev[-1] if prev else ""
    if not target_id:
        raise ValueError("Target topic is required for re-homing.")
    res = eng.rehome_turn(turn_id, target_id)
    res["memory_records_rehomed"] = rt.memory_store.rehome_turn_records(thread_id=tid, turn_id=turn_id, target_node_id=target_id)
    return res


def _handle_node_pin(rt: HarnessServerState, node_id: str, body: dict[str, Any]) -> dict[str, Any]:
    with rt.state_lock:
        node = rt.engine.nodes.get(node_id)
        if node is None:
            raise KeyError(f"Topic not found: {node_id!r}")
        if "pinned_to_index" in body:
            node.pinned_to_index = bool(body["pinned_to_index"])
        if "drop_fact" in body:
            fact = str(body["drop_fact"])
            node.pinned_facts = [f for f in node.pinned_facts if f != fact]
            node.pinned_constraints = [c for c in node.pinned_constraints if c.text != fact]
            rt.engine.pinned_constraints = [c for c in rt.engine.pinned_constraints if not (c.get("topic_id") == node_id and c.get("text") == fact)]
        rt.engine._save_topic(node)  # noqa: SLF001
        return {"node_id": node_id, "pinned_to_index": node.pinned_to_index}


def _handle_skills_post(rt: HarnessServerState, body: dict[str, Any]) -> dict[str, Any]:
    if str(body.get("action") or "save").strip().lower() == "lint":
        return {"lint": lint_skills(rt.skill_registry.list_skills())}
    raw_skill = body.get("skill")
    if not isinstance(raw_skill, dict):
        raise ValueError("Field 'skill' object is required.")
    try:
        pack = SkillPack.from_dict(raw_skill)
        rt.skill_registry.save(pack, enforce_lint=True, to_override=True)
    except KeyError as exc:
        raise ValueError(f"Missing required skill field: {exc}") from exc
    skills = rt.skill_registry.list_skills()
    return {"saved": pack.slug, "skills": [s.to_dict() for s in skills], "lint": lint_skills(skills)}


def _handle_audit_code(rt: HarnessServerState, body: dict[str, Any]) -> dict[str, Any]:
    raw_path = body.get("path") or ("stratum" if (rt.workspace_root / "stratum").is_dir() else ".")
    target = rt.resolve_safe_path(str(raw_path))
    rep = audit_python_tree(target, max_function_lines=int(body.get("max_function_lines") or 90), max_nesting_depth=int(body.get("max_nesting_depth") or 5))
    return {"target": target.name, "report": rep.to_dict()}


def _handle_terrain(rt: HarnessServerState, body: dict[str, Any]) -> dict[str, Any]:
    target = rt.resolve_safe_path(body.get("path"))
    rep = compile_terrain_map(target)
    return {"target": target.name, "report": rep.to_dict(), "markdown": rep.render_markdown()}


def _handle_audit_ui(rt: HarnessServerState, body: dict[str, Any]) -> dict[str, Any]:
    with rt.state_lock:
        profile = rt.taste_profile if bool(body.get("use_taste_profile", True)) else None
    rep = audit_ui_html(str(body.get("html") or ""), taste_profile=profile)
    return {"report": rep.to_dict(), "profile_name": profile.name if profile else None}


def _thread_envelope(rt: HarnessServerState, extra: dict[str, Any]) -> dict[str, Any]:
    return {**extra, "active_thread_id": rt.active_thread_id, "threads": rt.thread_store.list_threads(rt.active_runs), "state": rt.snapshot_state()}


def _post_threads_create(rt: HarnessServerState, b: dict[str, Any]) -> dict[str, Any]:
    raw_src = b.get("source_node_ids")
    meta = rt.thread_store.create_thread(
        title=str(b.get("title") or ""), origin=str(b.get("origin") or "root"),
        source_node_ids=[str(s) for s in raw_src] if isinstance(raw_src, list) else None, activate=True,
    )
    return _thread_envelope(rt, {"thread": meta.to_dict()})


def _post_threads_select(rt: HarnessServerState, b: dict[str, Any]) -> dict[str, Any]:
    tid = str(b.get("thread_id") or "").strip()
    if not tid:
        raise ValueError("Field 'thread_id' is required.")
    rt.thread_store.select_thread(tid)
    return _thread_envelope(rt, {})


def _post_topics_combine(rt: HarnessServerState, b: dict[str, Any]) -> dict[str, Any]:
    raw_ids = b.get("node_ids")
    if not isinstance(raw_ids, list):
        raise ValueError("Field 'node_ids' must be a list of topic IDs.")
    return _thread_envelope(rt, combine_topics_to_thread(rt.thread_store, node_ids=[str(x) for x in raw_ids], source_thread_id=b.get("thread_id"), title=str(b.get("title") or "")))


def _post_conflicts_resolve(rt: HarnessServerState, b: dict[str, Any]) -> dict[str, Any]:
    raw_res = b.get("resolutions")
    if not isinstance(raw_res, list):
        raise ValueError("Field 'resolutions' must be a list.")
    res = resolve_merge_conflicts(rt.thread_store, resolutions=raw_res, thread_id=b.get("thread_id"), node_id=b.get("node_id"))
    return {**res, "state": rt.snapshot_state()}


# Declarative Route Tables (zero /api/demos* runtime routes)
GET_EXACT_ROUTES: dict[str, Callable[[HarnessServerState, dict[str, list[str]]], Any]] = {
    "/api/health": lambda rt, _q: {"status": "ok", "version": _package_version(), "workspace_name": rt.workspace_root.name, "provider": rt.provider, "model": rt.model, "api_key": rt.check_api_key_status(), "update_available": rt.get_update_available()},
    "/api/onboarding": lambda rt, _q: rt.onboarding_status(),
    "/api/state": _get_state,
    "/api/threads": lambda rt, _q: {"active_thread_id": rt.active_thread_id, "threads": rt.thread_store.list_threads(rt.active_runs)},
    "/api/timings": _get_timings,
    "/api/taste": lambda rt, _q: (lambda on: {"taste": {**rt.taste_profile.to_dict(), "enabled": on}, "zone_a_block": rt.taste_profile.render_zone_a_block() if on else ""})(rt.taste_profile.is_configured()),
    "/api/skills": lambda rt, _q: (lambda sk: {"skills": [s.to_dict() for s in sk], "lint": lint_skills(sk)})(rt.skill_registry.list_skills()),
    "/api/profile": lambda rt, _q: {"profile": rt.profile_stack.to_dict()},
    "/api/lenses": lambda _rt, _q: {"lenses": list_second_opinion_lenses()},
    "/api/prompts": lambda rt, _q: rt.snapshot_prompts_payload(include_content=True),
    "/api/workspaces": lambda rt, _q: rt.workspace_snapshot(),
    "/api/workspace/files": lambda rt, q: rt.list_workspace_files(query=_qstr(q, "q"), limit=_qint(q, "limit", 50)),
    "/api/git/status": lambda rt, q: rt.git_status(force_refresh=_qbool(q, "refresh")),
    "/api/git/diff": lambda rt, q: rt.git_diff(rel_path=_qstr(q, "path")),
    "/api/search": lambda rt, q: rt.search_workspace(q.get("q", [""])[0], limit=_qint(q, "limit", 20)),
    "/api/usage": lambda rt, _q: rt.usage_history(),
    "/api/memory": lambda rt, q: rt.memory_snapshot(thread_id=_qstr(q, "thread_id") or _qstr(q, "thread") or None, node_id=_qstr(q, "node_id") or None, include_history=_qbool(q, "include_history")),
    "/api/memory/history": lambda rt, q: rt.memory_history(memory_id=_qstr(q, "memory_id"), subject_key=_qstr(q, "subject_key"), note_id=_qstr(q, "note_id")),
    "/api/timeline": lambda rt, q: rt.timeline_page(
        thread_id=_qstr(q, "thread_id") or _qstr(q, "thread") or None,
        before_turn=int(_qstr(q, "before_turn")) if _qstr(q, "before_turn").isdigit() else None,
        around_turn=int(_qstr(q, "around_turn")) if _qstr(q, "around_turn").isdigit() else None,
        limit=_qint(q, "limit", 80),
    ),
    "/api/permissions": lambda rt, _q: {"patterns": rt.approval_gate.permissions.list_patterns(), "pending": rt.approval_gate.list_pending(), "policy": rt.policy_snapshot()},
    "/api/mcp": lambda rt, _q: rt.mcp_registry.status_snapshot(),
    "/api/traces": _get_traces,
}

GET_REGEX_ROUTES: tuple[tuple[re.Pattern[str], Callable[[HarnessServerState, re.Match[str], dict[str, list[str]]], Any]], ...] = (
    (_TURN_DIFF_RE, lambda rt, m, q: rt.turn_diff(int(m.group(1)), thread_id=_qstr(q, "thread") or None)),
)

POST_EXACT_ROUTES: dict[str, Callable[[HarnessServerState, dict[str, Any]], Any]] = {
    "/api/mcp/refresh": lambda rt, _b: (rt.mcp_registry.refresh_all(), rt.mcp_registry.status_snapshot())[1],
    "/api/prompts/select": lambda rt, b: _handle_prompts_mutation(rt, "/api/prompts/select", b),
    "/api/threads": _post_threads_create,
    "/api/threads/select": _post_threads_select,
    "/api/thread/reset": lambda rt, _b: {"status": "reset", "metrics": rt.reset_thread()},
    "/api/terrain/refresh": lambda rt, _b: (lambda r: {"terrain_snapshot_id": r[1], "report": r[0].to_dict() if r[0] else None})(rt.prefix_cache.refresh_terrain()),
    "/api/terrain": _handle_terrain,
    "/api/audit-code": _handle_audit_code,
    "/api/audit-ui": _handle_audit_ui,
    "/api/taste": _handle_taste_post,
    "/api/skills": _handle_skills_post,
    "/api/profile": lambda rt, b: _handle_profile_mutation(rt, "POST", b),
    "/api/onboarding/complete": lambda rt, b: rt.complete_onboarding(b),
    "/api/topics/combine": _post_topics_combine,
    "/api/topics/conflicts/resolve": _post_conflicts_resolve,
    "/api/second-opinion/fold-back": lambda rt, b: {**fold_second_opinion_back(rt.thread_store, target_node_id=str(b.get("target_node_id") or ""), lens_label=str(b.get("lens_label") or "Second Opinion"), findings_text=str(b.get("findings_text") or ""), target_turn_id=b.get("target_turn_id"), thread_id=b.get("thread_id")), "state": rt.snapshot_state()},
    "/api/workspaces/switch": lambda rt, b: rt.switch_workspace(workspace_id=str(b.get("workspace_id") or ""), path=str(b.get("path") or "")),
    "/api/workspaces/create": lambda rt, b: rt.create_workspace(str(b.get("path") or "")),
    "/api/workspaces/mounts": lambda rt, b: rt.mutate_mounts(b),
    "/api/permissions": lambda rt, b: rt.mutate_permissions(b),
    "/api/permissions/trust-project": lambda rt, b: rt.trust_project_policy(b),
    "/api/git/branch": lambda rt, b: rt.git_branch(b),
    "/api/git/commit": lambda rt, b: rt.git_commit(b),
    "/api/memory/attach": lambda rt, b: rt.attach_memory_artifact(b),
    "/api/artifacts/attach": lambda rt, b: rt.attach_memory_artifact(b),
    "/api/memory/forget": lambda rt, b: rt.forget_memory(b),
}

POST_REGEX_ROUTES: tuple[tuple[re.Pattern[str], Callable[[HarnessServerState, re.Match[str], dict[str, Any]], Any]], ...] = (
    (_RUN_ACTION_RE, lambda rt, m, b: _handle_run_control(rt, m.group(1), m.group(2), b)),
    (_TURN_REHOME_RE, lambda rt, m, b: _handle_rehome(rt, int(m.group(1)), b)),
    (_TURN_SPLIT_RE, lambda rt, m, b: {**split_topic_from_turn(rt.thread_store, turn_id=int(m.group(1)), thread_id=b.get("thread_id"), title=str(b.get("title") or "")), "state": rt.snapshot_state()}),
    (_TURN_REMEMBER_RE, lambda rt, m, b: remember_turn_as_rule(rt.thread_store, rt.profile_stack, turn_id=int(m.group(1)), statement=str(b.get("statement") or ""), scope=str(b.get("scope") or "global"), polarity=str(b.get("polarity") or "attractor"), thread_id=b.get("thread_id"))),
    (_TURN_ROLLBACK_RE, lambda rt, m, b: rt.rollback_turn(int(m.group(1)), b)),
    (_NODE_PIN_RE, lambda rt, m, b: _handle_node_pin(rt, m.group(1), b)),
    (_NODE_PROMOTE_RE, lambda rt, m, b: _thread_envelope(rt, promote_node_to_thread(rt.thread_store, node_id=m.group(1), source_thread_id=b.get("thread_id"), title=str(b.get("title") or "")))),
    (_THREAD_FOLDBACK_RE, lambda rt, m, b: _thread_envelope(rt, fold_thread_back_to_parent(rt.thread_store, child_thread_id=urllib.parse.unquote(m.group(1)), target_thread_id=b.get("target_thread_id"), target_node_id=b.get("target_node_id"), note=str(b.get("note") or "")))),
)

POST_STREAM_ROUTES: dict[str, Callable[[BaseHTTPRequestHandler, HarnessServerState, dict[str, Any]], None]] = {
    "/api/chat": _handle_chat_stream,
    "/api/second-opinion": _handle_second_opinion_stream,
    "/api/relay": _handle_relay_stream,
}

PUT_EXACT_ROUTES: dict[str, Callable[[Any, dict[str, Any]], Any]] = {
    "/api/prompts/persona": lambda rt, b: _handle_prompts_mutation(rt, "/api/prompts/persona", b),
    "/api/prompts/core": lambda rt, b: _handle_prompts_mutation(rt, "/api/prompts/core", b),
    "/api/ui-state": lambda rt, b: rt.update_ui_state(b),
}

PATCH_EXACT_ROUTES: dict[str, Callable[[HarnessServerState, dict[str, Any]], Any]] = {
    "/api/profile": lambda rt, b: _handle_profile_mutation(rt, "PATCH", b),
    "/api/memory/item": lambda rt, b: rt.mutate_memory_item(b),
}


class HarnessRequestHandler(BaseHTTPRequestHandler):
    """Declarative HTTP/1.1 + SSE request dispatcher for Stratum."""

    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("HTTP %s - " + format, self.address_string(), *args)

    def _runtime(self) -> HarnessServerState:
        return self.server.runtime  # type: ignore[attr-defined]

    def _gate_mutating(self, runtime: HarnessServerState, *, max_bytes: int = MAX_JSON_BODY_BYTES) -> dict[str, Any] | None:
        auth_err = _verify_mutating_request(self, runtime)
        if auth_err is not None:
            _send_json(self, auth_err[0], {"error": auth_err[1]})
            return None
        try:
            return _read_json_body(self, max_bytes=max_bytes)
        except (ValueError, json.JSONDecodeError) as exc:
            _send_json(self, HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON request body: {exc}"})
            return None

    def _maybe_handle_export_get(self, runtime: HarnessServerState, path: str, query: dict[str, list[str]]) -> bool:
        if path.startswith("/api/preview/"):
            _handle_preview_get(self, runtime, path, query)
            return True
        m_exp = _THREAD_EXPORT_RE.match(path)
        if not m_exp:
            return False
        tid = urllib.parse.unquote(m_exp.group(1))
        try:
            body_bytes, content_type, filename = runtime.export_thread(tid, fmt=query.get("format", ["md"])[0])
        except KeyError as exc:
            _send_json(self, HTTPStatus.NOT_FOUND, {"error": str(exc)})
            return True
        except (ValueError, PermissionError) as exc:
            _send_json(self, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return True
        self.send_response(int(HTTPStatus.OK))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body_bytes)))
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body_bytes)
        return True

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path, query, rt = parsed.path, urllib.parse.parse_qs(parsed.query), self._runtime()
        if path.startswith("/api/preview/"):
            _handle_preview_get(self, rt, path, query)
            return
        err = verify_loopback_request(self, rt, require_token=(path.startswith("/api/") and path != "/api/health"))
        if err is not None:
            _send_json(self, err[0], {"error": err[1]})
            return
        if path == "/api/events":
            _handle_events_stream(self, rt, query)
            return
        if handle_media_artifact_get(self, rt, path, workspace_resolver=_resolve_safe_workspace_file):
            return
        if self._maybe_handle_export_get(rt, path, query):
            return
        if path in GET_EXACT_ROUTES:
            _run_json_route(self, lambda: GET_EXACT_ROUTES[path](rt, query))
            return
        for pat, fn in GET_REGEX_ROUTES:
            m = pat.match(path)
            if m:
                _run_json_route(self, lambda m=m, fn=fn: fn(rt, m, query))
                return
        if path.startswith("/api/"):
            _send_json(self, HTTPStatus.NOT_FOUND, {"error": f"Unknown API endpoint: {path}"})
            return
        _serve_static_asset(self, path, session_token=rt.session_token)

    def do_PUT(self) -> None:
        path, rt = urllib.parse.urlsplit(self.path).path, self._runtime()
        body = self._gate_mutating(rt)
        if body is None:
            return
        fn = PUT_EXACT_ROUTES.get(path)
        if fn is None:
            _send_json(self, HTTPStatus.NOT_FOUND, {"error": f"Unknown PUT endpoint: {path}"})
        else:
            _run_json_route(self, lambda: fn(rt, body))

    def do_PATCH(self) -> None:
        path, rt = urllib.parse.urlsplit(self.path).path, self._runtime()
        body = self._gate_mutating(rt)
        if body is None:
            return
        fn = PATCH_EXACT_ROUTES.get(path)
        if fn is not None:
            _run_json_route(self, lambda: fn(rt, body))
            return
        m_patch = _THREAD_PATCH_RE.match(path)
        if m_patch:
            tid = urllib.parse.unquote(m_patch.group(1))
            _run_json_route(self, lambda: _thread_envelope(rt, {"thread": rt.thread_store.update_thread(
                tid, title=str(body["title"]) if "title" in body else None,
                archived=bool(body["archived"]) if "archived" in body else None,
            ).to_dict()}))
        else:
            _send_json(self, HTTPStatus.NOT_FOUND, {"error": f"Unknown PATCH endpoint: {path}"})

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path, query, rt = parsed.path, urllib.parse.parse_qs(parsed.query), self._runtime()
        body = self._gate_mutating(rt)
        if body is None:
            return
        if "trait_id" not in body and query.get("trait_id"):
            body["trait_id"] = query["trait_id"][0]
        if path == "/api/profile":
            _run_json_route(self, lambda: _handle_profile_mutation(rt, "DELETE", body))
        else:
            _send_json(self, HTTPStatus.NOT_FOUND, {"error": f"Unknown DELETE endpoint: {path}"})

    def do_POST(self) -> None:
        path, rt = urllib.parse.urlsplit(self.path).path, self._runtime()
        cap = MAX_MEDIA_BODY_BYTES if path in ("/api/memory/attach", "/api/artifacts/attach") else MAX_JSON_BODY_BYTES
        body = self._gate_mutating(rt, max_bytes=cap)
        if body is None:
            return
        if path in POST_STREAM_ROUTES:
            POST_STREAM_ROUTES[path](self, rt, body)
            return
        if path == "/mcp":
            resp = handle_mcp_jsonrpc(rt, body)
            hdrs = {"MCP-Protocol-Version": MCP_PROTOCOL_VERSION}
            _send_json(self, HTTPStatus.ACCEPTED if resp is None else HTTPStatus.OK, {"status": "accepted"} if resp is None else resp, extra_headers=hdrs)
            return
        if path in POST_EXACT_ROUTES:
            _run_json_route(self, lambda: POST_EXACT_ROUTES[path](rt, body))
            return
        for pat, fn in POST_REGEX_ROUTES:
            m = pat.match(path)
            if m:
                _run_json_route(self, lambda m=m, fn=fn: fn(rt, m, body))
                return
        _send_json(self, HTTPStatus.NOT_FOUND, {"error": f"Unknown API endpoint: {path}"})
