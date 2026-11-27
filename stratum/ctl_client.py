"""Thin pure-stdlib HTTP/SSE CLI client for `stratum ctl`.

Talks to any running `stratum serve` daemon (default `http://127.0.0.1:41960`) so
humans, shell scripts, and external agents can observe and drive the exact same live
runtime alongside the Chrome Web UI.
"""
from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class ControlClientError(RuntimeError):
    """Raised when the target `stratum serve` daemon returns an HTTP or transport error."""


def normalize_base_url(url: str) -> str:
    cleaned = (url or "http://127.0.0.1:41960").strip().rstrip("/")
    if not cleaned.startswith(("http://", "https://")):
        cleaned = "http://" + cleaned
    return cleaned


def _runtime_token_path(port: int) -> Path:
    env_state = (os.environ.get("STRATUM_STATE_DIR") or "").strip()
    if env_state:
        base = Path(env_state).expanduser().resolve()
    else:
        base = (Path.home() / ".local" / "state" / "stratum").resolve()
    return base / "runtime" / f"{int(port)}.token"


def load_session_token_for_url(base_url: str, *, explicit_token: str = "") -> str:
    """Read the `0600` runtime session token file for the target localhost port."""
    if explicit_token.strip():
        return explicit_token.strip()
    parsed = urllib.parse.urlsplit(normalize_base_url(base_url))
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    cand = _runtime_token_path(port)
    if cand.is_file():
        try:
            return cand.read_text(encoding="utf-8").strip()
        except OSError as exc:
            logger.debug("Could not read runtime session token %s: %s", cand, exc)
            return ""
    return ""


def _build_auth_headers(base_url: str, *, method: str, has_body: bool, token: str = "") -> dict[str, str]:
    headers: dict[str, str] = {}
    norm = normalize_base_url(base_url)
    if has_body or method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
        headers["Content-Type"] = "application/json"
        headers["Origin"] = norm
    tok = load_session_token_for_url(norm, explicit_token=token)
    if tok:
        headers["X-Stratum-Session-Token"] = tok
    return headers


def request_json(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout_s: float = 30.0,
    session_token: str = "",
) -> dict[str, Any]:
    """Send a JSON HTTP request to a running `stratum serve` instance."""
    norm = normalize_base_url(base_url)
    url = norm + path
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    if body is None and method.upper() in ("POST", "PUT", "PATCH", "DELETE"):
        body = b"{}"
    headers = _build_auth_headers(norm, method=method, has_body=(body is not None), token=session_token)
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        err_raw = exc.read().decode("utf-8", errors="replace")
        raise ControlClientError(f"HTTP {exc.code} on {method} {path}: {err_raw[:300]}") from exc
    except OSError as exc:
        raise ControlClientError(f"Cannot reach stratum daemon at {url}: {exc}") from exc


def _record_sse_event(
    ev_name: str,
    data_lines: list[str],
    state: dict[str, Any],
) -> None:
    if not data_lines:
        return
    raw_data = "\n".join(data_lines)
    try:
        parsed = json.loads(raw_data)
    except json.JSONDecodeError as exc:
        logger.warning("Malformed SSE JSON on event %r (%s): %s", ev_name, exc, raw_data[:200])
        state["parse_errors"] = int(state.get("parse_errors", 0)) + 1
        return
    if not isinstance(parsed, dict):
        parsed = {"value": parsed}
    state["events"].append({"event": ev_name, "data": parsed})
    if ev_name == "text_delta":
        state["text_chunks"].append(str(parsed.get("text") or ""))
    elif ev_name == "metrics":
        state["metrics"] = parsed
    elif ev_name == "done":
        state["done"] = parsed
    elif ev_name == "error":
        state["error"] = str(parsed.get("message") or "Unknown error")


def stream_chat_turn(
    base_url: str,
    *,
    message: str,
    topic: str | None = None,
    lens: str = "balanced",
    pack: str | None = None,
    timeout_s: float = 180.0,
    session_token: str = "",
) -> dict[str, Any]:
    """POST `/api/chat`, consume the SSE stream cleanly, and return structured turn summary."""
    norm = normalize_base_url(base_url)
    url = norm + "/api/chat"
    body_obj: dict[str, Any] = {"message": message, "lens": lens}
    if topic:
        body_obj["topic"] = topic
    if pack:
        body_obj["pack"] = pack
    data = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
    headers = _build_auth_headers(norm, method="POST", has_body=True, token=session_token)
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")

    acc: dict[str, Any] = {"events": [], "text_chunks": [], "done": {}, "metrics": {}, "error": "", "parse_errors": 0}
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            ev_name = "message"
            data_lines: list[str] = []
            for raw_line in resp:
                line = raw_line.decode("utf-8", errors="replace").replace("\r\n", "\n").rstrip("\r\n")
                if not line:
                    _record_sse_event(ev_name, data_lines, acc)
                    ev_name = "message"
                    data_lines = []
                elif line.startswith(":"):
                    continue
                elif line.startswith("event:"):
                    ev_name = line[6:].strip() or "message"
                elif line.startswith("data:"):
                    val = line[5:]
                    data_lines.append(val[1:] if val.startswith(" ") else val)
            if data_lines:
                _record_sse_event(ev_name, data_lines, acc)
    except urllib.error.HTTPError as exc:
        err_raw = exc.read().decode("utf-8", errors="replace")
        raise ControlClientError(f"HTTP {exc.code} on POST /api/chat: {err_raw[:300]}") from exc
    except OSError as exc:
        raise ControlClientError(f"Cannot reach stratum daemon at {url}: {exc}") from exc

    done_payload = acc["done"]
    metrics_payload = acc["metrics"]
    error_msg = acc["error"]
    reply_text = str(done_payload.get("reply_text") or "".join(acc["text_chunks"])).strip()
    return {
        "run_id": done_payload.get("run_id") or metrics_payload.get("run_id") or "",
        "turn_id": done_payload.get("turn_id"),
        "node_id": done_payload.get("node_id") or done_payload.get("topic_id") or "",
        "reply_text": reply_text,
        "halt_reason": done_payload.get("halt_reason") or ("error" if error_msg else "completed"),
        "error": error_msg,
        "metrics": metrics_payload,
        "event_count": len(acc["events"]),
    }


def resolve_approval_by_id(
    base_url: str,
    *,
    approval_id: str,
    decision: str,
    run_id: str = "",
    note: str = "",
    pattern: str = "",
) -> dict[str, Any]:
    """Resolve a pending approval by looking up its `run_id` automatically when omitted."""
    target_run = run_id.strip()
    if not target_run:
        perms = request_json(base_url, "/api/permissions")
        for item in perms.get("pending") or []:
            if str(item.get("approval_id")) == approval_id:
                target_run = str(item.get("run_id") or "")
                break
    if not target_run:
        target_run = "unknown"
    path = f"/api/runs/{urllib.parse.quote(target_run, safe='')}/approve"
    return request_json(
        base_url,
        path,
        method="POST",
        payload={"approval_id": approval_id, "decision": decision, "note": note, "pattern": pattern},
    )


def load_html_input(file_or_html: str) -> str:
    """Read HTML from a file path if it exists on disk, otherwise treat the string as raw HTML."""
    p = Path(file_or_html)
    if p.is_file():
        return p.read_text(encoding="utf-8")
    return file_or_html
