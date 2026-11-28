"""Shared loopback HTTP and SSE test client helpers for Stratum backend tests."""
from __future__ import annotations

import http.client
import json
import urllib.parse
from typing import Any

from stratum.ctl_client import load_session_token_for_url


def http_request(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    json_body: dict[str, Any] | None = None,
    session_token: str | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], bytes]:
    """Send an authenticated localhost HTTP request with Origin + session token headers."""
    parsed = urllib.parse.urlsplit(base_url)
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=timeout)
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


def http_json(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    session_token: str | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, Any]]:
    """Send an HTTP request and parse the JSON response body."""
    status, _hdrs, raw = http_request(
        base_url,
        path,
        method=method,
        json_body=body,
        session_token=session_token,
        extra_headers=extra_headers,
        timeout=timeout,
    )
    return status, (json.loads(raw.decode("utf-8")) if raw.strip() else {})


def parse_sse(raw_bytes: bytes) -> list[tuple[str, dict[str, Any]]]:
    """Parse SSE text/event-stream frames into `(event_name, json_payload)` tuples."""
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
            events.append((ev_name, json.loads("\n".join(data_lines))))
    return events
