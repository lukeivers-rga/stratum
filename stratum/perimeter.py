"""Loopback HTTP/SSE perimeter guard: strict Host, Origin, and ephemeral per-boot session token."""
from __future__ import annotations

import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from typing import Any


def allowed_hosts_for_port(port: int) -> frozenset[str]:
    p = int(port)
    return frozenset({f"127.0.0.1:{p}", f"localhost:{p}"})


def allowed_origins_for_port(port: int) -> frozenset[str]:
    p = int(port)
    return frozenset({f"http://127.0.0.1:{p}", f"http://localhost:{p}"})


def verify_loopback_request(
    handler: BaseHTTPRequestHandler,
    runtime: Any,
    *,
    require_token: bool = True,
    require_json_ct: bool = False,
) -> tuple[HTTPStatus, str] | None:
    """Enforce Host, Origin (if sent), optional JSON Content-Type, and 256-bit session token."""
    bound_port = int(handler.server.server_address[1])
    host_hdr = (handler.headers.get("Host") or "").strip().lower()
    if not host_hdr or host_hdr not in allowed_hosts_for_port(bound_port):
        return HTTPStatus.FORBIDDEN, f"Invalid or missing Host header: {host_hdr!r}"

    origin_hdr = (handler.headers.get("Origin") or "").strip().lower()
    if origin_hdr and origin_hdr not in allowed_origins_for_port(bound_port):
        return HTTPStatus.FORBIDDEN, f"Cross-origin request blocked: {origin_hdr!r}"

    if require_json_ct:
        ctype = (handler.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            return HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json."

    if require_token:
        provided = (handler.headers.get("X-Stratum-Session-Token") or "").strip()
        if not provided or not hmac.compare_digest(provided, runtime.session_token):
            return HTTPStatus.FORBIDDEN, "Session expired after server restart. Reload the page to continue."

    return None


def verify_preview_request(
    handler: BaseHTTPRequestHandler,
    runtime: Any,
    query: dict[str, list[str]],
) -> tuple[HTTPStatus, str] | None:
    """Enforce strict loopback Host + dedicated read-only preview token (`pt`) for `/api/preview/`."""
    err = verify_loopback_request(handler, runtime, require_token=False, require_json_ct=False)
    if err is not None:
        return err
    provided_pt = (query.get("pt", [""])[0] or "").strip()
    if not provided_pt or not hmac.compare_digest(provided_pt, runtime.preview_token):
        return HTTPStatus.FORBIDDEN, "Valid preview token is required."
    return None


__all__ = [
    "allowed_hosts_for_port",
    "allowed_origins_for_port",
    "verify_loopback_request",
    "verify_preview_request",
]
