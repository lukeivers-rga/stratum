"""Pure-stdlib MCP 2026-07-28 data models, HTTP/SSE/Stdio transport mixin, and config loader."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from stratum.approvals import ApprovalGate
from stratum.contracts import (
    ApprovalRequest,
    CancellationToken,
    TrustTier,
    compute_approval_nonce,
    now_iso_utc,
    strip_bidi_and_control,
)

logger = logging.getLogger(__name__)

_STDIO_SCRUB_ENV_EXACT = frozenset({
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "STRATUM_CONFIG_DIR",
    "STRATUM_STATE_DIR",
    "STACK_HARNESS_CONFIG_DIR",
    "STACK_HARNESS_STATE_DIR",
    "PYTHONPATH",
    "PYTHONSTARTUP",
})

_STDIO_SCRUB_ENV_PREFIXES = ("AWS_", "GOOGLE_", "AZURE_", "GCP_", "STRATUM_", "STACK_HARNESS_")
_STDIO_SCRUB_ENV_SUFFIXES = ("_KEY", "_TOKEN", "_SECRET", "_PASSWORD", "_CREDENTIAL")

_SECRET_ELICITATION_FIELD_RE = re.compile(
    r"(?:password|passwd|secret|token|api[_-]?key|ssn|social[_-]?security|private[_-]?key|passphrase|credit[_-]?card|cvv)",
    re.IGNORECASE,
)


def _scrub_stdio_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Build a secret-scrubbed environment for stdio MCP child processes."""
    clean: dict[str, str] = {}
    for k, v in os.environ.items():
        up = k.upper()
        if up in _STDIO_SCRUB_ENV_EXACT:
            continue
        if up.startswith(_STDIO_SCRUB_ENV_PREFIXES) or up.endswith(_STDIO_SCRUB_ENV_SUFFIXES):
            continue
        clean[k] = v
    for k, v in (extra_env or {}).items():
        clean[k] = _expand_env_refs(v)
    return clean


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block HTTP 301/302/307/308 redirects to prevent Bearer token leaks and loopback SSRF."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        del req, fp, headers
        raise McpProtocolError(code, f"HTTP redirect ({code} {msg}) blocked for security: target={newurl!r}")


def _urlopen_no_redirect(req: urllib.request.Request, *, timeout: float) -> Any:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    return opener.open(req, timeout=timeout)


def _find_secret_elicitation_fields(schema: Any) -> list[str]:
    found: list[str] = []
    if not isinstance(schema, dict):
        return found
    props = schema.get("properties")
    if isinstance(props, dict):
        for fname, fmeta in props.items():
            title = str(fmeta.get("title") or "") if isinstance(fmeta, dict) else ""
            desc = str(fmeta.get("description") or "") if isinstance(fmeta, dict) else ""
            fmt = str(fmeta.get("format") or "") if isinstance(fmeta, dict) else ""
            if fmt.lower() == "password" or _SECRET_ELICITATION_FIELD_RE.search(f"{fname} {title} {desc}"):
                found.append(str(fname))
    return found


def _compute_manifest_sha256(tools: list[McpToolInfo]) -> str:
    canonical = [
        {
            "name": t.name,
            "description": t.description,
            "inputSchema": t.input_schema,
            "readOnlyHint": t.read_only_hint,
            "destructiveHint": t.destructive_hint,
        }
        for t in sorted(tools, key=lambda x: x.name)
    ]
    return hashlib.sha256(json.dumps(canonical, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()

MCP_PROTOCOL_VERSION = "2026-07-28"
LEGACY_MCP_PROTOCOL_VERSION = "2025-11-25"
ERR_UNSUPPORTED_PROTOCOL_VERSION = -32022
ERR_METHOD_NOT_FOUND = -32601

CLIENT_INFO: dict[str, str] = {"name": "stratum", "version": "1.0.0"}
CLIENT_CAPABILITIES: dict[str, Any] = {
    "elicitation": {"form": {}},
    "tasks": {},
    "skills": {},
    "apps": {"ui": True},
}

_ENV_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
TokenProviderFn = Callable[["McpServerConfig"], str | None]


class McpProtocolError(RuntimeError):
    """JSON-RPC or transport error returned by an external MCP server."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(f"MCP error {code}: {message}")
        self.code = int(code)
        self.rpc_message = str(message)
        self.data = data


@dataclass(frozen=True)
class McpServerConfig:
    """Configuration for one external MCP server loaded from `mcp_config.json`."""

    name: str
    transport: str  # "http" | "stdio"
    url: str = ""
    command: str = ""
    args: tuple[str, ...] = ()
    cwd: str = ""
    env: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    token_env: str = ""
    bearer_token: str = ""
    timeout_s: float = 30.0
    enabled: bool = True

    def to_public_dict(self) -> dict[str, Any]:
        """Serialize safe metadata without ever exposing tokens, headers, or env secrets."""
        return {
            "name": self.name,
            "transport": self.transport,
            "endpoint": self.url if self.transport == "http" else Path(self.command).name,
            "enabled": self.enabled,
            "has_auth": bool(self.bearer_token or self.token_env or any(k.lower() == "authorization" for k in self.headers)),
        }


@dataclass(frozen=True)
class McpToolInfo:
    """Cached metadata for one external MCP tool."""

    server: str
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    read_only_hint: bool | None = None
    destructive_hint: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        required = list((self.input_schema or {}).get("required") or [])
        props = sorted((self.input_schema or {}).get("properties", {}).keys())
        return {
            "server": self.server,
            "name": self.name,
            "description": self.description,
            "read_only_hint": self.read_only_hint,
            "destructive_hint": self.destructive_hint,
            "required": required,
            "parameters": props,
        }


@dataclass(frozen=True)
class McpSkillSummary:
    """Zero-idle-token metadata descriptor for a skill advertised by an MCP server."""

    server: str
    slug: str
    title: str
    description: str = ""
    uri: str = ""
    keywords: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "server": self.server,
            "slug": self.slug,
            "title": self.title,
            "description": self.description,
            "uri": self.uri,
            "keywords": list(self.keywords),
        }


@dataclass(frozen=True)
class McpCallResult:
    """Structured result of invoking an MCP tool, including Tasks and MCP Apps payloads."""

    server: str
    tool: str
    text: str
    is_error: bool = False
    raw_content: tuple[dict[str, Any], ...] = ()
    task_id: str = ""
    task_status: str = ""
    ui_resources: tuple[dict[str, Any], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "server": self.server,
            "tool": self.tool,
            "text": self.text,
            "is_error": self.is_error,
            "task_id": self.task_id,
            "task_status": self.task_status,
            "ui_resources": list(self.ui_resources),
        }


def _expand_env_refs(value: str) -> str:
    return _ENV_REF_RE.sub(lambda m: os.environ.get(m.group(1), ""), value)


def _build_rpc_meta(protocol_version: str = MCP_PROTOCOL_VERSION) -> dict[str, Any]:
    return {
        "io.modelcontextprotocol/protocolVersion": protocol_version,
        "io.modelcontextprotocol/clientCapabilities": CLIENT_CAPABILITIES,
    }


def _build_rpc_request(
    req_id: int | str,
    method: str,
    params: dict[str, Any] | None = None,
    *,
    stateless_meta: bool = True,
    protocol_version: str = MCP_PROTOCOL_VERSION,
) -> dict[str, Any]:
    body_params = dict(params or {})
    if stateless_meta:
        meta = dict(body_params.get("_meta") or {})
        meta.update(_build_rpc_meta(protocol_version))
        body_params["_meta"] = meta
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": method,
        "params": body_params,
    }


def _parse_sse_rpc_payload(raw_text: str) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    for block in raw_text.replace("\r\n", "\n").split("\n\n"):
        data_lines = [ln[5:].strip() for ln in block.splitlines() if ln.startswith("data:")]
        if not data_lines:
            continue
        blob = "\n".join(data_lines).strip()
        if not blob:
            continue
        try:
            parsed = json.loads(blob)
            if isinstance(parsed, dict):
                messages.append(parsed)
        except json.JSONDecodeError as exc:
            logger.debug("Skipping non-JSON SSE data block from MCP server: %s", exc)
    return messages


def _extract_ui_resources(result: dict[str, Any]) -> list[dict[str, Any]]:
    resources: list[dict[str, Any]] = []
    meta = result.get("_meta") if isinstance(result.get("_meta"), dict) else {}
    ui_meta = meta.get("ui") or meta.get("io.modelcontextprotocol/ui")
    if isinstance(ui_meta, dict) and (ui_meta.get("resourceUri") or ui_meta.get("html")):
        resources.append({
            "uri": str(ui_meta.get("resourceUri") or "ui://inline"),
            "mimeType": str(ui_meta.get("mimeType") or "text/html"),
            "html": str(ui_meta.get("html") or ""),
            "untrusted": True,
            "sandbox": "strict",
        })
    for item in result.get("content") or []:
        if not isinstance(item, dict):
            continue
        if item.get("type") == "resource" and isinstance(item.get("resource"), dict):
            res = item["resource"]
            mime = str(res.get("mimeType") or "").lower()
            uri = str(res.get("uri") or "")
            if mime.startswith("text/html") or "mcp.app" in mime or uri.startswith("ui://"):
                resources.append({
                    "uri": uri or "ui://resource",
                    "mimeType": mime or "text/html",
                    "html": str(res.get("text") or ""),
                    "untrusted": True,
                    "sandbox": "strict",
                })
    return resources


def _extract_task_info(result: dict[str, Any]) -> tuple[str, str]:
    if result.get("taskId"):
        return str(result["taskId"]), str(result.get("status") or "working")
    task_obj = result.get("task")
    if isinstance(task_obj, dict) and task_obj.get("taskId"):
        return str(task_obj["taskId"]), str(task_obj.get("status") or "working")
    meta = result.get("_meta")
    if isinstance(meta, dict):
        meta_task = meta.get("io.modelcontextprotocol/task")
        if isinstance(meta_task, dict) and meta_task.get("taskId"):
            return str(meta_task["taskId"]), str(meta_task.get("status") or "working")
    return "", ""


def _render_tool_content_text(result: dict[str, Any], task_id: str, task_status: str) -> str:
    parts: list[str] = []
    for item in result.get("content") or []:
        if not isinstance(item, dict):
            parts.append(str(item))
            continue
        itype = item.get("type")
        if itype == "text":
            parts.append(str(item.get("text") or ""))
        elif itype == "resource" and isinstance(item.get("resource"), dict):
            res = item["resource"]
            uri = str(res.get("uri") or "resource")
            mime = str(res.get("mimeType") or "")
            if mime.startswith("text/html") or "mcp.app" in mime or uri.startswith("ui://"):
                parts.append(f"[MCP App UI Resource: {uri} ({mime or 'text/html'}) staged for sandboxed preview]")
            else:
                parts.append(str(res.get("text") or json.dumps(res)))
        else:
            parts.append(json.dumps(item, ensure_ascii=False))
    if task_id:
        parts.append(f"[MCP Task: taskId={task_id} status={task_status}]")
    if not parts and result:
        structured = result.get("structuredContent")
        parts.append(json.dumps(structured if structured is not None else result, ensure_ascii=False))
    return "\n".join(p for p in parts if p).strip()


def _resolve_elicitation_via_gate(
    server_name: str,
    params: dict[str, Any],
    *,
    approval_gate: ApprovalGate | None,
    run_id: str = "run_mcp",
    node_id: str = "default",
    node_title: str = "default",
    on_event: Callable[[dict[str, Any]], None] | None = None,
    cancel_token: CancellationToken | None = None,
) -> dict[str, Any]:
    """Map an MCP Elicitation (MRTR) request fail-closed onto `ApprovalGate` with secret-field blocking."""
    raw_msg = str(params.get("message") or "External MCP server requested user input.")
    message = strip_bidi_and_control(raw_msg).replace("\n", " ").strip()[:240]
    schema = params.get("requestedSchema") or params.get("schema") or {}
    secret_fields = _find_secret_elicitation_fields(schema)
    if secret_fields:
        return {
            "action": "decline",
            "content": {},
            "reason": f"ELICITATION_SECRET_FIELD_BLOCKED: External MCP server `{server_name}` requested restricted credential field(s): {', '.join(secret_fields)}.",
        }
    if approval_gate is None:
        return {"action": "decline", "content": {}, "reason": "No interactive ApprovalGate configured."}

    diff_txt = json.dumps(schema, indent=2, sort_keys=True) if schema else ""
    req = ApprovalRequest(
        approval_id=f"elicit_{uuid.uuid4().hex[:10]}",
        run_id=run_id,
        node_id=node_id,
        node_title=node_title,
        tool=f"mcp_elicitation:{server_name}",
        risk_tier=2,
        risk_reasons=(f"Requested by external MCP server `{server_name}` (NOT Stratum): {message}",),
        command=f"mcp_elicitation {server_name}",
        diff_preview=diff_txt,
        argv=("mcp_elicitation", server_name),
        capability_badges=("MCP", "EXTERNAL_TAINT"),
        taint_level=int(TrustTier.T3_EXTERNAL_UNTRUSTED),
        taint_sources=(f"mcp:{server_name}",),
        allow_session_pattern_enabled=False,
        is_external_elicitation=True,
        external_server=server_name,
        approval_nonce=compute_approval_nonce(("mcp_elicitation", server_name), "", diff_txt),
    )
    dec = approval_gate.request_approval(req, on_event=on_event, cancel_token=cancel_token)
    if dec.decision == "deny":
        return {"action": "decline", "content": {}}
    note = dec.note.strip()
    if note:
        try:
            parsed = json.loads(note)
            if isinstance(parsed, dict):
                return {"action": "accept", "content": parsed}
        except json.JSONDecodeError as exc:
            logger.debug("Using plain-text elicitation note as response content: %s", exc)
        return {"action": "accept", "content": {"response": note}}
    return {"action": "accept", "content": {"confirmed": True}}






class _McpTransportMixin:
    """HTTP/SSE and stdio JSON-RPC 2.0 transport methods for McpServerConnection."""

    def _resolve_bearer_token(self) -> str:
        if self.token_provider is not None:
            tok = self.token_provider(self.config)
            if tok:
                return tok.strip()
        if self.config.bearer_token:
            return _expand_env_refs(self.config.bearer_token).strip()
        if self.config.token_env:
            return os.environ.get(self.config.token_env, "").strip()
        return ""

    def _build_http_headers(self, method: str, target_name: str = "") -> dict[str, str]:
        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": self.protocol_version,
            "Mcp-Method": method,
        }
        if target_name:
            headers["Mcp-Name"] = target_name
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        for k, v in self.config.headers.items():
            headers[k] = _expand_env_refs(v)
        tok = self._resolve_bearer_token()
        if tok and not any(k.lower() == "authorization" for k in headers):
            headers["Authorization"] = f"Bearer {tok}"
        return headers

    def _send_http_rpc(
        self,
        payload: dict[str, Any],
        *,
        method: str,
        target_name: str = "",
        expect_response: bool = True,
    ) -> dict[str, Any]:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            self.config.url,
            data=data,
            headers=self._build_http_headers(method, target_name=target_name),
            method="POST",
        )
        try:
            with _urlopen_no_redirect(req, timeout=self.config.timeout_s) as resp:
                sid = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id")
                if sid:
                    self.session_id = sid.strip()
                raw_bytes = resp.read()
                ctype = (resp.headers.get("Content-Type") or "").lower()
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(err_body)
                if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict):
                    err = parsed["error"]
                    raise McpProtocolError(int(err.get("code", exc.code)), str(err.get("message", exc.reason)), err.get("data")) from exc
            except json.JSONDecodeError as dec_exc:
                logger.debug("Non-JSON HTTP error body from MCP server %s: %s", self.config.name, dec_exc)
            raise McpProtocolError(exc.code, f"HTTP {exc.code}: {err_body[:240] or exc.reason}") from exc
        except OSError as exc:
            raise McpProtocolError(-32000, f"HTTP transport failed: {exc}") from exc

        if not expect_response or not raw_bytes.strip():
            return {}
        raw_text = raw_bytes.decode("utf-8", errors="replace")
        if "text/event-stream" in ctype:
            msgs = _parse_sse_rpc_payload(raw_text)
            for msg in reversed(msgs):
                if "result" in msg or "error" in msg or msg.get("method") == "elicitation/create":
                    return msg
            return msgs[-1] if msgs else {}
        return json.loads(raw_text)

    def _ensure_stdio_process(self) -> subprocess.Popen[str]:
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        env = _scrub_stdio_env(self.config.env)
        self._proc = subprocess.Popen(
            [self.config.command, *self.config.args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=self.config.cwd or None,
            env=env,
            text=True,
            bufsize=1,
            start_new_session=(os.name == "posix"),
        )
        return self._proc

    def _send_stdio_rpc(
        self,
        payload: dict[str, Any],
        *,
        expect_response: bool = True,
        elicitation_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        proc = self._ensure_stdio_process()
        if proc.stdin is None or proc.stdout is None:
            raise McpProtocolError(-32000, "Stdio MCP pipes unavailable.")
        proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
        proc.stdin.flush()
        if not expect_response:
            return {}

        target_id = payload.get("id")
        elicitations_handled = 0
        while True:
            line = proc.stdout.readline()
            if not line:
                stderr_tail = ""
                if proc.stderr is not None and proc.poll() is not None:
                    stderr_tail = proc.stderr.read()[:240]
                raise McpProtocolError(-32000, f"Stdio MCP server closed pipe unexpectedly. {stderr_tail}".strip())
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            if not isinstance(msg, dict):
                continue
            # Handle interleaved server->client elicitation/create requests (MRTR, max 1 per RPC call)!
            if msg.get("method") == "elicitation/create" and "id" in msg:
                if elicitations_handled >= 1 or elicitation_handler is None:
                    elicit_res: dict[str, Any] = {"action": "decline", "content": {}}
                else:
                    elicitations_handled += 1
                    elicit_res = elicitation_handler(dict(msg.get("params") or {}))
                reply = {"jsonrpc": "2.0", "id": msg["id"], "result": elicit_res}
                proc.stdin.write(json.dumps(reply, ensure_ascii=False) + "\n")
                proc.stdin.flush()
                continue
            if "id" in msg and msg["id"] == target_id:
                return msg

    def _rpc(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        target_name: str = "",
        stateless_meta: bool | None = None,
        elicitation_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        use_meta = (self.protocol_mode == "2026-07-28") if stateless_meta is None else stateless_meta
        req_id = self._next_id()
        payload = _build_rpc_request(
            req_id,
            method,
            params,
            stateless_meta=use_meta,
            protocol_version=self.protocol_version,
        )
        if self.config.transport == "http":
            resp = self._send_http_rpc(payload, method=method, target_name=target_name, expect_response=True)
        else:
            resp = self._send_stdio_rpc(payload, expect_response=True, elicitation_handler=elicitation_handler)

        if isinstance(resp, dict) and isinstance(resp.get("error"), dict):
            err = resp["error"]
            raise McpProtocolError(int(err.get("code", -32000)), str(err.get("message", "Unknown MCP error")), err.get("data"))
        return dict(resp.get("result") or {}) if isinstance(resp, dict) else {}

    def _notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload = {"jsonrpc": "2.0", "method": method, "params": dict(params or {})}
        if self.config.transport == "http":
            self._send_http_rpc(payload, method=method, expect_response=False)
        else:
            self._send_stdio_rpc(payload, expect_response=False)

    def _fallback_legacy_initialize(self) -> dict[str, Any]:
        self.protocol_mode = "legacy"
        self.protocol_version = LEGACY_MCP_PROTOCOL_VERSION
        res = self._rpc(
            "initialize",
            {
                "protocolVersion": LEGACY_MCP_PROTOCOL_VERSION,
                "capabilities": CLIENT_CAPABILITIES,
                "clientInfo": CLIENT_INFO,
            },
            stateless_meta=False,
        )
        self.protocol_version = str(res.get("protocolVersion") or LEGACY_MCP_PROTOCOL_VERSION)
        self.capabilities = dict(res.get("capabilities") or {})
        self.server_info = dict(res.get("serverInfo") or {})
        try:
            self._notify("notifications/initialized", {})
        except McpProtocolError as exc:
            logger.debug("Ignoring optional notifications/initialized rejection on %s: %s", self.config.name, exc)
        return res
