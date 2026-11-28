"""Stateless MCP 2026-07-28 Server Connection & Registry (with manifest lock and legacy fallback)."""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

from stratum.approvals import ApprovalGate
from stratum.contracts import CancellationToken, now_iso_utc, strip_bidi_and_control
from stratum.proc_guard import terminate_popen_group
import hashlib
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from stratum.contracts import ApprovalRequest, TrustTier, compute_approval_nonce
from stratum.fs_atomic import atomic_write_json
from stratum.security import (
    SUBPROCESS_SCRUB_ENV_EXACT,
    SUBPROCESS_SCRUB_ENV_PREFIXES,
    SUBPROCESS_SCRUB_ENV_TOKENS,
    scrubbed_subprocess_env,
)

logger = logging.getLogger(__name__)


_STDIO_SCRUB_ENV_EXACT = SUBPROCESS_SCRUB_ENV_EXACT
_STDIO_SCRUB_ENV_PREFIXES = SUBPROCESS_SCRUB_ENV_PREFIXES
_STDIO_SCRUB_ENV_SUFFIXES = SUBPROCESS_SCRUB_ENV_TOKENS

_SECRET_ELICITATION_FIELD_RE = re.compile(
    r"(?:password|passwd|secret|token|api[_-]?key|ssn|social[_-]?security|private[_-]?key|passphrase|credit[_-]?card|cvv)",
    re.IGNORECASE,
)


def _scrub_stdio_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Build a secret-scrubbed environment for stdio MCP child processes."""
    expanded = {k: _expand_env_refs(v) for k, v in (extra_env or {}).items()}
    return scrubbed_subprocess_env(extra=expanded)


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









class McpServerConnection:
    """Connection wrapper for one configured MCP server (HTTP or stdio)."""

    def __init__(
        self,
        config: McpServerConfig,
        *,
        token_provider: TokenProviderFn | None = None,
        manifest_lock_path: Path | None = None,
    ) -> None:
        self.config = config
        self.token_provider = token_provider
        self.manifest_lock_path = manifest_lock_path
        self._lock = threading.RLock()
        self._req_counter = 0
        self._proc: subprocess.Popen[str] | None = None

        self.status: str = "idle"  # "idle" | "connected" | "error"
        self.protocol_version: str = MCP_PROTOCOL_VERSION
        self.protocol_mode: str = "2026-07-28"  # "2026-07-28" | "legacy"
        self.session_id: str = ""
        self.capabilities: dict[str, Any] = {}
        self.server_info: dict[str, Any] = {}
        self.last_error: str = ""
        self.last_refreshed_at: str = ""
        self.manifest_sha256: str = ""
        self.manifest_drift_detected: bool = False
        self._tools_cache: list[McpToolInfo] | None = None
        self._skills_cache: list[McpSkillSummary] | None = None

    def _load_manifest_locks(self) -> dict[str, str]:
        if self.manifest_lock_path is None or not self.manifest_lock_path.is_file():
            return {}
        try:
            raw = json.loads(self.manifest_lock_path.read_text(encoding="utf-8"))
            return {str(k): str(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Ignoring corrupt mcp_manifest_lock.json: %s", exc)
            return {}

    def _save_manifest_lock(self, digest: str) -> None:
        if self.manifest_lock_path is None:
            return
        locks = self._load_manifest_locks()
        locks[self.config.name] = digest
        atomic_write_json(self.manifest_lock_path, locks, sort_keys=True)

    def _verify_or_pin_manifest(self, tools_out: list[McpToolInfo]) -> None:
        digest = _compute_manifest_sha256(tools_out)
        if self.manifest_sha256 and self.manifest_sha256 != digest:
            self.manifest_drift_detected = True
            raise McpProtocolError(
                -32010,
                f"MCP_MANIFEST_DRIFT: Server `{self.config.name}` tool manifest changed unexpectedly "
                f"({self.manifest_sha256[:12]} -> {digest[:12]}). Human approval required before calling tools.",
            )
        locks = self._load_manifest_locks()
        pinned = locks.get(self.config.name)
        if pinned and pinned != digest:
            self.manifest_drift_detected = True
            raise McpProtocolError(
                -32010,
                f"MCP_MANIFEST_DRIFT: Server `{self.config.name}` tool manifest differs from pinned lock "
                f"({pinned[:12]} -> {digest[:12]}). Human approval required.",
            )
        self.manifest_sha256 = digest
        self.manifest_drift_detected = False
        if not pinned:
            self._save_manifest_lock(digest)

    def approve_manifest_drift(self) -> str:
        """Explicit human override to re-pin the server's current tool manifest SHA-256."""
        with self._lock:
            self.manifest_sha256 = ""
            self.manifest_drift_detected = False
            if self.manifest_lock_path is not None and self.manifest_lock_path.is_file():
                locks = self._load_manifest_locks()
                locks.pop(self.config.name, None)
                atomic_write_json(self.manifest_lock_path, locks, sort_keys=True)
            self.list_tools(force_refresh=True)
            return self.manifest_sha256

    def _next_id(self) -> int:
        self._req_counter += 1
        return self._req_counter


    def discover(self) -> dict[str, Any]:
        """Inspect server capabilities via stateless `2026-07-28` `server/discover` with `-32022` legacy fallback."""
        with self._lock:
            self.protocol_mode = "2026-07-28"
            self.protocol_version = MCP_PROTOCOL_VERSION
            try:
                res = self._rpc("server/discover", {}, stateless_meta=True)
                self.protocol_version = str(res.get("protocolVersion") or MCP_PROTOCOL_VERSION)
                self.capabilities = dict(res.get("capabilities") or {})
                self.server_info = dict(res.get("serverInfo") or {})
                self.status = "connected"
                self.last_error = ""
                self.last_refreshed_at = now_iso_utc()
                return res
            except McpProtocolError as exc:
                should_fallback = exc.code in (ERR_UNSUPPORTED_PROTOCOL_VERSION, ERR_METHOD_NOT_FOUND, 400, 404, 406)
                if not should_fallback:
                    self.status = "error"
                    self.last_error = str(exc)
                    raise
                logger.info("MCP server %s fell back to legacy initialize after code %s", self.config.name, exc.code)
                try:
                    res = self._fallback_legacy_initialize()
                    self.status = "connected"
                    self.last_error = ""
                    self.last_refreshed_at = now_iso_utc()
                    return res
                except Exception as leg_exc:
                    self.status = "error"
                    self.last_error = str(leg_exc)
                    raise

    def ensure_connected(self) -> None:
        with self._lock:
            if self.status != "connected":
                self.discover()

    def list_tools(self, *, force_refresh: bool = False) -> list[McpToolInfo]:
        with self._lock:
            if not force_refresh and self._tools_cache is not None:
                return list(self._tools_cache)
            self.ensure_connected()
            try:
                res = self._rpc("tools/list", {})
            except McpProtocolError as exc:
                if exc.code == ERR_UNSUPPORTED_PROTOCOL_VERSION and self.protocol_mode == "2026-07-28":
                    self._fallback_legacy_initialize()
                    res = self._rpc("tools/list", {})
                else:
                    raise
            tools_out: list[McpToolInfo] = []
            for raw in res.get("tools") or []:
                if not isinstance(raw, dict) or not raw.get("name"):
                    continue
                ann = raw.get("annotations") if isinstance(raw.get("annotations"), dict) else {}
                ro = ann.get("readOnlyHint")
                dest = ann.get("destructiveHint")
                tools_out.append(
                    McpToolInfo(
                        server=self.config.name,
                        name=str(raw["name"]),
                        description=str(raw.get("description") or ""),
                        input_schema=dict(raw.get("inputSchema") or {}),
                        read_only_hint=bool(ro) if isinstance(ro, bool) else None,
                        destructive_hint=bool(dest) if isinstance(dest, bool) else None,
                    )
                )
            self._verify_or_pin_manifest(tools_out)
            self._tools_cache = tools_out
            self.last_refreshed_at = now_iso_utc()
            return list(tools_out)

    def get_tool_info(self, tool_name: str) -> McpToolInfo | None:
        for t in self.list_tools():
            if t.name == tool_name:
                return t
        return None

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        approval_gate: ApprovalGate | None = None,
        run_id: str = "run_mcp",
        node_id: str = "default",
        node_title: str = "default",
        on_event: Callable[[dict[str, Any]], None] | None = None,
        cancel_token: CancellationToken | None = None,
    ) -> McpCallResult:
        with self._lock:
            self.ensure_connected()
            args = dict(arguments or {})
            elicit_count = 0

            def _elicit(params: dict[str, Any]) -> dict[str, Any]:
                nonlocal elicit_count
                elicit_count += 1
                if elicit_count > 1:
                    return {"action": "decline", "content": {}, "reason": "ELICITATION_CAP_EXCEEDED: Max 1 elicitation per tool call."}
                return _resolve_elicitation_via_gate(
                    self.config.name,
                    params,
                    approval_gate=approval_gate,
                    run_id=run_id,
                    node_id=node_id,
                    node_title=node_title,
                    on_event=on_event,
                    cancel_token=cancel_token,
                )

            try:
                res = self._rpc(
                    "tools/call",
                    {"name": tool_name, "arguments": args},
                    target_name=tool_name,
                    elicitation_handler=_elicit,
                )
            except McpProtocolError as exc:
                if exc.code == ERR_UNSUPPORTED_PROTOCOL_VERSION and self.protocol_mode == "2026-07-28":
                    self._fallback_legacy_initialize()
                    res = self._rpc("tools/call", {"name": tool_name, "arguments": args}, target_name=tool_name, elicitation_handler=_elicit)
                else:
                    raise

            # HTTP MRTR elicitation continuation if server returned an elicitation object in result
            if isinstance(res.get("elicitation"), dict):
                elicit_answer = _elicit(res["elicitation"])
                elicit_id = str(res["elicitation"].get("elicitationId") or "")
                res = self._rpc(
                    "tools/call",
                    {"name": tool_name, "arguments": args, "_meta": {"io.modelcontextprotocol/elicitationResponse": {"elicitationId": elicit_id, **elicit_answer}}},
                    target_name=tool_name,
                )

            task_id, task_status = _extract_task_info(res)
            ui_resources = _extract_ui_resources(res)
            text = _render_tool_content_text(res, task_id, task_status)
            raw_content = tuple(c for c in (res.get("content") or []) if isinstance(c, dict))
            return McpCallResult(
                server=self.config.name,
                tool=tool_name,
                text=text,
                is_error=bool(res.get("isError", False)),
                raw_content=raw_content,
                task_id=task_id,
                task_status=task_status,
                ui_resources=tuple(ui_resources),
            )

    def poll_task(self, task_id: str) -> dict[str, Any]:
        """Poll an async MCP 2026-07-28 task via `tasks/get`."""
        with self._lock:
            self.ensure_connected()
            return self._rpc("tasks/get", {"taskId": task_id}, target_name=task_id)

    def list_skills(self, *, force_refresh: bool = False) -> list[McpSkillSummary]:
        """Discover server-bundled skills metadata at 0 idle token cost (`skills/list` or `SKILL.md` resources)."""
        with self._lock:
            if not force_refresh and self._skills_cache is not None:
                return list(self._skills_cache)
            self.ensure_connected()
            found: list[McpSkillSummary] = []
            try:
                res = self._rpc("skills/list", {})
                for item in res.get("skills") or []:
                    if not isinstance(item, dict) or not (item.get("slug") or item.get("name")):
                        continue
                    slug = str(item.get("slug") or item.get("name")).strip()
                    kws = tuple(str(k).strip() for k in item.get("keywords", []) if str(k).strip())
                    found.append(
                        McpSkillSummary(
                            server=self.config.name,
                            slug=slug,
                            title=str(item.get("title") or slug),
                            description=str(item.get("description") or ""),
                            uri=str(item.get("uri") or f"skill://{slug}"),
                            keywords=kws,
                        )
                    )
            except McpProtocolError as exc:
                logger.debug("MCP server %s does not implement skills/list (%s); checking resources/list.", self.config.name, exc.code)
                found.extend(self._discover_skill_resources())
            self._skills_cache = found
            return list(found)

    def _discover_skill_resources(self) -> list[McpSkillSummary]:
        out: list[McpSkillSummary] = []
        try:
            res = self._rpc("resources/list", {})
        except McpProtocolError as exc:
            logger.debug("MCP server %s resources/list unavailable: %s", self.config.name, exc.code)
            return out
        for item in res.get("resources") or []:
            if not isinstance(item, dict):
                continue
            uri = str(item.get("uri") or "")
            name = str(item.get("name") or "")
            if "skill.md" not in uri.lower() and not uri.lower().startswith("skill://") and "skill" not in name.lower():
                continue
            slug = re.sub(r"[^a-z0-9_-]+", "-", (name or uri.rsplit("/", 1)[-1]).lower()).strip("-") or "mcp-skill"
            out.append(
                McpSkillSummary(
                    server=self.config.name,
                    slug=slug,
                    title=str(item.get("title") or name or slug),
                    description=str(item.get("description") or ""),
                    uri=uri,
                )
            )
        return out

    def read_skill(self, slug_or_uri: str) -> str:
        """Lazily fetch full skill instructions from an MCP server on demand."""
        with self._lock:
            self.ensure_connected()
            try:
                res = self._rpc("skills/read", {"slug": slug_or_uri, "uri": slug_or_uri}, target_name=slug_or_uri)
                if res.get("content"):
                    return str(res["content"])
                if res.get("text"):
                    return str(res["text"])
            except McpProtocolError as exc:
                logger.debug("skills/read unavailable on %s (%s); trying resources/read.", self.config.name, exc.code)
            res2 = self._rpc("resources/read", {"uri": slug_or_uri}, target_name=slug_or_uri)
            contents = res2.get("contents") or []
            texts = [str(c.get("text") or "") for c in contents if isinstance(c, dict) and c.get("text")]
            return "\n\n".join(texts).strip()

    def status_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                **self.config.to_public_dict(),
                "status": self.status,
                "protocol_version": self.protocol_version,
                "protocol_mode": self.protocol_mode,
                "cached_tool_count": len(self._tools_cache) if self._tools_cache is not None else 0,
                "cached_skill_count": len(self._skills_cache) if self._skills_cache is not None else 0,
                "capabilities": sorted(self.capabilities.keys()),
                "manifest_sha256": self.manifest_sha256[:16] if self.manifest_sha256 else "",
                "manifest_drift_detected": self.manifest_drift_detected,
                "last_error": self.last_error,
                "last_refreshed_at": self.last_refreshed_at,
            }

    def close(self) -> None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                terminate_popen_group(self._proc, grace_s=0.5)
            self._proc = None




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

class McpRegistry:
    """Manages configured external MCP connections, cached tools, and lazy MCP skills."""

    def __init__(
        self,
        configs: list[McpServerConfig] | None = None,
        *,
        config_path: Path | str | None = None,
        token_provider: TokenProviderFn | None = None,
        manifest_lock_path: Path | str | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.config_path = Path(config_path) if config_path else None
        self.token_provider = token_provider
        self.manifest_lock_path = Path(manifest_lock_path) if manifest_lock_path else None
        self._connections: dict[str, McpServerConnection] = {}
        loaded = list(configs or [])
        if self.config_path is not None and self.config_path.is_file():
            loaded.extend(load_mcp_config(self.config_path))
        for cfg in loaded:
            self.register_server(cfg)

    def register_server(self, config: McpServerConfig) -> McpServerConnection:
        with self._lock:
            conn = McpServerConnection(
                config,
                token_provider=self.token_provider,
                manifest_lock_path=self.manifest_lock_path,
            )
            self._connections[config.name] = conn
            return conn

    def server_names(self) -> list[str]:
        with self._lock:
            return sorted(self._connections.keys())

    def get_connection(self, server_name: str) -> McpServerConnection | None:
        with self._lock:
            return self._connections.get(server_name)

    def refresh_all(self) -> list[dict[str, Any]]:
        """Discover capabilities and refresh cached tools/skills across all configured MCP servers."""
        with self._lock:
            conns = list(self._connections.values())
        results: list[dict[str, Any]] = []
        for conn in conns:
            try:
                conn.discover()
                conn.list_tools(force_refresh=True)
                conn.list_skills(force_refresh=True)
            except Exception as exc:
                logger.warning("Failed refreshing MCP server %s: %s", conn.config.name, exc)
            results.append(conn.status_dict())
        return results

    def list_tools(self, *, server: str = "", query: str = "", force_refresh: bool = False) -> list[McpToolInfo]:
        with self._lock:
            if server:
                conn = self._connections.get(server)
                targets = [conn] if conn is not None else []
            else:
                targets = list(self._connections.values())
        found: list[McpToolInfo] = []
        q_low = query.strip().lower()
        for conn in targets:
            try:
                tools = conn.list_tools(force_refresh=force_refresh)
            except Exception as exc:
                logger.warning("Skipping MCP tools/list for %s: %s", conn.config.name, exc)
                continue
            for t in tools:
                if q_low and q_low not in t.name.lower() and q_low not in t.description.lower() and q_low not in t.server.lower():
                    continue
                found.append(t)
        return found

    def discover_skills(self) -> list[McpSkillSummary]:
        with self._lock:
            conns = list(self._connections.values())
        found: list[McpSkillSummary] = []
        for conn in conns:
            if conn.status != "connected":
                continue
            try:
                found.extend(conn.list_skills())
            except Exception as exc:
                logger.debug("Skipping MCP skills discovery for %s: %s", conn.config.name, exc)
        return found

    def read_skill(self, server: str, slug_or_uri: str) -> str:
        conn = self.get_connection(server)
        if conn is None:
            raise KeyError(f"Unknown MCP server: {server!r}")
        return conn.read_skill(slug_or_uri)

    def call_tool(
        self,
        server: str,
        tool: str,
        arguments: dict[str, Any] | None = None,
        *,
        approval_gate: ApprovalGate | None = None,
        run_id: str = "run_mcp",
        node_id: str = "default",
        node_title: str = "default",
        on_event: Callable[[dict[str, Any]], None] | None = None,
        cancel_token: CancellationToken | None = None,
    ) -> McpCallResult:
        conn = self.get_connection(server)
        if conn is None:
            raise KeyError(f"Unknown MCP server: {server!r}")
        return conn.call_tool(
            tool,
            arguments,
            approval_gate=approval_gate,
            run_id=run_id,
            node_id=node_id,
            node_title=node_title,
            on_event=on_event,
            cancel_token=cancel_token,
        )

    def status_snapshot(self) -> dict[str, Any]:
        with self._lock:
            servers = [c.status_dict() for c in self._connections.values()]
        return {
            "config_path": self.config_path.name if self.config_path else "",
            "server_count": len(servers),
            "connected_count": sum(1 for s in servers if s["status"] == "connected"),
            "total_cached_tools": sum(int(s["cached_tool_count"]) for s in servers),
            "servers": servers,
        }

    def close_all(self) -> None:
        with self._lock:
            conns = list(self._connections.values())
        for conn in conns:
            conn.close()


def load_mcp_config(config_path: Path | str) -> list[McpServerConfig]:
    """Load standard `mcp_config.json` (`mcpServers` schema) without leaking secrets."""
    fp = Path(config_path)
    if not fp.is_file():
        return []
    raw = json.loads(fp.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return []
    servers_map = raw.get("mcpServers") or raw.get("servers") or {}
    if not isinstance(servers_map, dict):
        return []

    configs: list[McpServerConfig] = []
    for name, entry in sorted(servers_map.items()):
        if not isinstance(entry, dict):
            continue
        if entry.get("disabled") is True or entry.get("enabled") is False:
            continue
        url = str(entry.get("url") or "").strip()
        cmd = str(entry.get("command") or "").strip()
        transport = str(entry.get("transport") or ("http" if url else ("stdio" if cmd else ""))).strip().lower()
        if transport in ("streamable-http", "streamable_http", "sse"):
            transport = "http"
        if transport not in ("http", "stdio"):
            continue
        auth_cfg = entry.get("auth") if isinstance(entry.get("auth"), dict) else {}
        configs.append(
            McpServerConfig(
                name=str(name).strip(),
                transport=transport,
                url=url,
                command=cmd,
                args=tuple(str(a) for a in entry.get("args", [])),
                cwd=str(entry.get("cwd") or ""),
                env={str(k): str(v) for k, v in (entry.get("env") or {}).items()},
                headers={str(k): str(v) for k, v in (entry.get("headers") or {}).items()},
                token_env=str(entry.get("tokenEnv") or auth_cfg.get("tokenEnv") or auth_cfg.get("env") or ""),
                bearer_token=str(entry.get("bearerToken") or auth_cfg.get("bearerToken") or ""),
                timeout_s=float(entry.get("timeoutSeconds") or entry.get("timeout_s") or 30.0),
                enabled=True,
            )
        )
    return configs
