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
from stratum.mcp_transport import (
    ERR_METHOD_NOT_FOUND,
    ERR_UNSUPPORTED_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION,
    McpCallResult,
    McpProtocolError,
    McpServerConfig,
    McpSkillSummary,
    McpToolInfo,
    _McpTransportMixin,
    _NoRedirectHandler,
    _SECRET_ELICITATION_FIELD_RE,
    _STDIO_SCRUB_ENV_EXACT,
    _STDIO_SCRUB_ENV_PREFIXES,
    _STDIO_SCRUB_ENV_SUFFIXES,
    _build_rpc_meta,
    _build_rpc_request,
    _compute_manifest_sha256,
    _expand_env_refs,
    _extract_task_info,
    _extract_ui_resources,
    _find_secret_elicitation_fields,
    _parse_sse_rpc_payload,
    _render_tool_content_text,
    _resolve_elicitation_via_gate,
    _scrub_stdio_env,
    _urlopen_no_redirect,
)

logger = logging.getLogger(__name__)


class McpServerConnection(_McpTransportMixin):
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
        self.manifest_lock_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.manifest_lock_path.with_name(f".{self.manifest_lock_path.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
        tmp.write_text(json.dumps(locks, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(tmp, self.manifest_lock_path)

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
                tmp = self.manifest_lock_path.with_name(f".{self.manifest_lock_path.name}.{os.getpid()}.tmp")
                tmp.write_text(json.dumps(locks, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                os.replace(tmp, self.manifest_lock_path)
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
