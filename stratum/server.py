"""Zero-dependency stdlib HTTP + SSE localhost server for `stratum serve`."""
from __future__ import annotations

import logging
import os
import secrets
import threading
import time
import webbrowser
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from stratum.approvals import ApprovalGate, WorkspaceLeaseManager
from stratum.contracts import ActiveRunRegistry
from stratum.engine import (
    DEFAULT_DISTILLER_MODEL,
    DEFAULT_MODEL,
    DEFAULT_RUN_MAX_USD,
    GeminiInteractionsClient,
    InteractionsBackend,
    load_api_key,
)
from stratum.folding import DistillerFn
from stratum.git_ops import (
    git_commit_paths,
    git_diff_snapshot,
    git_status_snapshot,
    git_switch_or_create_branch,
    load_turn_diff,
    rollback_turn_changes,
)
from stratum.http_routes import HarnessRequestHandler
from stratum.mcp_client import McpRegistry
from stratum.mcp_server import is_eval_sandbox_workspace
from stratum.memory_consolidator import MemoryConsolidator
from stratum.memory_store import MemoryStore
from stratum.permanent_thread import PermanentThreadEngine
from stratum.permissions import EffectivePolicy, PermissionPolicyStore
from stratum.proc_guard import OwnedPgidRegistry
from stratum.profile_stack import UserProfileStack
from stratum.prompts import PromptStackLoader
from stratum.sandbox import detect_sandbox_mode
from stratum.search_export import WorkspaceSearchIndex
from stratum.server_ops import _ServerOpsMixin
from stratum.server_preview import (
    PREVIEW_CSP_HEADER,
    PREVIEW_MIME_TYPES,
    build_preview_url,
    is_previewable_relpath,
)
from stratum.server_runtime import (
    DEFAULT_SERVER_MAX_STEPS,
    MAX_JSON_BODY_BYTES,
    MAX_SERVER_MAX_STEPS,
    PACKAGE_REPO_ROOT,
    WEB_DIR,
    _ServerRuntimeMixin,
    _package_version,
    _resolve_dev_repo_root,
    _write_runtime_token_file,
    default_state_base_dir,
    default_state_dir_for_workspace,
)
from stratum.server_streams import _format_sse, _sanitize_sse_value
from stratum.skills import DEFAULT_SKILLS_DIR, SkillRegistry
from stratum.stacks import DEFAULT_PACKS_DIR, StackPrefixCache
from stratum.threads import SuperThreadStore
from stratum.tools import SearchBackendFn
from stratum.update_check import check_for_update, is_update_check_disabled
from stratum.workspaces import WorkspaceRegistry, workspace_id_for_path

logger = logging.getLogger(__name__)

__all__ = [
    "DEFAULT_SERVER_MAX_STEPS",
    "HarnessHTTPServer",
    "HarnessRequestHandler",
    "HarnessServerState",
    "MAX_JSON_BODY_BYTES",
    "MAX_SERVER_MAX_STEPS",
    "PACKAGE_REPO_ROOT",
    "PREVIEW_CSP_HEADER",
    "PREVIEW_MIME_TYPES",
    "WEB_DIR",
    "_format_sse",
    "_sanitize_sse_value",
    "build_preview_url",
    "create_server",
    "default_state_base_dir",
    "default_state_dir_for_workspace",
    "is_previewable_relpath",
    "load_api_key",
    "run_server",
]


class HarnessServerState(_ServerRuntimeMixin, _ServerOpsMixin):
    """Thread-safe non-blocking runtime state for the localhost Stratum HTTP + SSE server."""

    def __init__(
        self,
        *,
        workspace_root: Path | str = ".",
        state_dir: Path | str | None = None,
        ledger_path: Path | str | None = None,
        packs_dir: Path | str | None = None,
        skills_dir: Path | str | None = None,
        config_dir: Path | str | None = None,
        model: str = DEFAULT_MODEL,
        fast_model: str = DEFAULT_DISTILLER_MODEL,
        fold_tokens: int | None = None,
        run_max_usd: float = DEFAULT_RUN_MAX_USD,
        global_cap_usd: float | None = None,
        backend_factory: Callable[[], InteractionsBackend] | None = None,
        distiller_factory: Callable[[], DistillerFn | None] | None = None,
        search_backend_factory: Callable[[], SearchBackendFn | None] | None = None,
        enable_tools_in_chat: bool = True,
        mcp_config_path: Path | str | None = None,
        mcp_registry: McpRegistry | None = None,
        eval_sandbox: bool = False,
        allow_harness_self_edit: bool = False,
        offline_mode: bool = False,
        max_steps: int = DEFAULT_SERVER_MAX_STEPS,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.repo_root: Path | None = _resolve_dev_repo_root()
        self._explicit_state_dir: Path | None = Path(state_dir).resolve() if state_dir else None
        self._explicit_ledger_path: Path | None = Path(ledger_path).resolve() if ledger_path else None
        self._explicit_mcp_config_path = mcp_config_path
        self._custom_mcp_registry = mcp_registry
        self.packs_dir = Path(packs_dir).resolve() if packs_dir else DEFAULT_PACKS_DIR.resolve()
        self.skills_dir = Path(skills_dir).resolve() if skills_dir else DEFAULT_SKILLS_DIR.resolve()
        self.prompt_loader = PromptStackLoader(config_dir=config_dir, workspace_root=self.workspace_root)
        self.onboarding_path = self.prompt_loader.config_dir / "onboarding.json"
        self.provider, self.model, self.fast_model, self.base_url = self._resolve_initial_provider_config(
            model=model, fast_model=fast_model,
        )
        self.fold_tokens: int | None = int(fold_tokens) if fold_tokens is not None else None
        self.run_max_usd = float(run_max_usd)
        self.global_cap_usd = self._resolve_initial_global_cap(global_cap_usd)
        self.backend_factory = backend_factory
        self.distiller_factory = distiller_factory
        self.search_backend_factory = search_backend_factory
        self.enable_tools_in_chat = enable_tools_in_chat
        self.allow_harness_self_edit = bool(allow_harness_self_edit)
        self.offline_mode = bool(offline_mode)
        self.max_steps = max(1, min(MAX_SERVER_MAX_STEPS, int(max_steps)))
        self.eval_sandbox_requested = bool(eval_sandbox)
        self.eval_sandbox_active = False

        self.session_token: str = secrets.token_hex(32)
        self.preview_token: str = secrets.token_hex(24)
        self.state_lock = threading.RLock()
        self.lock = self.state_lock
        self._api_key_cache_loaded = False
        self._cached_api_key: str | None = None
        self._cached_api_key_source: str = "missing"
        self._provider_key_cache: dict[str, tuple[str | None, str]] = {}
        self._cached_genai_client: GeminiInteractionsClient | None = None
        self._packs_cache: tuple[tuple[tuple[str, int, int], ...], list[Any], list[dict[str, Any]]] | None = None
        self.active_pack_slug = "permanent_ops"
        self.edit_policy = "auto_workspace"
        self.active_runs = ActiveRunRegistry(max_concurrent_runs=4)
        self._ws_contexts: dict[str, dict[str, Any]] = {}

        persist_user_cfg = (config_dir is not None) or (state_dir is None) or bool((os.environ.get("STRATUM_CONFIG_DIR") or "").strip())
        self._persist_user_cfg = persist_user_cfg
        self.workspace_registry = WorkspaceRegistry(
            self.prompt_loader.config_dir,
            persist=persist_user_cfg,
            extra_protected=(self.prompt_loader.config_dir, default_state_base_dir()),
        )
        self.policy_store = PermissionPolicyStore(self.prompt_loader.config_dir, persist=persist_user_cfg)
        self.sandbox_mode, self.sandbox_label = detect_sandbox_mode()
        self._update_available: dict[str, str] | None = None
        self._activate_workspace(self.workspace_root, initial=True)
        self._start_update_check_async()

    def get_update_available(self) -> dict[str, str] | None:
        with self.state_lock:
            return dict(self._update_available) if self._update_available is not None else None

    def _start_update_check_async(self) -> None:
        if (
            not self._persist_user_cfg
            or self.backend_factory is not None
            or self.effective_offline()
            or is_update_check_disabled(offline=self.offline_mode)
        ):
            return
        cur_ver = _package_version()
        cfg_dir = self.prompt_loader.config_dir

        def _bg() -> None:
            try:
                res = check_for_update(current_version=cur_ver, config_dir=cfg_dir, offline=self.effective_offline())
            except Exception as exc:  # pragma: no cover - defensive daemon guard
                logger.debug("Background update check failed silently: %s", exc)
                return
            if res is not None:
                with self.state_lock:
                    self._update_available = res

        threading.Thread(target=_bg, daemon=True, name="stratum-update-check").start()

    def _activate_workspace(self, target_ws: Path, *, initial: bool = False) -> None:
        ws_real = Path(os.path.realpath(str(target_ws)))
        wid = workspace_id_for_path(ws_real)
        self.workspace_root = ws_real
        self.prompt_loader.workspace_root = ws_real
        self.eval_sandbox_active = bool(self.eval_sandbox_requested and is_eval_sandbox_workspace(ws_real))
        if self.eval_sandbox_requested and not self.eval_sandbox_active:
            logger.warning("Ignoring --eval-sandbox on non-temp workspace: %s", ws_real.name)
        self.unloaded_workspace_mcp_notice = ""
        resolved_mcp_cfg = self._resolve_mcp_config_path(self._explicit_mcp_config_path)

        ctx = self._ws_contexts.get(wid)
        if ctx is None:
            st_dir = self._explicit_state_dir if initial and self._explicit_state_dir else default_state_dir_for_workspace(ws_real)
            ledger = self._explicit_ledger_path or (st_dir / "budget_ledger.json")
            mcp_reg = self._custom_mcp_registry or McpRegistry(
                config_path=resolved_mcp_cfg,
                manifest_lock_path=st_dir / "mcp_manifest_lock.json",
            )
            taste_path = st_dir / "taste_profile.json"
            self.taste_path = taste_path
            pgid_reg = OwnedPgidRegistry(st_dir)
            pgid_reg.reap_orphaned_pgids()
            mem_store = MemoryStore(st_dir)
            ctx = {
                "state_dir": st_dir,
                "pgid_registry": pgid_reg,
                "ledger_path": ledger,
                "scars_path": st_dir / "scars.jsonl",
                "mcp_registry": mcp_reg,
                "approval_gate": ApprovalGate(),
                "lease_manager": WorkspaceLeaseManager(),
                "prefix_cache": StackPrefixCache(ws_real, prompt_loader=self.prompt_loader),
                "thread_store": SuperThreadStore(st_dir, fold_tokens=self.fold_tokens),
                "skill_registry": SkillRegistry(self.skills_dir, override_dir=st_dir / "skills", mcp_registry=mcp_reg),
                "profile_stack": UserProfileStack(st_dir / "user_profile.json"),
                "search_index": WorkspaceSearchIndex(st_dir),
                "memory_store": mem_store,
                "memory_consolidator": MemoryConsolidator(mem_store),
                "taste_path": taste_path,
                "taste_profile": self._load_taste_profile(),
            }
            self._ws_contexts[wid] = ctx

        for attr, val in ctx.items():
            setattr(self, attr, val)
        self._file_sha_cache = {}
        self._skills_cache = None
        self._git_status_cache: tuple[float, dict[str, Any]] | None = None
        self.last_turn_metrics = {}
        self.workspace_registry.register_workspace(ws_real)

    @property
    def active_thread_id(self) -> str:
        return self.thread_store.active_thread_id

    @property
    def engine(self) -> PermanentThreadEngine:
        return self.thread_store.active_engine

    @engine.setter
    def engine(self, value: PermanentThreadEngine) -> None:
        self.thread_store.set_active_engine(value)

    def _resolve_mcp_config_path(self, explicit_path: Path | str | None) -> Path | None:
        """Load MCP config ONLY from explicit `--mcp-config` or `~/.config/stratum/mcp_config.json`."""
        for name in ("mcp_config.json", ".mcp.json"):
            if (self.workspace_root / name).is_file():
                self.unloaded_workspace_mcp_notice = (
                    f"Workspace `{name}` was not auto-loaded for security. Pass `--mcp-config` or copy into user config."
                )
                break
        if explicit_path:
            p = Path(explicit_path)
            return p.resolve() if p.is_absolute() else (self.workspace_root / p).resolve()
        user_cfg = self.prompt_loader.config_dir / "mcp_config.json"
        return user_cfg if user_cfg.is_file() else None

    def effective_policy(self) -> EffectivePolicy:
        return self.policy_store.evaluate(
            self.workspace_root,
            session_allow_patterns=self.approval_gate.permissions.list_patterns(),
        )

    def effective_offline(self) -> bool:
        return bool(self.offline_mode or self.effective_policy().disable_web_search)

    def workspace_snapshot(self) -> dict[str, Any]:
        return self.workspace_registry.snapshot(
            self.workspace_root, sandbox_mode=self.sandbox_mode, sandbox_label=self.sandbox_label,
        )

    def policy_snapshot(self) -> dict[str, Any]:
        return self.effective_policy().to_public_dict(
            sandbox_mode=self.sandbox_mode, sandbox_label=self.sandbox_label,
        )

    def close_all_mcp(self) -> None:
        """Close MCP connections and workspace memory stores across every cached workspace context."""
        seen: set[int] = set()
        with self.state_lock:
            regs = [self.mcp_registry] + [ctx["mcp_registry"] for ctx in self._ws_contexts.values() if ctx.get("mcp_registry")]
            cons = [ctx["memory_consolidator"] for ctx in self._ws_contexts.values() if ctx.get("memory_consolidator")]
            stores = [ctx["memory_store"] for ctx in self._ws_contexts.values() if ctx.get("memory_store")]
        for reg in regs:
            if id(reg) not in seen:
                seen.add(id(reg))
                reg.close_all()
        for c in cons:
            c.shutdown()
        for st in stores:
            st.close()

    def invalidate_git_cache(self) -> None:
        with self.state_lock:
            self._git_status_cache = None

    def git_status(self, *, force_refresh: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        with self.state_lock:
            cached = self._git_status_cache
            if not force_refresh and cached is not None and (now - cached[0]) < 2.0:
                return dict(cached[1])
            ws = self.workspace_root
        snap = git_status_snapshot(ws)
        with self.state_lock:
            if self.workspace_root == ws:
                self._git_status_cache = (time.monotonic(), snap)
        return dict(snap)

    def git_summary(self) -> dict[str, Any]:
        st = self.git_status(force_refresh=False)
        return {
            "is_git_repo": bool(st.get("is_git_repo", False)),
            "branch": str(st.get("branch") or ""),
            "dirty_count": int(st.get("dirty_count", 0)),
            "clean": bool(st.get("clean", True)),
        }

    def git_diff(self, *, rel_path: str = "") -> dict[str, Any]:
        return git_diff_snapshot(self.workspace_root, rel_path=rel_path)

    def turn_diff(self, turn_id: int, *, thread_id: str | None = None) -> dict[str, Any]:
        tid = self.thread_store.resolve_thread_id(thread_id, allow_archived=True)
        eng = self.thread_store.get_engine(tid)
        mounts = tuple(self.workspace_registry.get_mounts(self.workspace_root))
        return load_turn_diff(eng.state_dir, turn_id, self.workspace_root, thread_id=tid, extra_mounts=mounts)

    def _assert_no_active_runs_for_mutation(self) -> None:
        active = self.active_runs.list_active()
        if active:
            raise RuntimeError(
                f"ACTIVE_RUNS_CONFLICT: {len(active)} run(s) still active. Wait for active turns to finish first."
            )

    def rollback_turn(self, turn_id: int, body: dict[str, Any]) -> dict[str, Any]:
        self._assert_no_active_runs_for_mutation()
        tid = self.thread_store.resolve_thread_id(str(body.get("thread_id") or "").strip() or None, allow_archived=False)
        eng = self.thread_store.get_engine(tid)
        raw_paths = body.get("paths")
        paths_list = [str(p) for p in raw_paths] if isinstance(raw_paths, list) else None
        mounts = tuple(self.workspace_registry.get_mounts(self.workspace_root))
        ok_exec, holder = self.lease_manager.acquire_exec_lease(node_id="human_rollback", node_title="Undo changes")
        if not ok_exec:
            raise RuntimeError(f"ACTIVE_RUNS_CONFLICT: Workspace is busy with `{(holder or {}).get('node_title', 'another task')}`.")
        try:
            self._assert_no_active_runs_for_mutation()
            res = rollback_turn_changes(
                eng.state_dir, turn_id, self.workspace_root,
                paths=paths_list, force=bool(body.get("force", False)), extra_mounts=mounts,
            )
            eng.update_event_turn_changes(turn_id, res["turn_changes"])
            with self.state_lock:
                self._file_sha_cache.clear()
                self._git_status_cache = None
            return {"status": "ok", **res, "git": self.git_status(force_refresh=True), "state": self.snapshot_state(thread_id=tid)}
        finally:
            self.lease_manager.release_exec_lease(node_id="human_rollback")

    def git_branch(self, body: dict[str, Any]) -> dict[str, Any]:
        self._assert_no_active_runs_for_mutation()
        ok_exec, holder = self.lease_manager.acquire_exec_lease(node_id="human_git", node_title="Git branch")
        if not ok_exec:
            raise RuntimeError(f"ACTIVE_RUNS_CONFLICT: Workspace is busy with `{(holder or {}).get('node_title', 'another task')}`.")
        try:
            self._assert_no_active_runs_for_mutation()
            res = git_switch_or_create_branch(self.workspace_root, name=str(body.get("name") or ""), create=bool(body.get("create", True)))
            with self.state_lock:
                self._file_sha_cache.clear()
                self._git_status_cache = (time.monotonic(), res["git"])
            self.prefix_cache.refresh_terrain()
            return {"status": "ok", **res, "state": self.snapshot_state()}
        finally:
            self.lease_manager.release_exec_lease(node_id="human_git")

    def git_commit(self, body: dict[str, Any]) -> dict[str, Any]:
        self._assert_no_active_runs_for_mutation()
        raw_paths = body.get("paths")
        if not isinstance(raw_paths, list):
            raise ValueError("Field 'paths' must be a list of file paths.")
        ok_exec, holder = self.lease_manager.acquire_exec_lease(node_id="human_git", node_title="Git commit")
        if not ok_exec:
            raise RuntimeError(f"ACTIVE_RUNS_CONFLICT: Workspace is busy with `{(holder or {}).get('node_title', 'another task')}`.")
        try:
            self._assert_no_active_runs_for_mutation()
            res = git_commit_paths(self.workspace_root, message=str(body.get("message") or ""), paths=[str(p) for p in raw_paths])
            with self.state_lock:
                self._git_status_cache = (time.monotonic(), res["git"])
            return {"status": "ok", **res, "state": self.snapshot_state()}
        finally:
            self.lease_manager.release_exec_lease(node_id="human_git")


class HarnessHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bound to a HarnessServerState runtime instance + 0600 session token file."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], runtime: HarnessServerState) -> None:
        self.runtime = runtime
        self._token_file_path: Path | None = None
        super().__init__(server_address, HarnessRequestHandler)
        bound_port = int(self.server_address[1])
        try:
            self._token_file_path = _write_runtime_token_file(bound_port, runtime.session_token)
        except OSError as exc:
            logger.warning("Could not write runtime session token file for port %s: %s", bound_port, exc)

    def server_close(self) -> None:
        self.runtime.active_runs.close_subscribers()
        tok_path = self._token_file_path
        self._token_file_path = None
        if tok_path is not None and tok_path.is_file():
            try:
                tok_path.unlink()
            except OSError as exc:
                logger.debug("Ignoring runtime token cleanup error: %s", exc)
        super().server_close()


def create_server(
    *,
    host: str = "127.0.0.1",
    port: int = 41960,
    runtime: HarnessServerState | None = None,
    workspace_root: Path | str = ".",
) -> HarnessHTTPServer:
    """Create a bound `HarnessHTTPServer` ready for `serve_forever()` or background testing."""
    rt = runtime or HarnessServerState(workspace_root=workspace_root)
    return HarnessHTTPServer((host, int(port)), rt)


def run_server(
    *,
    host: str = "127.0.0.1",
    port: int = 41960,
    workspace_root: Path | str = ".",
    state_dir: Path | str | None = None,
    ledger_path: Path | str | None = None,
    model: str = DEFAULT_MODEL,
    fold_tokens: int | None = None,
    run_max_usd: float = DEFAULT_RUN_MAX_USD,
    global_cap_usd: float | None = None,
    open_browser: bool = False,
    headless: bool = False,
    mcp_config: Path | str | None = None,
    eval_sandbox: bool = False,
    allow_harness_self_edit: bool = False,
    offline_mode: bool = False,
    max_steps: int = DEFAULT_SERVER_MAX_STEPS,
) -> int:
    """Start the localhost HTTP/SSE + MCP 2026-07-28 server and block until KeyboardInterrupt."""
    rt = HarnessServerState(
        workspace_root=workspace_root, state_dir=state_dir, ledger_path=ledger_path, model=model,
        fold_tokens=fold_tokens, run_max_usd=run_max_usd, global_cap_usd=global_cap_usd,
        mcp_config_path=mcp_config, eval_sandbox=eval_sandbox,
        allow_harness_self_edit=allow_harness_self_edit, offline_mode=offline_mode, max_steps=max_steps,
    )
    server = create_server(host=host, port=port, runtime=rt)
    bound_host, bound_port = server.server_address[:2]
    url = f"http://{bound_host}:{bound_port}"
    mode_label = "headless API + MCP" if headless else "Web UI + MCP"
    print(f"stratum ({mode_label}) listening at {url} | MCP: {url}/mcp (workspace={rt.workspace_root.name})")
    if open_browser and not headless:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down Stratum server.")
    finally:
        rt.close_all_mcp()
        server.server_close()
    return 0
