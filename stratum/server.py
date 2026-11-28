"""Zero-dependency stdlib HTTP + SSE localhost server for `stratum serve`."""
from __future__ import annotations

import json
import logging
import math
import os
import secrets
import threading
import time
import webbrowser
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from stratum.approvals import ApprovalGate, WorkspaceLeaseManager, compute_file_sha256
from stratum.compose import list_second_opinion_lenses
from stratum.contracts import ActiveRunRegistry, CancellationToken, TrustTier, now_iso_utc
from stratum.engine import (
    DEFAULT_DISTILLER_MODEL,
    DEFAULT_GLOBAL_CAP_USD,
    DEFAULT_MODEL,
    DEFAULT_RUN_MAX_USD,
    BudgetLedger,
    BudgetedBackend,
    GeminiInteractionsClient,
    InteractionsBackend,
)
from stratum.fold_physics import get_model_context_window
from stratum.folding import DistillerFn, make_flash_lite_distiller
from stratum.fs_atomic import (
    atomic_write_json,
    atomic_write_text,
    default_state_dir_for_workspace,
    resolve_state_base_dir,
)
from stratum.git_ops import (
    git_commit_paths,
    git_diff_snapshot,
    git_status_snapshot,
    git_switch_or_create_branch,
    list_git_visible_files,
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
from stratum.providers import (
    PROVIDER_ORDER,
    PROVIDER_SPECS,
    AnthropicMessagesBackend,
    OpenAICompatBackend,
    get_provider_spec,
    validate_provider_base_url,
)
from stratum.sandbox import detect_sandbox_mode
from stratum.search_export import (
    WorkspaceSearchIndex,
    aggregate_usage_history,
    build_thread_export_payload,
    render_thread_export_markdown,
    safe_export_filename,
)
from stratum.secrets import (
    detect_storage_backend,
    load_api_key,
    load_api_key_with_source,
    store_api_key,
)
from stratum.security import (
    is_within as _is_within,
    is_within_casefold as _is_within_casefold,
    scrub_secrets,
    strip_bidi_and_control,
)
from stratum.server_preview import (
    MAX_JSON_BODY_BYTES,
    PREVIEW_CSP_HEADER,
    PREVIEW_MIME_TYPES,
    WEB_DIR,
    _load_workspace_domain_stack,
    _package_version,
    _render_runtime_surface_block,
    build_preview_url,
    is_previewable_relpath,
    is_secret_relpath,
)
from stratum.server_streams import _format_sse, _sanitize_sse_value
from stratum.skills import DEFAULT_SKILLS_DIR, SkillRegistry, lint_skills
from stratum.stack_notes import dispatch_attach_artifact, is_note_stale_on_disk
from stratum.stacks import DEFAULT_PACKS_DIR, PackRegistry, ScarStore, StackPrefixCache
from stratum.terrain import SKIP_DIRS
from stratum.threads import SuperThreadStore
from stratum.tools import PLAN_ONLY_TOOL_NAMES, SearchBackendFn, WorkspaceTools, make_gemini_search_sidecar
from stratum.update_check import check_for_update, is_update_check_disabled
from stratum.workspaces import (
    WorkspaceRegistry,
    is_hard_blocked_path,
    mounts_fingerprint,
    workspace_id_for_path,
)

logger = logging.getLogger(__name__)

PACKAGE_REPO_ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_LOAD_API_KEY = load_api_key
DEFAULT_STATE_BASE_DIR = Path.home() / ".local" / "state" / "stratum"
MIN_GLOBAL_CAP_USD = 0.50
MAX_GLOBAL_CAP_USD = 10000.0
DEFAULT_SERVER_MAX_STEPS = 20

default_state_base_dir = resolve_state_base_dir

__all__ = [
    "DEFAULT_SERVER_MAX_STEPS",
    "HarnessHTTPServer",
    "HarnessRequestHandler",
    "HarnessServerState",
    "MAX_JSON_BODY_BYTES",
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


def _resolve_dev_repo_root() -> Path | None:
    cand = Path(PACKAGE_REPO_ROOT).resolve()
    return cand if (cand / "pyproject.toml").is_file() else None


def _write_runtime_token_file(port: int, token: str) -> Path:
    tok_path = resolve_state_base_dir() / "runtime" / f"{int(port)}.token"
    return atomic_write_text(tok_path, token + "\n", mode=0o600)


def _read_json_file(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Failed reading JSON artifact %s: %s", path.name, exc)
        return None


class HarnessServerState:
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
        self.max_steps = max(1, int(max_steps))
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
            extra_protected=(self.prompt_loader.config_dir, resolve_state_base_dir()),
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
            }
            self._ws_contexts[wid] = ctx

        for attr, val in ctx.items():
            setattr(self, attr, val)
        self._file_sha_cache: dict[str, tuple[tuple[int, int], str]] = {}
        self._skills_cache: tuple[tuple[Any, ...], list[dict[str, Any]], dict[str, Any]] | None = None
        self._git_status_cache: tuple[float, dict[str, Any]] | None = None
        self.last_turn_metrics: dict[str, Any] = {}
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

    # ── Tools, onboarding, provider/key resolution, and live backends ──

    def make_workspace_tools(
        self,
        *,
        tools_mode: str,
        search_fn: SearchBackendFn | None,
        run_id: str,
        cancel_token: CancellationToken,
        plan_only: bool = False,
    ) -> WorkspaceTools | None:
        if tools_mode == "none":
            return None
        policy = self.effective_policy()
        mounts = self.workspace_registry.get_mounts(self.workspace_root)
        protected = [
            self.state_dir,
            self.prompt_loader.config_dir,
            self.packs_dir,
            self.skills_dir,
            self.ledger_path,
            self.scars_path,
        ]
        is_ro = bool(tools_mode in ("readonly", "fast") or plan_only or policy.force_readonly)
        eff_offline = bool(self.offline_mode or policy.disable_web_search)
        return WorkspaceTools(
            self.workspace_root,
            readonly=is_ro,
            allow_writes=(not is_ro),
            allow_commands=(not is_ro),
            allow_tests=(not is_ro),
            allowed_tool_names=PLAN_ONLY_TOOL_NAMES if plan_only else None,
            approval_gate=self.approval_gate,
            lease_manager=self.lease_manager,
            edit_policy=policy.effective_edit_policy,
            search_backend=None if eff_offline else search_fn,
            snapshot_dir=self.state_dir / "snapshots" / run_id,
            audit_log_path=self.state_dir / "command_audit.jsonl",
            run_id=run_id,
            cancel_token=cancel_token,
            mcp_registry=self.mcp_registry,
            protected_paths=protected,
            allow_harness_self_edit=self.allow_harness_self_edit,
            extra_mounts=mounts,
            permission_policy=policy,
            config_dir=self.prompt_loader.config_dir,
            state_base_dir=resolve_state_base_dir(),
            extra_sandbox_hard_blocks=(self.state_dir, self.ledger_path),
            disable_web_search=eff_offline,
            pgid_registry=getattr(self, "pgid_registry", None),
        )

    def compile_fast_identity(self) -> dict[str, Any]:
        ident = self.prompt_loader.compile(tier="fast")
        return {
            "system_block": ident.system_block,
            "persona_slug": ident.persona_slug,
            "persona_register": ident.persona_register,
        }

    def resolve_safe_path(self, raw_path: str | None) -> Path:
        cleaned = (raw_path or "").strip()
        if not cleaned or cleaned == ".":
            return self.workspace_root
        candidate = Path(cleaned)
        if candidate.is_absolute():
            resolved = candidate.resolve()
        else:
            ws_cand = (self.workspace_root / candidate).resolve()
            if ws_cand.exists() or self.repo_root is None:
                resolved = ws_cand
            else:
                resolved = (self.repo_root / candidate).resolve()
        if _is_within(resolved, self.workspace_root):
            return resolved
        if self.repo_root is not None and _is_within(resolved, self.repo_root):
            return resolved
        raise PermissionError("Requested path is outside the allowed workspace root.")

    def _safe_onboarding_path(self, *, create_dir: bool = False) -> Path | None:
        cfg_dir = self.prompt_loader.config_dir
        if create_dir:
            cfg_dir.mkdir(parents=True, exist_ok=True)
            if os.name == "posix":
                try:
                    os.chmod(cfg_dir, 0o700)
                except OSError as exc:
                    logger.warning("Failed enforcing 0700 on config dir %s: %s", cfg_dir.name, exc)
                    return None
        if not cfg_dir.is_dir():
            return None
        target = self.onboarding_path
        if target.is_symlink():
            return None
        try:
            cfg_real = Path(os.path.realpath(cfg_dir))
            target_real = Path(os.path.realpath(target))
            ws_real = Path(os.path.realpath(self.workspace_root))
        except OSError as exc:
            logger.debug("Unable to resolve onboarding config path: %s", exc)
            return None
        if not _is_within(target_real, cfg_real) or _is_within(target_real, ws_real):
            return None
        return target

    def _read_onboarding_config(self) -> dict[str, Any]:
        target = self._safe_onboarding_path(create_dir=False)
        if target is None or not target.is_file():
            return {"completed": False}
        data = _read_json_file(target)
        return data if isinstance(data, dict) else {"completed": False}

    def _write_onboarding_config(self, payload: dict[str, Any]) -> None:
        target = self._safe_onboarding_path(create_dir=True)
        if target is None:
            raise RuntimeError("Refusing to write onboarding config to unsafe path.")
        atomic_write_json(target, payload, mode=0o600, sort_keys=True)

    def _resolve_initial_provider_config(
        self,
        *,
        model: str,
        fast_model: str,
    ) -> tuple[str, str, str, str]:
        cfg = self._read_onboarding_config()
        raw_pid = str(cfg.get("provider") or "gemini").strip().lower()
        pid = raw_pid if raw_pid in PROVIDER_SPECS else "gemini"
        spec = PROVIDER_SPECS[pid]
        saved_model = str(cfg.get("model") or "").strip()
        saved_fast = str(cfg.get("fast_model") or "").strip()
        saved_url = str(cfg.get("base_url") or "").strip()
        eff_model = model if model != DEFAULT_MODEL else (saved_model or spec.default_model)
        eff_fast = fast_model if fast_model != DEFAULT_DISTILLER_MODEL else (saved_fast or spec.default_fast_model)
        try:
            eff_url = validate_provider_base_url(pid, saved_url, resolve_dns=False)
        except ValueError as exc:
            logger.warning("Ignoring invalid saved base_url for %s: %s", pid, exc)
            eff_url = spec.default_base_url
        return pid, eff_model, eff_fast, eff_url

    def _resolve_initial_global_cap(self, explicit_cap: float | None) -> float:
        if explicit_cap is not None:
            return float(explicit_cap)
        cfg = self._read_onboarding_config()
        raw_cap = cfg.get("global_cap_usd")
        if isinstance(raw_cap, (int, float)) and not isinstance(raw_cap, bool):
            val = float(raw_cap)
            if math.isfinite(val) and MIN_GLOBAL_CAP_USD <= val <= MAX_GLOBAL_CAP_USD:
                return round(val, 2)
        return float(DEFAULT_GLOBAL_CAP_USD)

    def _resolve_api_key_cached(self) -> tuple[str | None, str]:
        """Resolve GEMINI_API_KEY once per server lifetime (env fast-path, cached secret store fallback)."""
        env_key = (os.environ.get("GEMINI_API_KEY") or "").strip()
        if env_key:
            return env_key, "env"
        with self.state_lock:
            if self._api_key_cache_loaded:
                return self._cached_api_key, self._cached_api_key_source
        try:
            if load_api_key is not _DEFAULT_LOAD_API_KEY:
                key = load_api_key()
                src = "keychain"
            else:
                key, src = load_api_key_with_source(config_dir=self.prompt_loader.config_dir)
        except RuntimeError as exc:
            logger.debug("API key lookup unavailable: %s", exc)
            key = None
            src = "missing"
        with self.state_lock:
            self._cached_api_key = key
            self._cached_api_key_source = src
            self._api_key_cache_loaded = True
            return self._cached_api_key, self._cached_api_key_source

    def _resolve_provider_api_key(self, provider_id: str | None = None) -> tuple[str | None, str]:
        spec = get_provider_spec(provider_id or self.provider)
        if spec.is_local or not spec.requires_api_key:
            return None, "local_no_key"
        if spec.provider_id == "gemini":
            return self._resolve_api_key_cached()
        env_val = (os.environ.get(spec.api_key_env) or "").strip()
        if env_val:
            return env_val, "env"
        with self.state_lock:
            cached = self._provider_key_cache.get(spec.provider_id)
            if cached is not None:
                return cached
        try:
            res = load_api_key_with_source(
                keychain_service=spec.api_key_env,
                config_dir=self.prompt_loader.config_dir,
            )
        except RuntimeError as exc:
            logger.debug("API key lookup unavailable for %s: %s", spec.provider_id, exc)
            res = (None, "missing")
        with self.state_lock:
            self._provider_key_cache[spec.provider_id] = res
        return res

    def get_live_client(self) -> InteractionsBackend:
        spec = get_provider_spec(self.provider)
        key, _src = self._resolve_provider_api_key(spec.provider_id)
        if spec.provider_id == "gemini":
            if not key:
                raise RuntimeError("GEMINI_API_KEY not found in environment, OS secret store, or local config.")
            with self.state_lock:
                if self._cached_genai_client is None or self._cached_api_key != key:
                    self._cached_genai_client = GeminiInteractionsClient(key)
                    self._cached_api_key = key
                return self._cached_genai_client
        if spec.provider_id == "anthropic":
            if not key:
                raise RuntimeError("ANTHROPIC_API_KEY not found in environment, OS secret store, or local config.")
            return AnthropicMessagesBackend(key, base_url=self.base_url or spec.default_base_url)
        if spec.requires_api_key and not key:
            raise RuntimeError(f"{spec.api_key_env} not found in environment, OS secret store, or local config.")
        return OpenAICompatBackend(
            provider_id=spec.provider_id,
            api_key=key or "",
            base_url=self.base_url or spec.default_base_url,
        )

    def check_api_key_status(self) -> dict[str, Any]:
        spec = get_provider_spec(self.provider)
        if self.backend_factory is not None:
            return {
                "configured": True, "source": "custom", "provider": spec.provider_id,
                "api_key_env": spec.api_key_env, "requires_api_key": spec.requires_api_key,
                "model": self.model, "message": "Custom backend configured.",
            }
        key, src = self._resolve_provider_api_key(spec.provider_id)
        if not spec.requires_api_key:
            return {
                "configured": True, "source": "local_no_key", "provider": spec.provider_id,
                "api_key_env": "", "requires_api_key": False, "model": self.model,
                "message": f"{spec.label} runs locally with no API key required.",
            }
        if key:
            return {
                "configured": True, "source": src, "provider": spec.provider_id,
                "api_key_env": spec.api_key_env, "requires_api_key": True, "model": self.model,
                "message": f"{spec.label} key loaded from {src}.",
            }
        hint = f"Set {spec.api_key_env} in your shell or complete Setup to store it securely. All offline checks work locally."
        return {
            "configured": False, "source": "missing", "provider": spec.provider_id,
            "api_key_env": spec.api_key_env, "requires_api_key": True, "model": self.model,
            "message": hint, "hint": hint,
        }

    def onboarding_status(self) -> dict[str, Any]:
        key_status = self.check_api_key_status()
        cfg = self._read_onboarding_config()
        backend_id, backend_label = detect_storage_backend()
        spec = get_provider_spec(self.provider)
        api_key_configured = bool(key_status.get("configured"))
        completed = bool(cfg.get("completed", False))
        needs_onboarding = (self.backend_factory is None) and (not api_key_configured) and (not completed)
        providers_list: list[dict[str, Any]] = []
        for pid in PROVIDER_ORDER:
            pspec = PROVIDER_SPECS[pid]
            if pid == spec.provider_id and self.backend_factory is not None:
                p_cfg, p_src = True, "custom"
            else:
                pkey, p_src = self._resolve_provider_api_key(pid)
                p_cfg = (not pspec.requires_api_key) or bool(pkey)
            providers_list.append(pspec.to_public_dict(api_key_configured=p_cfg, api_key_source=p_src))
        with self.state_lock:
            cap_val = round(float(self.global_cap_usd), 2)
        return {
            "needs_onboarding": needs_onboarding,
            "completed": completed,
            "completed_at": str(cfg.get("completed_at") or cfg.get("updated_at") or ""),
            "provider": spec.provider_id,
            "provider_label": spec.label,
            "model": self.model,
            "fast_model": self.fast_model,
            "base_url": self.base_url,
            "api_key_env": spec.api_key_env,
            "requires_api_key": spec.requires_api_key,
            "api_key_configured": api_key_configured,
            "api_key_source": str(key_status.get("source") or "missing"),
            "cache_support": {"mode": spec.cache_mode, "label": spec.cache_label},
            "providers": providers_list,
            "storage_backend": backend_id,
            "storage_label": backend_label,
            "workspace_name": self.workspace_root.name,
            "workspace_path": self.workspace_root.name,
            "global_cap_usd": cap_val,
            "active_persona": self.prompt_loader.active_persona_slug(),
        }

    def _validate_onboarding_cap(self, body: dict[str, Any]) -> float | None:
        if "global_cap_usd" not in body or body["global_cap_usd"] in (None, ""):
            return None
        raw_cap = body["global_cap_usd"]
        if isinstance(raw_cap, bool) or not isinstance(raw_cap, (int, float)):
            raise ValueError("Spending cap must be a valid number.")
        cap_val = float(raw_cap)
        if not math.isfinite(cap_val) or cap_val < MIN_GLOBAL_CAP_USD or cap_val > MAX_GLOBAL_CAP_USD:
            raise ValueError(
                f"Spending cap must be between ${MIN_GLOBAL_CAP_USD:.2f} and ${MAX_GLOBAL_CAP_USD:.0f}."
            )
        return round(cap_val, 2)

    def complete_onboarding(self, body: dict[str, Any]) -> dict[str, Any]:
        new_cap = self._validate_onboarding_cap(body)
        persona_slug = str(body.get("active_persona") or "").strip()
        if persona_slug and persona_slug not in set(self.prompt_loader.list_persona_slugs()):
            raise ValueError(f"Unknown assistant voice: {persona_slug!r}.")

        raw_provider = str(body.get("provider") or self.provider or "gemini").strip().lower()
        spec = get_provider_spec(raw_provider)
        provider_changed = spec.provider_id != self.provider
        raw_model = str(body.get("model") or "").strip()
        raw_fast = str(body.get("fast_model") or "").strip()
        new_model = raw_model or (spec.default_model if provider_changed else (self.model or spec.default_model))
        new_fast = raw_fast or (spec.default_fast_model if provider_changed else (self.fast_model or spec.default_fast_model))
        raw_base_url = str(body.get("base_url") or "").strip() if "base_url" in body else ("" if provider_changed else self.base_url)
        new_base_url = validate_provider_base_url(spec.provider_id, raw_base_url, resolve_dns=False)

        skip_key = bool(body.get("skip_api_key", False) or body.get("skip", False))
        raw_api_key = body.get("api_key")
        if raw_api_key is not None and not isinstance(raw_api_key, str):
            raise ValueError("API key must be a text string.")
        cleaned_key = (raw_api_key or "").strip() if isinstance(raw_api_key, str) else ""

        api_key_saved = False
        if cleaned_key and not skip_key and spec.requires_api_key:
            store_api_key(cleaned_key, keychain_service=spec.api_key_env, config_dir=self.prompt_loader.config_dir)
            api_key_saved = True

        if persona_slug:
            self.prompt_loader.select_active(persona=persona_slug)

        with self.state_lock:
            self.provider = spec.provider_id
            self.model = new_model
            self.fast_model = new_fast
            self.base_url = new_base_url
            if api_key_saved or provider_changed:
                self._cached_api_key = None
                self._cached_api_key_source = "missing"
                self._cached_genai_client = None
                self._api_key_cache_loaded = False
                self._provider_key_cache.clear()
            if new_cap is not None:
                self.global_cap_usd = new_cap
            persisted_cap = round(float(self.global_cap_usd), 2)
            now_ts = now_iso_utc()
            self._write_onboarding_config({
                "completed": True,
                "completed_at": now_ts,
                "provider": self.provider,
                "model": self.model,
                "fast_model": self.fast_model,
                "base_url": self.base_url,
                "global_cap_usd": persisted_cap,
                "updated_at": now_ts,
            })
        onb = self.onboarding_status()
        return {
            "status": "ok",
            "api_key_saved": api_key_saved,
            "api_key_source": onb["api_key_source"],
            "onboarding": onb,
            "state": self.snapshot_state(),
        }

    def build_live_backends(
        self,
        *,
        run_id: str,
    ) -> tuple[InteractionsBackend, DistillerFn | None, SearchBackendFn | None, InteractionsBackend | None]:
        eff_offline = self.effective_offline()
        if self.backend_factory is not None:
            primary = self.backend_factory()
            distiller = self.distiller_factory() if self.distiller_factory is not None else None
            search_fn = None if eff_offline else (self.search_backend_factory() if self.search_backend_factory is not None else None)
            return primary, distiller, search_fn, None

        ledger = BudgetLedger(self.ledger_path, global_cap_usd=self.global_cap_usd)
        client = self.get_live_client()
        primary = BudgetedBackend(client, ledger=ledger, run_id=run_id, run_max_usd=self.run_max_usd, role="web_chat", provider=self.provider)
        dist_backend = BudgetedBackend(client, ledger=ledger, run_id=run_id, run_max_usd=self.run_max_usd, role="web_distiller", provider=self.provider)
        review_backend = BudgetedBackend(client, ledger=ledger, run_id=run_id, run_max_usd=self.run_max_usd, role="recipient_review", provider=self.provider)
        search_fn: SearchBackendFn | None = None
        if self.provider == "gemini" and not eff_offline:
            search_backend = BudgetedBackend(client, ledger=ledger, run_id=run_id, run_max_usd=self.run_max_usd, role="web_search_sidecar", provider="gemini")
            search_fn = make_gemini_search_sidecar(search_backend)
        return primary, make_flash_lite_distiller(dist_backend, model=self.fast_model), search_fn, review_backend

    def build_router_backend(self, *, run_id: str) -> InteractionsBackend | None:
        if self.backend_factory is not None:
            return None
        ledger = BudgetLedger(self.ledger_path, global_cap_usd=self.global_cap_usd)
        client = self.get_live_client()
        return BudgetedBackend(client, ledger=ledger, run_id=run_id, run_max_usd=self.run_max_usd, role="front_door_router", provider=self.provider)

    # ── Workspaces, permissions, memory, search/export, stack compile, and snapshots ──

    def switch_workspace(self, *, workspace_id: str = "", path: str = "") -> dict[str, Any]:
        target: Path
        if workspace_id.strip():
            rec = self.workspace_registry.get_by_id(workspace_id.strip())
            if rec is None:
                raise KeyError(f"Unknown workspace id: {workspace_id!r}")
            target = self.workspace_registry.validate_workspace_path(rec.path, must_exist=True)
        else:
            target = self.workspace_registry.validate_workspace_path(path, must_exist=True)
        with self.state_lock:
            if self.active_runs.list_active():
                raise RuntimeError("ACTIVE_RUNS_CONFLICT: Wait for active runs to finish before switching workspaces.")
            self._activate_workspace(target, initial=False)
        return {"status": "ok", "workspace": self.workspace_snapshot(), "state": self.snapshot_state()}

    def create_workspace(self, raw_path: str) -> dict[str, Any]:
        with self.state_lock:
            if self.active_runs.list_active():
                raise RuntimeError("ACTIVE_RUNS_CONFLICT: Wait for active runs to finish before creating and switching workspaces.")
            created = self.workspace_registry.create_workspace_dir(raw_path)
            self._activate_workspace(created, initial=False)
        return {"status": "ok", "workspace": self.workspace_snapshot(), "state": self.snapshot_state()}

    def mutate_mounts(self, body: dict[str, Any]) -> dict[str, Any]:
        action = str(body.get("action") or "add").strip().lower()
        if action == "add":
            self.workspace_registry.add_mount(
                self.workspace_root,
                str(body.get("path") or ""),
                mode=str(body.get("mode") or "ro"),
                alias=str(body.get("alias") or ""),
            )
        elif action == "remove":
            self.workspace_registry.remove_mount(self.workspace_root, str(body.get("alias") or ""))
        else:
            raise ValueError("Mount action must be `add` or `remove`.")
        return {"status": "ok", "workspace": self.workspace_snapshot(), "state": self.snapshot_state()}

    def mutate_permissions(self, body: dict[str, Any]) -> dict[str, Any]:
        action = str(body.get("action") or "revoke").strip().lower()
        if action == "clear":
            self.approval_gate.permissions.clear()
        elif action == "revoke":
            self.approval_gate.permissions.revoke(str(body.get("pattern") or ""))
        elif action == "set_preset":
            self.policy_store.set_preset(str(body.get("preset") or ""))
        elif action == "add_rule":
            self.policy_store.add_global_rule(
                effect=str(body.get("effect") or "deny"),
                pattern=str(body.get("pattern") or ""),
            )
        elif action == "remove_rule":
            rid = str(body.get("rule_id") or "").strip()
            if rid.startswith("floor:") or rid.startswith("project:"):
                raise PermissionError("Floor and project-defined rules cannot be removed here.")
            if rid.startswith("session:allow:"):
                self.approval_gate.permissions.revoke(rid[len("session:allow:"):])
            elif not self.policy_store.remove_global_rule(rid):
                raise KeyError(f"Rule not found: {rid!r}")
        else:
            raise ValueError(f"Unsupported permissions action: {action!r}")
        return {
            "status": "ok",
            "patterns": self.approval_gate.permissions.list_patterns(),
            "policy": self.policy_snapshot(),
            "state": self.snapshot_state(),
        }

    def trust_project_policy(self, body: dict[str, Any]) -> dict[str, Any]:
        self.policy_store.record_project_trust(
            self.workspace_root,
            decision=str(body.get("decision") or ""),
            policy_sha256=str(body.get("policy_sha256") or ""),
        )
        return {"status": "ok", "policy": self.policy_snapshot(), "state": self.snapshot_state()}

    def search_workspace(self, query: str, *, limit: int = 20) -> dict[str, Any]:
        return self.search_index.search(self.thread_store, query, limit=limit)

    def usage_history(self) -> dict[str, Any]:
        with self.state_lock:
            cap_val = float(self.global_cap_usd)
        return aggregate_usage_history(
            self.ledger_path,
            global_cap_usd=cap_val,
            thread_store=self.thread_store,
        )

    def export_thread(self, thread_id: str, *, fmt: str = "md") -> tuple[bytes, str, str]:
        clean_fmt = (fmt or "md").strip().lower()
        if clean_fmt not in ("md", "json"):
            raise ValueError("Query param 'format' must be 'md' or 'json'.")
        payload, title = build_thread_export_payload(
            self.thread_store,
            thread_id,
            workspace_name=self.workspace_root.name,
            version=_package_version(),
        )
        fname = safe_export_filename(payload["thread"]["thread_id"], title, clean_fmt)
        if clean_fmt == "json":
            return (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8"), "application/json; charset=utf-8", fname
        return render_thread_export_markdown(payload).encode("utf-8"), "text/markdown; charset=utf-8", fname

    def timeline_page(
        self,
        *,
        thread_id: str | None = None,
        before_turn: int | None = None,
        around_turn: int | None = None,
        limit: int = 80,
    ) -> dict[str, Any]:
        resolved_tid = self.thread_store.resolve_thread_id(thread_id, allow_archived=True)
        eng = self.thread_store.get_engine(resolved_tid)
        eff_lim = max(1, min(200, int(limit)))
        with self.state_lock:
            all_ev = [ev.to_dict() for ev in eng.events]
        total = len(all_ev)
        if around_turn is not None:
            idx = next((i for i, e in enumerate(all_ev) if int(e.get("turn_id") or 0) == around_turn), None)
            if idx is None:
                page = all_ev[-eff_lim:]
            else:
                half = eff_lim // 2
                start = max(0, min(max(0, total - eff_lim), idx - half))
                page = all_ev[start : start + eff_lim]
            has_more = bool(page) and int(page[0].get("turn_id") or 0) > int(all_ev[0].get("turn_id") or 0)
        else:
            filtered = [e for e in all_ev if int(e.get("turn_id") or 0) < before_turn] if before_turn is not None else all_ev
            page = filtered[-eff_lim:] if len(filtered) > eff_lim else filtered
            has_more = len(filtered) > len(page)
        oldest_turn = int(page[0].get("turn_id") or 0) if page else None
        return {
            "thread_id": resolved_tid, "events": page, "has_more": has_more,
            "oldest_turn": oldest_turn, "total": total,
        }

    def memory_snapshot(
        self,
        *,
        thread_id: str | None = None,
        node_id: str | None = None,
        include_history: bool = False,
    ) -> dict[str, Any]:
        attached_ids: list[str] = []
        try:
            resolved_tid = self.thread_store.resolve_thread_id(thread_id, allow_archived=True)
            eng = self.thread_store.get_engine(resolved_tid)
            with self.state_lock:
                if node_id and node_id in eng.nodes:
                    attached_ids = list(eng.nodes[node_id].attached_note_ids)
                else:
                    for nd in eng.nodes.values():
                        attached_ids.extend(nd.attached_note_ids)
        except (KeyError, ValueError, PermissionError) as exc:
            logger.debug("Using workspace-level memory snapshot without topic filter: %s", exc)
        mounts = tuple(self.workspace_registry.get_mounts(self.workspace_root))
        return self.memory_store.list_memory_snapshot(
            attached_note_ids=list(dict.fromkeys(attached_ids)),
            include_history=include_history,
            stale_checker=lambda rec: is_note_stale_on_disk(rec, self.workspace_root, extra_mounts=mounts),
        )

    def memory_history(self, *, memory_id: str = "", subject_key: str = "", note_id: str = "") -> dict[str, Any]:
        return self.memory_store.get_history(memory_id=memory_id, subject_key=subject_key, note_id=note_id)

    def attach_memory_artifact(self, body: dict[str, Any]) -> dict[str, Any]:
        mounts = tuple(self.workspace_registry.get_mounts(self.workspace_root))
        note = dispatch_attach_artifact(
            self.memory_store,
            self.workspace_root,
            body,
            extra_mounts=mounts,
            offline=self.effective_offline(),
        )
        nid = str(note.get("note_id") or "")
        attached_ids: list[str] = [nid] if nid else []
        req_tid = str(body.get("thread_id") or "").strip() or None
        req_nid = str(body.get("node_id") or "").strip() or None
        if body.get("pin_to_topic", True) and nid:
            tid = self.thread_store.resolve_thread_id(req_tid, allow_archived=False)
            eng = self.thread_store.get_engine(tid)
            with self.state_lock:
                node = eng.nodes.get(req_nid) if req_nid else None
                if node is not None:
                    if nid not in node.attached_note_ids:
                        node.attached_note_ids.append(nid)
                    prov = int(note.get("provenance", int(TrustTier.T2_LOCAL_WORKSPACE)))
                    if prov >= int(TrustTier.T2_LOCAL_WORKSPACE):
                        node.escalate_taint(TrustTier(prov), f"attached_note:{nid}")
                    eng.save_topic(node)
                    attached_ids = list(node.attached_note_ids)
        return {
            "status": "ok",
            "note": note,
            "attached_note_ids": attached_ids,
            "memory": self.memory_snapshot(thread_id=req_tid, node_id=req_nid),
        }

    def forget_memory(self, body: dict[str, Any]) -> dict[str, Any]:
        mode = str(body.get("mode") or "forget_memory").strip().lower()
        target_kind = str(body.get("target_kind") or "").strip().lower()
        target_id = str(body.get("target_id") or "").strip()
        label = str(body.get("label") or "").strip()
        req_tid = str(body.get("thread_id") or "").strip()
        if not target_kind or not target_id:
            raise ValueError("Fields 'target_kind' and 'target_id' are required.")
        if mode == "hard_redact":
            self._assert_no_active_runs_for_mutation()
        res = self.memory_store.forget_target(
            mode=mode, target_kind=target_kind, target_id=target_id, label=label, thread_id=req_tid,
        )
        redacted_turns = 0
        is_hard = res["mode"] == "hard_redact"
        affected_turns = list(res.get("affected_turns") or [])
        scrub_terms = list(res.get("scrub_terms") or [])
        for meta in self.thread_store.list_threads(self.active_runs):
            tid = str(meta["thread_id"])
            eng = self.thread_store.get_engine(tid)
            redacted_turns += eng.scrub_forgotten_spans(
                affected_turns=affected_turns,
                scrub_terms=scrub_terms,
                thread_id=tid,
                hard_redact=is_hard,
                note_id=target_id if target_kind == "note" else "",
            )
        if is_hard or int(res.get("removed_count") or 0) > 0:
            self.search_index.invalidate_all()
        return {
            "status": "ok",
            "mode": res["mode"],
            "removed_count": int(res["removed_count"]),
            "redacted_turns": redacted_turns,
            "memory": self.memory_snapshot(thread_id=req_tid or None),
            "state": self.snapshot_state(thread_id=req_tid or None),
        }

    def mutate_memory_item(self, body: dict[str, Any]) -> dict[str, Any]:
        item = self.memory_store.mutate_item(
            action=str(body.get("action") or ""),
            record_table=str(body.get("record_table") or ""),
            record_id=str(body.get("record_id") or ""),
            text=str(body.get("text") or ""),
            title=str(body.get("title") or ""),
            due_at=body.get("due_at"),
        )
        return {
            "status": "ok",
            "item": item,
            "memory": self.memory_snapshot(thread_id=body.get("thread_id")),
        }

    def _cached_packs(self) -> tuple[list[Any], list[dict[str, Any]]]:
        sig_items: list[tuple[str, int, int]] = []
        if self.packs_dir.is_dir():
            for fp in sorted(self.packs_dir.glob("*.json")):
                try:
                    st = fp.stat()
                    sig_items.append((fp.name, st.st_mtime_ns, st.st_size))
                except OSError as exc:
                    logger.debug("Skipping unreadable pack file %s: %s", fp.name, exc)
        sig = tuple(sig_items)
        cached = self._packs_cache
        if cached is not None and cached[0] == sig:
            return cached[1], cached[2]
        packs = PackRegistry(self.packs_dir).list_packs()
        summary = [
            {"slug": p.slug, "title": p.title, "domain": p.domain, "status": p.status, "use_count": p.use_count, "keywords": list(p.keywords[:8])}
            for p in packs
        ]
        self._packs_cache = (sig, packs, summary)
        return packs, summary

    def _cached_skills_summary(self) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        sig_items: list[Any] = []
        for sdir in (self.skills_dir, self.state_dir / "skills"):
            if sdir.is_dir():
                for fp in sorted(sdir.glob("*.json")):
                    try:
                        st = fp.stat()
                        sig_items.append((str(fp), st.st_mtime_ns, st.st_size))
                    except OSError as exc:
                        logger.debug("Skipping unreadable skill file %s: %s", fp.name, exc)
        sig = tuple(sig_items)
        cached = self._skills_cache
        if cached is not None and cached[0] == sig:
            return cached[1], cached[2]
        skills_objs = self.skill_registry.list_skills()
        skills_list = [s.to_dict() for s in skills_objs]
        skills_lint = lint_skills(skills_objs)
        self._skills_cache = (sig, skills_list, skills_lint)
        return skills_list, skills_lint

    def _cached_file_sha256(self, fp: Path) -> str:
        if not fp.is_file():
            return ""
        try:
            st = fp.stat()
            sig = (st.st_mtime_ns, st.st_size)
        except OSError as exc:
            logger.debug("Skipping unreadable remembered file %s: %s", fp.name, exc)
            return ""
        key = str(fp)
        hit = self._file_sha_cache.get(key)
        if hit is not None and hit[0] == sig:
            return hit[1]
        digest = compute_file_sha256(fp)
        self._file_sha_cache[key] = (sig, digest)
        return digest

    def compile_active_stack(self, pack_slug: str | None = None, *, tools_mode: str = "full") -> dict[str, Any]:
        packs, _ = self._cached_packs()
        slug = (pack_slug or self.active_pack_slug or "permanent_ops").strip()
        pack = next((p for p in packs if p.slug == slug), None) or (packs[0] if packs else None)
        if pack is None:
            return {
                "pack_slug": "none", "est_system_tokens": 0, "est_total_prefix_tokens": 0,
                "est_real_prefix_tokens": 0,
                "active_persona": self.prompt_loader.active_persona_slug(), "persona_register": "stakes_calibrated",
                "zone_a": "", "zone_b": "", "zone_c": "", "scars_included": 0,
                "system_instruction": "", "terrain_snapshot_id": "",
            }

        scar_store = ScarStore(self.scars_path) if self.scars_path.is_file() else None
        surface_block = _render_runtime_surface_block(self.workspace_root.name, offline=self.effective_offline())
        domain_stack_file, domain_stack_block = _load_workspace_domain_stack(self.workspace_root)
        extra_zone_a = "\n\n".join(p for p in (surface_block, domain_stack_block) if p and p.strip())
        mounts_key = mounts_fingerprint(self.workspace_registry.get_mounts(self.workspace_root))
        compiled = self.prefix_cache.get_or_compile(
            pack=pack,
            tools_mode=tools_mode,
            scar_store=scar_store,
            extra_zone_a_block=extra_zone_a,
            mounts_key=mounts_key,
        )
        return {
            "pack_slug": compiled.pack_slug,
            "pack_title": pack.title,
            "domain_stack_file": domain_stack_file,
            "est_system_tokens": compiled.est_system_tokens,
            "est_total_prefix_tokens": compiled.est_total_prefix_tokens,
            "est_real_prefix_tokens": compiled.est_real_prefix_tokens,
            "active_persona": compiled.active_persona,
            "persona_register": compiled.persona_register,
            "scars_included": compiled.scars_included,
            "terrain_snapshot_id": compiled.terrain_snapshot_id,
            "prefix_key": list(compiled.prefix_key),
            "zone_a": compiled.zone_a,
            "zone_b": compiled.zone_b,
            "zone_c": compiled.zone_c,
            "system_instruction": compiled.system_instruction,
        }

    def snapshot_prompts_payload(self, *, include_content: bool = True) -> dict[str, Any]:
        payload = self.prompt_loader.snapshot_prompts(include_content=include_content)
        compiled = self.compile_active_stack()
        payload["est_real_prefix_tokens"] = compiled.get("est_real_prefix_tokens", 0)
        return payload

    def _serialize_node_memory(self, node: Any) -> dict[str, Any]:
        files_remembered: list[dict[str, Any]] = []
        for rel, meta in sorted(node.read_ledger.items()):
            fp = (self.workspace_root / rel).resolve()
            saved_sha = str(meta.get("sha256", ""))
            cur_sha = self._cached_file_sha256(fp) if _is_within(fp, self.workspace_root) else ""
            files_remembered.append({
                "path": rel,
                "ranges": list(meta.get("ranges", [])),
                "stale_on_disk": bool(saved_sha and cur_sha and saved_sha != cur_sha),
            })
        taint_int = int(getattr(node, "taint_level", TrustTier.T1_HUMAN_DIRECT))
        taint_lbl = getattr(getattr(node, "taint_level", TrustTier.T1_HUMAN_DIRECT), "name", "T1_HUMAN_DIRECT")
        taint_srcs = list(getattr(node, "taint_sources", []))
        return {
            "node_id": node.node_id,
            "title": node.title,
            "parent_ids": list(node.parent_ids),
            "relation": node.relation,
            "status": node.status,
            "visibility": node.visibility,
            "index_visible": node.index_visible,
            "pinned_to_index": node.pinned_to_index,
            "needs_refold": bool(node.needs_refold),
            "unresolved_conflicts": list(node.unresolved_conflicts),
            "taint_crossing_notice": node.taint_crossing_notice,
            "turn_count": node.turn_count,
            "fold_count": node.fold_count,
            "est_active_tokens": node.est_active_tokens(),
            "taint_level": taint_int,
            "taint_label": taint_lbl,
            "taint_sources": taint_srcs,
            "is_external_tainted": taint_int >= int(TrustTier.T3_EXTERNAL_UNTRUSTED),
            "pinned_facts": list(node.pinned_facts),
            "pinned_constraints": [c.to_dict() for c in node.pinned_constraints],
            "files_remembered": files_remembered,
            "modified_files": list(node.modified_files),
            "checkpoints": list(node.checkpoints[-5:]),
            "checkpoints_count": len(node.checkpoints),
            "attached_note_ids": list(getattr(node, "attached_note_ids", [])),
            "domain_scope": str(getattr(node, "domain_scope", "general") or "general"),
            "keywords": list(node.keywords[:10]),
            "last_active_at": node.last_active_at,
        }

    def snapshot_state(
        self,
        *,
        pack_slug: str | None = None,
        thread_id: str | None = None,
        timeline_limit: int = 80,
    ) -> dict[str, Any]:
        resolved_tid = self.thread_store.resolve_thread_id(thread_id, allow_archived=True)
        eng = self.thread_store.get_engine(resolved_tid)
        eff_tlim = max(1, min(500, int(timeline_limit)))
        with self.state_lock:
            nodes_out = [
                self._serialize_node_memory(n)
                for n in sorted(eng.nodes.values(), key=lambda x: x.last_active_at, reverse=True)
            ]
            active_tid = nodes_out[0]["node_id"] if nodes_out else "general"
            all_events = [ev.to_dict() for ev in eng.events]
            timeline_total = len(all_events)
            timeline = all_events[-eff_tlim:] if timeline_total > eff_tlim else all_events
            timeline_has_more = timeline_total > len(timeline)
            timeline_oldest_turn = int(timeline[0].get("turn_id") or 0) if timeline else None
            bridge_md = eng.build_cross_topic_bridge(active_tid)
            thread_metrics = eng.metrics()
            pinned = list(eng.pinned_constraints)
            last_turn = dict(self.last_turn_metrics)
            profile_dict = self.profile_stack.to_dict()
            recent_timings = eng.load_recent_timings(limit=20)

        _, packs_list = self._cached_packs()
        skills_list, skills_lint = self._cached_skills_summary()
        compiled = self.compile_active_stack(pack_slug=pack_slug)
        compiled_public = {k: v for k, v in compiled.items() if k != "system_instruction"}
        prompts_summary = self.prompt_loader.snapshot_prompts(include_content=False)

        ledger = BudgetLedger(self.ledger_path, global_cap_usd=self.global_cap_usd)
        budget_info = ledger.status()
        budget_info["ledger_path"] = Path(budget_info["ledger_path"]).name
        mcp_snap = self.mcp_registry.status_snapshot()
        if self.unloaded_workspace_mcp_notice:
            mcp_snap["workspace_notice"] = self.unloaded_workspace_mcp_notice

        return {
            "workspace_name": self.workspace_root.name,
            "workspace": self.workspace_snapshot(),
            "model": self.model,
            "context_window": get_model_context_window(self.model, self.provider),
            "offline": self.effective_offline(),
            "max_steps": self.max_steps,
            "domain_stack_file": str(compiled.get("domain_stack_file") or ""),
            "preview_token": self.preview_token,
            "api_key": self.check_api_key_status(),
            "onboarding": self.onboarding_status(),
            "policy": self.policy_snapshot(),
            "git_summary": self.git_summary(),
            "active_thread_id": self.thread_store.active_thread_id,
            "thread_id": resolved_tid,
            "threads": self.thread_store.list_threads(self.active_runs),
            "lenses": list_second_opinion_lenses(),
            "timeline": timeline,
            "timeline_total": timeline_total,
            "timeline_has_more": timeline_has_more,
            "timeline_oldest_turn": timeline_oldest_turn,
            "memory_counts": self.memory_store.memory_counts(),
            "topics": nodes_out,
            "nodes": nodes_out,
            "active_runs": self.active_runs.list_active(),
            "pending_approvals": self.approval_gate.list_pending(),
            "permissions": self.approval_gate.permissions.list_patterns(),
            "pinned_constraints": pinned,
            "bridge_markdown": bridge_md,
            "metrics": thread_metrics,
            "last_turn_metrics": last_turn,
            "last_timings": recent_timings[-1] if recent_timings else None,
            "recent_timings": recent_timings,
            "stack": compiled_public,
            "prompts": prompts_summary,
            "terrain_snapshot_id": self.prefix_cache.terrain_snapshot_id,
            "packs": packs_list,
            "skills": skills_list,
            "skills_lint": skills_lint,
            "profile": profile_dict,
            "mcp": mcp_snap,
            "budget": budget_info,
            "ui_state": self.get_ui_state(),
            "update_available": self.get_update_available(),
        }

    def get_ui_state(self) -> dict[str, Any]:
        """Read bounded zero-web-storage UI state (`theme` + per-thread unsent `drafts`)."""
        ui_path = self.state_dir / "ui_state.json"
        if not ui_path.is_file() or ui_path.is_symlink():
            return {"theme": "", "drafts": {}}
        try:
            raw = json.loads(ui_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.debug("Ignoring unreadable ui_state.json: %s", exc)
            return {"theme": "", "drafts": {}}
        if not isinstance(raw, dict):
            return {"theme": "", "drafts": {}}
        theme = str(raw.get("theme") or "").strip().lower()
        theme = theme if theme in ("", "graphite", "paper") else ""
        raw_drafts = raw.get("drafts") if isinstance(raw.get("drafts"), dict) else {}
        drafts = {k.strip()[:64]: v[:32000] for k, v in list(raw_drafts.items())[:32] if isinstance(k, str) and k.strip() and isinstance(v, str) and v}
        return {"theme": theme, "drafts": drafts}

    def update_ui_state(self, body: dict[str, Any]) -> dict[str, Any]:
        """Atomically update persisted UI theme and/or unsent per-thread draft (0 web storage)."""
        with self.state_lock:
            cur = self.get_ui_state()
            if "theme" in body:
                t_val = str(body.get("theme") or "").strip().lower()
                if t_val not in ("", "graphite", "paper"):
                    raise ValueError("Field 'theme' must be 'graphite', 'paper', or empty.")
                cur["theme"] = t_val
            if "draft" in body or "thread_id" in body:
                tid = str(body.get("thread_id") or self.active_thread_id or "main").strip()[:64]
                raw_draft = body.get("draft")
                if raw_draft is None or not str(raw_draft).strip():
                    cur["drafts"].pop(tid, None)
                else:
                    cur["drafts"][tid] = scrub_secrets(strip_bidi_and_control(str(raw_draft)))[:32000]
                    while len(cur["drafts"]) > 32:
                        oldest = next(iter(cur["drafts"]))
                        if oldest == tid:
                            break
                        cur["drafts"].pop(oldest, None)
            ui_path = self.state_dir / "ui_state.json"
            atomic_write_json(ui_path, cur, mode=0o600)
            return {"ui_state": cur}

    def list_workspace_files(self, *, query: str = "", limit: int = 50) -> dict[str, Any]:
        """Return jailed, hard-block-filtered relative workspace file paths for the attachment picker."""
        ws_real = Path(os.path.realpath(str(self.workspace_root)))
        q_low, cap, out = (query or "").strip().lower(), max(1, min(200, int(limit))), []
        git_files = list_git_visible_files(ws_real)
        if git_files is not None:
            candidates = [(ws_real / rel, rel) for rel in git_files]
        else:
            candidates = []
            for dirpath, dirnames, filenames in os.walk(ws_real):
                dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
                candidates.extend((Path(dirpath) / fn, (Path(dirpath) / fn).relative_to(ws_real).as_posix()) for fn in sorted(filenames))
        for fp, rel in candidates:
            if (q_low and q_low not in rel.lower()) or is_secret_relpath(rel) or fp.is_symlink() or not fp.is_file():
                continue
            real_fp = Path(os.path.realpath(str(fp)))
            if not _is_within_casefold(real_fp, ws_real) or is_hard_blocked_path(real_fp)[0]:
                continue
            out.append(rel)
            if len(out) >= cap:
                break
        return {"files": out}

    def reset_thread(self, *, thread_id: str | None = None) -> dict[str, Any]:
        with self.state_lock:
            self.last_turn_metrics = {}
            return self.thread_store.reset_thread(thread_id)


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
