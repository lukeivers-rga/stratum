"""Server runtime constants, state path helpers, and provider/onboarding/tools mixin."""
from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import sys
import uuid
from importlib import metadata as importlib_metadata
from importlib import resources as importlib_resources
from pathlib import Path
from typing import Any

from stratum.contracts import CancellationToken, now_iso_utc
from stratum.engine import (
    DEFAULT_DISTILLER_MODEL,
    DEFAULT_GLOBAL_CAP_USD,
    DEFAULT_MODEL,
    BudgetLedger,
    BudgetedBackend,
    GeminiInteractionsClient,
    InteractionsBackend,
    load_api_key,
)
from stratum.folding import DistillerFn, make_flash_lite_distiller
from stratum.profile_stack import ProfileObserver
from stratum.providers import (
    PROVIDER_ORDER,
    PROVIDER_SPECS,
    AnthropicMessagesBackend,
    OpenAICompatBackend,
    get_provider_spec,
    validate_provider_base_url,
)
from stratum.secrets import detect_storage_backend, load_api_key_with_source, store_api_key
from stratum.security import is_within as _is_within
from stratum.taste import TasteProfile, compile_editorial_feedback
from stratum.tools import PLAN_ONLY_TOOL_NAMES, SearchBackendFn, WorkspaceTools, make_gemini_search_sidecar

logger = logging.getLogger(__name__)
PACKAGE_REPO_ROOT = Path(__file__).resolve().parent.parent

def _resolve_web_dir() -> Path:
    ref = importlib_resources.files("stratum").joinpath("web")
    cand = Path(str(ref))
    if cand.is_dir():
        return cand.resolve()
    return (Path(__file__).resolve().parent / "web").resolve()


def _resolve_dev_repo_root() -> Path | None:
    srv_mod = sys.modules.get("stratum.server")
    root = getattr(srv_mod, "PACKAGE_REPO_ROOT", PACKAGE_REPO_ROOT) if srv_mod is not None else PACKAGE_REPO_ROOT
    cand = Path(root).resolve()
    return cand if (cand / "pyproject.toml").is_file() else None


def _package_version() -> str:
    from stratum import __version__ as pkg_version

    if pkg_version:
        return pkg_version
    try:
        return importlib_metadata.version("stratum-ai")
    except importlib_metadata.PackageNotFoundError:
        return "1.0.0"


_DEFAULT_LOAD_API_KEY = load_api_key
WEB_DIR = _resolve_web_dir()
DEFAULT_STATE_BASE_DIR = Path.home() / ".local" / "state" / "stratum"
MIN_GLOBAL_CAP_USD = 0.50
MAX_GLOBAL_CAP_USD = 10000.0

LENS_TO_THINKING: dict[str, str] = {"fast": "low", "balanced": "medium", "rigorous": "high"}
VALID_THINKING_LEVELS = frozenset({"minimal", "low", "medium", "high"})

STATIC_CONTENT_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".svg": "image/svg+xml; charset=utf-8",
    ".png": "image/png",
}

DEFAULT_SERVER_MAX_STEPS = 20
MAX_SERVER_MAX_STEPS = 60

MAX_JSON_BODY_BYTES = 2 * 1024 * 1024
_RUN_ACTION_RE = re.compile(r"^/api/runs/([a-zA-Z0-9_-]+)/(approve|steer|cancel)$")
_TURN_REHOME_RE = re.compile(r"^/api/turns/(\d+)/rehome$")
_TURN_SPLIT_RE = re.compile(r"^/api/turns/(\d+)/split$")
_TURN_REMEMBER_RE = re.compile(r"^/api/turns/(\d+)/remember$")
_TURN_DIFF_RE = re.compile(r"^/api/turns/(\d+)/diff$")
_TURN_ROLLBACK_RE = re.compile(r"^/api/turns/(\d+)/rollback$")
_NODE_PIN_RE = re.compile(r"^/api/nodes/([a-zA-Z0-9_-]+)/pin$")
_NODE_PROMOTE_RE = re.compile(r"^/api/nodes/([a-zA-Z0-9_-]+)/promote$")
_THREAD_FOLDBACK_RE = re.compile(r"^/api/threads/([^/]+)/fold-back$")
_THREAD_EXPORT_RE = re.compile(r"^/api/threads/([^/]+)/export$")
_THREAD_PATCH_RE = re.compile(r"^/api/threads/([^/]+)$")


def default_state_base_dir() -> Path:
    """Resolve out-of-workspace base state dir (`STRATUM_STATE_DIR` or `~/.local/state/stratum`)."""
    raw = (os.environ.get("STRATUM_STATE_DIR") or "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return DEFAULT_STATE_BASE_DIR.resolve()


def default_state_dir_for_workspace(workspace_root: Path) -> Path:
    """Return out-of-workspace state dir keyed by `sha256(realpath(workspace_root))[:16]`."""
    ws_real = os.path.realpath(str(workspace_root))
    ws_hash = hashlib.sha256(ws_real.encode("utf-8")).hexdigest()[:16]
    return default_state_base_dir() / ws_hash


def _write_runtime_token_file(port: int, token: str) -> Path:
    runtime_dir = default_state_base_dir() / "runtime"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    tok_path = runtime_dir / f"{int(port)}.token"
    tmp_path = runtime_dir / f".{int(port)}.{os.getpid()}.token.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (token + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, tok_path)
    return tok_path


def _default_taste_profile() -> TasteProfile:
    profile = TasteProfile(name="editorial-studio")
    compile_editorial_feedback(
        profile,
        "Love editorial serif headings, tabular monospace figures, hairline rules, "
        "and warm paper surfaces; ban purple gradients, excessive drop shadows, and SaaS buzzwords.",
    )
    return profile


def _read_json_file(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else None
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Failed reading JSON artifact %s: %s", path.name, exc)
        return None



class _ServerRuntimeMixin:
    """Tools factory, taste profile, onboarding config, provider/key resolution, and live backends."""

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
            state_base_dir=default_state_base_dir(),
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

    def _load_taste_profile(self) -> TasteProfile:
        if self.taste_path.is_file():
            try:
                return TasteProfile.load(self.taste_path)
            except (OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
                logger.warning("Falling back to default TasteProfile: %s", exc)
        return _default_taste_profile()

    def save_taste_profile(self) -> None:
        self.taste_profile.save(self.taste_path)
        ProfileObserver().sync_taste_profile(self.profile_stack, self.taste_profile)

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
        tmp = target.with_name(f".{target.name}.{os.getpid()}.{uuid.uuid4().hex[:6]}.tmp")
        raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
        try:
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, raw)
            finally:
                os.close(fd)
            if os.name == "posix":
                os.chmod(tmp, 0o600)
            os.replace(tmp, target)
        except BaseException:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError as unlink_exc:
                    logger.debug("Failed removing temp onboarding file %s: %s", tmp.name, unlink_exc)
            raise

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
            srv_mod = sys.modules.get('stratum.server')
            eff_loader = getattr(srv_mod, 'load_api_key', load_api_key) if srv_mod is not None else load_api_key
            if eff_loader is not _DEFAULT_LOAD_API_KEY:
                key = eff_loader()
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

    def _get_live_client(self) -> InteractionsBackend:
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

    def build_live_backends(self, *, run_id: str) -> tuple[InteractionsBackend, DistillerFn | None, SearchBackendFn | None, InteractionsBackend | None]:
        eff_offline = self.effective_offline()
        if self.backend_factory is not None:
            primary = self.backend_factory()
            distiller = self.distiller_factory() if self.distiller_factory is not None else None
            search_fn = None if eff_offline else (self.search_backend_factory() if self.search_backend_factory is not None else None)
            return primary, distiller, search_fn, None

        ledger = BudgetLedger(self.ledger_path, global_cap_usd=self.global_cap_usd)
        client = self._get_live_client()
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
        client = self._get_live_client()
        return BudgetedBackend(client, ledger=ledger, run_id=run_id, run_max_usd=self.run_max_usd, role="front_door_router", provider=self.provider)
