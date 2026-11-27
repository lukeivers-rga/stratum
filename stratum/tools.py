"""Path-jailed deterministic workspace tools, leases, and approval-gated filesystem operations."""
from __future__ import annotations

import difflib
import fnmatch
import hashlib
import json
import logging
import os
import re
import shutil
import sys
import uuid
from pathlib import Path
from typing import Any, Callable

from stratum.approvals import (
    ApprovalGate,
    CommandRiskClassifier,
    WorkspaceLeaseManager,
    compute_file_sha256,
)
from stratum.assets import ASSETS_ROOT
from stratum.contracts import (
    ApprovalRequest,
    CancellationToken,
    TrustTier,
    compute_approval_nonce,
    strip_bidi_and_control,
    validate_privacy_scrub,
)
from stratum.engine import EventCallback, emit_event
from stratum.git_ops import list_git_visible_files, load_stdlib_gitignore_rules, matches_gitignore_rules
from stratum.mcp_client import McpRegistry
from stratum.permissions import EffectivePolicy
from stratum.security import is_within_casefold as _is_within_casefold, norm_case_path as _norm_case_path
from stratum.terrain import SKIP_DIRS
from stratum.tool_schemas import (
    PACKAGE_REPO_ROOT,
    PLAN_ONLY_TOOL_NAMES,
    READONLY_TOOL_SCHEMAS,
    SENSITIVE_EDIT_FILES,
    TOOL_SCHEMAS,
    ImmutablePathBlockedError,
    SearchBackendFn,
    _IMMUTABLE_BASENAMES,
    _IMMUTABLE_DIR_NAMES,
    _SUBPROCESS_SCRUB_EXACT,
    _SUBPROCESS_SCRUB_PREFIXES,
    _SUBPROCESS_SCRUB_SUFFIXES,
    _build_unified_diff,
    _scrubbed_subprocess_env,
    make_gemini_search_sidecar,
    schemas_for_mode,
)
from stratum.tools_exec import _ToolsExecMixin
from stratum.tools_fs import _ToolsFsMixin
from stratum.workspaces import ExtraMount, is_hard_blocked_path

logger = logging.getLogger(__name__)

class WorkspaceTools(_ToolsFsMixin, _ToolsExecMixin):
    """Path-jailed deterministic tool executor with leases, approval gating, and web search."""

    def __init__(
        self,
        root: Path | str,
        *,
        readonly: bool = False,
        python_bin: str | None = None,
        max_output_chars: int = 24000,
        test_timeout_s: int = 90,
        approval_gate: ApprovalGate | None = None,
        lease_manager: WorkspaceLeaseManager | None = None,
        edit_policy: str = "auto_workspace",
        search_backend: SearchBackendFn | None = None,
        snapshot_dir: Path | None = None,
        audit_log_path: Path | None = None,
        node_id: str = "default",
        node_title: str = "default",
        run_id: str = "run_local",
        cancel_token: CancellationToken | None = None,
        on_event: EventCallback | None = None,
        prior_read_ledger: dict[str, dict[str, Any]] | None = None,
        mcp_registry: McpRegistry | None = None,
        protected_paths: list[Path | str] | None = None,
        allow_harness_self_edit: bool = False,
        initial_taint_level: TrustTier = TrustTier.T1_HUMAN_DIRECT,
        initial_taint_sources: list[str] | None = None,
        on_taint: Callable[[TrustTier, str], None] | None = None,
        allow_writes: bool | None = None,
        allow_commands: bool | None = None,
        allow_tests: bool | None = None,
        allowed_tool_names: frozenset[str] | None = None,
        extra_mounts: list[ExtraMount] | tuple[ExtraMount, ...] = (),
        permission_policy: EffectivePolicy | None = None,
        enable_os_sandbox: bool = True,
        config_dir: Path | None = None,
        state_base_dir: Path | None = None,
        extra_sandbox_hard_blocks: tuple[Path, ...] = (),
        memory_store: Any = None,
        unanchored: bool = False,
        attached_note_ids: tuple[str, ...] | list[str] = (),
        current_user_prompt: str = "",
        disable_web_search: bool = False,
        pgid_registry: Any = None,
    ) -> None:
        self.root = Path(root).resolve()
        self.pgid_registry = pgid_registry
        self.memory_store = memory_store
        self.unanchored = bool(unanchored)
        self.attached_note_ids: tuple[str, ...] = tuple(str(x) for x in attached_note_ids if str(x).strip())
        self.current_user_prompt = str(current_user_prompt or "")
        self.disable_web_search = bool(
            disable_web_search or (permission_policy is not None and permission_policy.disable_web_search)
        )
        self.extra_mounts: tuple[ExtraMount, ...] = tuple(extra_mounts)
        self.permission_policy = permission_policy
        self.enable_os_sandbox = bool(enable_os_sandbox)
        self.config_dir = Path(config_dir).resolve() if config_dir else None
        self.state_base_dir = Path(state_base_dir).resolve() if state_base_dir else None
        self.extra_sandbox_hard_blocks: tuple[Path, ...] = tuple(Path(p).expanduser().resolve() for p in extra_sandbox_hard_blocks)
        effective_ro = bool(readonly or (permission_policy is not None and permission_policy.force_readonly))
        self.readonly = effective_ro
        self.allow_writes = (not effective_ro) if allow_writes is None else (bool(allow_writes) and not effective_ro)
        self.allow_commands = (not effective_ro) if allow_commands is None else (bool(allow_commands) and not effective_ro)
        self.allow_tests = (not effective_ro) if allow_tests is None else (bool(allow_tests) and not effective_ro)
        self.allowed_tool_names = frozenset(allowed_tool_names) if allowed_tool_names is not None else None
        self.python_bin = python_bin or sys.executable
        self.max_output_chars = max_output_chars
        self.test_timeout_s = test_timeout_s
        self.approval_gate = approval_gate
        self.lease_manager = lease_manager or WorkspaceLeaseManager()
        self.classifier = CommandRiskClassifier(self.root, extra_mounts=self.extra_mounts)
        resolved_ep = permission_policy.effective_edit_policy if permission_policy is not None else edit_policy
        self.edit_policy = resolved_ep if resolved_ep in ("auto_workspace", "gate_large_or_overwrite", "gate_all_writes") else "auto_workspace"
        self.search_backend = search_backend
        self.mcp_registry = mcp_registry
        self.snapshot_dir = snapshot_dir
        self.audit_log_path = audit_log_path
        self.node_id = node_id
        self.node_title = node_title or node_id
        self.run_id = run_id
        self.cancel_token = cancel_token
        self.on_event = on_event
        self.allow_harness_self_edit = bool(allow_harness_self_edit)
        self.protected_paths: list[Path] = [Path(p).expanduser().resolve() for p in (protected_paths or [])]
        self.taint_level: TrustTier = TrustTier(max(0, min(3, int(initial_taint_level))))
        self.taint_sources: list[str] = list(initial_taint_sources or [])
        self.on_taint = on_taint
        self.thread_id: str = "main"
        self.thread_title: str = "Main thread"
        self.last_sandbox_mode: str = "app_only"
        self._init_runtime_tracking(prior_read_ledger)

    def _init_runtime_tracking(self, prior_read_ledger: dict[str, dict[str, Any]] | None) -> None:
        self._read_ranges: dict[str, list[tuple[int, int]]] = {}
        self.read_ledger: dict[str, dict[str, Any]] = {}
        self._realpath_ledger: dict[str, str] = {}
        self.repeated_reads: int = 0
        self.edited_files: set[str] = set()
        self.turn_snapshots: dict[str, dict[str, Any]] = {}
        self.changed_lines_total: int = 0
        self.commands_executed: list[dict[str, Any]] = []
        self.denied_notes: list[str] = []
        self.urls_cited: list[str] = []
        self.call_count: int = 0
        if prior_read_ledger:
            self._hydrate_read_ledger(prior_read_ledger)

    def escalate_taint(self, tier: TrustTier, source: str) -> None:
        """Monotonically escalate active node taint and propagate to PermanentThreadEngine."""
        nxt = TrustTier(max(int(self.taint_level), int(tier)))
        self.taint_level = nxt
        clean = strip_bidi_and_control(source).strip()[:120]
        if clean and clean not in self.taint_sources:
            self.taint_sources.append(clean)
        if self.on_taint is not None:
            self.on_taint(nxt, clean)

    def _hydrate_read_ledger(self, prior: dict[str, dict[str, Any]]) -> None:
        for rel, entry in prior.items():
            ranges_raw = list(entry.get("ranges", [])) if isinstance(entry, dict) else []
            sha = str(entry.get("sha256", "")) if isinstance(entry, dict) else ""
            canon = str(entry.get("realpath", "")) if isinstance(entry, dict) else ""
            if not canon and rel and not rel.startswith("@mount/"):
                canon = os.path.realpath(str(self.root / rel))
            self.read_ledger[rel] = {"ranges": ranges_raw, "sha256": sha, "realpath": canon}
            if canon and sha:
                self._realpath_ledger[canon] = sha
            parsed: list[tuple[int, int]] = []
            for r in ranges_raw:
                if "-" in r:
                    parts = r.split("-", 1)
                    if parts[0].isdigit() and parts[1].isdigit():
                        parsed.append((int(parts[0]), int(parts[1])))
            if parsed:
                self._read_ranges[rel] = parsed

    def _resolve_raw_and_root(self, raw_path: str) -> tuple[Path, Path, Path, ExtraMount | None]:
        candidate = (raw_path or ".").strip() or "."
        if candidate.startswith("@mount/"):
            rest = candidate[len("@mount/"):]
            parts = rest.split("/", 1)
            alias = parts[0]
            sub = parts[1] if len(parts) > 1 else "."
            for mount in self.extra_mounts:
                if mount.alias == alias:
                    mroot = Path(os.path.realpath(str(mount.path)))
                    raw_target = mroot / sub
                    return raw_target, Path(os.path.realpath(str(raw_target))), mroot, mount
            raise PermissionError(f"Unknown mount alias: {alias!r}")

        p = Path(candidate).expanduser()
        if p.is_absolute():
            raw_target = p
            resolved = Path(os.path.realpath(str(raw_target)))
            ws_real = Path(os.path.realpath(str(self.root)))
            if _is_within_casefold(resolved, ws_real):
                return raw_target, resolved, ws_real, None
            for mount in self.extra_mounts:
                mroot = Path(os.path.realpath(str(mount.path)))
                if _is_within_casefold(resolved, mroot):
                    return raw_target, resolved, mroot, mount
            raise PermissionError(f"Path escapes workspace jail: {raw_path!r}")

        raw_target = self.root / p
        ws_real = Path(os.path.realpath(str(self.root)))
        resolved = Path(os.path.realpath(str(raw_target)))
        return raw_target, resolved, ws_real, None

    def _jail_path(self, raw_path: str) -> Path:
        raw_target, resolved, owning_root, _mount = self._resolve_raw_and_root(raw_path)
        if not _is_within_casefold(resolved, owning_root):
            raise PermissionError(f"Path escapes workspace jail: {raw_path!r}")
        self._check_symlink_ancestors(raw_target, resolved, owning_root)
        blocked, reason = is_hard_blocked_path(resolved)
        if blocked:
            raise PermissionError(reason)
        return resolved

    def _check_symlink_ancestors(self, raw_target: Path, resolved: Path, owning_root: Path) -> None:
        cur = raw_target
        while True:
            if cur.exists() or cur.is_symlink():
                if os.path.islink(cur):
                    link_real = Path(os.path.realpath(cur))
                    if not _is_within_casefold(link_real, owning_root):
                        raise PermissionError(f"Symlink `{raw_target.name}` escapes allowed root.")
            if cur == owning_root or cur == self.root or cur.parent == cur:
                break
            cur = cur.parent
        if not _is_within_casefold(resolved, owning_root):
            raise PermissionError("Canonical target escapes allowed root.")

    def _check_symlink_and_hardlink(self, raw_target: Path, resolved: Path, owning_root: Path | None = None) -> None:
        root_real = Path(os.path.realpath(owning_root or self.root))
        cur = raw_target
        while True:
            if cur.exists() or cur.is_symlink():
                st = os.lstat(cur)
                if os.path.islink(cur):
                    link_real = Path(os.path.realpath(cur))
                    if not _is_within_casefold(link_real, root_real):
                        raise ImmutablePathBlockedError(f"IMMUTABLE_HARNESS_PATH_BLOCKED: Symlink `{raw_target.name}` escapes workspace.")
                if cur == raw_target and os.path.isfile(cur) and st.st_nlink > 1:
                    raise ImmutablePathBlockedError(f"IMMUTABLE_HARNESS_PATH_BLOCKED: Hardlinked target `{raw_target.name}` (st_nlink={st.st_nlink}) is blocked.")
            if cur == root_real or cur == self.root or cur.parent == cur:
                break
            cur = cur.parent
        if not _is_within_casefold(resolved, root_real):
            raise ImmutablePathBlockedError("IMMUTABLE_HARNESS_PATH_BLOCKED: Canonical target escapes workspace.")

    def _is_harness_self_edit_path(self, resolved: Path) -> bool:
        for base in (ASSETS_ROOT / "prompts", ASSETS_ROOT / "skills", ASSETS_ROOT / "packs"):
            if _is_within_casefold(resolved, base):
                return True
        for sub in ("prompts", "skills"):
            if _is_within_casefold(resolved, PACKAGE_REPO_ROOT / sub):
                return True
        return False

    def assert_writable_path(self, raw_path: str) -> tuple[Path, bool]:
        """Enforce the non-overridable Immutable Path Wall; returns `(resolved_path, force_tier2_gate)`."""
        candidate = (raw_path or "").strip()
        if not candidate:
            raise ImmutablePathBlockedError("IMMUTABLE_HARNESS_PATH_BLOCKED: Empty write path.")
        try:
            raw_target, resolved, owning_root, mount = self._resolve_raw_and_root(candidate)
        except PermissionError as exc:
            raise ImmutablePathBlockedError(f"IMMUTABLE_HARNESS_PATH_BLOCKED: {exc}") from exc
        if mount is not None and mount.mode != "rw":
            raise ImmutablePathBlockedError(f"IMMUTABLE_HARNESS_PATH_BLOCKED: Mounted folder `{mount.alias}` is read-only.")
        self._check_symlink_and_hardlink(raw_target, resolved, owning_root)

        blocked, reason = is_hard_blocked_path(resolved)
        if blocked:
            raise ImmutablePathBlockedError(f"IMMUTABLE_HARNESS_PATH_BLOCKED: {reason}")

        rel_parts = [seg.lower() for seg in resolved.relative_to(owning_root).parts]
        base = rel_parts[-1] if rel_parts else ""
        if any(seg in _IMMUTABLE_DIR_NAMES for seg in rel_parts):
            raise ImmutablePathBlockedError(f"IMMUTABLE_HARNESS_PATH_BLOCKED: Directory in `{raw_path}` is protected.")
        if base in _IMMUTABLE_BASENAMES or base.startswith(".env") or base.startswith("budget_ledger.json") or base.endswith(".pth"):
            raise ImmutablePathBlockedError(f"IMMUTABLE_HARNESS_PATH_BLOCKED: File `{raw_path}` is protected.")

        for prot in self.protected_paths:
            if _is_within_casefold(resolved, prot):
                raise ImmutablePathBlockedError(f"IMMUTABLE_HARNESS_PATH_BLOCKED: Harness path `{raw_path}` is read-only.")

        if self.permission_policy is not None:
            for p_rel in self.permission_policy.protected_paths:
                p_abs = Path(os.path.realpath(str(self.root / p_rel)))
                if _is_within_casefold(resolved, p_abs):
                    raise ImmutablePathBlockedError(f"IMMUTABLE_HARNESS_PATH_BLOCKED: Path `{raw_path}` is protected by project policy.")

        if self._is_harness_self_edit_path(resolved):
            if not self.allow_harness_self_edit:
                raise ImmutablePathBlockedError(
                    f"IMMUTABLE_HARNESS_PATH_BLOCKED: Repo harness config `{raw_path}` requires `--allow-harness-self-edit`."
                )
            return resolved, True
        return resolved, False

    def _rel(self, resolved: Path) -> str:
        ws_real = Path(os.path.realpath(str(self.root)))
        res_real = Path(os.path.realpath(str(resolved)))
        if _is_within_casefold(res_real, ws_real):
            rel = res_real.relative_to(ws_real).as_posix()
            return rel or "."
        for mount in self.extra_mounts:
            mroot = Path(os.path.realpath(str(mount.path)))
            if _is_within_casefold(res_real, mroot):
                sub = res_real.relative_to(mroot).as_posix()
                return f"@mount/{mount.alias}" if sub in ("", ".") else f"@mount/{mount.alias}/{sub}"
        raise ValueError(f"Path outside workspace and mounts: {resolved}")

    def _is_repeated_read(self, rel: str, start: int, end: int) -> bool:
        for prev_s, prev_e in self._read_ranges.get(rel, []):
            if start >= prev_s and end <= prev_e:
                return True
        return False

    def _snapshot_file(self, fp: Path, rel: str) -> None:
        if self.snapshot_dir is None or not fp.is_file():
            return
        snap_root = Path(os.path.realpath(str(self.snapshot_dir)))
        if rel.startswith("@mount/") or ".." in Path(rel).parts or rel.startswith("/"):
            safe_key = hashlib.sha256(rel.encode("utf-8")).hexdigest()[:16]
            dest = snap_root / f"{safe_key}.blob"
        else:
            cand = (snap_root / rel).resolve()
            if not _is_within_casefold(cand, snap_root):
                safe_key = hashlib.sha256(rel.encode("utf-8")).hexdigest()[:16]
                dest = snap_root / f"{safe_key}.blob"
            else:
                dest = cand
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not dest.exists():
            shutil.copy2(fp, dest)

    def _record_turn_snapshot(
        self,
        rel: str,
        *,
        existed_before: bool,
        before_bytes: bytes,
        before_sha: str,
        after_bytes: bytes,
        after_sha: str,
    ) -> None:
        """Capture touch-#1 pre-edit bytes/SHA and update net line deltas across multi-edit turns."""
        rec = self.turn_snapshots.get(rel)
        if rec is None:
            rec = {
                "existed_before": bool(existed_before),
                "before_sha256": before_sha if existed_before else "",
                "before_bytes": before_bytes if existed_before else b"",
            }
            self.turn_snapshots[rel] = rec
        orig_text = (rec["before_bytes"] or b"").decode("utf-8", errors="replace") if rec["existed_before"] else ""
        cur_text = after_bytes.decode("utf-8", errors="replace")
        added, removed = 0, 0
        for line in difflib.unified_diff(orig_text.splitlines(), cur_text.splitlines(), n=0):
            if line.startswith("+++") or line.startswith("---"):
                continue
            if line.startswith("+"):
                added += 1
            elif line.startswith("-"):
                removed += 1
        rec["after_sha256"] = after_sha
        rec["after_bytes"] = after_bytes
        rec["added"] = added
        rec["removed"] = removed

    def _maybe_gate_write(
        self,
        rel: str,
        diff_preview: str,
        changed_lines: int,
        *,
        is_overwrite: bool,
        force_tier2: bool = False,
    ) -> str | None:
        tainted_ext = int(self.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED)
        eff_policy = "gate_all_writes" if (tainted_ext or force_tier2) else self.edit_policy
        if eff_policy == "auto_workspace":
            return None
        is_sensitive = Path(rel).name.lower() in SENSITIVE_EDIT_FILES or rel.startswith(".github/") or rel.endswith(".tf")
        needs_gate = (
            eff_policy == "gate_all_writes"
            or is_overwrite
            or changed_lines > 40
            or is_sensitive
        )
        if not needs_gate:
            return None
        if self.approval_gate is None:
            return "APPROVAL_DENIED_BY_USER: Write gate active with no interactive ApprovalGate configured."
        reasons: list[str] = []
        if force_tier2:
            reasons.append(f"Harness self-edit on `{rel}` requires Tier-2 single-use diff approval.")
        if tainted_ext:
            reasons.append(f"External data in context ({', '.join(self.taint_sources[:3])}) escalates file write `{rel}` to diff approval.")
        if not reasons:
            reasons.append(f"Edit policy `{eff_policy}` requires diff approval for `{rel}` ({changed_lines} lines).")
        tool_name = "write_file" if is_overwrite else "edit_file"
        argv = (tool_name, rel)
        badges = ("EXTERNAL_TAINT",) if tainted_ext else ()
        req = ApprovalRequest(
            approval_id=f"ap_{uuid.uuid4().hex[:10]}",
            run_id=self.run_id,
            node_id=self.node_id,
            node_title=self.node_title,
            tool=tool_name,
            risk_tier=2 if (force_tier2 or tainted_ext) else 1,
            risk_reasons=tuple(reasons),
            command=f"modify {rel}",
            cwd=str(self.root),
            diff_preview=diff_preview,
            argv=argv,
            capability_badges=badges,
            taint_level=int(self.taint_level),
            taint_sources=tuple(self.taint_sources),
            allow_session_pattern_enabled=False,
            approval_nonce=compute_approval_nonce(argv, str(self.root), diff_preview),
            thread_id=self.thread_id,
            thread_title=self.thread_title,
        )
        dec = self.approval_gate.request_approval(req, on_event=self.on_event, cancel_token=self.cancel_token)
        if dec.decision == "deny":
            note = dec.note.strip() or "User declined file modification."
            self.denied_notes.append(note)
            return f"APPROVAL_DENIED_BY_USER: {note} Do not retry this exact edit without addressing the user's feedback."
        return None

    def execute(self, name: str, arguments: dict[str, Any] | None = None) -> tuple[str, bool]:
        """Dispatch a tool call by name and return `(output_text, is_error)`."""
        self.call_count += 1
        args = dict(arguments or {})
        if name == "web_search" and (
            self.disable_web_search or (self.permission_policy is not None and self.permission_policy.disable_web_search)
        ):
            return "BLOCKED_BY_POLICY: web_search is disabled in offline mode.", True
        if self.allowed_tool_names is not None and name not in self.allowed_tool_names:
            return f"ERROR: Tool `{name}` is disabled in this stage or lens.", True
        if self.permission_policy is not None and name in self.permission_policy.deny_tools:
            return f"BLOCKED_BY_POLICY: Tool `{name}` is denied by active permissions policy.", True
        try:
            if name == "list_files":
                return self.list_files(str(args.get("path", ".")), str(args.get("pattern", "")), int(args.get("max_results", 200))), False
            if name == "read_file":
                body, is_err, repeated = self.read_file(str(args["path"]), int(args.get("start_line", 1)), int(args.get("end_line", 250)))
                if repeated:
                    self.repeated_reads += 1
                return body, is_err
            if name == "grep":
                return self.grep(str(args["pattern"]), str(args.get("path", ".")), str(args.get("glob", "")), int(args.get("max_matches", 80))), False
            if name == "web_search":
                raw_urls = args.get("urls")
                urls_list = [str(u) for u in raw_urls] if isinstance(raw_urls, list) else []
                return self.web_search(str(args.get("query", "")), urls=urls_list, max_findings=int(args.get("max_findings", 6)))
            if name == "mcp_list_tools":
                return self.mcp_list_tools(server=str(args.get("server", "")), query=str(args.get("query", ""))), False
            if name == "memory_search":
                return self.memory_search(
                    str(args.get("query", "")),
                    scope=str(args.get("scope", "auto")),
                    include_historical=bool(args.get("include_historical", False)),
                    max_results=int(args.get("max_results", 6)),
                )
            if name == "read_artifact_range":
                return self.read_artifact_range(
                    str(args.get("note_id", "")),
                    start_line=int(args.get("start_line", 1)),
                    end_line=int(args.get("end_line", 150)),
                )
            if name == "mcp_call":
                raw_tool_args = args.get("arguments")
                tool_args = dict(raw_tool_args) if isinstance(raw_tool_args, dict) else {}
                return self.mcp_call(str(args.get("server", "")), str(args.get("tool", "")), arguments=tool_args)
            if name == "write_file":
                if self.readonly or not self.allow_writes:
                    return "ERROR: write_file disabled in read-only mode", True
                return self.write_file(str(args["path"]), str(args["content"]), overwrite=bool(args.get("overwrite", False)))
            if name == "edit_file":
                if self.readonly or not self.allow_writes:
                    return "ERROR: edit_file disabled in read-only mode", True
                return self.edit_file(str(args["path"]), str(args["target"]), str(args["replacement"]))
            if name == "run_command":
                if self.readonly or not self.allow_commands:
                    return "ERROR: run_command disabled in read-only mode", True
                return self.run_command(str(args.get("command", "")), cwd=str(args.get("cwd", ".")), timeout_s=int(args.get("timeout_s", 60)))
            if name == "run_tests":
                if self.readonly or not self.allow_tests:
                    return "ERROR: run_tests disabled in read-only mode", True
                raw_paths = args.get("paths")
                paths_list = [raw_paths] if isinstance(raw_paths, str) else ([str(p) for p in raw_paths] if isinstance(raw_paths, list) else None)
                out, ok = self.run_tests(paths=paths_list, keyword=str(args.get("keyword", "")))
                return out, (not ok)
            return f"ERROR: unknown tool {name!r}", True
        except Exception as exc:
            return f"ERROR ({type(exc).__name__}): {exc}", True










    def schema_tokens_estimate(self) -> int:
        schemas = READONLY_TOOL_SCHEMAS if self.readonly else TOOL_SCHEMAS
        return len(json.dumps(schemas)) // 4
