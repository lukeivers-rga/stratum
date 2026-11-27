"""Shell, test, MCP, memory, artifact, and web_search execution mixin for WorkspaceTools."""
from __future__ import annotations

import json
import logging
import re
import subprocess
import uuid
from pathlib import Path
from typing import Any

from stratum.approvals import (
    append_command_audit,
    classify_mcp_tool,
    compute_command_capability_badges,
)
from stratum.contracts import (
    ApprovalRequest,
    TrustTier,
    compute_approval_nonce,
    make_nonce_envelope,
    now_iso_utc,
    strip_bidi_and_control,
    validate_privacy_scrub,
)
from stratum.engine import emit_event
from stratum.permissions import EffectivePolicy, matches_command_pattern
from stratum.sandbox import detect_sandbox_mode, run_sandboxed_subprocess
from stratum.security import classify_sandbox_denial
from stratum.tool_schemas import _scrubbed_subprocess_env

logger = logging.getLogger(__name__)


class _ToolsExecMixin:
    """Command, test, MCP, memory_search, read_artifact_range, and web_search executors."""

    def web_search(self, query: str, *, urls: list[str] | None = None, max_findings: int = 6) -> tuple[str, bool]:
        if self.disable_web_search or (self.permission_policy is not None and self.permission_policy.disable_web_search):
            return "BLOCKED_BY_POLICY: web_search is disabled in offline mode.", True
        url_list = list(urls or [])[:3]
        violations = validate_privacy_scrub(query, url_list)
        if violations:
            return "PRIVACY_SCRUB_REJECTED: " + "; ".join(violations), True
        if self.search_backend is None:
            return "ERROR: web_search backend is not configured in this offline environment.", True
        clamped = max(1, min(int(max_findings), 12))
        raw_result = self.search_backend(query.strip(), url_list, clamped)
        self.escalate_taint(TrustTier.T3_EXTERNAL_UNTRUSTED, "web_search")
        for u in re.findall(r"https://[^\s)\]>]+", raw_result):
            if u not in self.urls_cited:
                self.urls_cited.append(u)
        framed = make_nonce_envelope(
            "untrusted_web_search",
            raw_result.strip(),
            attrs={"query": query.strip()[:80], "date": now_iso_utc()[:10], "taint": "T3"},
            prefix="w",
        )
        return framed, False

    def mcp_list_tools(self, *, server: str = "", query: str = "") -> str:
        if self.mcp_registry is None or not self.mcp_registry.server_names():
            return "No external MCP servers configured."
        tools = self.mcp_registry.list_tools(server=server.strip(), query=query.strip())
        if not tools:
            return f"No MCP tools matched (servers: {', '.join(self.mcp_registry.server_names())})."
        lines = [f"MCP Tools ({len(tools)}):"]
        for t in tools:
            ro = "readonly" if t.read_only_hint is True else ("mutating" if t.read_only_hint is False else "auto-check")
            params = ", ".join(strip_bidi_and_control(str(k)) for k in (t.input_schema or {}).get("properties", {}).keys())
            desc = strip_bidi_and_control(t.description).replace("\n", " ").replace("\r", " ")[:140]
            lines.append(f"- {strip_bidi_and_control(t.server)}.{strip_bidi_and_control(t.name)} [{ro}] ({params}): {desc}")
        return make_nonce_envelope(
            "untrusted_mcp_catalog",
            "\n".join(lines),
            attrs={"taint": "T3"},
            prefix="c",
        )

    def memory_search(
        self,
        query: str,
        *,
        scope: str = "auto",
        include_historical: bool = False,
        max_results: int = 6,
    ) -> tuple[str, bool]:
        """Search workspace memory with unanchored hard-block, nonce envelopes, and monotonic taint."""
        if self.unanchored:
            return "UNANCHORED_RECALL_BLOCKED: Unanchored reviewers cannot query workspace memory.", True
        if self.memory_store is None:
            return "No workspace memory store is configured.", False
        from stratum.memory_recall import MemoryRecallEngine

        eng = MemoryRecallEngine(self.memory_store, workspace_root=self.root)
        q_text = f"history of {query}" if include_historical else query
        res = eng.recall(
            user_text=q_text,
            thread_id=self.thread_id,
            node_id=self.node_id,
            domain_scope="general" if scope == "auto" else scope,
            execution_tier="work",
            unanchored=False,
            attached_note_ids=self.attached_note_ids,
            extra_mounts=self.extra_mounts,
        )
        if int(res.taint_level) >= int(TrustTier.T2_LOCAL_WORKSPACE):
            self.escalate_taint(res.taint_level, "memory_search")
        if not res.prompt_block:
            return f"No workspace memory matched query {query!r} (max_results={max_results}).", False
        return res.prompt_block[: self.max_output_chars], False

    def _gate_t3_artifact_read(self, note: dict[str, Any]) -> str | None:
        uri = str(note.get("source_uri") or "")
        nid = str(note.get("note_id") or "")
        title = str(note.get("title") or "")
        prompt_low = self.current_user_prompt.lower()
        explicitly_mentioned = bool(
            (nid and nid.lower() in prompt_low)
            or (uri and uri.lower() in prompt_low)
            or (len(title) >= 5 and title.lower() in prompt_low)
        )
        if explicitly_mentioned or int(self.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED):
            return None
        if self.approval_gate is None:
            return "APPROVAL_DENIED_BY_USER: Reading untrusted external artifact requires explicit user mention or ApprovalGate."
        argv = ("read_artifact_range", nid)
        req = ApprovalRequest(
            approval_id=f"ap_{uuid.uuid4().hex[:10]}",
            run_id=self.run_id,
            node_id=self.node_id,
            node_title=self.node_title,
            tool="read_artifact_range",
            risk_tier=2,
            risk_reasons=(f"Inspecting external web capture `{nid}` ({uri}) escalates this topic to external taint.",),
            command=f"read_artifact_range {nid}",
            cwd=str(self.root),
            diff_preview=f"Artifact: {title}\nURI: {uri}",
            argv=argv,
            capability_badges=("EXTERNAL_TAINT",),
            taint_level=int(self.taint_level),
            taint_sources=tuple(self.taint_sources),
            allow_session_pattern_enabled=False,
            approval_nonce=compute_approval_nonce(argv, str(self.root), uri),
            thread_id=self.thread_id,
            thread_title=self.thread_title,
        )
        dec = self.approval_gate.request_approval(req, on_event=self.on_event, cancel_token=self.cancel_token)
        if dec.decision == "deny":
            if getattr(dec, "timed_out", False):
                note = dec.note.strip() or "Approval request timed out without a response."
                return f"APPROVAL_TIMED_OUT: {note} No explicit user denial was recorded."
            return f"APPROVAL_DENIED_BY_USER: {dec.note.strip() or 'User declined external artifact inspection.'}"
        return None

    def read_artifact_range(self, note_id: str, *, start_line: int = 1, end_line: int = 150) -> tuple[str, bool]:
        """Read verbatim line range from an attached Stack-Note with path jail, sha256 check, and T3 gate."""
        nid = str(note_id or "").strip()
        if not nid:
            return "ERROR: note_id is required.", True
        if self.memory_store is None:
            return "ERROR: No workspace memory store is configured.", True
        if self.unanchored and nid not in self.attached_note_ids:
            return f"UNANCHORED_ARTIFACT_BLOCKED: Artifact `{nid}` is not attached to this unanchored review.", True
        note = self.memory_store.get_note(nid)
        if note is None:
            return f"ERROR: Artifact Stack-Note not found: {nid!r}", True
        prov = TrustTier(max(0, min(3, int(note.get("provenance", int(TrustTier.T2_LOCAL_WORKSPACE))))))
        if prov >= TrustTier.T3_EXTERNAL_UNTRUSTED:
            denial = self._gate_t3_artifact_read(note)
            if denial is not None:
                return denial, True
        from stratum.stack_notes import read_note_artifact_lines

        body, _stale = read_note_artifact_lines(
            self.memory_store, note, self.root, start_line=start_line, end_line=end_line, extra_mounts=self.extra_mounts,
        )
        if prov >= TrustTier.T2_LOCAL_WORKSPACE:
            self.escalate_taint(prov, f"artifact:{nid}")
            tag = "untrusted_artifact" if prov >= TrustTier.T3_EXTERNAL_UNTRUSTED else "untrusted_data"
            body = make_nonce_envelope(tag, body, attrs={"taint": f"T{int(prov)}", "note_id": nid}, prefix="a")
        return body[: self.max_output_chars], False

    def _gate_mcp_call(
        self,
        srv: str,
        tname: str,
        args: dict[str, Any],
        reasons: tuple[str, ...],
    ) -> str | None:
        if self.approval_gate is None:
            return f"APPROVAL_DENIED_BY_USER: Interactive ApprovalGate required for `{srv}.{tname}`."
        args_pretty = json.dumps(args, indent=2, sort_keys=True, ensure_ascii=False)
        args_compact = json.dumps(args, sort_keys=True, ensure_ascii=False)
        argv = ("mcp_call", f"{srv}.{tname}")
        badges = ("MCP", "EXTERNAL_TAINT") if int(self.taint_level) >= 3 else ("MCP",)
        req = ApprovalRequest(
            approval_id=f"ap_{uuid.uuid4().hex[:10]}",
            run_id=self.run_id,
            node_id=self.node_id,
            node_title=self.node_title,
            tool=f"mcp:{srv}:{tname}",
            risk_tier=2,
            risk_reasons=reasons,
            command=f"mcp_call {srv}.{tname} {args_compact}",
            diff_preview=args_pretty,
            argv=argv,
            capability_badges=badges,
            taint_level=int(self.taint_level),
            taint_sources=tuple(self.taint_sources),
            allow_session_pattern_enabled=False,
            external_server=srv,
            approval_nonce=compute_approval_nonce(argv, "", args_pretty),
            thread_id=self.thread_id,
            thread_title=self.thread_title,
        )
        dec = self.approval_gate.request_approval(req, on_event=self.on_event, cancel_token=self.cancel_token)
        if dec.decision == "deny":
            if getattr(dec, "timed_out", False):
                note = dec.note.strip() or f"Approval request for {srv}.{tname} timed out without a response."
                return f"APPROVAL_TIMED_OUT: {note} No explicit user denial was recorded."
            note = dec.note.strip() or f"User declined external MCP call {srv}.{tname}."
            self.denied_notes.append(note)
            return f"APPROVAL_DENIED_BY_USER: {note} Do not retry this MCP call without user direction."
        return None

    def mcp_call(self, server: str, tool: str, *, arguments: dict[str, Any] | None = None) -> tuple[str, bool]:
        srv = (server or "").strip()
        tname = (tool or "").strip()
        args = dict(arguments or {})
        if not srv or not tname:
            return "ERROR: mcp_call requires both 'server' and 'tool'.", True
        if self.mcp_registry is None:
            return "ERROR: No external MCP registry is configured.", True
        conn = self.mcp_registry.get_connection(srv)
        if conn is None:
            return f"ERROR: Unknown MCP server {srv!r}.", True

        tool_info = None
        try:
            tool_info = conn.get_tool_info(tname)
        except Exception as exc:
            if "MCP_MANIFEST_DRIFT" in str(exc):
                return f"ERROR ({type(exc).__name__}): {exc}", True
            logger.debug("Could not fetch cached MCP tool metadata for %s.%s: %s", srv, tname, exc)

        cls = classify_mcp_tool(
            srv,
            tname,
            args,
            read_only_hint=tool_info.read_only_hint if tool_info is not None else None,
            destructive_hint=tool_info.destructive_hint if tool_info is not None else None,
            taint_level=int(self.taint_level),
            taint_sources=self.taint_sources,
        )
        if self.readonly and cls.requires_approval:
            return f"ERROR: Mutating MCP tool `{srv}.{tname}` is disabled in read-only mode.", True
        if cls.requires_approval:
            denial = self._gate_mcp_call(srv, tname, args, cls.reasons)
            if denial is not None:
                return denial, True

        res = self.mcp_registry.call_tool(
            srv,
            tname,
            args,
            approval_gate=self.approval_gate,
            run_id=self.run_id,
            node_id=self.node_id,
            node_title=self.node_title,
            on_event=self.on_event,
            cancel_token=self.cancel_token,
        )
        self.escalate_taint(TrustTier.T3_EXTERNAL_UNTRUSTED, f"mcp:{srv}:{tname}")
        if res.ui_resources:
            enriched = [{**r, "server": srv} for r in res.ui_resources]
            emit_event(
                self.on_event,
                "mcp_app_payload",
                server=srv,
                tool=tname,
                taint_level=int(TrustTier.T3_EXTERNAL_UNTRUSTED),
                resources=enriched,
            )
        body = res.text or "(empty MCP result)"
        if len(body) > self.max_output_chars:
            body = body[: self.max_output_chars] + "\n... [truncated]"
        framed = make_nonce_envelope(
            "untrusted_mcp_result",
            body,
            attrs={"server": srv, "tool": tname, "taint": "T3"},
            prefix="m",
        )
        return framed, res.is_error


    def _record_cmd_audit(self, command: str, cwd: str, tier: int, outcome: str, exit_code: int | None = None) -> None:
        rec = {
            "run_id": self.run_id,
            "node_id": self.node_id,
            "command": command,
            "cwd": cwd,
            "tier": tier,
            "outcome": outcome,
            "exit_code": exit_code,
        }
        self.commands_executed.append(rec)
        if self.audit_log_path is not None:
            append_command_audit(self.audit_log_path, rec)

    @staticmethod
    def _python_args_safe_for_offline_sandbox(args: list[str]) -> bool:
        safe_mods = frozenset({"pytest", "unittest", "py_compile", "compileall"})
        safe_short_flags = frozenset({"-B", "-E", "-I", "-O", "-OO", "-P", "-S", "-s", "-u", "-q", "-v"})
        idx = 0
        while idx < len(args):
            tok = args[idx]
            if tok == "-c":
                return idx + 1 < len(args) and bool(args[idx + 1].strip())
            if tok == "-m":
                return idx + 1 < len(args) and args[idx + 1] in safe_mods
            if tok.startswith("-m") and len(tok) > 2:
                return tok[2:] in safe_mods
            if tok.startswith("-"):
                if tok in safe_short_flags:
                    idx += 1
                    continue
                return False
            return True
        return False

    def _is_auto_allowed_sandboxed_python(self, cls: Any, command: str, pol: EffectivePolicy, tainted_ext: bool) -> bool:
        """Honor narrowly scoped `allow_sandboxed_python` ONLY under offline kernel OS sandbox + project trust."""
        if not (pol.allow_sandboxed_python and pol.project_trusted and self.enable_os_sandbox):
            return False
        if tainted_ext or pol.force_ask_all_commands or cls.has_shell_operators or cls.outside_workspace:
            return False
        if not (self.disable_web_search or pol.disable_web_search):
            return False
        sbx_mode, _sbx_label = detect_sandbox_mode()
        if sbx_mode == "app_only" or not cls.argv:
            return False
        exe = Path(cls.argv[0]).name.lower()
        if exe not in ("python", "python3"):
            return False
        args = list(cls.argv[1:])
        if not args or not self._python_args_safe_for_offline_sandbox(args):
            return False
        low_cmd = (command or "").lower().replace("\\", "/")
        hard_floor_cues = (
            "/.ssh", "~/.ssh", ".ssh/", "/.aws", "~/.aws", "/.gnupg", "~/.gnupg",
            "/etc/passwd", "/etc/shadow", "keychain", ".config/stratum", ".config/stack-harness",
            "secrets.json", "secrets.dpapi.json", "permissions.json", ".git", ".env",
        )
        return not any(cue in low_cmd for cue in hard_floor_cues)

    def _check_policy_command_rules(self, cls: Any, command: str) -> tuple[str | None, int, bool]:
        """Evaluate global/project deny/allow rules before session or tier-0 auto-run."""
        pol = self.permission_policy
        if pol is None:
            return None, cls.tier, False
        denied = matches_command_pattern(cls.argv, command, pol.deny_patterns)
        if denied is not None:
            return f"BLOCKED_BY_POLICY (Deny Rule `{denied}`): Command is blocked by permissions policy.", 3, False
        eff_tier = cls.tier
        if pol.force_ask_all_commands and eff_tier == 0:
            eff_tier = 1
        tainted_ext = int(self.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED)
        auto_allowed = (
            eff_tier == 1
            and not tainted_ext
            and not pol.force_ask_all_commands
            and matches_command_pattern(cls.argv, command, pol.allow_patterns) is not None
        )
        if not auto_allowed and eff_tier in (1, 2):
            auto_allowed = self._is_auto_allowed_sandboxed_python(cls, command, pol, tainted_ext)
        return None, eff_tier, auto_allowed

    def run_command(self, command: str, *, cwd: str = ".", timeout_s: int = 60) -> tuple[str, bool]:
        work_dir = self._jail_path(cwd)
        if not work_dir.is_dir():
            raise FileNotFoundError(f"Working directory not found: {cwd}")
        cls = self.classifier.classify(command, cwd=work_dir, taint_level=int(self.taint_level))
        if cls.tier >= 3:
            self._record_cmd_audit(command, str(work_dir), cls.tier, "blocked_tier3")
            return "BLOCKED_BY_POLICY (Tier 3): " + "; ".join(cls.reasons), True

        deny_msg, eff_tier, policy_auto_allowed = self._check_policy_command_rules(cls, command)
        if deny_msg is not None:
            self._record_cmd_audit(command, str(work_dir), 3, "blocked_policy_deny")
            return deny_msg, True

        badges = compute_command_capability_badges(cls, taint_level=int(self.taint_level))
        if eff_tier in (1, 2) and not policy_auto_allowed:
            if self.approval_gate is None:
                self._record_cmd_audit(command, str(work_dir), eff_tier, "denied_no_gate")
                return "APPROVAL_DENIED_BY_USER: Interactive ApprovalGate not configured for gated command.", True
            tainted_ext = int(self.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED)
            force_ask = bool(self.permission_policy is not None and self.permission_policy.force_ask_all_commands)
            allow_sess = bool(eff_tier == 1 and cls.suggested_pattern and not tainted_ext and not force_ask)
            req = ApprovalRequest(
                approval_id=f"ap_{uuid.uuid4().hex[:10]}", run_id=self.run_id,
                node_id=self.node_id, node_title=self.node_title, tool="run_command",
                risk_tier=eff_tier, risk_reasons=cls.reasons, command=command.strip(),
                cwd=str(work_dir), suggested_pattern=cls.suggested_pattern if allow_sess else "",
                argv=cls.argv, capability_badges=badges, taint_level=int(self.taint_level),
                taint_sources=tuple(self.taint_sources), allow_session_pattern_enabled=allow_sess,
                approval_nonce=compute_approval_nonce(cls.argv, str(work_dir), ""),
                thread_id=self.thread_id, thread_title=self.thread_title,
            )
            dec = self.approval_gate.request_approval(req, argv=cls.argv, on_event=self.on_event, cancel_token=self.cancel_token)
            if dec.decision == "deny":
                if getattr(dec, "timed_out", False):
                    note = dec.note.strip() or "Approval request timed out without a response."
                    self._record_cmd_audit(command, str(work_dir), eff_tier, "approval_timed_out")
                    return f"APPROVAL_TIMED_OUT: {note} No explicit user denial was recorded.", True
                note = dec.note.strip() or "User declined execution."
                self.denied_notes.append(note)
                self._record_cmd_audit(command, str(work_dir), eff_tier, "denied_by_user")
                return f"APPROVAL_DENIED_BY_USER: {note} Do not retry this exact command without addressing the user's feedback.", True

        needs_exec_lease = eff_tier >= 1
        if needs_exec_lease:
            ok_exec, holder = self.lease_manager.acquire_exec_lease(node_id=self.node_id, node_title=self.node_title)
            if not ok_exec:
                emit_event(self.on_event, "lease_conflict", path="workspace_exec", holder=holder, node_id=self.node_id, node_title=self.node_title)
                return f"LEASE_CONFLICT: Workspace execution lock is held by `{(holder or {}).get('node_title', 'another task')}`.", True

        clamped_timeout = max(5, min(int(timeout_s), 300))
        try:
            use_shell = cls.has_shell_operators
            run_target: Any = command if use_shell else list(cls.argv)
            allow_net = ("NETWORK" in badges) and not (
                self.disable_web_search or (self.permission_policy is not None and self.permission_policy.disable_web_search)
            )
            proc, sbx_mode = run_sandboxed_subprocess(
                run_target, workspace_root=self.root, cwd=work_dir, env=_scrubbed_subprocess_env(),
                timeout_s=clamped_timeout, use_shell=use_shell, extra_mounts=self.extra_mounts,
                allow_workspace_write=(not self.readonly), allow_network=allow_net,
                config_dir=self.config_dir, state_base_dir=self.state_base_dir,
                extra_hard_blocks=self.extra_sandbox_hard_blocks,
                force_mode=None if self.enable_os_sandbox else "app_only",
                cancel_token=self.cancel_token,
                pgid_registry=getattr(self, "pgid_registry", None),
            )
            self.last_sandbox_mode = sbx_mode
            self.escalate_taint(TrustTier.T2_LOCAL_WORKSPACE, f"run_command:{cls.argv[0] if cls.argv else 'cmd'}")
            self._record_cmd_audit(command, str(work_dir), eff_tier, "executed", proc.returncode)
            denial = classify_sandbox_denial(proc.returncode, proc.stderr or "", proc.stdout or "", sandbox_mode=sbx_mode) if proc.returncode != 0 else None
            if denial is not None:
                emit_event(self.on_event, "sandbox_denial", **denial.to_dict())
            combined = ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip()
            if len(combined) > self.max_output_chars:
                half = self.max_output_chars // 2
                combined = f"{combined[:half]}\n... [truncated middle] ...\n{combined[-half:]}"
            prefix = f"{denial.format_header()}\n" if denial is not None else ""
            return f"{prefix}EXIT_CODE={proc.returncode} (tier={eff_tier}, sandbox={sbx_mode}, cmd={command.strip()!r})\n{combined}".strip(), (proc.returncode != 0)
        except subprocess.TimeoutExpired:
            self._record_cmd_audit(command, str(work_dir), eff_tier, "timeout")
            return f"ERROR: command timed out after {clamped_timeout}s", True
        finally:
            if needs_exec_lease:
                self.lease_manager.release_exec_lease(node_id=self.node_id)

    def _maybe_gate_run_tests(self, rel_targets: list[str], keyword: str) -> str | None:
        if self.permission_policy is not None:
            for cand_argv in (
                ["pytest", "-q", *rel_targets],
                ["python", "-m", "pytest", "-q", *rel_targets],
                ["python3", "-m", "pytest", "-q", *rel_targets],
            ):
                denied = matches_command_pattern(cand_argv, " ".join(cand_argv), self.permission_policy.deny_patterns)
                if denied is not None:
                    return f"BLOCKED_BY_POLICY (Deny Rule `{denied}`): run_tests is blocked by permissions policy."

        force_ask = bool(self.permission_policy is not None and self.permission_policy.force_ask_all_commands)
        tainted = int(self.taint_level) >= int(TrustTier.T3_EXTERNAL_UNTRUSTED)
        if not (tainted or force_ask):
            return None
        if self.approval_gate is None:
            msg = (
                "Ask Every Action preset requires interactive approval for run_tests."
                if force_ask and not tainted
                else "External data in context requires interactive approval for run_tests."
            )
            return f"APPROVAL_DENIED_BY_USER: {msg}"
        argv_list = ["pytest", "-q", *rel_targets] + (["-k", keyword.strip()] if keyword.strip() else [])
        argv = tuple(argv_list)
        reason = (
            f"External data in context ({', '.join(self.taint_sources[:3])}) escalates run_tests to single-use approval."
            if tainted
            else "Ask Every Action preset requires single-use approval for run_tests."
        )
        req = ApprovalRequest(
            approval_id=f"ap_{uuid.uuid4().hex[:10]}", run_id=self.run_id,
            node_id=self.node_id, node_title=self.node_title, tool="run_tests",
            risk_tier=2 if tainted else 1, risk_reasons=(reason,), command=" ".join(argv),
            cwd=str(self.root), argv=argv,
            capability_badges=("EXEC", "EXTERNAL_TAINT") if tainted else ("EXEC",),
            taint_level=int(self.taint_level), taint_sources=tuple(self.taint_sources),
            allow_session_pattern_enabled=False, approval_nonce=compute_approval_nonce(argv, str(self.root), ""),
            thread_id=self.thread_id, thread_title=self.thread_title,
        )
        dec = self.approval_gate.request_approval(req, argv=argv, on_event=self.on_event, cancel_token=self.cancel_token)
        if dec.decision == "deny":
            if getattr(dec, "timed_out", False):
                note = dec.note.strip() or "Approval request timed out without a response."
                return f"APPROVAL_TIMED_OUT: {note} No explicit user denial was recorded."
            note = dec.note.strip() or "User declined test execution."
            self.denied_notes.append(note)
            return f"APPROVAL_DENIED_BY_USER: {note}"
        return None

    def run_tests(self, paths: list[str] | None = None, keyword: str = "") -> tuple[str, bool]:
        rel_targets: list[str] = []
        for p in (paths or []):
            jailed = self._jail_path(p)
            rel_targets.append(self._rel(jailed))
        if not rel_targets:
            rel_targets = ["tests"]

        cmd = [self.python_bin, "-m", "pytest", "-q", *rel_targets]
        if keyword.strip():
            cmd.extend(["-k", keyword.strip()])

        gate_denial = self._maybe_gate_run_tests(rel_targets, keyword)
        if gate_denial is not None:
            return gate_denial, False

        ok_exec, holder = self.lease_manager.acquire_exec_lease(node_id=self.node_id, node_title=self.node_title)
        if not ok_exec:
            holder_title = (holder or {}).get("node_title", "another task")
            return f"LEASE_CONFLICT: Workspace test runner is busy with `{holder_title}`.", False

        env = _scrubbed_subprocess_env(extra={"PYTHONDONTWRITEBYTECODE": "1"})
        try:
            proc, sbx_mode = run_sandboxed_subprocess(
                cmd, workspace_root=self.root, cwd=self.root, env=env,
                timeout_s=self.test_timeout_s, use_shell=False, extra_mounts=self.extra_mounts,
                allow_workspace_write=True, allow_network=False,
                config_dir=self.config_dir, state_base_dir=self.state_base_dir,
                extra_hard_blocks=self.extra_sandbox_hard_blocks,
                force_mode=None if self.enable_os_sandbox else "app_only",
                cancel_token=self.cancel_token,
                pgid_registry=getattr(self, "pgid_registry", None),
            )
            self.last_sandbox_mode = sbx_mode
            self.escalate_taint(TrustTier.T2_LOCAL_WORKSPACE, "run_tests")
            self._record_cmd_audit(f"pytest -q {' '.join(rel_targets)}", str(self.root), 0 if int(self.taint_level) < 3 else 2, "executed", proc.returncode)
        except subprocess.TimeoutExpired:
            return f"ERROR: pytest timed out after {self.test_timeout_s}s", False
        finally:
            self.lease_manager.release_exec_lease(node_id=self.node_id)

        combined = ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip()
        if len(combined) > self.max_output_chars:
            half = self.max_output_chars // 2
            combined = f"{combined[:half]}\n... [truncated middle] ...\n{combined[-half:]}"
        header = f"EXIT_CODE={proc.returncode} (cmd: pytest -q {' '.join(rel_targets)})"
        return f"{header}\n{combined}", (proc.returncode == 0)
