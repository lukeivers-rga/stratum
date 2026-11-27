"""CLI entrypoint for `stratum` (`python3 -m stratum ...`).

Subcommands:
  - terrain <dir>          : Run 0-LLM <100ms Zone B terrain map compiler
  - audit-code <dir>       : Run deterministic Python AST architecture gate
  - audit-ui <file>        : Run deterministic HTML/CSS UI repellor gate
  - budget                 : Inspect persistent global USD spend ledger
  - run                    : Preview compiled 3-Zone stack (dry-run by default; --live requires --confirm-live)
  - chat                   : Run permanent-thread session (supports --scripted offline dry-run or live)
  - serve                  : Start localhost HTTP + SSE Web UI server
"""
from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path
from typing import Any

from stratum.approvals import ApprovalGate
from stratum.contracts import ApprovalDecision, ApprovalRequest
from stratum.ctl_client import (
    ControlClientError,
    load_html_input,
    request_json,
    resolve_approval_by_id,
    stream_chat_turn,
)
from stratum.engine import (
    DEFAULT_DISTILLER_MODEL,
    DEFAULT_GLOBAL_CAP_USD,
    DEFAULT_MODEL,
    DEFAULT_RUN_MAX_USD,
    BudgetLedger,
    BudgetedBackend,
    GeminiInteractionsClient,
    inject_run_isolation_nonce,
    load_api_key,
)
from stratum.folding import AgentLoopRunner, PhaseFoldingController, make_flash_lite_distiller
from stratum.gates import audit_python_architecture, audit_ui_html
from stratum.mcp_server import run_mcp_stdio_server
from stratum.permanent_thread import PermanentThreadEngine
from stratum.profile_stack import UserProfileStack
from stratum.prompts import PromptStackLoader
from stratum.server import HarnessServerState, run_server
from stratum.skills import SkillRegistry, lint_skills
from stratum.stacks import PackRegistry, ScarStore, StackPrefixCache, compile_stack
from stratum.taste import TasteProfile
from stratum.terrain import compile_terrain_map
from stratum.tools import WorkspaceTools


def _cmd_terrain(args: argparse.Namespace) -> int:
    report = compile_terrain_map(args.dir)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.render_markdown())
    return 0


def _cmd_audit_code(args: argparse.Namespace) -> int:
    report = audit_python_architecture(
        args.dir,
        max_function_lines=args.max_function_lines,
        max_nesting_depth=args.max_nesting_depth,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASS" if report.passed else "FAIL"
        print(
            f"Code Architecture Audit: {status} | score={report.arch_score}/100 | "
            f"files={report.files_scanned} | violations={len(report.violations)} | "
            f"cycles={len(report.import_cycles)}"
        )
        for v in report.violations:
            print(f"  - [{v.severity.upper()}] {v.location} ({v.rule}): {v.message}")
    return 0 if (report.passed or args.soft) else 1


def _cmd_audit_ui(args: argparse.Namespace) -> int:
    html_path = Path(args.file)
    if not html_path.is_file():
        print(f"ERROR: HTML file not found: {args.file}", file=sys.stderr)
        return 2
    profile = TasteProfile.load(args.taste) if args.taste else None
    report = audit_ui_html(html_path.read_text(encoding="utf-8"), taste_profile=profile)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        status = "PASS" if report.passed else "FAIL"
        print(
            f"UI Repellor Audit: {status} | score={report.ui_gate_score}/100 | "
            f"violations={len(report.violations)} | "
            f"attractors={len(report.attractors_matched)} matched, {len(report.attractors_missing)} missing"
        )
        for v in report.violations:
            print(f"  - [{v.severity.upper()}] {v.location} ({v.rule}): {v.message}")
    return 0 if (report.passed or args.soft) else 1


def _cmd_budget(args: argparse.Namespace) -> int:
    ledger = BudgetLedger(args.ledger, global_cap_usd=args.global_cap_usd)
    info = ledger.status()
    if args.json:
        print(json.dumps(info, indent=2))
    else:
        print(
            f"Budget Ledger: {info['ledger_path']}\n"
            f"  Global Cap:      ${info['global_cap_usd']:.2f}\n"
            f"  Total Spent:     ${info['total_spent_usd']:.6f}\n"
            f"  Remaining Cap:   ${info['remaining_global_usd']:.6f}\n"
            f"  Runs Recorded:   {info['run_count']} ({info['entry_count']} calls)"
        )
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    registry = PackRegistry(args.packs_dir) if args.packs_dir else PackRegistry()
    pack = registry.get(args.pack)
    if pack is None:
        pack = registry.match(args.task or args.pack)
    if pack is None:
        print(f"ERROR: Craft pack not found: {args.pack!r}", file=sys.stderr)
        return 2

    scar_store = ScarStore(args.scars) if args.scars else None
    compiled = compile_stack(
        pack=pack,
        workspace=args.workspace,
        scar_store=scar_store,
        readonly_tools=args.readonly,
    )
    sys_prompt, run_iso_id = inject_run_isolation_nonce(compiled.system_instruction)

    if not args.live:
        out: dict[str, Any] = {
            "mode": "dry_run",
            "pack": compiled.pack_slug,
            "workspace": str(Path(args.workspace).resolve()),
            "est_system_tokens": compiled.est_system_tokens,
            "est_total_prefix_tokens": compiled.est_total_prefix_tokens,
            "scars_included": compiled.scars_included,
            "run_isolation_id": run_iso_id,
            "live_api_calls": 0,
        }
        print(json.dumps(out, indent=2))
        return 0

    if not args.confirm_live:
        print(
            "ERROR: Live API execution requires both --live and --confirm-live to prevent accidental spend.",
            file=sys.stderr,
        )
        return 2

    ledger = BudgetLedger(args.ledger, global_cap_usd=args.global_cap_usd)
    run_id = f"run_{uuid.uuid4().hex[:10]}"
    api_key = load_api_key()
    raw_client = GeminiInteractionsClient(api_key)
    primary_backend = BudgetedBackend(
        raw_client,
        ledger=ledger,
        run_id=run_id,
        run_max_usd=args.max_usd,
        role="primary",
    )
    distiller_backend = BudgetedBackend(
        raw_client,
        ledger=ledger,
        run_id=run_id,
        run_max_usd=args.max_usd,
        role="distiller",
    )
    distiller = make_flash_lite_distiller(distiller_backend, model=args.distiller_model)
    controller = PhaseFoldingController(
        fold_token_threshold=args.fold_tokens,
        distiller=distiller,
    )
    tools = WorkspaceTools(args.workspace, readonly=args.readonly)
    runner = AgentLoopRunner(
        backend=primary_backend,
        tools=tools,
        system_instruction=sys_prompt,
        model=args.model,
        thinking_level=args.thinking_level,
        stream=args.stream,
        max_steps=args.max_steps,
        controller=controller,
    )
    result = runner.run(args.task)
    print(result.final_text)
    print(
        f"\n[run={run_id} | steps={result.steps} | cost=${result.total_cost_usd:.4f} | "
        f"peak_in={result.peak_input_tokens} | folds={result.folding_stats.get('phase_folds', 0)}]",
        file=sys.stderr,
    )
    return 0


def _cmd_chat(args: argparse.Namespace) -> int:
    engine = PermanentThreadEngine(args.state_dir, fold_tokens=args.fold_tokens)
    if args.status or not args.live:
        print(json.dumps(engine.metrics(), indent=2))
        return 0
    if not args.confirm_live:
        print("ERROR: Live chat requires both --live and --confirm-live.", file=sys.stderr)
        return 2

    ledger = BudgetLedger(args.ledger, global_cap_usd=args.global_cap_usd)
    run_id = f"chat_{uuid.uuid4().hex[:10]}"
    raw_client = GeminiInteractionsClient(load_api_key())
    backend = BudgetedBackend(
        raw_client,
        ledger=ledger,
        run_id=run_id,
        run_max_usd=args.max_usd,
        role="chat",
    )
    dist_backend = BudgetedBackend(
        raw_client,
        ledger=ledger,
        run_id=run_id,
        run_max_usd=args.max_usd,
        role="chat_distiller",
    )
    engine.distiller = make_flash_lite_distiller(dist_backend)

    ws_tools = WorkspaceTools(
        args.workspace,
        approval_gate=ApprovalGate(interactive_prompt_fn=_terminal_approval_prompt),
    ) if getattr(args, "tools", False) else None
    prompt_loader = PromptStackLoader(workspace_root=args.workspace)
    pack = PackRegistry().get("permanent_ops") or PackRegistry().list_packs()[0]
    prefix_cache = StackPrefixCache(workspace=args.workspace, prompt_loader=prompt_loader)
    compiled_stack = prefix_cache.get_or_compile(pack=pack, tools_mode="full" if ws_tools is not None else "none")
    fast_identity = prompt_loader.compile(tier="fast")

    if args.message:
        res = engine.send_turn(
            args.message,
            backend=backend,
            model=args.model,
            system_instruction=compiled_stack.system_instruction,
            fast_system_instruction=fast_identity.system_block,
            persona_register=compiled_stack.persona_register,
            explicit_topic=args.topic,
            tools=ws_tools,
        )
        print(f"[topic={res.topic_id} | ctx={res.working_context_tokens} tok | cost=${res.cost_usd:.4f}]")
        print(res.reply_text)
        return 0

    print("Permanent Thread interactive chat (type 'exit' to quit).")
    while True:
        try:
            line = input("you> ").strip()
        except EOFError:
            break
        if not line or line.lower() in ("exit", "quit"):
            break
        compiled_stack = prefix_cache.get_or_compile(pack=pack, tools_mode="full" if ws_tools is not None else "none")
        fast_identity = prompt_loader.compile(tier="fast")
        res = engine.send_turn(
            line,
            backend=backend,
            model=args.model,
            system_instruction=compiled_stack.system_instruction,
            fast_system_instruction=fast_identity.system_block,
            persona_register=compiled_stack.persona_register,
            tools=ws_tools,
        )
        print(f"[{res.topic_id} | {res.working_context_tokens} tok] {res.reply_text}")
    return 0


def _terminal_approval_prompt(req: ApprovalRequest) -> ApprovalDecision:
    print(f"\n[Approval needed | tier {req.risk_tier} | topic={req.node_title}]")
    print(f"  Tool: {req.tool} | Command: {req.command} | CWD: {req.cwd}")
    if req.suggested_pattern:
        prompt = "[y] allow once / [s] allow session pattern / [n] deny: "
    else:
        prompt = "[y] allow once / [n] deny: "
    ans = input(prompt).strip().lower()
    if ans == "y":
        return ApprovalDecision(decision="allow_once")
    if ans == "s" and req.risk_tier == 1 and req.suggested_pattern:
        return ApprovalDecision(decision="allow_session_pattern", pattern=req.suggested_pattern)
    note = input("Optional reason for denial (enter to skip): ").strip()
    return ApprovalDecision(decision="deny", note=note)


def _cmd_skills(args: argparse.Namespace) -> int:
    reg = SkillRegistry(args.skills_dir) if args.skills_dir else SkillRegistry()
    skills = reg.list_skills()
    report = lint_skills(skills)
    if args.json:
        print(json.dumps({"skills": [s.to_dict() for s in skills], "lint": report}, indent=2))
    else:
        status = "PASS" if report["passed"] else "FAIL"
        print(f"Skills Lint: {status} | count={report['skill_count']} | errors={len(report['errors'])} | warnings={len(report['warnings'])}")
        for err in report["errors"]:
            print(f"  - [ERROR] {err}")
        for warn in report["warnings"]:
            print(f"  - [WARN] {warn}")
    return 0 if report["passed"] else 1


def _cmd_profile(args: argparse.Namespace) -> int:
    prof = UserProfileStack(Path(args.state_dir) / "user_profile.json")
    data = prof.to_dict()
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print(f"Working Preferences ({data['trait_count']} traits, auto_learning_paused={data['auto_learning_paused']})")
        for t in data["traits"]:
            print(f"  - [{t['status']} | {t['scope']} | {t['confidence']}] {t['trait_id']}: {t['statement']}")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    return run_server(
        host=args.host,
        port=args.port,
        workspace_root=args.workspace,
        state_dir=args.state_dir or None,
        ledger_path=args.ledger or None,
        model=args.model,
        fold_tokens=args.fold_tokens,
        run_max_usd=args.max_usd,
        global_cap_usd=args.global_cap_usd,
        open_browser=(args.open and not args.headless),
        headless=bool(args.headless),
        mcp_config=args.mcp_config or None,
        eval_sandbox=bool(args.eval_sandbox),
        allow_harness_self_edit=bool(getattr(args, "allow_harness_self_edit", False)),
        offline_mode=bool(getattr(args, "offline", False)),
        max_steps=int(getattr(args, "max_steps", 20)),
    )


def _cmd_mcp_server(args: argparse.Namespace) -> int:
    rt = HarnessServerState(
        workspace_root=args.workspace,
        state_dir=args.state_dir or None,
        ledger_path=args.ledger or None,
        model=args.model,
        fold_tokens=args.fold_tokens,
        run_max_usd=args.max_usd,
        global_cap_usd=args.global_cap_usd,
        mcp_config_path=args.mcp_config or None,
        eval_sandbox=bool(args.eval_sandbox),
        allow_harness_self_edit=bool(getattr(args, "allow_harness_self_edit", False)),
    )
    try:
        return run_mcp_stdio_server(rt)
    finally:
        rt.close_all_mcp()


def _ctl_print_output(data: Any, *, as_json: bool, plain_text: str) -> None:
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
    else:
        print(plain_text)


def _cmd_ctl(args: argparse.Namespace) -> int:
    url = getattr(args, "sub_url", None) or getattr(args, "url", "http://127.0.0.1:41960")
    action = args.ctl_action
    as_json = bool(getattr(args, "json", False))
    try:
        if action == "status":
            health = request_json(url, "/api/health")
            st = request_json(url, "/api/state")
            combined = {"health": health, "metrics": st.get("metrics"), "active_runs": st.get("active_runs"), "pending_approvals": st.get("pending_approvals"), "mcp": st.get("mcp")}
            m = st.get("metrics") or {}
            mcp_info = st.get("mcp") or {}
            plain = f"Status: {health.get('status')} | workspace={health.get('workspace_name')} | turns={m.get('total_turns', 0)} | topics={m.get('topic_count', 0)} | active_runs={len(st.get('active_runs') or [])} | mcp_servers={mcp_info.get('server_count', 0)}"
            _ctl_print_output(combined, as_json=as_json, plain_text=plain)
            return 0
        if action == "chat":
            res = stream_chat_turn(url, message=args.message, topic=args.topic, lens=args.lens, pack=args.pack)
            _ctl_print_output(res, as_json=as_json, plain_text=res["reply_text"] or res["error"])
            return 1 if res.get("error") else 0
        if action == "state":
            q = f"?pack={args.pack}" if args.pack else ""
            st = request_json(url, "/api/state" + q)
            _ctl_print_output(st, as_json=True if as_json else False, plain_text=json.dumps(st, indent=2))
            return 0
        if action == "nodes":
            st = request_json(url, "/api/state")
            nodes = st.get("nodes") or []
            lines = [f"- {n['node_id']} ({n['title']}): {n['turn_count']} turns, status={n['status']}" for n in nodes]
            _ctl_print_output(nodes, as_json=as_json, plain_text="\n".join(lines) or "(no nodes)")
            return 0
        if action == "rehome":
            res = request_json(url, f"/api/turns/{int(args.turn_id)}/rehome", method="POST", payload={"target_node_id": args.target})
            _ctl_print_output(res, as_json=as_json, plain_text=f"Moved turn {args.turn_id} -> {res.get('target_node_id')} (moved={res.get('moved')})")
            return 0
        if action == "approve":
            dec = "allow_session_pattern" if (args.allow and args.pattern) else ("allow_once" if args.allow else "deny")
            res = resolve_approval_by_id(url, approval_id=args.approval_id, decision=dec, run_id=args.run_id, note=args.note, pattern=args.pattern)
            _ctl_print_output(res, as_json=as_json, plain_text=f"Approval {args.approval_id}: {res.get('decision')}")
            return 0
        if action == "audit-code":
            res = request_json(url, "/api/audit-code", method="POST", payload={"path": args.path})
            rep = res.get("report") or {}
            _ctl_print_output(res, as_json=as_json, plain_text=f"Code Audit: {'PASS' if rep.get('passed') else 'FAIL'} | score={rep.get('arch_score')}/100 | violations={len(rep.get('violations') or [])}")
            return 0 if rep.get("passed") else 1
        if action == "audit-ui":
            html = load_html_input(args.target)
            res = request_json(url, "/api/audit-ui", method="POST", payload={"html": html, "use_taste_profile": not args.no_taste})
            rep = res.get("report") or {}
            _ctl_print_output(res, as_json=as_json, plain_text=f"UI Audit: {'PASS' if rep.get('passed') else 'FAIL'} | score={rep.get('ui_gate_score')}/100 | violations={len(rep.get('violations') or [])}")
            return 0 if rep.get("passed") else 1
    except ControlClientError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


def _add_ctl_parsers(sub: Any) -> None:
    p_ctl = sub.add_parser("ctl", help="Thin CLI driver talking to a running `stratum serve` daemon.")
    p_ctl.add_argument("--url", default="http://127.0.0.1:41960", help="Running daemon base URL.")
    ctl_sub = p_ctl.add_subparsers(dest="ctl_action", required=True)

    def _with_common(p: argparse.ArgumentParser) -> argparse.ArgumentParser:
        p.add_argument("--url", dest="sub_url", default=None, help="Running daemon base URL.")
        p.add_argument("--json", action="store_true", help="Emit JSON output.")
        p.set_defaults(func=_cmd_ctl)
        return p

    _with_common(ctl_sub.add_parser("status", help="Show daemon health, turn metrics, and MCP status."))

    p_cchat = _with_common(ctl_sub.add_parser("chat", help="Stream a chat message through the running daemon."))
    p_cchat.add_argument("message", help="User prompt message.")
    p_cchat.add_argument("--topic", default=None)
    p_cchat.add_argument("--lens", default="balanced", choices=["fast", "balanced", "rigorous"])
    p_cchat.add_argument("--pack", default=None)

    p_cstate = _with_common(ctl_sub.add_parser("state", help="Fetch full daemon state snapshot."))
    p_cstate.add_argument("--pack", default=None)

    _with_common(ctl_sub.add_parser("nodes", help="List active StackNodes/topics on the daemon."))

    p_creh = _with_common(ctl_sub.add_parser("rehome", help="Re-home a turn to another topic/node at $0.00."))
    p_creh.add_argument("turn_id", type=int)
    p_creh.add_argument("target")

    p_cap = _with_common(ctl_sub.add_parser("approve", help="Resolve a pending approval request."))
    p_cap.add_argument("approval_id")
    grp = p_cap.add_mutually_exclusive_group(required=True)
    grp.add_argument("--allow", action="store_true")
    grp.add_argument("--deny", action="store_true")
    p_cap.add_argument("--run-id", default="")
    p_cap.add_argument("--note", default="")
    p_cap.add_argument("--pattern", default="")

    p_cac = _with_common(ctl_sub.add_parser("audit-code", help="Run Python AST code audit via daemon."))
    p_cac.add_argument("path", nargs="?", default="stratum")

    p_cau = _with_common(ctl_sub.add_parser("audit-ui", help="Run HTML/CSS UI audit via daemon."))
    p_cau.add_argument("target", help="HTML file path or raw HTML snippet.")
    p_cau.add_argument("--no-taste", action="store_true")


def _add_run_and_chat_parsers(sub: Any) -> None:
    p_run = sub.add_parser("run", help="Compile stack (dry-run default) or execute a budgeted agent run.")
    p_run.add_argument("--workspace", default=".")
    p_run.add_argument("--pack", default="arch_exemplar")
    p_run.add_argument("--packs-dir", default="")
    p_run.add_argument("--scars", default="")
    p_run.add_argument("--task", default="Inspect the workspace and report key findings.")
    p_run.add_argument("--model", default=DEFAULT_MODEL)
    p_run.add_argument("--distiller-model", default=DEFAULT_DISTILLER_MODEL)
    p_run.add_argument("--thinking-level", default="medium")
    p_run.add_argument("--fold-tokens", type=int, default=None)
    p_run.add_argument("--max-steps", type=int, default=20)
    p_run.add_argument("--max-usd", type=float, default=DEFAULT_RUN_MAX_USD)
    p_run.add_argument("--global-cap-usd", type=float, default=DEFAULT_GLOBAL_CAP_USD)
    p_run.add_argument("--ledger", default="budget_ledger.json")
    p_run.add_argument("--readonly", action="store_true")
    p_run.add_argument("--stream", action="store_true")
    p_run.add_argument("--live", action="store_true")
    p_run.add_argument("--confirm-live", action="store_true")
    p_run.set_defaults(func=_cmd_run)

    p_chat = sub.add_parser("chat", help="Inspect or run a permanent topic-scoped conversation.")
    p_chat.add_argument("--workspace", default=".")
    p_chat.add_argument("--state-dir", default=".thread_state")
    p_chat.add_argument("--fold-tokens", type=int, default=None)
    p_chat.add_argument("--model", default=DEFAULT_MODEL)
    p_chat.add_argument("--topic", default=None)
    p_chat.add_argument("--message", default="")
    p_chat.add_argument("--max-usd", type=float, default=DEFAULT_RUN_MAX_USD)
    p_chat.add_argument("--global-cap-usd", type=float, default=DEFAULT_GLOBAL_CAP_USD)
    p_chat.add_argument("--ledger", default="budget_ledger.json")
    p_chat.add_argument("--tools", action="store_true")
    p_chat.add_argument("--status", action="store_true")
    p_chat.add_argument("--live", action="store_true")
    p_chat.add_argument("--confirm-live", action="store_true")
    p_chat.set_defaults(func=_cmd_chat)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="stratum",
        description="Context-stack, lossless folding, mechanical gate, and permanent-thread CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ter = sub.add_parser("terrain", help="Compile 0-LLM <100ms Zone B terrain map for a directory.")
    p_ter.add_argument("dir", help="Target directory to inspect.")
    p_ter.add_argument("--json", action="store_true", help="Emit JSON instead of markdown.")
    p_ter.set_defaults(func=_cmd_terrain)

    p_code = sub.add_parser("audit-code", help="Run deterministic Python AST architecture gate.")
    p_code.add_argument("dir", help="Python file or directory to audit.")
    p_code.add_argument("--max-function-lines", type=int, default=90)
    p_code.add_argument("--max-nesting-depth", type=int, default=5)
    p_code.add_argument("--json", action="store_true")
    p_code.add_argument("--soft", action="store_true", help="Return exit code 0 even when violations exist.")
    p_code.set_defaults(func=_cmd_audit_code)

    p_ui = sub.add_parser("audit-ui", help="Run deterministic HTML/CSS UI repellor gate.")
    p_ui.add_argument("file", help="HTML file to audit.")
    p_ui.add_argument("--taste", default="", help="Optional path to compiled TasteProfile JSON.")
    p_ui.add_argument("--json", action="store_true")
    p_ui.add_argument("--soft", action="store_true")
    p_ui.set_defaults(func=_cmd_audit_ui)

    p_bud = sub.add_parser("budget", help="Show persistent global USD spend ledger status.")
    p_bud.add_argument("--ledger", default="budget_ledger.json")
    p_bud.add_argument("--global-cap-usd", type=float, default=DEFAULT_GLOBAL_CAP_USD)
    p_bud.add_argument("--json", action="store_true")
    p_bud.set_defaults(func=_cmd_budget)

    _add_run_and_chat_parsers(sub)

    p_sk = sub.add_parser("skills", help="Lint and inspect stack-native skill packs.")
    p_sk.add_argument("action", choices=["lint", "list"], default="lint", nargs="?")
    p_sk.add_argument("--skills-dir", default="")
    p_sk.add_argument("--json", action="store_true")
    p_sk.set_defaults(func=_cmd_skills)

    p_pr = sub.add_parser("profile", help="Show transparent Working Preferences profile.")
    p_pr.add_argument("action", choices=["show"], default="show", nargs="?")
    p_pr.add_argument("--state-dir", default=".thread_state")
    p_pr.add_argument("--json", action="store_true")
    p_pr.set_defaults(func=_cmd_profile)

    p_srv = sub.add_parser("serve", help="Start localhost HTTP + SSE + MCP 2026-07-28 server.")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=41960)
    p_srv.add_argument("--workspace", default=".")
    p_srv.add_argument("--state-dir", default="")
    p_srv.add_argument("--ledger", default="")
    p_srv.add_argument("--model", default=DEFAULT_MODEL)
    p_srv.add_argument("--fold-tokens", type=int, default=None)
    p_srv.add_argument("--max-usd", type=float, default=DEFAULT_RUN_MAX_USD)
    p_srv.add_argument("--global-cap-usd", type=float, default=None)
    p_srv.add_argument("--open", action="store_true", help="Open the Web UI in the default browser.")
    p_srv.add_argument("--headless", action="store_true", help="Run full HTTP/SSE + MCP API without opening a browser.")
    p_srv.add_argument("--mcp-config", default="", help="Optional path to mcp_config.json.")
    p_srv.add_argument("--eval-sandbox", action="store_true", help="Enable programmatic harness_approve ONLY on temp/eval workspaces.")
    p_srv.add_argument("--allow-harness-self-edit", action="store_true", help="Permit Tier-2 gated edits to repo-tracked prompts/ and skills/ during harness development.")
    p_srv.add_argument("--offline", action="store_true", help="Disable web_search and outbound network access (strict offline research mode).")
    p_srv.add_argument("--max-steps", type=int, default=20, help="Maximum tool steps per turn (default 20, max 60).")
    p_srv.set_defaults(func=_cmd_serve)

    p_mcp = sub.add_parser("mcp-server", help="Run stateless MCP 2026-07-28 server over stdio.")
    p_mcp.add_argument("--workspace", default=".")
    p_mcp.add_argument("--state-dir", default="")
    p_mcp.add_argument("--ledger", default="")
    p_mcp.add_argument("--model", default=DEFAULT_MODEL)
    p_mcp.add_argument("--fold-tokens", type=int, default=None)
    p_mcp.add_argument("--max-usd", type=float, default=DEFAULT_RUN_MAX_USD)
    p_mcp.add_argument("--global-cap-usd", type=float, default=None)
    p_mcp.add_argument("--mcp-config", default="")
    p_mcp.add_argument("--eval-sandbox", action="store_true")
    p_mcp.add_argument("--allow-harness-self-edit", action="store_true")
    p_mcp.set_defaults(func=_cmd_mcp_server)

    _add_ctl_parsers(sub)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
