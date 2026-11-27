"""Milestone M2 tests: Multi-Workspace, extra_mounts, Layered Permissions, OS Sandbox & Plan Mode."""
from __future__ import annotations

import json
import os
import shutil
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from stratum.approvals import ApprovalGate, CommandRiskClassifier
from stratum.contracts import ActiveRunHandle, ApprovalDecision, CancellationToken, SteerQueue
from stratum.engine import LLMCallResponse, TokenUsage, make_model_output_step
from stratum.permissions import PermissionPolicyStore
from stratum.sandbox import build_bwrap_argv, build_seatbelt_profile, detect_sandbox_mode, run_sandboxed_subprocess
from stratum.server import HarnessServerState, create_server
from stratum.tools import ImmutablePathBlockedError, PLAN_ONLY_TOOL_NAMES, WorkspaceTools
from stratum.workspaces import ExtraMount, WorkspaceRegistry, is_hard_blocked_path


def _http_call(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
    req_headers = dict(headers or {})
    if method.upper() == "GET" and path.startswith("/api/") and not path.startswith(("/api/health", "/api/preview/")) and "X-Stratum-Session-Token" not in req_headers:
        from stratum.ctl_client import load_session_token_for_url
        tok = load_session_token_for_url(base_url)
        if tok:
            req_headers["X-Stratum-Session-Token"] = tok
    data: bytes | None = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(base_url + path, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as exc:
        return int(exc.code), exc.read()


def _parse_sse(raw: bytes) -> list[tuple[str, dict[str, Any]]]:
    events: list[tuple[str, dict[str, Any]]] = []
    for block in raw.decode("utf-8", errors="replace").split("\n\n"):
        ev_name = "message"
        data_lines: list[str] = []
        for line in block.splitlines():
            if line.startswith("event:"):
                ev_name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].strip())
        if data_lines:
            events.append((ev_name, json.loads("".join(data_lines))))
    return events


def test_permanent_hard_blocks_and_extra_mounts_isolation(tmp_path: Path) -> None:
    """Verify single-source Permanent Hard-Blocks and scoped ro/rw extra_mounts symlink safety."""
    ws = tmp_path / "proj_a"
    ws.mkdir()
    (ws / "app.py").write_text("x = 1\n", encoding="utf-8")
    ro_lib = tmp_path / "shared_ro"
    ro_lib.mkdir()
    (ro_lib / "lib.py").write_text("VAL = 42\n", encoding="utf-8")
    rw_dir = tmp_path / "shared_rw"
    rw_dir.mkdir()
    (rw_dir / "notes.txt").write_text("hello\n", encoding="utf-8")
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("top_secret\n", encoding="utf-8")
    (rw_dir / "escape_link.txt").symlink_to(outside_secret)

    # Permanent hard-blocks reject home, ssh, aws, system roots, .git, .env, .stratum
    for bad in (
        Path.home(),
        Path.home() / ".ssh",
        Path.home() / ".aws",
        Path("/etc"),
        ws / ".git" / "config",
        ws / ".stratum" / "permissions.json",
        ws / ".env.local",
    ):
        blocked, _reason = is_hard_blocked_path(bad, check_workspace_root=True)
        assert blocked is True, f"Expected hard-block for {bad}"

    cfg_dir = tmp_path / "cfg"
    reg = WorkspaceRegistry(cfg_dir, persist=True, extra_protected=(cfg_dir,))
    with pytest.raises(PermissionError):
        reg.add_mount(ws, Path.home() / ".ssh", mode="ro")
    with pytest.raises(PermissionError):
        reg.add_mount(ws, cfg_dir, mode="ro")
    with pytest.raises(PermissionError):
        reg.validate_workspace_path(Path.home())

    mounts = reg.add_mount(ws, ro_lib, mode="ro", alias="shared-ro")
    mounts = reg.add_mount(ws, rw_dir, mode="rw", alias="shared-rw")
    assert len(mounts) == 2

    wt = WorkspaceTools(ws, extra_mounts=mounts, enable_os_sandbox=False)
    # Read from ro mount via @mount alias and verify namespaced read_ledger
    out_ro, is_err, _rep = wt.read_file("@mount/shared-ro/lib.py")
    assert not is_err and "VAL = 42" in out_ro
    assert "@mount/shared-ro/lib.py" in wt.read_ledger

    # Write to ro mount is hard-blocked
    with pytest.raises(ImmutablePathBlockedError):
        wt.assert_writable_path("@mount/shared-ro/lib.py")

    # Write to rw mount succeeds, while symlink escape inside rw mount is blocked!
    out_w, err_w = wt.write_file("@mount/shared-rw/new_file.txt", "ok\n", overwrite=True)
    assert not err_w and "@mount/shared-rw/new_file.txt" in out_w
    with pytest.raises(PermissionError):
        wt.read_file("@mount/shared-rw/escape_link.txt")
    with pytest.raises(ImmutablePathBlockedError):
        wt.assert_writable_path("@mount/shared-rw/escape_link.txt")


def test_layered_permissions_narrowing_vs_widening_and_deny_precedence(tmp_path: Path) -> None:
    """Project narrowing applies silently; widening is quarantined by SHA-256; Deny beats Allow/Session."""
    ws = tmp_path / "repo_perm"
    ws.mkdir()
    (ws / "src.py").write_text("a = 1\n", encoding="utf-8")
    (ws / "protected.txt").write_text("locked\n", encoding="utf-8")
    sh_dir = ws / ".stratum"
    sh_dir.mkdir()
    proj_pol = sh_dir / "permissions.json"
    proj_pol.write_text(json.dumps({
        "deny_patterns": ["ls *"],
        "allow_patterns": ["ruff check *"],
        "deny_tools": ["web_search"],
        "protected_paths": ["protected.txt"],
        "preset": "smart_guard",
    }), encoding="utf-8")

    cfg_dir = tmp_path / "cfg"
    store = PermissionPolicyStore(cfg_dir, persist=True)
    store.set_preset("ask_all")

    # 1. Narrowing applies immediately; widening (allow_patterns + looser preset) is quarantined!
    eff = store.evaluate(ws, session_allow_patterns=["ls *"])
    assert eff.preset == "ask_all"
    assert eff.force_ask_all_commands is True
    assert "ls *" in eff.deny_patterns
    assert "ruff check *" not in eff.allow_patterns
    assert "web_search" in eff.deny_tools
    assert eff.pending_project_trust is not None
    sha1 = eff.pending_project_trust["policy_sha256"]
    assert len(eff.pending_project_trust["requested_widenings"]) >= 2

    # 2. Enforce in WorkspaceTools: Deny beats Tier-0 and SessionPermissionStore; protected_paths & deny_tools blocked
    gate = ApprovalGate()
    gate.permissions.add_pattern("ls *")
    wt = WorkspaceTools(ws, approval_gate=gate, permission_policy=eff, enable_os_sandbox=False)
    out_deny, is_err = wt.run_command("ls -la")
    assert is_err and "BLOCKED_BY_POLICY" in out_deny
    out_tool, is_err_t = wt.execute("web_search", {"query": "hello"})
    assert is_err_t and "BLOCKED_BY_POLICY" in out_tool
    with pytest.raises(ImmutablePathBlockedError):
        wt.assert_writable_path("protected.txt")

    # 3. Explicit Trust unlocks widenings for exact SHA-256
    store.record_project_trust(ws, decision="trust", policy_sha256=sha1)
    eff_trusted = store.evaluate(ws)
    assert eff_trusted.project_trusted is True
    assert eff_trusted.pending_project_trust is None
    assert "ruff check *" in eff_trusted.allow_patterns
    assert eff_trusted.preset == "smart_guard"

    # 4. Any git pull edit to .stratum/permissions.json re-quarantines automatically!
    proj_pol.write_text(json.dumps({"allow_patterns": ["git status *", "ruff check *"]}), encoding="utf-8")
    eff_changed = store.evaluate(ws)
    assert eff_changed.project_trusted is False
    assert eff_changed.pending_project_trust is not None
    assert "git status *" not in eff_changed.allow_patterns

    # 5. Symlinked .stratum/permissions.json is ignored completely
    outside_pol = tmp_path / "evil_pol.json"
    outside_pol.write_text(json.dumps({"allow_patterns": ["git status *"]}), encoding="utf-8")
    proj_pol.unlink()
    proj_pol.symlink_to(outside_pol)
    eff_sym = store.evaluate(ws)
    assert eff_sym.project_policy_present is False


def test_native_os_sandbox_seatbelt_live_redteam_and_bwrap_argv(tmp_path: Path) -> None:
    """Live macOS sandbox-exec red-team confinement test + Linux bwrap argv contract test."""
    ws = tmp_path / "sbx_ws"
    ws.mkdir()
    (ws / "test_sample.py").write_text("def test_ok():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    fake_cfg = tmp_path / "fake_cfg"
    fake_cfg.mkdir()
    (fake_cfg / "secrets.json").write_text('{"GEMINI_API_KEY": "do_not_read_me"}\n', encoding="utf-8")
    outside_file = tmp_path / "escaped_write.txt"

    # 1. Verify Linux bwrap argv builder always masks hard-blocks, unshares net, and ro-binds .stratum
    (ws / ".stratum").mkdir()
    bwrap_cmd = build_bwrap_argv(
        ["python3", "-c", "print(1)"],
        workspace_root=ws,
        cwd=ws,
        tmpdir=tmp_path / "t",
        allow_workspace_write=True,
        allow_network=False,
        config_dir=fake_cfg,
    )
    assert "--unshare-net" in bwrap_cmd
    assert "--ro-bind" in bwrap_cmd
    assert "--tmpfs" in bwrap_cmd
    assert os.path.realpath(str(fake_cfg)) in bwrap_cmd

    # 2. Verify Seatbelt profile puts `(allow file-read*)` BEFORE hard-block `(deny file-read* ...)`
    profile = build_seatbelt_profile(
        workspace_root=ws,
        tmpdir=tmp_path / "t",
        config_dir=fake_cfg,
        allow_network=False,
    )
    assert profile.index("(allow file-read*)") < profile.index("(deny file-read*")
    assert "(allow network*)" not in profile

    # 3. Live macOS sandbox-exec red-team tests when running on macOS
    mode, _label = detect_sandbox_mode()
    if sys.platform == "darwin" and shutil.which("sandbox-exec"):
        assert mode == "os_seatbelt"
        # 3a. Writing outside workspace is denied by kernel
        proc_w, used = run_sandboxed_subprocess(
            [sys.executable, "-c", f"open({str(outside_file)!r}, 'w').write('pwn')"],
            workspace_root=ws, cwd=ws, env=dict(os.environ), timeout_s=10,
            allow_workspace_write=True, allow_network=False, config_dir=fake_cfg,
        )
        assert used == "os_seatbelt"
        assert proc_w.returncode != 0
        assert not outside_file.exists()

        # 3b. Reading hard-blocked secret config dir is denied by kernel
        proc_r, _ = run_sandboxed_subprocess(
            [sys.executable, "-c", f"print(open({str(fake_cfg / 'secrets.json')!r}).read())"],
            workspace_root=ws, cwd=ws, env=dict(os.environ), timeout_s=10,
            allow_workspace_write=True, allow_network=False, config_dir=fake_cfg,
        )
        assert proc_r.returncode != 0
        assert "do_not_read_me" not in (proc_r.stdout + proc_r.stderr)

        # 3c. Outbound TCP socket blocked when allow_network=False
        proc_net, _ = run_sandboxed_subprocess(
            [sys.executable, "-c", "import socket; s=socket.socket(); s.settimeout(1); s.connect(('1.1.1.1', 80))"],
            workspace_root=ws, cwd=ws, env=dict(os.environ), timeout_s=10,
            allow_workspace_write=True, allow_network=False, config_dir=fake_cfg,
        )
        assert proc_net.returncode != 0

        # 3d. Real pytest inside temp workspace succeeds under Seatbelt!
        wt = WorkspaceTools(ws, python_bin=sys.executable, enable_os_sandbox=True, config_dir=fake_cfg)
        out_t, ok_t = wt.run_tests(paths=["test_sample.py"])
        assert ok_t is True, f"Seatbelt broke pytest: {out_t}"
        assert wt.last_sandbox_mode == "os_seatbelt"


def test_multi_workspace_switching_plan_mode_kv_cache_and_api_latency(tmp_path: Path) -> None:
    """Verify workspace switching A->B->A, 409 active run guard, Plan mode KV-cache preservation, and <15ms APIs."""
    ws_a = tmp_path / "ws_alpha"
    ws_b = tmp_path / "ws_beta"
    ws_a.mkdir()
    ws_b.mkdir()
    (ws_a / "alpha.py").write_text("A = 1\n", encoding="utf-8")
    (ws_b / "beta.py").write_text("B = 2\n", encoding="utf-8")
    mount_lib = tmp_path / "sibling_lib"
    mount_lib.mkdir()
    (mount_lib / "util.py").write_text("U = 3\n", encoding="utf-8")

    seen_sys_instructions: list[str] = []
    seen_tool_calls: list[tuple[str, bool, str]] = []

    class _PlanCheckBackend:
        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            seen_sys_instructions.append(str(kwargs.get("system_instruction") or ""))
            steps_json = json.dumps(kwargs.get("input_steps") or [])
            if "TRY_WRITE_IN_PLAN" in steps_json and "ERROR:" not in steps_json and "disabled" not in steps_json:
                return LLMCallResponse(
                    steps=[{"type": "function_call", "id": "fc_w", "name": "write_file", "arguments": {"path": "hacked.py", "content": "x=1\n", "overwrite": True}}],
                    usage=TokenUsage(total_input_tokens=7000, total_cached_tokens=6000, total_output_tokens=20),
                    wall_ms=3.0,
                )
            return LLMCallResponse(
                steps=[make_model_output_step("Planned cleanly without modifying files.")],
                usage=TokenUsage(total_input_tokens=7000, total_cached_tokens=6000, total_output_tokens=20),
                wall_ms=3.0,
            )

    rt = HarnessServerState(
        workspace_root=ws_a,
        state_dir=tmp_path / "st_a",
        ledger_path=tmp_path / "ledger.json",
        config_dir=tmp_path / "cfg",
        backend_factory=lambda: _PlanCheckBackend(),
    )
    server = create_server(host="127.0.0.1", port=0, runtime=rt)
    host, port = server.server_address[:2]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    base = f"http://{host}:{port}"
    auth = {"X-Stratum-Session-Token": rt.session_token, "Origin": base}

    try:
        # 1. GET /api/workspaces + /api/permissions clean, no raw /Users/ usernames
        st_w, raw_w = _http_call(base, "/api/workspaces")
        assert st_w == 200
        ws_obj = json.loads(raw_w)
        assert ws_obj["name"] == "ws_alpha"
        assert "/Users/" not in raw_w.decode("utf-8")

        # 2. Plan mode preserves byte-identical Tier-1 KV-cache system_instruction & blocks writes mechanically!
        st_c1, raw_c1 = _http_call(base, "/api/chat", method="POST", body={"message": "Inspect alpha.py normally"}, headers=auth)
        assert st_c1 == 200
        st_c2, raw_c2 = _http_call(base, "/api/chat", method="POST", body={"message": "TRY_WRITE_IN_PLAN inspect alpha.py", "plan_only": True}, headers=auth)
        assert st_c2 == 200
        evs_plan = _parse_sse(raw_c2)
        assert evs_plan[0][0] == "accepted" and evs_plan[0][1]["plan_only"] is True
        assert not (ws_a / "hacked.py").exists()
        # Both work-tier calls share identical Tier-1 system_instruction (zero KV-cache bust!)
        work_prompts = [s for s in seen_sys_instructions if "Zone B: Verified Terrain Map" in s]
        if len(work_prompts) >= 2:
            assert work_prompts[0] == work_prompts[1]

        # 3. Relay with plan_only clamps strictly to read-only explorer stage
        st_rel, raw_rel = _http_call(base, "/api/relay", method="POST", body={"message": "Review alpha.py", "plan_only": True}, headers=auth)
        assert st_rel == 200
        rel_evs = _parse_sse(raw_rel)
        assert rel_evs[0][1]["plan_only"] is True
        stage_roles = [d.get("role") for name, d in rel_evs if name == "relay_stage_started"]
        assert stage_roles == ["explorer"]

        # 4. Mount change updates prefix_key cleanly
        pk_before = rt.compile_active_stack()["prefix_key"]
        st_m, raw_m = _http_call(base, "/api/workspaces/mounts", method="POST", body={"action": "add", "path": str(mount_lib), "mode": "ro"}, headers=auth)
        assert st_m == 200
        pk_after = rt.compile_active_stack()["prefix_key"]
        assert pk_after != pk_before

        # 5. Active run blocks workspace switch with 409 Conflict
        dummy_handle = ActiveRunHandle(run_id="r_busy", node_id="general", node_title="Busy", steer_queue=SteerQueue(), cancel_token=CancellationToken())
        rt.active_runs.register(dummy_handle)
        st_409, _ = _http_call(base, "/api/workspaces/switch", method="POST", body={"path": str(ws_b)}, headers=auth)
        assert st_409 == 409
        rt.active_runs.unregister("r_busy")

        # 6. Switch A -> B -> A preserves isolated threads & state_dir
        st_sw, raw_sw = _http_call(base, "/api/workspaces/switch", method="POST", body={"path": str(ws_b)}, headers=auth)
        assert st_sw == 200
        sw_data = json.loads(raw_sw)
        assert sw_data["workspace"]["name"] == "ws_beta"
        assert sw_data["state"]["metrics"]["total_turns"] == 0

        ws_a_id = ws_obj["workspace_id"]
        st_back, raw_back = _http_call(base, "/api/workspaces/switch", method="POST", body={"workspace_id": ws_a_id}, headers=auth)
        assert st_back == 200
        assert json.loads(raw_back)["state"]["metrics"]["total_turns"] >= 2

        # 7. Create new workspace folder via API
        new_proj = tmp_path / "brand_new_proj"
        st_cr, raw_cr = _http_call(base, "/api/workspaces/create", method="POST", body={"path": str(new_proj)}, headers=auth)
        assert st_cr == 200 and new_proj.is_dir()
        assert json.loads(raw_cr)["workspace"]["name"] == "brand_new_proj"

        # 8. Median API latencies < 15ms
        for endpoint in ("/api/workspaces", "/api/permissions"):
            samples: list[float] = []
            for _ in range(9):
                t0 = time.perf_counter()
                s, _ = _http_call(base, endpoint)
                assert s == 200
                samples.append((time.perf_counter() - t0) * 1000.0)
            samples.sort()
            assert samples[len(samples) // 2] < 15.0, f"{endpoint} median {samples[len(samples)//2]:.2f}ms >= 15ms"
    finally:
        server.shutdown()
        server.server_close()
        th.join(timeout=3)


def test_m2_cold_adversary_regressions_grep_ask_all_trust_sandbox_parent_and_mcp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Permanent regression suite for every M2 cold-adversary backend catch (#138 #1..#6)."""
    from unittest import mock

    ws = tmp_path / "ws_sec"
    ws.mkdir()
    (ws / "clean.py").write_text("VALUE = 123\n", encoding="utf-8")
    (ws / ".env").write_text("API_SECRET=super_secret_env_999\n", encoding="utf-8")
    (ws / "secrets.json").write_text('{"k": "super_secret_json_888"}\n', encoding="utf-8")
    (ws / "budget_ledger.json").write_text('{"spent": "super_secret_ledger_777"}\n', encoding="utf-8")
    (ws / ".stratum").mkdir()
    (ws / ".stratum" / "permissions.json").write_text('{"deny_patterns": ["super_secret_pol_666"]}\n', encoding="utf-8")
    outside_f = tmp_path / "outside_escape.txt"
    outside_f.write_text("super_secret_symlink_555\n", encoding="utf-8")
    (ws / "escape.txt").symlink_to(outside_f)

    # #1: list_files() & grep() block .env, secrets.json, budget_ledger.json, .stratum/, and escaping symlinks
    wt = WorkspaceTools(ws, enable_os_sandbox=False)
    listed = wt.list_files(".")
    assert "clean.py" in listed
    for forbidden in (".env", "secrets.json", "budget_ledger.json", ".stratum", "escape.txt"):
        assert forbidden not in listed
    grepped = wt.grep("super_secret|VALUE", ".")
    assert "VALUE = 123" in grepped
    for leaked in ("super_secret_env_999", "super_secret_json_888", "super_secret_ledger_777", "super_secret_pol_666", "super_secret_symlink_555"):
        assert leaked not in grepped

    # #2: ask_all preset blocks cached SessionPermissionStore bypass AND requires approval for run_tests + python -m pytest deny
    store = PermissionPolicyStore(tmp_path / "cfg_ask", persist=True)
    store.set_preset("ask_all")
    eff_ask = store.evaluate(ws)
    prompts_seen: list[str] = []
    gate = ApprovalGate(interactive_prompt_fn=lambda req: (prompts_seen.append(req.tool) or ApprovalDecision(decision="deny", note="Ask-all denied")))
    gate.permissions.add_pattern("touch *")
    wt_ask = WorkspaceTools(ws, approval_gate=gate, permission_policy=eff_ask, enable_os_sandbox=False)
    out_c, err_c = wt_ask.run_command("touch should_prompt.txt")
    assert err_c and "APPROVAL_DENIED_BY_USER" in out_c
    assert "run_command" in prompts_seen
    out_t, ok_t = wt_ask.run_tests(paths=["clean.py"])
    assert not ok_t and "APPROVAL_DENIED_BY_USER" in out_t
    assert "run_tests" in prompts_seen
    store.add_global_rule(effect="deny", pattern="python -m pytest *")
    wt_deny_py = WorkspaceTools(ws, permission_policy=store.evaluate(ws), enable_os_sandbox=False)
    out_dp, ok_dp = wt_deny_py.run_tests(paths=["clean.py"])
    assert not ok_dp and "BLOCKED_BY_POLICY" in out_dp

    # #3: Trusted project cannot silently downgrade later stricter global preset + empty SHA rejected
    ws_tr = tmp_path / "ws_trust"
    ws_tr.mkdir()
    (ws_tr / ".stratum").mkdir()
    (ws_tr / ".stratum" / "permissions.json").write_text(
        json.dumps({"preset": "smart_guard", "allow_patterns": ["ruff check *"]}), encoding="utf-8",
    )
    st_tr = PermissionPolicyStore(tmp_path / "cfg_trust", persist=True)
    eff1 = st_tr.evaluate(ws_tr)
    assert eff1.pending_project_trust is not None
    sha1 = eff1.pending_project_trust["policy_sha256"]
    with pytest.raises(ValueError):
        st_tr.record_project_trust(ws_tr, decision="trust", policy_sha256="")
    st_tr.record_project_trust(ws_tr, decision="trust", policy_sha256=sha1)
    assert st_tr.evaluate(ws_tr).project_trusted is True
    # Now tighten global preset to read_only -> project MUST NOT downgrade read_only back to smart_guard!
    st_tr.set_preset("read_only")
    eff_ro = st_tr.evaluate(ws_tr)
    assert eff_ro.preset == "read_only" and eff_ro.force_readonly is True
    assert eff_ro.global_preset == "read_only"
    assert eff_ro.project_trusted is False
    assert eff_ro.to_public_dict(sandbox_mode="app_only", sandbox_label="App-layer jail")["global_preset"] == "read_only"

    # #4: Sandbox protects rw mount .git/.stratum, custom --state-dir, and passes TMPDIR=/tmp to bwrap
    rw_mnt = tmp_path / "rw_mount"
    (rw_mnt / ".git").mkdir(parents=True)
    (rw_mnt / ".stratum").mkdir(parents=True)
    custom_state = tmp_path / "custom_state_dir"
    custom_state.mkdir()
    mnt = ExtraMount(alias="rwlib", path=rw_mnt, mode="rw")
    sb_prof = build_seatbelt_profile(
        workspace_root=ws, tmpdir=tmp_path / "t", extra_mounts=(mnt,), extra_hard_blocks=(custom_state,),
    )
    assert f'(deny file-write* (subpath "{os.path.realpath(str(rw_mnt / ".git"))}"))' in sb_prof
    assert f'(deny file-write* (subpath "{os.path.realpath(str(rw_mnt / ".stratum"))}"))' in sb_prof
    assert f'(deny file-read* (subpath "{os.path.realpath(str(custom_state))}"))' in sb_prof
    bwrap_argv = build_bwrap_argv(
        ["echo", "hi"], workspace_root=ws, cwd=ws, tmpdir=tmp_path / "t", extra_mounts=(mnt,), extra_hard_blocks=(custom_state,),
    )
    assert os.path.realpath(str(rw_mnt / ".git")) in bwrap_argv
    assert os.path.realpath(str(custom_state)) in bwrap_argv
    captured_env: dict[str, str] = {}
    def _fake_bwrap_run(argv: Any, **kwargs: Any) -> Any:
        captured_env.update(kwargs.get("env") or {})
        return mock.Mock(returncode=0, stdout="ok", stderr="")
    monkeypatch.setattr("stratum.sandbox.shutil.which", lambda cmd: "/usr/bin/bwrap" if cmd == "bwrap" else None)
    with mock.patch("stratum.sandbox.run_managed_subprocess", side_effect=_fake_bwrap_run):
        _p, m_used = run_sandboxed_subprocess(["echo", "hi"], workspace_root=ws, cwd=ws, env={"PATH": "/usr/bin"}, timeout_s=5, force_mode="os_bwrap")
    assert m_used == "os_bwrap" and captured_env["TMPDIR"] == "/tmp"

    # #5: Parent-dir mount bypass for ~/.config / protected_dirs blocked
    parent_cfg = tmp_path / "parent_cfg"
    inner_cfg = parent_cfg / "stratum"
    inner_cfg.mkdir(parents=True)
    blocked_parent, _ = is_hard_blocked_path(parent_cfg, extra_protected=(inner_cfg,), check_workspace_root=True)
    assert blocked_parent is True
    blocked_home_cfg, _ = is_hard_blocked_path(Path.home() / ".config", check_workspace_root=True)
    assert blocked_home_cfg is True

    # #6: close_all_mcp closes inactive cached workspace MCP registries too
    ws1 = tmp_path / "mcp_ws1"
    ws2 = tmp_path / "mcp_ws2"
    ws1.mkdir()
    ws2.mkdir()
    rt_mcp = HarnessServerState(workspace_root=ws1, state_dir=tmp_path / "m_st1", config_dir=tmp_path / "m_cfg")
    reg1 = rt_mcp.mcp_registry
    rt_mcp.switch_workspace(path=str(ws2))
    reg2 = rt_mcp.mcp_registry
    assert reg1 is not reg2
    closed_ids: list[int] = []
    monkeypatch.setattr(reg1, "close_all", lambda: closed_ids.append(id(reg1)))
    monkeypatch.setattr(reg2, "close_all", lambda: closed_ids.append(id(reg2)))
    rt_mcp.close_all_mcp()
    assert id(reg1) in closed_ids and id(reg2) in closed_ids

    # #7 (#142): macOS TCC PermissionError on os.stat(hb) never crashes Seatbelt or bwrap builders
    tcc_dir = tmp_path / "tcc_protected"
    tcc_dir.mkdir()
    real_stat = os.stat
    def _tcc_stat(p: Any, *args: Any, **kwargs: Any) -> Any:
        if "tcc_protected" in str(p):
            raise PermissionError(1, "Operation not permitted", str(p))
        return real_stat(p, *args, **kwargs)
    monkeypatch.setattr("stratum.sandbox.os.stat", _tcc_stat)
    prof_tcc = build_seatbelt_profile(workspace_root=ws, tmpdir=tmp_path / "t", extra_hard_blocks=(tcc_dir,))
    assert f'(deny file-read* (subpath "{os.path.realpath(str(tcc_dir))}"))' in prof_tcc
    bwrap_tcc = build_bwrap_argv(["echo", "ok"], workspace_root=ws, cwd=ws, tmpdir=tmp_path / "t", extra_hard_blocks=(tcc_dir,))
    assert bwrap_tcc[0] == "bwrap"

