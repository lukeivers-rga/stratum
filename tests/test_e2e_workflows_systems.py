"""Real-browser headless Chromium E2E tests for Systems Workflows WF-04, WF-05, WF-06, WF-08, and WF-10.

Every workflow drives the live HTML/CSS/JS UI against the real `HarnessHTTPServer` + SSE endpoints
at $0.00 LLM API spend, asserting zero JS console errors, zero uncaught page exceptions, zero
unexpected HTTP >= 400 responses, real visible DOM interactions, and real disk/SQLite persistence.
"""
from __future__ import annotations

import http.client
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e2e_browser import (  # noqa: E402
    E2EHarnessServer,
    HeadlessBrowser,
    ScriptedE2EBackend,
    ScriptedTurn,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _mcp_post(port: int, token: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    body = json.dumps(payload).encode("utf-8")
    headers = {
        "Host": f"127.0.0.1:{port}",
        "Content-Type": "application/json",
        "X-Stratum-Session-Token": token,
    }
    conn.request("POST", "/mcp", body=body, headers=headers)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8", errors="replace")
    conn.close()
    return resp.status, (json.loads(raw) if raw.strip() else {})


def test_wf04_multi_workspace_switcher_create_terrain_and_scoped_mounts(tmp_path: Path) -> None:
    """WF-04: Create/switch workspace in UI, verify .gitignore terrain + thread isolation + extra mount vs hard-block."""
    ws_a = tmp_path / "project_alpha"
    ws_a.mkdir()
    (ws_a / "alpha.py").write_text("ALPHA_CONST = 42\n", encoding="utf-8")
    (ws_a / ".env").write_text("SECRET_TOKEN=top_secret_alpha\n", encoding="utf-8")

    ws_b_path = tmp_path / "project_beta"
    mount_dir = tmp_path / "shared_docs"
    mount_dir.mkdir()
    (mount_dir / "handbook.md").write_text("# Shared Handbook\nRelease train runs every Tuesday.\n", encoding="utf-8")

    turn_stage = {"step": 0}

    def _handler(call: dict[str, Any]) -> ScriptedTurn:
        last_u = call["user_prompt"]
        last_tr = call["last_tool_result"]
        if "Alpha baseline" in last_u:
            return ScriptedTurn(reply="Alpha baseline saved for project_alpha.")
        if "Inspect mounted handbook" in last_u:
            if turn_stage["step"] == 0:
                turn_stage["step"] = 1
                return ScriptedTurn(tool_calls=[
                    {"id": "fc_mnt_ok", "name": "read_file", "arguments": {"path": "@mount/docs/handbook.md"}},
                    {"id": "fc_blk_env", "name": "read_file", "arguments": {"path": "../project_alpha/.env"}},
                ])
            trs = call.get("tool_results") or []
            mnt_ok = any(tr["name"] == "read_file" and (not tr["is_error"]) and "Release train runs every Tuesday" in tr["text"] for tr in trs)
            env_blk = any(tr["name"] == "read_file" and tr["is_error"] and "top_secret_alpha" not in tr["text"] for tr in trs)
            return ScriptedTurn(
                reply=f"Mounted read ok={mnt_ok}. Hard-block verified: {env_blk}."
            )
        return ScriptedTurn(reply="Acknowledged.")

    backend = ScriptedE2EBackend(_handler)
    with E2EHarnessServer(tmp_path, workspace_root=ws_a, backend=backend) as srv, HeadlessBrowser() as page:
        page.goto(srv.url)
        assert page.text_content("#workspace-pill-label").strip() == "project_alpha"

        # 1. Establish thread state in project_alpha
        page.send_chat("Alpha baseline check")
        page.wait_for_text("#chat-inner", "Alpha baseline saved for project_alpha.")

        # 2. Create and switch to project_beta via real UI workspace switcher
        page.click("#workspace-pill")
        page.wait_for_selector("#workspace-switcher-popover")
        page.type_text("#workspace-path-input", str(ws_b_path))
        page.click("#btn-workspace-create")
        page.wait_for_text("#workspace-pill-label", "project_beta")
        assert ws_b_path.is_dir()
        # Thread isolation: project_beta timeline must NOT contain project_alpha messages
        assert "Alpha baseline saved for project_alpha." not in page.text_content("#chat-inner")

        # 3. Populate project_beta with .gitignore + ignored dir and verify terrain respects .gitignore
        (ws_b_path / ".gitignore").write_text("ignored_build/\n", encoding="utf-8")
        (ws_b_path / "beta_core.py").write_text("def beta_fn():\n    return 1\n", encoding="utf-8")
        (ws_b_path / "ignored_build").mkdir()
        (ws_b_path / "ignored_build" / "noise.py").write_text("NOISE = 1\n", encoding="utf-8")

        page.open_inspect_tab("tools")
        page.click("#btn-run-terrain")
        page.wait_for_text("#terrain-markdown-viewer", "beta_core.py")
        terrain_md = page.text_content("#terrain-markdown-viewer")
        assert "beta_core.py" in terrain_md
        assert "ignored_build" not in terrain_md

        # 4. Add scoped read-only extra mount via UI and verify mounted read works while escape/.env is denied
        page.click("#add-mount-details > summary")
        page.type_text("#mount-path-input", str(mount_dir))
        page.select_option("#mount-mode-select", "ro")
        page.type_text("#mount-alias-input", "docs")
        page.click("#btn-add-mount")
        page.wait_for_text("#folio-mounts-list", "docs")

        page.send_chat("Inspect mounted handbook and check boundary")
        page.wait_for_text("#chat-inner", "Mounted read ok=True. Hard-block verified: True.")

        # 5. Switch back to project_alpha via recent workspace list and verify isolated history restores
        page.click("#workspace-pill")
        page.wait_for_selector("#workspace-switcher-popover")
        page.click("#workspace-recent-list [data-switch-workspace-id]:not([disabled])")
        page.wait_for_text("#workspace-pill-label", "project_alpha")
        page.wait_for_text("#chat-inner", "Alpha baseline saved for project_alpha.")

        page.assert_clean()


def test_wf05_permissions_sandbox_approval_gate_and_plan_only_mode(tmp_path: Path) -> None:
    """WF-05: Plan-only blocks writes + pins cache key; ask_all live Approval Card Deny + Approve + macOS Seatbelt refusal."""
    ws = tmp_path / "sandbox_ws"
    ws.mkdir()
    app_py = ws / "app.py"
    app_py.write_text("VALUE = 1\n", encoding="utf-8")

    cfg_dir = tmp_path / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    outside_secret = cfg_dir / "secret_canary.txt"
    outside_secret.write_text("OUTSIDE_CANARY_9911\n", encoding="utf-8")
    probe_py = ws / "probe_outside.py"
    probe_py.write_text(
        f"from pathlib import Path\nprint(Path({str(outside_secret)!r}).read_text())\n",
        encoding="utf-8",
    )

    phase = {"n": 0}
    sandbox_out: list[str] = []

    def _handler(call: dict[str, Any]) -> ScriptedTurn:
        last_u = call["user_prompt"]
        last_tr = call["last_tool_result"]
        if "Plan check" in last_u:
            if phase["n"] == 0:
                phase["n"] = 1
                return ScriptedTurn(tool_calls=[
                    {"id": "fc_plan_r", "name": "read_file", "arguments": {"path": "app.py"}},
                    {"id": "fc_plan_w", "name": "write_file", "arguments": {"path": "app.py", "content": "VALUE = 999\n", "overwrite": True}},
                ])
            trs = call.get("tool_results") or []
            read_ok = any(tr["name"] == "read_file" and (not tr["is_error"]) and "VALUE = 1" in tr["text"] for tr in trs)
            write_blk = any(tr["name"] == "write_file" and tr["is_error"] and "disabled" in tr["text"].lower() for tr in trs)
            return ScriptedTurn(reply=f"Plan read ok={read_ok}; write blocked={write_blk}.")
        if "Gated deny test" in last_u:
            if phase["n"] == 1:
                phase["n"] = 2
                return ScriptedTurn(tool_calls=[
                    {"id": "fc_deny_w", "name": "write_file", "arguments": {"path": "app.py", "content": "VALUE = 777\n", "overwrite": True}},
                ])
            return ScriptedTurn(reply=f"Write denied cleanly: {last_tr[:140]}")
        if "Run probe_outside.py" in last_u:
            if phase["n"] == 2:
                phase["n"] = 3
                return ScriptedTurn(tool_calls=[
                    {"id": "fc_sb_cmd", "name": "run_command", "arguments": {"command": f"{sys.executable} probe_outside.py"}},
                ])
            if phase["n"] == 3:
                sandbox_out.append(last_tr)
                phase["n"] = 4
                return ScriptedTurn(tool_calls=[
                    {"id": "fc_ok_w", "name": "write_file", "arguments": {"path": "app.py", "content": "VALUE = 2\n", "overwrite": True}},
                ])
            leaked = any("OUTSIDE_CANARY_9911" in x for x in sandbox_out)
            return ScriptedTurn(reply=f"Approved write completed; outside canary leaked={leaked}.")
        return ScriptedTurn(reply="Done.")

    backend = ScriptedE2EBackend(_handler)
    with E2EHarnessServer(tmp_path, workspace_root=ws, backend=backend) as srv, HeadlessBrowser() as page:
        page.goto(srv.url)
        assert srv.runtime is not None
        snap_before = srv.runtime.prefix_cache.terrain_snapshot_id

        # 1. Toggle Plan-only ON via UI button
        page.click("#btn-plan-toggle")
        assert page.get_attribute("#btn-plan-toggle", "aria-pressed") == "true"

        page.send_chat("Plan check on app.py")
        page.wait_for_text("#chat-inner", "Plan read ok=True; write blocked=True.")
        assert app_py.read_text(encoding="utf-8") == "VALUE = 1\n"
        assert srv.runtime.prefix_cache.terrain_snapshot_id == snap_before

        # 2. Switch Plan-only OFF and set policy preset to `ask_all` in Tools inspector
        page.click("#btn-plan-toggle")
        assert page.get_attribute("#btn-plan-toggle", "aria-pressed") == "false"

        page.open_inspect_tab("tools")
        page.wait_for_selector("#sandbox-mode-badge")
        if sys.platform == "darwin":
            assert page.get_attribute("#sandbox-mode-badge", "data-mode") == "os_seatbelt"
        page.click('[data-policy-preset="ask_all"]')
        page.wait_for(
            'document.querySelector(\'[data-policy-preset="ask_all"]\')?.getAttribute("aria-pressed") === "true"',
            desc="ask_all preset active",
        )

        # 3. Trigger gated write -> Review arrival pill -> live Approval Card -> Deny with note
        page.send_chat("Gated deny test on app.py")
        page.wait_for_selector("#arrival-strip [data-review-approval]", timeout_s=10.0)
        page.click("#arrival-strip [data-review-approval]")
        page.wait_for_selector('#gate-card-host [data-ap-decision="deny"]', timeout_s=10.0)
        page.type_text("#approval-deny-note", "Hold off on modifying app.py")
        page.click('#gate-card-host [data-ap-decision="deny"]')
        page.wait_for_text("#chat-inner", "Write denied cleanly:")
        assert "Hold off on modifying app.py" in page.text_content("#chat-inner")
        assert app_py.read_text(encoding="utf-8") == "VALUE = 1\n"

        # 4. Trigger gated shell (outside read refused by OS sandbox) + gated write (approved!)
        page.send_chat("Run probe_outside.py and update app.py")
        # First approval card: run_command executing probe_outside.py
        page.wait_for_selector("#arrival-strip [data-review-approval]", timeout_s=10.0)
        page.click("#arrival-strip [data-review-approval]")
        page.wait_for_selector('#gate-card-host [data-ap-decision="allow_once"]', timeout_s=10.0)
        page.click('#gate-card-host [data-ap-decision="allow_once"]')
        # Wait for second approval pill & card: write_file updating app.py
        page.wait_for(
            '(() => { const el = document.querySelector("#arrival-strip"); return el && (el.innerText || "").includes("app.py"); })()',
            timeout_s=10.0,
            desc="second approval pill for write_file",
        )
        page.click("#arrival-strip [data-review-approval]")
        page.wait_for_selector('#gate-card-host [data-ap-decision="allow_once"]', timeout_s=10.0)
        page.click('#gate-card-host [data-ap-decision="allow_once"]')
        page.wait_for_text("#chat-inner", "Approved write completed; outside canary leaked=False.")
        assert app_py.read_text(encoding="utf-8") == "VALUE = 2\n"
        # Verify OS sandbox actually ran and refused reading outside_secret
        assert sandbox_out and "OUTSIDE_CANARY_9911" not in sandbox_out[0]
        if sys.platform == "darwin":
            assert "PermissionError" in sandbox_out[0] or "Operation not permitted" in sandbox_out[0] or "EXIT_CODE: 1" in sandbox_out[0]

        page.assert_clean()


def test_wf06_code_edit_turn_diff_rollback_and_safe_git_flow(tmp_path: Path) -> None:
    """WF-06: Agent edits file -> UI Turn Diff viewer -> 1-click Rollback restores exact bytes -> UI Git branch + commit."""
    ws = tmp_path / "git_ws"
    ws.mkdir()
    hello_py = ws / "hello.py"
    original_bytes = b'def greet() -> str:\n    return "v1_original"\n'
    hello_py.write_bytes(original_bytes)
    _run_git(ws, "init", "-b", "main")
    _run_git(ws, "config", "user.name", "E2E Tester")
    _run_git(ws, "config", "user.email", "e2e@example.com")
    _run_git(ws, "add", "hello.py")
    _run_git(ws, "commit", "-m", "Initial commit")

    step = {"n": 0}

    def _handler(call: dict[str, Any]) -> ScriptedTurn:
        last_u = call["user_prompt"]
        if "Update hello.py to v2" in last_u:
            if step["n"] == 0:
                step["n"] = 1
                return ScriptedTurn(tool_calls=[{
                    "id": "fc_edit_v2",
                    "name": "edit_file",
                    "arguments": {
                        "path": "hello.py",
                        "target": 'return "v1_original"',
                        "replacement": 'return "v2_edited"',
                    },
                }])
            return ScriptedTurn(reply="Updated hello.py to v2_edited.")
        if "Update hello.py to v3" in last_u:
            if step["n"] == 1:
                step["n"] = 2
                return ScriptedTurn(tool_calls=[{
                    "id": "fc_edit_v3",
                    "name": "edit_file",
                    "arguments": {
                        "path": "hello.py",
                        "target": 'return "v1_original"',
                        "replacement": 'return "v3_for_commit"',
                    },
                }])
            return ScriptedTurn(reply="Updated hello.py to v3_for_commit.")
        return ScriptedTurn(reply="Done.")

    backend = ScriptedE2EBackend(_handler)
    with E2EHarnessServer(tmp_path, workspace_root=ws, backend=backend) as srv, HeadlessBrowser() as page:
        page.goto(srv.url)

        # 1. Agent edits hello.py -> inspect unified diff in UI -> 1-click Rollback
        page.send_chat("Update hello.py to v2")
        page.wait_for_text("#chat-inner", "Updated hello.py to v2_edited.")
        assert b"v2_edited" in hello_py.read_bytes()

        page.click("[data-view-turn-diff]")
        page.wait_for_selector("#diff-pane")
        page.wait_for_text("#diff-body", "v2_edited")
        diff_txt = page.text_content("#diff-body")
        assert "v1_original" in diff_txt and "v2_edited" in diff_txt

        page.click("[data-undo-turn-file]")
        page.wait_for_text("#diff-file-bar", "(undone)")
        assert hello_py.read_bytes() == original_bytes

        # 2. Second edit -> exercise safe human-triggered Git branch + explicit-checkbox commit in UI
        page.send_chat("Update hello.py to v3")
        page.wait_for_text("#chat-inner", "Updated hello.py to v3_for_commit.")
        assert b"v3_for_commit" in hello_py.read_bytes()

        page.open_inspect_tab("tools")
        page.click("#btn-refresh-git")
        page.wait_for_text("#git-files-list", "hello.py")

        # Create & switch branch via UI
        page.click("#git-branch-details > summary")
        page.type_text("#git-branch-input", "feat/e2e-flow")
        page.click("#chk-git-branch-create")
        page.click("#btn-git-branch")
        page.wait_for_text("#git-status-badge", "feat/e2e-flow")
        assert _run_git(ws, "rev-parse", "--abbrev-ref", "HEAD") == "feat/e2e-flow"

        # Commit selected file via UI checkbox + message
        page.click('#git-files-list [data-git-select-path="hello.py"]')
        page.click("#git-commit-details > summary")
        page.type_text("#git-commit-msg", "E2E safe commit from UI")
        page.click("#btn-git-commit")
        page.wait_for_text("#git-commit-status", "Committed")
        assert _run_git(ws, "log", "-1", "--pretty=%s") == "E2E safe commit from UI"

        # Post-commit full page reload verifies clean git state and persisted turns survive reload
        page.reload()
        page.wait_for_text("#chat-inner", "Updated hello.py to v3_for_commit.")
        page.open_inspect_tab("tools")
        page.click("#btn-refresh-git")
        page.wait_for_text("#git-status-badge", "feat/e2e-flow")
        page.wait_for(
            '!(document.querySelector("#git-files-list")?.innerText || "").includes("hello.py")',
            timeout_s=10.0,
            desc="clean git working tree after reload",
        )

        page.assert_clean()


def test_wf08_ideal_memory_stack_notes_forget_redact_and_off_the_record(tmp_path: Path) -> None:
    """WF-08: Attach file via UI -> read_artifact_range -> supersede -> Thread B Memory UI -> Hard-Redact -> Off the record."""
    ws = tmp_path / "mem_ws"
    ws.mkdir()
    (ws / "sla_policy.md").write_text(
        "# SLA Policy\n"
        "Effective Date: 2026-02-01\n"
        "## Section 1 Response\n"
        "Max response time is 15 minutes. Penalty cap is $75,000.\n",
        encoding="utf-8",
    )

    state_ref: dict[str, Any] = {"called_range": False}

    def _handler(call: dict[str, Any]) -> ScriptedTurn:
        last_u = call["user_prompt"]
        last_tr = call["last_tool_result"]
        if "Check the attached SLA" in last_u:
            if not state_ref["called_range"]:
                state_ref["called_range"] = True
                # Extract note_id from seed steps in input_steps
                blob = json.dumps(call["input_steps"])
                import re
                m = re.search(r"sn_[a-f0-9]{12}", blob)
                assert m is not None, f"Attached Stack-Note ID missing from prompt: {blob[:400]}"
                return ScriptedTurn(tool_calls=[{
                    "id": "fc_read_art",
                    "name": "read_artifact_range",
                    "arguments": {"note_id": m.group(0), "start_line": 1, "end_line": 10},
                }])
            return ScriptedTurn(reply=f"SLA verified: 15 minutes and $75,000 (cited={('15 minutes' in last_tr and '$75,000' in last_tr)}).")
        if "ObsidianSecret888" in last_u:
            return ScriptedTurn(reply="Off-the-record reply acknowledged privately.")
        return ScriptedTurn(reply="Recorded.")

    backend = ScriptedE2EBackend(_handler)
    with E2EHarnessServer(tmp_path, workspace_root=ws, backend=backend) as srv, HeadlessBrowser() as page:
        page.goto(srv.url)
        assert srv.runtime is not None

        # 1. Attach workspace file via UI `+ Attach` popover
        page.click("#btn-attach-toggle")
        page.wait_for_selector("#attach-popover")
        page.type_text("#attach-path-input", "sla_policy.md")
        page.click("#btn-attach-submit")
        page.wait_for_text("#composer-attachments", "SLA Policy")

        # 2. Send turn -> agent calls read_artifact_range and returns cited lines
        page.send_chat("Check the attached SLA policy limits")
        page.wait_for_text("#chat-inner", "SLA verified: 15 minutes and $75,000 (cited=True).")

        # 3. Establish fact + commitment, then casually supersede DB in Thread A
        page.send_chat("Our primary database is Postgres 16. I need to file the SOC2 report by 2026-12-15.")
        page.wait_for(
            'document.querySelectorAll(".msg-assistant").length >= 2',
            timeout_s=10.0,
            desc="second assistant message",
        )
        page.send_chat("By the way, we moved off Postgres 16 to DuckDB for analytics.")
        page.wait_for(
            'document.querySelectorAll(".msg-assistant").length >= 3',
            timeout_s=10.0,
            desc="third assistant message",
        )

        # 4. Create & switch to Thread B via UI switcher -> open Inspect -> Memory
        page.click("#btn-thread-switcher")
        page.wait_for_selector("#thread-switcher-popover")
        page.type_text("#thread-new-input", "Thread B")
        page.click("#btn-new-thread")
        page.wait_for_text("#btn-thread-switcher", "Thread B")

        page.open_inspect_tab("memory")
        page.wait_for_text("#folio-files-list", "SLA Policy")
        page.wait_for_text("#folio-facts-list", "DuckDB")
        page.wait_for_text("#folio-open-loops-list", "SOC2 report")

        # Inspect bi-temporal history drawer (shows superseded Postgres 16 -> active DuckDB)
        page.click("#folio-facts-list [data-toggle-memory-history]")
        page.wait_for_text("#folio-facts-list", "Postgres 16")

        # 5. Click Forget -> Hard Redact on DuckDB fact and verify removal from UI + memory.sqlite
        page.click("#folio-facts-list [data-open-forget]")
        page.click('#folio-facts-list [data-confirm-forget="hard_redact"]')
        page.wait_for(
            '!(document.querySelector("#folio-facts-list")?.innerText || "").includes("DuckDB")',
            timeout_s=10.0,
            desc="DuckDB removed from Memory UI",
        )
        db_hits = srv.runtime.memory_store.ro_conn().execute(
            "SELECT COUNT(*) FROM memory_items WHERE text LIKE '%DuckDB%'"
        ).fetchone()[0]
        assert db_hits == 0
        fts_hits = srv.runtime.memory_store.ro_conn().execute(
            "SELECT COUNT(*) FROM memory_fts WHERE body LIKE '%DuckDB%'"
        ).fetchone()[0]
        assert fts_hits == 0
        assert srv.runtime.search_workspace("DuckDB")["total"] == 0
        main_eng = srv.runtime.thread_store.get_engine("main")
        events_txt = (main_eng.state_dir / "events.jsonl").read_text(encoding="utf-8")
        assert "DuckDB" not in events_txt and "[Redacted by user]" in events_txt

        # Switch briefly to Main thread in UI to confirm transcript displays [Redacted by user], then return to Thread B
        page.click("#btn-thread-switcher")
        page.wait_for_selector("#thread-switcher-popover")
        page.click('#thread-switcher-popover [data-select-thread="main"]')
        page.wait_for_text("#chat-inner", "[Redacted by user]")
        assert "DuckDB" not in page.text_content("#chat-inner")

        # 6. Toggle `Off the record` ON -> verify `+ Attach` is disabled + zero trace in memory.sqlite or transcript after reload
        page.click("#btn-ephemeral-toggle")
        assert page.get_attribute("#btn-ephemeral-toggle", "aria-pressed") == "true"
        assert page.eval_js('Boolean(document.querySelector("#btn-attach-toggle")?.disabled)') is True

        page.send_chat("Off the record private note ObsidianSecret888")
        page.wait_for_text("#chat-inner", "Off-the-record reply acknowledged privately.")
        mem_secret = srv.runtime.memory_store.ro_conn().execute(
            "SELECT COUNT(*) FROM memory_items WHERE text LIKE '%ObsidianSecret888%'"
        ).fetchone()[0]
        assert mem_secret == 0
        assert srv.runtime.search_workspace("ObsidianSecret888")["total"] == 0

        page.reload()
        assert "ObsidianSecret888" not in page.text_content("#chat-inner")
        page.assert_clean()


def test_wf10_headless_ctl_cli_and_mcp_roundtrip_alongside_live_browser(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """WF-10: Live browser + `stratum ctl` CLI + JSON-RPC `POST /mcp` round-trip against the same server."""
    state_base = tmp_path / "state_base"
    monkeypatch.setenv("STRATUM_STATE_DIR", str(state_base))

    backend = ScriptedE2EBackend(lambda call: ScriptedTurn(reply=f"Echo: {call['last_user'][:60]}"))
    with E2EHarnessServer(tmp_path, backend=backend) as srv, HeadlessBrowser() as page:
        assert srv.runtime is not None
        page.goto(srv.url)

        # 1. Run real `python -m stratum ctl` subprocesses against the live server
        env = dict(os.environ)
        env["STRATUM_STATE_DIR"] = str(state_base)
        st_proc = subprocess.run(
            [sys.executable, "-m", "stratum", "ctl", "--url", srv.url, "status"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert st_proc.returncode == 0, f"ctl status failed: {st_proc.stderr} {st_proc.stdout}"

        chat_proc = subprocess.run(
            [sys.executable, "-m", "stratum", "ctl", "--url", srv.url, "chat", "CLI ping from WF-10"],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert chat_proc.returncode == 0, f"ctl chat failed: {chat_proc.stderr} {chat_proc.stdout}"
        assert "CLI ping from WF-10" in chat_proc.stdout

        # 2. Run real JSON-RPC POST /mcp initialize -> tools/list -> tools/call against the same server
        tok = srv.runtime.session_token
        code_init, res_init = _mcp_post(srv.port, tok, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2026-07-28", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1.0"}},
        })
        assert code_init == 200 and "result" in res_init

        code_list, res_list = _mcp_post(srv.port, tok, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert code_list == 200
        tool_names = {t["name"] for t in res_list["result"]["tools"]}
        assert {"harness_state", "harness_send_turn"}.issubset(tool_names)

        code_st, res_st = _mcp_post(srv.port, tok, {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "harness_state", "arguments": {}},
        })
        assert code_st == 200 and not res_st["result"].get("isError", False)

        code_ter, res_ter = _mcp_post(srv.port, tok, {
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "harness_terrain", "arguments": {}},
        })
        assert code_ter == 200 and not res_ter["result"].get("isError", False)

        code_send, res_send = _mcp_post(srv.port, tok, {
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {"name": "harness_send_turn", "arguments": {"message": "MCP ping from WF-10"}},
        })
        assert code_send == 200 and not res_send["result"].get("isError", False)

        # 3. Refresh live browser and confirm BOTH CLI and MCP turns appear cleanly with zero errors
        page.reload()
        page.wait_for_text("#chat-inner", "CLI ping from WF-10")
        page.wait_for_text("#chat-inner", "MCP ping from WF-10")
        page.assert_clean()


def test_wf12_product_alignment_daily_driver_observer_markdown_preview_and_responsive(tmp_path: Path) -> None:
    """WF-12: P1-P5 + #268 E2E: multiline/draft persistence (0 localStorage), file picker, composer Stop, Reuse,
    live MCP observer (/api/events), durable workstream/preview reload, Markdown+math, in-app .md Folio Preview,
    inline Preference Edit, persisted theme, and <=640px responsive mobile drawer exclusivity.
    """
    ws = tmp_path / "daily_ws"
    ws.mkdir()
    (ws / "notes.md").write_text("# Workspace Notes\nBaseline checklist.\n", encoding="utf-8")

    slow_started = threading.Event()
    slow_release = threading.Event()
    report_md = (
        "# Architecture Report\n\n"
        "###### Deep Detail Heading\n\n"
        "- Parent item\n"
        "  - Nested child item\n"
        "- [x] Shipped observer bus\n"
        "- [ ] Optional polish\n\n"
        "Cost is $5 and $20 with formula $x^2 + y_1$ inline.\n\n"
        "$$\\frac{a+b}{c}$$\n"
    )
    report_step = {"n": 0}

    def _handler(call: dict[str, Any]) -> ScriptedTurn:
        up = call["user_prompt"]
        if "Slow cancellable job" in up:
            return ScriptedTurn(
                on_start=lambda _c: slow_started.set(),
                wait_event=slow_release,
                reply="Slow job completed.",
            )
        if "Generate report.md" in up:
            if report_step["n"] == 0:
                report_step["n"] = 1
                return ScriptedTurn(
                    thought="Planning report.md structure before writing.",
                    tool_calls=[{
                        "id": "fc_write_rep",
                        "name": "write_file",
                        "arguments": {"path": "report.md", "content": report_md, "overwrite": True},
                    }],
                )
            return ScriptedTurn(
                thought="Verified report.md written cleanly.",
                reply=report_md,
            )
        if "MCP live observer ping" in up:
            return ScriptedTurn(reply="MCP observer reply delivered live.")
        return ScriptedTurn(reply=f"Ack: {up[:80]}")

    backend = ScriptedE2EBackend(_handler)
    with E2EHarnessServer(tmp_path, workspace_root=ws, backend=backend) as srv, HeadlessBrowser() as page:
        page.goto(srv.url)
        assert srv.runtime is not None

        # P1: Draft persistence via PUT /api/ui-state across reload with ZERO web storage
        page.type_text("#prompt-input", "Line 1 draft\nLine 2 draft")
        ui_state_file = srv.runtime.state_dir / "ui_state.json"
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if ui_state_file.is_file() and "Line 2 draft" in ui_state_file.read_text(encoding="utf-8"):
                break
            time.sleep(0.05)
        assert ui_state_file.is_file() and "Line 2 draft" in ui_state_file.read_text(encoding="utf-8")
        page.reload()
        assert "Line 2 draft" in str(page.eval_js('document.querySelector("#prompt-input").value'))
        assert page.eval_js("window.localStorage.length === 0 && window.sessionStorage.length === 0") is True

        # P1: Workspace file picker inside + Attach popover
        page.click("#btn-attach-toggle")
        page.wait_for_selector("#attach-popover", visible=True)
        page.wait_for_selector('#attach-file-list [data-pick-attach-file="notes.md"]', visible=True)
        page.click('#attach-file-list [data-pick-attach-file="notes.md"]')
        assert page.eval_js('document.querySelector("#attach-path-input").value') == "notes.md"
        page.press_key("Escape")
        page.wait_for_hidden("#attach-popover")

        # P1: Direct composer Stop button cancels active run cleanly
        page.send_chat("Slow cancellable job")
        assert slow_started.wait(timeout=8.0)
        page.wait_for_selector("#btn-composer-stop", visible=True)
        page.click("#btn-composer-stop")
        slow_release.set()
        page.wait_for_hidden("#btn-composer-stop", timeout_s=10.0)

        # P2 + P3: Tool-calling turn writes report.md with full Markdown + math + currency
        page.send_chat("Generate report.md with math and checklist")
        page.wait_for_text("#chat-inner", "Architecture Report")
        assert page.count("#chat-inner .md-h6") >= 1
        assert page.count("#chat-inner .md-task-item") >= 2
        assert page.count("#chat-inner .md-math-inline") >= 1
        assert page.count("#chat-inner .md-math-block .math-frac") >= 1
        assert "$5 and $20" in page.text_content("#chat-inner")
        assert page.count("#chat-inner [data-copy-turn-msg]") >= 2
        assert page.count("#chat-inner [data-reuse-turn]") >= 1

        # P1: Reuse button loads previous user prompt back into composer
        page.click('#chat-inner [data-reuse-turn]')
        assert str(page.eval_js('document.querySelector("#prompt-input").value')).strip() != ""
        page.type_text("#prompt-input", "")

        # P2: Live observer (/api/events) picks up external MCP turn WITHOUT reloading
        tok = srv.runtime.session_token
        code_send, res_send = _mcp_post(srv.port, tok, {
            "jsonrpc": "2.0", "id": 12, "method": "tools/call",
            "params": {"name": "harness_send_turn", "arguments": {"message": "MCP live observer ping"}},
        })
        assert code_send == 200 and not res_send["result"].get("isError", False)
        page.wait_for_text("#chat-inner", "MCP observer reply delivered live.", timeout_s=10.0)

        # P2: Reload verifies durable workstream_steps (done, zero running, target + reasoning) & previewable_files survive reload
        page.reload()
        page.wait_for_text("#chat-inner", "Architecture Report")
        assert page.count('#chat-inner .workstream-trail .ws-step-tool[data-status="done"]') >= 1
        assert page.count('#chat-inner .workstream-trail .ws-step-tool[data-status="running"]') == 0
        page.click("#chat-inner .workstream-trail > summary")
        page.wait_for_text("#chat-inner .workstream-trail", "report.md")
        has_durable_reason = bool(page.eval_js(
            '(() => { const t = document.querySelector("#chat-inner .thought-disclosure, #chat-inner .workstream-trail .ws-step-reason"); return Boolean(t && /report\\.md/i.test(t.textContent || "")); })()'
        ))
        assert has_durable_reason, "Durable reasoning summary missing after reload on tool-using turn"
        assert page.count('#chat-inner a[data-open-preview-path="report.md"]') >= 1

        # P4 & #268: In-app Folio Preview renders report.md with Rendered <-> Raw toggle
        page.click('#chat-inner a[data-open-preview-path="report.md"]')
        page.wait_for_selector("#preview-pane", visible=True)
        assert page.get_attribute("#right-folio", "data-folio-mode") == "preview"
        page.wait_for_selector("#preview-body .preview-md-doc", visible=True)
        page.click('[data-toggle-preview-raw="true"]')
        page.wait_for_selector("#preview-body .preview-raw-code", visible=True)
        assert "# Architecture Report" in page.text_content("#preview-body .preview-raw-code")

        # P4: Inline Working Preferences Edit persists cleanly
        page.open_inspect_tab("preferences")
        page.type_text("#pref-statement-input", "Prefer concise tables.")
        page.click("#btn-add-pref")
        page.wait_for_text("#folio-prefs-list", "Prefer concise tables.")
        page.click("#folio-prefs-list [data-open-edit-pref]")
        page.wait_for_selector('#folio-prefs-list [data-edit-pref-form]', visible=True)
        page.type_text('#folio-prefs-list [data-edit-pref-form] input[name="statement"]', "Prefer concise numeric tables.")
        page.click('#folio-prefs-list [data-edit-pref-form] button[type="submit"]')
        page.wait_for_text("#folio-prefs-list", "Prefer concise numeric tables.")

        # P5: Theme toggle persists across reload via PUT /api/ui-state
        page.click("#btn-theme-toggle")
        page.wait_for('document.documentElement.dataset.theme === "paper"', desc="switched to paper theme")
        page.reload()
        assert page.eval_js("document.documentElement.dataset.theme") == "paper"
        assert page.text_content("#btn-theme-toggle").strip() == "Dark"

        # P5: Narrow responsive viewport (<= 640px) + mobile sidebar/Inspect mutual exclusivity + Escape
        page._ws.send(
            "Emulation.setDeviceMetricsOverride",
            {"width": 540, "height": 840, "deviceScaleFactor": 1, "mobile": True},
        )
        page.wait_for_selector("#btn-mobile-nav", visible=True)
        overflow_ok = page.eval_js(
            '(() => { const tb = document.querySelector(".topbar"); return tb && tb.scrollWidth <= tb.clientWidth + 2; })()'
        )
        assert overflow_ok is True
        page.click("#btn-mobile-nav")
        assert page.eval_js("document.body.dataset.sidebarMobile") == "open"
        page.click("#btn-inspect")
        page.wait_for('document.body.dataset.folio === "open"', desc="folio opened on narrow viewport")
        assert page.eval_js("document.body.dataset.sidebarMobile") == "closed"
        page.click("#btn-mobile-nav")
        assert page.eval_js("document.body.dataset.sidebarMobile") == "open"
        assert page.eval_js("document.body.dataset.folio") == "closed"
        page.press_key("Escape")
        assert page.eval_js("document.body.dataset.sidebarMobile") == "closed"

        page.assert_clean()


def test_wf13_queue_next_at_mentions_inspectable_chips_large_paste_and_edit_branch(tmp_path: Path) -> None:
    """WF-13: P1/P2/P3/P4 frontend invariants from #281 in real Chromium:
    Queue next + auto-dispatch on idle, inline @ workspace autocomplete, click-to-inspect attachment chips
    with token weight, non-hijacking large-paste choice, Edit & branch, and authenticated export download.
    """
    ws = tmp_path / "p6_fe_ws"
    ws.mkdir()
    (ws / "spec.py").write_text("SPEC_VERSION = 7\n# Workspace file for @ mention test\n", encoding="utf-8")

    slow_started = threading.Event()
    slow_release = threading.Event()

    def _handler(call: dict[str, Any]) -> ScriptedTurn:
        up = call["user_prompt"]
        if "First slow step" in up:
            return ScriptedTurn(
                on_start=lambda _c: slow_started.set(),
                wait_event=slow_release,
                reply="First slow step finished.",
            )
        if "Queued follow-up alpha" in up:
            return ScriptedTurn(reply="Queued follow-up alpha executed cleanly after idle.")
        return ScriptedTurn(reply=f"Handled: {up[:80]}")

    backend = ScriptedE2EBackend(_handler)
    with E2EHarnessServer(tmp_path, workspace_root=ws, backend=backend) as srv, HeadlessBrowser() as page:
        page.goto(srv.url)
        assert srv.runtime is not None

        # 1. Start slow run, queue follow-up via Queue next, verify auto-dispatch after idle
        page.send_chat("First slow step")
        assert slow_started.wait(timeout=8.0)
        page.wait_for_selector("#btn-queue-next", visible=True)
        page.type_text("#prompt-input", "Queued follow-up alpha")
        page.click("#btn-queue-next")
        page.wait_for_selector("#queue-bar", visible=True)
        page.wait_for_text("#queue-bar", "Queued follow-up alpha")

        slow_release.set()
        page.wait_for_text("#chat-inner", "First slow step finished.", timeout_s=10.0)
        page.wait_for_text("#chat-inner", "Queued follow-up alpha executed cleanly after idle.", timeout_s=10.0)
        page.wait_for_hidden("#queue-bar", timeout_s=10.0)

        # 2. Inline @ workspace autocomplete attaches spec.py with inspectable weight chip
        page.type_text("#prompt-input", "Review @spec")
        page.wait_for_selector('#at-mention-menu [data-pick-at-mention="spec.py"]', visible=True)
        page.click('#at-mention-menu [data-pick-at-mention="spec.py"]')
        assert "@spec.py" in str(page.eval_js('document.querySelector("#prompt-input").value'))
        page.wait_for_selector('#composer-attachments [data-inspect-attachment]', visible=True)
        page.click('#composer-attachments [data-inspect-attachment]')
        page.wait_for_selector("#attach-chip-inspector", visible=True)
        page.click('[data-close-attach-inspector="true"]')
        page.wait_for_hidden("#attach-chip-inspector")

        # 3. Non-hijacking large-paste choice (>= 4000 chars) -> Attach as note with ~tok weight
        page.eval_js("""(() => {
            const el = document.querySelector("#prompt-input");
            const dt = new DataTransfer();
            dt.setData("text/plain", "A".repeat(4400));
            el.dispatchEvent(new ClipboardEvent("paste", { clipboardData: dt, bubbles: true, cancelable: true }));
        })()""")
        page.wait_for_selector("#large-paste-bar", visible=True)
        page.wait_for_text("#large-paste-bar", "4,400 chars")
        page.click('[data-large-paste-action="attach"]')
        page.wait_for_hidden("#large-paste-bar")
        page.wait_for_text("#composer-attachments", "tok")

        # 4. Non-destructive Edit & branch loads prior user prompt into composer without deleting original
        page.click('#chat-inner [data-edit-branch-turn]')
        assert str(page.eval_js('document.querySelector("#prompt-input").value')).strip() != ""
        assert "First slow step" in page.text_content("#chat-inner")

        page.assert_clean()
