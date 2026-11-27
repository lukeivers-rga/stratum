"""Real headless-Chromium end-to-end user workflows: WF-01, WF-02, WF-03, WF-07, WF-09.

Drives the live HTML/CSS/JS UI against a real localhost `HarnessHTTPServer` + SSE streams
using pure-stdlib CDP (`tests/e2e_browser.py`) at $0.00 live LLM API spend.
"""
from __future__ import annotations

import json
import os
import stat
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from stratum import secrets as sh_secrets
from stratum.engine import BudgetLedger, TokenUsage
from e2e_browser import (
    E2EHarnessServer,
    HeadlessBrowser,
    ScriptedE2EBackend,
    ScriptedTurn,
)


def _hover_element(page: Any, selector: str) -> None:
    """Move real mouse pointer over an element center (triggers CSS :hover states)."""
    page.wait_for_selector(selector, visible=True, timeout_s=10.0)
    info = page.eval_js(
        f"""(() => {{
            const el = document.querySelector({json.dumps(selector)});
            if (!el) return null;
            el.scrollIntoView({{block: "center", inline: "center"}});
            const r = el.getBoundingClientRect();
            return {{cx: r.left + r.width / 2, cy: r.top + r.height / 2}};
        }})()"""
    )
    assert info is not None, f"Cannot hover missing element {selector!r}"
    page._ws.send("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": float(info["cx"]), "y": float(info["cy"])})


def test_wf01_first_run_onboarding_and_provider_setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """WF-01: Fresh first-run onboarding sheet -> conditional provider UI -> save -> reload stays calm."""
    cfg_dir = tmp_path / "config"
    state_dir = tmp_path / "state"
    for env_var in ("GEMINI_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(env_var, raising=False)
    monkeypatch.setenv("STRATUM_CONFIG_DIR", str(cfg_dir))
    monkeypatch.setenv("STRATUM_STATE_DIR", str(state_dir))
    # Isolate completely from host OS keychain; force isolated 0600 secrets.json inside tmp_path/config
    monkeypatch.setattr(sh_secrets, "detect_storage_backend", lambda: "file")
    monkeypatch.setattr(sh_secrets, "_read_macos_keychain", lambda *a, **kw: None)
    monkeypatch.setattr(sh_secrets, "_write_macos_keychain", lambda *a, **kw: False)

    fake_key = "test-e2e-gemini-key-0123456789"

    with (
        E2EHarnessServer(tmp_path, use_backend=False, pre_onboarded=False) as srv,
        HeadlessBrowser() as page,
    ):
        page.goto(srv.url)
        page.wait_for_selector("#onboarding-backdrop", visible=True)
        assert not page.is_visible("#api-key-banner"), "API key banner must stay hidden while Setup Sheet is open"

        # Local provider conditionally reveals loopback URL and hides API key input
        page.select_option("#onboarding-provider-select", "ollama")
        page.wait_for_selector("#onboarding-baseurl-field", visible=True)
        page.wait_for_hidden("#onboarding-key-input")
        assert "/v1" in str(page.eval_js('document.querySelector("#onboarding-baseurl-input").value'))
        assert "No API key needed" in page.text_content("#onboarding-key-hint")

        # Cloud provider hides loopback URL and reveals password-masked key input
        page.select_option("#onboarding-provider-select", "gemini")
        page.wait_for_hidden("#onboarding-baseurl-field")
        page.wait_for_selector("#onboarding-key-input", visible=True)
        assert page.get_attribute("#onboarding-key-input", "type") == "password"
        assert page.get_attribute("#onboarding-key-input", "autocomplete") == "off"

        # Fill API key, pick $10 cap preset, pick Terse Engineer voice, click Start
        page.type_text("#onboarding-key-input", fake_key, clear=True)
        page.click('#onboarding-cap-presets [data-onboarding-cap="10"]')
        assert str(page.eval_js('document.querySelector("#onboarding-cap-input").value')) == "10"
        page.click('#onboarding-voice-list [data-onboarding-persona="terse_engineer"]')
        assert page.get_attribute('#onboarding-voice-list [data-onboarding-persona="terse_engineer"]', "aria-checked") == "true"

        page.click("#btn-onboarding-submit")
        page.wait_for_hidden("#onboarding-backdrop")
        page.wait_for('document.querySelector("#api-status-badge").dataset.state === "live"', desc="live badge after setup")
        assert not page.is_visible("#api-key-banner")

        # Secret cleared from DOM input and never stored in web storage
        assert page.eval_js('document.querySelector("#onboarding-key-input").value') == ""
        assert page.eval_js("window.localStorage.length + window.sessionStorage.length") == 0

        # Persisted config verified on disk (zero raw secret in onboarding.json, 0600 secrets.json)
        ob_raw = (cfg_dir / "onboarding.json").read_text(encoding="utf-8")
        assert fake_key not in ob_raw
        ob_data = json.loads(ob_raw)
        assert ob_data["completed"] is True
        assert float(ob_data["global_cap_usd"]) == 10.0
        secrets_file = cfg_dir / "secrets.json"
        assert secrets_file.is_file(), "API key was not persisted to secrets.json"
        if os.name == "posix":
            assert stat.S_IMODE(secrets_file.stat().st_mode) == 0o600
        secrets_data = json.loads(secrets_file.read_text(encoding="utf-8"))
        assert secrets_data.get("GEMINI_API_KEY") == fake_key
        active_prompt_cfg = json.loads((cfg_dir / "prompts" / "active.json").read_text(encoding="utf-8"))
        assert active_prompt_cfg["persona"] == "terse_engineer"

        # Full page reload: onboarding MUST stay hidden (0Hz calm for configured users)
        page.reload()
        time.sleep(0.15)
        assert not page.is_visible("#onboarding-backdrop"), "Onboarding sheet re-appeared after reload!"
        assert page.get_attribute("#api-status-badge", "data-state") == "live"

        # Quiet re-entry via Inspect -> Working Preferences
        page.open_inspect_tab("preferences")
        page.wait_for_text("#pref-connection-summary", "$10.00 cap")
        page.wait_for_text("#voice-active-badge", "Terse Staff Engineer")
        page.click("#btn-open-setup-sheet")
        page.wait_for_selector("#onboarding-backdrop", visible=True)
        assert "Leave blank" in (page.get_attribute("#onboarding-key-input", "placeholder") or "")
        page.click("#btn-onboarding-secondary")
        page.wait_for_hidden("#onboarding-backdrop")

        page.assert_clean()


def test_wf02_core_chat_routing_markdown_and_streaming(tmp_path: Path) -> None:
    """WF-02: Fast Q&A + Deep Work tool turn -> real SSE Markdown + reasoning + XSS defense + reload persistence."""
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "hello.py").write_text("def greet():\n    return 'hi'\n", encoding="utf-8")

    def _handler(call: dict[str, Any]) -> ScriptedTurn:
        up = call["user_prompt"]
        if "frozen prefix" in up:
            md_with_xss = (
                "## Fast Summary\n\n"
                "Use **frozen prefixes** with `cache_hit_pct` and visit [Docs](https://example.com/docs).\n\n"
                "```python\ndef ping():\n    return 200\n```\n\n"
                '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>[bad](javascript:alert(1))'
            )
            return ScriptedTurn(
                stream_chunks=[md_with_xss[:65], md_with_xss[65:140], md_with_xss[140:]],
                chunk_delay_s=0.015,
            )
        if "Inspect hello.py" in up:
            if not call["last_tool_result"]:
                return ScriptedTurn(
                    thought="Checking workspace files before writing the explanation.",
                    tool_calls=[{"name": "list_files", "arguments": {"path": "."}}],
                )
            return ScriptedTurn(
                thought="Verified hello.py exists in workspace root.",
                stream_chunks=[
                    "### Workspace Report\n\n",
                    "- Found `hello.py` in root.\n",
                    "- Streaming complete without errors.",
                ],
                chunk_delay_s=0.015,
            )
        return ScriptedTurn(reply="Fallback reply.")

    backend = ScriptedE2EBackend(_handler)
    with E2EHarnessServer(tmp_path, workspace_root=ws, backend=backend) as srv, HeadlessBrowser() as page:
        page.goto(srv.url)
        page.wait_for('document.querySelector("#api-status-badge").dataset.state === "live"', desc="initial state hydrated")

        # Turn 1: Fast lens Q&A with Markdown + XSS probes
        page.click('[data-lens="fast"]')
        assert page.get_attribute('[data-lens="fast"]', "aria-pressed") == "true"
        page.send_chat("What is a frozen prefix in one sentence?")
        page.wait_for_text("#chat-inner", "Fast Summary")
        page.wait_for_text("#chat-inner", "return 200")
        page.wait_for('document.querySelector("#whisper-bar").dataset.running === "false"', desc="turn 1 idle")

        assert page.eval_js("window.__xss === undefined") is True, "XSS payload executed!"
        assert page.count('#chat-inner a[href^="javascript:"]') == 0, "Unsafe javascript: link rendered!"
        assert page.count('#chat-inner a.md-link[href="https://example.com/docs"]') == 1
        assert page.count("#chat-inner pre.md-pre") >= 1
        assert not page.is_visible("#error-banner")

        # Turn 2: Balanced lens work turn with tool call + reasoning summary
        page.click('[data-lens="balanced"]')
        page.send_chat("Inspect hello.py in the workspace and report")
        page.wait_for_text("#chat-inner", "Workspace Report")
        page.wait_for_text("#chat-inner", "Found hello.py in root.")
        page.wait_for('document.querySelector("#whisper-bar").dataset.running === "false"', desc="turn 2 idle")
        page.wait_for_text("#whisper-stats", "2 turns")

        # Verify real model + tool routing receipts across Fast vs Balanced tiers
        assert len(backend.calls) >= 3, f"Expected >=3 backend calls (fast + work tool + work final), got {len(backend.calls)}"
        fast_call = backend.calls[0]
        work_call = backend.calls[1]
        assert "flash-lite" in fast_call["model"], f"Fast lens did not route to flash-lite: {fast_call['model']}"
        assert "list_files" in fast_call["tools"], "P6: Fast lens decouples model/effort from tool availability"
        assert "flash-lite" not in work_call["model"], f"Balanced work turn stayed on flash-lite: {work_call['model']}"
        assert "list_files" in work_call["tools"] and "write_file" in work_call["tools"]

        # Verify step rail provenance pill + unified Activity trail (zero duplicate Reasoning summary disclosure)
        page.wait_for_selector('article.msg-assistant[data-turn-id="2"] [data-toggle-rail]', visible=True)
        page.click('article.msg-assistant[data-turn-id="2"] [data-toggle-rail]')
        page.wait_for_text('article.msg-assistant[data-turn-id="2"] .step-rail', "list_files")
        assert page.count('article.msg-assistant[data-turn-id="2"] details.thought-disclosure') == 0
        page.wait_for_selector('article.msg-assistant[data-turn-id="2"] details.workstream-trail', visible=True)
        page.click('article.msg-assistant[data-turn-id="2"] details.workstream-trail summary')
        page.wait_for_text('article.msg-assistant[data-turn-id="2"] details.workstream-trail', "Verified hello.py exists in workspace root.")
        assert not page.is_visible("#error-banner")

        # Full page reload confirms persisted history & safe rendering
        page.reload()
        page.wait_for_text("#chat-inner", "Fast Summary")
        page.wait_for_text("#chat-inner", "Workspace Report")
        page.wait_for_text("#whisper-stats", "2 turns")
        assert page.eval_js("window.__xss === undefined") is True

        page.assert_clean()


def test_wf03_mid_stream_steer_parallel_fork_and_task_dock(tmp_path: Path) -> None:
    """WF-03: Slow streaming turn -> mid-stream Steer + Parallel Fork + Task Dock [Peek] & [Dock right]."""
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "alpha.py").write_text("VALUE = 1\n", encoding="utf-8")

    alpha_step1_started = threading.Event()
    alpha_step1_release = threading.Event()
    alpha_step2_started = threading.Event()
    alpha_step2_release = threading.Event()
    beta_started = threading.Event()
    beta_release = threading.Event()
    seen_steers: list[str] = []

    def _handler(call: dict[str, Any]) -> ScriptedTurn:
        up = call["user_prompt"]
        all_text = json.dumps(call["input_steps"], default=str)
        if "Draft beta release notes" in up:
            if not call["last_tool_result"]:
                return ScriptedTurn(
                    on_start=lambda _c: beta_started.set(),
                    tool_calls=[{"name": "read_file", "arguments": {"path": "alpha.py"}}],
                )
            return ScriptedTurn(
                wait_event=beta_release,
                stream_chunks=["Beta streaming part 1... ", "Beta final checklist."],
                chunk_delay_s=0.02,
            )
        if "Analyze alpha module deeply" in up or "Focus on alpha edge cases" in up:
            if not call["last_tool_result"]:
                return ScriptedTurn(
                    on_start=lambda _c: alpha_step1_started.set(),
                    wait_event=alpha_step1_release,
                    tool_calls=[{"name": "list_files", "arguments": {"path": "."}}],
                )
            if "Focus on alpha edge cases" in all_text:
                seen_steers.append("alpha_steered")
                return ScriptedTurn(
                    on_start=lambda _c: alpha_step2_started.set(),
                    wait_event=alpha_step2_release,
                    stream_chunks=["Alpha streaming part 1... ", "Alpha final verdict (steered)."],
                    chunk_delay_s=0.02,
                )
            return ScriptedTurn(
                on_start=lambda _c: alpha_step2_started.set(),
                wait_event=alpha_step2_release,
                reply="UNSTEERED ALPHA FAILURE: steer was not delivered into step 2 input_steps.",
            )
        return ScriptedTurn(reply="Done.")

    backend = ScriptedE2EBackend(_handler)
    with E2EHarnessServer(tmp_path, workspace_root=ws, backend=backend) as srv, HeadlessBrowser() as page:
        page.goto(srv.url)
        assert srv.runtime is not None

        # Start slow Turn 1 paused in step 1 so mid-stream SteerQueue drains before step 2
        page.send_chat("Analyze alpha module deeply")
        assert alpha_step1_started.wait(timeout=8.0), "Alpha turn never started"
        page.wait_for_selector("#active-task-strip", visible=True)
        page.wait_for_selector("#active-task-strip [data-steer-run]", visible=True)

        # Mid-stream Steer via Task Strip button while step 1 is in flight
        page.click("#active-task-strip [data-steer-run]")
        page.wait_for_selector("#steer-target-chip", visible=True)
        page.send_chat("Focus on alpha edge cases")
        page.wait_for_hidden("#steer-target-chip")

        # Wait until POST /api/runs/<id>/steer lands in the live SteerQueue before releasing step 1
        steer_deadline = time.monotonic() + 5.0
        while time.monotonic() < steer_deadline:
            snap = srv.runtime.active_runs.list_active()
            found_steer = False
            for r in snap:
                handle = srv.runtime.active_runs.get(str(r.get("run_id") or ""))
                if handle is not None:
                    with handle.steer_queue._lock:
                        if len(handle.steer_queue._guidance) > 0:
                            found_steer = True
                            break
            if found_steer:
                break
            time.sleep(0.02)

        # Release step 1 so AgentLoopRunner runs list_files + drains SteerQueue into step 2
        alpha_step1_release.set()
        assert alpha_step2_started.wait(timeout=8.0), "Alpha step 2 never started after steer"

        # Parallel Fork: submit 2nd independent prompt while Turn 1 is still active in step 2
        page.send_chat("Draft beta release notes")
        assert beta_started.wait(timeout=8.0), "Beta parallel turn never started"
        page.wait_for('document.querySelectorAll("#active-task-strip .task-dock-card").length >= 2', desc="2 concurrent tasks in Task Dock")

        # Exercise Task Dock [Peek] mini-window
        page.wait_for_selector("#active-task-strip [data-peek-stream-btn]", visible=True)
        page.click("#active-task-strip [data-peek-stream-btn]")
        page.wait_for_selector("#active-task-strip [data-peek-stream]", visible=True)

        # Exercise Task Dock [Dock right] into Right Folio live task pane
        page.click("#active-task-strip [data-dock-stream]")
        page.wait_for_selector("#docked-task-pane", visible=True)
        assert page.get_attribute("#right-folio", "data-folio-mode") == "task"

        # Release both streams and verify clean completion with genuine steer delivery
        alpha_step2_release.set()
        beta_release.set()
        page.wait_for_hidden("#active-task-strip", timeout_s=12.0)
        page.wait_for('document.querySelector("#whisper-bar").dataset.running === "false"', timeout_s=12.0, desc="both streams complete")
        assert seen_steers == ["alpha_steered"], f"Steer did not reach step 2 input_steps: {seen_steers}"
        page.wait_for_text("#chat-inner", "Alpha final verdict (steered).")
        page.wait_for_text("#chat-inner", "Beta final checklist")

        # Reload confirms both turns persisted cleanly
        page.reload()
        page.wait_for_text("#chat-inner", "Alpha final verdict (steered).")
        page.wait_for_text("#chat-inner", "Beta final checklist")
        page.assert_clean()


def test_wf07_super_threads_and_stage3_composition(tmp_path: Path) -> None:
    """WF-07: Super-thread CRUD + Remember as rule + Second opinion + Split + Combine + Promote + Fold-back."""
    def _handler(call: dict[str, Any]) -> ScriptedTurn:
        sys_p = call["system_instruction"]
        u = call["last_user"]
        if "Principal Reliability Engineer" in u or "Principal Reliability Engineer" in sys_p:
            return ScriptedTurn(
                thought="Reviewing draft independently for failure modes.",
                stream_chunks=["Second opinion finding: ", "add an explicit idempotency key."],
                chunk_delay_s=0.01,
            )
        if "rollback checklist" in u:
            return ScriptedTurn(reply="Rollback plan: keep legacy column readable during dual-write window.")
        if "Database migration" in u:
            return ScriptedTurn(reply="Migration plan: add nullable column first, then backfill safely.")
        return ScriptedTurn(reply=f"Handled: {u[:60]}")

    backend = ScriptedE2EBackend(_handler)
    with E2EHarnessServer(tmp_path, backend=backend) as srv, HeadlessBrowser() as page:
        page.goto(srv.url)

        # 1. Super-thread switcher: create -> rename -> archive -> restore
        page.click("#btn-thread-switcher")
        page.wait_for_selector("#thread-switcher-popover", visible=True)
        page.type_text("#thread-new-input", "Alpha Release", clear=True)
        page.click("#btn-new-thread")
        page.wait_for_text("#thread-switcher-title", "Alpha Release")

        page.click("#btn-thread-switcher")
        page.wait_for_selector("#thread-switcher-popover", visible=True)
        page.click('#thread-list .thread-row[data-active="true"] [data-start-rename-thread]')
        page.type_text(".thread-rename-input", "Alpha Launch", clear=True)
        page.click('[data-rename-thread-form] button[type="submit"]')
        page.wait_for_text("#thread-switcher-title", "Alpha Launch")

        # Popover stays open after rename; archive active thread directly
        page.click('#thread-list .thread-row[data-active="true"] [data-archive-thread]')
        page.wait_for_text("#thread-switcher-title", "Main thread")

        page.click("#btn-thread-switcher")
        page.wait_for_selector("#thread-archived-wrap", visible=True)
        page.click("#thread-archived-summary")
        page.click("#thread-archived-list [data-restore-thread]")
        page.wait_for_text("#thread-list", "Alpha Launch")
        page.press_key("Escape")
        page.wait_for_hidden("#thread-switcher-popover")

        # 2. Seed two turns on the same topic in Main thread
        page.send_chat("Database migration steps for orders table")
        page.wait_for_text("#chat-inner", "Migration plan:")
        page.wait_for('document.querySelector("#whisper-bar").dataset.running === "false"', desc="turn 1 done")

        page.send_chat("Database migration rollback checklist for orders table")
        page.wait_for_text("#chat-inner", "Rollback plan:")
        page.wait_for('document.querySelector("#whisper-bar").dataset.running === "false"', desc="turn 2 done")

        # 3. Remember as rule -> verify in Inspect -> Working Preferences
        page.click('#chat-inner .msg-user [data-open-turn-menu]')
        page.wait_for_selector("[data-open-remember]", visible=True)
        page.click("[data-open-remember]")
        page.type_text('[data-remember-form] input[name="statement"]', "Always verify rollback steps first", clear=True)
        page.click('[data-remember-form] button[type="submit"]')
        page.wait_for_hidden("[data-remember-form]")

        page.open_inspect_tab("preferences")
        page.wait_for_text("#folio-prefs-list", "Always verify rollback steps first")
        page.click("#btn-folio-close")

        # 4. Second opinion... -> streams into isolated right pane -> Fold findings back
        page.click('#chat-inner .msg-assistant [data-open-turn-menu]')
        page.wait_for_selector("[data-open-lens-picker]", visible=True)
        page.click("[data-open-lens-picker]")
        page.wait_for_selector('[data-run-lens="reliability_engineer"]', visible=True)
        page.click('[data-run-lens="reliability_engineer"]')
        page.wait_for_selector("#opinion-pane", visible=True)
        page.wait_for_text("#opinion-body", "idempotency key")
        page.wait_for_selector("#btn-fold-opinion-back", visible=True)
        page.click("#btn-fold-opinion-back")
        page.wait_for_text("#opinion-meta", "folded into topic")
        page.click("#btn-folio-close")

        # 5. Split from here on Turn 2 -> creates a second distinct topic in sidebar
        page.click('#chat-inner article.msg-user[data-turn-id="2"] [data-open-turn-menu]')
        page.wait_for_selector("[data-split-turn]", visible=True)
        page.click("[data-split-turn]")
        page.wait_for('document.querySelectorAll("#sidebar-topic-list .nav-item-wrap").length >= 2', desc="2 topics after split")

        # 6. Combine topics -> child thread with provenance bar -> Fold summary back
        _hover_element(page, "#sidebar-topic-list .nav-item-wrap:nth-child(1)")
        page.click("#sidebar-topic-list .nav-item-wrap:nth-child(1) .topic-select-chk")
        page.click("#sidebar-topic-list .nav-item-wrap:nth-child(2) .topic-select-chk")
        page.wait_for_selector("#combine-topics-bar", visible=True)
        page.wait_for_text("#combine-count-label", "Combine 2 topics")
        page.click("#btn-combine-topics")
        page.wait_for_selector("#child-thread-bar", visible=True)
        page.wait_for_text("#child-thread-info", "Combined")
        page.click("#btn-fold-thread-back")
        page.wait_for_text("#thread-switcher-title", "Main thread")
        page.wait_for_selector(".receipt-card", visible=True)

        # 7. Open in own thread (promote topic) -> Fold summary back
        page.click("#sidebar-topic-list .nav-item-wrap:nth-child(1) [data-topic-id]")
        page.wait_for_selector("#topic-view-bar", visible=True)
        page.click("#btn-topic-view-promote")
        page.wait_for_selector("#child-thread-bar", visible=True)
        page.click("#btn-fold-thread-back")
        page.wait_for_text("#thread-switcher-title", "Main thread")

        page.assert_clean()


def test_wf09_global_search_export_and_usage_drawer(tmp_path: Path) -> None:
    """WF-09: Global Search (Cmd+Shift+F / Cmd+K), Markdown & JSON Export, and Usage/Cost Drawer."""
    def _handler(call: dict[str, Any]) -> ScriptedTurn:
        u = call["last_user"]
        if "quantum_flux_capacitor" in u:
            return ScriptedTurn(
                reply="Logged architecture note for quantum_flux_capacitor stabilization.",
                input_tokens=2000,
                cached_tokens=1500,
                output_tokens=180,
            )
        if "obsidian_vault_bridge" in u:
            return ScriptedTurn(
                reply="Recorded sync contract for obsidian_vault_bridge.",
                input_tokens=1800,
                cached_tokens=1200,
                output_tokens=140,
            )
        return ScriptedTurn(reply="Acknowledged.")

    backend = ScriptedE2EBackend(_handler)
    with E2EHarnessServer(tmp_path, backend=backend) as srv, HeadlessBrowser() as page:
        page.goto(srv.url)

        # Seed Thread 1 (Main thread)
        page.send_chat("Document quantum_flux_capacitor protocol")
        page.wait_for_text("#chat-inner", "quantum_flux_capacitor stabilization")
        page.wait_for('document.querySelector("#whisper-bar").dataset.running === "false"', desc="t1 done")

        # Create Thread 2 and seed distinct content
        page.click("#btn-thread-switcher")
        page.type_text("#thread-new-input", "Vault Notes", clear=True)
        page.click("#btn-new-thread")
        page.wait_for_text("#thread-switcher-title", "Vault Notes")
        page.send_chat("Inspect obsidian_vault_bridge architecture indexing")
        page.wait_for_text("#chat-inner", "obsidian_vault_bridge")
        page.wait_for('document.querySelector("#whisper-bar").dataset.running === "false"', desc="t2 done")

        # Open Global Search via real Ctrl+Shift+F shortcut (modifiers: 2=Ctrl, 8=Shift)
        page.press_key("f", modifiers=2 | 8)
        page.wait_for_selector("#cmdk-backdrop", visible=True)
        page.type_text("#cmdk-input", "quantum_flux", clear=True)
        page.wait_for_selector("#cmdk-list .cmdk-section-label", visible=True)
        page.wait_for_text("#cmdk-list", "quantum_flux_capacitor")

        # Click the remote search hit -> jumps back to Main thread!
        hit_idx = page.eval_js(
            """(() => {
                const btns = Array.from(document.querySelectorAll('#cmdk-list button[data-cmdk-idx]'));
                const hit = btns.find(b => (b.innerText || '').includes('quantum_flux'));
                return hit ? hit.getAttribute('data-cmdk-idx') : null;
            })()"""
        )
        assert hit_idx is not None, "Global search hit button not found"
        page.click(f'#cmdk-list button[data-cmdk-idx="{hit_idx}"]')
        page.wait_for_hidden("#cmdk-backdrop")
        page.wait_for_text("#thread-switcher-title", "Main thread")
        page.wait_for_text("#chat-inner", "quantum_flux_capacitor stabilization")

        # Verify Cmd+K surfaces Export actions and executing Export active thread (Markdown) closes cleanly
        page.press_key("k", modifiers=2)
        page.wait_for_selector("#cmdk-backdrop", visible=True)
        page.type_text("#cmdk-input", "Export", clear=True)
        page.wait_for_text("#cmdk-list", "Export active thread (Markdown)")
        export_idx = page.eval_js(
            """(() => {
                const btns = Array.from(document.querySelectorAll('#cmdk-list button[data-cmdk-idx]'));
                const hit = btns.find(b => (b.innerText || '').includes('Export active thread (Markdown)'));
                return hit ? hit.getAttribute('data-cmdk-idx') : null;
            })()"""
        )
        assert export_idx is not None, "Cmd+K Export Markdown action not found"
        page.click(f'#cmdk-list button[data-cmdk-idx="{export_idx}"]')
        page.wait_for_hidden("#cmdk-backdrop")

        # Verify real Export links in thread switcher popover & validate downloaded payloads
        page.click("#btn-thread-switcher")
        page.wait_for_selector("#link-export-md", visible=True)
        page.wait_for_selector("#link-export-json", visible=True)
        md_href = page.get_attribute("#link-export-md", "href") or ""
        json_href = page.get_attribute("#link-export-json", "href") or ""
        assert "/export?format=md" in md_href and "/export?format=json" in json_href
        page.press_key("Escape")

        export_check = page.eval_js(
            f"""(async () => {{
                const tok = document.querySelector('meta[name="stratum-session-token"]')?.getAttribute("content") || "";
                const hdrs = tok ? {{ "X-Stratum-Session-Token": tok }} : {{}};
                const rMd = await fetch({json.dumps(md_href)}, {{ headers: hdrs }});
                const mdText = await rMd.text();
                const rJs = await fetch({json.dumps(json_href)}, {{ headers: hdrs }});
                const jsObj = await rJs.json();
                return {{
                    mdStatus: rMd.status,
                    mdDisp: rMd.headers.get("content-disposition") || "",
                    mdNosniff: rMd.headers.get("x-content-type-options") || "",
                    mdText,
                    jsStatus: rJs.status,
                    jsDisp: rJs.headers.get("content-disposition") || "",
                    jsEvents: Array.isArray(jsObj.events) ? jsObj.events.length : 0,
                    jsRaw: JSON.stringify(jsObj),
                }};
            }})()"""
        )
        assert export_check["mdStatus"] == 200
        assert "attachment;" in export_check["mdDisp"]
        assert export_check["mdNosniff"] == "nosniff"
        assert "quantum_flux_capacitor" in export_check["mdText"]
        assert export_check["jsStatus"] == 200
        assert export_check["jsEvents"] >= 2
        assert "quantum_flux_capacitor" in export_check["jsRaw"]

        # Seed realistic multi-provider ledger rows into isolated tmp_path ledger (zero live spend)
        ledger = BudgetLedger(srv.ledger_path)
        ledger.settle_reservation(
            "res_e2e_1",
            run_id="run_e2e_gemini",
            model="gemini-4-neon",
            role="primary",
            provider="gemini",
            usage=TokenUsage(total_input_tokens=4000, total_cached_tokens=3000, total_output_tokens=320, total_tokens=4320),
            actual_cost_usd=0.0142,
        )
        ledger.settle_reservation(
            "res_e2e_2",
            run_id="run_e2e_anthropic",
            model="claude-sonnet-4-6",
            role="primary",
            provider="anthropic",
            usage=TokenUsage(total_input_tokens=2000, total_cached_tokens=1200, total_output_tokens=180, total_tokens=2180),
            actual_cost_usd=0.0085,
        )

        # Open Cost & Cache-Hit History drawer inside Inspect -> Tools & Checks -> Engine Internals
        page.open_inspect_tab("tools")
        page.click("#chk-engine-internals")
        page.wait_for_selector("#internals-drawer", visible=True)
        page.wait_for_selector("#usage-history-section", visible=True)
        page.wait_for_text("#usage-summary-meta", "2 calls |")
        page.wait_for_text("#usage-summary-meta", "70.0% cached")
        kpi_text = page.text_content("#usage-kpi-grid")
        breakdown_text = page.text_content("#usage-breakdown-list")
        today_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        assert "$0.0227" in kpi_text and "70.0%" in kpi_text
        assert "6,000" in kpi_text and "4,200" in kpi_text
        assert "Gemini" in breakdown_text and "Anthropic" in breakdown_text
        assert "gemini-4-neon" in breakdown_text and "claude-sonnet-4-6" in breakdown_text
        assert "Tier: work" in breakdown_text and today_utc in breakdown_text
        assert "NaN" not in kpi_text and "undefined" not in kpi_text
        assert "NaN" not in breakdown_text and "undefined" not in breakdown_text

        page.assert_clean()


def test_wf11_live_workstream_inline_approval_preview_and_pov_fixes(tmp_path: Path) -> None:
    """WF-11: Live chronological workstream + inline in-topic approval + sandboxed Open preview + Topics 1 + Remember rule + Light/Dark + Offline badge."""
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True, exist_ok=True)
    # Enable offline air-gap via workspace permissions.json to verify Offline badge in UI
    (ws / ".stratum").mkdir(parents=True, exist_ok=True)
    (ws / ".stratum" / "permissions.json").write_text(
        json.dumps({"disable_web_search": True}) + "\n",
        encoding="utf-8",
    )

    step1_started = threading.Event()
    step1_release = threading.Event()
    game_html = (
        "<!doctype html><html><head><style>"
        "body{background:#f7f5f0;color:#1c1b19;font-family:Georgia,serif;}"
        ".board{border:1px solid #d5cfc2;font-family:ui-monospace,monospace;font-variant-numeric:tabular-nums;}"
        "</style></head><body><h1>Tic Tac Toe Ready</h1><div class='board'>0</div>"
        "<script>document.title='ok';</script></body></html>"
    )

    def _handler(call: dict[str, Any]) -> ScriptedTurn:
        up = call["user_prompt"]
        if "concise bullet points" in up:
            return ScriptedTurn(reply="Noted: concise bullet points and no emojis.")
        if "tic-tac-toe" in up:
            if not call["last_tool_result"]:
                return ScriptedTurn(
                    on_start=lambda _c: step1_started.set(),
                    wait_event=step1_release,
                    thought="Planning the interactive HTML widget before writing game.html.",
                    tool_calls=[
                        {
                            "id": "fc_write_game",
                            "name": "write_file",
                            "arguments": {"path": "game.html", "content": game_html, "overwrite": True},
                        }
                    ],
                )
            return ScriptedTurn(
                thought="Verified game.html was written cleanly to the workspace.",
                stream_chunks=["Built `game.html`. ", "Click Open preview below to play right in your browser."],
                chunk_delay_s=0.015,
            )
        return ScriptedTurn(reply="Done.")

    backend = ScriptedE2EBackend(_handler)
    with E2EHarnessServer(tmp_path, workspace_root=ws, backend=backend) as srv, HeadlessBrowser() as page:
        page.goto(srv.url)
        assert srv.runtime is not None

        # 1. Plain-English theme toggle (Light / Dark) + Offline air-gap badge visible
        assert page.text_content("#btn-theme-toggle").strip() == "Light"
        page.wait_for_selector("#offline-mode-badge", visible=True)
        assert page.text_content("#offline-mode-badge").strip() == "Offline"
        page.click("#btn-theme-toggle")
        page.wait_for('document.documentElement.dataset.theme === "paper" && !document.documentElement.dataset.vt', desc="light theme active")
        assert page.text_content("#btn-theme-toggle").strip() == "Dark"
        page.click("#btn-theme-toggle")
        page.wait_for('document.documentElement.dataset.theme === "graphite" && !document.documentElement.dataset.vt', desc="dark theme restored")
        assert page.text_content("#btn-theme-toggle").strip() == "Light"

        # 2. Natural-language "Remember that..." persists immediately into Shared Rules AND shows Topics >= 1 (never Topics 0!)
        page.send_chat("Remember that I prefer concise bullet points and no emojis.")
        page.wait_for_text("#chat-inner", "Noted: concise bullet points")
        page.wait_for('document.querySelector("#whisper-bar").dataset.running === "false"', desc="rule turn idle")
        page.wait_for('Number(document.querySelector("#sidebar-topic-count").textContent) >= 1', desc="Topics >= 1 after 1-turn chat")
        assert page.count("#sidebar-topic-list .nav-item-wrap") >= 1

        page.open_inspect_tab("memory")
        page.wait_for_text("#folio-pinned-list", "concise bullet points")

        # 3. Enable ask_all so write_file triggers a live inline in-topic approval card
        page.open_inspect_tab("tools")
        page.click('[data-policy-preset="ask_all"]')
        page.wait_for(
            'document.querySelector(\'[data-policy-preset="ask_all"]\')?.getAttribute("aria-pressed") === "true"',
            desc="ask_all active",
        )
        page.click("#btn-folio-close")

        # 4. Trigger interactive HTML build -> verify live chronological workstream + inline approval + Open preview
        page.send_chat("Build an interactive tic-tac-toe widget in game.html")
        assert step1_started.wait(timeout=8.0), "Step 1 never started"

        # Check whisper-bar zero overlap while active
        overlap_ok = page.eval_js(
            """(() => {
                const p = document.querySelector("#whisper-phase")?.getBoundingClientRect();
                const c = document.querySelector("#btn-ephemeral-toggle")?.getBoundingClientRect();
                if (!p || !c) return false;
                const hOverlap = p.right > c.left + 1 && c.right > p.left + 1;
                const vOverlap = p.bottom > c.top + 1 && c.bottom > p.top + 1;
                return !(hOverlap && vOverlap);
            })()"""
        )
        assert overlap_ok is True, "Whisper bar phase text collided with controls while active!"

        step1_release.set()

        # Verify live chronological workstream + inline in-topic Approval Card directly inside the active turn
        page.wait_for_selector('[data-stream-assistant] .live-workstream .ws-step-reason', visible=True)
        page.wait_for_selector('[data-stream-assistant] .live-workstream .ws-step-tool', visible=True)
        page.wait_for_text('[data-stream-assistant] .live-workstream', "write_file")
        page.wait_for_text('[data-stream-assistant] .live-workstream', "game.html")

        # Approve directly inline inside the active assistant turn (no hunting in #arrival-strip!)
        page.wait_for_selector('[data-stream-assistant] [data-stream-role="approvals"] [data-ap-decision="allow_once"]', visible=True)
        page.click('[data-stream-assistant] [data-stream-role="approvals"] [data-ap-decision="allow_once"]')

        # Turn completes -> collapsed calm Activity trail + inline Open preview card (persisted after idle)
        page.wait_for('document.querySelector("#whisper-bar").dataset.running === "false"', desc="build turn idle")
        page.wait_for_text("#chat-inner", "Click Open preview below")
        page.wait_for_selector('#chat-inner details.workstream-trail', visible=True)
        page.wait_for_selector('#chat-inner a.artifact-preview-link', visible=True)

        preview_href = page.get_attribute('#chat-inner a.artifact-preview-link', "href") or ""
        assert preview_href.startswith("/api/preview/game.html?pt="), f"Unexpected preview href: {preview_href}"
        assert srv.runtime.session_token not in preview_href, "Mutating session token leaked into preview URL!"

        # Fetch the preview URL and verify strict sandboxed CSP + headers + HTML payload
        preview_check = page.eval_js(
            f"""(async () => {{
                const res = await fetch({json.dumps(preview_href)});
                const body = await res.text();
                return {{
                    status: res.status,
                    csp: res.headers.get("content-security-policy") || "",
                    nosniff: res.headers.get("x-content-type-options") || "",
                    body,
                }};
            }})()"""
        )
        assert preview_check["status"] == 200
        assert "sandbox allow-scripts" in preview_check["csp"]
        assert "allow-same-origin" not in preview_check["csp"]
        assert "connect-src 'none'" in preview_check["csp"]
        assert preview_check["nosniff"] == "nosniff"
        assert "Tic Tac Toe Ready" in preview_check["body"]

        # Full page reload confirms Open preview card persists via turn_changes.files
        page.reload()
        page.wait_for_selector('#chat-inner a.artifact-preview-link', visible=True)
        assert (page.get_attribute('#chat-inner a.artifact-preview-link', "href") or "").startswith("/api/preview/game.html?pt=")

        page.assert_clean()
