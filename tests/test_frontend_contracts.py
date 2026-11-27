"""Static & runtime frontend contract tests locking M1..M5 scars and modular ES-module invariants."""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

from stratum.gates import audit_ui_html

REPO_ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = REPO_ROOT / "stratum" / "web"
JS_DIR = WEB_DIR / "js"


def _load_all_js() -> tuple[list[Path], str]:
    files = sorted(JS_DIR.glob("*.js"))
    assert files, f"Expected ES module files under {JS_DIR}"
    combined = "\n\n".join(p.read_text(encoding="utf-8") for p in files)
    return files, combined


def test_frontend_ui_gate_syntax_and_zero_slop_hygiene() -> None:
    """Verify ES modules <= 650L, 0 cycles, node --check, styles.css <= 1400L, 100/100 UI gate, zero slop."""
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")
    js_files, combined_js = _load_all_js()

    # Monolithic app.js must stay retired; index.html loads native ES module entrypoint
    assert not (WEB_DIR / "app.js").exists(), "Legacy monolithic stratum/web/app.js must be removed"
    assert '<script type="module" src="/js/app.js"></script>' in html

    # Dead PoC Demo 2/3/4 baggage must stay pruned from primary web chrome
    for dead_id in ("demo2-file-buttons", "demo3-benchmark-section", "demo4-benchmark-section", "benchmark-grid"):
        assert dead_id not in html, f"Dead PoC markup left in index.html: {dead_id}"
        assert dead_id not in css, f"Dead PoC CSS left in styles.css: {dead_id}"

    # Hard CSS line ceiling
    css_lines = len(css.splitlines())
    assert css_lines <= 1400, f"styles.css exceeds 1400L ceiling ({css_lines}L)"

    # Per-module LOC <= 650, syntax check, and 0 ES-import cycles
    import_graph: dict[str, list[str]] = {}
    for js_path in js_files:
        text = js_path.read_text(encoding="utf-8")
        line_count = len(text.splitlines())
        assert line_count <= 650, f"{js_path.name} exceeds 650L ceiling ({line_count}L)"
        if shutil.which("node"):
            proc = subprocess.run(["node", "--check", str(js_path)], capture_output=True, text=True, check=False)
            assert proc.returncode == 0, f"node --check failed for {js_path.name}: {proc.stderr}"
        import_graph[js_path.name] = re.findall(r'from\s+"\.\/([^"]+)"', text)

    visited: set[str] = set()
    active_stack: set[str] = set()

    def _dfs(mod: str) -> None:
        visited.add(mod)
        active_stack.add(mod)
        for dep in import_graph.get(mod, []):
            assert dep not in active_stack, f"Circular ES module import detected: {mod} -> {dep}"
            if dep not in visited:
                _dfs(dep)
        active_stack.remove(mod)

    for mod in import_graph:
        if mod not in visited:
            _dfs(mod)

    # Pure state machine Node unit test suite ($0.00)
    if shutil.which("node"):
        proc = subprocess.run(
            ["node", "--test", str(REPO_ROOT / "tests" / "test_ui_machines.mjs")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"node --test tests/test_ui_machines.mjs failed:\n{proc.stdout}\n{proc.stderr}"

    # UI Repellor Gate 100/100 standalone and combined
    standalone = audit_ui_html(html)
    assert standalone.passed and standalone.ui_gate_score == 100, f"Standalone UI gate violations: {standalone.violations}"
    combined = audit_ui_html(html.replace("</head>", f"<style>{css}</style></head>"))
    assert combined.passed and combined.ui_gate_score == 100, f"Combined UI gate violations: {combined.violations}"

    # Zero em dashes, personal paths, localStorage/sessionStorage, inline handlers, allow-same-origin
    for label, text in (("index.html", html), ("styles.css", css), ("web/js/*.js", combined_js)):
        assert "\u2014" not in text, f"Forbidden em dash in {label}"
        assert not re.search(r"/Users/[A-Za-z0-9._-]+", text), f"Personal path leak in {label}"
        assert "localStorage" not in text and "sessionStorage" not in text, f"Forbidden web storage in {label}"
        assert "allow-same-origin" not in text, f"Forbidden iframe allow-same-origin in {label}"
    assert not re.search(r"\son(?:click|change|input|submit|keydown)\s*=", html, re.IGNORECASE)


def test_m1_frontend_scar_locks_m1_08_m1_09_m1_10_and_copy_parity() -> None:
    """Permanent regression locks for M1 frontend scars logged in docs/milestone-scars.md."""
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    _, js = _load_all_js()

    # M1-07: Cumulative spending cap wording + honest DPAPI label
    assert "Daily spending cap" not in html and "Daily spending cap" not in js
    assert "Windows DPAPI (encrypted local store)" in js
    assert "Windows Credential Manager" not in js

    # M1-08: Explicit GEMINI_API_KEY env-precedence disclosure
    assert 'source === "env"' in js
    assert "takes precedence" in js or "shell environment" in js

    # M1-09: formatKeySourceLabel returns storageLabel ONLY when source === storageBackend
    m_fn = re.search(r"function\s+formatKeySourceLabel\([^)]*\)\s*\{(?P<body>[\s\S]*?)\n\}", js)
    assert m_fn is not None, "formatKeySourceLabel missing from web/js/*.js"
    body = m_fn.group("body")
    assert "storageBackend" in body and "===" in body

    # M1-10: onboarding key input is cleared AFTER synchronous validation and BEFORE apiJson submit
    m_sub = re.search(r"async\s+function\s+submitOnboarding\([\s\S]*?\n\}", js)
    assert m_sub is not None, "submitOnboarding missing from web/js/*.js"
    sub_body = m_sub.group(0)
    idx_cap_check = sub_body.find("capNum")
    idx_wipe = sub_body.find('onboardingKeyInput.value = ""')
    idx_api = sub_body.find("/api/onboarding/complete")
    assert idx_cap_check != -1 and idx_wipe != -1 and idx_api != -1
    assert idx_cap_check < idx_wipe < idx_api, "Key input must clear after validation and before apiJson()"


def test_m2_frontend_workspace_plan_permissions_and_trust_contracts() -> None:
    """Lock M2 frontend elements and endpoint contracts (0 new topbar buttons, 0 new folio tabs)."""
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    _, js = _load_all_js()

    assert 'id="workspace-pill"' in html
    assert 'id="workspace-switcher-popover"' in html
    assert "/api/workspaces/switch" in js
    assert "/api/workspaces/create" in js
    assert "/api/workspaces/mounts" in js
    assert 'id="btn-plan-toggle"' in html
    assert "plan_only" in js
    assert 'id="sandbox-mode-badge"' in html
    assert 'id="project-trust-banner"' in html
    assert "/api/permissions/trust-project" in js
    assert "smart_guard" in html and "ask_all" in html and "read_only" in html
    assert len(re.findall(r'data-folio-tab="[^"]+"', html)) == 3, "Must keep strictly 3 folio tabs (0 4th tab)"
    assert 'id="policy-narrowed-note"' in html
    assert "global_preset" in js
    m_trust = re.search(r"async\s+function\s+submitProjectTrustDecision\([\s\S]*?\n\}", js)
    assert m_trust is not None and "refreshState(" in m_trust.group(0)


def test_m3_frontend_diff_rollback_and_git_contracts() -> None:
    """Lock M3 frontend contracts: 0Hz turn footer, reused #diff-pane, explicit commit checkboxes, XSS escaping."""
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    _, js = _load_all_js()

    assert len(re.findall(r'data-folio-tab="[^"]+"', html)) == 3
    assert 'id="diff-pane"' in html
    assert "/api/git/status" in js
    assert "/api/git/diff" in js
    assert "/api/git/branch" in js
    assert "/api/git/commit" in js
    assert "/rollback" in js
    assert "turn_changes" in js
    assert "data-git-select-path" in js
    assert "Overwrite anyway" in js
    assert "Not a Git repository" in js or "Not a Git repository" in html
    assert "/api/git/status?refresh=1" in js or "refresh=1" in js
    m_reset_ws = re.search(r"function\s+resetWorkspaceScopedUi\([\s\S]*?\n\}", js)
    assert m_reset_ws is not None and "gitCommitStatus" in m_reset_ws.group(0)


def test_m4_frontend_providers_search_export_usage_contracts() -> None:
    """Lock M4 frontend contracts: 0Hz provider setup, Cmd+K search (Cmd+Shift+F), thread export, lazy internals usage."""
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    _, js = _load_all_js()

    assert len(re.findall(r'data-folio-tab="[^"]+"', html)) == 3
    assert "onboarding-cache-badge" in html
    assert "onboarding-baseurl-field" in html
    assert "requires_api_key" in js
    assert "local_no_key" in js or "No API key needed" in js
    assert "/api/search" in js
    assert ("History &amp; Rules" in js or "History & Rules" in js)
    assert "cmdkSearchSeq" in js and "jumpToSearchHit" in js
    assert "/export?format=md" in js or "format=md" in js
    assert "/export?format=json" in js or "format=json" in js
    assert "/api/usage" in js
    assert "usage-history-section" in html
    assert "http://127.0.0.1:11434/v1" in html and "http://127.0.0.1:11434/v1" in js
    assert "http://127.0.0.1:1234/v1" in js
    assert js.count("loadUsage()") >= 3


def test_m5_frontend_memory_attachments_ephemeral_and_timeline_contracts() -> None:
    """Lock M5 frontend contracts: quiet Attach + Off-the-record pills, plain-English Memory panel, timeline pagination."""
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    _, js = _load_all_js()

    assert len(re.findall(r'data-folio-tab="[^"]+"', html)) == 3
    assert 'id="btn-attach-toggle"' in html
    assert 'id="btn-ephemeral-toggle"' in html
    assert 'id="memory-pending-section"' in html
    assert 'id="memory-summary-meta"' in html
    for endpoint in ("/api/memory", "/api/memory/history", "/api/memory/attach", "/api/memory/forget", "/api/memory/item", "/api/timeline"):
        assert endpoint in js, f"Missing M5 endpoint wiring in web/js/*.js: {endpoint}"
    for banned in ("FTS5", "Porter", "SQLite", "bi-temporal", "TrustTier", "MemoryStore"):
        assert banned not in html, f"Internal engine jargon leaked into primary HTML: {banned}"
    assert "Attachments are disabled while Off the record" in js
    assert "isEphemeral ? [] :" in js


def test_product_alignment_p1_to_p5_and_in_app_preview_contracts() -> None:
    """Lock P1-P5 daily-driver contracts + #268 in-app Folio preview (zero Google Fonts, zero 240px trap)."""
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")
    _, js = _load_all_js()

    # Zero external CDN font/script dependencies (offline-first local typography)
    assert "fonts.googleapis.com" not in html and "fonts.gstatic.com" not in html
    assert "fonts.googleapis.com" not in css

    # P1: Multi-line <textarea> composers, direct composer Stop, workspace file picker, local file input
    assert '<textarea id="prompt-input"' in html
    assert '<textarea id="docked-task-input"' in html
    assert 'id="btn-composer-stop"' in html
    assert 'id="attach-file-list"' in html
    assert 'id="attach-local-file"' in html
    assert 'id="btn-attach-url-tab"' in html
    assert "/api/ui-state" in js
    assert "/api/workspace/files" in js

    # P2: Live observer bus, Jump to live tail, zero 240px nested scroll trap on .task-card-well
    assert 'id="btn-jump-tail"' in html
    assert "/api/events" in js
    assert "connectEventObserver" in js
    assert "ev.thought_text" in js and "ev.workstream_steps" in js
    m_well = re.search(r"\.task-card-well\s*\{[^}]*\}", css)
    assert m_well is None or "max-height: 240px" not in m_well.group(0), "Nested 240px scroll trap must stay removed"

    # P3: Full Markdown h1..h6, checklists, math typography, verified Copy + Reuse actions
    assert "md-task-item" in css and "md-math-block" in css and "md-h6" in css
    assert "data-copy-turn-msg" in js and "data-reuse-turn" in js

    # P4 & #268: In-app Folio Preview pane + inline Working Preferences Edit
    assert 'id="preview-pane"' in html
    assert 'data-folio-mode="preview"' in css
    assert "openArtifactPreview" in js and "data-toggle-preview-raw" in js
    assert "data-open-edit-pref" in js and "data-edit-pref-form" in js

    # P5: Responsive narrow viewport rules & mobile sidebar exclusivity
    assert "@media (max-width: 640px)" in css
    assert "TOGGLE_MOBILE_SIDEBAR" in js and "CLOSE_MOBILE_SIDEBAR" in js

    # P6 & #281: Queue/steer separation, inspectable attachments + @ mentions, attention, authenticated SSE + Last-Event-ID, open scopes, Continue & Edit/branch
    assert (JS_DIR / "queue_machine.js").is_file()
    assert (JS_DIR / "attachments.js").is_file()
    assert (JS_DIR / "attention.js").is_file()
    assert (JS_DIR / "observer.js").is_file()
    assert 'id="failed-turn-bar"' in html and 'id="queue-bar"' in html and 'id="btn-queue-next"' in html
    assert 'id="large-paste-bar"' in html and 'id="attach-chip-inspector"' in html and 'id="at-mention-menu"' in html
    assert 'id="scope-suggestions-list"' in html
    assert "Last-Event-ID" in js and "visibilitychange" in js and "Reconnecting..." in js
    assert "around_turn=" in js and "BroadcastChannel" in js
    assert "data-continue-turn" in js and "data-edit-branch-turn" in js
    assert "PREVIEWABLE_EXTENSIONS" not in js, "Rigid 10-extension preview cage must stay removed"
    assert "total_spent_usd" in js and "handleAuthStatus(403" in js
    assert 'ext === "markdown"' in js and 'ext === "htm"' in js and "gif" in js


def test_option_a_multimodal_and_counterweights_frontend_contracts() -> None:
    """Lock Option A v1.0 Finish frontend invariants: multimodal intake, Counterweights in #opinion-pane, 0 bloat."""
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")
    _, js = _load_all_js()

    # Strictly 3 Folio tabs, zero Equilibrium Puck, zero modal lightbox
    assert len(re.findall(r'data-folio-tab="[^"]+"', html)) == 3
    assert "equilibrium" not in html.lower() and "equilibrium-puck" not in css.lower()
    assert 'id="attach-local-file" multiple' in html
    assert (JS_DIR / "opinion.js").is_file()

    # Multimodal intake: clipboard items+files, media upload, authenticated media fetch, blob URL revocation
    assert "extractClipboardFiles" in js
    assert "uploadMediaFileObject" in js
    assert 'source_type: "media"' in js
    assert "/api/artifacts/media/" in js
    assert "URL.revokeObjectURL" in js
    assert "SAFE_RASTER_MIMES" in js
    assert "openMediaAttachmentPreview" in js
    assert "attach-inspector-thumb" in css and "attach-chip-thumb" in css

    # Counterweights inside existing #opinion-pane (zero jargon, zero new topbar buttons)
    assert "runCounterweights" in js
    assert 'mode: "counterweights"' in js
    assert "counterweights_started" in js
    assert "counterweight_lens_completed" in js
    assert "counterweights_synthesizing" in js
    assert "data-run-counterweights" in js
    assert "Counterweights (all 3 lenses)" in js
    assert "cw-lens-row" in css and "cw-lens-detail" in css
    opinion_js = (JS_DIR / "opinion.js").read_text(encoding="utf-8")
    for jargon in ("unanchored", "ThreadPoolExecutor", "KV cache", "TrustTier", "Stage 4"):
        assert jargon not in opinion_js, f"Internal jargon leaked into opinion.js: {jargon}"

    # Cold-eye Option A regression locks (#7, #8, #9, #10)
    assert "if (data.reply_text) op.replyText = data.reply_text;" in opinion_js
    assert "if (data.reply_text && !op.replyText)" not in opinion_js
    streams_js = (JS_DIR / "streams.js").read_text(encoding="utf-8")
    assert "runObj.error = errMsg;" in streams_js
    attachments_js = (JS_DIR / "attachments.js").read_text(encoding="utf-8")
    assert "!lp || !lp.text || state.ephemeralMode" in attachments_js
    composer_js = (JS_DIR / "composer.js").read_text(encoding="utf-8")
    assert "attachLocalFileBatch" in composer_js
    assert "Add a short question or instruction" in composer_js
    folio_memory_js = (JS_DIR / "folio_memory.js").read_text(encoding="utf-8")
    assert "hooks.removePendingAttachment(targetId)" in folio_memory_js


def test_stratum_rename_and_0hz_update_check_frontend_contracts() -> None:
    """Lock Stratum v1.0 branding, X-Stratum-Session-Token perimeter parity, and 0Hz update check."""
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
    css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")
    manifest = (WEB_DIR / "manifest.webmanifest").read_text(encoding="utf-8")
    _, js = _load_all_js()

    assert "<title>Stratum</title>" in html
    assert '<span class="wordmark">Stratum</span>' in html
    assert '"name": "Stratum"' in manifest
    assert 'meta[name="stratum-session-token"]' in js
    assert "X-Stratum-Session-Token" in js
    assert "update_available" in js
    assert "pip install -U stratum-ai" in js

    for label, text in (("index.html", html), ("styles.css", css), ("manifest.webmanifest", manifest), ("web/js/*.js", js)):
        assert not re.search(r"stack[_ -]?harness", text, re.IGNORECASE), f"Stale Stack Harness branding in {label}"
        assert "X-Harness-Session-Token" not in text, f"Stale perimeter header in {label}"
        assert "harness-session-token" not in text, f"Stale meta token name in {label}"
