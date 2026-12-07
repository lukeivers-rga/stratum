"""Real headless-Chromium E2E coverage for Option A (v1.0 Finish):
1. Multimodal Context Intake (Cmd+V paste, drag-drop, local file picker, click-to-inspect thumbnails/PDFs,
   Open larger in Folio preview, SVG & magic-byte spoof rejection, Off-the-Record privacy wall, Step 0 delivery).
2. Parallel Multi-Lens Counterweights inside existing Second opinion... right-Folio #opinion-pane
   (live per-lens rows, partial-lens failure resilience, structured synthesis, collapsible lens details,
   Fold findings back, narrow-viewport layout).

Runs at $0.00 live LLM spend via pure-stdlib CDP (`tests/e2e_browser.py`).
"""
from __future__ import annotations

import base64
import json
import struct
import zlib
from pathlib import Path
from typing import Any

from e2e_browser import (
    E2EHarnessServer,
    HeadlessBrowser,
    ScriptedE2EBackend,
    ScriptedTurn,
)


def _make_minimal_png(width: int = 2, height: int = 2) -> bytes:
    """Build a real, valid RGB PNG using pure stdlib struct + zlib."""
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack("!I", len(data)) + tag + data + struct.pack("!I", crc)

    ihdr = struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_rows = b"".join(b"\x00" + (b"\x40\x90\xd0" * width) for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw_rows))
        + _chunk(b"IEND", b"")
    )


def _make_minimal_pdf(pages: int = 2) -> bytes:
    """Build a minimal valid PDF header + page markers for magic-byte & page-count checks."""
    page_objs = "\n".join(
        f"{i + 1} 0 obj << /Type /Page /Contents {i + 10} 0 R >> endobj"
        for i in range(pages)
    )
    return f"%PDF-1.4\n{page_objs}\n%%EOF\n".encode("ascii")


def test_option_a_multimodal_paste_drop_picker_inspect_and_privacy_wall(tmp_path: Path) -> None:
    """Real Chromium E2E: Cmd+V screenshot paste, drag-drop PDF, file picker, click-to-inspect, spoof/SVG block, Off-the-Record wall."""
    png_bytes = _make_minimal_png(2, 2)
    pdf_bytes = _make_minimal_pdf(pages=2)
    png_b64 = base64.b64encode(png_bytes).decode("ascii")
    pdf_b64 = base64.b64encode(pdf_bytes).decode("ascii")
    spoof_b64 = base64.b64encode(b"<html><script>alert('xss')</script></html>").decode("ascii")
    svg_b64 = base64.b64encode(b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>").decode("ascii")

    backend = ScriptedE2EBackend()
    backend.enqueue(ScriptedTurn(reply="Reviewed the attached screenshot and 2-page PDF specification."))

    with (
        E2EHarnessServer(tmp_path, backend=backend) as srv,
        HeadlessBrowser(viewport=(1440, 960)) as page,
    ):
        page.goto(srv.url)

        # Verify Stratum branding, perimeter meta tag, strictly 3 Folio tabs, and universal multi-file local picker
        assert page.eval_js("document.title") == "Stratum"
        assert page.text_content(".wordmark").strip() == "Stratum"
        assert len(str(page.get_attribute('meta[name="stratum-session-token"]', "content") or "")) >= 16
        assert page.count('[data-folio-tab]') == 3
        assert page.eval_js('document.querySelector("#attach-local-file").multiple') is True
        assert not page.get_attribute("#attach-local-file", "accept")

        # Verify 0Hz quiet update_available note inside Inspect -> Working Preferences (zero modals/banners at rest)
        assert srv.runtime is not None
        page.open_inspect_tab("preferences")
        assert "Update available" not in page.text_content("#pref-connection-summary")
        srv.runtime._update_available = {
            "current_version": "1.0.0",
            "latest_version": "1.2.0",
            "upgrade_command": "pip install -U git+https://github.com/lukeivers/stratum.git",
        }
        page.click("#btn-folio-refresh")
        page.wait_for_text(
            "#pref-connection-summary",
            "Update available: v1.2.0 (pip install -U git+https://github.com/lukeivers/stratum.git)",
        )
        assert not page.is_visible("#onboarding-backdrop")
        page.click("#btn-folio-close")

        # 1. Cmd+V screenshot paste via clipboardData.items (macOS/Chrome screenshot shape)
        page.eval_js(
            f"""(() => {{
                const bin = atob({json.dumps(png_b64)});
                const arr = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i += 1) arr[i] = bin.charCodeAt(i);
                const f = new File([arr], "screenshot.png", {{ type: "image/png" }});
                const ev = new Event("paste", {{ bubbles: true, cancelable: true }});
                Object.defineProperty(ev, "clipboardData", {{
                    value: {{
                        files: [],
                        items: [{{ kind: "file", type: "image/png", getAsFile: () => f }}],
                        getData: () => "",
                    }},
                }});
                document.querySelector("#prompt-input").dispatchEvent(ev);
            }})()"""
        )
        page.wait_for_selector('.attach-chip[data-doc-type="image"]', visible=True)
        page.wait_for_selector('.attach-chip[data-doc-type="image"] .attach-chip-thumb', visible=True)
        assert "tok" in page.text_content('.attach-chip[data-doc-type="image"]')

        # Click chip to inspect inline thumbnail + dimensions + Open larger in Folio preview
        page.click('.attach-chip[data-doc-type="image"] .attach-chip-inspect')
        page.wait_for_selector("#attach-chip-inspector .attach-inspector-thumb", visible=True)
        page.wait_for(
            '(() => { const img = document.querySelector("#attach-chip-inspector .attach-inspector-thumb"); return img && img.complete && img.naturalWidth === 2 && img.src.startsWith("blob:"); })()',
            desc="inspected PNG blob thumbnail loaded",
        )
        assert "2x2 px" in page.text_content("#attach-chip-inspector")

        # Open larger routes cleanly into existing #preview-pane (zero modal lightbox)
        page.click('#attach-chip-inspector [data-open-media-preview]')
        page.wait_for_selector("#preview-pane .preview-image", visible=True)
        page.wait_for(
            '(() => { const img = document.querySelector("#preview-pane .preview-image"); return img && img.complete && img.naturalWidth === 2 && img.src.startsWith("blob:"); })()',
            desc="Folio preview image loaded",
        )
        page.click("#btn-folio-close")
        page.wait_for_hidden("#preview-pane")

        # 2. Drag-and-drop PDF onto composer box
        page.eval_js(
            f"""(() => {{
                const bin = atob({json.dumps(pdf_b64)});
                const arr = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i += 1) arr[i] = bin.charCodeAt(i);
                const f = new File([arr], "spec.pdf", {{ type: "application/pdf" }});
                const dt = new DataTransfer();
                dt.items.add(f);
                const ev = new DragEvent("drop", {{ bubbles: true, cancelable: true, dataTransfer: dt }});
                document.querySelector("#composer-box").dispatchEvent(ev);
            }})()"""
        )
        page.wait_for_selector('.attach-chip[data-doc-type="pdf"]', visible=True)
        assert "PDF" in page.text_content('.attach-chip[data-doc-type="pdf"]')
        page.click('.attach-chip[data-doc-type="pdf"] .attach-chip-inspect')
        page.wait_for_selector("#attach-chip-inspector .attach-pdf-meta", visible=True)
        assert "2 pages" in page.text_content("#attach-chip-inspector")
        page.click('[data-close-attach-inspector="true"]')
        page.wait_for_hidden("#attach-chip-inspector")

        # 3. Local file picker attaches a second PNG via #attach-local-file
        page.eval_js(
            f"""(() => {{
                const bin = atob({json.dumps(png_b64)});
                const arr = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i += 1) arr[i] = bin.charCodeAt(i);
                const f = new File([arr], "diagram.png", {{ type: "image/png" }});
                const dt = new DataTransfer();
                dt.items.add(f);
                const inp = document.querySelector("#attach-local-file");
                inp.files = dt.files;
                inp.dispatchEvent(new Event("change", {{ bubbles: true }}));
            }})()"""
        )
        page.wait_for('document.querySelectorAll(".attach-chip").length === 3', desc="3 attachment chips present")

        # 4. Mixed batch drop ([bad.svg, good.png]) preserves rejection banner while attaching valid file (#10)
        page.eval_js(
            f"""(() => {{
                const bSvg = atob({json.dumps(svg_b64)});
                const aSvg = new Uint8Array(bSvg.length);
                for (let i = 0; i < bSvg.length; i += 1) aSvg[i] = bSvg.charCodeAt(i);
                const bPng = atob({json.dumps(png_b64)});
                const aPng = new Uint8Array(bPng.length);
                for (let i = 0; i < bPng.length; i += 1) aPng[i] = bPng.charCodeAt(i);
                const dt = new DataTransfer();
                dt.items.add(new File([aSvg], "bad.svg", {{ type: "image/svg+xml" }}));
                dt.items.add(new File([aPng], "mixed-ok.png", {{ type: "image/png" }}));
                document.querySelector("#composer-box").dispatchEvent(new DragEvent("drop", {{ bubbles: true, cancelable: true, dataTransfer: dt }}));
            }})()"""
        )
        page.wait_for('document.querySelectorAll(".attach-chip").length === 4', desc="valid file in mixed batch attached")
        page.wait_for_text("#error-banner-copy", "SVG")

        # Clicking Send with attachments but empty text guides user calmly instead of silent no-op (#10)
        page.click("#btn-send")
        page.wait_for_text("#whisper-phase", "Add a short question")

        # Spoofed PNG rejected cleanly by server magic bytes
        page.eval_js(
            f"""(() => {{
                const bin = atob({json.dumps(spoof_b64)});
                const arr = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i += 1) arr[i] = bin.charCodeAt(i);
                const f = new File([arr], "spoof.png", {{ type: "image/png" }});
                const dt = new DataTransfer();
                dt.items.add(f);
                document.querySelector("#composer-box").dispatchEvent(new DragEvent("drop", {{ bubbles: true, cancelable: true, dataTransfer: dt }}));
            }})()"""
        )
        page.wait_for(
            '(() => { const el = document.querySelector("#error-banner-copy"); return el && !document.querySelector("#error-banner").hidden && (el.textContent || "").length > 5 && !(el.textContent || "").includes("SVG"); })()',
            desc="server magic-byte rejection surfaced",
        )
        assert page.count(".attach-chip") == 4
        assert not page.dialogs, f"Unexpected JS alert/dialog from spoofed file: {page.dialogs}"

        # Forgetting an attached note from Inspect -> Memory removes its stale composer chip (#10)
        page.open_inspect_tab("memory")
        page.wait_for_text("#folio-files-list", "mixed-ok.png")
        page.eval_js(
            """(() => {
                const rows = Array.from(document.querySelectorAll("#folio-files-list li"));
                const row = rows.find((li) => (li.textContent || "").includes("mixed-ok.png"));
                const btn = row && row.querySelector('[data-open-forget^="note:"]');
                if (btn) btn.click();
            })()"""
        )
        page.wait_for_selector('[data-confirm-forget="forget_memory"]', visible=True)
        page.click('[data-confirm-forget="forget_memory"]')
        page.wait_for('document.querySelectorAll(".attach-chip").length === 3', desc="forgotten note removed from pending chips")
        page.click("#btn-folio-close")

        # 5. Send message with attached PNGs + PDF and verify canonical multimodal blocks reach backend Step 0
        page.send_chat("Summarize the attached screenshot and PDF.")
        page.wait_for_text("#chat-inner", "Reviewed the attached screenshot and 2-page PDF specification.")
        page.wait_for_hidden("#composer-attachments")

        user_calls = [c for c in backend.calls if any(isinstance(st.get("content"), list) for st in c["input_steps"])]
        assert user_calls, "Expected backend call with multimodal content blocks"
        step_contents = [
            blk
            for st in user_calls[-1]["input_steps"]
            if st.get("type") in ("user_input", "user") and isinstance(st.get("content"), list)
            for blk in st["content"]
            if isinstance(blk, dict)
        ]
        block_types = {b.get("type") for b in step_contents}
        assert "image" in block_types, f"Missing image block in Step 0: {block_types}"
        assert "document" in block_types, f"Missing PDF document block in Step 0: {block_types}"

        # 6. Large-paste bar hides immediately when toggling into Off the record (#9) & drop blocked
        page.eval_js(
            """(() => {
                const big = "x".repeat(4500);
                const ev = new Event("paste", { bubbles: true, cancelable: true });
                Object.defineProperty(ev, "clipboardData", {
                    value: { files: [], items: [], getData: (t) => (t === "text/plain" ? big : "") },
                });
                document.querySelector("#prompt-input").dispatchEvent(ev);
            })()"""
        )
        page.wait_for_selector("#large-paste-bar", visible=True)
        page.click("#btn-ephemeral-toggle")
        page.wait_for_hidden("#large-paste-bar")
        assert page.eval_js('document.querySelector("#btn-attach-toggle").disabled') is True
        page.eval_js(
            f"""(() => {{
                const bin = atob({json.dumps(png_b64)});
                const arr = new Uint8Array(bin.length);
                for (let i = 0; i < bin.length; i += 1) arr[i] = bin.charCodeAt(i);
                const f = new File([arr], "secret.png", {{ type: "image/png" }});
                const dt = new DataTransfer();
                dt.items.add(f);
                document.querySelector("#composer-box").dispatchEvent(new DragEvent("drop", {{ bubbles: true, cancelable: true, dataTransfer: dt }}));
            }})()"""
        )
        page.wait_for_text("#error-banner-copy", "Off the record")
        assert page.count(".attach-chip") == 0

        assert page.eval_js("window.localStorage.length + window.sessionStorage.length") == 0
        page.assert_clean(allowed_http_errors=(("/api/memory/attach", 400),))


def test_option_a_counterweights_parallel_lenses_partial_failure_and_fold_back(tmp_path: Path) -> None:
    """Real Chromium E2E: 1-click Counterweights inside #opinion-pane, partial lens failure, synthesis, fold-back, narrow viewport."""
    def _handler(call_info: dict[str, Any]) -> ScriptedTurn:
        prompt = call_info.get("last_user") or ""
        sys_inst = call_info.get("system_instruction") or ""
        combined = (sys_inst + "\n" + prompt).lower()
        if "lens_report" in combined or "sharpest disagreements" in combined:
            return ScriptedTurn(
                reply=(
                    "### Agreements\n"
                    "- Both lenses flag dual-key rotation window as required.\n\n"
                    "### Sharpest Disagreements\n"
                    "- Reliability prioritizes zero-downtime rollout; Plain-English Editor pushes for simpler cutover docs.\n\n"
                    "### Blind Spots & Open Risks\n"
                    "- Revocation propagation delay across edge caches is untested."
                )
            )
        if "security auditor" in combined or "security_auditor" in combined:
            raise RuntimeError("Simulated upstream timeout on security lens")
        if "reliability engineer" in combined or "reliability_engineer" in combined:
            return ScriptedTurn(reply="Reliability lens: add staged dual-key verification and rollback metrics.")
        if "plain-english editor" in combined or "plain_english_editor" in combined:
            return ScriptedTurn(reply="Plain-English lens: state the cutover deadline and rollback owner in sentence one.")
        return ScriptedTurn(reply="Draft migration plan: rotate signing keys over 24 hours with a staged canary.")

    backend = ScriptedE2EBackend(handler=_handler)

    with (
        E2EHarnessServer(tmp_path, backend=backend) as srv,
        HeadlessBrowser(viewport=(1440, 960)) as page,
    ):
        page.goto(srv.url)
        assert page.count('[data-folio-tab]') == 3

        # Send initial turn so we have an assistant message to review
        page.send_chat("Draft an auth token rotation plan.")
        page.wait_for_text("#chat-inner", "rotate signing keys over 24 hours")

        # Open turn action menu -> Second opinion... -> Counterweights (all 3 lenses)
        page.click('article.msg-assistant [data-open-turn-menu]')
        page.click('[data-open-lens-picker]')
        page.wait_for_selector('[data-run-counterweights="true"]', visible=True)
        page.click('[data-run-counterweights="true"]')

        # Verify right-Folio #opinion-pane shows parallel lens rows, partial-failure notice, and structured synthesis
        page.wait_for_selector("#opinion-pane", visible=True)
        page.wait_for_text("#opinion-body", "Sharpest Disagreements", timeout_s=15.0)
        assert page.count(".cw-lens-row") == 3
        assert page.count('.cw-lens-row[data-status="completed"]') == 2
        assert page.count('.cw-lens-row[data-status="error"]') == 1
        assert "could not finish" in page.text_content(".cw-notice")
        assert "Agreements" in page.text_content(".cw-synthesis")
        assert "Blind Spots" in page.text_content(".cw-synthesis")

        # Expand collapsible per-lens detail
        page.click('.cw-lens-detail[data-cw-detail="reliability_engineer"] summary')
        page.wait_for_text('.cw-lens-detail[data-cw-detail="reliability_engineer"]', "dual-key verification")

        # Fold findings back into topic
        page.wait_for_selector("#btn-fold-opinion-back", visible=True)
        page.click("#btn-fold-opinion-back")
        page.wait_for_text("#opinion-meta", "folded into topic")
        page.wait_for_hidden("#btn-fold-opinion-back")
        page.wait_for_text("#chat-inner", "Second opinion findings")

        # Narrow viewport check (390x844): opinion pane stays legible without horizontal overflow
        page._ws.send(
            "Emulation.setDeviceMetricsOverride",
            {"width": 390, "height": 844, "deviceScaleFactor": 1, "mobile": True},
        )
        overflow = page.eval_js(
            '(() => { const el = document.querySelector("#opinion-scroll"); return el ? (el.scrollWidth - el.clientWidth) : 0; })()'
        )
        assert int(overflow or 0) <= 4, f"Unexpected horizontal overflow in #opinion-pane at 390px: {overflow}px"

        assert page.eval_js("window.localStorage.length + window.sessionStorage.length") == 0
        page.assert_clean()
