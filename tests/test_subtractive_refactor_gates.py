"""Regression tests for the subtractive architectural refactor (#247).

Covers:
  - Single security choke point + Codex OS sandbox denial classifier (`security.py`)
  - Gemini CLI token-inflation fold guard (`phase_folding.py`)
  - Pure event-sourced node turn projections (`thread_projections.py`)
  - Upgraded 650-line file ceiling + cycle detector without stdlib false positives (`gates.py`)
  - Declarative HTTP routes, `/api/demos` 404 pruning, `/js/*.js` ES module MIME/nosniff,
    and backend-authoritative `turn_state` on `/api/chat` SSE frames (`http_routes.py` + `server_streams.py`)
"""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from stratum.contracts import StackNode
from stratum.engine import LLMCallResponse, TokenUsage, make_model_output_step
from stratum.folding import DistillResult, PhaseFoldingController
from stratum.gates import audit_python_tree
from stratum.permanent_thread import TimelineEvent, project_node_turn_counts, sync_node_projections
from stratum.security import classify_sandbox_denial, resolve_jailed_path, scrub_secrets, scrubbed_subprocess_env
from stratum.server import HarnessServerState, create_server
from tests._http_helpers import http_request as _http_request, parse_sse as _parse_sse


def test_security_sandbox_denial_classifier_and_helpers(tmp_path: Path) -> None:
    # Quick-reject ordinary command errors and app_only mode
    assert classify_sandbox_denial(0, "", "", sandbox_mode="macos_seatbelt") is None
    assert classify_sandbox_denial(2, "usage error", "", sandbox_mode="macos_seatbelt") is None
    assert classify_sandbox_denial(126, "permission denied", "", sandbox_mode="macos_seatbelt") is None
    assert classify_sandbox_denial(127, "command not found", "", sandbox_mode="macos_seatbelt") is None
    assert classify_sandbox_denial(1, "Operation not permitted", "", sandbox_mode="app_only") is None

    # macOS Seatbelt / file-write denial
    denial = classify_sandbox_denial(
        1, "sandbox-exec: /tmp/out.txt: Operation not permitted", "", sandbox_mode="macos_seatbelt",
    )
    assert denial is not None
    assert denial.kind == "filesystem"
    assert "/tmp/out.txt" in denial.denied_path
    assert "SANDBOX_BOUNDARY_DENIED" in denial.format_header()

    # Linux seccomp SIGSYS (128 + 31 = 159)
    seccomp = classify_sandbox_denial(159, "Bad system call (core dumped)", "", sandbox_mode="linux_bwrap")
    assert seccomp is not None
    assert seccomp.kind == "seccomp"

    # Network denial
    net = classify_sandbox_denial(
        1, "curl: (7) Failed to connect: Network is unreachable", "", sandbox_mode="linux_bwrap",
    )
    assert net is not None
    assert net.kind == "network"

    # Jailed path resolution blocks traversal
    (tmp_path / "safe.txt").write_text("ok", encoding="utf-8")
    assert resolve_jailed_path(tmp_path, "safe.txt").name == "safe.txt"
    try:
        resolve_jailed_path(tmp_path, "../escape.txt")
        raise AssertionError("Expected PermissionError for traversal")
    except PermissionError:
        pass

    # Secret scrubbing redacts bearer tokens and API keys
    fake_key = "AIza" + "SyABCDEFGHIJKLMNOPQRSTUVWXYZ1234"
    scrubbed = scrub_secrets(f"Authorization: Bearer super_secret_token_1234567890 {fake_key}")
    assert "super_secret_token_1234567890" not in scrubbed
    assert "AIza" not in scrubbed


def test_gemini_cli_token_inflation_fold_guard() -> None:
    # Inflated summary (>= source_tokens) must abort and keep _phase_steps intact
    def _inflating_distiller(_task: str, _reason: str, transcript: str) -> DistillResult:
        return DistillResult(summary_text=(transcript + "\n") * 5, model="mock-inflater")

    ctrl = PhaseFoldingController(distiller=_inflating_distiller)
    ctrl.start("Short task")
    ctrl.append_user_step("Short note alpha.")
    before_len = len(ctrl._phase_steps)  # noqa: SLF001
    res = ctrl.fold_now(reason="token_budget")
    assert res.aborted_inflation is True
    assert len(ctrl._phase_steps) == before_len  # noqa: SLF001
    assert ctrl.phase_folds == 0

    # Empty summary must also abort safely
    ctrl_empty = PhaseFoldingController(distiller=lambda _t, _r, _tr: DistillResult(summary_text="   ", model="mock"))
    ctrl_empty.start("Another task")
    ctrl_empty.append_user_step("Another step.")
    before_empty = len(ctrl_empty._phase_steps)  # noqa: SLF001
    res_empty = ctrl_empty.fold_now(reason="token_budget")
    assert res_empty.aborted_inflation is True
    assert len(ctrl_empty._phase_steps) == before_empty  # noqa: SLF001


def test_event_sourced_node_projections() -> None:
    ts = "2026-01-01T00:00:00Z"
    events = [
        TimelineEvent(turn_id=1, timestamp=ts, role="user", topic_id="alpha", text="hi"),
        TimelineEvent(turn_id=1, timestamp=ts, role="assistant", topic_id="alpha", text="hello"),
        TimelineEvent(turn_id=2, timestamp=ts, role="user", topic_id="beta", text="next"),
        TimelineEvent(turn_id=3, timestamp=ts, role="user", topic_id="alpha", text="again"),
    ]
    counts = project_node_turn_counts(events)
    assert counts == {"alpha": 2, "beta": 1}

    nodes = {
        "alpha": StackNode(node_id="alpha", title="Alpha", turn_count=99),
        "beta": StackNode(node_id="beta", title="Beta", turn_count=0),
    }
    drift = sync_node_projections(events, nodes)
    assert drift is True
    assert nodes["alpha"].turn_count == 2
    assert nodes["beta"].turn_count == 1
    assert sync_node_projections(events, nodes) is False


def test_gates_file_ceiling_and_stdlib_non_cycle(tmp_path: Path) -> None:
    pkg = tmp_path / "sample_pkg"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    # Ensure `from http.server import BaseHTTPRequestHandler` does NOT create a false cycle with `sample_pkg/server.py`
    (pkg / "routes.py").write_text(
        "from http.server import BaseHTTPRequestHandler\n\ndef ok() -> int:\n    return 1\n",
        encoding="utf-8",
    )
    (pkg / "server.py").write_text(
        "from sample_pkg.routes import ok\n\ndef run() -> int:\n    return ok()\n",
        encoding="utf-8",
    )
    clean = audit_python_tree(pkg)
    assert clean.passed is True
    assert clean.import_cycles == []

    # Large cohesive module (>650 lines) is allowed without artificial file-length splitting
    (pkg / "cohesive_large.py").write_text("\n".join(f"X_{i} = {i}" for i in range(700)) + "\n", encoding="utf-8")
    large_ok = audit_python_tree(pkg)
    assert large_ok.passed is True
    assert not any(v.rule == "file_too_long" for v in large_ok.violations)

    # Raw os.replace outside fs_atomic.py is a hard AST error (H2), while fs_atomic.py itself is allowed
    (pkg / "fs_atomic.py").write_text("import os\n\ndef atomic_write(a: str, b: str) -> None:\n    os.replace(a, b)\n", encoding="utf-8")
    assert audit_python_tree(pkg).passed is True
    (pkg / "raw_io.py").write_text("import os\n\ndef write_bad(a: str, b: str) -> None:\n    os.replace(a, b)\n", encoding="utf-8")
    raw_io_rep = audit_python_tree(pkg)
    assert raw_io_rep.passed is False
    assert any(v.rule == "raw_os_replace" and "raw_io.py" in v.location for v in raw_io_rep.violations)
    (pkg / "raw_io.py").unlink()

    # Cross-object private attribute access (obj._secret) is a hard AST error (H4)
    (pkg / "private_poke.py").write_text(
        "def poke(other: object) -> object:\n    return other._internal\n",
        encoding="utf-8",
    )
    priv_rep = audit_python_tree(pkg)
    assert priv_rep.passed is False
    assert any(v.rule == "cross_object_private_access" and "private_poke.py" in v.location for v in priv_rep.violations)
    (pkg / "private_poke.py").unlink()

    # Central subprocess env scrubber strips interpreter & credential leaks (H1)
    env = scrubbed_subprocess_env(
        base_env={
            "PATH": "/usr/bin",
            "PYTHONPATH": "/evil/site",
            "PYTHONSTARTUP": "/evil/boot.py",
            "GEMINI_API_KEY": "secret-123",
            "OPENAI_API_KEY": "secret-456",
            "CUSTOM_SAFE_VAR": "ok",
        },
        extra={"GIT_TERMINAL_PROMPT": "0"},
    )
    assert env["PATH"] == "/usr/bin"
    assert env["CUSTOM_SAFE_VAR"] == "ok"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    for stripped in ("PYTHONPATH", "PYTHONSTARTUP", "GEMINI_API_KEY", "OPENAI_API_KEY"):
        assert stripped not in env


def test_chat_sse_turn_state_and_static_es_headers(tmp_path: Path) -> None:
    class _MiniBackend:
        def create_interaction(self, **_kwargs: Any) -> LLMCallResponse:
            return LLMCallResponse(
                steps=[make_model_output_step("Short verified answer.")],
                usage=TokenUsage(total_input_tokens=4500, total_cached_tokens=4000, total_output_tokens=12),
                wall_ms=5.0,
            )

    rt = HarnessServerState(
        workspace_root=tmp_path,
        state_dir=tmp_path / "st",
        ledger_path=tmp_path / "ledger.json",
        backend_factory=_MiniBackend,
    )
    srv = create_server(host="127.0.0.1", port=0, runtime=rt)
    host, port = srv.server_address[:2]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base_url = f"http://{host}:{port}"
    try:
        # Pruned demo endpoints return 404
        assert _http_request(base_url, "/api/demos")[0] == 404
        assert _http_request(base_url, "/api/demos/html?file=a.html")[0] == 404

        # Static asset serving strips optional /web/ prefix and sets X-Content-Type-Options: nosniff
        st_idx, hdrs_idx, _ = _http_request(base_url, "/web/index.html")
        assert st_idx == 200
        assert hdrs_idx.get("X-Content-Type-Options") == "nosniff"

        # SSE frames carry backend-authoritative turn_state
        st_chat, _h, raw = _http_request(base_url, "/api/chat", method="POST", json_body={"message": "Check status"})
        assert st_chat == 200
        events = _parse_sse(raw)
        assert events[0][0] == "accepted"
        assert events[0][1]["turn_state"]["phase"] == "routing"
        done_ev = [p for n, p in events if n == "done"][-1]
        assert done_ev["turn_state"]["phase"] == "completed"
        assert done_ev["turn_state"]["seq"] >= 1
        assert done_ev["turn_state"]["anchor_event_id"]
        assert done_ev["turn_state"]["topic_id"]
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=3)
