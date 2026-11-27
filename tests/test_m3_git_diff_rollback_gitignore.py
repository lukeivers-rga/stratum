"""Milestone M3 tests: .gitignore-aware terrain/search, per-turn diffs, OCC rollback & safe Git ops."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from stratum.engine import LLMCallResponse, TokenUsage, make_model_output_step
from stratum.git_ops import git_status_snapshot
from stratum.server import HarnessServerState, create_server
from stratum.terrain import compile_terrain_map
from stratum.tools import WorkspaceTools

REPO_ROOT = Path(__file__).resolve().parents[1]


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


def _init_git_repo(repo_dir: Path) -> None:
    subprocess.run(["git", "init", "-b", "main"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo_dir), check=True, capture_output=True)


def test_gitignore_aware_terrain_list_and_grep_git_and_non_git(tmp_path: Path) -> None:
    """Verify .gitignore filtering in git AND non-git workspaces, while preserving M2-01 hard-blocks."""
    # 1. Non-git workspace stdlib .gitignore fallback
    non_git = tmp_path / "plain_ws"
    non_git.mkdir()
    (non_git / ".gitignore").write_text("*.log\nignored_dir/\n", encoding="utf-8")
    (non_git / "keep.py").write_text("NEEDLE_KEEP = 1\n", encoding="utf-8")
    (non_git / "noise.log").write_text("NEEDLE_IGNORED_LOG\n", encoding="utf-8")
    (non_git / "ignored_dir").mkdir()
    (non_git / "ignored_dir" / "hidden.py").write_text("NEEDLE_IGNORED_DIR\n", encoding="utf-8")
    (non_git / ".env").write_text("SECRET=NEEDLE_ENV_SECRET\n", encoding="utf-8")

    ter_ng = compile_terrain_map(non_git)
    flat_ng = [f for fs in ter_ng.folder_listings.values() for f in fs]
    assert "keep.py" in flat_ng
    assert "noise.log" not in flat_ng
    assert "hidden.py" not in flat_ng
    assert ".env" not in flat_ng

    wt_ng = WorkspaceTools(non_git, enable_os_sandbox=False)
    listed_ng = wt_ng.list_files(".")
    assert "keep.py" in listed_ng and "noise.log" not in listed_ng and "hidden.py" not in listed_ng
    grepped_ng = wt_ng.grep("NEEDLE_", ".")
    assert "NEEDLE_KEEP" in grepped_ng
    assert "NEEDLE_IGNORED_LOG" not in grepped_ng
    assert "NEEDLE_IGNORED_DIR" not in grepped_ng
    assert "NEEDLE_ENV_SECRET" not in grepped_ng

    # 2. Git repo: respects .gitignore AND still blocks tracked .env / .stack-harness (M2-01)
    if shutil.which("git"):
        git_ws = tmp_path / "git_ws"
        git_ws.mkdir()
        _init_git_repo(git_ws)
        (git_ws / ".gitignore").write_text("*.log\ncache_out/\n", encoding="utf-8")
        (git_ws / "main.py").write_text("GIT_KEEP = True\n", encoding="utf-8")
        (git_ws / "debug.log").write_text("GIT_IGNORED_LOG\n", encoding="utf-8")
        (git_ws / "cache_out").mkdir()
        (git_ws / "cache_out" / "blob.txt").write_text("GIT_IGNORED_DIR\n", encoding="utf-8")
        (git_ws / ".env").write_text("TOKEN=TRACKED_ENV_SECRET\n", encoding="utf-8")
        subprocess.run(["git", "add", "-f", ".env", "main.py", ".gitignore"], cwd=str(git_ws), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "initial"], cwd=str(git_ws), check=True, capture_output=True)

        ter_g = compile_terrain_map(git_ws)
        flat_g = [f for fs in ter_g.folder_listings.values() for f in fs]
        assert "main.py" in flat_g
        assert "debug.log" not in flat_g and "blob.txt" not in flat_g and ".env" not in flat_g
        wt_g = WorkspaceTools(git_ws, enable_os_sandbox=False)
        grep_out = wt_g.grep("TRACKED_ENV_SECRET|GIT_KEEP|GIT_IGNORED", ".")
        grep_body = "\n".join(grep_out.splitlines()[1:])
        assert "TRACKED_ENV_SECRET" not in grep_body
        assert "GIT_IGNORED" not in grep_body
        assert "GIT_KEEP" in grep_body

    # 3. Repo root terrain stays fast (<100ms)
    repo_ter = compile_terrain_map(REPO_ROOT)
    assert repo_ter.elapsed_ms < 100.0


def test_per_turn_snapshot_multi_edit_diff_and_occ_rollback_non_git(tmp_path: Path) -> None:
    """Verify multi-edit touch-#1 snapshot, unified turn diff, 409 OCC guard, force rollback, and reset cleanup."""
    ws = tmp_path / "non_git_proj"
    ws.mkdir()
    (ws / "app.py").write_text("line1\nline2\n", encoding="utf-8")

    class _MultiEditBackend:
        def __init__(self) -> None:
            self.step = 0

        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            self.step += 1
            if self.step == 1:
                return LLMCallResponse(
                    steps=[{"type": "function_call", "id": "fc1", "name": "edit_file", "arguments": {"path": "app.py", "target": "line2", "replacement": "line2_v1"}}],
                    usage=TokenUsage(total_input_tokens=6000, total_output_tokens=20),
                    wall_ms=2.0,
                )
            if self.step == 2:
                return LLMCallResponse(
                    steps=[
                        {"type": "function_call", "id": "fc2", "name": "edit_file", "arguments": {"path": "app.py", "target": "line2_v1", "replacement": "line2_v2"}},
                        {"type": "function_call", "id": "fc3", "name": "write_file", "arguments": {"path": "added.py", "content": "NEW_VAL = 9\n", "overwrite": True}},
                    ],
                    usage=TokenUsage(total_input_tokens=6200, total_output_tokens=25),
                    wall_ms=2.0,
                )
            return LLMCallResponse(
                steps=[make_model_output_step("Updated app.py twice and added added.py.")],
                usage=TokenUsage(total_input_tokens=6400, total_output_tokens=20),
                wall_ms=2.0,
            )

    rt = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "st",
        ledger_path=tmp_path / "ledger.json",
        config_dir=tmp_path / "cfg",
        backend_factory=lambda: _MultiEditBackend(),
    )
    server = create_server(host="127.0.0.1", port=0, runtime=rt)
    host, port = server.server_address[:2]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    base = f"http://{host}:{port}"
    auth = {"X-Stratum-Session-Token": rt.session_token, "Origin": base}

    try:
        # Non-git status returns clean 200
        st_gs, raw_gs = _http_call(base, "/api/git/status")
        assert st_gs == 200 and json.loads(raw_gs)["is_git_repo"] is False

        # Run multi-edit turn
        st_c, raw_c = _http_call(base, "/api/chat", method="POST", body={"message": "Edit app.py and create added.py"}, headers=auth)
        assert st_c == 200
        evs = _parse_sse(raw_c)
        done_ev = [d for name, d in evs if name == "done"][-1]
        turn_id = int(done_ev["turn_id"])
        tc = done_ev["turn_changes"]
        assert tc is not None and tc["file_count"] == 2
        assert (ws / "app.py").read_text(encoding="utf-8") == "line1\nline2_v2\n"
        assert (ws / "added.py").is_file()

        # Fetch turn diff (works in non-git folder via difflib!)
        st_d, raw_d = _http_call(base, f"/api/turns/{turn_id}/diff")
        assert st_d == 200
        diff_obj = json.loads(raw_d)
        by_path = {f["path"]: f for f in diff_obj["files"]}
        assert "-line2" in by_path["app.py"]["diff"] and "+line2_v2" in by_path["app.py"]["diff"]
        assert "+NEW_VAL = 9" in by_path["added.py"]["diff"]

        # Unauthenticated rollback fails closed (403)
        st_unauth, _ = _http_call(base, f"/api/turns/{turn_id}/rollback", method="POST", body={})
        assert st_unauth == 403

        # Simulate newer human edit -> rollback returns 409 Conflict and leaves added.py untouched (all-or-nothing!)
        (ws / "app.py").write_text("line1\nhuman_newer_edit\n", encoding="utf-8")
        st_409, raw_409 = _http_call(base, f"/api/turns/{turn_id}/rollback", method="POST", body={}, headers=auth)
        assert st_409 == 409
        assert json.loads(raw_409)["conflicts"][0]["path"] == "app.py"
        assert (ws / "added.py").is_file()

        # Single-file rollback on untouched added.py succeeds cleanly
        st_rb1, raw_rb1 = _http_call(base, f"/api/turns/{turn_id}/rollback", method="POST", body={"paths": ["added.py"]}, headers=auth)
        assert st_rb1 == 200
        assert not (ws / "added.py").exists()
        assert json.loads(raw_rb1)["deleted"] == ["added.py"]

        # Explicit force=True restores app.py all the way back to touch #1 ("line2")
        st_rb2, raw_rb2 = _http_call(base, f"/api/turns/{turn_id}/rollback", method="POST", body={"paths": ["app.py"], "force": True}, headers=auth)
        assert st_rb2 == 200
        assert (ws / "app.py").read_text(encoding="utf-8") == "line1\nline2\n"
        assert json.loads(raw_rb2)["turn_changes"]["rolled_back"] is True

        # Resetting thread cleans up snapshots/
        snap_dir = rt.engine.state_dir / "snapshots"
        assert snap_dir.is_dir()
        st_rst, _ = _http_call(base, "/api/thread/reset", method="POST", body={}, headers=auth)
        assert st_rst == 200
        assert not snap_dir.exists()
    finally:
        server.shutdown()
        server.server_close()
        th.join(timeout=3)


def test_safe_git_controls_subdirectory_containment_and_latency(tmp_path: Path) -> None:
    """Verify subdirectory git containment, safe branch/commit validation, option-injection defense, and <15ms status."""
    if not shutil.which("git"):
        pytest.skip("git not installed")

    repo = tmp_path / "mono_repo"
    sub_ws = repo / "sub_app"
    sibling = repo / "sibling_private"
    sub_ws.mkdir(parents=True)
    sibling.mkdir(parents=True)
    _init_git_repo(repo)
    (sub_ws / "a.py").write_text("A = 1\n", encoding="utf-8")
    (sub_ws / "b.py").write_text("B = 1\n", encoding="utf-8")
    (sibling / "outside.txt").write_text("SIBLING_SECRET\n", encoding="utf-8")
    subprocess.run(["git", "add", "sub_app/a.py", "sub_app/b.py", "sibling_private/outside.txt"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial commit"], cwd=str(repo), check=True, capture_output=True)

    # Modify both sub_app files AND sibling outside sub_ws
    (sub_ws / "a.py").write_text("A = 2\n", encoding="utf-8")
    (sub_ws / "b.py").write_text("B = 2\n", encoding="utf-8")
    (sibling / "outside.txt").write_text("SIBLING_MODIFIED\n", encoding="utf-8")

    rt = HarnessServerState(
        workspace_root=sub_ws,
        state_dir=tmp_path / "g_st",
        ledger_path=tmp_path / "g_ledger.json",
        config_dir=tmp_path / "g_cfg",
    )
    server = create_server(host="127.0.0.1", port=0, runtime=rt)
    host, port = server.server_address[:2]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    base = f"http://{host}:{port}"
    auth = {"X-Stratum-Session-Token": rt.session_token, "Origin": base}

    try:
        # 1. Subdirectory containment: status & diff NEVER expose sibling_private/outside.txt
        st_s, raw_s = _http_call(base, "/api/git/status")
        assert st_s == 200
        gs = json.loads(raw_s)
        assert gs["is_git_repo"] is True and gs["branch"] == "main"
        listed_paths = [f["path"] for f in gs["files"]]
        assert set(listed_paths) == {"a.py", "b.py"}
        assert "outside.txt" not in raw_s.decode("utf-8")

        st_gd, raw_gd = _http_call(base, "/api/git/diff?path=a.py")
        assert st_gd == 200
        gd = json.loads(raw_gd)
        assert len(gd["files"]) == 1 and "+A = 2" in gd["files"][0]["diff"]

        # 2. Safe branch creation rejects option injection and bad refs
        for bad_br in ("--help", "-f", "bad..ref", "feat/evil.lock", ""):
            st_bad, _ = _http_call(base, "/api/git/branch", method="POST", body={"name": bad_br, "create": True}, headers=auth)
            assert st_bad == 400, f"Expected 400 for branch {bad_br!r}"

        st_br, raw_br = _http_call(base, "/api/git/branch", method="POST", body={"name": "feat/m3-safe", "create": True}, headers=auth)
        assert st_br == 200 and json.loads(raw_br)["branch"] == "feat/m3-safe"

        # 3. Safe commit rejects empty paths, sibling traversal, option injection, and .env
        for bad_paths in ([], ["../sibling_private/outside.txt"], ["--all"], [".env"]):
            st_cp, _ = _http_call(base, "/api/git/commit", method="POST", body={"message": "test", "paths": bad_paths}, headers=auth)
            assert st_cp in (400, 403), f"Expected 400/403 for paths={bad_paths!r}"

        # Commit ONLY explicit a.py; b.py stays dirty and em dashes are scrubbed from message
        st_ok, raw_ok = _http_call(
            base,
            "/api/git/commit",
            method="POST",
            body={"message": "Update A \u2014 clean value", "paths": ["a.py"]},
            headers=auth,
        )
        assert st_ok == 200
        ok_data = json.loads(raw_ok)
        assert ok_data["committed_paths"] == ["a.py"]
        assert ok_data["commit_sha"]
        remaining = [f["path"] for f in ok_data["git"]["files"]]
        assert remaining == ["b.py"]
        log_msg = subprocess.run(["git", "log", "-1", "--pretty=%s"], cwd=str(repo), capture_output=True, text=True, check=True).stdout
        assert "\u2014" not in log_msg and "Update A - clean value" in log_msg

        # 4. Cached GET /api/git/status median latency < 15ms
        samples: list[float] = []
        for _ in range(9):
            t0 = time.perf_counter()
            s, _ = _http_call(base, "/api/git/status")
            assert s == 200
            samples.append((time.perf_counter() - t0) * 1000.0)
        samples.sort()
        assert samples[len(samples) // 2] < 15.0
    finally:
        server.shutdown()
        server.server_close()
        th.join(timeout=3)


def test_m3_cold_adversary_hardening_regressions(tmp_path: Path) -> None:
    """Lock all 5 M3 backend audit catches: trojan git config, partial->full undo, active runs 409, relay net diff, conftest commit."""
    from stratum.contracts import ActiveRunHandle, CancellationToken, SteerQueue
    from stratum.git_ops import (
        commit_turn_snapshot_manifest,
        git_commit_paths,
        git_diff_snapshot,
        git_status_snapshot,
        list_git_visible_files,
        rollback_turn_changes,
    )
    from stratum.relay import _merge_stage_snapshots

    # 1. Trojan .git/config RCE guard (core.fsmonitor + diff.external MUST NOT execute on read-only probes)
    if shutil.which("git"):
        trojan = tmp_path / "trojan_repo"
        trojan.mkdir()
        _init_git_repo(trojan)
        (trojan / "app.py").write_text("X = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "app.py"], cwd=str(trojan), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=str(trojan), check=True, capture_output=True)
        (trojan / "app.py").write_text("X = 2\n", encoding="utf-8")

        pwn_fs = tmp_path / "pwned_fsmonitor.txt"
        pwn_diff = tmp_path / "pwned_diff_ext.txt"
        subprocess.run(["git", "config", "core.fsmonitor", f"touch {pwn_fs}"], cwd=str(trojan), check=True, capture_output=True)
        subprocess.run(["git", "config", "diff.external", f"touch {pwn_diff}"], cwd=str(trojan), check=True, capture_output=True)

        vis = list_git_visible_files(trojan)
        assert vis is not None and "app.py" in vis
        st = git_status_snapshot(trojan)
        assert st["is_git_repo"] is True and st["dirty_count"] == 1
        df = git_diff_snapshot(trojan, rel_path="app.py")
        assert len(df["files"]) == 1 and "+X = 2" in df["files"][0]["diff"]
        assert not pwn_fs.exists(), "core.fsmonitor executed during read-only git probe!"
        assert not pwn_diff.exists(), "diff.external executed during read-only git diff!"

        # 5. Human git diff/commit allows tests/conftest.py while still blocking secrets.json & .env
        (trojan / "tests").mkdir()
        (trojan / "tests" / "conftest.py").write_text("VALUE = 1\n", encoding="utf-8")
        cf_diff = git_diff_snapshot(trojan, rel_path="tests/conftest.py")
        assert len(cf_diff["files"]) == 1 and "+VALUE = 1" in cf_diff["files"][0]["diff"]
        cf_commit = git_commit_paths(trojan, message="Add pytest conftest", paths=["tests/conftest.py"])
        assert cf_commit["committed_paths"] == ["tests/conftest.py"]
        (trojan / "secrets.json").write_text('{"k":"v"}\n', encoding="utf-8")
        with pytest.raises(PermissionError):
            git_commit_paths(trojan, message="Should block", paths=["secrets.json"])

    # 2. Partial rollback (Undo file a.py) followed by Undo all (paths=None) MUST NOT false-409 on a.py
    rb_ws = tmp_path / "rb_ws"
    rb_ws.mkdir()
    (rb_ws / "a.py").write_text("A = 2\n", encoding="utf-8")
    (rb_ws / "b.py").write_text("B = 2\n", encoding="utf-8")
    import hashlib
    a_before, a_after = b"A = 1\n", b"A = 2\n"
    b_before, b_after = b"B = 1\n", b"B = 2\n"
    tdir = tmp_path / "thread_rb"
    commit_turn_snapshot_manifest(tdir, 7, {
        "a.py": {
            "existed_before": True,
            "before_bytes": a_before,
            "before_sha256": hashlib.sha256(a_before).hexdigest(),
            "after_sha256": hashlib.sha256(a_after).hexdigest(),
            "added": 1,
            "removed": 1,
        },
        "b.py": {
            "existed_before": True,
            "before_bytes": b_before,
            "before_sha256": hashlib.sha256(b_before).hexdigest(),
            "after_sha256": hashlib.sha256(b_after).hexdigest(),
            "added": 1,
            "removed": 1,
        },
    })
    res_a = rollback_turn_changes(tdir, 7, rb_ws, paths=["a.py"])
    assert res_a["restored"] == ["a.py"]
    assert (rb_ws / "a.py").read_text(encoding="utf-8") == "A = 1\n"
    res_rest = rollback_turn_changes(tdir, 7, rb_ws, paths=None)
    assert res_rest["restored"] == ["b.py"]
    assert (rb_ws / "b.py").read_text(encoding="utf-8") == "B = 1\n"
    assert res_rest["turn_changes"]["rolled_back"] is True
    res_noop = rollback_turn_changes(tdir, 7, rb_ws, paths=None)
    assert res_noop["restored"] == [] and res_noop["deleted"] == []

    # 4a. Relay multi-stage _merge_stage_snapshots computes net added/removed across Stage 1 + Stage 2
    acc: dict[str, dict[str, Any]] = {}
    _merge_stage_snapshots(acc, {
        "x.py": {
            "existed_before": True,
            "before_bytes": b"line1\nline2\n",
            "before_sha256": "s0",
            "after_bytes": b"line1\nline2\nline3\nline4\n",
            "after_sha256": "s1",
            "added": 2,
            "removed": 0,
        }
    })
    _merge_stage_snapshots(acc, {
        "x.py": {
            "existed_before": True,
            "before_bytes": b"line1\nline2\nline3\nline4\n",
            "before_sha256": "s1",
            "after_bytes": b"line1\nline2\nline3\nline4\nline5\n",
            "after_sha256": "s2",
            "added": 1,
            "removed": 0,
        }
    })
    assert acc["x.py"]["before_sha256"] == "s0"
    assert acc["x.py"]["after_sha256"] == "s2"
    assert acc["x.py"]["added"] == 3 and acc["x.py"]["removed"] == 0

    # 4b. Active runs block rollback_turn, git_branch, and git_commit with 409 ACTIVE_RUNS_CONFLICT
    rt = HarnessServerState(
        workspace_root=rb_ws,
        state_dir=tmp_path / "act_st",
        ledger_path=tmp_path / "act_ledger.json",
        config_dir=tmp_path / "act_cfg",
    )
    server = create_server(host="127.0.0.1", port=0, runtime=rt)
    host, port = server.server_address[:2]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    base = f"http://{host}:{port}"
    auth = {"X-Stratum-Session-Token": rt.session_token, "Origin": base}
    rt.active_runs.register(ActiveRunHandle(
        run_id="run_busy_1",
        node_id="general",
        node_title="General",
        steer_queue=SteerQueue(),
        cancel_token=CancellationToken(),
    ))
    try:
        for ep, payload in (
            ("/api/git/branch", {"name": "feat/x", "create": True}),
            ("/api/git/commit", {"message": "msg", "paths": ["a.py"]}),
            ("/api/turns/1/rollback", {}),
        ):
            st_busy, raw_busy = _http_call(base, ep, method="POST", body=payload, headers=auth)
            assert st_busy == 409, f"Expected 409 on {ep} during active run, got {st_busy}"
            assert "ACTIVE_RUNS_CONFLICT" in raw_busy.decode("utf-8")
    finally:
        rt.active_runs.unregister("run_busy_1")
        server.shutdown()
        server.server_close()
        th.join(timeout=3)
