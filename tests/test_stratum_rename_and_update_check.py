"""Stratum v1.0 rename, Keychain/config migration, dual hard-block, and opt-out PyPI update check tests."""
from __future__ import annotations

import io
import json
import os
import stat
import subprocess
import urllib.error
from pathlib import Path
from typing import Any

import pytest

import stratum
from stratum import secrets as secrets_mod
from stratum.server import HarnessServerState
from stratum.update_check import (
    PYPI_UPDATE_URL,
    UPDATE_CACHE_FILENAME,
    check_for_update,
    is_newer_version,
    is_update_check_disabled,
    parse_stable_version,
)
from stratum.workspaces import is_hard_blocked_path


def test_stratum_version_and_keychain_legacy_migration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert stratum.__version__ == "1.0.0"
    assert secrets_mod.DEFAULT_ACCOUNT_NAME == "stratum"
    assert secrets_mod.LEGACY_ACCOUNT_NAME == "stack-harness"
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("STRATUM_CONFIG_DIR", raising=False)

    # 1. macOS Keychain checks -a stratum first, then falls back read-only to -a stack-harness
    seen_cmds: list[list[str]] = []

    def _fake_mac_cmd(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(argv))
        if "-a" in argv and "stack-harness" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="dummy-legacy-keychain-001\n", stderr="")
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="not found")

    monkeypatch.setattr(secrets_mod.sys, "platform", "darwin")
    monkeypatch.setattr(secrets_mod, "_run_secret_cmd", _fake_mac_cmd)
    val, src = secrets_mod.load_api_key_with_source(config_dir=tmp_path / "empty_cfg")
    assert val == "dummy-legacy-keychain-001" and src == "keychain"
    assert seen_cmds[0][:5] == ["security", "find-generic-password", "-a", "stratum", "-s"]
    assert seen_cmds[1][:5] == ["security", "find-generic-password", "-a", "stack-harness", "-s"]

    # 2. Legacy ~/.config/stack-harness fallback triggers ONLY when no explicit config_dir & no STRATUM_CONFIG_DIR
    new_cfg = tmp_path / "home_cfg_stratum"
    old_cfg = tmp_path / "home_cfg_legacy"
    old_cfg.mkdir()
    (old_cfg / "secrets.json").write_text(json.dumps({"GEMINI_API_KEY": "dummy-legacy-file-002"}), encoding="utf-8")
    monkeypatch.setattr(secrets_mod, "DEFAULT_USER_CONFIG_DIR", new_cfg)
    monkeypatch.setattr(secrets_mod, "LEGACY_USER_CONFIG_DIR", old_cfg)
    monkeypatch.setattr(secrets_mod, "_read_macos_keychain", lambda *_a, **_k: None)

    # Explicit config_dir stays 100% isolated (does NOT read legacy home dir)
    isolated = tmp_path / "isolated_cfg"
    isolated.mkdir()
    with pytest.raises(RuntimeError, match="not found"):
        secrets_mod.load_api_key_with_source(config_dir=isolated)

    # Default (no explicit config_dir, no STRATUM_CONFIG_DIR) migrates smoothly from legacy dir
    val2, src2 = secrets_mod.load_api_key_with_source()
    assert val2 == "dummy-legacy-file-002" and src2 == "file"

    # Writes always target Stratum dir (never legacy)
    monkeypatch.setattr(secrets_mod, "_write_macos_keychain", lambda *_a, **_k: False)
    written_src = secrets_mod.store_api_key("dummy-new-stratum-003", config_dir=new_cfg)
    assert written_src == "file"
    assert (new_cfg / "secrets.json").is_file()


def test_dual_hard_blocks_protect_both_stratum_and_legacy_stack_harness(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    s_cfg = tmp_path / "custom_stratum_cfg"
    s_state = tmp_path / "custom_stratum_state"
    l_cfg = tmp_path / "custom_legacy_cfg"
    l_state = tmp_path / "custom_legacy_state"
    for d in (s_cfg, s_state, l_cfg, l_state, ws / ".stratum", ws / ".stack-harness"):
        d.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("STRATUM_CONFIG_DIR", str(s_cfg))
    monkeypatch.setenv("STRATUM_STATE_DIR", str(s_state))
    monkeypatch.setenv("STACK_HARNESS_CONFIG_DIR", str(l_cfg))
    monkeypatch.setenv("STACK_HARNESS_STATE_DIR", str(l_state))

    for target in (
        ws / ".stratum" / "permissions.json",
        ws / ".stack-harness" / "permissions.json",
        s_cfg / "secrets.json",
        s_state / "runtime" / "41960.token",
        l_cfg / "secrets.json",
        l_state / "runtime" / "41960.token",
    ):
        blocked, _reason = is_hard_blocked_path(target)
        assert blocked is True, f"Expected hard-block for {target}"


def test_opt_out_pypi_update_check_security_cache_and_silence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("STRATUM_NO_UPDATE_CHECK", raising=False)
    assert parse_stable_version("1.2.3") == (1, 2, 3)
    assert parse_stable_version("1.2.4rc1") is None
    assert parse_stable_version("1.2.4a1") is None
    assert is_newer_version("1.1.0", "1.0.0") is True
    assert is_newer_version("1.0.0", "1.0.0") is False
    assert is_newer_version("1.1.0rc1", "1.0.0") is False

    # 1. Offline mode and STRATUM_NO_UPDATE_CHECK=1 make ZERO network calls
    calls = {"n": 0}

    def _counting_fetcher(_cur: str) -> str | None:
        calls["n"] += 1
        return "1.2.0"

    assert check_for_update(current_version="1.0.0", config_dir=tmp_path, offline=True, fetcher=_counting_fetcher) is None
    assert calls["n"] == 0
    monkeypatch.setenv("STRATUM_NO_UPDATE_CHECK", "1")
    assert is_update_check_disabled(offline=False) is True
    assert check_for_update(current_version="1.0.0", config_dir=tmp_path, offline=False, fetcher=_counting_fetcher) is None
    assert calls["n"] == 0
    monkeypatch.delenv("STRATUM_NO_UPDATE_CHECK", raising=False)

    # 2. Newer version detected + cached atomically at 0o600 for 24h
    cfg = tmp_path / "cfg"
    res1 = check_for_update(current_version="1.0.0", config_dir=cfg, now=10_000.0, fetcher=_counting_fetcher)
    assert res1 == {
        "current_version": "1.0.0",
        "latest_version": "1.2.0",
        "upgrade_command": "pip install -U stratum-ai",
    }
    assert calls["n"] == 1
    cache_fp = cfg / UPDATE_CACHE_FILENAME
    assert cache_fp.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(cache_fp.stat().st_mode) == 0o600

    # Within 24h TTL: serves from cache with 0 extra fetches
    res2 = check_for_update(current_version="1.0.0", config_dir=cfg, now=10_000.0 + 3600.0, fetcher=_counting_fetcher)
    assert res2 == res1 and calls["n"] == 1
    # Up-to-date current version returns None even with cached 1.2.0
    assert check_for_update(current_version="1.2.0", config_dir=cfg, now=10_000.0 + 3600.0, fetcher=_counting_fetcher) is None

    # 3. Real _fetch_latest_pypi_version blocks redirects and fails silently on 404/network error
    import stratum.update_check as uc_mod

    class _RedirectOpener:
        def open(self, req: Any, timeout: float = 2.0) -> Any:
            assert req.full_url == PYPI_UPDATE_URL and timeout == 2.0
            raise urllib.error.HTTPError(req.full_url, 302, "Redirect blocked", {}, io.BytesIO(b""))

    monkeypatch.setattr(uc_mod.urllib.request, "build_opener", lambda *_a: _RedirectOpener())
    assert uc_mod._fetch_latest_pypi_version("1.0.0") is None

    class _NotFoundOpener:
        def open(self, req: Any, timeout: float = 2.0) -> Any:
            del timeout
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, io.BytesIO(b""))

    monkeypatch.setattr(uc_mod.urllib.request, "build_opener", lambda *_a: _NotFoundOpener())
    assert uc_mod._fetch_latest_pypi_version("1.0.0") is None

    # 4. HarnessServerState exposes update_available=None cleanly in snapshot_state with 0 network calls when backend_factory set
    ws = tmp_path / "ws"
    ws.mkdir()
    rt = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "st",
        ledger_path=tmp_path / "l.json",
        config_dir=tmp_path / "rt_cfg",
        backend_factory=lambda: None,  # type: ignore[arg-type]
    )
    snap = rt.snapshot_state()
    assert "update_available" in snap and snap["update_available"] is None


def test_cold_adversary_regressions_rename_update_cache_linux_delete_and_dynamic_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import stratum.server as server_mod
    import stratum.update_check as uc_mod
    from stratum.prompts import PromptStackLoader
    from stratum.server_preview import _render_runtime_surface_block

    # 1. Runtime surface system prompt uses Stratum Web UI (never stale Stack-Harness)
    surface = _render_runtime_surface_block("demo_ws", offline=False)
    assert "Stratum Web UI" in surface
    assert "stack-harness" not in surface.lower()

    # 2. update_check: corrupt checked_at, NaN/Inf/bool TTL bypass, oversized cache, and symlink chmod protection
    bad_cfg = tmp_path / "bad_cache_cfg"
    bad_cfg.mkdir()
    cache_fp = bad_cfg / UPDATE_CACHE_FILENAME
    for payload in (
        {"checked_at": "corrupt", "latest_version": "9.9.9"},
        {"checked_at": "NaN", "latest_version": "9.9.9"},
        {"checked_at": "Infinity", "latest_version": "9.9.9"},
        {"checked_at": True, "latest_version": "9.9.9"},
        {"checked_at": 10_000.0, "latest_version": ["9.9.9"]},
    ):
        cache_fp.write_text(json.dumps(payload), encoding="utf-8")
        hit, val = uc_mod._read_cached_latest(bad_cfg, now=10_050.0)
        if payload["checked_at"] == 10_000.0:
            assert hit is True and val == ""
        else:
            assert (hit, val) == (False, "")

    cache_fp.write_bytes(b"{" + b" " * (uc_mod.UPDATE_CACHE_MAX_BYTES + 64) + b"}")
    assert uc_mod._read_cached_latest(bad_cfg, now=10_050.0) == (False, "")

    if os.name == "posix":
        real_target = tmp_path / "real_target_dir"
        real_target.mkdir()
        os.chmod(real_target, 0o755)
        sym_cfg = tmp_path / "symlink_cfg"
        sym_cfg.symlink_to(real_target)
        assert uc_mod._safe_cache_path(sym_cfg, create_dir=True) is None
        assert stat.S_IMODE(real_target.stat().st_mode) == 0o755

    # 3. Linux Secret Service delete clears BOTH stratum and legacy stack-harness accounts
    cleared: list[list[str]] = []

    def _fake_linux_cmd(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cleared.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(secrets_mod.sys, "platform", "linux")
    monkeypatch.setattr(secrets_mod.shutil, "which", lambda name: "/usr/bin/secret-tool" if name == "secret-tool" else None)
    monkeypatch.setattr(secrets_mod, "_run_secret_cmd", _fake_linux_cmd)
    assert secrets_mod.delete_api_key(config_dir=tmp_path / "linux_cfg") is True
    assert ["secret-tool", "clear", "service", "GEMINI_API_KEY", "account", "stratum"] in cleared
    assert ["secret-tool", "clear", "service", "GEMINI_API_KEY", "account", "stack-harness"] in cleared

    # 4. HarnessServerState with explicit state_dir & config_dir=None (persist_user_cfg=False) does NOT launch PyPI fetch
    monkeypatch.delenv("STRATUM_CONFIG_DIR", raising=False)
    monkeypatch.delenv("STRATUM_NO_UPDATE_CHECK", raising=False)
    bg_called = {"n": 0}

    def _fail_if_called(**_kw: Any) -> dict[str, str] | None:
        bg_called["n"] += 1
        return None

    monkeypatch.setattr(server_mod, "check_for_update", _fail_if_called)
    ws = tmp_path / "ws_isolated"
    ws.mkdir()
    rt_isolated = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "st_isolated",
        ledger_path=tmp_path / "l_isolated.json",
        config_dir=None,
        backend_factory=None,
        offline_mode=False,
    )
    assert rt_isolated._persist_user_cfg is False
    assert bg_called["n"] == 0

    # 5. PromptStackLoader resolves STRATUM_CONFIG_DIR dynamically after module import
    dyn_cfg = tmp_path / "dynamic_stratum_cfg"
    monkeypatch.setenv("STRATUM_CONFIG_DIR", str(dyn_cfg))
    loader = PromptStackLoader()
    assert loader.config_dir == dyn_cfg.resolve()
