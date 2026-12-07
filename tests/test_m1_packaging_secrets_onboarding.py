"""Milestone M1 tests: Apache-2.0 OSS hygiene, packaged assets, cross-platform secrets, and onboarding API."""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

from stratum import secrets as sh_secrets
from stratum.approvals import CommandRiskClassifier
from stratum.assets import ASSETS_ROOT, PACKS_DIR, PROMPTS_DIR, SKILLS_DIR
from stratum.prompts import PACKAGE_PROMPTS_DIR, PromptStackLoader
from stratum.server import HarnessServerState, create_server
from stratum.skills import DEFAULT_SKILLS_DIR, SkillRegistry, lint_skills
from stratum.stacks import DEFAULT_PACKS_DIR, PackRegistry
from stratum.tools import ImmutablePathBlockedError, WorkspaceTools

REPO_ROOT = Path(__file__).resolve().parents[1]


def _http_call(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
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
        with urllib.request.urlopen(req, timeout=5) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return int(exc.code), json.loads(exc.read().decode("utf-8"))


def test_oss_foundation_files_and_zero_em_dashes() -> None:
    """Verify Apache-2.0 OSS files, Zone A/B spine docs, retired demos/, and zero em dashes."""
    for name in (
        "LICENSE",
        "NOTICE",
        "CODE_OF_CONDUCT.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "CHANGELOG.md",
        "PRODUCT.md",
        "ARCHITECTURE.md",
        ".gitignore",
        "pyproject.toml",
    ):
        fp = REPO_ROOT / name
        assert fp.is_file(), f"Missing required OSS file: {name}"
        text = fp.read_text(encoding="utf-8")
        assert "\u2014" not in text, f"Forbidden em dash in {name}"
        assert not re.search(r"/Users/[A-Za-z0-9._-]+", text), f"Personal path leak in {name}"

    license_text = (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")
    assert "Apache License" in license_text
    assert "to the following boilerplate notice" not in license_text
    assert not (REPO_ROOT / "docs" / "oss-harness-source-teardown.md").exists()
    pyproj = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'license = "Apache-2.0"' in pyproj
    assert "assets/packs/*.json" in pyproj
    assert "assets/prompts/personas/*.md" in pyproj
    assert "assets/skills/*.json" in pyproj
    assert not (REPO_ROOT / "demos").exists(), "Retired PoC demos/ directory must stay pruned"
    assert not (REPO_ROOT / "match3.html").exists(), "Stray match3.html must stay pruned"


def test_packaged_assets_single_source_and_cwd_independence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Packaged assets resolve via importlib.resources from any CWD with zero root duplicates."""
    assert not (REPO_ROOT / "packs").exists()
    assert not (REPO_ROOT / "prompts").exists()
    assert not (REPO_ROOT / "skills").exists()

    assert DEFAULT_PACKS_DIR == PACKS_DIR
    assert PACKAGE_PROMPTS_DIR == PROMPTS_DIR
    assert DEFAULT_SKILLS_DIR == SKILLS_DIR
    assert ASSETS_ROOT.is_dir()

    monkeypatch.chdir(tmp_path)
    packs = PackRegistry().list_packs()
    assert len(packs) >= 3
    skills = SkillRegistry().list_skills()
    assert len(skills) >= 3
    assert lint_skills(skills)["passed"] is True

    loader = PromptStackLoader(config_dir=tmp_path / "cfg", workspace_root=tmp_path)
    compiled = loader.compile(tier="work")
    assert compiled.persona_slug == "chief_of_staff"
    assert len(loader.list_persona_slugs()) >= 3


def test_cross_platform_secrets_storage_permissions_and_denylists(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify env, macOS keychain, Linux secret-tool, and atomic 0600 file fallback + security walls."""
    cfg_dir = tmp_path / "cfg"
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("STRATUM_CONFIG_DIR", str(cfg_dir))

    # 1. File fallback when OS keyring CLI is unavailable (never leaks secret in errors)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sh_secrets.shutil, "which", lambda _cmd: None)
    assert sh_secrets.detect_storage_backend()[0] == "file"

    fake_secret = "test_fake_key_alpha_9911"
    used_backend = sh_secrets.store_api_key(fake_secret, config_dir=cfg_dir)
    assert used_backend == "file"
    sec_file = cfg_dir / sh_secrets.SECRETS_FILENAME
    assert sec_file.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(sec_file.stat().st_mode) == 0o600
    assert sh_secrets.load_api_key_with_source(config_dir=cfg_dir) == (fake_secret, "file")

    # Rejects control/newline injection without echoing raw input
    with pytest.raises(ValueError) as bad_exc:
        sh_secrets.store_api_key("bad\nsecret_value_123", config_dir=cfg_dir)
    assert "secret_value_123" not in str(bad_exc.value)

    # Rejects symlink escape for secrets.json
    assert sh_secrets.delete_api_key(config_dir=cfg_dir) is True
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"GEMINI_API_KEY": "symlink_poison"}), encoding="utf-8")
    sec_file.symlink_to(outside)
    with pytest.raises(RuntimeError) as missing_exc:
        sh_secrets.load_api_key(config_dir=cfg_dir)
    assert "symlink_poison" not in str(missing_exc.value)
    sec_file.unlink()

    # 2. macOS Keychain writes via stdin pipe (secret NOT on argv!)
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(sh_secrets.shutil, "which", lambda cmd: "/usr/bin/security" if cmd == "security" else None)
    recorded_calls: list[tuple[list[str], str | None]] = []

    def _fake_run(argv: list[str], **kwargs: Any) -> mock.Mock:
        recorded_calls.append((list(argv), kwargs.get("input")))
        if argv[:2] == ["security", "-i"]:
            return mock.Mock(returncode=0, stdout="", stderr="")
        if argv[:2] == ["security", "find-generic-password"]:
            return mock.Mock(returncode=0, stdout=fake_secret + "\n", stderr="")
        return mock.Mock(returncode=0, stdout="", stderr="")

    with mock.patch("subprocess.run", side_effect=_fake_run):
        assert sh_secrets.store_api_key(fake_secret, config_dir=cfg_dir) == "keychain"
        assert recorded_calls[0][0] == ["security", "-i"]
        assert fake_secret not in " ".join(recorded_calls[0][0])
        assert fake_secret in (recorded_calls[0][1] or "")
        assert sh_secrets.load_api_key_with_source(config_dir=cfg_dir) == (fake_secret, "keychain")

    # 3. Linux secret-tool uses stdin pipe
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sh_secrets.shutil, "which", lambda cmd: "/usr/bin/secret-tool" if cmd == "secret-tool" else None)
    recorded_calls.clear()

    def _fake_linux_run(argv: list[str], **kwargs: Any) -> mock.Mock:
        recorded_calls.append((list(argv), kwargs.get("input")))
        if argv[:2] == ["secret-tool", "store"]:
            return mock.Mock(returncode=0, stdout="", stderr="")
        if argv[:2] == ["secret-tool", "lookup"]:
            return mock.Mock(returncode=0, stdout=fake_secret + "\n", stderr="")
        return mock.Mock(returncode=0, stdout="", stderr="")

    with mock.patch("subprocess.run", side_effect=_fake_linux_run):
        assert sh_secrets.store_api_key(fake_secret, config_dir=cfg_dir) == "secret_service"
        assert fake_secret not in " ".join(recorded_calls[0][0])
        assert recorded_calls[0][1] == fake_secret
        assert sh_secrets.load_api_key_with_source(config_dir=cfg_dir) == (fake_secret, "secret_service")

    # 4. Tier-3 command denylist & Immutable Path Wall protect secret stores & onboarding.json
    classifier = CommandRiskClassifier(tmp_path)
    assert classifier.classify("secret-tool lookup service GEMINI_API_KEY").tier == 3
    assert classifier.classify("cat ~/.config/stack-harness/secrets.json").tier == 3
    assert classifier.classify("security dump-keychain").tier == 3
    ws = tmp_path / "ws"
    ws.mkdir()
    wt = WorkspaceTools(ws)
    for blocked in ("secrets.json", "secrets.dpapi.json", "onboarding.json"):
        with pytest.raises(ImmutablePathBlockedError):
            wt.assert_writable_path(blocked)


def test_onboarding_api_flow_security_partial_save_and_latency(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify GET/POST onboarding endpoints, auth wall, non-destructive partial saves, and <15ms latency."""
    ws = tmp_path / "demo_ws"
    ws.mkdir()
    cfg_dir = tmp_path / "user_cfg"
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sh_secrets.shutil, "which", lambda _cmd: None)

    rt = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "st",
        ledger_path=tmp_path / "ledger.json",
        config_dir=cfg_dir,
    )
    server = create_server(host="127.0.0.1", port=0, runtime=rt)
    host, port = server.server_address[:2]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    base = f"http://{host}:{port}"
    auth = {"X-Stratum-Session-Token": rt.session_token, "Origin": base}

    try:
        # 1. Fresh user with no key needs onboarding; no home directory paths exposed
        st_get, ob0 = _http_call(base, "/api/onboarding")
        assert st_get == 200
        assert ob0["needs_onboarding"] is True
        assert ob0["api_key_configured"] is False
        assert ob0["api_key_source"] == "missing"
        assert ob0["workspace_name"] == "demo_ws"
        assert ob0["workspace_path"] == "demo_ws"
        assert "/Users/" not in json.dumps(ob0)

        # Embedded in /api/state (zero waterfall)
        st_state, st_payload = _http_call(base, "/api/state")
        assert st_state == 200
        assert st_payload["onboarding"]["needs_onboarding"] is True

        # 2. Mutating POST without session token fails closed (403)
        st_unauth, _ = _http_call(base, "/api/onboarding/complete", method="POST", body={"global_cap_usd": 10.0})
        assert st_unauth == 403

        # 3. Invalid cap / unknown persona rejected with 400
        st_bad_cap, _ = _http_call(base, "/api/onboarding/complete", method="POST", body={"global_cap_usd": -5}, headers=auth)
        assert st_bad_cap == 400
        st_bad_persona, _ = _http_call(base, "/api/onboarding/complete", method="POST", body={"active_persona": "no_such_voice"}, headers=auth)
        assert st_bad_persona == 400

        # 4. Complete onboarding with key, cap, and persona; key is NEVER echoed back
        fake_key = "test_onboarding_secret_7742"
        st_ok, resp = _http_call(
            base,
            "/api/onboarding/complete",
            method="POST",
            body={"api_key": fake_key, "global_cap_usd": 12.5, "active_persona": "terse_engineer"},
            headers=auth,
        )
        assert st_ok == 200
        raw_resp = json.dumps(resp)
        assert fake_key not in raw_resp
        assert resp["onboarding"]["needs_onboarding"] is False
        assert resp["onboarding"]["completed"] is True
        assert resp["onboarding"]["api_key_configured"] is True
        assert resp["onboarding"]["api_key_source"] == "file"
        assert resp["onboarding"]["global_cap_usd"] == 12.5
        assert resp["onboarding"]["active_persona"] == "terse_engineer"
        assert resp["state"]["budget"]["global_cap_usd"] == 12.5
        assert resp["state"]["prompts"]["active_persona"] == "terse_engineer"
        assert (cfg_dir / "onboarding.json").is_file()
        assert not (ws / "onboarding.json").exists()
        assert not (ws / "secrets.json").exists()

        # 5. Non-destructive partial save (blank api_key preserves stored key!)
        st_part, part = _http_call(
            base,
            "/api/onboarding/complete",
            method="POST",
            body={"api_key": "", "global_cap_usd": 25.0, "active_persona": "sparring_partner"},
            headers=auth,
        )
        assert st_part == 200
        assert part["onboarding"]["api_key_configured"] is True
        assert part["onboarding"]["global_cap_usd"] == 25.0
        assert part["onboarding"]["active_persona"] == "sparring_partner"
        assert sh_secrets.load_api_key(config_dir=cfg_dir) == fake_key

        # 6. Restart picks up persisted cap & completed status (needs_onboarding == False)
        rt2 = HarnessServerState(
            workspace_root=ws,
            state_dir=tmp_path / "st",
            ledger_path=tmp_path / "ledger.json",
            config_dir=cfg_dir,
        )
        assert rt2.global_cap_usd == 25.0
        assert rt2.onboarding_status()["needs_onboarding"] is False

        # 7. /api/health reports package version & GET /api/onboarding median latency < 15ms
        st_h, health = _http_call(base, "/api/health")
        assert st_h == 200 and health["version"]
        samples_ms: list[float] = []
        for _ in range(9):
            t0 = time.perf_counter()
            s, _ = _http_call(base, "/api/onboarding")
            assert s == 200
            samples_ms.append((time.perf_counter() - t0) * 1000.0)
        samples_ms.sort()
        assert samples_ms[len(samples_ms) // 2] < 15.0
    finally:
        server.shutdown()
        server.server_close()
        th.join(timeout=3)


def test_m1_cold_adversary_regressions_jail_denylist_timeouts_keychain_and_dpapi(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Permanent regression suite for every M1 cold-adversary catch (#126 #1..#7)."""
    import ctypes
    from stratum import cli as sh_cli
    from stratum import server as sh_server

    # #1: Wheel install without pyproject.toml jails resolve_safe_path strictly to workspace_root
    fake_site_pkg = tmp_path / "site-packages"
    fake_site_pkg.mkdir()
    other_pkg = fake_site_pkg / "other_pkg"
    other_pkg.mkdir()
    ws = tmp_path / "user_ws"
    ws.mkdir()
    monkeypatch.setattr(sh_server, "PACKAGE_REPO_ROOT", fake_site_pkg)
    rt_wheel = HarnessServerState(
        workspace_root=ws,
        state_dir=tmp_path / "w_st",
        config_dir=tmp_path / "w_cfg",
    )
    assert rt_wheel.repo_root is None
    with pytest.raises(PermissionError):
        rt_wheel.resolve_safe_path(str(other_pkg))
    with pytest.raises(PermissionError):
        rt_wheel.resolve_safe_path("../site-packages/other_pkg")
    assert rt_wheel.resolve_safe_path("other_pkg") == (ws / "other_pkg").resolve()

    # #2: Tier-3 denylist blocks security -i, wrappers (env/sudo), subcommands, and Windows backslashes
    classifier = CommandRiskClassifier(ws)
    for bad_cmd in (
        "security -i",
        "security delete-generic-password -s GEMINI_API_KEY",
        "security find-internet-password -s example.com",
        "env FOO=1 security find-generic-password -s GEMINI_API_KEY -w",
        "sudo secret-tool lookup service GEMINI_API_KEY",
        r"type C:\alice\.config\stack-harness\secrets.json",
    ):
        assert classifier.classify(bad_cmd).tier == 3, f"Expected Tier 3 for: {bad_cmd}"

    # #3: subprocess.TimeoutExpired falls back cleanly (never crashes lookup/store)
    cfg_dir = tmp_path / "timeout_cfg"
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(sh_secrets.shutil, "which", lambda cmd: "/usr/bin/security" if cmd == "security" else None)

    def _timeout_run(*_args: Any, **_kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired(cmd=["security"], timeout=5)

    with mock.patch("subprocess.run", side_effect=_timeout_run):
        assert sh_secrets.store_api_key("fallback_after_timeout_key", config_dir=cfg_dir) == "file"
        assert sh_secrets.load_api_key_with_source(config_dir=cfg_dir) == ("fallback_after_timeout_key", "file")

    # #4: macOS Keychain reads -a stratum before legacy -a stack-harness / -s-only entry
    seen_cmds: list[list[str]] = []

    def _account_priority_run(argv: list[str], **_kwargs: Any) -> mock.Mock:
        seen_cmds.append(list(argv))
        if "-a" in argv and "stratum" in argv:
            return mock.Mock(returncode=0, stdout="replaced_key_value\n", stderr="")
        return mock.Mock(returncode=0, stdout="legacy_old_key\n", stderr="")

    with mock.patch("subprocess.run", side_effect=_account_priority_run):
        val, src = sh_secrets.load_api_key_with_source(config_dir=tmp_path / "empty_cfg")
        assert (val, src) == ("replaced_key_value", "keychain")
        assert seen_cmds[0][:5] == ["security", "find-generic-password", "-a", "stratum", "-s"]

    # #5: Windows DPAPI ctypes struct & prototype declarations prevent 64-bit pointer truncation
    class _DummyFn:
        argtypes: Any = None
        restype: Any = None

    class _DummyWindll:
        class crypt32:
            CryptProtectData = _DummyFn()
            CryptUnprotectData = _DummyFn()

        class kernel32:
            LocalFree = _DummyFn()

    prot, unprot, lfree = sh_secrets._configure_dpapi_prototypes(_DummyWindll)
    assert lfree.argtypes == [ctypes.c_void_p]
    assert lfree.restype is ctypes.c_void_p
    assert prot.argtypes[0] == ctypes.POINTER(sh_secrets._DataBlob)
    assert unprot.argtypes[0] == ctypes.POINTER(sh_secrets._DataBlob)

    # #6 & #7: 0700 config dir, mcp-server global_cap_usd=None, honest cap & DPAPI labels
    rt_wheel.complete_onboarding({"global_cap_usd": 15.0, "skip_api_key": True})
    if os.name == "posix":
        assert stat.S_IMODE((tmp_path / "w_cfg").stat().st_mode) == 0o700
    with pytest.raises(ValueError) as cap_err:
        rt_wheel.complete_onboarding({"global_cap_usd": -1})
    assert "Daily" not in str(cap_err.value)
    assert "Spending cap" in str(cap_err.value)
    assert sh_secrets.STORAGE_LABELS["dpapi"] == "Windows DPAPI (encrypted local store)"
    mcp_args = sh_cli.build_parser().parse_args(["mcp-server"])
    assert mcp_args.global_cap_usd is None

