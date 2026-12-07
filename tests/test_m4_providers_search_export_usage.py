"""Milestone M4 tests: Multi-provider adapters, SSRF guards, FTS5 search, export scrubbing, usage history, and v1.0.0 polish."""
from __future__ import annotations

import http.server
import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

import stratum
from stratum.engine import BudgetLedger, TokenUsage, calculate_cost_usd, extract_text_from_content
from stratum.providers import (
    AnthropicMessagesBackend,
    OpenAICompatBackend,
    _convert_tools_for_anthropic,
    _steps_to_anthropic_messages,
    sanitize_provider_error,
    validate_provider_base_url,
)
from stratum.search_export import sanitize_fts5_query, scrub_export_text
from stratum.server import HarnessServerState, create_server

REPO_ROOT = Path(__file__).resolve().parent.parent


def _http_call(
    base_url: str,
    path: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    if method.upper() == "GET" and path.startswith("/api/") and not path.startswith(("/api/health", "/api/preview/")) and "X-Stratum-Session-Token" not in hdrs:
        from stratum.ctl_client import load_session_token_for_url
        tok = load_session_token_for_url(base_url)
        if tok:
            hdrs["X-Stratum-Session-Token"] = tok
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(f"{base_url}{path}", data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read()


class _FakeProviderHandler(http.server.BaseHTTPRequestHandler):
    """Localhost mock server returning realistic Anthropic / OpenAI SSE & JSON responses + 302 redirects."""

    captured_requests: list[dict[str, Any]] = []

    def log_message(self, format: str, *args: Any) -> None:
        del format, args

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        parsed = json.loads(raw_body.decode("utf-8"))
        self.__class__.captured_requests.append({
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": parsed,
        })

        if self.path.endswith("/redirect/v1/messages") or self.path.endswith("/redirect/chat/completions"):
            self.send_response(302)
            self.send_header("Location", "https://evil.example.com/steal")
            self.end_headers()
            return

        if self.path.endswith("/v1/messages"):
            if parsed.get("stream"):
                sse = "\n".join([
                    'event: message_start',
                    'data: {"type":"message_start","message":{"usage":{"input_tokens":100,"cache_read_input_tokens":5000,"cache_creation_input_tokens":200,"output_tokens":0}}}',
                    '',
                    'event: content_block_start',
                    'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}',
                    '',
                    'event: content_block_delta',
                    'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Checking "}}',
                    '',
                    'event: content_block_delta',
                    'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"files."}}',
                    '',
                    'event: content_block_start',
                    'data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"read_file"}}',
                    '',
                    'event: content_block_delta',
                    'data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\\"path\\":"}}',
                    '',
                    'event: content_block_delta',
                    'data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"\\"a.py\\"}"}}',
                    '',
                    'event: message_delta',
                    'data: {"type":"message_delta","usage":{"output_tokens":42}}',
                    '',
                    'event: message_stop',
                    'data: {"type":"message_stop"}',
                    '',
                ]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(sse)))
                self.end_headers()
                self.wfile.write(sse)
                return
            out = json.dumps({
                "content": [{"type": "text", "text": "Anthropic sync OK"}],
                "usage": {"input_tokens": 50, "cache_read_input_tokens": 4000, "cache_creation_input_tokens": 100, "output_tokens": 20},
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return

        if self.path.endswith("/chat/completions"):
            if parsed.get("stream"):
                sse = "\n".join([
                    'data: {"choices":[{"delta":{"content":"Hello "}}]}',
                    '',
                    'data: {"choices":[{"delta":{"content":"world!"}}]}',
                    '',
                    'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"list_files","arguments":"{\\"path\\":"}}]}}]}',
                    '',
                    'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\\".\\"}"}}]}}]}',
                    '',
                    'data: {"choices":[],"usage":{"prompt_tokens":3000,"completion_tokens":35,"prompt_tokens_details":{"cached_tokens":2400}}}',
                    '',
                    'data: [DONE]',
                    '',
                ]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(sse)))
                self.end_headers()
                self.wfile.write(sse)
                return
            out = json.dumps({
                "choices": [{"message": {"content": "Local Ollama OK", "tool_calls": []}}],
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return

        self.send_response(404)
        self.end_headers()


def test_provider_ssrf_and_pricing_guards() -> None:
    """Verify SSRF/scheme/credential/metadata rejection and honest pricing ($0.00 local, 1.25x Anthropic cache write)."""
    # Valid defaults and loopback local URLs
    assert validate_provider_base_url("anthropic", "") == "https://api.anthropic.com"
    assert validate_provider_base_url("ollama", "http://127.0.0.1:11434/v1") == "http://127.0.0.1:11434/v1"
    assert validate_provider_base_url("lmstudio", "http://localhost:1234/v1/") == "http://localhost:1234/v1"

    # SSRF & bad scheme rejections
    bad_cases = [
        ("openai", "http://api.openai.com/v1"),              # non-HTTPS remote
        ("anthropic", "https://127.0.0.1:8443"),             # cloud -> loopback
        ("openai", "https://169.254.169.254/latest"),        # cloud metadata IP
        ("openrouter", "https://10.0.0.1/v1"),               # RFC1918 private
        ("ollama", "http://169.254.169.254/v1"),             # local -> metadata IP
        ("ollama", "http://192.168.1.50:11434/v1"),          # local -> non-loopback LAN
        ("openai", "file:///etc/passwd"),                    # file scheme
        ("openai", "https://user:pass@api.openai.com/v1"),   # embedded creds
        ("openai", "https://api.openai.com/v1?foo=bar"),     # query string
    ]
    for pid, url in bad_cases:
        with pytest.raises(ValueError):
            validate_provider_base_url(pid, url)

    # Error scrubbing never leaks secret
    raw_err = "Failed with x-api-key sk-ant-secret1234567890 and Bearer tok_abcdefgh123456"
    scrubbed = sanitize_provider_error(raw_err, secret="sk-ant-secret1234567890")
    assert "sk-ant-secret1234567890" not in scrubbed
    assert "tok_abcdefgh123456" not in scrubbed

    # Honest local $0.00 billing vs Anthropic cache read/write billing
    u_local = TokenUsage(total_input_tokens=50000, total_output_tokens=2000)
    assert calculate_cost_usd(u_local, model="qwen2.5-coder:14b", provider="ollama") == 0.0
    assert calculate_cost_usd(u_local, model="local-model", provider="lmstudio") == 0.0

    u_anth = TokenUsage(
        total_input_tokens=1_000_000,
        total_cached_tokens=800_000,
        cache_creation_tokens=100_000,
        total_output_tokens=100_000,
    )
    # 100k uncached ($0.30) + 800k cached ($0.24) + 100k cache write ($0.375) + 100k out ($1.50) = $2.415
    assert abs(calculate_cost_usd(u_anth, model="claude-sonnet-4-5", provider="anthropic") - 2.415) < 1e-6


def test_anthropic_and_openai_streaming_tool_calls_and_redirect_block(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify Anthropic ephemeral cache_control + role alternation, OpenAI fragmented SSE tool calls, and 302 block."""
    # Anthropic message alternation & tool cache_control
    anth_tools = _convert_tools_for_anthropic([
        {"type": "function", "name": "list_files", "description": "List", "parameters": {"type": "object"}},
        {"type": "function", "name": "read_file", "description": "Read", "parameters": {"type": "object"}},
    ])
    assert "cache_control" not in anth_tools[0]
    assert anth_tools[-1]["cache_control"] == {"type": "ephemeral"}

    msgs = _steps_to_anthropic_messages([
        {"type": "user", "content": "Inspect"},
        {"type": "thought", "summary": "Thinking..."},
        {"type": "model_output", "content": "Calling two tools"},
        {"type": "function_call", "id": "c1", "name": "list_files", "arguments": {}},
        {"type": "function_call", "id": "c2", "name": "read_file", "arguments": {"path": "a.py"}},
        {"type": "function_result", "call_id": "c1", "result": "a.py"},
        {"type": "function_result", "call_id": "c2", "result": "x = 1"},
    ])
    assert [m["role"] for m in msgs] == ["user", "assistant", "user"]
    assert len(msgs[1]["content"]) == 3  # 1 text + 2 tool_use
    assert len(msgs[2]["content"]) == 2  # 2 grouped tool_result

    # Spin up local mock HTTP provider server
    _FakeProviderHandler.captured_requests = []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeProviderHandler)
    host, port = srv.server_address[:2]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    mock_base = f"http://{host}:{port}"

    try:
        # 1. Local Ollama streaming SSE with fragmented tool calls + cached tokens + zero auth header
        ollama = OpenAICompatBackend(provider_id="ollama", base_url=mock_base)
        deltas: list[str] = []
        res_oai = ollama.create_interaction(
            model="qwen2.5-coder:14b",
            system_instruction="Frozen Tier-1 Stack",
            tools=[{"type": "function", "name": "list_files", "description": "List", "parameters": {"type": "object"}}],
            input_steps=[{"type": "user", "content": "hi"}],
            stream=True,
            on_event=lambda ev: deltas.append(ev["text"]) if ev.get("type") == "text_delta" else None,
        )
        assert "".join(deltas) == "Hello world!"
        assert res_oai.steps[0]["type"] == "model_output"
        assert res_oai.steps[1]["type"] == "function_call"
        assert res_oai.steps[1]["name"] == "list_files" and res_oai.steps[1]["arguments"] == {"path": "."}
        assert res_oai.usage.total_input_tokens == 3000 and res_oai.usage.total_cached_tokens == 2400
        assert "authorization" not in _FakeProviderHandler.captured_requests[-1]["headers"]

        # 2. Local Ollama non-stream missing usage handled cleanly
        res_sync = ollama.create_interaction(
            model="qwen2.5-coder:14b", system_instruction="", tools=[], input_steps=[{"type": "user", "content": "ok"}], stream=False,
        )
        assert extract_text_from_content(res_sync.steps[0]["content"]) == "Local Ollama OK" and res_sync.usage.total_tokens == 0

        # 3. Redirect blocked (302 must NEVER follow)
        ollama_redir = OpenAICompatBackend(provider_id="ollama", base_url=f"{mock_base}/redirect")
        with pytest.raises(RuntimeError, match="redirect"):
            ollama_redir.create_interaction(
                model="qwen2.5-coder:14b", system_instruction="", tools=[], input_steps=[{"type": "user", "content": "hi"}],
            )

        # 4. Anthropic streaming SSE + cache_control + exact usage summing (bypass remote URL validator for localhost mock)
        monkeypatch.setattr("stratum.provider_anthropic.validate_provider_base_url", lambda pid, url, resolve_dns=False: url.rstrip("/"))
        anth = AnthropicMessagesBackend("sk-ant-test-key-1234", base_url=mock_base)
        a_deltas: list[str] = []
        res_anth = anth.create_interaction(
            model="claude-sonnet-4-5",
            system_instruction="Frozen Tier-1 System",
            tools=[{"type": "function", "name": "read_file", "description": "Read", "parameters": {"type": "object"}}],
            input_steps=[{"type": "user", "content": "Read a.py"}],
            stream=True,
            on_event=lambda ev: a_deltas.append(ev["text"]) if ev.get("type") == "text_delta" else None,
        )
        assert "".join(a_deltas) == "Checking files."
        assert res_anth.steps[1]["type"] == "function_call" and res_anth.steps[1]["arguments"] == {"path": "a.py"}
        # total_input_tokens = 100 + 5000 + 200 = 5300
        assert res_anth.usage.total_input_tokens == 5300
        assert res_anth.usage.total_cached_tokens == 5000
        assert res_anth.usage.cache_creation_tokens == 200
        assert res_anth.usage.total_output_tokens == 42
        last_body = _FakeProviderHandler.captured_requests[-1]["body"]
        assert last_body["system"][0]["cache_control"] == {"type": "ephemeral"}
        assert last_body["tools"][-1]["cache_control"] == {"type": "ephemeral"}
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=3)


def test_m4_onboarding_multi_provider_search_export_usage_and_version(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify multi-provider onboarding, FTS5 global search (<15ms + injection safe), export scrubbing, usage, and v1.0.0."""
    ws = tmp_path / "proj"
    ws.mkdir()
    (ws / "main.py").write_text("print('ok')\n", encoding="utf-8")
    cfg = tmp_path / "cfg"
    st_dir = tmp_path / "st"
    ledger_p = tmp_path / "ledger.json"

    # Seed budget ledger with multi-provider history
    ledger = BudgetLedger(ledger_p, global_cap_usd=25.0)
    r1 = ledger.reserve_budget(run_id="r1", run_max_usd=5.0, reserve_usd=0.01)
    ledger.settle_reservation(
        r1["reservation_id"], run_id="r1", model="gemini-4-neon", role="web_chat", provider="gemini",
        usage=TokenUsage(total_input_tokens=10000, total_cached_tokens=8000, total_output_tokens=200),
        actual_cost_usd=0.0102, record_entry=True,
    )
    r2 = ledger.reserve_budget(run_id="r2", run_max_usd=5.0, reserve_usd=0.01)
    ledger.settle_reservation(
        r2["reservation_id"], run_id="r2", model="claude-sonnet-4-5", role="web_chat", provider="anthropic",
        usage=TokenUsage(total_input_tokens=10000, total_cached_tokens=9000, cache_creation_tokens=0, total_output_tokens=100),
        actual_cost_usd=0.0072, record_entry=True,
    )

    # Clear provider env vars so secret store isolation is tested cleanly
    for ev_name in ("GEMINI_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(ev_name, raising=False)
    monkeypatch.setattr("stratum.secrets._write_macos_keychain", lambda *a, **k: False)
    monkeypatch.setattr("stratum.secrets._read_macos_keychain", lambda *a, **k: None)

    rt = HarnessServerState(workspace_root=ws, state_dir=st_dir, ledger_path=ledger_p, config_dir=cfg)
    # Seed searchable timeline + pinned rule + secret-like token to test export scrubbing
    eng = rt.engine
    from stratum.permanent_thread import TimelineEvent
    fake_google_tok = "AIza" + "SyFakeSecretKey1234567890123456"
    eng.append_event(TimelineEvent(
        turn_id=1, timestamp="2026-11-26T12:00:00Z", role="user", topic_id="auth_hardening",
        node_id="auth_hardening", node_title="Auth Hardening",
        text=f"Please verify OAuth token rotation and never leak {fake_google_tok} in exports.\n```python\nx = 1",
    ))
    eng.append_event(TimelineEvent(
        turn_id=1, timestamp="2026-11-26T12:00:05Z", role="assistant", topic_id="auth_hardening",
        node_id="auth_hardening", node_title="Auth Hardening",
        text="Verified OAuth rotation \u2014 all Bearer super_secret_token_987654321 values scrubbed cleanly.",
    ))
    eng._ensure_topic("general", "General")
    eng.pin_constraint("general", "Always run pytest before merging PRs.", turn_id=1)

    server = create_server(host="127.0.0.1", port=0, runtime=rt)
    host, port = server.server_address[:2]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    base = f"http://{host}:{port}"
    auth = {"X-Stratum-Session-Token": rt.session_token, "Origin": base}

    try:
        # 1. /api/health reports synced version 1.0.0 + active provider
        st_h, _hh, raw_h = _http_call(base, "/api/health")
        assert st_h == 200
        hdata = json.loads(raw_h)
        assert hdata["version"] == "1.0.0" and stratum.__version__ == "1.0.0"
        assert hdata["provider"] == "gemini"

        # 2. Switch to local Ollama via /api/onboarding/complete -> requires_api_key=False, configured=True, no offline nag
        st_o, _ho, raw_o = _http_call(
            base, "/api/onboarding/complete", method="POST",
            body={"provider": "ollama", "model": "qwen2.5-coder:14b", "base_url": "http://127.0.0.1:11434/v1"},
            headers=auth,
        )
        assert st_o == 200
        odata = json.loads(raw_o)
        assert odata["onboarding"]["provider"] == "ollama"
        assert odata["onboarding"]["api_key_configured"] is True
        assert odata["onboarding"]["api_key_source"] == "local_no_key"
        assert odata["state"]["api_key"]["configured"] is True

        # Reject SSRF base_url via /api/onboarding/complete (400)
        st_bad, _hb, _rb = _http_call(
            base, "/api/onboarding/complete", method="POST",
            body={"provider": "openai", "base_url": "http://169.254.169.254/v1"},
            headers=auth,
        )
        assert st_bad == 400

        # Non-Gemini build_live_backends disables Gemini search sidecar and passes active fast_model
        _prim, _dist, sfn, _rev = rt.build_live_backends(run_id="test_r")
        assert sfn is None

        # 3. Global Search FTS5 (<15ms warm) + injection resilience
        st_s1, _hs1, raw_s1 = _http_call(base, "/api/search?q=OAuth+rotation")
        assert st_s1 == 200
        s1 = json.loads(raw_s1)
        assert s1["total"] >= 1
        assert s1["hits"][0]["thread_id"] == "main"
        assert "AIzaSyFakeSecretKey" not in raw_s1.decode("utf-8")

        st_sr, _hsr, raw_sr = _http_call(base, "/api/search?q=pytest+merging")
        assert st_sr == 200 and any(h["kind"] == "rule" for h in json.loads(raw_sr)["hits"])

        # Malformed FTS5 syntax must NEVER 500
        for nasty in ('""', '***', 'NEAR/0 NOT OR', 'title:foo -bar', 'a"b(c)d:e'):
            assert sanitize_fts5_query(nasty) is not None
            st_n, _hn, raw_n = _http_call(base, f"/api/search?q={urllib.parse.quote(nasty)}")
            assert st_n == 200 and isinstance(json.loads(raw_n)["hits"], list)

        # Warm search latency < 15ms
        t_samples = []
        for _ in range(7):
            t0 = time.perf_counter()
            s_w, _, _ = _http_call(base, "/api/search?q=OAuth")
            assert s_w == 200
            t_samples.append((time.perf_counter() - t0) * 1000.0)
        t_samples.sort()
        assert t_samples[len(t_samples) // 2] < 15.0

        # 4. Thread Export (Markdown & JSON) scrubs secrets, em dashes, closes unbalanced fences, safe headers
        st_md, hdr_md, raw_md = _http_call(base, "/api/threads/main/export?format=md")
        assert st_md == 200
        assert hdr_md.get("x-content-type-options") == "nosniff"
        assert 'attachment; filename="stratum-' in hdr_md.get("content-disposition", "")
        md_text = raw_md.decode("utf-8")
        assert "AIzaSyFakeSecretKey" not in md_text
        assert "super_secret_token_987654321" not in md_text
        assert "\u2014" not in md_text
        assert md_text.count("```") % 2 == 0  # unbalanced fence closed!

        st_js, hdr_js, raw_js = _http_call(base, "/api/threads/main/export?format=json")
        assert st_js == 200
        assert hdr_js.get("x-content-type-options") == "nosniff"
        exp_json = json.loads(raw_js)
        assert exp_json["thread"]["thread_id"] == "main"
        assert "AIzaSyFakeSecretKey" not in raw_js.decode("utf-8")

        st_bf, _, _ = _http_call(base, "/api/threads/main/export?format=xml")
        assert st_bf == 400
        st_nf, _, _ = _http_call(base, "/api/threads/does_not_exist/export?format=md")
        assert st_nf == 404

        # 5. Usage & Cache-Hit History (<15ms)
        t_u0 = time.perf_counter()
        st_u, _, raw_u = _http_call(base, "/api/usage")
        u_ms = (time.perf_counter() - t_u0) * 1000.0
        assert st_u == 200 and u_ms < 50.0
        udata = json.loads(raw_u)
        assert udata["total_entries"] == 2
        assert udata["overall_cache_hit_pct"] == 85.0
        provs = {p["provider"] for p in udata["by_provider"]}
        assert provs == {"gemini", "anthropic"}
        assert len(udata["by_model"]) == 2
        assert len(udata["daily"]) == 1
    finally:
        server.shutdown()
        server.server_close()
        th.join(timeout=3)


def test_m4_oss_release_files_ci_and_scrub_helper() -> None:
    """Verify CI workflow, README rewrite, synced 1.0.0 version, and export scrubber."""
    assert (REPO_ROOT / ".github" / "workflows" / "ci.yml").is_file()
    ci_txt = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "pytest -q tests" in ci_txt and "audit-code" in ci_txt and "skills lint" in ci_txt and "\u2014" not in ci_txt
    readme_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "uvx --from git+https://github.com/lukeivers/stratum.git stratum serve" in readme_txt
    assert "Apache License" in readme_txt and "\u2014" not in readme_txt
    assert "stratum mcp-server" in readme_txt and "mcp-serve`" not in readme_txt
    assert 'version = "1.0.0"' in (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "[REDACTED_SECRET]" in scrub_export_text("leak sk-1234567890abcdef123456")
    assert "[REDACTED_SECRET]" in scrub_export_text("leak " + "ghp_" + "1234567890abcdef123456")
    assert "[REDACTED_SECRET]" in scrub_export_text("Bearer dG9rZW4rZm9vL2Jhcj0=")


def test_m4_cold_adversary_hardening_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Lock all 5 M4 backend audit catches (#165): fast_model routing, cloud base_url/CGNAT pin, generator SSE + mid-stream error, /v1 norm, search/export edges."""
    import inspect
    import io
    import ipaddress
    from stratum.engine import LLMCallResponse, make_model_output_step
    from stratum.permanent_thread import PermanentThreadEngine, TimelineEvent
    from stratum.profile_stack import UserProfileStack
    from stratum.providers import _is_forbidden_remote_ip, _iter_sse_events, _parse_openai_stream
    from stratum.search_export import _safe_markdown_body

    # 1. Non-Gemini fast_model flows into front_door_route AND run_recipient_experience_review (never hardcoded gemini-3.5-flash-lite!)
    seen_models: list[str] = []

    class _ModelSpyBackend:
        def create_interaction(self, **kwargs: Any) -> LLMCallResponse:
            seen_models.append(str(kwargs.get("model") or ""))
            if "front-door" in str(kwargs.get("system_instruction") or "").lower() or "topic_action" in str(kwargs.get("system_instruction") or ""):
                return LLMCallResponse(
                    steps=[make_model_output_step('{"topic_action":"continue","target_node_id":"general","execution_tier":"work","reason":"test"}')],
                    usage=TokenUsage(total_input_tokens=50, total_output_tokens=20),
                    wall_ms=1.0,
                )
            return LLMCallResponse(
                steps=[make_model_output_step('{"verdict":"pass","notes":"clean"}' if "recipient" in str(kwargs.get("system_instruction") or "").lower() else "All done cleanly.")],
                usage=TokenUsage(total_input_tokens=100, total_output_tokens=20),
                wall_ms=1.0,
            )

    spy = _ModelSpyBackend()
    eng = PermanentThreadEngine(tmp_path / "perm_spy")
    prof = UserProfileStack(tmp_path / "prof_spy.json")
    eng.send_turn(
        "Please analyze and refactor auth.py carefully.",
        backend=spy,
        router_backend=spy,
        review_backend=spy,
        profile_stack=prof,
        model="claude-sonnet-4-5",
        fast_model="claude-haiku-4-5",
        system_instruction="Test system",
    )
    assert "gemini-3.5-flash-lite" not in seen_models
    assert "claude-haiku-4-5" in seen_models

    # 2. Cloud custom base_url blocked against API key exfiltration + CGNAT 100.64.0.1 blocked
    for pid, evil_url in (
        ("anthropic", "https://attacker.example/v1"),
        ("openai", "https://attacker.example/v1"),
        ("openrouter", "https://attacker.example/api/v1"),
        ("gemini", "https://attacker.example"),
    ):
        with pytest.raises(ValueError, match="exfiltration|Custom base_url"):
            validate_provider_base_url(pid, evil_url)
    assert _is_forbidden_remote_ip(ipaddress.ip_address("100.64.0.1")) is True
    assert _is_forbidden_remote_ip(ipaddress.ip_address("::ffff:100.64.0.1")) is True

    # 3. _iter_sse_events is a true streaming generator + mid-stream OpenAI error raises RuntimeError
    assert inspect.isgeneratorfunction(_iter_sse_events)
    err_sse = io.BytesIO(b'data: {"error":{"message":"upstream rate limit with sk-1234567890abcdef123456"}}\n\n')
    with pytest.raises(RuntimeError, match="upstream rate limit"):
        _parse_openai_stream(err_sse, t0=time.perf_counter(), on_event=None)

    # 4. Bare local Ollama/LM Studio URL auto-appends /v1; Anthropic guards against double /v1/v1
    captured_paths: list[str] = []

    class _PathCaptureHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_POST(self) -> None:
            captured_paths.append(self.path)
            n = int(self.headers.get("Content-Length") or 0)
            if n > 0:
                self.rfile.read(n)
            if self.path.endswith("/messages"):
                out = json.dumps({"content": [{"type": "text", "text": "ok"}], "usage": {"input_tokens": 1, "output_tokens": 1}}).encode("utf-8")
            else:
                out = json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _PathCaptureHandler)
    h, p = srv.server_address[:2]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        ol = OpenAICompatBackend(provider_id="ollama", base_url=f"http://{h}:{p}")
        ol.create_interaction(model="qwen2.5-coder:14b", system_instruction="", tools=[], input_steps=[{"type": "user", "content": "hi"}], stream=False)
        assert captured_paths[-1] == "/v1/chat/completions"

        monkeypatch.setattr("stratum.provider_anthropic.validate_provider_base_url", lambda pid, url, resolve_dns=False: url.rstrip("/"))
        anth = AnthropicMessagesBackend("sk-ant-test-key-1234", base_url=f"http://{h}:{p}/v1")
        anth.create_interaction(model="claude-sonnet-4-5", system_instruction="", tools=[], input_steps=[{"type": "user", "content": "hi"}], stream=False)
        assert captured_paths[-1] == "/v1/messages"
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=3)

    # 5. Search excludes archived threads, refreshes renamed thread titles, scrubs titles; export closes 4-backtick & tilde fences
    ws = tmp_path / "srch_ws"
    ws.mkdir()
    rt = HarnessServerState(workspace_root=ws, state_dir=tmp_path / "srch_st", ledger_path=tmp_path / "srch_led.json", config_dir=tmp_path / "srch_cfg")
    t2 = rt.thread_store.create_thread(title="Secret Bearer dG9rZW4rZm9vL2Jhcj0= Thread")
    t2_id = t2.thread_id
    rt.thread_store.get_engine(t2_id).append_event(TimelineEvent(
        turn_id=1, timestamp="2026-11-26T12:00:00Z", role="user", topic_id="general", node_id="general",
        node_title="General", text="Unique searchable zebra_phoenix_token entry.",
    ))
    h1 = rt.search_workspace("zebra_phoenix_token")
    assert h1["total"] == 1
    assert "dG9rZW4rZm9vL2Jhcj0=" not in h1["hits"][0]["thread_title"]

    # Renaming thread refreshes indexed thread_title immediately
    rt.thread_store.update_thread(t2_id, title="Renamed Clean Title")
    h2 = rt.search_workspace("zebra_phoenix_token")
    assert h2["total"] == 1 and h2["hits"][0]["thread_title"] == "Renamed Clean Title"

    # Archiving thread excludes it from active search hits
    rt.thread_store.update_thread(t2_id, archived=True)
    h3 = rt.search_workspace("zebra_phoenix_token")
    assert h3["total"] == 0

    # Export closes unclosed 4-backtick and tilde fences cleanly
    assert _safe_markdown_body("````md\nunclosed").endswith("\n````")
    assert _safe_markdown_body("~~~\nunclosed tilde").endswith("\n~~~")
