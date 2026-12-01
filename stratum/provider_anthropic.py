"""Pure-stdlib Anthropic Messages API adapter with explicit Tier-1 ephemeral prompt caching."""
from __future__ import annotations

import json
import logging
import sys
import time
import urllib.error
import urllib.request
import uuid
from typing import Any

from stratum.engine import (
    DEFAULT_THINKING_LEVEL,
    EventCallback,
    LLMCallResponse,
    TokenUsage,
    emit_event,
    extract_text_from_content,
    make_model_output_step,
)
from stratum.media import content_blocks_to_anthropic
from stratum.provider_common import (
    _iter_sse_events,
    _open_no_redirect,
    sanitize_provider_error,
    validate_provider_base_url,
)
from stratum.provider_retry import (
    call_with_retry,
    set_response_socket_timeout,
    timeout_profile_for_provider,
)
from stratum.transcript_repair import sanitize_transcript_for_call

logger = logging.getLogger(__name__)


_ANTHROPIC_THINKING_BUDGETS: dict[str, int] = {
    "low": 2048,
    "medium": 4096,
    "high": 16384,
    "xhigh": 32768,
}
_ANTHROPIC_MIN_THINKING_BUDGET = 1024
_ANTHROPIC_MIN_ANSWER_HEADROOM = 512
_ANTHROPIC_DEFAULT_ANSWER_HEADROOM = 4096


def _anthropic_thinking_config(
    thinking_level: str,
    *,
    default_max_tokens: int,
    max_output_tokens: int | None = None,
) -> tuple[dict[str, Any] | None, int]:
    """Map Stratum `thinking_level` into Anthropic `thinking` config while guaranteeing `max_tokens > budget_tokens`."""
    level = str(thinking_level or "").strip().lower()
    explicit_cap = int(max_output_tokens) if (max_output_tokens is not None and int(max_output_tokens) > 0) else None
    base_max = min(int(default_max_tokens), explicit_cap) if explicit_cap is not None else int(default_max_tokens)
    desired_budget = _ANTHROPIC_THINKING_BUDGETS.get(level)
    if desired_budget is None:
        return None, base_max
    if explicit_cap is None:
        eff_max = max(base_max, desired_budget + _ANTHROPIC_DEFAULT_ANSWER_HEADROOM)
        return {"type": "enabled", "budget_tokens": desired_budget}, eff_max
    max_allowed_budget = base_max - _ANTHROPIC_MIN_ANSWER_HEADROOM
    if max_allowed_budget < _ANTHROPIC_MIN_THINKING_BUDGET:
        return None, base_max
    budget = min(desired_budget, max_allowed_budget)
    return {"type": "enabled", "budget_tokens": budget}, base_max


def _map_anthropic_stop_reason(raw: Any) -> str:
    clean = str(raw or "").strip().lower()
    if clean == "max_tokens":
        return "max_tokens"
    if clean == "refusal":
        return "refusal"
    return "completed"

def _convert_tools_for_anthropic(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    converted: list[dict[str, Any]] = []
    for tool in tools:
        if not isinstance(tool, dict) or tool.get("type") != "function":
            continue
        name = str(tool.get("name") or "").strip()
        if not name:
            continue
        converted.append({
            "name": name,
            "description": str(tool.get("description") or ""),
            "input_schema": dict(tool.get("parameters") or {"type": "object", "properties": {}}),
        })
    if converted:
        converted[-1]["cache_control"] = {"type": "ephemeral"}
    return converted


def _steps_to_anthropic_messages(input_steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Convert harness steps into strictly alternating Anthropic user/assistant messages."""
    messages: list[dict[str, Any]] = []

    def _push(role: str, block: dict[str, Any]) -> None:
        if messages and messages[-1]["role"] == role:
            messages[-1]["content"].append(block)
        else:
            messages.append({"role": role, "content": [block]})

    for step in input_steps:
        if not isinstance(step, dict):
            continue
        stype = str(step.get("type") or "")
        if stype == "thought":
            continue
        if stype in ("user", "user_input"):
            blocks = content_blocks_to_anthropic(step.get("content"))
            if blocks:
                for blk in blocks:
                    _push("user", blk)
            else:
                txt = extract_text_from_content(step.get("content"))
                _push("user", {"type": "text", "text": txt or "(empty)"})
        elif stype == "model_output":
            txt = extract_text_from_content(step.get("content"))
            if txt:
                _push("assistant", {"type": "text", "text": txt})
        elif stype == "function_call":
            call_id = str(step.get("id") or f"toolu_{uuid.uuid4().hex[:10]}")
            args = step.get("arguments")
            _push("assistant", {
                "type": "tool_use",
                "id": call_id,
                "name": str(step.get("name") or ""),
                "input": dict(args) if isinstance(args, dict) else {},
            })
        elif stype == "function_result":
            call_id = str(step.get("call_id") or "")
            raw_res = step.get("result")
            res_str = raw_res if isinstance(raw_res, str) else json.dumps(raw_res, ensure_ascii=False)
            block: dict[str, Any] = {
                "type": "tool_result",
                "tool_use_id": call_id,
                "content": res_str,
            }
            if step.get("is_error"):
                block["is_error"] = True
            _push("user", block)

    if not messages:
        messages.append({"role": "user", "content": [{"type": "text", "text": "Continue."}]})
    elif messages[0]["role"] != "user":
        messages.insert(0, {"role": "user", "content": [{"type": "text", "text": "Continue."}]})
    return messages


def _anthropic_usage_from_dict(raw: dict[str, Any]) -> TokenUsage:
    uncached = int(raw.get("input_tokens") or 0)
    cache_read = int(raw.get("cache_read_input_tokens") or 0)
    cache_write = int(raw.get("cache_creation_input_tokens") or 0)
    out_tok = int(raw.get("output_tokens") or 0)
    total_in = uncached + cache_read + cache_write
    return TokenUsage(
        total_input_tokens=total_in,
        total_cached_tokens=cache_read,
        cache_creation_tokens=cache_write,
        total_output_tokens=out_tok,
        total_thought_tokens=0,
        total_tokens=total_in + out_tok,
    )


def _parse_anthropic_non_stream(
    data: dict[str, Any],
    *,
    status_out: list[str] | None = None,
) -> tuple[list[dict[str, Any]], TokenUsage]:
    if status_out is not None:
        status_out.append(_map_anthropic_stop_reason(data.get("stop_reason")))
    steps: list[dict[str, Any]] = []
    text_parts: list[str] = []
    for blk in data.get("content") or []:
        if not isinstance(blk, dict):
            continue
        btype = str(blk.get("type") or "")
        if btype == "text":
            text_parts.append(extract_text_from_content(blk.get("text"), separator=""))
        elif btype == "thinking":
            think_txt = extract_text_from_content(blk.get("thinking"), separator="\n\n")
            if think_txt or blk.get("signature"):
                th_step: dict[str, Any] = {"type": "thought"}
                if blk.get("signature"):
                    th_step["signature"] = str(blk["signature"])
                if think_txt:
                    th_step["summary"] = [{"type": "text", "text": think_txt}]
                steps.append(th_step)
        elif btype == "tool_use":
            if text_parts:
                steps.append(make_model_output_step("".join(text_parts)))
                text_parts = []
            steps.append({
                "type": "function_call",
                "id": str(blk.get("id") or f"toolu_{uuid.uuid4().hex[:10]}"),
                "name": str(blk.get("name") or ""),
                "arguments": dict(blk.get("input") or {}) if isinstance(blk.get("input"), dict) else {},
            })
    if text_parts:
        steps.append(make_model_output_step("".join(text_parts)))
    usage = _anthropic_usage_from_dict(dict(data.get("usage") or {}))
    return steps, usage


def _assemble_anthropic_blocks(blocks: dict[int, dict[str, Any]], order: list[int]) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for idx in order:
        b = blocks[idx]
        joined = "".join(b["chunks"])
        if b["type"] == "tool_use":
            try:
                parsed_args = json.loads(joined) if joined.strip() else {}
            except json.JSONDecodeError as exc:
                logger.debug("Invalid Anthropic tool JSON for %s: %s", b["name"], exc)
                parsed_args = {}
            steps.append({
                "type": "function_call",
                "id": b["id"] or f"toolu_{uuid.uuid4().hex[:10]}",
                "name": b["name"],
                "arguments": parsed_args if isinstance(parsed_args, dict) else {},
            })
        elif b["type"] == "thinking":
            if joined:
                steps.append({"type": "thought", "summary": [{"type": "text", "text": joined}]})
        elif joined:
            steps.append(make_model_output_step(joined))
    return steps


def _parse_anthropic_stream(
    resp: Any,
    *,
    t0: float,
    on_event: EventCallback | None,
    status_out: list[str] | None = None,
) -> tuple[list[dict[str, Any]], TokenUsage, float | None]:
    ttft_ms: float | None = None
    blocks: dict[int, dict[str, Any]] = {}
    order: list[int] = []
    stop_reason: str | None = None
    usage_acc: dict[str, int] = {
        "input_tokens": 0,
        "cache_read_input_tokens": 0,
        "cache_creation_input_tokens": 0,
        "output_tokens": 0,
    }
    for _ev_name, raw_data in _iter_sse_events(resp):
        if not raw_data or raw_data == "[DONE]":
            continue
        try:
            ev = json.loads(raw_data)
        except json.JSONDecodeError as exc:
            logger.debug("Skipping malformed Anthropic SSE JSON: %s", exc)
            continue
        etype = str(ev.get("type") or "")
        if etype == "message_start":
            msg_u = (ev.get("message") or {}).get("usage") or {}
            for k in usage_acc:
                if k in msg_u and msg_u[k] is not None:
                    usage_acc[k] = int(msg_u[k])
        elif etype == "content_block_start":
            idx = int(ev.get("index", len(order)))
            blk = dict(ev.get("content_block") or {})
            order.append(idx)
            blocks[idx] = {"type": str(blk.get("type") or "text"), "id": str(blk.get("id") or ""), "name": str(blk.get("name") or ""), "chunks": []}
        elif etype == "content_block_delta":
            idx = int(ev.get("index", 0))
            delta = dict(ev.get("delta") or {})
            dtype = str(delta.get("type") or "")
            if idx not in blocks:
                order.append(idx)
                inferred = "tool_use" if dtype == "input_json_delta" else ("thinking" if dtype == "thinking_delta" else "text")
                blocks[idx] = {"type": inferred, "id": "", "name": "", "chunks": []}
            if dtype == "text_delta":
                piece = extract_text_from_content(delta.get("text"), separator="")
                if piece:
                    if ttft_ms is None:
                        ttft_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    blocks[idx]["chunks"].append(piece)
                    emit_event(on_event, "text_delta", text=piece, index=idx)
            elif dtype == "thinking_delta":
                piece = extract_text_from_content(delta.get("thinking"), separator="")
                if piece:
                    if ttft_ms is None:
                        ttft_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    blocks[idx]["chunks"].append(piece)
                    emit_event(on_event, "thought_delta", text=piece, index=idx)
            elif dtype == "input_json_delta":
                blocks[idx]["chunks"].append(str(delta.get("partial_json") or ""))
        elif etype == "message_delta":
            delta_obj = ev.get("delta") or {}
            if isinstance(delta_obj, dict) and delta_obj.get("stop_reason"):
                stop_reason = str(delta_obj["stop_reason"])
            du = ev.get("usage") or {}
            if "output_tokens" in du and du["output_tokens"] is not None:
                usage_acc["output_tokens"] = int(du["output_tokens"])
        elif etype == "error":
            err_msg = (ev.get("error") or {}).get("message") or "Anthropic streaming error"
            raise RuntimeError(str(err_msg))

    if status_out is not None:
        status_out.append(_map_anthropic_stop_reason(stop_reason))
    return _assemble_anthropic_blocks(blocks, order), _anthropic_usage_from_dict(usage_acc), ttft_ms


class AnthropicMessagesBackend:
    """Pure-stdlib Anthropic Messages API adapter with explicit Tier-1 ephemeral prompt caching."""

    provider_id = "anthropic"

    def _validate_base(self, raw_url: str, *, resolve_dns: bool) -> str:
        return validate_provider_base_url("anthropic", raw_url, resolve_dns=resolve_dns)

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = "https://api.anthropic.com",
        timeout_s: float = 120.0,
        max_tokens: int = 8192,
    ) -> None:
        self._api_key = (api_key or "").strip()
        if not self._api_key:
            raise ValueError("ANTHROPIC_API_KEY is required for Anthropic.")
        self.base_url = self._validate_base(base_url, resolve_dns=False)
        self.timeout_s = float(timeout_s)
        self.max_tokens = int(max_tokens)

    def create_interaction(
        self,
        *,
        model: str,
        system_instruction: str,
        tools: list[dict[str, Any]],
        input_steps: list[dict[str, Any]],
        thinking_level: str = DEFAULT_THINKING_LEVEL,
        stream: bool = False,
        on_event: EventCallback | None = None,
        max_output_tokens: int | None = None,
    ) -> LLMCallResponse:
        t0 = time.perf_counter()
        safe_base = self._validate_base(self.base_url, resolve_dns=True)
        endpoint = f"{safe_base}/messages" if safe_base.endswith("/v1") else f"{safe_base}/v1/messages"
        clean_steps, _ = sanitize_transcript_for_call(input_steps, target_provider="anthropic")
        thinking_cfg, eff_max_tokens = _anthropic_thinking_config(
            thinking_level,
            default_max_tokens=self.max_tokens,
            max_output_tokens=max_output_tokens,
        )
        payload: dict[str, Any] = {
            "model": model,
            "max_tokens": eff_max_tokens,
            "messages": _steps_to_anthropic_messages(clean_steps),
            "stream": bool(stream),
        }
        if thinking_cfg is not None:
            payload["thinking"] = thinking_cfg
        if system_instruction:
            payload["system"] = [{
                "type": "text",
                "text": system_instruction,
                "cache_control": {"type": "ephemeral"},
            }]
        anth_tools = _convert_tools_for_anthropic(tools)
        if anth_tools:
            payload["tools"] = anth_tools

        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "x-api-key": self._api_key,
                "anthropic-version": "2023-06-01",
                "Accept": "text/event-stream" if stream else "application/json",
            },
        )
        t_prof = timeout_profile_for_provider("anthropic", override_s=self.timeout_s)
        status_box: list[str] = []
        try:
            def _open_once() -> tuple[list[dict[str, Any]], TokenUsage, float | None]:
                with _open_no_redirect(req, timeout=t_prof.prefill_timeout_s) as resp:
                    if stream:
                        set_response_socket_timeout(resp, t_prof.stream_idle_timeout_s)
                        return _parse_anthropic_stream(resp, t0=t0, on_event=on_event, status_out=status_box)
                    body = json.loads(resp.read().decode("utf-8", errors="replace"))
                    st_list, usg = _parse_anthropic_non_stream(body, status_out=status_box)
                    return st_list, usg, None

            steps, usage, ttft_ms = call_with_retry(_open_once)
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:300]
            except OSError as read_exc:
                logger.debug("Unable to read Anthropic HTTP error body: %s", read_exc)
            raise RuntimeError(
                f"Anthropic API error ({exc.code}): {sanitize_provider_error(err_body, secret=self._api_key)}"
            ) from None
        except (urllib.error.URLError, OSError, RuntimeError) as exc:
            raise RuntimeError(
                f"Anthropic request failed: {sanitize_provider_error(str(exc), secret=self._api_key)}"
            ) from None

        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        status = status_box[-1] if status_box else "completed"
        return LLMCallResponse(steps=steps, usage=usage, wall_ms=wall_ms, ttft_ms=ttft_ms, status=status)
