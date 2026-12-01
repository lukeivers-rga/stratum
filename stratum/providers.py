"""Multi-provider pure-stdlib LLM adapters (Gemini, Anthropic, OpenAI, OpenRouter, Ollama, LM Studio)."""
from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.parse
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
from stratum.media import content_blocks_to_openai
from stratum.provider_anthropic import (
    AnthropicMessagesBackend,
    _anthropic_thinking_config,
    _anthropic_usage_from_dict,
    _assemble_anthropic_blocks,
    _convert_tools_for_anthropic,
    _parse_anthropic_non_stream,
    _parse_anthropic_stream,
    _steps_to_anthropic_messages,
)
from stratum.provider_common import (
    PROVIDER_ORDER,
    PROVIDER_SPECS,
    ProviderSpec,
    _BUILTIN_REMOTE_HOSTS,
    _LOOPBACK_HOSTS,
    _MAX_SSE_BYTES,
    _NoRedirectHandler,
    _check_host_ips,
    _is_forbidden_remote_ip,
    _iter_sse_events,
    _open_no_redirect,
    get_provider_spec,
    infer_provider_from_model,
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


def _map_openai_finish_reason(raw: Any) -> str:
    clean = str(raw or "").strip().lower()
    if clean == "length":
        return "max_tokens"
    if clean == "content_filter":
        return "content_filter"
    return "completed"

def _convert_tools_for_openai(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for tool in tools:
        if not isinstance(tool, dict) or tool.get("type") != "function":
            continue
        name = str(tool.get("name") or "").strip()
        if not name:
            continue
        out.append({
            "type": "function",
            "function": {
                "name": name,
                "description": str(tool.get("description") or ""),
                "parameters": dict(tool.get("parameters") or {"type": "object", "properties": {}}),
            },
        })
    return out


def _steps_to_openai_messages(
    system_instruction: str,
    input_steps: list[dict[str, Any]],
    *,
    text_only: bool = False,
) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    if system_instruction:
        messages.append({"role": "system", "content": system_instruction})

    for step in input_steps:
        if not isinstance(step, dict):
            continue
        stype = str(step.get("type") or "")
        if stype == "thought":
            continue
        if stype in ("user", "user_input"):
            oai_content, _has_media = content_blocks_to_openai(step.get("content"), text_only=text_only)
            messages.append({"role": "user", "content": oai_content})
        elif stype == "model_output":
            txt = extract_text_from_content(step.get("content"))
            if messages and messages[-1]["role"] == "assistant" and "tool_calls" not in messages[-1]:
                messages[-1]["content"] = (str(messages[-1].get("content") or "") + "\n" + txt).strip()
            else:
                messages.append({"role": "assistant", "content": txt})
        elif stype == "function_call":
            call_id = str(step.get("id") or f"call_{uuid.uuid4().hex[:10]}")
            args = step.get("arguments")
            arg_str = json.dumps(args if isinstance(args, dict) else {}, ensure_ascii=False)
            tc = {"id": call_id, "type": "function", "function": {"name": str(step.get("name") or ""), "arguments": arg_str}}
            if messages and messages[-1]["role"] == "assistant":
                messages[-1].setdefault("tool_calls", []).append(tc)
            else:
                messages.append({"role": "assistant", "content": None, "tool_calls": [tc]})
        elif stype == "function_result":
            raw_res = step.get("result")
            res_str = raw_res if isinstance(raw_res, str) else json.dumps(raw_res, ensure_ascii=False)
            messages.append({
                "role": "tool",
                "tool_call_id": str(step.get("call_id") or ""),
                "content": res_str,
            })
    return messages


def _openai_usage_from_dict(raw: dict[str, Any] | None) -> TokenUsage:
    if not isinstance(raw, dict):
        return TokenUsage()
    prompt_tok = int(raw.get("prompt_tokens") or 0)
    comp_tok = int(raw.get("completion_tokens") or 0)
    p_details = raw.get("prompt_tokens_details") if isinstance(raw.get("prompt_tokens_details"), dict) else {}
    c_details = raw.get("completion_tokens_details") if isinstance(raw.get("completion_tokens_details"), dict) else {}
    cached_tok = int(p_details.get("cached_tokens") or 0)
    reason_tok = int(c_details.get("reasoning_tokens") or 0)
    total_tok = int(raw.get("total_tokens") or (prompt_tok + comp_tok))
    return TokenUsage(
        total_input_tokens=prompt_tok,
        total_cached_tokens=cached_tok,
        total_output_tokens=comp_tok,
        total_thought_tokens=reason_tok,
        total_tokens=total_tok,
    )


def _parse_openai_non_stream(
    data: dict[str, Any],
    *,
    status_out: list[str] | None = None,
) -> tuple[list[dict[str, Any]], TokenUsage]:
    steps: list[dict[str, Any]] = []
    choices = data.get("choices") or []
    first = choices[0] if choices and isinstance(choices[0], dict) else {}
    if status_out is not None:
        status_out.append(_map_openai_finish_reason(first.get("finish_reason")))
    msg = first.get("message") or {}
    raw_reasoning = msg.get("reasoning_content") if msg.get("reasoning_content") is not None else msg.get("reasoning")
    reasoning = extract_text_from_content(raw_reasoning, separator="\n\n")
    if reasoning:
        steps.append({"type": "thought", "summary": [{"type": "text", "text": reasoning}]})
    content = extract_text_from_content(msg.get("content"))
    if content:
        steps.append(make_model_output_step(content))
    for tc in msg.get("tool_calls") or []:
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") or {}
        raw_args = str(fn.get("arguments") or "")
        try:
            parsed = json.loads(raw_args) if raw_args.strip() else {}
        except json.JSONDecodeError as exc:
            logger.debug("Invalid OpenAI tool JSON for %s: %s", fn.get("name"), exc)
            parsed = {}
        steps.append({
            "type": "function_call",
            "id": str(tc.get("id") or f"call_{uuid.uuid4().hex[:10]}"),
            "name": str(fn.get("name") or ""),
            "arguments": parsed if isinstance(parsed, dict) else {},
        })
    return steps, _openai_usage_from_dict(data.get("usage"))


def _parse_openai_stream(
    resp: Any,
    *,
    t0: float,
    on_event: EventCallback | None,
    status_out: list[str] | None = None,
) -> tuple[list[dict[str, Any]], TokenUsage, float | None]:
    ttft_ms: float | None = None
    thought_chunks: list[str] = []
    text_chunks: list[str] = []
    tool_builders: dict[int, dict[str, Any]] = {}
    usage_dict: dict[str, Any] | None = None
    finish_reason: str | None = None

    for _ev_name, raw_data in _iter_sse_events(resp):
        if not raw_data or raw_data == "[DONE]":
            continue
        try:
            chunk = json.loads(raw_data)
        except json.JSONDecodeError as exc:
            logger.debug("Skipping malformed OpenAI SSE chunk: %s", exc)
            continue
        err_obj = chunk.get("error")
        if err_obj:
            err_msg = err_obj.get("message") if isinstance(err_obj, dict) else str(err_obj)
            raise RuntimeError(str(err_msg or "Provider streaming error"))
        if isinstance(chunk.get("usage"), dict):
            usage_dict = chunk["usage"]
        choices = chunk.get("choices") or []
        if not choices or not isinstance(choices[0], dict):
            continue
        if choices[0].get("finish_reason"):
            finish_reason = str(choices[0]["finish_reason"])
        delta = choices[0].get("delta") or {}
        raw_reason = delta.get("reasoning_content") if delta.get("reasoning_content") is not None else delta.get("reasoning")
        reason_piece = extract_text_from_content(raw_reason, separator="")
        if reason_piece:
            if ttft_ms is None:
                ttft_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            thought_chunks.append(reason_piece)
            emit_event(on_event, "thought_delta", text=reason_piece, index=0)
        piece = extract_text_from_content(delta.get("content"), separator="")
        if piece:
            if ttft_ms is None:
                ttft_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            text_chunks.append(piece)
            emit_event(on_event, "text_delta", text=piece, index=0)
        for tc in delta.get("tool_calls") or []:
            if not isinstance(tc, dict):
                continue
            tidx = int(tc.get("index", 0))
            b = tool_builders.setdefault(tidx, {"id": "", "name": "", "args": []})
            if tc.get("id"):
                b["id"] = str(tc["id"])
            fn = tc.get("function") or {}
            if fn.get("name"):
                b["name"] = str(fn["name"])
            if isinstance(fn.get("arguments"), str):
                b["args"].append(fn["arguments"])

    steps: list[dict[str, Any]] = []
    if thought_chunks:
        steps.append({"type": "thought", "summary": [{"type": "text", "text": "".join(thought_chunks)}]})
    if text_chunks:
        steps.append(make_model_output_step("".join(text_chunks)))
    for tidx in sorted(tool_builders.keys()):
        b = tool_builders[tidx]
        raw_a = "".join(b["args"])
        try:
            parsed = json.loads(raw_a) if raw_a.strip() else {}
        except json.JSONDecodeError as exc:
            logger.debug("Invalid OpenAI streamed tool JSON for %s: %s", b["name"], exc)
            parsed = {}
        steps.append({
            "type": "function_call",
            "id": b["id"] or f"call_{uuid.uuid4().hex[:10]}",
            "name": b["name"],
            "arguments": parsed if isinstance(parsed, dict) else {},
        })
    if status_out is not None:
        status_out.append(_map_openai_finish_reason(finish_reason))
    return steps, _openai_usage_from_dict(usage_dict), ttft_ms


class OpenAICompatBackend:
    """Pure-stdlib OpenAI / OpenRouter / Ollama / LM Studio Chat Completions adapter."""

    def __init__(
        self,
        *,
        provider_id: str = "openai",
        api_key: str = "",
        base_url: str = "",
        timeout_s: float = 120.0,
    ) -> None:
        spec = get_provider_spec(provider_id)
        if spec.provider_id not in ("openai", "openrouter", "ollama", "lmstudio"):
            raise ValueError(f"OpenAICompatBackend does not handle provider {provider_id!r}.")
        self.provider_id = spec.provider_id
        self._api_key = (api_key or "").strip()
        if spec.requires_api_key and not self._api_key:
            raise ValueError(f"{spec.api_key_env} is required for {spec.label}.")
        self.base_url = validate_provider_base_url(spec.provider_id, base_url or spec.default_base_url, resolve_dns=False)
        self.timeout_s = float(timeout_s)

    @staticmethod
    def _steps_have_media(steps: list[dict[str, Any]]) -> bool:
        for st in steps:
            if not isinstance(st, dict) or st.get("type") not in ("user", "user_input"):
                continue
            content = st.get("content")
            if isinstance(content, list) and any(isinstance(c, dict) and c.get("type") in ("image", "document") for c in content):
                return True
        return False

    @staticmethod
    def _is_multimodal_http_error(code: int, err_body: str) -> bool:
        if code not in (400, 422):
            return False
        low = (err_body or "").lower()
        return any(k in low for k in ("image_url", "multimodal", "vision", "file_data", "unsupported content", "content must be a string", "does not support image", "invalid content type"))

    def _send_chat_request(
        self,
        *,
        endpoint: str,
        payload: dict[str, Any],
        headers: dict[str, str],
        t_prof: Any,
        stream: bool,
        t0: float,
        on_event: EventCallback | None,
        status_box: list[str],
    ) -> tuple[list[dict[str, Any]], TokenUsage, float | None]:
        req = urllib.request.Request(endpoint, data=json.dumps(payload).encode("utf-8"), method="POST", headers=headers)

        def _open_once() -> tuple[list[dict[str, Any]], TokenUsage, float | None]:
            with _open_no_redirect(req, timeout=t_prof.prefill_timeout_s) as resp:
                if stream:
                    set_response_socket_timeout(resp, t_prof.stream_idle_timeout_s)
                    return _parse_openai_stream(resp, t0=t0, on_event=on_event, status_out=status_box)
                body = json.loads(resp.read().decode("utf-8", errors="replace"))
                st_list, usg = _parse_openai_non_stream(body, status_out=status_box)
                return st_list, usg, None

        return call_with_retry(_open_once)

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
        del thinking_level
        t0 = time.perf_counter()
        safe_base = validate_provider_base_url(self.provider_id, self.base_url, resolve_dns=True)
        if self.provider_id in ("ollama", "lmstudio") and urllib.parse.urlsplit(safe_base).path in ("", "/"):
            safe_base = f"{safe_base}/v1"
        endpoint = f"{safe_base}/chat/completions"
        clean_steps, _ = sanitize_transcript_for_call(input_steps, target_provider=self.provider_id)
        has_media = self._steps_have_media(clean_steps)
        text_only = self.provider_id in ("ollama", "lmstudio")
        payload: dict[str, Any] = {
            "model": model,
            "messages": _steps_to_openai_messages(system_instruction, clean_steps, text_only=text_only),
            "stream": bool(stream),
        }
        if max_output_tokens is not None and int(max_output_tokens) > 0:
            payload["max_tokens"] = int(max_output_tokens)
        if stream:
            payload["stream_options"] = {"include_usage": True}
        oai_tools = _convert_tools_for_openai(tools)
        if oai_tools:
            payload["tools"] = oai_tools

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream" if stream else "application/json",
        }
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        if self.provider_id == "openrouter":
            headers["X-Title"] = "stratum"

        t_prof = timeout_profile_for_provider(self.provider_id, override_s=self.timeout_s)
        status_box: list[str] = []
        try:
            steps, usage, ttft_ms = self._send_chat_request(
                endpoint=endpoint, payload=payload, headers=headers,
                t_prof=t_prof, stream=stream, t0=t0, on_event=on_event, status_box=status_box,
            )
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")[:300]
            except OSError as read_exc:
                logger.debug("Unable to read %s HTTP error body: %s", self.provider_id, read_exc)
            if has_media and not text_only and self._is_multimodal_http_error(exc.code, err_body):
                payload["messages"] = _steps_to_openai_messages(system_instruction, clean_steps, text_only=True)
                status_box.clear()
                try:
                    steps, usage, ttft_ms = self._send_chat_request(
                        endpoint=endpoint, payload=payload, headers=headers,
                        t_prof=t_prof, stream=stream, t0=t0, on_event=on_event, status_box=status_box,
                    )
                except (urllib.error.HTTPError, urllib.error.URLError, OSError, RuntimeError) as retry_exc:
                    raise RuntimeError(
                        f"{self.provider_id} request failed after text-only fallback: {sanitize_provider_error(str(retry_exc), secret=self._api_key)}"
                    ) from None
            else:
                raise RuntimeError(
                    f"{self.provider_id} API error ({exc.code}): {sanitize_provider_error(err_body, secret=self._api_key)}"
                ) from None
        except (urllib.error.URLError, OSError, RuntimeError) as exc:
            raise RuntimeError(
                f"{self.provider_id} request failed: {sanitize_provider_error(str(exc), secret=self._api_key)}"
            ) from None

        wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        status = status_box[-1] if status_box else "completed"
        return LLMCallResponse(steps=steps, usage=usage, wall_ms=wall_ms, ttft_ms=ttft_ms, status=status)


__all__ = [
    "AnthropicMessagesBackend",
    "OpenAICompatBackend",
    "PROVIDER_ORDER",
    "PROVIDER_SPECS",
    "ProviderSpec",
    "get_provider_spec",
    "infer_provider_from_model",
    "sanitize_provider_error",
    "validate_provider_base_url",
]
